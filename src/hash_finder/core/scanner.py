"""Directory scanning for target-hash matching, 3-stage duplicate detection, and parallel hashing."""

from __future__ import annotations

import os
import threading
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, TypeVar

from .hasher import (
    CancelledError,
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_partial_hash,
    infer_algorithms_for_hash,
)

# Virtual Linux pseudo-filesystems that should not be descended when scanning '/'
_VIRTUAL_LINUX_ROOTS = {"/proc", "/sys", "/dev", "/run"}

DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
    "node_modules",
    ".git",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "target",
)

_T = TypeVar("_T")


def default_worker_count() -> int:
    """Return a balanced thread pool size for concurrent file I/O and C-released hashing."""
    return min(8, max(2, os.cpu_count() or 4))


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Common file traversal filtering options."""

    recursive: bool = True
    include_hidden: bool = False
    follow_symlinks: bool = False
    extensions: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = ()
    min_size: int = 0
    max_size: int | None = None
    skip_virtual_linux_fs: bool = True
    max_workers: int | None = None


@dataclass(frozen=True, slots=True)
class SearchProgress:
    """Progress snapshot emitted during scans."""

    stage: str
    files_scanned: int
    total_files: int
    bytes_processed: int
    current_path: str


@dataclass(frozen=True, slots=True)
class FileHashHit:
    """Represents a file matching a target hash."""

    path: Path
    size: int
    algorithm: str
    digest: str


@dataclass(frozen=True, slots=True)
class SearchResult:
    """Result summary for a target-hash directory search."""

    hits: list[FileHashHit]
    files_scanned: int
    bytes_scanned: int
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class DuplicateGroup:
    """Group of files sharing identical content hash and size."""

    digest: str
    algorithm: str
    size: int
    paths: list[Path]

    @property
    def wasted_bytes(self) -> int:
        return self.size * max(0, len(self.paths) - 1)


@dataclass(frozen=True, slots=True)
class DuplicateScanResult:
    """Result summary for duplicate file detection."""

    groups: list[DuplicateGroup]
    files_scanned: int
    total_wasted_bytes: int
    errors: list[str] = field(default_factory=list)


def parse_extensions(raw: str) -> tuple[str, ...]:
    """Normalize comma/space separated extension filters like '.iso, tar.gz'."""
    parts: list[str] = []
    for token in raw.replace(";", ",").split(","):
        cleaned = token.strip().lower()
        if not cleaned:
            continue
        if not cleaned.startswith("."):
            cleaned = f".{cleaned}"
        parts.append(cleaned)
    return tuple(dict.fromkeys(parts))


def parse_exclude_dirs(raw: str) -> tuple[str, ...]:
    """Normalize comma/semicolon separated directory names to exclude."""
    parts: list[str] = []
    for token in raw.replace(";", ",").split(","):
        cleaned = token.strip().strip("/\\")
        if cleaned:
            parts.append(cleaned)
    return tuple(dict.fromkeys(parts))


def _matches_extension(name: str, extensions: tuple[str, ...]) -> bool:
    if not extensions:
        return True
    lower = name.lower()
    return any(lower.endswith(ext) for ext in extensions)


def _iter_files(
    root: Path,
    options: ScanOptions,
    errors: list[str],
    cancel_event: threading.Event | None = None,
) -> Iterable[tuple[Path, int]]:
    """Fast iterative directory traversal using os.scandir with symlink-cycle protection."""
    root_resolved = str(root.resolve())
    excluded_names = set(options.exclude_dirs)
    stack: list[Path] = [root]
    visited_dirs: set[tuple[int, int]] = set()
    try:
        root_stat = root.stat()
        visited_dirs.add((root_stat.st_dev, root_stat.st_ino))
    except OSError:
        pass

    while stack:
        if cancel_event is not None and cancel_event.is_set():
            raise CancelledError("Scan cancelled")

        current_dir = stack.pop()
        try:
            with os.scandir(current_dir) as entries:
                for entry in entries:
                    if cancel_event is not None and cancel_event.is_set():
                        raise CancelledError("Scan cancelled")

                    name = entry.name
                    if not options.include_hidden and name.startswith("."):
                        continue

                    try:
                        is_link = entry.is_symlink()
                        if is_link and not options.follow_symlinks:
                            continue

                        if entry.is_dir(follow_symlinks=options.follow_symlinks):
                            if not options.recursive or name in excluded_names:
                                continue
                            entry_path = Path(entry.path)
                            if (
                                options.skip_virtual_linux_fs
                                and root_resolved == "/"
                                and str(entry_path) in _VIRTUAL_LINUX_ROOTS
                            ):
                                continue
                            if options.follow_symlinks:
                                dir_stat = entry.stat(follow_symlinks=True)
                                dir_id = (dir_stat.st_dev, dir_stat.st_ino)
                                if dir_id in visited_dirs:
                                    continue
                                visited_dirs.add(dir_id)
                            stack.append(entry_path)
                            continue

                        if not entry.is_file(follow_symlinks=options.follow_symlinks):
                            continue

                        if not _matches_extension(name, options.extensions):
                            continue

                        stat_info = entry.stat(follow_symlinks=options.follow_symlinks)
                        size = stat_info.st_size
                        if size < options.min_size:
                            continue
                        if options.max_size is not None and size > options.max_size:
                            continue

                        yield Path(entry.path), size
                    except (OSError, PermissionError) as exc:
                        errors.append(f"{entry.path}: {exc}")
        except (OSError, PermissionError) as exc:
            errors.append(f"{current_dir}: {exc}")


def _run_parallel_files(
    items: list[tuple[Path, int]],
    worker_fn: Callable[[Path, int], _T],
    stage_name: str,
    max_workers: int | None,
    errors: list[str],
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[SearchProgress], None] | None = None,
    on_result: Callable[[Path, int, _T], None] | None = None,
) -> int:
    """Process file items concurrently while delivering callbacks on the caller thread."""
    total = len(items)
    if total == 0:
        return 0

    workers = max_workers if max_workers is not None else default_worker_count()
    workers = max(1, min(workers, total))
    bytes_processed = 0
    completed_count = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {
            pool.submit(worker_fn, file_path, size): (file_path, size)
            for file_path, size in items
        }

        while pending:
            if cancel_event is not None and cancel_event.is_set():
                for fut in pending:
                    fut.cancel()
                raise CancelledError("Operation cancelled")

            done, _ = wait(pending.keys(), timeout=0.1, return_when=FIRST_COMPLETED)
            for fut in done:
                file_path, size = pending.pop(fut)
                completed_count += 1
                try:
                    res = fut.result()
                    bytes_processed += size
                    if on_result is not None:
                        on_result(file_path, size, res)
                except CancelledError:
                    for rem in pending:
                        rem.cancel()
                    raise
                except (OSError, PermissionError) as exc:
                    errors.append(f"{file_path}: {exc}")

                if progress_callback is not None:
                    progress_callback(
                        SearchProgress(
                            stage_name,
                            completed_count,
                            total,
                            bytes_processed,
                            str(file_path),
                        )
                    )

    return bytes_processed


def resolve_target_hashes(
    raw_targets: Iterable[str],
    algorithm: str = "Auto",
) -> tuple[dict[str, set[str]], list[str]]:
    """
    Map target hash strings to {algorithm: {normalized_digests}}.

    Returns (algo_to_digests, invalid_targets).
    """
    from .hasher import normalize_hash

    algo_map: dict[str, set[str]] = defaultdict(set)
    invalid: list[str] = []

    for raw in raw_targets:
        cleaned = normalize_hash(raw)
        if not cleaned:
            continue
        if algorithm != "Auto":
            if algorithm not in SUPPORTED_ALGORITHMS:
                raise ValueError(f"Unsupported algorithm: {algorithm}")
            algo_map[algorithm].add(cleaned)
        else:
            candidates = infer_algorithms_for_hash(cleaned)
            if not candidates:
                invalid.append(raw.strip())
            else:
                for algo in candidates:
                    algo_map[algo].add(cleaned)

    return dict(algo_map), invalid


def find_files_by_hash(
    root: str | Path,
    target_hashes: Iterable[str],
    algorithm: str = "Auto",
    options: ScanOptions | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[SearchProgress], None] | None = None,
    hit_callback: Callable[[FileHashHit], None] | None = None,
) -> SearchResult:
    """Scan a directory in parallel and return all files matching any target hash."""
    opts = options or ScanOptions()
    root_path = Path(root)
    if not root_path.is_dir():
        raise NotADirectoryError(f"Directory does not exist: {root_path}")

    algo_map, invalid = resolve_target_hashes(target_hashes, algorithm=algorithm)
    if invalid:
        raise ValueError(
            "Unrecognized hash length or non-hex digest for Auto mode: "
            + ", ".join(invalid)
        )
    if not algo_map:
        raise ValueError("Please provide at least one valid target hash.")

    algorithms_to_compute = tuple(algo_map.keys())
    errors: list[str] = []

    if progress_callback is not None:
        progress_callback(SearchProgress("Indexing directory...", 0, 0, 0, str(root_path)))

    candidates = list(_iter_files(root_path, opts, errors, cancel_event=cancel_event))
    hits: list[FileHashHit] = []

    def _collect_hit(file_path: Path, size: int, digests: dict[str, str]) -> None:
        for algo, digest in digests.items():
            if digest in algo_map[algo]:
                hit = FileHashHit(
                    path=file_path,
                    size=size,
                    algorithm=algo,
                    digest=digest,
                )
                hits.append(hit)
                if hit_callback is not None:
                    hit_callback(hit)

    bytes_scanned = _run_parallel_files(
        items=candidates,
        worker_fn=lambda fp, _sz: compute_file_hashes(
            fp,
            algorithms=algorithms_to_compute,
            cancel_event=cancel_event,
        ),
        stage_name="Hashing files...",
        max_workers=opts.max_workers,
        errors=errors,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
        on_result=_collect_hit,
    )

    return SearchResult(
        hits=hits,
        files_scanned=len(candidates),
        bytes_scanned=bytes_scanned,
        errors=errors,
    )


def find_duplicates(
    root: str | Path,
    algorithm: str = "BLAKE2b",
    include_empty: bool = False,
    options: ScanOptions | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[SearchProgress], None] | None = None,
) -> DuplicateScanResult:
    """
    Find duplicate files using a parallel 3-stage pipeline:
    1. Group by exact file size
    2. Group same-size candidates by partial hash (head + tail)
    3. Verify partial-hash collisions with full cryptographic hash
    """
    opts = options or ScanOptions()
    if not include_empty and opts.min_size < 1:
        opts = ScanOptions(
            recursive=opts.recursive,
            include_hidden=opts.include_hidden,
            follow_symlinks=opts.follow_symlinks,
            extensions=opts.extensions,
            exclude_dirs=opts.exclude_dirs,
            min_size=1,
            max_size=opts.max_size,
            skip_virtual_linux_fs=opts.skip_virtual_linux_fs,
            max_workers=opts.max_workers,
        )

    root_path = Path(root)
    if not root_path.is_dir():
        raise NotADirectoryError(f"Directory does not exist: {root_path}")

    errors: list[str] = []
    if progress_callback is not None:
        progress_callback(SearchProgress("Stage 1/3: Grouping by file size...", 0, 0, 0, str(root_path)))

    size_buckets: dict[int, list[Path]] = defaultdict(list)
    total_files = 0
    for file_path, size in _iter_files(root_path, opts, errors, cancel_event=cancel_event):
        size_buckets[size].append(file_path)
        total_files += 1
        if progress_callback is not None and total_files % 250 == 0:
            progress_callback(
                SearchProgress("Stage 1/3: Indexing files...", total_files, 0, 0, str(file_path))
            )

    same_size_candidates: list[tuple[Path, int]] = [
        (path, size)
        for size, paths in size_buckets.items()
        if len(paths) > 1
        for path in paths
    ]

    # Stage 2: Parallel partial hashing
    partial_buckets: dict[tuple[int, str], list[Path]] = defaultdict(list)
    _run_parallel_files(
        items=same_size_candidates,
        worker_fn=lambda fp, _sz: compute_partial_hash(fp, cancel_event=cancel_event),
        stage_name="Stage 2/3: Quick partial hash...",
        max_workers=opts.max_workers,
        errors=errors,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
        on_result=lambda fp, sz, partial: partial_buckets[(sz, partial)].append(fp),
    )

    full_candidates: list[tuple[Path, int]] = [
        (path, size)
        for (size, _), paths in partial_buckets.items()
        if len(paths) > 1
        for path in paths
    ]

    # Stage 3: Parallel full hash confirmation
    full_buckets: dict[tuple[int, str], list[Path]] = defaultdict(list)
    _run_parallel_files(
        items=full_candidates,
        worker_fn=lambda fp, _sz: compute_file_hashes(
            fp,
            algorithms=(algorithm,),
            cancel_event=cancel_event,
        )[algorithm],
        stage_name=f"Stage 3/3: Full {algorithm} verification...",
        max_workers=opts.max_workers,
        errors=errors,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
        on_result=lambda fp, sz, digest: full_buckets[(sz, digest)].append(fp),
    )

    groups = [
        DuplicateGroup(
            digest=digest,
            algorithm=algorithm,
            size=size,
            paths=sorted(paths),
        )
        for (size, digest), paths in full_buckets.items()
        if len(paths) > 1
    ]
    groups.sort(key=lambda g: g.wasted_bytes, reverse=True)
    total_wasted = sum(group.wasted_bytes for group in groups)

    return DuplicateScanResult(
        groups=groups,
        files_scanned=total_files,
        total_wasted_bytes=total_wasted,
        errors=errors,
    )


def hash_folder_manifest(
    root: str | Path,
    algorithm: str = "SHA-256",
    recursive: bool = True,
    include_hidden: bool = False,
    exclude_dirs: tuple[str, ...] = (),
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[SearchProgress], None] | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Compute a sorted list of (relative_posix_path, digest) pairs for all files under root."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"Directory does not exist: {root_path}")

    opts = ScanOptions(
        recursive=recursive,
        include_hidden=include_hidden,
        exclude_dirs=exclude_dirs,
    )
    errors: list[str] = []
    candidates = sorted(
        _iter_files(root_path, opts, errors, cancel_event=cancel_event),
        key=lambda item: item[0].relative_to(root_path).as_posix(),
    )
    entries_map: dict[str, str] = {}

    _run_parallel_files(
        items=candidates,
        worker_fn=lambda fp, _sz: compute_file_hashes(
            fp,
            algorithms=(algorithm,),
            cancel_event=cancel_event,
        )[algorithm],
        stage_name="Hashing folder...",
        max_workers=opts.max_workers,
        errors=errors,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
        on_result=lambda fp, _sz, digest: entries_map.__setitem__(
            fp.relative_to(root_path).as_posix(), digest
        ),
    )

    entries = sorted(entries_map.items(), key=lambda item: item[0])
    return entries, errors
