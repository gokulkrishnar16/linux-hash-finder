"""Background QThread workers for non-blocking hashing, scanning, and update checks."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, QThread, Signal

from ..core.hasher import (
    CancelledError,
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_file_hmacs,
    verify_checksum_manifest,
)
from ..core.scanner import (
    DuplicateScanResult,
    FileHashHit,
    ScanOptions,
    SearchProgress,
    SearchResult,
    find_duplicates,
    find_files_by_hash,
    hash_folder_manifest,
)
from ..core.updater import (
    UpdateApplyResult,
    UpdateInfo,
    apply_in_app_update,
    check_for_updates,
)
from ..core.wordlist import WordlistResult, lookup_wordlist


class BaseWorker(QObject):
    """Base worker object with cancellation support."""

    finished = Signal(object)
    cancelled = Signal()
    error = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()


class FileHashWorker(BaseWorker):
    """Computes hashes (or HMACs) for one or more files in a background thread."""

    progress = Signal(int, int, str)  # bytes_read, total_bytes, current_file

    def __init__(
        self,
        paths: list[Path],
        algorithms: tuple[str, ...] = SUPPORTED_ALGORITHMS,
        hmac_key: str | None = None,
    ) -> None:
        super().__init__()
        self.paths = paths
        self.algorithms = algorithms
        self.hmac_key = hmac_key

    def run(self) -> None:
        try:
            results: list[tuple[Path, int, dict[str, str]]] = []
            for path in self.paths:
                size = path.stat().st_size
                cb = lambda done, total, p=path: self.progress.emit(done, total, str(p))
                if self.hmac_key is not None:
                    digests = compute_file_hmacs(
                        path,
                        key=self.hmac_key,
                        algorithms=self.algorithms,
                        cancel_event=self.cancel_event,
                        progress_callback=cb,
                    )
                else:
                    digests = compute_file_hashes(
                        path,
                        algorithms=self.algorithms,
                        cancel_event=self.cancel_event,
                        progress_callback=cb,
                    )
                results.append((path, size, digests))
            self.finished.emit(results)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class FolderHashWorker(BaseWorker):
    """Hashes all files in a folder to produce a checksum manifest."""

    progress = Signal(object)  # SearchProgress

    def __init__(self, root: Path, algorithm: str = "SHA-256", recursive: bool = True, exclude_dirs: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.root = root
        self.algorithm = algorithm
        self.recursive = recursive
        self.exclude_dirs = exclude_dirs

    def run(self) -> None:
        try:
            entries, errors = hash_folder_manifest(
                root=self.root,
                algorithm=self.algorithm,
                recursive=self.recursive,
                exclude_dirs=self.exclude_dirs,
                cancel_event=self.cancel_event,
                progress_callback=lambda snap: self.progress.emit(snap),
            )
            self.finished.emit((self.algorithm, entries, errors))
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class ManifestVerifyWorker(BaseWorker):
    """Verifies a GNU/BSD checksum manifest against a base folder."""

    progress = Signal(int, int)

    def __init__(self, base_dir: Path, manifest_text: str, default_algorithm: str = "SHA-256") -> None:
        super().__init__()
        self.base_dir = base_dir
        self.manifest_text = manifest_text
        self.default_algorithm = default_algorithm

    def run(self) -> None:
        try:
            results = verify_checksum_manifest(
                base_dir=self.base_dir,
                manifest_text=self.manifest_text,
                default_algorithm=self.default_algorithm,
                cancel_event=self.cancel_event,
                progress_callback=lambda done, total: self.progress.emit(done, total),
            )
            self.finished.emit(results)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class HashSearchWorker(BaseWorker):
    """Scans a directory for files matching target hashes."""

    progress = Signal(object)  # SearchProgress
    hit = Signal(object)  # FileHashHit

    def __init__(
        self,
        root: Path,
        target_hashes: list[str],
        algorithm: str,
        options: ScanOptions,
    ) -> None:
        super().__init__()
        self.root = root
        self.target_hashes = target_hashes
        self.algorithm = algorithm
        self.options = options

    def run(self) -> None:
        try:
            result: SearchResult = find_files_by_hash(
                root=self.root,
                target_hashes=self.target_hashes,
                algorithm=self.algorithm,
                options=self.options,
                cancel_event=self.cancel_event,
                progress_callback=lambda snap: self.progress.emit(snap),
                hit_callback=lambda item: self.hit.emit(item),
            )
            self.finished.emit(result)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class DuplicateWorker(BaseWorker):
    """Runs the 3-stage duplicate file finder in a background thread."""

    progress = Signal(object)  # SearchProgress

    def __init__(
        self,
        root: Path,
        algorithm: str,
        include_empty: bool,
        options: ScanOptions,
    ) -> None:
        super().__init__()
        self.root = root
        self.algorithm = algorithm
        self.include_empty = include_empty
        self.options = options

    def run(self) -> None:
        try:
            result: DuplicateScanResult = find_duplicates(
                root=self.root,
                algorithm=self.algorithm,
                include_empty=self.include_empty,
                options=self.options,
                cancel_event=self.cancel_event,
                progress_callback=lambda snap: self.progress.emit(snap),
            )
            self.finished.emit(result)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class WordlistWorker(BaseWorker):
    """Runs local wordlist hash lookup in a background thread."""

    progress = Signal(int)

    def __init__(self, target_hash: str, wordlist_path: Path, algorithm: str) -> None:
        super().__init__()
        self.target_hash = target_hash
        self.wordlist_path = wordlist_path
        self.algorithm = algorithm

    def run(self) -> None:
        try:
            result: WordlistResult = lookup_wordlist(
                target_hash=self.target_hash,
                wordlist_path=self.wordlist_path,
                algorithm=self.algorithm,
                cancel_event=self.cancel_event,
                progress_callback=lambda n: self.progress.emit(n),
            )
            self.finished.emit(result)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


class UpdateCheckWorker(BaseWorker):
    """Checks GitHub Releases for a newer version in the background."""

    def __init__(self, current_version: str) -> None:
        super().__init__()
        self.current_version = current_version

    def run(self) -> None:
        try:
            info: UpdateInfo = check_for_updates(self.current_version)
            self.finished.emit(info)
        except Exception as exc:
            self.error.emit(str(exc))


class UpdateInstallWorker(BaseWorker):
    """Downloads, verifies SHA-256, and applies an in-app update."""

    progress = Signal(int, int)

    def __init__(self, info: UpdateInfo) -> None:
        super().__init__()
        self.info = info

    def run(self) -> None:
        try:
            result: UpdateApplyResult = apply_in_app_update(
                self.info,
                cancel_event=self.cancel_event,
                progress_callback=lambda downloaded, total: self.progress.emit(downloaded, total),
            )
            self.finished.emit(result)
        except CancelledError:
            self.cancelled.emit()
        except Exception as exc:
            self.error.emit(str(exc))


def start_worker(
    parent: QObject,
    worker: BaseWorker,
    on_finished: Callable[[Any], None],
    on_error: Callable[[str], None],
    on_cancelled: Callable[[], None] | None = None,
) -> tuple[QThread, BaseWorker]:
    """Attach a worker to a managed QThread and start execution."""
    thread = QThread(parent)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    worker.finished.connect(on_finished)
    worker.error.connect(on_error)
    if on_cancelled is not None:
        worker.cancelled.connect(on_cancelled)

    worker.finished.connect(thread.quit)
    worker.cancelled.connect(thread.quit)
    worker.error.connect(thread.quit)
    thread.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    thread.start()
    return thread, worker
