"""Unit tests for target-hash directory search and 3-stage duplicate finder."""

from __future__ import annotations

import hashlib
from pathlib import Path

from hash_finder.core.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    ScanOptions,
    find_duplicates,
    find_files_by_hash,
    parse_exclude_dirs,
    parse_extensions,
)


def test_find_files_by_hash_auto_and_filters(tmp_path: Path) -> None:
    sub = tmp_path / "nested"
    sub.mkdir()
    hidden = tmp_path / ".secret_file.txt"
    hidden.write_bytes(b"target-payload")

    match_file = sub / "linux.iso"
    match_file.write_bytes(b"target-payload")
    other = sub / "notes.txt"
    other.write_bytes(b"something-else")

    target_sha256 = hashlib.sha256(b"target-payload").hexdigest()

    # Hidden files excluded by default
    res = find_files_by_hash(
        tmp_path,
        [target_sha256],
        algorithm="Auto",
        options=ScanOptions(recursive=True, include_hidden=False, extensions=(".iso",)),
    )
    assert [h.path for h in res.hits] == [match_file]
    assert res.hits[0].algorithm == "SHA-256"

    # Including hidden files finds both
    res_all = find_files_by_hash(
        tmp_path,
        [target_sha256],
        algorithm="SHA-256",
        options=ScanOptions(recursive=True, include_hidden=True),
    )
    assert {h.path for h in res_all.hits} == {match_file, hidden}


def test_find_duplicates_three_stage(tmp_path: Path) -> None:
    a1 = tmp_path / "a1.bin"
    a2 = tmp_path / "a2.bin"
    same_size_diff = tmp_path / "diff.bin"
    unique = tmp_path / "unique.bin"
    empty1 = tmp_path / "empty1.txt"
    empty2 = tmp_path / "empty2.txt"

    payload = b"duplicate-content-block" * 500
    a1.write_bytes(payload)
    a2.write_bytes(payload)
    # Exact same byte length, different middle byte
    modified = bytearray(payload)
    modified[len(modified) // 2] = ord("Z")
    same_size_diff.write_bytes(bytes(modified))
    unique.write_bytes(b"short")
    empty1.write_bytes(b"")
    empty2.write_bytes(b"")

    res = find_duplicates(tmp_path, algorithm="SHA-256", include_empty=False)
    assert len(res.groups) == 1
    assert set(res.groups[0].paths) == {a1, a2}
    assert res.total_wasted_bytes == len(payload)

    res_with_empty = find_duplicates(tmp_path, algorithm="BLAKE2b", include_empty=True)
    assert len(res_with_empty.groups) == 2


def test_parse_extensions() -> None:
    assert parse_extensions(".iso, tar.gz ; .DEB ") == (".iso", ".tar.gz", ".deb")


def test_follow_symlinks_cycle_protection(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    sub.mkdir()
    target = sub / "data.bin"
    target.write_bytes(b"cycle-test")
    loop = sub / "loop"
    try:
        loop.symlink_to(tmp_path, target_is_directory=True)
    except (OSError, NotImplementedError):
        # Windows without Developer Mode / privileges may disallow symlinks
        return

    digest = hashlib.sha256(b"cycle-test").hexdigest()
    res = find_files_by_hash(
        tmp_path,
        [digest],
        algorithm="SHA-256",
        options=ScanOptions(recursive=True, follow_symlinks=True),
    )
    assert len(res.hits) == 1
    assert res.hits[0].path == target


def test_exclude_dirs_preset_skips_dev_folders(tmp_path: Path) -> None:
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    ignored = nm / "dup.bin"
    ignored.write_bytes(b"same-payload")

    real_dir = tmp_path / "src"
    real_dir.mkdir()
    kept = real_dir / "dup.bin"
    kept.write_bytes(b"same-payload")

    digest = hashlib.sha256(b"same-payload").hexdigest()
    res = find_files_by_hash(
        tmp_path,
        [digest],
        algorithm="SHA-256",
        options=ScanOptions(
            recursive=True,
            exclude_dirs=DEFAULT_EXCLUDED_DIRS,
            max_workers=2,
        ),
    )
    assert [h.path for h in res.hits] == [kept]
    assert parse_exclude_dirs(" node_modules ; .git , /dist/ ") == ("node_modules", ".git", "dist")
