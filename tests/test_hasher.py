"""Unit tests for streaming file/text hashing and checksum parsing."""

from __future__ import annotations

import hashlib
import threading
import zlib
from pathlib import Path

import pytest

from hash_finder.core.hasher import (
    CancelledError,
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_partial_hash,
    compute_text_hashes,
    format_size,
    infer_algorithms_for_hash,
    normalize_hash,
    parse_checksum_file,
    verify_hash,
)


def test_compute_text_hashes_matches_stdlib() -> None:
    sample = "linuxpedia-integrity-check\n"
    result = compute_text_hashes(sample)
    assert set(result.keys()) == set(SUPPORTED_ALGORITHMS)
    payload = sample.encode("utf-8")
    assert result["MD5"] == hashlib.md5(payload).hexdigest()
    assert result["SHA-256"] == hashlib.sha256(payload).hexdigest()
    assert result["SHA-512"] == hashlib.sha512(payload).hexdigest()
    assert result["CRC32"] == f"{zlib.crc32(payload) & 0xFFFFFFFF:08x}"


def test_compute_file_hashes_streaming(tmp_path: Path) -> None:
    target = tmp_path / "large_sample.bin"
    data = b"A" * 300_000 + b"B" * 200_000
    target.write_bytes(data)

    progress_updates: list[tuple[int, int]] = []
    digests = compute_file_hashes(
        target,
        algorithms=("MD5", "SHA-256", "BLAKE2b", "CRC32"),
        progress_callback=lambda done, total: progress_updates.append((done, total)),
    )

    assert digests["MD5"] == hashlib.md5(data).hexdigest()
    assert digests["SHA-256"] == hashlib.sha256(data).hexdigest()
    assert digests["BLAKE2b"] == hashlib.blake2b(data).hexdigest()
    assert digests["CRC32"] == f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"
    assert progress_updates[-1] == (len(data), len(data))


def test_compute_file_hashes_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    digests = compute_file_hashes(empty, algorithms=("SHA-256", "CRC32"))
    assert digests["SHA-256"] == hashlib.sha256(b"").hexdigest()
    assert digests["CRC32"] == "00000000"


def test_compute_file_hashes_cancellation(tmp_path: Path) -> None:
    target = tmp_path / "cancel.bin"
    target.write_bytes(b"0" * 1024)
    event = threading.Event()
    event.set()
    with pytest.raises(CancelledError):
        compute_file_hashes(target, cancel_event=event)


def test_compute_partial_hash_distinguishes_middle_vs_ends(tmp_path: Path) -> None:
    f1 = tmp_path / "f1.bin"
    f2 = tmp_path / "f2.bin"
    f1.write_bytes(b"X" * 200_000 + b"1")
    f2.write_bytes(b"X" * 200_000 + b"2")
    assert compute_partial_hash(f1) != compute_partial_hash(f2)


def test_verify_and_normalize_hash() -> None:
    assert normalize_hash("  0xDEADBEEF \n") == "deadbeef"
    assert verify_hash("deadbeef", "DEADBEEF")
    assert not verify_hash("deadbeef", "cafe0000")


def test_infer_algorithms_for_hash() -> None:
    assert "MD5" in infer_algorithms_for_hash("d41d8cd98f00b204e9800998ecf8427e")
    assert "SHA-256" in infer_algorithms_for_hash("a" * 64)
    assert infer_algorithms_for_hash("not-a-hash!") == ()


def test_parse_checksum_file_gnu_and_bsd() -> None:
    content = (
        "# Comment line\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ubuntu.iso\n"
        "d41d8cd98f00b204e9800998ecf8427e *archive.tar.gz\n"
        "SHA256 (debian.iso) = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    )
    entries = parse_checksum_file(content)
    assert len(entries) == 3
    assert entries[0].filename == "ubuntu.iso"
    assert entries[1].filename == "archive.tar.gz"
    assert entries[2].algorithm == "SHA256"
    assert entries[2].filename == "debian.iso"


def test_format_size() -> None:
    assert format_size(512) == "512 B"
    assert format_size(1024) == "1.00 KiB"
