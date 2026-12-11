"""Streaming file and text hashing utilities."""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

CHUNK_SIZE = 256 * 1024  # 256 KiB streaming buffer

SUPPORTED_ALGORITHMS: tuple[str, ...] = (
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "SHA3-512",
    "BLAKE2b",
    "BLAKE2s",
    "CRC32",
)

_HASHLIB_NAMES: dict[str, str] = {
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-224": "sha224",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
    "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512",
    "BLAKE2b": "blake2b",
    "BLAKE2s": "blake2s",
}

HMAC_ALGORITHMS: tuple[str, ...] = tuple(_HASHLIB_NAMES.keys())

_BSD_ALGO_ALIASES: dict[str, str] = {
    "MD5": "MD5",
    "SHA1": "SHA-1",
    "SHA-1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA-224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA-256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA-384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA-512": "SHA-512",
    "SHA3-256": "SHA3-256",
    "SHA3-512": "SHA3-512",
    "BLAKE2B": "BLAKE2b",
    "BLAKE2S": "BLAKE2s",
}

HEX_LENGTH_CANDIDATES: dict[int, tuple[str, ...]] = {
    8: ("CRC32",),
    32: ("MD5",),
    40: ("SHA-1",),
    56: ("SHA-224",),
    64: ("SHA-256", "SHA3-256", "BLAKE2s"),
    96: ("SHA-384",),
    128: ("SHA-512", "SHA3-512", "BLAKE2b"),
}

_GNU_CHECKSUM_RE = re.compile(r"^([0-9a-fA-F]{8,128})\s+[* ]?(.+)$")
_BSD_CHECKSUM_RE = re.compile(
    r"^([A-Za-z0-9_-]+)\s*\((.+?)\)\s*=\s*([0-9a-fA-F]{8,128})$"
)


class CancelledError(RuntimeError):
    """Raised when an operation is cancelled by the user."""


@dataclass(frozen=True, slots=True)
class ChecksumEntry:
    """Single parsed checksum line from a checksum manifest file."""

    digest: str
    filename: str
    algorithm: str | None = None


class _Crc32Hasher:
    """Minimal hashlib-compatible wrapper around zlib.crc32."""

    def __init__(self) -> None:
        self._value = 0

    def update(self, data: bytes) -> None:
        self._value = zlib.crc32(data, self._value)

    def hexdigest(self) -> str:
        return f"{self._value & 0xFFFFFFFF:08x}"


def _make_hasher(algorithm: str):
    if algorithm == "CRC32":
        return _Crc32Hasher()
    hashlib_name = _HASHLIB_NAMES.get(algorithm)
    if hashlib_name is None:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    return hashlib.new(hashlib_name)


def _make_hmac_hasher(algorithm: str, key_bytes: bytes):
    hashlib_name = _HASHLIB_NAMES.get(algorithm)
    if hashlib_name is None:
        raise ValueError(f"Unsupported HMAC algorithm: {algorithm}")
    return hmac.new(key_bytes, digestmod=hashlib_name)


def _stream_file_hashers(
    file_path: Path,
    hashers: dict[str, object],
    chunk_size: int = CHUNK_SIZE,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> dict[str, str]:
    total_size = file_path.stat().st_size
    bytes_read = 0

    with file_path.open("rb") as handle:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise CancelledError("Hashing cancelled")
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)  # type: ignore[attr-defined]
            bytes_read += len(chunk)
            if progress_callback is not None:
                progress_callback(bytes_read, total_size)

    if total_size == 0 and progress_callback is not None:
        progress_callback(0, 0)

    return {algo: hasher.hexdigest() for algo, hasher in hashers.items()}  # type: ignore[attr-defined]


def normalize_hash(value: str) -> str:
    """Normalize a hex hash string by stripping whitespace and optional 0x prefix."""
    cleaned = value.strip().lower()
    if cleaned.startswith("0x") and len(cleaned) in (10,):
        cleaned = cleaned[2:]
    return cleaned


def infer_algorithms_for_hash(digest: str) -> tuple[str, ...]:
    """Infer candidate algorithms based on hex digest length."""
    cleaned = normalize_hash(digest)
    if not cleaned or not re.fullmatch(r"[0-9a-f]+", cleaned):
        return ()
    return HEX_LENGTH_CANDIDATES.get(len(cleaned), ())


def compute_text_hashes(
    text: str,
    algorithms: Iterable[str] = SUPPORTED_ALGORITHMS,
    encoding: str = "utf-8",
) -> dict[str, str]:
    """Compute one or more hashes for a text string."""
    payload = text.encode(encoding)
    results: dict[str, str] = {}
    for algo in algorithms:
        hasher = _make_hasher(algo)
        hasher.update(payload)
        results[algo] = hasher.hexdigest()
    return results


def compute_text_hmacs(
    text: str,
    key: str,
    algorithms: Iterable[str] = HMAC_ALGORITHMS,
    encoding: str = "utf-8",
) -> dict[str, str]:
    """Compute keyed HMAC digests for a text string."""
    payload = text.encode(encoding)
    key_bytes = key.encode(encoding)
    results: dict[str, str] = {}
    for algo in algorithms:
        if algo == "CRC32":
            continue
        hasher = _make_hmac_hasher(algo, key_bytes)
        hasher.update(payload)
        results[algo] = hasher.hexdigest()
    return results


def compute_file_hashes(
    path: str | Path,
    algorithms: Iterable[str] = SUPPORTED_ALGORITHMS,
    chunk_size: int = CHUNK_SIZE,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> dict[str, str]:
    """Stream a file once and compute all requested hashes."""
    file_path = Path(path)
    algos = tuple(algorithms)
    if not algos:
        return {}
    hashers = {algo: _make_hasher(algo) for algo in algos}
    return _stream_file_hashers(
        file_path,
        hashers,
        chunk_size=chunk_size,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
    )


def compute_file_hmacs(
    path: str | Path,
    key: str,
    algorithms: Iterable[str] = HMAC_ALGORITHMS,
    chunk_size: int = CHUNK_SIZE,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
    encoding: str = "utf-8",
) -> dict[str, str]:
    """Stream a file once and compute keyed HMAC digests."""
    file_path = Path(path)
    algos = tuple(a for a in algorithms if a != "CRC32")
    if not algos:
        return {}
    key_bytes = key.encode(encoding)
    hashers = {algo: _make_hmac_hasher(algo, key_bytes) for algo in algos}
    return _stream_file_hashers(
        file_path,
        hashers,
        chunk_size=chunk_size,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
    )


def compute_partial_hash(
    path: str | Path,
    sample_bytes: int = 65536,
    cancel_event: threading.Event | None = None,
) -> str:
    """Compute a fast partial BLAKE2b signature from head and tail of a file."""
    file_path = Path(path)
    size = file_path.stat().st_size
    hasher = hashlib.blake2b(digest_size=32)
    hasher.update(size.to_bytes(8, "little", signed=False))

    with file_path.open("rb") as handle:
        if cancel_event is not None and cancel_event.is_set():
            raise CancelledError("Partial hashing cancelled")
        if size <= sample_bytes * 2:
            hasher.update(handle.read())
        else:
            hasher.update(handle.read(sample_bytes))
            handle.seek(size - sample_bytes)
            hasher.update(handle.read(sample_bytes))

    return hasher.hexdigest()


def verify_hash(computed: str, expected: str) -> bool:
    """Case-insensitive constant-time comparison of two normalized hex digests."""
    left = normalize_hash(computed)
    right = normalize_hash(expected)
    return bool(left) and hmac.compare_digest(left, right)


def parse_checksum_file(content: str) -> list[ChecksumEntry]:
    """Parse GNU (`sha256sum`) or BSD (`SHA256 (file) = ...`) checksum lines."""
    entries: list[ChecksumEntry] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        bsd_match = _BSD_CHECKSUM_RE.match(stripped)
        if bsd_match:
            algo_raw, filename, digest = bsd_match.groups()
            entries.append(
                ChecksumEntry(
                    digest=normalize_hash(digest),
                    filename=filename.strip(),
                    algorithm=algo_raw.upper(),
                )
            )
            continue
        gnu_match = _GNU_CHECKSUM_RE.match(stripped)
        if gnu_match:
            digest, filename = gnu_match.groups()
            entries.append(
                ChecksumEntry(
                    digest=normalize_hash(digest),
                    filename=filename.strip(),
                )
            )
    return entries


@dataclass(frozen=True, slots=True)
class ManifestVerificationEntry:
    """Verification outcome for a single checksum manifest entry."""

    filename: str
    algorithm: str
    expected_digest: str
    actual_digest: str | None
    status: str  # "MATCH", "MISMATCH", "MISSING", "UNSAFE_PATH", "ERROR"
    detail: str = ""


def safe_manifest_target(base_dir: str | Path, entry_filename: str) -> Path | None:
    """Resolve a manifest filename strictly inside base_dir, rejecting path traversal."""
    cleaned = entry_filename.strip().replace("\\", "/")
    if not cleaned:
        return None
    # Reject POSIX absolute paths and Windows drive/UNC prefixes regardless of host OS
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return None
    base_resolved = Path(base_dir).resolve()
    candidate = (base_resolved / cleaned).resolve()
    if not candidate.is_relative_to(base_resolved):
        return None
    return candidate


def verify_checksum_manifest(
    base_dir: str | Path,
    manifest_text: str,
    default_algorithm: str = "SHA-256",
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> list[ManifestVerificationEntry]:
    """Verify every file listed in a GNU/BSD checksum manifest against base_dir."""
    entries = parse_checksum_file(manifest_text)
    total = len(entries)
    results: list[ManifestVerificationEntry] = []

    for idx, entry in enumerate(entries, start=1):
        if cancel_event is not None and cancel_event.is_set():
            raise CancelledError("Manifest verification cancelled")

        algo = _BSD_ALGO_ALIASES.get(entry.algorithm or "", "")
        if not algo:
            candidates = infer_algorithms_for_hash(entry.digest)
            if default_algorithm in candidates:
                algo = default_algorithm
            elif candidates:
                algo = candidates[0]
            else:
                algo = default_algorithm

        target = safe_manifest_target(base_dir, entry.filename)
        if target is None:
            results.append(
                ManifestVerificationEntry(
                    filename=entry.filename,
                    algorithm=algo,
                    expected_digest=entry.digest,
                    actual_digest=None,
                    status="UNSAFE_PATH",
                    detail="Rejected path outside target folder",
                )
            )
        elif not target.is_file():
            results.append(
                ManifestVerificationEntry(
                    filename=entry.filename,
                    algorithm=algo,
                    expected_digest=entry.digest,
                    actual_digest=None,
                    status="MISSING",
                    detail="File not found",
                )
            )
        else:
            try:
                actual = compute_file_hashes(
                    target,
                    algorithms=(algo,),
                    cancel_event=cancel_event,
                )[algo]
                matched = verify_hash(actual, entry.digest)
                results.append(
                    ManifestVerificationEntry(
                        filename=entry.filename,
                        algorithm=algo,
                        expected_digest=entry.digest,
                        actual_digest=actual,
                        status="MATCH" if matched else "MISMATCH",
                    )
                )
            except CancelledError:
                raise
            except (OSError, ValueError) as exc:
                results.append(
                    ManifestVerificationEntry(
                        filename=entry.filename,
                        algorithm=algo,
                        expected_digest=entry.digest,
                        actual_digest=None,
                        status="ERROR",
                        detail=str(exc),
                    )
                )

        if progress_callback is not None:
            progress_callback(idx, total)

    return results


def format_size(num_bytes: int) -> str:
    """Format byte counts into human-readable IEC units."""
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    value = float(max(0, num_bytes))
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"
