"""Local wordlist lookup for common unsalted hash algorithms."""

from __future__ import annotations

import hashlib
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .hasher import CancelledError, _make_hasher, infer_algorithms_for_hash, normalize_hash

WORDLIST_ALGORITHMS: tuple[str, ...] = (
    "Auto",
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
    "NTLM",
)


@dataclass(frozen=True, slots=True)
class WordlistResult:
    """Result from a wordlist lookup."""

    found: bool
    algorithm: str
    target_digest: str
    plaintext: str | None = None
    attempts: int = 0


def _md4_digest(data: bytes) -> bytes:
    """Pure-Python RFC 1320 MD4 fallback when OpenSSL disables legacy MD4."""
    try:
        return hashlib.new("md4", data).digest()
    except ValueError:
        pass

    msg = bytearray(data)
    orig_len_bits = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack("<Q", orig_len_bits))

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    def left_rotate(x: int, n: int) -> int:
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    for offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[offset : offset + 64])
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for idx, shift in zip(range(16), (3, 7, 11, 19) * 4):
            if idx % 4 == 0:
                a = left_rotate(a + ((b & c) | (~b & d)) + x[idx], shift)
            elif idx % 4 == 1:
                d = left_rotate(d + ((a & b) | (~a & c)) + x[idx], shift)
            elif idx % 4 == 2:
                c = left_rotate(c + ((d & a) | (~d & b)) + x[idx], shift)
            else:
                b = left_rotate(b + ((c & d) | (~c & a)) + x[idx], shift)

        # Round 2
        order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        for pos, (idx, shift) in enumerate(zip(order2, (3, 5, 9, 13) * 4)):
            if pos % 4 == 0:
                a = left_rotate(a + ((b & c) | (b & d) | (c & d)) + x[idx] + 0x5A827999, shift)
            elif pos % 4 == 1:
                d = left_rotate(d + ((a & b) | (a & c) | (b & c)) + x[idx] + 0x5A827999, shift)
            elif pos % 4 == 2:
                c = left_rotate(c + ((d & a) | (d & b) | (a & b)) + x[idx] + 0x5A827999, shift)
            else:
                b = left_rotate(b + ((c & d) | (c & a) | (d & a)) + x[idx] + 0x5A827999, shift)

        # Round 3
        order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for pos, (idx, shift) in enumerate(zip(order3, (3, 9, 11, 15) * 4)):
            if pos % 4 == 0:
                a = left_rotate(a + (b ^ c ^ d) + x[idx] + 0x6ED9EBA1, shift)
            elif pos % 4 == 1:
                d = left_rotate(d + (a ^ b ^ c) + x[idx] + 0x6ED9EBA1, shift)
            elif pos % 4 == 2:
                c = left_rotate(c + (d ^ a ^ b) + x[idx] + 0x6ED9EBA1, shift)
            else:
                b = left_rotate(b + (c ^ d ^ a) + x[idx] + 0x6ED9EBA1, shift)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def _hash_candidate(word: str, algorithm: str) -> str:
    if algorithm == "NTLM":
        return _md4_digest(word.encode("utf-16le")).hex()
    hasher = _make_hasher(algorithm)
    hasher.update(word.encode("utf-8", errors="ignore"))
    return hasher.hexdigest()


def lookup_wordlist(
    target_hash: str,
    wordlist_path: str | Path,
    algorithm: str = "Auto",
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int], None] | None = None,
) -> WordlistResult:
    """Test each line in a local wordlist file against a target hash."""
    cleaned = normalize_hash(target_hash)
    if not cleaned:
        raise ValueError("Target hash cannot be empty.")

    path = Path(wordlist_path)
    if not path.is_file():
        raise FileNotFoundError(f"Wordlist file not found: {path}")

    if algorithm == "Auto":
        candidates = list(infer_algorithms_for_hash(cleaned))
        if len(cleaned) == 32 and "NTLM" not in candidates:
            candidates.append("NTLM")
        if not candidates:
            raise ValueError("Could not auto-detect algorithm from target hash length.")
    else:
        candidates = [algorithm]

    attempts = 0
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if cancel_event is not None and cancel_event.is_set():
                raise CancelledError("Wordlist lookup cancelled")

            word = line.rstrip("\r\n")
            if not word:
                continue
            attempts += 1

            for algo in candidates:
                if _hash_candidate(word, algo) == cleaned:
                    return WordlistResult(
                        found=True,
                        algorithm=algo,
                        target_digest=cleaned,
                        plaintext=word,
                        attempts=attempts,
                    )

            if progress_callback is not None and attempts % 10000 == 0:
                progress_callback(attempts)

    return WordlistResult(
        found=False,
        algorithm=", ".join(candidates),
        target_digest=cleaned,
        plaintext=None,
        attempts=attempts,
    )
