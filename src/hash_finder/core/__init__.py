"""Core hashing, scanning, identification, and safe-trash modules."""

from .hasher import (
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_partial_hash,
    compute_text_hashes,
    normalize_hash,
    parse_checksum_file,
    verify_hash,
)
from .identifier import HashMatch, identify_hash
from .scanner import (
    DuplicateGroup,
    DuplicateScanResult,
    FileHashHit,
    SearchProgress,
    find_duplicates,
    find_files_by_hash,
)
from .trash import move_to_trash
from .wordlist import WordlistResult, lookup_wordlist

__all__ = [
    "SUPPORTED_ALGORITHMS",
    "DuplicateGroup",
    "DuplicateScanResult",
    "FileHashHit",
    "HashMatch",
    "SearchProgress",
    "WordlistResult",
    "compute_file_hashes",
    "compute_partial_hash",
    "compute_text_hashes",
    "find_duplicates",
    "find_files_by_hash",
    "identify_hash",
    "lookup_wordlist",
    "move_to_trash",
    "normalize_hash",
    "parse_checksum_file",
    "verify_hash",
]
