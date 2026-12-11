"""Core hashing, scanning, identification, i18n, and safe-trash modules."""

from .hasher import (
    HMAC_ALGORITHMS,
    SUPPORTED_ALGORITHMS,
    ManifestVerificationEntry,
    compute_file_hashes,
    compute_file_hmacs,
    compute_partial_hash,
    compute_text_hashes,
    compute_text_hmacs,
    normalize_hash,
    parse_checksum_file,
    safe_manifest_target,
    verify_checksum_manifest,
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
    hash_folder_manifest,
)
from .trash import move_to_trash
from .updater import UpdateInfo, check_for_updates, is_newer_version, parse_version
from .wordlist import WordlistResult, lookup_wordlist

__all__ = [
    "HMAC_ALGORITHMS",
    "SUPPORTED_ALGORITHMS",
    "DuplicateGroup",
    "DuplicateScanResult",
    "FileHashHit",
    "HashMatch",
    "ManifestVerificationEntry",
    "SearchProgress",
    "UpdateInfo",
    "WordlistResult",
    "check_for_updates",
    "compute_file_hashes",
    "compute_file_hmacs",
    "compute_partial_hash",
    "compute_text_hashes",
    "compute_text_hmacs",
    "find_duplicates",
    "find_files_by_hash",
    "hash_folder_manifest",
    "identify_hash",
    "is_newer_version",
    "lookup_wordlist",
    "move_to_trash",
    "normalize_hash",
    "parse_checksum_file",
    "parse_version",
    "safe_manifest_target",
    "verify_checksum_manifest",
    "verify_hash",
]
