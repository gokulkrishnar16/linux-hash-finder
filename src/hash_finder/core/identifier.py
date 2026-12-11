"""Identify hash algorithms from hash strings using pattern & structural rules."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HashMatch:
    """Represents a candidate algorithm match for a given hash string."""

    name: str
    confidence: str  # "High", "Medium", "Low"
    description: str
    hashcat_mode: str | None = None
    john_format: str | None = None


@dataclass(frozen=True, slots=True)
class _HashRule:
    pattern: re.Pattern[str]
    matches: tuple[HashMatch, ...]


_RULES: tuple[_HashRule, ...] = (
    # Structured modular crypt / KDF formats (High confidence)
    _HashRule(
        re.compile(r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$"),
        (
            HashMatch(
                "bcrypt",
                "High",
                "OpenBSD Blowfish modular crypt format ($2a/$2b/$2y)",
                "3200",
                "bcrypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$"),
        (
            HashMatch(
                "Argon2",
                "High",
                "Modern memory-hard password KDF (Argon2id / Argon2i / Argon2d)",
                "34000",
                "argon2",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$"),
        (
            HashMatch(
                "yescrypt",
                "High",
                "Default /etc/shadow password hash on modern Debian, Ubuntu, Fedora, and Arch",
                None,
                "yescrypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"),
        (
            HashMatch(
                "sha512crypt ($6$)",
                "High",
                "Linux /etc/shadow SHA-512 crypt",
                "1800",
                "sha512crypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$"),
        (
            HashMatch(
                "sha256crypt ($5$)",
                "High",
                "Linux /etc/shadow SHA-256 crypt",
                "7400",
                "sha256crypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"),
        (
            HashMatch(
                "md5crypt ($1$)",
                "High",
                "Legacy Unix MD5 crypt format",
                "500",
                "md5crypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"),
        (
            HashMatch(
                "Apache APR1 MD5",
                "High",
                "Apache .htpasswd MD5 format",
                "1600",
                "md5crypt",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]{43,44}$"),
        (
            HashMatch(
                "Django PBKDF2-SHA256",
                "High",
                "Django default PBKDF2 HMAC-SHA256 password hash",
                "10000",
                "django",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\*[0-9A-Fa-f]{40}$"),
        (
            HashMatch(
                "MySQL 4.1+ (SHA1(SHA1(pass)))",
                "High",
                "Double-SHA1 MySQL authentication hash prefixed with '*'",
                "300",
                "mysql-sha1",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\{SSHA\}[A-Za-z0-9+/=]{28,}$"),
        (
            HashMatch(
                "LDAP SSHA (Salted SHA-1)",
                "High",
                "OpenLDAP Base64-encoded salted SHA-1 hash",
                "111",
                "ssha",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^\{SHA\}[A-Za-z0-9+/=]{27,28}$"),
        (
            HashMatch(
                "LDAP SHA-1",
                "High",
                "Base64-encoded SHA-1 hash with {SHA} prefix",
                "101",
                "raw-sha1",
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^sha256:[0-9a-fA-F]{64}$"),
        (
            HashMatch(
                "OCI / Docker SHA-256 Digest",
                "High",
                "Prefixed SHA-256 digest used in OCI/Docker manifests",
                "1400",
                "raw-sha256",
            ),
        ),
    ),
    # Base64 encoded fixed-length hashes
    _HashRule(
        re.compile(r"^[A-Za-z0-9+/]{22}==$"),
        (
            HashMatch(
                "Base64 MD5 (128-bit)",
                "Medium",
                "Base64-encoded 16-byte digest (commonly MD5 or Content-MD5)",
                None,
                None,
            ),
        ),
    ),
    _HashRule(
        re.compile(r"^[A-Za-z0-9+/]{43}=$"),
        (
            HashMatch(
                "Base64 SHA-256 (256-bit)",
                "Medium",
                "Base64-encoded 32-byte digest (SHA-256 / SRI)",
                None,
                None,
            ),
        ),
    ),
    # Hexadecimal digests by exact length
    _HashRule(
        re.compile(r"^(?:0x)?[0-9a-fA-F]{8}$"),
        (
            HashMatch("CRC32 / Adler-32", "Medium", "32-bit checksum (8 hex chars)", "11500", "crc32"),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{16}$"),
        (
            HashMatch("MySQL 3.x (Old)", "Low", "Legacy 64-bit MySQL323 password hash", "200", "mysql"),
            HashMatch("xxHash64 / SipHash", "Low", "64-bit non-cryptographic hash", None, None),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{32}$"),
        (
            HashMatch("MD5", "High", "128-bit cryptographic digest (32 hex chars)", "0", "raw-md5"),
            HashMatch("NTLM", "Medium", "Windows NT LAN Manager MD4(UTF-16LE) hash", "1000", "nt"),
            HashMatch("MD4", "Low", "Legacy 128-bit MD4 digest", "900", "raw-md4"),
            HashMatch("LM", "Low", "Legacy LAN Manager hash", "3000", "lm"),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{40}$"),
        (
            HashMatch("SHA-1", "High", "160-bit cryptographic digest (40 hex chars)", "100", "raw-sha1"),
            HashMatch("RIPEMD-160", "Low", "160-bit RIPEMD digest (used in Bitcoin/PGP)", "6000", "ripemd-160"),
            HashMatch("MySQL5 (double SHA-1)", "Low", "40-hex MySQL5 digest without '*' prefix", "300", "mysql-sha1"),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{56}$"),
        (
            HashMatch("SHA-224", "High", "224-bit SHA-2 digest (56 hex chars)", "1300", "raw-sha224"),
            HashMatch("SHA3-224", "Medium", "224-bit Keccak/SHA-3 digest", "17300", "raw-sha3"),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{64}$"),
        (
            HashMatch("SHA-256", "High", "256-bit SHA-2 digest (standard Linux ISO/package checksum)", "1400", "raw-sha256"),
            HashMatch("SHA3-256", "Medium", "256-bit NIST SHA-3 digest", "17400", "raw-sha3"),
            HashMatch("BLAKE2s-256", "Medium", "256-bit BLAKE2s digest", None, None),
            HashMatch("GOST R 34.11-94", "Low", "256-bit GOST hash", "6900", "gost"),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{96}$"),
        (
            HashMatch("SHA-384", "High", "384-bit SHA-2 digest (96 hex chars)", "10800", "raw-sha384"),
            HashMatch("SHA3-384", "Medium", "384-bit NIST SHA-3 digest", "17500", None),
        ),
    ),
    _HashRule(
        re.compile(r"^[0-9a-fA-F]{128}$"),
        (
            HashMatch("SHA-512", "High", "512-bit SHA-2 digest (128 hex chars)", "1700", "raw-sha512"),
            HashMatch("SHA3-512", "Medium", "512-bit NIST SHA-3 digest", "17600", "raw-sha3"),
            HashMatch("BLAKE2b-512", "Medium", "512-bit BLAKE2b digest (b2sum default)", "600", "raw-blake2"),
            HashMatch("Whirlpool", "Low", "512-bit Whirlpool digest", "6100", "whirlpool"),
        ),
    ),
)


def identify_hash(raw_hash: str) -> list[HashMatch]:
    """Return possible hash algorithms matching the given hash string."""
    candidate = raw_hash.strip()
    if not candidate:
        return []

    matches: list[HashMatch] = []
    for rule in _RULES:
        if rule.pattern.match(candidate):
            matches.extend(rule.matches)
    return matches
