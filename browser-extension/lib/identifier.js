/**
 * Offline hash type & crypt signature identifier (browser port of core/identifier.py).
 */

const PREFIX_PATTERNS = [
  [/^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/, "bcrypt", "High", "3200", "bcrypt", "OpenBSD Blowfish modular crypt format"],
  [/^\$argon2(id|i|d)\$v=\d+\$/, "Argon2", "High", "34000", "argon2", "Memory-hard Argon2 password KDF"],
  [/^\$y\$[./A-Za-z0-9]+\$/, "yescrypt", "High", "-", "yescrypt", "Modern Linux /etc/shadow default KDF"],
  [/^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$/, "sha512crypt", "High", "1800", "sha512crypt", "GNU/Linux /etc/shadow SHA-512 crypt"],
  [/^\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$/, "sha256crypt", "High", "7400", "sha256crypt", "GNU/Linux /etc/shadow SHA-256 crypt"],
  [/^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$/, "md5crypt", "High", "500", "md5crypt", "Legacy FreeBSD/Linux MD5 crypt"],
  [/^sha1\$[a-zA-Z0-9]+\$[0-9a-fA-F]{40}$/, "Django SHA-1", "High", "124", "django", "Salted Django SHA-1 string"],
  [/^pbkdf2_sha256\$\d+\$/, "Django PBKDF2-SHA256", "High", "10000", "django", "Django PBKDF2 HMAC-SHA256"],
  [/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/, "JWT (JSON Web Token)", "High", "16500", "jwt", "Base64URL header.payload.signature token (decode in Encoder tab)"],
];

const HEX_BY_LENGTH = {
  8: [
    ["CRC32", "Medium", "11500", "crc32", "32-bit cyclic redundancy check (non-cryptographic)"],
    ["Adler-32", "Low", "-", "-", "32-bit zlib checksum"],
  ],
  32: [
    ["MD5", "High", "0", "raw-md5", "128-bit digest (RFC 1321)"],
    ["NTLM", "Medium", "1000", "nt", "Windows NT LAN Manager Unicode hash"],
    ["MD4", "Low", "900", "raw-md4", "Legacy 128-bit digest"],
  ],
  40: [
    ["SHA-1", "High", "100", "raw-sha1", "160-bit digest (legacy Git / signatures)"],
    ["RIPEMD-160", "Low", "6000", "ripemd-160", "160-bit cryptographic hash"],
  ],
  56: [
    ["SHA-224", "High", "1300", "raw-sha224", "Truncated SHA-2 224-bit digest"],
    ["SHA3-224", "Medium", "17300", "-", "Keccak SHA-3 224-bit digest"],
  ],
  64: [
    ["SHA-256", "High", "1400", "raw-sha256", "Standard 256-bit digest (Linux ISOs, SHA256SUMS)"],
    ["BLAKE2s-256", "Medium", "31000", "blake2", "Fast 256-bit BLAKE2s digest"],
    ["SHA3-256", "Medium", "17400", "raw-sha3", "Keccak SHA-3 256-bit digest"],
  ],
  96: [
    ["SHA-384", "High", "10800", "raw-sha384", "Truncated SHA-2 384-bit digest"],
    ["SHA3-384", "Low", "17500", "-", "Keccak SHA-3 384-bit digest"],
  ],
  128: [
    ["SHA-512", "High", "1700", "raw-sha512", "512-bit SHA-2 digest (Debian/Ubuntu/Kali ISOs)"],
    ["BLAKE2b-512", "Medium", "600", "raw-blake2", "64-bit optimized BLAKE2b digest"],
    ["SHA3-512", "Medium", "17600", "-", "Keccak SHA-3 512-bit digest"],
    ["Whirlpool", "Low", "6100", "whirlpool", "512-bit ISO/IEC digest"],
  ],
};

export function identifyHashString(raw) {
  const s = String(raw || "").trim();
  if (!s) return [];

  const matches = [];
  for (const [regex, name, confidence, hashcat, john, desc] of PREFIX_PATTERNS) {
    if (regex.test(s)) {
      matches.push({ name, confidence, hashcat, john, desc });
    }
  }
  if (matches.length > 0) return matches;

  let hex = s.toLowerCase();
  if (hex.startsWith("0x")) hex = hex.slice(2);
  if (/^[0-9a-f]+$/.test(hex) && HEX_BY_LENGTH[hex.length]) {
    for (const [name, confidence, hashcat, john, desc] of HEX_BY_LENGTH[hex.length]) {
      matches.push({ name, confidence, hashcat, john, desc });
    }
  }
  return matches;
}
