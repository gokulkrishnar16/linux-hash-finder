/**
 * Incremental cryptographic & checksum hashing engine (100% offline, pure JS + File.slice streaming).
 * Computes MD5, SHA-1, SHA-256, and CRC32 in streaming chunks without loading huge files into RAM.
 */

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

class Crc32Hasher {
  constructor() {
    this.crc = 0xffffffff;
  }
  update(bytes) {
    let c = this.crc;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    this.crc = c;
  }
  hex() {
    return ((this.crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
  }
}

const MD5_SHIFTS = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = (() => {
  const k = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  }
  return k;
})();

function rotl(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rotr(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

class Md5Hasher {
  constructor() {
    this.a0 = 0x67452301;
    this.b0 = 0xefcdab89;
    this.c0 = 0x98badcfe;
    this.d0 = 0x10325476;
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
  }

  _compress(block, offset) {
    const M = new Uint32Array(16);
    for (let i = 0; i < 16; i++) {
      const idx = offset + i * 4;
      M[i] =
        block[idx] |
        (block[idx + 1] << 8) |
        (block[idx + 2] << 16) |
        (block[idx + 3] << 24);
    }
    let A = this.a0;
    let B = this.b0;
    let C = this.c0;
    let D = this.d0;
    for (let i = 0; i < 64; i++) {
      let F;
      let g;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      const sum = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + rotl(sum, MD5_SHIFTS[i])) >>> 0;
    }
    this.a0 = (this.a0 + A) >>> 0;
    this.b0 = (this.b0 + B) >>> 0;
    this.c0 = (this.c0 + C) >>> 0;
    this.d0 = (this.d0 + D) >>> 0;
  }

  update(bytes) {
    this.totalBytes += bytes.length;
    let pos = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, bytes.length);
      this.buf.set(bytes.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) {
        this._compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (pos + 64 <= bytes.length) {
      this._compress(bytes, pos);
      pos += 64;
    }
    if (pos < bytes.length) {
      this.buf.set(bytes.subarray(pos), 0);
      this.bufLen = bytes.length - pos;
    }
  }

  hex() {
    const padBuf = new Uint8Array(this.bufLen < 56 ? 64 : 128);
    padBuf.set(this.buf.subarray(0, this.bufLen), 0);
    padBuf[this.bufLen] = 0x80;
    const bitLen = BigInt(this.totalBytes) * 8n;
    const view = new DataView(padBuf.buffer);
    view.setUint32(padBuf.length - 8, Number(bitLen & 0xffffffffn), true);
    view.setUint32(padBuf.length - 4, Number((bitLen >> 32n) & 0xffffffffn), true);
    for (let i = 0; i < padBuf.length; i += 64) {
      this._compress(padBuf, i);
    }
    const out = new Uint8Array(16);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, this.a0, true);
    dv.setUint32(4, this.b0, true);
    dv.setUint32(8, this.c0, true);
    dv.setUint32(12, this.d0, true);
    return Array.from(out, (b) => b.toString(16).padStart(2, "0")).join("");
  }
}

class Sha1Hasher {
  constructor() {
    this.h0 = 0x67452301;
    this.h1 = 0xefcdab89;
    this.h2 = 0x98badcfe;
    this.h3 = 0x10325476;
    this.h4 = 0xc3d2e1f0;
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
    this.W = new Uint32Array(80);
  }

  _compress(block, offset) {
    const W = this.W;
    for (let i = 0; i < 16; i++) {
      const idx = offset + i * 4;
      W[i] =
        ((block[idx] << 24) |
          (block[idx + 1] << 16) |
          (block[idx + 2] << 8) |
          block[idx + 3]) >>>
        0;
    }
    for (let i = 16; i < 80; i++) {
      W[i] = rotl(W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16], 1);
    }
    let a = this.h0;
    let b = this.h1;
    let c = this.h2;
    let d = this.h3;
    let e = this.h4;
    for (let i = 0; i < 80; i++) {
      let f;
      let k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotl(a, 5) + f + e + k + W[i]) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30);
      b = a;
      a = temp;
    }
    this.h0 = (this.h0 + a) >>> 0;
    this.h1 = (this.h1 + b) >>> 0;
    this.h2 = (this.h2 + c) >>> 0;
    this.h3 = (this.h3 + d) >>> 0;
    this.h4 = (this.h4 + e) >>> 0;
  }

  update(bytes) {
    this.totalBytes += bytes.length;
    let pos = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, bytes.length);
      this.buf.set(bytes.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) {
        this._compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (pos + 64 <= bytes.length) {
      this._compress(bytes, pos);
      pos += 64;
    }
    if (pos < bytes.length) {
      this.buf.set(bytes.subarray(pos), 0);
      this.bufLen = bytes.length - pos;
    }
  }

  hex() {
    const padBuf = new Uint8Array(this.bufLen < 56 ? 64 : 128);
    padBuf.set(this.buf.subarray(0, this.bufLen), 0);
    padBuf[this.bufLen] = 0x80;
    const bitLen = BigInt(this.totalBytes) * 8n;
    const view = new DataView(padBuf.buffer);
    view.setUint32(padBuf.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    view.setUint32(padBuf.length - 4, Number(bitLen & 0xffffffffn), false);
    for (let i = 0; i < padBuf.length; i += 64) {
      this._compress(padBuf, i);
    }
    return [this.h0, this.h1, this.h2, this.h3, this.h4]
      .map((v) => v.toString(16).padStart(8, "0"))
      .join("");
  }
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

class Sha256Hasher {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
    this.W = new Uint32Array(64);
  }

  _compress(block, offset) {
    const W = this.W;
    for (let i = 0; i < 16; i++) {
      const idx = offset + i * 4;
      W[i] =
        ((block[idx] << 24) |
          (block[idx + 1] << 16) |
          (block[idx + 2] << 8) |
          block[idx + 3]) >>>
        0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = this.h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }

  update(bytes) {
    this.totalBytes += bytes.length;
    let pos = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, bytes.length);
      this.buf.set(bytes.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) {
        this._compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (pos + 64 <= bytes.length) {
      this._compress(bytes, pos);
      pos += 64;
    }
    if (pos < bytes.length) {
      this.buf.set(bytes.subarray(pos), 0);
      this.bufLen = bytes.length - pos;
    }
  }

  hex() {
    const padBuf = new Uint8Array(this.bufLen < 56 ? 64 : 128);
    padBuf.set(this.buf.subarray(0, this.bufLen), 0);
    padBuf[this.bufLen] = 0x80;
    const bitLen = BigInt(this.totalBytes) * 8n;
    const view = new DataView(padBuf.buffer);
    view.setUint32(padBuf.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    view.setUint32(padBuf.length - 4, Number(bitLen & 0xffffffffn), false);
    for (let i = 0; i < padBuf.length; i += 64) {
      this._compress(padBuf, i);
    }
    return Array.from(this.h, (v) => v.toString(16).padStart(8, "0")).join("");
  }
}

export function normalizeHexDigest(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^0x/, "")
    .replace(/[^0-9a-f]/g, "");
}

export function constantTimeHexEqual(a, b) {
  const na = normalizeHexDigest(a);
  const nb = normalizeHexDigest(b);
  if (!na || na.length !== nb.length) return false;
  let diff = 0;
  for (let i = 0; i < na.length; i++) {
    diff |= na.charCodeAt(i) ^ nb.charCodeAt(i);
  }
  return diff === 0;
}

export function matchExpectedDigest(digests, expectedRaw) {
  const expected = normalizeHexDigest(expectedRaw);
  if (!expected) return { state: "idle", matched: [] };
  const matched = [];
  for (const [algo, digest] of Object.entries(digests)) {
    if (constantTimeHexEqual(digest, expected)) {
      matched.push(algo);
    }
  }
  return { state: matched.length > 0 ? "match" : "mismatch", matched };
}

export async function computeBytesDigests(bytes) {
  const md5 = new Md5Hasher();
  const sha1 = new Sha1Hasher();
  const sha256 = new Sha256Hasher();
  const crc = new Crc32Hasher();
  md5.update(bytes);
  sha1.update(bytes);
  sha256.update(bytes);
  crc.update(bytes);

  const out = {
    "MD5": md5.hex(),
    "SHA-1": sha1.hex(),
    "SHA-256": sha256.hex(),
    "CRC32": crc.hex(),
  };

  if (globalThis.crypto && globalThis.crypto.subtle && bytes.byteLength <= 128 * 1024 * 1024) {
    const buf = await globalThis.crypto.subtle.digest("SHA-512", bytes);
    out["SHA-512"] = Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return out;
}

export async function computeTextDigests(text) {
  const encoder = new TextEncoder();
  return computeBytesDigests(encoder.encode(text));
}

export async function computeFileDigests(file, onProgress = null, signal = null) {
  const chunkSize = 1024 * 1024; // 1 MiB streaming slices
  const md5 = new Md5Hasher();
  const sha1 = new Sha1Hasher();
  const sha256 = new Sha256Hasher();
  const crc = new Crc32Hasher();

  let offset = 0;
  const total = file.size;
  while (offset < total) {
    if (signal && signal.aborted) {
      throw new Error("Hashing cancelled");
    }
    const end = Math.min(total, offset + chunkSize);
    const sliceBuf = await file.slice(offset, end).arrayBuffer();
    const chunk = new Uint8Array(sliceBuf);
    md5.update(chunk);
    sha1.update(chunk);
    sha256.update(chunk);
    crc.update(chunk);
    offset = end;
    if (onProgress) onProgress(offset, total);
  }

  const out = {
    "MD5": md5.hex(),
    "SHA-1": sha1.hex(),
    "SHA-256": sha256.hex(),
    "CRC32": crc.hex(),
  };

  if (globalThis.crypto && globalThis.crypto.subtle && total <= 128 * 1024 * 1024) {
    const fullBuf = await file.arrayBuffer();
    const sha512Buf = await globalThis.crypto.subtle.digest("SHA-512", fullBuf);
    out["SHA-512"] = Array.from(new Uint8Array(sha512Buf), (b) =>
      b.toString(16).padStart(2, "0")
    ).join("");
  } else {
    out["SHA-512"] = "(skipped > 128 MiB in browser)";
  }
  return out;
}

export function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let val = n;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  return u === 0 ? `${val} B` : `${val.toFixed(2)} ${units[u]}`;
}
