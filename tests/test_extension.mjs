import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import { detectLikelyEncodings, transformCodec } from "../browser-extension/lib/codec.js";
import {
  computeBytesDigests,
  computeFileDigests,
  computeTextDigests,
  constantTimeHexEqual,
  matchExpectedDigest,
} from "../browser-extension/lib/hash_algorithms.js";
import { identifyHashString } from "../browser-extension/lib/identifier.js";
import {
  analyzePassword,
  generatePassphrase,
  generatePassword,
} from "../browser-extension/lib/passwords.js";

function nodeDigest(algo, buf) {
  return crypto.createHash(algo).update(buf).digest("hex");
}

test("pure-JS MD5, SHA-1, SHA-256, and CRC32 match Node crypto vectors", async () => {
  for (const sample of ["", "linux", "Linux Hash Finder ✓ 2026!"]) {
    const buf = Buffer.from(sample, "utf8");
    const got = await computeTextDigests(sample);
    assert.equal(got.MD5, nodeDigest("md5", buf));
    assert.equal(got["SHA-1"], nodeDigest("sha1", buf));
    assert.equal(got["SHA-256"], nodeDigest("sha256", buf));
    assert.equal(got["SHA-512"], nodeDigest("sha512", buf));
  }
  const crc = (await computeTextDigests("linux")).CRC32;
  assert.equal(crc, "9211474f");
});

test("multi-chunk File.slice streaming matches full-buffer hashes (> 2 MiB)", async () => {
  const big = new Uint8Array(2 * 1024 * 1024 + 137);
  for (let i = 0; i < big.length; i++) {
    big[i] = (i * 31 + 7) & 0xff;
  }
  const mockFile = {
    name: "big.bin",
    size: big.length,
    slice(start, end) {
      return {
        async arrayBuffer() {
          return big.slice(start, end).buffer;
        },
      };
    },
    async arrayBuffer() {
      return big.buffer;
    },
  };

  let lastProgress = 0;
  const got = await computeFileDigests(mockFile, (done, total) => {
    lastProgress = done / total;
  });
  assert.equal(lastProgress, 1);
  assert.equal(got.MD5, nodeDigest("md5", big));
  assert.equal(got["SHA-1"], nodeDigest("sha1", big));
  assert.equal(got["SHA-256"], nodeDigest("sha256", big));

  const bytesDirect = await computeBytesDigests(big.slice(0, 50));
  assert.equal(bytesDirect["SHA-256"], nodeDigest("sha256", big.slice(0, 50)));
  assert.equal(constantTimeHexEqual("0x9211474f", "9211474F"), true);
  assert.equal(matchExpectedDigest(got, got["SHA-256"]).state, "match");
  assert.equal(matchExpectedDigest(got, "deadbeef").state, "mismatch");
});

test("identifier, codecs, JWT inspector, and passwords work offline", () => {
  const idMatches = identifyHashString(
    "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
  );
  assert.equal(idMatches[0].name, "bcrypt");
  assert.equal(idMatches[0].hashcat, "3200");

  for (const cid of ["base64", "base64_url", "base32", "hex", "binary", "url", "html", "rot13"]) {
    const src = "Linux Hash Finder?a=1&b=<ok> ✓";
    const enc = transformCodec(src, cid, "encode");
    const dec = transformCodec(enc.output, cid, "decode");
    assert.equal(dec.output, src, `round-trip failed for ${cid}`);
  }

  const hdr = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url");
  const pld = Buffer.from('{"sub":"42","exp":1766037000}').toString("base64url");
  const token = `${hdr}.${pld}.sig`;
  assert.ok(detectLikelyEncodings(token).includes("jwt_inspect"));
  const jwt = JSON.parse(transformCodec(token, "jwt_inspect", "decode").output);
  assert.equal(jwt.payload.sub, "42");

  const pw = generatePassword({ length: 24, excludeAmbiguous: true });
  assert.equal(pw.length, 24);
  assert.ok(analyzePassword(pw).entropyBits >= 100);
  assert.equal(analyzePassword("password1234").rating, "Very Weak");
  assert.equal(generatePassphrase({ wordCount: 5, separator: "-" }).split("-").length, 5);
});
