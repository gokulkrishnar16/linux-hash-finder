/**
 * Offline Encoder / Decoder & JWT Inspector (100% browser-local, UTF-8 safe).
 */

const BASE32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const MORSE_TABLE = {
  A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
  I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
  Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
  Y: "-.--", Z: "--..",
  "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
  "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
  ".": ".-.-.-", ",": "--..--", "?": "..--..", "/": "-..-.", "-": "-....-", "@": ".--.-.",
};
const MORSE_REV = Object.fromEntries(Object.entries(MORSE_TABLE).map(([k, v]) => [v, k]));

export const EXTENSION_CODECS = [
  { id: "base64", label: "Base64 (Standard)", canEncode: true },
  { id: "base64_url", label: "Base64 (URL-Safe)", canEncode: true },
  { id: "base32", label: "Base32 (RFC 4648)", canEncode: true },
  { id: "hex", label: "Hex (Base16)", canEncode: true },
  { id: "binary", label: "Binary (8-bit)", canEncode: true },
  { id: "url", label: "URL Percent (%XX)", canEncode: true },
  { id: "html", label: "HTML Entities", canEncode: true },
  { id: "rot13", label: "ROT13", canEncode: true },
  { id: "morse", label: "Morse Code", canEncode: true },
  { id: "json_format", label: "JSON Pretty / Minify", canEncode: true },
  { id: "epoch", label: "Unix Epoch Timestamp", canEncode: true },
  { id: "jwt_inspect", label: "JWT Decoder (Offline)", canEncode: false },
];

function bytesToBinaryString(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return bin;
}

function binaryStringToBytes(bin) {
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function b64EncodeBytes(bytes) {
  return btoa(bytesToBinaryString(bytes));
}

function b64DecodeToBytes(input, urlSafe = false) {
  let compact = String(input).replace(/\s+/g, "");
  if (urlSafe) {
    compact = compact.replace(/-/g, "+").replace(/_/g, "/");
  }
  const rem = compact.length % 4;
  if (rem === 1) throw new Error("Invalid Base64 length.");
  if (rem > 0) compact += "=".repeat(4 - rem);
  try {
    return binaryStringToBytes(atob(compact));
  } catch {
    throw new Error("Invalid Base64 input.");
  }
}

function base32EncodeBytes(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHA[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHA[(value << (5 - bits)) & 31];
  }
  while (out.length % 8 !== 0) out += "=";
  return out;
}

function base32DecodeToBytes(input) {
  const clean = String(input).replace(/\s+/g, "").replace(/=+$/, "").toUpperCase();
  if (!/^[A-Z2-7]*$/.test(clean)) throw new Error("Invalid Base32 input.");
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    value = (value << 5) | BASE32_ALPHA.indexOf(clean[i]);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function decodeUtf8OrHexPreview(bytes) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text, isBinary: false };
  } catch {
    const hex = Array.from(bytes.slice(0, 512), (b) => b.toString(16).padStart(2, "0")).join(" ");
    const suffix = bytes.length > 512 ? ` ... (${bytes.length} bytes total)` : "";
    return { text: `[Binary payload: ${bytes.length} bytes]\n${hex}${suffix}`, isBinary: true };
  }
}

function inspectJwt(token) {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new Error("JWT must have 3 dot-separated parts: header.payload.signature");
  }
  const parsePart = (seg, name) => {
    try {
      const bytes = b64DecodeToBytes(seg, true);
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      throw new Error(`Invalid JWT ${name}.`);
    }
  };
  const header = parsePart(parts[0], "header");
  const payload = parsePart(parts[1], "payload");
  const timestamps = {};
  if (payload && typeof payload === "object") {
    for (const key of ["iat", "nbf", "exp", "auth_time"]) {
      if (typeof payload[key] === "number") {
        timestamps[key] = new Date(payload[key] * 1000).toISOString();
      }
    }
  }
  const report = {
    warning: "Offline decode only - signature NOT verified.",
    header,
    payload,
    signature_b64url: parts[2],
  };
  if (Object.keys(timestamps).length > 0) report.timestamps_utc = timestamps;
  return JSON.stringify(report, null, 2);
}

export function transformCodec(text, codecId, direction = "encode") {
  if (!text) return { output: "", isBinary: false, byteLength: 0 };
  const enc = new TextEncoder();

  if (codecId === "jwt_inspect") {
    if (direction === "encode") throw new Error("JWT Decoder only supports decoding/inspection.");
    const output = inspectJwt(text);
    return { output, isBinary: false, byteLength: enc.encode(output).length };
  }

  if (["base64", "base64_url", "base32", "hex", "binary"].includes(codecId)) {
    if (direction === "encode") {
      const bytes = enc.encode(text);
      let output;
      if (codecId === "base64") output = b64EncodeBytes(bytes);
      else if (codecId === "base64_url")
        output = b64EncodeBytes(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      else if (codecId === "base32") output = base32EncodeBytes(bytes);
      else if (codecId === "hex") output = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      else output = Array.from(bytes, (b) => b.toString(2).padStart(8, "0")).join(" ");
      return { output, isBinary: false, byteLength: output.length };
    }
    let decoded;
    if (codecId === "base64") decoded = b64DecodeToBytes(text, false);
    else if (codecId === "base64_url") decoded = b64DecodeToBytes(text, true);
    else if (codecId === "base32") decoded = base32DecodeToBytes(text);
    else if (codecId === "hex") {
      const clean = text.replace(/(?:0x|\\x)/gi, "").replace(/[\s:,-]+/g, "");
      if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
        throw new Error("Invalid Hex input.");
      }
      decoded = new Uint8Array(clean.length / 2);
      for (let i = 0; i < clean.length; i += 2) {
        decoded[i / 2] = parseInt(clean.slice(i, i + 2), 16);
      }
    } else {
      const bits = text.replace(/\s+/g, "");
      if (!/^[01]+$/.test(bits) || bits.length % 8 !== 0) {
        throw new Error("Binary input must contain 8-bit groups.");
      }
      decoded = new Uint8Array(bits.length / 8);
      for (let i = 0; i < bits.length; i += 8) {
        decoded[i / 8] = parseInt(bits.slice(i, i + 8), 2);
      }
    }
    const { text: outText, isBinary } = decodeUtf8OrHexPreview(decoded);
    return { output: outText, isBinary, byteLength: decoded.length };
  }

  let output = "";
  if (codecId === "url") {
    try {
      output =
        direction === "encode"
          ? encodeURIComponent(text)
          : decodeURIComponent(text.replace(/\+/g, " "));
    } catch {
      throw new Error("Malformed URL percent sequence.");
    }
  } else if (codecId === "html") {
    if (direction === "encode") {
      output = text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    } else {
      output = text
        .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
        .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
        .replace(/&(amp|lt|gt|quot|#39|apos);/g, (m) => ({
          "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&apos;": "'"
        }[m] || m));
    }
  } else if (codecId === "rot13") {
    output = text.replace(/[A-Za-z]/g, (c) => {
      const base = c <= "Z" ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
    });
  } else if (codecId === "morse") {
    if (direction === "encode") {
      output = text
        .toUpperCase()
        .trim()
        .split(/\s+/)
        .map((w) => Array.from(w, (ch) => MORSE_TABLE[ch] || `[${ch}]`).join(" "))
        .join(" / ");
    } else {
      output = text
        .trim()
        .split(/\s*\/\s*|\s{3,}/)
        .filter(Boolean)
        .map((w) =>
          w
            .split(/\s+/)
            .map((sym) => {
              if (!MORSE_REV[sym]) throw new Error(`Unknown Morse symbol: ${sym}`);
              return MORSE_REV[sym];
            })
            .join("")
        )
        .join(" ");
    }
  } else if (codecId === "json_format") {
    const parsed = JSON.parse(text);
    output = direction === "encode" ? JSON.stringify(parsed, null, 2) : JSON.stringify(parsed);
  } else if (codecId === "epoch") {
    const raw = text.trim();
    if (direction === "encode") {
      const d = raw.toLowerCase() === "now" ? new Date() : new Date(raw);
      if (Number.isNaN(d.getTime())) throw new Error("Enter ISO date (e.g. 2026-12-26T10:00:00Z) or 'now'.");
      output = `Seconds      : ${Math.floor(d.getTime() / 1000)}\nMilliseconds : ${d.getTime()}\nUTC          : ${d.toISOString()}`;
    } else {
      let num = Number(raw);
      if (!Number.isFinite(num)) throw new Error("Enter numeric Unix timestamp.");
      let unit = "seconds";
      if (Math.abs(num) >= 1e16) {
        num /= 1e9;
        unit = "nanoseconds";
      } else if (Math.abs(num) >= 1e13) {
        num /= 1e6;
        unit = "microseconds";
      } else if (Math.abs(num) >= 1e11) {
        num /= 1e3;
        unit = "milliseconds";
      }
      const d = new Date(num * 1000);
      if (Number.isNaN(d.getTime())) throw new Error("Timestamp out of range.");
      output = `Unit detected : ${unit}\nUTC           : ${d.toISOString()}\nLocal         : ${d.toLocaleString()}`;
    }
  } else {
    throw new Error(`Unsupported codec: ${codecId}`);
  }
  return { output, isBinary: false, byteLength: enc.encode(output).length };
}

export function detectLikelyEncodings(text) {
  const s = String(text || "").trim();
  if (!s) return [];
  const hints = [];
  if (s.startsWith("eyJ") && s.split(".").length === 3) {
    try {
      inspectJwt(s);
      hints.push("jwt_inspect");
    } catch {}
  }
  if (/^-?\d{9,16}(?:\.\d+)?$/.test(s)) hints.push("epoch");
  const compact = s.replace(/\s+/g, "");
  if (compact.length >= 8 && compact.length % 8 === 0 && /^[01]+$/.test(compact)) hints.push("binary");
  const cleanHex = s.replace(/(?:0x|\\x)/gi, "").replace(/[\s:,-]+/g, "");
  if (cleanHex.length >= 4 && cleanHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleanHex)) hints.push("hex");
  if (/%[0-9a-fA-F]{2}/.test(s)) hints.push("url");
  if (compact.length >= 4) {
    try {
      b64DecodeToBytes(compact, false);
      hints.push("base64");
    } catch {
      if (compact.includes("-") || compact.includes("_")) {
        try {
          b64DecodeToBytes(compact, true);
          hints.push("base64_url");
        } catch {}
      }
    }
  }
  return hints;
}
