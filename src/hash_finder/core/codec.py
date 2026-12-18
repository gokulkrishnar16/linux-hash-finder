"""Offline local encoder, decoder, and data format inspector (100% Python stdlib)."""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
import re
import urllib.parse
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_GZIP_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MiB decompression cap (gzip-bomb protection)


@dataclass(frozen=True, slots=True)
class CodecSpec:
    """Metadata describing an encoding/decoding format."""

    codec_id: str
    label: str
    supports_encode: bool = True
    supports_decode: bool = True
    supports_bytes: bool = False


@dataclass(frozen=True, slots=True)
class CodecResult:
    """Normalized conversion result for GUI and CLI consumption."""

    codec_id: str
    direction: str
    output_text: str
    raw_bytes: bytes
    is_binary: bool = False


SUPPORTED_CODECS: tuple[CodecSpec, ...] = (
    CodecSpec("base64", "Base64 (Standard)", True, True, True),
    CodecSpec("base64_url", "Base64 (URL-Safe)", True, True, True),
    CodecSpec("base32", "Base32 (RFC 4648)", True, True, True),
    CodecSpec("base85", "Base85 (RFC 1924)", True, True, True),
    CodecSpec("ascii85", "Ascii85", True, True, True),
    CodecSpec("hex", "Hex (Base16)", True, True, True),
    CodecSpec("binary", "Binary (8-bit)", True, True, True),
    CodecSpec("decimal", "ASCII Decimal", True, True, True),
    CodecSpec("url", "URL Percent (%XX)", True, True, False),
    CodecSpec("html", "HTML Entities", True, True, False),
    CodecSpec("unicode_escape", "Unicode Escape (\\uXXXX)", True, True, False),
    CodecSpec("gzip_base64", "Gzip + Base64", True, True, True),
    CodecSpec("rot13", "ROT13", True, True, False),
    CodecSpec("morse", "Morse Code", True, True, False),
    CodecSpec("json_format", "JSON Pretty / Minify", True, True, False),
    CodecSpec("epoch", "Unix Epoch Timestamp", True, True, False),
    CodecSpec("jwt_inspect", "JWT Decoder (Offline)", False, True, False),
)

_CODEC_MAP: dict[str, CodecSpec] = {spec.codec_id: spec for spec in SUPPORTED_CODECS}

_MORSE_TABLE: dict[str, str] = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}
_MORSE_REVERSE: dict[str, str] = {v: k for k, v in _MORSE_TABLE.items()}

_HEX_PREFIX_RE = re.compile(r"(?:0x|\\x)", re.IGNORECASE)
_EPOCH_RE = re.compile(r"^-?\d{9,16}(?:\.\d+)?$")


def get_codec_spec(codec_id: str) -> CodecSpec:
    spec = _CODEC_MAP.get(codec_id)
    if spec is None:
        raise ValueError(f"Unsupported codec: {codec_id}")
    return spec


def _pad_base64(cleaned: str, block_size: int) -> str:
    rem = len(cleaned) % block_size
    return cleaned if rem == 0 else cleaned + ("=" * (block_size - rem))


def _decompress_gzip_limited(compressed: bytes, max_bytes: int = MAX_GZIP_OUTPUT_BYTES) -> bytes:
    dec = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    out = dec.decompress(compressed, max_bytes + 1)
    if len(out) > max_bytes or dec.unconsumed_tail:
        raise ValueError(
            f"Decompressed gzip data exceeds {max_bytes // (1024 * 1024)} MiB safety limit."
        )
    tail = dec.flush()
    if len(out) + len(tail) > max_bytes:
        raise ValueError(
            f"Decompressed gzip data exceeds {max_bytes // (1024 * 1024)} MiB safety limit."
        )
    return out + tail


def _inspect_jwt(token: str) -> str:
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise ValueError("JWT must contain 3 dot-separated parts: header.payload.signature")

    def _decode_part(segment: str, name: str) -> object:
        padded = _pad_base64(segment.strip(), 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            return json.loads(raw.decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid JWT {name}: {exc}") from exc

    header = _decode_part(parts[0], "header")
    payload = _decode_part(parts[1], "payload")

    timestamps: dict[str, str] = {}
    if isinstance(payload, dict):
        for key in ("iat", "nbf", "exp", "auth_time"):
            val = payload.get(key)
            if isinstance(val, (int, float)):
                dt = datetime.fromtimestamp(float(val), tz=timezone.utc)
                timestamps[key] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    report = {
        "warning": "Offline decode only - signature NOT verified.",
        "header": header,
        "payload": payload,
        "signature_b64url": parts[2],
    }
    if timestamps:
        report["timestamps_utc"] = timestamps
    return json.dumps(report, indent=2, ensure_ascii=False)


def _epoch_to_iso(raw: str) -> str:
    val_str = raw.strip()
    try:
        num = float(val_str)
    except ValueError as exc:
        raise ValueError("Enter a numeric Unix timestamp (seconds, ms, or ns).") from exc

    unit = "seconds"
    abs_num = abs(num)
    if abs_num >= 1e16:
        num /= 1e9
        unit = "nanoseconds"
    elif abs_num >= 1e13:
        num /= 1e6
        unit = "microseconds"
    elif abs_num >= 1e11:
        num /= 1e3
        unit = "milliseconds"

    try:
        dt_utc = datetime.fromtimestamp(num, tz=timezone.utc)
        dt_local = dt_utc.astimezone()
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"Timestamp out of range: {exc}") from exc

    return (
        f"Unit detected : {unit}\n"
        f"UTC           : {dt_utc.isoformat()}\n"
        f"Local         : {dt_local.isoformat()}"
    )


def _iso_to_epoch(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text.lower() == "now":
        dt = datetime.now(tz=timezone.utc)
    else:
        normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    dt = None  # type: ignore[assignment]
            if dt is None:
                raise ValueError(
                    "Enter ISO-8601 date (e.g. 2026-12-18T11:15:00Z, '2026-12-18 11:15:00', or 'now')."
                )
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

    sec = dt.timestamp()
    return f"Seconds      : {int(sec)}\nMilliseconds : {int(sec * 1000)}\nUTC          : {dt.astimezone(timezone.utc).isoformat()}"


def encode_bytes(data: bytes, codec_id: str) -> str:
    """Encode raw bytes into the requested textual representation."""
    if codec_id == "base64":
        return base64.b64encode(data).decode("ascii")
    if codec_id == "base64_url":
        return base64.urlsafe_b64encode(data).decode("ascii")
    if codec_id == "base32":
        return base64.b32encode(data).decode("ascii")
    if codec_id == "base85":
        return base64.b85encode(data).decode("ascii")
    if codec_id == "ascii85":
        return base64.a85encode(data).decode("ascii")
    if codec_id == "hex":
        return data.hex()
    if codec_id == "binary":
        return " ".join(f"{b:08b}" for b in data)
    if codec_id == "decimal":
        return " ".join(str(b) for b in data)
    if codec_id == "gzip_base64":
        compressed = zlib.compress(data, level=9, wbits=16 + zlib.MAX_WBITS)
        return base64.b64encode(compressed).decode("ascii")
    raise ValueError(f"Codec '{codec_id}' operates on UTF-8 text rather than arbitrary bytes.")


def decode_to_bytes(text: str, codec_id: str) -> bytes:
    """Decode textual representation back into raw bytes."""
    stripped = text.strip()
    if not stripped:
        return b""

    if codec_id == "base64":
        compact = "".join(stripped.split())
        try:
            return base64.b64decode(_pad_base64(compact, 4).encode("ascii"), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid Base64 input: {exc}") from exc

    if codec_id == "base64_url":
        compact = "".join(stripped.split())
        try:
            return base64.urlsafe_b64decode(_pad_base64(compact, 4).encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid URL-safe Base64 input: {exc}") from exc

    if codec_id == "base32":
        compact = "".join(stripped.split()).upper()
        try:
            return base64.b32decode(_pad_base64(compact, 8).encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid Base32 input: {exc}") from exc

    if codec_id == "base85":
        compact = "".join(stripped.split())
        try:
            return base64.b85decode(compact.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError(f"Invalid Base85 input: {exc}") from exc

    if codec_id == "ascii85":
        try:
            return base64.a85decode(stripped.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError(f"Invalid Ascii85 input: {exc}") from exc

    if codec_id == "hex":
        cleaned = _HEX_PREFIX_RE.sub("", stripped)
        cleaned = re.sub(r"[\s:,-]+", "", cleaned)
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid Hex input: {exc}") from exc

    if codec_id == "binary":
        bits = re.sub(r"\s+", "", stripped)
        if not re.fullmatch(r"[01]+", bits) or len(bits) % 8 != 0:
            raise ValueError("Binary input must contain groups of 8 bits (0 and 1).")
        return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))

    if codec_id == "decimal":
        tokens = re.split(r"[\s,;]+", stripped)
        values: list[int] = []
        for tok in tokens:
            if not tok:
                continue
            try:
                val = int(tok, 10)
            except ValueError as exc:
                raise ValueError(f"Invalid decimal byte '{tok}'.") from exc
            if not (0 <= val <= 255):
                raise ValueError(f"Decimal byte out of range (0-255): {val}")
            values.append(val)
        return bytes(values)

    if codec_id == "gzip_base64":
        compact = "".join(stripped.split())
        try:
            compressed = base64.b64decode(_pad_base64(compact, 4).encode("ascii"), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid Base64 gzip payload: {exc}") from exc
        try:
            return _decompress_gzip_limited(compressed)
        except zlib.error as exc:
            raise ValueError(f"Invalid Gzip stream: {exc}") from exc

    raise ValueError(f"Codec '{codec_id}' decodes to text rather than raw bytes.")


def _encode_morse(text: str) -> str:
    words: list[str] = []
    for word in text.upper().split():
        letters = [_MORSE_TABLE.get(ch, f"[{ch}]") for ch in word]
        words.append(" ".join(letters))
    return " / ".join(words)


def _decode_morse(text: str) -> str:
    words = re.split(r"\s*/\s*|\s{3,}", text.strip())
    decoded_words: list[str] = []
    for word in words:
        if not word:
            continue
        chars: list[str] = []
        for symbol in word.split():
            if symbol in _MORSE_REVERSE:
                chars.append(_MORSE_REVERSE[symbol])
            else:
                raise ValueError(f"Unknown Morse symbol: {symbol}")
        decoded_words.append("".join(chars))
    return " ".join(decoded_words)


def transform_text(text: str, codec_id: str, direction: str = "encode") -> CodecResult:
    """Encode or decode text using any supported codec_id."""
    spec = get_codec_spec(codec_id)
    if direction not in ("encode", "decode"):
        raise ValueError(f"Direction must be 'encode' or 'decode', got: {direction}")

    if direction == "encode" and not spec.supports_encode:
        raise ValueError(f"{spec.label} only supports decoding / inspection.")
    if direction == "decode" and not spec.supports_decode:
        raise ValueError(f"{spec.label} only supports encoding.")

    if not text:
        return CodecResult(codec_id=codec_id, direction=direction, output_text="", raw_bytes=b"")

    if spec.supports_bytes:
        if direction == "encode":
            raw_in = text.encode("utf-8")
            encoded = encode_bytes(raw_in, codec_id)
            return CodecResult(
                codec_id=codec_id,
                direction=direction,
                output_text=encoded,
                raw_bytes=encoded.encode("ascii"),
            )
        decoded = decode_to_bytes(text, codec_id)
        try:
            decoded_str = decoded.decode("utf-8")
            return CodecResult(
                codec_id=codec_id,
                direction=direction,
                output_text=decoded_str,
                raw_bytes=decoded,
                is_binary=False,
            )
        except UnicodeDecodeError:
            hex_preview = " ".join(f"{b:02x}" for b in decoded[:512])
            if len(decoded) > 512:
                hex_preview += f" ... ({len(decoded)} bytes total)"
            return CodecResult(
                codec_id=codec_id,
                direction=direction,
                output_text=f"[Binary payload: {len(decoded)} bytes]\n{hex_preview}",
                raw_bytes=decoded,
                is_binary=True,
            )

    # Text-only codecs
    if codec_id == "url":
        out = (
            urllib.parse.quote(text, safe="")
            if direction == "encode"
            else urllib.parse.unquote_plus(text)
        )
    elif codec_id == "html":
        out = html.escape(text, quote=True) if direction == "encode" else html.unescape(text)
    elif codec_id == "unicode_escape":
        if direction == "encode":
            out = "".join(
                ch if 32 <= ord(ch) < 127 and ch != "\\" else
                (f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
                for ch in text
            )
        else:
            try:
                out = codecs.decode(text, "unicode_escape")
            except UnicodeDecodeError as exc:
                raise ValueError(f"Invalid unicode escape sequence: {exc}") from exc
    elif codec_id == "rot13":
        out = codecs.encode(text, "rot_13")
    elif codec_id == "morse":
        out = _encode_morse(text) if direction == "encode" else _decode_morse(text)
    elif codec_id == "json_format":
        try:
            parsed = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"Invalid JSON input: {exc}") from exc
        out = (
            json.dumps(parsed, indent=2, ensure_ascii=False)
            if direction == "encode"
            else json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
        )
    elif codec_id == "epoch":
        out = _iso_to_epoch(text) if direction == "encode" else _epoch_to_iso(text)
    elif codec_id == "jwt_inspect":
        out = _inspect_jwt(text)
    else:
        raise ValueError(f"Unhandled codec: {codec_id}")

    return CodecResult(
        codec_id=codec_id,
        direction=direction,
        output_text=out,
        raw_bytes=out.encode("utf-8"),
        is_binary=False,
    )


def detect_likely_encodings(text: str) -> list[str]:
    """Return ordered codec IDs that appear valid for decoding the supplied text."""
    stripped = text.strip()
    if not stripped:
        return []

    hints: list[str] = []

    if stripped.count(".") == 2 and stripped.startswith("eyJ"):
        try:
            _inspect_jwt(stripped)
            hints.append("jwt_inspect")
        except ValueError:
            pass

    if _EPOCH_RE.fullmatch(stripped):
        hints.append("epoch")

    if stripped.startswith(("{", "[")) and stripped.endswith(("}", "]")):
        try:
            json.loads(stripped)
            hints.append("json_format")
        except ValueError:
            pass

    compact = "".join(stripped.split())
    if len(compact) >= 8 and len(compact) % 8 == 0 and re.fullmatch(r"[01]+", compact):
        hints.append("binary")

    cleaned_hex = re.sub(r"[\s:,-]+", "", _HEX_PREFIX_RE.sub("", stripped))
    if len(cleaned_hex) >= 4 and len(cleaned_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned_hex):
        hints.append("hex")

    if re.search(r"%[0-9a-fA-F]{2}", stripped):
        hints.append("url")

    if re.search(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]{2,8});", stripped):
        hints.append("html")

    if re.search(r"\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}", stripped):
        hints.append("unicode_escape")

    if re.fullmatch(r"[.\-\s/]+", stripped) and ("." in stripped or "-" in stripped):
        try:
            _decode_morse(stripped)
            hints.append("morse")
        except ValueError:
            pass

    if len(compact) >= 4:
        try:
            raw_b64 = decode_to_bytes(compact, "base64")
            if raw_b64.startswith(b"\x1f\x8b"):
                hints.append("gzip_base64")
            else:
                hints.append("base64")
        except ValueError:
            if "-" in compact or "_" in compact:
                try:
                    decode_to_bytes(compact, "base64_url")
                    hints.append("base64_url")
                except ValueError:
                    pass

    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z2-7=]+", compact):
        try:
            decode_to_bytes(compact, "base32")
            if "base32" not in hints:
                hints.append("base32")
        except ValueError:
            pass

    return hints
