"""Unit tests for the offline Encoder / Decoder & Data Inspector."""

from __future__ import annotations

import base64
import json
import zlib

import pytest

from hash_finder.core.codec import (
    MAX_GZIP_OUTPUT_BYTES,
    SUPPORTED_CODECS,
    decode_to_bytes,
    detect_likely_encodings,
    encode_bytes,
    transform_text,
)


@pytest.mark.parametrize(
    "codec_id",
    [
        "base64",
        "base64_url",
        "base32",
        "base85",
        "ascii85",
        "hex",
        "binary",
        "decimal",
        "url",
        "html",
        "unicode_escape",
        "gzip_base64",
        "rot13",
    ],
)
def test_round_trip_text_codecs(codec_id: str) -> None:
    sample = "Linux Hash Finder v1.5.0: /etc/passwd?a=1&b=<ok> ✓"
    encoded = transform_text(sample, codec_id, "encode")
    assert encoded.output_text
    decoded = transform_text(encoded.output_text, codec_id, "decode")
    assert decoded.output_text == sample
    assert decoded.is_binary is False


def test_morse_json_and_epoch_codecs() -> None:
    morse_enc = transform_text("LINUX 123", "morse", "encode")
    assert morse_enc.output_text == ".-.. .. -. ..- -..- / .---- ..--- ...--"
    assert transform_text(morse_enc.output_text, "morse", "decode").output_text == "LINUX 123"

    pretty = transform_text('{"b":2,"a":1}', "json_format", "encode").output_text
    assert "\n" in pretty
    minified = transform_text(pretty, "json_format", "decode").output_text
    assert minified == '{"b":2,"a":1}'

    epoch_out = transform_text("1766037000", "epoch", "decode").output_text
    assert "UTC" in epoch_out and "seconds" in epoch_out
    iso_to_sec = transform_text("2026-12-18T00:00:00Z", "epoch", "encode").output_text
    assert "Seconds" in iso_to_sec


def test_tolerant_base64_hex_and_binary_payload_handling() -> None:
    # Unpadded Base64
    assert transform_text("bGludXg", "base64", "decode").output_text == "linux"
    # Hex with 0x, spaces, and colons
    assert transform_text("0x6c 69:6e-7578", "hex", "decode").output_text == "linux"
    # Non-UTF8 binary bytes
    raw = bytes([0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00])
    b64 = encode_bytes(raw, "base64")
    assert decode_to_bytes(b64, "base64") == raw
    res = transform_text(b64, "base64", "decode")
    assert res.is_binary is True
    assert res.raw_bytes == raw
    assert "89 50 4e 47 ff 00" in res.output_text


def test_jwt_inspector_and_gzip_bomb_guard() -> None:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"42","exp":1766037000}').decode().rstrip("=")
    token = f"{header}.{payload}.fakesig"

    res = transform_text(token, "jwt_inspect", "decode")
    parsed = json.loads(res.output_text)
    assert parsed["header"]["alg"] == "HS256"
    assert parsed["payload"]["sub"] == "42"
    assert "exp" in parsed["timestamps_utc"]
    assert "NOT verified" in parsed["warning"]

    with pytest.raises(ValueError, match="only supports decoding"):
        transform_text(token, "jwt_inspect", "encode")

    # Gzip decompression bomb safety cap
    oversized = b"A" * (MAX_GZIP_OUTPUT_BYTES + 1024)
    compressed = zlib.compress(oversized, level=9, wbits=16 + zlib.MAX_WBITS)
    bomb_b64 = base64.b64encode(compressed).decode("ascii")
    with pytest.raises(ValueError, match="safety limit"):
        transform_text(bomb_b64, "gzip_base64", "decode")


def test_detect_likely_encodings() -> None:
    assert "base64" in detect_likely_encodings("TGludXggSGFzaCBGaW5kZXI=")
    assert "hex" in detect_likely_encodings("6c696e7578")
    assert "binary" in detect_likely_encodings("01101100 01101001")
    assert "url" in detect_likely_encodings("https%3A%2F%2Fexample.com")
    assert len(SUPPORTED_CODECS) >= 15
