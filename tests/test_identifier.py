"""Unit tests for hash type identification."""

from __future__ import annotations

from hash_finder.core.identifier import identify_hash


def test_identify_linux_shadow_and_kdf_formats() -> None:
    assert identify_hash("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")[0].name == "bcrypt"
    assert identify_hash("$y$j9T$5k6P8F3eX4qB8T9vQ1w2x.$aBcDeFgHiJkLmNoPqRsTuVwXyZ012345")[0].name == "yescrypt"
    assert "sha512crypt" in identify_hash("$6$saltsalt$" + "a" * 86)[0].name
    assert "sha256crypt" in identify_hash("$5$saltsalt$" + "a" * 43)[0].name
    assert "md5crypt" in identify_hash("$1$salt$" + "a" * 22)[0].name
    assert identify_hash("$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo")[0].name == "Argon2"


def test_identify_raw_hex_hashes() -> None:
    md5_matches = [m.name for m in identify_hash("d41d8cd98f00b204e9800998ecf8427e")]
    assert "MD5" in md5_matches
    assert "NTLM" in md5_matches

    sha256_matches = [m.name for m in identify_hash("a" * 64)]
    assert "SHA-256" in sha256_matches

    assert identify_hash("") == []
