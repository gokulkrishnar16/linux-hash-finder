"""Unit tests for the offline CSPRNG password/passphrase generator and entropy analyzer."""

from __future__ import annotations

import pytest

from hash_finder.core.passwords import analyze_password, generate_passphrase, generate_password


def test_generate_password_options_and_ambiguous_exclusion() -> None:
    pw = generate_password(length=24, exclude_ambiguous=True)
    assert len(pw) == 24
    for bad in ("0", "O", "o", "l", "1", "I"):
        assert bad not in pw

    # Guarantees at least one character from each enabled class
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)

    with pytest.raises(ValueError, match="between 4 and 256"):
        generate_password(length=2)
    with pytest.raises(ValueError, match="at least one character set"):
        generate_password(use_upper=False, use_lower=False, use_digits=False, use_symbols=False)


def test_generate_passphrase_structure() -> None:
    phrase = generate_passphrase(word_count=5, separator="_", capitalize=True, append_number=True)
    parts = phrase.split("_")
    assert len(parts) == 5
    assert parts[-1][-2:].isdigit()
    assert parts[0][0].isupper()


def test_analyze_password_strength_and_weak_pattern_penalties() -> None:
    empty = analyze_password("")
    assert empty.rating == "Empty"
    assert empty.entropy_bits == 0.0

    weak = analyze_password("password1234")
    assert weak.rating == "Very Weak"
    assert weak.warnings

    seq = analyze_password("abcd1234")
    assert any("sequential" in w.lower() for w in seq.warnings)

    strong = analyze_password(generate_password(length=24))
    assert strong.entropy_bits >= 100.0
    assert strong.rating == "Very Strong"
    assert strong.score >= 90
