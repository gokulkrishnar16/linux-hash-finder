"""Tests for i18n locale catalogs, key completeness, and RTL detection."""

from __future__ import annotations

import json
from pathlib import Path

from hash_finder.core.i18n import SUPPORTED_LANGUAGES, _locales_dir, get_language, is_rtl, set_language, tr


def test_all_locale_files_complete_and_valid() -> None:
    locales = _locales_dir()
    en_data = json.loads((locales / "en.json").read_text(encoding="utf-8"))
    en_keys = set(en_data.keys())
    assert len(en_keys) > 40

    try:
        for code, _name, expected_rtl in SUPPORTED_LANGUAGES:
            locale_path = locales / f"{code}.json"
            assert locale_path.is_file(), f"Missing locale file: {locale_path}"
            data = json.loads(locale_path.read_text(encoding="utf-8"))
            assert set(data.keys()) == en_keys, f"Key mismatch in {code}.json"
            assert is_rtl(code) is expected_rtl

            assert set_language(code) == code
            assert get_language() == code
            assert "{algos}" not in tr("calc.match", algos="SHA-256")
            assert "{n}" not in tr("id.length", n=64)
    finally:
        set_language("en")


def test_invalid_language_falls_back_to_english() -> None:
    try:
        assert set_language("xx-unknown") == "en"
        assert tr("nav.calculator") == "Hash Calculator"
    finally:
        set_language("en")
