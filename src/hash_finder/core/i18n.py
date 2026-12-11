"""Lightweight JSON-based internationalization (i18n) with RTL support."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# (code, native_display_name, is_rtl)
SUPPORTED_LANGUAGES: tuple[tuple[str, str, bool], ...] = (
    ("en", "English", False),
    ("es", "Español", False),
    ("fr", "Français", False),
    ("de", "Deutsch", False),
    ("hi", "हिन्दी", False),
    ("ta", "தமிழ்", False),
    ("zh", "简体中文", False),
    ("ar", "العربية", True),
)

_RTL_CODES = {code for code, _, rtl in SUPPORTED_LANGUAGES if rtl}
_VALID_CODES = {code for code, _, _ in SUPPORTED_LANGUAGES}


def _locales_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        frozen_dir = Path(sys._MEIPASS) / "hash_finder" / "locales"
        if frozen_dir.is_dir():
            return frozen_dir
    return Path(__file__).resolve().parents[1] / "locales"


class _Translator:
    """Loads locale JSON catalogs and provides English-fallback lookup."""

    def __init__(self) -> None:
        self._language = "en"
        self._cache: dict[str, dict[str, str]] = {}

    @property
    def language(self) -> str:
        return self._language

    def load_catalog(self, code: str) -> dict[str, str]:
        if code in self._cache:
            return self._cache[code]
        path = _locales_dir() / f"{code}.json"
        if not path.is_file():
            self._cache[code] = {}
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        catalog = {str(k): str(v) for k, v in data.items()}
        self._cache[code] = catalog
        return catalog

    def set_language(self, code: str) -> str:
        chosen = code if code in _VALID_CODES else "en"
        self._language = chosen
        self.load_catalog("en")
        self.load_catalog(chosen)
        return chosen

    def tr(self, key: str, **kwargs: Any) -> str:
        en_cat = self.load_catalog("en")
        cur_cat = self.load_catalog(self._language)
        template = cur_cat.get(key) or en_cat.get(key) or key
        if kwargs:
            try:
                return template.format(**kwargs)
            except (KeyError, ValueError):
                return template
        return template


_translator = _Translator()


def get_language() -> str:
    return _translator.language


def set_language(code: str) -> str:
    return _translator.set_language(code)


def is_rtl(code: str | None = None) -> bool:
    lang = code if code is not None else _translator.language
    return lang in _RTL_CODES


def tr(key: str, **kwargs: Any) -> str:
    return _translator.tr(key, **kwargs)
