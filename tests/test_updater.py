"""Unit tests for GitHub Releases update checker."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from hash_finder.core.updater import (
    RELEASES_PAGE_URL,
    check_for_updates,
    is_newer_version,
    load_auto_update_pref,
    parse_version,
    save_auto_update_pref,
)


def test_version_parsing_and_comparison() -> None:
    assert parse_version("v1.2.0") == (1, 2, 0)
    assert parse_version("1.10.3") == (1, 10, 3)
    assert parse_version("invalid") is None
    assert is_newer_version("v1.2.0", "1.1.0") is True
    assert is_newer_version("v1.2.0", "1.2.0") is False
    assert is_newer_version("v1.1.0", "1.2.0") is False


def test_check_for_updates_detects_newer_release() -> None:
    fake_payload = {
        "tag_name": "v2.0.0",
        "html_url": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v2.0.0",
        "body": "Major release",
    }
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = json.dumps(fake_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("hash_finder.core.updater.urllib.request.urlopen", return_value=mock_resp):
        info = check_for_updates("1.2.0")

    assert info.update_available is True
    assert info.latest_version == "2.0.0"
    assert info.release_url.endswith("/tag/v2.0.0")
    assert info.error is None


def test_check_for_updates_sanitizes_untrusted_release_url() -> None:
    fake_payload = {
        "tag_name": "v2.0.0",
        "html_url": "https://evil.example.com/phishing.exe",
    }
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = json.dumps(fake_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("hash_finder.core.updater.urllib.request.urlopen", return_value=mock_resp):
        info = check_for_updates("1.2.0")

    assert info.release_url == RELEASES_PAGE_URL


def test_auto_update_pref_persistence(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert load_auto_update_pref(default=True) is True
    save_auto_update_pref(False)
    assert load_auto_update_pref(default=True) is False
    save_auto_update_pref(True)
    assert load_auto_update_pref(default=False) is True
