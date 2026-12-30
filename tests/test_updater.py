"""Unit tests for GitHub Releases update checker."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hash_finder.core.updater import (
    RELEASES_PAGE_URL,
    UpdateInfo,
    _build_windows_update_script,
    _clean_child_env,
    _powershell_executable,
    _spawn_detached,
    apply_in_app_update,
    check_for_updates,
    download_and_verify_asset,
    extract_linux_binary_from_tar_gz,
    is_newer_version,
    load_auto_update_pref,
    load_theme_pref,
    parse_version,
    save_auto_update_pref,
    save_theme_pref,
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
    assert load_theme_pref(default="system") == "system"
    save_auto_update_pref(False)
    save_theme_pref("light")
    assert load_auto_update_pref(default=True) is False
    assert load_theme_pref(default="system") == "light"
    save_auto_update_pref(True)
    assert load_auto_update_pref(default=False) is True
    assert load_theme_pref(default="system") == "light"
    assert save_theme_pref("invalid-mode") == "system"
    assert load_theme_pref() == "system"


def test_check_for_updates_filters_trusted_assets() -> None:
    fake_payload = {
        "tag_name": "v2.0.0",
        "html_url": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v2.0.0",
        "assets": [
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v2.0.0/SHA256SUMS.txt",
            },
            {
                "name": "hash-finder-windows-x64.exe",
                "browser_download_url": "https://evil.example.com/fake.exe",
            },
        ],
    }
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = json.dumps(fake_payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False

    with patch("hash_finder.core.updater.urllib.request.urlopen", return_value=mock_resp):
        info = check_for_updates("1.4.0")

    assert "SHA256SUMS.txt" in info.assets
    assert "hash-finder-windows-x64.exe" not in info.assets


def test_download_and_verify_asset_valid_and_tampered(tmp_path: Path) -> None:
    payload = b"binary-update-payload"
    digest = hashlib.sha256(payload).hexdigest()
    sums_bytes = f"{digest}  hash-finder-windows-x64.exe\n".encode("utf-8")

    info = UpdateInfo(
        update_available=True,
        current_version="1.4.0",
        latest_version="1.5.0",
        release_url="https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v1.5.0",
        assets={
            "SHA256SUMS.txt": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v1.5.0/SHA256SUMS.txt",
            "hash-finder-windows-x64.exe": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v1.5.0/hash-finder-windows-x64.exe",
        },
    )

    def _fake_urlopen(req, timeout=30.0):
        resp = MagicMock()
        resp.status = 200
        url = req.full_url
        data = sums_bytes if url.endswith("SHA256SUMS.txt") else payload
        resp.headers = {"Content-Length": str(len(data))}
        resp.read = MagicMock(side_effect=[data, b""])
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        return resp

    progress_events: list[tuple[int, int]] = []
    with patch("hash_finder.core.updater.urllib.request.urlopen", side_effect=_fake_urlopen):
        downloaded = download_and_verify_asset(
            info,
            "hash-finder-windows-x64.exe",
            tmp_path,
            progress_callback=lambda d, t: progress_events.append((d, t)),
        )
    assert downloaded.exists()
    assert downloaded.read_bytes() == payload
    assert progress_events[-1] == (len(payload), len(payload))

    # Tampered digest must raise and delete staged file
    tampered_dir = tmp_path / "tampered"
    tampered_dir.mkdir()
    bad_sums = ("0" * 64 + "  hash-finder-windows-x64.exe\n").encode("utf-8")

    def _fake_tampered_urlopen(req, timeout=30.0):
        resp = MagicMock()
        resp.status = 200
        url = req.full_url
        data = bad_sums if url.endswith("SHA256SUMS.txt") else payload
        resp.headers = {"Content-Length": str(len(data))}
        resp.read = MagicMock(side_effect=[data, b""])
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        return resp

    with patch("hash_finder.core.updater.urllib.request.urlopen", side_effect=_fake_tampered_urlopen):
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            download_and_verify_asset(info, "hash-finder-windows-x64.exe", tampered_dir)
    assert not (tampered_dir / "hash-finder-windows-x64.exe").exists()


def test_extract_linux_binary_from_tar_gz_rejects_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        evil = tarfile.TarInfo("../hash-finder")
        evil_data = b"evil"
        evil.size = len(evil_data)
        tf.addfile(evil, io.BytesIO(evil_data))

        good = tarfile.TarInfo("hash-finder/hash-finder")
        good_data = b"elf-binary"
        good.size = len(good_data)
        tf.addfile(good, io.BytesIO(good_data))

    out = extract_linux_binary_from_tar_gz(archive, tmp_path)
    assert out == tmp_path / "hash-finder"
    assert out.read_bytes() == b"elf-binary"


def test_apply_in_app_update_git_source_mode(tmp_path: Path) -> None:
    info = UpdateInfo(
        update_available=True,
        current_version="1.4.0",
        latest_version="1.5.0",
        release_url="https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v1.5.0",
    )
    ok_proc = MagicMock(returncode=0, stdout="Already up to date.", stderr="")
    with (
        patch("hash_finder.core.updater.detect_install_mode", return_value=("git_source", tmp_path)),
        patch("hash_finder.core.updater._find_git_executable", return_value="git"),
        patch("hash_finder.core.updater.subprocess.run", return_value=ok_proc) as run_mock,
        patch("hash_finder.core.updater._spawn_detached") as spawn_mock,
    ):
        result = apply_in_app_update(info)

    assert result.success is True
    assert result.relaunch_required is True
    assert "1.5.0" in result.message
    assert run_mock.call_count == 2
    spawn_mock.assert_called_once()


def test_apply_in_app_update_linux_deb_and_uv_fallback(tmp_path: Path) -> None:
    info = UpdateInfo(
        update_available=True,
        current_version="1.4.0",
        latest_version="1.5.0",
        release_url="https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v1.5.0",
        assets={
            "SHA256SUMS.txt": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v1.5.0/SHA256SUMS.txt",
            "linux-hash-finder_1.5.0_amd64.deb": "https://github.com/gokulkrishnar16/linux-hash-finder/releases/download/v1.5.0/linux-hash-finder_1.5.0_amd64.deb",
        },
    )
    fake_deb = tmp_path / "linux-hash-finder_1.5.0_amd64.deb"
    fake_deb.write_bytes(b"deb")
    with (
        patch("hash_finder.core.updater.detect_install_mode", return_value=("linux_deb", Path("/opt/hash-finder/hash-finder"))),
        patch("hash_finder.core.updater.download_and_verify_asset", return_value=fake_deb) as dl_mock,
        patch("hash_finder.core.updater._install_deb_package") as deb_mock,
        patch("hash_finder.core.updater._spawn_detached") as spawn_mock,
    ):
        res = apply_in_app_update(info, relaunch=False)

    assert res.success is True
    assert res.relaunch_required is False
    dl_mock.assert_called_once()
    deb_mock.assert_called_once_with(fake_deb)
    spawn_mock.assert_not_called()

    # git_source with pip unavailable falls back cleanly to uv
    git_ok = MagicMock(returncode=0, stdout="", stderr="")
    pip_missing = MagicMock(returncode=1, stdout="", stderr="No module named pip")
    uv_ok = MagicMock(returncode=0, stdout="", stderr="")
    with (
        patch("hash_finder.core.updater.detect_install_mode", return_value=("git_source", tmp_path)),
        patch(
            "hash_finder.core.updater.shutil.which",
            side_effect=lambda name: name if name in {"git", "uv"} else None,
        ),
        patch("hash_finder.core.updater.subprocess.run", side_effect=[git_ok, pip_missing, uv_ok]),
    ):
        uv_res = apply_in_app_update(info, relaunch=False)
    assert uv_res.success is True


def test_clean_child_env_and_windows_ps_retry(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("_MEIPASS2", "C:/temp/_MEI12345")
    monkeypatch.setenv("_PYI_ARCHIVE_FILE", "C:/app/old.exe")
    monkeypatch.setenv("QT_PLUGIN_PATH", "C:/temp/_MEI12345/PySide6/plugins")
    env = _clean_child_env()
    assert "_MEIPASS2" not in env
    assert "_PYI_ARCHIVE_FILE" not in env
    assert "QT_PLUGIN_PATH" not in env

    if os.name == "nt":
        staging = tmp_path / "staging"
        staging.mkdir()
        new_bin = staging / "new.exe"
        new_bin.write_bytes(b"v1.5.1-new-binary")
        target = tmp_path / "app.exe"
        target.write_bytes(b"v1.4.0-old-binary")
        script = staging / "apply_update.ps1"

        # Simulate parent process briefly still running, and spawn via real _spawn_detached
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.35)"])
        script.write_text(
            _build_windows_update_script(new_bin, target, staging, sleeper.pid, relaunch=False),
            encoding="utf-8",
        )
        _spawn_detached(
            [
                _powershell_executable(),
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                str(script),
            ]
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and target.read_bytes() != b"v1.5.1-new-binary":
            time.sleep(0.1)
        assert target.read_bytes() == b"v1.5.1-new-binary"
        while time.monotonic() < deadline and staging.exists():
            time.sleep(0.1)
        assert not staging.exists()
