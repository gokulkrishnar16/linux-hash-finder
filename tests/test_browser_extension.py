"""Tests for MV3 browser extension manifests, packaging, CSP hygiene, and JS core logic."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from hash_finder import __version__

_BUILD_EXT_PATH = Path(__file__).resolve().parents[1] / "packaging" / "build_extension.py"
_SPEC = importlib.util.spec_from_file_location("build_extension", _BUILD_EXT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_BUILD_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_BUILD_MOD)
EXT_DIR: Path = _BUILD_MOD.EXT_DIR
build_extension_archives = _BUILD_MOD.build_extension_archives


def test_extension_manifests_and_csp_hygiene() -> None:
    chrome_manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    ff_manifest = json.loads((EXT_DIR / "manifest.firefox.json").read_text(encoding="utf-8"))

    assert chrome_manifest["manifest_version"] == 3
    assert ff_manifest["manifest_version"] == 3
    assert chrome_manifest["version"] == __version__
    assert ff_manifest["version"] == __version__
    assert chrome_manifest["background"]["service_worker"] == "background.js"
    assert ff_manifest["background"]["scripts"] == ["background.js"]
    assert ff_manifest["browser_specific_settings"]["gecko"]["id"]
    assert ff_manifest["browser_specific_settings"]["gecko"]["strict_min_version"] == "140.0"
    assert ff_manifest["browser_specific_settings"]["gecko"]["data_collection_permissions"] == {
        "required": ["none"]
    }

    # Strict minimal permissions (zero <all_urls> or remote hosts)
    assert chrome_manifest["permissions"] == ["contextMenus", "storage"]
    assert ff_manifest["permissions"] == ["contextMenus", "storage"]

    # Ensure popup.html contains no inline scripts or inline event handlers (MV3 CSP compliant)
    html_text = (EXT_DIR / "popup.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_text, re.IGNORECASE)
    assert not re.search(r"\son\w+\s*=", html_text, re.IGNORECASE)


def test_build_extension_archives_creates_valid_zips(tmp_path: Path) -> None:
    chrome_zip, ff_zip = build_extension_archives(tmp_path)
    assert chrome_zip.is_file()
    assert ff_zip.is_file()

    with zipfile.ZipFile(chrome_zip, "r") as zc:
        c_manifest = json.loads(zc.read("manifest.json").decode("utf-8"))
        assert "service_worker" in c_manifest["background"]
        assert "icons/icon128.png" in zc.namelist()
        assert "lib/hash_algorithms.js" in zc.namelist()

    with zipfile.ZipFile(ff_zip, "r") as zf:
        f_manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert f_manifest["background"]["scripts"] == ["background.js"]
        assert "browser_specific_settings" in f_manifest
        assert f_manifest["browser_specific_settings"]["gecko"]["data_collection_permissions"] == {
            "required": ["none"]
        }
        assert "popup.js" in zf.namelist()


def test_extension_js_unit_tests() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not installed")
    test_file = Path(__file__).resolve().parent / "test_extension.mjs"
    proc = subprocess.run([node, "--test", str(test_file)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"JS tests failed:\n{proc.stdout}\n{proc.stderr}"
