"""Privacy-preserving GitHub Releases update checker."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

GITHUB_REPO = "gokulkrishnar16/linux-hash-finder"
LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
_ALLOWED_RELEASE_PREFIX = f"https://github.com/{GITHUB_REPO}/"
_VERSION_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class UpdateInfo:
    """Result returned by checking GitHub Releases."""

    update_available: bool
    current_version: str
    latest_version: str
    release_url: str
    release_notes: str = ""
    error: str | None = None


def parse_version(raw: str) -> tuple[int, int, int] | None:
    """Parse a semantic version string like 'v1.2.0' into a comparable 3-tuple."""
    match = _VERSION_RE.match(raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if latest is strictly greater than current."""
    latest_tuple = parse_version(latest)
    current_tuple = parse_version(current)
    if latest_tuple is None or current_tuple is None:
        return False
    return latest_tuple > current_tuple


def _prefs_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "linux-hash-finder" / "prefs.json"


def load_auto_update_pref(default: bool = True) -> bool:
    """Read the boolean auto_check_updates preference if saved locally."""
    path = _prefs_path()
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("auto_check_updates"), bool):
                return data["auto_check_updates"]
    except (OSError, ValueError):
        pass
    return default


def save_auto_update_pref(enabled: bool) -> None:
    """Persist only the boolean auto_check_updates preference."""
    path = _prefs_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"auto_check_updates": bool(enabled)}), encoding="utf-8")
    except OSError:
        pass


def check_for_updates(
    current_version: str,
    api_url: str = LATEST_RELEASE_API,
    timeout: float = 5.0,
) -> UpdateInfo:
    """Query GitHub Releases API once with zero telemetry and compare versions."""
    if not api_url.startswith("https://api.github.com/"):
        return UpdateInfo(
            update_available=False,
            current_version=current_version,
            latest_version=current_version,
            release_url=RELEASES_PAGE_URL,
            error="Invalid update endpoint",
        )

    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"linux-hash-finder/{current_version}",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return UpdateInfo(
                    update_available=False,
                    current_version=current_version,
                    latest_version=current_version,
                    release_url=RELEASES_PAGE_URL,
                    error=f"HTTP {resp.status}",
                )
            payload = json.loads(resp.read(256 * 1024).decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return UpdateInfo(
            update_available=False,
            current_version=current_version,
            latest_version=current_version,
            release_url=RELEASES_PAGE_URL,
            error=str(exc),
        )

    tag_name = str(payload.get("tag_name") or "").strip()
    html_url = str(payload.get("html_url") or "").strip()
    if not html_url.startswith(_ALLOWED_RELEASE_PREFIX):
        html_url = RELEASES_PAGE_URL

    latest_clean = tag_name.lstrip("v") or current_version
    available = is_newer_version(tag_name, current_version)
    notes = str(payload.get("body") or "")[:500]

    return UpdateInfo(
        update_available=available,
        current_version=current_version,
        latest_version=latest_clean,
        release_url=html_url,
        release_notes=notes,
        error=None,
    )
