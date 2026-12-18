"""Privacy-preserving GitHub Releases update checker and verified in-app self-updater."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .hasher import CancelledError, compute_file_hashes, parse_checksum_file, verify_hash

GITHUB_REPO = "gokulkrishnar16/linux-hash-finder"
LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
_ALLOWED_RELEASE_PREFIX = f"https://github.com/{GITHUB_REPO}/"
_ALLOWED_DOWNLOAD_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/download/"
_VERSION_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)")
_MAX_MANIFEST_BYTES = 256 * 1024
_MAX_ASSET_BYTES = 250 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class UpdateInfo:
    """Result returned by checking GitHub Releases."""

    update_available: bool
    current_version: str
    latest_version: str
    release_url: str
    release_notes: str = ""
    assets: dict[str, str] = field(default_factory=dict)
    error: str | None = None


@dataclass(frozen=True, slots=True)
class UpdateApplyResult:
    """Result returned after downloading, verifying, and staging an in-app update."""

    success: bool
    relaunch_required: bool
    message: str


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


VALID_THEME_MODES: tuple[str, ...] = ("system", "dark", "light")


def _load_prefs_dict() -> dict[str, object]:
    path = _prefs_path()
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except (OSError, ValueError):
        pass
    return {}


def _save_prefs_dict(data: dict[str, object]) -> None:
    path = _prefs_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def load_auto_update_pref(default: bool = True) -> bool:
    """Read the boolean auto_check_updates preference if saved locally."""
    data = _load_prefs_dict()
    val = data.get("auto_check_updates")
    return val if isinstance(val, bool) else default


def save_auto_update_pref(enabled: bool) -> None:
    """Persist the boolean auto_check_updates preference cleanly alongside other prefs."""
    data = _load_prefs_dict()
    data["auto_check_updates"] = bool(enabled)
    _save_prefs_dict(data)


def load_theme_pref(default: str = "system") -> str:
    """Read saved theme mode ('system', 'dark', or 'light')."""
    data = _load_prefs_dict()
    val = data.get("theme_mode")
    if isinstance(val, str) and val in VALID_THEME_MODES:
        return val
    return default if default in VALID_THEME_MODES else "system"


def save_theme_pref(mode: str) -> str:
    """Persist chosen theme mode ('system', 'dark', or 'light') cleanly."""
    clean = mode if mode in VALID_THEME_MODES else "system"
    data = _load_prefs_dict()
    data["theme_mode"] = clean
    _save_prefs_dict(data)
    return clean


def check_for_updates(
    current_version: str,
    api_url: str = LATEST_RELEASE_API,
    timeout: float = 8.0,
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
            "Cache-Control": "no-cache",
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
            payload = json.loads(resp.read(_MAX_MANIFEST_BYTES).decode("utf-8", errors="replace"))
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

    assets: dict[str, str] = {}
    for asset in payload.get("assets") or ():
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").strip()
        dl_url = str(asset.get("browser_download_url") or "").strip()
        if name and dl_url.startswith(_ALLOWED_DOWNLOAD_PREFIX):
            assets[name] = dl_url

    latest_clean = tag_name.lstrip("v") or current_version
    available = is_newer_version(tag_name, current_version)
    notes = str(payload.get("body") or "")[:500]

    return UpdateInfo(
        update_available=available,
        current_version=current_version,
        latest_version=latest_clean,
        release_url=html_url,
        release_notes=notes,
        assets=assets,
        error=None,
    )


_PYI_ENV_KEYS: tuple[str, ...] = (
    "_MEIPASS",
    "_MEIPASS2",
    "_PYI_ARCHIVE_FILE",
    "_PYI_APPLICATION_HOME_DIR",
    "_PYI_PARENT_PROCESS_LEVEL",
    "_PYI_SPLASH_IPC",
    "TCL_LIBRARY",
    "TK_LIBRARY",
    "QT_PLUGIN_PATH",
    "QML2_IMPORT_PATH",
)


def _clean_child_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in _PYI_ENV_KEYS:
        env.pop(key, None)
    return env


def _subprocess_flags() -> int:
    if os.name == "nt":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    return 0


def _find_git_executable() -> str | None:
    found = shutil.which("git")
    if found:
        return found
    if os.name != "nt":
        return None

    local_app = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    candidates: list[Path] = [
        Path(r"C:\Program Files\Git\cmd\git.exe"),
        Path(r"C:\Program Files (x86)\Git\cmd\git.exe"),
    ]
    for pattern in (
        "GitHubDesktop/app-*/resources/app/git/cmd/git.exe",
        "Microsoft/WinGet/Packages/Git.MinGit*/cmd/git.exe",
    ):
        candidates.extend(sorted(local_app.glob(pattern)))

    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _can_write_dir(folder: Path) -> bool:
    probe = folder / f".hf-write-probe-{os.getpid()}"
    try:
        probe.write_bytes(b"")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _ps_quote(value: Path | str) -> str:
    return str(value).replace("'", "''")


def _is_deb_install(target_path: Path) -> bool:
    if target_path == Path("/opt/hash-finder/hash-finder"):
        return True
    dpkg_query = shutil.which("dpkg-query") or shutil.which("dpkg")
    if not dpkg_query:
        return False
    proc = subprocess.run(
        [dpkg_query, "-S", str(target_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and "linux-hash-finder" in proc.stdout


def detect_install_mode() -> tuple[str, Path]:
    """Identify how the app is currently installed so updates apply in-place."""
    if getattr(sys, "frozen", False):
        if os.name == "nt":
            return ("windows_exe", Path(sys.executable).resolve())
        appimage = os.environ.get("APPIMAGE")
        if appimage:
            return ("linux_appimage", Path(appimage).resolve())
        exe_path = Path(sys.executable).resolve()
        if _is_deb_install(exe_path):
            return ("linux_deb", exe_path)
        return ("linux_binary", exe_path)

    repo_root = Path(__file__).resolve().parents[3]
    if (repo_root / ".git").is_dir():
        return ("git_source", repo_root)
    return ("pip_package", Path(sys.executable))


def _download_to_file(
    url: str,
    dest: Path,
    timeout: float = 30.0,
    max_bytes: int = _MAX_ASSET_BYTES,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> Path:
    if not url.startswith(_ALLOWED_DOWNLOAD_PREFIX):
        raise ValueError(f"Untrusted download URL rejected: {url}")

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "linux-hash-finder-updater"},
        method="GET",
    )
    last_exc: Exception | None = None
    for attempt in range(2):
        downloaded = 0
        last_reported = 0
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise OSError(f"Download failed with HTTP {resp.status}")
                total = int(resp.headers.get("Content-Length") or 0)
                with dest.open("wb") as handle:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise CancelledError("Update download cancelled")
                        chunk = resp.read(64 * 1024)
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if downloaded > max_bytes:
                            raise ValueError("Download exceeded maximum allowed update size")
                        handle.write(chunk)
                        if progress_callback is not None and (
                            downloaded - last_reported >= 256 * 1024
                            or (total > 0 and downloaded >= total)
                        ):
                            last_reported = downloaded
                            progress_callback(downloaded, total)
            return dest
        except CancelledError:
            dest.unlink(missing_ok=True)
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            dest.unlink(missing_ok=True)
            if attempt == 0 and (cancel_event is None or not cancel_event.is_set()):
                continue
            raise
    if last_exc is not None:
        raise last_exc
    return dest


def download_and_verify_asset(
    info: UpdateInfo,
    asset_name: str,
    dest_dir: Path,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> Path:
    """Download a release asset and verify its SHA-256 digest against SHA256SUMS.txt."""
    sums_url = info.assets.get("SHA256SUMS.txt")
    asset_url = info.assets.get(asset_name)
    if not sums_url or not asset_url:
        raise FileNotFoundError(
            f"Release v{info.latest_version} is missing {asset_name} or SHA256SUMS.txt"
        )

    sums_path = _download_to_file(
        sums_url,
        dest_dir / "SHA256SUMS.txt",
        max_bytes=_MAX_MANIFEST_BYTES,
        cancel_event=cancel_event,
    )
    sums_text = sums_path.read_text(encoding="utf-8", errors="ignore")
    expected_digest = ""
    for entry in parse_checksum_file(sums_text):
        if Path(entry.filename).name == asset_name:
            expected_digest = entry.digest
            break
    if not expected_digest:
        raise ValueError(f"No SHA-256 entry found for {asset_name} in SHA256SUMS.txt")

    staged_file = _download_to_file(
        asset_url,
        dest_dir / asset_name,
        cancel_event=cancel_event,
        progress_callback=progress_callback,
    )
    actual_digest = compute_file_hashes(
        staged_file,
        algorithms=("SHA-256",),
        cancel_event=cancel_event,
    )["SHA-256"]
    if not verify_hash(actual_digest, expected_digest):
        staged_file.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 verification failed for {asset_name}")

    return staged_file


def extract_linux_binary_from_tar_gz(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extract the `hash-finder` executable from a release tar.gz archive."""
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            norm = member.name.replace("\\", "/").lstrip("./")
            if not member.isfile() or ".." in norm.split("/"):
                continue
            if norm == "hash-finder/hash-finder" or norm.endswith("/hash-finder"):
                out_path = dest_dir / "hash-finder"
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, out_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(out_path, 0o755)
                return out_path
    raise FileNotFoundError("Could not find hash-finder binary inside release archive")


def _powershell_executable() -> str:
    sys_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    cand = sys_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if cand.is_file():
        return str(cand)
    return shutil.which("powershell.exe") or "powershell.exe"


def _spawn_detached(cmd: list[str], cwd: Path | None = None) -> None:
    kwargs: dict[str, object] = {
        "cwd": str(cwd) if cwd else None,
        "env": _clean_child_env(),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        # Note: DETACHED_PROCESS causes powershell.exe -File to exit silently without running the script.
        kwargs["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)  # type: ignore[arg-type]


def _replace_posix_binary(new_bin: Path, target_bin: Path) -> None:
    if os.access(target_bin.parent, os.W_OK) and (
        not target_bin.exists() or os.access(target_bin, os.W_OK)
    ):
        staged = target_bin.with_name(f".{target_bin.name}.new")
        shutil.copy2(new_bin, staged)
        os.chmod(staged, 0o755)
        os.replace(staged, target_bin)
        return

    pkexec = shutil.which("pkexec")
    if pkexec:
        proc = subprocess.run(
            [pkexec, "install", "-m", "755", str(new_bin), str(target_bin)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return
        raise PermissionError(proc.stderr.strip() or "Administrator authorization cancelled")

    raise PermissionError(f"No write permission to update {target_bin}")


def _install_deb_package(deb_path: Path) -> None:
    dpkg = shutil.which("dpkg")
    if not dpkg:
        raise RuntimeError("dpkg command not found to install .deb update")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        cmd = [dpkg, "-i", str(deb_path)]
    else:
        pkexec = shutil.which("pkexec")
        if not pkexec:
            raise PermissionError("pkexec not found; install update package with sudo dpkg -i")
        cmd = [pkexec, dpkg, "-i", str(deb_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "dpkg -i failed")


def _install_python_editable_or_upgrade(target_path: Path | None, package_spec: str | None) -> None:
    if target_path is not None:
        pip_cmd = [sys.executable, "-m", "pip", "install", "--no-deps", "-e", str(target_path)]
    else:
        pip_cmd = [sys.executable, "-m", "pip", "install", "--upgrade", str(package_spec)]

    flags = _subprocess_flags()
    pip_proc = subprocess.run(
        pip_cmd, capture_output=True, text=True, check=False, creationflags=flags
    )
    if pip_proc.returncode == 0:
        return

    uv_bin = shutil.which("uv")
    if uv_bin:
        if target_path is not None:
            uv_cmd = [uv_bin, "pip", "install", "--python", sys.executable, "--no-deps", "-e", str(target_path)]
        else:
            uv_cmd = [uv_bin, "pip", "install", "--python", sys.executable, "--upgrade", str(package_spec)]
        uv_proc = subprocess.run(
            uv_cmd, capture_output=True, text=True, check=False, creationflags=flags
        )
        if uv_proc.returncode == 0:
            return
        if target_path is not None:
            # Editable checkout already pulls live source via .pth; only fail if unusable.
            if (target_path / "src" / "hash_finder").is_dir():
                return
        raise RuntimeError(uv_proc.stderr.strip() or pip_proc.stderr.strip() or "Package update failed")

    if target_path is not None and (target_path / "src" / "hash_finder").is_dir():
        return
    raise RuntimeError(pip_proc.stderr.strip() or "pip update failed")


def _build_windows_update_script(
    new_exe: Path,
    target_path: Path,
    staging_dir: Path,
    wait_pid: int,
    relaunch: bool,
) -> str:
    clear_env_lines = "\n".join(
        f"[Environment]::SetEnvironmentVariable('{key}', $null, 'Process')"
        for key in _PYI_ENV_KEYS
    )
    relaunch_block = (
        f"    Start-Process -FilePath '{_ps_quote(target_path)}'\n" if relaunch else ""
    )
    return (
        f"Wait-Process -Id {int(wait_pid)} -Timeout 10 -ErrorAction SilentlyContinue\n"
        f"{clear_env_lines}\n"
        "$replaced = $false\n"
        "for ($i = 0; $i -lt 40; $i++) {\n"
        "    try {\n"
        f"        Move-Item -LiteralPath '{_ps_quote(new_exe)}' -Destination '{_ps_quote(target_path)}' -Force -ErrorAction Stop\n"
        "        $replaced = $true\n"
        "        break\n"
        "    } catch {\n"
        "        Start-Sleep -Milliseconds 250\n"
        "    }\n"
        "}\n"
        "if ($replaced) {\n"
        f"    Unblock-File -LiteralPath '{_ps_quote(target_path)}' -ErrorAction SilentlyContinue\n"
        f"{relaunch_block}"
        f"    Remove-Item -LiteralPath '{_ps_quote(staging_dir)}' -Recurse -Force -ErrorAction SilentlyContinue\n"
        "}\n"
    )


def apply_in_app_update(
    info: UpdateInfo,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
    relaunch: bool = True,
) -> UpdateApplyResult:
    """Download, verify, install, and optionally schedule relaunch for the current installation."""
    if not info.update_available:
        return UpdateApplyResult(False, False, "Already on the latest version.")

    mode, target_path = detect_install_mode()
    staging_dir = Path(tempfile.mkdtemp(prefix="hash-finder-update-"))

    if mode == "windows_exe":
        if not _can_write_dir(target_path.parent):
            raise PermissionError(f"Folder is not writable: {target_path.parent}")
        new_exe = download_and_verify_asset(
            info,
            "hash-finder-windows-x64.exe",
            staging_dir,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
        )
        helper = staging_dir / "apply_update.ps1"
        helper.write_text(
            _build_windows_update_script(new_exe, target_path, staging_dir, os.getpid(), relaunch),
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
                str(helper),
            ]
        )
        msg = (
            f"Updated to v{info.latest_version}. Restarting..."
            if relaunch
            else f"Updated to v{info.latest_version}."
        )
        return UpdateApplyResult(True, relaunch, msg)

    if mode == "linux_appimage":
        new_appimage = download_and_verify_asset(
            info,
            "hash-finder-linux-x86_64.AppImage",
            staging_dir,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
        )
        _replace_posix_binary(new_appimage, target_path)
        shutil.rmtree(staging_dir, ignore_errors=True)
        if relaunch:
            _spawn_detached([str(target_path)])
        msg = (
            f"Updated AppImage to v{info.latest_version}. Restarting..."
            if relaunch
            else f"Updated AppImage to v{info.latest_version}."
        )
        return UpdateApplyResult(True, relaunch, msg)

    if mode == "linux_deb":
        deb_asset = next(
            (name for name in info.assets if name.endswith("_amd64.deb")),
            None,
        )
        if deb_asset:
            deb_file = download_and_verify_asset(
                info,
                deb_asset,
                staging_dir,
                cancel_event=cancel_event,
                progress_callback=progress_callback,
            )
            _install_deb_package(deb_file)
            shutil.rmtree(staging_dir, ignore_errors=True)
            if relaunch:
                _spawn_detached([str(target_path)])
            msg = (
                f"Updated .deb package to v{info.latest_version}. Restarting..."
                if relaunch
                else f"Updated .deb package to v{info.latest_version}."
            )
            return UpdateApplyResult(True, relaunch, msg)
        mode = "linux_binary"

    if mode == "linux_binary":
        archive = download_and_verify_asset(
            info,
            "hash-finder-linux-x86_64.tar.gz",
            staging_dir,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
        )
        extracted = extract_linux_binary_from_tar_gz(archive, staging_dir)
        _replace_posix_binary(extracted, target_path)
        shutil.rmtree(staging_dir, ignore_errors=True)
        if relaunch:
            _spawn_detached([str(target_path)])
        msg = (
            f"Updated binary to v{info.latest_version}. Restarting..."
            if relaunch
            else f"Updated binary to v{info.latest_version}."
        )
        return UpdateApplyResult(True, relaunch, msg)

    if mode == "git_source":
        shutil.rmtree(staging_dir, ignore_errors=True)
        git_bin = _find_git_executable()
        if not git_bin:
            raise RuntimeError("git executable not found to pull latest update")
        pull = subprocess.run(
            [git_bin, "-C", str(target_path), "pull", "--ff-only"],
            capture_output=True,
            text=True,
            check=False,
            creationflags=_subprocess_flags(),
        )
        if pull.returncode != 0:
            raise RuntimeError(pull.stderr.strip() or pull.stdout.strip() or "git pull failed")
        _install_python_editable_or_upgrade(target_path, None)
        if relaunch:
            _spawn_detached([sys.executable, "-m", "hash_finder.main"], cwd=target_path)
        msg = (
            f"Updated source install to v{info.latest_version}. Restarting..."
            if relaunch
            else f"Updated source install to v{info.latest_version}."
        )
        return UpdateApplyResult(True, relaunch, msg)

    # pip_package
    shutil.rmtree(staging_dir, ignore_errors=True)
    _install_python_editable_or_upgrade(
        None, f"git+https://github.com/{GITHUB_REPO}.git@v{info.latest_version}"
    )
    if relaunch:
        _spawn_detached([sys.executable, "-m", "hash_finder.main"])
    msg = (
        f"Updated package to v{info.latest_version}. Restarting..."
        if relaunch
        else f"Updated package to v{info.latest_version}."
    )
    return UpdateApplyResult(True, relaunch, msg)
