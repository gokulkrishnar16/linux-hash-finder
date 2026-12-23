"""Cross-platform 1-click file manager context-menu installer (Windows Explorer + Linux desktop)."""

from __future__ import annotations

import os
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]

_WIN_FILE_KEY = r"Software\Classes\*\shell\HashFinder"
_WIN_DIR_KEY = r"Software\Classes\Directory\shell\HashFinder"


@dataclass(frozen=True, slots=True)
class ShellMenuStatus:
    """Result returned by checking, installing, or removing file manager context entries."""

    installed: bool
    platform_name: str
    targets: tuple[str, ...]
    message: str


def _resolve_launch_parts() -> tuple[str, str]:
    """Return (executable, arg_prefix) for launching the GUI from a context menu."""
    if getattr(sys, "frozen", False):
        appimage = os.environ.get("APPIMAGE")
        exe_path = Path(appimage).resolve() if appimage else Path(sys.executable).resolve()
        return (str(exe_path), "")

    exe_path = Path(sys.executable).resolve()
    if os.name == "nt":
        pythonw = exe_path.with_name("pythonw.exe")
        chosen = pythonw if pythonw.is_file() else exe_path
        return (str(chosen), "-m hash_finder.main")

    local_bin = Path.home() / ".local" / "bin" / "hash-finder"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return (str(local_bin), "")
    return (str(exe_path), "-m hash_finder.main")


def _windows_command_str(placeholder: str) -> str:
    exe, prefix = _resolve_launch_parts()
    if prefix:
        return f'"{exe}" {prefix} "{placeholder}"'
    return f'"{exe}" "{placeholder}"'


def _windows_icon_str() -> str:
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve())
    repo_ico = Path(__file__).resolve().parents[3] / "packaging" / "hash-finder.ico"
    if repo_ico.is_file():
        return str(repo_ico)
    return str(Path(sys.executable).resolve())


def _linux_desktop_exec(placeholder: str) -> str:
    exe, prefix = _resolve_launch_parts()
    quoted_exe = shlex.quote(exe)
    if prefix:
        return f"{quoted_exe} {prefix} {placeholder}"
    return f"{quoted_exe} {placeholder}"


def _linux_menu_paths(data_home: Path | None = None) -> tuple[Path, Path, Path]:
    base = data_home or Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    nautilus = base / "nautilus" / "scripts" / "Check Hash with Hash Finder"
    nemo = base / "nemo" / "actions" / "hash-finder.nemo_action"
    dolphin = base / "kio" / "servicemenus" / "hash-finder.desktop"
    return (nautilus, nemo, dolphin)


def is_shell_menu_installed(
    *,
    platform_override: str | None = None,
    linux_data_home: Path | None = None,
) -> bool:
    """Return True if user-level right-click file manager entries are currently registered."""
    plat = platform_override or os.name
    if plat == "nt":
        if winreg is None:
            return False
        for key_path in (_WIN_FILE_KEY, _WIN_DIR_KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{key_path}\\command"):
                    pass
            except OSError:
                return False
        return True

    nautilus, nemo, dolphin = _linux_menu_paths(linux_data_home)
    return nautilus.is_file() or nemo.is_file() or dolphin.is_file()


def install_shell_menu(
    *,
    platform_override: str | None = None,
    linux_data_home: Path | None = None,
) -> ShellMenuStatus:
    """Register user-level right-click file & folder actions without admin/sudo."""
    plat = platform_override or os.name
    if plat == "nt":
        if winreg is None:
            raise RuntimeError("winreg unavailable on this platform")
        icon_val = _windows_icon_str()
        for key_path, label, placeholder in (
            (_WIN_FILE_KEY, "Check Hash with Hash Finder", "%1"),
            (_WIN_DIR_KEY, "Scan Folder with Hash Finder", "%V"),
        ):
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, label)
                winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, icon_val)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{key_path}\\command") as cmd_key:
                winreg.SetValueEx(cmd_key, "", 0, winreg.REG_SZ, _windows_command_str(placeholder))
        return ShellMenuStatus(
            installed=True,
            platform_name="windows",
            targets=(f"HKCU\\{_WIN_FILE_KEY}", f"HKCU\\{_WIN_DIR_KEY}"),
            message="Added Windows Explorer right-click menu entries.",
        )

    nautilus, nemo, dolphin = _linux_menu_paths(linux_data_home)
    exe, prefix = _resolve_launch_parts()
    quoted_exe = shlex.quote(exe)
    cmd_call = f"{quoted_exe} {prefix}" if prefix else quoted_exe

    nautilus.parent.mkdir(parents=True, exist_ok=True)
    nautilus.write_text(
        "#!/usr/bin/env bash\n"
        'TARGET="${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS%%$\'\\n\'*}"\n'
        '[ -z "$TARGET" ] && TARGET="${PWD}"\n'
        f'exec {cmd_call} "$TARGET" >/dev/null 2>&1 &\n',
        encoding="utf-8",
    )
    os.chmod(nautilus, 0o755)

    nemo.parent.mkdir(parents=True, exist_ok=True)
    nemo.write_text(
        "[Nemo Action]\n"
        "Name=Check Hash with Hash Finder\n"
        "Comment=Compute hashes or scan directory with Linux Hash Finder\n"
        f"Exec={_linux_desktop_exec('%F')}\n"
        "Icon-Name=hash-finder\n"
        "Selection=s\n"
        "Extensions=any;\n",
        encoding="utf-8",
    )

    dolphin.parent.mkdir(parents=True, exist_ok=True)
    dolphin.write_text(
        "[Desktop Entry]\n"
        "Type=Service\n"
        "MimeType=all/all;inode/directory;\n"
        "Actions=openWithHashFinder;\n\n"
        "[Desktop Action openWithHashFinder]\n"
        "Name=Check Hash with Hash Finder\n"
        "Icon=hash-finder\n"
        f"Exec={_linux_desktop_exec('%f')}\n",
        encoding="utf-8",
    )
    os.chmod(dolphin, 0o755)

    return ShellMenuStatus(
        installed=True,
        platform_name="linux",
        targets=(str(nautilus), str(nemo), str(dolphin)),
        message="Added right-click actions for Nautilus, Nemo, and KDE Dolphin.",
    )


def _delete_win_key_tree(key_path: str) -> None:
    if winreg is None:
        return
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f"{key_path}\\command")
    except OSError:
        pass
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
    except OSError:
        pass


def remove_shell_menu(
    *,
    platform_override: str | None = None,
    linux_data_home: Path | None = None,
) -> ShellMenuStatus:
    """Remove user-level right-click file & folder context-menu entries cleanly."""
    plat = platform_override or os.name
    if plat == "nt":
        _delete_win_key_tree(_WIN_FILE_KEY)
        _delete_win_key_tree(_WIN_DIR_KEY)
        return ShellMenuStatus(
            installed=False,
            platform_name="windows",
            targets=(f"HKCU\\{_WIN_FILE_KEY}", f"HKCU\\{_WIN_DIR_KEY}"),
            message="Removed Windows Explorer right-click menu entries.",
        )

    nautilus, nemo, dolphin = _linux_menu_paths(linux_data_home)
    for path in (nautilus, nemo, dolphin):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    return ShellMenuStatus(
        installed=False,
        platform_name="linux",
        targets=(str(nautilus), str(nemo), str(dolphin)),
        message="Removed Linux file manager right-click menu entries.",
    )
