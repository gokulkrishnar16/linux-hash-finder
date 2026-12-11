"""Cross-platform Trash / Recycle Bin support (Linux Freedesktop + Windows Shell)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import shutil
import subprocess
import urllib.parse
from datetime import datetime
from pathlib import Path


def _freedesktop_trash_dir() -> Path:
    data_home = os.environ.get("XDG_DATA_HOME", "")
    if data_home and Path(data_home).is_absolute():
        base = Path(data_home)
    else:
        base = Path.home() / ".local" / "share"
    return base / "Trash"


def _unique_trash_name(files_dir: Path, info_dir: Path, original_name: str) -> str:
    candidate = original_name
    counter = 1
    while (files_dir / candidate).exists() or (info_dir / f"{candidate}.trashinfo").exists():
        stem = Path(original_name).stem
        suffix = Path(original_name).suffix
        candidate = f"{stem}.{counter}{suffix}"
        counter += 1
    return candidate


def _windows_recycle_bin(path: Path) -> Path:
    """Move a file to the Windows Recycle Bin using SHFileOperationW."""
    class _SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", wintypes.LPVOID),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    FO_DELETE = 0x0003
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_NOERRORUI = 0x0400

    # Double-null-terminated string buffer required by SHFileOperationW
    from_buf = ctypes.create_unicode_buffer(str(path) + "\0")
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.cast(from_buf, wintypes.LPCWSTR)
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if result != 0 or op.fAnyOperationsAborted:
        raise OSError(f"Windows Recycle Bin operation failed with code {result}")
    return path


def move_to_trash(target: str | Path) -> Path:
    """
    Move a regular file safely to Trash / Recycle Bin without dereferencing symlinks.

    - On Windows (unless XDG_DATA_HOME is explicitly set): uses Windows Recycle Bin.
    - On Linux: tries `gio trash -- <path>`, then Freedesktop.org `~/.local/share/Trash`.
    """
    # Use abspath instead of resolve() so symlinks are never dereferenced to their target
    path = Path(os.path.abspath(target))
    if not path.exists() and not path.is_symlink():
        raise FileNotFoundError(f"File not found: {path}")
    if path.is_dir() and not path.is_symlink():
        raise IsADirectoryError(f"Refusing to trash a directory: {path}")

    if os.name == "nt" and not os.environ.get("XDG_DATA_HOME"):
        return _windows_recycle_bin(path)

    if os.name == "posix":
        gio = shutil.which("gio")
        if gio:
            proc = subprocess.run(
                [gio, "trash", "--", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return _freedesktop_trash_dir() / "files" / path.name

    trash_dir = _freedesktop_trash_dir()
    files_dir = trash_dir / "files"
    info_dir = trash_dir / "info"
    files_dir.mkdir(parents=True, exist_ok=True)
    info_dir.mkdir(parents=True, exist_ok=True)

    trash_name = _unique_trash_name(files_dir, info_dir, path.name)
    dest_file = files_dir / trash_name
    info_file = info_dir / f"{trash_name}.trashinfo"

    deletion_date = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    encoded_path = urllib.parse.quote(str(path), safe="/")
    info_content = (
        "[Trash Info]\n"
        f"Path={encoded_path}\n"
        f"DeletionDate={deletion_date}\n"
    )
    info_file.write_text(info_content, encoding="utf-8")

    try:
        shutil.move(str(path), str(dest_file))
    except Exception:
        if info_file.exists():
            info_file.unlink(missing_ok=True)
        raise

    return dest_file
