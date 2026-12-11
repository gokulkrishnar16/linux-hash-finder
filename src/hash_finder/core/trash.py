"""Safe Freedesktop.org Trash support for Linux (with cross-platform fallback)."""

from __future__ import annotations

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


def move_to_trash(target: str | Path) -> Path:
    """
    Move a regular file safely to the user's Trash without dereferencing symlinks.

    On Linux, tries `gio trash` first, then writes a spec-compliant
    Freedesktop.org Trash entry under `~/.local/share/Trash`.
    Returns the destination path inside Trash.
    """
    # Use abspath instead of resolve() so symlinks are never dereferenced to their target
    path = Path(os.path.abspath(target))
    if not path.exists() and not path.is_symlink():
        raise FileNotFoundError(f"File not found: {path}")
    if path.is_dir() and not path.is_symlink():
        raise IsADirectoryError(f"Refusing to trash a directory: {path}")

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
