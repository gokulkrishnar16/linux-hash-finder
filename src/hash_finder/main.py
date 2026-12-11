"""Application entry point for Linux Hash Finder."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from . import __app_name__, __version__
from .core.i18n import SUPPORTED_LANGUAGES
from .gui.main_window import MainWindow
from .gui.theme import APP_STYLESHEET


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hash-finder",
        description="Linux GUI utility for file hashing, target-hash search, duplicate detection, and hash identification.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="Optional file or directory to load on startup",
    )
    parser.add_argument(
        "--lang",
        choices=[code for code, _, _ in SUPPORTED_LANGUAGES],
        default="en",
        help="Initial UI language code (default: en)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    app = QApplication(sys.argv if argv is None else ["hash-finder", *argv])
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName("hash-finder")
    app.setStyleSheet(APP_STYLESHEET)

    icon_candidates = [
        Path(__file__).resolve().parents[2] / "packaging" / "hash-finder.svg",
        Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps" / "hash-finder.svg",
    ]
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = Path(sys._MEIPASS)
        icon_candidates.insert(0, meipass / "packaging" / "hash-finder.svg")
        icon_candidates.insert(1, meipass / "packaging" / "hash-finder.png")
    for icon_path in icon_candidates:
        if icon_path.is_file():
            app.setWindowIcon(QIcon(str(icon_path)))
            break
    else:
        theme_icon = QIcon.fromTheme("hash-finder")
        if not theme_icon.isNull():
            app.setWindowIcon(theme_icon)

    initial_path = Path(args.path).expanduser().resolve() if args.path else None
    window = MainWindow(initial_path=initial_path)
    if args.lang != "en":
        window.apply_language(args.lang)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
