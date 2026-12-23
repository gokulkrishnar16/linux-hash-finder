"""Application entry point for Linux Hash Finder (GUI + Headless CLI)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __app_name__, __version__
from .cli import CLI_SUBCOMMANDS, run_cli
from .core.i18n import SUPPORTED_LANGUAGES


def _parse_gui_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hash-finder",
        description=(
            "Cross-platform GUI & headless CLI for file hashing, target-hash search, "
            "duplicate detection, manifest/GPG verification, and hash identification. "
            "CLI subcommands: hash, search, duplicates, verify, identify, gpg, update, encode, decode, password, shell-menu."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="Optional file or directory to load in the GUI on startup",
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
    effective_argv = sys.argv[1:] if argv is None else list(argv)

    # Dispatch headless CLI subcommands without importing PySide6
    if effective_argv and effective_argv[0] in CLI_SUBCOMMANDS:
        return run_cli(effective_argv)

    args = _parse_gui_args(effective_argv)

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from .core.updater import load_theme_pref
    from .gui.main_window import MainWindow
    from .gui.theme import apply_app_theme

    app = QApplication(sys.argv if argv is None else ["hash-finder", *argv])
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName("hash-finder")
    apply_app_theme(load_theme_pref(), app)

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
