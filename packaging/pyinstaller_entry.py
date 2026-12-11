"""Standalone entry point wrapper for PyInstaller builds."""

from hash_finder.main import main

if __name__ == "__main__":
    raise SystemExit(main())
