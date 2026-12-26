"""Package Chrome/Edge and Firefox MV3 ZIP archives for the browser extension."""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / "browser-extension"

COMMON_FILES: tuple[str, ...] = (
    "background.js",
    "popup.html",
    "popup.css",
    "popup.js",
    "lib/hash_algorithms.js",
    "lib/identifier.js",
    "lib/codec.js",
    "lib/passwords.js",
    "icons/icon16.png",
    "icons/icon48.png",
    "icons/icon128.png",
)


def build_extension_archives(out_dir: Path | None = None) -> tuple[Path, Path]:
    dest = out_dir or (ROOT / "dist")
    dest.mkdir(parents=True, exist_ok=True)

    chromium_zip = dest / "hash-finder-extension-chrome-edge.zip"
    firefox_zip = dest / "hash-finder-extension-firefox.zip"

    for zip_path, manifest_rel in (
        (chromium_zip, "manifest.json"),
        (firefox_zip, "manifest.firefox.json"),
    ):
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            manifest_src = EXT_DIR / manifest_rel
            if not manifest_src.is_file():
                raise FileNotFoundError(f"Missing manifest: {manifest_src}")
            zf.write(manifest_src, arcname="manifest.json")
            for rel in COMMON_FILES:
                src = EXT_DIR / rel
                if not src.is_file():
                    raise FileNotFoundError(f"Missing extension asset: {src}")
                zf.write(src, arcname=rel)

    return (chromium_zip, firefox_zip)


if __name__ == "__main__":
    c_zip, f_zip = build_extension_archives()
    print(f"Built Chromium/Edge extension: {c_zip}")
    print(f"Built Firefox extension      : {f_zip}")
