# Linux Hash Finder

A modern dark-themed **PySide6** desktop GUI for Linux to calculate and verify file/text hashes, search directories for files matching a target hash, detect duplicate files cleanly, and identify unknown hash strings.

## Features

1. **Hash Calculator & Checksum Verifier**
   - Drag-and-drop files or type live UTF-8 text.
   - Computes `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`, `BLAKE2b`, `BLAKE2s`, and `CRC32` in a single streaming pass (256 KiB chunks).
   - Paste an expected checksum or load GNU/BSD checksum files (`SHA256SUMS`, `.sha256`, `.md5`) for instant `MATCH` / `MISMATCH` verification.

2. **Find Files by Target Hash**
   - Scan any directory tree for one or multiple target hashes (auto-detects algorithm by digest length or lets you pick explicitly).
   - Filters: recursive, hidden files, symlinks, extension filters (`.iso, .deb, .tar.gz`), and minimum file size.
   - Skips virtual Linux pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/run`) when scanning `/`.
   - Exports results to CSV or JSON.

3. **Duplicate File Finder (3-Stage Pipeline)**
   - **Stage 1:** Group files by exact byte size.
   - **Stage 2:** Compute fast partial BLAKE2b (head + tail) for size collisions.
   - **Stage 3:** Confirm duplicates with a full cryptographic hash (`BLAKE2b`, `SHA-256`, `SHA-512`, `MD5`, `SHA-1`).
   - Quick-select helpers ("Keep Oldest", "Keep Shortest Path") and safe Freedesktop.org **Move to Trash** (`gio trash` / `~/.local/share/Trash`).

4. **Hash Type Identifier & Local Wordlist Lookup**
   - Identifies 20+ modular crypt and raw digest formats (`bcrypt`, `Argon2`, `yescrypt $y$`, `sha512crypt $6$`, `sha256crypt $5$`, `md5crypt $1$`, `NTLM`, `MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `BLAKE2b`, `OCI/Docker sha256:`, etc.) with Hashcat mode & John the Ripper format hints.
   - Includes a cancellable local wordlist lookup tool for authorized audits and recovery.

## Requirements & Linux Installation

### System Dependencies
- Python 3.10+
- Qt6 runtime libraries (bundled with `PySide6` wheels; on minimal Linux installs, ensure `libxcb-cursor0` / `libegl1` / `libxkbcommon-x11-0` are installed):
  - **Ubuntu / Debian:** `sudo apt install python3-venv python3-pip libxcb-cursor0 libegl1 libxkbcommon-x11-0`
  - **Fedora:** `sudo dnf install python3 python3-pip mesa-libEGL xcb-util-cursor`
  - **Arch:** `sudo pacman -S python python-pip xcb-util-cursor`

### Quick Install (Linux)

```bash
chmod +x install.sh
./install.sh
```

`install.sh` automatically checks for Python 3.10+, installs missing `python3-venv` / `libxcb-cursor0` system packages on Debian/Ubuntu/Fedora/Arch if needed, builds `.venv`, and installs the desktop launcher to `~/.local/share/applications/hash-finder.desktop`.

If you downloaded the files on Windows and see `\r` / `bad interpreter` errors on Linux, normalize line endings first:

```bash
sed -i 's/\r$//' install.sh
chmod +x install.sh
./install.sh
```

Or run manually in a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
hash-finder
```

You can also pass a file or folder directly on launch (great for file manager right-click actions):

```bash
hash-finder ~/Downloads/ubuntu.iso
hash-finder ~/Downloads
```

## Running Tests

```bash
pip install -e ".[dev]"
pytest -v
```
