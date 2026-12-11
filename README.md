# Linux Hash Finder

[![CI](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/ci.yml/badge.svg)](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/ci.yml)
[![Release](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/release.yml/badge.svg)](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00FF9D.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](https://www.python.org/downloads/)

A modern dark-themed **PySide6** desktop GUI for **Linux and Windows** to calculate and verify file/text hashes, search directories for files matching a target hash, detect duplicate files safely, and identify unknown hash formats.

---

## Pre-Built Downloads (No Python Required)

Download standalone executables from [GitHub Releases](https://github.com/gokulkrishnar16/linux-hash-finder/releases) (automatically built by GitHub Actions on every `v*` tag):

- **Windows:** `hash-finder-windows-x64.exe`
- **Linux (x86_64):** `hash-finder-linux-x86_64.tar.gz`
- **Checksums:** `SHA256SUMS.txt` (verify your download before running!)

---

## Features

1. **Hash Calculator & Checksum Verifier**
   - Drag-and-drop files or type live UTF-8 text.
   - Computes `MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`, `BLAKE2b`, `BLAKE2s`, and `CRC32` in a single streaming pass (256 KiB buffer for large ISOs and archives).
   - Paste an expected checksum or load GNU/BSD checksum files (`SHA256SUMS`, `.sha256`, `.md5`) for instant `MATCH` / `MISMATCH` verification.
   - Copy individual digests, toggle uppercase hex, or export all digests to a `.txt` file.

2. **Find Files by Target Hash**
   - Scan any directory tree for one or multiple target hashes (one per line).
   - Auto-detects candidate algorithms from hex digest length, or lets you pick a specific algorithm.
   - Filters: recursive scan, hidden files (`.*`), symlinks, file extensions (`.iso, .deb, .tar.gz`), and minimum file size (KB).
   - Automatically skips Linux virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`) when scanning `/`.
   - Export matched files to **CSV** or **JSON**.

3. **Duplicate File Finder (3-Stage Pipeline)**
   - **Stage 1:** Group files by exact byte size.
   - **Stage 2:** Compute fast partial BLAKE2b (head + tail) for size collisions.
   - **Stage 3:** Confirm duplicates with a full cryptographic hash (`BLAKE2b`, `SHA-256`, `SHA-512`, `MD5`, `SHA-1`).
   - Quick-select helpers (**Keep Oldest**, **Keep Shortest Path**) and safe Trash/Recycle Bin integration (Freedesktop.org `gio trash` / `~/.local/share/Trash` on Linux, Windows Recycle Bin via Shell API on Windows) with confirmation.

4. **Hash Type Identifier & Local Wordlist Lookup**
   - Identifies modular crypt, KDF, and raw digest formats (`bcrypt`, `Argon2`, `yescrypt $y$`, `sha512crypt $6$`, `sha256crypt $5$`, `md5crypt $1$`, `Apache APR1`, `Django PBKDF2`, `MySQL`, `LDAP SSHA`, `OCI/Docker sha256:`, `NTLM`, `MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `BLAKE2b`, `CRC32`) with Hashcat mode and John the Ripper format hints.
   - Includes a cancellable local wordlist lookup tool (`MD5`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3`, `BLAKE2`, and `NTLM`) for authorized local audits and recovery.

---

## Requirements

- **OS:** Linux (Ubuntu, Debian, Kali, Linux Mint, Fedora, Arch), Windows 10/11, or WSL2
- **Python:** 3.10 or newer
- **GUI Runtime:** PySide6 (includes Qt6 runtime; minimal Linux installs also need `libxcb-cursor0`, `libegl1`, `libxkbcommon-x11-0`, and `libgl1`)

### Distro System Packages (Optional Pre-Check)
`install.sh` checks and installs missing `python3-venv` and Qt `xcb` packages automatically, or you can install them upfront:

- **Ubuntu / Debian / Kali / Mint:**
  ```bash
  sudo apt-get update && sudo apt-get install -y git python3-venv python3-pip libxcb-cursor0 libegl1 libxkbcommon-x11-0 libgl1
  ```
- **Fedora:**
  ```bash
  sudo dnf install -y git python3 python3-pip xcb-util-cursor mesa-libEGL
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S --needed git python python-pip xcb-util-cursor
  ```

---

## Installation

### Option 1: Native Linux (Recommended)

```bash
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
chmod +x install.sh
./install.sh
```

What `install.sh` does:
1. Verifies Python 3.10+ and installs missing `python3-venv` / Qt `libxcb-cursor0` packages if needed.
2. Creates an isolated virtual environment in `.venv/` inside the project folder.
3. Installs `linux-hash-finder` and `PySide6`.
4. Symlinks `~/.local/bin/hash-finder` and installs the desktop entry (`~/.local/share/applications/hash-finder.desktop`) and SVG icon.

---

### Option 2: Windows Subsystem for Linux (WSL / Kali WSL / Ubuntu WSL)

Clone into your Linux home folder (`~/linux-hash-finder`) rather than running inside `/mnt/c` for much faster filesystem performance:

```bash
# Clean up any accidental ~/.venv if you created one earlier
cd ~
deactivate 2>/dev/null || true
rm -rf ~/.venv

# Clone from GitHub (or from your local Windows path: /mnt/c/Users/<you>/.../linux-hash-finder)
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git ~/linux-hash-finder
cd ~/linux-hash-finder

chmod +x install.sh
./install.sh
```

If launching on minimal Kali/Ubuntu WSL reports a missing OpenGL library (`libGL.so.1`), run:

```bash
sudo apt-get update && sudo apt-get install -y libgl1 libxcb-cursor0 libegl1 libxkbcommon-x11-0
```

> **Note:** Windows 11 WSL2 includes **WSLg** so GUI windows open natively. On Windows 10 WSL, run an X server on Windows (such as VcXsrv or X410) and set `DISPLAY` before launching.

---

### Option 3: Windows 10 / 11 (Native)

```powershell
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

What `install.ps1` does:
1. Creates `.venv\` and installs `linux-hash-finder` + `PySide6` (uses `uv` if available, otherwise `py -3`/`python`).
2. Creates a **Hash Finder** shortcut in your Windows Start Menu (launched via `pythonw.exe` with no console window).

Launch on Windows anytime:
- Open **Hash Finder** from the Windows Start Menu, or double-click `run_windows.bat`.
- Or run from PowerShell:
  ```powershell
  .\.venv\Scripts\pythonw.exe -m hash_finder.main
  ```
- Pass a file or folder directly on launch:
  ```powershell
  .\.venv\Scripts\pythonw.exe -m hash_finder.main "C:\Users\you\Downloads"
  ```

---

### Option 4: Manual Virtual Environment Install

Make sure you are inside the `linux-hash-finder` directory (where `pyproject.toml` lives):

```bash
cd linux-hash-finder
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
hash-finder
```

---

## Usage

### Launching the App

- From your Linux application menu: search for **Linux Hash Finder**.
- From terminal:
  ```bash
  hash-finder
  ```
  If `~/.local/bin` is not yet in your `$PATH`, run:
  ```bash
  ~/.local/bin/hash-finder
  ```
- Open directly with a target file or directory:
  ```bash
  hash-finder ~/Downloads/ubuntu.iso   # Opens Hash Calculator and hashes the file
  hash-finder ~/Downloads              # Pre-fills Find by Hash & Duplicate Finder
  ```

### Quick Test Checksums

To test the **Hash Calculator** (`Text Mode` -> type `linux` with no trailing newline):
- **MD5:** `e206a54e97690cce50cc872dd70ee896`
- **SHA-1:** `ba324ca7b1c77fc20bb970d5aff6eea9377918a5`
- **SHA-256:** `caf90169eefa5f807d577486b9f795ab86ae2983c5c20806cff959117e90af18`
- **CRC32:** `9211474f`

---

## Running Tests

Install dev dependencies (`pytest` and `pytest-qt`) and run the suite with offscreen Qt rendering:

```bash
cd linux-hash-finder
source .venv/bin/activate
pip install -e ".[dev]"
QT_QPA_PLATFORM=offscreen pytest -v
```

---

## Troubleshooting

- **`ERROR: file:///home/<user> does not appear to be a Python project: neither 'setup.py' nor 'pyproject.toml' found`**
  You ran `pip install -e .` outside the repository folder. Run `cd ~/linux-hash-finder` first (confirm `ls pyproject.toml` exists), then run `./install.sh` or `pip install -e .`.

- **`hash-finder: command not found`**
  `~/.local/bin` is not in your `$PATH` yet. Run `~/.local/bin/hash-finder`, or add this line to `~/.bashrc` / `~/.zshrc` and reload your shell:
  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  ```

- **`/usr/bin/env: 'bash\r': No such file or directory`**
  Line endings were converted to Windows CRLF during a manual copy. Fix with:
  ```bash
  sed -i 's/\r$//' install.sh
  chmod +x install.sh
  ./install.sh
  ```

- **`qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`**
  Install the missing Qt X11 cursor and EGL runtime libraries:
  ```bash
  sudo apt-get update && sudo apt-get install -y libxcb-cursor0 libegl1 libxkbcommon-x11-0 libgl1
  ```

---

## Privacy & Security

- **100% Offline, Zero Telemetry:** This application makes zero network calls at runtime. No file paths, hashes, text inputs, or usage analytics are ever collected or transmitted.
- **No Persistent Usage Logs:** Scanned paths and entered hashes stay in memory for the current session only.
- **Safe File Handling:** Duplicate cleanup always asks for confirmation and moves files to the OS Trash / Windows Recycle Bin instead of permanently deleting them, without dereferencing symlinks.
- **Export Awareness:** If you export search results (CSV/JSON) or hash reports (`.txt`), those local files include full file paths on your disk. Review them before sharing publicly.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, and release tagging instructions.

---

## Uninstall

**Linux:**
```bash
rm -f ~/.local/bin/hash-finder
rm -f ~/.local/share/applications/hash-finder.desktop
rm -f ~/.local/share/icons/hicolor/scalable/apps/hash-finder.svg
rm -rf ~/linux-hash-finder
```

**Windows (PowerShell):**
```powershell
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Hash Finder.lnk" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\linux-hash-finder
```

## License

MIT License. See [LICENSE](LICENSE).
