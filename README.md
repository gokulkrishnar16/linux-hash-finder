<div align="center">

<img src="packaging/hash-finder.png" width="96" height="96" alt="Linux Hash Finder Logo" />

# Linux Hash Finder

**Cross-platform PySide6 & headless CLI integrity, duplicate detection, and hash audit suite for Linux and Windows.**

[![CI](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/ci.yml/badge.svg)](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/ci.yml)
[![Release](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/release.yml/badge.svg)](https://github.com/gokulkrishnar16/linux-hash-finder/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00FF9D.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](https://www.python.org/downloads/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20WSL2-8B949E.svg)](#installation)
[![Built With](https://img.shields.io/badge/Built%20with-AI%20Vibe%20Coding-A855F7.svg)](#ai-vibe-coding-disclosure)

[Downloads](#pre-built-downloads) •
[Demo & Screenshots](#demo--screenshots) •
[Features](#features) •
[Installation](#installation) •
[Usage](#usage) •
[Privacy & Security](#privacy--security) •
[Contributing](CONTRIBUTING.md)

</div>

---

## Overview

**Linux Hash Finder** brings everyday file verification, target-hash directory search, 3-stage duplicate cleanup, and hash type identification into one dark-themed desktop interface built with **Python** and **PySide6**.

> [!NOTE]
> **Local Processing & Zero Telemetry:** Every hash computation, directory scan, and wordlist lookup runs 100% locally on your machine. When **Auto-check updates** is enabled in the sidebar, the app makes a single read-only GET request to GitHub's public `releases/latest` API (no telemetry or local data sent). Clicking **Update Now** downloads the release asset inside the app, verifies it against `SHA256SUMS.txt`, installs it, and restarts without opening a browser; uncheck it at any time for strictly offline mode.

---

## Demo & Screenshots

<div align="center">

![Linux Hash Finder Demo](docs/screenshots/demo.gif)

*[Download Full HD MP4 Walkthrough](docs/demo.mp4)*

</div>

| **Hash Calculator & Verifier** | **Find Files by Target Hash** |
| :---: | :---: |
| ![Hash Calculator](docs/screenshots/calculator.png) | ![Find by Hash](docs/screenshots/search.png) |
| **3-Stage Duplicate Finder** | **Hash Identifier & Wordlist Lookup** |
| ![Duplicate Finder](docs/screenshots/duplicates.png) | ![Hash Identifier](docs/screenshots/identifier.png) |
| **Encoder / Decoder (Dark Theme)** | **Daylight Studio (Light Theme)** |
| ![Encoder Decoder Dark](docs/screenshots/codec.png) | ![Daylight Studio Light](docs/screenshots/light_mode.png) |

---

## Features

| Tool | What It Does | Highlights |
| :--- | :--- | :--- |
| **Hash Calculator** | Compute & verify checksums, HMACs, GPG sigs & manifests | Drag-and-drop files/folders, 256 KiB streaming, `HMAC-SHA256`, batch `SHA256SUMS` verify, `.sig`/`.asc` GPG verify |
| **Find by Hash** | Search directory trees for one or multiple target hashes | Multi-core parallel scan, Auto algorithm inference, extension/size/hidden & dev-folder exclusions, CSV/JSON |
| **Duplicate Finder** | Find identical files fast with a 3-stage pipeline | Parallel Size -> Partial BLAKE2b -> Full hash, dev-folder exclusions, "Keep Oldest", OS Trash / Recycle Bin |
| **Hash Identifier** | Identify unknown hashes & run local wordlist checks | 20+ formats (`bcrypt`, `Argon2`, `yescrypt`, `$6$`, `$5$`, `$1$`, `NTLM`, `SHA-256`, `BLAKE2b`), Hashcat & John hints |
| **Encoder / Decoder** | Encode, decode & inspect data offline | `Base64` (Standard & URL-Safe), `Base32`, `Base85`, `Hex`, `Binary`, `Decimal`, `URL`, `HTML`, `Gzip+Base64`, `ROT13`, `Morse`, `JSON`, `Epoch`, `JWT Decoder`, File -> Base64/Hex |
| **Passwords & Entropy** | Generate CSPRNG passwords & test strength offline | Cryptographic `secrets` generator (`8-128` chars / passphrases), entropy bits, GPU crack-time estimate, 1-click OS Right-Click Menu toggle |

### Supported Algorithms & Languages

- **Algorithms:** `MD5` · `SHA-1` · `SHA-224` · `SHA-256` · `SHA-384` · `SHA-512` · `SHA3-256` · `SHA3-512` · `BLAKE2b` · `BLAKE2s` · `CRC32` · `HMAC-*` · `NTLM` *(wordlist mode)*
- **Themes (Live Sidebar Switcher):** `System (Device)` auto-sync, `Dark`, and `Light` studio palettes
- **Languages (Live Sidebar Switcher):** English (`en`), Español (`es`), Français (`fr`), Deutsch (`de`), हिन्दी (`hi`), தமிழ் (`ta`), 简体中文 (`zh`), العربية (`ar` with automatic RTL layout)

---

## Pre-Built Downloads (Latest Release Only)

No Python setup required. Always download the **[Latest Release](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest)** so you start with the newest features and verified in-app self-updater:

| **Platform** | **Direct Latest Download** | **Notes** |
| :--- | :--- | :--- |
| **Windows (x64)** | [`hash-finder-windows-x64.exe`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/hash-finder-windows-x64.exe) | Single-file executable with Windows PE metadata & SLSA provenance |
| **Linux (Debian/Ubuntu/Kali)** | [`linux-hash-finder_<ver>_amd64.deb`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest) | Native `.deb` package (`sudo apt install ./linux-hash-finder_*.deb`) |
| **Linux (Portable AppImage)** | [`hash-finder-linux-x86_64.AppImage`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/hash-finder-linux-x86_64.AppImage) | Portable single-file AppImage (`chmod +x` and run on any distro) |
| **Linux (Tarball)** | [`hash-finder-linux-x86_64.tar.gz`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/hash-finder-linux-x86_64.tar.gz) | Standalone binary + `.desktop` file + SVG icon |
| **Browser Extension (Chrome/Edge/Brave)** | [`hash-finder-extension-chrome-edge.zip`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/hash-finder-extension-chrome-edge.zip) | 100% offline MV3 extension (file/text verify, right-click decode, JWT, passwords) |
| **Browser Extension (Firefox)** | [`hash-finder-extension-firefox.zip`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/hash-finder-extension-firefox.zip) | Firefox MV3 add-on (`manifest.firefox.json`) |
| **Verification** | [`SHA256SUMS.txt`](https://github.com/gokulkrishnar16/linux-hash-finder/releases/latest/download/SHA256SUMS.txt) | Verify downloaded binaries before running |

> [!TIP]
> **Quick Linux Run:** For Debian/Ubuntu/Kali, install with `sudo apt install ./linux-hash-finder_*_amd64.deb` then run `hash-finder`. For any Linux distro without installing, run `chmod +x hash-finder-linux-x86_64.AppImage && ./hash-finder-linux-x86_64.AppImage`.

<details>
<summary><strong>Windows SmartScreen, Smart App Control & Code Signing Guide</strong></summary>

- **Verify Checksum & Provenance:** Always verify `hash-finder-windows-x64.exe` against `SHA256SUMS.txt` (`Get-FileHash .\hash-finder-windows-x64.exe -Algorithm SHA256`) or GitHub attestation (`gh attestation verify hash-finder-windows-x64.exe --owner gokulkrishnar16`).
- **Windows SmartScreen ("Windows protected your PC"):** New open-source executables without a commercial/Microsoft Trusted Signing certificate trigger SmartScreen until reputation builds. If you verified the SHA-256 checksum, click **More info** -> **Run anyway**.
- **Windows Smart App Control / WDAC:** Strict Smart App Control blocks unsigned `.exe` binaries. Install from source via `install.ps1` instead, which launches via signed `pythonw.exe -m hash_finder.main`.
- **Automated CI Code Signing (Maintainers):** [release.yml](.github/workflows/release.yml) automatically signs `hash-finder-windows-x64.exe` with `signtool.exe` (SHA-256 + DigiCert timestamp) whenever `WINDOWS_PFX_BASE64` and `WINDOWS_PFX_PASSWORD` repository secrets are configured.

</details>

---

## Installation

### Linux (Native)

```bash
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
chmod +x install.sh
./install.sh
```

`install.sh` verifies Python 3.10+, installs missing `python3-venv` / Qt `libxcb-cursor0` packages if needed, sets up `.venv/`, links `~/.local/bin/hash-finder`, adds the **Linux Hash Finder** desktop entry, and installs right-click context-menu actions for Nautilus, Nemo, and KDE Dolphin.

---

### Windows 10 / 11 (Native)

```powershell
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Creates `.venv\` (using `uv` if installed, or `py`/`python`), adds a **Hash Finder** Start Menu shortcut via `pythonw.exe` (no console popup), and registers **Check Hash / Scan Folder with Hash Finder** in the Windows Explorer right-click menu. You can also double-click `run_windows.bat`.

---

### Windows Subsystem for Linux (WSL / Kali WSL / Ubuntu WSL)

Clone into your Linux home folder (`~/linux-hash-finder`) instead of `/mnt/c` for native filesystem speed:

```bash
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git ~/linux-hash-finder
cd ~/linux-hash-finder
chmod +x install.sh
./install.sh
```

> [!TIP]
> Windows 11 WSL2 supports GUI windows out of the box via **WSLg**. On minimal Kali/Ubuntu WSL installs, if Qt asks for `libGL.so.1`, run:
> `sudo apt-get update && sudo apt-get install -y libgl1 libxcb-cursor0 libegl1 libxkbcommon-x11-0`

<details>
<summary><strong>Manual Virtual Environment & Distro System Packages</strong></summary>

#### Distro System Packages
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

#### Manual `venv` Install
```bash
cd linux-hash-finder
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
hash-finder
```

</details>

---

### Browser Extension (Chrome, Edge, Brave & Firefox)

Run **Hash & Verify**, **Identify Hash**, **Encode / Decode (Base64, Hex, URL, JWT)**, and **Password & Entropy** offline inside your browser (`browser-extension/`, zero remote calls, minimal `contextMenus` + `storage` permissions only):

- **Chrome / Edge / Brave:** Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select the `browser-extension/` folder (or extract `hash-finder-extension-chrome-edge.zip` from Releases).
- **Firefox:** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on...**, and choose `browser-extension/manifest.firefox.json` (or package with `python packaging/build_extension.py`).
- **Right-Click Webpage Selection:** Highlight any hash, checksum, Base64 string, or JWT on any webpage, right-click, and pick **Identify Hash Format**, **Use as Expected Checksum**, or **Decode**.

---

## Usage

```bash
# Linux
hash-finder                         # Launch GUI
hash-finder --lang es               # Launch in Spanish (en, es, fr, de, hi, ta, zh, ar)
hash-finder ~/Downloads/ubuntu.iso  # Open directly in Hash Calculator
hash-finder ~/Downloads             # Pre-fill directory in Search & Duplicates

# Windows GUI
.\.venv\Scripts\pythonw.exe -m hash_finder.main
.\.venv\Scripts\pythonw.exe -m hash_finder.main --lang hi
.\.venv\Scripts\pythonw.exe -m hash_finder.main "C:\Users\you\Downloads"
```

### Headless CLI Mode (No Display / SSH Servers)

```bash
hash-finder hash ubuntu.iso --algo SHA-256 --json
hash-finder search ~/Downloads <sha256_hash> --ext .iso --exclude node_modules,.git
hash-finder duplicates ~/Pictures --algo BLAKE2b
hash-finder verify SHA256SUMS ~/Downloads
hash-finder identify '$2b$12$...'
hash-finder gpg SHA256SUMS.gpg SHA256SUMS
hash-finder encode base64 --text "linux"
hash-finder decode jwt_inspect --text "eyJ..."
hash-finder password generate --length 24
hash-finder shell-menu install
hash-finder update --check          # Check/install verified updates in terminal
```

<details>
<summary><strong>Quick Test Hashes (Verify Your Install)</strong></summary>

Switch **Hash Calculator** to `Text Mode`, type `linux` (no trailing newline), and test against:
- **MD5:** `e206a54e97690cce50cc872dd70ee896`
- **SHA-1:** `ba324ca7b1c77fc20bb970d5aff6eea9377918a5`
- **SHA-256:** `caf90169eefa5f807d577486b9f795ab86ae2983c5c20806cff959117e90af18`
- **CRC32:** `9211474f`

</details>

---

## Privacy & Security

- **Local Processing & Zero Telemetry:** File hashing, directory scans, and wordlist lookups never leave your machine. The optional **Auto-check updates** toggle only queries `api.github.com/repos/gokulkrishnar16/linux-hash-finder/releases/latest` (or can be disabled in the sidebar / via `HASH_FINDER_NO_UPDATE_CHECK=1`). In-app **Update Now** downloads strictly from official release URLs and verifies `SHA256SUMS.txt` before replacing binaries or updating local installs.
- **Safe Trash Handling:** Duplicate cleanup always prompts for confirmation and moves files to the OS Trash (`gio trash` / `~/.local/share/Trash`) or Windows Recycle Bin without dereferencing symlinks.
- **Hardened Exports & Traversal:** CSV exports neutralize formula injection prefixes (`=`, `+`, `-`, `@`), directory scans protect against symlink cycles, and digest verification uses constant-time comparison (`hmac.compare_digest`).
- **Export Notice:** Saved `.txt`, `.csv`, and `.json` reports contain full local file paths; review them before sharing publicly.

---

## Development & Tests

```bash
# Linux / WSL
QT_QPA_PLATFORM=offscreen pytest -v
```

```powershell
# Windows
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest -v
```

<details>
<summary><strong>Troubleshooting & Uninstall</strong></summary>

#### Common Issues
- **`ERROR: file:///home/<user> does not appear to be a Python project`:** You ran `pip install -e .` outside the repo directory. Run `cd ~/linux-hash-finder` first.
- **`hash-finder: command not found`:** Run `~/.local/bin/hash-finder` or add `export PATH="$HOME/.local/bin:$PATH"` to `~/.bashrc` / `~/.zshrc`.
- **`/usr/bin/env: 'bash\r': No such file or directory`:** Run `sed -i 's/\r$//' install.sh && chmod +x install.sh && ./install.sh`.
- **`Could not load the Qt platform plugin "xcb"`:** Run `sudo apt-get update && sudo apt-get install -y libxcb-cursor0 libegl1 libxkbcommon-x11-0 libgl1`.

#### Uninstall

**Linux:**
```bash
rm -f ~/.local/bin/hash-finder
rm -f ~/.local/share/applications/hash-finder.desktop
rm -f ~/.local/share/icons/hicolor/scalable/apps/hash-finder.svg
rm -f ~/.local/share/nautilus/scripts/"Check Hash with Hash Finder"
rm -f ~/.local/share/nemo/actions/hash-finder.nemo_action
rm -f ~/.local/share/kio/servicemenus/hash-finder.desktop
rm -rf ~/linux-hash-finder
```

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
Remove-Item -Recurse -Force .\linux-hash-finder
```

</details>

---

## AI Vibe Coding Disclosure

This project was built using **AI-assisted vibe coding** (interactive AI code generation, testing, and security hardening guided by human direction).

- All core logic, GUI tabs, and security guards were generated iteratively and verified with automated `pytest` tests (`tests/`).
- As with any open-source security or file-management utility, please review the source code, test against non-critical files first, and verify checksums before running pre-built binaries in sensitive environments.

---

## Contributing & License

Contributions, bug reports, and platform improvements are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

Released under the **MIT License**; see [LICENSE](LICENSE).
