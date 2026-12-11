# Contributing to Linux Hash Finder

Contributions from developers, sysadmins, security practitioners, and translators worldwide are welcome.

## Ways to Contribute

1. **Bug Reports & Feature Requests**
   - Open an Issue describing your OS/distro (`Ubuntu 24.04`, `Kali`, `Fedora`, `Arch`, `Windows 11`, `WSL2`), Python version, and steps to reproduce.
2. **Pull Requests**
   - Fork the repository and create a topic branch from `main`.
   - Keep core hashing/scanning logic cleanly separated from PySide6 GUI widgets (`src/hash_finder/core/` vs `src/hash_finder/gui/`).
   - Add unit tests under `tests/` for any new core logic or bug fix.
3. **Security Hardening**
   - Never use `shell=True`, `eval`, or `pickle`.
   - Keep file operations non-destructive by default (use `move_to_trash` with confirmation, never silent `unlink` on user files).
   - Protect against symlink loops and formula injection in exports.

## Local Development & Testing

**Linux / WSL:**
```bash
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
QT_QPA_PLATFORM=offscreen pytest -v
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/gokulkrishnar16/linux-hash-finder.git
cd linux-hash-finder
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\pytest.exe -v
```

## Cutting a Release

Pushing a version tag (`v*`) triggers `.github/workflows/release.yml` to build standalone binaries for Linux (`tar.gz`) and Windows (`.exe`) with `SHA256SUMS.txt`:

```bash
git tag v1.0.0
git push origin v1.0.0
```
