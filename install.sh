#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"

echo "[1/6] Checking Python 3.10+ and system dependencies..."
if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is not installed. Please install Python 3.10 or newer first." >&2
    exit 1
fi

if ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"; then
    echo "Error: Python 3.10+ is required (found: $(python3 --version))." >&2
    exit 1
fi

# Detect missing venv/ensurepip or Qt xcb runtime libs on Linux
NEED_APT_PKGS=()
if ! python3 -c "import ensurepip, venv" >/dev/null 2>&1; then
    NEED_APT_PKGS+=("python3-venv" "python3-pip")
fi

if command -v ldconfig >/dev/null 2>&1; then
    if ! ldconfig -p 2>/dev/null | grep -q "libxcb-cursor\.so\.0"; then
        NEED_APT_PKGS+=("libxcb-cursor0")
    fi
fi

if [ "${#NEED_APT_PKGS[@]}" -gt 0 ]; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "Installing missing Debian/Ubuntu packages: ${NEED_APT_PKGS[*]}"
        sudo apt-get update
        sudo apt-get install -y "${NEED_APT_PKGS[@]}" libegl1 libxkbcommon-x11-0
    elif command -v dnf >/dev/null 2>&1; then
        echo "Installing missing Fedora packages..."
        sudo dnf install -y python3 python3-pip xcb-util-cursor mesa-libEGL
    elif command -v pacman >/dev/null 2>&1; then
        echo "Installing missing Arch packages..."
        sudo pacman -S --needed --noconfirm python python-pip xcb-util-cursor
    else
        echo "Error: Missing Python venv/ensurepip or Qt xcb-cursor libraries: ${NEED_APT_PKGS[*]}" >&2
        echo "Please install python3-venv, python3-pip, and libxcb-cursor0 using your distro package manager." >&2
        exit 1
    fi
fi

echo "[2/6] Creating Python virtual environment in ${VENV_DIR}..."
# Remove broken partial .venv from an earlier failed run
if [ -d "${VENV_DIR}" ] && [ ! -x "${VENV_DIR}/bin/pip" ]; then
    echo "Removing incomplete existing .venv..."
    rm -rf "${VENV_DIR}"
fi

if [ ! -d "${VENV_DIR}" ]; then
    python3 -m venv "${VENV_DIR}"
fi

echo "[3/6] Installing Linux Hash Finder and PySide6..."
"${VENV_DIR}/bin/python" -m pip install --upgrade pip || true
"${VENV_DIR}/bin/pip" install -e "${PROJECT_DIR}"

echo "[4/6] Linking launcher binary to ${BIN_DIR}/hash-finder..."
mkdir -p "${BIN_DIR}"
ln -sf "${VENV_DIR}/bin/hash-finder" "${BIN_DIR}/hash-finder"

echo "[5/6] Installing desktop entry and icon..."
mkdir -p "${APP_DIR}" "${ICON_DIR}"
cp "${PROJECT_DIR}/packaging/hash-finder.svg" "${ICON_DIR}/hash-finder.svg"
sed "s|^Exec=hash-finder|Exec=${BIN_DIR}/hash-finder|" \
    "${PROJECT_DIR}/packaging/hash-finder.desktop" > "${APP_DIR}/hash-finder.desktop"
chmod +x "${APP_DIR}/hash-finder.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "[6/6] Installing file manager context-menu actions (Nautilus/Nemo/Dolphin)..."
NAUTILUS_DIR="${HOME}/.local/share/nautilus/scripts"
mkdir -p "${NAUTILUS_DIR}"
cat > "${NAUTILUS_DIR}/Check Hash with Hash Finder" <<EOF
#!/usr/bin/env bash
TARGET="\${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS%%\$'\n'*}"
[ -z "\$TARGET" ] && TARGET="\${PWD}"
exec "${BIN_DIR}/hash-finder" "\$TARGET" >/dev/null 2>&1 &
EOF
chmod +x "${NAUTILUS_DIR}/Check Hash with Hash Finder"

NEMO_DIR="${HOME}/.local/share/nemo/actions"
mkdir -p "${NEMO_DIR}"
cat > "${NEMO_DIR}/hash-finder.nemo_action" <<EOF
[Nemo Action]
Name=Check Hash with Hash Finder
Comment=Compute hashes or scan directory with Linux Hash Finder
Exec=${BIN_DIR}/hash-finder %F
Icon-Name=hash-finder
Selection=s
Extensions=any;
EOF

KIO_DIR="${HOME}/.local/share/kio/servicemenus"
mkdir -p "${KIO_DIR}"
cat > "${KIO_DIR}/hash-finder.desktop" <<EOF
[Desktop Entry]
Type=Service
MimeType=all/all;inode/directory;
Actions=openWithHashFinder;

[Desktop Action openWithHashFinder]
Name=Check Hash with Hash Finder
Icon=hash-finder
Exec=${BIN_DIR}/hash-finder %f
EOF
chmod +x "${KIO_DIR}/hash-finder.desktop"

echo ""
echo "Installation complete!"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "Note: ${BIN_DIR} is not currently in your PATH."
    echo "Run directly now with:"
    echo "  ${BIN_DIR}/hash-finder"
    echo "Or add it to ~/.bashrc / ~/.zshrc:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
else
    echo "Run 'hash-finder' in terminal or open 'Linux Hash Finder' from your app menu."
fi
