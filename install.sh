#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"

echo "[1/4] Creating Python virtual environment in ${VENV_DIR}..."
python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/pip" install -e "${PROJECT_DIR}"

echo "[2/4] Linking launcher binary to ${BIN_DIR}/hash-finder..."
mkdir -p "${BIN_DIR}"
ln -sf "${VENV_DIR}/bin/hash-finder" "${BIN_DIR}/hash-finder"

echo "[3/4] Installing desktop entry and icon..."
mkdir -p "${APP_DIR}" "${ICON_DIR}"
cp "${PROJECT_DIR}/packaging/hash-finder.svg" "${ICON_DIR}/hash-finder.svg"
sed "s|^Exec=hash-finder|Exec=${BIN_DIR}/hash-finder|" \
    "${PROJECT_DIR}/packaging/hash-finder.desktop" > "${APP_DIR}/hash-finder.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" || true
fi

echo "[4/4] Done! Run 'hash-finder' or launch 'Linux Hash Finder' from your application menu."
