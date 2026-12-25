#!/usr/bin/env bash
# build.sh — Single clean builder for Ashwire
# Outputs:
#   build/ashwire                 (Main C11 engine + embedded HTTPS Web Console)
#   dist/AshwireAgentSetup.exe    (Windows 1-click Agent installer, if MinGW + NSIS installed)
#   dist/ashwire-agent            (Linux Endpoint Agent)
#   dist/ashwire-probe            (Linux 24/7 Remote DPI Probe)
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_BUILD="$(mktemp -d /tmp/ashwire-build.XXXXXX)"
trap 'rm -rf "${TMP_BUILD}" "${ROOT_DIR}/agent/build" "${ROOT_DIR}/probe/build"' EXIT

# 1. Build embedded Web Console (web/dist)
echo "[1/4] Building Web Console..."
if [ ! -d "${ROOT_DIR}/web/node_modules" ]; then
    (cd "${ROOT_DIR}/web" && npm ci)
fi
(cd "${ROOT_DIR}/web" && npm run build)

# 2. Build Main Engine into build/ashwire (keeping build/ spotless with ONLY ashwire)
echo "[2/4] Building Main Ashwire Engine..."
cmake -S "${ROOT_DIR}" -B "${TMP_BUILD}/engine" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=OFF \
    -DASHWIRE_BUILD_PROBE=OFF \
    -DASHWIRE_BUILD_AGENT=OFF
cmake --build "${TMP_BUILD}/engine" -j"$(nproc)" --target ashwire

rm -rf "${ROOT_DIR}/build"
mkdir -p "${ROOT_DIR}/build"
install -m 0755 "${TMP_BUILD}/engine/ashwire" "${ROOT_DIR}/build/ashwire"

# 3. Build 24/7 Remote Probe -> dist/ashwire-probe
echo "[3/4] Building Linux Remote Probe..."
rm -rf "${ROOT_DIR}/dist"
mkdir -p "${ROOT_DIR}/dist"

cmake -S "${ROOT_DIR}/probe" -B "${TMP_BUILD}/probe" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr
cmake --build "${TMP_BUILD}/probe" -j"$(nproc)" --target ashwire-probe
install -m 0755 "${TMP_BUILD}/probe/ashwire-probe" "${ROOT_DIR}/dist/ashwire-probe"

# 4. Build Endpoint Agents -> dist/ashwire-agent & dist/AshwireAgentSetup.exe
echo "[4/4] Building Endpoint Agents..."
if pkg-config --exists x11 2>/dev/null || [ -f /usr/include/X11/Xlib.h ]; then
    make -C "${ROOT_DIR}/agent" linux OUT_DIR="${TMP_BUILD}/agent"
    install -m 0755 "${TMP_BUILD}/agent/ashwire-agent" "${ROOT_DIR}/dist/ashwire-agent"
else
    make -C "${ROOT_DIR}/agent" headless OUT_DIR="${TMP_BUILD}/agent"
    install -m 0755 "${TMP_BUILD}/agent/ashwire-agent-headless" "${ROOT_DIR}/dist/ashwire-agent"
fi

if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && command -v makensis >/dev/null 2>&1; then
    make -C "${ROOT_DIR}/agent" windows-installer VERSION=2.0.0 OUT_DIR="${TMP_BUILD}/agent"
    install -m 0755 "${TMP_BUILD}/agent/AshwireAgentSetup-2.0.0-win64.exe" "${ROOT_DIR}/dist/AshwireAgentSetup.exe"
else
    echo "    (Skipping Windows .exe — install mingw-w64 and nsis to include dist/AshwireAgentSetup.exe)"
fi

echo ""
echo "Done. Clean outputs:"
ls -lh "${ROOT_DIR}/build/ashwire" "${ROOT_DIR}/dist/"*
