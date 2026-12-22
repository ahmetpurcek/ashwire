#!/usr/bin/env bash
# package_dist.sh — Builds separate website-ready downloads into dist/
#
# Output layout (ready to upload straight to separate website download buttons):
#   dist/ashwire_<ver>_amd64.deb                 Main Ashwire Console (Linux Desktop)
#   dist/AshwireAgentSetup-<ver>-win64.exe       Windows Agent Installer (System Tray)
#   dist/ashwire-agent-<ver>-win64-portable.exe  Windows Standalone Portable Tray .exe
#   dist/ashwire-agent_<ver>_amd64.deb           Linux Endpoint Agent (System Tray + CLI)
#   dist/ashwire-agent-<ver>-linux-x64           Linux Standalone Agent binary
#   dist/ashwire-probe-<ver>-linux-x64           Linux 24/7 Headless DPI Sensor
#   dist/SHA256SUMS.txt                          Checksums for all artifacts
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-1.0.0}"

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}/SHA256SUMS.txt"

echo "[1/5] Configuring & building Linux targets (ashwire, ashwire-probe, ashwire-agent)..."
cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "${BUILD_DIR}" -j"$(nproc)" --target ashwire ashwire-probe ashwire-agent

echo "[2/5] Packaging Main Linux Console (.deb)..."
(cd "${BUILD_DIR}" && cpack -G DEB >/dev/null)
cp -f "${BUILD_DIR}"/ashwire_*.deb "${DIST_DIR}/"

echo "[3/5] Packaging Standalone Linux Endpoint Agent (.deb + binary) & 24/7 Probe..."
cp -f "${BUILD_DIR}/ashwire-agent" "${DIST_DIR}/ashwire-agent-${VERSION}-linux-x64"
cp -f "${BUILD_DIR}/ashwire-probe" "${DIST_DIR}/ashwire-probe-${VERSION}-linux-x64"

if command -v dpkg-deb >/dev/null 2>&1; then
    STAGE="${BUILD_DIR}/agent_deb_stage"
    rm -rf "${STAGE}"
    mkdir -p "${STAGE}/DEBIAN" \
             "${STAGE}/usr/bin" \
             "${STAGE}/usr/share/applications" \
             "${STAGE}/usr/share/icons/hicolor/128x128/apps"
    chmod 0755 "${STAGE}" "${STAGE}/DEBIAN" "${STAGE}/usr" "${STAGE}/usr/bin" \
               "${STAGE}/usr/share" "${STAGE}/usr/share/applications" \
               "${STAGE}/usr/share/icons" "${STAGE}/usr/share/icons/hicolor" \
               "${STAGE}/usr/share/icons/hicolor/128x128" \
               "${STAGE}/usr/share/icons/hicolor/128x128/apps"
    install -m 0755 "${BUILD_DIR}/ashwire-agent" "${STAGE}/usr/bin/ashwire-agent"
    install -m 0644 "${ROOT_DIR}/agent/packaging/linux/ashwire-agent.desktop" \
                    "${STAGE}/usr/share/applications/ashwire-agent.desktop"
    install -m 0644 "${ROOT_DIR}/assets/icons/ashwire-128.png" \
                    "${STAGE}/usr/share/icons/hicolor/128x128/apps/ashwire.png"
    cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ashwire-agent
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Depends: libc6, libssl3 | libssl1.1, libx11-6, libdbus-1-3
Maintainer: Ashwire Team <security@ashwire.io>
Description: Ashwire Endpoint Telemetry Agent (System Tray + Headless CLI)
 Zero-driver TLS 1.3 + HMAC-SHA256 endpoint sensor that reports live process
 network telemetry, Hostname, IP and MAC to an Ashwire NDR Console.
EOF
    dpkg-deb --build --root-owner-group "${STAGE}" "${DIST_DIR}/ashwire-agent_${VERSION}_amd64.deb" >/dev/null
fi

echo "[4/5] Cross-compiling Windows System Tray Agent & NSIS Setup Installer..."
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    cmake --build "${BUILD_DIR}" --target ashwire-agent-win
    cp -f "${BUILD_DIR}/ashwire-agent.exe" "${DIST_DIR}/ashwire-agent-${VERSION}-win64-portable.exe"
    if command -v makensis >/dev/null 2>&1; then
        cmake --build "${BUILD_DIR}" --target ashwire-agent-win-installer
        cp -f "${BUILD_DIR}/AshwireAgentSetup-${VERSION}-win64.exe" "${DIST_DIR}/"
    fi
else
    echo "  [!] x86_64-w64-mingw32-gcc not found; skipping Windows targets."
fi

echo "[5/5] Generating SHA256SUMS.txt..."
(cd "${DIST_DIR}" && sha256sum * > SHA256SUMS.txt)

echo ""
echo "Website-ready distribution packages in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
