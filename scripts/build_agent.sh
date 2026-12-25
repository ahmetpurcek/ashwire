#!/usr/bin/env bash
# build_agent.sh — Completely standalone Endpoint Agent builder (Linux / Headless / Windows / macOS)
# Uses agent/Makefile directly — NEVER configures root CMakeLists.txt, libpcap, or main engine.
#
# Usage:
#   ./scripts/build_agent.sh [linux|headless|windows|windows-docker|macos|all] [version]
set -euo pipefail
umask 022

TARGET="${1:-all}"
VERSION="${2:-2.0.0}"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_DIR="${ROOT_DIR}/agent"
BUILD_DIR="${AGENT_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"

mkdir -p "${DIST_DIR}"

build_linux() {
    if ! (pkg-config --exists x11 2>/dev/null || [ -f /usr/include/X11/Xlib.h ]); then
        echo "[agent] libx11-dev not installed; skipping Linux Desktop Tray Agent (install libx11-dev or use 'headless')."
        return 0
    fi
    echo "[agent] Building Linux Desktop Tray Agent..."
    make -C "${AGENT_DIR}" linux VERSION="${VERSION}"
    cp -f "${BUILD_DIR}/ashwire-agent" "${DIST_DIR}/ashwire-agent-${VERSION}-linux-x64"

    if command -v dpkg-deb >/dev/null 2>&1; then
        STAGE="${BUILD_DIR}/deb_stage"
        rm -rf "${STAGE}"
        mkdir -p "${STAGE}/DEBIAN" "${STAGE}/usr/bin" \
                 "${STAGE}/usr/share/applications" \
                 "${STAGE}/usr/share/icons/hicolor/128x128/apps"
        chmod 0755 "${STAGE}" "${STAGE}/DEBIAN" "${STAGE}/usr" "${STAGE}/usr/bin" \
                   "${STAGE}/usr/share" "${STAGE}/usr/share/applications" \
                   "${STAGE}/usr/share/icons" "${STAGE}/usr/share/icons/hicolor" \
                   "${STAGE}/usr/share/icons/hicolor/128x128" \
                   "${STAGE}/usr/share/icons/hicolor/128x128/apps"
        install -m 0755 "${BUILD_DIR}/ashwire-agent" "${STAGE}/usr/bin/ashwire-agent"
        install -m 0644 "${AGENT_DIR}/packaging/linux/ashwire-agent.desktop" \
                        "${STAGE}/usr/share/applications/ashwire-agent.desktop"
        install -m 0644 "${ROOT_DIR}/assets/icons/ashwire-128.png" \
                        "${STAGE}/usr/share/icons/hicolor/128x128/apps/ashwire-agent.png"
        cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ashwire-agent
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Depends: libc6, libssl3 | libssl3t64 | libssl1.1, libx11-6, libdbus-1-3
Maintainer: Ashwire Team <security@ashwire.io>
Description: Ashwire Endpoint Telemetry Agent (System Tray + Headless CLI)
 Zero-driver TLS 1.3 + HMAC-SHA256 endpoint sensor that reports live process
 network telemetry, Hostname, IP and MAC to an Ashwire NDR Engine.
EOF
        dpkg-deb --build --root-owner-group "${STAGE}" "${DIST_DIR}/ashwire-agent_${VERSION}_amd64.deb" >/dev/null
    fi
}

build_headless() {
    echo "[agent] Building Linux Headless Server Agent (zero X11 / zero D-Bus)..."
    make -C "${AGENT_DIR}" headless VERSION="${VERSION}"
    cp -f "${BUILD_DIR}/ashwire-agent-headless" "${DIST_DIR}/ashwire-agent-headless-${VERSION}-linux-x64"
}

build_windows() {
    if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        echo "[agent] x86_64-w64-mingw32-gcc not found on host."
        echo "        Use './scripts/build_agent.sh windows-docker ${VERSION}' to build cleanly in Docker without installing MinGW."
        return 0
    fi
    echo "[agent] Building Windows x64 Portable System Tray .exe (zero DLLs)..."
    make -C "${AGENT_DIR}" windows VERSION="${VERSION}"
    cp -f "${BUILD_DIR}/ashwire-agent.exe" "${DIST_DIR}/ashwire-agent-${VERSION}-win64-portable.exe"

    if command -v makensis >/dev/null 2>&1; then
        echo "[agent] Packaging Windows 1-Click NSIS Setup.exe..."
        make -C "${AGENT_DIR}" windows-installer VERSION="${VERSION}"
        cp -f "${BUILD_DIR}/AshwireAgentSetup-${VERSION}-win64.exe" "${DIST_DIR}/"
    else
        echo "[agent] makensis not found; portable .exe built, NSIS installer skipped."
    fi
}

build_windows_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "[agent] docker not found." >&2
        exit 1
    fi
    echo "[agent] Building Windows x64 .exe + Setup.exe inside isolated container (zero host MinGW)..."
    docker run --rm -v "${AGENT_DIR}:/src" -w /src debian:bookworm-slim bash -lc \
        "apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64 nsis make >/dev/null && make windows-installer VERSION=${VERSION}"
    cp -f "${BUILD_DIR}/ashwire-agent.exe" "${DIST_DIR}/ashwire-agent-${VERSION}-win64-portable.exe"
    cp -f "${BUILD_DIR}/AshwireAgentSetup-${VERSION}-win64.exe" "${DIST_DIR}/"
}

build_macos() {
    if [ "$(uname -s)" != "Darwin" ]; then
        echo "[agent] macOS build requires Darwin host; skipping."
        return 0
    fi
    echo "[agent] Building macOS Cocoa Menu Bar agent..."
    make -C "${AGENT_DIR}" macos VERSION="${VERSION}"
    cp -f "${BUILD_DIR}/ashwire-agent-macos" "${DIST_DIR}/ashwire-agent-${VERSION}-macos"
}

case "${TARGET}" in
    linux)          build_linux ;;
    headless)       build_headless ;;
    windows)        build_windows ;;
    windows-docker) build_windows_docker ;;
    macos)          build_macos ;;
    all)
        build_linux
        build_headless
        build_windows
        build_macos
        ;;
    *)
        echo "Usage: $0 [linux|headless|windows|windows-docker|macos|all] [version]" >&2
        exit 2
        ;;
esac

echo "[agent] Done:"
ls -lh "${DIST_DIR}"/*agent* "${DIST_DIR}"/AshwireAgentSetup* 2>/dev/null || true
