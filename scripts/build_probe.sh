#!/usr/bin/env bash
# build_probe.sh — Builds & packages ONLY the standalone 24/7 Headless DPI Probe
# Uses probe/CMakeLists.txt directly — does NOT configure or build the main engine.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PROBE_DIR="${ROOT_DIR}/probe"
BUILD_DIR="${PROBE_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-2.0.0}"

mkdir -p "${DIST_DIR}"

if ! command -v cmake >/dev/null 2>&1; then
    echo "[probe] ERROR: cmake not found." >&2
    exit 1
fi

echo "[probe] Configuring & building standalone ashwire-probe..."
cmake -S "${PROBE_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr
cmake --build "${BUILD_DIR}" -j"$(nproc)" --target ashwire-probe

cp -f "${BUILD_DIR}/ashwire-probe" "${DIST_DIR}/ashwire-probe-${VERSION}-linux-x64"

if command -v dpkg-deb >/dev/null 2>&1; then
    echo "[probe] Packaging standalone ashwire-probe .deb..."
    PSTAGE="${BUILD_DIR}/deb_stage"
    rm -rf "${PSTAGE}"
    mkdir -p "${PSTAGE}/DEBIAN" "${PSTAGE}/usr/bin" "${PSTAGE}/lib/systemd/system"
    chmod 0755 "${PSTAGE}" "${PSTAGE}/DEBIAN" "${PSTAGE}/usr" "${PSTAGE}/usr/bin" \
               "${PSTAGE}/lib" "${PSTAGE}/lib/systemd" "${PSTAGE}/lib/systemd/system"
    install -m 0755 "${BUILD_DIR}/ashwire-probe" "${PSTAGE}/usr/bin/ashwire-probe"
    install -m 0644 "${PROBE_DIR}/ashwire-probe.service" "${PSTAGE}/lib/systemd/system/ashwire-probe.service"

    cat > "${PSTAGE}/DEBIAN/control" <<EOF
Package: ashwire-probe
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Depends: libc6, libpcap0.8 | libpcap0.8t64, libssl3 | libssl3t64, libcap2-bin
Maintainer: Ashwire Team <security@ashwire.io>
Description: Ashwire 24/7 Headless DPI Network Sensor
 Standalone TLS 1.3 + HMAC-SHA256 packet and IDS telemetry sensor for Linux
 gateways, SPAN/mirror ports, and remote network segments.
EOF
    cat > "${PSTAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw,cap_net_admin=eip /usr/bin/ashwire-probe 2>/dev/null || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
fi
exit 0
EOF
    cat > "${PSTAGE}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop ashwire-probe.service 2>/dev/null || true
    systemctl disable ashwire-probe.service 2>/dev/null || true
fi
exit 0
EOF
    chmod 0755 "${PSTAGE}/DEBIAN/postinst" "${PSTAGE}/DEBIAN/prerm"
    dpkg-deb --build --root-owner-group "${PSTAGE}" "${DIST_DIR}/ashwire-probe_${VERSION}_amd64.deb"
fi

echo "[probe] Done:"
ls -lh "${DIST_DIR}"/ashwire-probe*
