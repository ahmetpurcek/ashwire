#!/usr/bin/env bash
# build_engine.sh — Builds the Embedded Web Console (web/dist) + Main Ashwire C11 Engine
# Outputs: build/ashwire, dist/ashwire_<ver>_amd64.deb (on Debian/Ubuntu/Kali), dist/ashwire-<ver>-linux-x64.tar.gz
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WEB_DIR="${ROOT_DIR}/web"
BUILD_DIR="${ROOT_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-2.0.0}"

mkdir -p "${DIST_DIR}"

if ! command -v cmake >/dev/null 2>&1; then
    echo "[engine] ERROR: cmake not found. Install build-essential and cmake first." >&2
    exit 1
fi

# 1. Build embedded React + TypeScript + Three.js Web Console (unless SKIP_WEB=1)
if [ "${SKIP_WEB:-0}" != "1" ] && [ -f "${WEB_DIR}/package.json" ]; then
    if command -v npm >/dev/null 2>&1; then
        echo "[engine] Building embedded Web Console (web/dist)..."
        if [ ! -d "${WEB_DIR}/node_modules" ]; then
            if [ -f "${WEB_DIR}/package-lock.json" ]; then
                (cd "${WEB_DIR}" && npm ci)
            else
                (cd "${WEB_DIR}" && npm install)
            fi
        fi
        (cd "${WEB_DIR}" && npm run build)
    elif [ -f "${WEB_DIR}/dist/index.html" ]; then
        echo "[engine] npm not found; reusing existing web/dist bundle."
    else
        echo "[engine] ERROR: npm not found and web/dist is missing. Install nodejs + npm (or set SKIP_WEB=1 for API-only stub)." >&2
        exit 1
    fi
fi

# 2. Configure & build pure C11 Ashwire Engine (embeds gzipped web/dist automatically)
echo "[engine] Configuring & building pure C11 Ashwire Engine..."
cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=OFF \
    -DASHWIRE_BUILD_PROBE=OFF \
    -DASHWIRE_BUILD_AGENT=OFF

cmake --build "${BUILD_DIR}" -j"$(nproc)" --target ashwire

# 3. Package Debian (.deb) when cpack & dpkg-deb are available
if command -v cpack >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
    echo "[engine] Packaging Debian (.deb)..."
    rm -f "${BUILD_DIR}"/ashwire_*.deb "${DIST_DIR}"/ashwire_*.deb
    (cd "${BUILD_DIR}" && cpack -G DEB)
    cp -f "${BUILD_DIR}"/ashwire_*.deb "${DIST_DIR}/"
else
    echo "[engine] Skipping .deb packaging (cpack/dpkg-deb not installed on this distro)."
fi

# 4. Package standalone Linux tarball
echo "[engine] Packaging standalone Linux tarball..."
STAGE="${BUILD_DIR}/engine_tar_stage/ashwire-${VERSION}-linux-x64"
rm -rf "${BUILD_DIR}/engine_tar_stage"
mkdir -p "${STAGE}/bin" "${STAGE}/share/ashwire" "${STAGE}/systemd"
install -m 0755 "${BUILD_DIR}/ashwire" "${STAGE}/bin/ashwire"
install -m 0644 "${ROOT_DIR}/assets/oui.tsv" "${STAGE}/share/ashwire/"
install -m 0644 "${ROOT_DIR}/assets/cve_db.tsv" "${STAGE}/share/ashwire/"
install -m 0644 "${ROOT_DIR}/assets/cve_nvd_sample.tsv" "${STAGE}/share/ashwire/"
cp -R "${ROOT_DIR}/assets/probes" "${STAGE}/share/ashwire/"
install -m 0644 "${ROOT_DIR}/packaging/linux/ashwire.service" "${STAGE}/systemd/ashwire.service"
tar -C "${BUILD_DIR}/engine_tar_stage" -czf "${DIST_DIR}/ashwire-${VERSION}-linux-x64.tar.gz" \
    "ashwire-${VERSION}-linux-x64"

echo ""
echo "[engine] Build complete:"
ls -lh "${BUILD_DIR}/ashwire" "${DIST_DIR}"/ashwire_*.deb "${DIST_DIR}/ashwire-${VERSION}-linux-x64.tar.gz" 2>/dev/null || true
