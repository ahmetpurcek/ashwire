#!/usr/bin/env bash
# build_engine.sh — Builds & packages ONLY the Main Ashwire C11 Engine (Linux)
# Zero desktop GUI dependencies; does NOT touch agent/ or probe/.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-2.0.0}"

mkdir -p "${DIST_DIR}"

echo "[engine] Configuring & building pure C11 Ashwire Engine..."
cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=OFF \
    -DASHWIRE_BUILD_PROBE=OFF \
    -DASHWIRE_BUILD_AGENT=OFF >/dev/null

cmake --build "${BUILD_DIR}" -j"$(nproc)" --target ashwire

echo "[engine] Packaging Debian (.deb)..."
rm -f "${BUILD_DIR}"/ashwire_*.deb "${DIST_DIR}"/ashwire_*.deb
(cd "${BUILD_DIR}" && cpack -G DEB >/dev/null)
cp -f "${BUILD_DIR}"/ashwire_*.deb "${DIST_DIR}/"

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

echo "[engine] Done:"
ls -lh "${DIST_DIR}"/ashwire_*.deb "${DIST_DIR}/ashwire-${VERSION}-linux-x64.tar.gz"
