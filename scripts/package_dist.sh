#!/usr/bin/env bash
# package_dist.sh — Builds all website-ready standalone packages into dist/
# Delegates to the 3 completely independent builders (engine, probe, agent)
# and emits SHA256SUMS.txt + manifest.json for ashwire.io/downloads/.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${1:-2.0.0}"

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}"/*

echo "=== [1/4] Building Main Engine (independent) ==="
bash "${ROOT_DIR}/scripts/build_engine.sh" "${VERSION}"

echo "=== [2/4] Building 24/7 Headless Probe (independent) ==="
bash "${ROOT_DIR}/scripts/build_probe.sh" "${VERSION}"

echo "=== [3/4] Building Cross-Platform Endpoint Agents (independent) ==="
bash "${ROOT_DIR}/scripts/build_agent.sh" all "${VERSION}"

echo "=== [4/4] Generating SHA256SUMS.txt & manifest.json ==="
(
    cd "${DIST_DIR}"
    find . -maxdepth 1 -type f ! -name 'SHA256SUMS.txt' ! -name 'manifest.json' -printf '%P\n' | sort | xargs -r sha256sum > SHA256SUMS.txt

    {
        printf '{\n  "version": "%s",\n  "artifacts": [\n' "${VERSION}"
        first=1
        while read -r hash fname; do
            [ -z "${fname:-}" ] && continue
            [ "${fname}" = "SHA256SUMS.txt" ] && continue
            [ "${fname}" = "manifest.json" ] && continue
            size=$(stat -c%s "${fname}" 2>/dev/null || wc -c < "${fname}")
            if [ "${first}" -eq 0 ]; then printf ',\n'; fi
            first=0
            printf '    {"file": "%s", "bytes": %s, "sha256": "%s"}' "${fname}" "${size}" "${hash}"
        done < SHA256SUMS.txt
        printf '\n  ]\n}\n'
    } > manifest.json
)

echo ""
echo "Website-ready distribution packages in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"
