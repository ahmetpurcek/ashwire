#!/usr/bin/env bash
# Builds the lightweight on-demand ashwire-llm sidecar binary from llama.cpp
# and installs it to ./build/ashwire-llm (or a custom path passed as $1).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${ROOT_DIR}/build/_llama_cpp_src"
OUT_BIN="${1:-${ROOT_DIR}/build/ashwire-llm}"

for tool in git cmake g++; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "[ashwire-llm] ERROR: '${tool}' not found. Please install build-essential, cmake, and git." >&2
        exit 1
    fi
done

mkdir -p "$(dirname "${WORK_DIR}")" "$(dirname "${OUT_BIN}")"

if [ ! -d "${WORK_DIR}" ]; then
    echo "[ashwire-llm] Cloning llama.cpp (shallow)..."
    git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "${WORK_DIR}"
fi

echo "[ashwire-llm] Configuring & building llama-server..."
cmake -S "${WORK_DIR}" -B "${WORK_DIR}/build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DLLAMA_BUILD_TESTS=OFF \
    -DLLAMA_BUILD_EXAMPLES=OFF \
    -DLLAMA_BUILD_SERVER=ON \
    -DLLAMA_CURL=OFF \
    -DBUILD_SHARED_LIBS=OFF

cmake --build "${WORK_DIR}/build" --target llama-server -j"$(nproc)"

BIN_SRC="${WORK_DIR}/build/bin/llama-server"
[ -x "${BIN_SRC}" ] || BIN_SRC="${WORK_DIR}/build/llama-server"
if [ ! -x "${BIN_SRC}" ]; then
    echo "[ashwire-llm] ERROR: llama-server binary not found after build." >&2
    exit 1
fi

install -m 0755 "${BIN_SRC}" "${OUT_BIN}"
echo "[ashwire-llm] Installed -> ${OUT_BIN}"
