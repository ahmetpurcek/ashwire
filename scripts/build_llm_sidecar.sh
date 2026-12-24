#!/usr/bin/env bash
# Builds the lightweight on-demand ashwire-llm sidecar binary from llama.cpp
# and installs it to ./build/ashwire-llm (or /usr/libexec/ashwire/ashwire-llm).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${ROOT_DIR}/build/_llama_cpp_src"
OUT_BIN="${1:-${ROOT_DIR}/build/ashwire-llm}"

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
cp "${WORK_DIR}/build/bin/llama-server" "${OUT_BIN}"
chmod +x "${OUT_BIN}"
echo "[ashwire-llm] Installed -> ${OUT_BIN}"
