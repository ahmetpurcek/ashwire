#!/usr/bin/env bash
# build.sh — Clean, modular builder for Ashwire (no leftover build clutter)
#
# Usage:
#   ./scripts/build.sh              Build ONLY the main app -> build/ashwire
#   ./scripts/build.sh engine       Build ONLY the main app -> build/ashwire
#   ./scripts/build.sh agent-win    Build ONLY Windows Agent installer -> dist/AshwireAgentSetup.exe
#   ./scripts/build.sh agent-macos  Build ONLY macOS Agent .dmg (on macOS) -> dist/AshwireAgent.dmg
#   ./scripts/build.sh agent-linux  Build ONLY Linux Endpoint Agent -> dist/ashwire-agent
#   ./scripts/build.sh probe        Build ONLY Linux 24/7 Probe -> dist/ashwire-probe
#   ./scripts/build.sh all          Build main app + all agents & probe
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_BUILD="$(mktemp -d /tmp/ashwire-build.XXXXXX)"
trap 'rm -rf "${TMP_BUILD}" "${ROOT_DIR}/agent/build" "${ROOT_DIR}/probe/build"' EXIT

usage() {
    cat <<'EOF'
Usage: ./scripts/build.sh [target...]

Targets (default: engine):
  engine        Main Linux engine + embedded Web Console -> build/ashwire
  agent-win     Windows 1-click Agent installer          -> dist/AshwireAgentSetup.exe
  agent-macos   macOS 1-click Agent .dmg (run on macOS)  -> dist/AshwireAgent.dmg
  agent-linux   Linux Endpoint Agent                     -> dist/ashwire-agent
  probe         Linux 24/7 Remote DPI Probe              -> dist/ashwire-probe
  all           Build all targets above
EOF
}

build_engine() {
    echo "==> Building Web Console..."
    if [ ! -d "${ROOT_DIR}/web/node_modules" ]; then
        (cd "${ROOT_DIR}/web" && npm ci)
    fi
    (cd "${ROOT_DIR}/web" && npm run build)

    echo "==> Building Main Ashwire Engine -> build/ashwire"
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
    ls -lh "${ROOT_DIR}/build/ashwire"
}

build_agent_win() {
    if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || ! command -v makensis >/dev/null 2>&1; then
        echo "ERROR: mingw-w64 and nsis are required to build the Windows installer." >&2
        echo "       Install with: sudo apt install -y mingw-w64 nsis" >&2
        exit 1
    fi
    echo "==> Building Windows Endpoint Agent Installer -> dist/AshwireAgentSetup.exe"
    mkdir -p "${ROOT_DIR}/dist"
    make -C "${ROOT_DIR}/agent" windows-installer VERSION=2.0.0 OUT_DIR="${TMP_BUILD}/agent-win"
    install -m 0755 "${TMP_BUILD}/agent-win/AshwireAgentSetup-2.0.0-win64.exe" "${ROOT_DIR}/dist/AshwireAgentSetup.exe"
    ls -lh "${ROOT_DIR}/dist/AshwireAgentSetup.exe"
}

build_agent_macos() {
    if [ "$(uname -s)" != "Darwin" ]; then
        echo "ERROR: agent-macos must be built on macOS (or via GitHub Actions: .github/workflows/build-macos-agent.yml)." >&2
        exit 1
    fi
    echo "==> Building macOS Endpoint Agent (.dmg) -> dist/AshwireAgent.dmg"
    mkdir -p "${ROOT_DIR}/dist"
    make -C "${ROOT_DIR}/agent" macos-dmg OUT_DIR="${TMP_BUILD}/agent-macos"
    install -m 0644 "${TMP_BUILD}/agent-macos/AshwireAgent.dmg" "${ROOT_DIR}/dist/AshwireAgent.dmg"
    ls -lh "${ROOT_DIR}/dist/AshwireAgent.dmg"
}

build_agent_linux() {
    echo "==> Building Linux Endpoint Agent -> dist/ashwire-agent"
    mkdir -p "${ROOT_DIR}/dist"
    if pkg-config --exists x11 2>/dev/null || [ -f /usr/include/X11/Xlib.h ]; then
        make -C "${ROOT_DIR}/agent" linux OUT_DIR="${TMP_BUILD}/agent-linux"
        install -m 0755 "${TMP_BUILD}/agent-linux/ashwire-agent" "${ROOT_DIR}/dist/ashwire-agent"
    else
        make -C "${ROOT_DIR}/agent" headless OUT_DIR="${TMP_BUILD}/agent-linux"
        install -m 0755 "${TMP_BUILD}/agent-linux/ashwire-agent-headless" "${ROOT_DIR}/dist/ashwire-agent"
    fi
    ls -lh "${ROOT_DIR}/dist/ashwire-agent"
}

build_probe() {
    echo "==> Building Linux 24/7 Remote Probe -> dist/ashwire-probe"
    mkdir -p "${ROOT_DIR}/dist"
    cmake -S "${ROOT_DIR}/probe" -B "${TMP_BUILD}/probe" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr
    cmake --build "${TMP_BUILD}/probe" -j"$(nproc)" --target ashwire-probe
    install -m 0755 "${TMP_BUILD}/probe/ashwire-probe" "${ROOT_DIR}/dist/ashwire-probe"
    ls -lh "${ROOT_DIR}/dist/ashwire-probe"
}

if [ $# -eq 0 ]; then
    TARGETS=("engine")
else
    TARGETS=("$@")
fi

for target in "${TARGETS[@]}"; do
    case "${target}" in
        engine)      build_engine ;;
        agent-win)   build_agent_win ;;
        agent-macos) build_agent_macos ;;
        agent-linux) build_agent_linux ;;
        probe)       build_probe ;;
        all)
            build_engine
            build_probe
            build_agent_linux
            if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && command -v makensis >/dev/null 2>&1; then
                build_agent_win
            else
                echo "==> Skipping agent-win (install mingw-w64 and nsis to build dist/AshwireAgentSetup.exe)"
            fi
            ;;
        -h|--help|help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown target: ${target}" >&2
            usage >&2
            exit 1
            ;;
    esac
done
