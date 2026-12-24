<p align="center">
  <img src="docs/ashwire-mark-light-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native C11 Headless NDR, Advanced IDS, Packet Forensics, Port/CVE Scanner, Traffic Policy &amp; SOAR Engine.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Platform-Linux%20Server%20%2F%20Debian%20%2F%20Ubuntu%20%2F%20Kali%20%2F%20Arch-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit written permission to test.

---

## Architecture Overview (v2 — Pure Headless C11 Engine & Decoupled Components)

Ashwire is split into **three completely independent buildable & deployable components** with **zero desktop GUI dependencies** (no X11, Wayland, OpenGL, or font stack required for the core engine):

```text
1. Ashwire Engine (root CMakeLists.txt)
   └── Pure C11 headless daemon + terminal runner + CLI
       ├── WARDEN  (Suricata rules, Threat Intel, IN/OUT/LAT, MITRE, JA3/JA4, Behavior)
       ├── SIPHON  (L2–L7 Dissector, TLS 1.2/1.3 decrypt, File Carving, PCAP Replay)
       ├── ATLAS   (Network Topology Graph, Attack Paths & Offline MMDB GeoIP)
       ├── SONAR   (11 Scan Modes, Nmap/Nessus Import, NVD/KEV/EPSS, YAML Probes)
       ├── ARBITER (DNS/RST/QUIC, iptables/nftables, DoH/DoT, 5 Router APIs, tc/HTB)
       ├── AEGIS   (Playbook SOAR, Approval Queue, TTL Quarantine, 9 Webhooks, Rollback)
       ├── DOSSIER (360° Risk Score, CIS/ISO27001/NIS2/KVKK Checks, PDF/HTML/SARIF)
       └── SENSORS (TLS 1.3 Agent Receiver, NetFlow/IPFIX/sFlow Collector, Probe Client)

2. Ashwire Endpoint Agent (agent/ — 100% standalone CMakeLists.txt + Makefile)
   ├── Windows x64: Zero-DLL System Tray .exe + 1-Click NSIS Setup.exe (~350 KB)
   ├── macOS:       Native Cocoa Menu Bar .app / .dmg (static OpenSSL)
   └── Linux:       Desktop System Tray (.deb) + Zero-X11 Headless Server binary (~77 KB)

3. Ashwire 24/7 Remote Probe (probe/ — 100% standalone CMakeLists.txt)
   └── Headless Linux DPI sensor daemon + systemd service (libpcap + OpenSSL only)
```

---

## Independent Builds (Zero Cross-Coupling)

Each component builds cleanly on its own without requiring the others:

### 1. Main Engine Only (Linux — no X11 / OpenGL / desktop libraries)
```bash
sudo apt install -y build-essential cmake pkg-config libpcap-dev libssl-dev libsqlite3-0 iproute2 iptables nftables libcap2-bin

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

### 2. Endpoint Agent Only (zero dependency on root project or `libpcap`)
```bash
# Linux Desktop Tray Agent
make -C agent linux

# Linux Headless Server Agent (zero X11, zero D-Bus)
make -C agent headless

# Windows x64 Portable .exe + 1-Click Setup.exe (via host MinGW or isolated Docker)
./scripts/build_agent.sh windows
./scripts/build_agent.sh windows-docker

# Or standalone CMake inside agent/
cmake -S agent -B agent/build -DCMAKE_BUILD_TYPE=Release
cmake --build agent/build -j"$(nproc)"
```

### 3. Remote 24/7 DPI Probe Only (does not configure or build root engine)
```bash
cmake -S probe -B probe/build -DCMAKE_BUILD_TYPE=Release
cmake --build probe/build -j"$(nproc)"
```

### Website-Ready Distribution Packages (`dist/`)
Build any component independently or all together:
```bash
./scripts/build_engine.sh   # Main Linux Engine (.deb + .tar.gz)
./scripts/build_probe.sh    # Standalone 24/7 Probe (.deb + binary)
./scripts/build_agent.sh    # Standalone Endpoint Agents (linux/headless/windows/macos)
./scripts/package_dist.sh   # All packages + SHA256SUMS.txt + manifest.json
```

---

## Running the Core Engine

### Terminal Foreground Mode
```bash
# With root (uses FHS paths /etc/ashwire and /var/lib/ashwire)
sudo ./build/ashwire

# Or non-root with Linux capabilities (uses ~/.config/ashwire and ~/.local/share/ashwire)
sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire
./build/ashwire

# Custom isolated config/data directories (ideal for testing/development)
./build/ashwire --config-dir ./dev-cfg --data-dir ./dev-data

# Showcase/demo mode (zero privileges, zero network I/O, in-memory SQLite)
./build/ashwire --demo
```

### 24/7 `systemd` Service Mode (`.deb` Package)
```bash
sudo apt install ./dist/ashwire_2.0.0_amd64.deb
sudo systemctl enable --now ashwire
sudo journalctl -u ashwire -f
```

### CLI & Offline Forensics Commands
```bash
ashwire --list-ifaces --json
ashwire --discover --iface eth0 --json
ashwire --headless --iface eth0 --scope-cidr 192.168.1.0/24 --out alerts.jsonl
ashwire --pcap capture.pcap --out report.html
ashwire --follow capture.pcap --flow 10.0.0.5:51234-93.184.216.34:443
ashwire --scan 192.168.1.0/24 --ports top100 --json
ashwire --update-db
```

---

## Optional Local AI Sidecar (`ashwire-llm`)

Built independently when desired and placed in `/usr/libexec/ashwire/ashwire-llm` (0 MB RAM when idle):
```bash
./scripts/build_llm_sidecar.sh
```
