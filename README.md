<p align="center">
  <img src="docs/ashwire-mark-light-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native C11 Headless NDR Engine &amp; Embedded HTTPS Web Console — IDS, Packet Forensics, 3D Topology, Port/CVE Scanner, Traffic Policy &amp; SOAR.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Engine-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Web%20Console-React%2019%20%2B%20TypeScript%20%2B%20Three.js-F0343A?style=flat-square" alt="React 19 + TypeScript + Three.js" />
  <img src="https://img.shields.io/badge/Platform-Linux%20Server%20%2F%20Debian%20%2F%20Ubuntu%20%2F%20Kali%20%2F%20Arch-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit written permission to test.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Ashwire Web Console — Dashboard" width="100%" />
</p>

---

## Web Console Showcase

Ashwire ships with a **self-contained HTTPS Web Console** (`web/`) compiled with **React 19, TypeScript, Vite, and Three.js** and gzip-embedded directly into the single C11 `ashwire` binary at build time — no Node.js runtime, Nginx, or reverse proxy required in production.

| | |
| :---: | :---: |
| <img src="docs/screenshots/atlas.png" alt="ATLAS 3D WebGL Topology" /><br/>**ATLAS 3D Topology** — Interactive WebGL 3D LAN/WAN graph, live Bezier packet pulses, attack paths & offline GeoIP | <img src="docs/screenshots/warden.png" alt="WARDEN Intrusion Detection" /><br/>**WARDEN IDS** — Real-time Suricata & behavioral alerts, severity ribbon, risky host scoring & triage inspector |
| <img src="docs/screenshots/siphon.png" alt="SIPHON Packet Forensics" /><br/>**SIPHON Forensics** — Live L2–L7 packet capture, BPF/display/AI filters, PDU layer tree, highlighted Hex/ASCII dump & TLS stream decryption | <img src="docs/screenshots/sonar.png" alt="SONAR Port & CVE Scanner" /><br/>**SONAR Scanner** — 11 scan modes (`T0–T5`), banner/OS fingerprinting, NVD/KEV/EPSS CVE matching & custom YAML probes |
| <img src="docs/screenshots/dossier.png" alt="DOSSIER 360° Security Reports" /><br/>**DOSSIER Reports** — 360° host risk breakdown, analyst notes, CIS v8 / ISO 27001 / NIS2 / KVKK checks & PDF/HTML/SARIF export | <img src="docs/screenshots/login.png" alt="Ashwire 3D Sign-In Console" /><br/>**Encrypted Local Auth** — TLS 1.3 local session, interactive Three.js 3D Defense Core, 3-step first-run setup & Root CA download |

### Console Modules

| Module | Capabilities |
| :--- | :--- |
| **Dashboard** | Live host discovery, visibility coverage telemetry, watchlist & ARP isolation controls, recent threats feed |
| **ATLAS Topology** | 3D / Top-Down WebGL network map (`Orbit`, `Layers`, `Physics`), floating HUD inspection, attack paths, offline DB-IP Lite GeoIP |
| **Warden IDS** | Suricata rule engine, IN/OUT/LATERAL direction tagging, MITRE ATT&CK mapping, JA3/JA4 fingerprinting, mute rules & triage workflow |
| **Siphon Forensics** | Live capture & PCAP disk recording, 5 views (`Packets`, `Conversations`, `Traffic Graph`, `Files`, `Stream`), `SSLKEYLOGFILE` TLS decryption |
| **Sonar Scanner** | Multi-target port & vulnerability scanner, Nmap/Masscan/Nessus import, CVE database updates, custom YAML misconfiguration checks |
| **Arbiter Policy** | Website & domain blocking (DNS/RST/QUIC/Sinkhole), kernel `tc/HTB` speed limits, visited sites audit, DoH/DoT & router integrations |
| **Aegis SOAR** | 4 response modes (`Monitor`, `Suggest`, `Approve`, `Auto`), playbook rule builder, approval queue, safe-listed hosts & emergency rollback |
| **Dossier Reports** | Per-host 360° risk scoring across all 4 engines, incident timeline, posture history trend, compliance checks & multi-format export |
| **Sensors & Agents** | TLS 1.3 endpoint agent receiver with 1-click SHA-256 installers, NetFlow/IPFIX/sFlow collector & 24/7 remote Linux probe fleet |
| **Settings & Security** | SQLite retention & backup, local LLM / BYOK AI assistant, Root CA & custom PEM TLS certificates, Telegram/Slack/Discord/Syslog webhooks, RBAC & audit log |

---

## Architecture Overview (v2 — Pure Headless C11 Engine & Embedded Web UI)

Ashwire is split into **independent buildable & deployable components** with **zero desktop GUI dependencies** (no X11, Wayland, OpenGL, or font stack required on the Linux host):

```text
1. Ashwire Engine + Embedded Web Console (root CMakeLists.txt + web/)
   ├── Pure C11 headless daemon + HTTPS/WSS control server (CivetWeb + OpenSSL TLS 1.3)
   │   ├── WARDEN  (Suricata rules, Threat Intel, IN/OUT/LAT, MITRE, JA3/JA4, Behavior)
   │   ├── SIPHON  (L2–L7 Dissector, TLS 1.2/1.3 decrypt, File Carving, PCAP Replay)
   │   ├── ATLAS   (Network Topology Graph, Attack Paths & Offline MMDB GeoIP)
   │   ├── SONAR   (11 Scan Modes, Nmap/Nessus Import, NVD/KEV/EPSS, YAML Probes)
   │   ├── ARBITER (DNS/RST/QUIC, iptables/nftables, DoH/DoT, 5 Router APIs, tc/HTB)
   │   ├── AEGIS   (Playbook SOAR, Approval Queue, TTL Quarantine, 9 Webhooks, Rollback)
   │   ├── DOSSIER (360° Risk Score, CIS/ISO27001/NIS2/KVKK Checks, PDF/HTML/SARIF)
   │   └── SENSORS (TLS 1.3 Agent Receiver, NetFlow/IPFIX/sFlow Collector, Probe Client)
   └── Embedded React 19 + TypeScript + Three.js Web UI (web/dist -> C asset bundle)

2. Ashwire Endpoint Agent (agent/ — 100% standalone CMakeLists.txt + Makefile)
   ├── Windows x64: Zero-DLL System Tray .exe + 1-Click NSIS Setup.exe (~350 KB)
   ├── macOS:       Native Cocoa Menu Bar .app / .dmg (static OpenSSL)
   └── Linux:       Desktop System Tray (.deb) + Zero-X11 Headless Server binary (~77 KB)

3. Ashwire 24/7 Remote Probe (probe/ — 100% standalone CMakeLists.txt)
   └── Headless Linux DPI sensor daemon + systemd service (libpcap + OpenSSL only)
```

---

## Quick Start (Web Console)

### Try Instantly in Demo Mode (Zero Root / Zero Network I/O)
```bash
./build/ashwire --demo
```
Open **`https://127.0.0.1:8443`** in your browser and sign in with **`admin`** / **`ashwire-demo`** to explore the full Web Console with 12 simulated hosts, live IDS alerts, 3D ATLAS topology, packet stream, SONAR CVE findings, and compliance reports.

### Live LAN Monitoring Mode
```bash
# With root (uses FHS paths /etc/ashwire and /var/lib/ashwire)
sudo ./build/ashwire

# Or non-root with Linux capabilities (uses ~/.config/ashwire and ~/.local/share/ashwire)
sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire
./build/ashwire

# Custom isolated config/data directories & bind address
./build/ashwire --bind 127.0.0.1 --port 8443 --config-dir ./dev-cfg --data-dir ./dev-data
```
On first launch, open **`https://127.0.0.1:8443`** to complete the 3-step setup wizard and optionally download `ashwire-root-ca.crt` to eliminate browser self-signed certificate warnings on your LAN.

---

## Building from Source

### 1. Web Console + Main Engine (Embedded Single Binary)
```bash
sudo apt install -y build-essential cmake pkg-config libpcap-dev libssl-dev libsqlite3-0 iproute2 iptables nftables libcap2-bin python3 nodejs npm

# Build the React/TypeScript/Three.js web console
cd web && npm install && npm run build && cd ..

# Configure & build the C11 engine (automatically embeds gzipped web/dist into build/ashwire)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

### Frontend Development Workflow (Hot Reload)
Run the C11 backend in API/WebSocket mode alongside the Vite dev server (`http://127.0.0.1:5173`):
```bash
# Terminal 1 — Backend API (or --demo for synthetic data)
./build/ashwire --demo --bind 127.0.0.1 --port 8443

# Terminal 2 — Vite HMR dev server proxying /api, /bootstrap, and /ws
cd web && npm run dev
```

### 2. Endpoint Agent Only (Zero Dependency on Root Project or `libpcap`)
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

### 3. Remote 24/7 DPI Probe Only
```bash
cmake -S probe -B probe/build -DCMAKE_BUILD_TYPE=Release
cmake --build probe/build -j"$(nproc)"
```

### Distribution Packages (`dist/`)
```bash
./scripts/build_engine.sh   # Main Linux Engine (.deb + .tar.gz)
./scripts/build_probe.sh    # Standalone 24/7 Probe (.deb + binary)
./scripts/build_agent.sh    # Standalone Endpoint Agents (linux/headless/windows/macos)
./scripts/package_dist.sh   # All packages + SHA256SUMS.txt + manifest.json
```

---

## Running as a 24/7 `systemd` Service & CLI Usage

### `systemd` Service Mode (`.deb` Package)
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
