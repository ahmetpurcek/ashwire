<p align="center">
  <img src="docs/ashwire-mark-light-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native C11 Local Network Defense Engine &amp; Embedded HTTPS Web Console — IDS, Packet Forensics, 3D Topology, Port/CVE Scanner, Traffic Policy &amp; SOAR.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Engine-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Web%20Console-React%2019%20%2B%20TypeScript%20%2B%20Three.js-F0343A?style=flat-square" alt="React 19 + TypeScript + Three.js" />
  <img src="https://img.shields.io/badge/Platform-Linux%20(Engine)%20%7C%20Windows%2C%20macOS%20%26%20Linux%20(Agent)-E63946?style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit written permission to test.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Ashwire Web Console — Dashboard" width="100%" />
</p>

---

## Web Console Showcase

The React 19 + TypeScript + Three.js Web Console (`web/`) is gzip-embedded directly into `build/ashwire` — no Nginx, Node.js runtime, or reverse proxy is needed at runtime.

| | |
| :---: | :---: |
| <img src="docs/screenshots/atlas.png" alt="ATLAS 3D WebGL Topology" /><br/>**ATLAS 3D Topology** — WebGL 3D LAN/WAN map, live packet pulses, attack paths &amp; offline GeoIP | <img src="docs/screenshots/warden.png" alt="WARDEN Intrusion Detection" /><br/>**WARDEN IDS** — Real-time Suricata &amp; anomaly alerts, risky hosts &amp; triage inspector |
| <img src="docs/screenshots/siphon.png" alt="SIPHON Packet Forensics" /><br/>**SIPHON Forensics** — Live L2–L7 packet capture, BPF/AI filters, PDU tree, Hex dump &amp; TLS decrypt | <img src="docs/screenshots/sonar.png" alt="SONAR Port & CVE Scanner" /><br/>**SONAR Scanner** — 11 scan modes (`T0–T5`), OS/banner detection, NVD/KEV/EPSS CVEs &amp; YAML probes |
| <img src="docs/screenshots/dossier.png" alt="DOSSIER 360° Security Reports" /><br/>**DOSSIER Reports** — 360° host risk breakdown, CIS/ISO27001/NIS2/KVKK checks &amp; PDF/HTML/SARIF export | <img src="docs/screenshots/login.png" alt="Ashwire 3D Particle Sign-In Console" /><br/>**Encrypted Local Auth** — TLS 1.3 local console, interactive 3D particle cloud, 3-step setup &amp; Root CA |

### Modules

| Module | Capabilities |
| :--- | :--- |
| **Dashboard** | Live host discovery, visibility coverage, watchlist &amp; ARP isolation controls, recent threats |
| **ATLAS Topology** | 3D / Top-Down WebGL topology (`Orbit`, `Layers`, `Physics`), attack paths &amp; offline GeoIP |
| **Warden IDS** | Suricata signatures, IN/OUT/LATERAL tagging, MITRE ATT&amp;CK, JA3/JA4 &amp; mute rules |
| **Siphon Forensics** | Live capture &amp; PCAP recorder (`Packets`, `Conversations`, `Graph`, `Files`, `Stream`) |
| **Sonar Scanner** | Port &amp; CVE scanner, Nmap/Masscan/Nessus import, CVE DB updater &amp; custom YAML probes |
| **Arbiter Policy** | Website/domain blocking (DNS/RST/QUIC/Sinkhole), `tc/HTB` speed limits &amp; DoH/DoT controls |
| **Aegis SOAR** | 4 response modes (`Monitor`, `Suggest`, `Approve`, `Auto`), playbooks, safe-list &amp; rollback |
| **Dossier Reports** | 360° per-host risk score, timeline, trend history, compliance checks &amp; multi-format export |
| **Sensors &amp; Agents** | TLS 1.3 endpoint agent server (1-click installers), NetFlow/sFlow collector &amp; remote probes |
| **Settings &amp; Security** | SQLite backup/retention, local LLM / BYOK AI, Root CA / custom PEM, webhooks &amp; RBAC audit log |

---

## 1. Main Application (Linux — Engine & Web Console)

Build and run **only** the main Ashwire engine (`build/ashwire`). You do **not** need MinGW, NSIS, or any agent/probe builds for this.

### Install Dependencies

**Debian / Ubuntu / Kali:**
```bash
sudo apt update && sudo apt install -y \
  build-essential cmake pkg-config libpcap-dev libssl-dev \
  libsqlite3-0 iproute2 iptables nftables libcap2-bin python3 nodejs npm
```

**Arch Linux:**
```bash
sudo pacman -S --needed base-devel cmake pkgconf libpcap openssl sqlite iproute2 nftables libcap python nodejs npm
```

### Build & Run

```bash
./scripts/build.sh
```

Then start Ashwire and open **`https://127.0.0.1:8443`**:

```bash
# Demo mode (no root, synthetic 12-host dataset — login: admin / ashwire-demo)
./build/ashwire --demo

# Live LAN monitoring
sudo ./build/ashwire
```

> **Tip:** To run live LAN capture without `sudo`, grant capabilities once:
> `sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire`

---

## 2. Endpoint Agents & Remote Probe (Ready-to-Run in `dist/`)

Pre-built standalone files live in `dist/` — client machines do **not** need to compile anything.

### Windows PCs (Endpoint Agent)
- Download **`dist/AshwireAgentSetup.exe`** and double-click to install (or paste the 1-line PowerShell installer from **Sensors & Agents** in the Web Console).

### macOS (Endpoint Agent)
- Download **`dist/AshwireAgent.dmg`**, open it, and drag **Ashwire Agent** to **Applications** (or paste the 1-line macOS installer from **Sensors & Agents** in the Web Console).
- *(To generate/update `dist/AshwireAgent.dmg` without a Mac, run the **Build macOS Agent (.dmg)** workflow in GitHub Actions — it builds on `macos-latest` and commits directly to `dist/AshwireAgent.dmg`.)*

### Linux Hosts (Endpoint Agent)
- Download and run **`dist/ashwire-agent`** (or use the 1-line command from **Sensors & Agents** in the Web Console).

### Remote Linux Gateways (24/7 DPI Probe)
- Download and run **`dist/ashwire-probe`** on a gateway/Raspberry Pi for 24/7 TLS 1.3 telemetry streaming.

### Rebuilding `dist/` (Maintainers)
```bash
./scripts/build.sh              # Main app only (Linux) -> build/ashwire
./scripts/build.sh agent-win    # Windows installer (Linux + mingw-w64 nsis) -> dist/AshwireAgentSetup.exe
./scripts/build.sh agent-macos  # macOS .dmg (on macOS, or via GitHub Actions) -> dist/AshwireAgent.dmg
./scripts/build.sh agent-linux  # Linux agent -> dist/ashwire-agent
./scripts/build.sh probe        # Linux probe -> dist/ashwire-probe
./scripts/build.sh all          # Rebuild all Linux + Windows targets at once
```

---

## CLI & Dev Reference

```bash
# Offline PCAP forensics & CLI scanning
./build/ashwire --pcap capture.pcap --out report.html
./build/ashwire --scan 192.168.1.0/24 --ports top100 --json
./build/ashwire --discover --iface eth0 --json

# Frontend hot-reload development (http://127.0.0.1:5173)
./build/ashwire --demo --bind 127.0.0.1 --port 8443
cd web && npm run dev
```
