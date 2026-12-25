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
  <img src="https://img.shields.io/badge/Platform-Linux%20(Debian%20%2F%20Ubuntu%20%2F%20Kali%20%2F%20Arch)-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit written permission to test.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Ashwire Web Console — Dashboard" width="100%" />
</p>

---

## Web Console Showcase

The React 19 + TypeScript + Three.js Web Console (`web/`) is gzip-embedded directly into the single C11 `ashwire` binary — no Nginx, Node.js runtime, or reverse proxy is needed in production.

| | |
| :---: | :---: |
| <img src="docs/screenshots/atlas.png" alt="ATLAS 3D WebGL Topology" /><br/>**ATLAS 3D Topology** — WebGL 3D LAN/WAN map, live packet pulses, attack paths &amp; offline GeoIP | <img src="docs/screenshots/warden.png" alt="WARDEN Intrusion Detection" /><br/>**WARDEN IDS** — Real-time Suricata &amp; anomaly alerts, risky hosts &amp; triage inspector |
| <img src="docs/screenshots/siphon.png" alt="SIPHON Packet Forensics" /><br/>**SIPHON Forensics** — Live L2–L7 packet capture, BPF/AI filters, PDU tree, Hex dump &amp; TLS decrypt | <img src="docs/screenshots/sonar.png" alt="SONAR Port & CVE Scanner" /><br/>**SONAR Scanner** — 11 scan modes (`T0–T5`), OS/banner detection, NVD/KEV/EPSS CVEs &amp; YAML probes |
| <img src="docs/screenshots/dossier.png" alt="DOSSIER 360° Security Reports" /><br/>**DOSSIER Reports** — 360° host risk breakdown, CIS/ISO27001/NIS2/KVKK checks &amp; PDF/HTML/SARIF export | <img src="docs/screenshots/login.png" alt="Ashwire 3D Particle Sign-In Console" /><br/>**Encrypted Local Auth** — TLS 1.3 local console, interactive 3D particle cloud, 3-step setup &amp; Root CA |

### Modules

| Module | What it does |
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

## Installation & Quick Start (3 Steps)

### Step 1 — Install System Dependencies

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

### Step 2 — Build Ashwire (Web Console + C11 Engine)

```bash
./scripts/build_engine.sh
```

This single script builds the embedded Web Console (`web/dist`), compiles `build/ashwire`, and creates the `.deb` package and `.tar.gz` archive in `dist/`.

### Step 3 — Run Ashwire

Choose one mode and open **`https://127.0.0.1:8443`** in your browser:

- **Demo Mode (zero root, zero network I/O — sign in with `admin` / `ashwire-demo`):**
  ```bash
  ./build/ashwire --demo
  ```
- **Live LAN Mode (foreground):**
  ```bash
  sudo ./build/ashwire
  ```
- **24/7 `systemd` Service (Debian / Ubuntu / Kali):**
  ```bash
  sudo apt install ./dist/ashwire_2.0.0_amd64.deb
  sudo systemctl enable --now ashwire
  ```

> **Tip (non-root live capture):** Run `sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire` once to launch `./build/ashwire` without `sudo`.

---

## Optional Components

Each component is completely independent and optional.

### Endpoint Agents (Linux / Windows / macOS)
```bash
./scripts/build_agent.sh linux           # Linux Desktop Tray + .deb (requires libx11-dev)
./scripts/build_agent.sh headless        # Linux Headless Server Agent (zero X11/D-Bus)
./scripts/build_agent.sh windows         # Windows x64 Portable .exe + Setup.exe (MinGW + NSIS)
./scripts/build_agent.sh windows-docker  # Windows x64 build via Docker (no host MinGW)
./scripts/build_agent.sh all             # Build all supported targets for current host
```

### 24/7 Remote DPI Probe (Linux)
```bash
./scripts/build_probe.sh
```

### Build All Release Packages (`dist/` + `SHA256SUMS.txt` + `manifest.json`)
```bash
./scripts/package_dist.sh
```

### Optional Local AI Sidecar (`ashwire-llm`)
```bash
./scripts/build_llm_sidecar.sh
```

---

## Development & CLI Reference

### Web Console Hot-Reload Development
```bash
# Terminal 1 — Backend API in demo mode
./build/ashwire --demo --bind 127.0.0.1 --port 8443

# Terminal 2 — Vite dev server (http://127.0.0.1:5173)
cd web && npm install && npm run dev
```

### Running Tests
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

### Useful CLI Commands
```bash
ashwire --list-ifaces --json
ashwire --discover --iface eth0 --json
ashwire --headless --iface eth0 --scope-cidr 192.168.1.0/24 --out alerts.jsonl
ashwire --pcap capture.pcap --out report.html
ashwire --follow capture.pcap --flow 10.0.0.5:51234-93.184.216.34:443
ashwire --scan 192.168.1.0/24 --ports top100 --json
ashwire --update-db
```
