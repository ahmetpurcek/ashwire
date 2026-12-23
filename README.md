<p align="center">
  <img src="docs/ashwire-mark-light-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native Linux NDR, advanced IDS, packet forensics, port/CVE scanner, traffic policy &amp; SOC console — unified in a single C11 platform.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Platform-Kali%20%2F%20Debian%20%2F%20Ubuntu%20%2F%20BlackArch-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/UI-Raylib%206%20%2B%20raygui-F4A261?style=flat-square" alt="Raylib" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
</p>

<p align="center">
  <img src="docs/screenshots/atlas.png" alt="Ashwire ATLAS 3D Network Topology" width="100%" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit written permission to test. See [Legal](#legal).

---

## Overview

**Ashwire** is a native Linux desktop and CLI security console engineered specifically for **Kali Linux**, Debian/Ubuntu, and **BlackArch**. Instead of juggling disconnected terminal scripts, packet sniffers, port scanners, and spreadsheets, Ashwire unifies host discovery, live L2–L7 packet forensics, intrusion detection, port/CVE auditing, kernel-level traffic enforcement, SOAR playbooks, and executive PDF reporting inside one ultra-fast window.

Built from scratch in **C (C11)** with **Raylib**, **libpcap**, **OpenSSL**, and **SQLite3 WAL** — with zero Electron/JVM overhead — every module shares **one real-time packet and state pipeline**:

```text
3-Input Hybrid Telemetry:
  • ashwire-agent (Linux/Win/macOS) ──┐
  • NetFlow v5/v9 · IPFIX · sFlow ────┼──► WARDEN  (Suricata, Threat Intel, IN/OUT/LAT, MITRE, Traffic Log, Behavior)
  • ashwire-probe (24/7 TLS DPI) ─────┤      ├──► SIPHON  (L2–L7 Dissector, TLS 1.2 CBC/AEAD & 1.3, Conv, I/O Graph)
  • Local libpcap + Hybrid Watchlist ─┘      ├──► ATLAS   (3D/2D Topology, 3D Attack Paths & Offline MMDB GeoIP)
    (39k Offline OUI · Zero-Spoof Agents)    ├──► ARBITER (DNS/RST/nftables/IPv6 DoH, 5 Router APIs & tc/HTB)
                                             └──► AEGIS   (Playbook SOAR, 9 Webhooks & Rollback)
                                                    │
       SONAR (11 Modes, Nmap/Nessus Import, ────────┴──► DOSSIER (360° Risk, 16-Control Checks, PDF/CSV/SARIF)
              NVD/KEV/EPSS & YAML Probes)           │
                                            SQLite3 WAL Persistence (Alerts, Profiles, Triage & Scan Diffs)
```

---

## Contents

1. [Modules & Features](#modules--features)
2. [Platform & Enterprise Capabilities](#platform--enterprise-capabilities)
3. [Screenshots](#screenshots)
4. [Installation (`.deb`, BlackArch & Source Build)](#installation-deb-blackarch--source-build)
5. [How to Use (Zero-Config Launch)](#how-to-use-zero-config-launch)
6. [Demo Mode (`--demo`)](#demo-mode---demo)
7. [CLI, PCAP Replay & Headless Modes](#cli-pcap-replay--headless-modes)
8. [24/7 Remote Sensors & Endpoint Agents (`ashwire-probe` & `ashwire-agent`)](#247-remote-sensors--endpoint-agents-ashwire-probe--ashwire-agent)
9. [Running the Unit Test Suite (`ctest`)](#running-the-unit-test-suite-ctest)
10. [Limits & Operational Notes](#limits--operational-notes)
11. [Legal](#legal)

---

## Modules & Features

| Tab | What it does |
|---|---|
| **DASHBOARD** *(Discovery & Scope)* | Multi-interface `Network Setup` (NIC/CIDR/PPS), active raw ARP sweep + L2/L3 host fingerprinting (`mDNS`, `SSDP`, `DHCP`, `LLDP`, `CDP`, `NBNS`), 39,627-entry offline IEEE OUI vendor database with randomized MAC detection, automatic hybrid Watchlist scope (`Agent`/`Router Flow` hosts are zero-spoof; manually watched devices use ARP-MITM on `Start`), 1-click ARP black-hole isolation (`Block` / `Unblock`), and rich 2-line `Recent Threats` with direct WARDEN & packet capture jump. |
| **ATLAS** *(3D & 2D Network Topology)* | Interactive `3D View` & `Top-Down` graph (`Orbit`, `Layers`, `Physics`) showing LAN hosts, animated live packet pulses, multi-hop **3D Attack Path** visualization, threat edges, and external WAN destinations enriched via offline MaxMind GeoLite2 `.mmdb` (plus opt-in online GeoIP/ASN). |
| **WARDEN** *(Intrusion Detection & NDR)* | Full **Suricata rule parser** (multi-`content`, hex bytes, `pcre`, sticky buffers, `Loaded/Skipped` stats), live **Threat Intel Sync** (Abuse.ch SSLBL/Feodo/ThreatFox/URLhaus, Spamhaus DROP, Tor Exit Nodes, ET Open), **Inbound / Outbound / Internal** direction & **MITRE ATT&CK** tagging, **JA3/JA4/JA3S** TLS fingerprinting, **Zeek-style Traffic Log** (`Flows / DNS / TLS / HTTP / SMB`), **14-day SQLite Behavioral Baseline** & jitter-tolerant C2 detection, SONAR→WARDEN risk boost, persistent SQLite **Muted & Baseline** rules, inline investigation notes, **Flight Recorder** evidence PCAPs, interactive `Risky Devices` (`Devices` / `Incidents`), and `--headless` JSONL streaming. |
| **SENSORS** *(Zero-Spoof Telemetry Hub)* | Unified 3-input sensor console: **Device Agents** (TLS 1.3 + HMAC receiver for lightweight native System Tray / Menu Bar `ashwire-agent` clients on Windows, macOS & Linux with automatic **Hostname + IP + MAC** inventory persistence), **Router Flows** (UDP **NetFlow v5/v9, IPFIX & sFlow v5** collector with copy-paste setup snippets for OPNsense, pfSense, MikroTik, UniFi, OpenWrt & Cisco), and **Remote Probes** (up to 16 concurrent TLS 1.3 + HMAC `ashwire-probe` 24/7 DPI sensors). |
| **SIPHON** *(Packet Forensics)* | Wireshark-style capture analyzer with collapsible `Advanced Capture` (`BPF` + `SSLKEYLOGFILE`), synchronized byte-range PDU tree with toggleable **JetBrainsMono `Raw Hex`** dump, deep dissectors (`Ethernet`, `ARP`, `IPv4/IPv6`, `TCP/UDP/ICMP`, `DNS`, `HTTP`, `TLS SNI/JA3/JA4`, `QUIC Initial SNI`, `SMB2`, `Kerberos`, `MQTT`, `Modbus`), Wireshark-like display filters, **`Follow Stream`** with **TLS 1.3 + TLS 1.2 AEAD & CBC** decryption, **`Conversations`**, interactive **`Traffic Graph`**, **Flight Recorder** ring-buffer, `.pcap` recording, and read-only **`Open File`** inspection or explicit replay + IDS. |
| **SONAR** *(Port, OS, CVE & YAML Scanner)* | Multi-target scanner supporting 11 modes (`TCP Connect`, `SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`), `T0`–`T5` timing templates and decoy/MAC-spoof/fragmentation controls tucked cleanly under **`Advanced Scan Options`**, OS fingerprinting, external **Nmap XML / Masscan JSON-XML / Nessus `.nessus` Import (`Import`)**, opt-in misconfiguration audit + **Custom YAML Probe Engine (`Custom Checks`)** (`assets/probes/` & `~/.config/ashwire/probes/`), and offline **CVE/CVSS + NVD / CISA KEV / EPSS** matching with live `Update CVEs` sync and historical scan diffing. |
| **ARBITER** *(Policy & Traffic Shaping)* | Enforces per-host and per-domain blocking (`exact`, `*.domain`, glob, IP) across **`Block Websites`**, **`Speed Limits`**, **`Visited Sites`**, and **`Router & DNS`** — combining DNS sinkhole, TCP RST, QUIC ICMP, deterministic kernel **`iptables` (`ASHWIRE_SB`) + native `nftables`**, **IPv4 + IPv6 DoH/DoT blocker**, full block/unblock **Router API** drivers (**OPNsense, pfSense, MikroTik, UniFi, OpenWrt**), and `tc`/HTB per-IP bandwidth caps. |
| **AEGIS** *(Playbook Mini SOAR)* | Playbook-driven response engine with 4 modes: `Off`, `Simulate` (Dry-Run), `Ask Me` (Approval Queue), and `Auto`. Includes gateway/local/`Safe Devices` protection, MAC baseline anomaly detection, timed TTL quarantine, automatic forensic PCAP capture, **9 outbound webhook formats** (`generic`, `slack`, `discord`, `teams`, `pagerduty`, `splunk_hec`, `thehive`, `jira`, `wazuh`), and a 1-click **`Undo All Active Actions`** emergency brake. |
| **DOSSIER** *(360° Risk & Report Studio)* | Aggregates WARDEN, SONAR, ARBITER, and AEGIS signals into transparent 0–100 per-device risk scores, a network posture grade (`A`–`F`), SQLite3 **SVG Risk Trend** charts, 16-control evidence-backed **`Security Checks`** (**CIS v8 / ISO 27001:2022 / NIS2 / KVKK**) with remediation guidance, persistent device notes, and 1-click **White-Label PDF, HTML, Markdown, JSON, CSV & SARIF 2.1.0** exports under **`Export Report`**. |

---

## Platform & Enterprise Capabilities

- **SQLite3 WAL Persistence:** Automatically stores device inventory, IP history, WARDEN alerts, triage status/notes, FP suppression rules, 14-day behavioral host profiles, SONAR scan diffs, ARBITER policies, and posture risk snapshots in `~/.local/share/ashwire/ashwire.db` (configurable retention + 1-click `VACUUM INTO` backup; zero disk writes in `--demo`).
- **Notifications & SIEM Hub (`Settings` -> `Notifications`):** Native OpenSSL TLS + POSIX async delivery (zero `libcurl`) to **Telegram**, **Slack**, **Discord**, **Generic JSON Webhooks** (with HMAC-SHA256 signing & custom headers), **SMTP**, **Syslog RFC 5424 + CEF (UDP/TCP)**, and rolling 10 MB JSONL logs — with per-minute anti-spam throttling and 1-click test alerts.
- **Approachable Commercial UX:** Cohesive Ashwire obsidian & ember design system derived strictly from the official brand mark, progressive disclosure for expert knobs, inline hover tooltips, global keyboard shortcuts (`Alt+1..9` tabs, `Ctrl+Shift+A` floating AI panel, `Ctrl+,` Settings, `Ctrl+E` Quick Export, `Space` pause SIPHON, `F1` Shortcuts overlay, `Esc` close modals), unified right-click device context menu, crisp multi-tier Unicode typography (`DejaVuSans` + `JetBrainsMono`), and adaptive 60/24/12 FPS power saving.
- **Built-In & BYOK AI Assistant (`Ctrl+Shift+A` / `Settings` -> `AI Assistant`):** Floating draggable edge-docked AI chat panel supporting an on-demand built-in local LLM (0 MB RAM when closed) or any pasted Cloud API Key (OpenAI, Gemini, Claude, Groq, OpenRouter, xAI — auto-detected) to explain alerts/devices and generate SIPHON display filters.
- **Zero-Spoof Sensors & Offline Licensing (`SENSORS` / `Settings` -> `License`):** Connects up to 16 TLS 1.3 + HMAC `ashwire-probe` sensors, unlimited cross-platform `ashwire-agent` endpoints, and NetFlow/IPFIX/sFlow routers; supports offline **Ed25519** signed license verification (`ASHWIRE_LICENSE_PUBKEY_HEX` production key override + Community/Pro feature entitlements).

---

## Screenshots

*All screenshots below were captured directly from `./build/ashwire --demo` at 1920×1080 (4× MSAA) using synthetic lab data.*

<table>
  <tr>
    <td width="50%">
      <strong>DASHBOARD — Network Devices, Watchlist &amp; Recent Threats</strong><br/>
      <img src="docs/screenshots/dashboard.png" alt="Dashboard" />
    </td>
    <td width="50%">
      <strong>WARDEN — IDS Alerts, Risky Devices &amp; Forensic Triage</strong><br/>
      <img src="docs/screenshots/warden.png" alt="Warden IDS" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>SENSORS — Device Agents, Router Flows &amp; Remote Probes</strong><br/>
      <img src="docs/screenshots/sensors.png" alt="Sensors Hub" />
    </td>
    <td width="50%">
      <strong>SIPHON — Packet Inspector, Conversations &amp; Traffic Graph</strong><br/>
      <img src="docs/screenshots/siphon.png" alt="Siphon Packet Analyzer" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>SONAR — Port/CVE Scanner, Scan Import &amp; Custom Checks</strong><br/>
      <img src="docs/screenshots/sonar.png" alt="Sonar Port Scanner" />
    </td>
    <td width="50%">
      <strong>ARBITER — Block Websites, Speed Limits &amp; Router/DNS</strong><br/>
      <img src="docs/screenshots/arbiter.png" alt="Arbiter" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>AEGIS — Playbook Rules, Approvals &amp; Safe Devices</strong><br/>
      <img src="docs/screenshots/aegis.png" alt="Aegis SOAR" />
    </td>
    <td width="50%">
      <strong>DOSSIER — 360° Device Risk, Security Checks &amp; Report Export</strong><br/>
      <img src="docs/screenshots/dossier.png" alt="Dossier" />
    </td>
  </tr>
</table>

---

## Installation (`.deb`, BlackArch & Source Build)

### Option 1 — Kali Linux / Debian / Ubuntu `.deb` Package (Recommended)

Download the latest `.deb` from GitHub Releases (or build it locally with `cpack -G DEB`), then install with one command:

```bash
sudo apt install ./ashwire_1.0.0_amd64.deb
```

What the `.deb` package configures automatically:
- Installs **only** the main Ashwire Console (`/usr/bin/ashwire`) — endpoint agents (`ashwire-agent`) and 24/7 remote sensors (`ashwire-probe`) are packaged and installed completely separately
- Installs FHS data assets under `/usr/share/ashwire/` (`oui.tsv`, `cve_db.tsv`, `cve_nvd_sample.tsv`, built-in YAML probes under `probes/`, and bundled `DejaVuSans` & `JetBrainsMono` fonts)
- Applies Linux network capabilities (`setcap cap_net_raw,cap_net_admin=eip`) in `postinst` so raw packet capture, ARP discovery, and stealth scans work cleanly as your normal desktop user
- Installs the desktop launcher (`/usr/share/applications/ashwire.desktop`) and Polkit GUI elevation policy (`/usr/share/polkit-1/actions/org.ashwire.policy` with `allow_gui=true`) for full kernel firewall privileges via `pkexec`

### Option 2 — BlackArch / Arch Linux (`PKGBUILD`)

```bash
cd packaging/arch
makepkg -si
```

### Option 3 — Build from Source (and Optional `.deb` Generation)

#### 1. Install build dependencies

**Kali Linux / Debian Trixie+ (ships `libraylib-dev >= 6.0`):**
```bash
sudo apt update
sudo apt install -y \
    build-essential cmake pkg-config git \
    libpcap-dev libssl-dev libsqlite3-0 libraylib-dev \
    libx11-dev libdbus-1-dev \
    iptables nftables iproute2 libcap2-bin
```

**Debian 12 / Ubuntu 22.04 & 24.04 / Linux Mint (CMake auto-fetches Raylib 6.2):**
```bash
sudo apt update
sudo apt install -y \
    build-essential cmake pkg-config git \
    libpcap-dev libssl-dev libsqlite3-0 \
    libgl1-mesa-dev libx11-dev libdbus-1-dev libxcursor-dev libxinerama-dev \
    libxi-dev libxrandr-dev libxkbcommon-dev libwayland-dev \
    iptables nftables iproute2 libcap2-bin
```

> - Optional for building the Windows System Tray `.exe` and NSIS setup installer from Linux: `sudo apt install -y gcc-mingw-w64-x86-64 nsis`.
> - `weasyprint` is an optional runtime package for rich HTML-to-PDF rendering in DOSSIER (Ashwire also includes a zero-dependency built-in native PDF 1.4 generator as fallback).

#### 2. Configure, build & package

The repository keeps the main console, endpoint agents, and 24/7 sensor cleanly separated at the top level:

```text
src/ & include/  ─ Main Ashwire Console (Linux Desktop & CLI)
agent/           ─ Standalone Cross-Platform Endpoint Agent (core/, platform/, ui/, packaging/)
probe/           ─ Standalone 24/7 Headless DPI Sensor (ashwire_probe.c + systemd unit)
scripts/         ─ Website-ready multi-platform distribution packager (package_dist.sh)
```

```bash
git clone https://github.com/ahmetpurcek/ashwire.git
cd ashwire

# Build main console (ashwire), 24/7 sensor (ashwire-probe), and Linux Tray agent (ashwire-agent)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build -j"$(nproc)"

# Optional: cross-compile zero-DLL Windows System Tray .exe & NSIS Setup installer
cmake --build build --target ashwire-agent-win ashwire-agent-win-installer
```

To generate all standalone distribution packages in one step (Main Linux `.deb`, Windows NSIS Setup `.exe`, Windows portable Tray `.exe`, Linux Agent `.deb` & binary, 24/7 Probe binary, and `SHA256SUMS.txt` under `dist/`):
```bash
./scripts/package_dist.sh
```

Or build only the main console `.deb` locally:
```bash
cd build && cpack -G DEB
sudo apt install ./ashwire_1.0.0_amd64.deb
```

To run directly from `build/` without installing system-wide, grant capabilities once to the binary:
```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire
./build/ashwire
```

> **Offline / system-only builds:** Pass `-DASHWIRE_FETCH_RAYLIB=OFF` to disable the automatic `FetchContent` fallback.

---

## How to Use (Zero-Config Launch)

### Launching the GUI

After installing the `.deb` package (or setting capabilities on `./build/ashwire`), launch Ashwire directly from your **Kali / GNOME / KDE Application Menu** or from your terminal — works natively on both **Wayland** and **X11**:

```bash
# Standard launch (uses Linux CAP_NET_RAW / CAP_NET_ADMIN capabilities)
ashwire

# Full firewall & kernel enforcement privileges via Polkit GUI prompt
pkexec /usr/bin/ashwire

# Showcase demo mode (no privileges, zero network I/O, in-memory DB)
ashwire --demo
```

> **Without capabilities or Polkit (limited mode):** The GUI still opens cleanly, falls back to `procfs` for local visibility, supports offline `.pcap` replay, and allows `TCP Connect` scans in SONAR, while raw-socket and kernel enforcement features stay safely disabled.

### Typical Workflow

1. **Discover hosts (`DASHBOARD`):** Ashwire runs raw ARP discovery and L2/L3 fingerprinting on your selected interface (click `Network Setup` to pick interface, custom CIDR, or scan speed).
2. **Define your scope (`Watchlist` & `SENSORS`):**
   - Connect zero-spoof sources in **`SENSORS`** (**Device Agents** for Linux/Windows/macOS endpoints, **Router Flows** for NetFlow/IPFIX/sFlow, or **Remote Probes** for 24/7 DPI) — agent IPs join the Watchlist automatically without ARP spoofing.
   - For devices without an agent (phones, TVs, IoT), click `Watch` or `Watch All` on **`DASHBOARD`**, then click **`Start`** in the top bar (or **`Stop`** to restore ARP tables cleanly).
   - Click **`Block`** / **`Unblock`** on any device row for instant ARP black-hole isolation.
3. **Visualize & dissect (`ATLAS` & `SIPHON`):**
   - Switch to **`ATLAS`** to inspect the `3D View` / `Top-Down` topology, multi-hop **3D Attack Paths**, `External Sites` WAN nodes, and offline MMDB GeoIP/ASN data.
   - Switch to **`SIPHON`** to apply display filters (`ip.addr == ...`, `tls.sni`, `smb2`, `mqtt`, `modbus`, `!arp`), inspect the PDU tree (and optional `Raw Hex` dump), run **`Follow Stream`** reassembly (with TLS 1.2 CBC/AEAD & TLS 1.3 keylog decryption under `Advanced Capture`), open **`Conversations`** or **`Traffic Graph`**, or click **`Open File`** for read-only `.pcap`/`.pcapng` forensics.
4. **Triage threats (`WARDEN`):** Review live + persisted alerts, switch between `Alerts`, `Traffic Log`, and `Muted & Baseline`, inspect MITRE/direction/PCAP evidence, save investigation notes, mute false positives, or click `View Packets` / `Device Profile` / `Block IP` directly from Alert Details.
5. **Scan & audit (`SONAR`):** Select devices, port preset (`Top 100`, `Common`, `Custom`, `All`), expand `Advanced Scan Options` if you want custom probe types or `T0`–`T5` timing, toggle misconfiguration checks, and click **`Start Scan`**. Import external **Nmap / Masscan / Nessus** reports via `Import`, run or reload custom templates via `Custom Checks`, and refresh NVD/CISA KEV/EPSS via `Update CVEs`.
6. **Enforce & automate (`ARBITER` & `AEGIS`):**
   - In **`ARBITER`**, block domains/IPs (`Block Websites`), set bandwidth caps (`Speed Limits`), review visited domains (`Visited Sites`), or enable IPv4/IPv6 DoH/DoT & Router API rules (`Router & DNS`).
   - In **`AEGIS`**, start in `Simulate` or `Ask Me`, protect critical assets in `Safe Devices`, configure SIEM/chat webhooks, and approve/revert playbook actions — or click **`Undo All Active Actions`** at any time.
7. **Configure & export (`Settings` & `DOSSIER`):**
   - Open **`Settings`** (`Ctrl+,`) to configure SQLite retention/backup, Telegram/Slack/Discord/Syslog/Webhook alerts, Built-in/BYOK AI Assistant, and License.
   - Open **`DOSSIER`** to review 360° device risk breakdowns, 16-control evidence-backed `Security Checks` (CIS/ISO/NIS2/KVKK), SVG risk trends, and export **White-Label PDF, HTML, Markdown, JSON, CSV, or SARIF 2.1.0** reports under `Export Report`.

### Troubleshooting

| Symptom | Fix |
|---|---|
| `Watchlist is empty` when starting capture | Add one or more devices to `Watchlist` first (`Watch All` or `Watch`). |
| Raw capture or `SYN` scan reports insufficient privileges | Install the `.deb` package (applies `setcap` automatically), run `sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire`, or launch via `pkexec /usr/bin/ashwire`. |
| `FONT` or `oui.tsv` asset warning when running from custom directory | Run from the repo root (`./build/ashwire`) or install via `.deb` so FHS paths (`/usr/share/ashwire/`) resolve automatically. |
| Build fails fetching Raylib offline | Install `libraylib-dev >= 6.0` locally or configure with `-DASHWIRE_FETCH_RAYLIB=OFF`. |

---

## Demo Mode (`--demo`)

Explore the full interface, test workflows safely, or record demos without touching a real network or needing elevated privileges:

```bash
./build/ashwire --demo
```

In `--demo` mode:
- **Zero privileges required** and **zero real network activity** (no raw sockets, `libpcap`, `iptables`, `nftables`, or `tc`).
- **Zero disk side effects** — uses an in-memory SQLite3 database (`:memory:`) and never writes to `~/.config/ashwire/` or `~/.local/share/ashwire/`.
- Launches with a coherent synthetic lab (`10.42.0.0/24`, 12 hosts, 14 WARDEN alerts, 5 correlated incidents, 5 SONAR targets with CVE/CVSS/EPSS findings, 8 ARBITER rules, 4 rate limits, 7 AEGIS events, pre-populated ATLAS GeoIP/ASN, and live dissected packets).

---

## CLI, PCAP Replay & Headless Modes

Ashwire includes a full suite of scriptable, GUI-less CLI modes for automation, forensics, and SIEM pipelines:

```bash
# Headless WARDEN IDS streaming JSONL alerts
sudo ashwire --headless --iface eth0 --scope-cidr 192.168.1.0/24 --duration 60 --out alarms.jsonl

# Offline PCAP/PCAPNG replay through SIPHON + WARDEN + ATLAS + DOSSIER (zero network I/O)
ashwire --pcap capture.pcapng --out audit_report.html --json

# Follow & reconstruct a TCP stream from a PCAP file
ashwire --follow capture.pcap --flow 10.42.0.199:49008-10.42.0.10:80

# CLI SONAR port scan + opt-in active misconfig audit
sudo ashwire --scan 192.168.1.0/24 --ports 1-1024 --type syn --audit --json

# CLI ARP host discovery
sudo ashwire --discover --iface eth0 --cidr 192.168.1.0/24 --pps 1000 --json

# List network interfaces as JSON
ashwire --list-ifaces --json

# Refresh local NVD / CISA KEV / EPSS vulnerability database
ashwire --update-db

# Automated 1920x1080 screenshot capture of all 9 GUI tabs (used for docs/CI)
./build/ashwire --demo --screenshots docs/screenshots
```

Run `ashwire --help` for the full option reference.

---

## 24/7 Remote Sensors & Endpoint Agents (`ashwire-probe` & `ashwire-agent`)

Endpoint machines and remote network segments **do not** need the full Ashwire Console installed — only the lightweight standalone agent or probe binary.

### 1. Endpoint Agent (`ashwire-agent`) — Build, Install & Run per OS

`ashwire-agent` (`agent/`) is a zero-driver, zero-login background client that lives in the OS System Tray / Menu Bar. Enter your **Ashwire Server (`IP:9444`)** and **Secret Token** (from `SENSORS -> Device Agents` in the main console) once, click **Connect**, and it minimizes silently while streaming process-attributed connections, listening ports, DNS queries, and **Hostname + IP + MAC** over **TLS 1.3 + HMAC-SHA256** (zero ARP spoofing).

#### Windows (`AshwireAgentSetup-1.0.0-win64.exe` & Portable `.exe`)

Build both the zero-DLL Windows System Tray binary and the NSIS setup installer directly from your Linux host (requires `gcc-mingw-w64-x86-64` and `nsis`):

```bash
# Cross-compile from Linux repo root:
cmake --build build --target ashwire-agent-win ashwire-agent-win-installer
# Outputs:
#   build/ashwire-agent.exe                    (portable zero-DLL System Tray app)
#   build/AshwireAgentSetup-1.0.0-win64.exe    (Windows Next -> Install wizard + Uninstaller)

# Or package everything into dist/ in one step:
./scripts/package_dist.sh
# Outputs under dist/:
#   dist/AshwireAgentSetup-1.0.0-win64.exe
#   dist/ashwire-agent-1.0.0-win64-portable.exe
```

Copy either `.exe` from `build/` or `dist/` onto the target Windows PC (or serve it from your own release/website download page):
1. Run **`AshwireAgentSetup-1.0.0-win64.exe`** (installs to `%LOCALAPPDATA%\Ashwire Agent`, zero Admin UAC and zero external DLLs/Npcap needed) — or double-click **`ashwire-agent-1.0.0-win64-portable.exe`** directly.
2. Enter your Ashwire Server `IP:9444` and Secret Token, optionally check **Start automatically with Windows**, and click **Connect**.
3. The window minimizes to the bottom-right **System Tray** (right-click icon for `Open / Connect-Disconnect / Auto-Start / Quit`).

#### macOS (`AshwireAgent.app` & `.dmg` — Native Cocoa Menu Bar)

Build natively on any macOS machine (requires Xcode Command Line Tools + `brew install openssl@3` at build time; links `libssl.a`/`libcrypto.a` statically so target Macs need **zero Homebrew**):

```bash
brew install openssl@3
OPENSSL_PREFIX=$(brew --prefix openssl@3)

mkdir -p AshwireAgent.app/Contents/MacOS AshwireAgent.app/Contents/Resources
cp agent/packaging/macos/Info.plist AshwireAgent.app/Contents/Info.plist

clang -O2 -Wall -Wextra -Wno-unused-parameter -fobjc-arc \
  -Iagent/core -Iagent/ui -I"${OPENSSL_PREFIX}/include" \
  agent/main.c agent/core/agent_core.c agent/platform/agent_macos.c agent/ui/agent_ui_macos.m \
  "${OPENSSL_PREFIX}/lib/libssl.a" "${OPENSSL_PREFIX}/lib/libcrypto.a" \
  -framework Cocoa -lpthread \
  -o AshwireAgent.app/Contents/MacOS/ashwire-agent

# Optional: wrap into a distributable .dmg (same build runs automatically on macos-latest in .github/workflows/build-agents.yml)
mkdir -p dmg_stage && cp -R AshwireAgent.app dmg_stage/ && ln -s /Applications dmg_stage/Applications
hdiutil create -volname "Ashwire Agent" -srcfolder dmg_stage -ov -format UDZO AshwireAgent-1.0.0-macos-arm64.dmg
```

Install & run on any Mac:
1. Open **`AshwireAgent-1.0.0-macos-arm64.dmg`** and drag **`AshwireAgent.app`** into **Applications** (or open `AshwireAgent.app` directly).
2. It runs exclusively in the top-right **Menu Bar** (`AW` icon, no Dock icon). Click it to enter your Server `IP:9444` + Secret Token and optionally enable startup launch (`~/Library/LaunchAgents/com.ashwire.agent.plist`).

#### Linux Desktop & Headless Servers (`ashwire-agent`)

Built automatically with the main CMake build (`build/ashwire-agent`), and packaged into standalone files (`dist/ashwire-agent_1.0.0_amd64.deb` and `dist/ashwire-agent-1.0.0-linux-x64`) by `./scripts/package_dist.sh`:

```bash
# Option A — Install standalone .deb on another Linux desktop/laptop (adds Application Menu + D-Bus System Tray)
sudo apt install ./dist/ashwire-agent_1.0.0_amd64.deb
ashwire-agent

# Option B — Run standalone binary directly on a desktop or headless SSH server
./dist/ashwire-agent-1.0.0-linux-x64 --server <ASHWIRE_IP>:9444 --token <SECRET>

# Useful CLI flags (Windows / macOS / Linux)
ashwire-agent --tray            # Start minimized in System Tray & auto-connect using saved config
ashwire-agent --autostart-on    # Enable OS startup entry (--autostart-off to remove)
ashwire-agent --headless --server <ASHWIRE_IP>:9444 --token <SECRET>
```

### 2. 24/7 Remote DPI Sensor (`ashwire-probe`) — Linux Gateways, SPAN Ports & Raspberry Pi

`ashwire-probe` (`probe/ashwire_probe.c`) is built automatically alongside Ashwire (`build/ashwire-probe`) and packaged to `dist/ashwire-probe-1.0.0-linux-x64` by `./scripts/package_dist.sh`. It streams full packet/IDS telemetry to the main Ashwire Console over **TLS 1.3 + HMAC-SHA256**:

```bash
# 1. Copy build/ashwire-probe (or dist/ashwire-probe-1.0.0-linux-x64) to your gateway / SPAN box / Raspberry Pi
sudo install -m 0755 dist/ashwire-probe-1.0.0-linux-x64 /usr/local/bin/ashwire-probe

# 2. Run directly on a SPAN/mirror or gateway interface
sudo ashwire-probe --name dmz-gw --iface eth0 --tls-port 9443 --token <SECRET>

# 3. Or install as a persistent 24/7 systemd daemon (unit file: probe/ashwire-probe.service)
sudo cp probe/ashwire-probe.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ashwire-probe
```

Manage connected agents (with live **Hostname · IP · MAC** inventory persisted to SQLite), NetFlow/IPFIX/sFlow routers, and up to 16 remote probes directly from the **`SENSORS`** tab in the Ashwire GUI.

---

## Running the Unit Test Suite (`ctest`)

Ashwire ships with a 13-suite native CTest battery covering the SIPHON display filter engine, Conversations & Traffic Graph analytics, TLS 1.2 CBC/AEAD & TLS 1.3 decryption, CVE/NVD/KEV matcher, Nmap/Masscan/Nessus import, SONAR custom YAML probes, WARDEN Suricata/Threat Intel/MITRE/Flight Recorder/Behavioral baseline/FP suppression, `ashwire-probe` TLS+HMAC streaming, NetFlow v5/v9/IPFIX/sFlow collector, `ashwire-agent` ingestion, ARBITER rule & 5-router drivers, AEGIS webhooks, SQLite3 WAL persistence, DOSSIER 16-control compliance/CSV/SARIF/PDF export, and Ed25519 licensing:

```bash
ctest --test-dir build --output-on-failure
```

---

## Limits & Operational Notes

- **Privileges:** Live `libpcap` capture, ARP positioning/black-hole, ARBITER injection/`iptables`/`nftables`/`tc`, and raw SONAR scan modes (`SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`) require Linux capabilities (`cap_net_raw,cap_net_admin=eip`) or `pkexec`/root.
- **Hybrid Zero-Spoof Capture:** Devices reporting via `ashwire-agent` or `NetFlow/IPFIX/sFlow` are automatically excluded from ARP spoofing. Manually watchlisted non-agent hosts (phones, TVs, IoT) use automatic gateway ARP-MITM when **`Start`** is active.
- **In-path requirement for ARBITER:** Ashwire is not an inline router. To enforce local DNS/RST/ICMP rules on another LAN host's traffic, click **`Start`** first so traffic traverses your host; kernel `iptables`/`nftables` rules also apply locally, or connect a supported Router API.
- **ARP black-hole vs. Monitoring:** `Block` / `Unblock` isolates a host without forwarding traffic; removing the block sends corrective ARP replies to restore connectivity cleanly.
- **Data & config paths:** Settings, custom YAML probes (`probes/`), rules, custom IOCs, and analyst notes live in `~/.config/ashwire/`; the SQLite3 WAL database, Threat Intel cache, and Flight Recorder evidence PCAPs live in `~/.local/share/ashwire/` (all skipped in `--demo`).

---

## Legal

Ashwire is developed for **education, research, and authorized network administration / security testing only**. Running active discovery, ARP positioning, packet injection, ARP blocking, or port scanning against networks or devices you do not own or lack explicit written permission to test may violate applicable laws. You are solely responsible for ensuring lawful and authorized use.
