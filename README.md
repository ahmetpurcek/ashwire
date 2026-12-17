<p align="center">
  <img src="docs/ashwire-mark-light-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native Linux local network (LAN) security, IDS, packet forensics, port/CVE scanner, traffic policy &amp; SOC console — unified in a single C11 binary.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Platform-Kali%20%2F%20Debian%20%2F%20Ubuntu%20%2F%20BlackArch-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/UI-Raylib%206%20%2B%20raygui-F4A261?style=flat-square" alt="Raylib" />
  <img src="https://img.shields.io/badge/Capture-libpcap%20%2B%20OpenSSL-2A9D8F?style=flat-square" alt="libpcap" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20WAL-3B82F6?style=flat-square" alt="SQLite3" />
  <img src="https://img.shields.io/badge/i18n-EN%20%7C%20TR-10B981?style=flat-square" alt="EN | TR" />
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
ARP + Passive Discovery ──► Watchlist (Scope) ──► SIPHON (L2–L7 Dissector & PCAP Replay)
   (39k Offline OUI)                                     │
                                                         ├──► ATLAS   (3D/2D Topology & Offline MMDB GeoIP)
                                                         ├──► WARDEN  (IDS, JA3/C2 Beacon, IOC & SIEM Hub)
                                                         ├──► ARBITER (DNS/RST/iptables/nftables/DoH & tc)
                                                         └──► AEGIS   (Playbook Mini SOAR & Rollback)
                                                                    │
                 SONAR (11 Scan Modes, NVD/KEV/EPSS & Audit) ───────┴──► DOSSIER (360° Risk, Compliance & PDF)
                                                                    │
                                                            SQLite3 WAL History + 24/7 ashwire-probe
```

> **Bilingual UI (`EN` / `TR`):** Ashwire ships in **English by default** with a live one-click `EN`/`TR` switcher in the top bar and Settings (`--lang en|tr`).

---

## Contents

1. [Modules & Features](#modules--features)
2. [Platform & Enterprise Capabilities](#platform--enterprise-capabilities)
3. [Screenshots](#screenshots)
4. [Installation (`.deb`, BlackArch & Source Build)](#installation-deb-blackarch--source-build)
5. [How to Use (Zero-Config Launch)](#how-to-use-zero-config-launch)
6. [Demo Mode (`--demo`)](#demo-mode---demo)
7. [CLI, PCAP Replay & Headless Modes](#cli-pcap-replay--headless-modes)
8. [24/7 Remote Sensor (`ashwire-probe`)](#247-remote-sensor-ashwire-probe)
9. [Running the Unit Test Suite (`ctest`)](#running-the-unit-test-suite-ctest)
10. [Limits & Operational Notes](#limits--operational-notes)
11. [Legal](#legal)

---

## Modules & Features

| Tab | What it does |
|---|---|
| **DASHBOARD** *(Discovery & Scope)* | Multi-interface NIC/CIDR/PPS selector, active raw ARP sweep + passive L2/L3 discovery (`mDNS`, `SSDP`, `DHCP`, `LLDP`, `CDP`, `NBNS`), 39,627-entry offline IEEE OUI vendor database with randomized MAC detection, Watchlist scope control, Active **`SPOOF`** / Passive **`SPAN`** mode toggle, and 1-click ARP black-hole isolation (`CUT` / `RESTORE`). |
| **ATLAS** *(3D & 2D Network Topology)* | Interactive 3D & 2D Top-Down graph (`ORBIT`, `TIERS`, `FORCE`) showing LAN hosts, animated live packet pulses, threat edges, and external WAN destinations enriched via offline MaxMind GeoLite2 `.mmdb` (plus opt-in online GeoIP/ASN). |
| **WARDEN** *(Intrusion Detection)* | Signature + behavioral IDS engine with **JA3/JA3S** TLS fingerprinting, periodic **C2 beaconing** detection, custom **IOC/Rule hot-reload** (`RELOAD RULES/IOC`), false-positive suppression, interactive Threat Map (`HOSTS` / `INCIDENTS`), kill-chain correlation, Evidence drawer, SOC triage (`NEW` / `REVIEWING` / `CONFIRMED` / `FALSE POSITIVE`), and `--headless` JSONL streaming. |
| **SIPHON** *(Packet Forensics)* | Wireshark-style 3-pane capture analyzer with crisp **JetBrainsMono** Hex/ASCII dump, synchronized byte-range PDU tree, deep dissectors (`Ethernet`, `ARP`, `IPv4/IPv6`, `TCP/UDP/ICMP`, `DNS`, `HTTP`, `TLS SNI/JA3`, `QUIC Initial SNI`, `SMB2`, `Kerberos`, `MQTT`, `Modbus`), Wireshark-like display filters, **Follow TCP Stream**, **Flight Recorder** ring-buffer, `.pcap` recording, and **Offline `.pcap`/`.pcapng` Replay** (`OPEN PCAP`). |
| **SONAR** *(Port, OS & CVE Scanner)* | Multi-target scanner supporting 11 modes (`TCP Connect`, `SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`), `T0`–`T5` timing templates, decoy/MAC-spoof/fragmentation controls, OS fingerprinting, opt-in **Active Misconfig Audit** probes (`SMB`/`TLS`/`Redis`/`FTP`), and offline **CVE/CVSS + NVD / CISA KEV / EPSS** matching with live `UPDATE NVD/KEV` sync and historical scan diffing. |
| **ARBITER** *(Policy & Traffic Shaping)* | Enforces per-host and per-domain blocking (`exact`, `*.domain`, glob, IP) combining DNS sinkhole, TCP RST, QUIC ICMP, deterministic kernel **`iptables` (`ASHWIRE_SB`) + native `nftables`**, **DoH/DoT blocker**, optional **Router API** hooks, `tc`/HTB per-IP bandwidth caps, and observed domain history. |
| **AEGIS** *(Playbook Mini SOAR)* | Playbook-driven response engine with 4 modes: `OFF`, `SIMULATE` (Dry-Run), `ASK ME` (Approval Queue), and `AUTO`. Includes gateway/local/safelist protection, MAC baseline anomaly detection, timed TTL quarantine, automatic forensic PCAP capture, and a 1-click **REVERT ALL ACTIVE** emergency brake. |
| **DOSSIER** *(360° Risk & Report Studio)* | Aggregates WARDEN, SONAR, ARBITER, and AEGIS signals into transparent 0–100 per-host risk scores, a network posture grade (`A`–`F`), SQLite3 **SVG Risk Trend** charts, **CIS v8 / ISO 27001:2022 / NIS2 / KVKK** compliance control mapping with copy-paste remediation commands, persistent analyst notes, and 1-click **White-Label PDF, HTML, Markdown, and JSON** exports. |

---

## Platform & Enterprise Capabilities

- **SQLite3 WAL Persistence:** Automatically stores device inventory, IP history, WARDEN alerts, SONAR scan diffs, ARBITER policies, and posture risk snapshots in `~/.local/share/ashwire/ashwire.db` (configurable retention + 1-click `VACUUM INTO` backup; zero disk writes in `--demo`).
- **Notifications & SIEM Hub (`CFG` -> `NOTIFICATIONS`):** Native OpenSSL TLS + POSIX async delivery (zero `libcurl`) to **Telegram**, **Slack**, **Discord**, **Generic JSON Webhooks** (with HMAC-SHA256 signing & custom headers), **SMTP**, **Syslog RFC 5424 + CEF (UDP/TCP)**, and rolling 10 MB JSONL logs — with per-minute anti-spam throttling and 1-click test alerts.
- **Power-User UX:** Global keyboard shortcuts (`Alt+1..8` tabs, `Ctrl+,` Settings, `Ctrl+E` Quick Export, `Space` pause SIPHON, `F1` Shortcuts overlay, `Esc` close modals), unified right-click host context menu across panels, crisp multi-tier Unicode typography (`DejaVuSans` + `JetBrainsMono`), and adaptive 60/24/12 FPS power saving.
- **Opt-In Local AI Security Analyst (`CFG` -> `AI ANALYST`):** Strictly disabled by default; connects locally to **Ollama** or any OpenAI-compatible BYOK endpoint over TLS to explain alerts/hosts and generate SIPHON display filters (also includes an offline deterministic NL->filter builder).
- **24/7 Sensor & Offline Licensing (`CFG` -> `REMOTE PROBE` / `LICENSE`):** Connects to local or remote `ashwire-probe` systemd daemons over Unix socket / TCP and supports offline **Ed25519** signed license verification.

---

## Screenshots

*All screenshots below were captured directly from `./build/ashwire --demo --lang en` at 1920×1080 (4× MSAA) using synthetic lab data.*

<table>
  <tr>
    <td width="50%">
      <strong>DASHBOARD — Discovery, Watchlist &amp; ARP Black-Hole</strong><br/>
      <img src="docs/screenshots/dashboard.png" alt="Dashboard" />
    </td>
    <td width="50%">
      <strong>WARDEN — IDS Alerts, Threat Map &amp; SOC Triage</strong><br/>
      <img src="docs/screenshots/warden.png" alt="Warden IDS" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>SIPHON — Wireshark-Style PDU &amp; JetBrainsMono Hex/ASCII</strong><br/>
      <img src="docs/screenshots/siphon.png" alt="Siphon Packet Analyzer" />
    </td>
    <td width="50%">
      <strong>SONAR — Stealth Port Scan &amp; NVD/KEV/EPSS CVE Matching</strong><br/>
      <img src="docs/screenshots/sonar.png" alt="Sonar Port Scanner" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>ARBITER — Domain/IP Blocking, nftables/DoH &amp; tc/HTB</strong><br/>
      <img src="docs/screenshots/arbiter.png" alt="Arbiter" />
    </td>
    <td width="50%">
      <strong>AEGIS — Playbook Mini SOAR &amp; Approval Queue</strong><br/>
      <img src="docs/screenshots/aegis.png" alt="Aegis SOAR" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <strong>DOSSIER — 360° Device Risk Profile, Compliance &amp; White-Label PDF Studio</strong><br/>
      <img src="docs/screenshots/dossier.png" alt="Dossier" width="75%" />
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
- Installs `/usr/bin/ashwire` and `/usr/bin/ashwire-probe`
- Installs FHS data assets under `/usr/share/ashwire/` (`oui.tsv`, `cve_db.tsv`, `cve_nvd_sample.tsv`, bundled `DejaVuSans` & `JetBrainsMono` fonts)
- Applies Linux network capabilities (`setcap cap_net_raw,cap_net_admin=eip`) in `postinst` so raw packet capture, ARP discovery, and stealth scans work cleanly as your normal desktop user
- Installs the desktop launcher (`/usr/share/applications/ashwire.desktop`) and Polkit GUI elevation policy (`/usr/share/polkit-1/actions/org.ashwire.policy` with `allow_gui=true`) for full kernel firewall privileges via `pkexec`
- Installs the optional `ashwire-probe.service` systemd unit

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
    iptables nftables iproute2 libcap2-bin
```

**Debian 12 / Ubuntu 22.04 & 24.04 / Linux Mint (CMake auto-fetches Raylib 6.2):**
```bash
sudo apt update
sudo apt install -y \
    build-essential cmake pkg-config git \
    libpcap-dev libssl-dev libsqlite3-0 \
    libgl1-mesa-dev libx11-dev libxcursor-dev libxinerama-dev \
    libxi-dev libxrandr-dev libxkbcommon-dev libwayland-dev \
    iptables nftables iproute2 libcap2-bin
```

> - `weasyprint` is an optional runtime package for rich HTML-to-PDF rendering in DOSSIER (Ashwire also includes a zero-dependency built-in native PDF 1.4 generator as fallback).

#### 2. Configure, build & package

```bash
git clone https://github.com/ahmetpurcek/ashwire.git
cd ashwire

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build -j"$(nproc)"
```

To build your own `.deb` package locally:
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

# Start directly in Turkish UI (or toggle EN/TR live in the top header)
ashwire --lang tr
```

> **Without capabilities or Polkit (limited mode):** The GUI still opens cleanly, falls back to `procfs` for local visibility, supports offline `.pcap` replay, and allows `TCP Connect` scans in SONAR, while raw-socket and kernel enforcement features stay safely disabled.

### Typical Workflow

1. **Discover hosts (`DASHBOARD`):** Ashwire runs raw ARP + passive discovery on your selected interface (`NIC/CFG` to pick interface, custom CIDR, or PPS rate).
2. **Define your scope (`WATCHLIST`):** Click `ADD ALL` or toggle individual hosts (`WATCH`). Capture and WARDEN IDS operate strictly on watchlisted targets.
3. **Start live monitoring:**
   - Choose **`SPOOF`** (active gateway-level ARP capture, default) or **`SPAN`** (passive / mirror port mode) in the top header, then click **`MONITOR`** (or **`STOP`** to restore ARP tables cleanly).
   - Click **`CUT`** / **`RESTORE`** on any host row for instant ARP black-hole isolation.
4. **Visualize & dissect (`ATLAS` & `SIPHON`):**
   - Switch to **`ATLAS`** to inspect the 3D/2D topology, toggle `EXTERNAL` WAN nodes, and inspect offline MMDB GeoIP/ASN data.
   - Switch to **`SIPHON`** to apply display filters (`ip.addr == ...`, `tls.sni`, `smb2`, `mqtt`, `modbus`, `!arp`), inspect PDU + JetBrainsMono hex dump, run **TCP STREAM** reassembly, or click **`OPEN PCAP`** for offline `.pcap`/`.pcapng` forensics.
5. **Triage threats (`WARDEN`):** Review severity cards, inspect JA3/beaconing/evidence badges, switch `THREAT MAP` between `HOSTS` and `INCIDENTS`, and update SOC triage status.
6. **Scan & audit (`SONAR`):** Select targets, scan type, timing (`T0`–`T5`), optional `Active Audit`, and click `START SCAN`. Use `UPDATE NVD/KEV` to refresh NVD/CISA KEV/EPSS feeds.
7. **Enforce & automate (`ARBITER` & `AEGIS`):**
   - In **`ARBITER`**, block domains/IPs (`BLOCKLIST`), set bandwidth caps (`RATE LIMITER`), review visited domains (`HISTORY`), or enable DoH/DoT & Router API rules (`GATEWAY & DoH`).
   - In **`AEGIS`**, start in `SIMULATE` or `ASK ME`, protect critical assets in `SAFELIST`, and approve/revert playbook actions — or hit **`REVERT ALL ACTIVE`** at any time.
8. **Configure & export (`CFG` & `DOSSIER`):**
   - Open **`CFG`** (`Ctrl+,`) to configure SQLite retention/backup, Telegram/Slack/Discord/Syslog/Webhook alerts, optional local Ollama/BYOK AI Analyst, Remote Probe, and License.
   - Open **`DOSSIER`** to review 360° risk breakdowns, compliance mapping (CIS/ISO/NIS2/KVKK), SVG risk trends, and export **White-Label PDF, HTML, Markdown, or JSON** reports.

### Troubleshooting

| Symptom | Fix |
|---|---|
| `Watchlist is empty` when starting capture | Add one or more devices to `WATCHLIST` first (`ADD ALL` or `WATCH`). |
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

# CLI active + passive discovery
sudo ashwire --discover --iface eth0 --cidr 192.168.1.0/24 --pps 1000 --passive 5 --json

# List network interfaces as JSON
ashwire --list-ifaces --json

# Refresh local NVD / CISA KEV / EPSS vulnerability database
ashwire --update-db

# Automated 1920x1080 screenshot capture of all 8 GUI tabs (used for docs/CI)
./build/ashwire --demo --lang en --screenshots docs/screenshots
```

Run `ashwire --help` for the full option reference.

---

## 24/7 Remote Sensor (`ashwire-probe`)

`ashwire-probe` is a lightweight, zero-GUI background sensor daemon designed for continuous 24/7 monitoring on a Raspberry Pi, SPAN port appliance, or Linux server:

```bash
# Run directly on a capture interface
sudo ashwire-probe --iface eth0 --scope-cidr 192.168.1.0/24 --socket /run/ashwire-probe.sock

# Or manage via systemd after installing the .deb package
sudo systemctl enable --now ashwire-probe
```

Connect from the Ashwire desktop GUI via **`CFG` -> `REMOTE PROBE`** using either the local Unix socket or a remote TCP endpoint.

---

## Running the Unit Test Suite (`ctest`)

Ashwire ships with a native CTest suite covering the SIPHON display filter engine, CVE/NVD/KEV matcher, WARDEN IDS detection & FP suppression, ARBITER rule matching, SQLite3 WAL storage & scan diffing, DOSSIER risk/compliance/PDF generation, OUI lookup, i18n, AI filter builder, and Ed25519 license verification:

```bash
ctest --test-dir build --output-on-failure
```

---

## Limits & Operational Notes

- **Privileges:** Live `libpcap` capture, ARP positioning/black-hole, ARBITER injection/`iptables`/`nftables`/`tc`, and raw SONAR scan modes (`SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`) require Linux capabilities (`cap_net_raw,cap_net_admin=eip`) or `pkexec`/root.
- **In-path requirement for ARBITER:** Ashwire is not an inline router. To enforce DNS/RST/ICMP rules on another host's traffic, enable `MONITOR` (`SPOOF` mode) first so traffic traverses your host; kernel `iptables`/`nftables` rules also apply locally.
- **ARP black-hole vs. SPOOF:** `CUT` / `RESTORE` isolates a host without forwarding traffic; removing the block sends corrective ARP replies to restore connectivity cleanly.
- **Mandatory watchlist scope:** Both GUI and headless IDS require a non-empty watchlist to process packets.
- **Data & config paths:** Settings, rules, custom IOCs, and analyst notes live in `~/.config/ashwire/`; the SQLite3 WAL database lives in `~/.local/share/ashwire/ashwire.db` (both skipped in `--demo`).

---

## Legal

Ashwire is developed for **education, research, and authorized network administration / security testing only**. Running active discovery, ARP positioning, packet injection, ARP blocking, or port scanning against networks or devices you do not own or lack explicit written permission to test may violate applicable laws. You are solely responsible for ensuring lawful and authorized use.
