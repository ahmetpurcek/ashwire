<p align="center">
  <img src="brand/png/icon/ashwire-icon-dark-256px.png" alt="Ashwire Logo" width="96" />
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Native Linux local network (LAN) security &amp; management console — discovery, 3D topology, packet analysis, IDS, active response, and reporting in one window.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Platform-Linux%20(Debian%20%2F%20Ubuntu%20%2F%20Kali)-E63946?style=flat-square" alt="Linux" />
  <img src="https://img.shields.io/badge/UI-Raylib%206%20%2B%20raygui-F4A261?style=flat-square" alt="Raylib" />
  <img src="https://img.shields.io/badge/Capture-libpcap-2A9D8F?style=flat-square" alt="libpcap" />
</p>

<p align="center">
  <img src="docs/screenshots/atlas.png" alt="Ashwire ATLAS 3D Network Topology" width="100%" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit permission to test. See [Legal](#legal).

---

## Overview

**Ashwire** is a native desktop application designed for Linux that gives you full visibility and control over the local network (LAN) you are connected to. Instead of juggling disconnected terminal scripts and separate tools, Ashwire unifies discovery, live traffic inspection, intrusion detection, port/CVE scanning, kernel-level enforcement, and reporting inside a single window.

Built from scratch in **C (C11)** with **Raylib** and **libpcap** — with no heavy web/Electron runtime — every module is fed in real time by **one shared packet pipeline**:

```text
ARP Discovery ──► Watchlist (Scope) ──► SIPHON (L2–L7 Dissector)
                                             │
                                             ├──► ATLAS   (3D Topology & Live Traffic)
                                             ├──► WARDEN  (IDS, Threat Map & Incidents)
                                             ├──► ARBITER (DNS/RST/iptables & tc/HTB)
                                             └──► AEGIS   (Playbook Mini SOAR)
                                                        │
                     SONAR (Ports & Offline CVEs) ──────┴──► DOSSIER (360° Risk & Reports)
```

> **UI Language:** The desktop interface is in **Turkish**. Throughout this guide, on-screen button and panel labels are quoted exactly as they appear in the app.

---

## Contents

1. [Modules & Features](#modules--features)
2. [Screenshots](#screenshots)
3. [Installation & Build (Debian / Ubuntu / Kali)](#installation--build-debian--ubuntu--kali)
4. [How to Use](#how-to-use)
5. [Demo Mode (`--demo`)](#demo-mode---demo)
6. [Headless IDS Mode (`--headless`)](#headless-ids-mode---headless)
7. [Limits & Operational Notes](#limits--operational-notes)
8. [Legal](#legal)

---

## Modules & Features

| Tab | What it does |
|---|---|
| **DASHBOARD** *(Discovery & List)* | Automatically discovers and lists active hosts (`IP`/`MAC`) on the local subnet via ARP. Manages the monitoring Watchlist (`İZLEME LİSTESİ`) and 1-click ARP black-hole isolation (`KES` / `AÇ`). |
| **ATLAS** *(3D Network Topology)* | Combines telemetry from every engine into an interactive 3D graph (Orbit, Tiered, and Force layouts) showing LAN hosts, live packet pulses, threat edges, and on-demand GeoIP/ASN enrichment for external WAN targets. |
| **SIPHON** *(Packet Analyzer)* | Wireshark-style 3-pane live capture viewer with L2–L7 dissection, expandable PDU layer tree, byte-range highlighted Hex/ASCII dump, Wireshark-like display filters, `.pcap` recording, and DNS / HTTP / TLS SNI / QUIC Initial SNI extraction. |
| **WARDEN** *(IDS)* | Signature and behavioral detection engine catching port scans (fast & stealth), brute force, ARP spoofing/MITM, floods, cleartext credentials, and DNS tunneling/DGA. Includes false-positive suppression, interactive Threat Map (`HOSTLAR` / `OLAYLAR`), kill-chain correlation, SOC triage, and a GUI-less `--headless` JSONL mode. |
| **SONAR** *(Port & Vulnerability Scanner)* | Multi-target stealth port & service scanner supporting 11 scan modes (`TCP Connect`, `SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`), `T0`–`T5` timing templates, decoy/MAC-spoof/fragmentation options, and offline CVE/CVSS matching (`assets/cve_db.tsv`). |
| **ARBITER** *(Blocking & Rate Limiting)* | Enforces per-device and per-domain blocking rules (`exact`, `*.domain`, glob, IP) combining DNS sinkhole, TCP RST, ICMP for QUIC, and a deterministic kernel `iptables` chain (`ASHWIRE_SB`). Also shapes per-IP download/upload bandwidth via Linux `tc`/HTB and tracks site visit history. |
| **AEGIS** *(Mini SOAR)* | Playbook-driven response engine with 4 modes: `KAPALI` (Off), `GÖZLEM` (Dry-Run), `ONAY BEKLE` (Approval Queue), and `TAM OTONOM` (Autonomous). Includes gateway/local/safelist protection, MAC baseline detection, timed quarantine (`TTL`), and a 1-click Emergency Brake rollback. |
| **DOSSIER** *(Risk Profile & Reporting)* | Aggregates signals from all modules into transparent 0–100 per-device risk scores (WARDEN / SONAR / ARBITER / AEGIS breakdown) and a network posture grade (`A`–`F`). Provides a unified timeline, hardening recommendations, persistent analyst notes, and 1-click HTML, Markdown, and JSON report exports. |

---

## Screenshots

*All screenshots below were captured directly from `./build/ashwire --demo` using synthetic lab data.*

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
      <strong>SIPHON — Wireshark-Style PDU &amp; Hex/ASCII Analyzer</strong><br/>
      <img src="docs/screenshots/siphon.png" alt="Siphon Packet Analyzer" />
    </td>
    <td width="50%">
      <strong>SONAR — Stealth Port Scan &amp; Offline CVE Matching</strong><br/>
      <img src="docs/screenshots/sonar.png" alt="Sonar Port Scanner" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>ARBITER — Domain/IP Blocking &amp; tc/HTB Rate Limiter</strong><br/>
      <img src="docs/screenshots/arbiter.png" alt="Arbiter" />
    </td>
    <td width="50%">
      <strong>AEGIS — Playbook Mini SOAR &amp; Approval Queue</strong><br/>
      <img src="docs/screenshots/aegis.png" alt="Aegis SOAR" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <strong>DOSSIER — 360° Device Risk Profile &amp; 1-Click Report Studio</strong><br/>
      <img src="docs/screenshots/dossier.png" alt="Dossier" width="75%" />
    </td>
  </tr>
</table>

---

## Installation & Build (Debian / Ubuntu / Kali)

Ashwire's `CMakeLists.txt` links only what the application directly uses (`raylib >= 6.0`, `libpcap`, `pthread`, `libm`, and optional `OpenSSL::Crypto` for QUIC SNI). Unused direct dependencies (`glfw3`, `OpenGL`, `X11`, `libdl`) have been removed from the target.

If your distro does **not** ship `raylib >= 6.0` in `apt` (such as Debian 12 Bookworm, Ubuntu 22.04/24.04, Linux Mint, or Pop!_OS), CMake automatically downloads and builds **raylib 6.2** via `FetchContent` during configure.

### 1. Install dependencies

#### Option A — Kali Linux / Debian Testing (Trixie+) / distros with `libraylib-dev >= 6.0`

```bash
sudo apt update
sudo apt install -y \
    build-essential cmake pkg-config git \
    libpcap-dev libssl-dev libraylib-dev \
    iptables iproute2
```

#### Option B — Debian 12 / Ubuntu 22.04 & 24.04 / Linux Mint / Pop!_OS (auto-fetches raylib 6.2)

```bash
sudo apt update
sudo apt install -y \
    build-essential cmake pkg-config git \
    libpcap-dev libssl-dev \
    libgl1-mesa-dev libx11-dev libxcursor-dev libxinerama-dev \
    libxi-dev libxrandr-dev libxkbcommon-dev libwayland-dev \
    iptables iproute2
```

> - `libssl-dev` is **optional** (enables QUIC Initial SNI extraction; the build succeeds without it).
> - `iptables` and `iproute2` (`ip`, `tc`) are **runtime tools** used for route/neighbor lookup, ARBITER kernel DROP rules, and HTB rate limiting.
> - On **X11** sessions, install `x11-xserver-utils` if you need `xhost` when launching the GUI with `sudo`.

### 2. Clone and build

```bash
git clone https://github.com/<your-username>/ashwire.git
cd ashwire

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

The compiled binary is written to `build/ashwire`.

> **Offline / system-only builds:** Pass `-DASHWIRE_FETCH_RAYLIB=OFF` to disable the automatic `FetchContent` fallback.

### 3. Quick verification

```bash
./build/ashwire --help
./build/ashwire --demo
```

---

## How to Use

### Launching the GUI

Full capture, MITM positioning, raw port scans, ARP black-hole, `iptables`, and `tc` shaping require root privileges:

**On X11:**
```bash
xhost +local:root
sudo -E ./build/ashwire
xhost -local:root
```

**On Wayland (KDE / GNOME):**
```bash
xhost +SI:localuser:root
sudo -E ./build/ashwire
xhost -SI:localuser:root
```

**Without root (limited mode):**
```bash
./build/ashwire
```
The GUI still opens, falls back to `procfs` for local socket visibility, and allows `TCP Connect` scans in SONAR, while raw-socket and kernel enforcement features stay safely disabled.

### Typical Workflow (Step by Step)

1. **Discover devices (`DASHBOARD`):** Ashwire automatically runs an ARP sweep every 15 seconds and populates `AĞDAKİ CİHAZLAR`.
2. **Define your scope (`İZLEME LİSTESİ`):** Click `TÜMÜNÜ EKLE` to watch the whole LAN, or toggle individual devices. Capture and IDS only process hosts in this watchlist.
3. **Start live monitoring:**
   - Click **`AĞI İZLE`** in the top header to monitor all watchlisted devices (starts `libpcap` + gateway-level ARP positioning).
   - Or click **`İZLE`** on a single device row to focus full-MITM capture on that host.
   - Click **`KES`** / **`AÇ`** on a device row to immediately cut or restore its LAN gateway connectivity (ARP black-hole).
4. **Visualize & inspect (`ATLAS` & `SIPHON`):**
   - Switch to **`ATLAS`** to explore the 3D topology, switch layouts (`YÖRÜNGE` / `KATMAN` / `KUVVET`), enable `DIŞ HEDEFLER`, and click any external node to query GeoIP/ASN.
   - Switch to **`SIPHON`** to filter live traffic (`ip.addr == ...`, `tls.sni`, `dns`, `tcp.flags.syn`, `!arp`), expand PDU layers with synchronized Hex/ASCII highlighting, or save a `.pcap` file.
5. **Triage threats (`WARDEN`):** Filter alerts by severity, inspect evidence flags and confidence %, switch `TEHDİT HARİTASI` between `HOSTLAR` and `OLAYLAR`, and mark alerts as `İNCELEMEDE`, `ONAYLANDI`, or `YANLIŞ POZİTİF`.
6. **Scan & check CVEs (`SONAR`):** Pick one or more targets, choose scan type (`TCP SYN`, `UDP`, etc.), port set, and timing (`T0`–`T5`), then click `TARAMAYI BAŞLAT`. Matched CVEs appear in the bottom drawer with CVSS scores and upgrade advice.
7. **Enforce policies (`ARBITER` & `AEGIS`):**
   - In **`ARBITER`**, select target IP(s) on the left to add domain/IP block rules (`BLOCKLIST`), apply download/upload caps (`RATE LIMITER`), or block directly from observed traffic (`HISTORY`).
   - In **`AEGIS`**, start in `GÖZLEM (DRY-RUN)` or `ONAY BEKLE`, verify your Safelist (`BEYAZ LİSTE`), and approve/revert automated actions — or hit **`TÜM MÜDAHALELERİ GERİ AL (ACİL FREN)`** at any time.
8. **Export audit reports (`DOSSIER`):** Review each host's 0–100 risk breakdown, add persistent analyst notes, and export a standalone **HTML**, **Markdown**, or **JSON** report for a single host or the entire network.

### Troubleshooting

| Symptom | Fix |
|---|---|
| `Cannot open display` / GLFW fails under `sudo` | Run `xhost +SI:localuser:root` (Wayland) or `xhost +local:root` (X11), then launch with `sudo -E ./build/ashwire`. |
| `İzleme listesi boş` when clicking `AĞI İZLE` | Add devices to `İZLEME LİSTESİ` first (`TÜMÜNÜ EKLE`). |
| `FONT: Roboto-Regular.ttf bulunamadı` | Run from the project root (`./build/ashwire`) or keep `assets/` next to the binary. |
| Build fails fetching raylib offline | Install `libraylib-dev >= 6.0` locally or configure with `-DASHWIRE_FETCH_RAYLIB=OFF` after installing raylib from source. |

---

## Demo Mode (`--demo`)

Want to explore the full interface, test features safely, or record a showcase without touching a real network or needing `sudo`?

```bash
./build/ashwire --demo
```

In `--demo` mode:
- **Zero root required** and **zero real network activity** (no raw sockets, no `libpcap`, no `iptables`, no `tc`).
- **Zero disk side effects** — never modifies `~/.config/ashwire/aegis.conf` or `dossier_notes.conf`.
- Launches with a coherent synthetic lab scenario (`10.42.0.0/24`, 12 hosts, 14 WARDEN alerts, 5 correlated incidents, 5 SONAR targets matched against `assets/cve_db.tsv`, 8 ARBITER rules, 4 rate limits, 7 AEGIS events, pre-populated ATLAS GeoIP/ASN, and live dissected packets flowing through SIPHON & ATLAS).
- Interactive buttons (`KES`/`AÇ`, `ONAYLA`/`GERİ AL`, `BANLA`, filters, 3D camera, report export) work safely in memory.

---

## Headless IDS Mode (`--headless`)

Run WARDEN without a GUI for continuous monitoring, SIEM pipelines, or false-positive benchmarking:

```bash
sudo ./build/ashwire --headless \
    --iface eth0 \
    --scope-cidr 192.168.1.0/24 \
    --duration 60 \
    --out alarms.jsonl
```

| Option | Description |
|---|---|
| `--iface <name>` | Capture interface (default: auto-detected) |
| `--scope <ip,ip,...>` | Comma-separated watchlist IPs |
| `--scope-cidr <CIDR>` | Generate watchlist from CIDR (e.g. `192.168.1.0/24`) |
| `--local-ip <ip>` | Host IP (self-traffic filter) |
| `--local-mac <mac>` | Host MAC (ARP spoof detection) |
| `--gateway-ip <ip>` | Gateway IP (default: auto) |
| `--gateway-mac <mac>` | Gateway MAC (default: auto) |
| `--duration <sec>` | Run duration in seconds (`0` = until `Ctrl+C`) |
| `--out <file>` | Write alerts to a JSONL file |
| `--quiet` | Suppress per-alert stdout lines; print final counters only |

> **Note:** `--scope` or `--scope-cidr` is required. With an empty scope, the IDS processes zero packets.

**JSONL output format:**
```json
{"ts":"2026-12-09 15:00:01","sig":"Hizli TCP SYN Port Taramasi","src":"192.168.1.50","dst":"192.168.1.10","dport":443,"score":0.81,"sev":"YUKSEK","conf":92,"ev":9,"desc":"..."}
```

On exit, headless mode prints a summary (`islenen paket`, `toplam uyari`, `bastirilan FP`, `aktif tracker`, `gorulen benzersiz uyari`).

---

## Limits & Operational Notes

- **Privileges:** Live `libpcap` capture, ARP positioning/black-hole, ARBITER injection/`iptables`/`tc`, and raw SONAR scan modes (`SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`) require root or `CAP_NET_RAW`/`CAP_NET_ADMIN`. Without privileges, use `--demo` or non-root fallback (`procfs` + `TCP Connect`).
- **In-path requirement for ARBITER:** Ashwire is not an inline router. To enforce DNS/RST/ICMP rules on another host's traffic, start `İZLE` or `AĞI İZLE` first so traffic traverses the host; the `iptables` chain also hooks `INPUT`/`OUTPUT` for local host rules.
- **ARP black-hole vs. MITM:** `KES` / `AÇ` poisons ARP entries without forwarding traffic (isolation, not MITM). Removing the block sends corrective ARP replies to restore connectivity.
- **Mandatory watchlist scope:** Both GUI and headless IDS require a non-empty watchlist to process packets.
- **Offline CVE database:** SONAR reads `assets/cve_db.tsv` (plus an optional user overlay at `~/.config/ashwire/cve_db.tsv`) and can reload rules live via `CVE YENİLE` without recompiling.
- **Persistent user config:** AEGIS rules and DOSSIER analyst notes are stored under `~/.config/ashwire/` (skipped in `--demo` mode).

---

## Legal

Ashwire is developed for **education, research, and authorized network administration / security testing only**. Running active discovery, MITM interception, packet injection, ARP blocking, or port scanning against networks or devices you do not own or lack explicit written permission to test may violate applicable laws. You are solely responsible for ensuring lawful and authorized use.
