<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/ashwire-mark-dark.svg" />
    <img src="docs/ashwire-mark-light.svg" alt="Ashwire Logo" width="112" />
  </picture>
</p>

<h1 align="center">Ashwire</h1>

<p align="center">
  <strong>Self-Hosted Local Network Intrusion Detection (IDS) &amp; Security Control Panel</strong><br/>
  Run one lightweight Linux engine from the terminal, open the built-in HTTPS web console, and monitor, inspect, and defend every device on your network.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Core%20Engine-C11-555555?style=flat-square" alt="C11" />
  <img src="https://img.shields.io/badge/Web%20Console-React%2019%20%2B%20TypeScript%20%2B%20Three.js-F0343A?style=flat-square" alt="React 19 + TypeScript + Three.js" />
  <img src="https://img.shields.io/badge/Engine-Linux-2A9D8F?style=flat-square" alt="Linux Engine" />
  <img src="https://img.shields.io/badge/Agents-Windows%20%7C%20macOS%20%7C%20Linux-E63946?style=flat-square" alt="Agents" />
  <img src="https://img.shields.io/badge/Storage-SQLite3%20(Local)-3B82F6?style=flat-square" alt="SQLite3" />
</p>

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit permission to monitor and test.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Ashwire Web Console — Dashboard" width="100%" />
</p>

---

## What Is Ashwire?

Ashwire's primary goal is to provide an **advanced, easy-to-use Intrusion Detection System (IDS) panel** powered by **WARDEN** — running completely locally on your own network with zero cloud dependency.

You start the **Ashwire** core engine from a Linux terminal (`./build/ashwire`). That single binary runs the packet inspection engine and hosts a built-in **HTTPS Web Control Panel** directly in your browser — no Nginx, Docker stack, external database, or cloud account required.

---

## How It Works

A local network always has two kinds of devices: computers you can install software on (Windows, macOS, Linux) and devices you cannot (phones, smart TVs, cameras, printers, IoT). Ashwire combines three visibility methods so no device on your LAN goes unmonitored:

```text
  ┌─────────────────────────────────────────────────────────────────────┐
  │                       YOUR LOCAL NETWORK (LAN)                      │
  │                                                                     │
  │   Windows / macOS / Linux PCs   Routers / Gateways   Phones & IoT   │
  │      [ Ashwire Agent ]          [ Ashwire Probe ]    [ ARP Spoof /  │
  │    (process & conn logs)        (24/7 sensor feed)    Mirror Port ] │
  └──────────────┬─────────────────────────┬────────────────────┬───────┘
                 │ encrypted TLS           │ encrypted TLS      │ live packets
                 ▼                         ▼                    ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │                 ASHWIRE CORE ENGINE (Linux Terminal)                │
  │                                                                     │
  │   Packet Capture & Dissection  ──►  WARDEN IDS (Core Detection)     │
  │   (ARP, DNS, HTTP, TLS, SMB…)       Signatures · Threat Feeds       │
  │                                     Behavioral Anomalies · Scoring  │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ built-in HTTPS & WebSocket
                                  ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │                    EMBEDDED WEB CONTROL PANEL                       │
  │                                                                     │
  │   WARDEN IDS · Dashboard · ATLAS 3D · SIPHON Forensics · SONAR      │
  │   ARBITER Policy · AEGIS Response · DOSSIER Reports · AI Analyst    │
  └─────────────────────────────────────────────────────────────────────┘
```

### 1. Collecting Traffic & Device Activity
- **Endpoint Agents (Windows, macOS, Linux):** Install a tiny background app on PCs and servers. It runs quietly in the system tray / menu bar and streams live network connections and process information straight to Ashwire over an encrypted connection.
- **24/7 Remote Probes (Linux / Raspberry Pi / Gateways):** Deploy `ashwire-probe` on a gateway or dedicated sensor machine to continuously capture traffic and stream alerts/packets back to the main console.
- **More Than One Network:** Ashwire listens on up to eight network cards at once, VLAN interfaces included, and counts a packet that comes in twice only once. Address ranges of VLANs on a mirror port can be named as your own. Two networks with the same addresses cannot be told apart.
- **A Quiet Search for Devices:** After the first complete look Ashwire asks for a slice of the addresses every 15 seconds, two broadcasts a second on average, and asks silent devices it knows directly. Who joins is heard at once.
- **Busy Links:** When packets wait, several processor cores take them apart and search them, while one thread decides in the order of arrival, so the alerts are the same as with one core.
- **ARP-Based Traffic Capture (Unmanaged Devices):** For devices where you cannot install an agent (phones, IoT, printers, smart TVs), Ashwire can pull their traffic through the engine using selective **ARP spoofing** — or read traffic passively from a switch mirror/SPAN port and router flow exports. Redirection is off until you allow it: the default capture mode only listens, and you can redirect single devices or, in Settings, all watched devices.

### 2. Core Detection with WARDEN IDS
All captured packets and agent reports flow into the C11 engine, where **WARDEN** inspects traffic in real time:
- Detects attacks and suspicious patterns using built-in + custom Suricata-style rules and threat intelligence feeds (port scans, ARP spoofing, brute force, lateral movement, malicious domains/IPs, suspicious DNS/TLS traffic).
- Keeps its threat lists, rules and CVE data up to date by itself, once a day (can be turned off in Settings). ThreatFox and URLhaus need a free personal key from [abuse.ch](https://auth.abuse.ch/), entered in Settings; every other list works without one. If a download fails or arrives damaged, the previous list stays in use, and the WARDEN page shows how old each list is.
- Learns normal host behavior over time to flag anomalies such as unusual upload spikes, new internal lateral connections, and periodic C2 callbacks.
- Scores risky hosts, links related alerts into incidents, lets you mute false positives, and lets you tune behavioral and slow-scan detection thresholds directly from the UI.

- **One matter, one alert:** what goes on counts in the alert that is open. A new one comes when it gets worse, when the old one was closed, or after a day.
- **False alarms:** an alert that you call a false alarm is remembered for that device and comes in closed from then on, unless it is worse. One switch hides the alerts that have little evidence, in the list, the counts and the notifications; high and critical ones always stay.
- **Devices that are never touched:** choose a device, and no tool can block, redirect, limit or scan it, neither a person nor AEGIS nor the AI. It is still seen and watched.

### 3. Connected Security & Response Modules
Built directly around WARDEN and the live capture engine, Ashwire includes a full set of tools in the same web console:

| Module | What It Does |
| :--- | :--- |
| **WARDEN IDS** *(Core)* | Real-time intrusion alerts, risky host ranking, triage notes, false-positive mute rules, custom rule uploads, and behavioral/scan tuning. |
| **Dashboard** | Live overview of all devices on the LAN, how each device is being monitored (Agent, Probe, Mirror, ARP), quick Watch/MITM/Block controls, and recent threats. |
| **ATLAS 3D Topology** | Interactive 3D map of your local and external traffic showing live packet flows, attack paths, and offline GeoIP locations. |
| **SIPHON Forensics** | Live packet inspector (Wireshark-style view in the browser) with protocol filters, stream following, PCAP recording, file carving, and a rolling **Flight Recorder** that automatically saves packets before and after critical alerts. |
| **SONAR Scanner** | Scans LAN devices for open ports, running services, misconfigurations, and known vulnerabilities (CVEs), plus Nmap/Masscan/Nessus report import. |
| **ARBITER Policy** | Blocks unwanted websites/domains per device or across the LAN and enforces per-device download/upload speed limits. |
| **AEGIS Response** | Turns WARDEN alerts into guided or automatic actions (isolate a device, block a domain, limit speed, record traffic) with safe-device protection, bulk approve/reject, and one-click undo. |
| **DOSSIER Reports** | 360° security report card per device with risk breakdown, trend history, compliance checks, and PDF/HTML/JSON/CSV/SARIF export. |
| **Sensors & Agents** | Manage connected Windows/macOS/Linux agents, remote probes, router flow collectors, and generate 1-click install commands. |
| **AI Security Analyst** | Built-in assistant (works with a local on-demand model or your own API key) that queries live/historical network data, translates plain text into packet filters, and proposes one-click actions for your approval. |
| **Switches** | Cut a device off where its cable ends: Ashwire finds its port and closes it over SNMP 2c/3 (Cisco, HPE, H3C, Huawei, Extreme, Dell, D-Link, TP-Link, Zyxel and others that allow it), Aruba CX, MikroTik (RouterOS 7) or UniFi. Ports that lead to another switch, the router or a server are refused. Tested against net-snmp and simulated switches, not yet against hardware. Juniper lets SNMP only read. |
| **Settings & Security** | Switch capture network interfaces on the fly, manage user roles (Admin / Analyst), configure Telegram/Slack/Discord/Syslog alerts, download the local Root CA, and back up the SQLite database. |

---

## Web Console Showcase

| | |
| :---: | :---: |
| <img src="docs/screenshots/warden.png" alt="WARDEN Intrusion Detection" /><br/>**WARDEN IDS** — Alerts by device, the most urgent first, with evidence, stories &amp; tuning | <img src="docs/screenshots/atlas.png" alt="ATLAS 3D Topology" /><br/>**ATLAS 3D Topology** — Interactive 3D network map, live traffic flows &amp; attack paths |
| <img src="docs/screenshots/siphon.png" alt="SIPHON Packet Forensics" /><br/>**SIPHON Forensics** — Live packets in plain words or in detail, Hex dump &amp; Flight Recorder | <img src="docs/screenshots/sonar.png" alt="SONAR Port & CVE Scanner" /><br/>**SONAR Scanner** — Open ports, service detection, CVEs &amp; audit checks |
| <img src="docs/screenshots/dossier.png" alt="DOSSIER Security Reports" /><br/>**DOSSIER Reports** — A file for each device, what to do first, compliance checks &amp; PDF/HTML/SARIF export | <img src="docs/screenshots/login.png" alt="Ashwire Sign-In Console" /><br/>**Local HTTPS Console** — Encrypted sign-in, an ember in its armoured shell in 3D &amp; first-run setup |

---

## 1. Installing & Running the Main Engine (Linux)

The main Ashwire engine runs on Linux and embeds the entire Web Console inside a single executable (`build/ashwire`). You do **not** need Windows tools or agent builds just to run the main app.

### Packages

Each [release](https://github.com/ahmetpurcek/ashwire/releases) carries a `.deb` (Ubuntu 22.04, Debian 12 and newer) and a `.rpm` (RHEL/AlmaLinux/Rocky 9 and newer, Fedora). The package installs the engine as a service that starts with the computer.

```bash
sudo apt install ./ashwire_*_amd64.deb                                     # starts by itself
sudo dnf install ./ashwire-*.x86_64.rpm && sudo systemctl enable --now ashwire
sudo cat /etc/ashwire/setup_code                                           # code for the first administrator
```

Then open `https://<this computer>:8443`. An update keeps settings, alerts and whether the service is on. `apt purge` deletes the settings and keeps the alerts and evidence in `/var/lib/ashwire`. `SHA256SUMS` lists the checksums, and `gh attestation verify <file> --repo ahmetpurcek/ashwire` shows that a file was built from this repository.

The rest of this section builds Ashwire from source.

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

### Build & Start

```bash
./scripts/build.sh
```

Start Ashwire from your terminal and open **`https://127.0.0.1:8443`** in your browser:

```bash
# Try it right away in Demo Mode (no root required — login: admin / ashwire-demo)
./build/ashwire --demo

# Live LAN monitoring (requires root or network capture capabilities)
sudo ./build/ashwire
```

On the first start Ashwire prints a **setup code**. The first administrator account can only be created with it, so nobody else on the network can claim a fresh installation. Open the link printed next to it, or type the code into the setup page. When Ashwire runs as a service, `journalctl -u ashwire` shows it, and it is also in `setup_code` in the configuration directory until setup is done.

> **Tip (run without `sudo`):** Grant capture capabilities once so you can launch `./build/ashwire` as a normal user:
> ```bash
> sudo setcap cap_net_raw,cap_net_admin=eip ./build/ashwire
> ```

### Users & Backup

* **Roles:** administrators control everything; analysts read everything and work on alerts. Users are added, changed and deleted under **Settings → Users & Audit Log**. Ashwire never loses its last administrator.
* **Passwords:** at least 15 characters and no rules about special characters, as [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) asks for.
* **Two-step sign-in:** everybody can switch it on for their own account. It works with any authenticator app and gives ten recovery codes.
* **Locked out?** On the machine itself, `sudo ashwire --reset-admin` (reads the new password from TTY/stdin; optionally pass `--user <name>`) sets the password and turns two-step sign-in off.
* **Backup:** **Settings → General → Backup** downloads the database and takes it back. From the command line: `sudo ashwire --restore ashwire-backup.db`, then restart. The replaced database is kept as `ashwire.db.before-restore`.

---

## 2. Installing Agents & Probes (`dist/`)

Ready-to-run standalone files live in [`dist/`](dist/) — client machines do **not** need to clone the repo or compile anything.

You can either download the file directly from `dist/` or open **Sensors & Agents** in the Ashwire Web Console to copy a pre-configured **1-Click Installer** command with your server address and token already filled in.

### Windows PCs (Endpoint Agent)
- Download and double-click **`dist/AshwireAgentSetup.exe`** (installs quietly and runs in the System Tray), **or** paste the 1-line PowerShell installer from **Sensors & Agents** in the Web Console.

### macOS (Endpoint Agent)
- Download **`dist/AshwireAgent.dmg`**, open it, and drag **Ashwire Agent** to **Applications** (runs in the Menu Bar), **or** paste the 1-line macOS installer from **Sensors & Agents** in the Web Console.
- *(Maintainers without a Mac can generate/update `dist/AshwireAgent.dmg` via **Actions → Build macOS Agent (.dmg)** in GitHub Actions.)*

### Linux Hosts (Endpoint Agent)
- Download and run **`dist/ashwire-agent`**, **or** paste the 1-line Linux installer from **Sensors & Agents** in the Web Console.

### Remote Linux Gateways / Raspberry Pi (24/7 Probe)
- Download and run **`dist/ashwire-probe`** on a gateway or dedicated Linux host to stream live packets and IDS telemetry to your main Ashwire console.

---

## 3. CLI, Offline Analysis & Maintainer Reference

Ashwire can also run offline forensics or scans directly from the terminal:

```bash
# Analyze a saved PCAP file offline and generate an HTML report
./build/ashwire --pcap capture.pcap --out report.html

# Quick port scan from CLI
./build/ashwire --scan 192.168.1.0/24 --ports top100 --json

# Discover devices on an interface
./build/ashwire --discover --iface eth0 --json

# Frontend hot-reload during development (http://127.0.0.1:5173)
./build/ashwire --demo --bind 127.0.0.1 --port 8443
cd web && npm run dev
```

### Releasing (Maintainers)

Set the version in `CMakeLists.txt`, then `git tag v2.0.0 && git push origin v2.0.0`. `.github/workflows/release.yml` builds the packages, installs and starts them on six systems, and publishes them only if all of that worked. Run it by hand from the Actions tab to try it without publishing. `cpack -G DEB` in a build directory makes a package that runs on systems at least as new as yours.

### Rebuilding Individual Targets (Maintainers)

```bash
./scripts/build.sh              # Main Linux engine only -> build/ashwire
./scripts/build.sh agent-win    # Windows installer (needs mingw-w64 nsis) -> dist/AshwireAgentSetup.exe
./scripts/build.sh agent-macos  # macOS .dmg (run on macOS, or via GitHub Actions) -> dist/AshwireAgent.dmg
./scripts/build.sh agent-linux  # Linux agent -> dist/ashwire-agent
./scripts/build.sh probe        # Linux 24/7 probe -> dist/ashwire-probe
./scripts/build.sh all          # Rebuild all Linux + Windows targets at once
```

For the full REST API and WebSocket specification, see [`docs/api_contract.md`](docs/api_contract.md).
