# Ashwire v2 — Web Control Plane API & WebSocket Contract

## Transport & Security
- **Base URL:** `https://<LAN_IP>:8443` (TLS 1.2/1.3 via auto-generated local Ashwire Root CA + SAN leaf cert, or custom `<config_dir>/tls.{crt,key}`). Optional `--http-port <port>` redirects plain HTTP (301) to HTTPS.
- **Authentication:** `POST /api/auth/login` issues `ashwire_sid` (`HttpOnly; Secure; SameSite=Strict`) cookie + JSON `csrf_token`.
- **CSRF Protection:** All mutating calls (`POST`, `PUT`, `PATCH`, `DELETE`) require `X-Ashwire-CSRF: <csrf_token>` and matching `Origin`/`Host`.
- **First-Run Gate:** Until an admin exists (`GET /api/setup/status` -> `admin_configured: false`), only `/api/setup/*`, `/api/auth/me`, `/api/auth/login`, and `/api/system/ca.crt` are accessible.
- **RBAC:** `admin` has full access; `analyst` has read + alert triage + report export access (network interventions & settings require `admin`).
- **Demo Mode:** `GET /api/system/status` and `GET /api/auth/me` expose `"demo_mode": true` when launched with `--demo` (pre-seeded `admin` / `ashwire-demo`).

## REST Endpoints

| Group | Method & Path | Role | Description |
| :--- | :--- | :--- | :--- |
| **Setup & Auth** | `GET /api/setup/status` | Public | Admin configured state; interfaces and visibility sources only until setup is done |
| | `POST /api/setup/init` | Setup code (first-run) | Create first admin account (`setup_code` from the start-up output or `<config_dir>/setup_code`), set capture interface/mode |
| | `POST /api/auth/login` | Public | Authenticate (PBKDF2-HMAC-SHA256, IP brute-force lockout) |
| | `POST /api/auth/logout` | Auth | Revoke session & clear cookie |
| | `GET /api/auth/me` | Public | Current session user, role, `csrf_token`, `setup_required`, `two_step`, `recovery_left` |
| | `POST /api/auth/password` | Auth | Change own password (invalidates other sessions) |
| | `POST /api/auth/totp/{new\|enable\|disable}` | Auth | Generate TOTP secret, enable two-step sign-in with 10 recovery codes, or disable it |
| | `GET/POST/PATCH/DELETE /api/users` | Admin | List, create, update role/password/2FA, and delete RBAC accounts (`admin` / `analyst`) |
| **System** | `GET /api/system/status` | Auth | Engine health, uptime, counters, TLS fingerprint, `demo_mode` |
| | `GET /api/system/ifaces` · `PUT /api/system/iface` | Auth/Admin | List Linux network interfaces & switch active capture NIC at runtime |
| | `GET /api/system/ca.crt` | Public | Download local Ashwire Root CA certificate |
| | `POST /api/system/tls-cert` | Admin | Validate & install custom PEM cert + private key |
| | `GET /api/system/backup` | Admin | Download live SQLite `VACUUM INTO` backup |
| | `GET/POST/DELETE /api/system/restore` | Admin | Check pending restore, upload SQLite backup (max 256 MB) staged for next restart, or cancel restore |
| | `POST /api/system/retention` | Admin | Apply SQLite data retention policy (`keep_days`) |
| | `GET /api/audit-log` | Admin | Paginated immutable intervention audit log |
| **Discovery & Scope** | `GET /api/devices` | Auth | Discovered LAN devices with `visibility`, `scope_mode`, `scan_stats`, and `scan_log` |
| | `POST /api/devices/scan` | Admin | Trigger immediate ARP/passive discovery scan |
| | `GET /api/visibility/summary` | Auth | Visibility coverage matrix (`full_dpi_span`, `endpoint_agent`, `router_flow`, `active_mitm`, `arp_only`) |
| | `GET/POST/DELETE /api/scope/watchlist[/:ip]` | Auth/Admin | Manage Zero-Spoof hybrid watchlist |
| | `POST /api/devices/:ip/arp-block` | Admin | Toggle ARP black-hole isolation (`{"block":true}`) |
| | `POST /api/devices/:ip/mitm` | Admin | Toggle active per-device MITM capture |
| **WARDEN IDS** | `GET /api/warden/alerts` | Auth | Filtered & paginated IDS alerts (`severity`, `direction`, `q`, `scope_only`, `offset`, `limit`) |
| | `PATCH /api/warden/alerts/:idx` | Auth | Update alert triage status & analyst note |
| | `GET/POST/DELETE /api/warden/suppress[/:id]` | Auth | Persistent false-positive suppression rules |
| | `GET /api/warden/risky-devices` | Auth | Host threat scores & correlated multi-stage incidents |
| | `GET /api/warden/traffic-log` | Auth | Zeek-style live meta-logs (`type=flows\|dns\|tls\|http\|smb`, `q=...`) |
| | `POST /api/warden/intel/sync` | Admin | Trigger async Threat Intel feed sync (public lists at most once an hour) |
| | `GET/POST /api/warden/rules` | Auth/Admin | Suricata rule/TI stats, `auto_update`, `feeds[]` (`name`, `state` = `waiting\|ok\|failed\|needs_key\|off`, `entries`, `updated`, `error`) & custom `.rules` upload. Rules with a keyword the engine cannot evaluate are skipped and counted, never loaded without it |
| | `GET/PUT /api/warden/tuning` · `POST /api/warden/behavior/reset` | Auth/Admin | Behavioral baseline stats/thresholds & slow port-scan window tuning |
| **SIPHON Forensics** | `POST /api/siphon/start` / `stop` / `clear` | Admin | Control live packet capture (`target_ip`, `passive`, `iface`) & reset ring buffer |
| | `POST /api/siphon/record` | Admin | Start/stop live PCAP recording to disk (`start`, `path`) |
| | `GET /api/siphon/packets` | Auth | Paginated packets, mirror/MITM/DAI health, recording state & 12-slot activity |
| | `GET /api/siphon/packets/:num` | Auth | Full PDU layer tree & raw hex dump |
| | `GET /api/siphon/stream` | Auth | Follow TCP Stream (`ip_a`, `port_a`, `ip_b`, `port_b`, `raw=0\|1`) + TLS decrypt |
| | `POST /api/siphon/keylog` | Admin | Upload `SSLKEYLOGFILE` for TLS 1.2/1.3 decryption |
| | `GET /api/siphon/conversations` | Auth | Endpoint conversations sorted by bytes/packets/duration, with packets and bytes per direction (`_ab`, `_ba`) and the first and last time |
| | `GET /api/siphon/iograph` | Auth | Time-bucketed protocol I/O graph series |
| | `GET /api/siphon/objects[/:idx/download]` | Auth | Carved HTTP/SMB2 files + safe forced-attachment download |
| | `POST /api/siphon/pcap/upload` | Admin | Upload & replay offline `.pcap`/`.pcapng` (`run_ids=0\|1`, max 100 MB). SIPHON then holds only this file until `siphon/clear` or `siphon/start`; WARDEN still sees the live traffic |
| | `GET /api/siphon/evidence` · `POST .../replay` | Auth/Admin | List & replay saved Flight Recorder evidence PCAPs |
| | `GET/PUT /api/siphon/flight-recorder` · `POST .../flush` | Auth/Admin | Configure rolling pre/post evidence window & flush pending captures |
| | `GET /api/siphon/evidence/:file` | Auth | Download Flight Recorder evidence PCAP |
| **ATLAS Topology** | `GET /api/atlas/graph` | Auth | Full 3D topology, telemetry, cross-module posture, attack paths & GeoIP DB state |
| | `POST /api/atlas/geoip-db/download` | Admin | Async download/update of offline DB-IP Lite MMDB |
| | `POST /api/atlas/geoip/:ip` | Auth | Lookup/request GeoIP + ASN enrichment |
| **SONAR Scanner** | `POST/DELETE /api/sonar/scan` | Admin | Start/stop multi-target port/OS/CVE scan with full `StealthConfig` (`timing`, rates, jitter, TTL, decoys, MAC spoof, frag) |
| | `GET /api/sonar/results` | Auth | Summary list (with NVD/KEV/audit/CVE update state, `cve_updated`) or per-target details (`?ip=...`); `limits` names what the scan could not do (`connect`, `raw`, `mac`, `decoy`), `results_overflow` how many ports did not fit, `cancelled` that it was stopped |
| | `GET /api/sonar/findings` | Auth | Active misconfiguration & custom YAML audit findings (SMB/TLS/Redis/HTTP) |
| | `POST /api/sonar/import` | Admin | Import Nmap XML / Masscan / Nessus scan |
| | `POST /api/sonar/cve/update` · `reload` | Admin | Async NVD/KEV/EPSS background sync & reload |
| | `GET/POST /api/sonar/probes` · `POST .../run` | Auth/Admin | List, upload, and execute custom YAML audit probes |
| **ARBITER Policy** | `GET/POST/DELETE /api/arbiter/rules[/:idx]` | Auth/Admin | Per-IP / per-domain DNS+RST+iptables blocking rules, with `hits` and `last_hit`. A rule added while blocking is paused waits until it is resumed; one that AEGIS adds then works at once (`over_pause`), the others stay paused |
| | `GET /api/arbiter/observations` | Auth | Observed visited domains per host, newest first (`last_seen`). `?ip=` (several with commas), `?q=`, `?blocked=1\|0`, `?limit=` up to 5000; `total` is all that is held, `matched` what the filter found |
| | `GET/POST/DELETE /api/arbiter/ratelimits[/:ip]` | Auth/Admin | Kernel `tc/HTB` download/upload bandwidth caps |
| | `GET/PUT /api/arbiter/backend` | Auth/Admin | Firewall/5 Router APIs + IPv4/IPv6 DoH/DoT blocker. An admin also reads `endpoint`, `username`, `has_password`, `has_token` and how the router answered (`calls_ok`, `calls_failed`); an empty secret keeps the saved one for the same address |
| **AEGIS SOAR** | `GET/PUT /api/aegis/mode` | Auth/Admin | SOAR mode (`0=Off`, `1=Simulate`, `2=Approval`, `3=Auto`) & stats |
| | `GET/POST/PUT/DELETE /api/aegis/rules[/:id]` | Auth/Admin | Manage automated response playbooks |
| | `GET/DELETE /api/aegis/events` | Auth/Admin | List approvals/active quarantines/history (`actions` asked for, `applied` done, `pcap` the recording in the evidence folder) or clear event history |
| | `POST /api/aegis/events/{approve-all\|reject-all}` | Admin | Bulk approve or reject all pending SOAR actions |
| | `POST /api/aegis/events/:id/{approve\|reject\|revert}` | Admin | Act on SOAR approval/active event |
| | `POST /api/aegis/emergency-undo` | Admin | 1-click emergency brake reverting all active actions |
| | `GET/PUT/DELETE /api/aegis/safelist[/:idx]` | Auth/Admin | Protected devices whitelist, IP or MAC only. Remove with `?value=`: an index can move |
| **DOSSIER Reports** | `GET /api/dossier/summary` | Auth | Posture grade (`A`-`F`), 0–100 host risk breakdown, recommendations |
| | `GET /api/dossier/summary?ip=&offset=&limit=&events=` | Auth | One device, a page of devices, and how many events (default 60, at most 1024). Hosts carry `scanned_at` |
| | `GET /api/dossier/checks` | Auth | CIS v8 / ISO 27001 / NIS2 / KVKK compliance controls |
| | `GET /api/dossier/trend` | Auth | Risk history: every hour of the last day, before that the last entry of each day. Written every hour by the engine |
| | `PUT /api/dossier/notes/:key` | Auth | Persist host tag & analyst note |
| | `POST /api/dossier/export` | Auth | Generate & download `pdf`, `html`, `md`, `json`, `csv`, or `sarif` report. A full PDF needs chromium, google-chrome, weasyprint or wkhtmltopdf on the machine; without them the answer is only `ashwire-device-list.pdf` |
| **SENSORS & Bootstrap** | `GET/POST /api/sensors/agent-server` | Auth/Admin | Manage TLS 1.3 + HMAC endpoint agent listener |
| | `GET /api/sensors/agents` | Auth | Connected Windows/macOS/Linux endpoint agents |
| | `GET/POST /api/sensors/flows` | Auth/Admin | Manage UDP NetFlow/IPFIX/sFlow collector |
| | `GET /api/sensors/router-snippets` | Auth | Copy-paste router configs (OPNsense, pfSense, MikroTik, UniFi, OpenWrt, Cisco) |
| | `GET/POST/DELETE /api/sensors/probes[/:id]` | Auth/Admin | Manage up to 16 remote 24/7 `ashwire-probe` sensors |
| | `POST /api/bootstrap/token` | Admin | Mint short-lived (15 min) enrollment token + 1-line install commands |
| | `GET /bootstrap/install.ps1?token=...` | Token | Dynamic Windows PowerShell 1-click agent installer |
| | `GET /bootstrap/install-macos.sh?token=...` | Token | Dynamic macOS 1-click `.dmg` / Menu Bar agent installer |
| | `GET /bootstrap/install.sh?token=...` | Token | Dynamic Linux 1-click agent installer |
| | `GET /bootstrap/install-probe.sh?token=...` | Token | Dynamic Linux 24/7 probe installer |
| | `GET /bootstrap/download/:plat?token=...` | Token | Download prebuilt binary (`windows`, `windows-setup`, `linux`, `linux-headless`, `probe`, `macos`) |
| **AI & Settings** | `GET /api/ai/status` · `PUT /api/ai/config` · `POST /api/ai/test` | Auth/Admin | Built-in local LLM & BYOK provider status/config; `engine_found` / `engine_fetchable`: is `llama-server` here, and may Ashwire fetch it (only with `ASHWIRE_LLM_ENGINE_SHA256`) (`POST /api/ai/test` admin-only) |
| | `POST /api/ai/local/download` · `cancel` · `stop` · `DELETE .../model` | Admin | Download, cancel, unload (0 MB RAM), or delete local GGUF model |
| | `POST /api/ai/llm/unload` · `POST /api/ai/cancel` | Admin/Auth | Manually unload local LLM from RAM; cancel an AI request of one's own: `req_id` is the number that was sent with the chat, without it all of one's own |
| | `POST /api/ai/chat` · `POST /api/ai/execute-action` | Auth/Admin | Context-aware chat with tool calling (`req_id`: a number chosen by the caller, to stop this request), signed 1-click action proposals & NL-to-SIPHON filter |
| | `GET/PUT /api/settings` | Auth/Admin | Retention, GeoIP online, Arbiter restore, capture mode, `auto_update`; `abusech_key` is write-only (`abusech_key_set` tells whether one is saved, `""` removes it), `whitelabel_company` / `whitelabel_client` (names on reports, at most 63 characters). Nothing is stored when one value is wrong |
| | `GET/PUT /api/notifications` · `POST .../test` | Admin | Telegram, Slack, Discord, Webhook, SMTP (STARTTLS/AUTH), Syslog, JSONL |

## Real-Time WebSocket (`WSS /ws/live`)
- Authenticated via `ashwire_sid` session cookie on upgrade.
- Client subscribes with: `{"op":"subscribe","channels":["alerts","devices","siphon_live","aegis_events","sonar_progress","system_metrics"]}`.
- Server pushes coalesced 200 ms batches: `{"type":"batch","events":[{"seq":1,"type":"...","data":{...}}],"dropped":0}`.
