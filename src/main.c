/*
 * main.c — Ashwire v2 Headless C11 Engine & CLI Entry Point
 *
 * Modes:
 *   1) Engine/Daemon mode (default): Runs the full C11 NDR/IDS/SOAR core engine
 *      in the foreground terminal or as a 24/7 systemd service (zero GUI).
 *   2) Headless IDS stream mode (--headless): Captures live traffic and streams
 *      WARDEN alerts to stdout + optional JSONL file.
 *   3) Offline / diagnostic CLI subcommands (--discover, --pcap, --follow, --scan, ...).
 */
#include "platform.h"
#include "app_config.h"
#include "restore.h"
#include "scope_manager.h"
#include "engine_runtime.h"
#include "networks.h"
#include "switches.h"
#include "web_auth.h"
#include "web_server.h"
#include "oui_db.h"
#include "storage.h"
#include "demo.h"
#include "arp_scanner.h"
#include "siphon.h"
#include "passive_discovery.h"
#include "warden.h"
#include "arbiter.h"
#include "arp_block.h"
#include "sonar.h"
#include "atlas.h"
#include "aegis.h"
#include "dossier.h"
#include "notifier.h"
#include "ai_analyst.h"
#include "ai_llm.h"
#include "ai_tools.h"
#include "probe_client.h"
#include "log_import.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "flow_collector.h"
#include "agent_server.h"
#include "behavior.h"
#include "siphon_replay.h"
#include "tcp_stream.h"
#include "tls_decrypt.h"
#include "flight_rec.h"
#include "cve_update.h"
#include "feed_update.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <signal.h>
#include <termios.h>
#include <time.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ==================== HEADLESS MODU ==================== */

static volatile sig_atomic_t g_headless_stop = 0;

static void headless_on_sigint(int sig) {
    (void)sig;
    g_headless_stop = 1;
}

static void usage(const char *argv0) {
    printf(
        "Usage:\n"
        "  %s [OPTIONS]                  (Core C11 Engine — terminal or systemd service)\n"
        "  %s --demo                     (Showcase/Demo mode — no root required, zero network I/O)\n"
        "  %s --headless [OPTIONS]       (Minimal Headless IDS stream mode)\n"
        "\n"
        "Engine options:\n"
        "  --config-dir <path>   Override config directory (default: /etc/ashwire or ~/.config/ashwire)\n"
        "  --data-dir <path>     Override data/DB directory (default: /var/lib/ashwire or ~/.local/share/ashwire)\n"
        "  --port <N>            HTTPS Control Panel port (default: 8443)\n"
        "  --http-port <N>       Optional HTTP->HTTPS 301 redirect port (default: 0 = off)\n"
        "  --bind <ip>           HTTPS bind address (default: 0.0.0.0, use 127.0.0.1 for local-only)\n"
        "  --web-dev             API/WebSocket only mode for frontend dev server proxy\n"
        "  --no-web              Disable embedded HTTPS Control Panel\n"
        "  --reset-admin [pass]  Set password of \"admin\" (or --user <name>), disable 2FA, exit (reads stdin/TTY if omitted)\n"
        "  --restore <file>      Check a backup and use it from the next start on, exit\n"
        "\n"
        "Headless options:\n"
        "  --iface <name>        Capture interface (default: auto)\n"
        "  --scope <ip,ip,...>   Monitored watchlist (comma-separated IPs)\n"
        "  --scope-cidr <CIDR>   Generate watchlist from CIDR (e.g. 192.168.0.0/24)\n"
        "  --local-ip <ip>       Local host IP (self-traffic filter)\n"
        "  --local-mac <mac>     Local host MAC (ARP spoof detection)\n"
        "  --gateway-ip <ip>     Gateway IP (default: auto)\n"
        "  --gateway-mac <mac>   Gateway MAC (default: auto)\n"
        "  --duration <sec>      Run duration in seconds (0 = infinite, Ctrl+C to stop)\n"
        "  --out <file>          Append JSONL alerts to file\n"
        "  --quiet               Suppress stdout alert lines (summary only)\n"
        "\n"
        "Discovery / forensics / scan commands:\n"
        "  %s --list-ifaces [--json]\n"
        "  %s --discover [--iface <name>] [--cidr <CIDR|IP>] [--pps <N>] [--json]\n"
        "  %s --active-mitm --target <ip> --gateway <ip> --iface <name> [--duration <sec>]\n"
        "  %s --pcap <file.pcap|.pcapng> [--out <report.html|.json|.md>] [--limit <N>] [--json]\n"
        "        (offline replay: SIPHON + WARDEN + ATLAS + DOSSIER; zero network I/O)\n"
        "  %s --follow <file.pcap> --flow <ip>:<port>-<ip>:<port> [--hex] [--max <bytes>] [--no-color]\n"
        "  %s --scan <target|CIDR,...> [--ports <spec>] [--type <connect|syn|fin|null|xmas|ack|window|maimon|udp|ip>]\n"
        "        [--audit] [--json] [--wait <sec>]\n"
        "        (SONAR scan; --audit enables read-only misconfig probes, off by default)\n"
        "  %s --update-db [--nvd <URL|file|none>] [--kev <URL|file|none>] [--epss <URL|file>]\n"
        "        [--out <cve_nvd.tsv>] [--max-pages <N>]\n\n",
        argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

/* CIDR'i IDS_SCOPE_MAX sinirina kadar genisletip diziye doldurur. */
static int expand_cidr(const char *cidr, const char **out, int max_out) {
    unsigned a = 0, b = 0, c = 0, d = 0, bits = 32;
    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &bits) != 5) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255 || bits > 32) return 0;
    uint32_t base = (a << 24) | (b << 16) | (c << 8) | d;
    uint32_t mask = (bits == 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
    uint32_t net  = base & mask;
    uint32_t bcast = net | ~mask;
    int n = 0;
    for (uint32_t ip = net + 1; ip < bcast && n < max_out; ip++) {
        static char buf[IDS_SCOPE_MAX][16];
        snprintf(buf[n], 16, "%u.%u.%u.%u",
                 (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                 (ip >> 8) & 0xFF, ip & 0xFF);
        out[n] = buf[n];
        n++;
    }
    return n;
}

/* The MAC address of the router from the system. known_ip/mac: what was found already. */
static int headless_gateway_mac(const char *ip, const char *known_ip, const char *iface, char mac[MAX_MAC_LEN]) {
    if (mac[0] && strcmp(ip, known_ip) == 0) return 1;
    mac[0] = '\0';
    if (platform_get_mac_for_ip(ip, iface, mac, MAX_MAC_LEN) == 0 && mac[0]) return 1;
    /* Nobody has talked to it yet. An empty datagram makes the system ask for its address. */
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9) };
    int fd = inet_pton(AF_INET, ip, &to.sin_addr) == 1 ? socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
    if (fd >= 0) {
        (void)sendto(fd, "", 0, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof(to));
        close(fd);
    }
    return 0;
}

static void json_escape(const char *in, char *out, int outlen) {
    int j = 0;
    for (int i = 0; in && in[i] && j < outlen - 2; i++) {
        char ch = in[i];
        if (ch == '"' || ch == '\\') { out[j++] = '\\'; out[j++] = ch; }
        else if (ch == '\n' || ch == '\r') { out[j++] = ' '; }
        else out[j++] = ch;
    }
    out[j] = '\0';
}

/* Sprint 2: headless akis durumu + canli uyari callback'i */
static FILE *g_hl_outf = NULL;
static int g_hl_quiet = 0;
static unsigned long long g_hl_emitted = 0;

static void headless_alert_cb(const IdsGuiAlert *a, uint64_t seq, void *user) {
    (void)user;
    if (!a) return;
    g_hl_emitted++;
    if (!g_hl_quiet) {
        printf("[ALERT] #%llu %s | %s | %s -> %s:%u | score=%.2f conf=%u | %s\n",
               (unsigned long long)seq, a->timestamp, a->sig_name, a->src_ip,
               a->dst_ip, a->dst_port, a->score, a->confidence, a->description);
        fflush(stdout);
    }
    if (g_hl_outf) {
        char en[256], ed[256];
        json_escape(a->sig_name, en, sizeof(en));
        json_escape(a->description, ed, sizeof(ed));
        fprintf(g_hl_outf,
                "{\"seq\":%llu,\"ts\":\"%s\",\"sig\":\"%s\",\"src\":\"%s\","
                "\"dst\":\"%s\",\"dport\":%u,\"score\":%.2f,\"sev\":\"%s\","
                "\"conf\":%u,\"ev\":%u,\"desc\":\"%s\"}\n",
                (unsigned long long)seq, a->timestamp, en, a->src_ip, a->dst_ip,
                a->dst_port, a->score, a->severity, a->confidence,
                a->evidence_bits, ed);
        fflush(g_hl_outf);
    }
}

/* Sprint 3: flight recorder kanit PCAP bildirimi (headless JSONL) */
static void headless_evidence_cb(uint64_t seq, const char *path, void *user) {
    (void)user;
    fprintf(stderr, "[EVIDENCE] #%llu -> %s\n", (unsigned long long)seq,
            path ? path : "?");
    if (g_hl_outf && path) {
        char ep[520];
        json_escape(path, ep, sizeof(ep));
        fprintf(g_hl_outf, "{\"evidence\":1,\"seq\":%llu,\"path\":\"%s\"}\n",
                (unsigned long long)seq, ep);
        fflush(g_hl_outf);
    }
}

static int headless_run(int argc, char *argv[]) {
    const char *iface = NULL;
    const char *scope_arg = NULL;
    const char *cidr_arg = NULL;
    const char *local_ip = NULL;
    const char *local_mac = NULL;
    const char *gateway_ip = NULL;
    const char *gateway_mac = NULL;
    const char *out_path = NULL;
    int duration = 0;
    int quiet = 0;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--headless")) continue;
        else if (!strcmp(argv[i], "--iface") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "--scope") && i + 1 < argc) scope_arg = argv[++i];
        else if (!strcmp(argv[i], "--scope-cidr") && i + 1 < argc) cidr_arg = argv[++i];
        else if (!strcmp(argv[i], "--local-ip") && i + 1 < argc) local_ip = argv[++i];
        else if (!strcmp(argv[i], "--local-mac") && i + 1 < argc) local_mac = argv[++i];
        else if (!strcmp(argv[i], "--gateway-ip") && i + 1 < argc) gateway_ip = argv[++i];
        else if (!strcmp(argv[i], "--gateway-mac") && i + 1 < argc) gateway_mac = argv[++i];
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(argv[i], "--quiet")) quiet = 1;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr,
                "WARNING: not running as root; if pcap capture fails, "
                "procfs fallback (local sockets only) will be used.\n");
    }

    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }

    /* Moduller */
    full_monitor_init();
    ids_init();
    ids_writer_start();
    ids_register_alert_cb(headless_alert_cb, NULL);

    /* Izleme kapsami: --scope (liste) oncelikli, yoksa --scope-cidr. */
    static const char *ips[IDS_SCOPE_MAX];
    int nscope = 0;
    if (scope_arg && scope_arg[0]) {
        static char store[IDS_SCOPE_MAX][16];
        char *copy = strdup(scope_arg);
        char *tok = strtok(copy, ",");
        while (tok && nscope < IDS_SCOPE_MAX) {
            while (*tok == ' ') tok++;
            snprintf(store[nscope], 16, "%s", tok);
            ips[nscope] = store[nscope];
            nscope++;
            tok = strtok(NULL, ",");
        }
        free(copy);
    } else if (cidr_arg && cidr_arg[0]) {
        nscope = expand_cidr(cidr_arg, ips, IDS_SCOPE_MAX);
        ids_set_network_range(cidr_arg);
    }
    ids_scope_set(ips, nscope);
    printf("[HEADLESS] Watchlist scope: %d IP(s)\n", nscope);

    /* MAC/IP baglami (self-traffic filtresi + ARP spoof tespiti) */
    char own_mac[MAX_MAC_LEN] = {0};
    if (!local_mac && full_monitor_own_mac(own_mac, sizeof(own_mac)) == 0 &&
        own_mac[0])
        local_mac = own_mac;
    /* What was not given is asked of the system, like the full engine does. */
    char auto_if[MAX_IFACE_LEN] = "", auto_ip[MAX_IP_LEN] = "", auto_mac[MAX_MAC_LEN] = "";
    static char gw_ip[MAX_IP_LEN], gw_mac[MAX_MAC_LEN];
    if (iface && strcmp(iface, "any") != 0) snprintf(auto_if, sizeof(auto_if), "%s", iface);
    else platform_get_default_interface(auto_if, sizeof(auto_if));
    if (!local_ip && auto_if[0] && platform_get_local_ip(auto_if, auto_ip, sizeof(auto_ip)) == 0 && auto_ip[0])
        local_ip = auto_ip;
    if (!local_mac && auto_if[0] && platform_get_local_mac(auto_if, auto_mac, sizeof(auto_mac)) == 0 && auto_mac[0])
        local_mac = auto_mac;
    int gw_auto = !gateway_mac;
    if (!gateway_ip || gw_auto) {
        platform_get_gateway(gw_ip, sizeof(gw_ip), gw_mac, sizeof(gw_mac));
        if (!gateway_ip && gw_ip[0]) gateway_ip = gw_ip;
        if (gw_auto && gateway_ip && !headless_gateway_mac(gateway_ip, gw_ip, auto_if, gw_mac)) gw_mac[0] = '\0';
        if (gw_auto && gw_mac[0]) gateway_mac = gw_mac;
    }
    ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);
    printf("[HEADLESS] local_ip=%s local_mac=%s gw_ip=%s gw_mac=%s\n",
           local_ip ? local_ip : "-", local_mac ? local_mac : "-",
           gateway_ip ? gateway_ip : "-", gateway_mac ? gateway_mac : "-");
    if (nscope == 0)
        fprintf(stderr, "[HEADLESS] WARNING: no --scope and no --scope-cidr: nobody is watched and no alert will be raised\n");
    if (!gateway_mac)
        fprintf(stderr, "[HEADLESS] WARNING: the MAC address of the router is not known yet: forged ARP answers cannot be "
                        "recognised until it is (or give --gateway-mac)\n");

    signal(SIGINT, headless_on_sigint);
    signal(SIGTERM, headless_on_sigint);

    /* Sprint 2: JSONL cikisini yakalamadan ONCE ac ki ilk uyarlar bile kaybolmasin. */
    g_hl_quiet = quiet;
    g_hl_outf = NULL;
    if (out_path) {
        g_hl_outf = fopen(out_path, "a");
        if (!g_hl_outf)
            fprintf(stderr, "[HEADLESS] Failed to open --out file: %s\n", out_path);
    }

    full_monitor_start(iface);
    flight_rec_set_evidence_cb(headless_evidence_cb, NULL);
    platform_sleep_ms(500);

    /* MAC baglamini yakalama basladiktan SONRA tekrar ayarla: kendi NIC
     * MAC'imiz ancak capture baslayinca ogrenilir. local_mac bos kalirsa
     * self-origin filtresi ve ARP spoof tespiti yanlis calisir (kendi
     * ARP'imiz KRITIK 'ARP IP Cakismasi' FP'si uretir - dogrulandi). */
    if (!local_mac || !local_mac[0]) {
        char late_mac[MAX_MAC_LEN] = {0};
        if (full_monitor_own_mac(late_mac, sizeof(late_mac)) == 0 &&
            late_mac[0]) {
            local_mac = late_mac;
            ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);
            printf("[HEADLESS] Late-learned local_mac=%s\n", local_mac);
        }
    }

    int mode = full_monitor_get_mode();
    printf("[HEADLESS] Capture mode: %s\n",
           mode == 2 ? "pcap (live)" : (mode == 1 ? "procfs fallback" : "off"));
    fflush(stdout);

    time_t start = time(NULL), gw_asked = 0;
    int cap_state = CAPTURE_OK;
    printf("[HEADLESS] Running... (Ctrl+C to stop)\n");
    fflush(stdout);

    /* Sprint 2: uyarilar callback ile aninda akar; 256 snapshot siniri ve
     * 500 ms polling kaynakli uyari kaybi/gecikmesi yok. Dongu yalnizca
     * sure dolumunu / SIGINT'i bekler. */
    while (!g_headless_stop) {
        platform_sleep_ms(100);
        time_t now = time(NULL);
        if (duration > 0 && (now - start) >= duration) break;
        /* The router answers sooner or later. Never again once it is known: the system's ARP
         * table is the first thing an attacker changes. */
        if (!gateway_mac && gateway_ip && now != gw_asked) {
            gw_asked = now;
            if (headless_gateway_mac(gateway_ip, "", auto_if, gw_mac)) {
                gateway_mac = gw_mac;
                ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);
                printf("[HEADLESS] gw_mac=%s\n", gateway_mac);
                fflush(stdout);
            }
        }
        CaptureHealth ch;
        full_monitor_get_health(&ch);
        if (ch.state != cap_state) {
            cap_state = ch.state;
            if (g_hl_outf) {
                char why[200];
                json_escape(ch.error, why, sizeof(why));
                fprintf(g_hl_outf, "{\"capture\":\"%s\",\"iface\":\"%s\",\"error\":\"%s\"}\n",
                        cap_state == CAPTURE_OK ? "ok" : cap_state == CAPTURE_LOST ? "lost" : "off", ch.iface, why);
                fflush(g_hl_outf);
            }
        }
    }

    printf("\n[HEADLESS] === SUMMARY ===\n");
    printf("[HEADLESS] packets processed : %llu\n",
           (unsigned long long)g_ids.total_pkts_processed);
    printf("[HEADLESS] total alerts      : %llu\n",
           (unsigned long long)g_ids.total_alerts);
    printf("[HEADLESS] suppressed FPs    : %llu\n",
           (unsigned long long)g_ids.suppressed_fps);
    printf("[HEADLESS] active trackers   : %d\n", g_ids.active_trackers);
    printf("[HEADLESS] streamed alerts   : %llu\n", g_hl_emitted);
    fflush(stdout);

    if (g_hl_outf) { fclose(g_hl_outf); g_hl_outf = NULL; }
    full_monitor_stop();
    full_monitor_cleanup();
    ids_cleanup();
    platform_cleanup();
    return 0;
}

static int cmd_list_ifaces(int argc, char *argv[]);
static int cmd_discover(int argc, char *argv[]);
static int cmd_active_mitm(int argc, char *argv[]);
static int cmd_pcap(int argc, char *argv[]);
static int restore_read(void *f, char *buf, int max) {
    size_t n = fread(buf, 1, (size_t)max, f);
    return n > 0 ? (int)n : ferror((FILE *)f) ? -1 : 0;
}

static int cmd_restore(const char *path) {
    char err[160] = "cannot be read";
    FILE *f = fopen(path, "rb");
    int rc = f ? storage_restore_stage(restore_read, f, err, sizeof(err)) : -1;
    if (f) fclose(f);
    if (rc != 0) {
        fprintf(stderr, "[RESTORE] %s: %s\n", path, err);
        return 1;
    }
    printf("[RESTORE] The backup is fine. Start or restart Ashwire to use it.\n"
           "          The current database is kept as ashwire.db.before-restore.\n");
    return 0;
}

static int cmd_follow(int argc, char *argv[]);
static int cmd_scan(int argc, char *argv[]);
static int cmd_update_db(int argc, char *argv[]);

int main(int argc, char *argv[]) {
    signal(SIGPIPE, SIG_IGN);
    int demo_mode = 0;
    int web_port = 8443;
    int web_http_port = 0;
    int web_dev = 0;
    int no_web = 0;
    const char *web_bind = "0.0.0.0";
    const char *reset_admin_pass = NULL, *reset_admin_user = "admin", *restore_file = NULL;
    int reset_admin_prompt = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--demo")) demo_mode = 1;
        else if (!strcmp(argv[i], "--config-dir") && i + 1 < argc) ash_set_config_dir(argv[++i]);
        else if (!strcmp(argv[i], "--data-dir") && i + 1 < argc) ash_set_data_dir(argv[++i]);
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) web_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--http-port") && i + 1 < argc) web_http_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--bind") && i + 1 < argc) web_bind = argv[++i];
        else if (!strcmp(argv[i], "--web-dev")) web_dev = 1;
        else if (!strcmp(argv[i], "--no-web")) no_web = 1;
        else if (!strcmp(argv[i], "--user") && i + 1 < argc) reset_admin_user = argv[++i];
        else if (!strcmp(argv[i], "--reset-admin")) {
            if (i + 1 < argc && argv[i + 1][0] != '-') reset_admin_pass = argv[++i];
            else reset_admin_prompt = 1;
        }
        else if (!strcmp(argv[i], "--restore") && i + 1 < argc) restore_file = argv[++i];
    }
    if (demo_mode) demo_set_active(1);
    ash_config_init();

    if (restore_file) return cmd_restore(restore_file);
    if (reset_admin_pass || reset_admin_prompt) {
        char pass_buf[256] = "";
        if (reset_admin_prompt) {
            struct termios oldt, newt;
            int tty = isatty(STDIN_FILENO);
            if (tty) {
                fprintf(stderr, "[AUTH] New password for '%s' (min 15 chars): ", reset_admin_user);
                fflush(stderr);
                if (tcgetattr(STDIN_FILENO, &oldt) == 0) {
                    newt = oldt;
                    newt.c_lflag &= (tcflag_t)~ECHO;
                    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
                } else {
                    tty = 0;
                }
            }
            char *got = fgets(pass_buf, sizeof(pass_buf), stdin);
            if (tty) {
                tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
                fprintf(stderr, "\n");
            }
            if (!got) {
                fprintf(stderr, "[AUTH] Failed to read password from stdin.\n");
                return 1;
            }
            pass_buf[strcspn(pass_buf, "\r\n")] = '\0';
            reset_admin_pass = pass_buf;
        }
        if (storage_init() != 0) {
            fprintf(stderr, "[AUTH] Failed to open SQLite storage.\n");
            return 1;
        }
        web_auth_init();
        char err[160] = "";
        int rc = web_auth_reset_admin_password(reset_admin_user, reset_admin_pass, err, sizeof(err));
        memset(pass_buf, 0, sizeof(pass_buf));
        storage_cleanup();
        if (rc != 0) {
            fprintf(stderr, "[AUTH] Reset failed: %s\n", err[0] ? err : "unknown error");
            return 1;
        }
        printf("[AUTH] Admin password for '%s' updated successfully.\n", reset_admin_user);
        return 0;
    }

    if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
        usage(argv[0]);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--headless"))
        return headless_run(argc, argv);
    if (argc > 1 && (!strcmp(argv[1], "--list-ifaces") || !strcmp(argv[1], "--ifaces")))
        return cmd_list_ifaces(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--discover"))
        return cmd_discover(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--active-mitm"))
        return cmd_active_mitm(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--pcap"))
        return cmd_pcap(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--follow"))
        return cmd_follow(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--scan"))
        return cmd_scan(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--update-db"))
        return cmd_update_db(argc, argv);

    char cfg_dir[512] = "", data_dir[512] = "";
    ash_config_dir(cfg_dir, sizeof(cfg_dir));
    ash_data_dir(data_dir, sizeof(data_dir));

    printf("=== ASHWIRE ENGINE v2.0%s ===\n", demo_mode ? " [DEMO]" : "");
    printf("Platform : %s\n", PLATFORM_NAME);
    printf("[CONFIG]   %s\n", cfg_dir);
    printf("[DATA]     %s\n", data_dir);

    /* Packet capture & ARP/firewall require root or CAP_NET_RAW/CAP_NET_ADMIN */
    if (!demo_mode && geteuid() != 0) {
        fprintf(stderr,
                "[ASHWIRE] Note: running without UID 0. Raw capture/firewall requires "
                "CAP_NET_RAW/CAP_NET_ADMIN capabilities (setcap) or root/systemd.\n");
    }

    if (platform_init() != 0) {
        fprintf(stderr, "[ASHWIRE] Platform initialization failed!\n");
        return 1;
    }

    /* Core persistence & offline OUI database */
    oui_db_init();
    if (storage_init() == 0 && !demo_mode) {
        storage_apply_retention(ash_settings_get_int("retention_days", 90));
    }

    /* Initialize core C11 engine modules (passive-first defaults) */
    scanner_init();
    full_monitor_init();
    ids_init();
    ids_writer_start();
    arbiter_init();
    arp_block_init();
    portscan_init();
    atlas_init();
    if (!demo_mode && ash_settings_get_int("geoip_online", 0) == 0)
        atlas_set_geoip_online(0);
    aegis_init();
    dossier_init();
    notifier_init();
    ai_analyst_init();
    ai_llm_init();
    ai_tools_init();
    probe_client_init();
    log_import_init();
    telemetry_init();
    flow_collector_init();
    agent_server_init();
    tls_keylog_init();

    char saved_if[MAX_IFACE_LEN] = "";
    if (!demo_mode) {
        ash_settings_get("capture_iface", saved_if, sizeof(saved_if));
        /* Only pin scanner interface when explicitly configured by admin;
         * otherwise keep auto mode so VPN/NOARP and NIC hot-swap work. */
        if (saved_if[0]) {
            scanner_set_interface(saved_if);
            arbiter_set_iface(saved_if);
        } else {
            char def_if[MAX_IFACE_LEN] = "";
            platform_get_default_interface(def_if, sizeof(def_if));
            if (def_if[0]) arbiter_set_iface(def_if);
        }

        networks_apply();

        /* Seed WARDEN MAC/IP/CIDR context BEFORE restoring alerts, starting pcap
         * capture (restore_start), or launching the initial ARP sweep — prevents the
         * startup race where Ashwire's own ARP discovery triggered 250+ self-alerts. */
        char boot_if[MAX_IFACE_LEN] = "", boot_ip[MAX_IP_LEN] = "", boot_mac[MAX_MAC_LEN] = "";
        char boot_gw_ip[MAX_IP_LEN] = "", boot_gw_mac[MAX_MAC_LEN] = "", boot_net[64] = "";
        if (saved_if[0]) snprintf(boot_if, sizeof(boot_if), "%s", saved_if);
        else platform_get_default_interface(boot_if, sizeof(boot_if));
        if (boot_if[0]) {
            platform_get_local_ip(boot_if, boot_ip, sizeof(boot_ip));
            platform_get_local_mac(boot_if, boot_mac, sizeof(boot_mac));
            if (boot_ip[0])
                platform_get_network_range(boot_if, boot_ip, boot_net, sizeof(boot_net));
        }
        platform_get_gateway(boot_gw_ip, sizeof(boot_gw_ip), boot_gw_mac, sizeof(boot_gw_mac));
        if (boot_net[0]) ids_set_network_range(boot_net);
        ids_set_mac_context(boot_mac, boot_gw_mac, boot_gw_ip, boot_ip);
    }

    if (!demo_mode && storage_is_ready()) {
        /* Scope restored alerts to the current gateway MAC so switching networks
         * never pollutes newly discovered devices on a different LAN with old alerts. */
        char gw_ip[MAX_IP_LEN] = "", gw_mac[MAX_MAC_LEN] = "";
        if (platform_get_gateway(gw_ip, sizeof(gw_ip), gw_mac, sizeof(gw_mac)) == 0 && gw_mac[0]) {
            storage_set_network_id(gw_mac);
        }
        ids_restore_from_storage(30);
        if (gw_mac[0]) {
            char norm_mac[64] = "";
            storage_get_network_id(norm_mac, sizeof(norm_mac));
            if (norm_mac[0]) storage_state_put("network", "last_gateway_mac", norm_mac);
        }
    }

    engine_runtime_init(demo_mode);
    switches_init();
    if (!demo_mode) restore_start();

    if (demo_mode) {
        demo_init_all();
        engine_runtime_setup_demo();
    } else {
        /* Start background passive discovery listener (pauses automatically
         * whenever SIPHON live pcap capture is active) + 15s active ARP scan */
        passive_discovery_start_listener(saved_if);
        scanner_start_auto_scan(15);
    }

    /* Start embedded HTTPS + WebSocket Control Plane */
    if (!no_web) {
        WebServerConfig wcfg;
        web_server_default_config(&wcfg);
        wcfg.https_port = web_port > 0 ? web_port : 8443;
        wcfg.http_redirect_port = web_http_port > 0 ? web_http_port : 0;
        wcfg.web_dev_mode = web_dev;
        snprintf(wcfg.bind_addr, sizeof(wcfg.bind_addr), "%s", web_bind);
        if (web_server_start(&wcfg) == 0) {
            WebServerInfo wsi;
            web_server_get_info(&wsi);
            printf("[WEB]      HTTPS Control Panel listening%s:\n", web_dev ? " (--web-dev API mode)" : "");
            printf("           -> Local   : %s\n", wsi.local_url);
            if (strcmp(wsi.bind_addr, "127.0.0.1") != 0)
                printf("           -> Network : %s\n", wsi.network_url);
            char code[WEB_SETUP_CODE_LEN + 1], code_path[512] = "";
            web_auth_setup_code(code);
            if (code[0]) {
                ash_config_path("setup_code", code_path, sizeof(code_path));
                printf("[SETUP]    No administrator yet. Setup code: %s\n", code);
                printf("           Open %s/#setup=%s\n",
                       strcmp(wsi.bind_addr, "127.0.0.1") != 0 ? wsi.network_url : wsi.local_url, code);
                printf("           The code is also in %s until setup is done.\n", code_path);
            }
        } else {
            fprintf(stderr, "[WEB]      Failed to start HTTPS Control Panel on %s:%d\n", web_bind, web_port);
        }
    }

    printf("[ENGINE]   Core C11 engine running (Ctrl+C or SIGTERM to stop cleanly)\n");
    fflush(stdout);

    /* Main headless scheduler loop (500ms AEGIS + 2s maintenance + clean signal exit) */
    engine_runtime_run();

    /* Guaranteed clean teardown: stop web server, restore ARP, tear down firewall/tc, checkpoint SQLite */
    printf("\n[ENGINE]   Shutting down cleanly...\n");
    fflush(stdout);

    web_server_stop();
    arp_spoof_stop();
    full_monitor_cleanup();
    flight_rec_cleanup();
    aegis_cleanup();
    switches_cleanup();
    ids_cleanup();
    arbiter_cleanup();
    agent_server_cleanup();
    flow_collector_cleanup();
    telemetry_cleanup();
    log_import_cleanup();
    probe_client_cleanup();
    tls_keylog_cleanup();
    ai_analyst_cleanup();
    ai_llm_cleanup();
    notifier_cleanup();
    dossier_cleanup();
    arp_block_cleanup();
    feed_update_stop();
    portscan_cleanup();
    atlas_cleanup();
    behavior_cleanup();
    threat_intel_cleanup();
    passive_discovery_stop_listener();
    scanner_cleanup();
    storage_cleanup();
    oui_db_cleanup();
    platform_cleanup();

    printf("Ashwire shut down cleanly.\n");
    return 0;
}

/* ==================== CLI KESIF / TESHIS KOMUTLARI ==================== */

static void cli_sleep_interruptible(int seconds) {
    time_t start = time(NULL);
    while (!g_headless_stop) {
        if (seconds > 0 && (time(NULL) - start) >= seconds) break;
        platform_sleep_ms(100);
    }
}

static int cmd_list_ifaces(int argc, char *argv[]) {
    int json = 0;
    for (int i = 2; i < argc; i++)
        if (!strcmp(argv[i], "--json")) json = 1;
    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }
    PlatformIface list[64];
    int n = platform_list_interfaces(list, 64);
    char defif[MAX_IFACE_LEN] = {0};
    platform_get_default_interface(defif, sizeof(defif));
    if (json) {
        printf("{\"default_iface\":\"%s\",\"interfaces\":[", defif);
        for (int i = 0; i < n; i++) {
            printf("%s{\"name\":\"%s\",\"mac\":\"%s\",\"ip\":\"%s\","
                   "\"cidr\":\"%s\",\"kind\":\"%s\",\"operstate\":\"%s\","
                   "\"is_up\":%d,\"is_default\":%d,\"has_ipv4\":%d}",
                   i ? "," : "", list[i].name, list[i].mac, list[i].ip,
                   list[i].cidr, list[i].kind, list[i].operstate,
                   list[i].is_up, list[i].is_default, list[i].has_ipv4);
        }
        printf("]}\n");
    } else {
        printf("Interfaces (%d) | default: %s\n", n, defif[0] ? defif : "-");
        for (int i = 0; i < n; i++) {
            printf("%c %-12s %-8s %-10s %-22s %s\n",
                   list[i].is_default ? '*' : ' ',
                   list[i].name, list[i].kind, list[i].operstate,
                   list[i].has_ipv4 ? list[i].cidr : "(no IPv4)",
                   list[i].mac[0] ? list[i].mac : "-");
        }
    }
    platform_cleanup();
    return 0;
}

static int cmd_discover(int argc, char *argv[]) {
    const char *iface = NULL, *cidr = NULL;
    int pps = 0, json = 0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--discover")) continue;
        else if (!strcmp(argv[i], "--iface") && i + 1 < argc) iface = argv[++i];
        else if ((!strcmp(argv[i], "--cidr") || !strcmp(argv[i], "--target")) && i + 1 < argc) cidr = argv[++i];
        else if (!strcmp(argv[i], "--pps") && i + 1 < argc) pps = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--json")) json = 1;
    }
    if (platform_init() != 0) return 1;
    signal(SIGINT, headless_on_sigint);
    signal(SIGTERM, headless_on_sigint);
    scanner_init();
    full_monitor_init();
    scanner_set_interface(iface ? iface : "");
    scanner_set_cidr(cidr ? cidr : "");
    scanner_set_pps(pps);
    if (!json) {
        printf("[DISCOVER] Raw ARP scan: iface=%s cidr=%s pps=%s\n",
               iface ? iface : "(auto)", cidr ? cidr : "(iface subnet)",
               pps > 0 ? "custom" : "auto");
        fflush(stdout);
    }
    int rc = scanner_full_scan();
    if (rc < 0) {
        fprintf(stderr, "[DISCOVER] Scan failed to start (check interface/CIDR/raw socket)\n");
        scanner_cleanup(); full_monitor_cleanup(); platform_cleanup();
        return 1;
    }
    ScanStats st;
    scanner_get_stats(&st);
    ScanResults *res = calloc(1, sizeof(ScanResults));
    if (!res) return 1;
    scanner_get_results(res);
    if (json) {
        char esc[1024];
        printf("{\"mode\":\"discover\",\"iface\":\"%s\",\"local_ip\":\"%s\","
               "\"gateway_ip\":\"%s\",\"network_range\":\"%s\","
               "\"arp_sent\":%d,\"arp_replies\":%d,\"arp_neighbors\":%d,"
               "\"arp_rounds\":%d,\"arp_pps\":%d,\"arp_send_errors\":%d,"
               "\"used_fallback\":%d,\"passive_hosts\":%d,"
               "\"elapsed_ms\":%d,\"device_count\":%d,\"devices\":[",
               res->local_iface, res->local_ip, res->gateway_ip, res->network_range,
               st.sent, st.replies, st.neighbors, st.rounds, st.pps_used,
               st.send_errors, st.used_fallback, st.passive_hosts,
               st.elapsed_ms, res->device_count);
        for (int i = 0; i < res->device_count; i++) {
            Device *d = &res->devices[i];
            printf("%s{\"ip\":\"%s\",\"mac\":\"%s\",", i ? "," : "", d->ip, d->mac);
            json_escape(d->hostname, esc, sizeof(esc)); printf("\"hostname\":\"%s\",", esc);
            json_escape(d->vendor, esc, sizeof(esc)); printf("\"vendor\":\"%s\",", esc);
            json_escape(d->type, esc, sizeof(esc)); printf("\"type\":\"%s\",", esc);
            printf("\"is_gateway\":%d,\"is_local\":%d,\"risk\":%d}",
                   d->is_gateway, d->is_local, (int)d->risk);
        }
        printf("]}\n");
    } else {
        printf("[DISCOVER] Complete: %d device(s) | ARP sent=%d reply=%d neigh=%d rounds=%d pps=%d%s | passive=%d | %d ms | iface=%s\n",
               res->device_count, st.sent, st.replies, st.neighbors, st.rounds,
               st.pps_used, st.used_fallback ? " (fallback)" : "",
               st.passive_hosts, st.elapsed_ms, res->local_iface);
        for (int i = 0; i < res->device_count; i++) {
            Device *d = &res->devices[i];
            printf("  %-15s %-17s %-12s %-24s %s%s\n",
                   d->ip, d->mac[0] ? d->mac : "-",
                   d->type[0] ? d->type : "-",
                   d->hostname[0] ? d->hostname : "-",
                   d->vendor[0] ? d->vendor : "-",
                   d->is_gateway ? " [GW]" : (d->is_local ? " [LOCAL]" : ""));
        }
    }
    free(res);
    scanner_cleanup();
    full_monitor_cleanup();
    platform_cleanup();
    return 0;
}

static int cmd_active_mitm(int argc, char *argv[]) {
    const char *target = NULL, *gateway = NULL, *iface = NULL;
    int duration = 0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--active-mitm")) continue;
        else if (!strcmp(argv[i], "--target") && i + 1 < argc) target = argv[++i];
        else if (!strcmp(argv[i], "--gateway") && i + 1 < argc) gateway = argv[++i];
        else if (!strcmp(argv[i], "--iface") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
    }
    if (!target || !target[0]) {
        fprintf(stderr, "--active-mitm requires --target <ip>\n");
        return 2;
    }
    if (platform_init() != 0) return 1;
    char ifacebuf[MAX_IFACE_LEN] = {0};
    if (!iface || !iface[0]) {
        if (platform_get_default_interface(ifacebuf, sizeof(ifacebuf)) != 0) {
            fprintf(stderr, "No default interface found; specify --iface\n");
            platform_cleanup();
            return 2;
        }
        iface = ifacebuf;
    }
    char gwb[MAX_IP_LEN] = {0}, gmb[MAX_MAC_LEN] = {0};
    if (!gateway || !gateway[0]) {
        if (platform_get_gateway(gwb, sizeof(gwb), gmb, sizeof(gmb)) != 0) {
            fprintf(stderr, "No gateway found; specify --gateway\n");
            platform_cleanup();
            return 2;
        }
        gateway = gwb;
    }
    signal(SIGINT, headless_on_sigint);
    signal(SIGTERM, headless_on_sigint);
    full_monitor_init();
    full_monitor_start(iface);
    platform_sleep_ms(300);
    printf("[MITM] target=%s gateway=%s iface=%s duration=%s\n",
           target, gateway, iface,
           duration > 0 ? "timed" : "until Ctrl+C/SIGTERM");
    fflush(stdout);
    arp_spoof_start(target, gateway, iface);
    platform_sleep_ms(200);
    if (!arp_spoof_is_running()) {
        fprintf(stderr, "[MITM] Failed to start ARP spoof\n");
        full_monitor_stop();
        full_monitor_cleanup();
        platform_cleanup();
        return 1;
    }
    cli_sleep_interruptible(duration);
    if (arp_spoof_dai_warning())
        printf("[MITM] %s\n", arp_spoof_dai_warning_text());
    arp_spoof_stop();
    printf("[MITM] Restore burst packets sent: %d\n", arp_spoof_sent_restore_count());
    full_monitor_stop();
    full_monitor_cleanup();
    platform_cleanup();
    return 0;
}


/* ==================== SPRINT 3: OFFLINE PCAP REPLAY / FOLLOW ==================== */

static const char *path_ext_lower(const char *path, char *buf, size_t bufsz) {
    const char *dot = strrchr(path, '.');
    if (!dot) { buf[0] = '\0'; return buf; }
    size_t i = 0;
    for (; dot[i] && i + 1 < bufsz; i++)
        buf[i] = (char)tolower((unsigned char)dot[i]);
    buf[i] = '\0';
    return buf;
}

static int cmd_pcap(int argc, char *argv[]) {
    const char *path = NULL;
    const char *out = NULL;
    int limit = 0, json_out = 0, quiet = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pcap") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out = argv[++i];
        else if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--json")) json_out = 1;
        else if (!strcmp(argv[i], "--quiet")) quiet = 1;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: ashwire --pcap <file.pcap|.pcapng> [--out <report.html|.json|.md>] [--limit N] [--json] [--quiet]\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!path) {
        fprintf(stderr, "Usage: ashwire --pcap <file.pcap|.pcapng> [--out <report>] [--limit N]\n");
        return 2;
    }

    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }
    full_monitor_init();
    ids_init();
    atlas_init();
    atlas_set_offline_mode(1);   /* zero rDNS/GeoIP network queries during offline replay */
    dossier_init();

    if (!quiet) printf("[REPLAY] SIPHON + WARDEN + ATLAS pipeline: %s\n", path);

    SiphonReplayStats st;
    int rc = siphon_replay_recording(path, limit, &st);
    if (rc != 0) {
        fprintf(stderr, "[REPLAY] Error: %s\n", st.err[0] ? st.err : "unknown error");
        dossier_cleanup();
        atlas_cleanup();
        ids_cleanup();
        full_monitor_cleanup();
        platform_cleanup();
        return 1;
    }

    double span = (st.last_ts > st.first_ts) ? (st.last_ts - st.first_ts) : 0.0;
    if (json_out) {
        printf("{\"packets\":%llu,\"bytes\":%llu,\"span_sec\":%.6f,\"alerts\":%llu,"
               "\"alert_seq\":%llu,\"hosts\":%d,\"flows\":%d,\"datalink\":%d}\n",
               (unsigned long long)st.packets, (unsigned long long)st.bytes, span,
               (unsigned long long)st.alerts, (unsigned long long)st.alert_seq,
               st.hosts, st.active_flows, st.datalink);
    } else if (!quiet) {
        printf("[REPLAY] packets=%llu bytes=%llu span=%.3fs alerts=%llu hosts=%d flows=%d\n",
               (unsigned long long)st.packets, (unsigned long long)st.bytes, span,
               (unsigned long long)st.alerts, st.hosts, st.active_flows);
    }

    if (out && out[0]) {
        DossierSnapshot *snap = dossier_alloc_snapshot();
        if (snap) {
            dossier_build_snapshot(NULL, NULL, 0, 0, NULL, snap);

            DossierExportOpts opts;
            dossier_default_export_opts(&opts);
            char ext[16];
            path_ext_lower(out, ext, sizeof(ext));
            if (strcmp(ext, ".json") == 0) opts.format = DOSSIER_FMT_JSON;
            else if (strcmp(ext, ".md") == 0 || strcmp(ext, ".markdown") == 0)
                opts.format = DOSSIER_FMT_MARKDOWN;
            else opts.format = DOSSIER_FMT_HTML;

            /* --out bir dizin mi yoksa dosya yolu mu? */
            int is_dir = (out[strlen(out) - 1] == '/');
            struct stat stt;
            if (!is_dir && stat(out, &stt) == 0 && S_ISDIR(stt.st_mode)) is_dir = 1;

            char final_path[512];
            snprintf(final_path, sizeof(final_path), "%s", out);
            if (is_dir) {
                snprintf(opts.output_dir, sizeof(opts.output_dir), "%s", out);
            } else {
                const char *slash = strrchr(out, '/');
                if (slash) {
                    size_t dlen = (size_t)(slash - out);
                    if (dlen == 0) dlen = 1;   /* "/" */
                    if (dlen >= sizeof(opts.output_dir)) dlen = sizeof(opts.output_dir) - 1;
                    memcpy(opts.output_dir, out, dlen);
                    opts.output_dir[dlen] = '\0';
                } else {
                    snprintf(opts.output_dir, sizeof(opts.output_dir), ".");
                }
            }
            if (opts.title[0] == '\0')
                snprintf(opts.title, sizeof(opts.title), "Ashwire PCAP Replay Report");
            opts.scope = DOSSIER_SCOPE_NETWORK;

            char produced[512] = "", eerr[256] = "";
            int erc = dossier_export_report(snap, &opts, produced, sizeof(produced),
                                            eerr, sizeof(eerr));
            if (erc == 0) {
                if (!is_dir && strcmp(produced, final_path) != 0) {
                    remove(final_path);
                    if (rename(produced, final_path) != 0)
                        snprintf(final_path, sizeof(final_path), "%s", produced);
                }
                if (!quiet || is_dir) printf("[REPLAY] DOSSIER report: %s\n", final_path);
            } else {
                fprintf(stderr, "[REPLAY] Failed to generate DOSSIER report: %s\n", eerr);
            }
            dossier_free_snapshot(snap);
        }
    }

    dossier_cleanup();
    atlas_cleanup();
    ids_cleanup();
    full_monitor_cleanup();
    platform_cleanup();
    return 0;
}

static int cmd_follow(int argc, char *argv[]) {
    const char *path = NULL, *flow = NULL;
    int hex_mode = 0, no_color = 0;
    size_t max_bytes = TCP_STREAM_MAX_BYTES_DEFAULT;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--follow") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "--flow") && i + 1 < argc) flow = argv[++i];
        else if (!strcmp(argv[i], "--hex")) hex_mode = 1;
        else if (!strcmp(argv[i], "--no-color")) no_color = 1;
        else if (!strcmp(argv[i], "--max") && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v > 0) max_bytes = (size_t)v;
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: ashwire --follow <file.pcap> --flow <ip>:<port>-<ip>:<port> [--hex] [--max <bytes>] [--no-color]\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!path || !flow) {
        fprintf(stderr, "Usage: ashwire --follow <file.pcap> --flow <ip>:<port>-<ip>:<port> [--hex]\n");
        return 2;
    }
    char a_buf[64], b_buf[64];
    const char *dash = strchr(flow, '-');
    if (!dash || dash == flow || !dash[1] ||
        (size_t)(dash - flow) >= sizeof(a_buf) || strlen(dash + 1) >= sizeof(b_buf)) {
        fprintf(stderr, "Invalid --flow format (e.g. 10.0.0.5:1234-10.0.0.1:80)\n");
        return 2;
    }
    memcpy(a_buf, flow, (size_t)(dash - flow));
    a_buf[dash - flow] = '\0';
    snprintf(b_buf, sizeof(b_buf), "%s", dash + 1);

    char ip_a[46], ip_b[46];
    int port_a = 0, port_b = 0;
    if (sscanf(a_buf, "%45[^:]:%d", ip_a, &port_a) != 2 ||
        sscanf(b_buf, "%45[^:]:%d", ip_b, &port_b) != 2) {
        fprintf(stderr, "Invalid --flow endpoint: %s\n", flow);
        return 2;
    }

    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }
    TcpStreamPair sp;
    char err[200] = "";
    int rc = tcp_stream_follow_pcap(path, ip_a, port_a, ip_b, port_b,
                                    max_bytes, &sp, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "[FOLLOW] %s\n", err[0] ? err : "error");
        platform_cleanup();
        return 1;
    }
    int color = (!no_color && isatty(STDOUT_FILENO));
    tcp_stream_print(&sp, hex_mode, stdout, color);
    tcp_stream_free(&sp);
    platform_cleanup();
    return 0;
}


/* ==================== Sprint 4: SONAR CLI / DB guncelleme ==================== */

static int scan_type_from_name(const char *name, PortScanType *out) {
    static const struct { const char *name; PortScanType type; } tbl[] = {
        { "connect", PS_SCAN_CONNECT }, { "syn", PS_SCAN_SYN },
        { "fin", PS_SCAN_FIN },         { "null", PS_SCAN_NULL },
        { "xmas", PS_SCAN_XMAS },       { "ack", PS_SCAN_ACK },
        { "window", PS_SCAN_WINDOW },   { "maimon", PS_SCAN_MAIMON },
        { "udp", PS_SCAN_UDP },         { "ip", PS_SCAN_IP_PROTO },
        { "ip-proto", PS_SCAN_IP_PROTO }
    };
    for (int i = 0; i < (int)(sizeof(tbl) / sizeof(tbl[0])); i++) {
        if (!strcasecmp(name, tbl[i].name)) {
            *out = tbl[i].type;
            return 1;
        }
    }
    return 0;
}

static void cli_json_string(const char *s) {
    char esc[768];
    json_escape(s ? s : "", esc, sizeof(esc));
    printf("\"%s\"", esc);
}

static void scan_print_results(int json_out, int audit, int ntargets,
                               PortScanType type) {
    static PortScanTargetSummary sums[PS_MAX_TARGETS];
    int ns = portscan_get_all_results(sums, PS_MAX_TARGETS);
    if (ns < 0) ns = 0;

    PortAuditReport areps[128];
    int na = portscan_get_audit_reports(areps, 128);
    if (na < 0) na = 0;

    if (json_out) {
        printf("{\"type\":");
        cli_json_string(portscan_type_name(type));
        printf(",\"audit\":%s,\"target_count\":%d,\"results\":[",
               audit ? "true" : "false", ntargets);
        int first = 1;
        for (int ti = 0; ti < ns; ti++) {
            PortScanResults res;
            memset(&res, 0, sizeof(res));
            if (!portscan_get_results(sums[ti].target_ip, &res)) continue;
            if (!first) printf(",");
            first = 0;
            printf("{\"target_ip\":");
            cli_json_string(res.target_ip[0] ? res.target_ip : sums[ti].target_ip);
            printf(",\"os_guess\":");
            cli_json_string(res.os_guess);
            printf(",\"os_confidence\":%d,\"scan_time_sec\":%.3f,"
                   "\"open_count\":%d,\"audit_findings\":%d,\"ports\":[",
                   res.os_confidence, res.scan_time_sec, res.open_count,
                   res.audit_findings);
            int firstp = 1;
            for (int j = 0; j < res.ports_count; j++) {
                const PortResult *p = &res.ports[j];
                if (!firstp) printf(",");
                firstp = 0;
                printf("{\"port\":%d,\"status\":", p->port);
                cli_json_string(portscan_status_name(p->status));
                printf(",\"service\":");
                cli_json_string(p->service);
                printf(",\"product\":");
                cli_json_string(p->product);
                printf(",\"version\":");
                cli_json_string(p->version);
                printf(",\"info\":");
                cli_json_string(p->info);
                printf(",\"os_hint\":");
                cli_json_string(p->os_hint);
                printf(",\"is_ssl\":%d,\"ttl\":%d,\"tcp_window\":%d,"
                       "\"tcp_mss\":%d,\"tcp_wscale\":%d,\"ip_df\":%d,"
                       "\"tcp_opt_order\":",
                       p->is_ssl, p->ttl, p->tcp_window, p->tcp_mss,
                       p->tcp_wscale, p->ip_df);
                cli_json_string(p->tcp_opt_order);
                printf(",\"version_confidence\":%d,\"vulns\":[",
                       p->version_confidence);
                int firstv = 1;
                int vmax = p->vuln_count;
                if (vmax > PS_MAX_PORT_VULNS) vmax = PS_MAX_PORT_VULNS;
                for (int k = 0; k < vmax; k++) {
                    const VulnerabilityNote *v = &p->vulns[k];
                    if (!firstv) printf(",");
                    firstv = 0;
                    printf("{\"cve\":");
                    cli_json_string(v->cve_id);
                    printf(",\"severity\":");
                    cli_json_string(v->severity);
                    printf(",\"cvss\":%.1f,\"kev\":%d,\"epss\":%.4f,"
                           "\"match_confidence\":%d,\"affected_range\":",
                           v->cvss, v->kev, v->epss, v->match_confidence);
                    cli_json_string(v->affected_range);
                    printf(",\"description\":");
                    cli_json_string(v->description);
                    printf(",\"recommendation\":");
                    cli_json_string(v->recommendation);
                    printf("}");
                }
                printf("]}");
            }
            printf("]}");
            portscan_free_results(&res);
        }
        printf("],\"audit_reports\":[");
        int firsta = 1;
        for (int ai = 0; ai < na; ai++) {
            if (!firsta) printf(",");
            firsta = 0;
            PortAuditReport *ar = &areps[ai];
            printf("{\"target_ip\":");
            cli_json_string(ar->target_ip);
            printf(",\"port\":%d,\"findings\":[", ar->port);
            int fmax = ar->finding_count;
            if (fmax > PS_MAX_AUDIT_FINDINGS) fmax = PS_MAX_AUDIT_FINDINGS;
            for (int fi = 0; fi < fmax; fi++) {
                const AuditFinding *f = &ar->findings[fi];
                if (fi) printf(",");
                printf("{\"id\":");
                cli_json_string(f->id);
                printf(",\"severity\":");
                cli_json_string(f->severity);
                printf(",\"title\":");
                cli_json_string(f->title);
                printf(",\"evidence\":");
                cli_json_string(f->evidence);
                printf(",\"recommendation\":");
                cli_json_string(f->recommendation);
                printf("}");
            }
            printf("]}");
        }
        printf("]}\n");
        return;
    }

    printf("[SCAN] type=%s targets=%d audit=%s\n", portscan_type_name(type),
           ntargets, audit ? "on" : "off");
    for (int ti = 0; ti < ns; ti++) {
        PortScanResults res;
        memset(&res, 0, sizeof(res));
        if (!portscan_get_results(sums[ti].target_ip, &res)) continue;
        printf("[TARGET] %s os=%s (%d%%) open=%d time=%.2fs audit_findings=%d\n",
               res.target_ip[0] ? res.target_ip : sums[ti].target_ip,
               res.os_guess[0] ? res.os_guess : "Unknown", res.os_confidence,
               res.open_count, res.scan_time_sec, res.audit_findings);
        for (int j = 0; j < res.ports_count; j++) {
            const PortResult *p = &res.ports[j];
            printf("[PORT] %d/tcp %s service=%s product=%s version=%s ttl=%d "
                   "win=%d mss=%d ws=%d df=%d opt=%s\n",
                   p->port, portscan_status_name(p->status),
                   p->service[0] ? p->service : "-",
                   p->product[0] ? p->product : "-",
                   p->version[0] ? p->version : "-",
                   p->ttl, p->tcp_window, p->tcp_mss, p->tcp_wscale,
                   p->ip_df, p->tcp_opt_order[0] ? p->tcp_opt_order : "-");
            int vmax = p->vuln_count;
            if (vmax > PS_MAX_PORT_VULNS) vmax = PS_MAX_PORT_VULNS;
            for (int k = 0; k < vmax; k++) {
                const VulnerabilityNote *v = &p->vulns[k];
                printf("[VULN] %s %s cvss=%.1f kev=%d epss=%.3f conf=%d | %s\n",
                       v->cve_id, v->severity, v->cvss, v->kev, v->epss,
                       v->match_confidence, v->description);
            }
        }
        portscan_free_results(&res);
    }
    if (na > 0) {
        for (int ai = 0; ai < na; ai++) {
            PortAuditReport *ar = &areps[ai];
            printf("[AUDIT] %s:%d findings=%d\n", ar->target_ip, ar->port,
                   ar->finding_count);
            int fmax = ar->finding_count;
            if (fmax > PS_MAX_AUDIT_FINDINGS) fmax = PS_MAX_AUDIT_FINDINGS;
            for (int fi = 0; fi < fmax; fi++) {
                const AuditFinding *f = &ar->findings[fi];
                printf("  - [%s] %s (%s) | evidence: %s | recommendation: %s\n",
                       f->severity, f->title, f->id, f->evidence,
                       f->recommendation);
            }
        }
    }
}

static int cmd_scan(int argc, char *argv[]) {
    const char *target = NULL;
    const char *ports_arg = NULL;
    const char *type_arg = NULL;
    int audit = 0, json_out = 0;
    int wait_sec = 120;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--scan")) {
            if (i + 1 < argc && argv[i + 1][0] != '-') target = argv[++i];
        } else if (!strcmp(argv[i], "--ports") && i + 1 < argc) {
            ports_arg = argv[++i];
        } else if (!strcmp(argv[i], "--type") && i + 1 < argc) {
            type_arg = argv[++i];
        } else if (!strcmp(argv[i], "--target") && i + 1 < argc) {
            target = argv[++i];
        } else if (!strcmp(argv[i], "--audit")) {
            audit = 1;
        } else if (!strcmp(argv[i], "--json")) {
            json_out = 1;
        } else if (!strcmp(argv[i], "--wait") && i + 1 < argc) {
            wait_sec = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: ashwire --scan <target|CIDR,...> [--ports <spec>] "
                   "[--type <connect|syn|fin|null|xmas|ack|window|maimon|udp|ip>] "
                   "[--audit] [--json] [--wait <sec>]\n");
            return 0;
        } else if (argv[i][0] != '-' && !target) {
            target = argv[i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!target) {
        fprintf(stderr, "Usage: ashwire --scan <target|CIDR,...> [--ports <spec>] "
                        "[--type <type>] [--audit] [--json] [--wait <sec>]\n");
        return 2;
    }

    PortScanType type = PS_SCAN_CONNECT;
    if (type_arg && !scan_type_from_name(type_arg, &type)) {
        fprintf(stderr, "Invalid --type: %s\n", type_arg);
        return 2;
    }

    PortSpec spec;
    if (ports_arg) {
        char perr[160] = "";
        if (!portscan_parse_ports(ports_arg, &spec, perr, sizeof(perr))) {
            fprintf(stderr, "Invalid --ports: %s\n",
                    perr[0] ? perr : ports_arg);
            return 2;
        }
    } else {
        portscan_spec_top(&spec, 0);
    }

    static char ips[PS_MAX_TARGETS][MAX_IP_LEN];
    char terr[200] = "";
    int ntargets = portscan_expand_targets(target, ips, PS_MAX_TARGETS,
                                           terr, sizeof(terr));
    if (ntargets <= 0) {
        fprintf(stderr, "Invalid target: %s\n", terr[0] ? terr : target);
        return 2;
    }

    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }
    portscan_init();
    portscan_set_active_audit(audit ? 1 : 0);

    static const char *tptrs[PS_MAX_TARGETS];
    for (int i = 0; i < ntargets; i++) tptrs[i] = ips[i];

    if (!portscan_start_multi(tptrs, ntargets, type, &spec,
                              PS_MODE_PARALLEL)) {
        fprintf(stderr, "[SCAN] Failed to start scan (check target/ports/type)\n");
        portscan_cleanup();
        platform_cleanup();
        return 1;
    }

    g_headless_stop = 0;
    signal(SIGINT, headless_on_sigint);
    signal(SIGTERM, headless_on_sigint);
    if (wait_sec <= 0) wait_sec = 120;
    time_t deadline = time(NULL) + wait_sec;
    int timed_out = 0;
    while (portscan_is_running()) {
        if (g_headless_stop) {
            portscan_stop();
            break;
        }
        if (time(NULL) >= deadline) {
            timed_out = 1;
            portscan_stop();
            break;
        }
        platform_sleep_ms(100);
    }
    for (int i = 0; i < 100 && portscan_is_running(); i++)
        platform_sleep_ms(50);

    if (timed_out)
        fprintf(stderr, "[SCAN] Timeout (%ds): scan stopped\n", wait_sec);

    scan_print_results(json_out, audit, ntargets, type);

    portscan_set_active_audit(0);
    portscan_cleanup();
    platform_cleanup();
    return timed_out ? 1 : 0;
}

static int cmd_update_db(int argc, char *argv[]) {
    const char *nvd = CVE_NVD_DEFAULT_URL;
    const char *kev = CVE_KEV_DEFAULT_URL;
    const char *epss = CVE_EPSS_DEFAULT_URL;
    const char *out = NULL;
    int max_pages = 3;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--update-db")) continue;
        else if (!strcmp(argv[i], "--nvd") && i + 1 < argc) {
            nvd = argv[++i];
            if (!nvd[0] || !strcasecmp(nvd, "none") || !strcasecmp(nvd, "off"))
                nvd = NULL;
        } else if (!strcmp(argv[i], "--kev") && i + 1 < argc) {
            kev = argv[++i];
            if (!kev[0] || !strcasecmp(kev, "none") || !strcasecmp(kev, "off"))
                kev = NULL;
        } else if (!strcmp(argv[i], "--epss") && i + 1 < argc) {
            epss = argv[++i];
            if (!epss[0] || !strcasecmp(epss, "none") || !strcasecmp(epss, "off"))
                epss = NULL;
        } else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
            out = argv[++i];
        } else if (!strcmp(argv[i], "--max-pages") && i + 1 < argc) {
            max_pages = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: ashwire --update-db [--nvd <URL|file|none>] "
                   "[--kev <URL|file|none>] [--epss <URL|file|none>] "
                   "[--out <cve_nvd.tsv>] [--max-pages <N>]\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    char outbuf[512];
    if (!out) {
        char cfgdir[448];
        if (ash_config_dir(cfgdir, sizeof(cfgdir)) == 0)
            ash_ensure_dir(cfgdir, 0700);
        if (ash_config_path("cve_nvd.tsv", outbuf, sizeof(outbuf)) != 0)
            snprintf(outbuf, sizeof(outbuf), "cve_nvd.tsv");
        out = outbuf;
    }

    if (platform_init() != 0) {
        fprintf(stderr, "Platform initialization failed!\n");
        return 1;
    }
    CveUpdateStats st;
    char err[256] = "";
    int rc = cve_update_run(nvd, kev, epss, out, max_pages, 0, &st,
                            err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "[UPDATE-DB] error: %s\n",
                err[0] ? err : "unknown error");
        platform_cleanup();
        return 1;
    }
    printf("[UPDATE-DB] rules=%d kev=%d nvd_cves=%d kev_entries=%d epss=%d "
           "pages=%d -> %s\n",
           st.rules, st.kev_rules, st.nvd_cves, st.kev_entries,
           st.epss_entries, st.pages, out);
    platform_cleanup();
    return 0;
}
