/*
 * agent_server.c — Multi-Endpoint TLS 1.3 + HMAC-SHA256 Server for ashwire-agent
 */
#include "agent_server.h"
#include "app_config.h"
#include "warden.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "behavior.h"
#include "storage.h"
#include "oui_db.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

#define AS_MAX_BASELINE_PORTS 512

typedef struct {
    uint16_t port;
    uint8_t  proto;
} AgentListenKey;

typedef struct {
    AgentHostInfo  info;
    AgentListenKey known_listen[AS_MAX_BASELINE_PORTS];
    int            known_listen_n;
    int            baseline_ticks;
    int            baseline_done;
} AgentSlot;

typedef struct {
    int  fd;
    char peer_ip[46];
} AgentConnArg;

static platform_mutex_t  g_as_lock;
static int               g_as_lock_init = 0;
static volatile int      g_as_run = 0;
static int               g_as_fd = -1;
static int               g_as_port = 9444;
static int               g_as_fw_port = 0;
static platform_thread_t g_as_thr;
static int               g_as_thr_live = 0;
static char              g_as_token[128] = "";
static char              g_as_cert_fp[65] = "";
static char              g_as_status[160] = "Stopped — start Agent Server to accept Windows/macOS/Linux agents";
static uint64_t          g_as_events = 0;
static uint64_t          g_as_alerts = 0;
static AgentSlot         g_as_agents[AGENT_MAX_HOSTS];

#ifdef HAVE_OPENSSL
static SSL_CTX          *g_as_ssl_ctx = NULL;
#endif

static void as_lock_ensure(void) {
    if (!g_as_lock_init) {
        platform_mutex_init(&g_as_lock);
        g_as_lock_init = 1;
    }
}

static int as_fw_run_quiet(const char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static const char *as_find_iptables(void) {
    static const char *cands[] = { "/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables" };
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++)
        if (access(cands[i], X_OK) == 0) return cands[i];
    return NULL;
}

static void as_fw_open_port(int port) {
    if (port <= 0 || port > 65535 || geteuid() != 0) return;
    const char *ipt = as_find_iptables();
    if (!ipt) return;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    const char *chk[] = { ipt, "-C", "INPUT", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-agent", "-j", "ACCEPT", NULL };
    if (as_fw_run_quiet(chk) == 0) { g_as_fw_port = port; return; }
    const char *ins[] = { ipt, "-I", "INPUT", "1", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-agent", "-j", "ACCEPT", NULL };
    if (as_fw_run_quiet(ins) == 0) g_as_fw_port = port;
}

static void as_fw_close_port(void) {
    int port = g_as_fw_port;
    g_as_fw_port = 0;
    if (port <= 0 || geteuid() != 0) return;
    const char *ipt = as_find_iptables();
    if (!ipt) return;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    const char *del[] = { ipt, "-D", "INPUT", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-agent", "-j", "ACCEPT", NULL };
    as_fw_run_quiet(del);
}

static int as_json_str(const char *json, const char *key, char *out, size_t outsz) {
    if (!json || !key || !out || outsz == 0) return 0;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return 0;
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < outsz) {
        if (*p == '\\' && p[1]) { p++; out[o++] = *p++; }
        else out[o++] = *p++;
    }
    out[o] = '\0';
    return 1;
}

static int as_json_num(const char *json, const char *key, double *out) {
    if (!json || !key || !out) return 0;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || (*p != '-' && !isdigit((unsigned char)*p))) return 0;
    *out = strtod(p, NULL);
    return 1;
}

static int as_send_all(int fd, void *ssl_ptr, const char *data) {
    size_t len = strlen(data), off = 0;
    while (off < len) {
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            int n = SSL_write((SSL *)ssl_ptr, data + off, (int)(len - off));
            if (n <= 0) return -1;
            off += (size_t)n;
            continue;
        }
#else
        (void)ssl_ptr;
#endif
        ssize_t n = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int as_readline(int fd, void *ssl_ptr, char *out, size_t outsz, volatile int *run) {
    size_t len = 0;
    int idle = 0;
    while (*run && len + 1 < outsz) {
        char ch;
        ssize_t n;
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            n = SSL_read((SSL *)ssl_ptr, &ch, 1);
            if (n <= 0) {
                int err = SSL_get_error((SSL *)ssl_ptr, (int)n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    if (++idle > 200) return -2;
                    platform_sleep_ms(20);
                    continue;
                }
                return -1;
            }
        } else
#else
        (void)ssl_ptr;
#endif
        {
            n = recv(fd, &ch, 1, 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                if (++idle > 200) return -2;
                platform_sleep_ms(20);
                continue;
            }
            if (n <= 0) return -1;
        }
        idle = 0;
        if (ch == '\n') { out[len] = '\0'; return (int)len; }
        if (ch != '\r') out[len++] = ch;
    }
    out[len] = '\0';
    return (int)len;
}

static int as_is_suspicious_proc(const char *proc, const char *exe) {
    if (exe && exe[0]) {
        if (strstr(exe, "/tmp/") || strstr(exe, "/dev/shm/") || strstr(exe, "/var/tmp/") ||
            strcasestr(exe, "\\temp\\") || strcasestr(exe, "\\appdata\\local\\temp\\") ||
            strcasestr(exe, "\\users\\public\\"))
            return 1;
    }
    if (!proc || !proc[0]) return 0;
    static const char *lolbins[] = {
        "powershell", "pwsh", "cmd.exe", "cmd", "mshta", "wscript", "cscript",
        "certutil", "bitsadmin", "rundll32", "regsvr32", "nc", "ncat",
        "netcat", "socat", "chisel", "ligolo", "frpc", "frps", "meterpreter"
    };
    for (unsigned i = 0; i < sizeof(lolbins) / sizeof(lolbins[0]); i++) {
        size_t ll = strlen(lolbins[i]);
        if (strcasecmp(proc, lolbins[i]) == 0 ||
            (strncasecmp(proc, lolbins[i], ll) == 0 && proc[ll] == '.'))
            return 1;
    }
    return 0;
}

static int as_is_high_risk_listen_port(uint16_t port) {
    static const uint16_t bad[] = { 4444, 4445, 1337, 31337, 5555, 6666, 6667, 9001, 12345 };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        if (port == bad[i]) return 1;
    return 0;
}

static int as_is_loopback_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    return (strncmp(ip, "127.", 4) == 0 || strcmp(ip, "::1") == 0);
}

static int as_is_os_discovery_udp_port(uint16_t port) {
    return (port == 67 || port == 68 || port == 137 || port == 138 ||
            port == 1900 || port == 3702 || port == 5353 || port == 5355);
}

/* Windows OS services (svchost, lsass, services, spoolsv, System, etc.) allocate
 * ephemeral RPC/DCOM TCP ports in 49152-65535. Only trust verified System32/SysWOW64
 * binaries (and never LOLBins, which are already flagged by as_is_suspicious_proc). */
static int as_is_trusted_win_rpc_service(const char *proc, const char *exe) {
    if (proc && strcasecmp(proc, "System") == 0) return 1;
    if (!exe || !exe[0]) return 0;
    if (strncasecmp(exe, "C:\\Windows\\System32\\", 20) != 0 &&
        strncasecmp(exe, "C:\\Windows\\SysWOW64\\", 20) != 0)
        return 0;
    static const char *win_sys[] = {
        "svchost.exe", "lsass.exe", "services.exe", "wininit.exe",
        "spoolsv.exe", "smss.exe", "csrss.exe", "lsm.exe",
        "dasHost.exe", "RuntimeBroker.exe", "SearchIndexer.exe"
    };
    if (!proc || !proc[0]) return 0;
    for (unsigned i = 0; i < sizeof(win_sys) / sizeof(win_sys[0]); i++) {
        if (strcasecmp(proc, win_sys[i]) == 0) return 1;
    }
    return 0;
}

static void as_persist_agent_device(const char *hostname, const char *os,
                                    const char *ip, const char *mac) {
    if (!storage_is_ready()) return;
    if (!mac || !mac[0] || strlen(mac) < 11) return;
    if (!ip || !ip[0]) return;
    char vendor[64] = "";
    if (oui_lookup(mac, vendor, sizeof(vendor)) != 0) vendor[0] = '\0';
    const char *os_pretty = "Endpoint";
    if (os && strcasecmp(os, "windows") == 0) os_pretty = "Windows (Agent)";
    else if (os && strcasecmp(os, "macos") == 0) os_pretty = "macOS (Agent)";
    else if (os && strcasecmp(os, "linux") == 0) os_pretty = "Linux (Agent)";
    storage_upsert_device(mac, ip, hostname && hostname[0] ? hostname : "",
                          vendor, os_pretty, "Endpoint Agent", time(NULL));
}

static int as_find_or_alloc_agent_locked(const char *hostname, const char *os,
                                         const char *ip, const char *mac,
                                         const char *peer_ip) {
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        if (g_as_agents[i].info.active &&
            ((mac && mac[0] && g_as_agents[i].info.mac[0] &&
              strcasecmp(g_as_agents[i].info.mac, mac) == 0) ||
             (hostname[0] && strcmp(g_as_agents[i].info.hostname, hostname) == 0) ||
             (ip[0] && strcmp(g_as_agents[i].info.ip, ip) == 0))) {
            AgentSlot *s = &g_as_agents[i];
            s->info.connected = 1;
            s->info.last_seen = time(NULL);
            if (hostname && hostname[0]) snprintf(s->info.hostname, sizeof(s->info.hostname), "%.47s", hostname);
            if (os && os[0]) snprintf(s->info.os, sizeof(s->info.os), "%.15s", os);
            if (ip && ip[0]) snprintf(s->info.ip, sizeof(s->info.ip), "%.45s", ip);
            if (mac && mac[0]) snprintf(s->info.mac, sizeof(s->info.mac), "%.17s", mac);
            if (peer_ip && peer_ip[0]) snprintf(s->info.peer_ip, sizeof(s->info.peer_ip), "%.45s", peer_ip);
            return i;
        }
    }
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        if (!g_as_agents[i].info.active) {
            AgentSlot *s = &g_as_agents[i];
            memset(s, 0, sizeof(*s));
            s->info.active = 1;
            s->info.connected = 1;
            s->info.first_seen = time(NULL);
            s->info.last_seen = s->info.first_seen;
            snprintf(s->info.hostname, sizeof(s->info.hostname), "%.47s",
                     hostname[0] ? hostname : peer_ip);
            snprintf(s->info.os, sizeof(s->info.os), "%.15s", os[0] ? os : "unknown");
            snprintf(s->info.ip, sizeof(s->info.ip), "%.45s", ip[0] ? ip : peer_ip);
            if (mac && mac[0]) snprintf(s->info.mac, sizeof(s->info.mac), "%.17s", mac);
            snprintf(s->info.peer_ip, sizeof(s->info.peer_ip), "%.45s", peer_ip);
            return i;
        }
    }
    return -1;
}

static void as_handle_event(int slot_idx, const char *line) {
    char type[32] = {0};
    if (!as_json_str(line, "type", type, sizeof(type))) return;

    char host[48] = {0}, agent_ip[46] = {0};
    platform_mutex_lock(&g_as_lock);
    if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) {
        g_as_agents[slot_idx].info.last_seen = time(NULL);
        g_as_agents[slot_idx].info.events_rx++;
        snprintf(host, sizeof(host), "%s", g_as_agents[slot_idx].info.hostname);
        snprintf(agent_ip, sizeof(agent_ip), "%s", g_as_agents[slot_idx].info.ip);
    }
    g_as_events++;
    platform_mutex_unlock(&g_as_lock);

    char sensor_id[32];
    snprintf(sensor_id, sizeof(sensor_id), "agent:%.24s", host[0] ? host : "host");

    if (strcmp(type, "conn") == 0) {
        char sip[46] = {0}, dip[46] = {0}, proc[64] = {0}, user[32] = {0}, exe[160] = {0}, state[16] = "ESTAB";
        double sp = 0, dp = 0, pr = 6, pid = 0, bytes = 0;
        as_json_str(line, "src", sip, sizeof(sip));
        as_json_str(line, "dst", dip, sizeof(dip));
        as_json_str(line, "proc", proc, sizeof(proc));
        as_json_str(line, "user", user, sizeof(user));
        as_json_str(line, "exe", exe, sizeof(exe));
        as_json_str(line, "state", state, sizeof(state));
        as_json_num(line, "sport", &sp);
        as_json_num(line, "dport", &dp);
        as_json_num(line, "proto", &pr);
        as_json_num(line, "pid", &pid);
        as_json_num(line, "bytes", &bytes);
        if (!sip[0]) snprintf(sip, sizeof(sip), "%s", agent_ip);
        if (!dip[0]) return;

        uint8_t dir = ids_classify_direction_str(sip, dip);
        int ti_hit = 0;
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        struct in_addr da;
        if (inet_pton(AF_INET, dip, &da) == 1 &&
            threat_intel_check_ip(da.s_addr, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
            ti_hit = 1;

        telemetry_record_flow(sip, (uint16_t)sp, dip, (uint16_t)dp, (uint8_t)pr, dir,
                              1, (uint64_t)(bytes > 0 ? bytes : 256),
                              sensor_id, proc, (uint32_t)pid, user, state, ti_hit);
        behavior_observe_flow(sip, dip, (uint16_t)dp, (uint8_t)pr, dir,
                              (uint64_t)(bytes > 0 ? bytes : 256), proc, NULL);
        ids_ingest_remote_flow(sensor_id, sip, dip, (uint16_t)sp, (uint16_t)dp,
                               (uint8_t)pr, 1, (uint64_t)(bytes > 0 ? bytes : 256));

        if (ti_hit) {
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name), "Threat Intel IP Match (Agent)");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", sip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dip);
            al.src_port = (uint16_t)sp;
            al.dst_port = (uint16_t)dp;
            al.score = 0.96;
            snprintf(al.severity, sizeof(al.severity), "CRITICAL");
            al.confidence = 98;
            al.direction = dir;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Command and Control");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1071");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
            al.process_pid = (uint32_t)pid;
            snprintf(al.username, sizeof(al.username), "%.31s", user);
            snprintf(al.description, sizeof(al.description),
                     "[%s] %s | proc=%s (pid=%u user=%s)",
                     ti_src, ti_lbl, proc[0] ? proc : "?", (unsigned)pid, user[0] ? user : "?");
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        } else if (dir == IDS_DIR_OUTBOUND && as_is_suspicious_proc(proc, exe)) {
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name), "Suspicious Process Outbound");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", sip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dip);
            al.src_port = (uint16_t)sp;
            al.dst_port = (uint16_t)dp;
            al.score = 0.85;
            snprintf(al.severity, sizeof(al.severity), "HIGH");
            al.confidence = 88;
            al.direction = dir;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Execution");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1059");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
            al.process_pid = (uint32_t)pid;
            snprintf(al.username, sizeof(al.username), "%.31s", user);
            snprintf(al.description, sizeof(al.description),
                     "LOLBin/temp binary outbound: %s (pid=%u user=%s exe=%.48s)",
                     proc[0] ? proc : "?", (unsigned)pid, user[0] ? user : "?", exe);
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        }
    } else if (strcmp(type, "listen") == 0) {
        char bind_ip[46] = {0}, proc[64] = {0}, user[32] = {0}, exe[160] = {0};
        double port = 0, proto = 6, pid = 0;
        as_json_str(line, "ip", bind_ip, sizeof(bind_ip));
        as_json_str(line, "proc", proc, sizeof(proc));
        as_json_str(line, "user", user, sizeof(user));
        as_json_str(line, "exe", exe, sizeof(exe));
        as_json_num(line, "port", &port);
        as_json_num(line, "proto", &proto);
        as_json_num(line, "pid", &pid);
        uint16_t lp = (uint16_t)port;
        uint8_t lproto = ((int)proto == 17) ? 17 : 6;
        if (lp == 0) return;

        int is_new_after_base = 0;
        int risky = as_is_high_risk_listen_port(lp) || as_is_suspicious_proc(proc, exe);
        int is_ephemeral = (lp >= 49152);
        int is_loopback = as_is_loopback_ip(bind_ip);

        /* Suppress noisy non-risky client/IPC/OS-RPC sockets while NEVER suppressing
         * risky processes (LOLBins/shells/temp-path binaries), backdoor ports, or
         * non-System32 network-exposed TCP listeners (even on ephemeral ports). */
        int suppress_benign_noise = 0;
        if (!risky) {
            if (lproto == 17 && (is_ephemeral || as_is_os_discovery_udp_port(lp)))
                suppress_benign_noise = 1;
            else if (is_loopback)
                suppress_benign_noise = 1;
            else if (lproto == 6 && is_ephemeral && as_is_trusted_win_rpc_service(proc, exe))
                suppress_benign_noise = 1;
        }

        platform_mutex_lock(&g_as_lock);
        if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) {
            AgentSlot *s = &g_as_agents[slot_idx];
            int known = 0;
            for (int i = 0; i < s->known_listen_n; i++) {
                if (s->known_listen[i].port == lp && s->known_listen[i].proto == lproto) {
                    known = 1;
                    break;
                }
            }
            if (!known) {
                /* Don't let transient ephemeral UDP client sockets exhaust baseline slots */
                if (!suppress_benign_noise && s->known_listen_n < AS_MAX_BASELINE_PORTS) {
                    s->known_listen[s->known_listen_n].port = lp;
                    s->known_listen[s->known_listen_n].proto = lproto;
                    s->known_listen_n++;
                }
                if (s->baseline_done && !suppress_benign_noise)
                    is_new_after_base = 1;
            }
            s->info.listen_ports = (uint32_t)s->known_listen_n;
        }
        platform_mutex_unlock(&g_as_lock);

        if (risky || is_new_after_base) {
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name),
                     risky ? "Suspicious Listener (Agent)" : "New Listening Port (Agent)");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", agent_ip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", agent_ip);
            al.src_port = lp;
            al.dst_port = lp;
            al.score = risky ? 0.90 : 0.65;
            snprintf(al.severity, sizeof(al.severity), "%s", risky ? "HIGH" : "MEDIUM");
            al.confidence = risky ? 94 : 88;
            al.direction = IDS_DIR_LATERAL;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Command and Control");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1571");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
            al.process_pid = (uint32_t)pid;
            snprintf(al.username, sizeof(al.username), "%.31s", user);
            snprintf(al.description, sizeof(al.description),
                     "Host %s opened %s %s:%u via %s (pid=%u user=%s%s%.48s)",
                     host, (lproto == 17) ? "UDP" : "TCP",
                     bind_ip[0] ? bind_ip : "0.0.0.0", lp,
                     proc[0] ? proc : "?", (unsigned)pid, user[0] ? user : "?",
                     exe[0] ? " exe=" : "", exe[0] ? exe : "");
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        }
    } else if (strcmp(type, "dns") == 0) {
        char q[160] = {0}, proc[64] = {0};
        as_json_str(line, "query", q, sizeof(q));
        as_json_str(line, "proc", proc, sizeof(proc));
        if (!q[0]) return;
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        int ti_hit = threat_intel_check_domain(q, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl));
        telemetry_record_dns(agent_ip, "", q, "A", "CACHE", 0, 0, ti_hit, sensor_id, proc);
        if (ti_hit) {
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name), "Threat Intel Domain Match (Agent)");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", agent_ip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "0.0.0.0");
            al.score = 0.95;
            snprintf(al.severity, sizeof(al.severity), "CRITICAL");
            al.confidence = 95;
            al.direction = IDS_DIR_OUTBOUND;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Command and Control");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1071.004");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
            snprintf(al.description, sizeof(al.description),
                     "[%s] %s | DNS=%s (proc=%s)", ti_src, ti_lbl, q, proc[0] ? proc : "?");
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        }
    } else if (strcmp(type, "heartbeat") == 0) {
        double conns = 0, listn = 0;
        char ip[46] = {0}, mac[18] = {0}, hb_host[48] = {0};
        as_json_num(line, "conns", &conns);
        as_json_num(line, "listeners", &listn);
        as_json_str(line, "ip", ip, sizeof(ip));
        as_json_str(line, "mac", mac, sizeof(mac));
        as_json_str(line, "host", hb_host, sizeof(hb_host));
        char cur_host[48] = {0}, cur_os[16] = {0}, cur_ip[46] = {0}, cur_mac[18] = {0};
        int identity_changed = 0;
        platform_mutex_lock(&g_as_lock);
        if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) {
            AgentHostInfo *ai = &g_as_agents[slot_idx].info;
            ai->active_conns = (uint32_t)conns;
            if (listn > 0) ai->listen_ports = (uint32_t)listn;
            if (ip[0] && strcmp(ai->ip, ip) != 0) {
                snprintf(ai->ip, sizeof(ai->ip), "%.45s", ip);
                identity_changed = 1;
            }
            if (mac[0] && strcasecmp(ai->mac, mac) != 0) {
                snprintf(ai->mac, sizeof(ai->mac), "%.17s", mac);
                identity_changed = 1;
            }
            if (hb_host[0] && strcmp(ai->hostname, hb_host) != 0) {
                snprintf(ai->hostname, sizeof(ai->hostname), "%.47s", hb_host);
                identity_changed = 1;
            }
            snprintf(cur_host, sizeof(cur_host), "%s", ai->hostname);
            snprintf(cur_os, sizeof(cur_os), "%s", ai->os);
            snprintf(cur_ip, sizeof(cur_ip), "%s", ai->ip);
            snprintf(cur_mac, sizeof(cur_mac), "%s", ai->mac);
            if (++g_as_agents[slot_idx].baseline_ticks >= 3)
                g_as_agents[slot_idx].baseline_done = 1;
        }
        platform_mutex_unlock(&g_as_lock);
        if (identity_changed)
            as_persist_agent_device(cur_host, cur_os, cur_ip, cur_mac);
    }
}

static void *as_client_thread(void *arg) {
    AgentConnArg *ca = (AgentConnArg *)arg;
    int fd = ca->fd;
    char peer_ip[46];
    snprintf(peer_ip, sizeof(peer_ip), "%s", ca->peer_ip);
    free(ca);

    struct timeval tv = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    void *ssl_ptr = NULL;
#ifdef HAVE_OPENSSL
    SSL *ssl = SSL_new(g_as_ssl_ctx);
    if (!ssl) { close(fd); return NULL; }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }
    ssl_ptr = ssl;

    /* Challenge-Response HMAC-SHA256 Auth */
    unsigned char rbytes[16];
    RAND_bytes(rbytes, sizeof(rbytes));
    static const char hx[] = "0123456789abcdef";
    char nonce[33];
    for (int i = 0; i < 16; i++) {
        nonce[i * 2]     = hx[rbytes[i] >> 4];
        nonce[i * 2 + 1] = hx[rbytes[i] & 0x0F];
    }
    nonce[32] = '\0';

    char ch_msg[192];
    snprintf(ch_msg, sizeof(ch_msg),
             "{\"type\":\"challenge\",\"nonce\":\"%s\",\"auth_required\":1}\n", nonce);
    if (as_send_all(fd, ssl_ptr, ch_msg) != 0) goto cleanup;

    char auth_line[1024] = {0};
    if (as_readline(fd, ssl_ptr, auth_line, sizeof(auth_line), &g_as_run) <= 0) goto cleanup;

    char got_hmac[96] = {0}, host[48] = {0}, os[16] = {0}, ip[46] = {0}, mac[18] = {0};
    as_json_str(auth_line, "hmac", got_hmac, sizeof(got_hmac));
    as_json_str(auth_line, "host", host, sizeof(host));
    as_json_str(auth_line, "os", os, sizeof(os));
    as_json_str(auth_line, "ip", ip, sizeof(ip));
    as_json_str(auth_line, "mac", mac, sizeof(mac));

    unsigned char exp[32];
    unsigned int elen = 0;
    HMAC(EVP_sha256(), g_as_token, (int)strlen(g_as_token),
         (const unsigned char *)nonce, strlen(nonce), exp, &elen);
    char exp_hex[65];
    for (unsigned int i = 0; i < elen && i < 32; i++) {
        exp_hex[i * 2]     = hx[exp[i] >> 4];
        exp_hex[i * 2 + 1] = hx[exp[i] & 0x0F];
    }
    exp_hex[64] = '\0';

    if (strlen(got_hmac) != 64 || CRYPTO_memcmp(got_hmac, exp_hex, 64) != 0) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"invalid_token\"}\n");
        goto cleanup;
    }

    int slot = -1;
    platform_mutex_lock(&g_as_lock);
    slot = as_find_or_alloc_agent_locked(host, os, ip, mac, peer_ip);
    platform_mutex_unlock(&g_as_lock);
    as_persist_agent_device(host, os, ip[0] ? ip : peer_ip, mac);

    if (as_send_all(fd, ssl_ptr, "{\"type\":\"auth_ok\",\"server\":\"ashwire\"}\n") != 0)
        goto disconnect;

    char line[2048];
    while (g_as_run) {
        int r = as_readline(fd, ssl_ptr, line, sizeof(line), &g_as_run);
        if (r == -2) continue; /* timeout/idle */
        if (r < 0) break;
        if (r > 0) as_handle_event(slot, line);
    }

disconnect:
    if (slot >= 0) {
        platform_mutex_lock(&g_as_lock);
        g_as_agents[slot].info.connected = 0;
        platform_mutex_unlock(&g_as_lock);
    }
cleanup:
    if (ssl_ptr) {
        SSL_shutdown((SSL *)ssl_ptr);
        SSL_free((SSL *)ssl_ptr);
    }
#else
    (void)ssl_ptr;
#endif
    close(fd);
    return NULL;
}

static void *as_accept_thread(void *arg) {
    (void)arg;
    while (g_as_run && g_as_fd >= 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(g_as_fd, &rfds);
        struct timeval tv = {0, 200000};
        if (select(g_as_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in sa;
        socklen_t slen = sizeof(sa);
        int cfd = accept(g_as_fd, (struct sockaddr *)&sa, &slen);
        if (cfd < 0) continue;
        AgentConnArg *ca = (AgentConnArg *)calloc(1, sizeof(AgentConnArg));
        if (!ca) { close(cfd); continue; }
        ca->fd = cfd;
        inet_ntop(AF_INET, &sa.sin_addr, ca->peer_ip, sizeof(ca->peer_ip));
        platform_thread_t cth;
        if (platform_thread_create(&cth, as_client_thread, ca) == 0) {
            pthread_detach(cth);
        } else {
            free(ca);
            close(cfd);
        }
    }
    return NULL;
}

#ifdef HAVE_OPENSSL
static int as_init_tls_ctx(void) {
    if (g_as_ssl_ctx) { SSL_CTX_free(g_as_ssl_ctx); g_as_ssl_ctx = NULL; }
    g_as_ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!g_as_ssl_ctx || SSL_CTX_set_min_proto_version(g_as_ssl_ctx, TLS1_2_VERSION) != 1)
        return -1;

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL;
    int rc = -1;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0)
        goto done;
    x509 = X509_new();
    if (!x509) goto done;
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), (long)time(NULL));
    X509_gmtime_adj(X509_get_notBefore(x509), -60);
    X509_gmtime_adj(X509_get_notAfter(x509), 365L * 24L * 3600L);
    X509_set_pubkey(x509, pkey);
    X509_NAME *name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)"ashwire-agent-server", -1, -1, 0);
    X509_set_issuer_name(x509, name);
    if (X509_sign(x509, pkey, EVP_sha256()) == 0) goto done;
    if (SSL_CTX_use_certificate(g_as_ssl_ctx, x509) != 1 ||
        SSL_CTX_use_PrivateKey(g_as_ssl_ctx, pkey) != 1 ||
        SSL_CTX_check_private_key(g_as_ssl_ctx) != 1)
        goto done;

    unsigned char md[32];
    unsigned int mdlen = 0;
    if (X509_digest(x509, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            g_as_cert_fp[i * 2]     = hx[md[i] >> 4];
            g_as_cert_fp[i * 2 + 1] = hx[md[i] & 0x0F];
        }
        g_as_cert_fp[64] = '\0';
    }
    rc = 0;
done:
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    if (kctx) EVP_PKEY_CTX_free(kctx);
    return rc;
}
#endif

static void as_load_or_persist_token(void) {
    const char *env_tok = getenv("ASHWIRE_AGENT_TOKEN");
    if (env_tok && env_tok[0]) {
        snprintf(g_as_token, sizeof(g_as_token), "%.127s", env_tok);
        return;
    }
    char cfg_dir[448] = "", path[512] = "";
    if (ash_config_dir(cfg_dir, sizeof(cfg_dir)) == 0) {
        snprintf(path, sizeof(path), "%s/agent_token", cfg_dir);
        FILE *f = fopen(path, "r");
        if (f) {
            char buf[128] = {0};
            if (fgets(buf, sizeof(buf), f)) {
                size_t n = strlen(buf);
                while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
                    buf[--n] = '\0';
                if (n >= 16) {
                    snprintf(g_as_token, sizeof(g_as_token), "%.127s", buf);
                    fclose(f);
                    return;
                }
            }
            fclose(f);
        }
        ash_ensure_dir(cfg_dir, 0700);
    }
#ifdef HAVE_OPENSSL
    unsigned char tb[16];
    RAND_bytes(tb, sizeof(tb));
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        g_as_token[i * 2]     = hx[tb[i] >> 4];
        g_as_token[i * 2 + 1] = hx[tb[i] & 0x0F];
    }
    g_as_token[32] = '\0';
#else
    snprintf(g_as_token, sizeof(g_as_token), "ashwire-local-token");
#endif
    if (path[0]) {
        FILE *f = fopen(path, "w");
        if (f) {
            fprintf(f, "%s\n", g_as_token);
            fclose(f);
            chmod(path, 0600);
        }
    }
}

void agent_server_init(void) {
    signal(SIGPIPE, SIG_IGN);
    as_lock_ensure();
    platform_mutex_lock(&g_as_lock);
    memset(g_as_agents, 0, sizeof(g_as_agents));
    g_as_events = 0;
    g_as_alerts = 0;
    if (!g_as_token[0]) as_load_or_persist_token();
    platform_mutex_unlock(&g_as_lock);
}

int agent_server_start(const char *bind_ip, int port, const char *token) {
    agent_server_stop();
    as_lock_ensure();
    signal(SIGPIPE, SIG_IGN);

#ifndef HAVE_OPENSSL
    (void)bind_ip; (void)port; (void)token;
    return -1;
#else
    if (port <= 0 || port > 65535) port = 9444;
    if (token && token[0]) {
        snprintf(g_as_token, sizeof(g_as_token), "%.127s", token);
    } else if (!g_as_token[0]) {
        agent_server_init();
    }

    if (as_init_tls_ctx() != 0) {
        platform_mutex_lock(&g_as_lock);
        snprintf(g_as_status, sizeof(g_as_status), "TLS certificate generation failed");
        platform_mutex_unlock(&g_as_lock);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (bind_ip && bind_ip[0] && strcmp(bind_ip, "0.0.0.0") != 0)
        inet_pton(AF_INET, bind_ip, &sa.sin_addr);
    else
        sa.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        platform_mutex_lock(&g_as_lock);
        snprintf(g_as_status, sizeof(g_as_status), "Failed to bind TCP :%d", port);
        platform_mutex_unlock(&g_as_lock);
        return -1;
    }

    platform_mutex_lock(&g_as_lock);
    g_as_fd = fd;
    g_as_port = port;
    g_as_run = 1;
    snprintf(g_as_status, sizeof(g_as_status),
             "Listening TLS 1.3 :%d (HMAC-SHA256 · Zero-Spoof Auto-Watch)", port);
    if (platform_thread_create(&g_as_thr, as_accept_thread, NULL) == 0)
        g_as_thr_live = 1;
    platform_mutex_unlock(&g_as_lock);
    if (!bind_ip || !bind_ip[0] || (strcmp(bind_ip, "127.0.0.1") != 0 && strcmp(bind_ip, "::1") != 0))
        as_fw_open_port(port);
    return 0;
#endif
}

void agent_server_stop(void) {
    g_as_run = 0;
    as_fw_close_port();
    if (g_as_fd >= 0) { shutdown(g_as_fd, SHUT_RDWR); close(g_as_fd); g_as_fd = -1; }
    if (g_as_thr_live) {
        platform_thread_join(g_as_thr);
        g_as_thr_live = 0;
    }
#ifdef HAVE_OPENSSL
    if (g_as_ssl_ctx) { SSL_CTX_free(g_as_ssl_ctx); g_as_ssl_ctx = NULL; }
#endif
    if (g_as_lock_init) {
        platform_mutex_lock(&g_as_lock);
        for (int i = 0; i < AGENT_MAX_HOSTS; i++) g_as_agents[i].info.connected = 0;
        snprintf(g_as_status, sizeof(g_as_status), "Stopped");
        platform_mutex_unlock(&g_as_lock);
    }
}

void agent_server_cleanup(void) {
    agent_server_stop();
}

int agent_server_has_host(const char *ip) {
    if (!ip || !ip[0] || !g_as_lock_init) return 0;
    int found = 0;
    time_t now = time(NULL);
    platform_mutex_lock(&g_as_lock);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        const AgentHostInfo *a = &g_as_agents[i].info;
        if (!a->active) continue;
        if ((a->connected || (now - a->last_seen) <= 120) &&
            (strcmp(a->ip, ip) == 0 || strcmp(a->peer_ip, ip) == 0)) {
            found = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_as_lock);
    return found;
}

int agent_server_get_host_ips(char out[][46], int max) {
    if (!out || max <= 0 || !g_as_lock_init) return 0;
    int n = 0;
    time_t now = time(NULL);
    platform_mutex_lock(&g_as_lock);
    for (int i = 0; i < AGENT_MAX_HOSTS && n < max; i++) {
        const AgentHostInfo *a = &g_as_agents[i].info;
        if (!a->active) continue;
        if (!(a->connected || (now - a->last_seen) <= 120)) continue;
        const char *ip = a->ip[0] ? a->ip : a->peer_ip;
        if (ip[0] && strcmp(ip, "127.0.0.1") != 0 && strcmp(ip, "::1") != 0)
            snprintf(out[n++], 46, "%.45s", ip);
    }
    platform_mutex_unlock(&g_as_lock);
    return n;
}

int agent_server_get_agents(AgentHostInfo *out, int max) {
    if (!out || max <= 0 || !g_as_lock_init) return 0;
    int n = 0;
    platform_mutex_lock(&g_as_lock);
    for (int i = 0; i < AGENT_MAX_HOSTS && n < max; i++) {
        if (!g_as_agents[i].info.active) continue;
        out[n++] = g_as_agents[i].info;
    }
    platform_mutex_unlock(&g_as_lock);
    return n;
}

void agent_server_get_stats(AgentServerStats *out) {
    if (!out) return;
    as_lock_ensure();
    memset(out, 0, sizeof(*out));
    platform_mutex_lock(&g_as_lock);
    out->running = g_as_run ? 1 : 0;
    out->port = g_as_port;
    out->events_rx = g_as_events;
    out->alerts_raised = g_as_alerts;
    snprintf(out->token, sizeof(out->token), "%s", g_as_token);
    snprintf(out->cert_fp, sizeof(out->cert_fp), "%s", g_as_cert_fp);
    snprintf(out->status, sizeof(out->status), "%s", g_as_status);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        if (!g_as_agents[i].info.active) continue;
        out->total_agents++;
        if (g_as_agents[i].info.connected) out->connected_agents++;
    }
    platform_mutex_unlock(&g_as_lock);
}
