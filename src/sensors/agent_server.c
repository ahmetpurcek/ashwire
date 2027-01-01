/*
 * agent_server.c — Multi-Endpoint TLS 1.3 + HMAC-SHA256 Server for ashwire-agent
 */
#include "device_addr.h"
#include "slot_index.h"
#include "agent_server.h"
#include "sensor_ca.h"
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
#include <poll.h>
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
#define AS_DUP_PROBE_MS 2500   /* below the 4 s the agent waits for an answer */

typedef struct {
    uint16_t port;
    uint8_t  proto;
} AgentListenKey;

typedef struct {
    AgentHostInfo  info;
    char           key[65];        /* proves agent_id; empty when a client certificate does */
    int            active_fd;
    AgentListenKey known_listen[AS_MAX_BASELINE_PORTS];
    int            known_listen_n;
    int            baseline_ticks;
    int            baseline_done;
    int            interval_ms;
    int            same_name;      /* another agent has this host name too */
    int            quiet_told;     /* the current silence was reported; survives a restart */
    int            awake;          /* checks in which the machine itself was still sending */
    uint32_t       sent_then;
    uint64_t       events_then, alerts_then;
    double         quiet_since, alert_at;
} AgentSlot;

typedef struct {
    int  fd;
    char peer_ip[46];
} AgentConnArg;

static platform_mutex_t  g_as_lock;
static int               g_as_lock_init = 0;
static _Atomic int       g_as_run = 0;
static _Atomic int       g_as_fd = -1;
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
static int               g_as_registry_dirty = 0;   /* only times and labels: written with the next check */
static char              g_as_here[2 * AGENT_MAX_HOSTS][46];   /* addresses of the agents that report now */
static SlotIndex         g_as_here_ix;
static time_t            g_as_here_at = 0;          /* 0 = to be built again */
static AgentExecEvent    g_as_execs[AGENT_MAX_EXEC_EVENTS];
static int               g_as_exec_count = 0;
static char              g_as_ca_fp[65] = "";

#ifdef HAVE_OPENSSL
static SSL_CTX          *g_as_ssl_ctx = NULL;
#endif
static pthread_mutex_t   g_as_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t    g_as_conn_cv = PTHREAD_COND_INITIALIZER;
/* Every agent there is room for, and some to spare for those that come back before their old
 * connection has ended. One thread each. */
#define AS_MAX_CONNS (AGENT_MAX_HOSTS + 256)
static int               g_as_active_conns = 0;
/* Strangers can open connections too: only so many may be before their sign-in at a time. The
 * others wait in the queue of the socket, which is no loss for an agent. */
#define AS_MAX_UNPROVEN 512
static int               g_as_unproven = 0;
static uint64_t          g_as_refused = 0;          /* turned away because all places were taken */
static int               g_as_conn_fds[AS_MAX_CONNS];
static int               g_as_conn_fd_n = 0;

static void as_conn_register(int fd) {
    pthread_mutex_lock(&g_as_conn_mu);
    g_as_active_conns++;
    g_as_unproven++;
    if (g_as_conn_fd_n < (int)(sizeof(g_as_conn_fds) / sizeof(g_as_conn_fds[0])))
        g_as_conn_fds[g_as_conn_fd_n++] = fd;
    pthread_mutex_unlock(&g_as_conn_mu);
}

/* The connection has signed in, or has ended without doing so. Once per connection. */
static void as_conn_proven(int *proven) {
    if (*proven) return;
    *proven = 1;
    pthread_mutex_lock(&g_as_conn_mu);
    if (g_as_unproven > 0) g_as_unproven--;
    pthread_mutex_unlock(&g_as_conn_mu);
}

static void as_conn_unregister(int fd) {
    pthread_mutex_lock(&g_as_conn_mu);
    for (int i = 0; i < g_as_conn_fd_n; i++) {
        if (g_as_conn_fds[i] == fd) {
            g_as_conn_fds[i] = g_as_conn_fds[--g_as_conn_fd_n];
            break;
        }
    }
    if (g_as_active_conns > 0) g_as_active_conns--;
    if (g_as_active_conns == 0) pthread_cond_broadcast(&g_as_conn_cv);
    pthread_mutex_unlock(&g_as_conn_mu);
}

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

static const char *as_find_nft(void) {
    static const char *cands[] = { "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft" };
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++)
        if (access(cands[i], X_OK) == 0) return cands[i];
    return NULL;
}

static void as_fw_open_port(int port) {
    if (port <= 0 || port > 65535 || geteuid() != 0) return;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    const char *nft = as_find_nft();
    if (nft) {
        const char *mk_tbl[] = { nft, "add", "table", "inet", "ashwire_ports", NULL };
        const char *mk_chn[] = { nft, "add", "chain", "inet", "ashwire_ports", "input",
                                 "{", "type", "filter", "hook", "input", "priority", "-10", ";", "}", NULL };
        const char *add_rl[] = { nft, "add", "rule", "inet", "ashwire_ports", "input",
                                 "tcp", "dport", pstr, "accept", "comment", "\"ashwire-agent\"", NULL };
        if (as_fw_run_quiet(mk_tbl) == 0 && as_fw_run_quiet(mk_chn) == 0 && as_fw_run_quiet(add_rl) == 0) {
            g_as_fw_port = port;
            return;
        }
    }
    const char *ipt = as_find_iptables();
    if (!ipt) return;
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
    const char *nft = as_find_nft();
    if (nft) {
        const char *fl[] = { nft, "delete", "table", "inet", "ashwire_ports", NULL };
        as_fw_run_quiet(fl);
    }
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

typedef struct {
    char   buf[4096];
    size_t pos;
    size_t len;
} AsLineBuf;

static int as_readline_buf(int fd, void *ssl_ptr, AsLineBuf *lb, char *out, size_t outsz, _Atomic int *run) {
    size_t olen = 0;
    int idle = 0;
    while (*run) {
        while (lb->pos < lb->len) {
            char ch = lb->buf[lb->pos++];
            if (ch == '\n') { out[olen] = '\0'; return (int)olen; }
            if (ch != '\r' && olen + 1 < outsz) out[olen++] = ch;
        }
        lb->pos = 0;
        lb->len = 0;
        ssize_t n;
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            n = SSL_read((SSL *)ssl_ptr, lb->buf, (int)sizeof(lb->buf));
            if (n <= 0) {
                int err = SSL_get_error((SSL *)ssl_ptr, (int)n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    if (++idle > 200) return -2;
                    platform_sleep_ms(20);
                    continue;
                }
                if (olen > 0) { out[olen] = '\0'; return (int)olen; }
                return -1;
            }
        } else
#else
        (void)ssl_ptr;
#endif
        {
            n = recv(fd, lb->buf, sizeof(lb->buf), 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                if (++idle > 200) return -2;
                platform_sleep_ms(20);
                continue;
            }
            if (n <= 0) {
                if (olen > 0) { out[olen] = '\0'; return (int)olen; }
                return -1;
            }
        }
        idle = 0;
        lb->len = (size_t)n;
    }
    out[olen] = '\0';
    return (int)olen;
}

static int as_readline(int fd, void *ssl_ptr, char *out, size_t outsz, _Atomic int *run) {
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

static int as_in_list(const char *s, const char *const *list) {
    for (; *list; list++) if (strcasecmp(s, *list) == 0) return 1;
    return 0;
}

/* Installers and updaters unpack themselves into the temp directory and run
 * from there, so the place alone proves nothing.
 * 0 = elsewhere, 1 = ordinary temp directory, 2 = with a second sign of an attack */
static int as_temp_level(const char *exe, const char *proc, const char *pproc) {
    static const char *const k_system[] = {
        "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe",
        "explorer.exe", "taskhostw.exe", "spoolsv.exe", "conhost.exe", "dllhost.exe", "runtimebroker.exe",
        "sshd", "systemd", "cron", "crond", "launchd", NULL
    };
    static const char *const k_openers[] = {      /* documents and scripts, not software deployment */
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe", "acrobat.exe",
        "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
        "nginx", "apache2", "httpd", "php-fpm", "php", "w3wp.exe", "sqlservr.exe", "mysqld", "postgres", NULL
    };
    static const char *const k_docs[] = {
        ".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".jpg.", ".png.", ".txt.", ".zip.", NULL
    };
    if (!exe || !exe[0]) return 0;
    if (strstr(exe, "/dev/shm/") || strcasestr(exe, "\\users\\public\\")) return 2;
    if (!strstr(exe, "/tmp/") && !strcasestr(exe, "\\temp\\")) return 0;
    const char *base = exe;
    for (const char *p = exe; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    if (base[0] == '.' || as_in_list(base, k_system) || (proc && as_in_list(proc, k_system)) ||
        (pproc && as_in_list(pproc, k_openers))) return 2;
    size_t n = strlen(base);
    if (n > 4 && (!strcasecmp(base + n - 4, ".exe") || !strcasecmp(base + n - 4, ".scr") || !strcasecmp(base + n - 4, ".com")))
        for (int i = 0; k_docs[i]; i++) {
            size_t dl = strlen(k_docs[i]);
            if (n >= dl + 3 && strncasecmp(base + n - 3 - dl, k_docs[i], dl) == 0) return 2;   /* invoice.pdf.exe */
        }
    return 1;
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

static int as_is_suspicious_cmdline(const char *cmdline) {
    if (!cmdline || !cmdline[0]) return 0;
    static const char *const k_bad_args[] = {
        "-encodedcommand", " -enc ", " -e ", "downloadstring", "invoke-expression",
        "iex(", "iex ", "/dev/tcp/", "bash -i", "sh -i", "nc -e", "ncat -e",
        "curl ", "wget ", "base64 -d", "chmod +x /tmp", "python -c", "python3 -c",
        "perl -e", "powershell -w hidden", "certutil -urlcache", "bitsadmin /transfer",
        NULL
    };
    for (int i = 0; k_bad_args[i]; i++) {
        if (strcasestr(cmdline, k_bad_args[i])) {
            /* Only flag curl/wget when piped to shell or downloading to /tmp */
            if (strcasecmp(k_bad_args[i], "curl ") == 0 || strcasecmp(k_bad_args[i], "wget ") == 0) {
                if (!strstr(cmdline, "|") && !strstr(cmdline, "/tmp/") && !strstr(cmdline, "/dev/shm/"))
                    continue;
            }
            return 1;
        }
    }
    return 0;
}

static int as_is_suspicious_parent_child(const char *pproc, const char *proc) {
    if (!pproc || !pproc[0] || !proc || !proc[0]) return 0;
    static const char *const k_servers[] = {
        "nginx", "apache2", "httpd", "php-fpm", "php", "mysqld", "postgres",
        "java", "node", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
        "w3wp.exe", "sqlservr.exe", NULL
    };
    static const char *const k_shells[] = {
        "sh", "bash", "dash", "zsh", "cmd", "cmd.exe", "powershell",
        "powershell.exe", "pwsh", "nc", "ncat", "python", "python3", NULL
    };
    int pmatch = 0, cmatch = 0;
    for (int i = 0; k_servers[i]; i++)
        if (strcasecmp(pproc, k_servers[i]) == 0) { pmatch = 1; break; }
    if (!pmatch) return 0;
    for (int i = 0; k_shells[i]; i++)
        if (strcasecmp(proc, k_shells[i]) == 0) { cmatch = 1; break; }
    return cmatch;
}

static void as_record_exec_locked(const AgentExecEvent *ev) {
    if (g_as_exec_count < AGENT_MAX_EXEC_EVENTS) {
        g_as_execs[g_as_exec_count++] = *ev;
    } else {
        memmove(&g_as_execs[0], &g_as_execs[1],
                sizeof(AgentExecEvent) * (AGENT_MAX_EXEC_EVENTS - 1));
        g_as_execs[AGENT_MAX_EXEC_EVENTS - 1] = *ev;
    }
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

/* ---- identity registry: <config>/agents.tsv, holds keys, mode 0600 ---- */

static int as_registry_path(char *out, size_t sz) {
    char dir[448] = "";
    if (ash_config_dir(dir, sizeof(dir)) != 0) return -1;
    ash_ensure_dir(dir, 0700);
    snprintf(out, sz, "%s/agents.tsv", dir);
    return 0;
}

static void as_registry_save_locked(void) {
    char path[512], tmp[520];
    if (as_registry_path(path, sizeof(path)) != 0) return;
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!f) { if (fd >= 0) close(fd); return; }
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        const AgentHostInfo *a = &g_as_agents[i].info;
        if (!a->active) continue;
        fprintf(f, "%s\t%s\t%lld\t%lld\t%s\t%s\t%s\t%s\t%d\n", a->agent_id, g_as_agents[i].key,
                (long long)a->first_seen, (long long)a->last_seen, a->os, a->ip, a->mac, a->hostname,
                g_as_agents[i].quiet_told);
    }
    int bad = ferror(f);
    if (fclose(f) != 0 || bad || rename(tmp, path) != 0) remove(tmp);
    else g_as_registry_dirty = 0;
}

static void as_registry_load_locked(void) {
    char path[512], line[512];
    if (as_registry_path(path, sizeof(path)) != 0) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    for (int n = 0; n < AGENT_MAX_HOSTS && fgets(line, sizeof(line), f);) {
        line[strcspn(line, "\r\n")] = '\0';
        char *rest = line, *v[9] = {0};
        int k = 0;
        while (k < 9 && (v[k] = strsep(&rest, "\t"))) k++;
        if (k < 8 || !v[0][0]) continue;
        AgentSlot *s = &g_as_agents[n++];
        s->info.active = 1;
        s->info.first_seen = (time_t)atoll(v[2]);
        s->info.last_seen = (time_t)atoll(v[3]);
        s->quiet_told = k > 8 && v[8][0] == '1';
        snprintf(s->info.agent_id, sizeof(s->info.agent_id), "%s", v[0]);
        snprintf(s->key, sizeof(s->key), "%s", v[1]);
        snprintf(s->info.os, sizeof(s->info.os), "%s", v[4]);
        snprintf(s->info.ip, sizeof(s->info.ip), "%s", v[5]);
        snprintf(s->info.mac, sizeof(s->info.mac), "%s", v[6]);
        snprintf(s->info.hostname, sizeof(s->info.hostname), "%s", v[7]);
    }
    fclose(f);
}

static int as_find_agent_locked(const char *id) {
    for (int i = 0; i < AGENT_MAX_HOSTS; i++)
        if (g_as_agents[i].info.active && strcmp(g_as_agents[i].info.agent_id, id) == 0) return i;
    return -1;
}

static void as_mark_same_name_locked(const char *host) {
    int n = 0;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
            AgentSlot *s = &g_as_agents[i];
            if (!s->info.active || strcmp(s->info.hostname, host) != 0) continue;
            if (pass) s->same_name = n > 1;
            else n++;
        }
}

static void as_set_name_locked(AgentSlot *s, const char *host) {
    char old[48];
    snprintf(old, sizeof(old), "%s", s->info.hostname);
    if (strcmp(old, host) == 0) return;
    snprintf(s->info.hostname, sizeof(s->info.hostname), "%.47s", host);
    if (old[0]) as_mark_same_name_locked(old);
    as_mark_same_name_locked(s->info.hostname);
}

/* A free slot, or the one that has been offline the longest. -1: all connected. */
static int as_alloc_agent_locked(const char *id, const char *key) {
    int pick = -1;
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        const AgentHostInfo *a = &g_as_agents[i].info;
        if (!a->active) { pick = i; break; }
        if (!a->connected && g_as_agents[i].active_fd < 0 &&
            (pick < 0 || a->last_seen < g_as_agents[pick].info.last_seen)) pick = i;
    }
    if (pick < 0) return -1;
    AgentSlot *s = &g_as_agents[pick];
    char old[48];
    snprintf(old, sizeof(old), "%s", s->info.hostname);
    memset(s, 0, sizeof(*s));
    if (old[0]) as_mark_same_name_locked(old);
    s->active_fd = -1;
    s->info.active = 1;
    s->info.first_seen = s->info.last_seen = time(NULL);
    snprintf(s->info.agent_id, sizeof(s->info.agent_id), "%s", id);
    snprintf(s->key, sizeof(s->key), "%s", key);
    return pick;
}

/* An agent may name any address it likes, so the one its connection comes from
 * counts. Only on loopback (agent on this machine, tunnel) is there nothing to
 * compare with. */
static void as_set_address_locked(AgentHostInfo *a, const char *claimed) {
    if (claimed && claimed[0]) snprintf(a->reported_ip, sizeof(a->reported_ip), "%.45s", claimed);
    const char *ip = as_is_loopback_ip(a->peer_ip) && a->reported_ip[0] ? a->reported_ip : a->peer_ip;
    snprintf(a->ip, sizeof(a->ip), "%s", ip);
    g_as_here_at = 0;
}

/* Labels come from the network and end up in a tab separated file. */
static void as_clean_label(char *s) {
    for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = '_';
}

/* The MAC on the wire if the agent is on our segment. Otherwise its claim, and
 * then it must not rewrite a device we already know. */
static void as_persist_verified(const char *hostname, const char *os, const char *ip,
                                const char *peer_ip, const char *claimed_mac) {
    char mac[18] = "";
    if (as_is_loopback_ip(peer_ip) || platform_get_mac_for_ip(peer_ip, NULL, mac, sizeof(mac)) != 0) {
        if (!as_is_loopback_ip(peer_ip) && storage_is_ready() && claimed_mac[0] &&
            storage_get_device_first_seen(claimed_mac) > 0) return;
        snprintf(mac, sizeof(mac), "%s", claimed_mac);
    }
    as_persist_agent_device(hostname, os, ip, mac);
}

#ifdef HAVE_OPENSSL
static int as_hmac_ok(const char *key, const char *msg, const char *got_hex) {
    static const char hx[] = "0123456789abcdef";
    unsigned char md[32];
    unsigned int n = 0;
    char hex[64];
    if (!HMAC(EVP_sha256(), key, (int)strlen(key), (const unsigned char *)msg, strlen(msg), md, &n) || n != 32)
        return 0;
    for (int i = 0; i < 32; i++) { hex[i * 2] = hx[md[i] >> 4]; hex[i * 2 + 1] = hx[md[i] & 0x0F]; }
    return strlen(got_hex) == 64 && CRYPTO_memcmp(got_hex, hex, 64) == 0;
}

static int as_is_hex(const char *s, size_t len) {
    return strlen(s) == len && strspn(s, "0123456789abcdef") == len;
}

static void as_alert_identity_mismatch(const char *peer_ip, const char *host, const char *owner) {
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    snprintf(al.sig_name, sizeof(al.sig_name), "Agent Identity Mismatch");
    snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", peer_ip);
    snprintf(al.dst_ip, sizeof(al.dst_ip), "0.0.0.0");
    al.score = 0.65;
    snprintf(al.severity, sizeof(al.severity), "MEDIUM");
    al.confidence = 80;
    al.direction = IDS_DIR_LATERAL;
    snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Defense Evasion");
    snprintf(al.mitre_id, sizeof(al.mitre_id), "T1036");
    snprintf(al.sensor_id, sizeof(al.sensor_id), "local");
    snprintf(al.description, sizeof(al.description),
             "\"%.30s\" used the agent identity of \"%.30s\" without its key; refused", host, owner);
    ids_ingest_remote_alert(&al);
    platform_mutex_lock(&g_as_lock);
    g_as_alerts++;
    platform_mutex_unlock(&g_as_lock);
}

/* Is the identity in use by another machine right now? A cloned machine keeps
 * sending; a connection that was cut stays silent, apart from what was still on
 * its way, so two events some time apart are needed. Silent ones are closed. */
static int as_identity_in_use(int slot) {
    platform_mutex_lock(&g_as_lock);
    AgentSlot *s = &g_as_agents[slot];
    int old_fd = s->active_fd;
    uint64_t seen = s->info.events_rx;
    int probe_ms = s->interval_ms > 0 ? (s->interval_ms * 5) / 2 : AS_DUP_PROBE_MS;
    if (probe_ms < AS_DUP_PROBE_MS) probe_ms = AS_DUP_PROBE_MS;
    if (probe_ms > 15000) probe_ms = 15000;
    int first = -1;
    platform_mutex_unlock(&g_as_lock);
    for (int w = 0; old_fd >= 0 && w < probe_ms && g_as_run; w += 50) {
        platform_sleep_ms(50);
        platform_mutex_lock(&g_as_lock);
        int gone = s->active_fd != old_fd, moved = s->info.events_rx != seen;
        seen = s->info.events_rx;
        platform_mutex_unlock(&g_as_lock);
        if (gone) break;
        if (moved && first < 0) first = w;
        else if (moved && w - first >= 400) return 1;
    }
    platform_mutex_lock(&g_as_lock);
    if (s->active_fd >= 0) shutdown(s->active_fd, SHUT_RDWR);
    platform_mutex_unlock(&g_as_lock);
    return 0;
}
#endif

static void as_handle_event(int slot_idx, const char *line) {
    char type[32] = {0};
    if (!as_json_str(line, "type", type, sizeof(type))) return;

    char host[48] = {0}, agent_ip[46] = {0}, tag[8] = {0};
    platform_mutex_lock(&g_as_lock);
    if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) {
        g_as_agents[slot_idx].info.last_seen = time(NULL);
        g_as_agents[slot_idx].info.events_rx++;
        snprintf(host, sizeof(host), "%s", g_as_agents[slot_idx].info.hostname);
        snprintf(agent_ip, sizeof(agent_ip), "%s", g_as_agents[slot_idx].info.ip);
        if (g_as_agents[slot_idx].same_name)
            snprintf(tag, sizeof(tag), "#%.4s", g_as_agents[slot_idx].info.agent_id);
    }
    g_as_events++;
    platform_mutex_unlock(&g_as_lock);

    char sensor_id[32];
    snprintf(sensor_id, sizeof(sensor_id), "agent:%.*s%s", tag[0] ? 19 : 24, host[0] ? host : "host", tag);

    if (strcmp(type, "conn") == 0) {
        char sip[46] = {0}, dip[46] = {0}, proc[64] = {0}, user[32] = {0}, exe[160] = {0}, state[16] = "ESTAB";
        char cmdline[256] = {0}, pproc[64] = {0}, sha256[65] = {0};
        double sp = 0, dp = 0, pr = 6, pid = 0, ppid = 0, bytes = 0, tx_b = 0, rx_b = 0, tx_p = 0, rx_p = 0;
        as_json_str(line, "src", sip, sizeof(sip));
        as_json_str(line, "dst", dip, sizeof(dip));
        as_json_str(line, "proc", proc, sizeof(proc));
        as_json_str(line, "pproc", pproc, sizeof(pproc));
        as_json_str(line, "user", user, sizeof(user));
        as_json_str(line, "exe", exe, sizeof(exe));
        as_json_str(line, "cmdline", cmdline, sizeof(cmdline));
        as_json_str(line, "sha256", sha256, sizeof(sha256));
        as_json_str(line, "state", state, sizeof(state));
        as_json_num(line, "sport", &sp);
        as_json_num(line, "dport", &dp);
        as_json_num(line, "proto", &pr);
        as_json_num(line, "pid", &pid);
        as_json_num(line, "ppid", &ppid);
        as_json_num(line, "bytes", &bytes);
        as_json_num(line, "tx_bytes", &tx_b);
        as_json_num(line, "rx_bytes", &rx_b);
        as_json_num(line, "tx_pkts", &tx_p);
        as_json_num(line, "rx_pkts", &rx_p);
        /* An agent speaks for its own host only, whatever source it reports. */
        if (agent_ip[0] && !(as_is_loopback_ip(sip) && as_is_loopback_ip(dip)))
            snprintf(sip, sizeof(sip), "%s", agent_ip);
        if (!dip[0]) return;
        char dev[46];
        devaddr_device(sip, dev);
        memcpy(sip, dev, sizeof(dev));
        devaddr_device(dip, dev);
        memcpy(dip, dev, sizeof(dev));

        if (tx_b < 0) tx_b = 0;
        if (rx_b < 0) rx_b = 0;
        if (tx_p < 0) tx_p = 0;
        if (rx_p < 0) rx_p = 0;
        if (bytes < 0) bytes = 0;
        uint64_t total_b = (tx_b > 0 || rx_b > 0) ? (uint64_t)(tx_b + rx_b)
                                                   : (uint64_t)(bytes > 0 ? bytes : 256);
        uint64_t total_p = (tx_p > 0 || rx_p > 0) ? (uint64_t)(tx_p + rx_p) : 1;
        if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS && (tx_b > 0 || rx_b > 0)) {
            platform_mutex_lock(&g_as_lock);
            g_as_agents[slot_idx].info.tx_bytes += (uint64_t)tx_b;
            g_as_agents[slot_idx].info.rx_bytes += (uint64_t)rx_b;
            platform_mutex_unlock(&g_as_lock);
        }

        uint8_t dir = ids_classify_direction_str(sip, dip);
        int ti_hit = 0;
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        if (threat_intel_check_ip(htonl(devaddr_parse(dip)), ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
            ti_hit = 1;

        telemetry_record_flow(sip, (uint16_t)sp, dip, (uint16_t)dp, (uint8_t)pr, dir,
                              total_p, total_b,
                              sensor_id, proc, (uint32_t)pid, user, state, ti_hit);
        ids_ingest_remote_flow(sensor_id, sip, dip, (uint16_t)sp, (uint16_t)dp,
                               (uint8_t)pr, total_p, total_b);
        if (dir == IDS_DIR_OUTBOUND && tx_b > 0 &&
            ids_observe_upload(sensor_id, sip, dip, (uint16_t)sp, (uint16_t)dp, (uint64_t)tx_b)) {
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        }
        behavior_observe_flow(sip, dip, (uint16_t)dp, (uint8_t)pr, dir,
                              (tx_b > 0) ? (uint64_t)tx_b : total_b, proc, NULL);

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
                     "[%s] %s | proc=%s (pid=%u ppid=%u user=%s%s%.12s)",
                     ti_src, ti_lbl, proc[0] ? proc : "?", (unsigned)pid, (unsigned)ppid,
                     user[0] ? user : "?", sha256[0] ? " sha256=" : "", sha256[0] ? sha256 : "");
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        } else if (dir == IDS_DIR_OUTBOUND &&
                   (as_is_suspicious_proc(proc, exe) || as_is_suspicious_cmdline(cmdline))) {
            /* An installer that fetches its files over the web is listed, not escalated. */
            int plain = as_temp_level(exe, proc, pproc) == 1 && !as_is_suspicious_proc(proc, NULL) &&
                        !as_is_suspicious_cmdline(cmdline) && ((int)dp == 443 || (int)dp == 80);
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name), "%s",
                     plain ? "Temp Program Contacted Internet" : "Suspicious Process Outbound");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", sip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dip);
            al.src_port = (uint16_t)sp;
            al.dst_port = (uint16_t)dp;
            al.score = plain ? 0.25 : 0.85;
            snprintf(al.severity, sizeof(al.severity), "%s", plain ? "LOW" : "HIGH");
            al.confidence = plain ? 40 : 88;
            al.direction = dir;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Execution");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1059");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
            al.process_pid = (uint32_t)pid;
            snprintf(al.username, sizeof(al.username), "%.31s", user);
            snprintf(al.description, sizeof(al.description),
                     "%s: %s (pid=%u parent=%s/%u%s%.40s)",
                     plain ? "Runs from a temp folder, as installers do" : "LOLBin/suspicious outbound",
                     proc[0] ? proc : "?", (unsigned)pid, pproc[0] ? pproc : "?", (unsigned)ppid,
                     cmdline[0] ? " cmd=" : "", cmdline[0] ? cmdline : "");
            ids_ingest_remote_alert(&al);
            platform_mutex_lock(&g_as_lock);
            g_as_alerts++;
            if (slot_idx >= 0) g_as_agents[slot_idx].info.alerts_raised++;
            platform_mutex_unlock(&g_as_lock);
        }
    } else if (strcmp(type, "exec") == 0) {
        AgentExecEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.ts = time(NULL);
        snprintf(ev.hostname, sizeof(ev.hostname), "%.47s", host);
        snprintf(ev.agent_ip, sizeof(ev.agent_ip), "%.45s", agent_ip);
        double pid = 0, ppid = 0;
        as_json_num(line, "pid", &pid);
        as_json_num(line, "ppid", &ppid);
        ev.pid  = (uint32_t)pid;
        ev.ppid = (uint32_t)ppid;
        as_json_str(line, "proc", ev.proc, sizeof(ev.proc));
        as_json_str(line, "pproc", ev.pproc, sizeof(ev.pproc));
        as_json_str(line, "user", ev.user, sizeof(ev.user));
        as_json_str(line, "exe", ev.exe, sizeof(ev.exe));
        as_json_str(line, "cmdline", ev.cmdline, sizeof(ev.cmdline));
        as_json_str(line, "sha256", ev.sha256, sizeof(ev.sha256));

        int bad_cmd = as_is_suspicious_cmdline(ev.cmdline);
        int bad_tree = as_is_suspicious_parent_child(ev.pproc, ev.proc);
        int bad_tmp = as_temp_level(ev.exe, ev.proc, ev.pproc) == 2;
        ev.suspicious = (bad_cmd || bad_tree || bad_tmp) ? 1 : 0;

        platform_mutex_lock(&g_as_lock);
        as_record_exec_locked(&ev);
        platform_mutex_unlock(&g_as_lock);

        if (ev.suspicious) {
            IdsGuiAlert al;
            memset(&al, 0, sizeof(al));
            snprintf(al.sig_name, sizeof(al.sig_name),
                     bad_tree ? "Suspicious Process Tree (Web/Office Shell)"
                              : "Suspicious Process Execution (Agent)");
            snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", agent_ip);
            snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", agent_ip);
            al.score = (bad_tree || bad_cmd) ? 0.92 : 0.82;
            snprintf(al.severity, sizeof(al.severity), "%s", (bad_tree || bad_cmd) ? "CRITICAL" : "HIGH");
            al.confidence = 92;
            al.direction = IDS_DIR_LATERAL;
            snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Execution");
            snprintf(al.mitre_id, sizeof(al.mitre_id), "T1059");
            snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
            snprintf(al.process_name, sizeof(al.process_name), "%.63s", ev.proc);
            al.process_pid = ev.pid;
            snprintf(al.username, sizeof(al.username), "%.31s", ev.user);
            snprintf(al.description, sizeof(al.description),
                     "%s(%u)->%s(%u) cmd=%.48s%s%.12s",
                     ev.pproc[0] ? ev.pproc : "?", (unsigned)ev.ppid,
                     ev.proc[0] ? ev.proc : "?", (unsigned)ev.pid,
                     ev.cmdline[0] ? ev.cmdline : ev.exe,
                     ev.sha256[0] ? " sha256=" : "", ev.sha256[0] ? ev.sha256 : "");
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
        double conns = 0, listn = 0, iv_ms = 0;
        char ip[46] = {0}, mac[18] = {0}, hb_host[48] = {0}, tmode[32] = {0};
        as_json_num(line, "conns", &conns);
        as_json_num(line, "listeners", &listn);
        as_json_num(line, "interval_ms", &iv_ms);
        as_json_str(line, "ip", ip, sizeof(ip));
        as_json_str(line, "mac", mac, sizeof(mac));
        as_json_str(line, "host", hb_host, sizeof(hb_host));
        as_json_str(line, "mode", tmode, sizeof(tmode));
        as_clean_label(mac);
        as_clean_label(ip);
        as_clean_label(hb_host);
        char cur_peer[46] = {0};
        char cur_host[48] = {0}, cur_os[16] = {0}, cur_ip[46] = {0}, cur_mac[18] = {0};
        int identity_changed = 0;
        platform_mutex_lock(&g_as_lock);
        if (slot_idx >= 0 && slot_idx < AGENT_MAX_HOSTS) {
            AgentHostInfo *ai = &g_as_agents[slot_idx].info;
            ai->active_conns = (uint32_t)conns;
            if (iv_ms >= 200.0 && iv_ms <= 60000.0) g_as_agents[slot_idx].interval_ms = (int)iv_ms;
            if (listn > 0) ai->listen_ports = (uint32_t)listn;
            if (tmode[0]) snprintf(ai->telemetry_mode, sizeof(ai->telemetry_mode), "%.31s", tmode);
            if (ip[0] && strcmp(ai->reported_ip, ip) != 0) {
                as_set_address_locked(ai, ip);
                identity_changed = 1;
            }
            if (mac[0] && strcasecmp(ai->mac, mac) != 0) {
                snprintf(ai->mac, sizeof(ai->mac), "%.17s", mac);
                identity_changed = 1;
            }
            if (hb_host[0] && strcmp(ai->hostname, hb_host) != 0) {
                as_set_name_locked(&g_as_agents[slot_idx], hb_host);
                identity_changed = 1;
            }
            snprintf(cur_host, sizeof(cur_host), "%s", ai->hostname);
            snprintf(cur_os, sizeof(cur_os), "%s", ai->os);
            snprintf(cur_ip, sizeof(cur_ip), "%s", ai->ip);
            snprintf(cur_mac, sizeof(cur_mac), "%s", ai->mac);
            snprintf(cur_peer, sizeof(cur_peer), "%s", ai->peer_ip);
            if (identity_changed) as_registry_save_locked();
            if (++g_as_agents[slot_idx].baseline_ticks >= 3)
                g_as_agents[slot_idx].baseline_done = 1;
        }
        platform_mutex_unlock(&g_as_lock);
        if (identity_changed)
            as_persist_verified(cur_host, cur_os, cur_ip, cur_peer, cur_mac);
    }
}

static void *as_client_thread(void *arg) {
    AgentConnArg *ca = (AgentConnArg *)arg;
    int fd = ca->fd, proven = 0;
    char peer_ip[46];
    snprintf(peer_ip, sizeof(peer_ip), "%s", ca->peer_ip);
    free(ca);

    struct timeval tv = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    void *ssl_ptr = NULL;
#ifdef HAVE_OPENSSL
    SSL *ssl = SSL_new(g_as_ssl_ctx);
    if (!ssl) { close(fd); as_conn_proven(&proven); as_conn_unregister(fd); return NULL; }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        as_conn_proven(&proven);
        as_conn_unregister(fd);
        return NULL;
    }
    ssl_ptr = ssl;

    /* Faz 3: Inspect mTLS peer client certificate & enforce CA revocation / mTLS policy */
    int mtls_ok = 0;
    char peer_serial[40] = "", peer_cn[64] = "";
    X509 *peer_cert = SSL_get_peer_certificate(ssl);
    if (peer_cert) {
        long vres = SSL_get_verify_result(ssl);
        ASN1_INTEGER *ai = X509_get_serialNumber(peer_cert);
        BIGNUM *bn = ai ? ASN1_INTEGER_to_BN(ai, NULL) : NULL;
        if (bn) {
            char *shex = BN_bn2hex(bn);
            if (shex) {
                size_t si = 0;
                for (; shex[si] && si + 1 < sizeof(peer_serial); si++)
                    peer_serial[si] = (char)tolower((unsigned char)shex[si]);
                peer_serial[si] = '\0';
                OPENSSL_free(shex);
            }
            BN_free(bn);
        }
        X509_NAME *sn = X509_get_subject_name(peer_cert);
        if (sn) X509_NAME_get_text_by_NID(sn, NID_commonName, peer_cn, (int)sizeof(peer_cn));
        X509_free(peer_cert);

        if (vres != X509_V_OK) {
            as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"invalid_client_cert\"}\n");
            goto cleanup;
        }
        if (peer_serial[0] && sensor_ca_is_revoked(peer_serial)) {
            as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"cert_revoked\"}\n");
            goto cleanup;
        }
        mtls_ok = 1;
    } else if (sensor_ca_get_mtls_required()) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"mtls_required\"}\n");
        goto cleanup;
    }

    /* Challenge-Response HMAC-SHA256 Auth */
    unsigned char rbytes[16];
    if (RAND_bytes(rbytes, sizeof(rbytes)) != 1) goto cleanup;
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

    char agent_id[48] = {0}, proof[96] = {0}, key[96] = {0};
    char got_hmac[96] = {0}, host[48] = {0}, os[16] = {0}, ip[46] = {0}, mac[18] = {0}, tmode[32] = {0};
    as_json_str(auth_line, "hmac", got_hmac, sizeof(got_hmac));
    as_json_str(auth_line, "host", host, sizeof(host));
    as_json_str(auth_line, "os", os, sizeof(os));
    as_json_str(auth_line, "ip", ip, sizeof(ip));
    as_json_str(auth_line, "mac", mac, sizeof(mac));
    as_json_str(auth_line, "mode", tmode, sizeof(tmode));
    as_json_str(auth_line, "agent_id", agent_id, sizeof(agent_id));
    as_json_str(auth_line, "proof", proof, sizeof(proof));
    as_clean_label(host);
    as_clean_label(os);
    as_clean_label(ip);
    as_clean_label(mac);

    /* If valid non-revoked mTLS cert was presented, allow empty HMAC or verify HMAC if provided */
    if ((!mtls_ok || got_hmac[0]) && !as_hmac_ok(g_as_token, nonce, got_hmac)) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"invalid_token\"}\n");
        goto cleanup;
    }

    if (!host[0] && peer_cn[0]) snprintf(host, sizeof(host), "%.47s", peer_cn);

    double auth_iv_ms = 0;
    as_json_num(auth_line, "interval_ms", &auth_iv_ms);

    /* Who is it? When mTLS is active, certificate identity ALWAYS takes precedence
     * over any client-claimed agent_id so a revoked/other cert cannot spoof another slot. */
    int slot = -1, is_new = 0;
    int by_cert = (mtls_ok && peer_serial[0]);
    if (by_cert) {
        snprintf(agent_id, sizeof(agent_id), "cert-%s", peer_serial);
    } else if (!as_is_hex(agent_id, 32)) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"identity_required\"}\n");
        goto cleanup;
    }
    platform_mutex_lock(&g_as_lock);
    slot = as_find_agent_locked(agent_id);
    if (slot >= 0) snprintf(key, sizeof(key), "%s", g_as_agents[slot].key);
    platform_mutex_unlock(&g_as_lock);

    if (!by_cert && slot < 0) {
        char enr[256] = {0};
        if (as_send_all(fd, ssl_ptr, "{\"type\":\"enroll\"}\n") != 0 ||
            as_readline(fd, ssl_ptr, enr, sizeof(enr), &g_as_run) <= 0) goto cleanup;
        as_json_str(enr, "key", key, sizeof(key));
        if (!as_is_hex(key, 64)) goto cleanup;
    }
    if (!by_cert && !as_hmac_ok(key, nonce, proof)) {
        char owner[48] = "";
        platform_mutex_lock(&g_as_lock);
        if (slot >= 0) snprintf(owner, sizeof(owner), "%s", g_as_agents[slot].info.hostname);
        platform_mutex_unlock(&g_as_lock);
        if (slot >= 0) as_alert_identity_mismatch(peer_ip, host, owner);
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"identity_mismatch\"}\n");
        goto cleanup;
    }
    if (slot >= 0 && as_identity_in_use(slot)) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"duplicate_identity\"}\n");
        goto cleanup;
    }

    platform_mutex_lock(&g_as_lock);
    slot = as_find_agent_locked(agent_id);   /* may have changed while unlocked */
    if (slot >= 0 && strcmp(g_as_agents[slot].key, key) != 0) slot = -1;
    else if (slot < 0) {
        slot = as_alloc_agent_locked(agent_id, key);
        is_new = 1;
    }
    if (slot >= 0) {
        AgentSlot *s = &g_as_agents[slot];
        s->active_fd = fd;
        if (auth_iv_ms >= 200.0 && auth_iv_ms <= 60000.0) s->interval_ms = (int)auth_iv_ms;
        s->info.connected = 1;
        s->info.last_seen = time(NULL);
        s->info.mtls_verified = mtls_ok;
        as_set_name_locked(s, host[0] ? host : peer_ip);
        snprintf(s->info.os, sizeof(s->info.os), "%.15s", os[0] ? os : "unknown");
        if (mac[0]) snprintf(s->info.mac, sizeof(s->info.mac), "%.17s", mac);
        snprintf(s->info.peer_ip, sizeof(s->info.peer_ip), "%.45s", peer_ip);
        s->info.reported_ip[0] = '\0';
        as_set_address_locked(&s->info, ip);
        snprintf(ip, sizeof(ip), "%s", s->info.ip);
        snprintf(s->info.cert_serial, sizeof(s->info.cert_serial), "%.39s", peer_serial);
        snprintf(s->info.cert_cn, sizeof(s->info.cert_cn), "%.63s", peer_cn);
        if (tmode[0]) snprintf(s->info.telemetry_mode, sizeof(s->info.telemetry_mode), "%.31s", tmode);
        if (is_new) as_registry_save_locked();      /* its key must survive a crash */
        else g_as_registry_dirty = 1;
    }
    platform_mutex_unlock(&g_as_lock);
    if (slot < 0) {
        as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"server_full\"}\n");
        goto cleanup;
    }
    as_conn_proven(&proven);
    as_persist_verified(host, os, ip, peer_ip, mac);

    char ok_msg[192];
    snprintf(ok_msg, sizeof(ok_msg),
             "{\"type\":\"auth_ok\",\"server\":\"ashwire\",\"mtls\":%d}\n", mtls_ok);
    if (as_send_all(fd, ssl_ptr, ok_msg) != 0)
        goto disconnect;

    char line[8192];
    AsLineBuf lb;
    memset(&lb, 0, sizeof(lb));
    while (g_as_run) {
        if (mtls_ok && peer_serial[0] && sensor_ca_is_revoked(peer_serial)) {
            as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"cert_revoked\"}\n");
            break;
        }
        int r = as_readline_buf(fd, ssl_ptr, &lb, line, sizeof(line), &g_as_run);
        if (r == -2) continue; /* timeout/idle */
        if (r < 0) break;
        if (mtls_ok && peer_serial[0] && sensor_ca_is_revoked(peer_serial)) {
            as_send_all(fd, ssl_ptr, "{\"type\":\"auth_err\",\"reason\":\"cert_revoked\"}\n");
            break;
        }
        if (r > 0) as_handle_event(slot, line);
    }

disconnect:
    if (slot >= 0) {
        platform_mutex_lock(&g_as_lock);
        if (g_as_agents[slot].active_fd == fd) {
            g_as_agents[slot].active_fd = -1;
            g_as_agents[slot].info.connected = 0;
            g_as_registry_dirty = 1;
        }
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
    as_conn_proven(&proven);
    as_conn_unregister(fd);
    return NULL;
}

static void as_sockaddr_to_ip(const struct sockaddr_storage *ss, char *out, size_t out_sz) {
    out[0] = '\0';
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &s4->sin_addr, out, (socklen_t)out_sz);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        char raw[46] = "";
        inet_ntop(AF_INET6, &s6->sin6_addr, raw, sizeof(raw));
        if (strncasecmp(raw, "::ffff:", 7) == 0)
            snprintf(out, out_sz, "%s", raw + 7);
        else
            snprintf(out, out_sz, "%s", raw);
    }
}

static void *as_accept_thread(void *arg) {
    (void)arg;
    while (g_as_run) {
        int lfd = g_as_fd;
        if (lfd < 0) break;
        pthread_mutex_lock(&g_as_conn_mu);
        int wait = g_as_unproven >= AS_MAX_UNPROVEN;
        pthread_mutex_unlock(&g_as_conn_mu);
        if (wait) { platform_sleep_ms(20); continue; }
        struct pollfd pf = {.fd = lfd, .events = POLLIN};      /* select() ends at descriptor 1023 */
        if (poll(&pf, 1, 200) <= 0) continue;
        struct sockaddr_storage sa;
        socklen_t slen = sizeof(sa);
        int cfd = accept(lfd, (struct sockaddr *)&sa, &slen);
        if (cfd < 0) continue;
        pthread_mutex_lock(&g_as_conn_mu);
        int too_many = (g_as_active_conns >= AS_MAX_CONNS);
        if (too_many) g_as_refused++;
        pthread_mutex_unlock(&g_as_conn_mu);
        if (too_many) {
            close(cfd);
            continue;
        }
        AgentConnArg *ca = (AgentConnArg *)calloc(1, sizeof(AgentConnArg));
        if (!ca) { close(cfd); continue; }
        ca->fd = cfd;
        as_sockaddr_to_ip(&sa, ca->peer_ip, sizeof(ca->peer_ip));
        as_conn_register(cfd);
        platform_thread_t cth;
        if (platform_thread_create(&cth, as_client_thread, ca) == 0) {
            pthread_detach(cth);
        } else {
            int proven = 0;
            as_conn_proven(&proven);
            as_conn_unregister(cfd);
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

    /* Faz 3: Load persistent Local CA + CA-signed server cert (never ephemeral!) */
    char ca_p[512] = "", srv_c[512] = "", srv_k[512] = "";
    if (sensor_ca_init() != 0 ||
        sensor_ca_get_paths(ca_p, sizeof(ca_p), srv_c, sizeof(srv_c), srv_k, sizeof(srv_k)) != 0)
        return -1;

    if (SSL_CTX_use_certificate_file(g_as_ssl_ctx, srv_c, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(g_as_ssl_ctx, srv_k, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(g_as_ssl_ctx) != 1 ||
        SSL_CTX_load_verify_locations(g_as_ssl_ctx, ca_p, NULL) != 1)
        return -1;

    /* Always request peer cert if offered so mTLS agents authenticate with CA + revocation check;
     * post-handshake enforcement checks sensor_ca_get_mtls_required() dynamically without restart! */
    SSL_CTX_set_verify(g_as_ssl_ctx, SSL_VERIFY_PEER, NULL);

    SensorCaInfo ci;
    sensor_ca_get_info(&ci);
    snprintf(g_as_cert_fp, sizeof(g_as_cert_fp), "%s", ci.server_fp);
    snprintf(g_as_ca_fp,   sizeof(g_as_ca_fp),   "%s", ci.ca_fp);
    return 0;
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
                if (n > 0) {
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
        FILE *f = ash_fopen_private(path, "w");
        if (f) {
            fprintf(f, "%s\n", g_as_token);
            fclose(f);
        }
    }
}

int agent_server_save_token(void) {
    char dir[448], path[512], tmp[528];
    if (ash_config_dir(dir, sizeof(dir)) != 0) return -1;
    ash_ensure_dir(dir, 0700);
    snprintf(path, sizeof(path), "%s/agent_token", dir);
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    int bad = dprintf(fd, "%s\n", g_as_token) < 0;
    bad |= fsync(fd) != 0;
    bad |= close(fd) != 0;
    if (bad || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

void agent_server_init(void) {
    signal(SIGPIPE, SIG_IGN);
    as_lock_ensure();
    platform_mutex_lock(&g_as_lock);
    memset(g_as_agents, 0, sizeof(g_as_agents));
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) g_as_agents[i].active_fd = -1;
    g_as_here_at = 0;
    as_registry_load_locked();
    for (int i = 0; i < AGENT_MAX_HOSTS && g_as_agents[i].info.active; i++)
        as_mark_same_name_locked(g_as_agents[i].info.hostname);
    g_as_events = 0;
    g_as_alerts = 0;
    if (!g_as_token[0]) as_load_or_persist_token();
    platform_mutex_unlock(&g_as_lock);
}

int agent_server_disconnect_revoked(void) {
    if (!g_as_lock_init) return 0;
    int kicked = 0;
    int fds[AGENT_MAX_HOSTS];
    int nf = 0;
    platform_mutex_lock(&g_as_lock);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        AgentSlot *s = &g_as_agents[i];
        if (!s->info.active || !s->info.connected || !s->info.mtls_verified) continue;
        if (s->info.cert_serial[0] && sensor_ca_is_revoked(s->info.cert_serial)) {
            if (s->active_fd >= 0) fds[nf++] = s->active_fd;
            s->info.connected = 0;
            kicked++;
        }
    }
    platform_mutex_unlock(&g_as_lock);
    for (int i = 0; i < nf; i++) shutdown(fds[i], SHUT_RDWR);
    return kicked;
}

int agent_server_forget(const char *agent_id) {
    if (!agent_id || !agent_id[0] || !g_as_lock_init) return -1;
    platform_mutex_lock(&g_as_lock);
    int i = as_find_agent_locked(agent_id);
    int rc = i < 0 ? -1 : (g_as_agents[i].info.connected || g_as_agents[i].active_fd >= 0) ? -2 : 0;
    if (rc == 0) {
        char old[48];
        snprintf(old, sizeof(old), "%s", g_as_agents[i].info.hostname);
        memset(&g_as_agents[i], 0, sizeof(g_as_agents[i]));
        g_as_agents[i].active_fd = -1;
        g_as_here_at = 0;
        as_mark_same_name_locked(old);
        as_registry_save_locked();
    }
    platform_mutex_unlock(&g_as_lock);
    return rc;
}

/* ---- agents that stop reporting ---- */

#define AS_QUIET_SEC 300.0    /* longer than an update or a restart of the machine */
#define AS_CHECK_SEC 30.0
#define AS_AWAKE_MIN 2        /* checks in which the machine was still sending */
#define AS_QUIET_ONE 5        /* more at once: one common cause, one alert */

typedef struct { char ip[46], host[48]; int minutes, after_alert; } AgentQuiet;

static void as_alert_quiet(const AgentQuiet *q, int n) {
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    int many = n > 1, grave = many || q->after_alert;
    snprintf(al.sig_name, sizeof(al.sig_name), many ? "Agent Stopped Reporting (Many)" : "Agent Stopped Reporting");
    snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", q->ip);
    snprintf(al.dst_ip, sizeof(al.dst_ip), "0.0.0.0");
    al.score = grave ? 0.75 : 0.55;
    snprintf(al.severity, sizeof(al.severity), "%s", grave ? "HIGH" : "MEDIUM");
    al.confidence = grave ? 75 : 65;
    al.direction = IDS_DIR_LATERAL;
    snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "Defense Evasion");
    snprintf(al.mitre_id, sizeof(al.mitre_id), "T1562.001");
    snprintf(al.sensor_id, sizeof(al.sensor_id), "local");
    if (many)
        snprintf(al.description, sizeof(al.description),
                 "%d agents went quiet at once, machines are up (%.16s, %.16s ...): network, token or firewall change?",
                 n, q[0].host, q[1].host);
    else
        snprintf(al.description, sizeof(al.description),
                 "%.30s is up, but its agent is quiet for %d min%s: stopped, removed or blocked?",
                 q->host, q->minutes, q->after_alert ? ", soon after an alert" : "");
    ids_ingest_remote_alert(&al);
}

static int as_is_this_machine(const AgentHostInfo *a, const ScanResults *scan) {
    return as_is_loopback_ip(a->ip) || (scan->local_ip[0] && strcmp(a->ip, scan->local_ip) == 0);
}

/* The agent's own machine at the address we know: not another one that got it from DHCP. */
static int as_machine_there(const AgentHostInfo *a, const ScanResults *scan) {
    if (as_is_this_machine(a, scan)) return 1;
    for (int i = 0; i < scan->device_count; i++)
        if (strcmp(scan->devices[i].ip, a->ip) == 0)
            return !a->mac[0] || !scan->devices[i].mac[0] || strcasecmp(scan->devices[i].mac, a->mac) == 0;
    return 0;
}

void agent_server_check_silent(const ScanResults *scan, double now) {
    static double last;
    static AgentQuiet due[AGENT_MAX_HOSTS];
    if (!scan || !g_as_lock_init || !g_as_run) { last = 0.0; return; }
    if (last != 0.0 && now - last < AS_CHECK_SEC) return;
    int fresh = last == 0.0, n = 0, save = g_as_registry_dirty;
    last = now;
    platform_mutex_lock(&g_as_lock);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        AgentSlot *s = &g_as_agents[i];
        AgentHostInfo *a = &s->info;
        if (!a->active) continue;
        uint32_t sent = ids_host_sent_count(a->ip);
        if (a->alerts_raised != s->alerts_then) s->alert_at = now;
        s->alerts_then = a->alerts_raised;
        if (fresh || s->quiet_since == 0.0 || a->events_rx != s->events_then) {
            if (a->events_rx != s->events_then && s->quiet_told) { s->quiet_told = 0; save = 1; }
            s->events_then = a->events_rx;
            s->quiet_since = now;
            s->sent_then = sent;
            s->awake = 0;
            continue;
        }
        if (sent > s->sent_then || as_is_this_machine(a, scan)) s->awake++;
        s->sent_then = sent;
        if (now - s->quiet_since < AS_QUIET_SEC) {
            if (now - s->quiet_since < AS_QUIET_SEC / 2) s->awake = 0;   /* it may still have been shutting down */
            continue;
        }
        if (s->active_fd >= 0) shutdown(s->active_fd, SHUT_RDWR);        /* a dead connection is not "online" */
        if (s->quiet_told || s->awake < AS_AWAKE_MIN || !as_machine_there(a, scan)) continue;
        int replaced = 0;                                                /* reinstalled: a new identity, same machine */
        for (int k = 0; k < AGENT_MAX_HOSTS && !replaced; k++) {
            const AgentHostInfo *o = &g_as_agents[k].info;
            replaced = k != i && o->active && strcmp(o->ip, a->ip) == 0 &&
                       (o->connected || o->last_seen > a->last_seen || (o->last_seen == a->last_seen && k > i));
        }
        if (replaced) continue;
        s->quiet_told = save = 1;
        AgentQuiet *q = &due[n++];
        snprintf(q->ip, sizeof(q->ip), "%s", a->ip);
        snprintf(q->host, sizeof(q->host), "%s", a->hostname);
        q->minutes = (int)((now - s->quiet_since) / 60.0);
        q->after_alert = s->alert_at != 0.0 && s->quiet_since - s->alert_at < 3600.0;
        a->alerts_raised++;
        s->alerts_then++;
        g_as_alerts++;
    }
    if (save) as_registry_save_locked();
    platform_mutex_unlock(&g_as_lock);
    if (n > AS_QUIET_ONE) as_alert_quiet(due, n);
    else for (int i = 0; i < n; i++) as_alert_quiet(&due[i], 1);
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

    int fd = -1;
    int want_any = (!bind_ip || !bind_ip[0] || strcmp(bind_ip, "0.0.0.0") == 0 || strcmp(bind_ip, "::") == 0);
    int want_v6  = (bind_ip && strchr(bind_ip, ':') != NULL);
    if (want_any || want_v6) {
        fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd >= 0) {
            int one = 1, zero = 0;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (want_any) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
            struct sockaddr_in6 sa6;
            memset(&sa6, 0, sizeof(sa6));
            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons((uint16_t)port);
            if (want_any) sa6.sin6_addr = in6addr_any;
            else inet_pton(AF_INET6, bind_ip, &sa6.sin6_addr);
            if (bind(fd, (struct sockaddr *)&sa6, sizeof(sa6)) != 0 || listen(fd, 512) != 0) {
                close(fd);
                fd = -1;
            }
        }
    }
    if (fd < 0 && !want_v6) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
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
            if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 512) != 0) {
                close(fd);
                fd = -1;
            }
        }
    }
    if (fd < 0) {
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
    int lfd = g_as_fd;
    if (lfd >= 0) shutdown(lfd, SHUT_RDWR);
    if (g_as_thr_live) {
        platform_thread_join(g_as_thr);
        g_as_thr_live = 0;
    }
    lfd = g_as_fd;
    if (lfd >= 0) { close(lfd); g_as_fd = -1; }
    /* Shut down all active client sockets and wait for client workers to exit
     * before freeing g_as_ssl_ctx (prevents UAF on SSL_CTX during shutdown). */
    pthread_mutex_lock(&g_as_conn_mu);
    for (int i = 0; i < g_as_conn_fd_n; i++) {
        if (g_as_conn_fds[i] >= 0) shutdown(g_as_conn_fds[i], SHUT_RDWR);
    }
    while (g_as_active_conns > 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        pthread_cond_timedwait(&g_as_conn_cv, &g_as_conn_mu, &ts);
        for (int i = 0; i < g_as_conn_fd_n; i++) {
            if (g_as_conn_fds[i] >= 0) shutdown(g_as_conn_fds[i], SHUT_RDWR);
        }
    }
    pthread_mutex_unlock(&g_as_conn_mu);
#ifdef HAVE_OPENSSL
    if (g_as_ssl_ctx) { SSL_CTX_free(g_as_ssl_ctx); g_as_ssl_ctx = NULL; }
#endif
    if (g_as_lock_init) {
        platform_mutex_lock(&g_as_lock);
        for (int i = 0; i < AGENT_MAX_HOSTS; i++) g_as_agents[i].info.connected = 0;
        if (g_as_registry_dirty) as_registry_save_locked();
        g_as_here_at = 0;
        snprintf(g_as_status, sizeof(g_as_status), "Stopped");
        platform_mutex_unlock(&g_as_lock);
    }
}

void agent_server_cleanup(void) {
    agent_server_stop();
}

static void as_here_refresh_locked(void) {
    time_t now = time(NULL);
    if (now == g_as_here_at || slotidx_init(&g_as_here_ix, 2 * AGENT_MAX_HOSTS) != 0) return;
    g_as_here_at = now;
    slotidx_clear(&g_as_here_ix);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        const AgentHostInfo *a = &g_as_agents[i].info;
        if (!a->active || !(a->connected || now - a->last_seen <= 120)) continue;
        for (int side = 0; side < 2; side++) {
            const char *ip = side ? a->peer_ip : a->ip;
            if (ip[0]) snprintf(g_as_here[slotidx_take(&g_as_here_ix, slotidx_hash_str(ip))], sizeof(g_as_here[0]), "%s", ip);
        }
    }
}

int agent_server_has_host(const char *ip) {
    if (!ip || !ip[0] || !g_as_lock_init) return 0;
    platform_mutex_lock(&g_as_lock);
    as_here_refresh_locked();
    int i = slotidx_first(&g_as_here_ix, slotidx_hash_str(ip));
    while (i >= 0 && strcmp(g_as_here[i], ip) != 0) i = slotidx_next(&g_as_here_ix, i);
    platform_mutex_unlock(&g_as_lock);
    return i >= 0;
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

int agent_server_get_exec_events(AgentExecEvent *out, int max) {
    if (!out || max <= 0 || !g_as_lock_init) return 0;
    platform_mutex_lock(&g_as_lock);
    int n = (g_as_exec_count < max) ? g_as_exec_count : max;
    /* Newest first */
    for (int i = 0; i < n; i++)
        out[i] = g_as_execs[g_as_exec_count - 1 - i];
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
    out->mtls_required = sensor_ca_get_mtls_required();
    out->events_rx = g_as_events;
    pthread_mutex_lock(&g_as_conn_mu);
    out->refused = g_as_refused;
    pthread_mutex_unlock(&g_as_conn_mu);
    out->alerts_raised = g_as_alerts;
    snprintf(out->token, sizeof(out->token), "%s", g_as_token);
    snprintf(out->cert_fp, sizeof(out->cert_fp), "%s", g_as_cert_fp);
    snprintf(out->ca_fp, sizeof(out->ca_fp), "%s", g_as_ca_fp);
    snprintf(out->status, sizeof(out->status), "%s", g_as_status);
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        if (!g_as_agents[i].info.active) continue;
        out->total_agents++;
        if (g_as_agents[i].info.connected) {
            out->connected_agents++;
            if (g_as_agents[i].info.mtls_verified) out->mtls_agents++;
        }
    }
    platform_mutex_unlock(&g_as_lock);
}
