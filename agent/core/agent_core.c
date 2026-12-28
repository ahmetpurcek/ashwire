/*
 * agent_core.c — Shared TLS 1.3 + HMAC-SHA256 Telemetry Worker & Config Store
 */
#include "agent_core.h"

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
typedef HANDLE           ag_thread_t;
typedef CRITICAL_SECTION ag_mutex_t;
static void ag_mutex_init(ag_mutex_t *m)    { InitializeCriticalSection(m); }
static void ag_mutex_lock(ag_mutex_t *m)    { EnterCriticalSection(m); }
static void ag_mutex_unlock(ag_mutex_t *m)  { LeaveCriticalSection(m); }
static void ag_mutex_destroy(ag_mutex_t *m) { DeleteCriticalSection(m); }
#else
#include <pthread.h>
typedef pthread_t       ag_thread_t;
typedef pthread_mutex_t ag_mutex_t;
static void ag_mutex_init(ag_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static void ag_mutex_lock(ag_mutex_t *m)    { pthread_mutex_lock(m); }
static void ag_mutex_unlock(ag_mutex_t *m)  { pthread_mutex_unlock(m); }
static void ag_mutex_destroy(ag_mutex_t *m) { pthread_mutex_destroy(m); }
#endif

static ag_mutex_t   g_lock;
static int          g_lock_init = 0;
static ag_thread_t  g_worker;
static int          g_worker_live = 0;
static volatile int g_stop_req = 0;
static AgentConfig  g_active_cfg;
static AgentStatus  g_status;
static volatile int g_cli_sig_stop = 0;

static void on_cli_sig(int s) { (void)s; g_cli_sig_stop = 1; g_stop_req = 1; }

static void lock_ensure(void) {
    if (!g_lock_init) {
        ag_mutex_init(&g_lock);
        g_lock_init = 1;
    }
}

static void json_esc(const char *src, char *dst, size_t dst_sz) {
    size_t o = 0;
    if (!src) { dst[0] = '\0'; return; }
    for (; *src && o + 2 < dst_sz; src++) {
        unsigned char c = (unsigned char)*src;
        if (c == '"' || c == '\\') { dst[o++] = '\\'; dst[o++] = (char)c; }
        else if (c < 0x20) { dst[o++] = ' '; }
        else dst[o++] = (char)c;
    }
    dst[o] = '\0';
}

static int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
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

static const AgentConn *find_prev_conn(const AgentConn *list, int n, const AgentConn *c) {
    for (int i = 0; i < n; i++) {
        if (list[i].proto == c->proto && list[i].is_listen == c->is_listen &&
            list[i].src_port == c->src_port && list[i].dst_port == c->dst_port &&
            list[i].pid == c->pid &&
            strcmp(list[i].dst_ip, c->dst_ip) == 0)
            return &list[i];
    }
    return NULL;
}

static int conn_in_list(const AgentConn *list, int n, const AgentConn *c) {
    return find_prev_conn(list, n, c) != NULL;
}

static int dns_in_list(const AgentDnsItem *list, int n, const char *q) {
    for (int i = 0; i < n; i++)
        if (strcmp(list[i].query, q) == 0) return 1;
    return 0;
}

static void trim_line(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
}

static void parse_server_host_port(const char *server, char *host, size_t hsz,
                                   char *port, size_t psz) {
    snprintf(port, psz, "9444");
    const char *colon = strrchr(server, ':');
    if (colon && colon > server) {
        size_t hl = (size_t)(colon - server);
        if (hl >= hsz) hl = hsz - 1;
        memcpy(host, server, hl);
        host[hl] = '\0';
        if (colon[1]) snprintf(port, psz, "%s", colon + 1);
    } else {
        snprintf(host, hsz, "%s", server);
    }
}

static void status_set(AgentConnState st, const char *msg) {
    lock_ensure();
    ag_mutex_lock(&g_lock);
    g_status.state = st;
    if (msg) snprintf(g_status.message, sizeof(g_status.message), "%.159s", msg);
    if (st == AGENT_STATE_CONNECTED && g_status.connected_since == 0)
        g_status.connected_since = time(NULL);
    else if (st != AGENT_STATE_CONNECTED)
        g_status.connected_since = 0;
    ag_mutex_unlock(&g_lock);
}

void agent_config_refresh_identity(AgentConfig *cfg) {
    if (!cfg) return;
    if (!cfg->host_override || !cfg->hostname[0])
        agent_get_hostname(cfg->hostname, sizeof(cfg->hostname));
    if (!cfg->ip_override || !cfg->ip[0])
        agent_get_primary_ip(cfg->ip, sizeof(cfg->ip));
    if (!cfg->mac_override || !cfg->mac[0])
        agent_get_primary_mac(cfg->mac, sizeof(cfg->mac));
}

void agent_config_defaults(AgentConfig *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->interval_ms = 1000;
    cfg->auto_connect = 0;
    agent_config_refresh_identity(cfg);
}

int agent_config_load(AgentConfig *cfg) {
    if (!cfg) return -1;
    agent_config_defaults(cfg);
    char path[512];
    if (agent_config_path(path, sizeof(path)) != 0) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        trim_line(line);
        if (!line[0] || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = line, *v = eq + 1;
        trim_line(k);
        trim_line(v);
        if (strcmp(k, "server") == 0)
            snprintf(cfg->server, sizeof(cfg->server), "%.191s", v);
        else if (strcmp(k, "token") == 0)
            snprintf(cfg->token, sizeof(cfg->token), "%.127s", v);
        else if (strcmp(k, "pin") == 0)
            snprintf(cfg->pin, sizeof(cfg->pin), "%.95s", v);
        else if (strcmp(k, "client_cert") == 0)
            snprintf(cfg->client_cert, sizeof(cfg->client_cert), "%.255s", v);
        else if (strcmp(k, "client_key") == 0)
            snprintf(cfg->client_key, sizeof(cfg->client_key), "%.255s", v);
        else if (strcmp(k, "ca_cert") == 0)
            snprintf(cfg->ca_cert, sizeof(cfg->ca_cert), "%.255s", v);
        else if (strcmp(k, "interval_ms") == 0) {
            int iv = atoi(v);
            if (iv >= 200 && iv <= 60000) cfg->interval_ms = iv;
        } else if (strcmp(k, "auto_connect") == 0) {
            cfg->auto_connect = (atoi(v) != 0) ? 1 : 0;
        }
    }
    fclose(f);
    agent_config_refresh_identity(cfg);
    return (cfg->server[0] && (cfg->token[0] || (cfg->client_cert[0] && cfg->client_key[0]))) ? 0 : -1;
}

int agent_config_save(const AgentConfig *cfg) {
    if (!cfg) return -1;
    char path[512];
    if (agent_config_path(path, sizeof(path)) != 0) return -1;
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "# Ashwire Endpoint Agent Configuration\n");
    fprintf(f, "server=%s\n", cfg->server);
    if (cfg->token[0]) fprintf(f, "token=%s\n", cfg->token);
    if (cfg->pin[0]) fprintf(f, "pin=%s\n", cfg->pin);
    if (cfg->client_cert[0]) fprintf(f, "client_cert=%s\n", cfg->client_cert);
    if (cfg->client_key[0])  fprintf(f, "client_key=%s\n", cfg->client_key);
    if (cfg->ca_cert[0])     fprintf(f, "ca_cert=%s\n", cfg->ca_cert);
    fprintf(f, "interval_ms=%d\n", cfg->interval_ms >= 200 ? cfg->interval_ms : 1000);
    fprintf(f, "auto_connect=%d\n", cfg->auto_connect ? 1 : 0);
    fclose(f);
#ifndef _WIN32
    chmod(path, 0600);
#endif
    return 0;
}

/* ---------- Agent identity ----------
 * The shared token says "one of ours", this key says which one. It is created on
 * first start and stored next to agent.conf. The server gets it once, at enrolment;
 * afterwards the agent only proves that it has it. */
#ifndef _WIN32
int agent_random_bytes(unsigned char *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}
#endif

typedef struct { char id[33]; char key[65]; } AgentIdentity;

static int identity_path(char *out, size_t sz) {
    if (agent_config_path(out, sz) != 0) return -1;
    size_t n = strlen(out);
    if (n < 5) return -1;
    memcpy(out + n - 5, ".id", 4);           /* agent.conf -> agent.id */
    return 0;
}

static int identity_create(AgentIdentity *me) {
    unsigned char rnd[48];
    if (agent_random_bytes(rnd, sizeof(rnd)) != 0) return -1;
    for (int i = 0; i < 48; i++)
        snprintf((i < 16 ? me->id + i * 2 : me->key + (i - 16) * 2), 3, "%02x", rnd[i]);
    char path[512];
    if (identity_path(path, sizeof(path)) != 0) return 0;
    remove(path);
#ifndef _WIN32
    mode_t old = umask(077);
#endif
    FILE *f = fopen(path, "w");
#ifndef _WIN32
    umask(old);
#endif
    if (!f) {
        fprintf(stderr, "[AGENT] Cannot store identity in %s, the server will list a new agent after a restart\n", path);
        return 0;
    }
    fprintf(f, "%s %s\n", me->id, me->key);
    fclose(f);
    return 0;
}

static int identity_load(AgentIdentity *me) {
    char path[512];
    FILE *f = identity_path(path, sizeof(path)) == 0 ? fopen(path, "r") : NULL;
    int ok = f && fscanf(f, "%32[0-9a-f] %64[0-9a-f]", me->id, me->key) == 2 &&
             strlen(me->id) == 32 && strlen(me->key) == 64;
    if (f) fclose(f);
    return ok ? 0 : identity_create(me);
}

/* ---------- Local Store-and-Forward Disk Ring Buffer (Offline Resilience) ---------- */
#define AGENT_SPOOL_MAX_BYTES (2 * 1024 * 1024)

static void agent_spool_append(const char *line) {
    if (!line || !line[0]) return;
    char spath[512];
    if (agent_spool_path(spath, sizeof(spath)) != 0) return;
    struct stat st;
    if (stat(spath, &st) == 0 && st.st_size >= AGENT_SPOOL_MAX_BYTES) {
        /* Keep newest half when ring hits 2 MB cap */
        FILE *rf = fopen(spath, "r");
        if (rf) {
            fseek(rf, st.st_size / 2, SEEK_SET);
            char discard[2048];
            if (fgets(discard, sizeof(discard), rf)) { /* align to newline */ }
            char tmp[544];
            snprintf(tmp, sizeof(tmp), "%s.trim", spath);
            FILE *wf = fopen(tmp, "w");
            if (wf) {
                char buf[4096];
                size_t nr;
                while ((nr = fread(buf, 1, sizeof(buf), rf)) > 0) fwrite(buf, 1, nr, wf);
                fclose(wf);
#ifndef _WIN32
                chmod(tmp, 0600);
#endif
                rename(tmp, spath);
            }
            fclose(rf);
        }
    }
    FILE *f = fopen(spath, "a");
    if (!f) return;
    fputs(line, f);
    fclose(f);
#ifndef _WIN32
    chmod(spath, 0600);
#endif
}

static int agent_spool_drain(AgentTlsConn *conn, uint64_t *sent_out) {
    char spath[512];
    if (agent_spool_path(spath, sizeof(spath)) != 0) return 0;
    FILE *f = fopen(spath, "r");
    if (!f) return 0;
    char line[2048];
    int ok = 0;
    int any_sent = 0;
    FILE *rem = NULL;
    char rpath[544] = "";
    while (fgets(line, sizeof(line), f)) {
        if (!line[0] || line[0] == '\n') continue;
        if (ok == 0) {
            if (agent_tls_send_all(conn, line, strlen(line)) != 0) {
                ok = -1;
                if (any_sent) {
                    snprintf(rpath, sizeof(rpath), "%s.rem", spath);
                    rem = fopen(rpath, "w");
                    if (rem) fputs(line, rem);
                } else {
                    break;
                }
            } else {
                any_sent = 1;
                if (sent_out) (*sent_out)++;
            }
        } else if (rem) {
            fputs(line, rem);
        }
    }
    fclose(f);
    if (rem) {
        fclose(rem);
#ifndef _WIN32
        chmod(rpath, 0600);
#endif
        rename(rpath, spath);
    } else if (ok == 0) {
        remove(spath);
    }
    return ok;
}

static void agent_spool_offline_snapshot(AgentConn *prev_conns, int *prev_n,
                                         AgentConn *cur_conns, AgentExecItem *cur_execs) {
    int en = agent_collect_execs(cur_execs, AGENT_MAX_EXECS);
    for (int i = 0; i < en; i++) {
        char pe[128], ppe[128], ue[64], ee[384], ce[512], msg[1536];
        json_esc(cur_execs[i].proc, pe, sizeof(pe));
        json_esc(cur_execs[i].pproc, ppe, sizeof(ppe));
        json_esc(cur_execs[i].user, ue, sizeof(ue));
        json_esc(cur_execs[i].exe, ee, sizeof(ee));
        json_esc(cur_execs[i].cmdline, ce, sizeof(ce));
        snprintf(msg, sizeof(msg),
                 "{\"type\":\"exec\",\"pid\":%u,\"ppid\":%u,\"proc\":\"%s\",\"pproc\":\"%s\","
                 "\"user\":\"%s\",\"exe\":\"%s\",\"cmdline\":\"%s\",\"sha256\":\"%s\"}\n",
                 (unsigned)cur_execs[i].pid, (unsigned)cur_execs[i].ppid,
                 pe, ppe, ue, ee, ce, cur_execs[i].sha256);
        agent_spool_append(msg);
    }

    int cn = agent_collect_conns(cur_conns, AGENT_MAX_CONNS);
    for (int i = 0; i < cn; i++) {
        if (prev_conns && prev_n && conn_in_list(prev_conns, *prev_n, &cur_conns[i])) continue;
        char pe[128], ppe[128], ue[64], ee[384], ce[512], msg[2048];
        json_esc(cur_conns[i].proc, pe, sizeof(pe));
        json_esc(cur_conns[i].pproc, ppe, sizeof(ppe));
        json_esc(cur_conns[i].user, ue, sizeof(ue));
        json_esc(cur_conns[i].exe, ee, sizeof(ee));
        json_esc(cur_conns[i].cmdline, ce, sizeof(ce));
        if (cur_conns[i].is_listen) {
            snprintf(msg, sizeof(msg),
                     "{\"type\":\"listen\",\"ip\":\"%s\",\"port\":%u,\"proto\":%u,"
                     "\"proc\":\"%s\",\"pproc\":\"%s\",\"pid\":%u,\"ppid\":%u,"
                     "\"user\":\"%s\",\"exe\":\"%s\",\"cmdline\":\"%s\",\"sha256\":\"%s\"}\n",
                     cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                     (unsigned)cur_conns[i].proto, pe, ppe,
                     (unsigned)cur_conns[i].pid, (unsigned)cur_conns[i].ppid,
                     ue, ee, ce, cur_conns[i].sha256);
        } else {
            snprintf(msg, sizeof(msg),
                     "{\"type\":\"conn\",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,"
                     "\"proto\":%u,\"state\":\"%s\",\"proc\":\"%s\",\"pproc\":\"%s\","
                     "\"pid\":%u,\"ppid\":%u,\"user\":\"%s\",\"exe\":\"%s\","
                     "\"cmdline\":\"%s\",\"sha256\":\"%s\","
                     "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_pkts\":%llu,\"rx_pkts\":%llu}\n",
                     cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                     cur_conns[i].dst_ip, (unsigned)cur_conns[i].dst_port,
                     (unsigned)cur_conns[i].proto, cur_conns[i].state,
                     pe, ppe, (unsigned)cur_conns[i].pid, (unsigned)cur_conns[i].ppid,
                     ue, ee, ce, cur_conns[i].sha256,
                     (unsigned long long)cur_conns[i].tx_bytes,
                     (unsigned long long)cur_conns[i].rx_bytes,
                     (unsigned long long)cur_conns[i].tx_pkts,
                     (unsigned long long)cur_conns[i].rx_pkts);
        }
        agent_spool_append(msg);
    }
    if (prev_conns && prev_n && cn > 0) {
        memcpy(prev_conns, cur_conns, (size_t)cn * sizeof(AgentConn));
        *prev_n = cn;
    }
}

/* Core telemetry loop shared between async UI worker and blocking CLI mode */
static int run_session_loop(AgentConfig cfg, int duration_sec, int stop_on_auth_err) {
    int has_mtls = (cfg.client_cert[0] && cfg.client_key[0]);
    if (!cfg.server[0] || (!cfg.token[0] && !has_mtls)) {
        status_set(AGENT_STATE_CONN_ERROR, "Server address and token (or mTLS cert+key) are required");
        return 1;
    }
    if (cfg.interval_ms < 200) cfg.interval_ms = 200;

    AgentIdentity me;
    memset(&me, 0, sizeof(me));
    if (identity_load(&me) != 0) {
        status_set(AGENT_STATE_CONN_ERROR, "Cannot create an agent identity");
        return 1;
    }
    int renewals = 0;

    agent_config_refresh_identity(&cfg);
    agent_kernel_events_start();

    char host[192] = {0}, port[16] = "9444";
    parse_server_host_port(cfg.server, host, sizeof(host), port, sizeof(port));

    lock_ensure();
    ag_mutex_lock(&g_lock);
    snprintf(g_status.server, sizeof(g_status.server), "%.191s", cfg.server);
    snprintf(g_status.hostname, sizeof(g_status.hostname), "%.63s", cfg.hostname);
    snprintf(g_status.ip, sizeof(g_status.ip), "%.45s", cfg.ip);
    snprintf(g_status.mac, sizeof(g_status.mac), "%.17s", cfg.mac);
    g_status.live_conns = 0;
    g_status.listen_ports = 0;
    ag_mutex_unlock(&g_lock);

    AgentConn *prev_conns = (AgentConn *)calloc(AGENT_MAX_CONNS, sizeof(AgentConn));
    AgentConn *cur_conns  = (AgentConn *)calloc(AGENT_MAX_CONNS, sizeof(AgentConn));
    AgentDnsItem *prev_dns = (AgentDnsItem *)calloc(AGENT_MAX_DNS, sizeof(AgentDnsItem));
    AgentDnsItem *cur_dns  = (AgentDnsItem *)calloc(AGENT_MAX_DNS, sizeof(AgentDnsItem));
    AgentExecItem *cur_execs = (AgentExecItem *)calloc(AGENT_MAX_EXECS, sizeof(AgentExecItem));
    if (!prev_conns || !cur_conns || !prev_dns || !cur_dns || !cur_execs) {
        free(prev_conns); free(cur_conns); free(prev_dns); free(cur_dns); free(cur_execs);
        agent_kernel_events_stop();
        status_set(AGENT_STATE_CONN_ERROR, "Out of memory");
        return 1;
    }

    time_t start_ts = time(NULL);
    int backoff_ms = 1000;
    int exit_rc = 0;
    int offline_prev_n = 0;

    while (!g_stop_req) {
        if (duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec) break;

        agent_config_refresh_identity(&cfg);
        ag_mutex_lock(&g_lock);
        snprintf(g_status.hostname, sizeof(g_status.hostname), "%.63s", cfg.hostname);
        snprintf(g_status.ip, sizeof(g_status.ip), "%.45s", cfg.ip);
        snprintf(g_status.mac, sizeof(g_status.mac), "%.17s", cfg.mac);
        ag_mutex_unlock(&g_lock);

        char msgbuf[160];
        snprintf(msgbuf, sizeof(msgbuf), "Connecting to %s:%s...", host, port);
        status_set(AGENT_STATE_CONNECTING, msgbuf);

        char err[128] = {0};
        AgentTlsConn *conn = agent_tls_connect_mtls(host, port,
                                                    cfg.pin[0] ? cfg.pin : NULL,
                                                    cfg.client_cert[0] ? cfg.client_cert : NULL,
                                                    cfg.client_key[0] ? cfg.client_key : NULL,
                                                    cfg.ca_cert[0] ? cfg.ca_cert : NULL,
                                                    err, sizeof(err));
        if (!conn) {
            snprintf(msgbuf, sizeof(msgbuf), "Unable to reach %s:%s (%s) — spooling locally",
                     host, port, err[0] ? err : "network error");
            status_set(AGENT_STATE_CONN_ERROR, msgbuf);
            if (!cfg.quiet) fprintf(stderr, "[AGENT] %s (retry in %dms)\n", msgbuf, backoff_ms);
            agent_spool_offline_snapshot(prev_conns, &offline_prev_n, cur_conns, cur_execs);
            for (int w = 0; w < backoff_ms && !g_stop_req; w += 100) {
                if (duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec) break;
                agent_sleep_ms(100);
            }
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }

        /* Challenge-Response HMAC-SHA256 + mTLS Auth */
        char line[1024] = {0};
        char type[32] = {0}, nonce[96] = {0};
        if (agent_tls_readline(conn, line, sizeof(line)) <= 0 ||
            !json_get_str(line, "type", type, sizeof(type)) ||
            strcmp(type, "challenge") != 0 ||
            !json_get_str(line, "nonce", nonce, sizeof(nonce))) {
            agent_tls_close(conn);
            status_set(AGENT_STATE_CONN_ERROR, "Server handshake failed — retrying");
            agent_sleep_ms(1000);
            continue;
        }

        char hmac_hex[65] = {0};
        if (cfg.token[0]) {
            if (agent_hmac_sha256_hex(cfg.token, nonce, hmac_hex) != 0) {
                agent_tls_close(conn);
                status_set(AGENT_STATE_CONN_ERROR, "Crypto HMAC error");
                exit_rc = 1;
                break;
            }
        }

        char proof[65] = {0};
        if (agent_hmac_sha256_hex(me.key, nonce, proof) != 0) {
            agent_tls_close(conn);
            status_set(AGENT_STATE_CONN_ERROR, "Crypto HMAC error");
            exit_rc = 1;
            break;
        }

        char h_esc[96], ip_esc[96], mac_esc[48], auth_msg[1024];
        json_esc(cfg.hostname, h_esc, sizeof(h_esc));
        json_esc(cfg.ip, ip_esc, sizeof(ip_esc));
        json_esc(cfg.mac, mac_esc, sizeof(mac_esc));
        snprintf(auth_msg, sizeof(auth_msg),
                 "{\"type\":\"auth\",\"hmac\":\"%s\",\"host\":\"%s\",\"os\":\"%s\","
                 "\"ip\":\"%s\",\"mac\":\"%s\",\"mode\":\"%s\",\"agent_id\":\"%s\",\"proof\":\"%s\"}\n",
                 hmac_hex, h_esc, agent_os_name(), ip_esc, mac_esc, agent_telemetry_mode(), me.id, proof);

        int answered = agent_tls_send_all(conn, auth_msg, strlen(auth_msg)) == 0 &&
                       agent_tls_readline(conn, line, sizeof(line)) > 0 &&
                       json_get_str(line, "type", type, sizeof(type));
        if (answered && strcmp(type, "enroll") == 0) {
            snprintf(auth_msg, sizeof(auth_msg), "{\"type\":\"enroll\",\"key\":\"%s\"}\n", me.key);
            answered = agent_tls_send_all(conn, auth_msg, strlen(auth_msg)) == 0 &&
                       agent_tls_readline(conn, line, sizeof(line)) > 0 &&
                       json_get_str(line, "type", type, sizeof(type));
        }
        char reason[48] = {0};
        if (answered) json_get_str(line, "reason", reason, sizeof(reason));
        /* This machine was cloned from one that is online: become our own agent. */
        if (answered && strcmp(reason, "duplicate_identity") == 0 && renewals++ < 3 &&
            identity_create(&me) == 0) {
            agent_tls_close(conn);
            if (!cfg.quiet) fprintf(stderr, "[AGENT] Identity is in use by another machine, created a new one\n");
            continue;
        }
        /* No answer, or a reason that passes: keep trying. Only a real refusal ends the agent. */
        if (!answered || strcmp(reason, "server_full") == 0 || strcmp(reason, "duplicate_identity") == 0) {
            agent_tls_close(conn);
            snprintf(msgbuf, sizeof(msgbuf), "%s — retrying",
                     !answered ? "Server did not answer the login"
                     : reason[0] == 's' ? "Server has no room for another agent"
                                        : "Another machine uses this agent identity");
            status_set(AGENT_STATE_CONN_ERROR, msgbuf);
            if (!cfg.quiet) fprintf(stderr, "[AGENT] %s (retry in %dms)\n", msgbuf, backoff_ms);
            agent_spool_offline_snapshot(prev_conns, &offline_prev_n, cur_conns, cur_execs);
            for (int w = 0; w < backoff_ms && !g_stop_req; w += 100) {
                if (duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec) break;
                agent_sleep_ms(100);
            }
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }
        if (strcmp(type, "auth_ok") != 0) {
            agent_tls_close(conn);
            status_set(AGENT_STATE_AUTH_ERROR,
                       strcmp(reason, "identity_mismatch") == 0
                           ? "Server knows this agent identity with another key — delete agent.id to enrol again"
                           : "Authentication rejected — check Secret Token or mTLS cert");
            if (!cfg.quiet) fprintf(stderr, "[AGENT] Authentication rejected by %s\n", cfg.server);
            exit_rc = 3;
            if (stop_on_auth_err) break;
            break;
        }

        backoff_ms = 1000;
        snprintf(msgbuf, sizeof(msgbuf), "Connected to %s:%s (%s)", host, port, agent_telemetry_mode());
        status_set(AGENT_STATE_CONNECTED, msgbuf);
        if (!cfg.quiet)
            fprintf(stderr, "[AGENT] Connected to %s (host=%s os=%s mode=%s ip=%s mac=%s)\n",
                    cfg.server, cfg.hostname, agent_os_name(), agent_telemetry_mode(), cfg.ip,
                    cfg.mac[0] ? cfg.mac : "none");

        /* Replay any offline-spooled events before streaming live events */
        uint64_t replayed = 0;
        if (agent_spool_drain(conn, &replayed) == 0 && replayed > 0) {
            ag_mutex_lock(&g_lock);
            g_status.events_sent += replayed;
            ag_mutex_unlock(&g_lock);
        }

        int prev_n = 0, prev_dn = 0;
        int hb_tick = 0;
        while (!g_stop_req) {
            if (duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec) break;
            int send_err = 0;
            uint64_t sent_batch = 0;

            /* 1. Drain zero-miss kernel execve / process creation events */
            int en = agent_collect_execs(cur_execs, AGENT_MAX_EXECS);
            for (int i = 0; i < en; i++) {
                char pe[128], ppe[128], ue[64], ee[384], ce[512], msg[1536];
                json_esc(cur_execs[i].proc, pe, sizeof(pe));
                json_esc(cur_execs[i].pproc, ppe, sizeof(ppe));
                json_esc(cur_execs[i].user, ue, sizeof(ue));
                json_esc(cur_execs[i].exe, ee, sizeof(ee));
                json_esc(cur_execs[i].cmdline, ce, sizeof(ce));
                snprintf(msg, sizeof(msg),
                         "{\"type\":\"exec\",\"pid\":%u,\"ppid\":%u,\"proc\":\"%s\",\"pproc\":\"%s\","
                         "\"user\":\"%s\",\"exe\":\"%s\",\"cmdline\":\"%s\",\"sha256\":\"%s\"}\n",
                         (unsigned)cur_execs[i].pid, (unsigned)cur_execs[i].ppid,
                         pe, ppe, ue, ee, ce, cur_execs[i].sha256);
                if (agent_tls_send_all(conn, msg, strlen(msg)) != 0) {
                    agent_spool_append(msg);
                    send_err = 1;
                    break;
                }
                sent_batch++;
            }
            if (send_err) break;

            /* 2. Collect connections/listeners with PPID, cmdline, SHA-256 & kernel TX/RX stats */
            int n = agent_collect_conns(cur_conns, AGENT_MAX_CONNS);
            int live_conns = 0, listen_cnt = 0;

            for (int i = 0; i < n; i++) {
                if (cur_conns[i].is_listen) listen_cnt++;
                else live_conns++;
                uint64_t emit_tx = cur_conns[i].tx_bytes;
                uint64_t emit_rx = cur_conns[i].rx_bytes;
                uint64_t emit_tp = cur_conns[i].tx_pkts;
                uint64_t emit_rp = cur_conns[i].rx_pkts;
                const AgentConn *prev = find_prev_conn(prev_conns, prev_n, &cur_conns[i]);
                if (prev) {
                    if (cur_conns[i].is_listen) continue;
                    /* Emit real delta bytes on long-lived TCP sockets whenever >= 64 KB transferred */
                    uint64_t dtx = (cur_conns[i].tx_bytes > prev->tx_bytes)
                                       ? (cur_conns[i].tx_bytes - prev->tx_bytes) : 0;
                    uint64_t drx = (cur_conns[i].rx_bytes > prev->rx_bytes)
                                       ? (cur_conns[i].rx_bytes - prev->rx_bytes) : 0;
                    if (dtx < 65536ULL && drx < 65536ULL) {
                        /* Carry previous baseline forward so small drips accumulate to 64 KB */
                        cur_conns[i].tx_bytes = prev->tx_bytes;
                        cur_conns[i].rx_bytes = prev->rx_bytes;
                        cur_conns[i].tx_pkts  = prev->tx_pkts;
                        cur_conns[i].rx_pkts  = prev->rx_pkts;
                        continue;
                    }
                    emit_tx = dtx;
                    emit_rx = drx;
                    emit_tp = (cur_conns[i].tx_pkts > prev->tx_pkts)
                                  ? (cur_conns[i].tx_pkts - prev->tx_pkts) : 0;
                    emit_rp = (cur_conns[i].rx_pkts > prev->rx_pkts)
                                  ? (cur_conns[i].rx_pkts - prev->rx_pkts) : 0;
                }

                char pe[128], ppe[128], ue[64], ee[384], ce[512], msg[2048];
                json_esc(cur_conns[i].proc, pe, sizeof(pe));
                json_esc(cur_conns[i].pproc, ppe, sizeof(ppe));
                json_esc(cur_conns[i].user, ue, sizeof(ue));
                json_esc(cur_conns[i].exe, ee, sizeof(ee));
                json_esc(cur_conns[i].cmdline, ce, sizeof(ce));
                if (cur_conns[i].is_listen) {
                    snprintf(msg, sizeof(msg),
                             "{\"type\":\"listen\",\"ip\":\"%s\",\"port\":%u,\"proto\":%u,"
                             "\"proc\":\"%s\",\"pproc\":\"%s\",\"pid\":%u,\"ppid\":%u,"
                             "\"user\":\"%s\",\"exe\":\"%s\",\"cmdline\":\"%s\",\"sha256\":\"%s\"}\n",
                             cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                             (unsigned)cur_conns[i].proto, pe, ppe,
                             (unsigned)cur_conns[i].pid, (unsigned)cur_conns[i].ppid,
                             ue, ee, ce, cur_conns[i].sha256);
                } else {
                    snprintf(msg, sizeof(msg),
                             "{\"type\":\"conn\",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,"
                             "\"proto\":%u,\"state\":\"%s\",\"proc\":\"%s\",\"pproc\":\"%s\","
                             "\"pid\":%u,\"ppid\":%u,\"user\":\"%s\",\"exe\":\"%s\","
                             "\"cmdline\":\"%s\",\"sha256\":\"%s\","
                             "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_pkts\":%llu,\"rx_pkts\":%llu}\n",
                             cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                             cur_conns[i].dst_ip, (unsigned)cur_conns[i].dst_port,
                             (unsigned)cur_conns[i].proto, cur_conns[i].state,
                             pe, ppe, (unsigned)cur_conns[i].pid, (unsigned)cur_conns[i].ppid,
                             ue, ee, ce, cur_conns[i].sha256,
                             (unsigned long long)emit_tx,
                             (unsigned long long)emit_rx,
                             (unsigned long long)emit_tp,
                             (unsigned long long)emit_rp);
                }
                if (agent_tls_send_all(conn, msg, strlen(msg)) != 0) {
                    agent_spool_append(msg);
                    send_err = 1;
                    break;
                }
                sent_batch++;
            }
            if (send_err) break;

            int dn = agent_collect_dns(cur_dns, AGENT_MAX_DNS);
            for (int i = 0; i < dn; i++) {
                if (dns_in_list(prev_dns, prev_dn, cur_dns[i].query)) continue;
                char qe[256], pe[128], msg[512];
                json_esc(cur_dns[i].query, qe, sizeof(qe));
                json_esc(cur_dns[i].proc, pe, sizeof(pe));
                snprintf(msg, sizeof(msg), "{\"type\":\"dns\",\"query\":\"%s\",\"proc\":\"%s\"}\n", qe, pe);
                if (agent_tls_send_all(conn, msg, strlen(msg)) != 0) {
                    agent_spool_append(msg);
                    send_err = 1;
                    break;
                }
                sent_batch++;
            }
            if (send_err) break;

            if (++hb_tick >= 15) {
                hb_tick = 0;
                agent_config_refresh_identity(&cfg);
                json_esc(cfg.hostname, h_esc, sizeof(h_esc));
                json_esc(cfg.ip, ip_esc, sizeof(ip_esc));
                json_esc(cfg.mac, mac_esc, sizeof(mac_esc));
            }

            char hb[448];
            snprintf(hb, sizeof(hb),
                     "{\"type\":\"heartbeat\",\"host\":\"%s\",\"ip\":\"%s\",\"mac\":\"%s\","
                     "\"mode\":\"%s\",\"conns\":%d,\"listeners\":%d}\n",
                     h_esc, ip_esc, mac_esc, agent_telemetry_mode(), live_conns, listen_cnt);
            if (agent_tls_send_all(conn, hb, strlen(hb)) != 0) break;
            sent_batch++;

            ag_mutex_lock(&g_lock);
            g_status.live_conns = live_conns;
            g_status.listen_ports = listen_cnt;
            g_status.events_sent += sent_batch;
            snprintf(g_status.hostname, sizeof(g_status.hostname), "%.63s", cfg.hostname);
            snprintf(g_status.ip, sizeof(g_status.ip), "%.45s", cfg.ip);
            snprintf(g_status.mac, sizeof(g_status.mac), "%.17s", cfg.mac);
            ag_mutex_unlock(&g_lock);

            memcpy(prev_conns, cur_conns, (size_t)n * sizeof(AgentConn));
            prev_n = n;
            memcpy(prev_dns, cur_dns, (size_t)dn * sizeof(AgentDnsItem));
            prev_dn = dn;

            for (int w = 0; w < cfg.interval_ms && !g_stop_req; w += 100) {
                if (duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec) break;
                agent_sleep_ms(100);
            }
        }
        agent_tls_close(conn);
        if (!g_stop_req && !(duration_sec > 0 && (time(NULL) - start_ts) >= duration_sec))
            status_set(AGENT_STATE_CONNECTING, "Connection lost — reconnecting...");
    }

    agent_kernel_events_stop();
    free(prev_conns); free(cur_conns); free(prev_dns); free(cur_dns); free(cur_execs);
    if (exit_rc != 3 && g_stop_req)
        status_set(AGENT_STATE_DISCONNECTED, "Disconnected");
    return exit_rc;
}

#ifdef _WIN32
static DWORD WINAPI worker_entry(LPVOID arg) {
    (void)arg;
    run_session_loop(g_active_cfg, 0, 1);
    return 0;
}
#else
static void *worker_entry(void *arg) {
    (void)arg;
    run_session_loop(g_active_cfg, 0, 1);
    return NULL;
}
#endif

void agent_core_init(void) {
    lock_ensure();
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    ag_mutex_lock(&g_lock);
    memset(&g_status, 0, sizeof(g_status));
    g_status.state = AGENT_STATE_DISCONNECTED;
    snprintf(g_status.message, sizeof(g_status.message), "Not connected");
    agent_get_hostname(g_status.hostname, sizeof(g_status.hostname));
    agent_get_primary_ip(g_status.ip, sizeof(g_status.ip));
    agent_get_primary_mac(g_status.mac, sizeof(g_status.mac));
    ag_mutex_unlock(&g_lock);
}

void agent_core_cleanup(void) {
    agent_core_stop();
    if (g_lock_init) {
        ag_mutex_destroy(&g_lock);
        g_lock_init = 0;
    }
}

int agent_core_start(const AgentConfig *cfg) {
    if (!cfg || !cfg->server[0] || (!cfg->token[0] && (!cfg->client_cert[0] || !cfg->client_key[0]))) return -1;
    agent_core_stop();
    lock_ensure();
    g_active_cfg = *cfg;
    g_active_cfg.quiet = 1;
    g_stop_req = 0;
#ifdef _WIN32
    g_worker = CreateThread(NULL, 0, worker_entry, NULL, 0, NULL);
    if (!g_worker) return -1;
    g_worker_live = 1;
#else
    if (pthread_create(&g_worker, NULL, worker_entry, NULL) != 0) return -1;
    g_worker_live = 1;
#endif
    return 0;
}

void agent_core_stop(void) {
    g_stop_req = 1;
    if (g_worker_live) {
#ifdef _WIN32
        WaitForSingleObject(g_worker, 5000);
        CloseHandle(g_worker);
        g_worker = NULL;
#else
        pthread_join(g_worker, NULL);
#endif
        g_worker_live = 0;
    }
    lock_ensure();
    ag_mutex_lock(&g_lock);
    if (g_status.state != AGENT_STATE_AUTH_ERROR) {
        g_status.state = AGENT_STATE_DISCONNECTED;
        snprintf(g_status.message, sizeof(g_status.message), "Disconnected");
        g_status.connected_since = 0;
        g_status.live_conns = 0;
        g_status.listen_ports = 0;
    }
    ag_mutex_unlock(&g_lock);
}

int agent_core_is_running(void) {
    lock_ensure();
    ag_mutex_lock(&g_lock);
    int r = (g_status.state == AGENT_STATE_CONNECTING || g_status.state == AGENT_STATE_CONNECTED);
    ag_mutex_unlock(&g_lock);
    return r;
}

void agent_core_get_status(AgentStatus *out) {
    if (!out) return;
    lock_ensure();
    ag_mutex_lock(&g_lock);
    *out = g_status;
    ag_mutex_unlock(&g_lock);
}

int agent_core_run_blocking(const AgentConfig *cfg, int duration_sec) {
    if (!cfg) return 1;
    agent_core_init();
    g_cli_sig_stop = 0;
    g_stop_req = 0;
    signal(SIGINT, on_cli_sig);
    signal(SIGTERM, on_cli_sig);
    return run_session_loop(*cfg, duration_sec, 1);
}
