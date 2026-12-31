/*
 * probe_client.c — Multi-Sensor TLS 1.3 + HMAC-SHA256 Client for ashwire-probe
 *
 * Connects to up to 16 local/remote sensors, verifies optional SHA-256 cert pins,
 * authenticates with HMAC-SHA256 challenge-response, reconnects automatically on
 * transient drop, and ingests alarms/flows directly into WARDEN (feeding ATLAS,
 * DOSSIER, SQLite, and Notifier).
 */
#include "probe_client.h"
#include "app_config.h"
#include "behavior.h"
#include "telemetry_log.h"
#include "warden.h"
#include "platform.h"

#include <poll.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

typedef struct {
    int               in_use;
    int               id;
    _Atomic int       run;
    int               fd;
    int               th_live;
    platform_thread_t th;
    int               use_tcp;
    int               use_tls;
    char              name[32];
    char              endpoint[192];
    char              token[128];
    char              cert_pin[96];
    char              cert_fp[96];
    int               connected;
    int               state;
    uint64_t          events_rx;
    uint64_t          alerts_ingested;
    uint64_t          remote_packets;
    uint64_t          remote_alerts;
    uint32_t          remote_hosts;
    uint32_t          remote_flows;
    time_t            last_rx_ts;
    int               reconnect_attempts;
    char              status[128];
    /* Faz 3: On-demand remote Flight Recorder PCAP pull channel (single-thread SSL I/O) */
    pthread_mutex_t   pcap_mu;
    pthread_cond_t    pcap_cv;
    int               pcap_sync_init;
    char              pcap_tx_cmd[256];
    int               pcap_tx_pending;
    char              pcap_req_id[32];
    int               pcap_pending;
    int               pcap_done;
    int               pcap_ok;
    char              pcap_path[512];
    char              pcap_err[128];
    uint32_t          pcap_pkts;
    uint64_t          pcap_bytes;
} ProbeSlot;

static ProbeSlot        g_slots[PROBE_MAX_SENSORS];
static char             g_log_lines[PROBE_MAX_LOG_LINES][192];
static int              g_log_count = 0;
static platform_mutex_t g_plock;
static int              g_plock_init = 0;
static int              g_next_id = 1;

static void plock_ensure(void) {
    if (!g_plock_init) {
        platform_mutex_init(&g_plock);
        g_plock_init = 1;
    }
}

static void push_log_locked(const char *sensor, const char *line) {
    if (!line || !line[0]) return;
    char entry[192];
    if (sensor && sensor[0])
        snprintf(entry, sizeof(entry), "[%.18s] %.168s", sensor, line);
    else
        snprintf(entry, sizeof(entry), "%.190s", line);
    if (g_log_count < PROBE_MAX_LOG_LINES) {
        snprintf(g_log_lines[g_log_count++], sizeof(g_log_lines[0]), "%s", entry);
    } else {
        memmove(&g_log_lines[0], &g_log_lines[1],
                sizeof(g_log_lines[0]) * (PROBE_MAX_LOG_LINES - 1));
        snprintf(g_log_lines[PROBE_MAX_LOG_LINES - 1], sizeof(g_log_lines[0]), "%s", entry);
    }
}

/* ---------- Minimal safe JSON field extractors ---------- */

static int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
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
        if (*p == '\\' && p[1]) {
            p++;
            out[o++] = *p++;
        } else {
            out[o++] = *p++;
        }
    }
    out[o] = '\0';
    return 1;
}

static int json_get_num(const char *json, const char *key, double *out) {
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

/* Normalize SHA-256 fingerprint (strip colons/spaces, lowercase) */
static void normalize_hex(const char *in, char *out, size_t outsz) {
    size_t o = 0;
    if (in) {
        for (; *in && o + 1 < outsz; in++) {
            if (isxdigit((unsigned char)*in))
                out[o++] = (char)tolower((unsigned char)*in);
        }
    }
    out[o] = '\0';
}

/* ---------- Socket / TLS I/O helpers ---------- */

typedef struct {
    int   fd;
    int   is_tls;
#ifdef HAVE_OPENSSL
    SSL  *ssl;
#else
    void *ssl;
#endif
} ProbeConn;

static int pconn_send_all(ProbeConn *c, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
#ifdef HAVE_OPENSSL
        if (c->is_tls && c->ssl) {
            int n = SSL_write(c->ssl, data + off, (int)(len - off));
            if (n <= 0) return -1;
            off += (size_t)n;
            continue;
        }
#endif
        ssize_t n = send(c->fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static ssize_t pconn_recv(ProbeConn *c, char *buf, size_t cap) {
#ifdef HAVE_OPENSSL
    if (c->is_tls && c->ssl) {
        int n = SSL_read(c->ssl, buf, (int)cap);
        if (n > 0) return n;
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            errno = EAGAIN;
            return -1;
        }
        return 0;
    }
#endif
    return recv(c->fd, buf, cap, 0);
}

static int pconn_readline(ProbeConn *c, char *out, size_t outsz, _Atomic int *run_flag) {
    size_t len = 0;
    int tries = 0;
    while (*run_flag && tries < 40) {
        char ch;
        ssize_t n = pconn_recv(c, &ch, 1);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                tries++;
                platform_sleep_ms(50);
                continue;
            }
            return -1;
        }
        if (n == 0) return 0;
        if (ch == '\n') {
            out[len] = '\0';
            return (int)len;
        }
        if (ch != '\r' && len + 1 < outsz) out[len++] = ch;
    }
    return -1;
}

/* ---------- Event Ingestion into WARDEN / ATLAS / DOSSIER / SQLite ---------- */

static void ingest_probe_line(ProbeSlot *sl, const char *line) {
    char type[32] = {0};
    if (!json_get_str(line, "type", type, sizeof(type))) {
        platform_mutex_lock(&g_plock);
        push_log_locked(sl->name, line);
        sl->events_rx++;
        sl->last_rx_ts = time(NULL);
        platform_mutex_unlock(&g_plock);
        return;
    }

    if (strcmp(type, "alarm") == 0 || strcmp(type, "alert") == 0) {
        IdsGuiAlert al;
        memset(&al, 0, sizeof(al));
        json_get_str(line, "sig", al.sig_name, sizeof(al.sig_name));
        json_get_str(line, "src", al.src_ip, sizeof(al.src_ip));
        json_get_str(line, "dst", al.dst_ip, sizeof(al.dst_ip));
        json_get_str(line, "ts", al.timestamp, sizeof(al.timestamp));
        json_get_str(line, "severity", al.severity, sizeof(al.severity));
        json_get_str(line, "description", al.description, sizeof(al.description));
        json_get_str(line, "mitre_tactic", al.mitre_tactic, sizeof(al.mitre_tactic));
        json_get_str(line, "mitre_id", al.mitre_id, sizeof(al.mitre_id));
        json_get_str(line, "process", al.process_name, sizeof(al.process_name));
        json_get_str(line, "user", al.username, sizeof(al.username));
        char sname[32] = {0};
        json_get_str(line, "sensor", sname, sizeof(sname));
        snprintf(al.sensor_id, sizeof(al.sensor_id), "probe:%.24s",
                 sname[0] ? sname : (sl->name[0] ? sl->name : "remote"));

        double num = 0;
        if (json_get_num(line, "sport", &num)) al.src_port = (uint16_t)num;
        if (json_get_num(line, "dport", &num)) al.dst_port = (uint16_t)num;
        if (json_get_num(line, "score", &num)) al.score = num;
        if (json_get_num(line, "confidence", &num)) al.confidence = (uint8_t)num;
        if (json_get_num(line, "direction", &num)) al.direction = (uint8_t)num;
        if (json_get_num(line, "pid", &num)) al.process_pid = (uint32_t)num;

        if (al.sig_name[0]) {
            ids_ingest_remote_alert(&al);
            char summary[180];
            snprintf(summary, sizeof(summary), "ALARM [%s] %s %s->%s",
                     al.severity[0] ? al.severity : "MEDIUM",
                     al.sig_name, al.src_ip, al.dst_ip);
            platform_mutex_lock(&g_plock);
            sl->alerts_ingested++;
            sl->events_rx++;
            sl->last_rx_ts = time(NULL);
            push_log_locked(sl->name, summary);
            platform_mutex_unlock(&g_plock);
            return;
        }
    } else if (strcmp(type, "flow") == 0) {
        char sip[46] = {0}, dip[46] = {0};
        double sp = 0, dp = 0, pr = 6, pkts = 1, bytes = 0;
        json_get_str(line, "src", sip, sizeof(sip));
        json_get_str(line, "dst", dip, sizeof(dip));
        json_get_num(line, "sport", &sp);
        json_get_num(line, "dport", &dp);
        json_get_num(line, "proto", &pr);
        json_get_num(line, "packets", &pkts);
        json_get_num(line, "bytes", &bytes);
        if (sip[0] && dip[0]) {
            char sid[40];
            snprintf(sid, sizeof(sid), "probe:%.24s", sl->name[0] ? sl->name : "remote");
            uint64_t upkts = (pkts > 0) ? (uint64_t)pkts : 1;
            uint64_t ubytes = (bytes > 0) ? (uint64_t)bytes : 0;
            uint8_t dir = ids_classify_direction_str(sip, dip);
            ids_ingest_remote_flow(sid, sip, dip, (uint16_t)sp, (uint16_t)dp,
                                   (uint8_t)pr, upkts, ubytes);
            telemetry_record_flow(sip, (uint16_t)sp, dip, (uint16_t)dp, (uint8_t)pr, dir,
                                  upkts, ubytes, sid, "", 0, "", "", 0);
            behavior_observe_flow(sip, dip, (uint16_t)dp, (uint8_t)pr, dir, ubytes, "", NULL);
        }
        platform_mutex_lock(&g_plock);
        sl->events_rx++;
        sl->last_rx_ts = time(NULL);
        platform_mutex_unlock(&g_plock);
        return;
    } else if (strcmp(type, "status") == 0) {
        double pkts = 0, als = 0, fls = 0, hst = 0;
        char sname[32] = {0};
        json_get_str(line, "sensor", sname, sizeof(sname));
        json_get_num(line, "packets", &pkts);
        json_get_num(line, "alerts", &als);
        json_get_num(line, "flows", &fls);
        json_get_num(line, "hosts", &hst);
        platform_mutex_lock(&g_plock);
        if (sname[0] && !sl->name[0]) snprintf(sl->name, sizeof(sl->name), "%.31s", sname);
        sl->remote_packets = (uint64_t)pkts;
        sl->remote_alerts = (uint64_t)als;
        sl->remote_flows = (uint32_t)fls;
        sl->remote_hosts = (uint32_t)hst;
        sl->events_rx++;
        sl->last_rx_ts = time(NULL);
        char sline[160];
        snprintf(sline, sizeof(sline), "status: pkts=%llu alerts=%llu flows=%u hosts=%u",
                 (unsigned long long)sl->remote_packets,
                 (unsigned long long)sl->remote_alerts,
                 sl->remote_flows, sl->remote_hosts);
        push_log_locked(sl->name, sline);
        platform_mutex_unlock(&g_plock);
        return;
    } else if (strcmp(type, "pcap_data") == 0 || strcmp(type, "pcap_err") == 0) {
        char req_id[64] = "";
        json_get_str(line, "req_id", req_id, sizeof(req_id));
        if (!sl->pcap_sync_init) return;
        pthread_mutex_lock(&sl->pcap_mu);
        if (sl->pcap_pending && (!sl->pcap_req_id[0] || strcmp(sl->pcap_req_id, req_id) == 0)) {
            if (strcmp(type, "pcap_err") == 0) {
                json_get_str(line, "reason", sl->pcap_err, sizeof(sl->pcap_err));
                sl->pcap_ok = 0;
                sl->pcap_done = 1;
            } else {
                double pkts = 0, bytes = 0;
                json_get_num(line, "packets", &pkts);
                json_get_num(line, "bytes", &bytes);
                const char *bp = strstr(line, "\"b64\":\"");
                if (bp) {
                    bp += 7;
                    const char *be = strchr(bp, '"');
                    size_t blen = be ? (size_t)(be - bp) : 0;
                    uint8_t *raw = (blen > 0) ? (uint8_t *)malloc((blen * 3) / 4 + 4) : NULL;
                    if (raw) {
                        static const int8_t dmap[256] = {
                            ['A']=0,['B']=1,['C']=2,['D']=3,['E']=4,['F']=5,['G']=6,['H']=7,
                            ['I']=8,['J']=9,['K']=10,['L']=11,['M']=12,['N']=13,['O']=14,['P']=15,
                            ['Q']=16,['R']=17,['S']=18,['T']=19,['U']=20,['V']=21,['W']=22,['X']=23,
                            ['Y']=24,['Z']=25,['a']=26,['b']=27,['c']=28,['d']=29,['e']=30,['f']=31,
                            ['g']=32,['h']=33,['i']=34,['j']=35,['k']=36,['l']=37,['m']=38,['n']=39,
                            ['o']=40,['p']=41,['q']=42,['r']=43,['s']=44,['t']=45,['u']=46,['v']=47,
                            ['w']=48,['x']=49,['y']=50,['z']=51,['0']=52,['1']=53,['2']=54,['3']=55,
                            ['4']=56,['5']=57,['6']=58,['7']=59,['8']=60,['9']=61,['+']=62,['/']=63
                        };
                        size_t rlen = 0;
                        uint32_t acc = 0;
                        int bits = 0;
                        for (size_t i = 0; i < blen; i++) {
                            unsigned char ch = (unsigned char)bp[i];
                            if (ch == '=') break;
                            if (!isalnum(ch) && ch != '+' && ch != '/') continue;
                            acc = (acc << 6) | (uint32_t)dmap[ch];
                            bits += 6;
                            if (bits >= 8) {
                                bits -= 8;
                                raw[rlen++] = (uint8_t)((acc >> bits) & 0xFFu);
                            }
                        }
                        char evdir[400] = "";
                        if (ash_data_path("evidence", evdir, sizeof(evdir)) != 0)
                            snprintf(evdir, sizeof(evdir), "/tmp/ashwire/evidence");
                        ash_ensure_dir(evdir, 0700);
                        snprintf(sl->pcap_path, sizeof(sl->pcap_path),
                                 "%s/probe_%d_%lld.pcap", evdir, sl->id, (long long)time(NULL));
                        FILE *wf = fopen(sl->pcap_path, "wb");
                        if (wf && rlen > 0 && fwrite(raw, 1, rlen, wf) == rlen) {
                            fclose(wf);
                            chmod(sl->pcap_path, 0600);
                            sl->pcap_pkts = (uint32_t)pkts;
                            sl->pcap_bytes = (uint64_t)rlen;
                            sl->pcap_ok = 1;
                            sl->pcap_done = 1;
                        } else {
                            if (wf) fclose(wf);
                            snprintf(sl->pcap_err, sizeof(sl->pcap_err), "Failed to save PCAP");
                            sl->pcap_ok = 0;
                            sl->pcap_done = 1;
                        }
                        free(raw);
                    }
                }
            }
            pthread_cond_signal(&sl->pcap_cv);
        }
        pthread_mutex_unlock(&sl->pcap_mu);
        return;
    }

    platform_mutex_lock(&g_plock);
    sl->events_rx++;
    sl->last_rx_ts = time(NULL);
    push_log_locked(sl->name, line);
    platform_mutex_unlock(&g_plock);
}

/* ---------- Dial + TLS + Cert Pin + HMAC-SHA256 Auth ---------- */

static int dial_endpoint(int use_tcp, const char *endpoint) {
    int fd = -1;
    if (!use_tcp) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        snprintf(su.sun_path, sizeof(su.sun_path), "%s", endpoint);
        struct timeval tv = {2, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }

    char host[160], pstr[16] = "9443";
    snprintf(host, sizeof(host), "%s", endpoint);
    char *col = strrchr(host, ':');
    if (col) { *col = '\0'; snprintf(pstr, sizeof(pstr), "%s", col + 1); }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;

    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {3, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void *probe_slot_thread(void *arg) {
    ProbeSlot *sl = (ProbeSlot *)arg;
    int backoff_ms = 1000;

    while (sl->run) {
        int use_tcp, use_tls;
        char ep[192], token[128], pin[96];
        platform_mutex_lock(&g_plock);
        use_tcp = sl->use_tcp;
        use_tls = sl->use_tls;
        snprintf(ep, sizeof(ep), "%s", sl->endpoint);
        snprintf(token, sizeof(token), "%s", sl->token);
        snprintf(pin, sizeof(pin), "%s", sl->cert_pin);
        sl->state = sl->reconnect_attempts > 0 ? PROBE_STATE_RECONNECTING : PROBE_STATE_CONNECTING;
        snprintf(sl->status, sizeof(sl->status), "%s %.70s...",
                 sl->reconnect_attempts > 0 ? "Reconnecting to" : "Connecting to", ep);
        platform_mutex_unlock(&g_plock);

        int fd = dial_endpoint(use_tcp, ep);
        if (fd < 0) {
            platform_mutex_lock(&g_plock);
            sl->connected = 0;
            sl->state = PROBE_STATE_RECONNECTING;
            sl->reconnect_attempts++;
            snprintf(sl->status, sizeof(sl->status),
                     "Unreachable (retry #%d in %ds)", sl->reconnect_attempts, backoff_ms / 1000);
            platform_mutex_unlock(&g_plock);
            for (int w = 0; w < backoff_ms && sl->run; w += 100) platform_sleep_ms(100);
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }

        ProbeConn conn;
        memset(&conn, 0, sizeof(conn));
        conn.fd = fd;
        conn.is_tls = (use_tcp && use_tls) ? 1 : 0;

#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = NULL;
        if (conn.is_tls) {
            ctx = SSL_CTX_new(TLS_client_method());
            if (ctx) {
                SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
                conn.ssl = SSL_new(ctx);
            }
            if (!conn.ssl) {
                if (ctx) SSL_CTX_free(ctx);
                close(fd);
                platform_sleep_ms(1000);
                continue;
            }
            SSL_set_fd(conn.ssl, fd);
            if (SSL_connect(conn.ssl) != 1) {
                SSL_free(conn.ssl);
                SSL_CTX_free(ctx);
                close(fd);
                platform_mutex_lock(&g_plock);
                sl->connected = 0;
                sl->state = PROBE_STATE_ERROR;
                sl->reconnect_attempts++;
                snprintf(sl->status, sizeof(sl->status), "TLS handshake failed (retry #%d)", sl->reconnect_attempts);
                platform_mutex_unlock(&g_plock);
                for (int w = 0; w < backoff_ms && sl->run; w += 100) platform_sleep_ms(100);
                if (backoff_ms < 15000) backoff_ms *= 2;
                continue;
            }
            /* Compute peer certificate SHA-256 fingerprint & verify optional pin */
            X509 *cert = SSL_get_peer_certificate(conn.ssl);
            char fp_hex[65] = {0};
            if (cert) {
                unsigned char md[32];
                unsigned int mdlen = 0;
                if (X509_digest(cert, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
                    static const char hx[] = "0123456789abcdef";
                    for (int i = 0; i < 32; i++) {
                        fp_hex[i * 2]     = hx[md[i] >> 4];
                        fp_hex[i * 2 + 1] = hx[md[i] & 0x0F];
                    }
                    fp_hex[64] = '\0';
                }
                X509_free(cert);
            }
            char prev_fp[65] = {0};
            platform_mutex_lock(&g_plock);
            snprintf(prev_fp, sizeof(prev_fp), "%s", sl->cert_fp);
            if (!sl->cert_fp[0] && fp_hex[0])
                snprintf(sl->cert_fp, sizeof(sl->cert_fp), "%s", fp_hex);
            platform_mutex_unlock(&g_plock);

            /* Enforce explicit pin OR Trust-On-First-Use (TOFU) pin across reconnects */
            const char *expected_pin = pin[0] ? pin : (prev_fp[0] ? prev_fp : NULL);
            if (expected_pin && expected_pin[0]) {
                char norm_pin[96];
                normalize_hex(expected_pin, norm_pin, sizeof(norm_pin));
                if (!fp_hex[0] || strcasecmp(fp_hex, norm_pin) != 0) {
                    SSL_shutdown(conn.ssl);
                    SSL_free(conn.ssl);
                    SSL_CTX_free(ctx);
                    close(fd);
                    platform_mutex_lock(&g_plock);
                    sl->connected = 0;
                    sl->state = PROBE_STATE_PIN_MISMATCH;
                    snprintf(sl->status, sizeof(sl->status),
                             "TLS cert %s mismatch (got %.16s...)",
                             pin[0] ? "pin" : "TOFU",
                             fp_hex[0] ? fp_hex : "none");
                    platform_mutex_unlock(&g_plock);
                    sl->run = 0;
                    return NULL;
                }
            }
        }
#else
        if (conn.is_tls) {
            close(fd);
            platform_mutex_lock(&g_plock);
            sl->state = PROBE_STATE_ERROR;
            snprintf(sl->status, sizeof(sl->status), "OpenSSL not built — TLS unavailable");
            platform_mutex_unlock(&g_plock);
            sl->run = 0;
            return NULL;
        }
#endif

        platform_mutex_lock(&g_plock);
        sl->fd = fd;
        platform_mutex_unlock(&g_plock);

        /* Wait for initial line: may be challenge (auth required) or status (open unix sock) */
        char first[1024] = {0};
        int flen = pconn_readline(&conn, first, sizeof(first), &sl->run);
        int auth_fatal = 0;
        if (flen > 0) {
            char ftype[32] = {0};
            json_get_str(first, "type", ftype, sizeof(ftype));
            if (strcmp(ftype, "challenge") == 0) {
                char nonce[96] = {0};
                json_get_str(first, "nonce", nonce, sizeof(nonce));
#ifdef HAVE_OPENSSL
                unsigned char mac[32];
                unsigned int maclen = 0;
                char mac_hex[65] = {0};
                HMAC(EVP_sha256(), token, (int)strlen(token),
                     (const unsigned char *)nonce, strlen(nonce), mac, &maclen);
                static const char hx[] = "0123456789abcdef";
                for (unsigned int i = 0; i < maclen && i < 32; i++) {
                    mac_hex[i * 2]     = hx[mac[i] >> 4];
                    mac_hex[i * 2 + 1] = hx[mac[i] & 0x0F];
                }
                mac_hex[64] = '\0';
                char auth_msg[256];
                snprintf(auth_msg, sizeof(auth_msg),
                         "{\"type\":\"auth\",\"hmac\":\"%s\",\"client\":\"ashwire\"}\n",
                         mac_hex);
                if (pconn_send_all(&conn, auth_msg, strlen(auth_msg)) != 0) {
                    auth_fatal = 1;
                } else {
                    char resp[512] = {0};
                    int rlen = pconn_readline(&conn, resp, sizeof(resp), &sl->run);
                    char rtype[32] = {0};
                    if (rlen <= 0 || !json_get_str(resp, "type", rtype, sizeof(rtype)) ||
                        strcmp(rtype, "auth_ok") != 0) {
                        auth_fatal = 1;
                        platform_mutex_lock(&g_plock);
                        sl->connected = 0;
                        sl->state = PROBE_STATE_AUTH_FAILED;
                        snprintf(sl->status, sizeof(sl->status), "Authentication failed (invalid token)");
                        push_log_locked(sl->name, "AUTH FAILED — check sensor token");
                        platform_mutex_unlock(&g_plock);
                    } else {
                        char sname[32] = {0};
                        if (json_get_str(resp, "sensor", sname, sizeof(sname)) && sname[0]) {
                            platform_mutex_lock(&g_plock);
                            if (!sl->name[0]) snprintf(sl->name, sizeof(sl->name), "%.31s", sname);
                            platform_mutex_unlock(&g_plock);
                        }
                    }
                }
#else
                auth_fatal = 1;
#endif
            } else if (use_tcp) {
                /* Remote TCP/TLS sensors MUST authenticate via challenge-response */
                auth_fatal = 1;
                platform_mutex_lock(&g_plock);
                sl->connected = 0;
                sl->state = PROBE_STATE_AUTH_FAILED;
                snprintf(sl->status, sizeof(sl->status),
                         "Authentication failed (remote sensor skipped challenge)");
                push_log_locked(sl->name, "AUTH FAILED — remote TCP/TLS sensor sent no challenge");
                platform_mutex_unlock(&g_plock);
            } else {
                /* Open local unix socket sent status/event directly */
                ingest_probe_line(sl, first);
            }
        } else {
            auth_fatal = -1; /* transient drop */
        }

        if (auth_fatal == 1) {
#ifdef HAVE_OPENSSL
            if (conn.ssl) { SSL_shutdown(conn.ssl); SSL_free(conn.ssl); }
            if (ctx) SSL_CTX_free(ctx);
#endif
            close(fd);
            platform_mutex_lock(&g_plock);
            sl->fd = -1;
            platform_mutex_unlock(&g_plock);
            sl->run = 0;
            return NULL;
        }

        if (auth_fatal == 0) {
            backoff_ms = 1000;
            platform_mutex_lock(&g_plock);
            sl->connected = 1;
            sl->state = PROBE_STATE_CONNECTED;
            sl->reconnect_attempts = 0;
            snprintf(sl->status, sizeof(sl->status), "%s connected to %.64s",
                     conn.is_tls ? "TLS 1.3" : "Socket", ep);
            platform_mutex_unlock(&g_plock);

            char buf[4096];
            size_t acap = 8192;
            char *acc = (char *)malloc(acap);
            size_t alen = 0;
            while (sl->run && acc) {
                /* Flush any queued on-demand PCAP pull command exclusively on this I/O thread */
                if (sl->pcap_sync_init) {
                    char tx_cmd[256] = "";
                    int has_tx = 0;
                    pthread_mutex_lock(&sl->pcap_mu);
                    if (sl->pcap_tx_pending) {
                        snprintf(tx_cmd, sizeof(tx_cmd), "%s", sl->pcap_tx_cmd);
                        sl->pcap_tx_pending = 0;
                        has_tx = 1;
                    }
                    pthread_mutex_unlock(&sl->pcap_mu);
                    if (has_tx && pconn_send_all(&conn, tx_cmd, strlen(tx_cmd)) != 0)
                        break;
                }

                int readable = 0;
#ifdef HAVE_OPENSSL
                if (conn.is_tls && conn.ssl && SSL_pending(conn.ssl) > 0) readable = 1;
#endif
                if (!readable) {
                    struct pollfd pf = {.fd = conn.fd, .events = POLLIN};
                    int sr = poll(&pf, 1, 80); /* 80 ms poll so TX commands dispatch promptly */
                    if (sr < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (sr == 0) continue;
                }

                ssize_t n = pconn_recv(&conn, buf, sizeof(buf) - 1);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        platform_sleep_ms(20);
                        continue;
                    }
                    break;
                }
                if (n == 0) break;
                for (ssize_t i = 0; i < n; i++) {
                    if (buf[i] == '\n' || buf[i] == '\r') {
                        if (alen > 0) {
                            acc[alen] = '\0';
                            ingest_probe_line(sl, acc);
                            alen = 0;
                        }
                    } else {
                        if (alen + 2 >= acap && acap < 4 * 1024 * 1024) {
                            size_t ncap = acap * 2;
                            if (ncap > 4 * 1024 * 1024) ncap = 4 * 1024 * 1024;
                            char *nacc = (char *)realloc(acc, ncap);
                            if (nacc) { acc = nacc; acap = ncap; }
                        }
                        if (alen + 1 < acap) acc[alen++] = buf[i];
                    }
                }
            }
            free(acc);
            /* Wake any pending PCAP pull waiter on disconnect */
            if (sl->pcap_sync_init) {
                pthread_mutex_lock(&sl->pcap_mu);
                if (sl->pcap_pending && !sl->pcap_done) {
                    snprintf(sl->pcap_err, sizeof(sl->pcap_err), "Probe disconnected");
                    sl->pcap_ok = 0;
                    sl->pcap_done = 1;
                    pthread_cond_signal(&sl->pcap_cv);
                }
                pthread_mutex_unlock(&sl->pcap_mu);
            }
        }

#ifdef HAVE_OPENSSL
        if (conn.ssl) { SSL_shutdown(conn.ssl); SSL_free(conn.ssl); }
        if (ctx) SSL_CTX_free(ctx);
#endif
        close(fd);
        platform_mutex_lock(&g_plock);
        sl->fd = -1;
        sl->connected = 0;
        if (sl->run) {
            sl->state = PROBE_STATE_RECONNECTING;
            sl->reconnect_attempts++;
            snprintf(sl->status, sizeof(sl->status),
                     "Disconnected — reconnecting (#%d)", sl->reconnect_attempts);
        } else {
            sl->state = PROBE_STATE_IDLE;
            snprintf(sl->status, sizeof(sl->status), "Disconnected");
        }
        platform_mutex_unlock(&g_plock);

        if (sl->run) {
            for (int w = 0; w < backoff_ms && sl->run; w += 100) platform_sleep_ms(100);
            if (backoff_ms < 15000) backoff_ms *= 2;
        }
    }
    return NULL;
}

/* ---------- Public Lifecycle & Multi-Sensor API ---------- */

void probe_client_init(void) {
    signal(SIGPIPE, SIG_IGN);
    plock_ensure();
    platform_mutex_lock(&g_plock);
    memset(g_slots, 0, sizeof(g_slots));
    for (int i = 0; i < PROBE_MAX_SENSORS; i++) g_slots[i].fd = -1;
    g_log_count = 0;
    platform_mutex_unlock(&g_plock);
}

static void stop_slot(int idx) {
    if (idx < 0 || idx >= PROBE_MAX_SENSORS) return;
    platform_mutex_lock(&g_plock);
    if (!g_slots[idx].in_use) { platform_mutex_unlock(&g_plock); return; }
    g_slots[idx].run = 0;
    int fd = g_slots[idx].fd;
    int live = g_slots[idx].th_live;
    platform_thread_t th = g_slots[idx].th;
    platform_mutex_unlock(&g_plock);

    if (fd >= 0) shutdown(fd, SHUT_RDWR);
    if (live) platform_thread_join(th);

    platform_mutex_lock(&g_plock);
    g_slots[idx].th_live = 0;
    g_slots[idx].connected = 0;
    g_slots[idx].state = PROBE_STATE_IDLE;
    g_slots[idx].fd = -1;
    snprintf(g_slots[idx].status, sizeof(g_slots[idx].status), "Disconnected");
    platform_mutex_unlock(&g_plock);
}

int probe_client_add_sensor(const char *name, int use_tcp, const char *endpoint,
                            int use_tls, const char *token, const char *cert_pin) {
    if (!endpoint || !endpoint[0]) return -1;
    plock_ensure();

    platform_mutex_lock(&g_plock);
    int idx = -1;
    for (int i = 0; i < PROBE_MAX_SENSORS; i++) {
        if (!g_slots[i].in_use) { idx = i; break; }
    }
    if (idx < 0) {
        platform_mutex_unlock(&g_plock);
        return -1;
    }
    ProbeSlot *sl = &g_slots[idx];
    memset(sl, 0, sizeof(*sl));
    sl->in_use = 1;
    sl->id = g_next_id++;
    sl->fd = -1;
    sl->use_tcp = use_tcp ? 1 : 0;
    sl->use_tls = (use_tcp && use_tls) ? 1 : 0;
    snprintf(sl->name, sizeof(sl->name), "%.31s",
             (name && name[0]) ? name : (use_tcp ? "remote" : "local-unix"));
    snprintf(sl->endpoint, sizeof(sl->endpoint), "%.191s", endpoint);
    if (token && token[0]) snprintf(sl->token, sizeof(sl->token), "%.127s", token);
    if (cert_pin && cert_pin[0]) snprintf(sl->cert_pin, sizeof(sl->cert_pin), "%.95s", cert_pin);
    sl->state = PROBE_STATE_CONNECTING;
    snprintf(sl->status, sizeof(sl->status), "Connecting to %.70s...", endpoint);
    pthread_mutex_init(&sl->pcap_mu, NULL);
    pthread_cond_init(&sl->pcap_cv, NULL);
    sl->pcap_sync_init = 1;
    sl->run = 1;
    int id = sl->id;
    if (platform_thread_create(&sl->th, probe_slot_thread, sl) == 0) {
        sl->th_live = 1;
    } else {
        sl->in_use = 0;
        id = -1;
    }
    platform_mutex_unlock(&g_plock);
    return id;
}

int probe_client_disconnect_sensor(int sensor_id) {
    plock_ensure();
    int idx = -1;
    platform_mutex_lock(&g_plock);
    for (int i = 0; i < PROBE_MAX_SENSORS; i++)
        if (g_slots[i].in_use && g_slots[i].id == sensor_id) { idx = i; break; }
    platform_mutex_unlock(&g_plock);
    if (idx < 0) return -1;
    stop_slot(idx);
    return 0;
}

int probe_client_remove_sensor(int sensor_id) {
    plock_ensure();
    int idx = -1;
    platform_mutex_lock(&g_plock);
    for (int i = 0; i < PROBE_MAX_SENSORS; i++)
        if (g_slots[i].in_use && g_slots[i].id == sensor_id) { idx = i; break; }
    platform_mutex_unlock(&g_plock);
    if (idx < 0) return -1;
    stop_slot(idx);
    platform_mutex_lock(&g_plock);
    g_slots[idx].in_use = 0;
    platform_mutex_unlock(&g_plock);
    return 0;
}

int probe_client_get_sensors(ProbeSensorInfo *out, int max) {
    if (!out || max <= 0) return 0;
    plock_ensure();
    int n = 0;
    platform_mutex_lock(&g_plock);
    for (int i = 0; i < PROBE_MAX_SENSORS && n < max; i++) {
        if (!g_slots[i].in_use) continue;
        ProbeSlot *sl = &g_slots[i];
        ProbeSensorInfo *o = &out[n++];
        memset(o, 0, sizeof(*o));
        o->id = sl->id;
        o->active = 1;
        o->connected = sl->connected;
        o->state = sl->state;
        o->use_tcp = sl->use_tcp;
        o->use_tls = sl->use_tls;
        snprintf(o->name, sizeof(o->name), "%s", sl->name);
        snprintf(o->endpoint, sizeof(o->endpoint), "%s", sl->endpoint);
        snprintf(o->cert_fp, sizeof(o->cert_fp), "%s", sl->cert_fp);
        snprintf(o->cert_pin, sizeof(o->cert_pin), "%s", sl->cert_pin);
        o->events_rx = sl->events_rx;
        o->alerts_ingested = sl->alerts_ingested;
        o->remote_packets = sl->remote_packets;
        o->remote_alerts = sl->remote_alerts;
        o->remote_hosts = sl->remote_hosts;
        o->remote_flows = sl->remote_flows;
        o->last_rx_ts = sl->last_rx_ts;
        o->reconnect_attempts = sl->reconnect_attempts;
        snprintf(o->status, sizeof(o->status), "%s", sl->status);
    }
    platform_mutex_unlock(&g_plock);
    return n;
}

int probe_client_request_pcap(int sensor_id, const char *target_ip, int window_sec,
                              char *out_path, size_t out_sz,
                              uint32_t *pkts_out, uint64_t *bytes_out) {
    if (out_path && out_sz) out_path[0] = '\0';
    if (pkts_out) *pkts_out = 0;
    if (bytes_out) *bytes_out = 0;
    if (window_sec <= 0 || window_sec > 300) window_sec = 30;
    plock_ensure();

    int idx = -1;
    platform_mutex_lock(&g_plock);
    for (int i = 0; i < PROBE_MAX_SENSORS; i++) {
        if (g_slots[i].in_use && g_slots[i].id == sensor_id && g_slots[i].connected &&
            g_slots[i].pcap_sync_init) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        platform_mutex_unlock(&g_plock);
        return -1;
    }
    ProbeSlot *sl = &g_slots[idx];
    pthread_mutex_lock(&sl->pcap_mu);
    platform_mutex_unlock(&g_plock);

    /* Sanitize target_ip to prevent JSON injection */
    char safe_ip[46] = {0};
    if (target_ip && target_ip[0]) {
        size_t o = 0;
        for (const char *p = target_ip; *p && o + 1 < sizeof(safe_ip); p++) {
            if (isxdigit((unsigned char)*p) || *p == '.' || *p == ':')
                safe_ip[o++] = *p;
        }
        safe_ip[o] = '\0';
    }
    char req_id[32];
    snprintf(req_id, sizeof(req_id), "r%d_%lld", sensor_id, (long long)time(NULL));
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "{\"type\":\"pcap_pull\",\"req_id\":\"%s\",\"ip\":\"%s\",\"window_sec\":%d}\n",
             req_id, safe_ip, window_sec);

    if (sl->pcap_pending || !sl->in_use || sl->id != sensor_id) {
        pthread_mutex_unlock(&sl->pcap_mu);
        return -1; /* Another PCAP pull already in flight or slot removed */
    }
    sl->pcap_pending = 1;
    sl->pcap_done = 0;
    sl->pcap_ok = 0;
    sl->pcap_path[0] = '\0';
    sl->pcap_err[0] = '\0';
    snprintf(sl->pcap_req_id, sizeof(sl->pcap_req_id), "%s", req_id);
    snprintf(sl->pcap_tx_cmd, sizeof(sl->pcap_tx_cmd), "%s", cmd);
    sl->pcap_tx_pending = 1;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 8;
    while (!sl->pcap_done) {
        if (pthread_cond_timedwait(&sl->pcap_cv, &sl->pcap_mu, &ts) == ETIMEDOUT)
            break;
    }
    int ok = (sl->pcap_done && sl->pcap_ok);
    if (ok) {
        if (out_path && out_sz) snprintf(out_path, out_sz, "%s", sl->pcap_path);
        if (pkts_out) *pkts_out = sl->pcap_pkts;
        if (bytes_out) *bytes_out = sl->pcap_bytes;
    }
    sl->pcap_pending = 0;
    sl->pcap_tx_pending = 0;
    pthread_mutex_unlock(&sl->pcap_mu);
    return ok ? 0 : -1;
}

void probe_client_disconnect(void) {
    if (!g_plock_init) return;
    for (int i = 0; i < PROBE_MAX_SENSORS; i++) {
        stop_slot(i);
        platform_mutex_lock(&g_plock);
        g_slots[i].in_use = 0;
        platform_mutex_unlock(&g_plock);
    }
}

void probe_client_cleanup(void) {
    probe_client_disconnect();
}

int probe_client_connect_ex(const char *name, int use_tcp, const char *endpoint,
                            int use_tls, const char *token, const char *cert_pin) {
    int id = probe_client_add_sensor(name, use_tcp, endpoint, use_tls, token, cert_pin);
    return (id >= 0) ? 0 : -1;
}

int probe_client_connect(int use_tcp, const char *endpoint) {
    probe_client_disconnect();
    const char *tok = getenv("ASHWIRE_PROBE_TOKEN");
    return probe_client_connect_ex(use_tcp ? "remote" : "local-unix",
                                   use_tcp, endpoint, use_tcp ? 1 : 0, tok, NULL);
}

void probe_client_get_state(ProbeClientState *out) {
    if (!out) return;
    plock_ensure();
    memset(out, 0, sizeof(*out));
    platform_mutex_lock(&g_plock);
    int first_idx = -1;
    for (int i = 0; i < PROBE_MAX_SENSORS; i++) {
        if (!g_slots[i].in_use) continue;
        if (first_idx < 0) first_idx = i;
        out->sensor_count++;
        if (g_slots[i].connected) out->connected++;
        out->events_rx += g_slots[i].events_rx;
        out->alerts_ingested += g_slots[i].alerts_ingested;
        if (g_slots[i].last_rx_ts > out->last_rx_ts)
            out->last_rx_ts = g_slots[i].last_rx_ts;
    }
    if (first_idx >= 0) {
        out->use_tcp = g_slots[first_idx].use_tcp;
        snprintf(out->endpoint, sizeof(out->endpoint), "%s", g_slots[first_idx].endpoint);
        if (out->sensor_count == 1)
            snprintf(out->status, sizeof(out->status), "%s", g_slots[first_idx].status);
        else
            snprintf(out->status, sizeof(out->status), "%d/%d sensors connected · %llu alerts ingested",
                     out->connected, out->sensor_count, (unsigned long long)out->alerts_ingested);
    } else {
        snprintf(out->endpoint, sizeof(out->endpoint), "/run/ashwire-probe.sock");
        snprintf(out->status, sizeof(out->status), "Idle — no sensors configured");
    }
    out->line_count = g_log_count;
    for (int i = 0; i < g_log_count; i++)
        snprintf(out->lines[i], sizeof(out->lines[i]), "%s", g_log_lines[i]);
    platform_mutex_unlock(&g_plock);
}
