/*
 * ashwire_probe.c — 24/7 Headless Network Sensor Daemon (TLS 1.3 + HMAC-SHA256 Auth)
 *
 * Separate lightweight CMake target (no GUI). Runs WARDEN IDS in passive capture
 * mode (or offline PCAP replay via --replay) and streams structured JSON-Lines
 * events (status, alarm with direction/MITRE/confidence) over Unix socket and/or
 * authenticated TLS 1.3 TCP.
 */
#include "platform.h"
#include "warden.h"
#include "siphon.h"
#include "siphon_replay.h"
#include "flight_rec.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

#define PROBE_MAX_CLIENTS    32
#define PROBE_DEFAULT_SOCKET "/run/ashwire-probe.sock"

typedef struct {
    int  used;
    int  fd;
    int  is_tls;
#ifdef HAVE_OPENSSL
    SSL *ssl;
#else
    void *ssl;
#endif
} ProbeClient;

typedef struct {
    int  fd;
    int  is_tls;
    int  require_auth;
    int  started;
    pthread_t thr;
} ProbeListener;

static ProbeClient g_clients[PROBE_MAX_CLIENTS];
static pthread_mutex_t g_clients_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_stop = 0;
static time_t g_start_time = 0;
static char g_iface_name[64] = "auto";
static char g_sensor_name[32] = "probe";
static char g_auth_token[128] = "";
static int g_verbose = 1;
static int g_status_interval = 5;
#ifdef HAVE_OPENSSL
static SSL_CTX *g_ssl_ctx = NULL;
#endif

static void probe_on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void probe_json_escape(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!in) return;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            if (o + 2 >= outsz) break;
            out[o++] = ' ';
        } else if (c < 0x20) {
            if (o + 6 >= outsz) break;
            o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static void probe_status_line(char *out, size_t outsz) {
    char iface[128], sname[64];
    probe_json_escape(g_iface_name, iface, sizeof(iface));
    probe_json_escape(g_sensor_name, sname, sizeof(sname));
    long uptime = g_start_time ? (long)(time(NULL) - g_start_time) : 0;
    if (uptime < 0) uptime = 0;
    snprintf(out, outsz,
             "{\"type\":\"status\",\"sensor\":\"%s\",\"uptime\":%ld,\"iface\":\"%s\","
             "\"capture\":\"dpi\",\"packets\":%llu,\"alerts\":%llu,"
             "\"suppressed\":%llu,\"trackers\":%d,\"flows\":%u,\"hosts\":%u,"
             "\"rules\":%d}\n",
             sname, uptime, iface,
             (unsigned long long)g_ids.total_pkts_processed,
             (unsigned long long)g_ids.total_alerts,
             (unsigned long long)g_ids.suppressed_fps,
             g_ids.active_trackers, g_ids.active_flows, g_ids.host_count,
             g_ids.rule_count);
}

static int probe_raw_send(int fd, int is_tls, void *ssl_ptr, const char *line) {
    size_t len = strlen(line), off = 0;
    while (off < len) {
#ifdef HAVE_OPENSSL
        if (is_tls && ssl_ptr) {
            int n = SSL_write((SSL *)ssl_ptr, line + off, (int)(len - off));
            if (n <= 0) return -1;
            off += (size_t)n;
            continue;
        }
#else
        (void)is_tls; (void)ssl_ptr;
#endif
        ssize_t n = send(fd, line + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int probe_raw_readline(int fd, int is_tls, void *ssl_ptr, char *out, size_t outsz) {
    size_t len = 0;
    while (len + 1 < outsz) {
        char ch;
        ssize_t n;
#ifdef HAVE_OPENSSL
        if (is_tls && ssl_ptr) {
            n = SSL_read((SSL *)ssl_ptr, &ch, 1);
        } else
#else
        (void)is_tls; (void)ssl_ptr;
#endif
        {
            n = recv(fd, &ch, 1, 0);
        }
        if (n <= 0) return -1;
        if (ch == '\n') { out[len] = '\0'; return (int)len; }
        if (ch != '\r') out[len++] = ch;
    }
    out[len] = '\0';
    return (int)len;
}

static int probe_send_locked(int idx, const char *line) {
    ProbeClient *c = &g_clients[idx];
    if (!c->used || c->fd < 0) return -1;
    return probe_raw_send(c->fd, c->is_tls, c->ssl, line);
}

static void probe_close_locked(int idx) {
    ProbeClient *c = &g_clients[idx];
    if (!c->used) return;
#ifdef HAVE_OPENSSL
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
#endif
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    c->used = 0;
    c->is_tls = 0;
}

static void probe_broadcast(const char *line) {
    if (!line || !line[0]) return;
    pthread_mutex_lock(&g_clients_mu);
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++) {
        if (!g_clients[i].used) continue;
        if (probe_send_locked(i, line) != 0) probe_close_locked(i);
    }
    pthread_mutex_unlock(&g_clients_mu);
}

static void probe_send_status_one(int idx) {
    char line[1024];
    probe_status_line(line, sizeof(line));
    pthread_mutex_lock(&g_clients_mu);
    if (probe_send_locked(idx, line) != 0) probe_close_locked(idx);
    pthread_mutex_unlock(&g_clients_mu);
}

static int probe_register_client(int fd, int is_tls, void *ssl) {
    pthread_mutex_lock(&g_clients_mu);
    int idx = -1;
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++) {
        if (!g_clients[i].used) {
            idx = i;
            g_clients[i].used = 1;
            g_clients[i].fd = fd;
            g_clients[i].is_tls = is_tls;
#ifdef HAVE_OPENSSL
            g_clients[i].ssl = (SSL *)ssl;
#else
            g_clients[i].ssl = NULL;
            (void)ssl;
#endif
            break;
        }
    }
    pthread_mutex_unlock(&g_clients_mu);
    return idx;
}

/* Perform HMAC-SHA256 challenge-response handshake. Returns 0 on success, -1 on failure. */
static int probe_authenticate_client(int fd, int is_tls, void *ssl) {
#ifdef HAVE_OPENSSL
    unsigned char rbytes[16];
    if (RAND_bytes(rbytes, sizeof(rbytes)) != 1) return -1;
    static const char hx[] = "0123456789abcdef";
    char nonce[33];
    for (int i = 0; i < 16; i++) {
        nonce[i * 2]     = hx[rbytes[i] >> 4];
        nonce[i * 2 + 1] = hx[rbytes[i] & 0x0F];
    }
    nonce[32] = '\0';

    char sname[64];
    probe_json_escape(g_sensor_name, sname, sizeof(sname));
    char ch_line[256];
    snprintf(ch_line, sizeof(ch_line),
             "{\"type\":\"challenge\",\"nonce\":\"%s\",\"sensor\":\"%s\",\"auth_required\":1}\n",
             nonce, sname);
    if (probe_raw_send(fd, is_tls, ssl, ch_line) != 0) return -1;

    char resp[512];
    if (probe_raw_readline(fd, is_tls, ssl, resp, sizeof(resp)) <= 0) return -1;

    const char *hp = strstr(resp, "\"hmac\":\"");
    if (!hp) {
        probe_raw_send(fd, is_tls, ssl, "{\"type\":\"auth_err\",\"reason\":\"missing_hmac\"}\n");
        return -1;
    }
    hp += 8;
    char client_hmac[65];
    size_t k = 0;
    while (hp[k] && hp[k] != '"' && k < 64) { client_hmac[k] = hp[k]; k++; }
    client_hmac[k] = '\0';

    unsigned char expected[32];
    unsigned int elen = 0;
    HMAC(EVP_sha256(), g_auth_token, (int)strlen(g_auth_token),
         (const unsigned char *)nonce, strlen(nonce), expected, &elen);
    char exp_hex[65];
    for (unsigned int i = 0; i < elen && i < 32; i++) {
        exp_hex[i * 2]     = hx[expected[i] >> 4];
        exp_hex[i * 2 + 1] = hx[expected[i] & 0x0F];
    }
    exp_hex[64] = '\0';

    if (k != 64 || CRYPTO_memcmp(client_hmac, exp_hex, 64) != 0) {
        probe_raw_send(fd, is_tls, ssl, "{\"type\":\"auth_err\",\"reason\":\"invalid_token\"}\n");
        if (g_verbose) fprintf(stderr, "[PROBE] Rejected unauthenticated client (bad token)\n");
        return -1;
    }

    char ok_line[160];
    snprintf(ok_line, sizeof(ok_line),
             "{\"type\":\"auth_ok\",\"sensor\":\"%s\"}\n", sname);
    if (probe_raw_send(fd, is_tls, ssl, ok_line) != 0) return -1;
    return 0;
#else
    (void)fd; (void)is_tls; (void)ssl;
    return -1;
#endif
}

static void probe_alert_cb(const IdsGuiAlert *a, uint64_t seq, void *user) {
    (void)user;
    if (!a) return;
    char sig[256], desc[512], sev[64], ts[96], src[96], dst[96];
    char mtac[96], mid[48], sname[64];
    probe_json_escape(a->sig_name, sig, sizeof(sig));
    probe_json_escape(a->description, desc, sizeof(desc));
    probe_json_escape(a->severity, sev, sizeof(sev));
    probe_json_escape(a->timestamp, ts, sizeof(ts));
    probe_json_escape(a->src_ip, src, sizeof(src));
    probe_json_escape(a->dst_ip, dst, sizeof(dst));
    probe_json_escape(a->mitre_tactic, mtac, sizeof(mtac));
    probe_json_escape(a->mitre_id, mid, sizeof(mid));
    probe_json_escape(g_sensor_name, sname, sizeof(sname));
    char line[2048];
    snprintf(line, sizeof(line),
             "{\"type\":\"alarm\",\"sensor\":\"%s\",\"seq\":%llu,\"ts\":\"%s\",\"sig\":\"%s\","
             "\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,"
             "\"score\":%.2f,\"severity\":\"%s\",\"confidence\":%u,\"direction\":%u,"
             "\"mitre_tactic\":\"%s\",\"mitre_id\":\"%s\",\"description\":\"%s\"}\n",
             sname, (unsigned long long)seq, ts, sig, src, dst,
             (unsigned)a->src_port, (unsigned)a->dst_port, a->score,
             sev, (unsigned)a->confidence, (unsigned)a->direction,
             mtac, mid, desc);
    probe_broadcast(line);
    if (g_verbose)
        fprintf(stderr, "[PROBE][ALARM] #%llu [%s] %s %s -> %s\n",
                (unsigned long long)seq, a->severity, a->sig_name, a->src_ip, a->dst_ip);
}

static void *probe_accept_thread(void *arg) {
    ProbeListener *l = (ProbeListener *)arg;
    while (!g_stop && l->fd >= 0) {
        struct pollfd pfd = { .fd = l->fd, .events = POLLIN, .revents = 0 };
        int r = poll(&pfd, 1, 200);
        if (r <= 0 || !(pfd.revents & POLLIN)) continue;
        int cfd = accept(l->fd, NULL, NULL);
        if (cfd < 0) continue;
        struct timeval io = {3, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));

        void *ssl = NULL;
#ifdef HAVE_OPENSSL
        if (l->is_tls) {
            if (!g_ssl_ctx) { close(cfd); continue; }
            SSL *s = SSL_new(g_ssl_ctx);
            if (!s) { close(cfd); continue; }
            SSL_set_fd(s, cfd);
            if (SSL_accept(s) != 1) {
                SSL_free(s);
                close(cfd);
                continue;
            }
            ssl = s;
        }
#else
        if (l->is_tls) { close(cfd); continue; }
#endif
        if (l->require_auth && g_auth_token[0]) {
            if (probe_authenticate_client(cfd, l->is_tls, ssl) != 0) {
#ifdef HAVE_OPENSSL
                if (ssl) { SSL_shutdown((SSL *)ssl); SSL_free((SSL *)ssl); }
#endif
                close(cfd);
                continue;
            }
        }
        int idx = probe_register_client(cfd, l->is_tls, ssl);
        if (idx < 0) {
#ifdef HAVE_OPENSSL
            if (ssl) { SSL_free((SSL *)ssl); ssl = NULL; }
#endif
            close(cfd);
            continue;
        }
        probe_send_status_one(idx);
    }
    return NULL;
}

/* ---------- Faz 3: Real 5-Tuple Delta Flow Export + On-Demand Remote PCAP Pull ---------- */
#define PROBE_MAX_FLOW_DELTAS 256
#define PROBE_MAX_PCAP_BYTES  (2 * 1024 * 1024)

typedef struct {
    int      used;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint64_t last_pkts;
    uint64_t last_bytes;
    time_t   last_seen;
} ProbeFlowDelta;

static ProbeFlowDelta g_flow_deltas[PROBE_MAX_FLOW_DELTAS];

static void probe_broadcast_flows(void) {
    IdsFlowSnapshot snaps[128];
    int n = ids_get_flows_snapshot(snaps, 128);
    if (n <= 0) return;
    char sname[64];
    probe_json_escape(g_sensor_name, sname, sizeof(sname));
    time_t now = time(NULL);

    for (int i = 0; i < n; i++) {
        const IdsFlowSnapshot *f = &snaps[i];
        int slot = -1, empty = -1, oldest = 0;
        for (int k = 0; k < PROBE_MAX_FLOW_DELTAS; k++) {
            ProbeFlowDelta *d = &g_flow_deltas[k];
            if (d->used && d->src_port == f->src_port && d->dst_port == f->dst_port &&
                d->proto == f->proto &&
                strcmp(d->src_ip, f->src_ip) == 0 && strcmp(d->dst_ip, f->dst_ip) == 0) {
                slot = k;
                break;
            }
            if (!d->used && empty < 0) empty = k;
            if (d->used && g_flow_deltas[oldest].used && d->last_seen < g_flow_deltas[oldest].last_seen)
                oldest = k;
        }
        uint64_t dp = f->pkt_count, db = f->byte_count;
        if (slot >= 0) {
            ProbeFlowDelta *d = &g_flow_deltas[slot];
            dp = (f->pkt_count >= d->last_pkts) ? (f->pkt_count - d->last_pkts) : f->pkt_count;
            db = (f->byte_count >= d->last_bytes) ? (f->byte_count - d->last_bytes) : f->byte_count;
            d->last_pkts  = f->pkt_count;
            d->last_bytes = f->byte_count;
            d->last_seen  = now;
        } else {
            int idx = (empty >= 0) ? empty : oldest;
            ProbeFlowDelta *d = &g_flow_deltas[idx];
            memset(d, 0, sizeof(*d));
            d->used = 1;
            snprintf(d->src_ip, sizeof(d->src_ip), "%.45s", f->src_ip);
            snprintf(d->dst_ip, sizeof(d->dst_ip), "%.45s", f->dst_ip);
            d->src_port   = f->src_port;
            d->dst_port   = f->dst_port;
            d->proto      = f->proto;
            d->last_pkts  = f->pkt_count;
            d->last_bytes = f->byte_count;
            d->last_seen  = now;
        }
        if (dp == 0 && db == 0) continue;
        char fline[512];
        snprintf(fline, sizeof(fline),
                 "{\"type\":\"flow\",\"sensor\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\","
                 "\"sport\":%u,\"dport\":%u,\"proto\":%u,\"packets\":%llu,\"bytes\":%llu}\n",
                 sname, f->src_ip, f->dst_ip,
                 (unsigned)f->src_port, (unsigned)f->dst_port, (unsigned)f->proto,
                 (unsigned long long)dp, (unsigned long long)db);
        probe_broadcast(fline);
    }
}

static size_t probe_b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16);
        if (i + 1 < len) v |= ((uint32_t)in[i + 1] << 8);
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = tbl[(v >> 18) & 0x3Fu];
        out[o++] = tbl[(v >> 12) & 0x3Fu];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3Fu] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 0x3Fu] : '=';
    }
    out[o] = '\0';
    return o;
}

static int probe_json_extract_str(const char *json, const char *key, char *out, size_t outsz) {
    if (!json || !key || !out || outsz == 0) return 0;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < outsz) out[o++] = *p++;
    out[o] = '\0';
    return 1;
}

static void probe_handle_cmd_locked(int idx, const char *line) {
    if (!line || !strstr(line, "\"pcap_pull\"")) return;
    char req_id[64] = "", ip[46] = "";
    probe_json_extract_str(line, "req_id", req_id, sizeof(req_id));
    probe_json_extract_str(line, "ip", ip, sizeof(ip));
    int win = 30;
    const char *wp = strstr(line, "\"window_sec\":");
    if (wp) {
        int v = atoi(wp + 13);
        if (v > 0 && v <= 300) win = v;
    }

    char tmp_path[] = "/tmp/ashwire_probe_pull_XXXXXX";
    int tfd = mkstemp(tmp_path);
    if (tfd < 0) {
        char errl[256];
        snprintf(errl, sizeof(errl),
                 "{\"type\":\"pcap_err\",\"req_id\":\"%s\",\"reason\":\"Failed to create temp PCAP file\"}\n",
                 req_id);
        probe_send_locked(idx, errl);
        return;
    }
    chmod(tmp_path, 0600);
    close(tfd);
    uint32_t pkts = 0;
    if (flight_rec_dump_ondemand(ip[0] ? ip : NULL, win, tmp_path, &pkts) != 0) {
        unlink(tmp_path);
        char errl[256];
        snprintf(errl, sizeof(errl),
                 "{\"type\":\"pcap_err\",\"req_id\":\"%s\",\"reason\":\"No matching packets in Flight Recorder\"}\n",
                 req_id);
        probe_send_locked(idx, errl);
        return;
    }

    FILE *f = fopen(tmp_path, "rb");
    if (!f) {
        unlink(tmp_path);
        return;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > PROBE_MAX_PCAP_BYTES) {
        fclose(f);
        unlink(tmp_path);
        char errl[256];
        snprintf(errl, sizeof(errl),
                 "{\"type\":\"pcap_err\",\"req_id\":\"%s\",\"reason\":\"PCAP exceeds 2MB transfer cap\"}\n",
                 req_id);
        probe_send_locked(idx, errl);
        return;
    }

    uint8_t *raw = (uint8_t *)malloc((size_t)sz);
    size_t b64_cap = ((size_t)sz + 3) * 4 / 3 + 256;
    char *msg = (char *)malloc(b64_cap);
    if (raw && msg && fread(raw, 1, (size_t)sz, f) == (size_t)sz) {
        int hdr_len = snprintf(msg, b64_cap,
                               "{\"type\":\"pcap_data\",\"req_id\":\"%s\",\"packets\":%u,\"bytes\":%ld,\"b64\":\"",
                               req_id, (unsigned)pkts, sz);
        size_t b64_len = probe_b64_encode(raw, (size_t)sz, msg + hdr_len);
        memcpy(msg + hdr_len + b64_len, "\"}\n", 4);
        if (probe_send_locked(idx, msg) != 0) probe_close_locked(idx);
    }
    free(raw);
    free(msg);
    fclose(f);
    unlink(tmp_path);
}

static void probe_poll_client_cmds(void) {
    pthread_mutex_lock(&g_clients_mu);
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++) {
        if (!g_clients[i].used || g_clients[i].fd < 0) continue;
        struct pollfd pfd = { .fd = g_clients[i].fd, .events = POLLIN, .revents = 0 };
        int ready = (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)));
#ifdef HAVE_OPENSSL
        if (!ready && g_clients[i].is_tls && g_clients[i].ssl && SSL_pending(g_clients[i].ssl) > 0)
            ready = 1;
#endif
        if (!ready) continue;
        char cmd[512];
        int r = probe_raw_readline(g_clients[i].fd, g_clients[i].is_tls, g_clients[i].ssl,
                                   cmd, sizeof(cmd));
        if (r <= 0) {
            probe_close_locked(i);
        } else {
            probe_handle_cmd_locked(i, cmd);
        }
    }
    pthread_mutex_unlock(&g_clients_mu);
}

static void *probe_status_thread(void *arg) {
    (void)arg;
    int ticks = 0;
    int interval = g_status_interval > 0 ? g_status_interval : 5;
    while (!g_stop) {
        probe_poll_client_cmds();
        platform_sleep_ms(50);
        ticks++;
        if (ticks >= interval * 20) {
            ticks = 0;
            char line[1024];
            probe_status_line(line, sizeof(line));
            probe_broadcast(line);
            probe_broadcast_flows();
        }
    }
    return NULL;
}

#ifdef HAVE_OPENSSL
/* Generate an ephemeral in-memory self-signed RSA-2048 cert for zero-config TLS */
static int probe_init_ephemeral_tls(SSL_CTX *ctx, char *fp_out, size_t fpsz) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL;
    int ok = -1;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        goto done;
    }
    x509 = X509_new();
    if (!x509) goto done;
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), (long)time(NULL));
    X509_gmtime_adj(X509_get_notBefore(x509), -60);
    X509_gmtime_adj(X509_get_notAfter(x509), 365L * 24L * 3600L);
    X509_set_pubkey(x509, pkey);
    X509_NAME *name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)g_sensor_name, -1, -1, 0);
    X509_set_issuer_name(x509, name);
    if (X509_sign(x509, pkey, EVP_sha256()) == 0) goto done;

    if (SSL_CTX_use_certificate(ctx, x509) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, pkey) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1)
        goto done;

    if (fp_out && fpsz >= 65) {
        unsigned char md[32];
        unsigned int mdlen = 0;
        if (X509_digest(x509, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
            static const char hx[] = "0123456789abcdef";
            for (int i = 0; i < 32; i++) {
                fp_out[i * 2]     = hx[md[i] >> 4];
                fp_out[i * 2 + 1] = hx[md[i] & 0x0F];
            }
            fp_out[64] = '\0';
        }
    }
    ok = 0;
done:
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    if (kctx) EVP_PKEY_CTX_free(kctx);
    return ok;
}
#endif

static int probe_bind_unix(const char *path) {
    if (!path || !path[0]) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    unlink(path);
    mode_t old_umask = umask(0077);
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_umask);
    if (rc != 0) { close(fd); return -1; }
    chmod(path, 0660);
    if (listen(fd, 8) != 0) { close(fd); unlink(path); return -1; }
    return fd;
}

static int probe_bind_tcp(const char *host, int port) {
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    const char *h = (host && host[0]) ? host : "127.0.0.1";
    if (getaddrinfo(h, portstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 8) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void probe_usage(const char *argv0) {
    printf(
        "Usage: %s [OPTIONS]\n"
        "  --name <id>             Sensor name (default: hostname)\n"
        "  --iface <name>          Capture interface (default: auto)\n"
        "  --scope <ip,ip,...>     Watchlist scope (empty = all traffic)\n"
        "  --unix-socket <path|none> Unix socket path (default: %s)\n"
        "  --tls-port <port>       Authenticated TLS 1.3 TCP port (0 = off)\n"
        "  --tls-bind <ip>         TLS TCP bind address (default: 127.0.0.1)\n"
        "  --tls-cert <file>       TLS certificate PEM (optional: auto-generated if omitted)\n"
        "  --tls-key <file>        TLS private key PEM (optional: auto-generated if omitted)\n"
        "  --token <secret>        Shared HMAC-SHA256 auth token (or ASHWIRE_PROBE_TOKEN)\n"
        "  --local-ip/--local-mac  Local IP/MAC context\n"
        "  --gateway-ip/--gateway-mac Gateway IP/MAC context\n"
        "  --status-interval <sec> Periodic status interval (default: 5)\n"
        "  --duration <sec>        Run duration (0 = infinite)\n"
        "  --replay <pcap>         Replay offline PCAP file after 1s warmup (testing/forensics)\n"
        "  --quiet                 Suppress stderr alert/status logs\n"
        "  --help                  Show this help\n",
        argv0, PROBE_DEFAULT_SOCKET);
}

int main(int argc, char *argv[]) {
    const char *iface = NULL;
    const char *scope_arg = NULL;
    const char *unix_path = PROBE_DEFAULT_SOCKET;
    int unix_path_explicit = 0;
    const char *tls_bind = "127.0.0.1";
    int tls_port = 0;
    const char *tls_cert = NULL;
    const char *tls_key = NULL;
    const char *token_arg = getenv("ASHWIRE_PROBE_TOKEN");
    const char *name_arg = NULL;
    const char *replay_pcap = NULL;
    const char *local_ip = NULL;
    const char *local_mac = NULL;
    const char *gateway_ip = NULL;
    const char *gateway_mac = NULL;
    int duration = 0;

    if (gethostname(g_sensor_name, sizeof(g_sensor_name) - 1) != 0 || !g_sensor_name[0])
        snprintf(g_sensor_name, sizeof(g_sensor_name), "probe");
    g_sensor_name[sizeof(g_sensor_name) - 1] = '\0';

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            probe_usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--name") && i + 1 < argc) name_arg = argv[++i];
        else if (!strcmp(argv[i], "--iface") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "--scope") && i + 1 < argc) scope_arg = argv[++i];
        else if (!strcmp(argv[i], "--unix-socket") && i + 1 < argc) {
            unix_path = argv[++i];
            unix_path_explicit = 1;
        } else if (!strcmp(argv[i], "--tls-port") && i + 1 < argc) tls_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--tls-bind") && i + 1 < argc) tls_bind = argv[++i];
        else if (!strcmp(argv[i], "--tls-cert") && i + 1 < argc) tls_cert = argv[++i];
        else if (!strcmp(argv[i], "--tls-key") && i + 1 < argc) tls_key = argv[++i];
        else if (!strcmp(argv[i], "--token") && i + 1 < argc) token_arg = argv[++i];
        else if (!strcmp(argv[i], "--replay") && i + 1 < argc) replay_pcap = argv[++i];
        else if (!strcmp(argv[i], "--local-ip") && i + 1 < argc) local_ip = argv[++i];
        else if (!strcmp(argv[i], "--local-mac") && i + 1 < argc) local_mac = argv[++i];
        else if (!strcmp(argv[i], "--gateway-ip") && i + 1 < argc) gateway_ip = argv[++i];
        else if (!strcmp(argv[i], "--gateway-mac") && i + 1 < argc) gateway_mac = argv[++i];
        else if (!strcmp(argv[i], "--status-interval") && i + 1 < argc) g_status_interval = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--quiet")) g_verbose = 0;
        else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            probe_usage(argv[0]);
            return 2;
        }
    }
    if (name_arg && name_arg[0]) snprintf(g_sensor_name, sizeof(g_sensor_name), "%.31s", name_arg);
    if (g_status_interval < 1) g_status_interval = 5;
    if (tls_port > 65535 || tls_port < 0) { fprintf(stderr, "Invalid TLS port\n"); return 2; }
    if ((tls_cert && !tls_key) || (!tls_cert && tls_key)) {
        fprintf(stderr, "--tls-cert and --tls-key must be provided together\n");
        return 2;
    }

    if (token_arg && token_arg[0]) {
        snprintf(g_auth_token, sizeof(g_auth_token), "%.127s", token_arg);
    } else if (tls_port > 0) {
#ifdef HAVE_OPENSSL
        unsigned char tb[16];
        RAND_bytes(tb, sizeof(tb));
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 16; i++) {
            g_auth_token[i * 2]     = hx[tb[i] >> 4];
            g_auth_token[i * 2 + 1] = hx[tb[i] & 0x0F];
        }
        g_auth_token[32] = '\0';
        fprintf(stderr, "[PROBE] Auto-generated auth token: %s\n", g_auth_token);
#endif
    }

    if (iface && iface[0]) snprintf(g_iface_name, sizeof(g_iface_name), "%.63s", iface);
    else snprintf(g_iface_name, sizeof(g_iface_name), "auto");

    if (geteuid() != 0 && g_verbose && !replay_pcap)
        fprintf(stderr, "[PROBE] Running without root; falling back to procfs if pcap lacks capabilities.\n");
    if (platform_init() != 0) { fprintf(stderr, "Platform initialization failed\n"); return 1; }
    full_monitor_set_ring_capacity(512);
    full_monitor_init();
    ids_init();
    flight_rec_init();
    ids_register_alert_cb(probe_alert_cb, NULL);

    if (scope_arg && scope_arg[0]) {
        static char store[IDS_SCOPE_MAX][16];
        const char *ips[IDS_SCOPE_MAX];
        int n = 0;
        char *copy = strdup(scope_arg);
        if (copy) {
            char *save = NULL;
            for (char *tok = strtok_r(copy, ",", &save); tok && n < IDS_SCOPE_MAX;
                 tok = strtok_r(NULL, ",", &save)) {
                while (*tok == ' ') tok++;
                if (!tok[0]) continue;
                snprintf(store[n], sizeof(store[n]), "%.15s", tok);
                ips[n] = store[n];
                n++;
            }
            free(copy);
        }
        ids_scope_set(ips, n);
    } else {
        ids_scope_set_allow_all(1);
    }

    char own_mac[32] = {0};
    if (!local_mac && full_monitor_own_mac(own_mac, sizeof(own_mac)) == 0 && own_mac[0])
        local_mac = own_mac;
    ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);

    signal(SIGINT, probe_on_signal);
    signal(SIGTERM, probe_on_signal);
    signal(SIGPIPE, SIG_IGN);

    g_start_time = time(NULL);
    if (!replay_pcap) {
        full_monitor_start(iface);
    }

    int unix_fd = -1;
    char fallback_sock[128] = {0};
    if (strcmp(unix_path, "none") != 0) {
        unix_fd = probe_bind_unix(unix_path);
        if (unix_fd < 0 && !unix_path_explicit) {
            snprintf(fallback_sock, sizeof(fallback_sock), "/tmp/ashwire-probe-%u.sock",
                     (unsigned)getuid());
            unix_fd = probe_bind_unix(fallback_sock);
            if (unix_fd >= 0) unix_path = fallback_sock;
        }
        if (unix_fd < 0 && tls_port <= 0) {
            fprintf(stderr, "[PROBE] Failed to open Unix socket: %s\n", unix_path);
            full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
            return 1;
        }
    }

    char fp_hex[65] = {0};
#ifdef HAVE_OPENSSL
    if (tls_port > 0) {
        g_ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!g_ssl_ctx || SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION) != 1) {
            fprintf(stderr, "[PROBE] TLS context init failed\n");
            if (g_ssl_ctx) { SSL_CTX_free(g_ssl_ctx); g_ssl_ctx = NULL; }
            if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
            full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
            return 1;
        }
        int cert_ok = 0;
        if (tls_cert && tls_key) {
            if (SSL_CTX_use_certificate_chain_file(g_ssl_ctx, tls_cert) == 1 &&
                SSL_CTX_use_PrivateKey_file(g_ssl_ctx, tls_key, SSL_FILETYPE_PEM) == 1 &&
                SSL_CTX_check_private_key(g_ssl_ctx) == 1) {
                cert_ok = 1;
            }
        } else {
            if (probe_init_ephemeral_tls(g_ssl_ctx, fp_hex, sizeof(fp_hex)) == 0)
                cert_ok = 1;
        }
        if (!cert_ok) {
            fprintf(stderr, "[PROBE] TLS certificate/key setup failed\n");
            SSL_CTX_free(g_ssl_ctx); g_ssl_ctx = NULL;
            if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
            full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
            return 1;
        }
        if (fp_hex[0] && g_verbose)
            fprintf(stderr, "[PROBE] TLS SHA-256 cert fingerprint: %s\n", fp_hex);
    }
#else
    if (tls_port > 0) {
        fprintf(stderr, "[PROBE] TLS TCP requires OpenSSL\n");
        if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
        full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
        return 1;
    }
#endif

    ProbeListener listeners[2];
    memset(listeners, 0, sizeof(listeners));
    int nlisten = 0;
    if (unix_fd >= 0) {
        listeners[nlisten].fd = unix_fd;
        listeners[nlisten].is_tls = 0;
        listeners[nlisten].require_auth = (g_auth_token[0] != '\0') ? 1 : 0;
        if (pthread_create(&listeners[nlisten].thr, NULL, probe_accept_thread, &listeners[nlisten]) == 0) {
            listeners[nlisten].started = 1;
            nlisten++;
        } else {
            close(unix_fd); unlink(unix_path);
        }
    }
    int tls_fd = -1;
    if (tls_port > 0) {
        tls_fd = probe_bind_tcp(tls_bind, tls_port);
        if (tls_fd < 0) {
            if (nlisten == 0) {
                fprintf(stderr, "[PROBE] Failed to bind TLS TCP %s:%d\n", tls_bind, tls_port);
                if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
                full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
                return 1;
            }
            fprintf(stderr, "[PROBE] Failed to bind TLS TCP %s:%d (Unix socket active)\n",
                    tls_bind, tls_port);
        } else {
            listeners[nlisten].fd = tls_fd;
            listeners[nlisten].is_tls = 1;
            listeners[nlisten].require_auth = 1;
            if (pthread_create(&listeners[nlisten].thr, NULL, probe_accept_thread, &listeners[nlisten]) == 0) {
                listeners[nlisten].started = 1;
                nlisten++;
            } else {
                close(tls_fd);
            }
        }
    }
    if (nlisten == 0) {
        fprintf(stderr, "[PROBE] No listening channel could be opened\n");
        full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
        return 1;
    }

    pthread_t status_thr;
    int status_started = 0;
    if (pthread_create(&status_thr, NULL, probe_status_thread, NULL) == 0)
        status_started = 1;

    if (g_verbose) {
        fprintf(stderr, "[PROBE] Running: sensor=%s iface=%s unix=%s tls=%s:%d auth=HMAC-SHA256\n",
                g_sensor_name, g_iface_name,
                unix_fd >= 0 ? unix_path : "off",
                tls_port > 0 ? tls_bind : "off",
                tls_port);
        fflush(stderr);
    }

    int replayed = 0;
    time_t start = time(NULL);
    while (!g_stop) {
        platform_sleep_ms(100);
        if (replay_pcap && !replayed) {
            int ncli = 0;
            pthread_mutex_lock(&g_clients_mu);
            for (int ci = 0; ci < PROBE_MAX_CLIENTS; ci++)
                if (g_clients[ci].used) ncli++;
            pthread_mutex_unlock(&g_clients_mu);
            if (ncli > 0 || (time(NULL) - start) >= 4) {
                replayed = 1;
                platform_sleep_ms(100);
                SiphonReplayStats rst;
                int rrc = siphon_replay_file(replay_pcap, 0, 1, &rst);
                if (g_verbose)
                    fprintf(stderr, "[PROBE][REPLAY] rc=%d pkts=%llu alerts=%llu err=%s\n",
                            rrc, (unsigned long long)rst.packets,
                            (unsigned long long)rst.alerts, rst.err);
            }
        }
        if (duration > 0 && (time(NULL) - start) >= duration) break;
    }

    g_stop = 1;
    for (int i = 0; i < nlisten; i++) {
        if (listeners[i].started) pthread_join(listeners[i].thr, NULL);
    }
    if (status_started) pthread_join(status_thr, NULL);
    pthread_mutex_lock(&g_clients_mu);
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++)
        if (g_clients[i].used) probe_close_locked(i);
    pthread_mutex_unlock(&g_clients_mu);
    for (int i = 0; i < nlisten; i++)
        if (listeners[i].fd >= 0) close(listeners[i].fd);
    if (unix_fd >= 0) unlink(unix_path);
#ifdef HAVE_OPENSSL
    if (g_ssl_ctx) { SSL_CTX_free(g_ssl_ctx); g_ssl_ctx = NULL; }
#endif
    full_monitor_stop();
    full_monitor_cleanup();
    flight_rec_cleanup();
    ids_cleanup();
    platform_cleanup();
    return 0;
}
