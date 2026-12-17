/*
 * arbiter_backend.c — Sprint 5: nftables ek katmani, DoH/DoT ve router API.
 *
 * Tasarim ilkesi: iptables ASHWIRE_SB kodu arbiter.c'de kalir; buradaki
 * nftables kodu onun yaninda ek bir katman olarak calisir. nft yoksa
 * hicbir sey degismez, mevcut iptables akisi aynen devam eder.
 */
#include "arbiter_backend.h"
#include "arbiter_internal.h"
#include "platform.h"
#include "demo.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

/* ==================== Dogrulama (input allowlist) ==================== */

int arbiter_validate_ipv4(const char *ip) {
    struct in_addr a;
    return (ip && ip[0] && inet_pton(AF_INET, ip, &a) == 1) ? 1 : 0;
}

int arbiter_validate_iface(const char *iface) {
    return platform_iface_is_valid(iface);
}

int arbiter_validate_domain(const char *domain) {
    if (!domain || !domain[0] || strlen(domain) >= 160) return 0;
    for (const unsigned char *p = (const unsigned char *)domain; *p; p++) {
        if (!(isalnum(*p) || *p == '.' || *p == '-' || *p == '_' || *p == '*'))
            return 0;
    }
    return 1;
}

int arbiter_validate_hexpattern(const char *pat) {
    if (!pat || !pat[0] || strlen(pat) >= 1024) return 0;
    for (const unsigned char *p = (const unsigned char *)pat; *p; p++) {
        if (!(isxdigit(*p) || *p == '|')) return 0;
    }
    return 1;
}

int arbiter_validate_argv(const char *const argv[]) {
    if (!argv || !argv[0] || !argv[0][0]) return 0;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    static const char *const allowed[] = {
        "iptables", "nft", "tc", "ip", "modprobe", NULL
    };
    int ok = 0;
    for (int i = 0; allowed[i]; i++)
        if (strcmp(base, allowed[i]) == 0) { ok = 1; break; }
    if (!ok) return 0;
    if (argv[0][0] == '/' && strstr(argv[0], "..")) return 0;
    for (int i = 0; argv[i]; i++) {
        size_t len = strlen(argv[i]);
        if (len == 0 || len > 1024) return 0;
        for (size_t k = 0; k < len; k++) {
            unsigned char c = (unsigned char)argv[i][k];
            if (c < 0x20 || c == 0x7f) return 0;   /* CR/LF/kontrol yok */
        }
    }
    return 1;
}

/* ==================== nftables ek katmani ==================== */

static char g_nft_path[PATH_MAX];
static int  g_nft_state = 0;      /* 0=bilinmiyor, 1=var, -1=yok */
static int  g_nft_ready = 0;
static int  g_doh_enabled = 0;
static int  g_doh_applied = 0;

int arbiter_nft_available(void) {
    if (g_nft_state != 0) return g_nft_state == 1;
    static const char *cand[] = {
        "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft", NULL
    };
    for (int i = 0; cand[i]; i++) {
        if (access(cand[i], X_OK) == 0) {
            snprintf(g_nft_path, sizeof(g_nft_path), "%s", cand[i]);
            g_nft_state = 1;
            return 1;
        }
    }
    g_nft_state = -1;
    return 0;
}

static int nft_execv(const char *arg1, ...) {
    if (!g_nft_ready && g_doh_applied == 0 && g_nft_state != 1) {
        if (!arbiter_nft_available()) return -1;
    }
    if (g_nft_state != 1) return -1;
    char *argv[32];
    int n = 0;
    argv[n++] = g_nft_path;
    va_list ap;
    va_start(ap, arg1);
    const char *a = arg1;
    while (a && n < 31) {
        argv[n++] = (char *)a;
        a = va_arg(ap, const char *);
    }
    va_end(ap);
    argv[n] = NULL;
    return dc_exec(argv);
}

int arbiter_nft_init(void) {
    if (!arbiter_nft_available()) return -1;
    if (g_nft_ready) return 0;

    /* Yetim kalmis eski tabloyu temizle; hata normaldir. */
    nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
    if (nft_execv("add", "table", "inet", "ashwire_sb", NULL) != 0)
        return -1;

    const char *hooks[] = { "input", "forward", "output" };
    for (int i = 0; i < 3; i++) {
        if (nft_execv("add", "chain", "inet", "ashwire_sb", hooks[i],
                      "{", "type", "filter", "hook", hooks[i],
                      "priority", "0", ";", "policy", "accept", ";", "}",
                      NULL) != 0) {
            nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
            return -1;
        }
    }
    if (nft_execv("add", "chain", "inet", "ashwire_sb", "ashwire_sb", NULL) != 0 ||
        nft_execv("add", "chain", "inet", "ashwire_sb", "ashwire_doh", NULL) != 0) {
        nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
        return -1;
    }
    for (int i = 0; i < 3; i++) {
        nft_execv("add", "rule", "inet", "ashwire_sb", hooks[i],
                  "jump", "ashwire_sb", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", hooks[i],
                  "jump", "ashwire_doh", NULL);
    }
    g_nft_ready = 1;
    if (g_doh_enabled) arbiter_doh_block_apply(1);
    fprintf(stderr, "[ARBITER] nftables ek katmani hazir (inet ashwire_sb)\n");
    return 0;
}

void arbiter_nft_cleanup(void) {
    if (g_nft_state == 1) {
        nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
    }
    g_nft_ready = 0;
    g_doh_applied = 0;
}

void arbiter_nft_clear(void) {
    if (!g_nft_ready) return;
    nft_execv("flush", "chain", "inet", "ashwire_sb", "ashwire_sb", NULL);
}

int arbiter_nft_block_ip(const char *victim, const char *ip) {
    if (!arbiter_validate_ipv4(ip)) return -1;
    if (victim && strcmp(victim, "*") != 0 && !arbiter_validate_ipv4(victim))
        return -1;
    if (!arbiter_nft_available()) return -1;
    if (!g_nft_ready && arbiter_nft_init() != 0) return -1;

    if (!victim || strcmp(victim, "*") == 0) {
        return nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                         "ip", "daddr", ip, "drop", NULL) == 0 ? 0 : -1;
    }
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip", "saddr", victim, "ip", "daddr", ip, "drop", NULL) != 0)
        return -1;
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip", "saddr", ip, "ip", "daddr", victim, "drop", NULL) != 0) {
        nft_execv("delete", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip", "saddr", victim, "ip", "daddr", ip, "drop", NULL);
        return -1;
    }
    return 0;
}

int arbiter_nft_unblock_ip(const char *victim, const char *ip) {
    if (!g_nft_ready || !arbiter_validate_ipv4(ip)) return -1;
    if (!victim || strcmp(victim, "*") == 0) {
        return nft_execv("delete", "rule", "inet", "ashwire_sb", "ashwire_sb",
                         "ip", "daddr", ip, "drop", NULL) == 0 ? 0 : -1;
    }
    if (!arbiter_validate_ipv4(victim)) return -1;
    nft_execv("delete", "rule", "inet", "ashwire_sb", "ashwire_sb",
              "ip", "saddr", victim, "ip", "daddr", ip, "drop", NULL);
    nft_execv("delete", "rule", "inet", "ashwire_sb", "ashwire_sb",
              "ip", "saddr", ip, "ip", "daddr", victim, "drop", NULL);
    return 0;
}

/* ---------- Opsiyonel DoH/DoT engelleme -------------------------------- */

void arbiter_doh_block_set(int enable) {
    g_doh_enabled = enable ? 1 : 0;
}

int arbiter_doh_block_get(void) { return g_doh_enabled; }

int arbiter_doh_block_apply(int enable) {
    g_doh_enabled = enable ? 1 : 0;
    if (!g_nft_ready) {
        if (!g_doh_enabled) return 0;
        if (arbiter_nft_init() != 0) return -1;
    }
    /* Yalnizca kendi alt zincirimizi sifirla; ana kurallara dokunma. */
    nft_execv("flush", "chain", "inet", "ashwire_sb", "ashwire_doh", NULL);
    g_doh_applied = 0;
    if (!g_doh_enabled) return 0;

    int ok = 1;
    /* DoT: TCP/UDP 853 */
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                  "udp", "dport", "853", "drop", NULL) != 0) ok = 0;
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                  "tcp", "dport", "853", "drop", NULL) != 0) ok = 0;

    /* Bilinen DoH cozucu uclari (HTTPS/443). Opsiyonel katman varsayilan kapali. */
    static const char *const doh_cidrs[] = {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
        "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "94.140.14.14", "94.140.15.15",
        "45.90.28.0/24", "45.90.30.0/24", NULL
    };
    for (int i = 0; doh_cidrs[i]; i++) {
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip", "daddr", doh_cidrs[i], "tcp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip", "daddr", doh_cidrs[i], "udp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
    }
    g_doh_applied = ok;
    fprintf(stderr, "[ARBITER] DoH/DoT engelleme %s\n", ok ? "acik" : "kismi");
    return ok ? 0 : -1;
}

/* ==================== Router / firewall HTTP backend ==================== */

static ArbiterBackendConfig g_cfg;
static int g_cfg_active = 0;

int arbiter_backend_parse_type(const char *name) {
    if (!name) return -1;
    if (!strcasecmp(name, "auto")) return ARB_BACKEND_AUTO;
    if (!strcasecmp(name, "iptables")) return ARB_BACKEND_IPTABLES;
    if (!strcasecmp(name, "nftables") || !strcasecmp(name, "nft"))
        return ARB_BACKEND_NFTABLES;
    if (!strcasecmp(name, "mikrotik")) return ARB_BACKEND_MIKROTIK;
    if (!strcasecmp(name, "opnsense")) return ARB_BACKEND_OPNSENSE;
    if (!strcasecmp(name, "pfsense")) return ARB_BACKEND_PFSENSE;
    if (!strcasecmp(name, "openwrt")) return ARB_BACKEND_OPENWRT;
    if (!strcasecmp(name, "unifi")) return ARB_BACKEND_UNIFI;
    return -1;
}

const char *arbiter_backend_type_name(ArbiterBackendType type) {
    switch (type) {
    case ARB_BACKEND_AUTO: return "auto";
    case ARB_BACKEND_IPTABLES: return "iptables";
    case ARB_BACKEND_NFTABLES: return "nftables";
    case ARB_BACKEND_MIKROTIK: return "mikrotik";
    case ARB_BACKEND_OPNSENSE: return "opnsense";
    case ARB_BACKEND_PFSENSE: return "pfsense";
    case ARB_BACKEND_OPENWRT: return "openwrt";
    case ARB_BACKEND_UNIFI: return "unifi";
    default: return "unknown";
    }
}

static void ab_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, sz, "%s", src);
}

int arbiter_backend_configure(const ArbiterBackendConfig *cfg) {
    if (!cfg) return -1;
    int t = (int)cfg->type;
    if (t < ARB_BACKEND_AUTO || t > ARB_BACKEND_UNIFI) return -1;
    if (t > ARB_BACKEND_NFTABLES && !cfg->endpoint[0]) return -1;
    if (cfg->endpoint[0]) {
        size_t el = strlen(cfg->endpoint);
        if (el >= sizeof(g_cfg.endpoint)) return -1;
        for (size_t i = 0; i < el; i++) {
            unsigned char c = (unsigned char)cfg->endpoint[i];
            if (c <= 0x20 || c == 0x7f || c == '"' || c == '\'') return -1;
        }
    }
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.type = cfg->type;
    ab_copy(g_cfg.endpoint, sizeof(g_cfg.endpoint), cfg->endpoint);
    ab_copy(g_cfg.username, sizeof(g_cfg.username), cfg->username);
    ab_copy(g_cfg.password, sizeof(g_cfg.password), cfg->password);
    ab_copy(g_cfg.token, sizeof(g_cfg.token), cfg->token);
    g_cfg.tls_verify = cfg->tls_verify;
    g_cfg.timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 2500;
    g_cfg_active = 1;
    return 0;
}

int arbiter_backend_configure_env(void) {
    const char *name = getenv("ASHWIRE_FW_BACKEND");
    if (!name || !name[0]) return 0;
    int type = arbiter_backend_parse_type(name);
    if (type < 0) {
        fprintf(stderr, "[ARBITER] Gecersiz ASHWIRE_FW_BACKEND: %s\n", name);
        return -1;
    }
    if (type == ARB_BACKEND_IPTABLES || type == ARB_BACKEND_NFTABLES ||
        type == ARB_BACKEND_AUTO)
        return 0;   /* yerel katmanlar arbiter.c/nft tarafindan yonetilir */
    ArbiterBackendConfig c;
    memset(&c, 0, sizeof(c));
    c.type = (ArbiterBackendType)type;
    ab_copy(c.endpoint, sizeof(c.endpoint), getenv("ASHWIRE_FW_ENDPOINT"));
    ab_copy(c.username, sizeof(c.username), getenv("ASHWIRE_FW_USER"));
    ab_copy(c.password, sizeof(c.password), getenv("ASHWIRE_FW_PASSWORD"));
    ab_copy(c.token, sizeof(c.token), getenv("ASHWIRE_FW_TOKEN"));
    const char *v = getenv("ASHWIRE_FW_TLS_VERIFY");
    c.tls_verify = (v && strcmp(v, "0") == 0) ? 0 : 1;
    const char *to = getenv("ASHWIRE_FW_TIMEOUT_MS");
    c.timeout_ms = (to && atoi(to) > 0) ? atoi(to) : 2500;
    if (arbiter_backend_configure(&c) != 0) {
        fprintf(stderr, "[ARBITER] Router backend yapilandirilamadi\n");
        return -1;
    }
    fprintf(stderr, "[ARBITER] Router backend: %s (%s)\n",
            arbiter_backend_type_name(c.type), c.endpoint);
    return 0;
}

int arbiter_backend_active(void) { return g_cfg_active; }

ArbiterBackendType arbiter_backend_active_type(void) {
    return g_cfg_active ? g_cfg.type : ARB_BACKEND_AUTO;
}

void arbiter_backend_cleanup(void) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg_active = 0;
}

/* ---- Kucuk HTTP/HTTPS istemcisi + Base64 ---- */

static void ab_b64_encode(const char *in, char *out, size_t outsz) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in), o = 0;
    for (size_t i = 0; i < len && o + 4 < outsz; i += 3) {
        unsigned v = ((unsigned char)in[i]) << 16;
        if (i + 1 < len) v |= ((unsigned char)in[i + 1]) << 8;
        if (i + 2 < len) v |= (unsigned char)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
}

static int ab_parse_url(const char *url, int *is_tls, char *host, size_t hsz,
                        int *port, char *base_path, size_t psz) {
    if (!url || !url[0]) return -1;
    const char *p = url;
    *is_tls = 0;
    if (!strncasecmp(p, "https://", 8)) { *is_tls = 1; p += 8; }
    else if (!strncasecmp(p, "http://", 7)) { *is_tls = 0; p += 7; }
    else return -1;
    const char *slash = strchr(p, '/');
    const char *end = slash ? slash : p + strlen(p);
    const char *colon = NULL;
    for (const char *q = p; q < end; q++) if (*q == ':') colon = q;
    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(end - p);
    if (hlen == 0 || hlen >= hsz) return -1;
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)p[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == ':' || c == '_'))
            return -1;
    }
    memcpy(host, p, hlen); host[hlen] = '\0';
    if (host[0] == '-' || host[0] == '.') return -1;
    *port = *is_tls ? 443 : 80;
    if (colon) {
        int pv = atoi(colon + 1);
        if (pv <= 0 || pv > 65535) return -1;
        *port = pv;
    }
    if (slash) ab_copy(base_path, psz, slash);
    else base_path[0] = '\0';
    return 0;
}

static int ab_send_all(int fd, const char *buf, size_t len,
                       void *ssl_ptr) {
    size_t sent = 0;
    while (sent < len) {
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            int n = SSL_write((SSL *)ssl_ptr, buf + sent, (int)(len - sent));
            if (n <= 0) return -1;
            sent += (size_t)n;
            continue;
        }
#endif
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int ab_http_json(const ArbiterBackendConfig *cfg, const char *api_path,
                        const char *body, char *resp, size_t resp_sz) {
    int is_tls = 0, port = 0;
    char host[128], base_path[128];
    if (ab_parse_url(cfg->endpoint, &is_tls, host, sizeof(host),
                     &port, base_path, sizeof(base_path)) != 0)
        return -1;
    if (!api_path || api_path[0] != '/') return -1;

    char path[256];
    if (base_path[0]) snprintf(path, sizeof(path), "%s%s", base_path, api_path);
    else snprintf(path, sizeof(path), "%s", api_path);

    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {
            .tv_sec = cfg->timeout_ms / 1000,
            .tv_usec = (cfg->timeout_ms % 1000) * 1000
        };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

#ifdef HAVE_OPENSSL
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (is_tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); return -1; }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, cfg->tls_verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
                           NULL);
        ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);
        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            return -1;
        }
    }
#else
    void *ssl = NULL;
    if (is_tls) { close(fd); return -1; }
#endif

    char auth[512] = "";
    if (cfg->token[0]) {
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", cfg->token);
    } else if (cfg->username[0]) {
        char cred[256], b64[384];
        snprintf(cred, sizeof(cred), "%s:%s", cfg->username, cfg->password);
        ab_b64_encode(cred, b64, sizeof(b64));
        snprintf(auth, sizeof(auth), "Authorization: Basic %s\r\n", b64);
    }
    const char *m = body ? "POST" : "GET";
    const char *b = body ? body : "";
    char hdr[2048];
    int hlen = snprintf(hdr, sizeof(hdr),
        "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Ashwire-Arbiter/1.0\r\n"
        "Accept: application/json\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n%s\r\n",
        m, path, host, port, strlen(b), auth);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
#ifdef HAVE_OPENSSL
        if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
#endif
        close(fd);
        return -1;
    }

    int rc = -1;
    if (ab_send_all(fd, hdr, (size_t)hlen, ssl) == 0 &&
        (!b[0] || ab_send_all(fd, b, strlen(b), ssl) == 0)) {
        char buf[4096];
        buf[0] = '\0';
        size_t used = 0, total = 0;
        for (;;) {
            ssize_t n;
#ifdef HAVE_OPENSSL
            if (ssl) {
                int sn = SSL_read((SSL *)ssl, buf + used,
                                  (int)(sizeof(buf) - 1 - used));
                n = (sn > 0) ? sn : (sn == 0 ? 0 : -1);
            } else
#endif
            {
                n = recv(fd, buf + used, sizeof(buf) - 1 - used, 0);
            }
            if (n <= 0) break;
            used += (size_t)n;
            buf[used] = '\0';
            if (resp && resp_sz > 1) {
                size_t copy = used < resp_sz - 1 ? used : resp_sz - 1;
                memcpy(resp, buf, copy);
                resp[copy] = '\0';
                total = copy;
            }
            if (used >= sizeof(buf) - 1) break;
        }
        (void)total;
        if (resp && resp_sz > 1) {
            if (strncmp(resp, "HTTP/1.1 2", 10) == 0 ||
                strncmp(resp, "HTTP/1.0 2", 10) == 0)
                rc = 0;
        } else if (buf[0] && (strncmp(buf, "HTTP/1.1 2", 10) == 0 ||
                              strncmp(buf, "HTTP/1.0 2", 10) == 0)) {
            rc = 0;
        }
    }
#ifdef HAVE_OPENSSL
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); }
#endif
    close(fd);
    return rc;
}

static void ab_json_escape(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    size_t o = 0;
    if (!in) { out[0] = '\0'; return; }
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        if (*p == '"' || *p == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\'; out[o++] = (char)*p;
        } else if (*p < 0x20) {
            if (o + 6 >= outsz) break;
            o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", *p);
        } else {
            out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
}

/* Surucu iskeletleri: her biri gercek HTTP/API cagrisi yapar. */
static int ab_driver_block(const char *victim, const char *ip,
                           const char *domain) {
    if (!arbiter_validate_ipv4(ip)) return -1;
    if (victim && strcmp(victim, "*") != 0 && !arbiter_validate_ipv4(victim))
        return -1;
    if (domain && !arbiter_validate_domain(domain)) domain = "*";
    char dv[80], dd[180];
    ab_json_escape(victim ? victim : "*", dv, sizeof(dv));
    ab_json_escape(domain ? domain : "ashwire", dd, sizeof(dd));
    char body[1024];
    const char *path = "/";
    switch (g_cfg.type) {
    case ARB_BACKEND_MIKROTIK:
        path = "/rest/ip/firewall/address-list/add";
        snprintf(body, sizeof(body),
                 "{\"list\":\"ashwire_sb\",\"address\":\"%s\",\"comment\":\"%s:%s\"}",
                 ip, dv, dd);
        break;
    case ARB_BACKEND_OPNSENSE:
        path = "/api/firewall/alias_util/add/ashwire_sb";
        snprintf(body, sizeof(body),
                 "{\"address\":\"%s\",\"description\":\"%s:%s\"}", ip, dv, dd);
        break;
    case ARB_BACKEND_PFSENSE:
        path = "/api/v2/firewall/alias_util/add";
        snprintf(body, sizeof(body),
                 "{\"alias\":\"ashwire_sb\",\"address\":\"%s\",\"detail\":\"%s:%s\"}",
                 ip, dv, dd);
        break;
    case ARB_BACKEND_OPENWRT:
        path = "/cgi-bin/luci/rpc/uci";
        snprintf(body, sizeof(body),
                 "{\"id\":1,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"add\","
                 "{\"config\":\"firewall\",\"type\":\"rule\",\"values\":"
                 "{\"name\":\"ashwire_sb\",\"src\":\"%s\",\"dest\":\"%s\",\"target\":\"DROP\"}}]}",
                 g_cfg.token, dv, ip);
        break;
    case ARB_BACKEND_UNIFI:
        path = "/proxy/network/api/s/default/rest/firewallrule";
        snprintf(body, sizeof(body),
                 "{\"rules\":[{\"name\":\"ashwire_sb\",\"action\":\"drop\","
                 "\"src_address\":\"%s\",\"dst_address\":\"%s\",\"enabled\":true}]}",
                 dv, ip);
        break;
    default:
        return -1;
    }
    return ab_http_json(&g_cfg, path, body, NULL, 0);
}

int arbiter_backend_block_ip(const char *victim, const char *ip,
                             const char *domain) {
    if (!g_cfg_active) return -1;
    if (g_cfg.type <= ARB_BACKEND_NFTABLES) return -1;
    return ab_driver_block(victim, ip, domain);
}

int arbiter_backend_unblock_ip(const char *victim, const char *ip) {
    (void)victim;
    if (!g_cfg_active || !arbiter_validate_ipv4(ip)) return -1;
    if (g_cfg.type <= ARB_BACKEND_NFTABLES) return -1;
    if (g_cfg.type == ARB_BACKEND_MIKROTIK) {
        char body[256];
        snprintf(body, sizeof(body), "{\"address\":\"%s\"}", ip);
        return ab_http_json(&g_cfg, "/rest/ip/firewall/address-list/remove",
                            body, NULL, 0);
    }
    return 0;   /* diger suruculerde kaldirma iskeleti */
}
