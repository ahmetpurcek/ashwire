/*
 * web_server.c — Embedded C11 HTTPS + WebSocket Server (CivetWeb + OpenSSL)
 */
#include "app_config.h"
#include "device_addr.h"
#include "web_server.h"
#include "web_assets.h"
#include "web_auth.h"
#include "web_bootstrap.h"
#include "web_internal.h"
#include "web_tls.h"
#include "web_ws.h"
#include "demo.h"
#include "platform.h"

#include <pthread.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static struct mg_context *g_mg_ctx = NULL;
static WebServerInfo      g_ws_info;
static platform_mutex_t   g_srv_lock;
static int                g_srv_lock_init = 0;
static int                g_fw_opened_port = 0;

/* Safe fork/exec helper (zero shell invocation) to allow LAN access to the
 * embedded HTTPS port through host iptables when Ashwire runs as root. */
static int fw_run_quiet(const char *const argv[]) {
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

static const char *find_nft_bin(void) {
    static const char *cands[] = { "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft" };
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static const char *find_iptables_bin(void) {
    static const char *cands[] = { "/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables" };
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return NULL;
}

static int g_fw_used_nft = 0;

static void web_fw_open_port(int port) {
    if (port <= 0 || port > 65535 || geteuid() != 0 || demo_is_active()) return;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);

    const char *nft = find_nft_bin();
    if (nft) {
        const char *mk_tbl[] = { nft, "add", "table", "inet", "ashwire_web", NULL };
        const char *mk_chn[] = { nft, "add", "chain", "inet", "ashwire_web", "input",
                                 "{ type filter hook input priority -10; policy accept; }", NULL };
        const char *fl_chn[] = { nft, "flush", "chain", "inet", "ashwire_web", "input", NULL };
        const char *add_rl[] = { nft, "add", "rule", "inet", "ashwire_web", "input",
                                 "tcp", "dport", pstr, "accept", NULL };
        if (fw_run_quiet(mk_tbl) == 0 && fw_run_quiet(mk_chn) == 0 &&
            fw_run_quiet(fl_chn) == 0 && fw_run_quiet(add_rl) == 0) {
            g_fw_opened_port = port;
            g_fw_used_nft = 1;
            return;
        }
    }

    const char *ipt = find_iptables_bin();
    if (!ipt) return;
    const char *chk[] = { ipt, "-C", "INPUT", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-web", "-j", "ACCEPT", NULL };
    if (fw_run_quiet(chk) == 0) {
        g_fw_opened_port = port;
        g_fw_used_nft = 0;
        return;
    }
    const char *ins[] = { ipt, "-I", "INPUT", "1", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-web", "-j", "ACCEPT", NULL };
    if (fw_run_quiet(ins) == 0) {
        g_fw_opened_port = port;
        g_fw_used_nft = 0;
    }
}

static void web_fw_close_port(void) {
    int port = g_fw_opened_port;
    int used_nft = g_fw_used_nft;
    g_fw_opened_port = 0;
    g_fw_used_nft = 0;
    if (port <= 0 || geteuid() != 0) return;
    if (used_nft) {
        const char *nft = find_nft_bin();
        if (nft) {
            const char *del_tbl[] = { nft, "delete", "table", "inet", "ashwire_web", NULL };
            fw_run_quiet(del_tbl);
        }
        return;
    }
    const char *ipt = find_iptables_bin();
    if (!ipt) return;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    const char *del[] = { ipt, "-D", "INPUT", "-p", "tcp", "--dport", pstr,
                          "-m", "comment", "--comment", "ashwire-web", "-j", "ACCEPT", NULL };
    fw_run_quiet(del);
}

static void srv_lock_ensure(void) {
    if (!g_srv_lock_init) {
        platform_mutex_init(&g_srv_lock);
        g_srv_lock_init = 1;
    }
}

/* ==================== Shared HTTP / JSON Helpers ==================== */

int web_is_dev_mode(void) {
    return g_ws_info.web_dev_mode;
}

void web_get_client_ip(struct mg_connection *conn, char *out, size_t sz) {
    if (!out || sz == 0) return;
    out[0] = '\0';
    const struct mg_request_info *ri = conn ? mg_get_request_info(conn) : NULL;
    if (ri && ri->remote_addr[0])
        snprintf(out, sz, "%s", ri->remote_addr);
    else
        snprintf(out, sz, "127.0.0.1");
}

/* ---- who may open the console ----
 * A list of networks from the settings. Empty: everybody who reaches the port. This computer always. */
#define WEB_ALLOW_MAX 32
typedef struct { uint8_t net[16]; int bits; } AllowNet;
static AllowNet         g_allow[WEB_ALLOW_MAX];
static int              g_allow_n;
static pthread_rwlock_t g_allow_lock = PTHREAD_RWLOCK_INITIALIZER;

/* IPv4 as ::ffff:a.b.c.d */
static int allow_addr(const char *text, uint8_t out[16]) {
    struct in_addr a4;
    if (inet_pton(AF_INET6, text, out) == 1) return 6;
    if (inet_pton(AF_INET, text, &a4) != 1) return 0;
    memset(out, 0, 10);
    out[10] = out[11] = 0xff;
    memcpy(out + 12, &a4, 4);
    return 4;
}

static int allow_parse(const char *list, AllowNet *out, char *bad, size_t bad_sz) {
    char buf[1024];
    int n = 0;
    snprintf(buf, sizeof(buf), "%s", list ? list : "");
    char *save = NULL;
    for (char *tok = strtok_r(buf, " ,;\t\r\n", &save); tok; tok = strtok_r(NULL, " ,;\t\r\n", &save)) {
        char one[80], *slash, *end = NULL;
        snprintf(one, sizeof(one), "%s", tok);
        if ((slash = strchr(one, '/'))) *slash = '\0';
        AllowNet a = {.bits = 128};
        const int kind = allow_addr(one, a.net), most = kind == 4 ? 32 : 128;
        const long bits = slash ? strtol(slash + 1, &end, 10) : most;
        if (!kind || n >= WEB_ALLOW_MAX || bits < 1 || bits > most || (slash && (!slash[1] || *end))) {
            if (bad) snprintf(bad, bad_sz, "%.60s", tok);
            return -1;
        }
        a.bits = (int)bits + (kind == 4 ? 96 : 0);
        out[n++] = a;
    }
    return n;
}

static int allow_has(const AllowNet *nets, int n, const char *ip) {
    uint8_t a[16];
    static const uint8_t self6[16] = {[15] = 1};
    if (!n) return 1;
    if (!allow_addr(ip, a)) return 0;
    if (!memcmp(a, self6, 16)) return 1;
    static const uint8_t v4[12] = {[10] = 0xff, [11] = 0xff};
    if (!memcmp(a, v4, 12) && a[12] == 127) return 1;
    for (int i = 0; i < n; i++) {
        const int whole = nets[i].bits / 8, rest = nets[i].bits % 8;
        if (!memcmp(a, nets[i].net, (size_t)whole) && (!rest || !((a[whole] ^ nets[i].net[whole]) >> (8 - rest)))) return 1;
    }
    return 0;
}

int web_access_check(const char *list, const char *client_ip, char *err, size_t err_sz) {
    AllowNet nets[WEB_ALLOW_MAX];
    char bad[64] = "";
    if (list && strlen(list) > WEB_ACCESS_MAX) { snprintf(err, err_sz, "The list can have at most %d characters", WEB_ACCESS_MAX); return -1; }
    const int n = allow_parse(list, nets, bad, sizeof(bad));
    if (n < 0) { snprintf(err, err_sz, "This is no address or network: %s", bad); return -1; }
    if (!allow_has(nets, n, client_ip)) { snprintf(err, err_sz, "Your own address %s is not in the list. You would lock yourself out", client_ip); return -1; }
    return 0;
}

void web_access_reload(void) {
    AllowNet nets[WEB_ALLOW_MAX];
    char list[1024] = "";
    ash_settings_get(WEB_ACCESS_SETTING, list, sizeof(list));
    const int n = allow_parse(list, nets, NULL, 0);
    pthread_rwlock_wrlock(&g_allow_lock);
    g_allow_n = n < 0 ? 1 : n;
    if (n > 0) memcpy(g_allow, nets, sizeof(*nets) * (size_t)n);
    else if (n < 0) g_allow[0] = (AllowNet){.net = {[15] = 1}, .bits = 128};      /* damaged: this computer only */
    pthread_rwlock_unlock(&g_allow_lock);
    if (n < 0) fprintf(stderr, "[WEB] The setting " WEB_ACCESS_SETTING " is damaged: only this computer may open the console\n");
}

/* Agents and probes sit in any network. They come with a token or a certificate of their own. */
static int for_sensors(const char *uri) {
    return !strncmp(uri, "/bootstrap/", 11) || !strcmp(uri, "/api/sensors/pki/enroll") || !strcmp(uri, "/api/sensors/pki/ca.crt");
}

static int refuse_strangers(struct mg_connection *conn) {
    char ip[64];
    web_get_client_ip(conn, ip, sizeof(ip));
    pthread_rwlock_rdlock(&g_allow_lock);
    const int ok = allow_has(g_allow, g_allow_n, ip);
    pthread_rwlock_unlock(&g_allow_lock);
    const struct mg_request_info *ri = mg_get_request_info(conn);
    if (ok || (ri && ri->local_uri && for_sensors(ri->local_uri))) return 0;
    return web_send_error(conn, 403, "This console is not open to your network");
}

int web_get_cookie(struct mg_connection *conn, const char *name, char *out, size_t sz) {
    if (!conn || !name || !out || sz == 0) return -1;
    out[0] = '\0';
    const char *hdr = mg_get_header(conn, "Cookie");
    if (!hdr) return -1;
    int rc = mg_get_cookie(hdr, name, out, sz);
    return (rc > 0) ? 0 : -1;
}

int web_get_query_param(struct mg_connection *conn, const char *name, char *out, size_t sz) {
    if (!conn || !name || !out || sz == 0) return -1;
    out[0] = '\0';
    const struct mg_request_info *ri = mg_get_request_info(conn);
    if (!ri || !ri->query_string) return -1;
    int rc = mg_get_var(ri->query_string, strlen(ri->query_string), name, out, sz);
    return (rc >= 0) ? 0 : -1;
}

int web_get_query_int(struct mg_connection *conn, const char *name, int def_val) {
    char buf[32];
    if (web_get_query_param(conn, name, buf, sizeof(buf)) != 0 || !buf[0]) return def_val;
    return atoi(buf);
}

char *web_read_body(struct mg_connection *conn, size_t max_bytes, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!conn || max_bytes == 0) return NULL;
    const struct mg_request_info *ri = mg_get_request_info(conn);
    if (ri && ri->content_length > 0 && (size_t)ri->content_length > max_bytes)
        return NULL;

    size_t cap = (ri && ri->content_length > 0 && (size_t)ri->content_length < 65536)
                     ? (size_t)ri->content_length + 1
                     : 4096;
    if (cap > max_bytes + 2) cap = max_bytes + 2;
    char *buf = (char *)malloc(cap);
    if (!buf) return NULL;
    size_t len = 0;
    for (;;) {
        if (cap - len - 1 < 1024 && cap < max_bytes + 2) {
            size_t ncap = cap * 2;
            if (ncap > max_bytes + 2) ncap = max_bytes + 2;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
            cap = ncap;
        }
        size_t to_read = cap - len - 1;
        if (to_read == 0) {
            free(buf);
            return NULL;
        }
        int n = mg_read(conn, buf + len, to_read);
        if (n <= 0) break;
        len += (size_t)n;
        if (len > max_bytes) {
            free(buf);
            return NULL;
        }
    }
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

AiJsonVal *web_read_json(struct mg_connection *conn, size_t max_bytes) {
    size_t len = 0;
    char *body = web_read_body(conn, max_bytes, &len);
    if (!body) return NULL;
    AiJsonVal *v = ai_json_parse(body);
    free(body);
    return v;
}

static const char *status_text(int status) {
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "OK";
    }
}

int web_send_json(struct mg_connection *conn, int status, const char *json_str) {
    const char *body = json_str ? json_str : "{}";
    size_t len = strlen(body);
    mg_printf(conn,
              "HTTP/1.1 %d %s\r\n"
              "Content-Type: application/json; charset=utf-8\r\n"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              status, status_text(status), len);
    mg_write(conn, body, len);
    return status;
}

int web_send_buf(struct mg_connection *conn, int status, const AiBuf *b) {
    return web_send_json(conn, status, (b && b->data) ? b->data : "{}");
}

int web_send_error(struct mg_connection *conn, int status, const char *msg) {
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"ok\":false,\"error\":");
    ai_buf_append_json_str(&b, msg ? msg : "Request failed");
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, status, &b);
    ai_buf_free(&b);
    return rc;
}

int web_send_ok(struct mg_connection *conn, const char *msg) {
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"ok\":true");
    if (msg && msg[0]) {
        ai_buf_append_str(&b, ",\"message\":");
        ai_buf_append_json_str(&b, msg);
    }
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

int web_valid_filename(const char *name) {
    if (!name || !name[0]) return 0;
    size_t n = strlen(name);
    if (n > 180) return 0;
    if (strstr(name, "..") != NULL) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\' || c < 0x20 || c == 0x7F || c == '"' || c == ';')
            return 0;
    }
    return 1;
}

int web_send_mem_download(struct mg_connection *conn, const void *data, size_t len,
                          const char *content_type, const char *download_name) {
    const char *safe_name = (download_name && web_valid_filename(download_name))
                                ? download_name
                                : "download.bin";
    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: %s\r\n"
              "Content-Disposition: attachment; filename=\"%s\"\r\n"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              content_type ? content_type : "application/octet-stream",
              safe_name, len);
    if (data && len > 0) mg_write(conn, data, len);
    return 200;
}

int web_send_file_download(struct mg_connection *conn, const char *filepath,
                           const char *content_type, const char *download_name) {
    if (!filepath || !filepath[0]) return web_send_error(conn, 404, "File not found");
    struct stat st;
    if (stat(filepath, &st) != 0 || !S_ISREG(st.st_mode))
        return web_send_error(conn, 404, "File not found");
    FILE *f = fopen(filepath, "rb");
    if (!f) return web_send_error(conn, 404, "Unable to read file");

    const char *safe_name = (download_name && web_valid_filename(download_name))
                                ? download_name
                                : "download.bin";
    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: %s\r\n"
              "Content-Disposition: attachment; filename=\"%s\"\r\n"
              "Content-Length: %lld\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              content_type ? content_type : "application/octet-stream",
              safe_name, (long long)st.st_size);
    char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (mg_write(conn, buf, n) <= 0) break;
    }
    fclose(f);
    return 200;
}

void web_jb_kv_str(AiBuf *b, int *first, const char *k, const char *v) {
    if (!*first) ai_buf_append_char(b, ',');
    *first = 0;
    ai_buf_append_json_str(b, k);
    ai_buf_append_char(b, ':');
    ai_buf_append_json_str(b, v ? v : "");
}

void web_jb_kv_ipv6(AiBuf *b, int *first, const char *mac) {
    char v6[DEVADDR_LIST][46];
    int n = devaddr_list(mac, v6);
    ai_buf_append_str(b, *first ? "\"ipv6\":[" : ",\"ipv6\":[");
    *first = 0;
    for (int i = 0; i < n; i++) {
        if (i) ai_buf_append_char(b, ',');
        ai_buf_append_json_str(b, v6[i]);
    }
    ai_buf_append_char(b, ']');
}

void web_jb_kv_int(AiBuf *b, int *first, const char *k, long long v) {
    if (!*first) ai_buf_append_char(b, ',');
    *first = 0;
    ai_buf_append_json_str(b, k);
    ai_buf_appendf(b, ":%lld", v);
}

void web_jb_kv_uint(AiBuf *b, int *first, const char *k, unsigned long long v) {
    if (!*first) ai_buf_append_char(b, ',');
    *first = 0;
    ai_buf_append_json_str(b, k);
    ai_buf_appendf(b, ":%llu", v);
}

void web_jb_kv_dbl(AiBuf *b, int *first, const char *k, double v) {
    if (!*first) ai_buf_append_char(b, ',');
    *first = 0;
    ai_buf_append_json_str(b, k);
    ai_buf_appendf(b, ":%.4f", v);
}

void web_jb_kv_bool(AiBuf *b, int *first, const char *k, int v) {
    if (!*first) ai_buf_append_char(b, ',');
    *first = 0;
    ai_buf_append_json_str(b, k);
    ai_buf_append_str(b, v ? ":true" : ":false");
}

/* ==================== Static Embedded Frontend Serving + SPA Fallback ==================== */

/* Runtime-loaded zlib inflate for clients that omit Accept-Encoding: gzip */
typedef struct {
    const unsigned char *next_in;
    unsigned int         avail_in;
    unsigned long        total_in;
    unsigned char       *next_out;
    unsigned int         avail_out;
    unsigned long        total_out;
    const char          *msg;
    void                *state;
    void                *zalloc;
    void                *zfree;
    void                *opaque;
    int                  data_type;
    unsigned long        adler;
    unsigned long        reserved;
} AshZStream;

static unsigned char *inflate_gzip_mem(const unsigned char *src, size_t src_len, size_t *out_len) {
    typedef const char *(*zver_fn)(void);
    typedef int (*init2_fn)(AshZStream *, int, const char *, int);
    typedef int (*infl_fn)(AshZStream *, int);
    typedef int (*end_fn)(AshZStream *);

    static void    *zhandle = NULL;
    static zver_fn  p_zver = NULL;
    static init2_fn p_init2 = NULL;
    static infl_fn  p_infl = NULL;
    static end_fn   p_end = NULL;
    static int      tried = 0;

    if (!tried) {
        tried = 1;
        zhandle = dlopen("libz.so.1", RTLD_LAZY);
        if (!zhandle) zhandle = dlopen("libz.so", RTLD_LAZY);
        if (zhandle) {
            p_zver  = (zver_fn)dlsym(zhandle, "zlibVersion");
            p_init2 = (init2_fn)dlsym(zhandle, "inflateInit2_");
            p_infl  = (infl_fn)dlsym(zhandle, "inflate");
            p_end   = (end_fn)dlsym(zhandle, "inflateEnd");
        }
    }
    if (!p_zver || !p_init2 || !p_infl || !p_end) return NULL;

    AshZStream zs;
    memset(&zs, 0, sizeof(zs));
    zs.next_in = src;
    zs.avail_in = (unsigned int)src_len;
    if (p_init2(&zs, 16 + 15, p_zver(), (int)sizeof(zs)) != 0) return NULL;

    size_t cap = src_len * 4 + 4096;
    if (cap > 32 * 1024 * 1024) cap = 32 * 1024 * 1024;
    unsigned char *out = (unsigned char *)malloc(cap);
    if (!out) { p_end(&zs); return NULL; }

    int rc = 0;
    while (rc == 0) {
        if (zs.total_out >= cap) {
            if (cap >= 32 * 1024 * 1024) { rc = -1; break; }
            size_t ncap = cap * 2;
            if (ncap > 32 * 1024 * 1024) ncap = 32 * 1024 * 1024;
            unsigned char *nb = (unsigned char *)realloc(out, ncap);
            if (!nb) { rc = -1; break; }
            out = nb;
            cap = ncap;
        }
        zs.next_out = out + zs.total_out;
        zs.avail_out = (unsigned int)(cap - zs.total_out);
        rc = p_infl(&zs, 0); /* Z_NO_FLUSH */
    }
    p_end(&zs);
    if (rc != 1) { /* Z_STREAM_END == 1 */
        free(out);
        return NULL;
    }
    *out_len = (size_t)zs.total_out;
    return out;
}

static int serve_embedded_asset(struct mg_connection *conn, const WebEmbeddedAsset *a) {
    const char *ae = mg_get_header(conn, "Accept-Encoding");
    int accepts_gz = (ae && strstr(ae, "gzip") != NULL);
    const unsigned char *body = a->data;
    size_t body_len = a->size;
    unsigned char *inflated = NULL;
    int send_gz = 0;

    if (a->is_gzip) {
        if (accepts_gz) {
            send_gz = 1;
        } else {
            size_t ilen = 0;
            inflated = inflate_gzip_mem(a->data, a->size, &ilen);
            if (inflated) {
                body = inflated;
                body_len = ilen;
            } else {
                return web_send_error(conn, 406, "Accept-Encoding: gzip required");
            }
        }
    }

    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: %s\r\n"
              "%s"
              "Vary: Accept-Encoding\r\n"
              "Content-Length: %zu\r\n"
              "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss: https:; font-src 'self' data:; frame-ancestors 'none'\r\n"
              "X-Frame-Options: DENY\r\n"
              "X-Content-Type-Options: nosniff\r\n"
              "Referrer-Policy: no-referrer\r\n"
              "Cache-Control: %s\r\n"
              "\r\n",
              a->content_type,
              send_gz ? "Content-Encoding: gzip\r\n" : "",
              body_len,
              (strcmp(a->path, "/index.html") == 0) ? "no-cache" : "public, max-age=3600");
    if (body_len > 0) mg_write(conn, body, body_len);
    free(inflated);
    return 200;
}

/* ==================== Auth / CSRF / Origin Middleware & Dispatcher ==================== */

static int is_public_api(const char *method, const char *uri) {
    if (strcmp(uri, "/api/auth/login") == 0 && strcmp(method, "POST") == 0) return 1;
    if (strcmp(uri, "/api/auth/me") == 0 && strcmp(method, "GET") == 0) return 1;
    if (strcmp(uri, "/api/setup/status") == 0 && strcmp(method, "GET") == 0) return 1;
    if (strcmp(uri, "/api/setup/init") == 0 && strcmp(method, "POST") == 0) return 1;
    if (strcmp(uri, "/api/system/ca.crt") == 0 && strcmp(method, "GET") == 0) return 1;
    if (strcmp(uri, "/api/sensors/pki/ca.crt") == 0 && strcmp(method, "GET") == 0) return 1;
    return 0;
}

/* Endpoints that authenticate via their own one-time cryptographic token when no session cookie is present */
static int is_token_auth_api(const char *method, const char *uri) {
    if (strcmp(uri, "/api/sensors/pki/enroll") == 0 && strcmp(method, "POST") == 0) return 1;
    return 0;
}

static int is_mutating_method(const char *m) {
    return (strcmp(m, "POST") == 0 || strcmp(m, "PUT") == 0 ||
            strcmp(m, "PATCH") == 0 || strcmp(m, "DELETE") == 0);
}

static int check_origin_same_host(struct mg_connection *conn) {
    const char *origin = mg_get_header(conn, "Origin");
    const char *host = mg_get_header(conn, "Host");
    if (!origin || !origin[0]) return 1; /* non-browser / curl / same-origin */
    if (!host || !host[0]) return 0;
    const char *scheme_end = strstr(origin, "://");
    const char *orig_host = scheme_end ? scheme_end + 3 : origin;
    /* Strip trailing path if any */
    char oh[160];
    snprintf(oh, sizeof(oh), "%s", orig_host);
    char *slash = strchr(oh, '/');
    if (slash) *slash = '\0';
    if (strcasecmp(oh, host) == 0) return 1;
    if (web_is_dev_mode() && (strncmp(oh, "localhost:", 10) == 0 || strncmp(oh, "127.0.0.1:", 10) == 0))
        return 1;
    return 0;
}

static int api_dispatch_cb(struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    const struct mg_request_info *ri = mg_get_request_info(conn);
    WebReqCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.method, sizeof(ctx.method), "%s", ri->request_method ? ri->request_method : "GET");
    snprintf(ctx.uri, sizeof(ctx.uri), "%s", ri->local_uri ? ri->local_uri : "/");
    web_get_client_ip(conn, ctx.client_ip, sizeof(ctx.client_ip));

    /* Parse session cookie if present */
    char sid[160] = "";
    if (web_get_cookie(conn, "ashwire_sid", sid, sizeof(sid)) == 0 &&
        web_auth_verify_session(sid, &ctx.session) == 0) {
        ctx.authenticated = 1;
        ctx.is_admin = web_auth_is_admin(&ctx.session);
    }

    int configured = web_auth_is_configured();

    /* First-run lock: until admin user exists, block all non-setup endpoints */
    if (!configured && !is_public_api(ctx.method, ctx.uri)) {
        return web_send_error(conn, 403, "Initial setup required: create an admin account via /api/setup/init");
    }

    if (!is_public_api(ctx.method, ctx.uri)) {
        if (!ctx.authenticated) {
            if (!is_token_auth_api(ctx.method, ctx.uri)) {
                return web_send_error(conn, 401, "Authentication required");
            }
        } else if (is_mutating_method(ctx.method)) {
            if (!check_origin_same_host(conn)) {
                return web_send_error(conn, 403, "Origin mismatch");
            }
            const char *csrf = mg_get_header(conn, "X-Ashwire-CSRF");
            if (!web_auth_verify_csrf(&ctx.session, csrf)) {
                return web_send_error(conn, 403, "Invalid or missing X-Ashwire-CSRF header");
            }
        }
    }

    if (web_api_handle_core(conn, &ctx)) return 200;
    if (web_api_handle_security(conn, &ctx)) return 200;
    return web_send_error(conn, 404, "API endpoint not found");
}

static int bootstrap_dispatch_cb(struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    return web_bootstrap_handle(conn);
}

static int spa_fallback_cb(struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    const struct mg_request_info *ri = mg_get_request_info(conn);
    const char *uri = ri->local_uri ? ri->local_uri : "/";

    if (web_is_dev_mode()) {
        return web_send_json(conn, 200,
                             "{\"mode\":\"web-dev\",\"api\":\"/api/system/status\",\"ws\":\"/ws/live\"}");
    }

    const WebEmbeddedAsset *a = web_assets_find(uri);
    if (a) return serve_embedded_asset(conn, a);

    /* SPA history fallback for client-side routes (never for /api, /ws, /bootstrap) */
    if (strncmp(uri, "/api/", 5) != 0 && strncmp(uri, "/ws/", 4) != 0 &&
        strncmp(uri, "/bootstrap/", 11) != 0) {
        const WebEmbeddedAsset *idx = web_assets_find("/index.html");
        if (idx) return serve_embedded_asset(conn, idx);
    }
    return web_send_error(conn, 404, "Not found");
}

/* ==================== Lifecycle ==================== */

void web_server_default_config(WebServerConfig *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->bind_addr, sizeof(cfg->bind_addr), "0.0.0.0");
    cfg->https_port = 8443;
    cfg->http_redirect_port = 0;
    cfg->web_dev_mode = 0;

    char def_if[MAX_IFACE_LEN] = "";
    if (platform_get_default_interface(def_if, sizeof(def_if)) == 0 && def_if[0]) {
        PlatformIface list[32];
        int n = platform_list_interfaces(list, 32);
        for (int i = 0; i < n; i++) {
            if (strcmp(list[i].name, def_if) == 0 && list[i].ip[0]) {
                snprintf(cfg->lan_ip, sizeof(cfg->lan_ip), "%s", list[i].ip);
                break;
            }
        }
    }
    if (!cfg->lan_ip[0]) snprintf(cfg->lan_ip, sizeof(cfg->lan_ip), "127.0.0.1");
}

int web_server_start(const WebServerConfig *cfg) {
    srv_lock_ensure();
    web_server_stop();

    WebServerConfig c;
    if (cfg) c = *cfg;
    else web_server_default_config(&c);
    if (c.https_port <= 0 || c.https_port > 65535) c.https_port = 8443;
    if (!c.bind_addr[0]) snprintf(c.bind_addr, sizeof(c.bind_addr), "0.0.0.0");
    if (!c.lan_ip[0]) snprintf(c.lan_ip, sizeof(c.lan_ip), "127.0.0.1");

    WebTlsInfo tinfo;
    if (web_tls_ensure(c.lan_ip, &tinfo) != 0) {
        fprintf(stderr, "[WEB] Failed to initialize TLS certificates\n");
        return -1;
    }

    web_auth_init();
    web_bootstrap_init();
    web_ws_init();

    /* Optional HTTP -> HTTPS 301 redirect listener if http_redirect_port > 0 */
    char listen_spec[256];
    if (strcmp(c.bind_addr, "0.0.0.0") == 0) {
        if (c.http_redirect_port > 0 && c.http_redirect_port <= 65535 && c.http_redirect_port != c.https_port)
            snprintf(listen_spec, sizeof(listen_spec), "0.0.0.0:%dr,0.0.0.0:%ds", c.http_redirect_port, c.https_port);
        else
            snprintf(listen_spec, sizeof(listen_spec), "0.0.0.0:%ds", c.https_port);
    } else {
        if (c.http_redirect_port > 0 && c.http_redirect_port <= 65535 && c.http_redirect_port != c.https_port)
            snprintf(listen_spec, sizeof(listen_spec), "%s:%dr,%s:%ds", c.bind_addr, c.http_redirect_port, c.bind_addr, c.https_port);
        else
            snprintf(listen_spec, sizeof(listen_spec), "%s:%ds", c.bind_addr, c.https_port);
    }

    mg_init_library(MG_FEATURES_TLS | MG_FEATURES_WEBSOCKET);

    const char *options[] = {
        "listening_ports", listen_spec,
        "ssl_certificate", tinfo.server_pem_path,
        "ssl_protocol_version", "4", /* TLS 1.2+ / TLS 1.3 */
        "num_threads", WEB_WORKERS,
        "request_timeout_ms", "15000",
        "enable_keep_alive", "yes",
        "tcp_nodelay", "1",
        NULL
    };

    struct mg_callbacks callbacks;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.begin_request = refuse_strangers;      /* pages, API and live channel */
    web_access_reload();

    struct mg_context *ctx = mg_start(&callbacks, NULL, options);
    if (!ctx) {
        fprintf(stderr, "[WEB] Failed to bind HTTPS server on %s\n", listen_spec);
        web_ws_cleanup();
        return -1;
    }

    mg_set_request_handler(ctx, "/api/", api_dispatch_cb, NULL);
    mg_set_request_handler(ctx, "/bootstrap/", bootstrap_dispatch_cb, NULL);
    mg_set_websocket_handler(ctx, "/ws/live",
                             web_ws_connect_cb, web_ws_ready_cb,
                             web_ws_data_cb, web_ws_close_cb, NULL);
    mg_set_request_handler(ctx, "/", spa_fallback_cb, NULL);

    platform_mutex_lock(&g_srv_lock);
    g_mg_ctx = ctx;
    memset(&g_ws_info, 0, sizeof(g_ws_info));
    g_ws_info.running = 1;
    g_ws_info.https_port = c.https_port;
    g_ws_info.web_dev_mode = c.web_dev_mode;
    snprintf(g_ws_info.bind_addr, sizeof(g_ws_info.bind_addr), "%s", c.bind_addr);
    snprintf(g_ws_info.lan_ip, sizeof(g_ws_info.lan_ip), "%s", c.lan_ip);
    snprintf(g_ws_info.key_pin, sizeof(g_ws_info.key_pin), "%s", tinfo.key_pin);
    snprintf(g_ws_info.cert_fp, sizeof(g_ws_info.cert_fp), "%s", tinfo.sha256_fp);
    snprintf(g_ws_info.local_url, sizeof(g_ws_info.local_url), "https://127.0.0.1:%d", c.https_port);
    snprintf(g_ws_info.network_url, sizeof(g_ws_info.network_url), "https://%s:%d", c.lan_ip, c.https_port);
    platform_mutex_unlock(&g_srv_lock);

    if (strcmp(c.bind_addr, "127.0.0.1") != 0 && strcmp(c.bind_addr, "::1") != 0) {
        web_fw_open_port(c.https_port);
    }
    return 0;
}

void web_server_stop(void) {
    srv_lock_ensure();
    web_fw_close_port();
    struct mg_context *ctx = NULL;
    platform_mutex_lock(&g_srv_lock);
    ctx = g_mg_ctx;
    g_mg_ctx = NULL;
    g_ws_info.running = 0;
    platform_mutex_unlock(&g_srv_lock);

    /* Stop CivetWeb worker threads BEFORE destroying WebSocket locks/state */
    if (ctx) {
        mg_stop(ctx);
        mg_exit_library();
    }
    web_ws_cleanup();
}

int web_server_is_running(void) {
    return g_ws_info.running;
}

void web_server_get_info(WebServerInfo *out) {
    if (!out) return;
    srv_lock_ensure();
    platform_mutex_lock(&g_srv_lock);
    *out = g_ws_info;
    platform_mutex_unlock(&g_srv_lock);
}
