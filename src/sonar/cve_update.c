/*
 * cve_update.c — NVD + CISA KEV + EPSS guncelleyici (Sprint 4)
 *
 * Kaynaklar: NVD API 2.0 JSON, CISA KEV JSON ve opsiyonel EPSS JSON/CSV.
 * Kaynaklar https://..., http://... veya yerel dosya yolu olabilir.
 * Cikti: cve_nvd.tsv (10 sutun, TAB ayrimli) atomik olarak yazilir.
 */
#include "cve_update.h"
#include "cve_db.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

/* ================= Yardimcilar ================= */

static void copy_str(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void to_lower_copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

/* TSV alanlari icin: kontrol karakterlerini bosluga cevirir. */
static void sanitize_field(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t w = 0;
    int last_sp = 0;
    for (size_t i = 0; src[i] && w + 1 < n; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 32 || c == 127 || c == '\t' || c == '\r' || c == '\n') c = ' ';
        if (c == ' ') {
            if (w == 0 || last_sp) continue;
            last_sp = 1;
        } else {
            last_sp = 0;
        }
        dst[w++] = (char)c;
    }
    while (w > 0 && dst[w - 1] == ' ') w--;
    dst[w] = '\0';
}

static void mkdir_p(const char *path) {
    char tmp[512];
    copy_str(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    if (len == 0) return;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void mkdir_parent(const char *file_path) {
    char tmp[512];
    copy_str(tmp, sizeof(tmp), file_path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return;
    *slash = '\0';
    mkdir_p(tmp);
}

/* ================= Arama yardimcilari ================= */

static const char *mem_find(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0)
            return hay + i;
    }
    return NULL;
}

static const char *mem_find_ci(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen) return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (strncasecmp(hay + i, needle, nlen) == 0)
            return hay + i;
    }
    return NULL;
}

/* ================= HTTP(S) istemcisi ================= */

typedef struct { char *p; size_t len, cap; } GrowBuf;

static int gb_reserve(GrowBuf *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) return 0;
    size_t nc = b->cap ? b->cap : 65536;
    while (nc < b->len + extra + 1) nc *= 2;
    if (nc > 320u * 1024u * 1024u) return -1;
    char *np = (char *)realloc(b->p, nc);
    if (!np) return -1;
    b->p = np;
    b->cap = nc;
    return 0;
}

static int gb_append(GrowBuf *b, const void *data, size_t n) {
    if (gb_reserve(b, n) != 0) return -1;
    memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static int gb_append_str(GrowBuf *b, const char *s) {
    return gb_append(b, s, strlen(s));
}

static int tcp_connect_host(const char *host, int port, int timeout_ms) {
    struct addrinfo hints, *res = NULL;
    char portstr[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            close(fd); fd = -1; continue;
        }
        if (rc != 0) {
            struct pollfd p = { fd, POLLOUT, 0 };
            if (poll(&p, 1, timeout_ms) <= 0) { close(fd); fd = -1; continue; }
            int soerr = 0;
            socklen_t sl = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr) {
                close(fd); fd = -1; continue;
            }
        }
        if (fl >= 0) fcntl(fd, F_SETFL, fl);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        break;
    }
    freeaddrinfo(res);
    return fd;
}

typedef struct { int fd; void *ssl; } Conn;

static int conn_write_all(Conn *c, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t sent = 0;
    while (sent < len) {
#ifdef HAVE_OPENSSL
        if (c->ssl) {
            int n = SSL_write((SSL *)c->ssl, p + sent, (int)(len - sent));
            if (n <= 0) return -1;
            sent += (size_t)n;
            continue;
        }
#endif
        ssize_t n = send(c->fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int conn_read_some(Conn *c, void *buf, size_t cap) {
#ifdef HAVE_OPENSSL
    if (c->ssl) {
        int n = SSL_read((SSL *)c->ssl, buf, (int)cap);
        return n;
    }
#endif
    ssize_t n = recv(c->fd, buf, cap, 0);
    return (int)n;
}

static int read_local_file(const char *path, char **out, size_t *out_len,
                           char *err, size_t errsz) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(err, errsz, "cannot open file: %s (%s)", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return -1; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); snprintf(err, errsz, "out of memory"); return -1; }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[got] = '\0';
    *out = buf;
    *out_len = got;
    return 0;
}

static char *dechunk_body(const char *body, size_t blen, size_t *out_len) {
    GrowBuf out;
    memset(&out, 0, sizeof(out));
    size_t i = 0;
    int got_eof = 0;
    while (i < blen) {
        size_t j = i;
        while (j < blen && body[j] != '\r' && body[j] != '\n') j++;
        if (j >= blen) break; /* truncated chunk header */
        char line[32];
        size_t ll = j - i;
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, body + i, ll);
        line[ll] = '\0';
        char *ep = NULL;
        unsigned long sz = strtoul(line, &ep, 16);
        if (ep == line) { free(out.p); return NULL; }
        i = j;
        while (i < blen && (body[i] == '\r' || body[i] == '\n')) i++;
        if (sz == 0) { got_eof = 1; break; }
        if (sz > blen - i) { free(out.p); return NULL; } /* truncated chunk body */
        if (gb_append(&out, body + i, sz) != 0) { free(out.p); return NULL; }
        i += sz;
        while (i < blen && (body[i] == '\r' || body[i] == '\n')) i++;
    }
    if (!got_eof) { free(out.p); return NULL; }
    if (!out.p) { out.p = (char *)malloc(1); if (out.p) out.p[0] = '\0'; }
    *out_len = out.len;
    return out.p;
}

static int parse_url(const char *url, int *is_https, char *host, size_t hostsz,
                     int *port, char *path, size_t pathsz) {
    const char *hp;
    if (strncasecmp(url, "https://", 8) == 0) {
        *is_https = 1; *port = 443; hp = url + 8;
    } else if (strncasecmp(url, "http://", 7) == 0) {
        *is_https = 0; *port = 80; hp = url + 7;
    } else {
        return 0;
    }
    const char *slash = strchr(hp, '/');
    size_t hp_len = slash ? (size_t)(slash - hp) : strlen(hp);
    if (hp_len == 0 || hp_len >= 200) return 0;

    char hostport[200];
    memcpy(hostport, hp, hp_len);
    hostport[hp_len] = '\0';

    char *colon = NULL;
    if (hostport[0] == '[') {
        char *rb = strchr(hostport, ']');
        if (!rb) return 0;
        *rb = '\0';
        copy_str(host, hostsz, hostport + 1);
        if (rb[1] == ':') colon = rb + 1;
    } else {
        colon = strchr(hostport, ':');
        if (colon) {
            *colon = '\0';
            copy_str(host, hostsz, hostport);
        } else {
            copy_str(host, hostsz, hostport);
        }
    }
    if (colon && colon[1]) *port = atoi(colon + 1);
    if (*port <= 0 || *port > 65535) return 0;
    copy_str(path, pathsz, slash ? slash : "/");
    return 1;
}

static int is_local_source(const char *src) {
    if (!src) return 0;
    if (strncasecmp(src, "file://", 7) == 0) return 1;
    return strstr(src, "://") == NULL;
}

static const char *strip_file_scheme(const char *src) {
    if (strncasecmp(src, "file://", 7) == 0) return src + 7;
    return src;
}

static _Thread_local const atomic_int *t_cancel;    /* of the update this thread runs */

static int http_fetch_depth(const char *url, int depth, char **out,
                            size_t *out_len, char *err, size_t errsz) {
    if (depth > 3) {
        snprintf(err, errsz, "too many HTTP redirects");
        return -1;
    }
    int is_https = 0, port = 0;
    char host[200], path[1024];
    if (!parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path))) {
        snprintf(err, errsz, "invalid URL: %s", url);
        return -1;
    }

    int fd = tcp_connect_host(host, port, 8000);
    if (fd < 0) {
        snprintf(err, errsz, "connection failed: %s:%d", host, port);
        return -1;
    }

    Conn c;
    c.fd = fd;
    c.ssl = NULL;
#ifdef HAVE_OPENSSL
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (is_https) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); snprintf(err, errsz, "failed to create SSL_CTX"); return -1; }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); snprintf(err, errsz, "failed to create SSL"); return -1; }
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set1_host(ssl, host);
        if (SSL_connect(ssl) != 1) {
            unsigned long e = ERR_get_error();
            char eb[128] = {0};
            if (e) ERR_error_string_n(e, eb, sizeof(eb));
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            snprintf(err, errsz, "TLS handshake failed: %s", eb[0] ? eb : host);
            return -1;
        }
        long vr = SSL_get_verify_result(ssl);
        if (vr != X509_V_OK) {
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            snprintf(err, errsz, "TLS certificate verification failed (%s)",
                     X509_verify_cert_error_string(vr));
            return -1;
        }
        c.ssl = ssl;
    }
#else
    if (is_https) {
        close(fd);
        snprintf(err, errsz, "OpenSSL not compiled for HTTPS");
        return -1;
    }
#endif

    char api_hdr[192] = "";
    if (strcasecmp(host, "services.nvd.nist.gov") == 0) {
        const char *key = getenv("NVD_API_KEY");
        if (key && key[0] && strlen(key) < 160)
            snprintf(api_hdr, sizeof(api_hdr), "apiKey: %s\r\n", key);
    }
    char req[1600];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ashwire-updater/1.0\r\n"
             "%sAccept: */*\r\nConnection: close\r\n\r\n", path, host, api_hdr);
    if (conn_write_all(&c, req, strlen(req)) != 0) {
#ifdef HAVE_OPENSSL
        if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
#endif
        close(fd);
        snprintf(err, errsz, "failed to send HTTP request");
        return -1;
    }

    GrowBuf rb;
    memset(&rb, 0, sizeof(rb));
    char chunk[8192];
    for (;;) {
        int n = conn_read_some(&c, chunk, sizeof(chunk));
        if (n <= 0) break;
        if ((t_cancel && *t_cancel) || gb_append(&rb, chunk, (size_t)n) != 0) {
            free(rb.p);
#ifdef HAVE_OPENSSL
            if (ssl) { SSL_free(ssl); SSL_CTX_free(ctx); }
#endif
            close(fd);
            snprintf(err, errsz, t_cancel && *t_cancel ? "stopped" : "response too large");
            return -1;
        }
    }
#ifdef HAVE_OPENSSL
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); }
#endif
    close(fd);

    if (!rb.p) { rb.p = (char *)malloc(1); if (rb.p) rb.p[0] = '\0'; }
    if (rb.len == 0) {
        free(rb.p);
        snprintf(err, errsz, "empty HTTP response: %s", url);
        return -1;
    }

    /* Yonlendirme */
    if (strncmp(rb.p, "HTTP/", 5) == 0) {
        int code = atoi(rb.p + 9);
        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
            const char *hdr_end = mem_find(rb.p, rb.len, "\r\n\r\n");
            size_t hlen = hdr_end ? (size_t)(hdr_end - rb.p) : rb.len;
            const char *loc = mem_find_ci(rb.p, hlen, "\r\nlocation:");
            if (loc) {
                loc += strlen("\r\nlocation:");
                while (*loc == ' ' || *loc == '\t') loc++;
                const char *le = loc;
                while (le < rb.p + hlen && *le != '\r' && *le != '\n') le++;
                char locbuf[1024];
                size_t ll = (size_t)(le - loc);
                if (ll >= sizeof(locbuf)) ll = sizeof(locbuf) - 1;
                memcpy(locbuf, loc, ll);
                locbuf[ll] = '\0';

                char next[1400];
                if (strncasecmp(locbuf, "http://", 7) == 0 ||
                    strncasecmp(locbuf, "https://", 8) == 0) {
                    copy_str(next, sizeof(next), locbuf);
                } else if (locbuf[0] == '/') {
                    snprintf(next, sizeof(next), "%s://%s:%d%s",
                             is_https ? "https" : "http", host, port, locbuf);
                } else {
                    /* goreli yol: ayni dizin */
                    char dir[1024];
                    copy_str(dir, sizeof(dir), path);
                    char *last = strrchr(dir, '/');
                    if (last) last[1] = '\0'; else copy_str(dir, sizeof(dir), "/");
                    snprintf(next, sizeof(next), "%s://%s:%d%s%s",
                             is_https ? "https" : "http", host, port, dir, locbuf);
                }
                free(rb.p);
                return http_fetch_depth(next, depth + 1, out, out_len, err, errsz);
            }
        }
    }

    if (strncmp(rb.p, "HTTP/", 5) == 0 && atoi(rb.p + 9) >= 400) {
        snprintf(err, errsz, "%s answered HTTP %d", host, atoi(rb.p + 9));
        free(rb.p);
        return -1;
    }

    /* Transfer-Encoding: chunked */
    const char *hdr_end = mem_find(rb.p, rb.len, "\r\n\r\n");
    if (hdr_end) {
        size_t hlen = (size_t)(hdr_end - rb.p);
        const char *te = mem_find_ci(rb.p, hlen, "transfer-encoding:");
        if (te) {
            const char *te_end = mem_find(te, hlen - (size_t)(te - rb.p), "\r\n");
            size_t tel = te_end ? (size_t)(te_end - te) : 40;
            if (mem_find_ci(te, tel, "chunked")) {
                const char *body = hdr_end + 4;
                size_t blen = rb.len - (size_t)(body - rb.p);
                size_t dlen = 0;
                char *dec = dechunk_body(body, blen, &dlen);
                if (dec) {
                    free(rb.p);
                    *out = dec; *out_len = dlen;
                    return 0;
                }
            }
        }
        const char *body = hdr_end + 4;
        size_t blen = rb.len - (size_t)(body - rb.p);
        const char *cl = mem_find_ci(rb.p, hlen, "\r\ncontent-length:");
        if (cl && strtoull(cl + 17, NULL, 10) != blen) {
            snprintf(err, errsz, "the download from %s was cut off", host);
            free(rb.p);
            return -1;
        }
        char *res = (char *)malloc(blen + 1);
        if (!res) { free(rb.p); snprintf(err, errsz, "out of memory"); return -1; }
        memcpy(res, body, blen); res[blen] = '\0';
        free(rb.p);
        *out = res; *out_len = blen;
        return 0;
    }

    *out = rb.p; *out_len = rb.len;
    return 0;
}

static int fetch_url(const char *url, char **out, size_t *out_len,
                     char *err, size_t errsz) {
    if (is_local_source(url))
        return read_local_file(strip_file_scheme(url), out, out_len, err, errsz);
    return http_fetch_depth(url, 0, out, out_len, err, errsz);
}

/* ================= Minimal JSON DOM ================= */

typedef enum { J_NULL = 0, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } JType;

typedef struct JVal JVal;
struct JVal {
    JType   t;
    double  num;
    int     b;
    char   *str;
    JVal  **items;
    int     nitems;
    char  **keys;
    JVal  **vals;
    int     npairs;
};

static void jval_free(JVal *v) {
    if (!v) return;
    if (v->t == J_STR) free(v->str);
    if (v->t == J_ARR) {
        for (int i = 0; i < v->nitems; i++) jval_free(v->items[i]);
        free(v->items);
    }
    if (v->t == J_OBJ) {
        for (int i = 0; i < v->npairs; i++) {
            free(v->keys[i]);
            jval_free(v->vals[i]);
        }
        free(v->keys);
        free(v->vals);
    }
    free(v);
}

typedef struct { const char *s; size_t n; size_t i; int depth; } JP;

static void jp_ws(JP *p) {
    while (p->i < p->n) {
        char c = p->s[p->i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->i++;
        else break;
    }
}

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void utf8_put(GrowBuf *b, unsigned int cp) {
    char tmp[4]; size_t n = 0;
    if (cp < 0x80) { tmp[n++] = (char)cp; }
    else if (cp < 0x800) {
        tmp[n++] = (char)(0xC0 | (cp >> 6));
        tmp[n++] = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        tmp[n++] = (char)(0xE0 | (cp >> 12));
        tmp[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[n++] = (char)(0x80 | (cp & 0x3F));
    } else {
        tmp[n++] = (char)(0xF0 | (cp >> 18));
        tmp[n++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        tmp[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[n++] = (char)(0x80 | (cp & 0x3F));
    }
    gb_append(b, tmp, n);
}

static char *jp_parse_string(JP *p) {
    if (p->i >= p->n || p->s[p->i] != '"') return NULL;
    p->i++;
    GrowBuf b;
    memset(&b, 0, sizeof(b));
    gb_reserve(&b, 16);
    while (p->i < p->n) {
        unsigned char c = (unsigned char)p->s[p->i++];
        if (c == '"') {
            if (!b.p) { b.p = (char *)malloc(1); if (b.p) b.p[0] = '\0'; }
            return b.p;
        }
        if (c == '\\') {
            if (p->i >= p->n) break;
            char e = p->s[p->i++];
            char out = 0;
            switch (e) {
            case '"': out = '"'; break;
            case '\\': out = '\\'; break;
            case '/': out = '/'; break;
            case 'b': out = '\b'; break;
            case 'f': out = '\f'; break;
            case 'n': out = '\n'; break;
            case 'r': out = '\r'; break;
            case 't': out = '\t'; break;
            case 'u': {
                if (p->i + 4 > p->n) { out = '?'; p->i = p->n; break; }
                unsigned int cp = 0;
                for (int k = 0; k < 4; k++) {
                    int hv = hexv((unsigned char)p->s[p->i + k]);
                    cp = (cp << 4) | (unsigned int)(hv < 0 ? 0 : hv);
                }
                p->i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && p->i + 6 <= p->n &&
                    p->s[p->i] == '\\' && p->s[p->i + 1] == 'u') {
                    unsigned int lo = 0;
                    for (int k = 0; k < 4; k++) {
                        int hv = hexv((unsigned char)p->s[p->i + 2 + k]);
                        lo = (lo << 4) | (unsigned int)(hv < 0 ? 0 : hv);
                    }
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        p->i += 6;
                    }
                }
                if (cp == 0 || cp > 0x10FFFF) cp = '?';
                utf8_put(&b, cp);
                continue;
            }
            default: out = (char)e; break;
            }
            char tmp = out;
            gb_append(&b, &tmp, 1);
        } else {
            char tmp = (char)c;
            gb_append(&b, &tmp, 1);
        }
    }
    free(b.p);
    return NULL;
}

static JVal *jp_value(JP *p);

static JVal *jp_array(JP *p) {
    p->i++; /* '[' */
    JVal *v = (JVal *)calloc(1, sizeof(JVal));
    if (!v) return NULL;
    v->t = J_ARR;
    int cap = 0;
    for (;;) {
        jp_ws(p);
        if (p->i >= p->n) { jval_free(v); return NULL; }
        if (p->s[p->i] == ']') { p->i++; return v; }
        JVal *item = jp_value(p);
        if (!item) { jval_free(v); return NULL; }
        if (v->nitems >= cap) {
            int nc = cap ? cap * 2 : 8;
            JVal **ni = (JVal **)realloc(v->items, (size_t)nc * sizeof(JVal *));
            if (!ni) { jval_free(item); jval_free(v); return NULL; }
            v->items = ni; cap = nc;
        }
        v->items[v->nitems++] = item;
        jp_ws(p);
        if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
        if (p->i < p->n && p->s[p->i] == ']') { p->i++; return v; }
        jval_free(v);
        return NULL;
    }
}

static JVal *jp_object(JP *p) {
    p->i++; /* '{' */
    JVal *v = (JVal *)calloc(1, sizeof(JVal));
    if (!v) return NULL;
    v->t = J_OBJ;
    int cap = 0;
    for (;;) {
        jp_ws(p);
        if (p->i >= p->n) { jval_free(v); return NULL; }
        if (p->s[p->i] == '}') { p->i++; return v; }
        char *key = jp_parse_string(p);
        if (!key) { jval_free(v); return NULL; }
        jp_ws(p);
        if (p->i >= p->n || p->s[p->i] != ':') { free(key); jval_free(v); return NULL; }
        p->i++;
        JVal *val = jp_value(p);
        if (!val) { free(key); jval_free(v); return NULL; }
        if (v->npairs >= cap) {
            int nc = cap ? cap * 2 : 8;
            char **nk = (char **)realloc(v->keys, (size_t)nc * sizeof(char *));
            JVal **nv = (JVal **)realloc(v->vals, (size_t)nc * sizeof(JVal *));
            if (!nk || !nv) {
                if (nk) v->keys = nk;
                if (nv) v->vals = nv;
                free(key); jval_free(val); jval_free(v);
                return NULL;
            }
            v->keys = nk; v->vals = nv; cap = nc;
        }
        v->keys[v->npairs] = key;
        v->vals[v->npairs] = val;
        v->npairs++;
        jp_ws(p);
        if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
        if (p->i < p->n && p->s[p->i] == '}') { p->i++; return v; }
        jval_free(v);
        return NULL;
    }
}

static JVal *jp_value(JP *p) {
    if (p->depth > 48) return NULL;
    p->depth++;
    jp_ws(p);
    JVal *v = NULL;
    if (p->i < p->n) {
        char c = p->s[p->i];
        if (c == '{') v = jp_object(p);
        else if (c == '[') v = jp_array(p);
        else if (c == '"') {
            char *s = jp_parse_string(p);
            if (s) {
                v = (JVal *)calloc(1, sizeof(JVal));
                if (v) { v->t = J_STR; v->str = s; }
                else free(s);
            }
        } else if (c == 't' && p->n - p->i >= 4 && memcmp(p->s + p->i, "true", 4) == 0) {
            v = (JVal *)calloc(1, sizeof(JVal));
            if (v) { v->t = J_BOOL; v->b = 1; }
            p->i += 4;
        } else if (c == 'f' && p->n - p->i >= 5 && memcmp(p->s + p->i, "false", 5) == 0) {
            v = (JVal *)calloc(1, sizeof(JVal));
            if (v) { v->t = J_BOOL; v->b = 0; }
            p->i += 5;
        } else if (c == 'n' && p->n - p->i >= 4 && memcmp(p->s + p->i, "null", 4) == 0) {
            v = (JVal *)calloc(1, sizeof(JVal));
            if (v) v->t = J_NULL;
            p->i += 4;
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            char *end = NULL;
            double d = strtod(p->s + p->i, &end);
            if (end && end > p->s + p->i) {
                v = (JVal *)calloc(1, sizeof(JVal));
                if (v) { v->t = J_NUM; v->num = d; }
                p->i = (size_t)(end - p->s);
            }
        }
    }
    p->depth--;
    return v;
}

static JVal *json_parse_len(const char *s, size_t n) {
    JP p = { s, n, 0, 0 };
    return jp_value(&p);
}

static JVal *jget(JVal *o, const char *key) {
    if (!o || o->t != J_OBJ || !key) return NULL;
    for (int i = 0; i < o->npairs; i++)
        if (strcmp(o->keys[i], key) == 0) return o->vals[i];
    return NULL;
}

static const char *jstr(JVal *v) {
    return (v && v->t == J_STR) ? v->str : NULL;
}

static double jnum(JVal *v, double def) {
    if (!v) return def;
    if (v->t == J_NUM) return v->num;
    if (v->t == J_STR && v->str) return atof(v->str);
    return def;
}

static int jbool(JVal *v, int def) {
    if (!v) return def;
    if (v->t == J_BOOL) return v->b;
    if (v->t == J_NUM) return v->num != 0;
    return def;
}

/* Bir JSON dizisindeki nesneleri akis halinde cagirir (dev dosyalar icin). */
static int stream_array_objects(const char *json, size_t len, const char *key,
                                int (*cb)(const char *, size_t, void *), void *ud) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *kp = mem_find(json, len, pat);
    if (!kp) return -1;
    const char *p = kp + strlen(pat);
    const char *end = json + len;
    while (p < end && *p != '[') p++;
    if (p >= end) return -1;
    p++;
    int count = 0;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ','))
            p++;
        if (p >= end || *p == ']') break;
        if (*p != '{') break;
        const char *start = p;
        int depth = 0;
        int in_str = 0;
        for (; p < end; p++) {
            char c = *p;
            if (in_str) {
                if (c == '\\') p++;
                else if (c == '"') in_str = 0;
                continue;
            }
            if (c == '"') in_str = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) { p++; break; }
            }
        }
        if (depth != 0) return -1; /* truncated JSON object */
        size_t olen = (size_t)(p - start);
        if (cb(start, olen, ud) != 0) break;
        count++;
    }
    if (p >= end || *p != ']') return -1; /* truncated array without closing ']' */
    return count;
}

static long json_simple_long(const char *json, size_t len, const char *key) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = mem_find(json, len, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (p < json + len && *p != ':') p++;
    if (p >= json + len) return -1;
    p++;
    while (p < json + len && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    return strtol(p, NULL, 10);
}

/* ================= Basit string -> int eslemeli harita ================= */

typedef struct {
    unsigned int hash;
    int          used;
    int          idx;
    char         key[24];
} MapSlot;

typedef struct {
    MapSlot *slots;
    size_t   cap;
    int      count;
} StrMap;

static unsigned int fnv1a(const char *s) {
    unsigned int h = 2166136261u;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    return h;
}

static int map_init(StrMap *m, size_t cap) {
    memset(m, 0, sizeof(*m));
    m->slots = (MapSlot *)calloc(cap, sizeof(MapSlot));
    if (!m->slots) return -1;
    m->cap = cap;
    return 0;
}

static void map_free(StrMap *m) {
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static int map_grow(StrMap *m) {
    size_t ncap = m->cap ? m->cap * 2 : 1024;
    MapSlot *ns = (MapSlot *)calloc(ncap, sizeof(MapSlot));
    if (!ns) return -1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->slots[i].used) continue;
        unsigned int h = m->slots[i].hash;
        size_t j = (size_t)h & (ncap - 1);
        while (ns[j].used) j = (j + 1) & (ncap - 1);
        ns[j] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
    return 0;
}

static int map_put(StrMap *m, const char *key, int idx) {
    if (!m->cap) { if (map_init(m, 1024) != 0) return -1; }
    if ((size_t)(m->count + 1) * 2 >= m->cap) {
        if (map_grow(m) != 0) return -1;
    }
    unsigned int h = fnv1a(key);
    size_t j = (size_t)h & (m->cap - 1);
    while (m->slots[j].used) {
        if (m->slots[j].hash == h && strcmp(m->slots[j].key, key) == 0) {
            m->slots[j].idx = idx;
            return 0;
        }
        j = (j + 1) & (m->cap - 1);
    }
    m->slots[j].used = 1;
    m->slots[j].hash = h;
    m->slots[j].idx = idx;
    copy_str(m->slots[j].key, sizeof(m->slots[j].key), key);
    m->count++;
    return 0;
}

static int map_get(const StrMap *m, const char *key) {
    if (!m || !m->slots) return -1;
    unsigned int h = fnv1a(key);
    size_t j = (size_t)h & (m->cap - 1);
    while (m->slots[j].used) {
        if (m->slots[j].hash == h && strcmp(m->slots[j].key, key) == 0)
            return m->slots[j].idx;
        j = (j + 1) & (m->cap - 1);
    }
    return -1;
}

/* ================= KEV / EPSS ================= */

typedef struct {
    char cve[24];
    char vendor[64];
    char product[64];
    char name[160];
    char desc[256];
    char action[160];
    int  seen;
} KevEntry;

typedef struct {
    char  cve[24];
    float epss;
} EpssEntry;

typedef struct {
    KevEntry **arr;
    int       *count;
    int       *cap;
    StrMap    *map;
} KevParseCtx;

static int kev_obj_cb(const char *obj, size_t len, void *ud) {
    KevParseCtx *ctx = (KevParseCtx *)ud;
    char *copy = (char *)malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, obj, len); copy[len] = '\0';
    JVal *v = json_parse_len(copy, len);
    free(copy);
    if (!v || v->t != J_OBJ) { jval_free(v); return 0; }

    const char *id = jstr(jget(v, "cveID"));
    if (!id || strncmp(id, "CVE-", 4) != 0) { jval_free(v); return 0; }

    KevEntry e;
    memset(&e, 0, sizeof(e));
    copy_str(e.cve, sizeof(e.cve), id);
    copy_str(e.vendor, sizeof(e.vendor), jstr(jget(v, "vendorProject")));
    copy_str(e.product, sizeof(e.product), jstr(jget(v, "product")));
    copy_str(e.name, sizeof(e.name), jstr(jget(v, "vulnerabilityName")));
    copy_str(e.desc, sizeof(e.desc), jstr(jget(v, "shortDescription")));
    copy_str(e.action, sizeof(e.action), jstr(jget(v, "requiredAction")));

    if (*ctx->count >= *ctx->cap) {
        int nc = *ctx->cap ? *ctx->cap * 2 : 256;
        KevEntry *na = (KevEntry *)realloc(*ctx->arr, (size_t)nc * sizeof(KevEntry));
        if (!na) { jval_free(v); return 0; }
        *ctx->arr = na;
        *ctx->cap = nc;
    }
    int idx = (*ctx->count)++;
    (*ctx->arr)[idx] = e;
    map_put(ctx->map, e.cve, idx);
    jval_free(v);
    return 0;
}

typedef struct {
    EpssEntry **arr;
    int        *count;
    int        *cap;
    StrMap     *map;
} EpssCtx;

static int epss_obj_cb(const char *obj, size_t len, void *ud) {
    EpssCtx *ctx = (EpssCtx *)ud;
    char *copy = (char *)malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, obj, len); copy[len] = '\0';
    JVal *v = json_parse_len(copy, len);
    free(copy);
    if (!v || v->t != J_OBJ) { jval_free(v); return 0; }

    const char *id = jstr(jget(v, "cve"));
    if (!id || strncmp(id, "CVE-", 4) != 0) { jval_free(v); return 0; }
    double sc = jnum(jget(v, "epss"), -1.0);
    if (sc < 0.0) { jval_free(v); return 0; }
    if (sc > 1.0) sc = 1.0;

    if (*ctx->count >= *ctx->cap) {
        int nc = *ctx->cap ? *ctx->cap * 2 : 1024;
        EpssEntry *na = (EpssEntry *)realloc(*ctx->arr, (size_t)nc * sizeof(EpssEntry));
        if (!na) { jval_free(v); return 0; }
        *ctx->arr = na;
        *ctx->cap = nc;
    }
    int idx = (*ctx->count)++;
    copy_str((*ctx->arr)[idx].cve, sizeof((*ctx->arr)[idx].cve), id);
    (*ctx->arr)[idx].epss = (float)sc;
    map_put(ctx->map, id, idx);
    jval_free(v);
    return 0;
}

static int parse_epss_data(const char *data, size_t len,
                           EpssEntry **arr, int *count, int *cap,
                           StrMap *map, int verbose) {
    size_t i = 0;
    while (i < len && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r'))
        i++;
    if (i < len && data[i] == '{') {
        EpssCtx ctx;
        ctx.arr = arr; ctx.count = count; ctx.cap = cap; ctx.map = map;
        return stream_array_objects(data, len, "data", epss_obj_cb, &ctx);
    }
    /* CSV: cve,epss[,percentile] */
    const char *p = data;
    const char *end = data + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        char line[256];
        size_t ll = (size_t)(le - p);
        if (ll > 0 && p[ll - 1] == '\r') ll--;
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, p, ll); line[ll] = '\0';
        char *c1 = strchr(line, ',');
        if (c1 && strncmp(line, "cve,", 4) != 0 && strncasecmp(line, "CVE-", 4) == 0) {
            *c1 = '\0';
            double sc = atof(c1 + 1);
            if (sc >= 0.0) {
                if (sc > 1.0) sc = 1.0;
                if (*count >= *cap) {
                    int nc = *cap ? *cap * 2 : 1024;
                    EpssEntry *na = (EpssEntry *)realloc(*arr, (size_t)nc * sizeof(EpssEntry));
                    if (na) { *arr = na; *cap = nc; }
                }
                if (*count < *cap) {
                    int idx = (*count)++;
                    copy_str((*arr)[idx].cve, sizeof((*arr)[idx].cve), line);
                    (*arr)[idx].epss = (float)sc;
                    map_put(map, line, idx);
                }
            }
        }
        p = nl ? nl + 1 : end;
    }
    if (verbose) fprintf(stderr, "[UPDATE-DB] EPSS CSV: %d kayit\n", *count);
    return *count;
}

/* ================= NVD -> TSV ================= */

typedef struct {
    FILE          *fp;
    KevEntry      *kev;
    int            nkev;
    StrMap        *kev_map;
    EpssEntry     *epss;
    int            nepss;
    StrMap        *epss_map;
    CveUpdateStats stats;
    int            write_error;
    int            page_objs;
    StrMap         done;        /* CVEs this run has an answer for: older rows of these are replaced */
} UpdCtx;

static void write_rule(UpdCtx *ctx, const char *aliases, const char *svc,
                       const char *range, const char *cve, float cvss,
                       const char *sev, int kev, float epss,
                       const char *desc, const char *rec) {
    char a[200], s[48], r[96], c[24], sv[16], d[240], rc[160];
    sanitize_field(a, sizeof(a), aliases);
    sanitize_field(s, sizeof(s), svc && svc[0] ? svc : "*");
    sanitize_field(r, sizeof(r), range);
    sanitize_field(c, sizeof(c), cve);
    sanitize_field(sv, sizeof(sv), sev && sev[0] ? sev : "LOW");
    sanitize_field(d, sizeof(d), desc);
    sanitize_field(rc, sizeof(rc), rec);
    if (!a[0] || !r[0] || !c[0]) return;
    int n = fprintf(ctx->fp, "%s\t%s\t%s\t%s\t%.1f\t%s\t%d\t%.4f\t%s\t%s\n",
                    a, s, r, c, cvss, sv, kev ? 1 : 0, epss, d, rc);
    if (n < 0) {
        ctx->write_error = 1;
        return;
    }
    ctx->stats.rules++;
    if (kev) ctx->stats.kev_rules++;
}

static int cpe_parse(const char *crit, char *vendor, size_t vn,
                     char *product, size_t pn, char *version, size_t verl) {
    if (!crit || strncmp(crit, "cpe:2.3:", 8) != 0) return 0;
    const char *p = crit + 8;
    int field = 0;      /* 0=part 1=vendor 2=product 3=version */
    char tok[160];
    int ti = 0;
    int done = 0;

    /* A plug-in of a web site or an app on a phone never shows up in a service banner. */
    static const char *const unseen[] = { "wordpress", "joomla\\!", "joomla", "drupal", "android", "iphone_os", "chrome", "firefox" };
    int colons = 0;
    for (const char *q = p; *q; q++) {
        if (*q == '\\' && q[1]) { q++; continue; }
        if (*q != ':' || ++colons != 8) continue;            /* target_sw */
        size_t l = strcspn(q + 1, ":");
        for (size_t i = 0; i < sizeof(unseen) / sizeof(unseen[0]); i++)
            if (strlen(unseen[i]) == l && strncasecmp(q + 1, unseen[i], l) == 0) return 0;
        break;
    }

    while (!done) {
        char c = *p;
        if (c == '\\' && p[1]) {
            if (ti < (int)sizeof(tok) - 1) tok[ti++] = p[1];
            p += 2;
            continue;
        }
        if (c == ':' || c == '\0') {
            tok[ti] = '\0';
            if (field == 1) {
                to_lower_copy(vendor, vn, tok);
            } else if (field == 2) {
                to_lower_copy(product, pn, tok);
                for (char *q = product; *q; q++) if (*q == '_') *q = ' ';
            } else if (field == 3) {
                to_lower_copy(version, verl, tok);
                done = 1;
                break;
            }
            if (c == '\0') break;
            p++;
            field++;
            ti = 0;
            continue;
        }
        if (ti < (int)sizeof(tok) - 1) tok[ti++] = c;
        p++;
    }
    if (!vendor[0] || !product[0]) return 0;
    if (strcmp(vendor, "*") == 0 || strcmp(product, "*") == 0) return 0;
    return 1;
}

static void build_range(JVal *cm, const char *cpever, char *out, size_t n) {
    const char *si = jstr(jget(cm, "versionStartIncluding"));
    const char *se = jstr(jget(cm, "versionStartExcluding"));
    const char *ei = jstr(jget(cm, "versionEndIncluding"));
    const char *ee = jstr(jget(cm, "versionEndExcluding"));
    char buf[128] = "";

    if (si && si[0]) snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), ">=%s", si);
    if (se && se[0])
        snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s>%s",
                 buf[0] ? "," : "", se);
    if (ei && ei[0])
        snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s<=%s",
                 buf[0] ? "," : "", ei);
    if (ee && ee[0])
        snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s<%s",
                 buf[0] ? "," : "", ee);

    if (!buf[0]) {
        if (cpever && cpever[0] && strcmp(cpever, "*") != 0 && strcmp(cpever, "-") != 0)
            snprintf(buf, sizeof(buf), "=%s", cpever);
        else
            snprintf(buf, sizeof(buf), "*");
    }
    copy_str(out, n, buf);
}

static void build_aliases(const char *vendor, const char *product, char *out, size_t n) {
    char lowv[96], lowp[96];
    to_lower_copy(lowv, sizeof(lowv), vendor);
    to_lower_copy(lowp, sizeof(lowp), product);
    if (!lowp[0]) {
        copy_str(out, n, lowv);
        return;
    }
    /* Names NVD uses that no server ever says about itself */
    static const struct { const char *vendor, *product, *aliases; } said[] = {
        { "apache",    "http server",                   "apache httpd|httpd|apache" },
        { "apache",    "tomcat",                        "apache tomcat|tomcat|apache-coyote" },
        { "microsoft", "internet information services", "microsoft-iis|iis" },
        { "microsoft", "internet information server",   "microsoft-iis|iis" },
        { "dropbear ssh project", "dropbear ssh",       "dropbear" },
        { "dropbear_ssh_project", "dropbear ssh",       "dropbear" },
        { "samba",     "samba",                         "samba|smbd" },
        { "postgresql", "postgresql",                   "postgresql|postgres" },
    };
    for (size_t i = 0; i < sizeof(said) / sizeof(said[0]); i++)
        if (strcmp(lowv, said[i].vendor) == 0 && strcmp(lowp, said[i].product) == 0) {
            copy_str(out, n, said[i].aliases);
            return;
        }
    /* vendor == product ise "redis redis" yerine yalniz "redis" yaz */
    if (!lowv[0] || strcmp(lowv, lowp) == 0) {
        copy_str(out, n, lowp);
        return;
    }
    snprintf(out, n, "%s %s", lowv, lowp);
    /* urun tek basina da takma ad olsun */
    static const char *const common[] = {                    /* would match everybody's banner */
        "server", "http server", "web server", "webserver", "ftp server", "ftpd", "mail server", "smtp server", "client",
        "manager", "agent", "gateway", "proxy", "router", "firewall", "engine", "core", "admin", "portal", "framework",
        "http", "https", "sshd", "ssh server", "service", "server manager", "application server", "firmware", "linux", "windows"
    };
    int plain = 0;
    for (size_t i = 0; i < sizeof(common) / sizeof(common[0]); i++) plain |= strcmp(lowp, common[i]) == 0;
    if (strlen(lowp) >= 4 && !plain) {
        size_t cur = strlen(out);
        if (cur + 1 + strlen(lowp) + 1 < n) {
            out[cur] = '|';
            copy_str(out + cur + 1, n - cur - 1, lowp);
        }
    }
}

static int nvd_obj_cb(const char *obj, size_t len, void *ud) {
    UpdCtx *ctx = (UpdCtx *)ud;
    ctx->page_objs++;

    char *copy = (char *)malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, obj, len); copy[len] = '\0';
    JVal *root = json_parse_len(copy, len);
    free(copy);
    if (!root || root->t != J_OBJ) { jval_free(root); return 0; }

    JVal *cve = jget(root, "cve");
    const char *id = cve ? jstr(jget(cve, "id")) : NULL;
    if (!id || strncmp(id, "CVE-", 4) != 0) { jval_free(root); return 0; }
    ctx->stats.nvd_cves++;
    map_put(&ctx->done, id, 1);

    /* Aciklama (tercihen Ingilizce) */
    char desc[256] = "";
    JVal *descs = jget(cve, "descriptions");
    if (descs && descs->t == J_ARR) {
        const char *first = NULL;
        for (int i = 0; i < descs->nitems; i++) {
            JVal *d = descs->items[i];
            const char *val = jstr(jget(d, "value"));
            if (!val) continue;
            if (!first) first = val;
            const char *lang = jstr(jget(d, "lang"));
            if (lang && strcmp(lang, "en") == 0) {
                copy_str(desc, sizeof(desc), val);
                break;
            }
        }
        if (!desc[0] && first) copy_str(desc, sizeof(desc), first);
    }

    /* CVSS */
    float cvss = 0.0f;
    char sev[16] = "";
    JVal *metrics = jget(cve, "metrics");
    if (metrics && metrics->t == J_OBJ) {
        /* Many new CVEs have a version 4 score only: without it they looked harmless. */
        static const char *const mk[4] = {
            "cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"
        };
        for (int m = 0; m < 4 && cvss <= 0.0f; m++) {
            JVal *arr = jget(metrics, mk[m]);
            if (!arr || arr->t != J_ARR) continue;
            for (int i = 0; i < arr->nitems && cvss <= 0.0f; i++) {
                JVal *item = arr->items[i];
                JVal *cd = jget(item, "cvssData");
                if (!cd) continue;
                double sc = jnum(jget(cd, "baseScore"), 0.0);
                if (sc > 0.0) {
                    cvss = (float)sc;
                    const char *bs = jstr(jget(cd, "baseSeverity"));
                    if (!bs) bs = jstr(jget(item, "baseSeverity"));
                    if (bs) copy_str(sev, sizeof(sev), bs);
                }
            }
        }
    }
    if (!sev[0]) copy_str(sev, sizeof(sev), cve_db_severity_from_cvss(cvss));

    /* KEV / EPSS */
    int kev = 0;
    float epss = 0.0f;
    int ki = map_get(ctx->kev_map, id);
    const char *kev_action = NULL;
    if (ki >= 0 && ki < ctx->nkev) {
        kev = 1;
        ctx->kev[ki].seen = 1;
        kev_action = ctx->kev[ki].action;
    }
    int ei = map_get(ctx->epss_map, id);
    if (ei >= 0 && ei < ctx->nepss) epss = ctx->epss[ei].epss;

    char rec_default[160];
    if (kev && kev_action && kev_action[0])
        copy_str(rec_default, sizeof(rec_default), kev_action);
    else
        copy_str(rec_default, sizeof(rec_default),
                 "Update to the newest version and check that the version matches");

    char desc_out[260];
    snprintf(desc_out, sizeof(desc_out), "%s%s",
             kev ? "[KEV] " : "",
             desc[0] ? desc : "NVD entry without a description");

    /* configurations -> nodes -> cpeMatch */
    JVal *confs = jget(cve, "configurations");
    if (confs && confs->t == J_ARR) {
        for (int ci = 0; ci < confs->nitems; ci++) {
            JVal *nodes = jget(confs->items[ci], "nodes");
            if (!nodes || nodes->t != J_ARR) continue;
            for (int ni = 0; ni < nodes->nitems; ni++) {
                JVal *cms = jget(nodes->items[ni], "cpeMatch");
                if (!cms || cms->t != J_ARR) continue;
                for (int mi = 0; mi < cms->nitems; mi++) {
                    JVal *cm = cms->items[mi];
                    if (!jbool(jget(cm, "vulnerable"), 0)) continue;
                    const char *crit = jstr(jget(cm, "criteria"));
                    if (!crit) continue;
                    char vendor[80], product[96], cpever[64];
                    if (!cpe_parse(crit, vendor, sizeof(vendor),
                                   product, sizeof(product), cpever, sizeof(cpever)))
                        continue;
                    char range[96];
                    build_range(cm, cpever, range, sizeof(range));
                    if (strcmp(range, "*") == 0) continue;     /* says nothing about a version: never matches */
                    char aliases[180];
                    build_aliases(vendor, product, aliases, sizeof(aliases));
                    write_rule(ctx, aliases, "*", range, id, cvss, sev,
                               kev, epss, desc_out, rec_default);
                }
            }
        }
    }

    jval_free(root);
    return 0;
}

static int is_remote_url(const char *s) {
    return s && (strncasecmp(s, "http://", 7) == 0 ||
                 strncasecmp(s, "https://", 8) == 0);
}

static void make_page_url(const char *base, int start, char *out, size_t n) {
    const char *si = strstr(base, "startIndex=");
    if (si) {
        size_t pre = (size_t)(si - base) + strlen("startIndex=");
        const char *num = si + strlen("startIndex=");
        const char *numend = num;
        while (*numend >= '0' && *numend <= '9') numend++;
        snprintf(out, n, "%.*s%d%s", (int)pre, base, start, numend);
    } else {
        snprintf(out, n, "%s%cstartIndex=%d", base,
                 strchr(base, '?') ? '&' : '?', start);
    }
}

static const char *base_name(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

/* The file remembers up to when it knows every change ("# complete to: <unix>"). */
time_t cve_update_complete_to(const char *path) {
    FILE *f = path ? fopen(path, "r") : NULL;
    long long t = 0;
    char line[256];
    for (int i = 0; f && i < 8 && fgets(line, sizeof(line), f); i++)
        if (sscanf(line, "# complete to: %lld", &t) == 1) break;
    if (f) fclose(f);
    return t > 0 && t <= (long long)time(NULL) ? (time_t)t : 0;
}

/* Rows of CVEs that did not change since the last update stay, with today's
 * KEV and EPSS. A KEV-only row is written anew further down. */
static void keep_old_rows(UpdCtx *ctx, const char *path) {
    FILE *f = fopen(path, "r");
    char line[2048];
    while (f && fgets(line, sizeof(line), f)) {
        char *c[10], *p = line;
        int n = 0;
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#') continue;
        while (n < 10 && p) {
            c[n++] = p;
            p = strchr(p, '\t');
            if (p) *p++ = '\0';
        }
        if (n != 10 || strcmp(c[2], "unverified") == 0 || map_get(&ctx->done, c[3]) >= 0) continue;
        int kev = atoi(c[6]), ki = map_get(ctx->kev_map, c[3]), ei = map_get(ctx->epss_map, c[3]);
        if (ctx->nkev) kev = ki >= 0;
        if (ki >= 0) ctx->kev[ki].seen = 1;
        const char *desc = c[8];
        char d[240];
        if (kev && strncmp(desc, "[KEV] ", 6) != 0) { snprintf(d, sizeof(d), "[KEV] %s", desc); desc = d; }
        write_rule(ctx, c[0], c[1], c[2], c[3], (float)atof(c[4]), c[5], kev,
                   ei >= 0 ? ctx->epss[ei].epss : (float)atof(c[7]), desc, c[9]);
        ctx->stats.kept++;
    }
    if (f) fclose(f);
}

void cve_update_build_recent_nvd_url(int days_back, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (days_back < 1) days_back = 1;
    if (days_back > 120) days_back = 120; /* NVD API 2.0 max date span is 120 days */
    time_t now = time(NULL);
    time_t start = now - (time_t)days_back * 86400;
    struct tm tm_s, tm_e;
    gmtime_r(&start, &tm_s);
    gmtime_r(&now, &tm_e);
    char s_buf[32], e_buf[32];
    strftime(s_buf, sizeof(s_buf), "%Y-%m-%dT00:00:00.000Z", &tm_s);
    strftime(e_buf, sizeof(e_buf), "%Y-%m-%dT23:59:59.999Z", &tm_e);
    snprintf(out, out_sz,
             "https://services.nvd.nist.gov/rest/json/cves/2.0"
             "?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=0",
             s_buf, e_buf);
}

int cve_update_run(const char *nvd_src, const char *kev_src,
                   const char *epss_src, const char *out_path,
                   int max_pages, int verbose,
                   CveUpdateStats *stats, char *err, size_t errsz) {
    return cve_update_run_until(nvd_src, kev_src, epss_src, out_path, max_pages, verbose, NULL, stats, err, errsz);
}

static int wait_unless(const atomic_int *cancel, int sec) {
    for (int i = 0; i < sec * 10; i++) {
        if (cancel && *cancel) return 0;
        usleep(100000);
    }
    return 1;
}

int cve_update_run_until(const char *nvd_src, const char *kev_src,
                         const char *epss_src, const char *out_path,
                         int max_pages, int verbose, const atomic_int *cancel,
                         CveUpdateStats *stats, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (stats) memset(stats, 0, sizeof(*stats));
    if (!out_path || !out_path[0]) {
        if (err) snprintf(err, errsz, "output path is empty");
        return -1;
    }

    char resolved_nvd[1200] = "";
    int merge = 0, recent = 0, complete = 0;
    t_cancel = cancel;
    const time_t started = time(NULL);
    if (nvd_src && strcmp(nvd_src, CVE_NVD_RECENT_MAGIC) == 0) {
        const char *compact_feed = getenv("ASHWIRE_CVE_FEED_URL");
        if (compact_feed && compact_feed[0]) {
            /* Direct pre-built compact TSV feed fast path */
            char *fbuf = NULL; size_t flen = 0; char ferr[200] = "";
            if (fetch_url(compact_feed, &fbuf, &flen, ferr, sizeof(ferr)) == 0 &&
                fbuf && flen > 32 && strncmp(fbuf, "# ashwire-nvd", 13) == 0) {
                mkdir_parent(out_path);
                char tmp_p[600];
                snprintf(tmp_p, sizeof(tmp_p), "%s.tmp", out_path);
                FILE *ffp = fopen(tmp_p, "wb");
                if (ffp) {
                    int ok = (fwrite(fbuf, 1, flen, ffp) == flen && fclose(ffp) == 0 &&
                              rename(tmp_p, out_path) == 0);
                    if (ok) {
                        int lines = 0;
                        for (size_t i = 0; i < flen; i++) if (fbuf[i] == '\n') lines++;
                        free(fbuf);
                        if (stats) {
                            stats->rules = lines;
                            copy_str(stats->out_path, sizeof(stats->out_path), out_path);
                        }
                        return 0;
                    }
                    unlink(tmp_p);
                }
            }
            free(fbuf);
        }
        /* Only what changed since the last complete update, a day of overlap included. */
        time_t from = cve_update_complete_to(out_path);
        long days = from ? (long)((time(NULL) - from) / 86400) + 1 : 120;
        merge = from && days < 120;
        cve_update_build_recent_nvd_url(merge ? (int)days : 120, resolved_nvd, sizeof(resolved_nvd));
        const char *mirror = getenv("ASHWIRE_NVD_URL");
        if (mirror && mirror[0]) {
            char q[600];
            snprintf(q, sizeof(q), "%s", strchr(resolved_nvd, '?'));
            snprintf(resolved_nvd, sizeof(resolved_nvd), "%.500s%s", mirror, q);
        }
        nvd_src = resolved_nvd;
        recent = 1;
    }

    UpdCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    KevEntry *kev_arr = NULL;
    int kev_count = 0, kev_cap = 0;
    StrMap kev_map;
    memset(&kev_map, 0, sizeof(kev_map));

    EpssEntry *epss_arr = NULL;
    int epss_count = 0, epss_cap = 0;
    StrMap epss_map;
    memset(&epss_map, 0, sizeof(epss_map));

    /* 1) CISA KEV */
    if (kev_src && kev_src[0]) {
        char *buf = NULL; size_t blen = 0;
        char ferr[200] = "";
        if (fetch_url(kev_src, &buf, &blen, ferr, sizeof(ferr)) != 0) {
            if (err) snprintf(err, errsz, "failed to fetch KEV feed: %s", ferr);
            goto fail;
        }
        KevParseCtx kctx;
        kctx.arr = &kev_arr; kctx.count = &kev_count;
        kctx.cap = &kev_cap; kctx.map = &kev_map;
        int n = stream_array_objects(buf, blen, "vulnerabilities", kev_obj_cb, &kctx);
        free(buf);
        if (n < 0) {
            if (err) snprintf(err, errsz, "failed to parse KEV JSON");
            goto fail;
        }
        if (verbose) fprintf(stderr, "[UPDATE-DB] KEV: %d entries\n", kev_count);
    }

    /* 2) EPSS (optional; non-fatal if upstream is temporarily unavailable) */
    if (epss_src && epss_src[0]) {
        char *buf = NULL; size_t blen = 0;
        char ferr[200] = "";
        if (fetch_url(epss_src, &buf, &blen, ferr, sizeof(ferr)) == 0) {
            parse_epss_data(buf, blen, &epss_arr, &epss_count, &epss_cap,
                            &epss_map, verbose);
            free(buf);
        } else if (verbose) {
            fprintf(stderr, "[UPDATE-DB] EPSS optional feed skipped: %s\n", ferr);
        }
    }

    /* 3) Cikti dosyasi */
    mkdir_parent(out_path);
    char tmp_path[600];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", out_path);
    FILE *fp = fopen(tmp_path, "w");
    if (!fp) {
        if (err) snprintf(err, errsz, "cannot open output file: %s (%s)",
                          tmp_path, strerror(errno));
        goto fail;
    }

    ctx.fp = fp;
    ctx.kev = kev_arr; ctx.nkev = kev_count; ctx.kev_map = &kev_map;
    ctx.epss = epss_arr; ctx.nepss = epss_count; ctx.epss_map = &epss_map;

    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    char ts[40];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    fprintf(fp, "# version: 0000-00-00\n# complete to: %-12lld\n", 0LL);
    fprintf(fp, "# generated: %s\n", ts);
    fprintf(fp, "# source: NVD/KEV/EPSS (ashwire --update-db)\n");

    /* 4) NVD sayfalari */
    if (nvd_src && nvd_src[0]) {
        int remote = is_remote_url(nvd_src);
        int start = 0;
        long total = -1;
        int page = 0;
        for (;;) {
            if (max_pages > 0 && page >= max_pages) break;
            if (cancel && *cancel) {
                if (err && errsz) snprintf(err, errsz, "stopped");
                fclose(fp); unlink(tmp_path);
                goto fail;
            }
            char page_url[1200];
            if (remote) {
                if (page == 0) copy_str(page_url, sizeof(page_url), nvd_src);
                else make_page_url(nvd_src, start, page_url, sizeof(page_url));
            } else {
                copy_str(page_url, sizeof(page_url), nvd_src);
            }
            char *buf = NULL; size_t blen = 0;
            char ferr[200] = "";
            int tries = 0;
            while (fetch_url(page_url, &buf, &blen, ferr, sizeof(ferr)) != 0 && remote &&
                   ++tries < 3 && wait_unless(cancel, 6)) {}
            if (!buf) {
                snprintf(err, errsz, "failed to fetch NVD feed: %s", ferr);
                fclose(fp); unlink(tmp_path);
                goto fail;
            }
            if (page == 0) {
                total = json_simple_long(buf, blen, "totalResults");
                if (verbose && total > 0)
                    fprintf(stderr, "[UPDATE-DB] NVD toplam=%ld\n", total);
            }
            ctx.page_objs = 0;
            int n = stream_array_objects(buf, blen, "vulnerabilities",
                                         nvd_obj_cb, &ctx);
            free(buf);
            if (n < 0) {
                snprintf(err, errsz, "failed to parse NVD JSON (page %d)", page);
                fclose(fp); unlink(tmp_path);
                goto fail;
            }
            page++;
            ctx.stats.pages = page;
            if (verbose)
                fprintf(stderr, "[UPDATE-DB] NVD sayfa %d: %d CVE\n",
                        page, ctx.page_objs);
            if (!remote) break;
            start += ctx.page_objs;
            if (total >= 0 && start >= total) { complete = 1; break; }
            if (ctx.page_objs == 0) break;
            if (max_pages > 0 && page >= max_pages) break;
            /* NVD API hiz siniri (API anahtarsiz ~5 istek/30 sn) */
            wait_unless(cancel, 6);
        }
    }

    if (merge) keep_old_rows(&ctx, out_path);

    /* 5) Record KEV-only entries with explicit "unverified" version marker (NEVER "*" wildcard,
     * so patched versions do not suffer false-positive KEV floods). */
    for (int i = 0; i < kev_count; i++) {
        if (kev_arr[i].seen) continue;
        if (!kev_arr[i].vendor[0] || !kev_arr[i].product[0]) continue;
        char vendor[80], product[96];
        to_lower_copy(vendor, sizeof(vendor), kev_arr[i].vendor);
        to_lower_copy(product, sizeof(product), kev_arr[i].product);
        for (char *q = product; *q; q++) if (*q == '_') *q = ' ';
        char aliases[180];
        build_aliases(vendor, product, aliases, sizeof(aliases));
        float epss = 0.0f;
        int ei = map_get(&epss_map, kev_arr[i].cve);
        if (ei >= 0 && ei < epss_count) epss = epss_arr[ei].epss;
        char desc[260];
        snprintf(desc, sizeof(desc), "%s%s%s",
                 kev_arr[i].name[0] ? kev_arr[i].name : kev_arr[i].cve,
                 kev_arr[i].desc[0] ? " - " : "",
                 kev_arr[i].desc[0] ? kev_arr[i].desc : "");
        const char *rec = kev_arr[i].action[0] ? kev_arr[i].action :
                          "Apply CISA KEV required vendor remediation";
        write_rule(&ctx, aliases, "*", "unverified", kev_arr[i].cve, 0.0f, "HIGH",
                   1, epss, desc, rec);
        ctx.stats.kev_only_added++;
    }

    int werr = ctx.write_error;
    if (recent && merge && !complete) {
        if (err && errsz) snprintf(err, errsz, "NVD sent only a part of the changes; the previous data stays in use");
        fclose(fp); unlink(tmp_path);
        goto fail;
    }
    if (fseek(fp, 0, SEEK_SET) == 0) {             /* over the placeholder, exact same 50-byte length */
        char vdate[16] = "2026-01-01";
        time_t now_v = time(NULL);
        struct tm gtm;
        if (gmtime_r(&now_v, &gtm)) strftime(vdate, sizeof(vdate), "%Y-%m-%d", &gtm);
        fprintf(fp, "# version: %s\n# complete to: %-12lld\n", vdate, complete && recent ? (long long)started : 0LL);
    }
    if (fclose(fp) != 0 || werr) {
        if (err && errsz) snprintf(err, errsz, "output write error: %s", tmp_path);
        unlink(tmp_path);
        goto fail;
    }
    if (rename(tmp_path, out_path) != 0) {
        if (err && errsz) snprintf(err, errsz, "failed to rename output file: %s (%s)", out_path, strerror(errno));
        unlink(tmp_path);
        goto fail;
    }

    if (stats) {
        ctx.stats.kev_entries = kev_count;
        ctx.stats.epss_entries = epss_count;
        copy_str(ctx.stats.out_path, sizeof(ctx.stats.out_path), out_path);
        *stats = ctx.stats;
    }

    free(kev_arr);
    free(epss_arr);
    map_free(&kev_map);
    map_free(&epss_map);
    map_free(&ctx.done);
    return 0;

fail:
    free(kev_arr);
    free(epss_arr);
    map_free(&kev_map);
    map_free(&epss_map);
    map_free(&ctx.done);
    return -1;
}
