/* https_client.c — see https_client.h */
#include "https_client.h"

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
#include <sys/time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

#define STEP_MS 10000

static int split_url(const char *url, char *host, size_t host_sz, char *port, size_t port_sz, const char **path) {
    if (!url || strncasecmp(url, "https://", 8) != 0) return -1;
    for (const char *c = url; *c; c++) if ((unsigned char)*c <= 0x20 || *c == 0x7F) return -1;
    const char *h = url + 8, *end = h + strcspn(h, "/?#"), *hend, *p;
    if (memchr(h, '@', (size_t)(end - h))) return -1;
    if (*h == '[') {                                    /* IPv6 */
        h++;
        hend = memchr(h, ']', (size_t)(end - h));
        if (!hend) return -1;
        p = hend + 1;
    } else {
        hend = memchr(h, ':', (size_t)(end - h));
        if (!hend) hend = end;
        p = hend;
    }
    if (hend == h || (size_t)(hend - h) >= host_sz) return -1;
    snprintf(host, host_sz, "%.*s", (int)(hend - h), h);
    snprintf(port, port_sz, "443");
    if (p < end) {
        if (*p != ':' || end - p < 2 || end - p > 6) return -1;
        for (const char *d = p + 1; d < end; d++) if (!isdigit((unsigned char)*d)) return -1;
        snprintf(port, port_sz, "%.*s", (int)(end - p - 1), p + 1);
        if (atoi(port) < 1 || atoi(port) > 65535) return -1;
    }
    *path = end;
    return 0;
}

int https_url_ok(const char *url) {
    char host[256], port[8];
    const char *path;
    return split_url(url, host, sizeof(host), port, sizeof(port), &path) == 0;
}

#ifdef HAVE_OPENSSL

static int dial(const char *host, const char *port) {
    struct addrinfo hint, *list = NULL;
    memset(&hint, 0, sizeof(hint));
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hint, &list) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *a = list; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) continue;
        int bad = 0;
        socklen_t sl = sizeof(bad);
        struct pollfd pf = { fd, POLLOUT, 0 };
        if ((connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) ||
            poll(&pf, 1, STEP_MS) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &bad, &sl) != 0 || bad) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(list);
    if (fd >= 0) {
        struct timeval tv = { STEP_MS / 1000, 0 };
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return fd;
}

static int pin_matches(SSL *ssl, const char *pin) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    unsigned char *der = NULL, md[32], b64[48];
    unsigned n = 0;
    int ok = 0;
    if (!cert) return 0;
    int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    if (len > 0 && EVP_Digest(der, (size_t)len, md, &n, EVP_sha256(), NULL) == 1 && n == 32) {
        EVP_EncodeBlock(b64, md, 32);
        ok = strncmp(pin, "sha256//", 8) == 0 && strcmp(pin + 8, (char *)b64) == 0;
    }
    OPENSSL_free(der);
    X509_free(cert);
    return ok;
}

static int write_all(SSL *ssl, const char *p, size_t n) {
    while (n) {
        int w = SSL_write(ssl, p, n > 16384 ? 16384 : (int)n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* in place; -1 = cut off or malformed */
static int dechunk(char *b, size_t len) {
    char *in = b, *out = b, *end = b + len;
    for (;;) {
        char *stop;
        if (in >= end || !isxdigit((unsigned char)*in)) return -1;
        unsigned long n = strtoul(in, &stop, 16);
        char *nl = memchr(stop, '\n', (size_t)(end - stop));
        if (!nl) return -1;
        in = nl + 1;
        if (n == 0) break;
        if (n > (size_t)(end - in) || (size_t)(end - in) - n < 2) return -1;
        memmove(out, in, n);
        out += n;
        in += n + 2;
    }
    *out = '\0';
    return 0;
}

/* value of a header line inside [h, h+len), or NULL */
static const char *header(const char *h, size_t len, const char *name) {
    size_t nl = strlen(name);
    for (const char *p = h, *end = h + len; p < end; ) {
        const char *e = memchr(p, '\n', (size_t)(end - p));
        if (!e) e = end;
        if ((size_t)(e - p) > nl && strncasecmp(p, name, nl) == 0 && p[nl] == ':') return p + nl + 1 + strspn(p + nl + 1, " ");
        p = e + 1;
    }
    return NULL;
}

/* strip sensitive headers (Authorization/Cookie) when redirecting across origins */
static void strip_sensitive_headers(const char *hdrs, char *out, size_t out_sz) {
    out[0] = '\0';
    if (!hdrs || !hdrs[0]) return;
    size_t pos = 0;
    for (const char *p = hdrs; *p; ) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p + 1) : strlen(p);
        if (strncasecmp(p, "Authorization:", 14) != 0 &&
            strncasecmp(p, "Cookie:", 7) != 0) {
            if (pos + len < out_sz) {
                memcpy(out + pos, p, len);
                pos += len;
                out[pos] = '\0';
            }
        }
        p += len;
    }
}

static int https_send_once(const HttpsRequest *rq, char **reply, char *redir_out, size_t redir_sz,
                           char *err, size_t err_sz) {
    char host[256], port[8], head[4096];
    const char *path;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    char *buf = NULL;
    int fd = -1, status = -1;
    *reply = NULL;
    if (redir_out && redir_sz) redir_out[0] = '\0';
    if (split_url(rq->url, host, sizeof(host), port, sizeof(port), &path) != 0) {
        snprintf(err, err_sz, "Not a valid https:// address");
        return -1;
    }
    const char *method = (rq->method && rq->method[0]) ? rq->method : "GET";
    size_t body = rq->body ? strlen(rq->body) : 0, max = rq->max_reply ? rq->max_reply : 256 * 1024;
    int send_cl = (body > 0) || (strcasecmp(method, "POST") == 0 || strcasecmp(method, "PUT") == 0 || strcasecmp(method, "PATCH") == 0);
    char cl_hdr[64] = "";
    if (send_cl) snprintf(cl_hdr, sizeof(cl_hdr), "Content-Length: %zu\r\n", body);
    int v6 = strchr(host, ':') != NULL;
    int hn = snprintf(head, sizeof(head),
                      "%s %s%.*s HTTP/1.1\r\nHost: %s%s%s%s%s\r\nUser-Agent: Ashwire\r\nAccept: application/json\r\n"
                      "Connection: close\r\n%s%s\r\n",
                      method, *path == '/' ? "" : "/", (int)strcspn(path, "#"), path,
                      v6 ? "[" : "", host, v6 ? "]" : "", strcmp(port, "443") ? ":" : "", strcmp(port, "443") ? port : "",
                      cl_hdr, rq->headers ? rq->headers : "");
    if (hn < 0 || hn >= (int)sizeof(head)) {
        snprintf(err, err_sz, "The request is too long");
        return -1;
    }
    fd = dial(host, port);
    if (fd < 0) {
        snprintf(err, err_sz, "%.100s cannot be reached", host);
        return -1;
    }
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        if (!rq->pin) {
            SSL_CTX_set_default_verify_paths(ctx);
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        }
        ssl = SSL_new(ctx);
    }
    if (!ssl) goto done;
    SSL_set_fd(ssl, fd);
    int is_ip = v6 || strspn(host, "0123456789.") == strlen(host);
    if (!is_ip) SSL_set_tlsext_host_name(ssl, host);
    if (!rq->pin) {
        if (is_ip) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host);
        else SSL_set1_host(ssl, host);
    }
    if (SSL_connect(ssl) != 1) {
        long v = SSL_get_verify_result(ssl);
        if (v != X509_V_OK) snprintf(err, err_sz, "The certificate of %.80s is not trusted: %.60s", host, X509_verify_cert_error_string(v));
        else snprintf(err, err_sz, "%.100s does not answer over TLS", host);
        goto done;
    }
    if (rq->pin && !pin_matches(ssl, rq->pin)) {
        snprintf(err, err_sz, "%.80s has another key than expected", host);
        goto done;
    }
    if (write_all(ssl, head, (size_t)hn) != 0 || (body && write_all(ssl, rq->body, body) != 0)) goto broken;

    size_t cap = 8192, len = 0;
    buf = malloc(cap + 1);
    while (buf) {
        if (len == cap) {
            if (cap >= max + sizeof(head)) {
                snprintf(err, err_sz, "The answer of %.80s is too long", host);
                goto done;
            }
            char *nb = realloc(buf, cap * 2 + 1);
            if (!nb) goto broken;
            buf = nb;
            cap *= 2;
        }
        int n = SSL_read(ssl, buf + len, (int)(cap - len));
        if (n > 0) {
            len += (size_t)n;
            continue;
        }
        int serr = SSL_get_error(ssl, n);
        if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
            struct pollfd pf = { fd, (short)(serr == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN), 0 };
            if (poll(&pf, 1, STEP_MS) > 0) continue;
            goto broken;
        }
        if (serr == SSL_ERROR_ZERO_RETURN) break; /* clean TLS close_notify EOF */
        if (serr == SSL_ERROR_SYSCALL) {
            if (errno == EINTR) continue;
            if (errno == 0 && n == 0 && len > 0) break; /* peer closed TCP cleanly after Connection: close */
        }
        goto broken;
    }
    if (!buf) goto broken;
    buf[len] = '\0';
    char *sep = strstr(buf, "\r\n\r\n");
    int code = 0;
    if (!sep || sscanf(buf, "HTTP/1.%*c %3d", &code) != 1 || code < 100) goto broken;
    size_t hlen = (size_t)(sep - buf);
    char *data = sep + 4;
    size_t dlen = len - hlen - 4;
    const char *loc = header(buf, hlen, "Location");
    if (loc && redir_out && redir_sz > 0) {
        size_t ll = strcspn(loc, "\r\n");
        if (ll > 0 && ll < redir_sz) {
            memcpy(redir_out, loc, ll);
            redir_out[ll] = '\0';
        }
    }
    const char *te = header(buf, hlen, "Transfer-Encoding"), *cl = header(buf, hlen, "Content-Length");
    if (te && strncasecmp(te, "chunked", 7) == 0) {
        if (dechunk(data, dlen) != 0) goto broken;
    } else if (cl) {
        unsigned long long want = strtoull(cl, NULL, 10);
        if (want > dlen) goto broken;
        data[want] = '\0';
    }
    memmove(buf, data, strlen(data) + 1);
    *reply = buf;
    buf = NULL;
    status = code;
    goto done;
broken:
    snprintf(err, err_sz, "The connection to %.80s broke off", host);
done:
    free(buf);
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
    close(fd);
    return status;
}

int https_send(const HttpsRequest *rq, char **reply, char *err, size_t err_sz) {
    if (!rq || !reply) return -1;
    HttpsRequest cur = *rq;
    char cur_url[1024], next_url[1024], loc[1024], safe_hdrs[2048];
    if (!rq->url) {
        snprintf(err, err_sz, "Not a valid https:// address");
        return -1;
    }
    snprintf(cur_url, sizeof(cur_url), "%s", rq->url);
    cur.url = cur_url;

    for (int hop = 0; hop <= 3; hop++) {
        loc[0] = '\0';
        int status = https_send_once(&cur, reply, loc, sizeof(loc), err, err_sz);
        if (status < 0) return status;
        if ((status == 301 || status == 302 || status == 307 || status == 308) && loc[0] && hop < 3) {
            char cur_host[256], cur_port[8], dst_host[256], dst_port[8];
            const char *cur_path, *dst_path;
            if (split_url(cur.url, cur_host, sizeof(cur_host), cur_port, sizeof(cur_port), &cur_path) != 0)
                return status;
            if (loc[0] == '/') {
                int v6 = strchr(cur_host, ':') != NULL;
                int n = snprintf(next_url, sizeof(next_url), "https://%s%s%s%s%s%s",
                                 v6 ? "[" : "", cur_host, v6 ? "]" : "",
                                 strcmp(cur_port, "443") ? ":" : "", strcmp(cur_port, "443") ? cur_port : "",
                                 loc);
                if (n < 0 || n >= (int)sizeof(next_url)) return status;
            } else if (strncasecmp(loc, "https://", 8) == 0) {
                snprintf(next_url, sizeof(next_url), "%s", loc);
            } else {
                /* Refuse downgrade to non-HTTPS on redirect */
                return status;
            }
            if (split_url(next_url, dst_host, sizeof(dst_host), dst_port, sizeof(dst_port), &dst_path) != 0)
                return status;
            int same_origin = (strcasecmp(cur_host, dst_host) == 0 && strcmp(cur_port, dst_port) == 0);
            if (cur.pin && !same_origin) {
                /* Never follow cross-origin redirect when a specific server key pin is enforced */
                return status;
            }
            free(*reply);
            *reply = NULL;
            snprintf(cur_url, sizeof(cur_url), "%s", next_url);
            cur.url = cur_url;
            if (!same_origin && cur.headers) {
                strip_sensitive_headers(cur.headers, safe_hdrs, sizeof(safe_hdrs));
                cur.headers = safe_hdrs[0] ? safe_hdrs : NULL;
            }
            if (status == 301 || status == 302) {
                cur.method = "GET";
                cur.body = NULL;
            }
            continue;
        }
        return status;
    }
    return -1;
}

#else
int https_send(const HttpsRequest *rq, char **reply, char *err, size_t err_sz) {
    (void)rq;
    *reply = NULL;
    snprintf(err, err_sz, "This build has no TLS");
    return -1;
}
#endif
