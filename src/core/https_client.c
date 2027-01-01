/* https_client.c — Shared HTTP/HTTPS client (IPv4/IPv6, TLS 1.2+, redirects, chunked decode, MSG_NOSIGNAL) */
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
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#endif

#define DEFAULT_STEP_MS 10000

static int split_url_ex(const char *url, int allow_http, int *is_tls,
                        char *host, size_t host_sz, char *port, size_t port_sz, const char **path) {
    if (!url) return -1;
    const char *h = NULL;
    if (strncasecmp(url, "https://", 8) == 0) {
        if (is_tls) *is_tls = 1;
        h = url + 8;
        snprintf(port, port_sz, "443");
    } else if (allow_http && strncasecmp(url, "http://", 7) == 0) {
        if (is_tls) *is_tls = 0;
        h = url + 7;
        snprintf(port, port_sz, "80");
    } else {
        return -1;
    }
    for (const char *c = url; *c; c++) if ((unsigned char)*c <= 0x20 || *c == 0x7F) return -1;
    const char *end = h + strcspn(h, "/?#"), *hend, *p;
    if (memchr(h, '@', (size_t)(end - h))) return -1;
    if (*h == '[') {                                    /* IPv6 literal */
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
    return split_url_ex(url, 0, NULL, host, sizeof(host), port, sizeof(port), &path) == 0;
}

static int is_ssrf_metadata_addr(const struct sockaddr *sa) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        /* Block link-local / cloud metadata 169.254.0.0/16 (incl. 169.254.169.254) */
        if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return 1;
    } else if (sa->sa_family == AF_INET6) {
        const uint8_t *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
        /* Block IPv4-mapped 169.254.0.0/16 and AWS IPv6 IMDS fd00:ec2::254 */
        if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
            b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
            b[8] == 0 && b[9] == 0 && b[10] == 0xff && b[11] == 0xff &&
            b[12] == 169 && b[13] == 254)
            return 1;
        if (b[0] == 0xfd && b[1] == 0x00 && b[2] == 0x0e && b[3] == 0xc2 &&
            b[14] == 0x02 && b[15] == 0x54)
            return 1;
    }
    return 0;
}

static int dial_tcp(const char *host, const char *port, int step_ms) {
    struct addrinfo hint, *list = NULL;
    memset(&hint, 0, sizeof(hint));
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hint, &list) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *a = list; a && fd < 0; a = a->ai_next) {
        if (is_ssrf_metadata_addr(a->ai_addr)) continue;
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) continue;
        int bad = 0;
        socklen_t sl = sizeof(bad);
        struct pollfd pf = { fd, POLLOUT, 0 };
        if ((connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) ||
            poll(&pf, 1, step_ms) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &bad, &sl) != 0 || bad) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(list);
    if (fd >= 0) {
        struct timeval tv = { step_ms / 1000, (step_ms % 1000) * 1000 };
        if (tv.tv_sec == 0 && tv.tv_usec == 0) tv.tv_sec = 1;
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return fd;
}

#ifdef HAVE_OPENSSL
static int pin_matches(SSL *ssl, const char *pin, char *seen) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    unsigned char *der = NULL, md[32], b64[48];
    unsigned n = 0;
    int ok = 0;
    if (!cert) return 0;
    int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    if (len > 0 && EVP_Digest(der, (size_t)len, md, &n, EVP_sha256(), NULL) == 1 && n == 32) {
        EVP_EncodeBlock(b64, md, 32);
        ok = pin && strncmp(pin, "sha256//", 8) == 0 && strcmp(pin + 8, (char *)b64) == 0;
        if (seen) snprintf(seen, 56, "sha256//%s", (char *)b64);
    }
    OPENSSL_free(der);
    X509_free(cert);
    return ok;
}
#endif

static int write_all_io(int fd, void *ssl_ptr, const char *p, size_t n) {
    while (n) {
        ssize_t w;
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            w = SSL_write((SSL *)ssl_ptr, p, n > 16384 ? 16384 : (int)n);
            if (w <= 0) return -1;
        } else
#else
        (void)ssl_ptr;
#endif
        {
            w = send(fd, p, n > 16384 ? 16384 : n, MSG_NOSIGNAL);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Read chunk; returns >0 bytes, 0 on clean EOF, -1 on error/timeout */
static int read_some_io(int fd, void *ssl_ptr, void *buf, int cap, int step_ms, int have_data) {
    for (;;) {
#ifdef HAVE_OPENSSL
        if (ssl_ptr) {
            SSL *ssl = (SSL *)ssl_ptr;
            int n = SSL_read(ssl, buf, cap);
            if (n > 0) return n;
            int serr = SSL_get_error(ssl, n);
            if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                struct pollfd pf = { fd, (short)(serr == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN), 0 };
                if (poll(&pf, 1, step_ms) > 0) continue;
                return -1;
            }
            if (serr == SSL_ERROR_ZERO_RETURN) return 0;
            if (serr == SSL_ERROR_SYSCALL) {
                if (errno == EINTR) continue;
                if (errno == 0 && n == 0 && have_data) return 0;
            }
            /* Small devices hang up without a goodbye. Whether the answer is complete is seen by its
             * length or its last chunk. */
            if (serr == SSL_ERROR_SSL && have_data && ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
                ERR_clear_error();
                return 0;
            }
            return -1;
        }
#else
        (void)ssl_ptr; (void)step_ms; (void)have_data;
#endif
        ssize_t n = recv(fd, buf, (size_t)cap, 0);
        if (n > 0) return (int)n;
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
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
        if ((size_t)(e - p) > nl && strncasecmp(p, name, nl) == 0 && p[nl] == ':')
            return p + nl + 1 + strspn(p + nl + 1, " \t");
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
    int is_tls = 1;
#ifdef HAVE_OPENSSL
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
#else
    void *ssl = NULL;
#endif
    char *buf = NULL;
    int fd = -1, status = -1;
    int step_ms = (rq->timeout_ms > 0) ? rq->timeout_ms : DEFAULT_STEP_MS;
    *reply = NULL;
    if (redir_out && redir_sz) redir_out[0] = '\0';
    if (rq->resp_headers && rq->resp_headers_sz) rq->resp_headers[0] = '\0';

    if (split_url_ex(rq->url, rq->allow_http, &is_tls, host, sizeof(host), port, sizeof(port), &path) != 0) {
        if (err && err_sz) snprintf(err, err_sz, rq->allow_http ? "Not a valid http(s):// address" : "Not a valid https:// address");
        return -1;
    }
#ifndef HAVE_OPENSSL
    if (is_tls) {
        if (err && err_sz) snprintf(err, err_sz, "This build has no TLS");
        return -1;
    }
#endif

    const char *method = (rq->method && rq->method[0]) ? rq->method : "GET";
    size_t body = rq->body ? strlen(rq->body) : 0, max = rq->max_reply ? rq->max_reply : 256 * 1024;
    int send_cl = (body > 0) || (strcasecmp(method, "POST") == 0 || strcasecmp(method, "PUT") == 0 || strcasecmp(method, "PATCH") == 0);
    char cl_hdr[64] = "";
    if (send_cl) snprintf(cl_hdr, sizeof(cl_hdr), "Content-Length: %zu\r\n", body);
    int v6 = strchr(host, ':') != NULL;
    const char *def_port = is_tls ? "443" : "80";
    int show_port = strcmp(port, def_port) != 0;
    int hn = snprintf(head, sizeof(head),
                      "%s %s%.*s HTTP/1.1\r\nHost: %s%s%s%s%s\r\nUser-Agent: Ashwire\r\nAccept: application/json\r\n"
                      "Connection: close\r\n%s%s\r\n",
                      method, *path == '/' ? "" : "/", (int)strcspn(path, "#"), path,
                      v6 ? "[" : "", host, v6 ? "]" : "", show_port ? ":" : "", show_port ? port : "",
                      cl_hdr, rq->headers ? rq->headers : "");
    if (hn < 0 || hn >= (int)sizeof(head)) {
        if (err && err_sz) snprintf(err, err_sz, "The request is too long");
        return -1;
    }
    fd = dial_tcp(host, port, step_ms);
    if (fd < 0) {
        if (err && err_sz) snprintf(err, err_sz, "%.100s cannot be reached", host);
        return -1;
    }
#ifdef HAVE_OPENSSL
    if (is_tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx) {
            SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
            if (!rq->pin && !rq->insecure_tls) {
                SSL_CTX_set_default_verify_paths(ctx);
                SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            } else {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
            }
            ssl = SSL_new(ctx);
        }
        if (!ssl) goto done;
        SSL_set_fd(ssl, fd);
        int is_ip = v6 || strspn(host, "0123456789.") == strlen(host);
        if (!is_ip) SSL_set_tlsext_host_name(ssl, host);
        if (!rq->pin && !rq->insecure_tls) {
            int ok_host = is_ip
                ? (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1)
                : (SSL_set1_host(ssl, host) == 1);
            if (!ok_host) {
                if (err && err_sz) snprintf(err, err_sz, "Invalid TLS verification host: %.80s", host);
                goto done;
            }
        }
        if (SSL_connect(ssl) != 1) {
            long v = SSL_get_verify_result(ssl);
            if (err && err_sz) {
                if (v != X509_V_OK) snprintf(err, err_sz, "The certificate of %.80s is not trusted: %.60s", host, X509_verify_cert_error_string(v));
                else snprintf(err, err_sz, "%.100s does not answer over TLS", host);
            }
            goto done;
        }
        if (rq->pin && !pin_matches(ssl, rq->pin, rq->seen_pin)) {
            if (err && err_sz) snprintf(err, err_sz, "%.80s has another key than expected", host);
            goto done;
        }
    }
#endif
    if (write_all_io(fd, ssl, head, (size_t)hn) != 0 || (body && write_all_io(fd, ssl, rq->body, body) != 0))
        goto broken;

    size_t cap = 8192, len = 0;
    buf = malloc(cap + 1);
    while (buf) {
        if (len == cap) {
            if (cap >= max + sizeof(head)) {
                if (err && err_sz) snprintf(err, err_sz, "The answer of %.80s is too long", host);
                goto done;
            }
            char *nb = realloc(buf, cap * 2 + 1);
            if (!nb) goto broken;
            buf = nb;
            cap *= 2;
        }
        int n = read_some_io(fd, ssl, buf + len, (int)(cap - len), step_ms, len > 0);
        if (n > 0) {
            len += (size_t)n;
            continue;
        }
        if (n == 0) break;
        goto broken;
    }
    if (!buf) goto broken;
    buf[len] = '\0';
    char *sep = strstr(buf, "\r\n\r\n");
    int code = 0;
    if (!sep || sscanf(buf, "HTTP/1.%*c %3d", &code) != 1 || code < 100) goto broken;
    size_t hlen = (size_t)(sep - buf);
    if (rq->resp_headers && rq->resp_headers_sz > 1) {
        size_t cp = hlen < rq->resp_headers_sz - 1 ? hlen : rq->resp_headers_sz - 1;
        memcpy(rq->resp_headers, buf, cp);
        rq->resp_headers[cp] = '\0';
    }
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
    if (err && err_sz) snprintf(err, err_sz, "The connection to %.80s broke off", host);
done:
    free(buf);
#ifdef HAVE_OPENSSL
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
#endif
    close(fd);
    return status;
}

int https_send(const HttpsRequest *rq, char **reply, char *err, size_t err_sz) {
    if (!rq || !reply) return -1;
    HttpsRequest cur = *rq;
    char cur_url[1024], next_url[1024], loc[1024], safe_hdrs[2048];
    if (!rq->url) {
        if (err && err_sz) snprintf(err, err_sz, "Not a valid address");
        return -1;
    }
    snprintf(cur_url, sizeof(cur_url), "%s", rq->url);
    cur.url = cur_url;
    int max_hops = rq->no_redirects ? 0 : 3;

    for (int hop = 0; hop <= max_hops; hop++) {
        loc[0] = '\0';
        int status = https_send_once(&cur, reply, loc, sizeof(loc), err, err_sz);
        if (status < 0) return status;
        if ((status == 301 || status == 302 || status == 307 || status == 308) && loc[0] && hop < max_hops) {
            char cur_host[256], cur_port[8], dst_host[256], dst_port[8];
            const char *cur_path, *dst_path;
            int cur_tls = 1, dst_tls = 1;
            if (split_url_ex(cur.url, cur.allow_http, &cur_tls, cur_host, sizeof(cur_host), cur_port, sizeof(cur_port), &cur_path) != 0)
                return status;
            if (loc[0] == '/') {
                int v6 = strchr(cur_host, ':') != NULL;
                const char *def_p = cur_tls ? "443" : "80";
                int show_p = strcmp(cur_port, def_p) != 0;
                int n = snprintf(next_url, sizeof(next_url), "%s://%s%s%s%s%s%s",
                                 cur_tls ? "https" : "http",
                                 v6 ? "[" : "", cur_host, v6 ? "]" : "",
                                 show_p ? ":" : "", show_p ? cur_port : "",
                                 loc);
                if (n < 0 || n >= (int)sizeof(next_url)) return status;
            } else if (strncasecmp(loc, "https://", 8) == 0) {
                snprintf(next_url, sizeof(next_url), "%s", loc);
            } else if (!cur_tls && cur.allow_http && strncasecmp(loc, "http://", 7) == 0) {
                snprintf(next_url, sizeof(next_url), "%s", loc);
            } else {
                /* Refuse downgrade from HTTPS to HTTP */
                return status;
            }
            if (split_url_ex(next_url, cur.allow_http, &dst_tls, dst_host, sizeof(dst_host), dst_port, sizeof(dst_port), &dst_path) != 0)
                return status;
            int same_origin = (cur_tls == dst_tls && strcasecmp(cur_host, dst_host) == 0 && strcmp(cur_port, dst_port) == 0);
            if (cur.pin && !same_origin) return status;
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

/* Streaming chunk decoder for https_download_file() */
typedef struct {
    int    state; /* 0=size line, 1=data, 2=trailing CRLF, 3=done, -1=err */
    size_t rem;
    char   line[32];
    int    llen;
    size_t written;
} HttpsChunkDec;

static int chunk_stream_write(HttpsChunkDec *cd, const unsigned char *data, size_t len, FILE *fp) {
    size_t i = 0;
    while (i < len && cd->state >= 0 && cd->state != 3) {
        if (cd->state == 0) {
            unsigned char c = data[i++];
            if (c == '\n') {
                cd->line[cd->llen] = '\0';
                char *endp = NULL;
                unsigned long sz = strtoul(cd->line, &endp, 16);
                if (endp == cd->line) { cd->state = -1; return -1; }
                cd->llen = 0;
                if (sz == 0) { cd->state = 3; break; }
                cd->rem = (size_t)sz;
                cd->state = 1;
            } else if (c != '\r') {
                if (cd->llen + 1 < (int)sizeof(cd->line)) cd->line[cd->llen++] = (char)c;
            }
        } else if (cd->state == 1) {
            size_t take = (len - i < cd->rem) ? (len - i) : cd->rem;
            if (fwrite(data + i, 1, take, fp) != take) { cd->state = -1; return -1; }
            cd->written += take;
            i += take;
            cd->rem -= take;
            if (cd->rem == 0) cd->state = 2;
        } else if (cd->state == 2) {
            unsigned char c = data[i++];
            if (c == '\n') cd->state = 0;
        }
    }
    return (cd->state < 0) ? -1 : 0;
}

int https_download_file(const char *url, const char *dest_path,
                        int timeout_ms, char *err, size_t err_sz) {
#ifndef HAVE_OPENSSL
    (void)url; (void)dest_path; (void)timeout_ms;
    if (err && err_sz) snprintf(err, err_sz, "This build has no TLS");
    return -1;
#else
    if (!url || !dest_path || !dest_path[0]) return -1;
    int step_ms = timeout_ms > 0 ? timeout_ms : 12000;
    char cur_url[1024];
    snprintf(cur_url, sizeof(cur_url), "%s", url);

    for (int hop = 0; hop <= 5; hop++) {
        char host[256], port[8], head[2048];
        const char *path = NULL;
        int is_tls = 1;
        if (split_url_ex(cur_url, 0, &is_tls, host, sizeof(host), port, sizeof(port), &path) != 0) {
            if (err && err_sz) snprintf(err, err_sz, "Not a valid https:// address");
            return -1;
        }
        int v6 = strchr(host, ':') != NULL;
        int show_port = strcmp(port, "443") != 0;
        int hn = snprintf(head, sizeof(head),
                          "GET %s%.*s HTTP/1.1\r\nHost: %s%s%s%s%s\r\nUser-Agent: Ashwire/2.0\r\n"
                          "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                          *path == '/' ? "" : "/", (int)strcspn(path, "#"), path,
                          v6 ? "[" : "", host, v6 ? "]" : "", show_port ? ":" : "", show_port ? port : "");
        if (hn <= 0 || hn >= (int)sizeof(head)) return -1;

        int fd = dial_tcp(host, port, step_ms);
        if (fd < 0) {
            if (err && err_sz) snprintf(err, err_sz, "%.100s cannot be reached", host);
            return -1;
        }
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        SSL *ssl = NULL;
        if (ctx) {
            SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
            SSL_CTX_set_default_verify_paths(ctx);
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            ssl = SSL_new(ctx);
        }
        if (!ssl) {
            if (ctx) SSL_CTX_free(ctx);
            close(fd);
            return -1;
        }
        SSL_set_fd(ssl, fd);
        int is_ip = v6 || strspn(host, "0123456789.") == strlen(host);
        if (!is_ip) SSL_set_tlsext_host_name(ssl, host);
        int vset_ok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host)
                            : SSL_set1_host(ssl, host);
        if (vset_ok != 1 || SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK ||
            write_all_io(fd, ssl, head, (size_t)hn) != 0) {
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            if (err && err_sz) snprintf(err, err_sz, "TLS download failed for %.80s", host);
            return -1;
        }

        char tmp_path[600];
        snprintf(tmp_path, sizeof(tmp_path), "%.580s.tmp.%d", dest_path, (int)getpid());
        FILE *fp = NULL;
        char hdr[4096], redir[1024] = "";
        int hlen = 0, body_started = 0, code = 0, is_chunked = 0, io_err = 0;
        HttpsChunkDec cdec;
        memset(&cdec, 0, sizeof(cdec));
        size_t total_written = 0;
        const size_t max_download = 512u * 1024u * 1024u;
        unsigned char buf[16384];
        for (;;) {
            int n = read_some_io(fd, ssl, buf, (int)sizeof(buf), step_ms, hlen > 0);
            if (n < 0) { io_err = 1; break; }
            if (n == 0) break;
            if (!body_started) {
                int take = (hlen + n < (int)sizeof(hdr) - 1) ? n : ((int)sizeof(hdr) - 1 - hlen);
                memcpy(hdr + hlen, buf, (size_t)take);
                hlen += take;
                hdr[hlen] = '\0';
                char *sep = strstr(hdr, "\r\n\r\n");
                if (sep) {
                    if (sscanf(hdr, "HTTP/1.%*c %3d", &code) != 1) { io_err = 1; break; }
                    size_t hb = (size_t)(sep - hdr);
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                        const char *loc = header(hdr, hb, "Location");
                        if (loc) {
                            size_t ll = strcspn(loc, "\r\n");
                            if (ll > 0 && ll < sizeof(redir)) { memcpy(redir, loc, ll); redir[ll] = '\0'; }
                        }
                        break;
                    }
                    if (code != 200) break;
                    const char *te = header(hdr, hb, "Transfer-Encoding");
                    is_chunked = (te && strncasecmp(te, "chunked", 7) == 0);
                    fp = fopen(tmp_path, "wb");
                    if (!fp) { io_err = 1; break; }
                    body_started = 1;
                    size_t hdr_bytes = hb + 4;
                    if ((size_t)hlen > hdr_bytes) {
                        size_t rem = (size_t)hlen - hdr_bytes;
                        if (is_chunked) { if (chunk_stream_write(&cdec, (const unsigned char *)(hdr + hdr_bytes), rem, fp) != 0) { io_err = 1; break; } }
                        else { if (fwrite(hdr + hdr_bytes, 1, rem, fp) != rem) { io_err = 1; break; } total_written += rem; }
                    }
                    if (n > take) {
                        size_t rem = (size_t)(n - take);
                        if (is_chunked) { if (chunk_stream_write(&cdec, buf + take, rem, fp) != 0) { io_err = 1; break; } }
                        else { if (fwrite(buf + take, 1, rem, fp) != rem) { io_err = 1; break; } total_written += rem; }
                    }
                }
            } else if (fp) {
                if (is_chunked) {
                    if (chunk_stream_write(&cdec, buf, (size_t)n, fp) != 0) { io_err = 1; break; }
                } else {
                    if (total_written + (size_t)n > max_download ||
                        fwrite(buf, 1, (size_t)n, fp) != (size_t)n) { io_err = 1; break; }
                    total_written += (size_t)n;
                }
            }
            if ((is_chunked ? cdec.written : total_written) > max_download) { io_err = 1; break; }
        }
        if (is_chunked) total_written = cdec.written;
        if (fp) fclose(fp);
        SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);

        if (redir[0] && hop < 5) {
            unlink(tmp_path);
            if (redir[0] == '/') {
                int n = snprintf(cur_url, sizeof(cur_url), "https://%s%s%s%s%s%s",
                                 v6 ? "[" : "", host, v6 ? "]" : "",
                                 show_port ? ":" : "", show_port ? port : "", redir);
                if (n <= 0 || n >= (int)sizeof(cur_url)) return -1;
                continue;
            } else if (strncasecmp(redir, "https://", 8) == 0) {
                snprintf(cur_url, sizeof(cur_url), "%s", redir);
                continue;
            }
            return -1;
        }
        if (io_err || code != 200 || total_written == 0 || (is_chunked && cdec.state != 3)) {
            unlink(tmp_path);
            if (err && err_sz) snprintf(err, err_sz, "Download failed (HTTP %d)", code);
            return -1;
        }
        if (rename(tmp_path, dest_path) != 0) {
            unlink(tmp_path);
            if (err && err_sz) snprintf(err, err_sz, "Atomic rename failed");
            return -1;
        }
        return 0;
    }
    return -1;
#endif
}
