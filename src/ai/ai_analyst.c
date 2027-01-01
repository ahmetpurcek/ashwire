/*
 * ai_analyst.c — Verified TLS 1.3 + SSE Streaming + Zero-Config Multi-Provider AI Engine
 *
 * Zero external HTTP/JSON library dependencies:
 *   - Native POSIX sockets with non-blocking connect & poll()-based cancellable reads
 *   - Verified OpenSSL TLS (SSL_VERIFY_PEER + SSL_set1_host + SNI)
 *   - Incremental HTTP/1.1 Transfer-Encoding: chunked decoder for live SSE streaming
 *   - Multi-turn chat + recursive tool-calling loop (OpenAI-compat & Anthropic)
 *   - Prefix-based zero-config BYOK provider/model auto-detection + silent 404 fallback
 */
#include "ai_analyst.h"
#include "app_config.h"
#include "ai_json.h"
#include "demo.h"
#include "filter_engine.h"
#include "platform.h"
#include "secrets.h"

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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#define AI_CONNECT_TIMEOUT_MS   10000
#define AI_TTFB_TIMEOUT_MS      30000
#define AI_TTFB_LOCAL_MS        120000
#define AI_STREAM_IDLE_MS       20000
#define AI_STREAM_IDLE_LOCAL_MS 60000
#define AI_MAX_TOOL_ROUNDS      4
#define AI_MAX_TOOL_CALLS_ROUND 8
#define AI_MAX_SSE_LINE         (1024 * 1024)

static AiConfig          g_ai;
static platform_mutex_t  g_ai_lock;
static int               g_ai_lock_init = 0;

static uint64_t          g_req_seq = 1;
static uint64_t          g_cancel_up_to = 0;
static uint64_t          g_cancelled[64];        /* single requests, the oldest is overwritten */
static unsigned          g_cancelled_n = 0;

static AiLocalEndpointFn g_local_ep_fn = NULL;
static AiToolExecutorFn  g_tool_exec_fn = NULL;
static const char       *g_tools_openai_json = NULL;
static const char       *g_tools_anthropic_json = NULL;

static void ai_lock_ensure(void) {
    if (!g_ai_lock_init) {
        platform_mutex_init(&g_ai_lock);
        g_ai_lock_init = 1;
    }
}

static uint64_t ai_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void trim_ws(char *s) {
    if (!s) return;
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

/* Strip CR/LF/NUL control chars to prevent HTTP header injection */
static void sanitize_header_val(char *s) {
    if (!s) return;
    char *r = s, *w = s;
    while (*r) {
        unsigned char c = (unsigned char)*r++;
        if (c >= 0x20 && c != 0x7F) *w++ = (char)c;
    }
    *w = '\0';
    trim_ws(s);
}

const char *ai_provider_display_name(AiProvider prov) {
    switch (prov) {
        case AI_PROVIDER_BUILTIN:    return "Built-in Local AI";
        case AI_PROVIDER_OPENAI:     return "OpenAI";
        case AI_PROVIDER_GEMINI:     return "Google Gemini";
        case AI_PROVIDER_ANTHROPIC:  return "Anthropic Claude";
        case AI_PROVIDER_OPENROUTER: return "OpenRouter";
        case AI_PROVIDER_GROQ:       return "Groq";
        case AI_PROVIDER_XAI:        return "xAI Grok";
        default:                     return "Unknown Provider";
    }
}

static const char *ai_fallback_model(AiProvider prov) {
    switch (prov) {
        case AI_PROVIDER_OPENAI:     return "gpt-4o-mini";
        case AI_PROVIDER_GEMINI:     return "gemini-2.0-flash";
        case AI_PROVIDER_ANTHROPIC:  return "claude-sonnet-4-20250514";
        case AI_PROVIDER_GROQ:       return "llama-3.1-8b-instant";
        case AI_PROVIDER_OPENROUTER: return "google/gemini-2.5-flash";
        case AI_PROVIDER_XAI:        return "grok-2-latest";
        default:                     return NULL;
    }
}

AiProvider ai_detect_provider_from_key(const char *api_key,
                                       char *endpoint_out, size_t ep_sz,
                                       char *model_out, size_t model_sz,
                                       const char **display_name_out) {
    char key[256] = "";
    if (api_key) {
        snprintf(key, sizeof(key), "%s", api_key);
        sanitize_header_val(key);
    }

    AiProvider prov = AI_PROVIDER_BUILTIN;
    const char *ep = "";
    const char *mdl = "";

    if (!key[0]) {
        prov = AI_PROVIDER_BUILTIN;
        ep = "";
        mdl = "ashwire-builtin";
    } else if (strncmp(key, "sk-ant-", 7) == 0) {
        prov = AI_PROVIDER_ANTHROPIC;
        ep = "https://api.anthropic.com/v1/messages";
        mdl = "claude-sonnet-4-6";
    } else if (strncmp(key, "AIza", 4) == 0) {
        prov = AI_PROVIDER_GEMINI;
        ep = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions";
        mdl = "gemini-2.5-flash";
    } else if (strncmp(key, "sk-or-", 6) == 0) {
        prov = AI_PROVIDER_OPENROUTER;
        ep = "https://openrouter.ai/api/v1/chat/completions";
        mdl = "openrouter/auto";
    } else if (strncmp(key, "gsk_", 4) == 0) {
        prov = AI_PROVIDER_GROQ;
        ep = "https://api.groq.com/openai/v1/chat/completions";
        mdl = "llama-3.3-70b-versatile";
    } else if (strncmp(key, "xai-", 4) == 0) {
        prov = AI_PROVIDER_XAI;
        ep = "https://api.x.ai/v1/chat/completions";
        mdl = "grok-3-mini";
    } else if (strncmp(key, "sk-", 3) == 0) {
        prov = AI_PROVIDER_OPENAI;
        ep = "https://api.openai.com/v1/chat/completions";
        mdl = "gpt-4.1-mini";
    } else {
        prov = AI_PROVIDER_UNKNOWN;
        ep = "";
        mdl = "";
    }

    if (endpoint_out && ep_sz) snprintf(endpoint_out, ep_sz, "%s", ep);
    if (model_out && model_sz) snprintf(model_out, model_sz, "%s", mdl);
    if (display_name_out) *display_name_out = ai_provider_display_name(prov);
    return prov;
}

static void ai_defaults(AiConfig *c) {
    memset(c, 0, sizeof(*c));
    c->enabled = 1;
    c->provider = AI_PROVIDER_BUILTIN;
    snprintf(c->model, sizeof(c->model), "ashwire-builtin");
}

static int ai_conf_path(char *out, size_t sz) {
    return ash_config_path("ai.conf", out, sz);
}

static void ai_persist_locked(void) {
    if (demo_is_active()) return;
    char d[512], p[512];
    if (ash_config_dir(d, sizeof(d)) == 0)
        ash_ensure_dir(d, 0700);
    if (ai_conf_path(p, sizeof(p)) == 0) {
        FILE *f = ash_fopen_private(p, "w");
        if (f) {
            char sealed[768] = "";
            if (g_ai.api_key[0] && ash_secret_seal(g_ai.api_key, sealed, sizeof(sealed)) == 0)
                fprintf(f, "enabled=%d\napi_key=%s\n", g_ai.enabled, sealed);
            else
                fprintf(f, "enabled=%d\napi_key=%s\n", g_ai.enabled, g_ai.api_key);
            fclose(f);
            chmod(p, 0600);
        }
    }
}

void ai_analyst_init(void) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    ai_defaults(&g_ai);
    if (!demo_is_active()) {
        char p[512];
        if (ai_conf_path(p, sizeof(p)) == 0) {
            FILE *f = fopen(p, "r");
            if (f) {
                char line[1024];
                while (fgets(line, sizeof(line), f)) {
                    char *nl = strpbrk(line, "\r\n");
                    if (nl) *nl = '\0';
                    char *eq = strchr(line, '=');
                    if (!eq) continue;
                    *eq = '\0';
                    const char *k = line, *v = eq + 1;
                    if (strcmp(k, "api_key") == 0) {
                        char plain[256] = "";
                        if (ash_secret_unseal(v, plain, sizeof(plain)) == 0)
                            snprintf(g_ai.api_key, sizeof(g_ai.api_key), "%s", plain);
                        sanitize_header_val(g_ai.api_key);
                    } else if (strcmp(k, "enabled") == 0) {
                        g_ai.enabled = atoi(v) ? 1 : 0;
                    }
                }
                fclose(f);
            }
        }
    }
    g_ai.provider = ai_detect_provider_from_key(
        g_ai.api_key, g_ai.endpoint, sizeof(g_ai.endpoint),
        g_ai.model, sizeof(g_ai.model), NULL);
    platform_mutex_unlock(&g_ai_lock);
}

void ai_analyst_cleanup(void) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    g_cancel_up_to = g_req_seq + 1000;
    platform_mutex_unlock(&g_ai_lock);
}

void ai_analyst_get_config(AiConfig *out) {
    if (!out) return;
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    *out = g_ai;
    platform_mutex_unlock(&g_ai_lock);
}

int ai_analyst_set_api_key(const char *api_key) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    g_ai.enabled = 1;
    snprintf(g_ai.api_key, sizeof(g_ai.api_key), "%s", api_key ? api_key : "");
    sanitize_header_val(g_ai.api_key);
    g_ai.provider = ai_detect_provider_from_key(
        g_ai.api_key, g_ai.endpoint, sizeof(g_ai.endpoint),
        g_ai.model, sizeof(g_ai.model), NULL);
    ai_persist_locked();
    platform_mutex_unlock(&g_ai_lock);
    return (g_ai.provider == AI_PROVIDER_UNKNOWN) ? -1 : 0;
}

int ai_analyst_set_config(const AiConfig *cfg) {
    if (!cfg) return -1;
    return ai_analyst_set_api_key(cfg->api_key);
}

void ai_analyst_register_local_backend(AiLocalEndpointFn fn) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    g_local_ep_fn = fn;
    platform_mutex_unlock(&g_ai_lock);
}

void ai_analyst_register_tool_executor(AiToolExecutorFn fn,
                                       const char *tools_schema_openai,
                                       const char *tools_schema_anthropic) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    g_tool_exec_fn = fn;
    g_tools_openai_json = tools_schema_openai;
    g_tools_anthropic_json = tools_schema_anthropic;
    platform_mutex_unlock(&g_ai_lock);
}

uint64_t ai_analyst_next_req_id(void) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    uint64_t id = ++g_req_seq;
    platform_mutex_unlock(&g_ai_lock);
    return id;
}

void ai_analyst_cancel(uint64_t req_id) {
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    if (req_id == 0) {
        g_cancel_up_to = g_req_seq;
    } else {
        /* Only this one: requests of other people run at the same time. */
        g_cancelled[g_cancelled_n++ % (sizeof(g_cancelled) / sizeof(g_cancelled[0]))] = req_id;
    }
    platform_mutex_unlock(&g_ai_lock);
}

int ai_analyst_is_cancelled(uint64_t req_id) {
    if (req_id == 0) return 0;
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    int c = (req_id <= g_cancel_up_to);
    for (size_t i = 0; i < sizeof(g_cancelled) / sizeof(g_cancelled[0]) && !c; i++) c = g_cancelled[i] == req_id;
    platform_mutex_unlock(&g_ai_lock);
    return c;
}

/* ======================== URL Parsing (IPv4 + IPv6 + Hostname) ======================== */

typedef struct {
    int  is_https;
    int  port;
    char host[192];
    char host_hdr[220];
    char path[256];
} AiParsedUrl;

static int ai_parse_url(const char *url, AiParsedUrl *u, char *err, size_t err_sz) {
    memset(u, 0, sizeof(*u));
    const char *p = url;
    if (!p || !p[0]) {
        if (err) snprintf(err, err_sz, "Empty endpoint URL");
        return -1;
    }
    if (strncasecmp(p, "https://", 8) == 0) {
        u->is_https = 1;
        u->port = 443;
        p += 8;
    } else if (strncasecmp(p, "http://", 7) == 0) {
        u->is_https = 0;
        u->port = 80;
        p += 7;
    } else {
        if (err) snprintf(err, err_sz, "Endpoint must start with http:// or https://");
        return -1;
    }

    const char *sl = strchr(p, '/');
    size_t auth_len = sl ? (size_t)(sl - p) : strlen(p);
    if (auth_len == 0 || auth_len >= sizeof(u->host_hdr)) {
        if (err) snprintf(err, err_sz, "Invalid endpoint hostname");
        return -1;
    }
    memcpy(u->host_hdr, p, auth_len);
    u->host_hdr[auth_len] = '\0';
    snprintf(u->path, sizeof(u->path), "%s", sl ? sl : "/");

    if (u->host_hdr[0] == '[') {
        /* IPv6 literal: [::1]:8080 */
        const char *rb = strchr(u->host_hdr, ']');
        if (!rb || rb == u->host_hdr + 1) {
            if (err) snprintf(err, err_sz, "Malformed IPv6 endpoint");
            return -1;
        }
        size_t hlen = (size_t)(rb - (u->host_hdr + 1));
        if (hlen >= sizeof(u->host)) return -1;
        memcpy(u->host, u->host_hdr + 1, hlen);
        u->host[hlen] = '\0';
        if (rb[1] == ':') {
            int pv = atoi(rb + 2);
            if (pv <= 0 || pv > 65535) {
                if (err) snprintf(err, err_sz, "Invalid endpoint port");
                return -1;
            }
            u->port = pv;
        }
    } else {
        const char *col = strchr(u->host_hdr, ':');
        if (col) {
            size_t hlen = (size_t)(col - u->host_hdr);
            if (hlen == 0 || hlen >= sizeof(u->host)) return -1;
            memcpy(u->host, u->host_hdr, hlen);
            u->host[hlen] = '\0';
            int pv = atoi(col + 1);
            if (pv <= 0 || pv > 65535) {
                if (err) snprintf(err, err_sz, "Invalid endpoint port");
                return -1;
            }
            u->port = pv;
        } else {
            snprintf(u->host, sizeof(u->host), "%s", u->host_hdr);
        }
    }
    return 0;
}

/* ======================== Non-blocking Connect & Poll Helpers ======================== */

static int ai_tcp_connect(const char *host, int port, uint64_t req_id,
                          char *err, size_t err_sz) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
        if (err) snprintf(err, err_sz, "DNS lookup failed for %.120s", host);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai_analyst_is_cancelled(req_id)) {
            if (err) snprintf(err, err_sz, "Cancelled");
            freeaddrinfo(res);
            return -1;
        }
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            uint64_t deadline = ai_now_ms() + AI_CONNECT_TIMEOUT_MS;
            int connected = 0;
            while (ai_now_ms() < deadline) {
                if (ai_analyst_is_cancelled(req_id)) {
                    close(fd);
                    freeaddrinfo(res);
                    if (err) snprintf(err, err_sz, "Cancelled");
                    return -1;
                }
                struct pollfd pfd = { fd, POLLOUT, 0 };
                int pr = poll(&pfd, 1, 100);
                if (pr > 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                        connected = 1;
                    }
                    break;
                } else if (pr < 0 && errno != EINTR) {
                    break;
                }
            }
            if (connected) break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        if (err) snprintf(err, err_sz, "Connection failed to %.120s:%d", host, port);
        return -1;
    }
    /* Keep socket blocking with short poll checks, or restore blocking for OpenSSL */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

/* ======================== Streaming HTTP/TLS Engine ======================== */

typedef int (*AiChunkDataFn)(const char *data, size_t len, void *ud);

typedef struct {
    int   state;        /* 0=read_size, 1=read_data, 2=read_crlf, 3=done */
    size_t remaining;
    AiBuf  size_buf;
    AiChunkDataFn on_data;
    void  *ud;
} ChunkDecoder;

static void chunk_dec_init(ChunkDecoder *d, AiChunkDataFn fn, void *ud) {
    memset(d, 0, sizeof(*d));
    ai_buf_init(&d->size_buf);
    d->on_data = fn;
    d->ud = ud;
}

static void chunk_dec_free(ChunkDecoder *d) {
    ai_buf_free(&d->size_buf);
}

static int chunk_dec_feed(ChunkDecoder *d, const char *in, size_t len) {
    size_t i = 0;
    while (i < len && d->state != 3) {
        if (d->state == 0) {
            char c = in[i++];
            if (c == '\n') {
                if (d->size_buf.len == 0) continue;
                char *endp = NULL;
                unsigned long sz = strtoul(d->size_buf.data, &endp, 16);
                ai_buf_clear(&d->size_buf);
                if (endp == d->size_buf.data) {
                    d->state = 3;
                    return -1;
                }
                if (sz == 0) {
                    d->state = 3;
                    return 0;
                }
                d->remaining = (size_t)sz;
                d->state = 1;
            } else if (c != '\r') {
                if (d->size_buf.len < 64) ai_buf_append_char(&d->size_buf, c);
            }
        } else if (d->state == 1) {
            size_t avail = len - i;
            size_t take = avail < d->remaining ? avail : d->remaining;
            if (take > 0 && d->on_data) {
                int cb_rc = d->on_data(in + i, take, d->ud);
                if (cb_rc != 0) return cb_rc;
            }
            i += take;
            d->remaining -= take;
            if (d->remaining == 0) d->state = 2;
        } else if (d->state == 2) {
            char c = in[i++];
            if (c == '\n') d->state = 0;
        }
    }
    return 0;
}

typedef struct {
    int     http_code;
    int     is_chunked;
    int     is_sse;
    int     headers_done;
    int     got_sse_event;
    int     sse_finished;
    AiBuf   hdr_buf;
    AiBuf   raw_body;      /* populated when non-SSE or error */
    AiBuf   sse_line;      /* current incomplete SSE line */
    ChunkDecoder chunk_dec;
    int   (*on_sse_event)(const char *event_name, const char *data, void *ud);
    void   *sse_ud;
    char    cur_event[48];
} HttpStreamParser;

static int hsp_feed_body_bytes(const char *data, size_t len, void *ud) {
    HttpStreamParser *p = (HttpStreamParser *)ud;
    if (!p->is_sse || p->http_code < 200 || p->http_code >= 300) {
        /* Cap non-streaming body at 4 MB */
        if (p->raw_body.len + len > 4 * 1024 * 1024) return -1;
        return ai_buf_append(&p->raw_body, data, len);
    }
    /* SSE line splitter */
    for (size_t i = 0; i < len; i++) {
        char c = data[i];
        if (c == '\r') continue;
        if (c == '\n') {
            if (p->sse_line.len == 0) {
                p->cur_event[0] = '\0';
            } else {
                const char *ln = p->sse_line.data;
                if (strncmp(ln, "event:", 6) == 0) {
                    const char *v = ln + 6;
                    while (*v == ' ') v++;
                    snprintf(p->cur_event, sizeof(p->cur_event), "%s", v);
                } else if (strncmp(ln, "data:", 5) == 0) {
                    const char *v = ln + 5;
                    while (*v == ' ') v++;
                    p->got_sse_event = 1;
                    if (p->on_sse_event) {
                        int ev_rc = p->on_sse_event(p->cur_event, v, p->sse_ud);
                        if (ev_rc > 0) {
                            p->sse_finished = 1;
                            ai_buf_clear(&p->sse_line);
                            return 1;
                        }
                        if (ev_rc < 0) return -1;
                    }
                }
                ai_buf_clear(&p->sse_line);
            }
        } else {
            if (p->sse_line.len < AI_MAX_SSE_LINE)
                ai_buf_append_char(&p->sse_line, c);
        }
    }
    return 0;
}

static int hsp_feed(HttpStreamParser *p, const char *data, size_t len) {
    if (!p->headers_done) {
        if (ai_buf_append(&p->hdr_buf, data, len) != 0) return -1;
        char *hend = strstr(p->hdr_buf.data, "\r\n\r\n");
        if (!hend) {
            if (p->hdr_buf.len > 32768) return -1;
            return 0;
        }
        *hend = '\0';
        size_t hbytes = (size_t)(hend - p->hdr_buf.data) + 4;
        size_t rem_len = p->hdr_buf.len - hbytes;
        const char *rem = hend + 4;

        sscanf(p->hdr_buf.data, "HTTP/%*d.%*d %d", &p->http_code);
        if (strcasestr(p->hdr_buf.data, "transfer-encoding:") &&
            strcasestr(p->hdr_buf.data, "chunked")) {
            p->is_chunked = 1;
        }
        if (strcasestr(p->hdr_buf.data, "text/event-stream")) {
            p->is_sse = 1;
        }
        p->headers_done = 1;
        if (rem_len > 0) {
            if (p->is_chunked) return chunk_dec_feed(&p->chunk_dec, rem, rem_len);
            return hsp_feed_body_bytes(rem, rem_len, p);
        }
        return 0;
    }
    if (p->is_chunked) return chunk_dec_feed(&p->chunk_dec, data, len);
    return hsp_feed_body_bytes(data, len, p);
}

static int ai_http_post_stream(const char *endpoint,
                               AiProvider provider,
                               const char *api_key,
                               const char *body_json,
                               int want_sse,
                               uint64_t req_id,
                               int (*on_sse_event)(const char *ev, const char *data, void *ud),
                               void *sse_ud,
                               int *http_code_out,
                               AiBuf *body_out,
                               int *was_sse_out,
                               char *err_out, size_t err_sz) {
    if (http_code_out) *http_code_out = 0;
    if (was_sse_out) *was_sse_out = 0;
    if (err_out && err_sz) err_out[0] = '\0';

    AiParsedUrl u;
    if (ai_parse_url(endpoint, &u, err_out, err_sz) != 0) return -1;

    int fd = ai_tcp_connect(u.host, u.port, req_id, err_out, err_sz);
    if (fd < 0) return -1;

    char clean_key[256] = "";
    if (api_key && api_key[0]) {
        snprintf(clean_key, sizeof(clean_key), "%s", api_key);
        sanitize_header_val(clean_key);
    }

    AiBuf req;
    ai_buf_init(&req);
    ai_buf_appendf(&req,
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: Ashwire/1.0\r\n"
        "Accept: %s\r\n"
        "Accept-Encoding: identity\r\n"
        "Content-Type: application/json\r\n",
        u.path, u.host_hdr,
        want_sse ? "text/event-stream, application/json" : "application/json");

    if (provider == AI_PROVIDER_ANTHROPIC) {
        ai_buf_appendf(&req, "x-api-key: %s\r\nanthropic-version: 2023-06-01\r\n", clean_key);
    } else if (clean_key[0]) {
        ai_buf_appendf(&req, "Authorization: Bearer %s\r\n", clean_key);
    }
    if (provider == AI_PROVIDER_OPENROUTER) {
        ai_buf_append_str(&req, "HTTP-Referer: https://ashwire.io\r\nX-Title: Ashwire\r\n");
    }
    size_t blen = strlen(body_json);
    ai_buf_appendf(&req, "Content-Length: %zu\r\nConnection: close\r\n\r\n", blen);
    if (ai_buf_append(&req, body_json, blen) != 0) {
        ai_buf_free(&req);
        close(fd);
        if (err_out) snprintf(err_out, err_sz, "Out of memory");
        return -1;
    }

    HttpStreamParser hsp;
    memset(&hsp, 0, sizeof(hsp));
    ai_buf_init(&hsp.hdr_buf);
    ai_buf_init(&hsp.raw_body);
    ai_buf_init(&hsp.sse_line);
    chunk_dec_init(&hsp.chunk_dec, hsp_feed_body_bytes, &hsp);
    hsp.on_sse_event = on_sse_event;
    hsp.sse_ud = sse_ud;

    int rc = 0;
    uint64_t start_ms = ai_now_ms();
    uint64_t last_rx_ms = start_ms;
    int got_any = 0;
    char rbuf[8192];

    if (u.is_https) {
#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            rc = -1;
            if (err_out) snprintf(err_out, err_sz, "OpenSSL SSL_CTX_new failed");
            goto done;
        }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ctx);
        /* Enforce real TLS certificate chain verification (prevents MITM!) */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

        SSL *ssl = SSL_new(ctx);
        if (!ssl) {
            SSL_CTX_free(ctx);
            rc = -1;
            if (err_out) snprintf(err_out, err_sz, "OpenSSL SSL_new failed");
            goto done;
        }
        SSL_set_tlsext_host_name(ssl, u.host);
        /* Enforce hostname / SAN verification against target host */
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        SSL_set1_host(ssl, u.host);
        SSL_set_fd(ssl, fd);

        if (SSL_connect(ssl) != 1) {
            long vr = SSL_get_verify_result(ssl);
            if (vr != X509_V_OK) {
                if (err_out) snprintf(err_out, err_sz,
                    "TLS certificate verification failed for %.100s (%s)",
                    u.host, X509_verify_cert_error_string(vr));
            } else {
                if (err_out) snprintf(err_out, err_sz, "TLS handshake failed with %.120s", u.host);
            }
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            rc = -1;
            goto done;
        }

        size_t sent = 0;
        while (sent < req.len) {
            if (ai_analyst_is_cancelled(req_id)) {
                if (err_out) snprintf(err_out, err_sz, "Cancelled");
                rc = -1;
                break;
            }
            int chunk = (req.len - sent > 16384) ? 16384 : (int)(req.len - sent);
            int w = SSL_write(ssl, req.data + sent, chunk);
            if (w <= 0) {
                if (err_out) snprintf(err_out, err_sz, "TLS write failed");
                rc = -1;
                break;
            }
            sent += (size_t)w;
        }

        while (rc == 0) {
            if (ai_analyst_is_cancelled(req_id)) {
                if (err_out) snprintf(err_out, err_sz, "Cancelled");
                rc = -1;
                break;
            }
            if (SSL_pending(ssl) == 0) {
                struct pollfd pfd = { fd, POLLIN, 0 };
                int pr = poll(&pfd, 1, 100);
                if (pr == 0) {
                    uint64_t now = ai_now_ms();
                    uint64_t ttfb = (provider == AI_PROVIDER_BUILTIN) ? AI_TTFB_LOCAL_MS : AI_TTFB_TIMEOUT_MS;
                    uint64_t idle = (provider == AI_PROVIDER_BUILTIN) ? AI_STREAM_IDLE_LOCAL_MS : AI_STREAM_IDLE_MS;
                    /* For SSE, headers arrive before local LLM prompt evaluation finishes; keep TTFB budget until first event */
                    int wait_first = (!got_any) || (hsp.is_sse && !hsp.got_sse_event);
                    uint64_t lim = wait_first ? ttfb : idle;
                    if (now - last_rx_ms >= lim) {
                        if (err_out) snprintf(err_out, err_sz, "Timeout waiting for response from %.100s", u.host);
                        rc = -1;
                        break;
                    }
                    continue;
                } else if (pr < 0) {
                    if (errno == EINTR) continue;
                    rc = -1;
                    break;
                }
            }
            int n = SSL_read(ssl, rbuf, (int)sizeof(rbuf));
            if (n > 0) {
                got_any = 1;
                last_rx_ms = ai_now_ms();
                int frc = hsp_feed(&hsp, rbuf, (size_t)n);
                if (frc != 0) break;
                if (hsp.sse_finished) break;
                if (hsp.is_chunked && hsp.chunk_dec.state == 3) break;
            } else {
                break;
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
#else
        rc = -1;
        if (err_out) snprintf(err_out, err_sz, "HTTPS requires OpenSSL support");
        goto done;
#endif
    } else {
        size_t sent = 0;
        while (sent < req.len) {
            if (ai_analyst_is_cancelled(req_id)) {
                if (err_out) snprintf(err_out, err_sz, "Cancelled");
                rc = -1;
                break;
            }
            ssize_t w = send(fd, req.data + sent, req.len - sent, 0);
            if (w <= 0) {
                if (errno == EINTR) continue;
                if (err_out) snprintf(err_out, err_sz, "Socket write failed");
                rc = -1;
                break;
            }
            sent += (size_t)w;
        }

        while (rc == 0) {
            if (ai_analyst_is_cancelled(req_id)) {
                if (err_out) snprintf(err_out, err_sz, "Cancelled");
                rc = -1;
                break;
            }
            struct pollfd pfd = { fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, 100);
            if (pr == 0) {
                uint64_t now = ai_now_ms();
                uint64_t ttfb = (provider == AI_PROVIDER_BUILTIN) ? AI_TTFB_LOCAL_MS : AI_TTFB_TIMEOUT_MS;
                uint64_t idle = (provider == AI_PROVIDER_BUILTIN) ? AI_STREAM_IDLE_LOCAL_MS : AI_STREAM_IDLE_MS;
                int wait_first = (!got_any) || (hsp.is_sse && !hsp.got_sse_event);
                uint64_t lim = wait_first ? ttfb : idle;
                if (now - last_rx_ms >= lim) {
                    if (err_out) snprintf(err_out, err_sz, "Timeout waiting for response from %.100s", u.host);
                    rc = -1;
                    break;
                }
                continue;
            } else if (pr < 0) {
                if (errno == EINTR) continue;
                rc = -1;
                break;
            }
            ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
            if (n > 0) {
                got_any = 1;
                last_rx_ms = ai_now_ms();
                int frc = hsp_feed(&hsp, rbuf, (size_t)n);
                if (frc != 0) break;
                if (hsp.sse_finished) break;
                if (hsp.is_chunked && hsp.chunk_dec.state == 3) break;
            } else {
                break;
            }
        }
    }

done:
    ai_buf_free(&req);
    close(fd);

    if (rc == 0 && !got_any) {
        if (err_out && !err_out[0])
            snprintf(err_out, err_sz, "Empty response from %.120s:%d", u.host, u.port);
        rc = -1;
    }
    if (http_code_out) *http_code_out = hsp.http_code;
    if (was_sse_out) *was_sse_out = hsp.is_sse;
    if (body_out && hsp.raw_body.data) {
        ai_buf_append(body_out, hsp.raw_body.data, hsp.raw_body.len);
    }

    ai_buf_free(&hsp.hdr_buf);
    ai_buf_free(&hsp.raw_body);
    ai_buf_free(&hsp.sse_line);
    chunk_dec_free(&hsp.chunk_dec);
    return rc;
}

/* ======================== SSE & Tool-Call Accumulator ======================== */

typedef struct {
    int   active;
    char  id[96];
    char  name[64];
    AiBuf args;
} ToolCallAcc;

typedef struct {
    AiProvider               provider;
    uint64_t                 req_id;
    const AiStreamCallbacks *cb;
    AiBuf                    reply_text;
    ToolCallAcc              tools[AI_MAX_TOOL_CALLS_ROUND];
    int                      tool_count;
    int                      done_seen;
    char                     stream_err[256];
} StreamCtx;

static void stream_ctx_init(StreamCtx *s, AiProvider prov, uint64_t req_id,
                            const AiStreamCallbacks *cb) {
    memset(s, 0, sizeof(*s));
    s->provider = prov;
    s->req_id = req_id;
    s->cb = cb;
    ai_buf_init(&s->reply_text);
    for (int i = 0; i < AI_MAX_TOOL_CALLS_ROUND; i++)
        ai_buf_init(&s->tools[i].args);
}

static void stream_ctx_free(StreamCtx *s) {
    ai_buf_free(&s->reply_text);
    for (int i = 0; i < AI_MAX_TOOL_CALLS_ROUND; i++)
        ai_buf_free(&s->tools[i].args);
}

int ai_sse_parse_openai_line(const char *json_payload, char *delta_out, size_t delta_sz) {
    if (!json_payload || !delta_out || delta_sz == 0) return -1;
    delta_out[0] = '\0';
    if (strcmp(json_payload, "[DONE]") == 0) return 1;
    AiJsonVal *root = ai_json_parse(json_payload);
    if (!root) return -1;
    const AiJsonVal *choices = ai_json_obj_get(root, "choices");
    const AiJsonVal *c0 = ai_json_arr_get(choices, 0);
    const AiJsonVal *delta = ai_json_obj_get(c0, "delta");
    const char *txt = ai_json_obj_str(delta, "content");
    if (!txt) {
        const AiJsonVal *msg = ai_json_obj_get(c0, "message");
        txt = ai_json_obj_str(msg, "content");
    }
    int rc = -1;
    if (txt && txt[0]) {
        snprintf(delta_out, delta_sz, "%s", txt);
        rc = 0;
    }
    ai_json_free(root);
    return rc;
}

int ai_sse_parse_anthropic_line(const char *json_payload, char *delta_out, size_t delta_sz) {
    if (!json_payload || !delta_out || delta_sz == 0) return -1;
    delta_out[0] = '\0';
    AiJsonVal *root = ai_json_parse(json_payload);
    if (!root) return -1;
    const char *t = ai_json_obj_str(root, "type");
    int rc = -1;
    if (t && strcmp(t, "message_stop") == 0) {
        rc = 1;
    } else if (t && strcmp(t, "content_block_delta") == 0) {
        const AiJsonVal *delta = ai_json_obj_get(root, "delta");
        const char *txt = ai_json_obj_str(delta, "text");
        if (txt && txt[0]) {
            snprintf(delta_out, delta_sz, "%s", txt);
            rc = 0;
        }
    }
    ai_json_free(root);
    return rc;
}

static int on_sse_event_cb(const char *ev_name, const char *data, void *ud) {
    (void)ev_name;
    StreamCtx *s = (StreamCtx *)ud;
    if (ai_analyst_is_cancelled(s->req_id)) return -1;
    if (!data || !data[0]) return 0;
    if (strcmp(data, "[DONE]") == 0) {
        s->done_seen = 1;
        return 1;
    }

    AiJsonVal *root = ai_json_parse(data);
    if (!root) return 0;

    if (s->provider == AI_PROVIDER_ANTHROPIC) {
        const char *type = ai_json_obj_str(root, "type");
        if (type && strcmp(type, "content_block_start") == 0) {
            int idx = ai_json_obj_int(root, "index", 0);
            const AiJsonVal *blk = ai_json_obj_get(root, "content_block");
            const char *btype = ai_json_obj_str(blk, "type");
            if (btype && strcmp(btype, "tool_use") == 0 && idx >= 0 && idx < AI_MAX_TOOL_CALLS_ROUND) {
                ToolCallAcc *tc = &s->tools[idx];
                tc->active = 1;
                const char *id = ai_json_obj_str(blk, "id");
                const char *nm = ai_json_obj_str(blk, "name");
                snprintf(tc->id, sizeof(tc->id), "%s", id ? id : "");
                snprintf(tc->name, sizeof(tc->name), "%s", nm ? nm : "");
                ai_buf_clear(&tc->args);
                if (idx + 1 > s->tool_count) s->tool_count = idx + 1;
            }
        } else if (type && strcmp(type, "content_block_delta") == 0) {
            int idx = ai_json_obj_int(root, "index", 0);
            const AiJsonVal *delta = ai_json_obj_get(root, "delta");
            const char *dtype = ai_json_obj_str(delta, "type");
            if (dtype && strcmp(dtype, "text_delta") == 0) {
                const char *txt = ai_json_obj_str(delta, "text");
                if (txt && txt[0]) {
                    ai_buf_append_str(&s->reply_text, txt);
                    if (s->cb && s->cb->on_delta) s->cb->on_delta(txt, s->cb->ud);
                }
            } else if (dtype && strcmp(dtype, "input_json_delta") == 0 &&
                       idx >= 0 && idx < AI_MAX_TOOL_CALLS_ROUND) {
                const char *pj = ai_json_obj_str(delta, "partial_json");
                if (pj) ai_buf_append_str(&s->tools[idx].args, pj);
            }
        } else if (type && strcmp(type, "message_stop") == 0) {
            s->done_seen = 1;
            ai_json_free(root);
            return 1;
        } else if (type && strcmp(type, "error") == 0) {
            const AiJsonVal *eo = ai_json_obj_get(root, "error");
            const char *em = ai_json_obj_str(eo, "message");
            snprintf(s->stream_err, sizeof(s->stream_err), "%s", em ? em : "Anthropic stream error");
        }
    } else {
        /* OpenAI-compatible SSE (OpenAI, Gemini compat, Groq, OpenRouter, xAI, ashwire-llm) */
        const AiJsonVal *eo = ai_json_obj_get(root, "error");
        if (eo) {
            const char *em = ai_json_obj_str(eo, "message");
            if (!em) em = ai_json_as_str(eo);
            snprintf(s->stream_err, sizeof(s->stream_err), "%s", em ? em : "API stream error");
            ai_json_free(root);
            return -1;
        }
        const AiJsonVal *choices = ai_json_obj_get(root, "choices");
        const AiJsonVal *c0 = ai_json_arr_get(choices, 0);
        const AiJsonVal *delta = ai_json_obj_get(c0, "delta");
        const char *txt = ai_json_obj_str(delta, "content");
        if (txt && txt[0]) {
            ai_buf_append_str(&s->reply_text, txt);
            if (s->cb && s->cb->on_delta) s->cb->on_delta(txt, s->cb->ud);
        }
        const AiJsonVal *tcs = ai_json_obj_get(delta, "tool_calls");
        size_t tlen = ai_json_arr_len(tcs);
        for (size_t i = 0; i < tlen; i++) {
            const AiJsonVal *item = ai_json_arr_get(tcs, i);
            int idx = ai_json_obj_int(item, "index", (int)i);
            if (idx < 0 || idx >= AI_MAX_TOOL_CALLS_ROUND) continue;
            ToolCallAcc *tc = &s->tools[idx];
            tc->active = 1;
            const char *id = ai_json_obj_str(item, "id");
            if (id && id[0]) snprintf(tc->id, sizeof(tc->id), "%s", id);
            const AiJsonVal *fn = ai_json_obj_get(item, "function");
            const char *nm = ai_json_obj_str(fn, "name");
            if (nm && nm[0]) snprintf(tc->name, sizeof(tc->name), "%s", nm);
            const char *ag = ai_json_obj_str(fn, "arguments");
            if (ag && ag[0]) ai_buf_append_str(&tc->args, ag);
            if (idx + 1 > s->tool_count) s->tool_count = idx + 1;
        }
    }

    ai_json_free(root);
    return 0;
}

static void parse_non_sse_response(const char *json, StreamCtx *s) {
    AiJsonVal *root = ai_json_parse(json);
    if (!root) return;

    if (s->provider == AI_PROVIDER_ANTHROPIC) {
        const AiJsonVal *content = ai_json_obj_get(root, "content");
        size_t n = ai_json_arr_len(content);
        for (size_t i = 0; i < n; i++) {
            const AiJsonVal *blk = ai_json_arr_get(content, i);
            const char *bt = ai_json_obj_str(blk, "type");
            if (bt && strcmp(bt, "text") == 0) {
                const char *txt = ai_json_obj_str(blk, "text");
                if (txt && txt[0]) {
                    ai_buf_append_str(&s->reply_text, txt);
                    if (s->cb && s->cb->on_delta) s->cb->on_delta(txt, s->cb->ud);
                }
            } else if (bt && strcmp(bt, "tool_use") == 0 && s->tool_count < AI_MAX_TOOL_CALLS_ROUND) {
                ToolCallAcc *tc = &s->tools[s->tool_count++];
                tc->active = 1;
                const char *id = ai_json_obj_str(blk, "id");
                const char *nm = ai_json_obj_str(blk, "name");
                snprintf(tc->id, sizeof(tc->id), "%s", id ? id : "");
                snprintf(tc->name, sizeof(tc->name), "%s", nm ? nm : "");
                ai_buf_clear(&tc->args);
                ai_json_stringify(ai_json_obj_get(blk, "input"), &tc->args);
            }
        }
    } else {
        const AiJsonVal *choices = ai_json_obj_get(root, "choices");
        const AiJsonVal *c0 = ai_json_arr_get(choices, 0);
        const AiJsonVal *msg = ai_json_obj_get(c0, "message");
        const char *txt = ai_json_obj_str(msg, "content");
        if (!txt) txt = ai_json_obj_str(c0, "text");
        if (txt && txt[0]) {
            ai_buf_append_str(&s->reply_text, txt);
            if (s->cb && s->cb->on_delta) s->cb->on_delta(txt, s->cb->ud);
        }
        const AiJsonVal *tcs = ai_json_obj_get(msg, "tool_calls");
        size_t n = ai_json_arr_len(tcs);
        for (size_t i = 0; i < n && s->tool_count < AI_MAX_TOOL_CALLS_ROUND; i++) {
            const AiJsonVal *item = ai_json_arr_get(tcs, i);
            ToolCallAcc *tc = &s->tools[s->tool_count++];
            tc->active = 1;
            const char *id = ai_json_obj_str(item, "id");
            const AiJsonVal *fn = ai_json_obj_get(item, "function");
            const char *nm = ai_json_obj_str(fn, "name");
            const char *ag = ai_json_obj_str(fn, "arguments");
            snprintf(tc->id, sizeof(tc->id), "%s", id ? id : "");
            snprintf(tc->name, sizeof(tc->name), "%s", nm ? nm : "");
            ai_buf_clear(&tc->args);
            if (ag) ai_buf_append_str(&tc->args, ag);
        }
    }
    ai_json_free(root);
}

static void extract_api_error(const char *json, int http_code, const char *ep,
                              char *out, size_t out_sz) {
    AiJsonVal *root = json ? ai_json_parse(json) : NULL;
    const char *msg = NULL;
    if (root) {
        const AiJsonVal *eo = ai_json_obj_get(root, "error");
        if (eo) {
            msg = ai_json_obj_str(eo, "message");
            if (!msg) msg = ai_json_as_str(eo);
        }
        if (!msg) msg = ai_json_obj_str(root, "message");
    }
    if (msg && msg[0]) {
        snprintf(out, out_sz, "HTTP %d: %.200s", http_code, msg);
    } else if (http_code == 401 || http_code == 403) {
        snprintf(out, out_sz, "HTTP %d: Invalid or unauthorized API key", http_code);
    } else if (http_code == 429) {
        snprintf(out, out_sz, "HTTP 429: Provider rate limit or quota exceeded");
    } else {
        snprintf(out, out_sz, "HTTP %d from %.120s", http_code, ep ? ep : "endpoint");
    }
    ai_json_free(root);
}

/* ======================== Resolve Active Runtime Endpoint ======================== */

static int resolve_runtime_target(const AiConfig *in_cfg,
                                  AiProvider *prov_out,
                                  char *ep_out, size_t ep_sz,
                                  char *model_out, size_t model_sz,
                                  char *key_out, size_t key_sz,
                                  char *err_out, size_t err_sz) {
    AiConfig cfg;
    if (in_cfg) cfg = *in_cfg;
    else ai_analyst_get_config(&cfg);

    AiProvider prov = ai_detect_provider_from_key(
        cfg.api_key, ep_out, ep_sz, model_out, model_sz, NULL);

    if (prov == AI_PROVIDER_UNKNOWN) {
        if (err_out) snprintf(err_out, err_sz,
            "Unrecognized API key format. Supported: OpenAI (sk-...), Gemini (AIza...), Claude (sk-ant-...), Groq (gsk_...), OpenRouter (sk-or-...), xAI (xai-...).");
        return -1;
    }

    if (prov == AI_PROVIDER_BUILTIN) {
        ai_lock_ensure();
        platform_mutex_lock(&g_ai_lock);
        AiLocalEndpointFn fn = g_local_ep_fn;
        platform_mutex_unlock(&g_ai_lock);
        if (!fn) {
            if (err_out) snprintf(err_out, err_sz,
                "Built-in Local AI engine is not ready yet. Paste a Cloud API Key in Settings -> AI or install the built-in model.");
            return -1;
        }
        if (fn(ep_out, ep_sz, model_out, model_sz, key_out, key_sz, err_out, err_sz) != 0)
            return -1;
        *prov_out = AI_PROVIDER_BUILTIN;
        return 0;
    }

    snprintf(key_out, key_sz, "%s", cfg.api_key);
    sanitize_header_val(key_out);
    *prov_out = prov;
    return 0;
}

/* ======================== Multi-Turn Streaming + Tool Loop ======================== */

static void build_chat_body(AiBuf *body,
                            AiProvider prov,
                            const char *model,
                            const char *system_prompt,
                            const char *messages_array_json,
                            const char *tools_json,
                            int max_tokens,
                            int stream) {
    ai_buf_clear(body);
    if (prov == AI_PROVIDER_ANTHROPIC) {
        ai_buf_append_str(body, "{\"model\":");
        ai_buf_append_json_str(body, model);
        ai_buf_appendf(body, ",\"max_tokens\":%d,\"stream\":%s",
                       max_tokens, stream ? "true" : "false");
        if (system_prompt && system_prompt[0]) {
            ai_buf_append_str(body, ",\"system\":");
            ai_buf_append_json_str(body, system_prompt);
        }
        if (tools_json && tools_json[0]) {
            ai_buf_append_str(body, ",\"tools\":");
            ai_buf_append_str(body, tools_json);
        }
        ai_buf_append_str(body, ",\"messages\":[");
        ai_buf_append_str(body, messages_array_json);
        ai_buf_append_str(body, "]}");
    } else {
        ai_buf_append_str(body, "{\"model\":");
        ai_buf_append_json_str(body, model);
        ai_buf_appendf(body, ",\"stream\":%s", stream ? "true" : "false");
        /* OpenAI modern models accept max_completion_tokens; other OpenAI-compat use max_tokens */
        if (prov == AI_PROVIDER_OPENAI) {
            ai_buf_appendf(body, ",\"max_completion_tokens\":%d", max_tokens);
        } else {
            ai_buf_appendf(body, ",\"max_tokens\":%d", max_tokens);
        }
        if (tools_json && tools_json[0]) {
            ai_buf_append_str(body, ",\"tools\":");
            ai_buf_append_str(body, tools_json);
        }
        ai_buf_append_str(body, ",\"messages\":[");
        if (system_prompt && system_prompt[0]) {
            ai_buf_append_str(body, "{\"role\":\"system\",\"content\":");
            ai_buf_append_json_str(body, system_prompt);
            ai_buf_append_str(body, "}");
            if (messages_array_json && messages_array_json[0])
                ai_buf_append_char(body, ',');
        }
        ai_buf_append_str(body, messages_array_json);
        ai_buf_append_str(body, "]}");
    }
}

static int ai_analyst_chat_stream_ex(uint64_t req_id,
                                     const char *system_prompt,
                                     const AiChatMsg *history, int history_count,
                                     const AiStreamCallbacks *cb,
                                     int allow_tools,
                                     char *reply_out, size_t reply_sz) {
    if (reply_out && reply_sz) reply_out[0] = '\0';

    AiProvider prov;
    char endpoint[256] = "", model[96] = "", api_key[256] = "", err[256] = "";
    if (resolve_runtime_target(NULL, &prov, endpoint, sizeof(endpoint),
                               model, sizeof(model), api_key, sizeof(api_key),
                               err, sizeof(err)) != 0) {
        if (cb && cb->on_done) cb->on_done(0, err, cb->ud);
        if (reply_out && reply_sz) snprintf(reply_out, reply_sz, "%s", err);
        return -1;
    }

    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    AiToolExecutorFn tool_exec = allow_tools ? g_tool_exec_fn : NULL;
    const char *tools_json = allow_tools
                                 ? ((prov == AI_PROVIDER_ANTHROPIC)
                                        ? g_tools_anthropic_json
                                        : g_tools_openai_json)
                                 : NULL;
    platform_mutex_unlock(&g_ai_lock);

    /* Build initial messages JSON list from history (trim to last 24 turns to protect context) */
    AiBuf msgs_json;
    ai_buf_init(&msgs_json);
    int start_idx = (history_count > 24) ? (history_count - 24) : 0;
    int emitted = 0;
    for (int i = start_idx; i < history_count; i++) {
        if (!history[i].content) continue;
        if (prov == AI_PROVIDER_ANTHROPIC && strcmp(history[i].role, "system") == 0) continue;
        if (emitted > 0) ai_buf_append_char(&msgs_json, ',');
        ai_buf_append_str(&msgs_json, "{\"role\":");
        ai_buf_append_json_str(&msgs_json, history[i].role[0] ? history[i].role : "user");
        ai_buf_append_str(&msgs_json, ",\"content\":");
        ai_buf_append_json_str(&msgs_json, history[i].content);
        ai_buf_append_char(&msgs_json, '}');
        emitted++;
    }

    AiBuf final_reply;
    ai_buf_init(&final_reply);
    int used_fallback = 0;
    int disable_tools = 0;
    int ok = 0;

    for (int round = 0; round < AI_MAX_TOOL_ROUNDS; round++) {
        if (ai_analyst_is_cancelled(req_id)) {
            snprintf(err, sizeof(err), "Cancelled");
            ok = 0;
            break;
        }

        AiBuf body, raw_resp;
        ai_buf_init(&body);
        ai_buf_init(&raw_resp);
        StreamCtx sctx;
        stream_ctx_init(&sctx, prov, req_id, cb);

        int max_tok = (prov == AI_PROVIDER_BUILTIN) ? 1536 : 4096;
        build_chat_body(&body, prov, model, system_prompt,
                        msgs_json.data ? msgs_json.data : "",
                        (tool_exec && !disable_tools) ? tools_json : NULL,
                        max_tok, 1);

        int http_code = 0, was_sse = 0;
        char net_err[256] = "";
        int rc = ai_http_post_stream(endpoint, prov, api_key, body.data, 1, req_id,
                                     on_sse_event_cb, &sctx,
                                     &http_code, &raw_resp, &was_sse,
                                     net_err, sizeof(net_err));
        ai_buf_free(&body);

        if (rc != 0) {
            snprintf(err, sizeof(err), "%s", net_err[0] ? net_err : "Connection error");
            stream_ctx_free(&sctx);
            ai_buf_free(&raw_resp);
            ok = 0;
            break;
        }

        /* Silent model fallback on 404 or model-error 400 BEFORE disabling tools */
        if ((http_code == 404 || (http_code == 400 && raw_resp.data && strcasestr(raw_resp.data, "model"))) &&
            !used_fallback) {
            const char *fb = ai_fallback_model(prov);
            if (fb && strcmp(fb, model) != 0) {
                used_fallback = 1;
                snprintf(model, sizeof(model), "%s", fb);
                stream_ctx_free(&sctx);
                ai_buf_free(&raw_resp);
                round--;
                continue;
            }
        }

        /* Automatic retry without tools if a model/template rejects tool calling */
        if ((http_code == 400 || http_code == 422 || http_code == 500) &&
            tool_exec && !disable_tools && round == 0) {
            disable_tools = 1;
            stream_ctx_free(&sctx);
            ai_buf_free(&raw_resp);
            round--;
            continue;
        }

        if (http_code < 200 || http_code >= 300) {
            extract_api_error(raw_resp.data, http_code, endpoint, err, sizeof(err));
            stream_ctx_free(&sctx);
            ai_buf_free(&raw_resp);
            ok = 0;
            break;
        }

        if (!was_sse && raw_resp.data && raw_resp.len > 0) {
            parse_non_sse_response(raw_resp.data, &sctx);
        }
        ai_buf_free(&raw_resp);

        if (sctx.stream_err[0]) {
            snprintf(err, sizeof(err), "%s", sctx.stream_err);
            stream_ctx_free(&sctx);
            ok = 0;
            break;
        }

        if (sctx.reply_text.len > 0) {
            ai_buf_append(&final_reply, sctx.reply_text.data, sctx.reply_text.len);
        }

        /* Count active tool calls */
        int active_tools = 0;
        for (int i = 0; i < sctx.tool_count; i++)
            if (sctx.tools[i].active && sctx.tools[i].name[0]) active_tools++;

        if (active_tools == 0 || !tool_exec || round + 1 >= AI_MAX_TOOL_ROUNDS) {
            stream_ctx_free(&sctx);
            ok = 1;
            break;
        }

        /* Append assistant tool_calls message + execute each tool and append tool results */
        if (prov == AI_PROVIDER_ANTHROPIC) {
            if (msgs_json.len > 0) ai_buf_append_char(&msgs_json, ',');
            ai_buf_append_str(&msgs_json, "{\"role\":\"assistant\",\"content\":[");
            int ccnt = 0;
            if (sctx.reply_text.len > 0) {
                ai_buf_append_str(&msgs_json, "{\"type\":\"text\",\"text\":");
                ai_buf_append_json_str(&msgs_json, sctx.reply_text.data);
                ai_buf_append_char(&msgs_json, '}');
                ccnt++;
            }
            for (int i = 0; i < sctx.tool_count; i++) {
                if (!sctx.tools[i].active || !sctx.tools[i].name[0]) continue;
                if (ccnt++ > 0) ai_buf_append_char(&msgs_json, ',');
                ai_buf_append_str(&msgs_json, "{\"type\":\"tool_use\",\"id\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].id);
                ai_buf_append_str(&msgs_json, ",\"name\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].name);
                ai_buf_append_str(&msgs_json, ",\"input\":");
                ai_buf_append_str(&msgs_json,
                    (sctx.tools[i].args.data && sctx.tools[i].args.len > 0)
                        ? sctx.tools[i].args.data : "{}");
                ai_buf_append_char(&msgs_json, '}');
            }
            ai_buf_append_str(&msgs_json, "]},{\"role\":\"user\",\"content\":[");

            int rcnt = 0;
            for (int i = 0; i < sctx.tool_count; i++) {
                if (!sctx.tools[i].active || !sctx.tools[i].name[0]) continue;
                char tres[4096] = "", act_json[1024] = "", st_txt[160] = "";
                tool_exec(sctx.tools[i].name,
                          sctx.tools[i].args.data ? sctx.tools[i].args.data : "{}",
                          tres, sizeof(tres), act_json, sizeof(act_json),
                          st_txt, sizeof(st_txt));
                if (st_txt[0] && cb && cb->on_tool_status) cb->on_tool_status(st_txt, cb->ud);
                if (act_json[0] && cb && cb->on_action) cb->on_action(act_json, cb->ud);

                if (rcnt++ > 0) ai_buf_append_char(&msgs_json, ',');
                ai_buf_append_str(&msgs_json, "{\"type\":\"tool_result\",\"tool_use_id\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].id);
                ai_buf_append_str(&msgs_json, ",\"content\":");
                ai_buf_append_json_str(&msgs_json, tres[0] ? tres : "{}");
                ai_buf_append_char(&msgs_json, '}');
            }
            ai_buf_append_str(&msgs_json, "]}");
        } else {
            /* OpenAI-compatible tool_calls + role:"tool" messages */
            if (msgs_json.len > 0) ai_buf_append_char(&msgs_json, ',');
            ai_buf_append_str(&msgs_json, "{\"role\":\"assistant\",\"content\":");
            if (sctx.reply_text.len > 0) ai_buf_append_json_str(&msgs_json, sctx.reply_text.data);
            else ai_buf_append_str(&msgs_json, (prov == AI_PROVIDER_BUILTIN) ? "\"\"" : "null");
            ai_buf_append_str(&msgs_json, ",\"tool_calls\":[");
            int ccnt = 0;
            for (int i = 0; i < sctx.tool_count; i++) {
                if (!sctx.tools[i].active || !sctx.tools[i].name[0]) continue;
                if (ccnt++ > 0) ai_buf_append_char(&msgs_json, ',');
                if (!sctx.tools[i].id[0])
                    snprintf(sctx.tools[i].id, sizeof(sctx.tools[i].id), "call_%d_%d", round, i);
                ai_buf_append_str(&msgs_json, "{\"id\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].id);
                ai_buf_append_str(&msgs_json, ",\"type\":\"function\",\"function\":{\"name\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].name);
                ai_buf_append_str(&msgs_json, ",\"arguments\":");
                ai_buf_append_json_str(&msgs_json,
                    (sctx.tools[i].args.data && sctx.tools[i].args.len > 0)
                        ? sctx.tools[i].args.data : "{}");
                ai_buf_append_str(&msgs_json, "}}");
            }
            ai_buf_append_str(&msgs_json, "]}");

            for (int i = 0; i < sctx.tool_count; i++) {
                if (!sctx.tools[i].active || !sctx.tools[i].name[0]) continue;
                char tres[4096] = "", act_json[1024] = "", st_txt[160] = "";
                tool_exec(sctx.tools[i].name,
                          sctx.tools[i].args.data ? sctx.tools[i].args.data : "{}",
                          tres, sizeof(tres), act_json, sizeof(act_json),
                          st_txt, sizeof(st_txt));
                if (st_txt[0] && cb && cb->on_tool_status) cb->on_tool_status(st_txt, cb->ud);
                if (act_json[0] && cb && cb->on_action) cb->on_action(act_json, cb->ud);

                ai_buf_append_str(&msgs_json, ",{\"role\":\"tool\",\"tool_call_id\":");
                ai_buf_append_json_str(&msgs_json, sctx.tools[i].id);
                ai_buf_append_str(&msgs_json, ",\"content\":");
                ai_buf_append_json_str(&msgs_json, tres[0] ? tres : "{}");
                ai_buf_append_char(&msgs_json, '}');
            }
        }
        stream_ctx_free(&sctx);
    }

    if (ok && final_reply.len == 0 && !err[0]) {
        snprintf(err, sizeof(err), "Empty reply from AI model");
        ok = 0;
    }

    if (reply_out && reply_sz) {
        if (ok && final_reply.data) snprintf(reply_out, reply_sz, "%s", final_reply.data);
        else snprintf(reply_out, reply_sz, "%s", err);
    }
    if (cb && cb->on_done) cb->on_done(ok, ok ? "" : err, cb->ud);

    ai_buf_free(&msgs_json);
    ai_buf_free(&final_reply);
    return ok ? 0 : -1;
}

int ai_analyst_chat_stream(uint64_t req_id,
                           const char *system_prompt,
                           const AiChatMsg *history, int history_count,
                           const AiStreamCallbacks *cb,
                           char *reply_out, size_t reply_sz) {
    return ai_analyst_chat_stream_ex(req_id, system_prompt, history, history_count,
                                     cb, 1, reply_out, reply_sz);
}

/* ======================== Connection Test & Legacy Helpers ======================== */

int ai_analyst_test(const AiConfig *cfg, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';

    AiProvider prov;
    char endpoint[256] = "", model[96] = "", api_key[256] = "", err[256] = "";
    if (resolve_runtime_target(cfg, &prov, endpoint, sizeof(endpoint),
                               model, sizeof(model), api_key, sizeof(api_key),
                               err, sizeof(err)) != 0) {
        snprintf(out, out_sz, "%s", err);
        return -1;
    }

    uint64_t t0 = ai_now_ms();
    AiBuf body, raw_resp;
    ai_buf_init(&body);
    ai_buf_init(&raw_resp);
    build_chat_body(&body, prov, model, NULL,
                    "{\"role\":\"user\",\"content\":\"Reply with OK\"}",
                    NULL, 64, 0);

    int http_code = 0, was_sse = 0;
    char net_err[256] = "";
    uint64_t req_id = ai_analyst_next_req_id();
    int rc = ai_http_post_stream(endpoint, prov, api_key, body.data, 0, req_id,
                                 NULL, NULL, &http_code, &raw_resp, &was_sse,
                                 net_err, sizeof(net_err));

    /* Fallback retry on 404 model_not_found */
    if (rc == 0 && (http_code == 404 || (http_code == 400 && raw_resp.data && strcasestr(raw_resp.data, "model")))) {
        const char *fb = ai_fallback_model(prov);
        if (fb && strcmp(fb, model) != 0) {
            snprintf(model, sizeof(model), "%s", fb);
            ai_buf_clear(&raw_resp);
            build_chat_body(&body, prov, model, NULL,
                            "{\"role\":\"user\",\"content\":\"Reply with OK\"}",
                            NULL, 64, 0);
            rc = ai_http_post_stream(endpoint, prov, api_key, body.data, 0, req_id,
                                     NULL, NULL, &http_code, &raw_resp, &was_sse,
                                     net_err, sizeof(net_err));
        }
    }
    ai_buf_free(&body);

    uint64_t elapsed = ai_now_ms() - t0;
    if (rc != 0) {
        ai_buf_free(&raw_resp);
        snprintf(out, out_sz, "%s", net_err[0] ? net_err : "Connection failed");
        return -1;
    }
    if (http_code < 200 || http_code >= 300) {
        extract_api_error(raw_resp.data, http_code, endpoint, out, out_sz);
        ai_buf_free(&raw_resp);
        return -1;
    }
    ai_buf_free(&raw_resp);
    snprintf(out, out_sz, "Connected to %s (%llu ms)",
             ai_provider_display_name(prov), (unsigned long long)elapsed);
    return 0;
}

int ai_analyst_analyze(const char *context_text, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    AiChatMsg msg;
    snprintf(msg.role, sizeof(msg.role), "user");
    msg.content = (char *)(context_text ? context_text : "Provide a concise network security summary.");
    uint64_t rid = ai_analyst_next_req_id();
    return ai_analyst_chat_stream(
        rid,
        "You are Ashwire AI, a concise SOC & LAN security analyst. Analyze the provided telemetry clearly.",
        &msg, 1, NULL, out, out_sz);
}

/* ======================== Hybrid NL -> SIPHON Display Filter ======================== */

int ai_analyst_nl_to_filter_offline(const char *query, char *filter_out, size_t out_sz) {
    if (!query || !filter_out || out_sz == 0) return -1;
    filter_out[0] = '\0';

    char ip[46] = "";
    for (const char *p = query; *p; p++) {
        unsigned a, b, c, d;
        if (isdigit((unsigned char)*p) &&
            sscanf(p, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
            a <= 255 && b <= 255 && c <= 255 && d <= 255) {
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u", a, b, c, d);
            break;
        }
    }

    int port = 0;
    const char *pp = strcasestr(query, "port");
    if (pp) {
        pp += 4;
        while (*pp && !isdigit((unsigned char)*pp)) pp++;
        if (isdigit((unsigned char)*pp)) {
            int pv = atoi(pp);
            if (pv > 0 && pv <= 65535) port = pv;
        }
    }

    char clauses[256] = "";
    const char *protos[] = {
        "dns", "http", "tls", "smb2", "kerberos", "mqtt", "modbus",
        "arp", "icmp", "quic", "ssh", "ftp", "rdp", "smtp", "dhcp"
    };
    int pcnt = 0;
    for (unsigned i = 0; i < sizeof(protos) / sizeof(protos[0]); i++) {
        if (strcasestr(query, protos[i])) {
            if (pcnt > 0) strncat(clauses, " or ", sizeof(clauses) - strlen(clauses) - 1);
            strncat(clauses, protos[i], sizeof(clauses) - strlen(clauses) - 1);
            pcnt++;
        }
    }
    if (strcasestr(query, "reset") || strcasestr(query, "rst") || strcasestr(query, "failed")) {
        if (pcnt > 0) strncat(clauses, " or ", sizeof(clauses) - strlen(clauses) - 1);
        strncat(clauses, "tcp.flags.rst", sizeof(clauses) - strlen(clauses) - 1);
        pcnt++;
    }
    if (strcasestr(query, "syn")) {
        if (pcnt > 0) strncat(clauses, " or ", sizeof(clauses) - strlen(clauses) - 1);
        strncat(clauses, "tcp.flags.syn", sizeof(clauses) - strlen(clauses) - 1);
        pcnt++;
    }

    char res[384] = "";
    if (ip[0]) {
        snprintf(res, sizeof(res), "ip.addr == %s", ip);
    }
    if (port > 0) {
        char pbuf[32];
        snprintf(pbuf, sizeof(pbuf), "port == %d", port);
        if (res[0]) strncat(res, " and ", sizeof(res) - strlen(res) - 1);
        strncat(res, pbuf, sizeof(res) - strlen(res) - 1);
    }
    if (pcnt > 0) {
        if (res[0]) {
            strncat(res, " and ", sizeof(res) - strlen(res) - 1);
            if (pcnt > 1) {
                strncat(res, "(", sizeof(res) - strlen(res) - 1);
                strncat(res, clauses, sizeof(res) - strlen(res) - 1);
                strncat(res, ")", sizeof(res) - strlen(res) - 1);
            } else {
                strncat(res, clauses, sizeof(res) - strlen(res) - 1);
            }
        } else {
            snprintf(res, sizeof(res), "%s", clauses);
        }
    }

    if (res[0] && filter_engine_expr_valid(res)) {
        snprintf(filter_out, out_sz, "%s", res);
        return 0;
    }
    if (filter_engine_expr_valid(query)) {
        snprintf(filter_out, out_sz, "%s", query);
        return 0;
    }
    snprintf(filter_out, out_sz, "%s", res[0] ? res : query);
    return 0;
}

int ai_analyst_nl_to_filter(const char *query, char *filter_out, size_t out_sz) {
    if (!query || !filter_out || out_sz == 0) return -1;
    filter_out[0] = '\0';

    /* If input is already a valid display filter expression, keep it */
    if (strpbrk(query, "==!<>") && filter_engine_expr_valid(query)) {
        snprintf(filter_out, out_sz, "%s", query);
        return 0;
    }

    /* Try live LLM translation only if an external API key or active local backend is ready */
    AiConfig cfg;
    ai_analyst_get_config(&cfg);
    int has_live = (cfg.api_key[0] != '\0' && cfg.provider != AI_PROVIDER_UNKNOWN);
    if (has_live) {
        AiChatMsg msg;
        snprintf(msg.role, sizeof(msg.role), "user");
        msg.content = (char *)query;
        char llm_out[256] = "";
        uint64_t rid = ai_analyst_next_req_id();
        const char *sys =
            "Convert the user's request into a single SIPHON display filter expression and output ONLY the filter expression, no backticks or explanation. "
            "Valid fields: ip.addr, ip.src, ip.dst, eth.addr, port, tcp.port, udp.port, proto, info, frame.len, domain, sni, http.host, dns.qry, tcp.flags.syn, tcp.flags.rst, tcp.flags.fin, tcp.flags.ack, tcp.flags.psh. "
            "Operators: ==, !=, contains, >, >=, <, <=, and, or, not, !, parentheses ( ). Bare protocol names like dns, http, tls, smb2, arp, ssh, tcp, udp are valid.";
        if (ai_analyst_chat_stream_ex(rid, sys, &msg, 1, NULL, 0, llm_out, sizeof(llm_out)) == 0) {
            /* Strip backticks/newlines */
            char *nl = strpbrk(llm_out, "\r\n");
            if (nl) *nl = '\0';
            trim_ws(llm_out);
            if (llm_out[0] == '`') {
                memmove(llm_out, llm_out + 1, strlen(llm_out));
                size_t l = strlen(llm_out);
                if (l > 0 && llm_out[l - 1] == '`') llm_out[l - 1] = '\0';
                trim_ws(llm_out);
            }
            if (llm_out[0] && filter_engine_expr_valid(llm_out)) {
                snprintf(filter_out, out_sz, "%s", llm_out);
                return 0;
            }
        }
    }

    return ai_analyst_nl_to_filter_offline(query, filter_out, out_sz);
}
