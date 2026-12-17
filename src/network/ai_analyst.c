/*
 * ai_analyst.c — Opt-In Multi-Provider AI Security Analyst & NL Filter Generator
 *
 * Native OpenSSL TLS + POSIX sockets (zero libcurl).
 * Supports HTTP/1.1 chunked decoding, Ollama, OpenAI-compatible (GPT, Gemini,
 * Groq, OpenRouter, LM Studio, vLLM), and Anthropic Claude.
 */
#include "ai_analyst.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

static AiConfig         g_ai;
static platform_mutex_t g_ai_lock;
static int              g_ai_lock_init = 0;

static void ai_lock_ensure(void) {
    if (!g_ai_lock_init) {
        platform_mutex_init(&g_ai_lock);
        g_ai_lock_init = 1;
    }
}

static void ai_defaults(AiConfig *c) {
    memset(c, 0, sizeof(*c));
    c->enabled = 0;
    c->provider = AI_PROVIDER_OLLAMA;
    snprintf(c->endpoint, sizeof(c->endpoint), "http://localhost:11434/api/generate");
    snprintf(c->model, sizeof(c->model), "llama3.2");
}

static int ai_conf_path(char *out, size_t sz) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return -1;
    snprintf(out, sz, "%s/.config/ashwire/ai.conf", home);
    return 0;
}

static void trim_ws(char *s) {
    if (!s) return;
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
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
                char line[512];
                while (fgets(line, sizeof(line), f)) {
                    char *nl = strpbrk(line, "\r\n");
                    if (nl) *nl = '\0';
                    char *eq = strchr(line, '=');
                    if (!eq) continue;
                    *eq = '\0';
                    const char *k = line, *v = eq + 1;
                    if (!strcmp(k, "enabled")) g_ai.enabled = atoi(v);
                    else if (!strcmp(k, "provider")) {
                        int pv = atoi(v);
                        if (pv < 0 || pv > 2) pv = 0;
                        g_ai.provider = (AiProvider)pv;
                    } else if (!strcmp(k, "endpoint")) {
                        snprintf(g_ai.endpoint, sizeof(g_ai.endpoint), "%s", v);
                        trim_ws(g_ai.endpoint);
                    } else if (!strcmp(k, "model")) {
                        snprintf(g_ai.model, sizeof(g_ai.model), "%s", v);
                        trim_ws(g_ai.model);
                    } else if (!strcmp(k, "api_key")) {
                        snprintf(g_ai.api_key, sizeof(g_ai.api_key), "%s", v);
                        trim_ws(g_ai.api_key);
                    }
                }
                fclose(f);
            }
        }
    }
    platform_mutex_unlock(&g_ai_lock);
}

void ai_analyst_get_config(AiConfig *out) {
    if (!out) return;
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    *out = g_ai;
    platform_mutex_unlock(&g_ai_lock);
}

int ai_analyst_set_config(const AiConfig *cfg) {
    if (!cfg) return -1;
    ai_lock_ensure();
    platform_mutex_lock(&g_ai_lock);
    g_ai = *cfg;
    trim_ws(g_ai.endpoint);
    trim_ws(g_ai.model);
    trim_ws(g_ai.api_key);
    if (!demo_is_active()) {
        const char *home = getenv("HOME");
        if (home && home[0]) {
            char d1[512], d2[512], p[512];
            snprintf(d1, sizeof(d1), "%s/.config", home);
            snprintf(d2, sizeof(d2), "%s/.config/ashwire", home);
            mkdir(d1, 0700);
            mkdir(d2, 0700);
            if (ai_conf_path(p, sizeof(p)) == 0) {
                FILE *f = fopen(p, "w");
                if (f) {
                    fprintf(f, "enabled=%d\nprovider=%d\nendpoint=%s\nmodel=%s\napi_key=%s\n",
                            g_ai.enabled, (int)g_ai.provider, g_ai.endpoint,
                            g_ai.model, g_ai.api_key);
                    fclose(f);
                    chmod(p, 0600);
                }
            }
        }
    }
    platform_mutex_unlock(&g_ai_lock);
    return 0;
}

static void ai_json_esc(const char *in, char *out, size_t sz) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 2 < sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r' || c == '\t') { out[j++] = ' '; }
        else if (c >= 32) { out[j++] = (char)c; }
    }
    out[j] = '\0';
}

/* Decode HTTP Transfer-Encoding: chunked body in-place */
static void dechunk_body(char *body) {
    if (!body) return;
    char *src = body;
    char *dst = body;
    while (*src) {
        while (*src == '\r' || *src == '\n') src++;
        char *endp = NULL;
        unsigned long chunk_sz = strtoul(src, &endp, 16);
        if (endp == src) break;
        char *crlf = strstr(endp, "\r\n");
        if (!crlf) break;
        src = crlf + 2;
        if (chunk_sz == 0) break;
        size_t avail = strlen(src);
        if (chunk_sz > avail) chunk_sz = avail;
        memmove(dst, src, chunk_sz);
        dst += chunk_sz;
        src += chunk_sz;
    }
    *dst = '\0';
}

/* Extract JSON string value for key (searches from start_pos onward) */
static int extract_json_str(const char *json, const char *key, char *out, size_t sz) {
    if (!json || !key || !out || sz == 0) return -1;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        p += strlen(pat);
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != ':') continue;
        p++;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p != '"') continue; /* e.g., null / object / array — keep scanning */
        p++;
        size_t j = 0;
        while (*p && *p != '"' && j + 1 < sz) {
            if (*p == '\\' && p[1]) {
                p++;
                if (*p == 'n') out[j++] = '\n';
                else if (*p == 't') out[j++] = ' ';
                else if (*p == 'r') { /* skip */ }
                else if (*p == 'u' && isxdigit((unsigned char)p[1]) &&
                         isxdigit((unsigned char)p[2]) &&
                         isxdigit((unsigned char)p[3]) &&
                         isxdigit((unsigned char)p[4])) {
                    unsigned int cp = 0;
                    sscanf(p + 1, "%4x", &cp);
                    if (cp < 0x80) out[j++] = (char)cp;
                    else if (cp < 0x800 && j + 2 < sz) {
                        out[j++] = (char)(0xC0 | (cp >> 6));
                        out[j++] = (char)(0x80 | (cp & 0x3F));
                    } else if (j + 3 < sz) {
                        out[j++] = (char)(0xE0 | (cp >> 12));
                        out[j++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        out[j++] = (char)(0x80 | (cp & 0x3F));
                    }
                    p += 4;
                } else {
                    out[j++] = *p;
                }
            } else {
                out[j++] = *p;
            }
            p++;
        }
        out[j] = '\0';
        return (j > 0) ? 0 : -1;
    }
    return -1;
}

static int ai_http_post(const AiConfig *c, const char *body,
                        char *resp_out, size_t resp_sz,
                        int *http_code_out, char *err_out, size_t err_sz) {
    if (http_code_out) *http_code_out = 0;
    if (err_out && err_sz) err_out[0] = '\0';

    int is_https = 0, port = 80;
    const char *p = c->endpoint;
    if (strncasecmp(p, "https://", 8) == 0) { is_https = 1; port = 443; p += 8; }
    else if (strncasecmp(p, "http://", 7) == 0) { is_https = 0; port = 80; p += 7; }
    else {
        if (err_out) snprintf(err_out, err_sz, "Endpoint must start with http:// or https://");
        return -1;
    }

    const char *sl = strchr(p, '/');
    char host_hdr[220], host[192], path[256];
    size_t hlen = sl ? (size_t)(sl - p) : strlen(p);
    if (hlen == 0 || hlen >= sizeof(host)) {
        if (err_out) snprintf(err_out, err_sz, "Invalid endpoint hostname");
        return -1;
    }
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    snprintf(host_hdr, sizeof(host_hdr), "%s", host);
    char *col = strchr(host, ':');
    if (col) { *col = '\0'; port = atoi(col + 1); }
    snprintf(path, sizeof(path), "%s", sl ? sl : "/");

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
        if (err_out) snprintf(err_out, err_sz, "DNS lookup failed for %.120s", host);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {20, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (err_out) snprintf(err_out, err_sz, "TCP connection failed to %.120s:%d", host, port);
        return -1;
    }

    char auth[512] = "";
    if (c->provider == AI_PROVIDER_ANTHROPIC) {
        snprintf(auth, sizeof(auth),
                 "x-api-key: %s\r\nanthropic-version: 2023-06-01\r\n",
                 c->api_key);
    } else if (c->api_key[0]) {
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", c->api_key);
    }

    size_t req_cap = strlen(body) + 1280;
    char *req = (char *)malloc(req_cap);
    if (!req) { close(fd); return -1; }
    int rlen = snprintf(req, req_cap,
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: Ashwire/1.0\r\n"
        "Accept: application/json\r\n"
        "Accept-Encoding: identity\r\n"
        "Content-Type: application/json\r\n"
        "%s"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n%s",
        path, host_hdr, auth, strlen(body), body);

    size_t got = 0;
    if (is_https) {
#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            free(req); close(fd);
            if (err_out) snprintf(err_out, err_sz, "OpenSSL SSL_CTX_new failed");
            return -1;
        }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL *ssl = SSL_new(ctx);
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) {
            if (err_out) snprintf(err_out, err_sz, "TLS handshake failed with %.120s", host);
            SSL_free(ssl); SSL_CTX_free(ctx); free(req); close(fd);
            return -1;
        }
        int sent = 0;
        while (sent < rlen) {
            int w = SSL_write(ssl, req + sent, rlen - sent);
            if (w <= 0) break;
            sent += w;
        }
        if (sent == rlen) {
            int n;
            while (got + 1 < resp_sz &&
                   (n = SSL_read(ssl, resp_out + got, (int)(resp_sz - 1 - got))) > 0)
                got += (size_t)n;
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
#else
        free(req); close(fd);
        if (err_out) snprintf(err_out, err_sz, "HTTPS requires OpenSSL support");
        return -1;
#endif
    } else {
        ssize_t sent = 0;
        while (sent < rlen) {
            ssize_t w = send(fd, req + sent, (size_t)(rlen - sent), 0);
            if (w <= 0) break;
            sent += w;
        }
        if (sent == rlen) {
            ssize_t n;
            while (got + 1 < resp_sz &&
                   (n = recv(fd, resp_out + got, resp_sz - 1 - got, 0)) > 0)
                got += (size_t)n;
        }
    }
    free(req);
    close(fd);
    resp_out[got] = '\0';
    if (got == 0) {
        if (err_out) snprintf(err_out, err_sz, "Empty response / timeout from %.120s:%d", host, port);
        return -1;
    }

    int code = 0;
    if (sscanf(resp_out, "HTTP/%*d.%*d %d", &code) == 1 && http_code_out)
        *http_code_out = code;
    return 0;
}

static int ai_run_request(const AiConfig *cfg, const char *prompt_text, int max_tokens,
                          char *out, size_t out_sz) {
    char eprompt[4096], body[4608];
    ai_json_esc(prompt_text, eprompt, sizeof(eprompt));

    if (cfg->provider == AI_PROVIDER_OLLAMA) {
        const char *m = cfg->model[0] ? cfg->model : "llama3.2";
        if (strstr(cfg->endpoint, "/api/chat")) {
            snprintf(body, sizeof(body),
                "{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}],\"stream\":false}",
                m, eprompt);
        } else {
            snprintf(body, sizeof(body),
                "{\"model\":\"%s\",\"prompt\":\"%s\",\"stream\":false}",
                m, eprompt);
        }
    } else if (cfg->provider == AI_PROVIDER_ANTHROPIC) {
        const char *m = cfg->model[0] ? cfg->model : "claude-sonnet-4-20250514";
        snprintf(body, sizeof(body),
            "{\"model\":\"%s\",\"max_tokens\":%d,\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}]}",
            m, max_tokens, eprompt);
    } else {
        const char *m = cfg->model[0] ? cfg->model : "gpt-4o-mini";
        snprintf(body, sizeof(body),
            "{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}],\"max_tokens\":%d}",
            m, eprompt, max_tokens);
    }

    char *resp = (char *)calloc(1, 65536);
    if (!resp) return -1;
    int http_code = 0;
    char net_err[192] = "";
    int rc = ai_http_post(cfg, body, resp, 65536, &http_code, net_err, sizeof(net_err));
    if (rc != 0) {
        free(resp);
        snprintf(out, out_sz, "Connection error: %s",
                 net_err[0] ? net_err : cfg->endpoint);
        return -1;
    }

    char *hdr_end = strstr(resp, "\r\n\r\n");
    int is_chunked = 0;
    if (hdr_end) {
        *hdr_end = '\0';
        if (strcasestr(resp, "Transfer-Encoding: chunked") ||
            strcasestr(resp, "transfer-encoding:chunked")) {
            is_chunked = 1;
        }
        char *jbody = hdr_end + 4;
        if (is_chunked) dechunk_body(jbody);

        if (http_code >= 200 && http_code < 300) {
            int parsed = -1;
            if (cfg->provider == AI_PROVIDER_OLLAMA) {
                parsed = extract_json_str(jbody, "response", out, out_sz);
                if (parsed != 0) parsed = extract_json_str(jbody, "content", out, out_sz);
            } else if (cfg->provider == AI_PROVIDER_ANTHROPIC) {
                const char *blk = strstr(jbody, "\"content\"");
                parsed = extract_json_str(blk ? blk : jbody, "text", out, out_sz);
            } else {
                const char *ch = strstr(jbody, "\"choices\"");
                const char *msg = ch ? strstr(ch, "\"message\"") : NULL;
                parsed = extract_json_str(msg ? msg : (ch ? ch : jbody), "content", out, out_sz);
                if (parsed != 0) parsed = extract_json_str(jbody, "text", out, out_sz);
            }
            free(resp);
            if (parsed == 0) return 0;
            snprintf(out, out_sz, "HTTP %d received, but could not parse AI reply JSON.", http_code);
            return -1;
        } else {
            char api_msg[256] = "";
            if (extract_json_str(jbody, "message", api_msg, sizeof(api_msg)) != 0)
                extract_json_str(jbody, "error", api_msg, sizeof(api_msg));
            free(resp);
            if (api_msg[0])
                snprintf(out, out_sz, "HTTP %d: %s", http_code, api_msg);
            else
                snprintf(out, out_sz, "HTTP %d from %s (check API key, model & endpoint)",
                         http_code, cfg->endpoint);
            return -1;
        }
    }

    free(resp);
    snprintf(out, out_sz, "Malformed HTTP response from %s", cfg->endpoint);
    return -1;
}

int ai_analyst_test(const AiConfig *cfg, char *out, size_t out_sz) {
    if (!cfg || !out || out_sz == 0) return -1;
    out[0] = '\0';
    if (!cfg->endpoint[0]) {
        snprintf(out, out_sz, "Endpoint URL is empty.");
        return -1;
    }
    if (cfg->provider != AI_PROVIDER_OLLAMA && !cfg->api_key[0] &&
        !strstr(cfg->endpoint, "localhost") && !strstr(cfg->endpoint, "127.0.0.1")) {
        snprintf(out, out_sz, "API Key is required for remote endpoints.");
        return -1;
    }
    char reply[256] = "";
    int rc = ai_run_request(cfg, "Reply with exactly: OK", 24, reply, sizeof(reply));
    if (rc == 0) {
        for (char *q = reply; *q; q++) if (*q == '\n' || *q == '\r') *q = ' ';
        snprintf(out, out_sz, "Connected (%s): %.80s",
                 cfg->model[0] ? cfg->model : "model", reply);
        return 0;
    }
    snprintf(out, out_sz, "%s", reply);
    return -1;
}

int ai_analyst_analyze(const char *context_text, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    AiConfig cfg;
    ai_analyst_get_config(&cfg);
    if (!cfg.enabled) {
        snprintf(out, out_sz, "AI Security Analyst is disabled. Enable it in CFG -> AI ANALYST.");
        return -1;
    }

    char prompt[2048];
    snprintf(prompt, sizeof(prompt),
        "You are a concise SOC analyst. Analyze this Ashwire telemetry and respond in 3 short sections:\n"
        "1) Risk Summary (3 bullets)\n2) Likely Attack Scenario (with MITRE ATT&CK ID)\n"
        "3) Concrete Linux Remediation Commands\n\nTelemetry:\n%.1400s",
        context_text ? context_text : "");

    return ai_run_request(&cfg, prompt, 512, out, out_sz);
}

int ai_analyst_nl_to_filter(const char *query, char *filter_out, size_t out_sz) {
    if (!query || !filter_out || out_sz == 0) return -1;
    filter_out[0] = '\0';

    /* Deterministic local NL -> SIPHON display filter translator (works 100% offline too!) */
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

    char clauses[256] = "";
    const char *protos[] = {"dns", "http", "tls", "smb2", "kerberos", "mqtt", "modbus", "arp", "icmp", "quic", "ssh"};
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

    if (ip[0] && pcnt > 0)
        snprintf(filter_out, out_sz, "ip.addr == %s and (%s)", ip, clauses);
    else if (ip[0])
        snprintf(filter_out, out_sz, "ip.addr == %s", ip);
    else if (pcnt > 0)
        snprintf(filter_out, out_sz, "%s", clauses);
    else
        snprintf(filter_out, out_sz, "%s", query);
    return 0;
}
