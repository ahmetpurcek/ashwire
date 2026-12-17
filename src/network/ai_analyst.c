/*
 * ai_analyst.c — Opt-In Local Ollama / BYOK Security Analyst & NL Filter Generator
 */
#include "ai_analyst.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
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
                    else if (!strcmp(k, "provider")) g_ai.provider = (AiProvider)atoi(v);
                    else if (!strcmp(k, "endpoint")) snprintf(g_ai.endpoint, sizeof(g_ai.endpoint), "%s", v);
                    else if (!strcmp(k, "model")) snprintf(g_ai.model, sizeof(g_ai.model), "%s", v);
                    else if (!strcmp(k, "api_key")) snprintf(g_ai.api_key, sizeof(g_ai.api_key), "%s", v);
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

/* Extract JSON string field ("response" for Ollama, "content" for OpenAI) */
static int extract_json_str(const char *json, const char *key, char *out, size_t sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return -1;
    p++;
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < sz) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[j++] = '\n';
            else if (*p == 't') out[j++] = ' ';
            else if (*p == 'r') { /* skip */ }
            else out[j++] = *p;
        } else {
            out[j++] = *p;
        }
        p++;
    }
    out[j] = '\0';
    return (j > 0) ? 0 : -1;
}

static int ai_http_post(const AiConfig *c, const char *body, char *resp_out, size_t resp_sz) {
    int is_https = 0, port = 80;
    const char *p = c->endpoint;
    if (strncasecmp(p, "https://", 8) == 0) { is_https = 1; port = 443; p += 8; }
    else if (strncasecmp(p, "http://", 7) == 0) { is_https = 0; port = 80; p += 7; }
    else return -1;

    const char *sl = strchr(p, '/');
    char host[192], path[256];
    size_t hlen = sl ? (size_t)(sl - p) : strlen(p);
    if (hlen == 0 || hlen >= sizeof(host)) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    char *col = strchr(host, ':');
    if (col) { *col = '\0'; port = atoi(col + 1); }
    snprintf(path, sizeof(path), "%s", sl ? sl : "/");

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = {15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);

    char auth[256] = "";
    if (c->api_key[0]) snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", c->api_key);

    char *req = (char *)malloc(strlen(body) + 1024);
    if (!req) { close(fd); return -1; }
    int rlen = snprintf(req, strlen(body) + 1024,
        "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
        "%sContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        path, host, auth, strlen(body), body);

    size_t got = 0;
    if (is_https) {
#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (ctx) {
            SSL_CTX_set_default_verify_paths(ctx);
            SSL *ssl = SSL_new(ctx);
            SSL_set_tlsext_host_name(ssl, host);
            SSL_set_fd(ssl, fd);
            if (SSL_connect(ssl) == 1 && SSL_write(ssl, req, rlen) == rlen) {
                int n;
                while (got + 1 < resp_sz &&
                       (n = SSL_read(ssl, resp_out + got, (int)(resp_sz - 1 - got))) > 0)
                    got += (size_t)n;
                SSL_shutdown(ssl);
            }
            SSL_free(ssl);
            SSL_CTX_free(ctx);
        }
#endif
    } else {
        if (send(fd, req, (size_t)rlen, 0) == rlen) {
            ssize_t n;
            while (got + 1 < resp_sz &&
                   (n = recv(fd, resp_out + got, resp_sz - 1 - got, 0)) > 0)
                got += (size_t)n;
        }
    }
    free(req);
    close(fd);
    resp_out[got] = '\0';
    return got > 0 ? 0 : -1;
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

    char prompt[2048], eprompt[4096], body[4608];
    snprintf(prompt, sizeof(prompt),
        "You are a concise SOC analyst. Analyze this Ashwire telemetry and respond in 3 short sections:\n"
        "1) Risk Summary (3 bullets)\n2) Likely Attack Scenario (with MITRE ATT&CK ID)\n"
        "3) Concrete Linux Remediation Commands\n\nTelemetry:\n%.1400s",
        context_text ? context_text : "");
    ai_json_esc(prompt, eprompt, sizeof(eprompt));

    if (cfg.provider == AI_PROVIDER_OLLAMA) {
        snprintf(body, sizeof(body),
            "{\"model\":\"%s\",\"prompt\":\"%s\",\"stream\":false}",
            cfg.model[0] ? cfg.model : "llama3.2", eprompt);
    } else {
        snprintf(body, sizeof(body),
            "{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}],\"max_tokens\":450}",
            cfg.model[0] ? cfg.model : "gpt-4o-mini", eprompt);
    }

    char *resp = (char *)calloc(1, 32768);
    if (!resp) return -1;
    int rc = ai_http_post(&cfg, body, resp, 32768);
    if (rc == 0) {
        const char *jbody = strstr(resp, "\r\n\r\n");
        jbody = jbody ? jbody + 4 : resp;
        if (extract_json_str(jbody, cfg.provider == AI_PROVIDER_OLLAMA ? "response" : "content",
                             out, out_sz) == 0) {
            free(resp);
            return 0;
        }
    }
    free(resp);
    snprintf(out, out_sz, "Could not reach AI endpoint (%s). Verify Ollama/API key & network.",
             cfg.endpoint);
    return -1;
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
    if (strcasestr(query, "reset") || strcasestr(query, "rst") || strcasestr(query, "failed") ||
        strcasestr(query, "basarisiz")) {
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
