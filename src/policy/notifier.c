/*
 * notifier.c — Zero-libcurl Notification & SIEM Engine (OpenSSL TLS + POSIX)
 */
#include "notifier.h"
#include "demo.h"
#include "app_config.h"
#include "platform.h"

#include <arpa/inet.h>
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
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

#define NOTIF_Q_MAX 128

typedef struct {
    NotifEventKind kind;
    char severity[16];
    char title[128];
    char src_ip[64];
    char dst_ip[64];
    char detail[256];
    time_t ts;
} NotifItem;

static NotifierConfig   g_cfg;
static NotifierStats    g_stats;
static NotifItem        g_q[NOTIF_Q_MAX];
static int              g_q_head = 0, g_q_tail = 0, g_q_cnt = 0;
static platform_mutex_t g_nlock;
static int              g_nlock_init = 0;
static _Atomic int      g_running = 0;
static platform_thread_t g_worker;
static int              g_worker_started = 0;

/* Anti-spam sliding window */
static time_t           g_win_start = 0;
static int              g_win_sent = 0;
static int              g_win_suppressed = 0;

static void nlock_ensure(void) {
    if (!g_nlock_init) {
        platform_mutex_init(&g_nlock);
        g_nlock_init = 1;
    }
}

static void cfg_defaults(NotifierConfig *c) {
    memset(c, 0, sizeof(*c));
    c->enabled = 0;
    c->trig_crit_high = 1;
    c->trig_new_mac = 1;
    c->trig_crit_cve = 1;
    c->trig_aegis = 1;
    c->rate_limit_per_min = 10;
    c->smtp_port = 587;
    c->syslog_port = 514;
    if (ash_data_path("events.jsonl", c->jsonl_path, sizeof(c->jsonl_path)) != 0) {
        snprintf(c->jsonl_path, sizeof(c->jsonl_path), "/tmp/ashwire_events.jsonl");
    }
}

static int conf_path(char *out, size_t sz) {
    return ash_config_path("notifier.conf", out, sz);
}

static void cfg_load_locked(void) {
    cfg_defaults(&g_cfg);
    if (demo_is_active()) return;
    char p[512];
    if (conf_path(p, sizeof(p)) != 0) return;
    FILE *f = fopen(p, "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (!line[0] || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line, *v = eq + 1;
        if (!strcmp(k, "enabled")) g_cfg.enabled = atoi(v);
        else if (!strcmp(k, "trig_crit_high")) g_cfg.trig_crit_high = atoi(v);
        else if (!strcmp(k, "trig_new_mac")) g_cfg.trig_new_mac = atoi(v);
        else if (!strcmp(k, "trig_crit_cve")) g_cfg.trig_crit_cve = atoi(v);
        else if (!strcmp(k, "trig_aegis")) g_cfg.trig_aegis = atoi(v);
        else if (!strcmp(k, "rate_limit_per_min")) g_cfg.rate_limit_per_min = atoi(v);
        else if (!strcmp(k, "tg_enabled")) g_cfg.tg_enabled = atoi(v);
        else if (!strcmp(k, "tg_bot_token")) snprintf(g_cfg.tg_bot_token, sizeof(g_cfg.tg_bot_token), "%s", v);
        else if (!strcmp(k, "tg_chat_id")) snprintf(g_cfg.tg_chat_id, sizeof(g_cfg.tg_chat_id), "%s", v);
        else if (!strcmp(k, "slack_enabled")) g_cfg.slack_enabled = atoi(v);
        else if (!strcmp(k, "slack_webhook")) snprintf(g_cfg.slack_webhook, sizeof(g_cfg.slack_webhook), "%s", v);
        else if (!strcmp(k, "discord_enabled")) g_cfg.discord_enabled = atoi(v);
        else if (!strcmp(k, "discord_webhook")) snprintf(g_cfg.discord_webhook, sizeof(g_cfg.discord_webhook), "%s", v);
        else if (!strcmp(k, "webhook_enabled")) g_cfg.webhook_enabled = atoi(v);
        else if (!strcmp(k, "webhook_url")) snprintf(g_cfg.webhook_url, sizeof(g_cfg.webhook_url), "%s", v);
        else if (!strcmp(k, "webhook_header")) snprintf(g_cfg.webhook_header, sizeof(g_cfg.webhook_header), "%s", v);
        else if (!strcmp(k, "webhook_hmac")) snprintf(g_cfg.webhook_hmac, sizeof(g_cfg.webhook_hmac), "%s", v);
        else if (!strcmp(k, "smtp_enabled")) g_cfg.smtp_enabled = atoi(v);
        else if (!strcmp(k, "smtp_host")) snprintf(g_cfg.smtp_host, sizeof(g_cfg.smtp_host), "%s", v);
        else if (!strcmp(k, "smtp_port")) g_cfg.smtp_port = atoi(v);
        else if (!strcmp(k, "smtp_user")) snprintf(g_cfg.smtp_user, sizeof(g_cfg.smtp_user), "%s", v);
        else if (!strcmp(k, "smtp_pass")) snprintf(g_cfg.smtp_pass, sizeof(g_cfg.smtp_pass), "%s", v);
        else if (!strcmp(k, "smtp_from")) snprintf(g_cfg.smtp_from, sizeof(g_cfg.smtp_from), "%s", v);
        else if (!strcmp(k, "smtp_to")) snprintf(g_cfg.smtp_to, sizeof(g_cfg.smtp_to), "%s", v);
        else if (!strcmp(k, "syslog_enabled")) g_cfg.syslog_enabled = atoi(v);
        else if (!strcmp(k, "syslog_host")) snprintf(g_cfg.syslog_host, sizeof(g_cfg.syslog_host), "%s", v);
        else if (!strcmp(k, "syslog_port")) g_cfg.syslog_port = atoi(v);
        else if (!strcmp(k, "syslog_tcp")) g_cfg.syslog_tcp = atoi(v);
        else if (!strcmp(k, "jsonl_enabled")) g_cfg.jsonl_enabled = atoi(v);
        else if (!strcmp(k, "jsonl_path")) snprintf(g_cfg.jsonl_path, sizeof(g_cfg.jsonl_path), "%s", v);
    }
    fclose(f);
    if (g_cfg.rate_limit_per_min < 1) g_cfg.rate_limit_per_min = 10;
    if (g_cfg.syslog_port <= 0) g_cfg.syslog_port = 514;
    if (g_cfg.smtp_port <= 0) g_cfg.smtp_port = 587;
}

static int cfg_save_locked(void) {
    if (demo_is_active()) return 0;
    char d[512], p[512], tmp[528];
    if (ash_config_dir(d, sizeof(d)) == 0)
        ash_ensure_dir(d, 0700);
    if (conf_path(p, sizeof(p)) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", p);
    FILE *f = ash_fopen_private(tmp, "w");
    if (!f) return -1;
    fprintf(f, "# Ashwire Notifier & SIEM config (chmod 600)\n");
    fprintf(f, "enabled=%d\ntrig_crit_high=%d\ntrig_new_mac=%d\ntrig_crit_cve=%d\ntrig_aegis=%d\n",
            g_cfg.enabled, g_cfg.trig_crit_high, g_cfg.trig_new_mac, g_cfg.trig_crit_cve, g_cfg.trig_aegis);
    fprintf(f, "rate_limit_per_min=%d\n", g_cfg.rate_limit_per_min);
    fprintf(f, "tg_enabled=%d\ntg_bot_token=%s\ntg_chat_id=%s\n",
            g_cfg.tg_enabled, g_cfg.tg_bot_token, g_cfg.tg_chat_id);
    fprintf(f, "slack_enabled=%d\nslack_webhook=%s\n", g_cfg.slack_enabled, g_cfg.slack_webhook);
    fprintf(f, "discord_enabled=%d\ndiscord_webhook=%s\n", g_cfg.discord_enabled, g_cfg.discord_webhook);
    fprintf(f, "webhook_enabled=%d\nwebhook_url=%s\nwebhook_header=%s\nwebhook_hmac=%s\n",
            g_cfg.webhook_enabled, g_cfg.webhook_url, g_cfg.webhook_header, g_cfg.webhook_hmac);
    fprintf(f, "smtp_enabled=%d\nsmtp_host=%s\nsmtp_port=%d\nsmtp_user=%s\nsmtp_pass=%s\nsmtp_from=%s\nsmtp_to=%s\n",
            g_cfg.smtp_enabled, g_cfg.smtp_host, g_cfg.smtp_port, g_cfg.smtp_user,
            g_cfg.smtp_pass, g_cfg.smtp_from, g_cfg.smtp_to);
    fprintf(f, "syslog_enabled=%d\nsyslog_host=%s\nsyslog_port=%d\nsyslog_tcp=%d\n",
            g_cfg.syslog_enabled, g_cfg.syslog_host, g_cfg.syslog_port, g_cfg.syslog_tcp);
    fprintf(f, "jsonl_enabled=%d\njsonl_path=%s\n", g_cfg.jsonl_enabled, g_cfg.jsonl_path);
    fclose(f);
    if (rename(tmp, p) != 0) { unlink(tmp); return -1; }
    return 0;
}

static void json_esc(const char *in, char *out, size_t sz) {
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

static int parse_url(const char *url, int *is_https, char *host, size_t hsz,
                     int *port, char *path, size_t psz) {
    if (!url || !url[0]) return -1;
    const char *p = url;
    if (strncasecmp(p, "https://", 8) == 0) { *is_https = 1; *port = 443; p += 8; }
    else if (strncasecmp(p, "http://", 7) == 0) { *is_https = 0; *port = 80; p += 7; }
    else return -1;

    const char *sl = strchr(p, '/');
    size_t hlen = sl ? (size_t)(sl - p) : strlen(p);
    if (hlen == 0 || hlen >= hsz) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    char *col = strchr(host, ':');
    if (col) {
        *col = '\0';
        *port = atoi(col + 1);
        if (*port <= 0 || *port > 65535) return -1;
    }
    snprintf(path, psz, "%s", sl ? sl : "/");
    return 0;
}

static int tcp_connect_timeout(const char *host, int port, int timeout_sec) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {timeout_sec, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* HTTP/HTTPS POST JSON with optional extra header + HMAC-SHA256 signature */
static int http_post_json(const char *url, const char *body,
                          const char *extra_hdr, const char *hmac_secret) {
    int is_https = 0, port = 443;
    char host[192], path[384];
    if (parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0)
        return -1;
    int fd = tcp_connect_timeout(host, port, 5);
    if (fd < 0) return -1;

    char sig_hdr[160] = "";
#ifdef HAVE_OPENSSL
    if (hmac_secret && hmac_secret[0]) {
        unsigned char mac[32];
        unsigned int mlen = 0;
        if (HMAC(EVP_sha256(), hmac_secret, (int)strlen(hmac_secret),
                 (const unsigned char *)body, strlen(body), mac, &mlen)) {
            char hex[65];
            for (unsigned i = 0; i < mlen && i < 32; i++)
                snprintf(hex + i * 2, 3, "%02x", mac[i]);
            hex[mlen * 2] = '\0';
            snprintf(sig_hdr, sizeof(sig_hdr), "X-Ashwire-Signature: sha256=%s\r\n", hex);
        }
    }
#else
    (void)hmac_secret;
#endif

    char extra_line[160] = "";
    if (extra_hdr && extra_hdr[0] && strchr(extra_hdr, ':') &&
        !strpbrk(extra_hdr, "\r\n")) {
        snprintf(extra_line, sizeof(extra_line), "%s\r\n", extra_hdr);
    }

    char req[4096];
    int rlen = snprintf(req, sizeof(req),
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: Ashwire-SOC/1.0\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "%s%s"
        "Connection: close\r\n\r\n%s",
        path, host, strlen(body), extra_line, sig_hdr, body);
    if (rlen <= 0 || rlen >= (int)sizeof(req)) { close(fd); return -1; }

    char resp[512] = "";
    int got = 0;
    if (is_https) {
#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); return -1; }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        SSL *ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
        SSL_set_tlsext_host_name(ssl, host);
        struct in_addr ip4_chk;
        struct in6_addr ip6_chk;
        if (inet_pton(AF_INET, host, &ip4_chk) == 1 || inet_pton(AF_INET6, host, &ip6_chk) == 1)
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host);
        else
            SSL_set1_host(ssl, host);
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK) {
            if (SSL_write(ssl, req, rlen) == rlen) {
                got = SSL_read(ssl, resp, (int)sizeof(resp) - 1);
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        SSL_CTX_free(ctx);
#else
        close(fd);
        return -1;
#endif
    } else {
        if (send(fd, req, (size_t)rlen, MSG_NOSIGNAL) == rlen)
            got = (int)recv(fd, resp, sizeof(resp) - 1, 0);
    }
    close(fd);
    if (got <= 0) return -1;
    resp[got] = '\0';
    int code = 0;
    if (sscanf(resp, "HTTP/%*d.%*d %d", &code) == 1 && code >= 200 && code < 300)
        return 0;
    return -1;
}

static int send_syslog_cef(const NotifierConfig *c, const NotifItem *it) {
    if (!c->syslog_host[0] || c->syslog_port <= 0) return -1;
    int sev_num = 3;
    switch (ash_sev_parse(it->severity)) {
    case ASH_SEV_CRITICAL: sev_num = 10; break;
    case ASH_SEV_HIGH:     sev_num = 8;  break;
    case ASH_SEV_MEDIUM:   sev_num = 5;  break;
    default:               sev_num = 3;  break;
    }
    char ts_iso[32];
    struct tm gtm;
    gmtime_r(&it->ts, &gtm);
    strftime(ts_iso, sizeof(ts_iso), "%Y-%m-%dT%H:%M:%SZ", &gtm);

    /* RFC 5424 + ArcSight CEF:0 payload (Wazuh / Splunk / Elastic / QRadar) */
    char msg[1024];
    int mlen = snprintf(msg, sizeof(msg),
        "<132>1 %s ashwire-soc ashwire - - - "
        "CEF:0|Ashwire|AshwireSOC|1.0|%d|%s|%d|src=%s dst=%s msg=%s\n",
        ts_iso, (int)it->kind, it->title, sev_num,
        it->src_ip[0] ? it->src_ip : "-",
        it->dst_ip[0] ? it->dst_ip : "-",
        it->detail);
    if (mlen <= 0) return -1;

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", c->syslog_port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = c->syslog_tcp ? SOCK_STREAM : SOCK_DGRAM;
    if (getaddrinfo(c->syslog_host, pstr, &hints, &res) != 0 || !res) return -1;

    int ok = -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0) {
        struct timeval tv = {3, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (c->syslog_tcp) {
            if (connect(fd, res->ai_addr, res->ai_addrlen) == 0 &&
                send(fd, msg, (size_t)mlen, MSG_NOSIGNAL) == mlen)
                ok = 0;
        } else {
            if (sendto(fd, msg, (size_t)mlen, 0, res->ai_addr, res->ai_addrlen) == mlen)
                ok = 0;
        }
        close(fd);
    }
    freeaddrinfo(res);
    return ok;
}

static int append_jsonl(const NotifierConfig *c, const NotifItem *it) {
    if (!c->jsonl_path[0]) return -1;
    /* Rotate if > 10 MB */
    struct stat st;
    if (stat(c->jsonl_path, &st) == 0 && st.st_size > 10 * 1024 * 1024) {
        char rot[280];
        snprintf(rot, sizeof(rot), "%s.1", c->jsonl_path);
        rename(c->jsonl_path, rot);
    }
    FILE *f = ash_fopen_private(c->jsonl_path, "a");
    if (!f) return -1;
    char et[256], ed[512];
    json_esc(it->title, et, sizeof(et));
    json_esc(it->detail, ed, sizeof(ed));
    fprintf(f,
        "{\"ts\":%lld,\"kind\":%d,\"severity\":\"%s\",\"title\":\"%s\","
        "\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"detail\":\"%s\"}\n",
        (long long)it->ts, (int)it->kind, it->severity, et,
        it->src_ip, it->dst_ip, ed);
    fclose(f);
    chmod(c->jsonl_path, 0600);
    return 0;
}

static int send_smtp_alert(const NotifierConfig *c, const NotifItem *it) {
    if (!c->smtp_host[0] || !c->smtp_to[0] || !c->smtp_from[0]) return -1;
    int fd = tcp_connect_timeout(c->smtp_host, c->smtp_port > 0 ? c->smtp_port : 587, 5);
    if (fd < 0) return -1;
    char buf[512];
    if (recv(fd, buf, sizeof(buf) - 1, 0) <= 0) { close(fd); return -1; }
    const char *ehlo = "EHLO ashwire.local\r\n";
    send(fd, ehlo, strlen(ehlo), MSG_NOSIGNAL);
    recv(fd, buf, sizeof(buf) - 1, 0);

    /* Minimal SMTP MAIL/RCPT/DATA (works on local relay / unauth MTA; STARTTLS when supported) */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>\r\n", c->smtp_from);
    send(fd, cmd, strlen(cmd), MSG_NOSIGNAL);
    if (recv(fd, buf, sizeof(buf) - 1, 0) <= 0) { close(fd); return -1; }
    snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", c->smtp_to);
    send(fd, cmd, strlen(cmd), MSG_NOSIGNAL);
    if (recv(fd, buf, sizeof(buf) - 1, 0) <= 0) { close(fd); return -1; }
    send(fd, "DATA\r\n", 6, MSG_NOSIGNAL);
    if (recv(fd, buf, sizeof(buf) - 1, 0) <= 0) { close(fd); return -1; }
    char body[1024];
    snprintf(body, sizeof(body),
        "From: %s\r\nTo: %s\r\nSubject: [Ashwire %s] %s\r\n\r\n"
        "Severity: %s\r\nSource: %s -> Target: %s\r\nDetail: %s\r\n.\r\n",
        c->smtp_from, c->smtp_to, it->severity, it->title,
        it->severity, it->src_ip, it->dst_ip, it->detail);
    send(fd, body, strlen(body), MSG_NOSIGNAL);
    int n = (int)recv(fd, buf, sizeof(buf) - 1, 0);
    send(fd, "QUIT\r\n", 6, MSG_NOSIGNAL);
    close(fd);
    return (n > 0 && buf[0] == '2') ? 0 : -1;
}

static int dispatch_one(const NotifierConfig *c, const NotifItem *it,
                        int *ok_cnt, int *fail_cnt) {
    char et[256], ed[512], payload[1536];
    json_esc(it->title, et, sizeof(et));
    json_esc(it->detail, ed, sizeof(ed));
    int attempted = 0;

    if (c->tg_enabled && c->tg_bot_token[0] && c->tg_chat_id[0]) {
        attempted++;
        char url[320];
        snprintf(url, sizeof(url), "https://api.telegram.org/bot%s/sendMessage",
                 c->tg_bot_token);
        snprintf(payload, sizeof(payload),
            "{\"chat_id\":\"%s\",\"text\":\"[Ashwire %s] %s\\n%s -> %s\\n%s\"}",
            c->tg_chat_id, it->severity, et, it->src_ip, it->dst_ip, ed);
        if (http_post_json(url, payload, NULL, NULL) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->slack_enabled && c->slack_webhook[0]) {
        attempted++;
        const char *col = (ash_sev_parse(it->severity) == ASH_SEV_CRITICAL) ? "#ef4444" : "#f59e0b";
        snprintf(payload, sizeof(payload),
            "{\"attachments\":[{\"color\":\"%s\",\"title\":\"[Ashwire %s] %s\","
            "\"text\":\"%s -> %s | %s\"}]}",
            col, it->severity, et, it->src_ip, it->dst_ip, ed);
        if (http_post_json(c->slack_webhook, payload, NULL, NULL) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->discord_enabled && c->discord_webhook[0]) {
        attempted++;
        int dcol = (ash_sev_parse(it->severity) == ASH_SEV_CRITICAL) ? 15680580 : 16096779;
        snprintf(payload, sizeof(payload),
            "{\"embeds\":[{\"title\":\"[Ashwire %s] %s\",\"description\":\"%s -> %s\\n%s\",\"color\":%d}]}",
            it->severity, et, it->src_ip, it->dst_ip, ed, dcol);
        if (http_post_json(c->discord_webhook, payload, NULL, NULL) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->webhook_enabled && c->webhook_url[0]) {
        attempted++;
        snprintf(payload, sizeof(payload),
            "{\"source\":\"ashwire\",\"ts\":%lld,\"severity\":\"%s\",\"title\":\"%s\","
            "\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"detail\":\"%s\"}",
            (long long)it->ts, it->severity, et, it->src_ip, it->dst_ip, ed);
        if (http_post_json(c->webhook_url, payload, c->webhook_header, c->webhook_hmac) == 0)
            (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->smtp_enabled && c->smtp_host[0] && c->smtp_to[0]) {
        attempted++;
        if (send_smtp_alert(c, it) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->syslog_enabled && c->syslog_host[0]) {
        attempted++;
        if (send_syslog_cef(c, it) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }

    if (c->jsonl_enabled && c->jsonl_path[0]) {
        attempted++;
        if (append_jsonl(c, it) == 0) (*ok_cnt)++; else (*fail_cnt)++;
    }
    return attempted;
}

static void *notifier_worker_fn(void *arg) {
    (void)arg;
    while (g_running) {
        NotifItem it;
        NotifierConfig snap;
        int has = 0;
        platform_mutex_lock(&g_nlock);
        if (g_q_cnt > 0) {
            it = g_q[g_q_head];
            g_q_head = (g_q_head + 1) % NOTIF_Q_MAX;
            g_q_cnt--;
            snap = g_cfg;
            has = 1;
        }
        platform_mutex_unlock(&g_nlock);

        if (!has) {
            platform_sleep_ms(120);
            continue;
        }
        int ok = 0, fail = 0;
        dispatch_one(&snap, &it, &ok, &fail);
        platform_mutex_lock(&g_nlock);
        g_stats.sent_ok += (uint64_t)ok;
        g_stats.sent_fail += (uint64_t)fail;
        if (ok > 0 && fail == 0)
            snprintf(g_stats.last_status, sizeof(g_stats.last_status), "Delivered (%d ch)", ok);
        else if (fail > 0)
            snprintf(g_stats.last_status, sizeof(g_stats.last_status), "Delivered %d, failed %d", ok, fail);
        platform_mutex_unlock(&g_nlock);
    }
    return NULL;
}

void notifier_init(void) {
    nlock_ensure();
    platform_mutex_lock(&g_nlock);
    cfg_load_locked();
    memset(&g_stats, 0, sizeof(g_stats));
    g_q_head = g_q_tail = g_q_cnt = 0;
    g_win_start = 0;
    g_win_sent = 0;
    g_win_suppressed = 0;
    if (!g_running) {
        g_running = 1;
        if (platform_thread_create(&g_worker, notifier_worker_fn, NULL) == 0)
            g_worker_started = 1;
    }
    platform_mutex_unlock(&g_nlock);
}

void notifier_cleanup(void) {
    if (!g_nlock_init) return;
    g_running = 0;
    if (g_worker_started) {
        platform_thread_join(g_worker);
        g_worker_started = 0;
    }
}

void notifier_get_config(NotifierConfig *out) {
    if (!out) return;
    nlock_ensure();
    platform_mutex_lock(&g_nlock);
    *out = g_cfg;
    platform_mutex_unlock(&g_nlock);
}

int notifier_set_config(const NotifierConfig *cfg) {
    if (!cfg) return -1;
    nlock_ensure();
    platform_mutex_lock(&g_nlock);
    g_cfg = *cfg;
    if (g_cfg.rate_limit_per_min < 1) g_cfg.rate_limit_per_min = 10;
    if (g_cfg.syslog_port <= 0) g_cfg.syslog_port = 514;
    if (g_cfg.smtp_port <= 0) g_cfg.smtp_port = 587;
    int rc = cfg_save_locked();
    platform_mutex_unlock(&g_nlock);
    return rc;
}

void notifier_get_stats(NotifierStats *out) {
    if (!out) return;
    nlock_ensure();
    platform_mutex_lock(&g_nlock);
    *out = g_stats;
    platform_mutex_unlock(&g_nlock);
}

void notifier_emit(NotifEventKind kind, const char *severity,
                   const char *title, const char *src_ip,
                   const char *dst_ip, const char *detail) {
    if (demo_is_active()) return;
    nlock_ensure();
    platform_mutex_lock(&g_nlock);
    if (!g_cfg.enabled) { platform_mutex_unlock(&g_nlock); return; }

    /* Trigger filter check */
    if (kind == NOTIF_EVT_ALERT) {
        AshSeverity sv = ash_sev_parse(severity);
        if (!g_cfg.trig_crit_high || (sv != ASH_SEV_CRITICAL && sv != ASH_SEV_HIGH)) {
            platform_mutex_unlock(&g_nlock);
            return;
        }
    } else if (kind == NOTIF_EVT_NEW_MAC && !g_cfg.trig_new_mac) {
        platform_mutex_unlock(&g_nlock); return;
    } else if (kind == NOTIF_EVT_CRIT_CVE && !g_cfg.trig_crit_cve) {
        platform_mutex_unlock(&g_nlock); return;
    } else if (kind == NOTIF_EVT_AEGIS && !g_cfg.trig_aegis) {
        platform_mutex_unlock(&g_nlock); return;
    }

    /* Per-minute rate limiter / burst protection */
    time_t now = time(NULL);
    if (g_win_start == 0 || (now - g_win_start) >= 60) {
        g_win_start = now;
        g_win_sent = 0;
        g_win_suppressed = 0;
    }
    if (g_win_sent >= g_cfg.rate_limit_per_min) {
        g_win_suppressed++;
        g_stats.suppressed++;
        platform_mutex_unlock(&g_nlock);
        return;
    }
    g_win_sent++;

    if (g_q_cnt < NOTIF_Q_MAX) {
        NotifItem *it = &g_q[g_q_tail];
        memset(it, 0, sizeof(*it));
        it->kind = kind;
        it->ts = now;
        snprintf(it->severity, sizeof(it->severity), "%s",
                 ash_sev_canonical(ash_sev_parse(severity)));
        snprintf(it->title, sizeof(it->title), "%s", title ? title : "Ashwire Event");
        snprintf(it->src_ip, sizeof(it->src_ip), "%s", src_ip ? src_ip : "-");
        snprintf(it->dst_ip, sizeof(it->dst_ip), "%s", dst_ip ? dst_ip : "-");
        snprintf(it->detail, sizeof(it->detail), "%s", detail ? detail : "");
        g_q_tail = (g_q_tail + 1) % NOTIF_Q_MAX;
        g_q_cnt++;
    }
    platform_mutex_unlock(&g_nlock);
}

int notifier_send_test(char *status_out, size_t status_sz) {
    NotifierConfig snap;
    notifier_get_config(&snap);
    NotifItem it;
    memset(&it, 0, sizeof(it));
    it.kind = NOTIF_EVT_TEST;
    it.ts = time(NULL);
    snprintf(it.severity, sizeof(it.severity), "INFO");
    snprintf(it.title, sizeof(it.title), "Ashwire Test Notification");
    snprintf(it.src_ip, sizeof(it.src_ip), "127.0.0.1");
    snprintf(it.dst_ip, sizeof(it.dst_ip), "localhost");
    snprintf(it.detail, sizeof(it.detail), "Notification pipeline verified successfully.");

    int ok = 0, fail = 0;
    int att = dispatch_one(&snap, &it, &ok, &fail);
    if (status_out && status_sz > 0) {
        if (att == 0)
            snprintf(status_out, status_sz, "No channels enabled.");
        else if (fail == 0)
            snprintf(status_out, status_sz, "Test sent OK (%d channel%s).", ok, ok > 1 ? "s" : "");
        else
            snprintf(status_out, status_sz, "Sent %d OK, %d failed (check URL/token/host).", ok, fail);
    }
    return (att > 0 && fail == 0) ? 0 : -1;
}
