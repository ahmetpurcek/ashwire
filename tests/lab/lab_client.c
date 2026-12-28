#include "lab_client.h"

#include <arpa/inet.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct { int fd; SSL_CTX *ctx; SSL *ssl; } Tls;

static void tls_close(Tls *t) {
    if (t->ssl) { SSL_shutdown(t->ssl); SSL_free(t->ssl); }
    if (t->ctx) SSL_CTX_free(t->ctx);
    if (t->fd >= 0) close(t->fd);
    t->fd = -1; t->ssl = NULL; t->ctx = NULL;
}

static int tls_open(Tls *t, int port) {
    memset(t, 0, sizeof(*t));
    t->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct timeval tv = {10, 0};
    setsockopt(t->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(t->fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        (t->ctx = SSL_CTX_new(TLS_client_method())) && (t->ssl = SSL_new(t->ctx)) &&
        SSL_set_fd(t->ssl, t->fd) == 1 && SSL_connect(t->ssl) == 1)
        return 0;
    tls_close(t);
    return -1;
}

/* ---- HTTPS ---- */

int lab_api(LabApi *a, const char *method, const char *path, const char *json) {
    Tls t;
    a->status = -1;
    a->body[0] = '\0';
    if (tls_open(&t, a->port) != 0) return -1;
    char req[8192];
    int n = snprintf(req, sizeof(req),
        "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n"
        "Cookie: ashwire_sid=%s\r\nX-Ashwire-CSRF: %s\r\n"
        "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
        method, path, a->port, a->sid, a->csrf, json ? strlen(json) : 0, json ? json : "");
    SSL_write(t.ssl, req, n);
    static char raw[sizeof(a->body) + 8192];
    size_t got = 0;
    int r;
    while (got + 1 < sizeof(raw) &&
           (r = SSL_read(t.ssl, raw + got, (int)(sizeof(raw) - 1 - got))) > 0)
        got += (size_t)r;
    raw[got] = '\0';
    tls_close(&t);
    sscanf(raw, "HTTP/%*s %d", &a->status);
    const char *sc = strstr(raw, "Set-Cookie: ashwire_sid=");
    if (sc) sscanf(sc + 24, "%159[^;\r\n]", a->sid);
    const char *b = strstr(raw, "\r\n\r\n");
    if (b) snprintf(a->body, sizeof(a->body), "%s", b + 4);
    return a->status;
}

int lab_api_signin(LabApi *a) {
    /* The password exists only inside the throwaway data directory. */
    static const char *cred = "{\"username\":\"admin\",\"password\":\"Lab-Only#2026\"}";
    if (lab_api(a, "GET", "/api/setup/status", NULL) != 200) return -1;
    int fresh = strstr(a->body, "\"admin_configured\":false") != NULL;
    if (lab_api(a, "POST", fresh ? "/api/setup/init" : "/api/auth/login", cred) != 200) return -1;
    const char *c = strstr(a->body, "\"csrf_token\":\"");
    if (!c) return -1;
    sscanf(c + 14, "%95[^\"]", a->csrf);
    return 0;
}

/* ---- agent ---- */

struct LabAgent { Tls t; };

static int read_line(SSL *s, char *out, int sz) {
    int n = 0;
    while (n + 1 < sz && SSL_read(s, out + n, 1) == 1 && out[n] != '\n') n++;
    out[n] = '\0';
    return n;
}

LabAgent *lab_agent_connect(int port, const char *token, const LabAgentId *id) {
    LabAgent *a = (LabAgent *)calloc(1, sizeof(*a));
    char line[1024], nonce[128] = "";
    if (tls_open(&a->t, port) != 0) { free(a); return NULL; }
    read_line(a->t.ssl, line, sizeof(line));
    const char *np = strstr(line, "\"nonce\":\"");
    if (np) sscanf(np + 9, "%127[^\"]", nonce);
    unsigned char mac[32];
    unsigned ml = 0;
    HMAC(EVP_sha256(), token, (int)strlen(token), (const unsigned char *)nonce, strlen(nonce), mac, &ml);
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", mac[i]);
    snprintf(line, sizeof(line),
             "{\"type\":\"auth\",\"hmac\":\"%s\",\"host\":\"%s\",\"os\":\"%s\",\"ip\":\"%s\",\"mac\":\"%s\",\"mode\":\"proc\"}",
             hex, id->host, id->os, id->ip, id->mac);
    lab_agent_send(a, line);
    read_line(a->t.ssl, line, sizeof(line));
    if (!strstr(line, "auth_ok")) { lab_agent_close(a); return NULL; }
    return a;
}

int lab_agent_send(LabAgent *a, const char *json) {
    int n = (int)strlen(json);
    return SSL_write(a->t.ssl, json, n) == n && SSL_write(a->t.ssl, "\n", 1) == 1 ? 0 : -1;
}

void lab_agent_close(LabAgent *a) {
    if (!a) return;
    tls_close(&a->t);
    free(a);
}
