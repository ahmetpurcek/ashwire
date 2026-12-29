/* web_sso.c — see web_sso.h */
#include "web_sso.h"
#include "ai_json.h"
#include "app_config.h"
#include "civetweb.h"
#include "https_client.h"
#include "web_auth.h"
#include "web_internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

#define WAITING_MAX  256
#define WAITING_SEC  600
#define DISCOVER_SEC 600

typedef struct { char issuer[256], client_id[256], secret[256], name[64], base[200]; } SsoConfig;
typedef struct { char issuer[256], authorize[384], token[384]; int post; time_t at; } Provider;
/* one sign-in that has gone to the provider and not come back yet */
typedef struct { char state[65], nonce[65], verifier[65]; time_t at; } Waiting;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static Provider        g_prov;
static Waiting         g_wait[WAITING_MAX];

static int config_load(SsoConfig *c) {
    memset(c, 0, sizeof(*c));
    ash_settings_get("sso_issuer", c->issuer, sizeof(c->issuer));
    ash_settings_get("sso_client_id", c->client_id, sizeof(c->client_id));
    ash_settings_get("sso_client_secret", c->secret, sizeof(c->secret));
    ash_settings_get("sso_name", c->name, sizeof(c->name));
    ash_settings_get("sso_base_url", c->base, sizeof(c->base));
    return c->issuer[0] && c->client_id[0] && c->base[0] ? 0 : -1;
}

void web_sso_button(char *out, size_t sz) {
    SsoConfig c;
    out[0] = '\0';
    if (config_load(&c) == 0) snprintf(out, sz, "%s", c.name[0] ? c.name : "your organisation");
}

static int take_str(const AiJsonVal *o, const char *key, char *out, size_t sz) {
    const char *s = ai_json_obj_str(o, key);
    if (!s || !s[0] || strlen(s) >= sz) return -1;
    snprintf(out, sz, "%s", s);
    return 0;
}

/* The provider describes itself under its own address. */
static int discover(const char *issuer, Provider *p, char *err, size_t err_sz) {
    time_t now = time(NULL);
    pthread_mutex_lock(&g_lock);
    int fresh = strcmp(g_prov.issuer, issuer) == 0 && now - g_prov.at < DISCOVER_SEC && now >= g_prov.at;
    if (fresh) *p = g_prov;
    pthread_mutex_unlock(&g_lock);
    if (fresh) return 0;

    char url[340], *reply = NULL;
    size_t n = strlen(issuer);
    snprintf(url, sizeof(url), "%.*s/.well-known/openid-configuration", (int)(n && issuer[n - 1] == '/' ? n - 1 : n), issuer);
    HttpsRequest rq = { .url = url };
    int st = https_send(&rq, &reply, err, err_sz);
    if (st < 0) return -1;
    AiJsonVal *d = st == 200 ? ai_json_parse(reply) : NULL;
    free(reply);
    memset(p, 0, sizeof(*p));
    p->at = now;
    int rc = -1;
    if (!d) snprintf(err, err_sz, "There is no OpenID provider at this address (HTTP %d)", st);
    else if (take_str(d, "issuer", p->issuer, sizeof(p->issuer)) != 0 || strcmp(p->issuer, issuer) != 0)
        snprintf(err, err_sz, "The provider calls itself %.90s. Use exactly that address", p->issuer[0] ? p->issuer : "something else");
    else if (take_str(d, "authorization_endpoint", p->authorize, sizeof(p->authorize)) != 0 ||
             take_str(d, "token_endpoint", p->token, sizeof(p->token)) != 0 ||
             !https_url_ok(p->authorize) || !https_url_ok(p->token))
        snprintf(err, err_sz, "The provider names no usable https:// addresses");
    else rc = 0;
    const AiJsonVal *how = d ? ai_json_obj_get(d, "token_endpoint_auth_methods_supported") : NULL;
    for (size_t i = 0; i < ai_json_arr_len(how); i++) {
        const char *s = ai_json_as_str(ai_json_arr_get(how, i));
        if (s && strcmp(s, "client_secret_post") == 0) p->post = 1;
    }
    ai_json_free(d);
    if (rc == 0) {
        pthread_mutex_lock(&g_lock);
        g_prov = *p;
        pthread_mutex_unlock(&g_lock);
    }
    return rc;
}

static void put_enc(AiBuf *b, const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') ai_buf_append_char(b, (char)c);
        else ai_buf_appendf(b, "%%%02X", c);
    }
}

static void put_field(AiBuf *b, const char *key, const char *val) {
    ai_buf_appendf(b, "&%s=", key);
    put_enc(b, val);
}

/* ==================== the ID token ==================== */

static char *b64url_decode(const char *s, size_t n) {
#ifdef HAVE_OPENSSL
    if (n == 0 || n > 65536 || n % 4 == 1) return NULL;
    size_t pad = (4 - n % 4) % 4;
    char *in = malloc(n + pad + 1);
    unsigned char *out = malloc(n + 4);
    int len = -1;
    if (in && out) {
        int ok = 1;
        for (size_t i = 0; i < n; i++) {
            if (!isalnum((unsigned char)s[i]) && s[i] != '-' && s[i] != '_') ok = 0;
            in[i] = s[i] == '-' ? '+' : s[i] == '_' ? '/' : s[i];
        }
        memset(in + n, '=', pad);
        len = ok ? EVP_DecodeBlock(out, (unsigned char *)in, (int)(n + pad)) : -1;
        if (len >= 0) out[len - (int)pad] = '\0';
    }
    free(in);
    if (len < 0) { free(out); return NULL; }
    return (char *)out;
#else
    (void)s; (void)n;
    return NULL;
#endif
}

const char *web_sso_check_token(const char *id_token, const char *issuer, const char *client_id,
                                const char *nonce, long long now, char name[64], char sub[256]) {
    /* OpenID Connect Core 3.1.3.7. The token is read from the provider's own TLS
     * connection, which the rules accept in place of checking its signature. */
    name[0] = sub[0] = '\0';
    const char *a = id_token ? strchr(id_token, '.') : NULL, *z = a ? strchr(a + 1, '.') : NULL;
    if (!z) return "no ID token";
    char *json = b64url_decode(a + 1, (size_t)(z - a - 1));
    AiJsonVal *c = json ? ai_json_parse(json) : NULL;
    free(json);
    const char *why = NULL, *s = ai_json_obj_str(c, "iss");
    if (!c || !s || strcmp(s, issuer) != 0) why = "the token is from another provider";
    const AiJsonVal *aud = ai_json_obj_get(c, "aud");
    const char *azp = ai_json_obj_str(c, "azp");
    int mine = 0;
    size_t auds = ai_json_arr_len(aud);
    if ((s = ai_json_as_str(aud))) mine = strcmp(s, client_id) == 0;
    for (size_t i = 0; i < auds; i++) {
        s = ai_json_as_str(ai_json_arr_get(aud, i));
        if (s && strcmp(s, client_id) == 0) mine = 1;
    }
    if (auds > 1 && !azp) mine = 0;
    if (azp && strcmp(azp, client_id) != 0) mine = 0;
    if (!why && !mine) why = "the token is meant for another application";
    if (!why && (long long)ai_json_obj_int(c, "exp", 0) + 60 < now) why = "the token has expired. Check the clock of this machine";
    s = ai_json_obj_str(c, "nonce");
    if (!why && (!s || strcmp(s, nonce) != 0)) why = "the token belongs to another sign-in";
    if (!why && take_str(c, "sub", sub, 256) != 0) why = "the token names nobody";
    if (!why && ai_json_obj_get(c, "email_verified") &&
        !ai_json_obj_bool(c, "email_verified", 0)) {
        const char *t = ai_json_obj_str(c, "email_verified");      /* some send it as text */
        if (!t || strcmp(t, "true") != 0) why = "the provider has not verified the e-mail address";
    }
    if (!why && take_str(c, "email", name, 64) != 0 && take_str(c, "preferred_username", name, 64) != 0)
        why = "the token has no e-mail address";
    ai_json_free(c);
    for (char *p = name; *p; p++) *p = (char)tolower((unsigned char)*p);
    return why;
}

/* ==================== to the provider and back ==================== */

/* A page of our own that moves on by itself. A redirect would still count as coming
 * from the provider's site, and the browser would hold the session cookie back. */
static int leave(struct mg_connection *conn, const char *cookie, const char *to) {
    char page[360];
    int n = snprintf(page, sizeof(page),
                     "<!doctype html><meta charset=\"utf-8\"><title>Ashwire</title>"
                     "<meta http-equiv=\"refresh\" content=\"0;url=%s\"><a href=\"%s\">Continue to Ashwire</a>", to, to);
    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: text/html; charset=utf-8\r\n"
              "Set-Cookie: ashwire_sso=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth/sso; Max-Age=0\r\n"
              "%s"
              "Content-Length: %d\r\n"
              WEB_SEC_HEADERS
              "\r\n%s", cookie, n, page);
    return 200;
}

static int sso_start(struct mg_connection *conn) {
    SsoConfig c;
    Provider p;
    Waiting w;
    char err[200] = "", pkce[48] = "", scrap[65], back[280];
    if (config_load(&c) != 0) return leave(conn, "", "/#sso=off");
    memset(&w, 0, sizeof(w));
    if (discover(c.issuer, &p, err, sizeof(err)) != 0) {
        web_auth_audit(NULL, "", "auth.sso_failed", c.issuer, err, 502);
        return leave(conn, "", "/#sso=failed");
    }
    if (web_auth_new_token(w.state, scrap) != 0 || web_auth_new_token(w.nonce, scrap) != 0 ||
        web_auth_new_token(w.verifier, scrap) != 0) return leave(conn, "", "/#sso=failed");
#ifdef HAVE_OPENSSL
    unsigned char md[32], b64[48];
    unsigned n = 0;
    if (EVP_Digest(w.verifier, strlen(w.verifier), md, &n, EVP_sha256(), NULL) != 1) return leave(conn, "", "/#sso=failed");
    EVP_EncodeBlock(b64, md, 32);
    for (int i = 0; i < 43; i++) pkce[i] = b64[i] == '+' ? '-' : b64[i] == '/' ? '_' : (char)b64[i];
#endif
    w.at = time(NULL);
    pthread_mutex_lock(&g_lock);
    int at = 0;
    for (int i = 1; i < WAITING_MAX; i++) if (g_wait[i].at < g_wait[at].at) at = i;
    g_wait[at] = w;
    pthread_mutex_unlock(&g_lock);

    AiBuf b;
    ai_buf_init(&b);
    snprintf(back, sizeof(back), "%s/api/auth/sso/callback", c.base);
    ai_buf_appendf(&b, "%s%cresponse_type=code&scope=openid%%20email%%20profile&code_challenge_method=S256",
                   p.authorize, strchr(p.authorize, '?') ? '&' : '?');
    put_field(&b, "code_challenge", pkce);
    put_field(&b, "client_id", c.client_id);
    put_field(&b, "redirect_uri", back);
    put_field(&b, "state", w.state);
    put_field(&b, "nonce", w.nonce);
    mg_printf(conn,
              "HTTP/1.1 302 Found\r\n"
              "Set-Cookie: ashwire_sso=%s; HttpOnly; Secure; SameSite=Lax; Path=/api/auth/sso; Max-Age=%d\r\n"
              "Location: ", w.state, WAITING_SEC);
    mg_write(conn, b.data, b.len);
    mg_printf(conn, "\r\nContent-Length: 0\r\n" WEB_SEC_HEADERS "\r\n");
    ai_buf_free(&b);
    return 302;
}

/* 0 = the token is in *id_token (free it) */
static int fetch_token(const SsoConfig *c, const Provider *p, const Waiting *w, const char *code,
                       char **id_token, char *err, size_t err_sz) {
    char back[280], *reply = NULL;
    AiBuf b, h;
    ai_buf_init(&b);
    ai_buf_init(&h);
    snprintf(back, sizeof(back), "%s/api/auth/sso/callback", c->base);
    ai_buf_append_str(&b, "grant_type=authorization_code");
    put_field(&b, "code", code);
    put_field(&b, "redirect_uri", back);
    put_field(&b, "code_verifier", w->verifier);
    ai_buf_append_str(&h, "Content-Type: application/x-www-form-urlencoded\r\n");
    if (p->post || !c->secret[0]) {
        put_field(&b, "client_id", c->client_id);
        if (c->secret[0]) put_field(&b, "client_secret", c->secret);
    } else {
#ifdef HAVE_OPENSSL
        AiBuf id;
        ai_buf_init(&id);
        put_enc(&id, c->client_id);
        ai_buf_append_char(&id, ':');
        put_enc(&id, c->secret);
        unsigned char *b64 = malloc(id.len * 4 / 3 + 8);
        if (b64) {
            EVP_EncodeBlock(b64, (unsigned char *)id.data, (int)id.len);
            ai_buf_appendf(&h, "Authorization: Basic %s\r\n", (char *)b64);
        }
        free(b64);
        ai_buf_free(&id);
#endif
    }
    HttpsRequest rq = { .method = "POST", .url = p->token, .headers = h.data, .body = b.data };
    int st = https_send(&rq, &reply, err, err_sz);
    ai_buf_free(&b);
    ai_buf_free(&h);
    AiJsonVal *r = st > 0 ? ai_json_parse(reply) : NULL;
    free(reply);
    const char *t = ai_json_obj_str(r, "id_token");
    *id_token = st == 200 && t ? strdup(t) : NULL;
    if (st > 0 && !*id_token) {
        const char *e = ai_json_obj_str(r, "error");
        snprintf(err, err_sz, "The provider refused the code (HTTP %d %.60s)", st, e ? e : "");
    }
    ai_json_free(r);
    return *id_token ? 0 : -1;
}

static int sso_callback(struct mg_connection *conn, const WebReqCtx *ctx) {
    char code[4096] = "", state[80] = "", cookie[80] = "", err[200] = "", name[64] = "", sub[256] = "";
    SsoConfig c;
    Provider p;
    Waiting w;
    web_get_query_param(conn, "state", state, sizeof(state));
    web_get_query_param(conn, "code", code, sizeof(code));
    web_get_cookie(conn, "ashwire_sso", cookie, sizeof(cookie));
    memset(&w, 0, sizeof(w));
    /* the answer must belong to a sign-in that this very browser started, and counts once */
    if (strlen(state) == 64 && strcmp(state, cookie) == 0) {
        time_t now = time(NULL);
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < WAITING_MAX; i++)
            if (strcmp(g_wait[i].state, state) == 0) {
                if (now - g_wait[i].at < WAITING_SEC) w = g_wait[i];
                memset(&g_wait[i], 0, sizeof(g_wait[i]));
            }
        pthread_mutex_unlock(&g_lock);
    }
    if (!w.state[0]) return leave(conn, "", "/#sso=again");
    if (!code[0]) return leave(conn, "", "/#sso=cancelled");
    if (config_load(&c) != 0) return leave(conn, "", "/#sso=off");

    char *id_token = NULL;
    const char *why = NULL;
    if (discover(c.issuer, &p, err, sizeof(err)) != 0 || fetch_token(&c, &p, &w, code, &id_token, err, sizeof(err)) != 0) why = err;
    else why = web_sso_check_token(id_token, c.issuer, c.client_id, w.nonce, (long long)time(NULL), name, sub);
    free(id_token);
    if (why) {
        web_auth_audit(NULL, ctx->client_ip, "auth.sso_failed", name[0] ? name : c.issuer, why, 401);
        return leave(conn, "", "/#sso=failed");
    }
    StorageWebSession s;
    if (web_auth_sso_login(name, sub, ctx->client_ip, &s) != 0) {
        web_auth_audit(NULL, ctx->client_ip, "auth.sso_unknown", name, "", 403);
        return leave(conn, "", "/#sso=unknown");
    }
    char set[260];
    snprintf(set, sizeof(set), "Set-Cookie: ashwire_sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=%d\r\n",
             s.sid, WEB_AUTH_SESSION_TTL_SEC);
    return leave(conn, set, "/");
}

/* ==================== settings ==================== */

static int put_config(struct mg_connection *conn, const WebReqCtx *ctx) {
    static const char *const key[] = { "issuer", "client_id", "client_secret", "name", "base_url" };
    char val[5][256], set[40], err[200] = "";
    AiJsonVal *body = web_read_json(conn, 8192);
    if (!body) return web_send_error(conn, 400, "Invalid JSON");
    int given_secret = 0, bad = 0;
    for (int i = 0; i < 5; i++) {
        const char *s = ai_json_obj_str(body, key[i]);
        if (s && i == 2 && s[0]) given_secret = 1;
        if (s && strlen(s) >= (i == 3 ? 64u : i == 4 ? 200u : 256u)) bad = 1;
        for (const char *c = s ? s : ""; *c; c++) if ((unsigned char)*c < 0x20) bad = 1;
        snprintf(val[i], sizeof(val[i]), "%s", s ? s : "");
    }
    ai_json_free(body);
    if (bad) return web_send_error(conn, 400, "One of the values is too long or has odd characters");
    size_t n = strlen(val[4]);
    if (n && val[4][n - 1] == '/') val[4][n - 1] = '\0';
    if (val[0][0]) {
        Provider p;
        if (!val[1][0]) return web_send_error(conn, 400, "The client ID is missing");
        if (!https_url_ok(val[4]) || strchr(val[4] + 8, '/'))
            return web_send_error(conn, 400, "The address of this console must look like https://ashwire.example.org:8443");
        pthread_mutex_lock(&g_lock);
        g_prov.at = 0;                       /* look again, not into the cache */
        pthread_mutex_unlock(&g_lock);
        if (discover(val[0], &p, err, sizeof(err)) != 0) return web_send_error(conn, 400, err);
    }
    int rc = 0;
    for (int i = 0; i < 5; i++) {
        if (i == 2 && !given_secret && val[0][0]) continue;     /* left empty: keep the old one */
        snprintf(set, sizeof(set), "sso_%s", key[i]);
        if (ash_settings_set(set, val[0][0] ? val[i] : "") != 0) rc = -1;
    }
    web_auth_audit(&ctx->session, ctx->client_ip, val[0][0] ? "sso.on" : "sso.off", val[0], "", rc == 0 ? 200 : 500);
    return rc == 0 ? web_send_ok(conn, "Saved") : web_send_error(conn, 500, "The settings could not be saved");
}

int web_api_handle_sso(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *u = ctx->uri, *m = ctx->method;
    if (strcmp(u, "/api/auth/sso/start") == 0 && strcmp(m, "GET") == 0) return sso_start(conn);
    if (strcmp(u, "/api/auth/sso/callback") == 0 && strcmp(m, "GET") == 0) return sso_callback(conn, ctx);
    if (strcmp(u, "/api/sso") != 0) return 0;
    if (!ctx->is_admin) return web_send_error(conn, 403, "Admin role required for this action");
    if (strcmp(m, "PUT") == 0) return put_config(conn, ctx);
    if (strcmp(m, "GET") != 0) return web_send_error(conn, 405, "Method not allowed");
    SsoConfig c;
    config_load(&c);
    AiBuf b;
    int f = 1;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    web_jb_kv_str(&b, &f, "issuer", c.issuer);
    web_jb_kv_str(&b, &f, "client_id", c.client_id);
    web_jb_kv_str(&b, &f, "name", c.name);
    web_jb_kv_str(&b, &f, "base_url", c.base);
    web_jb_kv_bool(&b, &f, "secret_set", c.secret[0] != 0);
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}
