/* web_sites.c — see web_sites.h */
#include "web_sites.h"
#include "aegis.h"
#include "agent_server.h"
#include "app_config.h"
#include "civetweb.h"
#include "demo.h"
#include "engine_runtime.h"
#include "https_client.h"
#include "notifier.h"
#include "platform.h"
#include "scope_manager.h"
#include "siphon.h"
#include "warden.h"
#include "web_auth.h"
#include "web_internal.h"
#include "web_server.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define REPORT_MAX    (64u * 1024u)
#define REPORT_ALERTS 20

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_wake = PTHREAD_COND_INITIALIZER;
static pthread_t       g_thread;
static int             g_running, g_now;
static time_t          g_started, g_sent_ok;
static char            g_status[200];
static atomic_int      g_attention;

/* ==================== this machine reports to a centre ==================== */

typedef struct { char url[200], token[65], pin[56]; } JoinCode;

/* https://host:port/site/<token>/sha256//<key>  (what the centre shows once) */
static int join_parse(const char *s, JoinCode *j) {
    memset(j, 0, sizeof(*j));
    if (!s) return -1;
    while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') s++;
    const char *at = strstr(s, "/site/");
    if (!at || (size_t)(at - s) + 24 > sizeof(j->url)) return -1;
    snprintf(j->url, sizeof(j->url), "%.*s/api/sites/report", (int)(at - s), s);
    if (sscanf(at + 6, "%64[0-9a-f]/%55[A-Za-z0-9+/=]", j->token, j->pin) != 2) return -1;
    return strlen(j->token) == 64 && strlen(j->pin) == 52 && strncmp(j->pin, "sha256//", 8) == 0 &&
           https_url_ok(j->url) ? 0 : -1;
}

static int join_load(JoinCode *j) {
    char s[384] = "";
    ash_settings_get("site_join", s, sizeof(s));
    return s[0] ? join_parse(s, j) : -1;
}

static int sev_rank(const char *s) {
    return strcmp(s, "CRITICAL") == 0 ? 0 : strcmp(s, "HIGH") == 0 ? 1 : strcmp(s, "MEDIUM") == 0 ? 2 : 3;
}

static int by_urgency(const void *a, const void *b) {
    const IdsGuiAlert *x = a, *y = b;
    int d = sev_rank(x->severity) - sev_rank(y->severity);
    return d ? d : x->alert_seq < y->alert_seq ? 1 : x->alert_seq > y->alert_seq ? -1 : 0;
}

static char *build_report(void) {
    ScanResults *scan = calloc(1, sizeof(*scan));
    IdsGuiAlert *al = calloc(IDS_MAX_GUI_ALERTS, sizeof(*al));
    AiBuf b;
    ai_buf_init(&b);
    if (scan && al) {
        engine_runtime_get_scan(scan);
        WebServerInfo wsi;
        web_server_get_info(&wsi);
        IdsOpenAlerts open;
        ids_get_open_alerts(&open);
        AgentServerStats ast;
        agent_server_get_stats(&ast);
        AegisStats ags;
        aegis_get_stats(&ags);
        int f = 1;
        ai_buf_append_char(&b, '{');
        web_jb_kv_int(&b, &f, "uptime_sec", (long long)(time(NULL) - g_started));
        web_jb_kv_str(&b, &f, "url", wsi.network_url);
        web_jb_kv_str(&b, &f, "network", scan->network_range);
        web_jb_kv_int(&b, &f, "devices", scan->device_count);
        web_jb_kv_int(&b, &f, "watched", scope_count());
        web_jb_kv_bool(&b, &f, "monitoring", demo_is_active() || full_monitor_get_mode() != 0);
        web_jb_kv_int(&b, &f, "agents", ast.connected_agents);
        web_jb_kv_int(&b, &f, "waiting", ags.pending_count);
        web_jb_kv_int(&b, &f, "critical", open.critical);
        web_jb_kv_int(&b, &f, "high", open.high);
        web_jb_kv_int(&b, &f, "medium", open.medium);
        web_jb_kv_int(&b, &f, "low", open.low);
        int n = ids_get_alerts_snapshot(al, IDS_MAX_GUI_ALERTS), k = 0;
        for (int i = 0; i < n; i++) if (al[i].status != IDS_ALERT_STATUS_FALSEPOS) al[k++] = al[i];
        qsort(al, (size_t)k, sizeof(*al), by_urgency);
        ai_buf_append_str(&b, ",\"alerts\":[");
        for (int i = 0; i < k && i < REPORT_ALERTS; i++) {
            int g = 1;
            ai_buf_append_str(&b, i ? ",{" : "{");
            web_jb_kv_uint(&b, &g, "seq", al[i].alert_seq);
            web_jb_kv_str(&b, &g, "name", al[i].sig_name);
            web_jb_kv_str(&b, &g, "severity", al[i].severity);
            web_jb_kv_str(&b, &g, "src", al[i].src_ip);
            web_jb_kv_str(&b, &g, "dst", al[i].dst_ip);
            web_jb_kv_str(&b, &g, "time", al[i].timestamp);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
    }
    free(scan);
    free(al);
    if (!b.data) return NULL;
    char *out = strdup(b.data);
    ai_buf_free(&b);
    return out;
}

static void send_report(const JoinCode *j) {
    char head[160], err[160] = "", *reply = NULL, *body = build_report();
    if (!body) return;
    snprintf(head, sizeof(head), "Content-Type: application/json\r\nX-Ashwire-Site: %s\r\n", j->token);
    HttpsRequest rq = { .method = "POST", .url = j->url, .headers = head, .body = body, .pin = j->pin };
    int st = https_send(&rq, &reply, err, sizeof(err));
    pthread_mutex_lock(&g_lock);
    if (st == 200) { g_sent_ok = time(NULL); g_status[0] = '\0'; }
    else if (st == 401) snprintf(g_status, sizeof(g_status), "The central Ashwire does not know this site any more. Add it there again");
    else if (st > 0) snprintf(g_status, sizeof(g_status), "The central Ashwire refused the report (%d)", st);
    else snprintf(g_status, sizeof(g_status), "%s", err);
    pthread_mutex_unlock(&g_lock);
    free(reply);
    free(body);
}

/* ==================== this machine is the centre ==================== */

static int report_num(const AiJsonVal *r, const char *k) {
    int v = r ? ai_json_obj_int(r, k, 0) : 0;
    return v > 0 ? v : 0;
}

/* How many sites need a look; tells once when one falls silent, and when it is back. */
static void look_at_sites(void) {
    static long long told[SITES_MAX];
    StorageSite *s = calloc(SITES_MAX, sizeof(*s));
    int n = s ? storage_sites_list(s, SITES_MAX) : 0, need = 0;
    time_t now = time(NULL);
    for (int i = 0; i < n; i++) {
        /* after a restart of the centre every site gets the time to report again */
        time_t from = s[i].last_seen > g_started ? s[i].last_seen : g_started;
        int silent = s[i].last_seen > 0 && now - from > SITE_SILENT_SEC;
        AiJsonVal *r = s[i].report ? ai_json_parse(s[i].report) : NULL;
        if (silent || report_num(r, "critical") + report_num(r, "high") > 0) need++;
        ai_json_free(r);
        int slot = -1, spare = -1;
        for (int k = 0; k < SITES_MAX; k++) {
            if (told[k] == s[i].id) slot = k;
            if (!told[k] && spare < 0) spare = k;
        }
        if (silent && slot < 0 && spare >= 0) {
            told[spare] = s[i].id;
            char d[200];
            snprintf(d, sizeof(d), "The site %s has not reported for %d minutes. Its Ashwire, its power or its line may be down.",
                     s[i].name, (int)((now - s[i].last_seen) / 60));
            notifier_emit(NOTIF_EVT_ALERT, "HIGH", "Site does not report", s[i].name, "", d);
        } else if (!silent && slot >= 0) {
            told[slot] = 0;
            notifier_emit(NOTIF_EVT_ALERT, "HIGH", "Site reports again", s[i].name, "", "The connection is back.");
        }
    }
    g_attention = need;
    storage_sites_free(s, n);
    free(s);
}

int web_sites_attention(void) { return g_attention; }

/* ==================== thread ==================== */

static void *sites_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_lock);
    while (g_running) {
        g_now = 0;
        pthread_mutex_unlock(&g_lock);
        JoinCode j;
        if (join_load(&j) == 0) send_report(&j);
        look_at_sites();
        pthread_mutex_lock(&g_lock);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += SITE_REPORT_SEC;
        while (g_running && !g_now && pthread_cond_timedwait(&g_wake, &g_lock, &ts) == 0) {}
    }
    pthread_mutex_unlock(&g_lock);
    return NULL;
}

static void report_now(void) {
    pthread_mutex_lock(&g_lock);
    g_now = 1;
    pthread_cond_signal(&g_wake);
    pthread_mutex_unlock(&g_lock);
}

void web_sites_start(void) {
    pthread_mutex_lock(&g_lock);
    if (!g_running) {
        g_running = 1;
        g_started = time(NULL);
        if (pthread_create(&g_thread, NULL, sites_main, NULL) != 0) g_running = 0;
    }
    pthread_mutex_unlock(&g_lock);
}

void web_sites_stop(void) {
    pthread_mutex_lock(&g_lock);
    int was = g_running;
    g_running = 0;
    pthread_cond_signal(&g_wake);
    pthread_mutex_unlock(&g_lock);
    if (was) pthread_join(g_thread, NULL);
}

/* ==================== API ==================== */

static int take_report(struct mg_connection *conn) {
    const char *token = mg_get_header(conn, "X-Ashwire-Site");
    char hash[65];
    long long id = 0;
    if (token && strlen(token) == 64 && web_auth_hash_token(token, hash) == 0) id = storage_site_by_token(hash);
    if (id <= 0) return web_send_error(conn, 401, "Unknown site");
    AiJsonVal *r = web_read_json(conn, REPORT_MAX);
    if (!r || r->type != AI_JSON_OBJECT) {
        ai_json_free(r);
        return web_send_error(conn, 400, "Invalid report");
    }
    /* written again from what was understood, so only clean JSON is kept */
    AiBuf b;
    ai_buf_init(&b);
    int rc = ai_json_stringify(r, &b) == 0 && b.data ? storage_site_report(id, b.data) : -1;
    ai_buf_free(&b);
    ai_json_free(r);
    return rc == 0 ? web_send_ok(conn, "") : web_send_error(conn, 500, "The report could not be stored");
}

static int list_sites(struct mg_connection *conn) {
    StorageSite *s = calloc(SITES_MAX, sizeof(*s));
    int n = s ? storage_sites_list(s, SITES_MAX) : 0;
    time_t now = time(NULL);
    JoinCode j;
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"sites\":[");
    for (int i = 0; i < n; i++) {
        int f = 1;
        ai_buf_append_str(&b, i ? ",{" : "{");
        web_jb_kv_int(&b, &f, "id", s[i].id);
        web_jb_kv_str(&b, &f, "name", s[i].name);
        web_jb_kv_int(&b, &f, "last_seen", (long long)s[i].last_seen);
        web_jb_kv_str(&b, &f, "state", !s[i].last_seen ? "waiting" : now - s[i].last_seen > SITE_SILENT_SEC ? "silent" : "ok");
        ai_buf_append_str(&b, ",\"report\":");
        ai_buf_append_str(&b, s[i].report ? s[i].report : "null");
        ai_buf_append_char(&b, '}');
    }
    storage_sites_free(s, n);
    free(s);
    int joined = join_load(&j) == 0, f = 0;
    ai_buf_append_str(&b, "],\"centre\":{\"joined\":");
    ai_buf_append_str(&b, joined ? "true" : "false");
    if (joined) {
        char *cut = strstr(j.url, "/api/sites/report");
        if (cut) *cut = '\0';
        pthread_mutex_lock(&g_lock);
        web_jb_kv_str(&b, &f, "url", j.url);
        web_jb_kv_int(&b, &f, "last_ok", (long long)g_sent_ok);
        web_jb_kv_str(&b, &f, "problem", g_status);
        pthread_mutex_unlock(&g_lock);
    }
    ai_buf_append_str(&b, "}}");
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

int web_api_handle_sites(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *u = ctx->uri, *m = ctx->method;
    if (strncmp(u, "/api/sites", 10) != 0) return 0;
    if (strcmp(u, "/api/sites/report") == 0 && strcmp(m, "POST") == 0) return take_report(conn);
    if (!ctx->authenticated) return web_send_error(conn, 401, "Authentication required");
    if (strcmp(u, "/api/sites") == 0 && strcmp(m, "GET") == 0) return list_sites(conn);
    if (!ctx->is_admin) return web_send_error(conn, 403, "Admin role required for this action");

    if (strcmp(u, "/api/sites") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 4096);
        const char *name = body ? ai_json_obj_str(body, "name") : NULL;
        char keep[64] = "", token[65], hash[65];
        int ok = name && name[0] && strlen(name) < sizeof(keep);
        for (const char *c = ok ? name : ""; *c; c++) if ((unsigned char)*c < 0x20) ok = 0;
        if (ok) snprintf(keep, sizeof(keep), "%s", name);
        ai_json_free(body);
        if (!ok) return web_send_error(conn, 400, "Give the site a name of 1 to 63 characters");
        int rc = web_auth_new_token(token, hash) == 0 ? storage_site_add(keep, hash, SITES_MAX) : -1;
        web_auth_audit(&ctx->session, ctx->client_ip, "sites.add", keep, "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, "There is a site with this name, or there are 64 sites already");
        WebServerInfo wsi;
        web_server_get_info(&wsi);
        char out[200];
        snprintf(out, sizeof(out), "{\"ok\":true,\"token\":\"%s\",\"key_pin\":\"%s\"}", token, wsi.key_pin);
        return web_send_json(conn, 200, out);
    }
    if (strcmp(u, "/api/sites") == 0 && strcmp(m, "DELETE") == 0) {
        int id = web_get_query_int(conn, "id", 0);
        char t[24];
        snprintf(t, sizeof(t), "%d", id);
        int rc = storage_site_delete(id);
        web_auth_audit(&ctx->session, ctx->client_ip, "sites.delete", t, "", rc == 0 ? 200 : 404);
        report_now();
        return rc == 0 ? web_send_ok(conn, "Site removed") : web_send_error(conn, 404, "There is no such site");
    }
    if (strcmp(u, "/api/sites/centre") == 0 && (strcmp(m, "PUT") == 0 || strcmp(m, "DELETE") == 0)) {
        char code[384] = "";
        JoinCode j;
        if (strcmp(m, "PUT") == 0) {
            AiJsonVal *body = web_read_json(conn, 4096);
            const char *c = body ? ai_json_obj_str(body, "code") : NULL;
            int ok = c && strlen(c) < sizeof(code) && join_parse(c, &j) == 0;
            if (ok) snprintf(code, sizeof(code), "%s", c + strspn(c, " \r\n\t"));
            ai_json_free(body);
            if (!ok) return web_send_error(conn, 400, "This is not a complete join code");
        }
        int rc = ash_settings_set("site_join", code);
        pthread_mutex_lock(&g_lock);
        g_sent_ok = 0;
        g_status[0] = '\0';
        pthread_mutex_unlock(&g_lock);
        web_auth_audit(&ctx->session, ctx->client_ip, code[0] ? "sites.join" : "sites.leave", code[0] ? j.url : "", "", rc == 0 ? 200 : 500);
        report_now();
        return rc == 0 ? web_send_ok(conn, "Saved") : web_send_error(conn, 500, "The setting could not be saved");
    }
    return web_send_error(conn, 404, "API endpoint not found");
}
