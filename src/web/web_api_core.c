/*
 * web_api_core.c — Auth, Setup, System, Devices, Visibility, Scope, Sensors, AI & Settings APIs
 */
#include "web_internal.h"
#include "web_auth.h"
#include "web_bootstrap.h"
#include "web_server.h"
#include "web_tls.h"
#include "web_ws.h"

#include "aegis.h"
#include "atlas.h"
#include "agent_server.h"
#include "ai_analyst.h"
#include "ai_llm.h"
#include "ai_tools.h"
#include "app_config.h"
#include "arbiter.h"
#include "arp_block.h"
#include "arp_scanner.h"
#include "demo.h"
#include "device_risk.h"
#include "engine_runtime.h"
#include "threat_intel.h"
#include "feed_update.h"
#include "flow_collector.h"
#include "notifier.h"
#include "passive_discovery.h"
#include "platform.h"
#include "probe_client.h"
#include "log_import.h"
#include "restore.h"
#include "networks.h"
#include "hands_off.h"
#include "switches.h"
#include "scope_manager.h"
#include "sensor_ca.h"
#include "siphon.h"
#include "storage.h"
#include "warden.h"
#include "zones.h"

#include <pthread.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static time_t g_api_boot_ts = 0;

/* Thread-local AI action navigation capture for POST /api/ai/execute-action */
static _Thread_local char g_tls_ai_nav_tab[32];
static _Thread_local char g_tls_ai_nav_param[256];

static void web_ai_map_tab(const char *tab, char *out, size_t out_sz) {
    if (!tab || !tab[0]) { out[0] = '\0'; return; }
    if (strcasecmp(tab, "SIPHON") == 0) snprintf(out, out_sz, "siphon");
    else if (strcasecmp(tab, "SONAR") == 0) snprintf(out, out_sz, "sonar");
    else if (strcasecmp(tab, "ARBITER") == 0) snprintf(out, out_sz, "arbiter");
    else if (strcasecmp(tab, "AEGIS") == 0 || strcasecmp(tab, "SENTINEL") == 0) snprintf(out, out_sz, "aegis");
    else if (strcasecmp(tab, "DOSSIER") == 0 || strcasecmp(tab, "REPORTS") == 0) snprintf(out, out_sz, "dossier");
    else if (strcasecmp(tab, "WARDEN") == 0) snprintf(out, out_sz, "warden");
    else if (strcasecmp(tab, "ATLAS") == 0) snprintf(out, out_sz, "atlas");
    else if (strcasecmp(tab, "SENSORS") == 0) snprintf(out, out_sz, "sensors");
    else if (strcasecmp(tab, "SETTINGS") == 0) snprintf(out, out_sz, "settings");
    else snprintf(out, out_sz, "dashboard");
}

static void web_ai_hook_siphon_filter(const char *expr) {
    snprintf(g_tls_ai_nav_tab, sizeof(g_tls_ai_nav_tab), "siphon");
    snprintf(g_tls_ai_nav_param, sizeof(g_tls_ai_nav_param), "%.255s", expr ? expr : "");
}

static void web_ai_hook_focus_host(const char *tab_name, const char *ip) {
    web_ai_map_tab(tab_name, g_tls_ai_nav_tab, sizeof(g_tls_ai_nav_tab));
    snprintf(g_tls_ai_nav_param, sizeof(g_tls_ai_nav_param), "%.255s", ip ? ip : "");
}

typedef struct {
    char actions[4][1024];
    int  action_count;
    char tools[8][128];
    int  tool_count;
} WebAiChatCollector;

static void web_ai_on_action(const char *action_json, void *ud) {
    WebAiChatCollector *col = (WebAiChatCollector *)ud;
    if (!col || !action_json || !action_json[0] || col->action_count >= 4) return;
    snprintf(col->actions[col->action_count++], sizeof(col->actions[0]), "%s", action_json);
}

static void web_ai_on_tool_status(const char *status_text, void *ud) {
    WebAiChatCollector *col = (WebAiChatCollector *)ud;
    if (!col || !status_text || !status_text[0] || col->tool_count >= 8) return;
    snprintf(col->tools[col->tool_count++], sizeof(col->tools[0]), "%s", status_text);
}

/* Chats that wait for their answer. The browser names each one, so that "Stop" ends only that. */
static struct { char user[64]; int name; uint64_t id; } g_chats[32];
static pthread_mutex_t g_chats_lock = PTHREAD_MUTEX_INITIALIZER;

static void chat_note(const char *user, int name, uint64_t id, int on) {
    pthread_mutex_lock(&g_chats_lock);
    for (size_t i = 0; i < sizeof(g_chats) / sizeof(g_chats[0]); i++) {
        if (g_chats[i].id != (on ? 0 : id)) continue;
        snprintf(g_chats[i].user, sizeof(g_chats[i].user), "%s", user);
        g_chats[i].name = name;
        g_chats[i].id = on ? id : 0;
        break;
    }
    pthread_mutex_unlock(&g_chats_lock);
}

/* name 0: all chats of this user */
static int chat_cancel(const char *user, int name) {
    int n = 0;
    pthread_mutex_lock(&g_chats_lock);
    for (size_t i = 0; i < sizeof(g_chats) / sizeof(g_chats[0]); i++) {
        if (!g_chats[i].id || strcmp(g_chats[i].user, user) != 0 || (name && g_chats[i].name != name)) continue;
        ai_analyst_cancel(g_chats[i].id);
        n++;
    }
    pthread_mutex_unlock(&g_chats_lock);
    return n;
}

static int require_admin(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (!ctx->is_admin) {
        web_send_error(conn, 403, "Admin role required for this action");
        return 0;
    }
    return 1;
}

/* Printed on every report, unless the report names others */
static const char *const k_report_names[2] = { "whitelabel_company", "whitelabel_client" };

/* Applies a changed setting or watchlist at once instead of on the next engine cycle. */
static void redirect_refresh(int begin) {
    ScanResults *scan = calloc(1, sizeof(*scan));
    if (!scan) return;
    engine_runtime_get_scan(scan);
    scope_capture_refresh(scan, begin);
    free(scan);
}

static const char *device_visibility_source(const Device *d, int mirror_mode) {
    if (!d) return "arp_only";
    if (agent_server_has_host(d->ip)) return "endpoint_agent";
    if (flow_collector_has_host(d->ip)) return "router_flow";
    if (mirror_mode) return "full_dpi_span";
    if (scope_redirect_active(d->ip)) return "active_mitm";
    return "arp_only";
}

/* ==================== Auth & Setup ==================== */

/* Sent to the sign-in address only. It opens nothing, it only tells a known browser from a stranger. */
static void device_cookie(const char *device, char *out, size_t sz) {
    out[0] = '\0';
    if (device[0]) snprintf(out, sz, "Set-Cookie: ashwire_device=%s; HttpOnly; Secure; SameSite=Strict; Path=/api/auth; Max-Age=%d\r\n", device, WEB_DEVICE_TTL_SEC);
}

static int handle_setup_status(struct mg_connection *conn) {
    /* Without a login: names and addresses of the interfaces are for setup only. */
    if (web_auth_is_configured()) {
        AiBuf d;
        ai_buf_init(&d);
        ai_buf_appendf(&d, "{\"admin_configured\":true,\"demo_mode\":%s,\"interfaces\":[]}", demo_is_active() ? "true" : "false");
        int drc = web_send_buf(conn, 200, &d);
        ai_buf_free(&d);
        return drc;
    }
    PlatformIface ifaces[32];
    int in = platform_list_interfaces(ifaces, 32);
    char def_if[MAX_IFACE_LEN] = "";
    platform_get_default_interface(def_if, sizeof(def_if));

    AgentServerStats ast;
    agent_server_get_stats(&ast);
    FlowCollectorStats fst;
    flow_collector_get_stats(&fst);
    ProbeClientState pst;
    probe_client_get_state(&pst);

    char cap_mode[32] = "passive";
    ash_settings_get("capture_mode", cap_mode, sizeof(cap_mode));
    if (!cap_mode[0]) snprintf(cap_mode, sizeof(cap_mode), "passive");

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_bool(&b, &f, "admin_configured", web_auth_is_configured());
    web_jb_kv_bool(&b, &f, "demo_mode", demo_is_active());
    web_jb_kv_str(&b, &f, "capture_iface", def_if);
    web_jb_kv_str(&b, &f, "capture_mode", cap_mode);

    ai_buf_append_str(&b, ",\"visibility_sources\":{");
    int vf = 1;
    web_jb_kv_bool(&b, &vf, "local_pcap", full_monitor_get_mode() == 2);
    web_jb_kv_int(&b, &vf, "agents_connected", ast.connected_agents);
    web_jb_kv_bool(&b, &vf, "netflow_active", fst.running);
    web_jb_kv_int(&b, &vf, "probes_connected", pst.connected);
    ai_buf_append_str(&b, "},\"interfaces\":[");
    for (int i = 0; i < in; i++) {
        if (i > 0) ai_buf_append_char(&b, ',');
        ai_buf_append_char(&b, '{');
        int kf = 1;
        web_jb_kv_str(&b, &kf, "name", ifaces[i].name);
        web_jb_kv_str(&b, &kf, "ip", ifaces[i].ip);
        web_jb_kv_str(&b, &kf, "mac", ifaces[i].mac);
        web_jb_kv_str(&b, &kf, "cidr", ifaces[i].cidr);
        web_jb_kv_str(&b, &kf, "kind", ifaces[i].kind);
        web_jb_kv_bool(&b, &kf, "is_up", ifaces[i].is_up);
        web_jb_kv_bool(&b, &kf, "is_default", ifaces[i].is_default);
        ai_buf_append_char(&b, '}');
    }
    ai_buf_append_str(&b, "]}");
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

static int handle_setup_init(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (web_auth_is_configured())
        return web_send_error(conn, 409, "Initial setup is already completed");
    AiJsonVal *body = web_read_json(conn, 65536);
    if (!body) return web_send_error(conn, 400, "Invalid JSON payload");

    const char *user = ai_json_obj_str(body, "username");
    const char *pass = ai_json_obj_str(body, "password");
    const char *iface = ai_json_obj_str(body, "capture_iface");
    const char *mode = ai_json_obj_str(body, "capture_mode");

    char err[160] = "";
    int made = web_auth_first_admin(ai_json_obj_str(body, "setup_code"), user ? user : "admin", pass ? pass : "",
                                    err, sizeof(err));
    static time_t noted;                /* a flood of wrong codes must not fill the audit log */
    time_t now = time(NULL);
    if (made == 0 || (made == -2 && now != noted)) {
        noted = now;
        web_auth_audit(NULL, ctx->client_ip, "setup.first_admin", user ? user : "admin", "", made == 0 ? 200 : 403);
    }
    if (made != 0) {
        ai_json_free(body);
        if (made == -3) return web_send_error(conn, 409, "Initial setup is already completed");
        if (made == -2) return web_send_error(conn, 403, "Wrong setup code. It is printed where Ashwire was started");
        return web_send_error(conn, 400, err[0] ? err : "Failed to create admin user");
    }

    if (iface && iface[0]) {
        ash_settings_set("capture_iface", iface);
        scanner_set_interface(iface);
        passive_discovery_set_listener_iface(iface);
    }
    if (scope_capture_policy_valid(mode)) {
        ash_settings_set("capture_mode", mode);
    }

    StorageWebSession sess;
    int retry = 0;
    char device[WEB_DEVICE_LEN + 1], remember[256];
    int lrc = web_auth_login_device(user ? user : "admin", pass ? pass : "", NULL, ctx->client_ip, NULL, &sess, &retry, device);
    device_cookie(device, remember, sizeof(remember));
    ai_json_free(body);
    if (lrc != 0) return web_send_ok(conn, "Admin created; please log in");

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_bool(&b, &f, "ok", 1);
    web_jb_kv_str(&b, &f, "username", sess.username);
    web_jb_kv_str(&b, &f, "role", sess.role);
    web_jb_kv_str(&b, &f, "csrf_token", sess.csrf_token);
    ai_buf_append_char(&b, '}');

    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: application/json; charset=utf-8\r\n"
              "Set-Cookie: ashwire_sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=%d\r\n"
              "%s"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              sess.sid, WEB_AUTH_SESSION_TTL_SEC, remember, b.len);
    mg_write(conn, b.data, b.len);
    ai_buf_free(&b);
    return 200;
}

static int handle_auth_login(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (!web_auth_is_configured())
        return web_send_error(conn, 403, "Setup required before login");
    AiJsonVal *body = web_read_json(conn, 16384);
    if (!body) return web_send_error(conn, 400, "Invalid JSON");

    const char *user = ai_json_obj_str(body, "username");
    const char *pass = ai_json_obj_str(body, "password");

    StorageWebSession sess;
    int retry = 0;
    char known[160] = "", device[WEB_DEVICE_LEN + 1], remember[256];
    web_get_cookie(conn, "ashwire_device", known, sizeof(known));
    int rc = web_auth_login_device(user ? user : "", pass ? pass : "", ai_json_obj_str(body, "code"),
                                   ctx->client_ip, known, &sess, &retry, device);
    device_cookie(device, remember, sizeof(remember));
    ai_json_free(body);

    if (rc == -2) {
        AiBuf b;
        ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":false,\"error\":\"Too many failed attempts\",\"retry_after\":%d}", retry);
        int sr = web_send_buf(conn, 429, &b);
        ai_buf_free(&b);
        return sr;
    }
    if (rc == -3 || rc == -4)
        return web_send_json(conn, 401, rc == -3
            ? "{\"ok\":false,\"code_required\":true,\"error\":\"Enter the code from your authenticator app\"}"
            : "{\"ok\":false,\"code_required\":true,\"error\":\"This code is wrong or was already used\"}");
    if (rc != 0) return web_send_error(conn, 401, "Invalid username or password");

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_bool(&b, &f, "ok", 1);
    web_jb_kv_str(&b, &f, "username", sess.username);
    web_jb_kv_str(&b, &f, "role", sess.role);
    web_jb_kv_str(&b, &f, "csrf_token", sess.csrf_token);
    ai_buf_append_char(&b, '}');

    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: application/json; charset=utf-8\r\n"
              "Set-Cookie: ashwire_sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=%d\r\n"
              "%s"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              sess.sid, WEB_AUTH_SESSION_TTL_SEC, remember, b.len);
    mg_write(conn, b.data, b.len);
    ai_buf_free(&b);
    return 200;
}

static int handle_auth_logout(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (ctx->authenticated) web_auth_logout(ctx->session.sid, ctx->client_ip);
    const char *body = "{\"ok\":true}";
    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: application/json; charset=utf-8\r\n"
              "Set-Cookie: ashwire_sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0\r\n"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              strlen(body));
    mg_write(conn, body, strlen(body));
    return 200;
}

static int handle_auth_me(struct mg_connection *conn, const WebReqCtx *ctx) {
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_bool(&b, &f, "authenticated", ctx->authenticated);
    web_jb_kv_bool(&b, &f, "setup_required", !web_auth_is_configured());
    web_jb_kv_bool(&b, &f, "demo_mode", demo_is_active());
    if (ctx->authenticated) {
        web_jb_kv_str(&b, &f, "username", ctx->session.username);
        web_jb_kv_str(&b, &f, "role", ctx->session.role);
        web_jb_kv_str(&b, &f, "csrf_token", ctx->session.csrf_token);
        StorageWebUser u;
        int two = storage_web_user_get(ctx->session.username, &u) == 0 && u.totp_secret[0];
        web_jb_kv_bool(&b, &f, "two_step", two);
        if (two) web_jb_kv_int(&b, &f, "recovery_left", storage_web_recovery_left(u.username));
    }
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* Own password and two-step sign-in, for every role */
static int handle_own_account(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *what = ctx->uri + strlen("/api/auth/");
    char secret[WEB_TOTP_SECRET_LEN + 1], err[160] = "";
    if (strcmp(what, "totp/new") == 0) {
        if (web_auth_totp_new(secret) != 0) return web_send_error(conn, 500, "No random numbers");
        char out[320];
        snprintf(out, sizeof(out), "{\"secret\":\"%s\",\"uri\":\"otpauth://totp/Ashwire:%s?secret=%s&issuer=Ashwire\"}",
                 secret, ctx->session.username, secret);     /* user names are letters, digits and _-. only */
        return web_send_json(conn, 200, out);
    }
    AiJsonVal *body = web_read_json(conn, 8192);
    if (!body) return web_send_error(conn, 400, "Invalid JSON");
    const char *pass = ai_json_obj_str(body, "password");
    char codes[WEB_RECOVERY_CODES][WEB_RECOVERY_LEN + 1];
    const char *action;
    int rc;
    memset(codes, 0, sizeof(codes));
    if (strcmp(what, "password") == 0) {
        action = "auth.password_change";
        const char *wanted = ai_json_obj_str(body, "new_password");
        rc = web_auth_change_password(&ctx->session, pass, wanted, err, sizeof(err));
    } else if (strcmp(what, "totp/enable") == 0) {
        action = "auth.two_step_on";
        rc = web_auth_totp_enable(&ctx->session, pass, ai_json_obj_str(body, "secret"), ai_json_obj_str(body, "code"),
                                  codes, err, sizeof(err));
    } else {
        action = "auth.two_step_off";
        rc = web_auth_totp_disable(&ctx->session, pass, err, sizeof(err));
    }
    ai_json_free(body);
    int status = rc == 0 ? 200 : rc == -2 ? 429 : 400;
    web_auth_audit(&ctx->session, ctx->client_ip, action, ctx->session.username, "", status);
    if (rc != 0) return web_send_error(conn, status, err);
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"ok\":true,\"recovery_codes\":[");
    for (int i = 0; i < WEB_RECOVERY_CODES && codes[i][0]; i++)
        ai_buf_appendf(&b, "%s\"%s\"", i ? "," : "", codes[i]);
    ai_buf_append_str(&b, "]}");
    rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

typedef struct { struct mg_connection *conn; long long left; } RestoreUpload;

static int restore_read(void *ctx, char *buf, int max) {
    RestoreUpload *r = ctx;
    if (r->left <= 0) return 0;
    int n = mg_read(r->conn, buf, r->left < max ? (size_t)r->left : (size_t)max);
    if (n <= 0) return -1;
    r->left -= n;
    return n;
}

/* ==================== System, TLS, Backup & Audit ==================== */

static int handle_system_status(struct mg_connection *conn) {
    if (g_api_boot_ts == 0) g_api_boot_ts = time(NULL);
    WebServerInfo wsi;
    web_server_get_info(&wsi);
    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    if (!scan) return web_send_error(conn, 500, "OOM");
    engine_runtime_get_scan(scan);
    StorageStats sst;
    storage_get_stats(&sst);
    AgentServerStats ast;
    agent_server_get_stats(&ast);
    FlowCollectorStats fst;
    flow_collector_get_stats(&fst);
    ProbeClientState pst;
    probe_client_get_state(&pst);
    AegisStats ags;
    aegis_get_stats(&ags);

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_str(&b, &f, "version", "2.0.0");
    web_jb_kv_str(&b, &f, "platform", PLATFORM_NAME);
    web_jb_kv_bool(&b, &f, "demo_mode", demo_is_active());
    web_jb_kv_int(&b, &f, "uptime_sec", (long long)(time(NULL) - g_api_boot_ts));
    web_jb_kv_str(&b, &f, "lan_ip", scan->local_ip[0] ? scan->local_ip : wsi.lan_ip);
    web_jb_kv_str(&b, &f, "local_iface", scan->local_iface);
    web_jb_kv_str(&b, &f, "gateway_ip", scan->gateway_ip);
    web_jb_kv_str(&b, &f, "network_range", scan->network_range);
    web_jb_kv_int(&b, &f, "https_port", wsi.https_port);
    web_jb_kv_str(&b, &f, "cert_fp", wsi.cert_fp);
    web_jb_kv_str(&b, &f, "key_pin", wsi.key_pin);
    web_jb_kv_int(&b, &f, "capture_mode", full_monitor_get_mode());
    /* The sensor itself: a capture that died looks like a quiet network. */
    CaptureHealth ch;
    full_monitor_get_health(&ch);
    static const char *const cap_name[] = {"off", "ok", "lost"};
    int hf = 1;
    ai_buf_append_str(&b, ",\"capture\":{");
    web_jb_kv_str(&b, &hf, "state", demo_is_active() ? "ok" : cap_name[ch.state]);
    web_jb_kv_str(&b, &hf, "error", ch.error);
    web_jb_kv_int(&b, &hf, "since", (long long)ch.since);
    web_jb_kv_int(&b, &hf, "restarts", ch.restarts);
    web_jb_kv_int(&b, &hf, "last_frame_ts", ch.last_frame_ts);
    web_jb_kv_dbl(&b, &hf, "drop_pct", ch.drop_pct);
    web_jb_kv_dbl(&b, &hf, "load_pct", ch.load_pct);
    CardHealth more[MORE_CARDS];
    const int mn = full_monitor_get_more_cards(more, MORE_CARDS);
    ai_buf_append_str(&b, ",\"more\":[");
    for (int i = 0; i < mn; i++) {
        int cf = 1;
        ai_buf_append_str(&b, i ? ",{" : "{");
        web_jb_kv_str(&b, &cf, "iface", more[i].iface);
        web_jb_kv_str(&b, &cf, "state", cap_name[more[i].state]);
        web_jb_kv_str(&b, &cf, "error", more[i].error);
        web_jb_kv_int(&b, &cf, "packets", (long long)more[i].packets);
        ai_buf_append_str(&b, "}");
    }
    ai_buf_append_str(&b, "]}");
    IdsGatewayState gws;
    ids_get_gateway_state(&gws);
    static const char *const gw_name[] = {"ok", "changed", "adopted"};
    int gf = 1;
    ai_buf_append_str(&b, ",\"gateway\":{");
    web_jb_kv_str(&b, &gf, "state", gw_name[gws.state]);
    web_jb_kv_str(&b, &gf, "ip", gws.ip);
    web_jb_kv_str(&b, &gf, "mac", gws.mac);
    web_jb_kv_str(&b, &gf, "trusted_mac", gws.trusted_mac);
    web_jb_kv_str(&b, &gf, "new_mac", gws.new_mac);
    web_jb_kv_int(&b, &gf, "since", (long long)gws.since);
    ai_buf_append_str(&b, "}");
    web_jb_kv_bool(&b, &f, "mirror_suspected", full_monitor_mirror_suspected());
    web_jb_kv_bool(&b, &f, "mitm_running", arp_spoof_is_running());
    static const char *const pol_name[] = {"passive", "mirror", "redirect"};
    web_jb_kv_str(&b, &f, "capture_policy", pol_name[scope_capture_policy()]);
    /* Devices whose traffic is, or with the setting "redirect" would be, redirected. */
    web_jb_kv_int(&b, &f, "redirect_candidates", scope_redirect_targets(scan, CAPTURE_REDIRECT, NULL));
    web_jb_kv_int(&b, &f, "redirect_limit", ARP_SPOOF_MAX_TARGETS);
    web_jb_kv_int(&b, &f, "redirect_skipped", scope_redirect_skipped(scan));
    web_jb_kv_int(&b, &f, "device_count", scan->device_count);
    free(scan);
    web_jb_kv_int(&b, &f, "watchlist_count", scope_count());
    IdsAgent ids;
    ids_get_state(&ids);
    web_jb_kv_uint(&b, &f, "packets_processed", (unsigned long long)ids.total_pkts_processed);
    web_jb_kv_uint(&b, &f, "total_alerts", (unsigned long long)ids.total_alerts);
    IdsOpenAlerts open_al;
    ids_get_open_alerts(&open_al);
    web_jb_kv_int(&b, &f, "open_alerts", open_al.total);
    web_jb_kv_int(&b, &f, "agents_online", ast.connected_agents);
    web_jb_kv_int(&b, &f, "probes_online", pst.connected);
    web_jb_kv_bool(&b, &f, "netflow_running", fst.running);
    web_jb_kv_str(&b, &f, "aegis_mode", aegis_mode_name(ags.mode));
    web_jb_kv_int(&b, &f, "aegis_pending", ags.pending_count);
    web_jb_kv_int(&b, &f, "aegis_active", ags.active_count);
    web_jb_kv_bool(&b, &f, "storage_ready", sst.ready);
    web_jb_kv_uint(&b, &f, "db_bytes", (unsigned long long)sst.db_bytes);
    web_jb_kv_int(&b, &f, "ws_clients", web_ws_client_count());

    /* What the restart did to the protection. */
    static const char *const st_name[] = {"ok", "waiting", "off", "failed"};
    RestoreReport rr;
    restore_get_report(&rr);
    int rf = 1;
    ai_buf_append_str(&b, ",\"restore\":{");
    web_jb_kv_int(&b, &rf, "started_ts", rr.started_ts);
    web_jb_kv_int(&b, &rf, "last_alive_ts", rr.last_alive_ts);
    web_jb_kv_bool(&b, &rf, "clean_stop", rr.clean_stop);
    ai_buf_append_str(&b, ",\"items\":[");
    for (int i = 0; i < rr.n; i++) {
        int g = 1;
        ai_buf_append_str(&b, i ? ",{" : "{");
        web_jb_kv_str(&b, &g, "what", rr.items[i].what);
        web_jb_kv_str(&b, &g, "state", st_name[rr.items[i].state]);
        web_jb_kv_int(&b, &g, "done", rr.items[i].done);
        web_jb_kv_int(&b, &g, "total", rr.items[i].total);
        web_jb_kv_str(&b, &g, "detail", rr.items[i].detail);
        ai_buf_append_char(&b, '}');
    }
    ai_buf_append_str(&b, "]}}");
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

static int rate_by_ip(const void *a, const void *b) {
    return strcmp(((const AtlasHostRate *)a)->ip, ((const AtlasHostRate *)b)->ip);
}

static int handle_devices_list(struct mg_connection *conn) {
    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    if (!scan) return web_send_error(conn, 500, "OOM");
    engine_runtime_get_scan(scan);
    int mirror = full_monitor_mirror_suspected();
    ArpBlockSnapshot *bsnap = (ArpBlockSnapshot *)calloc(1, sizeof(*bsnap));
    if (!bsnap) { free(scan); return web_send_error(conn, 500, "OOM"); }
    arp_block_get_snapshot(bsnap);

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"local_ip\":");
    ai_buf_append_json_str(&b, scan->local_ip);
    ai_buf_append_str(&b, ",\"gateway_ip\":");
    ai_buf_append_json_str(&b, scan->gateway_ip);
    ai_buf_append_str(&b, ",\"local_iface\":");
    ai_buf_append_json_str(&b, scan->local_iface);
    ai_buf_append_str(&b, ",\"network_range\":");
    ai_buf_append_json_str(&b, scan->network_range);
    ai_buf_appendf(&b, ",\"arp_block_ready\":%s,\"blocked_devices\":[", bsnap->engine_ok ? "true" : "false");
    for (int i = 0; i < bsnap->count; i++) {
        if (i > 0) ai_buf_append_char(&b, ',');
        ai_buf_append_char(&b, '{');
        int bf = 1;
        web_jb_kv_str(&b, &bf, "ip", bsnap->entries[i].ip);
        web_jb_kv_str(&b, &bf, "mac", bsnap->entries[i].mac);
        web_jb_kv_str(&b, &bf, "blocked_at", bsnap->entries[i].blocked_at);
        ai_buf_append_char(&b, '}');
    }
    free(bsnap);
    ai_buf_append_str(&b, "],\"devices\":[");

    PassiveHost *ph = (PassiveHost *)calloc(PASSIVE_MAX_HOSTS, sizeof(*ph));
    int pn = ph ? passive_discovery_snapshot(ph, PASSIVE_MAX_HOSTS) : 0;
    DeviceRisk *risks = calloc(MAX_DEVICES, sizeof(*risks));
    if (risks) device_risk_table(scan, risks);
    AtlasHostRate *rates = calloc(ATLAS_MAX_RATES, sizeof(*rates));
    int rn = rates ? atlas_get_host_rates(rates, ATLAS_MAX_RATES) : 0;
    qsort(rates, (size_t)rn, sizeof(*rates), rate_by_ip);

    for (int i = 0; i < scan->device_count; i++) {
        const Device *d = &scan->devices[i];
        const PassiveHost *pm = NULL;
        for (int j = 0; j < pn; j++) {
            if ((ph[j].ip[0] && strcmp(ph[j].ip, d->ip) == 0) ||
                (ph[j].mac[0] && d->mac[0] && strcasecmp(ph[j].mac, d->mac) == 0)) {
                pm = &ph[j];
                break;
            }
        }
        char psrc[96] = "";
        if (pm && pm->sources) passive_discovery_sources_string(pm->sources, psrc, (int)sizeof(psrc));

        if (i > 0) ai_buf_append_char(&b, ',');
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_str(&b, &f, "ip", d->ip);
        web_jb_kv_str(&b, &f, "mac", d->mac);
        web_jb_kv_str(&b, &f, "hostname", d->hostname);
        web_jb_kv_str(&b, &f, "vendor", d->vendor);
        web_jb_kv_str(&b, &f, "type", d->type);
        web_jb_kv_bool(&b, &f, "is_gateway", d->is_gateway);
        web_jb_kv_bool(&b, &f, "is_local", d->is_local);
        web_jb_kv_int(&b, &f, "risk", risks ? risks[i].total : 0);
        web_jb_kv_str(&b, &f, "risk_label", dossier_risk_label(risks ? risks[i].grade : DOSSIER_RISK_UNKNOWN));
        web_jb_kv_bool(&b, &f, "watched", scope_has(d->ip));
        web_jb_kv_bool(&b, &f, "arp_blocked", arp_block_is_blocked(d->ip));
        web_jb_kv_bool(&b, &f, "port_closed", switches_is_cut(d->ip));
        web_jb_kv_bool(&b, &f, "hands_off", hands_off(d->ip, d->mac));
        web_jb_kv_str(&b, &f, "visibility", device_visibility_source(d, mirror));
        web_jb_kv_bool(&b, &f, "redirected", scope_redirect_active(d->ip));   /* also when an agent sees it */
        web_jb_kv_str(&b, &f, "scope_mode", scope_host_mode_label(scope_host_mode(d->ip)));
        web_jb_kv_str(&b, &f, "passive_sources", psrc);
        web_jb_kv_str(&b, &f, "passive_os_hint", pm ? pm->os_hint : "");
        web_jb_kv_str(&b, &f, "passive_services", pm ? pm->services : "");
        web_jb_kv_ipv6(&b, &f, d->mac);
        web_jb_kv_int(&b, &f, "attack_score", risks ? risks[i].attack_score : 0);
        web_jb_kv_int(&b, &f, "risk_warden", risks ? risks[i].warden : 0);
        web_jb_kv_int(&b, &f, "risk_sonar", risks ? risks[i].sonar : 0);
        AtlasHostRate key;
        snprintf(key.ip, sizeof(key.ip), "%s", d->ip);
        const AtlasHostRate *rate = rn ? bsearch(&key, rates, (size_t)rn, sizeof(key), rate_by_ip) : NULL;
        web_jb_kv_dbl(&b, &f, "bps_in", rate ? rate->bps_in : 0.0);
        web_jb_kv_dbl(&b, &f, "bps_out", rate ? rate->bps_out : 0.0);
        int by_hand = 0;
        web_jb_kv_int(&b, &f, "zone_id", zones_of(d->ip, d->mac, &by_hand));
        web_jb_kv_bool(&b, &f, "zone_by_hand", by_hand);
        web_jb_kv_str(&b, &f, "model", pm ? pm->model : "");
        web_jb_kv_str(&b, &f, "vendor_class", pm ? pm->vendor_class : "");
        /* Only a switch that announces itself (LLDP, CDP) has these: its own name and
         * the port this machine is plugged into. Not the port of the other devices. */
        web_jb_kv_str(&b, &f, "switch_name", pm ? pm->switch_name : "");
        web_jb_kv_str(&b, &f, "switch_port", pm ? pm->switch_port : "");
        web_jb_kv_str(&b, &f, "mgmt_ip", pm ? pm->mgmt_ip : "");
        ai_buf_append_char(&b, '}');
    }
    free(ph);
    free(risks);
    free(rates);
    int scan_count = scan->scan_count;
    free(scan);
    ai_buf_append_str(&b, "],\"scan_stats\":{");
    ScanStats sst;
    scanner_get_stats(&sst);
    int sf = 1;
    web_jb_kv_int(&b, &sf, "sent", sst.sent);
    web_jb_kv_int(&b, &sf, "replies", sst.replies);
    web_jb_kv_int(&b, &sf, "neighbors", sst.neighbors);
    web_jb_kv_int(&b, &sf, "passive_hosts", sst.passive_hosts);
    web_jb_kv_int(&b, &sf, "send_errors", sst.send_errors);
    web_jb_kv_int(&b, &sf, "rounds", sst.rounds);
    web_jb_kv_int(&b, &sf, "pps", sst.pps_used);
    web_jb_kv_int(&b, &sf, "elapsed_ms", sst.elapsed_ms);
    web_jb_kv_bool(&b, &sf, "used_fallback", sst.used_fallback);
    web_jb_kv_str(&b, &sf, "last_error", sst.last_error);
    web_jb_kv_int(&b, &sf, "scan_count", scan_count);
    ai_buf_append_str(&b, "},\"scan_log\":[");
    ScanLog *slog = (ScanLog *)calloc(1, sizeof(*slog));
    if (slog) {
        scanner_get_log(slog);
        int total_lines = slog->count;
        int show = total_lines > 20 ? 20 : total_lines;
        int start = slog->write_idx - show;
        for (int i = 0; i < show; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            int idx = (start + i) % MAX_SCAN_LOG_LINES;
            if (idx < 0) idx += MAX_SCAN_LOG_LINES;
            ai_buf_append_json_str(&b, slog->lines[idx]);
        }
        free(slog);
    }
    ai_buf_append_str(&b, "]}");
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* GET /api/devices/:ip/history: since when it is known, its earlier addresses and scans.
 * Scans are stored by address. One counts only for the time this device had it. */
static int handle_device_history(struct mg_connection *conn, const char *ip) {
    enum { MAX_ADDR = 64, MAX_SCANS = 40 };
    ScanResults *scan = calloc(1, sizeof(*scan));
    ArpBlockSnapshot *blocked = calloc(1, sizeof(*blocked));
    StorageIpHistoryRecord *addr = calloc(MAX_ADDR, sizeof(*addr));
    StorageSonarScanRecord *past = calloc(MAX_SCANS, sizeof(*past));
    if (!scan || !blocked || !addr || !past) {
        free(scan); free(blocked); free(addr); free(past);
        return web_send_error(conn, 500, "OOM");
    }
    char mac[MAX_MAC_LEN] = "";
    long long first = 0, last = 0;
    engine_runtime_get_scan(scan);
    arp_block_get_snapshot(blocked);
    for (int i = 0; i < scan->device_count && !mac[0]; i++) {
        if (strcmp(scan->devices[i].ip, ip) != 0) continue;
        snprintf(mac, sizeof(mac), "%s", scan->devices[i].mac);
        first = (long long)scan->devices[i].discovered_at;
        last = (long long)scan->devices[i].last_seen;
    }
    for (int i = 0; i < blocked->count && !mac[0]; i++)
        if (strcmp(blocked->entries[i].ip, ip) == 0) snprintf(mac, sizeof(mac), "%s", blocked->entries[i].mac);
    free(scan);
    free(blocked);
    for (char *c = mac; *c; c++) *c = (char)toupper((unsigned char)*c);
    int an = mac[0] ? storage_load_ip_history(mac, addr, MAX_ADDR) : 0;   /* newest first */
    long long known = mac[0] ? (long long)storage_get_device_first_seen(mac) : 0;
    if (known > 0) first = known;

    AiBuf b;
    ai_buf_init(&b);
    int f = 1;
    ai_buf_append_char(&b, '{');
    web_jb_kv_str(&b, &f, "ip", ip);
    web_jb_kv_str(&b, &f, "mac", mac);
    web_jb_kv_int(&b, &f, "first_seen", first);
    web_jb_kv_int(&b, &f, "last_seen", last);
    ai_buf_append_str(&b, ",\"addresses\":[");
    for (int i = 0; i < an; i++) {
        int g = 1;
        ai_buf_append_str(&b, i ? ",{" : "{");
        web_jb_kv_str(&b, &g, "ip", addr[i].ip);
        web_jb_kv_int(&b, &g, "since", (long long)addr[i].seen_at);
        ai_buf_append_char(&b, '}');
    }
    ai_buf_append_str(&b, "],\"scans\":[");
    int sent = 0;
    for (int a = 0; a < (an ? an : 1) && sent < MAX_SCANS; a++) {
        long long from = an ? (long long)addr[a].seen_at : 0, to = an && a ? (long long)addr[a - 1].seen_at : 0;
        int n = storage_load_sonar_scans_of(an ? addr[a].ip : ip, past, MAX_SCANS);
        for (int i = 0; i < n && sent < MAX_SCANS; i++) {
            const StorageSonarScanRecord *s = &past[i];
            if (s->started_at < from || (to && s->started_at >= to)) continue;
            /* The scan before it may be of whoever had the address earlier. */
            int same = s->diff.prev_scan_exists && i + 1 < n && past[i + 1].started_at >= from, g = 1;
            ai_buf_append_str(&b, sent++ ? ",{" : "{");
            web_jb_kv_int(&b, &g, "ts", (long long)s->started_at);
            web_jb_kv_str(&b, &g, "ip", s->target_ip);
            web_jb_kv_int(&b, &g, "open_ports", s->open_ports);
            web_jb_kv_int(&b, &g, "vulns", s->vuln_count);
            web_jb_kv_str(&b, &g, "os_guess", s->os_guess);
            web_jb_kv_bool(&b, &g, "compared", same);
            web_jb_kv_int(&b, &g, "vulns_change", same ? s->diff.new_cves : 0);
            const int *list[2] = { s->diff.new_ports_list, s->diff.closed_ports_list };
            const int count[2] = { s->diff.new_ports_n, s->diff.closed_ports_n };
            for (int k = 0; k < 2; k++) {
                ai_buf_appendf(&b, ",\"%s\":[", k ? "closed" : "opened");
                for (int p = 0; same && p < count[k]; p++) ai_buf_appendf(&b, "%s%d", p ? "," : "", list[k][p]);
                ai_buf_append_char(&b, ']');
            }
            ai_buf_append_char(&b, '}');
        }
    }
    ai_buf_append_str(&b, "]}");
    free(addr);
    free(past);
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* ==================== Zones: where the devices are ==================== */

static void zone_json(AiBuf *b, const Zone *z, int devices) {
    int f = 1;
    ai_buf_append_char(b, '{');
    web_jb_kv_int(b, &f, "id", z->id);
    web_jb_kv_str(b, &f, "name", z->name);
    web_jb_kv_str(b, &f, "building", z->building);
    web_jb_kv_int(b, &f, "level", z->level);
    if (devices >= 0) web_jb_kv_int(b, &f, "devices", devices);
    ai_buf_append_str(b, ",\"ranges\":[");
    for (int i = 0; i < z->range_n; i++) {
        if (i) ai_buf_append_char(b, ',');
        ai_buf_append_json_str(b, z->range[i]);
    }
    ai_buf_append_str(b, "]}");
}

static int handle_zones_list(struct mg_connection *conn) {
    Zone *z = calloc(ZONE_MAX, sizeof(*z));
    ScanResults *scan = calloc(1, sizeof(*scan));
    if (!z || !scan) { free(z); free(scan); return web_send_error(conn, 500, "OOM"); }
    engine_runtime_get_scan(scan);
    int n = zones_list(z, ZONE_MAX), count[ZONE_MAX] = {0}, none = 0;
    for (int d = 0; d < scan->device_count; d++) {
        int id = zones_of(scan->devices[d].ip, scan->devices[d].mac, NULL), i = 0;
        while (i < n && z[i].id != id) i++;
        if (i < n) count[i]++; else none++;
    }
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"zones\":[");
    for (int i = 0; i < n; i++) {
        if (i) ai_buf_append_char(&b, ',');
        zone_json(&b, &z[i], count[i]);
    }
    ai_buf_appendf(&b, "],\"unassigned\":%d}", none);
    free(z);
    free(scan);
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* POST /api/zones, PUT /api/zones/:id {name, building, level, ranges[]} */
static int handle_zone_save(struct mg_connection *conn, const WebReqCtx *ctx, int id) {
    AiJsonVal *body = web_read_json(conn, 8192);
    if (!body) return web_send_error(conn, 400, "Invalid JSON");
    Zone z = {.id = id, .level = ai_json_obj_int(body, "level", 0)};
    const char *name = ai_json_obj_str(body, "name"), *bld = ai_json_obj_str(body, "building");
    const AiJsonVal *r = ai_json_obj_get(body, "ranges");
    char err[160] = "";
    if ((name && strlen(name) >= sizeof(z.name)) || (bld && strlen(bld) >= sizeof(z.building)))
        snprintf(err, sizeof(err), "Names can have at most %d characters", (int)sizeof(z.name) - 1);
    snprintf(z.name, sizeof(z.name), "%s", name ? name : "");
    snprintf(z.building, sizeof(z.building), "%s", bld ? bld : "");
    size_t n = ai_json_arr_len(r);
    if (n > ZONE_MAX_RANGES) snprintf(err, sizeof(err), "At most %d address ranges", ZONE_MAX_RANGES);
    for (size_t i = 0; i < n && !err[0]; i++) {
        const AiJsonVal *v = ai_json_arr_get(r, i);
        const char *s = v && v->type == AI_JSON_STRING ? v->u.str.s : "";
        if (strlen(s) >= ZONE_RANGE_LEN) snprintf(err, sizeof(err), "Not an address range: %.50s", s);
        snprintf(z.range[z.range_n++], ZONE_RANGE_LEN, "%s", s);
    }
    ai_json_free(body);
    int rc = err[0] ? -1 : zones_save(&z, err, sizeof(err));
    web_auth_audit(&ctx->session, ctx->client_ip, id ? "zone.update" : "zone.create", z.name, "", rc > 0 ? 200 : 400);
    if (rc < 0) return web_send_error(conn, 400, err);
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"ok\":true,\"zone\":");
    zone_json(&b, &z, -1);
    ai_buf_append_char(&b, '}');
    rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* POST /api/zones/:id/devices {macs[]}; id 0 = back to the address ranges */
static int handle_zone_assign(struct mg_connection *conn, const WebReqCtx *ctx, int id) {
    AiJsonVal *body = web_read_json(conn, 262144);
    const AiJsonVal *macs = body ? ai_json_obj_get(body, "macs") : NULL;
    size_t n = ai_json_arr_len(macs);
    int done = 0;
    for (size_t i = 0; i < n; i++) {
        const AiJsonVal *v = ai_json_arr_get(macs, i);
        if (v && v->type == AI_JSON_STRING && zones_assign(v->u.str.s, id) == 0) done++;
    }
    ai_json_free(body);
    char p[80], target[16];
    snprintf(p, sizeof(p), "{\"devices\":%zu,\"done\":%d}", n, done);
    snprintf(target, sizeof(target), "%d", id);
    web_auth_audit(&ctx->session, ctx->client_ip, "zone.assign", target, p, done || !n ? 200 : 400);
    if (!n) return web_send_error(conn, 400, "macs is required");
    if (!done) return web_send_error(conn, 400, "No device was assigned: there is no such zone, or no valid MAC address");
    char msg[96];
    snprintf(msg, sizeof(msg), "%d of %zu device%s assigned", done, n, n == 1 ? "" : "s");
    return web_send_ok(conn, msg);
}

static int handle_visibility_summary(struct mg_connection *conn) {
    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    if (!scan) return web_send_error(conn, 500, "OOM");
    engine_runtime_get_scan(scan);
    int mirror = full_monitor_mirror_suspected();
    int c_span = 0, c_agent = 0, c_flow = 0, c_mitm = 0, c_arp = 0;

    for (int i = 0; i < scan->device_count; i++) {
        const char *v = device_visibility_source(&scan->devices[i], mirror);
        if (strcmp(v, "full_dpi_span") == 0) c_span++;
        else if (strcmp(v, "endpoint_agent") == 0) c_agent++;
        else if (strcmp(v, "router_flow") == 0) c_flow++;
        else if (strcmp(v, "active_mitm") == 0) c_mitm++;
        else c_arp++;
    }
    int total = scan->device_count;
    free(scan);
    int monitored = c_span + c_agent + c_flow + c_mitm;
    int pct = (total > 0) ? (monitored * 100 / total) : 0;

    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_char(&b, '{');
    int f = 1;
    web_jb_kv_int(&b, &f, "total_devices", total);
    web_jb_kv_int(&b, &f, "monitored_devices", monitored);
    web_jb_kv_int(&b, &f, "unmonitored_devices", c_arp);
    web_jb_kv_int(&b, &f, "coverage_percent", pct);
    web_jb_kv_int(&b, &f, "full_dpi_span", c_span);
    web_jb_kv_int(&b, &f, "endpoint_agent", c_agent);
    web_jb_kv_int(&b, &f, "router_flow", c_flow);
    web_jb_kv_int(&b, &f, "active_mitm", c_mitm);
    web_jb_kv_int(&b, &f, "arp_only", c_arp);
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* ==================== Core Dispatcher ==================== */

int web_api_handle_core(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    /* Auth & Setup */
    if (strcmp(u, "/api/setup/status") == 0 && strcmp(m, "GET") == 0)
        return handle_setup_status(conn);
    if (strcmp(u, "/api/setup/init") == 0 && strcmp(m, "POST") == 0)
        return handle_setup_init(conn, ctx);
    if (strcmp(u, "/api/auth/login") == 0 && strcmp(m, "POST") == 0)
        return handle_auth_login(conn, ctx);
    if (strcmp(u, "/api/auth/logout") == 0 && strcmp(m, "POST") == 0)
        return handle_auth_logout(conn, ctx);
    if (strcmp(u, "/api/auth/me") == 0 && strcmp(m, "GET") == 0)
        return handle_auth_me(conn, ctx);

    if (strcmp(m, "POST") == 0 && (strcmp(u, "/api/auth/password") == 0 || strcmp(u, "/api/auth/totp/new") == 0 ||
                                   strcmp(u, "/api/auth/totp/enable") == 0 || strcmp(u, "/api/auth/totp/disable") == 0))
        return handle_own_account(conn, ctx);

    /* RBAC User Management (Admin only) */
    if (strcmp(u, "/api/users") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (strcmp(m, "GET") == 0) {
            enum { USERS_MAX = 512 };
            StorageWebUser *users = calloc(USERS_MAX, sizeof(*users));
            if (!users) return web_send_error(conn, 500, "OOM");
            int n = storage_web_user_list(users, USERS_MAX);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"users\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "id", users[i].id);
                web_jb_kv_str(&b, &f, "username", users[i].username);
                web_jb_kv_str(&b, &f, "role", users[i].role);
                web_jb_kv_int(&b, &f, "created_at", (long long)users[i].created_at);
                web_jb_kv_int(&b, &f, "last_login", (long long)users[i].last_login);
                web_jb_kv_bool(&b, &f, "two_step", users[i].totp_secret[0] != 0);
                ai_buf_append_char(&b, '}');
            }
            free(users);
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *un = ai_json_obj_str(body, "username");
            const char *pw = ai_json_obj_str(body, "password");
            const char *role = ai_json_obj_str(body, "role");
            char err[160] = "";
            int rc = web_auth_create_user(un ? un : "", pw ? pw : "", role ? role : "analyst", err, sizeof(err));
            web_auth_audit(&ctx->session, ctx->client_ip, "users.create", un ? un : "", role ? role : "analyst", rc == 0 ? 201 : 400);
            ai_json_free(body);
            if (rc != 0) return web_send_error(conn, 400, err[0] ? err : "Unable to create user");
            return web_send_ok(conn, "User created");
        }
        if (strcmp(m, "PATCH") == 0) {
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *un = ai_json_obj_str(body, "username");
            const char *pw = ai_json_obj_str(body, "password"), *role = ai_json_obj_str(body, "role");
            int off = ai_json_obj_bool(body, "two_step_off", 0);
            char err[160] = "", what[96];
            int rc = web_auth_update_user(&ctx->session, un ? un : "", role, pw, off, err, sizeof(err));
            snprintf(what, sizeof(what), "%.16s%s%s", role ? role : "", pw ? " password" : "", off ? " two_step_off" : "");
            web_auth_audit(&ctx->session, ctx->client_ip, "users.update", un ? un : "", what, rc == 0 ? 200 : 400);
            ai_json_free(body);
            return rc == 0 ? web_send_ok(conn, "User changed") : web_send_error(conn, 400, err);
        }
        if (strcmp(m, "DELETE") == 0) {
            char un[64] = "", err[160] = "";
            web_get_query_param(conn, "username", un, sizeof(un));
            int rc = web_auth_delete_user(&ctx->session, un, err, sizeof(err));
            web_auth_audit(&ctx->session, ctx->client_ip, "users.delete", un, "", rc == 0 ? 200 : 400);
            return rc == 0 ? web_send_ok(conn, "User deleted") : web_send_error(conn, 400, err);
        }
    }

    /* System */
    if (strcmp(u, "/api/system/status") == 0 && strcmp(m, "GET") == 0)
        return handle_system_status(conn);

    if (strcmp(u, "/api/system/ifaces") == 0 && strcmp(m, "GET") == 0) {
        PlatformIface list[32];
        int n = platform_list_interfaces(list, 32);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"interfaces\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "name", list[i].name);
            web_jb_kv_str(&b, &f, "ip", list[i].ip);
            web_jb_kv_str(&b, &f, "mac", list[i].mac);
            web_jb_kv_str(&b, &f, "cidr", list[i].cidr);
            web_jb_kv_str(&b, &f, "kind", list[i].kind);
            web_jb_kv_str(&b, &f, "operstate", list[i].operstate);
            web_jb_kv_bool(&b, &f, "is_up", list[i].is_up);
            web_jb_kv_bool(&b, &f, "is_default", list[i].is_default);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/system/iface") == 0 && strcmp(m, "PUT") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *iface = ai_json_obj_str(body, "iface");
        if (!iface || !iface[0] || !platform_iface_is_valid(iface)) {
            ai_json_free(body);
            return web_send_error(conn, 400, "Valid network interface name required");
        }
        char ifcopy[64];
        snprintf(ifcopy, sizeof(ifcopy), "%s", iface);
        ai_json_free(body);

        int was_on = (!demo_is_active() && full_monitor_is_on());
        if (was_on) {
            scope_clear_redirects();   /* chosen on the network we leave */
            scope_capture_stop_all();
        }
        ash_settings_set("capture_iface", ifcopy);
        scanner_set_interface(ifcopy);
        passive_discovery_set_listener_iface(ifcopy);
        arbiter_set_iface(ifcopy);
        full_monitor_set_interface(ifcopy);
        if (was_on) {
            full_monitor_start(ifcopy);
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "system.iface_switch", ifcopy, "", 200);
        return web_send_ok(conn, "Capture interface switched");
    }

    if (strcmp(u, "/api/system/ca.crt") == 0 && strcmp(m, "GET") == 0) {
        WebTlsInfo ti;
        web_tls_get_info(&ti);
        if (!ti.ca_cert_path[0]) return web_send_error(conn, 404, "CA certificate not ready");
        return web_send_file_download(conn, ti.ca_cert_path, "application/x-x509-ca-cert", "ashwire-root-ca.crt");
    }

    if (strcmp(u, "/api/system/tls-cert") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, WEB_MAX_UPLOAD_DOC);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *cert = ai_json_obj_str(body, "cert_pem");
        const char *key = ai_json_obj_str(body, "key_pem");
        char err[160] = "";
        int rc = web_tls_install_custom(cert ? cert : "", cert ? strlen(cert) : 0,
                                        key ? key : "", key ? strlen(key) : 0,
                                        err, sizeof(err));
        ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "system.tls_cert_install", "tls", "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, err[0] ? err : "Invalid TLS certificate");
        return web_send_ok(conn, "Custom TLS certificate installed (restart engine to apply)");
    }

    if (strcmp(u, "/api/system/backup") == 0 && strcmp(m, "GET") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        /* It holds password hashes and probe keys: a directory only we can enter. */
        char dir[] = "/tmp/ashwire_backup_XXXXXX", tmp[64];
        if (!mkdtemp(dir)) return web_send_error(conn, 500, "Database backup failed");
        snprintf(tmp, sizeof(tmp), "%s/ashwire.db", dir);
        if (storage_backup_to(tmp) != 0) {
            unlink(tmp);
            rmdir(dir);
            return web_send_error(conn, 500, "Database backup failed");
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "system.backup", "ashwire.db", "", 200);
        int rc = web_send_file_download(conn, tmp, "application/x-sqlite3", "ashwire-backup.db");
        unlink(tmp);
        rmdir(dir);
        return rc;
    }

    if (strcmp(u, "/api/system/restore") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (strcmp(m, "GET") == 0)
            return web_send_json(conn, 200, storage_restore_pending() ? "{\"pending\":true}" : "{\"pending\":false}");
        char err[160] = "Nothing is waiting to be restored";
        int rc;
        if (strcmp(m, "DELETE") == 0) {
            rc = storage_restore_cancel();
        } else if (strcmp(m, "POST") == 0) {
            const struct mg_request_info *ri = mg_get_request_info(conn);
            RestoreUpload up = { conn, ri ? ri->content_length : -1 };
            if (up.left <= 0) return web_send_error(conn, 400, "Send the backup file as the request body");
            if (up.left > (long long)(256LL * 1024LL * 1024LL))
                return web_send_error(conn, 413, "Backup file exceeds 256 MB limit");
            rc = storage_restore_stage(restore_read, &up, err, sizeof(err));
        } else return web_send_error(conn, 405, "Method not allowed");
        web_auth_audit(&ctx->session, ctx->client_ip, strcmp(m, "POST") == 0 ? "system.restore" : "system.restore_cancel",
                       "ashwire.db", "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, err);
        return web_send_ok(conn, strcmp(m, "POST") == 0
            ? "Backup accepted. Restart Ashwire to use it. If moving to a new machine, re-enroll remote agents/probes because TLS keys are not included in the DB backup."
            : "Restore cancelled");
    }

    if (strcmp(u, "/api/system/retention") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        int days = ai_json_obj_int(body, "keep_days", 90);
        ai_json_free(body);
        if (days < 1 || days > 3650) return web_send_error(conn, 400, "keep_days must be 1..3650");
        ash_settings_set_int("retention_days", days);
        int rc = storage_apply_retention(days);
        char p[64]; snprintf(p, sizeof(p), "{\"keep_days\":%d}", days);
        web_auth_audit(&ctx->session, ctx->client_ip, "system.retention", "ashwire.db", p, rc == 0 ? 200 : 500);
        return web_send_ok(conn, "Retention applied");
    }

    if (strcmp(u, "/api/audit-log") == 0 && strcmp(m, "GET") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int limit = web_get_query_int(conn, "limit", 100);
        int offset = web_get_query_int(conn, "offset", 0);
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;
        StorageAuditRecord *recs = (StorageAuditRecord *)calloc((size_t)limit, sizeof(*recs));
        if (!recs) return web_send_error(conn, 500, "Out of memory");
        int n = storage_audit_load(recs, limit, offset);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"items\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "id", recs[i].id);
            web_jb_kv_int(&b, &f, "ts", (long long)recs[i].ts);
            web_jb_kv_str(&b, &f, "username", recs[i].username);
            web_jb_kv_str(&b, &f, "client_ip", recs[i].client_ip);
            web_jb_kv_str(&b, &f, "action", recs[i].action);
            web_jb_kv_str(&b, &f, "target", recs[i].target);
            web_jb_kv_str(&b, &f, "params", recs[i].params_json);
            web_jb_kv_int(&b, &f, "result_code", recs[i].result_code);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(recs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    /* Discovery, Visibility & Scope */
    if (strcmp(u, "/api/devices") == 0 && strcmp(m, "GET") == 0)
        return handle_devices_list(conn);

    if (strcmp(u, "/api/visibility/summary") == 0 && strcmp(m, "GET") == 0)
        return handle_visibility_summary(conn);

    if (strcmp(u, "/api/devices/scan") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 8192);
        if (body) {
            const char *iface = ai_json_obj_str(body, "iface");
            const char *cidr = ai_json_obj_str(body, "cidr");
            int pps = ai_json_obj_int(body, "pps", 0);
            if (iface && iface[0] && !demo_is_active() && !platform_iface_is_valid(iface)) {
                ai_json_free(body);
                return web_send_error(conn, 400, "There is no network interface with this name");
            }
            if (iface) scanner_set_interface(iface);
            if (cidr) scanner_set_cidr(cidr);
            if (pps > 0) scanner_set_pps(pps);
            ai_json_free(body);
        }
        int cnt = 0;
        if (!demo_is_active()) {
            cnt = scanner_full_scan_wait(12000);
            engine_runtime_refresh_scan();
        } else {
            cnt = scanner_full_scan();
            engine_runtime_refresh_scan();
        }
        char wsp[96];
        snprintf(wsp, sizeof(wsp), "{\"device_count\":%d}", cnt > 0 ? cnt : 0);
        web_ws_publish(WS_CH_DEVICES, "devices_updated", wsp);
        web_auth_audit(&ctx->session, ctx->client_ip, "devices.scan", "", "", 200);
        return handle_devices_list(conn);
    }

    if (strcmp(u, "/api/zones") == 0 && strcmp(m, "GET") == 0) return handle_zones_list(conn);
    if (strncmp(u, "/api/zones", 10) == 0 && (!u[10] || u[10] == '/')) {
        if (!require_admin(conn, ctx)) return 403;
        if (!u[10]) return strcmp(m, "POST") == 0 ? handle_zone_save(conn, ctx, 0) : web_send_error(conn, 405, "Method not allowed");
        char *end;
        long id = strtol(u + 11, &end, 10);
        if (end == u + 11 || id < 0 || id > 1000000) return web_send_error(conn, 404, "There is no such zone");
        if (strcmp(end, "/devices") == 0 && strcmp(m, "POST") == 0) return handle_zone_assign(conn, ctx, (int)id);
        if (!*end && id > 0 && strcmp(m, "PUT") == 0) return handle_zone_save(conn, ctx, (int)id);
        if (!*end && strcmp(m, "DELETE") == 0) {
            int gone = zones_delete((int)id);
            web_auth_audit(&ctx->session, ctx->client_ip, "zone.delete", u + 11, "", gone ? 200 : 404);
            return gone ? web_send_ok(conn, "Zone deleted. Its devices are kept") : web_send_error(conn, 404, "There is no such zone");
        }
        return web_send_error(conn, 405, "Method not allowed");
    }

    if (strcmp(u, "/api/scope/watchlist") == 0 && strcmp(m, "GET") == 0) {
        char (*ips)[MAX_IP_LEN] = calloc(SCOPE_LIST_MAX, sizeof(*ips));
        if (!ips) return web_send_error(conn, 500, "OOM");
        int n = scope_list(ips, SCOPE_LIST_MAX);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ips\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_json_str(&b, ips[i]);
        }
        free(ips);
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/scope/watchlist") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 16384);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *ip = ai_json_obj_str(body, "ip");
        int add_all = ai_json_obj_bool(body, "all", 0);
        if (add_all) {
            ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
            char (*ips)[MAX_IP_LEN] = calloc(MAX_DEVICES, sizeof(*ips));
            if (scan && ips) {
                engine_runtime_get_scan(scan);
                for (int i = 0; i < scan->device_count; i++) snprintf(ips[i], sizeof(ips[i]), "%s", scan->devices[i].ip);
                scope_add_many((const char (*)[MAX_IP_LEN])ips, scan->device_count, 1);
            }
            free(ips);
            free(scan);
            web_auth_audit(&ctx->session, ctx->client_ip, "scope.add_all", "*", "", 200);
        } else if (ip && ip[0]) {
            scope_add(ip);
            web_auth_audit(&ctx->session, ctx->client_ip, "scope.add", ip, "", 200);
        }
        ai_json_free(body);
        return web_send_ok(conn, "Watchlist updated");
    }

    if (strncmp(u, "/api/scope/watchlist/", 21) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        const char *ip = u + 21;
        if (strcmp(ip, "all") == 0) scope_clear();
        else scope_remove(ip);
        redirect_refresh(0);   /* give the device its direct route back now */
        web_auth_audit(&ctx->session, ctx->client_ip, "scope.remove", ip, "", 200);
        return web_send_ok(conn, "Removed from watchlist");
    }

    if (strncmp(u, "/api/devices/", 13) == 0 && strcmp(m, "GET") == 0) {
        const char *end = strstr(u + 13, "/history");
        if (end && !end[8] && end > u + 13 && end - (u + 13) < MAX_IP_LEN) {
            char ip[MAX_IP_LEN];
            snprintf(ip, sizeof(ip), "%.*s", (int)(end - (u + 13)), u + 13);
            return handle_device_history(conn, ip);
        }
    }

    /* /api/devices/:ip/arp-block  and  /api/devices/:ip/mitm */
    if (strncmp(u, "/api/devices/", 13) == 0 && strcmp(m, "POST") == 0) {
        const char *rest = u + 13;
        const char *slash = strchr(rest, '/');
        if (slash && slash > rest) {
            char ip[MAX_IP_LEN];
            size_t iplen = (size_t)(slash - rest);
            if (iplen >= sizeof(ip)) iplen = sizeof(ip) - 1;
            memcpy(ip, rest, iplen);
            ip[iplen] = '\0';
            const char *act = slash + 1;

            if (strcmp(act, "arp-block") == 0) {
                if (!require_admin(conn, ctx)) return 403;
                AiJsonVal *body = web_read_json(conn, 4096);
                int blk = ai_json_obj_bool(body, "block", 1);
                const char *mac = ai_json_obj_str(body, "mac");
                int rc = arp_block_set(ip, mac ? mac : "", blk);   /* in the demo nothing is sent */
                if (rc >= 0) aegis_admin_took_over(AEGIS_ACT_ARP_BLOCK, ip, NULL);
                ai_json_free(body);
                char p[64]; snprintf(p, sizeof(p), "{\"block\":%s}", blk ? "true" : "false");
                web_auth_audit(&ctx->session, ctx->client_ip, "device.arp_block", ip, p, rc >= 0 ? 200 : 500);
                if (rc == ARP_BLOCK_HANDS_OFF) return web_send_error(conn, 409, HANDS_OFF_WHY);
                if (rc == ARP_BLOCK_FAR) return web_send_error(conn, 409, "This device is in another network. ARP does not reach it from here: block it at its switch, or listen with a card in that network");
                if (rc < 0) return web_send_error(conn, 500, "ARP black-hole engine unavailable (root/CAP_NET_RAW required)");
                return web_send_ok(conn, blk ? "Device isolated via ARP black-hole" : "Device unblocked");
            }
            if (strcmp(act, "switch") == 0) {          /* its port at the switch: find, close, open */
                if (!require_admin(conn, ctx)) return 403;
                AiJsonVal *body = web_read_json(conn, 4096);
                const char *what = ai_json_obj_str(body, "do"), *given = ai_json_obj_str(body, "mac");
                char todo[12], mac[MAX_MAC_LEN], err[300] = "", said[400];
                snprintf(todo, sizeof(todo), "%s", what ? what : "");
                snprintf(mac, sizeof(mac), "%s", given ? given : "");
                const int shared = ai_json_obj_bool(body, "shared", 0);
                ai_json_free(body);
                SwitchPlace p = {0};
                int rc = -1;
                if (demo_is_active()) snprintf(err, sizeof(err), "Not in the demo network");
                else if (!strcmp(todo, "find")) rc = switches_find(ip, mac, &p, err, sizeof(err));
                else if (!strcmp(todo, "close")) rc = switches_cut(ip, mac, shared, 0, &p, err, sizeof(err));
                else if (!strcmp(todo, "open")) rc = switches_release(ip, err, sizeof(err));
                else snprintf(err, sizeof(err), "find, close or open");
                if (strcmp(todo, "find")) {
                    snprintf(said, sizeof(said), "{\"do\":\"%s\",\"switch\":%d,\"ifindex\":%d}", !strcmp(todo, "close") ? "close" : "open", p.switch_id, p.ifindex);
                    web_auth_audit(&ctx->session, ctx->client_ip, "device.switch_port", ip, said, rc == 0 ? 200 : 409);
                }
                if (rc != 0) return web_send_error(conn, 409, err);
                AiBuf b;
                ai_buf_init(&b);
                ai_buf_append_str(&b, "{\"ok\":true");
                int f = 0;
                web_jb_kv_str(&b, &f, "switch", p.switch_name);
                web_jb_kv_str(&b, &f, "port", p.port);
                web_jb_kv_str(&b, &f, "note", p.note);
                web_jb_kv_int(&b, &f, "devices", p.devices);
                web_jb_kv_str(&b, &f, "refuse", p.refuse);
                ai_buf_append_char(&b, '}');
                rc = web_send_buf(conn, 200, &b);
                ai_buf_free(&b);
                return rc;
            }
            if (strcmp(act, "mitm") == 0) {
                if (!require_admin(conn, ctx)) return 403;
                AiJsonVal *body = web_read_json(conn, 4096);
                int enable = ai_json_obj_bool(body, "enable", 1);
                ai_json_free(body);
                ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
                if (!scan) return web_send_error(conn, 500, "OOM");
                engine_runtime_get_scan(scan);
                int ok = 1;
                const char *refuse = NULL;
                if (!demo_is_active() && enable) {
                    if (scope_capture_policy() == CAPTURE_MIRROR)
                        refuse = "Capture mode is SPAN / Mirror, which never redirects traffic. Change it in Settings first";
                    else if (!strcmp(ip, scan->gateway_ip) || !strcmp(ip, scan->local_ip))
                        refuse = "The router and this machine cannot be redirected";
                    else if (!networks_on_link(scan->local_iface, ip))
                        refuse = "This device is in another network. ARP does not reach it from here: a mirror port shows its traffic";
                    else if (hands_off(ip, NULL))
                        refuse = HANDS_OFF_WHY;
                    else if (scope_set_redirect(ip, 1) != 0)
                        refuse = "The watchlist is full";
                    else {
                        if (full_monitor_is_on()) scope_capture_refresh(scan, 1);
                        else scope_capture_start(scan, 0);
                        for (int w = 0; w < 150 && full_monitor_get_mode() == 0; w++)
                            platform_sleep_ms(10);
                        if (full_monitor_get_mode() == 0) ok = 0;
                    }
                } else if (demo_is_active()) {
                    scope_set_redirect(ip, enable);
                } else {
                    /* Only this device; capture and the other devices go on. */
                    if (scope_capture_policy() == CAPTURE_REDIRECT) scope_remove(ip);
                    else scope_set_redirect(ip, 0);
                    scope_capture_refresh(scan, 0);
                }
                int has_pol = (!enable && arbiter_has_host_policy(ip));
                free(scan);
                if (refuse) return web_send_error(conn, 409, refuse);
                char p[64]; snprintf(p, sizeof(p), "{\"enable\":%s}", enable ? "true" : "false");
                web_auth_audit(&ctx->session, ctx->client_ip, "device.mitm", ip, p, ok ? 200 : 500);
                if (!ok) return web_send_error(conn, 500, "Active MITM capture requires root or CAP_NET_RAW (start ashwire with sudo)");
                return web_send_ok(conn, enable ? "Active MITM capture started"
                                                : (has_pol ? "ARP redirection stopped (active Arbiter rules on this host remain saved but need redirection to enforce)"
                                                           : "Active MITM capture stopped for this device"));
            }
        }
    }

    /* SENSORS Hub */
    if (strcmp(u, "/api/sensors/agent-server") == 0) {
        if (strcmp(m, "GET") == 0) {
            AgentServerStats st;
            agent_server_get_stats(&st);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "running", st.running);
            web_jb_kv_int(&b, &f, "port", st.port);
            web_jb_kv_bool(&b, &f, "mtls_required", st.mtls_required);
            web_jb_kv_int(&b, &f, "connected_agents", st.connected_agents);
            web_jb_kv_int(&b, &f, "mtls_agents", st.mtls_agents);
            web_jb_kv_int(&b, &f, "total_agents", st.total_agents);
            web_jb_kv_uint(&b, &f, "events_rx", (unsigned long long)st.events_rx);
            web_jb_kv_uint(&b, &f, "alerts_raised", (unsigned long long)st.alerts_raised);
            web_jb_kv_uint(&b, &f, "refused", (unsigned long long)st.refused);
            web_jb_kv_int(&b, &f, "max_agents", AGENT_MAX_HOSTS);
            web_jb_kv_str(&b, &f, "token", ctx->is_admin ? st.token : "");
            web_jb_kv_str(&b, &f, "cert_fp", st.cert_fp);
            web_jb_kv_str(&b, &f, "ca_fp", st.ca_fp);
            web_jb_kv_str(&b, &f, "status", st.status);
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            int start = ai_json_obj_bool(body, "start", 1);
            int port = ai_json_obj_int(body, "port", 9444);
            const char *tok = ai_json_obj_str(body, "token");
            int rc = 0;
            if (start) rc = agent_server_start("0.0.0.0", port, (tok && tok[0]) ? tok : NULL);
            else agent_server_stop();
            if (rc == 0) restore_note_agent_listener(start ? port : 0);
            if (rc == 0 && start && tok && tok[0] && !demo_is_active()) agent_server_save_token();
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, start ? "sensors.agent_start" : "sensors.agent_stop", "agent_server", "", rc == 0 ? 200 : 500);
            if (rc != 0) return web_send_error(conn, 500, "Failed to start agent listener");
            return web_send_ok(conn, start ? "Agent listener started" : "Agent listener stopped");
        }
    }

    if (strcmp(u, "/api/sensors/agents") == 0 && strcmp(m, "GET") == 0) {
        AgentHostInfo *agents = (AgentHostInfo *)calloc(AGENT_MAX_HOSTS, sizeof(*agents));
        if (!agents) return web_send_error(conn, 500, "Out of memory");
        int n = agent_server_get_agents(agents, AGENT_MAX_HOSTS);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"agents\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "connected", agents[i].connected);
            web_jb_kv_str(&b, &f, "agent_id", agents[i].agent_id);
            web_jb_kv_str(&b, &f, "hostname", agents[i].hostname);
            web_jb_kv_str(&b, &f, "os", agents[i].os);
            web_jb_kv_str(&b, &f, "ip", agents[i].ip);
            web_jb_kv_str(&b, &f, "reported_ip", agents[i].reported_ip);
            web_jb_kv_str(&b, &f, "mac", agents[i].mac);
            web_jb_kv_bool(&b, &f, "mtls_verified", agents[i].mtls_verified);
            web_jb_kv_str(&b, &f, "cert_serial", agents[i].cert_serial);
            web_jb_kv_str(&b, &f, "cert_cn", agents[i].cert_cn);
            web_jb_kv_str(&b, &f, "telemetry_mode", agents[i].telemetry_mode);
            web_jb_kv_uint(&b, &f, "active_conns", agents[i].active_conns);
            web_jb_kv_uint(&b, &f, "listen_ports", agents[i].listen_ports);
            web_jb_kv_uint(&b, &f, "events_rx", (unsigned long long)agents[i].events_rx);
            web_jb_kv_uint(&b, &f, "alerts_raised", (unsigned long long)agents[i].alerts_raised);
            web_jb_kv_uint(&b, &f, "tx_bytes", (unsigned long long)agents[i].tx_bytes);
            web_jb_kv_uint(&b, &f, "rx_bytes", (unsigned long long)agents[i].rx_bytes);
            web_jb_kv_int(&b, &f, "last_seen", (long long)agents[i].last_seen);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(agents);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sensors/agents/forget") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 1024);
        const char *v = body ? ai_json_obj_str(body, "agent_id") : NULL;
        char id[48] = "";
        if (v) snprintf(id, sizeof(id), "%.47s", v);
        if (body) ai_json_free(body);
        int rc = agent_server_forget(id);
        if (rc == -2) return web_send_error(conn, 409, "Agent is still connected");
        if (rc != 0) return web_send_error(conn, 404, "Agent not found");
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.agent_forget", id, "", 200);
        return web_send_ok(conn, "Agent record removed");
    }

    if (strcmp(u, "/api/sensors/agents/events") == 0 && strcmp(m, "GET") == 0) {
        AgentExecEvent *evs = (AgentExecEvent *)calloc(AGENT_MAX_EXEC_EVENTS, sizeof(AgentExecEvent));
        if (!evs) return web_send_error(conn, 500, "Out of memory");
        int n = agent_server_get_exec_events(evs, AGENT_MAX_EXEC_EVENTS);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"count\":%d,\"events\":[", n);
        for (int i = 0; i < n; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "ts", (long long)evs[i].ts);
            web_jb_kv_str(&b, &f, "hostname", evs[i].hostname);
            web_jb_kv_str(&b, &f, "agent_ip", evs[i].agent_ip);
            web_jb_kv_uint(&b, &f, "pid", evs[i].pid);
            web_jb_kv_uint(&b, &f, "ppid", evs[i].ppid);
            web_jb_kv_str(&b, &f, "proc", evs[i].proc);
            web_jb_kv_str(&b, &f, "pproc", evs[i].pproc);
            web_jb_kv_str(&b, &f, "user", evs[i].user);
            web_jb_kv_str(&b, &f, "exe", evs[i].exe);
            web_jb_kv_str(&b, &f, "cmdline", evs[i].cmdline);
            web_jb_kv_str(&b, &f, "sha256", evs[i].sha256);
            web_jb_kv_bool(&b, &f, "suspicious", evs[i].suspicious);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(evs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    /* Faz 3: Persistent Local CA & Per-Agent mTLS Certificate Management */
    if (strcmp(u, "/api/sensors/pki") == 0 && strcmp(m, "GET") == 0) {
        SensorCaInfo ci;
        sensor_ca_get_info(&ci);
        SensorCertRecord *certs = (SensorCertRecord *)calloc(SENSOR_CA_MAX_CERTS, sizeof(SensorCertRecord));
        int n = certs ? sensor_ca_list_certs(certs, 1000) : 0;      /* the newest; revoking works by name for all */
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ca\":{");
        int f = 1;
        web_jb_kv_bool(&b, &f, "ready", ci.ready);
        web_jb_kv_bool(&b, &f, "mtls_required", ci.mtls_required);
        web_jb_kv_int(&b, &f, "issued_count", ci.issued_count);
        web_jb_kv_int(&b, &f, "active_count", ci.active_count);
        web_jb_kv_int(&b, &f, "revoked_count", ci.revoked_count);
        web_jb_kv_int(&b, &f, "pending_tokens", ci.pending_tokens);
        web_jb_kv_str(&b, &f, "ca_fp", ci.ca_fp);
        web_jb_kv_str(&b, &f, "server_fp", ci.server_fp);
        ai_buf_append_str(&b, "},\"certs\":[");
        for (int i = 0; i < n; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int cf = 1;
            web_jb_kv_str(&b, &cf, "serial", certs[i].serial);
            web_jb_kv_str(&b, &cf, "cn", certs[i].cn);
            web_jb_kv_int(&b, &cf, "issued_at", (long long)certs[i].issued_at);
            web_jb_kv_int(&b, &cf, "expires_at", (long long)certs[i].expires_at);
            web_jb_kv_bool(&b, &cf, "revoked", certs[i].revoked);
            web_jb_kv_int(&b, &cf, "revoked_at", (long long)certs[i].revoked_at);
            web_jb_kv_str(&b, &cf, "reason", certs[i].reason);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(certs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sensors/pki/config") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 2048);
        int req = body ? ai_json_obj_bool(body, "mtls_required", 0) : 0;
        if (body) ai_json_free(body);
        sensor_ca_set_mtls_required(req);
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.pki_config",
                       req ? "mtls_required=1" : "mtls_required=0", "", 200);
        return web_send_ok(conn, req ? "mTLS client certificates enforced" : "mTLS client certificates optional");
    }

    if (strcmp(u, "/api/sensors/pki/token") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 2048);
        const char *label = body ? ai_json_obj_str(body, "label") : NULL;
        int ttl = body ? ai_json_obj_int(body, "ttl_sec", 900) : 900;
        char tok[65] = "", lbl_cp[64] = "";
        snprintf(lbl_cp, sizeof(lbl_cp), "%.63s", (label && label[0]) ? label : "agent");
        if (body) ai_json_free(body);
        if (sensor_ca_create_enroll_token(lbl_cp, ttl, tok, sizeof(tok)) != 0)
            return web_send_error(conn, 500, "Failed to mint one-time enrollment token");
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.pki_token", lbl_cp, "", 200);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", 1);
        web_jb_kv_str(&b, &f, "token", tok);
        web_jb_kv_str(&b, &f, "label", lbl_cp);
        web_jb_kv_int(&b, &f, "ttl_sec", ttl);
        ai_buf_append_char(&b, '}');
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sensors/pki/enroll") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 16384);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *cn = ai_json_obj_str(body, "cn");
        const char *csr = ai_json_obj_str(body, "csr_pem");
        const char *etok = ai_json_obj_str(body, "enroll_token");
        char lbl_from_tok[64] = "";
        int authed = 0;
        if (etok && etok[0]) {
            if (sensor_ca_consume_enroll_token(etok, lbl_from_tok, sizeof(lbl_from_tok)) == 0)
                authed = 1;
        } else if (ctx->authenticated && ctx->is_admin) {
            authed = 1;
        }
        if (!authed) {
            ai_json_free(body);
            return web_send_error(conn, ctx->authenticated ? 403 : 401,
                                  "Admin role or valid one-time enroll_token required");
        }
        char use_cn[64];
        snprintf(use_cn, sizeof(use_cn), "%.63s",
                 (cn && cn[0]) ? cn : (lbl_from_tok[0] ? lbl_from_tok : "ashwire-agent"));

        char *cert_pem = (char *)calloc(1, 8192);
        char *key_pem  = (char *)calloc(1, 8192);
        char *ca_pem   = (char *)calloc(1, 8192);
        char serial[40] = "";
        int ok = -1;
        if (cert_pem && key_pem && ca_pem) {
            if (csr && csr[0]) {
                ok = sensor_ca_sign_csr(use_cn, csr, cert_pem, 8192, ca_pem, 8192, serial, sizeof(serial));
            } else {
                ok = sensor_ca_issue_client_cert(use_cn, cert_pem, 8192, key_pem, 8192,
                                                 ca_pem, 8192, serial, sizeof(serial));
            }
        }
        ai_json_free(body);
        if (ok != 0) {
            free(cert_pem); free(key_pem); free(ca_pem);
            return web_send_error(conn, 400, "Certificate enrollment / CSR signing failed");
        }
        if (ctx->authenticated) {
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.pki_enroll", use_cn, "", 200);
        } else {
            StorageWebSession tok_s;
            memset(&tok_s, 0, sizeof(tok_s));
            snprintf(tok_s.username, sizeof(tok_s.username), "enroll-token");
            web_auth_audit(&tok_s, ctx->client_ip, "sensors.pki_enroll", use_cn, "", 200);
        }
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", 1);
        web_jb_kv_str(&b, &f, "serial", serial);
        web_jb_kv_str(&b, &f, "cn", use_cn);
        web_jb_kv_str(&b, &f, "cert_pem", cert_pem);
        if (key_pem[0]) web_jb_kv_str(&b, &f, "key_pem", key_pem);
        web_jb_kv_str(&b, &f, "ca_pem", ca_pem);
        ai_buf_append_char(&b, '}');
        free(cert_pem); free(key_pem); free(ca_pem);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sensors/pki/ca.crt") == 0 && strcmp(m, "GET") == 0) {
        char ca_pem[8192] = "";
        if (sensor_ca_read_ca_pem(ca_pem, sizeof(ca_pem)) != 0 || !ca_pem[0])
            return web_send_error(conn, 503, "Sensor Local CA not initialized");
        return web_send_mem_download(conn, ca_pem, strlen(ca_pem),
                                     "application/x-x509-ca-cert", "ashwire-sensor-ca.crt");
    }

    if (strcmp(u, "/api/sensors/pki/revoke") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 2048);
        const char *target = body ? ai_json_obj_str(body, "target") : NULL;
        const char *reason = body ? ai_json_obj_str(body, "reason") : NULL;
        char t_cp[64] = "", r_cp[64] = "";
        if (target) snprintf(t_cp, sizeof(t_cp), "%.63s", target);
        if (reason) snprintf(r_cp, sizeof(r_cp), "%.63s", reason);
        if (body) ai_json_free(body);
        if (!t_cp[0]) return web_send_error(conn, 400, "target (serial or CN) required");
        if (sensor_ca_revoke(t_cp, r_cp[0] ? r_cp : "Revoked from Sensors console") != 0)
            return web_send_error(conn, 404, "Certificate not found");
        agent_server_disconnect_revoked();
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.pki_revoke", t_cp, "", 200);
        return web_send_ok(conn, "Certificate revoked and active agent sessions terminated");
    }

    if (strcmp(u, "/api/sensors/flows") == 0) {
        if (strcmp(m, "GET") == 0) {
            FlowCollectorStats st;
            flow_collector_get_stats(&st);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "running", st.running);
            web_jb_kv_int(&b, &f, "netflow_port", st.netflow_port);
            web_jb_kv_int(&b, &f, "sflow_port", st.sflow_port);
            web_jb_kv_uint(&b, &f, "flows_v5", (unsigned long long)st.flows_v5);
            web_jb_kv_uint(&b, &f, "flows_v9", (unsigned long long)st.flows_v9);
            web_jb_kv_uint(&b, &f, "flows_ipfix", (unsigned long long)st.flows_ipfix);
            web_jb_kv_uint(&b, &f, "flows_sflow", (unsigned long long)st.flows_sflow);
            web_jb_kv_uint(&b, &f, "flows_ipv6", (unsigned long long)st.flows_ipv6);
            web_jb_kv_uint(&b, &f, "dropped_unauthorized", (unsigned long long)st.dropped_unauthorized);
            web_jb_kv_int(&b, &f, "observed_hosts", st.observed_hosts);
            web_jb_kv_int(&b, &f, "allowlist_count", st.allowlist_count);
            web_jb_kv_str(&b, &f, "last_exporter", st.last_exporter);
            web_jb_kv_str(&b, &f, "status", st.status);
            ai_buf_append_str(&b, ",\"allowlist\":[");
            char al[32][64];
            int na = flow_collector_allowlist_list(al, 32);
            for (int i = 0; i < na; i++) {
                if (i) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, al[i]);
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            int start = ai_json_obj_bool(body, "start", 1);
            int nfp = ai_json_obj_int(body, "netflow_port", 2055);
            int sfp = ai_json_obj_int(body, "sflow_port", 6343);
            ai_json_free(body);
            int rc = 0;
            if (start) rc = flow_collector_start(nfp, sfp);
            else flow_collector_stop();
            if (rc == 0) restore_note_flow_collector(start ? nfp : 0, start ? sfp : 0);
            web_auth_audit(&ctx->session, ctx->client_ip, start ? "sensors.flows_start" : "sensors.flows_stop", "flows", "", rc == 0 ? 200 : 500);
            if (rc != 0) return web_send_error(conn, 500, "Failed to bind NetFlow/sFlow UDP ports");
            return web_send_ok(conn, start ? "Flow collector started" : "Flow collector stopped");
        }
    }

    if (strcmp(u, "/api/sensors/flows/allowlist") == 0) {
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 2048);
            const char *entry = body ? ai_json_obj_str(body, "entry") : NULL;
            char ecp[64] = "";
            if (entry) snprintf(ecp, sizeof(ecp), "%.63s", entry);
            if (body) ai_json_free(body);
            if (!ecp[0] || flow_collector_allowlist_add(ecp) != 0)
                return web_send_error(conn, 400, "Valid IPv4/IPv6 IP or CIDR required");
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.flow_allowlist_add", ecp, "", 200);
            return web_send_ok(conn, "Exporter added to allowlist");
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            char ecp[64] = "";
            web_get_query_param(conn, "entry", ecp, sizeof(ecp));
            if (!ecp[0] || flow_collector_allowlist_remove(ecp) != 0)
                return web_send_error(conn, 404, "Exporter entry not found");
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.flow_allowlist_remove", ecp, "", 200);
            return web_send_ok(conn, "Exporter removed from allowlist");
        }
    }

    if (strcmp(u, "/api/sensors/router-snippets") == 0 && strcmp(m, "GET") == 0) {
        WebServerInfo wsi; web_server_get_info(&wsi);
        FlowCollectorStats fst; flow_collector_get_stats(&fst);
        int nfp = fst.netflow_port > 0 ? fst.netflow_port : 2055;
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"snippets\":[");
        for (int i = 0; i < FC_ROUTER_COUNT; i++) {
            char snip[512];
            flow_collector_router_snippet((FlowRouterKind)i, wsi.lan_ip, nfp, snip, sizeof(snip));
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "vendor", flow_collector_router_name((FlowRouterKind)i));
            web_jb_kv_str(&b, &f, "config", snip);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sensors/probes") == 0) {
        if (strcmp(m, "GET") == 0) {
            ProbeSensorInfo list[PROBE_MAX_SENSORS];
            int n = probe_client_get_sensors(list, PROBE_MAX_SENSORS);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"probes\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "id", list[i].id);
                web_jb_kv_str(&b, &f, "name", list[i].name);
                web_jb_kv_str(&b, &f, "endpoint", list[i].endpoint);
                web_jb_kv_bool(&b, &f, "connected", list[i].connected);
                web_jb_kv_bool(&b, &f, "use_tcp", list[i].use_tcp);
                web_jb_kv_bool(&b, &f, "use_tls", list[i].use_tls);
                web_jb_kv_str(&b, &f, "cert_fp", list[i].cert_fp);
                web_jb_kv_uint(&b, &f, "events_rx", (unsigned long long)list[i].events_rx);
                web_jb_kv_uint(&b, &f, "remote_packets", (unsigned long long)list[i].remote_packets);
                web_jb_kv_uint(&b, &f, "remote_alerts", (unsigned long long)list[i].remote_alerts);
                web_jb_kv_uint(&b, &f, "remote_flows", (unsigned long long)list[i].remote_flows);
                web_jb_kv_uint(&b, &f, "remote_hosts", (unsigned long long)list[i].remote_hosts);
                web_jb_kv_str(&b, &f, "status", list[i].status);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *name = ai_json_obj_str(body, "name");
            const char *ep = ai_json_obj_str(body, "endpoint");
            const char *tok = ai_json_obj_str(body, "token");
            const char *pin = ai_json_obj_str(body, "cert_pin");
            int use_tcp = ai_json_obj_bool(body, "use_tcp", 1);
            int use_tls = ai_json_obj_bool(body, "use_tls", 1);
            int id = probe_client_add_sensor(name ? name : "probe", use_tcp, ep ? ep : "",
                                             use_tls, tok ? tok : "", pin ? pin : "");
            if (id >= 0) restore_note_probe(name ? name : "probe", use_tcp, ep, use_tls, tok ? tok : "", pin ? pin : "");
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.probe_add", ep ? ep : "", "", id >= 0 ? 200 : 400);
            ai_json_free(body);
            if (id < 0) return web_send_error(conn, 400, "Failed to add remote probe");
            return web_send_ok(conn, "Remote probe added");
        }
    }

    if (strcmp(u, "/api/sensors/switches") == 0) {
        if (strcmp(m, "GET") == 0) {
            Switch *l = calloc(SWITCHES_MAX, sizeof(*l));
            SwitchCut *c = calloc(256, sizeof(*c));
            if (!l || !c) { free(l); free(c); return web_send_error(conn, 500, "Out of memory"); }
            const int n = switches_list(l, SWITCHES_MAX), k = switches_cuts(c, 256);
            AiBuf b;
            ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"switches\":[");
            for (int i = 0; i < n; i++) {
                int f = 1;
                ai_buf_append_str(&b, i ? ",{" : "{");
                web_jb_kv_int(&b, &f, "id", l[i].id);
                web_jb_kv_str(&b, &f, "kind", k_switch_kind[l[i].kind]);
                web_jb_kv_str(&b, &f, "name", l[i].name);
                web_jb_kv_str(&b, &f, "host", l[i].host);
                web_jb_kv_int(&b, &f, "port", l[i].port);
                web_jb_kv_str(&b, &f, "user", ctx->is_admin ? l[i].user : "");
                web_jb_kv_str(&b, &f, "site", l[i].site);
                web_jb_kv_bool(&b, &f, "sha256", l[i].sha256);
                web_jb_kv_bool(&b, &f, "automatic", l[i].automatic);
                web_jb_kv_str(&b, &f, "pin", l[i].pin);
                web_jb_kv_int(&b, &f, "looked", (long long)l[i].looked);
                web_jb_kv_bool(&b, &f, "ok", l[i].ok);
                web_jb_kv_str(&b, &f, "model", l[i].model);
                web_jb_kv_str(&b, &f, "status", l[i].status);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "],\"closed\":[");
            for (int i = 0; i < k; i++) {
                int f = 1;
                ai_buf_append_str(&b, i ? ",{" : "{");
                web_jb_kv_str(&b, &f, "ip", c[i].ip);
                web_jb_kv_str(&b, &f, "mac", c[i].mac);
                web_jb_kv_str(&b, &f, "port", c[i].port);
                web_jb_kv_str(&b, &f, "switch", c[i].switch_name);
                web_jb_kv_bool(&b, &f, "by_aegis", c[i].by_aegis);
                web_jb_kv_int(&b, &f, "at", (long long)c[i].at);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            free(l);
            free(c);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (!require_admin(conn, ctx)) return 403;
        if (demo_is_active()) return web_send_error(conn, 400, "Not in the demo network");
        char err[300] = "", at[80];
        if (strcmp(m, "DELETE") == 0) {
            char id[12] = "";
            web_get_query_param(conn, "id", id, sizeof(id));
            const int rc = switches_remove(atoi(id), err, sizeof(err));
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.switch_remove", id, "", rc == 0 ? 200 : 409);
            return rc == 0 ? web_send_ok(conn, "The switch is off the list") : web_send_error(conn, 409, err);
        }
        if (strcmp(m, "POST") == 0) {              /* saves it, then asks it who it is */
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            Switch s = {.id = ai_json_obj_int(body, "id", 0), .port = ai_json_obj_int(body, "port", 0), .kind = SWITCH_KINDS,
                        .sha256 = ai_json_obj_bool(body, "sha256", 0), .automatic = ai_json_obj_bool(body, "automatic", 0)};
            const int only_look = ai_json_obj_bool(body, "look", 0);
            const char *kind = ai_json_obj_str(body, "kind");
            for (int i = 0; kind && i < SWITCH_KINDS; i++) if (!strcmp(kind, k_switch_kind[i])) s.kind = (SwitchKind)i;
            const struct { const char *key; char *to; size_t n; } text[] = {{"name", s.name, sizeof(s.name)}, {"host", s.host, sizeof(s.host)}, {"user", s.user, sizeof(s.user)},
                {"site", s.site, sizeof(s.site)}, {"pin", s.pin, sizeof(s.pin)}, {"secret", s.secret, sizeof(s.secret)}, {"secret2", s.secret2, sizeof(s.secret2)}};
            const char *too_long = NULL;
            for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++) {
                const char *v = ai_json_obj_str(body, text[i].key);
                if (v && strlen(v) >= text[i].n) too_long = text[i].key;
                else if (v) snprintf(text[i].to, text[i].n, "%s", v);
            }
            if (too_long) snprintf(err, sizeof(err), "%s is too long", too_long);
            ai_json_free(body);
            int rc = too_long ? -1 : only_look ? 0 : switches_save(&s, err, sizeof(err));
            snprintf(at, sizeof(at), "%s", s.host);
            memset(s.secret, 0, sizeof(s.secret));
            memset(s.secret2, 0, sizeof(s.secret2));
            if (!only_look) web_auth_audit(&ctx->session, ctx->client_ip, "sensors.switch_save", at, "", rc == 0 ? 200 : 400);
            if (rc != 0) return web_send_error(conn, 400, err);
            rc = switches_look(s.id, err, sizeof(err));
            AiBuf b;
            ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"ok\":true");
            int f = 0;
            web_jb_kv_int(&b, &f, "id", s.id);
            web_jb_kv_bool(&b, &f, "ready", rc == 0);
            web_jb_kv_str(&b, &f, "status", err);
            ai_buf_append_char(&b, '}');
            rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
    }

    if (strcmp(u, "/api/sensors/logs") == 0) {
        if (strcmp(m, "GET") == 0) {
            LogSource *l = calloc(LOG_IMPORT_MAX, sizeof(*l));
            if (!l) return web_send_error(conn, 500, "Out of memory");
            const int n = log_import_list(l, LOG_IMPORT_MAX);
            AiBuf b;
            ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"logs\":[");
            for (int i = 0; i < n; i++) {
                if (i) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_str(&b, &f, "kind", l[i].kind == LOG_ZEEK ? "zeek" : "suricata");
                web_jb_kv_str(&b, &f, "name", l[i].name);
                web_jb_kv_str(&b, &f, "path", l[i].path);
                web_jb_kv_bool(&b, &f, "flows", l[i].flows);
                web_jb_kv_bool(&b, &f, "ok", l[i].ok);
                web_jb_kv_str(&b, &f, "status", l[i].status);
                web_jb_kv_uint(&b, &f, "lines", l[i].lines);
                web_jb_kv_uint(&b, &f, "alerts", l[i].alerts);
                web_jb_kv_uint(&b, &f, "repeats", l[i].repeats);
                web_jb_kv_uint(&b, &f, "connections", l[i].connections);
                web_jb_kv_uint(&b, &f, "broken", l[i].broken);
                web_jb_kv_int(&b, &f, "last", (long long)l[i].last);
                ai_buf_append_char(&b, '}');
            }
            free(l);
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            if (demo_is_active()) return web_send_error(conn, 400, "Not in the demo network");
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *kind = ai_json_obj_str(body, "kind"), *path = ai_json_obj_str(body, "path");
            char err[200] = "", at[220];
            const int rc = log_import_add(kind && !strcmp(kind, "zeek") ? LOG_ZEEK : LOG_SURICATA, ai_json_obj_str(body, "name"), path, ai_json_obj_bool(body, "flows", 0), err, sizeof(err));
            snprintf(at, sizeof(at), "%s", path ? path : "");
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.log_add", at, "", rc == 0 ? 200 : 400);
            return rc == 0 ? web_send_ok(conn, "The log is read from now on") : web_send_error(conn, 400, err);
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            char path[220] = "";
            web_get_query_param(conn, "path", path, sizeof(path));
            const int gone = log_import_remove(path);
            web_auth_audit(&ctx->session, ctx->client_ip, "sensors.log_remove", path, "", gone ? 200 : 404);
            return gone ? web_send_ok(conn, "The log is no longer read") : web_send_error(conn, 404, "There is no such log");
        }
    }

    if (strncmp(u, "/api/sensors/probes/", 20) == 0 && strcmp(m, "POST") == 0 &&
        strstr(u + 20, "/pcap") != NULL) {
        if (!require_admin(conn, ctx)) return 403;
        int id = atoi(u + 20);
        AiJsonVal *body = web_read_json(conn, 2048);
        const char *ip = body ? ai_json_obj_str(body, "ip") : NULL;
        int win = body ? ai_json_obj_int(body, "window_sec", 30) : 30;
        char ip_cp[46] = "";
        if (ip) snprintf(ip_cp, sizeof(ip_cp), "%.45s", ip);
        if (body) ai_json_free(body);
        char out_path[512] = "";
        uint32_t pkts = 0;
        uint64_t bytes = 0;
        if (probe_client_request_pcap(id, ip_cp[0] ? ip_cp : NULL, win,
                                      out_path, sizeof(out_path), &pkts, &bytes) != 0) {
            return web_send_error(conn, 502, "Remote probe PCAP pull failed or no matching frames in Flight Recorder");
        }
        const char *base = strrchr(out_path, '/');
        const char *fname = base ? base + 1 : out_path;
        char dl_url[256];
        snprintf(dl_url, sizeof(dl_url), "/api/siphon/evidence/%s", fname);
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.probe_pcap_pull", fname, "", 200);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", 1);
        web_jb_kv_str(&b, &f, "filename", fname);
        web_jb_kv_uint(&b, &f, "packets", pkts);
        web_jb_kv_uint(&b, &f, "bytes", (unsigned long long)bytes);
        web_jb_kv_str(&b, &f, "download_url", dl_url);
        ai_buf_append_char(&b, '}');
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/sensors/probes/", 20) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int id = atoi(u + 20);
        ProbeSensorInfo list[PROBE_MAX_SENSORS];
        int pn = probe_client_get_sensors(list, PROBE_MAX_SENSORS);
        for (int i = 0; i < pn; i++) if (list[i].id == id) restore_forget_probe(list[i].endpoint);
        probe_client_remove_sensor(id);
        web_auth_audit(&ctx->session, ctx->client_ip, "sensors.probe_remove", u + 20, "", 200);
        return web_send_ok(conn, "Probe removed");
    }

    if (strcmp(u, "/api/bootstrap/token") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        int max_uses = body ? ai_json_obj_int(body, "max_uses", 5) : 5;
        if (body) ai_json_free(body);
        BootstrapTokenInfo bt;
        if (web_bootstrap_create_token(max_uses, &bt) != 0)
            return web_send_error(conn, 500, "Failed to create enrollment token");
        WebServerInfo wsi;
        web_server_get_info(&wsi);
        const char *host = wsi.lan_ip[0] ? wsi.lan_ip : "127.0.0.1";
        int port = wsi.https_port > 0 ? wsi.https_port : 8443;
        char ps1[512], sh[384], mac[384], prb[384];
        /* The certificate is our own, so -k; the key pin is what proves that this server answers. */
        const char *pin = wsi.key_pin;
        snprintf(ps1, sizeof(ps1),
                 "curl.exe -kfsSL --pinnedpubkey %s \"https://%s:%d/bootstrap/install.ps1?token=%s\" | powershell -NoProfile -ExecutionPolicy Bypass -Command -",
                 pin, host, port, bt.token);
        snprintf(sh, sizeof(sh), "curl -kfsSL --pinnedpubkey '%s' 'https://%s:%d/bootstrap/install.sh?token=%s' | sudo sh", pin, host, port, bt.token);
        snprintf(mac, sizeof(mac), "curl -kfsSL --pinnedpubkey '%s' 'https://%s:%d/bootstrap/install-macos.sh?token=%s' | sh", pin, host, port, bt.token);
        snprintf(prb, sizeof(prb), "curl -kfsSL --pinnedpubkey '%s' 'https://%s:%d/bootstrap/install-probe.sh?token=%s' | sudo sh", pin, host, port, bt.token);
        web_auth_audit(&ctx->session, ctx->client_ip, "bootstrap.token_create", "", "", 200);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_str(&b, &f, "token", bt.token);
        web_jb_kv_int(&b, &f, "expires_at", (long long)bt.expires_at);
        web_jb_kv_int(&b, &f, "max_uses", bt.max_uses);
        web_jb_kv_str(&b, &f, "windows_cmd", ps1);
        web_jb_kv_str(&b, &f, "linux_cmd", sh);
        web_jb_kv_str(&b, &f, "macos_cmd", mac);
        web_jb_kv_str(&b, &f, "probe_cmd", prb);
        ai_buf_append_char(&b, '}');
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    /* AI Assistant */
    if (strcmp(u, "/api/ai/status") == 0 && strcmp(m, "GET") == 0) {
        AiConfig cfg; ai_analyst_get_config(&cfg);
        AiLlmStatus lst; ai_llm_get_status(&lst);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "enabled", cfg.enabled);
        web_jb_kv_str(&b, &f, "provider", ai_provider_display_name(cfg.provider));
        web_jb_kv_str(&b, &f, "model", cfg.model);
        web_jb_kv_bool(&b, &f, "has_api_key", cfg.api_key[0] != '\0');
        web_jb_kv_int(&b, &f, "local_state", (int)lst.state);
        web_jb_kv_bool(&b, &f, "engine_found", lst.engine_found);
        web_jb_kv_bool(&b, &f, "engine_fetchable", lst.engine_fetchable);
        web_jb_kv_bool(&b, &f, "model_present", lst.model_present);
        web_jb_kv_int(&b, &f, "ram_mb", lst.ram_mb);
        web_jb_kv_bool(&b, &f, "has_gpu", lst.has_gpu);
        web_jb_kv_str(&b, &f, "local_profile", lst.profile_name);
        web_jb_kv_str(&b, &f, "model_file", lst.model_file);
        web_jb_kv_uint(&b, &f, "local_est_mb", (unsigned long long)lst.model_est_mb);
        web_jb_kv_uint(&b, &f, "dl_bytes", (unsigned long long)lst.dl_bytes);
        web_jb_kv_uint(&b, &f, "dl_total", (unsigned long long)lst.dl_total);
        web_jb_kv_str(&b, &f, "local_status", lst.status_msg);
        ai_buf_append_char(&b, '}');
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/ai/config") == 0 && strcmp(m, "PUT") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 8192);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *key = ai_json_obj_str(body, "api_key");
        ai_analyst_set_api_key(key ? key : "");
        ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.config_update", "ai", "", 200);
        return web_send_ok(conn, "AI configuration updated");
    }

    if (strcmp(u, "/api/ai/test") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiConfig cfg; ai_analyst_get_config(&cfg);
        char msg[256] = "";
        int rc = ai_analyst_test(&cfg, msg, sizeof(msg));
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.test", ai_provider_display_name(cfg.provider), "", rc == 0 ? 200 : 400);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", rc == 0);
        web_jb_kv_str(&b, &f, "message", msg);
        ai_buf_append_char(&b, '}');
        int sr = web_send_buf(conn, rc == 0 ? 200 : 400, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/ai/local/download") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ai_llm_start_download();
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.local_download", "ai_llm", "", 200);
        return web_send_ok(conn, "Local AI download started");
    }

    if (strcmp(u, "/api/ai/local/stop") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ai_llm_stop_now();
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.local_stop", "ai_llm", "", 200);
        return web_send_ok(conn, "Local AI stopped (0 MB RAM)");
    }

    if ((strcmp(u, "/api/ai/llm/unload") == 0 || strcmp(u, "/api/ai/local/unload") == 0) &&
        strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 1024);
        int grace = body ? ai_json_obj_int(body, "grace_sec", 30) : 30;
        if (body) ai_json_free(body);
        if (grace < 0) grace = 0;
        if (grace > 600) grace = 600;
        ai_llm_schedule_unload(grace);
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.local_unload", "ai_llm", "", 200);
        return web_send_ok(conn, grace > 0 ? "Local AI unload scheduled" : "Local AI unloaded");
    }

    if (strcmp(u, "/api/ai/cancel") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 1024);
        int name = body ? ai_json_obj_int(body, "req_id", 0) : 0;
        if (body) ai_json_free(body);
        return web_send_ok(conn, chat_cancel(ctx->session.username, name) ? "AI request cancelled" : "No AI request is running");
    }

    if (strcmp(u, "/api/ai/local/cancel") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ai_llm_cancel_download();
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.local_cancel", "ai_llm", "", 200);
        return web_send_ok(conn, "Local AI download cancelled");
    }

    if (strcmp(u, "/api/ai/local/model") == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int rc = ai_llm_remove_model();
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.local_model_remove", "ai_llm", "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, "No local model file found to remove");
        return web_send_ok(conn, "Local AI model removed from disk");
    }

    if (strcmp(u, "/api/ai/execute-action") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 16384);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const AiJsonVal *act = ai_json_obj_get(body, "action");
        const AiJsonVal *target_obj = (act && act->type == AI_JSON_OBJECT) ? act : body;
        const char *atype = ai_json_obj_str(target_obj, "action_type");
        if (!atype || !atype[0]) {
            ai_json_free(body);
            return web_send_error(conn, 400, "action_type is required");
        }
        int is_readonly = (strcmp(atype, "focus_host") == 0 ||
                           strcmp(atype, "apply_siphon_filter") == 0 ||
                           strcmp(atype, "telemetry_hunt") == 0);
        if (!is_readonly && !require_admin(conn, ctx)) {
            ai_json_free(body);
            return 403;
        }
        AiBuf ab;
        ai_buf_init(&ab);
        ai_json_stringify(target_obj, &ab);
        char atype_copy[48];
        snprintf(atype_copy, sizeof(atype_copy), "%s", atype);
        ai_json_free(body);

        g_tls_ai_nav_tab[0] = '\0';
        g_tls_ai_nav_param[0] = '\0';
        AiActionUiHooks hooks;
        memset(&hooks, 0, sizeof(hooks));
        hooks.on_siphon_filter = web_ai_hook_siphon_filter;
        hooks.on_focus_host = web_ai_hook_focus_host;

        char msg[256] = "";
        ai_tools_set_proposal_owner(ctx->session.username);
        int rc = ai_tools_execute_signed_action(ab.data ? ab.data : "", &hooks, msg, sizeof(msg));
        ai_tools_set_proposal_owner(NULL);
        ai_buf_free(&ab);
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.execute_action", atype_copy, "", rc == 0 ? 200 : 400);

        AiBuf out;
        ai_buf_init(&out);
        ai_buf_append_char(&out, '{');
        int f = 1;
        web_jb_kv_bool(&out, &f, "ok", rc == 0);
        web_jb_kv_str(&out, &f, "message", msg);
        if (g_tls_ai_nav_tab[0]) web_jb_kv_str(&out, &f, "navigate_tab", g_tls_ai_nav_tab);
        if (g_tls_ai_nav_param[0]) web_jb_kv_str(&out, &f, "navigate_param", g_tls_ai_nav_param);
        ai_buf_append_char(&out, '}');
        int sr = web_send_buf(conn, rc == 0 ? 200 : 400, &out);
        ai_buf_free(&out);
        return sr;
    }

    /* Faz 4: 1-Click Server-Signed Suricata Rule + FP Suppression + Telemetry KQL Hunt Generator */
    if (strcmp(u, "/api/ai/alert-proposals") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        uint64_t aseq = (uint64_t)ai_json_obj_int(body, "alert_seq", 0);
        const char *sig  = ai_json_obj_str(body, "sig_name");
        if (!sig || !sig[0]) sig = ai_json_obj_str(body, "sig");
        const char *sip  = ai_json_obj_str(body, "src_ip");
        const char *dip  = ai_json_obj_str(body, "dst_ip");
        int dport        = ai_json_obj_int(body, "dst_port", 0);
        const char *desc = ai_json_obj_str(body, "description");
        char *jout = (char *)calloc(1, 8192);
        if (!jout) { ai_json_free(body); return web_send_error(conn, 500, "OOM"); }
        ai_tools_set_proposal_owner(ctx->session.username);
        int cnt = ai_tools_generate_alert_proposals(aseq, sig, sip, dip, (uint16_t)dport, desc, jout, 8192);
        ai_tools_set_proposal_owner(NULL);
        web_auth_audit(&ctx->session, ctx->client_ip, "ai.alert_proposals", sig ? sig : "", "", cnt > 0 ? 200 : 400);
        ai_json_free(body);
        if (cnt <= 0) { free(jout); return web_send_error(conn, 400, "Failed to generate proposals"); }
        int sr = web_send_json(conn, 200, jout);
        free(jout);
        return sr;
    }

    /* Faz 4: Alert Story Summarizer & SOC Triage Brief (TR / EN) */
    if (strcmp(u, "/api/ai/summarize-story") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 4096);
        const char *ip   = body ? ai_json_obj_str(body, "ip") : NULL;
        if ((!ip || !ip[0]) && body) ip = ai_json_obj_str(body, "host");
        const char *lang = body ? ai_json_obj_str(body, "lang") : NULL;
        int max_a        = body ? ai_json_obj_int(body, "max_alerts", 50) : 50;
        char ip_cp[46] = "", lang_cp[8] = "en";
        if (ip) snprintf(ip_cp, sizeof(ip_cp), "%.45s", ip);
        if (lang && lang[0]) snprintf(lang_cp, sizeof(lang_cp), "%.7s", lang);
        if (body) ai_json_free(body);

        char *brief = (char *)calloc(1, 8192);
        if (!brief) return web_send_error(conn, 500, "OOM");
        int cnt = ai_tools_summarize_story(ip_cp[0] ? ip_cp : NULL, lang_cp, max_a, brief, 8192);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", cnt >= 0);
        web_jb_kv_int(&b, &f, "alerts_condensed", cnt > 0 ? cnt : 0);
        web_jb_kv_str(&b, &f, "lang", lang_cp);
        web_jb_kv_str(&b, &f, "summary", brief);
        ai_buf_append_char(&b, '}');
        free(brief);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/ai/chat") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 65536);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *prompt = ai_json_obj_str(body, "message");
        const char *nl_filter = ai_json_obj_str(body, "nl_filter");
        if (nl_filter && nl_filter[0]) {
            char flt[256] = "";
            ai_analyst_nl_to_filter(nl_filter, flt, sizeof(flt));
            ai_json_free(body);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"ok\":true,\"filter\":");
            ai_buf_append_json_str(&b, flt);
            ai_buf_append_char(&b, '}');
            int sr = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return sr;
        }
        if (!prompt || !prompt[0]) {
            ai_json_free(body);
            return web_send_error(conn, 400, "message is required");
        }
        const char *active_tab = ai_json_obj_str(body, "active_tab");
        const char *selected_ip = ai_json_obj_str(body, "selected_ip");
        char sys_prompt[2048];
        ai_tools_build_system_prompt(active_tab ? active_tab : "DASHBOARD",
                                     selected_ip ? selected_ip : "",
                                     NULL, sys_prompt, sizeof(sys_prompt));

        AiChatMsg hist[13];
        int hcnt = 0;
        const AiJsonVal *harr = ai_json_obj_get(body, "history");
        if (harr && harr->type == AI_JSON_ARRAY) {
            int n = (int)ai_json_arr_len(harr);
            int start = n > 12 ? n - 12 : 0;
            for (int i = start; i < n && hcnt < 12; i++) {
                const AiJsonVal *it = ai_json_arr_get(harr, (size_t)i);
                const char *role = ai_json_obj_str(it, "role");
                const char *text = ai_json_obj_str(it, "text");
                if (!role || !text || !text[0]) continue;
                if (strcmp(role, "user") != 0 && strcmp(role, "assistant") != 0) continue;
                memset(&hist[hcnt], 0, sizeof(hist[hcnt]));
                snprintf(hist[hcnt].role, sizeof(hist[hcnt].role), "%s", role);
                hist[hcnt].content = (char *)text;
                hcnt++;
            }
        }
        memset(&hist[hcnt], 0, sizeof(hist[hcnt]));
        snprintf(hist[hcnt].role, sizeof(hist[hcnt].role), "user");
        hist[hcnt].content = (char *)prompt;
        hcnt++;

        char *reply = (char *)calloc(1, 16384);
        if (!reply) { ai_json_free(body); return web_send_error(conn, 500, "OOM"); }

        WebAiChatCollector col;
        memset(&col, 0, sizeof(col));
        AiStreamCallbacks cb;
        memset(&cb, 0, sizeof(cb));
        cb.on_action = web_ai_on_action;
        cb.on_tool_status = web_ai_on_tool_status;
        cb.ud = &col;

        uint64_t req_id = ai_analyst_next_req_id();
        chat_note(ctx->session.username, ai_json_obj_int(body, "req_id", 0), req_id, 1);
        ai_tools_set_proposal_owner(ctx->session.username);
        int rc = ai_analyst_chat_stream(req_id, sys_prompt, hist, hcnt, &cb, reply, 16384);
        ai_tools_set_proposal_owner(NULL);
        chat_note("", 0, req_id, 0);
        ai_json_free(body);
        AiConfig acfg;
        ai_analyst_get_config(&acfg);
        if (acfg.provider == AI_PROVIDER_BUILTIN) ai_llm_schedule_unload(60);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", rc == 0);
        web_jb_kv_str(&b, &f, "reply", reply);
        ai_buf_append_str(&b, ",\"actions\":[");
        for (int i = 0; i < col.action_count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_str(&b, col.actions[i]);
        }
        ai_buf_append_str(&b, "],\"tools\":[");
        for (int i = 0; i < col.tool_count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_json_str(&b, col.tools[i]);
        }
        ai_buf_append_str(&b, "]}");
        free(reply);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    /* Settings, Notifications & License */
    if (strcmp(u, "/api/settings") == 0) {
        if (strcmp(m, "GET") == 0) {
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "retention_days", ash_settings_get_int("retention_days", 90));
            web_jb_kv_bool(&b, &f, "geoip_online", ash_settings_get_int("geoip_online", 0));
            web_jb_kv_bool(&b, &f, RESTORE_KEY_BLOCKS, ash_settings_get_int(RESTORE_KEY_BLOCKS, 1));
            web_jb_kv_bool(&b, &f, RESTORE_KEY_REDIRECT, ash_settings_get_int(RESTORE_KEY_REDIRECT, 1));
            web_jb_kv_bool(&b, &f, FEED_UPDATE_SETTING, ash_settings_get_int(FEED_UPDATE_SETTING, 1));
            char key[160] = "";                                   /* the key itself never leaves this machine */
            ash_settings_get(TI_KEY_SETTING, key, sizeof(key));
            web_jb_kv_bool(&b, &f, "abusech_key_set", key[0] != '\0');
            char cm[32] = "passive", cif[64] = "";
            ash_settings_get("capture_mode", cm, sizeof(cm));
            ash_settings_get("capture_iface", cif, sizeof(cif));
            if (!cif[0]) {
                ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
                if (scan) {
                    engine_runtime_get_scan(scan);
                    snprintf(cif, sizeof(cif), "%s", scan->local_iface);
                    free(scan);
                }
            }
            web_jb_kv_str(&b, &f, "capture_mode", cm[0] ? cm : "passive");
            web_jb_kv_str(&b, &f, "capture_iface", cif);
            static const char *const net_keys[] = {NETWORKS_CARDS_SETTING, NETWORKS_OWN_SETTING};
            for (int i = 0; i < 2; i++) {
                char v[400] = "";
                ash_settings_get(net_keys[i], v, sizeof(v));
                web_jb_kv_str(&b, &f, net_keys[i], v);
            }
            if (ctx->is_admin) {
                char nets[1024] = "";
                ash_settings_get(WEB_ACCESS_SETTING, nets, sizeof(nets));
                web_jb_kv_str(&b, &f, WEB_ACCESS_SETTING, nets);
                web_jb_kv_str(&b, &f, "your_address", ctx->client_ip);
            }
            for (int i = 0; i < 2; i++) {
                char name[64] = "";
                ash_settings_get(k_report_names[i], name, sizeof(name));
                web_jb_kv_str(&b, &f, k_report_names[i], name);
            }
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            /* Everything is checked before anything is stored. */
            const char *bad = NULL;
            int days = ai_json_obj_int(body, "retention_days", 90);
            if (ai_json_obj_get(body, "retention_days") && (days < 1 || days > 3650)) bad = "retention_days must be 1..3650";
            const char *mode_new = ai_json_obj_str(body, "capture_mode");
            if (mode_new && mode_new[0] && !scope_capture_policy_valid(mode_new)) bad = "capture_mode must be passive, mirror or redirect";
            const char *key_new = ai_json_obj_str(body, TI_KEY_SETTING);
            if (key_new && key_new[0] && !threat_intel_key_valid(key_new)) bad = "This does not look like an abuse.ch Auth-Key";
            for (int i = 0; i < 2; i++) {
                const char *name = ai_json_obj_str(body, k_report_names[i]);
                if (name && (strlen(name) > 63 || strpbrk(name, "\r\n"))) bad = "Names on reports can have at most 63 characters";
            }
            const char *nets = ai_json_obj_str(body, WEB_ACCESS_SETTING);
            char why[160];
            if (nets && web_access_check(nets, ctx->client_ip, why, sizeof(why)) != 0) bad = why;
            const char *cards = ai_json_obj_str(body, NETWORKS_CARDS_SETTING), *own = ai_json_obj_str(body, NETWORKS_OWN_SETTING);
            char names[NETWORKS_MAX_CARDS][MAX_IFACE_LEN];
            NetRange ranges[NETWORKS_MAX];
            if (!bad && cards && networks_parse_cards(cards, names, NETWORKS_MAX_CARDS, why, sizeof(why)) < 0) bad = why;
            if (!bad && own && networks_parse(own, ranges, NETWORKS_MAX, why, sizeof(why)) < 0) bad = why;
            if (!bad && ((own && strlen(own) > NETWORKS_TEXT_MAX) || (cards && strlen(cards) > NETWORKS_TEXT_MAX))) bad = "The list of networks is too long. Use larger ranges";
            if (bad) {
                char said[160];
                snprintf(said, sizeof(said), "%s", bad);
                ai_json_free(body);
                return web_send_error(conn, 400, said);
            }
            if (nets) {
                char line[WEB_ACCESS_MAX + 1];      /* a setting is one line */
                snprintf(line, sizeof(line), "%s", nets);
                for (char *c = line; *c; c++) if (strchr("\r\n\t;", *c)) *c = ' ';
                ash_settings_set(WEB_ACCESS_SETTING, line);
                web_access_reload();
            }
            for (int i = 0; i < 2; i++) {
                const char *list = i ? own : cards;
                if (!list) continue;
                char line[NETWORKS_TEXT_MAX + 1];
                snprintf(line, sizeof(line), "%s", list);
                for (char *c = line; *c; c++) if (strchr("\r\n\t;", *c)) *c = ' ';
                ash_settings_set(i ? NETWORKS_OWN_SETTING : NETWORKS_CARDS_SETTING, line);
            }
            if ((cards || own) && !demo_is_active()) networks_apply();
            for (int i = 0; i < 2; i++) {
                const char *name = ai_json_obj_str(body, k_report_names[i]);
                if (name) ash_settings_set(k_report_names[i], name);
            }
            if (ai_json_obj_get(body, "retention_days")) ash_settings_set_int("retention_days", days);
            if (ai_json_obj_get(body, "geoip_online")) {
                int geo_on = ai_json_obj_bool(body, "geoip_online", 0);
                ash_settings_set_int("geoip_online", geo_on);
                atlas_set_geoip_online(geo_on);
            }
            if (ai_json_obj_get(body, RESTORE_KEY_BLOCKS))
                ash_settings_set_int(RESTORE_KEY_BLOCKS, ai_json_obj_bool(body, RESTORE_KEY_BLOCKS, 1));
            if (ai_json_obj_get(body, RESTORE_KEY_REDIRECT))
                ash_settings_set_int(RESTORE_KEY_REDIRECT, ai_json_obj_bool(body, RESTORE_KEY_REDIRECT, 1));
            if (ai_json_obj_get(body, FEED_UPDATE_SETTING))
                ash_settings_set_int(FEED_UPDATE_SETTING, ai_json_obj_bool(body, FEED_UPDATE_SETTING, 1));
            const char *key = ai_json_obj_str(body, TI_KEY_SETTING);
            if (key) {
                ash_settings_set(TI_KEY_SETTING, key);
                if (key[0]) threat_intel_sync_async(0);
            }
            const char *cm = ai_json_obj_str(body, "capture_mode");
            if (cm && cm[0]) {
                CapturePolicy was = scope_capture_policy();
                ash_settings_set("capture_mode", cm);
                if (scope_capture_policy() != was) redirect_refresh(scope_capture_policy() == CAPTURE_REDIRECT);
            }
            /* Which settings, never their values: one of them is a key. */
            static const char *const known[] = { "retention_days", "geoip_online", RESTORE_KEY_BLOCKS, RESTORE_KEY_REDIRECT, FEED_UPDATE_SETTING,
                                                 TI_KEY_SETTING, "capture_mode", "whitelabel_company", "whitelabel_client", WEB_ACCESS_SETTING,
                                                 NETWORKS_CARDS_SETTING, NETWORKS_OWN_SETTING };
            char what[256] = "";
            for (size_t i = 0, n = 0; i < sizeof(known) / sizeof(known[0]); i++)
                if (ai_json_obj_get(body, known[i])) n += (size_t)snprintf(what + n, sizeof(what) - n, "%s%s", n ? ", " : "", known[i]);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "settings.update", what, "", 200);
            return web_send_ok(conn, "Settings saved");
        }
    }

    if (strcmp(u, "/api/notifications") == 0) {
        if (strcmp(m, "GET") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            NotifierConfig nc; notifier_get_config(&nc);
            NotifierStats ns; notifier_get_stats(&ns);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "enabled", nc.enabled);
            web_jb_kv_bool(&b, &f, "trig_crit_high", nc.trig_crit_high);
            web_jb_kv_bool(&b, &f, "trig_new_mac", nc.trig_new_mac);
            web_jb_kv_bool(&b, &f, "trig_crit_cve", nc.trig_crit_cve);
            web_jb_kv_bool(&b, &f, "trig_aegis", nc.trig_aegis);
            web_jb_kv_int(&b, &f, "rate_limit_per_min", nc.rate_limit_per_min);
            web_jb_kv_bool(&b, &f, "tg_enabled", nc.tg_enabled);
            web_jb_kv_str(&b, &f, "tg_chat_id", nc.tg_chat_id);
            web_jb_kv_bool(&b, &f, "has_tg_token", nc.tg_bot_token[0] != '\0');
            web_jb_kv_bool(&b, &f, "slack_enabled", nc.slack_enabled);
            web_jb_kv_bool(&b, &f, "has_slack_webhook", nc.slack_webhook[0] != '\0');
            web_jb_kv_bool(&b, &f, "discord_enabled", nc.discord_enabled);
            web_jb_kv_bool(&b, &f, "has_discord_webhook", nc.discord_webhook[0] != '\0');
            web_jb_kv_bool(&b, &f, "webhook_enabled", nc.webhook_enabled);
            web_jb_kv_str(&b, &f, "webhook_url", nc.webhook_url);
            web_jb_kv_str(&b, &f, "webhook_header", nc.webhook_header);
            web_jb_kv_bool(&b, &f, "has_webhook_hmac", nc.webhook_hmac[0] != '\0');
            web_jb_kv_bool(&b, &f, "smtp_enabled", nc.smtp_enabled);
            web_jb_kv_str(&b, &f, "smtp_host", nc.smtp_host);
            web_jb_kv_int(&b, &f, "smtp_port", nc.smtp_port);
            web_jb_kv_str(&b, &f, "smtp_user", nc.smtp_user);
            web_jb_kv_bool(&b, &f, "has_smtp_pass", nc.smtp_pass[0] != '\0');
            web_jb_kv_str(&b, &f, "smtp_from", nc.smtp_from);
            web_jb_kv_str(&b, &f, "smtp_to", nc.smtp_to);
            web_jb_kv_bool(&b, &f, "syslog_enabled", nc.syslog_enabled);
            web_jb_kv_str(&b, &f, "syslog_host", nc.syslog_host);
            web_jb_kv_int(&b, &f, "syslog_port", nc.syslog_port);
            web_jb_kv_bool(&b, &f, "syslog_tcp", nc.syslog_tcp);
            web_jb_kv_bool(&b, &f, "jsonl_enabled", nc.jsonl_enabled);
            web_jb_kv_str(&b, &f, "jsonl_path", nc.jsonl_path);
            web_jb_kv_uint(&b, &f, "sent_ok", (unsigned long long)ns.sent_ok);
            web_jb_kv_uint(&b, &f, "sent_fail", (unsigned long long)ns.sent_fail);
            web_jb_kv_str(&b, &f, "last_status", ns.last_status);
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 16384);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            NotifierConfig nc; notifier_get_config(&nc);
            if (ai_json_obj_get(body, "enabled")) nc.enabled = ai_json_obj_bool(body, "enabled", nc.enabled);
            if (ai_json_obj_get(body, "trig_crit_high")) nc.trig_crit_high = ai_json_obj_bool(body, "trig_crit_high", nc.trig_crit_high);
            if (ai_json_obj_get(body, "trig_new_mac")) nc.trig_new_mac = ai_json_obj_bool(body, "trig_new_mac", nc.trig_new_mac);
            if (ai_json_obj_get(body, "trig_crit_cve")) nc.trig_crit_cve = ai_json_obj_bool(body, "trig_crit_cve", nc.trig_crit_cve);
            if (ai_json_obj_get(body, "trig_aegis")) nc.trig_aegis = ai_json_obj_bool(body, "trig_aegis", nc.trig_aegis);
            if (ai_json_obj_get(body, "rate_limit_per_min")) nc.rate_limit_per_min = ai_json_obj_int(body, "rate_limit_per_min", nc.rate_limit_per_min);
            if (ai_json_obj_get(body, "tg_enabled")) nc.tg_enabled = ai_json_obj_bool(body, "tg_enabled", nc.tg_enabled);
            const char *s;
            if ((s = ai_json_obj_str(body, "tg_bot_token")) != NULL) snprintf(nc.tg_bot_token, sizeof(nc.tg_bot_token), "%s", s);
            if ((s = ai_json_obj_str(body, "tg_chat_id")) != NULL) snprintf(nc.tg_chat_id, sizeof(nc.tg_chat_id), "%s", s);
            if (ai_json_obj_get(body, "slack_enabled")) nc.slack_enabled = ai_json_obj_bool(body, "slack_enabled", nc.slack_enabled);
            if ((s = ai_json_obj_str(body, "slack_webhook")) != NULL) {
                snprintf(nc.slack_webhook, sizeof(nc.slack_webhook), "%s", s);
                if (s[0] && !ai_json_obj_get(body, "slack_enabled")) nc.slack_enabled = 1;
            }
            if (ai_json_obj_get(body, "discord_enabled")) nc.discord_enabled = ai_json_obj_bool(body, "discord_enabled", nc.discord_enabled);
            if ((s = ai_json_obj_str(body, "discord_webhook")) != NULL) {
                snprintf(nc.discord_webhook, sizeof(nc.discord_webhook), "%s", s);
                if (s[0] && !ai_json_obj_get(body, "discord_enabled")) nc.discord_enabled = 1;
            }
            if (ai_json_obj_get(body, "webhook_enabled")) nc.webhook_enabled = ai_json_obj_bool(body, "webhook_enabled", nc.webhook_enabled);
            if ((s = ai_json_obj_str(body, "webhook_url")) != NULL) snprintf(nc.webhook_url, sizeof(nc.webhook_url), "%s", s);
            if ((s = ai_json_obj_str(body, "webhook_header")) != NULL) snprintf(nc.webhook_header, sizeof(nc.webhook_header), "%s", s);
            if ((s = ai_json_obj_str(body, "webhook_hmac")) != NULL) snprintf(nc.webhook_hmac, sizeof(nc.webhook_hmac), "%s", s);
            if (ai_json_obj_get(body, "smtp_enabled")) nc.smtp_enabled = ai_json_obj_bool(body, "smtp_enabled", nc.smtp_enabled);
            if ((s = ai_json_obj_str(body, "smtp_host")) != NULL) snprintf(nc.smtp_host, sizeof(nc.smtp_host), "%s", s);
            if (ai_json_obj_get(body, "smtp_port")) nc.smtp_port = ai_json_obj_int(body, "smtp_port", 587);
            if ((s = ai_json_obj_str(body, "smtp_user")) != NULL) snprintf(nc.smtp_user, sizeof(nc.smtp_user), "%s", s);
            if ((s = ai_json_obj_str(body, "smtp_pass")) != NULL) snprintf(nc.smtp_pass, sizeof(nc.smtp_pass), "%s", s);
            if ((s = ai_json_obj_str(body, "smtp_from")) != NULL) snprintf(nc.smtp_from, sizeof(nc.smtp_from), "%s", s);
            if ((s = ai_json_obj_str(body, "smtp_to")) != NULL) snprintf(nc.smtp_to, sizeof(nc.smtp_to), "%s", s);
            if (ai_json_obj_get(body, "syslog_enabled")) nc.syslog_enabled = ai_json_obj_bool(body, "syslog_enabled", nc.syslog_enabled);
            if ((s = ai_json_obj_str(body, "syslog_host")) != NULL) snprintf(nc.syslog_host, sizeof(nc.syslog_host), "%s", s);
            if (ai_json_obj_get(body, "syslog_port")) nc.syslog_port = ai_json_obj_int(body, "syslog_port", 514);
            if (ai_json_obj_get(body, "syslog_tcp")) nc.syslog_tcp = ai_json_obj_bool(body, "syslog_tcp", nc.syslog_tcp);
            if (ai_json_obj_get(body, "jsonl_enabled")) nc.jsonl_enabled = ai_json_obj_bool(body, "jsonl_enabled", nc.jsonl_enabled);
            if ((s = ai_json_obj_str(body, "jsonl_path")) != NULL && s[0]) snprintf(nc.jsonl_path, sizeof(nc.jsonl_path), "%s", s);
            notifier_set_config(&nc);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "notifications.update", "notifier", "", 200);
            return web_send_ok(conn, "Notification settings saved");
        }
    }

    if (strcmp(u, "/api/notifications/test") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        char st[256] = "";
        int rc = notifier_send_test(st, sizeof(st));
        web_auth_audit(&ctx->session, ctx->client_ip, "notifications.test", "notifier", "", rc == 0 ? 200 : 502);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", rc == 0);
        web_jb_kv_str(&b, &f, "status", st);
        if (rc != 0) web_jb_kv_str(&b, &f, "error", st[0] ? st : "Notification test delivery failed");
        ai_buf_append_char(&b, '}');
        int sr = web_send_buf(conn, rc == 0 ? 200 : 502, &b);
        ai_buf_free(&b);
        return sr;
    }

    return 0;
}
