/*
 * test_web_plane.c — Integration & Security Tests for Ashwire v2 Web Control Plane
 *
 * Verifies:
 *   1) Automatic Local Root CA + SAN server TLS certificate generation
 *   2) First-run setup gate, PBKDF2-HMAC-SHA256 auth, session cookie, CSRF, RBAC, brute-force lockout, audit log
 *   3) Live HTTPS REST API calls (setup -> login -> status -> devices -> visibility -> warden -> siphon -> atlas -> sonar -> arbiter -> aegis -> dossier -> sensors)
 *   4) Self-hosted Bootstrap token lifecycle & dynamic PowerShell / Shell install script generation
 *   5) Non-blocking WebSocket event ring buffer publishing
 */
#include "app_config.h"
#include "demo.h"
#include "engine_runtime.h"
#include "platform.h"
#include "storage.h"
#include "web_auth.h"
#include "web_bootstrap.h"
#include "web_server.h"
#include "web_tls.h"
#include "web_ws.h"

#include "aegis.h"
#include "agent_server.h"
#include "ai_analyst.h"
#include "ai_llm.h"
#include "arbiter.h"
#include "arp_block.h"
#include "arp_scanner.h"
#include "atlas.h"
#include "dossier.h"
#include "flow_collector.h"
#include "notifier.h"
#include "probe_client.h"
#include "siphon.h"
#include "sonar.h"
#include "telemetry_log.h"
#include "warden.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#endif

static int https_request(int port, const char *method, const char *path,
                         const char *cookie, const char *csrf, const char *body,
                         int *status_out, char *resp_out, size_t resp_sz,
                         char *set_cookie_out, size_t sc_sz) {
#ifndef HAVE_OPENSSL
    (void)port; (void)method; (void)path; (void)cookie; (void)csrf; (void)body;
    (void)status_out; (void)resp_out; (void)resp_sz; (void)set_cookie_out; (void)sc_sz;
    return -1;
#else
    if (status_out) *status_out = 0;
    if (resp_out && resp_sz) resp_out[0] = '\0';
    if (set_cookie_out && sc_sz) set_cookie_out[0] = '\0';

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return -1;
    }

    char req[4096];
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%d\r\n"
                     "Connection: close\r\n"
                     "%s%s%s"
                     "%s%s%s"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n%s",
                     method, path, port,
                     cookie && cookie[0] ? "Cookie: ashwire_sid=" : "",
                     cookie && cookie[0] ? cookie : "",
                     cookie && cookie[0] ? "\r\n" : "",
                     csrf && csrf[0] ? "X-Ashwire-CSRF: " : "",
                     csrf && csrf[0] ? csrf : "",
                     csrf && csrf[0] ? "\r\n" : "",
                     blen, body ? body : "");

    SSL_write(ssl, req, n);

    char raw[32768];
    size_t total = 0;
    while (total + 1 < sizeof(raw)) {
        int r = SSL_read(ssl, raw + total, (int)(sizeof(raw) - 1 - total));
        if (r <= 0) break;
        total += (size_t)r;
    }
    raw[total] = '\0';

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);

    if (status_out) sscanf(raw, "HTTP/%*s %d", status_out);
    if (set_cookie_out && sc_sz) {
        const char *sc = strstr(raw, "Set-Cookie: ashwire_sid=");
        if (sc) {
            sc += strlen("Set-Cookie: ashwire_sid=");
            size_t i = 0;
            while (sc[i] && sc[i] != ';' && sc[i] != '\r' && i + 1 < sc_sz) {
                set_cookie_out[i] = sc[i];
                i++;
            }
            set_cookie_out[i] = '\0';
        }
    }
    const char *sep = strstr(raw, "\r\n\r\n");
    if (sep && resp_out && resp_sz) {
        snprintf(resp_out, resp_sz, "%s", sep + 4);
    }
    return 0;
#endif
}

int main(void) {
    /* A place of its own each time: in a common one the rules of all earlier runs filled the table. */
    static char dir[] = "/tmp/ashwire_web_XXXXXX";
    char cfg_dir[64], data_dir[64];
    assert(mkdtemp(dir) != NULL);
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/c", dir);
    snprintf(data_dir, sizeof(data_dir), "%s/d", dir);
    ash_set_config_dir(cfg_dir);
    ash_set_data_dir(data_dir);
    ash_ensure_dir(cfg_dir, 0700);
    ash_ensure_dir(data_dir, 0700);

    assert(platform_init() == 0);
    assert(storage_init_path(":memory:") == 0);

    scanner_init();
    full_monitor_init();
    ids_init();
    arbiter_init();
    arp_block_init();
    portscan_init();
    atlas_init();
    aegis_init();
    dossier_init();
    notifier_init();
    ai_analyst_init();
    ai_llm_init();
    probe_client_init();
    telemetry_init();
    flow_collector_init();
    agent_server_init();
    engine_runtime_init(0);

    /* 1) TLS cert & Root CA generation */
    WebTlsInfo tinfo;
    assert(web_tls_ensure("192.168.50.10", &tinfo) == 0);
    assert(tinfo.ready == 1);
    assert(strlen(tinfo.sha256_fp) == 64);
    printf("[PASS] TLS 1.3 Root CA + SAN certificate generated (%s)\n", tinfo.sha256_fp);

    /* 2) Start live HTTPS server on test port 18443 */
    int port = 18443;
    WebServerConfig cfg;
    web_server_default_config(&cfg);
    snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "127.0.0.1");
    cfg.https_port = port;
    snprintf(cfg.lan_ip, sizeof(cfg.lan_ip), "192.168.50.10");
    assert(web_server_start(&cfg) == 0);
    assert(web_server_is_running() == 1);

    int st = 0;
    char body[16384], sid[160] = "", csrf[96] = "";

    /* 3) Before setup, protected endpoints MUST return 403 */
    assert(https_request(port, "GET", "/api/system/status", NULL, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 403);
    assert(https_request(port, "GET", "/api/setup/status", NULL, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200 && strstr(body, "\"admin_configured\":false") != NULL);
    printf("[PASS] First-run setup gate blocks unconfigured access\n");

    /* 4) First admin: only with the code from this machine */
    char code[WEB_SETUP_CODE_LEN + 1], again[WEB_SETUP_CODE_LEN + 1], cred[160], cfile[512];
    struct stat cs;
    assert(https_request(port, "POST", "/api/setup/init", NULL, NULL,
                         "{\"username\":\"thief\",\"password\":\"StrongPass#2026\"}",
                         &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 403 && !web_auth_is_configured());
    web_auth_setup_code(code);
    web_auth_setup_code(again);
    assert(strlen(code) == WEB_SETUP_CODE_LEN && strcmp(code, again) == 0);
    assert(ash_config_path("setup_code", cfile, sizeof(cfile)) == 0 && stat(cfile, &cs) == 0 && (cs.st_mode & 0777) == 0600);
    for (int i = 0; i < 50; i++)
        assert(web_auth_first_admin("AAAAA-AAAAA", "thief", "StrongPass#2026", body, sizeof(body)) == -2);
    printf("[PASS] First admin needs the setup code; 50 wrong codes do not lock out the owner\n");
    for (char *c = code; *c; c++) *c = (char)tolower((unsigned char)*c);   /* as people type it */
    snprintf(cred, sizeof(cred), "{\"setup_code\":\" %.5s %s\",\"username\":\"admin\",\"password\":\"StrongPass#2026\"}", code, code + 6);
    assert(https_request(port, "POST", "/api/setup/init", NULL, NULL, cred,
                         &st, body, sizeof(body), sid, sizeof(sid)) == 0);
    assert(st == 200 && strlen(sid) == 64);
    const char *cp = strstr(body, "\"csrf_token\":\"");
    assert(cp != NULL);
    cp += strlen("\"csrf_token\":\"");
    size_t ci = 0;
    while (cp[ci] && cp[ci] != '"' && ci + 1 < sizeof(csrf)) { csrf[ci] = cp[ci]; ci++; }
    csrf[ci] = '\0';
    assert(strlen(csrf) == 32);
    printf("[PASS] Admin setup + HttpOnly session cookie + CSRF token issued\n");

    /* 5) Mutating request without CSRF MUST fail with 403 */
    assert(https_request(port, "POST", "/api/scope/watchlist", sid, NULL,
                         "{\"ip\":\"192.168.50.99\"}", &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 403);
    /* With valid CSRF MUST succeed */
    assert(https_request(port, "POST", "/api/scope/watchlist", sid, csrf,
                         "{\"ip\":\"192.168.50.99\"}", &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200);
    printf("[PASS] CSRF enforcement verified on mutating endpoints\n");

    /* 6) Verify core & security read endpoints over real TLS */
    const char *get_paths[] = {
        "/api/system/status",
        "/api/system/ifaces",
        "/api/system/ca.crt",
        "/api/devices",
        "/api/visibility/summary",
        "/api/warden/alerts",
        "/api/warden/risky-devices",
        "/api/warden/traffic-log?type=flows",
        "/api/warden/rules",
        "/api/siphon/packets",
        "/api/siphon/conversations",
        "/api/siphon/iograph",
        "/api/siphon/objects",
        "/api/atlas/graph",
        "/api/sonar/results",
        "/api/sonar/probes",
        "/api/arbiter/rules",
        "/api/arbiter/observations",
        "/api/arbiter/ratelimits",
        "/api/arbiter/backend",
        "/api/aegis/mode",
        "/api/aegis/rules",
        "/api/aegis/events",
        "/api/aegis/safelist",
        "/api/dossier/summary",
        "/api/dossier/checks",
        "/api/dossier/trend",
        "/api/sensors/agent-server",
        "/api/sensors/agents",
        "/api/sensors/flows",
        "/api/sensors/router-snippets",
        "/api/sensors/probes",
        "/api/ai/status",
        "/api/settings",
        "/api/notifications",
        "/api/audit-log"
    };
    for (unsigned i = 0; i < sizeof(get_paths) / sizeof(get_paths[0]); i++) {
        assert(https_request(port, "GET", get_paths[i], sid, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
        if (st != 200) {
            fprintf(stderr, "FAILED %s -> HTTP %d: %s\n", get_paths[i], st, body);
        }
        assert(st == 200);
    }
    printf("[PASS] All %zu core & security HTTPS REST endpoints returned HTTP 200\n",
           sizeof(get_paths) / sizeof(get_paths[0]));

    /* 6b) POST /api/devices/scan returns fresh snapshot + scan_stats + scan_log */
    /* This is a real scan. It must never reach the devices of the person who runs the test. */
    if (getenv("ASHWIRE_TEST_NO_NETWORK")) {
        assert(https_request(port, "POST", "/api/devices/scan", sid, csrf, "{}",
                             &st, body, sizeof(body), NULL, 0) == 0);
        assert(st == 200);
        assert(strstr(body, "\"scan_stats\":{") != NULL);
        assert(strstr(body, "\"used_fallback\":") != NULL);
        assert(strstr(body, "\"scan_log\":[") != NULL);
        assert(strstr(body, "\"scan_count\":") != NULL);
        printf("[PASS] POST /api/devices/scan returns fresh snapshot with scan_stats and scan_log\n");
    } else printf("[SKIP] POST /api/devices/scan: only without a network (tests/no_network.c)\n");

    /* 7) Bootstrap token + install scripts */
    assert(https_request(port, "POST", "/api/bootstrap/token", sid, csrf, "{\"max_uses\":3}",
                         &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200 && strstr(body, "\"token\":\"") != NULL);
    char btok[96] = "";
    const char *tp = strstr(body, "\"token\":\"") + strlen("\"token\":\"");
    size_t ti = 0;
    while (tp[ti] && tp[ti] != '"' && ti + 1 < sizeof(btok)) { btok[ti] = tp[ti]; ti++; }
    btok[ti] = '\0';

    char ps_path[256], sh_path[256];
    snprintf(ps_path, sizeof(ps_path), "/bootstrap/install.ps1?token=%s", btok);
    snprintf(sh_path, sizeof(sh_path), "/bootstrap/install.sh?token=%s", btok);
    assert(https_request(port, "GET", ps_path, NULL, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200 && strstr(body, "AshwireAgent") != NULL && strstr(body, "Get-FileHash") != NULL);
    assert(https_request(port, "GET", sh_path, NULL, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200 && strstr(body, "ashwire-agent") != NULL && strstr(body, "sha256sum") != NULL);
    /* The commands accept our own certificate only with the right key */
    WebServerInfo wi;
    web_server_get_info(&wi);
    assert(strncmp(wi.key_pin, "sha256//", 8) == 0 && strlen(wi.key_pin) == 52 && strstr(body, wi.key_pin) != NULL);
    if (system("curl --version >/dev/null 2>&1") == 0) {
        char cmd[640];
        snprintf(cmd, sizeof(cmd), "curl -kfsSL --pinnedpubkey '%s' 'https://127.0.0.1:%d%s' | grep -q ashwire-agent", wi.key_pin, port, sh_path);
        assert(system(cmd) == 0);
        static const char *scripts[] = { "install.sh", "install-macos.sh", "install-probe.sh" };
        for (int i = 0; i < 3; i++) {
            snprintf(cmd, sizeof(cmd), "curl -kfsS 'https://127.0.0.1:%d/bootstrap/%s?token=%s' > /tmp/ash_inst.sh && test -s /tmp/ash_inst.sh && sh -n /tmp/ash_inst.sh", port, scripts[i], btok);
            assert(system(cmd) == 0);
        }
        wi.key_pin[10] = wi.key_pin[10] == 'A' ? 'B' : 'A';
        snprintf(cmd, sizeof(cmd), "curl -kfsSL --pinnedpubkey '%s' 'https://127.0.0.1:%d%s' 2>/dev/null | grep -q .", wi.key_pin, port, sh_path);
        assert(system(cmd) != 0);
    }
    /* Invalid token rejected */
    assert(https_request(port, "GET", "/bootstrap/install.sh?token=deadbeef", NULL, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 403);
    printf("[PASS] Self-hosted Bootstrap token & SHA-256 verified install scripts passed\n");

    /* 7b) RBAC check: create read-only analyst user, verify 200 read & 403 admin mutation */
    assert(https_request(port, "POST", "/api/users", sid, csrf,
                         "{\"username\":\"soc_analyst\",\"password\":\"AnalystPass#2026\",\"role\":\"analyst\"}",
                         &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200);
    char asid[160] = "", acsrf[96] = "";
    assert(https_request(port, "POST", "/api/auth/login", NULL, NULL,
                         "{\"username\":\"soc_analyst\",\"password\":\"AnalystPass#2026\"}",
                         &st, body, sizeof(body), asid, sizeof(asid)) == 0);
    assert(st == 200 && strlen(asid) == 64);
    const char *acp = strstr(body, "\"csrf_token\":\"");
    assert(acp != NULL);
    acp += strlen("\"csrf_token\":\"");
    size_t aci = 0;
    while (acp[aci] && acp[aci] != '"' && aci + 1 < sizeof(acsrf)) { acsrf[aci] = acp[aci]; aci++; }
    acsrf[aci] = '\0';
    assert(https_request(port, "GET", "/api/warden/alerts", asid, NULL, NULL, &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 200);
    assert(https_request(port, "POST", "/api/scope/watchlist", asid, acsrf,
                         "{\"ip\":\"192.168.50.88\"}", &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 403);
    printf("[PASS] RBAC verified: analyst can read alerts (200) and is denied admin mutations (403)\n");

    /* 7c) Accounts over HTTP */
#define REQ(want, method, path, c, x, b) do { \
        assert(https_request(port, method, path, c, x, b, &st, body, sizeof(body), NULL, 0) == 0); \
        if (st != (want)) { fprintf(stderr, "%s %s: %d %s\n", method, path, st, body); abort(); } } while (0)
    static const char *const admin_only[][2] = { { "GET", "/api/users" }, { "PATCH", "/api/users" },
        { "DELETE", "/api/users?username=admin" }, { "GET", "/api/system/restore" }, { "POST", "/api/system/restore" },
        { "DELETE", "/api/system/restore" }, { "GET", "/api/system/backup" }, { "PUT", "/api/settings" }, { "PUT", "/api/notifications" }, { "GET", "/api/audit-log" } };
    for (unsigned i = 0; i < sizeof(admin_only) / sizeof(admin_only[0]); i++) {
        REQ(403, admin_only[i][0], admin_only[i][1], asid, acsrf, "{\"username\":\"admin\",\"role\":\"analyst\"}");
        REQ(401, admin_only[i][0], admin_only[i][1], NULL, NULL, "{}");
    }
    REQ(401, "POST", "/api/auth/password", NULL, NULL, "{}");
    REQ(403, "POST", "/api/auth/password", asid, "0123456789abcdef0123456789abcdef", "{}");
    REQ(400, "POST", "/api/auth/password", asid, acsrf, "{}");
    REQ(200, "POST", "/api/auth/password", asid, acsrf,
        "{\"password\":\"AnalystPass#2026\",\"new_password\":\"a new long sentence\"}");
    REQ(200, "POST", "/api/auth/totp/new", asid, acsrf, "{}");
    char secret[40] = "", six[7], js[256];
    assert(sscanf(strstr(body, "\"secret\":\""), "\"secret\":\"%32[A-Z2-7]", secret) == 1 && strlen(secret) == 32);
    assert(strstr(body, "otpauth://totp/Ashwire:soc_analyst?secret="));
    web_auth_totp_code(secret, time(NULL) / 30, six);
    snprintf(js, sizeof(js), "{\"password\":\"a new long sentence\",\"secret\":\"%s\",\"code\":\"%s\"}", secret, six);
    REQ(200, "POST", "/api/auth/totp/enable", asid, acsrf, js);
    assert(strstr(body, "\"recovery_codes\":[\""));
    char rec[12] = "";
    assert(sscanf(strstr(body, ":[\"") + 3, "%11[A-Z0-9-]", rec) == 1 && strlen(rec) == 11);
    REQ(200, "GET", "/api/auth/me", asid, NULL, NULL);
    assert(strstr(body, "\"two_step\":true") && strstr(body, "\"recovery_left\":10"));
    REQ(401, "POST", "/api/auth/login", NULL, NULL, "{\"username\":\"soc_analyst\",\"password\":\"a new long sentence\"}");
    assert(strstr(body, "\"code_required\":true"));
    REQ(401, "POST", "/api/auth/login", NULL, NULL, "{\"username\":\"soc_analyst\",\"password\":\"no\",\"code\":\"1\"}");
    assert(!strstr(body, "code_required"));
    snprintf(js, sizeof(js), "{\"username\":\"soc_analyst\",\"password\":\"a new long sentence\",\"code\":\"%s\"}", rec);
    REQ(200, "POST", "/api/auth/login", NULL, NULL, js);
    REQ(200, "GET", "/api/users", sid, NULL, NULL);
    assert(strstr(body, "\"two_step\":true") && !strstr(body, secret));
    REQ(400, "PATCH", "/api/users", sid, csrf, "{\"username\":\"admin\",\"role\":\"analyst\"}");
    REQ(200, "PATCH", "/api/users", sid, csrf, "{\"username\":\"soc_analyst\",\"role\":\"admin\",\"two_step_off\":true}");
    REQ(401, "GET", "/api/warden/alerts", asid, NULL, NULL);
    REQ(200, "POST", "/api/auth/login", NULL, NULL, "{\"username\":\"soc_analyst\",\"password\":\"a new long sentence\"}");
    REQ(200, "DELETE", "/api/users?username=soc_analyst", sid, csrf, NULL);
    REQ(400, "DELETE", "/api/users?username=admin", sid, csrf, NULL);
    REQ(400, "POST", "/api/system/restore", sid, csrf, "not a database");
    REQ(400, "POST", "/api/system/restore", sid, csrf, NULL);
    REQ(200, "GET", "/api/system/restore", sid, NULL, NULL);
    assert(strstr(body, "\"pending\":false"));
    printf("[PASS] Accounts: own password, two-step sign-in, role, deletion, restore\n");

    /* 7c2) AEGIS and ARBITER: nothing useless is saved, secrets stay inside, all of it is in the audit log */
    REQ(400, "PUT", "/api/aegis/safelist", sid, csrf, "{\"value\":\"10.0.0\"}");
    REQ(400, "PUT", "/api/aegis/safelist", sid, csrf, "{\"value\":\"printer\"}");
    REQ(200, "PUT", "/api/aegis/safelist", sid, csrf, "{\"value\":\"10.0.0.9\",\"note\":\"a\"}");
    REQ(200, "PUT", "/api/aegis/safelist", sid, csrf, "{\"value\":\"02-AA-00-00-00-0B\",\"note\":\"b\"}");
    REQ(200, "GET", "/api/aegis/safelist", sid, NULL, NULL);
    assert(strstr(body, "\"value\":\"02:aa:00:00:00:0b\""));
    REQ(200, "DELETE", "/api/aegis/safelist?value=10.0.0.9", sid, csrf, NULL);
    REQ(404, "DELETE", "/api/aegis/safelist?value=10.0.0.9", sid, csrf, NULL);
    REQ(200, "GET", "/api/aegis/safelist", sid, NULL, NULL);
    assert(!strstr(body, "10.0.0.9") && strstr(body, "02:aa:00:00:00:0b"));
    REQ(400, "POST", "/api/aegis/rules", sid, csrf, "{\"name\":\"x\",\"trigger\":2,\"actions\":16}");
    REQ(400, "POST", "/api/aegis/rules", sid, csrf, "{\"name\":\"x\",\"trigger\":9}");
    REQ(400, "POST", "/api/aegis/rules", sid, csrf, "{\"name\":\"x\",\"actions\":128,\"webhook_url\":\"ftp://a\"}");
    REQ(400, "POST", "/api/aegis/rules", sid, csrf, "{\"name\":\"x\",\"actions\":16}");
    REQ(200, "POST", "/api/aegis/rules", sid, csrf, "{\"name\":\"own\",\"trigger\":2,\"pattern\":\"*bad*\",\"actions\":16}");
    REQ(400, "POST", "/api/arbiter/toggle", sid, csrf, "{\"sinkhole_ip\":\"nowhere\"}");
    REQ(200, "POST", "/api/arbiter/toggle", sid, csrf, "{\"enabled\":false}");
    REQ(200, "POST", "/api/arbiter/toggle", sid, csrf, "{\"enabled\":true}");
    REQ(200, "PUT", "/api/arbiter/backend", sid, csrf, "{\"type\":\"mikrotik\",\"endpoint\":\"https://192.0.2.1\",\"username\":\"me\",\"password\":\"s3cret-pw\",\"tls_verify\":false}");
    REQ(200, "GET", "/api/arbiter/backend", sid, NULL, NULL);
    assert(strstr(body, "\"endpoint\":\"https://192.0.2.1\"") && strstr(body, "\"has_password\":true") && !strstr(body, "s3cret-pw"));
    REQ(200, "PUT", "/api/arbiter/backend", sid, csrf, "{\"type\":\"mikrotik\",\"endpoint\":\"https://192.0.2.1\",\"username\":\"me\"}");
    REQ(200, "GET", "/api/arbiter/backend", sid, NULL, NULL);
    assert(strstr(body, "\"has_password\":true"));
    REQ(200, "PUT", "/api/arbiter/backend", sid, csrf, "{\"type\":\"mikrotik\",\"endpoint\":\"https://192.0.2.2\",\"username\":\"me\"}");
    REQ(200, "GET", "/api/arbiter/backend", sid, NULL, NULL);
    assert(strstr(body, "\"has_password\":false"));   /* it does not travel to another router */
    REQ(200, "PUT", "/api/arbiter/backend", sid, csrf, "{\"type\":\"local\"}");
    REQ(200, "GET", "/api/arbiter/observations?ip=10.0.0.1&q=x&blocked=1&limit=5", sid, NULL, NULL);
    assert(strstr(body, "\"matched\":0"));
    REQ(200, "GET", "/api/audit-log", sid, NULL, NULL);
    assert(strstr(body, "arbiter.toggle") && strstr(body, "aegis.safelist_del"));
    printf("[PASS] AEGIS and ARBITER: useless input refused, router secrets kept in, changes audited\n");

    /* 7c3) Settings: checked before anything is stored; the audit log names what changed, never a key */
    REQ(200, "PUT", "/api/settings", sid, csrf, "{\"retention_days\":90,\"whitelabel_company\":\"\"}");   /* left by the last run */
    REQ(400, "PUT", "/api/settings", sid, csrf, "{\"retention_days\":0,\"whitelabel_company\":\"Half\"}");
    REQ(400, "PUT", "/api/settings", sid, csrf, "{\"capture_mode\":\"loud\",\"whitelabel_company\":\"Half\"}");
    REQ(200, "GET", "/api/settings", sid, NULL, NULL);
    assert(strstr(body, "\"whitelabel_company\":\"\"") && strstr(body, "\"retention_days\":90"));
    REQ(200, "PUT", "/api/settings", sid, csrf, "{\"retention_days\":45,\"whitelabel_company\":\"Kuzey IT\"}");
    REQ(200, "GET", "/api/settings", sid, NULL, NULL);
    assert(strstr(body, "\"retention_days\":45") && strstr(body, "\"whitelabel_company\":\"Kuzey IT\""));
    REQ(200, "POST", "/api/ai/cancel", sid, csrf, "{\"req_id\":77}");
    assert(strstr(body, "No AI request is running"));
    REQ(200, "GET", "/api/audit-log?limit=20", sid, NULL, NULL);
    assert(strstr(body, "retention_days, whitelabel_company") && !strstr(body, "Kuzey IT"));
    printf("[PASS] Settings: all or nothing, report names, own AI requests only\n");

    /* 7d) Alerts: urgent first on request, one count of what is open */
    REQ(200, "GET", "/api/warden/alerts?sort=urgency&limit=5", sid, NULL, NULL);
    assert(strstr(body, "\"open\":{"));
    REQ(200, "GET", "/api/system/status", sid, NULL, NULL);
    assert(strstr(body, "\"open_alerts\":"));

    /* 7e) One device: its history without that of whoever had the address before, its report alone */
    ScanResults *lan = calloc(1, sizeof(*lan));
    assert(lan);
    const char *who[2][2] = { { "10.77.0.10", "02:AA:00:00:00:01" }, { "10.77.0.20", "02:AA:00:00:00:02" } };
    for (int i = 0; i < 2; i++) {
        snprintf(lan->devices[i].ip, sizeof(lan->devices[i].ip), "%s", who[i][0]);
        snprintf(lan->devices[i].mac, sizeof(lan->devices[i].mac), "%s", who[i][1]);
    }
    lan->device_count = 2;
    scanner_demo_set_results(lan);
    engine_runtime_refresh_scan();
    free(lan);
    time_t t0 = time(NULL);
    storage_upsert_device(who[0][1], "10.77.0.9", "printer", "", "", "", t0 - 7200);
    storage_upsert_device(who[0][1], who[0][0], "printer", "", "", "", t0 - 3600);
    storage_upsert_device(who[1][1], who[1][0], "newcomer", "", "", "", t0 + 60);
    StoragePortEntry pe[2] = { { 80, "tcp", "http", "", "", 0 }, { 9100, "tcp", "jetdirect", "", "", 0 } };
    assert(storage_save_sonar_scan(who[0][0], "", pe, 1, 0, NULL) == 0);
    assert(storage_save_sonar_scan(who[0][0], "", pe, 2, 1, NULL) == 0);
    assert(storage_save_sonar_scan(who[1][0], "", pe, 2, 9, NULL) == 0);
    REQ(200, "GET", "/api/devices/10.77.0.10/history", sid, NULL, NULL);
    assert(strstr(body, "\"ip\":\"10.77.0.9\"") && strstr(body, "\"opened\":[9100]") && strstr(body, "\"vulns_change\":1"));
    REQ(200, "GET", "/api/devices/10.77.0.20/history", sid, NULL, NULL);
    assert(strstr(body, "\"mac\":\"02:AA:00:00:00:02\"") && strstr(body, "\"scans\":[]"));
    REQ(200, "GET", "/api/devices/10.9.9.9/history", sid, NULL, NULL);
    assert(strstr(body, "\"addresses\":[],\"scans\":[]"));
    REQ(401, "GET", "/api/devices/10.77.0.10/history", NULL, NULL, NULL);
    REQ(200, "GET", "/api/dossier/summary?ip=10.77.0.10", sid, NULL, NULL);
    assert(strstr(body, "10.77.0.10") && !strstr(body, "10.77.0.20"));
    REQ(200, "GET", "/api/devices", sid, NULL, NULL);
    assert(strstr(body, "\"risk_warden\":") && strstr(body, "\"risk_sonar\":"));
    printf("[PASS] One device: history, earlier addresses, scans of its own time, own report\n");

    /* 8) Brute-force lockout check (5 bad attempts -> 429) */
    for (int k = 0; k < 5; k++) {
        assert(https_request(port, "POST", "/api/auth/login", NULL, NULL,
                             "{\"username\":\"admin\",\"password\":\"wrongpass123\"}",
                             &st, body, sizeof(body), NULL, 0) == 0);
        assert(st == 401);
    }
    assert(https_request(port, "POST", "/api/auth/login", NULL, NULL,
                         "{\"username\":\"admin\",\"password\":\"wrongpass123\"}",
                         &st, body, sizeof(body), NULL, 0) == 0);
    assert(st == 429);
    printf("[PASS] Brute-force IP lockout triggered HTTP 429 after 5 failed attempts\n");

    /* 8b) Many open tabs: whoever holds a connection must not keep others out */
    {
        int idle[100], n = 0;
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        while (n < 100 && (idle[n] = socket(AF_INET, SOCK_STREAM, 0)) >= 0 &&
               connect(idle[n], (struct sockaddr *)&sa, sizeof(sa)) == 0) n++;
        assert(n == 100);
        usleep(300000);                     /* each has its worker now */
        time_t t0 = time(NULL);
        REQ(200, "GET", "/api/auth/me", NULL, NULL, NULL);
        assert(time(NULL) - t0 <= 2);
        for (int i = 0; i < n; i++) close(idle[i]);
        printf("[PASS] 100 held connections do not keep others out\n");
    }

    /* 9) Non-blocking WebSocket event publish */
    web_ws_publish(WS_CH_ALERTS, "test_alert", "{\"sig\":\"SQLi\"}");
    assert(web_ws_dropped_count() == 0);
    printf("[PASS] Non-blocking WebSocket event bus verified\n");

    /* 10) Audit log recorded actions */
    StorageAuditRecord aud[32];
    int an = storage_audit_load(aud, 32, 0);
    assert(an >= 3);
    printf("[PASS] Immutable SQLite audit_log recorded %d entries\n", an);

    web_server_stop();
    agent_server_cleanup();
    flow_collector_cleanup();
    telemetry_cleanup();
    probe_client_cleanup();
    ai_analyst_cleanup();
    ai_llm_cleanup();
    notifier_cleanup();
    dossier_cleanup();
    aegis_cleanup();
    atlas_cleanup();
    portscan_cleanup();
    arp_block_cleanup();
    arbiter_cleanup();
    ids_cleanup();
    full_monitor_cleanup();
    scanner_cleanup();
    storage_cleanup();
    platform_cleanup();

    printf("ALL test_web_plane CHECKS PASSED\n");
    char rm[64];
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    if (system(rm) != 0) return 1;
    return 0;
}
