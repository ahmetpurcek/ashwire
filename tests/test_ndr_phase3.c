/*
 * test_ndr_phase3.c — Comprehensive Phase 3 NDR End-to-End Verification Suite
 *
 * Tests:
 *   1. Behavioral Baseline & Jitter-Tolerant C2:
 *        - Welford upload >5 sigma exfiltration anomaly (T1041)
 *        - New East-West lateral movement edge on admin port (T1021)
 *        - First-seen rare outbound process/JA4 fingerprint (T1071)
 *        - Jitter-tolerant +/-25% C2 beacon detection
 *        - SQLite behavior_profiles & behavior_edges round-trip
 *   2. FP Suppression, SONAR -> WARDEN Risk Multiplier & ATLAS Attack Paths:
 *        - Persistent FP suppression blocks matching alerts & survives reload
 *        - SONAR host with high/critical CVEs boosts WARDEN score/severity (+[SONAR: N CVEs])
 *        - ATLAS multi-hop attack path correlation (Recon -> Exploit -> Lateral)
 *   3. Real Loopback HTTP Server Tests for ALL 5 ARBITER Router Drivers + AEGIS Webhooks:
 *        - OPNsense (POST add + POST del + POST reconfigure)
 *        - pfSense (POST add + DELETE + POST apply)
 *        - MikroTik (PUT add + GET .id + DELETE .id)
 *        - UniFi (POST /api/auth/login Cookie+CSRF + POST block + GET list + DELETE)
 *        - OpenWrt (ubus POST add/delete + commit + firewall service event)
 *        - AEGIS webhook dispatch (Slack, Splunk HEC, TheHive JSON payload verification)
 *   4. DOSSIER 12-Control Evidence-Backed Compliance + CSV & SARIF 2.1.0 Export + Ed25519 License Gates:
 *        - 12 compliance rows with real engine evidence
 *        - HTML, RFC 4180 CSV, and valid SARIF 2.1.0 output verification
 *        - Non-RFC8032 default pubkey + ASHWIRE_LICENSE_PUBKEY_HEX override + feature tier gates
 */
#include "platform.h"
#include "storage.h"
#include "warden.h"
#include "behavior.h"
#include "sonar.h"
#include "atlas.h"
#include "arbiter_backend.h"
#include "aegis.h"
#include "dossier.h"
#include "license.h"
#include "threat_intel.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "probe_client.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

/* ===== Tiny Loopback Mock HTTP Server for Router Drivers & Webhooks ===== */
#define MOCK_MAX_REQS 32
typedef struct {
    char method[16];
    char path[256];
    char cookie[128];
    char csrf[128];
    char body[1024];
} MockReq;

typedef struct {
    int            listen_fd;
    int            port;
    _Atomic int    stop;
    pthread_t      tid;
    pthread_mutex_t mu;
    MockReq        reqs[MOCK_MAX_REQS];
    int            req_count;
} MockHttpServer;

static void *mock_http_thread(void *arg) {
    MockHttpServer *s = (MockHttpServer *)arg;
    while (!s->stop) {
        struct timeval tv = { 0, 100000 };
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_fd, &rfds);
        int sr = select(s->listen_fd + 1, &rfds, NULL, NULL, &tv);
        if (sr <= 0) continue;

        int cfd = accept(s->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        struct timeval rtv = { 2, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

        char buf[4096];
        size_t total = 0;
        size_t expected_total = 0;
        while (total < sizeof(buf) - 1) {
            ssize_t n = recv(cfd, buf + total, sizeof(buf) - 1 - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
            buf[total] = '\0';
            char *hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                if (expected_total == 0) {
                    size_t cl = 0;
                    char *clp = strcasestr(buf, "Content-Length:");
                    if (clp && clp < hdr_end) cl = (size_t)strtoul(clp + 15, NULL, 10);
                    expected_total = (size_t)(hdr_end - buf) + 4 + cl;
                }
                if (total >= expected_total) break;
            }
        }
        if (total > 0) {
            buf[total] = '\0';
            MockReq r;
            memset(&r, 0, sizeof(r));
            sscanf(buf, "%15s %255s", r.method, r.path);

            char *ck = strcasestr(buf, "Cookie:");
            if (ck) {
                ck += 7;
                while (*ck == ' ') ck++;
                char *eol = strstr(ck, "\r\n");
                size_t len = eol ? (size_t)(eol - ck) : strlen(ck);
                if (len >= sizeof(r.cookie)) len = sizeof(r.cookie) - 1;
                memcpy(r.cookie, ck, len);
            }
            char *cs = strcasestr(buf, "X-Csrf-Token:");
            if (cs) {
                cs += 13;
                while (*cs == ' ') cs++;
                char *eol = strstr(cs, "\r\n");
                size_t len = eol ? (size_t)(eol - cs) : strlen(cs);
                if (len >= sizeof(r.csrf)) len = sizeof(r.csrf) - 1;
                memcpy(r.csrf, cs, len);
            }
            char *bdy = strstr(buf, "\r\n\r\n");
            if (bdy) {
                bdy += 4;
                snprintf(r.body, sizeof(r.body), "%.1023s", bdy);
            }

            pthread_mutex_lock(&s->mu);
            if (s->req_count < MOCK_MAX_REQS)
                s->reqs[s->req_count++] = r;
            pthread_mutex_unlock(&s->mu);

            char resp[1024];
            if (strcmp(r.path, "/api/auth/login") == 0) {
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\n"
                    "Set-Cookie: TOKEN=unifi_sess_42; Path=/; HttpOnly\r\n"
                    "X-Csrf-Token: csrf_abc_999\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: 11\r\n"
                    "Connection: close\r\n\r\n{\"ok\":true}");
            } else if (strncmp(r.path, "/rest/ip/firewall/address-list?", 31) == 0 && strcmp(r.method, "GET") == 0) {
                const char *jb = "[{\".id\":\"*7A\",\"list\":\"ashwire_sb\",\"address\":\"203.0.113.77\"}]";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            } else if (strncmp(r.path, "/rest/ip/firewall/filter?", 25) == 0 && strcmp(r.method, "GET") == 0) {
                const char *jb = "[{\".id\":\"*9B\",\"comment\":\"ashwire_sb:10.0.0.5:203.0.113.77\"}]";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            } else if (strcmp(r.path, "/api/firewall/filter/searchRule") == 0 && strcmp(r.method, "GET") == 0) {
                const char *jb = "{\"rows\":[{\"uuid\":\"opn-uuid-1\",\"description\":\"ashwire_sb:10.0.0.5:203.0.113.77\"}]}";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            } else if (strcmp(r.path, "/api/v2/firewall/rules") == 0 && strcmp(r.method, "GET") == 0) {
                const char *jb = "{\"data\":[{\"id\":\"42\",\"descr\":\"ashwire_sb:10.0.0.5:203.0.113.77\"}]}";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            } else if (strcmp(r.path, "/proxy/network/api/s/default/rest/firewallrule") == 0 && strcmp(r.method, "GET") == 0) {
                const char *jb = "{\"data\":[{\"_id\":\"uf_other_1\",\"name\":\"user_rule\",\"dst_address\":\"1.2.3.4\"},{\"_id\":\"uf_rule_881\",\"name\":\"ashwire_sb_10.0.0.5_203.0.113.77\",\"dst_address\":\"203.0.113.77\"}]}";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            } else {
                const char *jb = "{\"status\":\"ok\",\"result\":\"saved\"}";
                snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(jb), jb);
            }
            (void)send(cfd, resp, strlen(resp), MSG_NOSIGNAL);
        }
        close(cfd);
    }
    return NULL;
}

static int mock_http_start(MockHttpServer *s) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mu, NULL);
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(s->listen_fd >= 0);
    int yes = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(s->listen_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    socklen_t sl = sizeof(sin);
    assert(getsockname(s->listen_fd, (struct sockaddr *)&sin, &sl) == 0);
    s->port = ntohs(sin.sin_port);
    assert(listen(s->listen_fd, 16) == 0);
    assert(pthread_create(&s->tid, NULL, mock_http_thread, s) == 0);
    return 0;
}

static void mock_http_reset(MockHttpServer *s) {
    pthread_mutex_lock(&s->mu);
    s->req_count = 0;
    pthread_mutex_unlock(&s->mu);
}

static void mock_http_stop(MockHttpServer *s) {
    s->stop = 1;
    pthread_join(s->tid, NULL);
    close(s->listen_fd);
    pthread_mutex_destroy(&s->mu);
}

static int has_alert_matching(const char *substr) {
    static IdsGuiAlert al[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(al, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++) {
        if (strstr(al[i].sig_name, substr) || strstr(al[i].description, substr))
            return 1;
    }
    return 0;
}

#ifdef HAVE_OPENSSL
static void b64_enc_local(const unsigned char *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t j = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned)in[i + 2];
        out[j++] = tbl[(v >> 18) & 63];
        out[j++] = tbl[(v >> 12) & 63];
        out[j++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[j++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[j] = '\0';
}
#endif

static char *read_entire_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    buf[rd] = '\0';
    fclose(f);
    return buf;
}

/* ===== TEST 1: Behavioral Baseline & Jitter-Tolerant C2 ===== */
static void test_behavioral_and_jitter_c2(void) {
    behavior_reset();
    /* Short learning window (0s) and 5 min samples for deterministic unit test */
    behavior_set_params(0, 5, 100000); /* 100 KB exfil floor */
    ids_clear_alerts();

    /* Establish normal baseline for 10.50.0.10 (6 modest ~4 KB outbound flows + known edge + known process) */
    for (int i = 0; i < 6; i++) {
        behavior_observe_flow("10.50.0.10", "198.51.100.10", 443, 6, IDS_DIR_OUTBOUND,
                              4000 + (uint64_t)(i * 150), "firefox", "t13d1516h2_abc_def");
        behavior_observe_flow("10.50.0.10", "10.50.0.2", 445, 6, IDS_DIR_LATERAL,
                              2048, "smbd", NULL);
    }

    /* 1A) Welford >5 sigma upload spike -> T1041 */
    behavior_observe_flow("10.50.0.10", "198.51.100.20", 443, 6, IDS_DIR_OUTBOUND,
                          5000000ULL, "firefox", "t13d1516h2_abc_def");
    assert(has_alert_matching("Upload Spike"));

    /* 1B) New East-West lateral edge on admin port (RDP 3389 to never-seen 10.50.0.99) -> T1021 */
    behavior_observe_flow("10.50.0.10", "10.50.0.99", 3389, 6, IDS_DIR_LATERAL,
                          1024, "xfreerdp", NULL);
    assert(has_alert_matching("New Lateral Edge"));

    /* 1C) First-seen rare outbound process fingerprint after baseline -> T1071 */
    behavior_observe_flow("10.50.0.10", "198.51.100.25", 443, 6, IDS_DIR_OUTBOUND,
                          2000, "cobalt_implant.exe", "t13d1516h2_rare_999");
    assert(has_alert_matching("Rare Outbound Fingerprint"));

    /* 1D) Jitter-tolerant +/-25% C2 beacon detector (base ~60s with 48s..72s jitter) */
    uint32_t sip = inet_addr("10.50.0.10");
    uint32_t dip = inet_addr("203.0.113.55");
    double deltas[7] = { 52.0, 68.0, 55.0, 65.0, 49.0, 71.0, 58.0 };
    double t = 1000.0;
    char desc[192] = "";
    int detected = 0;
    behavior_observe_beacon(sip, dip, 443, t, desc, sizeof(desc));
    for (int i = 0; i < 7; i++) {
        t += deltas[i];
        if (behavior_observe_beacon(sip, dip, 443, t, desc, sizeof(desc))) {
            detected = 1;
            break;
        }
    }
    assert(detected == 1);
    assert(strstr(desc, "Jitter-tolerant C2") != NULL);

    /* 1E) Verify SQLite persistence of behavior_profiles & behavior_edges */
    StorageBehProfile profs[32];
    int pn = storage_load_behavior_profiles(profs, 32);
    assert(pn >= 1);
    int found_host = 0;
    for (int i = 0; i < pn; i++) {
        if (strcmp(profs[i].host_ip, "10.50.0.10") == 0 && profs[i].samples >= 6)
            found_host = 1;
    }
    assert(found_host == 1);

    StorageBehEdge edges[64];
    int en = storage_load_behavior_edges(edges, 64);
    assert(en >= 2);

    BehaviorStats bs;
    behavior_get_stats(&bs);
    assert(bs.profiled_hosts >= 1 && bs.anomalies_raised >= 3);
    printf("  [OK] Test 1: Behavioral baseline (5-sigma upload + lateral edge + rare proc/JA4 + +/-25%% jitter C2 + SQLite)\n");
}

static void helper_ingest_alert(const char *sig, const char *src, const char *dst,
                                uint16_t dport, const char *sev, double score,
                                uint8_t conf, uint8_t dir, const char *tactic,
                                const char *mitre_id, const char *desc) {
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "%s", sig);
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", src);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", dst);
    a.dst_port = dport;
    snprintf(a.severity, sizeof(a.severity), "%s", sev);
    a.score = score;
    a.confidence = conf;
    a.direction = dir;
    snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "%s", tactic);
    snprintf(a.mitre_id, sizeof(a.mitre_id), "%s", mitre_id);
    snprintf(a.sensor_id, sizeof(a.sensor_id), "test");
    snprintf(a.description, sizeof(a.description), "%s", desc);
    ids_ingest_remote_alert(&a);
}

/* ===== TEST 2: FP Suppression, SONAR -> WARDEN Boost & ATLAS Attack Paths ===== */
static void test_suppression_sonar_boost_and_atlas(void) {
    ids_clear_alerts();

    /* 2A) Persistent FP Suppression */
    long long sup_id = ids_suppress_add("Test Benign Sig", "10.60.0.5", "", "Known healthcheck");
    assert(sup_id > 0);
    assert(ids_suppress_count() >= 1);
    assert(ids_is_suppressed("Test Benign Sig", "10.60.0.5", "10.60.0.1", "") == 1);
    assert(ids_is_suppressed("Test Benign Sig", "10.60.0.99", "10.60.0.1", "") == 0);

    /* Inject suppressed alert -> must NOT appear */
    helper_ingest_alert("Test Benign Sig", "10.60.0.5", "10.60.0.1", 80,
                        "HIGH", 6.0, 80, IDS_DIR_LATERAL, "TA0008", "T1021",
                        "Should be suppressed");
    assert(!has_alert_matching("Test Benign Sig"));

    /* Reload from SQLite and verify persistence */
    ids_suppress_reload();
    assert(ids_is_suppressed("Test Benign Sig", "10.60.0.5", "10.60.0.1", "") == 1);
    assert(ids_suppress_remove(sup_id) == 0);
    assert(ids_is_suppressed("Test Benign Sig", "10.60.0.5", "10.60.0.1", "") == 0);

    /* 2B) SONAR -> WARDEN Risk Multiplier */
    portscan_init();
    PortResult pr_smb;
    memset(&pr_smb, 0, sizeof(pr_smb));
    pr_smb.port = 445;
    pr_smb.status = PORT_OPEN;
    snprintf(pr_smb.service, sizeof(pr_smb.service), "smb");
    pr_smb.vuln_count = 2;
    snprintf(pr_smb.vulns[0].cve_id, sizeof(pr_smb.vulns[0].cve_id), "CVE-2017-0144");
    snprintf(pr_smb.vulns[0].severity, sizeof(pr_smb.vulns[0].severity), "CRITICAL");
    pr_smb.vulns[0].cvss = 9.8f;
    snprintf(pr_smb.vulns[1].cve_id, sizeof(pr_smb.vulns[1].cve_id), "CVE-2020-0796");
    snprintf(pr_smb.vulns[1].severity, sizeof(pr_smb.vulns[1].severity), "CRITICAL");
    pr_smb.vulns[1].cvss = 10.0f;

    PortScanResults t;
    memset(&t, 0, sizeof(t));
    snprintf(t.target_ip, sizeof(t.target_ip), "10.60.0.20");
    t.ports = &pr_smb;
    t.ports_count = 1;
    t.ports_capacity = 1;
    t.open_count = 1;
    t.scan_complete = 1;
    t.total_vulns_found = 2;
    t.vuln_ports_count = 1;
    t.crit_vuln_count = 2;
    t.max_cvss = 10.0f;
    portscan_demo_add_target(&t);

    helper_ingest_alert("SMB Exploit Probe", "10.60.0.88", "10.60.0.20", 445,
                        "MEDIUM", 5.0, 80, IDS_DIR_LATERAL, "TA0008", "T1210",
                        "Probe against SMB");
    static IdsGuiAlert al[IDS_MAX_GUI_ALERTS];
    int an = ids_get_alerts_snapshot(al, IDS_MAX_GUI_ALERTS);
    int boosted_ok = 0;
    for (int i = 0; i < an; i++) {
        if (strcmp(al[i].sig_name, "SMB Exploit Probe") == 0) {
            /* MEDIUM (5.0) targeting 2x CRITICAL CVE host must escalate to HIGH/CRITICAL and annotate [SONAR: 2 CVEs] */
            assert(strcmp(al[i].severity, "HIGH") == 0 || strcmp(al[i].severity, "CRITICAL") == 0);
            assert(al[i].score >= 7.0);
            assert(strstr(al[i].description, "[SONAR: 2 CVEs") != NULL);
            boosted_ok = 1;
        }
    }
    assert(boosted_ok == 1);

    /* 2C) ATLAS Multi-Hop Attack Path */
    helper_ingest_alert("Recon Sweep", "10.60.0.88", "10.60.0.20", 22,
                        "MEDIUM", 5.0, 75, IDS_DIR_LATERAL, "TA0043", "T1046",
                        "Initial port sweep");
    helper_ingest_alert("Lateral RDP Pivot", "10.60.0.20", "10.60.0.30", 3389,
                        "HIGH", 8.0, 85, IDS_DIR_LATERAL, "TA0008", "T1021",
                        "Pivoted from compromised SMB host");
    AtlasAttackPath paths[8];
    int pn = atlas_get_attack_paths(paths, 8);
    assert(pn >= 1);
    int found_multihop = 0;
    for (int i = 0; i < pn; i++) {
        if (paths[i].hop_count >= 2 && strcmp(paths[i].hops[0], "10.60.0.88") == 0)
            found_multihop = 1;
    }
    assert(found_multihop == 1);
    printf("  [OK] Test 2: FP Suppression (SQLite) + SONAR->WARDEN Risk Multiplier + ATLAS Multi-Hop Attack Paths\n");
}

/* ===== TEST 3: Real Loopback Mock HTTP Server for ALL 5 Router Drivers + AEGIS Webhooks ===== */
static void test_routers_and_webhooks(void) {
    MockHttpServer srv;
    mock_http_start(&srv);

    char ep[128];
    snprintf(ep, sizeof(ep), "http://127.0.0.1:%d", srv.port);

    /* 3A) OPNsense: wildcard alias + per-victim filter rule */
    mock_http_reset(&srv);
    ArbiterBackendConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = ARB_BACKEND_OPNSENSE;
    snprintf(cfg.endpoint, sizeof(cfg.endpoint), "%s", ep);
    snprintf(cfg.username, sizeof(cfg.username), "key1");
    snprintf(cfg.password, sizeof(cfg.password), "sec1");
    assert(arbiter_backend_configure(&cfg) == 0);
    assert(arbiter_backend_block_ip("*", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("*", "203.0.113.77") == 0);
    assert(srv.req_count == 4);
    assert(strstr(srv.reqs[0].path, "/api/firewall/alias_util/add/ashwire_sb") != NULL);
    assert(strstr(srv.reqs[1].path, "/api/firewall/alias/reconfigure") != NULL);
    assert(strstr(srv.reqs[2].path, "/api/firewall/alias_util/delete/ashwire_sb") != NULL);
    assert(strstr(srv.reqs[3].path, "/api/firewall/alias/reconfigure") != NULL);
    mock_http_reset(&srv);
    assert(arbiter_backend_block_ip("10.0.0.5", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("10.0.0.5", "203.0.113.77") == 0);
    assert(srv.req_count == 5);
    assert(strstr(srv.reqs[0].path, "/api/firewall/filter/addRule") != NULL);
    assert(strstr(srv.reqs[3].path, "/api/firewall/filter/delRule/opn-uuid-1") != NULL);

    /* 3B) pfSense: wildcard alias + per-victim firewall rule */
    mock_http_reset(&srv);
    cfg.type = ARB_BACKEND_PFSENSE;
    snprintf(cfg.token, sizeof(cfg.token), "pfs_api_tok");
    assert(arbiter_backend_configure(&cfg) == 0);
    assert(arbiter_backend_block_ip("*", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("*", "203.0.113.77") == 0);
    assert(srv.req_count == 4);
    assert(strcmp(srv.reqs[0].method, "POST") == 0);
    assert(strstr(srv.reqs[1].path, "/api/v2/firewall/apply") != NULL);
    assert(strcmp(srv.reqs[2].method, "DELETE") == 0);
    assert(strstr(srv.reqs[3].path, "/api/v2/firewall/apply") != NULL);
    mock_http_reset(&srv);
    assert(arbiter_backend_block_ip("10.0.0.5", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("10.0.0.5", "203.0.113.77") == 0);
    assert(srv.req_count == 5);
    assert(strstr(srv.reqs[0].path, "/api/v2/firewall/rule") != NULL);
    assert(strstr(srv.reqs[3].path, "/api/v2/firewall/rule?id=42") != NULL);

    /* 3C) MikroTik: wildcard address-list + per-victim filter rule */
    mock_http_reset(&srv);
    cfg.type = ARB_BACKEND_MIKROTIK;
    assert(arbiter_backend_configure(&cfg) == 0);
    assert(arbiter_backend_block_ip("*", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("*", "203.0.113.77") == 0);
    assert(srv.req_count == 3);
    assert(strcmp(srv.reqs[0].method, "POST") == 0);
    assert(strcmp(srv.reqs[1].method, "GET") == 0);
    assert(strcmp(srv.reqs[2].method, "DELETE") == 0);
    assert(strstr(srv.reqs[2].path, "/rest/ip/firewall/address-list/*7A") != NULL);
    mock_http_reset(&srv);
    assert(arbiter_backend_block_ip("10.0.0.5", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("10.0.0.5", "203.0.113.77") == 0);
    assert(srv.req_count == 3);
    assert(strstr(srv.reqs[2].path, "/rest/ip/firewall/filter/*9B") != NULL);

    /* 3D) UniFi: login (Cookie+CSRF) + block (POST) + unblock (login + GET _id + DELETE) */
    mock_http_reset(&srv);
    cfg.type = ARB_BACKEND_UNIFI;
    assert(arbiter_backend_configure(&cfg) == 0);
    assert(arbiter_backend_block_ip("10.0.0.5", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("10.0.0.5", "203.0.113.77") == 0);
    assert(srv.req_count == 5);
    assert(strcmp(srv.reqs[0].path, "/api/auth/login") == 0);
    assert(strcmp(srv.reqs[1].method, "POST") == 0 && strstr(srv.reqs[1].cookie, "TOKEN=unifi_sess_42") != NULL);
    assert(strstr(srv.reqs[1].csrf, "csrf_abc_999") != NULL);
    assert(strcmp(srv.reqs[4].method, "DELETE") == 0 && strstr(srv.reqs[4].path, "uf_rule_881") != NULL);

    /* 3E) OpenWrt: ubus add + commit + service event, then delete + commit + service event */
    mock_http_reset(&srv);
    cfg.type = ARB_BACKEND_OPENWRT;
    snprintf(cfg.token, sizeof(cfg.token), "ubus_sid_12345");
    assert(arbiter_backend_configure(&cfg) == 0);
    assert(arbiter_backend_block_ip("10.0.0.5", "203.0.113.77", "evil.example") == 0);
    assert(arbiter_backend_unblock_ip("10.0.0.5", "203.0.113.77") == 0);
    assert(srv.req_count == 6);
    assert(strstr(srv.reqs[0].body, "\"add\"") != NULL);
    assert(strstr(srv.reqs[1].body, "\"commit\"") != NULL);
    assert(strstr(srv.reqs[2].body, "config.change") != NULL);
    assert(strstr(srv.reqs[3].body, "\"delete\"") != NULL);
    arbiter_backend_cleanup();

    /* 3F) AEGIS Webhook SOAR (Slack, Splunk HEC, TheHive) */
    mock_http_reset(&srv);
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.rule_id = 7;
    ev.created_ts = time(NULL);
    ev.trigger = AEGIS_TRG_IDS_ALERT;
    ev.status = AEGIS_EV_ACTIVE;
    snprintf(ev.rule_name, sizeof(ev.rule_name), "C2 Quarantine");
    snprintf(ev.target_ip, sizeof(ev.target_ip), "10.50.0.10");
    snprintf(ev.detail, sizeof(ev.detail), "Jittered C2 detected");
    snprintf(ev.webhook_url, sizeof(ev.webhook_url), "%s/hook/soar", ep);

    char wh_err[128] = "";
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "slack");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "splunk_hec");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "thehive");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "teams");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "pagerduty");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "wazuh");
    assert(aegis_dispatch_webhook(&ev, wh_err, sizeof(wh_err)) == 0);

    assert(srv.req_count == 6);
    assert(strstr(srv.reqs[0].body, "\"text\":") != NULL && strstr(srv.reqs[0].body, "C2 Quarantine") != NULL);
    assert(strstr(srv.reqs[1].body, "\"sourcetype\":\"ashwire:aegis\"") != NULL);
    assert(strstr(srv.reqs[2].body, "\"artifacts\"") != NULL && strstr(srv.reqs[2].body, "10.50.0.10") != NULL);
    assert(strstr(srv.reqs[3].body, "MessageCard") != NULL);
    assert(strstr(srv.reqs[4].body, "\"event_action\":\"trigger\"") != NULL);
    assert(strstr(srv.reqs[5].body, "\"integration\":\"ashwire\"") != NULL);

    /* Verify ip6tables is allowlisted for IPv6 DoH fallback */
    const char *ipt6_argv[] = { "/usr/sbin/ip6tables", "-L", NULL };
    assert(arbiter_validate_argv(ipt6_argv) == 1);

    mock_http_stop(&srv);
    printf("  [OK] Test 3: All 5 ARBITER router drivers (OPNsense/pfSense/MikroTik/UniFi/OpenWrt) + AEGIS Webhooks\n");
}

/* ===== TEST 4: DOSSIER Evidence Compliance + CSV & SARIF 2.1.0 + License Gates ===== */
static void test_dossier_and_license(void) {
    /* 4A) Build DOSSIER snapshot from live engines populated above */
    ScanResults scan;
    memset(&scan, 0, sizeof(scan));
    snprintf(scan.network_range, sizeof(scan.network_range), "10.60.0.0/24");
    snprintf(scan.local_iface, sizeof(scan.local_iface), "eth0");
    scan.device_count = 1;
    snprintf(scan.devices[0].ip, sizeof(scan.devices[0].ip), "10.60.0.20");
    snprintf(scan.devices[0].mac, sizeof(scan.devices[0].mac), "00:11:22:33:44:55");
    snprintf(scan.devices[0].hostname, sizeof(scan.devices[0].hostname), "fileserver-01");
    snprintf(scan.devices[0].vendor, sizeof(scan.devices[0].vendor), "Dell Inc.");

    DossierSnapshot *snap = dossier_alloc_snapshot();
    assert(snap != NULL);
    dossier_build_snapshot(&scan, NULL, 0, 0, NULL, snap);

    DossierComplianceRow crows[20];
    int cn = dossier_build_compliance(snap, crows, 20);
    assert(cn == 16);
    /* Verify vulnerability control caught our 2 critical CVEs -> FAIL with real evidence */
    assert(strcmp(crows[1].status, "FAIL") == 0);
    assert(strstr(crows[1].evidence, "2 critical") != NULL);
    /* Verify audit_probe control is present (#13) */
    assert(strstr(crows[12].domain, "Misconfig Audit") != NULL);

    /* Export HTML, CSV, SARIF 2.1.0 to /tmp */
    DossierExportOpts opts;
    dossier_default_export_opts(&opts);
    snprintf(opts.output_dir, sizeof(opts.output_dir), "/tmp/ashwire_p3_reports");
    opts.inc_compliance = 1;

    char p_html[400], p_csv[400], p_sarif[400], err[192];
    opts.format = DOSSIER_FMT_HTML;
    assert(dossier_export_report(snap, &opts, p_html, sizeof(p_html), err, sizeof(err)) == 0);
    opts.format = DOSSIER_FMT_CSV;
    assert(dossier_export_report(snap, &opts, p_csv, sizeof(p_csv), err, sizeof(err)) == 0);
    opts.format = DOSSIER_FMT_SARIF;
    assert(dossier_export_report(snap, &opts, p_sarif, sizeof(p_sarif), err, sizeof(err)) == 0);

    char *html = read_entire_file(p_html);
    char *csv  = read_entire_file(p_csv);
    char *sarif = read_entire_file(p_sarif);
    assert(html && strstr(html, "Evidence-Backed Compliance Control Matrix") != NULL && strstr(html, "2 critical") != NULL);
    assert(csv && strstr(csv, "record_type,ip,mac") != NULL && strstr(csv, "CVE-2017-0144") != NULL && strstr(csv, "COMPLIANCE,") != NULL);
    assert(sarif && strstr(sarif, "sarif-2.1.0.json") != NULL && strstr(sarif, "\"version\": \"2.1.0\"") != NULL
           && strstr(sarif, "SONAR-CVE") != NULL && strstr(sarif, "WARDEN-ALERT") != NULL);
    free(html); free(csv); free(sarif);
    unlink(p_html); unlink(p_csv); unlink(p_sarif);
    dossier_free_snapshot(snap);

    /* 4B) License production key (NOT RFC 8032 test vector) + env override + feature tier gates */
    unsigned char def_pub[32];
    assert(license_get_active_pubkey(def_pub) == 0);
    /* Must NOT be RFC 8032 test key starting with 0xd7, 0x5a, 0x98, 0x01 */
    assert(!(def_pub[0] == 0xd7 && def_pub[1] == 0x5a && def_pub[2] == 0x98 && def_pub[3] == 0x01));

    license_init();
    license_clear();
    assert(license_is_pro() == 0);
    assert(license_feature_allowed(LIC_FEAT_SARIF_EXPORT) == 0);
    assert(license_feature_allowed(LIC_FEAT_AGENT_FLEET) == 0);
    assert(strcmp(license_feature_tier_name(LIC_FEAT_SARIF_EXPORT), "PRO") == 0);
    assert(strcmp(license_feature_tier_name(LIC_FEAT_AGENT_FLEET), "TEAM") == 0);

#ifdef HAVE_OPENSSL
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *kp = NULL;
    assert(pctx && EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_keygen(pctx, &kp) == 1);
    EVP_PKEY_CTX_free(pctx);
    unsigned char pub[32];
    size_t publen = sizeof(pub);
    assert(EVP_PKEY_get_raw_public_key(kp, pub, &publen) == 1 && publen == 32);

    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", pub[i]);
    setenv("ASHWIRE_LICENSE_PUBKEY_HEX", hex, 1);
    assert(license_get_active_pubkey(def_pub) == 1);

    const char *pay = "tier=PRO;holder=Phase3 Corp;email=sec@p3.io;exp=2099-12-31";
    unsigned char sig[64];
    size_t siglen = sizeof(sig);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    assert(EVP_DigestSignInit(mctx, NULL, NULL, NULL, kp) == 1);
    assert(EVP_DigestSign(mctx, sig, &siglen, (const unsigned char *)pay, strlen(pay)) == 1);
    EVP_MD_CTX_free(mctx);

    char pb64[256], sb64[160], key[512], lerr[128];
    b64_enc_local((const unsigned char *)pay, strlen(pay), pb64);
    b64_enc_local(sig, siglen, sb64);
    snprintf(key, sizeof(key), "ASHW-%s.%s", pb64, sb64);

    /* Activate PRO license via env pubkey -> PRO features allowed, TEAM still gated */
    assert(license_activate(key, lerr, sizeof(lerr)) == 0);
    assert(license_is_pro() == 1);
    assert(license_feature_allowed(LIC_FEAT_SARIF_EXPORT) == 1);
    assert(license_feature_allowed(LIC_FEAT_WEBHOOK_SOAR) == 1);
    assert(license_feature_allowed(LIC_FEAT_NETFLOW) == 1);
    assert(license_feature_allowed(LIC_FEAT_BEHAVIOR) == 1);
    assert(license_feature_allowed(LIC_FEAT_AGENT_FLEET) == 0);

    license_clear();
    unsetenv("ASHWIRE_LICENSE_PUBKEY_HEX");
    EVP_PKEY_free(kp);
#endif
    printf("  [OK] Test 4: DOSSIER 16-control compliance (incl. audit_probe) + HTML/CSV/SARIF 2.1.0 + Ed25519 License Gates\n");
}

int main(void) {
    char tmp_db[128];
    snprintf(tmp_db, sizeof(tmp_db), "/tmp/ashwire_p3_test_%d.db", (int)getpid());
    mkdir("/tmp/ashwire_p3_home", 0700);
    setenv("HOME", "/tmp/ashwire_p3_home", 1);

    platform_init();
    assert(storage_init_path(tmp_db) == 0);
    threat_intel_init();
    ids_init();
    atlas_init();
    atlas_set_offline_mode(1);
    aegis_init();
    dossier_init();

    test_behavioral_and_jitter_c2();
    test_suppression_sonar_boost_and_atlas();
    test_routers_and_webhooks();
    test_dossier_and_license();

    dossier_cleanup();
    aegis_cleanup();
    atlas_cleanup();
    portscan_cleanup();
    ids_cleanup();
    behavior_cleanup();
    threat_intel_cleanup();
    storage_cleanup();
    platform_cleanup();
    unlink(tmp_db);
    printf("[PASS] test_ndr_phase3 (Behavioral + Jitter C2 + FP Suppress + SONAR Boost + ATLAS Paths + 5 Routers + Webhooks + DOSSIER CSV/SARIF + License)\n");
    return 0;
}
