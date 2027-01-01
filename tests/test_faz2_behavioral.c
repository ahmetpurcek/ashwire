/*
 * test_faz2_behavioral.c — Comprehensive Regression & Verification Suite for Faz 2
 *
 * Verifies every Faz 2 behavioral, statistical, correlation & UI-backed API capability:
 *   1. 16,384-slot Multi-Signal C2 Beaconing (FFT/DFT + IQR/CV + payload size CV +
 *      benign whitelist): catches +/-45% jittered C2 beacon, whitelists NTP/OCSP/custom
 *      domains, rejects random human traffic (0 FP), scales past 256 flows, and
 *      via behavior_observe_beacon_ex() / behavior_observe_beacon_str().
 *   2. Behavioral Baseline v2:
 *      - Time-of-Day / Day-of-Week Off-Hours Sensitive Access (T1078)
 *      - Process-Network LOLBin Anomaly (T1059)
 *      - Rare Country / ASN Exfiltration via ATLAS GeoIP integration (T1041)
 *      - Batched SQLite transaction persistence across behavior_cleanup()/behavior_init()
 *   3. Graph-Based Attack Storylines (Incident Engine v2):
 *      - Multi-target scan + multi-hop lateral pivot + C2/exfil + out-of-order
 *        connected-component bridging merge into ONE unified Attack Storyline
 *   4. MITRE ATT&CK 15-Tactic Coverage Matrix:
 *      - All 15 official tactics (TA0043..TA0040), live Suricata rule counts, live alert
 *        counts, and honest STRONG / PARTIAL / BLIND_SPOT coverage grading
 *   5. Live HTTPS API endpoints:
 *      - GET /api/warden/storylines
 *      - GET /api/warden/mitre-heatmap
 *      - GET /api/warden/behavior
 *      - POST /api/warden/behavior/whitelist
 *      - GET /api/warden/alerts?q=<MITRE tactic>
 */
#include "app_config.h"
#include "atlas.h"
#include "behavior.h"
#include "platform.h"
#include "sonar.h"
#include "storage.h"
#include "warden.h"
#include "warden_sig.h"
#include "web_auth.h"
#include "web_server.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#endif

static uint32_t ip4_h(const char *s) {
    struct in_addr a;
    assert(inet_pton(AF_INET, s, &a) == 1);
    return ntohl(a.s_addr);
}

static int has_alert_sig(const char *substr) {
    static IdsGuiAlert arr[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(arr, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++) {
        if (strstr(arr[i].sig_name, substr) != NULL) return 1;
    }
    return 0;
}

static time_t make_local_ts_wday(int target_wday, int hour, int minute) {
    time_t base = time(NULL);
    struct tm tmv;
    localtime_r(&base, &tmv);
    int diff = target_wday - tmv.tm_wday;
    tmv.tm_mday += diff;
    tmv.tm_hour = hour;
    tmv.tm_min  = minute;
    tmv.tm_sec  = 0;
    return mktime(&tmv);
}

static time_t make_local_ts(int hour, int minute) {
    time_t base = time(NULL);
    struct tm tmv;
    localtime_r(&base, &tmv);
    tmv.tm_hour = hour;
    tmv.tm_min  = minute;
    tmv.tm_sec  = 0;
    return mktime(&tmv);
}

#ifdef HAVE_OPENSSL
static int https_req(int port, const char *method, const char *path,
                     const char *cookie, const char *csrf, const char *body,
                     int *status_out, char *resp_out, size_t resp_sz) {
    if (status_out) *status_out = 0;
    if (resp_out && resp_sz) resp_out[0] = '\0';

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

    char req[8192];
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%d\r\n"
                     "Connection: close\r\n"
                     "%s%s%s"
                     "%s%s%s"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n\r\n%s",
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
    size_t got = 0;
    int r;
    while (got + 1 < sizeof(raw) &&
           (r = SSL_read(ssl, raw + got, (int)(sizeof(raw) - 1 - got))) > 0) {
        got += (size_t)r;
    }
    raw[got] = '\0';
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);

    int sc = 0;
    sscanf(raw, "HTTP/%*s %d", &sc);
    if (status_out) *status_out = sc;
    const char *sep = strstr(raw, "\r\n\r\n");
    if (sep && resp_out && resp_sz) {
        snprintf(resp_out, resp_sz, "%s", sep + 4);
    }
    return 0;
}
#endif

/* ==================================================================
 *  1. 16K Multi-Signal C2 Beaconing (FFT + IQR + Size CV + Whitelist)
 * ================================================================== */
static void test_multisignal_beaconing(void) {
    printf("  [1] 16K Multi-Signal C2 Beaconing (FFT/IQR/SizeCV/Whitelist)...\n");
    behavior_beacon_reset();
    behavior_beacon_whitelist_clear();

    uint32_t host = ip4_h("10.40.0.10");
    uint32_t c2   = ip4_h("198.51.100.200");
    char desc[256] = "";

    /* 1a. +/-45% jittered Cobalt Strike beacon (~60s sleep, consistent ~148B payload) */
    const double jitter_dts[] = { 35.0, 84.0, 42.0, 79.0, 51.0, 86.0, 36.0, 75.0, 48.0, 82.0, 39.0 };
    const uint32_t c2_sizes[] = { 148, 152, 144, 150, 148, 156, 146, 150, 148, 152, 144, 150 };
    double t = 10000.0;
    int detected = 0;
    for (int i = 0; i <= 11; i++) {
        if (i > 0) t += jitter_dts[i - 1];
        if (behavior_observe_beacon_ex(host, c2, 443, t, c2_sizes[i],
                                       "cdn-edge.evil-c2.test", desc, sizeof(desc))) {
            detected = 1;
            break;
        }
    }
    assert(detected == 1);
    assert(strstr(desc, "FFT=") != NULL);
    assert(strstr(desc, "sizeCV=") != NULL);

    /* 1b. Benign NTP (port 123) and OCSP domain MUST be whitelisted (0 FP) */
    uint32_t ntp_srv = ip4_h("198.51.100.123");
    t = 20000.0;
    int ntp_hit = 0;
    for (int i = 0; i < 12; i++, t += 64.0) {
        if (behavior_observe_beacon_ex(host, ntp_srv, 123, t, 48, NULL, desc, sizeof(desc)))
            ntp_hit = 1;
    }
    assert(ntp_hit == 0);

    uint32_t ocsp_srv = ip4_h("198.51.100.80");
    t = 30000.0;
    int ocsp_hit = 0;
    for (int i = 0; i < 12; i++, t += 30.0) {
        if (behavior_observe_beacon_ex(host, ocsp_srv, 443, t, 220, "ocsp.digicert.com", desc, sizeof(desc)))
            ocsp_hit = 1;
    }
    assert(ocsp_hit == 0);

    /* 1c. Runtime custom whitelist */
    assert(behavior_beacon_whitelist_add("metrics.corp.internal") == 0);
    assert(behavior_beacon_is_whitelisted(ip4_h("198.51.100.50"), 443, "push.metrics.corp.internal") == 1);
    t = 40000.0;
    int wl_hit = 0;
    for (int i = 0; i < 12; i++, t += 15.0) {
        if (behavior_observe_beacon_ex(host, ip4_h("198.51.100.50"), 443, t, 128,
                                       "push.metrics.corp.internal", desc, sizeof(desc)))
            wl_hit = 1;
    }
    assert(wl_hit == 0);

    /* 1d. Random human browsing intervals + wildly varying payload sizes -> 0 FP */
    const double human_dts[] = { 3.0, 78.0, 11.0, 145.0, 4.0, 92.0, 19.0, 210.0, 6.0, 55.0, 130.0, 8.0, 175.0 };
    const uint32_t human_sz[] = { 120, 48000, 350, 95000, 80, 14200, 620, 180000, 200, 24000, 900, 71000, 400, 5100 };
    uint32_t web_srv = ip4_h("198.51.100.90");
    t = 50000.0;
    int human_hit = 0;
    for (int i = 0; i <= 13; i++) {
        if (i > 0) t += human_dts[i - 1];
        if (behavior_observe_beacon_ex(host, web_srv, 443, t, human_sz[i],
                                       "news-portal.example", desc, sizeof(desc)))
            human_hit = 1;
    }
    assert(human_hit == 0);

    /* 1e. Scale beyond old 256-slot limit (insert 320 distinct periodic flows) + verify snapshot */
    for (int k = 1; k <= 320; k++) {
        uint32_t dip = ip4_h("198.51.101.1") + (uint32_t)k;
        for (int s = 0; s < 5; s++) {
            behavior_observe_beacon_ex(host, dip, 8443, 60000.0 + s * 20.0, 200, NULL, NULL, 0);
        }
    }
    BehaviorStats st;
    behavior_get_stats(&st);
    assert(st.tracked_beacons >= 320);
    assert(st.alerted_beacons >= 1);

    BehBeaconSummary bcs[16];
    int bn = behavior_get_beacons(bcs, 16);
    assert(bn >= 1);
    assert(bcs[0].alerted == 1);
    assert(bcs[0].score >= 64);
    assert(bcs[0].fft_score > 0.45);
    assert(strcmp(bcs[0].domain, "cdn-edge.evil-c2.test") == 0);

    /* 1f. Unified behavior_observe_beacon_ex() with zero-payload cadence */
    uint32_t c2_2 = ip4_h("198.51.100.201");
    t = 70000.0;
    int ws_hit = 0;
    for (int i = 0; i < 10; i++, t += 10.0) {
        if (behavior_observe_beacon_ex(host, c2_2, 8080, t, 0, NULL, desc, sizeof(desc))) {
            ws_hit = 1;
            break;
        }
    }
    assert(ws_hit == 1);

    /* 1g. IPv6 Multi-Signal C2 Beaconing via behavior_observe_beacon_str() */
    t = 80000.0;
    int v6_hit = 0;
    desc[0] = '\0';
    for (int i = 0; i <= 11; i++) {
        if (i > 0) t += jitter_dts[i - 1];
        if (behavior_observe_beacon_str("2001:db8:1::10", "2001:db8:bad::99", 443,
                                        t, c2_sizes[i], "v6-c2.evil.test", desc, sizeof(desc))) {
            v6_hit = 1;
            break;
        }
    }
    assert(v6_hit == 1);
    assert(strstr(desc, "FFT=") != NULL);
}

/* ==================================================================
 *  2. Behavioral Baseline v2 (Time-of-Day, LOLBin, GeoIP, SQLite Batch)
 * ================================================================== */
static void test_behavior_v2_and_persistence(void) {
    printf("  [2] Behavioral Baseline v2 (Off-Hours, LOLBin, Rare Country/ASN, SQLite Batch)...\n");
    ids_purge_alerts();
    behavior_reset_persistent();
    behavior_set_params(0, 5, 10ULL * 1024ULL * 1024ULL);

    atlas_init();
    atlas_set_offline_mode(1);
    atlas_demo_seed_geo("198.51.100.10", "normal.us.example", "", "United States", "Ashburn", "Cloud", "AS15169", "Google");
    atlas_demo_seed_geo("203.0.113.99", "drop.rare.example", "", "North Korea", "Pyongyang", "RareISP", "AS131279", "RareNet");

    /* Teach host 10.50.0.15 normal daytime (09:00..15:00) baseline to US/chrome.exe */
    const int day_hours[6] = { 9, 10, 11, 13, 14, 15 };
    for (int i = 0; i < 6; i++) {
        time_t ts = make_local_ts(day_hours[i], 15);
        behavior_observe_flow_at("10.50.0.15", "198.51.100.10", 443, 6, IDS_DIR_OUTBOUND,
                                 65536, "chrome.exe", "t13d1516h2_8daaf6152771_b0da82dd1658", ts);
    }
    /* No anomalies during learning/normal hours */
    assert(!has_alert_sig("Off-Hours Sensitive Access"));
    assert(!has_alert_sig("Anomalous Process Network Activity"));
    assert(!has_alert_sig("Rare Country / ASN Exfiltration"));

    /* 2a. Off-Hours Sensitive Access at 03:00 AM (RDP 3389 lateral) */
    time_t night_ts = make_local_ts(3, 10);
    behavior_observe_flow_at("10.50.0.15", "10.50.0.20", 3389, 6, IDS_DIR_LATERAL,
                             4096, "mstsc.exe", NULL, night_ts);
    assert(has_alert_sig("Off-Hours Sensitive Access"));

    /* 2a-bis. Day-of-Week (Off-Day) Sensitive Access: host learned Mon-Thu at 14:00,
     * then opens RDP on Sunday at 14:00 (same learned hour, unlearned weekday!) */
    for (int wd = 1; wd <= 4; wd++) {
        time_t wts = make_local_ts_wday(wd, 14, 0);
        behavior_observe_flow_at("10.50.0.16", "198.51.100.10", 443, 6, IDS_DIR_OUTBOUND,
                                 32768, "chrome.exe", NULL, wts);
        behavior_observe_flow_at("10.50.0.16", "198.51.100.10", 443, 6, IDS_DIR_OUTBOUND,
                                 32768, "chrome.exe", NULL, wts + 120);
    }
    time_t sun_ts = make_local_ts_wday(0, 14, 5);
    behavior_observe_flow_at("10.50.0.16", "10.50.0.21", 3389, 6, IDS_DIR_LATERAL,
                             4096, "mstsc.exe", NULL, sun_ts);
    {
        static IdsGuiAlert sn[IDS_MAX_GUI_ALERTS];
        int an = ids_get_alerts_snapshot(sn, IDS_MAX_GUI_ALERTS);
        int saw_offday = 0;
        for (int i = 0; i < an; i++) {
            if (strcmp(sn[i].src_ip, "10.50.0.16") == 0 &&
                strstr(sn[i].description, "Off-day sensitive lateral access") != NULL) {
                saw_offday = 1;
            }
        }
        assert(saw_offday == 1);
    }

    /* 2b. Process-Network LOLBin Anomaly (first-seen powershell.exe outbound) */
    time_t day_ts = make_local_ts(14, 30);
    behavior_observe_flow_at("10.50.0.15", "198.51.100.10", 443, 6, IDS_DIR_OUTBOUND,
                             8192, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                             NULL, day_ts);
    assert(has_alert_sig("Anomalous Process Network Activity"));

    /* 2c. Rare Country / ASN Exfiltration (512 KB to never-seen KP / AS131279) */
    behavior_observe_flow_at("10.50.0.15", "203.0.113.99", 443, 6, IDS_DIR_OUTBOUND,
                             524288, "chrome.exe", NULL, day_ts + 5);
    assert(has_alert_sig("Rare Country / ASN Exfiltration"));

    /* 2d. Batched SQLite flush + full reload across behavior_cleanup() / behavior_init() */
    behavior_flush();
    BehaviorStats st1;
    behavior_get_stats(&st1);
    assert(st1.batch_flushes >= 1);

    behavior_cleanup();
    behavior_init();

    BehProfileSummary profs[16];
    int pn = behavior_get_profiles(profs, 16);
    assert(pn >= 1);
    int found = 0;
    for (int i = 0; i < pn; i++) {
        if (strcmp(profs[i].host_ip, "10.50.0.15") == 0) {
            found = 1;
            assert(profs[i].samples >= 9);
            assert(profs[i].edge_count >= 1);
            assert(profs[i].country_count >= 2);
            assert(profs[i].proc_count >= 2);
            assert(profs[i].active_hours_mask != 0);
            assert(strstr(profs[i].countries, "United States") != NULL);
            assert(strstr(profs[i].countries, "North Korea") != NULL);
            break;
        }
    }
    assert(found == 1);
}

/* ==================================================================
 *  3. Graph-Based Attack Storylines + Out-of-Order Component Merge
 * ================================================================== */
static void ingest_simple(const char *sig, const char *sev, double score,
                          const char *src, const char *dst, uint16_t dp,
                          const char *tactic, const char *mitre_id) {
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    snprintf(al.sig_name, sizeof(al.sig_name), "%s", sig);
    snprintf(al.severity, sizeof(al.severity), "%s", sev);
    al.score = score;
    al.confidence = 80;
    snprintf(al.src_ip, sizeof(al.src_ip), "%s", src);
    snprintf(al.dst_ip, sizeof(al.dst_ip), "%s", dst);
    al.dst_port = dp;
    snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "%s", tactic);
    snprintf(al.mitre_id, sizeof(al.mitre_id), "%s", mitre_id);
    snprintf(al.description, sizeof(al.description), "Faz 2 storyline test hop");
    assert(ids_ingest_remote_alert(&al) >= 0);
}

static void test_storylines_and_mitre_heatmap(void) {
    printf("  [3] Graph-Based Attack Storylines & 15-Tactic MITRE ATT&CK Heatmap...\n");
    ids_purge_alerts();

    /* Stage 1: Multi-target scan from 10.90.0.5 -> H1, H2, H3 */
    ingest_simple("SYN Port Scan", "MEDIUM", 0.55, "10.90.0.5", "10.90.0.11", 22, "Discovery", "T1046");
    ingest_simple("SYN Port Scan", "MEDIUM", 0.55, "10.90.0.5", "10.90.0.12", 445, "Discovery", "T1046");
    ingest_simple("SYN Port Scan", "MEDIUM", 0.55, "10.90.0.5", "10.90.0.13", 3389, "Discovery", "T1046");

    /* Stage 2: Exploit on H2 + lateral pivot H2 -> H4 (H2 was Initial Access victim -> POST-EXPLOITATION CONFIRMED!) */
    ingest_simple("SQL Injection Attempt", "HIGH", 0.80, "10.90.0.5", "10.90.0.12", 80, "Initial Access", "T1190");
    ingest_simple("SMB Lateral Admin Share", "HIGH", 0.86, "10.90.0.12", "10.90.0.44", 445, "Lateral Movement", "T1021.002");
    {
        static IdsGuiAlert sn[IDS_MAX_GUI_ALERTS];
        int an = ids_get_alerts_snapshot(sn, IDS_MAX_GUI_ALERTS);
        int saw_postex = 0;
        for (int i = 0; i < an; i++) {
            if (strcmp(sn[i].sig_name, "SMB Lateral Admin Share") == 0 &&
                strcmp(sn[i].severity, "CRITICAL") == 0 &&
                strstr(sn[i].description, "POST-EXPLOITATION CONFIRMED") != NULL) {
                saw_postex = 1;
            }
        }
        assert(saw_postex == 1);
    }

    /* Stage 3: Disconnected component first (H5 -> C2), then bridge H4 -> H5! */
    ingest_simple("Behavioral Anomaly: Rare Country / ASN Exfiltration", "CRITICAL", 0.94,
                  "10.90.0.99", "203.0.113.77", 443, "Exfiltration", "T1041");

    IdsStoryline before_merge[8];
    assert(ids_get_storylines_snapshot(before_merge, 8) == 2);

    /* Bridging alert merges the two components into ONE unified 7-host storyline! */
    ingest_simple("Behavioral Anomaly: New Lateral Edge", "HIGH", 0.86,
                  "10.90.0.44", "10.90.0.99", 5985, "Lateral Movement", "T1021");

    IdsStoryline stories[8];
    int sn = ids_get_storylines_snapshot(stories, 8);
    assert(sn == 1);
    assert(stories[0].host_count == 7);
    assert(stories[0].tactic_count == 4); /* Discovery, Initial Access, Lateral Movement, Exfiltration */
    assert(stories[0].killchain == 3);
    assert(stories[0].alert_count == 7);
    assert(strcmp(stories[0].worst_severity, "CRITICAL") == 0);
    assert(strstr(stories[0].narrative, "7 hosts") != NULL);
    assert(strstr(stories[0].narrative, "4 ATT&CK tactics") != NULL);
    for (int hi = 1; hi < stories[0].hop_count; hi++) {
        assert(stories[0].hops[hi - 1].ts <= stories[0].hops[hi].ts);
    }

    /* 4. MITRE ATT&CK 15-Tactic Heatmap */
    wardensig_lock();
    wardensig_rules_clear();
    assert(wardensig_rules_parse_line(
        "alert tcp any any -> any any (msg:\"Faz2 Persistence Rule\"; content:\"PERSIST_TEST\"; "
        "metadata: mitre_tactic_name Persistence, mitre_technique_id T1547; sid:992001; rev:1;)") == 1);
    wardensig_unlock();

    IdsMitreTacticCell cells[IDS_MITRE_TACTIC_COUNT];
    int cn = ids_get_mitre_heatmap(cells, IDS_MITRE_TACTIC_COUNT);
    assert(cn == IDS_MITRE_TACTIC_COUNT);
    int saw_disc = 0, saw_lat = 0, saw_exf = 0, saw_pers = 0, saw_blind = 0;
    for (int i = 0; i < cn; i++) {
        assert(strncmp(cells[i].id, "TA0", 3) == 0);
        if (strcmp(cells[i].name, "Discovery") == 0) {
            saw_disc = 1;
            assert(cells[i].alert_count == 1 /* one scan of three devices is one alert, as in the list */);
            assert(strcmp(cells[i].coverage, "STRONG") == 0);
        } else if (strcmp(cells[i].name, "Lateral Movement") == 0) {
            saw_lat = 1;
            assert(cells[i].alert_count == 2);
            assert(cells[i].crit_count == 2);
        } else if (strcmp(cells[i].name, "Exfiltration") == 0) {
            saw_exf = 1;
            assert(cells[i].alert_count == 1);
            assert(cells[i].crit_count == 1);
        } else if (strcmp(cells[i].name, "Persistence") == 0) {
            saw_pers = 1;
            assert(cells[i].ext_rules == 1);
            assert(strcmp(cells[i].coverage, "PARTIAL") == 0);
        } else if (strcmp(cells[i].coverage, "BLIND_SPOT") == 0) {
            saw_blind = 1;
        }
    }
    assert(saw_disc && saw_lat && saw_exf && saw_pers && saw_blind);

    /* 4b. SONAR <-> WARDEN Smart Cross-Validation:
     *   - Closed port exploit -> downgrade to Attempted/Blocked (conf <= 35)
     *   - Open port with CISA KEV CVE -> CONFIRMED EXPLOITATION RISK (CRITICAL 100) */
    PortScanResults ps;
    memset(&ps, 0, sizeof(ps));
    snprintf(ps.target_ip, sizeof(ps.target_ip), "10.90.0.70");
    PortResult pr[2];
    memset(pr, 0, sizeof(pr));
    pr[0].port = 8080;
    pr[0].status = PORT_CLOSED;
    pr[1].port = 443;
    pr[1].status = PORT_OPEN;
    pr[1].vuln_count = 1;
    snprintf(pr[1].vulns[0].cve_id, sizeof(pr[1].vulns[0].cve_id), "CVE-2024-3400");
    snprintf(pr[1].vulns[0].severity, sizeof(pr[1].vulns[0].severity), "CRITICAL");
    pr[1].vulns[0].cvss = 10.0f;
    pr[1].vulns[0].kev = 1;
    ps.ports = pr;
    ps.ports_count = 2;
    ps.open_count = 1;
    ps.closed_count = 1;
    ps.total_vulns_found = 1;
    ps.crit_vuln_count = 1;
    ps.max_cvss = 10.0f;
    portscan_demo_add_target(&ps);

    ingest_simple("Apache Struts RCE Attempt", "HIGH", 0.85, "10.90.0.200", "10.90.0.70", 8080, "Initial Access", "T1190");
    ingest_simple("PAN-OS Command Injection", "MEDIUM", 0.65, "10.90.0.200", "10.90.0.70", 443, "Initial Access", "T1190");
    {
        static IdsGuiAlert sn[IDS_MAX_GUI_ALERTS];
        int an = ids_get_alerts_snapshot(sn, IDS_MAX_GUI_ALERTS);
        int closed_ok = 0, kev_ok = 0;
        for (int i = 0; i < an; i++) {
            if (strcmp(sn[i].sig_name, "Apache Struts RCE Attempt") == 0) {
                assert(strcmp(sn[i].severity, "LOW") == 0);
                assert(sn[i].confidence <= 35);
                assert(strstr(sn[i].description, "Attempted/Blocked") != NULL);
                closed_ok = 1;
            } else if (strcmp(sn[i].sig_name, "PAN-OS Command Injection") == 0) {
                assert(strcmp(sn[i].severity, "CRITICAL") == 0);
                assert(sn[i].confidence == 100);
                assert(sn[i].score >= 0.99);
                assert(strstr(sn[i].description, "CONFIRMED EXPLOITATION RISK: CISA KEV CVE-2024-3400") != NULL);
                kev_ok = 1;
            }
        }
        assert(closed_ok == 1 && kev_ok == 1);
    }

    /* 4c. Post-Exploitation New Backdoor Port (SYN+ACK from exploited 10.90.0.70 on closed/new port 4444) */
    ids_scope_set_allow_all(1);
    {
        uint8_t frame[14 + 20 + 20];
        memset(frame, 0, sizeof(frame));
        frame[12] = 0x08; frame[13] = 0x00; /* IPv4 */
        uint8_t *ip = frame + 14;
        ip[0] = 0x45;
        ip[2] = 0; ip[3] = 40;
        ip[8] = 64; ip[9] = 6; /* TCP */
        struct in_addr sa, da;
        inet_pton(AF_INET, "10.90.0.70", &sa);
        inet_pton(AF_INET, "10.90.0.200", &da);
        memcpy(ip + 12, &sa.s_addr, 4);
        memcpy(ip + 16, &da.s_addr, 4);
        uint8_t *tcp = ip + 20;
        tcp[0] = (uint8_t)(4444 >> 8); tcp[1] = (uint8_t)(4444 & 0xFF);
        tcp[2] = (uint8_t)(54321 >> 8); tcp[3] = (uint8_t)(54321 & 0xFF);
        tcp[12] = 0x50;
        tcp[13] = 0x12; /* SYN + ACK */
        PacketRecord pr_pkt;
        memset(&pr_pkt, 0, sizeof(pr_pkt));
        pr_pkt.length = (uint32_t)sizeof(frame);
        ids_process_packet_dlt(1, &pr_pkt, frame, (int)sizeof(frame));
        assert(has_alert_sig("Post-Exploitation Backdoor Port Opened"));
    }
    ids_scope_set_allow_all(0);
}

/* ==================================================================
 *  5. Live HTTPS API Endpoints (Storylines, MITRE Heatmap, Behavior)
 * ================================================================== */
static void test_faz2_web_api(void) {
    printf("  [4] Live HTTPS API (/storylines, /mitre-heatmap, /behavior, /whitelist)...\n");
    char err[128] = "";
    assert(web_auth_create_user("f2admin", "AdminPass#12345", "admin", err, sizeof(err)) == 0);
    StorageWebSession s_ad;
    int retry = 0;
    assert(web_auth_login("f2admin", "AdminPass#12345", "127.0.0.1", &s_ad, &retry) == 0);

#ifdef HAVE_OPENSSL
    int port = 19860 + (getpid() % 300);
    WebServerConfig wcfg;
    web_server_default_config(&wcfg);
    snprintf(wcfg.bind_addr, sizeof(wcfg.bind_addr), "127.0.0.1");
    wcfg.https_port = port;
    snprintf(wcfg.lan_ip, sizeof(wcfg.lan_ip), "10.90.0.1");
    assert(web_server_start(&wcfg) == 0);
    platform_sleep_ms(120);

    int st = 0;
    char body[24576];

    /* 5a. GET /api/warden/storylines */
    assert(https_req(port, "GET", "/api/warden/storylines", s_ad.sid, NULL, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "\"count\":2") != NULL);
    assert(strstr(body, "10.90.0.5") != NULL);
    assert(strstr(body, "203.0.113.77") != NULL);
    assert(strstr(body, "\"hops\":[") != NULL);

    /* 5b. GET /api/warden/mitre-heatmap */
    assert(https_req(port, "GET", "/api/warden/mitre-heatmap", s_ad.sid, NULL, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "\"total_tactics\":15") != NULL);
    assert(strstr(body, "\"TA0043\"") != NULL);
    assert(strstr(body, "\"TA0040\"") != NULL);
    assert(strstr(body, "\"BLIND_SPOT\"") != NULL);

    /* 5c. GET /api/warden/behavior */
    assert(https_req(port, "GET", "/api/warden/behavior", s_ad.sid, NULL, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "\"profiles\":[") != NULL);
    assert(strstr(body, "10.50.0.15") != NULL);
    assert(strstr(body, "\"beacons\":[") != NULL);
    assert(strstr(body, "cdn-edge.evil-c2.test") != NULL);

    /* 5d. POST /api/warden/behavior/whitelist -> persistent across restart + listed + DELETE */
    assert(https_req(port, "POST", "/api/warden/behavior/whitelist", s_ad.sid, s_ad.csrf_token,
                     "{\"entry\":\"heartbeat.safe.local\"}", &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(behavior_beacon_is_whitelisted_str("", 443, "heartbeat.safe.local") == 1);

    /* Verify whitelist appears in GET /api/warden/behavior */
    assert(https_req(port, "GET", "/api/warden/behavior", s_ad.sid, NULL, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "\"whitelist\":[") != NULL);
    assert(strstr(body, "heartbeat.safe.local") != NULL);

    /* Restart behavior engine -> verify custom whitelist survived in SQLite! */
    behavior_cleanup();
    behavior_init();
    assert(behavior_beacon_is_whitelisted_str("", 443, "heartbeat.safe.local") == 1);

    /* DELETE /api/warden/behavior/whitelist?entry=heartbeat.safe.local */
    assert(https_req(port, "DELETE", "/api/warden/behavior/whitelist?entry=heartbeat.safe.local",
                     s_ad.sid, s_ad.csrf_token, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(behavior_beacon_is_whitelisted_str("", 443, "heartbeat.safe.local") == 0);

    /* 5e. GET /api/warden/alerts?q=Lateral%20Movement (heatmap click-to-filter) */
    assert(https_req(port, "GET", "/api/warden/alerts?q=Lateral%20Movement", s_ad.sid, NULL, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "SMB Lateral Admin Share") != NULL);

    web_server_stop();
#endif
}

int main(void) {
    char tmpdir[] = "/tmp/ashwire_faz2_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    setenv("ASHWIRE_DATA_DIR", tmpdir, 1);

    printf("Running Faz 2 Behavioral, Beaconing, Storyline & ATT&CK Test Suite...\n");
    assert(storage_init() == 0);
    ids_init();
    behavior_init();

    test_behavior_v2_and_persistence();
    test_multisignal_beaconing();
    test_storylines_and_mitre_heatmap();
    test_faz2_web_api();

    behavior_cleanup();
    atlas_cleanup();
    ids_cleanup();
    storage_cleanup();

    printf("ALL FAZ 2 TESTS PASSED!\n");
    return 0;
}
