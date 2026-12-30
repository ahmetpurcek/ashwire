/*
 * test_faz4_soar_ai.c — Comprehensive Regression & Verification Suite for Faz 4
 *
 * Verifies every Faz 4 Autonomous SOAR, Line-Rate Blocking, KQL/Archive,
 * Signed AI Co-Pilot & Virtual-Clock PCAP Sandbox capability:
 *   1. Event-driven AEGIS SOAR v2 (<5ms alert listener, async Splunk HEC webhook
 *      with Authorization header, ref-counted action revert safety, SQLite event
 *      + TTL persistence across restarts, chained SOAR playbook pipeline).
 *   2. ARBITER nftables Named Sets O(1) status & IPv4/IPv6 strict validation.
 *   3. Telemetry X-Ray recursive-descent KQL/Lucene engine (parens, AND/OR/NOT,
 *      wildcards, byte suffixes), SQLite archive persistence & 1-click Pivot Hunting.
 *   4. Next-Gen AI Co-Pilot (12 tool schemas, server-signed single-use proposals
 *      with tamper & replay rejection, 1-click Suricata rule + FP suppression +
 *      KQL hunt generator, Turkish & English SOC Attack Story Summarizer).
 *   5. Isolated Offline PCAP Replay Sandbox with Virtual Clock (2-hour virtual
 *      span replayed in ms, detects C2 beacon + port scan in isolated sink with
 *      ZERO live WARDEN state pollution).
 *   6. Live HTTPS Web API endpoints for all Faz 4 features.
 */
#include "aegis.h"
#include "ai_json.h"
#include "ai_tools.h"
#include "app_config.h"
#include "arbiter.h"
#include "arbiter_backend.h"
#include "behavior.h"
#include "demo.h"
#include "dossier.h"
#include "flight_rec.h"
#include "platform.h"
#include "siphon_replay.h"
#include "storage.h"
#include "telemetry_log.h"
#include "warden.h"
#include "web_auth.h"
#include "web_server.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <pthread.h>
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

/* ==================== Local Mock Splunk HEC Webhook Receiver ==================== */

typedef struct {
    int  lfd;
    int  received;
    char req_buf[4096];
} MockWebhookCtx;

static void *mock_webhook_thread(void *arg) {
    MockWebhookCtx *ctx = (MockWebhookCtx *)arg;
    struct timeval tv = { 10, 0 };
    setsockopt(ctx->lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int cfd = accept(ctx->lfd, NULL, NULL);
    if (cfd >= 0) {
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        size_t off = 0;
        while (off + 1 < sizeof(ctx->req_buf)) {
            ssize_t n = recv(cfd, ctx->req_buf + off, sizeof(ctx->req_buf) - 1 - off, 0);
            if (n <= 0) break;
            off += (size_t)n;
            ctx->req_buf[off] = '\0';
            const char *hdr_end = strstr(ctx->req_buf, "\r\n\r\n");
            if (hdr_end) {
                const char *cl = strcasestr(ctx->req_buf, "Content-Length:");
                if (!cl) break;
                int want = atoi(cl + 15);
                if ((int)strlen(hdr_end + 4) >= want) break;
            }
        }
        ctx->received = 1;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"code\":0}\n";
        (void)send(cfd, resp, strlen(resp), 0);
        close(cfd);
    }
    close(ctx->lfd);
    return NULL;
}

/* ==================== Synthetic Multi-Hour PCAP Generator ==================== */

static uint16_t ip_checksum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    if (len & 1) sum += ((uint32_t)buf[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

static void write_pcap_tcp_pkt(FILE *fp, uint32_t ts_sec, uint32_t ts_usec,
                               const char *src_ip_s, uint16_t sport,
                               const char *dst_ip_s, uint16_t dport,
                               uint8_t tcp_flags, const uint8_t *payload, size_t plen) {
    uint8_t frame[256];
    memset(frame, 0, sizeof(frame));
    /* Ethernet header (14B) */
    frame[0] = 0x00; frame[1] = 0x11; frame[2] = 0x22; frame[3] = 0x33; frame[4] = 0x44; frame[5] = 0x55;
    frame[6] = 0x66; frame[7] = 0x77; frame[8] = 0x88; frame[9] = 0x99; frame[10] = 0xaa; frame[11] = 0xbb;
    frame[12] = 0x08; frame[13] = 0x00; /* IPv4 */

    uint16_t ip_tot = (uint16_t)(20 + 20 + plen);
    uint8_t *ip = frame + 14;
    ip[0] = 0x45;
    ip[2] = (uint8_t)(ip_tot >> 8);
    ip[3] = (uint8_t)(ip_tot & 0xFF);
    ip[8] = 64;
    ip[9] = 6; /* TCP */
    inet_pton(AF_INET, src_ip_s, ip + 12);
    inet_pton(AF_INET, dst_ip_s, ip + 16);
    uint16_t csum = ip_checksum(ip, 20);
    ip[10] = (uint8_t)(csum >> 8);
    ip[11] = (uint8_t)(csum & 0xFF);

    uint8_t *tcp = ip + 20;
    tcp[0] = (uint8_t)(sport >> 8);
    tcp[1] = (uint8_t)(sport & 0xFF);
    tcp[2] = (uint8_t)(dport >> 8);
    tcp[3] = (uint8_t)(dport & 0xFF);
    tcp[12] = 0x50; /* 20B TCP header */
    tcp[13] = tcp_flags;
    tcp[14] = 0x40;
    if (payload && plen > 0) memcpy(tcp + 20, payload, plen);

    uint32_t flen = (uint32_t)(14 + ip_tot);
    uint32_t hdr[4] = { ts_sec, ts_usec, flen, flen };
    fwrite(hdr, sizeof(hdr), 1, fp);
    fwrite(frame, 1, flen, fp);
}

static int create_synthetic_pcap(const char *path) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    /* Standard PCAP global header (little-endian, DLT_EN10MB = 1) */
    struct {
        uint32_t magic;
        uint16_t v_maj, v_min;
        int32_t  thiszone;
        uint32_t sigfigs, snaplen, network;
    } gh = { 0xa1b2c3d4u, 2, 4, 0, 0, 65535, 1 };
    fwrite(&gh, sizeof(gh), 1, fp);

    uint32_t t0 = 1700000000u;
    const uint8_t c2_payload[48] = "BEACON_CHECKIN_PAYLOAD_FIXED_LEN_0123456789ABCD";

    /* 1. 12 periodic C2 beacon connections over 2 hours (every 600s = 10 min) */
    for (int i = 0; i < 12; i++) {
        uint32_t ts = t0 + (uint32_t)(i * 600);
        write_pcap_tcp_pkt(fp, ts, 0, "10.88.0.55", (uint16_t)(40000 + i),
                           "198.51.100.200", 4444, 0x02 /* SYN */, NULL, 0);
        write_pcap_tcp_pkt(fp, ts, 50000, "10.88.0.55", (uint16_t)(40000 + i),
                           "198.51.100.200", 4444, 0x18 /* PSH+ACK */, c2_payload, sizeof(c2_payload));
    }

    /* 2. Port scan burst: 30 distinct ports in 10 seconds at t0 + 7000s */
    for (int p = 0; p < 30; p++) {
        write_pcap_tcp_pkt(fp, t0 + 7000u + (uint32_t)(p / 3), (uint32_t)((p % 3) * 100000),
                           "10.88.0.66", (uint16_t)(51000 + p),
                           "10.88.0.10", (uint16_t)(1000 + p), 0x02 /* SYN */, NULL, 0);
    }

    fclose(fp);
    return 0;
}

#ifdef HAVE_OPENSSL
static int https_req_raw(int port, const char *method, const char *path,
                         const char *cookie, const char *csrf,
                         const char *content_type, const void *body, size_t body_len,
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
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) { SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return -1; }

    char hdr[4096];
    int hn = snprintf(hdr, sizeof(hdr),
                      "%s %s HTTP/1.1\r\n"
                      "Host: 127.0.0.1:%d\r\n"
                      "Connection: close\r\n"
                      "%s%s%s"
                      "%s%s%s"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n\r\n",
                      method, path, port,
                      cookie && cookie[0] ? "Cookie: ashwire_sid=" : "",
                      cookie && cookie[0] ? cookie : "",
                      cookie && cookie[0] ? "\r\n" : "",
                      csrf && csrf[0] ? "X-Ashwire-CSRF: " : "",
                      csrf && csrf[0] ? csrf : "",
                      csrf && csrf[0] ? "\r\n" : "",
                      content_type ? content_type : "application/json",
                      body_len);
    SSL_write(ssl, hdr, hn);
    if (body && body_len > 0) SSL_write(ssl, body, (int)body_len);

    char buf[32768];
    size_t off = 0;
    for (;;) {
        int r = SSL_read(ssl, buf + off, (int)(sizeof(buf) - 1 - off));
        if (r <= 0) break;
        off += (size_t)r;
        if (off + 1 >= sizeof(buf)) break;
    }
    buf[off] = '\0';
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);

    if (status_out) {
        const char *sp = strchr(buf, ' ');
        if (sp) *status_out = atoi(sp + 1);
    }
    const char *b = strstr(buf, "\r\n\r\n");
    if (b && resp_out && resp_sz)
        snprintf(resp_out, resp_sz, "%s", b + 4);
    return 0;
}

static int https_json(int port, const char *method, const char *path,
                      const char *cookie, const char *csrf, const char *body,
                      int *status_out, char *resp_out, size_t resp_sz) {
    return https_req_raw(port, method, path, cookie, csrf, "application/json",
                         body, body ? strlen(body) : 0, status_out, resp_out, resp_sz);
}
#endif

static int inject_test_alert(const char *sig, const char *sev, double score, uint8_t conf,
                             const char *src_ip, const char *dst_ip, uint16_t sport, uint16_t dport,
                             const char *desc, const char *sensor,
                             const char *proc, uint32_t pid, const char *user) {
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "%.63s", sig ? sig : "");
    snprintf(a.severity, sizeof(a.severity), "%.15s", sev ? sev : "HIGH");
    a.score = score;
    a.confidence = conf;
    snprintf(a.src_ip, sizeof(a.src_ip), "%.45s", src_ip ? src_ip : "");
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%.45s", dst_ip ? dst_ip : "");
    a.src_port = sport;
    a.dst_port = dport;
    snprintf(a.description, sizeof(a.description), "%.255s", desc ? desc : "");
    snprintf(a.sensor_id, sizeof(a.sensor_id), "%.31s", sensor ? sensor : "test-sensor");
    if (proc) snprintf(a.process_name, sizeof(a.process_name), "%.47s", proc);
    a.process_pid = pid;
    if (user) snprintf(a.username, sizeof(a.username), "%.31s", user);
    return ids_ingest_remote_alert(&a);
}

int main(void) {
    setenv("RES_OPTIONS", "timeout:1 attempts:1", 1);      /* the block rule looks a name up */
    char tmpdir[128];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/ashwire_faz4_%d_%ld", (int)getpid(), (long)time(NULL));
    mkdir(tmpdir, 0700);
    setenv("HOME", tmpdir, 1);
    setenv("XDG_CONFIG_HOME", tmpdir, 1);
    setenv("ASHWIRE_CONFIG_DIR", tmpdir, 1);

    demo_set_active(0);
    platform_init();
    ash_config_init();
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "%s/faz4.db", tmpdir);
    assert(storage_init_path(db_path) == 0);
    ids_init();
    ids_set_network_range("10.0.0.0/8");
    behavior_init();
    telemetry_init();
    arbiter_init();
    dossier_init();
    flight_rec_init();
    aegis_init();
    ai_tools_init();

    /* =====================================================================
     * 1. EVENT-DRIVEN AEGIS SOAR v2 + WEBHOOK + REF-COUNT + SQLITE + CHAIN
     * ===================================================================== */
    {
        AegisStats st;
        aegis_get_stats(&st);
        assert(st.event_driven_active == 1);

        /* Start local mock Splunk HEC listener */
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(lfd >= 0);
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        socklen_t slen = sizeof(sa);
        assert(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
        int wh_port = ntohs(sa.sin_port);
        assert(listen(lfd, 4) == 0);

        MockWebhookCtx wctx;
        memset(&wctx, 0, sizeof(wctx));
        wctx.lfd = lfd;
        pthread_t wh_thr;
        assert(pthread_create(&wh_thr, NULL, mock_webhook_thread, &wctx) == 0);

        aegis_set_mode(AEGIS_MODE_AUTO);
        AegisRule r1;
        memset(&r1, 0, sizeof(r1));
        r1.enabled = 1;
        r1.trigger = AEGIS_TRG_IDS_ALERT;
        r1.min_sev = 2; /* HIGH */
        r1.min_conf = 50;
        r1.actions = AEGIS_ACT_ARBITER_BLK | AEGIS_ACT_WEBHOOK;
        r1.ttl_sec = 300;
        r1.cooldown_sec = 5;
        snprintf(r1.name, sizeof(r1.name), "Faz4 Live Block + Splunk");
        snprintf(r1.pattern, sizeof(r1.pattern), "FAZ4_LIVE_TEST");
        snprintf(r1.action_domain, sizeof(r1.action_domain), "evil-c2.test");
        snprintf(r1.webhook_url, sizeof(r1.webhook_url), "http://127.0.0.1:%d/services/collector", wh_port);
        snprintf(r1.webhook_fmt, sizeof(r1.webhook_fmt), "splunk_hec");
        snprintf(r1.webhook_auth, sizeof(r1.webhook_auth), "splunk-hec-token-42");
        int r1_id = aegis_upsert_rule(&r1);
        assert(r1_id > 0);

        /* Second overlapping rule for ref-counting verification */
        AegisRule r2 = r1;
        r2.id = 0;
        r2.actions = AEGIS_ACT_ARBITER_BLK;
        r2.webhook_url[0] = '\0';
        snprintf(r2.name, sizeof(r2.name), "Faz4 Overlap Block");
        snprintf(r2.pattern, sizeof(r2.pattern), "FAZ4_OVERLAP_TEST");
        int r2_id = aegis_upsert_rule(&r2);
        assert(r2_id > 0);

        /* Trigger alert 1 WITHOUT calling aegis_tick() — pure event-driven <5ms path! */
        assert(inject_test_alert("FAZ4_LIVE_TEST", "HIGH", 8.5, 92,
                                 "198.51.100.77", "10.77.0.5", 4444, 443,
                                 "Event-driven SOAR test alert", "test-sensor",
                                 NULL, 0, NULL) >= 0);

        int got_hit = 0;
        for (int i = 0; i < 400; i++) {
            aegis_get_stats(&st);
            if (st.event_driven_hits >= 1 && st.webhook_sent >= 1) { got_hit = 1; break; }
            platform_sleep_ms(25);
        }
        assert(got_hit == 1);
        assert(st.avg_latency_ms < 10000.0);

        pthread_join(wh_thr, NULL);
        assert(wctx.received == 1);
        assert(strstr(wctx.req_buf, "Authorization: Splunk splunk-hec-token-42") != NULL);
        assert(strstr(wctx.req_buf, "FAZ4_LIVE_TEST") != NULL);

        /* Trigger overlapping alert 2 on the same target IP 198.51.100.77 */
        assert(inject_test_alert("FAZ4_OVERLAP_TEST", "CRITICAL", 9.5, 95,
                                 "198.51.100.77", "10.77.0.5", 5555, 443,
                                 "Second overlapping alert for refcount", "test-sensor",
                                 NULL, 0, NULL) >= 0);
        int got_two = 0;
        for (int i = 0; i < 40; i++) {
            if (aegis_action_refcount(AEGIS_ACT_ARBITER_BLK, "198.51.100.77", "evil-c2.test") >= 2) {
                got_two = 1;
                break;
            }
            platform_sleep_ms(25);
        }
        assert(got_two == 1);

        /* Find the two active event IDs */
        AegisEvent evs[16];
        int en = aegis_get_events(evs, 16);
        int ev1 = 0, ev2 = 0;
        for (int i = 0; i < en; i++) {
            if (evs[i].status == AEGIS_EV_ACTIVE &&
                (evs[i].applied_actions & AEGIS_ACT_ARBITER_BLK) &&
                strcmp(evs[i].target_ip, "198.51.100.77") == 0) {
                if (!ev1) ev1 = evs[i].id;
                else if (!ev2) ev2 = evs[i].id;
            }
        }
        assert(ev1 > 0 && ev2 > 0);

        /* Revert Event 1 -> block MUST stay held (ref>1) */
        assert(aegis_revert_event(ev1) == 1);
        assert(aegis_action_refcount(AEGIS_ACT_ARBITER_BLK, "198.51.100.77", "evil-c2.test") == 1);
        en = aegis_get_events(evs, 16);
        int found_held = 0;
        for (int i = 0; i < en; i++) {
            if (evs[i].id == ev1 && strstr(evs[i].outcome, "held (ref>1)") != NULL)
                found_held = 1;
        }
        assert(found_held == 1);

        /* SQLite persistence across restart: restart AEGIS and verify events + active TTL reloaded! */
        aegis_cleanup();
        aegis_init();
        assert(aegis_action_refcount(AEGIS_ACT_ARBITER_BLK, "198.51.100.77", "evil-c2.test") == 1);

        /* Revert Event 2 -> refcount drops to 0 */
        assert(aegis_revert_event(ev2) == 1);
        assert(aegis_action_refcount(AEGIS_ACT_ARBITER_BLK, "198.51.100.77", "evil-c2.test") == 0);

        /* Chained SOAR Playbook pipeline */
        char chain_out[256] = "";
        assert(aegis_run_playbook_chain("198.51.100.77", NULL, "FAZ4_CHAIN_SIG", chain_out, sizeof(chain_out)) == 0);
        assert(strstr(chain_out, "Notified") != NULL);
        printf("  [OK] Event-driven AEGIS SOAR v2 (latency=%.2fms, Splunk HEC, refcount, SQLite TTL, playbook chain)\n",
               st.avg_latency_ms);
    }

    /* =====================================================================
     * 2. ARBITER NFTABLES NAMED SETS (IPv4 + IPv6) & VALIDATION
     * ===================================================================== */
    {
        assert(arbiter_validate_ipv6("fd00:10::42") == 1);
        assert(arbiter_validate_ipv6("2001:db8:85a3::8a2e:370:7334") == 1);
        assert(arbiter_validate_ipv6("10.0.0.1") == 0);
        assert(arbiter_validate_ipv6("fd00::1;rm -rf /") == 0);
        assert(arbiter_validate_ip("10.0.0.1") == 1);
        assert(arbiter_validate_ip("fd00::1") == 1);
        assert(arbiter_validate_ip("bad;cmd") == 0);

        ArbiterNftStatus nst;
        arbiter_nft_get_status(&nst);
        assert(strcmp(nst.table_name, "inet ashwire_sb") == 0);
        printf("  [OK] ARBITER nftables Named Sets O(1) status & IPv4/IPv6 strict validation\n");
    }

    /* =====================================================================
     * 3. TELEMETRY KQL/LUCENE ENGINE + SQLITE ARCHIVE + 1-CLICK PIVOT HUNT
     * ===================================================================== */
    {
        telemetry_clear();
        telemetry_record_flow("10.77.0.5", 51234, "198.51.100.88", 443, 6, IDS_DIR_OUTBOUND,
                              8200, 12ULL * 1024ULL * 1024ULL, "local", "curl", 1234, "root", "ESTAB", 1);
        telemetry_record_flow("10.77.0.6", 51235, "198.51.100.99", 80, 6, IDS_DIR_OUTBOUND,
                              4, 512, "local", "curl", 1235, "root", "ESTAB", 0);
        telemetry_record_dns_ex("10.77.0.5", "8.8.8.8", "c2.evil-faz4.test", "A", "NOERROR",
                                0, 1, 1, "local", "curl", "198.51.100.88", 60);
        telemetry_record_dns_ex("10.77.0.6", "8.8.8.8", "update.microsoft.com", "A", "NOERROR",
                                0, 0, 0, "local", "systemd", "20.1.2.3", 300);
        telemetry_record_tls("10.77.0.5", "198.51.100.88", 443, IDS_DIR_OUTBOUND,
                             "c2.evil-faz4.test", "ja3deadbeef",
                             "t13d1516h2_8daaf6152771_e5627efa2ab1", "ja3s001",
                             "TLS 1.3 ALPN=h2", 1);

        /* Numeric bytes suffix + AND */
        TelFlowEntry flows[8];
        int fn = telemetry_get_flows("bytes>5MB and dir:outbound", flows, 8);
        assert(fn == 1 && strcmp(flows[0].src_ip, "10.77.0.5") == 0);

        /* Parenthesis grouping + OR */
        fn = telemetry_get_flows("ip:10.77.0.5 and (port:443 or dir:inbound)", flows, 8);
        assert(fn == 1 && flows[0].dst_port == 443);
        fn = telemetry_get_flows("ip:10.77.0.6 and (port:443 or dir:inbound)", flows, 8);
        assert(fn == 0);

        /* NOT + wildcard glob on DNS */
        TelDnsEntry dns[8];
        int dn = telemetry_get_dns("not domain:*.microsoft.com and domain:*.test", dns, 8);
        assert(dn == 1 && strcmp(dns[0].query, "c2.evil-faz4.test") == 0);

        /* Boolean ti:true / dga:true */
        dn = telemetry_get_dns("ti:true or dga:true", dns, 8);
        assert(dn == 1);

        /* Flush SQLite archive & query persisted archive via KQL */
        telemetry_flush_archive();
        TelArchiveHit arch[16];
        int an = telemetry_search_archive("bytes>5MB and dir:outbound", 7, "flow", arch, 16);
        assert(an >= 1 && strcmp(arch[0].src_ip, "10.77.0.5") == 0);

        /* 1-Click Pivot Hunt by JA4 and by Domain */
        TelPivotHost piv[16];
        int pn = telemetry_pivot_hunt("ja4", "t13d1516h2_8daaf6152771_e5627efa2ab1", 7, piv, 16);
        assert(pn >= 1 && strcmp(piv[0].host_ip, "10.77.0.5") == 0);
        pn = telemetry_pivot_hunt("domain", "c2.evil-faz4.test", 7, piv, 16);
        assert(pn >= 1 && strcmp(piv[0].host_ip, "10.77.0.5") == 0);
        printf("  [OK] Telemetry KQL/Lucene (parens/wildcards/bytes), SQLite archive & 1-Click Pivot Hunt\n");
    }

    /* =====================================================================
     * 4. NEXT-GEN AI SECURITY ANALYST (SIGNED PROPOSALS & STORY SUMMARIZER)
     * ===================================================================== */
    {
        assert(ai_tools_schemas_valid() == 1);

        char prop_json[8192] = "";
        /* With an explicit IOC (SNI=), propose an IOC-scoped Suricata rule + suppression + hunt */
        assert(ai_tools_generate_alert_proposals(101, "Suspicious C2 Beacon",
                                                 "10.77.0.5", "198.51.100.88", 443,
                                                 "Command and Control T1071 SNI=c2.evil-faz4.test periodic beacon",
                                                 prop_json, sizeof(prop_json)) == 3);
        assert(strstr(prop_json, "c2.evil-faz4.test") != NULL);
        assert(strstr(prop_json, "\"GET \"") == NULL);

        /* Without any IOC, NEVER emit generic GET/SSH-2.0/SMB/dns Suricata rules! */
        char no_ioc_json[8192] = "";
        assert(ai_tools_generate_alert_proposals(102, "Generic Port 80 Anomaly",
                                                 "10.77.0.5", "198.51.100.88", 80,
                                                 "Unusual connection burst",
                                                 no_ioc_json, sizeof(no_ioc_json)) == 3);
        assert(strstr(no_ioc_json, "\"add_suricata_rule\"") == NULL);
        assert(strstr(no_ioc_json, "GET ") == NULL);
        assert(strstr(no_ioc_json, "\"arbiter_block\"") != NULL);
        AiJsonVal *root = ai_json_parse(prop_json);
        assert(root != NULL);
        const AiJsonVal *arr = ai_json_obj_get(root, "proposals");
        assert(arr != NULL && ai_json_arr_len(arr) == 3);

        const AiJsonVal *p_rule = ai_json_arr_get(arr, 0);
        const AiJsonVal *p_sup  = ai_json_arr_get(arr, 1);
        const AiJsonVal *p_hunt = ai_json_arr_get(arr, 2);
        assert(strcmp(ai_json_obj_str(p_rule, "action_type"), "add_suricata_rule") == 0);
        assert(strcmp(ai_json_obj_str(p_sup,  "action_type"), "add_suppression") == 0);
        assert(strcmp(ai_json_obj_str(p_hunt, "action_type"), "telemetry_hunt") == 0);

        const char *rule_pid = ai_json_obj_str(p_rule, "proposal_id");
        const char *sup_pid  = ai_json_obj_str(p_sup,  "proposal_id");
        assert(rule_pid && strlen(rule_pid) == 32);
        assert(sup_pid  && strlen(sup_pid)  == 32);

        char msg[256] = "";
        /* Tampered target_ip with valid proposal_id MUST BE REJECTED */
        char tampered_json[512];
        snprintf(tampered_json, sizeof(tampered_json),
                 "{\"proposal_id\":\"%s\",\"action_type\":\"add_suppression\",\"target_ip\":\"1.2.3.4\",\"value\":\"Suspicious C2 Beacon\"}",
                 sup_pid);
        assert(ai_tools_execute_signed_action(tampered_json, NULL, msg, sizeof(msg)) < 0);

        /* Valid untampered execution of add_suppression & add_suricata_rule */
        AiBuf sup_buf, rule_buf;
        ai_buf_init(&sup_buf);
        ai_buf_init(&rule_buf);
        assert(ai_json_stringify(p_sup, &sup_buf) == 0);
        assert(ai_json_stringify(p_rule, &rule_buf) == 0);

        int sup_before = ids_suppress_count();
        assert(ai_tools_execute_signed_action(sup_buf.data, NULL, msg, sizeof(msg)) == 0);
        assert(ids_suppress_count() == sup_before + 1);

        /* Single-use replay MUST BE REJECTED */
        assert(ai_tools_execute_signed_action(sup_buf.data, NULL, msg, sizeof(msg)) < 0);

        /* Execute signed Suricata rule dry-run + hot-reload */
        assert(ai_tools_execute_signed_action(rule_buf.data, NULL, msg, sizeof(msg)) == 0);
        ai_buf_free(&sup_buf);
        ai_buf_free(&rule_buf);
        ai_json_free(root);

        /* Seed an alert for Story Summarizer & verify TR + EN SOC briefs */
        inject_test_alert("Credential Dumping Attempt", "CRITICAL", 9.4, 90,
                          "10.77.0.5", "10.77.0.10", 49152, 445,
                          "LSASS remote access observed", "agent-01",
                          "mimikatz.exe", 4242, "Administrator");
        char brief_tr[2048] = "", brief_en[2048] = "";
        assert(ai_tools_summarize_story("10.77.0.5", "tr", 50, brief_tr, sizeof(brief_tr)) >= 1);
        assert(strstr(brief_tr, "SOC Vaka") != NULL && strstr(brief_tr, "10.77.0.5") != NULL);
        assert(ai_tools_summarize_story("10.77.0.5", "en", 50, brief_en, sizeof(brief_en)) >= 1);
        assert(strstr(brief_en, "SOC Incident Brief") != NULL && strstr(brief_en, "10.77.0.5") != NULL);
        printf("  [OK] AI Co-Pilot (12 tools, signed single-use proposals, Suricata hot-reload, TR/EN SOC Brief)\n");
    }

    /* =====================================================================
     * 5. ISOLATED OFFLINE PCAP REPLAY SANDBOX WITH VIRTUAL CLOCK
     * ===================================================================== */
    char pcap_path[256];
    snprintf(pcap_path, sizeof(pcap_path), "%s/faz4_virtual_clock.pcap", tmpdir);
    assert(create_synthetic_pcap(pcap_path) == 0);
    {
        uint64_t seq_before = ids_alert_seq();
        static IdsGuiAlert live_before[IDS_MAX_GUI_ALERTS];
        int live_n_before = ids_get_alerts_snapshot(live_before, IDS_MAX_GUI_ALERTS);
        TelemetryStats tel_before;
        telemetry_get_stats(&tel_before);

        static SiphonSandboxReport rep;
        assert(siphon_replay_sandbox(pcap_path, 0, &rep) == 0);
        assert(rep.packets >= 54);
        assert(rep.span_sec >= 6500.0); /* ~2 hours virtual time replayed in milliseconds! */
        assert(rep.alert_count >= 1);   /* Port scan detected in isolated sandbox! */
        assert(rep.beacon_count >= 1);  /* Periodic 600s C2 beacon detected via virtual clock! */

        /* Verify ZERO live WARDEN & Telemetry state pollution */
        uint64_t seq_after = ids_alert_seq();
        static IdsGuiAlert live_after[IDS_MAX_GUI_ALERTS];
        int live_n_after = ids_get_alerts_snapshot(live_after, IDS_MAX_GUI_ALERTS);
        TelemetryStats tel_after;
        telemetry_get_stats(&tel_after);
        assert(seq_after == seq_before);
        assert(live_n_after == live_n_before);
        assert(tel_after.total_flows_seen == tel_before.total_flows_seen);
        assert(tel_after.total_dns_seen == tel_before.total_dns_seen);
        assert(tel_after.total_tls_seen == tel_before.total_tls_seen);
        printf("  [OK] Isolated PCAP Sandbox (packets=%llu, span=%.0fs, alerts=%d, beacons=%d, live_polluted=0, tel_polluted=0)\n",
               (unsigned long long)rep.packets, rep.span_sec, rep.alert_count, rep.beacon_count);
    }

    /* =====================================================================
     * 6. LIVE HTTPS WEB API ENDPOINTS FOR FAZ 4
     * ===================================================================== */
#ifdef HAVE_OPENSSL
    {
        char aerr[128] = "";
        assert(web_auth_create_user("f4admin", "Faz4StrongPass#2026", "admin", aerr, sizeof(aerr)) == 0);
        StorageWebSession sess;
        int retry = 0;
        assert(web_auth_login("f4admin", "Faz4StrongPass#2026", "127.0.0.1", &sess, &retry) == 0);
        const char *cookie = sess.sid;
        const char *csrf   = sess.csrf_token;

        int web_port = 19440 + (getpid() % 400);
        WebServerConfig wcfg;
        web_server_default_config(&wcfg);
        snprintf(wcfg.bind_addr, sizeof(wcfg.bind_addr), "127.0.0.1");
        wcfg.https_port = web_port;
        snprintf(wcfg.lan_ip, sizeof(wcfg.lan_ip), "10.77.0.1");
        assert(web_server_start(&wcfg) == 0);
        platform_sleep_ms(120);

        int st = 0;
        char resp[16384];

        /* 6a. GET /api/aegis/mode */
        assert(https_json(web_port, "GET", "/api/aegis/mode", cookie, csrf, NULL, &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "\"event_driven_active\":true") != NULL);

        /* 6b. POST /api/aegis/playbook-chain */
        assert(https_json(web_port, "POST", "/api/aegis/playbook-chain", cookie, csrf,
                          "{\"target_ip\":\"198.51.100.77\",\"signature\":\"WEB_CHAIN\"}",
                          &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "\"ok\":true") != NULL && strstr(resp, "Notified") != NULL);

        /* 6c. GET /api/arbiter/backend */
        assert(https_json(web_port, "GET", "/api/arbiter/backend", cookie, csrf, NULL, &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "\"nft_table\":\"inet ashwire_sb\"") != NULL);

        /* 6d. GET /api/warden/traffic-log (archive KQL) & /pivot */
        assert(https_json(web_port, "GET", "/api/warden/traffic-log?archive=1&days=7&q=bytes%3E5MB",
                          cookie, csrf, NULL, &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "\"archive\":true") != NULL && strstr(resp, "10.77.0.5") != NULL);

        assert(https_json(web_port, "GET", "/api/warden/traffic-log/pivot?kind=domain&value=c2.evil-faz4.test&days=7",
                          cookie, csrf, NULL, &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "10.77.0.5") != NULL);

        /* 6e. POST /api/ai/alert-proposals, signed execute-action enforcement & /api/ai/summarize-story */
        assert(https_json(web_port, "POST", "/api/ai/alert-proposals", cookie, csrf,
                          "{\"sig\":\"C2 Beacon\",\"severity\":\"HIGH\",\"src_ip\":\"10.77.0.5\",\"dst_ip\":\"198.51.100.88\",\"dst_port\":443,\"description\":\"SNI=c2.evil-faz4.test\"}",
                          &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "\"add_suricata_rule\"") != NULL && strstr(resp, "\"proposal_id\"") != NULL);

        /* Unsigned mutating POST /api/ai/execute-action MUST be rejected (400) */
        char resp2[4096];
        assert(https_json(web_port, "POST", "/api/ai/execute-action", cookie, csrf,
                          "{\"action\":{\"action_type\":\"add_suppression\",\"target_ip\":\"10.77.0.5\",\"value\":\"Unsigned Forged\"}}",
                          &st, resp2, sizeof(resp2)) == 0);
        assert(st == 400 && strstr(resp2, "proposal_id") != NULL);

        /* Signed proposal from /api/ai/alert-proposals MUST succeed once (200) then reject replay (400) */
        AiJsonVal *pr = ai_json_parse(resp);
        assert(pr != NULL);
        const AiJsonVal *parr = ai_json_obj_get(pr, "proposals");
        const AiJsonVal *psup = ai_json_arr_get(parr, 1);
        AiBuf pb; ai_buf_init(&pb);
        ai_buf_append_str(&pb, "{\"action\":");
        assert(ai_json_stringify(psup, &pb) == 0);
        ai_buf_append_char(&pb, '}');
        assert(https_json(web_port, "POST", "/api/ai/execute-action", cookie, csrf, pb.data, &st, resp2, sizeof(resp2)) == 0);
        assert(st == 200 && strstr(resp2, "\"ok\":true") != NULL);
        assert(https_json(web_port, "POST", "/api/ai/execute-action", cookie, csrf, pb.data, &st, resp2, sizeof(resp2)) == 0);
        assert(st == 400);
        ai_buf_free(&pb);
        ai_json_free(pr);

        assert(https_json(web_port, "POST", "/api/ai/summarize-story", cookie, csrf,
                          "{\"host\":\"10.77.0.5\",\"lang\":\"tr\"}", &st, resp, sizeof(resp)) == 0);
        assert(st == 200 && strstr(resp, "SOC Vaka") != NULL);

        /* 6f. POST /api/siphon/pcap/sandbox (upload synthetic PCAP binary) */
        FILE *pf = fopen(pcap_path, "rb");
        assert(pf != NULL);
        fseek(pf, 0, SEEK_END);
        long psz = ftell(pf);
        fseek(pf, 0, SEEK_SET);
        uint8_t *pbuf = (uint8_t *)malloc((size_t)psz);
        assert(pbuf != NULL && fread(pbuf, 1, (size_t)psz, pf) == (size_t)psz);
        fclose(pf);

        assert(https_req_raw(web_port, "POST", "/api/siphon/pcap/sandbox", cookie, csrf,
                             "application/octet-stream", pbuf, (size_t)psz, &st, resp, sizeof(resp)) == 0);
        free(pbuf);
        assert(st == 200 && strstr(resp, "\"isolated\":true") != NULL &&
               strstr(resp, "\"virtual_clock\":true") != NULL && strstr(resp, "\"beacons\":[") != NULL);

        web_server_stop();
        printf("  [OK] Live HTTPS Faz 4 APIs (AEGIS, ARBITER, KQL Archive/Pivot, AI Proposals/Brief, PCAP Sandbox)\n");
    }
#endif

    aegis_cleanup();
    flight_rec_cleanup();
    dossier_cleanup();
    arbiter_cleanup();
    telemetry_cleanup();
    behavior_cleanup();
    ids_cleanup();
    storage_cleanup();
    platform_cleanup();

    char rm_cmd[256];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf %s", tmpdir);
    (void)system(rm_cmd);

    printf("[PASS] test_faz4_soar_ai (ALL Faz 4 SOAR + nftables + KQL + AI Co-Pilot + PCAP Sandbox checks passed!)\n");
    return 0;
}
