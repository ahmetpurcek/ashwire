/*
 * test_ndr_phase1.c — Comprehensive End-to-End Verification for NDR Phase 1:
 *   1. Full Suricata Engine (headers, ports, CIDR, $HOME_NET/$EXTERNAL_NET,
 *      multi-content AND, hex |..|, nocase, distance/within, http_uri/method,
 *      flow, PCRE, tls.sni/dns.query meta buffers, safe skipping)
 *   2. Live Threat Intel Sync & O(1) Matchers (Abuse.ch SSLBL JA3/JA3S/IP,
 *      Feodo, ThreatFox, URLhaus, Spamhaus DROP, Tor Exit + real HTTP loopback sync)
 *   3. Direction (INBOUND/OUTBOUND/LATERAL), MITRE ATT&CK, SQLite Persistence,
 *      and Flight Recorder Automatic Evidence PCAP Backfill
 *   4. Real ashwire-probe <-> probe_client TLS 1.3 + HMAC-SHA256 Auth +
 *      Cert Pinning + Live Alert Ingestion into WARDEN & SQLite
 */
#include "platform.h"
#include "warden.h"
#include "warden_sig.h"
#include "threat_intel.h"
#include "flight_rec.h"
#include "probe_client.h"
#include "storage.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <pcap.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint32_t ip4_host(const char *s) {
    struct in_addr a;
    assert(inet_pton(AF_INET, s, &a) == 1);
    return ntohl(a.s_addr);
}

static uint32_t ip4_be(const char *s) {
    struct in_addr a;
    assert(inet_pton(AF_INET, s, &a) == 1);
    return a.s_addr;
}

/* Build a valid Ethernet + IPv4 + TCP frame */
static int build_tcp_frame(uint8_t *buf, int cap,
                           const char *sip, uint16_t sport,
                           const char *dip, uint16_t dport,
                           uint8_t flags, const uint8_t *payload, int plen) {
    int total = 14 + 20 + 20 + plen;
    assert(total <= cap);
    memset(buf, 0, (size_t)total);
    /* Ethernet */
    buf[0] = 0xaa; buf[1] = 0xbb; buf[2] = 0xcc; buf[3] = 0xdd; buf[4] = 0xee; buf[5] = 0x01;
    buf[6] = 0x11; buf[7] = 0x22; buf[8] = 0x33; buf[9] = 0x44; buf[10] = 0x55; buf[11] = 0x66;
    buf[12] = 0x08; buf[13] = 0x00;
    /* IPv4 */
    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    uint16_t iplen = (uint16_t)(20 + 20 + plen);
    ip[2] = (uint8_t)(iplen >> 8); ip[3] = (uint8_t)(iplen & 0xFF);
    ip[8] = 64; ip[9] = 6; /* TCP */
    uint32_t sbe = ip4_be(sip), dbe = ip4_be(dip);
    memcpy(ip + 12, &sbe, 4);
    memcpy(ip + 16, &dbe, 4);
    /* TCP */
    uint8_t *tcp = ip + 20;
    tcp[0] = (uint8_t)(sport >> 8); tcp[1] = (uint8_t)(sport & 0xFF);
    tcp[2] = (uint8_t)(dport >> 8); tcp[3] = (uint8_t)(dport & 0xFF);
    tcp[12] = 0x50;
    tcp[13] = flags;
    if (payload && plen > 0) memcpy(tcp + 20, payload, (size_t)plen);
    return total;
}

/* ---------- Test 1: Real Suricata Parser & Strict Matcher ---------- */
static void test_suricata_engine(void) {
    printf("[1/4] Testing Suricata rule parser, multi-content, hex, flow, PCRE, meta buffers...\n");
    wardensig_lock();
    wardensig_rules_clear();

    const char *r1 =
        "alert http $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS "
        "(msg:\"ET TROJAN Evil Beacon Gate\"; flow:to_server,established; "
        "content:\"GET\"; http_method; content:\"/gate.php\"; http_uri; nocase; "
        "content:\"|de ad be ef|\"; distance:0; within:64; "
        "pcre:\"/id=[0-9]{4}/i\"; classtype:trojan-activity; "
        "metadata:mitre_tactic_name Command_and_Control, mitre_technique_id T1071.001; "
        "sid:2099001; rev:1;)";
    assert(wardensig_rules_parse_line(r1) == 1);

    const char *r2 =
        "alert tls $HOME_NET any -> $EXTERNAL_NET 443 "
        "(msg:\"ET MALWARE Bad SNI\"; tls.sni; content:\"c2-drop.example\"; nocase; "
        "classtype:trojan-activity; sid:2099002; rev:1;)";
    assert(wardensig_rules_parse_line(r2) == 1);

    /* Unsupported semantic modifier must be safely skipped, NOT loaded half-broken */
    const char *r_skip =
        "alert tcp any any -> any any (msg:\"Unsupported luajit\"; "
        "content:\"GET\"; luajit:unsupported.lua; sid:2099003;)";
    assert(wardensig_rules_parse_line(r_skip) < 0);
    assert(wardensig_ext_rule_count() == 2);
    assert(wardensig_ext_rule_skipped_count() == 1);

    uint32_t sid = 0;
    const char *mtac = NULL, *mid = NULL;
    assert(wardensig_ext_rule_get_meta(0, &sid, &mtac, &mid) == 0);
    assert(sid == 2099001);
    assert(strcmp(mid, "T1071.001") == 0);
    assert(strstr(mtac, "Command") != NULL);
    wardensig_unlock();

    /* Normal HTTP GET must NOT match r1 (old parser FP bug would have matched "GET"!) */
    const char *benign = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    WsPktView pv;
    memset(&pv, 0, sizeof(pv));
    pv.proto = 6;
    pv.src_ip = ip4_host("192.168.1.50");
    pv.dst_ip = ip4_host("93.184.216.34");
    pv.src_port = 51234;
    pv.dst_port = 80;
    pv.tcp_flags = 0x18; /* PSH+ACK */
    pv.is_request = 1;
    pv.payload = (const uint8_t *)benign;
    pv.payload_len = (int)strlen(benign);
    assert(wardensig_ext_rule_match(0, &pv) == 0);

    /* Matching payload with all 3 clauses (method + URI + hex) + PCRE */
    uint8_t evil[256];
    int elen = snprintf((char *)evil, sizeof(evil),
                        "GET /GATE.PHP?id=9042 HTTP/1.1\r\nHost: evil.test\r\n\r\n");
    evil[elen++] = 0xde; evil[elen++] = 0xad; evil[elen++] = 0xbe; evil[elen++] = 0xef;
    pv.payload = evil;
    pv.payload_len = elen;
    assert(wardensig_ext_rule_match(0, &pv) == 1);

    /* Wrong destination port (9999 not in $HTTP_PORTS) -> must NOT match */
    pv.dst_port = 9999;
    assert(wardensig_ext_rule_match(0, &pv) == 0);
    pv.dst_port = 80;

    /* Wrong IP direction (external -> internal, rule requires $HOME_NET -> $EXTERNAL_NET) */
    pv.src_ip = ip4_host("93.184.216.34");
    pv.dst_ip = ip4_host("192.168.1.50");
    assert(wardensig_ext_rule_match(0, &pv) == 0);
    pv.src_ip = ip4_host("192.168.1.50");
    pv.dst_ip = ip4_host("93.184.216.34");

    /* Wrong flow direction (to_client) -> must NOT match */
    pv.is_request = 0;
    assert(wardensig_ext_rule_match(0, &pv) == 0);
    pv.is_request = 1;

    /* PCRE failure (id=abcd instead of 4 digits) -> must NOT match */
    uint8_t bad_pcre[256];
    int blen = snprintf((char *)bad_pcre, sizeof(bad_pcre),
                        "GET /gate.php?id=abcd HTTP/1.1\r\nHost: evil.test\r\n\r\n");
    bad_pcre[blen++] = 0xde; bad_pcre[blen++] = 0xad; bad_pcre[blen++] = 0xbe; bad_pcre[blen++] = 0xef;
    pv.payload = bad_pcre;
    pv.payload_len = blen;
    assert(wardensig_ext_rule_match(0, &pv) == 0);

    /* Meta buffer rule (tls.sni) */
    WsPktView tpv;
    memset(&tpv, 0, sizeof(tpv));
    tpv.proto = 6;
    tpv.src_ip = ip4_host("192.168.1.50");
    tpv.dst_ip = ip4_host("185.20.10.5");
    tpv.src_port = 52000;
    tpv.dst_port = 443;
    tpv.is_request = 1;
    tpv.tls_sni = "api.c2-drop.example";
    int midxs[4];
    int mn = wardensig_ext_rule_scan_meta(&tpv, midxs, 4);
    assert(mn == 1 && midxs[0] == 1);
    /* Public rules lean on these words; each must mean what Suricata says it means. */
    wardensig_rules_clear();
    assert(wardensig_rules_parse_line("alert dns any any -> any any (msg:\"dot\"; dns.query; dotprefix; content:\".evil.example\"; nocase; endswith; sid:1;)") == 1);
    assert(wardensig_rules_parse_line("alert http any any -> any any (msg:\"names\"; http.method; content:\"GET\"; http.header_names; content:\"|0d 0a|Host|0d 0a|Accept|0d 0a 0d 0a|\"; bsize:18; sid:2;)") == 1);
    assert(wardensig_rules_parse_line("alert http1 any any -> any any (msg:\"ct\"; http.request_line; content:\"GET /a HTTP/1.1\"; bsize:15; http.accept; to_lowercase; content:\"text/evil\"; sid:3;)") == 1);
    assert(wardensig_rules_parse_line("alert icmp any any -> any any (msg:\"narrow\"; itype:8; content:\"abcd\"; sid:4;)") == -1);
    assert(wardensig_rules_parse_line("alert tcp any any -> any any (msg:\"narrow\"; content:\"abcd\"; stream_size:server,<,10; sid:5;)") == -1);
    WsPktView kv;
    int kidx[8];
    memset(&kv, 0, sizeof(kv));
    kv.proto = 17; kv.src_port = 40000; kv.dst_port = 53; kv.is_request = 1;
    kv.dns_query = "evil.example";
    assert(wardensig_ext_rule_scan_meta(&kv, kidx, 8) == 1);
    kv.dns_query = "a.EVIL.example";
    assert(wardensig_ext_rule_scan_meta(&kv, kidx, 8) == 1);
    kv.dns_query = "notevil.example";
    assert(wardensig_ext_rule_scan_meta(&kv, kidx, 8) == 0);
    const char *kreq = "GET /a HTTP/1.1\r\nHost: x\r\nAccept: Text/Evil\r\n\r\n";
    kv.dns_query = NULL; kv.proto = 6; kv.dst_port = 80;
    kv.payload = (const uint8_t *)kreq; kv.payload_len = (int)strlen(kreq);
    assert(wardensig_ext_rule_match(1, &kv) == 1 && wardensig_ext_rule_match(2, &kv) == 1);
    kreq = "GET /a HTTP/1.1\r\nHost: x\r\nCookie: a\r\nAccept: text\r\n\r\n";
    kv.payload = (const uint8_t *)kreq; kv.payload_len = (int)strlen(kreq);
    assert(wardensig_ext_rule_match(1, &kv) == 0 && wardensig_ext_rule_match(2, &kv) == 0);
    wardensig_rules_clear();

    /* Thousands of name rules: exactly the right ones answer, also those without
     * any text to search for, and none after the rules are gone. */
    char many[200];
    for (int i = 0; i < 3000; i++) {
        snprintf(many, sizeof(many), "alert dns any any -> any any (msg:\"n%d\"; dns.query; content:\"bad%04d.example\"; nocase; sid:%d;)",
                 i, i, 7000000 + i);
        assert(wardensig_rules_parse_line(many) == 1);
    }
    assert(wardensig_rules_parse_line("alert dns any any -> any any (msg:\"loose\"; dns.query; pcre:\"/^cdn[.]bad1234/\"; sid:7100000;)") == 1);
    WsPktView nv;
    memset(&nv, 0, sizeof(nv));
    nv.proto = 17; nv.src_port = 40000; nv.dst_port = 53; nv.is_request = 1;
    nv.dns_query = "CDN.bad1234.example";
    int nidx[16];
    assert(wardensig_ext_rule_scan_meta(&nv, nidx, 16) == 1);
    nv.dns_query = "cdn.bad1234.example";
    assert(wardensig_ext_rule_scan_meta(&nv, nidx, 16) == 2);
    nv.dns_query = "good.example";
    assert(wardensig_ext_rule_scan_meta(&nv, nidx, 16) == 0);
    wardensig_rules_clear();
    nv.dns_query = "cdn.bad1234.example";
    assert(wardensig_ext_rule_scan_meta(&nv, nidx, 16) == 0);

    printf("    OK (Suricata multi-content, hex, header, flow, PCRE, meta-buffer, safe-skip verified)\n");
}

/* ---------- Mock HTTP Server for Live Threat Intel Sync ---------- */
typedef struct {
    int port;
    int listen_fd;
} MockHttpArgs;

static void *mock_ti_http_server(void *arg) {
    MockHttpArgs *a = (MockHttpArgs *)arg;
    for (int i = 0; i < 2; i++) {
        struct timeval tv = {3, 0};
        fd_set rfds; FD_ZERO(&rfds); FD_SET(a->listen_fd, &rfds);
        if (select(a->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) break;
        int cfd = accept(a->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        char req[1024] = {0};
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n > 0) {
            const char *body = "# mock feodo\n198.51.100.77\n";
            if (strstr(req, "/drop")) body = "203.0.113.0/24 ; SBL999999\n";
            char resp[512];
            int rlen = snprintf(resp, sizeof(resp),
                                "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                                strlen(body), body);
            (void)send(cfd, resp, (size_t)rlen, 0);
        }
        close(cfd);
    }
    return NULL;
}

/* ---------- Test 2: Threat Intel Sync, Parsers & JA3S ---------- */
static void test_threat_intel_and_ja3s(void) {
    printf("[2/4] Testing Threat Intel parsers, loopback HTTP sync, and TLS ServerHello JA3S...\n");
    setenv("ASHWIRE_TI_DIR", "/tmp/ashwire_test_ti_cache", 1);
    threat_intel_cleanup();
    threat_intel_init();

    /* Built-in JA3 & JA3S baseline */
    char src[64], lbl[64];
    assert(threat_intel_check_ja3("6734f37431670b3ab4292b8f60f29984", src, sizeof(src), lbl, sizeof(lbl)) == 1);
    assert(strstr(lbl, "TrickBot") != NULL);
    /* The TLS client of Windows itself is on no list of ours. */
    static const char *const windows[] = { "72a589da586844d7f0818ce684948eea", "a0e9f5d64349fb13191bc781f81f42e1", "51c64c77e60f3980eea90869b68c58a8",
                                           "3b5074b1b5d032e5620f69f9f700ff0e", "c12f54a3f91dc7bafd92cb59fe009a35" };
    for (int i = 0; i < 5; i++) assert(threat_intel_check_ja3(windows[i], src, sizeof(src), lbl, sizeof(lbl)) == 0);
    assert(threat_intel_check_ja3s("ae4edc6faf64d08308082ad26be60767", src, sizeof(src), lbl, sizeof(lbl)) == 1);

    /* Direct parser checks for all feed formats */
    const char *sslbl_csv = "abcdef0123456789abcdef0123456789,2026-01-01,2026-01-02,AsyncRAT C2\n";
    assert(threat_intel_parse_buffer(TI_FEED_SSLBL_JA3, sslbl_csv, strlen(sslbl_csv)) == 1);
    assert(threat_intel_check_ja3("abcdef0123456789abcdef0123456789", src, sizeof(src), lbl, sizeof(lbl)) == 1);

    const char *tfox = "\"2026-01-01\",\"1\",\"198.51.100.88:443\",\"ip:port\",\"botnet_cc\",\"win.sliver\",\"sliver\",\"Sliver\"\n"
                       "\"2026-01-01\",\"2\",\"evil-c2.example\",\"domain\",\"botnet_cc\",\"win.qbot\",\"qbot\",\"QakBot\"\n";
    assert(threat_intel_parse_buffer(TI_FEED_THREATFOX, tfox, strlen(tfox)) == 2);
    assert(threat_intel_check_ip(ip4_be("198.51.100.88"), src, sizeof(src), lbl, sizeof(lbl)) == 1);
    assert(threat_intel_check_domain("sub.evil-c2.example", src, sizeof(src), lbl, sizeof(lbl)) == 1);

    const char *uhaus = "127.0.0.1 malware-drop.invalid\n";
    assert(threat_intel_parse_buffer(TI_FEED_URLHAUS, uhaus, strlen(uhaus)) == 1);
    assert(threat_intel_check_domain("malware-drop.invalid", src, sizeof(src), lbl, sizeof(lbl)) == 1);

    const char *tor = "185.220.101.4\n";
    assert(threat_intel_parse_buffer(TI_FEED_TOR_EXIT, tor, strlen(tor)) == 1);
    assert(threat_intel_check_ip(ip4_be("185.220.101.4"), src, sizeof(src), lbl, sizeof(lbl)) == 1);

    /* Real loopback HTTP sync test */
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
    assert(listen(lfd, 4) == 0);
    MockHttpArgs margs = { ntohs(sa.sin_port), lfd };
    platform_thread_t mth;
    assert(platform_thread_create(&mth, mock_ti_http_server, &margs) == 0);

    char u1[128], u2[128];
    snprintf(u1, sizeof(u1), "http://127.0.0.1:%d/feodo", margs.port);
    snprintf(u2, sizeof(u2), "http://127.0.0.1:%d/drop", margs.port);
    setenv("ASHWIRE_TI_SSLBL_JA3_URL", "disabled", 1);
    setenv("ASHWIRE_TI_SSLBL_IP_URL",  "disabled", 1);
    setenv("ASHWIRE_TI_FEODO_URL",     u1, 1);
    setenv("ASHWIRE_TI_THREATFOX_URL", "disabled", 1);
    setenv("ASHWIRE_TI_URLHAUS_URL",   "disabled", 1);
    setenv("ASHWIRE_TI_SPAMHAUS_URL",  u2, 1);
    setenv("ASHWIRE_TI_SPAMHAUS6_URL", "disabled", 1);
    setenv("ASHWIRE_TI_TOR_URL",       "disabled", 1);
    setenv("ASHWIRE_TI_ET_RULES_URL",  "disabled", 1);

    int synced = threat_intel_sync_now();
    platform_thread_join(mth);
    close(lfd);
    assert(synced == 2);
    assert(threat_intel_check_ip(ip4_be("198.51.100.77"), src, sizeof(src), lbl, sizeof(lbl)) == 1);
    assert(threat_intel_check_ip(ip4_be("203.0.113.55"), src, sizeof(src), lbl, sizeof(lbl)) == 1);

    /* Reload from disk cache cleanly */
    assert(threat_intel_load_cache() >= 2);
    assert(threat_intel_check_ip(ip4_be("203.0.113.55"), src, sizeof(src), lbl, sizeof(lbl)) == 1);

    /* TLS ServerHello JA3S parser test */
    uint8_t sh[64];
    memset(sh, 0, sizeof(sh));
    sh[0] = 0x16; sh[1] = 0x03; sh[2] = 0x03; sh[3] = 0x00; sh[4] = 46;
    sh[5] = 0x02; sh[6] = 0x00; sh[7] = 0x00; sh[8] = 42;
    sh[9] = 0x03; sh[10] = 0x03; /* TLS 1.2 */
    /* 32 bytes random at sh[11..42], sid_len=0 at sh[43] */
    sh[44] = 0xc0; sh[45] = 0x2f; /* cipher 49199 */
    sh[46] = 0x00; /* compression */
    sh[47] = 0x00; sh[48] = 0x00; /* 0 ext bytes */
    char ja3s[40] = {0};
    assert(wardensig_tls_serverhello(sh, 51, ja3s, sizeof(ja3s)) == 1);
    assert(strlen(ja3s) == 32);
    printf("    OK (Threat Intel feeds + loopback sync + disk cache + JA3S=%s verified)\n", ja3s);
}

/* ---------- Test 3: Direction, MITRE, Flight Recorder Backfill & SQLite ---------- */
static void test_direction_mitre_and_evidence(void) {
    printf("[3/4] Testing Direction (IN/OUT/LAT), MITRE ATT&CK, Flight Recorder backfill & SQLite...\n");
    storage_cleanup();
    assert(storage_init_path(":memory:") == 0);
    ids_cleanup();
    ids_init();
    ids_scope_set_allow_all(1);
    ids_clear_alerts();

    /* Re-inject a known malicious IP for OUTBOUND & INBOUND tests */
    const char *feodo = "198.51.100.99\n";
    threat_intel_parse_buffer(TI_FEED_FEODO, feodo, strlen(feodo));

    flight_rec_cleanup();
    flight_rec_set_window_sec(5, 1);
    flight_rec_init();

    struct timeval tv;
    gettimeofday(&tv, NULL);
    double now = (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;

    /* 1) LATERAL: 192.168.1.50 -> 192.168.1.10:445 SMB ADMIN$ */
    const uint8_t smb_pay[] = "\x00\x00\x00\x20\xfeSMB____\\\\192.168.1.10\\ADMIN$";
    uint8_t frame[256];
    int flen = build_tcp_frame(frame, sizeof(frame), "192.168.1.50", 50001,
                               "192.168.1.10", 445, 0x18, smb_pay, (int)sizeof(smb_pay));
    PacketRecord pr;
    memset(&pr, 0, sizeof(pr));
    pr.timestamp = now;
    flight_rec_push(frame, flen, flen, now - 0.5, DLT_EN10MB);
    ids_process_packet_raw(&pr, frame, flen);

    /* 2) OUTBOUND: 192.168.1.50 -> 198.51.100.99:443 (Feodo C2) */
    flen = build_tcp_frame(frame, sizeof(frame), "192.168.1.50", 50002,
                           "198.51.100.99", 443, 0x02, NULL, 0);
    flight_rec_push(frame, flen, flen, now - 0.2, DLT_EN10MB);
    ids_process_packet_raw(&pr, frame, flen);

    /* 3) INBOUND: 198.51.100.99 -> 192.168.1.20:80 */
    flen = build_tcp_frame(frame, sizeof(frame), "198.51.100.99", 41111,
                           "192.168.1.20", 80, 0x02, NULL, 0);
    flight_rec_push(frame, flen, flen, now - 0.1, DLT_EN10MB);
    ids_process_packet_raw(&pr, frame, flen);

    /* Force Flight Recorder to seal & backfill evidence_pcap */
    assert(flight_rec_flush_pending() == 0);

    IdsGuiAlert snap[32];
    int n = ids_get_alerts_snapshot(snap, 32);
    assert(n >= 3);

    int saw_lat = 0, saw_out = 0, saw_in = 0, saw_ev = 0;
    for (int i = 0; i < n; i++) {
        if (snap[i].direction == IDS_DIR_LATERAL &&
            strcmp(snap[i].mitre_id, "T1021.002") == 0)
            saw_lat = 1;
        if (snap[i].direction == IDS_DIR_OUTBOUND &&
            strstr(snap[i].sig_name, "Threat Intel") != NULL)
            saw_out = 1;
        if (snap[i].direction == IDS_DIR_INBOUND &&
            strstr(snap[i].sig_name, "Threat Intel") != NULL)
            saw_in = 1;
        if (snap[i].evidence_pcap[0] != '\0') {
            struct stat st;
            assert(stat(snap[i].evidence_pcap, &st) == 0 && st.st_size > 24);
            saw_ev = 1;
        }
    }
    assert(saw_lat && saw_out && saw_in && saw_ev);

    /* Verify round-trip persistence through SQLite restore */
    ids_clear_alerts();
    int restored = ids_restore_from_storage(30);
    assert(restored >= 3);
    int n2 = ids_get_alerts_snapshot(snap, 32);
    int r_lat = 0, r_ev = 0;
    for (int i = 0; i < n2; i++) {
        if (snap[i].direction == IDS_DIR_LATERAL && strcmp(snap[i].mitre_id, "T1021.002") == 0)
            r_lat = 1;
        if (snap[i].evidence_pcap[0] != '\0') r_ev = 1;
    }
    assert(r_lat && r_ev);

    flight_rec_cleanup();
    printf("    OK (LATERAL/OUTBOUND/INBOUND + MITRE T1021.002 + Flight Recorder PCAP backfill + SQLite restore verified)\n");
}

/* ---------- Test 4: Real ashwire-probe <-> probe_client TLS 1.3 + HMAC-SHA256 ---------- */
static void test_probe_tls_hmac_e2e(void) {
    printf("[4/4] Testing real ashwire-probe <-> probe_client TLS 1.3 + HMAC-SHA256 + WARDEN ingest...\n");
    const char *cands[] = {
        "./dist/ashwire-probe",
        "./probe/build/ashwire-probe",
        "./build/probe/ashwire-probe",
        "./build/ashwire-probe",
        "./ashwire-probe"
    };
    const char *probe_bin = NULL;
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) { probe_bin = cands[i]; break; }
    }
    if (!probe_bin) {
        printf("    SKIP (standalone probe/ not built yet — run ./scripts/build.sh probe to enable E2E)\n");
        return;
    }

    /* Write a real attack PCAP for ashwire-probe to replay */
    const char *pcap_path = "/tmp/ashwire_test_probe_e2e.pcap";
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, 65535);
    assert(dead != NULL);
    pcap_dumper_t *dump = pcap_dump_open(dead, pcap_path);
    assert(dump != NULL);
    const uint8_t sqli[] = "GET /login?user=admin' UNION SELECT 1,2,3-- HTTP/1.1\r\nHost: srv\r\n\r\n";
    uint8_t frame[512];
    int flen = build_tcp_frame(frame, sizeof(frame), "10.99.0.55", 54321,
                               "10.99.0.10", 80, 0x18, sqli, (int)sizeof(sqli) - 1);
    struct pcap_pkthdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ts.tv_sec = time(NULL);
    hdr.caplen = (bpf_u_int32)flen;
    hdr.len = (bpf_u_int32)flen;
    pcap_dump((u_char *)dump, &hdr, frame);
    pcap_dump_close(dump);
    pcap_close(dead);

    /* Pick a free ephemeral localhost port */
    int pfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in psa;
    memset(&psa, 0, sizeof(psa));
    psa.sin_family = AF_INET;
    psa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    psa.sin_port = 0;
    assert(bind(pfd, (struct sockaddr *)&psa, sizeof(psa)) == 0);
    socklen_t pslen = sizeof(psa);
    assert(getsockname(pfd, (struct sockaddr *)&psa, &pslen) == 0);
    int port = ntohs(psa.sin_port);
    close(pfd);

    char port_str[16], ep[64];
    snprintf(port_str, sizeof(port_str), "%d", port);
    snprintf(ep, sizeof(ep), "127.0.0.1:%d", port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        execl(probe_bin, probe_bin,
              "--name", "dmz-test",
              "--unix-socket", "none",
              "--tls-bind", "127.0.0.1",
              "--tls-port", port_str,
              "--token", "supersecret-phase1-token",
              "--replay", pcap_path,
              "--status-interval", "1",
              "--duration", "8",
              "--quiet",
              (char *)NULL);
        _exit(127);
    }

    /* Wait up to 2s for probe TLS listener to come up */
    platform_sleep_ms(350);

    ids_clear_alerts();
    probe_client_init();

    /* 4a) Wrong token MUST be rejected with PROBE_STATE_AUTH_FAILED */
    int bad_id = probe_client_add_sensor("bad-tok", 1, ep, 1, "wrong-token", NULL);
    assert(bad_id >= 0);
    int got_auth_fail = 0;
    for (int i = 0; i < 30; i++) {
        ProbeSensorInfo si[4];
        int sn = probe_client_get_sensors(si, 4);
        if (sn > 0 && si[0].state == PROBE_STATE_AUTH_FAILED) { got_auth_fail = 1; break; }
        platform_sleep_ms(100);
    }
    assert(got_auth_fail == 1);
    probe_client_remove_sensor(bad_id);

    /* 4b) Wrong SHA-256 cert pin MUST be rejected with PROBE_STATE_PIN_MISMATCH */
    int pin_id = probe_client_add_sensor("bad-pin", 1, ep, 1, "supersecret-phase1-token",
                                         "0000000000000000000000000000000000000000000000000000000000000000");
    assert(pin_id >= 0);
    int got_pin_fail = 0;
    for (int i = 0; i < 30; i++) {
        ProbeSensorInfo si[4];
        int sn = probe_client_get_sensors(si, 4);
        if (sn > 0 && si[0].state == PROBE_STATE_PIN_MISMATCH) { got_pin_fail = 1; break; }
        platform_sleep_ms(100);
    }
    assert(got_pin_fail == 1);
    probe_client_remove_sensor(pin_id);

    /* 4c) Valid token over TLS 1.3 connects and streams replay alert straight into WARDEN */
    int ok_id = probe_client_add_sensor("dmz-test", 1, ep, 1, "supersecret-phase1-token", NULL);
    assert(ok_id >= 0);
    int connected = 0, got_remote_alert = 0;
    char observed_fp[96] = {0};
    for (int i = 0; i < 45; i++) {
        ProbeSensorInfo si[4];
        int sn = probe_client_get_sensors(si, 4);
        if (sn > 0 && si[0].connected) {
            connected = 1;
            snprintf(observed_fp, sizeof(observed_fp), "%s", si[0].cert_fp);
        }
        IdsGuiAlert snap[32];
        int an = ids_get_alerts_snapshot(snap, 32);
        for (int k = 0; k < an; k++) {
            if (strcmp(snap[k].sensor_id, "probe:dmz-test") == 0 &&
                strcmp(snap[k].src_ip, "10.99.0.55") == 0) {
                got_remote_alert = 1;
                assert(snap[k].direction == IDS_DIR_LATERAL);
                assert(snap[k].mitre_id[0] != '\0');
                break;
            }
        }
        if (connected && got_remote_alert) break;
        platform_sleep_ms(100);
    }
    assert(connected == 1);
    assert(strlen(observed_fp) == 64);
    assert(got_remote_alert == 1);

    probe_client_cleanup();
    kill(pid, SIGTERM);
    int status = 0;
    waitpid(pid, &status, 0);
    unlink(pcap_path);
    printf("    OK (TLS 1.3 cert fp=%.16s..., wrong-token rejected, bad-pin rejected, remote alert ingested into WARDEN)\n",
           observed_fp);
}

int main(void) {
    setenv("XDG_DATA_HOME", "/tmp/ashwire_test_xdg", 1);
    assert(platform_init() == 0);
    test_suricata_engine();
    test_threat_intel_and_ja3s();
    test_direction_mitre_and_evidence();
    test_probe_tls_hmac_e2e();
    ids_cleanup();
    threat_intel_cleanup();
    storage_cleanup();
    platform_cleanup();
    printf("ALL NDR PHASE 1 TESTS PASSED!\n");
    return 0;
}
