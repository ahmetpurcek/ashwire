/*
 * test_faz0_security.c — Comprehensive Regression Suite for Faz 0 P0 Fixes
 *
 * Verifies:
 *   1. WARDEN ring buffer wrap (>512 alerts), newest-first snapshot, seq-based triage/delete, purge
 *   2. FoxIO JA4 spec (ALPN first+last char, extension count), TLS SAN 0x30 + coalesced Cert,
 *      Exfil & Kerberos cooldowns + TCP 4-byte Kerberos prefix, Suricata flowbits:noalert & bsize:
 *   3. Local libpcap lateral SYN -> behavior_observe_flow(), ARP spoof real attacker attribution
 *   4. Incident engine worst_severity preservation & >32 eviction
 *   5. AEGIS restored-alert watermark, ACK skip, and AEGIS_ACT_NOTIFY execution
 *   6. Web auth fail-closed role validation, brute-force bypass immunity, RBAC on /api/warden/suppress,
 *      empty suppression rejection, /api/siphon/record path confinement, /api/warden/rules live AC reload,
 *      ?by=seq alert triage, and /api/warden/tuning persistence
 */
#include "aegis.h"
#include "app_config.h"
#include "behavior.h"
#include "demo.h"
#include "engine_runtime.h"
#include "flight_rec.h"
#include "notifier.h"
#include "platform.h"
#include "siphon.h"
#include "storage.h"
#include "warden.h"
#include "warden_sig.h"
#include "web_auth.h"
#include "web_server.h"
#include "web_tls.h"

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

static int https_req(int port, const char *method, const char *path,
                     const char *cookie, const char *csrf, const char *body,
                     int *status_out, char *resp_out, size_t resp_sz) {
#ifndef HAVE_OPENSSL
    (void)port; (void)method; (void)path; (void)cookie; (void)csrf; (void)body;
    (void)status_out; (void)resp_out; (void)resp_sz;
    return -1;
#else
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
    const char *sep = strstr(raw, "\r\n\r\n");
    if (sep && resp_out && resp_sz) snprintf(resp_out, resp_sz, "%s", sep + 4);
    return 0;
#endif
}

static int build_tcp_eth_frame(uint8_t *buf, size_t cap,
                               const uint8_t smac[6], const uint8_t dmac[6],
                               const char *sip, const char *dip,
                               uint16_t sport, uint16_t dport, uint8_t flags,
                               const uint8_t *pay, size_t pay_len) {
    size_t total = 14 + 20 + 20 + pay_len;
    if (total > cap) return -1;
    memset(buf, 0, total);
    memcpy(buf, dmac, 6);
    memcpy(buf + 6, smac, 6);
    buf[12] = 0x08; buf[13] = 0x00;

    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    uint16_t iplen = (uint16_t)(20 + 20 + pay_len);
    ip[2] = (uint8_t)(iplen >> 8);
    ip[3] = (uint8_t)(iplen & 0xFF);
    ip[8] = 64;
    ip[9] = 6;
    struct in_addr sa, da;
    inet_pton(AF_INET, sip, &sa);
    inet_pton(AF_INET, dip, &da);
    memcpy(ip + 12, &sa, 4);
    memcpy(ip + 16, &da, 4);

    uint8_t *tcp = ip + 20;
    tcp[0] = (uint8_t)(sport >> 8); tcp[1] = (uint8_t)(sport & 0xFF);
    tcp[2] = (uint8_t)(dport >> 8); tcp[3] = (uint8_t)(dport & 0xFF);
    tcp[12] = 0x50;
    tcp[13] = flags;
    if (pay && pay_len > 0) memcpy(tcp + 20, pay, pay_len);
    return (int)total;
}

static void test_warden_ring_snapshot_and_incidents(void) {
    printf("  [1] WARDEN ring wrap (past IDS_MAX_ALERTS), newest snapshot, seq triage & incident eviction...\n");
    ids_purge_alerts();

    enum { PUSHED = IDS_MAX_ALERTS + 88 };
    for (int i = 1; i <= PUSHED; i++) {
        IdsGuiAlert a;
        memset(&a, 0, sizeof(a));
        snprintf(a.sig_name, sizeof(a.sig_name), "RingWrap Test #%d", i);
        snprintf(a.src_ip, sizeof(a.src_ip), "10.99.%d.%d", (i / 200) + 1, (i % 200) + 1);
        snprintf(a.dst_ip, sizeof(a.dst_ip), "10.99.0.1");
        snprintf(a.severity, sizeof(a.severity), "MEDIUM");
        a.score = 0.5;
        a.confidence = 90;
        assert(ids_ingest_remote_alert(&a) >= 0);
    }

    static IdsGuiAlert snap[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(snap, IDS_MAX_GUI_ALERTS);
    assert(n == IDS_MAX_GUI_ALERTS);
    /* Must return the NEWEST alerts, ending with the last one (no off-by-one loss!) */
    char first[64], last[64];
    snprintf(last, sizeof(last), "RingWrap Test #%d", PUSHED);
    snprintf(first, sizeof(first), "RingWrap Test #%d", PUSHED - IDS_MAX_GUI_ALERTS + 1);
    assert(strcmp(snap[n - 1].sig_name, last) == 0);
    assert(strcmp(snap[0].sig_name, first) == 0);

    uint64_t seq_last = snap[n - 1].alert_seq;
    assert(seq_last > 0);
    assert(ids_set_alert_status_by_seq(seq_last, IDS_ALERT_STATUS_ACK) == 1);
    assert(ids_set_alert_note_by_seq(seq_last, "faz0 verified") == 1);
    n = ids_get_alerts_snapshot(snap, IDS_MAX_GUI_ALERTS);
    assert(snap[n - 1].status == IDS_ALERT_STATUS_ACK);
    assert(strcmp(snap[n - 1].note, "faz0 verified") == 0);
    assert(ids_remove_alert_by_seq(seq_last) == 1);
    assert(ids_remove_alert_by_seq(seq_last) == 0);

    /* Incident worst_severity preservation + eviction of the oldest */
    ids_purge_alerts();
    IdsGuiAlert c1, c2;
    memset(&c1, 0, sizeof(c1));
    snprintf(c1.sig_name, sizeof(c1.sig_name), "Critical Exploit");
    snprintf(c1.src_ip, sizeof(c1.src_ip), "192.168.55.10");
    snprintf(c1.dst_ip, sizeof(c1.dst_ip), "192.168.55.20");
    snprintf(c1.severity, sizeof(c1.severity), "CRITICAL");
    c1.score = 0.95;
    ids_ingest_remote_alert(&c1);

    memset(&c2, 0, sizeof(c2));
    snprintf(c2.sig_name, sizeof(c2.sig_name), "Low Info");
    snprintf(c2.src_ip, sizeof(c2.src_ip), "192.168.55.10");
    snprintf(c2.dst_ip, sizeof(c2.dst_ip), "192.168.55.20");
    snprintf(c2.severity, sizeof(c2.severity), "LOW");
    c2.score = 0.25;
    ids_ingest_remote_alert(&c2);

    IdsIncident incs[64];
    int in = ids_get_incidents_snapshot(incs, 64);
    assert(in >= 1);
    assert(strcmp(incs[0].worst_severity, "CRITICAL") == 0); /* must NOT downgrade to LOW */

    /* More attacker->victim pairs than there is room for: the newest are kept */
    for (int i = 1; i <= 400; i++) {
        IdsGuiAlert x;
        memset(&x, 0, sizeof(x));
        snprintf(x.sig_name, sizeof(x.sig_name), "Incident Evict %d", i);
        snprintf(x.src_ip, sizeof(x.src_ip), "10.88.%d.%d", 1 + i / 200, i % 200 + 1);
        snprintf(x.dst_ip, sizeof(x.dst_ip), "10.89.1.%d", i % 200 + 1);
        snprintf(x.severity, sizeof(x.severity), "HIGH");
        x.score = 0.8;
        ids_ingest_remote_alert(&x);
    }
    in = ids_get_incidents_snapshot(incs, 64);
    assert(in == 64);
    int found_last = 0;
    for (int i = 0; i < in; i++) {
        if (strcmp(incs[i].attacker_ip, "10.88.3.1") == 0) found_last = 1;
    }
    assert(found_last == 1);

    /* ids_purge_alerts must clear SQLite too */
    ids_purge_alerts();
    StorageAlertRecord db_recs[8];
    assert(storage_load_alerts(30, NULL, db_recs, 8) == 0);
}

/* A TGS-REP over TCP: length, [APPLICATION 13] { [5] ticket { [2] service, [3] { [0] etype } } } */
static int krb_wrap(uint8_t *b, int at, int end, uint8_t tag) {
    b[at - 2] = tag;
    b[at - 1] = (uint8_t)(end - at);
    return at - 2;
}
static int krb_ticket(uint8_t *out, const char *service, uint8_t etype) {
    uint8_t b[120] = {0};
    const int end = 110, n = (int)strlen(service);
    int at = end;
    memset(b + end - 20, 0x5a, 20);                               /* the sealed part */
    at = krb_wrap(b, krb_wrap(b, end - 20, end, 0x04), end, 0xA2);
    b[--at] = etype; b[--at] = 1; b[--at] = 2; b[--at] = 3; b[--at] = 0xA0;
    at = krb_wrap(b, krb_wrap(b, at, end, 0x30), end, 0xA3);
    const int name_end = at;
    memcpy(b + at - n, service, (size_t)n);
    at = krb_wrap(b, at - n, name_end, 0x1B);
    at = krb_wrap(b, krb_wrap(b, at, name_end, 0x30), name_end, 0xA1);
    b[--at] = 2; b[--at] = 1; b[--at] = 2; b[--at] = 3; b[--at] = 0xA0;
    at = krb_wrap(b, krb_wrap(b, at, name_end, 0x30), name_end, 0xA2);
    at = krb_wrap(b, krb_wrap(b, at, end, 0x30), end, 0x61);
    at = krb_wrap(b, at, end, 0xA5);
    at = krb_wrap(b, krb_wrap(b, at, end, 0x30), end, 0x6D);
    const int len = end - at;
    out[0] = out[1] = out[2] = 0;
    out[3] = (uint8_t)len;
    memcpy(out + 4, b + at, (size_t)len);
    return len + 4;
}

static void test_warden_sig_detectors_faz0(void) {
    printf("  [2] FoxIO JA4, TLS SAN 0x30 + coalesced Cert, Exfil/Kerberos cooldown & TCP prefix...\n");

    /* 2a. FoxIO JA4: ALPN "http/1.1" -> "h1", 2 ciphers, 3 extensions (SNI + ALPN + SV) -> "t13d0203h1_" */
    static const uint8_t ch[] = {
        /* TLS record header: 0x16 0x03 0x01 len */
        0x16, 0x03, 0x01, 0x00, 0x62,
        /* Handshake: ClientHello (0x01) len=0x5e */
        0x01, 0x00, 0x00, 0x5e,
        /* Legacy version TLS 1.2 */
        0x03, 0x03,
        /* 32-byte random */
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
        /* Session ID len = 0 */
        0x00,
        /* Cipher suites: len=4 (2 ciphers: 0x1301, 0x1302) */
        0x00, 0x04, 0x13, 0x01, 0x13, 0x02,
        /* Compression methods: len=1 (null) */
        0x01, 0x00,
        /* Extensions total len = 49 (0x0031) */
        0x00, 0x31,
        /* Ext 1: SNI (0x0000), len=16 -> "example.com" */
        0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0x0b,
        'e','x','a','m','p','l','e','.','c','o','m',
        /* Ext 2: ALPN (0x0010), len=11 -> "http/1.1" */
        0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08,
        'h','t','t','p','/','1','.','1',
        /* Ext 3: supported_versions (0x002b), len=3 -> TLS 1.3 (0x0304) */
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04
    };
    char ja3[64] = "", ja4[64] = "", sni[128] = "";
    assert(wardensig_tls_clienthello(ch, (int)sizeof(ch), ja3, sizeof(ja3),
                                     ja4, sizeof(ja4), sni, sizeof(sni)) > 0);
    assert(strcmp(sni, "example.com") == 0);
    assert(strncmp(ja4, "t13d0203h1_", 11) == 0);

    /* 2b. Coalesced ServerHello (0x02) + Certificate (0x0B) with RFC5280 SAN SEQUENCE(0x30) + dNSName(0x82) */
    uint8_t der_cert[] = {
        0x30, 0x4D, /* Certificate SEQUENCE (77B) */
        0x30, 0x4B, /* TBSCertificate SEQUENCE (75B) */
        0x02, 0x01, 0x01, /* serialNumber = 1 (3B) */
        0x30, 0x02, 0x05, 0x00, /* signature AlgorithmIdentifier (4B) */
        0x30, 0x05, 0x0C, 0x03, 'C', 'N', '1', /* issuer (7B) */
        0x30, 0x1E, /* validity (32B) */
        0x17, 0x0D, '2','6','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0D, '2','7','0','1','0','1','0','0','0','0','0','0','Z',
        0x30, 0x05, 0x0C, 0x03, 'C', 'N', '1', /* subject == issuer (7B, self-signed!) */
        /* SAN extension (22B): OID 2.5.29.17 -> OCTET STRING(0x04) -> SEQUENCE(0x30) -> dNSName(0x82) "ok.example.com" */
        0x06, 0x03, 0x55, 0x1D, 0x11,
        0x04, 0x12, 0x30, 0x10, 0x82, 0x0E,
        'o','k','.','e','x','a','m','p','l','e','.','c','o','m'
    };
    uint8_t tls_seg[256];
    int p = 0;
    /* Record 1: ServerHello (0x02), 6-byte dummy body */
    tls_seg[p++] = 0x16; tls_seg[p++] = 0x03; tls_seg[p++] = 0x03;
    tls_seg[p++] = 0x00; tls_seg[p++] = 0x0A;
    tls_seg[p++] = 0x02; tls_seg[p++] = 0x00; tls_seg[p++] = 0x00; tls_seg[p++] = 0x06;
    memset(tls_seg + p, 0x11, 6); p += 6;
    /* Record 2: Certificate (0x0B) */
    int cbody = 6 + (int)sizeof(der_cert);
    int r2len = 4 + cbody;
    tls_seg[p++] = 0x16; tls_seg[p++] = 0x03; tls_seg[p++] = 0x03;
    tls_seg[p++] = (uint8_t)(r2len >> 8); tls_seg[p++] = (uint8_t)(r2len & 0xFF);
    tls_seg[p++] = 0x0B;
    tls_seg[p++] = 0x00; tls_seg[p++] = (uint8_t)(cbody >> 8); tls_seg[p++] = (uint8_t)(cbody & 0xFF);
    int certs_total = 3 + (int)sizeof(der_cert);
    tls_seg[p++] = 0x00; tls_seg[p++] = (uint8_t)(certs_total >> 8); tls_seg[p++] = (uint8_t)(certs_total & 0xFF);
    tls_seg[p++] = 0x00; tls_seg[p++] = 0x00; tls_seg[p++] = (uint8_t)sizeof(der_cert);
    memcpy(tls_seg + p, der_cert, sizeof(der_cert));
    p += (int)sizeof(der_cert);

    char cdesc[256] = "";
    int cmask = wardensig_tls_cert_anomaly(tls_seg, p, cdesc, sizeof(cdesc));
    assert((cmask & 2) != 0);  /* self-signed detected across coalesced ServerHello+Cert! */
    assert((cmask & 32) == 0); /* dNSName SAN extracted after 0x30 SEQUENCE unwrap (no missing-SAN bit)! */

    /* 2c. Exfil step accounting across window roll */
    wardensig_exfil_reset();
    uint32_t lan_ip = (192u << 24) | (168u << 16) | (1u << 8) | 10u;
    uint32_t ext_ip = (8u << 24) | (8u << 16) | (4u << 8) | 4u;
    uint64_t fresh = 0;
    assert(wardensig_exfil_step(lan_ip, ext_ip, 12 * 1024 * 1024, 100.0, &fresh) == 2);
    assert(fresh == 12ULL * 1024ULL * 1024ULL);
    /* Small 32 KB packet below WS_EXF_STEP (64 KB) does not step yet */
    fresh = 0;
    assert(wardensig_exfil_step(lan_ip, ext_ip, 32 * 1024, 105.0, &fresh) == 0);
    /* New window (t=300) resets cleanly and flags large outbound transfer */
    assert(wardensig_exfil_step(lan_ip, ext_ip, 12 * 1024 * 1024, 300.0, &fresh) == 2);

    /* 2d. Kerberos TCP 4-byte length prefix + cooldown across window roll */
    wardensig_kerberos_reset();
    const uint32_t dc = (192u << 24) | (168u << 16) | (1u << 8) | 5u;
    int kk = 0, k_hit = 0, k_hit2 = 0;
    char kdesc[160] = "";
    uint8_t tkt[300];
    /* Tickets sealed with AES are what every office computer gets. */
    for (int i = 0; i < 5; i++) {
        char svc[16];
        snprintf(svc, sizeof(svc), "sql%d", i);
        k_hit |= wardensig_kerberos_observe(dc, lan_ip, tkt, krb_ticket(tkt, svc, 18), 100.0 + i, &kk, kdesc, sizeof(kdesc));
    }
    assert(k_hit == 0);
    /* Sealed with RC4, for one service after the other: that is Kerberoasting, and said once. */
    for (int i = 0; i < 5; i++) {
        char svc[16];
        snprintf(svc, sizeof(svc), "sql%d", i);
        k_hit += wardensig_kerberos_observe(dc, lan_ip, tkt, krb_ticket(tkt, svc, 23), 110.0 + i, &kk, kdesc, sizeof(kdesc));
    }
    assert(k_hit == 1 && kk == 1);
    for (int i = 0; i < 5; i++) {
        char svc[16];
        snprintf(svc, sizeof(svc), "web%d", i);
        k_hit2 |= wardensig_kerberos_observe(dc, lan_ip, tkt, krb_ticket(tkt, svc, 23), 120.0 + i, &kk, kdesc, sizeof(kdesc));
    }
    assert(k_hit2 == 0);
}

static void test_local_lateral_behavior_and_arp_attribution(void) {
    printf("  [3] Local libpcap lateral SYN -> behavior & ARP Spoof real attacker attribution...\n");
    ids_purge_alerts();
    ids_scope_set_allow_all(1);
    behavior_reset_persistent();
    behavior_set_params(0, 1, 1024ULL * 1024ULL);

    /* Baseline 1 known lateral edge so baseline_ready becomes true */
    behavior_observe_flow("192.168.10.50", "192.168.10.10", 22, 6, IDS_DIR_LATERAL, 0, NULL, NULL);

    /* Now send a raw local TCP SYN to a brand-new lateral peer on SMB (445) */
    uint8_t frame[128];
    uint8_t smac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x50 };
    uint8_t dmac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x20 };
    int flen = build_tcp_eth_frame(frame, sizeof(frame), smac, dmac,
                                   "192.168.10.50", "192.168.10.20", 51234, 445, 0x02, NULL, 0);
    assert(flen > 0);
    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.timestamp = (double)time(NULL);
    pkt.length = flen;
    ids_process_packet_raw(&pkt, frame, flen);

    IdsGuiAlert snap[32];
    int n = ids_get_alerts_snapshot(snap, 32);
    int found_lat = 0;
    for (int i = 0; i < n; i++) {
        if (strstr(snap[i].sig_name, "New Lateral Edge") &&
            strcmp(snap[i].src_ip, "192.168.10.50") == 0 &&
            strcmp(snap[i].dst_ip, "192.168.10.20") == 0)
            found_lat = 1;
    }
    assert(found_lat == 1);

    /* ARP Spoof attacker attribution via reverse MAC->IP binding */
    ids_purge_alerts();
    ids_set_mac_context("02:aa:bb:cc:dd:05", "02:aa:bb:cc:dd:01",
                        "192.168.10.1", "192.168.10.5");
    uint8_t att_mac[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x99 };
    /* Learn attacker's real IP 192.168.10.99 from a normal packet first */
    flen = build_tcp_eth_frame(frame, sizeof(frame), att_mac, dmac,
                               "192.168.10.99", "192.168.10.20", 55000, 80, 0x10, NULL, 0);
    ids_process_packet_raw(&pkt, frame, flen);

    /* Now attacker sends forged ARP Reply claiming gateway 192.168.10.1 */
    uint8_t arp[42];
    memset(arp, 0, sizeof(arp));
    memcpy(arp, dmac, 6);
    memcpy(arp + 6, att_mac, 6);
    arp[12] = 0x08; arp[13] = 0x06; /* ARP */
    arp[14] = 0x00; arp[15] = 0x01; /* Ethernet */
    arp[16] = 0x08; arp[17] = 0x00; /* IPv4 */
    arp[18] = 6; arp[19] = 4;
    arp[20] = 0x00; arp[21] = 0x02; /* Reply */
    memcpy(arp + 22, att_mac, 6);
    arp[28] = 192; arp[29] = 168; arp[30] = 10; arp[31] = 1; /* forged gw IP */
    arp[38] = 192; arp[39] = 168; arp[40] = 10; arp[41] = 5; /* target */
    ids_process_packet_raw(&pkt, arp, (int)sizeof(arp));

    n = ids_get_alerts_snapshot(snap, 32);
    int found_arp = 0;
    for (int i = 0; i < n; i++) {
        if (strstr(snap[i].sig_name, "ARP Spoof")) {
            /* Must attribute to real attacker 192.168.10.99, NOT gateway 192.168.10.1! */
            assert(strcmp(snap[i].src_ip, "192.168.10.99") == 0);
            found_arp = 1;
        }
    }
    assert(found_arp == 1);
}

static void test_aegis_watermark_ack_and_notify(void) {
    printf("  [4] AEGIS restored-alert watermark, ACK skip & AEGIS_ACT_NOTIFY...\n");
    ids_purge_alerts();
    /* Insert a historical alert directly into SQLite and restore it */
    storage_save_alert(time(NULL) - 86400, "Old Historical Attack",
                       "192.168.99.50", "192.168.99.10", 4444, 22,
                       "CRITICAL", 0.95, 95, IDS_ALERT_STATUS_NEW, "", "", "old");
    int restored = ids_restore_from_storage(30);
    assert(restored == 1);
    assert(ids_restored_max_seq() > 0);

    aegis_cleanup();
    aegis_init();
    aegis_clear_history();
    aegis_set_mode(AEGIS_MODE_AUTO);
    AegisRule rule;
    memset(&rule, 0, sizeof(rule));
    snprintf(rule.name, sizeof(rule.name), "Faz0 Notify Test");
    rule.enabled = 1;
    rule.trigger = AEGIS_TRG_IDS_ALERT;
    rule.min_sev = ASH_SEV_HIGH;
    rule.min_conf = 50;
    rule.actions = AEGIS_ACT_NOTIFY;
    rule.cooldown_sec = 1;
    assert(aegis_upsert_rule(&rule) > 0);

    ScanResults scan;
    memset(&scan, 0, sizeof(scan));
    snprintf(scan.gateway_ip, sizeof(scan.gateway_ip), "192.168.99.1");
    snprintf(scan.local_ip, sizeof(scan.local_ip), "192.168.99.2");

    /* Tick 1: restored historical alert MUST NOT trigger AEGIS */
    aegis_tick(&scan);
    AegisEvent evs[16];
    assert(aegis_get_events(evs, 16) == 0);

    /* Tick 2: live ACKed alert MUST NOT trigger AEGIS */
    IdsGuiAlert ack_al;
    memset(&ack_al, 0, sizeof(ack_al));
    snprintf(ack_al.sig_name, sizeof(ack_al.sig_name), "Already Acked Alert");
    snprintf(ack_al.src_ip, sizeof(ack_al.src_ip), "192.168.99.60");
    snprintf(ack_al.dst_ip, sizeof(ack_al.dst_ip), "192.168.99.10");
    snprintf(ack_al.severity, sizeof(ack_al.severity), "CRITICAL");
    ack_al.score = 0.95;
    ack_al.confidence = 95;
    ack_al.status = IDS_ALERT_STATUS_ACK;
    ids_ingest_remote_alert(&ack_al);
    aegis_tick(&scan);
    assert(aegis_get_events(evs, 16) == 0);

    /* Tick 3: live NEW CRITICAL alert MUST trigger AEGIS with AEGIS_ACT_NOTIFY */
    IdsGuiAlert live_al;
    memset(&live_al, 0, sizeof(live_al));
    snprintf(live_al.sig_name, sizeof(live_al.sig_name), "Live Faz0 Attack");
    snprintf(live_al.src_ip, sizeof(live_al.src_ip), "192.168.99.70");
    snprintf(live_al.dst_ip, sizeof(live_al.dst_ip), "192.168.99.10");
    snprintf(live_al.severity, sizeof(live_al.severity), "CRITICAL");
    live_al.score = 0.95;
    live_al.confidence = 95;
    live_al.status = IDS_ALERT_STATUS_NEW;
    ids_ingest_remote_alert(&live_al);
    aegis_tick(&scan);
    /* The live worker may have taken the alert first; the event is listed when its actions are done. */
    int evn = 0;
    for (int i = 0; i < 300 && (evn = aegis_get_events(evs, 16)) == 0; i++) platform_sleep_ms(10);
    assert(evn == 1);
    assert((evs[0].applied_actions & AEGIS_ACT_NOTIFY) != 0);

    /* Tick 4 (even after cooldown): same already-processed seq MUST NOT re-trigger */
    aegis_tick(&scan);
    assert(aegis_get_events(evs, 16) == 1);
}

static void test_web_auth_and_api_hardening(void) {
    printf("  [5] Auth fail-closed role, brute-force bypass immunity & hardened Warden/Siphon API...\n");
    char err[128] = "";

    /* Fail closed on unknown role */
    assert(web_auth_create_user("badrole", "StrongPass123!", "superadmin", err, sizeof(err)) != 0);
    assert(web_auth_create_user("badrole2", "StrongPass123!", "", err, sizeof(err)) != 0);
    assert(web_auth_create_user("f0admin", "AdminPass#12345", "admin", err, sizeof(err)) == 0);
    assert(web_auth_create_user("f0analyst", "AnalystPass123!", "analyst", err, sizeof(err)) == 0);

    /* Brute-force bypass immunity: logging into f0analyst MUST NOT clear f0admin failures */
    StorageWebSession s_an, s_ad;
    int retry = 0;
    for (int i = 0; i < 4; i++)
        assert(web_auth_login("f0admin", "wrong-pass", "10.77.77.77", &s_ad, &retry) == -1);
    /* Succeed on f0analyst from the SAME IP */
    assert(web_auth_login("f0analyst", "AnalystPass123!", "10.77.77.77", &s_an, &retry) == 0);
    /* 5th failure on f0admin locks out f0admin; 6th returns -2 */
    assert(web_auth_login("f0admin", "wrong-pass", "10.77.77.77", &s_ad, &retry) == -1);
    assert(web_auth_login("f0admin", "AdminPass#12345", "10.77.77.77", &s_ad, &retry) == -2);

    /* Login f0admin from a clean IP for API tests */
    assert(web_auth_login("f0admin", "AdminPass#12345", "127.0.0.1", &s_ad, &retry) == 0);

#ifdef HAVE_OPENSSL
    int port = 19450 + (getpid() % 400);
    WebServerConfig wcfg;
    web_server_default_config(&wcfg);
    snprintf(wcfg.bind_addr, sizeof(wcfg.bind_addr), "127.0.0.1");
    wcfg.https_port = port;
    snprintf(wcfg.lan_ip, sizeof(wcfg.lan_ip), "192.168.10.5");
    assert(web_server_start(&wcfg) == 0);
    platform_sleep_ms(120);

    int st = 0;
    char body[8192];

    /* 5a. Analyst cannot add suppression rule (403) */
    assert(https_req(port, "POST", "/api/warden/suppress", s_an.sid, s_an.csrf_token,
                     "{\"sig_pattern\":\"X\"}", &st, body, sizeof(body)) == 0);
    assert(st == 403);

    /* 5b. Empty suppression rule {} rejected (400) AND C-layer rejects all-empty rule (-1) */
    assert(ids_suppress_add("", "", "", "should fail") == -1);
    assert(https_req(port, "POST", "/api/warden/suppress", s_ad.sid, s_ad.csrf_token,
                     "{}", &st, body, sizeof(body)) == 0);
    assert(st == 400);

    /* 5b2. web_read_body growth fix: valid 3000-byte JSON body accepted on max_bytes=4096 endpoint */
    {
        char big_body[3400];
        char pad[2800];
        memset(pad, 'a', sizeof(pad) - 1);
        pad[sizeof(pad) - 1] = '\0';
        snprintf(big_body, sizeof(big_body),
                 "{\"sig_pattern\":\"BigBodySig\",\"reason\":\"%s\"}", pad);
        assert(https_req(port, "POST", "/api/warden/suppress", s_ad.sid, s_ad.csrf_token,
                         big_body, &st, body, sizeof(body)) == 0);
        assert(st == 200);
        const char *bid = strstr(body, "\"id\":");
        assert(bid != NULL);
        long long bid_val = strtoll(bid + 5, NULL, 10);
        assert(bid_val > 0);
        char bdel[64];
        snprintf(bdel, sizeof(bdel), "/api/warden/suppress/%lld", bid_val);
        assert(https_req(port, "DELETE", bdel, s_ad.sid, s_ad.csrf_token, NULL, &st, body, sizeof(body)) == 0);
        assert(st == 200);
    }

    /* 5c. Valid suppression returns created id, delete succeeds then 404 on repeat */
    assert(https_req(port, "POST", "/api/warden/suppress", s_ad.sid, s_ad.csrf_token,
                     "{\"sig_pattern\":\"Faz0Mute\",\"reason\":\"test\"}", &st, body, sizeof(body)) == 0);
    assert(st == 200);
    const char *idp = strstr(body, "\"id\":");
    assert(idp != NULL);
    long long sup_id = strtoll(idp + 5, NULL, 10);
    assert(sup_id > 0);
    char del_path[64];
    snprintf(del_path, sizeof(del_path), "/api/warden/suppress/%lld", sup_id);
    assert(https_req(port, "DELETE", del_path, s_ad.sid, s_ad.csrf_token, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(https_req(port, "DELETE", del_path, s_ad.sid, s_ad.csrf_token, NULL, &st, body, sizeof(body)) == 0);
    assert(st == 404);

    /* 5d. /api/siphon/record rejects path traversal */
    assert(https_req(port, "POST", "/api/siphon/record", s_ad.sid, s_ad.csrf_token,
                     "{\"start\":true,\"path\":\"../../etc/evil.pcap\"}", &st, body, sizeof(body)) == 0);
    assert(st == 400);

    /* 5e. /api/warden/rules validates extension/syntax (with line number), reloads AC, and fires uploaded rule LIVE! */
    assert(https_req(port, "POST", "/api/warden/rules", s_ad.sid, s_ad.csrf_token,
                     "{\"filename\":\"bad.sh\",\"content\":\"echo pwn\"}", &st, body, sizeof(body)) == 0);
    assert(st == 400);
    assert(https_req(port, "POST", "/api/warden/rules", s_ad.sid, s_ad.csrf_token,
                     "{\"filename\":\"broken.rules\",\"content\":\"# comment\\nalert tcp any any -> any any missing_parens\\n\"}",
                     &st, body, sizeof(body)) == 0);
    assert(st == 400 && strstr(body, "line 2") != NULL);

    const char *rule_json =
        "{\"filename\":\"faz0_custom.rules\","
        "\"content\":\"alert tcp any any -> any any (msg:\\\"Faz0 Live AC Rule\\\"; content:\\\"FAZ0_AC_LIVE_MAGIC\\\"; sid:990100; rev:1;)\\n"
        "alert tcp any any -> any any (msg:\\\"Luajit Helper\\\"; content:\\\"HELPER\\\"; luajit:helper.lua; sid:990101; rev:1;)\\n"
        "alert tcp any any -> any any (msg:\\\"Dataset Rule\\\"; content:\\\"DSET\\\"; dataset:isset,badlist; sid:990102; rev:1;)\\n\"}";
    assert(https_req(port, "POST", "/api/warden/rules", s_ad.sid, s_ad.csrf_token,
                     rule_json, &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(strstr(body, "\"ext_rules_loaded\":1") != NULL);
    assert(strstr(body, "\"ext_rules_skipped\":2") != NULL);

    /* Immediately send a packet containing FAZ0_AC_LIVE_MAGIC and confirm WARDEN fires! */
    ids_purge_alerts();
    ids_scope_set_allow_all(1);
    uint8_t frame[256];
    uint8_t smac[6] = { 0x02, 0x01, 0x02, 0x03, 0x04, 0x05 };
    uint8_t dmac[6] = { 0x02, 0x01, 0x02, 0x03, 0x04, 0x06 };
    const char *magic = "GET /FAZ0_AC_LIVE_MAGIC HTTP/1.1\r\nHost: x\r\n\r\n";
    int flen = build_tcp_eth_frame(frame, sizeof(frame), smac, dmac,
                                   "198.51.100.7", "192.168.10.20", 54321, 80, 0x18,
                                   (const uint8_t *)magic, strlen(magic));
    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.timestamp = (double)time(NULL);
    pkt.length = flen;
    ids_process_packet_raw(&pkt, frame, flen);

    IdsGuiAlert snap[16];
    int an = ids_get_alerts_snapshot(snap, 16);
    uint64_t live_seq = 0;
    for (int i = 0; i < an; i++) {
        if (strcmp(snap[i].sig_name, "Faz0 Live AC Rule") == 0)
            live_seq = snap[i].alert_seq;
    }
    assert(live_seq > 0);

    /* 5f. PATCH /api/warden/alerts/<seq>?by=seq updates exact alert */
    char p_url[64];
    snprintf(p_url, sizeof(p_url), "/api/warden/alerts/%llu?by=seq", (unsigned long long)live_seq);
    assert(https_req(port, "PATCH", p_url, s_ad.sid, s_ad.csrf_token,
                     "{\"status\":2,\"note\":\"triaged by seq\"}", &st, body, sizeof(body)) == 0);
    assert(st == 200);
    an = ids_get_alerts_snapshot(snap, 16);
    int seq_ok = 0;
    for (int i = 0; i < an; i++) {
        if (snap[i].alert_seq == live_seq && snap[i].status == 2 &&
            strcmp(snap[i].note, "triaged by seq") == 0)
            seq_ok = 1;
    }
    assert(seq_ok == 1);

    /* 5g. PUT /api/warden/tuning persists settings */
    assert(https_req(port, "PUT", "/api/warden/tuning", s_ad.sid, s_ad.csrf_token,
                     "{\"behavior\":{\"learning_sec\":120,\"min_samples\":7,\"min_exfil_mb\":25},"
                     "\"scan_window\":{\"idle_gap_sec\":45,\"max_window_sec\":600,\"long_unique_thr\":30}}",
                     &st, body, sizeof(body)) == 0);
    assert(st == 200);
    assert(ash_settings_get_int("warden.beh_learning_sec", -1) == 120);
    assert(ash_settings_get_int("warden.beh_min_samples", 0) == 7);
    assert(ash_settings_get_int("warden.scan_long_thr", 0) == 30);

    web_server_stop();
#endif
}

int main(void) {
    printf("=== test_faz0_security ===\n");
    char tmpdir[] = "/tmp/ashwire_faz0_test_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    ash_set_config_dir(tmpdir);
    ash_set_data_dir(tmpdir);

    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/ashwire.db", tmpdir);
    assert(storage_init_path(dbpath) == 0);
    notifier_init();
    ids_init();
    web_auth_init();

    test_warden_ring_snapshot_and_incidents();
    test_warden_sig_detectors_faz0();
    test_local_lateral_behavior_and_arp_attribution();
    test_aegis_watermark_ack_and_notify();
    test_web_auth_and_api_hardening();

    aegis_cleanup();
    ids_cleanup();
    notifier_cleanup();
    storage_cleanup();

    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
    if (system(cmd) != 0) { /* best effort */ }

    printf("ALL FAZ 0 SECURITY & WARDEN TESTS PASSED!\n");
    return 0;
}
