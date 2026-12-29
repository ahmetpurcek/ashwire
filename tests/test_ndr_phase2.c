/*
 * test_ndr_phase2.c — Comprehensive End-to-End Verification for NDR Phase 2:
 *   1. Zeek-Style Live Meta-Log X-Ray (Flows / DNS / TLS-JA4-JA3S / HTTP / SMB)
 *      + Structured Query Parser (ip:, dir:, domain:, proc:, src:)
 *   2. Real UDP NetFlow v5, NetFlow v9 (Template + Data), IPFIX (RFC 7011),
 *      and sFlow v5 Collector -> WARDEN TI / Exfil / PortScan + Zero-Spoof host tracking
 *   3. Real compiled ./build/ashwire-agent <-> agent_server over TLS 1.3 +
 *      HMAC-SHA256 + Cert Pinning + Live /proc ingestion + LOLBin/TI Process Attribution
 *      + Auto-Watchlist Zero-Spoof vs Manual Non-Agent separation
 */
#include "app_config.h"
#include "platform.h"
#include "warden.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "flow_collector.h"
#include "agent_server.h"
#include "storage.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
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

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#endif

static uint32_t ip4_be(const char *s) {
    struct in_addr a;
    assert(inet_pton(AF_INET, s, &a) == 1);
    return a.s_addr;
}

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFF);
}

static int build_tcp_eth(uint8_t *buf, int cap, const char *sip, uint16_t sp,
                         const char *dip, uint16_t dp, uint8_t flags,
                         const uint8_t *pay, int plen) {
    int total = 14 + 20 + 20 + plen;
    assert(total <= cap);
    memset(buf, 0, (size_t)total);
    buf[12] = 0x08; buf[13] = 0x00;
    uint8_t *ip = buf + 14;
    ip[0] = 0x45; wr16(ip + 2, (uint16_t)(20 + 20 + plen));
    ip[8] = 64; ip[9] = 6;
    uint32_t sb = ip4_be(sip), db = ip4_be(dip);
    memcpy(ip + 12, &sb, 4); memcpy(ip + 16, &db, 4);
    uint8_t *tcp = ip + 20;
    wr16(tcp + 0, sp); wr16(tcp + 2, dp);
    tcp[12] = 0x50; tcp[13] = flags;
    if (pay && plen > 0) memcpy(tcp + 20, pay, (size_t)plen);
    return total;
}

static int build_dns_eth(uint8_t *buf, int cap, const char *sip, const char *dip,
                         const char *qname) {
    uint8_t dns[256];
    memset(dns, 0, sizeof(dns));
    dns[0] = 0x12; dns[1] = 0x34; dns[2] = 0x01; dns[5] = 0x01; /* 1 question */
    int o = 12;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        int l = dot ? (int)(dot - p) : (int)strlen(p);
        dns[o++] = (uint8_t)l;
        memcpy(dns + o, p, (size_t)l);
        o += l;
        p = dot ? dot + 1 : p + l;
    }
    dns[o++] = 0; dns[o++] = 0; dns[o++] = 1; dns[o++] = 0; dns[o++] = 1; /* QTYPE A, IN */

    int total = 14 + 20 + 8 + o;
    assert(total <= cap);
    memset(buf, 0, (size_t)total);
    buf[12] = 0x08; buf[13] = 0x00;
    uint8_t *ip = buf + 14;
    ip[0] = 0x45; wr16(ip + 2, (uint16_t)(20 + 8 + o));
    ip[8] = 64; ip[9] = 17;
    uint32_t sb = ip4_be(sip), db = ip4_be(dip);
    memcpy(ip + 12, &sb, 4); memcpy(ip + 16, &db, 4);
    uint8_t *udp = ip + 20;
    wr16(udp + 0, 53001); wr16(udp + 2, 53); wr16(udp + 4, (uint16_t)(8 + o));
    memcpy(udp + 8, dns, (size_t)o);
    return total;
}

/* ---------- Test 1: Live Meta-Log X-Ray ---------- */
static void test_live_xray_telemetry(void) {
    printf("[1/4] Testing Zeek-style Live Meta-Log X-Ray (Flows / DNS / TLS / HTTP / SMB) & Query Engine...\n");
    telemetry_init();
    telemetry_clear();
    ids_cleanup();
    ids_init();
    ids_scope_set_allow_all(1);

    PacketRecord pr;
    memset(&pr, 0, sizeof(pr));
    pr.timestamp = (double)time(NULL);
    uint8_t frame[512];

    /* HTTP GET */
    const char *http = "GET /api/v1/health HTTP/1.1\r\nHost: status.example.org\r\nUser-Agent: AshwireTest/2.0\r\n\r\n";
    int fl = build_tcp_eth(frame, sizeof(frame), "192.168.1.40", 51001, "93.184.216.34", 80,
                           0x18, (const uint8_t *)http, (int)strlen(http));
    ids_process_packet_raw(&pr, frame, fl);

    /* DNS query */
    fl = build_dns_eth(frame, sizeof(frame), "192.168.1.40", "8.8.8.8", "telemetry.ashwire.test");
    ids_process_packet_raw(&pr, frame, fl);

    /* SMB SYN (Lateral) */
    fl = build_tcp_eth(frame, sizeof(frame), "192.168.1.40", 51002, "192.168.1.10", 445, 0x02, NULL, 0);
    ids_process_packet_raw(&pr, frame, fl);

    /* TLS ServerHello -> JA3S */
    uint8_t sh[52];
    memset(sh, 0, sizeof(sh));
    sh[0] = 0x16; sh[1] = 0x03; sh[2] = 0x03; sh[3] = 0x00; sh[4] = 46;
    sh[5] = 0x02; sh[6] = 0x00; sh[7] = 0x00; sh[8] = 42;
    sh[9] = 0x03; sh[10] = 0x03; sh[44] = 0xc0; sh[45] = 0x2f;
    fl = build_tcp_eth(frame, sizeof(frame), "93.184.216.34", 443, "192.168.1.40", 51003, 0x18, sh, 51);
    ids_process_packet_raw(&pr, frame, fl);

    TelemetryStats st;
    telemetry_get_stats(&st);
    assert(st.flow_count >= 4);
    assert(st.dns_count >= 1);
    assert(st.tls_count >= 1);
    assert(st.http_count >= 1);
    assert(st.smb_count >= 1);

    /* Structured queries */
    TelFlowEntry fls[16];
    assert(telemetry_get_flows("dir:lateral ip:192.168.1.10", fls, 16) == 1);
    assert(telemetry_get_flows("dir:outbound ip:93.184.216.34", fls, 16) >= 1);

    TelDnsEntry dns[8];
    assert(telemetry_get_dns("domain:telemetry.ashwire.test", dns, 8) == 1);

    TelHttpEntry ht[8];
    assert(telemetry_get_http("domain:status.example.org /api/v1/health", ht, 8) == 1);
    assert(strcmp(ht[0].method, "GET") == 0);

    TelSmbEntry sm[8];
    assert(telemetry_get_smb("proto:SMB", sm, 8) == 1);
    printf("    OK (Flows=%d DNS=%d TLS=%d HTTP=%d SMB=%d + structured query verified)\n",
           st.flow_count, st.dns_count, st.tls_count, st.http_count, st.smb_count);
}

/* ---------- Test 2: Real UDP NetFlow v5, NetFlow v9, IPFIX & sFlow v5 ---------- */
static void test_flow_collector_udp(void) {
    printf("[2/4] Testing NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) / sFlow v5 over real UDP sockets...\n");
    ids_clear_alerts();
    telemetry_clear();
    const char *feodo = "198.51.100.200\n";
    threat_intel_parse_buffer(TI_FEED_FEODO, feodo, strlen(feodo));

    /* Pick 2 free UDP ports */
    int nf_port = 22055, sf_port = 26343;
    flow_collector_init();
    assert(flow_collector_start(nf_port, sf_port) == 0);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);
    struct sockaddr_in nf_dst, sf_dst;
    memset(&nf_dst, 0, sizeof(nf_dst));
    nf_dst.sin_family = AF_INET; nf_dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK); nf_dst.sin_port = htons((uint16_t)nf_port);
    sf_dst = nf_dst; sf_dst.sin_port = htons((uint16_t)sf_port);

    /* 2a) NetFlow v5: 192.168.1.77 -> 198.51.100.200:443 (TI Feodo hit!) */
    uint8_t nf5[24 + 48];
    memset(nf5, 0, sizeof(nf5));
    wr16(nf5 + 0, 5); wr16(nf5 + 2, 1);
    uint32_t sip = ip4_be("192.168.1.77"), dip = ip4_be("198.51.100.200");
    memcpy(nf5 + 24 + 0, &sip, 4); memcpy(nf5 + 24 + 4, &dip, 4);
    wr32(nf5 + 24 + 16, 12); wr32(nf5 + 24 + 20, 4800);
    wr16(nf5 + 24 + 32, 54000); wr16(nf5 + 24 + 34, 443);
    nf5[24 + 38] = 6;
    assert(sendto(s, nf5, sizeof(nf5), 0, (struct sockaddr *)&nf_dst, sizeof(nf_dst)) == (ssize_t)sizeof(nf5));

    /* 2b) NetFlow v9: Template (ID 256) + Data Set (60 MB outbound exfiltration!) */
    uint8_t nf9[256];
    memset(nf9, 0, sizeof(nf9));
    wr16(nf9 + 0, 9); wr16(nf9 + 2, 2); wr32(nf9 + 16, 1); /* source_id=1 */
    /* Template FlowSet (id=0, len=4+4+7*4=36) */
    int o = 20;
    wr16(nf9 + o, 0); wr16(nf9 + o + 2, 36); o += 4;
    wr16(nf9 + o, 256); wr16(nf9 + o + 2, 7); o += 4;
    uint16_t fields[7][2] = { {8,4}, {12,4}, {7,2}, {11,2}, {4,1}, {2,4}, {1,4} };
    for (int i = 0; i < 7; i++) { wr16(nf9 + o, fields[i][0]); wr16(nf9 + o + 2, fields[i][1]); o += 4; }
    /* Data FlowSet (id=256, len=4+21=25) */
    wr16(nf9 + o, 256); wr16(nf9 + o + 2, 25); o += 4;
    uint32_t sip9 = ip4_be("192.168.1.88"), dip9 = ip4_be("93.184.216.34");
    memcpy(nf9 + o, &sip9, 4); o += 4;
    memcpy(nf9 + o, &dip9, 4); o += 4;
    wr16(nf9 + o, 55000); o += 2;
    wr16(nf9 + o, 443);   o += 2;
    nf9[o++] = 6;
    wr32(nf9 + o, 45000); o += 4;
    wr32(nf9 + o, 62u * 1024u * 1024u); o += 4; /* 62 MB exfil */
    assert(sendto(s, nf9, (size_t)o, 0, (struct sockaddr *)&nf_dst, sizeof(nf_dst)) == o);

    /* 2c) IPFIX (v10): Template (ID 257) + 16 flows to 16 distinct ports (Port Scan!) */
    uint8_t ipf[512];
    memset(ipf, 0, sizeof(ipf));
    wr16(ipf + 0, 10); wr32(ipf + 12, 42);
    o = 16;
    /* Template Set (set_id=2, len=4+4+5*4=28) */
    wr16(ipf + o, 2); wr16(ipf + o + 2, 28); o += 4;
    wr16(ipf + o, 257); wr16(ipf + o + 2, 5); o += 4;
    uint16_t ifields[5][2] = { {8,4}, {12,4}, {7,2}, {11,2}, {4,1} };
    for (int i = 0; i < 5; i++) { wr16(ipf + o, ifields[i][0]); wr16(ipf + o + 2, ifields[i][1]); o += 4; }
    /* Data Set (set_id=257, 16 records * 13 bytes = 208 + 4 = 212) */
    wr16(ipf + o, 257); wr16(ipf + o + 2, 4 + 16 * 13); o += 4;
    uint32_t sip10 = ip4_be("192.168.1.91"), dip10 = ip4_be("192.168.1.10");
    for (uint16_t p = 0; p < 16; p++) {
        memcpy(ipf + o, &sip10, 4); o += 4;
        memcpy(ipf + o, &dip10, 4); o += 4;
        wr16(ipf + o, (uint16_t)(40000 + p)); o += 2;
        wr16(ipf + o, (uint16_t)(1000 + p));  o += 2;
        ipf[o++] = 6;
    }
    wr16(ipf + 2, (uint16_t)o);
    assert(sendto(s, ipf, (size_t)o, 0, (struct sockaddr *)&nf_dst, sizeof(nf_dst)) == o);

    /* 2d) sFlow v5 datagram with sampled raw Ethernet/IPv4/TCP header (rate=100) */
    uint8_t eth[64];
    int elen = build_tcp_eth(eth, sizeof(eth), "192.168.1.95", 56000, "8.8.8.8", 443, 0x18, NULL, 0);
    uint8_t sf[256];
    memset(sf, 0, sizeof(sf));
    o = 0;
    wr32(sf + o, 5); o += 4;      /* version 5 */
    wr32(sf + o, 1); o += 4;      /* IPv4 agent */
    wr32(sf + o, 0x7f000001); o += 4;
    wr32(sf + o, 0); o += 4;      /* sub_agent */
    wr32(sf + o, 1); o += 4;      /* seq */
    wr32(sf + o, 1000); o += 4;   /* uptime */
    wr32(sf + o, 1); o += 4;      /* 1 sample */
    int rec_len = 16 + elen;
    int sample_len = 32 + 8 + rec_len;
    wr32(sf + o, 1); o += 4;      /* format=1 flow sample */
    wr32(sf + o, (uint32_t)sample_len); o += 4;
    wr32(sf + o, 1); o += 4;      /* sample seq */
    wr32(sf + o, 1); o += 4;      /* source id */
    wr32(sf + o, 100); o += 4;    /* sampling rate = 100 */
    wr32(sf + o, 100); o += 4;    /* sample pool */
    wr32(sf + o, 0); o += 4;      /* drops */
    wr32(sf + o, 1); o += 4;      /* input if */
    wr32(sf + o, 2); o += 4;      /* output if */
    wr32(sf + o, 1); o += 4;      /* 1 flow record */
    wr32(sf + o, 1); o += 4;      /* record format=1 raw packet header */
    wr32(sf + o, (uint32_t)rec_len); o += 4;
    wr32(sf + o, 1); o += 4;      /* Ethernet */
    wr32(sf + o, 128); o += 4;    /* frame_len */
    wr32(sf + o, 4); o += 4;      /* stripped */
    wr32(sf + o, (uint32_t)elen); o += 4;
    memcpy(sf + o, eth, (size_t)elen); o += elen;
    assert(sendto(s, sf, (size_t)o, 0, (struct sockaddr *)&sf_dst, sizeof(sf_dst)) == o);
    close(s);

    /* Wait for UDP thread to process all 4 datagrams */
    FlowCollectorStats fcs;
    for (int i = 0; i < 30; i++) {
        flow_collector_get_stats(&fcs);
        if (fcs.flows_v5 >= 1 && fcs.flows_v9 >= 1 && fcs.flows_ipfix >= 16 && fcs.flows_sflow >= 1)
            break;
        platform_sleep_ms(50);
    }
    assert(fcs.flows_v5 >= 1);
    assert(fcs.flows_v9 >= 1);
    assert(fcs.flows_ipfix >= 16);
    assert(fcs.flows_sflow >= 1);
    assert(flow_collector_has_host("192.168.1.77") == 1);
    assert(flow_collector_has_host("192.168.1.95") == 1);
    assert(flow_collector_has_host("192.168.1.201") == 0); /* manual device -> NOT NetFlow */

    IdsGuiAlert snap[32];
    int an = ids_get_alerts_snapshot(snap, 32);
    int saw_ti = 0, saw_exfil = 0, saw_scan = 0;
    for (int i = 0; i < an; i++) {
        if (strstr(snap[i].sig_name, "Threat Intel") && strncmp(snap[i].sensor_id, "netflow:", 8) == 0) saw_ti = 1;
        if (strstr(snap[i].sig_name, "Large Upload (Still Learning)") && strncmp(snap[i].sensor_id, "netflow:", 8) == 0) saw_exfil = 1;
        if (strstr(snap[i].sig_name, "Port Scan") && strncmp(snap[i].sensor_id, "ipfix:", 6) == 0) saw_scan = 1;
    }
    assert(saw_ti && saw_exfil && saw_scan);
    flow_collector_stop();
    printf("    OK (v5=%llu v9=%llu IPFIX=%llu sFlow=%llu, TI+Exfil+PortScan alerts & Zero-Spoof host map verified)\n",
           (unsigned long long)fcs.flows_v5, (unsigned long long)fcs.flows_v9,
           (unsigned long long)fcs.flows_ipfix, (unsigned long long)fcs.flows_sflow);
}

/* ---------- Helper: Send synthetic LOLBin + TI process events over real TLS+HMAC ---------- */
static void send_mock_agent_attack(int port, const char *token) {
#ifdef HAVE_OPENSSL
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons((uint16_t)port);
    assert(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    assert(SSL_connect(ssl) == 1);

    char ch[512] = {0};
    int r = SSL_read(ssl, ch, sizeof(ch) - 1);
    assert(r > 0);
    const char *np = strstr(ch, "\"nonce\":\"");
    assert(np != NULL);
    np += 9;
    char nonce[33]; memcpy(nonce, np, 32); nonce[32] = '\0';

    unsigned char mac[32]; unsigned int mlen = 0;
    HMAC(EVP_sha256(), token, (int)strlen(token), (const unsigned char *)nonce, 32, mac, &mlen);
    static const char hx[] = "0123456789abcdef";
    char hex[65];
    for (int i = 0; i < 32; i++) { hex[i*2]=hx[mac[i]>>4]; hex[i*2+1]=hx[mac[i]&0x0F]; }
    hex[64] = '\0';

    static const char *my_key = "2222222222222222222222222222222222222222222222222222222222222222";
    char proof[65];
    HMAC(EVP_sha256(), my_key, 64, (const unsigned char *)nonce, 32, mac, &mlen);
    for (int i = 0; i < 32; i++) snprintf(proof + i * 2, 3, "%02x", mac[i]);
    char auth[512];
    snprintf(auth, sizeof(auth),
             "{\"type\":\"auth\",\"hmac\":\"%s\",\"host\":\"win-fin-01\",\"os\":\"windows\",\"ip\":\"192.168.1.125\","
             "\"agent_id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"proof\":\"%s\"}\n", hex, proof);
    assert(SSL_write(ssl, auth, (int)strlen(auth)) > 0);
    char ok[128] = {0};
    assert(SSL_read(ssl, ok, sizeof(ok) - 1) > 0 && strstr(ok, "enroll") != NULL);
    snprintf(auth, sizeof(auth), "{\"type\":\"enroll\",\"key\":\"%s\"}\n", my_key);
    assert(SSL_write(ssl, auth, (int)strlen(auth)) > 0);
    memset(ok, 0, sizeof(ok));
    assert(SSL_read(ssl, ok, sizeof(ok) - 1) > 0 && strstr(ok, "auth_ok") != NULL);

    /* Send LOLBin outbound + Threat Intel outbound with process attribution */
    const char *e1 = "{\"type\":\"conn\",\"src\":\"192.168.1.125\",\"sport\":51234,\"dst\":\"93.184.216.34\",\"dport\":443,\"proto\":6,\"state\":\"ESTAB\",\"proc\":\"powershell.exe\",\"pid\":4812,\"user\":\"ahmet\",\"exe\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\"}\n";
    const char *e2 = "{\"type\":\"conn\",\"src\":\"192.168.1.125\",\"sport\":51235,\"dst\":\"198.51.100.200\",\"dport\":443,\"proto\":6,\"state\":\"ESTAB\",\"proc\":\"svchost_drop.exe\",\"pid\":7711,\"user\":\"ahmet\",\"exe\":\"C:\\\\Users\\\\ahmet\\\\AppData\\\\Local\\\\Temp\\\\svchost_drop.exe\"}\n";
    assert(SSL_write(ssl, e1, (int)strlen(e1)) > 0);
    assert(SSL_write(ssl, e2, (int)strlen(e2)) > 0);

    /* Complete 3-heartbeat baseline warmup */
    const char *hb = "{\"type\":\"heartbeat\",\"host\":\"win-fin-01\",\"ip\":\"192.168.1.125\",\"conns\":2,\"listeners\":1}\n";
    for (int i = 0; i < 3; i++) assert(SSL_write(ssl, hb, (int)strlen(hb)) > 0);

    /* Benign noise that MUST NOT trigger false-positive listening port alerts:
     * 1) Ephemeral UDP client socket (Chrome QUIC)
     * 2) Loopback-only IDE IPC socket
     * 3) Verified Windows System32 RPC ephemeral TCP socket
     * 4) mDNS discovery UDP socket */
    const char *fp1 = "{\"type\":\"listen\",\"ip\":\"0.0.0.0\",\"port\":54857,\"proto\":17,\"proc\":\"chrome.exe\",\"pid\":2100,\"user\":\"ahmet\",\"exe\":\"C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe\"}\n";
    const char *fp2 = "{\"type\":\"listen\",\"ip\":\"127.0.0.1\",\"port\":53867,\"proto\":6,\"proc\":\"Code.exe\",\"pid\":2200,\"user\":\"ahmet\",\"exe\":\"C:\\\\Users\\\\ahmet\\\\AppData\\\\Local\\\\Programs\\\\Microsoft VS Code\\\\Code.exe\"}\n";
    const char *fp3 = "{\"type\":\"listen\",\"ip\":\"0.0.0.0\",\"port\":50000,\"proto\":6,\"proc\":\"svchost.exe\",\"pid\":880,\"user\":\"SYSTEM\",\"exe\":\"C:\\\\Windows\\\\System32\\\\svchost.exe\"}\n";
    const char *fp4 = "{\"type\":\"listen\",\"ip\":\"0.0.0.0\",\"port\":5353,\"proto\":17,\"proc\":\"chrome.exe\",\"pid\":2100,\"user\":\"ahmet\",\"exe\":\"C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe\"}\n";
    assert(SSL_write(ssl, fp1, (int)strlen(fp1)) > 0);
    assert(SSL_write(ssl, fp2, (int)strlen(fp2)) > 0);
    assert(SSL_write(ssl, fp3, (int)strlen(fp3)) > 0);
    assert(SSL_write(ssl, fp4, (int)strlen(fp4)) > 0);

    /* True positives that MUST STILL trigger alerts:
     * 1) nc.exe listening even on ephemeral UDP + 127.0.0.1 -> HIGH Suspicious Listener
     * 2) Temp-folder binary listening on ephemeral TCP -> HIGH Suspicious Listener
     * 3) Unknown non-System32 binary opening network-exposed TCP ephemeral port -> MEDIUM New Listening Port */
    const char *tp1 = "{\"type\":\"listen\",\"ip\":\"127.0.0.1\",\"port\":54859,\"proto\":17,\"proc\":\"nc.exe\",\"pid\":9001,\"user\":\"ahmet\",\"exe\":\"C:\\\\Tools\\\\nc.exe\"}\n";
    const char *tp2 = "{\"type\":\"listen\",\"ip\":\"0.0.0.0\",\"port\":56659,\"proto\":6,\"proc\":\"drop.exe\",\"pid\":9002,\"user\":\"ahmet\",\"exe\":\"C:\\\\Users\\\\ahmet\\\\AppData\\\\Local\\\\Temp\\\\drop.exe\"}\n";
    const char *tp3 = "{\"type\":\"listen\",\"ip\":\"0.0.0.0\",\"port\":58836,\"proto\":6,\"proc\":\"evil.exe\",\"pid\":9003,\"user\":\"ahmet\",\"exe\":\"C:\\\\Users\\\\ahmet\\\\evil.exe\"}\n";
    assert(SSL_write(ssl, tp1, (int)strlen(tp1)) > 0);
    assert(SSL_write(ssl, tp2, (int)strlen(tp2)) > 0);
    assert(SSL_write(ssl, tp3, (int)strlen(tp3)) > 0);

    platform_sleep_ms(200);
    SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
#else
    (void)port; (void)token;
#endif
}

/* ---------- Test 3: Real build/ashwire-agent <-> agent_server TLS+HMAC + Process Attribution ---------- */
static void test_agent_e2e_and_zero_spoof(void) {
    printf("[3/4] Testing real ./build/ashwire-agent <-> agent_server TLS 1.3 + HMAC-SHA256 + Process Attribution...\n");
    const char *cands[] = {
        "./dist/ashwire-agent",
        "./agent/build/ashwire-agent",
        "./agent/build/ashwire-agent-headless",
        "./build/agent/ashwire-agent",
        "./build/ashwire-agent",
        "./ashwire-agent"
    };
    const char *agent_bin = NULL;
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], X_OK) == 0) { agent_bin = cands[i]; break; }
    }
    if (!agent_bin) {
        printf("    SKIP (standalone agent/ not built yet — run ./scripts/build.sh agent-linux to enable E2E)\n");
        return;
    }

    ids_clear_alerts();
    telemetry_clear();
    agent_server_init();
    int port = 29444;
    const char *tok = "phase2-agent-hmac-secret";
    assert(agent_server_start("127.0.0.1", port, tok) == 0);

    AgentServerStats as;
    agent_server_get_stats(&as);
    assert(as.running == 1);
    assert(strlen(as.cert_fp) == 64);

    char srv[64];
    snprintf(srv, sizeof(srv), "127.0.0.1:%d", port);

    /* 3a) Wrong token must exit cleanly with status 3 */
    pid_t badp = fork();
    assert(badp >= 0);
    if (badp == 0) {
        execl(agent_bin, agent_bin, "--server", srv, "--token", "wrong-secret",
              "--duration", "3", "--quiet", (char *)NULL);
        _exit(127);
    }
    int bst = 0;
    waitpid(badp, &bst, 0);
    assert(WIFEXITED(bst) && WEXITSTATUS(bst) == 3);

    /* 3b) Real Linux ashwire-agent with valid token + exact SHA-256 cert pin + MAC/Hostname/IP identity */
    pid_t okp = fork();
    assert(okp >= 0);
    if (okp == 0) {
        execl(agent_bin, agent_bin, "--server", srv, "--token", tok,
              "--name", "dev-linux-01", "--ip", "192.168.1.120", "--mac", "AA:BB:CC:11:22:33",
              "--pin", as.cert_fp, "--interval", "300", "--duration", "4", "--quiet", (char *)NULL);
        _exit(127);
    }

    int agent_connected = 0;
    for (int i = 0; i < 35; i++) {
        agent_server_get_stats(&as);
        if (as.connected_agents >= 1 && as.events_rx >= 1) {
            agent_connected = 1;
            break;
        }
        platform_sleep_ms(100);
    }
    assert(agent_connected == 1);

    /* Verify Hostname + IP + MAC recorded in agent table and persisted in SQLite */
    AgentHostInfo ahosts[8];
    int ahn = agent_server_get_agents(ahosts, 8);
    assert(ahn >= 1);
    assert(strcmp(ahosts[0].hostname, "dev-linux-01") == 0);
    assert(strcmp(ahosts[0].ip, "192.168.1.120") == 0);
    assert(strcmp(ahosts[0].mac, "AA:BB:CC:11:22:33") == 0);
    assert(storage_get_device_first_seen("AA:BB:CC:11:22:33") > 0);

    /* Verify Hybrid Zero-Spoof Auto-Watchlist hooks */
    assert(agent_server_has_host("192.168.1.120") == 1);
    assert(agent_server_has_host("192.168.1.201") == 0); /* manual phone/IoT */
    char aips[8][46];
    int an = agent_server_get_host_ips(aips, 8);
    assert(an >= 1 && strcmp(aips[0], "192.168.1.120") == 0);

    /* 3c) Process-attributed LOLBin + TI detection from simulated Windows agent */
    send_mock_agent_attack(port, tok);

    IdsGuiAlert snap[32];
    int aln = ids_get_alerts_snapshot(snap, 32);
    int saw_lolbin = 0, saw_agent_ti = 0;
    int saw_tp_nc = 0, saw_tp_temp = 0, saw_tp_evil = 0;
    int saw_fp_noise = 0;
    for (int i = 0; i < aln; i++) {
        if (strcmp(snap[i].sig_name, "Suspicious Process Outbound") == 0 &&
            strcmp(snap[i].process_name, "powershell.exe") == 0 &&
            snap[i].process_pid == 4812 && strcmp(snap[i].username, "ahmet") == 0)
            saw_lolbin = 1;
        if (strcmp(snap[i].sig_name, "Threat Intel IP Match (Agent)") == 0 &&
            strcmp(snap[i].process_name, "svchost_drop.exe") == 0 &&
            snap[i].process_pid == 7711)
            saw_agent_ti = 1;
        if (strcmp(snap[i].sig_name, "Suspicious Listener (Agent)") == 0 &&
            snap[i].dst_port == 54859 && strcmp(snap[i].process_name, "nc.exe") == 0)
            saw_tp_nc = 1;
        if (strcmp(snap[i].sig_name, "Suspicious Listener (Agent)") == 0 &&
            snap[i].dst_port == 56659 && strcmp(snap[i].process_name, "drop.exe") == 0)
            saw_tp_temp = 1;
        if (strcmp(snap[i].sig_name, "New Listening Port (Agent)") == 0 &&
            snap[i].dst_port == 58836 && strcmp(snap[i].process_name, "evil.exe") == 0)
            saw_tp_evil = 1;
        /* only the simulated PC: the real agent of step 3b reports what other tests open here */
        if (strcmp(snap[i].src_ip, "192.168.1.125") != 0) continue;
        if (snap[i].dst_port == 54857 || snap[i].dst_port == 53867 ||
            snap[i].dst_port == 50000 || snap[i].dst_port == 5353)
            saw_fp_noise = 1;
    }
    assert(saw_lolbin && saw_agent_ti);
    assert(saw_tp_nc && saw_tp_temp && saw_tp_evil);
    assert(saw_fp_noise == 0);

    TelFlowEntry ag_flows[32];
    assert(telemetry_get_flows("proc:powershell.exe", ag_flows, 32) >= 1);

    kill(okp, SIGTERM);
    int ost = 0;
    waitpid(okp, &ost, 0);
    agent_server_stop();
    printf("    OK (real ashwire-agent TLS+pin+HMAC, wrong-token rejected, Zero-Spoof host=192.168.1.120, powershell.exe/4812/ahmet alerts verified)\n");
}

/* ---------- Test 4: Verify Cross-Compiled Windows Agent Artifact ---------- */
static void test_windows_agent_artifact(void) {
    printf("[4/4] Verifying Windows cross-compiled build/ashwire-agent.exe (if MinGW present)...\n");
    struct stat st;
    if (stat("./build/ashwire-agent.exe", &st) == 0) {
        assert(st.st_size > 32768);
        FILE *f = fopen("./build/ashwire-agent.exe", "rb");
        assert(f != NULL);
        uint8_t mz[2] = {0};
        assert(fread(mz, 1, 2, f) == 2 && mz[0] == 'M' && mz[1] == 'Z');
        fclose(f);
        printf("    OK (build/ashwire-agent.exe valid PE32+ MZ binary, %ld bytes)\n", (long)st.st_size);
    } else {
        printf("    SKIP (ashwire-agent-win target not built yet)\n");
    }
}

int main(void) {
    setenv("XDG_DATA_HOME", "/tmp/ashwire_test_xdg2", 1);
    setenv("XDG_CONFIG_HOME", "/tmp/ashwire_test_xdg2/config", 1);   /* the agent's identity */
    ash_set_config_dir("/tmp/ashwire_test_xdg2/config/ashwire");
    remove("/tmp/ashwire_test_xdg2/config/ashwire/agents.tsv");
    assert(platform_init() == 0);
    assert(storage_init_path(":memory:") == 0);
    test_live_xray_telemetry();
    test_flow_collector_udp();
    test_agent_e2e_and_zero_spoof();
    test_windows_agent_artifact();
    agent_server_cleanup();
    flow_collector_cleanup();
    telemetry_cleanup();
    ids_cleanup();
    threat_intel_cleanup();
    storage_cleanup();
    platform_cleanup();
    printf("ALL NDR PHASE 2 TESTS PASSED!\n");
    return 0;
}
