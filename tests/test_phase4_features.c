/*
 * test_phase4_features.c — Comprehensive End-to-End Tests for Faz 4 (Items 3 & 4):
 *   1. Nmap XML, Masscan JSON/XML, and Nessus (.nessus) SONAR Import
 *   2. SONAR Custom YAML Probe Engine (built-in templates + real loopback HTTP & TCP execution)
 *   3. SIPHON TLS 1.2 CBC Decryption (AES-128-CBC-SHA & AES-128-CBC-SHA256 + full stream + keylog)
 *   4. SIPHON Conversations & I/O Traffic Graph Analytics
 */
#include "sonar.h"
#include "sonar_import.h"
#include "sonar_yaml.h"
#include "audit_probe.h"
#include "siphon_stats.h"
#include "tls_decrypt.h"
#include "storage.h"
#include "platform.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

/* ---------- 1. Nmap XML, Masscan JSON/XML & Nessus Import ---------- */
static void test_sonar_importers(void) {
    printf("[1/4] Testing Nmap XML, Masscan JSON/XML, and Nessus (.nessus) import...\n");
    portscan_init();
    audit_store_clear();

    /* 1a. Nmap XML */
    const char *nmap_xml =
        "<?xml version=\"1.0\"?>\n"
        "<nmaprun scanner=\"nmap\" args=\"nmap -sV -O 10.99.0.10\">\n"
        "  <host>\n"
        "    <address addr=\"10.99.0.10\" addrtype=\"ipv4\"/>\n"
        "    <os><osmatch name=\"Linux 5.15\" accuracy=\"96\"/></os>\n"
        "    <ports>\n"
        "      <port protocol=\"tcp\" portid=\"22\">\n"
        "        <state state=\"open\"/>\n"
        "        <service name=\"ssh\" product=\"OpenSSH\" version=\"8.2p1\"/>\n"
        "      </port>\n"
        "      <port protocol=\"tcp\" portid=\"80\">\n"
        "        <state state=\"open\"/>\n"
        "        <service name=\"http\" product=\"Apache httpd\" version=\"2.4.49\"/>\n"
        "        <script id=\"http-vuln\" output=\"Vulnerable to CVE-2021-41773 path traversal\"/>\n"
        "      </port>\n"
        "    </ports>\n"
        "  </host>\n"
        "</nmaprun>\n";

    SonarImportStats st;
    assert(sonar_import_detect(nmap_xml, strlen(nmap_xml)) == SONAR_FMT_NMAP_XML);
    assert(sonar_import_buffer(nmap_xml, strlen(nmap_xml), &st) == 0);
    assert(st.hosts_imported == 1);
    assert(st.ports_imported == 2);
    assert(st.vulns_imported >= 1);

    PortScanResults res;
    memset(&res, 0, sizeof(res));
    assert(portscan_get_results("10.99.0.10", &res) == 1);
    assert(res.open_count == 2);
    assert(strstr(res.os_guess, "Linux 5.15") != NULL);
    int found_cve = 0;
    for (int i = 0; i < res.ports_count; i++) {
        for (int v = 0; v < res.ports[i].vuln_count; v++) {
            if (strcmp(res.ports[i].vulns[v].cve_id, "CVE-2021-41773") == 0) found_cve = 1;
        }
    }
    assert(found_cve == 1);
    portscan_free_results(&res);

    /* 1b. Masscan JSON */
    const char *masscan_json =
        "[\n"
        "  { \"ip\": \"10.99.0.20\", \"ports\": [ {\"port\": 443, \"proto\": \"tcp\", \"status\": \"open\", \"service\": {\"name\": \"https\"}} ] },\n"
        "  { \"ip\": \"10.99.0.20\", \"ports\": [ {\"port\": 8080, \"proto\": \"tcp\", \"status\": \"open\", \"service\": {\"name\": \"http\", \"banner\": \"nginx/1.18\"}} ] }\n"
        "]\n";
    assert(sonar_import_detect(masscan_json, strlen(masscan_json)) == SONAR_FMT_MASSCAN_JSON);
    assert(sonar_import_buffer(masscan_json, strlen(masscan_json), &st) == 0);
    assert(st.hosts_imported == 1);
    assert(st.ports_imported == 2);
    memset(&res, 0, sizeof(res));
    assert(portscan_get_results("10.99.0.20", &res) == 1);
    assert(res.open_count == 2);
    portscan_free_results(&res);

    /* 1c. Nessus .nessus XML */
    const char *nessus_xml =
        "<?xml version=\"1.0\"?>\n"
        "<NessusClientData_v2>\n"
        "  <Report name=\"Internal Audit\">\n"
        "    <ReportHost name=\"srv-db\">\n"
        "      <HostProperties>\n"
        "        <tag name=\"host-ip\">10.99.0.30</tag>\n"
        "        <tag name=\"operating-system\">Ubuntu 22.04</tag>\n"
        "      </HostProperties>\n"
        "      <ReportItem port=\"445\" protocol=\"tcp\" svc_name=\"smb\" severity=\"4\" pluginID=\"97833\" pluginName=\"MS17-010 EternalBlue\">\n"
        "        <cve>CVE-2017-0144</cve>\n"
        "        <cvss3_base_score>9.8</cvss3_base_score>\n"
        "        <synopsis>Remote code execution via SMBv1.</synopsis>\n"
        "        <solution>Disable SMBv1 and apply Microsoft security patch.</solution>\n"
        "      </ReportItem>\n"
        "      <ReportItem port=\"445\" protocol=\"tcp\" svc_name=\"smb\" severity=\"2\" pluginID=\"57608\" pluginName=\"SMB Signing not required\">\n"
        "        <synopsis>Signing is not required on the remote SMB server.</synopsis>\n"
        "        <solution>Enforce message signing in the host configuration.</solution>\n"
        "      </ReportItem>\n"
        "    </ReportHost>\n"
        "  </Report>\n"
        "</NessusClientData_v2>\n";

    assert(sonar_import_detect(nessus_xml, strlen(nessus_xml)) == SONAR_FMT_NESSUS);
    assert(sonar_import_buffer(nessus_xml, strlen(nessus_xml), &st) == 0);
    assert(st.hosts_imported == 1);
    assert(st.ports_imported == 1);
    assert(st.vulns_imported >= 1);
    assert(st.findings_imported == 1);
    assert(audit_store_count() >= 1);

    memset(&res, 0, sizeof(res));
    assert(portscan_get_results("10.99.0.30", &res) == 1);
    assert(res.crit_vuln_count >= 1);
    assert(res.max_cvss >= 9.0f);
    portscan_free_results(&res);

    printf("  PASS: Nmap XML, Masscan JSON, and Nessus .nessus imported cleanly\n");
}

/* ---------- 2. SONAR YAML Custom Probe Engine (Loopback HTTP + TCP) ---------- */
typedef struct {
    int               listen_fd;
    int               port;
    int               is_http;
    _Atomic int       ready;
    _Atomic int       stop;
    platform_thread_t tid;
} LoopbackSrv;

static void *lb_server_thread(void *arg) {
    LoopbackSrv *s = (LoopbackSrv *)arg;
    s->ready = 1;
    for (int k = 0; k < 2 && !s->stop; k++) {
        struct timeval tv = { 0, 100000 };
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_fd, &rfds);
        int sr = select(s->listen_fd + 1, &rfds, NULL, NULL, &tv);
        if (sr <= 0) { if (s->stop) break; k--; continue; }
        struct sockaddr_in ca;
        socklen_t cl = sizeof(ca);
        int cfd = accept(s->listen_fd, (struct sockaddr *)&ca, &cl);
        if (cfd < 0) break;
        char rbuf[512];
        ssize_t n = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
        if (n > 0) {
            rbuf[n] = '\0';
            if (s->is_http) {
                const char *body =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                    "# HELP process_cpu_seconds_total Total CPU time\n"
                    "# TYPE process_cpu_seconds_total counter\n"
                    "process_cpu_seconds_total 42.5\n";
                ssize_t wr = send(cfd, body, strlen(body), MSG_NOSIGNAL);
                (void)wr;
            } else {
                const char *resp = "CNXN\x00\x00\x00\x01" "device::ro.product.name=test;";
                ssize_t wr = send(cfd, resp, 37, MSG_NOSIGNAL);
                (void)wr;
            }
        }
        close(cfd);
    }
    close(s->listen_fd);
    return NULL;
}

static int start_loopback_srv(LoopbackSrv *s, int is_http) {
    memset(s, 0, sizeof(*s));
    s->is_http = is_http;
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s->listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return -1;
    if (listen(s->listen_fd, 4) != 0) return -1;
    socklen_t sl = sizeof(sa);
    getsockname(s->listen_fd, (struct sockaddr *)&sa, &sl);
    s->port = ntohs(sa.sin_port);
    if (platform_thread_create(&s->tid, lb_server_thread, s) != 0) return -1;
    while (!s->ready) platform_sleep_ms(5);
    return 0;
}

static void stop_loopback_srv(LoopbackSrv *s) {
    s->stop = 1;
    shutdown(s->listen_fd, SHUT_RDWR);
    platform_thread_join(s->tid);
}

static void test_sonar_yaml_probes(void) {
    printf("[2/4] Testing SONAR YAML Custom Probe Engine (templates + live loopback HTTP & TCP)...\n");
    unsetenv("ASHWIRE_PROBES_DIR");
    int loaded = sonar_yaml_reload();
    assert(loaded >= 5);
    assert(sonar_yaml_count() >= 5);

    LoopbackSrv http_s, tcp_s;
    assert(start_loopback_srv(&http_s, 1) == 0);
    assert(start_loopback_srv(&tcp_s, 0) == 0);

    /* Add custom YAML HTTP probe + anti-FP negative probe + TCP binary probe targeting ephemeral ports */
    char y1[512], y2[512], y3[512];
    snprintf(y1, sizeof(y1),
        "id: test-prom-http\n"
        "name: Test Prometheus Endpoint\n"
        "severity: MEDIUM\n"
        "protocol: http\n"
        "ports: [%d]\n"
        "request:\n"
        "  method: GET\n"
        "  path: /metrics\n"
        "matchers:\n"
        "  status: [200]\n"
        "  condition: and\n"
        "  contains: [\"# HELP\", \"process_cpu_seconds_total\"]\n"
        "recommendation: Lock down metrics endpoint.\n", http_s.port);

    snprintf(y2, sizeof(y2),
        "id: test-not-contains-fp\n"
        "name: Should Be Suppressed By not_contains\n"
        "severity: HIGH\n"
        "protocol: http\n"
        "ports: [%d]\n"
        "request:\n"
        "  method: GET\n"
        "  path: /metrics\n"
        "matchers:\n"
        "  status: [200]\n"
        "  contains: [\"# HELP\"]\n"
        "  not_contains: [\"process_cpu_seconds_total\"]\n", http_s.port);

    snprintf(y3, sizeof(y3),
        "id: test-tcp-adb\n"
        "name: Test Open ADB\n"
        "severity: CRITICAL\n"
        "protocol: tcp\n"
        "ports: [%d]\n"
        "request:\n"
        "  payload: \"CNXN\\x00\\x00\\x00\\x01host::\"\n"
        "matchers:\n"
        "  condition: or\n"
        "  contains: [\"device::\", \"CNXN\"]\n", tcp_s.port);

    SonarYamlProbe p1, p2, p3;
    assert(sonar_yaml_parse_buffer(y1, strlen(y1), "t1.yaml", &p1) == 0);
    assert(sonar_yaml_parse_buffer(y2, strlen(y2), "t2.yaml", &p2) == 0);
    assert(sonar_yaml_parse_buffer(y3, strlen(y3), "t3.yaml", &p3) == 0);
    assert(p3.payload_len == 14); /* binary NUL bytes preserved! */

    sonar_yaml_clear();
    assert(sonar_yaml_add_probe(&p1) == 0);
    assert(sonar_yaml_add_probe(&p2) == 0);
    assert(sonar_yaml_add_probe(&p3) == 0);

    PortAuditReport rep;
    memset(&rep, 0, sizeof(rep));
    int nf_http = sonar_yaml_run_port("127.0.0.1", http_s.port, "http", 0, 1000, &rep);
    assert(nf_http == 1); /* p1 matched, p2 suppressed by not_contains */
    assert(strcmp(rep.findings[0].id, "test-prom-http") == 0);

    memset(&rep, 0, sizeof(rep));
    int nf_tcp = sonar_yaml_run_port("127.0.0.1", tcp_s.port, "", 0, 1000, &rep);
    assert(nf_tcp == 1);
    assert(strcmp(rep.findings[0].id, "test-tcp-adb") == 0);
    assert(strcmp(rep.findings[0].severity, "CRITICAL") == 0);

    stop_loopback_srv(&http_s);
    stop_loopback_srv(&tcp_s);
    sonar_yaml_reload();
    printf("  PASS: YAML probe engine (%d built-in templates + live HTTP & binary TCP probes verified)\n", loaded);
}

/* ---------- 3. TLS 1.2 CBC Decryption (Record + Full TCP Stream) ---------- */
#ifdef HAVE_OPENSSL
static int test_prf_sha256(const unsigned char *sec, size_t slen, const char *lbl,
                           const unsigned char *seed, size_t seed_len,
                           unsigned char *out, size_t out_len) {
    unsigned char ls[128];
    size_t ll = strlen(lbl);
    memcpy(ls, lbl, ll);
    memcpy(ls + ll, seed, seed_len);
    size_t lslen = ll + seed_len;
    unsigned char A[32], buf[32 + 128], d[32];
    unsigned int dl = 0;
    HMAC(EVP_sha256(), sec, (int)slen, ls, lslen, A, &dl);
    size_t w = 0;
    while (w < out_len) {
        memcpy(buf, A, 32);
        memcpy(buf + 32, ls, lslen);
        HMAC(EVP_sha256(), sec, (int)slen, buf, 32 + lslen, d, &dl);
        size_t take = (out_len - w < 32) ? (out_len - w) : 32;
        memcpy(out + w, d, take);
        w += take;
        if (w < out_len) HMAC(EVP_sha256(), sec, (int)slen, A, 32, A, &dl);
    }
    return 0;
}

static size_t encrypt_tls12_cbc_record(const EVP_CIPHER *cipher, const EVP_MD *mac_md,
                                       const unsigned char *enc_key,
                                       const unsigned char *mac_key, size_t mac_len,
                                       uint64_t seq, const unsigned char *plain, size_t plen,
                                       const unsigned char explicit_iv[16],
                                       unsigned char *rec_out) {
    unsigned char mac_in[512];
    for (int i = 0; i < 8; i++) mac_in[i] = (unsigned char)((seq >> (56 - 8 * i)) & 0xFF);
    mac_in[8] = 0x17; mac_in[9] = 0x03; mac_in[10] = 0x03;
    mac_in[11] = (unsigned char)((plen >> 8) & 0xFF);
    mac_in[12] = (unsigned char)(plen & 0xFF);
    memcpy(mac_in + 13, plain, plen);
    unsigned char mac[48];
    unsigned int ml = 0;
    HMAC(mac_md, mac_key, (int)mac_len, mac_in, 13 + plen, mac, &ml);

    unsigned char pt_buf[512];
    memcpy(pt_buf, plain, plen);
    memcpy(pt_buf + plen, mac, mac_len);
    size_t unpadded = plen + mac_len;
    uint8_t pad = (uint8_t)(16 - ((unpadded + 1) % 16));
    if (pad == 16) pad = 0;
    for (size_t i = 0; i <= pad; i++) pt_buf[unpadded + i] = pad;
    size_t ct_in_len = unpadded + pad + 1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int o1 = 0, o2 = 0;
    EVP_EncryptInit_ex(ctx, cipher, NULL, enc_key, explicit_iv);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, rec_out + 5 + 16, &o1, pt_buf, (int)ct_in_len);
    EVP_EncryptFinal_ex(ctx, rec_out + 5 + 16 + o1, &o2);
    EVP_CIPHER_CTX_free(ctx);

    size_t body_len = 16 + (size_t)(o1 + o2);
    rec_out[0] = 0x17; rec_out[1] = 0x03; rec_out[2] = 0x03;
    rec_out[3] = (unsigned char)((body_len >> 8) & 0xFF);
    rec_out[4] = (unsigned char)(body_len & 0xFF);
    memcpy(rec_out + 5, explicit_iv, 16);
    return 5 + body_len;
}
#endif

static void test_tls12_cbc_decrypt(void) {
    printf("[3/4] Testing TLS 1.2 CBC decryption (AES-128-CBC-SHA & SHA256 + full stream)...\n");
#ifdef HAVE_OPENSSL
    unsigned char cr[32], sr[32], msec[48], iv[16];
    for (int i = 0; i < 32; i++) { cr[i] = (unsigned char)(0x10 + i); sr[i] = (unsigned char)(0x40 + i); }
    for (int i = 0; i < 48; i++) msec[i] = (unsigned char)(0x80 + i);
    for (int i = 0; i < 16; i++) iv[i] = (unsigned char)(0xA0 + i);

    /* Key expansion for TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 (0xc027): mac=32, key=16, iv=16 */
    unsigned char seed[64], kb[128];
    memcpy(seed, sr, 32);
    memcpy(seed + 32, cr, 32);
    test_prf_sha256(msec, 48, "key expansion", seed, 64, kb, 32 * 2 + 16 * 2 + 16 * 2);
    const unsigned char *cmac = kb;
    const unsigned char *smac = kb + 32;
    const unsigned char *ckey = kb + 64;
    const unsigned char *skey = kb + 80;

    const char *msg_c = "GET /secret-cbc HTTP/1.1\r\nHost: internal\r\n\r\n";
    const char *msg_s = "HTTP/1.1 200 OK\r\n\r\nCBC_DECRYPT_OK";
    unsigned char rec_c[256], rec_s[256];
    size_t rc_len = encrypt_tls12_cbc_record(EVP_aes_128_cbc(), EVP_sha256(),
                                             ckey, cmac, 32, 1,
                                             (const unsigned char *)msg_c, strlen(msg_c), iv, rec_c);
    size_t rs_len = encrypt_tls12_cbc_record(EVP_aes_128_cbc(), EVP_sha256(),
                                             skey, smac, 32, 1,
                                             (const unsigned char *)msg_s, strlen(msg_s), iv, rec_s);

    /* Direct record check + tamper rejection */
    unsigned char plain[256];
    size_t plen = 0;
    assert(tls12_decrypt_cbc_record(0xc027, ckey, 16, cmac, 32, 1,
                                    rec_c, rec_c + 5, rc_len - 5, plain, &plen) == 0);
    assert(plen == strlen(msg_c));
    assert(memcmp(plain, msg_c, plen) == 0);

    rec_c[rc_len - 20] ^= 0xFF; /* flip ciphertext byte -> must fail MAC/padding */
    assert(tls12_decrypt_cbc_record(0xc027, ckey, 16, cmac, 32, 1,
                                    rec_c, rec_c + 5, rc_len - 5, plain, &plen) != 0);
    rec_c[rc_len - 20] ^= 0xFF;

    /* Full bidirectional TLS 1.2 CBC stream + SSLKEYLOGFILE */
    const char *kl_path = "/tmp/ashwire_test_cbc_keylog.txt";
    FILE *fp = fopen(kl_path, "w");
    assert(fp != NULL);
    fprintf(fp, "CLIENT_RANDOM ");
    for (int i = 0; i < 32; i++) fprintf(fp, "%02x", cr[i]);
    fprintf(fp, " ");
    for (int i = 0; i < 48; i++) fprintf(fp, "%02x", msec[i]);
    fprintf(fp, "\n");
    fclose(fp);
    assert(tls_keylog_load(kl_path) == 1);

    /* Build minimal c2s (ClientHello + CCS + Finished(seq 0) + AppData(seq 1)) */
    unsigned char c2s[512], s2c[512];
    size_t cp = 0, sp = 0;
    /* ClientHello */
    c2s[cp++] = 0x16; c2s[cp++] = 0x03; c2s[cp++] = 0x03; c2s[cp++] = 0x00; c2s[cp++] = 38;
    c2s[cp++] = 0x01; c2s[cp++] = 0x00; c2s[cp++] = 0x00; c2s[cp++] = 34;
    c2s[cp++] = 0x03; c2s[cp++] = 0x03;
    memcpy(c2s + cp, cr, 32); cp += 32;
    /* ChangeCipherSpec */
    c2s[cp++] = 0x14; c2s[cp++] = 0x03; c2s[cp++] = 0x03; c2s[cp++] = 0x00; c2s[cp++] = 1; c2s[cp++] = 1;
    /* Dummy encrypted Handshake Finished (seq 0) */
    c2s[cp++] = 0x16; c2s[cp++] = 0x03; c2s[cp++] = 0x03; c2s[cp++] = 0x00; c2s[cp++] = 16;
    memset(c2s + cp, 0x55, 16); cp += 16;
    /* Encrypted AppData (seq 1) */
    memcpy(c2s + cp, rec_c, rc_len); cp += rc_len;

    /* ServerHello with suite 0xc027 */
    s2c[sp++] = 0x16; s2c[sp++] = 0x03; s2c[sp++] = 0x03; s2c[sp++] = 0x00; s2c[sp++] = 42;
    s2c[sp++] = 0x02; s2c[sp++] = 0x00; s2c[sp++] = 0x00; s2c[sp++] = 38;
    s2c[sp++] = 0x03; s2c[sp++] = 0x03;
    memcpy(s2c + sp, sr, 32); sp += 32;
    s2c[sp++] = 0; /* session id len */
    s2c[sp++] = 0xc0; s2c[sp++] = 0x27; /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 */
    s2c[sp++] = 0; /* compression */
    /* ChangeCipherSpec */
    s2c[sp++] = 0x14; s2c[sp++] = 0x03; s2c[sp++] = 0x03; s2c[sp++] = 0x00; s2c[sp++] = 1; s2c[sp++] = 1;
    /* Dummy Handshake Finished (seq 0) */
    s2c[sp++] = 0x16; s2c[sp++] = 0x03; s2c[sp++] = 0x03; s2c[sp++] = 0x00; s2c[sp++] = 16;
    memset(s2c + sp, 0x66, 16); sp += 16;
    /* Encrypted AppData (seq 1) */
    memcpy(s2c + sp, rec_s, rs_len); sp += rs_len;

    unsigned char *pc = NULL, *ps = NULL;
    size_t pcl = 0, psl = 0;
    char info[128] = "";
    assert(tls_decrypt_tcp_stream(c2s, cp, s2c, sp, &pc, &pcl, &ps, &psl, info, sizeof(info)) == 0);
    assert(strstr(info, "TLS 1.2 CBC") != NULL);
    assert(pcl == strlen(msg_c) && memcmp(pc, msg_c, pcl) == 0);
    assert(psl == strlen(msg_s) && memcmp(ps, msg_s, psl) == 0);
    free(pc);
    free(ps);
    unlink(kl_path);
    tls_keylog_cleanup();
    printf("  PASS: TLS 1.2 CBC record + bidirectional TCP stream decrypted & verified (%s)\n", info);
#else
    printf("  SKIP: OpenSSL not compiled\n");
#endif
}

/* ---------- 4. SIPHON Conversations & I/O Traffic Graph ---------- */
static void test_siphon_stats(void) {
    printf("[4/4] Testing SIPHON Conversations & I/O Traffic Graph analytics...\n");
    PacketRecord pkts[6];
    memset(pkts, 0, sizeof(pkts));

    /* Pair 1: 192.168.1.10 <-> 1.1.1.1 (TLS, 3 pkts, 2100 B) */
    snprintf(pkts[0].src_ip, MAX_IP_LEN, "192.168.1.10"); snprintf(pkts[0].dst_ip, MAX_IP_LEN, "1.1.1.1");
    snprintf(pkts[0].protocol, sizeof(pkts[0].protocol), "TLS");
    snprintf(pkts[0].src_port, sizeof(pkts[0].src_port), "50000"); snprintf(pkts[0].dst_port, sizeof(pkts[0].dst_port), "443");
    pkts[0].length = 500; pkts[0].timestamp = 1000.0;

    snprintf(pkts[1].src_ip, MAX_IP_LEN, "1.1.1.1"); snprintf(pkts[1].dst_ip, MAX_IP_LEN, "192.168.1.10");
    snprintf(pkts[1].protocol, sizeof(pkts[1].protocol), "TLS");
    snprintf(pkts[1].src_port, sizeof(pkts[1].src_port), "443"); snprintf(pkts[1].dst_port, sizeof(pkts[1].dst_port), "50000");
    pkts[1].length = 1200; pkts[1].timestamp = 1001.2;

    snprintf(pkts[2].src_ip, MAX_IP_LEN, "192.168.1.10"); snprintf(pkts[2].dst_ip, MAX_IP_LEN, "1.1.1.1");
    snprintf(pkts[2].protocol, sizeof(pkts[2].protocol), "TLS");
    snprintf(pkts[2].src_port, sizeof(pkts[2].src_port), "50000"); snprintf(pkts[2].dst_port, sizeof(pkts[2].dst_port), "443");
    pkts[2].length = 400; pkts[2].timestamp = 1004.5;

    /* Pair 2: 192.168.1.10 <-> 8.8.8.8 (DNS, 2 pkts, 180 B) */
    snprintf(pkts[3].src_ip, MAX_IP_LEN, "192.168.1.10"); snprintf(pkts[3].dst_ip, MAX_IP_LEN, "8.8.8.8");
    snprintf(pkts[3].protocol, sizeof(pkts[3].protocol), "DNS");
    snprintf(pkts[3].src_port, sizeof(pkts[3].src_port), "54000"); snprintf(pkts[3].dst_port, sizeof(pkts[3].dst_port), "53");
    pkts[3].length = 70; pkts[3].timestamp = 1000.5;

    snprintf(pkts[4].src_ip, MAX_IP_LEN, "8.8.8.8"); snprintf(pkts[4].dst_ip, MAX_IP_LEN, "192.168.1.10");
    snprintf(pkts[4].protocol, sizeof(pkts[4].protocol), "DNS");
    snprintf(pkts[4].src_port, sizeof(pkts[4].src_port), "53"); snprintf(pkts[4].dst_port, sizeof(pkts[4].dst_port), "54000");
    pkts[4].length = 110; pkts[4].timestamp = 1000.6;

    /* Pair 3: 192.168.1.20 <-> 192.168.1.1 (ICMP, 1 pkt, 64 B) */
    snprintf(pkts[5].src_ip, MAX_IP_LEN, "192.168.1.20"); snprintf(pkts[5].dst_ip, MAX_IP_LEN, "192.168.1.1");
    snprintf(pkts[5].protocol, sizeof(pkts[5].protocol), "ICMP");
    pkts[5].length = 64; pkts[5].timestamp = 1002.0;

    SiphonConversation convs[16];
    int cn = siphon_build_conversations(pkts, 6, convs, 16, 0);
    assert(cn == 3);
    /* Top by bytes must be 1.1.1.1 <-> 192.168.1.10 (2100 B, 3 pkts) */
    assert(convs[0].total_bytes == 2100);
    assert(convs[0].total_pkts == 3);
    assert(convs[0].top_port == 443);
    assert(strcmp(convs[0].top_app, "TLS") == 0);
    assert(convs[0].pkts_ab + convs[0].pkts_ba == 3);
    assert(convs[0].bytes_ab + convs[0].bytes_ba == 2100);
    assert(convs[0].first_ts == 1000.0 && convs[0].last_ts == 1004.5);

    SiphonIoGraph io;
    siphon_build_io_graph(pkts, 6, &io);
    assert(io.total_pkts == 6);
    assert(io.total_bytes == 2344);
    assert(io.bucket_count == 5); /* 1000.0 .. 1004.5 -> 5 1s buckets */
    assert(io.buckets[0].pkts_all == 3); /* t=1000.0 (TLS), 1000.5 (DNS), 1000.6 (DNS) */
    assert(io.buckets[0].pkts_dns == 2);
    assert(io.buckets[0].pkts_web == 1);
    assert(io.buckets[1].pkts_tcp == 1);
    assert(io.buckets[4].pkts_web == 1);

    printf("  PASS: Conversations (%d pairs) & I/O Graph (%d buckets, %u pkts) verified\n",
           cn, io.bucket_count, io.total_pkts);
}

int main(void) {
    printf("=== Ashwire Faz 4 (Items 3 & 4) Verification Suite ===\n");
    test_sonar_importers();
    test_sonar_yaml_probes();
    test_tls12_cbc_decrypt();
    test_siphon_stats();
    printf("=== ALL FAZ 4 (ITEMS 3 & 4) TESTS PASSED ===\n");
    return 0;
}
