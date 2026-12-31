/*
 * test_trust_fixes.c — Comprehensive verification of 4.A upgrades:
 *  1. SQLite Time-Travel history & SONAR Attack Surface Diff queries
 *  2. NVD recent date-window URL & no wildcard KEV false positives
 *  3. SIPHON 2048-byte full frame, dynamic ring, BPF filter, filtered PCAP export,
 *     HTTP/SMB2 object carving, and TLS 1.3 SSLKEYLOGFILE decryption
 *  4. Out-of-the-box offline GeoIP prefix resolution
 *  5. Unified English WARDEN alert names
 */
#include "platform.h"
#include "storage.h"
#include "cve_update.h"
#include "cve_db.h"
#include "cve_nvd.h"
#include "siphon.h"
#include "object_export.h"
#include "tls_decrypt.h"
#include "atlas.h"
#include "warden.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

static int build_eth_tcp_frame(unsigned char *buf, size_t cap,
                               const char *sip, const char *dip,
                               uint16_t sp, uint16_t dp, uint8_t flags,
                               const unsigned char *payload, size_t plen) {
    if (54 + plen > cap) return -1;
    memset(buf, 0, 54);
    buf[0] = 0x00; buf[1] = 0x11; buf[2] = 0x22; buf[3] = 0x33; buf[4] = 0x44; buf[5] = 0x55;
    buf[6] = 0x66; buf[7] = 0x77; buf[8] = 0x88; buf[9] = 0x99; buf[10] = 0xaa; buf[11] = 0xbb;
    buf[12] = 0x08; buf[13] = 0x00;
    size_t iplen = 20 + 20 + plen;
    buf[14] = 0x45;
    buf[16] = (unsigned char)(iplen >> 8);
    buf[17] = (unsigned char)(iplen & 0xFF);
    buf[22] = 64;
    buf[23] = 6;
    inet_pton(AF_INET, sip, buf + 26);
    inet_pton(AF_INET, dip, buf + 30);
    buf[34] = (unsigned char)(sp >> 8); buf[35] = (unsigned char)(sp & 0xFF);
    buf[36] = (unsigned char)(dp >> 8); buf[37] = (unsigned char)(dp & 0xFF);
    buf[46] = 0x50;
    buf[47] = flags;
    if (plen > 0) memcpy(buf + 54, payload, plen);
    return (int)(54 + plen);
}

static void test_sqlite_time_travel(void) {
    assert(storage_init_path(":memory:") == 0);
    time_t now = time(NULL);

    assert(storage_upsert_device("AA:BB:CC:DD:EE:01", "10.0.0.10", "web-01",
                                 "Intel", "Ubuntu 24.04", "Server", now - 3600) == 1);
    assert(storage_upsert_device("AA:BB:CC:DD:EE:01", "10.0.0.11", "web-01",
                                 "Intel", "Ubuntu 24.04", "Server", now) == 0);

    StorageDeviceRecord devs[8];
    int dn = storage_load_devices(devs, 8);
    assert(dn == 1);
    assert(strcmp(devs[0].last_ip, "10.0.0.11") == 0);
    assert(devs[0].ip_change_count == 2);

    StorageIpHistoryRecord iph[8];
    int in = storage_load_ip_history("AA:BB:CC:DD:EE:01", iph, 8);
    assert(in == 2);

    /* Two SONAR scans for the same host to verify Attack Surface Diff */
    StoragePortEntry p1[2] = {
        { 22, "tcp", "ssh",  "OpenSSH", "9.6p1", 1 },
        { 80, "tcp", "http", "nginx",   "1.24",  0 }
    };
    assert(storage_save_sonar_scan("10.0.0.11", "Linux 6.8", p1, 2, 1, NULL) == 0);

    StoragePortEntry p2[3] = {
        { 22,   "tcp", "ssh",   "OpenSSH", "9.6p1", 1 },
        { 443,  "tcp", "https", "nginx",   "1.24",  0 },
        { 6379, "tcp", "redis", "Redis",   "6.2.5", 4 }
    };
    assert(storage_save_sonar_scan("10.0.0.11", "Linux 6.8", p2, 3, 5, NULL) == 0);

    StorageSonarScanRecord scans[8];
    int sn = storage_load_sonar_scans(scans, 8);
    assert(sn == 2);
    /* Newest scan (index 0) must show diff vs baseline: +2 new ports (443, 6379), -1 closed (80), +4 CVEs */
    assert(scans[0].diff.prev_scan_exists == 1);
    assert(scans[0].diff.new_open_ports == 2);
    assert(scans[0].diff.closed_ports == 1);
    assert(scans[0].diff.new_cves == 4);
    assert(scans[0].diff.closed_ports_n == 1 && scans[0].diff.closed_ports_list[0] == 80);

    StoragePortEntry loaded_ports[8];
    int pn = storage_load_sonar_ports(scans[0].scan_id, loaded_ports, 8);
    assert(pn == 3);

    assert(storage_save_alert(now - 100, "Rapid TCP SYN Port Scan", "10.0.0.99", "10.0.0.11",
                              51000, 22, "HIGH", 84.0, 90, 0, "", "", "Test alert") == 0);
    StorageAlertRecord alerts[8];
    int an = storage_load_alerts(30, "HIGH", alerts, 8);
    assert(an == 1);
    assert(strcmp(alerts[0].sig_name, "Rapid TCP SYN Port Scan") == 0);

    /* Verify WARDEN restores persisted alerts from SQLite on startup */
    ids_init();
    int restored = ids_restore_from_storage(30);
    assert(restored == 1);
    IdsGuiAlert w_alerts[8];
    int wn = ids_get_alerts_snapshot(w_alerts, 8);
    assert(wn == 1);
    assert(strcmp(w_alerts[0].sig_name, "Rapid TCP SYN Port Scan") == 0);
    ids_cleanup();

    storage_cleanup();
}

static void test_nvd_recent_and_no_wildcard_kev(void) {
    char url[512];
    cve_update_build_recent_nvd_url(90, url, sizeof(url));
    assert(strstr(url, "lastModStartDate=") != NULL);
    assert(strstr(url, "lastModEndDate=") != NULL);
    assert(strstr(url, "resultsPerPage=2000") != NULL);

    /* Write a synthetic NVD TSV with an "unverified" KEV-only entry and verify zero false positives */
    const char *tmp_tsv = "/tmp/ashwire_test_nvd_nowildcard.tsv";
    FILE *fp = fopen(tmp_tsv, "w");
    assert(fp != NULL);
    fprintf(fp, "# ashwire-nvd v1\n");
    fprintf(fp, "openssh\t*\tunverified\tCVE-2025-99999\t9.8\tCRITICAL\t1\t0.9\tKEV unverified\tPatch\n");
    fprintf(fp, "openssh\t*\t*\tCVE-2025-99998\t9.8\tCRITICAL\t1\t0.9\tWildcard\tPatch\n");
    fprintf(fp, "openssh\t*\t<9.8p1\tCVE-2024-6387\t8.1\tHIGH\t1\t0.45\tReal bounded CVE\tUpgrade\n");
    fclose(fp);

    setenv("ASHWIRE_CVE_NVD_DB", tmp_tsv, 1);
    cve_nvd_cleanup();
    assert(cve_nvd_init() == 3);
    VulnerabilityNote notes[8];
    int found = 0;
    /* Patched 9.9p2 must NOT match unverified or wildcard KEV entries */
    cve_nvd_match("OpenSSH", "ssh", "9.9p2", "", notes, &found, 8);
    assert(found == 0);
    /* Vulnerable 9.6p1 must match ONLY the real bounded CVE */
    cve_nvd_match("OpenSSH", "ssh", "9.6p1", "", notes, &found, 8);
    assert(found == 1);
    assert(strcmp(notes[0].cve_id, "CVE-2024-6387") == 0);
    cve_nvd_cleanup();
    unsetenv("ASHWIRE_CVE_NVD_DB");
    unlink(tmp_tsv);

    /* Verify expanded offline assets/cve_db.tsv loads with 0 parse errors and >= 180 CVEs */
    int loaded = cve_db_init();
    assert(loaded >= 180);
    CveDbInfo dbinfo;
    cve_db_get_info(&dbinfo);
    assert(dbinfo.parse_errors == 0);
    VulnerabilityNote gl_notes[8];
    int gl_n = cve_db_match("GitLab", "https", "16.5.0", "", gl_notes, 8);
    assert(gl_n >= 1);
    int fo_n = cve_db_match("FortiOS", "https", "7.4.2", "", gl_notes, 8);
    assert(fo_n >= 1);
    cve_db_cleanup();
}

static void test_siphon_upgrades(void) {
    assert(MAX_RAW_SIZE >= 2048);
    full_monitor_set_ring_capacity(512);
    full_monitor_init();
    assert(full_monitor_get_ring_capacity() == 512);

    /* BPF validation */
    char berr[128] = "";
    assert(full_monitor_set_bpf("tcp port 443 or udp port 53", berr, sizeof(berr)) == 0);
    char got_bpf[128] = "";
    full_monitor_get_bpf(got_bpf, sizeof(got_bpf));
    assert(strcmp(got_bpf, "tcp port 443 or udp port 53") == 0);
    assert(full_monitor_set_bpf("this is not valid bpf @@@", berr, sizeof(berr)) != 0);
    assert(berr[0] != '\0');
    assert(full_monitor_set_bpf("", berr, sizeof(berr)) == 0);

    /* Full 1500-byte Ethernet frame must NOT truncate at 512 bytes */
    unsigned char big_pl[1400];
    memset(big_pl, 'A', sizeof(big_pl));
    big_pl[1399] = 'Z';
    unsigned char big_frame[1600];
    int blen = build_eth_tcp_frame(big_frame, sizeof(big_frame),
                                   "10.0.0.5", "10.0.0.10", 44000, 80, 0x18,
                                   big_pl, sizeof(big_pl));
    assert(blen == 1454);
    PacketRecord big_pkt;
    assert(full_monitor_dissect_frame(1, big_frame, blen, &big_pkt) == 1);
    assert(big_pkt.raw_len == 1454);
    assert(big_pkt.raw_data[1453] == 'Z');

    /* Filtered PCAP export */
    const char *out_pcap = "/tmp/ashwire_test_export.pcap";
    char perr[128] = "";
    assert(siphon_export_pcap(out_pcap, &big_pkt, 1, perr, sizeof(perr)) == 1);
    assert(access(out_pcap, R_OK) == 0);
    unlink(out_pcap);

    /* HTTP + SMB2 Object Carving */
    const char *http_req = "GET /downloads/report.txt HTTP/1.1\r\nHost: srv\r\n\r\n";
    const char *http_res = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\n\r\nSECRET_CARVE_DATA";
    unsigned char f_req[512], f_res[512], f_smb[512];
    int l1 = build_eth_tcp_frame(f_req, sizeof(f_req), "10.0.0.5", "10.0.0.10", 51111, 80, 0x18,
                                 (const unsigned char *)http_req, strlen(http_req));
    int l2 = build_eth_tcp_frame(f_res, sizeof(f_res), "10.0.0.10", "10.0.0.5", 80, 51111, 0x18,
                                 (const unsigned char *)http_res, strlen(http_res));

    /* Synthetic SMB2 READ response (64B header + 16B read resp header + 10B file data) */
    unsigned char smb_pl[94];
    memset(smb_pl, 0, sizeof(smb_pl));
    smb_pl[4] = 0xFE; smb_pl[5] = 'S'; smb_pl[6] = 'M'; smb_pl[7] = 'B';
    smb_pl[16] = 0x08; /* Command = READ */
    smb_pl[20] = 0x01; /* Flags = Response */
    smb_pl[70] = 80;   /* DataOffset = 80 from SMB2 header */
    smb_pl[72] = 10;   /* DataLength = 10 */
    memcpy(smb_pl + 4 + 80, "SMB2_BYTES", 10);
    int l3 = build_eth_tcp_frame(f_smb, sizeof(f_smb), "10.0.0.15", "10.0.0.5", 445, 52222, 0x18,
                                 smb_pl, sizeof(smb_pl));

    PacketRecord carve_pkts[3];
    assert(full_monitor_dissect_frame(1, f_req, l1, &carve_pkts[0]) == 1);
    assert(full_monitor_dissect_frame(1, f_res, l2, &carve_pkts[1]) == 1);
    assert(full_monitor_dissect_frame(1, f_smb, l3, &carve_pkts[2]) == 1);

    CarvedObjectList objs;
    memset(&objs, 0, sizeof(objs));
    assert(object_export_scan_packets(carve_pkts, 3, &objs) == 2);
    assert(strcmp(objs.items[0].protocol, "HTTP") == 0);
    assert(strcmp(objs.items[0].filename, "report.txt") == 0);
    assert(objs.items[0].size == 17);
    assert(memcmp(objs.items[0].data, "SECRET_CARVE_DATA", 17) == 0);
    assert(strcmp(objs.items[1].protocol, "SMB2") == 0);
    assert(objs.items[1].size == 10);
    assert(memcmp(objs.items[1].data, "SMB2_BYTES", 10) == 0);
    object_export_free(&objs);

    /* HTTP gzip Content-Encoding auto-decompression carving test (valid gzip of "HELLO_GZIP_CARVE") */
    static const unsigned char gz_hello[] = {
        0x1f,0x8b,0x08,0x00,0x00,0x00,0x00,0x00,0x02,0xff,
        0xf3,0x70,0xf5,0xf1,0xf1,0x8f,0x77,0x8f,0xf2,0x0c,
        0x88,0x77,0x76,0x0c,0x0a,0x73,0x05,0x00,0x49,0x5d,
        0x31,0x67,0x10,0x00,0x00,0x00
    };
    unsigned char gz_http[256];
    int gh = snprintf((char *)gz_http, sizeof(gz_http),
                      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                      "Content-Encoding: gzip\r\nContent-Length: %zu\r\n\r\n",
                      sizeof(gz_hello));
    memcpy(gz_http + gh, gz_hello, sizeof(gz_hello));
    unsigned char f_gz[512];
    int lgz = build_eth_tcp_frame(f_gz, sizeof(f_gz), "10.0.0.10", "10.0.0.5", 80, 53333, 0x18,
                                  gz_http, (size_t)gh + sizeof(gz_hello));
    PacketRecord gz_pkt;
    assert(full_monitor_dissect_frame(1, f_gz, lgz, &gz_pkt) == 1);
    CarvedObjectList gz_objs;
    memset(&gz_objs, 0, sizeof(gz_objs));
    assert(object_export_scan_packets(&gz_pkt, 1, &gz_objs) == 1);
    assert(gz_objs.items[0].size == 16);
    assert(memcmp(gz_objs.items[0].data, "HELLO_GZIP_CARVE", 16) == 0);
    object_export_free(&gz_objs);

    /* A file after thousands of other connections, as on any busy network */
    const int crowd = 4000;
    PacketRecord *many = (PacketRecord *)calloc((size_t)crowd + 1, sizeof(*many));
    assert(many);
    for (int i = 0; i < crowd; i++) {
        many[i] = gz_pkt;
        snprintf(many[i].dst_port, sizeof(many[i].dst_port), "%d", 10000 + i);
        many[i].raw_data[many[i].raw_len - 1 - (int)sizeof(gz_hello) - gh] = 0;
        memset(many[i].raw_data + many[i].raw_len - (int)sizeof(gz_hello) - gh, 'x', 8);  /* no HTTP answer */
    }
    many[crowd] = gz_pkt;
    assert(object_export_scan_packets(many, crowd + 1, &gz_objs) == 1);
    object_export_free(&gz_objs);
    free(many);

    full_monitor_cleanup();
}

static void test_tls_keylog_and_decrypt(void) {
#ifdef HAVE_OPENSSL
    /* Test NSS SSLKEYLOGFILE parsing */
    const char *kl_path = "/tmp/ashwire_test_keylog.txt";
    FILE *fp = fopen(kl_path, "w");
    assert(fp != NULL);
    fprintf(fp, "# NSS keylog test\n");
    fprintf(fp, "CLIENT_TRAFFIC_SECRET_0 "
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\n");
    fclose(fp);
    assert(tls_keylog_load(kl_path) == 1);
    assert(tls_keylog_count() == 1);
    tls_keylog_cleanup();
    unlink(kl_path);

    /* Encrypt a TLS 1.3 AES-128-GCM record using RFC 8446 HKDF-Expand-Label and decrypt it */
    unsigned char secret[32];
    for (int i = 0; i < 32; i++) secret[i] = (unsigned char)(0xA0 + i);

    /* Derive key (16) and iv (12) identically to RFC 8446 */
    unsigned char key_info[] = { 0, 16, 9, 't','l','s','1','3',' ','k','e','y', 0, 1 };
    unsigned char iv_info[]  = { 0, 12, 8, 't','l','s','1','3',' ','i','v', 0, 1 };
    unsigned char key_full[32], iv_full[32];
    unsigned int klen = 0, ilen = 0;
    assert(HMAC(EVP_sha256(), secret, 32, key_info, sizeof(key_info), key_full, &klen) != NULL);
    assert(HMAC(EVP_sha256(), secret, 32, iv_info,  sizeof(iv_info),  iv_full,  &ilen) != NULL);

    const char *msg = "GET /secret HTTP/1.1\r\n";
    size_t mlen = strlen(msg);
    unsigned char inner[64];
    memcpy(inner, msg, mlen);
    inner[mlen] = 0x17; /* inner content type: Application Data */
    size_t in_len = mlen + 1;

    unsigned char rec_hdr[5] = { 0x17, 0x03, 0x03,
                                 (unsigned char)(((in_len + 16) >> 8) & 0xFF),
                                 (unsigned char)((in_len + 16) & 0xFF) };
    unsigned char ct[128];
    int o1 = 0, o2 = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert(ctx != NULL);
    assert(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1);
    assert(EVP_EncryptInit_ex(ctx, NULL, NULL, key_full, iv_full) == 1);
    assert(EVP_EncryptUpdate(ctx, NULL, &o1, rec_hdr, 5) == 1);
    assert(EVP_EncryptUpdate(ctx, ct, &o1, inner, (int)in_len) == 1);
    assert(EVP_EncryptFinal_ex(ctx, ct + o1, &o2) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct + o1 + o2) == 1);
    EVP_CIPHER_CTX_free(ctx);

    unsigned char plain[128];
    size_t plen = 0;
    uint8_t itype = 0;
    assert(tls13_decrypt_record(0x1301, secret, 32, 0, rec_hdr, ct,
                                (size_t)(o1 + o2 + 16), plain, &plen, &itype) == 0);
    assert(itype == 0x17);
    assert(plen == mlen);
    assert(memcmp(plain, msg, mlen) == 0);
#endif
}

static void test_offline_geoip(void) {
    char country[40] = "", org[64] = "", asn[64] = "";
    assert(atlas_geoip_lookup_offline("1.1.1.1", country, sizeof(country),
                                      org, sizeof(org), asn, sizeof(asn)) == 0);
    /* 1.1.1.1 resolves to AU/Australia in MaxMind GeoLite2 and US in built-in table */
    assert(country[0] != '\0');
    assert(strstr(org, "Cloudflare") != NULL);

    country[0] = org[0] = asn[0] = '\0';
    assert(atlas_geoip_lookup_offline("8.8.8.8", country, sizeof(country),
                                      org, sizeof(org), asn, sizeof(asn)) == 0);
    assert(strcmp(country, "US") == 0 || strstr(country, "United States") != NULL);

    country[0] = org[0] = asn[0] = '\0';
    assert(atlas_geoip_lookup_offline("185.220.101.42", country, sizeof(country),
                                      org, sizeof(org), asn, sizeof(asn)) == 0);
    assert(strcmp(country, "DE") == 0 || strstr(country, "Germany") != NULL);
}

int main(void) {
    platform_init();
    test_sqlite_time_travel();
    test_nvd_recent_and_no_wildcard_kev();
    test_siphon_upgrades();
    test_tls_keylog_and_decrypt();
    test_offline_geoip();
    platform_cleanup();
    printf("[PASS] test_trust_fixes (SQLite history/diff, NVD/KEV fix, SIPHON 2048B/BPF/PCAP/carve/TLS1.3, offline GeoIP)\n");
    return 0;
}
