/*
 * test_warden_fixes.c — Regression tests for Phase 2 WARDEN, Slowscan, Suricata,
 * IPv6 Threat Intel, Remote Flow & K5=A Resolved Triage fixes.
 */
#include "warden.h"
#include "warden_sig.h"
#include "warden_slowscan.h"
#include "device_addr.h"
#include "threat_intel.h"
#include "platform.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_slowscan_rst_and_flow_syn_rst(void) {
    slowscan_reset();
    uint32_t src = 0x0A000005u; /* 10.0.0.5 */
    uint32_t dst = 0x0A00000Au; /* 10.0.0.10 */
    uint32_t who = 0, target = 0;
    uint16_t port = 0;
    SlowScanFinding f;

    /* Exact SLOWSCAN_PORTS (15) probes spread over 1 hour; RST arrives 2ms after SYN */
    double t = 1700000000.0;
    SlowScanKind hit = SLOWSCAN_NONE;
    for (int i = 0; i < SLOWSCAN_PORTS; i++) {
        double ts = t + i * 310.0; /* separate 5-min buckets */
        uint16_t sp = (uint16_t)(40000 + i);
        uint16_t dp = (uint16_t)(1000 + i);
        SlowScanKind k1 = slowscan_feed(src, dst, sp, dp, 0x02, ts, &who, &target, &port, &f);
        assert(k1 == SLOWSCAN_NONE);
        SlowScanKind k2 = slowscan_feed(dst, src, dp, sp, 0x14, ts + 0.002, &who, &target, &port, &f);
        if (k2 != SLOWSCAN_NONE) hit = k2;
    }
    assert(hit == SLOWSCAN_ONE_HOST);
    assert(who == src && target == dst);
    assert(f.failed == SLOWSCAN_PORTS);

    /* Router flows with SYN|RST (0x06) must be REFUSED, not ANSWERED */
    slowscan_reset();
    hit = SLOWSCAN_NONE;
    for (int i = 0; i < SLOWSCAN_PORTS; i++) {
        double ts = t + i * 310.0;
        SlowScanKind k = slowscan_feed_flow(src, dst, (uint16_t)(41000 + i),
                                            (uint16_t)(2000 + i), 0x06, ts,
                                            &who, &target, &port, &f);
        if (k != SLOWSCAN_NONE) hit = k;
    }
    assert(hit == SLOWSCAN_ONE_HOST);
    slowscan_reset();
    printf("[PASS] slowscan exact-threshold RST & SYN|RST router flow\n");
}

static void test_suricata_threshold_limit_and_ipv6_cidr(void) {
    wardensig_lock();
    wardensig_rules_clear();
    int added = wardensig_rules_parse_line(
        "alert tcp 10.0.0.0/8 any -> any 8080 (msg:\"Limit Test\"; content:\"HELLO\"; "
        "threshold: type limit, track by_src, count 2, seconds 60; sid:990001; rev:1;)");
    wardensig_unlock();
    assert(added == 1);

    const uint8_t payload[] = "HELLO WORLD";
    WsPktView pv;
    memset(&pv, 0, sizeof(pv));
    pv.proto = 6;
    pv.src_ip = 0x0A010203u; /* 10.1.2.3 */
    pv.dst_ip = 0x5DB8D822u;
    pv.src_port = 50000;
    pv.dst_port = 8080;
    pv.payload = payload;
    pv.payload_len = (int)strlen((const char *)payload);

    /* type limit count 2 => 1st and 2nd match, 3rd is suppressed */
    assert(wardensig_ext_rule_match(0, &pv) == 1);
    assert(wardensig_ext_rule_match(0, &pv) == 1);
    assert(wardensig_ext_rule_match(0, &pv) == 0);

    /* IPv6 devaddr ID must NOT match an IPv4 CIDR rule */
    devaddr_reset();
    struct in6_addr a6;
    inet_pton(AF_INET6, "2001:db8:cafe::1", &a6);
    pv.src_ip = devaddr_id(a6.s6_addr);
    assert(devaddr_is_id(pv.src_ip));
    assert(wardensig_ext_rule_match(0, &pv) == 0);

    wardensig_lock();
    wardensig_rules_clear();
    wardensig_unlock();
    printf("[PASS] Suricata threshold:type limit & IPv6 CIDR guard\n");
}

static void test_ipv6_spoof_ti_and_binding_protection(void) {
    devaddr_reset();
    threat_intel_init();
    const char *feed = "2001:db8:bad::/48 ; SBL999999\n";
    assert(threat_intel_parse_buffer(TI_FEED_SPAMHAUS6, feed, strlen(feed)) >= 1);

    uint8_t victim_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t att_mac[6]    = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    struct in6_addr c2_ip, vic_ip;
    inet_pton(AF_INET6, "2001:db8:bad::42", &c2_ip);
    inet_pton(AF_INET6, "fe80::1234", &vic_ip);

    /* Even if an attacker sends an NDP NA claiming a known C2 IPv6 address,
     * threat_intel_check_ip() must STILL flag it! */
    devaddr_learn(c2_ip.s6_addr, att_mac);
    uint32_t c2_id = devaddr_id(c2_ip.s6_addr);
    char tsrc[48] = "", tlbl[64] = "";
    assert(threat_intel_check_ip(htonl(c2_id), tsrc, sizeof(tsrc), tlbl, sizeof(tlbl)) == 1);

    /* Existing victim IPv6->MAC binding cannot be silently hijacked by another MAC */
    devaddr_set_ipv4(victim_mac, 0x0A000014u); /* 10.0.0.20 */
    devaddr_set_ipv4(att_mac,    0x0A000063u); /* 10.0.0.99 */
    devaddr_learn(vic_ip.s6_addr, victim_mac);
    assert(devaddr_id(vic_ip.s6_addr) == 0x0A000014u);
    devaddr_learn(vic_ip.s6_addr, att_mac);
    assert(devaddr_id(vic_ip.s6_addr) == 0x0A000014u);

    threat_intel_cleanup();
    devaddr_reset();
    printf("[PASS] IPv6 Threat Intel bypass blocked & binding hijack prevented\n");
}

static void test_mitre_and_resolved_open_alerts(void) {
    char tac[32], mid[16];
    ids_lookup_mitre("Command Execution (cmd.exe)", tac, sizeof(tac), mid, sizeof(mid));
    assert(strcmp(tac, "Execution") == 0);
    ids_lookup_mitre("PowerShell Command", tac, sizeof(tac), mid, sizeof(mid));
    assert(strcmp(tac, "Execution") == 0);
    ids_lookup_mitre("File Access (/etc/passwd)", tac, sizeof(tac), mid, sizeof(mid));
    assert(strcmp(tac, "Collection") == 0);

    ids_init();
    ids_clear_alerts();
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    snprintf(al.sig_name, sizeof(al.sig_name), "Command Execution (cmd.exe)");
    snprintf(al.src_ip, sizeof(al.src_ip), "10.0.0.5");
    snprintf(al.dst_ip, sizeof(al.dst_ip), "10.0.0.10");
    snprintf(al.severity, sizeof(al.severity), "CRITICAL");
    al.score = 9.5;
    int idx = ids_ingest_remote_alert(&al);
    assert(idx >= 0);

    IdsOpenAlerts op;
    ids_get_open_alerts(&op);
    assert(op.total == 1 && op.critical == 1);

    /* K5=A: Marking alert RESOLVED (4) clears it from open alert counters without FALSEPOS */
    assert(ids_set_alert_status(idx, IDS_ALERT_STATUS_RESOLVED) == 1);
    ids_get_open_alerts(&op);
    assert(op.total == 0 && op.critical == 0);

    /* Remote flow ingestion: accumulates packets & does not pollute g_hosts with external IPs */
    ids_clear_host_data();
    ids_ingest_remote_flow("netflow:r1", "10.0.0.5", "93.184.216.34", 51000, 443, 6, 10, 5000);
    ids_ingest_remote_flow("netflow:r1", "10.0.0.5", "93.184.216.34", 51000, 443, 6, 5, 2500);
    IdsFlowSnapshot fsnap[16];
    int fn = ids_get_flows_snapshot(fsnap, 16);
    assert(fn == 1);
    assert(fsnap[0].pkt_count == 15 && fsnap[0].byte_count == 7500);

    ids_cleanup();
    printf("[PASS] MITRE mapping, K5=A Resolved triage & remote flow accumulation\n");
}

int main(void) {
    assert(platform_init() == 0);
    test_slowscan_rst_and_flow_syn_rst();
    test_suricata_threshold_limit_and_ipv6_cidr();
    test_ipv6_spoof_ti_and_binding_protection();
    test_mitre_and_resolved_open_alerts();
    platform_cleanup();
    printf("ALL test_warden_fixes CHECKS PASSED\n");
    return 0;
}
