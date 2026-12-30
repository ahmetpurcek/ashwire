/*
 * test_siphon_fixes.c — Regression tests for Phase 1 SIPHON, Capture & Scope fixes:
 *   1) DLT_RAW IPv4 & IPv6 dissection (VPN/TUN interfaces)
 *   2) DLT_LINUX_SLL2 dissection ("any" interface on libpcap >= 1.10)
 *   3) Ring buffer > 2,000 packets: full_monitor_get_packets() offset &
 *      full_monitor_get_packet_by_num() lookup across entire ring
 *   4) Per-device redirect preservation in passive mode
 */
#include "siphon.h"
#include "scope_manager.h"
#include "app_config.h"
#include "platform.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifndef DLT_RAW
#define DLT_RAW 12
#endif
#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

static void test_dlt_raw_v4_and_v6(void) {
    /* Raw IPv4 TCP packet (no Ethernet header): 10.1.2.3:54321 -> 93.184.216.34:443 */
    unsigned char raw4[40];
    memset(raw4, 0, sizeof(raw4));
    raw4[0] = 0x45; /* IPv4, IHL=5 */
    raw4[2] = 0x00; raw4[3] = 40;
    raw4[8] = 64;   /* TTL */
    raw4[9] = 6;    /* TCP */
    raw4[12] = 10; raw4[13] = 1; raw4[14] = 2; raw4[15] = 3;
    raw4[16] = 93; raw4[17] = 184; raw4[18] = 216; raw4[19] = 34;
    raw4[20] = 0xD4; raw4[21] = 0x31; /* sport 54321 */
    raw4[22] = 0x01; raw4[23] = 0xBB; /* dport 443 */
    raw4[32] = 0x50; /* data offset 5 */
    raw4[33] = 0x02; /* SYN */

    PacketRecord pkt;
    assert(full_monitor_dissect_frame(DLT_RAW, raw4, sizeof(raw4), &pkt) == 1);
    assert(strcmp(pkt.src_ip, "10.1.2.3") == 0);
    assert(strcmp(pkt.dst_ip, "93.184.216.34") == 0);
    assert(strcmp(pkt.src_port, "54321") == 0);
    assert(strcmp(pkt.dst_port, "443") == 0);

    /* Raw IPv6 UDP packet (no Ethernet header): 2001:db8::1 -> 2001:db8::2 */
    unsigned char raw6[48];
    memset(raw6, 0, sizeof(raw6));
    raw6[0] = 0x60; /* IPv6 */
    raw6[4] = 0x00; raw6[5] = 8; /* payload len */
    raw6[6] = 17;   /* UDP */
    raw6[7] = 64;   /* hop limit */
    raw6[8] = 0x20; raw6[9] = 0x01; raw6[10] = 0x0d; raw6[11] = 0xb8; raw6[23] = 0x01;
    raw6[24] = 0x20; raw6[25] = 0x01; raw6[26] = 0x0d; raw6[27] = 0xb8; raw6[39] = 0x02;
    raw6[40] = 0x04; raw6[41] = 0xD2; /* sport 1234 */
    raw6[42] = 0x00; raw6[43] = 0x35; /* dport 53 */
    raw6[44] = 0x00; raw6[45] = 8;

    assert(full_monitor_dissect_frame(DLT_RAW, raw6, sizeof(raw6), &pkt) == 1);
    assert(strcmp(pkt.src_ip, "2001:db8::1") == 0);
    assert(strcmp(pkt.dst_ip, "2001:db8::2") == 0);
    assert(strcmp(pkt.dst_port, "53") == 0);
    printf("[PASS] DLT_RAW IPv4 & IPv6 dissection\n");
}

static void test_dlt_sll2(void) {
    unsigned char sll2[20 + 40];
    memset(sll2, 0, sizeof(sll2));
    sll2[0] = 0x08; sll2[1] = 0x00; /* IPv4 ethertype */
    sll2[10] = 4; /* PACKET_OUTGOING */
    unsigned char *ip = sll2 + 20;
    ip[0] = 0x45; ip[3] = 40; ip[8] = 64; ip[9] = 6;
    ip[12] = 192; ip[13] = 168; ip[14] = 1; ip[15] = 10;
    ip[16] = 192; ip[17] = 168; ip[18] = 1; ip[19] = 1;
    ip[20] = 0x10; ip[21] = 0x00;
    ip[22] = 0x00; ip[23] = 0x50;
    ip[32] = 0x50; ip[33] = 0x02;

    PacketRecord pkt;
    assert(full_monitor_dissect_frame(DLT_LINUX_SLL2, sll2, sizeof(sll2), &pkt) == 1);
    assert(strcmp(pkt.src_ip, "192.168.1.10") == 0);
    assert(strcmp(pkt.dst_ip, "192.168.1.1") == 0);
    assert(strcmp(pkt.src_mac, "(us)") == 0);
    printf("[PASS] DLT_LINUX_SLL2 dissection\n");
}

static void test_ring_offset_and_lookup_over_2000(void) {
    full_monitor_init();
    full_monitor_set_ring_capacity(4096);
    full_monitor_clear();

    unsigned char frame[54];
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08; frame[13] = 0x00;
    frame[14] = 0x45; frame[17] = 40; frame[22] = 64; frame[23] = 6;
    frame[26] = 10; frame[27] = 0; frame[28] = 0; frame[29] = 5;
    frame[30] = 10; frame[31] = 0; frame[32] = 0; frame[33] = 1;
    frame[34] = 0xC0; frame[35] = 0x01;
    frame[36] = 0x00; frame[37] = 0x50;
    frame[46] = 0x50; frame[47] = 0x10;

    for (int i = 0; i < 2500; i++) {
        frame[35] = (unsigned char)(i & 0xFF);
        assert(full_monitor_feed_frame(1, frame, sizeof(frame), sizeof(frame), 1700000000.0 + i * 0.01, NULL) == 1);
    }

    assert(full_monitor_packet_count() == 2500);

    /* Lookup packet #1 (beyond old 2000 cap!) and packet #2500 */
    PacketRecord p1, p2500;
    assert(full_monitor_get_packet_by_num(1, &p1) == 1);
    assert(p1.packet_number == 1);
    assert(full_monitor_get_packet_by_num(2500, &p2500) == 1);
    assert(p2500.packet_number == 2500);
    assert(full_monitor_get_packet_by_num(99999, &p1) == 0);

    /* Offset pagination from tail */
    PacketRecord page[10];
    int got0 = full_monitor_get_packets(page, 10, 0);
    assert(got0 == 10);
    assert(page[0].packet_number == 2491 && page[9].packet_number == 2500);

    int got10 = full_monitor_get_packets(page, 10, 10);
    assert(got10 == 10);
    assert(page[0].packet_number == 2481 && page[9].packet_number == 2490);

    int got_old = full_monitor_get_packets(page, 10, 2495);
    assert(got_old == 5);
    assert(page[0].packet_number == 1 && page[4].packet_number == 5);

    full_monitor_cleanup();
    printf("[PASS] full_monitor ring offset & by-num lookup > 2000 packets\n");
}

static void test_passive_per_device_redirect_preserved(void) {
    ash_set_config_dir("/tmp/ashwire_test_siphon_cfg");
    ash_config_init();
    ash_settings_set("capture_mode", "passive");
    scope_init();
    scope_clear();

    assert(scope_capture_policy() == CAPTURE_PASSIVE);
    assert(scope_redirect_wanted() == 0);
    assert(scope_set_redirect("192.168.10.42", 1) == 0);
    assert(scope_redirect_wanted() == 1);

    scope_clear_redirects();
    assert(scope_redirect_wanted() == 0);
    scope_cleanup();
    ash_set_config_dir(NULL);
    printf("[PASS] passive mode per-device redirect flag preservation\n");
}

int main(void) {
    assert(platform_init() == 0);
    test_dlt_raw_v4_and_v6();
    test_dlt_sll2();
    test_ring_offset_and_lookup_over_2000();
    test_passive_per_device_redirect_preserved();
    platform_cleanup();
    printf("ALL test_siphon_fixes CHECKS PASSED\n");
    return 0;
}
