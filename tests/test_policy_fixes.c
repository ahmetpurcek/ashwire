/*
 * test_policy_fixes.c — Phase 3 regression tests:
 *   1. QUIC ICMP Port Unreachable valid RFC 1071 checksum
 *   2. IPv6 DNS AAAA (::) & HTTPS (QTYPE 65 empty NOERROR) sinkhole frames
 *   3. Shared CDN IP refcounting in ARBITER firewall table
 *   4. ARP Block non-root refusal, local_ip self-block guard & IPv6 support
 *   5. AEGIS SQLite 300+ event newest-first reload, webhook_auth preservation,
 *      wildcard rule protection on revert, and MAC safelist guard
 */
#include "arbiter.h"
#include "arbiter_backend.h"
#include "aegis.h"
#include "arp_block.h"
#include "demo.h"
#include "notifier.h"
#include "platform.h"
#include "raw_inject.h"
#include "storage.h"
#include "warden.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char frames[8][512];
    int           lens[8];
    int           count;
} SinkCap;

static int test_sink(void *ud, const unsigned char *frame, int len) {
    SinkCap *sc = (SinkCap *)ud;
    if (sc->count < 8 && len > 0 && len <= 512) {
        memcpy(sc->frames[sc->count], frame, (size_t)len);
        sc->lens[sc->count] = len;
        sc->count++;
    }
    return 0;
}

static void test_quic_icmp_checksum_and_ipv6_sinkhole(void) {
    demo_set_active(1);
    arbiter_init();

    SinkCap cap;
    memset(&cap, 0, sizeof(cap));
    arbiter_set_test_sink(test_sink, &cap);
    arbiter_set_test_iface_ok(1);
    unsigned char own_mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    arbiter_set_own_mac(own_mac);

    assert(arbiter_add_rule("*", "blocked.example", ARB_MODE_BOTH) >= 0);

    /* 1. IPv4 QUIC packet -> ICMP Type 3 Code 3 with VALID non-zero checksum (verify sum==0) */
    PacketRecord qp;
    memset(&qp, 0, sizeof(qp));
    snprintf(qp.src_mac, sizeof(qp.src_mac), "aa:bb:cc:dd:ee:01");
    snprintf(qp.src_ip, sizeof(qp.src_ip), "192.168.50.25");
    snprintf(qp.dst_ip, sizeof(qp.dst_ip), "198.51.100.7");
    snprintf(qp.src_port, sizeof(qp.src_port), "51234");
    snprintf(qp.dst_port, sizeof(qp.dst_port), "443");
    snprintf(qp.app_domain, sizeof(qp.app_domain), "blocked.example");
    qp.domain_kind = DOMAIN_KIND_QUIC;
    qp.layer_count = 1;
    qp.layers[0].type = LAYER_UDP;
    arbiter_observe(&qp);

    assert(cap.count == 1);
    const unsigned char *f = cap.frames[0];
    int flen = cap.lens[0];
    assert(flen >= 14 + 20 + 8 + 28);
    assert(f[12] == 0x08 && f[13] == 0x00); /* IPv4 */
    assert(f[14 + 9] == 1);                /* ICMP */
    const unsigned char *icmp = f + 14 + 20;
    int icmp_len = flen - 34;
    assert(icmp[0] == 3 && icmp[1] == 3);  /* Dest Unreachable / Port Unreachable */
    /* RFC 1071 checksum verification over entire ICMP message must yield 0 */
    assert(ri_checksum16(icmp, icmp_len) == 0);
    assert(icmp[2] != 0 || icmp[3] != 0);

    /* 2. IPv6 DNS AAAA query -> IPv6 response with TYPE AAAA (28), RDLENGTH 16, :: */
    cap.count = 0;
    PacketRecord dp;
    memset(&dp, 0, sizeof(dp));
    snprintf(dp.src_mac, sizeof(dp.src_mac), "aa:bb:cc:dd:ee:01");
    snprintf(dp.src_ip, sizeof(dp.src_ip), "2001:db8:50::10");
    snprintf(dp.dst_ip, sizeof(dp.dst_ip), "2001:db8:50::1");
    snprintf(dp.src_port, sizeof(dp.src_port), "53001");
    snprintf(dp.dst_port, sizeof(dp.dst_port), "53");
    snprintf(dp.app_domain, sizeof(dp.app_domain), "blocked.example");
    dp.domain_kind = DOMAIN_KIND_DNS;
    dp.layer_count = 1;
    dp.layers[0].type = LAYER_UDP;
    /* Minimal DNS AAAA query for blocked.example */
    const unsigned char q_aaaa[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7,'b','l','o','c','k','e','d', 7,'e','x','a','m','p','l','e', 0,
        0x00, 0x1C, 0x00, 0x01 /* QTYPE=AAAA(28), QCLASS=IN */
    };
    memcpy(dp.dns_msg, q_aaaa, sizeof(q_aaaa));
    dp.dns_msg_len = (int)sizeof(q_aaaa);
    arbiter_observe(&dp);

    assert(cap.count == 1);
    f = cap.frames[0];
    assert(f[12] == 0x86 && f[13] == 0xDD); /* IPv6 */
    assert(f[14 + 6] == 17);                /* UDP */
    const unsigned char *dns = f + 14 + 40 + 8;
    assert(dns[6] == 0x00 && dns[7] == 0x01); /* ANCOUNT = 1 */
    const unsigned char *ans = dns + sizeof(q_aaaa);
    assert(ans[2] == 0x00 && ans[3] == 0x1C); /* TYPE AAAA */
    assert(ans[10] == 0x00 && ans[11] == 0x10); /* RDLENGTH 16 */
    for (int i = 0; i < 16; i++) assert(ans[12 + i] == 0); /* :: */

    /* 3. DNS HTTPS (QTYPE 65) query -> empty NOERROR (ANCOUNT = 0) */
    cap.count = 0;
    dp.dns_msg[sizeof(q_aaaa) - 4] = 0x00;
    dp.dns_msg[sizeof(q_aaaa) - 3] = 0x41; /* QTYPE=HTTPS(65) */
    arbiter_observe(&dp);
    assert(cap.count == 1);
    dns = cap.frames[0] + 14 + 40 + 8;
    assert(dns[6] == 0x00 && dns[7] == 0x00); /* ANCOUNT = 0 */

    /* 4. Shared CDN IP refcounting across two domain rules */
    arbiter_fw_clear();
    assert(arbiter_fw_block_ip("192.168.50.25", "198.51.100.99", "192.168.50.25", "site1.example") == 0);
    assert(arbiter_fw_block_ip("192.168.50.25", "198.51.100.99", "192.168.50.25", "site2.example") == 0);
    ArbiterStats st;
    arbiter_get_stats(&st);
    assert(st.fw_ip_rules == 2);
    arbiter_fw_unblock_domain("192.168.50.25", "site1.example");
    arbiter_get_stats(&st);
    assert(st.fw_ip_rules == 1); /* site2 still holds the shared CDN IP */
    arbiter_fw_unblock_domain("192.168.50.25", "site2.example");
    arbiter_get_stats(&st);
    assert(st.fw_ip_rules == 0);

    arbiter_cleanup();
    printf("  [OK] QUIC ICMP checksum, IPv6 AAAA/HTTPS sinkhole, and shared CDN IP refcounting\n");
}

static void test_arp_block_guards(void) {
    /* Non-demo with engine_ok==0 must fail cleanly instead of faking success */
    demo_set_active(0);
    arp_block_set_context("eth0", "02:00:00:00:00:01", "192.168.50.1", "02:00:00:00:00:fe", "192.168.50.5");
    assert(arp_block_engine_ok() == 0);
    assert(arp_block_set("192.168.50.42", "aa:bb:cc:dd:ee:42", 1) == -1);

    /* Demo mode (engine_ok==1): gateway and local_ip self-block must be rejected; IPv6 must work */
    demo_set_active(1);
    arp_block_init();
    arp_block_set_context("eth0", "02:00:00:00:00:01", "192.168.50.1", "02:00:00:00:00:fe", "192.168.50.5");
    assert(arp_block_set("192.168.50.1", "", 1) == -1);
    assert(arp_block_set("192.168.50.5", "", 1) == -1);
    assert(arp_block_set("2001:db8:50::42", "aa:bb:cc:dd:ee:42", 1) == 1);
    assert(arp_block_is_blocked("2001:db8:50::42") == 1);
    assert(arp_block_set("2001:db8:50::42", "", 0) == 1);
    assert(arp_block_is_blocked("2001:db8:50::42") == 0);

    /* Empty gateway_mac refresh must NOT wipe existing valid gateway_mac */
    arp_block_set_context("eth0", "02:00:00:00:00:01", "192.168.50.1", "", "192.168.50.5");
    ArpBlockSnapshot *snap = (ArpBlockSnapshot *)calloc(1, sizeof(*snap));
    assert(snap != NULL);
    arp_block_get_snapshot(snap);
    assert(strcmp(snap->gateway_mac, "02:00:00:00:00:fe") == 0);
    free(snap);

    arp_block_cleanup();
    printf("  [OK] ARP Block non-root refusal, self-block guard, gateway MAC preservation & IPv6\n");
}

static void test_aegis_persistence_and_safeguards(void) {
    demo_set_active(0);
    assert(storage_init_path(":memory:") == 0);

    /* Insert 300 events into SQLite -> reload must return newest 256 (ids 45..300), not oldest 1..256! */
    for (int i = 1; i <= 300; i++) {
        StorageAegisEvent se;
        memset(&se, 0, sizeof(se));
        se.id = i;
        se.created_ts = 1700000000 + i;
        se.status = AEGIS_EV_SIMULATED;
        snprintf(se.rule_name, sizeof(se.rule_name), "Rule %d", i);
        snprintf(se.webhook_auth, sizeof(se.webhook_auth), "secret-%d", i);
        assert(storage_upsert_aegis_event(&se) == 0);
    }
    StorageAegisEvent *loaded = (StorageAegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(*loaded));
    assert(loaded != NULL);
    int n = storage_load_aegis_events(loaded, AEGIS_MAX_EVENTS);
    assert(n == AEGIS_MAX_EVENTS);
    assert(loaded[0].id == 300 - AEGIS_MAX_EVENTS + 1);
    assert(loaded[n - 1].id == 300);
    assert(strcmp(loaded[n - 1].webhook_auth, "secret-300") == 0);
    free(loaded);

    /* AEGIS rule edit with blank webhook_auth must preserve saved secret */
    demo_set_active(1);
    arbiter_init();
    aegis_init();
    AegisRule r;
    memset(&r, 0, sizeof(r));
    snprintf(r.name, sizeof(r.name), "WH Preserve");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_IDS_ALERT;
    r.actions = AEGIS_ACT_WEBHOOK;
    snprintf(r.webhook_url, sizeof(r.webhook_url), "https://example.invalid/hook");
    snprintf(r.webhook_auth, sizeof(r.webhook_auth), "top-secret-token");
    int rid = aegis_upsert_rule(&r);
    assert(rid > 0);
    r.id = rid;
    r.webhook_auth[0] = '\0'; /* simulate UI edit leaving secret field blank */
    assert(aegis_upsert_rule(&r) == rid);
    AegisRule all[AEGIS_MAX_RULES];
    int rn = aegis_get_rules(all, AEGIS_MAX_RULES);
    int found = 0;
    for (int i = 0; i < rn; i++) {
        if (all[i].id == rid) {
            assert(strcmp(all[i].webhook_auth, "top-secret-token") == 0);
            found = 1;
        }
    }
    assert(found);

    /* Reverting an AEGIS per-host block must NOT delete a manual '*' wildcard Arbiter rule */
    assert(arbiter_add_rule("*", "evil.example", ARB_MODE_BOTH) >= 0);
    assert(arbiter_add_rule("192.168.50.77", "evil.example", ARB_MODE_BOTH) >= 0);
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.id = 999;
    ev.status = AEGIS_EV_ACTIVE;
    ev.actions = AEGIS_ACT_ARBITER_BLK;
    ev.applied_actions = AEGIS_ACT_ARBITER_BLK;
    snprintf(ev.target_ip, sizeof(ev.target_ip), "192.168.50.77");
    snprintf(ev.domain, sizeof(ev.domain), "evil.example");
    aegis_demo_seed_state(AEGIS_MODE_AUTO, &ev, 1, NULL, 0, NULL, 0, 1, 1, 0, 0);
    AegisEvent evs[4];
    assert(aegis_get_events(evs, 4) == 1);
    assert(aegis_revert_event(evs[0].id) == 1);
    assert(arbiter_find_rule("192.168.50.77", "evil.example") < 0); /* AEGIS rule removed */
    assert(arbiter_find_rule("*", "evil.example") >= 0);           /* Manual wildcard preserved! */

    aegis_cleanup();
    arbiter_cleanup();
    storage_cleanup();
    printf("  [OK] AEGIS 300+ event newest reload, webhook_auth preserve & wildcard rule protection\n");
}

/* A rule added while blocking is paused waits: it may not reach the firewall before it is resumed. */
static void test_rule_added_while_paused(void) {
    demo_set_active(1);
    arbiter_init();
    ArbiterStats st;
    arbiter_get_stats(&st);
    unsigned long before = st.fw_dns_rules;
    arbiter_set_enabled(0);
    assert(arbiter_add_rule("10.77.0.9", "paused.example", ARB_MODE_BOTH) >= 0);
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules + st.fw_ip_rules == 0);
    arbiter_set_enabled(1);
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules > before);
    assert(arbiter_observation_count() == 0);
    arbiter_cleanup();
    demo_set_active(0);
    printf("  [OK] A rule added while blocking is paused does not reach the firewall\n");
}

/* AEGIS blocks a site while the blocks are paused: only that one works, the others stay paused. */
static void test_aegis_blocks_during_a_pause(void) {
    demo_set_active(1);
    arbiter_init();
    aegis_init();
    ArbiterStats st;
    ArbiterRule r;
    assert(arbiter_add_rule("10.77.0.9", "hand.example", ARB_MODE_BOTH) >= 0);
    assert(arbiter_add_rule("10.77.0.9", "both.example", ARB_MODE_BOTH) >= 0);
    arbiter_set_enabled(0);
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules + st.fw_ip_rules == 0 && !arbiter_has_host_policy("10.77.0.9"));

    AegisEvent ev[2], got[4];
    memset(ev, 0, sizeof(ev));
    for (int i = 0; i < 2; i++) {
        ev[i].id = 501 + i;
        ev[i].status = AEGIS_EV_PENDING;
        ev[i].actions = AEGIS_ACT_ARBITER_BLK;
        snprintf(ev[i].target_ip, sizeof(ev[i].target_ip), "10.77.0.9");
        snprintf(ev[i].domain, sizeof(ev[i].domain), i ? "both.example" : "attack.example");
    }
    aegis_demo_seed_state(AEGIS_MODE_AUTO, ev, 2, NULL, 0, NULL, 0, 1, 1, 0, 0);
    int n = aegis_get_events(got, 4), a = -1, b = -1;
    for (int i = 0; i < n; i++) if (!strcmp(got[i].domain, "both.example")) b = got[i].id; else a = got[i].id;
    assert(n == 2 && aegis_approve_event(a) == 1);

    assert(!arbiter_is_enabled());                                       /* the pause of the person holds */
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules == 1 && arbiter_has_host_policy("10.77.0.9"));  /* one rule, and not three */
    assert(arbiter_get_rule(arbiter_find_rule("10.77.0.9", "attack.example"), &r) == 0 && r.over_pause);
    assert(arbiter_get_rule(arbiter_find_rule("10.77.0.9", "hand.example"), &r) == 0 && !r.over_pause);

    /* a paused rule of the person that AEGIS needs works again, and is not taken away as if it were its own */
    assert(aegis_approve_event(b) == 1);
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules == 2 && arbiter_find_rule("10.77.0.9", "both.example") >= 0);

    assert(aegis_revert_event(a) == 1);
    assert(arbiter_find_rule("10.77.0.9", "attack.example") < 0 && !arbiter_is_enabled());
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules == 1);

    arbiter_set_enabled(0);                                              /* paused again: now really all */
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules == 0);
    arbiter_set_enabled(1);                                              /* resumed: all, as before */
    arbiter_get_stats(&st);
    assert(st.fw_dns_rules == 2);
    assert(arbiter_add_rule_now("10.77.0.9", "plain.example", ARB_MODE_RST) >= 0);
    assert(arbiter_get_rule(arbiter_find_rule("10.77.0.9", "plain.example"), &r) == 0 && !r.over_pause && r.mode == ARB_MODE_RST);
    aegis_cleanup();
    arbiter_cleanup();
    demo_set_active(0);
    printf("  [OK] AEGIS blocks one site during a pause, the paused ones stay paused\n");
}

int main(void) {
    platform_init();
    printf("Running Phase 3 Policy & Enforcement regression tests...\n");
    test_quic_icmp_checksum_and_ipv6_sinkhole();
    test_arp_block_guards();
    test_aegis_persistence_and_safeguards();
    test_rule_added_while_paused();
    test_aegis_blocks_during_a_pause();
    platform_cleanup();
    printf("ALL PHASE 3 POLICY FIX TESTS PASSED!\n");
    return 0;
}
