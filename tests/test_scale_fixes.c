/*
 * test_scale_fixes.c — what large sites depend on:
 *   1. AEGIS never lifts a block, limit or site rule that was set by hand
 *   2. A storyline names the real attacker, and forgets dismissed alerts
 *   3. Zones: ranges, assignment by hand, validation, restart
 */
#include "aegis.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "demo.h"
#include "platform.h"
#include "storage.h"
#include "warden.h"
#include "zones.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PC  "192.168.50.31"
#define MAC "02:00:00:00:00:31"

/* One pending event for PC; approving it runs the real actions. */
static int pending(unsigned actions, const char *domain) {
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.status = AEGIS_EV_PENDING;
    ev.actions = actions;
    ev.rl_down_kbps = 1000;
    ev.rl_up_kbps = 500;
    snprintf(ev.target_ip, sizeof(ev.target_ip), PC);
    snprintf(ev.target_mac, sizeof(ev.target_mac), MAC);
    snprintf(ev.domain, sizeof(ev.domain), "%s", domain ? domain : "");
    aegis_demo_seed_state(AEGIS_MODE_APPROVAL, &ev, 1, NULL, 0, NULL, 0, 1, 1, 0, 0);
    AegisEvent got;
    assert(aegis_get_events(&got, 1) == 1);
    return got.id;
}

static AegisEvent event(void) {
    AegisEvent e;
    assert(aegis_get_events(&e, 1) == 1);
    return e;
}

static void limit_is(int down, int up) {
    ArbiterRateLimitRule r;
    int there = arbiter_ratelimit_get(PC, &r);
    if (!down && !up) { assert(!there); return; }
    assert(there && r.down_kbps == down && r.up_kbps == up);
}

static void test_hand_set_stays(void) {
    demo_set_active(1);   /* no root needed: nothing reaches the network */
    arbiter_init();
    aegis_init();
    arp_block_set_context("eth0", "02:00:00:00:00:05", "192.168.50.1", "02:00:00:00:00:01", "192.168.50.5");

    /* Blocked by hand first, then by AEGIS: the end of the AEGIS action changes nothing. */
    assert(arp_block_set(PC, MAC, 1) == 1);
    assert(aegis_approve_event(pending(AEGIS_ACT_ARP_BLOCK, NULL)) == 1);
    AegisEvent e = event();
    assert(!(e.applied_actions & AEGIS_ACT_ARP_BLOCK) && e.status == AEGIS_EV_EXPIRED);
    assert(strstr(e.outcome, "by hand"));
    aegis_revert_all_active();
    assert(arp_block_is_blocked(PC));
    arp_block_set(PC, MAC, 0);
    assert(!arp_block_is_blocked(PC));

    /* AEGIS alone: still undone. */
    int id = pending(AEGIS_ACT_ARP_BLOCK, NULL);
    assert(aegis_approve_event(id) == 1 && arp_block_is_blocked(PC));
    assert(aegis_revert_event(id) == 1 && !arp_block_is_blocked(PC));

    /* AEGIS first, then "keep blocked": the administrator owns it from then on. */
    id = pending(AEGIS_ACT_ARP_BLOCK, NULL);
    assert(aegis_approve_event(id) == 1);
    arp_block_set(PC, MAC, 1);
    aegis_admin_took_over(AEGIS_ACT_ARP_BLOCK, PC, NULL);
    e = event();
    assert(e.status == AEGIS_EV_EXPIRED && e.expires_ts == 0);
    assert(aegis_revert_event(id) == 0 && arp_block_is_blocked(PC));
    arp_block_set(PC, MAC, 0);

    /* A limit set by hand comes back; while both hold, the stricter one acts. */
    assert(arbiter_ratelimit_set(PC, 8000, 200) == ARB_RL_OK);
    id = pending(AEGIS_ACT_RATE_LIMIT, NULL);
    assert(aegis_approve_event(id) == 1);
    limit_is(1000, 200);
    assert(aegis_revert_event(id) == 1);
    limit_is(8000, 200);
    /* Changed by hand meanwhile: that one stays. */
    id = pending(AEGIS_ACT_RATE_LIMIT, NULL);
    assert(aegis_approve_event(id) == 1);
    assert(arbiter_ratelimit_set(PC, 3000, 3000) == ARB_RL_OK);
    aegis_admin_took_over(AEGIS_ACT_RATE_LIMIT, PC, NULL);
    aegis_revert_event(id);
    limit_is(3000, 3000);
    arbiter_ratelimit_remove(PC);
    id = pending(AEGIS_ACT_RATE_LIMIT, NULL);
    assert(aegis_approve_event(id) == 1);
    limit_is(1000, 500);
    aegis_revert_event(id);
    limit_is(0, 0);

    /* The same site blocked by hand for the same device. */
    assert(arbiter_add_rule(PC, "bad.example", ARB_MODE_SINKHOLE) >= 0);
    id = pending(AEGIS_ACT_ARBITER_BLK, "bad.example");
    assert(aegis_approve_event(id) == 1);
    aegis_revert_event(id);
    assert(arbiter_find_rule(PC, "bad.example") >= 0);
    id = pending(AEGIS_ACT_ARBITER_BLK, "other.example");
    assert(aegis_approve_event(id) == 1 && arbiter_find_rule(PC, "other.example") >= 0);
    aegis_revert_event(id);
    assert(arbiter_find_rule(PC, "other.example") < 0);

    aegis_cleanup();
    arbiter_cleanup();
    printf("  [OK] AEGIS leaves blocks, limits and rules set by hand alone\n");
}

/* The limit AEGIS replaced is remembered in the database, not only in memory. */
static void test_hand_limit_survives_restart(void) {
    demo_set_active(0);
    assert(storage_init_path(":memory:") == 0);
    storage_state_put("limit_by_hand", PC, "8000 200");
    storage_save_ratelimit(PC, 1000, 200);
    StorageAegisEvent se;
    memset(&se, 0, sizeof(se));
    se.id = 7;
    se.created_ts = time(NULL) - 60;
    se.expires_ts = time(NULL) + 600;
    se.status = AEGIS_EV_ACTIVE;
    se.actions = se.applied_actions = AEGIS_ACT_RATE_LIMIT;
    snprintf(se.target_ip, sizeof(se.target_ip), PC);
    assert(storage_upsert_aegis_event(&se) == 0);
    arbiter_init();
    aegis_init();
    assert(aegis_revert_event(7) == 1);
    StorageRateLimit row[2];
    assert(storage_load_ratelimits(row, 2) == 1 && row[0].down_kbps == 8000 && row[0].up_kbps == 200);
    StorageState st;
    assert(storage_state_load("limit_by_hand", PC, &st, 1) == 0);
    aegis_cleanup();
    arbiter_cleanup();
    storage_cleanup();
    printf("  [OK] the earlier limit is back after a restart in between\n");
}

static void alert(const char *sig, const char *sev, const char *src, const char *dst, const char *tactic) {
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "%s", sig);
    snprintf(a.severity, sizeof(a.severity), "%s", sev);
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", src);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", dst);
    snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "%s", tactic);
    snprintf(a.mitre_id, sizeof(a.mitre_id), "T1000");
    a.score = 0.8;
    assert(ids_ingest_remote_alert(&a) >= 0);
}

static IdsStoryline *stories(int want) {
    static IdsStoryline s[IDS_MAX_STORYLINES];
    int n = ids_get_storylines_snapshot(s, IDS_MAX_STORYLINES);
    if (n != want) { fprintf(stderr, "%d stories instead of %d\n", n, want); abort(); }
    return s;
}

static uint64_t seq_of(const char *sig) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++) if (strcmp(a[i].sig_name, sig) == 0) return a[i].alert_seq;
    return 0;
}

static void test_story_root(void) {
    demo_set_active(0);
    ids_init();
    ids_purge_alerts();
    /* A laptop pings the router, then somebody else attacks around it. */
    alert("ICMP Network Sweep (Ping Sweep)", "LOW", "10.7.0.41", "10.7.0.1", "Discovery");
    alert("ARP Spoof / MITM Attack", "CRITICAL", "10.7.0.199", "10.7.0.1", "Credential Access");
    alert("SQL Injection Attempt", "HIGH", "10.7.0.199", "10.7.0.10", "Initial Access");
    /* The victim turns on others, more often than it was attacked itself. */
    alert("SMB Lateral Admin Share", "CRITICAL", "10.7.0.10", "10.7.0.11", "Lateral Movement");
    alert("SMB Lateral Admin Share", "CRITICAL", "10.7.0.10", "10.7.0.12", "Lateral Movement");
    alert("SMB Lateral Admin Share", "CRITICAL", "10.7.0.10", "10.7.0.13", "Lateral Movement");
    IdsStoryline *s = stories(1);
    assert(strcmp(s[0].root_attacker, "10.7.0.199") == 0);
    assert(strncmp(s[0].narrative, "10.7.0.199 ->", 13) == 0);
    assert(s[0].host_count == 7);

    /* The same step again must not make the first attack look late. */
    alert("SQL Injection Attempt", "HIGH", "10.7.0.199", "10.7.0.10", "Initial Access");
    assert(strcmp(stories(1)[0].root_attacker, "10.7.0.199") == 0);

    /* Dismissed: the laptop leaves the story. Reopened: it is back. */
    uint64_t ping = seq_of("ICMP Network Sweep (Ping Sweep)");
    assert(ids_set_alert_status_by_seq(ping, IDS_ALERT_STATUS_FALSEPOS) == 1);
    s = stories(1);
    assert(s[0].host_count == 6);
    for (int i = 0; i < s[0].host_count; i++) assert(strcmp(s[0].hosts[i], "10.7.0.41") != 0);
    assert(ids_set_alert_status_by_seq(ping, IDS_ALERT_STATUS_NEW) == 1);
    assert(stories(1)[0].host_count == 7);

    /* One attacker, a whole floor: the count says that there are more. */
    ids_purge_alerts();
    for (int i = 1; i <= 100; i++) {
        char dst[32];
        snprintf(dst, sizeof(dst), "10.8.0.%d", i);
        alert("SMB Brute Force / Auth Spray", "HIGH", "10.8.0.250", dst, "Credential Access");
    }
    s = stories(1);
    assert(strcmp(s[0].root_attacker, "10.8.0.250") == 0);
    assert(s[0].host_count == IDS_STORY_MAX_HOSTS && s[0].hosts_more && strstr(s[0].narrative, "64+ hosts"));

    /* The only alert of a story dismissed: no story. */
    ids_purge_alerts();
    alert("SQL Injection Attempt", "HIGH", "10.9.0.2", "10.9.0.3", "Initial Access");
    assert(ids_set_alert_status_by_seq(seq_of("SQL Injection Attempt"), IDS_ALERT_STATUS_FALSEPOS) == 1);
    stories(0);
    printf("  [OK] storylines name the attacker and forget dismissed alerts\n");
}

static int save(int id, const char *name, int level, const char *r1, const char *r2, char *err) {
    Zone z = {.id = id, .level = level};
    snprintf(z.name, sizeof(z.name), "%s", name);
    snprintf(z.building, sizeof(z.building), "Main");
    if (r1) snprintf(z.range[z.range_n++], ZONE_RANGE_LEN, "%s", r1);
    if (r2) snprintf(z.range[z.range_n++], ZONE_RANGE_LEN, "%s", r2);
    return zones_save(&z, err, 160);
}

static void test_zones(void) {
    char err[160];
    Zone z[4];
    int hand;
    demo_set_active(0);
    assert(storage_init_path(":memory:") == 0);
    zones_reload();
    assert(zones_of("10.0.2.9", "", NULL) == 0);
    int floor1 = save(0, "Sales", 1, "10.0.0.0/16", "2001:db8:1::/64", err);
    int floor2 = save(0, "Finance", 2, "10.0.2.77/25", NULL, err);
    assert(floor1 > 0 && floor2 > 0 && floor1 != floor2);
    assert(zones_list(z, 4) == 2 && z[0].id == floor2 && strcmp(z[0].range[0], "10.0.2.0/25") == 0);   /* top floor first */
    assert(zones_of("10.0.2.9", "", &hand) == floor2 && !hand);      /* the narrower range */
    assert(zones_of("10.0.2.200", "", NULL) == floor1);
    assert(zones_of("2001:db8:1::5", "", NULL) == floor1);
    assert(zones_of("2001:db8:2::5", "", NULL) == 0 && zones_of("192.168.1.1", "", NULL) == 0 && zones_of("", "", NULL) == 0);

    /* Refused, with a reason */
    assert(save(0, "  ", 0, NULL, NULL, err) == -1 && err[0]);
    assert(save(0, "finance", 3, NULL, NULL, err) == -1 && strstr(err, "already"));
    assert(save(0, "IT", 3, "10.0.2.0/25", NULL, err) == -1 && strstr(err, "Finance"));
    assert(save(0, "IT", 3, "10.0.2.0/33", NULL, err) == -1 && save(0, "IT", 3, "10.0.2.0/", NULL, err) == -1);
    assert(save(0, "IT", 3, "office", NULL, err) == -1 && save(0, "IT", 3, "10.0.2.0/0", NULL, err) == -1);
    assert(save(0, "IT", 999, NULL, NULL, err) == -1 && save(77, "IT", 1, NULL, NULL, err) == -1);

    /* By hand wins over the ranges and follows the MAC address */
    assert(zones_assign("aa:bb:cc:00:00:01", floor1) == 0);
    assert(zones_of("10.0.2.9", "AA:BB:CC:00:00:01", &hand) == floor1 && hand);
    assert(zones_assign("aa:bb:cc:00:00:01", 99) == -1 && zones_assign("nonsense", floor1) == -1);
    for (int i = 0; i < 500; i++) {   /* any order */
        char mac[18];
        snprintf(mac, sizeof(mac), "02:00:00:00:%02x:%02x", (i * 7919 % 500) >> 8, (i * 7919 % 500) & 255);
        assert(zones_assign(mac, i % 2 ? floor1 : floor2) == 0);
    }
    assert(zones_of("1.1.1.1", "02:00:00:00:01:F3", &hand) > 0 && hand);

    /* A tab in a name cannot break the stored row; everything is there after a restart */
    assert(save(floor2, "Fin\tance  desk", 2, "10.0.2.0/25", NULL, err) == floor2);
    zones_reload();
    assert(zones_list(z, 4) == 2 && strcmp(z[0].name, "Fin ance desk") == 0 && strcmp(z[0].building, "Main") == 0 && z[0].level == 2);
    assert(zones_of("10.0.2.9", "aa:bb:cc:00:00:01", &hand) == floor1 && hand);
    assert(zones_of("1.1.1.1", "02:00:00:00:01:f3", &hand) > 0 && hand);

    assert(zones_assign("AA:BB:CC:00:00:01", 0) == 0);
    assert(zones_of("10.0.2.9", "aa:bb:cc:00:00:01", &hand) == floor2 && !hand);
    assert(zones_delete(floor1) == 1 && zones_delete(floor1) == 0);
    zones_reload();
    assert(zones_of("10.0.9.9", "", NULL) == 0 && zones_list(z, 4) == 1);
    storage_cleanup();
    printf("  [OK] zones: ranges, by hand, validation, restart\n");
}

int main(void) {
    platform_init();
    printf("Running large site regression tests...\n");
    test_hand_set_stays();
    test_hand_limit_survives_restart();
    test_story_root();
    test_zones();
    platform_cleanup();
    printf("ALL LARGE SITE TESTS PASSED!\n");
    return 0;
}
