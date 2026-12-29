/*
 * AEGIS across engine lifetimes. Each lab_boot() is a separate process that
 * shares only the config and data directories with the previous one.
 */
#include "lab.h"
#include "lab_traffic.h"
#include "lab_wire.h"

#include "aegis.h"
#include "app_config.h"
#include "arbiter.h"
#include "arp_block.h"
#include "platform.h"
#include "restore.h"
#include "scope_manager.h"
#include "siphon.h"
#include "siphon_replay.h"
#include "storage.h"

#include <stdio.h>
#include <string.h>

static ScanResults g_scan;
static AegisEvent  g_ev[AEGIS_MAX_EVENTS];
static const LabHost *g_bad;                 /* attacker of the current pair of boots */

static const AegisEvent *event_for(const char *ip, const char *rule) {
    int n = aegis_get_events(g_ev, AEGIS_MAX_EVENTS);
    for (int i = 0; i < n; i++)
        if (!strcmp(g_ev[i].target_ip, ip) && strstr(g_ev[i].rule_name, rule)) return &g_ev[i];
    return NULL;
}

static int spoof_alert_for(const char *ip) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++)
        if (strstr(a[i].sig_name, "ARP Spoof") && !strcmp(a[i].src_ip, ip)) return 1;
    return 0;
}

/* 8 devices on day one, a TV plugged in while the engine runs. */
static void boot_first(void) {
    lab_office_scan(&g_scan, H_TV);
    lab_engine_set_devices(&g_scan);
    AegisStats st;
    aegis_get_stats(&st);
    LAB_CHECK(st.mode == AEGIS_MODE_DRYRUN && st.baseline_count == H_TV,
              "default mode is dry-run, baseline learned %d devices", st.baseline_count);
    lab_office_scan(&g_scan, H_CAMERA);
    lab_engine_set_devices(&g_scan);
    LAB_CHECK(event_for(lab_office[H_TV].ip, "New Device") != NULL,
              "control: a TV joining while the engine runs is reported");
}

/* While the engine was off somebody connected a camera. */
static void boot_after_downtime(void) {
    lab_office_scan(&g_scan, H_DC);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    LAB_CHECK(event_for(lab_office[H_TV].ip, "New Device") != NULL, "yesterday's event was restored from disk");
    LAB_KNOWN_DEFECT("AEGIS-DOWNTIME", event_for(lab_office[H_CAMERA].ip, "New Device") != NULL,
                     "camera that joined during downtime (%s) was silently added to the trusted baseline",
                     lab_office[H_CAMERA].mac);
}

static void boot_quarantine(void) {
    const LabHost *bad = g_bad, *victim = &lab_office[H_LAPTOP1];
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    aegis_set_mode(AEGIS_MODE_AUTO);

    /* Attacker first talks normally, then claims to be the gateway. */
    LabCap *c = lab_cap_new(0, 21);
    double t = (double)time(NULL) - 30;
    for (int i = 0; i < 5; i++) {
        lab_arp(c, t + i, 1, bad->mac, bad->ip, "00:00:00:00:00:00", lab_office[H_GW].ip);
        lab_dns(c, t + i + 0.1, bad->ip, lab_office[H_GW].ip, "www.google.com", "198.18.0.10");
    }
    for (int i = 0; i < 10; i++)
        lab_arp(c, t + 10 + i, 2, bad->mac, lab_office[H_GW].ip, victim->mac, victim->ip);
    char path[320];
    lab_path(path, sizeof(path), "mitm.pcap");
    lab_cap_write(c, path);
    SiphonReplayStats st;
    siphon_replay_file(path, 0, 1, &st);
    LAB_CHECK(spoof_alert_for(bad->ip),
              "impersonation of the gateway attributed to %s", bad->ip);
    lab_engine_advance(3);
    LAB_WAIT(arp_block_is_blocked(bad->ip), 5000);
    const AegisEvent *ev = event_for(bad->ip, "ARP");
    LAB_CHECK(ev && ev->status == AEGIS_EV_ACTIVE && arp_block_is_blocked(bad->ip),
              "AUTO mode quarantined the attacker (%s; frames went to the in-memory wire)", ev ? ev->outcome : "no event");
}

static void boot_after_quarantine(void) {
    const LabHost *bad = g_bad;
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    LAB_CHECK(aegis_get_mode() == AEGIS_MODE_AUTO, "AEGIS mode survived the restart");
    LAB_CHECK(spoof_alert_for(bad->ip), "the alert survived the restart");
    const AegisEvent *ev = event_for(bad->ip, "ARP");
    if (!LAB_CHECK(ev != NULL, "the quarantine event was restored")) return;
    LAB_CHECK(ev->status == AEGIS_EV_ACTIVE && arp_block_is_blocked(bad->ip),
              "event says \"%s\" and %s is blocked again (blocked=%d)",
              aegis_status_name(ev->status), bad->ip, arp_block_is_blocked(bad->ip));
}

/* ------------------------------------------- what a restart may put back */

static const RestoreItem *restored(const char *what) {
    static RestoreReport r;
    restore_get_report(&r);
    for (int i = 0; i < r.n; i++)
        if (!strcmp(r.items[i].what, what)) return &r.items[i];
    return NULL;
}
static int rules(void) { return arbiter_rule_count(); }

static void boot_expire(void) {
    /* The quarantine ran out while the engine was off. */
    static StorageAegisEvent e[AEGIS_MAX_EVENTS];
    int n = storage_load_aegis_events(e, AEGIS_MAX_EVENTS), done = 0;
    for (int i = 0; i < n; i++)
        if (e[i].status == AEGIS_EV_ACTIVE && e[i].expires_ts > 0) {
            e[i].expires_ts = time(NULL) - 60;
            done += storage_upsert_aegis_event(&e[i]) == 0;
        }
    LAB_CHECK(done > 0, "%d quarantines given an end time in the past", done);
}
static void boot_after_expiry(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    LAB_CHECK(!arp_block_is_blocked(lab_office[H_DESKTOP].ip) && !arp_block_is_blocked(lab_office[H_LAPTOP2].ip),
              "a quarantine that ended during the downtime stays ended");
    aegis_set_mode(AEGIS_MODE_DRYRUN);
}

static void boot_manual(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    LAB_CHECK(arp_block_set(lab_office[H_LAPTOP1].ip, lab_office[H_LAPTOP1].mac, 1) == 1 &&
              arp_block_set(lab_office[H_TV].ip, lab_office[H_TV].mac, 1) == 1 &&
              arp_block_set(lab_office[H_CAMERA].ip, lab_office[H_CAMERA].mac, 1) == 1 &&
              arp_block_set(lab_office[H_CAMERA].ip, "", 0) == 1, "three devices quarantined by hand, one released");
    LAB_CHECK(arbiter_add_rule("*", "one.example", 3) >= 0 && arbiter_add_rule("*", "two.example", 3) >= 0 &&
              arbiter_unblock_observed("*", "two.example") == 1, "two domains blocked, one unblocked");
}
static void boot_other_network(void) {
    lab_office_scan(&g_scan, H_COUNT);
    snprintf(g_scan.gateway_mac, sizeof(g_scan.gateway_mac), "02:00:00:00:99:01");
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    const RestoreItem *q = restored("quarantines");
    LAB_CHECK(q && q->state == RESTORE_WAITING && !arp_block_is_blocked(lab_office[H_LAPTOP1].ip),
              "in another network nobody is quarantined: %s", q ? q->detail : "no entry");
}
static void boot_back_home(void) {
    lab_office_scan(&g_scan, H_COUNT);
    for (int i = 0; i < g_scan.device_count; i++)
        if (!strcmp(g_scan.devices[i].ip, lab_office[H_TV].ip))
            snprintf(g_scan.devices[i].mac, sizeof(g_scan.devices[i].mac), "02:00:00:00:77:07");
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    const RestoreItem *q = restored("quarantines");
    LAB_CHECK(arp_block_is_blocked(lab_office[H_LAPTOP1].ip), "back in the office the laptop is quarantined again");
    LAB_CHECK(!arp_block_is_blocked(lab_office[H_CAMERA].ip), "the released camera is not");
    LAB_CHECK(!arp_block_is_blocked(lab_office[H_TV].ip) && q && q->state == RESTORE_FAILED,
              "the TV's address belongs to another device now, which is left alone: %s", q ? q->detail : "-");
    LAB_CHECK(rules() == 1, "one blocking rule is back, the unblocked one is not (%d)", rules());
    arbiter_set_enabled(0);
}
static void boot_paused(void) {
    LAB_CHECK(rules() == 1 && !arbiter_is_enabled(), "blocking that was paused is still paused");
    arbiter_set_enabled(1);
    arbiter_clear_rules();
    arbiter_add_rule("*", "old.example", 3);
    /* As left behind by a version that never put rules back. */
    storage_state_delete("run", "blocks_since");
    platform_sleep_ms(2100);
}
static void boot_upgrade(void) {
    LAB_CHECK(rules() == 0, "after the upgrade, rules forgotten by the old version stay out of force");
    arbiter_add_rule("*", "new.example", 3);
    ash_settings_set_int(RESTORE_KEY_BLOCKS, 0);
}
static void boot_switched_off(void) {
    const RestoreItem *r = restored("blocking rules");
    LAB_CHECK(rules() == 0 && r && r->state == RESTORE_OFF, "restoring can be turned off, and says so");
}

/* ------------------------------------------------------------ packet capture */

static char g_capture_row[128];
static const char *capture_row(void) {
    static StorageState s;
    return storage_state_load("run", "capture", &s, 1) == 1 ? s.val : "(none)";
}
static void ticks(int n) {
    for (int i = 0; i < n; i++) { lab_engine_advance(2.0); platform_sleep_ms(60); }
}
static void office(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
}
static void boot_capture(void) {
    full_monitor_start("lo");
    LAB_WAIT(full_monitor_get_mode() == 2, 3000);
    ticks(2);
    LAB_CHECK(!strcmp(capture_row(), "passive\tlo\t"), "passive capture on lo is remembered");
}
static void boot_capture_again(void) {
    ticks(6);
    const RestoreItem *c = restored("packet capture");
    LAB_CHECK(full_monitor_get_mode() == 2 && c && c->state == RESTORE_OK && !restored("traffic redirection"),
              "after a crash passive capture is running again");
    /* As if monitoring with redirection had been on. */
    snprintf(g_capture_row, sizeof(g_capture_row), "all\tlo\t%s", lab_office[H_GW].mac);
    storage_state_put("run", "capture", g_capture_row);
    scope_add(lab_office[H_LAPTOP1].ip);
}
static void boot_redirect_default(void) {
    office();
    ticks(8);
    LabWireStats w;
    lab_wire_stats(&w);
    const RestoreItem *r = restored("traffic redirection");
    LAB_CHECK(full_monitor_get_mode() == 2 && r && r->state == RESTORE_OFF && w.forged_replies == 0,
              "by default only listening resumes, nothing is redirected: %s", r ? r->detail : "-");
    LAB_CHECK(!strncmp(capture_row(), "all\t", 4), "that redirection was on is not forgotten");
    ash_settings_set_int(RESTORE_KEY_REDIRECT, 1);
}
static void boot_redirect_elsewhere(void) {
    lab_office_scan(&g_scan, H_COUNT);
    snprintf(g_scan.gateway_mac, sizeof(g_scan.gateway_mac), "02:00:00:00:99:01");
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
    ticks(8);
    const RestoreItem *r = restored("traffic redirection");
    LAB_CHECK(!arp_spoof_is_running() && r && r->state == RESTORE_WAITING,
              "turned on in Settings, but another network: %s", r ? r->detail : "-");
}
static void boot_redirect_on(void) {
    office();
    ticks(8);
    const RestoreItem *r = restored("traffic redirection");
    LAB_CHECK(arp_spoof_is_running() && r && r->state == RESTORE_OK, "in the office redirection resumes");
    scope_capture_stop_all();
    ticks(2);
    LAB_CHECK(!strcmp(capture_row(), ""), "stopping it is remembered as well");
}
static void boot_redirect_stopped(void) {
    office();
    ticks(6);
    LAB_CHECK(full_monitor_get_mode() == 0 && !arp_spoof_is_running(), "and it stays off after the next start");
}

int main(void) {
    lab_isolate("lab_response");
    lab_boot("boot 1: learn the network", boot_first, 0);
    lab_boot("boot 2: after downtime", boot_after_downtime, 0);
    g_bad = &lab_office[H_LAPTOP2];
    lab_boot("boot 3: automatic quarantine, then a normal shutdown", boot_quarantine, 0);
    lab_boot("boot 4: seconds later, inside the 5 minute quarantine", boot_after_quarantine, 0);
    g_bad = &lab_office[H_DESKTOP];
    lab_boot("boot 5: automatic quarantine, then the process is killed", boot_quarantine, 1);
    lab_boot("boot 6: seconds later", boot_after_quarantine, 0);
    lab_boot("boot 7: the quarantine ends while the engine is off", boot_expire, 1);
    lab_boot("boot 8: afterwards", boot_after_expiry, 0);
    lab_boot("boot 9: blocks set by hand, then the process is killed", boot_manual, 1);
    lab_boot("boot 10: started in another network", boot_other_network, 0);
    lab_boot("boot 11: back in the office", boot_back_home, 0);
    lab_boot("boot 12: paused blocking", boot_paused, 0);
    lab_boot("boot 13: upgrade from an older version", boot_upgrade, 0);
    lab_boot("boot 14: restoring turned off", boot_switched_off, 0);
    lab_boot("boot 15: listening, then the process is killed", boot_capture, 1);
    lab_boot("boot 16: listening resumes", boot_capture_again, 1);
    lab_boot("boot 17: monitoring with redirection, default setting", boot_redirect_default, 0);
    lab_boot("boot 18: redirection allowed, other network", boot_redirect_elsewhere, 0);
    lab_boot("boot 19: redirection allowed, same network", boot_redirect_on, 0);
    lab_boot("boot 20: stopped before the restart", boot_redirect_stopped, 0);
    return lab_finish();
}
