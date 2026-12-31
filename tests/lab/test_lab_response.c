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

static int count_new(void) {
    int n = aegis_get_events(g_ev, AEGIS_MAX_EVENTS), c = 0;
    for (int i = 0; i < n; i++) c += strstr(g_ev[i].rule_name, "New Device") != NULL;
    return c;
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
    const AegisEvent *e = event_for(lab_office[H_CAMERA].ip, "New Device");
    LAB_CHECK(e && strstr(e->detail, "before Ashwire was started"),
              "camera that joined during downtime (%s) is reported: %s", lab_office[H_CAMERA].mac, e ? e->detail : "-");
    LAB_CHECK(count_new() == 2, "only the TV and the camera were ever reported (%d events)", count_new());
}

/* A laptop bag full of Ashwire opened in another office. */
static void boot_elsewhere(void) {
    lab_office_scan(&g_scan, H_DC);
    for (int i = 0; i < g_scan.device_count; i++)
        if (!g_scan.devices[i].is_local) g_scan.devices[i].mac[0] = '0', g_scan.devices[i].mac[1] = '4', g_scan.devices[i].mac[3] = 'e';
    snprintf(g_scan.gateway_mac, sizeof(g_scan.gateway_mac), "%s", g_scan.devices[H_GW].mac);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(5);
    LAB_CHECK(count_new() == 2, "a network without any known device is learned, not reported (%d events)", count_new());
    Device *d = &g_scan.devices[g_scan.device_count++];
    *d = g_scan.devices[1];
    snprintf(d->ip, sizeof(d->ip), "192.168.50.77");
    snprintf(d->mac, sizeof(d->mac), "0a:11:22:33:44:55");
    d->is_gateway = d->is_local = 0;
    lab_engine_set_devices(&g_scan);
    const AegisEvent *e = event_for("192.168.50.77", "New Device");
    LAB_CHECK(e && strstr(e->detail, "random address") && !strstr(e->detail, "before Ashwire"),
              "a phone joining there is reported: %s", e ? e->detail : "-");
}

/* The gateway answers, everything else in the first look is new: a small office after a night. */
static void boot_only_gateway(void) {
    lab_office_scan(&g_scan, H_COUNT);
    Device gw = g_scan.devices[H_GW], cam = g_scan.devices[H_COUNT - 1];
    g_scan.device_count = 0;
    char mac[MAX_MAC_LEN];
    snprintf(mac, sizeof(mac), "%s", g_scan.gateway_mac);
    g_scan.gateway_mac[0] = '\0';
    snprintf(cam.ip, sizeof(cam.ip), "192.168.50.78");
    snprintf(cam.mac, sizeof(cam.mac), "00:40:8c:01:02:03");
    g_scan.devices[g_scan.device_count++] = cam;
    lab_engine_set_devices(&g_scan);
    LAB_CHECK(!event_for(cam.ip, "New Device"), "one unknown device and no gateway yet: no decision");
    g_scan.devices[g_scan.device_count++] = gw;
    snprintf(g_scan.gateway_mac, sizeof(g_scan.gateway_mac), "%s", mac);
    lab_engine_set_devices(&g_scan);
    LAB_CHECK(event_for(cam.ip, "New Device") != NULL, "the known gateway shows up: the other device is reported, not learned");
}

/* A large site: 600 devices, more than the old limit of 256. */
static void boot_large(void) {
    lab_office_scan(&g_scan, H_DC);
    int base = count_new();
    for (int i = 0; i < 600; i++) {
        Device *d = &g_scan.devices[g_scan.device_count++];
        *d = g_scan.devices[1];
        d->is_gateway = d->is_local = 0;
        snprintf(d->ip, sizeof(d->ip), "192.168.%d.%d", 60 + i / 200, 1 + i % 200);
        snprintf(d->mac, sizeof(d->mac), "00:50:56:00:%02x:%02x", i >> 8, i & 255);
    }
    aegis_refresh_baseline(&g_scan);               /* "Trust current" */
    AegisStats st;
    aegis_get_stats(&st);
    LAB_CHECK(st.baseline_count > 600, "all %d devices are remembered", st.baseline_count);
    lab_engine_set_devices(&g_scan);
    lab_engine_advance(10);
    LAB_CHECK(count_new() == base, "none of 600 trusted devices is reported (%d -> %d)", base, count_new());
}

static void boot_large_again(void) {
    int base = count_new();
    lab_office_scan(&g_scan, H_DC);
    for (int i = 0; i < 600; i += 2) {
        Device *d = &g_scan.devices[g_scan.device_count++];
        *d = g_scan.devices[1];
        d->is_gateway = d->is_local = 0;
        snprintf(d->ip, sizeof(d->ip), "192.168.%d.%d", 60 + i / 200, 1 + i % 200);
        snprintf(d->mac, sizeof(d->mac), "00:50:56:00:%02X:%02X", i >> 8, i & 255);
    }
    lab_engine_set_devices(&g_scan);
    LAB_CHECK(count_new() == base, "nor after a restart, in capitals (%d -> %d)", base, count_new());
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
static int rule_over_pause(const char *domain) {
    ArbiterRule r;
    for (int i = 0; arbiter_get_rule(i, &r) == 0; i++)
        if (!strcmp(r.domain, domain)) return r.over_pause;
    return -1;
}
static void boot_blocked_in_pause(void) {
    LAB_CHECK(!arbiter_is_enabled() && arbiter_add_rule_now(lab_office[H_TV].ip, "aegis.example", 3) >= 0, "AEGIS blocks a site during the pause");
}
static void boot_blocked_in_pause_again(void) {
    LAB_CHECK(!arbiter_is_enabled() && rules() == 2 && rule_over_pause("aegis.example") == 1, "after a crash that site is still blocked, and the pause holds");
    int others = 0;
    ArbiterRule r;
    for (int i = 0; arbiter_get_rule(i, &r) == 0; i++) others += strcmp(r.domain, "aegis.example") != 0 && r.over_pause;
    LAB_CHECK(others == 0, "the paused rule stays paused");
    arbiter_remove_rule(arbiter_find_rule(lab_office[H_TV].ip, "aegis.example"));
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

/* The simulated card "lab0" cannot be opened for capture, so the boots record "lo". */
static const char *redirect_row(void) {
    static char row[128];
    snprintf(row, sizeof(row), "all\tlo\t%s", lab_office[H_GW].mac);
    return row;
}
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
    storage_state_put("run", "capture", redirect_row());
    scope_add(lab_office[H_LAPTOP1].ip);
    ash_settings_set("capture_mode", "redirect");
}
static void elsewhere(void) {
    lab_office_scan(&g_scan, H_COUNT);
    snprintf(g_scan.gateway_mac, sizeof(g_scan.gateway_mac), "02:00:00:00:99:01");
    lab_wire_attach(&g_scan);
    lab_engine_set_devices(&g_scan);
}
static int redirect_is(RestoreState st) {
    const RestoreItem *r = restored("traffic redirection");
    return r && r->state == st && arp_spoof_is_running() == (st == RESTORE_OK);
}
static const char *redirect_says(void) {
    const RestoreItem *r = restored("traffic redirection");
    return r ? r->detail : "-";
}
static void boot_redirect_elsewhere(void) {
    elsewhere();
    ticks(8);
    LAB_CHECK(redirect_is(RESTORE_WAITING), "in another network nothing is redirected: %s", redirect_says());
    /* Without a known gateway it cannot be the same network either. */
    storage_state_put("run", "capture", "all\tlo\t");
}
static void boot_redirect_unknown(void) {
    office();
    ticks(8);
    LAB_CHECK(redirect_is(RESTORE_WAITING), "nor when the network was never recorded: %s", redirect_says());
    storage_state_put("run", "capture", redirect_row());
    restore_note_agent_listener(18999);
}
static void boot_redirect_agents(void) {
    office();
    ticks(8);
    LAB_CHECK(redirect_is(RESTORE_WAITING), "agents get time to connect first: %s", redirect_says());
    ticks(35);
    LAB_CHECK(redirect_is(RESTORE_OK), "then redirection resumes by itself in the office");
    LAB_CHECK(!strncmp(capture_row(), "all\t", 4) && strstr(capture_row(), lab_office[H_GW].mac), "and stays recorded: %s", capture_row());
    restore_note_agent_listener(0);
    storage_state_put("run", "capture", redirect_row());
}
static void boot_redirect_crash(void) {
    office();
    ticks(14);
    LAB_CHECK(redirect_is(RESTORE_OK), "after one crash it is tried again");
    storage_state_put("run", "capture", redirect_row());
}
static void boot_redirect_loop(void) {
    office();
    ticks(14);
    LAB_CHECK(redirect_is(RESTORE_OFF) && full_monitor_get_mode() == 2, "after two it is not, listening goes on: %s",
              redirect_says());
    LAB_CHECK(!strncmp(capture_row(), "all\t", 4), "that redirection was on is not forgotten");
}
static void boot_redirect_late(void) {
    /* The watched laptop is switched on later than the engine. */
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    static ScanResults part;
    part = g_scan;
    part.device_count = 0;
    for (int i = 0; i < g_scan.device_count; i++)
        if (strcmp(g_scan.devices[i].ip, lab_office[H_LAPTOP1].ip)) part.devices[part.device_count++] = g_scan.devices[i];
    lab_engine_set_devices(&part);
    ticks(14);
    LAB_CHECK(redirect_is(RESTORE_WAITING) && !strncmp(capture_row(), "all\t", 4),
              "no watched device is there yet: %s", redirect_says());
    lab_engine_set_devices(&g_scan);
    ticks(10);
    LAB_CHECK(redirect_is(RESTORE_OK), "redirection resumes once it appears");
    storage_state_put("run", "capture", redirect_row());
    ash_settings_set_int(RESTORE_KEY_REDIRECT, 0);
}
static void boot_redirect_off(void) {
    office();
    ticks(14);
    LabWireStats w;
    lab_wire_stats(&w);
    LAB_CHECK(redirect_is(RESTORE_OFF) && w.forged_replies == 0, "turned off in Settings: %s", redirect_says());
    LAB_CHECK(!strncmp(capture_row(), "all\t", 4), "that redirection was on is not forgotten");
    ash_settings_set_int(RESTORE_KEY_REDIRECT, 1);
    scope_capture_stop_all();
    ticks(2);
    LAB_CHECK(!strcmp(capture_row(), ""), "stopping it is remembered as well");
}
static void boot_redirect_stopped(void) {
    office();
    ticks(6);
    LAB_CHECK(full_monitor_get_mode() == 0 && !arp_spoof_is_running(), "and it stays off after the next start");
}
static void boot_chosen(void) {
    /* Passive setting, one device chosen by the administrator. */
    ash_settings_set("capture_mode", "passive");
    storage_state_put("run", "capture", redirect_row());
    scope_clear();
    scope_add(lab_office[H_TV].ip);
    scope_set_redirect(lab_office[H_LAPTOP1].ip, 1);
}
static void boot_chosen_again(void) {
    office();
    ticks(14);
    LAB_CHECK(redirect_is(RESTORE_OK) && scope_redirect_active(lab_office[H_LAPTOP1].ip) &&
              !scope_redirect_active(lab_office[H_TV].ip), "passive setting: only the chosen device is redirected again");
    scope_clear_redirects();
    ticks(2);
    LAB_CHECK(!arp_spoof_is_running() && full_monitor_get_mode() != 0, "listening goes on without it");
    storage_state_put("run", "capture", redirect_row());
}
static void boot_passive(void) {
    office();
    ticks(14);
    LabWireStats w;
    lab_wire_stats(&w);
    LAB_CHECK(!restored("traffic redirection") && !arp_spoof_is_running() && w.forged_replies == 0 &&
              full_monitor_get_mode() == 2, "passive setting, nobody chosen: only listening resumes");
}

int main(void) {
    lab_isolate("lab_response");
    lab_boot("boot 1: learn the network", boot_first, 0);
    lab_boot("boot 2: after downtime", boot_after_downtime, 0);
    lab_boot("boot 2b: another network", boot_elsewhere, 0);
    lab_boot("boot 2c: only the gateway is known", boot_only_gateway, 0);
    lab_boot("boot 2d: a large site", boot_large, 1);
    lab_boot("boot 2e: the large site after a crash", boot_large_again, 0);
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
    lab_boot("boot 11b: AEGIS blocks during a pause, then the process is killed", boot_blocked_in_pause, 1);
    lab_boot("boot 11c: the pause and the one block are back", boot_blocked_in_pause_again, 0);
    lab_boot("boot 12: paused blocking", boot_paused, 0);
    lab_boot("boot 13: upgrade from an older version", boot_upgrade, 0);
    lab_boot("boot 14: restoring turned off", boot_switched_off, 0);
    lab_boot("boot 15: listening, then the process is killed", boot_capture, 1);
    lab_boot("boot 16: listening resumes", boot_capture_again, 1);
    lab_boot("boot 17: monitoring with redirection, started in another network", boot_redirect_elsewhere, 0);
    lab_boot("boot 18: network not recorded", boot_redirect_unknown, 0);
    lab_boot("boot 19: same network, agents in use, then a crash", boot_redirect_agents, 1);
    lab_boot("boot 20: same network, then a second crash", boot_redirect_crash, 1);
    lab_boot("boot 21: after two crashes", boot_redirect_loop, 0);
    lab_boot("boot 22: watched device appears late", boot_redirect_late, 0);
    lab_boot("boot 23: redirection turned off in Settings", boot_redirect_off, 0);
    lab_boot("boot 24: stopped before the restart", boot_redirect_stopped, 0);
    lab_boot("boot 25: passive setting, one device chosen", boot_chosen, 1);
    lab_boot("boot 26: afterwards", boot_chosen_again, 1);
    lab_boot("boot 27: passive setting, nobody chosen", boot_passive, 0);
    return lab_finish();
}
