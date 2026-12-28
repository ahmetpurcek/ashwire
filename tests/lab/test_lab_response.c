/*
 * AEGIS across engine lifetimes. Each lab_boot() is a separate process that
 * shares only the config and data directories with the previous one.
 */
#include "lab.h"
#include "lab_traffic.h"
#include "lab_wire.h"

#include "aegis.h"
#include "arp_block.h"
#include "platform.h"
#include "siphon_replay.h"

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
    LAB_KNOWN_DEFECT("AEGIS-QUARANTINE-LOST",
                     ev->status != AEGIS_EV_ACTIVE || arp_block_is_blocked(bad->ip),
                     "event says \"%s\", but %s is not blocked any more (blocked=%d)",
                     aegis_status_name(ev->status), bad->ip, arp_block_is_blocked(bad->ip));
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
    return lab_finish();
}
