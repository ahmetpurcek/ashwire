/*
 * "Sandbox" replay of an uploaded capture promises zero effect on the live
 * engine. Does analysing somebody else's PCAP stay without consequences?
 */
#include "lab.h"
#include "lab_traffic.h"

#include "aegis.h"
#include "platform.h"
#include "scope_manager.h"
#include "siphon_replay.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static const double T0 = 1767600000.0;
static ScanResults g_scan;
static SiphonSandboxReport g_rep;

static void setup(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_engine_set_devices(&g_scan);
}

static void sandbox(LabCap *c) {
    char path[320];
    lab_path(path, sizeof(path), "uploaded.pcap");
    int n = lab_cap_write(c, path);
    int rc = siphon_replay_sandbox(path, 0, &g_rep);
    LAB_CHECK(rc == 0 && (int)g_rep.packets == n, "uploaded capture analysed: %d packets, %d alerts in its report",
              n, g_rep.alert_count);
}

/* The router answering its own clients, on the live engine. */
static void live_router_dhcp(void) {
    LabCap *c = lab_cap_new(0, 6);
    double now = (double)time(NULL);
    for (int i = 0; i < 5; i++)
        lab_dhcp_offer(c, now - 10 + i, lab_office[H_GW].mac, lab_office[H_GW].ip, lab_office[H_PHONE + i % 3].mac,
                       lab_office[H_PHONE + i % 3].ip, lab_office[H_GW].ip);
    char path[320];
    lab_path(path, sizeof(path), "live.pcap");
    lab_cap_write(c, path);
    SiphonReplayStats st;
    int rc = siphon_replay_file(path, 0, 1, &st);
    LAB_CHECK(rc == 0 && st.packets == 5, "live engine sees 5 ordinary DHCP answers from the router");
}

static void boot_control(void) {
    setup();
    live_router_dhcp();
    LAB_CHECK(lab_alert_count(NULL) == 0, "control: without an uploaded capture they are silent");
}

static void boot_dhcp(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 5);
    lab_dhcp_offer(c, T0, "02:66:66:66:66:66", "192.168.50.66", lab_office[H_PHONE].mac, "192.168.50.199", "192.168.50.66");
    sandbox(c);
    live_router_dhcp();
    IdsGuiAlert al = {0};
    int at = lab_alert_find("DHCP", &al);
    LAB_CHECK(at < 0, "no live DHCP alert about a server that only exists in the file (%s %.90s)",
              al.sig_name, al.description);
    ids_clear_alerts();
    ids_purge_alerts();
}

static void boot_beacon(void) {
    setup();
    LAB_CHECK(lab_alert_count(NULL) == 0, "live alert list is empty");
    AegisRule r = {.enabled = 1, .trigger = AEGIS_TRG_IDS_ALERT, .min_sev = 3, .min_conf = 50,
                   .actions = AEGIS_ACT_WATCHLIST};
    snprintf(r.name, sizeof(r.name), "Lab beacon rule");
    snprintf(r.pattern, sizeof(r.pattern), "Beacon");
    aegis_upsert_rule(&r);
    aegis_set_mode(AEGIS_MODE_AUTO);

    const char *victim = lab_office[H_LAPTOP2].ip;
    LabCap *c = lab_cap_new(T0, 7);
    for (int i = 0; i < 90; i++)
        lab_tls(c, T0 + i * 60 + lab_rand(c, -3, 3), victim, "198.18.200.66", (uint16_t)(43000 + i),
                "cdn-update-sync.example", 420, 300);
    sandbox(c);
    int in_memory = lab_alert_count(NULL);
    LAB_CHECK(in_memory == 0, "right after the analysis the live list still shows %d alerts", in_memory);
    platform_sleep_ms(500);
    lab_engine_advance(3);
    LAB_CHECK(!scope_has(victim),
                     "AEGIS in AUTO mode took no action on %s because of the file", victim);
}

static void boot_after_beacon(void) {
    setup();
    IdsGuiAlert al = {0};
    int n = lab_alert_count(NULL);
    lab_alert_find("", &al);
    LAB_CHECK(n == 0,
                     "no alert from the uploaded file is in the database (%d: %s %s -> %s)", n, al.sig_name,
              al.src_ip, al.dst_ip);
}

/* A SYN scan of `ports` ports on the file server, 20 ms apart. */
static LabCap *scan_of(double start, const char *who, int first_port, int ports) {
    LabCap *c = lab_cap_new(start, 11);
    for (int i = 0; i < ports; i++)
        lab_syn_closed(c, start + i * 0.02, who, lab_office[H_NAS].ip, (uint16_t)(40000 + i), (uint16_t)(first_port + i));
    return c;
}

static void live_replay(LabCap *c, const char *name) {
    char path[320];
    lab_path(path, sizeof(path), name);
    int n = lab_cap_write(c, path);
    SiphonReplayStats st;
    int rc = siphon_replay_file(path, 0, 1, &st);
    LAB_CHECK(rc == 0 && (int)st.packets == n, "live engine processed %d packets", n);
}

/* An alert the analyst is working on must not be rewritten by a file. */
static void boot_existing_alert(void) {
    setup();
    const char *who = lab_office[H_LAPTOP2].ip;
    live_replay(scan_of((double)time(NULL) - 20, who, 100, 60), "live_scan.pcap");
    IdsGuiAlert before = {0}, after = {0};
    int at = lab_alert_find("Port Scan", &before);
    LAB_CHECK(at >= 0, "live scan reported: %.90s", before.description);
    sandbox(scan_of(T0, who, 2000, 300));
    int same_scan = 0;
    for (int i = 0; i < g_rep.alert_count; i++)
        same_scan += strstr(g_rep.alerts[i].sig_name, "Port Scan") != NULL;
    LAB_CHECK(same_scan >= 1, "the scan in the file is reported");
    LAB_CHECK(same_scan == 1, "one 6 second scan is one line in the report (%d lines)", same_scan);
    lab_alert_find("Port Scan", &after);
    LAB_CHECK(!strcmp(before.description, after.description), "the live alert text is unchanged (now: %.90s)",
              after.description);
    ids_clear_alerts();
    ids_purge_alerts();
}

static atomic_int g_busy, g_rounds;
static char g_big[320];

static void *analyst(void *arg) {
    (void)arg;
    static SiphonSandboxReport rep;
    while (atomic_load(&g_busy)) {
        siphon_replay_sandbox(g_big, 0, &rep);
        atomic_fetch_add(&g_rounds, 1);
    }
    return NULL;
}

/* While somebody analyses a large file, the live engine must keep detecting. */
static void boot_live_during_analysis(void) {
    setup();
    LabCap *big = lab_cap_new(T0, 42);
    lab_benign_day(big, T0, 8.0);
    lab_path(g_big, sizeof(g_big), "big.pcap");
    lab_cap_write(big, g_big);

    pthread_t th;
    atomic_store(&g_busy, 1);
    pthread_create(&th, NULL, analyst, NULL);
    platform_sleep_ms(300);
    live_replay(scan_of((double)time(NULL) - 20, lab_office[H_LAPTOP2].ip, 100, 200), "live_scan2.pcap");
    IdsGuiAlert agent = {0};
    snprintf(agent.sig_name, sizeof(agent.sig_name), "Lab Agent Alert");
    snprintf(agent.severity, sizeof(agent.severity), "HIGH");
    snprintf(agent.src_ip, sizeof(agent.src_ip), "%s", lab_office[H_DESKTOP].ip);
    snprintf(agent.dst_ip, sizeof(agent.dst_ip), "%s", lab_office[H_NAS].ip);
    ids_ingest_remote_alert(&agent);
    atomic_store(&g_busy, 0);
    pthread_join(th, NULL);
    LAB_CHECK(lab_alert_find("Port Scan", NULL) >= 0, "a live port scan during the analysis is reported (%d analyses ran)",
              atomic_load(&g_rounds));
    LAB_CHECK(lab_alert_find("Lab Agent Alert", NULL) >= 0, "an agent alert during the analysis is kept");
    LAB_CHECK(lab_alert_find("Beaconing", NULL) < 0, "nothing from the file is in the live list");
    ids_clear_alerts();
    ids_purge_alerts();
}

int main(void) {
    lab_isolate("lab_sandbox");
    lab_boot("boot 1: control", boot_control, 0);
    lab_boot("boot 2: a capture with a foreign DHCP server", boot_dhcp, 0);
    lab_boot("a live alert, then a capture with the same attacker", boot_existing_alert, 0);
    lab_boot("live detection while a large capture is analysed", boot_live_during_analysis, 0);
    lab_boot("boot 3: a capture with a C2 beacon", boot_beacon, 0);
    lab_boot("boot 4: the next day", boot_after_beacon, 0);
    return lab_finish();
}
