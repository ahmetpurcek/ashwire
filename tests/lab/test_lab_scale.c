/*
 * test_lab_scale.c — a site with as many devices as discovery can list (4,096):
 * is the last device watched, judged, named and reported like the first one,
 * and does the engine keep up?
 */
#include "lab.h"
#include "lab_client.h"
#include "lab_traffic.h"
#include "agent_server.h"
#include "atlas.h"
#include "behavior.h"
#include "device_risk.h"
#include "platform.h"
#include "scope_manager.h"
#include "sensor_ca.h"
#include "siphon_replay.h"
#include "sonar.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#define N        MAX_DEVICES
#define PORT     19452
#define TOKEN    "lab-only-shared-token"
#define AGENTS   600                   /* both ends live here: more than 1,024 descriptors */

static ScanResults g_scan;
static char g_ip[N][MAX_IP_LEN];

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static int rss_mb(void) {
    long pages = 0, x;
    FILE *f = fopen("/proc/self/statm", "r");
    if (f) { if (fscanf(f, "%ld %ld", &x, &pages) != 2) pages = 0; fclose(f); }
    return (int)(pages * 4096 / (1024 * 1024));
}

static void setup(void) {
    lab_office_scan(&g_scan, H_COUNT);
    for (int i = 0; i < N; i++) {
        if (i < H_COUNT) { snprintf(g_ip[i], sizeof(g_ip[i]), "%s", g_scan.devices[i].ip); continue; }
        Device *d = &g_scan.devices[i];
        int hi = i / 250, lo = 1 + i % 250;
        snprintf(d->ip, sizeof(d->ip), "10.30.%d.%d", hi, lo);
        snprintf(d->mac, sizeof(d->mac), "02:1A:B0:1E:%02X:%02X", hi, lo);
        snprintf(d->hostname, sizeof(d->hostname), "pc-%04d", i);
        snprintf(d->type, sizeof(d->type), "Computer");
        d->discovered_at = g_scan.devices[0].discovered_at;
        d->last_seen = g_scan.devices[0].last_seen;
        snprintf(g_ip[i], sizeof(g_ip[i]), "%s", d->ip);
    }
    g_scan.device_count = g_scan.total = N;
    lab_engine_set_devices(&g_scan);
}

static int replay(LabCap *c, const char *name) {
    char path[320];
    SiphonReplayStats st;
    lab_path(path, sizeof(path), name);
    int n = lab_cap_write(c, path);
    double t = now_ms();
    siphon_replay_file(path, 0, 1, &st);
    t = now_ms() - t;
    lab_note("%s: %d packets in %.0f ms (%.0f packets/s)", name, n, t, n * 1000.0 / t);
    return n;
}

static void t_traffic(void) {
    setup();
    double t0 = (double)time(NULL) - 900, t;
    LabCap *c = lab_cap_new(t0, 11);
    for (int i = H_COUNT; i < N; i++) {
        char site[48], ext[20];
        snprintf(site, sizeof(site), "www%d.example.net", i % 40);
        snprintf(ext, sizeof(ext), "198.18.7.%d", 1 + i % 40);
        double at = t0 + 600.0 * i / N;
        lab_dns(c, at, g_ip[i], g_ip[H_GW], site, ext);
        lab_tls(c, at + 0.1, g_ip[i], ext, (uint16_t)(20000 + i), site, 4000, 0);
    }
    replay(c, "everyone.pcap");
    LAB_CHECK(lab_alert_count(NULL) == 0, "%d devices opening a web page raise no alert (%d)", N, lab_alert_count(NULL));

    /* The first and the last device do the same bad thing. */
    const char *first = g_ip[H_COUNT], *last = g_ip[N - 1];
    c = lab_cap_new(t0, 12);
    for (int i = 0; i < 200; i++) {
        lab_syn_closed(c, t0 + 700 + i * 0.02, first, g_ip[H_NAS], (uint16_t)(41000 + i), (uint16_t)(20 + i * 3));
        lab_syn_closed(c, t0 + 720 + i * 0.02, last, g_ip[H_DC], (uint16_t)(41000 + i), (uint16_t)(20 + i * 3));
    }
    replay(c, "two_scans.pcap");
    static IdsGuiAlert al[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(al, IDS_MAX_GUI_ALERTS), a = 0, b = 0;
    for (int i = 0; i < n; i++)
        if (strstr(al[i].sig_name, "Port Scan")) { a |= !strcmp(al[i].src_ip, first); b |= !strcmp(al[i].src_ip, last); }
    LAB_CHECK(a && b, "the scan by the first (%d) and by the last device (%d) is found", a, b);

    static IdsHostThreatSnapshot hts;
    ids_get_host_threat_snapshot(&hts);
    LAB_CHECK(hts.active_hosts >= N - H_COUNT, "every device that talked is tracked (%d)", hts.active_hosts);
    LAB_CHECK(hts.count > 1 && hts.hosts[0].attack_score && hts.hosts[1].attack_score
              && (!strcmp(hts.hosts[0].ip, first) || !strcmp(hts.hosts[0].ip, last)), "the two scanners lead the list (%s, %s)",
              hts.hosts[0].ip, hts.hosts[1].ip);

    BehProfileSummary *p = calloc(2 * N, sizeof(*p));
    n = behavior_get_profiles(p, 2 * N);
    int seen = 0;
    for (int i = 0; i < n; i++) seen += !strncmp(p[i].host_ip, "10.30.", 6);
    LAB_CHECK(seen == N - H_COUNT, "each of them has its own behaviour profile (%d of %d)", seen, N - H_COUNT);
    free(p);

    static DeviceRisk risk[MAX_DEVICES];
    t = now_ms();
    device_risk_table(&g_scan, risk);
    lab_note("risk of all devices: %.1f ms", now_ms() - t);
    LAB_CHECK(risk[N - 1].total > risk[N - 2].total, "the last device's risk shows its scan (%d, its neighbour %d)",
              risk[N - 1].total, risk[N - 2].total);

    t = now_ms();
    DossierSnapshot *s = lab_dossier(&g_scan);
    double dt = now_ms() - t;
    const DossierHost *h = s ? lab_dossier_host(s, last) : NULL;
    LAB_CHECK(s && s->host_count == N, "the report lists all of them (%d)", s ? s->host_count : 0);
    LAB_CHECK(h && h->alert_total > 0, "and the last one with its alert (%d)", h ? h->alert_total : -1);
    LAB_CHECK(dt < 3000, "the report is ready in time (%.0f ms)", dt);
    dossier_free_snapshot(s);

    t = now_ms();
    int added = scope_add_many((const char (*)[MAX_IP_LEN])g_ip, N, 1);
    lab_note("watching everything: %.0f ms", now_ms() - t);
    LAB_CHECK(added == N && scope_has(last), "all devices can be watched (%d)", added);

    static AtlasGraph g;
    atlas_update(&g_scan, (const char (*)[MAX_IP_LEN])g_ip, N, 0, "", 1, ATLAS_LAYOUT_ORBIT, 0.1f, &g);
    int first_on = 0, last_on = 0;
    for (int i = 0; i < g.node_count; i++) {
        first_on |= !strcmp(g.nodes[i].ip, first);
        last_on |= !strcmp(g.nodes[i].ip, last);
    }
    LAB_CHECK(g.lan_total == N && first_on && last_on, "the map shows %d of %d devices, the two scanners among them", g.lan_count, g.lan_total);

    t = now_ms();
    lab_engine_advance(30);
    dt = (now_ms() - t) / 60;
    LAB_CHECK(dt < 100, "one round of the scheduler (every half second) takes %.1f ms", dt);
    lab_note("memory in use: %d MB", rss_mb());
    behavior_flush();
}

static void t_restart(void) {
    setup();
    LAB_WAIT(scope_count() >= N, 5000);
    LAB_CHECK(scope_count() == N && scope_has(g_ip[N - 1]), "after a restart everything is still watched (%d)", scope_count());
    BehProfileSummary *p = calloc(2 * N, sizeof(*p));
    int n = behavior_get_profiles(p, 2 * N), seen = 0;
    for (int i = 0; i < n; i++) seen += !strncmp(p[i].host_ip, "10.30.", 6);
    LAB_CHECK(seen == N - H_COUNT, "and no behaviour profile is lost (%d of %d)", seen, N - H_COUNT);
    free(p);
}

/* ------------------------------------------------------------ agents */

static LabAgent *g_agent[AGENTS];
static void *connect_some(void *arg) {
    int k = (int)(intptr_t)arg;
    for (int i = k; i < AGENTS; i += 8) {
        const Device *d = &g_scan.devices[N - 1 - i];
        LabAgentId id = {.host = d->hostname, .os = "Linux", .ip = d->ip, .mac = d->mac};
        for (int t = 0; t < 3 && !g_agent[i]; t++) g_agent[i] = lab_agent_connect(PORT, TOKEN, &id);
    }
    return NULL;
}

static void t_agents(void) {
    setup();
    agent_server_start("127.0.0.1", PORT, TOKEN);
    double t = now_ms();
    pthread_t th[8];
    for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, connect_some, (void *)(intptr_t)i);
    for (int i = 0; i < 8; i++) pthread_join(th[i], NULL);
    int up = 0;
    for (int i = 0; i < AGENTS; i++) up += g_agent[i] != NULL;
    LAB_CHECK(up == AGENTS, "%d of %d agents connect at once (%.1f s)", up, AGENTS, (now_ms() - t) / 1000);
    AgentServerStats st;
    for (int i = 0; i < AGENTS; i++)
        if (g_agent[i]) lab_agent_send(g_agent[i], "{\"type\":\"heartbeat\",\"conns\":3,\"listen\":2}");
    LAB_WAIT((agent_server_get_stats(&st), st.events_rx >= AGENTS), 8000);
    LAB_CHECK((int)st.events_rx >= AGENTS && st.connected_agents == AGENTS, "all of them are heard (%d events, %d online)",
              (int)st.events_rx, st.connected_agents);
    LAB_CHECK(agent_server_has_host(g_ip[N - 1]) && agent_server_has_host(g_ip[N - AGENTS]) && !agent_server_has_host(g_ip[N - AGENTS - 1]),
              "the server knows which devices have one");
    t = now_ms();
    lab_engine_advance(10);
    LAB_CHECK((now_ms() - t) / 20 < 100, "a scheduler round with them takes %.1f ms", (now_ms() - t) / 20);
    for (int i = 0; i < AGENTS; i++) lab_agent_close(g_agent[i]);
}

int main(void) {
    struct rlimit rl;
    lab_isolate("scale");
    platform_init();
    getrlimit(RLIMIT_NOFILE, &rl);
    if (rl.rlim_cur < 2 * AGENTS + 100) lab_note("only %d descriptors allowed here", (int)rl.rlim_cur);
    lab_boot("4,096 devices", t_traffic, 0);
    lab_boot("after a restart", t_restart, 0);
    if (rl.rlim_cur >= 2 * AGENTS + 100) lab_boot("600 agents", t_agents, 0);
    return lab_finish();
}
