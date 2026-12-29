/*
 * test_lab_ipv6.c — is IPv6 traffic counted for the right device? The attack
 * scenarios themselves run over IPv6 as lab_detection_ipv6; here is what only
 * exists in IPv6: several addresses per device, devices without IPv4,
 * Neighbor Discovery, and attempts to pass as another device.
 */
#include "lab.h"
#include "lab_traffic.h"
#include "device_addr.h"
#include "app_config.h"
#include "flight_rec.h"
#include "flow_collector.h"
#include "scope_manager.h"
#include "siphon_replay.h"

#include <arpa/inet.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static ScanResults g_scan;
static double g_t;

static void setup(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_engine_set_devices(&g_scan);
    ids_purge_alerts();
    g_t = (double)time(NULL) - 3000;
}

static void feed(LabCap *c, const char *name, int everything) {
    char path[320];
    lab_path(path, sizeof(path), name);
    lab_cap_write(c, path);
    SiphonReplayStats st;
    LAB_CHECK(siphon_replay_file(path, 0, everything, &st) == 0, "%s fed to the live engine", name);
}

static int rows(const char *sig, const char *src, IdsGuiAlert *last) {
    static IdsGuiAlert all[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(all, IDS_MAX_GUI_ALERTS), hits = 0;
    for (int i = 0; i < n; i++) {
        if (sig && !strstr(all[i].sig_name, sig)) continue;
        if (src && strcmp(all[i].src_ip, src)) continue;
        hits++;
        if (last) *last = all[i];
    }
    return hits;
}

static const IdsHostThreat *host(const char *ip) {
    static IdsHostThreatSnapshot t;
    ids_get_host_threat_snapshot(&t);
    for (int i = 0; i < t.count; i++)
        if (!strcmp(t.hosts[i].ip, ip)) return &t.hosts[i];
    return NULL;
}

static LabCap *scan(double t, const char *from, int n) {
    LabCap *c = lab_cap_new(t, 3);
    lab_cap_ipv6(c);
    for (int i = 0; i < n; i++)
        lab_syn_closed(c, t + i * 0.02, from, lab_office[H_DC].ip, (uint16_t)(41000 + i), (uint16_t)(20 + i * 3));
    return c;
}

/* A device is watched by the IPv4 address in the device list. */
static void t_watched(void) {
    setup();
    const char *bad = lab_office[H_LAPTOP2].ip;
    scope_clear();
    scope_add(bad);
    feed(scan(g_t, bad, 200), "watched6.pcap", 0);
    IdsGuiAlert a = {0};
    int n = rows("Rapid TCP SYN Port Scan", bad, &a);
    LAB_CHECK(n == 1, "a scan sent from three IPv6 addresses is one row for %s (%d) | %s", bad, n, a.description);
    LAB_CHECK(strstr(a.description, "[IPv6 2001:db8:50:1:") != NULL, "which names the IPv6 address used | %s", a.description);
    LAB_CHECK(!strcmp(a.dst_ip, lab_office[H_DC].ip) && a.direction == IDS_DIR_LATERAL, "and its victim %s, inside the network", a.dst_ip);
    const IdsHostThreat *h = host(bad);
    LAB_CHECK(h && h->attack_score > 0, "the device's score counts it (%u)", h ? h->attack_score : 0);
    char list[8][46];
    n = devaddr_list(lab_office[H_LAPTOP2].mac, list);
    LAB_CHECK(n == 3, "the device list shows its %d IPv6 addresses", n);
    scope_clear();
    scope_add(lab_office[H_TV].ip);
    ids_purge_alerts();
    feed(scan(g_t + 60, lab_office[H_PHONE].ip, 200), "unwatched6.pcap", 0);
    LAB_CHECK(rows(NULL, lab_office[H_PHONE].ip, NULL) == 0, "a device nobody watches stays unwatched on IPv6");
}

/* IPv6-only: no ARP, no IPv4 address. */
static void t_no_ipv4(void) {
    setup();
    LabCap *c = lab_cap_new(g_t, 5);
    const char *mac = "02:66:00:00:00:01", *lla = "fe80::66:1", *a1 = "2001:db8:50:1::66", *a2 = "2001:db8:50:1:9999::66";
    lab_ndp(c, g_t, 136, mac, lla, lla);
    lab_ndp(c, g_t + 1, 136, mac, a1, a1);
    lab_ndp(c, g_t + 2, 136, mac, a2, a2);
    for (int i = 0; i < 60; i++) {
        char t[46];
        snprintf(t, sizeof(t), "2001:db8:50:1::%x", 0x100 + i);
        lab_ndp(c, g_t + 3 + i * 0.05, 135, mac, i % 2 ? a1 : a2, t);
    }
    feed(c, "v6only.pcap", 1);
    IdsGuiAlert a = {0};
    int n = rows("IPv6 Neighbor Discovery Scan", NULL, &a);
    LAB_CHECK(n == 1 && !strcmp(a.src_ip, lla), "a device without IPv4 looks for 60 neighbors: one row under its first address (%d) | %s: %s",
              n, a.src_ip, a.description);
    LAB_CHECK(host(lla) != NULL && !host(a1) && !host(a2), "it is one device in the threat list, not three");
    LAB_CHECK(!host("ff02::1") && devaddr_id_inside(devaddr_parse("ff02::1")), "a multicast group is not a device");

    ids_purge_alerts();
    c = lab_cap_new(g_t + 100, 6);
    for (int i = 0; i < 200; i++) {
        char t[46];
        snprintf(t, sizeof(t), "2001:db8:50:1::%x", 0x100 + i);
        lab_ndp(c, g_t + 100 + i * 0.02, 135, lab_office[H_GW].mac, "fe80::1", t);
    }
    feed(c, "router_asks.pcap", 1);
    LAB_CHECK(rows("Neighbor Discovery Scan", NULL, NULL) == 0, "a router that asks for 200 neighbors is doing its job");
}

/* The attacker claims the victim's addresses. Its own attacks must stay its own. */
static void t_impostor(void) {
    setup();
    const char *bad = lab_office[H_LAPTOP2].ip, *victim = lab_office[H_LAPTOP1].ip;
    LabCap *c = lab_cap_new(g_t, 8);
    lab_arp(c, g_t, 2, lab_office[H_LAPTOP1].mac, victim, lab_office[H_GW].mac, lab_office[H_GW].ip);
    lab_arp(c, g_t, 2, lab_office[H_LAPTOP2].mac, bad, lab_office[H_GW].mac, lab_office[H_GW].ip);
    for (int i = 0; i < 20; i++)
        lab_arp(c, g_t + 1 + i, 2, lab_office[H_LAPTOP2].mac, victim, lab_office[H_GW].mac, lab_office[H_GW].ip);
    feed(c, "impostor_arp.pcap", 1);
    ids_purge_alerts();
    feed(scan(g_t + 60, bad, 200), "impostor_scan.pcap", 1);
    LAB_CHECK(rows("Port Scan", bad, NULL) >= 1 && rows("Port Scan", victim, NULL) == 0,
              "after ARP spoofing the IPv6 scan still belongs to the attacker (%d), not to the victim (%d)",
              rows("Port Scan", bad, NULL), rows("Port Scan", victim, NULL));

    /* Neighbor Discovery with a hop limit below 255 came from outside. */
    uint8_t f[86] = {0x02, 0, 0, 0, 0, 1, 0x02, 0x99, 0, 0, 0, 1, 0x86, 0xDD, 0x60, [18] = 0, 32, 58, 64};
    struct in6_addr far6, tgt;
    inet_pton(AF_INET6, "2001:db8:eeee::1", &far6);
    inet_pton(AF_INET6, "2001:db8:eeee::2", &tgt);
    memcpy(f + 22, &far6, 16);
    memcpy(f + 38, &tgt, 16);
    f[54] = 136;
    memcpy(f + 62, &tgt, 16);
    c = lab_cap_new(g_t + 90, 1);
    lab_raw(c, g_t + 90, f, 86);
    feed(c, "remote_na.pcap", 1);
    LAB_CHECK(!devaddr_id_inside(devaddr_parse("2001:db8:eeee::2")), "a routed Neighbor Advertisement does not make an address ours");
}

static void t_ordinary(void) {
    setup();
    LabCap *c = lab_cap_new(g_t - 8 * 3600, 42);
    lab_cap_ipv6(c);
    lab_benign_day(c, g_t - 8 * 3600, 8);
    feed(c, "day6.pcap", 1);
    static IdsHostThreatSnapshot t;
    ids_get_host_threat_snapshot(&t);
    int extra = 0;
    for (int i = 0; i < t.count; i++) extra += strchr(t.hosts[i].ip, ':') != NULL;
    LAB_CHECK(extra == 0, "no device is listed a second time under an IPv6 address (%d of %d)", extra, t.count);
}

/* The offline analysis of a foreign capture must not teach the live engine. */
static void t_sandbox(void) {
    setup();
    static SiphonSandboxReport rep;
    char path[320];
    lab_path(path, sizeof(path), "foreign.pcap");
    lab_cap_write(scan(g_t, lab_office[H_LAPTOP2].ip, 100), path);
    int live = devaddr_id_inside(devaddr_parse("2001:db8:50:1::1"));
    int rc = siphon_replay_sandbox(path, 0, &rep);
    LAB_CHECK(rc == 0 && rep.alert_count > 0, "the capture is analysed (%d alerts)", rep.alert_count);
    char list[8][46];
    LAB_CHECK(!live && !devaddr_id_inside(devaddr_parse("2001:db8:50:1::1")) && devaddr_list(lab_office[H_LAPTOP2].mac, list) == 0,
              "nothing of it is left in the live device map");
}

/* A router reports each port from another address of the same device. */
static void t_router(void) {
    setup();
    flow_collector_allowlist_clear();
    const char *bad = lab_office[H_LAPTOP2].ip;
    feed(scan(g_t, bad, 6), "learn.pcap", 1);
    ids_purge_alerts();
    for (int i = 0; i < 21; i++) {
        uint8_t b[128] = {0, 9, 0, 2};
        const uint8_t head[] = {0, 0, 0, 32, 1, 44, 0, 6, 0, 27, 0, 16, 0, 28, 0, 16, 0, 7, 0, 2, 0, 11, 0, 2, 0, 4, 0, 1, 0, 6, 0, 1,
                                1, 44, 0, 42};
        char src[46], dst[46];
        memcpy(b + 20, head, sizeof(head));
        lab_ip6_text(bad, i % 3, src);
        lab_ip6_text(lab_office[H_DC].ip, 0, dst);
        inet_pton(AF_INET6, src, b + 56);
        inet_pton(AF_INET6, dst, b + 72);
        b[88] = 0xA0; b[89] = (uint8_t)i; b[91] = (uint8_t)(20 + i); b[92] = 6; b[93] = 0x02;
        flow_collector_ingest_datagram(0, lab_office[H_GW].ip, b, 98);
    }
    IdsGuiAlert a = {0};
    int n = rows("Port Scan (Flow Telemetry)", bad, &a);
    LAB_CHECK(n == 1, "21 ports in the router's IPv6 records, 7 from each address, are one scan by %s (%d) | %s", bad, n, a.description);
}

static void t_evidence(void) {
    setup();
    const char *bad = lab_office[H_LAPTOP2].ip;
    char out[320];
    double t = (double)time(NULL) - 5;
    LabCap *c = scan(t, bad, 40);
    lab_ping(c, t + 2, lab_office[H_TV].ip, lab_office[H_NAS].ip, 1);
    feed(c, "evidence.pcap", 1);
    lab_path(out, sizeof(out), "evidence.pcap");
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *p = pcap_open_offline(out, err);
    struct pcap_pkthdr *h;
    const u_char *data;
    int all = 0;
    flight_rec_init();
    for (; p && pcap_next_ex(p, &h, &data) == 1; all++)
        flight_rec_push(data, (int)h->caplen, (int)h->len, (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1e6, DLT_EN10MB);
    if (p) pcap_close(p);
    lab_path(out, sizeof(out), "evidence_out.pcap");
    uint32_t n = 0;
    int rc = flight_rec_dump_ondemand(bad, 60, out, &n);
    /* 40 probes, 40 answers and the announcements; not the ping of others. */
    LAB_CHECK(rc == 0 && n >= 80 && (int)n < all - 2,
              "the packets of %s include what it sent over IPv6 (%u of %d)", bad, n, all);
}

int main(void) {
    lab_isolate("lab_ipv6");
    lab_boot("watched by its IPv4 address", t_watched, 0);
    lab_boot("a device without IPv4", t_no_ipv4, 0);
    lab_boot("posing as another device", t_impostor, 0);
    lab_boot("ordinary dual-stack work", t_ordinary, 0);
    lab_boot("offline analysis", t_sandbox, 0);
    lab_boot("router records", t_router, 0);
    lab_boot("evidence", t_evidence, 0);
    return lab_finish();
}
