/*
 * test_lab_routers.c — is a device judged fairly when only the router's flow
 * records (NetFlow v5/v9, IPFIX) tell what it does? The records are built here
 * and handed to the collector directly; there is no router and no socket.
 */
#include "lab.h"
#include "lab_traffic.h"
#include "behavior.h"
#include "flow_collector.h"
#include "platform.h"
#include "warden.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#define ROUTER  "192.168.50.1"
#define ROUTER2 "192.168.50.2"
#define PC      "192.168.50.31"
#define OUTSIDE "198.18.40.7"
#define SYN 0x02
#define RST 0x04
#define ACK 0x10
#define ALL 0x1b          /* a whole connection: SYN ACK PSH FIN */
#define MB  (1024u * 1024u)
#define UP  (40u * 86400u * 1000u)      /* the router has been up for 40 days */

static void p16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void p32(uint8_t *p, uint32_t v) { p16(p, v >> 16); p16(p + 2, v & 0xffff); }

typedef struct { const char *src, *dst; unsigned sport, dport, proto, flags; uint32_t bytes; double ago, lasted; } Rec;

/* `ago`: started so many seconds before the export. The router's own clock is wrong on purpose. */
static void v5(const char *router, Rec r) {
    uint8_t b[72] = {0};
    p16(b, 5); p16(b + 2, 1); p32(b + 4, UP); p32(b + 8, 86400 * 365);
    inet_pton(AF_INET, r.src, b + 24); inet_pton(AF_INET, r.dst, b + 28);
    p32(b + 40, 1 + r.bytes / 1400); p32(b + 44, r.bytes);
    p32(b + 48, UP - (uint32_t)(r.ago * 1000)); p32(b + 52, UP - (uint32_t)((r.ago - r.lasted) * 1000));
    p16(b + 56, r.sport); p16(b + 58, r.dport); b[61] = (uint8_t)r.flags; b[62] = (uint8_t)r.proto;
    flow_collector_ingest_datagram(0, router, b, sizeof(b));
}

static void v9(const char *router, Rec r) {
    static const int f[][2] = {{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {6, 1}, {1, 4}, {2, 4}, {22, 4}, {21, 4}};
    uint8_t b[200] = {0};
    size_t o = 20, set = 20;
    p16(b, 9); p16(b + 2, 2); p32(b + 4, UP); p32(b + 8, 86400 * 365);
    p16(b + o + 4, 300); p16(b + o + 6, 10); o += 8;
    for (int i = 0; i < 10; i++, o += 4) { p16(b + o, (unsigned)f[i][0]); p16(b + o + 2, (unsigned)f[i][1]); }
    p16(b + set + 2, (unsigned)(o - set));
    set = o; p16(b + o, 300); o += 4;
    inet_pton(AF_INET, r.src, b + o); inet_pton(AF_INET, r.dst, b + o + 4);
    p16(b + o + 8, r.sport); p16(b + o + 10, r.dport); b[o + 12] = (uint8_t)r.proto; b[o + 13] = (uint8_t)r.flags;
    p32(b + o + 14, r.bytes); p32(b + o + 18, 1 + r.bytes / 1400);
    p32(b + o + 22, UP - (uint32_t)(r.ago * 1000)); p32(b + o + 26, UP - (uint32_t)((r.ago - r.lasted) * 1000));
    o += 30; p16(b + set + 2, (unsigned)(o - set));
    flow_collector_ingest_datagram(0, router, b, o);
}

/* The router says that it looks at one packet in `rate` only. */
static void v9_sampling(const char *router, uint32_t rate) {
    uint8_t b[64] = {0};
    p16(b, 9); p16(b + 2, 2); p32(b + 4, UP);
    p16(b + 20, 1); p16(b + 22, 18); p16(b + 24, 400); p16(b + 26, 4); p16(b + 28, 4);
    p16(b + 30, 1); p16(b + 32, 4); p16(b + 34, 34); p16(b + 36, 4);
    p16(b + 38, 400); p16(b + 40, 12); p32(b + 42, 7); p32(b + 46, rate);
    flow_collector_ingest_datagram(0, router, b, 50);
}

/* IPFIX that also carries the bytes of the other direction as a vendor field (RFC 5103). */
static void ipfix(const char *router, Rec r, uint32_t came_back) {
    uint8_t b[200] = {0};
    size_t o = 16, set = 16;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    p16(b, 10); p32(b + 4, (uint32_t)tv.tv_sec);
    p16(b + o, 2); p16(b + o + 4, 310); p16(b + o + 6, 9); o += 8;
    static const int f[][2] = {{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {6, 2}, {1, 8}, {152, 8}};
    for (int i = 0; i < 8; i++, o += 4) { p16(b + o, (unsigned)f[i][0]); p16(b + o + 2, (unsigned)f[i][1]); }
    p16(b + o, 0x8001); p16(b + o + 2, 4); p32(b + o + 4, 29305); o += 8;
    p16(b + set + 2, (unsigned)(o - set));
    set = o; p16(b + o, 310); o += 4;
    inet_pton(AF_INET, r.src, b + o); inet_pton(AF_INET, r.dst, b + o + 4);
    p16(b + o + 8, r.sport); p16(b + o + 10, r.dport); b[o + 12] = (uint8_t)r.proto; p16(b + o + 13, r.flags);
    p32(b + o + 19, r.bytes);
    uint64_t ms = (uint64_t)((double)tv.tv_sec - r.ago) * 1000u;
    p32(b + o + 23, (uint32_t)(ms >> 32)); p32(b + o + 27, (uint32_t)ms);
    p32(b + o + 31, came_back);
    o += 35; p16(b + set + 2, (unsigned)(o - set));
    flow_collector_ingest_datagram(0, router, b, o);
}

static ScanResults g_scan;
static void setup(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_engine_set_devices(&g_scan);
    flow_collector_allowlist_clear();
    ids_purge_alerts();                   /* those of the scenario before this one */
}

/* ------------------------------------------------------------ C2 */

static void t_callbacks(void) {
    setup();
    static const double wobble[] = {0, 9, -7, 4, -11, 6, 2, -5};
    for (int i = 0; i < 40; i++) {
        Rec r = {PC, OUTSIDE, 41000u + (unsigned)i, 443, 6, ALL, 1800, 40 * 300 - i * 300 + wobble[i % 8], 2};
        v5(ROUTER, r);
        v5(ROUTER2, r);                       /* the second router on the way reports it too */
        Rec back = {OUTSIDE, PC, 443, 41000u + (unsigned)i, 6, ALL, 5200, r.ago, 2};
        v5(ROUTER, back);
    }
    IdsGuiAlert a = {0};
    LAB_CHECK(lab_alert_find("Beaconing (Unconfirmed)", &a) >= 0 && !strcmp(a.src_ip, PC) && !strcmp(a.dst_ip, OUTSIDE),
              "a call every 5 minutes is found in NetFlow v5 | %s", a.description);
    int calls = 0;
    const char *c = strstr(a.description, "s, ");
    if (c) sscanf(c + 3, "%d calls", &calls);
    LAB_CHECK(strstr(a.description, "every 30") || strstr(a.description, "every 29"), "with its real rhythm, although the router's clock is wrong");
    LAB_CHECK(calls > 20 && calls <= 40, "two routers do not double the calls (%d of 40)", calls);
    LAB_CHECK(lab_alert_count("Beaconing") == 1, "and it is one row (%d)", lab_alert_count("Beaconing"));
}

static void t_long_connection(void) {
    setup();
    for (int i = 0; i < 90; i++) {
        v9(ROUTER, (Rec){PC, OUTSIDE, 45000, 443, 6, i ? 0x18 : SYN | ACK | 0x08, 90000, 90 * 60 - i * 60, 59});
        v9(ROUTER, (Rec){PC, "198.18.40.8", 45001, 4500, 17, 0, 90000, 90 * 60 - i * 60, 59});
    }
    LAB_CHECK(lab_alert_count(NULL) == 0, "one long connection exported every minute is not a call every minute (%d alerts)", lab_alert_count(NULL));
}

/* ------------------------------------------------------------ scans */

static void slow(const char *router, int n) {
    for (int i = 0; i < n; i++)
        v9(router, (Rec){PC, lab_office[H_NAS].ip, 50000u + (unsigned)i, 20u + 7u * (unsigned)i, 6, SYN, 60, n * 300 - i * 300, 0});
}

static void t_slow_scan(void) {
    setup();
    slow(ROUTER, 30);
    IdsGuiAlert a = {0};
    LAB_CHECK(lab_alert_find("Slow Port Scan", &a) >= 0 && !strcmp(a.src_ip, PC) && !strcmp(a.severity, "MEDIUM") &&
              !strcmp(a.sensor_id, "netflow:" ROUTER), "a port every 5 minutes is found in NetFlow v9 | %s", a.description);
    LAB_CHECK(lab_alert_count(NULL) == 1, "in one row (%d)", lab_alert_count(NULL));
}

static void t_sampled(void) {
    setup();
    v9_sampling(ROUTER, 1000);
    slow(ROUTER, 30);
    for (int i = 0; i < 40; i++)
        v9(ROUTER, (Rec){PC, OUTSIDE, 41000u + (unsigned)i, 443, 6, SYN, 60, 40 * 300 - i * 300, 0});
    LAB_CHECK(lab_alert_count(NULL) == 0, "a router that looks at 1 packet in 1000 proves neither (%d alerts)", lab_alert_count(NULL));
    BehUpload up;
    double now = (double)time(NULL);
    behavior_upload_add_from(BEH_UP_ROUTER, "192.168.50.33", 0, now, &up);
    v9(ROUTER, (Rec){"192.168.50.33", OUTSIDE, 47000, 443, 6, ALL, 100000, 60, 50});
    behavior_upload_add_from(BEH_UP_ROUTER, "192.168.50.33", 0, now, &up);
    LAB_CHECK(up.today == 100000000ull, "but its byte counts are scaled up (%.0f MB)", (double)up.today / 1e6);
}

static void t_ordinary(void) {
    setup();
    for (int i = 0; i < 60; i++) {
        unsigned eph = 33000u + 131u * (unsigned)i;
        char client[20];
        snprintf(client, sizeof(client), "192.168.50.%d", 100 + i % 6);
        v5(ROUTER, (Rec){lab_office[H_NAS].ip, client, 445, eph, 6, ALL, 9000, 60, 5});
        v5(ROUTER, (Rec){client, lab_office[H_NAS].ip, eph, 445, 6, ALL, 3000, 60, 5});
        v5(ROUTER, (Rec){lab_office[H_GW].ip, client, 53, eph, 17, 0, 200, 60, 0});
        v5(ROUTER, (Rec){client, lab_office[H_GW].ip, eph, 53, 17, 0, 80, 60, 0});
        v9(ROUTER, (Rec){lab_office[H_NAS].ip, client, 8443, eph, 6, 0, 9000, 60, 5});
    }
    LAB_CHECK(lab_alert_count("Port Scan") == 0, "a file server, a name server and a web server that answer their clients scan nobody (%d)",
              lab_alert_count("Port Scan"));
}

static void t_fast_scan(void) {
    setup();
    for (unsigned i = 0; i < 40; i++)
        v5(ROUTER, (Rec){PC, lab_office[H_NAS].ip, 52000 + i, 1 + 25 * i, 6, SYN, 60, 40 - i, 0});
    LAB_CHECK(lab_alert_count("Port Scan (Flow Telemetry)") == 1, "40 ports in 40 seconds are one HIGH scan (%d)", lab_alert_count("Port Scan (Flow Telemetry)"));
    IdsGuiAlert a = {0};
    ids_purge_alerts();
    for (unsigned i = 0; i < 40; i++) {
        char to[20];
        snprintf(to, sizeof(to), "192.168.50.%u", 60 + i);
        v5(ROUTER, (Rec){"192.168.50.34", to, 52000 + i, 445, 6, SYN, 60, 40 - i, 0});
    }
    LAB_CHECK(lab_alert_find("Port Scan (Flow Telemetry)", &a) >= 0, "a worm that tries port 445 everywhere too | %s", a.description);
}

/* ------------------------------------------------------------ upload volume */

static void t_volume(void) {
    setup();
    behavior_set_params(0, 1, 0);
    BehUpload up;
    double now = (double)time(NULL);
    const char *nas = "192.168.50.35";
    behavior_upload_add(nas, 60ull * MB, now - 86400, &up);
    behavior_upload_add(nas, 60ull * MB, now, &up);
    v5(ROUTER, (Rec){nas, OUTSIDE, 47000, 443, 6, ALL, 60 * MB, 60, 50});
    ids_observe_upload("agent:nas", nas, OUTSIDE, 47000, 443, 60ull * MB);
    behavior_upload_add_from(BEH_UP_AGENT, nas, 0, now, &up);
    LAB_CHECK(up.today == 60ull * MB, "one backup seen by capture, router and agent counts once (%.0f MB)", (double)up.today / MB);
    LAB_CHECK(lab_alert_count("Data Exfiltration") == 0, "and is no theft");
    v5(ROUTER2, (Rec){nas, OUTSIDE, 47000, 443, 6, ALL, 60 * MB, 60, 50});
    v5(ROUTER, (Rec){nas, OUTSIDE, 47000, 443, 6, 0x18, 1 * MB, 8, 5});
    behavior_upload_add_from(BEH_UP_ROUTER, nas, 0, now, &up);
    LAB_CHECK(up.today == 61ull * MB, "nor does a second router on the way add it again (%.0f MB)", (double)up.today / MB);

    const char *pc = "192.168.50.36";
    behavior_upload_add_from(BEH_UP_AGENT, pc, 5ull * MB, now - 86400, &up);
    for (int i = 0; i < 100; i++) ids_observe_upload("agent:laptop", pc, OUTSIDE, 47001, 443, MB);
    IdsGuiAlert a = {0};
    LAB_CHECK(lab_alert_find("Data Exfiltration Anomaly", &a) >= 0 && !strcmp(a.src_ip, pc),
              "100 MB in small steps, seen only by the agent, is HIGH | %s", a.description);

    const char *dl = "192.168.50.37";
    ipfix(ROUTER, (Rec){dl, OUTSIDE, 47002, 443, 6, ALL, 2 * MB, 60, 50}, 900 * MB);
    behavior_upload_add_from(BEH_UP_ROUTER, dl, 0, now, &up);
    LAB_CHECK(up.today == 2ull * MB, "a 900 MB download reported next to it is not an upload (%.0f MB)", (double)up.today / MB);
}

int main(void) {
    lab_isolate("lab_routers");
    lab_boot("calls home every 5 minutes", t_callbacks, 0);
    lab_boot("one long connection", t_long_connection, 0);
    lab_boot("a port every 5 minutes", t_slow_scan, 0);
    lab_boot("a router that samples", t_sampled, 0);
    lab_boot("servers answering", t_ordinary, 0);
    lab_boot("fast scans", t_fast_scan, 0);
    lab_boot("upload volume", t_volume, 0);
    return lab_finish();
}
