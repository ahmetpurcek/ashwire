/*
 * test_hardening.c — What an attacker on the same network must not be able to do to WARDEN,
 * and how sure an alert may sound.
 *   1) own_frames: a frame is ours because we sent it, not because it says so
 *   2) packet numbers beyond 2^31
 *   3) the MAC address of the router: learned once, changed only by an administrator
 *   4) evidence decides the confidence; programs of Windows and OpenSSH are no malware
 */
#include "app_config.h"
#include "own_frames.h"
#include "platform.h"
#include "siphon.h"
#include "storage.h"
#include "threat_intel.h"
#include "warden.h"
#include "warden_sig.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const uint8_t ME[6] = {2, 0, 0, 0, 0, 1}, EVIL[6] = {2, 0, 0, 0, 0, 0x66}, GW[6] = {2, 0, 0, 0, 0, 0xfe}, GW2[6] = {2, 0, 0, 0, 0, 0xfd}, ALL[6] = {255, 255, 255, 255, 255, 255};
#define GW_IP "192.168.50.1"
#define MY_IP "192.168.50.5"
#define PC_IP "192.168.50.41"

static int mine(int family, const uint8_t *a) {
    uint8_t me[4];
    inet_pton(AF_INET, MY_IP, me);
    return family == AF_INET && memcmp(a, me, 4) == 0;
}

/* `tag`: with a VLAN tag, as a mirror port sends it back */
static int arp(uint8_t *f, const uint8_t eth[6], const uint8_t sender[6], const char *sip, const char *tip, int op, int tag) {
    int n = 12;
    memset(f, 0, 64);
    memcpy(f, ALL, 6);
    memcpy(f + 6, eth, 6);
    if (tag) { f[n++] = 0x81; f[n++] = 0; f[n++] = 0; f[n++] = 10; }
    static const uint8_t head[] = {8, 6, 0, 1, 8, 0, 6, 4, 0};
    memcpy(f + n, head, sizeof(head));
    n += (int)sizeof(head);
    f[n++] = (uint8_t)op;
    memcpy(f + n, sender, 6);
    inet_pton(AF_INET, sip, f + n + 6);
    inet_pton(AF_INET, tip, f + n + 16);
    return 60;
}

static int ip4(uint8_t *f, const uint8_t eth[6], const char *src, const char *dst, int extra) {
    memset(f, 0, 64);
    memcpy(f, GW, 6);
    memcpy(f + 6, eth, 6);
    f[12] = 8;
    f[14] = 0x45;
    f[18] = (uint8_t)extra;      /* the IP id differs from packet to packet */
    f[23] = 6;
    inet_pton(AF_INET, src, f + 26);
    inet_pton(AF_INET, dst, f + 30);
    return 60;
}

static void test_own_frames(void) {
    static OwnFrames o;
    uint8_t f[64];
    int n;
    own_frames_init(&o, ME, mine);
#define OUT(t) own_frames_judge(&o, 1, f, n, t)
#define IN(t)  own_frames_judge(&o, 0, f, n, t)
    n = arp(f, ME, EVIL, GW_IP, PC_IP, 2, 0);
    assert(IN(100.0) == 1);                                    /* forged */
    n = arp(f, EVIL, EVIL, GW_IP, PC_IP, 2, 0);
    assert(IN(100.0) == 0);                                    /* not our address: no question for us */
    n = arp(f, ME, ME, MY_IP, PC_IP, 1, 0);
    assert(IN(100.0) == 0);                                    /* our own question, sent back by a mirror port */
    n = arp(f, ME, EVIL, MY_IP, PC_IP, 2, 0);
    assert(IN(100.0) == 1);                                    /* "the sensor is over there" */

    /* While devices are redirected we do say that the router is here. Its echo is ours, also with
     * the tag of the switch. */
    n = arp(f, ME, ME, GW_IP, PC_IP, 2, 0);
    assert(OUT(200.0) == 0 && IN(200.1) == 0);
    n = arp(f, ME, ME, GW_IP, PC_IP, 2, 1);
    assert(IN(200.2) == 0);
    assert(IN(200.0 + OWN_ECHO_SEC + 1) == 1);                 /* much too late for an echo */
    n = arp(f, ME, EVIL, GW_IP, PC_IP, 2, 0);
    assert(IN(200.2) == 1);                                    /* another claim is no echo */

    n = ip4(f, ME, "10.0.0.9", "203.0.113.5", 1);
    assert(IN(300.0) == 1);
    assert(OUT(301.0) == 0);                                   /* we pass it on for a redirected device */
    n = ip4(f, ME, "10.0.0.9", "203.0.113.5", 2);
    assert(IN(301.5) == 0);
    n = ip4(f, ME, MY_IP, "203.0.113.5", 2);
    assert(IN(301.5) == 0);

    /* Thousands of connections passed on push out old entries, not the newest. */
    for (int i = 0; i < 3000; i++) {
        char dst[20];
        snprintf(dst, sizeof(dst), "198.51.%d.%d", i / 250, i % 250 + 1);
        n = ip4(f, ME, "10.0.0.9", dst, 1);
        OUT(400.0 + i * 0.0001);
        assert(IN(400.0 + i * 0.0001) == 0);
    }
    /* Nonsense does not crash. */
    for (int len = 0; len < 60; len++) own_frames_judge(&o, 0, f, len, 1.0);
    printf("  [OK] 1. a frame is ours because we sent it\n");
}

static void test_big_numbers(void) {
    long long cur = 3000000000LL;
    PacketRecord *p = calloc(1, sizeof(*p));
    assert(sizeof(p->packet_number) == 8);
    FullStats st;
    assert(sizeof(st.total) == 8 && sizeof(st.tcp) == 8);
    full_monitor_init();
    assert(full_monitor_get_new_packets(&cur, p, 1) == 0 && full_monitor_get_packet_by_num(cur, p) == 0);
    free(p);
    printf("  [OK] 2. packet numbers have 64 bits\n");
}

static int alerts(const char *sig, IdsGuiAlert *first) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS), hits = 0;
    for (int i = 0; i < n; i++)
        if (strstr(a[i].sig_name, sig) && ++hits == 1 && first) *first = a[i];
    return hits;
}

static void feed(const uint8_t *f, int n, int forged) {
    PacketRecord p;
    memset(&p, 0, sizeof(p));
    p.timestamp = (double)time(NULL);
    p.length = n;
    if (forged) ids_process_forged_dlt(1, &p, f, n);
    else ids_process_packet_raw(&p, f, n);
}

static const char *txt(const uint8_t m[6]) {
    static char s[4][18];
    static int at;
    at = (at + 1) & 3;
    snprintf(s[at], 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return s[at];
}

static void warden_start(void) {
    ids_cleanup();
    ids_init();
    ids_purge_alerts();
    const char *one[] = { PC_IP, GW_IP };
    ids_scope_set(one, 2);
}

static void context(const uint8_t gw[6]) { ids_set_mac_context(txt(ME), txt(gw), GW_IP, MY_IP); }

static void test_router(void) {
    uint8_t f[64];
    IdsGuiAlert a;
    IdsGatewayState g;

    warden_start();
    context(GW);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_OK && strcasecmp(g.mac, txt(GW)) == 0);

    /* Under the address of the sensor */
    int n = arp(f, ME, EVIL, GW_IP, PC_IP, 2, 0);
    feed(f, n, 0);
    assert(alerts("", NULL) == 0);                             /* libpcap's copy: nobody knows yet */
    feed(f, n, 1);
    assert(alerts("ARP Spoof", &a) == 1 && strcmp(a.severity, "CRITICAL") == 0 && a.confidence >= 70);
    assert(alerts("Sensor MAC Address Forged", &a) == 1 && strcmp(a.severity, "HIGH") == 0 && strstr(a.description, "hides behind it"));

    /* The ARP table of the system was poisoned. */
    warden_start();
    context(GW);
    for (int i = 0; i < 5; i++) context(EVIL);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_CHANGED && strcasecmp(g.mac, txt(GW)) == 0 && strcasecmp(g.new_mac, txt(EVIL)) == 0);
    assert(alerts("Gateway MAC Address Changed", &a) == 1 && strcmp(a.severity, "HIGH") == 0 && strstr(a.description, "ARP attack"));
    assert(strcmp(a.src_ip, GW_IP) != 0);                      /* the router is not the culprit */
    n = arp(f, GW, GW, GW_IP, PC_IP, 2, 0);
    feed(f, n, 0);
    assert(alerts("ARP Spoof", NULL) == 0);                    /* nor is it accused for answering */
    n = arp(f, EVIL, EVIL, GW_IP, PC_IP, 2, 0);
    feed(f, n, 0);
    assert(alerts("ARP Spoof", NULL) == 1);

    /* While Ashwire redirects it says itself that the router is here. */
    const int before = alerts("Gateway MAC Address Changed", NULL);
    context(ME);
    ids_get_gateway_state(&g);
    assert(strcasecmp(g.mac, txt(GW)) == 0 && alerts("Gateway MAC Address Changed", NULL) == before);

    /* "That is not my router" */
    assert(ids_gateway_decide(txt(GW2), 1) == -1);
    assert(ids_gateway_decide(txt(EVIL), 0) == 0);
    context(EVIL);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_OK && strcasecmp(g.mac, txt(GW)) == 0);

    /* A second router of a pair, confirmed once: from then on it may take over. */
    warden_start();
    context(GW);
    context(GW2);
    assert(ids_gateway_decide(txt(GW2), 1) == 0);
    context(GW); context(GW2); context(GW);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_OK && alerts("Gateway MAC Address Changed", NULL) == 1);
    n = arp(f, GW2, GW2, GW_IP, PC_IP, 2, 0);
    feed(f, n, 0);
    assert(alerts("ARP Spoof", NULL) == 0);

    /* After a restart: both are still known, the attacker is asked about. */
    warden_start();
    context(GW2);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_OK && alerts("", NULL) == 0);
    warden_start();
    context(EVIL);
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_ADOPTED && alerts("Gateway MAC Address Changed", &a) == 1 && strstr(a.description, "last time"));
    n = arp(f, GW, GW, GW_IP, PC_IP, 2, 0);
    feed(f, n, 0);
    assert(alerts("ARP Spoof", NULL) == 0);
    assert(ids_gateway_decide(txt(EVIL), 0) == 0);
    ids_get_gateway_state(&g);
    assert(strcasecmp(g.mac, txt(EVIL)) != 0);

    /* Another network with another router address: learned without a word. */
    warden_start();
    ids_set_mac_context(txt(ME), txt(EVIL), "10.20.0.1", "10.20.0.7");
    ids_get_gateway_state(&g);
    assert(g.state == IDS_GW_OK && alerts("", NULL) == 0);
    printf("  [OK] 3. the router is who it was, until an administrator says otherwise\n");
}

static void udp(uint8_t *f, int n, const char *dst) {
    memset(f, 0, (size_t)n);
    memcpy(f, GW, 6);
    memcpy(f + 6, EVIL, 6);
    f[12] = 8;
    f[14] = 0x45;
    f[17] = (uint8_t)(n - 14);
    f[22] = 64;
    f[23] = 17;
    inet_pton(AF_INET, PC_IP, f + 26);
    inet_pton(AF_INET, dst, f + 30);
    f[34] = 0xc0; f[36] = 0x20; f[39] = (uint8_t)(n - 34);
}

static void test_confidence(void) {
    IdsGuiAlert a;
    uint8_t f[200];
    warden_start();
    context(GW);
    for (int i = 0; i < 400; i++) { udp(f, 160, "203.0.113.80"); feed(f, 160, 0); }      /* a voice call */
    assert(alerts("UDP Flood", NULL) == 0);
    for (int i = 0; i < 5000; i++) { udp(f, 160, "203.0.113.80"); feed(f, 160, 0); }     /* much more, and nothing comes back */
    assert(alerts("UDP Flood", &a) == 1);
    assert(a.confidence >= 40 && a.confidence < 60 && strcmp(a.severity, "MEDIUM") == 0 && a.evidence_bits);

    /* Many DNS questions are a hint and no more: the alert says so itself. */
    for (int i = 0; i < 160; i++) {
        static const uint8_t ask[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1};
        udp(f, 42 + (int)sizeof(ask), "203.0.113.53");
        f[36] = 0; f[37] = 53;
        memcpy(f + 42, ask, sizeof(ask));
        feed(f, 42 + (int)sizeof(ask), 0);
    }
    assert(alerts("DNS Anomaly", &a) == 1);
    assert(a.confidence < 40 && strcmp(a.severity, "LOW") == 0 && a.evidence_bits && a.fp_reason[0] && !a.mitre_id[0]);

    const char *who;
    assert(wardensig_hassh_known_bad("ec7378c1a92f5a8dde7e8b7a1ddf33d1", &who) == 0);     /* OpenSSH 7.9 - 8.1 */
    assert(wardensig_hassh_known_bad("06046964c022c6407d15a27b12a6a4fb", &who) == 0);     /* OpenSSH 7.4 - 7.8 */
    printf("  [OK] 4. an alert sounds as sure as its evidence is\n");
}

int main(void) {
    char dir[] = "/tmp/ashwire-hardening-XXXXXX", cmd[80];
    assert(mkdtemp(dir));
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    printf("=== test_hardening ===\n");
    test_own_frames();
    test_big_numbers();
    assert(storage_init() == 0);
    test_router();
    test_confidence();
    ids_cleanup();
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) return 1;
    printf("=== test_hardening: all passed ===\n");
    return 0;
}
