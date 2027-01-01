/*
 * test_live_capture.c — The capture on a real (virtual) network card, in a network namespace of
 * its own: nothing reaches a real network. Exit code 77 = not possible here.
 *   1) a forged ARP answer under the MAC address of the sensor is seen, an echo is not reported
 *   2) the card disappears and comes back: the capture says so and goes on
 *   1b) a second card is listened on, what comes in on both counts once, a rush brings in more
 *       threads and loses nothing, and devices on the second card are found
 *   3) --headless finds the router itself
 *   4) the daily clean-up keeps what the setting says
 */
#include "app_config.h"
#include "arbiter.h"
#include "arp_block.h"
#include "arp_scanner.h"
#include "engine_runtime.h"
#include "passive_discovery.h"
#include "networks.h"
#include "hands_off.h"
#include "capture_lanes.h"
#include "platform.h"
#include "siphon.h"
#include "storage.h"
#include "warden.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const uint8_t ME[6] = {2, 0, 0, 0, 0, 1}, EVIL[6] = {2, 0, 0, 0, 0, 0x66}, GW[6] = {2, 0, 0, 0, 0, 0xfe}, ALL[6] = {255, 255, 255, 255, 255, 255};
static int g_bad = 0;

static void check(int ok, const char *what) {
    printf("  %s  %s\n", ok ? "ok  " : "FAIL", what);
    fflush(stdout);
    g_bad += !ok;
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC), rc = fd < 0 ? -1 : (int)write(fd, text, strlen(text));
    if (fd >= 0) close(fd);
    return rc < 0 ? -1 : 0;
}

static int sh(const char *cmd) { int rc = system(cmd); return WIFEXITED(rc) ? WEXITSTATUS(rc) : 1; }

static int card_up(void) {
    return sh("ip link add veth0 address 02:00:00:00:00:01 type veth peer name veth1 address 02:00:00:00:00:66 && "
              "ip addr add 10.9.0.1/24 dev veth0 && ip link set veth0 up && ip link set veth1 up && "
              "ip route replace default via 10.9.0.254 dev veth0");
}

static void frame(const char *card, const uint8_t eth[6], const uint8_t sender[6], const char *sip, const char *tip, int op) {
    uint8_t f[60] = {0};
    static const uint8_t head[] = {8, 6, 0, 1, 8, 0, 6, 4, 0};
    memcpy(f, ALL, 6);
    memcpy(f + 6, eth, 6);
    memcpy(f + 12, head, sizeof(head));
    f[21] = (uint8_t)op;
    memcpy(f + 22, sender, 6);
    inet_pton(AF_INET, sip, f + 28);
    inet_pton(AF_INET, tip, f + 38);
    struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_ifindex = (int)if_nametoindex(card), .sll_halen = 6 };
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0 || sendto(fd, f, sizeof(f), 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)sizeof(f)) perror("send");
    if (fd >= 0) close(fd);
}

static int alerts(const char *sig) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS), hits = 0;
    for (int i = 0; i < n; i++) hits += strstr(a[i].sig_name, sig) != NULL;
    return hits;
}

#define WAIT(cond, ms) do { for (int w_ = 0; w_ < (ms) / 20 && !(cond); w_++) platform_sleep_ms(20); } while (0)

static int state(void) { CaptureHealth h; full_monitor_get_health(&h); return h.state; }

/* The router: answers who asks for 10.9.0.254 */
static _Atomic int g_router = 1;
static void *router(void *arg) {
    (void)arg;
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_ifindex = (int)if_nametoindex("veth1") };
    struct timeval tv = {0, 200000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0) perror("bind");
    uint8_t f[128], gw[4];
    inet_pton(AF_INET, "10.9.0.254", gw);
    while (g_router)
        if (recv(fd, f, sizeof(f), 0) >= 42 && f[21] == 1 && memcmp(f + 38, gw, 4) == 0)
            frame("veth1", GW, GW, "10.9.0.254", "10.9.0.1", 2);
    close(fd);
    return NULL;
}

/* A TCP SYN. `id` makes every packet another one. */
static void syn_frame(uint8_t f[60], const char *s, const char *d, int dp, int id) {
    memset(f, 0, 60);
    memcpy(f, GW, 6);
    memcpy(f + 6, EVIL, 6);
    f[12] = 8; f[14] = 0x45; f[17] = 40; f[18] = (uint8_t)(id >> 8); f[19] = (uint8_t)id; f[22] = 64; f[23] = 6;
    inet_pton(AF_INET, s, f + 26);
    inet_pton(AF_INET, d, f + 30);
    f[34] = 0xA0; f[35] = 1; f[36] = (uint8_t)(dp >> 8); f[37] = (uint8_t)dp; f[38] = (uint8_t)(id >> 16); f[46] = 0x50; f[47] = 2;
}

static int wire(const char *card) {
    struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_ifindex = (int)if_nametoindex(card) };
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0) perror("wire");
    return fd;
}

/* TCP only: the kernel says something on its cards now and then. */
static long long seen(void) { FullStats s; full_monitor_get_stats(&s); return s.tcp; }
static int more_state(void) { CardHealth c[MORE_CARDS]; return full_monitor_get_more_cards(c, MORE_CARDS) == 1 ? c[0].state : -1; }

static int card2_up(void) {
    return sh("ip link add veth2 address 02:00:00:00:00:02 type veth peer name veth3 address 02:00:00:00:00:67 && "
              "ip addr add 10.20.0.1/24 dev veth2 && ip link set veth2 up && ip link set veth3 up");
}

/* The machine at the other end of the second card: answers for 10.20.0.9 */
static _Atomic int g_far = 1;
static void *far_host(void *arg) {
    (void)arg;
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_ifindex = (int)if_nametoindex("veth3") };
    struct timeval tv = {0, 200000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0) perror("bind");
    uint8_t f[128];
    static const uint8_t it[6] = {2, 0, 0, 0, 0, 0x99}, ip[4] = {10, 20, 0, 9};
    while (g_far)
        if (recv(fd, f, sizeof(f), 0) >= 42 && f[21] == 1 && memcmp(f + 38, ip, 4) == 0) frame("veth3", it, it, "10.20.0.9", "10.20.0.1", 2);
    close(fd);
    return NULL;
}

static void test_more_cards(void) {
    uint8_t f[60];
    check(card2_up() == 0, "a second card");
    ash_settings_set(NETWORKS_CARDS_SETTING, "veth2");
    networks_apply();
    WAIT(more_state() == CAPTURE_OK, 3000);
    check(more_state() == CAPTURE_OK, "is listened on without a restart");
    const int a = wire("veth1"), b = wire("veth3");
    for (int i = 0; i < 60; i++) {
        syn_frame(f, "10.20.0.66", "10.20.0.5", 20 + i, i);
        if (send(b, f, 60, 0) != 60) perror("send");
        /* closed: the answer comes from the port that was asked */
        syn_frame(f, "10.20.0.5", "10.20.0.66", 0xA001, 900 + i);
        memcpy(f, EVIL, 6); memcpy(f + 6, GW, 6);
        f[34] = 0; f[35] = (uint8_t)(20 + i); f[47] = 0x14;
        if (send(b, f, 60, 0) != 60) perror("send");
    }
    WAIT(alerts("Port Scan"), 3000);
    check(alerts("Port Scan") == 1, "a port scan on the second card is seen");

    platform_sleep_ms(200);
    long long was = seen();
    for (int i = 0; i < 50; i++) {
        syn_frame(f, "10.9.0.254", "10.9.0.1", 443, 5000 + i);
        if (send(a, f, 60, 0) != 60 || send(b, f, 60, 0) != 60) perror("send");
    }
    platform_sleep_ms(400);
    printf("        %lld of 50 packets\n", seen() - was);
    check(seen() - was == 50, "a packet that comes in on both cards counts once");
    was = seen();
    for (int i = 0; i < 20; i++) if (send(a, f, 60, 0) != 60) perror("send");
    platform_sleep_ms(300);
    check(seen() - was == 20, "a repetition on one card counts every time");

    CaptureHealth h;
    was = seen();
    enum { RUSH = 40000 };
    for (int i = 0; i < RUSH; i++) { syn_frame(f, "10.9.0.254", "10.9.0.1", 1 + i % 50, 70000 + i); while (send(i & 1 ? a : b, f, 60, 0) != 60) platform_sleep_ms(1); if (i % 400 == 399) platform_sleep_ms(1); /* the queue of a virtual card holds 1,000 */ }
    WAIT(seen() - was >= RUSH, 8000);
    full_monitor_get_health(&h);
    printf("        %lld of %d packets, several threads helped %u times, lost %.2f %%\n", seen() - was, RUSH, h.rushes, h.drop_pct);
    check(seen() - was == RUSH && h.drop_pct == 0.0, "a rush is counted to the last packet");
    check(h.rushes > 0 || lanes_default_workers() == 0, "more threads took part");

    /* A blocked site has to be answered fast: the capture changes over and misses nothing. */
    was = seen();
    arbiter_init();
    arbiter_add_rule("10.9.0.77", "blocked.example", ARB_MODE_SINKHOLE);
    for (int i = 0; i < 400; i++) { syn_frame(f, "10.9.0.254", "10.9.0.1", 1 + i % 50, 200000 + i); if (send(a, f, 60, 0) != 60) perror("send"); platform_sleep_ms(5); }
    platform_sleep_ms(200);
    printf("        %lld of 400 packets\n", seen() - was);
    check(seen() - was == 400, "the change to fast answers loses nothing");
    arbiter_clear_rules();
    close(a);
    close(b);

    /* What Ashwire sends while it redirects: "the router is here". The capture sees it as well. */
    {
        unsigned char m[60] = {2, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 1, 10, 9, 0, 254, 2, 0, 0, 0, 0, 0x50, 10, 9, 0, 50};
        struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)if_nametoindex("veth0")};
        const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
        for (int i = 0; i < 20; i++) { if (sendto(fd, m, sizeof(m), 0, (struct sockaddr *)&to, sizeof(to)) < 0) perror("sendto"); platform_sleep_ms(5); }
        close(fd);
        platform_sleep_ms(300);
        PassiveHost *h = calloc(PASSIVE_MAX_HOSTS, sizeof(*h));
        int fooled = 0;
        for (int i = passive_discovery_snapshot(h, PASSIVE_MAX_HOSTS) - 1; i >= 0; i--) fooled |= !strcmp(h[i].ip, "10.9.0.254") && !strcasecmp(h[i].mac, "02:00:00:00:00:01");
        free(h);
        check(!fooled, "the search for devices does not believe our own redirection");
    }

    pthread_t th;
    pthread_create(&th, NULL, far_host, NULL);
    scanner_set_interface("veth0");
    scanner_full_scan_wait(20000);
    ScanResults *r = calloc(1, sizeof(*r));
    scanner_get_results(r);
    int found = 0;
    for (int i = 0; i < r->device_count; i++) found |= !strcmp(r->devices[i].ip, "10.20.0.9") && !strcasecmp(r->devices[i].mac, "02:00:00:00:00:99");
    check(found, "the search finds the device behind the second card");
    free(r);
    g_far = 0;
    pthread_join(th, NULL);

    arp_block_init();
    arp_block_set_context("veth0", "02:00:00:00:00:01", "10.9.0.254", "02:00:00:00:00:fe", "10.9.0.1");
    WAIT(arp_block_engine_ok(), 3000);
    check(arp_block_set("10.20.0.9", "02:00:00:00:00:99", 1) == ARP_BLOCK_FAR && !arp_block_is_blocked("10.20.0.9"), "cutting it off by ARP through the first card is refused, not pretended");
    hands_off_set((const char[1][64]){"10.9.0.33"}, 1);
    check(arp_block_set("10.9.0.33", "02:00:00:00:00:33", 1) == ARP_BLOCK_HANDS_OFF && arp_block_set("10.9.0.34", "02:00:00:00:00:34", 1) >= 0, "a device that is never touched cannot be blocked, its neighbour can");
    hands_off_set(NULL, 0);
    arp_block_set("10.9.0.34", "", 0);
    arp_block_cleanup();

    sh("ip link del veth2");
    WAIT(more_state() == CAPTURE_LOST, 4000);
    check(more_state() == CAPTURE_LOST && state() == CAPTURE_OK, "the second card is gone, the first goes on");
    card2_up();
    WAIT(more_state() == CAPTURE_OK, 9000);
    check(more_state() == CAPTURE_OK, "and is taken up again when it is back");
    ash_settings_set(NETWORKS_CARDS_SETTING, "");
    networks_apply();
    WAIT(more_state() == -1, 2000);
    platform_sleep_ms(200);
    sh("ip link del veth2");
    ids_purge_alerts();
}

static void test_capture(void) {
    const char *who[] = { "10.9.0.1", "10.9.0.254", "10.20.0.5" };
    full_monitor_init();
    ids_init();
    ids_scope_set(who, 3);
    ids_set_mac_context("02:00:00:00:00:01", "02:00:00:00:00:fe", "10.9.0.254", "10.9.0.1");
    full_monitor_start("veth0");
    WAIT(state() == CAPTURE_OK, 3000);
    check(state() == CAPTURE_OK, "the capture runs");
    platform_sleep_ms(300);

    /* We say it, a mirror port sends it back. */
    frame("veth0", ME, EVIL, "10.9.0.77", "10.9.0.1", 2);
    frame("veth1", ME, EVIL, "10.9.0.77", "10.9.0.1", 2);
    platform_sleep_ms(500);
    check(alerts("Sensor MAC") == 0, "the echo of our own frame is not reported");

    frame("veth1", ME, EVIL, "10.9.0.254", "10.9.0.1", 2);
    WAIT(alerts("Sensor MAC") && alerts("ARP Spoof"), 3000);
    check(alerts("ARP Spoof") == 1, "a forged router answer under the MAC address of the sensor is seen");
    check(alerts("Sensor MAC Address Forged") == 1, "and that somebody hides behind the sensor");

    ids_purge_alerts();
    test_more_cards();
    sh("ip link del veth0");
    WAIT(state() == CAPTURE_LOST, 4000);
    CaptureHealth h;
    full_monitor_get_health(&h);
    check(h.state == CAPTURE_LOST && h.error[0], "the lost network card is reported");
    check(card_up() == 0, "the card comes back under its old name");
    WAIT(state() == CAPTURE_OK, 12000);
    full_monitor_get_health(&h);
    check(h.state == CAPTURE_OK && h.restarts == 1, "the capture goes on by itself");
    platform_sleep_ms(300);
    /* Another attack than before: the same one is not repeated within two minutes. */
    frame("veth1", EVIL, EVIL, "10.9.0.1", "10.9.0.254", 2);
    WAIT(alerts("ARP IP Conflict"), 3000);
    check(alerts("ARP IP Conflict") == 1, "and WARDEN sees attacks again");
    full_monitor_get_health(&h);
    check(time(NULL) - h.last_frame_ts < 5, "the time of the last packet is known");

    /* Ending the capture while the card is away must not hang. */
    sh("ip link del veth0");
    WAIT(state() == CAPTURE_LOST, 4000);
    time_t t0 = time(NULL);
    full_monitor_stop();
    check(time(NULL) - t0 <= 2 && state() == CAPTURE_OFF, "it can be stopped while it waits for the card");
    full_monitor_cleanup();
    ids_cleanup();
}

static int count(const char *path, const char *what) {
    char line[1024];
    int n = 0;
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof(line), f)) n += strstr(line, what) != NULL;
    if (f) fclose(f);
    return n;
}

static void test_headless(const char *dir) {
    char cmd[900], out[200];
    pthread_t t;
    sh("ip link del veth0 2>/dev/null");
    check(card_up() == 0, "a fresh network");
    pthread_create(&t, NULL, router, NULL);
    snprintf(out, sizeof(out), "%s/alerts.jsonl", dir);
    FILE *f = fopen(out, "w");
    if (f) { fputs("{\"old\":1}\n", f); fclose(f); }
    snprintf(cmd, sizeof(cmd), "'%s' --headless --iface veth0 --scope 10.9.0.1,10.9.0.254 --duration 6 --out '%s' > '%s/headless.txt' 2>&1 &", ASHWIRE_BIN, out, dir);
    sh(cmd);
    snprintf(cmd, sizeof(cmd), "%s/headless.txt", dir);
    WAIT(count(cmd, "gw_mac=02:00:00:00:00:FE"), 4000);
    check(count(cmd, "gw_mac=02:00:00:00:00:FE") == 1, "--headless finds the MAC address of the router");
    g_router = 0;
    pthread_join(t, NULL);
    for (int i = 0; i < 5; i++) { frame("veth1", EVIL, EVIL, "10.9.0.254", "10.9.0.1", 2); platform_sleep_ms(100); }
    WAIT(count(cmd, "SUMMARY"), 9000);
    platform_sleep_ms(300);
    check(count(out, "ARP Spoof") == 1, "and reports a forged answer without --gateway-mac");
    check(count(out, "\"old\":1") == 1, "--out appends");
}

static int old_rows(void) {
    static StorageAlertRecord r[16];
    int n = storage_load_alerts(365, NULL, r, 16), hits = 0;
    for (int i = 0; i < n; i++) hits += strcmp(r[i].sig_name, "sixty days old") == 0;
    return hits;
}

static void test_retention(void) {
    check(storage_init() == 0, "a database");
    full_monitor_init();
    ids_init();
    storage_save_alert_ex_id(time(NULL) - 60 * 86400L, "sixty days old", "10.9.0.5", "10.9.0.6", 1, 2, "LOW", 0.25, 30, 0, "", "", "x", 0, "", "", "local", "", 0, "");
    ash_settings_set_int("retention_days", 365);
    engine_runtime_init(0);
    engine_runtime_tick(1.0);
    engine_runtime_tick(1.0 + 86401.0);
    check(old_rows() == 1, "365 days are kept: a row of 60 days is still there after the daily clean-up");
    ash_settings_set_int("retention_days", 7);
    engine_runtime_tick(1.0 + 2 * 86401.0);
    check(old_rows() == 0, "7 days are kept: now it is gone");
    full_monitor_cleanup();
    ids_cleanup();
    storage_cleanup();
}

int main(void) {
    char map[32], dir[] = "/tmp/ashwire-live-XXXXXX", cmd[80];
    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(map, sizeof(map), "0 %u 1", (unsigned)getuid());
    char gmap[32];
    snprintf(gmap, sizeof(gmap), "0 %u 1", (unsigned)getgid());
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 || put("/proc/self/setgroups", "deny") != 0 || put("/proc/self/uid_map", map) != 0 ||
        put("/proc/self/gid_map", gmap) != 0 || sh("ip link set lo up") != 0 || card_up() != 0) {
        printf("SKIP: no network namespace with a virtual card here\n");
        return 77;
    }
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    setenv("HOME", dir, 1);
    printf("=== test_live_capture ===\n");
    test_capture();
    test_headless(dir);
    test_retention();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    sh(cmd);
    printf("=== test_live_capture: %s ===\n", g_bad ? "FAILED" : "all passed");
    fflush(stdout);
    _exit(g_bad != 0);
}
