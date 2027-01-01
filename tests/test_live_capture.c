/*
 * test_live_capture.c — The capture on a real (virtual) network card, in a network namespace of
 * its own: nothing reaches a real network. Exit code 77 = not possible here.
 *   1) a forged ARP answer under the MAC address of the sensor is seen, an echo is not reported
 *   2) the card disappears and comes back: the capture says so and goes on
 *   3) --headless finds the router itself
 *   4) the daily clean-up keeps what the setting says
 */
#include "app_config.h"
#include "engine_runtime.h"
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

static void test_capture(void) {
    const char *who[] = { "10.9.0.1", "10.9.0.254" };
    full_monitor_init();
    ids_init();
    ids_scope_set(who, 2);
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
