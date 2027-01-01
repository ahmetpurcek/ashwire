/*
 * The search for devices in the background, on a virtual card in a network of its own: the first look
 * asks everybody, then it stays quiet, and still sees who comes. Exit code 77 = not possible here.
 */
#include "app_config.h"
#include "arp_scanner.h"
#include "passive_discovery.h"
#include "platform.h"
#include "siphon.h"
#include "warden.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_bad;
static void check(int ok, const char *what) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); fflush(stdout); g_bad += !ok; }
static int put(const char *path, const char *text) { int fd = open(path, O_WRONLY | O_CLOEXEC), rc = fd < 0 ? -1 : (int)write(fd, text, strlen(text)); if (fd >= 0) close(fd); return rc < 0 ? -1 : 0; }
static int sh(const char *c) { int rc = system(c); return WIFEXITED(rc) ? WEXITSTATUS(rc) : 1; }

/* The other end: counts what is asked, answers for the devices that are there. */
static _Atomic int g_run = 1, g_all, g_direct, g_here[256];
static int g_fd;
static void answer(int who, const uint8_t *to, int op) {
    uint8_t f[60] = {0};
    static const uint8_t head[] = {8, 6, 0, 1, 8, 0, 6, 4, 0};
    memcpy(f, to, 6);
    f[6] = 2; f[11] = (uint8_t)who;
    memcpy(f + 12, head, sizeof(head));
    f[21] = (uint8_t)op;
    memcpy(f + 22, f + 6, 6);
    f[28] = 10; f[29] = 9; f[31] = (uint8_t)who;
    f[38] = 10; f[39] = 9; f[41] = op == 1 ? (uint8_t)who : 1;
    if (send(g_fd, f, 60, 0) != 60) perror("send");
}
static void *far_end(void *arg) {
    (void)arg;
    uint8_t f[200];
    while (g_run) {
        struct pollfd p = {g_fd, POLLIN, 0};
        struct sockaddr_ll from;
        socklen_t n = sizeof(from);
        if (poll(&p, 1, 100) <= 0 || recvfrom(g_fd, f, sizeof(f), 0, (struct sockaddr *)&from, &n) < 42 || from.sll_pkttype == PACKET_OUTGOING || f[21] != 1) continue;
        if (f[0] == 0xff) g_all++; else g_direct++;
        if (f[38] == 10 && g_here[f[41]]) answer(f[41], f + 6, 2);
    }
    return NULL;
}

static int known(int who) {
    static ScanResults r;
    char ip[20];
    snprintf(ip, sizeof(ip), "10.9.0.%d", who);
    scanner_get_results(&r);
    for (int i = 0; i < r.device_count; i++) if (!strcmp(r.devices[i].ip, ip)) return 1;
    return 0;
}
#define WAIT(c, ms) ({ for (int w_ = 0; w_ < (ms) / 50 && !(c); w_++) platform_sleep_ms(50); !!(c); })

int main(void) {
    char map[32], gmap[32], dir[] = "/tmp/ashwire-scan-XXXXXX", cmd[80];
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* The pace, for the networks of this world. */
    static const int k[][2] = {{254, 127}, {1022, 511}, {4094, 1800}, {65534, 1800}, {14, 120}};
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        const int slice = scanner_roll_slice(k[i][0], 15), sec = (k[i][0] + slice - 1) / slice * 15;
        printf("        %5d addresses: %4d every 15 s, all in %4d s\n", k[i][0], slice, sec);
        ok &= sec <= k[i][1] + 15 && (sec >= 1700 || slice <= 32);
    }
    check(ok, "two broadcasts a second, nobody waits longer than half an hour");

    snprintf(map, sizeof(map), "0 %u 1", (unsigned)getuid());
    snprintf(gmap, sizeof(gmap), "0 %u 1", (unsigned)getgid());
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 || put("/proc/self/setgroups", "deny") != 0 || put("/proc/self/uid_map", map) != 0 || put("/proc/self/gid_map", gmap) != 0 ||
        sh("ip link set lo up && ip link add veth0 address 02:00:00:00:00:01 type veth peer name veth1 && ip addr add 10.9.0.1/24 dev veth0 && ip link set veth0 up && ip link set veth1 up && ip route add default via 10.9.0.254") != 0) {
        printf("SKIP: no network namespace with a virtual card here\n");
        return 77;
    }
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    setenv("HOME", dir, 1);
    struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_ifindex = (int)if_nametoindex("veth1")};
    g_fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (bind(g_fd, (struct sockaddr *)&at, sizeof(at)) != 0) perror("bind");
    g_here[20] = g_here[21] = g_here[254] = 1;
    pthread_t th;
    pthread_create(&th, NULL, far_end, NULL);

    full_monitor_init();
    ids_init();
    scanner_init();
    scanner_set_interface("veth0");
    full_monitor_start("veth0");
    scanner_start_auto_scan(1);
    check(WAIT(known(20) && known(21), 15000), "the first look finds who is there");
    platform_sleep_ms(4000);
    const int first = g_all;
    check(first > 250, "it asks for every address");

    g_all = g_direct = 0;
    platform_sleep_ms(10000);
    printf("        then: %d broadcasts and %d direct questions in ten seconds\n", (int)g_all, (int)g_direct);
    check(g_all <= 35, "after that it is quiet: three broadcasts a second and not seventy");
    check(known(20) && known(21), "and forgets nobody");

    g_here[77] = 1;
    answer(77, (const uint8_t[6]){255, 255, 255, 255, 255, 255}, 1);      /* as every device does when it joins */
    check(WAIT(known(77), 4000), "who joins is seen in seconds, without being asked for");

    g_all = 0;
    scanner_full_scan_wait(20000);
    check(g_all > 250, "\"Scan now\" asks everybody at once");

    g_run = 0;
    pthread_join(th, NULL);
    full_monitor_stop();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    sh(cmd);
    printf("=== test_live_scan: %s ===\n", g_bad ? "FAILED" : "all passed");
    fflush(stdout);
    _exit(g_bad != 0);
}
