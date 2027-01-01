/*
 * test_live_block.c — Blocks and limits against a device that has IPv6, too. Three network
 * namespaces: Ashwire with the switch, a device, and a router with "the internet" behind it.
 * Nothing reaches a real network. Exit code 77 = not possible here.
 *   1) a blocked device is off on IPv4 and IPv6, and back on both afterwards
 *   2) a device that shall use IPv4 only loses the IPv6 route and nothing else
 *   3) a speed limit counts the IPv6 of the device, whatever address it uses
 *   4) a site at an address that others use is blocked by name; old addresses become free
 */
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "app_config.h"
#include "device_addr.h"
#include "platform.h"
#include "storage.h"
#include "warden.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEV_MAC "02:00:00:00:00:41"
#define GW_MAC  "02:00:00:00:00:fe"
#define ME_MAC  "02:00:00:00:00:01"

static int g_bad = 0;
static pid_t g_dev, g_router;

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

/* A command in the namespace of somebody; 0 = here */
static int sh(pid_t who, const char *fmt, ...) {
    char cmd[900], all[1000];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    if (who) snprintf(all, sizeof(all), "nsenter -t %d -n sh -c '%s' >/dev/null 2>&1", (int)who, cmd);
    else snprintf(all, sizeof(all), "{ %s ; } >/dev/null 2>&1", cmd);
    const int rc = system(all);
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : 1;
}

static uint16_t sum(const uint8_t *p, int n, uint32_t s) {
    for (int i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* The router announces itself when it is asked, and now and then. */
static void announce(void) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV6));
    struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6), .sll_ifindex = (int)if_nametoindex("eth0")};
    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (fd < 0 || bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0) _exit(1);
    uint8_t f[14 + 40 + 16 + 32] = {0x33, 0x33, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0xfe, 0x86, 0xdd, 0x60}, in[1600];
    f[14 + 5] = 48; f[14 + 6] = 58; f[14 + 7] = 255;
    inet_pton(AF_INET6, "fe80::fe", f + 22);
    inet_pton(AF_INET6, "ff02::1", f + 38);
    uint8_t *ra = f + 54;
    ra[0] = 134; ra[4] = 64; ra[6] = 0x07; ra[7] = 0x08;                          /* router for 1800 s */
    uint8_t *pi = ra + 16;
    pi[0] = 3; pi[1] = 4; pi[2] = 64; pi[3] = 0xC0; pi[6] = 0x0e; pi[7] = 0x10; pi[10] = 0x0e; pi[11] = 0x10;
    inet_pton(AF_INET6, "2001:db8:50::", pi + 16);
    uint32_t pseudo = 48 + 58;
    for (int i = 22; i < 54; i += 2) pseudo += (uint32_t)(f[i] << 8 | f[i + 1]);
    const uint16_t c = sum(ra, 48, pseudo);
    ra[2] = (uint8_t)(c >> 8); ra[3] = (uint8_t)c;
    for (time_t last = 0;;) {
        const ssize_t n = recv(fd, in, sizeof(in), 0);
        const int asked = n > 54 && in[20] == 58 && in[54] == 133;
        if (!asked && time(NULL) - last < 30) continue;
        last = time(NULL);
        if (sendto(fd, f, sizeof(f), 0, (struct sockaddr *)&at, sizeof(at)) < 0) perror("announce");
    }
}

static pid_t place(int router, int ready) {
    const pid_t p = fork();
    if (p) return p;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (unshare(CLONE_NEWNET) != 0 || write(ready, "x", 1) != 1) _exit(1);
    while (!if_nametoindex("eth0")) usleep(20000);
    if (router) { sleep(1); announce(); }
    for (;;) pause();
}

static int build(void) {
    int p[2];
    char c;
    if (pipe(p) != 0) return -1;
    g_dev = place(0, p[1]);
    g_router = place(1, p[1]);
    if (read(p[0], &c, 1) != 1 || read(p[0], &c, 1) != 1) return -1;
    return sh(0, "ip link set lo up && ip link add br0 address " ME_MAC " type bridge mcast_snooping 0 && ip link set br0 up && ip addr add 192.168.50.5/24 dev br0 && "
                 "ip link add p1 type veth peer name eth0 address " DEV_MAC " netns %d && ip link set p1 master br0 up && "
                 "ip link add p2 type veth peer name eth0 address " GW_MAC " netns %d && ip link set p2 master br0 up", (int)g_dev, (int)g_router) ||
           sh(g_router, "sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1 net.ipv6.conf.eth0.accept_dad=0; ip link set lo up && ip link set eth0 up && "
                        "ip addr add 192.168.50.1/24 dev eth0 && ip addr add fe80::fe/64 dev eth0 nodad && ip addr add 2001:db8:50::1/64 dev eth0 nodad && "
                        "ip addr add 203.0.113.9/32 dev lo && ip addr add 2001:db8:ffff::9/128 dev lo") ||
           sh(g_dev, "sysctl -qw net.ipv6.conf.eth0.accept_ra=1 net.ipv6.conf.eth0.accept_dad=0 net.ipv6.conf.eth0.router_solicitation_delay=0; ip link set lo up && "
                     "ip link set eth0 up && ip addr add 192.168.50.41/24 dev eth0 && ip route add default via 192.168.50.1");
}

static int v4(void) { return sh(g_dev, "ping -c1 -W1 203.0.113.9") == 0; }
static int v6(void) { return sh(g_dev, "ping -6 -c1 -W1 2001:db8:ffff::9") == 0; }
static int route6(void) { return sh(g_dev, "ip -6 route show default | grep -q default") == 0; }
#define WAIT(cond, sec) ({ int ok_ = 0; for (double t_ = 0; t_ < (sec) && !(ok_ = (cond)); t_ += 0.25) platform_sleep_ms(250); ok_; })

static void learn(const char *ip, const uint8_t mac[6]) { uint8_t a[16]; inet_pton(AF_INET6, ip, a); devaddr_learn(a, mac); }

static long class_bytes(const char *dev, int slot) {
    char cmd[200];
    long n = -1;
    snprintf(cmd, sizeof(cmd), "tc -s class show dev %s 2>/dev/null | grep -A1 'class htb [12]:%d ' | grep -o 'Sent [0-9]*' | cut -d' ' -f2", dev, slot);
    FILE *f = popen(cmd, "r");
    if (f) { if (fscanf(f, "%ld", &n) != 1) n = -1; pclose(f); }
    return n;
}

static void test_block(void) {
    static const uint8_t dev[6] = {2, 0, 0, 0, 0, 0x41}, gw[6] = {2, 0, 0, 0, 0, 0xfe};
    learn("fe80::fe", gw);                                 /* as WARDEN learns it from the traffic */
    learn("2001:db8:50:0:0:ff:fe00:41", dev);
    arp_block_init();
    arp_block_set_context("br0", ME_MAC, "192.168.50.1", GW_MAC, "192.168.50.5");
    WAIT(arp_block_engine_ok(), 3);
    check(arp_block_engine_ok(), "the block engine runs");
    check(arp_block_set("192.168.50.41", DEV_MAC, 1) == 1, "the device is blocked by its IPv4 address");
    check(WAIT(!v4(), 6), "it has no IPv4");
    check(WAIT(!v6(), 6), "and no IPv6");
    sh(g_dev, "ip -6 route replace default via fe80::fe dev eth0");      /* a server with a route set by hand */
    platform_sleep_ms(3500);
    check(!v6(), "not even with a route that was set by hand");
    sh(g_dev, "ip -6 route del default via fe80::fe dev eth0 proto boot");
    arp_block_set("192.168.50.41", DEV_MAC, 0);
    check(WAIT(v4(), 6), "after the block it has IPv4 again");
    check(WAIT(v6(), 12), "and IPv6");
}

static void test_only4(void) {
    const char mac[1][MAX_MAC_LEN] = {DEV_MAC};
    arp_block_ipv4_only(mac, 1);
    check(WAIT(!route6(), 8), "a device for IPv4 only loses its IPv6 route");
    check(!v6() && v4(), "and goes on over IPv4");
    check(sh(g_dev, "ping -6 -c1 -W1 2001:db8:50::1") == 0, "neighbours still reach each other over IPv6");
    /* The router announces itself again and again, and is taken back each time: how long is the gap? */
    const time_t until = time(NULL) + 6;
    double with = 0, worst = 0;
    while (time(NULL) < until) {
        struct timespec x, y;
        clock_gettime(CLOCK_MONOTONIC, &x);
        const int open = route6();
        platform_sleep_ms(50);
        clock_gettime(CLOCK_MONOTONIC, &y);
        with = open ? with + (double)(y.tv_sec - x.tv_sec) + (double)(y.tv_nsec - x.tv_nsec) / 1e9 : 0;
        if (with > worst) worst = with;
    }
    printf("        longest time with a route: %.1f s\n", worst);
    check(worst < 1.6 && WAIT(!route6(), 2), "it stays so but for moments");
    arp_block_ipv4_only(mac, 0);
    check(WAIT(v6(), 12), "without the limit, IPv6 is back in seconds");
    arp_block_ipv4_only(mac, 1);
    WAIT(!route6(), 8);
    arp_block_cleanup();
    check(WAIT(v6(), 12), "also when Ashwire ends");
}

static void test_limit(void) {
    sh(0, "ip -6 addr add 2001:db8:50::5/64 dev br0 nodad; ping -c1 -W1 192.168.50.41");
    sh(g_dev, "ip -6 addr add 2001:db8:50::aaaa/64 dev eth0 nodad");
    arbiter_init();
    arbiter_set_iface("br0");
    const int rc = arbiter_ratelimit_set("192.168.50.41", 2000, 2000);
    if (rc != ARB_RL_OK) { printf("  skip  speed limits are not possible here: %s\n", arbiter_ratelimit_strerror(rc)); return; }
    ArbiterRateLimitRule r;
    arbiter_ratelimit_get("192.168.50.41", &r);
    const int slot = (int)(r.mark & 0xffff);
    const long d0 = class_bytes("br0", slot), u0 = class_bytes("ifb0", slot);
    check(d0 >= 0, "the limit is set");
    check(sh(0, "ping -6 -c5 -i0.2 -s1200 -W1 2001:db8:50::aaaa") == 0, "the device answers over IPv6");
    const long d1 = class_bytes("br0", slot), u1 = class_bytes("ifb0", slot);
    printf("        limited IPv6 bytes: %ld down, %ld up\n", d1 - d0, u1 - u0);
    check(d1 - d0 > 5 * 1200, "what it gets over IPv6 counts, also at a new address");
    check(u1 - u0 > 5 * 1200, "and what it sends");
    sh(0, "ping -6 -c3 -i0.2 -s1200 -W1 2001:db8:50::1; ping -c3 -i0.2 -s1200 -W1 192.168.50.1");
    check(class_bytes("br0", slot) - d1 < 1200, "the traffic of others does not");
    arbiter_ratelimit_remove("192.168.50.41");
    check(sh(0, "tc filter show dev br0 | grep -q u32") != 0, "nothing is left of it afterwards");
}

static void dns(const char *name, const char *ip) {
    uint8_t f[200] = {2, 0, 0, 0, 0, 0x41, 2, 0, 0, 0, 0, 0xfe, 8, 0, 0x45}, *d = f + 42;
    int n = 12;
    static uint8_t id;
    d[1] = ++id; d[2] = 0x81; d[3] = 0x80; d[5] = 1; d[7] = 1;
    for (const char *p = name; *p; ) { const char *dot = strchr(p, '.'); const int l = dot ? (int)(dot - p) : (int)strlen(p); d[n++] = (uint8_t)l; memcpy(d + n, p, (size_t)l); n += l; p += l + (dot != NULL); }
    n++; d[n + 1] = 1; d[n + 3] = 1; n += 4;
    static const uint8_t a[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4};
    memcpy(d + n, a, sizeof(a));
    inet_pton(AF_INET, ip, d + n + 12);
    n += 16;
    f[17] = (uint8_t)(28 + n); f[22] = 64; f[23] = 17; f[35] = 53; f[36] = 0xc0; f[39] = (uint8_t)(8 + n);
    inet_pton(AF_INET, "192.168.50.1", f + 26);
    inet_pton(AF_INET, "192.168.50.41", f + 30);
    PacketRecord p;
    memset(&p, 0, sizeof(p));
    p.length = 42 + n;
    ids_process_packet_raw(&p, f, 42 + n);
}

static int dropped(const char *ip) { return sh(0, "{ nft list table inet ashwire_sb; iptables -S ASHWIRE_SB; } | grep -q %s", ip) == 0; }

static void test_sites(void) {
    ids_init();
    ids_scope_set_allow_all(1);
    dns("www.videos.example", "203.0.113.70");
    dns("mail.office.example", "203.0.113.70");      /* the same address */
    dns("www.videos.example", "203.0.113.71");
    dns("cdn.videos.example", "203.0.113.71");
    if (arbiter_fw_init() != 0) { printf("  skip  the firewall is not possible here\n"); return; }
    const char *me = "192.168.50.41", *rule = "*.videos.example";
    check(arbiter_fw_block_ip(me, "203.0.113.71", me, rule) == 0 && dropped("203.0.113.71"), "an address of the blocked site alone is dropped");
    check(arbiter_fw_block_ip(me, "203.0.113.70", me, rule) == 1 && !dropped("203.0.113.70"), "one that others use, too, is not");
    check(arbiter_fw_block_ip(me, "203.0.113.72", me, rule) == 0 && arbiter_fw_block_ip(me, "203.0.113.80", me, "203.0.113.80") == 0, "two more");
    dns("shop.other.example", "203.0.113.71");
    arbiter_fw_sweep(time(NULL));
    check(!dropped("203.0.113.71"), "when another site turns up there, the address is free again");
    check(dropped("203.0.113.72"), "the others stay");
    arbiter_fw_sweep(time(NULL) + 3700);
    check(!dropped("203.0.113.72"), "after an hour without the site, its address is free");
    check(dropped("203.0.113.80"), "a rule for an address itself has no end");
}

int main(void) {
    char map[40], dir[] = "/tmp/ashwire-liveblock-XXXXXX", cmd[80];
    snprintf(map, sizeof(map), "0 %d 1", (int)getuid());
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("=== test_live_block ===\n");
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 || put("/proc/self/setgroups", "deny") != 0 || put("/proc/self/uid_map", map) != 0 ||
        system("command -v nsenter >/dev/null && command -v ping >/dev/null") != 0 || build() != 0) {
        printf("  skipped: no network namespaces here\n");
        return 77;
    }
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    platform_init();
    storage_init();
    WAIT(route6(), 8);
    check(WAIT(v4(), 5) && WAIT(v6(), 8), "the device has IPv4 and IPv6");
    test_block();
    test_only4();
    test_limit();
    test_sites();
    arbiter_cleanup();
    ids_cleanup();
    storage_cleanup();
    kill(g_dev, SIGKILL);
    kill(g_router, SIGKILL);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) return 1;
    printf("=== test_live_block: %s ===\n", g_bad ? "FAILED" : "all passed");
    return g_bad != 0;
}
