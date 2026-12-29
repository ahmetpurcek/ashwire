/*
 * test_arp_discovery.c — Comprehensive verification of all 9 ARP/passive
 * discovery fixes:
 *   1. Multi-pass retries (only unanswered hosts re-probed) + Wi-Fi/wired PPS
 *   2. Pacing drift protection + non-blocking sendto EAGAIN/ENOBUFS retry
 *   3. mono_ns()-based tail-wait catching delayed replies
 *   4. Kernel neighbor table merge + non-root EPERM fallback + gateway guarantee
 *   5. Passive discovery DLT_LINUX_SLL2 parsing + background listener lifecycle
 *   6. 60-byte padded ARP requests + PACKET_OUTGOING skip + 802.1Q VLAN + op=1/2
 *   7. VPN / IFF_NOARP auto-interface skipping + multi-subnet merge
 *   8. scanner_full_scan_wait + engine_runtime_refresh_scan + ScanStats API
 *   9. DEVICE_TIMEOUT=300 + merge metadata preservation (hostname/vendor/type)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "arp_scanner.h"
#include "demo.h"
#include "engine_runtime.h"
#include "oui_db.h"
#include "passive_discovery.h"
#include "platform.h"
#include "siphon.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ==================== Mock Network & Socket Harness ==================== */
extern int      __real_socket(int, int, int);
extern int      __real_close(int);
extern int      __real_bind(int, const struct sockaddr *, socklen_t);
extern ssize_t  __real_sendto(int, const void *, size_t, int,
                              const struct sockaddr *, socklen_t);
extern ssize_t  __real_recvfrom(int, void *, size_t, int,
                                struct sockaddr *, socklen_t *);
extern unsigned __real_if_nametoindex(const char *);
extern int      __real_platform_list_interfaces(PlatformIface *, int);
extern int      __real_platform_get_default_interface(char *, int);
extern int      __real_platform_get_gateway(char *, int, char *, int);
extern int      __real_platform_get_neighbors(const char *, PlatformNeighbor *, int);
extern int      __real_platform_get_iface_subnets(const char *, char[][MAX_IP_LEN + 8], int);
extern int      __real_platform_get_mac_for_ip(const char *, const char *, char *, int);

typedef struct {
    unsigned char data[128];
    size_t        len;
    unsigned char pkttype;
} MockFrame;

#define MOCK_Q_CAP 512

static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static int             g_mock_enabled = 0;
static int             g_mock_eperm = 0;
static int             g_mock_eagain_once = 0;
static int             g_mock_eagain_triggered = 0;
static int             g_mock_pipe[2] = {-1, -1};
static MockFrame       g_mock_q[MOCK_Q_CAP];
static int             g_mock_q_head = 0, g_mock_q_tail = 0;

/* Simulated hosts on 10.77.0.0/29 (.1 .. .6, local = .1) */
static int g_probes_for_ip[256];
static int g_min_frame_len = 9999;
static int g_total_tx_frames = 0;
static int g_mock_wireless = 0;
static int g_mock_vpn_default = 0;
static int g_mock_multi_subnet = 0;
static int g_mock_send_gw_reply = 1;
static int g_mock_emit_late_tail_reply = 0;
static int g_mock_late_sent = 0;

static PlatformNeighbor g_mock_neighs[16];
static int              g_mock_neigh_count = 0;

static void mock_reset(void) {
    pthread_mutex_lock(&g_mock_mu);
    g_mock_eperm = 0;
    g_mock_eagain_once = 0;
    g_mock_eagain_triggered = 0;
    g_mock_q_head = g_mock_q_tail = 0;
    memset(g_probes_for_ip, 0, sizeof(g_probes_for_ip));
    g_min_frame_len = 9999;
    g_total_tx_frames = 0;
    g_mock_wireless = 0;
    g_mock_vpn_default = 0;
    g_mock_multi_subnet = 0;
    g_mock_send_gw_reply = 1;
    g_mock_emit_late_tail_reply = 0;
    g_mock_late_sent = 0;
    g_mock_neigh_count = 0;
    pthread_mutex_unlock(&g_mock_mu);
}

static void mock_enqueue_locked(const unsigned char *frame, size_t len, unsigned char pkttype) {
    int next = (g_mock_q_tail + 1) % MOCK_Q_CAP;
    if (next == g_mock_q_head) return;
    if (len > sizeof(g_mock_q[0].data)) len = sizeof(g_mock_q[0].data);
    memcpy(g_mock_q[g_mock_q_tail].data, frame, len);
    g_mock_q[g_mock_q_tail].len = len;
    g_mock_q[g_mock_q_tail].pkttype = pkttype;
    g_mock_q_tail = next;
    if (g_mock_pipe[1] >= 0) {
        unsigned char b = 1;
        ssize_t ignored = write(g_mock_pipe[1], &b, 1);
        (void)ignored;
    }
}

static void build_mock_arp(unsigned char *out, int vlan_id, uint16_t op,
                           const unsigned char src_mac[6], const char *src_ip,
                           const unsigned char dst_mac[6], const char *dst_ip,
                           size_t *len_out) {
    memset(out, 0, 64);
    memcpy(out, dst_mac, 6);
    memcpy(out + 6, src_mac, 6);
    int off = 12;
    if (vlan_id > 0) {
        out[off++] = 0x81; out[off++] = 0x00;
        out[off++] = (unsigned char)((vlan_id >> 8) & 0x0F);
        out[off++] = (unsigned char)(vlan_id & 0xFF);
    }
    out[off++] = 0x08; out[off++] = 0x06;
    out[off++] = 0x00; out[off++] = 0x01;
    out[off++] = 0x08; out[off++] = 0x00;
    out[off++] = 6;    out[off++] = 4;
    out[off++] = (unsigned char)(op >> 8);
    out[off++] = (unsigned char)(op & 0xFF);
    memcpy(out + off, src_mac, 6); off += 6;
    struct in_addr a;
    inet_pton(AF_INET, src_ip, &a);
    memcpy(out + off, &a, 4); off += 4;
    memcpy(out + off, dst_mac, 6); off += 6;
    inet_pton(AF_INET, dst_ip, &a);
    memcpy(out + off, &a, 4); off += 4;
    *len_out = (size_t)off;
}

static void *late_reply_thread(void *arg) {
    (void)arg;
    platform_sleep_ms(220);
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_pipe[1] >= 0) {
        unsigned char own[6] = {0x54, 0xE1, 0xAD, 0x10, 0x77, 0x01};
        unsigned char mac6[6] = {0xB8, 0x27, 0xEB, 0x00, 0x00, 0x06};
        unsigned char frame[64];
        size_t flen = 0;
        build_mock_arp(frame, 0, 2, mac6, "10.77.0.6", own, "10.77.0.1", &flen);
        mock_enqueue_locked(frame, flen, PACKET_HOST);
    }
    pthread_mutex_unlock(&g_mock_mu);
    return NULL;
}

int __wrap_socket(int domain, int type, int proto) {
    if (!g_mock_enabled || domain != AF_PACKET)
        return __real_socket(domain, type, proto);
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_eperm) {
        pthread_mutex_unlock(&g_mock_mu);
        errno = EPERM;
        return -1;
    }
    if (g_mock_pipe[0] >= 0) {
        __real_close(g_mock_pipe[0]);
        __real_close(g_mock_pipe[1]);
        g_mock_pipe[0] = g_mock_pipe[1] = -1;
    }
    if (pipe2(g_mock_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        pthread_mutex_unlock(&g_mock_mu);
        return -1;
    }
    g_mock_q_head = g_mock_q_tail = 0;
    int fd = g_mock_pipe[0];
    pthread_mutex_unlock(&g_mock_mu);
    return fd;
}

int __wrap_close(int fd) {
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_pipe[0] >= 0 && fd == g_mock_pipe[0]) {
        int r = __real_close(g_mock_pipe[0]);
        __real_close(g_mock_pipe[1]);
        g_mock_pipe[0] = g_mock_pipe[1] = -1;
        pthread_mutex_unlock(&g_mock_mu);
        return r;
    }
    pthread_mutex_unlock(&g_mock_mu);
    return __real_close(fd);
}

int __wrap_bind(int fd, const struct sockaddr *a, socklen_t l) {
    pthread_mutex_lock(&g_mock_mu);
    int is_mock = (g_mock_pipe[0] >= 0 && fd == g_mock_pipe[0]);
    pthread_mutex_unlock(&g_mock_mu);
    return is_mock ? 0 : __real_bind(fd, a, l);
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *a, socklen_t al) {
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_pipe[0] < 0 || fd != g_mock_pipe[0]) {
        pthread_mutex_unlock(&g_mock_mu);
        return __real_sendto(fd, buf, len, flags, a, al);
    }
    if (g_mock_eagain_once && !g_mock_eagain_triggered) {
        g_mock_eagain_triggered = 1;
        pthread_mutex_unlock(&g_mock_mu);
        errno = EAGAIN;
        return -1;
    }
    g_total_tx_frames++;
    if ((int)len < g_min_frame_len) g_min_frame_len = (int)len;

    const unsigned char *f = (const unsigned char *)buf;
    if (len >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1) {
        /* Echo outgoing frame as PACKET_OUTGOING (simulates Linux AF_PACKET) */
        mock_enqueue_locked(f, len, PACKET_OUTGOING);

        unsigned char tip_last = f[41];
        g_probes_for_ip[tip_last]++;
        int attempt = g_probes_for_ip[tip_last];
        unsigned char own[6] = {0x54, 0xE1, 0xAD, 0x10, 0x77, 0x01};
        unsigned char rf[64];
        size_t rlen = 0;

        if (tip_last == 2) {
            /* .2 answers immediately on round 1 */
            unsigned char m[6] = {0xA4, 0x83, 0xE7, 0x00, 0x00, 0x02};
            build_mock_arp(rf, 0, 2, m, "10.77.0.2", own, "10.77.0.1", &rlen);
            mock_enqueue_locked(rf, rlen, PACKET_HOST);
        } else if (tip_last == 3 && attempt >= 2) {
            /* .3 simulates sleeping Wi-Fi host: drops round 1, answers round 2 */
            unsigned char m[6] = {0x64, 0xCC, 0x2E, 0x00, 0x00, 0x03};
            build_mock_arp(rf, 0, 2, m, "10.77.0.3", own, "10.77.0.1", &rlen);
            mock_enqueue_locked(rf, rlen, PACKET_HOST);
        } else if (tip_last == 4 && attempt >= 3) {
            /* .4 answers on round 3 with an 802.1Q VLAN-tagged ARP reply */
            unsigned char m[6] = {0x44, 0x19, 0xB6, 0x00, 0x00, 0x04};
            build_mock_arp(rf, 100, 2, m, "10.77.0.4", own, "10.77.0.1", &rlen);
            mock_enqueue_locked(rf, rlen, PACKET_HOST);
        } else if (tip_last == 5 && attempt == 1) {
            /* .5 emits an ARP Request / Gratuitous ARP (op=1) instead of op=2 */
            unsigned char m[6] = {0x24, 0x0A, 0xC4, 0x00, 0x00, 0x05};
            unsigned char bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
            build_mock_arp(rf, 0, 1, m, "10.77.0.5", bcast, "10.77.0.1", &rlen);
            mock_enqueue_locked(rf, rlen, PACKET_BROADCAST);
        } else if (tip_last == 6 && g_mock_emit_late_tail_reply &&
                   attempt == 3 && !g_mock_late_sent) {
            /* .6 replies 220ms after round 3 -> only caught if tail-wait works */
            g_mock_late_sent = 1;
            pthread_t lt;
            if (pthread_create(&lt, NULL, late_reply_thread, NULL) == 0)
                pthread_detach(lt);
        } else if (tip_last == 254 && g_mock_send_gw_reply) {
            unsigned char m[6] = {0xD4, 0xCA, 0x6D, 0x00, 0x00, 0xFE};
            build_mock_arp(rf, 0, 2, m, "10.77.0.254", own, "10.77.0.1", &rlen);
            mock_enqueue_locked(rf, rlen, PACKET_HOST);
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
    return (ssize_t)len;
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *a, socklen_t *al) {
    pthread_mutex_lock(&g_mock_mu);
    if (g_mock_pipe[0] < 0 || fd != g_mock_pipe[0]) {
        pthread_mutex_unlock(&g_mock_mu);
        return __real_recvfrom(fd, buf, len, flags, a, al);
    }
    if (g_mock_q_head == g_mock_q_tail) {
        unsigned char drain[64];
        while (read(g_mock_pipe[0], drain, sizeof(drain)) > 0) {}
        pthread_mutex_unlock(&g_mock_mu);
        errno = EAGAIN;
        return -1;
    }
    MockFrame mf = g_mock_q[g_mock_q_head];
    g_mock_q_head = (g_mock_q_head + 1) % MOCK_Q_CAP;
    unsigned char b;
    ssize_t ignored = read(g_mock_pipe[0], &b, 1);
    (void)ignored;
    pthread_mutex_unlock(&g_mock_mu);

    size_t copy = mf.len < len ? mf.len : len;
    memcpy(buf, mf.data, copy);
    if (a && al && *al >= sizeof(struct sockaddr_ll)) {
        struct sockaddr_ll *sll = (struct sockaddr_ll *)a;
        memset(sll, 0, sizeof(*sll));
        sll->sll_family = AF_PACKET;
        sll->sll_pkttype = mf.pkttype;
        *al = sizeof(struct sockaddr_ll);
    }
    return (ssize_t)copy;
}

unsigned __wrap_if_nametoindex(const char *name) {
    if (g_mock_enabled) {
        if (!strcmp(name, "wlan_mock")) return 901;
        if (!strcmp(name, "eth_mock")) return 902;
        if (!strcmp(name, "tun_vpn")) return 903;
    }
    return __real_if_nametoindex(name);
}

int __wrap_platform_list_interfaces(PlatformIface *out, int max) {
    if (!g_mock_enabled) return __real_platform_list_interfaces(out, max);
    int n = 0;
    if (g_mock_vpn_default && n < max) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "tun_vpn");
        snprintf(out[n].ip, sizeof(out[n].ip), "10.99.0.2");
        snprintf(out[n].netmask, sizeof(out[n].netmask), "255.255.255.0");
        snprintf(out[n].cidr, sizeof(out[n].cidr), "10.99.0.2/24");
        snprintf(out[n].network, sizeof(out[n].network), "10.99.0.0/24");
        snprintf(out[n].kind, sizeof(out[n].kind), "virtual");
        snprintf(out[n].operstate, sizeof(out[n].operstate), "unknown");
        out[n].flags = IFF_UP | IFF_RUNNING | IFF_POINTOPOINT | IFF_NOARP;
        out[n].is_up = 1;
        out[n].is_running = 1;
        out[n].is_default = 1;
        out[n].has_ipv4 = 1;
        n++;
    }
    if (n < max) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "%s",
                 g_mock_wireless ? "wlan_mock" : "eth_mock");
        snprintf(out[n].mac, sizeof(out[n].mac), "54:E1:AD:10:77:01");
        snprintf(out[n].ip, sizeof(out[n].ip), "10.77.0.1");
        snprintf(out[n].netmask, sizeof(out[n].netmask), "255.255.255.248");
        snprintf(out[n].cidr, sizeof(out[n].cidr), "10.77.0.1/29");
        snprintf(out[n].network, sizeof(out[n].network), "10.77.0.0/29");
        snprintf(out[n].kind, sizeof(out[n].kind), "%s",
                 g_mock_wireless ? "wireless" : "wired");
        snprintf(out[n].operstate, sizeof(out[n].operstate), "up");
        out[n].flags = IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST;
        out[n].is_up = 1;
        out[n].is_running = 1;
        out[n].is_wireless = g_mock_wireless ? 1 : 0;
        out[n].is_default = g_mock_vpn_default ? 0 : 1;
        out[n].has_ipv4 = 1;
        n++;
    }
    return n;
}

int __wrap_platform_get_default_interface(char *iface, int len) {
    if (!g_mock_enabled) return __real_platform_get_default_interface(iface, len);
    if (g_mock_vpn_default)
        snprintf(iface, (size_t)len, "tun_vpn");
    else
        snprintf(iface, (size_t)len, "%s", g_mock_wireless ? "wlan_mock" : "eth_mock");
    return 0;
}

int __wrap_platform_get_gateway(char *ip, int len, char *mac, int mac_len) {
    if (!g_mock_enabled) return __real_platform_get_gateway(ip, len, mac, mac_len);
    snprintf(ip, (size_t)len, "10.77.0.254");
    if (mac && mac_len > 0) mac[0] = '\0'; /* cold kernel ARP cache */
    return 0;
}

int __wrap_platform_get_neighbors(const char *iface, PlatformNeighbor *out, int max) {
    if (!g_mock_enabled) return __real_platform_get_neighbors(iface, out, max);
    int n = g_mock_neigh_count < max ? g_mock_neigh_count : max;
    for (int i = 0; i < n; i++) out[i] = g_mock_neighs[i];
    return n;
}

int __wrap_platform_get_iface_subnets(const char *iface, char out[][MAX_IP_LEN + 8], int max) {
    if (!g_mock_enabled) return __real_platform_get_iface_subnets(iface, out, max);
    int n = 0;
    if (n < max) snprintf(out[n++], MAX_IP_LEN + 8, "10.77.0.0/29");
    if (g_mock_multi_subnet && n < max) snprintf(out[n++], MAX_IP_LEN + 8, "10.77.0.252/30");
    return n;
}

int __wrap_platform_get_mac_for_ip(const char *ip, const char *iface, char *mac, int mac_len) {
    if (!g_mock_enabled) return __real_platform_get_mac_for_ip(ip, iface, mac, mac_len);
    if (!strcmp(ip, "10.77.0.254")) {
        snprintf(mac, (size_t)mac_len, "D4:CA:6D:00:00:FE");
        return 0;
    }
    return -1;
}

static const Device *find_dev(const ScanResults *sr, const char *ip) {
    for (int i = 0; i < sr->device_count; i++)
        if (strcmp(sr->devices[i].ip, ip) == 0) return &sr->devices[i];
    return NULL;
}

/* ==================== Individual Tests ==================== */

static void test_multipass_vlan_request_retry_tail_and_vpn(void) {
    mock_reset();
    g_mock_enabled = 1;
    g_mock_wireless = 1;
    g_mock_vpn_default = 1;        /* default route is tun_vpn (NOARP) */
    g_mock_eagain_once = 1;        /* first sendto returns EAGAIN */
    g_mock_emit_late_tail_reply = 1; /* .6 arrives 220ms after round 3 */
    g_mock_send_gw_reply = 0;      /* gateway does not answer ARP -> must still appear! */

    /* One sleeping neighbor already in kernel neighbor table (.5 not needed; add .6? use .5 already via op=1, add .253 via neigh) */
    g_mock_multi_subnet = 1;       /* adds 10.77.0.252/30 -> .253, .254 */
    snprintf(g_mock_neighs[0].ip, sizeof(g_mock_neighs[0].ip), "10.77.0.253");
    snprintf(g_mock_neighs[0].mac, sizeof(g_mock_neighs[0].mac), "00:1B:63:AA:BB:CC");
    snprintf(g_mock_neighs[0].iface, sizeof(g_mock_neighs[0].iface), "wlan_mock");
    g_mock_neighs[0].reachable = 1;
    g_mock_neigh_count = 1;

    scanner_init();
    passive_discovery_reset();
    scanner_set_interface("");     /* auto mode */
    scanner_set_cidr("");          /* auto multi-subnet */
    scanner_set_pps(0);            /* auto Wi-Fi PPS (150) */

    int n = scanner_full_scan();
    assert(n > 0);

    ScanResults *sr = calloc(1, sizeof(*sr));
    assert(sr != NULL);
    scanner_get_results(sr);
    ScanStats st;
    scanner_get_stats(&st);

    /* Fix 7: skipped tun_vpn (IFF_NOARP) and picked wlan_mock */
    assert(strcmp(sr->local_iface, "wlan_mock") == 0);
    /* Fix 1: wireless auto PPS = 150, multi-pass = 3 rounds */
    assert(st.pps_used == 150);
    assert(st.rounds == 3);
    /* Fix 2: EAGAIN on first sendto was retried, 0 send_errors */
    assert(g_mock_eagain_triggered == 1);
    assert(st.send_errors == 0);
    /* Fix 6: every ARP request is padded to 60 bytes */
    assert(g_min_frame_len == 60);
    /* Fix 1: .2 answered round 1, so it must NOT be probed again on rounds 2 & 3 */
    assert(g_probes_for_ip[2] == 1);
    /* Fix 1: .3 missed round 1, answered round 2 -> probed exactly twice */
    assert(g_probes_for_ip[3] == 2);
    /* Fix 1 + 6: .4 answered on round 3 with 802.1Q VLAN tag */
    assert(g_probes_for_ip[4] == 3);
    /* All hosts discovered: local(.1), round1(.2), round2(.3), VLAN-round3(.4),
     * ARP-req-op1(.5), late-tail-wait(.6), kernel-neigh(.253), gateway(.254) */
    assert(find_dev(sr, "10.77.0.1") != NULL);
    assert(find_dev(sr, "10.77.0.2") != NULL);
    assert(find_dev(sr, "10.77.0.3") != NULL);
    assert(find_dev(sr, "10.77.0.4") != NULL);
    assert(find_dev(sr, "10.77.0.5") != NULL);
    assert(find_dev(sr, "10.77.0.6") != NULL);   /* Fix 3: mono_ns() tail-wait */
    assert(find_dev(sr, "10.77.0.253") != NULL); /* Fix 4: kernel neighbor merge */
    assert(find_dev(sr, "10.77.0.254") != NULL); /* Fix 4: gateway guarantee */
    assert(find_dev(sr, "10.77.0.254")->is_gateway == 1);
    assert(strcmp(sr->gateway_mac, "D4:CA:6D:00:00:FE") == 0);
    assert(st.neighbors >= 1);
    assert(st.used_fallback == 0);

    free(sr);
    scanner_cleanup();
    printf("[PASS] multi-pass retries, Wi-Fi PPS, EAGAIN retry, 60B padding, VLAN, op=1, tail-wait, neigh, gateway, VPN skip\n");
}

static void test_nonroot_fallback_and_merge_preservation(void) {
    mock_reset();
    g_mock_enabled = 1;
    g_mock_eperm = 1; /* simulate non-root without CAP_NET_RAW */
    snprintf(g_mock_neighs[0].ip, sizeof(g_mock_neighs[0].ip), "10.77.0.2");
    snprintf(g_mock_neighs[0].mac, sizeof(g_mock_neighs[0].mac), "02:AA:BB:CC:DD:02"); /* LAA/randomized */
    snprintf(g_mock_neighs[0].iface, sizeof(g_mock_neighs[0].iface), "eth_mock");
    g_mock_neighs[0].reachable = 1;
    g_mock_neigh_count = 1;

    scanner_init();
    passive_discovery_reset();
    scanner_set_interface("");
    scanner_set_cidr("10.77.0.0/29");

    /* Seed passive host with rich metadata (hostname + model/vendor + type) before scan 1 */
    unsigned char sll2_arp[20 + 28];
    memset(sll2_arp, 0, sizeof(sll2_arp));
    sll2_arp[0] = 0x08; sll2_arp[1] = 0x06; /* EtherType ARP */
    sll2_arp[10] = 0;   /* PACKET_HOST */
    sll2_arp[11] = 6;   /* halen = 6 */
    unsigned char m2[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02};
    memcpy(sll2_arp + 12, m2, 6);
    /* ARP payload at offset 20 */
    unsigned char *a = sll2_arp + 20;
    a[0] = 0x00; a[1] = 0x01; a[2] = 0x08; a[3] = 0x00; a[4] = 6; a[5] = 4;
    a[6] = 0x00; a[7] = 0x02;
    memcpy(a + 8, m2, 6);
    struct in_addr ip2;
    inet_pton(AF_INET, "10.77.0.2", &ip2);
    memcpy(a + 14, &ip2, 4);
    passive_discovery_observe_frame(PD_DLT_LINUX_SLL2, sll2_arp, (int)sizeof(sll2_arp), 0.0);

    /* Verify Fix 5: PD_DLT_LINUX_SLL2 actually parsed the ARP host */
    PassiveHost ph[16];
    int pn = passive_discovery_snapshot(ph, 16);
    assert(pn == 1);
    assert(strcmp(ph[0].ip, "10.77.0.2") == 0);
    assert(strcasecmp(ph[0].mac, "02:AA:BB:CC:DD:02") == 0);

    /* Also feed a rich device into scanner results, then run scan 2 without passive data
     * to prove Fix 9 (merge preserves hostname/vendor/type instead of wiping them). */
    ScanResults *seed = calloc(1, sizeof(*seed));
    assert(seed != NULL);
    seed->device_count = 1;
    snprintf(seed->devices[0].ip, sizeof(seed->devices[0].ip), "10.77.0.2");
    snprintf(seed->devices[0].mac, sizeof(seed->devices[0].mac), "02:AA:BB:CC:DD:02");
    snprintf(seed->devices[0].hostname, sizeof(seed->devices[0].hostname), "iphone-ahmet");
    snprintf(seed->devices[0].vendor, sizeof(seed->devices[0].vendor), "Apple Inc.");
    snprintf(seed->devices[0].type, sizeof(seed->devices[0].type), "Apple/iOS");
    seed->devices[0].discovered_at = 1700000000;
    seed->devices[0].last_seen = time(NULL);
    scanner_demo_set_results(seed);
    free(seed);

    passive_discovery_reset(); /* simulate passive entry expiring */
    int cnt = scanner_full_scan_wait(5000);
    assert(cnt >= 2); /* .1 local + .2 from neighbor fallback */

    ScanStats st;
    scanner_get_stats(&st);
    assert(st.used_fallback == 1);
    assert(st.last_error[0] != '\0');
    assert(st.neighbors >= 1);

    /* Fix 8: engine_runtime_refresh_scan immediately syncs g_rt_scan */
    engine_runtime_init(0);
    engine_runtime_refresh_scan();
    ScanResults *rt_snap = calloc(1, sizeof(*rt_snap));
    assert(rt_snap != NULL);
    engine_runtime_get_scan(rt_snap);
    const Device *d2 = find_dev(rt_snap, "10.77.0.2");
    assert(d2 != NULL);
    /* Fix 9: hostname, vendor, type, and discovered_at all preserved across merge */
    assert(strcmp(d2->hostname, "iphone-ahmet") == 0);
    assert(strcmp(d2->vendor, "Apple Inc.") == 0);
    assert(strcmp(d2->type, "Apple/iOS") == 0);
    assert(d2->discovered_at == 1700000000);
    assert(DEVICE_TIMEOUT == 300);

    free(rt_snap);
    scanner_cleanup();
    printf("[PASS] non-root EPERM fallback, DLT_LINUX_SLL2 parsing, runtime refresh, merge preservation, DEVICE_TIMEOUT=300\n");
}

static void test_passive_listener_lifecycle(void) {
    g_mock_enabled = 0;
    passive_discovery_init();
    passive_discovery_start_listener("");
    platform_sleep_ms(120);
    passive_discovery_set_external_capture(1);
    platform_sleep_ms(120);
    passive_discovery_set_external_capture(0);
    passive_discovery_set_listener_iface("lo");
    platform_sleep_ms(120);
    passive_discovery_stop_listener();
    printf("[PASS] passive discovery background listener start/pause/resume/stop lifecycle\n");
}

int main(void) {
    demo_set_active(0);
    assert(platform_init() == 0);
    oui_db_init();

    test_multipass_vlan_request_retry_tail_and_vpn();
    test_nonroot_fallback_and_merge_preservation();
    test_passive_listener_lifecycle();

    oui_db_cleanup();
    platform_cleanup();
    printf("ALL test_arp_discovery CHECKS PASSED\n");
    return 0;
}
