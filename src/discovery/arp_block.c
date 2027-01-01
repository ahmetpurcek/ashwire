/*
 * arp_block.c — Ağdan IP Engelleme (ARP Kara Delik) Motoru
 *
 * Engellenen her IP için iki yönlü sahte ARP Reply enjekte edilir:
 *   - Hedefe:  "Gateway IP → ölü (bogus) MAC"   → cihaz gateway'e ulaşamaz
 *   - Gateway'e: "Hedef IP → ölü (bogus) MAC"   → dönen yanıtlar karartılır
 *
 * Bogus MAC her cihaz için tekil, locally-administered bir adrestir
 * (02:BA:AD:BE:EF:xx). Ethernet kaynağı her zaman bizim gerçek MAC'imizdir;
 * bu sayede IDS'in ids_is_self_originated süzgeci (Ethernet src = g_local_mac)
 * bu çerçeveleri kendi trafiğimiz sanıp muaf tutar.
 *
 * Geri alma: gerçek eşleşmeleri bildiren ARP Reply'lar gönderilir. ARP
 * zaten 30-60 sn içinde kendiliğinden düzelir, restore paketleri anında
 * toparlar. MAC'i hiç çözülememiş hedeflerde kendiliğinden düzelme beklenir.
 */
#include "arp_block.h"
#include "networks.h"
#include "hands_off.h"
#include "demo.h"
#include "storage.h"
#include "platform.h"
#include "raw_inject.h"
#include "device_addr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>

/* ================= İç durum ================= */

#define BLOCK_POISON_MS        1500    /* zehirleme periyodu */
#define BLOCK_TICK_MS          150     /* işçi döngü adımı */
#define BLOCK_RESTORE_COUNT    3       /* geri alırken gönderilecek paket sayısı */


typedef struct {
    char            ip[MAX_IP_LEN];
    int             is_ipv6;
    unsigned char   ip_bytes[16];
    unsigned char   target_mac[6];
    int             mac_valid;         /* hedefin gerçek MAC'i biliniyor mu */
    int             active;            /* şu an engelli (UI'da görünür) */
    int             restore_pending;   /* geri alındı, restore paketleri beklemede */
    int             resolve_fails;     /* exponential backoff counter */
    long long       last_poison_ms;
    long long       next_resolve_ms;
    char            blocked_at[32];
} BlockEntry;

static BlockEntry        g_entries[ARP_BLOCK_MAX_BLOCKED];
static platform_mutex_t  g_lock;
static int               g_lock_init = 0;

static _Atomic int g_running = 0;
static platform_thread_t g_thread;
static int g_thread_live = 0;
static _Atomic int g_raw_fd = -1;
static _Atomic int g_engine_ok = 0;

/* Bağlam (GUI her karede günceller) */
static char            g_iface[MAX_IFACE_LEN];
static unsigned char   g_local_mac[6];
static int             g_local_mac_valid = 0;
static char            g_local_ip[MAX_IP_LEN];
static char            g_gateway_ip[MAX_IP_LEN];
static char            g_gateway_mac_str[MAX_MAC_LEN];
static unsigned char   g_gateway_mac[6];
static int             g_gateway_mac_valid = 0;

/* ================= Yardımcılar ================= */

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void block_lock_ensure(void) {
    if (!g_lock_init) {
        platform_mutex_init(&g_lock);
        g_lock_init = 1;
    }
}

static int block_parse_mac(const char *s, unsigned char mac[6]) {
    unsigned int b[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
                     &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) mac[i] = (unsigned char)b[i];
    return 0;
}

static void block_mac_to_str(const unsigned char mac[6], char *out, int len) {
    snprintf(out, len, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Ethernet src = bizim MAC; ARP sender MAC = istenen (sahte veya gerçek) MAC */
static void block_send_arp(int raw_fd, const char *iface,
                           const unsigned char *eth_src,
                           const unsigned char *arp_sender_mac, const char *sender_ip,
                           const unsigned char *dst_mac, const char *dst_ip) {
    unsigned char buf[42];
    memset(buf, 0, sizeof(buf));

    memcpy(buf, dst_mac, 6);                 /* Ethernet dst */
    memcpy(buf + 6, eth_src, 6);             /* Ethernet src = bizim MAC */
    buf[12] = 0x08; buf[13] = 0x06;         /* EtherType: ARP */

    buf[14] = 0x00; buf[15] = 0x01;         /* HW: Ethernet */
    buf[16] = 0x08; buf[17] = 0x00;         /* Proto: IPv4 */
    buf[18] = 0x06; buf[19] = 0x04;
    buf[20] = 0x00; buf[21] = 0x02;         /* Opcode: Reply */

    memcpy(buf + 22, arp_sender_mac, 6);     /* ARP sender MAC */
    struct in_addr sin;
    if (inet_pton(AF_INET, sender_ip, &sin) != 1) return;
    memcpy(buf + 28, &sin, 4);               /* ARP sender IP */

    memcpy(buf + 32, dst_mac, 6);            /* ARP target MAC */
    if (inet_pton(AF_INET, dst_ip, &sin) != 1) return;
    memcpy(buf + 38, &sin, 4);               /* ARP target IP */

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(iface);
    addr.sll_protocol = htons(ETH_P_ARP);
    memcpy(addr.sll_addr, dst_mac, 6);
    addr.sll_halen    = 6;

    sendto(raw_fd, buf, 42, 0, (struct sockaddr *)&addr, sizeof(addr));
}

static int block_get_own_mac(const char *iface, unsigned char mac[6]) {
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { close(fd); return -1; }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return 0;
}

static int block_get_own_ip(const char *iface, char *ip_out, int ip_len) {
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    ifr.ifr_addr.sa_family = AF_INET;
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) { close(fd); return -1; }
    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    strncpy(ip_out, inet_ntoa(sa->sin_addr), ip_len - 1);
    close(fd);
    return 0;
}

/* Bir IP'nin MAC'ini ARP Request ile çöz (2 sn timeout) */
static int block_resolve_mac(const char *ip, unsigned char *mac_out, const char *iface) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) return -1;

    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) { close(fd); return -1; }

    unsigned char own_mac[6];
    char own_ip[16] = {0};
    if (block_get_own_mac(iface, own_mac) < 0) { close(fd); return -1; }
    if (block_get_own_ip(iface, own_ip, sizeof(own_ip)) < 0) { close(fd); return -1; }

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = ifindex;
    addr.sll_protocol = htons(ETH_P_ARP);

    unsigned char buf[64];
    memset(buf, 0, sizeof(buf));
    memset(buf, 0xff, 6);                   /* dst: broadcast */
    memcpy(buf + 6, own_mac, 6);            /* src */
    buf[12] = 0x08; buf[13] = 0x06;

    buf[14] = 0x00; buf[15] = 0x01;
    buf[16] = 0x08; buf[17] = 0x00;
    buf[18] = 0x06; buf[19] = 0x04;
    buf[20] = 0x00; buf[21] = 0x01;         /* Opcode: Request */

    memcpy(buf + 22, own_mac, 6);
    struct in_addr sin;
    inet_pton(AF_INET, own_ip, &sin);
    memcpy(buf + 28, &sin, 4);

    memset(buf + 32, 0x00, 6);              /* hedef MAC bilinmiyor */
    inet_pton(AF_INET, ip, &sin);
    memcpy(buf + 38, &sin, 4);

    if (sendto(fd, buf, 42, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    long long deadline = now_ms() + 2000;
    unsigned char resp[128];
    int result = -1;
    for (int attempt = 0; attempt < 80 && g_running; attempt++) {
        long long rem = deadline - now_ms();
        if (rem <= 0) break;
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, rem > 150 ? 150 : (int)rem);
        if (pr <= 0) continue;
        int n = recvfrom(fd, resp, sizeof(resp), MSG_DONTWAIT, NULL, NULL);
        if (n <= 0) continue;
        if (n < 42) continue;
        int op = (resp[20] << 8) | resp[21];
        if (op != 2) continue;
        char rip[16];
        snprintf(rip, sizeof(rip), "%d.%d.%d.%d",
                 resp[28], resp[29], resp[30], resp[31]);
        if (strcmp(rip, ip) == 0) {
            memcpy(mac_out, resp + 22, 6);
            result = 0;
            break;
        }
    }
    close(fd);
    return result;
}

/* One Neighbor Discovery message (RFC 4861) to the Ethernet address dmac. */
static void block_send_nd(int raw_fd, const char *iface, const unsigned char *eth_src, const unsigned char *dmac,
                          const char *src6, const char *dst6, int type, const unsigned char *body, int body_len) {
    unsigned char icmp6[64], frame[14 + 40 + sizeof(icmp6)];
    const int il = ri_build_icmpv6(icmp6, (int)sizeof(icmp6), src6, dst6, (unsigned char)type, 0, body, body_len);
    if (il < 0) return;
    memcpy(frame, dmac, 6);
    memcpy(frame + 6, eth_src, 6);
    frame[12] = 0x86; frame[13] = 0xDD;
    const int n = ri_build_ipv6(frame + 14, (int)sizeof(frame) - 14, src6, dst6, 58, icmp6, il);
    if (n < 0) return;
    frame[14 + 7] = 255;                     /* others are ignored */

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(iface);
    addr.sll_protocol = htons(ETH_P_IPV6);
    memcpy(addr.sll_addr, dmac, 6);
    addr.sll_halen    = 6;
    sendto(raw_fd, frame, (size_t)(14 + n), 0, (struct sockaddr *)&addr, sizeof(addr));
}

/* "target_ipv6 is at ll_mac", to one device, or to all of them (dst_mac NULL) */
static void block_send_ndp_na(int raw_fd, const char *iface, const unsigned char *eth_src, const unsigned char *dst_mac,
                              const char *target_ipv6, const unsigned char *ll_mac, int router) {
    static const unsigned char all[6] = { 0x33, 0x33, 0, 0, 0, 1 }, none[6];
    unsigned char body[4 + 16 + 8] = { (unsigned char)(router ? 0xA0 : 0x20) };      /* override what you know */
    if (!target_ipv6 || inet_pton(AF_INET6, target_ipv6, body + 4) != 1) return;
    body[20] = 2; body[21] = 1;
    memcpy(body + 22, ll_mac, 6);
    block_send_nd(raw_fd, iface, eth_src, dst_mac && memcmp(dst_mac, none, 6) ? dst_mac : all, target_ipv6, "ff02::1", 136, body, (int)sizeof(body));
}

/* ---- IPv6 ----
 * A device has a handful of IPv6 addresses and changes them daily. Whoever cuts or limits its IPv4
 * address only, leaves the other door open. What it needs for IPv6 is one thing: a router. */
#define ROUTERS 6
typedef struct { char ll[46]; int gateway; } Router6;      /* gateway: has the MAC address we know */

static int router6_add(Router6 *r, int n, const char *ll, int gateway) {
    for (int i = 0; i < n; i++)
        if (!strcmp(r[i].ll, ll)) { r[i].gateway |= gateway; return n; }
    if (n < ROUTERS) { snprintf(r[n].ll, sizeof(r[n].ll), "%s", ll); r[n++].gateway = gateway; }
    return n;
}

static int router6_list(Router6 out[ROUTERS], const char *iface, const char *gw_mac_str, const unsigned char gw_mac[6], int gw_ok) {
    int n = 0;
    if (gw_ok) {
        char seen[DEVADDR_LIST][46], guess[46];
        const int k = devaddr_list(gw_mac_str, seen);
        for (int i = 0; i < k; i++) if (!strncasecmp(seen[i], "fe80:", 5)) n = router6_add(out, n, seen[i], 1);
        const unsigned char e[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, (unsigned char)(gw_mac[0] ^ 2), gw_mac[1], gw_mac[2], 0xff, 0xfe, gw_mac[3], gw_mac[4], gw_mac[5] };
        if (inet_ntop(AF_INET6, e, guess, sizeof(guess))) n = router6_add(out, n, guess, 1);
    }
    FILE *f = fopen("/proc/net/ipv6_route", "re");
    char line[256];
    while (f && fgets(line, sizeof(line), f)) {
        char dst[40], via[40], dev[33];
        unsigned plen;
        if (sscanf(line, "%39s %x %*s %*s %39s %*s %*s %*s %*s %32s", dst, &plen, via, dev) != 4 || plen || strcmp(dev, iface) || strncmp(via, "fe80", 4)) continue;
        unsigned char a[16];
        for (int i = 0; i < 16; i++) { unsigned v = 0; sscanf(via + 2 * i, "%2x", &v); a[i] = (unsigned char)v; }
        char text[46];
        if (inet_ntop(AF_INET6, a, text, sizeof(text))) n = router6_add(out, n, text, 0);
    }
    if (f) fclose(f);
    return n;
}

/* To one device: "I am no longer a router" (lifetime 0). It forgets the way at once and takes
 * IPv4, as it would when a provider has no IPv6. Addresses and neighbours stay. */
static void router6_off(int raw_fd, const char *iface, const unsigned char *eth_src, const unsigned char mac[6], const Router6 *r, int n) {
    static const unsigned char body[12];
    for (int i = 0; i < n; i++) block_send_nd(raw_fd, iface, eth_src, mac, r[i].ll, "ff02::1", 134, body, (int)sizeof(body));
}

/* "Which routers are there?" from nobody: the answer goes to all, also to those who forgot. */
static void router6_ask(int raw_fd, const char *iface, const unsigned char *eth_src) {
    static const unsigned char routers[6] = { 0x33, 0x33, 0, 0, 0, 2 }, body[4];
    block_send_nd(raw_fd, iface, eth_src, routers, "::", "ff02::2", 133, body, (int)sizeof(body));
}

#define ONLY4_MAX 1024
/* A router repeats itself when it likes, and every device that starts asks it to. Seen by the capture
 * it is taken back at once; this is for what the capture does not see. */
#define ONLY4_MS(n) ((n) > 64 ? 2500 : 1000)
static _Atomic int g_router_spoke;
void arp_block_router_spoke(void) { g_router_spoke = 1; }
static unsigned char g_only4[ONLY4_MAX][6];
static int           g_only4_n, g_ask_router;

/* The IPv6 side of a block by IPv4 address. off: to a dead end, or back to the truth. */
static void block_ipv6(int raw_fd, const BlockEntry *e, const char *iface, const unsigned char *eth_src, const unsigned char *gw_mac,
                       const unsigned char *dead, int off, const Router6 *r, int n) {
    char mac[MAX_MAC_LEN], own[DEVADDR_LIST][46];
    if (off) router6_off(raw_fd, iface, eth_src, e->target_mac, r, n);
    for (int i = 0; i < n; i++)      /* who has the route by hand does not listen to the above */
        if (r[i].gateway) block_send_ndp_na(raw_fd, iface, eth_src, e->target_mac, r[i].ll, off ? dead : gw_mac, 1);
    block_mac_to_str(e->target_mac, mac, sizeof(mac));
    const int k = devaddr_list(mac, own);
    for (int i = 0; i < k; i++)
        if (strncasecmp(own[i], "fe80:", 5)) block_send_ndp_na(raw_fd, iface, eth_src, gw_mac, own[i], off ? dead : e->target_mac, 0);
}

/* Slot indeksine göre tekil bogus (ölü) MAC üret */
static void block_bogus_mac(int slot, unsigned char mac[6]) {
    mac[0] = 0x02;
    mac[1] = 0xBA;
    mac[2] = 0xAD;
    mac[3] = 0xBE;
    mac[4] = (unsigned char)(0xE0 | ((slot >> 8) & 0x0F));
    mac[5] = (unsigned char)(slot & 0xFF);
}

/* ================= Zehirleme / restore ================= */

/* Hedefe "gateway → bogus" ve gateway'e "hedef → bogus" gönder (IPv4 ARP + IPv6 NDP) */
static void block_poison(int raw_fd, int slot, const BlockEntry *e,
                         const char *iface, const unsigned char *eth_src,
                         const unsigned char *gw_mac, int gw_mac_valid,
                         const char *gw_ip) {
    unsigned char bogus[6];
    block_bogus_mac(slot, bogus);

    if (e->is_ipv6) {
        /* IPv6 NDP black-hole: poison gateway/LAN neighbor cache for target IPv6 -> bogus MAC */
        block_send_ndp_na(raw_fd, iface, eth_src, gw_mac_valid ? gw_mac : NULL, e->ip, bogus, 0);
        return;
    }

    /* Hedefe: "Gateway = bogus" */
    if (e->mac_valid && gw_ip[0]) {
        block_send_arp(raw_fd, iface, eth_src, bogus, gw_ip,
                       e->target_mac, e->ip);
    }
    /* Gateway'e: "Hedef = bogus" */
    if (gw_mac_valid && e->mac_valid) {
        block_send_arp(raw_fd, iface, eth_src, bogus, e->ip,
                       gw_mac, gw_ip);
    }
}

/* Gerçek eşleşmeleri geri yükle */
static void block_restore(int raw_fd, const BlockEntry *e,
                          const char *iface, const unsigned char *eth_src,
                          const unsigned char *gw_mac, int gw_mac_valid,
                          const char *gw_ip) {
    if (e->is_ipv6) {
        if (e->mac_valid)
            block_send_ndp_na(raw_fd, iface, eth_src, gw_mac_valid ? gw_mac : NULL, e->ip, e->target_mac, 0);
        return;
    }
    if (!e->mac_valid) return;
    if (!gw_mac_valid) return;
    if (gw_ip[0]) {
        block_send_arp(raw_fd, iface, eth_src, gw_mac, gw_ip,
                       e->target_mac, e->ip);
    }
    block_send_arp(raw_fd, iface, eth_src, e->target_mac, e->ip,
                   gw_mac, gw_ip);
}

/* ================= İşçi thread ================= */

static void *arp_block_worker(void *arg) {
    (void)arg;

    while (g_running) {
        int raw_fd = g_raw_fd;

        /* Raw socket yoksa açmayı dene */
        if (raw_fd < 0) {
            /* TX-only AF_PACKET socket: protocol 0 avoids RX buffer drops */
            int fd = socket(AF_PACKET, SOCK_RAW, 0);
            if (fd >= 0) {
                g_raw_fd = fd;
                g_engine_ok = 1;
                raw_fd = fd;
                fprintf(stderr, "[ARP_BLOCK] Raw socket acildi.\n");
            } else {
                g_engine_ok = 0;
                fprintf(stderr, "[ARP_BLOCK] Raw socket acilamadi (root/cap_net_raw gerekli)\n");
                platform_sleep_ms(1000);
                continue;
            }
        }

        long long now = now_ms();

        platform_mutex_lock(&g_lock);

        /* Kendi MAC'i bağlamdan gelmediyse ioctl ile al */
        if (!g_local_mac_valid && g_iface[0]) {
            unsigned char m[6];
            if (block_get_own_mac(g_iface, m) == 0) {
                memcpy(g_local_mac, m, 6);
                g_local_mac_valid = 1;
            }
        }

        /* Aktif engel varsa ve gateway MAC'i bilinmiyorsa çöz (g_iface/g_gateway_ip kilit altinda kopyalanir) */
        int need_gw = 0;
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
            if (g_entries[i].active) { need_gw = 1; break; }
        }
        if (need_gw && !g_gateway_mac_valid && g_gateway_ip[0] && g_iface[0]) {
            char gw_cp[MAX_IP_LEN], if_cp[MAX_IFACE_LEN];
            snprintf(gw_cp, sizeof(gw_cp), "%s", g_gateway_ip);
            snprintf(if_cp, sizeof(if_cp), "%s", g_iface);
            platform_mutex_unlock(&g_lock);
            unsigned char m[6];
            int r = block_resolve_mac(gw_cp, m, if_cp);
            platform_mutex_lock(&g_lock);
            if (r == 0 && strcmp(g_gateway_ip, gw_cp) == 0) {
                memcpy(g_gateway_mac, m, 6);
                block_mac_to_str(m, g_gateway_mac_str, sizeof(g_gateway_mac_str));
                g_gateway_mac_valid = 1;
            }
        }

        static long long last6;
        Router6 r6[ROUTERS];
        int want6 = g_ask_router, n6 = 0;
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED && !want6; i++) want6 = g_entries[i].restore_pending;
        const int round6 = now - last6 >= ONLY4_MS(g_only4_n) || g_router_spoke;
        g_router_spoke = 0;
        if (want6 || round6) n6 = router6_list(r6, g_iface, g_gateway_mac_str, g_gateway_mac, g_gateway_mac_valid);

        /* --- Restore beklemede olan slotları gerçek eşleşmelerle onar --- */
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
            BlockEntry *e = &g_entries[i];
            if (!e->restore_pending || !e->ip[0]) continue;
            for (int r = 0; r < BLOCK_RESTORE_COUNT && raw_fd >= 0; r++)
                block_restore(raw_fd, e, g_iface, g_local_mac,
                              g_gateway_mac, g_gateway_mac_valid, g_gateway_ip);
            if (!e->is_ipv6 && e->mac_valid && g_gateway_mac_valid)
                for (int r = 0; r < BLOCK_RESTORE_COUNT; r++) block_ipv6(raw_fd, e, g_iface, g_local_mac, g_gateway_mac, NULL, 0, r6, n6);
            g_ask_router = 1;
            memset(e, 0, sizeof(*e));
        }
        if (g_ask_router && g_local_mac_valid) { router6_ask(raw_fd, g_iface, g_local_mac); g_ask_router = 0; }
        if (round6 && g_local_mac_valid) {
            last6 = now;
            for (int i = 0; i < g_only4_n; i++) router6_off(raw_fd, g_iface, g_local_mac, g_only4[i], r6, n6);
            for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
                const BlockEntry *e = &g_entries[i];
                unsigned char dead[6];
                if (!e->active || e->is_ipv6 || !e->mac_valid || !g_gateway_mac_valid) continue;
                block_bogus_mac(i, dead);
                block_ipv6(raw_fd, e, g_iface, g_local_mac, g_gateway_mac, dead, 1, r6, n6);
            }
        }

        /* --- Zehirleme (her hedef kendi periyodunda) --- */
        if (g_local_mac_valid) {
            for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
                BlockEntry *e = &g_entries[i];
                if (!e->active || !e->ip[0]) continue;
                if (!e->is_ipv6 && !e->mac_valid) continue;
                if (now - e->last_poison_ms < BLOCK_POISON_MS) continue;
                block_poison(raw_fd, i, e, g_iface, g_local_mac,
                             g_gateway_mac, g_gateway_mac_valid, g_gateway_ip);
                e->last_poison_ms = now;
            }
        }

        /* --- MAC'i bilinmeyen aktif IPv4 hedefleri not et (kilit disinda cozecegiz) --- */
        char resolve_ip[16][MAX_IP_LEN];
        int  resolve_slot[16];
        int  resolve_n = 0;
        char iface_cp[MAX_IFACE_LEN], gw_mac_cp[MAX_MAC_LEN];
        snprintf(iface_cp, sizeof(iface_cp), "%s", g_iface);
        snprintf(gw_mac_cp, sizeof(gw_mac_cp), "%s", g_gateway_mac_str);
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED && resolve_n < 16; i++) {
            BlockEntry *e = &g_entries[i];
            if (!e->active || !e->ip[0] || e->is_ipv6 || e->mac_valid) continue;
            if (now < e->next_resolve_ms) continue;
            snprintf(resolve_ip[resolve_n], sizeof(resolve_ip[0]), "%s", e->ip);
            resolve_slot[resolve_n] = i;
            resolve_n++;
        }
        platform_mutex_unlock(&g_lock);

        /* --- MAC çözme (kilit dışında; exponential backoff 5s -> 15s -> 30s) --- */
        for (int r = 0; r < resolve_n && g_running; r++) {
            unsigned char m[6];
            int ok = (iface_cp[0] && block_resolve_mac(resolve_ip[r], m, iface_cp) == 0);
            char mac_str[MAX_MAC_LEN] = "";
            int persist_mac = 0;
            platform_mutex_lock(&g_lock);
            BlockEntry *e = &g_entries[resolve_slot[r]];
            /* Verify slot was not reused for a different IP while unlocked */
            if (e->active && strcmp(e->ip, resolve_ip[r]) == 0) {
                if (ok) {
                    memcpy(e->target_mac, m, 6);
                    e->mac_valid = 1;
                    e->resolve_fails = 0;
                    block_mac_to_str(m, mac_str, sizeof(mac_str));
                    persist_mac = 1;
                } else {
                    e->resolve_fails++;
                    long long backoff_ms = (e->resolve_fails <= 1) ? 5000
                                         : (e->resolve_fails == 2) ? 15000 : 30000;
                    e->next_resolve_ms = now_ms() + backoff_ms;
                }
            }
            platform_mutex_unlock(&g_lock);
            if (persist_mac && !demo_is_active()) {
                char val[2 * MAX_MAC_LEN + 2];
                snprintf(val, sizeof(val), "%s\t%s", mac_str, gw_mac_cp);
                storage_state_put("quarantine", resolve_ip[r], val);
            }
        }

        platform_sleep_ms(BLOCK_TICK_MS);
    }

    /* ===== Temizlik: hâlâ aktif olanları geri yükle ve socket'i kapat ===== */
    int raw_fd = g_raw_fd;
    if (raw_fd >= 0) {
        platform_mutex_lock(&g_lock);
        Router6 r6[ROUTERS];
        const int n6 = router6_list(r6, g_iface, g_gateway_mac_str, g_gateway_mac, g_gateway_mac_valid);
        int ask = g_only4_n > 0 || g_ask_router;
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
            BlockEntry *e = &g_entries[i];
            if ((!e->active && !e->restore_pending) || !e->ip[0]) continue;
            for (int r = 0; r < BLOCK_RESTORE_COUNT; r++) {
                block_restore(raw_fd, e, g_iface, g_local_mac,
                              g_gateway_mac, g_gateway_mac_valid, g_gateway_ip);
                if (!e->is_ipv6 && e->mac_valid && g_gateway_mac_valid) block_ipv6(raw_fd, e, g_iface, g_local_mac, g_gateway_mac, NULL, 0, r6, n6);
            }
            ask = 1;
            memset(e, 0, sizeof(*e));
        }
        g_only4_n = g_ask_router = 0;
        if (ask && g_local_mac_valid) router6_ask(raw_fd, g_iface, g_local_mac);
        platform_mutex_unlock(&g_lock);
        close(raw_fd);
        g_raw_fd = -1;
    }
    g_engine_ok = 0;
    fprintf(stderr, "[ARP_BLOCK] Durduruldu, engeller geri alindi.\n");
    return NULL;
}

/* ================= Public API ================= */

void arp_block_init(void) {
    block_lock_ensure();
    if (g_running) return;
    g_running = 1;
    if (demo_is_active()) {
        g_engine_ok = 1;
        return;
    }
    if (platform_thread_create(&g_thread, arp_block_worker, NULL) == 0)
        g_thread_live = 1;
    fprintf(stderr, "[ARP_BLOCK] Motor baslatildi.\n");
}

void arp_block_cleanup(void) {
    if (!g_running) return;
    g_running = 0;
    if (demo_is_active()) return;
    if (g_thread_live) {
        platform_thread_join(g_thread);
        g_thread_live = 0;
    }
}

int arp_block_set_context(const char *iface, const char *local_mac,
                          const char *gateway_ip, const char *gateway_mac,
                          const char *local_ip) {
    if (!iface || !iface[0] || !local_mac || !local_mac[0] || !gateway_ip) return -1;
    block_lock_ensure();

    platform_mutex_lock(&g_lock);
    int gw_changed = (strcmp(g_gateway_ip, gateway_ip) != 0);
    snprintf(g_iface, sizeof(g_iface), "%s", iface);
    snprintf(g_gateway_ip, sizeof(g_gateway_ip), "%s", gateway_ip);
    if (local_ip && local_ip[0])
        snprintf(g_local_ip, sizeof(g_local_ip), "%s", local_ip);

    if (block_parse_mac(local_mac, g_local_mac) == 0)
        g_local_mac_valid = 1;

    if (gateway_mac && gateway_mac[0] && block_parse_mac(gateway_mac, g_gateway_mac) == 0) {
        g_gateway_mac_valid = 1;
        snprintf(g_gateway_mac_str, sizeof(g_gateway_mac_str), "%s", gateway_mac);
    } else if (gw_changed) {
        /* Only clear gateway MAC when the gateway IP actually changed, never on a transient empty refresh */
        g_gateway_mac_valid = 0;
        g_gateway_mac_str[0] = '\0';
    }
    platform_mutex_unlock(&g_lock);
    return 0;
}

static BlockEntry *block_find(const char *ip) {
    for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
        if (g_entries[i].ip[0] && strcmp(g_entries[i].ip, ip) == 0)
            return &g_entries[i];
    }
    return NULL;
}

static int block_set(const char *ip, const char *target_mac, int block) {
    if (!ip || !ip[0]) return -1;
    if (block && !demo_is_active() && !g_engine_ok) return -1;

    struct in_addr check4;
    struct in6_addr check6;
    int is_v6 = 0;
    if (inet_pton(AF_INET, ip, &check4) == 1) {
        is_v6 = 0;
    } else if (strchr(ip, ':') && inet_pton(AF_INET6, ip, &check6) == 1) {
        is_v6 = 1;
    } else {
        return -1;
    }

    block_lock_ensure();
    platform_mutex_lock(&g_lock);

    /* Gateway ve kendi makinemizi engellemeye izin verme */
    if ((g_gateway_ip[0] && strcmp(ip, g_gateway_ip) == 0) ||
        (g_local_ip[0] && strcmp(ip, g_local_ip) == 0)) {
        platform_mutex_unlock(&g_lock);
        return -1;
    }

    if (block && hands_off(ip, target_mac)) {
        platform_mutex_unlock(&g_lock);
        return ARP_BLOCK_HANDS_OFF;
    }
    if (block && !demo_is_active() && !networks_on_link(g_iface, ip)) {
        platform_mutex_unlock(&g_lock);
        return ARP_BLOCK_FAR;
    }

    if (block) {
        BlockEntry *found = block_find(ip);
        if (found) {
            if (target_mac && target_mac[0] && block_parse_mac(target_mac, found->target_mac) == 0)
                found->mac_valid = 1;
            found->restore_pending = 0;
            found->active = 1;
            found->resolve_fails = 0;
            platform_mutex_unlock(&g_lock);
            return 1;
        }
        for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
            BlockEntry *e = &g_entries[i];
            if (e->ip[0]) continue;
            memset(e, 0, sizeof(*e));
            snprintf(e->ip, sizeof(e->ip), "%s", ip);
            e->is_ipv6 = is_v6;
            if (is_v6) memcpy(e->ip_bytes, &check6, 16);
            else       memcpy(e->ip_bytes, &check4, 4);
            e->mac_valid = 0;
            if (target_mac && target_mac[0] && block_parse_mac(target_mac, e->target_mac) == 0)
                e->mac_valid = 1;
            e->active = 1;
            e->last_poison_ms = 0;
            e->next_resolve_ms = 0;
            time_t t = time(NULL);
            struct tm tmv;
            localtime_r(&t, &tmv);
            strftime(e->blocked_at, sizeof(e->blocked_at), "%H:%M:%S", &tmv);
            platform_mutex_unlock(&g_lock);
            return 1;
        }
        platform_mutex_unlock(&g_lock);
        return -1;   /* capacity full */
    }

    /* Geri al */
    BlockEntry *e = block_find(ip);
    if (e) {
        e->active = 0;
        e->restore_pending = 1;   /* işçi gerçek eşleşmeleri bildirsin */
    }
    platform_mutex_unlock(&g_lock);
    return (e != NULL) ? 1 : 0;
}

int arp_block_set(const char *ip, const char *target_mac, int block) {
    int rc = block_set(ip, target_mac, block);
    if (demo_is_active() || rc < 0) return rc;
    if (!block) {
        storage_state_delete("quarantine", ip);
    } else if (rc > 0) {
        char val[2 * MAX_MAC_LEN + 2], mac[MAX_MAC_LEN] = "", gw[MAX_MAC_LEN];
        platform_mutex_lock(&g_lock);
        BlockEntry *e = block_find(ip);
        if (e && e->mac_valid) block_mac_to_str(e->target_mac, mac, sizeof(mac));
        snprintf(gw, sizeof(gw), "%s", g_gateway_mac_str);
        platform_mutex_unlock(&g_lock);
        snprintf(val, sizeof(val), "%s\t%s", mac, gw);
        storage_state_put("quarantine", ip, val);
    }
    return rc;
}

void arp_block_ipv4_only(const char (*macs)[MAX_MAC_LEN], int n) {
    if (demo_is_active()) return;
    unsigned char next[ONLY4_MAX][6];
    int k = 0;
    for (int i = 0; i < n && k < ONLY4_MAX; i++) k += block_parse_mac(macs[i], next[k]) == 0;
    block_lock_ensure();
    platform_mutex_lock(&g_lock);
    for (int i = 0; i < g_only4_n && !g_ask_router; i++) {      /* somebody gets IPv6 back */
        int still = 0;
        for (int j = 0; j < k && !still; j++) still = !memcmp(g_only4[i], next[j], 6);
        g_ask_router = !still;
    }
    memcpy(g_only4, next, (size_t)k * 6);
    g_only4_n = k;
    platform_mutex_unlock(&g_lock);
}

int arp_block_is_blocked(const char *ip) {
    if (!ip) return 0;
    int blocked = 0;
    block_lock_ensure();
    platform_mutex_lock(&g_lock);
    BlockEntry *e = block_find(ip);
    if (e) blocked = e->active;
    platform_mutex_unlock(&g_lock);
    return blocked;
}

void arp_block_get_snapshot(ArpBlockSnapshot *out) {
    if (!out) return;
    block_lock_ensure();
    memset(out, 0, sizeof(*out));

    platform_mutex_lock(&g_lock);
    out->engine_ok = g_engine_ok;
    strncpy(out->iface, g_iface, sizeof(out->iface) - 1);
    strncpy(out->gateway_ip, g_gateway_ip, sizeof(out->gateway_ip) - 1);
    strncpy(out->gateway_mac, g_gateway_mac_str, sizeof(out->gateway_mac) - 1);

    int n = 0;
    for (int i = 0; i < ARP_BLOCK_MAX_BLOCKED; i++) {
        BlockEntry *e = &g_entries[i];
        if (!e->active || !e->ip[0]) continue;
        ArpBlockEntry *dst = &out->entries[n];
        strncpy(dst->ip, e->ip, sizeof(dst->ip) - 1);
        if (e->mac_valid)
            block_mac_to_str(e->target_mac, dst->mac, sizeof(dst->mac));
        strncpy(dst->blocked_at, e->blocked_at, sizeof(dst->blocked_at) - 1);
        n++;
        if (n >= ARP_BLOCK_MAX_BLOCKED) break;
    }
    out->count = n;
    platform_mutex_unlock(&g_lock);
}

int arp_block_engine_ok(void) {
    return g_engine_ok;
}

