/* device_addr.c — which device does an IPv6 address belong to? See device_addr.h */
#include "device_addr.h"
#include "slot_index.h"
#include "warden_gate.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ADDRS     65536     /* 16 bits of the number; every outside server takes one too */
#define DEVICES   8192
#define PREFIXES  64
#define IN_USE    1200      /* seconds; an active device asks by ARP far more often */
#define GEN_MAX   0x3FE     /* 10 bits, without the value that makes 255.255.x.x */

typedef struct {
    uint8_t  ip6[16];
    int32_t  device;        /* in devices[], -1 = not known */
    uint32_t device_no;     /* devices[] entry was not reused since */
    uint16_t gen;
} Addr;

typedef struct {
    uint8_t  mac[6];
    uint8_t  first_ip6[16];
    uint32_t ipv4;
    int64_t  ipv4_used;     /* when it was last claimed */
    uint32_t no;
    uint16_t recent[DEVADDR_LIST];      /* in addr[], ring */
    uint32_t learned;
} Dev;

typedef struct {
    SlotIndex addr_ix, dev_ix;
    uint32_t  last_no;
    int       prefix_count;
    uint8_t   prefix[PREFIXES][7];
    Addr      addr[ADDRS];
    Dev       dev[DEVICES];
} Map;

static Map *g_map, *g_shadow;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static void map_free(Map *m) {
    if (!m) return;
    slotidx_free(&m->addr_ix);
    slotidx_free(&m->dev_ix);
    free(m);
}

static Map *enter(void) {
    warden_gate_live_enter();
    pthread_mutex_lock(&g_mu);
    if (!g_map) {
        g_map = calloc(1, sizeof(*g_map));
        if (g_map && (slotidx_init(&g_map->addr_ix, ADDRS) || slotidx_init(&g_map->dev_ix, DEVICES))) {
            map_free(g_map);
            g_map = NULL;
        }
    }
    return g_map;
}

static void leave(void) {
    pthread_mutex_unlock(&g_mu);
    warden_gate_live_leave();
}

/* The number of an IPv4 address that is written as an IPv6 one, or 0. */
static uint32_t embedded_ipv4(const uint8_t a[16]) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const uint8_t nat64[12] = {0, 0x64, 0xff, 0x9b};         /* RFC 6052 */
    if (memcmp(a, mapped, 12) != 0 && memcmp(a, nat64, 12) != 0) return 0;
    return (uint32_t)a[12] << 24 | (uint32_t)a[13] << 16 | (uint32_t)a[14] << 8 | a[15];
}

static int is_inside(const Map *m, const uint8_t a[16]) {
    static const uint8_t loop[16] = {[15] = 1};
    if (a[0] == 0xFF) return 1;
    if ((a[0] & 0xFE) == 0xFC || (a[0] == 0xFE && (a[1] & 0xC0) == 0x80)) return 1;     /* ULA, link-local */
    if (memcmp(a, loop, 16) == 0) return 1;
    for (int i = 0; i < m->prefix_count; i++)
        if (memcmp(m->prefix[i], a, 7) == 0) return 1;
    return 0;
}

static int find_addr(const Map *m, const uint8_t a[16]) {
    int i = slotidx_first(&m->addr_ix, slotidx_hash_bytes(0, a, 16));
    while (i >= 0 && memcmp(m->addr[i].ip6, a, 16) != 0) i = slotidx_next(&m->addr_ix, i);
    return i;
}

static int get_addr(Map *m, const uint8_t a[16]) {
    int i = find_addr(m, a);
    if (i >= 0) { slotidx_touch(&m->addr_ix, i); return i; }
    i = slotidx_take(&m->addr_ix, slotidx_hash_bytes(0, a, 16));
    uint16_t gen = m->addr[i].gen;
    m->addr[i] = (Addr){.device = -1, .gen = (uint16_t)(gen >= GEN_MAX ? 0 : gen + 1)};
    memcpy(m->addr[i].ip6, a, 16);
    return i;
}

static int get_dev(Map *m, const uint8_t mac[6]) {
    uint32_t h = slotidx_hash_bytes(0, mac, 6);
    int i = slotidx_first(&m->dev_ix, h);
    while (i >= 0 && memcmp(m->dev[i].mac, mac, 6) != 0) i = slotidx_next(&m->dev_ix, i);
    if (i >= 0) { slotidx_touch(&m->dev_ix, i); return i; }
    i = slotidx_take(&m->dev_ix, h);
    m->dev[i] = (Dev){.no = ++m->last_no};
    memcpy(m->dev[i].mac, mac, 6);
    return i;
}

static const Dev *dev_of(const Map *m, const Addr *a) {
    return a->device >= 0 && m->dev[a->device].no == a->device_no ? &m->dev[a->device] : NULL;
}

static uint32_t id_of(const Map *m, int i) {
    const uint8_t *a = m->addr[i].ip6;
    return 0xF0000000u | (is_inside(m, a) ? DEVADDR_INSIDE : 0) | (a[0] == 0xFF ? DEVADDR_GROUP : 0) |
           (uint32_t)m->addr[i].gen << 16 | (uint32_t)i;
}

uint32_t devaddr_id(const uint8_t ip6[16]) {
    static const uint8_t none[16];
    uint32_t id = embedded_ipv4(ip6);
    if (id || memcmp(ip6, none, 16) == 0) return id;
    Map *m = enter();
    if (m) {
        int i = get_addr(m, ip6);
        const Dev *d = dev_of(m, &m->addr[i]);
        if (d && d->ipv4) id = d->ipv4;
        else id = id_of(m, d && memcmp(d->first_ip6, ip6, 16) != 0 ? get_addr(m, d->first_ip6) : i);
    }
    leave();
    return id;
}

uint32_t devaddr_parse(const char *ip) {
    struct in_addr a4;
    struct in6_addr a6;
    if (!ip) return 0;
    if (inet_pton(AF_INET, ip, &a4) == 1) return ntohl(a4.s_addr);
    return inet_pton(AF_INET6, ip, &a6) == 1 ? devaddr_id(a6.s6_addr) : 0;
}

int devaddr_ip6(uint32_t id, uint8_t ip6[16]) {
    int i = (int)(id & 0xFFFF), ok = 0;
    if (!devaddr_is_id(id)) return 0;
    Map *m = enter();
    if (m && i < m->addr_ix.used && m->addr[i].gen == ((id >> 16) & 0x3FF)) {
        memcpy(ip6, m->addr[i].ip6, 16);
        ok = 1;
    }
    leave();
    return ok;
}

int devaddr_text(uint32_t id, char *out, size_t sz) {
    uint8_t a[16];
    return devaddr_ip6(id, a) && inet_ntop(AF_INET6, a, out, (socklen_t)sz) != NULL;
}

int devaddr_net_parse(const char *text, DevAddrNet *out) {
    char addr[46];
    const char *slash = strchr(text, '/');
    size_t n = slash ? (size_t)(slash - text) : strlen(text);
    if (n >= sizeof(addr) || !memchr(text, ':', n)) return 0;
    memcpy(addr, text, n);
    addr[n] = '\0';
    out->bits = slash ? atoi(slash + 1) : 128;
    /* Shorter than any network handed out: a mistake that would match half the internet. */
    return out->bits >= 16 && out->bits <= 128 && inet_pton(AF_INET6, addr, out->net) == 1;
}

int devaddr_net_has(const DevAddrNet *n, const uint8_t ip6[16]) {
    int full = n->bits / 8, rest = n->bits % 8;
    if (memcmp(n->net, ip6, (size_t)full) != 0) return 0;
    return !rest || ((n->net[full] ^ ip6[full]) >> (8 - rest)) == 0;
}

void devaddr_device(const char *ip, char out[46]) {
    char dev[46] = "";
    if (strchr(ip, ':')) {
        uint32_t id = devaddr_parse(ip);
        struct in_addr a = {htonl(id)};
        if (devaddr_is_id(id)) devaddr_text(id, dev, sizeof(dev));
        else if (id) inet_ntop(AF_INET, &a, dev, sizeof(dev));
    }
    snprintf(out, 46, "%s", dev[0] ? dev : ip);
}

static void devaddr_learn_locked(Map *m, const uint8_t ip6[16], const uint8_t mac[6]) {
    static const uint8_t zero[16];
    if (ip6[0] == 0xFF || memcmp(ip6, zero, 16) == 0 || memcmp(mac, zero, 6) == 0 || (mac[0] & 1)) return;
    /* A site is given a /48 to /56, of which this link is one /64.
     * Never overwrite the last prefix slot when full. */
    if (!is_inside(m, ip6)) {
        if (m->prefix_count < PREFIXES) {
            memcpy(m->prefix[m->prefix_count], ip6, 7);
            m->prefix_count++;
        }
    }
    int d = get_dev(m, mac), i = get_addr(m, ip6);
    if (!m->dev[d].first_ip6[0]) memcpy(m->dev[d].first_ip6, ip6, 16);
    Dev *v = &m->dev[d];
    const Dev *cur = dev_of(m, &m->addr[i]);
    /* Do not let a conflicting MAC silently hijack an existing IPv6 address binding. */
    if (cur == v || (cur != NULL && cur != v)) return;
    m->addr[i].device = d;
    m->addr[i].device_no = v->no;
    for (uint32_t k = 0; k < v->learned && k < DEVADDR_LIST; k++)
        if (v->recent[k] == i) return;
    v->recent[v->learned++ % DEVADDR_LIST] = (uint16_t)i;
}

void devaddr_add_prefix(const uint8_t ip6[16]) {
    static const uint8_t zero[16];
    if (!ip6 || ip6[0] == 0xFF || memcmp(ip6, zero, 16) == 0) return;
    Map *m = enter();
    if (m && !is_inside(m, ip6) && m->prefix_count < PREFIXES) {
        memcpy(m->prefix[m->prefix_count], ip6, 7);
        m->prefix_count++;
    }
    leave();
}

void devaddr_init_local_prefixes(void) {
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa) return;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET6) continue;
        if (p->ifa_flags & IFF_LOOPBACK) continue;
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)p->ifa_addr;
        const uint8_t *a = s6->sin6_addr.s6_addr;
        /* Only need to register GUA prefixes (ULA/link-local are already built-in). */
        if ((a[0] & 0xE0) == 0x20) devaddr_add_prefix(a);
    }
    freeifaddrs(ifa);
}

void devaddr_learn(const uint8_t ip6[16], const uint8_t mac[6]) {
    Map *m = enter();
    if (m) devaddr_learn_locked(m, ip6, mac);
    leave();
}

void devaddr_seen(const uint8_t ip6[16], const uint8_t mac[6]) {
    Map *m = enter();
    int i = m ? find_addr(m, ip6) : -1;
    int fresh = m && is_inside(m, ip6) && (i < 0 || !dev_of(m, &m->addr[i]));
    if (fresh) devaddr_learn_locked(m, ip6, mac);
    leave();
}

void devaddr_set_ipv4(const uint8_t mac[6], uint32_t ip) {
    static const uint8_t zero[6];
    if (!ip || memcmp(mac, zero, 6) == 0 || (mac[0] & 1)) return;
    Map *m = enter();
    if (m) m->dev[get_dev(m, mac)].ipv4 = ip;
    leave();
}

void devaddr_claim_ipv4(const uint8_t mac[6], uint32_t ip, int64_t now) {
    static const uint8_t zero[6];
    if (!ip || memcmp(mac, zero, 6) == 0 || (mac[0] & 1)) return;
    Map *m = enter();
    if (m) {
        Dev *d = &m->dev[get_dev(m, mac)];
        int free_ip = 1;
        if (d->ipv4 != ip) {
            free_ip = !d->ipv4 || now - d->ipv4_used >= IN_USE;
            for (int i = 0; i < m->dev_ix.used && free_ip; i++)
                free_ip = m->dev[i].ipv4 != ip || now - m->dev[i].ipv4_used >= IN_USE;
        }
        if (free_ip) {
            d->ipv4 = ip;
            d->ipv4_used = now;
        }
    }
    leave();
}

int devaddr_list(const char *mac, char out[DEVADDR_LIST][46]) {
    unsigned b[6];
    uint8_t raw[6];
    int n = 0;
    if (!mac || sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
    for (int i = 0; i < 6; i++) raw[i] = (uint8_t)b[i];
    Map *m = enter();
    if (m) {
        int i = slotidx_first(&m->dev_ix, slotidx_hash_bytes(0, raw, 6));
        while (i >= 0 && memcmp(m->dev[i].mac, raw, 6) != 0) i = slotidx_next(&m->dev_ix, i);
        const Dev *d = i >= 0 ? &m->dev[i] : NULL;
        for (uint32_t k = 1; d && k <= d->learned && k <= DEVADDR_LIST; k++) {
            const Addr *a = &m->addr[d->recent[(d->learned - k) % DEVADDR_LIST]];
            if (dev_of(m, a) == d) inet_ntop(AF_INET6, a->ip6, out[n++], 46);
        }
    }
    leave();
    return n;
}

void devaddr_reset(void) {
    enter();
    map_free(g_map);
    g_map = NULL;
    leave();
}

/* The gate is held exclusively here. */
void devaddr_sandbox_exchange(void) {
    pthread_mutex_lock(&g_mu);
    Map *m = g_map;
    g_map = g_shadow;
    g_shadow = m;
    pthread_mutex_unlock(&g_mu);
}

void devaddr_sandbox_free(void) {
    map_free(g_shadow);
    g_shadow = NULL;
}
