/*
 * atlas.c — ATLAS Canli 3D Ag Topolojisi & Zenginlestirilmis Trafik Graf Motoru
 *
 * Tum motorlarin (arp_scanner, siphon, warden, sonar, arbiter, arbiter_ratelimit,
 * arp_block, aegis) verilerini birlestirir; dis hedefler icin pasif DNS/SNI/HTTP/QUIC
 * IP<->Domain eslestirme, cevrimdisi bulut/CDN siniflandirma, arka plan Reverse DNS
 * (PTR) ve istege bagli asenkron GeoIP/ASN sorgusu saglar.
 */
#include "slot_index.h"
#include "atlas.h"
#include "app_config.h"
#include "demo.h"
#include "device_risk.h"
#include "warden.h"
#include "sonar.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "aegis.h"
#include "atlas_mmdb.h"
#include "scope_manager.h"
#include "device_addr.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <math.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ===== Dahili gercek zamanli trafik & zenginlestirme depolama ===== */
#define AT_HOST_CAP    ATLAS_MAX_RATES
#define AT_FLOW_CAP    4096
#define AT_EXT_CAP     128
#define AT_QPULSE_CAP  128
#define AT_POS_CAP     1024
#define AT_DNS_MAP_CAP 512
#define AT_RDNS_CAP    256
#define AT_GEO_CAP     128
#define AT_JOB_Q_CAP   64

typedef struct {
    char     ip[MAX_IP_LEN];
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t tx_pkts;
    uint64_t rx_pkts;
    uint64_t win_tx_bytes;
    uint64_t win_rx_bytes;
    uint32_t win_pkts;
    float    bps_out;
    float    bps_in;
    float    pps;
    char     dominant_proto[16];
    double   last_ts;
} AtHostTraffic;

typedef struct {
    char     a[MAX_IP_LEN];
    char     b[MAX_IP_LEN];
    uint64_t bytes;
    uint64_t pkts;
    uint64_t win_bytes;
    uint32_t win_pkts;
    float    bps;
    float    pps;
    char     proto[16];
    double   last_ts;
} AtFlowEntry;

typedef struct {
    char     key[96];       /* benzersiz anahtar: "EXT:<ip>" veya "EXT:<domain>" */
    char     ip[MAX_IP_LEN];
    char     domain[96];
    char     lan_peers[ATLAS_EXT_PEERS][MAX_IP_LEN];
    int      lan_peer_n;
    int      dst_ports[4];
    int      dst_port_n;
    uint64_t bytes;
    uint64_t pkts;
    uint64_t win_bytes;
    uint32_t win_pkts;
    float    bps;
    float    pps;
    char     proto[16];
    int      blocked;
    double   last_ts;
} AtExtEntry;

typedef struct {
    char   ip[MAX_IP_LEN];
    char   domain[96];
    double ts;
} AtDnsMap;

typedef struct {
    char   ip[MAX_IP_LEN];
    char   ptr[96];
    int    state; /* 1=pending, 2=resolved, -1=none */
} AtRdnsEntry;

typedef struct {
    char   ip[MAX_IP_LEN];
    int    state; /* 1=sorgulaniyor, 2=hazir, -1=hata */
    char   country[40];
    char   city[40];
    char   isp[64];
    char   asn[64];
    char   org[48];
} AtGeoEntry;

typedef struct {
    char  src_key[96];
    char  dst_key[96];
    char  proto[16];
    float size;
    int   is_threat;
} AtQueuedPulse;

typedef struct {
    char  key[128];
    float x, y, z;
    float vx, vy, vz;
    int   valid;
} AtPosCache;

static platform_mutex_t g_at_lock;
static pthread_mutex_t  g_at_map_lock = PTHREAD_MUTEX_INITIALIZER;   /* one map at a time: atlas_update() works on statics */
static int              g_at_inited = 0;
static int              g_at_offline = 0;   /* Sprint 3: offline replay */
static AtlasMmdb       *g_at_mmdb = NULL;   /* Sprint 5: cevrimdisi MMDB */
static int              g_at_mmdb_tried = 0;
static int              g_at_geoip_online = 1;   /* varsayilan: mevcut HTTP yolu acik */

static AtHostTraffic g_at_hosts[AT_HOST_CAP];
static SlotIndex     g_at_host_ix;

static AtFlowEntry   g_at_flows[AT_FLOW_CAP];
static SlotIndex     g_at_flow_ix;

static AtExtEntry    g_at_exts[AT_EXT_CAP];
static int           g_at_ext_n = 0;

static AtDnsMap      g_at_dns[AT_DNS_MAP_CAP];
static int           g_at_dns_n = 0;

static AtRdnsEntry   g_at_rdns[AT_RDNS_CAP];
static int           g_at_rdns_n = 0;

static AtGeoEntry    g_at_geo[AT_GEO_CAP];
static int           g_at_geo_n = 0;

static char          g_rdns_q[AT_JOB_Q_CAP][MAX_IP_LEN];
static int           g_rdns_qh = 0, g_rdns_qt = 0;
static char          g_geo_q[AT_JOB_Q_CAP][MAX_IP_LEN];
static int           g_geo_qh = 0, g_geo_qt = 0;

static _Atomic int       g_enrich_stop = 0;
static int               g_enrich_started = 0;
static platform_thread_t g_enrich_thr;

static AtQueuedPulse g_at_qpulses[AT_QPULSE_CAP];
static int           g_at_qpulse_head = 0;
static int           g_at_qpulse_tail = 0;

static double        g_at_last_host_rate_ts = 0.0;
static double        g_at_last_flow_rate_ts = 0.0;

/* Kalici 3D pozisyon, sabit dis-hedef yuvasi & aktif nabiz listesi (GUI thread'i) */
typedef struct {
    int      occupied;
    char     key[128];
    char     ip[MAX_IP_LEN];
    char     domain[96];
    uint64_t last_bytes;
    double   seen_mono;
} AtExtSlot;

static const int AT_EXT_SLOT_ORDER[ATLAS_MAX_EXT] = {
    0, 7, 3, 10, 5, 12, 1, 8, 4, 11, 6, 13, 2, 9
};

static AtExtSlot     g_ext_slots[ATLAS_MAX_EXT];
static AtPosCache    g_pos_cache[AT_POS_CAP];
static SlotIndex     g_pos_ix;
static AtlasPulse    g_live_pulses[ATLAS_MAX_PULSES];
static double        g_ambient_ts = 0.0;

/* ===== Yardimcilar ===== */
static double at_now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int at_parse_ipv4_u32(const char *ip, uint32_t *out) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!ip || sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    if (out) *out = (a << 24) | (b << 16) | (c << 8) | d;
    return 1;
}

static int at_is_private_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    uint32_t v = 0;
    if (at_parse_ipv4_u32(ip, &v)) {
        unsigned a = (v >> 24) & 0xFF, b = (v >> 16) & 0xFF;
        if (a == 10 || a == 127) return 1;
        if (a == 172 && b >= 16 && b <= 31) return 1;
        if (a == 192 && b == 168) return 1;
        if (a == 169 && b == 254) return 1;
        return 0;
    }
    struct in6_addr in6;
    if (inet_pton(AF_INET6, ip, &in6) == 1) {
        const uint8_t *b = (const uint8_t *)&in6;
        /* ::1 loopback */
        int is_lo = 1;
        for (int i = 0; i < 15; i++) if (b[i] != 0) { is_lo = 0; break; }
        if (is_lo && b[15] == 1) return 1;
        /* fe80::/10 link-local */
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1;
        /* fc00::/7 unique local */
        if ((b[0] & 0xfe) == 0xfc) return 1;
        /* IPv4-mapped ::ffff:a.b.c.d */
        static const uint8_t v4m[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(b, v4m, 12) == 0) {
            unsigned a0 = b[12], a1 = b[13];
            if (a0 == 10 || a0 == 127 || (a0 == 172 && a1 >= 16 && a1 <= 31) ||
                (a0 == 192 && a1 == 168) || (a0 == 169 && a1 == 254))
                return 1;
            return 0;
        }
        /* Known local-link GUA IPv6 device learned via NDP/local prefix */
        uint32_t did = devaddr_id(b);
        if (!devaddr_is_id(did) || devaddr_id_is_device(did)) return 1;
        return 0;
    }
    return 0;
}

static int at_is_multicast_or_bcast(const char *ip) {
    if (!ip || !ip[0]) return 1;
    uint32_t v = 0;
    if (at_parse_ipv4_u32(ip, &v)) {
        unsigned a = (v >> 24) & 0xFF, d = v & 0xFF;
        if (a == 0 || a >= 224) return 1;
        if (d == 255 || v == 0xFFFFFFFFu) return 1;
        return 0;
    }
    struct in6_addr in6;
    if (inet_pton(AF_INET6, ip, &in6) == 1) {
        const uint8_t *b = (const uint8_t *)&in6;
        /* ff00::/8 multicast */
        if (b[0] == 0xff) return 1;
        /* :: unspecified */
        int all0 = 1;
        for (int i = 0; i < 16; i++) if (b[i] != 0) { all0 = 0; break; }
        if (all0) return 1;
        return 0;
    }
    return 1;
}

static int at_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int at_is_local_dns_noise(const char *dom) {
    if (!dom || !dom[0]) return 0;
    return at_ci_contains(dom, ".in-addr.arpa") ||
           at_ci_contains(dom, ".ip6.arpa") ||
           at_ci_contains(dom, ".local");
}

/* ===== Cevrimdisi Bulut / CDN / Organizasyon & Servis Siniflandirici ===== */
static int at_cidr_match(uint32_t ip, unsigned a, unsigned b, unsigned c, unsigned d, int bits) {
    uint32_t net = (a << 24) | (b << 16) | (c << 8) | d;
    uint32_t mask = (bits <= 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
    return (ip & mask) == (net & mask);
}

static void at_classify_ext_org(const char *ip, const char *domain,
                                const char *ptr, char *org_out, size_t sz) {
    org_out[0] = '\0';

    /* 1. Domain / PTR uzanti kurallari (en kesin) */
    const char *names[2] = { domain, ptr };
    for (int k = 0; k < 2; k++) {
        const char *s = names[k];
        if (!s || !s[0]) continue;
        if (at_ci_contains(s, "youtube") || at_ci_contains(s, "googlevideo") ||
            at_ci_contains(s, "ytimg")) {
            snprintf(org_out, sz, "Google · YouTube"); return;
        }
        if (at_ci_contains(s, "google") || at_ci_contains(s, "1e100.net") ||
            at_ci_contains(s, "gstatic") || at_ci_contains(s, "googleapis") ||
            at_ci_contains(s, "gvt1.") || at_ci_contains(s, "gvt2.")) {
            snprintf(org_out, sz, "Google LLC"); return;
        }
        if (at_ci_contains(s, "whatsapp") || at_ci_contains(s, "instagram") ||
            at_ci_contains(s, "facebook") || at_ci_contains(s, "fbcdn") ||
            at_ci_contains(s, "fbsbx") || at_ci_contains(s, "meta.com")) {
            snprintf(org_out, sz, "Meta Platforms"); return;
        }
        if (at_ci_contains(s, "cloudflare") || at_ci_contains(s, "one.one")) {
            snprintf(org_out, sz, "Cloudflare"); return;
        }
        if (at_ci_contains(s, "microsoft") || at_ci_contains(s, "azure") ||
            at_ci_contains(s, "msedge") || at_ci_contains(s, "office") ||
            at_ci_contains(s, "live.com") || at_ci_contains(s, "windows") ||
            at_ci_contains(s, "msn.com") || at_ci_contains(s, "bing.com")) {
            snprintf(org_out, sz, "Microsoft Azure"); return;
        }
        if (at_ci_contains(s, "amazonaws") || at_ci_contains(s, "cloudfront") ||
            at_ci_contains(s, "amazon.")) {
            snprintf(org_out, sz, "Amazon AWS"); return;
        }
        if (at_ci_contains(s, "apple.com") || at_ci_contains(s, "icloud") ||
            at_ci_contains(s, "mzstatic") || at_ci_contains(s, "aaplimg")) {
            snprintf(org_out, sz, "Apple Inc."); return;
        }
        if (at_ci_contains(s, "github") || at_ci_contains(s, "githubusercontent")) {
            snprintf(org_out, sz, "GitHub"); return;
        }
        if (at_ci_contains(s, "discord")) { snprintf(org_out, sz, "Discord"); return; }
        if (at_ci_contains(s, "telegram")) { snprintf(org_out, sz, "Telegram"); return; }
        if (at_ci_contains(s, "netflix") || at_ci_contains(s, "nflxvideo")) {
            snprintf(org_out, sz, "Netflix"); return;
        }
        if (at_ci_contains(s, "openai") || at_ci_contains(s, "chatgpt")) {
            snprintf(org_out, sz, "OpenAI"); return;
        }
        if (at_ci_contains(s, "tiktok") || at_ci_contains(s, "bytedance") ||
            at_ci_contains(s, "byteoversea")) {
            snprintf(org_out, sz, "ByteDance · TikTok"); return;
        }
        if (at_ci_contains(s, "akamai") || at_ci_contains(s, "akamaiedge") ||
            at_ci_contains(s, "akadns")) {
            snprintf(org_out, sz, "Akamai CDN"); return;
        }
        if (at_ci_contains(s, "fastly") || at_ci_contains(s, "reddit")) {
            snprintf(org_out, sz, "Fastly CDN"); return;
        }
        if (at_ci_contains(s, "steam") || at_ci_contains(s, "valve")) {
            snprintf(org_out, sz, "Valve · Steam"); return;
        }
        if (at_ci_contains(s, "spotify")) { snprintf(org_out, sz, "Spotify"); return; }
        if (at_ci_contains(s, "twitch"))  { snprintf(org_out, sz, "Twitch"); return; }
        if (at_ci_contains(s, "ubuntu") || at_ci_contains(s, "canonical") ||
            at_ci_contains(s, "debian") || at_ci_contains(s, "kali")) {
            snprintf(org_out, sz, "Linux Repo / Mirror"); return;
        }
    }

    /* 2. Bilinen IPv4 CIDR araliklari (cevrimdisi aninda eslesme) */
    uint32_t v = 0;
    if (!at_parse_ipv4_u32(ip, &v)) return;

    if (v == 0x08080808u || v == 0x08080404u) { snprintf(org_out, sz, "Google Public DNS"); return; }
    if (v == 0x01010101u || v == 0x01000001u) { snprintf(org_out, sz, "Cloudflare DNS"); return; }
    if (v == 0x09090909u)                     { snprintf(org_out, sz, "Quad9 DNS"); return; }
    if (at_cidr_match(v, 172, 217, 0, 0, 16) || at_cidr_match(v, 142, 250, 0, 0, 15) ||
        at_cidr_match(v, 216, 58, 0, 0, 16)  || at_cidr_match(v, 173, 194, 0, 0, 16) ||
        at_cidr_match(v, 74, 125, 0, 0, 16)  || at_cidr_match(v, 34, 64, 0, 0, 10)   ||
        at_cidr_match(v, 35, 184, 0, 0, 13)) {
        snprintf(org_out, sz, "Google Cloud / LLC"); return;
    }
    if (at_cidr_match(v, 104, 16, 0, 0, 12)  || at_cidr_match(v, 172, 64, 0, 0, 13) ||
        at_cidr_match(v, 162, 158, 0, 0, 15) || at_cidr_match(v, 188, 114, 96, 0, 22)) {
        snprintf(org_out, sz, "Cloudflare"); return;
    }
    if (at_cidr_match(v, 57, 144, 0, 0, 14)  || at_cidr_match(v, 157, 240, 0, 0, 16) ||
        at_cidr_match(v, 31, 13, 0, 0, 16)   || at_cidr_match(v, 185, 60, 216, 0, 22) ||
        at_cidr_match(v, 69, 171, 224, 0, 19)) {
        snprintf(org_out, sz, "Meta Platforms"); return;
    }
    if (at_cidr_match(v, 40, 64, 0, 0, 10)   || at_cidr_match(v, 20, 0, 0, 0, 8) ||
        at_cidr_match(v, 52, 96, 0, 0, 12)   || at_cidr_match(v, 13, 64, 0, 0, 11) ||
        at_cidr_match(v, 204, 79, 197, 0, 24)) {
        snprintf(org_out, sz, "Microsoft Azure"); return;
    }
    if (at_cidr_match(v, 140, 82, 112, 0, 20)) {
        snprintf(org_out, sz, "GitHub"); return;
    }
    if (at_cidr_match(v, 54, 0, 0, 0, 8)     || at_cidr_match(v, 52, 0, 0, 0, 11) ||
        at_cidr_match(v, 3, 0, 0, 0, 8)      || at_cidr_match(v, 18, 0, 0, 0, 8)  ||
        at_cidr_match(v, 13, 32, 0, 0, 15)   || at_cidr_match(v, 99, 84, 0, 0, 14)) {
        snprintf(org_out, sz, "Amazon AWS"); return;
    }
    if (at_cidr_match(v, 17, 0, 0, 0, 8)) {
        snprintf(org_out, sz, "Apple Inc."); return;
    }
    if (at_cidr_match(v, 151, 101, 0, 0, 16)) {
        snprintf(org_out, sz, "Fastly CDN"); return;
    }
    if (at_cidr_match(v, 23, 32, 0, 0, 11)   || at_cidr_match(v, 104, 64, 0, 0, 10) ||
        at_cidr_match(v, 23, 192, 0, 0, 11)) {
        snprintf(org_out, sz, "Akamai CDN"); return;
    }
    if (at_cidr_match(v, 149, 154, 160, 0, 20) || at_cidr_match(v, 91, 108, 0, 0, 16)) {
        snprintf(org_out, sz, "Telegram"); return;
    }
}

static void at_port_service_hint(int port, const char *proto, char *out, size_t sz) {
    if (port == 443)      snprintf(out, sz, (proto && strcmp(proto, "QUIC") == 0) ? "443/QUIC" : "443/HTTPS");
    else if (port == 80)  snprintf(out, sz, "80/HTTP");
    else if (port == 53)  snprintf(out, sz, "53/DNS");
    else if (port == 22)  snprintf(out, sz, "22/SSH");
    else if (port == 123) snprintf(out, sz, "123/NTP");
    else if (port == 25 || port == 587 || port == 465) snprintf(out, sz, "%d/SMTP", port);
    else if (port == 993 || port == 143) snprintf(out, sz, "%d/IMAP", port);
    else if (port == 3478 || port == 19302) snprintf(out, sz, "%d/STUN", port);
    else if (port == 1194 || port == 51820) snprintf(out, sz, "%d/VPN", port);
    else if (port > 0)    snprintf(out, sz, "%d/%s", port, (proto && proto[0]) ? proto : "IP");
    else                  snprintf(out, sz, "%s", (proto && proto[0]) ? proto : "IP");
}

static AtlasNodeKind at_classify_kind(const Device *d, int open_ports) {
    if (d->is_gateway) return ATLAS_NODE_GATEWAY;
    if (d->is_local)   return ATLAS_NODE_LOCAL;

    if (at_ci_contains(d->type, "sunucu") || at_ci_contains(d->type, "server") ||
        at_ci_contains(d->type, "nas") || at_ci_contains(d->vendor, "synology") ||
        at_ci_contains(d->vendor, "qnap") || at_ci_contains(d->vendor, "supermicro") ||
        at_ci_contains(d->vendor, "proxmox") || open_ports >= 4)
        return ATLAS_NODE_SERVER;

    if (at_ci_contains(d->type, "mobil") || at_ci_contains(d->type, "telefon") ||
        at_ci_contains(d->type, "phone") || at_ci_contains(d->type, "tablet") ||
        at_ci_contains(d->vendor, "apple") || at_ci_contains(d->vendor, "samsung") ||
        at_ci_contains(d->vendor, "xiaomi") || at_ci_contains(d->vendor, "oppo") ||
        at_ci_contains(d->vendor, "huawei") || at_ci_contains(d->vendor, "oneplus"))
        return ATLAS_NODE_MOBILE;

    if (at_ci_contains(d->type, "bilgisayar") || at_ci_contains(d->type, "pc") ||
        at_ci_contains(d->type, "laptop") || at_ci_contains(d->type, "workstation") ||
        at_ci_contains(d->vendor, "intel") || at_ci_contains(d->vendor, "dell") ||
        at_ci_contains(d->vendor, "lenovo") || at_ci_contains(d->vendor, "asus") ||
        at_ci_contains(d->vendor, "hp") || at_ci_contains(d->vendor, "msi") ||
        at_ci_contains(d->vendor, "realtek") || at_ci_contains(d->vendor, "vmware"))
        return ATLAS_NODE_PC;

    if (at_ci_contains(d->type, "router") || at_ci_contains(d->type, "modem"))
        return ATLAS_NODE_GATEWAY;

    return ATLAS_NODE_IOT;
}

/* ===== Pasif DNS / SNI IP <-> Domain Tablosu ===== */
static void at_dns_map_put_locked(const char *ip, const char *domain, double now) {
    if (!ip || !ip[0] || !domain || !domain[0] || at_is_local_dns_noise(domain)) return;
    int oldest = 0;
    double ots = 1e30;
    for (int i = 0; i < g_at_dns_n; i++) {
        if (strcmp(g_at_dns[i].ip, ip) == 0) {
            snprintf(g_at_dns[i].domain, sizeof(g_at_dns[i].domain), "%.95s", domain);
            g_at_dns[i].ts = now;
            return;
        }
        if (g_at_dns[i].ts < ots) { ots = g_at_dns[i].ts; oldest = i; }
    }
    int slot = (g_at_dns_n < AT_DNS_MAP_CAP) ? g_at_dns_n++ : oldest;
    snprintf(g_at_dns[slot].ip, sizeof(g_at_dns[slot].ip), "%.45s", ip);
    snprintf(g_at_dns[slot].domain, sizeof(g_at_dns[slot].domain), "%.95s", domain);
    g_at_dns[slot].ts = now;
}

static const char *at_dns_map_get_locked(const char *ip) {
    if (!ip || !ip[0]) return NULL;
    for (int i = 0; i < g_at_dns_n; i++) {
        if (strcmp(g_at_dns[i].ip, ip) == 0) return g_at_dns[i].domain;
    }
    return NULL;
}

/* ===== Arka Plan rDNS (PTR) + Istege Bagli GeoIP/ASN Iscisi ===== */
static void at_queue_rdns_locked(const char *ip) {
    if (g_at_offline) return;
    if (!ip || !ip[0] || at_is_private_ip(ip) || at_is_multicast_or_bcast(ip)) return;
    for (int i = 0; i < g_at_rdns_n; i++) {
        if (strcmp(g_at_rdns[i].ip, ip) == 0) return; /* zaten sorgulandi veya sirada */
    }
    if (g_at_rdns_n >= AT_RDNS_CAP) return;
    int next = (g_rdns_qh + 1) % AT_JOB_Q_CAP;
    if (next == g_rdns_qt) return;

    AtRdnsEntry *e = &g_at_rdns[g_at_rdns_n++];
    memset(e, 0, sizeof(*e));
    snprintf(e->ip, sizeof(e->ip), "%.45s", ip);
    e->state = 1;
    snprintf(g_rdns_q[g_rdns_qh], MAX_IP_LEN, "%.45s", ip);
    g_rdns_qh = next;
}

static int at_json_str_field(const char *json, const char *key, char *out, size_t sz) {
    out[0] = '\0';
    if (!json || !key) return 0;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < sz) {
        if (*p == '\\' && p[1]) { p++; }
        out[j++] = *p++;
    }
    out[j] = '\0';
    return j > 0;
}

static int at_json_num_field(const char *json, const char *key, long long *out) {
    if (!json || !key || !out) return 0;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p) && *p != '-') return 0;
    *out = strtoll(p, NULL, 10);
    return 1;
}

static int at_fetch_geoip_https(const char *ip, AtGeoEntry *out) {
#ifndef HAVE_OPENSSL
    (void)ip; (void)out;
    return -1;
#else
    if (!ip || !ip[0] || !out) return -1;
    /* Only allow safe IP characters (IPv4/IPv6 literal) in request path */
    for (const char *q = ip; *q; q++) {
        if (!isxdigit((unsigned char)*q) && *q != '.' && *q != ':') return -1;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("ipwho.is", "443", &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "ipwho.is");
    SSL_set1_host(ssl, "ipwho.is");

    int ok = -1;
    if (SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK) {
        char req[256];
        int rlen = snprintf(req, sizeof(req),
            "GET /%.45s HTTP/1.1\r\n"
            "Host: ipwho.is\r\n"
            "User-Agent: Ashwire-Atlas/1.0\r\n"
            "Accept: application/json\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n", ip);
        if (rlen > 0 && (size_t)rlen < sizeof(req) && SSL_write(ssl, req, rlen) > 0) {
            char resp[4096];
            size_t tot = 0;
            while (tot < sizeof(resp) - 1) {
                int n = SSL_read(ssl, resp + tot, (int)(sizeof(resp) - 1 - tot));
                if (n <= 0) break;
                tot += (size_t)n;
            }
            resp[tot] = '\0';
            const char *body = strstr(resp, "\r\n\r\n");
            if (body) {
                body += 4;
                if (strstr(body, "\"success\":true")) {
                    char cc[8] = "", cn[32] = "";
                    at_json_str_field(body, "country", cn, sizeof(cn));
                    at_json_str_field(body, "country_code", cc, sizeof(cc));
                    if (cn[0] && cc[0])
                        snprintf(out->country, sizeof(out->country), "%.28s (%.4s)", cn, cc);
                    else
                        snprintf(out->country, sizeof(out->country), "%.39s", cn);
                    at_json_str_field(body, "city", out->city, sizeof(out->city));
                    at_json_str_field(body, "isp",  out->isp,  sizeof(out->isp));
                    at_json_str_field(body, "org",  out->org,  sizeof(out->org));
                    long long asn_num = 0;
                    if (at_json_num_field(body, "asn", &asn_num) && asn_num > 0) {
                        if (out->org[0])
                            snprintf(out->asn, sizeof(out->asn), "AS%lld %.48s", asn_num, out->org);
                        else
                            snprintf(out->asn, sizeof(out->asn), "AS%lld", asn_num);
                    }
                    ok = 0;
                }
            }
        }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return ok;
#endif
}

/* Built-in offline GeoIP / ASN prefix fallback so ATLAS works out-of-the-box
 * even before the user downloads a full DB-IP / GeoLite2 MMDB file. */
typedef struct {
    const char *cidr;
    const char *country;
    const char *city;
    const char *org;
    const char *asn;
} AtBuiltinGeo;

static const AtBuiltinGeo k_builtin_geo[] = {
    { "1.1.1.0/24",     "US", "San Francisco", "Cloudflare",        "AS13335 Cloudflare, Inc." },
    { "1.0.0.0/24",     "AU", "Sydney",        "Cloudflare",        "AS13335 Cloudflare, Inc." },
    { "104.16.0.0/12",  "US", "San Francisco", "Cloudflare CDN",    "AS13335 Cloudflare, Inc." },
    { "172.64.0.0/13",  "US", "San Francisco", "Cloudflare CDN",    "AS13335 Cloudflare, Inc." },
    { "8.8.8.0/24",     "US", "Mountain View", "Google Public DNS", "AS15169 Google LLC" },
    { "8.8.4.0/24",     "US", "Mountain View", "Google Public DNS", "AS15169 Google LLC" },
    { "142.250.0.0/15", "US", "Mountain View", "Google LLC",        "AS15169 Google LLC" },
    { "172.217.0.0/16", "US", "Mountain View", "Google LLC",        "AS15169 Google LLC" },
    { "216.58.192.0/19","US", "Mountain View", "Google LLC",        "AS15169 Google LLC" },
    { "9.9.9.0/24",     "CH", "Zurich",        "Quad9 DNS",         "AS19281 Quad9" },
    { "149.112.112.0/24","CH","Zurich",        "Quad9 DNS",         "AS19281 Quad9" },
    { "208.67.220.0/22","US", "San Francisco", "Cisco OpenDNS",     "AS36692 OpenDNS" },
    { "140.82.112.0/20","US", "San Francisco", "GitHub Inc.",       "AS36459 GitHub, Inc." },
    { "185.199.108.0/22","US","San Francisco", "GitHub Pages/CDN",  "AS54113 Fastly" },
    { "151.101.0.0/16", "US", "San Francisco", "Fastly CDN",        "AS54113 Fastly" },
    { "157.240.0.0/16", "US", "Menlo Park",    "Meta Platforms",    "AS32934 Meta" },
    { "31.13.24.0/21",  "IE", "Dublin",        "Meta Platforms",    "AS32934 Meta" },
    { "17.0.0.0/8",     "US", "Cupertino",     "Apple Inc.",        "AS714 Apple Inc." },
    { "13.64.0.0/11",   "US", "Redmond",       "Microsoft Azure",   "AS8075 Microsoft Corp" },
    { "20.0.0.0/11",    "US", "Redmond",       "Microsoft Azure",   "AS8075 Microsoft Corp" },
    { "40.64.0.0/10",   "US", "Redmond",       "Microsoft Azure",   "AS8075 Microsoft Corp" },
    { "52.0.0.0/10",    "US", "Seattle",       "Amazon AWS",        "AS16509 Amazon.com" },
    { "54.64.0.0/11",   "US", "Seattle",       "Amazon AWS",        "AS16509 Amazon.com" },
    { "3.0.0.0/9",      "US", "Ashburn",       "Amazon AWS",        "AS16509 Amazon.com" },
    { "23.0.0.0/12",    "US", "Cambridge",     "Akamai CDN",        "AS20940 Akamai" },
    { "104.64.0.0/10",  "US", "Cambridge",     "Akamai CDN",        "AS20940 Akamai" },
    { "185.220.100.0/22","DE","Frankfurt",     "Tor Exit / Relay",  "AS205100 F3 Netze" },
    { "45.142.212.0/22","NL", "Amsterdam",     "Hosting / VPS",     "AS49870 Hosting" },
    { "138.68.0.0/16",  "US", "New York",      "DigitalOcean",      "AS14061 DigitalOcean" },
    { "159.65.0.0/16",  "US", "New York",      "DigitalOcean",      "AS14061 DigitalOcean" },
    { "116.202.0.0/15", "DE", "Falkenstein",   "Hetzner Online",    "AS24940 Hetzner" },
    { "95.216.0.0/15",  "FI", "Helsinki",      "Hetzner Online",    "AS24940 Hetzner" },
    { "51.38.0.0/16",   "FR", "Roubaix",       "OVHcloud",          "AS16276 OVH SAS" },
    { "47.88.0.0/13",   "SG", "Singapore",     "Alibaba Cloud",     "AS45102 Alibaba" },
    { "119.28.0.0/15",  "CN", "Shenzhen",      "Tencent Cloud",     "AS132203 Tencent" },
    { "94.140.14.0/23", "CY", "Limassol",      "AdGuard DNS",       "AS212238 AdGuard" },
    /* Broad RIR regional fallbacks so public WAN IPs always resolve to a region */
    { "185.0.0.0/8",    "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "193.0.0.0/8",    "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "194.0.0.0/7",    "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "77.0.0.0/8",     "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "78.0.0.0/7",     "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "80.0.0.0/5",     "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "88.0.0.0/6",     "EU", "Europe",        "RIPE NCC",          "RIPE-NCC" },
    { "1.0.0.0/8",      "AP", "Asia-Pacific",  "APNIC",             "APNIC" },
    { "101.0.0.0/8",    "AP", "Asia-Pacific",  "APNIC",             "APNIC" },
    { "103.0.0.0/8",    "AP", "Asia-Pacific",  "APNIC",             "APNIC" },
    { "177.0.0.0/8",    "BR", "South America", "LACNIC",            "LACNIC" },
    { "186.0.0.0/7",    "SA", "South America", "LACNIC",            "LACNIC" },
    { "41.0.0.0/8",     "ZA", "Africa",        "AFRINIC",           "AFRINIC" },
    { "102.0.0.0/8",    "AF", "Africa",        "AFRINIC",           "AFRINIC" },
    { "12.0.0.0/6",     "US", "North America", "ARIN",              "ARIN" },
    { "64.0.0.0/5",     "US", "North America", "ARIN",              "ARIN" },
    { "72.0.0.0/6",     "US", "North America", "ARIN",              "ARIN" },
    { "96.0.0.0/6",     "US", "North America", "ARIN",              "ARIN" },
    { NULL, NULL, NULL, NULL, NULL }
};

static int at_geo_cidr_match(uint32_t iph, const char *cidr) {
    unsigned a, b, c, d, pfx;
    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &pfx) != 5 || pfx > 32)
        return 0;
    uint32_t net = (a << 24) | (b << 16) | (c << 8) | d;
    uint32_t mask = (pfx == 0) ? 0u : (~0u << (32u - pfx));
    return (iph & mask) == (net & mask);
}

static int at_fetch_geoip_builtin(const char *ip, AtGeoEntry *out) {
    if (!ip || !out) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) == 1) {
        uint32_t iph = ntohl(a.s_addr);
        for (int i = 0; k_builtin_geo[i].cidr; i++) {
            if (at_geo_cidr_match(iph, k_builtin_geo[i].cidr)) {
                snprintf(out->country, sizeof(out->country), "%.39s", k_builtin_geo[i].country);
                snprintf(out->city,    sizeof(out->city),    "%.39s", k_builtin_geo[i].city);
                snprintf(out->isp,     sizeof(out->isp),     "%.63s", k_builtin_geo[i].org);
                snprintf(out->org,     sizeof(out->org),     "%.47s", k_builtin_geo[i].org);
                snprintf(out->asn,     sizeof(out->asn),     "%.63s", k_builtin_geo[i].asn);
                return 0;
            }
        }
        return -1;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        static const struct {
            const char *cidr; const char *cc; const char *city; const char *org; const char *asn;
        } k_v6_geo[] = {
            { "2606:4700::/32", "US", "San Francisco", "Cloudflare",      "AS13335 Cloudflare, Inc." },
            { "2001:4860::/32", "US", "Mountain View", "Google LLC",      "AS15169 Google LLC" },
            { "2607:f8b0::/32", "US", "Mountain View", "Google LLC",      "AS15169 Google LLC" },
            { "2a00:1450::/32", "IE", "Dublin",        "Google LLC",      "AS15169 Google LLC" },
            { "2a03:2880::/32", "IE", "Dublin",        "Meta Platforms",  "AS32934 Meta" },
            { "2620:fe::/48",   "CH", "Zurich",        "Quad9 DNS",       "AS19281 Quad9" },
            { "2600:1400::/24", "US", "Cambridge",     "Akamai CDN",      "AS20940 Akamai" },
            { "2a04:4e40::/32", "US", "San Francisco", "Fastly CDN",      "AS54113 Fastly" },
            { "2603:1000::/24", "US", "Redmond",       "Microsoft Azure", "AS8075 Microsoft Corp" },
            { "2600:1f00::/24", "US", "Seattle",       "Amazon AWS",      "AS16509 Amazon.com" },
        };
        const uint8_t *b = (const uint8_t *)&a6;
        for (size_t i = 0; i < sizeof(k_v6_geo) / sizeof(k_v6_geo[0]); i++) {
            DevAddrNet net;
            if (devaddr_net_parse(k_v6_geo[i].cidr, &net) && devaddr_net_has(&net, b)) {
                snprintf(out->country, sizeof(out->country), "%.39s", k_v6_geo[i].cc);
                snprintf(out->city,    sizeof(out->city),    "%.39s", k_v6_geo[i].city);
                snprintf(out->isp,     sizeof(out->isp),     "%.63s", k_v6_geo[i].org);
                snprintf(out->org,     sizeof(out->org),     "%.47s", k_v6_geo[i].org);
                snprintf(out->asn,     sizeof(out->asn),     "%.63s", k_v6_geo[i].asn);
                return 0;
            }
        }
    }
    return -1;
}

static void at_mmdb_load_once(void) {
    if (g_at_mmdb_tried) return;
    g_at_mmdb_tried = 1;
    const char *envp = getenv("ASHWIRE_GEOIP_MMDB");
    if (envp && envp[0]) {
        g_at_mmdb = atlas_mmdb_open(envp);
        if (g_at_mmdb) {
            fprintf(stderr, "[ATLAS] Offline MMDB loaded: %s\n", envp);
            return;
        }
    }

    char user_dbip[512] = "", user_city[512] = "", fhs_dbip[512] = "";
    ash_data_path("dbip-country-lite.mmdb", user_dbip, sizeof(user_dbip));
    ash_data_path("GeoLite2-City.mmdb", user_city, sizeof(user_city));
    ash_resolve_asset("dbip-country-lite.mmdb", fhs_dbip, sizeof(fhs_dbip));

    const char *cands[] = {
        user_dbip[0] ? user_dbip : NULL,
        user_city[0] ? user_city : NULL,
        fhs_dbip[0]  ? fhs_dbip  : NULL,
        "assets/dbip-country-lite.mmdb",
        "/usr/share/GeoIP/GeoLite2-City.mmdb",
        "/usr/share/GeoIP/GeoLite2-Country.mmdb",
        "/usr/local/share/GeoIP/GeoLite2-City.mmdb",
        "/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
        "/var/lib/GeoIP/GeoLite2-City.mmdb",
        "/var/lib/GeoIP/GeoLite2-Country.mmdb",
        "/usr/share/ettercap/GeoLite2-Country.mmdb"
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (!cands[i]) continue;
        g_at_mmdb = atlas_mmdb_open(cands[i]);
        if (g_at_mmdb) {
            fprintf(stderr, "[ATLAS] Offline MMDB loaded: %s\n", cands[i]);
            return;
        }
    }
}

static int at_fetch_geoip_offline(const char *ip, AtGeoEntry *out) {
    if (!out || !ip) return -1;
    char country[40] = "", city[40] = "", isp[64] = "", asn[64] = "";
    int mmdb_ok = 0;
    if (g_at_inited) platform_mutex_lock(&g_at_lock);
    if (g_at_mmdb) {
        mmdb_ok = (atlas_mmdb_lookup(g_at_mmdb, ip, country, sizeof(country),
                                     city, sizeof(city), isp, sizeof(isp),
                                     asn, sizeof(asn)) == 0);
    }
    if (g_at_inited) platform_mutex_unlock(&g_at_lock);
    if (mmdb_ok) {
        snprintf(out->country, sizeof(out->country), "%.39s", country);
        snprintf(out->city, sizeof(out->city), "%.39s", city);
        snprintf(out->isp, sizeof(out->isp), "%.63s", isp);
        snprintf(out->asn, sizeof(out->asn), "%.63s", asn);
        if (isp[0]) snprintf(out->org, sizeof(out->org), "%.47s", isp);
        /* Enrich org/ASN from built-in table if country-only DB-IP Lite was used */
        if (!out->org[0] || !out->asn[0]) {
            AtGeoEntry bi;
            memset(&bi, 0, sizeof(bi));
            if (at_fetch_geoip_builtin(ip, &bi) == 0) {
                if (!out->org[0]) snprintf(out->org, sizeof(out->org), "%.47s", bi.org);
                if (!out->asn[0]) snprintf(out->asn, sizeof(out->asn), "%.63s", bi.asn);
                if (!out->city[0]) snprintf(out->city, sizeof(out->city), "%.39s", bi.city);
            }
        }
        return 0;
    }
    return at_fetch_geoip_builtin(ip, out);
}

int atlas_geoip_mmdb_loaded(void) {
    if (g_at_inited) platform_mutex_lock(&g_at_lock);
    int ok = g_at_mmdb ? 1 : 0;
    if (g_at_inited) platform_mutex_unlock(&g_at_lock);
    return ok;
}

int atlas_geoip_lookup_offline(const char *ip, char *country, size_t csz,
                               char *org, size_t osz, char *asn, size_t asz) {
    if (!ip || !ip[0]) return -1;
    /* Check ATLAS in-memory GeoIP cache (includes online lookups and demo seeds) */
    if (g_at_inited) {
        platform_mutex_lock(&g_at_lock);
        for (int i = 0; i < g_at_geo_n; i++) {
            if (g_at_geo[i].state == 2 && strcmp(g_at_geo[i].ip, ip) == 0) {
                if (country && csz) snprintf(country, csz, "%s", g_at_geo[i].country);
                if (org && osz)     snprintf(org, osz, "%s", g_at_geo[i].org);
                if (asn && asz)     snprintf(asn, asz, "%s", g_at_geo[i].asn);
                platform_mutex_unlock(&g_at_lock);
                return 0;
            }
        }
        platform_mutex_unlock(&g_at_lock);
    }
    at_mmdb_load_once();
    AtGeoEntry e;
    memset(&e, 0, sizeof(e));
    if (at_fetch_geoip_offline(ip, &e) != 0) return -1;
    if (country && csz) snprintf(country, csz, "%s", e.country);
    if (org && osz)     snprintf(org, osz, "%s", e.org);
    if (asn && asz)     snprintf(asn, asz, "%s", e.asn);
    return 0;
}

#ifdef HAVE_OPENSSL
static int at_extract_location(const char *hdr, const char *hdr_end,
                               char *out, size_t osz) {
    const char *p = hdr;
    while (p < hdr_end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(hdr_end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(hdr_end - p);
        if (ll > 9 && strncasecmp(p, "Location:", 9) == 0) {
            const char *v = p + 9;
            const char *ve = p + ll;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == '\r' || ve[-1] == '\n' || ve[-1] == ' ')) ve--;
            size_t vl = (size_t)(ve - v);
            if (vl == 0 || vl >= osz) return -1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            return 0;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return -1;
}

typedef struct {
    int    state; /* 0=size line, 1=data, 2=trailing CRLF, 3=done, -1=err */
    size_t rem;
    char   line[32];
    int    llen;
    size_t written;
} AtChunkDec;

static int at_chunk_write(AtChunkDec *cd, const unsigned char *data, size_t len, FILE *fp) {
    size_t i = 0;
    while (i < len && cd->state >= 0 && cd->state != 3) {
        if (cd->state == 0) {
            unsigned char c = data[i++];
            if (c == '\n') {
                cd->line[cd->llen] = '\0';
                char *endp = NULL;
                unsigned long sz = strtoul(cd->line, &endp, 16);
                if (endp == cd->line) { cd->state = -1; return -1; }
                cd->llen = 0;
                if (sz == 0) { cd->state = 3; break; }
                cd->rem = (size_t)sz;
                cd->state = 1;
            } else if (c != '\r') {
                if (cd->llen + 1 < (int)sizeof(cd->line)) cd->line[cd->llen++] = (char)c;
            }
        } else if (cd->state == 1) {
            size_t take = (len - i < cd->rem) ? (len - i) : cd->rem;
            cd->written += fwrite(data + i, 1, take, fp);
            i += take;
            cd->rem -= take;
            if (cd->rem == 0) cd->state = 2;
        } else if (cd->state == 2) {
            unsigned char c = data[i++];
            if (c == '\n') cd->state = 0;
        }
    }
    return (cd->state < 0) ? -1 : 0;
}

static int at_hdr_is_chunked(const char *hdr, const char *hdr_end) {
    const char *p = hdr;
    while (p < hdr_end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(hdr_end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(hdr_end - p);
        if (ll > 18 && strncasecmp(p, "Transfer-Encoding:", 18) == 0) {
            char val[64];
            size_t vl = ll - 18 < sizeof(val) - 1 ? ll - 18 : sizeof(val) - 1;
            memcpy(val, p + 18, vl);
            val[vl] = '\0';
            if (at_ci_contains(val, "chunked")) return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int at_https_download_file_depth(const char *host, const char *path,
                                        const char *dest_path, int depth) {
    if (depth > 5 || !host || !host[0] || !path || path[0] != '/') return -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "443", &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { 12, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set1_host(ssl, host);
    if (SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK) {
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return -1;
    }

    char req[1024];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Ashwire/1.0\r\n"
        "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        path, host);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) || SSL_write(ssl, req, rlen) <= 0) {
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return -1;
    }

    FILE *fp = NULL;
    char hdr[4096];
    char redir_loc[512] = "";
    int hlen = 0, body_started = 0, status_code = 0, is_chunked = 0;
    AtChunkDec cdec;
    memset(&cdec, 0, sizeof(cdec));
    size_t total_written = 0;
    unsigned char buf[16384];
    for (;;) {
        int n = SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) break;
        if (!body_started) {
            int take = (hlen + n < (int)sizeof(hdr) - 1) ? n : ((int)sizeof(hdr) - 1 - hlen);
            memcpy(hdr + hlen, buf, (size_t)take);
            hlen += take;
            hdr[hlen] = '\0';
            char *sep = strstr(hdr, "\r\n\r\n");
            if (sep) {
                if (strncmp(hdr, "HTTP/1.", 7) == 0 && hlen >= 12)
                    status_code = atoi(hdr + 9);
                if (status_code == 301 || status_code == 302 || status_code == 303 ||
                    status_code == 307 || status_code == 308) {
                    at_extract_location(hdr, sep, redir_loc, sizeof(redir_loc));
                    break;
                }
                if (status_code != 200) break;
                is_chunked = at_hdr_is_chunked(hdr, sep);
                fp = fopen(dest_path, "wb");
                if (!fp) break;
                body_started = 1;
                size_t hdr_bytes = (size_t)(sep - hdr) + 4;
                if ((size_t)hlen > hdr_bytes) {
                    size_t rem = (size_t)hlen - hdr_bytes;
                    if (is_chunked) at_chunk_write(&cdec, (const unsigned char *)(hdr + hdr_bytes), rem, fp);
                    else total_written += fwrite(hdr + hdr_bytes, 1, rem, fp);
                }
                if (n > take) {
                    if (is_chunked) at_chunk_write(&cdec, buf + take, (size_t)(n - take), fp);
                    else total_written += fwrite(buf + take, 1, (size_t)(n - take), fp);
                }
            }
        } else if (fp) {
            if (is_chunked) {
                if (at_chunk_write(&cdec, buf, (size_t)n, fp) != 0) break;
            } else {
                total_written += fwrite(buf, 1, (size_t)n, fp);
            }
        }
    }
    if (is_chunked) total_written = cdec.written;
    if (fp) fclose(fp);
    SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);

    if (redir_loc[0]) {
        if (strncasecmp(redir_loc, "https://", 8) == 0) {
            const char *hstart = redir_loc + 8;
            const char *slash = strchr(hstart, '/');
            char nhost[256], npath[512];
            size_t hl = slash ? (size_t)(slash - hstart) : strlen(hstart);
            if (hl == 0 || hl >= sizeof(nhost)) return -1;
            memcpy(nhost, hstart, hl);
            nhost[hl] = '\0';
            snprintf(npath, sizeof(npath), "%s", slash ? slash : "/");
            return at_https_download_file_depth(nhost, npath, dest_path, depth + 1);
        } else if (redir_loc[0] == '/') {
            return at_https_download_file_depth(host, redir_loc, dest_path, depth + 1);
        }
        return -1;
    }

    if (status_code != 200 || total_written < 1024 || (is_chunked && cdec.state != 3)) {
        unlink(dest_path);
        return -1;
    }
    return 0;
}

static int at_https_download_file(const char *host, const char *path, const char *dest_path) {
    return at_https_download_file_depth(host, path, dest_path, 0);
}
#endif

static int at_gunzip_file(const char *gz_path, const char *out_path) {
    void *dl = dlopen("libz.so.1", RTLD_LAZY);
    if (!dl) dl = dlopen("libz.so", RTLD_LAZY);
    if (!dl) return -1;
    typedef void *(*fn_gzopen_t)(const char *, const char *);
    typedef int (*fn_gzread_t)(void *, void *, unsigned);
    typedef int (*fn_gzclose_t)(void *);
    fn_gzopen_t  p_gzopen  = (fn_gzopen_t)dlsym(dl, "gzopen");
    fn_gzread_t  p_gzread  = (fn_gzread_t)dlsym(dl, "gzread");
    fn_gzclose_t p_gzclose = (fn_gzclose_t)dlsym(dl, "gzclose");
    if (!p_gzopen || !p_gzread || !p_gzclose) { dlclose(dl); return -1; }

    void *gz = p_gzopen(gz_path, "rb");
    if (!gz) { dlclose(dl); return -1; }
    FILE *out = fopen(out_path, "wb");
    if (!out) { p_gzclose(gz); dlclose(dl); return -1; }

    unsigned char buf[16384];
    int n;
    size_t total = 0;
    while ((n = p_gzread(gz, buf, sizeof(buf))) > 0) {
        total += fwrite(buf, 1, (size_t)n, out);
    }
    fclose(out);
    p_gzclose(gz);
    dlclose(dl);
    return (n == 0 && total > 4096) ? 0 : -1;
}

int atlas_download_dbip_lite(char *msg_out, size_t msg_sz) {
    if (msg_out && msg_sz) msg_out[0] = '\0';
#ifndef HAVE_OPENSSL
    if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "OpenSSL required for HTTPS download");
    return -1;
#else
    char dest_dir[384], gz_path[512], tmp_mmdb[512], final_mmdb[512];
    if (ash_data_dir(dest_dir, sizeof(dest_dir)) == 0) {
        ash_ensure_dir(dest_dir, 0700);
    } else {
        snprintf(dest_dir, sizeof(dest_dir), "/tmp");
    }
    snprintf(gz_path, sizeof(gz_path), "%s/dbip-country-lite.mmdb.gz", dest_dir);
    snprintf(tmp_mmdb, sizeof(tmp_mmdb), "%s/dbip-country-lite.mmdb.tmp", dest_dir);
    snprintf(final_mmdb, sizeof(final_mmdb), "%s/dbip-country-lite.mmdb", dest_dir);

    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    int yr = tmv.tm_year + 1900, mo = tmv.tm_mon + 1;
    int dl_ok = 0;
    for (int tries = 0; tries < 2 && !dl_ok; tries++) {
        char url_path[128];
        snprintf(url_path, sizeof(url_path), "/free/dbip-country-lite-%04d-%02d.mmdb.gz", yr, mo);
        if (at_https_download_file("download.db-ip.com", url_path, gz_path) == 0) {
            dl_ok = 1;
            break;
        }
        mo--;
        if (mo < 1) { mo = 12; yr--; }
    }
    if (!dl_ok) {
        if (msg_out && msg_sz)
            snprintf(msg_out, msg_sz, "DB-IP download failed (using built-in offline GeoIP)");
        return -1;
    }
    if (at_gunzip_file(gz_path, tmp_mmdb) != 0) {
        unlink(gz_path); unlink(tmp_mmdb);
        if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "Failed to decompress DB-IP MMDB");
        return -1;
    }
    unlink(gz_path);
    if (rename(tmp_mmdb, final_mmdb) != 0) {
        unlink(tmp_mmdb);
        if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "Failed to install MMDB");
        return -1;
    }
    AtlasMmdb *fresh = atlas_mmdb_open(final_mmdb);
    if (!fresh) {
        if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "Downloaded MMDB failed validation");
        return -1;
    }
    platform_mutex_lock(&g_at_lock);
    if (g_at_mmdb) atlas_mmdb_close(g_at_mmdb);
    g_at_mmdb = fresh;
    g_at_mmdb_tried = 1;
    platform_mutex_unlock(&g_at_lock);
    if (msg_out && msg_sz)
        snprintf(msg_out, msg_sz, "DB-IP Country Lite MMDB installed (%04d-%02d)", yr, mo);
    return 0;
#endif
}

static void *at_enrich_worker(void *arg) {
    (void)arg;
    while (!g_enrich_stop) {
        char geo_ip[MAX_IP_LEN] = "";
        char rdns_ip[MAX_IP_LEN] = "";

        platform_mutex_lock(&g_at_lock);
        if (g_geo_qt != g_geo_qh) {
            snprintf(geo_ip, sizeof(geo_ip), "%s", g_geo_q[g_geo_qt]);
            g_geo_qt = (g_geo_qt + 1) % AT_JOB_Q_CAP;
        } else if (g_rdns_qt != g_rdns_qh) {
            snprintf(rdns_ip, sizeof(rdns_ip), "%s", g_rdns_q[g_rdns_qt]);
            g_rdns_qt = (g_rdns_qt + 1) % AT_JOB_Q_CAP;
        }
        platform_mutex_unlock(&g_at_lock);

        if (geo_ip[0]) {
            AtGeoEntry res;
            memset(&res, 0, sizeof(res));
            snprintf(res.ip, sizeof(res.ip), "%s", geo_ip);
            /* Sprint 5: once cevrimdisi MMDB; yoksa/cozulmezse ve online aciksa
             * HTTPS ipwho.is yolu calisir (cleartext HTTP kaldirildi). */
            int rc = at_fetch_geoip_offline(geo_ip, &res);
            if (rc != 0 && g_at_geoip_online && !g_at_offline)
                rc = at_fetch_geoip_https(geo_ip, &res);
            res.state = (rc == 0) ? 2 : -1;

            platform_mutex_lock(&g_at_lock);
            for (int i = 0; i < g_at_geo_n; i++) {
                if (strcmp(g_at_geo[i].ip, geo_ip) == 0) {
                    g_at_geo[i] = res;
                    break;
                }
            }
            platform_mutex_unlock(&g_at_lock);
            continue;
        }

        if (rdns_ip[0]) {
            char host[128] = "";
            int ok = 0;
            struct sockaddr_in sa4;
            struct sockaddr_in6 sa6;
            memset(&sa4, 0, sizeof(sa4));
            memset(&sa6, 0, sizeof(sa6));
            if (inet_pton(AF_INET, rdns_ip, &sa4.sin_addr) == 1) {
                sa4.sin_family = AF_INET;
                if (getnameinfo((struct sockaddr *)&sa4, sizeof(sa4),
                                host, sizeof(host), NULL, 0, NI_NAMEREQD) == 0 &&
                    host[0] && strcmp(host, rdns_ip) != 0) {
                    ok = 1;
                }
            } else if (inet_pton(AF_INET6, rdns_ip, &sa6.sin6_addr) == 1) {
                sa6.sin6_family = AF_INET6;
                if (getnameinfo((struct sockaddr *)&sa6, sizeof(sa6),
                                host, sizeof(host), NULL, 0, NI_NAMEREQD) == 0 &&
                    host[0] && strcmp(host, rdns_ip) != 0) {
                    ok = 1;
                }
            }
            platform_mutex_lock(&g_at_lock);
            for (int i = 0; i < g_at_rdns_n; i++) {
                if (strcmp(g_at_rdns[i].ip, rdns_ip) == 0) {
                    if (ok) {
                        snprintf(g_at_rdns[i].ptr, sizeof(g_at_rdns[i].ptr), "%.95s", host);
                        g_at_rdns[i].state = 2;
                    } else {
                        g_at_rdns[i].state = -1;
                    }
                    break;
                }
            }
            platform_mutex_unlock(&g_at_lock);
            continue;
        }

        platform_sleep_ms(120);
    }
    return NULL;
}

/* ===== Trafik tablo yardimcilari ===== */
static AtHostTraffic *at_host_get_or_add(const char *ip, double now) {
    if (!ip || !ip[0]) return NULL;
    uint32_t h = slotidx_hash_str(ip);
    int i = slotidx_first(&g_at_host_ix, h);
    while (i >= 0 && strcmp(g_at_hosts[i].ip, ip) != 0) i = slotidx_next(&g_at_host_ix, i);
    if (i >= 0) {
        slotidx_touch(&g_at_host_ix, i);
        return &g_at_hosts[i];
    }
    AtHostTraffic *t = &g_at_hosts[slotidx_take(&g_at_host_ix, h)];
    memset(t, 0, sizeof(*t));
    snprintf(t->ip, sizeof(t->ip), "%s", ip);
    t->last_ts = now;
    return t;
}

static AtFlowEntry *at_flow_get_or_add(const char *ip1, const char *ip2, double now) {
    const char *a = ip1, *b = ip2;
    if (strcmp(a, b) > 0) { const char *t = a; a = b; b = t; }
    uint32_t h = slotidx_hash_bytes(slotidx_hash_str(a), b, strlen(b));
    int i = slotidx_first(&g_at_flow_ix, h);
    while (i >= 0 && (strcmp(g_at_flows[i].a, a) != 0 || strcmp(g_at_flows[i].b, b) != 0))
        i = slotidx_next(&g_at_flow_ix, i);
    if (i >= 0) {
        slotidx_touch(&g_at_flow_ix, i);
        return &g_at_flows[i];
    }
    AtFlowEntry *f = &g_at_flows[slotidx_take(&g_at_flow_ix, h)];
    memset(f, 0, sizeof(*f));
    snprintf(f->a, sizeof(f->a), "%s", a);
    snprintf(f->b, sizeof(f->b), "%s", b);
    f->last_ts = now;
    return f;
}

static AtExtEntry *at_ext_get_or_add_locked(const char *ip, const char *domain, double now) {
    /* IP bazli birlestirme: ayni dis IP icin tek kayit tut, domain geldikce zenginlestir */
    int oldest = 0;
    double oldest_ts = 1e30;
    for (int i = 0; i < g_at_ext_n; i++) {
        int ip_match  = (ip && ip[0] && g_at_exts[i].ip[0] && strcmp(g_at_exts[i].ip, ip) == 0);
        int dom_match = (domain && domain[0] && g_at_exts[i].domain[0] &&
                         strcmp(g_at_exts[i].domain, domain) == 0);
        if (ip_match || dom_match) {
            if (ip && ip[0] && !g_at_exts[i].ip[0])
                snprintf(g_at_exts[i].ip, sizeof(g_at_exts[i].ip), "%.45s", ip);
            if (domain && domain[0] && !at_is_local_dns_noise(domain))
                snprintf(g_at_exts[i].domain, sizeof(g_at_exts[i].domain), "%.95s", domain);
            return &g_at_exts[i];
        }
        if (g_at_exts[i].last_ts < oldest_ts) { oldest_ts = g_at_exts[i].last_ts; oldest = i; }
    }
    int slot = (g_at_ext_n < AT_EXT_CAP) ? g_at_ext_n++ : oldest;
    memset(&g_at_exts[slot], 0, sizeof(g_at_exts[slot]));
    if (ip && ip[0]) {
        snprintf(g_at_exts[slot].key, sizeof(g_at_exts[slot].key), "EXT:%.88s", ip);
        snprintf(g_at_exts[slot].ip, sizeof(g_at_exts[slot].ip), "%.45s", ip);
    } else if (domain && domain[0]) {
        snprintf(g_at_exts[slot].key, sizeof(g_at_exts[slot].key), "EXT:%.88s", domain);
    }
    if (domain && domain[0] && !at_is_local_dns_noise(domain))
        snprintf(g_at_exts[slot].domain, sizeof(g_at_exts[slot].domain), "%.95s", domain);
    g_at_exts[slot].last_ts = now;
    return &g_at_exts[slot];
}

static void at_ext_note_peer_port_locked(AtExtEntry *e, const char *lan_ip, int dport) {
    if (!e) return;
    if (lan_ip && lan_ip[0]) {
        int found = 0;
        for (int i = 0; i < e->lan_peer_n; i++)
            if (strcmp(e->lan_peers[i], lan_ip) == 0) { found = 1; break; }
        if (!found && e->lan_peer_n < ATLAS_EXT_PEERS)
            snprintf(e->lan_peers[e->lan_peer_n++], MAX_IP_LEN, "%.45s", lan_ip);
    }
    if (dport > 0 && dport < 65536) {
        int found = 0;
        for (int i = 0; i < e->dst_port_n; i++)
            if (e->dst_ports[i] == dport) { found = 1; break; }
        if (!found && e->dst_port_n < 4) e->dst_ports[e->dst_port_n++] = dport;
    }
}

static void at_queue_pulse_locked(const char *src_k, const char *dst_k,
                                  const char *proto, int pkt_len, int is_threat) {
    int next = (g_at_qpulse_head + 1) % AT_QPULSE_CAP;
    if (next == g_at_qpulse_tail) return;
    AtQueuedPulse *qp = &g_at_qpulses[g_at_qpulse_head];
    snprintf(qp->src_key, sizeof(qp->src_key), "%.95s", src_k ? src_k : "");
    snprintf(qp->dst_key, sizeof(qp->dst_key), "%.95s", dst_k ? dst_k : "");
    snprintf(qp->proto, sizeof(qp->proto), "%.15s", (proto && proto[0]) ? proto : "TCP");
    float s = (float)pkt_len / 1500.0f;
    if (s < 0.25f) s = 0.25f;
    if (s > 1.0f)  s = 1.0f;
    qp->size = s;
    qp->is_threat = is_threat;
    g_at_qpulse_head = next;
}

/* ===== Public API: yasam dongusu ===== */
void atlas_init(void) {
    if (g_at_inited) return;
    at_mmdb_load_once();
    if (slotidx_init(&g_at_host_ix, AT_HOST_CAP) != 0 || slotidx_init(&g_at_flow_ix, AT_FLOW_CAP) != 0 ||
        slotidx_init(&g_pos_ix, AT_POS_CAP) != 0) return;
    platform_mutex_init(&g_at_lock);
    g_at_inited = 1;
    double t0 = at_now_sec();
    g_at_last_host_rate_ts = t0;
    g_at_last_flow_rate_ts = t0;
    memset(g_live_pulses, 0, sizeof(g_live_pulses));
    memset(g_ext_slots, 0, sizeof(g_ext_slots));
    slotidx_clear(&g_pos_ix);
    g_enrich_stop = 0;
    if (platform_thread_create(&g_enrich_thr, at_enrich_worker, NULL) == 0) {
        g_enrich_started = 1;
    }
}

void atlas_cleanup(void) {
    if (!g_at_inited) return;
    g_enrich_stop = 1;
    if (g_enrich_started) {
        platform_thread_join(g_enrich_thr);
        g_enrich_started = 0;
    }
    platform_mutex_destroy(&g_at_lock);
    slotidx_free(&g_at_host_ix);
    slotidx_free(&g_at_flow_ix);
    slotidx_free(&g_pos_ix);
    if (g_at_mmdb) { atlas_mmdb_close(g_at_mmdb); g_at_mmdb = NULL; }
    g_at_mmdb_tried = 0;
    g_at_inited = 0;
}

void atlas_reset_traffic(void) {
    if (!g_at_inited) return;
    platform_mutex_lock(&g_at_lock);
    slotidx_clear(&g_at_host_ix);
    slotidx_clear(&g_at_flow_ix);
    g_at_ext_n = 0;
    g_at_qpulse_head = 0;
    g_at_qpulse_tail = 0;
    platform_mutex_unlock(&g_at_lock);
    memset(g_live_pulses, 0, sizeof(g_live_pulses));
    memset(g_ext_slots, 0, sizeof(g_ext_slots));
}

void atlas_note_dns_answer(const char *domain, const char *ipv4) {
    if (!g_at_inited || !domain || !domain[0] || !ipv4 || !ipv4[0]) return;
    if (at_is_local_dns_noise(domain)) return;
    double now = at_now_sec();
    platform_mutex_lock(&g_at_lock);
    at_dns_map_put_locked(ipv4, domain, now);
    /* Mevcut dis kayit varsa alan adini aninda guncelle */
    for (int i = 0; i < g_at_ext_n; i++) {
        if (strcmp(g_at_exts[i].ip, ipv4) == 0 && !g_at_exts[i].domain[0]) {
            snprintf(g_at_exts[i].domain, sizeof(g_at_exts[i].domain), "%.95s", domain);
        }
    }
    platform_mutex_unlock(&g_at_lock);
}

void atlas_set_offline_mode(int enable) {
    g_at_offline = enable ? 1 : 0;
}

/* Sprint 5 kancasi: 0 = yalniz cevrimdisi MMDB; 1 = mmdb yoksa/cozulmezse
 * mevcut ip-api.com yolu. Varsayilan 1'dir (geriye uyumlu). */
void atlas_set_geoip_online(int enable) {
    g_at_geoip_online = enable ? 1 : 0;
}

void atlas_request_geoip(const char *ip) {
    /* Built-in offline prefix GeoIP + MMDB always work offline with zero network calls */
    if (!g_at_inited || !ip || !ip[0]) return;
    if (at_is_private_ip(ip) || at_is_multicast_or_bcast(ip)) return;

    platform_mutex_lock(&g_at_lock);
    int slot = -1;
    for (int i = 0; i < g_at_geo_n; i++) {
        if (strcmp(g_at_geo[i].ip, ip) == 0) {
            if (g_at_geo[i].state == 1 || g_at_geo[i].state == 2) {
                platform_mutex_unlock(&g_at_lock);
                return;
            }
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        if (g_at_geo_n >= AT_GEO_CAP) {
            platform_mutex_unlock(&g_at_lock);
            return;
        }
        slot = g_at_geo_n++;
    }
    memset(&g_at_geo[slot], 0, sizeof(g_at_geo[slot]));
    snprintf(g_at_geo[slot].ip, sizeof(g_at_geo[slot].ip), "%.45s", ip);
    g_at_geo[slot].state = 1;

    int next = (g_geo_qh + 1) % AT_JOB_Q_CAP;
    if (next != g_geo_qt) {
        snprintf(g_geo_q[g_geo_qh], MAX_IP_LEN, "%.45s", ip);
        g_geo_qh = next;
    }
    platform_mutex_unlock(&g_at_lock);
}

/* ===== Canli paket kancasi ===== */
void atlas_ingest_packet(const PacketRecord *pkt) {
    if (!g_at_inited || !pkt) return;
    if (!pkt->src_ip[0] || !pkt->dst_ip[0]) return;
    if (strcmp(pkt->src_ip, pkt->dst_ip) == 0) return;

    int src_mc   = at_is_multicast_or_bcast(pkt->src_ip);
    int dst_mc   = at_is_multicast_or_bcast(pkt->dst_ip);
    if (src_mc || dst_mc) return;

    int src_priv = at_is_private_ip(pkt->src_ip);
    int dst_priv = at_is_private_ip(pkt->dst_ip);

    /* Map dual-stack IPv6 LAN addresses onto their canonical device IP so traffic merges cleanly */
    char src_key[MAX_IP_LEN], dst_key[MAX_IP_LEN];
    snprintf(src_key, sizeof(src_key), "%.45s", pkt->src_ip);
    snprintf(dst_key, sizeof(dst_key), "%.45s", pkt->dst_ip);
    if (src_priv && strchr(pkt->src_ip, ':')) {
        char mapped[46] = "";
        devaddr_device(pkt->src_ip, mapped);
        if (mapped[0]) snprintf(src_key, sizeof(src_key), "%.45s", mapped);
    }
    if (dst_priv && strchr(pkt->dst_ip, ':')) {
        char mapped[46] = "";
        devaddr_device(pkt->dst_ip, mapped);
        if (mapped[0]) snprintf(dst_key, sizeof(dst_key), "%.45s", mapped);
    }
    if (strcmp(src_key, dst_key) == 0) return;

    double now = at_now_sec();
    uint64_t plen = (pkt->length > 0) ? (uint64_t)pkt->length : 64;
    const char *proto = pkt->protocol[0] ? pkt->protocol : "TCP";
    int dport = pkt->dst_port[0] ? atoi(pkt->dst_port) : 0;
    int sport = pkt->src_port[0] ? atoi(pkt->src_port) : 0;

    platform_mutex_lock(&g_at_lock);

    if (src_priv) {
        AtHostTraffic *h = at_host_get_or_add(src_key, now);
        if (h) {
            h->tx_bytes += plen;
            h->tx_pkts++;
            h->win_tx_bytes += plen;
            h->win_pkts++;
            snprintf(h->dominant_proto, sizeof(h->dominant_proto), "%.15s", proto);
            h->last_ts = now;
        }
    }
    if (dst_priv) {
        AtHostTraffic *h = at_host_get_or_add(dst_key, now);
        if (h) {
            h->rx_bytes += plen;
            h->rx_pkts++;
            h->win_rx_bytes += plen;
            h->win_pkts++;
            snprintf(h->dominant_proto, sizeof(h->dominant_proto), "%.15s", proto);
            h->last_ts = now;
        }
    }

    if (src_priv && dst_priv) {
        AtFlowEntry *f = at_flow_get_or_add(src_key, dst_key, now);
        if (f) {
            f->bytes += plen;
            f->pkts++;
            f->win_bytes += plen;
            f->win_pkts++;
            snprintf(f->proto, sizeof(f->proto), "%.15s", proto);
            f->last_ts = now;
        }
        at_queue_pulse_locked(src_key, dst_key, proto, (int)plen, 0);
    } else if (src_priv && !dst_priv) {
        const char *dom = at_is_local_dns_noise(pkt->app_domain) ? "" : pkt->app_domain;
        if (dom[0]) at_dns_map_put_locked(dst_key, dom, now);
        else {
            const char *mapped = at_dns_map_get_locked(dst_key);
            if (mapped) dom = mapped;
        }
        AtExtEntry *e = at_ext_get_or_add_locked(dst_key, dom, now);
        if (e) {
            e->bytes += plen;
            e->pkts++;
            e->win_bytes += plen;
            e->win_pkts++;
            snprintf(e->proto, sizeof(e->proto), "%.15s", proto);
            at_ext_note_peer_port_locked(e, src_key, dport);
            e->last_ts = now;
            if (!e->domain[0]) at_queue_rdns_locked(dst_key);
            at_queue_pulse_locked(src_key, "WAN", proto, (int)plen, 0);
            at_queue_pulse_locked("WAN", e->key, proto, (int)plen, 0);
        }
    } else if (!src_priv && dst_priv) {
        const char *dom = at_is_local_dns_noise(pkt->app_domain) ? "" : pkt->app_domain;
        if (dom[0]) at_dns_map_put_locked(src_key, dom, now);
        else {
            const char *mapped = at_dns_map_get_locked(src_key);
            if (mapped) dom = mapped;
        }
        AtExtEntry *e = at_ext_get_or_add_locked(src_key, dom, now);
        if (e) {
            e->bytes += plen;
            e->pkts++;
            e->win_bytes += plen;
            e->win_pkts++;
            snprintf(e->proto, sizeof(e->proto), "%.15s", proto);
            at_ext_note_peer_port_locked(e, dst_key, sport);
            e->last_ts = now;
            if (!e->domain[0]) at_queue_rdns_locked(src_key);
            at_queue_pulse_locked("WAN", dst_key, proto, (int)plen, 0);
        }
    }

    platform_mutex_unlock(&g_at_lock);
}

/* ===== Pozisyon onbellegi & Graf yardimcilari ===== */
static AtPosCache *at_pos_find_or_add(const char *key, float init_x,
                                      float init_y, float init_z) {
    uint32_t h = slotidx_hash_str(key);
    int i = slotidx_first(&g_pos_ix, h);
    while (i >= 0 && strcmp(g_pos_cache[i].key, key) != 0) i = slotidx_next(&g_pos_ix, i);
    if (i >= 0) {
        slotidx_touch(&g_pos_ix, i);
        return &g_pos_cache[i];
    }
    if (!g_pos_ix.bucket) return NULL;
    AtPosCache *p = &g_pos_cache[slotidx_take(&g_pos_ix, h)];
    memset(p, 0, sizeof(*p));
    snprintf(p->key, sizeof(p->key), "%s", key);
    p->x = init_x; p->y = init_y; p->z = init_z;
    p->valid = 1;
    return p;
}

static int at_find_node(const AtlasGraph *g, const char *key) {
    for (int i = 0; i < g->node_count; i++)
        if (strcmp(g->nodes[i].key, key) == 0) return i;
    return -1;
}

static int at_find_edge(const AtlasGraph *g, int a, int b) {
    for (int i = 0; i < g->edge_count; i++) {
        if ((g->edges[i].src == a && g->edges[i].dst == b) ||
            (g->edges[i].src == b && g->edges[i].dst == a))
            return i;
    }
    return -1;
}

static int at_add_edge(AtlasGraph *g, int src, int dst, int is_struct) {
    if (src < 0 || dst < 0 || src == dst) return -1;
    int ex = at_find_edge(g, src, dst);
    if (ex >= 0) {
        if (is_struct) g->edges[ex].is_structural = 1;
        return ex;
    }
    if (g->edge_count >= ATLAS_MAX_EDGES) return -1;
    AtlasEdge *e = &g->edges[g->edge_count++];
    memset(e, 0, sizeof(*e));
    e->src = src;
    e->dst = dst;
    e->is_structural = is_struct;
    snprintf(e->dominant_proto, sizeof(e->dominant_proto), "TCP");
    return g->edge_count - 1;
}

static int at_sev_rank(const char *sev) {
    return (int)ash_sev_parse(sev);
}

static int at_ext_cmp_desc(const void *pa, const void *pb) {
    const AtExtEntry *a = (const AtExtEntry *)pa;
    const AtExtEntry *b = (const AtExtEntry *)pb;
    double sa = (double)a->bps * 2.0 + (double)a->bytes * 0.01 + a->last_ts;
    double sb = (double)b->bps * 2.0 + (double)b->bytes * 0.01 + b->last_ts;
    if (sb > sa) return 1;
    if (sb < sa) return -1;
    return 0;
}

/* ===== Which devices a map of a large network shows ===== */
typedef struct { int dev, first; int risk; uint64_t bytes; } AtPick;

static int at_pick_cmp(const void *pa, const void *pb) {
    const AtPick *a = pa, *b = pb;
    if (a->first != b->first) return b->first - a->first;
    if (a->risk != b->risk) return b->risk - a->risk;
    if (a->bytes != b->bytes) return a->bytes < b->bytes ? 1 : -1;
    return a->dev - b->dev;
}

static int at_pick_order(const void *pa, const void *pb) {
    return ((const AtPick *)pa)->dev - ((const AtPick *)pb)->dev;
}

/* This machine and the gateway, then the highest risk, then the most traffic. The
 * picked devices keep the order of the scan, so that they do not jump around. */
static int at_pick_devices(const ScanResults *scan, const DeviceRisk *risks, const AtHostTraffic *traffic,
                           int traffic_n, int room, AtPick *pick) {
    int n = 0;
    SlotIndex ix = {0};
    if (slotidx_init(&ix, MAX_DEVICES) != 0) return 0;
    for (int i = 0; i < scan->device_count && i < MAX_DEVICES; i++) {
        const Device *d = &scan->devices[i];
        uint32_t h = slotidx_hash_str(d->ip);
        int k = slotidx_first(&ix, h);
        while (k >= 0 && strcmp(scan->devices[pick[k].dev].ip, d->ip) != 0) k = slotidx_next(&ix, k);
        if (!d->ip[0] || k >= 0) continue;
        slotidx_take(&ix, h);
        pick[n++] = (AtPick){.dev = i, .first = d->is_gateway || d->is_local, .risk = risks ? risks[i].total : 0};
    }
    for (int t = 0; n > room && t < traffic_n; t++) {
        int k = slotidx_first(&ix, slotidx_hash_str(traffic[t].ip));
        while (k >= 0 && strcmp(scan->devices[pick[k].dev].ip, traffic[t].ip) != 0) k = slotidx_next(&ix, k);
        if (k >= 0) pick[k].bytes = traffic[t].tx_bytes + traffic[t].rx_bytes;
    }
    slotidx_free(&ix);
    if (n > room) {
        qsort(pick, (size_t)n, sizeof(*pick), at_pick_cmp);
        qsort(pick, (size_t)room, sizeof(*pick), at_pick_order);
    }
    return n;
}

static void at_update(const ScanResults *, const char[][MAX_IP_LEN], int, int, const char *, int,
                      AtlasLayoutMode, float, AtlasGraph *);

/* ===== Ana guncelleme & tum motorlarin fuzyonu ===== */
void atlas_update(const ScanResults *scan,
                  const char mon_ips[][MAX_IP_LEN], int mon_count,
                  int capture_all, const char *capture_ip,
                  int show_external, AtlasLayoutMode layout,
                  float dt, AtlasGraph *out) {
    pthread_mutex_lock(&g_at_map_lock);
    at_update(scan, mon_ips, mon_count, capture_all, capture_ip, show_external, layout, dt, out);
    pthread_mutex_unlock(&g_at_map_lock);
}

static void at_update(const ScanResults *scan,
                  const char mon_ips[][MAX_IP_LEN], int mon_count,
                  int capture_all, const char *capture_ip,
                  int show_external, AtlasLayoutMode layout,
                  float dt, AtlasGraph *out) {
    if (!out) return;
    if (!g_at_inited) atlas_init();
    if (dt < 0.001f) dt = 0.016f;
    if (dt > 0.12f)  dt = 0.12f;

    memset(out, 0, sizeof(*out));
    out->gw_idx = -1;
    out->local_idx = -1;
    out->wan_idx = -1;

    double now = at_now_sec();

    /* 1. Kilitli anlik goruntu: trafik, rDNS, GeoIP, nabizlar */
    static AtHostTraffic hsnap[AT_HOST_CAP];
    static AtFlowEntry   fsnap[AT_FLOW_CAP];
    static AtExtEntry    esnap[AT_EXT_CAP];
    static AtRdnsEntry   rsnap[AT_RDNS_CAP];
    static AtGeoEntry    gsnap[AT_GEO_CAP];
    static AtQueuedPulse qsnap[AT_QPULSE_CAP];
    int hn = 0, fn = 0, en = 0, rdn = 0, gn = 0, qn = 0;

    platform_mutex_lock(&g_at_lock);
    double hdt = now - g_at_last_host_rate_ts;
    if (hdt >= 0.8) {
        float inv = (float)(1.0 / hdt);
        for (int i = 0; i < g_at_host_ix.used; i++) {
            g_at_hosts[i].bps_out = g_at_hosts[i].bps_out * 0.45f +
                                    ((float)g_at_hosts[i].win_tx_bytes * inv) * 0.55f;
            g_at_hosts[i].bps_in  = g_at_hosts[i].bps_in * 0.45f +
                                    ((float)g_at_hosts[i].win_rx_bytes * inv) * 0.55f;
            g_at_hosts[i].pps     = g_at_hosts[i].pps * 0.45f +
                                    ((float)g_at_hosts[i].win_pkts * inv) * 0.55f;
            g_at_hosts[i].win_tx_bytes = 0;
            g_at_hosts[i].win_rx_bytes = 0;
            g_at_hosts[i].win_pkts = 0;
        }
        g_at_last_host_rate_ts = now;
    }
    double fdt = now - g_at_last_flow_rate_ts;
    if (fdt >= 0.8) {
        float inv = (float)(1.0 / fdt);
        for (int i = 0; i < g_at_flow_ix.used; i++) {
            g_at_flows[i].bps = g_at_flows[i].bps * 0.45f +
                                ((float)g_at_flows[i].win_bytes * inv) * 0.55f;
            g_at_flows[i].pps = g_at_flows[i].pps * 0.45f +
                                ((float)g_at_flows[i].win_pkts * inv) * 0.55f;
            g_at_flows[i].win_bytes = 0;
            g_at_flows[i].win_pkts = 0;
        }
        for (int i = 0; i < g_at_ext_n; i++) {
            g_at_exts[i].bps = g_at_exts[i].bps * 0.45f +
                               ((float)g_at_exts[i].win_bytes * inv) * 0.55f;
            g_at_exts[i].pps = g_at_exts[i].pps * 0.45f +
                               ((float)g_at_exts[i].win_pkts * inv) * 0.55f;
            g_at_exts[i].win_bytes = 0;
            g_at_exts[i].win_pkts = 0;
        }
        g_at_last_flow_rate_ts = now;
    }

    hn  = g_at_host_ix.used; if (hn  > 0) memcpy(hsnap, g_at_hosts, (size_t)hn  * sizeof(AtHostTraffic));
    fn  = g_at_flow_ix.used; if (fn  > 0) memcpy(fsnap, g_at_flows, (size_t)fn  * sizeof(AtFlowEntry));
    en  = g_at_ext_n;  if (en  > 0) memcpy(esnap, g_at_exts,  (size_t)en  * sizeof(AtExtEntry));
    rdn = g_at_rdns_n; if (rdn > 0) memcpy(rsnap, g_at_rdns,  (size_t)rdn * sizeof(AtRdnsEntry));
    gn  = g_at_geo_n;  if (gn  > 0) memcpy(gsnap, g_at_geo,   (size_t)gn  * sizeof(AtGeoEntry));
    while (g_at_qpulse_tail != g_at_qpulse_head && qn < AT_QPULSE_CAP) {
        qsnap[qn++] = g_at_qpulses[g_at_qpulse_tail];
        g_at_qpulse_tail = (g_at_qpulse_tail + 1) % AT_QPULSE_CAP;
    }
    platform_mutex_unlock(&g_at_lock);

    /* 2. Diger motorlardan periyodik hafif anlik goruntuler (0.45 sn) */
    static IdsHostThreatSnapshot ids_hosts;
    static IdsGuiAlert           ids_alerts[IDS_MAX_GUI_ALERTS];
    static PortScanTargetSummary ps_sums[PS_MAX_TARGETS];
    static ArbiterObs            arb_obs[ARB_OBS_MAX];
    static ArbiterRateLimitRule  rl_rules[ARB_RL_MAX];
    static ArbiterRule           arb_rules[ARB_MAX_RULES];
    static AegisEvent            ag_events[AEGIS_MAX_EVENTS];
    static double                last_aux_ts = -10.0;
    static int                   ids_alert_n = 0, ps_n = 0, obs_n = 0, rl_n = 0, rule_n = 0, ag_ev_n = 0;

    if (now - last_aux_ts >= 0.45) {
        ids_get_host_threat_snapshot(&ids_hosts);
        ids_alert_n = ids_get_alerts_snapshot(ids_alerts, IDS_MAX_GUI_ALERTS);
        ps_n = portscan_get_all_results(ps_sums, PS_MAX_TARGETS);
        obs_n = arbiter_observations(arb_obs, ARB_OBS_MAX);
        rl_n = arbiter_ratelimit_list(rl_rules, ARB_RL_MAX, NULL);
        int rc = arbiter_rule_count();
        if (rc > ARB_MAX_RULES) rc = ARB_MAX_RULES;
        rule_n = 0;
        for (int i = 0; i < rc; i++) {
            if (arbiter_get_rule(i, &arb_rules[rule_n]) == 0) rule_n++;
        }
        ag_ev_n = aegis_get_events(ag_events, AEGIS_MAX_EVENTS);

        /* Arbiter gozlemlerinden IP <-> Domain tablosunu besle */
        for (int o = 0; o < obs_n; o++) {
            if (!arb_obs[o].domain[0] || at_is_local_dns_noise(arb_obs[o].domain)) continue;
            ArbiterObsEvent ev1[1];
            int ret = 0, th = 0;
            if (arbiter_obs_events(arb_obs[o].ip, arb_obs[o].domain, ev1, 1, &ret, &th) &&
                ret > 0 && ev1[0].resolved_ip[0] &&
                !at_is_private_ip(ev1[0].resolved_ip)) {
                atlas_note_dns_answer(arb_obs[o].domain, ev1[0].resolved_ip);
            }
        }
        last_aux_ts = now;
    }

    int spoof_running = arp_spoof_is_running();
    out->mitm_active = spoof_running;
    time_t wall = time(NULL);

    for (int r = 0; r < rule_n; r++) out->arb_total_hits += arb_rules[r].hits;

    /* 3. WAN / INTERNET sanal dugumu (her zaman index 0) */
    {
        AtlasNode *wan = &out->nodes[out->node_count];
        out->wan_idx = out->node_count++;
        snprintf(wan->key, sizeof(wan->key), "WAN");
        snprintf(wan->ip, sizeof(wan->ip), "0.0.0.0/0");
        snprintf(wan->label, sizeof(wan->label), "INTERNET / WAN");
        snprintf(wan->device_type, sizeof(wan->device_type), "External / Uplink");
        wan->kind = ATLAS_NODE_WAN;
        wan->radius = 1.05f;
        snprintf(wan->dominant_proto, sizeof(wan->dominant_proto), "TLS");
    }

    /* 4. LAN cihaz dugumleri (arp_scanner'dan) */
    int dev_count = scan ? scan->device_count : 0;
    DeviceRisk *risks = dev_count > 0 ? calloc((size_t)dev_count, sizeof(*risks)) : NULL;
    if (risks) device_risk_table(scan, risks);
    static AtPick pick[MAX_DEVICES];
    const int room = ATLAS_MAX_NODES - ATLAS_MAX_EXT - 2;      /* the WAN, and a gateway the scan did not find */
    out->lan_total = dev_count > 0 ? at_pick_devices(scan, risks, hsnap, hn, room, pick) : 0;
    for (int p = 0; p < out->lan_total && p < room; p++) {
        const int i = pick[p].dev;
        const Device *d = &scan->devices[i];

        AtlasNode *nd = &out->nodes[out->node_count];
        int ni = out->node_count++;
        out->lan_count++;

        snprintf(nd->key, sizeof(nd->key), "%s", d->ip);
        snprintf(nd->ip, sizeof(nd->ip), "%s", d->ip);
        snprintf(nd->mac, sizeof(nd->mac), "%s", d->mac);
        snprintf(nd->vendor, sizeof(nd->vendor), "%s", d->vendor);
        snprintf(nd->hostname, sizeof(nd->hostname), "%s", d->hostname);
        snprintf(nd->device_type, sizeof(nd->device_type), "%s",
                 d->type[0] ? d->type : "Network Device");
        nd->discovered_at = d->discovered_at;
        nd->last_seen     = d->last_seen;
        nd->is_gateway    = d->is_gateway;
        nd->is_local      = d->is_local;

        /* SONAR fuzyonu (kind tespiti icin once oku) */
        for (int p = 0; p < ps_n; p++) {
            if (strcmp(ps_sums[p].target_ip, d->ip) == 0) {
                nd->open_ports     = ps_sums[p].open_count;
                nd->vuln_count     = ps_sums[p].total_vulns_found;
                nd->crit_vulns     = ps_sums[p].crit_vuln_count;
                nd->max_cvss       = ps_sums[p].max_cvss;
                nd->sonar_scanning = ps_sums[p].is_scanning;
                if (ps_sums[p].open_count > 0) {
                    PortScanResults full;
                    memset(&full, 0, sizeof(full));
                    if (portscan_get_results(d->ip, &full)) {
                        if (full.os_guess[0])
                            snprintf(nd->os_guess, sizeof(nd->os_guess), "%.47s", full.os_guess);
                        for (int k = 0; k < full.ports_count && nd->open_port_list_n < ATLAS_TOP_PORTS; k++) {
                            if (full.ports[k].status == PORT_OPEN) {
                                const char *snm = full.ports[k].service[0]
                                                      ? full.ports[k].service
                                                      : portscan_service_name(full.ports[k].port);
                                snprintf(nd->open_port_list[nd->open_port_list_n++], 24,
                                         "%d/%.15s", full.ports[k].port, snm ? snm : "tcp");
                            }
                        }
                        portscan_free_results(&full);
                    }
                }
                break;
            }
        }

        nd->kind = at_classify_kind(d, nd->open_ports);
        if (d->is_gateway) {
            out->gw_idx = ni;
            nd->radius = 1.05f;
        } else if (d->is_local) {
            out->local_idx = ni;
            nd->radius = 0.92f;
        } else {
            nd->radius = 0.78f;
        }

        if (d->hostname[0] && strcmp(d->hostname, d->ip) != 0 &&
            strcmp(d->hostname, "Bilinmiyor") != 0) {
            snprintf(nd->label, sizeof(nd->label), "%.24s", d->hostname);
        } else {
            snprintf(nd->label, sizeof(nd->label), "%s", d->ip);
        }

        for (int m = 0; m < mon_count; m++) {
            if (strcmp(mon_ips[m], d->ip) == 0) { nd->is_monitored = 1; break; }
        }
        if (!d->is_gateway && !d->is_local) {
            if (!demo_is_active()) {
                nd->is_mitm_target = (nd->is_monitored && scope_redirect_active(d->ip)) ? 1 : 0;
            } else if (spoof_running) {
                if (capture_all && nd->is_monitored) nd->is_mitm_target = 1;
                else if (capture_ip && capture_ip[0] && strcmp(capture_ip, d->ip) == 0)
                    nd->is_mitm_target = 1;
            }
        }
        nd->is_blocked = arp_block_is_blocked(d->ip);
        if (nd->is_blocked) out->blocked_nodes++;

        /* Trafik fuzyonu */
        for (int h = 0; h < hn; h++) {
            if (strcmp(hsnap[h].ip, d->ip) == 0) {
                nd->tx_bytes = hsnap[h].tx_bytes;
                nd->rx_bytes = hsnap[h].rx_bytes;
                nd->tx_pkts  = hsnap[h].tx_pkts;
                nd->rx_pkts  = hsnap[h].rx_pkts;
                nd->bps_out  = hsnap[h].bps_out;
                nd->bps_in   = hsnap[h].bps_in;
                nd->pps      = hsnap[h].pps;
                snprintf(nd->dominant_proto, sizeof(nd->dominant_proto), "%s",
                         hsnap[h].dominant_proto);
                nd->last_pkt_ts = hsnap[h].last_ts;
                break;
            }
        }

        /* WARDEN fuzyonu (skorlar + benzersiz son alarm imzalari) */
        for (int ih = 0; ih < ids_hosts.count; ih++) {
            if (strcmp(ids_hosts.hosts[ih].ip, d->ip) == 0) {
                nd->attack_score = ids_hosts.hosts[ih].attack_score;
                nd->victim_score = ids_hosts.hosts[ih].victim_score;
                nd->ids_flags    = ids_hosts.hosts[ih].flags;
                snprintf(nd->ids_status, sizeof(nd->ids_status), "%s",
                         ids_hosts.hosts[ih].status);
                break;
            }
        }
        for (int ia = 0; ia < ids_alert_n; ia++) {
            if (ids_alerts[ia].status == IDS_ALERT_STATUS_FALSEPOS) continue;
            if (strcmp(ids_alerts[ia].src_ip, d->ip) == 0 ||
                strcmp(ids_alerts[ia].dst_ip, d->ip) == 0) {
                nd->alert_count++;
                int sr = at_sev_rank(ids_alerts[ia].severity);
                if (sr > nd->max_sev) nd->max_sev = sr;
                if (nd->top_alert_count < ATLAS_TOP_ALERTS && ids_alerts[ia].sig_name[0]) {
                    char albl[56];
                    snprintf(albl, sizeof(albl), "%.38s (%.10s)",
                             ids_alerts[ia].sig_name, ids_alerts[ia].severity);
                    int dup = 0;
                    for (int k = 0; k < nd->top_alert_count; k++)
                        if (strcmp(nd->top_alerts[k], albl) == 0) { dup = 1; break; }
                    if (!dup) snprintf(nd->top_alerts[nd->top_alert_count++], 56, "%s", albl);
                }
            }
        }

        /* ARBITER kurallar + rate limit + gozlemler */
        for (int r = 0; r < rule_n; r++) {
            if (!arb_rules[r].enabled) continue;
            if (strcmp(arb_rules[r].ip, d->ip) == 0 || strcmp(arb_rules[r].ip, "*") == 0) {
                nd->arb_rule_count++;
                nd->arb_hits += arb_rules[r].hits;
            }
        }
        for (int r = 0; r < rl_n; r++) {
            if (rl_rules[r].enabled && rl_rules[r].applied &&
                strcmp(rl_rules[r].target_ip, d->ip) == 0) {
                nd->is_rate_limited = 1;
                nd->rl_down_kbps = rl_rules[r].down_eff_kbps > 0
                                       ? rl_rules[r].down_eff_kbps : rl_rules[r].down_kbps;
                nd->rl_up_kbps   = rl_rules[r].up_eff_kbps > 0
                                       ? rl_rules[r].up_eff_kbps : rl_rules[r].up_kbps;
                break;
            }
        }
        for (int o = 0; o < obs_n && nd->top_domain_count < ATLAS_TOP_DOMAINS; o++) {
            if (strcmp(arb_obs[o].ip, d->ip) == 0 && arb_obs[o].domain[0] &&
                !at_is_local_dns_noise(arb_obs[o].domain)) {
                snprintf(nd->top_domains[nd->top_domain_count++], 64, "%.63s",
                         arb_obs[o].domain);
            }
        }

        /* AEGIS SOAR fuzyonu */
        nd->aegis_protected = aegis_is_protected(d->ip, d->mac,
                                                 scan ? scan->gateway_ip : "",
                                                 scan ? scan->local_ip : "");
        for (int ae = 0; ae < ag_ev_n; ae++) {
            if (strcmp(ag_events[ae].target_ip, d->ip) != 0) continue;
            if (ag_events[ae].status == AEGIS_EV_ACTIVE) {
                nd->aegis_active_count++;
                if (ag_events[ae].expires_ts > wall) {
                    int rem = (int)(ag_events[ae].expires_ts - wall);
                    if (nd->aegis_ttl_rem_sec == 0 || rem < nd->aegis_ttl_rem_sec)
                        nd->aegis_ttl_rem_sec = rem;
                }
            } else if (ag_events[ae].status == AEGIS_EV_PENDING) {
                nd->aegis_pending_count++;
            }
        }

        if (risks) {
            nd->risk_score = risks[i].total;
            snprintf(nd->risk_label, sizeof(nd->risk_label), "%s", dossier_risk_label(risks[i].grade));
        }

        if (nd->max_sev >= 3 || nd->attack_score >= 45 || nd->crit_vulns > 0)
            out->threat_nodes++;
    }
    free(risks);
    for (int h = 0; h < hn; h++) {
        out->total_bps += hsnap[h].bps_in + hsnap[h].bps_out;
        out->total_pps += hsnap[h].pps;
    }

    if (out->gw_idx < 0 && scan && scan->gateway_ip[0] &&
        out->node_count < ATLAS_MAX_NODES - ATLAS_MAX_EXT) {
        AtlasNode *gw = &out->nodes[out->node_count];
        out->gw_idx = out->node_count++;
        out->lan_count++;
        out->lan_total++;
        snprintf(gw->key, sizeof(gw->key), "%s", scan->gateway_ip);
        snprintf(gw->ip, sizeof(gw->ip), "%s", scan->gateway_ip);
        snprintf(gw->mac, sizeof(gw->mac), "%s", scan->gateway_mac);
        snprintf(gw->label, sizeof(gw->label), "GATEWAY");
        snprintf(gw->device_type, sizeof(gw->device_type), "Router / Gateway");
        gw->is_gateway = 1;
        gw->aegis_protected = 1;
        gw->kind = ATLAS_NODE_GATEWAY;
        gw->radius = 1.05f;
        snprintf(gw->risk_label, sizeof(gw->risk_label), "NOT MEASURED");
    }

    /* 5. Dis hedefler (siphon + arbiter birlestirilmis, sabit 3D yuva sabitlemeli) */
    int ext_node_slot[ATLAS_MAX_NODES];
    for (int i = 0; i < ATLAS_MAX_NODES; i++) ext_node_slot[i] = -1;

    if (show_external) {
        for (int o = 0; o < obs_n && en < AT_EXT_CAP; o++) {
            if (!arb_obs[o].domain[0] || at_is_local_dns_noise(arb_obs[o].domain))
                continue;
            int found = 0;
            for (int e = 0; e < en; e++) {
                if (esnap[e].domain[0] && strcmp(esnap[e].domain, arb_obs[o].domain) == 0) {
                    if (arb_obs[o].blocked) esnap[e].blocked = 1;
                    at_ext_note_peer_port_locked(&esnap[e], arb_obs[o].ip, 0);
                    found = 1;
                    break;
                }
            }
            if (!found) {
                memset(&esnap[en], 0, sizeof(esnap[en]));
                snprintf(esnap[en].key, sizeof(esnap[en].key), "EXT:%.88s", arb_obs[o].domain);
                snprintf(esnap[en].domain, sizeof(esnap[en].domain), "%.95s", arb_obs[o].domain);
                at_ext_note_peer_port_locked(&esnap[en], arb_obs[o].ip, 0);
                esnap[en].pkts = arb_obs[o].count;
                esnap[en].bytes = arb_obs[o].count * 512;
                esnap[en].blocked = arb_obs[o].blocked;
                esnap[en].last_ts = arb_obs[o].last_seen;
                snprintf(esnap[en].proto, sizeof(esnap[en].proto),
                         arb_obs[o].kind == DOMAIN_KIND_DNS ? "DNS" :
                         (arb_obs[o].kind == DOMAIN_KIND_HTTP ? "HTTP" :
                          (arb_obs[o].kind == DOMAIN_KIND_QUIC ? "QUIC" : "TLS")));
                en++;
            }
        }
        if (en > 1) qsort(esnap, (size_t)en, sizeof(AtExtEntry), at_ext_cmp_desc);

        /* Sabit yuva sabitleme: mevcut dis hedefler 3D halkada yer degistirmez */
        int slot_esnap[ATLAS_MAX_EXT];
        int used_e[AT_EXT_CAP];
        for (int s = 0; s < ATLAS_MAX_EXT; s++) slot_esnap[s] = -1;
        memset(used_e, 0, sizeof(used_e));

        /* Gecis 1: Dolu yuvalari koru (key, IP veya domain eslesmesiyle) */
        for (int s = 0; s < ATLAS_MAX_EXT; s++) {
            if (!g_ext_slots[s].occupied) continue;
            int match = -1;
            for (int e = 0; e < en; e++) {
                if (used_e[e]) continue;
                int k_eq = (strcmp(g_ext_slots[s].key, esnap[e].key) == 0);
                int i_eq = (g_ext_slots[s].ip[0] && esnap[e].ip[0] &&
                            strcmp(g_ext_slots[s].ip, esnap[e].ip) == 0);
                int d_eq = (g_ext_slots[s].domain[0] && esnap[e].domain[0] &&
                            strcmp(g_ext_slots[s].domain, esnap[e].domain) == 0);
                if (k_eq || i_eq || d_eq) {
                    match = e;
                    break;
                }
            }
            if (match >= 0) {
                slot_esnap[s] = match;
                used_e[match] = 1;
                snprintf(g_ext_slots[s].key, sizeof(g_ext_slots[s].key), "%.127s", esnap[match].key);
                if (esnap[match].ip[0])
                    snprintf(g_ext_slots[s].ip, sizeof(g_ext_slots[s].ip), "%.45s", esnap[match].ip);
                if (esnap[match].domain[0])
                    snprintf(g_ext_slots[s].domain, sizeof(g_ext_slots[s].domain), "%.95s", esnap[match].domain);
                if (esnap[match].bytes > g_ext_slots[s].last_bytes || esnap[match].bps > 1.0f) {
                    g_ext_slots[s].last_bytes = esnap[match].bytes;
                    g_ext_slots[s].seen_mono  = now;
                }
            } else {
                g_ext_slots[s].occupied = 0;
            }
        }

        /* Gecis 2: Bos yuvalari dengeli dagilim sirasiyla yeni hedeflerle doldur */
        for (int e = 0; e < en; e++) {
            if (used_e[e]) continue;
            int free_s = -1;
            for (int k = 0; k < ATLAS_MAX_EXT; k++) {
                int s = AT_EXT_SLOT_ORDER[k];
                if (!g_ext_slots[s].occupied) { free_s = s; break; }
            }
            if (free_s < 0) break;
            g_ext_slots[free_s].occupied   = 1;
            snprintf(g_ext_slots[free_s].key, sizeof(g_ext_slots[free_s].key), "%.127s", esnap[e].key);
            snprintf(g_ext_slots[free_s].ip, sizeof(g_ext_slots[free_s].ip), "%.45s", esnap[e].ip);
            snprintf(g_ext_slots[free_s].domain, sizeof(g_ext_slots[free_s].domain), "%.95s", esnap[e].domain);
            g_ext_slots[free_s].last_bytes = esnap[e].bytes;
            g_ext_slots[free_s].seen_mono  = now;
            slot_esnap[free_s] = e;
            used_e[e] = 1;
        }

        /* Gecis 3: Tum yuvalar doluysa yalnizca >45 sn sessiz kalan yuvayi degistir */
        for (int e = 0; e < en; e++) {
            if (used_e[e]) continue;
            if (esnap[e].bps < 1.0f && (now - esnap[e].last_ts > 15.0)) continue;
            int stale_s = -1;
            double oldest_mono = now - 45.0;
            for (int s = 0; s < ATLAS_MAX_EXT; s++) {
                if (g_ext_slots[s].occupied && g_ext_slots[s].seen_mono < oldest_mono) {
                    oldest_mono = g_ext_slots[s].seen_mono;
                    stale_s = s;
                }
            }
            if (stale_s < 0) break;
            g_ext_slots[stale_s].occupied   = 1;
            snprintf(g_ext_slots[stale_s].key, sizeof(g_ext_slots[stale_s].key), "%.127s", esnap[e].key);
            snprintf(g_ext_slots[stale_s].ip, sizeof(g_ext_slots[stale_s].ip), "%.45s", esnap[e].ip);
            snprintf(g_ext_slots[stale_s].domain, sizeof(g_ext_slots[stale_s].domain), "%.95s", esnap[e].domain);
            g_ext_slots[stale_s].last_bytes = esnap[e].bytes;
            g_ext_slots[stale_s].seen_mono  = now;
            slot_esnap[stale_s] = e;
            used_e[e] = 1;
        }

        for (int s = 0; s < ATLAS_MAX_EXT && out->node_count < ATLAS_MAX_NODES; s++) {
            int i = slot_esnap[s];
            if (i < 0) continue;
            AtlasNode *nd = &out->nodes[out->node_count];
            int ni = out->node_count++;
            ext_node_slot[ni] = s;
            out->ext_count++;

            snprintf(nd->key, sizeof(nd->key), "%.127s", esnap[i].key);
            snprintf(nd->ip, sizeof(nd->ip), "%.45s",
                     esnap[i].ip[0] ? esnap[i].ip : esnap[i].domain);
            snprintf(nd->resolved_domain, sizeof(nd->resolved_domain), "%.95s", esnap[i].domain);
            snprintf(nd->dominant_proto, sizeof(nd->dominant_proto), "%.15s",
                     esnap[i].proto[0] ? esnap[i].proto : "TLS");

            /* rDNS (PTR) sonucunu esle */
            if (esnap[i].ip[0]) {
                for (int r = 0; r < rdn; r++) {
                    if (strcmp(rsnap[r].ip, esnap[i].ip) == 0 && rsnap[r].state == 2) {
                        snprintf(nd->ptr_host, sizeof(nd->ptr_host), "%.95s", rsnap[r].ptr);
                        break;
                    }
                }
                /* GeoIP / ASN sonucunu esle */
                for (int g = 0; g < gn; g++) {
                    if (strcmp(gsnap[g].ip, esnap[i].ip) == 0) {
                        nd->geo_state = gsnap[g].state;
                        snprintf(nd->geo_country, sizeof(nd->geo_country), "%.39s", gsnap[g].country);
                        snprintf(nd->geo_city, sizeof(nd->geo_city), "%.39s", gsnap[g].city);
                        snprintf(nd->geo_isp, sizeof(nd->geo_isp), "%.63s", gsnap[g].isp);
                        snprintf(nd->geo_asn, sizeof(nd->geo_asn), "%.63s", gsnap[g].asn);
                        if (gsnap[g].org[0])
                            snprintf(nd->org_name, sizeof(nd->org_name), "%.47s", gsnap[g].org);
                        break;
                    }
                }
            }

            /* Cevrimdisi organizasyon + servis siniflandirmasi */
            if (!nd->org_name[0]) {
                at_classify_ext_org(esnap[i].ip, nd->resolved_domain, nd->ptr_host,
                                    nd->org_name, sizeof(nd->org_name));
            }
            nd->dst_port_count = esnap[i].dst_port_n;
            for (int p = 0; p < esnap[i].dst_port_n && p < 4; p++)
                nd->dst_ports[p] = esnap[i].dst_ports[p];
            at_port_service_hint(nd->dst_port_count > 0 ? nd->dst_ports[0] : 0,
                                 nd->dominant_proto, nd->service_hint, sizeof(nd->service_hint));

            /* Baglanan LAN cihazlari */
            nd->ext_lan_peer_count = esnap[i].lan_peer_n;
            for (int lp = 0; lp < esnap[i].lan_peer_n && lp < ATLAS_EXT_PEERS; lp++)
                snprintf(nd->ext_lan_peers[lp], MAX_IP_LEN, "%.45s", esnap[i].lan_peers[lp]);

            /* 3D harita okunakli etiketi: domain > org+IP > PTR > ham IP */
            char ldom[96], lorg[48], lptr[96], lip[MAX_IP_LEN], lsvc[32];
            snprintf(ldom, sizeof(ldom), "%.95s", nd->resolved_domain);
            snprintf(lorg, sizeof(lorg), "%.47s", nd->org_name);
            snprintf(lptr, sizeof(lptr), "%.95s", nd->ptr_host);
            snprintf(lip,  sizeof(lip),  "%.45s", nd->ip);
            snprintf(lsvc, sizeof(lsvc), "%.31s", nd->service_hint);

            if (ldom[0]) {
                snprintf(nd->label, sizeof(nd->label), "%.32s", ldom);
            } else if (lorg[0] && esnap[i].ip[0]) {
                snprintf(nd->label, sizeof(nd->label), "%.18s · %.16s",
                         lorg, esnap[i].ip);
            } else if (lptr[0]) {
                snprintf(nd->label, sizeof(nd->label), "%.32s", lptr);
            } else {
                snprintf(nd->label, sizeof(nd->label), "%.32s", lip);
            }

            snprintf(nd->device_type, sizeof(nd->device_type), "%.34s%s%.24s",
                     lorg[0] ? lorg : "External Server",
                     lsvc[0] ? " · " : "", lsvc);

            nd->kind = ATLAS_NODE_EXTERNAL;
            nd->rx_bytes = esnap[i].bytes;
            nd->rx_pkts = esnap[i].pkts;
            nd->bps_in = esnap[i].bps;
            nd->pps = esnap[i].pps;
            nd->last_pkt_ts = esnap[i].last_ts;
            if (esnap[i].last_ts > 0.0) {
                double age = now - esnap[i].last_ts;
                if (age < 0.0) age = 0.0;
                nd->last_seen = time(NULL) - (time_t)age;
            }
            nd->is_blocked = esnap[i].blocked;
            if (!nd->is_blocked && ldom[0] && arbiter_match("*", ldom, NULL))
                nd->is_blocked = 1;
            if (!nd->is_blocked && lip[0] && arbiter_find_rule("*", lip) >= 0)
                nd->is_blocked = 1;
            if (nd->is_blocked) out->blocked_nodes++;
            nd->radius = 0.52f;

            /* WAN <-> Dis hedef bagi */
            int ei = at_add_edge(out, out->wan_idx, ni, 1);
            if (ei >= 0) {
                out->edges[ei].bytes_total = esnap[i].bytes;
                out->edges[ei].pkts_total  = esnap[i].pkts;
                out->edges[ei].bps         = esnap[i].bps;
                out->edges[ei].pps         = esnap[i].pps;
                out->edges[ei].is_blocked  = esnap[i].blocked;
                const char *ep = esnap[i].proto[0] ? esnap[i].proto : "TLS";
                snprintf(out->edges[ei].dominant_proto,
                         sizeof(out->edges[ei].dominant_proto), "%.15s", ep);
                float act = (esnap[i].bps > 1.0f) ? fminf(1.0f, log10f(esnap[i].bps + 10.0f) / 5.0f) : 0.2f;
                out->edges[ei].activity = act;
            }
        }
    }

    /* 6. Yapisal baglar: WAN <-> Gateway + LAN <-> Gateway (MITM hattinda Local uzerinden) */
    if (out->gw_idx >= 0 && out->wan_idx >= 0) {
        int ei = at_add_edge(out, out->gw_idx, out->wan_idx, 1);
        if (ei >= 0) {
            float ext_bps = 0.0f;
            uint64_t ext_bytes = 0, ext_pkts = 0;
            for (int e = 0; e < en; e++) {
                ext_bps += esnap[e].bps;
                ext_bytes += esnap[e].bytes;
                ext_pkts += esnap[e].pkts;
            }
            out->edges[ei].bps = ext_bps;
            out->edges[ei].bytes_total = ext_bytes;
            out->edges[ei].pkts_total = ext_pkts;
            out->edges[ei].activity = ext_bps > 10.0f
                                          ? fminf(1.0f, 0.25f + log10f(ext_bps + 10.0f) / 6.0f)
                                          : 0.22f;
            snprintf(out->edges[ei].dominant_proto, sizeof(out->edges[ei].dominant_proto), "TLS");
            out->nodes[out->wan_idx].bps_in = ext_bps;
            out->nodes[out->wan_idx].rx_bytes = ext_bytes;
            out->nodes[out->wan_idx].rx_pkts = ext_pkts;
        }
    }

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        if (nd->kind == ATLAS_NODE_WAN || nd->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx)
            continue;

        if (nd->is_mitm_target && out->local_idx >= 0 && i != out->local_idx) {
            int e1 = at_add_edge(out, i, out->local_idx, 1);
            if (e1 >= 0) {
                out->edges[e1].is_mitm = 1;
                out->edges[e1].bps = nd->bps_in + nd->bps_out;
                out->edges[e1].bytes_total = nd->tx_bytes + nd->rx_bytes;
                out->edges[e1].activity = 0.72f;
                if (nd->dominant_proto[0])
                    snprintf(out->edges[e1].dominant_proto, 16, "%s", nd->dominant_proto);
            }
            if (out->gw_idx >= 0) {
                int e2 = at_add_edge(out, out->local_idx, out->gw_idx, 1);
                if (e2 >= 0) {
                    out->edges[e2].is_mitm = 1;
                    out->edges[e2].activity = fmaxf(out->edges[e2].activity, 0.75f);
                }
            }
        } else if (out->gw_idx >= 0) {
            int ei = at_add_edge(out, i, out->gw_idx, 1);
            if (ei >= 0) {
                out->edges[ei].is_blocked = nd->is_blocked;
                float bps = nd->bps_in + nd->bps_out;
                out->edges[ei].bps = bps;
                out->edges[ei].bytes_total = nd->tx_bytes + nd->rx_bytes;
                out->edges[ei].pkts_total  = nd->tx_pkts + nd->rx_pkts;
                if (nd->dominant_proto[0])
                    snprintf(out->edges[ei].dominant_proto, 16, "%s", nd->dominant_proto);
                out->edges[ei].activity = (bps > 10.0f)
                                              ? fminf(1.0f, 0.22f + log10f(bps + 10.0f) / 6.0f)
                                              : 0.14f;
            }
        }
    }

    /* 7. Canli LAN <-> LAN yanal akislari */
    for (int f = 0; f < fn; f++) {
        if (now - fsnap[f].last_ts > 90.0) continue;
        int ia = at_find_node(out, fsnap[f].a);
        int ib = at_find_node(out, fsnap[f].b);
        if (ia < 0 || ib < 0 || ia == ib) continue;
        int ei = at_add_edge(out, ia, ib, 0);
        if (ei >= 0) {
            AtlasEdge *e = &out->edges[ei];
            e->bytes_total += fsnap[f].bytes;
            e->pkts_total  += fsnap[f].pkts;
            e->bps         += fsnap[f].bps;
            e->pps         += fsnap[f].pps;
            e->last_ts      = fsnap[f].last_ts;
            if (fsnap[f].proto[0])
                snprintf(e->dominant_proto, sizeof(e->dominant_proto), "%s", fsnap[f].proto);
            float fresh = (float)(1.0 - fmin(1.0, (now - fsnap[f].last_ts) / 25.0));
            float act = 0.25f + fresh * 0.55f +
                        (e->bps > 10.0f ? fminf(0.3f, log10f(e->bps + 10.0f) / 15.0f) : 0.0f);
            if (act > 1.0f) act = 1.0f;
            if (act > e->activity) e->activity = act;
            out->active_flows++;
        }
    }

    /* 8. WARDEN saldiri baglari */
    for (int a = 0; a < ids_alert_n; a++) {
        if (ids_alerts[a].status == IDS_ALERT_STATUS_FALSEPOS) continue;
        int sr = at_sev_rank(ids_alerts[a].severity);
        if (sr < 3) continue;
        int is = at_find_node(out, ids_alerts[a].src_ip);
        int id = at_find_node(out, ids_alerts[a].dst_ip);
        if (is >= 0 && id >= 0 && is != id) {
            int ei = at_add_edge(out, is, id, 0);
            if (ei >= 0) {
                out->edges[ei].is_attack = 1;
                out->edges[ei].activity = 1.0f;
                if (out->edges[ei].bytes_total == 0) {
                    const char *ap = "TCP";
                    const char *sn = ids_alerts[a].sig_name;
                    uint16_t dp = ids_alerts[a].dst_port;
                    if (at_ci_contains(sn, "ARP"))       ap = "ARP";
                    else if (at_ci_contains(sn, "ICMP")) ap = "ICMP";
                    else if (at_ci_contains(sn, "DNS") || dp == 53) ap = "DNS";
                    else if (at_ci_contains(sn, "QUIC")) ap = "QUIC";
                    else if (at_ci_contains(sn, "UDP"))  ap = "UDP";
                    else if (at_ci_contains(sn, "DHCP") || dp == 67 || dp == 68) ap = "DHCP";
                    else if (at_ci_contains(sn, "SMB") || dp == 445 || dp == 139) ap = "SMB";
                    else if (at_ci_contains(sn, "SSH") || dp == 22) ap = "SSH";
                    else if (at_ci_contains(sn, "TLS") || at_ci_contains(sn, "SSL") || dp == 443) ap = "TLS";
                    else if (at_ci_contains(sn, "HTTP") || dp == 80 || dp == 8080) ap = "HTTP";
                    snprintf(out->edges[ei].dominant_proto, 16, "%s", ap);
                }
            }
        }
    }

    for (int e = 0; e < out->edge_count; e++) {
        out->nodes[out->edges[e].src].peer_count++;
        out->nodes[out->edges[e].dst].peer_count++;
    }

    /* 9. 3D yerlesim hedeflerini hesapla */
    int lan_list[ATLAS_MAX_NODES], lan_n = 0;
    int ext_list[ATLAS_MAX_EXT], ext_n = 0;

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        if (nd->kind == ATLAS_NODE_WAN) {
            nd->tx = 0.0f;
            nd->ty = (layout == ATLAS_LAYOUT_TIERS) ? 6.2f : 5.6f;
            nd->tz = 0.0f;
        } else if (i == out->gw_idx) {
            nd->tx = 0.0f;
            nd->ty = (layout == ATLAS_LAYOUT_TIERS) ? 2.8f : 0.35f;
            nd->tz = 0.0f;
        } else if (nd->kind == ATLAS_NODE_EXTERNAL) {
            if (ext_n < ATLAS_MAX_EXT) ext_list[ext_n++] = i;
        } else {
            lan_list[lan_n++] = i;
        }
    }

    for (int k = 0; k < ext_n; k++) {
        int ni = ext_list[k];
        AtlasNode *nd = &out->nodes[ni];
        int slot = (ext_node_slot[ni] >= 0) ? ext_node_slot[ni] : k;
        float ang = (float)slot * (2.0f * (float)M_PI / (float)ATLAS_MAX_EXT) + 0.35f;
        float rad = 4.9f;
        float wy  = (layout == ATLAS_LAYOUT_TIERS) ? 6.6f : 6.1f;
        nd->tx = cosf(ang) * rad;
        nd->ty = wy + 0.45f * sinf(ang * 2.0f);
        nd->tz = sinf(ang) * rad;
    }

    if (layout == ATLAS_LAYOUT_ORBIT || layout == ATLAS_LAYOUT_FORCE) {
        int others[ATLAS_MAX_NODES], on = 0;
        for (int k = 0; k < lan_n; k++) {
            int ni = lan_list[k];
            if (ni == out->local_idx) {
                out->nodes[ni].tx = 0.0f;
                out->nodes[ni].ty = 0.0f;
                out->nodes[ni].tz = 4.6f;
            } else {
                others[on++] = ni;
            }
        }
        int inner_cap = (on <= 10) ? on : 10;
        for (int k = 0; k < on; k++) {
            AtlasNode *nd = &out->nodes[others[k]];
            int ring = (k < inner_cap) ? 0 : 1;
            int ring_cnt = (ring == 0) ? inner_cap : (on - inner_cap);
            int idx_in_ring = (ring == 0) ? k : (k - inner_cap);
            float base_r = (ring == 0) ? (ring_cnt <= 5 ? 5.8f : 7.0f) : 10.6f;
            float offset = (ring == 0) ? -(float)M_PI * 0.5f : -(float)M_PI * 0.5f + 0.28f;
            float ang = offset + ((float)idx_in_ring + 0.5f) *
                                     (2.0f * (float)M_PI / (float)(ring_cnt > 0 ? ring_cnt : 1));
            if (ring == 0 && out->local_idx >= 0) {
                float lx = cosf(ang) * base_r;
                float lz = sinf(ang) * base_r;
                if (fabsf(lx) < 1.6f && lz > 3.0f) base_r += 2.2f;
            }
            nd->tx = cosf(ang) * base_r;
            nd->ty = (nd->kind == ATLAS_NODE_SERVER) ? 0.25f : 0.0f;
            nd->tz = sinf(ang) * base_r;
        }
    } else {
        int buckets[4][ATLAS_MAX_NODES];
        int bcnt[4] = {0, 0, 0, 0};
        for (int k = 0; k < lan_n; k++) {
            int ni = lan_list[k];
            AtlasNode *nd = &out->nodes[ni];
            if (ni == out->local_idx) {
                nd->tx = 3.2f; nd->ty = 2.6f; nd->tz = 1.6f;
                continue;
            }
            int b = 3;
            if (nd->kind == ATLAS_NODE_SERVER)      b = 0;
            else if (nd->kind == ATLAS_NODE_PC)     b = 1;
            else if (nd->kind == ATLAS_NODE_MOBILE) b = 2;
            buckets[b][bcnt[b]++] = ni;
        }
        static const float row_z[4] = { -4.6f, -1.2f, 2.2f, 5.6f };
        for (int b = 0; b < 4; b++) {
            int n = bcnt[b];
            for (int j = 0; j < n; j++) {
                AtlasNode *nd = &out->nodes[buckets[b][j]];
                float spacing = 2.65f;
                float start_x = -0.5f * (float)(n - 1) * spacing;
                nd->tx = start_x + (float)j * spacing;
                nd->ty = (b == 0) ? 0.25f : 0.0f;
                nd->tz = row_z[b];
            }
        }
    }

    /* 10. Pozisyon onbellegi + yumusak yay / kuvvet fizigi */
    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        AtPosCache *pc = at_pos_find_or_add(nd->key, nd->tx, nd->ty, nd->tz);
        if (pc) {
            nd->x = pc->x; nd->y = pc->y; nd->z = pc->z;
            nd->vx = pc->vx; nd->vy = pc->vy; nd->vz = pc->vz;
        } else {
            nd->x = nd->tx; nd->y = nd->ty; nd->z = nd->tz;
        }
    }

    if (layout == ATLAS_LAYOUT_FORCE) {
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            if (a->kind == ATLAS_NODE_WAN || a->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx)
                continue;
            float fx = (a->tx - a->x) * 0.45f;
            float fz = (a->tz - a->z) * 0.45f;
            for (int j = 0; j < out->node_count; j++) {
                if (i == j) continue;
                AtlasNode *b = &out->nodes[j];
                if (b->kind == ATLAS_NODE_WAN || b->kind == ATLAS_NODE_EXTERNAL) continue;
                float dx = a->x - b->x, dz = a->z - b->z;
                float d2 = dx * dx + dz * dz + 0.25f;
                if (d2 < 36.0f) {
                    float f = 14.0f / d2;
                    float invd = 1.0f / sqrtf(d2);
                    fx += dx * invd * f;
                    fz += dz * invd * f;
                }
            }
            a->vx = (a->vx + fx * dt) * 0.82f;
            a->vz = (a->vz + fz * dt) * 0.82f;
            a->x += a->vx * dt;
            a->z += a->vz * dt;
            a->y += (a->ty - a->y) * fminf(1.0f, dt * 6.0f);
            float r2 = a->x * a->x + a->z * a->z;
            if (r2 > 14.0f * 14.0f) {
                float sc = 14.0f / sqrtf(r2);
                a->x *= sc; a->z *= sc;
            }
        }
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            if (a->kind == ATLAS_NODE_WAN || a->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx) {
                float k = fminf(1.0f, dt * 6.5f);
                a->x += (a->tx - a->x) * k;
                a->y += (a->ty - a->y) * k;
                a->z += (a->tz - a->z) * k;
            }
        }
    } else {
        float k = fminf(1.0f, dt * 6.5f);
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            a->x += (a->tx - a->x) * k;
            a->y += (a->ty - a->y) * k;
            a->z += (a->tz - a->z) * k;
            a->vx *= 0.7f; a->vy *= 0.7f; a->vz *= 0.7f;
        }
    }

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        AtPosCache *pc = at_pos_find_or_add(nd->key, nd->x, nd->y, nd->z);
        if (pc) {
            pc->x = nd->x; pc->y = nd->y; pc->z = nd->z;
            pc->vx = nd->vx; pc->vy = nd->vy; pc->vz = nd->vz;
        }
    }

    /* 11. Canli paket nabizlari */
    for (int i = 0; i < ATLAS_MAX_PULSES; i++) {
        if (!g_live_pulses[i].active) continue;
        g_live_pulses[i].t += g_live_pulses[i].speed * dt;
        if (g_live_pulses[i].t >= 1.0f ||
            g_live_pulses[i].src >= out->node_count ||
            g_live_pulses[i].dst >= out->node_count) {
            g_live_pulses[i].active = 0;
        }
    }

    for (int q = 0; q < qn; q++) {
        int s = at_find_node(out, qsnap[q].src_key);
        int d = at_find_node(out, qsnap[q].dst_key);
        if (s < 0 || d < 0 || s == d) continue;
        if (d == out->wan_idx && out->gw_idx >= 0 && s != out->gw_idx) {
            d = (out->nodes[s].is_mitm_target && out->local_idx >= 0) ? out->local_idx : out->gw_idx;
        } else if (s == out->wan_idx && out->gw_idx >= 0 && d != out->gw_idx) {
            s = out->gw_idx;
        }
        if (s == d) continue;

        for (int slot = 0; slot < ATLAS_MAX_PULSES; slot++) {
            if (!g_live_pulses[slot].active) {
                g_live_pulses[slot].src = s;
                g_live_pulses[slot].dst = d;
                snprintf(g_live_pulses[slot].proto, 16, "%s", qsnap[q].proto);
                g_live_pulses[slot].t = 0.0f;
                g_live_pulses[slot].speed = 0.85f + qsnap[q].size * 0.65f;
                g_live_pulses[slot].size = qsnap[q].size;
                g_live_pulses[slot].is_threat = qsnap[q].is_threat;
                g_live_pulses[slot].active = 1;
                break;
            }
        }
    }

    if (now - g_ambient_ts >= 0.45 && out->edge_count > 0) {
        g_ambient_ts = now;
        for (int e = 0; e < out->edge_count; e++) {
            if (!out->edges[e].is_attack && !out->edges[e].is_mitm) continue;
            for (int slot = 0; slot < ATLAS_MAX_PULSES; slot++) {
                if (!g_live_pulses[slot].active) {
                    g_live_pulses[slot].src = out->edges[e].src;
                    g_live_pulses[slot].dst = out->edges[e].dst;
                    snprintf(g_live_pulses[slot].proto, 16, "%.15s",
                             out->edges[e].dominant_proto[0] ? out->edges[e].dominant_proto
                             : (out->edges[e].is_attack ? "TCP" : "UDP"));
                    g_live_pulses[slot].t = 0.0f;
                    g_live_pulses[slot].speed = out->edges[e].is_attack ? 1.35f : 0.75f;
                    g_live_pulses[slot].size = out->edges[e].is_attack ? 0.9f : 0.55f;
                    g_live_pulses[slot].is_threat = out->edges[e].is_attack;
                    g_live_pulses[slot].active = 1;
                    break;
                }
            }
        }
    }

    out->pulse_count = 0;
    for (int i = 0; i < ATLAS_MAX_PULSES; i++) {
        if (g_live_pulses[i].active) out->pulses[out->pulse_count++] = g_live_pulses[i];
    }
}

int atlas_get_host_rates(AtlasHostRate *out, int max_count) {
    if (!g_at_inited || !out || max_count <= 0) return 0;
    double now = at_now_sec();
    platform_mutex_lock(&g_at_lock);
    double rdt = now - g_at_last_host_rate_ts;
    if (rdt >= 0.9) {
        float inv = (float)(1.0 / rdt);
        for (int i = 0; i < g_at_host_ix.used; i++) {
            g_at_hosts[i].bps_out = g_at_hosts[i].bps_out * 0.45f +
                                    ((float)g_at_hosts[i].win_tx_bytes * inv) * 0.55f;
            g_at_hosts[i].bps_in  = g_at_hosts[i].bps_in * 0.45f +
                                    ((float)g_at_hosts[i].win_rx_bytes * inv) * 0.55f;
            g_at_hosts[i].pps     = g_at_hosts[i].pps * 0.45f +
                                    ((float)g_at_hosts[i].win_pkts * inv) * 0.55f;
            g_at_hosts[i].win_tx_bytes = 0;
            g_at_hosts[i].win_rx_bytes = 0;
            g_at_hosts[i].win_pkts = 0;
        }
        g_at_last_host_rate_ts = now;
    }
    int n = 0;
    for (int i = 0; i < g_at_host_ix.used && n < max_count; i++) {
        if (now - g_at_hosts[i].last_ts > 15.0) continue;
        snprintf(out[n].ip, sizeof(out[n].ip), "%.45s", g_at_hosts[i].ip);
        out[n].bps_out = g_at_hosts[i].bps_out;
        out[n].bps_in  = g_at_hosts[i].bps_in;
        out[n].pps     = g_at_hosts[i].pps;
        n++;
    }
    platform_mutex_unlock(&g_at_lock);
    return n;
}

int atlas_get_attack_paths(AtlasAttackPath *out, int max_paths) {
    if (!out || max_paths <= 0) return 0;
    IdsIncident *incs = (IdsIncident *)calloc(IDS_MAX_INCIDENTS, sizeof(*incs));
    if (!incs) return 0;
    int in = ids_get_incidents_snapshot(incs, IDS_MAX_INCIDENTS);
    if (in <= 0) { free(incs); return 0; }
    int np = 0;
    for (int i = 0; i < in && np < max_paths; i++) {
        if (!incs[i].attacker_ip[0] || !incs[i].victim_ip[0]) continue;
        AtlasAttackPath *p = &out[np];
        memset(p, 0, sizeof(*p));
        snprintf(p->hops[0], sizeof(p->hops[0]), "%.45s", incs[i].attacker_ip);
        snprintf(p->hops[1], sizeof(p->hops[1]), "%.45s", incs[i].victim_ip);
        p->hop_count = 2;
        p->killchain = incs[i].killchain;
        p->max_score = incs[i].max_score;

        /* Chain downstream lateral / exfil hops where victim became a pivot attacker */
        const char *cur = p->hops[1];
        for (int step = 0; step < ATLAS_MAX_PATH_HOPS - 2; step++) {
            int extended = 0;
            for (int j = 0; j < in; j++) {
                if (strcmp(incs[j].attacker_ip, cur) != 0 || !incs[j].victim_ip[0]) continue;
                int dup = 0;
                for (int h = 0; h < p->hop_count; h++)
                    if (strcmp(p->hops[h], incs[j].victim_ip) == 0) { dup = 1; break; }
                if (dup) continue;
                snprintf(p->hops[p->hop_count], sizeof(p->hops[0]), "%.45s", incs[j].victim_ip);
                cur = p->hops[p->hop_count];
                p->hop_count++;
                if (incs[j].killchain > p->killchain) p->killchain = incs[j].killchain;
                if (incs[j].max_score > p->max_score) p->max_score = incs[j].max_score;
                extended = 1;
                break;
            }
            if (!extended) break;
        }
        snprintf(p->summary, sizeof(p->summary), "%s -> %s (%d hops, %s)",
                 p->hops[0], p->hops[p->hop_count - 1], p->hop_count,
                 incs[i].last_sig[0] ? incs[i].last_sig : "correlated incident");
        np++;
    }
    free(incs);
    return np;
}

void atlas_demo_seed_geo(const char *ip, const char *domain, const char *ptr,
                         const char *country, const char *city,
                         const char *isp, const char *asn, const char *org) {
    if (!g_at_inited || !ip || !ip[0]) return;
    double now = at_now_sec();
    platform_mutex_lock(&g_at_lock);
    if (domain && domain[0]) at_dns_map_put_locked(ip, domain, now);
    if (ptr && ptr[0] && g_at_rdns_n < AT_RDNS_CAP) {
        AtRdnsEntry *re = &g_at_rdns[g_at_rdns_n++];
        memset(re, 0, sizeof(*re));
        snprintf(re->ip, sizeof(re->ip), "%.45s", ip);
        snprintf(re->ptr, sizeof(re->ptr), "%.95s", ptr);
        re->state = 2;
    }
    if (g_at_geo_n < AT_GEO_CAP) {
        AtGeoEntry *ge = &g_at_geo[g_at_geo_n++];
        memset(ge, 0, sizeof(*ge));
        snprintf(ge->ip, sizeof(ge->ip), "%.45s", ip);
        ge->state = 2;
        if (country) snprintf(ge->country, sizeof(ge->country), "%.39s", country);
        if (city)    snprintf(ge->city, sizeof(ge->city), "%.39s", city);
        if (isp)     snprintf(ge->isp, sizeof(ge->isp), "%.63s", isp);
        if (asn)     snprintf(ge->asn, sizeof(ge->asn), "%.63s", asn);
        if (org)     snprintf(ge->org, sizeof(ge->org), "%.47s", org);
    }
    platform_mutex_unlock(&g_at_lock);
}
