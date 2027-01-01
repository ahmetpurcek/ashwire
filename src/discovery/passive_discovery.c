/*
 * passive_discovery.c — Pasif Çoklu Protokol Cihaz Keşfi (Sprint 1)
 *
 * Bu modül HİÇBİR paket göndermez. Yakalama motorundan gelen ham kareleri
 * (Ethernet veya Linux SLL) ayrıştırarak cihaz envanterini zenginleştirir.
 * Tüm erişimler sınır kontrollüdür; bozuk/kısaltılmış kareler sessizce atlanır.
 */
#include "passive_discovery.h"
#include "iot_names.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ==================================================================
 *  GLOBAL DURUM
 * ================================================================== */
static PassiveHost g_pd_hosts[PASSIVE_MAX_HOSTS];
static uint8_t     g_pd_host_prio[PASSIVE_MAX_HOSTS];
static int g_pd_count = 0;
static int g_pd_inited = 0;
static pthread_mutex_t g_pd_lock = PTHREAD_MUTEX_INITIALIZER;

/* ==================================================================
 *  KÜÇÜK YARDIMCILAR
 * ================================================================== */
static unsigned int pd_u16(const unsigned char *p) {
    return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static unsigned int pd_u32(const unsigned char *p) {
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
           ((unsigned int)p[2] << 8) | (unsigned int)p[3];
}

/* off + need <= len (tasmasız) */
static int pd_has(const unsigned char *p, int len, int off, int need) {
    (void)p;
    return off >= 0 && need >= 0 && off <= len && need <= len - off;
}

static int pd_mac_usable(const unsigned char *m) {
    if (!m) return 0;
    int all_zero = 1;
    for (int i = 0; i < 6; i++) if (m[i]) { all_zero = 0; break; }
    if (all_zero) return 0;
    if (m[0] & 0x01) return 0;   /* multicast / broadcast / STP */
    return 1;
}

static void pd_format_mac(const unsigned char *m, char out[MAX_MAC_LEN]) {
    snprintf(out, MAX_MAC_LEN, "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int pd_mac_text_valid(const char *s) {
    if (!s || strlen(s) != 17) return 0;
    unsigned int m[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
        return 0;
    if (strcasecmp(s, "00:00:00:00:00:00") == 0) return 0;
    if (strcasecmp(s, "FF:FF:FF:FF:FF:FF") == 0) return 0;
    return 1;
}

static int pd_ipv4_valid(const char *s) {
    struct in_addr a;
    return s && s[0] && inet_pton(AF_INET, s, &a) == 1;
}

static int pd_ipv6_valid(const char *s) {
    struct in6_addr a;
    return s && s[0] && inet_pton(AF_INET6, s, &a) == 1;
}

/* Kontrol karakterlerini temizler, baş/son boşluğu kırpar. */
static void pd_clean_copy(char *dst, size_t dstlen, const char *src, size_t srclen) {
    if (!dst || dstlen == 0) return;
    dst[0] = '\0';
    if (!src) return;
    while (srclen > 0 && (src[0] == ' ' || src[0] == '\t' || src[0] == '\r' || src[0] == '\n')) {
        src++; srclen--;
    }
    while (srclen > 0 && (src[srclen - 1] == ' ' || src[srclen - 1] == '\t' ||
                          src[srclen - 1] == '\r' || src[srclen - 1] == '\n' ||
                          src[srclen - 1] == '\0')) {
        srclen--;
    }
    size_t o = 0;
    for (size_t i = 0; i < srclen && o + 1 < dstlen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 32 && c < 127) dst[o++] = (char)c;
    }
    while (o > 0 && (dst[o - 1] == ' ' || dst[o - 1] == '\t')) o--;
    dst[o] = '\0';
}

/* Reject WebRTC mDNS ICE UUIDs (774097dc-e115-4af5-8520-075cd7f0e44d),
 * Chromecast/Android TV UUIDs, 24+ char pure hex hashes, and reverse-DNS labels. */
static int pd_is_uuid_or_hex_id(const char *s) {
    if (!s || !s[0]) return 1;
    if (!strncasecmp(s, "uuid:", 5) || !strncasecmp(s, "urn:uuid:", 9)) return 1;
    if (strcasestr(s, ".in-addr.arpa") || strcasestr(s, ".ip6.arpa")) return 1;
    size_t n = strlen(s);
    /* Strip trailing .local if present for pattern check */
    if (n > 6 && strcasecmp(s + n - 6, ".local") == 0) n -= 6;
    /* Standard RFC 4122 UUID: 8-4-4-4-12 hex (36 chars) */
    if (n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') {
        int ok = 1;
        for (size_t i = 0; i < 36; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) continue;
            if (!isxdigit((unsigned char)s[i])) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    /* Pure hex or hex+hyphen IDs >= 24 hex chars (e.g. 32-char compact UUID / random hash) */
    size_t hex_cnt = 0, digit_cnt = 0, alpha_hex = 0, other_cnt = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '-' || c == '_') continue;
        if (isxdigit(c)) {
            hex_cnt++;
            if (isdigit(c)) digit_cnt++;
            else alpha_hex++;
        } else {
            other_cnt++;
        }
    }
    if (other_cnt == 0 && hex_cnt >= 20 && digit_cnt >= 3 && alpha_hex >= 3)
        return 1;
    return 0;
}

/* Strip trailing Cast/mDNS 32-char hex UUID suffix from DNS-SD instance names,
 * e.g. "Android-TV-fcd572c325f758f1144545bf4e1d8136" -> "Android TV". */
static void pd_clean_dnssd_instance(const char *raw, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!raw || !raw[0]) return;
    const char *svc = strstr(raw, "._");
    size_t len = svc ? (size_t)(svc - raw) : strlen(raw);
    if (len == 0) return;
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, raw, len);
    out[len] = '\0';
    /* Strip trailing -<32hex> or -<36uuid> or _<32hex> */
    if (len > 33) {
        char sep = out[len - 33];
        if (sep == '-' || sep == '_' || sep == ' ') {
            int all_hex = 1;
            for (size_t i = len - 32; i < len; i++) {
                if (!isxdigit((unsigned char)out[i])) { all_hex = 0; break; }
            }
            if (all_hex) {
                out[len - 33] = '\0';
                len -= 33;
            }
        }
    }
    if (len > 37) {
        char sep = out[len - 37];
        if ((sep == '-' || sep == '_' || sep == ' ') && pd_is_uuid_or_hex_id(out + len - 36)) {
            out[len - 37] = '\0';
            len -= 37;
        }
    }
    /* Strip leading MAC prefix like "AA11BB22CC33@" used by _raop._tcp */
    char *at = strchr(out, '@');
    if (at && (at - out) == 12) {
        int all_hex = 1;
        for (int i = 0; i < 12; i++)
            if (!isxdigit((unsigned char)out[i])) { all_hex = 0; break; }
        if (all_hex && at[1]) {
            memmove(out, at + 1, strlen(at + 1) + 1);
            len = strlen(out);
        }
    }
    while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '-' || out[len - 1] == '_'))
        out[--len] = '\0';
}

static int pd_hostname_plausible_ex(const char *s, int allow_spaces) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n < 2 || n > 100) return 0;
    if (!strcmp(s, "*") || !strcasecmp(s, "local") || !strcasecmp(s, "localhost") ||
        !strcasecmp(s, "localhost.localdomain") || !strcasecmp(s, "unknown"))
        return 0;
    if (s[0] == '_' || s[0] == '-' || s[0] == '.' || s[0] == ' ') return 0;
    if (pd_is_uuid_or_hex_id(s)) return 0;
    int alnum_cnt = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (isalnum(c)) { alnum_cnt++; continue; }
        if (c == '-' || c == '_' || c == '.') continue;
        if (allow_spaces && (c == ' ' || c == '\'' || c == '(' || c == ')')) continue;
        return 0;
    }
    return alnum_cnt >= 2;
}

static int pd_hostname_plausible(const char *s) {
    return pd_hostname_plausible_ex(s, 0);
}

static void pd_lower(char *s) {
    for (; s && *s; s++) *s = (char)tolower((unsigned char)*s);
}

/* ==================================================================
 *  HOST TABLOSU (kilit çağıran tarafta tutulur)
 * ================================================================== */
static IotNames g_pd_names[PASSIVE_MAX_HOSTS];      /* what each host asks the DNS for */

static int pd_find_by_mac(const char *mac) {
    for (int i = 0; i < g_pd_count; i++)
        if (g_pd_hosts[i].mac[0] && strcasecmp(g_pd_hosts[i].mac, mac) == 0)
            return i;
    return -1;
}

static int pd_find_by_ip(const char *ip) {
    for (int i = 0; i < g_pd_count; i++)
        if (g_pd_hosts[i].ip[0] && strcmp(g_pd_hosts[i].ip, ip) == 0)
            return i;
    return -1;
}

static int pd_find_by_ipv6(const char *ip6) {
    for (int i = 0; i < g_pd_count; i++)
        if (g_pd_hosts[i].ipv6[0] && strcasecmp(g_pd_hosts[i].ipv6, ip6) == 0)
            return i;
    return -1;
}

static PassiveHost *pd_get(const char *ip4, const char *ip6, const char *mac,
                           int create) {
    int idx = -1;
    if (mac && mac[0]) idx = pd_find_by_mac(mac);
    if (idx < 0 && ip4 && ip4[0]) idx = pd_find_by_ip(ip4);
    if (idx < 0 && ip6 && ip6[0]) idx = pd_find_by_ipv6(ip6);
    if (idx < 0) {
        if (!create || g_pd_count >= PASSIVE_MAX_HOSTS) return NULL;
        idx = g_pd_count++;
        memset(&g_pd_hosts[idx], 0, sizeof(PassiveHost));
        g_pd_host_prio[idx] = 0;
        memset(&g_pd_names[idx], 0, sizeof(g_pd_names[idx]));
    }
    PassiveHost *h = &g_pd_hosts[idx];
    if (mac && pd_mac_text_valid(mac) && !h->mac[0])
        snprintf(h->mac, sizeof(h->mac), "%s", mac);
    if (ip4 && pd_ipv4_valid(ip4) && strcmp(ip4, "0.0.0.0") != 0)
        snprintf(h->ip, sizeof(h->ip), "%s", ip4);
    if (ip6 && pd_ipv6_valid(ip6) && strcmp(ip6, "::") != 0 && !h->ipv6[0])
        snprintf(h->ipv6, sizeof(h->ipv6), "%s", ip6);
    return h;
}

static void pd_touch(PassiveHost *h, unsigned int src_flag, double ts) {
    if (!h) return;
    h->sources |= src_flag;
    if (ts > 0) h->last_seen = ts;
}

static void pd_set_hostname_ex(PassiveHost *h, const char *cand, int allow_spaces, int prio) {
    if (!h || !cand || !cand[0]) return;
    ptrdiff_t idx = h - g_pd_hosts;
    if (idx < 0 || idx >= PASSIVE_MAX_HOSTS) return;
    char clean[160];
    pd_clean_copy(clean, sizeof(clean), cand, strlen(cand));
    size_t n = strlen(clean);
    while (n > 0 && clean[n - 1] == '.') clean[--n] = '\0';
    if (!pd_hostname_plausible_ex(clean, allow_spaces)) return;
    if (h->hostname[0] && !pd_is_uuid_or_hex_id(h->hostname) &&
        prio <= (int)g_pd_host_prio[idx]) {
        return;
    }
    snprintf(h->hostname, sizeof(h->hostname), "%s", clean);
    g_pd_host_prio[idx] = (uint8_t)(prio > 0 ? prio : 1);
}

static void pd_set_hostname(PassiveHost *h, const char *cand) {
    pd_set_hostname_ex(h, cand, 0, 2);
}

static void pd_set_os(PassiveHost *h, const char *hint, int confidence) {
    if (!h || !hint || !hint[0]) return;
    if (confidence > h->os_confidence) {
        snprintf(h->os_hint, sizeof(h->os_hint), "%s", hint);
        h->os_confidence = confidence;
    }
}

static int pd_token_present(const char *list, const char *tok) {
    if (!list || !tok || !tok[0]) return 0;
    char needle[220];
    snprintf(needle, sizeof(needle), ",%s,", tok);
    char hay[260];
    snprintf(hay, sizeof(hay), ",%s,", list);
    return strstr(hay, needle) != NULL;
}

static void pd_add_service(PassiveHost *h, const char *tok) {
    if (!h || !tok || !tok[0]) return;
    char clean[96];
    pd_clean_copy(clean, sizeof(clean), tok, strlen(tok));
    if (!clean[0] || strchr(clean, ',')) return;
    if (pd_token_present(h->services, clean)) return;
    size_t cur = strlen(h->services);
    size_t add = strlen(clean) + (cur ? 1 : 0);
    if (cur + add >= sizeof(h->services)) return;
    if (cur) strcat(h->services, ",");
    strcat(h->services, clean);
}

/* ==================================================================
 *  GENEL API
 * ================================================================== */
void passive_discovery_init(void) {
    if (g_pd_inited) return;
    pthread_mutex_lock(&g_pd_lock);
    if (!g_pd_inited) {
        memset(g_pd_hosts, 0, sizeof(g_pd_hosts));
        memset(g_pd_host_prio, 0, sizeof(g_pd_host_prio));
        g_pd_count = 0;
        g_pd_inited = 1;
    }
    pthread_mutex_unlock(&g_pd_lock);
}

void passive_discovery_reset(void) {
    passive_discovery_init();
    pthread_mutex_lock(&g_pd_lock);
    memset(g_pd_hosts, 0, sizeof(g_pd_hosts));
    memset(g_pd_host_prio, 0, sizeof(g_pd_host_prio));
    g_pd_count = 0;
    pthread_mutex_unlock(&g_pd_lock);
}

int passive_discovery_snapshot(PassiveHost *out, int max) {
    passive_discovery_init();
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_pd_lock);
    int n = g_pd_count < max ? g_pd_count : max;
    if (n > 0) memcpy(out, g_pd_hosts, sizeof(PassiveHost) * (size_t)n);
    pthread_mutex_unlock(&g_pd_lock);
    return n;
}

void passive_discovery_sources_string(unsigned int flags, char *out, int out_len) {
    if (!out || out_len <= 0) return;
    out[0] = '\0';
    static const struct { unsigned int bit; const char *name; } k_src[] = {
        { PD_SRC_ARP, "arp" }, { PD_SRC_DHCP, "dhcp" }, { PD_SRC_MDNS, "mdns" },
        { PD_SRC_SSDP, "ssdp" }, { PD_SRC_NBNS, "nbns" }, { PD_SRC_LLMNR, "llmnr" },
        { PD_SRC_LLDP, "lldp" }, { PD_SRC_CDP, "cdp" }, { PD_SRC_NDP, "ndp" },
    };
    for (size_t i = 0; i < sizeof(k_src) / sizeof(k_src[0]); i++) {
        if (!(flags & k_src[i].bit)) continue;
        if (out[0] && strlen(out) + 1 < (size_t)out_len) strcat(out, ",");
        if (strlen(out) + strlen(k_src[i].name) < (size_t)out_len)
            strcat(out, k_src[i].name);
    }
}

/* ==================================================================
 *  ARP — pasif IP<->MAC öğrenme
 * ================================================================== */
static void pd_handle_arp(const unsigned char *f, int off, int len, double ts,
                          const char *eth_src) {
    (void)eth_src;
    if (len < 28) return;
    const unsigned char *a = f + off;
    unsigned int htype = pd_u16(a + 0);
    unsigned int ptype = pd_u16(a + 2);
    int hlen = a[4], plen = a[5];
    unsigned int op = pd_u16(a + 6);
    if (htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4) return;
    if (op != 1 && op != 2) return;
    if (!pd_mac_usable(a + 8)) return;

    char mac[MAX_MAC_LEN], ip[MAX_IP_LEN];
    pd_format_mac(a + 8, mac);
    inet_ntop(AF_INET, a + 14, ip, sizeof(ip));
    if (!pd_ipv4_valid(ip) || strcmp(ip, "0.0.0.0") == 0) return;

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(ip, NULL, mac, 1);
    pd_touch(h, PD_SRC_ARP, ts);
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  DHCP (UDP 67/68) — Opt 12 hostname, Opt 55 PRL, Opt 60 vendor class
 * ================================================================== */
static void pd_os_from_opt55(PassiveHost *h) {
    const unsigned char *o = h->dhcp_opt55;
    int n = h->dhcp_opt55_len;
    if (n <= 0) return;

    int has_119 = 0, has_252 = 0, has_95 = 0, has_26 = 0, has_28 = 0;
    int has_51 = 0, has_59 = 0, has_121 = 0, has_44 = 0;
    for (int i = 0; i < n; i++) {
        if (o[i] == 119) has_119 = 1;
        if (o[i] == 252) has_252 = 1;
        if (o[i] == 95) has_95 = 1;
        if (o[i] == 26) has_26 = 1;
        if (o[i] == 28) has_28 = 1;
        if (o[i] == 51) has_51 = 1;
        if (o[i] == 59) has_59 = 1;
        if (o[i] == 121) has_121 = 1;
        if (o[i] == 44) has_44 = 1;
    }
    /* Windows: 1,15,3,6,44/40,... */
    if (n >= 5 && o[0] == 1 && o[1] == 15 && o[2] == 3 && o[3] == 6 &&
        (o[4] == 44 || o[4] == 40))
        pd_set_os(h, "Windows", 3);
    /* Apple: 1,121,3,6,15,119,252 */
    else if (n >= 4 && o[0] == 1 && o[1] == 121 && o[2] == 3 && o[3] == 6)
        pd_set_os(h, "Apple/iOS", 3);
    /* Linux (dhclient/NetworkManager/systemd): requests 119 (Domain Search) or 95+252 or 121+26+28 */
    else if ((has_95 && has_119 && has_252) ||
             (has_119 && (has_26 || has_121) && !strcasestr(h->vendor_class, "android")))
        pd_set_os(h, "Linux", 2);
    /* Android: 26,28,51,59 WITHOUT desktop Linux/Windows options (119/252/95/44)
     * — standard Linux dhclient/NetworkManager also requests 26,28,51,59! */
    else if (has_26 && has_28 && has_51 && has_59 &&
             !has_119 && !has_252 && !has_95 && !has_44 &&
             !strcasestr(h->vendor_class, "dhcpcd") &&
             !strcasestr(h->vendor_class, "udhcp") &&
             !strcasestr(h->vendor_class, "MSFT"))
        pd_set_os(h, "Android", 2);
}

static void pd_os_from_vendor_class(PassiveHost *h) {
    const char *v = h->vendor_class;
    if (!v[0]) return;
    if (strcasestr(v, "MSFT") || strcasestr(v, "Microsoft"))
        pd_set_os(h, "Windows", 3);
    else if (strcasestr(v, "android"))
        pd_set_os(h, "Android", 3);
    else if (strcasestr(v, "apple") || strcasestr(v, "iphone") ||
             strcasestr(v, "ipad") || strcasestr(v, "mac "))
        pd_set_os(h, "Apple/iOS", 3);
    else if (strcasestr(v, "hikvision") || strcasestr(v, "ipc") ||
             strcasestr(v, "camera") || strcasestr(v, "dahua"))
        pd_set_os(h, "IP Camera", 4);
    else if (strcasestr(v, "printer") || strcasestr(v, "laserjet") ||
             strcasestr(v, "officejet") || strcasestr(v, "canon") ||
             strcasestr(v, "brother") || strcasestr(v, "epson") ||
             strcasestr(v, "lexmark"))
        pd_set_os(h, "Printer", 4);
    else if (strcasestr(v, "udhcp") || strcasestr(v, "dhcpcd"))
        pd_set_os(h, "Linux", 2);
}

static void pd_handle_dhcp(const unsigned char *p, int len, double ts,
                           const char *src4, const char *eth_src) {
    (void)src4; (void)eth_src;
    if (len < 240) return;
    int op = p[0];
    if (p[1] != 1 || p[2] != 6) return;          /* Ethernet / 6 bayt MAC */
    if (op != 1 && op != 2) return;
    if (!(p[236] == 0x63 && p[237] == 0x82 && p[238] == 0x53 && p[239] == 0x63))
        return;
    if (!pd_mac_usable(p + 28)) return;

    char cmac[MAX_MAC_LEN];
    pd_format_mac(p + 28, cmac);

    char cip[INET_ADDRSTRLEN] = {0}, yip[INET_ADDRSTRLEN] = {0};
    struct in_addr a;
    memcpy(&a.s_addr, p + 12, 4);
    if (a.s_addr) inet_ntop(AF_INET, &a, cip, sizeof(cip));
    memcpy(&a.s_addr, p + 16, 4);
    if (a.s_addr) inet_ntop(AF_INET, &a, yip, sizeof(yip));

    char hostn[128] = {0}, vclass[96] = {0}, reqip[INET_ADDRSTRLEN] = {0};
    unsigned char opt55[64];
    int opt55len = 0, msgtype = 0;

    int off = 240;
    while (off < len) {
        int code = p[off++];
        if (code == 0) continue;
        if (code == 255) break;
        if (off >= len) break;
        int l = p[off++];
        if (!pd_has(p, len, off, l)) break;
        const unsigned char *v = p + off;
        off += l;
        if (code == 53 && l >= 1) {
            msgtype = v[0];
        } else if (code == 12 && l > 0) {
            pd_clean_copy(hostn, sizeof(hostn), (const char *)v, (size_t)l);
        } else if (code == 50 && l == 4) {
            memcpy(&a.s_addr, v, 4);
            inet_ntop(AF_INET, &a, reqip, sizeof(reqip));
        } else if (code == 60 && l > 0) {
            pd_clean_copy(vclass, sizeof(vclass), (const char *)v, (size_t)l);
        } else if (code == 55 && l > 0) {
            opt55len = l > (int)sizeof(opt55) ? (int)sizeof(opt55) : l;
            memcpy(opt55, v, (size_t)opt55len);
        }
    }
    (void)msgtype;

    const char *hip = NULL;
    if (op == 2 && yip[0]) hip = yip;
    else if (cip[0]) hip = cip;
    else if (op == 1 && reqip[0] && strcmp(reqip, "0.0.0.0") != 0) hip = reqip;

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(hip, NULL, cmac, 1);
    if (h) {
        pd_touch(h, PD_SRC_DHCP, ts);
        if (hostn[0]) pd_set_hostname(h, hostn);
        if (vclass[0] && !h->vendor_class[0])
            snprintf(h->vendor_class, sizeof(h->vendor_class), "%s", vclass);
        if (opt55len > 0) {
            memcpy(h->dhcp_opt55, opt55, (size_t)opt55len);
            h->dhcp_opt55_len = opt55len;
        }
        pd_os_from_vendor_class(h);
        pd_os_from_opt55(h);
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  DNS İSİM ÇÖZÜCÜ (mDNS / LLMNR için ortak)
 * ================================================================== */
static int pd_dns_read_name(const unsigned char *m, int len, int off,
                            char *out, int outlen) {
    if (!out || outlen <= 0) return -1;
    out[0] = '\0';
    int pos = off, next = -1, depth = 0, olen = 0;
    while (pos >= 0 && pos < len && depth < 64) {
        unsigned int l = m[pos];
        if (l == 0) {
            pos += 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (!pd_has(m, len, pos, 2)) return -1;
            if (next < 0) next = pos + 2;
            int ptr = (int)(((l & 0x3F) << 8) | m[pos + 1]);
            if (ptr >= len) return -1;
            pos = ptr;
            depth++;
            continue;
        }
        if (l & 0xC0) return -1;
        pos++;
        if (!pd_has(m, len, pos, (int)l)) return -1;
        if (olen + (int)l + 2 < outlen) {
            if (olen > 0) out[olen++] = '.';
            for (unsigned int i = 0; i < l; i++) {
                unsigned char c = m[pos + i];
                out[olen++] = (c >= 32 && c < 127)
                                  ? (char)tolower(c) : '?';
            }
        }
        pos += (int)l;
        depth++;
    }
    if (olen >= outlen) olen = outlen - 1;
    out[olen] = '\0';
    return next >= 0 ? next : pos;
}

static int pd_label_count(const char *s) {
    int n = 1;
    for (; *s; s++) if (*s == '.') n++;
    return n;
}

/* "x.local" (2 etiket) ise hostname adayi olarak döndürür. */
static void pd_try_local_hostname(PassiveHost *h, const char *name) {
    if (!h || !name || !name[0]) return;
    if (pd_label_count(name) != 2) return;
    const char *dot = strchr(name, '.');
    if (!dot || strcasecmp(dot + 1, "local") != 0) return;
    size_t n = (size_t)(dot - name);
    if (n == 0 || n >= MAX_HOSTNAME_LEN) return;
    char cand[MAX_HOSTNAME_LEN];
    memcpy(cand, name, n);
    cand[n] = '\0';
    pd_lower(cand);
    /* Low priority (1) so WebRTC/mDNS host labels never beat real DHCP/friendly names */
    pd_set_hostname_ex(h, cand, 0, 1);
}

/* ==================================================================
 *  mDNS (UDP 5353)
 * ================================================================== */
static void pd_mdns_note_service(PassiveHost *h, const char *name) {
    if (!h || !name || !name[0]) return;
    const char *p = strchr(name, '_');
    if (!p) return;
    if (!strcasestr(p, "._tcp") && !strcasestr(p, "._udp"))
        return;
    char tok[96];
    snprintf(tok, sizeof(tok), "mdns:%s", p);
    char *loc = strcasestr(tok, ".local");
    if (loc) *loc = '\0';
    pd_add_service(h, tok);
}

static void pd_mdns_parse_txt(PassiveHost *h, const unsigned char *rd, int rdlen) {
    int o = 0;
    while (o < rdlen) {
        int l = rd[o++];
        if (l <= 0 || !pd_has(rd, rdlen, o, l)) break;
        char item[160];
        pd_clean_copy(item, sizeof(item), (const char *)(rd + o), (size_t)l);
        o += l;
        if (!item[0]) continue;
        if (!strncasecmp(item, "fn=", 3) || !strncasecmp(item, "dn=", 3)) {
            /* Google Cast / AirPlay / Android TV human-readable friendly name */
            const char *fn = item + 3;
            if (fn[0]) pd_set_hostname_ex(h, fn, 1, 3);
            continue;
        }
        const char *val = NULL;
        if (!strncasecmp(item, "model=", 6)) val = item + 6;
        else if (!strncasecmp(item, "md=", 3)) val = item + 3;
        else if (!strncasecmp(item, "am=", 3)) val = item + 3;
        else if (!strncasecmp(item, "ty=", 3)) val = item + 3;
        if (val && val[0] && !h->model[0]) {
            char m[96];
            pd_clean_copy(m, sizeof(m), val, strlen(val));
            if (m[0] && m[0] != '"')
                snprintf(h->model, sizeof(h->model), "%s", m);
            else if (m[1]) {
                char *q = strchr(m + 1, '"');
                if (q) *q = '\0';
                if (m[1]) snprintf(h->model, sizeof(h->model), "%s", m + 1);
            }
        }
    }
}

static void pd_mdns_apply_os(PassiveHost *h) {
    const char *sv = h->services;
    if (strstr(sv, "mdns:_adb")) pd_set_os(h, "Android", 3);
    if (strstr(sv, "mdns:_airplay") || strstr(sv, "mdns:_raop") ||
        strstr(sv, "mdns:_companion-link") || strstr(sv, "mdns:_apple-mobdev2") ||
        strstr(sv, "mdns:_homekit") || strstr(sv, "mdns:_sleep-proxy"))
        pd_set_os(h, "Apple/iOS", 2);
    /* Accessories for HomeKit and Matter are made by everybody but Apple. A computer that only
     * passes them on has shown what it is by the services above. */
    if (strstr(sv, "mdns:_matter") || strstr(sv, "mdns:_hue.") || strstr(sv, "mdns:_shelly.") || strstr(sv, "mdns:_esphomelib.") || strstr(sv, "mdns:_miio.") ||
        strstr(sv, "mdns:_nanoleafapi.") || strstr(sv, "mdns:_wled.") || strstr(sv, "mdns:_ewelink.") ||
        (strstr(sv, "mdns:_hap.") && !strstr(sv, "mdns:_companion-link") && !strstr(sv, "mdns:_apple-mobdev2")))
        pd_set_os(h, "IoT", 3);
    if (strstr(sv, "mdns:_sonos.") || strstr(sv, "mdns:_spotify-connect.") || strstr(sv, "mdns:_amzn-wplay."))
        pd_set_os(h, "Media", 3);
    if (strstr(sv, "mdns:_googlecast") || strstr(sv, "mdns:_androidtvremote"))
        pd_set_os(h, "Media", 3);
    if (strstr(sv, "mdns:_ipp") || strstr(sv, "mdns:_printer") ||
        strstr(sv, "mdns:_pdl-datastream") || strstr(sv, "mdns:_uscan"))
        pd_set_os(h, "Printer", 5);
    if (strstr(sv, "mdns:_rtsp") || strstr(sv, "mdns:_camera") ||
        strstr(sv, "mdns:_onvif"))
        pd_set_os(h, "IP Camera", 4);

    const char *m = h->model;
    if (m[0]) {
        if (strcasestr(m, "iphone") || strcasestr(m, "ipad") ||
            strcasestr(m, "ipod") || strcasestr(m, "macbook") ||
            strcasestr(m, "imac") || strcasestr(m, "apple tv") ||
            strcasestr(m, "homepod") || strcasestr(m, "airpods"))
            pd_set_os(h, "Apple/iOS", 5);
        else if (strcasestr(m, "android")) pd_set_os(h, "Android", 4);
        else if (strcasestr(m, "windows")) pd_set_os(h, "Windows", 4);
        else if (strcasestr(m, "printer") || strcasestr(m, "laserjet") ||
                 strcasestr(m, "officejet") || strcasestr(m, "epson") ||
                 strcasestr(m, "canon") || strcasestr(m, "brother"))
            pd_set_os(h, "Printer", 5);
        else if (strcasestr(m, "camera") || strcasestr(m, "hikvision") ||
                 strcasestr(m, "dahua") || strcasestr(m, "axis"))
            pd_set_os(h, "IP Camera", 5);
    }
}

static int pd_parse_in_addr_arpa(const char *name, char *ip_out, size_t sz) {
    if (!name || !ip_out || sz < 16) return 0;
    unsigned a, b, c, d;
    char tail[32] = "";
    if (sscanf(name, "%u.%u.%u.%u.%31s", &d, &c, &b, &a, tail) == 5 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255 &&
        strncasecmp(tail, "in-addr.arpa", 12) == 0) {
        snprintf(ip_out, sz, "%u.%u.%u.%u", a, b, c, d);
        return 1;
    }
    return 0;
}

static void pd_handle_mdns(const unsigned char *m, int len, double ts,
                           const char *src4, const char *src6,
                           const char *eth_src) {
    if (len < 12) return;
    int is_resp = (m[2] & 0x80) != 0;
    int qd = (int)pd_u16(m + 4), an = (int)pd_u16(m + 6);
    int ns = (int)pd_u16(m + 8), ar = (int)pd_u16(m + 10);
    if (qd > 64 || an > 256 || ns > 128 || ar > 256) return;

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(src4, src6, eth_src, 1);
    if (!h) { pthread_mutex_unlock(&g_pd_lock); return; }
    pd_touch(h, PD_SRC_MDNS, ts);

    int off = 12;
    /* Advance past Question section WITHOUT crediting queried services/names to the querier! */
    for (int i = 0; i < qd; i++) {
        if (off < 0) break;
        char name[256];
        int noff = pd_dns_read_name(m, len, off, name, sizeof(name));
        if (noff < 0 || !pd_has(m, len, noff, 4)) { off = -1; break; }
        off = noff + 4;
    }
    if (off >= 0 && (is_resp || an > 0)) {
        int total = an + ns + ar;
        for (int i = 0; i < total; i++) {
            if (off < 0) break;
            char name[256];
            int noff = pd_dns_read_name(m, len, off, name, sizeof(name));
            if (noff < 0 || !pd_has(m, len, noff, 10)) break;
            unsigned int type = pd_u16(m + noff);
            (void)pd_u16(m + noff + 2);
            (void)pd_u32(m + noff + 4);
            unsigned int rdlen = pd_u16(m + noff + 8);
            int rdata = noff + 10;
            if (!pd_has(m, len, rdata, (int)rdlen)) break;
            off = rdata + (int)rdlen;

            pd_mdns_note_service(h, name);
            if (type == 12 && rdlen > 0) {           /* PTR */
                char target[256];
                if (pd_dns_read_name(m, len, rdata, target, sizeof(target)) > 0) {
                    char rev_ip[INET_ADDRSTRLEN] = "";
                    if (pd_parse_in_addr_arpa(name, rev_ip, sizeof(rev_ip))) {
                        PassiveHost *th = pd_get(rev_ip, NULL, NULL, 1);
                        if (th) {
                            pd_touch(th, PD_SRC_MDNS, ts);
                            pd_try_local_hostname(th, target);
                        }
                    } else {
                        pd_mdns_note_service(h, target);
                        /* Extract human-readable DNS-SD instance name (e.g. "Salon TV._googlecast._tcp.local",
                         * "Android-TV-<32hex>._googlecast._tcp.local", "Ahmet-MacBook._airplay._tcp.local") */
                        if (target[0] != '_' && strstr(target, "._")) {
                            char inst[128] = "";
                            pd_clean_dnssd_instance(target, inst, sizeof(inst));
                            if (inst[0]) pd_set_hostname_ex(h, inst, 1, 2);
                        }
                    }
                }
            } else if (type == 33 && rdlen >= 7) {   /* SRV */
                char target[256];
                if (pd_dns_read_name(m, len, rdata + 6, target, sizeof(target)) > 0) {
                    pd_try_local_hostname(h, target);
                }
            } else if (type == 16) {                 /* TXT */
                pd_mdns_parse_txt(h, m + rdata, (int)rdlen);
            } else if (type == 1 && rdlen == 4) {
                char rip[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, m + rdata, rip, sizeof(rip));
                if (src4 && src4[0] && strcmp(rip, src4) == 0) {
                    pd_try_local_hostname(h, name);
                } else if (pd_ipv4_valid(rip)) {
                    PassiveHost *th = pd_get(rip, NULL, NULL, 1);
                    if (th) {
                        pd_touch(th, PD_SRC_MDNS, ts);
                        pd_try_local_hostname(th, name);
                    }
                }
            } else if (type == 28 && rdlen == 16 && src6 && src6[0]) {
                char rip[INET6_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET6, m + rdata, rip, sizeof(rip));
                if (strcasecmp(rip, src6) == 0) pd_try_local_hostname(h, name);
            }
        }
    }
    pd_mdns_apply_os(h);
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  SSDP / UPnP (UDP 1900)
 * ================================================================== */
static void pd_ssdp_short(const char *urn, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    if (!urn || !urn[0]) return;
    if (!strncasecmp(urn, "uuid:", 5)) {
        snprintf(out, outlen, "uuid");
        return;
    }
    /* "urn:schemas-upnp-org:device:MediaRenderer:1" -> "MediaRenderer" */
    const char *pick = NULL;
    const char *p = urn;
    while (p && *p) {
        const char *c = strchr(p, ':');
        size_t len = c ? (size_t)(c - p) : strlen(p);
        int all_digit = len > 0;
        for (size_t i = 0; i < len; i++)
            if (!isdigit((unsigned char)p[i])) { all_digit = 0; break; }
        if (len > 0 && !all_digit) pick = p;
        if (!c) break;
        p = c + 1;
    }
    if (!pick) pick = urn;
    const char *c = strchr(pick, ':');
    size_t len = c ? (size_t)(c - pick) : strlen(pick);
    pd_clean_copy(out, outlen, pick, len);
}

static void pd_handle_ssdp(const unsigned char *p, int len, double ts,
                           const char *src4, const char *src6,
                           const char *eth_src) {
    if (len < 8 || len > 8192) return;
    int is_notify = (len >= 6 && strncasecmp((const char *)p, "NOTIFY", 6) == 0);
    int is_resp = (len >= 5 && strncasecmp((const char *)p, "HTTP/", 5) == 0);
    int is_msearch = (len >= 8 && strncasecmp((const char *)p, "M-SEARCH", 8) == 0);
    if (!is_notify && !is_resp && !is_msearch) return;

    char buf[2049];
    int n = len < 2048 ? len : 2048;
    memcpy(buf, p, (size_t)n);
    buf[n] = '\0';

    char server[128] = {0}, st[160] = {0}, nt[160] = {0};
    char *save = NULL;
    char *line = strtok_r(buf, "\r\n", &save);
    while (line) {
        if (!strncasecmp(line, "SERVER:", 7)) {
            pd_clean_copy(server, sizeof(server), line + 7, strlen(line + 7));
        } else if (!strncasecmp(line, "ST:", 3)) {
            pd_clean_copy(st, sizeof(st), line + 3, strlen(line + 3));
        } else if (!strncasecmp(line, "NT:", 3)) {
            pd_clean_copy(nt, sizeof(nt), line + 3, strlen(line + 3));
        }
        line = strtok_r(NULL, "\r\n", &save);
    }

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(src4, src6, eth_src, 1);
    if (!h) { pthread_mutex_unlock(&g_pd_lock); return; }
    pd_touch(h, PD_SRC_SSDP, ts);

    if (server[0]) {
        if (!h->model[0]) snprintf(h->model, sizeof(h->model), "%.95s", server);
        if (strcasestr(server, "windows") || strcasestr(server, "microsoft"))
            pd_set_os(h, "Windows", 3);
        else if (strcasestr(server, "darwin") || strcasestr(server, "mac os"))
            pd_set_os(h, "Apple/iOS", 2);
        else if (strcasestr(server, "linux")) pd_set_os(h, "Linux", 2);
    }

    /* M-SEARCH bir istemcinin arama isteğidir; göndereni tanımlamaz. */
    if (!is_msearch) {
        const char *kind = st[0] ? st : nt;
        if (kind[0] && strcasecmp(kind, "ssdp:all") != 0 &&
            strcasecmp(kind, "upnp:rootdevice") != 0 &&
            strcasecmp(kind, "ssdp:discover") != 0) {
            char tok[96], full[112];
            pd_ssdp_short(kind, tok, sizeof(tok));
            if (tok[0]) {
                snprintf(full, sizeof(full), "ssdp:%s", tok);
                pd_add_service(h, full);
            }
            if (strcasestr(kind, "InternetGatewayDevice") ||
                strcasestr(kind, "WANDevice"))
                pd_set_os(h, "Router", 4);
            else if (strcasestr(kind, "Printer") || strcasestr(kind, "Print"))
                pd_set_os(h, "Printer", 5);
            else if (strcasestr(kind, "MediaRenderer") ||
                     strcasestr(kind, "MediaServer"))
                pd_set_os(h, "Media", 3);
            else if (strcasestr(kind, "Camera"))
                pd_set_os(h, "IP Camera", 5);
            else if (strcasestr(kind, "Basic"))
                pd_set_os(h, "IoT", 1);
        }
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  NBNS (UDP 137) — NetBIOS isim çözümü
 * ================================================================== */
static int pd_nbns_decode_name(const unsigned char *m, int len, int off,
                               char *out, int outlen, int *suffix, int depth) {
    if (!out || outlen <= 0) return -1;
    out[0] = '\0';
    if (suffix) *suffix = -1;
    if (!pd_has(m, len, off, 1)) return -1;
    if (m[off] == 0) return off + 1;
    if ((m[off] & 0xC0) == 0xC0) {
        if (depth > 4 || !pd_has(m, len, off, 2)) return -1;
        int ptr = (int)(((m[off] & 0x3F) << 8) | m[off + 1]);
        if (ptr >= len) return -1;
        if (pd_nbns_decode_name(m, len, ptr, out, outlen, suffix, depth + 1) < 0)
            return -1;
        return off + 2;
    }
    if (m[off] != 32 || !pd_has(m, len, off, 33)) return -1;
    unsigned char dec[16];
    for (int i = 0; i < 16; i++) {
        int hi = m[off + 1 + 2 * i] - 'A';
        int lo = m[off + 2 + 2 * i] - 'A';
        if (hi < 0 || hi > 15 || lo < 0 || lo > 15) return -1;
        dec[i] = (unsigned char)((hi << 4) | lo);
    }
    int n = 15;
    while (n > 0 && (dec[n - 1] == ' ' || dec[n - 1] == 0)) n--;
    int o = 0;
    for (int i = 0; i < n && o + 1 < outlen; i++) {
        unsigned char c = dec[i];
        if (c >= 32 && c < 127) out[o++] = (char)tolower(c);
    }
    out[o] = '\0';
    if (suffix) *suffix = dec[15];
    return off + 33;
}

static void pd_handle_nbns(const unsigned char *p, int len, double ts,
                           const char *src4, const char *eth_src) {
    if (len < 12) return;
    int flags = (int)pd_u16(p + 2);
    int is_response = (flags & 0x8000) != 0;
    int qd = (int)pd_u16(p + 4), an = (int)pd_u16(p + 6);
    int ns = (int)pd_u16(p + 8), ar = (int)pd_u16(p + 10);
    if (qd > 32 || an > 64 || ns > 32 || ar > 32) return;

    char cand[64] = {0};
    int off = 12;
    for (int i = 0; i < qd; i++) {
        if (off < 0) break;
        char nm[64];
        int suf = -1;
        int noff = pd_nbns_decode_name(p, len, off, nm, sizeof(nm), &suf, 0);
        if (noff < 0 || !pd_has(p, len, noff, 4)) { off = -1; break; }
        off = noff + 4;
        if (is_response && !cand[0] && (suf == 0x00 || suf == 0x20) &&
            pd_hostname_plausible(nm))
            snprintf(cand, sizeof(cand), "%s", nm);
    }
    int total = an + ns + ar;
    for (int i = 0; i < total && off >= 0; i++) {
        char nm[64];
        int suf = -1;
        int noff = pd_nbns_decode_name(p, len, off, nm, sizeof(nm), &suf, 0);
        if (noff < 0 || !pd_has(p, len, noff, 10)) break;
        unsigned int rdlen = pd_u16(p + noff + 8);
        if (!pd_has(p, len, noff + 10, (int)rdlen)) break;
        off = noff + 10 + (int)rdlen;
        if (is_response && !cand[0] && (suf == 0x00 || suf == 0x20) &&
            pd_hostname_plausible(nm))
            snprintf(cand, sizeof(cand), "%s", nm);
    }

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(src4, NULL, eth_src, 1);
    if (h) {
        pd_touch(h, PD_SRC_NBNS, ts);
        if (cand[0]) pd_set_hostname(h, cand);
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  LLMNR (UDP 5355)
 * ================================================================== */
static void pd_handle_llmnr(const unsigned char *p, int len, double ts,
                            const char *src4, const char *src6,
                            const char *eth_src) {
    if (len < 12) return;
    int flags = (int)pd_u16(p + 2);
    int is_response = (flags & 0x8000) != 0;
    int qd = (int)pd_u16(p + 4), an = (int)pd_u16(p + 6);
    int ns = (int)pd_u16(p + 8), ar = (int)pd_u16(p + 10);
    if (qd > 16 || an > 32 || ns > 16 || ar > 16) return;

    char cand[64] = {0};
    int off = 12;
    for (int i = 0; i < qd && off >= 0; i++) {
        char nm[256];
        int noff = pd_dns_read_name(p, len, off, nm, sizeof(nm));
        if (noff < 0 || !pd_has(p, len, noff, 4)) { off = -1; break; }
        off = noff + 4;
        if (is_response && !cand[0] && !strchr(nm, '.') &&
            pd_hostname_plausible(nm))
            snprintf(cand, sizeof(cand), "%.63s", nm);
    }
    int total = an + ns + ar;
    for (int i = 0; i < total && off >= 0; i++) {
        char nm[256];
        int noff = pd_dns_read_name(p, len, off, nm, sizeof(nm));
        if (noff < 0 || !pd_has(p, len, noff, 10)) break;
        unsigned int rdlen = pd_u16(p + noff + 8);
        if (!pd_has(p, len, noff + 10, (int)rdlen)) break;
        off = noff + 10 + (int)rdlen;
        if (is_response && !cand[0] && !strchr(nm, '.') &&
            pd_hostname_plausible(nm))
            snprintf(cand, sizeof(cand), "%.63s", nm);
    }

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(src4, src6, eth_src, 1);
    if (h) {
        pd_touch(h, PD_SRC_LLMNR, ts);
        if (cand[0]) pd_set_hostname(h, cand);
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  LLDP (EtherType 0x88CC)
 * ================================================================== */
static void pd_handle_lldp(const unsigned char *f, int off, int len, double ts,
                           const char *eth_src) {
    if (len < 2) return;
    char sysname[96] = {0}, port[24] = {0}, desc[96] = {0}, mgmt[INET_ADDRSTRLEN] = {0};
    int cap_bridge = 0, cap_router = 0, cap_ap = 0;

    int pos = off, end = off + len;
    int guard = 0;
    while (pos + 2 <= end && guard++ < 128) {
        unsigned int hdr = pd_u16(f + pos);
        int type = (int)(hdr >> 9);
        int tlen = (int)(hdr & 0x1FF);
        pos += 2;
        if (type == 0) break;
        if (pos + tlen > end) break;
        const unsigned char *v = f + pos;
        pos += tlen;

        if (type == 2 && tlen >= 2) {                 /* Port ID */
            int sub = v[0];
            if (sub == 3 || sub == 5 || sub == 6 || sub == 7)
                pd_clean_copy(port, sizeof(port), (const char *)(v + 1), (size_t)(tlen - 1));
        } else if (type == 5 && tlen > 0) {           /* System Name */
            pd_clean_copy(sysname, sizeof(sysname), (const char *)v, (size_t)tlen);
        } else if (type == 6 && tlen > 0) {           /* System Description */
            pd_clean_copy(desc, sizeof(desc), (const char *)v, (size_t)tlen);
        } else if (type == 7 && tlen >= 2) {          /* System Capabilities */
            unsigned int raw = pd_u16(v);
            cap_bridge = (raw & 0x0004) != 0;
            cap_ap = (raw & 0x0008) != 0;
            cap_router = (raw & 0x0010) != 0;
        } else if (type == 8 && tlen >= 6) {          /* Management Address */
            int alen = v[0], sub = v[1];
            if (sub == 1 && alen >= 1 && tlen >= 2 + 4) {
                char ip[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, v + 2, ip, sizeof(ip));
                if (pd_ipv4_valid(ip) && strcmp(ip, "0.0.0.0") != 0)
                    snprintf(mgmt, sizeof(mgmt), "%s", ip);
            }
        }
    }

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(NULL, NULL, eth_src, 1);
    if (!h) { pthread_mutex_unlock(&g_pd_lock); return; }
    pd_touch(h, PD_SRC_LLDP, ts);
    if (sysname[0]) {
        if (!h->hostname[0]) pd_set_hostname(h, sysname);
        if (!h->switch_name[0]) snprintf(h->switch_name, sizeof(h->switch_name), "%s", sysname);
    }
    if (port[0] && !h->switch_port[0])
        snprintf(h->switch_port, sizeof(h->switch_port), "%s", port);
    if (desc[0] && !h->model[0])
        snprintf(h->model, sizeof(h->model), "%s", desc);
    if (mgmt[0] && !h->mgmt_ip[0])
        snprintf(h->mgmt_ip, sizeof(h->mgmt_ip), "%s", mgmt);
    if (cap_bridge) pd_set_os(h, "Switch", 5);
    else if (cap_router) pd_set_os(h, "Router", 5);
    else if (cap_ap) pd_set_os(h, "Switch", 4);
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  CDP (802.3 LLC/SNAP, OUI 00:00:0C, PID 0x2000)
 * ================================================================== */
static void pd_handle_cdp(const unsigned char *p, int len, double ts,
                          const char *eth_src) {
    /* Cisco CDP header: 1B version + 1B TTL + 2B checksum = 4 bytes,
     * followed by TLVs: 2B Type (BE) + 2B Length (BE, includes 4B header) + Value */
    if (len < 8) return;
    char devid[96] = {0}, port[24] = {0}, platform[96] = {0};
    int cap_switch = 0, cap_router = 0;
    char mgmt[INET_ADDRSTRLEN] = {0};

    int pos = 4, guard = 0;
    while (pos + 4 <= len && guard++ < 128) {
        int type = (int)pd_u16(p + pos);
        int tlen = (int)pd_u16(p + pos + 2);
        if (tlen < 4 || pos + tlen > len) break;
        const unsigned char *v = p + pos + 4;
        int vlen = tlen - 4;
        pos += tlen;

        if (type == 0x01 && vlen > 0) {               /* Device ID */
            pd_clean_copy(devid, sizeof(devid), (const char *)v, (size_t)vlen);
        } else if (type == 0x03 && vlen > 0) {        /* Port ID */
            pd_clean_copy(port, sizeof(port), (const char *)v, (size_t)vlen);
        } else if (type == 0x06 && vlen > 0) {        /* Platform */
            pd_clean_copy(platform, sizeof(platform), (const char *)v, (size_t)vlen);
        } else if (type == 0x04 && vlen >= 4) {       /* Capabilities */
            unsigned char c = v[3];
            cap_router = (c & 0x01) != 0;
            cap_switch = (c & 0x0A) != 0;             /* switch / bridge */
        } else if (type == 0x02 && vlen >= 4) {       /* Addresses */
            unsigned int count = pd_u32(v);
            int q = 4;
            for (unsigned int i = 0; i < count && i < 8; i++) {
                if (q + 2 > vlen) break;
                int plen = v[q + 1];
                if (q + 2 + plen + 2 > vlen) break;
                const unsigned char *proto = v + q + 2;
                int alen = (int)pd_u16(v + q + 2 + plen);
                if (q + 2 + plen + 2 + alen > vlen) break;
                const unsigned char *addr = v + q + 2 + plen + 2;
                if (plen == 1 && proto[0] == 0xCC && alen == 4) {
                    char ip[INET_ADDRSTRLEN] = {0};
                    inet_ntop(AF_INET, addr, ip, sizeof(ip));
                    if (pd_ipv4_valid(ip) && !mgmt[0]) snprintf(mgmt, sizeof(mgmt), "%s", ip);
                }
                q += 2 + plen + 2 + alen;
            }
        }
    }

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(NULL, NULL, eth_src, 1);
    if (!h) { pthread_mutex_unlock(&g_pd_lock); return; }
    pd_touch(h, PD_SRC_CDP, ts);
    if (devid[0]) {
        if (!h->hostname[0]) pd_set_hostname(h, devid);
        if (!h->switch_name[0]) snprintf(h->switch_name, sizeof(h->switch_name), "%s", devid);
    }
    if (port[0] && !h->switch_port[0])
        snprintf(h->switch_port, sizeof(h->switch_port), "%s", port);
    if (platform[0] && !h->model[0])
        snprintf(h->model, sizeof(h->model), "%s", platform);
    if (mgmt[0] && !h->mgmt_ip[0])
        snprintf(h->mgmt_ip, sizeof(h->mgmt_ip), "%s", mgmt);
    if (cap_switch) pd_set_os(h, "Switch", 5);
    else if (cap_router) pd_set_os(h, "Router", 5);
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  IPv6 NDP (ICMPv6 135/136)
 * ================================================================== */
static void pd_handle_icmpv6(const unsigned char *p, int len, double ts,
                             const char *src6, const char *eth_src) {
    if (len < 24) return;
    int type = p[0];
    if (type != 135 && type != 136) return;
    if (!src6 || !src6[0] || strcmp(src6, "::") == 0) return;

    char mac[MAX_MAC_LEN] = {0};
    int pos = 24;
    while (pos + 2 <= len) {
        int opt = p[pos];
        int olen = p[pos + 1] * 8;
        if (olen <= 0 || pos + olen > len) break;
        if ((opt == 1 || opt == 2) && olen >= 8) {
            if (pd_mac_usable(p + pos + 2)) pd_format_mac(p + pos + 2, mac);
            break;
        }
        pos += olen;
    }
    if (!mac[0] && eth_src && pd_mac_text_valid(eth_src))
        snprintf(mac, sizeof(mac), "%s", eth_src);

    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(NULL, src6, mac[0] ? mac : NULL, 1);
    if (h) {
        pd_touch(h, PD_SRC_NDP, ts);
        if (mac[0] && !h->mac[0]) snprintf(h->mac, sizeof(h->mac), "%s", mac);
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* A question for the DNS. Makes no new host and changes no address: through a router come the
 * questions of other networks, all with its MAC address. */
static void pd_handle_dns_query(const unsigned char *p, int len, double ts, const char *src4, const char *eth_src) {
    char name[256];
    if (len < 17 || (p[2] & 0x80) || pd_u16(p + 4) != 1 || pd_dns_read_name(p, len, 12, name, sizeof(name)) < 0) return;
    pthread_mutex_lock(&g_pd_lock);
    const int i = eth_src && eth_src[0] ? pd_find_by_mac(eth_src) : -1;
    if (i >= 0 && (!src4 || !strcmp(g_pd_hosts[i].ip, src4))) {
        PassiveHost *h = &g_pd_hosts[i];
        const char *kind, *maker;
        iot_names_note(&g_pd_names[i], name, ts);
        if (iot_names_verdict(&g_pd_names[i], ts, &kind, &maker)) {
            pd_set_os(h, kind, 3);
            if (!h->model[0]) snprintf(h->model, sizeof(h->model), "%s", maker);
        }
    }
    pthread_mutex_unlock(&g_pd_lock);
}

/* ==================================================================
 *  UDP / IPv4 / IPv6 DAĞITIMI
 * ================================================================== */
static void pd_handle_udp(const unsigned char *u, int len, double ts,
                          const char *src4, const char *src6,
                          const char *eth_src) {
    if (len < 8) return;
    unsigned int sport = pd_u16(u), dport = pd_u16(u + 2);
    unsigned int ulen = pd_u16(u + 4);
    int plen = len - 8;
    if (ulen >= 8 && (int)ulen - 8 < plen) plen = (int)ulen - 8;
    if (plen <= 0) return;
    const unsigned char *p = u + 8;

    if (sport == 68 || dport == 68 || sport == 67 || dport == 67) {
        if (src4) pd_handle_dhcp(p, plen, ts, src4, eth_src);
    } else if (sport == 5353 || dport == 5353) {
        pd_handle_mdns(p, plen, ts, src4, src6, eth_src);
    } else if (sport == 1900 || dport == 1900) {
        pd_handle_ssdp(p, plen, ts, src4, src6, eth_src);
    } else if (sport == 137 || dport == 137) {
        if (src4) pd_handle_nbns(p, plen, ts, src4, eth_src);
    } else if (sport == 5355 || dport == 5355) {
        pd_handle_llmnr(p, plen, ts, src4, src6, eth_src);
    } else if (dport == 53) {
        pd_handle_dns_query(p, plen, ts, src4, eth_src);
    }
}

static void pd_handle_ipv4(const unsigned char *f, int off, int len, double ts,
                           const char *eth_src) {
    if (len < 20) return;
    const unsigned char *ip = f + off;
    int ver = ip[0] >> 4;
    int ihl = (ip[0] & 0x0F) * 4;
    if (ver != 4 || ihl < 20 || ihl > len) return;
    int tot = (int)pd_u16(ip + 2);
    if (tot < ihl) return;
    if (tot > len) tot = len;
    int frag = (int)pd_u16(ip + 6) & 0x1FFF;
    if (frag != 0) return;   /* sadece ilk parça */

    char sip[INET_ADDRSTRLEN] = {0}, dip[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, ip + 12, sip, sizeof(sip));
    inet_ntop(AF_INET, ip + 16, dip, sizeof(dip));

    int proto = ip[9];
    const unsigned char *l4 = ip + ihl;
    int l4len = tot - ihl;
    if (proto == 17) pd_handle_udp(l4, l4len, ts, sip, NULL, eth_src);
}

static void pd_handle_ipv6(const unsigned char *f, int off, int len, double ts,
                           const char *eth_src) {
    if (len < 40) return;
    const unsigned char *ip = f + off;
    if ((ip[0] >> 4) != 6) return;
    int plen = (int)pd_u16(ip + 4);
    int nh = ip[6];
    if (40 + plen > len) plen = len - 40;
    if (plen <= 0) return;

    char sip[INET6_ADDRSTRLEN] = {0}, dip[INET6_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET6, ip + 8, sip, sizeof(sip));
    inet_ntop(AF_INET6, ip + 24, dip, sizeof(dip));

    int pos = 40, end = 40 + plen;
    int guard = 0;
    /* Uzantı başlıklarını atla (hop-by-hop, routing, dest-opts, fragment) */
    while (guard++ < 8) {
        if (nh == 0 || nh == 43 || nh == 60) {
            if (pos + 2 > end) return;
            int hlen = (ip[pos + 1] + 1) * 8;
            if (hlen < 8 || pos + hlen > end) return;
            nh = ip[pos];
            pos += hlen;
        } else if (nh == 44) {
            if (pos + 8 > end) return;
            /* parçalı paketlerin ilk parçası haricini atla */
            int frag = (int)pd_u16(ip + pos + 2) & 0xFFF8;
            if (frag != 0) return;
            nh = ip[pos];
            pos += 8;
        } else {
            break;
        }
    }
    int l4len = end - pos;
    if (nh == 58) {
        pd_handle_icmpv6(ip + pos, l4len, ts, sip, eth_src);
    } else if (nh == 17) {
        pd_handle_udp(ip + pos, l4len, ts, NULL, sip, eth_src);
    }
}

/* ==================================================================
 *  HAM KARE GİRİŞİ
 * ================================================================== */
void passive_discovery_observe_frame(int datalink_type,
                                     const unsigned char *frame, int caplen,
                                     double ts) {
    if (!frame || caplen <= 0) return;
    if (!g_pd_inited) passive_discovery_init();
    if (!(ts > 0)) ts = (double)time(NULL);

    char src_mac[MAX_MAC_LEN] = {0};
    unsigned int ethertype = 0;
    int off = 0;

    if (datalink_type == PD_DLT_EN10MB) {
        if (caplen < 14) return;
        if (pd_mac_usable(frame + 6)) pd_format_mac(frame + 6, src_mac);
        ethertype = pd_u16(frame + 12);
        off = 14;
    } else if (datalink_type == PD_DLT_LINUX_SLL) {
        if (caplen < 16) return;
        int pkt_type = (int)pd_u16(frame + 0);
        int halen = (int)pd_u16(frame + 4);
        if (pkt_type != 4 && halen == 6 && pd_mac_usable(frame + 6))
            pd_format_mac(frame + 6, src_mac);
        ethertype = pd_u16(frame + 14);
        off = 16;
    } else if (datalink_type == PD_DLT_LINUX_SLL2) {
        if (caplen < 20) return;
        ethertype = pd_u16(frame + 0);
        int pkt_type = frame[10];
        int halen = frame[11];
        /* pkt_type == 4 (PACKET_OUTGOING) karelerde adres hedef MAC olabilir */
        if (pkt_type != 4 && halen == 6 && pd_mac_usable(frame + 12))
            pd_format_mac(frame + 12, src_mac);
        off = 20;
    } else {
        return;
    }

    /* 802.1Q / 802.1ad / QinQ etiketlerini soy (içerik ayrıştırma için) */
    int tags = 0;
    while ((ethertype == 0x8100 || ethertype == 0x88A8 || ethertype == 0x9100) &&
           caplen >= off + 4 && tags < 3) {
        ethertype = pd_u16(frame + off + 2);
        off += 4;
        tags++;
    }
    if (caplen <= off) return;

    if (ethertype == 0x0806) {
        pd_handle_arp(frame, off, caplen - off, ts, src_mac);
    } else if (ethertype == 0x0800) {
        pd_handle_ipv4(frame, off, caplen - off, ts, src_mac);
    } else if (ethertype == 0x86DD) {
        pd_handle_ipv6(frame, off, caplen - off, ts, src_mac);
    } else if (ethertype == 0x88CC) {
        pd_handle_lldp(frame, off, caplen - off, ts, src_mac);
    } else if (ethertype <= 1500 || ethertype == 0x2000) {
        /* 802.3 LLC/SNAP (CDP: OUI 00:00:0C, PID 0x2000) */
        int rem = caplen - off;
        if (ethertype <= 1500 && (int)ethertype < rem) rem = (int)ethertype;
        if (rem >= 8 && frame[off] == 0xAA && frame[off + 1] == 0xAA &&
            frame[off + 2] == 0x03) {
            unsigned int oui = ((unsigned int)frame[off + 3] << 16) |
                               ((unsigned int)frame[off + 4] << 8) |
                               (unsigned int)frame[off + 5];
            unsigned int pid = pd_u16(frame + off + 6);
            if (oui == 0x00000C && pid == 0x2000)
                pd_handle_cdp(frame + off + 8, rem - 8, ts, src_mac);
        }
    }
}

/* ==================================================================
 *  HAFİF ARKA PLAN PASİF KEŞİF DİNLEYİCİSİ
 *  SIPHON canlı pcap yakalama kapalıyken ARP/DHCP/mDNS/SSDP/NBNS/LLMNR/
 *  LLDP/CDP/NDP trafiğini dinler. Root/CAP_NET_RAW varsa çekirdek BPF
 *  filtreli AF_PACKET kullanır; yetki yoksa unprivileged mDNS/SSDP UDP
 *  multicast dinleyicisine düşer.
 * ================================================================== */
static atomic_int        g_pd_listener_run = 0;
static atomic_int        g_pd_ext_capture = 0;
static atomic_int        g_pd_iface_dirty = 0;
static int               g_pd_listener_started = 0;
static pthread_t         g_pd_listener_thr;
static pthread_mutex_t   g_pd_lcfg_lock = PTHREAD_MUTEX_INITIALIZER;
static char              g_pd_listener_iface[MAX_IFACE_LEN] = {0};

static int pd_open_raw_listener(const char *iface) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) return -1;

    /* Kernel BPF: yalnizca kesif protokollerini kabul et (ARP, LLDP, CDP,
     * ICMPv6 NDP ve UDP 67/68/137/1900/5353/5355). */
    static struct sock_filter k_bpf[] = {
        /* 0  */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 12),
        /* 1  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 36, 0),  /* ARP -> 38 */
        /* 2  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88cc, 35, 0),  /* LLDP -> 38 */
        /* 3  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 3, 0),   /* VLAN -> 7 */
        /* 4  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 5, 0),   /* IPv6 -> 10 */
        /* 5  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 13, 0),  /* IPv4 -> 19 */
        /* 6  */ BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 1500, 32, 31),   /* <=1500 CDP -> 38, else 39 */
        /* 7  */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 16),             /* VLAN inner */
        /* 8  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 29, 0),  /* -> 38 */
        /* 9  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88cc, 28, 29), /* -> 38 / 39 */
        /* 10 */ BPF_STMT(BPF_LD  | BPF_B | BPF_ABS, 20),             /* IPv6 NH */
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 26, 0),      /* ICMPv6 -> 38 */
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 26),      /* UDP -> 13 / 39 */
        /* 13 */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 56),             /* IPv6 UDP dport */
        /* 14 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 23, 0),    /* -> 38 */
        /* 15 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1900, 22, 0),    /* -> 38 */
        /* 16 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5355, 21, 0),    /* -> 38 */
        /* 17 */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 54),             /* IPv6 UDP sport */
        /* 18 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1900, 19, 20),   /* -> 38 / 39 */
        /* 19 */ BPF_STMT(BPF_LD  | BPF_B | BPF_ABS, 23),             /* IPv4 proto */
        /* 20 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 18),      /* UDP -> 21 / 39 */
        /* 21 */ BPF_STMT(BPF_LD  | BPF_H | BPF_ABS, 20),             /* IPv4 frag */
        /* 22 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x1fff, 16, 0), /* frag -> 39 */
        /* 23 */ BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 14),             /* X = IPv4 IHL */
        /* 24 */ BPF_STMT(BPF_LD  | BPF_H | BPF_IND, 14),             /* UDP sport */
        /* 25 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 12, 0),
        /* 26 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 68, 11, 0),
        /* 27 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 137, 10, 0),
        /* 28 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1900, 9, 0),
        /* 29 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 8, 0),
        /* 30 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5355, 7, 0),
        /* 31 */ BPF_STMT(BPF_LD  | BPF_H | BPF_IND, 16),             /* UDP dport */
        /* 32 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 5, 0),
        /* 33 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 68, 4, 0),
        /* 34 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 137, 3, 0),
        /* 35 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1900, 2, 0),
        /* 36 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 1, 0),
        /* 37 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5355, 0, 1),
        /* 38 */ BPF_STMT(BPF_RET | BPF_K, 4096),                     /* ACCEPT */
        /* 39 */ BPF_STMT(BPF_RET | BPF_K, 0),                        /* DROP */
    };
    struct sock_fprog fprog;
    fprog.len = (unsigned short)(sizeof(k_bpf) / sizeof(k_bpf[0]));
    fprog.filter = k_bpf;
    (void)setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog));

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (iface && iface[0] && strcmp(iface, "any") != 0) {
        unsigned int idx = if_nametoindex(iface);
        if (idx > 0) sll.sll_ifindex = (int)idx;
    }
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(fd);
        return -1;
    }
    /* Enable PACKET_MR_ALLMULTI so Wi-Fi/wired NICs deliver multicast mDNS/SSDP/LLMNR */
    if (sll.sll_ifindex > 0) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = sll.sll_ifindex;
        mreq.mr_type = PACKET_MR_ALLMULTI;
        (void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }
    int rcvbuf = 512 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return fd;
}

static int pd_open_mcast_udp(const char *mcast_ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET, mcast_ip, &mreq.imr_multiaddr) == 1) {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        (void)setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return fd;
}

static void pd_close_fd(int *fd) {
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static void *pd_listener_thread(void *arg) {
    (void)arg;
    int raw_fd = -1;
    int mdns_fd = -1;
    int ssdp_fd = -1;
    int raw_denied = 0;
    unsigned char buf[4096];

    while (atomic_load(&g_pd_listener_run)) {
        /* SIPHON canli pcap aktifken cift islem yapma: soketleri kapat ve bekle */
        if (atomic_load(&g_pd_ext_capture)) {
            pd_close_fd(&raw_fd);
            pd_close_fd(&mdns_fd);
            pd_close_fd(&ssdp_fd);
            platform_sleep_ms(200);
            continue;
        }

        if (atomic_exchange(&g_pd_iface_dirty, 0)) {
            pd_close_fd(&raw_fd);
            raw_denied = 0;
        }

        if (raw_fd < 0 && !raw_denied) {
            char cur_if[MAX_IFACE_LEN] = {0};
            pthread_mutex_lock(&g_pd_lcfg_lock);
            snprintf(cur_if, sizeof(cur_if), "%s", g_pd_listener_iface);
            pthread_mutex_unlock(&g_pd_lcfg_lock);
            raw_fd = pd_open_raw_listener(cur_if);
            if (raw_fd < 0 && (errno == EPERM || errno == EACCES)) {
                raw_denied = 1;
            }
        }

        if (raw_fd < 0 && raw_denied) {
            /* Unprivileged fallback: mDNS + SSDP multicast dinle */
            if (mdns_fd < 0) mdns_fd = pd_open_mcast_udp("224.0.0.251", 5353);
            if (ssdp_fd < 0) ssdp_fd = pd_open_mcast_udp("239.255.255.250", 1900);
        }

        struct pollfd pfds[3];
        int nfds = 0;
        int idx_raw = -1, idx_mdns = -1, idx_ssdp = -1;
        if (raw_fd >= 0) {
            idx_raw = nfds;
            pfds[nfds].fd = raw_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0;
            nfds++;
        } else {
            if (mdns_fd >= 0) {
                idx_mdns = nfds;
                pfds[nfds].fd = mdns_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0;
                nfds++;
            }
            if (ssdp_fd >= 0) {
                idx_ssdp = nfds;
                pfds[nfds].fd = ssdp_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0;
                nfds++;
            }
        }

        if (nfds == 0) {
            platform_sleep_ms(250);
            continue;
        }

        int pr = poll(pfds, (nfds_t)nfds, 200);
        if (pr <= 0) continue;

        double now_ts = (double)time(NULL);

        if (idx_raw >= 0 && (pfds[idx_raw].revents & POLLIN)) {
            for (int g = 0; g < 128; g++) {
                struct sockaddr_ll from;
                memset(&from, 0, sizeof(from));
                socklen_t flen = sizeof(from);
                ssize_t n = recvfrom(raw_fd, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&from, &flen);
                if (n <= 0) break;
                if (from.sll_pkttype == PACKET_OUTGOING) continue;
                passive_discovery_observe_frame(PD_DLT_EN10MB, buf, (int)n, now_ts);
            }
        }
        if (idx_mdns >= 0 && (pfds[idx_mdns].revents & POLLIN)) {
            for (int g = 0; g < 64; g++) {
                struct sockaddr_in sa;
                socklen_t slen = sizeof(sa);
                ssize_t n = recvfrom(mdns_fd, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&sa, &slen);
                if (n <= 0) break;
                char sip[INET_ADDRSTRLEN] = {0};
                if (!inet_ntop(AF_INET, &sa.sin_addr, sip, sizeof(sip))) continue;
                char mac[MAX_MAC_LEN] = {0};
                platform_get_mac_for_ip(sip, NULL, mac, sizeof(mac));
                pd_handle_mdns(buf, (int)n, now_ts, sip, NULL, mac[0] ? mac : NULL);
            }
        }
        if (idx_ssdp >= 0 && (pfds[idx_ssdp].revents & POLLIN)) {
            for (int g = 0; g < 64; g++) {
                struct sockaddr_in sa;
                socklen_t slen = sizeof(sa);
                ssize_t n = recvfrom(ssdp_fd, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&sa, &slen);
                if (n <= 0) break;
                char sip[INET_ADDRSTRLEN] = {0};
                if (!inet_ntop(AF_INET, &sa.sin_addr, sip, sizeof(sip))) continue;
                char mac[MAX_MAC_LEN] = {0};
                platform_get_mac_for_ip(sip, NULL, mac, sizeof(mac));
                pd_handle_ssdp(buf, (int)n, now_ts, sip, NULL, mac[0] ? mac : NULL);
            }
        }
    }

    pd_close_fd(&raw_fd);
    pd_close_fd(&mdns_fd);
    pd_close_fd(&ssdp_fd);
    return NULL;
}

void passive_discovery_start_listener(const char *iface) {
    passive_discovery_init();
    pthread_mutex_lock(&g_pd_lcfg_lock);
    snprintf(g_pd_listener_iface, sizeof(g_pd_listener_iface), "%s",
             (iface && iface[0]) ? iface : "");
    if (g_pd_listener_started) {
        pthread_mutex_unlock(&g_pd_lcfg_lock);
        atomic_store(&g_pd_iface_dirty, 1);
        return;
    }
    atomic_store(&g_pd_listener_run, 1);
    atomic_store(&g_pd_iface_dirty, 0);
    if (pthread_create(&g_pd_listener_thr, NULL, pd_listener_thread, NULL) == 0) {
        g_pd_listener_started = 1;
    } else {
        atomic_store(&g_pd_listener_run, 0);
    }
    pthread_mutex_unlock(&g_pd_lcfg_lock);
}

void passive_discovery_set_listener_iface(const char *iface) {
    pthread_mutex_lock(&g_pd_lcfg_lock);
    snprintf(g_pd_listener_iface, sizeof(g_pd_listener_iface), "%s",
             (iface && iface[0]) ? iface : "");
    pthread_mutex_unlock(&g_pd_lcfg_lock);
    atomic_store(&g_pd_iface_dirty, 1);
}

void passive_discovery_set_external_capture(int active) {
    atomic_store(&g_pd_ext_capture, active ? 1 : 0);
}

void passive_discovery_stop_listener(void) {
    pthread_mutex_lock(&g_pd_lcfg_lock);
    int started = g_pd_listener_started;
    g_pd_listener_started = 0;
    pthread_mutex_unlock(&g_pd_lcfg_lock);
    atomic_store(&g_pd_listener_run, 0);
    if (started) {
        pthread_join(g_pd_listener_thr, NULL);
    }
}

void passive_discovery_observe_udp(uint16_t port, const char *src_ip,
                                   const unsigned char *payload, int len, double ts) {
    if (!payload || len <= 0 || !src_ip || !src_ip[0]) return;
    if (ts <= 0.0) ts = (double)time(NULL);
    if (port == 5353)
        pd_handle_mdns(payload, len, ts, src_ip, NULL, NULL);
    else if (port == 1900)
        pd_handle_ssdp(payload, len, ts, src_ip, NULL, NULL);
    else if (port == 137)
        pd_handle_nbns(payload, len, ts, src_ip, NULL);
}

void passive_discovery_inject_hint(const char *ip, const char *mac,
                                   const char *hostname, const char *os_hint,
                                   const char *model, const char *service,
                                   int confidence, double ts) {
    if ((!ip || !ip[0]) && (!mac || !mac[0])) return;
    if (ts <= 0.0) ts = (double)time(NULL);
    pthread_mutex_lock(&g_pd_lock);
    PassiveHost *h = pd_get(ip, NULL, mac, 1);
    if (h) {
        h->last_seen = ts;
        if (hostname && hostname[0]) pd_set_hostname_ex(h, hostname, 1, 3);
        if (os_hint && os_hint[0])   pd_set_os(h, os_hint, confidence > 0 ? confidence : 3);
        if (model && model[0] && !h->model[0])
            pd_clean_copy(h->model, sizeof(h->model), model, strlen(model));
        if (service && service[0])   pd_add_service(h, service);
    }
    pthread_mutex_unlock(&g_pd_lock);
}
