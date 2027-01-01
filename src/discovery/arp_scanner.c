/*
 * arp_scanner.c — Native L2 Kesif Motoru (Sprint 1)
 *
 * - Ham AF_PACKET / ETH_P_ARP sweep: ping/popen YOK, /proc/net/arp YOK.
 * - CIDR / tek hedef destegi (/16 .. /32), ayarlanabilir hiz limiti (pps).
 * - Pasif coklu protokol kesfi (passive_discovery) sonuclariyla birlestirme.
 * - OUI tabanli uretici + DHCP/mDNS/SSDP/LLDP sinyaliyle cihaz siniflandirma.
 */
#include "arp_scanner.h"
#include "networks.h"
#include "hands_off.h"
#include "passive_discovery.h"
#include "oui_db.h"
#include "storage.h"
#include "notifier.h"
#include "demo.h"
#include "warden.h"
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ========== Global State ========== */
static ScanResults g_results;
static platform_mutex_t g_results_lock;
static ScanLog g_log;
static platform_mutex_t g_log_lock;
static int g_initialized = 0;
static atomic_int g_auto_scan_running = 0;
static atomic_int g_auto_scan_alive = 0;
static atomic_int g_scanner_stopping = 0;
static atomic_int g_profiler_running = 0;
static atomic_int g_profiler_alive = 0;
static atomic_llong g_profiler_last_end_ts = 0;
static int g_scan_interval = SCAN_INTERVAL;

#define PROF_CACHE_MAX     256
#define PROF_COOLDOWN_SEC  120
#define PROF_MAX_TARGETS   32

typedef struct {
    char   ip[MAX_IP_LEN];
    time_t last_ts;
} ProfCacheEntry;

static ProfCacheEntry  g_prof_cache[PROF_CACHE_MAX];
static int             g_prof_cache_n = 0;
static pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    char ips[PROF_MAX_TARGETS][MAX_IP_LEN];
    int  count;
    char gateway_ip[MAX_IP_LEN];
    char local_ip[MAX_IP_LEN];
} AutoProfJob;

static void scanner_trigger_auto_profile(const Device *devs, int count,
                                         const char *gateway_ip, const char *local_ip,
                                         time_t now);

/* Kesif yapilandirmasi (g_results_lock altinda korunur) */
static char g_cfg_iface[MAX_IFACE_LEN] = {0};
static char g_cfg_cidr[64] = {0};
static int  g_cfg_pps = 300;
static int  g_cfg_pps_custom = 0;
static ScanStats g_last_stats;

#define ARP_MAX_HOSTS             65536
#define ARP_DEFAULT_PPS_WIRED     300
#define ARP_DEFAULT_PPS_WIRELESS  150
#define ARP_TAIL_WAIT_WIRED_MS    1000
#define ARP_TAIL_WAIT_WIRELESS_MS 1400
#define ARP_INTER_ROUND_WIRED_MS  250
#define ARP_INTER_ROUND_WIRELESS_MS 400
#define ARP_PPS_MIN               50
#define ARP_PPS_MAX               20000
#define ARP_FRAME_LEN             60
#define PTR_CACHE_SIZE            512
#define PTR_CACHE_TTL_SEC         600
#define PTR_BUDGET_MS             150
#define PTR_MAX_QUERIES_PER_SCAN  64

/* ========== Log ========== */
void scanner_log(const char *fmt, ...) {
    platform_mutex_lock(&g_log_lock);
    char buf[256];
    char time_str[16];
    time_now_hms(time_str, sizeof(time_str));
    va_list args;
    va_start(args, fmt);
    int prefix_len = snprintf(buf, sizeof(buf), "[%s] ", time_str);
    if (prefix_len < 0) prefix_len = 0;
    if (prefix_len > (int)sizeof(buf) - 1) prefix_len = (int)sizeof(buf) - 1;
    vsnprintf(buf + prefix_len, sizeof(buf) - (size_t)prefix_len, fmt, args);
    va_end(args);
    int idx = g_log.write_idx % MAX_SCAN_LOG_LINES;
    strncpy(g_log.lines[idx], buf, 255);
    g_log.lines[idx][255] = '\0';
    g_log.write_idx++;
    if (g_log.count < MAX_SCAN_LOG_LINES) g_log.count++;
    platform_mutex_unlock(&g_log_lock);
}

void scanner_get_log(ScanLog *out) {
    if (!out) return;
    if (!g_initialized) {
        memset(out, 0, sizeof(ScanLog));
        return;
    }
    platform_mutex_lock(&g_log_lock);
    memcpy(out, &g_log, sizeof(ScanLog));
    platform_mutex_unlock(&g_log_lock);
}

/* ========== OUI (offline, kucuk gomulu tablo) ========== */
typedef struct {
    const char *prefix;   /* "AA:BB:CC" */
    const char *vendor;
    const char *hint;     /* NULL veya cihaz tipi ipucu */
} OuiEntry;

static const OuiEntry k_oui[] = {
    /* Apple */
    {"00:03:93", "Apple Inc.", "Apple/iOS"}, {"00:0A:27", "Apple Inc.", "Apple/iOS"},
    {"00:0A:95", "Apple Inc.", "Apple/iOS"}, {"00:1B:63", "Apple Inc.", "Apple/iOS"},
    {"00:1E:C2", "Apple Inc.", "Apple/iOS"}, {"00:23:12", "Apple Inc.", "Apple/iOS"},
    {"00:25:00", "Apple Inc.", "Apple/iOS"}, {"00:26:08", "Apple Inc.", "Apple/iOS"},
    {"3C:07:54", "Apple Inc.", "Apple/iOS"}, {"A4:83:E7", "Apple Inc.", "Apple/iOS"},
    {"F0:18:98", "Apple Inc.", "Apple/iOS"}, {"A8:5C:2C", "Apple Inc.", "Apple/iOS"},
    {"70:3A:CB", "Apple Inc.", "Apple/iOS"}, {"DC:A9:04", "Apple Inc.", "Apple/iOS"},
    {"F0:99:B6", "Apple Inc.", "Apple/iOS"}, {"84:FC:FE", "Apple Inc.", "Apple/iOS"},
    /* Telefon / tablet ureticileri */
    {"64:CC:2E", "Xiaomi Communications", "Android"},
    {"28:6C:07", "Xiaomi Communications", "Android"},
    {"50:8F:4C", "Xiaomi Communications", "Android"},
    {"78:11:DC", "Xiaomi Communications", "Android"},
    {"8C:BE:BE", "Xiaomi Communications", "Android"},
    {"F0:B4:29", "Xiaomi Communications", "Android"},
    {"98:FA:E3", "Xiaomi Communications", "Android"},
    {"00:12:FB", "Samsung Electronics", "Android"},
    {"00:16:32", "Samsung Electronics", "Android"},
    {"00:1D:25", "Samsung Electronics", "Android"},
    {"08:37:3D", "Samsung Electronics", "Android"},
    {"8C:79:F5", "Samsung Electronics", NULL},
    {"78:1F:DB", "Samsung Electronics", "Android"},
    {"94:35:0A", "Samsung Electronics", "Android"},
    {"E4:40:E2", "Samsung Electronics", "Android"},
    {"00:E0:FC", "Huawei Technologies", "Android"},
    {"28:6E:D4", "Huawei Technologies", "Android"},
    {"48:DB:50", "Huawei Technologies", "Android"},
    {"70:72:3C", "Huawei Technologies", "Android"},
    {"88:53:2E", "Huawei Technologies", "Android"},
    {"AC:E2:15", "Huawei Technologies", "Android"},
    {"3C:5A:B4", "Google LLC", "Android"},
    {"54:60:09", "Google LLC", "Android"},
    {"F4:F5:D8", "Google LLC", "Android"},
    {"1C:F2:9A", "Google LLC", "Android"},
    {"94:EB:CD", "Google LLC", "Android"},
    /* PC / NIC ureticileri */
    {"00:14:22", "Dell Inc.", "Windows"}, {"00:21:9B", "Dell Inc.", "Windows"},
    {"B8:2A:72", "Dell Inc.", "Windows"}, {"F8:B1:56", "Dell Inc.", "Windows"},
    {"18:03:73", "Dell Inc.", "Windows"}, {"24:B6:FD", "Dell Inc.", "Windows"},
    {"00:1E:0B", "HP Inc.", "Windows"}, {"3C:D9:2B", "HP Inc.", "Windows"},
    {"70:5A:0F", "HP Inc.", "Windows"}, {"94:57:A5", "HP Inc.", "Windows"},
    {"A0:D3:C1", "HP Inc.", "Windows"}, {"F4:CE:46", "HP Inc.", "Windows"},
    {"00:1B:21", "Intel Corporation", NULL}, {"00:1E:64", "Intel Corporation", NULL},
    {"3C:97:0E", "Intel Corporation", NULL}, {"8C:16:45", "Intel Corporation", NULL},
    {"A4:BB:6D", "Intel Corporation", NULL}, {"F8:16:54", "Intel Corporation", NULL},
    {"68:17:29", "Intel Corporation", NULL}, {"7C:7A:91", "Intel Corporation", NULL},
    {"00:1B:FC", "ASUSTek Computer", "Windows"},
    {"2C:FD:A1", "ASUSTek Computer", "Windows"},
    {"04:D4:C4", "ASUSTek Computer", "Windows"},
    /* Gomulu / IoT */
    {"24:0A:C4", "Espressif Inc.", "IoT"},
    {"30:AE:A4", "Espressif Inc.", "IoT"},
    {"3C:61:05", "Espressif Inc.", "IoT"},
    {"84:CC:A8", "Espressif Inc.", "IoT"},
    {"A4:CF:12", "Espressif Inc.", "IoT"},
    {"B4:E6:2D", "Espressif Inc.", "IoT"},
    {"C4:4F:33", "Espressif Inc.", "IoT"},
    {"D8:BF:C0", "Espressif Inc.", "IoT"},
    {"EC:FA:BC", "Espressif Inc.", "IoT"},
    {"B8:27:EB", "Raspberry Pi Foundation", "Linux"},
    {"DC:A6:32", "Raspberry Pi Trading", "Linux"},
    {"E4:5F:01", "Raspberry Pi Trading", "Linux"},
    {"28:CD:C1", "Raspberry Pi Trading", "Linux"},
    {"D8:3A:DD", "Raspberry Pi Trading", "Linux"},
    /* Kameralar */
    {"44:19:B6", "Hangzhou Hikvision", "IP Kamera"},
    {"54:C4:15", "Hangzhou Hikvision", "IP Kamera"},
    {"4C:BD:8F", "Hangzhou Hikvision", "IP Kamera"},
    {"8C:E7:48", "Hangzhou Hikvision", "IP Kamera"},
    {"A4:14:37", "Hangzhou Hikvision", "IP Kamera"},
    {"BC:AD:28", "Hangzhou Hikvision", "IP Kamera"},
    {"C0:56:E3", "Hangzhou Hikvision", "IP Kamera"},
    {"C4:2F:90", "Hangzhou Hikvision", "IP Kamera"},
    {"3C:EF:8C", "Dahua Technology", "IP Kamera"},
    {"4C:11:BF", "Dahua Technology", "IP Kamera"},
    {"90:02:A9", "Dahua Technology", "IP Kamera"},
    {"A0:BD:1D", "Dahua Technology", "IP Kamera"},
    {"B4:4C:3B", "Dahua Technology", "IP Kamera"},
    {"E0:50:8B", "Dahua Technology", "IP Kamera"},
    {"00:40:8C", "Axis Communications", "IP Kamera"},
    {"AC:CC:8E", "Axis Communications", "IP Kamera"},
    {"B8:A4:4F", "Axis Communications", "IP Kamera"},
    /* Yazicilar */
    {"00:00:85", "Canon Inc.", "Printer"}, {"00:17:A4", "Canon Inc.", "Printer"},
    {"2C:9E:FC", "Canon Inc.", "Printer"}, {"88:87:17", "Canon Inc.", "Printer"},
    {"B4:08:32", "Canon Inc.", "Printer"},
    {"00:00:48", "Seiko Epson", "Printer"}, {"00:26:AB", "Seiko Epson", "Printer"},
    {"44:D2:44", "Seiko Epson", "Printer"}, {"64:EB:8C", "Seiko Epson", "Printer"},
    {"A4:EE:57", "Seiko Epson", "Printer"},
    {"00:1B:A9", "Brother Industries", "Printer"},
    {"00:80:77", "Brother Industries", "Printer"},
    {"30:05:5C", "Brother Industries", "Printer"},
    {"3C:2A:F4", "Brother Industries", "Printer"},
    /* Ag altyapisi */
    {"00:00:0C", "Cisco Systems", NULL}, {"00:1A:A1", "Cisco Systems", NULL},
    {"00:1E:13", "Cisco Systems", NULL}, {"00:24:97", "Cisco Systems", NULL},
    {"58:AC:78", "Cisco Systems", NULL}, {"70:6B:B9", "Cisco Systems", NULL},
    {"00:15:6D", "Ubiquiti Inc.", NULL}, {"04:18:D6", "Ubiquiti Inc.", NULL},
    {"24:A4:3C", "Ubiquiti Inc.", NULL}, {"44:D9:E7", "Ubiquiti Inc.", NULL},
    {"68:D7:9A", "Ubiquiti Inc.", NULL}, {"74:83:C2", "Ubiquiti Inc.", NULL},
    {"78:8A:20", "Ubiquiti Inc.", NULL}, {"80:2A:A8", "Ubiquiti Inc.", NULL},
    {"B4:FB:E4", "Ubiquiti Inc.", NULL}, {"F0:9F:C2", "Ubiquiti Inc.", NULL},
    {"00:0C:42", "MikroTik", NULL}, {"4C:5E:0C", "MikroTik", NULL},
    {"64:D1:54", "MikroTik", NULL}, {"74:4D:28", "MikroTik", NULL},
    {"B8:69:F4", "MikroTik", NULL}, {"CC:2D:E0", "MikroTik", NULL},
    {"D4:CA:6D", "MikroTik", NULL}, {"E4:8D:8C", "MikroTik", NULL},
    {"00:1D:0F", "TP-Link", NULL}, {"14:CC:20", "TP-Link", NULL},
    {"50:C7:BF", "TP-Link", NULL}, {"60:32:B1", "TP-Link", NULL},
    {"98:DA:C4", "TP-Link", NULL}, {"A4:2B:B0", "TP-Link", NULL},
    {"B0:4E:26", "TP-Link", NULL}, {"C0:25:E9", "TP-Link", NULL},
    {"EC:08:6B", "TP-Link", NULL}, {"F4:EC:38", "TP-Link", NULL},
    {"00:09:AB", "NETGEAR", NULL}, {"00:14:6C", "NETGEAR", NULL},
    {"20:4E:7F", "NETGEAR", NULL}, {"2C:30:33", "NETGEAR", NULL},
    {"44:94:FC", "NETGEAR", NULL}, {"A0:04:60", "NETGEAR", NULL},
    {"C0:3F:0E", "NETGEAR", NULL}, {"E0:46:9A", "NETGEAR", NULL},
    /* Sanallastirma */
    {"00:50:56", "VMware Inc.", "Sanal Makine"},
    {"00:0C:29", "VMware Inc.", "Sanal Makine"},
    {"00:05:69", "VMware Inc.", "Sanal Makine"},
    {"52:54:00", "QEMU / KVM", "Sanal Makine"},
    {"08:00:27", "Oracle VirtualBox", "Sanal Makine"},
    {"00:15:5D", "Microsoft Hyper-V", "Sanal Makine"},
    {"00:16:3E", "Xen Virtual", "Sanal Makine"},
};

static void scanner_oui_lookup(const char *mac, char *vendor, size_t vendor_len,
                               char *hint, size_t hint_len) {
    if (vendor && vendor_len) vendor[0] = '\0';
    if (hint && hint_len) hint[0] = '\0';
    if (!mac || strlen(mac) < 8) return;

    /* 1) Full 39k+ offline IEEE OUI database (O(log N) binary search) */
    char vbuf[MAX_VENDOR_LEN] = "";
    if (oui_lookup(mac, vbuf, sizeof(vbuf)) == 0 && vbuf[0]) {
        if (vendor && vendor_len) snprintf(vendor, vendor_len, "%s", vbuf);
        const char *gh = oui_guess_device_type(vbuf);
        if (hint && hint_len && gh) snprintf(hint, hint_len, "%s", gh);
        return;
    }

    /* 2) Fallback small built-in table */
    const size_t n = sizeof(k_oui) / sizeof(k_oui[0]);
    for (size_t i = 0; i < n; i++) {
        if (strncasecmp(mac, k_oui[i].prefix, 8) == 0) {
            if (vendor && vendor_len)
                snprintf(vendor, vendor_len, "%s", k_oui[i].vendor);
            if (hint && hint_len && k_oui[i].hint)
                snprintf(hint, hint_len, "%s", k_oui[i].hint);
            return;
        }
    }
    unsigned int b0 = 0;
    if (sscanf(mac, "%x", &b0) == 1) {
        if (b0 & 0x02) {
            if (vendor && vendor_len)
                snprintf(vendor, vendor_len, "Private / Randomized MAC");
        } else if (vendor && vendor_len) {
            snprintf(vendor, vendor_len, "Unknown");
        }
    }
}

/* ========== Yardimcilar ========== */
static void set_str(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, n, "%s", src);
}

static int parse_mac(const char *s, unsigned char mac[6]) {
    unsigned int v[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
                     &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) {
        if (v[i] > 255) return -1;
        mac[i] = (unsigned char)v[i];
    }
    return 0;
}

static int mac_usable(const unsigned char mac[6]) {
    static const unsigned char zero[6] = {0};
    if (memcmp(mac, zero, 6) == 0) return 0;
    if (mac[0] & 0x01) return 0;   /* multicast / broadcast */
    return 1;
}

static void format_mac(const unsigned char mac[6], char *out, size_t out_len) {
    snprintf(out, out_len, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void u32_to_ip(uint32_t host_order, char *out, size_t out_len) {
    struct in_addr a;
    a.s_addr = htonl(host_order);
    if (!inet_ntop(AF_INET, &a, out, (socklen_t)out_len) && out_len) out[0] = '\0';
}

static int ip_to_u32(const char *ip, uint32_t *out) {
    struct in_addr a;
    if (!ip || inet_pton(AF_INET, ip, &a) != 1) return -1;
    *out = ntohl(a.s_addr);
    return 0;
}

static int is_ipv6_text(const char *s) {
    return s && strchr(s, ':') != NULL;
}

/* ========== Siniflandirma ========== */
static int type_is_informative(const char *t) {
    return t && t[0] && strcmp(t, "Bilinmeyen") != 0;
}

static int vendor_is_generic(const char *v) {
    if (!v || !v[0]) return 1;
    return strcmp(v, "Unknown") == 0 ||
           strcmp(v, "Bilinmiyor") == 0 ||
           strcmp(v, "Private / Randomized MAC") == 0 ||
           strcmp(v, "Rastgele MAC (LAA)") == 0;
}

static void set_type(Device *d, const char *type) {
    if (!d || !type) return;
    snprintf(d->type, sizeof(d->type), "%s", type);
}

static int scanner_is_uuid_or_garbage_hostname(const char *s) {
    if (!s || !s[0]) return 1;
    if (!strncasecmp(s, "uuid:", 5) || !strncasecmp(s, "urn:uuid:", 9)) return 1;
    if (strcasestr(s, ".in-addr.arpa") || strcasestr(s, ".ip6.arpa")) return 1;
    size_t n = strlen(s);
    if (n > 6 && strcasecmp(s + n - 6, ".local") == 0) n -= 6;
    if (n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') {
        int ok = 1;
        for (size_t i = 0; i < 36; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) continue;
            if (!isxdigit((unsigned char)s[i])) { ok = 0; break; }
        }
        if (ok) return 1;
    }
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
    return (other_cnt == 0 && hex_cnt >= 20 && digit_cnt >= 3 && alpha_hex >= 3);
}

static void scanner_fill_local_hostname(Device *d) {
    if (!d) return;
    char host[MAX_HOSTNAME_LEN] = "";
    if (gethostname(host, sizeof(host) - 1) == 0) {
        host[sizeof(host) - 1] = '\0';
        char *dot = strchr(host, '.');
        if (dot && (strcasecmp(dot, ".local") == 0 || strcasecmp(dot, ".localdomain") == 0))
            *dot = '\0';
        if (host[0] && strcasecmp(host, "localhost") != 0 &&
            !scanner_is_uuid_or_garbage_hostname(host)) {
            set_str(d->hostname, sizeof(d->hostname), host);
        }
    }
}

static int vendor_is_pc_hardware(const char *v) {
    if (!v || !v[0]) return 0;
    return strcasestr(v, "micro-star") != NULL ||
           strcasestr(v, "giga-byte") != NULL ||
           strcasestr(v, "asrock") != NULL ||
           strcasestr(v, "intel") != NULL ||
           strcasestr(v, "realtek") != NULL ||
           strcasestr(v, "dell") != NULL ||
           strcasestr(v, "lenovo") != NULL ||
           strcasestr(v, "hp inc") != NULL ||
           strcasestr(v, "hewlett packard") != NULL ||
           strcasestr(v, "asustek") != NULL ||
           strcasestr(v, "acer") != NULL;
}

static const char *type_from_os_hint(const char *hint) {
    if (!hint || !hint[0]) return NULL;
    if (strcasestr(hint, "workstation") || strcasestr(hint, "pc") ||
        strcasestr(hint, "bilgisayar") || strcasestr(hint, "computer")) return "Bilgisayar";
    if (strcasestr(hint, "virtual")) return "Sanal Makine";
    if (strcasestr(hint, "nas") || strcasestr(hint, "storage")) return "NAS";
    if (strcasestr(hint, "apple")) return "Apple/iOS";
    if (strcasestr(hint, "android") || strcasestr(hint, "mobile") ||
        strcasestr(hint, "mobil")) return "Android";
    if (strcasestr(hint, "windows")) return "Windows";
    if (strcasestr(hint, "linux")) return "Linux";
    if (strcasestr(hint, "camera") || strcasestr(hint, "kamera")) return "IP Kamera";
    if (strcasestr(hint, "printer") || strcasestr(hint, "yazici")) return "Printer";
    if (strcasestr(hint, "switch")) return "Switch";
    if (strcasestr(hint, "router") || strcasestr(hint, "network / ap")) return "Router/Gateway";
    if (strcasestr(hint, "media") || strcasestr(hint, "tv")) return "IoT / Media";
    if (strcasestr(hint, "iot") || strcasestr(hint, "embedded")) return "IoT";
    return NULL;
}

static void type_from_hostname(Device *d) {
    const char *h = d->hostname;
    if (!h || !h[0]) return;
    if (strcasestr(h, "iphone") || strcasestr(h, "ipad") || strcasestr(h, "ipod") ||
        strcasestr(h, "macbook") || strcasestr(h, "imac")) {
        set_type(d, "Apple/iOS");
    } else if (strcasestr(h, "android") || strcasestr(h, "pixel") ||
               strcasestr(h, "galaxy") || strcasestr(h, "redmi") ||
               strcasestr(h, "mi-") || strcasestr(h, "sm-")) {
        set_type(d, "Android");
    } else if (strcasestr(h, "desktop-") || strcasestr(h, "laptop-") ||
               strcasestr(h, "win-") || strcasestr(h, "windows")) {
        set_type(d, "Windows");
    } else if (strcasestr(h, "printer") || strcasestr(h, "laserjet") ||
               strcasestr(h, "officejet") || strcasestr(h, "epson") ||
               strcasestr(h, "canon") || strcasestr(h, "brother")) {
        set_type(d, "Printer");
    } else if (strcasestr(h, "cam") || strcasestr(h, "ipc") ||
               strcasestr(h, "hikvision") || strcasestr(h, "dahua")) {
        set_type(d, "IP Kamera");
    } else if (strcasestr(h, "switch") || strcasestr(h, "sw-")) {
        set_type(d, "Switch");
    }
}

static void type_from_vendor(Device *d) {
    const char *v = d->vendor;
    if (vendor_is_generic(v))
        return;
    char hint[32] = {0};
    scanner_oui_lookup(d->mac, NULL, 0, hint, sizeof(hint));
    const char *t = type_from_os_hint(hint);
    if (t) { set_type(d, t); return; }
    if (strcasestr(v, "apple")) set_type(d, "Apple/iOS");
    else if (strcasestr(v, "micro-star") || strcasestr(v, "giga-byte") ||
             strcasestr(v, "asrock") || strcasestr(v, "intel") ||
             strcasestr(v, "realtek") || strcasestr(v, "acer") ||
             strcasestr(v, "dell") || strcasestr(v, "hp inc") ||
             strcasestr(v, "asustek") || strcasestr(v, "lenovo"))
        set_type(d, "Bilgisayar");
    else if (strcasestr(v, "vmware") || strcasestr(v, "qemu") ||
             strcasestr(v, "proxmox") || strcasestr(v, "virtualbox"))
        set_type(d, "Sanal Makine");
    else if (strcasestr(v, "synology") || strcasestr(v, "qnap"))
        set_type(d, "NAS");
    else if (strcasestr(v, "dreame") || strcasestr(v, "roborock") ||
             strcasestr(v, "tuya") || strcasestr(v, "espressif") ||
             strcasestr(v, "sonos") || strcasestr(v, "raspberry"))
        set_type(d, "IoT");
    else if (strcasestr(v, "samsung") || strcasestr(v, "xiaomi") ||
             strcasestr(v, "huawei") || strcasestr(v, "google"))
        set_type(d, "Android");
    else if (strcasestr(v, "hikvision") || strcasestr(v, "dahua") ||
             strcasestr(v, "axis")) set_type(d, "IP Kamera");
    else if (strcasestr(v, "canon") || strcasestr(v, "epson") ||
             strcasestr(v, "brother")) set_type(d, "Printer");
}

void scanner_classify_device(Device *d, const char *gateway_ip, const char *local_ip) {
    if (!d) return;
    if (gateway_ip && gateway_ip[0] && strcmp(d->ip, gateway_ip) == 0) {
        d->is_gateway = 1;
        d->is_local = 0;
        d->risk = RISK_NONE;
        set_type(d, "Router/Gateway");
        if (!d->vendor[0]) scanner_oui_lookup(d->mac, d->vendor, sizeof(d->vendor), NULL, 0);
        return;
    }
    if (local_ip && local_ip[0] && strcmp(d->ip, local_ip) == 0) {
        d->is_local = 1;
        d->is_gateway = 0;
        d->risk = RISK_NONE;
        if (!type_is_informative(d->type)) set_type(d, "Bilgisayar");
        if (!d->vendor[0]) scanner_oui_lookup(d->mac, d->vendor, sizeof(d->vendor), NULL, 0);
        if (!d->hostname[0] || scanner_is_uuid_or_garbage_hostname(d->hostname))
            scanner_fill_local_hostname(d);
        return;
    }
    if (d->hostname[0] && scanner_is_uuid_or_garbage_hostname(d->hostname))
        d->hostname[0] = '\0';
    if (vendor_is_pc_hardware(d->vendor) &&
        (strcmp(d->type, "Android") == 0 || strcmp(d->type, "Mobil") == 0)) {
        set_type(d, "Bilgisayar");
    }
    if (vendor_is_generic(d->vendor)) {
        char hint[32] = {0};
        char oui_v[MAX_VENDOR_LEN] = {0};
        scanner_oui_lookup(d->mac, oui_v, sizeof(oui_v), hint, sizeof(hint));
        if (!d->vendor[0] || !vendor_is_generic(oui_v))
            set_str(d->vendor, sizeof(d->vendor), oui_v);
        const char *t = type_from_os_hint(hint);
        if (t && !type_is_informative(d->type)) set_type(d, t);
    }
    if (!type_is_informative(d->type)) type_from_hostname(d);
    if (!type_is_informative(d->type)) type_from_vendor(d);
    if (!type_is_informative(d->type)) set_type(d, "Bilinmeyen");
    if (d->risk == RISK_NONE && strcmp(d->type, "Bilinmeyen") == 0)
        d->risk = RISK_LOW;
}

/* ========== Pasif Kesif Bilgisini Device'a Uygula ========== */
static void apply_passive_host(Device *d, const PassiveHost *h,
                               const char *gateway_ip, const char *local_ip) {
    if (!d || !h) return;
    if (h->hostname[0] && !scanner_is_uuid_or_garbage_hostname(h->hostname) &&
        (!d->hostname[0] || scanner_is_uuid_or_garbage_hostname(d->hostname))) {
        set_str(d->hostname, sizeof(d->hostname), h->hostname);
    }
    if (h->os_hint[0] && !type_is_informative(d->type)) {
        const char *t = type_from_os_hint(h->os_hint);
        if (t && !strcmp(t, "Apple/iOS") && h->os_confidence <= 2 && (strstr(h->services, "mdns:_airplay") || strstr(h->services, "mdns:_raop")) &&
            !vendor_is_generic(d->vendor) && !strcasestr(d->vendor, "apple")) t = "IoT / Media";
        if (t && !(vendor_is_pc_hardware(d->vendor) &&
                   (strcmp(t, "Android") == 0 || strcmp(t, "Mobil") == 0))) {
            set_type(d, t);
        }
    }
    /* Servis/model ipuclari (os_hint bos kaldiysa) */
    if (!type_is_informative(d->type) && h->services[0]) {
        const char *sv = h->services;
        if (strstr(sv, "mdns:_adb")) set_type(d, "Android");
        else if (strstr(sv, "mdns:_airplay") || strstr(sv, "mdns:_raop"))      /* televisions and speakers speak it, too */
            set_type(d, vendor_is_generic(d->vendor) || strcasestr(d->vendor, "apple") ? "Apple/iOS" : "IoT / Media");
        else if (strstr(sv, "mdns:_ipp") || strstr(sv, "mdns:_printer") ||
                 strstr(sv, "mdns:_pdl-datastream")) set_type(d, "Printer");
        else if (strstr(sv, "mdns:_rtsp") || strstr(sv, "mdns:_camera") ||
                 strstr(sv, "mdns:_onvif")) set_type(d, "IP Kamera");
        else if (strstr(sv, "mdns:_googlecast") || strstr(sv, "ssdp:"))
            set_type(d, "IoT");
    }
    if (!type_is_informative(d->type) && h->vendor_class[0]) {
        const char *vc = h->vendor_class;
        if (strcasestr(vc, "android")) set_type(d, "Android");
        else if (strcasestr(vc, "msft") || strcasestr(vc, "microsoft"))
            set_type(d, "Windows");
        else if (strcasestr(vc, "apple") || strcasestr(vc, "iphone") ||
                 strcasestr(vc, "ipad")) set_type(d, "Apple/iOS");
        else if (strcasestr(vc, "hikvision") || strcasestr(vc, "dahua") ||
                 strcasestr(vc, "camera")) set_type(d, "IP Kamera");
        else if (strcasestr(vc, "printer") || strcasestr(vc, "canon") ||
                 strcasestr(vc, "epson") || strcasestr(vc, "brother") ||
                 strcasestr(vc, "laserjet")) set_type(d, "Printer");
        else if (strcasestr(vc, "udhcp") || strcasestr(vc, "dhcpcd") ||
                 strcasestr(vc, "linux")) set_type(d, "Linux");
    }
    if (!type_is_informative(d->type) && h->model[0]) {
        const char *m = h->model;
        if (strcasestr(m, "iphone") || strcasestr(m, "ipad") ||
            strcasestr(m, "apple tv") || strcasestr(m, "homepod"))
            set_type(d, "Apple/iOS");
        else if (strcasestr(m, "android")) set_type(d, "Android");
        else if (strcasestr(m, "windows")) set_type(d, "Windows");
        else if (strcasestr(m, "camera") || strcasestr(m, "hikvision") ||
                 strcasestr(m, "dahua") || strcasestr(m, "axis"))
            set_type(d, "IP Kamera");
        else if (strcasestr(m, "printer") || strcasestr(m, "epson") ||
                 strcasestr(m, "canon") || strcasestr(m, "brother"))
            set_type(d, "Printer");
        else if (strcasestr(m, "linux")) set_type(d, "Linux");
    }
    /* Vendor bos/anonimse pasif sinyallerden doldur */
    if (vendor_is_generic(d->vendor) || !strcasecmp(d->vendor, "Espressif Inc.")) {      /* the maker of the chip, not of the lamp */
        if (!vendor_is_generic(d->vendor)) { if (h->model[0]) set_str(d->vendor, sizeof(d->vendor), h->model); }
        else if (h->vendor_class[0] && h->model[0])
            set_str(d->vendor, sizeof(d->vendor), h->model);
        else if (h->vendor_class[0])
            set_str(d->vendor, sizeof(d->vendor), h->vendor_class);
        else if (strstr(d->type, "Apple")) set_str(d->vendor, sizeof(d->vendor), "Apple Inc.");
        else if (strstr(d->type, "Printer") || strstr(d->type, "IP Kamera")) {
            if (h->model[0]) set_str(d->vendor, sizeof(d->vendor), h->model);
        } else if (h->switch_name[0] || h->model[0]) {
            const char *m = h->model[0] ? h->model : h->switch_name;
            set_str(d->vendor, sizeof(d->vendor), m);
        }
    }
    scanner_classify_device(d, gateway_ip, local_ip);
    if (h->os_hint[0] && !type_is_informative(d->type)) {
        /* classify sonrasi da bos kalmasin */
        const char *t = type_from_os_hint(h->os_hint);
        if (t) set_type(d, t);
    }
}

/* ========== CIDR / Hedef Listesi ========== */
/* "x.x.x.x" tek hedef; "a.b.c.d/p" subnet. Host listesi host byte order. */
static int parse_target_spec(const char *spec, uint32_t *hosts, int max_hosts,
                             int *count, char *range_out, size_t range_len) {
    if (!spec || !spec[0] || !hosts || !count) return -1;
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%s", spec);
    char *slash = strchr(tmp, '/');
    uint32_t ip_h = 0;
    if (!slash) {
        if (ip_to_u32(tmp, &ip_h) != 0) return -1;
        if (max_hosts < 1) return -1;
        hosts[0] = ip_h;
        *count = 1;
        if (range_out)
            snprintf(range_out, range_len, "%s/32", tmp);
        return 0;
    }
    *slash = '\0';
    int prefix = atoi(slash + 1);
    if (prefix < 16 || prefix > 32) return -1;
    if (ip_to_u32(tmp, &ip_h) != 0) return -1;
    uint32_t mask = (prefix == 32) ? 0xFFFFFFFFu : (~0u << (32 - prefix));
    uint32_t net = ip_h & mask;
    uint32_t first, last;
    if (prefix == 32) {
        first = last = net;
    } else if (prefix == 31) {
        first = net;
        last = net + 1;
    } else {
        first = net + 1;
        last = (net | ~mask) - 1;
    }
    uint64_t n64 = (uint64_t)last - first + 1;
    if (n64 > (uint64_t)max_hosts) return -1;
    int n = (int)n64;
    for (int i = 0; i < n; i++) hosts[i] = first + (uint32_t)i;
    *count = n;
    if (range_out) {
        char base[INET_ADDRSTRLEN];
        u32_to_ip(net, base, sizeof(base));
        snprintf(range_out, range_len, "%s/%d", base, prefix);
    }
    return 0;
}

/* ========== Ham AF_PACKET ARP SWEEP ========== */
static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;

static int64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t xa = *(const uint32_t *)a;
    uint32_t xb = *(const uint32_t *)b;
    return (xa > xb) - (xa < xb);
}

static int hosts_bsearch(const uint32_t *hosts, int nhosts, uint32_t ip_h) {
    int lo = 0, hi = nhosts - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (hosts[mid] == ip_h) return mid;
        if (hosts[mid] < ip_h) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

static void build_arp_request_to(unsigned char frame[ARP_FRAME_LEN],
                                 const unsigned char dst_mac[6],
                                 const unsigned char own_mac[6],
                                 uint32_t own_ip_h, uint32_t target_ip_h) {
    /* 60-byte minimum Ethernet frame (42-byte ARP + 18-byte zero padding) */
    memset(frame, 0, ARP_FRAME_LEN);
    memcpy(frame, dst_mac, 6);                    /* dst: broadcast or unicast wake */
    memcpy(frame + 6, own_mac, 6);                /* src */
    frame[12] = 0x08; frame[13] = 0x06;           /* EtherType ARP */
    frame[14] = 0x00; frame[15] = 0x01;           /* htype Ethernet */
    frame[16] = 0x08; frame[17] = 0x00;           /* ptype IPv4 */
    frame[18] = 6; frame[19] = 4;
    frame[20] = 0x00; frame[21] = 0x01;           /* op: request */
    memcpy(frame + 22, own_mac, 6);
    uint32_t x = htonl(own_ip_h);
    memcpy(frame + 28, &x, 4);
    /* target MAC = 0 */
    x = htonl(target_ip_h);
    memcpy(frame + 38, &x, 4);
}

static void build_arp_request(unsigned char frame[ARP_FRAME_LEN],
                              const unsigned char own_mac[6],
                              uint32_t own_ip_h, uint32_t target_ip_h) {
    static const unsigned char k_bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    build_arp_request_to(frame, k_bcast, own_mac, own_ip_h, target_ip_h);
}

/* Gelen ARP yanitlarini (ve agdaki ARP istek/gratuitous ARP karelerini)
 * EAGAIN'e kadar bosaltir. 802.1Q/QinQ VLAN etiketlerini ve PACKET_OUTGOING
 * yanki karelerini dogru isler. */
static void arp_drain_replies(int fd, const unsigned char own_mac[6],
                              uint32_t own_ip_h,
                              const uint32_t *hosts, int nhosts,
                              unsigned char *macs, unsigned char *got,
                              int *replies) {
    for (int guard = 0; guard < 8192; guard++) {
        unsigned char buf[160];
        struct sockaddr_ll from;
        memset(&from, 0, sizeof(from));
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &flen);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        /* Kendi gonderdigimiz outgoing ARP isteklerinin kernel yankisini atla */
        if (from.sll_pkttype == PACKET_OUTGOING) continue;
        if (n < 42) continue;

        /* 802.1Q / 802.1ad / QinQ VLAN etiketlerini soy (en fazla 3 etiket) */
        unsigned int etype = ((unsigned int)buf[12] << 8) | buf[13];
        int off = 14;
        int tags = 0;
        while ((etype == 0x8100 || etype == 0x88A8 || etype == 0x9100) &&
               n >= off + 4 && tags < 3) {
            etype = ((unsigned int)buf[off + 2] << 8) | buf[off + 3];
            off += 4;
            tags++;
        }
        if (etype != 0x0806 || n < off + 28) continue;

        const unsigned char *arp = buf + off;
        if (arp[0] != 0x00 || arp[1] != 0x01) continue;   /* htype Ethernet */
        if (arp[2] != 0x08 || arp[3] != 0x00) continue;   /* ptype IPv4 */
        if (arp[4] != 6 || arp[5] != 4) continue;         /* hlen / plen */
        unsigned int op = ((unsigned int)arp[6] << 8) | arp[7];
        if (op != 1 && op != 2) continue;                 /* Request / Gratuitous / Reply */
        if (!mac_usable(arp + 8)) continue;
        if (memcmp(arp + 8, own_mac, 6) == 0) continue;   /* kendi karelerimiz */

        uint32_t sip_n;
        memcpy(&sip_n, arp + 14, 4);
        uint32_t sip = ntohl(sip_n);
        if (sip == 0 || sip == own_ip_h) continue;

        int found = hosts_bsearch(hosts, nhosts, sip);
        if (found >= 0) {
            if (!got[found]) {
                memcpy(macs + (size_t)found * 6, arp + 8, 6);
                got[found] = 1;
                (*replies)++;
            }
        } else {
            /* Taranan aralik disindan gelen komsu ARP karelerini pasif kesfe besle */
            passive_discovery_observe_frame(PD_DLT_EN10MB, buf, (int)n, 0.0);
        }
    }
}

/* Hedef zamana kadar ppoll/poll ile bekle ve arada gelen ARP yanitlarini topla */
static void arp_wait_and_drain(int fd, int64_t deadline_ns,
                               const unsigned char own_mac[6],
                               uint32_t own_ip_h,
                               const uint32_t *hosts, int nhosts,
                               unsigned char *macs, unsigned char *got,
                               int *replies, int expected_targets) {
    for (;;) {
        if (atomic_load(&g_scanner_stopping)) break;
        if (expected_targets > 0 && *replies >= expected_targets) break;
        int64_t now = mono_ns();
        if (now >= deadline_ns) break;
        int64_t rem_ns = deadline_ns - now;
        if (rem_ns > 25000000LL) rem_ns = 25000000LL; /* max 25 ms slice */
        struct timespec ts;
        ts.tv_sec = (time_t)(rem_ns / 1000000000LL);
        ts.tv_nsec = (long)(rem_ns % 1000000000LL);
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = ppoll(&pfd, 1, &ts, NULL);
        if (pr > 0 && (pfd.revents & POLLIN))
            arp_drain_replies(fd, own_mac, own_ip_h, hosts, nhosts,
                              macs, got, replies);
        else if (pr < 0 && errno != EINTR)
            break;
    }
}

/* Non-blocking sendto: TX kuyrugu doluysa (EAGAIN/ENOBUFS) kisa backoff ile retry */
static int arp_sendto_retry(int fd, const unsigned char *frame, size_t len,
                            const struct sockaddr_ll *dst,
                            const unsigned char own_mac[6],
                            uint32_t own_ip_h,
                            const uint32_t *hosts, int nhosts,
                            unsigned char *macs, unsigned char *got,
                            int *replies) {
    for (int attempt = 0; attempt < 6; attempt++) {
        ssize_t r = sendto(fd, frame, len, 0,
                           (const struct sockaddr *)dst, sizeof(*dst));
        if (r >= 0) return 0;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS)
            return -1;
        /* TX kuyrugu gecici olarak dolu: POLLOUT/POLLIN bekle ve RX'i bosalt */
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT | POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 5);
        if (pr > 0 && (pfd.revents & POLLIN))
            arp_drain_replies(fd, own_mac, own_ip_h, hosts, nhosts,
                              macs, got, replies);
    }
    return -1;
}

static int raw_arp_sweep(const char *iface, const char *local_ip,
                         const unsigned char own_mac[6], int is_wireless,
                         int cfg_pps, int pps_custom,
                         const uint32_t *hosts, int nhosts,
                         const unsigned char *known_macs,
                         const unsigned char *has_known,
                         const unsigned char *leave_out,      /* NULL: ask everybody, three times */
                         unsigned char *macs, unsigned char *got,
                         int *sent_out, int *replies_out,
                         int *send_errors_out, int *rounds_out,
                         int *pps_used_out, int *elapsed_ms_out,
                         char *err_out, size_t err_len) {
    if (err_out && err_len) err_out[0] = '\0';
    int ifindex = (int)if_nametoindex(iface);
    if (ifindex <= 0) {
        if (err_out && err_len)
            snprintf(err_out, err_len, "invalid interface %s", iface);
        scanner_log("Raw ARP: invalid interface %s", iface);
        return -1;
    }
    uint32_t own_ip_h = 0;
    if (ip_to_u32(local_ip, &own_ip_h) != 0) {
        if (err_out && err_len)
            snprintf(err_out, err_len, "no local IPv4 on %s", iface);
        scanner_log("Raw ARP: no local IPv4 address (%s)", iface);
        return -1;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) {
        if (err_out && err_len)
            snprintf(err_out, err_len, "AF_PACKET failed (%s) - requires root/CAP_NET_RAW",
                     strerror(errno));
        scanner_log("Raw ARP: AF_PACKET socket failed (%s) - requires root/CAP_NET_RAW",
                    strerror(errno));
        return -1;
    }
    struct sockaddr_ll bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sll_family = AF_PACKET;
    bind_addr.sll_protocol = htons(ETH_P_ARP);
    bind_addr.sll_ifindex = ifindex;
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        if (err_out && err_len)
            snprintf(err_out, err_len, "bind failed (%s)", strerror(errno));
        scanner_log("Raw ARP: bind failed (%s)", strerror(errno));
        close(fd);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    int rcvbuf = 2 << 20;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_ll dst = bind_addr;
    dst.sll_halen = 6;
    memset(dst.sll_addr, 0xFF, 6);

    int pps = pps_custom ? cfg_pps :
              (is_wireless ? ARP_DEFAULT_PPS_WIRELESS : ARP_DEFAULT_PPS_WIRED);
    if (pps < ARP_PPS_MIN) pps = ARP_PPS_MIN;
    if (pps > ARP_PPS_MAX) pps = ARP_PPS_MAX;
    int64_t interval_ns = 1000000000LL / pps;

    int max_rounds = (nhosts <= 512) ? 3 : ((nhosts <= 4096) ? 2 : 1);
    int inter_round_ms = is_wireless ? ARP_INTER_ROUND_WIRELESS_MS : ARP_INTER_ROUND_WIRED_MS;
    int tail_wait_ms = is_wireless ? ARP_TAIL_WAIT_WIRELESS_MS : ARP_TAIL_WAIT_WIRED_MS;

    int expected_targets = 0;
    for (int i = 0; i < nhosts; i++) {
        if (hosts[i] != own_ip_h && !(leave_out && leave_out[i])) expected_targets++;
    }
    if (leave_out) max_rounds = 2;

    int sent = 0, replies = 0, send_errors = 0, rounds_done = 0;
    unsigned char frame[ARP_FRAME_LEN];
    int64_t start_ns = mono_ns();

    for (int round = 0; round < max_rounds; round++) {
        if (atomic_load(&g_scanner_stopping)) break;
        if (expected_targets > 0 && replies >= expected_targets) break;
        rounds_done++;

        int64_t next_send_ns = mono_ns();
        for (int i = 0; i < nhosts; i++) {
            if (atomic_load(&g_scanner_stopping)) break;
            if (hosts[i] == own_ip_h || got[i] || (leave_out && leave_out[i])) continue;
            const int known = known_macs && has_known && has_known[i];
            if (leave_out && round && !known) continue;      /* nobody there, most likely; asked again next time round */

            int64_t now = mono_ns();
            if (now < next_send_ns) {
                arp_wait_and_drain(fd, next_send_ns, own_mac, own_ip_h,
                                   hosts, nhosts, macs, got, &replies,
                                   expected_targets);
                if (got[i]) continue; /* bekleme sirasinda yanit geldi */
            }
            /* On round 1+, wake sleeping Wi-Fi phones/IoT devices via unicast ARP
             * directly to their previously known MAC (802.11 ACK + TIM wakeup + retry!)
             * in addition to broadcast ARP on round 0 and round 2. */
            if (known && round == (leave_out ? 0 : 1)) {
                const unsigned char *km = known_macs + (size_t)i * 6;
                struct sockaddr_ll udst = dst;
                memcpy(udst.sll_addr, km, 6);
                build_arp_request_to(frame, km, own_mac, own_ip_h, hosts[i]);
                if (arp_sendto_retry(fd, frame, sizeof(frame), &udst,
                                     own_mac, own_ip_h, hosts, nhosts,
                                     macs, got, &replies) == 0) {
                    sent++;
                } else {
                    send_errors++;
                }
            } else {
                build_arp_request(frame, own_mac, own_ip_h, hosts[i]);
                if (arp_sendto_retry(fd, frame, sizeof(frame), &dst,
                                     own_mac, own_ip_h, hosts, nhosts,
                                     macs, got, &replies) == 0) {
                    sent++;
                } else {
                    send_errors++;
                }
            }
            /* Drift korumasi: gecikme birikince wire-speed burst yapma */
            int64_t after_send = mono_ns();
            next_send_ns = (next_send_ns > after_send ? next_send_ns : after_send) + interval_ns;
            arp_drain_replies(fd, own_mac, own_ip_h, hosts, nhosts,
                              macs, got, &replies);
        }

        if (expected_targets > 0 && replies >= expected_targets) break;
        if (round + 1 < max_rounds && !atomic_load(&g_scanner_stopping)) {
            int64_t round_wait_end = mono_ns() + (int64_t)inter_round_ms * 1000000LL;
            arp_wait_and_drain(fd, round_wait_end, own_mac, own_ip_h,
                               hosts, nhosts, macs, got, &replies,
                               expected_targets);
        }
    }

    /* Son yanitlari bekle: mono_ns() bazli gercek tail-wait */
    if (!atomic_load(&g_scanner_stopping) &&
        (expected_targets == 0 || replies < expected_targets)) {
        int64_t deadline = mono_ns() + (int64_t)tail_wait_ms * 1000000LL;
        arp_wait_and_drain(fd, deadline, own_mac, own_ip_h,
                           hosts, nhosts, macs, got, &replies,
                           expected_targets);
    }
    close(fd);

    int elapsed = (int)((mono_ns() - start_ns) / 1000000LL);
    if (sent_out) *sent_out = sent;
    if (replies_out) *replies_out = replies;
    if (send_errors_out) *send_errors_out = send_errors;
    if (rounds_out) *rounds_out = rounds_done;
    if (pps_used_out) *pps_used_out = pps;
    if (elapsed_ms_out) *elapsed_ms_out = elapsed;
    return 0;
}

/* ========== Non-root Fallback: UDP ARP Trigger ==========
 * Raw AF_PACKET soketi yetki nedeniyle acilamazsa (non-root / CAP_NET_RAW yok),
 * standart UDP soketiyle kucuk hedef subnet'e 1 byte Discard (port 9) gonderip
 * Linux cekirdeginin kendi 3-retry ARP cozumlemesini tetikler. */
static int udp_arp_trigger_sweep(const char *local_ip, const uint32_t *hosts,
                                 int nhosts, int *sent_out, int *elapsed_ms_out) {
    if (nhosts <= 0 || nhosts > 1024) return 0;
    uint32_t own_ip_h = 0;
    if (ip_to_u32(local_ip, &own_ip_h) != 0) return -1;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(own_ip_h);
    (void)bind(fd, (struct sockaddr *)&src, sizeof(src));

    int64_t start_ns = mono_ns();
    int64_t interval_ns = 1000000000LL / 200; /* 200 pps */
    int sent = 0;
    unsigned char byte = 0;

    for (int i = 0; i < nhosts && !atomic_load(&g_scanner_stopping); i++) {
        if (hosts[i] == own_ip_h) continue;
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(9); /* Discard */
        dst.sin_addr.s_addr = htonl(hosts[i]);
        if (sendto(fd, &byte, 1, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0)
            sent++;
        if ((i & 7) == 7) {
            struct timespec ts = {0, (long)(interval_ns * 8)};
            nanosleep(&ts, NULL);
        }
    }
    close(fd);
    /* Cekirdek ARP yanitlarinin komsu tablosuna dusmesi icin kisa bekleme */
    for (int w = 0; w < 45 && !atomic_load(&g_scanner_stopping); w++)
        platform_sleep_ms(10);

    if (sent_out) *sent_out = sent;
    if (elapsed_ms_out) *elapsed_ms_out = (int)((mono_ns() - start_ns) / 1000000LL);
    return 0;
}

/* ========== Hizli Non-Blocking Reverse DNS (PTR) + /etc/hosts ========== */
typedef struct {
    char   ip[MAX_IP_LEN];
    char   hostname[MAX_HOSTNAME_LEN];
    time_t ts;
} PtrCacheEntry;

static PtrCacheEntry   g_ptr_cache[PTR_CACHE_SIZE];
static int             g_ptr_cache_next = 0;
static pthread_mutex_t g_ptr_lock = PTHREAD_MUTEX_INITIALIZER;

static int ptr_hostname_ok(const char *s) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n < 2 || n >= MAX_HOSTNAME_LEN) return 0;
    if (!strcasecmp(s, "localhost") || !strcasecmp(s, "localhost.localdomain"))
        return 0;
    if (scanner_is_uuid_or_garbage_hostname(s)) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '-' || c == '_' || c == '.')) return 0;
    }
    return 1;
}

static int ptr_cache_get(const char *ip, char *out, size_t out_len, time_t now) {
    pthread_mutex_lock(&g_ptr_lock);
    for (int i = 0; i < PTR_CACHE_SIZE; i++) {
        if (g_ptr_cache[i].ip[0] && strcmp(g_ptr_cache[i].ip, ip) == 0 &&
            difftime(now, g_ptr_cache[i].ts) < PTR_CACHE_TTL_SEC) {
            if (out && out_len) snprintf(out, out_len, "%s", g_ptr_cache[i].hostname);
            pthread_mutex_unlock(&g_ptr_lock);
            return 1; /* hit (bos hostname = negatif cache) */
        }
    }
    pthread_mutex_unlock(&g_ptr_lock);
    return 0;
}

static void ptr_cache_put(const char *ip, const char *host, time_t now) {
    if (!ip || !ip[0]) return;
    pthread_mutex_lock(&g_ptr_lock);
    int slot = -1;
    for (int i = 0; i < PTR_CACHE_SIZE; i++) {
        if (g_ptr_cache[i].ip[0] && strcmp(g_ptr_cache[i].ip, ip) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = g_ptr_cache_next % PTR_CACHE_SIZE;
        g_ptr_cache_next++;
    }
    snprintf(g_ptr_cache[slot].ip, sizeof(g_ptr_cache[slot].ip), "%s", ip);
    snprintf(g_ptr_cache[slot].hostname, sizeof(g_ptr_cache[slot].hostname),
             "%s", host ? host : "");
    g_ptr_cache[slot].ts = now;
    pthread_mutex_unlock(&g_ptr_lock);
}

static void resolve_from_etc_hosts(Device *devs, int count) {
    FILE *fp = fopen("/etc/hosts", "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char ip[64] = {0}, name[MAX_HOSTNAME_LEN] = {0};
        if (sscanf(line, "%63s %255s", ip, name) != 2) continue;
        if (!ptr_hostname_ok(name)) continue;
        for (int i = 0; i < count; i++) {
            if (!devs[i].hostname[0] && strcmp(devs[i].ip, ip) == 0)
                set_str(devs[i].hostname, sizeof(devs[i].hostname), name);
        }
    }
    fclose(fp);
}

static int read_first_nameserver(char *out, size_t out_len) {
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        char key[32] = {0}, val[64] = {0};
        if (sscanf(line, "%31s %63s", key, val) == 2 && strcmp(key, "nameserver") == 0) {
            struct in_addr a;
            if (inet_pton(AF_INET, val, &a) == 1) {
                snprintf(out, out_len, "%s", val);
                found = 1;
                break;
            }
        }
    }
    fclose(fp);
    return found ? 0 : -1;
}

static int dns_decode_name(const unsigned char *pkt, int len, int off,
                           char *out, size_t out_len) {
    if (!pkt || !out || out_len == 0 || off < 0 || off >= len) return -1;
    out[0] = '\0';
    int pos = off, next = -1, depth = 0;
    size_t olen = 0;
    while (pos >= 0 && pos < len && depth < 32) {
        unsigned int l = pkt[pos];
        if (l == 0) { pos++; break; }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 2 > len) return -1;
            if (next < 0) next = pos + 2;
            int ptr = (int)(((l & 0x3F) << 8) | pkt[pos + 1]);
            if (ptr >= len) return -1;
            pos = ptr;
            depth++;
            continue;
        }
        if (l & 0xC0) return -1;
        pos++;
        if (pos + (int)l > len) return -1;
        if (olen + l + 2 < out_len) {
            if (olen > 0) out[olen++] = '.';
            for (unsigned int i = 0; i < l; i++) {
                unsigned char c = pkt[pos + i];
                out[olen++] = (c >= 32 && c < 127) ? (char)c : '?';
            }
        }
        pos += (int)l;
        depth++;
    }
    out[olen < out_len ? olen : out_len - 1] = '\0';
    return next >= 0 ? next : pos;
}

static int dns_build_ptr_query(unsigned char *buf, size_t cap,
                               uint16_t txid, uint32_t ip_h) {
    char qname[64];
    snprintf(qname, sizeof(qname), "%u.%u.%u.%u.in-addr.arpa",
             ip_h & 0xFF, (ip_h >> 8) & 0xFF,
             (ip_h >> 16) & 0xFF, (ip_h >> 24) & 0xFF);
    if (cap < 12 + strlen(qname) + 6) return -1;
    memset(buf, 0, 12);
    buf[0] = (unsigned char)(txid >> 8);
    buf[1] = (unsigned char)(txid & 0xFF);
    buf[2] = 0x01; /* RD = 1 */
    buf[5] = 0x01; /* QDCOUNT = 1 */
    int pos = 12;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63) return -1;
        buf[pos++] = (unsigned char)l;
        memcpy(buf + pos, p, l);
        pos += (int)l;
        p = dot ? dot + 1 : p + l;
    }
    buf[pos++] = 0;
    buf[pos++] = 0x00; buf[pos++] = 0x0C; /* QTYPE = PTR */
    buf[pos++] = 0x00; buf[pos++] = 0x01; /* QCLASS = IN */
    return pos;
}

static void resolve_hostnames_ptr(Device *devs, int count,
                                  const char *gateway_ip, time_t now) {
    if (!devs || count <= 0) return;

    /* 1) Yerel /etc/hosts (0 ms, ag gerektirmez) */
    resolve_from_etc_hosts(devs, count);

    /* 2) Cache + bekleyen sorgu listesi */
    int pending_idx[PTR_MAX_QUERIES_PER_SCAN];
    uint16_t pending_tx[PTR_MAX_QUERIES_PER_SCAN];
    int npend = 0;
    static atomic_uint g_ptr_tx_seq = 100;

    for (int i = 0; i < count; i++) {
        if (devs[i].hostname[0] || is_ipv6_text(devs[i].ip)) continue;
        char cached[MAX_HOSTNAME_LEN] = {0};
        if (ptr_cache_get(devs[i].ip, cached, sizeof(cached), now)) {
            if (cached[0]) set_str(devs[i].hostname, sizeof(devs[i].hostname), cached);
            continue;
        }
        if (npend < PTR_MAX_QUERIES_PER_SCAN) {
            uint16_t id = (uint16_t)(atomic_fetch_add(&g_ptr_tx_seq, 1) & 0xFFFFu);
            if (id == 0) id = 1;
            pending_idx[npend] = i;
            pending_tx[npend] = id;
            npend++;
        }
    }
    if (npend == 0) return;

    char dns_ip[MAX_IP_LEN] = {0};
    /* For private RFC1918 LAN hosts, query the local router/gateway DNS first
     * (dnsmasq / DHCP lease DNS knows LAN hostnames whereas ISP DNS always returns NXDOMAIN). */
    if (gateway_ip && gateway_ip[0] && !is_ipv6_text(gateway_ip)) {
        set_str(dns_ip, sizeof(dns_ip), gateway_ip);
    } else if (read_first_nameserver(dns_ip, sizeof(dns_ip)) != 0) {
        return;
    }

    struct sockaddr_in ns;
    memset(&ns, 0, sizeof(ns));
    ns.sin_family = AF_INET;
    ns.sin_port = htons(53);
    if (inet_pton(AF_INET, dns_ip, &ns.sin_addr) != 1) return;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    int sent = 0;
    for (int k = 0; k < npend; k++) {
        uint32_t ip_h = 0;
        if (ip_to_u32(devs[pending_idx[k]].ip, &ip_h) != 0) continue;
        unsigned char qbuf[128];
        int qlen = dns_build_ptr_query(qbuf, sizeof(qbuf), pending_tx[k], ip_h);
        if (qlen > 0 && sendto(fd, qbuf, (size_t)qlen, 0,
                               (struct sockaddr *)&ns, sizeof(ns)) > 0) {
            sent++;
        }
    }
    if (sent == 0) { close(fd); return; }

    unsigned char got_reply[PTR_MAX_QUERIES_PER_SCAN];
    memset(got_reply, 0, sizeof(got_reply));
    int resolved = 0;
    int64_t deadline = mono_ns() + (int64_t)PTR_BUDGET_MS * 1000000LL;

    while (resolved < sent && !atomic_load(&g_scanner_stopping)) {
        int64_t now_ns = mono_ns();
        if (now_ns >= deadline) break;
        int wait_ms = (int)((deadline - now_ns + 999999LL) / 1000000LL);
        if (wait_ms < 1) wait_ms = 1;
        if (wait_ms > 30) wait_ms = 30;
        struct pollfd pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) continue;

        for (int g = 0; g < 64; g++) {
            unsigned char rbuf[512];
            ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, NULL, NULL);
            if (n < 12) break;
            uint16_t txid = (uint16_t)(((unsigned int)rbuf[0] << 8) | rbuf[1]);
            int slot = -1;
            for (int k = 0; k < npend; k++) {
                if (pending_tx[k] == txid) { slot = k; break; }
            }
            if (slot < 0 || got_reply[slot]) continue;
            got_reply[slot] = 1;
            resolved++;

            int rcode = rbuf[3] & 0x0F;
            int qd = ((int)rbuf[4] << 8) | rbuf[5];
            int an = ((int)rbuf[6] << 8) | rbuf[7];
            if (rcode != 0 || an <= 0 || qd > 8 || an > 32) {
                ptr_cache_put(devs[pending_idx[slot]].ip, "", now);
                continue;
            }
            int off = 12;
            char tmp[MAX_HOSTNAME_LEN];
            for (int q = 0; q < qd && off > 0; q++) {
                off = dns_decode_name(rbuf, (int)n, off, tmp, sizeof(tmp));
                if (off < 0 || off + 4 > (int)n) { off = -1; break; }
                off += 4;
            }
            char found_host[MAX_HOSTNAME_LEN] = {0};
            for (int a = 0; a < an && off > 0; a++) {
                off = dns_decode_name(rbuf, (int)n, off, tmp, sizeof(tmp));
                if (off < 0 || off + 10 > (int)n) break;
                unsigned int rtype = ((unsigned int)rbuf[off] << 8) | rbuf[off + 1];
                unsigned int rdlen = ((unsigned int)rbuf[off + 8] << 8) | rbuf[off + 9];
                int rdata = off + 10;
                if (rdata + (int)rdlen > (int)n) break;
                if (rtype == 12 && !found_host[0]) { /* PTR */
                    char cand[MAX_HOSTNAME_LEN] = {0};
                    if (dns_decode_name(rbuf, (int)n, rdata, cand, sizeof(cand)) > 0) {
                        size_t cl = strlen(cand);
                        while (cl > 0 && cand[cl - 1] == '.') cand[--cl] = '\0';
                        if (ptr_hostname_ok(cand))
                            snprintf(found_host, sizeof(found_host), "%s", cand);
                    }
                }
                off = rdata + (int)rdlen;
            }
            ptr_cache_put(devs[pending_idx[slot]].ip, found_host, now);
            if (found_host[0])
                set_str(devs[pending_idx[slot]].hostname,
                        sizeof(devs[pending_idx[slot]].hostname), found_host);
        }
    }
    close(fd);

    /* Yanit donmeyenleri de negatif cache'e koy (her 15s'de tekrar sorgu atmasin) */
    for (int k = 0; k < npend; k++) {
        if (!got_reply[k])
            ptr_cache_put(devs[pending_idx[k]].ip, "", now);
    }
}

/* ========== Arayuz / Meta bilgi ========== */
static int iface_supports_arp(const PlatformIface *p) {
    if (!p || !p->has_ipv4 || p->is_loopback) return 0;
    if (p->flags & IFF_NOARP) return 0;
    if (p->flags & IFF_POINTOPOINT) return 0;
    return 1;
}

static int choose_interface(const char *requested, PlatformIface *out) {
    PlatformIface list[64];
    int n = platform_list_interfaces(list, 64);
    if (n <= 0) return -1;

    if (requested && requested[0]) {
        for (int i = 0; i < n; i++) {
            if (strcmp(list[i].name, requested) == 0) {
                if (!list[i].has_ipv4) return -2;
                *out = list[i];
                return 0;
            }
        }
        return -1;
    }

    char def[IFNAMSIZ] = {0};
    platform_get_default_interface(def, sizeof(def));
    int def_is_noarp = 0;
    for (int i = 0; i < n; i++) {
        if (def[0] && strcmp(list[i].name, def) == 0) {
            if (iface_supports_arp(&list[i]) && list[i].is_up) {
                *out = list[i];
                return 0;
            }
            if (list[i].flags & (IFF_NOARP | IFF_POINTOPOINT))
                def_is_noarp = 1;
        }
    }

    /* Default route VPN/TUN (NOARP/POINTOPOINT) ise fiziksel LAN arayuzunu sec */
    for (int i = 0; i < n; i++) {
        if (iface_supports_arp(&list[i]) && list[i].is_up && list[i].is_running &&
            strcmp(list[i].kind, "virtual") != 0) {
            if (def_is_noarp) {
                scanner_log("Default route iface %s is NOARP/VPN; using LAN iface %s",
                            def, list[i].name);
            }
            *out = list[i];
            return 0;
        }
    }
    for (int i = 0; i < n; i++) {
        if (iface_supports_arp(&list[i]) && list[i].is_up) {
            *out = list[i];
            return 0;
        }
    }
    for (int i = 0; i < n; i++) {
        if (list[i].has_ipv4 && !list[i].is_loopback && list[i].is_up) {
            *out = list[i];
            return 0;
        }
    }
    return -1;
}

/* The other cards that are listened on, if they have an address (networks.h). Adds who answers. */
static int sweep_more(const char *main_iface, int cfg_pps, int pps_custom, Device *devs, int count, time_t now) {
    char cards[NETWORKS_MAX_CARDS][MAX_IFACE_LEN];
    const int nc = networks_cards(cards, NETWORKS_MAX_CARDS);
    PlatformIface *list = nc ? calloc(64, sizeof(*list)) : NULL;
    const int nl = list ? platform_list_interfaces(list, 64) : 0;
    for (int c = 0; c < nc; c++) {
        const PlatformIface *p = NULL;
        for (int i = 0; i < nl && !p; i++) if (!strcmp(list[i].name, cards[c])) p = &list[i];
        unsigned char own[6];
        if (!p || !strcmp(cards[c], main_iface) || !p->ip[0] || !p->is_up || (p->flags & (IFF_NOARP | IFF_POINTOPOINT)) || parse_mac(p->mac, own) != 0) continue;
        uint32_t *hosts = malloc(sizeof(uint32_t) * ARP_MAX_HOSTS);
        char sub[4][MAX_IP_LEN + 8], range[64] = "", err[128] = "";
        int n = 0;
        const int ns = hosts ? platform_get_iface_subnets(cards[c], sub, 4) : 0;
        for (int s = 0, added = 0; s < ns; s++, added = 0)
            if (parse_target_spec(sub[s], hosts + n, ARP_MAX_HOSTS - n, &added, range, sizeof(range)) == 0 && added > 0) n += added;
        if (n > 1) {
            qsort(hosts, (size_t)n, sizeof(uint32_t), u32_cmp);
            int u = 1;
            for (int i = 1; i < n; i++) if (hosts[i] != hosts[u - 1]) hosts[u++] = hosts[i];
            n = u;
        }
        unsigned char *macs = calloc((size_t)n + 1, 6), *got = calloc((size_t)n + 1, 1), *none = calloc((size_t)n + 1, 1);
        int sent = 0, replies = 0, bad = 0, rounds = 0, pps = 0, ms = 0;
        if (n && macs && got && none &&
            raw_arp_sweep(cards[c], p->ip, own, p->is_wireless, cfg_pps, pps_custom, hosts, n, macs, none, NULL, macs, got,
                          &sent, &replies, &bad, &rounds, &pps, &ms, err, sizeof(err)) == 0) {
            for (int i = 0; i < n && count < MAX_DEVICES; i++) {
                char ip[INET_ADDRSTRLEN];
                u32_to_ip(hosts[i], ip, sizeof(ip));
                int known = !got[i];
                for (int k = 0; k < count && !known; k++) known = !strcmp(devs[k].ip, ip);
                if (known) continue;
                Device *d = &devs[count++];
                set_str(d->ip, sizeof(d->ip), ip);
                format_mac(macs + (size_t)i * 6, d->mac, sizeof(d->mac));
                scanner_oui_lookup(d->mac, d->vendor, sizeof(d->vendor), NULL, 0);
                d->discovered_at = d->last_seen = now;
            }
            scanner_log("Additional card %s (%s): %d addresses asked, %d answered", cards[c], range, n, replies);
        } else if (n) scanner_log("Additional card %s: %s", cards[c], err[0] ? err : "not searched");
        free(macs); free(got); free(none); free(hosts);
    }
    free(list);
    return count;
}

static int device_cmp(const void *a, const void *b) {
    const Device *da = (const Device *)a;
    const Device *db = (const Device *)b;
    if (is_ipv6_text(da->ip) != is_ipv6_text(db->ip))
        return is_ipv6_text(da->ip) ? 1 : -1;
    if (is_ipv6_text(da->ip)) return strcmp(da->ip, db->ip);
    return (ip_to_int(da->ip) > ip_to_int(db->ip)) -
           (ip_to_int(da->ip) < ip_to_int(db->ip));
}

/* ========== Tam Ag Taramasi ========== */
/* ---- Looking without shouting ----
 * A sweep of the whole network every 15 seconds is 50 broadcasts a second, for ever: other security
 * tools call that an attack, and on Wi-Fi it costs everybody air time. Who joins speaks up by
 * himself (DHCP, ARP), and that is heard at once. So after the first complete search every round
 * asks only for a slice of the addresses, and asks known devices that were silent for a minute
 * directly, not through everybody. The pace is two broadcasts a second on average: a network of 254
 * addresses is gone through in two minutes, one of 1,022 in nine. No network waits longer than half
 * an hour. */
#define ROLL_PER_SEC  2
#define ROLL_MIN_SEC  120
#define ROLL_MAX_SEC  1800
#define ROLL_SILENT   60
static struct { char range[64]; int at; time_t cards_at; } g_roll;      /* one scan at a time */

int scanner_roll_slice(int nhosts, int every_sec) {
    int whole = nhosts / ROLL_PER_SEC;
    if (whole < ROLL_MIN_SEC) whole = ROLL_MIN_SEC;
    if (whole > ROLL_MAX_SEC) whole = ROLL_MAX_SEC;
    const int rounds = whole / (every_sec > 0 ? every_sec : 1);
    return (nhosts + rounds - 1) / (rounds > 0 ? rounds : 1);
}

/* Marks everybody who is not asked this time. NULL: ask all, this is another network. */
static unsigned char *roll_next(const char *range, const uint32_t *hosts, int nhosts, const Device *now_known, int known, time_t now) {
    if (strcmp(g_roll.range, range)) return NULL;
    unsigned char *out = malloc((size_t)nhosts + 1);
    if (!out) return NULL;
    memset(out, 1, (size_t)nhosts + 1);
    const int slice = scanner_roll_slice(nhosts, g_scan_interval);
    for (int i = 0; i < slice && i < nhosts; i++) out[(g_roll.at + i) % nhosts] = 0;
    g_roll.at = (g_roll.at + slice) % nhosts;
    for (int i = 0; i < known; i++) {
        uint32_t ip;
        const int at = ip_to_u32(now_known[i].ip, &ip) == 0 ? hosts_bsearch(hosts, nhosts, ip) : -1;
        if (at >= 0) out[at] = now - now_known[i].last_seen < ROLL_SILENT;      /* heard: no need to ask */
    }
    return out;
}

/* rolling: the regular look in the background. Otherwise somebody wants to know it all, now. */
static int scanner_full_scan_impl(int *was_busy, int rolling) {
    if (was_busy) *was_busy = 0;

    if (demo_is_active()) {
        platform_mutex_lock(&g_results_lock);
        time_t now = time(NULL);
        g_results.scan_count++;
        g_results.last_scan_time = now;
        for (int i = 0; i < g_results.device_count; i++)
            g_results.devices[i].last_seen = now;
        int cnt = g_results.device_count;
        platform_mutex_unlock(&g_results_lock);
        scanner_log("Network scan complete: %d active hosts verified", cnt);
        return cnt;
    }

    platform_mutex_lock(&g_results_lock);
    if (g_results.is_scanning) {
        platform_mutex_unlock(&g_results_lock);
        if (was_busy) *was_busy = 1;
        return -1;
    }
    g_results.is_scanning = 1;
    platform_mutex_unlock(&g_results_lock);

    char cfg_iface[MAX_IFACE_LEN] = {0};
    char cfg_cidr[64] = {0};
    int  cfg_pps = ARP_DEFAULT_PPS_WIRED;
    int  pps_custom = 0;
    pthread_mutex_lock(&g_cfg_lock);
    set_str(cfg_iface, sizeof(cfg_iface), g_cfg_iface);
    set_str(cfg_cidr, sizeof(cfg_cidr), g_cfg_cidr);
    cfg_pps = g_cfg_pps;
    pps_custom = g_cfg_pps_custom;
    pthread_mutex_unlock(&g_cfg_lock);

    char iface[MAX_IFACE_LEN] = {0};
    char local_ip[MAX_IP_LEN] = {0};
    char local_mac[MAX_MAC_LEN] = {0};
    char gateway_ip[MAX_IP_LEN] = {0};
    char gateway_mac[MAX_MAC_LEN] = {0};
    char network_range[64] = {0};
    char sweep_err[128] = {0};

    PlatformIface pif;
    memset(&pif, 0, sizeof(pif));
    int pick_err = choose_interface(cfg_iface[0] ? cfg_iface : NULL, &pif);
    if (pick_err != 0) {
        if (pick_err == -2) {
            snprintf(sweep_err, sizeof(sweep_err), "Interface %s has no IPv4 address", cfg_iface);
            scanner_log("%s", sweep_err);
        } else {
            snprintf(sweep_err, sizeof(sweep_err), "Interface not found: %s",
                     cfg_iface[0] ? cfg_iface : "auto");
            scanner_log("%s", sweep_err);
        }
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        memset(&g_last_stats, 0, sizeof(g_last_stats));
        set_str(g_last_stats.last_error, sizeof(g_last_stats.last_error), sweep_err);
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }
    set_str(iface, sizeof(iface), pif.name);
    set_str(local_ip, sizeof(local_ip), pif.ip);
    set_str(local_mac, sizeof(local_mac), pif.mac);
    platform_get_gateway(gateway_ip, sizeof(gateway_ip),
                         gateway_mac, sizeof(gateway_mac));

    uint32_t *hosts = (uint32_t *)malloc(sizeof(uint32_t) * ARP_MAX_HOSTS);
    if (!hosts) {
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }
    int nhosts = 0;
    if (cfg_cidr[0]) {
        if (parse_target_spec(cfg_cidr, hosts, ARP_MAX_HOSTS, &nhosts,
                              network_range, sizeof(network_range)) != 0) {
            snprintf(sweep_err, sizeof(sweep_err), "Invalid CIDR/target: %s", cfg_cidr);
            scanner_log("%s (/16 - /32 supported)", sweep_err);
            free(hosts);
            platform_mutex_lock(&g_results_lock);
            g_results.is_scanning = 0;
            memset(&g_last_stats, 0, sizeof(g_last_stats));
            set_str(g_last_stats.last_error, sizeof(g_last_stats.last_error), sweep_err);
            platform_mutex_unlock(&g_results_lock);
            return -1;
        }
    } else {
        /* Arayuzdeki tum IPv4 subnetlerini (en fazla 4 alias subnet) topla */
        char subnets[4][MAX_IP_LEN + 8];
        int nsub = platform_get_iface_subnets(iface, subnets, 4);
        if (nsub <= 0) {
            const char *fb = pif.network;
            if (!fb[0]) {
                platform_get_network_range(iface, local_ip, network_range, sizeof(network_range));
                fb = network_range;
            }
            if (fb[0]) {
                set_str(subnets[0], sizeof(subnets[0]), fb);
                nsub = 1;
            }
        }
        for (int s = 0; s < nsub; s++) {
            int added = 0;
            char rtmp[64] = {0};
            if (parse_target_spec(subnets[s], hosts + nhosts,
                                  ARP_MAX_HOSTS - nhosts, &added,
                                  rtmp, sizeof(rtmp)) == 0 && added > 0) {
                nhosts += added;
                if (!network_range[0]) set_str(network_range, sizeof(network_range), rtmp);
            }
        }
        if (nhosts <= 0) {
            snprintf(sweep_err, sizeof(sweep_err), "No valid IPv4 subnet on %s", iface);
            scanner_log("%s", sweep_err);
            free(hosts);
            platform_mutex_lock(&g_results_lock);
            g_results.is_scanning = 0;
            memset(&g_last_stats, 0, sizeof(g_last_stats));
            set_str(g_last_stats.last_error, sizeof(g_last_stats.last_error), sweep_err);
            platform_mutex_unlock(&g_results_lock);
            return -1;
        }
        if (nsub > 1) {
            /* Binary search icin sirala ve tekillestir */
            qsort(hosts, (size_t)nhosts, sizeof(uint32_t), u32_cmp);
            int u = 1;
            for (int i = 1; i < nhosts; i++) {
                if (hosts[i] != hosts[u - 1]) hosts[u++] = hosts[i];
            }
            nhosts = u;
        }
    }

    int effective_pps = pps_custom ? cfg_pps :
                        (pif.is_wireless ? ARP_DEFAULT_PPS_WIRELESS : ARP_DEFAULT_PPS_WIRED);
    if (!rolling || strcmp(g_roll.range, network_range)) scanner_log("Discovery: iface=%s (%s) ip=%s mac=%s net=%s hosts=%d pps=%d",
                iface, pif.is_wireless ? "wifi" : pif.kind,
                local_ip, local_mac[0] ? local_mac : "-",
                network_range, nhosts, effective_pps);
    if (!rolling || strcmp(g_roll.range, network_range)) scanner_log("Gateway: %s (%s)", gateway_ip[0] ? gateway_ip : "-",
                gateway_mac[0] ? gateway_mac : "-");

    int noarp_iface = (pif.flags & (IFF_NOARP | IFF_POINTOPOINT)) != 0;
    if (noarp_iface) {
        snprintf(sweep_err, sizeof(sweep_err),
                 "Interface %s is NOARP/L3-only (VPN/TUN); L2 ARP not supported", iface);
        scanner_log("Warning: %s", sweep_err);
    }

    unsigned char own_mac[6];
    if (parse_mac(local_mac, own_mac) != 0) {
        if (!noarp_iface)
            scanner_log("Failed to read local MAC: %s", local_mac);
        memset(own_mac, 0, sizeof(own_mac));
        own_mac[0] = 0x02;   /* fallback: LAA, gonderim yine de denenir */
    }
    /* Ensure WARDEN knows our own MAC/IP/CIDR BEFORE sending a single ARP probe
     * so Ashwire's own discovery sweep can NEVER trigger self-alerts! */
    if (!demo_is_active()) {
        if (network_range[0]) ids_set_network_range(network_range);
        ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);
    }

    unsigned char *macs = (unsigned char *)calloc((size_t)nhosts, 6);
    unsigned char *got  = (unsigned char *)calloc((size_t)nhosts, 1);
    unsigned char *known_macs = (unsigned char *)calloc((size_t)nhosts, 6);
    unsigned char *has_known  = (unsigned char *)calloc((size_t)nhosts, 1);
    if (known_macs && has_known) {
        /* Populate previously known IP->MAC hints from current results & SQLite
         * so Round 2 sends 802.11-ACKed unicast ARP wakeups to sleeping Wi-Fi devices. */
        platform_mutex_lock(&g_results_lock);
        for (int i = 0; i < g_results.device_count; i++) {
            uint32_t kip = 0;
            unsigned char kmac[6];
            if (ip_to_u32(g_results.devices[i].ip, &kip) == 0 &&
                parse_mac(g_results.devices[i].mac, kmac) == 0) {
                int hidx = hosts_bsearch(hosts, nhosts, kip);
                if (hidx >= 0 && !has_known[hidx]) {
                    memcpy(known_macs + (size_t)hidx * 6, kmac, 6);
                    has_known[hidx] = 1;
                }
            }
        }
        platform_mutex_unlock(&g_results_lock);
        if (storage_is_ready()) {
            StorageDeviceRecord *sdev = (StorageDeviceRecord *)calloc(MAX_DEVICES, sizeof(*sdev));
            if (sdev) {
                int sn = storage_load_devices(sdev, MAX_DEVICES);
                for (int i = 0; i < sn; i++) {
                    uint32_t kip = 0;
                    unsigned char kmac[6];
                    if (ip_to_u32(sdev[i].last_ip, &kip) == 0 &&
                        parse_mac(sdev[i].mac, kmac) == 0) {
                        int hidx = hosts_bsearch(hosts, nhosts, kip);
                        if (hidx >= 0 && !has_known[hidx]) {
                            memcpy(known_macs + (size_t)hidx * 6, kmac, 6);
                            has_known[hidx] = 1;
                        }
                    }
                }
                free(sdev);
            }
        }
    }
    unsigned char *leave_out = NULL;
    if (rolling && !cfg_cidr[0]) {
        platform_mutex_lock(&g_results_lock);
        leave_out = roll_next(network_range, hosts, nhosts, g_results.devices, g_results.device_count, time(NULL));
        platform_mutex_unlock(&g_results_lock);
    }
    const int whole = leave_out == NULL;
    int sent = 0, replies = 0, send_errors = 0, rounds = 0, pps_used = effective_pps, elapsed_ms = 0;
    int used_fallback = 0;
    int sweep_ok = 0;

    if (!noarp_iface && macs && got) {
        sweep_ok = raw_arp_sweep(iface, local_ip, own_mac, pif.is_wireless,
                                 cfg_pps, pps_custom, hosts, nhosts,
                                 known_macs, has_known, leave_out,
                                 macs, got, &sent, &replies, &send_errors,
                                 &rounds, &pps_used, &elapsed_ms,
                                 sweep_err, sizeof(sweep_err)) == 0;
    }
    free(known_macs);
    free(has_known);
    free(leave_out);
    if (whole && sweep_ok) { set_str(g_roll.range, sizeof(g_roll.range), network_range); g_roll.at = 0; }
    if (!sweep_ok && !noarp_iface) {
        /* Fallback: non-root UDP trigger -> kernel ARP neighbor tablosu */
        used_fallback = 1;
        int fb_sent = 0, fb_ms = 0;
        if (udp_arp_trigger_sweep(local_ip, hosts, nhosts, &fb_sent, &fb_ms) == 0) {
            sent = fb_sent;
            elapsed_ms = fb_ms;
            rounds = 1;
            pps_used = 200;
        }
        scanner_log("Raw ARP unavailable (%s); used kernel neighbor fallback (probes=%d, %d ms)",
                    sweep_err[0] ? sweep_err : "socket error", sent, elapsed_ms);
    } else if (sweep_ok && whole) {
        scanner_log("Raw ARP sweep: sent=%d replies=%d rounds=%d pps=%d errors=%d elapsed=%d ms",
                    sent, replies, rounds, pps_used, send_errors, elapsed_ms);
    }

    /* Yeni cihaz listesi (heap: 4096 * Device) */
    Device *new_devs = (Device *)calloc(MAX_DEVICES, sizeof(Device));
    PassiveHost *pd = (PassiveHost *)calloc(PASSIVE_MAX_HOSTS, sizeof(PassiveHost));
    PlatformNeighbor *neighs = (PlatformNeighbor *)calloc(MAX_DEVICES, sizeof(PlatformNeighbor));
    if (!new_devs) {
        free(neighs); free(pd); free(macs); free(got); free(hosts);
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }
    int new_count = 0;
    time_t now = time(NULL);

    /* 1) Raw ARP yanitlari */
    if (macs && got) {
        for (int i = 0; i < nhosts && new_count < MAX_DEVICES; i++) {
            if (!got[i]) continue;
            char ip[INET_ADDRSTRLEN], mac[MAX_MAC_LEN];
            u32_to_ip(hosts[i], ip, sizeof(ip));
            format_mac(macs + (size_t)i * 6, mac, sizeof(mac));
            Device *d = &new_devs[new_count++];
            set_str(d->ip, sizeof(d->ip), ip);
            set_str(d->mac, sizeof(d->mac), mac);
            scanner_oui_lookup(mac, d->vendor, sizeof(d->vendor), NULL, 0);
            d->discovered_at = now;
            d->last_seen = now;
            if (gateway_ip[0] && !gateway_mac[0] && strcmp(ip, gateway_ip) == 0)
                set_str(gateway_mac, sizeof(gateway_mac), mac);
        }
    }

    /* 1b) Cekirdek komsu tablosu (Netlink RTM_GETNEIGH / /proc/net/arp) birlestir */
    int neigh_seen = 0;
    if (neighs) {
        int nn = platform_get_neighbors(iface, neighs, MAX_DEVICES);
        for (int i = 0; i < nn && new_count < MAX_DEVICES; i++) {
            uint32_t nip = 0;
            if (ip_to_u32(neighs[i].ip, &nip) != 0) continue;
            if (local_ip[0] && strcmp(neighs[i].ip, local_ip) == 0) continue;
            if (gateway_ip[0] && !gateway_mac[0] &&
                strcmp(neighs[i].ip, gateway_ip) == 0) {
                set_str(gateway_mac, sizeof(gateway_mac), neighs[i].mac);
            }
            /* Yalnizca hedef aralik icindeki (veya varsayilan subnetteki) komsulari al */
            int hidx = hosts_bsearch(hosts, nhosts, nip);
            if (hidx < 0 && cfg_cidr[0]) continue;
            if (hidx >= 0 && got && got[hidx]) continue;
            if (sweep_ok && !neighs[i].reachable) continue;      /* a memory of the kernel, no sign of life */

            int exists = 0;
            for (int k = 0; k < new_count; k++) {
                if (strcmp(new_devs[k].ip, neighs[i].ip) == 0) { exists = 1; break; }
            }
            if (exists) continue;
            Device *d = &new_devs[new_count++];
            set_str(d->ip, sizeof(d->ip), neighs[i].ip);
            set_str(d->mac, sizeof(d->mac), neighs[i].mac);
            scanner_oui_lookup(d->mac, d->vendor, sizeof(d->vendor), NULL, 0);
            d->discovered_at = now;
            d->last_seen = now;
            neigh_seen++;
        }
    }

    if (!cfg_cidr[0] && (whole || now - g_roll.cards_at >= ROLL_MIN_SEC * 2) && (g_roll.cards_at = now)) new_count = sweep_more(iface, cfg_pps, pps_custom, new_devs, new_count, now);

    /* 2) Pasif kesif kayitlarini birlestir (DHCP/mDNS/SSDP/LLDP/NDP...) */
    int passive_seen = 0;
    if (pd) {
        int pn = passive_discovery_snapshot(pd, PASSIVE_MAX_HOSTS);
        for (int i = 0; i < pn; i++) {
            PassiveHost *h = &pd[i];
            const char *ip = h->ip[0] ? h->ip :
                             (h->mgmt_ip[0] ? h->mgmt_ip :
                              (h->ipv6[0] ? h->ipv6 : NULL));
            if (!ip || !ip[0]) continue;
            if (strcmp(ip, "0.0.0.0") == 0) continue;
            if (is_ipv6_text(ip) && strncmp(ip, "fe80:", 5) == 0 &&
                !h->hostname[0] && !h->os_hint[0])
                continue;
            /* Cok eski pasif kayitlari tasima */
            if (h->last_seen > 0 && (double)now - h->last_seen > DEVICE_TIMEOUT) {
                int in_arp = 0;
                for (int k = 0; k < new_count; k++)
                    if (strcmp(new_devs[k].ip, ip) == 0) { in_arp = 1; break; }
                if (!in_arp) continue;
            }
            int idx = -1;
            for (int k = 0; k < new_count; k++) {
                if (strcmp(new_devs[k].ip, ip) == 0) { idx = k; break; }
                if (h->mac[0] && strcasecmp(new_devs[k].mac, h->mac) == 0) {
                    idx = k; break;
                }
            }
            if (idx < 0) {
                if (new_count >= MAX_DEVICES) break;
                idx = new_count++;
                Device *d = &new_devs[idx];
                memset(d, 0, sizeof(*d));
                set_str(d->ip, sizeof(d->ip), ip);
                if (h->mac[0]) set_str(d->mac, sizeof(d->mac), h->mac);
                d->discovered_at = now;
                d->last_seen = now;
            } else {
                Device *d = &new_devs[idx];
                if (!d->mac[0] && h->mac[0])
                    set_str(d->mac, sizeof(d->mac), h->mac);
                if (h->ip[0] && strcmp(d->ip, h->ip) != 0 && !d->ip[0])
                    set_str(d->ip, sizeof(d->ip), h->ip);
            }
            apply_passive_host(&new_devs[idx], h, gateway_ip, local_ip);
            if (gateway_ip[0] && !gateway_mac[0] &&
                strcmp(new_devs[idx].ip, gateway_ip) == 0 && new_devs[idx].mac[0]) {
                set_str(gateway_mac, sizeof(gateway_mac), new_devs[idx].mac);
            }
            if (h->sources) passive_seen++;
        }
    }

    /* 3) Gateway (biliniyorsa ve hedef aralikta / varsayilan taramadaysa) her zaman listede */
    if (gateway_ip[0] && strcmp(gateway_ip, local_ip) != 0) {
        if (!gateway_mac[0])
            platform_get_mac_for_ip(gateway_ip, iface, gateway_mac, sizeof(gateway_mac));
        uint32_t gw_u32 = 0;
        int gw_in_scope = !cfg_cidr[0] ||
                          (ip_to_u32(gateway_ip, &gw_u32) == 0 &&
                           hosts_bsearch(hosts, nhosts, gw_u32) >= 0);
        int gw_found = 0;
        for (int i = 0; i < new_count; i++) {
            if (strcmp(new_devs[i].ip, gateway_ip) == 0) {
                if (!new_devs[i].mac[0] && gateway_mac[0])
                    set_str(new_devs[i].mac, sizeof(new_devs[i].mac), gateway_mac);
                else if (new_devs[i].mac[0] && !gateway_mac[0])
                    set_str(gateway_mac, sizeof(gateway_mac), new_devs[i].mac);
                gw_found = 1;
                break;
            }
        }
        if (!gw_found && gw_in_scope && gateway_mac[0] && new_count < MAX_DEVICES) {
            Device *d = &new_devs[new_count++];
            set_str(d->ip, sizeof(d->ip), gateway_ip);
            set_str(d->mac, sizeof(d->mac), gateway_mac);
            scanner_oui_lookup(gateway_mac, d->vendor, sizeof(d->vendor), NULL, 0);
            d->discovered_at = now;
            d->last_seen = now;
        }
    }

    /* 3b) Yerel cihaz her zaman listede (gercek sistem hostname'i ile) */
    int local_idx = -1;
    for (int i = 0; i < new_count; i++)
        if (strcmp(new_devs[i].ip, local_ip) == 0) { local_idx = i; break; }
    if (local_idx < 0 && new_count < MAX_DEVICES && local_ip[0]) {
        local_idx = new_count++;
        Device *d = &new_devs[local_idx];
        set_str(d->ip, sizeof(d->ip), local_ip);
        set_str(d->mac, sizeof(d->mac), local_mac);
        scanner_oui_lookup(local_mac, d->vendor, sizeof(d->vendor), NULL, 0);
        d->discovered_at = now;
        d->last_seen = now;
    }
    if (local_idx >= 0) {
        scanner_fill_local_hostname(&new_devs[local_idx]);
    }

    /* 3c) Hizli non-blocking /etc/hosts + reverse DNS (PTR) cozumlemesi */
    resolve_hostnames_ptr(new_devs, new_count, gateway_ip, now);

    /* 3d) SQLite'daki kayitli cihaz kimliklerini (hostname/vendor/device_type/first_seen) geri yukle */
    if (storage_is_ready() && new_count > 0) {
        StorageDeviceRecord *saved = (StorageDeviceRecord *)calloc(MAX_DEVICES, sizeof(*saved));
        if (saved) {
            int sn = storage_load_devices(saved, MAX_DEVICES);
            for (int i = 0; i < new_count; i++) {
                Device *d = &new_devs[i];
                if (!d->mac[0]) continue;
                for (int j = 0; j < sn; j++) {
                    if (strcasecmp(saved[j].mac, d->mac) != 0) continue;
                    if (saved[j].first_seen > 0 &&
                        (d->discovered_at == 0 || saved[j].first_seen < d->discovered_at))
                        d->discovered_at = saved[j].first_seen;
                    if ((!d->hostname[0] || scanner_is_uuid_or_garbage_hostname(d->hostname)) &&
                        saved[j].hostname[0] && !scanner_is_uuid_or_garbage_hostname(saved[j].hostname))
                        set_str(d->hostname, sizeof(d->hostname), saved[j].hostname);
                    if (vendor_is_generic(d->vendor) && !vendor_is_generic(saved[j].vendor))
                        set_str(d->vendor, sizeof(d->vendor), saved[j].vendor);
                    if (!type_is_informative(d->type) && type_is_informative(saved[j].device_type) &&
                        !(vendor_is_pc_hardware(d->vendor) &&
                          (strcmp(saved[j].device_type, "Android") == 0 ||
                           strcmp(saved[j].device_type, "Mobil") == 0)))
                        set_str(d->type, sizeof(d->type), saved[j].device_type);
                    break;
                }
            }
            free(saved);
        }
    }

    /* 4) Siniflandir */
    for (int i = 0; i < new_count; i++) {
        Device *d = &new_devs[i];
        d->is_gateway = gateway_ip[0] && strcmp(d->ip, gateway_ip) == 0;
        d->is_local = local_ip[0] && strcmp(d->ip, local_ip) == 0;
        scanner_classify_device(d, gateway_ip, local_ip);
    }

    /* 5) Sonuclari birlestir (onceki hostname/vendor/type/mac bilgilerini koru) */
    Device *persist_snap = (Device *)calloc(MAX_DEVICES, sizeof(Device));
    int persist_n = 0;

    platform_mutex_lock(&g_results_lock);
    for (int i = 0; i < new_count; i++) {
        Device *nd = &new_devs[i];
        int found = -1;
        for (int j = 0; j < g_results.device_count; j++) {
            if (strcmp(g_results.devices[j].ip, nd->ip) == 0) {
                found = j;
                break;
            }
        }
        if (found >= 0) {
            Device prev = g_results.devices[found];
            g_results.devices[found] = *nd;
            Device *cur = &g_results.devices[found];
            if (prev.discovered_at > 0 &&
                (cur->discovered_at == 0 || prev.discovered_at < cur->discovered_at))
                cur->discovered_at = prev.discovered_at;
            if (!cur->mac[0] && prev.mac[0])
                set_str(cur->mac, sizeof(cur->mac), prev.mac);
            if ((!cur->hostname[0] || scanner_is_uuid_or_garbage_hostname(cur->hostname)) &&
                prev.hostname[0] && !scanner_is_uuid_or_garbage_hostname(prev.hostname))
                set_str(cur->hostname, sizeof(cur->hostname), prev.hostname);
            if (vendor_is_generic(cur->vendor) && !vendor_is_generic(prev.vendor))
                set_str(cur->vendor, sizeof(cur->vendor), prev.vendor);
            if (!type_is_informative(cur->type) && type_is_informative(prev.type) &&
                !(vendor_is_pc_hardware(cur->vendor) &&
                  (strcmp(prev.type, "Android") == 0 || strcmp(prev.type, "Mobil") == 0))) {
                set_str(cur->type, sizeof(cur->type), prev.type);
                if (cur->risk == RISK_LOW && prev.risk == RISK_NONE)
                    cur->risk = RISK_NONE;
            }
            /* Korunan hostname/vendor ile siniflandirmayi yeniden calistir */
            scanner_classify_device(cur, gateway_ip, local_ip);
        } else if (g_results.device_count < MAX_DEVICES) {
            g_results.devices[g_results.device_count++] = *nd;
        }
    }
    int w = 0;
    for (int i = 0; i < g_results.device_count; i++) {
        if (difftime(now, g_results.devices[i].last_seen) <= DEVICE_TIMEOUT) {
            if (w != i) g_results.devices[w] = g_results.devices[i];
            w++;
        }
    }
    g_results.device_count = w;
    qsort(g_results.devices, (size_t)g_results.device_count,
          sizeof(Device), device_cmp);

    set_str(g_results.gateway_ip, sizeof(g_results.gateway_ip), gateway_ip);
    set_str(g_results.gateway_mac, sizeof(g_results.gateway_mac), gateway_mac);
    set_str(g_results.local_ip, sizeof(g_results.local_ip), local_ip);
    set_str(g_results.local_mac, sizeof(g_results.local_mac), local_mac);
    set_str(g_results.local_iface, sizeof(g_results.local_iface), iface);
    set_str(g_results.network_range, sizeof(g_results.network_range), network_range);
    g_results.last_scan_time = now;
    g_results.scan_count++;
    g_results.is_scanning = 0;

    g_results.total = g_results.device_count;
    g_results.routers = g_results.computers = g_results.mobile = 0;
    g_results.iot = g_results.unknown = 0;
    g_results.high_risk = g_results.medium_risk = 0;
    for (int i = 0; i < g_results.device_count; i++) {
        Device *d = &g_results.devices[i];
        if (d->is_gateway) g_results.routers++;
        else if (strstr(d->type, "Windows") || strstr(d->type, "Linux") ||
                 strstr(d->type, "Bilgisayar") || strstr(d->type, "Sanal"))
            g_results.computers++;
        else if (strstr(d->type, "Mobil") || strstr(d->type, "Apple") ||
                 strstr(d->type, "Android") || strstr(d->type, "Samsung"))
            g_results.mobile++;
        else if (strstr(d->type, "IoT") || strstr(d->type, "Kamera") ||
                 strstr(d->type, "Printer") || strstr(d->type, "Switch"))
            g_results.iot++;
        else if (strstr(d->type, "Bilinmeyen"))
            g_results.unknown++;
        if (d->risk == RISK_HIGH || d->risk == RISK_CRITICAL) g_results.high_risk++;
        if (d->risk == RISK_MEDIUM) g_results.medium_risk++;
        if (persist_snap && persist_n < MAX_DEVICES)
            persist_snap[persist_n++] = *d;
    }
    int total_now = g_results.device_count;

    g_last_stats.sent = sent;
    g_last_stats.replies = replies;
    g_last_stats.neighbors = neigh_seen;
    g_last_stats.passive_hosts = passive_seen;
    g_last_stats.send_errors = send_errors;
    g_last_stats.rounds = rounds;
    g_last_stats.pps_used = pps_used;
    g_last_stats.elapsed_ms = elapsed_ms;
    g_last_stats.used_fallback = used_fallback;
    set_str(g_last_stats.last_error, sizeof(g_last_stats.last_error), sweep_err);
    platform_mutex_unlock(&g_results_lock);

    /* Persist discovered devices to SQLite OUTSIDE g_results_lock */
    if (storage_is_ready() && persist_snap) {
        for (int i = 0; i < persist_n; i++) {
            const Device *d = &persist_snap[i];
            if (!d->mac[0]) continue;
            const char *os_hint = type_is_informative(d->type) ? d->type : "";
            (void)storage_upsert_device(d->mac, d->ip, d->hostname,
                                        d->vendor, os_hint, d->type, d->last_seen);
        }
    }

    /* Post-discovery Active Device Auto-Profiler (mDNS/SSDP/UPnP/NBSTAT/TCP hints)
     * for already-connected devices that haven't spoken DHCP/mDNS since startup. */
    if (!demo_is_active() && !atomic_load(&g_scanner_stopping) && persist_snap && persist_n > 0) {
        scanner_trigger_auto_profile(persist_snap, persist_n, gateway_ip, local_ip, now);
    }
    free(persist_snap);

    if (whole) scanner_log("Discovery complete: %d hosts (ARP=%d, neigh=%d, passive=%d, %d ms)",
                total_now, replies, neigh_seen, passive_seen, elapsed_ms);

    free(neighs);
    free(pd);
    free(new_devs);
    free(macs);
    free(got);
    free(hosts);
    return total_now;
}

int scanner_full_scan(void) {
    return scanner_full_scan_impl(NULL, 0);
}

int scanner_full_scan_wait(int timeout_ms) {
    int busy = 0;
    int rc = scanner_full_scan_impl(&busy, 0);
    if (!busy) return rc;
    if (timeout_ms <= 0) timeout_ms = 10000;
    int waited = 0;
    while (waited < timeout_ms && !atomic_load(&g_scanner_stopping)) {
        platform_mutex_lock(&g_results_lock);
        int scanning = g_results.is_scanning;
        int count = g_results.device_count;
        platform_mutex_unlock(&g_results_lock);
        if (!scanning) return count;
        platform_sleep_ms(25);
        waited += 25;
    }
    platform_mutex_lock(&g_results_lock);
    int count = g_results.device_count;
    platform_mutex_unlock(&g_results_lock);
    return count;
}

/* ========== Public API ========== */
void scanner_get_results(ScanResults *out) {
    if (!out) return;
    platform_mutex_lock(&g_results_lock);
    memcpy(out, &g_results, sizeof(ScanResults));
    platform_mutex_unlock(&g_results_lock);
}

void scanner_demo_set_results(const ScanResults *res) {
    if (!res) return;
    platform_mutex_lock(&g_results_lock);
    memcpy(&g_results, res, sizeof(ScanResults));
    platform_mutex_unlock(&g_results_lock);
}

void scanner_set_interface(const char *iface) {
    if (!iface || !iface[0]) {
        pthread_mutex_lock(&g_cfg_lock);
        g_cfg_iface[0] = '\0';
        pthread_mutex_unlock(&g_cfg_lock);
        passive_discovery_set_listener_iface("");
        return;
    }
    if (!platform_iface_is_valid(iface)) {
        scanner_log("Invalid interface name: %s", iface);
        return;
    }
    pthread_mutex_lock(&g_cfg_lock);
    set_str(g_cfg_iface, sizeof(g_cfg_iface), iface);
    pthread_mutex_unlock(&g_cfg_lock);
    passive_discovery_set_listener_iface(iface);
}

int scanner_get_interface(char *out, int len) {
    if (!out || len <= 0) return -1;
    pthread_mutex_lock(&g_cfg_lock);
    set_str(out, (size_t)len, g_cfg_iface[0] ? g_cfg_iface : "auto");
    pthread_mutex_unlock(&g_cfg_lock);
    return 0;
}

void scanner_set_cidr(const char *cidr) {
    if (!cidr || !cidr[0]) {
        pthread_mutex_lock(&g_cfg_lock);
        g_cfg_cidr[0] = '\0';
        pthread_mutex_unlock(&g_cfg_lock);
        return;
    }
    /* Dogrulama: tek IP veya /16../32 CIDR */
    char probe[64];
    snprintf(probe, sizeof(probe), "%s", cidr);
    const char *slash = strchr(probe, '/');
    if (slash) {
        int prefix = atoi(slash + 1);
        if (prefix < 16 || prefix > 32) {
            scanner_log("Invalid CIDR: %s", cidr);
            return;
        }
        char ip[64];
        size_t l = (size_t)(slash - probe);
        if (l >= sizeof(ip)) return;
        memcpy(ip, probe, l);
        ip[l] = '\0';
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) != 1) {
            scanner_log("Invalid CIDR: %s", cidr);
            return;
        }
    } else {
        struct in_addr a;
        if (inet_pton(AF_INET, probe, &a) != 1) {
            scanner_log("Invalid target IP/CIDR: %s", cidr);
            return;
        }
    }
    pthread_mutex_lock(&g_cfg_lock);
    set_str(g_cfg_cidr, sizeof(g_cfg_cidr), cidr);
    pthread_mutex_unlock(&g_cfg_lock);
}

void scanner_get_cidr(char *out, int len) {
    if (!out || len <= 0) return;
    pthread_mutex_lock(&g_cfg_lock);
    set_str(out, (size_t)len, g_cfg_cidr[0] ? g_cfg_cidr : "auto");
    pthread_mutex_unlock(&g_cfg_lock);
}

void scanner_set_pps(int pps) {
    pthread_mutex_lock(&g_cfg_lock);
    if (pps <= 0) {
        g_cfg_pps = ARP_DEFAULT_PPS_WIRED;
        g_cfg_pps_custom = 0;
    } else {
        if (pps < ARP_PPS_MIN) pps = ARP_PPS_MIN;
        if (pps > ARP_PPS_MAX) pps = ARP_PPS_MAX;
        g_cfg_pps = pps;
        g_cfg_pps_custom = 1;
    }
    pthread_mutex_unlock(&g_cfg_lock);
}

int scanner_get_pps(void) {
    pthread_mutex_lock(&g_cfg_lock);
    int v = g_cfg_pps;
    pthread_mutex_unlock(&g_cfg_lock);
    return v;
}

void scanner_get_stats(ScanStats *out) {
    if (!out) return;
    if (!g_initialized) {
        memset(out, 0, sizeof(*out));
        return;
    }
    platform_mutex_lock(&g_results_lock);
    *out = g_last_stats;
    platform_mutex_unlock(&g_results_lock);
}

void scanner_get_last_scan_stats(int *sent, int *replies, int *passive_hosts,
                                 int *elapsed_ms) {
    ScanStats st;
    scanner_get_stats(&st);
    if (sent) *sent = st.sent;
    if (replies) *replies = st.replies;
    if (passive_hosts) *passive_hosts = st.passive_hosts;
    if (elapsed_ms) *elapsed_ms = st.elapsed_ms;
}

/* ========== Otonom Tarama Thread ========== */
static void *auto_scan_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 20 && g_auto_scan_running; i++) platform_sleep_ms(100);
    while (g_auto_scan_running) {
        scanner_full_scan_impl(NULL, 1);
        for (int i = 0; i < g_scan_interval * 10 && g_auto_scan_running; i++)
            platform_sleep_ms(100);
    }
    g_auto_scan_alive = 0;
    return NULL;
}

void scanner_start_auto_scan(int interval_sec) {
    if (g_auto_scan_running) return;
    if (interval_sec < 1) interval_sec = 1;
    g_auto_scan_running = 1;
    g_scan_interval = interval_sec;
    platform_thread_t thread;
    g_auto_scan_alive = 1;
    if (platform_thread_create(&thread, auto_scan_thread, NULL) == 0)
        platform_thread_detach(thread);
    else
        g_auto_scan_running = g_auto_scan_alive = 0;
    scanner_log("Autonomous LAN scan started (every %ds)", interval_sec);
}

int scanner_is_profiling(void) {
    if (atomic_load(&g_profiler_running) != 0) return 1;
    long long last_end = atomic_load(&g_profiler_last_end_ts);
    if (last_end > 0 && (long long)time(NULL) - last_end <= 5) return 1;
    return 0;
}

/* ========== Post-Discovery Active Device Auto-Profiler ==========
 * Identifies already-connected LAN devices (phones with randomized MACs,
 * laptops, smart TVs, vacuums, printers, NAS) that already finished DHCP
 * before Ashwire started, using 4 fast non-blocking LAN-only probes:
 *   1) Active mDNS / DNS-SD multicast + reverse PTR (UDP 5353)
 *   2) Active SSDP M-SEARCH (UDP 1900) + safe LAN-only UPnP XML description
 *   3) Active NetBIOS NBSTAT (UDP 137)
 *   4) Lightweight parallel TCP characteristic port fingerprint (62078/5357/445/8008/5555/9100/22)
 */
static int prof_is_private_ipv4(uint32_t ip_h) {
    uint8_t a = (uint8_t)(ip_h >> 24);
    uint8_t b = (uint8_t)((ip_h >> 16) & 0xFF);
    if (a == 10) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    if (a == 192 && b == 168) return 1;
    return 0;
}

static int prof_build_mdns_query(unsigned char *buf, size_t cap, const char *qname, uint16_t qtype) {
    if (!buf || cap < 32 || !qname || !qname[0]) return -1;
    memset(buf, 0, 12);
    buf[5] = 1; /* QDCOUNT = 1 */
    size_t pos = 12;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t ll = dot ? (size_t)(dot - p) : strlen(p);
        if (ll == 0 || ll > 63 || pos + 1 + ll + 5 >= cap) return -1;
        buf[pos++] = (unsigned char)ll;
        memcpy(buf + pos, p, ll);
        pos += ll;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0;
    buf[pos++] = (unsigned char)(qtype >> 8);
    buf[pos++] = (unsigned char)(qtype & 0xFF);
    buf[pos++] = 0x80; /* QU=1 (request unicast reply when supported) */
    buf[pos++] = 0x01; /* IN */
    return (int)pos;
}

static void prof_probe_mdns(const AutoProfJob *job, double now_ts) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    unsigned char ttl = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    struct sockaddr_in mcast;
    memset(&mcast, 0, sizeof(mcast));
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(5353);
    inet_pton(AF_INET, "224.0.0.251", &mcast.sin_addr);

    static const char *const k_svcs[] = {
        "_services._dns-sd._udp.local",
        "_apple-mobdev2._tcp.local",
        "_companion-link._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_googlecast._tcp.local",
        "_androidtvremote2._tcp.local",
        "_device-info._tcp.local",
        "_workstation._tcp.local",
        "_smb._tcp.local",
        "_ipp._tcp.local",
        "_http._tcp.local",
        NULL
    };
    unsigned char qbuf[256];
    for (int i = 0; k_svcs[i] && !atomic_load(&g_scanner_stopping); i++) {
        int qlen = prof_build_mdns_query(qbuf, sizeof(qbuf), k_svcs[i], 12 /* PTR */);
        if (qlen > 0)
            (void)sendto(fd, qbuf, (size_t)qlen, 0, (struct sockaddr *)&mcast, sizeof(mcast));
    }
    /* Targeted reverse PTR mDNS queries for each unidentified LAN host */
    for (int i = 0; i < job->count && !atomic_load(&g_scanner_stopping); i++) {
        uint32_t ip_h = 0;
        if (ip_to_u32(job->ips[i], &ip_h) != 0) continue;
        char rev[64];
        snprintf(rev, sizeof(rev), "%u.%u.%u.%u.in-addr.arpa",
                 ip_h & 0xFFu, (ip_h >> 8) & 0xFFu, (ip_h >> 16) & 0xFFu, (ip_h >> 24) & 0xFFu);
        int qlen = prof_build_mdns_query(qbuf, sizeof(qbuf), rev, 12 /* PTR */);
        if (qlen > 0) {
            (void)sendto(fd, qbuf, (size_t)qlen, 0, (struct sockaddr *)&mcast, sizeof(mcast));
            /* Also unicast directly to host:5353 (iOS/macOS/Avahi respond unicast when QU=1) */
            struct sockaddr_in uni;
            memset(&uni, 0, sizeof(uni));
            uni.sin_family = AF_INET;
            uni.sin_port = htons(5353);
            uni.sin_addr.s_addr = htonl(ip_h);
            (void)sendto(fd, qbuf, (size_t)qlen, 0, (struct sockaddr *)&uni, sizeof(uni));
        }
    }

    int64_t deadline = mono_ns() + 700LL * 1000000LL;
    while (!atomic_load(&g_scanner_stopping)) {
        int64_t rem_ns = deadline - mono_ns();
        if (rem_ns <= 0) break;
        int wms = (int)(rem_ns / 1000000LL);
        if (wms < 1) wms = 1;
        if (wms > 25) wms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, wms) <= 0) continue;
        for (int g = 0; g < 32; g++) {
            unsigned char rbuf[1500];
            struct sockaddr_in src;
            socklen_t sl = sizeof(src);
            ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&src, &sl);
            if (n < 12) break;
            char sip[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, &src.sin_addr, sip, sizeof(sip));
            if (sip[0] && strcmp(sip, job->local_ip) != 0)
                passive_discovery_observe_udp(5353, sip, rbuf, (int)n, now_ts);
        }
    }
    close(fd);
}

static int prof_extract_xml_tag(const char *xml, const char *tag, char *out, size_t out_sz) {
    if (!xml || !tag || !out || out_sz == 0) return 0;
    out[0] = '\0';
    char open_t[48], close_t[48];
    snprintf(open_t, sizeof(open_t), "<%s>", tag);
    snprintf(close_t, sizeof(close_t), "</%s>", tag);
    const char *s = strcasestr(xml, open_t);
    if (!s) return 0;
    s += strlen(open_t);
    const char *e = strcasestr(s, close_t);
    if (!e || e <= s) return 0;
    size_t len = (size_t)(e - s);
    while (len > 0 && isspace((unsigned char)*s)) { s++; len--; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;
    if (len == 0) return 0;
    if (len >= out_sz) len = out_sz - 1;
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7F && c != '<' && c != '>') out[w++] = (char)c;
    }
    out[w] = '\0';
    return w > 0;
}

static void prof_fetch_upnp_xml(const char *expected_ip, const char *url, double now_ts) {
    if (!expected_ip || !url || strncasecmp(url, "http://", 7) != 0) return;
    const char *rest = url + 7;
    const char *sl = strchr(rest, '/');
    char hostport[96] = "", path[192] = "/";
    size_t hplen = sl ? (size_t)(sl - rest) : strlen(rest);
    if (hplen == 0 || hplen >= sizeof(hostport)) return;
    memcpy(hostport, rest, hplen);
    hostport[hplen] = '\0';
    if (sl) snprintf(path, sizeof(path), "%.191s", sl);
    char host[64] = "";
    int port = 80;
    char *col = strchr(hostport, ':');
    if (col) {
        *col = '\0';
        port = atoi(col + 1);
    }
    snprintf(host, sizeof(host), "%.63s", hostport);
    /* Strict LAN safety: only fetch from the exact responding RFC1918 host IP */
    if (strcmp(host, expected_ip) != 0 || port <= 0 || port > 65535) return;
    uint32_t ip_h = 0;
    if (ip_to_u32(host, &ip_h) != 0 || !prof_is_private_ipv4(ip_h)) return;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(ip_h);
    int cr = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (cr < 0 && errno != EINPROGRESS) { close(fd); return; }
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    if (poll(&pfd, 1, 200) <= 0) { close(fd); return; }
    int err = 0; socklen_t el = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) { close(fd); return; }

    char req[384];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.0\r\nHost: %s:%d\r\nUser-Agent: Ashwire/2.0\r\nConnection: close\r\n\r\n",
                        path, host, port);
    if (send(fd, req, (size_t)rlen, MSG_NOSIGNAL) <= 0) { close(fd); return; }

    char xml[8192];
    size_t got = 0;
    int64_t dl = mono_ns() + 250LL * 1000000LL;
    while (got + 1 < sizeof(xml) && !atomic_load(&g_scanner_stopping)) {
        int64_t rem = dl - mono_ns();
        if (rem <= 0) break;
        pfd.events = POLLIN; pfd.revents = 0;
        if (poll(&pfd, 1, (int)(rem / 1000000LL) + 1) <= 0) break;
        ssize_t n = recv(fd, xml + got, sizeof(xml) - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    xml[got] = '\0';
    if (got < 32) return;

    char friendly[64] = "", manuf[64] = "", model[64] = "", combined[96] = "";
    prof_extract_xml_tag(xml, "friendlyName", friendly, sizeof(friendly));
    prof_extract_xml_tag(xml, "manufacturer", manuf, sizeof(manuf));
    prof_extract_xml_tag(xml, "modelName", model, sizeof(model));
    if (manuf[0] && model[0]) snprintf(combined, sizeof(combined), "%.44s %.44s", manuf, model);
    else if (model[0]) snprintf(combined, sizeof(combined), "%.95s", model);
    else if (manuf[0]) snprintf(combined, sizeof(combined), "%.95s", manuf);

    const char *os_hint = NULL;
    if (strcasestr(combined, "samsung") || strcasestr(friendly, "tv") || strcasestr(combined, "bravia") ||
        strcasestr(combined, "lg ") || strcasestr(combined, "roku") || strcasestr(combined, "chromecast"))
        os_hint = "Media";
    else if (strcasestr(combined, "printer") || strcasestr(combined, "hp ") || strcasestr(combined, "epson") ||
             strcasestr(combined, "canon") || strcasestr(combined, "brother"))
        os_hint = "Printer";
    else if (strcasestr(combined, "router") || strcasestr(combined, "gateway") || strcasestr(combined, "fritz") ||
             strcasestr(combined, "tp-link") || strcasestr(combined, "asus") || strcasestr(combined, "mikrotik"))
        os_hint = "Router";
    else if (strcasestr(combined, "dreame") || strcasestr(combined, "roborock") || strcasestr(combined, "xiaomi") ||
             strcasestr(combined, "tuya") || strcasestr(combined, "philips hue") || strcasestr(combined, "sonos"))
        os_hint = "IoT";

    if (friendly[0] || combined[0] || os_hint) {
        passive_discovery_inject_hint(expected_ip, NULL, friendly[0] ? friendly : NULL,
                                      os_hint, combined[0] ? combined : NULL, "upnp", 4, now_ts);
    }
}

static void prof_probe_ssdp(const AutoProfJob *job, double now_ts) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    unsigned char ttl = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    struct sockaddr_in mcast;
    memset(&mcast, 0, sizeof(mcast));
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(1900);
    inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);

    static const char k_msearch[] =
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n";
    (void)sendto(fd, k_msearch, sizeof(k_msearch) - 1, 0, (struct sockaddr *)&mcast, sizeof(mcast));

    char loc_ips[8][MAX_IP_LEN];
    char loc_urls[8][256];
    int loc_n = 0;

    int64_t deadline = mono_ns() + 1100LL * 1000000LL;
    while (!atomic_load(&g_scanner_stopping)) {
        int64_t rem_ns = deadline - mono_ns();
        if (rem_ns <= 0) break;
        int wms = (int)(rem_ns / 1000000LL);
        if (wms < 1) wms = 1;
        if (wms > 25) wms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, wms) <= 0) continue;
        for (int g = 0; g < 32; g++) {
            unsigned char rbuf[1500];
            struct sockaddr_in src;
            socklen_t sl = sizeof(src);
            ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf) - 1, 0, (struct sockaddr *)&src, &sl);
            if (n < 16) break;
            rbuf[n] = '\0';
            char sip[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, &src.sin_addr, sip, sizeof(sip));
            if (!sip[0] || strcmp(sip, job->local_ip) == 0) continue;
            passive_discovery_observe_udp(1900, sip, rbuf, (int)n, now_ts);

            /* Record LOCATION URL (max 8 unique hosts) for safe LAN UPnP XML fetch */
            if (loc_n < 8) {
                int dup = 0;
                for (int k = 0; k < loc_n; k++)
                    if (strcmp(loc_ips[k], sip) == 0) { dup = 1; break; }
                if (!dup) {
                    const char *lp = strcasestr((const char *)rbuf, "\nLOCATION:");
                    if (!lp) lp = strcasestr((const char *)rbuf, "LOCATION:");
                    if (lp) {
                        lp = strchr(lp, ':');
                        if (lp) {
                            lp++;
                            while (*lp == ' ' || *lp == '\t') lp++;
                            const char *eol = strpbrk(lp, "\r\n");
                            size_t ul = eol ? (size_t)(eol - lp) : strlen(lp);
                            if (ul > 10 && ul < sizeof(loc_urls[0])) {
                                snprintf(loc_ips[loc_n], sizeof(loc_ips[0]), "%s", sip);
                                memcpy(loc_urls[loc_n], lp, ul);
                                loc_urls[loc_n][ul] = '\0';
                                loc_n++;
                            }
                        }
                    }
                }
            }
        }
    }
    close(fd);

    for (int i = 0; i < loc_n && !atomic_load(&g_scanner_stopping); i++) {
        prof_fetch_upnp_xml(loc_ips[i], loc_urls[i], now_ts);
    }
}

static void prof_probe_nbstat(const AutoProfJob *job, double now_ts) {
    /* Standard RFC 1002 NBSTAT Node Status Query (50 bytes) */
    static const unsigned char k_nbstat[50] = {
        0xA5, 0x5A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 'C','K','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
        'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
        0x00, 0x00, 0x21, 0x00, 0x01
    };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    int sent = 0;
    for (int i = 0; i < job->count && !atomic_load(&g_scanner_stopping); i++) {
        uint32_t ip_h = 0;
        if (ip_to_u32(job->ips[i], &ip_h) != 0) continue;
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(137);
        dst.sin_addr.s_addr = htonl(ip_h);
        if (sendto(fd, k_nbstat, sizeof(k_nbstat), 0, (struct sockaddr *)&dst, sizeof(dst)) > 0)
            sent++;
    }
    if (sent == 0) { close(fd); return; }

    int64_t deadline = mono_ns() + 450LL * 1000000LL;
    while (!atomic_load(&g_scanner_stopping)) {
        int64_t rem_ns = deadline - mono_ns();
        if (rem_ns <= 0) break;
        int wms = (int)(rem_ns / 1000000LL);
        if (wms < 1) wms = 1;
        if (wms > 25) wms = 25;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, wms) <= 0) continue;
        for (int g = 0; g < 32; g++) {
            unsigned char rbuf[512];
            struct sockaddr_in src;
            socklen_t sl = sizeof(src);
            ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&src, &sl);
            if (n < 57) break;
            char sip[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, &src.sin_addr, sip, sizeof(sip));
            if (!sip[0]) continue;
            /* Parse NBSTAT Answer: skip 12B header + encoded name + 10B RR header */
            int off = 12;
            while (off < (int)n && rbuf[off] != 0) {
                if ((rbuf[off] & 0xC0) == 0xC0) { off += 2; goto got_name; }
                off += 1 + rbuf[off];
            }
            off++;
        got_name:
            if (off + 11 > (int)n) continue;
            uint16_t rtype = (uint16_t)((rbuf[off] << 8) | rbuf[off + 1]);
            uint16_t rdlen = (uint16_t)((rbuf[off + 8] << 8) | rbuf[off + 9]);
            int rdata = off + 10;
            if (rtype != 0x0021 || rdata + (int)rdlen > (int)n || rdlen < 1) continue;
            int nnames = rbuf[rdata];
            int p = rdata + 1;
            char host_name[32] = "";
            int has_filesrv = 0;
            for (int k = 0; k < nnames && p + 18 <= rdata + (int)rdlen; k++, p += 18) {
                unsigned char suffix = rbuf[p + 15];
                uint16_t flags = (uint16_t)((rbuf[p + 16] << 8) | rbuf[p + 17]);
                int is_group = (flags & 0x8000u) != 0;
                if (!is_group && suffix == 0x20) has_filesrv = 1;
                if (!is_group && suffix == 0x00 && !host_name[0]) {
                    int nl = 15;
                    while (nl > 0 && (rbuf[p + nl - 1] == ' ' || rbuf[p + nl - 1] == 0)) nl--;
                    int w = 0;
                    for (int c = 0; c < nl && w + 1 < (int)sizeof(host_name); c++) {
                        unsigned char ch = rbuf[p + c];
                        if (ch >= 0x21 && ch < 0x7F) host_name[w++] = (char)ch;
                    }
                    host_name[w] = '\0';
                }
            }
            if (host_name[0] || has_filesrv) {
                passive_discovery_inject_hint(sip, NULL, host_name[0] ? host_name : NULL,
                                              has_filesrv ? "Windows" : NULL, NULL,
                                              "nbstat", 4, now_ts);
            }
        }
    }
    close(fd);
}

static void prof_probe_tcp_hints(const AutoProfJob *job, double now_ts) {
    /* High-signal characteristic ports (identifies iPhones w/ randomized MACs, Windows, Chromecast, Android, Printers, SSH) */
    static const uint16_t k_ports[] = { 62078, 5357, 445, 8008, 8009, 5555, 9100, 22 };
    const int nports = (int)(sizeof(k_ports) / sizeof(k_ports[0]));
    const int max_hosts = job->count < 16 ? job->count : 16;
    const int max_slots = 128;
    struct pollfd pfds[128];
    int slot_host[128];
    uint16_t slot_port[128];
    int nslots = 0;

    for (int i = 0; i < max_hosts && !atomic_load(&g_scanner_stopping); i++) {
        uint32_t ip_h = 0;
        if (ip_to_u32(job->ips[i], &ip_h) != 0) continue;
        for (int p = 0; p < nports && nslots < max_slots; p++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) continue;
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons(k_ports[p]);
            sa.sin_addr.s_addr = htonl(ip_h);
            int cr = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
            if (cr < 0 && errno != EINPROGRESS) {
                close(fd);
                continue;
            }
            pfds[nslots].fd = fd;
            pfds[nslots].events = POLLOUT;
            pfds[nslots].revents = 0;
            slot_host[nslots] = i;
            slot_port[nslots] = k_ports[p];
            nslots++;
        }
    }
    if (nslots == 0) return;

    int pending = nslots;
    int64_t deadline = mono_ns() + 450LL * 1000000LL;
    while (pending > 0 && !atomic_load(&g_scanner_stopping)) {
        int64_t rem_ns = deadline - mono_ns();
        if (rem_ns <= 0) break;
        int wms = (int)(rem_ns / 1000000LL);
        if (wms < 1) wms = 1;
        if (wms > 25) wms = 25;
        int pr = poll(pfds, (nfds_t)nslots, wms);
        if (pr <= 0) continue;
        for (int s = 0; s < nslots; s++) {
            if (pfds[s].fd < 0 || !pfds[s].revents) continue;
            int err = 0;
            socklen_t el = sizeof(err);
            int open_ok = (getsockopt(pfds[s].fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0);
            const char *hip = job->ips[slot_host[s]];
            uint16_t port = slot_port[s];
            if (open_ok) {
                if (port == 62078) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Apple/iOS", "iPhone/iPad (lockdownd)", "ios-sync", 6, now_ts);
                } else if (port == 5357) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Windows", NULL, "wsdapi", 5, now_ts);
                } else if (port == 445) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Windows", NULL, "smb", 3, now_ts);
                } else if (port == 8008 || port == 8009) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Media", "Google Cast / Smart TV", "googlecast", 5, now_ts);
                } else if (port == 5555) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Android", NULL, "adb", 5, now_ts);
                } else if (port == 9100) {
                    passive_discovery_inject_hint(hip, NULL, NULL, "Printer", NULL, "jetdirect", 5, now_ts);
                } else if (port == 22) {
                    /* Quick 80ms read for SSH banner */
                    struct pollfd bp = { .fd = pfds[s].fd, .events = POLLIN, .revents = 0 };
                    if (poll(&bp, 1, 80) > 0) {
                        char banner[128] = "";
                        ssize_t bn = recv(pfds[s].fd, banner, sizeof(banner) - 1, 0);
                        if (bn > 4) {
                            banner[bn] = '\0';
                            char *eol = strpbrk(banner, "\r\n");
                            if (eol) *eol = '\0';
                            const char *os = "Linux";
                            if (strcasestr(banner, "windows")) os = "Windows";
                            else if (strcasestr(banner, "dropbear") || strcasestr(banner, "mikrotik") ||
                                     strcasestr(banner, "routeros") || strcasestr(banner, "cisco"))
                                os = "Router";
                            passive_discovery_inject_hint(hip, NULL, NULL, os, banner, "ssh", 4, now_ts);
                        }
                    }
                }
            }
            close(pfds[s].fd);
            pfds[s].fd = -1;
            pending--;
        }
    }
    for (int s = 0; s < nslots; s++) {
        if (pfds[s].fd >= 0) close(pfds[s].fd);
    }
}

static void *auto_profile_thread(void *arg) {
    AutoProfJob *job = (AutoProfJob *)arg;
    double now_ts = (double)time(NULL);

    prof_probe_mdns(job, now_ts);
    if (!atomic_load(&g_scanner_stopping)) prof_probe_ssdp(job, now_ts);
    if (!atomic_load(&g_scanner_stopping)) prof_probe_nbstat(job, now_ts);
    if (!atomic_load(&g_scanner_stopping)) prof_probe_tcp_hints(job, now_ts);

    /* Merge enriched passive_discovery findings back into g_results & SQLite */
    if (!atomic_load(&g_scanner_stopping)) {
        PassiveHost *pd = (PassiveHost *)calloc(PASSIVE_MAX_HOSTS, sizeof(PassiveHost));
        Device *updated = (Device *)calloc(PROF_MAX_TARGETS, sizeof(Device));
        int upd_n = 0;
        if (pd) {
            int pn = passive_discovery_snapshot(pd, PASSIVE_MAX_HOSTS);
            platform_mutex_lock(&g_results_lock);
            for (int i = 0; i < pn; i++) {
                const PassiveHost *h = &pd[i];
                if (!h->ip[0] && !h->mac[0]) continue;
                for (int d = 0; d < g_results.device_count; d++) {
                    Device *dev = &g_results.devices[d];
                    int match = (h->ip[0] && strcmp(dev->ip, h->ip) == 0) ||
                                (h->mac[0] && dev->mac[0] && strcasecmp(dev->mac, h->mac) == 0);
                    if (!match) continue;
                    char prev_hn[MAX_HOSTNAME_LEN], prev_tp[64], prev_vn[MAX_VENDOR_LEN];
                    set_str(prev_hn, sizeof(prev_hn), dev->hostname);
                    set_str(prev_tp, sizeof(prev_tp), dev->type);
                    set_str(prev_vn, sizeof(prev_vn), dev->vendor);
                    apply_passive_host(dev, h, job->gateway_ip, job->local_ip);
                    if (vendor_is_generic(dev->vendor) && h->model[0]) {
                        if (strcasestr(h->os_hint, "Apple")) set_str(dev->vendor, sizeof(dev->vendor), "Apple Inc.");
                        else if (strcasestr(h->os_hint, "Windows")) set_str(dev->vendor, sizeof(dev->vendor), "Microsoft / Windows");
                        else if (strcasestr(h->os_hint, "Android")) set_str(dev->vendor, sizeof(dev->vendor), "Android Device");
                    }
                    scanner_classify_device(dev, job->gateway_ip, job->local_ip);
                    if ((strcmp(prev_hn, dev->hostname) != 0 ||
                         strcmp(prev_tp, dev->type) != 0 ||
                         strcmp(prev_vn, dev->vendor) != 0) &&
                        updated && upd_n < PROF_MAX_TARGETS) {
                        updated[upd_n++] = *dev;
                    }
                    break;
                }
            }
            /* Recompute summary counters */
            g_results.routers = g_results.computers = g_results.mobile = 0;
            g_results.iot = g_results.unknown = 0;
            for (int d = 0; d < g_results.device_count; d++) {
                Device *dev = &g_results.devices[d];
                if (dev->is_gateway) g_results.routers++;
                else if (strstr(dev->type, "Windows") || strstr(dev->type, "Linux") ||
                         strstr(dev->type, "Bilgisayar") || strstr(dev->type, "Sanal"))
                    g_results.computers++;
                else if (strstr(dev->type, "Mobil") || strstr(dev->type, "Apple") ||
                         strstr(dev->type, "Android") || strstr(dev->type, "Samsung"))
                    g_results.mobile++;
                else if (strstr(dev->type, "IoT") || strstr(dev->type, "Kamera") ||
                         strstr(dev->type, "Printer") || strstr(dev->type, "Switch"))
                    g_results.iot++;
                else if (strstr(dev->type, "Bilinmeyen"))
                    g_results.unknown++;
            }
            platform_mutex_unlock(&g_results_lock);

            if (storage_is_ready() && updated) {
                for (int i = 0; i < upd_n; i++) {
                    if (!updated[i].mac[0]) continue;
                    const char *os_h = type_is_informative(updated[i].type) ? updated[i].type : "";
                    (void)storage_upsert_device(updated[i].mac, updated[i].ip, updated[i].hostname,
                                                updated[i].vendor, os_h, updated[i].type, updated[i].last_seen);
                }
            }
            if (upd_n > 0)
                scanner_log("Auto-profiler identified %d previously unidentified device(s)", upd_n);
        }
        free(updated);
        free(pd);
    }

    free(job);
    atomic_store(&g_profiler_last_end_ts, (long long)time(NULL));
    atomic_store(&g_profiler_running, 0);
    atomic_store(&g_profiler_alive, 0);
    return NULL;
}

static void scanner_trigger_auto_profile(const Device *devs, int count,
                                         const char *gateway_ip, const char *local_ip,
                                         time_t now) {
    if (!devs || count <= 0 || atomic_load(&g_scanner_stopping)) return;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_profiler_running, &expected, 1))
        return; /* already profiling */

    AutoProfJob *job = (AutoProfJob *)calloc(1, sizeof(AutoProfJob));
    if (!job) { atomic_store(&g_profiler_running, 0); return; }
    set_str(job->gateway_ip, sizeof(job->gateway_ip), gateway_ip);
    set_str(job->local_ip, sizeof(job->local_ip), local_ip);

    pthread_mutex_lock(&g_prof_lock);
    for (int i = 0; i < count && job->count < PROF_MAX_TARGETS; i++) {
        const Device *d = &devs[i];
        if (!d->ip[0] || is_ipv6_text(d->ip) || d->is_local || hands_off(d->ip, d->mac)) continue;      /* seen, not asked */
        if (local_ip && local_ip[0] && strcmp(d->ip, local_ip) == 0) continue;
        uint32_t ip_h = 0;
        if (ip_to_u32(d->ip, &ip_h) != 0 || !prof_is_private_ipv4(ip_h)) continue;
        /* Profile devices missing hostname, vendor, or device type */
        int needs_id = (!d->hostname[0] || vendor_is_generic(d->vendor) || !type_is_informative(d->type));
        if (!needs_id) continue;

        int slot = -1, oldest = 0;
        for (int k = 0; k < g_prof_cache_n; k++) {
            if (strcmp(g_prof_cache[k].ip, d->ip) == 0) { slot = k; break; }
            if (g_prof_cache[k].last_ts < g_prof_cache[oldest].last_ts) oldest = k;
        }
        if (slot >= 0 && now - g_prof_cache[slot].last_ts < PROF_COOLDOWN_SEC)
            continue;
        if (slot < 0) {
            slot = (g_prof_cache_n < PROF_CACHE_MAX) ? g_prof_cache_n++ : oldest;
            set_str(g_prof_cache[slot].ip, sizeof(g_prof_cache[0].ip), d->ip);
        }
        g_prof_cache[slot].last_ts = now;
        set_str(job->ips[job->count++], sizeof(job->ips[0]), d->ip);
    }
    pthread_mutex_unlock(&g_prof_lock);

    if (job->count == 0) {
        free(job);
        atomic_store(&g_profiler_running, 0);
        return;
    }

    atomic_store(&g_profiler_alive, 1);
    platform_thread_t thr;
    if (platform_thread_create(&thr, auto_profile_thread, job) == 0) {
        platform_thread_detach(thr);
    } else {
        free(job);
        atomic_store(&g_profiler_running, 0);
        atomic_store(&g_profiler_alive, 0);
    }
}

/* ========== Baslatma / Temizlik ========== */
void scanner_init(void) {
    if (g_initialized) return;
    atomic_store(&g_scanner_stopping, 0);
    memset(&g_results, 0, sizeof(g_results));
    memset(&g_log, 0, sizeof(g_log));
    memset(&g_last_stats, 0, sizeof(g_last_stats));
    platform_mutex_init(&g_results_lock);
    platform_mutex_init(&g_log_lock);
    g_initialized = 1;
    scanner_log("Native L2 discovery started (raw ARP + kernel neigh + passive + active auto-profiler)");
}

void scanner_cleanup(void) {
    atomic_store(&g_scanner_stopping, 1);
    g_auto_scan_running = 0;
    for (int i = 0; i < 300 && (g_auto_scan_alive || atomic_load(&g_profiler_alive)); i++)
        platform_sleep_ms(10);
    if (g_auto_scan_alive || atomic_load(&g_profiler_alive)) return;
    platform_mutex_destroy(&g_results_lock);
    platform_mutex_destroy(&g_log_lock);
    g_initialized = 0;
}
