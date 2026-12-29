/*
 * arp_scanner.c — Native L2 Kesif Motoru (Sprint 1)
 *
 * - Ham AF_PACKET / ETH_P_ARP sweep: ping/popen YOK, /proc/net/arp YOK.
 * - CIDR / tek hedef destegi (/16 .. /32), ayarlanabilir hiz limiti (pps).
 * - Pasif coklu protokol kesfi (passive_discovery) sonuclariyla birlestirme.
 * - OUI tabanli uretici + DHCP/mDNS/SSDP/LLDP sinyaliyle cihaz siniflandirma.
 */
#include "arp_scanner.h"
#include "passive_discovery.h"
#include "oui_db.h"
#include "storage.h"
#include "notifier.h"
#include "demo.h"
#include <stdatomic.h>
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
static int g_scan_interval = SCAN_INTERVAL;

/* Kesif yapilandirmasi */
static char g_cfg_iface[MAX_IFACE_LEN] = {0};
static char g_cfg_cidr[64] = {0};
static int  g_cfg_pps = 1000;
static volatile int g_last_sent = 0;
static volatile int g_last_replies = 0;
static volatile int g_last_passive = 0;
static volatile int g_last_elapsed_ms = 0;

#define ARP_MAX_HOSTS 65536
#define ARP_TAIL_WAIT_MS 700
#define ARP_PPS_MIN 50
#define ARP_PPS_MAX 20000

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

static void set_type(Device *d, const char *type) {
    if (!d || !type) return;
    snprintf(d->type, sizeof(d->type), "%s", type);
}

static const char *type_from_os_hint(const char *hint) {
    if (!hint || !hint[0]) return NULL;
    if (strcasestr(hint, "apple")) return "Apple/iOS";
    if (strcasestr(hint, "android")) return "Android";
    if (strcasestr(hint, "windows")) return "Windows";
    if (strcasestr(hint, "linux")) return "Linux";
    if (strcasestr(hint, "camera") || strcasestr(hint, "kamera")) return "IP Kamera";
    if (strcasestr(hint, "printer") || strcasestr(hint, "yazici")) return "Printer";
    if (strcasestr(hint, "switch")) return "Switch";
    if (strcasestr(hint, "router")) return "Router/Gateway";
    if (strcasestr(hint, "media")) return "IoT / Media";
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
    if (!v || !v[0] || strcmp(v, "Bilinmiyor") == 0 ||
        strcmp(v, "Rastgele MAC (LAA)") == 0)
        return;
    char hint[32] = {0};
    scanner_oui_lookup(d->mac, NULL, 0, hint, sizeof(hint));
    const char *t = type_from_os_hint(hint);
    if (t) { set_type(d, t); return; }
    if (strcasestr(v, "apple")) set_type(d, "Apple/iOS");
    else if (strcasestr(v, "samsung") || strcasestr(v, "xiaomi") ||
             strcasestr(v, "huawei") || strcasestr(v, "google"))
        set_type(d, "Android");
    else if (strcasestr(v, "dell") || strcasestr(v, "hp inc") ||
             strcasestr(v, "asustek") || strcasestr(v, "lenovo"))
        set_type(d, "Windows");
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
        return;
    }
    if (!d->vendor[0] || strcmp(d->vendor, "Bilinmiyor") == 0) {
        char hint[32] = {0};
        scanner_oui_lookup(d->mac, d->vendor, sizeof(d->vendor), hint, sizeof(hint));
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
    if (!d->hostname[0] && h->hostname[0])
        set_str(d->hostname, sizeof(d->hostname), h->hostname);
    if (h->os_hint[0] && !type_is_informative(d->type)) {
        const char *t = type_from_os_hint(h->os_hint);
        if (t) set_type(d, t);
    }
    /* Servis/model ipuclari (os_hint bos kaldiysa) */
    if (!type_is_informative(d->type) && h->services[0]) {
        const char *sv = h->services;
        if (strstr(sv, "mdns:_adb")) set_type(d, "Android");
        else if (strstr(sv, "mdns:_airplay") || strstr(sv, "mdns:_raop"))
            set_type(d, "Apple/iOS");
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
    if (!d->vendor[0] || strcmp(d->vendor, "Bilinmiyor") == 0 ||
        strcmp(d->vendor, "Rastgele MAC (LAA)") == 0) {
        if (h->vendor_class[0] && h->model[0])
            set_str(d->vendor, sizeof(d->vendor), h->model);
        else if (h->vendor_class[0])
            set_str(d->vendor, sizeof(d->vendor), h->vendor_class);
        else if (strstr(d->type, "Apple")) set_str(d->vendor, sizeof(d->vendor), "Apple Inc.");
        else if (strstr(d->type, "Printer") || strstr(d->type, "IP Kamera")) {
            if (h->model[0]) set_str(d->vendor, sizeof(d->vendor), h->model);
        } else if (strcmp(d->vendor, "Rastgele MAC (LAA)") != 0 &&
                   strcmp(d->vendor, "Bilinmiyor") != 0) {
            /* mevcut OUI vendor korunur */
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
static int64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void build_arp_request(unsigned char frame[42],
                              const unsigned char own_mac[6],
                              uint32_t own_ip_h, uint32_t target_ip_h) {
    memset(frame, 0, 42);
    memset(frame, 0xFF, 6);                       /* dst: broadcast */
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

static void arp_drain_replies(int fd, const uint32_t *hosts, int nhosts,
                              unsigned char *macs, unsigned char *got,
                              int *replies) {
    for (int guard = 0; guard < 256; guard++) {
        unsigned char buf[128];
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n < 42) continue;
        if (buf[12] != 0x08 || buf[13] != 0x06) continue;
        if (buf[14] != 0x00 || buf[15] != 0x01) continue;   /* htype */
        if (buf[16] != 0x08 || buf[17] != 0x00) continue;   /* ptype */
        if (buf[20] != 0x00 || buf[21] != 0x02) continue;   /* reply */
        if (buf[18] != 6 || buf[19] != 4) continue;
        uint32_t sip_n, tip_n;
        memcpy(&sip_n, buf + 28, 4);
        memcpy(&tip_n, buf + 38, 4);
        uint32_t sip = ntohl(sip_n);
        uint32_t tip = ntohl(tip_n);
        (void)tip;
        if (!mac_usable(buf + 22)) continue;
        /* host listesi sirali: ikili arama */
        int lo = 0, hi = nhosts - 1, found = -1;
        while (lo <= hi) {
            int mid = lo + (hi - lo) / 2;
            if (hosts[mid] == sip) { found = mid; break; }
            if (hosts[mid] < sip) lo = mid + 1; else hi = mid - 1;
        }
        if (found >= 0 && !got[found]) {
            memcpy(macs + (size_t)found * 6, buf + 22, 6);
            got[found] = 1;
            (*replies)++;
        }
    }
}

static int raw_arp_sweep(const char *iface, const char *local_ip,
                         const unsigned char own_mac[6],
                         const uint32_t *hosts, int nhosts,
                         unsigned char *macs, unsigned char *got,
                         int *sent_out, int *replies_out, int *elapsed_ms_out) {
    int ifindex = (int)if_nametoindex(iface);
    if (ifindex <= 0) {
        scanner_log("Raw ARP: invalid interface %s", iface);
        return -1;
    }
    uint32_t own_ip_h = 0;
    if (ip_to_u32(local_ip, &own_ip_h) != 0) {
        scanner_log("Raw ARP: no local IPv4 address (%s)", iface);
        return -1;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) {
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
        scanner_log("Raw ARP: bind failed (%s)", strerror(errno));
        close(fd);
        return -1;
    }
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) < 0) {
        /* kritik degil */
    }
    int rcvbuf = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_ll dst = bind_addr;
    dst.sll_halen = 6;
    memset(dst.sll_addr, 0xFF, 6);

    int pps = g_cfg_pps;
    if (pps < ARP_PPS_MIN) pps = ARP_PPS_MIN;
    if (pps > ARP_PPS_MAX) pps = ARP_PPS_MAX;
    int64_t interval_ns = 1000000000LL / pps;

    int sent = 0, replies = 0;
    unsigned char frame[42];
    int64_t start_ns = mono_ns();
    int64_t next_send_ns = start_ns;

    for (int i = 0; i < nhosts; i++) {
        if (hosts[i] == own_ip_h) continue;   /* kendimize ARP atmıyoruz */
        int64_t now;
        while ((now = mono_ns()) < next_send_ns) {
            int64_t wait_ns = next_send_ns - now;
            int wait_ms = (int)((wait_ns + 999999LL) / 1000000LL);
            if (wait_ms < 1) wait_ms = 1;
            if (wait_ms > 20) wait_ms = 20;
            struct pollfd pfd;
            pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
            int pr = poll(&pfd, 1, wait_ms);
            if (pr > 0 && (pfd.revents & POLLIN))
                arp_drain_replies(fd, hosts, nhosts, macs, got, &replies);
        }
        build_arp_request(frame, own_mac, own_ip_h, hosts[i]);
        if (sendto(fd, frame, 42, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0)
            sent++;
        next_send_ns += interval_ns;
        arp_drain_replies(fd, hosts, nhosts, macs, got, &replies);
    }

    int64_t deadline = next_send_ns + (int64_t)ARP_TAIL_WAIT_MS * 1000000LL;
    for (;;) {
        int64_t now = mono_ns();
        if (now >= deadline) break;
        int wait_ms = (int)((deadline - now + 999999LL) / 1000000LL);
        if (wait_ms < 1) wait_ms = 1;
        if (wait_ms > 40) wait_ms = 40;
        struct pollfd pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        int pr = poll(&pfd, 1, wait_ms);
        if (pr > 0 && (pfd.revents & POLLIN))
            arp_drain_replies(fd, hosts, nhosts, macs, got, &replies);
        else if (pr < 0 && errno != EINTR)
            break;
    }
    close(fd);

    int elapsed = (int)((mono_ns() - start_ns) / 1000000LL);
    if (sent_out) *sent_out = sent;
    if (replies_out) *replies_out = replies;
    if (elapsed_ms_out) *elapsed_ms_out = elapsed;
    return 0;
}

/* ========== Arayuz / Meta bilgi ========== */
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
    for (int i = 0; i < n; i++) {
        if (def[0] && strcmp(list[i].name, def) == 0 && list[i].has_ipv4) {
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
int scanner_full_scan(void) {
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
        return -1;
    }
    g_results.is_scanning = 1;
    platform_mutex_unlock(&g_results_lock);

    char iface[MAX_IFACE_LEN] = {0};
    char local_ip[MAX_IP_LEN] = {0};
    char local_mac[MAX_MAC_LEN] = {0};
    char gateway_ip[MAX_IP_LEN] = {0};
    char gateway_mac[MAX_MAC_LEN] = {0};
    char network_range[64] = {0};

    PlatformIface pif;
    memset(&pif, 0, sizeof(pif));
    int pick_err = choose_interface(g_cfg_iface[0] ? g_cfg_iface : NULL, &pif);
    if (pick_err != 0) {
        if (pick_err == -2)
            scanner_log("Interface %s has no IPv4 address", g_cfg_iface);
        else
            scanner_log("Interface not found: %s", g_cfg_iface[0] ? g_cfg_iface : "auto");
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }
    set_str(iface, sizeof(iface), pif.name);
    set_str(local_ip, sizeof(local_ip), pif.ip);
    set_str(local_mac, sizeof(local_mac), pif.mac);
    platform_get_gateway(gateway_ip, sizeof(gateway_ip),
                         gateway_mac, sizeof(gateway_mac));

    const char *spec = g_cfg_cidr[0] ? g_cfg_cidr : pif.network;
    if (!spec || !spec[0]) {
        platform_get_network_range(iface, local_ip, network_range, sizeof(network_range));
        spec = network_range;
    }
    uint32_t *hosts = (uint32_t *)malloc(sizeof(uint32_t) * ARP_MAX_HOSTS);
    if (!hosts) {
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }
    int nhosts = 0;
    if (parse_target_spec(spec, hosts, ARP_MAX_HOSTS, &nhosts,
                          network_range, sizeof(network_range)) != 0) {
        scanner_log("Invalid CIDR/target: %s (/16 - /32 supported)", spec ? spec : "-");
        free(hosts);
        platform_mutex_lock(&g_results_lock);
        g_results.is_scanning = 0;
        platform_mutex_unlock(&g_results_lock);
        return -1;
    }

    scanner_log("Discovery: iface=%s ip=%s mac=%s net=%s pps=%d",
                iface, local_ip, local_mac[0] ? local_mac : "-",
                network_range, g_cfg_pps);
    scanner_log("Gateway: %s (%s)", gateway_ip[0] ? gateway_ip : "-",
                gateway_mac[0] ? gateway_mac : "-");

    unsigned char own_mac[6];
    if (parse_mac(local_mac, own_mac) != 0) {
        scanner_log("Failed to read local MAC: %s", local_mac);
        memset(own_mac, 0, sizeof(own_mac));
        own_mac[0] = 0x02;   /* fallback: LAA, gonderim yine de denenir */
    }
    unsigned char *macs = (unsigned char *)calloc((size_t)nhosts, 6);
    unsigned char *got  = (unsigned char *)calloc((size_t)nhosts, 1);
    int sent = 0, replies = 0, elapsed_ms = 0;
    int sweep_ok = 0;
    if (macs && got) {
        sweep_ok = raw_arp_sweep(iface, local_ip, own_mac, hosts, nhosts,
                                 macs, got, &sent, &replies, &elapsed_ms) == 0;
    }
    if (!sweep_ok) {
        sent = 0; replies = 0; elapsed_ms = 0;
    }
    scanner_log("Raw ARP sweep: sent=%d replies=%d elapsed=%d ms",
                sent, replies, elapsed_ms);

    /* Yeni cihaz listesi (heap: 4096 * Device) */
    Device *new_devs = (Device *)calloc(MAX_DEVICES, sizeof(Device));
    PassiveHost *pd = (PassiveHost *)calloc(PASSIVE_MAX_HOSTS, sizeof(PassiveHost));
    if (!new_devs) {
        free(macs); free(got); free(hosts);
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
        }
    }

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
            if (h->sources) passive_seen++;
        }
    }

    /* 3) Yerel cihaz her zaman listede */
    int local_found = 0;
    for (int i = 0; i < new_count; i++)
        if (strcmp(new_devs[i].ip, local_ip) == 0) { local_found = 1; break; }
    if (!local_found && new_count < MAX_DEVICES && local_ip[0]) {
        Device *d = &new_devs[new_count++];
        set_str(d->ip, sizeof(d->ip), local_ip);
        set_str(d->mac, sizeof(d->mac), local_mac);
        scanner_oui_lookup(local_mac, d->vendor, sizeof(d->vendor), NULL, 0);
        d->discovered_at = now;
        d->last_seen = now;
    }

    /* 4) Siniflandir */
    for (int i = 0; i < new_count; i++) {
        Device *d = &new_devs[i];
        d->is_gateway = gateway_ip[0] && strcmp(d->ip, gateway_ip) == 0;
        d->is_local = local_ip[0] && strcmp(d->ip, local_ip) == 0;
        scanner_classify_device(d, gateway_ip, local_ip);
    }

    /* 5) Sonuclari birlestir */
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
            time_t keep_disc = g_results.devices[found].discovered_at;
            g_results.devices[found] = *nd;
            if (keep_disc > 0) g_results.devices[found].discovered_at = keep_disc;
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
    /* The first scan reports what joined while the engine was off, but only in
     * a network that was seen before: elsewhere every device would be new. */
    int known_here = 0;
    for (int i = 0; g_results.scan_count == 1 && storage_is_ready() && !known_here && i < g_results.device_count; i++)
        known_here = !g_results.devices[i].is_local && g_results.devices[i].mac[0] &&
                     storage_get_device_first_seen(g_results.devices[i].mac) > 0;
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
        /* Persist discovered host to SQLite3 & restore original first_seen */
        if (storage_is_ready() && d->mac[0]) {
            time_t fs = storage_get_device_first_seen(d->mac);
            if (fs > 0 && (d->discovered_at == 0 || fs < d->discovered_at))
                d->discovered_at = fs;
            int is_new_mac = storage_upsert_device(d->mac, d->ip, d->hostname,
                                                   d->vendor, "", d->type, d->last_seen);
            if (is_new_mac == 1 && (g_results.scan_count > 1 || known_here)) {
                char ndet[192];
                snprintf(ndet, sizeof(ndet), "New MAC %s (%s) joined on %s",
                         d->mac, d->vendor[0] ? d->vendor : "Unknown", d->ip);
                notifier_emit(NOTIF_EVT_NEW_MAC, "MEDIUM", "New Unknown Device on LAN",
                              d->ip, g_results.gateway_ip, ndet);
            }
        }
    }
    int total_now = g_results.device_count;
    platform_mutex_unlock(&g_results_lock);

    g_last_sent = sent;
    g_last_replies = replies;
    g_last_passive = passive_seen;
    g_last_elapsed_ms = elapsed_ms;

    scanner_log("Discovery complete: %d hosts (ARP=%d, passive=%d, %d ms)",
                total_now, replies, passive_seen, elapsed_ms);

    free(pd);
    free(new_devs);
    free(macs);
    free(got);
    free(hosts);
    return total_now;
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
        g_cfg_iface[0] = '\0';
        return;
    }
    if (!platform_iface_is_valid(iface)) {
        scanner_log("Invalid interface name: %s", iface);
        return;
    }
    set_str(g_cfg_iface, sizeof(g_cfg_iface), iface);
}

int scanner_get_interface(char *out, int len) {
    if (!out || len <= 0) return -1;
    if (!g_cfg_iface[0]) {
        set_str(out, (size_t)len, "auto");
        return 0;
    }
    set_str(out, (size_t)len, g_cfg_iface);
    return 0;
}

void scanner_set_cidr(const char *cidr) {
    if (!cidr || !cidr[0]) {
        g_cfg_cidr[0] = '\0';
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
    set_str(g_cfg_cidr, sizeof(g_cfg_cidr), cidr);
}

void scanner_get_cidr(char *out, int len) {
    if (!out || len <= 0) return;
    set_str(out, (size_t)len, g_cfg_cidr[0] ? g_cfg_cidr : "auto");
}

void scanner_set_pps(int pps) {
    if (pps < ARP_PPS_MIN) pps = ARP_PPS_MIN;
    if (pps > ARP_PPS_MAX) pps = ARP_PPS_MAX;
    g_cfg_pps = pps;
}

int scanner_get_pps(void) {
    return g_cfg_pps;
}

void scanner_get_last_scan_stats(int *sent, int *replies, int *passive_hosts,
                                 int *elapsed_ms) {
    if (sent) *sent = g_last_sent;
    if (replies) *replies = g_last_replies;
    if (passive_hosts) *passive_hosts = g_last_passive;
    if (elapsed_ms) *elapsed_ms = g_last_elapsed_ms;
}

/* ========== Otonom Tarama Thread ========== */
static void *auto_scan_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 20 && g_auto_scan_running; i++) platform_sleep_ms(100);
    while (g_auto_scan_running) {
        scanner_full_scan();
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

/* ========== Baslatma / Temizlik ========== */
void scanner_init(void) {
    if (g_initialized) return;
    memset(&g_results, 0, sizeof(g_results));
    memset(&g_log, 0, sizeof(g_log));
    platform_mutex_init(&g_results_lock);
    platform_mutex_init(&g_log_lock);
    g_initialized = 1;
    scanner_log("Native L2 discovery started (raw ARP + passive listeners)");
}

void scanner_cleanup(void) {
    g_auto_scan_running = 0;
    for (int i = 0; i < 300 && g_auto_scan_alive; i++) platform_sleep_ms(10);
    if (g_auto_scan_alive) return;   /* a long scan still uses the locks */
    platform_mutex_destroy(&g_results_lock);
    platform_mutex_destroy(&g_log_lock);
    g_initialized = 0;
}
