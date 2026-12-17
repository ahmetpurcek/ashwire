/*
 * oui_db.c — Offline IEEE OUI Database (O(log N) binary search over 39k+ prefixes)
 */
#include "oui_db.h"
#include "app_config.h"
#include "platform.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t prefix;  /* 24-bit OUI: 0x00AABBCC */
    uint32_t off;     /* byte offset into g_oui_strpool */
} OuiEntry;

static OuiEntry        *g_oui = NULL;
static int              g_oui_count = 0;
static char            *g_oui_pool = NULL;
static size_t           g_oui_pool_len = 0;
static size_t           g_oui_pool_cap = 0;
static int              g_oui_inited = 0;
static platform_mutex_t g_oui_lock;
static int              g_oui_lock_init = 0;

static void oui_lock_ensure(void) {
    if (!g_oui_lock_init) {
        platform_mutex_init(&g_oui_lock);
        g_oui_lock_init = 1;
    }
}

static int parse_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int mac_to_prefix24(const char *mac, uint32_t *out) {
    if (!mac || !out) return -1;
    uint32_t v = 0;
    int digits = 0;
    for (const char *p = mac; *p && digits < 6; p++) {
        if (*p == ':' || *p == '-' || *p == '.' || *p == ' ') continue;
        int n = parse_hex_nibble(*p);
        if (n < 0) return -1;
        v = (v << 4) | (uint32_t)n;
        digits++;
    }
    if (digits < 6) return -1;
    *out = v;
    return 0;
}

static int oui_cmp(const void *a, const void *b) {
    uint32_t pa = ((const OuiEntry *)a)->prefix;
    uint32_t pb = ((const OuiEntry *)b)->prefix;
    return (pa > pb) - (pa < pb);
}

static uint32_t pool_append(const char *s, size_t len) {
    if (g_oui_pool_len + len + 1 > g_oui_pool_cap) {
        size_t ncap = g_oui_pool_cap ? g_oui_pool_cap * 2 : (1u << 20);
        while (ncap < g_oui_pool_len + len + 1) ncap *= 2;
        char *np = (char *)realloc(g_oui_pool, ncap);
        if (!np) return UINT32_MAX;
        g_oui_pool = np;
        g_oui_pool_cap = ncap;
    }
    uint32_t off = (uint32_t)g_oui_pool_len;
    memcpy(g_oui_pool + off, s, len);
    g_oui_pool[off + len] = '\0';
    g_oui_pool_len += len + 1;
    return off;
}

int oui_db_init(void) {
    oui_lock_ensure();
    platform_mutex_lock(&g_oui_lock);
    if (g_oui_inited) {
        int c = g_oui_count;
        platform_mutex_unlock(&g_oui_lock);
        return c;
    }

    char path[512] = "";
    if (ash_resolve_asset("oui.tsv", path, sizeof(path)) != 0) {
        g_oui_inited = 1;
        platform_mutex_unlock(&g_oui_lock);
        return -1;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        g_oui_inited = 1;
        platform_mutex_unlock(&g_oui_lock);
        return -1;
    }

    int cap = 42000;
    g_oui = (OuiEntry *)malloc((size_t)cap * sizeof(OuiEntry));
    if (!g_oui) {
        fclose(f);
        g_oui_inited = 1;
        platform_mutex_unlock(&g_oui_lock);
        return -1;
    }

    char line[384];
    int need_sort = 0;
    uint32_t prev_p = 0;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        char *vendor = tab + 1;
        char *nl = strpbrk(vendor, "\r\n");
        if (nl) *nl = '\0';
        if (!vendor[0]) continue;

        uint32_t pfx = 0;
        if (mac_to_prefix24(line, &pfx) != 0) continue;

        if (g_oui_count >= cap) {
            int ncap = cap * 2;
            OuiEntry *ne = (OuiEntry *)realloc(g_oui, (size_t)ncap * sizeof(OuiEntry));
            if (!ne) break;
            g_oui = ne;
            cap = ncap;
        }
        uint32_t off = pool_append(vendor, strlen(vendor));
        if (off == UINT32_MAX) break;
        if (g_oui_count > 0 && pfx < prev_p) need_sort = 1;
        prev_p = pfx;
        g_oui[g_oui_count].prefix = pfx;
        g_oui[g_oui_count].off = off;
        g_oui_count++;
    }
    fclose(f);

    if (need_sort && g_oui_count > 1) {
        qsort(g_oui, (size_t)g_oui_count, sizeof(OuiEntry), oui_cmp);
    }

    g_oui_inited = 1;
    int cnt = g_oui_count;
    platform_mutex_unlock(&g_oui_lock);
    fprintf(stderr, "[OUI] Loaded %d offline IEEE OUI entries from %s\n", cnt, path);
    return cnt;
}

void oui_db_cleanup(void) {
    if (!g_oui_lock_init) return;
    platform_mutex_lock(&g_oui_lock);
    free(g_oui);
    free(g_oui_pool);
    g_oui = NULL;
    g_oui_pool = NULL;
    g_oui_count = 0;
    g_oui_pool_len = 0;
    g_oui_pool_cap = 0;
    g_oui_inited = 0;
    platform_mutex_unlock(&g_oui_lock);
}

int oui_db_count(void) {
    return g_oui_count;
}

int oui_lookup(const char *mac, char *vendor_out, size_t vendor_sz) {
    if (!vendor_out || vendor_sz == 0) return -1;
    vendor_out[0] = '\0';
    if (!mac || !mac[0]) return -1;
    if (!g_oui_inited) oui_db_init();

    uint32_t pfx = 0;
    if (mac_to_prefix24(mac, &pfx) != 0) return -1;

    /* Check locally administered (randomized) MAC bit (bit 1 of first octet) */
    uint8_t b0 = (uint8_t)((pfx >> 16) & 0xFFu);

    platform_mutex_lock(&g_oui_lock);
    int lo = 0, hi = g_oui_count - 1;
    int found = -1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        uint32_t mp = g_oui[mid].prefix;
        if (mp == pfx) { found = mid; break; }
        if (mp < pfx) lo = mid + 1;
        else hi = mid - 1;
    }
    if (found >= 0 && g_oui_pool) {
        snprintf(vendor_out, vendor_sz, "%s", g_oui_pool + g_oui[found].off);
        platform_mutex_unlock(&g_oui_lock);
        return 0;
    }
    platform_mutex_unlock(&g_oui_lock);

    if ((b0 & 0x02u) && !(b0 & 0x01u)) {
        snprintf(vendor_out, vendor_sz, "Private / Randomized MAC");
        return 0;
    }
    return -1;
}

static int ci_has(const char *hay, const char *needle) {
    if (!hay || !needle) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return 1;
    }
    return 0;
}

const char *oui_guess_device_type(const char *vendor) {
    if (!vendor || !vendor[0]) return NULL;
    if (ci_has(vendor, "Cisco") || ci_has(vendor, "MikroTik") ||
        ci_has(vendor, "Ubiquiti") || ci_has(vendor, "TP-Link") ||
        ci_has(vendor, "Routerboard") || ci_has(vendor, "NETGEAR") ||
        ci_has(vendor, "Juniper") || ci_has(vendor, "Aruba") ||
        ci_has(vendor, "D-Link") || ci_has(vendor, "ASUS") ||
        ci_has(vendor, "Zyxel") || ci_has(vendor, "Huawei"))
        return "Network / AP";
    if (ci_has(vendor, "Apple"))
        return "Apple Device";
    if (ci_has(vendor, "Samsung") || ci_has(vendor, "Xiaomi") ||
        ci_has(vendor, "OnePlus") || ci_has(vendor, "Google") ||
        ci_has(vendor, "OPPO") || ci_has(vendor, "Motorola"))
        return "Mobile / Smart";
    if (ci_has(vendor, "Hikvision") || ci_has(vendor, "Dahua") ||
        ci_has(vendor, "Axis Communications") || ci_has(vendor, "Reolink") ||
        ci_has(vendor, "Wyze"))
        return "IP Camera";
    if (ci_has(vendor, "Synology") || ci_has(vendor, "QNAP") ||
        ci_has(vendor, "Western Digital"))
        return "NAS / Storage";
    if (ci_has(vendor, "VMware") || ci_has(vendor, "QEMU") ||
        ci_has(vendor, "Proxmox") || ci_has(vendor, "Xensource") ||
        ci_has(vendor, "VirtualBox") || ci_has(vendor, "Parallels"))
        return "Virtual Machine";
    if (ci_has(vendor, "Raspberry Pi") || ci_has(vendor, "Espressif") ||
        ci_has(vendor, "Tuya") || ci_has(vendor, "Sonos") ||
        ci_has(vendor, "Philips Lighting") || ci_has(vendor, "Ring"))
        return "IoT / Embedded";
    if (ci_has(vendor, "HP Inc") || ci_has(vendor, "Hewlett Packard") ||
        ci_has(vendor, "Brother") || ci_has(vendor, "Canon") ||
        ci_has(vendor, "Epson") || ci_has(vendor, "Xerox"))
        return "Printer / Office";
    if (ci_has(vendor, "Intel") || ci_has(vendor, "Realtek") ||
        ci_has(vendor, "Dell") || ci_has(vendor, "Lenovo") ||
        ci_has(vendor, "Micro-Star") || ci_has(vendor, "Giga-Byte"))
        return "Workstation / PC";
    return NULL;
}
