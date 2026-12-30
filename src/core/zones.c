/* zones.c — see zones.h. Kept in engine_state: "zone" (id -> level, name, building,
 * ranges, separated by tabs) and "zone_device" (MAC -> id). */
#include "zones.h"
#include "demo.h"
#include "storage.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int family, bits; unsigned char addr[16]; } Net;
typedef struct { Zone z; Net net[ZONE_MAX_RANGES]; } Entry;
typedef struct { char mac[18]; int id; } Assigned;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static Entry    g_zone[ZONE_MAX];
static int      g_zone_n;
static Assigned g_dev[ZONE_MAX_ASSIGNED];     /* sorted by MAC */
static int      g_dev_n, g_loaded;

static int same_bits(const unsigned char *a, const unsigned char *b, int bits) {
    int full = bits / 8, rest = bits % 8;
    return memcmp(a, b, (size_t)full) == 0 && (!rest || ((a[full] ^ b[full]) >> (8 - rest)) == 0);
}

/* "10.0.2.0/25", "10.0.2.7", "2001:db8::/64". Writes it back in its plain form. */
static int net_parse(const char *text, Net *n, char *plain, size_t plain_sz) {
    char buf[ZONE_RANGE_LEN];
    if (!text || strlen(text) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", text);
    char *slash = strchr(buf, '/');
    if (slash) *slash = '\0';
    memset(n, 0, sizeof(*n));
    n->family = strchr(buf, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(n->family, buf, n->addr) != 1) return -1;
    int max = n->family == AF_INET ? 32 : 128;
    n->bits = max;
    if (slash) {
        char *end;
        long v = strtol(slash + 1, &end, 10);
        if (!isdigit((unsigned char)slash[1]) || *end || v < 1 || v > max) return -1;
        n->bits = (int)v;
    }
    for (int i = n->bits; i < max; i++) n->addr[i / 8] &= (unsigned char)~(0x80 >> (i % 8));
    char ip[INET6_ADDRSTRLEN];
    inet_ntop(n->family, n->addr, ip, sizeof(ip));
    snprintf(plain, plain_sz, n->bits == max ? "%s" : "%s/%d", ip, n->bits);
    return 0;
}

static int mac_plain(const char *mac, char out[18]) {
    unsigned b[6];
    char tail;
    if (!mac || sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &tail) != 6) return -1;
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
    return 0;
}

static int by_mac(const void *a, const void *b) { return strcmp(((const Assigned *)a)->mac, ((const Assigned *)b)->mac); }

static int find_id(int id) {
    for (int i = 0; i < g_zone_n; i++) if (g_zone[i].z.id == id) return i;
    return -1;
}

static void load_locked(void) {
    if (g_loaded) return;
    g_loaded = 1;
    g_zone_n = g_dev_n = 0;
    if (demo_is_active()) return;
    StorageState *row = calloc(ZONE_MAX_ASSIGNED, sizeof(*row));
    int n = row ? storage_state_load("zone", NULL, row, ZONE_MAX) : 0;
    for (int i = 0; i < n; i++) {
        Entry *e = &g_zone[g_zone_n];
        memset(e, 0, sizeof(*e));
        e->z.id = atoi(row[i].key);
        char *rest = row[i].val, *lvl = strsep(&rest, "\t"), *name = strsep(&rest, "\t"), *bld = strsep(&rest, "\t"), *r;
        if (e->z.id <= 0 || !name || !bld) continue;
        e->z.level = atoi(lvl);
        snprintf(e->z.name, sizeof(e->z.name), "%s", name);
        snprintf(e->z.building, sizeof(e->z.building), "%s", bld);
        while (rest && (r = strsep(&rest, " ")) && e->z.range_n < ZONE_MAX_RANGES)
            if (net_parse(r, &e->net[e->z.range_n], e->z.range[e->z.range_n], ZONE_RANGE_LEN) == 0) e->z.range_n++;
        g_zone_n++;
    }
    n = row ? storage_state_load("zone_device", NULL, row, ZONE_MAX_ASSIGNED) : 0;
    for (int i = 0; i < n; i++) {
        Assigned *a = &g_dev[g_dev_n];
        a->id = atoi(row[i].val);
        if (mac_plain(row[i].key, a->mac) == 0 && find_id(a->id) >= 0) g_dev_n++;
    }
    qsort(g_dev, (size_t)g_dev_n, sizeof(*g_dev), by_mac);
    free(row);
}

void zones_reload(void) {
    pthread_mutex_lock(&g_lock);
    g_loaded = 0;
    load_locked();
    pthread_mutex_unlock(&g_lock);
}

static int by_place(const void *a, const void *b) {
    const Zone *x = a, *y = b;
    int c = strcmp(x->building, y->building);
    return c ? c : x->level != y->level ? (x->level < y->level) - (x->level > y->level) : strcmp(x->name, y->name);
}

int zones_list(Zone *out, int max) {
    pthread_mutex_lock(&g_lock);
    load_locked();
    int n = g_zone_n < max ? g_zone_n : max;
    for (int i = 0; i < n; i++) out[i] = g_zone[i].z;
    pthread_mutex_unlock(&g_lock);
    qsort(out, (size_t)n, sizeof(*out), by_place);
    return n;
}

static void clean(char *s) {   /* tabs separate the stored fields */
    size_t w = 0;
    for (size_t r = 0; s[r]; r++) {
        unsigned char c = (unsigned char)s[r];
        if (c < 0x20 || c == 0x7f) c = ' ';
        if (c == ' ' && (!w || s[w - 1] == ' ')) continue;
        s[w++] = (char)c;
    }
    if (w && s[w - 1] == ' ') w--;
    s[w] = '\0';
}

int zones_save(Zone *z, char *err, size_t err_sz) {
    Entry e = {.z = *z};
    err[0] = '\0';
    clean(e.z.name);
    clean(e.z.building);
    if (!e.z.name[0]) { snprintf(err, err_sz, "A zone needs a name"); return -1; }
    if (e.z.level < -20 || e.z.level > 200) { snprintf(err, err_sz, "The floor must be between -20 and 200"); return -1; }
    if (e.z.range_n < 0 || e.z.range_n > ZONE_MAX_RANGES) { snprintf(err, err_sz, "At most %d address ranges", ZONE_MAX_RANGES); return -1; }
    char val[sizeof(((StorageState *)0)->val)];
    int n = snprintf(val, sizeof(val), "%d\t%s\t%s\t", e.z.level, e.z.name, e.z.building);
    for (int i = 0; i < e.z.range_n; i++) {
        if (net_parse(z->range[i], &e.net[i], e.z.range[i], ZONE_RANGE_LEN) != 0) {
            snprintf(err, err_sz, "Not an address range: %.50s", z->range[i]);
            return -1;
        }
        if (n < (int)sizeof(val)) n += snprintf(val + n, sizeof(val) - (size_t)n, "%s%s", i ? " " : "", e.z.range[i]);
    }
    if (n >= (int)sizeof(val)) { snprintf(err, err_sz, "Too many address ranges for one zone"); return -1; }

    pthread_mutex_lock(&g_lock);
    load_locked();
    int at = z->id > 0 ? find_id(z->id) : g_zone_n, top = 0;
    if (z->id > 0 && at < 0) snprintf(err, err_sz, "There is no such zone");
    else if (at >= ZONE_MAX) snprintf(err, err_sz, "At most %d zones", ZONE_MAX);
    for (int i = 0; i < g_zone_n && !err[0]; i++) {
        const Entry *o = &g_zone[i];
        if (o->z.id > top) top = o->z.id;
        if (i == at) continue;
        if (!strcasecmp(o->z.name, e.z.name) && !strcasecmp(o->z.building, e.z.building))
            snprintf(err, err_sz, "There is already a zone with this name");
        for (int r = 0; r < e.z.range_n && !err[0]; r++)
            for (int k = 0; k < o->z.range_n; k++)
                if (!strcmp(o->z.range[k], e.z.range[r]))
                    snprintf(err, err_sz, "%.50s already belongs to %.63s", e.z.range[r], o->z.name);
    }
    if (!err[0]) {
        if (z->id <= 0) e.z.id = top + 1;
        char key[16];
        snprintf(key, sizeof(key), "%d", e.z.id);
        if (!demo_is_active() && storage_state_put("zone", key, val) != 0) {
            snprintf(err, err_sz, "The database did not take the change");
        } else {
            g_zone[at] = e;
            if (at == g_zone_n) g_zone_n++;
            *z = e.z;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return err[0] ? -1 : e.z.id;
}

int zones_delete(int id) {
    pthread_mutex_lock(&g_lock);
    load_locked();
    int at = find_id(id);
    if (at >= 0) {
        g_zone[at] = g_zone[--g_zone_n];
        int w = 0;
        for (int i = 0; i < g_dev_n; i++) {
            if (g_dev[i].id != id) g_dev[w++] = g_dev[i];
            else if (!demo_is_active()) storage_state_delete("zone_device", g_dev[i].mac);
        }
        g_dev_n = w;
        char key[16];
        snprintf(key, sizeof(key), "%d", id);
        if (!demo_is_active()) storage_state_delete("zone", key);
    }
    pthread_mutex_unlock(&g_lock);
    return at >= 0;
}

int zones_assign(const char *mac, int id) {
    Assigned a = {.id = id};
    if (mac_plain(mac, a.mac) != 0) return -1;
    int rc = -1;
    pthread_mutex_lock(&g_lock);
    load_locked();
    int at = 0;
    while (at < g_dev_n && strcmp(g_dev[at].mac, a.mac) < 0) at++;
    int there = at < g_dev_n && strcmp(g_dev[at].mac, a.mac) == 0;
    if (id == 0) {
        if (there) memmove(&g_dev[at], &g_dev[at + 1], sizeof(a) * (size_t)(--g_dev_n - at));
        if (there && !demo_is_active()) storage_state_delete("zone_device", a.mac);
        rc = 0;
    } else if (find_id(id) >= 0 && (there || g_dev_n < ZONE_MAX_ASSIGNED)) {
        char v[16];
        snprintf(v, sizeof(v), "%d", id);
        if (demo_is_active() || storage_state_put("zone_device", a.mac, v) == 0) {
            if (!there) memmove(&g_dev[at + 1], &g_dev[at], sizeof(a) * (size_t)(g_dev_n++ - at));
            g_dev[at] = a;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int zones_of(const char *ip, const char *mac, int *by_hand) {
    Assigned key;
    Net a;
    char plain[ZONE_RANGE_LEN];
    int id = 0, best = -1, hand = 0;
    int has_mac = mac_plain(mac, key.mac) == 0, has_ip = ip && net_parse(ip, &a, plain, sizeof(plain)) == 0;
    pthread_mutex_lock(&g_lock);
    load_locked();
    const Assigned *d = has_mac ? bsearch(&key, g_dev, (size_t)g_dev_n, sizeof(key), by_mac) : NULL;
    if (d) {
        id = d->id;
        hand = 1;
    }
    for (int i = 0; !d && has_ip && i < g_zone_n; i++)
        for (int r = 0; r < g_zone[i].z.range_n; r++) {
            const Net *n = &g_zone[i].net[r];
            if (n->family == a.family && n->bits > best && same_bits(n->addr, a.addr, n->bits)) {
                best = n->bits;
                id = g_zone[i].z.id;
            }
        }
    pthread_mutex_unlock(&g_lock);
    if (by_hand) *by_hand = hand;
    return id;
}
