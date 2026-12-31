/*
 * atlas_mmdb.c — sıfır bağımlılıklı minimal MaxMind DB (MMDB) okuyucusu.
 * GeoLite2-Country / City / ASN dosyalarında ülke, şehir, ISP ve ASN alanlarını
 * çözer. Harici bir kütüphane gerektirmez; dosya belleğe alınır (cap 256 MB).
 */
#include "atlas_mmdb.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MMDB_MAX_FILE (256u * 1024u * 1024u)
#define MMDB_MAX_DEPTH 20

struct AtlasMmdb {
    unsigned char *buf;
    size_t         len;
    size_t         tree_size;
    size_t         data_base;
    uint32_t       node_count;
    uint16_t       record_size;
    uint16_t       ip_version;
};

typedef struct {
    unsigned type;
    size_t   size;
    size_t   next;
    int      is_ptr;
    size_t   ptr;
} MmdbCtrl;

typedef void (*MmdbCb)(void *ud, const char *path, unsigned type,
                       const char *str, uint64_t num);

static size_t mmdb_be(const unsigned char *p, int n) {
    size_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

static int mmdb_ctrl(const AtlasMmdb *db, size_t off, MmdbCtrl *c) {
    if (!db || !db->buf || off >= db->len || !c) return -1;
    memset(c, 0, sizeof(*c));
    unsigned ctrl = db->buf[off++];
    unsigned typ = ctrl >> 5;
    unsigned low = ctrl & 0x1f;
    if (typ == 0) {
        if (off >= db->len) return -1;
        typ = 7u + db->buf[off++];
    }
    if (typ == 1) {   /* pointer */
        int psize = (int)((ctrl >> 3) & 3u);
        size_t need = (size_t)psize + 1;
        if (off + need > db->len) return -1;
        size_t val = 0;
        if (psize == 0) {
            val = ((size_t)(ctrl & 7u) << 8) | db->buf[off];
        } else if (psize == 1) {
            val = (((size_t)(ctrl & 7u) << 16) |
                   ((size_t)db->buf[off] << 8) | db->buf[off + 1]) + 2048;
        } else if (psize == 2) {
            val = (((size_t)(ctrl & 7u) << 24) |
                   ((size_t)db->buf[off] << 16) |
                   ((size_t)db->buf[off + 1] << 8) | db->buf[off + 2]) + 526336;
        } else {
            val = mmdb_be(db->buf + off, 4);
        }
        c->type = 1;
        c->is_ptr = 1;
        c->ptr = val;
        c->next = off + need;
        return 0;
    }
    size_t size = low;
    if (size == 29) {
        if (off >= db->len) return -1;
        size = 29 + db->buf[off++];
    } else if (size == 30) {
        if (off + 2 > db->len) return -1;
        size = 285 + mmdb_be(db->buf + off, 2);
        off += 2;
    } else if (size == 31) {
        if (off + 3 > db->len) return -1;
        size = 65821 + mmdb_be(db->buf + off, 3);
        off += 3;
    }
    c->type = typ;
    c->size = size;
    c->next = off;
    return 0;
}

static int mmdb_read_str_depth(const AtlasMmdb *db, size_t *off, char *out,
                               size_t outsz, int depth) {
    if (depth > MMDB_MAX_DEPTH) return -1;
    MmdbCtrl c;
    if (!off || mmdb_ctrl(db, *off, &c) != 0) return -1;
    if (c.is_ptr) {
        *off = c.next;
        size_t target = db->data_base + c.ptr;
        if (target >= db->len) return -1;
        return mmdb_read_str_depth(db, &target, out, outsz, depth + 1);
    }
    if (c.type != 2 || c.size > db->len - c.next) return -1;
    if (out && outsz) {
        size_t n = c.size < outsz - 1 ? c.size : outsz - 1;
        memcpy(out, db->buf + c.next, n);
        out[n] = '\0';
    }
    *off = c.next + c.size;
    return 0;
}

static int mmdb_read_str(const AtlasMmdb *db, size_t *off, char *out, size_t outsz) {
    return mmdb_read_str_depth(db, off, out, outsz, 0);
}

static int mmdb_walk(const AtlasMmdb *db, size_t *off, int depth,
                     const char *path, MmdbCb cb, void *ud) {
    if (!db || !off || depth > MMDB_MAX_DEPTH) return -1;
    MmdbCtrl c;
    if (mmdb_ctrl(db, *off, &c) != 0) return -1;

    if (c.is_ptr) {
        *off = c.next;
        size_t target = db->data_base + c.ptr;
        if (target >= db->len) return -1;
        return mmdb_walk(db, &target, depth + 1, path, cb, ud);
    }

    if (c.type == 7) {              /* map: key/value çiftleri */
        *off = c.next;
        for (size_t i = 0; i < c.size; i++) {
            char key[128];
            if (mmdb_read_str(db, off, key, sizeof(key)) != 0) return -1;
            char nextpath[256];
            if (path && path[0])
                snprintf(nextpath, sizeof(nextpath), "%s.%s", path, key);
            else
                snprintf(nextpath, sizeof(nextpath), "%s", key);
            if (mmdb_walk(db, off, depth + 1, nextpath, cb, ud) != 0)
                return -1;
        }
        return 0;
    }
    if (c.type == 11) {             /* array */
        *off = c.next;
        for (size_t i = 0; i < c.size; i++) {
            char nextpath[256];
            if (path && path[0])
                snprintf(nextpath, sizeof(nextpath), "%s[%zu]", path, i);
            else
                snprintf(nextpath, sizeof(nextpath), "[%zu]", i);
            if (mmdb_walk(db, off, depth + 1, nextpath, cb, ud) != 0)
                return -1;
        }
        return 0;
    }
    if (c.type == 2) {              /* utf8 string */
        if (c.size > db->len - c.next) return -1;
        char tmp[256];
        size_t n = c.size < sizeof(tmp) - 1 ? c.size : sizeof(tmp) - 1;
        memcpy(tmp, db->buf + c.next, n);
        tmp[n] = '\0';
        *off = c.next + c.size;
        if (cb) cb(ud, path, c.type, tmp, 0);
        return 0;
    }
    if (c.type == 5 || c.type == 6 || c.type == 8 || c.type == 9 ||
        c.type == 10) {             /* uint16/32/int32/uint64/uint128 */
        if (c.size > db->len - c.next) return -1;
        size_t take = c.size > 8 ? 8 : c.size;
        uint64_t v = 0;
        for (size_t i = 0; i < take; i++) v = (v << 8) | db->buf[c.next + i];
        *off = c.next + c.size;
        if (cb) cb(ud, path, c.type, "", v);
        return 0;
    }
    if (c.type == 14) {             /* boolean; değer size alanında, gövde yok */
        *off = c.next;
        if (cb) cb(ud, path, c.type, "", c.size ? 1 : 0);
        return 0;
    }
    if (c.type == 3 || c.type == 15 || c.type == 4) {
        if (c.size > db->len - c.next) return -1;
        *off = c.next + c.size;
        if (cb) cb(ud, path, c.type, "", 0);
        return 0;
    }
    if (c.type == 13) { *off = c.next; return 0; }     /* end marker */
    if (c.size > db->len - c.next) return -1;
    *off = c.next + c.size;
    if (cb) cb(ud, path, c.type, "", 0);
    return 0;
}

typedef struct {
    char country[64];
    char country_code[16];
    int  country_name_prio;
    int  country_iso_prio;
    char city[64];
    char isp[64];
    char asn[32];
} GeoCtx;

static void geo_leaf(void *ud, const char *path, unsigned type,
                     const char *str, uint64_t num) {
    GeoCtx *g = (GeoCtx *)ud;
    if (!g || !path) return;
    if (type == 2) {
        int reg = strstr(path, "registered_country") != NULL;
        int prio = reg ? 1 : 2;
        if (strcmp(path, "country.names.en") == 0 ||
            strcmp(path, "registered_country.names.en") == 0) {
            if (prio >= g->country_name_prio) {
                snprintf(g->country, sizeof(g->country), "%s", str);
                g->country_name_prio = prio;
            }
        } else if (strcmp(path, "country.iso_code") == 0 ||
                   strcmp(path, "registered_country.iso_code") == 0) {
            if (prio >= g->country_iso_prio) {
                snprintf(g->country_code, sizeof(g->country_code), "%s", str);
                g->country_iso_prio = prio;
            }
        } else if (strcmp(path, "city.names.en") == 0) {
            snprintf(g->city, sizeof(g->city), "%s", str);
        } else if (strcmp(path, "isp") == 0 || strcmp(path, "traits.isp") == 0) {
            snprintf(g->isp, sizeof(g->isp), "%s", str);
        } else if (strcmp(path, "organization") == 0 ||
                   strcmp(path, "traits.organization") == 0 ||
                   strcmp(path, "autonomous_system_organization") == 0 ||
                   strcmp(path, "traits.autonomous_system_organization") == 0) {
            if (!g->isp[0]) snprintf(g->isp, sizeof(g->isp), "%s", str);
        }
    } else {
        if (strcmp(path, "autonomous_system_number") == 0 ||
            strcmp(path, "traits.autonomous_system_number") == 0) {
            snprintf(g->asn, sizeof(g->asn), "AS%llu",
                     (unsigned long long)num);
        }
    }
}

typedef struct {
    uint64_t node_count, record_size, ip_version;
} MetaCtx;

static void meta_leaf(void *ud, const char *path, unsigned type,
                      const char *str, uint64_t num) {
    (void)str;
    MetaCtx *m = (MetaCtx *)ud;
    if (!m || !path || (type != 5 && type != 6 && type != 8 && type != 9))
        return;
    if (strcmp(path, "node_count") == 0) m->node_count = num;
    else if (strcmp(path, "record_size") == 0) m->record_size = num;
    else if (strcmp(path, "ip_version") == 0) m->ip_version = num;
}

static int mmdb_record(const AtlasMmdb *db, uint32_t node, int bit,
                       uint32_t *out) {
    if (!db || node >= db->node_count || !out) return -1;
    size_t stride = db->record_size / 4;   /* 6, 7 veya 8 bayt */
    size_t off = (size_t)node * stride;
    if (off + stride > db->len) return -1;
    const unsigned char *p = db->buf + off;
    uint32_t rec = 0;
    if (db->record_size == 24) {
        const unsigned char *q = p + (bit ? 3 : 0);
        rec = ((uint32_t)q[0] << 16) | ((uint32_t)q[1] << 8) | q[2];
    } else if (db->record_size == 28) {
        if (bit == 0) {
            rec = ((uint32_t)(p[3] & 0xF0) << 20) |
                  ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        } else {
            rec = ((uint32_t)(p[3] & 0x0F) << 24) |
                  ((uint32_t)p[4] << 16) | ((uint32_t)p[5] << 8) | p[6];
        }
    } else if (db->record_size == 32) {
        rec = (uint32_t)mmdb_be(p + (bit ? 4 : 0), 4);
    } else {
        return -1;
    }
    *out = rec;
    return 0;
}

AtlasMmdb *atlas_mmdb_open_mem(const unsigned char *data, size_t len) {
    if (!data || len == 0 || len > MMDB_MAX_FILE) return NULL;

    AtlasMmdb *db = (AtlasMmdb *)calloc(1, sizeof(*db));
    if (!db) return NULL;
    db->len = len;
    db->buf = (unsigned char *)malloc(db->len);
    if (!db->buf) { free(db); return NULL; }
    memcpy(db->buf, data, db->len);

    static const unsigned char marker[14] = {
        0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'
    };
    size_t search_start = db->len > 262144 ? db->len - 262144 : 0;
    size_t mpos = 0;
    int found = 0;
    if (db->len >= sizeof(marker)) {
        size_t i = db->len - sizeof(marker);
        for (;;) {
            if (memcmp(db->buf + i, marker, sizeof(marker)) == 0) {
                mpos = i; found = 1; break;
            }
            if (i == search_start) break;
            i--;
        }
    }
    if (!found) goto fail;

    MetaCtx mc;
    memset(&mc, 0, sizeof(mc));
    size_t moff = mpos + sizeof(marker);
    db->data_base = 0;   /* metadata genelde pointer içermez */
    if (mmdb_walk(db, &moff, 0, "", meta_leaf, &mc) != 0) goto fail;
    if (mc.node_count == 0 || mc.node_count > 0xffffffffu ||
        (mc.record_size != 24 && mc.record_size != 28 && mc.record_size != 32) ||
        (mc.ip_version != 4 && mc.ip_version != 6))
        goto fail;
    db->node_count = (uint32_t)mc.node_count;
    db->record_size = (uint16_t)mc.record_size;
    db->ip_version = (uint16_t)mc.ip_version;
    uint64_t ts = (uint64_t)db->node_count * (uint64_t)db->record_size / 4u;
    if (ts > db->len) goto fail;
    db->tree_size = (size_t)ts;
    if (db->len < db->tree_size + 16) goto fail;
    db->data_base = db->tree_size + 16;
    return db;

fail:
    free(db->buf);
    free(db);
    return NULL;
}

AtlasMmdb *atlas_mmdb_open(const char *path) {
    if (!path || !path[0]) return NULL;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || (uint64_t)st.st_size > MMDB_MAX_FILE)
        return NULL;

    size_t len = (size_t)st.st_size;
    unsigned char *tmp = (unsigned char *)malloc(len);
    if (!tmp) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f || fread(tmp, 1, len, f) != len) {
        if (f) fclose(f);
        free(tmp);
        return NULL;
    }
    fclose(f);
    AtlasMmdb *db = atlas_mmdb_open_mem(tmp, len);
    free(tmp);
    return db;
}

void atlas_mmdb_close(AtlasMmdb *db) {
    if (!db) return;
    free(db->buf);
    free(db);
}

int atlas_mmdb_is_loaded(const AtlasMmdb *db) {
    return (db && db->buf && db->node_count > 0) ? 1 : 0;
}

int atlas_mmdb_lookup(AtlasMmdb *db, const char *ip,
                      char *country, size_t country_sz,
                      char *city, size_t city_sz,
                      char *isp, size_t isp_sz,
                      char *asn, size_t asn_sz) {
    if (country && country_sz) country[0] = '\0';
    if (city && city_sz) city[0] = '\0';
    if (isp && isp_sz) isp[0] = '\0';
    if (asn && asn_sz) asn[0] = '\0';
    if (!atlas_mmdb_is_loaded(db) || !ip || !ip[0]) return -1;

    unsigned char addr[16];
    int bits = 0;
    struct in_addr in4;
    struct in6_addr in6;
    if (inet_pton(AF_INET, ip, &in4) == 1) {
        if (db->ip_version == 6) {
            memset(addr, 0, 12);
            memcpy(addr + 12, &in4, 4);
            bits = 128;
        } else {
            memcpy(addr, &in4, 4);
            bits = 32;
        }
    } else if (inet_pton(AF_INET6, ip, &in6) == 1) {
        if (db->ip_version == 6) {
            memcpy(addr, &in6, 16);
            bits = 128;
        } else {
            /* IPv4-mapped IPv6 (::ffff:a.b.c.d) can still query IPv4-only MMDBs */
            static const unsigned char v4map[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
            if (memcmp(&in6, v4map, 12) == 0) {
                memcpy(addr, ((const unsigned char *)&in6) + 12, 4);
                bits = 32;
            } else {
                return -1;
            }
        }
    } else {
        return -1;
    }

    uint32_t node = 0;
    for (int i = 0; i < bits; i++) {
        int bit = (addr[i / 8] >> (7 - (i % 8))) & 1;
        uint32_t rec = 0;
        if (mmdb_record(db, node, bit, &rec) != 0) return -1;
        if (rec == db->node_count) return -1;
        if (rec > db->node_count) {
            size_t abs_off = db->tree_size + (size_t)rec - db->node_count;
            if (abs_off >= db->len) return -1;
            GeoCtx g;
            memset(&g, 0, sizeof(g));
            size_t off = abs_off;
            if (mmdb_walk(db, &off, 0, "", geo_leaf, &g) != 0) return -1;
            if (country && country_sz) {
                if (g.country[0] && g.country_code[0])
                    snprintf(country, country_sz, "%.28s (%.4s)",
                             g.country, g.country_code);
                else
                    snprintf(country, country_sz, "%.39s", g.country);
            }
            if (city && city_sz) snprintf(city, city_sz, "%.63s", g.city);
            if (isp && isp_sz) snprintf(isp, isp_sz, "%.63s", g.isp);
            if (asn && asn_sz) snprintf(asn, asn_sz, "%.31s", g.asn);
            if (!g.country[0] && !g.city[0] && !g.isp[0] && !g.asn[0])
                return -1;
            return 0;
        }
        node = rec;
    }
    return -1;
}
