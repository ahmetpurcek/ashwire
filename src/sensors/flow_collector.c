/*
 * flow_collector.c — NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) & sFlow v5 Collector
 */
#include "device_addr.h"
#include "flow_collector.h"
#include "app_config.h"
#include "warden.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "behavior.h"
#include "platform.h"
#include "slot_index.h"

#include <poll.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define FC_MAX_TEMPLATES     128
#define FC_MAX_TPL_FIELDS     48
#define FC_MAX_HOSTS         8192
#define FC_MAX_SCAN_TRACKERS 4096
#define FC_MAX_ALLOWLIST      32

typedef struct {
    uint16_t type;
    uint16_t length;
} FcTplField;

typedef struct {
    int        used;
    char       exporter_ip[46];
    uint32_t   source_id;
    uint16_t   template_id;
    uint16_t   field_count;
    uint16_t   record_len;
    int        has_varlen;   /* 1 if any IPFIX field has length 0xFFFF */
    int        options;      /* describes the exporter (sampling rate), not flows */
    FcTplField fields[FC_MAX_TPL_FIELDS];
    time_t     updated_at;
} FcTemplate;

typedef struct {
    char   ip[46];
    time_t last_seen;
} FcObservedHost;

/* Different ports tried on one device, or different devices tried on one port. */
typedef struct {
    char     key[104];
    uint32_t tried[32];
    int      n;
    time_t   window_start;
    time_t   last_alert;
} FcScanTracker;

typedef struct { char ip[46]; uint32_t rate; time_t seen; } FcSampling;
#define FC_MAX_EXPORTERS 32

/* One flow record, whatever format it came in */
typedef struct {
    char     src[46], dst[46];
    uint16_t sport, dport;
    uint8_t  proto;
    int      flags;          /* all TCP flags of the flow, -1 = not reported */
    uint64_t pkts, bytes;
    uint64_t sent;           /* bytes from src to dst only */
    double   start, end;     /* Unix time by our clock, 0 = not reported */
    uint32_t rate;           /* 1 in `rate` packets was looked at */
} FcFlow;

static platform_mutex_t  g_fc_lock;
static int               g_fc_lock_init = 0;
static _Atomic int       g_fc_run = 0;
static int               g_fc_nf_fd = -1;
static int               g_fc_sf_fd = -1;
static int               g_fc_nf_port = 2055;
static int               g_fc_sf_port = 6343;
static platform_thread_t g_fc_thr;
static int               g_fc_thr_live = 0;

static FcTemplate       *g_tpls = NULL;
static FcObservedHost   *g_hosts = NULL;
static SlotIndex         g_host_ix;
static FcScanTracker    *g_scans = NULL;
static SlotIndex         g_scan_ix;
static FcSampling        g_sampling[FC_MAX_EXPORTERS];
static FlowCollectorStats g_stats;
static char              g_allowlist[FC_MAX_ALLOWLIST][64];
static int               g_allowlist_n = 0;

static void fc_strip_v4mapped(const char *in, char *out, size_t out_sz) {
    if (!in || !in[0]) { out[0] = '\0'; return; }
    if (strncasecmp(in, "::ffff:", 7) == 0 && strchr(in + 7, '.') != NULL)
        snprintf(out, out_sz, "%s", in + 7);
    else
        snprintf(out, out_sz, "%s", in);
}

static int fc_cidr_match(const char *ip_str, const char *rule) {
    if (!ip_str || !ip_str[0] || !rule || !rule[0]) return 0;
    char ip_clean[46];
    fc_strip_v4mapped(ip_str, ip_clean, sizeof(ip_clean));

    char rbuf[64];
    snprintf(rbuf, sizeof(rbuf), "%.63s", rule);
    char *slash = strchr(rbuf, '/');
    int prefix = -1;
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
    }

    struct in_addr ia4, ra4;
    if (inet_pton(AF_INET, ip_clean, &ia4) == 1 && inet_pton(AF_INET, rbuf, &ra4) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return 0;
        uint32_t mask = (prefix == 0) ? 0u : htonl(~0u << (32 - prefix));
        return ((ia4.s_addr & mask) == (ra4.s_addr & mask)) ? 1 : 0;
    }

    struct in6_addr ia6, ra6;
    if (inet_pton(AF_INET6, ip_clean, &ia6) == 1 && inet_pton(AF_INET6, rbuf, &ra6) == 1) {
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return 0;
        int full_bytes = prefix / 8;
        int rem_bits   = prefix % 8;
        if (full_bytes > 0 && memcmp(ia6.s6_addr, ra6.s6_addr, (size_t)full_bytes) != 0)
            return 0;
        if (rem_bits > 0) {
            uint8_t mask = (uint8_t)(0xFFu << (8 - rem_bits));
            if ((ia6.s6_addr[full_bytes] & mask) != (ra6.s6_addr[full_bytes] & mask))
                return 0;
        }
        return 1;
    }
    return 0;
}

static void fc_lock_ensure(void);

static void fc_save_allowlist_locked(void) {
    char csv[1024] = "";
    size_t off = 0;
    for (int i = 0; i < g_allowlist_n && off + 4 < sizeof(csv); i++) {
        off += (size_t)snprintf(csv + off, sizeof(csv) - off, "%s%s",
                                i > 0 ? "," : "", g_allowlist[i]);
    }
    ash_settings_set("sensors.flow_allowlist", csv);
    g_stats.allowlist_count = g_allowlist_n;
}

static void fc_load_allowlist_locked(void) {
    g_allowlist_n = 0;
    char csv[1024] = "";
    if (ash_settings_get("sensors.flow_allowlist", csv, sizeof(csv)) == 0 && csv[0]) {
        char *save = NULL;
        for (char *t = strtok_r(csv, ",", &save); t && g_allowlist_n < FC_MAX_ALLOWLIST;
             t = strtok_r(NULL, ",", &save)) {
            while (*t == ' ') t++;
            size_t l = strlen(t);
            while (l > 0 && t[l - 1] == ' ') t[--l] = '\0';
            if (l > 0) snprintf(g_allowlist[g_allowlist_n++], sizeof(g_allowlist[0]), "%.63s", t);
        }
    }
    g_stats.allowlist_count = g_allowlist_n;
}

int flow_collector_allowlist_add(const char *ip_or_cidr) {
    if (!ip_or_cidr || !ip_or_cidr[0]) return -1;
    /* Validate IPv4 or IPv6 address (with optional /prefix) */
    char test[64];
    snprintf(test, sizeof(test), "%.63s", ip_or_cidr);
    char *sl = strchr(test, '/');
    if (sl) {
        *sl = '\0';
        int p = atoi(sl + 1);
        if (p < 0 || p > 128) return -1;
    }
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, test, &a4) != 1 && inet_pton(AF_INET6, test, &a6) != 1)
        return -1;

    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    for (int i = 0; i < g_allowlist_n; i++) {
        if (strcasecmp(g_allowlist[i], ip_or_cidr) == 0) {
            platform_mutex_unlock(&g_fc_lock);
            return 0;
        }
    }
    if (g_allowlist_n >= FC_MAX_ALLOWLIST) {
        platform_mutex_unlock(&g_fc_lock);
        return -1;
    }
    snprintf(g_allowlist[g_allowlist_n++], sizeof(g_allowlist[0]), "%.63s", ip_or_cidr);
    fc_save_allowlist_locked();
    platform_mutex_unlock(&g_fc_lock);
    return 0;
}

int flow_collector_allowlist_remove(const char *ip_or_cidr) {
    if (!ip_or_cidr || !ip_or_cidr[0]) return -1;
    fc_lock_ensure();
    int found = 0;
    platform_mutex_lock(&g_fc_lock);
    for (int i = 0; i < g_allowlist_n; i++) {
        if (strcasecmp(g_allowlist[i], ip_or_cidr) == 0) {
            if (i + 1 < g_allowlist_n) {
                memmove(&g_allowlist[i], &g_allowlist[i + 1],
                        sizeof(g_allowlist[0]) * (size_t)(g_allowlist_n - i - 1));
            }
            g_allowlist_n--;
            fc_save_allowlist_locked();
            found = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_fc_lock);
    return found ? 0 : -1;
}

int flow_collector_allowlist_list(char out[][64], int max) {
    if (!out || max <= 0) return 0;
    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    int n = (g_allowlist_n < max) ? g_allowlist_n : max;
    for (int i = 0; i < n; i++) snprintf(out[i], 64, "%.63s", g_allowlist[i]);
    platform_mutex_unlock(&g_fc_lock);
    return n;
}

void flow_collector_allowlist_clear(void) {
    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    g_allowlist_n = 0;
    memset(g_allowlist, 0, sizeof(g_allowlist));
    fc_save_allowlist_locked();
    platform_mutex_unlock(&g_fc_lock);
}

int flow_collector_exporter_allowed(const char *exporter_ip) {
    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    if (g_allowlist_n == 0) {
        platform_mutex_unlock(&g_fc_lock);
        return 1;
    }
    int ok = 0;
    for (int i = 0; i < g_allowlist_n; i++) {
        if (fc_cidr_match(exporter_ip, g_allowlist[i])) { ok = 1; break; }
    }
    platform_mutex_unlock(&g_fc_lock);
    return ok;
}

static void fc_lock_ensure(void) {
    if (!g_fc_lock_init) {
        platform_mutex_init(&g_fc_lock);
        g_fc_lock_init = 1;
    }
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t rd_uint(const uint8_t *p, int len) {
    uint64_t v = 0;
    if (len > 8) len = 8;
    for (int i = 0; i < len; i++) v = (v << 8) | p[i];
    return v;
}

static void fc_tables_alloc(void) {
    if (!g_hosts) g_hosts = calloc(FC_MAX_HOSTS, sizeof(*g_hosts));
    if (g_hosts && slotidx_init(&g_host_ix, FC_MAX_HOSTS) != 0) { free(g_hosts); g_hosts = NULL; }
    if (!g_scans) g_scans = calloc(FC_MAX_SCAN_TRACKERS, sizeof(*g_scans));
    if (g_scans && slotidx_init(&g_scan_ix, FC_MAX_SCAN_TRACKERS) != 0) { free(g_scans); g_scans = NULL; }
}

static int fc_host_find(const char *ip) {
    int i = slotidx_first(&g_host_ix, slotidx_hash_str(ip));
    while (i >= 0 && strcmp(g_hosts[i].ip, ip) != 0) i = slotidx_next(&g_host_ix, i);
    return i;
}

static void fc_mark_host_locked(const char *ip) {
    if (!ip || !ip[0] || !g_hosts) return;
    uint8_t d = ids_classify_direction_str(ip, "8.8.8.8");
    if (d != IDS_DIR_OUTBOUND) return;
    time_t now = time(NULL);
    int i = fc_host_find(ip);
    if (i >= 0) slotidx_touch(&g_host_ix, i);
    else {
        i = slotidx_take(&g_host_ix, slotidx_hash_str(ip));
        snprintf(g_hosts[i].ip, sizeof(g_hosts[i].ip), "%.45s", ip);
        g_stats.observed_hosts = g_host_ix.used;
    }
    g_hosts[i].last_seen = now;
}

/* Number of different things tried under this key within a minute, or 0 if that
 * is not worth an alert (yet, or again). `now` is when the flow began: routers
 * export in batches, so the arrival time would turn a slow scan into a fast one. */
static int fc_tried_locked(const char *key, uint32_t what, int need, time_t now) {
    uint32_t h = slotidx_hash_str(key);
    int at = slotidx_first(&g_scan_ix, h);
    while (at >= 0 && strcmp(g_scans[at].key, key) != 0) at = slotidx_next(&g_scan_ix, at);
    if (at >= 0) slotidx_touch(&g_scan_ix, at);
    else {
        if (!g_scans) return 0;
        at = slotidx_take(&g_scan_ix, h);
        memset(&g_scans[at], 0, sizeof(g_scans[at]));
        snprintf(g_scans[at].key, sizeof(g_scans[at].key), "%s", key);
    }
    FcScanTracker *st = &g_scans[at];
    /* Records do not arrive in the order the flows began. */
    if (now - st->window_start > 60 || st->window_start - now > 60) { st->n = 0; st->window_start = now; }
    int seen = 0;
    for (int i = 0; i < st->n && !seen; i++) seen = st->tried[i] == what;
    if (!seen && st->n < (int)(sizeof(st->tried) / sizeof(st->tried[0]))) st->tried[st->n++] = what;
    if (st->n < need || (now - st->last_alert < 60 && st->last_alert - now < 60)) return 0;
    st->last_alert = now;
    return st->n;
}

/* A connection attempt, not a working connection and not a server's reply. */
static int fc_is_attempt(const FcFlow *f) {
    if (f->proto == 6 && f->flags >= 0)
        return (f->flags & 0x02) && !(f->flags & 0x10);
    if (f->proto == 17 && f->dport >= 33434 && f->dport < 33534) return 0;     /* traceroute */
    /* No flags to go by: a client's port is above the port it calls. */
    return (f->proto == 6 || f->proto == 17) && f->sport >= 1024 && f->sport > f->dport;
}

static void fc_raise(const FcFlow *f, const char *sensor_id, uint8_t dir, const char *sig,
                     const char *sev, double score, uint8_t conf, const char *desc) {
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    snprintf(al.sig_name, sizeof(al.sig_name), "%s", sig);
    snprintf(al.src_ip, sizeof(al.src_ip), "%s", f->src);
    snprintf(al.dst_ip, sizeof(al.dst_ip), "%s", f->dst);
    al.src_port = f->sport;
    al.dst_port = f->dport;
    al.score = score;
    snprintf(al.severity, sizeof(al.severity), "%s", sev);
    al.confidence = conf;
    al.direction = dir;
    snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
    snprintf(al.description, sizeof(al.description), "%s", desc);
    ids_ingest_remote_alert(&al);
    platform_mutex_lock(&g_fc_lock);
    g_stats.alerts_raised++;
    platform_mutex_unlock(&g_fc_lock);
}

static void fc_emit_flow(const char *src_kind, const char *exporter, FcFlow *f) {
    if (!f->src[0] || !f->dst[0]) return;
    if (f->pkts == 0) f->pkts = 1;
    int is_v6_flow = (strchr(f->src, ':') != NULL || strchr(f->dst, ':') != NULL);
    char src[46], dst[46];
    devaddr_device(f->src, src);
    devaddr_device(f->dst, dst);
    memcpy(f->src, src, sizeof(src));
    memcpy(f->dst, dst, sizeof(dst));
    if (f->rate > 1) { f->pkts *= f->rate; f->bytes *= f->rate; f->sent *= f->rate; }

    char sensor_id[32];
    snprintf(sensor_id, sizeof(sensor_id), "%.7s:%.22s",
             src_kind, (exporter && exporter[0]) ? exporter : "router");
    uint8_t dir = ids_classify_direction_str(f->src, f->dst);

    /* Threat Intel IP/CIDR check */
    int ti_hit = 0;
    char ti_src[48] = {0}, ti_lbl[64] = {0};
    if (threat_intel_check_ip(htonl(devaddr_parse(f->src)), ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
        ti_hit = 1;
    else if (threat_intel_check_ip(htonl(devaddr_parse(f->dst)), ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
        ti_hit = 1;

    /* Record into Live Telemetry X-Ray & WARDEN host/flow maps.
     * Update daily upload baseline (ids_observe_flow_record) BEFORE behavior_observe_flow
     * so backup-vs-theft anomaly checks compare against the current day's real upload total. */
    telemetry_record_flow(f->src, f->sport, f->dst, f->dport, f->proto, dir,
                          f->pkts, f->bytes, sensor_id, NULL, 0, NULL, "FLOW", ti_hit);
    ids_ingest_remote_flow(sensor_id, f->src, f->dst, f->sport, f->dport, f->proto, f->pkts, f->bytes);

    int ports = 0, hosts = 0;
    /* sFlow shows single packets, never a whole connection. */
    int sampled = f->rate > 1 || strcmp(src_kind, "sflow") == 0;
    IdsFlowRecord r = {.src_ip = f->src, .dst_ip = f->dst, .src_port = f->sport, .dst_port = f->dport,
                       .proto = f->proto, .tcp_flags = f->flags, .bytes = f->sent, .sampled = sampled};
    r.end = f->end > 0.0 ? f->end : (double)time(NULL);
    r.start = f->start > 0.0 ? f->start : r.end;
    int upload_alert = ids_observe_flow_record(sensor_id, &r);
    behavior_observe_flow(f->src, f->dst, f->dport, f->proto, dir, f->sent, NULL, NULL);

    platform_mutex_lock(&g_fc_lock);
    if (is_v6_flow) g_stats.flows_ipv6++;
    fc_mark_host_locked(f->src);
    fc_mark_host_locked(f->dst);
    if (f->dport && fc_is_attempt(f)) {
        char key[104];
        time_t at = f->start > 0.0 ? (time_t)f->start : time(NULL);
        snprintf(key, sizeof(key), "%s>%s", f->src, f->dst);
        ports = fc_tried_locked(key, f->dport, 16, at);
        /* Many devices on one port is only telling when none of them answered. */
        if (f->proto == 6 && f->flags >= 0 && !sampled && dir == IDS_DIR_LATERAL) {
            uint32_t h = 2166136261u;
            for (const char *c = f->dst; *c; c++) h = (h ^ (uint8_t)*c) * 16777619u;
            snprintf(key, sizeof(key), "%s:%u", f->src, f->dport);
            hosts = fc_tried_locked(key, h, 25, at);
        }
    }
    platform_mutex_unlock(&g_fc_lock);

    char desc[200];
    if (ti_hit) {
        int is_tor = (strstr(ti_src, "Tor") != NULL);
        snprintf(desc, sizeof(desc), "[%s] %s via %s (%llu pkts, %llu B)", ti_src, ti_lbl, src_kind,
                 (unsigned long long)f->pkts, (unsigned long long)f->bytes);
        fc_raise(f, sensor_id, dir, is_tor ? "Tor Exit Node Traffic" : "Threat Intel IP Match",
                 is_tor ? "MEDIUM" : "CRITICAL", is_tor ? 0.65 : 0.95, 95, desc);
    }

    if (upload_alert) {
        platform_mutex_lock(&g_fc_lock);
        g_stats.alerts_raised++;
        platform_mutex_unlock(&g_fc_lock);
    }

    if (ports) {
        snprintf(desc, sizeof(desc), "%s tried %d different ports on %s within 60s (%s)",
                 f->src, ports, f->dst, src_kind);
        fc_raise(f, sensor_id, dir, "Port Scan (Flow Telemetry)", "HIGH", 0.78, 85, desc);
    }
    if (hosts) {
        snprintf(desc, sizeof(desc), "%s tried port %u on %d devices within 60s, none answered (%s)",
                 f->src, f->dport, hosts, src_kind);
        fc_raise(f, sensor_id, dir, "Port Scan (Flow Telemetry)", "HIGH", 0.78, 85, desc);
    }
}

/* ---------- Sampling rate and time of an exporter ---------- */

static uint32_t fc_sampling_locked(const char *exporter, uint32_t set) {
    FcSampling *e = NULL;
    for (int i = 0; i < FC_MAX_EXPORTERS; i++) {
        FcSampling *c = &g_sampling[i];
        if (strcmp(c->ip, exporter) == 0) { e = c; break; }
        if (!e || c->seen < e->seen) e = c;
    }
    int known = exporter[0] && strcmp(e->ip, exporter) == 0;
    if (!set) return known ? e->rate : 1;
    if (!known) snprintf(e->ip, sizeof(e->ip), "%.45s", exporter);
    e->rate = set;
    e->seen = time(NULL);
    return set;
}

static double fc_now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/* `age` seconds before the export. Counting back from now keeps a router with a
 * wrong clock out of it. 0 = not believable. */
static double fc_when(double age) {
    return age >= -2.0 && age <= 86400.0 ? fc_now() - (age > 0.0 ? age : 0.0) : 0.0;
}

/* ---------- Template Cache for NetFlow v9 & IPFIX ---------- */

static FcTemplate *fc_find_tpl_locked(const char *exp_ip, uint32_t src_id, uint16_t tid) {
    if (!g_tpls) return NULL;
    const char *ek = exp_ip ? exp_ip : "";
    for (int i = 0; i < FC_MAX_TEMPLATES; i++) {
        if (g_tpls[i].used && strcmp(g_tpls[i].exporter_ip, ek) == 0 &&
            g_tpls[i].source_id == src_id && g_tpls[i].template_id == tid)
            return &g_tpls[i];
    }
    return NULL;
}

static FcTemplate *fc_alloc_tpl_locked(const char *exp_ip, uint32_t src_id, uint16_t tid) {
    FcTemplate *t = fc_find_tpl_locked(exp_ip, src_id, tid);
    if (t) return t;
    if (!g_tpls) return NULL;
    int slot = -1, oldest = 0;
    for (int i = 0; i < FC_MAX_TEMPLATES; i++) {
        if (!g_tpls[i].used) { slot = i; break; }
        if (g_tpls[i].updated_at < g_tpls[oldest].updated_at) oldest = i;
    }
    if (slot < 0) slot = oldest;
    t = &g_tpls[slot];
    memset(t, 0, sizeof(*t));
    t->used = 1;
    snprintf(t->exporter_ip, sizeof(t->exporter_ip), "%.45s", exp_ip ? exp_ip : "");
    t->source_id = src_id;
    t->template_id = tid;
    int cnt = 0;
    for (int i = 0; i < FC_MAX_TEMPLATES; i++) if (g_tpls[i].used) cnt++;
    g_stats.template_count = cnt;
    return t;
}

/* ---------- NetFlow v5 Parser ---------- */
static int fc_parse_nf5(const char *exporter, const uint8_t *buf, size_t len) {
    if (len < 24) return 0;
    uint16_t count = rd16(buf + 2);
    if (count == 0 || count > 30) count = (uint16_t)((len - 24) / 48);
    int parsed = 0;
    uint32_t uptime = rd32(buf + 4);
    uint32_t rate = rd16(buf + 22) & 0x3FFFu;
    if (rate == 0) rate = 1;
    size_t off = 24;
    for (uint16_t i = 0; i < count && off + 48 <= len; i++, off += 48) {
        const uint8_t *r = buf + off;
        FcFlow f = {.sport = rd16(r + 32), .dport = rd16(r + 34), .proto = r[38],
                    .flags = r[37] ? r[37] : -1,      /* 0 = the router does not fill it in */
                    .pkts = rd32(r + 16), .bytes = rd32(r + 20), .rate = rate};
        f.sent = f.bytes;
        inet_ntop(AF_INET, r + 0, f.src, sizeof(f.src));
        inet_ntop(AF_INET, r + 4, f.dst, sizeof(f.dst));
        uint32_t first = rd32(r + 24), last = rd32(r + 28);
        if (first || last) {
            f.start = fc_when((double)(int32_t)(uptime - first) / 1000.0);
            f.end   = fc_when((double)(int32_t)(uptime - last) / 1000.0);
        }
        fc_emit_flow("netflow", exporter, &f);
        parsed++;
    }
    platform_mutex_lock(&g_fc_lock);
    g_stats.flows_v5 += (uint64_t)parsed;
    platform_mutex_unlock(&g_fc_lock);
    return parsed;
}

/* ---------- NetFlow v9 & IPFIX (v10) Parser ---------- */
static int fc_parse_nf9_ipfix(int is_ipfix, const char *exporter,
                              const uint8_t *buf, size_t len) {
    size_t hdr_len = is_ipfix ? 16 : 20;
    if (len < hdr_len) return 0;
    uint32_t source_id = is_ipfix ? rd32(buf + 12) : rd32(buf + 16);
    uint32_t uptime = is_ipfix ? 0 : rd32(buf + 4);
    uint32_t export_sec = rd32(buf + (is_ipfix ? 4 : 8));
    char exp_key[46] = "";
    if (exporter) fc_strip_v4mapped(exporter, exp_key, sizeof(exp_key));

    int parsed = 0;
    size_t off = hdr_len;
    while (off + 4 <= len) {
        uint16_t set_id  = rd16(buf + off);
        uint16_t set_len = rd16(buf + off + 2);
        if (set_len < 4 || off + set_len > len) break;
        const uint8_t *set_data = buf + off + 4;
        size_t set_rem = (size_t)set_len - 4;

        int opt_set = set_id == (is_ipfix ? 3 : 1);
        if (set_id == (is_ipfix ? 2 : 0) || opt_set) {
            /* Template FlowSet / Set */
            size_t p = 0;
            while (p + 4 <= set_rem) {
                uint16_t tid = rd16(set_data + p);
                uint16_t fcnt = rd16(set_data + p + 2);
                int scope = 0;       /* leading fields that say what the options are about */
                p += 4;
                if (opt_set) {
                    if (p + 2 > set_rem) break;
                    if (is_ipfix) scope = rd16(set_data + p);
                    else { scope = fcnt / 4; fcnt = (uint16_t)(scope + rd16(set_data + p) / 4); }
                    p += 2;
                }
                if (fcnt == 0) break;
                FcTemplate tmp;
                memset(&tmp, 0, sizeof(tmp));
                tmp.used = 1;
                tmp.options = opt_set;
                snprintf(tmp.exporter_ip, sizeof(tmp.exporter_ip), "%.45s", exp_key);
                tmp.source_id = source_id;
                tmp.template_id = tid;
                tmp.updated_at = time(NULL);
                int valid = 1;
                uint32_t rec_len = 0;
                for (uint16_t fi = 0; fi < fcnt; fi++) {
                    if (p + 4 > set_rem) { valid = 0; break; }
                    uint16_t ftype = rd16(set_data + p);
                    uint16_t flen  = rd16(set_data + p + 2);
                    p += 4;
                    if (is_ipfix && (ftype & 0x8000u)) {
                        /* Enterprise Number (4 bytes) */
                        if (p + 4 > set_rem) { valid = 0; break; }
                        p += 4;
                        ftype = 0xFFFFu;       /* a vendor's own number, not the standard one */
                    }
                    if (!is_ipfix && fi < scope) ftype = 0xFFFFu;
                    if (flen == 0xFFFFu) {
                        if (!is_ipfix) valid = 0;
                        else tmp.has_varlen = 1;
                    } else {
                        rec_len += flen;
                        if (rec_len > 65535u) { valid = 0; break; }
                    }
                    if (tmp.field_count < FC_MAX_TPL_FIELDS) {
                        tmp.fields[tmp.field_count].type = ftype;
                        tmp.fields[tmp.field_count].length = flen;
                        tmp.field_count++;
                    } else if (tmp.has_varlen) {
                        /* Cannot safely skip trailing varlen fields past FC_MAX_TPL_FIELDS */
                        valid = 0;
                        break;
                    }
                }
                tmp.record_len = (uint16_t)rec_len;
                if (valid && (tmp.record_len > 0 || tmp.has_varlen)) {
                    platform_mutex_lock(&g_fc_lock);
                    FcTemplate *dst = fc_alloc_tpl_locked(exp_key, source_id, tid);
                    if (dst) *dst = tmp;
                    platform_mutex_unlock(&g_fc_lock);
                }
            }
        } else if (set_id >= 256) {
            /* Data FlowSet / Set */
            FcTemplate tpl;
            int found = 0;
            platform_mutex_lock(&g_fc_lock);
            FcTemplate *tp = fc_find_tpl_locked(exp_key, source_id, set_id);
            if (tp) { tpl = *tp; found = 1; }
            uint32_t exp_rate = fc_sampling_locked(exp_key, 0);
            platform_mutex_unlock(&g_fc_lock);

            if (found && (tpl.record_len > 0 || tpl.has_varlen)) {
                size_t p = 0;
                while (p < set_rem && (!tpl.has_varlen ? (p + tpl.record_len <= set_rem) : (p + tpl.record_len < set_rem))) {
                    const uint8_t *rec = set_data + p;
                    size_t rec_avail = set_rem - p;
                    size_t fp = 0;
                    int rec_bad = 0;
                    FcFlow f = {.flags = -1, .pkts = 1};
                    uint64_t in = 0, out = 0, total = 0, boot_ms = 0;
                    uint64_t first_up = 0, last_up = 0, first_ms = 0, last_ms = 0, interval = 0, space = 0;
                    for (uint16_t fi = 0; fi < tpl.field_count; fi++) {
                        uint16_t ft = tpl.fields[fi].type;
                        uint16_t fl = tpl.fields[fi].length;
                        if (fl == 0xFFFFu) {
                            /* RFC 7011 §7 variable-length information element */
                            if (fp + 1 > rec_avail) { rec_bad = 1; break; }
                            uint16_t vlen = rec[fp++];
                            if (vlen == 255u) {
                                if (fp + 2 > rec_avail) { rec_bad = 1; break; }
                                vlen = rd16(rec + fp);
                                fp += 2;
                            }
                            if (fp + vlen > rec_avail) { rec_bad = 1; break; }
                            fp += vlen;
                            continue;
                        }
                        if (fp + fl > rec_avail) { rec_bad = 1; break; }
                        const uint8_t *fv = rec + fp;
                        fp += fl;
                        if (ft == 8 && fl == 4) inet_ntop(AF_INET, fv, f.src, sizeof(f.src));
                        else if (ft == 12 && fl == 4) inet_ntop(AF_INET, fv, f.dst, sizeof(f.dst));
                        else if (ft == 27 && fl == 16) inet_ntop(AF_INET6, fv, f.src, sizeof(f.src));
                        else if (ft == 28 && fl == 16) inet_ntop(AF_INET6, fv, f.dst, sizeof(f.dst));
                        if (fl < 1 || fl > 8) continue;
                        uint64_t v = rd_uint(fv, fl);
                        switch (ft) {
                            case 7:   f.sport = (uint16_t)v; break;
                            case 11:  f.dport = (uint16_t)v; break;
                            case 4:   f.proto = (uint8_t)v; break;
                            case 6:   f.flags = v ? (int)(v & 0xFFu) : -1; break;
                            case 1:   in = v; break;
                            case 23:  out = v; break;
                            case 85:  total = v; break;
                            case 2: case 24: case 86: f.pkts = v; break;
                            case 22:  first_up = v; break;
                            case 21:  last_up = v; break;
                            case 150: first_ms = v * 1000; break;
                            case 151: last_ms = v * 1000; break;
                            case 152: first_ms = v; break;
                            case 153: last_ms = v; break;
                            case 160: boot_ms = v; break;
                            case 34: case 50: f.rate = (uint32_t)v; break;
                            case 305: interval = v; break;     /* so many packets taken ... */
                            case 306: space = v; break;        /* ... then so many left out */
                            default: break;
                        }
                    }
                    if (rec_bad) break;
                    size_t step = tpl.has_varlen ? fp : (size_t)tpl.record_len;
                    if (step == 0) break;
                    if (interval && space) f.rate = (uint32_t)((interval + space) / interval);
                    if (tpl.options) {
                        if (f.rate) {
                            platform_mutex_lock(&g_fc_lock);
                            exp_rate = fc_sampling_locked(exp_key, f.rate);
                            platform_mutex_unlock(&g_fc_lock);
                        }
                        p += step;
                        continue;
                    }
                    if (!f.rate) f.rate = exp_rate;
                    f.sent = in ? in : out ? out : total;
                    f.bytes = in || out ? in + out : total;
                    if (first_ms && last_ms) {
                        /* The export time has whole seconds only: rather a little early. */
                        f.start = fc_when((double)export_sec - (double)first_ms / 1000.0 + 1.0);
                        f.end   = fc_when((double)export_sec - (double)last_ms / 1000.0 + 1.0);
                    } else if ((first_up || last_up) && !is_ipfix) {
                        f.start = fc_when((double)(int32_t)(uptime - (uint32_t)first_up) / 1000.0);
                        f.end   = fc_when((double)(int32_t)(uptime - (uint32_t)last_up) / 1000.0);
                    } else if (boot_ms && (first_up || last_up)) {
                        f.start = fc_when((double)export_sec - (double)(boot_ms + first_up) / 1000.0 + 1.0);
                        f.end   = fc_when((double)export_sec - (double)(boot_ms + last_up) / 1000.0 + 1.0);
                    }
                    if (f.src[0] && f.dst[0]) {
                        fc_emit_flow(is_ipfix ? "ipfix" : "netflow", exporter, &f);
                        parsed++;
                    }
                    p += step;
                }
            }
        }
        off += set_len;
    }

    platform_mutex_lock(&g_fc_lock);
    if (is_ipfix) g_stats.flows_ipfix += (uint64_t)parsed;
    else          g_stats.flows_v9 += (uint64_t)parsed;
    platform_mutex_unlock(&g_fc_lock);
    return parsed;
}

/* ---------- sFlow v5 Parser (Raw Sampled Ethernet Header) ---------- */
static int fc_parse_sflow5(const char *exporter, const uint8_t *buf, size_t len) {
    if (len < 24) return 0;
    if (rd32(buf) != 5) return 0; /* sFlow version 5 */
    uint32_t addr_type = rd32(buf + 4);
    size_t addr_len = 0;
    if (addr_type == 1) addr_len = 4;       /* IPv4 */
    else if (addr_type == 2) addr_len = 16; /* IPv6 */
    else if (addr_type != 0) return 0;      /* invalid address type */
    size_t off = 8 + addr_len;              /* agent IP */
    if (off + 16 > len) return 0;
    /* sub_agent_id (4), seq (4), uptime (4), num_samples (4) */
    uint32_t num_samples = rd32(buf + off + 12);
    off += 16;

    int parsed = 0;
    for (uint32_t s = 0; s < num_samples && off + 8 <= len; s++) {
        uint32_t sfmt = rd32(buf + off);
        uint32_t slen = rd32(buf + off + 4);
        off += 8;
        if (off + slen > len) break;
        const uint8_t *sd = buf + off;
        off += slen;

        if (sfmt == 1 || sfmt == 3) {
            /* Standard (1) or Expanded (3) Flow Sample */
            size_t sp = (sfmt == 1) ? 32 : 44;
            if (sp > slen) continue;
            uint32_t rate = rd32(sd + ((sfmt == 3) ? 12 : 8));
            if (rate == 0) rate = 1;
            uint32_t num_recs = rd32(sd + sp - 4);
            for (uint32_t r = 0; r < num_recs && sp + 8 <= slen; r++) {
                uint32_t rfmt = rd32(sd + sp);
                uint32_t rlen = rd32(sd + sp + 4);
                sp += 8;
                if (sp + rlen > slen) break;
                const uint8_t *rd = sd + sp;
                sp += rlen;
                if (rfmt == 1 && rlen >= 16) {
                    /* Raw Packet Header: header_proto(4), frame_len(4), stripped(4), hdr_len(4), bytes... */
                    uint32_t hproto = rd32(rd + 0);
                    uint32_t flen   = rd32(rd + 4);
                    uint32_t hlen   = rd32(rd + 12);
                    if (hproto != 1 || hlen < 34 || hlen > rlen - 16u) continue;
                    const uint8_t *eth = rd + 16;
                    uint16_t et = rd16(eth + 12);
                    size_t l3 = 14;
                    while ((et == 0x8100 || et == 0x88A8) && l3 + 4 <= hlen) {
                        et = rd16(eth + l3 + 2);
                        l3 += 4;
                    }
                    if (et == 0x0800 && l3 + 20 <= hlen) {
                        const uint8_t *ip = eth + l3;
                        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
                        if (ihl < 20 || l3 + ihl > hlen) continue;
                        FcFlow f = {.proto = ip[9], .flags = -1, .pkts = 1, .bytes = flen, .sent = flen, .rate = rate};
                        inet_ntop(AF_INET, ip + 12, f.src, sizeof(f.src));
                        inet_ntop(AF_INET, ip + 16, f.dst, sizeof(f.dst));
                        if ((f.proto == 6 || f.proto == 17) && l3 + ihl + 4 <= hlen) {
                            f.sport = rd16(ip + ihl);
                            f.dport = rd16(ip + ihl + 2);
                            if (f.proto == 6 && l3 + ihl + 14 <= hlen) f.flags = ip[ihl + 13];
                        }
                        fc_emit_flow("sflow", exporter, &f);
                        parsed++;
                    } else if (et == 0x86DD && l3 + 40 <= hlen) {
                        /* Faz 3: IPv6 sFlow raw header parsing */
                        const uint8_t *ip6 = eth + l3;
                        FcFlow f = {.proto = ip6[6], .flags = -1, .pkts = 1, .bytes = flen, .sent = flen, .rate = rate};
                        inet_ntop(AF_INET6, ip6 + 8,  f.src, sizeof(f.src));
                        inet_ntop(AF_INET6, ip6 + 24, f.dst, sizeof(f.dst));
                        if ((f.proto == 6 || f.proto == 17) && l3 + 44 <= hlen) {
                            f.sport = rd16(ip6 + 40);
                            f.dport = rd16(ip6 + 42);
                            if (f.proto == 6 && l3 + 54 <= hlen) f.flags = ip6[53];
                        }
                        fc_emit_flow("sflow", exporter, &f);
                        parsed++;
                    }
                }
            }
        }
    }
    platform_mutex_lock(&g_fc_lock);
    g_stats.flows_sflow += (uint64_t)parsed;
    platform_mutex_unlock(&g_fc_lock);
    return parsed;
}

int flow_collector_ingest_datagram(int is_sflow, const char *exporter_ip,
                                   const uint8_t *buf, size_t len) {
    if (!buf || len < 4) return 0;
    fc_lock_ensure();
    char exp_clean[46] = "";
    if (exporter_ip) fc_strip_v4mapped(exporter_ip, exp_clean, sizeof(exp_clean));

    /* Faz 3: Enforce authorized exporter allowlist (when configured) */
    if (!flow_collector_exporter_allowed(exp_clean)) {
        platform_mutex_lock(&g_fc_lock);
        g_stats.dropped_unauthorized++;
        platform_mutex_unlock(&g_fc_lock);
        return 0;
    }

    platform_mutex_lock(&g_fc_lock);
    if (!g_tpls) g_tpls = (FcTemplate *)calloc(FC_MAX_TEMPLATES, sizeof(FcTemplate));
    fc_tables_alloc();
    g_stats.datagrams_rx++;
    g_stats.last_rx_ts = time(NULL);
    if (exp_clean[0])
        snprintf(g_stats.last_exporter, sizeof(g_stats.last_exporter), "%.45s", exp_clean);
    platform_mutex_unlock(&g_fc_lock);

    if (is_sflow) return fc_parse_sflow5(exp_clean, buf, len);
    uint16_t ver = rd16(buf);
    if (ver == 5)  return fc_parse_nf5(exp_clean, buf, len);
    if (ver == 9)  return fc_parse_nf9_ipfix(0, exp_clean, buf, len);
    if (ver == 10) return fc_parse_nf9_ipfix(1, exp_clean, buf, len);
    return 0;
}

static int fc_bind_udp(int port) {
    if (port <= 0 || port > 65535) return -1;
    /* Try dual-stack IPv6 (IPV6_V6ONLY=0) first so both IPv4 & IPv6 exporters work */
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd >= 0) {
        int one = 1, zero = 0;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = AF_INET6;
        sa6.sin6_addr = in6addr_any;
        sa6.sin6_port = htons((uint16_t)port);
        if (bind(fd, (struct sockaddr *)&sa6, sizeof(sa6)) == 0) return fd;
        close(fd);
    }
    /* Fallback to IPv4-only if IPv6 is disabled in kernel */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void fc_sockaddr_to_ip(const struct sockaddr_storage *ss, char *out, size_t out_sz) {
    out[0] = '\0';
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &s4->sin_addr, out, (socklen_t)out_sz);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        char raw[46] = "";
        inet_ntop(AF_INET6, &s6->sin6_addr, raw, sizeof(raw));
        fc_strip_v4mapped(raw, out, out_sz);
    }
}

static void *fc_thread_fn(void *arg) {
    (void)arg;
    uint8_t buf[65535];
    while (g_fc_run) {
        struct pollfd pf[2] = {{.fd = g_fc_nf_fd, .events = POLLIN}, {.fd = g_fc_sf_fd, .events = POLLIN}};
        if (pf[0].fd < 0 && pf[1].fd < 0) break;
        if (poll(pf, 2, 200) <= 0) continue;

        if (pf[0].revents & POLLIN) {
            struct sockaddr_storage src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(g_fc_nf_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                char eip[46] = {0};
                fc_sockaddr_to_ip(&src, eip, sizeof(eip));
                flow_collector_ingest_datagram(0, eip, buf, (size_t)n);
            }
        }
        if (pf[1].revents & POLLIN) {
            struct sockaddr_storage src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(g_fc_sf_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                char eip[46] = {0};
                fc_sockaddr_to_ip(&src, eip, sizeof(eip));
                flow_collector_ingest_datagram(1, eip, buf, (size_t)n);
            }
        }
    }
    return NULL;
}

void flow_collector_init(void) {
    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    if (!g_tpls) g_tpls = (FcTemplate *)calloc(FC_MAX_TEMPLATES, sizeof(FcTemplate));
    fc_tables_alloc();
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.netflow_port = g_fc_nf_port;
    g_stats.sflow_port = g_fc_sf_port;
    fc_load_allowlist_locked();
    snprintf(g_stats.status, sizeof(g_stats.status), "Stopped — click START to listen on UDP 2055 / 6343");
    platform_mutex_unlock(&g_fc_lock);
}

int flow_collector_start(int netflow_port, int sflow_port) {
    flow_collector_stop();
    fc_lock_ensure();
    int nfd = (netflow_port > 0) ? fc_bind_udp(netflow_port) : -1;
    int sfd = (sflow_port > 0) ? fc_bind_udp(sflow_port) : -1;
    if (nfd < 0 && sfd < 0) {
        platform_mutex_lock(&g_fc_lock);
        g_stats.running = 0;
        snprintf(g_stats.status, sizeof(g_stats.status),
                 "Failed to bind UDP %d / %d (port busy?)", netflow_port, sflow_port);
        platform_mutex_unlock(&g_fc_lock);
        return -1;
    }

    platform_mutex_lock(&g_fc_lock);
    if (!g_tpls) g_tpls = (FcTemplate *)calloc(FC_MAX_TEMPLATES, sizeof(FcTemplate));
    fc_tables_alloc();
    g_fc_nf_fd = nfd;
    g_fc_sf_fd = sfd;
    g_fc_nf_port = (nfd >= 0) ? netflow_port : 0;
    g_fc_sf_port = (sfd >= 0) ? sflow_port : 0;
    g_stats.running = 1;
    g_stats.netflow_port = g_fc_nf_port;
    g_stats.sflow_port = g_fc_sf_port;
    snprintf(g_stats.status, sizeof(g_stats.status),
             "Listening UDP NetFlow/IPFIX:%d · sFlow:%d (Zero-Spoof)",
             g_fc_nf_port, g_fc_sf_port);
    g_fc_run = 1;
    if (platform_thread_create(&g_fc_thr, fc_thread_fn, NULL) == 0)
        g_fc_thr_live = 1;
    platform_mutex_unlock(&g_fc_lock);
    return 0;
}

void flow_collector_stop(void) {
    g_fc_run = 0;
    if (g_fc_thr_live) {
        platform_thread_join(g_fc_thr);
        g_fc_thr_live = 0;
    }
    if (g_fc_nf_fd >= 0) { close(g_fc_nf_fd); g_fc_nf_fd = -1; }
    if (g_fc_sf_fd >= 0) { close(g_fc_sf_fd); g_fc_sf_fd = -1; }
    if (g_fc_lock_init) {
        platform_mutex_lock(&g_fc_lock);
        g_stats.running = 0;
        snprintf(g_stats.status, sizeof(g_stats.status), "Stopped");
        platform_mutex_unlock(&g_fc_lock);
    }
}

void flow_collector_cleanup(void) {
    flow_collector_stop();
    if (!g_fc_lock_init) return;
    platform_mutex_lock(&g_fc_lock);
    free(g_tpls);  g_tpls = NULL;
    free(g_hosts); g_hosts = NULL;
    slotidx_free(&g_host_ix);
    free(g_scans); g_scans = NULL;
    slotidx_free(&g_scan_ix);
    platform_mutex_unlock(&g_fc_lock);
}

int flow_collector_has_host(const char *ip) {
    if (!ip || !ip[0] || !g_fc_lock_init) return 0;
    platform_mutex_lock(&g_fc_lock);
    int i = fc_host_find(ip);
    int found = i >= 0 && time(NULL) - g_hosts[i].last_seen <= 600;
    platform_mutex_unlock(&g_fc_lock);
    return found;
}

void flow_collector_get_stats(FlowCollectorStats *out) {
    if (!out) return;
    fc_lock_ensure();
    platform_mutex_lock(&g_fc_lock);
    *out = g_stats;
    platform_mutex_unlock(&g_fc_lock);
}

const char *flow_collector_router_name(FlowRouterKind kind) {
    switch (kind) {
    case FC_ROUTER_OPNSENSE: return "OPNsense";
    case FC_ROUTER_PFSENSE:  return "pfSense";
    case FC_ROUTER_MIKROTIK: return "MikroTik";
    case FC_ROUTER_UNIFI:    return "UniFi";
    case FC_ROUTER_OPENWRT:  return "OpenWrt";
    case FC_ROUTER_CISCO:    return "Cisco";
    default:                 return "Unknown";
    }
}

int flow_collector_router_snippet(FlowRouterKind kind, const char *collector_ip,
                                  int netflow_port, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    const char *lip = (collector_ip && collector_ip[0]) ? collector_ip : "<ASHWIRE_IP>";
    int nfp = (netflow_port > 0) ? netflow_port : 2055;
    switch (kind) {
    case FC_ROUTER_OPNSENSE:
        snprintf(out, out_sz,
                 "OPNsense -> Reporting -> NetFlow\n"
                 "Interfaces: LAN, WAN\n"
                 "Version: 9 (or IPFIX)\n"
                 "Destination: %s:%d", lip, nfp);
        return 0;
    case FC_ROUTER_PFSENSE:
        snprintf(out, out_sz,
                 "pfSense -> Install softflowd -> Services -> softflowd\n"
                 "Interface: LAN\n"
                 "Host: %s   Port: %d   Version: 9", lip, nfp);
        return 0;
    case FC_ROUTER_MIKROTIK:
        snprintf(out, out_sz,
                 "/ip traffic-flow set enabled=yes interfaces=all\n"
                 "/ip traffic-flow target add dst-address=%s port=%d version=ipfix", lip, nfp);
        return 0;
    case FC_ROUTER_UNIFI:
        snprintf(out, out_sz,
                 "UniFi -> Settings -> System -> Integrations -> NetFlow\n"
                 "Enable: ON\n"
                 "Server: %s   Port: %d   Version: 9", lip, nfp);
        return 0;
    case FC_ROUTER_OPENWRT:
        snprintf(out, out_sz,
                 "opkg update && opkg install softflowd\n"
                 "uci set softflowd.@softflowd[0].enabled='1'\n"
                 "uci set softflowd.@softflowd[0].host_port='%s:%d'\n"
                 "uci commit softflowd && /etc/init.d/softflowd restart", lip, nfp);
        return 0;
    case FC_ROUTER_CISCO:
        snprintf(out, out_sz,
                 "flow exporter ASHWIRE\n"
                 "  destination %s\n"
                 "  transport udp %d\n"
                 "  export-protocol ipfix", lip, nfp);
        return 0;
    default:
        out[0] = '\0';
        return -1;
    }
}
