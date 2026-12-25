/*
 * flow_collector.c — NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) & sFlow v5 Collector
 */
#include "flow_collector.h"
#include "warden.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "behavior.h"
#include "platform.h"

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
#define FC_MAX_HOSTS         512
#define FC_MAX_SCAN_TRACKERS 128

typedef struct {
    uint16_t type;
    uint16_t length;
} FcTplField;

typedef struct {
    int        used;
    uint32_t   exporter_ip;
    uint32_t   source_id;
    uint16_t   template_id;
    uint16_t   field_count;
    uint16_t   record_len;
    FcTplField fields[FC_MAX_TPL_FIELDS];
    time_t     updated_at;
} FcTemplate;

typedef struct {
    char   ip[46];
    time_t last_seen;
} FcObservedHost;

typedef struct {
    char     src_ip[46];
    uint16_t ports[24];
    int      port_n;
    time_t   window_start;
    time_t   last_alert;
} FcScanTracker;

static platform_mutex_t  g_fc_lock;
static int               g_fc_lock_init = 0;
static volatile int      g_fc_run = 0;
static int               g_fc_nf_fd = -1;
static int               g_fc_sf_fd = -1;
static int               g_fc_nf_port = 2055;
static int               g_fc_sf_port = 6343;
static platform_thread_t g_fc_thr;
static int               g_fc_thr_live = 0;

static FcTemplate       *g_tpls = NULL;
static FcObservedHost   *g_hosts = NULL;
static int               g_host_count = 0;
static FcScanTracker     g_scans[FC_MAX_SCAN_TRACKERS];
static FlowCollectorStats g_stats;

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

static void fc_mark_host_locked(const char *ip) {
    if (!ip || !ip[0] || !g_hosts) return;
    /* Only track internal LAN hosts as observed zero-spoof targets */
    uint8_t d = ids_classify_direction_str(ip, "8.8.8.8");
    if (d != IDS_DIR_OUTBOUND) return;
    time_t now = time(NULL);
    for (int i = 0; i < g_host_count; i++) {
        if (strcmp(g_hosts[i].ip, ip) == 0) {
            g_hosts[i].last_seen = now;
            return;
        }
    }
    if (g_host_count < FC_MAX_HOSTS) {
        snprintf(g_hosts[g_host_count].ip, sizeof(g_hosts[0].ip), "%.45s", ip);
        g_hosts[g_host_count].last_seen = now;
        g_host_count++;
        g_stats.observed_hosts = g_host_count;
    }
}

static void fc_check_scan_locked(const char *src_ip, const char *dst_ip,
                                 uint16_t dport, const char *sensor_id,
                                 int *trigger_scan, int *port_cnt) {
    *trigger_scan = 0;
    *port_cnt = 0;
    if (!src_ip || !src_ip[0] || dport == 0) return;
    time_t now = time(NULL);
    int slot = -1, oldest = 0;
    for (int i = 0; i < FC_MAX_SCAN_TRACKERS; i++) {
        if (g_scans[i].src_ip[0] && strcmp(g_scans[i].src_ip, src_ip) == 0) {
            slot = i;
            break;
        }
        if (!g_scans[i].src_ip[0] && slot < 0) slot = i;
        if (g_scans[i].window_start < g_scans[oldest].window_start) oldest = i;
    }
    if (slot < 0) slot = oldest;
    FcScanTracker *st = &g_scans[slot];
    if (strcmp(st->src_ip, src_ip) != 0 || (now - st->window_start) > 60) {
        memset(st, 0, sizeof(*st));
        snprintf(st->src_ip, sizeof(st->src_ip), "%.45s", src_ip);
        st->window_start = now;
    }
    int seen = 0;
    for (int i = 0; i < st->port_n; i++)
        if (st->ports[i] == dport) { seen = 1; break; }
    if (!seen && st->port_n < 24) st->ports[st->port_n++] = dport;
    if (st->port_n >= 16 && (now - st->last_alert) >= 60) {
        st->last_alert = now;
        *trigger_scan = 1;
        *port_cnt = st->port_n;
    }
    (void)dst_ip; (void)sensor_id;
}

static void fc_emit_flow(const char *src_kind, const char *exporter,
                         const char *src_ip, uint16_t src_port,
                         const char *dst_ip, uint16_t dst_port,
                         uint8_t proto, uint64_t pkts, uint64_t bytes) {
    if (!src_ip || !src_ip[0] || !dst_ip || !dst_ip[0]) return;
    if (pkts == 0) pkts = 1;

    char sensor_id[32];
    snprintf(sensor_id, sizeof(sensor_id), "%.7s:%.22s",
             src_kind, (exporter && exporter[0]) ? exporter : "router");
    uint8_t dir = ids_classify_direction_str(src_ip, dst_ip);

    /* Threat Intel IP/CIDR check */
    int ti_hit = 0;
    char ti_src[48] = {0}, ti_lbl[64] = {0};
    struct in_addr sa, da;
    if (inet_pton(AF_INET, src_ip, &sa) == 1 &&
        threat_intel_check_ip(sa.s_addr, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
        ti_hit = 1;
    else if (inet_pton(AF_INET, dst_ip, &da) == 1 &&
             threat_intel_check_ip(da.s_addr, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl)))
        ti_hit = 1;

    /* Record into Live Telemetry X-Ray & WARDEN host/flow maps */
    telemetry_record_flow(src_ip, src_port, dst_ip, dst_port, proto, dir,
                          pkts, bytes, sensor_id, NULL, 0, NULL, "FLOW", ti_hit);
    behavior_observe_flow(src_ip, dst_ip, dst_port, proto, dir, bytes, NULL, NULL);
    ids_ingest_remote_flow(sensor_id, src_ip, dst_ip, src_port, dst_port, proto, pkts, bytes);

    int trig_scan = 0, scan_ports = 0;
    platform_mutex_lock(&g_fc_lock);
    fc_mark_host_locked(src_ip);
    fc_mark_host_locked(dst_ip);
    fc_check_scan_locked(src_ip, dst_ip, dst_port, sensor_id, &trig_scan, &scan_ports);
    platform_mutex_unlock(&g_fc_lock);

    if (ti_hit) {
        IdsGuiAlert al;
        memset(&al, 0, sizeof(al));
        int is_tor = (strstr(ti_src, "Tor") != NULL);
        snprintf(al.sig_name, sizeof(al.sig_name), "%s",
                 is_tor ? "Tor Exit Node Traffic" : "Threat Intel IP Match");
        snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", src_ip);
        snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dst_ip);
        al.src_port = src_port;
        al.dst_port = dst_port;
        al.score = is_tor ? 0.65 : 0.95;
        snprintf(al.severity, sizeof(al.severity), "%s", is_tor ? "MEDIUM" : "CRITICAL");
        al.confidence = 95;
        al.direction = dir;
        snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
        snprintf(al.description, sizeof(al.description),
                 "[%s] %s via %s (%llu pkts, %llu B)",
                 ti_src, ti_lbl, src_kind, (unsigned long long)pkts, (unsigned long long)bytes);
        ids_ingest_remote_alert(&al);
        platform_mutex_lock(&g_fc_lock);
        g_stats.alerts_raised++;
        platform_mutex_unlock(&g_fc_lock);
    }

    if (dir == IDS_DIR_OUTBOUND && bytes >= (50ULL * 1024ULL * 1024ULL)) {
        IdsGuiAlert al;
        memset(&al, 0, sizeof(al));
        snprintf(al.sig_name, sizeof(al.sig_name), "Data Exfiltration Anomaly");
        snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", src_ip);
        snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dst_ip);
        al.src_port = src_port;
        al.dst_port = dst_port;
        al.score = 0.88;
        snprintf(al.severity, sizeof(al.severity), "HIGH");
        al.confidence = 85;
        al.direction = dir;
        snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
        snprintf(al.description, sizeof(al.description),
                 "High-volume outbound flow via %s: %.1f MB (%llu pkts)",
                 src_kind, (double)bytes / (1024.0 * 1024.0), (unsigned long long)pkts);
        ids_ingest_remote_alert(&al);
        platform_mutex_lock(&g_fc_lock);
        g_stats.alerts_raised++;
        platform_mutex_unlock(&g_fc_lock);
    }

    if (trig_scan) {
        IdsGuiAlert al;
        memset(&al, 0, sizeof(al));
        snprintf(al.sig_name, sizeof(al.sig_name), "Port Scan (Flow Telemetry)");
        snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", src_ip);
        snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dst_ip);
        al.src_port = src_port;
        al.dst_port = dst_port;
        al.score = 0.78;
        snprintf(al.severity, sizeof(al.severity), "HIGH");
        al.confidence = 85;
        al.direction = dir;
        snprintf(al.sensor_id, sizeof(al.sensor_id), "%.31s", sensor_id);
        snprintf(al.description, sizeof(al.description),
                 "%s probed %d distinct destination ports within 60s (%s)",
                 src_ip, scan_ports, src_kind);
        ids_ingest_remote_alert(&al);
        platform_mutex_lock(&g_fc_lock);
        g_stats.alerts_raised++;
        platform_mutex_unlock(&g_fc_lock);
    }
}

/* ---------- Template Cache for NetFlow v9 & IPFIX ---------- */

static FcTemplate *fc_find_tpl_locked(uint32_t exp_ip, uint32_t src_id, uint16_t tid) {
    if (!g_tpls) return NULL;
    for (int i = 0; i < FC_MAX_TEMPLATES; i++) {
        if (g_tpls[i].used && g_tpls[i].exporter_ip == exp_ip &&
            g_tpls[i].source_id == src_id && g_tpls[i].template_id == tid)
            return &g_tpls[i];
    }
    return NULL;
}

static FcTemplate *fc_alloc_tpl_locked(uint32_t exp_ip, uint32_t src_id, uint16_t tid) {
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
    t->exporter_ip = exp_ip;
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
    size_t off = 24;
    for (uint16_t i = 0; i < count && off + 48 <= len; i++, off += 48) {
        const uint8_t *r = buf + off;
        char sip[46] = {0}, dip[46] = {0};
        inet_ntop(AF_INET, r + 0, sip, sizeof(sip));
        inet_ntop(AF_INET, r + 4, dip, sizeof(dip));
        uint64_t pkts  = rd32(r + 16);
        uint64_t bytes = rd32(r + 20);
        uint16_t sport = rd16(r + 32);
        uint16_t dport = rd16(r + 34);
        uint8_t  proto = r[38];
        fc_emit_flow("netflow", exporter, sip, sport, dip, dport, proto, pkts, bytes);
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
    struct in_addr ea;
    uint32_t exp_ip = (exporter && inet_pton(AF_INET, exporter, &ea) == 1) ? ea.s_addr : 0;

    int parsed = 0;
    size_t off = hdr_len;
    while (off + 4 <= len) {
        uint16_t set_id  = rd16(buf + off);
        uint16_t set_len = rd16(buf + off + 2);
        if (set_len < 4 || off + set_len > len) break;
        const uint8_t *set_data = buf + off + 4;
        size_t set_rem = (size_t)set_len - 4;

        if ((!is_ipfix && set_id == 0) || (is_ipfix && set_id == 2)) {
            /* Template FlowSet / Set */
            size_t p = 0;
            while (p + 4 <= set_rem) {
                uint16_t tid = rd16(set_data + p);
                uint16_t fcnt = rd16(set_data + p + 2);
                p += 4;
                if (fcnt == 0) break;
                FcTemplate tmp;
                memset(&tmp, 0, sizeof(tmp));
                tmp.used = 1;
                tmp.exporter_ip = exp_ip;
                tmp.source_id = source_id;
                tmp.template_id = tid;
                tmp.updated_at = time(NULL);
                int valid = 1;
                for (uint16_t fi = 0; fi < fcnt; fi++) {
                    if (p + 4 > set_rem) { valid = 0; break; }
                    uint16_t ftype = rd16(set_data + p);
                    uint16_t flen  = rd16(set_data + p + 2);
                    p += 4;
                    if (is_ipfix && (ftype & 0x8000u)) {
                        /* Enterprise Number (4 bytes) */
                        if (p + 4 > set_rem) { valid = 0; break; }
                        p += 4;
                        ftype &= 0x7FFFu;
                    }
                    if (tmp.field_count < FC_MAX_TPL_FIELDS) {
                        tmp.fields[tmp.field_count].type = ftype;
                        tmp.fields[tmp.field_count].length = flen;
                        tmp.field_count++;
                    }
                    tmp.record_len = (uint16_t)(tmp.record_len + flen);
                }
                if (valid && tmp.record_len > 0) {
                    platform_mutex_lock(&g_fc_lock);
                    FcTemplate *dst = fc_alloc_tpl_locked(exp_ip, source_id, tid);
                    if (dst) *dst = tmp;
                    platform_mutex_unlock(&g_fc_lock);
                }
            }
        } else if (set_id >= 256) {
            /* Data FlowSet / Set */
            FcTemplate tpl;
            int found = 0;
            platform_mutex_lock(&g_fc_lock);
            FcTemplate *tp = fc_find_tpl_locked(exp_ip, source_id, set_id);
            if (tp) { tpl = *tp; found = 1; }
            platform_mutex_unlock(&g_fc_lock);

            if (found && tpl.record_len > 0) {
                size_t p = 0;
                while (p + tpl.record_len <= set_rem) {
                    const uint8_t *rec = set_data + p;
                    size_t fp = 0;
                    char sip[46] = {0}, dip[46] = {0};
                    uint16_t sport = 0, dport = 0;
                    uint8_t proto = 0;
                    uint64_t pkts = 1, bytes = 0;
                    for (uint16_t fi = 0; fi < tpl.field_count; fi++) {
                        uint16_t ft = tpl.fields[fi].type;
                        uint16_t fl = tpl.fields[fi].length;
                        if (fp + fl > tpl.record_len) break;
                        const uint8_t *fv = rec + fp;
                        if (ft == 8 && fl == 4) inet_ntop(AF_INET, fv, sip, sizeof(sip));
                        else if (ft == 12 && fl == 4) inet_ntop(AF_INET, fv, dip, sizeof(dip));
                        else if (ft == 27 && fl == 16) inet_ntop(AF_INET6, fv, sip, sizeof(sip));
                        else if (ft == 28 && fl == 16) inet_ntop(AF_INET6, fv, dip, sizeof(dip));
                        else if (ft == 7 && fl == 2) sport = rd16(fv);
                        else if (ft == 11 && fl == 2) dport = rd16(fv);
                        else if (ft == 4 && fl == 1) proto = fv[0];
                        else if ((ft == 1 || ft == 23 || ft == 85) && fl >= 1 && fl <= 8) bytes += rd_uint(fv, fl);
                        else if ((ft == 2 || ft == 24 || ft == 86) && fl >= 1 && fl <= 8) pkts = rd_uint(fv, fl);
                        fp += fl;
                    }
                    if (sip[0] && dip[0]) {
                        fc_emit_flow(is_ipfix ? "ipfix" : "netflow", exporter,
                                     sip, sport, dip, dport, proto, pkts, bytes);
                        parsed++;
                    }
                    p += tpl.record_len;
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
    if (len < 28) return 0;
    if (rd32(buf) != 5) return 0; /* sFlow version 5 */
    uint32_t addr_type = rd32(buf + 4);
    size_t off = 8 + (addr_type == 2 ? 16 : 4); /* agent IP */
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
                        char sip[46] = {0}, dip[46] = {0};
                        inet_ntop(AF_INET, ip + 12, sip, sizeof(sip));
                        inet_ntop(AF_INET, ip + 16, dip, sizeof(dip));
                        uint8_t proto = ip[9];
                        uint16_t sport = 0, dport = 0;
                        if ((proto == 6 || proto == 17) && l3 + ihl + 4 <= hlen) {
                            sport = rd16(ip + ihl);
                            dport = rd16(ip + ihl + 2);
                        }
                        fc_emit_flow("sflow", exporter, sip, sport, dip, dport, proto,
                                     (uint64_t)rate, (uint64_t)flen * (uint64_t)rate);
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
    platform_mutex_lock(&g_fc_lock);
    if (!g_tpls) g_tpls = (FcTemplate *)calloc(FC_MAX_TEMPLATES, sizeof(FcTemplate));
    if (!g_hosts) g_hosts = (FcObservedHost *)calloc(FC_MAX_HOSTS, sizeof(FcObservedHost));
    g_stats.datagrams_rx++;
    g_stats.last_rx_ts = time(NULL);
    if (exporter_ip && exporter_ip[0])
        snprintf(g_stats.last_exporter, sizeof(g_stats.last_exporter), "%.45s", exporter_ip);
    platform_mutex_unlock(&g_fc_lock);

    if (is_sflow) return fc_parse_sflow5(exporter_ip, buf, len);
    uint16_t ver = rd16(buf);
    if (ver == 5)  return fc_parse_nf5(exporter_ip, buf, len);
    if (ver == 9)  return fc_parse_nf9_ipfix(0, exporter_ip, buf, len);
    if (ver == 10) return fc_parse_nf9_ipfix(1, exporter_ip, buf, len);
    return 0;
}

static int fc_bind_udp(int port) {
    if (port <= 0 || port > 65535) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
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

static void *fc_thread_fn(void *arg) {
    (void)arg;
    uint8_t buf[65535];
    while (g_fc_run) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (g_fc_nf_fd >= 0) { FD_SET(g_fc_nf_fd, &rfds); if (g_fc_nf_fd > maxfd) maxfd = g_fc_nf_fd; }
        if (g_fc_sf_fd >= 0) { FD_SET(g_fc_sf_fd, &rfds); if (g_fc_sf_fd > maxfd) maxfd = g_fc_sf_fd; }
        if (maxfd < 0) break;
        struct timeval tv = {0, 200000};
        int r = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (r <= 0) continue;

        if (g_fc_nf_fd >= 0 && FD_ISSET(g_fc_nf_fd, &rfds)) {
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(g_fc_nf_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                char eip[46] = {0};
                inet_ntop(AF_INET, &src.sin_addr, eip, sizeof(eip));
                flow_collector_ingest_datagram(0, eip, buf, (size_t)n);
            }
        }
        if (g_fc_sf_fd >= 0 && FD_ISSET(g_fc_sf_fd, &rfds)) {
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(g_fc_sf_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                char eip[46] = {0};
                inet_ntop(AF_INET, &src.sin_addr, eip, sizeof(eip));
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
    if (!g_hosts) g_hosts = (FcObservedHost *)calloc(FC_MAX_HOSTS, sizeof(FcObservedHost));
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.netflow_port = g_fc_nf_port;
    g_stats.sflow_port = g_fc_sf_port;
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
    if (!g_hosts) g_hosts = (FcObservedHost *)calloc(FC_MAX_HOSTS, sizeof(FcObservedHost));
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
    g_host_count = 0;
    platform_mutex_unlock(&g_fc_lock);
}

int flow_collector_has_host(const char *ip) {
    if (!ip || !ip[0] || !g_fc_lock_init) return 0;
    int found = 0;
    time_t now = time(NULL);
    platform_mutex_lock(&g_fc_lock);
    if (g_hosts) {
        for (int i = 0; i < g_host_count; i++) {
            if (strcmp(g_hosts[i].ip, ip) == 0 && (now - g_hosts[i].last_seen) <= 600) {
                found = 1;
                break;
            }
        }
    }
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
