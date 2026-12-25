/*
 * behavior.c — Signature-Free Behavioral Baseline & Jitter-Tolerant C2 Engine
 */
#include "behavior.h"
#include "warden.h"
#include "storage.h"
#include "platform.h"

#include <arpa/inet.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BEH_MAX_HOSTS      256
#define BEH_MAX_EDGES       64
#define BEH_MAX_FPS         32
#define BEH_BEACON_SLOTS   256
#define BEH_BEACON_SAMPLES  24

typedef struct {
    char     peer_ip[46];
    uint16_t dst_port;
} BehEdge;

typedef struct {
    int      used;
    char     host_ip[46];
    time_t   first_seen;
    int      samples;
    /* Welford online mean + M2 for outbound upload bytes */
    int      up_count;
    double   up_mean;
    double   up_m2;
    /* Known East-West lateral edges */
    BehEdge  edges[BEH_MAX_EDGES];
    int      edge_n;
    /* Known external JA4 / process fingerprints */
    char     fps[BEH_MAX_FPS][48];
    int      fp_n;
    time_t   last_alert_lat;
    time_t   last_alert_exf;
    time_t   last_alert_fp;
} BehHost;

typedef struct {
    uint32_t sip, dip;
    uint16_t dport;
    int      count;
    double   times[BEH_BEACON_SAMPLES];
    double   last_alert;
} BehBeacon;

static platform_mutex_t g_beh_lock;
static int              g_beh_lock_init = 0;
static int              g_beh_inited = 0;
static BehHost         *g_hosts = NULL;
static BehBeacon       *g_beacons = NULL;
static int              g_learning_sec = 86400; /* 24h production default */
static int              g_min_samples  = 5;
static uint64_t         g_min_exfil_b  = 10ULL * 1024ULL * 1024ULL; /* 10 MB floor */
static uint64_t         g_anomalies    = 0;

static void beh_lock_ensure(void) {
    if (!g_beh_lock_init) {
        platform_mutex_init(&g_beh_lock);
        g_beh_lock_init = 1;
    }
}

static void beh_alloc_locked(void) {
    if (!g_hosts)   g_hosts   = (BehHost *)calloc(BEH_MAX_HOSTS, sizeof(BehHost));
    if (!g_beacons) g_beacons = (BehBeacon *)calloc(BEH_BEACON_SLOTS, sizeof(BehBeacon));
    g_beh_inited = 1;
}

static int beh_is_lateral_port(uint16_t p) {
    return (p == 22 || p == 23 || p == 135 || p == 139 || p == 445 ||
            p == 3389 || p == 5985 || p == 5986);
}

static BehHost *beh_get_host_locked(const char *ip) {
    if (!g_hosts || !ip || !ip[0]) return NULL;
    int empty = -1;
    for (int i = 0; i < BEH_MAX_HOSTS; i++) {
        if (g_hosts[i].used && strcmp(g_hosts[i].host_ip, ip) == 0)
            return &g_hosts[i];
        if (!g_hosts[i].used && empty < 0) empty = i;
    }
    if (empty < 0) return NULL;
    BehHost *h = &g_hosts[empty];
    memset(h, 0, sizeof(*h));
    h->used = 1;
    snprintf(h->host_ip, sizeof(h->host_ip), "%.45s", ip);
    h->first_seen = time(NULL);
    return h;
}

void behavior_init(void) {
    beh_lock_ensure();
    platform_mutex_lock(&g_beh_lock);
    beh_alloc_locked();
    /* Restore persisted host profiles & lateral edges from SQLite if ready */
    if (storage_is_ready() && g_hosts) {
        StorageBehProfile profs[BEH_MAX_HOSTS];
        int pn = storage_load_behavior_profiles(profs, BEH_MAX_HOSTS);
        for (int i = 0; i < pn; i++) {
            BehHost *h = beh_get_host_locked(profs[i].host_ip);
            if (!h) continue;
            h->first_seen = profs[i].first_seen;
            h->samples    = profs[i].samples;
            h->up_count   = profs[i].upload_count;
            h->up_mean    = profs[i].upload_mean;
            h->up_m2      = profs[i].upload_m2;
        }
        StorageBehEdge edges[512];
        int en = storage_load_behavior_edges(edges, 512);
        for (int i = 0; i < en; i++) {
            BehHost *h = beh_get_host_locked(edges[i].host_ip);
            if (!h || h->edge_n >= BEH_MAX_EDGES) continue;
            snprintf(h->edges[h->edge_n].peer_ip, sizeof(h->edges[0].peer_ip), "%.45s", edges[i].peer_ip);
            h->edges[h->edge_n].dst_port = (uint16_t)edges[i].dst_port;
            h->edge_n++;
        }
    }
    platform_mutex_unlock(&g_beh_lock);
}

void behavior_reset(void) {
    beh_lock_ensure();
    platform_mutex_lock(&g_beh_lock);
    if (g_hosts)   memset(g_hosts, 0, sizeof(BehHost) * BEH_MAX_HOSTS);
    if (g_beacons) memset(g_beacons, 0, sizeof(BehBeacon) * BEH_BEACON_SLOTS);
    g_anomalies = 0;
    platform_mutex_unlock(&g_beh_lock);
}

void behavior_reset_persistent(void) {
    behavior_reset();
    if (storage_is_ready()) storage_clear_behavior();
}

void behavior_cleanup(void) {
    if (!g_beh_lock_init) return;
    platform_mutex_lock(&g_beh_lock);
    free(g_hosts);   g_hosts = NULL;
    free(g_beacons); g_beacons = NULL;
    g_beh_inited = 0;
    platform_mutex_unlock(&g_beh_lock);
}

void behavior_set_params(int learning_sec, int min_samples, uint64_t min_exfil_bytes) {
    beh_lock_ensure();
    platform_mutex_lock(&g_beh_lock);
    if (learning_sec >= 0) g_learning_sec = learning_sec;
    if (min_samples >= 1)  g_min_samples = min_samples;
    if (min_exfil_bytes > 0) g_min_exfil_b = min_exfil_bytes;
    platform_mutex_unlock(&g_beh_lock);
}

void behavior_get_params(int *learning_sec, int *min_samples, uint64_t *min_exfil_bytes) {
    beh_lock_ensure();
    platform_mutex_lock(&g_beh_lock);
    if (learning_sec) *learning_sec = g_learning_sec;
    if (min_samples) *min_samples = g_min_samples;
    if (min_exfil_bytes) *min_exfil_bytes = g_min_exfil_b;
    platform_mutex_unlock(&g_beh_lock);
}

static void beh_emit_alert(const char *sig, const char *sev, double score,
                           const char *src_ip, const char *dst_ip, uint16_t dport,
                           uint8_t dir, const char *tactic, const char *mitre_id,
                           const char *proc, const char *desc) {
    IdsGuiAlert al;
    memset(&al, 0, sizeof(al));
    snprintf(al.sig_name, sizeof(al.sig_name), "%.63s", sig);
    snprintf(al.src_ip, sizeof(al.src_ip), "%.45s", src_ip);
    snprintf(al.dst_ip, sizeof(al.dst_ip), "%.45s", dst_ip);
    al.dst_port = dport;
    al.score = score;
    snprintf(al.severity, sizeof(al.severity), "%.15s", sev);
    al.confidence = 86;
    al.direction = dir;
    snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "%.31s", tactic);
    snprintf(al.mitre_id, sizeof(al.mitre_id), "%.15s", mitre_id);
    snprintf(al.sensor_id, sizeof(al.sensor_id), "behavior");
    if (proc && proc[0]) snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
    snprintf(al.description, sizeof(al.description), "%.127s", desc);
    ids_ingest_remote_alert(&al);
}

void behavior_observe_flow(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t proto, uint8_t direction,
                           uint64_t bytes, const char *process_name,
                           const char *ja4) {
    (void)proto;
    if (!src_ip || !src_ip[0] || !dst_ip || !dst_ip[0]) return;
    if (direction != IDS_DIR_LATERAL && direction != IDS_DIR_OUTBOUND) return;

    beh_lock_ensure();
    int raise_lat = 0, raise_exf = 0, raise_fp = 0;
    char lat_desc[160] = "", exf_desc[160] = "", fp_desc[160] = "";
    int save_prof = 0, save_edge = 0;
    StorageBehProfile sp;
    memset(&sp, 0, sizeof(sp));

    platform_mutex_lock(&g_beh_lock);
    beh_alloc_locked();
    BehHost *h = beh_get_host_locked(src_ip);
    if (!h) { platform_mutex_unlock(&g_beh_lock); return; }

    time_t now = time(NULL);
    int baseline_ready = (h->samples >= g_min_samples &&
                          (g_learning_sec == 0 || (now - h->first_seen) >= g_learning_sec));
    h->samples++;

    /* 1) East-West New Lateral Edge */
    if (direction == IDS_DIR_LATERAL && beh_is_lateral_port(dst_port)) {
        int seen = 0;
        for (int i = 0; i < h->edge_n; i++) {
            if (h->edges[i].dst_port == dst_port &&
                strcmp(h->edges[i].peer_ip, dst_ip) == 0) {
                seen = 1;
                break;
            }
        }
        if (!seen) {
            if (h->edge_n < BEH_MAX_EDGES) {
                snprintf(h->edges[h->edge_n].peer_ip, sizeof(h->edges[0].peer_ip), "%.45s", dst_ip);
                h->edges[h->edge_n].dst_port = dst_port;
                h->edge_n++;
                save_edge = 1;
            }
            if (baseline_ready && (now - h->last_alert_lat) >= 60) {
                h->last_alert_lat = now;
                raise_lat = 1;
                g_anomalies++;
                snprintf(lat_desc, sizeof(lat_desc),
                         "First-ever lateral connection from %s to %s:%u (baseline: %d edges)",
                         src_ip, dst_ip, (unsigned)dst_port, h->edge_n - 1);
            }
        }
    }

    /* 2) Outbound Upload Spike (> 5 sigma above host's Welford baseline) */
    if (direction == IDS_DIR_OUTBOUND && bytes > 0) {
        double val = (double)bytes;
        if (baseline_ready && h->up_count >= g_min_samples) {
            double var = (h->up_count > 1) ? (h->up_m2 / (double)(h->up_count - 1)) : 0.0;
            double sd  = sqrt(var > 0.0 ? var : 0.0);
            double thr = h->up_mean + 5.0 * sd;
            if (thr < (double)g_min_exfil_b) thr = (double)g_min_exfil_b;
            if (val > thr && (now - h->last_alert_exf) >= 60) {
                h->last_alert_exf = now;
                raise_exf = 1;
                g_anomalies++;
                snprintf(exf_desc, sizeof(exf_desc),
                         "Upload spike %.1f MB exceeds 5-sigma baseline (mean=%.1f KB, sd=%.1f KB)",
                         val / (1024.0 * 1024.0), h->up_mean / 1024.0, sd / 1024.0);
            }
        }
        /* Update Welford running statistics (skip extreme outlier from polluting baseline) */
        if (!raise_exf) {
            h->up_count++;
            double delta = val - h->up_mean;
            h->up_mean += delta / (double)h->up_count;
            double delta2 = val - h->up_mean;
            h->up_m2 += delta * delta2;
        }
        if ((h->up_count % 5) == 0 || raise_exf) save_prof = 1;
    }

    /* 3) First-seen rare outbound JA4 / process fingerprint */
    if (direction == IDS_DIR_OUTBOUND) {
        const char *fp = (ja4 && ja4[0]) ? ja4 : ((process_name && process_name[0]) ? process_name : NULL);
        if (fp) {
            int seen = 0;
            for (int i = 0; i < h->fp_n; i++)
                if (strcmp(h->fps[i], fp) == 0) { seen = 1; break; }
            if (!seen) {
                if (h->fp_n < BEH_MAX_FPS)
                    snprintf(h->fps[h->fp_n++], sizeof(h->fps[0]), "%.47s", fp);
                if (baseline_ready && h->fp_n > 1 && (now - h->last_alert_fp) >= 60) {
                    h->last_alert_fp = now;
                    raise_fp = 1;
                    g_anomalies++;
                    snprintf(fp_desc, sizeof(fp_desc),
                             "First-seen outbound fingerprint '%s' from %s -> %s:%u",
                             fp, src_ip, dst_ip, (unsigned)dst_port);
                }
            }
        }
    }

    if (save_prof) {
        snprintf(sp.host_ip, sizeof(sp.host_ip), "%s", h->host_ip);
        sp.first_seen = h->first_seen;
        sp.samples = h->samples;
        sp.upload_count = h->up_count;
        sp.upload_mean = h->up_mean;
        sp.upload_m2 = h->up_m2;
    }
    platform_mutex_unlock(&g_beh_lock);

    if (storage_is_ready()) {
        if (save_prof) storage_save_behavior_profile(&sp);
        if (save_edge) storage_save_behavior_edge(src_ip, dst_ip, (int)dst_port, now);
    }

    if (raise_lat)
        beh_emit_alert("Behavioral Anomaly: New Lateral Edge", "HIGH", 0.86,
                       src_ip, dst_ip, dst_port, IDS_DIR_LATERAL,
                       "Lateral Movement", "T1021", process_name, lat_desc);
    if (raise_exf)
        beh_emit_alert("Behavioral Anomaly: Upload Spike", "HIGH", 0.88,
                       src_ip, dst_ip, dst_port, IDS_DIR_OUTBOUND,
                       "Exfiltration", "T1041", process_name, exf_desc);
    if (raise_fp)
        beh_emit_alert("Behavioral Anomaly: Rare Outbound Fingerprint", "MEDIUM", 0.68,
                       src_ip, dst_ip, dst_port, IDS_DIR_OUTBOUND,
                       "Command and Control", "T1071", process_name, fp_desc);
}

/* ---------- Jitter-Tolerant C2 Beaconing (up to +/-30% jitter) ---------- */
static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

int behavior_observe_beacon(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                            double ts, char *desc, size_t desclen) {
    if (!src_ip || !dst_ip || ts <= 0.0) return 0;
    beh_lock_ensure();
    int hit = 0;
    platform_mutex_lock(&g_beh_lock);
    beh_alloc_locked();
    if (!g_beacons) { platform_mutex_unlock(&g_beh_lock); return 0; }

    int slot = -1, empty = -1, oldest = 0;
    for (int i = 0; i < BEH_BEACON_SLOTS; i++) {
        BehBeacon *b = &g_beacons[i];
        if (b->count > 0 && b->sip == src_ip && b->dip == dst_ip && b->dport == dport) {
            slot = i; break;
        }
        if (b->count == 0 && empty < 0) empty = i;
        if (b->count > 0 && g_beacons[oldest].count > 0 &&
            b->times[b->count - 1] < g_beacons[oldest].times[g_beacons[oldest].count - 1])
            oldest = i;
    }
    if (slot < 0) slot = (empty >= 0) ? empty : oldest;
    BehBeacon *b = &g_beacons[slot];
    if (b->count == 0 || b->sip != src_ip || b->dip != dst_ip || b->dport != dport) {
        memset(b, 0, sizeof(*b));
        b->sip = src_ip; b->dip = dst_ip; b->dport = dport;
    }
    if (b->count > 0) {
        double last = b->times[b->count - 1];
        if (ts <= last) { platform_mutex_unlock(&g_beh_lock); return 0; }
        if (ts - last < 1.0) { b->times[b->count - 1] = ts; platform_mutex_unlock(&g_beh_lock); return 0; }
    }
    if (b->count < BEH_BEACON_SAMPLES) {
        b->times[b->count++] = ts;
    } else {
        memmove(&b->times[0], &b->times[1], sizeof(double) * (BEH_BEACON_SAMPLES - 1));
        b->times[BEH_BEACON_SAMPLES - 1] = ts;
    }

    int n = b->count;
    if (n >= 8) {
        int m = n - 1;
        double dts[BEH_BEACON_SAMPLES], sorted[BEH_BEACON_SAMPLES];
        double sum = 0.0;
        for (int i = 0; i < m; i++) {
            dts[i] = b->times[i + 1] - b->times[i];
            sorted[i] = dts[i];
            sum += dts[i];
        }
        qsort(sorted, (size_t)m, sizeof(double), cmp_dbl);
        double med = sorted[m / 2];
        double q1 = sorted[m / 4], q3 = sorted[(3 * m) / 4];
        double mean = sum / (double)m;
        double var = 0.0;
        int in_band = 0;
        for (int i = 0; i < m; i++) {
            double d = dts[i] - mean;
            var += d * d;
            if (dts[i] >= med * 0.65 && dts[i] <= med * 1.35) in_band++;
        }
        double cv = (mean > 0.0) ? (sqrt(var / (double)m) / mean) : 9.9;
        double iqr_ratio = (med > 0.0) ? ((q3 - q1) / med) : 9.9;

        /* Catches both strict periodic (CV<=0.15) and jittered +/-30% C2 beacons */
        if (med >= 2.0 && med <= 900.0 &&
            cv <= 0.35 && iqr_ratio <= 0.55 &&
            (in_band * 100 >= m * 75) &&
            (b->last_alert <= 0.0 || ts - b->last_alert >= 120.0)) {
            b->last_alert = ts;
            hit = 1;
            g_anomalies++;
            if (desc && desclen)
                snprintf(desc, desclen,
                         "Jitter-tolerant C2 beacon: %d samples, median=%.1fs, CV=%.2f, IQR/med=%.2f",
                         n, med, cv, iqr_ratio);
        }
    }
    platform_mutex_unlock(&g_beh_lock);
    return hit;
}

void behavior_get_stats(BehaviorStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    beh_lock_ensure();
    platform_mutex_lock(&g_beh_lock);
    out->ready = g_beh_inited;
    out->learning_sec = g_learning_sec;
    out->anomalies_raised = g_anomalies;
    if (g_hosts) {
        for (int i = 0; i < BEH_MAX_HOSTS; i++) {
            if (!g_hosts[i].used) continue;
            out->profiled_hosts++;
            out->learned_edges += g_hosts[i].edge_n;
        }
    }
    platform_mutex_unlock(&g_beh_lock);
}
