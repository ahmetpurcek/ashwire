/*
 * behavior.c — Signature-Free Behavioral Baseline & 16K Multi-Signal C2 Engine
 *
 * Faz 2 Upgrades:
 *  - 16,384-slot open-addressed hash+LRU beacon table (O(1) lookup, IPv4 + IPv6, unified with warden_sig)
 *  - Multi-signal beaconing: sliding-window DFT/FFT spectral coherence + IQR/CV +
 *    payload size consistency + persistent benign beacon whitelist (catches +/-50% jitter, 0 FP)
 *  - Time-of-Day + Day-of-Week baseline -> Off-Hours / Off-Day Sensitive Access (T1078)
 *  - Process-Network baseline -> LOLBin Anomalous Process Activity (T1059)
 *  - ATLAS GeoIP/ASN integration -> Rare Country / ASN Exfiltration (T1041)
 *  - Async background batched SQLite flusher thread with failure rollback recovery
 */
#include "behavior.h"
#include "warden.h"
#include "warden_gate.h"
#include "atlas.h"
#include "storage.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "slot_index.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define BEH_MAX_HOSTS       8192   /* twice the largest scan */
#define BEH_MAX_EDGES        512   /* a file server has hundreds of partners */
#define BEH_MAX_FPS           32
#define BEH_MAX_PROCS         24
#define BEH_MAX_COUNTRIES     16
#define BEH_MAX_ASNS          16

#define BEH_BEACON_SLOTS   16384 /* power of 2 */
#define BEH_BEACON_MASK    (BEH_BEACON_SLOTS - 1)
#define BEH_BEACON_PROBE      16
#define BEH_BEACON_SAMPLES    32

#define BEH_MAX_WL            64
#define BEH_WL_HOST_KEY       "__beacon_wl__"
#define BEH_PEND_EDGES      8192   /* saved early when half full */
#define BEH_PEND_ATTRS      8192
#define BEH_LOAD_EDGES    131072   /* a table cut short at start would make old habits look new */
#define BEH_LOAD_ATTRS    262144
#define BEH_FLUSH_INTERVAL    10 /* seconds */

typedef struct {
    int      used;
    int      dirty;
    char     host_ip[46];
    uint8_t  mac[6];                 /* from DHCP: whose habits these are */
    time_t   first_seen;
    int      samples;
    /* Welford online mean + M2 for outbound upload bytes */
    int      up_count;
    double   up_mean;
    double   up_m2;
    /* Outbound bytes per local day */
    int      up_day;
    uint64_t up_today[BEH_UP_SOURCES];
    uint64_t up_max;
    /* Time-of-Day / Day-of-Week baseline */
    uint32_t hour_hist[24];
    uint32_t active_hours_mask;
    uint8_t  dow_mask;
    uint32_t admin_hours_mask;      /* when it reached for other devices */
    uint8_t  admin_dow_mask;
    /* Known East-West lateral edges */
    uint32_t edges[BEH_MAX_EDGES];   /* hash of address and port */
    int      edge_n;
    /* Known external JA4 / general fingerprints */
    char     fps[BEH_MAX_FPS][48];
    int      fp_n;
    /* Known processes initiating network activity */
    char     procs[BEH_MAX_PROCS][48];
    int      proc_n;
    /* Known outbound destination countries & ASNs */
    char     countries[BEH_MAX_COUNTRIES][40];
    int      country_n;
    char     asns[BEH_MAX_ASNS][48];
    int      asn_n;
    /* Alert cooldowns */
    time_t   last_alert_lat;
    time_t   last_alert_exf;
    time_t   last_alert_fp;
    time_t   last_alert_offhours;
    time_t   last_alert_proc;
    time_t   last_alert_geo;
} BehHost;

static uint64_t beh_up_today(const BehHost *h) {
    uint64_t most = 0;
    for (int i = 0; i < BEH_UP_SOURCES; i++)
        if (h->up_today[i] > most) most = h->up_today[i];
    return most;
}

typedef struct {
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t dport;
    uint16_t alerted;
    int      count;
    int      score;
    double   times[BEH_BEACON_SAMPLES];
    uint32_t sizes[BEH_BEACON_SAMPLES];
    double   last_seen;
    double   last_alert;
    double   median_sec;
    double   jitter_pct;
    double   fft_score;
    double   size_cv;
    char     domain[64];
    double   first_seen;
    int      total;
    int      level;
    int      unnamed_tls;
    double   cv;
} BehBeacon;

static pthread_mutex_t  g_beh_lock      = PTHREAD_MUTEX_INITIALIZER;

/* beh_flush_worker waits on g_beh_lock directly: it must not hold the gate. */
static void beh_lock(void) {
    warden_gate_live_enter();
    pthread_mutex_lock(&g_beh_lock);
}
static void beh_unlock(void) {
    pthread_mutex_unlock(&g_beh_lock);
    warden_gate_live_leave();
}
static pthread_cond_t   g_flush_cond    = PTHREAD_COND_INITIALIZER;
static pthread_t        g_flush_thread;
static int              g_flush_running = 0;
static int              g_flush_wakeup  = 0;

static int              g_beh_inited    = 0;
static BehHost         *g_hosts         = NULL;
static SlotIndex        g_host_ix;
static BehBeacon       *g_beacons       = NULL;
static int              g_learning_sec  = 86400; /* 24h production default */
static int              g_min_samples   = 5;
static uint64_t         g_min_exfil_b   = 10ULL * 1024ULL * 1024ULL; /* 10 MB floor */
static uint64_t         g_anomalies     = 0;
static uint64_t         g_batch_flushes = 0;

/* Pending batched SQLite queues */
static StorageBehEdge   g_pend_edges[BEH_PEND_EDGES];
static int              g_pend_edge_n = 0;
static StorageBehAttr   g_pend_attrs[BEH_PEND_ATTRS];
static int              g_pend_attr_n = 0;

/* Faz 4: Virtual clock & isolated sandbox swap */
static double           g_beh_virtual_ts = 0.0;
static int              g_beh_sandbox    = 0;
static WardenSwap       g_sandbox_swap[] = {
    {&g_hosts, sizeof(g_hosts), NULL},         {&g_beacons, sizeof(g_beacons), NULL},
    {&g_anomalies, sizeof(g_anomalies), NULL}, {&g_beh_virtual_ts, sizeof(g_beh_virtual_ts), NULL},
    {&g_beh_sandbox, sizeof(g_beh_sandbox), NULL}, {&g_host_ix, sizeof(g_host_ix), NULL},
    {&g_pend_edges, sizeof(g_pend_edges), NULL}, {&g_pend_edge_n, sizeof(g_pend_edge_n), NULL},
    {&g_pend_attrs, sizeof(g_pend_attrs), NULL}, {&g_pend_attr_n, sizeof(g_pend_attr_n), NULL},
    {&g_batch_flushes, sizeof(g_batch_flushes), NULL},
};
#define SANDBOX_SWAP_N ((int)(sizeof(g_sandbox_swap) / sizeof(g_sandbox_swap[0])))

static inline time_t beh_now_sec(void) {
    return (g_beh_virtual_ts > 0.0) ? (time_t)g_beh_virtual_ts : time(NULL);
}

void behavior_set_virtual_clock(double ts_sec) {
    beh_lock();
    g_beh_virtual_ts = (ts_sec > 0.0) ? ts_sec : 0.0;
    beh_unlock();
}

static void beh_alloc_locked(void);

int behavior_sandbox_alloc(void) {
    if (warden_swap_alloc(g_sandbox_swap, SANDBOX_SWAP_N) != 0) return -1;
    BehHost   *hosts   = (BehHost *)calloc(BEH_MAX_HOSTS, sizeof(BehHost));
    BehBeacon *beacons = (BehBeacon *)calloc(BEH_BEACON_SLOTS, sizeof(BehBeacon));
    if (!hosts || !beacons || slotidx_init(g_sandbox_swap[5].shadow, BEH_MAX_HOSTS) != 0) {
        free(hosts);
        free(beacons);
        warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
        return -1;
    }
    *(BehHost **)g_sandbox_swap[0].shadow   = hosts;
    *(BehBeacon **)g_sandbox_swap[1].shadow = beacons;
    *(int *)g_sandbox_swap[4].shadow        = 1;
    return 0;
}

void behavior_sandbox_exchange(void) {
    pthread_mutex_lock(&g_beh_lock);
    warden_swap_exchange(g_sandbox_swap, SANDBOX_SWAP_N);
    pthread_mutex_unlock(&g_beh_lock);
}

void behavior_sandbox_free(void) {
    if (g_sandbox_swap[0].shadow) free(*(BehHost **)g_sandbox_swap[0].shadow);
    if (g_sandbox_swap[1].shadow) free(*(BehBeacon **)g_sandbox_swap[1].shadow);
    if (g_sandbox_swap[5].shadow) slotidx_free(g_sandbox_swap[5].shadow);
    warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
}

/* Persistent benign beacon whitelist */
static char             g_beacon_wl[BEH_MAX_WL][64];
static int              g_beacon_wl_n = 0;

static void beh_alloc_locked(void) {
    if (!g_hosts)   g_hosts   = (BehHost *)calloc(BEH_MAX_HOSTS, sizeof(BehHost));
    if (g_hosts && slotidx_init(&g_host_ix, BEH_MAX_HOSTS) != 0) { free(g_hosts); g_hosts = NULL; }
    if (!g_beacons) g_beacons = (BehBeacon *)calloc(BEH_BEACON_SLOTS, sizeof(BehBeacon));
    g_beh_inited = 1;
}

static int beh_is_lateral_port(uint16_t p) {
    return (p == 22 || p == 23 || p == 135 || p == 139 || p == 445 ||
            p == 3389 || p == 5985 || p == 5986);
}

static const char *beh_dow_name(int dow) {
    static const char *const k_dow[7] = {
        "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
    };
    return (dow >= 0 && dow < 7) ? k_dow[dow] : "Unknown";
}

static int beh_is_lolbin_proc(const char *proc) {
    if (!proc || !proc[0]) return 0;
    const char *base = proc;
    for (const char *p = proc; *p; p++) {
        if (*p == '/' || *p == '\\') base = p + 1;
    }
    if (!base[0]) return 0;
    static const char *const k_lolbins[] = {
        "powershell", "powershell.exe", "pwsh", "pwsh.exe",
        "cmd", "cmd.exe", "rundll32", "rundll32.exe",
        "regsvr32", "regsvr32.exe", "mshta", "mshta.exe",
        "wscript", "wscript.exe", "cscript", "cscript.exe",
        "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe",
        "wmic", "wmic.exe", "msiexec", "msiexec.exe",
        "python", "python3", "python.exe", "perl", "ruby",
        "curl", "curl.exe", "wget", "nc", "ncat", "netcat", "socat",
        "bash", "sh", "zsh", "svchost.exe", "msbuild.exe", "installutil.exe",
        NULL
    };
    for (int i = 0; k_lolbins[i]; i++) {
        if (strcasecmp(base, k_lolbins[i]) == 0) return 1;
    }
    return 0;
}

static void beh_flush_soon_locked(void) {
    g_flush_wakeup = 1;
    pthread_cond_signal(&g_flush_cond);
}

static void beh_queue_edge_locked(const char *host_ip, const char *peer_ip,
                                  uint16_t dport, time_t ts) {
    if (g_beh_sandbox) return;
    if (g_pend_edge_n >= BEH_PEND_EDGES) return;
    if (g_pend_edge_n == BEH_PEND_EDGES / 2) beh_flush_soon_locked();
    StorageBehEdge *e = &g_pend_edges[g_pend_edge_n++];
    memset(e, 0, sizeof(*e));
    snprintf(e->host_ip, sizeof(e->host_ip), "%.45s", host_ip);
    snprintf(e->peer_ip, sizeof(e->peer_ip), "%.45s", peer_ip);
    e->dst_port = (int)dport;
    e->first_seen = ts;
}

static void beh_queue_attr_locked(const char *host_ip, const char *kind,
                                  const char *val, time_t ts) {
    if (g_beh_sandbox) return;
    if (!host_ip || !kind || !val || !val[0]) return;
    /* The table itself keeps one row per device, kind and value. */
    if (g_pend_attr_n >= BEH_PEND_ATTRS) return;
    if (g_pend_attr_n == BEH_PEND_ATTRS / 2) beh_flush_soon_locked();
    StorageBehAttr *a = &g_pend_attrs[g_pend_attr_n++];
    memset(a, 0, sizeof(*a));
    snprintf(a->host_ip, sizeof(a->host_ip), "%.45s", host_ip);
    snprintf(a->kind, sizeof(a->kind), "%.15s", kind);
    snprintf(a->val, sizeof(a->val), "%.63s", val);
    a->first_seen = ts;
}

/* 1 = this partner was known already. 2 = there is no room to remember it: nobody can say. */
static int beh_edge_known(BehHost *h, const char *peer, uint16_t port) {
    const uint32_t e = slotidx_hash_bytes(port, peer, strlen(peer)) | 1u;
    for (int i = 0; i < h->edge_n; i++)
        if (h->edges[i] == e) return 1;
    if (h->edge_n >= BEH_MAX_EDGES) return 2;
    h->edges[h->edge_n++] = e;
    return 0;
}

static BehHost *beh_get_host_locked(const char *ip, time_t init_ts) {
    if (!g_hosts || !ip || !ip[0]) return NULL;
    char key[46];
    snprintf(key, sizeof(key), "%s", ip);
    uint32_t hash = slotidx_hash_str(key);
    for (int i = slotidx_first(&g_host_ix, hash); i >= 0; i = slotidx_next(&g_host_ix, i))
        if (strcmp(g_hosts[i].host_ip, key) == 0) {
            slotidx_touch(&g_host_ix, i);
            return &g_hosts[i];
        }
    /* A full table forgets the device that was silent the longest, not the new one. */
    BehHost *h = &g_hosts[slotidx_take(&g_host_ix, hash)];
    memset(h, 0, sizeof(*h));
    h->used = 1;
    h->dirty = 1;
    snprintf(h->host_ip, sizeof(h->host_ip), "%.45s", ip);
    h->first_seen = (init_ts > 0) ? init_ts : time(NULL);
    return h;
}

static void beh_collect_batch_locked(StorageBehProfile *profs, int *nprofs, int max_profs,
                                     StorageBehEdge *edges, int *nedges, int max_edges,
                                     StorageBehAttr *attrs, int *nattrs, int max_attrs) {
    int np = 0, ne = 0, na = 0;
    if (g_hosts) {
        for (int i = 0; i < g_host_ix.used && np < max_profs; i++) {
            BehHost *h = &g_hosts[i];
            if (!h->used || !h->dirty) continue;
            memset(&profs[np], 0, sizeof(profs[np]));
            snprintf(profs[np].host_ip, sizeof(profs[np].host_ip), "%.45s", h->host_ip);
            profs[np].first_seen   = h->first_seen;
            profs[np].samples      = h->samples;
            profs[np].upload_count = h->up_count;
            profs[np].upload_mean  = h->up_mean;
            profs[np].upload_m2    = h->up_m2;
            profs[np].up_day       = h->up_day;
            profs[np].up_today     = (long long)beh_up_today(h);
            profs[np].up_max       = (long long)h->up_max;
            h->dirty = 0;
            np++;
            if ((h->active_hours_mask != 0 || h->dow_mask != 0) && na < max_attrs) {
                char hval[32];
                snprintf(hval, sizeof(hval), "%06x:%02x:%06x:%02x",
                         (unsigned)(h->active_hours_mask & 0xFFFFFFu),
                         (unsigned)(h->dow_mask & 0x7Fu),
                         (unsigned)(h->admin_hours_mask & 0xFFFFFFu),
                         (unsigned)(h->admin_dow_mask & 0x7Fu));
                memset(&attrs[na], 0, sizeof(attrs[na]));
                snprintf(attrs[na].host_ip, sizeof(attrs[na].host_ip), "%.45s", h->host_ip);
                snprintf(attrs[na].kind, sizeof(attrs[na].kind), "hours");
                snprintf(attrs[na].val, sizeof(attrs[na].val), "%.63s", hval);
                attrs[na].first_seen = h->first_seen;
                na++;
            }
        }
    }
    for (int i = 0; i < g_pend_edge_n && ne < max_edges; i++)
        edges[ne++] = g_pend_edges[i];
    g_pend_edge_n = 0;

    for (int i = 0; i < g_pend_attr_n && na < max_attrs; i++)
        attrs[na++] = g_pend_attrs[i];
    g_pend_attr_n = 0;

    *nprofs = np;
    *nedges = ne;
    *nattrs = na;
}

/* Re-queue failed batch items on transient SQLite write error so learned state is never lost */
static void beh_restore_failed_batch_locked(const StorageBehProfile *profs, int np,
                                            const StorageBehEdge *edges, int ne,
                                            const StorageBehAttr *attrs, int na) {
    if (g_hosts) {
        for (int i = 0; i < np; i++) {
            int j = slotidx_first(&g_host_ix, slotidx_hash_str(profs[i].host_ip));
            while (j >= 0 && strcmp(g_hosts[j].host_ip, profs[i].host_ip) != 0) j = slotidx_next(&g_host_ix, j);
            if (j >= 0) g_hosts[j].dirty = 1;
        }
    }
    for (int i = 0; i < ne && g_pend_edge_n < BEH_PEND_EDGES; i++)
        g_pend_edges[g_pend_edge_n++] = edges[i];
    for (int i = 0; i < na; i++) {
        if (strcmp(attrs[i].kind, "hours") == 0) continue; /* regenerated from dirty host */
        beh_queue_attr_locked(attrs[i].host_ip, attrs[i].kind, attrs[i].val, attrs[i].first_seen);
    }
}

void behavior_flush(void) {
    if (!storage_is_ready()) return;
    beh_lock();
    if (g_beh_sandbox) { beh_unlock(); return; }
    beh_unlock();
    StorageBehProfile *profs = (StorageBehProfile *)malloc(sizeof(StorageBehProfile) * BEH_MAX_HOSTS);
    StorageBehEdge    *edges = (StorageBehEdge *)malloc(sizeof(StorageBehEdge) * BEH_PEND_EDGES);
    StorageBehAttr    *attrs = (StorageBehAttr *)malloc(sizeof(StorageBehAttr) * (BEH_PEND_ATTRS + BEH_MAX_HOSTS));
    if (!profs || !edges || !attrs) {
        free(profs); free(edges); free(attrs);
        return;
    }
    int np = 0, ne = 0, na = 0;
    beh_lock();
    if (g_beh_sandbox) {
        beh_unlock();
        free(profs); free(edges); free(attrs);
        return;
    }
    beh_collect_batch_locked(profs, &np, BEH_MAX_HOSTS,
                             edges, &ne, BEH_PEND_EDGES,
                             attrs, &na, BEH_PEND_ATTRS + BEH_MAX_HOSTS);
    beh_unlock();

    if (np > 0 || ne > 0 || na > 0) {
        if (storage_save_behavior_batch(profs, np, edges, ne, attrs, na) == 0) {
            beh_lock();
            g_batch_flushes++;
            beh_unlock();
        } else {
            /* Rollback recovery: keep dirty flags & pending items for next flush */
            beh_lock();
            beh_restore_failed_batch_locked(profs, np, edges, ne, attrs, na);
            beh_unlock();
        }
    }
    free(profs);
    free(edges);
    free(attrs);
}

static void *beh_flush_worker(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_beh_lock);
        if (!g_flush_running) {
            pthread_mutex_unlock(&g_beh_lock);
            break;
        }
        if (!g_flush_wakeup) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += BEH_FLUSH_INTERVAL;
            pthread_cond_timedwait(&g_flush_cond, &g_beh_lock, &ts);
        }
        g_flush_wakeup = 0;
        int still_running = g_flush_running;
        pthread_mutex_unlock(&g_beh_lock);

        if (storage_is_ready()) behavior_flush();
        if (!still_running) break;
    }
    return NULL;
}

void behavior_init(void) {
    beh_lock();
    beh_alloc_locked();
    /* Restore persisted host profiles, lateral edges, behavioral attrs & custom beacon whitelist */
    if (storage_is_ready() && g_hosts) {
        StorageBehProfile *profs = (StorageBehProfile *)calloc(BEH_MAX_HOSTS, sizeof(StorageBehProfile));
        StorageBehEdge    *edges = (StorageBehEdge *)calloc(BEH_LOAD_EDGES, sizeof(StorageBehEdge));
        StorageBehAttr    *attrs = (StorageBehAttr *)calloc(BEH_LOAD_ATTRS, sizeof(StorageBehAttr));
        if (profs) {
            int pn = storage_load_behavior_profiles(profs, BEH_MAX_HOSTS);
            for (int i = 0; i < pn; i++) {
                BehHost *h = beh_get_host_locked(profs[i].host_ip, profs[i].first_seen);
                if (!h) continue;
                h->first_seen = profs[i].first_seen;
                h->samples    = profs[i].samples;
                h->up_count   = profs[i].upload_count;
                h->up_mean    = profs[i].upload_mean;
                h->up_m2      = profs[i].upload_m2;
                h->up_day     = profs[i].up_day;
                for (int k = 0; k < BEH_UP_SOURCES; k++)
                    h->up_today[k] = profs[i].up_today > 0 ? (uint64_t)profs[i].up_today : 0;
                h->up_max     = profs[i].up_max > 0 ? (uint64_t)profs[i].up_max : 0;
                h->dirty      = 0;
            }
            free(profs);
        }
        if (edges) {
            int en = storage_load_behavior_edges(edges, BEH_LOAD_EDGES);
            for (int i = 0; i < en; i++) {
                BehHost *h = beh_get_host_locked(edges[i].host_ip, edges[i].first_seen);
                if (!h) continue;
                beh_edge_known(h, edges[i].peer_ip, (uint16_t)edges[i].dst_port);
                h->dirty = 0;
            }
            free(edges);
        }
        if (attrs) {
            int an = storage_load_behavior_attrs(attrs, BEH_LOAD_ATTRS);
            for (int i = 0; i < an; i++) {
                /* Persistent benign beacon whitelist entries */
                if (strcmp(attrs[i].host_ip, BEH_WL_HOST_KEY) == 0 &&
                    strcmp(attrs[i].kind, "wl") == 0 && attrs[i].val[0]) {
                    int dup = 0;
                    for (int w = 0; w < g_beacon_wl_n; w++) {
                        if (strcasecmp(g_beacon_wl[w], attrs[i].val) == 0) { dup = 1; break; }
                    }
                    if (!dup && g_beacon_wl_n < BEH_MAX_WL)
                        snprintf(g_beacon_wl[g_beacon_wl_n++], sizeof(g_beacon_wl[0]), "%.63s", attrs[i].val);
                    continue;
                }
                BehHost *h = beh_get_host_locked(attrs[i].host_ip, attrs[i].first_seen);
                if (!h) continue;
                if (strcmp(attrs[i].kind, "ja4") == 0) {
                    int dup = 0;
                    for (int j = 0; j < h->fp_n; j++)
                        if (strcmp(h->fps[j], attrs[i].val) == 0) { dup = 1; break; }
                    if (!dup && h->fp_n < BEH_MAX_FPS)
                        snprintf(h->fps[h->fp_n++], sizeof(h->fps[0]), "%.47s", attrs[i].val);
                } else if (strcmp(attrs[i].kind, "proc") == 0) {
                    int dup = 0;
                    for (int j = 0; j < h->proc_n; j++)
                        if (strcmp(h->procs[j], attrs[i].val) == 0) { dup = 1; break; }
                    if (!dup && h->proc_n < BEH_MAX_PROCS)
                        snprintf(h->procs[h->proc_n++], sizeof(h->procs[0]), "%.47s", attrs[i].val);
                } else if (strcmp(attrs[i].kind, "country") == 0) {
                    int dup = 0;
                    for (int j = 0; j < h->country_n; j++)
                        if (strcmp(h->countries[j], attrs[i].val) == 0) { dup = 1; break; }
                    if (!dup && h->country_n < BEH_MAX_COUNTRIES)
                        snprintf(h->countries[h->country_n++], sizeof(h->countries[0]), "%.39s", attrs[i].val);
                } else if (strcmp(attrs[i].kind, "asn") == 0) {
                    int dup = 0;
                    for (int j = 0; j < h->asn_n; j++)
                        if (strcmp(h->asns[j], attrs[i].val) == 0) { dup = 1; break; }
                    if (!dup && h->asn_n < BEH_MAX_ASNS)
                        snprintf(h->asns[h->asn_n++], sizeof(h->asns[0]), "%.47s", attrs[i].val);
                } else if (strcmp(attrs[i].kind, "hours") == 0) {
                    unsigned hm = 0, dm = 0, ahm = 0, adm = 0;      /* older rows have two parts */
                    if (sscanf(attrs[i].val, "%x:%x:%x:%x", &hm, &dm, &ahm, &adm) >= 1) {
                        h->admin_hours_mask |= (uint32_t)(ahm & 0xFFFFFFu);
                        h->admin_dow_mask |= (uint8_t)(adm & 0x7Fu);
                        h->active_hours_mask |= (uint32_t)(hm & 0xFFFFFFu);
                        h->dow_mask |= (uint8_t)(dm & 0x7Fu);
                        for (int hr = 0; hr < 24; hr++) {
                            if (h->active_hours_mask & (1u << hr)) {
                                if (h->hour_hist[hr] == 0) h->hour_hist[hr] = 1;
                            }
                        }
                    }
                }
                h->dirty = 0;
            }
            free(attrs);
        }
    }
    if (!g_flush_running) {
        g_flush_running = 1;
        g_flush_wakeup  = 0;
        if (pthread_create(&g_flush_thread, NULL, beh_flush_worker, NULL) != 0)
            g_flush_running = 0;
    }
    beh_unlock();
}

void behavior_beacon_reset(void) {
    beh_lock();
    if (g_beacons) memset(g_beacons, 0, sizeof(BehBeacon) * BEH_BEACON_SLOTS);
    beh_unlock();
}

void behavior_reset(void) {
    beh_lock();
    if (g_hosts)   memset(g_hosts, 0, sizeof(BehHost) * (size_t)g_host_ix.used);
    slotidx_clear(&g_host_ix);
    if (g_beacons) memset(g_beacons, 0, sizeof(BehBeacon) * BEH_BEACON_SLOTS);
    g_pend_edge_n = 0;
    g_pend_attr_n = 0;
    g_anomalies = 0;
    beh_unlock();
}

void behavior_reset_persistent(void) {
    behavior_reset();
    if (storage_is_ready() && !g_beh_sandbox) {
        storage_clear_behavior();
        /* Re-persist custom beacon whitelist entries so baseline reset doesn't erase admin whitelist */
        beh_lock();
        StorageBehAttr wla[BEH_MAX_WL];
        int wn = 0;
        time_t now = time(NULL);
        for (int i = 0; i < g_beacon_wl_n && wn < BEH_MAX_WL; i++) {
            if (!g_beacon_wl[i][0]) continue;
            memset(&wla[wn], 0, sizeof(wla[wn]));
            snprintf(wla[wn].host_ip, sizeof(wla[wn].host_ip), "%s", BEH_WL_HOST_KEY);
            snprintf(wla[wn].kind, sizeof(wla[wn].kind), "wl");
            snprintf(wla[wn].val, sizeof(wla[wn].val), "%.63s", g_beacon_wl[i]);
            wla[wn].first_seen = now;
            wn++;
        }
        beh_unlock();
        if (wn > 0) storage_save_behavior_batch(NULL, 0, NULL, 0, wla, wn);
    }
}

void behavior_cleanup(void) {
    beh_lock();
    int was_running = g_flush_running;
    g_flush_running = 0;
    g_flush_wakeup  = 1;
    pthread_cond_signal(&g_flush_cond);
    beh_unlock();

    if (was_running) pthread_join(g_flush_thread, NULL);

    behavior_flush();

    beh_lock();
    free(g_hosts);   g_hosts = NULL;
    slotidx_free(&g_host_ix);
    free(g_beacons); g_beacons = NULL;
    g_pend_edge_n = 0;
    g_pend_attr_n = 0;
    g_beh_inited = 0;
    beh_unlock();
}

void behavior_set_params(int learning_sec, int min_samples, uint64_t min_exfil_bytes) {
    beh_lock();
    if (learning_sec >= 0) g_learning_sec = learning_sec;
    if (min_samples >= 1)  g_min_samples = min_samples;
    if (min_exfil_bytes > 0) g_min_exfil_b = min_exfil_bytes;
    beh_unlock();
}

void behavior_get_params(int *learning_sec, int *min_samples, uint64_t *min_exfil_bytes) {
    beh_lock();
    if (learning_sec) *learning_sec = g_learning_sec;
    if (min_samples) *min_samples = g_min_samples;
    if (min_exfil_bytes) *min_exfil_bytes = g_min_exfil_b;
    beh_unlock();
}

static void beh_emit_alert_sure(int confidence, const char *sig, const char *sev, double score,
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
    al.confidence = (uint8_t)confidence;
    al.direction = dir;
    snprintf(al.mitre_tactic, sizeof(al.mitre_tactic), "%.31s", tactic);
    snprintf(al.mitre_id, sizeof(al.mitre_id), "%.15s", mitre_id);
    snprintf(al.sensor_id, sizeof(al.sensor_id), "behavior");
    if (proc && proc[0]) snprintf(al.process_name, sizeof(al.process_name), "%.63s", proc);
    snprintf(al.description, sizeof(al.description), "%.127s", desc);
    ids_ingest_remote_alert(&al);
}
#define beh_emit_alert(...) beh_emit_alert_sure(86, __VA_ARGS__)

/* DHCP gives an address to another device. Habits belong to the device: they move with it, and
 * the one that had the address before leaves nothing behind. */
void behavior_device_at(const uint8_t mac[6], const char *ip) {
    char was[46] = "";
    int moved = 0;
    beh_lock();
    if (g_hosts) {
        int at = -1, from = -1;
        for (int i = 0; i < g_host_ix.used; i++) {
            if (!g_hosts[i].used) continue;
            if (!strcmp(g_hosts[i].host_ip, ip)) at = i;
            else if (!memcmp(g_hosts[i].mac, mac, 6)) from = i;
        }
        static const uint8_t none[6];
        const int other = at >= 0 && memcmp(g_hosts[at].mac, none, 6) && memcmp(g_hosts[at].mac, mac, 6);
        if (other || (from >= 0 && at < 0)) {
            if (at >= 0) { slotidx_drop(&g_host_ix, at); memset(&g_hosts[at], 0, sizeof(BehHost)); }
            if (from >= 0) {
                BehHost h = g_hosts[from];
                snprintf(was, sizeof(was), "%s", h.host_ip);
                slotidx_drop(&g_host_ix, from);
                memset(&g_hosts[from], 0, sizeof(BehHost));
                snprintf(h.host_ip, sizeof(h.host_ip), "%.45s", ip);
                h.dirty = 1;
                *beh_get_host_locked(ip, h.first_seen) = h;
            }
            moved = 1;
        }
        for (int i = slotidx_first(&g_host_ix, slotidx_hash_str(ip)); i >= 0; i = slotidx_next(&g_host_ix, i))
            if (!strcmp(g_hosts[i].host_ip, ip)) memcpy(g_hosts[i].mac, mac, 6);
    }
    const int keep = moved && storage_is_ready() && !g_beh_sandbox;
    beh_unlock();
    if (keep) storage_behavior_move(was[0] ? was : NULL, ip);
}

void behavior_observe_flow_at(const char *src_ip, const char *dst_ip,
                              uint16_t dst_port, uint8_t proto, uint8_t direction,
                              uint64_t bytes, const char *process_name,
                              const char *ja4, time_t obs_ts) {
    (void)proto;
    if (!src_ip || !src_ip[0] || !dst_ip || !dst_ip[0]) return;
    if (direction != IDS_DIR_LATERAL && direction != IDS_DIR_OUTBOUND) return;

    time_t now = (obs_ts > 0) ? obs_ts : time(NULL);

    /* Resolve GeoIP/ASN outside behavior mutex to avoid lock nesting */
    char geo_country[40] = "", geo_org[48] = "", geo_asn[64] = "";
    int have_geo = 0;
    if (direction == IDS_DIR_OUTBOUND) {
        if (atlas_geoip_lookup_offline(dst_ip, geo_country, sizeof(geo_country),
                                       geo_org, sizeof(geo_org),
                                       geo_asn, sizeof(geo_asn)) == 0) {
            if (geo_country[0] || geo_asn[0]) have_geo = 1;
        }
    }

    int raise_lat = 0, raise_exf = 0, raise_fp = 0;
    int raise_offhours = 0, raise_proc = 0, raise_geo = 0;
    char lat_desc[160] = "", exf_desc[160] = "", fp_desc[160] = "";
    char off_desc[160] = "", proc_desc[160] = "", geo_desc[160] = "";
    int sync_flush = 0;

    struct tm tm_now;
    memset(&tm_now, 0, sizeof(tm_now));
    localtime_r(&now, &tm_now);
    int hr  = (tm_now.tm_hour >= 0 && tm_now.tm_hour < 24) ? tm_now.tm_hour : 0;
    int dow = (tm_now.tm_wday >= 0 && tm_now.tm_wday < 7)  ? tm_now.tm_wday : 0;

    beh_lock();
    beh_alloc_locked();
    BehHost *h = beh_get_host_locked(src_ip, now);
    if (!h) { beh_unlock(); return; }

    int baseline_ready = (h->samples >= g_min_samples &&
                          (g_learning_sec == 0 || (now - h->first_seen) >= g_learning_sec));

    /* 0) Time-of-Day + Day-of-Week Off-Hours / Off-Day Sensitive Access */
    if (baseline_ready && direction == IDS_DIR_LATERAL && beh_is_lateral_port(dst_port) &&
        (h->last_alert_offhours == 0 || (now - h->last_alert_offhours) >= 60)) {
        int active_hrs = 0, active_days = 0;
        /* A device that is always on talks around the clock. If it has habits of its own in
         * reaching for others, those tell day from night. */
        const int habits = __builtin_popcount(h->admin_hours_mask) >= 2;
        const uint32_t hours = habits ? h->admin_hours_mask : h->active_hours_mask;
        const uint8_t days = habits ? h->admin_dow_mask : h->dow_mask;
        for (int i = 0; i < 24; i++) {
            if (hours & (1u << i)) active_hrs++;
        }
        for (int i = 0; i < 7; i++) {
            if (days & (1u << i)) active_days++;
        }
        int prev_hr = (hr + 23) % 24;
        int next_hr = (hr + 1) % 24;
        if (active_hrs >= 2 &&
            !(hours & (1u << hr)) &&
            !(hours & (1u << prev_hr)) &&
            !(hours & (1u << next_hr))) {
            h->last_alert_offhours = now;
            raise_offhours = 1;
            g_anomalies++;
            snprintf(off_desc, sizeof(off_desc),
                     "Off-hours sensitive lateral access %s -> %s:%u at %02d:00 (outside %d learned active hours)",
                     src_ip, dst_ip, (unsigned)dst_port, hr, active_hrs);
        } else if (active_days >= 3 && !(days & (1u << dow))) {
            h->last_alert_offhours = now;
            raise_offhours = 1;
            g_anomalies++;
            snprintf(off_desc, sizeof(off_desc),
                     "Off-day sensitive lateral access %s -> %s:%u on %s (outside %d learned active weekdays)",
                     src_ip, dst_ip, (unsigned)dst_port, beh_dow_name(dow), active_days);
        }
    }

    h->samples++;
    h->hour_hist[hr]++;
    h->active_hours_mask |= (1u << hr);
    h->dow_mask |= (uint8_t)(1u << dow);
    if (direction == IDS_DIR_LATERAL && beh_is_lateral_port(dst_port)) {
        h->admin_hours_mask |= (1u << hr);
        h->admin_dow_mask |= (uint8_t)(1u << dow);
    }
    h->dirty = 1;

    /* 1) East-West New Lateral Edge */
    if (direction == IDS_DIR_LATERAL && beh_is_lateral_port(dst_port)) {
        if (!beh_edge_known(h, dst_ip, dst_port)) {
            beh_queue_edge_locked(src_ip, dst_ip, dst_port, now);
            if (baseline_ready && (h->last_alert_lat == 0 || (now - h->last_alert_lat) >= 60)) {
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
            /* A device whose busiest day is known is measured by that day, as the
             * daily volume rule does: its nightly backup is no spike. */
            double usual = (double)h->up_max * BEH_UPLOAD_FACTOR;
            if (thr < usual && (double)beh_up_today(h) <= usual) thr = usual;
            if (val > thr && (h->last_alert_exf == 0 || (now - h->last_alert_exf) >= 60)) {
                h->last_alert_exf = now;
                raise_exf = 1;
                g_anomalies++;
                snprintf(exf_desc, sizeof(exf_desc),
                         "Upload spike %.1f MB exceeds 5-sigma baseline (mean=%.1f KB, sd=%.1f KB)",
                         val / (1024.0 * 1024.0), h->up_mean / 1024.0, sd / 1024.0);
            }
        }
        if (!raise_exf) {
            h->up_count++;
            double delta = val - h->up_mean;
            h->up_mean += delta / (double)h->up_count;
            double delta2 = val - h->up_mean;
            h->up_m2 += delta * delta2;
        }
    }

    /* 3) Process-Network LOLBin Anomaly (first-seen suspicious binary initiating network flow) */
    if (process_name && process_name[0]) {
        int seen = 0;
        for (int i = 0; i < h->proc_n; i++) {
            if (strcasecmp(h->procs[i], process_name) == 0) { seen = 1; break; }
        }
        if (!seen) {
            int capped = (h->proc_n >= BEH_MAX_PROCS);
            if (!capped) {
                snprintf(h->procs[h->proc_n++], sizeof(h->procs[0]), "%.47s", process_name);
                beh_queue_attr_locked(src_ip, "proc", process_name, now);
            }
            if (baseline_ready && !capped && beh_is_lolbin_proc(process_name) &&
                (h->last_alert_proc == 0 || (now - h->last_alert_proc) >= 60)) {
                h->last_alert_proc = now;
                raise_proc = 1;
                g_anomalies++;
                snprintf(proc_desc, sizeof(proc_desc),
                         "First-seen LOLBin process '%s' initiated %s flow %s -> %s:%u",
                         process_name,
                         direction == IDS_DIR_LATERAL ? "lateral" : "outbound",
                         src_ip, dst_ip, (unsigned)dst_port);
            }
        }
    }

    /* 4) First-seen rare outbound JA4 / process fingerprint */
    if (direction == IDS_DIR_OUTBOUND) {
        const char *fp = (ja4 && ja4[0]) ? ja4 : ((!raise_proc && process_name && process_name[0]) ? process_name : NULL);
        if (fp) {
            int seen = 0;
            for (int i = 0; i < h->fp_n; i++)
                if (strcmp(h->fps[i], fp) == 0) { seen = 1; break; }
            if (!seen) {
                /* Another device here uses it already: then it is an ordinary program. */
                int common = 0;
                for (int k = 0; !common && k < g_host_ix.used; k++)
                    for (int i = 0; !common && g_hosts[k].used && &g_hosts[k] != h && i < g_hosts[k].fp_n; i++)
                        common = !strcmp(g_hosts[k].fps[i], fp);
                int capped = (h->fp_n >= BEH_MAX_FPS);
                if (!capped) {
                    snprintf(h->fps[h->fp_n++], sizeof(h->fps[0]), "%.47s", fp);
                    beh_queue_attr_locked(src_ip, "ja4", fp, now);
                }
                if (baseline_ready && !common && !capped && h->fp_n > 1 &&
                    (h->last_alert_fp == 0 || (now - h->last_alert_fp) >= 60)) {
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

    /* 5) Rare Country / ASN Exfiltration (ATLAS GeoIP integration) */
    if (direction == IDS_DIR_OUTBOUND && have_geo) {
        int country_new = 0, asn_new = 0;
        int had_countries = (h->country_n > 0);
        int had_asns      = (h->asn_n > 0);
        if (geo_country[0]) {
            int seen = 0;
            for (int i = 0; i < h->country_n; i++) {
                if (strcasecmp(h->countries[i], geo_country) == 0) { seen = 1; break; }
            }
            if (!seen) {
                /* A device that already talks to half the world has no rare country. */
                if (h->country_n < BEH_MAX_COUNTRIES) {
                    country_new = 1;
                    snprintf(h->countries[h->country_n++], sizeof(h->countries[0]), "%.39s", geo_country);
                    beh_queue_attr_locked(src_ip, "country", geo_country, now);
                }
            }
        }
        if (geo_asn[0]) {
            int seen = 0;
            for (int i = 0; i < h->asn_n; i++) {
                if (strcasecmp(h->asns[i], geo_asn) == 0) { seen = 1; break; }
            }
            if (!seen) {
                if (h->asn_n < BEH_MAX_ASNS) {
                    asn_new = 1;
                    snprintf(h->asns[h->asn_n++], sizeof(h->asns[0]), "%.47s", geo_asn);
                    beh_queue_attr_locked(src_ip, "asn", geo_asn, now);
                }
            }
        }
        uint64_t geo_exfil_min = 262144ULL; /* 256 KB minimum upload to flag rare country/ASN exfil */
        if (baseline_ready && bytes >= geo_exfil_min &&
            ((country_new && had_countries) || (!geo_country[0] && asn_new && had_asns)) &&
            (h->last_alert_geo == 0 || (now - h->last_alert_geo) >= 60)) {
            h->last_alert_geo = now;
            raise_geo = 1;
            g_anomalies++;
            snprintf(geo_desc, sizeof(geo_desc),
                     "Rare destination upload %.1f KB to new %s (%s%s%s) from %s -> %s:%u",
                     (double)bytes / 1024.0,
                     geo_country[0] ? geo_country : geo_asn,
                     geo_asn[0] ? geo_asn : "unknown ASN",
                     geo_org[0] ? " / " : "",
                     geo_org[0] ? geo_org : "",
                     src_ip, dst_ip, (unsigned)dst_port);
        }
    }

    /* Normal traffic flushes asynchronously on the background thread (wake if queue >= 75%).
     * Rare anomaly events commit synchronously so crash/immediate queries never lose state. */
    if (storage_is_ready() && !g_beh_sandbox) {
        if (raise_lat || raise_exf || raise_offhours || raise_proc || raise_geo) {
            sync_flush = 1;
        } else if (g_pend_edge_n >= (BEH_PEND_EDGES * 3) / 4 ||
                   g_pend_attr_n >= (BEH_PEND_ATTRS * 3) / 4) {
            if (g_flush_running) {
                g_flush_wakeup = 1;
                pthread_cond_signal(&g_flush_cond);
            } else {
                sync_flush = 1;
            }
        }
    }
    beh_unlock();

    if (sync_flush) behavior_flush();

    if (raise_offhours)
        beh_emit_alert("Behavioral Anomaly: Off-Hours Sensitive Access", "HIGH", 0.85,
                       src_ip, dst_ip, dst_port, IDS_DIR_LATERAL,
                       "Initial Access", "T1078", process_name, off_desc);
    if (raise_lat)
        beh_emit_alert("Behavioral Anomaly: New Lateral Edge", "HIGH", 0.86,
                       src_ip, dst_ip, dst_port, IDS_DIR_LATERAL,
                       "Lateral Movement", "T1021", process_name, lat_desc);
    if (raise_exf)
        beh_emit_alert("Behavioral Anomaly: Upload Spike", "HIGH", 0.88,
                       src_ip, dst_ip, dst_port, IDS_DIR_OUTBOUND,
                       "Exfiltration", "T1041", process_name, exf_desc);
    if (raise_proc)
        beh_emit_alert("Behavioral Anomaly: Anomalous Process Network Activity", "HIGH", 0.87,
                       src_ip, dst_ip, dst_port, direction,
                       "Execution", "T1059", process_name, proc_desc);
    /* Every new app and every update of a browser brings one. Worth a look next to something else. */
    if (raise_fp)
        beh_emit_alert_sure(30, "Behavioral Anomaly: Rare Outbound Fingerprint", "LOW", 0.35,
                       src_ip, dst_ip, dst_port, IDS_DIR_OUTBOUND,
                       "Command and Control", "T1071", process_name, fp_desc);
    if (raise_geo)
        beh_emit_alert("Behavioral Anomaly: Rare Country / ASN Exfiltration", "HIGH", 0.89,
                       src_ip, dst_ip, dst_port, IDS_DIR_OUTBOUND,
                       "Exfiltration", "T1041", process_name, geo_desc);
}

void behavior_observe_flow(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t proto, uint8_t direction,
                           uint64_t bytes, const char *process_name,
                           const char *ja4) {
    behavior_observe_flow_at(src_ip, dst_ip, dst_port, proto, direction,
                             bytes, process_name, ja4, beh_now_sec());
}

int behavior_upload_add(const char *host_ip, uint64_t bytes, double ts, BehUpload *out) {
    return behavior_upload_add_from(BEH_UP_CAPTURE, host_ip, bytes, ts, out);
}

int behavior_upload_add_from(int source, const char *host_ip, uint64_t bytes, double ts, BehUpload *out) {
    memset(out, 0, sizeof(*out));
    time_t t = (time_t)ts;
    struct tm tmv;
    if (!localtime_r(&t, &tmv)) return 0;
    int day = (tmv.tm_year + 1900) * 10000 + (tmv.tm_mon + 1) * 100 + tmv.tm_mday;

    beh_lock();
    beh_alloc_locked();
    BehHost *h = beh_get_host_locked(host_ip, t);
    if (!h) { beh_unlock(); return 0; }
    if (day > h->up_day) {
        /* A finished day may raise the record by the allowed factor at most, so
         * one theft does not become the new normal for ten times as much. */
        uint64_t done = beh_up_today(h), cap = h->up_max * BEH_UPLOAD_FACTOR;
        if (cap < 2ULL * 1024 * 1024) cap = 2ULL * 1024 * 1024;
        if (h->up_max > 0 && done > cap) done = cap;
        if (done > h->up_max) h->up_max = done;
        h->up_day = day;
        memset(h->up_today, 0, sizeof(h->up_today));
    }
    if (day < h->up_day) { beh_unlock(); return 0; }   /* late packet of an earlier day */
    h->up_today[source] += bytes;
    h->dirty = 1;
    out->today   = beh_up_today(h);
    out->busiest = h->up_max;
    out->learned = h->up_max > 0 && (g_learning_sec == 0 || t - h->first_seen >= g_learning_sec);
    beh_unlock();
    return 1;
}

/* ==================================================================
 *  PERSISTENT BENIGN BEACON WHITELIST
 * ================================================================== */

static int beh_domain_matches(const char *domain, const char *entry) {
    if (!domain || !domain[0] || !entry || !entry[0]) return 0;
    size_t dlen = strlen(domain);
    size_t elen = strlen(entry);
    while (dlen > 0 && domain[dlen - 1] == '.') dlen--;
    if (entry[elen - 1] == '.') {
        /* Prefix label pattern like "ocsp.", "crl.", "connectivitycheck." */
        if (dlen >= elen && strncasecmp(domain, entry, elen) == 0) return 1;
        for (size_t i = 0; i + elen < dlen; i++) {
            if (domain[i] == '.' && strncasecmp(domain + i + 1, entry, elen) == 0) return 1;
        }
        return 0;
    }
    if (dlen < elen) return 0;
    if (dlen == elen) return strncasecmp(domain, entry, elen) == 0;
    return domain[dlen - elen - 1] == '.' &&
           strncasecmp(domain + dlen - elen, entry, elen) == 0;
}

static int beh_beacon_is_whitelisted_locked(const char *dst_ip, uint16_t dport,
                                            const char *domain) {
    if (dport == 53 || dport == 123 || dport == 1900 ||
        dport == 5353 || dport == 5355)
        return 1;

    static const char *const k_builtin_domains[] = {
        "ocsp.", "crl.", "windowsupdate.com", "update.microsoft.com",
        "telemetry.microsoft.com", "microsoftonline.com", "msftconnecttest.com",
        "apple.com", "icloud.com", "push.apple.com", "time.apple.com",
        "google.com", "googleapis.com", "gstatic.com", "mtalk.google.com",
        "time.google.com", "connectivitycheck.", "cloudflare.com",
        "cloudflare-dns.com", "dns.google", "1e100.net", "youtube.com", "googlevideo.com",
        "anthropic.com", "claude.ai", "openai.com", "github.com", "githubusercontent.com",
        "amazonaws.com", "azure.com", "office.com", "office365.com", "live.com",
        "mozilla.org", "mozilla.com", "firefox.com", "ubuntu.com", "debian.org", "kali.org",
        "slack.com", "slack-msgs.com", "teams.microsoft.com",
        "discord.com", "discordapp.com", "zoom.us", "telegram.org", "whatsapp.net",
        "spotify.com", "netflix.com",
        "ntp.org", "time.windows.com", "detectportal.firefox.com",
        "digicert.com", "letsencrypt.org", "sectigo.com",
        NULL
    };
    if (domain && domain[0]) {
        for (int i = 0; k_builtin_domains[i]; i++) {
            if (beh_domain_matches(domain, k_builtin_domains[i])) return 1;
        }
    }

    for (int i = 0; i < g_beacon_wl_n; i++) {
        if (!g_beacon_wl[i][0]) continue;
        if (dst_ip && dst_ip[0] && strcasecmp(dst_ip, g_beacon_wl[i]) == 0) return 1;
        if (domain && domain[0] && beh_domain_matches(domain, g_beacon_wl[i])) return 1;
    }
    return 0;
}

int behavior_beacon_whitelist_add(const char *domain_or_ip) {
    if (!domain_or_ip || !domain_or_ip[0]) return -1;
    beh_lock();
    for (int i = 0; i < g_beacon_wl_n; i++) {
        if (strcasecmp(g_beacon_wl[i], domain_or_ip) == 0) {
            beh_unlock();
            return 0;
        }
    }
    if (g_beacon_wl_n >= BEH_MAX_WL) {
        beh_unlock();
        return -1;
    }
    snprintf(g_beacon_wl[g_beacon_wl_n++], sizeof(g_beacon_wl[0]), "%.63s", domain_or_ip);
    beh_unlock();

    if (storage_is_ready() && !g_beh_sandbox) {
        StorageBehAttr a;
        memset(&a, 0, sizeof(a));
        snprintf(a.host_ip, sizeof(a.host_ip), "%s", BEH_WL_HOST_KEY);
        snprintf(a.kind, sizeof(a.kind), "wl");
        snprintf(a.val, sizeof(a.val), "%.63s", domain_or_ip);
        a.first_seen = time(NULL);
        storage_save_behavior_batch(NULL, 0, NULL, 0, &a, 1);
    }
    return 0;
}

int behavior_beacon_whitelist_remove(const char *domain_or_ip) {
    if (!domain_or_ip || !domain_or_ip[0]) return -1;
    int found = 0;
    char removed_val[64] = "";
    beh_lock();
    for (int i = 0; i < g_beacon_wl_n; i++) {
        if (strcasecmp(g_beacon_wl[i], domain_or_ip) == 0) {
            snprintf(removed_val, sizeof(removed_val), "%.63s", g_beacon_wl[i]);
            if (i + 1 < g_beacon_wl_n) {
                memmove(&g_beacon_wl[i], &g_beacon_wl[i + 1],
                        sizeof(g_beacon_wl[0]) * (size_t)(g_beacon_wl_n - i - 1));
            }
            g_beacon_wl_n--;
            g_beacon_wl[g_beacon_wl_n][0] = '\0';
            found = 1;
            break;
        }
    }
    beh_unlock();
    if (!found) return -1;
    if (storage_is_ready() && !g_beh_sandbox) {
        storage_delete_behavior_attr(BEH_WL_HOST_KEY, "wl", removed_val);
    }
    return 0;
}

int behavior_beacon_whitelist_list(char out[][64], int max) {
    if (!out || max <= 0) return 0;
    beh_lock();
    int n = (g_beacon_wl_n < max) ? g_beacon_wl_n : max;
    for (int i = 0; i < n; i++) {
        snprintf(out[i], 64, "%.63s", g_beacon_wl[i]);
    }
    beh_unlock();
    return n;
}

void behavior_beacon_whitelist_clear(void) {
    beh_lock();
    g_beacon_wl_n = 0;
    memset(g_beacon_wl, 0, sizeof(g_beacon_wl));
    beh_unlock();
    if (storage_is_ready() && !g_beh_sandbox) {
        storage_delete_behavior_attr(BEH_WL_HOST_KEY, "wl", NULL);
    }
}

int behavior_beacon_is_whitelisted_str(const char *dst_ip, uint16_t dport, const char *domain) {
    beh_lock();
    int r = beh_beacon_is_whitelisted_locked(dst_ip, dport, domain);
    beh_unlock();
    return r;
}

int behavior_beacon_is_whitelisted(uint32_t dst_ip, uint16_t dport, const char *domain) {
    char dip_str[46] = "";
    if (dst_ip) {
        struct in_addr a;
        a.s_addr = htonl(dst_ip);
        inet_ntop(AF_INET, &a, dip_str, sizeof(dip_str));
    }
    return behavior_beacon_is_whitelisted_str(dip_str, dport, domain);
}

/* ==================================================================
 *  16,384-SLOT IPv4+IPv6 MULTI-SIGNAL C2 BEACONING (FFT + IQR + SIZE CV)
 * ================================================================== */

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static uint32_t beh_beacon_hash_str(const char *src_ip, const char *dst_ip, uint16_t dport) {
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)src_ip; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    h ^= 0xFFu;
    h *= 16777619u;
    for (const unsigned char *p = (const unsigned char *)dst_ip; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    h ^= (uint32_t)(dport & 0xFFu); h *= 16777619u;
    h ^= (uint32_t)(dport >> 8);    h *= 16777619u;
    h ^= h >> 16;
    return h & BEH_BEACON_MASK;
}

/* Sliding-window + full-sequence Rayleigh/DFT spectral coherence around 1/med.
 * Returns normalized peak spectral power in [0.0, 1.0]. */
static double beh_beacon_fft_coherence(const double *times, int n, double med) {
    if (n < 6 || med < 1.0) return 0.0;
    double best = 0.0;
    double f_lo = 0.65 / med;
    double f_hi = 1.45 / med;
    const int steps = 32;
    int win = (n >= 10) ? 6 : n;
    double t0 = times[0];

    for (int s = 0; s <= steps; s++) {
        double f = f_lo + (f_hi - f_lo) * ((double)s / (double)steps);
        double omega = 2.0 * M_PI * f;

        double cs = 0.0, sn = 0.0;
        for (int k = 0; k < n; k++) {
            double ang = omega * (times[k] - t0);
            cs += cos(ang);
            sn += sin(ang);
        }
        double r_full = sqrt(cs * cs + sn * sn) / (double)n;
        if (r_full > best) best = r_full;

        if (win < n) {
            double r_sum = 0.0;
            int wcnt = 0;
            for (int start = 0; start + win <= n; start += 2) {
                double wcs = 0.0, wsn = 0.0;
                double wt0 = times[start];
                for (int k = 0; k < win; k++) {
                    double ang = omega * (times[start + k] - wt0);
                    wcs += cos(ang);
                    wsn += sin(ang);
                }
                r_sum += sqrt(wcs * wcs + wsn * wsn) / (double)win;
                wcnt++;
            }
            if (wcnt > 0) {
                double r_win = r_sum / (double)wcnt;
                if (r_win > best) best = r_win;
            }
        }
    }
    if (best > 1.0) best = 1.0;
    return best;
}

int behavior_observe_beacon_str(const char *src_ip, const char *dst_ip, uint16_t dport,
                                double ts, uint32_t payload_bytes,
                                const char *sni_or_domain,
                                char *desc, size_t desclen) {
    if (!src_ip || !src_ip[0] || !dst_ip || !dst_ip[0] || ts <= 0.0) return 0;
    int hit = 0;

    beh_lock();
    beh_alloc_locked();
    if (!g_beacons) { beh_unlock(); return 0; }

    /* Skip benign periodic infrastructure/telemetry beacons */
    if (beh_beacon_is_whitelisted_locked(dst_ip, dport, sni_or_domain)) {
        beh_unlock();
        return 0;
    }

    /* O(1) open-addressed lookup in 16,384-slot hash table with local LRU eviction */
    uint32_t base = beh_beacon_hash_str(src_ip, dst_ip, dport);
    int slot = -1, empty = -1, oldest = (int)base;
    for (int p = 0; p < BEH_BEACON_PROBE; p++) {
        int idx = (int)((base + (uint32_t)p) & BEH_BEACON_MASK);
        BehBeacon *b = &g_beacons[idx];
        if (b->count > 0 && b->dport == dport &&
            strcmp(b->src_ip, src_ip) == 0 && strcmp(b->dst_ip, dst_ip) == 0) {
            slot = idx;
            break;
        }
        if (b->count == 0 && empty < 0) empty = idx;
        if (b->count > 0 && g_beacons[oldest].count > 0 &&
            b->last_seen < g_beacons[oldest].last_seen) {
            oldest = idx;
        }
    }
    if (slot < 0) slot = (empty >= 0) ? empty : oldest;
    BehBeacon *b = &g_beacons[slot];
    if (b->count == 0 || b->dport != dport ||
        strcmp(b->src_ip, src_ip) != 0 || strcmp(b->dst_ip, dst_ip) != 0) {
        memset(b, 0, sizeof(*b));
        snprintf(b->src_ip, sizeof(b->src_ip), "%.45s", src_ip);
        snprintf(b->dst_ip, sizeof(b->dst_ip), "%.45s", dst_ip);
        b->dport = dport;
    }
    if (sni_or_domain && !sni_or_domain[0]) b->unnamed_tls = 1;
    if (sni_or_domain && sni_or_domain[0] && !b->domain[0])
        snprintf(b->domain, sizeof(b->domain), "%.63s", sni_or_domain);

    if (b->domain[0] && beh_beacon_is_whitelisted_locked(dst_ip, dport, b->domain)) {
        memset(b, 0, sizeof(*b));
        beh_unlock();
        return 0;
    }

    if (b->count > 0) {
        double last = b->times[b->count - 1];
        if (ts <= last) { beh_unlock(); return 0; }
        if (ts - last < 1.0) {
            b->times[b->count - 1] = ts;
            if (payload_bytes > 0 && b->sizes[b->count - 1] == 0)
                b->sizes[b->count - 1] = payload_bytes;
            b->last_seen = ts;
            beh_unlock();
            return 0;
        }
    }

    if (b->total++ == 0) b->first_seen = ts;
    if (b->count < BEH_BEACON_SAMPLES) {
        b->times[b->count] = ts;
        b->sizes[b->count] = payload_bytes;
        b->count++;
    } else {
        memmove(&b->times[0], &b->times[1], sizeof(double) * (BEH_BEACON_SAMPLES - 1));
        memmove(&b->sizes[0], &b->sizes[1], sizeof(uint32_t) * (BEH_BEACON_SAMPLES - 1));
        b->times[BEH_BEACON_SAMPLES - 1] = ts;
        b->sizes[BEH_BEACON_SAMPLES - 1] = payload_bytes;
    }
    b->last_seen = ts;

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
        int in_band55 = 0;
        for (int i = 0; i < m; i++) {
            double d = dts[i] - mean;
            var += d * d;
            if (dts[i] >= med * 0.45 && dts[i] <= med * 1.55) in_band55++;
        }
        double cv = (mean > 0.0) ? (sqrt(var / (double)m) / mean) : 9.9;
        double iqr_ratio = (med > 0.0) ? ((q3 - q1) / med) : 9.9;
        double jitter_pct = (med > 0.0) ? (100.0 * (sorted[m - 1] - sorted[0]) / (2.0 * med)) : 999.0;

        double fft_score = (med >= 2.0 && med <= 3600.0)
                               ? beh_beacon_fft_coherence(b->times, n, med) : 0.0;

        int size_n = 0;
        double size_sum = 0.0;
        for (int i = 0; i < n; i++) {
            if (b->sizes[i] > 0) {
                size_sum += (double)b->sizes[i];
                size_n++;
            }
        }
        double size_cv = -1.0;
        if (size_n >= 4 && size_sum > 0.0) {
            double smean = size_sum / (double)size_n;
            double svar = 0.0;
            for (int i = 0; i < n; i++) {
                if (b->sizes[i] > 0) {
                    double sd = (double)b->sizes[i] - smean;
                    svar += sd * sd;
                }
            }
            size_cv = sqrt(svar / (double)size_n) / smean;
        }

        int score = 0;
        if (med >= 2.0 && med <= 3600.0) {
            if (cv <= 0.15)      score += 35;
            else if (cv <= 0.25) score += 28;
            else if (cv <= 0.34) score += 22;
            else if (cv <= 0.42) score += 14;

            if (iqr_ratio <= 0.25)      score += 25;
            else if (iqr_ratio <= 0.45) score += 20;
            else if (iqr_ratio <= 0.65) score += 16;
            else if (iqr_ratio <= 0.80) score += 10;

            if (in_band55 * 100 >= m * 85)      score += 15;
            else if (in_band55 * 100 >= m * 70) score += 8;

            if (fft_score >= 0.80)      score += 25;
            else if (fft_score >= 0.65) score += 18;
            else if (fft_score >= 0.52) score += 15;
            else if (fft_score >= 0.42) score += 8;

            if (size_cv >= 0.0) {
                if (size_cv <= 0.15)      score += 20;
                else if (size_cv <= 0.30) score += 12;
                else if (size_cv >= 0.85) score -= 12;
            }
            if (score < 0) score = 0;
            if (score > 100) score = 100;
        }

        b->median_sec = med;
        b->jitter_pct = jitter_pct;
        b->fft_score  = fft_score;
        b->size_cv    = size_cv;
        b->cv         = cv;
        b->score      = score;

        int min_score = (size_cv >= 0.0 && size_cv <= 0.25) ? 64 : 68;
        if (med >= 2.0 && med <= 3600.0 &&
            cv <= 0.42 && iqr_ratio <= 0.80 &&
            (in_band55 * 100 >= m * 70) &&
            score >= min_score &&
            (b->last_alert <= 0.0 || ts - b->last_alert >= 120.0)) {
            b->last_alert = ts;
            b->alerted = 1;
            hit = 1;
            g_anomalies++;
            if (desc && desclen) {
                if (size_cv >= 0.0) {
                    snprintf(desc, desclen,
                             "Jitter-tolerant C2 beacon (score=%d): %d samples, med=%.1fs, jitter=%.0f%%, FFT=%.2f, sizeCV=%.2f%s%s",
                             score, n, med, jitter_pct, fft_score, size_cv,
                             b->domain[0] ? " · " : "", b->domain[0] ? b->domain : "");
                } else {
                    snprintf(desc, desclen,
                             "Jitter-tolerant C2 beacon (score=%d): %d samples, med=%.1fs, jitter=%.0f%%, FFT=%.2f, CV=%.2f%s%s",
                             score, n, med, jitter_pct, fft_score, cv,
                             b->domain[0] ? " · " : "", b->domain[0] ? b->domain : "");
                }
            }
        }
    }

    beh_unlock();
    return hit;
}

static BehBeacon *beh_beacon_find_locked(const char *src_ip, const char *dst_ip, uint16_t dport) {
    if (!g_beacons || !src_ip || !dst_ip) return NULL;
    uint32_t base = beh_beacon_hash_str(src_ip, dst_ip, dport);
    for (int p = 0; p < BEH_BEACON_PROBE; p++) {
        BehBeacon *b = &g_beacons[(base + (uint32_t)p) & BEH_BEACON_MASK];
        if (b->count > 0 && b->dport == dport &&
            strcmp(b->src_ip, src_ip) == 0 && strcmp(b->dst_ip, dst_ip) == 0)
            return b;
    }
    return NULL;
}

void behavior_beacon_set_level(const char *src_ip, const char *dst_ip, uint16_t dport,
                               int level) {
    beh_lock();
    BehBeacon *b = beh_beacon_find_locked(src_ip, dst_ip, dport);
    if (b) b->level = level;
    beh_unlock();
}

void behavior_beacon_clear_alerted(const char *src_ip, const char *dst_ip, uint16_t dport) {
    beh_lock();
    BehBeacon *b = beh_beacon_find_locked(src_ip, dst_ip, dport);
    if (b && b->alerted) {
        b->alerted = 0;
        b->level = 0;
        if (g_anomalies > 0) g_anomalies--;
    }
    beh_unlock();
}

int behavior_beacon_evidence(const char *src_ip, const char *dst_ip, uint16_t dport,
                             BehBeaconEvidence *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    beh_lock();
    BehBeacon *b = beh_beacon_find_locked(src_ip, dst_ip, dport);
    if (!b) { beh_unlock(); return 0; }
    out->total       = b->total;
    out->first_seen  = b->first_seen;
    out->last_seen   = b->last_seen;
    out->median_sec  = b->median_sec;
    out->jitter_pct  = b->jitter_pct;
    out->cv          = b->cv;
    out->unnamed_tls = b->unnamed_tls && !b->domain[0];
    snprintf(out->domain, sizeof(out->domain), "%.63s", b->domain);

    /* One pass, one bit per device: a hash collision can undercount a large
     * network slightly, but the table lock is never held for a nested scan. */
    uint8_t all[1024] = {0}, same[1024] = {0};
    for (int i = 0; i < BEH_BEACON_SLOTS; i++) {
        const BehBeacon *o = &g_beacons[i];
        if (o->count == 0) continue;
        uint32_t h = beh_beacon_hash_str(o->src_ip, "", 0) & 8191u;
        uint8_t bit = (uint8_t)(1u << (h & 7u));
        if (!(all[h >> 3] & bit)) { all[h >> 3] |= bit; out->devices++; }
        if ((same[h >> 3] & bit) ||
            (strcmp(o->dst_ip, b->dst_ip) != 0 &&
             (!b->domain[0] || strcasecmp(o->domain, b->domain) != 0)))
            continue;
        same[h >> 3] |= bit;
        out->peers++;
    }
    beh_unlock();
    return 1;
}

int behavior_observe_beacon_ex(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                               double ts, uint32_t payload_bytes,
                               const char *sni_or_domain,
                               char *desc, size_t desclen) {
    if (!src_ip || !dst_ip || ts <= 0.0) return 0;
    char sip_s[46], dip_s[46];
    struct in_addr sa, da;
    sa.s_addr = htonl(src_ip);
    da.s_addr = htonl(dst_ip);
    if (!inet_ntop(AF_INET, &sa, sip_s, sizeof(sip_s))) return 0;
    if (!inet_ntop(AF_INET, &da, dip_s, sizeof(dip_s))) return 0;
    return behavior_observe_beacon_str(sip_s, dip_s, dport, ts, payload_bytes,
                                       sni_or_domain, desc, desclen);
}

/* ==================================================================
 *  STATS & SNAPSHOTS (WEB API / UI)
 * ================================================================== */

void behavior_get_stats(BehaviorStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    beh_lock();
    out->ready = g_beh_inited;
    out->learning_sec = g_learning_sec;
    out->anomalies_raised = g_anomalies;
    out->whitelist_count = g_beacon_wl_n;
    out->batch_flushes = g_batch_flushes;
    if (g_hosts) {
        for (int i = 0; i < g_host_ix.used; i++) {
            if (!g_hosts[i].used) continue;
            out->profiled_hosts++;
            out->learned_edges += g_hosts[i].edge_n;
        }
    }
    if (g_beacons) {
        for (int i = 0; i < BEH_BEACON_SLOTS; i++) {
            if (g_beacons[i].count >= 4) {
                out->tracked_beacons++;
                if (g_beacons[i].alerted) out->alerted_beacons++;
            }
        }
    }
    beh_unlock();
}

static int cmp_profile_desc(const void *a, const void *b) {
    const BehProfileSummary *pa = (const BehProfileSummary *)a;
    const BehProfileSummary *pb = (const BehProfileSummary *)b;
    if (pb->samples != pa->samples) return pb->samples - pa->samples;
    return strcmp(pa->host_ip, pb->host_ip);
}

int behavior_get_profiles(BehProfileSummary *dst, int max) {
    if (!dst || max <= 0) return 0;
    BehProfileSummary *out = malloc(sizeof(*out) * BEH_MAX_HOSTS);
    if (!out) return 0;
    beh_lock();
    int n = 0;
    time_t now = time(NULL);
    if (g_hosts) {
        for (int i = 0; i < g_host_ix.used; i++) {
            BehHost *h = &g_hosts[i];
            if (!h->used) continue;
            BehProfileSummary *s = &out[n++];
            memset(s, 0, sizeof(*s));
            snprintf(s->host_ip, sizeof(s->host_ip), "%.45s", h->host_ip);
            s->first_seen        = h->first_seen;
            s->samples           = h->samples;
            s->baseline_ready    = (h->samples >= g_min_samples &&
                                    (g_learning_sec == 0 || (now - h->first_seen) >= g_learning_sec)) ? 1 : 0;
            s->edge_count        = h->edge_n;
            s->fp_count          = h->fp_n;
            s->proc_count        = h->proc_n;
            s->country_count     = h->country_n;
            s->asn_count         = h->asn_n;
            s->upload_count      = h->up_count;
            s->upload_mean       = h->up_mean;
            s->active_hours_mask = h->active_hours_mask;
            s->dow_mask          = h->dow_mask;

            size_t off = 0;
            for (int c = 0; c < h->country_n && off + 4 < sizeof(s->countries); c++) {
                off += (size_t)snprintf(s->countries + off, sizeof(s->countries) - off,
                                        "%s%s", c > 0 ? ", " : "", h->countries[c]);
            }
            off = 0;
            for (int p = 0; p < h->proc_n && off + 4 < sizeof(s->procs); p++) {
                off += (size_t)snprintf(s->procs + off, sizeof(s->procs) - off,
                                        "%s%s", p > 0 ? ", " : "", h->procs[p]);
            }
        }
    }
    beh_unlock();
    if (n > 1) qsort(out, (size_t)n, sizeof(BehProfileSummary), cmp_profile_desc);
    if (n > max) n = max;
    memcpy(dst, out, sizeof(*out) * (size_t)n);
    free(out);
    return n;
}

static int cmp_beacon_desc(const void *a, const void *b) {
    const BehBeaconSummary *ba = (const BehBeaconSummary *)a;
    const BehBeaconSummary *bb = (const BehBeaconSummary *)b;
    if (bb->alerted != ba->alerted) return bb->alerted - ba->alerted;
    if (bb->score != ba->score)     return bb->score - ba->score;
    return (bb->samples - ba->samples);
}

int behavior_get_beacons(BehBeaconSummary *out, int max) {
    if (!out || max <= 0) return 0;
    beh_lock();
    int n = 0;
    if (g_beacons) {
        for (int i = 0; i < BEH_BEACON_SLOTS; i++) {
            BehBeacon *b = &g_beacons[i];
            if (b->count < 4) continue;
            BehBeaconSummary cand;
            memset(&cand, 0, sizeof(cand));
            snprintf(cand.src_ip, sizeof(cand.src_ip), "%.45s", b->src_ip);
            snprintf(cand.dst_ip, sizeof(cand.dst_ip), "%.45s", b->dst_ip);
            cand.dst_port   = b->dport;
            snprintf(cand.domain, sizeof(cand.domain), "%.63s", b->domain);
            cand.samples    = b->count;
            cand.median_sec = b->median_sec;
            cand.jitter_pct = b->jitter_pct;
            cand.fft_score  = b->fft_score;
            cand.size_cv    = b->size_cv;
            cand.score      = b->score;
            cand.alerted    = (int)b->alerted;
            cand.level      = b->level;
            cand.last_seen  = b->last_seen;

            if (n < max) {
                out[n++] = cand;
            } else {
                int worst = 0;
                for (int j = 1; j < n; j++) {
                    if (cmp_beacon_desc(&out[j], &out[worst]) > 0) worst = j;
                }
                if (cmp_beacon_desc(&cand, &out[worst]) < 0) out[worst] = cand;
            }
        }
    }
    beh_unlock();
    if (n > 1) qsort(out, (size_t)n, sizeof(BehBeaconSummary), cmp_beacon_desc);
    return n;
}
