#include "warden_slowscan.h"
#include "warden_gate.h"
#include "device_addr.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS       65536   /* power of 2 */
#define PROBE       16
#define EVAL_SLOTS  4096    /* power of 2 */
#define SRC_BUCKETS 4096    /* power of 2 */
#define EVAL_GAP    5.0     /* a device is judged at most this often (s) */
#define ANSWER_SEC  5.0     /* no reply for this long = unanswered */
#define BUCKET_SEC  300
#define BUCKET_CAP  8       /* a burst belongs to the rate based rules, not here */
#define BUCKETS     (SLOWSCAN_WINDOW_SEC / BUCKET_SEC + 1)

enum { FREE = 0, PENDING, REFUSED, ANSWERED };

typedef struct {
    double   ts;
    uint32_t src, dst;
    uint16_t port;
    uint8_t  state;
    int32_t  src_next;
} Attempt;

typedef struct { double ts; uint32_t src; } Judged;

typedef struct {
    Attempt a[SLOTS];
    int32_t src_head[SRC_BUCKETS];
    int     src_init;
    Judged  judged[EVAL_SLOTS];
} Table;

static Table          *g_table;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int             g_ss_window_sec = SLOWSCAN_WINDOW_SEC;
static int             g_ss_port_thr   = SLOWSCAN_PORTS;

void slowscan_set_params(int window_sec, int port_thr) {
    pthread_mutex_lock(&g_mu);
    if (window_sec >= 30 && window_sec <= SLOWSCAN_WINDOW_SEC) g_ss_window_sec = window_sec;
    if (port_thr >= 3 && port_thr <= 500) g_ss_port_thr = port_thr;
    pthread_mutex_unlock(&g_mu);
}

static uint32_t mix(uint32_t h) {
    h ^= h >> 16; h *= 0x85ebca6bu;
    h ^= h >> 13; h *= 0xc2b2ae35u;
    return h ^ (h >> 16);
}

static Table *ensure_table(void) {
    if (!g_table) g_table = (Table *)calloc(1, sizeof(Table));
    if (g_table && !g_table->src_init) {
        memset(g_table->src_head, 0xFF, sizeof(g_table->src_head));
        for (int i = 0; i < SLOTS; i++) g_table->a[i].src_next = -1;
        g_table->src_init = 1;
    }
    return g_table;
}

static void src_unlink(int idx) {
    Attempt *a = &g_table->a[idx];
    if (a->state == FREE) return;
    uint32_t b = mix(a->src) & (SRC_BUCKETS - 1);
    int32_t *p = &g_table->src_head[b];
    while (*p >= 0 && *p != idx) p = &g_table->a[*p].src_next;
    if (*p == idx) *p = a->src_next;
    a->src_next = -1;
}

static void src_link(int idx) {
    Attempt *a = &g_table->a[idx];
    uint32_t b = mix(a->src) & (SRC_BUCKETS - 1);
    a->src_next = g_table->src_head[b];
    g_table->src_head[b] = idx;
}

/* The entry, or with `create` the slot to use for it. */
static Attempt *find_slot(uint32_t src, uint32_t dst, uint16_t port, double now, int create, int *idx_out) {
    uint32_t base = mix(src ^ mix(dst ^ mix(port)));
    int spare_idx = -1;
    for (uint32_t p = 0; p < PROBE; p++) {
        int idx = (int)((base + p) & (SLOTS - 1));
        Attempt *a = &g_table->a[idx];
        if (a->state != FREE && now - a->ts > g_ss_window_sec) {
            src_unlink(idx);
            a->state = FREE;
        }
        if (a->state != FREE && a->src == src && a->dst == dst && a->port == port) {
            if (idx_out) *idx_out = idx;
            return a;
        }
        if (spare_idx < 0 ||
            (g_table->a[spare_idx].state != FREE &&
             (a->state == FREE || a->ts < g_table->a[spare_idx].ts))) {
            spare_idx = idx;
        }
    }
    if (!create || spare_idx < 0) return NULL;
    if (idx_out) *idx_out = spare_idx;
    return &g_table->a[spare_idx];
}

static void set_attempt(int idx, uint32_t src, uint32_t dst, uint16_t port, double ts, uint8_t state) {
    if (g_table->a[idx].state != FREE) src_unlink(idx);
    g_table->a[idx] = (Attempt){
        .ts = ts, .src = src, .dst = dst, .port = port, .state = state, .src_next = -1
    };
    src_link(idx);
}

/* When this device was last judged. Devices must not share an entry: one that
 * is always busy would keep the others from ever being judged. */
static double *judged_at(uint32_t src) {
    uint32_t base = mix(src);
    Judged *j = NULL;
    for (uint32_t p = 0; p < PROBE; p++) {
        Judged *c = &g_table->judged[(base + p) & (EVAL_SLOTS - 1)];
        if (c->src == src) return &c->ts;
        if (!j || c->ts < j->ts) j = c;
    }
    *j = (Judged){.src = src};
    return &j->ts;
}

static void format_sample_host(uint32_t dst, char *buf, size_t sz, int first) {
    size_t n = strlen(buf);
    if (n + 4 >= sz) return;
    if (devaddr_is_id(dst)) {
        char ip6[46] = "";
        if (devaddr_text(dst, ip6, sizeof(ip6))) {
            const char *last = strrchr(ip6, ':');
            snprintf(buf + n, sz - n, "%s:%s", first ? "" : ",", last ? last + 1 : ip6);
            return;
        }
    }
    snprintf(buf + n, sz - n, "%s.%u", first ? "" : ",", dst & 255u);
}

static SlowScanKind judge(const Attempt *cur, double now, SlowScanFinding *out) {
    uint8_t per[2][BUCKETS] = {{0}};
    int capped[2] = {0, 0};
    SlowScanFinding f[2];
    memset(f, 0, sizeof(f));
    uint32_t b = mix(cur->src) & (SRC_BUCKETS - 1);
    for (int idx = g_table->src_head[b]; idx >= 0; idx = g_table->a[idx].src_next) {
        const Attempt *a = &g_table->a[idx];
        if (a->state == FREE || a->src != cur->src) continue;
        double age = now - a->ts;
        if (age < 0 || age > g_ss_window_sec) continue;
        if (a->state == PENDING && age < ANSWER_SEC) continue;
        int bidx = (int)(age / BUCKET_SEC);
        if (bidx < 0) bidx = 0;
        if (bidx >= BUCKETS) bidx = BUCKETS - 1;
        for (int k = 0; k < 2; k++) {
            if (k == 0 ? a->dst != cur->dst : a->port != cur->port) continue;
            if (a->state == ANSWERED) { f[k].answered++; continue; }
            f[k].failed++;
            if (f[k].failed == 1 || a->ts < f[k].first) f[k].first = a->ts;
            if (a->ts > f[k].last) f[k].last = a->ts;
            uint8_t *bp = &per[k][bidx];
            if (*bp < BUCKET_CAP) { (*bp)++; capped[k]++; }
            size_t n = strlen(f[k].sample);
            if (f[k].failed > 5) continue;
            if (k == 0)
                snprintf(f[k].sample + n, sizeof(f[k].sample) - n, "%s%u", n ? "," : "", a->port);
            else
                format_sample_host(a->dst, f[k].sample, sizeof(f[k].sample), n == 0);
        }
    }
    const int need[2] = {g_ss_port_thr, SLOWSCAN_HOSTS};
    for (int k = 0; k < 2; k++) {
        if (capped[k] < need[k] || f[k].failed - f[k].answered < SLOWSCAN_MARGIN) continue;
        *out = f[k];
        return k == 0 ? SLOWSCAN_ONE_HOST : SLOWSCAN_ONE_PORT;
    }
    return SLOWSCAN_NONE;
}

static SlowScanKind judge_due(const Attempt *a, double ts, int force_eval,
                              uint32_t *who, uint32_t *target,
                              uint16_t *port, SlowScanFinding *out) {
    double *last = judged_at(a->src);
    if (!force_eval && ts - *last < EVAL_GAP && ts >= *last) return SLOWSCAN_NONE;
    SlowScanKind res = judge(a, ts, out);
    /* Only consume the cooldown when we actually judged mature attempts (never let
     * a brand-new PENDING SYN block the RST arriving 2ms later from hitting threshold). */
    if (res != SLOWSCAN_NONE || a->state != PENDING)
        *last = ts;
    if (res != SLOWSCAN_NONE) {
        *who = a->src;
        *target = a->dst;
        *port = a->port;
    }
    return res;
}

SlowScanKind slowscan_feed(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                           uint8_t flags, double ts,
                           uint32_t *who, uint32_t *target, uint16_t *port,
                           SlowScanFinding *out) {
    const int syn = flags & 0x02, rst = flags & 0x04, ack = flags & 0x10;
    SlowScanKind kind = SLOWSCAN_NONE;
    Attempt *a = NULL;
    int became_refused = 0;
    pthread_mutex_lock(&g_mu);
    if (!ensure_table()) { pthread_mutex_unlock(&g_mu); return SLOWSCAN_NONE; }

    int idx = -1;
    if (syn && !ack) {
        a = find_slot(src, dst, dport, ts, 1, &idx);
        if (a && (a->state == FREE || a->src != src || a->dst != dst || a->port != dport))
            set_attempt(idx, src, dst, dport, ts, PENDING);
    } else if (syn || rst) {                         /* the target's reply */
        a = find_slot(dst, src, sport, ts, 0, &idx);
        if (a && syn) a->state = ANSWERED;
        else if (a && a->state == PENDING) { a->state = REFUSED; became_refused = 1; }
    } else if (ack) {
        /* The client went on talking, so it was answered. Covers sensors that
         * only see one direction. */
        Attempt *c = find_slot(src, dst, dport, ts, 0, &idx);
        if (c) c->state = ANSWERED;
    }

    if (a && a->state != ANSWERED)
        kind = judge_due(a, ts, became_refused, who, target, port, out);
    pthread_mutex_unlock(&g_mu);
    return kind;
}

SlowScanKind slowscan_feed_flow(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                                uint8_t flags, double ts,
                                uint32_t *who, uint32_t *target, uint16_t *port,
                                SlowScanFinding *out) {
    const int syn = flags & 0x02, rst = flags & 0x04, psh = flags & 0x08, ack = flags & 0x10;
    SlowScanKind kind = SLOWSCAN_NONE;
    pthread_mutex_lock(&g_mu);
    if (!ensure_table()) { pthread_mutex_unlock(&g_mu); return SLOWSCAN_NONE; }

    int aidx = -1, ridx = -1;
    Attempt *a = find_slot(src, dst, dport, ts, 0, &aidx);
    Attempt *r = find_slot(dst, src, sport, ts, 0, &ridx);
    /* Pure SYN (unanswered) OR SYN|RST (refused without data/PSH) in router flows = REFUSED */
    if ((syn && !ack && !rst) || (syn && rst && !psh)) {
        if (!a) {
            a = find_slot(src, dst, dport, ts, 1, &aidx);
            if (a) set_attempt(aidx, src, dst, dport, ts, REFUSED);
        } else if (a->state == PENDING) {
            a->state = REFUSED;
        }
        if (a && a->state != ANSWERED) kind = judge_due(a, ts, 1, who, target, port, out);
    } else if (syn || ack) {
        if (a) a->state = ANSWERED;
        if (r && syn) r->state = ANSWERED;
        if (!a && !r && syn && (sport >= 1024 || sport > dport)) {
            a = find_slot(src, dst, dport, ts, 1, &aidx);
            if (a) set_attempt(aidx, src, dst, dport, ts, ANSWERED);
        }
    }
    pthread_mutex_unlock(&g_mu);
    return kind;
}

void slowscan_reset(void) {
    pthread_mutex_lock(&g_mu);
    free(g_table);
    g_table = NULL;
    pthread_mutex_unlock(&g_mu);
}

/* The file analysis starts with no table; the first packet allocates one. */
static Table *g_shadow;

void slowscan_sandbox_exchange(void) {
    pthread_mutex_lock(&g_mu);
    Table *t = g_table;
    g_table = g_shadow;
    g_shadow = t;
    pthread_mutex_unlock(&g_mu);
}

void slowscan_sandbox_free(void) {
    free(g_shadow);
    g_shadow = NULL;
}
