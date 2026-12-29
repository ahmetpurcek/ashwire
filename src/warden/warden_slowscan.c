#include "warden_slowscan.h"
#include "warden_gate.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS       65536   /* power of 2 */
#define PROBE       16
#define EVAL_SLOTS  4096    /* power of 2 */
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
} Attempt;

typedef struct { double ts; uint32_t src; } Judged;

typedef struct {
    Attempt a[SLOTS];
    Judged  judged[EVAL_SLOTS];
} Table;

static Table          *g_table;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static uint32_t mix(uint32_t h) {
    h ^= h >> 16; h *= 0x85ebca6bu;
    h ^= h >> 13; h *= 0xc2b2ae35u;
    return h ^ (h >> 16);
}

/* The entry, or with `create` the slot to use for it. */
static Attempt *find(uint32_t src, uint32_t dst, uint16_t port, double now, int create) {
    uint32_t base = mix(src ^ mix(dst ^ mix(port)));
    Attempt *spare = NULL;
    for (uint32_t p = 0; p < PROBE; p++) {
        Attempt *a = &g_table->a[(base + p) & (SLOTS - 1)];
        if (a->state != FREE && now - a->ts > SLOWSCAN_WINDOW_SEC) a->state = FREE;
        if (a->state != FREE && a->src == src && a->dst == dst && a->port == port) return a;
        if (!spare || (spare->state != FREE && (a->state == FREE || a->ts < spare->ts))) spare = a;
    }
    return create ? spare : NULL;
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

static SlowScanKind judge(const Attempt *cur, double now, SlowScanFinding *out) {
    uint8_t per[2][BUCKETS] = {{0}};
    int capped[2] = {0, 0};
    SlowScanFinding f[2];
    memset(f, 0, sizeof(f));
    for (int i = 0; i < SLOTS; i++) {
        const Attempt *a = &g_table->a[i];
        if (a->state == FREE || a->src != cur->src) continue;
        double age = now - a->ts;
        if (age < 0 || age > SLOWSCAN_WINDOW_SEC) continue;
        if (a->state == PENDING && age < ANSWER_SEC) continue;
        for (int k = 0; k < 2; k++) {
            if (k == 0 ? a->dst != cur->dst : a->port != cur->port) continue;
            if (a->state == ANSWERED) { f[k].answered++; continue; }
            f[k].failed++;
            if (f[k].failed == 1 || a->ts < f[k].first) f[k].first = a->ts;
            if (a->ts > f[k].last) f[k].last = a->ts;
            uint8_t *b = &per[k][(int)(age / BUCKET_SEC)];
            if (*b < BUCKET_CAP) { (*b)++; capped[k]++; }
            size_t n = strlen(f[k].sample);
            if (f[k].failed > 5) continue;
            if (k == 0)
                snprintf(f[k].sample + n, sizeof(f[k].sample) - n, "%s%u", n ? "," : "", a->port);
            else
                snprintf(f[k].sample + n, sizeof(f[k].sample) - n, "%s.%u", n ? "," : "", a->dst & 255u);
        }
    }
    static const int need[2] = {SLOWSCAN_PORTS, SLOWSCAN_HOSTS};
    for (int k = 0; k < 2; k++) {
        if (capped[k] < need[k] || f[k].failed - f[k].answered < SLOWSCAN_MARGIN) continue;
        *out = f[k];
        return k == 0 ? SLOWSCAN_ONE_HOST : SLOWSCAN_ONE_PORT;
    }
    return SLOWSCAN_NONE;
}

static SlowScanKind judge_due(const Attempt *a, double ts, uint32_t *who, uint32_t *target,
                              uint16_t *port, SlowScanFinding *out) {
    double *last = judged_at(a->src);
    if (ts - *last < EVAL_GAP && ts >= *last) return SLOWSCAN_NONE;
    *last = ts;
    *who = a->src;
    *target = a->dst;
    *port = a->port;
    return judge(a, ts, out);
}

SlowScanKind slowscan_feed(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                           uint8_t flags, double ts,
                           uint32_t *who, uint32_t *target, uint16_t *port,
                           SlowScanFinding *out) {
    const int syn = flags & 0x02, rst = flags & 0x04, ack = flags & 0x10;
    SlowScanKind kind = SLOWSCAN_NONE;
    Attempt *a = NULL;
    pthread_mutex_lock(&g_mu);
    if (!g_table) g_table = (Table *)calloc(1, sizeof(Table));
    if (!g_table) { pthread_mutex_unlock(&g_mu); return SLOWSCAN_NONE; }

    if (syn && !ack) {
        a = find(src, dst, dport, ts, 1);
        if (a->state == FREE || a->src != src || a->dst != dst || a->port != dport)
            *a = (Attempt){.ts = ts, .src = src, .dst = dst, .port = dport, .state = PENDING};
    } else if (syn || rst) {                         /* the target's reply */
        a = find(dst, src, sport, ts, 0);
        if (a && syn) a->state = ANSWERED;
        else if (a && a->state == PENDING) a->state = REFUSED;
    } else if (ack) {
        /* The client went on talking, so it was answered. Covers sensors that
         * only see one direction. */
        Attempt *c = find(src, dst, dport, ts, 0);
        if (c) c->state = ANSWERED;
    }

    if (a && a->state != ANSWERED) kind = judge_due(a, ts, who, target, port, out);
    pthread_mutex_unlock(&g_mu);
    return kind;
}

SlowScanKind slowscan_feed_flow(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                                uint8_t flags, double ts,
                                uint32_t *who, uint32_t *target, uint16_t *port,
                                SlowScanFinding *out) {
    const int syn = flags & 0x02, rst = flags & 0x04, ack = flags & 0x10;
    SlowScanKind kind = SLOWSCAN_NONE;
    pthread_mutex_lock(&g_mu);
    if (!g_table) g_table = (Table *)calloc(1, sizeof(Table));
    if (!g_table) { pthread_mutex_unlock(&g_mu); return SLOWSCAN_NONE; }

    Attempt *a = find(src, dst, dport, ts, 0);
    Attempt *r = find(dst, src, sport, ts, 0);
    if (syn && !ack && !rst) {
        if (!a) {
            a = find(src, dst, dport, ts, 1);
            *a = (Attempt){.ts = ts, .src = src, .dst = dst, .port = dport, .state = REFUSED};
        } else if (a->state == PENDING) {
            a->state = REFUSED;
        }
        if (a->state != ANSWERED) kind = judge_due(a, ts, who, target, port, out);
    } else if (syn || ack) {
        /* Both ends of a working connection look the same here, and a refusal
         * (RST+ACK without SYN) says nothing the client's own flow does not. */
        if (a) a->state = ANSWERED;
        if (r && syn) r->state = ANSWERED;
        if (!a && !r && syn && sport > dport) {
            a = find(src, dst, dport, ts, 1);
            *a = (Attempt){.ts = ts, .src = src, .dst = dst, .port = dport, .state = ANSWERED};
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
