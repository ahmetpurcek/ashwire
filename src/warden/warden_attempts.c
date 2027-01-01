/*
 * warden_attempts.c — see warden_attempts.h. Only called by the packet path of WARDEN, one packet
 * at a time.
 */
#include "warden_attempts.h"
#include "slot_index.h"

#define CAP 65536

enum { FREE = 0, SENT, ANSWERED };

typedef struct { Attempt a; uint8_t state; } Slot;

/* A ring in the order of the SYNs, so that the oldest one is always the next to be overdue. */
typedef struct {
    Slot     s[CAP];
    int32_t  next[CAP], bucket[CAP];      /* chains by address and port */
    uint32_t head, tail;                  /* tail = oldest; head - tail = number of entries */
} Table;

static Table *g_t, *g_shadow;

static uint32_t hash4(uint32_t a, uint32_t b, uint16_t pa, uint16_t pb) {
    return slotidx_mix(slotidx_mix(slotidx_mix(a) ^ b) ^ ((uint32_t)pa << 16 | pb)) & (CAP - 1);
}

static Table *table(void) {
    if (!g_t && (g_t = calloc(1, sizeof(*g_t))))
        memset(g_t->bucket, 0xff, sizeof(g_t->bucket));
    return g_t;
}

static int find(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp) {
    for (int i = g_t->bucket[hash4(src, dst, sp, dp)]; i >= 0; i = g_t->next[i]) {
        const Attempt *a = &g_t->s[i].a;
        if (a->src == src && a->dst == dst && a->sport == sp && a->dport == dp) return i;
    }
    return -1;
}

static void unchain(int i) {
    const Attempt *a = &g_t->s[i].a;
    int32_t *p = &g_t->bucket[hash4(a->src, a->dst, a->sport, a->dport)];
    while (*p >= 0 && *p != i) p = &g_t->next[*p];
    if (*p == i) *p = g_t->next[i];
}

/* The attempt is over. The place in the ring stays until its turn comes. */
static void end(int i, int how, attempt_fn fn) {
    Attempt a = g_t->s[i].a;
    unchain(i);
    g_t->s[i].state = FREE;
    if (how) fn(&a, how);
}

static void drop_oldest(attempt_fn fn) {
    int i = (int)(g_t->tail & (CAP - 1));
    if (g_t->s[i].state != FREE)
        end(i, g_t->s[i].state == SENT ? ATTEMPT_FAILED | ATTEMPT_UNFINISHED : ATTEMPT_UNFINISHED, fn);
    g_t->tail++;
}

void attempts_tick(double ts, attempt_fn fn) {
    if (!g_t) return;
    while (g_t->tail != g_t->head) {
        const Slot *s = &g_t->s[g_t->tail & (CAP - 1)];
        if (s->state != FREE && ts < s->a.ts - 1.0) {      /* the clock jumped back: nothing is known */
            end((int)(g_t->tail++ & (CAP - 1)), 0, fn);
            continue;
        }
        if (s->state != FREE && ts - s->a.ts < ATTEMPT_ANSWER_SEC) return;
        drop_oldest(fn);
    }
}

void attempts_feed(const Attempt *p, uint8_t flags, double ts, attempt_fn fn) {
    enum { FIN = 1, SYN = 2, RST = 4, ACK = 16 };
    if (!table()) return;
    attempts_tick(ts, fn);
    if ((flags & (SYN | ACK)) == SYN && !(flags & (FIN | RST))) {
        if (find(p->src, p->dst, p->sport, p->dport) >= 0) return;      /* sent once more */
        /* Full within three seconds: a flood. What is pushed out will not be finished either, but
         * nobody can say that it failed. */
        if (g_t->head - g_t->tail >= CAP) {
            int i = (int)(g_t->tail & (CAP - 1));
            if (g_t->s[i].state != FREE) end(i, ATTEMPT_UNFINISHED, fn);
            g_t->tail++;
        }
        int i = (int)(g_t->head++ & (CAP - 1));
        uint32_t h = hash4(p->src, p->dst, p->sport, p->dport);
        g_t->s[i].a = *p;
        g_t->s[i].a.ts = ts;
        g_t->s[i].state = SENT;
        g_t->next[i] = g_t->bucket[h];
        g_t->bucket[h] = i;
        return;
    }
    if (flags & (SYN | RST)) {                                          /* the answer */
        int i = find(p->dst, p->src, p->dport, p->sport);
        if (i >= 0) {
            if (flags & RST) end(i, ATTEMPT_FAILED, fn);
            else g_t->s[i].state = ANSWERED;
            return;
        }
    }
    int i = find(p->src, p->dst, p->sport, p->dport);
    if (i < 0) return;
    /* The client again. With a reset it only wanted to know whether somebody is there. Otherwise
     * the connection stands, also if this sensor sees one direction only. */
    end(i, (flags & RST) ? ATTEMPT_FAILED : 0, fn);
}

void attempts_reset(void) {
    free(g_t);
    g_t = NULL;
}

void attempts_sandbox_exchange(void) {
    Table *t = g_t;
    g_t = g_shadow;
    g_shadow = t;
}

void attempts_sandbox_free(void) {
    free(g_shadow);
    g_shadow = NULL;
}
