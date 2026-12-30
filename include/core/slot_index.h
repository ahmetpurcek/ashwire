/*
 * slot_index.h — finds an entry of a fixed table by hash, and says which entry
 * to give up when the table is full: the one that was used the longest ago.
 *
 * The caller owns the table (an array of `cap` entries), compares the keys and
 * does the locking. The index only deals in slot numbers:
 *
 *   for (int i = slotidx_first(&ix, h); i >= 0; i = slotidx_next(&ix, i))
 *       if (same_key(&table[i], key)) { slotidx_touch(&ix, i); return &table[i]; }
 *   int i = slotidx_take(&ix, h);        // whatever table[i] held is forgotten
 *
 * Slots 0 .. used-1 have been handed out at least once. A zeroed SlotIndex is
 * valid and empty, but needs slotidx_init() before slotidx_take().
 */
#ifndef SLOT_INDEX_H
#define SLOT_INDEX_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int32_t *bucket, *chain, *older, *newer, *home;   /* one allocation */
    uint32_t mask;
    int      cap, used;
    int32_t  oldest, newest;
} SlotIndex;

static inline void slotidx_clear(SlotIndex *x) {
    if (x->bucket) memset(x->bucket, 0xff, ((size_t)x->mask + 1) * sizeof(int32_t));
    x->used = 0;
    x->oldest = x->newest = -1;
}

static inline int slotidx_init(SlotIndex *x, int cap) {
    if (x->bucket) return 0;
    uint32_t n = 16;
    while (n < (uint32_t)cap) n <<= 1;
    int32_t *m = malloc(((size_t)n + 4 * (size_t)cap) * sizeof(int32_t));
    if (!m) return -1;
    *x = (SlotIndex){.bucket = m, .chain = m + n, .older = m + n + cap, .newer = m + n + 2 * (size_t)cap,
                     .home = m + n + 3 * (size_t)cap, .mask = n - 1, .cap = cap};
    slotidx_clear(x);
    return 0;
}

static inline void slotidx_free(SlotIndex *x) {
    free(x->bucket);
    memset(x, 0, sizeof(*x));
}

static inline uint32_t slotidx_mix(uint32_t h) {
    h ^= h >> 16; h *= 0x85ebca6bu;
    h ^= h >> 13; h *= 0xc2b2ae35u;
    return h ^ (h >> 16);
}

static inline uint32_t slotidx_hash_bytes(uint32_t h, const void *p, size_t n) {
    const uint8_t *b = p;
    h ^= 2166136261u;
    while (n--) h = (h ^ *b++) * 16777619u;
    return h;
}

static inline uint32_t slotidx_hash_str(const char *s) { return slotidx_hash_bytes(0, s, strlen(s)); }

static inline int slotidx_first(const SlotIndex *x, uint32_t hash) {
    return x->bucket ? x->bucket[slotidx_mix(hash) & x->mask] : -1;
}
static inline int slotidx_next(const SlotIndex *x, int i) { return x->chain[i]; }

static inline void slotidx_unlist_(SlotIndex *x, int i) {
    int o = x->older[i], n = x->newer[i];
    if (o >= 0) x->newer[o] = n; else x->oldest = n;
    if (n >= 0) x->older[n] = o; else x->newest = o;
}

static inline void slotidx_newest_(SlotIndex *x, int i) {
    x->older[i] = x->newest;
    x->newer[i] = -1;
    if (x->newest >= 0) x->newer[x->newest] = i; else x->oldest = i;
    x->newest = i;
}

static inline void slotidx_unchain_(SlotIndex *x, int i) {
    if (x->home[i] < 0) return;
    int32_t *p = &x->bucket[x->home[i]];
    while (*p >= 0 && *p != i) p = &x->chain[*p];
    if (*p == i) *p = x->chain[i];
    x->home[i] = -1;
}

static inline void slotidx_touch(SlotIndex *x, int i) {
    if (x->newest == i) return;
    slotidx_unlist_(x, i);
    slotidx_newest_(x, i);
}

/* The slot slotidx_take() would hand out: `used` if it was never used before. */
static inline int slotidx_victim(const SlotIndex *x) { return x->used < x->cap ? x->used : x->oldest; }

static inline int slotidx_take(SlotIndex *x, uint32_t hash) {
    int i = slotidx_victim(x);
    if (i == x->used) x->used++;
    else {
        slotidx_unchain_(x, i);
        slotidx_unlist_(x, i);
    }
    int b = (int)(slotidx_mix(hash) & x->mask);
    x->home[i] = b;
    x->chain[i] = x->bucket[b];
    x->bucket[b] = i;
    slotidx_newest_(x, i);
    return i;
}

/* No longer found, and the first to be handed out again once all were used. */
static inline void slotidx_drop(SlotIndex *x, int i) {
    slotidx_unchain_(x, i);
    slotidx_unlist_(x, i);
    x->newer[i] = x->oldest;
    x->older[i] = -1;
    if (x->oldest >= 0) x->older[x->oldest] = i; else x->newest = i;
    x->oldest = i;
}

#endif
