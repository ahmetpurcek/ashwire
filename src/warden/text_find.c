/* text_find.c — see text_find.h */
#include "text_find.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LEN     255
#define FILTER_BITS 18                     /* 32 KB: stays in the first cache */
#define BUCKET_BITS 16

typedef struct { uint8_t *s; int len, tag; } Entry;
typedef struct { const uint8_t *s; int len, first, n, at; } Text;    /* first..n: its tags; at: where its four bytes are */

struct TextFind {
    Entry    *e;
    int       n, cap, built;
    Text     *text;
    int       texts;
    uint32_t  filter[1 << (FILTER_BITS - 5)], pair[65536 / 32];
    int      *bucket;                      /* start in `in_bucket`, for texts of four bytes and more */
    int      *in_bucket;
    int       by_first[257], *shorts;      /* the others, by their first byte */
};

static uint8_t low(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 32 : c; }
static uint32_t four(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint32_t mix(uint32_t v) { return v * 0x9E3779B1u; }

int text_find_count(const TextFind *f) { return f ? f->n : 0; }
int text_find_ready(const TextFind *f) { return f && f->built; }

int text_find_add(TextFind **pf, const uint8_t *text, int len, int tag) {
    if (!text || len <= 0) return -1;
    if (!*pf && !(*pf = calloc(1, sizeof(TextFind)))) return -1;
    TextFind *f = *pf;
    if (f->n >= WARDENSIG_MAX_PATTERNS) return -1;
    if (f->n == f->cap) {
        const int cap = f->cap ? f->cap * 2 : 256;
        Entry *e = realloc(f->e, (size_t)cap * sizeof(*e));
        if (!e) return -1;
        f->e = e;
        f->cap = cap;
    }
    if (len > MAX_LEN) len = MAX_LEN;
    uint8_t *s = malloc((size_t)len);
    if (!s) return -1;
    for (int i = 0; i < len; i++) s[i] = low(text[i]);
    f->e[f->n] = (Entry){s, len, tag};
    f->built = 0;
    return f->n++;
}

static void forget_index(TextFind *f) {
    free(f->text);
    free(f->bucket);
    free(f->in_bucket);
    free(f->shorts);
    f->text = NULL;
    f->bucket = f->in_bucket = f->shorts = NULL;
    f->texts = f->built = 0;
}

void text_find_free(TextFind **pf) {
    TextFind *f = *pf;
    if (!f) return;
    for (int i = 0; i < f->n; i++) free(f->e[i].s);
    free(f->e);
    forget_index(f);
    free(f);
    *pf = NULL;
}

static int by_text(const void *x, const void *y) {
    const Entry *a = x, *b = y;
    const int c = memcmp(a->s, b->s, (size_t)(a->len < b->len ? a->len : b->len));
    return c ? c : a->len != b->len ? a->len - b->len : (a->tag > b->tag) - (a->tag < b->tag);
}

int text_find_build(TextFind *f) {
    if (!f) return 0;
    forget_index(f);
    memset(f->filter, 0, sizeof(f->filter));
    memset(f->pair, 0, sizeof(f->pair));
    const size_t n = (size_t)f->n + 1, all = (size_t)1 << BUCKET_BITS;
    f->text = malloc(n * sizeof(*f->text));
    f->bucket = calloc(all + 1, sizeof(int));
    f->in_bucket = malloc(n * sizeof(int));
    f->shorts = malloc(n * sizeof(int));
    int *used = calloc(all, sizeof(int));          /* how many texts have these four bytes somewhere */
    if (!f->text || !f->bucket || !f->in_bucket || !f->shorts || !used) { free(used); forget_index(f); return -1; }

    if (f->n) qsort(f->e, (size_t)f->n, sizeof(*f->e), by_text);
    for (int i = 0; i < f->n; i++) {
        Text *t = f->texts ? &f->text[f->texts - 1] : NULL;
        if (t && t->len == f->e[i].len && !memcmp(t->s, f->e[i].s, (size_t)t->len)) { t->n++; continue; }
        f->text[f->texts++] = (Text){f->e[i].s, f->e[i].len, i, 1, 0};
        for (int k = 0; k + 4 <= f->e[i].len; k++) used[mix(four(f->e[i].s + k)) >> (32 - BUCKET_BITS)]++;
    }
    int firsts[256] = {0};
    for (int i = 0; i < f->texts; i++) {
        Text *t = &f->text[i];
        if (t->len < 4) {
            firsts[t->s[0]]++;
            for (int c = 0; c < 256; c++) {        /* a single byte: whatever follows */
                const unsigned v = (unsigned)(t->len > 1 ? t->s[1] : c) << 8 | t->s[0];
                f->pair[v >> 5] |= 1u << (v & 31);
            }
            continue;
        }
        int best = 0;
        for (int k = 0; k + 4 <= t->len; k++) {
            const int u = used[mix(four(t->s + k)) >> (32 - BUCKET_BITS)];
            if (!k || u < best) { best = u; t->at = k; }
        }
        const uint32_t h = mix(four(t->s + t->at));
        f->filter[h >> (32 - FILTER_BITS + 5)] |= 1u << (h >> (32 - FILTER_BITS) & 31);
        f->bucket[(h >> (32 - BUCKET_BITS)) + 1]++;
    }
    for (size_t i = 0; i < all; i++) f->bucket[i + 1] += f->bucket[i];
    memset(used, 0, all * sizeof(int));
    f->by_first[0] = 0;
    for (int c = 0; c < 256; c++) f->by_first[c + 1] = f->by_first[c] + firsts[c];
    memset(firsts, 0, sizeof(firsts));
    for (int i = 0; i < f->texts; i++) {
        const Text *t = &f->text[i];
        if (t->len < 4) { f->shorts[f->by_first[t->s[0]] + firsts[t->s[0]]++] = i; continue; }
        const uint32_t b = mix(four(t->s + t->at)) >> (32 - BUCKET_BITS);
        f->in_bucket[f->bucket[b] + used[b]++] = i;
    }
    free(used);
    f->built = 1;
    return 0;
}

/* ---- Search ---- */

/* What a thread needs for a search: the data in lower case, and which texts it has reported. */
typedef struct { uint32_t *seen, now; int seen_cap; uint8_t *low; int low_cap; } Desk;
static pthread_key_t  g_desk;
static pthread_once_t g_desk_once = PTHREAD_ONCE_INIT;
static int            g_desk_ok;

static void desk_free(void *p) {
    Desk *d = p;
    free(d->seen);
    free(d->low);
    free(d);
}
static void desk_key(void) { g_desk_ok = pthread_key_create(&g_desk, desk_free) == 0; }

static Desk *desk_get(int texts, int n) {
    pthread_once(&g_desk_once, desk_key);
    if (!g_desk_ok) return NULL;
    Desk *d = pthread_getspecific(g_desk);
    if (!d) {
        if (!(d = calloc(1, sizeof(*d)))) return NULL;
        if (pthread_setspecific(g_desk, d) != 0) { free(d); return NULL; }
    }
    if (d->seen_cap < texts) {
        free(d->seen);
        d->seen_cap = 0;
        if (!(d->seen = calloc((size_t)texts, sizeof(uint32_t)))) return NULL;
        d->seen_cap = texts;
        d->now = 0;
    }
    if (d->low_cap < n + 4) {
        free(d->low);
        d->low_cap = 0;
        const int cap = n + 4 < 20000 ? 20000 : n + 4;
        if (!(d->low = malloc((size_t)cap))) return NULL;
        d->low_cap = cap;
    }
    if (++d->now == 0) {
        memset(d->seen, 0, (size_t)d->seen_cap * sizeof(uint32_t));
        d->now = 1;
    }
    return d;
}

int text_find_run(const TextFind *f, const uint8_t *p, int n, WardensigMatch *out, int cnt, int max_out) {
    if (!f || !f->built || !f->texts || !p || n <= 0) return cnt;
    Desk *d = desk_get(f->texts, n);
    if (!d) return cnt;
    uint8_t *s = d->low;
    for (int i = 0; i < n; i++) s[i] = (uint8_t)(p[i] + ((uint8_t)(p[i] - 'A') < 26 ? 32 : 0));
    memset(s + n, 0, 4);
    const int before = cnt;

    for (int i = 0; i < n; i++) {
        const uint32_t v = four(s + i), h = mix(v);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        const uint32_t two = v & 0xFFFF;
#else
        const uint32_t two = (uint32_t)s[i + 1] << 8 | s[i];
#endif
        const uint32_t is4 = f->filter[h >> (32 - FILTER_BITS + 5)] >> (h >> (32 - FILTER_BITS) & 31) & 1;
        const uint32_t is2 = f->pair[two >> 5] >> (two & 31) & 1;
        if (!(is4 | is2)) continue;
        for (int kind = 0; kind < 2; kind++) {
            if (!(kind ? is2 : is4)) continue;
            const uint32_t b = h >> (32 - BUCKET_BITS);
            const int *at = kind ? f->shorts + f->by_first[s[i]] : f->in_bucket + f->bucket[b];
            const int *end = kind ? f->shorts + f->by_first[s[i] + 1] : f->in_bucket + f->bucket[b + 1];
            for (; at < end; at++) {
                const Text *t = &f->text[*at];
                const int from = i - t->at;
                if (d->seen[*at] == d->now || from < 0 || from + t->len > n || memcmp(s + from, t->s, (size_t)t->len) != 0) continue;
                d->seen[*at] = d->now;
                for (int k = 0; k < t->n; k++) {
                    const int tag = f->e[t->first + k].tag;
                    int dup = 0;
                    /* only the callers that search several pieces come with results */
                    for (int j = 0; j < before && !dup; j++) dup = out[j].tag == tag;
                    if (dup) continue;
                    if (cnt >= max_out) return cnt;
                    out[cnt++] = (WardensigMatch){.tag = tag, .pos = from, .len = t->len};
                }
            }
        }
    }
    return cnt;
}
