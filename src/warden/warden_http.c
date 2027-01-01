/*
 * warden_http.c — see warden_http.h. Only called by the packet path of WARDEN, one piece at a time.
 */
#include "warden_http.h"
#include "warden_hpack_tables.h"
#include "warden_web.h"
#include "slot_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CONNS        1024
#define HEAD_MAX     16384              /* header lines of a message */
#define BODY_MAX     32768              /* of a body, packed and unpacked */
#define STREAMS      128                /* of one HTTP/2 connection at a time; browsers use 100 */
#define TABLE_MAX    65536              /* HPACK: what a browser asks for */
#define UNPACK_MAX   (8 * 1024 * 1024)  /* for a connection in all */
#define MEMORY_MAX   (64L * 1024 * 1024)        /* for all connections */

static long g_memory;

static void *mem(size_t n) {
    if (g_memory + (long)n > MEMORY_MAX) return NULL;
    size_t *p = malloc(n + 16);
    if (!p) return NULL;
    *p = n;
    g_memory += (long)n;
    return (char *)p + 16;
}
static void drop(void *v) {
    if (!v) return;
    size_t *p = (size_t *)(void *)((char *)v - 16);
    g_memory -= (long)*p;
    free(p);
}

/* A text that grows up to its limit; what is beyond is left out. */
typedef struct { uint8_t *d; int n, cap, max, full; } Text;
static void put(Text *t, const void *s, int n) {
    if (n > t->max - t->n) { n = t->max - t->n; t->full = 1; }
    if (n <= 0) return;
    if (t->n + n > t->cap) {
        int cap = t->cap ? t->cap : 512;
        while (cap < t->n + n) cap *= 2;
        if (cap > t->max) cap = t->max;
        uint8_t *d = mem((size_t)cap);
        if (!d) { t->full = 1; return; }
        if (t->n) memcpy(d, t->d, (size_t)t->n);
        drop(t->d);
        t->d = d;
        t->cap = cap;
    }
    memcpy(t->d + t->n, s, (size_t)n);
    t->n += n;
}
static void text_free(Text *t) { drop(t->d); *t = (Text){.max = t->max}; }

/* =================================================================== inflate (RFC 1951) */

typedef struct {
    const uint8_t *in;
    uint8_t *out;
    int n, at, cap, w, more, bad;      /* bad: 1 = broken, 2 = the input ends */
    uint32_t bits;
    int have;
} Inf;

static int inf_bits(Inf *s, int n) {
    while (s->have < n) {
        if (s->at >= s->n) { s->bad = 2; return 0; }
        s->bits |= (uint32_t)s->in[s->at++] << s->have;
        s->have += 8;
    }
    const int v = (int)(s->bits & ((1u << n) - 1));
    s->bits >>= n;
    s->have -= n;
    return v;
}

typedef struct { uint16_t count[16], symbol[288]; } Huff;

static int huff_make(Huff *h, const uint8_t *len, int n) {
    uint16_t at[16];
    memset(h->count, 0, sizeof(h->count));
    for (int i = 0; i < n; i++) h->count[len[i]]++;
    int left = 1;
    for (int i = 1; i < 16; i++) if ((left = left * 2 - h->count[i]) < 0) return -1;
    at[1] = 0;
    for (int i = 1; i < 15; i++) at[i + 1] = (uint16_t)(at[i] + h->count[i]);
    for (int i = 0; i < n; i++) if (len[i]) h->symbol[at[len[i]]++] = (uint16_t)i;
    return 0;
}

static int huff_get(Inf *s, const Huff *h) {
    int code = 0, first = 0, index = 0;
    for (int l = 1; l < 16; l++) {
        code |= inf_bits(s, 1);
        if (s->bad) return 0;
        const int c = h->count[l];
        if (code - c < first) return h->symbol[index + code - first];
        index += c;
        first = (first + c) << 1;
        code <<= 1;
    }
    s->bad = 1;
    return 0;
}

static void inf_codes(Inf *s, const Huff *lit, const Huff *dist) {
    static const uint16_t lb[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t  le[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t db[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t  de[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    for (;;) {
        int c = huff_get(s, lit);
        if (s->bad || c == 256) return;
        if (c < 256) {
            if (s->w >= s->cap) { s->more = 1; return; }
            s->out[s->w++] = (uint8_t)c;
            continue;
        }
        if ((c -= 257) >= 29) { s->bad = 1; return; }
        int len = lb[c] + inf_bits(s, le[c]);
        const int ds = huff_get(s, dist);
        if (s->bad || ds >= 30) { s->bad = s->bad ? s->bad : 1; return; }
        const int back = db[ds] + inf_bits(s, de[ds]);
        if (s->bad || back > s->w) { s->bad = s->bad ? s->bad : 1; return; }
        for (; len; len--) {
            if (s->w >= s->cap) { s->more = 1; return; }
            s->out[s->w] = s->out[s->w - back];
            s->w++;
        }
    }
}

static void inf_run(Inf *s) {
    for (int last = 0; !last && !s->bad && !s->more;) {
        last = inf_bits(s, 1);
        const int type = inf_bits(s, 2);
        uint8_t len[320];
        Huff lit, dist;
        if (s->bad) return;
        if (type == 0) {
            s->bits = 0;
            s->have = 0;
            if (s->at + 4 > s->n) { s->bad = 2; return; }
            int n = s->in[s->at] | s->in[s->at + 1] << 8;
            if ((n ^ 0xffff) != (s->in[s->at + 2] | s->in[s->at + 3] << 8)) { s->bad = 1; return; }
            s->at += 4;
            if (n > s->n - s->at) { n = s->n - s->at; s->bad = 2; }
            if (n > s->cap - s->w) { n = s->cap - s->w; s->more = 1; }
            memcpy(s->out + s->w, s->in + s->at, (size_t)n);
            s->w += n;
            s->at += n;
        } else if (type == 1) {
            for (int i = 0; i < 288; i++) len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
            huff_make(&lit, len, 288);
            memset(len, 5, 30);
            huff_make(&dist, len, 30);
            inf_codes(s, &lit, &dist);
        } else if (type == 2) {
            static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
            const int nl = inf_bits(s, 5) + 257, nd = inf_bits(s, 5) + 1, nc = inf_bits(s, 4) + 4;
            if (s->bad || nl > 286 || nd > 30) { s->bad = s->bad ? s->bad : 1; return; }
            memset(len, 0, sizeof(len));
            for (int i = 0; i < nc; i++) len[order[i]] = (uint8_t)inf_bits(s, 3);
            if (s->bad || huff_make(&lit, len, 19) != 0) { s->bad = s->bad ? s->bad : 1; return; }
            memset(len, 0, sizeof(len));
            for (int i = 0; i < nl + nd;) {
                const int c = huff_get(s, &lit);
                if (s->bad) return;
                if (c < 16) { len[i++] = (uint8_t)c; continue; }
                if (c == 16 && !i) { s->bad = 1; return; }
                const uint8_t v = c == 16 ? len[i - 1] : 0;
                int k = c == 16 ? 3 + inf_bits(s, 2) : c == 17 ? 3 + inf_bits(s, 3) : 11 + inf_bits(s, 7);
                if (s->bad || i + k > nl + nd) { s->bad = s->bad ? s->bad : 1; return; }
                while (k--) len[i++] = v;
            }
            if (!len[256] || huff_make(&lit, len, nl) != 0 || huff_make(&dist, len + nl, nd) != 0) { s->bad = 1; return; }
            inf_codes(s, &lit, &dist);
        } else s->bad = 1;
    }
}

int http_inflate(const uint8_t *in, int n, uint8_t *out, int cap, int *more) {
    int at = 0;
    if (more) *more = 0;
    if (n >= 10 && in[0] == 0x1f && in[1] == 0x8b && in[2] == 8) {
        const int fl = in[3];
        at = 10;
        if (fl & 4) { if (at + 2 > n) return 0; at += 2 + (in[at] | in[at + 1] << 8); }
        for (int k = 8; k <= 16; k *= 2) if (fl & k) { while (at < n && in[at]) at++; at++; }
        if (fl & 2) at += 2;
        if (at > n) return 0;
    } else if (n >= 2 && (in[0] & 15) == 8 && !((in[0] << 8 | in[1]) % 31) && !(in[1] & 32)) at = 2;
    Inf s = {.in = in + at, .n = n - at, .out = out, .cap = cap};
    inf_run(&s);
    if (more) *more = s.more;
    return s.bad == 1 && !s.w ? -1 : s.w;
}

/* ===================================================================== HPACK (RFC 7541) */

typedef struct { int nl, vl; char s[]; } Line;      /* name, 0, value, 0 */
typedef struct { Line **e; int cap, at, n, size, max; } Table;      /* ring, e[at] is the newest */

static Line *line_new(const char *n, int nl, const char *v, int vl) {
    Line *l = mem(sizeof(*l) + (size_t)nl + (size_t)vl + 2);
    if (!l) return NULL;
    l->nl = nl; l->vl = vl;
    memcpy(l->s, n, (size_t)nl); l->s[nl] = 0;
    memcpy(l->s + nl + 1, v, (size_t)vl); l->s[nl + 1 + vl] = 0;
    return l;
}
static void table_shrink(Table *t, int room) {
    while (t->n && t->size + room > t->max) {
        Line **l = &t->e[(t->at + t->n - 1) % t->cap];
        t->size -= (*l)->nl + (*l)->vl + 32;
        drop(*l);
        *l = NULL;
        t->n--;
    }
}
static int table_add(Table *t, Line *l) {
    const int need = l->nl + l->vl + 32;
    table_shrink(t, need);
    if (need > t->max) { drop(l); return 0; }
    if (t->n == t->cap) {
        const int cap = t->cap ? t->cap * 2 : 32;
        Line **e = mem(sizeof(*e) * (size_t)cap);
        if (!e) { drop(l); return -1; }
        for (int i = 0; i < t->n; i++) e[i] = t->e[(t->at + i) % t->cap];
        drop(t->e);
        t->e = e;
        t->cap = cap;
        t->at = 0;
    }
    t->at = (t->at + t->cap - 1) % t->cap;
    t->e[t->at] = l;
    t->n++;
    t->size += need;
    return 0;
}
static void table_free(Table *t) { t->max = 0; table_shrink(t, 0); drop(t->e); memset(t, 0, sizeof(*t)); }

static int hp_int(const uint8_t **p, const uint8_t *end, int prefix, uint32_t *out) {
    if (*p >= end) return -1;
    const uint32_t mask = (1u << prefix) - 1;
    uint32_t v = *(*p)++ & mask;
    if (v == mask)
        for (int shift = 0;; shift += 7) {
            if (*p >= end || shift > 21) return -1;
            const uint8_t b = *(*p)++;
            v += (uint32_t)(b & 127) << shift;
            if (!(b & 128)) break;
        }
    *out = v;
    return 0;
}

/* Bit by bit through a tree that is built once: 257 codes, 256 inner nodes */
static int16_t g_tree[256][2];
static int g_tree_n;
static void tree_make(void) {
    g_tree_n = 1;
    for (int i = 0; i < 257; i++) {
        int at = 0;
        for (int b = k_hpack_huffman[i].bits - 1; b > 0; b--) {
            int16_t *next = &g_tree[at][k_hpack_huffman[i].code >> b & 1];
            if (!*next) *next = (int16_t)g_tree_n++;
            at = *next;
        }
        g_tree[at][k_hpack_huffman[i].code & 1] = (int16_t)(-1 - i);
    }
}

static int hp_string(const uint8_t **p, const uint8_t *end, char *out, int cap, int *len) {
    uint32_t n;
    if (*p >= end) return -1;
    const int packed = **p & 128;
    if (hp_int(p, end, 7, &n) != 0 || n > (uint32_t)(end - *p)) return -1;
    const uint8_t *s = *p;
    *p += n;
    if (!packed) {
        if (n >= (uint32_t)cap) return -1;
        memcpy(out, s, n);
        *len = (int)n;
        return 0;
    }
    if (!g_tree_n) tree_make();
    int w = 0, at = 0;
    for (uint32_t i = 0; i < n; i++)
        for (int b = 7; b >= 0; b--) {
            const int next = g_tree[at][s[i] >> b & 1];
            if (next >= 0) { at = next; if (!at) return -1; continue; }
            if (next == -257 || w >= cap - 1) return -1;
            out[w++] = (char)(-1 - next);
            at = 0;
        }
    *len = w;
    return 0;
}

/* ======================================================================== connections */

enum { HEAD, LENGTH, CHUNK_SIZE, CHUNK, CHUNK_END, TRAILER, UNTIL_END, BLIND };

typedef struct {                /* one message */
    Text head, body;
    int  packed, ended, status;
    unsigned wrong;
} Msg;

typedef struct {
    /* HTTP/1 */
    int  state, chunked, tail;
    long left;
    char line[24];              /* a chunk size that is cut in two */
    int  line_n;
    Msg  m;
    /* HTTP/2 */
    uint8_t fh[9];
    int  fn, flags, type;
    uint32_t stream, skip, body_left;
    uint32_t opened;            /* stream of a header block that goes on */
    int  open_flags;
    Text block;                 /* a frame, or header lines in several */
    Table table;
} Side;

typedef struct { uint32_t id, used; Msg m[2]; } Stream;

typedef struct {
    HttpKey k;                  /* a is the smaller one */
    int     client_b;           /* the client is b */
    int     h2, greeted, blind;
    long    unpacked;
    uint32_t heads, asked;      /* questions without an answer: bit = it was a HEAD */
    uint32_t clock;
    Side    s[2];               /* [0] to the server */
    Stream *st[STREAMS];
    int     streams;            /* slots that were ever used */
} Conn;

typedef struct { Conn *c[CONNS]; SlotIndex ix; } Conns;
static Conns *g_c, *g_shadow;

static void msg_free(Msg *m) { text_free(&m->head); text_free(&m->body); m->packed = m->ended = m->status = 0; m->wrong = 0; }

static void stream_free(Stream *s) { msg_free(&s->m[0]); msg_free(&s->m[1]); drop(s); }

static void streams_free(Conn *c) {
    for (int i = 0; i < c->streams; i++) if (c->st[i]) { stream_free(c->st[i]); c->st[i] = NULL; }
    c->streams = 0;
}

static void conn_free(Conn *c) {
    for (int d = 0; d < 2; d++) { msg_free(&c->s[d].m); text_free(&c->s[d].block); table_free(&c->s[d].table); }
    streams_free(c);
    drop(c);
}

/* It cannot be read any more (a gap, a tunnel, nonsense): keeps its place, costs nothing. */
static void conn_blind(Conn *c) {
    for (int d = 0; d < 2; d++) { msg_free(&c->s[d].m); text_free(&c->s[d].block); table_free(&c->s[d].table); }
    streams_free(c);
    c->blind = 1;
}

static void msg_init(Msg *m) { m->head.max = HEAD_MAX; m->body.max = BODY_MAX; }

/* ------------------------------------------------------------------- handing out */

static void hand_out(Conn *c, int to_server, uint32_t stream, Msg *m, http_piece_fn fn, void *ctx) {
    Text all = {.max = HEAD_MAX + BODY_MAX + 4};
    HttpPiece p = {.to_server = to_server, .stream = stream, .status = m->status, .wrong = m->wrong};
    put(&all, m->head.d, m->head.n);
    if (m->body.n && m->packed && c->unpacked < UNPACK_MAX) {
        uint8_t *out = mem(BODY_MAX);
        int more = 0;
        const int n = out ? http_inflate(m->body.d, m->body.n, out, BODY_MAX, &more) : -1;
        if (n >= 0) {
            c->unpacked += n;
            /* Ordinary pages shrink to a fifth. A bomb makes a thousand bytes of one. */
            if (more && m->body.n < BODY_MAX / 100) p.wrong |= HTTP_BOMB;
            put(&all, out, n);
        } else put(&all, m->body.d, m->body.n);
        drop(out);
    } else put(&all, m->body.d, m->body.n);
    if (all.n) { p.text = all.d; p.len = all.n; fn(&p, ctx); }
    text_free(&all);
}

/* ------------------------------------------------------------------------ HTTP/1 */

/* The next header line called name after *from, or NULL. Length of its value in *n. */
static const char *header(const Text *h, const char *name, const char **from, int *n) {
    const char *p = *from ? *from : (const char *)h->d, *end = (const char *)h->d + h->n;
    const size_t l = strlen(name);
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl) return NULL;
        p = nl + 1;
        if ((size_t)(end - p) <= l || strncasecmp(p, name, l)) continue;
        const char *v = p + l;
        while (v < end && (*v == ' ' || *v == '\t')) v++;      /* "Name :" */
        if (v >= end || *v != ':') continue;
        for (v++; v < end && (*v == ' ' || *v == '\t');) v++;
        const char *e = memchr(v, '\n', (size_t)(end - v));
        if (!e) e = end;
        *from = p;
        while (e > v && (e[-1] == '\r' || e[-1] == ' ')) e--;
        *n = (int)(e - v);
        return v;
    }
    return NULL;
}

static int has_word(const char *v, int n, const char *w) {
    const int l = (int)strlen(w);
    for (int i = 0; i + l <= n; i++) if (!strncasecmp(v + i, w, (size_t)l)) return 1;
    return 0;
}

/* The head is complete: how does the body come? */
static void h1_head(Conn *c, int d) {
    Side *s = &c->s[d];
    Msg *m = &s->m;
    const char *v, *from = NULL;
    int n, te = 0, lengths = 0;
    long length = -1;
    s->chunked = 0;
    while ((v = header(&m->head, "Transfer-Encoding", &from, &n))) {
        te++;
        if (n >= 7 && !strncasecmp(v + n - 7, "chunked", 7) && (n == 7 || v[n - 8] == ' ' || v[n - 8] == ',')) s->chunked = 1;
        if (has_word(v, n, "chunked") && (n != 7 || from[17] != ':')) m->wrong |= n > 7 && (has_word(v, n, "gzip") || has_word(v, n, "deflate")) ? 0 : HTTP_ODD_CHUNKED;
        if (has_word(v, n, "gzip") || has_word(v, n, "deflate")) m->packed = 1;
    }
    from = NULL;
    while ((v = header(&m->head, "Content-Length", &from, &n))) {
        char num[20];
        snprintf(num, sizeof(num), "%.*s", n < 19 ? n : 19, v);
        const long l = atol(num);
        if (lengths++ && l != length) m->wrong |= HTTP_TWO_LENGTHS;
        length = l;
    }
    from = NULL;
    if ((v = header(&m->head, "Content-Encoding", &from, &n)) && (has_word(v, n, "gzip") || has_word(v, n, "deflate"))) m->packed = 1;
    if (!d && te && lengths) m->wrong |= HTTP_TWO_LENGTHS;
    if (d) m->wrong = 0;            /* only questions are smuggled */

    const char *t = (const char *)m->head.d;
    int none = 0;
    if (!d) {
        if (c->asked < 32) { c->heads |= (uint32_t)(!strncmp(t, "HEAD ", 5)) << c->asked; c->asked++; }
        none = !s->chunked && length <= 0;
        if (!strncmp(t, "CONNECT ", 8)) { conn_blind(c); return; }
    } else {
        m->status = m->head.n > 12 ? atoi(t + 9) : 0;
        if (m->status >= 200 || m->status == 101) {
            none = (c->heads & 1) || m->status == 204 || m->status == 304;
            c->heads >>= 1;
            if (c->asked) c->asked--;
        } else none = 1;
        if (m->status == 101) {
            from = NULL;
            v = header(&m->head, "Upgrade", &from, &n);
            if (!v || !has_word(v, n, "h2c")) { conn_blind(c); return; }
            c->h2 = 1;
            msg_free(m);
            return;
        }
    }
    s->left = length > 0 ? length : 0;
    s->line_n = 0;
    s->state = none ? HEAD : s->chunked ? CHUNK_SIZE : length >= 0 ? LENGTH : d ? UNTIL_END : HEAD;
    if (s->state == LENGTH && !s->left) s->state = HEAD;
}

static void h1_done(Conn *c, int d, http_piece_fn fn, void *ctx) {
    Side *s = &c->s[d];
    /* What is not packed was read where it stood. */
    if ((s->m.body.n && (s->chunked || s->m.packed)) || s->m.wrong) hand_out(c, !d, 0, &s->m, fn, ctx);
    msg_free(&s->m);
    s->state = HEAD;
    s->chunked = s->tail = 0;
}

static void h2_feed(Conn *c, int d, const uint8_t *p, int n, http_piece_fn fn, void *ctx);

static void h1_feed(Conn *c, int d, const uint8_t *p, int n, http_piece_fn fn, void *ctx) {
    Side *s = &c->s[d];
    while (n > 0 && !c->blind && !c->h2) {
        int take = n;
        switch (s->state) {
        case HEAD: {
            /* line by line, until an empty one */
            const uint8_t *nl = memchr(p, '\n', (size_t)n);
            take = nl ? (int)(nl - p) + 1 : n;
            const int before = s->m.head.n;
            if (!before && (p[0] == '\r' || p[0] == '\n')) break;      /* blank lines between messages */
            put(&s->m.head, p, take);
            if (s->m.head.full) { conn_blind(c); return; }
            const Text *h = &s->m.head;
            /* the first line is complete, or too long already to be one of ours */
            if (before < 16 && (nl || h->n >= 16) && !(d ? h->n > 7 && !memcmp(h->d, "HTTP/1.", 7) : web_is_request(h->d, h->n) || !memcmp(h->d, "PRI * HT", h->n < 8 ? (size_t)h->n : 8) || !memcmp(h->d, "CONNECT ", h->n < 8 ? (size_t)h->n : 8))) { conn_blind(c); return; }
            if (!d && h->n >= 16 && !memcmp(h->d, "PRI * HTTP/2.0\r\n", 16)) { c->h2 = c->greeted = 1; s->skip = 24 - 16; msg_free(&s->m); msg_free(&c->s[1].m); p += take; n -= take; goto h2; }
            if (nl && h->n >= 3 && h->d[h->n - 1] == '\n' && (h->d[h->n - 2] == '\n' || (h->d[h->n - 2] == '\r' && h->d[h->n - 3] == '\n'))) {
                h1_head(c, d);
                if (c->blind || c->h2) { p += take; n -= take; goto h2; }
                if (s->state == HEAD) h1_done(c, d, fn, ctx);
                else if (s->m.wrong) { hand_out(c, !d, 0, &s->m, fn, ctx); s->m.wrong = 0; }      /* the end may never come */
            }
            break;
        }
        case LENGTH:
            if (take > s->left) take = (int)s->left;
            if (s->m.packed) put(&s->m.body, p, take);
            if (!(s->left -= take)) h1_done(c, d, fn, ctx);
            break;
        case CHUNK_SIZE: {
            const uint8_t *nl = memchr(p, '\n', (size_t)n);
            take = nl ? (int)(nl - p) + 1 : n;
            for (int i = 0; i < take && s->line_n < (int)sizeof(s->line) - 1; i++) s->line[s->line_n++] = (char)p[i];
            if (!nl) break;
            s->line[s->line_n] = 0;
            char *e;
            s->left = strtol(s->line, &e, 16);
            s->line_n = 0;
            if (e == s->line || s->left < 0 || s->left > 0x7fffffffL) { conn_blind(c); return; }
            s->tail = 0;
            s->state = s->left ? CHUNK : TRAILER;
            break;
        }
        case CHUNK:
            if (take > s->left) take = (int)s->left;
            put(&s->m.body, p, take);
            if (!(s->left -= take)) s->state = CHUNK_END;
            break;
        case CHUNK_END: {
            const uint8_t *nl = memchr(p, '\n', (size_t)n);
            take = nl ? (int)(nl - p) + 1 : n;
            if (nl) s->state = CHUNK_SIZE;
            break;
        }
        case TRAILER: {
            const uint8_t *nl = memchr(p, '\n', (size_t)n);
            take = nl ? (int)(nl - p) + 1 : n;
            for (int i = 0; i < take; i++) s->tail += p[i] != '\r' && p[i] != '\n';
            if (nl && !s->tail) h1_done(c, d, fn, ctx);
            else if (nl) s->tail = 0;
            break;
        }
        default:
            if (s->m.packed && !s->m.body.full) {
                put(&s->m.body, p, take);
                if (s->m.body.full) hand_out(c, !d, 0, &s->m, fn, ctx);
            }
            break;
        }
        p += take;
        n -= take;
    }
h2:
    if (c->h2 && !c->blind && n > 0) h2_feed(c, d, p, n, fn, ctx);
}

/* ------------------------------------------------------------------------ HTTP/2 */

/* NULL: no memory */
static Stream *stream_of(Conn *c, uint32_t id) {
    int at = -1;
    for (int i = 0; i < c->streams; i++) {
        if (!c->st[i]) { at = i; continue; }
        if (c->st[i]->id == id) { c->st[i]->used = ++c->clock; return c->st[i]; }
    }
    if (at < 0 && c->streams < STREAMS) at = c->streams++;
    if (at < 0) {
        at = 0;
        for (int i = 1; i < STREAMS; i++) if (c->st[i]->used < c->st[at]->used) at = i;
        stream_free(c->st[at]);
        c->st[at] = NULL;
    }
    Stream *s = mem(sizeof(*s));
    if (!s) return NULL;
    memset(s, 0, sizeof(*s));
    msg_init(&s->m[0]);
    msg_init(&s->m[1]);
    s->id = id;
    s->used = ++c->clock;
    return c->st[at] = s;
}

static void stream_done(Conn *c, uint32_t id) {
    for (int i = 0; i < c->streams; i++)
        if (c->st[i] && c->st[i]->id == id) { stream_free(c->st[i]); c->st[i] = NULL; }
}

typedef struct { Text rest; char method[24]; Text path, host; int status; unsigned wrong; int packed; } Lines;

static void line_take(Lines *l, const char *n, int nl, const char *v, int vl) {
#define IS(name) (nl == (int)sizeof(name) - 1 && !memcmp(n, name, sizeof(name) - 1))
    for (int i = 0; i < vl; i++)
        if (v[i] == '\r' || v[i] == '\n') l->wrong |= HTTP_LINE_BREAK;
    for (int i = 0; i < nl; i++)
        if (n[i] == '\r' || n[i] == '\n') l->wrong |= HTTP_LINE_BREAK;
    if (IS(":method")) snprintf(l->method, sizeof(l->method), "%.*s", vl, v);
    else if (IS(":path")) put(&l->path, v, vl);
    else if (IS(":authority")) put(&l->host, v, vl);
    else if (IS(":status")) l->status = vl == 3 ? (v[0] - '0') * 100 + (v[1] - '0') * 10 + v[2] - '0' : 0;
    else if (n[0] != ':') {
        put(&l->rest, n, nl);
        put(&l->rest, ": ", 2);
        const int at = l->rest.n;
        put(&l->rest, v, vl);
        for (int i = at; i < l->rest.n; i++) if (l->rest.d[i] == '\r' || l->rest.d[i] == '\n') l->rest.d[i] = ' ';
        put(&l->rest, "\r\n", 2);
        if (IS("content-encoding") && (has_word(v, vl, "gzip") || has_word(v, vl, "deflate"))) l->packed = 1;
    }
#undef IS
}

static int hpack_read(Table *t, const uint8_t *p, int n, Lines *out) {
    static char name[8192], value[HEAD_MAX];
    const uint8_t *end = p + n;
    for (int total = 0; p < end;) {
        const uint8_t b = *p;
        uint32_t i;
        int nl = 0, vl = 0;
        const char *nm = name, *va = value;
        if ((b & 0xe0) == 0x20) {       /* new size of the table */
            if (hp_int(&p, end, 5, &i) != 0 || i > TABLE_MAX) return -1;
            t->max = (int)i;
            table_shrink(t, 0);
            continue;
        }
        const int indexed = b & 0x80, keep = !indexed && (b & 0x40);
        if (hp_int(&p, end, indexed ? 7 : keep ? 6 : 4, &i) != 0 || (indexed && !i)) return -1;
        if (i > 0 && i < 62) {
            nm = k_hpack_static[i].name; nl = (int)strlen(nm);
            if (indexed) { va = k_hpack_static[i].value; vl = (int)strlen(va); }
        } else if (i) {
            if (i - 62 >= (uint32_t)t->n) return -1;
            const Line *l = t->e[(t->at + (int)(i - 62)) % t->cap];
            nm = l->s; nl = l->nl;
            if (indexed) { va = l->s + l->nl + 1; vl = l->vl; }
        } else if (hp_string(&p, end, name, sizeof(name), &nl) != 0) return -1;
        if (!indexed && hp_string(&p, end, value, sizeof(value), &vl) != 0) return -1;
        /* A short code can stand for 4 KB each time. */
        if ((total += nl + vl + 32) > 4 * HEAD_MAX) { out->wrong |= HTTP_HEADER_FLOOD; return -1; }
        line_take(out, nm, nl, va, vl);
        if (keep) {
            Line *l = line_new(nm, nl, va, vl);
            if (!l || table_add(t, l) != 0) return -1;
        }
    }
    return 0;
}

static void h2_end(Conn *c, int d, Stream *st, http_piece_fn fn, void *ctx) {
    Msg *m = &st->m[d];
    if (m->ended) return;
    m->ended = 1;
    hand_out(c, !d, st->id, m, fn, ctx);
    text_free(&m->head);
    text_free(&m->body);
    if (st->m[!d].ended) stream_done(c, st->id);
}

static void h2_headers(Conn *c, int d, uint32_t id, int flags, http_piece_fn fn, void *ctx) {
    Side *s = &c->s[d];
    Lines l = {.rest.max = HEAD_MAX - 2048, .path.max = 8192, .host.max = 512};
    const int ok = hpack_read(&s->table, s->block.d, s->block.n, &l) == 0;
    Stream *st = stream_of(c, id);
    if (!st) { text_free(&l.rest); text_free(&l.path); text_free(&l.host); conn_blind(c); return; }
    Msg *m = &st->m[d];
    m->wrong |= l.wrong;
    if (!m->ended && !m->head.n && (l.method[0] || l.status)) {      /* else: trailers */
        char first[64];
        m->packed = l.packed;
        m->status = l.status;
        if (!d) {
            put(&m->head, l.method, (int)strlen(l.method));
            put(&m->head, " ", 1);
            put(&m->head, l.path.n ? (const char *)l.path.d : "/", l.path.n ? l.path.n : 1);
            put(&m->head, " HTTP/1.1\r\n", 11);
            if (l.host.n) { put(&m->head, "Host: ", 6); put(&m->head, l.host.d, l.host.n); put(&m->head, "\r\n", 2); }
        } else put(&m->head, first, snprintf(first, sizeof(first), "HTTP/1.1 %03d OK\r\n", l.status % 1000));
        put(&m->head, l.rest.d, l.rest.n);
        put(&m->head, "\r\n", 2);
        if (l.status >= 100 && l.status < 200) { msg_free(m); msg_init(m); }      /* the answer is still to come */
    }
    text_free(&l.rest);
    text_free(&l.path);
    text_free(&l.host);
    text_free(&s->block);
    if (flags & 1 || (!ok && m->wrong)) h2_end(c, d, st, fn, ctx);
    if (!ok) conn_blind(c);
}

/* A frame is complete, or as much of its data as came. */
static void h2_frame(Conn *c, int d, http_piece_fn fn, void *ctx) {
    Side *s = &c->s[d];
    if (s->opened) {
        if (s->type != 9 || s->stream != s->opened) { conn_blind(c); return; }
        if (s->flags & 4) { const uint32_t id = s->opened; s->opened = 0; h2_headers(c, d, id, s->open_flags, fn, ctx); }
        return;
    }
    if (s->type == 1 || s->type == 5) {
        int at = 0, n = s->block.n, pad = 0;
        uint32_t id = s->stream;
        if (s->flags & 8) { if (n < 1) { conn_blind(c); return; } pad = s->block.d[0]; at = 1; }
        if (s->type == 1 && s->flags & 32) at += 5;
        if (s->type == 5) at += 4;            /* a promise: a question the server asks itself */
        if (!id || at + pad > n) { conn_blind(c); return; }
        if (n > at + pad) memmove(s->block.d, s->block.d + at, (size_t)(n - at - pad));
        s->block.n = n - at - pad;
        if (s->type == 5) id = 0x80000000u;
        if (s->flags & 4) h2_headers(c, d, id, s->type == 1 ? s->flags : 0, fn, ctx);
        else { s->opened = id; s->open_flags = s->flags; }
        return;
    }
    if (s->type == 0 && s->flags & 1) { Stream *st = stream_of(c, s->stream); if (st) h2_end(c, d, st, fn, ctx); }
    if (s->type == 3) stream_done(c, s->stream);
    text_free(&s->block);
}

static void h2_feed(Conn *c, int d, const uint8_t *p, int n, http_piece_fn fn, void *ctx) {
    Side *s = &c->s[d];
    s->block.max = HEAD_MAX;
    if (!d && !c->greeted) { c->greeted = 1; if (n >= 14 && !memcmp(p, "PRI * HTTP/2.0", 14)) s->skip = 24; }      /* after "Upgrade: h2c" */
    while (n > 0 && !c->blind) {
        if (s->skip) {
            const int k = n < (int)s->skip ? n : (int)s->skip;
            s->skip -= (uint32_t)k; p += k; n -= k;
            continue;
        }
        if (s->fn < 9) {
            s->fh[s->fn++] = *p++;
            n--;
            if (s->fn < 9) continue;
            s->body_left = (uint32_t)s->fh[0] << 16 | (uint32_t)s->fh[1] << 8 | s->fh[2];
            s->type = s->fh[3];
            s->flags = s->fh[4];
            s->stream = ((uint32_t)s->fh[5] << 24 | (uint32_t)s->fh[6] << 16 | (uint32_t)s->fh[7] << 8 | s->fh[8]) & 0x7fffffffu;
            s->tail = s->type == 0 && s->flags & 8 ? -1 : 0;      /* data with padding: its first byte says how much */
            if (s->opened && s->type != 9) { conn_blind(c); return; }
            if (!s->body_left) { s->fn = 0; h2_frame(c, d, fn, ctx); }
            continue;
        }
        int k = n < (int)s->body_left ? n : (int)s->body_left;
        if (s->type == 0) {
            if (s->tail < 0) { s->tail = *p; k = 1; }
            else {
                const int real = (int)s->body_left - s->tail;
                Stream *st = stream_of(c, s->stream);
                if (st && !st->m[d].ended) {
                    if (real > 0) put(&st->m[d].body, p, k < real ? k : real);
                    if (st->m[d].body.full) h2_end(c, d, st, fn, ctx);
                }
            }
        } else if (s->type == 1 || s->type == 5 || s->type == 9) {
            put(&s->block, p, k);
            if (s->block.full) {        /* header lines without an end */
                Stream *st = stream_of(c, s->opened ? s->opened : s->stream);
                if (!st) { conn_blind(c); return; }
                st->m[d].wrong |= HTTP_HEADER_FLOOD;
                if (!st->m[d].head.n) put(&st->m[d].head, d ? "HTTP/1.1 000\r\n\r\n" : "GET / HTTP/1.1\r\n\r\n", d ? 16 : 18);
                h2_end(c, d, st, fn, ctx);
                conn_blind(c);
                return;
            }
        }
        p += k;
        n -= k;
        if (!(s->body_left -= (uint32_t)k)) { s->fn = 0; h2_frame(c, d, fn, ctx); }
    }
}

/* ------------------------------------------------------------------------- entry */

/* 1 = a client speaks, 2 = a server, 0 = neither: does a connection begin to be of interest? */
static int who_speaks(const uint8_t *d, int n) {
    if (n >= 14 && !memcmp(d, "PRI * HTTP/2.0", 14)) return 1;
    if (n >= 9 && !memcmp(d, "HTTP/1.", 7)) return 2;
    if (web_is_request(d, n)) return 1;
    /* Cut so small that it is no word yet? The first line will tell. */
    static const char *const words[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "PROPFIND ", "PRI * HTTP/2.0", "HTTP/1.1 "};
    for (unsigned i = 0; i < sizeof(words) / sizeof(*words); i++)
        if (n > 0 && n <= (int)strlen(words[i]) && !memcmp(d, words[i], (size_t)n)) return i == 9 ? 2 : 1;
    return 0;
}

void http_feed(const HttpKey *given, const uint8_t *data, int n, int how, http_piece_fn fn, void *ctx) {
    HttpKey k;
    memset(&k, 0, sizeof(k));
    const int ab = memcmp(given->a, given->b, 16), from_b = ab > 0 || (!ab && given->port_a > given->port_b);
    memcpy(k.a, from_b ? given->b : given->a, 16);
    memcpy(k.b, from_b ? given->a : given->b, 16);
    k.port_a = from_b ? given->port_b : given->port_a;
    k.port_b = from_b ? given->port_a : given->port_b;
    if (!g_c) {
        if (n <= 0 || !who_speaks(data, n)) return;
        if (!(g_c = calloc(1, sizeof(*g_c)))) return;
        if (slotidx_init(&g_c->ix, CONNS) != 0) { free(g_c); g_c = NULL; return; }
    }
    const uint32_t h = slotidx_hash_bytes(k.port_a, k.a, 16) ^ slotidx_mix(slotidx_hash_bytes(k.port_b, k.b, 16));
    int i = slotidx_first(&g_c->ix, h);
    while (i >= 0 && memcmp(&g_c->c[i]->k, &k, sizeof(k))) i = slotidx_next(&g_c->ix, i);
    if (i >= 0 && how & HTTP_BEGIN) { conn_free(g_c->c[i]); g_c->c[i] = NULL; slotidx_drop(&g_c->ix, i); i = -1; }
    if (i < 0) {
        const int who = n > 0 ? who_speaks(data, n) : 0;
        if (!who) return;
        Conn *c = mem(sizeof(*c));
        if (!c) return;
        memset(c, 0, sizeof(*c));
        c->k = k;
        c->client_b = who == 1 ? from_b : !from_b;
        for (int d = 0; d < 2; d++) { msg_init(&c->s[d].m); c->s[d].table.max = 4096; }
        i = slotidx_take(&g_c->ix, h);
        if (g_c->c[i]) conn_free(g_c->c[i]);
        g_c->c[i] = c;
    } else slotidx_touch(&g_c->ix, i);
    Conn *c = g_c->c[i];
    const int d = from_b != c->client_b;      /* 0 = from the client */
    if (how & HTTP_LOST && !c->blind) {
        if (c->h2) conn_blind(c);                       /* the table of header lines is gone */
        else { msg_free(&c->s[d].m); c->s[d].state = BLIND; c->heads = c->asked = 0; }
    }
    if (n > 0 && c->blind && !c->h2 && who_speaks(data, n) == d + 1 && memcmp(data, "CONNECT", 7)) {
        c->blind = 0;                                   /* one that can be read again */
        for (int j = 0; j < 2; j++) c->s[j].state = BLIND;
        c->heads = c->asked = 0;
    }
    if (n > 0 && !c->blind) {
        if (c->h2) h2_feed(c, d, data, n, fn, ctx);
        else if (c->s[d].state != BLIND || who_speaks(data, n) == d + 1) {
            if (c->s[d].state == BLIND) c->s[d].state = HEAD;
            h1_feed(c, d, data, n, fn, ctx);
        }
    }
    if (how & HTTP_END && !c->h2 && !c->blind && c->s[d].state == UNTIL_END) h1_done(c, d, fn, ctx);
}

void http_reset(void) {
    if (!g_c) return;
    for (int i = 0; i < CONNS; i++) if (g_c->c[i]) conn_free(g_c->c[i]);
    slotidx_free(&g_c->ix);
    free(g_c);
    g_c = NULL;
}

void http_sandbox_exchange(void) { Conns *t = g_c; g_c = g_shadow; g_shadow = t; }
void http_sandbox_free(void) { Conns *live = g_c; g_c = g_shadow; http_reset(); g_shadow = NULL; g_c = live; }
