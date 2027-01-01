/*
 * warden_logins.c — see warden_logins.h. Only called by the packet path of WARDEN, one packet at
 * a time.
 */
#include "warden_logins.h"
#include "slot_index.h"

#include <strings.h>

#define CONNS 8192
#define PAIRS 4096
#define KEEP  32                /* times of the last failures of a pair */

/* One side of an SSH connection until its encryption starts. */
typedef struct { int skip; uint8_t banner, sealed; } SshSide;

typedef struct {
    uint32_t client, server;
    uint16_t sport, port, kind;
    double   start;
    uint32_t next_seq[2];       /* [0] client, [1] server: what was seen already */
    uint8_t  kinded, has_seq[2], pass_sent, outcome;      /* outcome: 1 = signed in, 2 = refused */
    int      bytes[2], failed;
    SshSide  ssh[2];
    int      accept;            /* size of the sealed "you may try" */
} Conn;

typedef struct {
    uint32_t client, server;
    uint16_t port;
    double   at[KEEP];          /* ring */
    int      n, day;            /* all failures in a row; of these since day_start */
    double   day_start, told;
    int      told_n;
} Pair;

typedef struct {
    Conn      c[CONNS];
    Pair      p[PAIRS];
    SlotIndex ci, pi;
} Table;

static Table *g_t, *g_shadow;

static Table *table(void) {
    if (!g_t && (g_t = calloc(1, sizeof(*g_t))) &&
        (slotidx_init(&g_t->ci, CONNS) != 0 || slotidx_init(&g_t->pi, PAIRS) != 0)) logins_reset();
    return g_t;
}

static int is_web(uint16_t p) { return p == 80 || p == 8080 || p == 8000 || p == 8008 || p == 8888; }

static int has_logins(uint16_t p) {
    switch (p) {
    case 21: case 22: case 23: case 25: case 110: case 143: case 445: case 587: case 1433:
    case 3306: case 3389: case 5432: case 5900: case 6379: return 1;
    default: return is_web(p);
    }
}

/* ------------------------------------------------------------ plain protocols
 * 1 = signed in, 2 = refused, 0 = says nothing about it */

static int starts(const uint8_t *d, int n, const char *s) { int l = (int)strlen(s); return n >= l && !strncasecmp((const char *)d, s, (size_t)l); }

static int contains(const uint8_t *d, int n, const void *what, int l) {
    for (int i = 0; i + l <= n; i++)
        if (d[i] == *(const uint8_t *)what && !memcmp(d + i, what, (size_t)l)) return 1;
    return 0;
}

/* What is spoken here, whatever the port? Most administrators move SSH away from 22. */
static uint16_t kind_of(const uint8_t *d, int n, int server) {
    if (starts(d, n, "SSH-")) return 22;
    if (!server) return 0;
    if (starts(d, n, "HTTP/1.")) return 80;
    if (starts(d, n, "RFB 00")) return 5900;
    if (starts(d, n, "220")) return contains(d, n < 100 ? n : 100, "FTP", 3) ? 21 : contains(d, n < 100 ? n : 100, "SMTP", 4) ? 25 : 0;
    if (starts(d, n, "* OK ")) return 143;
    if (starts(d, n, "+OK ")) return 110;
    if (n > 20 && !memcmp(d + 4, "\xfeSMB", 4)) return 445;
    if (n > 30 && !d[3] && d[4] == 10 && d[5] >= '5' && d[5] <= '9' && contains(d, n, "_password", 9)) return 3306;
    return 0;
}

static int server_says(const Conn *c, const uint8_t *d, int n) {
    if (is_web(c->kind)) {
        if (!starts(d, n, "HTTP/1.") || n < 12) return 0;
        return !memcmp(d + 9, "401", 3) ? 2 : d[9] == '2' || d[9] == '3' ? 1 : 0;
    }
    switch (c->kind) {
    case 21:  return starts(d, n, "530") ? 2 : starts(d, n, "230") ? 1 : 0;
    case 25:
    case 587: return starts(d, n, "535") ? 2 : starts(d, n, "235") ? 1 : 0;
    case 110: return !c->pass_sent ? 0 : starts(d, n, "-ERR") ? 2 : starts(d, n, "+OK") ? 1 : 0;
    case 143: return !c->pass_sent ? 0 : contains(d, n < 40 ? n : 40, " NO ", 4) ? 2 : contains(d, n < 40 ? n : 40, " OK ", 4) ? 1 : 0;
    case 445: {      /* SMB2 SESSION_SETUP */
        if (n < 20 || memcmp(d + 4, "\xfeSMB", 4) || d[16] != 1 || d[17]) return 0;
        uint32_t st = d[12] | d[13] << 8 | d[14] << 16 | (uint32_t)d[15] << 24;
        return !st ? 1 : st == 0xC000006Du || st == 0xC000006Au || st == 0xC0000064u || st == 0xC0000234u ? 2 : 0;
    }
    case 1433: return contains(d, n, "\x18\x48\0\0", 4) && contains(d, n, "\xaa", 1) ? 2 : n > 8 && d[0] == 4 && contains(d, n, "\xad", 1) && c->bytes[0] > 100 ? 1 : 0;
    case 3306: return n < 7 || d[3] < 2 ? 0 : d[4] == 0xff ? (d[5] | d[6] << 8) == 1045 ? 2 : 0 : d[4] == 0 ? 1 : 0;
    case 5432: return n > 10 && d[0] == 'E' && (contains(d, n, "C28P01", 6) || contains(d, n, "C28000", 6)) ? 2 : n >= 9 && !memcmp(d, "R\0\0\0\x08\0\0\0\0", 9) ? 1 : 0;
    case 6379: return !c->pass_sent ? 0 : starts(d, n, "-WRONGPASS") || starts(d, n, "-ERR invalid password") ? 2 : starts(d, n, "+OK") ? 1 : 0;
    default:   return 0;
    }
}

static int client_sends_password(const Conn *c, const uint8_t *d, int n) {
    switch (c->kind) {
    case 110:  return starts(d, n, "PASS ");
    case 143:  return contains(d, n < 64 ? n : 64, " LOGIN ", 7) || contains(d, n < 64 ? n : 64, " AUTHENTICATE ", 14);
    case 6379: return contains(d, n < 32 ? n : 32, "AUTH", 4) || contains(d, n < 32 ? n : 32, "auth", 4);
    default:   return 0;
    }
}

/* ------------------------------------------------------------------------ SSH */

/* Follows the open messages of one side up to NEWKEYS. Returns the size of a segment that holds
 * nothing but sealed messages, else 0. */
static int ssh_sealed(SshSide *s, const uint8_t *d, int n) {
    if (s->sealed) return n;
    int i = 0;
    if (!s->banner) {
        const uint8_t *e = memchr(d, '\n', (size_t)n);
        if (!starts(d, n, "SSH-") || !e) return 0;
        s->banner = 1;
        i = (int)(e - d) + 1;
    }
    i += s->skip;
    s->skip = 0;
    while (i < n) {
        if (i + 6 > n) { s->skip = 0; return 0; }      /* a header cut in two: this side stays unread */
        uint32_t l = (uint32_t)d[i] << 24 | (uint32_t)d[i + 1] << 16 | (uint32_t)d[i + 2] << 8 | d[i + 3];
        if (l < 2 || l > 35000) return 0;
        if (d[i + 5] == 21) { s->sealed = 1; return 0; }
        i += 4 + (int)l;
    }
    s->skip = i - n;
    return 0;
}

/* One sealed message of the server: 1 = signed in, 2 = refused (or another key wanted) */
static int ssh_says(Conn *c, int size) {
    if (!size) return 0;
    if (!c->accept) { if (size <= 130) c->accept = size; return 0; }      /* the long ones before it are extensions */
    return size == c->accept - 16 ? 1 : size > c->accept && size <= 400 ? 2 : 0;
}

/* ---------------------------------------------------------------------- counting */

static Pair *pair_of(const Conn *c, double ts) {
    uint32_t h = slotidx_mix(slotidx_mix(c->client) ^ c->server) ^ c->port;
    for (int i = slotidx_first(&g_t->pi, h); i >= 0; i = slotidx_next(&g_t->pi, i)) {
        Pair *p = &g_t->p[i];
        if (p->client == c->client && p->server == c->server && p->port == c->port) { slotidx_touch(&g_t->pi, i); return p; }
    }
    Pair *p = &g_t->p[slotidx_take(&g_t->pi, h)];
    memset(p, 0, sizeof(*p));
    p->client = c->client;
    p->server = c->server;
    p->port = c->port;
    p->day_start = ts;
    return p;
}

/* The k-th last failure was so many seconds ago; huge if there were fewer. */
static double ago(const Pair *p, int k, double ts) { return p->n < k ? 1e18 : ts - p->at[(p->n - k) % KEEP]; }

static LoginVerdict verdict(const Conn *c, int failed, int ok, int said, double ts, LoginFinding *out) {
    Pair *p = pair_of(c, ts);
    /* A web page that needs a password answers "401" once or twice before every success. */
    const int web = is_web(c->kind), few = web ? 30 : 10, many = web ? 32 : 20;
    LoginVerdict v = LOGINS_NOTHING;
    *out = (LoginFinding){.client = c->client, .server = c->server, .sport = c->sport, .port = c->port, .kind = c->kind, .said = said};
    if (ok) {
        if (p->told > 0 && ts - p->told < 3600 && !web) {
            out->failed = p->n;
            out->span = (int)(ts - p->day_start);
            v = LOGINS_BROKEN_IN;
        }
        if (v || p->told <= 0 || ts - p->told >= 3600 || web) memset(p->at, 0, sizeof(p->at)), p->n = p->day = p->told_n = 0, p->told = 0, p->day_start = ts;
        return v;
    }
    if (ts - p->day_start > 86400) p->day = 0, p->day_start = ts;
    for (int i = 0; i < failed; i++) { p->at[p->n % KEEP] = ts; p->n++; p->day++; }
    if (ago(p, few, ts) <= 60) { v = LOGINS_GUESSING_FAST; out->failed = few; out->span = 60; }
    else if (!said) return LOGINS_NOTHING;      /* short connections can be a health check */
    else if (ago(p, many, ts) <= 600) { v = LOGINS_GUESSING; out->span = 600; }
    else if (ago(p, 30, ts) <= 1800) { v = LOGINS_GUESSING; out->span = 1800; }
    else if (p->day >= 100) { v = LOGINS_GUESSING; out->span = (int)(ts - p->day_start); }
    if (!v) return v;
    /* Said again when it has doubled, or after ten minutes. */
    if (p->told > 0 && ts - p->told < 600 && p->n < 2 * p->told_n) { p->told = ts; return LOGINS_NOTHING; }
    p->told = ts;
    p->told_n = p->n;
    out->failed = p->n;
    return v;
}

LoginVerdict logins_feed(const LoginPacket *k, double ts, LoginFinding *out) {
    enum { FIN = 1, SYN = 2, RST = 4, ACK = 16 };
    int to_server = has_logins(k->dport), from_server = has_logins(k->sport);
    const int odd = !to_server && !from_server;      /* the protocol shows when somebody speaks */
    if (to_server == from_server) to_server = k->dport < k->sport, from_server = !to_server;
    if (!table()) return LOGINS_NOTHING;

    uint32_t client = to_server ? k->src : k->dst, server = to_server ? k->dst : k->src;
    uint16_t sport = to_server ? k->sport : k->dport, port = to_server ? k->dport : k->sport;
    uint32_t h = slotidx_mix(slotidx_mix(client) ^ server) ^ ((uint32_t)sport << 16 | port);
    Conn *c = NULL;
    int slot = -1;
    for (int i = slotidx_first(&g_t->ci, h); i >= 0 && !c; i = slotidx_next(&g_t->ci, i)) {
        Conn *x = &g_t->c[i];
        if (x->client == client && x->server == server && x->sport == sport && x->port == port) { c = x; slot = i; }
    }
    if ((k->flags & (SYN | ACK)) == SYN) {
        if (odd) { if (c) slotidx_drop(&g_t->ci, slot), c->client = c->server = 0; return LOGINS_NOTHING; }
        if (!c) c = &g_t->c[slot = slotidx_take(&g_t->ci, h)];
        *c = (Conn){.client = client, .server = server, .sport = sport, .port = port, .kind = port, .start = ts};
        return LOGINS_NOTHING;
    }
    if (!c && odd && k->len > 3) {
        const uint16_t spoken = kind_of(k->data, k->len, from_server);
        /* A page on any port is ordinary. One that asks for a password is of interest. */
        if (!spoken || (spoken == 80 && !(k->len > 12 && !memcmp(k->data + 9, "401", 3)))) return LOGINS_NOTHING;
        c = &g_t->c[slot = slotidx_take(&g_t->ci, h)];
        *c = (Conn){.client = client, .server = server, .sport = sport, .port = port, .kind = spoken, .kinded = 1, .start = ts};
    }
    if (!c) return LOGINS_NOTHING;      /* only connections seen from their start */
    slotidx_touch(&g_t->ci, slot);

    const int side = from_server;
    LoginVerdict v = LOGINS_NOTHING;
    if (k->len > 0 && (!c->has_seq[side] || (int32_t)(k->seq - c->next_seq[side]) >= 0)) {      /* not once more */
        c->has_seq[side] = 1;
        c->next_seq[side] = k->seq + (uint32_t)k->len;
        if (c->bytes[side] < 1 << 30) c->bytes[side] += k->len;
        int says = 0;
        const uint16_t spoken = !c->kinded ? kind_of(k->data, k->len, side) : 0;
        if (spoken) { c->kind = spoken; c->kinded = 1; }
        const uint16_t kind = c->kind;
        if (kind == 22) {
            int size = ssh_sealed(&c->ssh[side], k->data, k->len);
            if (side && c->outcome != 1) says = ssh_says(c, size);
        } else if (side) says = server_says(c, k->data, k->len);
        else if (client_sends_password(c, k->data, k->len)) c->pass_sent = 1;
        if (says == 1 && c->outcome != 1) {
            c->outcome = 1;
            v = verdict(c, 0, 1, 1, ts, out);
        } else if (says == 2) {
            c->outcome = 2;
            c->failed++;
            /* SSH: the first refusal belongs to the question which methods there are. It is settled
             * at the end, because a later key may still fit. */
            if (kind != 22) v = verdict(c, 1, 0, 1, ts, out);
        }
        if (is_web(kind)) c->outcome = 0;      /* the next request */
    }
    if ((k->flags & (FIN | RST)) && !v) {
        if (c->kind == 22 && c->outcome != 1 && c->ssh[0].banner)
            v = c->outcome == 2 ? verdict(c, c->failed > 1 ? c->failed - 1 : 1, 0, 1, ts, out)
                                : c->bytes[1] < 6000 && ts - c->start < 15 ? verdict(c, 1, 0, 0, ts, out) : LOGINS_NOTHING;
        /* Remote desktop, screen sharing and telnet say nothing. Whoever is in stays longer. */
        else if ((c->kind == 3389 || c->kind == 5900 || c->kind == 23) && c->bytes[0] > 30 && c->bytes[1] > 0 && c->bytes[1] < 6000 && ts - c->start < 20)
            v = verdict(c, 1, 0, 0, ts, out);
        slotidx_drop(&g_t->ci, slot);
        c->client = c->server = 0;
    }
    return v;
}

LoginVerdict logins_web(uint32_t client, uint32_t server, uint16_t sport, uint16_t port, int status, double ts, LoginFinding *out) {
    const Conn c = {.client = client, .server = server, .sport = sport, .port = port, .kind = 80};
    if (!table() || (status != 401 && (status < 200 || status > 399))) return LOGINS_NOTHING;
    return verdict(&c, status == 401, status != 401, 1, ts, out);
}

void logins_reset(void) {
    if (g_t) { slotidx_free(&g_t->ci); slotidx_free(&g_t->pi); }
    free(g_t);
    g_t = NULL;
}

void logins_sandbox_exchange(void) {
    Table *t = g_t;
    g_t = g_shadow;
    g_shadow = t;
}

void logins_sandbox_free(void) {
    Table *live = g_t;
    g_t = g_shadow;
    logins_reset();
    g_shadow = NULL;
    g_t = live;
}
