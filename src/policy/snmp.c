/* snmp.c — see snmp.h. RFC 3416 (messages), RFC 3412/3414 (version 3), RFC 3826 (AES), RFC 7860 (SHA-256). */
#include "snmp.h"

#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

#define PACKET 8192
enum { GET = 0xA0, GETNEXT = 0xA1, RESPONSE = 0xA2, SET = 0xA3, GETBULK = 0xA5, REPORT = 0xA8 };

struct SnmpSession {
    SnmpTarget t;
    int        fd;
    int32_t    id;
    char       err[200];
    int        refused;
    /* version 3: who the switch is, and what its clock says */
    uint8_t    engine[32];
    int        engine_len;
    uint32_t   boots, time;
    time_t     time_at;
    uint8_t    auth_key[32], priv_key[32];
    int        key_len;
};

/* ---- Writing, from the end to the beginning: then every length is known ---- */
typedef struct { uint8_t b[PACKET]; int at, bad; } Out;

static void out_raw(Out *o, const void *p, int n) {
    if (o->bad || n < 0 || o->at < n) { o->bad = 1; return; }
    o->at -= n;
    memcpy(o->b + o->at, p, (size_t)n);
}
static void out_byte(Out *o, int c) { const uint8_t b = (uint8_t)c; out_raw(o, &b, 1); }
/* Tag and length in front of everything written since `end`. */
static void out_head(Out *o, int tag, int end) {
    const int n = end - o->at;
    if (n < 128) out_byte(o, n);
    else if (n < 256) { out_byte(o, n); out_byte(o, 0x81); }
    else { out_byte(o, n & 255); out_byte(o, n >> 8); out_byte(o, 0x82); }
    out_byte(o, tag);
}
static void out_int(Out *o, int tag, long long v) {
    const int end = o->at;
    const int plain = tag != SNMP_NUMBER;      /* counters have no sign */
    unsigned long long u = (unsigned long long)v;
    int last;
    do { last = (int)(u & 255); out_byte(o, last); u = plain ? u >> 8 : (unsigned long long)((long long)u >> 8); }
    while (!o->bad && !((u == 0 && !(last & 0x80)) || (!plain && u == ~0ull && (last & 0x80))));
    out_head(o, tag, end);
}
static void out_text(Out *o, const void *p, int n) { const int end = o->at; out_raw(o, p, n); out_head(o, SNMP_TEXT, end); }
static void out_oid(Out *o, const SnmpOid *x) {
    const int end = o->at;
    for (int i = x->n - 1; i >= 1; i--) {
        uint32_t v = i == 1 ? x->id[0] * 40 + x->id[1] : x->id[i];
        out_byte(o, v & 127);
        while (v >>= 7) out_byte(o, (v & 127) | 128);
    }
    out_head(o, SNMP_IS_OID, end);
}

/* ---- Reading. Nothing behind `end` is touched, whatever the lengths in the message say ---- */
typedef struct { const uint8_t *p, *end; int bad; } In;

static In in_open(In *i, int want, int *tag) {
    In sub = {NULL, NULL, 1};
    if (i->bad || i->end - i->p < 2) { i->bad = 1; return sub; }
    const int t = *i->p++;
    unsigned n = *i->p++;
    if (n & 0x80) {
        int k = (int)(n & 127);
        if (k < 1 || k > 3 || i->end - i->p < k) { i->bad = 1; return sub; }
        for (n = 0; k--;) n = n << 8 | *i->p++;
    }
    if ((want >= 0 && t != want) || n > (size_t)(i->end - i->p)) { i->bad = 1; return sub; }
    sub = (In){i->p, i->p + n, 0};
    i->p += n;
    if (tag) *tag = t;
    return sub;
}
static long long in_num(const In *v, int is_signed) {
    long long r = is_signed && v->p < v->end && (*v->p & 0x80) ? -1 : 0;
    for (const uint8_t *p = v->p; p < v->end; p++) r = (long long)((unsigned long long)r << 8 | *p);
    return r;
}
static long long in_int(In *i) { In v = in_open(i, SNMP_NUMBER, NULL); return v.bad ? 0 : in_num(&v, 1); }
static int in_oid(const In *v, SnmpOid *o) {
    o->n = 0;
    uint32_t x = 0;
    for (const uint8_t *p = v->p; p < v->end; p++) {
        x = x << 7 | (*p & 127);
        if (*p & 128) continue;
        if (!o->n) { o->id[0] = x < 80 ? x / 40 : 2; o->id[1] = x - o->id[0] * 40; o->n = 2; }
        else if (o->n < SNMP_OID_MAX) o->id[o->n++] = x;
        else return -1;
        x = 0;
    }
    return o->n ? 0 : -1;
}

int snmp_oid_parse(const char *s, SnmpOid *o) {
    o->n = 0;
    while (*s == '.') s++;
    while (*s) {
        char *end;
        errno = 0;
        const unsigned long v = strtoul(s, &end, 10);
        if (end == s || errno || v > UINT32_MAX || o->n == SNMP_OID_MAX || (*end && *end != '.')) return -1;
        o->id[o->n++] = (uint32_t)v;
        s = *end ? end + 1 : end;
    }
    return o->n >= 2 && o->id[0] < 3 ? 0 : -1;
}

/* ---- Version 3: password to key, signature, encryption ---- */
#ifdef HAVE_OPENSSL
static const EVP_MD *md_of(const SnmpSession *s) { return s->t.sha256 ? EVP_sha256() : EVP_sha1(); }
static int mac_len(const SnmpSession *s) { return s->t.sha256 ? 24 : 12; }

/* A million bytes of the password, hashed; then bound to this one switch. */
static int key_of(const SnmpSession *s, const char *pass, uint8_t key[32]) {
    const size_t n = strlen(pass);
    EVP_MD_CTX *c = n ? EVP_MD_CTX_new() : NULL;
    uint8_t block[64], ku[32];
    unsigned len = 0;
    int ok = c && EVP_DigestInit_ex(c, md_of(s), NULL) == 1;
    for (size_t done = 0; ok && done < 1048576; done += sizeof(block)) {
        for (size_t i = 0; i < sizeof(block); i++) block[i] = (uint8_t)pass[(done + i) % n];
        ok = EVP_DigestUpdate(c, block, sizeof(block)) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(c, ku, &len) == 1 && EVP_DigestInit_ex(c, md_of(s), NULL) == 1 && EVP_DigestUpdate(c, ku, len) == 1 &&
         EVP_DigestUpdate(c, s->engine, (size_t)s->engine_len) == 1 && EVP_DigestUpdate(c, ku, len) == 1 && EVP_DigestFinal_ex(c, key, &len) == 1;
    EVP_MD_CTX_free(c);
    OPENSSL_cleanse(ku, sizeof(ku));
    return ok ? (int)len : -1;
}

static int aes_cfb(const SnmpSession *s, int enc, uint32_t boots, uint32_t now, const uint8_t salt[8], const uint8_t *in, int n, uint8_t *out) {
    uint8_t iv[16];
    for (int i = 0; i < 4; i++) { iv[i] = (uint8_t)(boots >> (24 - 8 * i)); iv[4 + i] = (uint8_t)(now >> (24 - 8 * i)); }
    memcpy(iv + 8, salt, 8);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int k = 0;
    const int ok = c && EVP_CipherInit_ex(c, EVP_aes_128_cfb128(), NULL, s->priv_key, iv, enc) == 1 && EVP_CipherUpdate(c, out, &k, in, n) == 1 && k == n;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}
#endif

/* ---- One question, one answer ---- */
static int fail(SnmpSession *s, const char *what) { snprintf(s->err, sizeof(s->err), "%s", what); return -1; }

typedef struct { int type, a, b; const SnmpOid *oid; int value_type; long long value; } Ask;      /* a, b: for GETBULK */

static void put_pdu(Out *o, const Ask *q, int32_t id) {
    const int end = o->at;
    if (q->oid) {
        if (q->type == SET) out_int(o, q->value_type, q->value);
        else { out_byte(o, 0); out_byte(o, 5); }
        out_oid(o, q->oid);
        out_head(o, 0x30, end);
    }
    out_head(o, 0x30, end);
    out_int(o, SNMP_NUMBER, q->b);
    out_int(o, SNMP_NUMBER, q->a);
    out_int(o, SNMP_NUMBER, id);
    out_head(o, q->type, end);
}

static int put_message(SnmpSession *s, Out *o, const Ask *q, int32_t id) {
    o->at = PACKET;
    o->bad = 0;
    if (s->t.version != 3) {
        put_pdu(o, q, id);
        out_text(o, s->t.community, (int)strlen(s->t.community));
        out_int(o, SNMP_NUMBER, 1);
        out_head(o, 0x30, PACKET);
        return o->bad ? -1 : 0;
    }
#ifdef HAVE_OPENSSL
    /* Without an engine this is the first question: who are you? */
    const int known = s->engine_len > 0, priv = known && s->t.priv_pass[0];
    put_pdu(o, q, id);
    out_text(o, s->t.context, known ? (int)strlen(s->t.context) : 0);
    out_text(o, s->engine, s->engine_len);
    out_head(o, 0x30, PACKET);
    uint8_t salt[8] = {0};
    const uint32_t now = known ? s->time + (uint32_t)(time(NULL) - s->time_at) : 0;
    if (priv) {
        const int n = PACKET - o->at;
        uint8_t *sealed = malloc((size_t)n);
        const int ok = sealed && RAND_bytes(salt, 8) == 1 && aes_cfb(s, 1, s->boots, now, salt, o->b + o->at, n, sealed) == 0;
        if (ok) { o->at = PACKET; out_text(o, sealed, n); }
        free(sealed);
        if (!ok) return -1;
    }
    const int end = o->at;
    static const uint8_t zero[24];
    out_text(o, salt, priv ? 8 : 0);
    out_text(o, zero, known ? mac_len(s) : 0);
    const int mac_at = o->at + 2;
    out_text(o, s->t.user, known ? (int)strlen(s->t.user) : 0);
    out_int(o, SNMP_NUMBER, now);
    out_int(o, SNMP_NUMBER, known ? s->boots : 0);
    out_text(o, s->engine, s->engine_len);
    out_head(o, 0x30, end);
    out_head(o, SNMP_TEXT, end);
    const int head = o->at;
    out_int(o, SNMP_NUMBER, 3);                                     /* user based security */
    const uint8_t flags = (uint8_t)(4 | (known ? 1 : 0) | (priv ? 2 : 0));
    out_text(o, &flags, 1);
    out_int(o, SNMP_NUMBER, PACKET);
    out_int(o, SNMP_NUMBER, id);
    out_head(o, 0x30, head);
    out_int(o, SNMP_NUMBER, 3);
    out_head(o, 0x30, PACKET);
    if (o->bad) return -1;
    if (known) {
        uint8_t mac[64];
        unsigned n = 0;
        if (!HMAC(md_of(s), s->auth_key, s->key_len, o->b + o->at, (size_t)(PACKET - o->at), mac, &n)) return -1;
        memcpy(o->b + mac_at, mac, (size_t)mac_len(s));
    }
    return 0;
#else
    return -1;
#endif
}

/* Opens an answer down to the message inside. 1: ours, 0: not for us, -1: error in s->err */
static int take_message(SnmpSession *s, uint8_t *b, int n, int32_t id, uint8_t *plain, int *pdu_type, int *status, In *vars) {
    In all = {b, b + n, 0}, m = in_open(&all, 0x30, NULL);
    const long long version = in_int(&m);
    In pdu;
    if (version == 1 && s->t.version != 3) {
        in_open(&m, SNMP_TEXT, NULL);
        pdu = m;
    } else if (version == 3 && s->t.version == 3) {
#ifdef HAVE_OPENSSL
        In g = in_open(&m, 0x30, NULL);
        const long long mid = in_int(&g);
        in_int(&g);
        In fl = in_open(&g, SNMP_TEXT, NULL);
        const int flags = !fl.bad && fl.p < fl.end ? *fl.p : 0;
        In sec = in_open(&m, SNMP_TEXT, NULL), u = in_open(&sec, 0x30, NULL), eng = in_open(&u, SNMP_TEXT, NULL);
        const long long boots = in_int(&u), now = in_int(&u);
        in_open(&u, SNMP_TEXT, NULL);
        In mac = in_open(&u, SNMP_TEXT, NULL), salt = in_open(&u, SNMP_TEXT, NULL);
        if (m.bad || g.bad || u.bad || sec.bad || mid != id) return 0;
        const int known = s->engine_len > 0;
        if (known && (flags & 1)) {
            /* The signature is made with zeros in its own place. */
            uint8_t got[24], want[64];
            unsigned wn = 0;
            const int ml = mac_len(s);
            if (mac.end - mac.p != ml) return 0;
            memcpy(got, mac.p, (size_t)ml);
            memset(b + (mac.p - b), 0, (size_t)ml);
            if (!HMAC(md_of(s), s->auth_key, s->key_len, b, (size_t)n, want, &wn) || CRYPTO_memcmp(got, want, (size_t)ml)) return 0;
        }
        if (!known || (flags & 1)) {
            const int el = (int)(eng.end - eng.p);
            if (!known) {
                if (el < 5 || el > (int)sizeof(s->engine)) return fail(s, "The switch does not say who it is");
                memcpy(s->engine, eng.p, (size_t)el);
                s->engine_len = el;
            }
            s->boots = (uint32_t)boots;
            s->time = (uint32_t)now;
            s->time_at = time(NULL);
        }
        if (flags & 2) {
            In sealed = in_open(&m, SNMP_TEXT, NULL);
            if (sealed.bad || salt.end - salt.p != 8 || aes_cfb(s, 0, (uint32_t)boots, (uint32_t)now, salt.p, sealed.p, (int)(sealed.end - sealed.p), plain) != 0) return 0;
            m = (In){plain, plain + (sealed.end - sealed.p), 0};
        }
        In scoped = in_open(&m, 0x30, NULL);
        in_open(&scoped, SNMP_TEXT, NULL);
        in_open(&scoped, SNMP_TEXT, NULL);
        pdu = scoped;
        /* Only complaints may come without a signature. */
        if (known && !(flags & 1) && !pdu.bad && pdu.p < pdu.end && *pdu.p != REPORT) return 0;
#else
        return 0;
#endif
    } else return 0;
    In body = in_open(&pdu, -1, pdu_type);
    const long long rid = in_int(&body);
    *status = (int)in_int(&body);
    in_int(&body);
    *vars = in_open(&body, 0x30, NULL);
    if (body.bad || vars->bad) return 0;
    return *pdu_type == REPORT || (*pdu_type == RESPONSE && rid == id);
}

static int next_var(In *vars, SnmpVar *v) {
    if (vars->p >= vars->end) return 0;
    In pair = in_open(vars, 0x30, NULL), name = in_open(&pair, SNMP_IS_OID, NULL);
    int tag = 0;
    In val = in_open(&pair, -1, &tag);
    memset(v, 0, sizeof(*v));
    if (pair.bad || name.bad || val.bad || in_oid(&name, &v->oid) != 0) return 0;
    v->type = tag == 0x81 || tag == 0x82 || tag == 5 ? SNMP_NOTHING : tag;
    if (tag == SNMP_TEXT || tag == SNMP_IP) {
        v->len = (int)(val.end - val.p) < 255 ? (int)(val.end - val.p) : 255;
        memcpy(v->text, val.p, (size_t)v->len);
    } else if (tag == SNMP_IS_OID) in_oid(&val, &v->ref);
    else v->num = in_num(&val, tag == SNMP_NUMBER);
    return 1;
}

static const char *report_says(const In *vars) {
    In c = *vars;
    SnmpVar v;
    if (!next_var(&c, &v) || v.oid.n < 10) return "The switch refuses the question";
    /* 1.3.6.1.6.3.15.1.1.N.0 */
    switch (v.oid.id[9]) {
        case 1: return "The switch does not support this security level. Check whether the user has encryption";
        case 2: return NULL;                                        /* its clock: ask again with the new time */
        case 3: return "The switch does not know this user";
        case 4: return NULL;
        case 5: return "Wrong password for this user";
        case 6: return "Wrong password for the encryption";
        default: return "The switch refuses the question";
    }
}

static const char *status_says(int st) {
    switch (st) {
        case 2: return "There is no such value";
        case 6: case 16: return "These credentials may not do that";
        case 4: case 17: return "This switch does not allow SNMP to change it";
        default: return NULL;
    }
}

static int ask(SnmpSession *s, const Ask *q, uint8_t *in, uint8_t *plain, In *vars) {
    Out *o = malloc(sizeof(*o));
    int rc = -1, clock_tries = 0;
    s->refused = 0;
    fail(s, "No answer. Check the address, that SNMP is on, and that this computer may ask");
    for (int tries = 0; o && tries < 3 && rc < 0; tries++) {
        const int32_t id = s->id = s->id % 0x7ffffff0 + 1;
        if (put_message(s, o, q, id) != 0) { fail(s, "The question could not be written"); break; }
        if (send(s->fd, o->b + o->at, (size_t)(PACKET - o->at), 0) < 0 && errno != ECONNREFUSED) { snprintf(s->err, sizeof(s->err), "%s", strerror(errno)); continue; }
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &t1);
            const int left = s->t.timeout_ms - (int)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
            struct pollfd p = {.fd = s->fd, .events = POLLIN};
            if (left <= 0 || poll(&p, 1, left) <= 0) break;
            const ssize_t n = recv(s->fd, in, PACKET, 0);
            if (n <= 0) { if (errno == ECONNREFUSED) { fail(s, "Nothing listens there: SNMP is off on this device"); break; } continue; }
            int type = 0, status = 0;
            const int known = s->engine_len > 0, ours = take_message(s, in, (int)n, id, plain, &type, &status, vars);
            if (ours < 0) goto done;
            if (!ours) continue;
            if (type == REPORT) {
                if (s->t.version == 3 && !known) { rc = 0; break; }
                const char *why = report_says(vars);
                if (why) { fail(s, why); goto done; }
                if (clock_tries++ < 2) tries--;
                break;
            }
            if (status) {
                s->refused = 1;
                const char *why = status_says(status);
                if (why) fail(s, why); else snprintf(s->err, sizeof(s->err), "The switch answers with error %d", status);
                goto done;
            }
            rc = 0;
            break;
        }
    }
done:
    free(o);
    if (rc == 0) s->err[0] = 0;
    return rc;
}

SnmpSession *snmp_open(const SnmpTarget *t, char *err, size_t err_len) {
    SnmpSession *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->t = *t;
    s->fd = -1;
    if (!s->t.port) s->t.port = 161;
    if (!s->t.timeout_ms) s->t.timeout_ms = 1500;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    s->id = (int32_t)((ts.tv_nsec ^ ts.tv_sec) & 0x3fffffff);
    const char *why = NULL;
    struct addrinfo hint = {.ai_socktype = SOCK_DGRAM, .ai_family = AF_UNSPEC}, *ai = NULL;
    char port[8];
    snprintf(port, sizeof(port), "%d", s->t.port);
    if (getaddrinfo(s->t.host, port, &hint, &ai) != 0 || !ai) why = "There is no such address";
    else if ((s->fd = socket(ai->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0 || connect(s->fd, ai->ai_addr, ai->ai_addrlen) != 0) why = strerror(errno);
    if (ai) freeaddrinfo(ai);
#ifdef HAVE_OPENSSL
    if (!why && s->t.version == 3) {
        if (!s->t.user[0] || strlen(s->t.auth_pass) < 8 || (s->t.priv_pass[0] && strlen(s->t.priv_pass) < 8)) why = "A user and passwords of at least 8 characters are needed";
        else {
            uint8_t *in = malloc(PACKET), *plain = malloc(PACKET);
            In vars;
            const Ask who = {.type = GET};
            if (!in || !plain || ask(s, &who, in, plain, &vars) != 0) why = s->err[0] ? s->err : "Out of memory";
            else if ((s->key_len = key_of(s, s->t.auth_pass, s->auth_key)) < 0 || (s->t.priv_pass[0] && key_of(s, s->t.priv_pass, s->priv_key) < 0)) why = "The key could not be made";
            free(in);
            free(plain);
        }
    }
#else
    if (!why && s->t.version == 3) why = "This build has no encryption, so no SNMP version 3";
#endif
    if (why) {
        if (err) snprintf(err, err_len, "%s", why);
        snmp_close(s);
        return NULL;
    }
    return s;
}

void snmp_close(SnmpSession *s) {
    if (!s) return;
    if (s->fd >= 0) close(s->fd);
#ifdef HAVE_OPENSSL
    OPENSSL_cleanse(s, sizeof(*s));
#endif
    free(s);
}

const char *snmp_error(const SnmpSession *s) { return s->err; }
int snmp_refused(const SnmpSession *s) { return s->refused; }

static int one(SnmpSession *s, const Ask *q, SnmpVar *out) {
    uint8_t *in = malloc(PACKET), *plain = malloc(PACKET);
    In vars;
    SnmpVar v;
    int rc = in && plain ? ask(s, q, in, plain, &vars) : fail(s, "Out of memory");
    if (rc == 0 && !next_var(&vars, &v)) rc = fail(s, "The answer cannot be read");
    if (rc == 0 && out) *out = v;
    free(in);
    free(plain);
    return rc;
}

int snmp_get(SnmpSession *s, const char *oid, SnmpVar *out) {
    SnmpOid o;
    if (snmp_oid_parse(oid, &o) != 0) return fail(s, "That is no address of a value");
    return one(s, &(Ask){.type = GET, .oid = &o}, out);
}

int snmp_set_number(SnmpSession *s, const char *oid, int type, long long value) {
    SnmpOid o;
    if (snmp_oid_parse(oid, &o) != 0) return fail(s, "That is no address of a value");
    return one(s, &(Ask){.type = SET, .oid = &o, .value_type = type, .value = value}, NULL);
}

static int below(const SnmpOid *o, const SnmpOid *root) { return o->n > root->n && !memcmp(o->id, root->id, (size_t)root->n * sizeof(root->id[0])); }
static int after(const SnmpOid *a, const SnmpOid *b) {
    for (int i = 0; i < a->n && i < b->n; i++) if (a->id[i] != b->id[i]) return a->id[i] > b->id[i];
    return a->n > b->n;
}

int snmp_walk(SnmpSession *s, const char *root_text, int max, int (*each)(const SnmpVar *v, void *arg), void *arg) {
    SnmpOid root, at;
    if (snmp_oid_parse(root_text, &root) != 0) return fail(s, "That is no address of a table");
    uint8_t *in = malloc(PACKET), *plain = malloc(PACKET);
    int n = 0, going = in && plain;
    if (!going) n = fail(s, "Out of memory");
    for (at = root; going;) {
        In vars;
        SnmpVar v;
        if (ask(s, &(Ask){.type = GETBULK, .b = 25, .oid = &at}, in, plain, &vars) != 0) { n = -1; break; }
        int got = 0;
        while (going && next_var(&vars, &v)) {
            /* The end of the table. An agent that goes round in circles ends here, too. */
            if (v.type == SNMP_NOTHING || !below(&v.oid, &root) || !after(&v.oid, &at)) { going = 0; break; }
            at = v.oid;
            got++;
            n++;
            if (!each(&v, arg) || n >= max) going = 0;
        }
        if (!got) going = 0;
    }
    free(in);
    free(plain);
    return n;
}
