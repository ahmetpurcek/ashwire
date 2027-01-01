/*
 * warden_sig.c — Sprint 2: WARDEN gelismis imza / tespit motoru
 *
 *  - Tam payload (16 KB'a kadar) + Aho-Corasick coklu desen eslestirme
 *  - HTTP normalizasyonu (URL decode x2, path normalize, lowercase)
 *  - Harici kural dosyalari (Suricata alt kumesi) + IOC yukleyici
 *  - TLS ClientHello -> JA3 / JA4 / SNI + bilinen kotu JA3 listesi
 *  - C2 beaconing (periyodiklik / varyasyon katsayisi)
 *  - Responder (LLMNR/NBT-NS/mDNS) zehirleme + SMB admin share tespiti
 *
 * Tamamen eklemelidir: mevcut warden kurallari/API'leri degismez.
 */
#include "device_addr.h"
#include "warden_sig.h"
#include "warden_gate.h"
#include "slot_index.h"
#include "behavior.h"
#include "app_config.h"
#include "threat_intel.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdint.h>
#include <stdarg.h>
#include <limits.h>
#include <math.h>
#include <dirent.h>
#include <pthread.h>
#ifdef HAVE_PCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#else
#include <regex.h>
#endif
#include <arpa/inet.h>
#include <time.h>

/* ==================================================================
 *  KILIT (WARDEN v4): pthread_rwlock_t — concurrent lock-free readers
 *  for AC/IOC/rule scanning, exclusive write lock for reload/rebuild.
 * ================================================================== */

static pthread_rwlock_t g_ws_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t  g_ws_state_lock = PTHREAD_MUTEX_INITIALIZER;
static int              g_ws_sandbox = 0;
static time_t           g_ws_virtual_ts = 0;

void wardensig_set_virtual_clock(time_t ts) {
    pthread_mutex_lock(&g_ws_state_lock);
    g_ws_virtual_ts = ts > 0 ? ts : 0;
    pthread_mutex_unlock(&g_ws_state_lock);
}

static time_t ws_now_sec(void) {
    pthread_mutex_lock(&g_ws_state_lock);
    time_t v = g_ws_virtual_ts;
    pthread_mutex_unlock(&g_ws_state_lock);
    return v > 0 ? v : time(NULL);
}

void wardensig_lock(void) {
    pthread_rwlock_wrlock(&g_ws_rwlock);
}

void wardensig_unlock(void) {
    pthread_rwlock_unlock(&g_ws_rwlock);
}

static void ws_rdlock(void) {
    pthread_rwlock_rdlock(&g_ws_rwlock);
}

static void ws_rdunlock(void) {
    pthread_rwlock_unlock(&g_ws_rwlock);
}

/* ==================================================================
 *  Kucuk yardimcilar
 * ================================================================== */

static uint16_t ws_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void ws_lower_copy(char *dst, size_t dstlen, const char *src) {
    if (!dst || dstlen == 0) return;
    size_t i = 0;
    if (src) for (; src[i] && i + 1 < dstlen; i++) dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = 0;
}

static void ws_sb_add(char *buf, size_t cap, size_t *used, const char *fmt, ...) {
    if (!buf || cap == 0 || !used || *used >= cap - 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n > 0) {
        *used += (size_t)n;
        if (*used > cap - 1) *used = cap - 1;
    }
}

static int ws_mem_ci(const uint8_t *p, int n, const char *s) {
    int sl = (int)strlen(s);
    if (sl <= 0 || n < sl) return 0;
    for (int i = 0; i + sl <= n; i++) {
        int k = 0;
        while (k < sl &&
               tolower((unsigned char)p[i + k]) == tolower((unsigned char)s[k])) k++;
        if (k == sl) return 1;
    }
    return 0;
}

static int ws_mem_ci_utf16(const uint8_t *p, int n, const char *s) {
    int sl = (int)strlen(s);
    if (sl <= 0 || n < sl * 2) return 0;
    for (int i = 0; i + sl * 2 <= n; i++) {
        int k = 0;
        while (k < sl && p[i + 2 * k] &&
               tolower((unsigned char)p[i + 2 * k]) == tolower((unsigned char)s[k]) &&
               p[i + 2 * k + 1] == 0) k++;
        if (k == sl) return 1;
    }
    return 0;
}

static int ws_has_suffix(const char *s, const char *suf) {
    size_t a = strlen(s), b = strlen(suf);
    return a > b && strcmp(s + a - b, suf) == 0;
}

static char *ws_trim(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n')) s[--n] = 0;
    return s;
}

/* ==================================================================
 *  MD5 + SHA-256 (bagimsiz; OpenSSL zorunlu degil)
 * ================================================================== */

static uint32_t ws_rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t ws_rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void ws_md5_hex(const uint8_t *data, size_t len, char out[33]) {
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };
    static const int S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    uint32_t h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
    size_t total = ((len + 8) / 64 + 1) * 64;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) { memcpy(out, "00000000000000000000000000000000", 33); return; }
    if (len) memcpy(buf, data, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[total - 8 + i] = (uint8_t)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t M[16];
        for (int i = 0; i < 16; i++)
            M[i] = (uint32_t)buf[off + i * 4] |
                   ((uint32_t)buf[off + i * 4 + 1] << 8) |
                   ((uint32_t)buf[off + i * 4 + 2] << 16) |
                   ((uint32_t)buf[off + i * 4 + 3] << 24);
        uint32_t A = h0, B = h1, C = h2, D = h3;
        for (int i = 0; i < 64; i++) {
            uint32_t F; int g;
            if (i < 16)      { F = (B & C) | (~B & D);          g = i; }
            else if (i < 32) { F = (D & B) | (~D & C);          g = (5 * i + 1) & 15; }
            else if (i < 48) { F = B ^ C ^ D;                   g = (3 * i + 5) & 15; }
            else             { F = C ^ (B | ~D);                g = (7 * i) & 15; }
            uint32_t tmp = D;
            D = C; C = B;
            B = B + ws_rotl32(A + F + K[i] + M[g], S[i]);
            A = tmp;
        }
        h0 += A; h1 += B; h2 += C; h3 += D;
    }
    free(buf);
    uint32_t H[4] = { h0, h1, h2, h3 };
    static const char hx[] = "0123456789abcdef";
    char *o = out;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) {
            uint8_t b = (uint8_t)(H[i] >> (8 * j));
            *o++ = hx[b >> 4]; *o++ = hx[b & 0x0F];
        }
    *o = 0;
}

static void ws_sha256_hex(const uint8_t *data, size_t len, char out[65]) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    size_t total = ((len + 9 + 63) / 64) * 64;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) { memcpy(out, "0000000000000000", 17); return; }
    if (len) memcpy(buf, data, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (uint8_t)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)buf[off + i * 4] << 24) |
                   ((uint32_t)buf[off + i * 4 + 1] << 16) |
                   ((uint32_t)buf[off + i * 4 + 2] << 8) |
                   (uint32_t)buf[off + i * 4 + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ws_rotr32(w[i - 15], 7) ^ ws_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ws_rotr32(w[i - 2], 17) ^ ws_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ws_rotr32(e, 6) ^ ws_rotr32(e, 11) ^ ws_rotr32(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = ws_rotr32(a, 2) ^ ws_rotr32(a, 13) ^ ws_rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    free(buf);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++) {
            uint8_t b = (uint8_t)(h[i] >> (24 - 8 * j));
            out[i * 8 + j * 2] = hx[b >> 4];
            out[i * 8 + j * 2 + 1] = hx[b & 0x0F];
        }
    out[64] = 0;
}

/* ==================================================================
 *  AHO-CORASICK COKLU DESEN MOTORU (WARDEN v4: 65K+ patterns, dynamic
 *  node/edge growth, zero-malloc hot scan path, rwlock concurrency)
 * ================================================================== */

#define AC_HARD_CAP 524288

typedef struct {
    char *needle;
    int   len;
    int   tag;
} WsPattern;

typedef struct {
    int first_edge;
    int fail;
    int out;        /* g_outs zincir basi */
} ACNode;

typedef struct {
    unsigned char ch;
    int to;
    int next;
} ACEdge;

typedef struct {
    int pat;
    int next;
} ACOut;

/* One automaton. Two exist: one for payload bytes, one for the short texts the
 * engine already took apart (DNS names, SNI, certificates, JA3...), because two
 * thirds of the public rules look only at those. */
typedef struct {
    WsPattern *pat;
    ACNode    *nodes;
    ACEdge    *edges;
    ACOut     *outs;
    int pat_cap, pat_count, node_cap, edge_cap, out_cap;
    int node_count, edge_count, out_count;
    int built;
    int root[256];     /* children of node 0, -1 = none: almost every byte starts there */
} WsAc;

static WsAc g_ac;
static WsAc g_mac;                /* names and fingerprints; tag = rule index */
static int *g_loose = NULL;       /* rules with no text to search for: pcre or length only */
static int  g_loose_count = 0;
static int  g_meta_ready = 0;

static void ac_reset(WsAc *a) {
    for (int i = 0; i < a->pat_count; i++) {
        free(a->pat[i].needle);
        a->pat[i].needle = NULL;
    }
    free(a->pat);   a->pat   = NULL; a->pat_cap  = 0; a->pat_count  = 0;
    free(a->nodes); a->nodes = NULL; a->node_cap = 0; a->node_count = 0;
    free(a->edges); a->edges = NULL; a->edge_cap = 0; a->edge_count = 0;
    free(a->outs);  a->outs  = NULL; a->out_cap  = 0; a->out_count  = 0;
    a->built = 0;
}

static int ac_add(WsAc *a, const uint8_t *bytes, int len, int tag) {
    if (!bytes || len <= 0) return -1;
    if (a->pat_count >= WARDENSIG_MAX_PATTERNS) return -1;
    if (a->pat_count >= a->pat_cap) {
        int ncap = a->pat_cap ? a->pat_cap * 2 : 256;
        if (ncap > WARDENSIG_MAX_PATTERNS) ncap = WARDENSIG_MAX_PATTERNS;
        WsPattern *np = (WsPattern *)realloc(a->pat, (size_t)ncap * sizeof(WsPattern));
        if (!np) return -1;
        a->pat = np;
        a->pat_cap = ncap;
    }
    if (len > 255) len = 255;
    char *cp = (char *)malloc((size_t)len + 1);
    if (!cp) return -1;
    for (int i = 0; i < len; i++) cp[i] = (char)tolower((unsigned char)bytes[i]);
    cp[len] = 0;
    a->pat[a->pat_count].needle = cp;
    a->pat[a->pat_count].len = len;
    a->pat[a->pat_count].tag = tag;
    a->built = 0;
    return a->pat_count++;
}

int wardensig_ac_add_bytes(const uint8_t *bytes, int len, int tag) {
    return ac_add(&g_ac, bytes, len, tag);
}

int wardensig_ac_add(const char *needle, int tag) {
    if (!needle || !needle[0]) return -1;
    return wardensig_ac_add_bytes((const uint8_t *)needle, (int)strlen(needle), tag);
}

static inline int ac_find_child(const WsAc *a, int node, unsigned char c) {
    if (node == 0) return a->root[c];
    if (!a->nodes || node < 0 || node >= a->node_count) return -1;
    for (int e = a->nodes[node].first_edge; e >= 0; e = a->edges[e].next)
        if (a->edges[e].ch == c) return a->edges[e].to;
    return -1;
}

static int ac_ensure_node_edge(WsAc *a) {
    if (a->node_count >= a->node_cap) {
        if (a->node_cap >= AC_HARD_CAP) return -1;
        int ncap = a->node_cap ? a->node_cap * 2 : 4096;
        if (ncap > AC_HARD_CAP) ncap = AC_HARD_CAP;
        ACNode *nn = (ACNode *)realloc(a->nodes, (size_t)ncap * sizeof(ACNode));
        if (!nn) return -1;
        a->nodes = nn;
        a->node_cap = ncap;
    }
    if (a->edge_count >= a->edge_cap) {
        if (a->edge_cap >= AC_HARD_CAP) return -1;
        int ecap = a->edge_cap ? a->edge_cap * 2 : 4096;
        if (ecap > AC_HARD_CAP) ecap = AC_HARD_CAP;
        ACEdge *ne = (ACEdge *)realloc(a->edges, (size_t)ecap * sizeof(ACEdge));
        if (!ne) return -1;
        a->edges = ne;
        a->edge_cap = ecap;
    }
    return 0;
}

static int ac_add_child(WsAc *a, int node, unsigned char c) {
    int found = ac_find_child(a, node, c);
    if (found >= 0) return found;
    if (ac_ensure_node_edge(a) != 0) return -1;
    int nn = a->node_count++;
    a->nodes[nn].first_edge = -1;
    a->nodes[nn].fail = 0;
    a->nodes[nn].out = -1;
    int ee = a->edge_count++;
    a->edges[ee].ch = c;
    a->edges[ee].to = nn;
    a->edges[ee].next = a->nodes[node].first_edge;
    a->nodes[node].first_edge = ee;
    if (node == 0) a->root[c] = nn;
    return nn;
}

static int ac_build(WsAc *a) {
    a->built = 0;
    if (a->node_cap < 4096) {
        ACNode *nn = (ACNode *)realloc(a->nodes, 4096 * sizeof(ACNode));
        if (!nn) return -1;
        a->nodes = nn; a->node_cap = 4096;
    }
    if (a->edge_cap < 4096) {
        ACEdge *ne = (ACEdge *)realloc(a->edges, 4096 * sizeof(ACEdge));
        if (!ne) return -1;
        a->edges = ne; a->edge_cap = 4096;
    }
    int need_outs = a->pat_count > 64 ? a->pat_count : 64;
    if (a->out_cap < need_outs) {
        ACOut *no = (ACOut *)realloc(a->outs, (size_t)need_outs * sizeof(ACOut));
        if (!no) return -1;
        a->outs = no; a->out_cap = need_outs;
    }
    for (int c = 0; c < 256; c++) a->root[c] = -1;
    a->node_count = 1;
    a->edge_count = 0;
    a->out_count = 0;
    a->nodes[0].first_edge = -1;
    a->nodes[0].fail = 0;
    a->nodes[0].out = -1;

    for (int i = 0; i < a->pat_count; i++) {
        int node = 0;
        int failed = 0;
        for (int k = 0; k < a->pat[i].len; k++) {
            int nx = ac_add_child(a, node, (unsigned char)a->pat[i].needle[k]);
            if (nx < 0) { failed = 1; break; }
            node = nx;
        }
        if (!failed && a->out_count < a->out_cap) {
            int oi = a->out_count++;
            a->outs[oi].pat = i;
            a->outs[oi].next = a->nodes[node].out;
            a->nodes[node].out = oi;
        }
    }
    int *q = (int *)malloc(sizeof(int) * (size_t)a->node_count);
    if (!q) return -1;
    int qh = 0, qt = 0;
    for (int e = a->nodes[0].first_edge; e >= 0; e = a->edges[e].next) {
        int u = a->edges[e].to;
        a->nodes[u].fail = 0;
        if (qt < a->node_count) q[qt++] = u;
    }
    while (qh < qt) {
        int r = q[qh++];
        for (int e = a->nodes[r].first_edge; e >= 0; e = a->edges[e].next) {
            unsigned char c = a->edges[e].ch;
            int u = a->edges[e].to;
            int f = a->nodes[r].fail;
            int v = ac_find_child(a, f, c);
            while (f > 0 && v < 0) { f = a->nodes[f].fail; v = ac_find_child(a, f, c); }
            a->nodes[u].fail = (v >= 0 && v != u) ? v : 0;
            if (qt < a->node_count) q[qt++] = u;
        }
    }
    free(q);
    a->built = 1;
    return a->pat_count;
}

static __thread uint8_t g_ac_tls_low[16384];

/* Caller holds the read lock. Appends to the `cnt` matches already in `out`. */
static int ac_scan(const WsAc *a, const uint8_t *p, int n, WardensigMatch *out, int cnt, int max_out) {
    if (!a->built || !a->nodes) return cnt;
    uint8_t *heap_low = NULL;
    uint8_t *low = g_ac_tls_low;
    if (n > (int)sizeof(g_ac_tls_low)) {
        heap_low = (uint8_t *)malloc((size_t)n);
        if (!heap_low) return cnt;
        low = heap_low;
    }
    for (int i = 0; i < n; i++) low[i] = (uint8_t)tolower((unsigned char)p[i]);
    int state = 0;
    for (int i = 0; i < n && cnt < max_out; i++) {
        unsigned char c = low[i];
        int nx = ac_find_child(a, state, c);
        while (state > 0 && nx < 0) {
            state = a->nodes[state].fail;
            nx = ac_find_child(a, state, c);
        }
        state = (nx >= 0) ? nx : 0;
        int st = state;
        while (st >= 0) {
            for (int o = a->nodes[st].out; o >= 0; o = a->outs[o].next) {
                int pat = a->outs[o].pat;
                int tag = a->pat[pat].tag;
                int dup = 0;
                for (int k = 0; k < cnt; k++)
                    if (out[k].tag == tag) { dup = 1; break; }
                if (dup) continue;
                if (cnt >= max_out) break;
                out[cnt].tag = tag;
                out[cnt].len = a->pat[pat].len;
                out[cnt].pos = i - a->pat[pat].len + 1;
                cnt++;
            }
            if (st == 0) break;
            st = a->nodes[st].fail;
        }
    }
    free(heap_low);
    return cnt;
}

void wardensig_ac_reset(void) { ac_reset(&g_ac); }
int  wardensig_ac_build(void) { return ac_build(&g_ac); }

int wardensig_ac_scan_ci(const uint8_t *p, int n, WardensigMatch *out, int max_out) {
    if (!p || n <= 0 || !out || max_out <= 0) return 0;
    ws_rdlock();
    if (!g_ac.built && g_ac.pat_count > 0) {
        ws_rdunlock();
        wardensig_lock();
        if (!g_ac.built && g_ac.pat_count > 0) ac_build(&g_ac);
        wardensig_unlock();
        ws_rdlock();
    }
    int cnt = ac_scan(&g_ac, p, n, out, 0, max_out);
    ws_rdunlock();
    return cnt;
}

/* ==================================================================
 *  HARICI KURAL DOSYALARI (Tam Suricata Baslik + Coklu Content + Hex + Flow + PCRE)
 *    alert <proto> <src_ip> <src_port> (->|<>) <dst_ip> <dst_port>
 *      (msg:"..."; flow:to_server,established; content:"..."; nocase;
 *       content:"|de ad|"; distance:0; within:32; pcre:"/.../i";
 *       classtype:...; sid:...;)
 * ================================================================== */

#define WS_MAX_EXT_RULES     65536
#define WS_MAX_RULE_CONTENTS 8
#define WS_MAX_RULE_ADDRS    8
#define WS_MAX_RULE_PORTS    12
#define WS_MAX_RULE_FLOWBITS 4
#define WS_MAX_RULE_LENCHKS  4
#define WS_MAX_RULE_BYTEOPS  4

enum {
    WS_PROTO_ANY  = 0,
    WS_PROTO_TCP  = 1,
    WS_PROTO_UDP  = 2,
    WS_PROTO_ICMP = 3,
    WS_PROTO_HTTP = 4,
    WS_PROTO_TLS  = 5,
    WS_PROTO_DNS  = 6,
    WS_PROTO_SMB  = 7,
    WS_PROTO_SSH  = 8
};

enum {
    WS_ADDR_ANY = 0,
    WS_ADDR_HOME_NET,
    WS_ADDR_EXTERNAL_NET,
    WS_ADDR_CIDR
};

enum {
    WS_BUF_PAYLOAD         = 0,
    WS_BUF_HTTP_URI        = 1,
    WS_BUF_HTTP_HEADER     = 2,
    WS_BUF_HTTP_METHOD     = 3,
    WS_BUF_TLS_SNI         = 4,
    WS_BUF_DNS_QUERY       = 5,
    WS_BUF_HTTP_HOST       = 6,
    WS_BUF_HTTP_UA         = 7,
    WS_BUF_HTTP_STAT_CODE  = 8,
    WS_BUF_HTTP_REQ_BODY   = 9,
    WS_BUF_HTTP_RESP_BODY  = 10,
    WS_BUF_JA3             = 11,
    WS_BUF_JA4             = 12,
    WS_BUF_TLS_CERT_SUBJ   = 13,
    WS_BUF_TLS_CERT_ISSUER = 14,
    WS_BUF_TLS_CERT_FP     = 15,
    WS_BUF_SSH_HASSH       = 16,
    WS_BUF_HTTP_HDR_NAMES  = 17,
    WS_BUF_HTTP_REQ_LINE   = 18,
    WS_BUF_HTTP_ONE_HDR    = 32,     /* + index into g_one_hdr */
    WS_BUF_DOT             = 0x100   /* flag: with a dot put in front (dotprefix) */
};

/* Sticky buffers that are simply the value of one header */
static const struct { const char *keyword, *header, *or_header; } g_one_hdr[] = {
    {"http.content_type", "content-type", NULL}, {"http.cookie", "cookie", "set-cookie"},
    {"http.connection", "connection", NULL},     {"http.accept", "accept", NULL},
    {"http.accept_enc", "accept-encoding", NULL}, {"http.accept_lang", "accept-language", NULL},
    {"http.content_len", "content-length", NULL}, {"http.referer", "referer", NULL},
    {"http.server", "server", NULL},              {"http.location", "location", NULL},
};
#define WS_ONE_HDR_N (int)(sizeof(g_one_hdr) / sizeof(g_one_hdr[0]))

static int ws_buf_is_meta(int b) {
    b &= ~WS_BUF_DOT;
    return (b == WS_BUF_TLS_SNI || b == WS_BUF_DNS_QUERY ||
            b == WS_BUF_JA3 || b == WS_BUF_JA4 ||
            b == WS_BUF_TLS_CERT_SUBJ || b == WS_BUF_TLS_CERT_ISSUER ||
            b == WS_BUF_TLS_CERT_FP || b == WS_BUF_SSH_HASSH);
}

enum {
    WS_FB_NONE = 0,
    WS_FB_SET,
    WS_FB_ISSET,
    WS_FB_ISNOTSET,
    WS_FB_UNSET,
    WS_FB_TOGGLE
};

typedef struct {
    int      op;
    uint64_t hash;
} WsFlowbitOp;

enum {
    WS_LC_NONE = 0,
    WS_LC_EQ,
    WS_LC_LT,
    WS_LC_GT,
    WS_LC_LTE,
    WS_LC_GTE,
    WS_LC_RANGE,
    WS_LC_NEQ
};

typedef struct {
    int kind;   /* 1=dsize, 2=urilen, 3=bsize */
    int buf;    /* for bsize */
    int op;     /* WS_LC_* */
    int lo;
    int hi;
} WsLenCheck;

enum {
    WS_BOP_ISDATAAT = 1,
    WS_BOP_BYTETEST = 2,
    WS_BOP_BYTEJUMP = 3
};

typedef struct {
    int      kind;
    int      after_content; /* -1 = before content, or clause index */
    int      buf;
    int      negated;
    int      relative;
    int      little_endian;
    int      is_string;
    int      str_base;      /* 10 or 16 */
    int      nbytes;
    int      cmp_op;        /* 1='=', 2='!=', 3='<', 4='>', 5='<=', 6='>=', 7='&', 8='^' */
    uint32_t value;
    int      offset;
    int      multiplier;
    int      post_offset;
} WsByteOp;

typedef struct {
    int      kind;
    int      negated;
    uint32_t net_host;   /* host byte order */
    uint32_t mask_host;
} WsAddrItem;

typedef struct {
    int        any;
    int        negated;
    int        count;
    WsAddrItem items[WS_MAX_RULE_ADDRS];
} WsAddrSpec;

typedef struct {
    uint16_t lo;
    uint16_t hi;
    int      negated;
} WsPortRange;

typedef struct {
    int         any;
    int         negated;
    int         count;
    WsPortRange ranges[WS_MAX_RULE_PORTS];
} WsPortSpec;

typedef struct {
    uint8_t bytes[128];
    int     len;
    int     nocase;
    int     negated;
    int     endswith;
    int     depth;      /* -1 = unset */
    int     offset;     /* -1 = unset */
    int     distance;   /* INT_MIN = unset */
    int     within;     /* -1 = unset */
    int     buf;        /* WS_BUF_* */
} WsContentClause;

typedef struct {
    char            sig[64];
    char            sev[16];
    double          score;
    uint32_t        sid;
    char            mitre_tactic[32];
    char            mitre_id[16];
    int             proto;
    WsAddrSpec      src_ip;
    WsPortSpec      src_port;
    int             bidir;        /* 0 = ->, 1 = <> */
    WsAddrSpec      dst_ip;
    WsPortSpec      dst_port;
    int             flow_to_server;
    int             flow_to_client;
    int             flow_established;
    int             request_only;
    int             enabled;      /* 1 = active, 0 = disabled by admin */
    uint64_t        hits;
    WsContentClause contents[WS_MAX_RULE_CONTENTS];
    int             content_count;
    int             anchor_idx;   /* index in contents[] used for AC prefilter, -1 = meta/pcre only */
    int             uses_meta_buf;/* 1 if any clause targets tls.sni/dns.query/ja3/ja4/cert/hassh */
    WsFlowbitOp     flowbits[WS_MAX_RULE_FLOWBITS];
    int             flowbit_count;
    int             flowbits_noalert;
    WsLenCheck      len_checks[WS_MAX_RULE_LENCHKS];
    int             len_check_count;
    WsByteOp        byte_ops[WS_MAX_RULE_BYTEOPS];
    int             byte_op_count;
    int             df_count;     /* detection_filter / threshold count (0 = unset) */
    int             df_seconds;
    int             df_track_dst; /* 0 = by_src, 1 = by_dst */
    int             df_is_limit;  /* 1 = threshold:type limit (allow first N, suppress excess) */
    int             has_pcre;
#ifdef HAVE_PCRE2
    pcre2_code     *pcre_re;
#else
    regex_t         pcre_re;
#endif
    int             pcre_negated;
    int             pcre_buf;
} WsExtRule;

static WsExtRule *g_ext = NULL;
static int        g_ext_cap = 0;
static int        g_ext_count = 0;
static int        g_ext_skipped = 0;

/* ---- Stateful Flowbits Table (canonical 5-tuple, the least recently used flow goes first, 300s TTL) ---- */
#define WS_FB_MAX_FLOWS 16384
#define WS_FB_MAX_BITS  16
#define WS_FB_TTL       300

typedef struct {
    int      is_ipv6;
    uint8_t  ip_a[16];
    uint8_t  ip_b[16];
    uint16_t port_a;
    uint16_t port_b;
    uint8_t  proto;
    time_t   last_seen;
    uint64_t bits[WS_FB_MAX_BITS];
    int      bit_count;
} WsFlowbitSlot;

static WsFlowbitSlot *g_fb_table;
static SlotIndex      g_fb_ix;
static pthread_mutex_t g_fb_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- Per-rule detection_filter / threshold tracker ---- */
#define WS_DF_MAX 8192
typedef struct {
    uint32_t sid;
    uint32_t ip_hash;
    time_t   win_start;
    int      count;
} WsDfSlot;
static WsDfSlot *g_df_table;
static SlotIndex g_df_ix;
static pthread_mutex_t g_df_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- Rule Overrides (enabled / severity) persisted across reloads ---- */
#define WS_OVR_MAX 512
typedef struct {
    uint32_t sid;
    int      has_enabled;
    int      enabled;
    char     sev[16];
} WsRuleOverride;
static WsRuleOverride g_rule_ovr[WS_OVR_MAX];
static int            g_rule_ovr_count = 0;

static uint64_t ws_fnv1a_ci(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (; s && *s; s++) {
        h ^= (uint64_t)(unsigned char)tolower((unsigned char)*s);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

void wardensig_flowbits_reset(void) {
    pthread_mutex_lock(&g_fb_lock);
    slotidx_clear(&g_fb_ix);
    pthread_mutex_unlock(&g_fb_lock);
    pthread_mutex_lock(&g_df_lock);
    slotidx_clear(&g_df_ix);
    pthread_mutex_unlock(&g_df_lock);
}

static void ws_fb_canonical_key(const WsPktView *pv, int *is6,
                                uint8_t a[16], uint8_t b[16],
                                uint16_t *pa, uint16_t *pb) {
    memset(a, 0, 16);
    memset(b, 0, 16);
    if (pv->is_ipv6 && pv->src_ip6 && pv->dst_ip6) {
        *is6 = 1;
        memcpy(a, pv->src_ip6, 16);
        memcpy(b, pv->dst_ip6, 16);
    } else {
        *is6 = 0;
        uint32_t s = htonl(pv->src_ip), d = htonl(pv->dst_ip);
        memcpy(a, &s, 4);
        memcpy(b, &d, 4);
    }
    *pa = pv->src_port;
    *pb = pv->dst_port;
    int cmp = memcmp(a, b, 16);
    if (cmp > 0 || (cmp == 0 && *pa > *pb)) {
        uint8_t tmp[16];
        memcpy(tmp, a, 16); memcpy(a, b, 16); memcpy(b, tmp, 16);
        uint16_t tp = *pa; *pa = *pb; *pb = tp;
    }
}

static WsFlowbitSlot *ws_fb_find_locked(const WsPktView *pv, int create) {
    int is6 = 0;
    uint8_t a[16], b[16];
    uint16_t pa = 0, pb = 0;
    ws_fb_canonical_key(pv, &is6, a, b, &pa, &pb);
    time_t now = ws_now_sec();
    uint32_t h = slotidx_hash_bytes(slotidx_hash_bytes((uint32_t)pa << 16 | pb, a, 16) ^ pv->proto, b, 16);
    for (int i = slotidx_first(&g_fb_ix, h); i >= 0; i = slotidx_next(&g_fb_ix, i)) {
        WsFlowbitSlot *s = &g_fb_table[i];
        if (s->is_ipv6 != is6 || s->proto != pv->proto || s->port_a != pa || s->port_b != pb ||
            memcmp(s->ip_a, a, 16) != 0 || memcmp(s->ip_b, b, 16) != 0) continue;
        if (now - s->last_seen > WS_FB_TTL) s->bit_count = 0;
        s->last_seen = now;
        slotidx_touch(&g_fb_ix, i);
        return s;
    }
    if (!create) return NULL;
    if (!g_fb_table && !(g_fb_table = calloc(WS_FB_MAX_FLOWS, sizeof(*g_fb_table)))) return NULL;
    if (slotidx_init(&g_fb_ix, WS_FB_MAX_FLOWS) != 0) return NULL;
    WsFlowbitSlot *s = &g_fb_table[slotidx_take(&g_fb_ix, h)];
    memset(s, 0, sizeof(*s));
    s->is_ipv6 = is6;
    memcpy(s->ip_a, a, 16);
    memcpy(s->ip_b, b, 16);
    s->port_a = pa;
    s->port_b = pb;
    s->proto = pv->proto;
    s->last_seen = now;
    return s;
}

static int ws_fb_has_bit(const WsFlowbitSlot *s, uint64_t h) {
    if (!s) return 0;
    for (int i = 0; i < s->bit_count; i++)
        if (s->bits[i] == h) return 1;
    return 0;
}

static int ws_fb_check_pre(const WsExtRule *r, const WsPktView *pv) {
    int need = 0;
    for (int i = 0; i < r->flowbit_count; i++)
        if (r->flowbits[i].op == WS_FB_ISSET || r->flowbits[i].op == WS_FB_ISNOTSET)
            need = 1;
    if (!need) return 1;
    pthread_mutex_lock(&g_fb_lock);
    WsFlowbitSlot *s = ws_fb_find_locked(pv, 0);
    int ok = 1;
    for (int i = 0; i < r->flowbit_count; i++) {
        int op = r->flowbits[i].op;
        if (op == WS_FB_ISSET && !ws_fb_has_bit(s, r->flowbits[i].hash)) { ok = 0; break; }
        if (op == WS_FB_ISNOTSET && ws_fb_has_bit(s, r->flowbits[i].hash)) { ok = 0; break; }
    }
    pthread_mutex_unlock(&g_fb_lock);
    return ok;
}

static void ws_fb_apply_post(const WsExtRule *r, const WsPktView *pv) {
    int need = 0;
    for (int i = 0; i < r->flowbit_count; i++) {
        int op = r->flowbits[i].op;
        if (op == WS_FB_SET || op == WS_FB_UNSET || op == WS_FB_TOGGLE) { need = 1; break; }
    }
    if (!need) return;
    pthread_mutex_lock(&g_fb_lock);
    WsFlowbitSlot *s = ws_fb_find_locked(pv, 1);
    if (s) {
        for (int i = 0; i < r->flowbit_count; i++) {
            int op = r->flowbits[i].op;
            uint64_t h = r->flowbits[i].hash;
            if (op == WS_FB_SET) {
                if (!ws_fb_has_bit(s, h) && s->bit_count < WS_FB_MAX_BITS)
                    s->bits[s->bit_count++] = h;
            } else if (op == WS_FB_UNSET) {
                for (int k = 0; k < s->bit_count; k++) {
                    if (s->bits[k] == h) {
                        s->bits[k] = s->bits[--s->bit_count];
                        break;
                    }
                }
            } else if (op == WS_FB_TOGGLE) {
                int removed = 0;
                for (int k = 0; k < s->bit_count; k++) {
                    if (s->bits[k] == h) {
                        s->bits[k] = s->bits[--s->bit_count];
                        removed = 1;
                        break;
                    }
                }
                if (!removed && s->bit_count < WS_FB_MAX_BITS)
                    s->bits[s->bit_count++] = h;
            }
        }
    }
    pthread_mutex_unlock(&g_fb_lock);
}

static void ws_ext_rule_free(WsExtRule *r) {
    if (r && r->has_pcre) {
#ifdef HAVE_PCRE2
        if (r->pcre_re) pcre2_code_free(r->pcre_re);
        r->pcre_re = NULL;
#else
        regfree(&r->pcre_re);
#endif
        r->has_pcre = 0;
    }
}

void wardensig_rules_clear(void) {
    for (int i = 0; i < g_ext_count; i++) ws_ext_rule_free(&g_ext[i]);
    g_ext_count = 0;
    g_ext_skipped = 0;
    wardensig_flowbits_reset();
    ac_reset(&g_mac);
    g_loose_count = 0;
    g_meta_ready = 0;
}

static int ws_copy_quoted_raw(const char *v, char *out, size_t outlen, int *neg_out) {
    if (neg_out) *neg_out = 0;
    while (*v == ' ' || *v == '\t') v++;
    if (*v == '!') {
        if (neg_out) *neg_out = 1;
        v++;
        while (*v == ' ' || *v == '\t') v++;
    }
    if (*v != '"') return -1;
    v++;
    size_t o = 0;
    while (*v && *v != '"') {
        if (*v == '\\' && (v[1] == '"' || v[1] == '\\' || v[1] == ';')) {
            v++;
            if (o + 1 < outlen) out[o++] = *v;
            v++;
        } else {
            if (o + 1 < outlen) out[o++] = *v;
            v++;
        }
    }
    out[o] = 0;
    return (*v == '"') ? (int)o : -1;
}

/* Decode Suricata content string with mixed ASCII and |de ad be ef| hex blocks */
static int ws_decode_content(const char *raw, uint8_t *out, int outcap) {
    int o = 0;
    int in_hex = 0;
    const char *p = raw;
    while (*p && o < outcap) {
        if (*p == '|') {
            in_hex = !in_hex;
            p++;
            continue;
        }
        if (!in_hex) {
            out[o++] = (uint8_t)*p++;
        } else {
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '|') { in_hex = 0; p++; continue; }
            if (!isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1])) return -1;
            int hi = isdigit((unsigned char)p[0]) ? p[0] - '0' : tolower((unsigned char)p[0]) - 'a' + 10;
            int lo = isdigit((unsigned char)p[1]) ? p[1] - '0' : tolower((unsigned char)p[1]) - 'a' + 10;
            out[o++] = (uint8_t)((hi << 4) | lo);
            p += 2;
        }
    }
    if (in_hex) return -1;
    return o;
}

static void ws_rule_severity(WsExtRule *r, const char *v) {
    char low[32];
    size_t i = 0;
    for (; v[i] && i + 1 < sizeof(low); i++) low[i] = (char)tolower((unsigned char)v[i]);
    low[i] = 0;
    if (strstr(low, "crit") || strstr(low, "kritik")) {
        snprintf(r->sev, sizeof(r->sev), "CRITICAL"); r->score = 0.95;
    } else if (strstr(low, "high") || strstr(low, "yuksek")) {
        snprintf(r->sev, sizeof(r->sev), "HIGH"); r->score = 0.85;
    } else if (strstr(low, "low") || strstr(low, "dusuk")) {
        snprintf(r->sev, sizeof(r->sev), "LOW"); r->score = 0.40;
    } else {
        snprintf(r->sev, sizeof(r->sev), "MEDIUM"); r->score = 0.65;
    }
}

static void ws_classtype_map(WsExtRule *r, const char *ct) {
    char low[64];
    ws_lower_copy(low, sizeof(low), ct);
    if (strstr(low, "trojan") || strstr(low, "command-and-control") || strstr(low, "malware-cnc")) {
        if (r->score < 0.90) { snprintf(r->sev, sizeof(r->sev), "CRITICAL"); r->score = 0.95; }
        if (!r->mitre_id[0]) { snprintf(r->mitre_tactic, sizeof(r->mitre_tactic), "Command and Control"); snprintf(r->mitre_id, sizeof(r->mitre_id), "T1071"); }
    } else if (strstr(low, "attempted-admin") || strstr(low, "successful-admin") || strstr(low, "exploit") || strstr(low, "web-application-attack")) {
        if (r->score < 0.85) { snprintf(r->sev, sizeof(r->sev), "HIGH"); r->score = 0.85; }
        if (!r->mitre_id[0]) { snprintf(r->mitre_tactic, sizeof(r->mitre_tactic), "Initial Access"); snprintf(r->mitre_id, sizeof(r->mitre_id), "T1190"); }
    } else if (strstr(low, "attempted-recon") || strstr(low, "network-scan")) {
        if (!r->mitre_id[0]) { snprintf(r->mitre_tactic, sizeof(r->mitre_tactic), "Reconnaissance"); snprintf(r->mitre_id, sizeof(r->mitre_id), "T1595"); }
    } else if (strstr(low, "credential-theft")) {
        if (r->score < 0.85) { snprintf(r->sev, sizeof(r->sev), "HIGH"); r->score = 0.85; }
        if (!r->mitre_id[0]) { snprintf(r->mitre_tactic, sizeof(r->mitre_tactic), "Credential Access"); snprintf(r->mitre_id, sizeof(r->mitre_id), "T1110"); }
    }
}

static int ws_parse_addr_item(const char *tok, WsAddrItem *out) {
    memset(out, 0, sizeof(*out));
    while (*tok == ' ' || *tok == '\t') tok++;
    if (*tok == '!') { out->negated = 1; tok++; }
    if (strcasecmp(tok, "any") == 0) { out->kind = WS_ADDR_ANY; return 0; }
    if (strcasecmp(tok, "$HOME_NET") == 0 || strcasecmp(tok, "$HTTP_SERVERS") == 0 ||
        strcasecmp(tok, "$SQL_SERVERS") == 0 || strcasecmp(tok, "$DNS_SERVERS") == 0) {
        out->kind = WS_ADDR_HOME_NET; return 0;
    }
    if (strcasecmp(tok, "$EXTERNAL_NET") == 0) {
        out->kind = WS_ADDR_EXTERNAL_NET; return 0;
    }
    char copy[64];
    snprintf(copy, sizeof(copy), "%s", tok);
    char *slash = strchr(copy, '/');
    int bits = 32;
    if (slash) {
        *slash = '\0';
        bits = atoi(slash + 1);
        if (bits < 0 || bits > 32) return -1;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, copy, &a) != 1) return -1;
    out->kind = WS_ADDR_CIDR;
    out->mask_host = (bits == 0) ? 0u : (~0u << (32 - bits));
    out->net_host = ntohl(a.s_addr) & out->mask_host;
    return 0;
}

static int ws_parse_addr_spec(const char *raw, WsAddrSpec *sp) {
    memset(sp, 0, sizeof(*sp));
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", raw);
    char *s = ws_trim(buf);
    if (*s == '!') { sp->negated = 1; s++; }
    if (strcasecmp(s, "any") == 0) { sp->any = 1; return 0; }
    if (*s == '[') {
        s++;
        char *rb = strrchr(s, ']');
        if (!rb) return -1;
        *rb = '\0';
        char *save = NULL;
        for (char *t = strtok_r(s, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            if (sp->count >= WS_MAX_RULE_ADDRS) return -1;
            if (ws_parse_addr_item(ws_trim(t), &sp->items[sp->count]) != 0) return -1;
            sp->count++;
        }
        return sp->count > 0 ? 0 : -1;
    }
    if (ws_parse_addr_item(s, &sp->items[0]) != 0) return -1;
    if (sp->items[0].kind == WS_ADDR_ANY && !sp->items[0].negated && !sp->negated) {
        sp->any = 1;
        return 0;
    }
    sp->count = 1;
    return 0;
}

static int ws_add_port_range(WsPortSpec *sp, uint16_t lo, uint16_t hi, int neg) {
    if (sp->count >= WS_MAX_RULE_PORTS) return -1;
    sp->ranges[sp->count].lo = lo;
    sp->ranges[sp->count].hi = hi;
    sp->ranges[sp->count].negated = neg;
    sp->count++;
    return 0;
}

static int ws_parse_port_token(const char *tok, WsPortSpec *sp) {
    while (*tok == ' ' || *tok == '\t') tok++;
    int neg = 0;
    if (*tok == '!') { neg = 1; tok++; }
    if (strcasecmp(tok, "any") == 0) {
        if (!neg && sp->count == 0) sp->any = 1;
        return 0;
    }
    if (strcasecmp(tok, "$HTTP_PORTS") == 0) {
        static const uint16_t hp[] = { 80, 81, 443, 8000, 8008, 8080, 8081, 8443, 8888 };
        for (unsigned i = 0; i < sizeof(hp) / sizeof(hp[0]); i++)
            if (ws_add_port_range(sp, hp[i], hp[i], neg) != 0) return -1;
        return 0;
    }
    const char *col = strchr(tok, ':');
    if (col) {
        int lo = (col == tok) ? 0 : atoi(tok);
        int hi = (col[1] == '\0') ? 65535 : atoi(col + 1);
        if (lo < 0 || lo > 65535 || hi < 0 || hi > 65535 || lo > hi) return -1;
        return ws_add_port_range(sp, (uint16_t)lo, (uint16_t)hi, neg);
    }
    if (!isdigit((unsigned char)tok[0])) return -1;
    int p = atoi(tok);
    if (p < 0 || p > 65535) return -1;
    return ws_add_port_range(sp, (uint16_t)p, (uint16_t)p, neg);
}

static int ws_parse_port_spec(const char *raw, WsPortSpec *sp) {
    memset(sp, 0, sizeof(*sp));
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", raw);
    char *s = ws_trim(buf);
    if (*s == '!') { sp->negated = 1; s++; }
    if (strcasecmp(s, "any") == 0) { sp->any = 1; return 0; }
    if (*s == '[') {
        s++;
        char *rb = strrchr(s, ']');
        if (!rb) return -1;
        *rb = '\0';
        char *save = NULL;
        for (char *t = strtok_r(s, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            if (ws_parse_port_token(ws_trim(t), sp) != 0) return -1;
        }
        return sp->count > 0 ? 0 : -1;
    }
    return ws_parse_port_token(s, sp);
}

/* Split Suricata rule header respecting [...] lists */
static int ws_split_header(char *hdr, char *toks[7]) {
    int n = 0;
    char *p = hdr;
    while (*p && n < 7) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        toks[n++] = p;
        int depth = 0;
        while (*p) {
            if (*p == '[') depth++;
            else if (*p == ']' && depth > 0) depth--;
            else if ((*p == ' ' || *p == '\t') && depth == 0) { *p++ = '\0'; break; }
            p++;
        }
    }
    return n;
}

/* Split option string on unquoted semicolons */
static char *ws_next_option(char **cursor) {
    char *p = *cursor;
    if (!p || !*p) return NULL;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) { *cursor = p; return NULL; }
    char *start = p;
    int inq = 0;
    while (*p) {
        if (*p == '\\' && inq && p[1]) { p += 2; continue; }
        if (*p == '"') inq = !inq;
        else if (*p == ';' && !inq) {
            *p = '\0';
            *cursor = p + 1;
            return ws_trim(start);
        }
        p++;
    }
    *cursor = p;
    return ws_trim(start);
}

#ifndef HAVE_PCRE2
/* Translate Suricata PCRE syntax (\d, \w, \s, (?:...), \xNN, lazy *?/+?/??, (?i))
 * into POSIX ERE cleanly so ET Open rules work even without libpcre2 installed. */
static int ws_pcre_to_ere(const char *src, char *dst, size_t dstsz, int *extra_cflags) {
    size_t w = 0;
    int in_class = 0;
    const char *p = src;
    while (*p && w + 16 < dstsz) {
        if (!in_class && p[0] == '(' && p[1] == '?') {
            if (p[2] == ':') {
                dst[w++] = '(';
                p += 3;
                continue;
            }
            if (p[2] == '=' || p[2] == '!' || p[2] == '<') {
                return -1; /* lookahead/lookbehind requires PCRE2 */
            }
            /* Inline flags e.g. (?i), (?m), (?s), (?-i) */
            const char *q = p + 2;
            while (*q && *q != ')' && *q != ':') {
                if (*q == 'i' && extra_cflags) *extra_cflags |= REG_ICASE;
                else if (*q == 'm' && extra_cflags) *extra_cflags |= REG_NEWLINE;
                q++;
            }
            if (*q == ')') { p = q + 1; continue; }
            if (*q == ':') { dst[w++] = '('; p = q + 1; continue; }
            return -1;
        }
        if (*p == '\\' && p[1]) {
            char c = p[1];
            const char *rep = NULL;
            if (!in_class) {
                if (c == 'd') rep = "[0-9]";
                else if (c == 'D') rep = "[^0-9]";
                else if (c == 'w') rep = "[A-Za-z0-9_]";
                else if (c == 'W') rep = "[^A-Za-z0-9_]";
                else if (c == 's') rep = "[[:space:]]";
                else if (c == 'S') rep = "[^[:space:]]";
                else if (c == 'r') rep = "\r";
                else if (c == 'n') rep = "\n";
                else if (c == 't') rep = "\t";
                else if (c >= '1' && c <= '9') return -1; /* backreference */
            } else {
                if (c == 'd') rep = "0-9";
                else if (c == 'w') rep = "A-Za-z0-9_";
                else if (c == 's') rep = "[:space:]";
                else if (c == 'r') rep = "\r";
                else if (c == 'n') rep = "\n";
                else if (c == 't') rep = "\t";
            }
            if (rep) {
                size_t rl = strlen(rep);
                if (w + rl >= dstsz) return -1;
                memcpy(dst + w, rep, rl);
                w += rl;
                p += 2;
                continue;
            }
            if (c == 'x' && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])) {
                int hi = isdigit((unsigned char)p[2]) ? p[2] - '0' : tolower((unsigned char)p[2]) - 'a' + 10;
                int lo = isdigit((unsigned char)p[3]) ? p[3] - '0' : tolower((unsigned char)p[3]) - 'a' + 10;
                unsigned char v = (unsigned char)((hi << 4) | lo);
                if (v == 0) v = ' ';
                if (!in_class && strchr(".^$*+?()[]{}|\\", (char)v)) {
                    dst[w++] = '\\';
                }
                dst[w++] = (char)v;
                p += 4;
                continue;
            }
            dst[w++] = *p++;
            dst[w++] = *p++;
            continue;
        }
        if (*p == '[' && !in_class) {
            in_class = 1;
            dst[w++] = *p++;
            if (*p == '^') dst[w++] = *p++;
            if (*p == ']') dst[w++] = *p++;
            continue;
        }
        if (*p == ']' && in_class) {
            in_class = 0;
            dst[w++] = *p++;
            continue;
        }
        /* Lazy quantifiers *? +? ?? }? -> drop trailing ? for ERE */
        if (!in_class && (*p == '*' || *p == '+' || *p == '?' || *p == '}') && p[1] == '?') {
            dst[w++] = *p;
            p += 2;
            continue;
        }
        dst[w++] = *p++;
    }
    if (*p) return -1;
    dst[w] = '\0';
    return 0;
}
#endif

static int ws_compile_pcre(WsExtRule *r, const char *val, int cur_buf) {
    char raw[512];
    int neg = 0;
    if (ws_copy_quoted_raw(val, raw, sizeof(raw), &neg) <= 0) return -1;
    if (raw[0] != '/') return -1;
    char *last_sl = strrchr(raw + 1, '/');
    if (!last_sl || last_sl == raw) return -1;
    *last_sl = '\0';
    const char *pat = raw + 1;
    const char *flags = last_sl + 1;
    if (r->has_pcre) { ws_ext_rule_free(r); }

#ifdef HAVE_PCRE2
    uint32_t opts = 0;
    for (const char *f = flags; *f; f++) {
        if (*f == 'i') opts |= PCRE2_CASELESS;
        else if (*f == 'm') opts |= PCRE2_MULTILINE;
        else if (*f == 's') opts |= PCRE2_DOTALL;
        else if (*f == 'x') opts |= PCRE2_EXTENDED;
        else if (strchr("RUHBPCMDKSWY", *f)) { /* Suricata buffer/relative hints */ }
        else return -1;
    }
    int errcode = 0;
    PCRE2_SIZE erroff = 0;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED,
                                   opts, &errcode, &erroff, NULL);
    if (!re) return -1;
    (void)pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
    r->pcre_re = re;
#else
    int cflags = REG_EXTENDED | REG_NOSUB;
    for (const char *f = flags; *f; f++) {
        if (*f == 'i') cflags |= REG_ICASE;
        else if (*f == 'm') cflags |= REG_NEWLINE;
        else if (strchr("sRUHBPCMDKSWY", *f)) { /* Suricata hints */ }
        else return -1;
    }
    char ere[1024];
    if (ws_pcre_to_ere(pat, ere, sizeof(ere), &cflags) != 0) return -1;
    if (regcomp(&r->pcre_re, ere, cflags) != 0) return -1;
#endif
    r->has_pcre = 1;
    r->pcre_negated = neg;
    r->pcre_buf = cur_buf;
    return 0;
}

static int ws_parse_len_spec(const char *s, int kind, int buf, WsLenCheck *out) {
    memset(out, 0, sizeof(*out));
    while (*s == ' ' || *s == '\t') s++;
    out->kind = kind;
    out->buf = buf;
    const char *rng = strstr(s, "<>");
    if (rng) {
        out->op = WS_LC_RANGE;
        out->lo = atoi(s);
        out->hi = atoi(rng + 2);
        return (out->lo <= out->hi) ? 0 : -1;
    }
    if (s[0] == '!' && s[1] == '=') { out->op = WS_LC_NEQ; out->lo = atoi(s + 2); return 0; }
    if (s[0] == '<' && s[1] == '=') { out->op = WS_LC_LTE; out->lo = atoi(s + 2); return 0; }
    if (s[0] == '>' && s[1] == '=') { out->op = WS_LC_GTE; out->lo = atoi(s + 2); return 0; }
    if (s[0] == '<') { out->op = WS_LC_LT; out->lo = atoi(s + 1); return 0; }
    if (s[0] == '>') { out->op = WS_LC_GT; out->lo = atoi(s + 1); return 0; }
    if (s[0] == '=') { out->op = WS_LC_EQ; out->lo = atoi(s + 1); return 0; }
    if (isdigit((unsigned char)s[0])) { out->op = WS_LC_EQ; out->lo = atoi(s); return 0; }
    return -1;
}

static int ws_parse_byte_op(const char *tok, int kind, int after_c, int cur_buf, WsByteOp *op) {
    memset(op, 0, sizeof(*op));
    op->kind = kind;
    op->after_content = after_c;
    op->buf = cur_buf;
    op->multiplier = 1;
    char buf[160];
    snprintf(buf, sizeof(buf), "%s", tok);
    char *parts[12];
    int np = 0;
    char *save = NULL;
    for (char *p = strtok_r(buf, ",", &save); p && np < 12; p = strtok_r(NULL, ",", &save))
        parts[np++] = ws_trim(p);

    if (kind == WS_BOP_ISDATAAT) {
        if (np < 1) return -1;
        char *p0 = parts[0];
        if (*p0 == '!') { op->negated = 1; p0++; }
        op->offset = atoi(p0);
        for (int i = 1; i < np; i++)
            if (!strcasecmp(parts[i], "relative")) op->relative = 1;
        return 0;
    }
    if (kind == WS_BOP_BYTETEST) {
        if (np < 4) return -1;
        op->nbytes = atoi(parts[0]);
        if (op->nbytes < 1 || op->nbytes > 4) return -1;
        char *o = parts[1];
        if (*o == '!') { op->negated = 1; o++; }
        if (!strcmp(o, "=")) op->cmp_op = 1;
        else if (!strcmp(o, "!=")) op->cmp_op = 2;
        else if (!strcmp(o, "<")) op->cmp_op = 3;
        else if (!strcmp(o, ">")) op->cmp_op = 4;
        else if (!strcmp(o, "<=")) op->cmp_op = 5;
        else if (!strcmp(o, ">=")) op->cmp_op = 6;
        else if (!strcmp(o, "&")) op->cmp_op = 7;
        else if (!strcmp(o, "^")) op->cmp_op = 8;
        else return -1;
        op->value = (uint32_t)strtoul(parts[2], NULL, 0);
        op->offset = atoi(parts[3]);
        for (int i = 4; i < np; i++) {
            if (!strcasecmp(parts[i], "relative")) op->relative = 1;
            else if (!strcasecmp(parts[i], "little")) op->little_endian = 1;
            else if (!strcasecmp(parts[i], "string")) { op->is_string = 1; op->str_base = 10; }
            else if (!strcasecmp(parts[i], "hex")) { op->is_string = 1; op->str_base = 16; }
            else if (!strcasecmp(parts[i], "dec")) { op->is_string = 1; op->str_base = 10; }
        }
        return 0;
    }
    if (kind == WS_BOP_BYTEJUMP) {
        if (np < 2) return -1;
        op->nbytes = atoi(parts[0]);
        if (op->nbytes < 1 || op->nbytes > 4) return -1;
        op->offset = atoi(parts[1]);
        for (int i = 2; i < np; i++) {
            if (!strcasecmp(parts[i], "relative")) op->relative = 1;
            else if (!strcasecmp(parts[i], "little")) op->little_endian = 1;
            else if (!strcasecmp(parts[i], "string")) { op->is_string = 1; op->str_base = 10; }
            else if (!strcasecmp(parts[i], "hex")) { op->is_string = 1; op->str_base = 16; }
            else if (!strncasecmp(parts[i], "multiplier ", 11)) op->multiplier = atoi(parts[i] + 11);
            else if (!strncasecmp(parts[i], "post_offset ", 12)) op->post_offset = atoi(parts[i] + 12);
        }
        if (op->multiplier <= 0) op->multiplier = 1;
        return 0;
    }
    return -1;
}

static int ws_one_hdr_buf(const char *keyword) {
    for (int i = 0; i < WS_ONE_HDR_N; i++)
        if (!strcasecmp(keyword, g_one_hdr[i].keyword)) return WS_BUF_HTTP_ONE_HDR + i;
    return -1;
}

/* The part of a content that must be in the traffic itself: the dot that
 * dotprefix puts in front is not. */
static const uint8_t *ws_anchor_text(const WsContentClause *cc, int *len) {
    int skip = (cc->buf & WS_BUF_DOT) && cc->len > 0 && cc->bytes[0] == '.';
    *len = cc->len - skip;
    return cc->bytes + skip;
}

static int ws_parse_rule_into(const char *src_line, WsExtRule *out_r,
                              char *err_out, size_t err_sz) {
    if (err_out && err_sz) err_out[0] = '\0';
    if (!src_line) return 0;
    char line[8192];
    snprintf(line, sizeof(line), "%s", src_line);
    char *s = ws_trim(line);
    if (!*s || *s == '#') return 0;
    if (strncasecmp(s, "alert", 5) != 0 && strncasecmp(s, "drop", 4) != 0 &&
        strncasecmp(s, "reject", 6) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Rule must start with 'alert', 'drop', or 'reject'");
        return 0;
    }
    {
        const char *sp = s;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        if (*sp != ' ' && *sp != '\t') {
            if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid rule action separator");
            return 0;
        }
    }

    char *lp = strchr(s, '(');
    char *rp = lp ? strrchr(lp, ')') : NULL;
    if (!lp || !rp) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Missing (...) option block");
        return -1;
    }
    *lp = '\0';
    *rp = '\0';

    WsExtRule r;
    memset(&r, 0, sizeof(r));
    snprintf(r.sev, sizeof(r.sev), "MEDIUM");
    r.score = 0.65;
    r.anchor_idx = -1;
    r.enabled = 1;

    char *htoks[7];
    if (ws_split_header(s, htoks) != 7) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid 7-field Suricata header");
        return -1;
    }

    if (strcasecmp(htoks[1], "tcp") == 0) r.proto = WS_PROTO_TCP;
    else if (strcasecmp(htoks[1], "tcp-pkt") == 0 || strcasecmp(htoks[1], "tcp-stream") == 0) r.proto = WS_PROTO_TCP;
    else if (strcasecmp(htoks[1], "http1") == 0) r.proto = WS_PROTO_HTTP;
    else if (strcasecmp(htoks[1], "udp") == 0) r.proto = WS_PROTO_UDP;
    else if (strcasecmp(htoks[1], "icmp") == 0) r.proto = WS_PROTO_ICMP;
    else if (strcasecmp(htoks[1], "ip") == 0) r.proto = WS_PROTO_ANY;
    else if (strcasecmp(htoks[1], "http") == 0) r.proto = WS_PROTO_HTTP;
    else if (strcasecmp(htoks[1], "tls") == 0) r.proto = WS_PROTO_TLS;
    else if (strcasecmp(htoks[1], "dns") == 0) r.proto = WS_PROTO_DNS;
    else if (strcasecmp(htoks[1], "smb") == 0) r.proto = WS_PROTO_SMB;
    else if (strcasecmp(htoks[1], "ssh") == 0) r.proto = WS_PROTO_SSH;
    else {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Unsupported protocol: %s", htoks[1]);
        return -1;
    }

    if (ws_parse_addr_spec(htoks[2], &r.src_ip) != 0 ||
        ws_parse_port_spec(htoks[3], &r.src_port) != 0 ||
        ws_parse_addr_spec(htoks[5], &r.dst_ip) != 0 ||
        ws_parse_port_spec(htoks[6], &r.dst_port) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid IP or port specification");
        return -1;
    }
    if (strcmp(htoks[4], "->") == 0) r.bidir = 0;
    else if (strcmp(htoks[4], "<>") == 0) r.bidir = 1;
    else {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid direction operator");
        return -1;
    }

    int cur_buf = WS_BUF_PAYLOAD;
    int last_content = -1;
    int unsupported = 0;
    int lower = 0;                  /* the current buffer is compared in lower case */
    char *cur = lp + 1;
    char *tok;
    while ((tok = ws_next_option(&cur)) != NULL) {
        if (!tok[0]) continue;
        /* A new sticky buffer ends the transforms of the previous one. */
        if (!strchr(tok, ':') && (strchr(tok, '.') || !strcasecmp(tok, "pkt_data") || !strcasecmp(tok, "file_data")))
            lower = !strcasecmp(tok, "http.host");
        if (!strncmp(tok, "msg:", 4)) {
            ws_copy_quoted_raw(tok + 4, r.sig, sizeof(r.sig), NULL);
        } else if (!strncmp(tok, "content:", 8)) {
            if (r.content_count >= WS_MAX_RULE_CONTENTS) { unsupported = 1; break; }
            char raw[256];
            int neg = 0;
            if (ws_copy_quoted_raw(tok + 8, raw, sizeof(raw), &neg) < 0) { unsupported = 1; break; }
            WsContentClause *cc = &r.contents[r.content_count];
            memset(cc, 0, sizeof(*cc));
            cc->len = ws_decode_content(raw, cc->bytes, (int)sizeof(cc->bytes));
            if (cc->len <= 0) { unsupported = 1; break; }
            cc->negated = neg;
            cc->depth = -1;
            cc->offset = -1;
            cc->distance = INT_MIN;
            cc->within = -1;
            cc->buf = cur_buf;
            cc->nocase = lower;
            if (ws_buf_is_meta(cur_buf)) r.uses_meta_buf = 1;
            last_content = r.content_count++;
        } else if (!strcasecmp(tok, "nocase")) {
            if (last_content >= 0) r.contents[last_content].nocase = 1;
        } else if (!strncmp(tok, "depth:", 6)) {
            if (last_content >= 0) r.contents[last_content].depth = atoi(tok + 6);
        } else if (!strncmp(tok, "offset:", 7)) {
            if (last_content >= 0) r.contents[last_content].offset = atoi(tok + 7);
        } else if (!strncmp(tok, "distance:", 9)) {
            if (last_content >= 0) r.contents[last_content].distance = atoi(tok + 9);
        } else if (!strncmp(tok, "within:", 7)) {
            if (last_content >= 0) r.contents[last_content].within = atoi(tok + 7);
        } else if (!strcasecmp(tok, "startswith")) {
            if (last_content >= 0) {
                r.contents[last_content].offset = 0;
                r.contents[last_content].depth = r.contents[last_content].len;
            }
        } else if (!strcasecmp(tok, "endswith")) {
            if (last_content >= 0) r.contents[last_content].endswith = 1;
        } else if (!strcasecmp(tok, "http_uri")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_URI;
        } else if (!strcasecmp(tok, "http_header") || !strcasecmp(tok, "http_raw_header")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_HEADER;
        } else if (!strcasecmp(tok, "http_method")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_METHOD;
        } else if (!strcasecmp(tok, "http_host")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_HOST;
        } else if (!strcasecmp(tok, "http_user_agent")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_UA;
        } else if (!strcasecmp(tok, "http_stat_code")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_STAT_CODE;
        } else if (!strcasecmp(tok, "http_client_body")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_REQ_BODY;
        } else if (!strcasecmp(tok, "http_server_body")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_RESP_BODY;
        } else if (!strcasecmp(tok, "to_lowercase") || !strcasecmp(tok, "header_lowercase")) {
            lower = 1;
        } else if (!strcasecmp(tok, "dotprefix")) {
            cur_buf |= WS_BUF_DOT;
        } else if (ws_one_hdr_buf(tok) >= 0) {
            cur_buf = ws_one_hdr_buf(tok);
        } else if (!strcasecmp(tok, "http.request_line")) {
            cur_buf = WS_BUF_HTTP_REQ_LINE;
        } else if (!strcasecmp(tok, "http.header_names")) {
            cur_buf = WS_BUF_HTTP_HDR_NAMES;
        } else if (!strcasecmp(tok, "http.uri") || !strcasecmp(tok, "http.uri.raw")) {
            cur_buf = WS_BUF_HTTP_URI;
        } else if (!strcasecmp(tok, "http.header") || !strcasecmp(tok, "http.header.raw")) {
            cur_buf = WS_BUF_HTTP_HEADER;
        } else if (!strcasecmp(tok, "http.method")) {
            cur_buf = WS_BUF_HTTP_METHOD;
        } else if (!strcasecmp(tok, "http.host") || !strcasecmp(tok, "http.host.raw")) {
            cur_buf = WS_BUF_HTTP_HOST;
        } else if (!strcasecmp(tok, "http.user_agent")) {
            cur_buf = WS_BUF_HTTP_UA;
        } else if (!strcasecmp(tok, "http.stat_code")) {
            cur_buf = WS_BUF_HTTP_STAT_CODE;
        } else if (!strcasecmp(tok, "http.request_body")) {
            cur_buf = WS_BUF_HTTP_REQ_BODY;
        } else if (!strcasecmp(tok, "http.response_body") || !strcasecmp(tok, "file_data") ||
                   !strcasecmp(tok, "file.data")) {
            cur_buf = WS_BUF_HTTP_RESP_BODY;
        } else if (!strcasecmp(tok, "tls.sni") || !strcasecmp(tok, "tls_sni")) {
            cur_buf = WS_BUF_TLS_SNI;
            r.uses_meta_buf = 1;
            lower = 1;
        } else if (!strcasecmp(tok, "dns.query") || !strcasecmp(tok, "dns_query")) {
            cur_buf = WS_BUF_DNS_QUERY;
            r.uses_meta_buf = 1;
            lower = 1;
        } else if (!strcasecmp(tok, "ja3.hash") || !strcasecmp(tok, "ja3_hash")) {
            cur_buf = WS_BUF_JA3;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "ja4.hash") || !strcasecmp(tok, "ja4_hash")) {
            cur_buf = WS_BUF_JA4;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "tls.cert_subject")) {
            cur_buf = WS_BUF_TLS_CERT_SUBJ;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "tls.cert_issuer")) {
            cur_buf = WS_BUF_TLS_CERT_ISSUER;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "tls.cert_fingerprint")) {
            cur_buf = WS_BUF_TLS_CERT_FP;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "ssh.hassh") || !strcasecmp(tok, "ssh.hassh.server")) {
            cur_buf = WS_BUF_SSH_HASSH;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "pkt_data")) {
            cur_buf = WS_BUF_PAYLOAD;
        } else if (!strncmp(tok, "dsize:", 6)) {
            if (r.len_check_count >= WS_MAX_RULE_LENCHKS ||
                ws_parse_len_spec(tok + 6, 1, WS_BUF_PAYLOAD, &r.len_checks[r.len_check_count]) != 0) {
                unsupported = 1; break;
            }
            r.len_check_count++;
        } else if (!strncmp(tok, "urilen:", 7)) {
            if (r.len_check_count >= WS_MAX_RULE_LENCHKS ||
                ws_parse_len_spec(tok + 7, 2, WS_BUF_HTTP_URI, &r.len_checks[r.len_check_count]) != 0) {
                unsupported = 1; break;
            }
            r.len_check_count++;
        } else if (!strncmp(tok, "bsize:", 6)) {
            if (r.len_check_count >= WS_MAX_RULE_LENCHKS ||
                ws_parse_len_spec(tok + 6, 3, cur_buf, &r.len_checks[r.len_check_count]) != 0) {
                unsupported = 1; break;
            }
            r.len_check_count++;
        } else if (!strncmp(tok, "isdataat:", 9)) {
            if (r.byte_op_count >= WS_MAX_RULE_BYTEOPS ||
                ws_parse_byte_op(tok + 9, WS_BOP_ISDATAAT, last_content, cur_buf,
                                 &r.byte_ops[r.byte_op_count]) != 0) {
                unsupported = 1; break;
            }
            r.byte_op_count++;
        } else if (!strncmp(tok, "byte_test:", 10)) {
            if (r.byte_op_count >= WS_MAX_RULE_BYTEOPS ||
                ws_parse_byte_op(tok + 10, WS_BOP_BYTETEST, last_content, cur_buf,
                                 &r.byte_ops[r.byte_op_count]) != 0) {
                unsupported = 1; break;
            }
            r.byte_op_count++;
        } else if (!strncmp(tok, "byte_jump:", 10)) {
            if (r.byte_op_count >= WS_MAX_RULE_BYTEOPS ||
                ws_parse_byte_op(tok + 10, WS_BOP_BYTEJUMP, last_content, cur_buf,
                                 &r.byte_ops[r.byte_op_count]) != 0) {
                unsupported = 1; break;
            }
            r.byte_op_count++;
        } else if (!strncmp(tok, "flow:", 5)) {
            if (strstr(tok + 5, "to_server") || strstr(tok + 5, "from_client")) {
                r.flow_to_server = 1;
                r.request_only = 1;
            }
            if (strstr(tok + 5, "to_client") || strstr(tok + 5, "from_server"))
                r.flow_to_client = 1;
            if (strstr(tok + 5, "established") && !strstr(tok + 5, "not_established"))
                r.flow_established = 1;
        } else if (!strncmp(tok, "flowbits:", 9)) {
            char fbuf[128];
            snprintf(fbuf, sizeof(fbuf), "%s", tok + 9);
            char *fb = ws_trim(fbuf);
            if (!strcasecmp(fb, "noalert")) {
                r.flowbits_noalert = 1;
            } else {
                char *comma = strchr(fb, ',');
                if (comma && r.flowbit_count >= WS_MAX_RULE_FLOWBITS) { unsupported = 1; break; }
                if (comma) {
                    *comma = '\0';
                    char *op_s = ws_trim(fb);
                    char *nm_s = ws_trim(comma + 1);
                    int op = WS_FB_NONE;
                    if (!strcasecmp(op_s, "set")) op = WS_FB_SET;
                    else if (!strcasecmp(op_s, "isset")) op = WS_FB_ISSET;
                    else if (!strcasecmp(op_s, "isnotset")) op = WS_FB_ISNOTSET;
                    else if (!strcasecmp(op_s, "unset")) op = WS_FB_UNSET;
                    else if (!strcasecmp(op_s, "toggle")) op = WS_FB_TOGGLE;
                    if (op != WS_FB_NONE && nm_s[0] && r.flowbit_count < WS_MAX_RULE_FLOWBITS) {
                        r.flowbits[r.flowbit_count].op = op;
                        r.flowbits[r.flowbit_count].hash = ws_fnv1a_ci(nm_s);
                        r.flowbit_count++;
                    }
                }
            }
        } else if (!strncmp(tok, "detection_filter:", 17) || !strncmp(tok, "threshold:", 10)) {
            const char *v = strchr(tok, ':') + 1;
            const char *cnt = strstr(v, "count ");
            const char *sec = strstr(v, "seconds ");
            if (cnt) r.df_count = atoi(cnt + 6);
            if (sec) r.df_seconds = atoi(sec + 8);
            if (strstr(v, "by_dst")) r.df_track_dst = 1;
            if (!strncmp(tok, "threshold:", 10) && strstr(v, "limit"))
                r.df_is_limit = 1;
        } else if (!strncmp(tok, "pcre:", 5)) {
            if (ws_compile_pcre(&r, tok + 5, cur_buf) != 0) {
                if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid or unsupported PCRE");
                unsupported = 1;
                break;
            }
        } else if (!strncmp(tok, "severity:", 9)) {
            ws_rule_severity(&r, tok + 9);
        } else if (!strncmp(tok, "classtype:", 10)) {
            ws_classtype_map(&r, tok + 10);
        } else if (!strncmp(tok, "sid:", 4)) {
            r.sid = (uint32_t)strtoul(tok + 4, NULL, 10);
        } else if (!strncmp(tok, "metadata:", 9)) {
            const char *mt = strstr(tok + 9, "mitre_technique_id");
            if (mt) {
                mt += 18;
                while (*mt == ' ' || *mt == '\t' || *mt == ':') mt++;
                size_t i = 0;
                while (mt[i] && mt[i] != ',' && mt[i] != ' ' && i + 1 < sizeof(r.mitre_id)) {
                    r.mitre_id[i] = mt[i]; i++;
                }
                r.mitre_id[i] = '\0';
            }
            const char *ta = strstr(tok + 9, "mitre_tactic_name");
            if (ta) {
                ta += 17;
                while (*ta == ' ' || *ta == '\t' || *ta == ':') ta++;
                size_t i = 0;
                while (ta[i] && ta[i] != ',' && i + 1 < sizeof(r.mitre_tactic)) {
                    r.mitre_tactic[i] = (ta[i] == '_') ? ' ' : ta[i]; i++;
                }
                r.mitre_tactic[i] = '\0';
            }
        } else if (!strncmp(tok, "rev:", 4) || !strncmp(tok, "reference:", 10) ||
                   !strncmp(tok, "priority:", 9) || !strcasecmp(tok, "fast_pattern") ||
                   !strncmp(tok, "fast_pattern:", 13) || !strncmp(tok, "tag:", 4) ||
                   !strncmp(tok, "target:", 7)) {
            /* Metadata / hints: ignore safely */
        } else if (!strcasecmp(tok, "noalert")) {
            r.flowbits_noalert = 1;
        } else if (!strncmp(tok, "gid:", 4) || !strcasecmp(tok, "rawbytes") ||
                   !strcasecmp(tok, "strip_pseudo_headers") || !strncmp(tok, "xbits:set", 9)) {
            /* No effect on what the rule matches here */
        } else {
            /* Every other word narrows the rule. Leaving it out would make the
             * rule accuse traffic its author did not mean: not loaded instead. */
            if (err_out && err_sz) snprintf(err_out, err_sz, "Unsupported keyword: %.32s", tok);
            unsupported = 1;
            break;
        }
    }

    if (unsupported || (r.content_count == 0 && !r.has_pcre && r.len_check_count == 0)) {
        ws_ext_rule_free(&r);
        if (err_out && err_sz && !err_out[0])
            snprintf(err_out, err_sz, "Rule requires at least one content, pcre, or length check");
        return -1;
    }

    /* Choose best positive payload/HTTP content clause as Aho-Corasick anchor */
    int best_len = 0;
    for (int i = 0; i < r.content_count; i++) {
        if (r.contents[i].negated) continue;
        if (ws_buf_is_meta(r.contents[i].buf)) continue;
        if (r.contents[i].buf == WS_BUF_HTTP_HDR_NAMES) continue;   /* put together, not in the packet like this */
        int alen;
        ws_anchor_text(&r.contents[i], &alen);
        if (alen > best_len) {
            best_len = alen;
            r.anchor_idx = i;
        }
    }

    if (!r.sig[0]) snprintf(r.sig, sizeof(r.sig), "Suricata SID %u", r.sid);
    *out_r = r;
    return 1;
}

static int ws_parse_rule_line(const char *src_line) {
    WsExtRule r;
    int rc = ws_parse_rule_into(src_line, &r, NULL, 0);
    if (rc == 0) return 0;
    if (rc < 0) { g_ext_skipped++; return -1; }

    if (g_ext_count >= WS_MAX_EXT_RULES) {
        ws_ext_rule_free(&r);
        g_ext_skipped++;
        return -1;
    }
    if (g_ext_count >= g_ext_cap) {
        int ncap = g_ext_cap ? g_ext_cap * 2 : 128;
        if (ncap > WS_MAX_EXT_RULES) ncap = WS_MAX_EXT_RULES;
        WsExtRule *na = (WsExtRule *)realloc(g_ext, (size_t)ncap * sizeof(WsExtRule));
        if (!na) { ws_ext_rule_free(&r); return -1; }
        g_ext = na;
        g_ext_cap = ncap;
    }
    g_ext[g_ext_count++] = r;
    g_meta_ready = 0;
    return 1;
}

int wardensig_rules_parse_line(const char *line) {
    return ws_parse_rule_line(line);
}

int wardensig_rules_load_file(const char *path) {
    if (!path || !path[0]) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[8192];
    int loaded = 0;
    while (fgets(line, sizeof(line), f)) {
        char *t = ws_trim(line);
        if (!*t || *t == '#') continue;
        if (ws_parse_rule_line(t) > 0) loaded++;
    }
    fclose(f);
    return loaded;
}

static void ws_load_rules_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        if (!ws_has_suffix(de->d_name, ".rules") && !ws_has_suffix(de->d_name, ".rls") &&
            !ws_has_suffix(de->d_name, ".txt") && !ws_has_suffix(de->d_name, ".conf"))
            continue;
        char path[768];
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        wardensig_rules_load_file(path);
    }
    closedir(d);
}

static void ws_rule_overrides_load(void) {
    g_rule_ovr_count = 0;
    char path[512];
    if (ash_config_path("warden_rule_overrides.conf", path, sizeof(path)) != 0) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof(line), f) && g_rule_ovr_count < WS_OVR_MAX) {
        unsigned long sid = 0;
        int en = 1;
        char sev[16] = {0};
        int n = sscanf(line, "%lu %d %15s", &sid, &en, sev);
        if (n >= 2 && sid > 0) {
            WsRuleOverride *o = &g_rule_ovr[g_rule_ovr_count++];
            memset(o, 0, sizeof(*o));
            o->sid = (uint32_t)sid;
            o->has_enabled = 1;
            o->enabled = en ? 1 : 0;
            if (n >= 3 && strcmp(sev, "-") != 0) snprintf(o->sev, sizeof(o->sev), "%s", sev);
        }
    }
    fclose(f);
}

static void ws_rule_overrides_save(void) {
    char path[512];
    if (ash_config_path("warden_rule_overrides.conf", path, sizeof(path)) != 0) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    for (int i = 0; i < g_rule_ovr_count; i++) {
        fprintf(f, "%u %d %s\n", g_rule_ovr[i].sid,
                g_rule_ovr[i].has_enabled ? g_rule_ovr[i].enabled : 1,
                g_rule_ovr[i].sev[0] ? g_rule_ovr[i].sev : "-");
    }
    fclose(f);
}

static void ws_rule_overrides_apply(void) {
    for (int i = 0; i < g_rule_ovr_count; i++) {
        for (int k = 0; k < g_ext_count; k++) {
            if (g_ext[k].sid != g_rule_ovr[i].sid) continue;
            if (g_rule_ovr[i].has_enabled) g_ext[k].enabled = g_rule_ovr[i].enabled;
            if (g_rule_ovr[i].sev[0]) ws_rule_severity(&g_ext[k], g_rule_ovr[i].sev);
        }
    }
}

void wardensig_rules_reload(void) {
    wardensig_rules_clear();
    const char *envdir = getenv("ASHWIRE_RULES_DIR");
    if (envdir && envdir[0]) ws_load_rules_dir(envdir);
    char dir[512];
    if (ash_config_path("rules", dir, sizeof(dir)) == 0)
        ws_load_rules_dir(dir);
    ws_load_rules_dir("/usr/share/ashwire/rules");
    ws_rule_overrides_load();
    ws_rule_overrides_apply();
}

int wardensig_ext_rule_count(void) { return g_ext_count; }
int wardensig_ext_rule_skipped_count(void) { return g_ext_skipped; }

int wardensig_ext_rule_get(int idx, const char **sig, const char **sev,
                           double *score, int *request_only) {
    if (idx < 0 || idx >= g_ext_count) return -1;
    if (sig) *sig = g_ext[idx].sig;
    if (sev) *sev = g_ext[idx].sev;
    if (score) *score = g_ext[idx].score;
    if (request_only) *request_only = g_ext[idx].request_only;
    return 0;
}

int wardensig_ext_rule_get_meta(int idx, uint32_t *sid,
                                const char **mitre_tactic,
                                const char **mitre_id) {
    if (idx < 0 || idx >= g_ext_count) return -1;
    if (sid) *sid = g_ext[idx].sid;
    if (mitre_tactic) *mitre_tactic = g_ext[idx].mitre_tactic;
    if (mitre_id) *mitre_id = g_ext[idx].mitre_id;
    return 0;
}

int wardensig_ac_add_ext_rules(void) {
    int added = 0;
    for (int i = 0; i < g_ext_count; i++) {
        int ai = g_ext[i].anchor_idx;
        if (ai >= 0 && ai < g_ext[i].content_count) {
            int len;
            const uint8_t *text = ws_anchor_text(&g_ext[i].contents[ai], &len);
            if (wardensig_ac_add_bytes(text, len, -(i + 1)) >= 0)
                added++;
        }
    }
    return added;
}

/* ---- Strict Suricata Rule Matcher ---- */

static int ws_match_addr_item(const WsAddrItem *it, uint32_t ip_host) {
    int m = 0;
    if (it->kind == WS_ADDR_ANY) m = 1;
    else if (it->kind == WS_ADDR_HOME_NET) m = wardensig_ip_is_private(ip_host);
    else if (it->kind == WS_ADDR_EXTERNAL_NET) m = (ip_host != 0 && !wardensig_ip_is_private(ip_host));
    else if (it->kind == WS_ADDR_CIDR) m = (!devaddr_is_id(ip_host) && ((ip_host & it->mask_host) == it->net_host));
    return it->negated ? !m : m;
}

static int ws_match_addr_spec(const WsAddrSpec *sp, uint32_t ip_host) {
    if (sp->any) return sp->negated ? 0 : 1;
    int pos_seen = 0, pos_hit = 0;
    for (int i = 0; i < sp->count; i++) {
        if (sp->items[i].negated) {
            /* negated list item acts as exclusion */
            if (!ws_match_addr_item(&sp->items[i], ip_host)) return sp->negated ? 1 : 0;
        } else {
            pos_seen = 1;
            if (ws_match_addr_item(&sp->items[i], ip_host)) pos_hit = 1;
        }
    }
    int m = pos_seen ? pos_hit : 1;
    return sp->negated ? !m : m;
}

static int ws_match_port_spec(const WsPortSpec *sp, uint16_t port) {
    if (sp->any) return sp->negated ? 0 : 1;
    int pos_seen = 0, pos_hit = 0;
    for (int i = 0; i < sp->count; i++) {
        int in_r = (port >= sp->ranges[i].lo && port <= sp->ranges[i].hi);
        if (sp->ranges[i].negated) {
            if (in_r) return sp->negated ? 1 : 0;
        } else {
            pos_seen = 1;
            if (in_r) pos_hit = 1;
        }
    }
    int m = pos_seen ? pos_hit : 1;
    return sp->negated ? !m : m;
}

static int ws_match_proto(const WsExtRule *r, const WsPktView *pv) {
    switch (r->proto) {
        case WS_PROTO_ANY:  return 1;
        case WS_PROTO_TCP:  return pv->proto == 6;
        case WS_PROTO_UDP:  return pv->proto == 17;
        case WS_PROTO_ICMP: return pv->proto == 1 || pv->proto == 58;
        case WS_PROTO_HTTP: return pv->proto == 6;
        case WS_PROTO_TLS:  return pv->proto == 6 || pv->proto == 17; /* TCP TLS or QUIC */
        case WS_PROTO_DNS:  return (pv->proto == 17 || pv->proto == 6) &&
                                   (pv->src_port == 53 || pv->dst_port == 53 || pv->dns_query != NULL);
        case WS_PROTO_SMB:  return pv->proto == 6 &&
                                   (pv->dst_port == 445 || pv->src_port == 445 ||
                                    pv->dst_port == 139 || pv->src_port == 139);
        case WS_PROTO_SSH:  return pv->proto == 6 &&
                                   (pv->dst_port == 22 || pv->src_port == 22 || pv->ssh_hassh != NULL);
        default: return 0;
    }
}

static int ws_http_extract_header(const uint8_t *p, int n, const char *hdr_name,
                                  const uint8_t **out_ptr, int *out_len) {
    int hnl = (int)strlen(hdr_name);
    for (int i = 0; i + hnl + 1 < n; i++) {
        if (i > 0 && p[i - 1] != '\n') continue;
        if (p[i] == '\r' || p[i] == '\n') break; /* end of headers */
        int k = 0;
        while (k < hnl && tolower(p[i + k]) == tolower((unsigned char)hdr_name[k])) k++;
        if (k == hnl && p[i + k] == ':') {
            int v = i + k + 1;
            while (v < n && (p[v] == ' ' || p[v] == '\t')) v++;
            int ve = v;
            while (ve < n && p[ve] != '\r' && p[ve] != '\n') ve++;
            while (ve > v && (p[ve - 1] == ' ' || p[ve - 1] == '\t')) ve--;
            if (ve > v) {
                *out_ptr = p + v;
                *out_len = ve - v;
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

/* Header names only, in Suricata's form: CRLF, each name + CRLF, CRLF. */
static void ws_http_header_names(const uint8_t *p, int n, const uint8_t **out_ptr, int *out_len) {
    static __thread uint8_t names[4096];
    const uint8_t *nl = (const uint8_t *)memchr(p, '\n', (size_t)n);
    int w = 0, i = nl ? (int)(nl - p) + 1 : n;
    names[w++] = '\r'; names[w++] = '\n';
    while (i < n && p[i] != '\r' && p[i] != '\n') {
        const uint8_t *eol = (const uint8_t *)memchr(p + i, '\n', (size_t)(n - i));
        int end = eol ? (int)(eol - p) : n;
        const uint8_t *col = (const uint8_t *)memchr(p + i, ':', (size_t)(end - i));
        int len = col ? (int)(col - p) - i : 0;
        if (len <= 0 || w + len + 4 > (int)sizeof(names)) break;
        memcpy(names + w, p + i, (size_t)len);
        w += len;
        names[w++] = '\r'; names[w++] = '\n';
        i = end + 1;
    }
    if (w == 2) return;
    names[w++] = '\r'; names[w++] = '\n';
    *out_ptr = names;
    *out_len = w;
}

static void ws_select_buffer(const WsPktView *pv, int buf_kind,
                             const uint8_t **out_ptr, int *out_len) {
    *out_ptr = NULL;
    *out_len = 0;
    if (buf_kind & WS_BUF_DOT) {
        static __thread uint8_t dotted[512];
        ws_select_buffer(pv, buf_kind & ~WS_BUF_DOT, out_ptr, out_len);
        if (!*out_ptr || *out_len + 1 > (int)sizeof(dotted)) { *out_ptr = NULL; *out_len = 0; return; }
        dotted[0] = '.';
        memcpy(dotted + 1, *out_ptr, (size_t)*out_len);
        *out_ptr = dotted;
        *out_len += 1;
        return;
    }
    if (buf_kind == WS_BUF_TLS_SNI) {
        if (pv->tls_sni && pv->tls_sni[0]) {
            *out_ptr = (const uint8_t *)pv->tls_sni;
            *out_len = (int)strlen(pv->tls_sni);
        }
        return;
    }
    if (buf_kind == WS_BUF_DNS_QUERY) {
        if (pv->dns_query && pv->dns_query[0]) {
            *out_ptr = (const uint8_t *)pv->dns_query;
            *out_len = (int)strlen(pv->dns_query);
        }
        return;
    }
    if (buf_kind == WS_BUF_JA3) {
        if (pv->ja3 && pv->ja3[0]) { *out_ptr = (const uint8_t *)pv->ja3; *out_len = (int)strlen(pv->ja3); }
        return;
    }
    if (buf_kind == WS_BUF_JA4) {
        if (pv->ja4 && pv->ja4[0]) { *out_ptr = (const uint8_t *)pv->ja4; *out_len = (int)strlen(pv->ja4); }
        return;
    }
    if (buf_kind == WS_BUF_TLS_CERT_SUBJ) {
        if (pv->tls_cert_subject && pv->tls_cert_subject[0]) {
            *out_ptr = (const uint8_t *)pv->tls_cert_subject;
            *out_len = (int)strlen(pv->tls_cert_subject);
        }
        return;
    }
    if (buf_kind == WS_BUF_TLS_CERT_ISSUER) {
        if (pv->tls_cert_issuer && pv->tls_cert_issuer[0]) {
            *out_ptr = (const uint8_t *)pv->tls_cert_issuer;
            *out_len = (int)strlen(pv->tls_cert_issuer);
        }
        return;
    }
    if (buf_kind == WS_BUF_TLS_CERT_FP) {
        if (pv->tls_cert_fp && pv->tls_cert_fp[0]) {
            *out_ptr = (const uint8_t *)pv->tls_cert_fp;
            *out_len = (int)strlen(pv->tls_cert_fp);
        }
        return;
    }
    if (buf_kind == WS_BUF_SSH_HASSH) {
        if (pv->ssh_hassh && pv->ssh_hassh[0]) {
            *out_ptr = (const uint8_t *)pv->ssh_hassh;
            *out_len = (int)strlen(pv->ssh_hassh);
        }
        return;
    }
    if (!pv->payload || pv->payload_len <= 0) return;
    if (buf_kind == WS_BUF_PAYLOAD) {
        *out_ptr = pv->payload;
        *out_len = pv->payload_len;
        return;
    }
    const uint8_t *p = pv->payload;
    int n = pv->payload_len;
    if (buf_kind == WS_BUF_HTTP_HOST) {
        ws_http_extract_header(p, n, "host", out_ptr, out_len);
        return;
    }
    if (buf_kind == WS_BUF_HTTP_UA) {
        ws_http_extract_header(p, n, "user-agent", out_ptr, out_len);
        return;
    }
    if (buf_kind >= WS_BUF_HTTP_ONE_HDR && buf_kind < WS_BUF_HTTP_ONE_HDR + WS_ONE_HDR_N) {
        int h = buf_kind - WS_BUF_HTTP_ONE_HDR;
        if (!ws_http_extract_header(p, n, g_one_hdr[h].header, out_ptr, out_len) && g_one_hdr[h].or_header)
            ws_http_extract_header(p, n, g_one_hdr[h].or_header, out_ptr, out_len);
        return;
    }
    if (buf_kind == WS_BUF_HTTP_HDR_NAMES) {
        ws_http_header_names(p, n, out_ptr, out_len);
        return;
    }
    if (buf_kind == WS_BUF_HTTP_STAT_CODE) {
        if (n >= 12 && memcmp(p, "HTTP/", 5) == 0) {
            const uint8_t *sp = (const uint8_t *)memchr(p, ' ', (size_t)(n < 16 ? n : 16));
            if (sp && (int)(sp - p) + 4 <= n &&
                isdigit(sp[1]) && isdigit(sp[2]) && isdigit(sp[3])) {
                *out_ptr = sp + 1;
                *out_len = 3;
            }
        }
        return;
    }
    if (buf_kind == WS_BUF_HTTP_REQ_BODY || buf_kind == WS_BUF_HTTP_RESP_BODY) {
        for (int i = 0; i + 3 < n; i++) {
            if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
                int boff = i + 4;
                if (boff < n) {
                    *out_ptr = p + boff;
                    *out_len = n - boff;
                }
                return;
            }
        }
        /* Raw fallback if no header terminator (e.g., continuation chunk) */
        if (buf_kind == WS_BUF_HTTP_RESP_BODY) {
            *out_ptr = p;
            *out_len = n;
        }
        return;
    }

    /* Parse HTTP request line + headers cleanly (do not treat HTTP responses as requests) */
    if (n >= 5 && memcmp(p, "HTTP/", 5) == 0) {
        if (buf_kind == WS_BUF_HTTP_REQ_LINE || buf_kind == WS_BUF_HTTP_METHOD ||
            buf_kind == WS_BUF_HTTP_URI)
            return;
    }
    const uint8_t *sp1 = (const uint8_t *)memchr(p, ' ', (size_t)n);
    if (!sp1) return;
    if (buf_kind == WS_BUF_HTTP_REQ_LINE) {
        const uint8_t *nl = (const uint8_t *)memchr(p, '\n', (size_t)n);
        int len = nl ? (int)(nl - p) : n;
        while (len > 0 && p[len - 1] == '\r') len--;
        *out_ptr = p;
        *out_len = len;
        return;
    }
    if (buf_kind == WS_BUF_HTTP_METHOD) {
        *out_ptr = p;
        *out_len = (int)(sp1 - p);
        return;
    }
    int rem1 = n - (int)(sp1 - p) - 1;
    if (rem1 <= 0) return;
    const uint8_t *uri = sp1 + 1;
    const uint8_t *sp2 = (const uint8_t *)memchr(uri, ' ', (size_t)rem1);
    const uint8_t *eol = (const uint8_t *)memchr(uri, '\n', (size_t)rem1);
    if (buf_kind == WS_BUF_HTTP_URI) {
        const uint8_t *end = (sp2 && (!eol || sp2 < eol)) ? sp2 : eol;
        int ulen = end ? (int)(end - uri) : rem1;
        while (ulen > 0 && uri[ulen - 1] == '\r') ulen--;
        if (ulen > 0) { *out_ptr = uri; *out_len = ulen; }
        return;
    }
    if (buf_kind == WS_BUF_HTTP_HEADER) {
        if (!eol) return;
        const uint8_t *hdr = eol + 1;
        int hrem = n - (int)(hdr - p);
        if (hrem <= 0) return;
        for (int i = 0; i + 3 < hrem; i++) {
            if (hdr[i] == '\r' && hdr[i + 1] == '\n' && hdr[i + 2] == '\r' && hdr[i + 3] == '\n') {
                hrem = i + 2;
                break;
            }
        }
        *out_ptr = hdr;
        *out_len = hrem;
    }
}

static int ws_eval_len_check(const WsLenCheck *lc, const WsPktView *pv) {
    const uint8_t *buf = NULL;
    int blen = 0;
    if (lc->kind == 1) {
        blen = pv->payload_len;
    } else if (lc->kind == 2) {
        ws_select_buffer(pv, WS_BUF_HTTP_URI, &buf, &blen);
        if (!buf) return 0;
    } else {
        ws_select_buffer(pv, lc->buf, &buf, &blen);
        if (!buf) return 0;
    }
    switch (lc->op) {
        case WS_LC_EQ:    return blen == lc->lo;
        case WS_LC_NEQ:   return blen != lc->lo;
        case WS_LC_LT:    return blen <  lc->lo;
        case WS_LC_GT:    return blen >  lc->lo;
        case WS_LC_LTE:   return blen <= lc->lo;
        case WS_LC_GTE:   return blen >= lc->lo;
        case WS_LC_RANGE: return blen >= lc->lo && blen <= lc->hi;
        default:          return 0;
    }
}

static int ws_eval_byte_ops(const WsExtRule *r, const WsPktView *pv,
                            int after_content, int *cursor) {
    for (int i = 0; i < r->byte_op_count; i++) {
        const WsByteOp *op = &r->byte_ops[i];
        if (op->after_content != after_content) continue;
        const uint8_t *buf = NULL;
        int blen = 0;
        ws_select_buffer(pv, op->buf, &buf, &blen);
        int pos = op->relative ? (*cursor + op->offset) : op->offset;

        if (op->kind == WS_BOP_ISDATAAT) {
            int has = (buf && pos >= 0 && (op->offset > 0 ? pos <= blen : pos < blen));
            if (op->negated ? has : !has) return 0;
            continue;
        }
        if (!buf || pos < 0 || pos + op->nbytes > blen) return 0;
        uint32_t val = 0;
        if (op->is_string) {
            char tmp[16];
            int k = 0;
            while (k < op->nbytes && k < 15 && pos + k < blen) {
                tmp[k] = (char)buf[pos + k];
                k++;
            }
            tmp[k] = '\0';
            val = (uint32_t)strtoul(tmp, NULL, op->str_base ? op->str_base : 10);
        } else if (op->little_endian) {
            for (int k = 0; k < op->nbytes; k++)
                val |= ((uint32_t)buf[pos + k] << (8 * k));
        } else {
            for (int k = 0; k < op->nbytes; k++)
                val = (val << 8) | buf[pos + k];
        }
        if (op->kind == WS_BOP_BYTETEST) {
            int hit = 0;
            switch (op->cmp_op) {
                case 1: hit = (val == op->value); break;
                case 2: hit = (val != op->value); break;
                case 3: hit = (val <  op->value); break;
                case 4: hit = (val >  op->value); break;
                case 5: hit = (val <= op->value); break;
                case 6: hit = (val >= op->value); break;
                case 7: hit = ((val & op->value) != 0); break;
                case 8: hit = ((val ^ op->value) != 0); break;
            }
            if (op->negated ? hit : !hit) return 0;
        } else if (op->kind == WS_BOP_BYTEJUMP) {
            int jump = pos + op->nbytes + (int)(val * (uint32_t)op->multiplier) + op->post_offset;
            if (jump < 0 || jump > blen) return 0;
            *cursor = jump;
        }
    }
    return 1;
}

static int ws_df_check(const WsExtRule *r, const WsPktView *pv) {
    if (r->df_count <= 0 || r->df_seconds <= 0) return 1;
    if (!r->df_is_limit && r->df_count <= 1) return 1;
    uint32_t iph = r->df_track_dst ? pv->dst_ip : pv->src_ip;
    time_t now = ws_now_sec();
    int ok = 0;
    pthread_mutex_lock(&g_df_lock);
    if (!g_df_table) g_df_table = calloc(WS_DF_MAX, sizeof(*g_df_table));
    if (!g_df_table || slotidx_init(&g_df_ix, WS_DF_MAX) != 0) {
        pthread_mutex_unlock(&g_df_lock);
        return 0;
    }
    uint32_t h = slotidx_mix(r->sid) ^ iph;
    int slot = slotidx_first(&g_df_ix, h);
    while (slot >= 0 && (g_df_table[slot].sid != r->sid || g_df_table[slot].ip_hash != iph))
        slot = slotidx_next(&g_df_ix, slot);
    int fresh = slot < 0;
    if (fresh) slot = slotidx_take(&g_df_ix, h);
    else slotidx_touch(&g_df_ix, slot);
    WsDfSlot *d = &g_df_table[slot];
    if (fresh || now - d->win_start > r->df_seconds)
        *d = (WsDfSlot){.sid = r->sid, .ip_hash = iph, .win_start = now};
    d->count++;
    if (r->df_is_limit) ok = (d->count <= r->df_count);
    else                ok = (d->count >= r->df_count);
    pthread_mutex_unlock(&g_df_lock);
    return ok;
}

static int ws_find_bytes(const uint8_t *hay, int hlen, int start, int end,
                         const uint8_t *ndl, int nlen, int nocase) {
    if (start < 0) start = 0;
    if (end > hlen) end = hlen;
    if (nlen <= 0 || start + nlen > end) return -1;
    for (int i = start; i + nlen <= end; i++) {
        int k = 0;
        if (nocase) {
            while (k < nlen && tolower(hay[i + k]) == tolower(ndl[k])) k++;
        } else {
            while (k < nlen && hay[i + k] == ndl[k]) k++;
        }
        if (k == nlen) return i;
    }
    return -1;
}

/* Bounded recursive backtracking over Suricata content clauses so a decoy
 * prefix matching contents[0] cannot bypass later distance/within clauses. */
static int ws_eval_contents_rec(const WsExtRule *r, const WsPktView *pv,
                                int idx, int cursor, int last_buf, int *budget) {
    if (idx >= r->content_count) return 1;
    if (*budget <= 0) return 0;

    const WsContentClause *cc = &r->contents[idx];
    const uint8_t *buf = NULL;
    int blen = 0;
    ws_select_buffer(pv, cc->buf, &buf, &blen);
    int cur = (cc->buf != last_buf) ? 0 : cursor;
    int nlast = cc->buf;

    int start = 0;
    int end = blen;
    if (cc->distance != INT_MIN) {
        start = cur + cc->distance;
        if (start < 0) start = 0;
    } else if (cc->offset >= 0) {
        start = cc->offset;
    } else if (cc->within > 0) {
        start = cur;
    }
    if (cc->within > 0) {
        int wend = start + cc->within;
        if (wend < end) end = wend;
    } else if (cc->depth > 0) {
        int dend = (cc->offset >= 0 ? cc->offset : 0) + cc->depth;
        if (dend < end) end = dend;
    }

    if (cc->negated) {
        int pos = -1;
        if (buf && blen > 0) {
            if (cc->endswith) {
                int ep = blen - cc->len;
                if (ep >= start && ep + cc->len <= end)
                    pos = ws_find_bytes(buf, blen, ep, ep + cc->len, cc->bytes, cc->len, cc->nocase);
            } else {
                pos = ws_find_bytes(buf, blen, start, end, cc->bytes, cc->len, cc->nocase);
            }
        }
        if (pos >= 0) return 0;
        int c2 = cur;
        if (!ws_eval_byte_ops(r, pv, idx, &c2)) return 0;
        return ws_eval_contents_rec(r, pv, idx + 1, c2, nlast, budget);
    }

    if (!buf || blen <= 0) return 0;
    if (cc->endswith) {
        int ep = blen - cc->len;
        if (ep < start || ep + cc->len > end) return 0;
        int pos = ws_find_bytes(buf, blen, ep, ep + cc->len, cc->bytes, cc->len, cc->nocase);
        if (pos < 0) return 0;
        int c2 = pos + cc->len;
        if (!ws_eval_byte_ops(r, pv, idx, &c2)) return 0;
        return ws_eval_contents_rec(r, pv, idx + 1, c2, nlast, budget);
    }

    int search_pos = start;
    while (search_pos <= end - cc->len && *budget > 0) {
        int pos = ws_find_bytes(buf, blen, search_pos, end, cc->bytes, cc->len, cc->nocase);
        if (pos < 0) return 0;
        (*budget)--;
        int c2 = pos + cc->len;
        if (ws_eval_byte_ops(r, pv, idx, &c2) &&
            ws_eval_contents_rec(r, pv, idx + 1, c2, nlast, budget))
            return 1;
        /* Only backtrack if subsequent clauses exist and can depend on this cursor */
        if (idx + 1 >= r->content_count && r->byte_op_count == 0) return 0;
        search_pos = pos + 1;
    }
    return 0;
}

static int ws_match_rule_locked(WsExtRule *r, const WsPktView *pv, int dry_run) {
    if (!dry_run && !r->enabled) return 0;
    if (!ws_match_proto(r, pv)) return 0;

    int fwd = ws_match_addr_spec(&r->src_ip, pv->src_ip) &&
              ws_match_port_spec(&r->src_port, pv->src_port) &&
              ws_match_addr_spec(&r->dst_ip, pv->dst_ip) &&
              ws_match_port_spec(&r->dst_port, pv->dst_port);
    if (!fwd && !(r->bidir &&
                  ws_match_addr_spec(&r->src_ip, pv->dst_ip) &&
                  ws_match_port_spec(&r->src_port, pv->dst_port) &&
                  ws_match_addr_spec(&r->dst_ip, pv->src_ip) &&
                  ws_match_port_spec(&r->dst_port, pv->src_port))) return 0;

    if (r->flow_to_server && !pv->is_request) return 0;
    if (r->flow_to_client && pv->is_request) return 0;
    if (r->flow_established && pv->proto == 6) {
        if ((pv->tcp_flags & 0x02) && !(pv->tcp_flags & 0x10))
            return 0; /* pure SYN is not established */
        if (pv->established < 0)
            return 0; /* explicitly unestablished flow */
    }

    /* Flowbits preconditions (isset / isnotset) */
    if (!dry_run && !ws_fb_check_pre(r, pv)) return 0;

    /* Length checks (dsize / urilen / bsize) */
    for (int i = 0; i < r->len_check_count; i++) {
        if (!ws_eval_len_check(&r->len_checks[i], pv)) return 0;
    }

    /* Evaluate content clauses + interleaved byte_test/byte_jump/isdataat (with bounded backtracking) */
    int cursor = 0;
    if (!ws_eval_byte_ops(r, pv, -1, &cursor)) return 0;
    int budget = 64;
    if (r->content_count > 0 && !ws_eval_contents_rec(r, pv, 0, cursor, -1, &budget))
        return 0;

    if (r->has_pcre) {
        const uint8_t *buf = NULL;
        int blen = 0;
        ws_select_buffer(pv, r->pcre_buf, &buf, &blen);
        int rm = 0;
        if (buf && blen > 0) {
#ifdef HAVE_PCRE2
            pcre2_match_data *md = pcre2_match_data_create_from_pattern(r->pcre_re, NULL);
            pcre2_match_context *mc = pcre2_match_context_create(NULL);
            if (md) {
                if (mc) {
                    pcre2_set_match_limit(mc, 10000);
                    pcre2_set_depth_limit(mc, 256);
                }
                rm = (pcre2_match(r->pcre_re, (PCRE2_SPTR)buf, (PCRE2_SIZE)blen,
                                  0, 0, md, mc) >= 0);
                pcre2_match_data_free(md);
            }
            if (mc) pcre2_match_context_free(mc);
#else
            int cap = blen < 8191 ? blen : 8191;
            char tmp[8192];
            for (int i = 0; i < cap; i++) tmp[i] = buf[i] ? (char)buf[i] : ' ';
            tmp[cap] = '\0';
            rm = (regexec(&r->pcre_re, tmp, 0, NULL, 0) == 0);
#endif
        }
        if (r->pcre_negated ? rm : !rm) return 0;
    }

    if (!dry_run) {
        if (!ws_df_check(r, pv)) return 0;
        /* Apply flowbits mutations (set/unset/toggle) */
        ws_fb_apply_post(r, pv);
        if (!g_ws_sandbox) __sync_fetch_and_add(&r->hits, 1);
        if (r->flowbits_noalert) return 0;
    }

    return 1;
}

int wardensig_ext_rule_match(int idx, const WsPktView *pv) {
    if (!pv) return 0;
    int ok = 0;
    ws_rdlock();
    if (idx >= 0 && idx < g_ext_count)
        ok = ws_match_rule_locked(&g_ext[idx], pv, 0);
    ws_rdunlock();
    return ok;
}

/* Sort the rules the payload automaton does not cover: by the longest text they
 * want in a name or fingerprint, or, without any text, into the short list that
 * is tried on every packet. Caller holds the write lock. */
static void ws_meta_index(void) {
    ac_reset(&g_mac);
    free(g_loose);
    g_loose = NULL;
    g_loose_count = 0;
    int loose = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < g_ext_count; i++) {
            const WsExtRule *r = &g_ext[i];
            if (r->anchor_idx >= 0 && !r->uses_meta_buf) continue;
            const uint8_t *best = NULL;
            int len = 0;
            for (int k = 0; k < r->content_count; k++) {
                if (r->contents[k].negated || !ws_buf_is_meta(r->contents[k].buf)) continue;
                int l;
                const uint8_t *text = ws_anchor_text(&r->contents[k], &l);
                if (l > len) { best = text; len = l; }
            }
            if (pass == 0) {
                if (!best) loose++;
                else ac_add(&g_mac, best, len, i);
            } else if (!best) {
                g_loose[g_loose_count++] = i;
            }
        }
        if (pass == 0 && (!loose || !(g_loose = (int *)malloc((size_t)loose * sizeof(int))))) break;
    }
    if (g_mac.pat_count > 0) ac_build(&g_mac);
    g_meta_ready = 1;
}

#define WS_META_CANDIDATES 1024

int wardensig_ext_rule_scan_meta(const WsPktView *pv, int *out_idxs, int max_out) {
    static __thread WardensigMatch cand[WS_META_CANDIDATES];
    if (!pv || !out_idxs || max_out <= 0) return 0;
    int cnt = 0, nc = 0;
    ws_rdlock();
    if (!g_meta_ready) {
        ws_rdunlock();
        wardensig_lock();
        if (!g_meta_ready) ws_meta_index();
        wardensig_unlock();
        ws_rdlock();
    }
    for (int i = 0; i < g_loose_count && cnt < max_out; i++)
        if (ws_match_rule_locked(&g_ext[g_loose[i]], pv, 0)) out_idxs[cnt++] = g_loose[i];
    const char *const text[] = {pv->tls_sni, pv->dns_query, pv->ja3, pv->ja4, pv->tls_cert_subject,
                                pv->tls_cert_issuer, pv->tls_cert_fp, pv->ssh_hassh};
    for (size_t t = 0; t < sizeof(text) / sizeof(text[0]); t++)
        if (text[t] && text[t][0])
            nc = ac_scan(&g_mac, (const uint8_t *)text[t], (int)strlen(text[t]), cand, nc, WS_META_CANDIDATES);
    for (int i = 0; i < nc && cnt < max_out; i++)
        if (ws_match_rule_locked(&g_ext[cand[i].tag], pv, 0)) out_idxs[cnt++] = cand[i].tag;
    ws_rdunlock();
    return cnt;
}

/* ---- Rule Management Center API ---- */

int wardensig_ext_rule_list(WsRuleSummary *out, int max, int offset,
                            const char *query, int *total_out) {
    if (total_out) *total_out = 0;
    if (!out || max <= 0) return 0;
    if (offset < 0) offset = 0;
    int total = 0, written = 0;
    ws_rdlock();
    for (int i = 0; i < g_ext_count; i++) {
        const WsExtRule *r = &g_ext[i];
        if (query && query[0]) {
            char sid_s[24];
            snprintf(sid_s, sizeof(sid_s), "%u", r->sid);
            if (!strcasestr(r->sig, query) &&
                !strcasestr(r->sev, query) &&
                !strcasestr(r->mitre_id, query) &&
                !strstr(sid_s, query))
                continue;
        }
        if (total >= offset && written < max) {
            WsRuleSummary *s = &out[written++];
            memset(s, 0, sizeof(*s));
            s->sid = r->sid;
            snprintf(s->sig, sizeof(s->sig), "%s", r->sig);
            snprintf(s->sev, sizeof(s->sev), "%s", r->sev);
            snprintf(s->mitre_tactic, sizeof(s->mitre_tactic), "%s", r->mitre_tactic);
            snprintf(s->mitre_id, sizeof(s->mitre_id), "%s", r->mitre_id);
            s->proto = r->proto;
            s->enabled = r->enabled;
            s->hits = r->hits;
        }
        total++;
    }
    ws_rdunlock();
    if (total_out) *total_out = total;
    return written;
}

static WsRuleOverride *ws_ovr_upsert_locked(uint32_t sid) {
    for (int i = 0; i < g_rule_ovr_count; i++)
        if (g_rule_ovr[i].sid == sid) return &g_rule_ovr[i];
    if (g_rule_ovr_count >= WS_OVR_MAX) return NULL;
    WsRuleOverride *o = &g_rule_ovr[g_rule_ovr_count++];
    memset(o, 0, sizeof(*o));
    o->sid = sid;
    return o;
}

int wardensig_ext_rule_set_enabled(uint32_t sid, int enabled) {
    if (sid == 0) return -1;
    int found = 0;
    wardensig_lock();
    for (int i = 0; i < g_ext_count; i++) {
        if (g_ext[i].sid == sid) {
            g_ext[i].enabled = enabled ? 1 : 0;
            found = 1;
        }
    }
    if (found) {
        WsRuleOverride *o = ws_ovr_upsert_locked(sid);
        if (o) { o->has_enabled = 1; o->enabled = enabled ? 1 : 0; }
        ws_rule_overrides_save();
    }
    wardensig_unlock();
    return found ? 0 : -1;
}

int wardensig_ext_rule_set_severity(uint32_t sid, const char *sev) {
    if (sid == 0 || !sev || !sev[0]) return -1;
    int found = 0;
    wardensig_lock();
    for (int i = 0; i < g_ext_count; i++) {
        if (g_ext[i].sid == sid) {
            ws_rule_severity(&g_ext[i], sev);
            found = 1;
        }
    }
    if (found) {
        WsRuleOverride *o = ws_ovr_upsert_locked(sid);
        if (o) snprintf(o->sev, sizeof(o->sev), "%s", sev);
        ws_rule_overrides_save();
    }
    wardensig_unlock();
    return found ? 0 : -1;
}

int wardensig_ext_rule_test_dryrun(const char *rule_line,
                                   const uint8_t *sample, int sample_len,
                                   uint16_t src_port, uint16_t dst_port,
                                   uint8_t proto, int *matched_out,
                                   char *err_out, size_t err_sz) {
    if (matched_out) *matched_out = 0;
    if (err_out && err_sz) err_out[0] = '\0';
    if (!rule_line || !rule_line[0]) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Empty rule line");
        return -1;
    }
    WsExtRule tmp;
    int rc = ws_parse_rule_into(rule_line, &tmp, err_out, err_sz);
    if (rc <= 0) return -1;

    WsPktView pv;
    memset(&pv, 0, sizeof(pv));
    pv.proto = proto ? proto : 6;
    pv.src_ip = (192u << 24) | (168u << 16) | (1u << 8) | 10u;
    pv.dst_ip = (93u << 24) | (184u << 16) | (216u << 8) | 34u;
    pv.src_port = src_port ? src_port : 54321;
    pv.dst_port = dst_port ? dst_port : 80;
    pv.tcp_flags = 0x18;
    pv.established = 1;
    pv.is_request = (pv.src_port >= 1024);
    pv.payload = sample;
    pv.payload_len = sample_len;
    int m = ws_match_rule_locked(&tmp, &pv, 1);
    ws_ext_rule_free(&tmp);
    if (matched_out) *matched_out = m;
    return 0;
}

/* ==================================================================
 *  IOC YUKLEYICI (IP / CIDR / domain / JA3)
 *    ~/.config/ashwire/ioc/<file>.txt ve /usr/share/ashwire/ioc/<file>.txt
 *    Satir: "ip 1.2.3.4" | "cidr 1.2.3.0/24" | "domain evil.com" |
 *           "ja3 <32hex>" veya tur oneki olmadan otomatik algila
 * ================================================================== */

#define WS_IOC_MAX 1024

static uint32_t g_ioc_ips[WS_IOC_MAX];
static int g_ioc_ip_n = 0;

typedef struct { uint32_t net; uint32_t mask; int bits; } WsCidr;
static WsCidr g_ioc_cidrs[WS_IOC_MAX];
static int g_ioc_cidr_n = 0;

static DevAddrNet g_ioc_nets6[WS_IOC_MAX];
static int g_ioc_net6_n = 0;

static char g_ioc_domains[WS_IOC_MAX][128];
static int g_ioc_dom_n = 0;

static char g_ioc_ja3[WS_IOC_MAX][40];
static int g_ioc_ja3_n = 0;

static int ws_is_hexstr(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

static void ws_ioc_add_token(char *tok) {
    if (!tok || !tok[0]) return;
    while (*tok == ' ' || *tok == '\t') tok++;
    char *sp = tok;
    while (*sp && *sp != ' ' && *sp != '\t') sp++;
    if (*sp) *sp = 0;

    if (!strcasecmp(tok, "ip")) return; /* tur oneki: deger bir sonraki token */
    if (strncasecmp(tok, "ip:", 3) == 0) tok += 3;
    else if (strncasecmp(tok, "cidr:", 5) == 0) tok += 5;
    else if (strncasecmp(tok, "domain:", 7) == 0) tok += 7;
    else if (strncasecmp(tok, "ja3:", 4) == 0) tok += 4;
    if (!tok[0]) return;

    DevAddrNet n6;
    if (devaddr_net_parse(tok, &n6)) {
        if (g_ioc_net6_n < WS_IOC_MAX) g_ioc_nets6[g_ioc_net6_n++] = n6;
        return;
    }
    if (strchr(tok, '/')) {
        char *slash = strchr(tok, '/');
        *slash = 0;
        char *ep = NULL;
        long bits = strtol(slash + 1, &ep, 10);
        struct in_addr a;
        if (!slash[1] || !ep || *ep != '\0' || bits < 1 || bits > 32 ||
            inet_pton(AF_INET, tok, &a) != 1) return;
        uint32_t mask = htonl(0xFFFFFFFFu << (32 - (int)bits));
        if (g_ioc_cidr_n < WS_IOC_MAX) {
            g_ioc_cidrs[g_ioc_cidr_n].net = a.s_addr & mask;
            g_ioc_cidrs[g_ioc_cidr_n].mask = mask;
            g_ioc_cidrs[g_ioc_cidr_n].bits = (int)bits;
            g_ioc_cidr_n++;
        }
        return;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, tok, &a) == 1) {
        if (g_ioc_ip_n < WS_IOC_MAX) g_ioc_ips[g_ioc_ip_n++] = a.s_addr;
        return;
    }
    size_t tl = strlen(tok);
    if ((tl == 32 || tl == 64) && ws_is_hexstr(tok, tl)) {
        if (g_ioc_ja3_n < WS_IOC_MAX && tl == 32) {
            ws_lower_copy(g_ioc_ja3[g_ioc_ja3_n], sizeof(g_ioc_ja3[0]), tok);
            g_ioc_ja3_n++;
        }
        return;
    }
    /* domain */
    if (strchr(tok, '.') && g_ioc_dom_n < WS_IOC_MAX) {
        ws_lower_copy(g_ioc_domains[g_ioc_dom_n], sizeof(g_ioc_domains[0]), tok);
        g_ioc_dom_n++;
    }
}

static void ws_load_ioc_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        if (!ws_has_suffix(de->d_name, ".txt") && !ws_has_suffix(de->d_name, ".ioc") &&
            !ws_has_suffix(de->d_name, ".csv"))
            continue;
        char path[768];
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            char *h = strchr(line, '#');
            if (h) *h = 0;
            char *s = ws_trim(line);
            if (!s[0]) continue;
            /* virgul/noktali virgulu bosluga cevir */
            for (char *c = s; *c; c++)
                if (*c == ',' || *c == ';' || *c == '\t') *c = ' ';
            char *save = NULL;
            (void)save;
            char *cur = s;
            while (*cur) {
                while (*cur == ' ') cur++;
                if (!*cur) break;
                char *nx = cur;
                while (*nx && *nx != ' ') nx++;
                char *next = *nx ? nx + 1 : nx;
                *nx = 0;
                ws_ioc_add_token(cur);
                cur = next;
            }
        }
        fclose(f);
    }
    closedir(d);
}

void wardensig_ioc_reload(void) {
    g_ioc_ip_n = g_ioc_cidr_n = g_ioc_net6_n = g_ioc_dom_n = g_ioc_ja3_n = 0;
    char dir[512];
    if (ash_config_path("ioc", dir, sizeof(dir)) == 0)
        ws_load_ioc_dir(dir);
    ws_load_ioc_dir("/usr/share/ashwire/ioc");
}

int wardensig_ioc_count(void) {
    return g_ioc_ip_n + g_ioc_cidr_n + g_ioc_net6_n + g_ioc_dom_n + g_ioc_ja3_n;
}

int wardensig_ioc_check_ip(uint32_t ip_be, char *hit, size_t hitlen) {
    if (!ip_be) return 0;
    int found = 0;
    uint8_t a6[16];
    int is6 = devaddr_is_id(ntohl(ip_be)) && devaddr_ip6(ntohl(ip_be), a6);
    ws_rdlock();
    if (is6) {
        for (int i = 0; i < g_ioc_net6_n && !found; i++) {
            if (!devaddr_net_has(&g_ioc_nets6[i], a6)) continue;
            char s[46] = "";
            inet_ntop(AF_INET6, g_ioc_nets6[i].net, s, sizeof(s));
            if (hit && hitlen) snprintf(hit, hitlen, g_ioc_nets6[i].bits < 128 ? "%s/%d" : "%s", s, g_ioc_nets6[i].bits);
            found = 1;
        }
        ws_rdunlock();
        return found;
    }
    for (int i = 0; i < g_ioc_ip_n && !found; i++) {
        if (g_ioc_ips[i] == ip_be) {
            if (hit && hitlen) {
                struct in_addr a; a.s_addr = ip_be;
                inet_ntop(AF_INET, &a, hit, (socklen_t)hitlen);
            }
            found = 1;
        }
    }
    for (int i = 0; i < g_ioc_cidr_n && !found; i++) {
        if ((ip_be & g_ioc_cidrs[i].mask) == g_ioc_cidrs[i].net) {
            if (hit && hitlen) {
                struct in_addr a; a.s_addr = g_ioc_cidrs[i].net;
                char s[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, &a, s, sizeof(s));
                snprintf(hit, hitlen, "%s/%d", s, g_ioc_cidrs[i].bits);
            }
            found = 1;
        }
    }
    ws_rdunlock();
    return found;
}

int wardensig_ioc_check_domain(const char *domain, char *hit, size_t hitlen) {
    if (!domain || !domain[0]) return 0;
    char d[192];
    ws_lower_copy(d, sizeof(d), domain);
    size_t n = strlen(d);
    while (n > 0 && d[n - 1] == '.') d[--n] = 0;
    int found = 0;
    ws_rdlock();
    for (int i = 0; i < g_ioc_dom_n && !found; i++) {
        const char *x = g_ioc_domains[i];
        size_t xl = strlen(x);
        if (xl == 0 || xl > n) continue;
        if (strcmp(d, x) == 0 ||
            (n > xl && d[n - xl - 1] == '.' && strcmp(d + n - xl, x) == 0)) {
            if (hit && hitlen) snprintf(hit, hitlen, "%s", x);
            found = 1;
        }
    }
    ws_rdunlock();
    return found;
}

int wardensig_ioc_check_ja3(const char *ja3, char *hit, size_t hitlen) {
    if (!ja3 || !ja3[0]) return 0;
    int found = 0;
    ws_rdlock();
    for (int i = 0; i < g_ioc_ja3_n && !found; i++) {
        if (strcasecmp(g_ioc_ja3[i], ja3) == 0) {
            if (hit && hitlen) snprintf(hit, hitlen, "%s", g_ioc_ja3[i]);
            found = 1;
        }
    }
    ws_rdunlock();
    return found;
}

/* ==================================================================
 *  HTTP NORMALIZASYONU
 *   - %XX URL decode (cift kodlamaya karsi 2 tur)
 *   - '+' -> bosluk, lowercase
 *   - "/./" ve "/../" cozumu, "//" kisaltma
 * ================================================================== */

static int ws_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int wardensig_normalize_http(const uint8_t *in, int n, char *out, int outlen) {
    if (!in || n <= 0 || !out || outlen <= 1) return 0;
    if (n > 32768) n = 32768;
    char *tmp = (char *)malloc((size_t)n + 1);
    if (!tmp) return 0;
    for (int i = 0; i < n; i++) tmp[i] = (char)tolower((unsigned char)in[i]);
    int tn = n;
    tmp[tn] = 0;

    /* URL decode (en fazla 2 tur) + '+' -> ' ' */
    for (int pass = 0; pass < 2; pass++) {
        char *dst = (char *)malloc((size_t)tn + 1);
        if (!dst) break;
        int dn = 0, changed = 0;
        for (int i = 0; i < tn; i++) {
            char c = tmp[i];
            if (c == '%' && i + 2 < tn) {
                int hi = ws_hexval(tmp[i + 1]), lo = ws_hexval(tmp[i + 2]);
                if (hi >= 0 && lo >= 0) {
                    int v = hi * 16 + lo;
                    dst[dn++] = (v >= 32 && v < 127) ? (char)tolower(v) : ' ';
                    i += 2;
                    changed = 1;
                    continue;
                }
            }
            if (c == '+') { dst[dn++] = ' '; changed = 1; continue; }
            dst[dn++] = c;
        }
        dst[dn] = 0;
        free(tmp);
        tmp = dst;
        tn = dn;
        if (!changed) break;
    }

    /* Path normalizasyonu: "//" kisalt, "/./" ve "/../" coz */
    char *res = (char *)malloc((size_t)tn + 1);
    if (!res) { free(tmp); return 0; }
    int rn = 0, i = 0;
    while (i < tn) {
        if (tmp[i] == '/') {
            /* Preserve scheme separator "://" (e.g. http://, https://) */
            if (rn > 0 && res[rn - 1] == '/' && !(rn >= 2 && res[rn - 2] == ':')) {
                i++;
                continue;
            }
            res[rn++] = '/';
            i++;
            int j = i;
            while (j < tn && tmp[j] != '/') j++;
            int slen = j - i;
            if (slen == 1 && tmp[i] == '.') {
                rn--;               /* "/./" -> "/" */
                i = j;
            } else if (slen == 2 && tmp[i] == '.' && tmp[i + 1] == '.') {
                rn--;               /* sondaki '/' */
                if (rn > 0 && res[rn - 1] != ' ' && res[rn - 1] != '\t' && res[rn - 1] != '\n') {
                    while (rn > 0 && res[rn - 1] != '/' && res[rn - 1] != ' ' &&
                           res[rn - 1] != '\t' && res[rn - 1] != '\n') rn--;
                    if (rn > 0 && res[rn - 1] == '/') rn--;
                }
                i = j;
            }
        } else {
            res[rn++] = tmp[i++];
        }
    }
    res[rn] = 0;
    free(tmp);

    int copy = rn < outlen - 1 ? rn : outlen - 1;
    memcpy(out, res, (size_t)copy);
    out[copy] = 0;
    free(res);
    return copy;
}

/* ==================================================================
 *  TLS ClientHello -> JA3 / JA4 / SNI
 * ================================================================== */

static int ws_is_grease(uint16_t v) {
    return ((v & 0x0F0F) == 0x0A0A) && ((v >> 8) == (v & 0xFF));
}

static int ws_u16_cmp(const void *a, const void *b) {
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

typedef struct { uint16_t type; int off; int len; } WsExt;

int wardensig_tls_clienthello_ex(const uint8_t *p, int len, int is_quic,
                                 char *ja3, size_t ja3len,
                                 char *ja4, size_t ja4len,
                                 char *sni, size_t snilen) {
    if (ja3 && ja3len) ja3[0] = 0;
    if (ja4 && ja4len) ja4[0] = 0;
    if (sni && snilen) sni[0] = 0;
    if (!p || len < 9) return 0;

    const uint8_t *hs = NULL;
    int hlen = 0;
    if (p[0] == 0x16 && p[1] == 0x03) {
        int rec_len = ws_be16(p + 3);
        if (rec_len > len - 5) rec_len = len - 5;
        hs = p + 5;
        hlen = rec_len;
    } else if (is_quic && p[0] == 0x01) {
        /* QUIC CRYPTO frame carries raw TLS Handshake message without 5B record layer */
        hs = p;
        hlen = len;
    } else {
        return 0;
    }
    if (hlen < 4 || hs[0] != 0x01) return 0;          /* ClientHello */
    int ch_len = (hs[1] << 16) | (hs[2] << 8) | hs[3];
    if (ch_len + 4 > hlen) ch_len = hlen - 4;
    const uint8_t *ch = hs + 4;
    int clen = ch_len;
    if (clen < 38) return 0;

    uint16_t legacy_ver = ws_be16(ch);
    int off = 34;
    int sid_len = ch[off++];
    if (off + sid_len > clen) return 0;
    off += sid_len;
    if (off + 2 > clen) return 0;
    int cs_len = ws_be16(ch + off); off += 2;
    if (cs_len < 2 || off + cs_len > clen) return 0;
    const uint8_t *cs = ch + off;
    int cs_n = cs_len / 2;
    off += cs_len;
    if (off >= clen) return 0;
    int comp_len = ch[off++];
    if (off + comp_len > clen) return 0;
    off += comp_len;

    WsExt exts[128];
    int ext_n = 0;
    if (off + 2 <= clen) {
        int ext_total = ws_be16(ch + off); off += 2;
        if (off + ext_total > clen) ext_total = clen - off;
        int eoff = off, eend = off + ext_total;
        while (eoff + 4 <= eend && ext_n < 128) {
            uint16_t et = ws_be16(ch + eoff);
            int el = ws_be16(ch + eoff + 2);
            int ed = eoff + 4;
            if (ed + el > eend) break;
            exts[ext_n].type = et;
            exts[ext_n].off = ed;
            exts[ext_n].len = el;
            ext_n++;
            eoff = ed + el;
        }
    }

    uint16_t ciphers[512];
    int cn = 0;
    for (int i = 0; i < cs_n && cn < 512; i++) {
        uint16_t v = ws_be16(cs + i * 2);
        if (!ws_is_grease(v)) ciphers[cn++] = v;
    }
    uint16_t exttypes[128];
    int en = 0;
    for (int i = 0; i < ext_n; i++)
        if (!ws_is_grease(exts[i].type)) exttypes[en++] = exts[i].type;

    uint16_t groups[64]; int gn = 0;
    uint8_t fmts[16]; int fn = 0;
    uint16_t sigalgs[64]; int sgn = 0;
    char alpn0[32] = {0};
    int has_sv = 0;
    uint16_t sv_max = 0;

    for (int i = 0; i < ext_n; i++) {
        const uint8_t *e = ch + exts[i].off;
        int el = exts[i].len;
        if (exts[i].type == 0 && el >= 5 && sni && snilen) {
            int ll = ws_be16(e);
            if (ll > el - 2) ll = el - 2;
            int k = 2;
            while (k + 3 <= 2 + ll) {
                int nt = e[k];
                int nl = ws_be16(e + k + 1);
                if (k + 3 + nl > 2 + ll) break;
                if (nt == 0 && nl > 0) {
                    int cl = nl < (int)snilen - 1 ? nl : (int)snilen - 1;
                    for (int z = 0; z < cl; z++) sni[z] = (char)tolower(e[k + 3 + z]);
                    sni[cl] = 0;
                    break;
                }
                k += 3 + nl;
            }
        } else if (exts[i].type == 10 && el >= 2) {
            int n2 = ws_be16(e);
            if (n2 > el - 2) n2 = el - 2;
            for (int k = 0; k + 2 <= n2 && gn < 64; k += 2) {
                uint16_t g = ws_be16(e + 2 + k);
                if (!ws_is_grease(g)) groups[gn++] = g;
            }
        } else if (exts[i].type == 11 && el >= 1) {
            int n2 = e[0];
            if (n2 > el - 1) n2 = el - 1;
            for (int k = 0; k < n2 && fn < 16; k++) fmts[fn++] = e[1 + k];
        } else if (exts[i].type == 13 && el >= 2) {
            int n2 = ws_be16(e);
            if (n2 > el - 2) n2 = el - 2;
            for (int k = 0; k + 2 <= n2 && sgn < 64; k += 2)
                sigalgs[sgn++] = ws_be16(e + 2 + k);
        } else if (exts[i].type == 16 && el >= 3) {
            int n2 = ws_be16(e);
            if (n2 > el - 2) n2 = el - 2;
            if (n2 >= 1 && 1 + e[2] <= n2) {
                int pl = e[2];
                if (pl > (int)sizeof(alpn0) - 1) pl = (int)sizeof(alpn0) - 1;
                memcpy(alpn0, e + 3, (size_t)pl);
                alpn0[pl] = 0;
            }
        } else if (exts[i].type == 43 && el >= 1) {
            int n2 = e[0];
            if (n2 > el - 1) n2 = el - 1;
            for (int k = 0; k + 2 <= n2; k += 2) {
                uint16_t v = ws_be16(e + 1 + k);
                if (!ws_is_grease(v) && v > sv_max) sv_max = v;
            }
            has_sv = 1;
        }
    }

    /* ---- JA3 ---- */
    char jbuf[4096];
    size_t ju = 0;
    jbuf[0] = 0;
    ws_sb_add(jbuf, sizeof(jbuf), &ju, "%u,", (unsigned)legacy_ver);
    for (int i = 0; i < cn; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)ciphers[i]);
    ws_sb_add(jbuf, sizeof(jbuf), &ju, ",");
    for (int i = 0; i < en; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)exttypes[i]);
    ws_sb_add(jbuf, sizeof(jbuf), &ju, ",");
    for (int i = 0; i < gn; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)groups[i]);
    ws_sb_add(jbuf, sizeof(jbuf), &ju, ",");
    for (int i = 0; i < fn; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)fmts[i]);
    if (ja3 && ja3len >= 33) ws_md5_hex((const uint8_t *)jbuf, ju, ja3);

    /* ---- JA4 ---- */
    if (ja4 && ja4len >= 40) {
        const char *ver = "00";
        if ((has_sv && sv_max >= 0x0304) || legacy_ver == 0x0304) ver = "13";
        else if (legacy_ver == 0x0303) ver = "12";
        else if (legacy_ver == 0x0302) ver = "11";
        else if (legacy_ver == 0x0301) ver = "10";
        char ac[3] = "00";
        if (alpn0[0]) {
            /* FoxIO JA4 spec: first and LAST character of first ALPN value */
            size_t al = strlen(alpn0);
            unsigned char a0 = (unsigned char)alpn0[0];
            unsigned char a1 = (unsigned char)alpn0[al - 1];
            if (!isalnum(a0) || !isalnum(a1)) {
                static const char hx[] = "0123456789abcdef";
                ac[0] = hx[(a0 >> 4) & 0x0F];
                ac[1] = hx[a1 & 0x0F];
            } else {
                ac[0] = (char)a0;
                ac[1] = (char)a1;
            }
        }
        /* FoxIO JA4 spec: JA4_a extension count includes SNI (0x0000) and ALPN (0x0010),
         * while JA4_c excludes both. */
        int en2 = en > 99 ? 99 : en;
        int cn2 = cn > 99 ? 99 : cn;
        char ja4a[32];
        snprintf(ja4a, sizeof(ja4a), "%c%s%s%02d%02d%c%c",
                 is_quic ? 'q' : 't', ver,
                 (sni && sni[0]) ? "d" : "i", cn2, en2, ac[0], ac[1]);

        uint16_t csort[512];
        int csc = cn;
        memcpy(csort, ciphers, sizeof(uint16_t) * (size_t)csc);
        qsort(csort, (size_t)csc, sizeof(uint16_t), ws_u16_cmp);
        char bstr[4096];
        size_t bu = 0;
        bstr[0] = 0;
        for (int i = 0; i < csc; i++)
            ws_sb_add(bstr, sizeof(bstr), &bu, "%s%04x", i ? "," : "", (unsigned)csort[i]);
        char hb[65] = {0}, hc[65] = {0};
        if (bu > 0) ws_sha256_hex((const uint8_t *)bstr, bu, hb);
        else snprintf(hb, sizeof(hb), "000000000000");

        uint16_t esort[128];
        int esc = 0;
        for (int i = 0; i < en; i++)
            if (exttypes[i] != 0x0000 && exttypes[i] != 0x0010) esort[esc++] = exttypes[i];
        qsort(esort, (size_t)esc, sizeof(uint16_t), ws_u16_cmp);
        char cstr[4096];
        size_t cu = 0;
        cstr[0] = 0;
        for (int i = 0; i < esc; i++)
            ws_sb_add(cstr, sizeof(cstr), &cu, "%s%04x", i ? "," : "", (unsigned)esort[i]);
        if (sgn > 0) {
            ws_sb_add(cstr, sizeof(cstr), &cu, "_");
            for (int i = 0; i < sgn; i++)
                ws_sb_add(cstr, sizeof(cstr), &cu, "%s%04x", i ? "," : "", (unsigned)sigalgs[i]);
        }
        if (cu > 0) ws_sha256_hex((const uint8_t *)cstr, cu, hc);
        else snprintf(hc, sizeof(hc), "000000000000");
        snprintf(ja4, ja4len, "%s_%.12s_%.12s", ja4a, hb, hc);
    }
    return 1;
}

int wardensig_tls_clienthello(const uint8_t *p, int len,
                              char *ja3, size_t ja3len,
                              char *ja4, size_t ja4len,
                              char *sni, size_t snilen) {
    return wardensig_tls_clienthello_ex(p, len, 0, ja3, ja3len, ja4, ja4len, sni, snilen);
}

int wardensig_tls_serverhello_ex(const uint8_t *payload, int len, int is_quic,
                                 char *ja3s, size_t ja3slen,
                                 char *ja4s, size_t ja4slen) {
    if (ja3s && ja3slen) ja3s[0] = 0;
    if (ja4s && ja4slen) ja4s[0] = 0;
    if (!payload || len < 42) return 0;

    const uint8_t *hs = NULL;
    int rec_len = 0;
    if (payload[0] == 0x16 && payload[1] == 0x03) {
        rec_len = ws_be16(payload + 3);
        if (rec_len <= 0 || 5 + rec_len > len) rec_len = len - 5;
        hs = payload + 5;
    } else if (is_quic && payload[0] == 0x02) {
        rec_len = len;
        hs = payload;
    } else {
        return 0;
    }
    if (rec_len < 39) return 0;
    if (hs[0] != 0x02) return 0; /* HandshakeType = ServerHello (2) */
    int hs_len = ((int)hs[1] << 16) | ((int)hs[2] << 8) | hs[3];
    if (hs_len <= 0 || 4 + hs_len > rec_len) hs_len = rec_len - 4;
    const uint8_t *sh = hs + 4;
    int slen = hs_len;
    if (slen < 38) return 0;

    uint16_t ver = ws_be16(sh);
    int off = 2 + 32; /* version + random */
    if (off >= slen) return 0;
    int sid_len = sh[off++];
    if (off + sid_len + 3 > slen) return 0;
    off += sid_len;

    uint16_t cipher = ws_be16(sh + off);
    off += 2;
    off += 1; /* compression method */

    uint16_t exttypes[128];
    int en = 0;
    uint16_t sv_sel = ver;
    char alpn0[32] = {0};
    if (off + 2 <= slen) {
        int ext_total = ws_be16(sh + off);
        off += 2;
        if (off + ext_total > slen) ext_total = slen - off;
        int eoff = off, eend = off + ext_total;
        while (eoff + 4 <= eend && en < 128) {
            uint16_t et = ws_be16(sh + eoff);
            int el = ws_be16(sh + eoff + 2);
            int ed = eoff + 4;
            if (ed + el > eend) break;
            if (!ws_is_grease(et)) {
                exttypes[en++] = et;
                if (et == 43 && el == 2) sv_sel = ws_be16(sh + ed);
                else if (et == 16 && el >= 3) {
                    int n2 = ws_be16(sh + ed);
                    if (n2 > el - 2) n2 = el - 2;
                    if (n2 >= 1 && 1 + sh[ed + 2] <= n2) {
                        int pl = sh[ed + 2];
                        if (pl > (int)sizeof(alpn0) - 1) pl = (int)sizeof(alpn0) - 1;
                        memcpy(alpn0, sh + ed + 3, (size_t)pl);
                        alpn0[pl] = 0;
                    }
                }
            }
            eoff = ed + el;
        }
    }

    char jbuf[1024];
    size_t ju = 0;
    jbuf[0] = 0;
    ws_sb_add(jbuf, sizeof(jbuf), &ju, "%u,%u,", (unsigned)ver, (unsigned)cipher);
    for (int i = 0; i < en; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)exttypes[i]);
    if (ja3s && ja3slen >= 33) ws_md5_hex((const uint8_t *)jbuf, ju, ja3s);

    /* FoxIO JA4S: <t|q><ver><ext_cnt:02d><alpn2>_<cipher:04x>_<ext_sha256_12> */
    if (ja4s && ja4slen >= 32) {
        const char *vs = "00";
        if (sv_sel >= 0x0304) vs = "13";
        else if (sv_sel == 0x0303) vs = "12";
        else if (sv_sel == 0x0302) vs = "11";
        else if (sv_sel == 0x0301) vs = "10";
        char ac[3] = "00";
        if (alpn0[0]) {
            size_t al = strlen(alpn0);
            unsigned char a0 = (unsigned char)alpn0[0];
            unsigned char a1 = (unsigned char)alpn0[al - 1];
            if (isalnum(a0) && isalnum(a1)) { ac[0] = (char)a0; ac[1] = (char)a1; }
            else {
                static const char hx[] = "0123456789abcdef";
                ac[0] = hx[(a0 >> 4) & 0x0F];
                ac[1] = hx[a1 & 0x0F];
            }
        }
        int en2 = en > 99 ? 99 : en;
        char estr[1024];
        size_t eu = 0;
        estr[0] = 0;
        for (int i = 0; i < en; i++)
            ws_sb_add(estr, sizeof(estr), &eu, "%s%04x", i ? "," : "", (unsigned)exttypes[i]);
        char he[65] = {0};
        if (eu > 0) ws_sha256_hex((const uint8_t *)estr, eu, he);
        else snprintf(he, sizeof(he), "000000000000");
        snprintf(ja4s, ja4slen, "%c%s%02d%c%c_%04x_%.12s",
                 is_quic ? 'q' : 't', vs, en2, ac[0], ac[1], (unsigned)cipher, he);
    }
    return 1;
}

int wardensig_tls_serverhello(const uint8_t *payload, int len,
                              char *ja3s, size_t ja3slen) {
    return wardensig_tls_serverhello_ex(payload, len, 0, ja3s, ja3slen, NULL, 0);
}

/* FoxIO JA4H: HTTP Client Fingerprint
 * <m2><ver><c|n><r|n><hcnt:02d><lang4>_<hdr_sha12>_<ck_name_sha12>_<ck_val_sha12> */
static int ws_str_cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int wardensig_http_ja4h(const uint8_t *payload, int len,
                        char *ja4h, size_t ja4hlen) {
    if (ja4h && ja4hlen) ja4h[0] = 0;
    if (!payload || len < 12 || !ja4h || ja4hlen < 48) return 0;

    /* Verify HTTP method + request line */
    const uint8_t *sp1 = (const uint8_t *)memchr(payload, ' ', (size_t)(len < 16 ? len : 16));
    if (!sp1 || sp1 == payload) return 0;
    int mlen = (int)(sp1 - payload);
    if (mlen < 2 || mlen > 10) return 0;
    for (int i = 0; i < mlen; i++) if (!isupper(payload[i])) return 0;
    char m2[3] = { (char)tolower(payload[0]), (char)tolower(payload[1]), 0 };

    const uint8_t *eol = (const uint8_t *)memchr(payload, '\n', (size_t)len);
    if (!eol) return 0;
    const char *ver = "11";
    int rl_len = (int)(eol - payload);
    if (rl_len >= 8) {
        if (ws_mem_ci(payload, rl_len, "HTTP/1.0")) ver = "10";
        else if (ws_mem_ci(payload, rl_len, "HTTP/2")) ver = "20";
        else if (ws_mem_ci(payload, rl_len, "HTTP/3")) ver = "30";
    }

    int has_cookie = 0, has_referer = 0, hcnt = 0;
    char lang[5] = "0000";
    char hnames[2048];
    size_t hu = 0;
    hnames[0] = 0;
    char ck_raw[1024];
    ck_raw[0] = 0;

    const uint8_t *p = eol + 1;
    const uint8_t *end = payload + len;
    while (p < end) {
        if (*p == '\r' || *p == '\n') break;
        const uint8_t *le = (const uint8_t *)memchr(p, '\n', (size_t)(end - p));
        int llen = le ? (int)(le - p) : (int)(end - p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == '\n')) llen--;
        const uint8_t *col = (const uint8_t *)memchr(p, ':', (size_t)llen);
        if (col && col > p) {
            char hn[64];
            int hnl = (int)(col - p);
            if (hnl >= (int)sizeof(hn)) hnl = (int)sizeof(hn) - 1;
            memcpy(hn, p, (size_t)hnl);
            hn[hnl] = 0;
            const uint8_t *val = col + 1;
            int vlen = llen - (int)(val - p);
            while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

            if (strcasecmp(hn, "Cookie") == 0) {
                has_cookie = 1;
                if (vlen > 0 && !ck_raw[0]) {
                    int cp = vlen < (int)sizeof(ck_raw) - 1 ? vlen : (int)sizeof(ck_raw) - 1;
                    memcpy(ck_raw, val, (size_t)cp);
                    ck_raw[cp] = 0;
                }
            } else if (strcasecmp(hn, "Referer") == 0) {
                has_referer = 1;
            } else {
                hcnt++;
                ws_sb_add(hnames, sizeof(hnames), &hu, "%s%s", hu ? "," : "", hn);
                if (strcasecmp(hn, "Accept-Language") == 0 && vlen > 0) {
                    int lw = 0;
                    for (int k = 0; k < vlen && lw < 4; k++) {
                        if (val[k] == ',' || val[k] == ';') break;
                        if (isalnum(val[k])) lang[lw++] = (char)tolower(val[k]);
                    }
                    while (lw < 4) lang[lw++] = '0';
                    lang[4] = 0;
                }
            }
        }
        if (!le) break;
        p = le + 1;
    }
    if (hcnt > 99) hcnt = 99;
    char hh[65] = "000000000000";
    if (hu > 0) ws_sha256_hex((const uint8_t *)hnames, hu, hh);

    char hc_name[65] = "000000000000";
    char hc_val[65]  = "000000000000";
    if (has_cookie && ck_raw[0]) {
        char *cnames[32], *cvals[32];
        int cn = 0;
        char ctmp1[1024], ctmp2[1024];
        snprintf(ctmp1, sizeof(ctmp1), "%s", ck_raw);
        snprintf(ctmp2, sizeof(ctmp2), "%s", ck_raw);
        char *sv1 = NULL;
        for (char *tok = strtok_r(ctmp1, ";", &sv1); tok && cn < 32; tok = strtok_r(NULL, ";", &sv1)) {
            char *t = ws_trim(tok);
            if (!*t) continue;
            cvals[cn] = t;
            char *eq = strchr(t, '=');
            if (eq) {
                size_t nl = (size_t)(eq - t);
                char *nstr = (char *)malloc(nl + 1);
                if (nstr) { memcpy(nstr, t, nl); nstr[nl] = 0; cnames[cn] = nstr; cn++; }
            } else {
                char *nstr = strdup(t);
                if (nstr) { cnames[cn] = nstr; cn++; }
            }
        }
        if (cn > 0) {
            qsort(cnames, (size_t)cn, sizeof(char *), ws_str_cmp);
            qsort(cvals, (size_t)cn, sizeof(char *), ws_str_cmp);
            char bn[1024] = {0}, bv[1024] = {0};
            size_t bnu = 0, bvu = 0;
            for (int i = 0; i < cn; i++) {
                ws_sb_add(bn, sizeof(bn), &bnu, "%s%s", i ? "," : "", cnames[i]);
                ws_sb_add(bv, sizeof(bv), &bvu, "%s%s", i ? "," : "", cvals[i]);
                free(cnames[i]);
            }
            ws_sha256_hex((const uint8_t *)bn, bnu, hc_name);
            ws_sha256_hex((const uint8_t *)bv, bvu, hc_val);
        }
    }

    snprintf(ja4h, ja4hlen, "%s%s%c%c%02d%s_%.12s_%.12s_%.12s",
             m2, ver, has_cookie ? 'c' : 'n', has_referer ? 'r' : 'n',
             hcnt, lang, hh, hc_name, hc_val);
    return 1;
}

/* SSH HASSH / HASSH-Server (RFC 4253 SSH_MSG_KEXINIT type 20) */
static int ws_ssh_read_nl(const uint8_t *p, int len, int *off, char *out, size_t outsz) {
    if (*off + 4 > len) return -1;
    uint32_t nl = ((uint32_t)p[*off] << 24) | ((uint32_t)p[*off + 1] << 16) |
                  ((uint32_t)p[*off + 2] << 8) | p[*off + 3];
    *off += 4;
    if (nl > 4096 || *off + (int)nl > len) return -1;
    if (out && outsz) {
        size_t cp = nl < outsz - 1 ? nl : outsz - 1;
        memcpy(out, p + *off, cp);
        out[cp] = 0;
    }
    *off += (int)nl;
    return 0;
}

int wardensig_ssh_hassh(const uint8_t *payload, int len, int is_server,
                        char *hassh, size_t hasshlen) {
    if (hassh && hasshlen) hassh[0] = 0;
    if (!payload || len < 30 || !hassh || hasshlen < 33) return 0;

    /* Locate SSH binary packet (may follow SSH-2.0-... banner in same segment) */
    int base = 0;
    if (len > 8 && memcmp(payload, "SSH-", 4) == 0) {
        const uint8_t *nl = (const uint8_t *)memchr(payload, '\n', (size_t)len);
        if (!nl) return 0;
        base = (int)(nl - payload) + 1;
        if (len - base < 26) return 0;
    }
    const uint8_t *p = payload + base;
    int plen = len - base;
    uint32_t pkt_len = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                       ((uint32_t)p[2] << 8) | p[3];
    if (pkt_len < 20 || pkt_len > 65536) return 0;
    if (p[5] != 20) return 0; /* SSH_MSG_KEXINIT = 20 */

    int off = 6 + 16; /* 4B pkt_len + 1B pad_len + 1B msg_type + 16B cookie */
    char kex[2048] = {0}, enc_c2s[1024] = {0}, enc_s2c[1024] = {0};
    char mac_c2s[1024] = {0}, mac_s2c[1024] = {0};
    char cmp_c2s[256] = {0}, cmp_s2c[256] = {0};

    if (ws_ssh_read_nl(p, plen, &off, kex, sizeof(kex)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, NULL, 0) != 0) return 0;          /* host_key_algs */
    if (ws_ssh_read_nl(p, plen, &off, enc_c2s, sizeof(enc_c2s)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, enc_s2c, sizeof(enc_s2c)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, mac_c2s, sizeof(mac_c2s)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, mac_s2c, sizeof(mac_s2c)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, cmp_c2s, sizeof(cmp_c2s)) != 0) return 0;
    if (ws_ssh_read_nl(p, plen, &off, cmp_s2c, sizeof(cmp_s2c)) != 0) return 0;

    char hstr[2048];
    int hl = snprintf(hstr, sizeof(hstr), "%s;%s;%s;%s",
                      kex,
                      is_server ? enc_s2c : enc_c2s,
                      is_server ? mac_s2c : mac_c2s,
                      is_server ? cmp_s2c : cmp_c2s);
    if (hl <= 0) return 0;
    ws_md5_hex((const uint8_t *)hstr, (size_t)hl, hassh);
    return 1;
}

int wardensig_hassh_known_bad(const char *hassh, const char **name) {
    if (!hassh || !hassh[0]) return 0;
    /* Not here, although lists on the internet name them: ec7378c1... is the OpenSSH 7.9 - 8.1
     * client as it is shipped, 06046964... that of 7.4 - 7.8. */
    static const struct { const char *hash; const char *label; } k_bad[] = {
        { "b12d2871a1189eff20364cf5333619ee", "Paramiko / Python SSH Scanner" },
        { "c0f08b90d8f2899038c4c3979f6b8e3e", "Metasploit / Ruby Net::SSH" },
        { "51cba57125523ce4b9db67714a90bf6e", "Cobalt Strike / libssh2" },
        { "92674389fa1e47a27ddd8d9b63ecd42b", "AsyncSSH / Automated Tool" },
    };
    for (unsigned i = 0; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
        if (strcasecmp(hassh, k_bad[i].hash) == 0) {
            if (name) *name = k_bad[i].label;
            return 1;
        }
    }
    return 0;
}

/* FoxIO JA4SSH: SSH traffic behavioral fingerprint (200-packet window)
 * c<mode_c>s<mode_s>_c<pkts_c>s<pkts_s>_c<acks_c>s<acks_s> */
#define WS_JA4SSH_MAX 64
#define WS_JA4SSH_WIN 200
typedef struct {
    int      active;
    uint32_t ip_a, ip_b;
    uint16_t port_a, port_b;
    int      total_pkts;
    int      c_pkts, s_pkts, c_acks, s_acks;
    int      c_lens[16], c_cnts[16], c_uniq;
    int      s_lens[16], s_cnts[16], s_uniq;
    time_t   last_seen;
} WsJa4SshFlow;

static WsJa4SshFlow g_ja4ssh[WS_JA4SSH_MAX];
static pthread_mutex_t g_ja4ssh_lock = PTHREAD_MUTEX_INITIALIZER;

void wardensig_ja4ssh_reset(void) {
    pthread_mutex_lock(&g_ja4ssh_lock);
    memset(g_ja4ssh, 0, sizeof(g_ja4ssh));
    pthread_mutex_unlock(&g_ja4ssh_lock);
}

static void ws_mode_add(int lens[16], int cnts[16], int *uniq, int plen) {
    if (plen <= 0) return;
    for (int i = 0; i < *uniq; i++) {
        if (lens[i] == plen) { cnts[i]++; return; }
    }
    if (*uniq < 16) { lens[*uniq] = plen; cnts[*uniq] = 1; (*uniq)++; }
}

static int ws_mode_get(const int lens[16], const int cnts[16], int uniq) {
    int best_l = 0, best_c = 0;
    for (int i = 0; i < uniq; i++) {
        if (cnts[i] > best_c) { best_c = cnts[i]; best_l = lens[i]; }
    }
    return best_l;
}

int wardensig_ja4ssh_observe(uint32_t src_ip, uint32_t dst_ip,
                             uint16_t src_port, uint16_t dst_port,
                             int is_client_to_server, int payload_len,
                             int is_ack_only, char *ja4ssh_out, size_t out_sz,
                             char *role_out, size_t role_sz) {
    if (ja4ssh_out && out_sz) ja4ssh_out[0] = 0;
    if (role_out && role_sz) role_out[0] = 0;
    uint32_t a = src_ip, b = dst_ip;
    uint16_t pa = src_port, pb = dst_port;
    if (a > b || (a == b && pa > pb)) {
        uint32_t ti = a; a = b; b = ti;
        uint16_t tp = pa; pa = pb; pb = tp;
    }
    time_t now = ws_now_sec();
    int emitted = 0;
    pthread_mutex_lock(&g_ja4ssh_lock);
    int slot = -1, free_i = -1, old_i = 0;
    for (int i = 0; i < WS_JA4SSH_MAX; i++) {
        if (g_ja4ssh[i].active && now - g_ja4ssh[i].last_seen > 300) g_ja4ssh[i].active = 0;
        if (g_ja4ssh[i].active && g_ja4ssh[i].ip_a == a && g_ja4ssh[i].ip_b == b &&
            g_ja4ssh[i].port_a == pa && g_ja4ssh[i].port_b == pb) {
            slot = i; break;
        }
        if (!g_ja4ssh[i].active && free_i < 0) free_i = i;
        if (g_ja4ssh[i].last_seen < g_ja4ssh[old_i].last_seen) old_i = i;
    }
    if (slot < 0) {
        slot = free_i >= 0 ? free_i : old_i;
        memset(&g_ja4ssh[slot], 0, sizeof(WsJa4SshFlow));
        g_ja4ssh[slot].active = 1;
        g_ja4ssh[slot].ip_a = a; g_ja4ssh[slot].ip_b = b;
        g_ja4ssh[slot].port_a = pa; g_ja4ssh[slot].port_b = pb;
    }
    WsJa4SshFlow *f = &g_ja4ssh[slot];
    f->last_seen = now;
    f->total_pkts++;
    if (is_client_to_server) {
        if (is_ack_only) f->c_acks++;
        else { f->c_pkts++; ws_mode_add(f->c_lens, f->c_cnts, &f->c_uniq, payload_len); }
    } else {
        if (is_ack_only) f->s_acks++;
        else { f->s_pkts++; ws_mode_add(f->s_lens, f->s_cnts, &f->s_uniq, payload_len); }
    }
    if (f->total_pkts >= WS_JA4SSH_WIN) {
        int mc = ws_mode_get(f->c_lens, f->c_cnts, f->c_uniq);
        int ms = ws_mode_get(f->s_lens, f->s_cnts, f->s_uniq);
        if (ja4ssh_out && out_sz) {
            snprintf(ja4ssh_out, out_sz, "c%ds%d_c%ds%d_c%ds%d",
                     mc, ms, f->c_pkts, f->s_pkts, f->c_acks, f->s_acks);
        }
        if (role_out && role_sz) {
            if (mc >= 500 || ms >= 500)
                snprintf(role_out, role_sz, "File Transfer (SCP/SFTP)");
            /* A key pressed in a plain session makes 36 bytes, and 36 come back. Inside a tunnel
             * everything is wrapped twice: 76 and 76 (FoxIO, JA4SSH). And here it is the server
             * who types: it sends first, the client echoes. Many small lines from the server
             * alone are a log file that somebody watches. */
            else if (mc >= 68 && mc <= 120 && ms == mc && f->c_pkts >= 20 && f->s_pkts >= 20)
                snprintf(role_out, role_sz, "Reverse Shell / Tunnel");
            else
                snprintf(role_out, role_sz, "Interactive Shell");
        }
        /* Reset window counters for next epoch */
        f->total_pkts = 0; f->c_pkts = f->s_pkts = f->c_acks = f->s_acks = 0;
        f->c_uniq = f->s_uniq = 0;
        emitted = 1;
    }
    pthread_mutex_unlock(&g_ja4ssh_lock);
    return emitted;
}

static __thread char g_tls_ja3_label[64];

int wardensig_ja3_known_bad(const char *ja3, const char **name) {
    if (!ja3 || !ja3[0]) return 0;
    char src[48] = {0}, lbl[48] = {0};
    if (threat_intel_check_ja3(ja3, src, sizeof(src), lbl, sizeof(lbl))) {
        snprintf(g_tls_ja3_label, sizeof(g_tls_ja3_label), "%s", lbl[0] ? lbl : src);
        if (name) *name = g_tls_ja3_label;
        return 1;
    }
    return 0;
}

int wardensig_ja3s_known_bad(const char *ja3s, const char **name) {
    if (!ja3s || !ja3s[0]) return 0;
    char src[48] = {0}, lbl[48] = {0};
    if (threat_intel_check_ja3s(ja3s, src, sizeof(src), lbl, sizeof(lbl))) {
        snprintf(g_tls_ja3_label, sizeof(g_tls_ja3_label), "%s", lbl[0] ? lbl : src);
        if (name) *name = g_tls_ja3_label;
        return 1;
    }
    return 0;
}

/* ==================================================================
 *  C2 BEACONING — unified 16K multi-signal engine in behavior.c
 * ================================================================== */

void wardensig_beacon_reset(void) {
    behavior_beacon_reset();
}

/* ==================================================================
 *  RESPONDER (LLMNR / NBT-NS / mDNS zehirleme) + SMB LATERAL
 * ================================================================== */

#define WS_RESP_MAX   64
#define WS_RESP_NAMES 8
#define WS_RESP_SEC   600.0

/* A computer answers for its own name, over and over. A poisoner answers for every name that
 * somebody asks for. So the different names count, not the answers. */
typedef struct {
    uint32_t ip;
    double   first, last;
    int      n, told;
    uint32_t name[WS_RESP_NAMES];
} WsResp;

static WsResp g_resp[3][WS_RESP_MAX];

void wardensig_responder_reset(void) {
    pthread_mutex_lock(&g_ws_state_lock);
    memset(g_resp, 0, sizeof(g_resp));
    pthread_mutex_unlock(&g_ws_state_lock);
}

/* One DNS name at p[*at], small letters. Moves *at behind it. */
static int ws_dns_name(const uint8_t *p, int len, int *at, char *out, int cap) {
    int o = *at, w = 0, end = -1;
    for (int hops = 0; o < len && hops < 16;) {
        int l = p[o];
        if (!l) { if (end < 0) end = o + 1; break; }
        if (l >= 0xC0) {
            if (o + 1 >= len) return 0;
            if (end < 0) end = o + 2;
            o = (l & 0x3F) << 8 | p[o + 1];
            hops++;
            continue;
        }
        if (l > 63 || o + 1 + l > len) return 0;
        if (w && w < cap - 1) out[w++] = '.';
        for (int i = 0; i < l && w < cap - 1; i++) out[w++] = (char)tolower(p[o + 1 + i]);
        o += 1 + l;
    }
    out[w] = 0;
    if (end < 0) return 0;
    *at = end;
    return w > 0;
}

/* The name of a computer that this answer gives an address for; 0 = something else. */
static int ws_answered_name(int kind, const uint8_t *p, int len, char *out, int cap) {
    if (len < 13) return 0;
    if (kind == 1) {                                          /* NetBIOS: 16 letters in half bytes */
        if (len < 46 || p[12] != 32) return 0;
        int w = 0, type = (p[43] - 'A') << 4 | (p[44] - 'A');
        if (type >= 0x1B && type <= 0x1E) return 0;           /* the name of a workgroup: many may */
        for (int i = 0; i < 15 && w < cap - 1; i++) {
            int c = (p[13 + 2 * i] - 'A') << 4 | (p[14 + 2 * i] - 'A');
            if (c <= ' ' || c > 126) break;
            out[w++] = (char)tolower(c);
        }
        out[w] = 0;
        return w > 0;
    }
    int questions = p[4] << 8 | p[5], answers = p[6] << 8 | p[7], at = 12;
    for (int i = 0; i < questions && i < 4; i++) {
        if (!ws_dns_name(p, len, &at, out, cap)) return 0;
        at += 4;
    }
    for (int i = 0; i < answers && i < 16; i++) {
        if (!ws_dns_name(p, len, &at, out, cap) || at + 10 > len) return 0;
        int type = p[at] << 8 | p[at + 1];
        if (type == 1 || type == 28) return 1;
        at += 10 + (p[at + 8] << 8 | p[at + 9]);
    }
    return 0;
}

int wardensig_name_answer(uint32_t src_ip, int kind, const uint8_t *p, int len, double ts,
                          char *desc, size_t desclen) {
    static const char *const what[] = {"LLMNR", "NetBIOS", "mDNS"};
    char name[128];
    if (!src_ip || ts <= 0.0 || kind < 0 || kind > 2 || !p || !ws_answered_name(kind, p, len, name, sizeof(name))) return 0;
    pthread_mutex_lock(&g_ws_state_lock);
    WsResp *arr = g_resp[kind];
    int slot = -1, empty = -1, oldest = 0;
    for (int i = 0; i < WS_RESP_MAX; i++) {
        if (arr[i].ip == src_ip) { slot = i; break; }
        if (arr[i].ip == 0 && empty < 0) empty = i;
        if (arr[i].last < arr[oldest].last) oldest = i;
    }
    if (slot < 0) slot = empty >= 0 ? empty : oldest;
    WsResp *r = &arr[slot];
    if (r->ip != src_ip || ts - r->first > WS_RESP_SEC || ts < r->first) *r = (WsResp){.ip = src_ip, .first = ts};
    r->last = ts;
    const uint32_t h = slotidx_hash_str(name);
    int k = 0;
    while (k < r->n && r->name[k] != h) k++;
    const int is_new = k == r->n;
    if (is_new && r->n < WS_RESP_NAMES) r->name[r->n++] = h;
    const int proxy = is_new && !strncmp(name, "wpad", 4) && (!name[4] || name[4] == '.');
    const int need = kind == 2 ? 6 : 3;      /* mDNS: one server may offer several names */
    const int many = r->n >= need && !r->told;
    if (many) r->told = 1;
    const int n = r->n;
    pthread_mutex_unlock(&g_ws_state_lock);
    if (!proxy && !many) return 0;
    if (proxy) snprintf(desc, desclen, "answers by %s for \"wpad\": it wants to be the proxy of everybody", what[kind]);
    else snprintf(desc, desclen, "answers by %s for %d different names, lastly \"%.40s\": it wants to be everybody", what[kind], n, name);
    return 1;
}

int wardensig_smb_admin_share(const uint8_t *p, int len, char *desc, size_t desclen) {
    if (!p || len < 8) return 0;
    int smb = 0;
    int lim = len < 16 ? len : 16;
    for (int i = 0; i + 4 <= lim; i++) {
        if ((p[i] == 0xFF || p[i] == 0xFE) && p[i + 1] == 'S' &&
            p[i + 2] == 'M' && p[i + 3] == 'B') {
            smb = 1;
            break;
        }
    }
    if (!smb) return 0;
    const char *hit = NULL;
    if (ws_mem_ci(p, len, "admin$") || ws_mem_ci_utf16(p, len, "admin$"))
        hit = "ADMIN$";
    else if (ws_mem_ci(p, len, "\\c$") || ws_mem_ci_utf16(p, len, "\\c$"))
        hit = "C$";
    else if ((ws_mem_ci(p, len, "ntlmssp") || ws_mem_ci_utf16(p, len, "ntlmssp")) &&
             (ws_mem_ci(p, len, "ipc$") || ws_mem_ci_utf16(p, len, "ipc$")))
        hit = "IPC$ + NTLMSSP";
    if (!hit) return 0;
    if (desc && desclen)
        snprintf(desc, desclen,
                 "SMB admin share access: %s (possible PsExec / Pass-the-Hash)", hit);
    return 1;
}


/* ==================================================================
 *  AG SINIFI + TLS SERTIFIKA ANOMALISI (TLS <= 1.2 Certificate)
 *  TLS 1.3'te Certificate sifreli oldugundan bu dedektor yalnizca acik
 *  (TLS 1.0-1.2) sunucu sertifikalarini gorebilir; gorduklerinde
 *  expire / self-signed / IP-CN / kisa omur / rastgele CN anomalilerini
 *  isaretler.
 * ================================================================== */

static uint32_t g_home_base, g_home_mask;      /* mask 0: only the private ranges */

void wardensig_set_home_net(uint32_t base, uint32_t mask) {
    g_home_base = base & mask;
    g_home_mask = mask;
}

int wardensig_ip_is_private(uint32_t ip) {
    if (!ip) return 1;
    if (devaddr_is_id(ip)) return devaddr_id_inside(ip);
    if (g_home_mask && (ip & g_home_mask) == g_home_base) return 1;      /* a university, a provider */
    uint8_t a = (uint8_t)(ip >> 24), b = (uint8_t)(ip >> 16);
    if (a == 0 || a == 10 || a == 127) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    if (a == 192 && b == 168) return 1;
    if (a == 169 && b == 254) return 1;
    if (a == 100 && b >= 64 && b <= 127) return 1;
    if (a >= 224) return 1;   /* multicast / reserved */
    return 0;
}

static int ws_der_at(const uint8_t *p, int len, int off,
                     int *tag, int *voff, int *vlen, int *next) {
    if (!p || off < 0 || off + 2 > len) return -1;
    int t = p[off];
    int i = off + 1;
    uint32_t ul = p[i++];
    if (ul & 0x80u) {
        int nb = (int)(ul & 0x7Fu);
        if (nb == 0 || nb > 4 || i + nb > len) return -1;
        ul = 0;
        for (int k = 0; k < nb; k++) ul = (ul << 8) | (uint32_t)p[i++];
    }
    if (ul > (uint32_t)(len - i)) return -1;
    int l = (int)ul;
    if (tag) *tag = t;
    if (voff) *voff = i;
    if (vlen) *vlen = l;
    if (next) *next = i + l;
    return 0;
}

static int64_t ws_days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static int64_t ws_asn1_time(const uint8_t *s, int len) {
    char buf[24];
    int n = len < 20 ? len : 20;
    memcpy(buf, s, (size_t)n);
    buf[n] = 0;
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (len >= 15) {
        if (sscanf(buf, "%4d%2d%2d%2d%2d%2d", &y, &mo, &d, &h, &mi, &se) != 6)
            return 0;
    } else if (len >= 13) {
        if (sscanf(buf, "%2d%2d%2d%2d%2d%2d", &y, &mo, &d, &h, &mi, &se) != 6)
            return 0;
        y += (y >= 50) ? 1900 : 2000;
    } else return 0;
    if (mo < 1 || mo > 12 || d < 1 || d > 31) return 0;
    return ws_days_from_civil(y, mo, d) * 86400 +
           (int64_t)h * 3600 + (int64_t)mi * 60 + se;
}

static int ws_name_cn(const uint8_t *p, int len, char *out, size_t outlen) {
    if (out && outlen) out[0] = 0;
    for (int i = 0; i + 7 <= len; i++) {
        if (p[i] == 0x06 && p[i + 1] == 0x03 && p[i + 2] == 0x55 &&
            p[i + 3] == 0x04 && p[i + 4] == 0x03) {
            int tag, voff, vlen, next;
            if (ws_der_at(p, len, i + 5, &tag, &voff, &vlen, &next) == 0 &&
                (tag == 0x0C || tag == 0x13 || tag == 0x14 ||
                 tag == 0x16 || tag == 0x1E)) {
                int c = vlen;
                if (c > (int)outlen - 1) c = (int)outlen - 1;
                if (c < 0) c = 0;
                if (out && c) memcpy(out, p + voff, (size_t)c);
                if (out) out[c] = 0;
                return 1;
            }
        }
    }
    return 0;
}

static void ws_cert_san(const uint8_t *p, int len, char *first_dns,
                        size_t dnslen, int *has_ip) {
    if (first_dns && dnslen) first_dns[0] = 0;
    if (has_ip) *has_ip = 0;
    for (int i = 0; i + 5 < len; i++) {
        if (p[i] == 0x06 && p[i + 1] == 0x03 && p[i + 2] == 0x55 &&
            p[i + 3] == 0x1D && p[i + 4] == 0x11) {
            int tag, voff, vlen, next;
            int off = i + 5;
            if (ws_der_at(p, len, off, &tag, &voff, &vlen, &next) != 0) return;
            if (tag == 0x01) {   /* critical BOOLEAN */
                off = next;
                if (ws_der_at(p, len, off, &tag, &voff, &vlen, &next) != 0)
                    return;
            }
            if (tag != 0x04) return;
            const uint8_t *g = p + voff;
            int gl = vlen, go = 0;
            /* Unwrap RFC 5280 GeneralNames outer DER SEQUENCE (0x30) inside OCTET STRING */
            {
                int st, sv, svl, snx;
                if (ws_der_at(g, gl, 0, &st, &sv, &svl, &snx) == 0 && st == 0x30) {
                    g = g + sv;
                    gl = svl;
                    go = 0;
                }
            }
            while (go + 2 <= gl) {
                int gt, gv, gvl, gnext;
                if (ws_der_at(g, gl, go, &gt, &gv, &gvl, &gnext) != 0) break;
                if (gt == 0x82 && gvl > 0) {
                    if (first_dns && !first_dns[0]) {
                        int c = gvl;
                        if (c > (int)dnslen - 1) c = (int)dnslen - 1;
                        memcpy(first_dns, g + gv, (size_t)c);
                        first_dns[c] = 0;
                    }
                } else if (gt == 0x87) {
                    if (has_ip) *has_ip = 1;
                }
                go = gnext;
            }
            return;
        }
    }
}

static void ws_why_add(char *buf, size_t cap, size_t *used, const char *fmt, ...) {
    if (!buf || cap == 0 || !used) return;
    if (*used > 0) ws_sb_add(buf, cap, used, ", ");
    if (*used >= cap - 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n > 0) {
        *used += (size_t)n;
        if (*used > cap - 1) *used = cap - 1;
    }
}

int wardensig_tls_cert_anomaly(const uint8_t *payload, int len,
                               char *desc, size_t desclen) {
    if (desc && desclen) desc[0] = 0;
    if (!payload || len < 9) return 0;
    if (payload[0] != 0x16) return 0;

    /* Locate Certificate (0x0B) handshake message across coalesced TLS records / messages */
    int body = -1;
    int rpos = 0;
    while (rpos + 5 <= len && payload[rpos] == 0x16) {
        int rlen = (payload[rpos + 3] << 8) | payload[rpos + 4];
        int rend = rpos + 5 + rlen;
        if (rend > len) rend = len;
        int hpos = rpos + 5;
        while (hpos + 4 <= rend) {
            uint8_t htype = payload[hpos];
            int hlen = (payload[hpos + 1] << 16) | (payload[hpos + 2] << 8) |
                       payload[hpos + 3];
            if (htype == 0x0B) {
                body = hpos + 4;
                break;
            }
            if (hlen < 0 || hpos + 4 + hlen > rend) break;
            hpos += 4 + hlen;
        }
        if (body >= 0) break;
        if (rlen <= 0 || rpos + 5 + rlen > len) break;
        rpos += 5 + rlen;
    }
    if (body < 0 || body + 6 > len) return 0;
    int certlen = (payload[body + 3] << 16) | (payload[body + 4] << 8) |
                  payload[body + 5];
    if (certlen <= 0) return 0;
    const uint8_t *der = payload + body + 6;
    if (body + 6 + certlen > len) certlen = len - (body + 6);
    if (certlen < 20) return 0;

    int tag, voff, vlen, next;
    if (ws_der_at(der, certlen, 0, &tag, &voff, &vlen, &next) != 0 ||
        tag != 0x30) return 0;
    int ttag, tvoff, tvlen, tnext;
    if (ws_der_at(der, certlen, voff, &ttag, &tvoff, &tvlen, &tnext) != 0 ||
        ttag != 0x30) return 0;

    int off = tvoff, end = tvoff + tvlen;
    int ct, cv, cl, cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0) return 0;
    if (ct == 0xA0) {   /* [0] version */
        off = cn;
        if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0) return 0;
    }
    if (ct != 0x02) return 0;   /* serialNumber */
    off = cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30)
        return 0;               /* signature AlgorithmIdentifier */
    off = cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30)
        return 0;               /* issuer */
    const uint8_t *issuer = der + cv;
    int issuer_len = cl;
    off = cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30)
        return 0;               /* validity */
    const uint8_t *validity = der + cv;
    int validity_len = cl;
    off = cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30)
        return 0;               /* subject */
    const uint8_t *subject = der + cv;
    int subject_len = cl;

    int64_t nb = 0, na = 0;
    int t2, v2, l2, n2 = 0;
    if (ws_der_at(validity, validity_len, 0, &t2, &v2, &l2, &n2) == 0 &&
        (t2 == 0x17 || t2 == 0x18))
        nb = ws_asn1_time(validity + v2, l2);
    if (n2 > 0 &&
        ws_der_at(validity, validity_len, n2, &t2, &v2, &l2, &n2) == 0 &&
        (t2 == 0x17 || t2 == 0x18))
        na = ws_asn1_time(validity + v2, l2);

    char cname[128] = {0}, san_dns[128] = {0};
    int san_ip = 0;
    int has_cn = ws_name_cn(subject, subject_len, cname, sizeof(cname));
    ws_cert_san(der, certlen, san_dns, sizeof(san_dns), &san_ip);
    (void)san_ip;

    int64_t now = (int64_t)ws_now_sec();
    int mask = 0;
    char why[192];
    size_t wu = 0;
    why[0] = 0;
    int self_signed = (issuer && subject && issuer_len == subject_len &&
                       memcmp(issuer, subject, (size_t)issuer_len) == 0);

    if (na > 0 && na < now) {
        mask |= 1;
        ws_why_add(why, sizeof(why), &wu, "suresi dolmus");
    } else if (na > 0 && nb > 0 && na > nb && na - nb < 30LL * 86400) {
        mask |= 8;
        ws_why_add(why, sizeof(why), &wu, "kisa omurlu (%d gun)",
                  (int)((na - nb) / 86400));
    }
    if (nb > 0 && nb > now - 86400) {
        mask |= 16;
        ws_why_add(why, sizeof(why), &wu, "cok yeni sertifika");
    }
    if (self_signed) {
        mask |= 2;
        ws_why_add(why, sizeof(why), &wu, "self-signed");
    }
    if (has_cn && cname[0]) {
        struct in_addr a;
        if (inet_pton(AF_INET, cname, &a) == 1) {
            mask |= 4;
            ws_why_add(why, sizeof(why), &wu, "IP-tabanli CN");
        } else if (!strchr(cname, '.') && !strchr(cname, ' ') &&
                   strlen(cname) >= 8) {
            int vowels = 0, digits = 0;
            size_t cl2 = strlen(cname);
            for (size_t k = 0; k < cl2; k++) {
                char c2 = (char)tolower((unsigned char)cname[k]);
                if (c2 == 'a' || c2 == 'e' || c2 == 'i' ||
                    c2 == 'o' || c2 == 'u') vowels++;
                else if (c2 >= '0' && c2 <= '9') digits++;
            }
            if (vowels == 0 || (cl2 >= 10 && digits * 2 >= (int)cl2)) {
                mask |= 32;
                ws_why_add(why, sizeof(why), &wu, "random/high-entropy CN");
            }
        }
    } else if (!san_dns[0]) {
        mask |= 32;
        ws_why_add(why, sizeof(why), &wu, "empty CN and SAN");
    }
    if (!mask) return 0;
    if (desc && desclen) {
        snprintf(desc, desclen, "TLS certificate anomaly: %s | CN=%s%s",
                 why, has_cn ? cname : "-",
                 san_dns[0] ? "" : " (no SAN)");
    }
    return mask;
}

/* FoxIO JA4X: X.509 Certificate Fingerprint (<issuer_oids_sha12>_<subj_oids_sha12>_<ext_oids_sha12>)
 * Also extracts subject CN, issuer CN, and SHA-256 certificate fingerprint. */
static void ws_collect_oids_hex(const uint8_t *p, int len, char *out, size_t outsz) {
    size_t u = 0;
    out[0] = 0;
    for (int i = 0; i + 2 < len; i++) {
        if (p[i] == 0x06) {
            int ol = p[i + 1];
            if (ol > 0 && ol <= 32 && i + 2 + ol <= len) {
                if (u > 0) ws_sb_add(out, outsz, &u, ",");
                for (int k = 0; k < ol; k++)
                    ws_sb_add(out, outsz, &u, "%02x", (unsigned)p[i + 2 + k]);
                i += 1 + ol;
            }
        }
    }
}

int wardensig_tls_cert_ja4x(const uint8_t *payload, int len,
                            char *ja4x, size_t ja4xlen,
                            char *subject_out, size_t subj_sz,
                            char *issuer_out, size_t iss_sz,
                            char *fp_out, size_t fp_sz) {
    if (ja4x && ja4xlen) ja4x[0] = 0;
    if (subject_out && subj_sz) subject_out[0] = 0;
    if (issuer_out && iss_sz) issuer_out[0] = 0;
    if (fp_out && fp_sz) fp_out[0] = 0;
    if (!payload || len < 20) return 0;

    const uint8_t *der = NULL;
    int certlen = 0;
    if (payload[0] == 0x30) {
        /* Raw DER X.509 certificate */
        der = payload;
        certlen = len;
    } else if (payload[0] == 0x16) {
        int body = -1, rpos = 0;
        while (rpos + 5 <= len && payload[rpos] == 0x16) {
            int rlen = (payload[rpos + 3] << 8) | payload[rpos + 4];
            int rend = rpos + 5 + rlen;
            if (rend > len) rend = len;
            int hpos = rpos + 5;
            while (hpos + 4 <= rend) {
                uint8_t htype = payload[hpos];
                int hlen = (payload[hpos + 1] << 16) | (payload[hpos + 2] << 8) | payload[hpos + 3];
                if (htype == 0x0B) { body = hpos + 4; break; }
                if (hlen < 0 || hpos + 4 + hlen > rend) break;
                hpos += 4 + hlen;
            }
            if (body >= 0) break;
            if (rlen <= 0 || rpos + 5 + rlen > len) break;
            rpos += 5 + rlen;
        }
        if (body < 0 || body + 6 > len) return 0;
        certlen = (payload[body + 3] << 16) | (payload[body + 4] << 8) | payload[body + 5];
        if (certlen <= 0) return 0;
        der = payload + body + 6;
        if (body + 6 + certlen > len) certlen = len - (body + 6);
    } else {
        return 0;
    }
    if (!der || certlen < 20) return 0;

    int tag, voff, vlen, next;
    if (ws_der_at(der, certlen, 0, &tag, &voff, &vlen, &next) != 0 || tag != 0x30) return 0;
    int ttag, tvoff, tvlen, tnext;
    if (ws_der_at(der, certlen, voff, &ttag, &tvoff, &tvlen, &tnext) != 0 || ttag != 0x30) return 0;

    int off = tvoff, end = tvoff + tvlen;
    int ct, cv, cl, cn;
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0) return 0;
    if (ct == 0xA0) { off = cn; if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0) return 0; }
    if (ct != 0x02) return 0;
    off = cn; /* signature */
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30) return 0;
    off = cn; /* issuer */
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30) return 0;
    const uint8_t *issuer = der + cv; int issuer_len = cl;
    off = cn; /* validity */
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30) return 0;
    off = cn; /* subject */
    if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0 || ct != 0x30) return 0;
    const uint8_t *subject = der + cv; int subject_len = cl;
    off = cn;

    /* Locate optional [3] extensions (0xA3) */
    const uint8_t *exts = NULL; int exts_len = 0;
    while (off < end) {
        if (ws_der_at(der, end, off, &ct, &cv, &cl, &cn) != 0) break;
        if (ct == 0xA3) { exts = der + cv; exts_len = cl; break; }
        off = cn;
    }

    if (subject_out && subj_sz) ws_name_cn(subject, subject_len, subject_out, subj_sz);
    if (issuer_out && iss_sz)   ws_name_cn(issuer, issuer_len, issuer_out, iss_sz);
    if (fp_out && fp_sz >= 65)  ws_sha256_hex(der, (size_t)certlen, fp_out);

    if (ja4x && ja4xlen >= 40) {
        char ioids[512], soids[512], eoids[512];
        ws_collect_oids_hex(issuer, issuer_len, ioids, sizeof(ioids));
        ws_collect_oids_hex(subject, subject_len, soids, sizeof(soids));
        if (exts && exts_len > 0) ws_collect_oids_hex(exts, exts_len, eoids, sizeof(eoids));
        else eoids[0] = 0;
        char hi[65] = "000000000000", hs[65] = "000000000000", he[65] = "000000000000";
        if (ioids[0]) ws_sha256_hex((const uint8_t *)ioids, strlen(ioids), hi);
        if (soids[0]) ws_sha256_hex((const uint8_t *)soids, strlen(soids), hs);
        if (eoids[0]) ws_sha256_hex((const uint8_t *)eoids, strlen(eoids), he);
        snprintf(ja4x, ja4xlen, "%.12s_%.12s_%.12s", hi, hs, he);
    }
    return 1;
}

/* ==================================================================
 *  VERI SIZDIRMA (DATA EXFILTRATION)
 *  Ayni (ic kaynak -> dis hedef) cifti icin 60 sn'lik pencerede giden
 *  hacim ve giden/gelen orani izlenir. Esik: >=2 MB giden VE oran >=4
 *  (ya da tek basina >=8 MB giden). Iki yonlu paketler ayni kayda
 *  islenir; gelen bayt baseline olarak kullanilir.
 * ================================================================== */

#define WS_EXF_MAX        2048   /* power of 2 */
#define WS_EXF_PROBE      8
#define WS_EXF_WINDOW     60.0
#define WS_EXF_BYTES_MIN  (2 * 1024 * 1024)
#define WS_EXF_BYTES_HARD (8 * 1024 * 1024)
#define WS_EXF_RATIO      4
#define WS_EXF_COOLDOWN   120.0
#define WS_EXF_STEP       (64 * 1024)

typedef struct {
    uint32_t src, dst;
    double   first, last, last_alert;
    uint64_t out_bytes, in_bytes;
    uint64_t fresh;      /* outbound bytes not handed to the daily count yet */
    int      used;
} WsExf;

static WsExf g_exf[WS_EXF_MAX];

void wardensig_exfil_reset(void) {
    pthread_mutex_lock(&g_ws_state_lock);
    memset(g_exf, 0, sizeof(g_exf));
    pthread_mutex_unlock(&g_ws_state_lock);
}

/* Books one packet; NULL when it does not cross the network border. */
static WsExf *ws_exf_track(uint32_t src_ip, uint32_t dst_ip, int payload_len, double ts) {
    if (!src_ip || !dst_ip || payload_len <= 0 || ts <= 0.0) return NULL;
    int src_priv = wardensig_ip_is_private(src_ip);
    int dst_priv = wardensig_ip_is_private(dst_ip);
    if (src_priv == dst_priv) return NULL;   /* ic-ic veya dis-dis: kapsam disi */
    uint32_t key_src = src_priv ? src_ip : dst_ip;
    uint32_t key_dst = src_priv ? dst_ip : src_ip;

    uint32_t base = key_src * 2654435761u ^ key_dst * 2246822519u;
    base ^= base >> 15;
    WsExf *e = NULL;
    for (uint32_t p = 0; p < WS_EXF_PROBE; p++) {
        WsExf *c = &g_exf[(base + p) & (WS_EXF_MAX - 1)];
        if (c->used && c->src == key_src && c->dst == key_dst) { e = c; break; }
        if (!e || (e->used && (!c->used || c->last < e->last))) e = c;   /* free, else oldest */
    }
    int same = e->used && e->src == key_src && e->dst == key_dst;
    if (!same || ts - e->first > WS_EXF_WINDOW || ts < e->first) {
        double keep_alert = same ? e->last_alert : 0;
        uint64_t keep_fresh = same ? e->fresh : 0;
        memset(e, 0, sizeof(*e));
        e->used = 1;
        e->src = key_src;
        e->dst = key_dst;
        e->first = ts;
        e->fresh = keep_fresh;
        e->last_alert = (keep_alert > 0.0 && ts >= keep_alert &&
                         ts - keep_alert < WS_EXF_COOLDOWN) ? keep_alert : 0.0;
    }
    e->last = ts;
    if (src_priv) {
        e->out_bytes += (uint64_t)payload_len;
        e->fresh += (uint64_t)payload_len;
    } else {
        e->in_bytes += (uint64_t)payload_len;
    }
    return e;
}

static int ws_exf_large(const WsExf *e) {
    uint64_t beh_min = 0;
    behavior_get_params(NULL, NULL, &beh_min);
    /* Keep the 2 MB pre-filter floor so quiet IoT devices (<1 MB/day) sending
     * 5-6 MB still reach ids_judge_upload(); honor lower user-configured floors. */
    uint64_t min_b = (beh_min > 0 && beh_min < WS_EXF_BYTES_MIN) ? beh_min : WS_EXF_BYTES_MIN;
    return e->out_bytes >= WS_EXF_BYTES_HARD ||
           (e->out_bytes >= min_b &&
            e->out_bytes >= (uint64_t)WS_EXF_RATIO * (e->in_bytes + 1));
}

int wardensig_exfil_step(uint32_t src_ip, uint32_t dst_ip, int payload_len,
                         double ts, uint64_t *fresh) {
    pthread_mutex_lock(&g_ws_state_lock);
    WsExf *e = ws_exf_track(src_ip, dst_ip, payload_len, ts);
    if (!e || e->src != src_ip || e->fresh < WS_EXF_STEP) {
        pthread_mutex_unlock(&g_ws_state_lock);
        return 0;
    }
    *fresh = e->fresh;
    e->fresh = 0;
    int rc = ws_exf_large(e) ? 2 : 1;
    pthread_mutex_unlock(&g_ws_state_lock);
    return rc;
}

/* ==================================================================
 *  KERBEROS: AS-REP ROASTING / KERBEROASTING
 *
 *  What a client asks for proves nothing: every Windows PC still offers RC4. What counts is the
 *  ticket that it gets (TGS-REP, AS-REP), for whom and how it is sealed. Somebody who wants to
 *  crack passwords collects tickets for many services (T1558.003) or many users (T1558.004).
 * ================================================================== */

#define WS_KRB_MAX    256
#define WS_KRB_NAMES  40
#define WS_KRB_SEC    300.0
#define WS_KRB_RC4    5      /* different services with RC4: one or two old devices are normal */
#define WS_KRB_ANY    25     /* different services at all: a sign-in needs less than ten */
#define WS_KRB_USERS  4

typedef struct {
    uint32_t client;
    double   first, last;
    int      n[3], told[3];                   /* [0] RC4 services, [1] all services, [2] users */
    uint32_t name[3][WS_KRB_NAMES];
} WsKrb;

static WsKrb g_krb[WS_KRB_MAX];

void wardensig_kerberos_reset(void) {
    pthread_mutex_lock(&g_ws_state_lock);
    memset(g_krb, 0, sizeof(g_krb));
    pthread_mutex_unlock(&g_ws_state_lock);
}

typedef struct { const uint8_t *p, *end; } WsDer;

/* The next element if it has this tag: *in is what is inside, d moves behind it. */
static int ws_der(WsDer *d, int tag, WsDer *in) {
    if (d->end - d->p < 2 || d->p[0] != tag) return 0;
    const uint8_t *q = d->p + 2;
    size_t n = d->p[1];
    if (n & 0x80) {
        int k = (int)(n & 0x7F);
        if (k < 1 || k > 3 || d->end - q < k) return 0;
        for (n = 0; k--; q++) n = n << 8 | *q;
    }
    /* A reply over TCP can go on in the next segment. What is needed stands at its beginning. */
    const uint8_t *e = n > (size_t)(d->end - q) ? d->end : q + n;
    *in = (WsDer){q, e};
    d->p = e;
    return 1;
}

/* PrincipalName as "service/host" */
static int ws_krb_name(WsDer d, char *out, size_t cap) {
    WsDer seq, type, list, names, s;
    size_t w = 0;
    if (!ws_der(&d, 0x30, &seq) || !ws_der(&seq, 0xA0, &type) || !ws_der(&seq, 0xA1, &list) || !ws_der(&list, 0x30, &names)) return 0;
    while (ws_der(&names, 0x1B, &s)) {
        if (w && w + 1 < cap) out[w++] = '/';
        for (; s.p < s.end && w + 1 < cap; s.p++) out[w++] = (char)tolower(*s.p);
    }
    out[w] = 0;
    return w > 0;
}

static int ws_krb_etype(WsDer d) {
    WsDer seq, e, i;
    return ws_der(&d, 0x30, &seq) && ws_der(&seq, 0xA0, &e) && ws_der(&e, 0x02, &i) && i.end - i.p == 1 ? *i.p : -1;
}

/* Remembers the name; the number of different ones. */
static int ws_krb_note(WsKrb *k, int which, const char *name) {
    const uint32_t h = slotidx_hash_str(name);
    for (int i = 0; i < k->n[which]; i++)
        if (k->name[which][i] == h) return k->n[which];
    if (k->n[which] < WS_KRB_NAMES) k->name[which][k->n[which]++] = h;
    return k->n[which];
}

int wardensig_kerberos_observe(uint32_t src_ip, uint32_t dst_ip,
                               const uint8_t *payload, int len, double ts,
                               int *kind, char *desc, size_t desclen) {
    (void)src_ip;
    if (!payload || len < 16 || ts <= 0.0 || !dst_ip) return 0;
    if (payload[0] == 0 && (payload[4] == 0x6B || payload[4] == 0x6D)) { payload += 4; len -= 4; }      /* TCP: length first */
    const int as = payload[0] == 0x6B;
    if (!as && payload[0] != 0x6D) return 0;

    /* KDC-REP: [3] realm, [4] user, [5] ticket, [6] the part for the client */
    WsDer d = {payload, payload + len}, rep, seq, x, t, ticket;
    char user[96] = "", service[128] = "";
    int ticket_type = -1, reply_type = -1;
    if (!ws_der(&d, payload[0], &rep) || !ws_der(&rep, 0x30, &seq)) return 0;
    for (int tag = 0xA0; tag <= 0xA6; tag++) {
        if (!ws_der(&seq, tag, &x)) continue;
        if (tag == 0xA4) ws_krb_name(x, user, sizeof(user));
        else if (tag == 0xA5 && ws_der(&x, 0x61, &t) && ws_der(&t, 0x30, &ticket)) {
            WsDer y;
            for (int u = 0xA0; u <= 0xA3; u++) {
                if (!ws_der(&ticket, u, &y)) continue;
                if (u == 0xA2) ws_krb_name(y, service, sizeof(service));
                else if (u == 0xA3) ticket_type = ws_krb_etype(y);
            }
        } else if (tag == 0xA6) reply_type = ws_krb_etype(x);
    }
    const int rc4 = (as ? reply_type : ticket_type) == 23;
    if (as ? !rc4 || !user[0] : !service[0] || !strncmp(service, "krbtgt", 6)) return 0;

    pthread_mutex_lock(&g_ws_state_lock);
    WsKrb *k = NULL, *old = &g_krb[0];
    for (int i = 0; i < WS_KRB_MAX && !k; i++) {
        if (g_krb[i].client == dst_ip) k = &g_krb[i];
        else if (g_krb[i].last < old->last) old = &g_krb[i];
    }
    if (!k || ts - k->first > WS_KRB_SEC || ts < k->first) {
        if (!k) k = old;
        *k = (WsKrb){.client = dst_ip, .first = ts};
    }
    k->last = ts;
    int which = -1, n = 0;
    if (as) { if ((n = ws_krb_note(k, 2, user)) >= WS_KRB_USERS) which = 2; }
    else {
        int all = ws_krb_note(k, 1, service);
        if (rc4 && (n = ws_krb_note(k, 0, service)) >= WS_KRB_RC4) which = 0;
        else if (all >= WS_KRB_ANY) { which = 1; n = all; }
    }
    const int say = which >= 0 && !k->told[which];
    if (say) k->told[which] = 1;
    const double since = ts - k->first;
    pthread_mutex_unlock(&g_ws_state_lock);
    if (!say) return 0;
    *kind = which == 2 ? 2 : which == 1 ? 3 : 1;
    snprintf(desc, desclen,
             which == 2 ? "got sign-in replies for %d users within %.0fs, sealed with RC4: their passwords can be cracked"
             : which == 1 ? "got tickets for %d different services within %.0fs: they can be cracked at leisure"
                          : "got tickets for %d services within %.0fs, sealed with RC4: their passwords can be cracked", n, since);
    return 1;
}

/* Detector state that must not be shared between live traffic and a sandbox. */
static WardenSwap g_sandbox_swap[] = {
    {&g_fb_table, sizeof(g_fb_table), NULL}, {&g_fb_ix, sizeof(g_fb_ix), NULL},
    {&g_df_table, sizeof(g_df_table), NULL}, {&g_df_ix, sizeof(g_df_ix), NULL},
    {&g_ja4ssh, sizeof(g_ja4ssh), NULL},
    {&g_resp, sizeof(g_resp), NULL},
    {&g_exf, sizeof(g_exf), NULL},
    {&g_krb, sizeof(g_krb), NULL},
    {&g_ws_sandbox, sizeof(g_ws_sandbox), NULL},
    {&g_ws_virtual_ts, sizeof(g_ws_virtual_ts), NULL}
};
#define SANDBOX_SWAP_N (int)(sizeof(g_sandbox_swap) / sizeof(g_sandbox_swap[0]))

int wardensig_sandbox_alloc(void) {
    if (warden_swap_alloc(g_sandbox_swap, SANDBOX_SWAP_N) != 0) return -1;
    *(int *)g_sandbox_swap[8].shadow = 1;
    return 0;
}
void wardensig_sandbox_exchange(void) {
    pthread_mutex_lock(&g_fb_lock);
    pthread_mutex_lock(&g_df_lock);
    pthread_mutex_lock(&g_ja4ssh_lock);
    pthread_mutex_lock(&g_ws_state_lock);
    warden_swap_exchange(g_sandbox_swap, SANDBOX_SWAP_N);
    pthread_mutex_unlock(&g_ws_state_lock);
    pthread_mutex_unlock(&g_ja4ssh_lock);
    pthread_mutex_unlock(&g_df_lock);
    pthread_mutex_unlock(&g_fb_lock);
}
void wardensig_sandbox_free(void) {
    if (g_sandbox_swap[0].shadow) free(*(WsFlowbitSlot **)g_sandbox_swap[0].shadow);
    if (g_sandbox_swap[1].shadow) slotidx_free(g_sandbox_swap[1].shadow);
    if (g_sandbox_swap[2].shadow) free(*(WsDfSlot **)g_sandbox_swap[2].shadow);
    if (g_sandbox_swap[3].shadow) slotidx_free(g_sandbox_swap[3].shadow);
    warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
}
