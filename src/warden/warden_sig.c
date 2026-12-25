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
#include "warden_sig.h"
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
#include <regex.h>
#include <arpa/inet.h>
#include <time.h>

/* ==================================================================
 *  KILIT (Sprint 2.1): ids_rules_reload() vs canli AC taramasi yarisi.
 *  Yeniden kurulum (ac_reset/add/build, rules/ioc reload) cagiran tarafta
 *  wardensig_lock() ... wardensig_unlock() ile sarilir; AC taramasi ve IOC
 *  kontrolleri kilidi kendileri alir. Ic ice cagri yoktur.
 * ================================================================== */

static platform_mutex_t g_ws_mutex;
static int g_ws_mutex_ready = 0;

void wardensig_lock(void) {
    if (!g_ws_mutex_ready) {
        platform_mutex_init(&g_ws_mutex);
        g_ws_mutex_ready = 1;
    }
    platform_mutex_lock(&g_ws_mutex);
}

void wardensig_unlock(void) {
    if (g_ws_mutex_ready) platform_mutex_unlock(&g_ws_mutex);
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
 *  AHO-CORASICK COKLU DESEN MOTORU
 * ================================================================== */

#define AC_MAX_NODES 65536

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

static WsPattern g_pat[WARDENSIG_MAX_PATTERNS];
static int g_pat_count = 0;

static ACNode *g_nodes = NULL;
static ACEdge *g_edges = NULL;
static ACOut  *g_outs  = NULL;
static int g_node_count = 0, g_edge_count = 0, g_out_count = 0;
static int g_ac_built = 0;

void wardensig_ac_reset(void) {
    for (int i = 0; i < g_pat_count; i++) {
        free(g_pat[i].needle);
        g_pat[i].needle = NULL;
    }
    g_pat_count = 0;
    free(g_nodes); g_nodes = NULL;
    free(g_edges); g_edges = NULL;
    free(g_outs);  g_outs  = NULL;
    g_node_count = g_edge_count = g_out_count = 0;
    g_ac_built = 0;
}

int wardensig_ac_add_bytes(const uint8_t *bytes, int len, int tag) {
    if (!bytes || len <= 0) return -1;
    if (g_pat_count >= WARDENSIG_MAX_PATTERNS) return -1;
    if (len > 255) len = 255;
    char *cp = (char *)malloc((size_t)len + 1);
    if (!cp) return -1;
    for (int i = 0; i < len; i++) cp[i] = (char)tolower((unsigned char)bytes[i]);
    cp[len] = 0;
    g_pat[g_pat_count].needle = cp;
    g_pat[g_pat_count].len = len;
    g_pat[g_pat_count].tag = tag;
    g_ac_built = 0;
    return g_pat_count++;
}

int wardensig_ac_add(const char *needle, int tag) {
    if (!needle || !needle[0]) return -1;
    return wardensig_ac_add_bytes((const uint8_t *)needle, (int)strlen(needle), tag);
}

static int ac_find_child(int node, unsigned char c) {
    if (!g_nodes || node < 0 || node >= g_node_count) return -1;
    for (int e = g_nodes[node].first_edge; e >= 0; e = g_edges[e].next)
        if (g_edges[e].ch == c) return g_edges[e].to;
    return -1;
}

static int ac_add_child(int node, unsigned char c) {
    int found = ac_find_child(node, c);
    if (found >= 0) return found;
    if (g_node_count >= AC_MAX_NODES || g_edge_count >= AC_MAX_NODES) return -1;
    int nn = g_node_count++;
    g_nodes[nn].first_edge = -1;
    g_nodes[nn].fail = 0;
    g_nodes[nn].out = -1;
    int ee = g_edge_count++;
    g_edges[ee].ch = c;
    g_edges[ee].to = nn;
    g_edges[ee].next = g_nodes[node].first_edge;
    g_nodes[node].first_edge = ee;
    return nn;
}

int wardensig_ac_build(void) {
    g_ac_built = 0;
    if (!g_nodes) g_nodes = (ACNode *)calloc(AC_MAX_NODES, sizeof(ACNode));
    if (!g_edges) g_edges = (ACEdge *)calloc(AC_MAX_NODES, sizeof(ACEdge));
    if (!g_outs)  g_outs  = (ACOut *)calloc(WARDENSIG_MAX_PATTERNS, sizeof(ACOut));
    if (!g_nodes || !g_edges || !g_outs) return -1;
    g_node_count = 1;
    g_edge_count = 0;
    g_out_count = 0;
    g_nodes[0].first_edge = -1;
    g_nodes[0].fail = 0;
    g_nodes[0].out = -1;

    for (int i = 0; i < g_pat_count; i++) {
        int node = 0;
        int failed = 0;
        for (int k = 0; k < g_pat[i].len; k++) {
            int nx = ac_add_child(node, (unsigned char)g_pat[i].needle[k]);
            if (nx < 0) { failed = 1; break; }
            node = nx;
        }
        if (!failed && g_out_count < WARDENSIG_MAX_PATTERNS) {
            int oi = g_out_count++;
            g_outs[oi].pat = i;
            g_outs[oi].next = g_nodes[node].out;
            g_nodes[node].out = oi;
        }
    }
    int *q = (int *)malloc(sizeof(int) * AC_MAX_NODES);
    if (!q) return -1;
    int qh = 0, qt = 0;
    for (int e = g_nodes[0].first_edge; e >= 0; e = g_edges[e].next) {
        int u = g_edges[e].to;
        g_nodes[u].fail = 0;
        if (qt < AC_MAX_NODES) q[qt++] = u;
    }
    while (qh < qt) {
        int r = q[qh++];
        for (int e = g_nodes[r].first_edge; e >= 0; e = g_edges[e].next) {
            unsigned char c = g_edges[e].ch;
            int u = g_edges[e].to;
            int f = g_nodes[r].fail;
            int v = ac_find_child(f, c);
            while (f > 0 && v < 0) { f = g_nodes[f].fail; v = ac_find_child(f, c); }
            g_nodes[u].fail = (v >= 0 && v != u) ? v : 0;
            if (qt < AC_MAX_NODES) q[qt++] = u;
        }
    }
    free(q);
    g_ac_built = 1;
    return g_pat_count;
}

int wardensig_ac_scan_ci(const uint8_t *p, int n, WardensigMatch *out, int max_out) {
    if (!p || n <= 0 || !out || max_out <= 0) return 0;
    wardensig_lock();                  /* reload/ac yeniden kurulumuna karsi */
    if (!g_ac_built && g_pat_count > 0) wardensig_ac_build();
    if (!g_ac_built || !g_nodes) { wardensig_unlock(); return 0; }
    uint8_t *low = (uint8_t *)malloc((size_t)n);
    if (!low) { wardensig_unlock(); return 0; }
    for (int i = 0; i < n; i++) low[i] = (uint8_t)tolower((unsigned char)p[i]);
    int state = 0, cnt = 0;
    for (int i = 0; i < n && cnt < max_out; i++) {
        unsigned char c = low[i];
        int nx = ac_find_child(state, c);
        while (state > 0 && nx < 0) {
            state = g_nodes[state].fail;
            nx = ac_find_child(state, c);
        }
        state = (nx >= 0) ? nx : 0;
        int st = state;
        while (st >= 0) {
            for (int o = g_nodes[st].out; o >= 0; o = g_outs[o].next) {
                int pat = g_outs[o].pat;
                int tag = g_pat[pat].tag;
                int dup = 0;
                for (int k = 0; k < cnt; k++)
                    if (out[k].tag == tag) { dup = 1; break; }
                if (dup) continue;
                if (cnt >= max_out) break;
                out[cnt].tag = tag;
                out[cnt].len = g_pat[pat].len;
                out[cnt].pos = i - g_pat[pat].len + 1;
                cnt++;
            }
            if (st == 0) break;
            st = g_nodes[st].fail;
        }
    }
    free(low);
    wardensig_unlock();
    return cnt;
}

/* ==================================================================
 *  HARICI KURAL DOSYALARI (Tam Suricata Baslik + Coklu Content + Hex + Flow + PCRE)
 *    alert <proto> <src_ip> <src_port> (->|<>) <dst_ip> <dst_port>
 *      (msg:"..."; flow:to_server,established; content:"..."; nocase;
 *       content:"|de ad|"; distance:0; within:32; pcre:"/.../i";
 *       classtype:...; sid:...;)
 * ================================================================== */

#define WS_MAX_EXT_RULES     2048
#define WS_MAX_RULE_CONTENTS 8
#define WS_MAX_RULE_ADDRS    8
#define WS_MAX_RULE_PORTS    12

enum {
    WS_PROTO_ANY  = 0,
    WS_PROTO_TCP  = 1,
    WS_PROTO_UDP  = 2,
    WS_PROTO_ICMP = 3,
    WS_PROTO_HTTP = 4,
    WS_PROTO_TLS  = 5,
    WS_PROTO_DNS  = 6,
    WS_PROTO_SMB  = 7
};

enum {
    WS_ADDR_ANY = 0,
    WS_ADDR_HOME_NET,
    WS_ADDR_EXTERNAL_NET,
    WS_ADDR_CIDR
};

enum {
    WS_BUF_PAYLOAD     = 0,
    WS_BUF_HTTP_URI    = 1,
    WS_BUF_HTTP_HEADER = 2,
    WS_BUF_HTTP_METHOD = 3,
    WS_BUF_TLS_SNI     = 4,
    WS_BUF_DNS_QUERY   = 5
};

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
    WsContentClause contents[WS_MAX_RULE_CONTENTS];
    int             content_count;
    int             anchor_idx;   /* index in contents[] used for AC prefilter, -1 = meta/pcre only */
    int             uses_meta_buf;/* 1 if any clause targets tls.sni or dns.query */
    int             has_pcre;
    regex_t         pcre_re;
    int             pcre_negated;
    int             pcre_buf;
} WsExtRule;

static WsExtRule *g_ext = NULL;
static int        g_ext_cap = 0;
static int        g_ext_count = 0;
static int        g_ext_skipped = 0;

static void ws_ext_rule_free(WsExtRule *r) {
    if (r && r->has_pcre) {
        regfree(&r->pcre_re);
        r->has_pcre = 0;
    }
}

void wardensig_rules_clear(void) {
    for (int i = 0; i < g_ext_count; i++) ws_ext_rule_free(&g_ext[i]);
    g_ext_count = 0;
    g_ext_skipped = 0;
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
        if (*v == '\\' && v[1]) {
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
    } else if (strstr(low, "policy-violation") || strstr(low, "bad-unknown")) {
        if (!r->mitre_id[0]) { snprintf(r->mitre_tactic, sizeof(r->mitre_tactic), "Defense Evasion"); snprintf(r->mitre_id, sizeof(r->mitre_id), "T1036"); }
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

static int ws_compile_pcre(WsExtRule *r, const char *val, int cur_buf) {
    char raw[384];
    int neg = 0;
    if (ws_copy_quoted_raw(val, raw, sizeof(raw), &neg) <= 0) return -1;
    if (raw[0] != '/') return -1;
    char *last_sl = strrchr(raw + 1, '/');
    if (!last_sl || last_sl == raw) return -1;
    *last_sl = '\0';
    const char *pat = raw + 1;
    const char *flags = last_sl + 1;
    int cflags = REG_EXTENDED | REG_NOSUB;
    for (const char *f = flags; *f; f++) {
        if (*f == 'i') cflags |= REG_ICASE;
        else if (*f == 'm') cflags |= REG_NEWLINE;
        else if (*f == 's' || *f == 'R' || *f == 'U' || *f == 'H') { /* handled/ignored safely */ }
        else return -1; /* unsupported PCRE modifier -> skip rule safely */
    }
    if (r->has_pcre) { regfree(&r->pcre_re); r->has_pcre = 0; }
    if (regcomp(&r->pcre_re, pat, cflags) != 0) return -1;
    r->has_pcre = 1;
    r->pcre_negated = neg;
    r->pcre_buf = cur_buf;
    return 0;
}

static int ws_parse_rule_line(const char *src_line) {
    if (!src_line) return 0;
    char line[2048];
    snprintf(line, sizeof(line), "%s", src_line);
    char *s = ws_trim(line);
    if (!*s || *s == '#') return 0;
    if (strncmp(s, "alert", 5) != 0 || (s[5] != ' ' && s[5] != '\t')) return 0;

    char *lp = strchr(s, '(');
    char *rp = lp ? strrchr(lp, ')') : NULL;
    if (!lp || !rp) { g_ext_skipped++; return -1; }
    *lp = '\0';
    *rp = '\0';

    WsExtRule r;
    memset(&r, 0, sizeof(r));
    snprintf(r.sev, sizeof(r.sev), "MEDIUM");
    r.score = 0.65;
    r.anchor_idx = -1;

    char *htoks[7];
    if (ws_split_header(s, htoks) != 7) { g_ext_skipped++; return -1; }

    if (strcasecmp(htoks[1], "tcp") == 0) r.proto = WS_PROTO_TCP;
    else if (strcasecmp(htoks[1], "udp") == 0) r.proto = WS_PROTO_UDP;
    else if (strcasecmp(htoks[1], "icmp") == 0) r.proto = WS_PROTO_ICMP;
    else if (strcasecmp(htoks[1], "ip") == 0) r.proto = WS_PROTO_ANY;
    else if (strcasecmp(htoks[1], "http") == 0) r.proto = WS_PROTO_HTTP;
    else if (strcasecmp(htoks[1], "tls") == 0) r.proto = WS_PROTO_TLS;
    else if (strcasecmp(htoks[1], "dns") == 0) r.proto = WS_PROTO_DNS;
    else if (strcasecmp(htoks[1], "smb") == 0) r.proto = WS_PROTO_SMB;
    else { g_ext_skipped++; return -1; }

    if (ws_parse_addr_spec(htoks[2], &r.src_ip) != 0 ||
        ws_parse_port_spec(htoks[3], &r.src_port) != 0 ||
        ws_parse_addr_spec(htoks[5], &r.dst_ip) != 0 ||
        ws_parse_port_spec(htoks[6], &r.dst_port) != 0) {
        g_ext_skipped++;
        return -1;
    }
    if (strcmp(htoks[4], "->") == 0) r.bidir = 0;
    else if (strcmp(htoks[4], "<>") == 0) r.bidir = 1;
    else { g_ext_skipped++; return -1; }

    int cur_buf = WS_BUF_PAYLOAD;
    int last_content = -1;
    int unsupported = 0;
    char *cur = lp + 1;
    char *tok;
    while ((tok = ws_next_option(&cur)) != NULL) {
        if (!tok[0]) continue;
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
            if (cur_buf == WS_BUF_TLS_SNI || cur_buf == WS_BUF_DNS_QUERY)
                r.uses_meta_buf = 1;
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
        } else if (!strcasecmp(tok, "http_uri")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_URI;
        } else if (!strcasecmp(tok, "http_header") || !strcasecmp(tok, "http_raw_header")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_HEADER;
        } else if (!strcasecmp(tok, "http_method")) {
            if (last_content >= 0) r.contents[last_content].buf = WS_BUF_HTTP_METHOD;
        } else if (!strcasecmp(tok, "http.uri") || !strcasecmp(tok, "http.uri.raw")) {
            cur_buf = WS_BUF_HTTP_URI;
        } else if (!strcasecmp(tok, "http.header") || !strcasecmp(tok, "http.header_names")) {
            cur_buf = WS_BUF_HTTP_HEADER;
        } else if (!strcasecmp(tok, "http.method")) {
            cur_buf = WS_BUF_HTTP_METHOD;
        } else if (!strcasecmp(tok, "tls.sni") || !strcasecmp(tok, "tls_sni")) {
            cur_buf = WS_BUF_TLS_SNI;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "dns.query") || !strcasecmp(tok, "dns_query")) {
            cur_buf = WS_BUF_DNS_QUERY;
            r.uses_meta_buf = 1;
        } else if (!strcasecmp(tok, "http.request_body") || !strcasecmp(tok, "pkt_data")) {
            cur_buf = WS_BUF_PAYLOAD;
        } else if (!strncmp(tok, "flow:", 5)) {
            if (strstr(tok + 5, "to_server") || strstr(tok + 5, "from_client")) {
                r.flow_to_server = 1;
                r.request_only = 1;
            }
            if (strstr(tok + 5, "to_client") || strstr(tok + 5, "from_server"))
                r.flow_to_client = 1;
            if (strstr(tok + 5, "established"))
                r.flow_established = 1;
        } else if (!strncmp(tok, "pcre:", 5)) {
            if (ws_compile_pcre(&r, tok + 5, cur_buf) != 0) { unsupported = 1; break; }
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
        } else if (!strncmp(tok, "flowbits:", 9)) {
            /* flowbits:noalert helper rules and isset/isnotset dependencies must NOT fire standalone */
            if (strstr(tok + 9, "noalert") || strstr(tok + 9, "isset") ||
                strstr(tok + 9, "isnotset")) {
                unsupported = 1;
                break;
            }
        } else if (!strncmp(tok, "rev:", 4) || !strncmp(tok, "reference:", 10) ||
                   !strncmp(tok, "priority:", 9) || !strncmp(tok, "threshold:", 10) ||
                   !strncmp(tok, "detection_filter:", 17) || !strcasecmp(tok, "fast_pattern") ||
                   !strncmp(tok, "fast_pattern:", 13) || !strcasecmp(tok, "startswith") ||
                   !strcasecmp(tok, "endswith") || !strncmp(tok, "tag:", 4)) {
            /* Metadata / non-breaking hints; ignore safely */
            if (!strcasecmp(tok, "startswith") && last_content >= 0) {
                r.contents[last_content].offset = 0;
                r.contents[last_content].depth = r.contents[last_content].len;
            }
        } else if (!strncmp(tok, "bsize:", 6) ||
                   !strncmp(tok, "byte_test:", 10) || !strncmp(tok, "byte_jump:", 10) ||
                   !strncmp(tok, "byte_extract:", 13) || !strncmp(tok, "isdataat:", 9) ||
                   !strncmp(tok, "dsize:", 6) || !strncmp(tok, "urilen:", 7) ||
                   !strncmp(tok, "file_data", 9) || !strncmp(tok, "dataset:", 8) ||
                   !strncmp(tok, "luajit:", 7) || !strncmp(tok, "ja3.", 4) ||
                   !strncmp(tok, "tls.cert_", 9) || !strncmp(tok, "ssh.", 4) ||
                   !strncmp(tok, "http.user_agent", 15) || !strncmp(tok, "http.host", 9)) {
            /* Semantic modifiers not yet evaluated -> skip rule cleanly instead of FP flood */
            unsupported = 1;
            break;
        }
    }

    if (unsupported || (r.content_count == 0 && !r.has_pcre)) {
        ws_ext_rule_free(&r);
        g_ext_skipped++;
        return -1;
    }

    /* Choose best positive payload/HTTP content clause as Aho-Corasick anchor */
    int best_len = 0;
    for (int i = 0; i < r.content_count; i++) {
        if (r.contents[i].negated) continue;
        if (r.contents[i].buf == WS_BUF_TLS_SNI || r.contents[i].buf == WS_BUF_DNS_QUERY)
            continue;
        if (r.contents[i].len > best_len) {
            best_len = r.contents[i].len;
            r.anchor_idx = i;
        }
    }

    if (!r.sig[0]) snprintf(r.sig, sizeof(r.sig), "Suricata SID %u", r.sid);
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
    return 1;
}

int wardensig_rules_parse_line(const char *line) {
    return ws_parse_rule_line(line);
}

int wardensig_rules_load_file(const char *path) {
    if (!path || !path[0]) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[2048];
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

void wardensig_rules_reload(void) {
    wardensig_rules_clear();
    const char *envdir = getenv("ASHWIRE_RULES_DIR");
    if (envdir && envdir[0]) ws_load_rules_dir(envdir);
    char dir[512];
    if (ash_config_path("rules", dir, sizeof(dir)) == 0)
        ws_load_rules_dir(dir);
    ws_load_rules_dir("/usr/share/ashwire/rules");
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

int wardensig_ext_rule_by_tag(int tag, const char **sig, const char **sev,
                              double *score, int *request_only) {
    if (tag >= 0) return -1;
    return wardensig_ext_rule_get(-tag - 1, sig, sev, score, request_only);
}

int wardensig_ac_add_ext_rules(void) {
    int added = 0;
    for (int i = 0; i < g_ext_count; i++) {
        int ai = g_ext[i].anchor_idx;
        if (ai >= 0 && ai < g_ext[i].content_count) {
            if (wardensig_ac_add_bytes(g_ext[i].contents[ai].bytes,
                                       g_ext[i].contents[ai].len, -(i + 1)) >= 0)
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
    else if (it->kind == WS_ADDR_CIDR) m = ((ip_host & it->mask_host) == it->net_host);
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
        case WS_PROTO_ICMP: return pv->proto == 1;
        case WS_PROTO_HTTP: return pv->proto == 6;
        case WS_PROTO_TLS:  return pv->proto == 6;
        case WS_PROTO_DNS:  return (pv->proto == 17 || pv->proto == 6) &&
                                   (pv->src_port == 53 || pv->dst_port == 53 || pv->dns_query != NULL);
        case WS_PROTO_SMB:  return pv->proto == 6 &&
                                   (pv->dst_port == 445 || pv->src_port == 445 ||
                                    pv->dst_port == 139 || pv->src_port == 139);
        default: return 0;
    }
}

static void ws_select_buffer(const WsPktView *pv, int buf_kind,
                             const uint8_t **out_ptr, int *out_len) {
    *out_ptr = NULL;
    *out_len = 0;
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
    if (!pv->payload || pv->payload_len <= 0) return;
    if (buf_kind == WS_BUF_PAYLOAD) {
        *out_ptr = pv->payload;
        *out_len = pv->payload_len;
        return;
    }
    /* Parse HTTP request line + headers cleanly */
    const uint8_t *p = pv->payload;
    int n = pv->payload_len;
    const uint8_t *sp1 = (const uint8_t *)memchr(p, ' ', (size_t)n);
    if (!sp1) return;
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
        /* Stop at \r\n\r\n */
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

static int ws_match_rule_locked(const WsExtRule *r, const WsPktView *pv) {
    if (!ws_match_proto(r, pv)) return 0;

    int fwd = ws_match_addr_spec(&r->src_ip, pv->src_ip) &&
              ws_match_port_spec(&r->src_port, pv->src_port) &&
              ws_match_addr_spec(&r->dst_ip, pv->dst_ip) &&
              ws_match_port_spec(&r->dst_port, pv->dst_port);
    int rev = 0;
    if (!fwd && r->bidir) {
        rev = ws_match_addr_spec(&r->src_ip, pv->dst_ip) &&
              ws_match_port_spec(&r->src_port, pv->dst_port) &&
              ws_match_addr_spec(&r->dst_ip, pv->src_ip) &&
              ws_match_port_spec(&r->dst_port, pv->src_port);
    }
    if (!fwd && !rev) return 0;

    if (r->flow_to_server && !pv->is_request) return 0;
    if (r->flow_to_client && pv->is_request) return 0;
    if (r->flow_established && pv->proto == 6 &&
        (pv->tcp_flags & 0x02) && !(pv->tcp_flags & 0x10))
        return 0; /* pure SYN is not established */

    /* Evaluate all content clauses with relative cursor tracking per buffer */
    int cursor = 0;
    int last_buf = -1;
    for (int i = 0; i < r->content_count; i++) {
        const WsContentClause *cc = &r->contents[i];
        const uint8_t *buf = NULL;
        int blen = 0;
        ws_select_buffer(pv, cc->buf, &buf, &blen);
        if (cc->buf != last_buf) { cursor = 0; last_buf = cc->buf; }

        int start = 0;
        int end = blen;
        if (cc->distance != INT_MIN) {
            start = cursor + cc->distance;
            if (start < 0) start = 0;
        } else if (cc->offset >= 0) {
            start = cc->offset;
        }
        if (cc->within > 0) {
            int wend = start + cc->within;
            if (wend < end) end = wend;
        } else if (cc->depth > 0) {
            int dend = (cc->offset >= 0 ? cc->offset : 0) + cc->depth;
            if (dend < end) end = dend;
        }

        int pos = (buf && blen > 0)
                      ? ws_find_bytes(buf, blen, start, end, cc->bytes, cc->len, cc->nocase)
                      : -1;
        if (cc->negated) {
            if (pos >= 0) return 0;
        } else {
            if (pos < 0) return 0;
            cursor = pos + cc->len;
        }
    }

    if (r->has_pcre) {
        const uint8_t *buf = NULL;
        int blen = 0;
        ws_select_buffer(pv, r->pcre_buf, &buf, &blen);
        if (!buf || blen <= 0) return r->pcre_negated ? 1 : 0;
        int cap = blen < 8191 ? blen : 8191;
        char tmp[8192];
        for (int i = 0; i < cap; i++) tmp[i] = buf[i] ? (char)buf[i] : ' ';
        tmp[cap] = '\0';
        int rm = (regexec(&r->pcre_re, tmp, 0, NULL, 0) == 0);
        if (r->pcre_negated ? rm : !rm) return 0;
    }

    return 1;
}

int wardensig_ext_rule_match(int idx, const WsPktView *pv) {
    if (!pv) return 0;
    int ok = 0;
    wardensig_lock();
    if (idx >= 0 && idx < g_ext_count)
        ok = ws_match_rule_locked(&g_ext[idx], pv);
    wardensig_unlock();
    return ok;
}

int wardensig_ext_rule_scan_meta(const WsPktView *pv, int *out_idxs, int max_out) {
    if (!pv || !out_idxs || max_out <= 0) return 0;
    int cnt = 0;
    wardensig_lock();
    for (int i = 0; i < g_ext_count && cnt < max_out; i++) {
        if (g_ext[i].anchor_idx >= 0 && !g_ext[i].uses_meta_buf) continue;
        if (ws_match_rule_locked(&g_ext[i], pv))
            out_idxs[cnt++] = i;
    }
    wardensig_unlock();
    return cnt;
}

/* ==================================================================
 *  IOC YUKLEYICI (IP / CIDR / domain / JA3)
 *    ~/.config/ashwire/ioc/*.txt  ve  /usr/share/ashwire/ioc/*.txt
 *    Satir: "ip 1.2.3.4" | "cidr 1.2.3.0/24" | "domain evil.com" |
 *           "ja3 <32hex>" veya tur oneki olmadan otomatik algila
 * ================================================================== */

#define WS_IOC_MAX 1024

static uint32_t g_ioc_ips[WS_IOC_MAX];
static int g_ioc_ip_n = 0;

typedef struct { uint32_t net; uint32_t mask; int bits; } WsCidr;
static WsCidr g_ioc_cidrs[WS_IOC_MAX];
static int g_ioc_cidr_n = 0;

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

    if (strchr(tok, '/')) {
        char *slash = strchr(tok, '/');
        *slash = 0;
        int bits = atoi(slash + 1);
        struct in_addr a;
        if (bits < 0 || bits > 32 || inet_pton(AF_INET, tok, &a) != 1) return;
        uint32_t mask = bits == 0 ? 0 : htonl(0xFFFFFFFFu << (32 - bits));
        if (g_ioc_cidr_n < WS_IOC_MAX) {
            g_ioc_cidrs[g_ioc_cidr_n].net = a.s_addr & mask;
            g_ioc_cidrs[g_ioc_cidr_n].mask = mask;
            g_ioc_cidrs[g_ioc_cidr_n].bits = bits;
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
    g_ioc_ip_n = g_ioc_cidr_n = g_ioc_dom_n = g_ioc_ja3_n = 0;
    char dir[512];
    if (ash_config_path("ioc", dir, sizeof(dir)) == 0)
        ws_load_ioc_dir(dir);
    ws_load_ioc_dir("/usr/share/ashwire/ioc");
}

int wardensig_ioc_count(void) {
    return g_ioc_ip_n + g_ioc_cidr_n + g_ioc_dom_n + g_ioc_ja3_n;
}

int wardensig_ioc_check_ip(uint32_t ip_be, char *hit, size_t hitlen) {
    if (!ip_be) return 0;
    int found = 0;
    wardensig_lock();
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
    wardensig_unlock();
    return found;
}

int wardensig_ioc_check_domain(const char *domain, char *hit, size_t hitlen) {
    if (!domain || !domain[0]) return 0;
    char d[192];
    ws_lower_copy(d, sizeof(d), domain);
    size_t n = strlen(d);
    while (n > 0 && d[n - 1] == '.') d[--n] = 0;
    int found = 0;
    wardensig_lock();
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
    wardensig_unlock();
    return found;
}

int wardensig_ioc_check_ja3(const char *ja3, char *hit, size_t hitlen) {
    if (!ja3 || !ja3[0]) return 0;
    int found = 0;
    wardensig_lock();
    for (int i = 0; i < g_ioc_ja3_n && !found; i++) {
        if (strcasecmp(g_ioc_ja3[i], ja3) == 0) {
            if (hit && hitlen) snprintf(hit, hitlen, "%s", g_ioc_ja3[i]);
            found = 1;
        }
    }
    wardensig_unlock();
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
            if (rn > 0 && res[rn - 1] == '/') { i++; continue; }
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
                if (rn > 0) {
                    while (rn > 0 && res[rn - 1] != '/') rn--;
                    if (rn > 0) rn--;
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
    return (v & 0x0F0F) == 0x0A0A;
}

static int ws_u16_cmp(const void *a, const void *b) {
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

typedef struct { uint16_t type; int off; int len; } WsExt;

int wardensig_tls_clienthello(const uint8_t *p, int len,
                              char *ja3, size_t ja3len,
                              char *ja4, size_t ja4len,
                              char *sni, size_t snilen) {
    if (ja3 && ja3len) ja3[0] = 0;
    if (ja4 && ja4len) ja4[0] = 0;
    if (sni && snilen) sni[0] = 0;
    if (!p || len < 9) return 0;
    if (p[0] != 0x16 || p[1] != 0x03) return 0;

    int rec_len = ws_be16(p + 3);
    if (rec_len > len - 5) rec_len = len - 5;
    const uint8_t *hs = p + 5;
    int hlen = rec_len;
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
        snprintf(ja4a, sizeof(ja4a), "t%s%s%02d%02d%c%c", ver,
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
        ws_sha256_hex((const uint8_t *)bstr, bu, hb);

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
        ws_sha256_hex((const uint8_t *)cstr, cu, hc);
        snprintf(ja4, ja4len, "%s_%.12s_%.12s", ja4a, hb, hc);
    }
    return 1;
}

int wardensig_tls_serverhello(const uint8_t *payload, int len,
                              char *ja3s, size_t ja3slen) {
    if (ja3s && ja3slen) ja3s[0] = 0;
    if (!payload || len < 44) return 0;
    if (payload[0] != 0x16 || payload[1] != 0x03) return 0;
    int rec_len = ws_be16(payload + 3);
    if (rec_len <= 0 || 5 + rec_len > len) rec_len = len - 5;
    if (rec_len < 39) return 0;
    const uint8_t *hs = payload + 5;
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
    if (off + 2 <= slen) {
        int ext_total = ws_be16(sh + off);
        off += 2;
        if (off + ext_total > slen) ext_total = slen - off;
        int eoff = off, eend = off + ext_total;
        while (eoff + 4 <= eend && en < 128) {
            uint16_t et = ws_be16(sh + eoff);
            int el = ws_be16(sh + eoff + 2);
            if (eoff + 4 + el > eend) break;
            if (!ws_is_grease(et)) exttypes[en++] = et;
            eoff += 4 + el;
        }
    }

    char jbuf[1024];
    size_t ju = 0;
    jbuf[0] = 0;
    ws_sb_add(jbuf, sizeof(jbuf), &ju, "%u,%u,", (unsigned)ver, (unsigned)cipher);
    for (int i = 0; i < en; i++)
        ws_sb_add(jbuf, sizeof(jbuf), &ju, "%s%u", i ? "-" : "", (unsigned)exttypes[i]);
    if (ja3s && ja3slen >= 33) ws_md5_hex((const uint8_t *)jbuf, ju, ja3s);
    return 1;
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
 *  C2 BEACONING (periyodik baglanti)
 * ================================================================== */

#define WS_BEACON_MAX 256
#define WS_BEACON_SAMPLES 24

typedef struct {
    uint32_t sip, dip;
    uint16_t dport;
    int      count;
    double   times[WS_BEACON_SAMPLES];
    double   last_alert;
} WsBeacon;

static WsBeacon g_beacons[WS_BEACON_MAX];

void wardensig_beacon_reset(void) {
    memset(g_beacons, 0, sizeof(g_beacons));
}

int wardensig_beacon_observe(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                             double ts, char *desc, size_t desclen) {
    if (!src_ip || !dst_ip || ts <= 0.0) return 0;
    int slot = -1, empty = -1, oldest = -1;
    for (int i = 0; i < WS_BEACON_MAX; i++) {
        WsBeacon *b = &g_beacons[i];
        if (b->count > 0 && b->sip == src_ip && b->dip == dst_ip && b->dport == dport) {
            slot = i;
            break;
        }
        if (b->count == 0 && empty < 0) empty = i;
        if (b->count > 0) {
            if (oldest < 0) oldest = i;
            else {
                WsBeacon *o = &g_beacons[oldest];
                if (b->times[b->count - 1] < o->times[o->count - 1]) oldest = i;
            }
        }
    }
    if (slot < 0) {
        if (empty >= 0) slot = empty;
        else if (oldest >= 0) slot = oldest;
        else return 0;
    }
    WsBeacon *b = &g_beacons[slot];
    if (b->count == 0 || b->sip != src_ip || b->dip != dst_ip || b->dport != dport) {
        memset(b, 0, sizeof(*b));
        b->sip = src_ip; b->dip = dst_ip; b->dport = dport;
    }
    if (b->count > 0) {
        double last = b->times[b->count - 1];
        if (ts <= last) return 0;
        if (ts - last < 1.0) {          /* SYN + ClientHello gibi ikiz olaylar */
            b->times[b->count - 1] = ts;
            return 0;
        }
    }
    if (b->count < WS_BEACON_SAMPLES) {
        b->times[b->count++] = ts;
    } else {
        memmove(&b->times[0], &b->times[1], sizeof(double) * (WS_BEACON_SAMPLES - 1));
        b->times[WS_BEACON_SAMPLES - 1] = ts;
    }
    int n = b->count;
    if (n < 8) return 0;
    double sum = 0;
    for (int i = 1; i < n; i++) sum += b->times[i] - b->times[i - 1];
    double mean = sum / (n - 1);
    if (mean < 2.0 || mean > 900.0) return 0;
    double var = 0;
    for (int i = 1; i < n; i++) {
        double d = (b->times[i] - b->times[i - 1]) - mean;
        var += d * d;
    }
    var /= (n - 1);
    double cv = sqrt(var) / mean;
    if (cv > 0.15) return 0;
    if (b->last_alert > 0 && ts - b->last_alert < 120.0) return 0;
    b->last_alert = ts;
    if (desc && desclen)
        snprintf(desc, desclen,
                 "Periodic callback: %d samples, mean=%.1fs, CV=%.3f (suspected C2 beaconing)",
                 n, mean, cv);
    return 1;
}

/* ==================================================================
 *  RESPONDER (LLMNR / NBT-NS / mDNS zehirleme) + SMB LATERAL
 * ================================================================== */

#define WS_RESP_MAX 64

typedef struct {
    uint32_t ip;
    double   first;
    double   last;
    int      count;
} WsResp;

static WsResp g_resp[3][WS_RESP_MAX];

void wardensig_responder_reset(void) {
    memset(g_resp, 0, sizeof(g_resp));
}

int wardensig_responder_response(uint32_t src_ip, int kind, double ts,
                                 char *desc, size_t desclen) {
    if (!src_ip || ts <= 0.0 || kind < 0 || kind > 2) return 0;
    WsResp *arr = g_resp[kind];
    int slot = -1, empty = -1, oldest = 0;
    for (int i = 0; i < WS_RESP_MAX; i++) {
        if (arr[i].ip == src_ip) { slot = i; break; }
        if (arr[i].ip == 0 && empty < 0) empty = i;
        if (arr[i].last < arr[oldest].last) oldest = i;
    }
    if (slot < 0) slot = (empty >= 0) ? empty : oldest;
    WsResp *r = &arr[slot];
    if (r->ip != src_ip || ts - r->first > 10.0 || ts < r->first) {
        r->ip = src_ip;
        r->first = ts;
        r->count = 0;
    }
    r->count++;
    r->last = ts;
    int thr = (kind == 2) ? 5 : 3;
    if (r->count == thr) {
        const char *what = kind == 0 ? "LLMNR" : (kind == 1 ? "NBT-NS" : "mDNS");
        if (desc && desclen)
            snprintf(desc, desclen,
                     "%s responses %d times in 10s: suspected spoofing/poisoning (Responder)",
                     what, thr);
        return 1;
    }
    return 0;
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

int wardensig_ip_is_private(uint32_t ip) {
    if (!ip) return 1;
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
    int l = p[i++];
    if (l & 0x80) {
        int nb = l & 0x7F;
        if (nb == 0 || nb > 4 || i + nb > len) return -1;
        l = 0;
        for (int k = 0; k < nb; k++) l = (l << 8) | p[i++];
    }
    if (l < 0 || i + l > len) return -1;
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

    int64_t now = (int64_t)time(NULL);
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

/* ==================================================================
 *  VERI SIZDIRMA (DATA EXFILTRATION)
 *  Ayni (ic kaynak -> dis hedef) cifti icin 60 sn'lik pencerede giden
 *  hacim ve giden/gelen orani izlenir. Esik: >=2 MB giden VE oran >=4
 *  (ya da tek basina >=8 MB giden). Iki yonlu paketler ayni kayda
 *  islenir; gelen bayt baseline olarak kullanilir.
 * ================================================================== */

#define WS_EXF_MAX        128
#define WS_EXF_WINDOW     60.0
#define WS_EXF_BYTES_MIN  (2 * 1024 * 1024)
#define WS_EXF_BYTES_HARD (8 * 1024 * 1024)
#define WS_EXF_RATIO      4
#define WS_EXF_COOLDOWN   120.0

typedef struct {
    uint32_t src, dst;
    double   first, last, last_alert;
    uint64_t out_bytes, in_bytes;
    int      used;
} WsExf;

static WsExf g_exf[WS_EXF_MAX];

void wardensig_exfil_reset(void) {
    memset(g_exf, 0, sizeof(g_exf));
}

int wardensig_exfil_observe(uint32_t src_ip, uint32_t dst_ip, int payload_len,
                            double ts, char *desc, size_t desclen) {
    if (!src_ip || !dst_ip || payload_len <= 0 || ts <= 0.0) return 0;
    int src_priv = wardensig_ip_is_private(src_ip);
    int dst_priv = wardensig_ip_is_private(dst_ip);
    uint32_t key_src, key_dst;
    int outbound;
    if (src_priv && !dst_priv) {
        key_src = src_ip; key_dst = dst_ip; outbound = 1;
    } else if (!src_priv && dst_priv) {
        key_src = dst_ip; key_dst = src_ip; outbound = 0;
    } else {
        return 0;   /* ic-ic veya dis-dis: kapsam disi */
    }

    int slot = -1, empty = -1, oldest = -1;
    for (int i = 0; i < WS_EXF_MAX; i++) {
        WsExf *e = &g_exf[i];
        if (e->used && e->src == key_src && e->dst == key_dst) { slot = i; break; }
        if (!e->used && empty < 0) empty = i;
        if (e->used && (oldest < 0 || e->last < g_exf[oldest].last)) oldest = i;
    }
    if (slot < 0) slot = (empty >= 0) ? empty : oldest;
    if (slot < 0) return 0;
    WsExf *e = &g_exf[slot];
    if (!e->used || e->src != key_src || e->dst != key_dst ||
        ts - e->first > WS_EXF_WINDOW || ts < e->first) {
        double keep_alert = (e->used && e->src == key_src && e->dst == key_dst)
                            ? e->last_alert : 0;
        memset(e, 0, sizeof(*e));
        e->used = 1;
        e->src = key_src;
        e->dst = key_dst;
        e->first = ts;
        e->last_alert = (keep_alert > 0.0 && ts >= keep_alert &&
                         ts - keep_alert < WS_EXF_COOLDOWN) ? keep_alert : 0.0;
    }
    e->last = ts;
    if (outbound) e->out_bytes += (uint64_t)payload_len;
    else e->in_bytes += (uint64_t)payload_len;

    int hit = e->out_bytes >= WS_EXF_BYTES_HARD ||
              (e->out_bytes >= WS_EXF_BYTES_MIN &&
               e->out_bytes >= (uint64_t)WS_EXF_RATIO * (e->in_bytes + 1));
    if (!hit) return 0;
    if (e->last_alert > 0 && ts - e->last_alert < WS_EXF_COOLDOWN) return 0;
    e->last_alert = ts;
    if (desc && desclen)
        snprintf(desc, desclen,
                 "Anomalous outbound transfer: %.1f MB out / %.1f MB in "
                 "(%.0fs window)",
                 (double)e->out_bytes / (1024.0 * 1024.0),
                 (double)e->in_bytes / (1024.0 * 1024.0),
                 ts - e->first);
    return 1;
}

/* ==================================================================
 *  KERBEROS: AS-REP ROASTING / KERBEROASTING
 *  - TGS-REQ (APPLICATION 12 = 0x6C) icinde RC4-HMAC etype 23 (0x17)
 *    patlamasi: Kerberoasting (ayni istemciden 10 sn'de >=5 istek).
 *  - AS-REP (APPLICATION 11 = 0x6B) icinde etype 23 patlamasi: AS-REP
 *    roasting (ayni istemciye 10 sn'de >=3 yanit).
 * ================================================================== */

#define WS_KRB_MAX        64
#define WS_KRB_WINDOW     10.0
#define WS_KRB_TGS_THR    5
#define WS_KRB_ASREP_THR  3
#define WS_KRB_COOLDOWN   120.0

typedef struct {
    uint32_t client;
    double   first, last;
    int      tgs23, asrep23;
    double   last_alert_tgs, last_alert_asrep;
    int      used;
} WsKrb;

static WsKrb g_krb[WS_KRB_MAX];

void wardensig_kerberos_reset(void) {
    memset(g_krb, 0, sizeof(g_krb));
}

static int ws_krb_has_etype23(const uint8_t *p, int len) {
    /* KDC-REQ-BODY/KDC-REP icindeki etype INTEGER degerleri 02 01 17
     * (RC4-HMAC = 23) olarak kodlanir; bounded tarama patlama tespiti icin
     * yeterli gostergedir. */
    for (int i = 0; i + 2 < len; i++) {
        if (p[i] == 0x02 && p[i + 1] == 0x01 && p[i + 2] == 0x17) return 1;
    }
    return 0;
}

int wardensig_kerberos_observe(uint32_t src_ip, uint32_t dst_ip,
                               const uint8_t *payload, int len, double ts,
                               int *kind, char *desc, size_t desclen) {
    if (!payload || len < 8 || ts <= 0.0) return 0;
    /* Kerberos over TCP (RFC 4120 s7.2.2) prepends a 4-byte big-endian record length */
    if (len >= 12 && payload[0] == 0x00 &&
        (payload[4] == 0x6C || payload[4] == 0x6B)) {
        payload += 4;
        len -= 4;
    }
    uint8_t atag = payload[0];
    int is_tgs = (atag == 0x6C);      /* TGS-REQ (APPLICATION 12) */
    int is_asrep = (atag == 0x6B);    /* AS-REP (APPLICATION 11) */
    if (!is_tgs && !is_asrep) return 0;
    if (!ws_krb_has_etype23(payload, len)) return 0;
    uint32_t client = is_tgs ? src_ip : dst_ip;
    if (!client) return 0;

    int slot = -1, empty = -1, oldest = -1;
    for (int i = 0; i < WS_KRB_MAX; i++) {
        WsKrb *k = &g_krb[i];
        if (k->used && k->client == client) { slot = i; break; }
        if (!k->used && empty < 0) empty = i;
        if (k->used && (oldest < 0 || k->last < g_krb[oldest].last)) oldest = i;
    }
    if (slot < 0) slot = (empty >= 0) ? empty : oldest;
    if (slot < 0) return 0;
    WsKrb *k = &g_krb[slot];
    if (!k->used || k->client != client || ts - k->first > WS_KRB_WINDOW ||
        ts < k->first) {
        double lat = (k->used && k->client == client) ? k->last_alert_tgs : 0;
        double laa = (k->used && k->client == client) ? k->last_alert_asrep : 0;
        memset(k, 0, sizeof(*k));
        k->used = 1;
        k->client = client;
        k->first = ts;
        k->last_alert_tgs = (lat > 0.0 && ts >= lat &&
                             ts - lat < WS_KRB_COOLDOWN) ? lat : 0.0;
        k->last_alert_asrep = (laa > 0.0 && ts >= laa &&
                               ts - laa < WS_KRB_COOLDOWN) ? laa : 0.0;
    }
    k->last = ts;
    if (is_tgs) {
        k->tgs23++;
        if (k->tgs23 == WS_KRB_TGS_THR &&
            (k->last_alert_tgs <= 0 ||
             ts - k->last_alert_tgs >= WS_KRB_COOLDOWN)) {
            k->last_alert_tgs = ts;
            if (kind) *kind = 1;
            if (desc && desclen)
                snprintf(desc, desclen,
                         "TGS-REQ RC4-HMAC (etype 23) burst: %d requests / "
                         "%.0fs - suspected Kerberoasting",
                         k->tgs23, ts - k->first);
            return 1;
        }
    } else {
        k->asrep23++;
        if (k->asrep23 == WS_KRB_ASREP_THR &&
            (k->last_alert_asrep <= 0 ||
             ts - k->last_alert_asrep >= WS_KRB_COOLDOWN)) {
            k->last_alert_asrep = ts;
            if (kind) *kind = 2;
            if (desc && desclen)
                snprintf(desc, desclen,
                         "AS-REP etype 23 burst: %d replies / %.0fs - "
                         "suspected AS-REP roasting",
                         k->asrep23, ts - k->first);
            return 1;
        }
    }
    return 0;
}
