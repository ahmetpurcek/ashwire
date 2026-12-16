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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdint.h>
#include <stdarg.h>
#include <math.h>
#include <dirent.h>
#include <arpa/inet.h>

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

int wardensig_ac_add(const char *needle, int tag) {
    if (!needle || !needle[0]) return -1;
    if (g_pat_count >= WARDENSIG_MAX_PATTERNS) return -1;
    size_t n = strlen(needle);
    if (n > 255) n = 255;
    char *cp = (char *)malloc(n + 1);
    if (!cp) return -1;
    for (size_t i = 0; i < n; i++) cp[i] = (char)tolower((unsigned char)needle[i]);
    cp[n] = 0;
    g_pat[g_pat_count].needle = cp;
    g_pat[g_pat_count].len = (int)n;
    g_pat[g_pat_count].tag = tag;
    g_ac_built = 0;
    return g_pat_count++;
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
        for (int k = 0; k < g_pat[i].len; k++) {
            int nx = ac_add_child(node, (unsigned char)g_pat[i].needle[k]);
            if (nx < 0) break;
            node = nx;
        }
        if (g_out_count < WARDENSIG_MAX_PATTERNS) {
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
    if (!g_ac_built && g_pat_count > 0) wardensig_ac_build();
    if (!g_ac_built || !g_nodes) return 0;
    uint8_t *low = (uint8_t *)malloc((size_t)n);
    if (!low) return 0;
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
    return cnt;
}

/* ==================================================================
 *  HARICI KURAL DOSYALARI (Suricata alt kumesi)
 *    alert tcp any any -> any any (msg:"..."; content:"..."; nocase;
 *                                  severity:high; sid:1000001; rev:1;)
 * ================================================================== */

#define WS_MAX_EXT_RULES 96

typedef struct {
    char   sig[64];
    char   sev[16];
    double score;
    int    request_only;
    char   content[128];
} WsExtRule;

static WsExtRule g_ext[WS_MAX_EXT_RULES];
static int g_ext_count = 0;

static int ws_copy_quoted(const char *v, char *out, size_t outlen) {
    while (*v == ' ' || *v == '\t') v++;
    if (*v == '!') v++;
    if (*v == ' ') v++;
    if (*v == '"') v++;
    size_t o = 0;
    while (*v && *v != '"' && o + 1 < outlen) out[o++] = *v++;
    out[o] = 0;
    return (int)o;
}

static void ws_rule_severity(WsExtRule *r, const char *v) {
    char low[32];
    size_t i = 0;
    for (; v[i] && i + 1 < sizeof(low); i++) low[i] = (char)tolower((unsigned char)v[i]);
    low[i] = 0;
    if (strstr(low, "crit") || strstr(low, "kritik")) {
        snprintf(r->sev, sizeof(r->sev), "KRITIK"); r->score = 95;
    } else if (strstr(low, "high") || strstr(low, "yuksek")) {
        snprintf(r->sev, sizeof(r->sev), "YUKSEK"); r->score = 85;
    } else if (strstr(low, "low") || strstr(low, "dusuk")) {
        snprintf(r->sev, sizeof(r->sev), "DUSUK"); r->score = 40;
    } else {
        snprintf(r->sev, sizeof(r->sev), "ORTA"); r->score = 60;
    }
}

static void ws_parse_rule_line(char *line) {
    if (!line || !strstr(line, "alert")) return;
    char *lp = strchr(line, '(');
    char *rp = lp ? strrchr(lp, ')') : NULL;
    if (!lp) return;
    if (rp) *rp = 0;

    WsExtRule r;
    memset(&r, 0, sizeof(r));
    snprintf(r.sev, sizeof(r.sev), "ORTA");
    r.score = 60;

    char *p = lp + 1;
    while (*p) {
        char *semi = strchr(p, ';');
        if (semi) *semi = 0;
        char *tok = ws_trim(p);
        if (!strncmp(tok, "msg:", 4)) {
            ws_copy_quoted(tok + 4, r.sig, sizeof(r.sig));
        } else if (!strncmp(tok, "content:", 8)) {
            if (!r.content[0]) ws_copy_quoted(tok + 8, r.content, sizeof(r.content));
        } else if (!strncmp(tok, "severity:", 9)) {
            ws_rule_severity(&r, tok + 9);
        } else if (!strncmp(tok, "classtype:", 10)) {
            if (!strncmp(tok + 10, "trojan", 6) || !strncmp(tok + 10, "exploit", 7))
                if (r.score < 85) { snprintf(r.sev, sizeof(r.sev), "YUKSEK"); r.score = 85; }
        } else if (!strncmp(tok, "threshold:type", 14)) {
            if (strstr(tok, "limit")) r.request_only = 1;
        }
        if (!semi) break;
        p = semi + 1;
    }
    if (!r.content[0]) return;
    if (!r.sig[0]) snprintf(r.sig, sizeof(r.sig), "%s", r.content);
    if (g_ext_count >= WS_MAX_EXT_RULES) return;
    g_ext[g_ext_count++] = r;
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
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char line[1536];
        while (fgets(line, sizeof(line), f)) {
            char *h = strchr(line, '#');
            if (h && h == line) continue;
            if (h) *h = 0;
            if (strstr(line, "alert")) ws_parse_rule_line(line);
        }
        fclose(f);
    }
    closedir(d);
}

void wardensig_rules_reload(void) {
    g_ext_count = 0;
    memset(g_ext, 0, sizeof(g_ext));
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char dir[512];
        snprintf(dir, sizeof(dir), "%s/.config/ashwire/rules", home);
        ws_load_rules_dir(dir);
    }
    ws_load_rules_dir("/usr/share/ashwire/rules");
}

int wardensig_ext_rule_count(void) { return g_ext_count; }

int wardensig_ext_rule_get(int idx, const char **sig, const char **sev,
                           double *score, int *request_only) {
    if (idx < 0 || idx >= g_ext_count) return -1;
    if (sig) *sig = g_ext[idx].sig;
    if (sev) *sev = g_ext[idx].sev;
    if (score) *score = g_ext[idx].score;
    if (request_only) *request_only = g_ext[idx].request_only;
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
        if (wardensig_ac_add(g_ext[i].content, -(i + 1)) >= 0) added++;
    }
    return added;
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
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char dir[512];
        snprintf(dir, sizeof(dir), "%s/.config/ashwire/ioc", home);
        ws_load_ioc_dir(dir);
    }
    ws_load_ioc_dir("/usr/share/ashwire/ioc");
}

int wardensig_ioc_count(void) {
    return g_ioc_ip_n + g_ioc_cidr_n + g_ioc_dom_n + g_ioc_ja3_n;
}

int wardensig_ioc_check_ip(uint32_t ip_be, char *hit, size_t hitlen) {
    if (!ip_be) return 0;
    for (int i = 0; i < g_ioc_ip_n; i++) {
        if (g_ioc_ips[i] == ip_be) {
            if (hit && hitlen) {
                struct in_addr a; a.s_addr = ip_be;
                inet_ntop(AF_INET, &a, hit, (socklen_t)hitlen);
            }
            return 1;
        }
    }
    for (int i = 0; i < g_ioc_cidr_n; i++) {
        if ((ip_be & g_ioc_cidrs[i].mask) == g_ioc_cidrs[i].net) {
            if (hit && hitlen) {
                struct in_addr a; a.s_addr = g_ioc_cidrs[i].net;
                char s[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, &a, s, sizeof(s));
                snprintf(hit, hitlen, "%s/%d", s, g_ioc_cidrs[i].bits);
            }
            return 1;
        }
    }
    return 0;
}

int wardensig_ioc_check_domain(const char *domain, char *hit, size_t hitlen) {
    if (!domain || !domain[0]) return 0;
    char d[192];
    ws_lower_copy(d, sizeof(d), domain);
    size_t n = strlen(d);
    while (n > 0 && d[n - 1] == '.') d[--n] = 0;
    for (int i = 0; i < g_ioc_dom_n; i++) {
        const char *x = g_ioc_domains[i];
        size_t xl = strlen(x);
        if (xl == 0 || xl > n) continue;
        if (strcmp(d, x) == 0 ||
            (n > xl && d[n - xl - 1] == '.' && strcmp(d + n - xl, x) == 0)) {
            if (hit && hitlen) snprintf(hit, hitlen, "%s", x);
            return 1;
        }
    }
    return 0;
}

int wardensig_ioc_check_ja3(const char *ja3, char *hit, size_t hitlen) {
    if (!ja3 || !ja3[0]) return 0;
    for (int i = 0; i < g_ioc_ja3_n; i++) {
        if (strcasecmp(g_ioc_ja3[i], ja3) == 0) {
            if (hit && hitlen) snprintf(hit, hitlen, "%s", g_ioc_ja3[i]);
            return 1;
        }
    }
    return 0;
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
            unsigned char a0 = (unsigned char)tolower((unsigned char)alpn0[0]);
            unsigned char a1 = alpn0[1] ? (unsigned char)tolower((unsigned char)alpn0[1]) : (unsigned char)'0';
            if (!isalnum(a0)) a0 = '0';
            if (!isalnum(a1)) a1 = '0';
            ac[0] = (char)a0; ac[1] = (char)a1;
        }
        int en2 = 0;
        for (int i = 0; i < en; i++)
            if (exttypes[i] != 0x0010) en2++;
        int cn2 = cn > 99 ? 99 : cn;
        if (en2 > 99) en2 = 99;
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

static const struct { const char *ja3; const char *name; } k_bad_ja3[] = {
    { "72a589da586844d7f0818ce684948eea", "Cobalt Strike" },
    { "a0e9f5d64349fb13191bc781f81f42e1", "Metasploit/Meterpreter" },
    { "6734f37431670b3ab4292b8f60f29984", "TrickBot" },
    { "4d7a28d6f2263ed61de88ca66eb011e3", "AsyncRAT" },
};

int wardensig_ja3_known_bad(const char *ja3, const char **name) {
    if (!ja3 || !ja3[0]) return 0;
    for (size_t i = 0; i < sizeof(k_bad_ja3) / sizeof(k_bad_ja3[0]); i++) {
        if (strcasecmp(ja3, k_bad_ja3[i].ja3) == 0) {
            if (name) *name = k_bad_ja3[i].name;
            return 1;
        }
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
                 "Periyodik baglanti: %d ornek, ort=%.1f sn, CV=%.3f (olasi C2 beaconing)",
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
                     "%s yanitlari 10 sn icinde %d kez: sahte yanit/zehirleme suphesi (Responder)",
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
                 "SMB yonetici paylasimina erisim: %s (PsExec / Pass-the-Hash olabilir)", hit);
    return 1;
}
