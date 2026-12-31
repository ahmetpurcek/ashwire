/*
 * cve_nvd.c — SONAR NVD / CISA KEV ek CVE katmani (Sprint 4)
 *
 * Taban katman (assets/cve_db.tsv + cve_db_match) korunur; bu modul
 * ikinci bir katman olarak KEV/EPSS alanli NVD kurallarini yukler ve
 * eslesmeleri birlestirir. Veri dosyasi ~/.config/ashwire/cve_nvd.tsv
 * (yoksa assets/cve_nvd_sample.tsv) dosyasidir; `ashwire --update-db`
 * ile guncellenir.
 */
#include "cve_nvd.h"
#include "app_config.h"
#include "cve_db.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define NVD_LINE_MAX   2048
#define NVD_RULE_MIN   32

/* Texts live in blocks of their own. One CVE fills many rows in a row with the
 * same texts, which are kept once: a year of NVD would not fit otherwise. */
typedef struct {
    const char   *product_aliases;
    const char   *service_hints;
    const char   *version_range;
    const char   *cve_id;
    const char   *severity;
    const char   *description;
    const char   *recommendation;
    float         cvss;
    float         epss;
    unsigned char kev;
} NvdRule;

typedef struct TextBlock { struct TextBlock *next; size_t used, cap; char text[]; } TextBlock;
typedef struct { unsigned int word; int rule; } WordRef;     /* first word of an alias -> rule */

static platform_mutex_t g_lock;
static int              g_lock_ready = 0;
static NvdRule         *g_rules = NULL;
static int              g_count = 0;
static int              g_cap = 0;
static TextBlock       *g_text = NULL;
static WordRef         *g_words = NULL;
static int              g_word_count = 0;
static CveNvdInfo       g_info;

/* ================= Yardimcilar ================= */

static void copy_str(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static char *trim_inplace(char *s) {
    if (!s) return s;
    while (*s && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

static void to_lower_copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

static int product_matches_aliases(const char *prod_lo, const char *aliases_lo) {
    if (!prod_lo || !prod_lo[0] || !aliases_lo || !aliases_lo[0]) return 0;

    char buf[192];
    copy_str(buf, sizeof(buf), aliases_lo);
    char *p = buf;
    while (p && *p) {
        char *bar = strchr(p, '|');
        if (bar) *bar = '\0';
        char *al = trim_inplace(p);
        size_t alen = strlen(al);
        if (alen > 0) {
            if (strcmp(prod_lo, al) == 0) return 1;

            if (strcmp(al, "apache") == 0 &&
                (strstr(prod_lo, "tomcat") != NULL ||
                 strstr(prod_lo, "coyote") != NULL)) {
                p = bar ? bar + 1 : NULL;
                continue;
            }

            if (strncmp(prod_lo, al, alen) == 0) {
                char nxt = prod_lo[alen];
                if (nxt == '\0' || nxt == ' ' || nxt == '/' || nxt == '_' ||
                    nxt == '-' || nxt == '(')
                    return 1;
            }

            /* Kelime siniri eslesmesi (en az 4 harf) */
            if (alen >= 4 && strchr(prod_lo, al[0])) {
                const char *hit = strstr(prod_lo, al);
                if (hit) {
                    int left_ok = (hit == prod_lo) ||
                                  !isalnum((unsigned char)hit[-1]);
                    char rc = hit[alen];
                    int right_ok = (rc == '\0') ||
                                   !isalnum((unsigned char)rc);
                    if (left_ok && right_ok) return 1;
                }
            }
        }
        p = bar ? bar + 1 : NULL;
    }
    return 0;
}

static int service_matches_hints(const char *svc_lo, const char *hints_lo) {
    if (!hints_lo || !hints_lo[0] || strcmp(hints_lo, "*") == 0) return 1;
    if (!svc_lo || !svc_lo[0] || strcmp(svc_lo, "unknown") == 0) return 1;

    char buf[64];
    copy_str(buf, sizeof(buf), hints_lo);
    char *p = buf;
    while (p && *p) {
        char *bar = strchr(p, '|');
        if (bar) *bar = '\0';
        char *h = trim_inplace(p);
        if (strcmp(h, "*") == 0 || strcmp(h, svc_lo) == 0) return 1;
        p = bar ? bar + 1 : NULL;
    }
    return 0;
}

static int version_matches(const char *version, const char *range) {
    if (!version || !version[0] || !range || !range[0]) return 0;
    /* Never false-positive on unverified/wildcard KEV-only entries when a version is known */
    if (strcmp(range, "*") == 0 || strcmp(range, "unverified") == 0) return 0;
    return cve_db_version_in_range(version, range);
}

/* ================= Yukleyici ================= */

static void db_clear_locked(void) {
    while (g_text) { TextBlock *n = g_text->next; free(g_text); g_text = n; }
    free(g_words);
    g_words = NULL;
    g_word_count = 0;
    free(g_rules);
    g_rules = NULL;
    g_count = 0;
    g_cap = 0;
    memset(&g_info, 0, sizeof(g_info));
}

static const char *text_keep(const char *s, const char *prev) {
    if (prev && strcmp(prev, s) == 0) return prev;
    size_t n = strlen(s) + 1;
    if (!g_text || g_text->used + n > g_text->cap) {
        size_t cap = 256u * 1024u;
        TextBlock *b = (TextBlock *)malloc(sizeof(*b) + cap);
        if (!b) return "";
        b->next = g_text; b->used = 0; b->cap = cap;
        g_text = b;
    }
    char *d = g_text->text + g_text->used;
    memcpy(d, s, n);
    g_text->used += n;
    return d;
}

/* Reads the next word (letters and digits) of a lower-case text. 0 = no more. */
static unsigned int next_word(const char **p) {
    while (**p && !isalnum((unsigned char)**p)) (*p)++;
    if (!**p) return 0;
    unsigned int h = 2166136261u;
    for (; isalnum((unsigned char)**p); (*p)++) h = (h ^ (unsigned char)**p) * 16777619u;
    return h ? h : 1;
}

static int word_cmp(const void *a, const void *b) {
    const WordRef *x = (const WordRef *)a, *y = (const WordRef *)b;
    if (x->word != y->word) return x->word < y->word ? -1 : 1;
    return (x->rule > y->rule) - (x->rule < y->rule);
}

/* An alias matches only as whole words, so its first word is one of the product's words. */
static void index_build_locked(void) {
    int cap = 0;
    for (int i = 0; i < g_count; i++) {
        const char *p = g_rules[i].product_aliases;
        while (p && *p) {
            const char *q = p;
            unsigned int w = next_word(&q);
            if (w) {
                if (g_word_count == cap) {
                    int nc = cap ? cap * 2 : 1024;
                    WordRef *nw = (WordRef *)realloc(g_words, (size_t)nc * sizeof(*nw));
                    if (!nw) return;
                    g_words = nw; cap = nc;
                }
                g_words[g_word_count].word = w;
                g_words[g_word_count++].rule = i;
            }
            p = strchr(p, '|');
            if (p) p++;
        }
    }
    if (g_word_count) qsort(g_words, (size_t)g_word_count, sizeof(*g_words), word_cmp);
}

static int db_push_locked(const NvdRule *r) {
    if (g_count >= g_cap) {
        int nc = (g_cap == 0) ? NVD_RULE_MIN * 4 : g_cap * 2;
        NvdRule *nr = (NvdRule *)realloc(g_rules, (size_t)nc * sizeof(NvdRule));
        if (!nr) return 0;
        g_rules = nr;
        g_cap = nc;
    }
    g_rules[g_count++] = *r;
    return 1;
}

static int db_parse_file_locked(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    char line[NVD_LINE_MAX];
    int added = 0, errors = 0;
    int kev = 0;

    while (fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) continue;
        if (*s == '#') {
            if (strncmp(s, "# version:", 10) == 0) {
                char *v = trim_inplace(s + 10);
                copy_str(g_info.version, sizeof(g_info.version), v);
            }
            continue;
        }

        /* 10 TAB-ayrimli sutun */
        char *cols[10];
        int nc = 0;
        char *cur = s;
        while (nc < 10 && cur) {
            cols[nc++] = cur;
            char *tab = strchr(cur, '\t');
            if (tab) { *tab = '\0'; cur = tab + 1; }
            else cur = NULL;
        }
        if (nc != 10) { errors++; continue; }
        for (int i = 0; i < 10; i++) cols[i] = trim_inplace(cols[i]);

        if (!cols[0][0] || !cols[2][0] || !cols[3][0] ||
            strncmp(cols[3], "CVE-", 4) != 0) {
            errors++;
            continue;
        }

        char *endp = NULL;
        float cvss = strtof(cols[4], &endp);
        if (endp == cols[4] || cvss < 0.0f || cvss > 10.0f) cvss = 0.0f;

        static const NvdRule none;
        const NvdRule *prev = g_count ? &g_rules[g_count - 1] : &none;
        NvdRule r;
        memset(&r, 0, sizeof(r));
        char lo[192];
        to_lower_copy(lo, 160, cols[0]);
        r.product_aliases = text_keep(lo, prev->product_aliases);
        to_lower_copy(lo, 48, cols[1][0] ? cols[1] : "*");
        r.service_hints = text_keep(lo, prev->service_hints);
        r.version_range = text_keep(cols[2], prev->version_range);
        r.cve_id = text_keep(cols[3], prev->cve_id);
        r.cvss = cvss;
        r.severity = text_keep(cols[5][0] ? cols[5] : cve_db_severity_from_cvss(cvss), prev->severity);
        r.kev = (unsigned char)(atoi(cols[6]) ? 1 : 0);
        r.epss = (float)atof(cols[7]);
        if (r.epss < 0.0f) r.epss = 0.0f;
        if (r.epss > 1.0f) r.epss = 1.0f;
        r.description = text_keep(cols[8], prev->description);
        r.recommendation = text_keep(cols[9], prev->recommendation);

        if (db_push_locked(&r)) {
            added++;
            if (r.kev) kev++;
        }
    }
    fclose(fp);
    g_info.parse_errors = errors;
    g_info.kev_count = kev;
    return added;
}

static int get_exe_dir(char *out, size_t n) {
    ssize_t len = readlink("/proc/self/exe", out, n - 1);
    if (len <= 0 || (size_t)len >= n) return 0;
    out[len] = '\0';
    char *slash = strrchr(out, '/');
    if (!slash) return 0;
    slash[1] = '\0';
    return 1;
}

static int find_nvd_db_path(char *out, size_t n) {
    const char *env_path = getenv("ASHWIRE_CVE_NVD_DB");
    if (env_path && env_path[0] && access(env_path, R_OK) == 0) {
        copy_str(out, n, env_path);
        return 1;
    }

    /* Kullanici guncelledigi tam veritabani onceliklidir. */
    char upath[400];
    if (ash_config_path("cve_nvd.tsv", upath, sizeof(upath)) == 0 && access(upath, R_OK) == 0) {
        copy_str(out, n, upath);
        return 1;
    }

    /* Package-installed or build-dir asset resolution */
    if (ash_resolve_asset("cve_nvd_sample.tsv", out, n) == 0 && access(out, R_OK) == 0)
        return 1;

    char exe_dir[512];
    char cand[700];
    if (get_exe_dir(exe_dir, sizeof(exe_dir))) {
        snprintf(cand, sizeof(cand), "%s../assets/cve_nvd_sample.tsv", exe_dir);
        if (access(cand, R_OK) == 0) { copy_str(out, n, cand); return 1; }
        snprintf(cand, sizeof(cand), "%sassets/cve_nvd_sample.tsv", exe_dir);
        if (access(cand, R_OK) == 0) { copy_str(out, n, cand); return 1; }
    }

    static const char *const rels[] = {
        "assets/cve_nvd_sample.tsv",
        "../assets/cve_nvd_sample.tsv"
    };
    for (int i = 0; i < (int)(sizeof(rels) / sizeof(rels[0])); i++) {
        if (access(rels[i], R_OK) == 0) {
            copy_str(out, n, rels[i]);
            return 1;
        }
    }
    return 0;
}

static int db_reload_locked(void) {
    db_clear_locked();

    char path[512] = {0};
    if (find_nvd_db_path(path, sizeof(path))) {
        int n = db_parse_file_locked(path);
        index_build_locked();
        if (n >= 0) {
            g_info.loaded = 1;
            g_info.rule_count = g_count;
            copy_str(g_info.source_path, sizeof(g_info.source_path), path);
            if (!g_info.version[0])
                copy_str(g_info.version, sizeof(g_info.version), "sample");
        }
    }
    g_info.rule_count = g_count;
    return g_info.loaded ? g_count : -1;
}

/* ================= Eslesme ================= */

static void note_add_or_enrich(const NvdRule *r, VulnerabilityNote *out,
                               int *found, int max_out, int *added) {
    for (int k = 0; k < *found; k++) {
        if (strcmp(out[k].cve_id, r->cve_id) != 0) continue;
        if (r->kev) {
            if (!out[k].kev) {
                char tmp[256];
                snprintf(tmp, sizeof(tmp), "[CISA KEV] %s", out[k].description);
                copy_str(out[k].description, sizeof(out[k].description), tmp);
                out[k].kev = 1;
            }
            if (r->epss > out[k].epss) out[k].epss = r->epss;
        } else if (out[k].epss <= 0.0f && r->epss > 0.0f) {
            out[k].epss = r->epss;
        }
        if (out[k].match_confidence <= 0) out[k].match_confidence = 100;
        return;
    }

    VulnerabilityNote note;
    memset(&note, 0, sizeof(note));
    copy_str(note.cve_id, sizeof(note.cve_id), r->cve_id);
    copy_str(note.severity, sizeof(note.severity),
             r->severity[0] ? r->severity : "LOW");
    copy_str(note.affected_range, sizeof(note.affected_range), r->version_range);
    copy_str(note.recommendation, sizeof(note.recommendation), r->recommendation);
    if (r->kev) {
        const char *d = r->description ? r->description : "";
        if (strncmp(d, "[KEV] ", 6) == 0) d += 6;
        else if (strncmp(d, "[CISA KEV] ", 11) == 0) d += 11;
        char tmp[256];
        snprintf(tmp, sizeof(tmp), "[CISA KEV] %s", d);
        copy_str(note.description, sizeof(note.description), tmp);
    } else {
        copy_str(note.description, sizeof(note.description), r->description);
    }
    note.cvss = r->cvss;
    note.kev = r->kev ? 1 : 0;
    note.epss = r->epss;
    note.match_confidence = (strcmp(r->version_range, "*") == 0) ? 60 : 100;

    if (*found < max_out) {
        int pos = *found;
        while (pos > 0 && out[pos - 1].cvss < note.cvss) {
            out[pos] = out[pos - 1];
            pos--;
        }
        out[pos] = note;
        (*found)++;
        (*added)++;
    } else if (max_out > 0 && note.cvss > out[max_out - 1].cvss) {
        int pos = max_out - 1;
        while (pos > 0 && out[pos - 1].cvss < note.cvss) {
            out[pos] = out[pos - 1];
            pos--;
        }
        out[pos] = note;
        (*added)++;
    }
}

static int int_cmp(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int match_primary_locked(const char *prod_lo, const char *svc_lo,
                                const char *version, VulnerabilityNote *out,
                                int *found, int max_out, int *added) {
    /* Rules that share a word with the product, each once, in file order */
    int cand[4096], n = 0;
    const char *p = prod_lo;
    for (unsigned int w; (w = next_word(&p)) != 0; ) {
        int lo = 0, hi = g_word_count;
        while (lo < hi) {
            int mid = (lo + hi) / 2;
            if (g_words[mid].word < w) lo = mid + 1; else hi = mid;
        }
        for (; lo < g_word_count && g_words[lo].word == w; lo++) {
            const NvdRule *r = &g_rules[g_words[lo].rule];
            if (n < (int)(sizeof(cand) / sizeof(cand[0])) && product_matches_aliases(prod_lo, r->product_aliases) &&
                service_matches_hints(svc_lo, r->service_hints) && version_matches(version, r->version_range))
                cand[n++] = g_words[lo].rule;
        }
    }
    if (n > 1) qsort(cand, (size_t)n, sizeof(cand[0]), int_cmp);
    for (int i = 0; i < n; i++)
        if (i == 0 || cand[i] != cand[i - 1])
            note_add_or_enrich(&g_rules[cand[i]], out, found, max_out, added);
    return 0;
}

/* extra_info icindeki "Urun/Surum" jetonlari (orn. "OpenSSL/1.1.1k"). */
static void match_extra_locked(const char *extra, const char *svc_lo,
                               VulnerabilityNote *out, int *found,
                               int max_out, int *added) {
    if (!extra || !extra[0]) return;
    const char *p = extra;
    while (*p) {
        while (*p && (*p == ' ' || *p == '\t' || *p == ';' || *p == ',' ||
                      *p == '(' || *p == ')' || *p == ':'))
            p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ';' && *p != ',' &&
               *p != '(' && *p != ')' && *p != '\r' && *p != '\n')
            p++;
        size_t len = (size_t)(p - start);
        if (len >= 4 && len < 96) {
            char tok[96];
            memcpy(tok, start, len);
            tok[len] = '\0';
            char *slash = strchr(tok, '/');
            if (slash && slash > tok && isdigit((unsigned char)slash[1])) {
                *slash = '\0';
                char prod_lo[96];
                to_lower_copy(prod_lo, sizeof(prod_lo), tok);
                match_primary_locked(prod_lo, svc_lo, slash + 1,
                                     out, found, max_out, added);
            }
        }
    }
}

int cve_nvd_match(const char *product, const char *service,
                  const char *version, const char *extra_info,
                  VulnerabilityNote *out, int *found, int max_out) {
    if (!out || !found || max_out <= 0) return 0;
    int has_primary = (product && product[0] && version && version[0]);
    int has_extra   = (extra_info && extra_info[0]);
    if (!has_primary && !has_extra) return 0;
    if (!g_lock_ready) cve_nvd_init();
    if (!g_lock_ready) return 0;

    char prod_lo[96], svc_lo[48];
    to_lower_copy(prod_lo, sizeof(prod_lo), product ? product : "");
    to_lower_copy(svc_lo, sizeof(svc_lo), service ? service : "");

    int added = 0;
    platform_mutex_lock(&g_lock);
    if (g_count > 0) {
        if (has_primary)
            match_primary_locked(prod_lo, svc_lo, version, out, found, max_out, &added);
        if (has_extra)
            match_extra_locked(extra_info, svc_lo, out, found, max_out, &added);
        /* Enrich any matched CVE (including from offline cve_db) with CISA KEV status
         * from KEV-only rows whose range is "*"/"unverified". */
        for (int oi = 0; oi < *found; oi++) {
            if (out[oi].kev || !out[oi].cve_id[0]) continue;
            for (int ri = 0; ri < g_count; ri++) {
                if (g_rules[ri].kev && strcasecmp(g_rules[ri].cve_id, out[oi].cve_id) == 0) {
                    out[oi].kev = 1;
                    break;
                }
            }
        }
    }
    platform_mutex_unlock(&g_lock);
    return added;
}

/* ================= Public API ================= */

int cve_nvd_init(void) {
    if (!g_lock_ready) {
        platform_mutex_init(&g_lock);
        g_lock_ready = 1;
    }
    platform_mutex_lock(&g_lock);
    int rc = db_reload_locked();
    platform_mutex_unlock(&g_lock);
    return rc;
}

void cve_nvd_cleanup(void) {
    if (!g_lock_ready) return;
    platform_mutex_lock(&g_lock);
    db_clear_locked();
    platform_mutex_unlock(&g_lock);
    platform_mutex_destroy(&g_lock);
    g_lock_ready = 0;
}

int cve_nvd_reload(void) {
    if (!g_lock_ready) return cve_nvd_init();
    platform_mutex_lock(&g_lock);
    int rc = db_reload_locked();
    platform_mutex_unlock(&g_lock);
    return rc;
}

void cve_nvd_get_info(CveNvdInfo *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_lock_ready) return;
    platform_mutex_lock(&g_lock);
    *out = g_info;
    platform_mutex_unlock(&g_lock);
}
