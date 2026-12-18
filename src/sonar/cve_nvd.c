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

typedef struct {
    char          product_aliases[160];
    char          service_hints[48];
    char          version_range[96];
    char          cve_id[20];
    float         cvss;
    char          severity[10];
    unsigned char kev;
    float         epss;
    char          description[200];
    char          recommendation[128];
} NvdRule;

static platform_mutex_t g_lock;
static int              g_lock_ready = 0;
static NvdRule         *g_rules = NULL;
static int              g_count = 0;
static int              g_cap = 0;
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
    free(g_rules);
    g_rules = NULL;
    g_count = 0;
    g_cap = 0;
    memset(&g_info, 0, sizeof(g_info));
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

        NvdRule r;
        memset(&r, 0, sizeof(r));
        to_lower_copy(r.product_aliases, sizeof(r.product_aliases), cols[0]);
        to_lower_copy(r.service_hints, sizeof(r.service_hints),
                      cols[1][0] ? cols[1] : "*");
        copy_str(r.version_range, sizeof(r.version_range), cols[2]);
        copy_str(r.cve_id, sizeof(r.cve_id), cols[3]);
        r.cvss = cvss;
        if (cols[5][0])
            copy_str(r.severity, sizeof(r.severity), cols[5]);
        else
            copy_str(r.severity, sizeof(r.severity), cve_db_severity_from_cvss(cvss));
        r.kev = (unsigned char)(atoi(cols[6]) ? 1 : 0);
        r.epss = (float)atof(cols[7]);
        if (r.epss < 0.0f) r.epss = 0.0f;
        if (r.epss > 1.0f) r.epss = 1.0f;
        copy_str(r.description, sizeof(r.description), cols[8]);
        copy_str(r.recommendation, sizeof(r.recommendation), cols[9]);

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
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0]) {
        char xpath[400];
        snprintf(xpath, sizeof(xpath), "%s/ashwire/cve_nvd.tsv", xdg);
        if (access(xpath, R_OK) == 0) {
            copy_str(out, n, xpath);
            return 1;
        }
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char upath[400];
        snprintf(upath, sizeof(upath), "%s/.config/ashwire/cve_nvd.tsv", home);
        if (access(upath, R_OK) == 0) {
            copy_str(out, n, upath);
            return 1;
        }
    }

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
        char tmp[256];
        snprintf(tmp, sizeof(tmp), "[CISA KEV] %s", r->description);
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

static int match_primary_locked(const char *prod_lo, const char *svc_lo,
                                const char *version, VulnerabilityNote *out,
                                int *found, int max_out, int *added) {
    for (int i = 0; i < g_count; i++) {
        const NvdRule *r = &g_rules[i];
        if (!product_matches_aliases(prod_lo, r->product_aliases)) continue;
        if (!service_matches_hints(svc_lo, r->service_hints)) continue;
        if (!version_matches(version, r->version_range)) continue;
        note_add_or_enrich(r, out, found, max_out, added);
    }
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
    if (!product || !product[0] || !version || !version[0]) return 0;
    if (!g_lock_ready) cve_nvd_init();
    if (!g_lock_ready) return 0;

    char prod_lo[96], svc_lo[48];
    to_lower_copy(prod_lo, sizeof(prod_lo), product);
    to_lower_copy(svc_lo, sizeof(svc_lo), service ? service : "");

    int added = 0;
    platform_mutex_lock(&g_lock);
    if (g_count > 0) {
        match_primary_locked(prod_lo, svc_lo, version, out, found, max_out, &added);
        match_extra_locked(extra_info, svc_lo, out, found, max_out, &added);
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
