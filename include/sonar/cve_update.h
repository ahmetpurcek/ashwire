/*
 * cve_update.h — NVD + CISA KEV + EPSS guncelleyici (Sprint 4)
 *
 * NVD API 2.0 JSON, CISA KEV JSON ve opsiyonel EPSS verisini indirir veya
 * yerel dosyadan okur; cve_nvd.tsv bicimine donusturup atomik olarak
 * yazar. Kaynaklar: https://..., http://... veya yerel dosya yolu.
 */
#ifndef CVE_UPDATE_H
#define CVE_UPDATE_H

#include <stdatomic.h>
#include <stddef.h>
#include <time.h>

typedef struct {
    int  rules;
    int  kev_rules;
    int  nvd_cves;
    int  kev_entries;
    int  kev_only_added;
    int  epss_entries;
    int  pages;
    int  kept;          /* rows taken over from the previous file */
    char out_path[256];
} CveUpdateStats;

/*
 * Donus: 0 basarili, -1 hata (err doldurulur).
 * nvd_src/kev_src/epss_src NULL veya bos olabilir (ilgili kaynak atlanir).
 * max_pages <= 0 ise sinirsiz (NVD totalResults'a kadar).
 */
int cve_update_run(const char *nvd_src, const char *kev_src,
                   const char *epss_src, const char *out_path,
                   int max_pages, int verbose,
                   CveUpdateStats *stats, char *err, size_t err_sz);

/* The same, given up soon after *cancel becomes non-zero. */
int cve_update_run_until(const char *nvd_src, const char *kev_src,
                         const char *epss_src, const char *out_path,
                         int max_pages, int verbose, const atomic_int *cancel,
                         CveUpdateStats *stats, char *err, size_t err_sz);

/* Until when the file knows every NVD change, 0 = unknown. */
time_t cve_update_complete_to(const char *path);

/* Default data feed URLs (NVD uses rolling recent 120-day window, never 1999 startIndex=0) */
#define CVE_NVD_RECENT_MAGIC "auto:recent"
#define CVE_NVD_DEFAULT_URL  CVE_NVD_RECENT_MAGIC
#define CVE_KEV_DEFAULT_URL  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
#define CVE_EPSS_DEFAULT_URL "https://api.first.org/data/v1/epss?percentile-gt=0.5&limit=5000"

/* Build an NVD API 2.0 URL covering the last `days_back` days (clamped to 1..120). */
void cve_update_build_recent_nvd_url(int days_back, char *out, size_t out_sz);

#endif /* CVE_UPDATE_H */
