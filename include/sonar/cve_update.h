/*
 * cve_update.h — NVD + CISA KEV + EPSS guncelleyici (Sprint 4)
 *
 * NVD API 2.0 JSON, CISA KEV JSON ve opsiyonel EPSS verisini indirir veya
 * yerel dosyadan okur; cve_nvd.tsv bicimine donusturup atomik olarak
 * yazar. Kaynaklar: https://..., http://... veya yerel dosya yolu.
 */
#ifndef CVE_UPDATE_H
#define CVE_UPDATE_H

#include <stddef.h>

typedef struct {
    int  rules;
    int  kev_rules;
    int  nvd_cves;
    int  kev_entries;
    int  kev_only_added;
    int  epss_entries;
    int  pages;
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

/* Varsayilan kaynak adresleri */
#define CVE_NVD_DEFAULT_URL  "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=0"
#define CVE_KEV_DEFAULT_URL  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

#endif /* CVE_UPDATE_H */
