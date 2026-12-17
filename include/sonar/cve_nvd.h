/*
 * cve_nvd.h — SONAR NVD / CISA KEV ek CVE katmani (Sprint 4)
 *
 * Mevcut assets/cve_db.tsv taban katmani ve cve_db_match() davranisi
 * korunur. Bu modul ikinci bir katman olarak ~/.config/ashwire/cve_nvd.tsv
 * (yoksa assets/cve_nvd_sample.tsv) dosyasini okur; eslesmeleri KEV/EPSS
 * bilgisiyle zenginlestirir ve yeni CVE'leri CVSS sirasina gore ekler.
 *
 * Veri dosyasi: TAB-ayrimli 10 sutun
 *   product_aliases | service_hints | version_range | cve_id | cvss |
 *   severity | kev | epss | description | recommendation
 */
#ifndef CVE_NVD_H
#define CVE_NVD_H

#include "sonar.h"
#include <stddef.h>

typedef struct {
    int  rule_count;
    int  kev_count;
    int  parse_errors;
    int  loaded;
    char version[32];
    char source_path[256];
} CveNvdInfo;

int  cve_nvd_init(void);
int  cve_nvd_reload(void);
void cve_nvd_cleanup(void);
void cve_nvd_get_info(CveNvdInfo *out);

/*
 * Ek katman eslestirmesi.
 *   out     : cve_db_match() tarafindan doldurulmus mevcut sonuc dizisi
 *   found   : mevcut sonuc sayisi (giris/cikis)
 *   max_out : out dizisinin kapasitesi
 * Ayni CVE icin yalnizca KEV/EPSS alanlari zenginlestirilir; yeni CVE'ler
 * CVSS azalan sirasina gore eklenir. Donus: yeni eklenen kural sayisi.
 */
int  cve_nvd_match(const char *product, const char *service,
                   const char *version, const char *extra_info,
                   VulnerabilityNote *out, int *found, int max_out);

#endif /* CVE_NVD_H */
