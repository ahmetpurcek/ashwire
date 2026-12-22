/*
 * sonar_import.h — External Scan Importer for SONAR
 *
 * Imports Nmap XML (.xml), Masscan JSON/XML (.json / .xml), and
 * Nessus (.nessus) scan reports directly into SONAR's target table,
 * CVE database correlation, Active Audit store, and SQLite persistence.
 */
#ifndef ASHWIRE_SONAR_IMPORT_H
#define ASHWIRE_SONAR_IMPORT_H

#include <stddef.h>

typedef enum {
    SONAR_FMT_UNKNOWN = 0,
    SONAR_FMT_NMAP_XML,
    SONAR_FMT_MASSCAN_JSON,
    SONAR_FMT_MASSCAN_XML,
    SONAR_FMT_NESSUS
} SonarImportFormat;

typedef struct {
    SonarImportFormat format;
    int hosts_imported;
    int ports_imported;
    int vulns_imported;
    int findings_imported;
    char err[160];
} SonarImportStats;

SonarImportFormat sonar_import_detect(const char *buf, size_t len);
const char       *sonar_import_format_name(SonarImportFormat fmt);
int sonar_import_buffer(const char *buf, size_t len, SonarImportStats *st);
int sonar_import_file(const char *path, SonarImportStats *st);

#endif /* ASHWIRE_SONAR_IMPORT_H */
