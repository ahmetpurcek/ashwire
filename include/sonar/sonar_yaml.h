/*
 * sonar_yaml.h — SONAR Custom YAML Probe Engine (Nuclei-inspired, pure C11)
 *
 * Loads declarative YAML probe templates from assets/probes/ and
 * ~/.config/ashwire/probes/ and executes read-only HTTP/HTTPS/TCP
 * checks against open ports discovered or imported into SONAR.
 */
#ifndef ASHWIRE_SONAR_YAML_H
#define ASHWIRE_SONAR_YAML_H

#include "sonar.h"
#include <stddef.h>

#define SONAR_YAML_MAX_PROBES 64

typedef struct {
    char id[32];
    char name[80];
    char severity[12];       /* CRITICAL / HIGH / MEDIUM / LOW / INFO */
    char protocol[12];       /* http / https / tcp */
    int  ports[16];
    int  port_count;
    char services[8][24];
    int  service_count;
    char method[12];         /* GET / HEAD / OPTIONS / POST */
    char path[160];          /* HTTP request path */
    char header[128];        /* optional extra header "Key: Value" */
    char payload[256];       /* raw TCP payload (supports \r\n\xNN including NUL) */
    size_t payload_len;
    int  status_codes[8];
    int  status_count;
    char contains[8][96];
    int  contains_count;
    char not_contains[4][96];
    int  not_contains_count;
    int  match_or;           /* 0 = AND (all contains), 1 = OR (any contains) */
    char recommendation[140];
    char source_file[128];
} SonarYamlProbe;

int  sonar_yaml_init(void);
int  sonar_yaml_reload(void);
int  sonar_yaml_load_dir(const char *dir);
int  sonar_yaml_parse_buffer(const char *yaml, size_t len, const char *src_name,
                             SonarYamlProbe *out);
int  sonar_yaml_add_probe(const SonarYamlProbe *p);
void sonar_yaml_clear(void);
int  sonar_yaml_count(void);
int  sonar_yaml_list(SonarYamlProbe *out, int max);

/* Run matching YAML probes against one open port; appends AuditFindings into out. */
int  sonar_yaml_run_port(const char *ip, int port, const char *service, int is_ssl,
                         int timeout_ms, PortAuditReport *out);

/* Run matching YAML probes against all open ports across current SONAR targets.
 * Returns total findings added to audit_store. */
int  sonar_yaml_run_all_targets(int timeout_ms);

#endif /* ASHWIRE_SONAR_YAML_H */
