/*
 * audit_probe.h — SONAR aktif yapilandirma denetimi (Sprint 4)
 *
 * Kisa timeout'lu, salt-okunur (durum degistirmeyen) misconfiguration
 * probelari: SMB imzalama / SMBv1, Redis NOAUTH, anonim FTP, Docker API
 * 2375, Elasticsearch, Memcached, SNMP public, RTSP, TLS sertifika/protokol
 * /sifre denetimi ve HTTP guvenlik basliklari + .git/.env acigi.
 *
 * Varsayilan olarak KAPALIDIR; portscan_set_active_audit(1) ile acilir.
 */
#ifndef AUDIT_PROBE_H
#define AUDIT_PROBE_H

#include "sonar.h"

/* Tek port icin denetim. Donus: bulgu sayisi (0 = temiz / kontrol yok). */
int  audit_probe_port(const char *ip, int port, const char *service, int is_ssl,
                      int timeout_ms, PortAuditReport *out);

/* Tarama sirasinda toplanan raporlar (thread-safe) */
void audit_store_clear(void);
void audit_store_clear_ip(const char *ip);
int  audit_store_add(const PortAuditReport *r);
int  audit_store_count(void);
int  audit_store_finding_count(void);
/* Ports checked since the last clear, clean ones included, and how many of them
 * completed a TLS handshake. The reports above only hold ports with a finding. */
void audit_store_checked(int *ports, int *tls_ports);
int  audit_store_get(PortAuditReport *out, int max);

#endif /* AUDIT_PROBE_H */
