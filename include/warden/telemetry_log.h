/*
 * telemetry_log.h — Zeek-Style Live Protocol Meta-Log X-Ray ("conn/dns/ssl/http/smb")
 *
 * Captures searchable network telemetry even when no IDS alert fires, fed by
 * local libpcap/WARDEN, NetFlow/IPFIX/sFlow collectors, ashwire-probe, and
 * cross-platform ashwire-agent endpoints (with process/PID/user attribution).
 */
#ifndef ASHWIRE_TELEMETRY_LOG_H
#define ASHWIRE_TELEMETRY_LOG_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define TEL_CAP_FLOWS 2048
#define TEL_CAP_DNS   2048
#define TEL_CAP_TLS   1024
#define TEL_CAP_HTTP  1024
#define TEL_CAP_SMB   1024

typedef struct {
    time_t   first_seen;
    time_t   last_seen;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;          /* 6=TCP, 17=UDP, 1=ICMP */
    uint8_t  direction;      /* IDS_DIR_* */
    uint64_t packets;
    uint64_t bytes;
    char     source[24];     /* "local", "netflow", "sflow", "agent:<h>", "probe:<n>" */
    char     process_name[48];
    uint32_t process_pid;
    char     username[32];
    char     state[16];      /* "ESTAB", "LISTEN", "SYN", "" */
    int      ti_hit;
} TelFlowEntry;

typedef struct {
    time_t   ts;
    char     src_ip[46];
    char     dst_ip[46];
    char     query[160];
    char     qtype[12];      /* A, AAAA, TXT, MX, CNAME, PTR, SRV, ANY */
    char     rcode[16];      /* QUERY, NOERROR, NXDOMAIN, SERVFAIL, REFUSED */
    float    entropy;
    int      is_response;
    int      dga_suspect;
    int      ti_hit;
    char     source[24];
    char     process_name[48];
    char     answers[128];
    uint32_t min_ttl;
} TelDnsEntry;

typedef struct {
    time_t   ts;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t dst_port;
    uint8_t  direction;
    char     sni[128];
    char     ja3[40];
    char     ja4[48];
    char     ja3s[40];
    char     ja4s[48];
    char     ja4x[48];
    char     cert_note[96];
    int      ti_hit;
} TelTlsEntry;

typedef struct {
    time_t   ts;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t dst_port;
    uint8_t  direction;
    char     method[12];
    char     host[96];
    char     uri[160];
    char     user_agent[96];
    char     ja4h[64];
    int      status_code;
} TelHttpEntry;

typedef struct {
    time_t   ts;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t dst_port;
    uint8_t  direction;
    char     service[16];    /* SMB, SSH, RDP, KERBEROS, FTP, TELNET */
    char     detail[128];
} TelSmbEntry;

typedef struct {
    int      flow_count;
    int      dns_count;
    int      tls_count;
    int      http_count;
    int      smb_count;
    uint64_t total_flows_seen;
    uint64_t total_dns_seen;
    uint64_t total_tls_seen;
    uint64_t total_http_seen;
    uint64_t total_smb_seen;
} TelemetryStats;

void telemetry_init(void);
void telemetry_cleanup(void);
void telemetry_clear(void);
void telemetry_set_sandbox_mute(int mute);

/* Recording APIs (thread-safe, called by WARDEN / NetFlow / Agent Server) */
void telemetry_record_flow(const char *src_ip, uint16_t src_port,
                           const char *dst_ip, uint16_t dst_port,
                           uint8_t proto, uint8_t direction,
                           uint64_t pkts, uint64_t bytes,
                           const char *source, const char *process_name,
                           uint32_t pid, const char *username,
                           const char *state, int ti_hit);

void telemetry_record_dns(const char *src_ip, const char *dst_ip,
                          const char *query, const char *qtype,
                          const char *rcode, int is_response,
                          int dga_suspect, int ti_hit,
                          const char *source, const char *process_name);
void telemetry_record_dns_ex(const char *src_ip, const char *dst_ip,
                             const char *query, const char *qtype,
                             const char *rcode, int is_response,
                             int dga_suspect, int ti_hit,
                             const char *source, const char *process_name,
                             const char *answers, uint32_t min_ttl);

void telemetry_record_tls(const char *src_ip, const char *dst_ip,
                          uint16_t dst_port, uint8_t direction,
                          const char *sni, const char *ja3,
                          const char *ja4, const char *ja3s,
                          const char *cert_note, int ti_hit);
void telemetry_record_tls_ex(const char *src_ip, const char *dst_ip,
                             uint16_t dst_port, uint8_t direction,
                             const char *sni, const char *ja3,
                             const char *ja4, const char *ja3s,
                             const char *ja4s, const char *ja4x,
                             const char *cert_note, int ti_hit);

void telemetry_record_http(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t direction,
                           const char *method, const char *host,
                           const char *uri, const char *user_agent,
                           int status_code);
void telemetry_record_http_ex(const char *src_ip, const char *dst_ip,
                              uint16_t dst_port, uint8_t direction,
                              const char *method, const char *host,
                              const char *uri, const char *user_agent,
                              const char *ja4h, int status_code);

void telemetry_record_smb(const char *src_ip, const char *dst_ip,
                          uint16_t dst_port, uint8_t direction,
                          const char *service, const char *detail);

/* Snapshot & structured KQL/Lucene query getters (newest-first, query may be NULL/"")
 * Supports: AND/OR/NOT (-term), wildcards (*.microsoft.com), numeric comparisons
 * (bytes>5MB, pkts>=50, port:443, port!=53, status>=400, entropy>3.5),
 * and field filters (ip:, src_ip:, dst_ip:, domain:, sni:, ja4:, ja3:, dir:, proc:, proto:, src:, ti:, dga:). */
int  telemetry_get_flows(const char *query, TelFlowEntry *out, int max);
int  telemetry_get_dns(const char *query, TelDnsEntry *out, int max);
int  telemetry_get_tls(const char *query, TelTlsEntry *out, int max);
int  telemetry_get_http(const char *query, TelHttpEntry *out, int max);
int  telemetry_get_smb(const char *query, TelSmbEntry *out, int max);
void telemetry_get_stats(TelemetryStats *out);

/* Faz 4: Persistent SQLite Telemetry Archive (7-30d) + 1-Click Pivot Hunting */
typedef struct {
    time_t   ts;
    char     kind[12];
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  direction;
    uint64_t bytes;
    uint64_t packets;
    char     domain[160];
    char     ja3[40];
    char     ja4[48];
    char     proc[48];
    char     source[24];
    char     summary[192];
    int      ti_hit;
    int      dga_suspect;
} TelArchiveHit;

typedef struct {
    char     host_ip[46];
    time_t   first_seen;
    time_t   last_seen;
    uint64_t hit_count;
    uint64_t total_bytes;
    char     protocols[64];
    char     sample_detail[160];
} TelPivotHost;

void telemetry_flush_archive(void);
int  telemetry_search_archive(const char *query, int days_back, const char *kind,
                              TelArchiveHit *out, int max);
int  telemetry_pivot_hunt(const char *kind, const char *value,
                          int include_archive_days,
                          TelPivotHost *out, int max);

#endif /* ASHWIRE_TELEMETRY_LOG_H */
