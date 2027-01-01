/*
 * storage.h — SQLite3 Persistent Session & History Store (WAL mode)
 *
 * Stores devices, IP history, WARDEN alerts/triage, SONAR scan history/diff,
 * ARBITER rules/rate limits, and DOSSIER risk snapshots in
 * ~/.local/share/ashwire/ashwire.db (or :memory: in --demo mode).
 */
#ifndef ASHWIRE_STORAGE_H
#define ASHWIRE_STORAGE_H

#include "platform.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    int      ready;
    int      in_memory;
    char     db_path[512];
    int      device_count;
    int      alert_count;
    int      scan_count;
    int      rule_count;
    int      snapshot_count;
    uint64_t db_bytes;
} StorageStats;

typedef struct {
    time_t ts;
    char   grade[4];
    float  avg_score;
    int    crit_cves;
    int    active_alerts;
    int    host_count;
} StorageRiskPoint;

typedef struct {
    char ip[MAX_IP_LEN];
    char domain[160];
    int  mode;
    long long created_at;
} StorageArbiterRule;

typedef struct {
    char     ip[MAX_IP_LEN];
    uint32_t down_kbps;
    uint32_t up_kbps;
    long long created_at;
} StorageRateLimit;

/* One remembered fact about the running engine, see restore.c. */
typedef struct {
    char      key[192];
    char      val[384];
    long long created_at;
} StorageState;

typedef struct {
    int  port;
    char proto[16];
    char service[32];
    char product[64];
    char version[48];
    int  cve_count;
} StoragePortEntry;

typedef struct {
    int  prev_scan_exists;
    int  new_open_ports;
    int  closed_ports;
    int  new_cves;
    int  new_ports_list[32];
    int  new_ports_n;
    int  closed_ports_list[32];
    int  closed_ports_n;
} StorageSonarDiff;

typedef struct {
    char   mac[MAX_MAC_LEN];
    char   last_ip[MAX_IP_LEN];
    char   hostname[64];
    char   vendor[64];
    char   os_guess[64];
    char   device_type[32];
    time_t first_seen;
    time_t last_seen;
    int    is_trusted;
    char   custom_label[40];
    char   notes[256];
    int    ip_change_count;
} StorageDeviceRecord;

typedef struct {
    char   mac[MAX_MAC_LEN];
    char   ip[MAX_IP_LEN];
    time_t seen_at;
    char   hostname[64];
    char   vendor[64];
} StorageIpHistoryRecord;

typedef struct {
    long long id;
    time_t    ts;
    char      sig_name[64];
    char      src_ip[MAX_IP_LEN];
    char      dst_ip[MAX_IP_LEN];
    int       src_port;
    int       dst_port;
    char      severity[16];
    double    score;
    int       confidence;
    int       status;
    char      analyst_note[256];
    char      evidence_pcap[256];
    char      description[128];
    int       direction;
    char      mitre_tactic[32];
    char      mitre_id[16];
    char      sensor_id[32];
    char      process_name[64];
    int       process_pid;
    char      username[32];
} StorageAlertRecord;

typedef struct {
    long long        scan_id;
    time_t           started_at;
    char             target_ip[MAX_IP_LEN];
    int              open_ports;
    int              vuln_count;
    char             os_guess[64];
    StorageSonarDiff diff;
} StorageSonarScanRecord;

/* Lifecycle */
int  storage_init(void);
int  storage_init_path(const char *custom_path); /* for unit tests */
void storage_cleanup(void);
int  storage_is_ready(void);
void storage_get_stats(StorageStats *out);

/* Devices & IP history: returns 1 if brand-new MAC, 0 if updated, -1 on err */
int    storage_upsert_device(const char *mac, const char *ip, const char *hostname,
                             const char *vendor, const char *os_guess,
                             const char *device_type, time_t seen_at);
time_t storage_get_device_first_seen(const char *mac);
int    storage_set_device_meta(const char *mac, int is_trusted,
                               const char *custom_label, const char *notes);

/* WARDEN alerts & triage */
int  storage_save_alert(time_t ts, const char *sig_name, const char *src_ip,
                        const char *dst_ip, int src_port, int dst_port,
                        const char *severity, double score, int confidence,
                        int status, const char *analyst_note,
                        const char *evidence_pcap, const char *description);
int  storage_save_alert_ex(time_t ts, const char *sig_name, const char *src_ip,
                           const char *dst_ip, int src_port, int dst_port,
                           const char *severity, double score, int confidence,
                           int status, const char *analyst_note,
                           const char *evidence_pcap, const char *description,
                           int direction, const char *mitre_tactic,
                           const char *mitre_id, const char *sensor_id,
                           const char *process_name, int process_pid,
                           const char *username);
long long storage_save_alert_ex_id(time_t ts, const char *sig_name, const char *src_ip,
                                   const char *dst_ip, int src_port, int dst_port,
                                   const char *severity, double score, int confidence,
                                   int status, const char *analyst_note,
                                   const char *evidence_pcap, const char *description,
                                   int direction, const char *mitre_tactic,
                                   const char *mitre_id, const char *sensor_id,
                                   const char *process_name, int process_pid,
                                   const char *username);
int  storage_update_alert_triage(const char *sig_name, const char *src_ip,
                                 int status, const char *analyst_note);
int  storage_update_alert_triage_ex(const char *sig_name, const char *src_ip,
                                    const char *dst_ip, int status,
                                    const char *analyst_note);
int  storage_update_alert_triage_by_id(long long id, int status,
                                       const char *analyst_note);
int  storage_update_alert_evidence(const char *sig_name, const char *src_ip,
                                   const char *dst_ip, const char *evidence_pcap);
int  storage_update_alert_evidence_by_id(long long id, const char *evidence_pcap);
int  storage_update_alert_description(const char *sig_name, const char *src_ip,
                                      const char *dst_ip, const char *description);
int  storage_update_alert_description_by_id(long long id, const char *description);
int  storage_delete_alert(const char *sig_name, const char *src_ip, const char *dst_ip);
int  storage_delete_alert_by_id(long long id);
int  storage_clear_alerts(void);

/* SONAR scans, ports & diff */
int  storage_save_sonar_scan(const char *target_ip, const char *os_guess,
                             const StoragePortEntry *ports, int port_count,
                             int total_vulns, StorageSonarDiff *diff_out);

/* Historical / Time-Travel read queries */
int  storage_load_devices(StorageDeviceRecord *out, int max);
int  storage_load_ip_history(const char *mac_or_null, StorageIpHistoryRecord *out, int max);
int  storage_load_alerts(int days_back, const char *severity_or_null,
                         StorageAlertRecord *out, int max);
int  storage_load_alerts_for_network(int days_back, const char *severity_or_null,
                                     const char *network_id, int include_untagged,
                                     StorageAlertRecord *out, int max);
void storage_set_network_id(const char *net_id);
void storage_get_network_id(char *out, size_t sz);
int  storage_load_sonar_scans(StorageSonarScanRecord *out, int max);
int  storage_load_sonar_scans_of(const char *ip_or_null, StorageSonarScanRecord *out, int max);
int  storage_load_sonar_ports(long long scan_id, StoragePortEntry *out, int max);

/* ARBITER rules & rate limits */
int  storage_save_arbiter_rule(const char *ip, const char *domain, int mode);
int  storage_delete_arbiter_rule(const char *ip, const char *domain);
int  storage_clear_arbiter_rules(void);
int  storage_load_arbiter_rules(StorageArbiterRule *out, int max);

int  storage_save_ratelimit(const char *ip, uint32_t down_kbps, uint32_t up_kbps);
int  storage_delete_ratelimit(const char *ip);
int  storage_clear_ratelimits(void);
int  storage_load_ratelimits(StorageRateLimit *out, int max);

int  storage_state_put(const char *kind, const char *key, const char *val);
int  storage_state_delete(const char *kind, const char *key_or_null);   /* NULL = the whole kind */
int  storage_state_load(const char *kind, const char *key_or_null, StorageState *out, int max);

/* DOSSIER risk trend snapshots */
int  storage_record_risk_snapshot(const char *grade, float avg_score,
                                  int crit_cves, int active_alerts,
                                  int host_count);
int  storage_load_risk_snapshots(StorageRiskPoint *out, int max);

typedef struct {
    char   host_ip[MAX_IP_LEN];
    time_t first_seen;
    int    samples;
    int    upload_count;
    double upload_mean;
    double upload_m2;
    int       up_day;     /* local day (yyyymmdd) up_today belongs to */
    long long up_today;   /* bytes sent out of the network that day */
    long long up_max;     /* busiest finished day so far, 0 = none yet */
} StorageBehProfile;

typedef struct {
    char   host_ip[MAX_IP_LEN];
    char   peer_ip[MAX_IP_LEN];
    int    dst_port;
    time_t first_seen;
} StorageBehEdge;

typedef struct {
    char   host_ip[MAX_IP_LEN];
    char   kind[16];     /* "ja4", "proc", "country", "asn", "hours" */
    char   val[64];
    time_t first_seen;
} StorageBehAttr;

typedef struct {
    long long id;
    char      sig_pattern[64];
    char      host_ip[MAX_IP_LEN];
    char      extra[64];
    char      reason[96];
    time_t    created_at;
    time_t    expires_at;
} StorageSuppression;

/* Behavioral baseline & FP suppression persistence */
int  storage_save_behavior_profile(const StorageBehProfile *p);
int  storage_load_behavior_profiles(StorageBehProfile *out, int max);
int  storage_save_behavior_edge(const char *host_ip, const char *peer_ip, int dst_port, time_t first_seen);
int  storage_load_behavior_edges(StorageBehEdge *out, int max);
int  storage_save_behavior_batch(const StorageBehProfile *profs, int nprofs,
                                 const StorageBehEdge *edges, int nedges,
                                 const StorageBehAttr *attrs, int nattrs);
int  storage_load_behavior_attrs(StorageBehAttr *out, int max);
int  storage_delete_behavior_attr(const char *host_ip, const char *kind, const char *val);
int  storage_clear_behavior(void);
/* What is stored about new_ip is forgotten; what is stored about old_ip (or NULL) becomes its. */
int  storage_behavior_move(const char *old_ip, const char *new_ip);

long long storage_add_suppression(const char *sig_pattern, const char *host_ip,
                                  const char *extra, const char *reason);
long long storage_add_suppression_ttl(const char *sig_pattern, const char *host_ip,
                                      const char *extra, const char *reason,
                                      time_t expires_at);
int  storage_delete_suppression(long long id);
int  storage_load_suppressions(StorageSuppression *out, int max);

/* AI Chat Sessions & Message History (SQLite WAL / :memory: in demo) */
typedef struct {
    long long id;
    char      title[128];
    char      context_tab[32];
    char      context_ip[MAX_IP_LEN];
    time_t    created_at;
    time_t    updated_at;
    int       message_count;
} StorageAiSession;

typedef struct {
    long long id;
    long long session_id;
    char      role[16];          /* "user" | "assistant" | "action" */
    char      content[4096];
    char      action_json[1024];
    int       action_state;      /* 0=pending, 1=applied, 2=dismissed */
    time_t    created_at;
} StorageAiMessage;

long long storage_ai_create_session(const char *title, const char *context_tab, const char *context_ip);
int       storage_ai_update_session_title(long long session_id, const char *title);
int       storage_ai_delete_session(long long session_id);
int       storage_ai_list_sessions(StorageAiSession *out, int max);
long long storage_ai_append_message(long long session_id, const char *role,
                                    const char *content, const char *action_json,
                                    int action_state);
int       storage_ai_load_messages(long long session_id, StorageAiMessage *out, int max);
int       storage_ai_update_action_state(long long message_id, int action_state);

/* Maintenance: retention & backup */
int  storage_apply_retention(int keep_days);
int  storage_backup_to(const char *dest_path);
/* Checks a backup and puts it next to the database; the next start uses it and
 * keeps the old database as ashwire.db.before-restore. read_cb works like read(). */
typedef int (*StorageReadCb)(void *ctx, char *buf, int max);
int  storage_restore_stage(StorageReadCb read_cb, void *ctx, char *err, size_t err_sz);
int  storage_restore_pending(void);
int  storage_restore_cancel(void);

/* Web Control Panel: Users, Sessions & Immutable Audit Log */
typedef struct {
    long long id;
    char      username[64];
    char      role[16];          /* "admin" | "analyst" */
    char      pass_salt[65];     /* hex */
    char      pass_hash[129];    /* PBKDF2-HMAC-SHA256 hex */
    time_t    created_at;
    time_t    last_login;
    char      totp_secret[40];   /* base32; "" = no two-step sign-in */
} StorageWebUser;

typedef struct {
    char      sid[129];
    long long user_id;
    char      username[64];
    char      role[16];
    char      csrf_token[65];
    char      client_ip[MAX_IP_LEN];
    time_t    created_at;
    time_t    expires_at;
} StorageWebSession;

typedef struct {
    long long id;
    time_t    ts;
    char      username[64];
    char      client_ip[MAX_IP_LEN];
    char      action[64];
    char      target[160];
    char      params_json[512];
    int       result_code;
} StorageAuditRecord;

int  storage_web_user_count(void);
int  storage_web_user_create(const char *username, const char *role,
                             const char *pass_salt, const char *pass_hash);
int  storage_web_user_update_password(const char *username,
                                      const char *pass_salt, const char *pass_hash);
int  storage_web_user_get(const char *username, StorageWebUser *out);
int  storage_web_user_list(StorageWebUser *out, int max);
void storage_web_user_seen(const char *username);
/* These two return 1 when done, 0 when refused: there is no such user, or it is
 * the last administrator. The user's sessions end with it. */
int  storage_web_user_delete(const char *username);
int  storage_web_user_set_role(const char *username, const char *role);

/* Two-step sign-in. A new secret ("" = off) also replaces the recovery codes. */
int  storage_web_totp_set(const char *username, const char *secret,
                          const char (*code_hashes)[65], int count);
/* 1 = accepted; every time step and every recovery code works once */
int  storage_web_totp_use(const char *username, long long step);
int  storage_web_recovery_use(const char *username, const char *code_hash);
int  storage_web_recovery_left(const char *username);

int  storage_web_session_create(const StorageWebSession *s);
int  storage_web_session_get(const char *sid, StorageWebSession *out);
int  storage_web_session_touch(const char *sid, time_t new_expires);
int  storage_web_session_delete(const char *sid);
int  storage_web_session_delete_user(const char *username);
int  storage_web_session_delete_others(const char *username, const char *keep_sid);
int  storage_web_session_prune_expired(time_t now);

int  storage_audit_append(const char *username, const char *client_ip,
                          const char *action, const char *target,
                          const char *params_json, int result_code);
int  storage_audit_load(StorageAuditRecord *out, int max, int offset);

/* Faz 4: Persistent AEGIS SOAR Event & TTL Store */
typedef struct {
    int       id;
    time_t    created_ts;
    time_t    expires_ts;
    int       status;
    int       rule_id;
    char      rule_name[64];
    int       trigger_kind;
    unsigned  actions;
    unsigned  applied_actions;
    char      target_ip[MAX_IP_LEN];
    char      target_mac[MAX_MAC_LEN];
    char      domain[160];
    char      pcap_path[192];
    char      webhook_url[256];
    char      webhook_fmt[24];
    char      webhook_auth[128];
    char      detail[192];
    char      outcome[128];
    int       rl_down_kbps;
    int       rl_up_kbps;
    int       watchlist_added;
} StorageAegisEvent;

int  storage_upsert_aegis_event(const StorageAegisEvent *ev);
int  storage_load_aegis_events(StorageAegisEvent *out, int max);
int  storage_clear_aegis_history(void);
int  storage_prune_aegis_events(int keep_max);

/* Faz 4: Persistent Historical Telemetry X-Ray Archive (7-30 day Hunt) */
typedef struct {
    long long id;
    time_t    ts;
    char      kind[12];       /* "flow", "dns", "tls", "http", "smb" */
    char      src_ip[MAX_IP_LEN];
    char      dst_ip[MAX_IP_LEN];
    uint16_t  src_port;
    uint16_t  dst_port;
    uint8_t   proto;
    uint8_t   direction;
    uint64_t  bytes;
    uint64_t  packets;
    char      domain[160];
    char      ja3[40];
    char      ja4[48];
    char      proc[48];
    char      source[24];
    char      summary[192];
    int       ti_hit;
    int       dga_suspect;
} StorageTelemetryRow;

int  storage_insert_telemetry_batch(const StorageTelemetryRow *rows, int count);
int  storage_query_telemetry_archive(int days_back, const char *kind,
                                     StorageTelemetryRow *out, int max);
int  storage_prune_telemetry_archive(int keep_days);

#endif /* ASHWIRE_STORAGE_H */
