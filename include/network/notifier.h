/*
 * notifier.h — Alert Routing, Messaging & SIEM Integration Hub
 *
 * Supports Telegram Bot API, Slack/Discord/Generic JSON Webhooks (with HMAC-SHA256),
 * SMTP/STARTTLS email, Syslog (RFC 5424 + CEF over UDP/TCP), and rolling JSONL log.
 * Runs asynchronously on a worker thread with per-minute spam/burst protection.
 */
#ifndef ASHWIRE_NOTIFIER_H
#define ASHWIRE_NOTIFIER_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef enum {
    NOTIF_EVT_ALERT    = 0,  /* WARDEN CRITICAL/HIGH alert */
    NOTIF_EVT_NEW_MAC  = 1,  /* Brand-new unknown MAC on LAN */
    NOTIF_EVT_CRIT_CVE = 2,  /* SONAR critical CVE / KEV discovered */
    NOTIF_EVT_AEGIS    = 3,  /* AEGIS autonomous response */
    NOTIF_EVT_TEST     = 4   /* Manual test ping */
} NotifEventKind;

typedef struct {
    int  enabled;
    /* Trigger filters */
    int  trig_crit_high;
    int  trig_new_mac;
    int  trig_crit_cve;
    int  trig_aegis;
    int  rate_limit_per_min;  /* default 10 */

    /* Telegram */
    int  tg_enabled;
    char tg_bot_token[160];
    char tg_chat_id[64];

    /* Slack */
    int  slack_enabled;
    char slack_webhook[256];

    /* Discord */
    int  discord_enabled;
    char discord_webhook[256];

    /* Generic JSON Webhook */
    int  webhook_enabled;
    char webhook_url[256];
    char webhook_header[128]; /* optional e.g. "Authorization: Bearer xxx" */
    char webhook_hmac[128];   /* optional HMAC-SHA256 secret */

    /* SMTP / STARTTLS */
    int  smtp_enabled;
    char smtp_host[128];
    int  smtp_port;
    char smtp_user[128];
    char smtp_pass[128];
    char smtp_from[128];
    char smtp_to[128];

    /* Syslog (RFC 5424 + CEF) */
    int  syslog_enabled;
    char syslog_host[128];
    int  syslog_port;         /* default 514 */
    int  syslog_tcp;          /* 0=UDP, 1=TCP */

    /* Rolling JSONL log file (Filebeat/Promtail) */
    int  jsonl_enabled;
    char jsonl_path[256];
} NotifierConfig;

typedef struct {
    uint64_t sent_ok;
    uint64_t sent_fail;
    uint64_t suppressed;
    char     last_status[160];
} NotifierStats;

void notifier_init(void);
void notifier_cleanup(void);

void notifier_get_config(NotifierConfig *out);
int  notifier_set_config(const NotifierConfig *cfg);
void notifier_get_stats(NotifierStats *out);

/* Enqueue an event asynchronously (non-blocking, safe from capture threads) */
void notifier_emit(NotifEventKind kind, const char *severity,
                   const char *title, const char *src_ip,
                   const char *dst_ip, const char *detail);

/* Synchronous test across all enabled channels; fills status_out */
int  notifier_send_test(char *status_out, size_t status_sz);

#endif /* ASHWIRE_NOTIFIER_H */
