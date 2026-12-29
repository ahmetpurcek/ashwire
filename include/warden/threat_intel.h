/*
 * threat_intel.h — Live Threat Intelligence Feed Sync & O(1) In-Memory Matcher
 *
 * Syncs open security feeds over HTTPS (with local disk cache under
 * ~/.local/share/ashwire/ti/) and exposes thread-safe lookups for:
 *   - Abuse.ch SSLBL (JA3 / JA3S / Botnet C2 IPs)
 *   - Abuse.ch Feodo Tracker (Botnet C2 IPs)
 *   - Abuse.ch ThreatFox (C2 IPs & Domains)
 *   - Abuse.ch URLhaus (Malware Domains)
 *   - Spamhaus DROP (Malicious CIDRs)
 *   - Tor Exit Node list (Tor Exit IPs)
 *   - Optional Emerging Threats Open Suricata rules download
 */
#ifndef ASHWIRE_THREAT_INTEL_H
#define ASHWIRE_THREAT_INTEL_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef enum {
    TI_FEED_SSLBL_JA3 = 0,
    TI_FEED_SSLBL_IP  = 1,
    TI_FEED_FEODO     = 2,
    TI_FEED_THREATFOX = 3,
    TI_FEED_URLHAUS   = 4,
    TI_FEED_SPAMHAUS  = 5,
    TI_FEED_TOR_EXIT  = 6,
    TI_FEED_ET_RULES  = 7,
    TI_FEED_SPAMHAUS6 = 8,
    TI_FEED_COUNT     = 9
} TiFeedKind;

/* Setting that holds the free abuse.ch Auth-Key (https://auth.abuse.ch/) */
#define TI_KEY_SETTING "abusech_key"

typedef enum {
    TI_STATE_WAITING = 0,   /* not fetched yet */
    TI_STATE_OK,
    TI_STATE_FAILED,        /* last try failed; an older list may still be in use */
    TI_STATE_NEEDS_KEY,
    TI_STATE_OFF
} TiFeedState;

typedef struct {
    const char *name;
    TiFeedState state;
    int         entries;
    time_t      updated;    /* when the list in use was fetched, 0 = never */
    char        error[96];
} ThreatIntelFeed;

typedef struct {
    int      ready;
    int      syncing;
    int      ip_count;
    int      cidr_count;
    int      domain_count;
    int      ja3_count;
    int      ja3s_count;
    int      feeds_ok;
    int      feeds_failed;
    int      et_rules_downloaded;
    time_t   last_sync;     /* newest list on disk, so it survives a restart */
    ThreatIntelFeed feeds[TI_FEED_COUNT];
    char     status[160];
} ThreatIntelStats;

void threat_intel_init(void);
void threat_intel_cleanup(void);

/* Load cached feed files from ~/.local/share/ashwire/ti (or $ASHWIRE_TI_DIR) */
int  threat_intel_load_cache(void);

/* Background sync of the lists older than min_age_sec (at least an hour).
 * Returns 0 if started, 1 if already syncing. */
int  threat_intel_sync_async(int min_age_sec);

/* 1 when a list that can be fetched is missing or older than max_age_sec */
int  threat_intel_due(int max_age_sec);

int  threat_intel_key_valid(const char *key);

/* Blocking sync (used by CLI / unit tests). Returns number of feeds succeeded. */
int  threat_intel_sync_now(void);

/* Parse a raw feed buffer directly into memory (used by loader & tests). */
int  threat_intel_parse_buffer(TiFeedKind kind, const char *buf, size_t len);

/* Thread-safe lookups. Return 1 on match, 0 on miss.
 * ip_be is network byte order (struct in_addr.s_addr). */
int  threat_intel_check_ip(uint32_t ip_be, char *source_out, size_t ssz,
                           char *label_out, size_t lsz);
int  threat_intel_check_domain(const char *domain, char *source_out, size_t ssz,
                               char *label_out, size_t lsz);
int  threat_intel_check_ja3(const char *ja3, char *source_out, size_t ssz,
                            char *label_out, size_t lsz);
int  threat_intel_check_ja3s(const char *ja3s, char *source_out, size_t ssz,
                             char *label_out, size_t lsz);

void threat_intel_get_stats(ThreatIntelStats *out);

/* Optional hook called after ET rules sync so WARDEN reloads rules automatically */
typedef void (*ti_rules_updated_cb_t)(void);
void threat_intel_set_rules_cb(ti_rules_updated_cb_t cb);

#endif /* ASHWIRE_THREAT_INTEL_H */
