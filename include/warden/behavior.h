/*
 * behavior.h — Signature-Free Behavioral Baseline & Multi-Signal C2 Engine (Faz 2)
 *
 * Maintains persistent per-host profiles in SQLite (async batched transactions) and detects:
 *   1. New East-West Lateral Edge (first-time SMB/RDP/SSH/WinRM to new LAN peer)
 *   2. Anomalous Upload / Exfiltration Spike (> 5 sigma above host Welford baseline)
 *   3. First-Seen Rare External JA4 / Process Fingerprint
 *   4. Off-Hours & Off-Day Sensitive Access (Time-of-Day + Day-of-Week baseline deviation)
 *   5. Process-Network LOLBin Anomaly (first-seen suspicious executable outbound/lateral)
 *   6. Rare Country / ASN Exfiltration (ATLAS GeoIP/ASN integration)
 *   7. 16,384-slot IPv4+IPv6 Multi-Signal C2 Beaconing (FFT/DFT spectral coherence +
 *      IQR/CV + payload size consistency + persistent benign beacon whitelist,
 *      catching +/-50% jitter)
 */
#ifndef ASHWIRE_BEHAVIOR_H
#define ASHWIRE_BEHAVIOR_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    int      ready;
    int      profiled_hosts;
    int      learned_edges;
    int      learning_sec;
    int      tracked_beacons;
    int      alerted_beacons;
    int      whitelist_count;
    uint64_t anomalies_raised;
    uint64_t batch_flushes;
} BehaviorStats;

typedef struct {
    char     host_ip[46];
    time_t   first_seen;
    int      samples;
    int      baseline_ready;
    int      edge_count;
    int      fp_count;
    int      proc_count;
    int      country_count;
    int      asn_count;
    int      upload_count;
    double   upload_mean;
    uint32_t active_hours_mask;   /* 24-bit mask of active hours (0..23) */
    uint8_t  dow_mask;            /* 7-bit mask of active weekdays (0=Sun..6=Sat) */
    char     countries[96];       /* comma-separated learned countries */
    char     procs[96];           /* comma-separated learned processes */
} BehProfileSummary;

typedef struct {
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t dst_port;
    char     domain[64];
    int      samples;
    double   median_sec;
    double   jitter_pct;
    double   fft_score;
    double   size_cv;
    int      score;
    int      alerted;
    int      level;      /* IDS_BEACON_*: what WARDEN concluded, 0 = nothing yet */
    double   last_seen;
} BehBeaconSummary;

/* What is known about one periodic connection, for the severity decision. */
typedef struct {
    int      total;       /* callbacks seen since first_seen */
    double   first_seen;
    double   last_seen;
    double   median_sec;
    double   jitter_pct;
    double   cv;          /* spread of the intervals, 0 = like a clock */
    char     domain[64];
    int      unnamed_tls; /* TLS handshakes that never carried a server name */
    int      peers;       /* devices that talk to the same address or name */
    int      devices;     /* devices with any tracked connection */
} BehBeaconEvidence;

void behavior_init(void);
void behavior_cleanup(void);
void behavior_reset(void);
void behavior_reset_persistent(void);
void behavior_beacon_reset(void);
void behavior_flush(void);

/* Calibration hooks (production default: learning_sec=86400, min_samples=5, exfil_floor=10MB) */
void behavior_set_params(int learning_sec, int min_samples, uint64_t min_exfil_bytes);
void behavior_get_params(int *learning_sec, int *min_samples, uint64_t *min_exfil_bytes);

/* Feed any observed flow (local pcap, NetFlow/IPFIX, endpoint agent) */
void behavior_observe_flow(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t proto, uint8_t direction,
                           uint64_t bytes, const char *process_name,
                           const char *ja4);

/* Deterministic-timestamp variant for time-of-day/day-of-week baseline & testing */
void behavior_observe_flow_at(const char *src_ip, const char *dst_ip,
                              uint16_t dst_port, uint8_t proto, uint8_t direction,
                              uint64_t bytes, const char *process_name,
                              const char *ja4, time_t obs_ts);

/* Multi-signal 16K C2 callback detector (IPv4 + IPv6 string API + IPv4 fast wrappers).
 * Returns 1 and fills desc if periodic/jittered (up to +/-50%) C2 beacon detected. */
int  behavior_observe_beacon_str(const char *src_ip, const char *dst_ip, uint16_t dport,
                                 double ts, uint32_t payload_bytes,
                                 const char *sni_or_domain,
                                 char *desc, size_t desclen);

int  behavior_observe_beacon_ex(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                                double ts, uint32_t payload_bytes,
                                const char *sni_or_domain,
                                char *desc, size_t desclen);

int  behavior_observe_beacon(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                             double ts, char *desc, size_t desclen);

/* Daily upload volume of one device: how much it sent out of the network today
 * and on its busiest finished day. */
typedef struct {
    uint64_t today;
    uint64_t busiest;   /* 0 = no finished day yet */
    int      learned;   /* learning time has passed and there is a day to compare with */
} BehUpload;
#define BEH_UPLOAD_FACTOR 3   /* above this many times the busiest day = not normal */
/* Who counted the bytes. The same upload may be seen by several of them, so the
 * device's volume is what the one that saw most of it counted, not the sum. */
enum { BEH_UP_CAPTURE = 0, BEH_UP_ROUTER, BEH_UP_AGENT, BEH_UP_SOURCES };
int  behavior_upload_add_from(int source, const char *host_ip, uint64_t bytes, double ts, BehUpload *out);
int  behavior_upload_add(const char *host_ip, uint64_t bytes, double ts, BehUpload *out);

/* sni_or_domain: NULL = not known, "" = a complete TLS handshake without a name. */
int  behavior_beacon_evidence(const char *src_ip, const char *dst_ip, uint16_t dport,
                              BehBeaconEvidence *out);
void behavior_beacon_set_level(const char *src_ip, const char *dst_ip, uint16_t dport,
                               int level);
void behavior_beacon_clear_alerted(const char *src_ip, const char *dst_ip, uint16_t dport);

/* Persistent benign beacon whitelist management */
int  behavior_beacon_whitelist_add(const char *domain_or_ip);
int  behavior_beacon_whitelist_remove(const char *domain_or_ip);
int  behavior_beacon_whitelist_list(char out[][64], int max);
void behavior_beacon_whitelist_clear(void);
int  behavior_beacon_is_whitelisted_str(const char *dst_ip, uint16_t dport, const char *domain);
int  behavior_beacon_is_whitelisted(uint32_t dst_ip, uint16_t dport, const char *domain);

/* Snapshots for Web API / UI */
void behavior_get_stats(BehaviorStats *out);
int  behavior_get_profiles(BehProfileSummary *out, int max);
int  behavior_get_beacons(BehBeaconSummary *out, int max);

/* Faz 4: Virtual clock + isolated sandbox swap for offline PCAP replay */
void behavior_set_virtual_clock(double ts_sec);
/* Driven by ids_sandbox_begin/yield/end. */
int  behavior_sandbox_alloc(void);
void behavior_sandbox_exchange(void);
void behavior_sandbox_free(void);

#endif /* ASHWIRE_BEHAVIOR_H */
