/*
 * behavior.h — Signature-Free Behavioral Baseline & Anomaly Engine (NDR Phase 3)
 *
 * Maintains persistent per-host profiles in SQLite (Welford upload mean/variance,
 * East-West lateral peer graph, known external /16 prefixes & JA4/process sets)
 * and detects:
 *   1. New East-West Lateral Edge (first-time SMB/RDP/SSH/WinRM to new LAN peer)
 *   2. Anomalous Upload / Exfiltration Spike (> 5 sigma above host baseline)
 *   3. First-Seen Rare External JA4 or Process Fingerprint
 *   4. Jitter-Tolerant C2 Beaconing (up to +/-30% jitter via median/IQR analysis)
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
    uint64_t anomalies_raised;
} BehaviorStats;

void behavior_init(void);
void behavior_cleanup(void);
void behavior_reset(void);
void behavior_reset_persistent(void);

/* Calibration hooks (production default: learning_sec=86400, min_samples=5, exfil_floor=10MB) */
void behavior_set_params(int learning_sec, int min_samples, uint64_t min_exfil_bytes);
void behavior_get_params(int *learning_sec, int *min_samples, uint64_t *min_exfil_bytes);

/* Feed any observed flow (local pcap, NetFlow/IPFIX, endpoint agent) */
void behavior_observe_flow(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t proto, uint8_t direction,
                           uint64_t bytes, const char *process_name,
                           const char *ja4);

/* Jitter-tolerant C2 callback detector (catches +/-30% jittered beacons).
 * Returns 1 and fills desc if periodic jittered C2 beacon detected. */
int  behavior_observe_beacon(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                             double ts, char *desc, size_t desclen);

void behavior_get_stats(BehaviorStats *out);

#endif /* ASHWIRE_BEHAVIOR_H */
