/*
 * siphon_replay.h — Offline PCAP/PCAPNG Replay (Sprint 3)
 *
 * Harici bir .pcap/.pcapng dosyasini libpcap pcap_open_offline() ile acar
 * ve tum kareleri SIPHON (dissect + ring buffer + pasif kesif) + WARDEN
 * (ids_process_packet_raw) + ATLAS (atlas_ingest_packet) boru hattindan
 * gecirir. Aktif mudahale (ARP spoof, ARBITER RST/sinkhole) YAPILMAZ.
 * Sonuclar DOSSIER snapshot'i ile rapora donusturulebilir.
 */
#ifndef SIPHON_REPLAY_H
#define SIPHON_REPLAY_H

#include "warden.h"
#include <stdint.h>

typedef struct {
    uint64_t packets;
    uint64_t bytes;
    uint64_t alerts;
    uint64_t alert_seq;
    int      hosts;
    int      active_flows;
    double   first_ts;
    double   last_ts;
    int      datalink;
    char     err[160];
} SiphonReplayStats;

/* Faz 4: Isolated Offline PCAP Replay Sandbox with Virtual Clock (pcap_pkthdr.ts).
 * Never pollutes live WARDEN/Behavior/SIPHON/SQLite/AEGIS state! */
#define SIPHON_SANDBOX_MAX_ALERTS  64
#define SIPHON_SANDBOX_MAX_BEACONS 16

typedef struct {
    uint64_t    packets;
    uint64_t    bytes;
    double      first_ts;
    double      last_ts;
    double      span_sec;
    int         datalink;
    int         alert_count;
    IdsGuiAlert alerts[SIPHON_SANDBOX_MAX_ALERTS];
    int         beacon_count;
    char        beacons[SIPHON_SANDBOX_MAX_BEACONS][128];
    char        err[160];
} SiphonSandboxReport;

/* Donus: 0 basarili, -1 hata (st->err dolu).
 * run_ids=0: yalnizca SIPHON paket inceleme (canli WARDEN'i tetiklemez/kirletmez).
 * run_ids=1: offline WARDEN IDS + ATLAS analiziyle tam replay. */
int siphon_replay_file_ex(const char *path, int max_packets, int use_scope_all,
                          int run_ids, SiphonReplayStats *st);
/* Shows only this recording in SIPHON until full_monitor_hold_live(0). */
int siphon_open_recording(const char *path, int run_ids, SiphonReplayStats *st);
/* For the command line: WARDEN lives in the time of the recording, also afterwards, so that the report
 * is made at its end. Not in an engine that watches a network. */
int siphon_replay_recording(const char *path, int max_packets, SiphonReplayStats *st);
int siphon_replay_file(const char *path, int max_packets, int use_scope_all,
                       SiphonReplayStats *st);
int siphon_replay_sandbox(const char *path, int max_packets, SiphonSandboxReport *rep);

#endif /* SIPHON_REPLAY_H */
