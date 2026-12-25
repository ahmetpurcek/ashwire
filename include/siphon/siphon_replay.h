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

/* Donus: 0 basarili, -1 hata (st->err dolu).
 * run_ids=0: yalnizca SIPHON paket inceleme (canli WARDEN'i tetiklemez/kirletmez).
 * run_ids=1: offline WARDEN IDS + ATLAS analiziyle tam replay. */
int siphon_replay_file_ex(const char *path, int max_packets, int use_scope_all,
                          int run_ids, SiphonReplayStats *st);
int siphon_replay_file(const char *path, int max_packets, int use_scope_all,
                       SiphonReplayStats *st);

#endif /* SIPHON_REPLAY_H */
