/*
 * siphon_replay.c — Offline PCAP/PCAPNG Replay (Sprint 3)
 */
#include "siphon_replay.h"
#include "siphon.h"
#include "flight_rec.h"
#include "warden.h"
#include "atlas.h"
#include <pcap.h>
#include <stdio.h>
#include <string.h>

#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

int siphon_replay_file_ex(const char *path, int max_packets, int use_scope_all,
                          int run_ids, SiphonReplayStats *st) {
    if (!st) return -1;
    memset(st, 0, sizeof(*st));
    if (!path || !path[0]) {
        snprintf(st->err, sizeof(st->err), "PCAP file path is empty");
        return -1;
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *h = pcap_open_offline(path, errbuf);
    if (!h) {
        snprintf(st->err, sizeof(st->err), "%s",
                 errbuf[0] ? errbuf : "failed to open pcap file");
        return -1;
    }

    int dlt = pcap_datalink(h);
    if (dlt != DLT_EN10MB && dlt != DLT_LINUX_SLL && dlt != DLT_LINUX_SLL2) {
        snprintf(st->err, sizeof(st->err),
                 "Desteklenmeyen datalink tipi: %d (Ethernet/SLL/SLL2 bekleniyor)", dlt);
        pcap_close(h);
        return -1;
    }
    st->datalink = dlt;

    if (run_ids && use_scope_all) ids_scope_set_allow_all(1);

    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    int r;
    int rc = 0;
    while ((r = pcap_next_ex(h, &hdr, &data)) == 1) {
        if (max_packets > 0 && (int)st->packets >= max_packets) break;
        if (!hdr || !data || hdr->caplen == 0) continue;

        double ts = (double)hdr->ts.tv_sec + (double)hdr->ts.tv_usec / 1000000.0;
        PacketRecord pkt;
        if (!full_monitor_feed_frame(dlt, data, (int)hdr->caplen,
                                     (int)hdr->len, ts, &pkt))
            continue;

        if (flight_rec_active())
            flight_rec_push(data, (int)hdr->caplen, (int)hdr->len, ts, dlt);

        /* WARDEN: yalnizca acikca offline IDS replay istendiginde (run_ids=1) beslenir;
         * Ethernet, Linux SLL ve SLL2 ("any") hepsi desteklenir. */
        if (run_ids && (dlt == DLT_EN10MB || dlt == DLT_LINUX_SLL || dlt == DLT_LINUX_SLL2))
            ids_process_packet_dlt(dlt, &pkt, data, (int)hdr->caplen);

        if (run_ids)
            atlas_ingest_packet(&pkt);

        if (st->packets == 0) st->first_ts = ts;
        st->last_ts = ts;
        st->packets++;
        st->bytes += (uint64_t)(hdr->len > 0 ? hdr->len : hdr->caplen);
    }
    if (r == -1) {
        snprintf(st->err, sizeof(st->err), "PCAP read error: %s", pcap_geterr(h));
        rc = -1;
    }
    pcap_close(h);

    if (run_ids && use_scope_all) ids_scope_set_allow_all(0);

    st->alerts = run_ids ? g_ids.total_alerts : 0;
    st->alert_seq = ids_alert_seq();
    st->hosts = run_ids ? (int)g_ids.host_count : 0;
    st->active_flows = run_ids ? (int)g_ids.active_flows : 0;
    return rc;
}

int siphon_replay_file(const char *path, int max_packets, int use_scope_all,
                       SiphonReplayStats *st) {
    return siphon_replay_file_ex(path, max_packets, use_scope_all, 1, st);
}
