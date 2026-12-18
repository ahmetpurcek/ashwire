/*
 * siphon_replay.c — Offline PCAP/PCAPNG Replay (Sprint 3)
 */
#include "siphon_replay.h"
#include "siphon.h"
#include "warden.h"
#include "atlas.h"
#include <pcap.h>
#include <stdio.h>
#include <string.h>

int siphon_replay_file(const char *path, int max_packets, int use_scope_all,
                       SiphonReplayStats *st) {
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
    if (dlt != DLT_EN10MB && dlt != DLT_LINUX_SLL) {
        snprintf(st->err, sizeof(st->err),
                 "Desteklenmeyen datalink tipi: %d (Ethernet/SLL bekleniyor)", dlt);
        pcap_close(h);
        return -1;
    }
    st->datalink = dlt;

    if (use_scope_all) ids_scope_set_allow_all(1);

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

        /* WARDEN: tam kare (VLAN dahil, caplen). SLL kareleri Ethernet
         * bekleyen ids_parse_pkt tarafindan cozulemez; atlanir. */
        if (dlt == DLT_EN10MB)
            ids_process_packet_raw(&pkt, data, (int)hdr->caplen);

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

    if (use_scope_all) ids_scope_set_allow_all(0);

    st->alerts = g_ids.total_alerts;
    st->alert_seq = ids_alert_seq();
    st->hosts = (int)g_ids.host_count;
    st->active_flows = (int)g_ids.active_flows;
    return rc;
}
