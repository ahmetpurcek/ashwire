/*
 * siphon_replay.c — Offline PCAP/PCAPNG Replay (Sprint 3)
 */
#include "siphon_replay.h"
#include "siphon.h"
#include "flight_rec.h"
#include "warden.h"
#include "behavior.h"
#include "atlas.h"
#include <pcap.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static pthread_mutex_t g_sandbox_mu = PTHREAD_MUTEX_INITIALIZER;

/* Live detection waits this long at most; far below a capture buffer. */
#define SANDBOX_SLICE_SEC 0.010

static double replay_mono_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int siphon_replay_sandbox(const char *path, int max_packets, SiphonSandboxReport *rep) {
    if (!rep) return -1;
    memset(rep, 0, sizeof(*rep));
    if (!path || !path[0]) {
        snprintf(rep->err, sizeof(rep->err), "PCAP file path is empty");
        return -1;
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *h = pcap_open_offline(path, errbuf);
    if (!h) {
        snprintf(rep->err, sizeof(rep->err), "%s",
                 errbuf[0] ? errbuf : "failed to open pcap file");
        return -1;
    }

    int dlt = pcap_datalink(h);
    if (dlt != DLT_EN10MB && dlt != DLT_LINUX_SLL && dlt != DLT_LINUX_SLL2) {
        snprintf(rep->err, sizeof(rep->err), "Unsupported datalink type: %d", dlt);
        pcap_close(h);
        return -1;
    }
    rep->datalink = dlt;

    pthread_mutex_lock(&g_sandbox_mu);
    if (ids_sandbox_begin(rep->alerts, SIPHON_SANDBOX_MAX_ALERTS, &rep->alert_count) != 0) {
        pthread_mutex_unlock(&g_sandbox_mu);
        pcap_close(h);
        snprintf(rep->err, sizeof(rep->err), "Not enough memory for an isolated analysis");
        return -1;
    }
    ids_scope_set_allow_all(1);

    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    int r;
    int rc = 0;
    double slice = replay_mono_sec();
    while ((r = pcap_next_ex(h, &hdr, &data)) == 1) {
        if (max_packets > 0 && (int)rep->packets >= max_packets) break;
        if (replay_mono_sec() - slice > SANDBOX_SLICE_SEC) {
            ids_sandbox_yield();
            slice = replay_mono_sec();
        }
        if (!hdr || !data || hdr->caplen == 0) continue;

        double ts = (double)hdr->ts.tv_sec + (double)hdr->ts.tv_usec / 1000000.0;
        ids_set_virtual_clock(ts);
        behavior_set_virtual_clock(ts);

        PacketRecord pkt;
        memset(&pkt, 0, sizeof(pkt));
        if (!full_monitor_dissect_frame(dlt, data, (int)hdr->caplen, &pkt))
            continue;
        pkt.timestamp = ts;
        pkt.length = hdr->len > 0 ? (int)hdr->len : (int)hdr->caplen;

        /* Feed WARDEN (virtual clock active, isolated sink, zero live pollution) */
        ids_process_packet_dlt(dlt, &pkt, data, (int)hdr->caplen);

        /* Also feed multi-signal C2 beacon detector with exact PCAP timestamp */
        int dport_i = atoi(pkt.dst_port);
        if (pkt.src_ip[0] && pkt.dst_ip[0] && dport_i > 0 &&
            (strcmp(pkt.protocol, "TCP") == 0 || strcmp(pkt.protocol, "UDP") == 0 ||
             strcmp(pkt.protocol, "TLS") == 0 || strcmp(pkt.protocol, "HTTP") == 0)) {
            ids_observe_beacon(pkt.src_ip, pkt.dst_ip, (uint16_t)atoi(pkt.src_port),
                               (uint16_t)dport_i, ts, (uint32_t)pkt.length,
                               pkt.app_domain[0] ? pkt.app_domain : NULL);
        }

        if (rep->packets == 0) rep->first_ts = ts;
        rep->last_ts = ts;
        rep->packets++;
        rep->bytes += (uint64_t)(hdr->len > 0 ? hdr->len : hdr->caplen);
    }
    if (r == -1) {
        snprintf(rep->err, sizeof(rep->err), "PCAP read error: %s", pcap_geterr(h));
        rc = -1;
    }
    rep->span_sec = (rep->last_ts >= rep->first_ts) ? (rep->last_ts - rep->first_ts) : 0.0;

    /* Extract sandbox-detected confirmed C2 beacons before restoring live Behavior state */
    BehBeaconSummary bsum[SIPHON_SANDBOX_MAX_BEACONS];
    int bn = behavior_get_beacons(bsum, SIPHON_SANDBOX_MAX_BEACONS);
    rep->beacon_count = 0;
    for (int i = 0; i < bn && rep->beacon_count < SIPHON_SANDBOX_MAX_BEACONS; i++) {
        if (!bsum[i].alerted) continue;
        snprintf(rep->beacons[rep->beacon_count++], 128,
                 "[%s] %s -> %s:%u (interval %.1fs · jitter %.1f%% · score %d · %d hits)",
                 bsum[i].level == IDS_BEACON_C2 ? "HIGH" :
                 bsum[i].level == IDS_BEACON_SUSPICIOUS ? "MEDIUM" : "LOW",
                 bsum[i].src_ip, bsum[i].dst_ip, (unsigned)bsum[i].dst_port,
                 bsum[i].median_sec, bsum[i].jitter_pct, bsum[i].score, bsum[i].samples);
    }

    ids_sandbox_end();
    pthread_mutex_unlock(&g_sandbox_mu);

    pcap_close(h);
    return rc;
}
