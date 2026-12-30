/*
 * siphon_stats.h — SIPHON Conversations & I/O Traffic Graph Analytics
 *
 * Computes Wireshark-style endpoint Conversations (A <-> B) and time-bucketed
 * I/O Traffic Graphs directly from any live or PCAP-loaded PacketRecord slice.
 */
#ifndef ASHWIRE_SIPHON_STATS_H
#define ASHWIRE_SIPHON_STATS_H

#include "siphon.h"
#include <stdint.h>

#define SIPHON_CONV_MAX     1024
#define SIPHON_IO_BUCKETS    60

typedef struct {
    char     ip_a[MAX_IP_LEN];
    char     ip_b[MAX_IP_LEN];
    char     proto[16];      /* TCP / UDP / ICMP / ARP / OTHER */
    char     top_app[20];    /* TLS / HTTP / DNS / SSH / SMB / ... */
    uint16_t top_port;
    uint32_t pkts_ab;
    uint32_t pkts_ba;
    uint64_t bytes_ab;
    uint64_t bytes_ba;
    uint32_t total_pkts;
    uint64_t total_bytes;
    double   first_ts;
    double   last_ts;
} SiphonConversation;

typedef struct {
    double   t_start;
    uint32_t pkts_all;
    uint64_t bytes_all;
    uint32_t pkts_tcp;
    uint64_t bytes_tcp;
    uint32_t pkts_udp;
    uint64_t bytes_udp;
    uint32_t pkts_web;    /* HTTP / TLS / QUIC */
    uint64_t bytes_web;
    uint32_t pkts_dns;
    uint64_t bytes_dns;
} SiphonIoBucket;

typedef struct {
    SiphonIoBucket buckets[SIPHON_IO_BUCKETS];
    int            bucket_count;
    double         bucket_sec;
    double         t_min;
    double         t_max;
    uint32_t       max_pkts;
    uint64_t       max_bytes;
    uint32_t       total_pkts;
    uint64_t       total_bytes;
} SiphonIoGraph;

/* sort_mode: 0 = Total Bytes desc, 1 = Total Packets desc, 2 = Duration desc */
int  siphon_build_conversations(const PacketRecord *pkts, int count,
                                SiphonConversation *out, int max_out, int sort_mode);

void siphon_build_io_graph(const PacketRecord *pkts, int count, SiphonIoGraph *out);

#endif /* ASHWIRE_SIPHON_STATS_H */
