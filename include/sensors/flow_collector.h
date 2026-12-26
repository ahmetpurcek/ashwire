/*
 * flow_collector.h — Built-in NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) & sFlow v5 Collector
 *
 * Receives router/switch flow telemetry over UDP (default 2055 for NetFlow/IPFIX,
 * 6343 for sFlow) with zero ARP spoofing and zero endpoint agents needed, giving
 * full network visibility (including phones, IoT, cameras, printers, guests).
 */
#ifndef ASHWIRE_FLOW_COLLECTOR_H
#define ASHWIRE_FLOW_COLLECTOR_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    int      running;
    int      netflow_port;
    int      sflow_port;
    uint64_t datagrams_rx;
    uint64_t dropped_unauthorized;
    uint64_t flows_v5;
    uint64_t flows_v9;
    uint64_t flows_ipfix;
    uint64_t flows_sflow;
    uint64_t flows_ipv6;
    uint64_t alerts_raised;
    int      template_count;
    int      observed_hosts;
    int      allowlist_count;
    time_t   last_rx_ts;
    char     last_exporter[46];
    char     status[128];
} FlowCollectorStats;

void flow_collector_init(void);
void flow_collector_cleanup(void);

/* Start/stop dual-stack IPv4+IPv6 UDP listeners (pass 0 to disable either port; default 2055 / 6343) */
int  flow_collector_start(int netflow_port, int sflow_port);
void flow_collector_stop(void);

/* Faz 3: Authorized exporter IP / CIDR allowlist (IPv4 & IPv6). Empty = accept all. */
int  flow_collector_allowlist_add(const char *ip_or_cidr);
int  flow_collector_allowlist_remove(const char *ip_or_cidr);
int  flow_collector_allowlist_list(char out[][64], int max);
void flow_collector_allowlist_clear(void);
int  flow_collector_exporter_allowed(const char *exporter_ip);

/* Direct datagram ingestion (used by UDP loop and unit tests). Returns flows parsed. */
int  flow_collector_ingest_datagram(int is_sflow, const char *exporter_ip,
                                    const uint8_t *buf, size_t len);

/* Returns 1 if ip was observed via NetFlow/IPFIX/sFlow recently (zero-spoof badge) */
int  flow_collector_has_host(const char *ip);

void flow_collector_get_stats(FlowCollectorStats *out);

/* Copy-paste NetFlow/IPFIX/sFlow router configuration snippets */
typedef enum {
    FC_ROUTER_OPNSENSE = 0,
    FC_ROUTER_PFSENSE  = 1,
    FC_ROUTER_MIKROTIK = 2,
    FC_ROUTER_UNIFI    = 3,
    FC_ROUTER_OPENWRT  = 4,
    FC_ROUTER_CISCO    = 5,
    FC_ROUTER_COUNT
} FlowRouterKind;

const char *flow_collector_router_name(FlowRouterKind kind);
int         flow_collector_router_snippet(FlowRouterKind kind, const char *collector_ip,
                                          int netflow_port, char *out, size_t out_sz);

#endif /* ASHWIRE_FLOW_COLLECTOR_H */
