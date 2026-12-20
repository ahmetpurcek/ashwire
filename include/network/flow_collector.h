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
    uint64_t flows_v5;
    uint64_t flows_v9;
    uint64_t flows_ipfix;
    uint64_t flows_sflow;
    uint64_t alerts_raised;
    int      template_count;
    int      observed_hosts;
    time_t   last_rx_ts;
    char     last_exporter[46];
    char     status[128];
} FlowCollectorStats;

void flow_collector_init(void);
void flow_collector_cleanup(void);

/* Start/stop UDP listeners (pass 0 for either port to disable it; default 2055 / 6343) */
int  flow_collector_start(int netflow_port, int sflow_port);
void flow_collector_stop(void);

/* Direct datagram ingestion (used by UDP loop and unit tests). Returns flows parsed. */
int  flow_collector_ingest_datagram(int is_sflow, const char *exporter_ip,
                                    const uint8_t *buf, size_t len);

/* Returns 1 if ip was observed via NetFlow/IPFIX/sFlow recently (zero-spoof badge) */
int  flow_collector_has_host(const char *ip);

void flow_collector_get_stats(FlowCollectorStats *out);

#endif /* ASHWIRE_FLOW_COLLECTOR_H */
