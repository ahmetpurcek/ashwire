/*
 * web_ws.h — Real-Time WebSocket Event Bus (WSS /ws/live) with Non-Blocking Ring Buffer
 */
#ifndef ASHWIRE_WEB_WS_H
#define ASHWIRE_WEB_WS_H

#include "civetweb.h"
#include <stdint.h>

enum {
    WS_CH_ALERTS         = 1u << 0,
    WS_CH_DEVICES        = 1u << 1,
    WS_CH_ATLAS_PULSES   = 1u << 2,
    WS_CH_SIPHON_LIVE    = 1u << 3,
    WS_CH_AEGIS_EVENTS   = 1u << 4,
    WS_CH_SONAR_PROGRESS = 1u << 5,
    WS_CH_SYSTEM_METRICS = 1u << 6
};

void web_ws_init(void);
void web_ws_cleanup(void);

/* Non-blocking event producer (safe to call from capture/engine threads).
 * Drops oldest event if ring buffer is full — never blocks packet capture. */
void web_ws_publish(unsigned channel_bit, const char *event_type, const char *payload_json);

/* CivetWeb WebSocket handler callbacks */
int  web_ws_connect_cb(const struct mg_connection *conn, void *cbdata);
void web_ws_ready_cb(struct mg_connection *conn, void *cbdata);
int  web_ws_data_cb(struct mg_connection *conn, int bits, char *data, size_t len, void *cbdata);
void web_ws_close_cb(const struct mg_connection *conn, void *cbdata);

/* Stats for telemetry/tests */
int      web_ws_client_count(void);
uint64_t web_ws_dropped_count(void);

#endif /* ASHWIRE_WEB_WS_H */
