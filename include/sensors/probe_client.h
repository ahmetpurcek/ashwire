/*
 * probe_client.h — Multi-Sensor TLS + HMAC-SHA256 Client for 24/7 ashwire-probe Daemons
 *
 * Manages up to PROBE_MAX_SENSORS simultaneous sensors (Unix socket or remote TLS/TCP),
 * authenticates via challenge-response HMAC-SHA256, verifies optional SHA-256 cert pins,
 * auto-reconnects with exponential backoff, and feeds parsed events directly into
 * WARDEN, ATLAS, DOSSIER, and SQLite.
 */
#ifndef ASHWIRE_PROBE_CLIENT_H
#define ASHWIRE_PROBE_CLIENT_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define PROBE_MAX_SENSORS   16
#define PROBE_MAX_LOG_LINES 32

typedef enum {
    PROBE_STATE_IDLE = 0,
    PROBE_STATE_CONNECTING,
    PROBE_STATE_CONNECTED,
    PROBE_STATE_RECONNECTING,
    PROBE_STATE_AUTH_FAILED,
    PROBE_STATE_PIN_MISMATCH,
    PROBE_STATE_ERROR
} ProbeConnState;

typedef struct {
    int            id;
    int            active;
    int            connected;
    int            state;           /* ProbeConnState */
    int            use_tcp;         /* 0=Unix socket, 1=TCP/TLS */
    int            use_tls;         /* 1=TLS 1.2/1.3 over TCP */
    char           name[32];        /* logical sensor label (e.g. "dmz-gw") */
    char           endpoint[192];   /* /run/ashwire-probe.sock or host:port */
    char           cert_fp[96];     /* observed peer cert SHA-256 hex (colonless) */
    char           cert_pin[96];    /* optional expected SHA-256 pin */
    uint64_t       events_rx;
    uint64_t       alerts_ingested;
    uint64_t       remote_packets;
    uint64_t       remote_alerts;
    uint32_t       remote_hosts;
    uint32_t       remote_flows;
    time_t         last_rx_ts;
    int            reconnect_attempts;
    char           status[128];
} ProbeSensorInfo;

typedef struct {
    int      connected;        /* count of connected sensors (or >0) */
    int      sensor_count;     /* total configured sensors */
    int      use_tcp;
    char     endpoint[192];
    uint64_t events_rx;
    uint64_t alerts_ingested;
    time_t   last_rx_ts;
    char     status[128];
    char     lines[PROBE_MAX_LOG_LINES][192];
    int      line_count;
} ProbeClientState;

void probe_client_init(void);
void probe_client_cleanup(void);

/* Multi-sensor API */
int  probe_client_add_sensor(const char *name, int use_tcp, const char *endpoint,
                             int use_tls, const char *token, const char *cert_pin);
int  probe_client_remove_sensor(int sensor_id);
int  probe_client_disconnect_sensor(int sensor_id);
int  probe_client_get_sensors(ProbeSensorInfo *out, int max);

/* Faz 3: On-demand remote Flight Recorder PCAP pull from a connected ashwire-probe.
 * Saves decoded PCAP into <ASHWIRE_DATA_DIR>/evidence/probe_<id>_<ts>.pcap and returns 0 on success. */
int  probe_client_request_pcap(int sensor_id, const char *target_ip, int window_sec,
                               char *out_path, size_t out_sz,
                               uint32_t *pkts_out, uint64_t *bytes_out);

/* Legacy / single-sensor convenience wrappers (slot 0) */
int  probe_client_connect(int use_tcp, const char *endpoint);
int  probe_client_connect_ex(const char *name, int use_tcp, const char *endpoint,
                             int use_tls, const char *token, const char *cert_pin);
void probe_client_disconnect(void);
void probe_client_get_state(ProbeClientState *out);

#endif /* ASHWIRE_PROBE_CLIENT_H */
