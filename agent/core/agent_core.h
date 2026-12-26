/*
 * agent_core.h — Shared Background Telemetry Engine & Persistent Config
 *
 * Used identically by Windows Win32 Tray, macOS Cocoa Menu Bar, Linux D-Bus/X11 Tray,
 * and headless CLI mode. No user accounts or login flow — authenticates exclusively
 * with the Ashwire Server address + shared Secret Token and reports Hostname + IP + MAC.
 */
#ifndef ASHWIRE_AGENT_CORE_H
#define ASHWIRE_AGENT_CORE_H

#include "agent_common.h"
#include <stdint.h>
#include <time.h>

typedef enum {
    AGENT_STATE_DISCONNECTED = 0,
    AGENT_STATE_CONNECTING   = 1,
    AGENT_STATE_CONNECTED    = 2,
    AGENT_STATE_AUTH_ERROR   = 3,
    AGENT_STATE_CONN_ERROR   = 4
} AgentConnState;

typedef struct {
    char server[192];       /* "192.168.1.10:9444" */
    char token[128];        /* HMAC-SHA256 shared secret (optional when using mTLS cert) */
    char pin[96];           /* Optional TLS cert SHA-256 pin */
    char client_cert[256];  /* Optional mTLS client cert PEM path */
    char client_key[256];   /* Optional mTLS client private key PEM path */
    char ca_cert[256];      /* Optional Local CA cert PEM path */
    char hostname[64];      /* Auto-detected OS hostname (or CLI override) */
    char ip[46];            /* Auto-detected LAN IP (or CLI override) */
    char mac[18];           /* Auto-detected NIC MAC (or CLI override) */
    int  host_override;     /* 1 if user passed --name */
    int  ip_override;       /* 1 if user passed --ip */
    int  mac_override;      /* 1 if user passed --mac */
    int  interval_ms;       /* Poll interval (default 1000ms) */
    int  auto_connect;      /* Auto-connect on startup */
    int  quiet;             /* Suppress stderr logging */
} AgentConfig;

typedef struct {
    AgentConnState state;
    char           message[160];
    char           server[192];
    char           hostname[64];
    char           ip[46];
    char           mac[18];
    int            live_conns;
    int            listen_ports;
    uint64_t       events_sent;
    time_t         connected_since;
} AgentStatus;

/* Config & local device identity */
void agent_config_defaults(AgentConfig *cfg);
void agent_config_refresh_identity(AgentConfig *cfg);
int  agent_config_load(AgentConfig *cfg);
int  agent_config_save(const AgentConfig *cfg);

/* Async worker lifecycle (for Tray / Menu Bar UIs) */
void agent_core_init(void);
void agent_core_cleanup(void);
int  agent_core_start(const AgentConfig *cfg);
void agent_core_stop(void);
int  agent_core_is_running(void);
void agent_core_get_status(AgentStatus *out);

/* Blocking CLI lifecycle (returns 0 on clean stop, 3 on invalid token, 1 on error) */
int  agent_core_run_blocking(const AgentConfig *cfg, int duration_sec);

#endif /* ASHWIRE_AGENT_CORE_H */
