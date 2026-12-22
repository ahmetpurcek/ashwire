/*
 * agent_server.h — Multi-Endpoint TLS 1.3 + HMAC-SHA256 Server for ashwire-agent
 *
 * Accepts lightweight zero-driver endpoint agents (Linux, Windows, macOS),
 * authenticates via HMAC-SHA256 challenge-response, streams process-attributed
 * connections/listeners/DNS directly into WARDEN + Live Telemetry X-Ray, and
 * auto-registers connected agent IPs as ZERO-SPOOF watched hosts.
 */
#ifndef ASHWIRE_AGENT_SERVER_H
#define ASHWIRE_AGENT_SERVER_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define AGENT_MAX_HOSTS 64

typedef struct {
    int      active;
    int      connected;
    char     hostname[48];
    char     os[16];          /* "linux", "windows", "macos" */
    char     ip[46];          /* agent's primary LAN IP */
    char     mac[18];         /* agent's primary NIC MAC (AA:BB:CC:DD:EE:FF) */
    char     peer_ip[46];     /* TCP remote peer IP */
    time_t   first_seen;
    time_t   last_seen;
    uint32_t active_conns;
    uint32_t listen_ports;
    uint64_t events_rx;
    uint64_t alerts_raised;
} AgentHostInfo;

typedef struct {
    int      running;
    int      port;
    int      connected_agents;
    int      total_agents;
    uint64_t events_rx;
    uint64_t alerts_raised;
    char     token[128];
    char     cert_fp[65];     /* SHA-256 fingerprint of server TLS cert */
    char     status[160];
} AgentServerStats;

void agent_server_init(void);
void agent_server_cleanup(void);

/* Start/stop TLS+HMAC listener (pass port<=0 for default 9444; token NULL/"" = auto-generate) */
int  agent_server_start(const char *bind_ip, int port, const char *token);
void agent_server_stop(void);

/* Hybrid Watchlist / Zero-Spoof integration */
int  agent_server_has_host(const char *ip);
int  agent_server_get_host_ips(char out[][46], int max);

/* Snapshots for GUI & tests */
int  agent_server_get_agents(AgentHostInfo *out, int max);
void agent_server_get_stats(AgentServerStats *out);

#endif /* ASHWIRE_AGENT_SERVER_H */
