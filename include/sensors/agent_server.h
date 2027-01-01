/*
 * agent_server.h — Multi-Endpoint TLS 1.3 + Persistent Local CA mTLS + HMAC-SHA256 Server
 *
 * Accepts endpoint agents (Linux, Windows, macOS), authenticates via Persistent Local CA
 * mTLS client certificates (with per-device revocation) and/or HMAC-SHA256 challenge-response,
 * tells them apart by a per-agent key (never by hostname, MAC or address, which clones share
 * and DHCP moves around),
 * streams kernel/process execve + connection + listener + DNS telemetry (with cmdline, PPID/parent
 * tree, binary SHA-256, TX/RX counters) directly into WARDEN + Live Telemetry X-Ray.
 */
#ifndef ASHWIRE_AGENT_SERVER_H
#define ASHWIRE_AGENT_SERVER_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "arp_scanner.h"

#define AGENT_MAX_HOSTS       4096
#define AGENT_MAX_EXEC_EVENTS 128

typedef struct {
    int      active;
    int      connected;
    char     agent_id[48];    /* key-proven identity; hostname, MAC and ip are only labels */
    char     hostname[48];
    char     os[16];          /* "linux", "windows", "macos" */
    char     ip[46];          /* address the agent connects from; alerts are filed against it */
    char     reported_ip[46]; /* address the agent claims to have */
    char     mac[18];         /* agent's primary NIC MAC (AA:BB:CC:DD:EE:FF) */
    char     peer_ip[46];     /* TCP remote peer IP */
    int      mtls_verified;   /* 1 = valid CA-signed client cert presented */
    char     cert_serial[40]; /* client cert serial hex */
    char     cert_cn[64];     /* client cert CN */
    char     telemetry_mode[32]; /* e.g. "kernel+sock_diag", "proc" */
    time_t   first_seen;
    time_t   last_seen;
    uint32_t active_conns;
    uint32_t listen_ports;
    uint64_t events_rx;
    uint64_t alerts_raised;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
} AgentHostInfo;

typedef struct {
    time_t   ts;
    char     hostname[48];
    char     agent_ip[46];
    uint32_t pid;
    uint32_t ppid;
    char     proc[64];
    char     pproc[64];
    char     user[32];
    char     exe[192];
    char     cmdline[256];
    char     sha256[65];
    int      suspicious;
} AgentExecEvent;

typedef struct {
    int      running;
    int      port;
    int      mtls_required;
    int      connected_agents;
    int      mtls_agents;
    int      total_agents;
    uint64_t events_rx;
    uint64_t alerts_raised;
    uint64_t refused;         /* connections turned away: every place was taken */
    char     token[128];
    char     cert_fp[65];     /* SHA-256 fingerprint of persistent CA-signed server cert */
    char     ca_fp[65];       /* SHA-256 fingerprint of persistent Local CA */
    char     status[160];
} AgentServerStats;

void agent_server_init(void);
void agent_server_cleanup(void);

/* Start/stop TLS+mTLS+HMAC listener (port<=0 -> 9444; token NULL/"" -> auto-generate) */
int  agent_server_save_token(void);   /* the token in use survives a restart */
int  agent_server_start(const char *bind_ip, int port, const char *token);
void agent_server_stop(void);

/* Immediately disconnect any live mTLS agent whose certificate was revoked */
int  agent_server_disconnect_revoked(void);

/* Engine tick: report agents that went quiet although their machine is up. */
void agent_server_check_silent(const ScanResults *scan, double now_mono);

/* Drop the record of an agent that is gone. 0 done, -1 unknown, -2 still connected. */
int  agent_server_forget(const char *agent_id);

/* Hybrid Watchlist / Zero-Spoof integration */
int  agent_server_has_host(const char *ip);
int  agent_server_get_host_ips(char out[][46], int max);

/* Snapshots for GUI & tests */
int  agent_server_get_agents(AgentHostInfo *out, int max);
int  agent_server_get_exec_events(AgentExecEvent *out, int max);
void agent_server_get_stats(AgentServerStats *out);

#endif /* ASHWIRE_AGENT_SERVER_H */
