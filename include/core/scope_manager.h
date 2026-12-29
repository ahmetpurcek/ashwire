/*
 * scope_manager.h — Thread-Safe Watchlist Scope & Capture Orchestrator
 *
 * Pure C11 core engine watchlist and capture controller shared by
 * terminal/daemon mode, AEGIS SOAR, CLI, and the embedded Web API.
 *
 * Zero-Spoof rule:
 *   Hosts monitored via ashwire-agent or Router NetFlow/IPFIX/sFlow are
 *   automatically excluded from ARP spoofing.
 */
#ifndef ASHWIRE_SCOPE_MANAGER_H
#define ASHWIRE_SCOPE_MANAGER_H

#include "platform.h"
#include "arp_scanner.h"

#define SCOPE_LIST_MAX 1024   /* every agent is watched: at least AGENT_MAX_HOSTS */

typedef enum {
    SCOPE_MODE_NONE        = 0,
    SCOPE_MODE_AGENT       = 1,
    SCOPE_MODE_ROUTER_FLOW = 2,
    SCOPE_MODE_WATCHED     = 3
} ScopeHostMode;

typedef struct {
    int  capture_all;
    char active_ip[MAX_IP_LEN];
    char iface[MAX_IFACE_LEN];
    int  watchlist_count;
} ScopeCaptureState;

void          scope_init(void);
void          scope_cleanup(void);

/* Watchlist membership (thread-safe) */
int           scope_has(const char *ip);
int           scope_add(const char *ip);     /* 1=added, 0=already present, -1=full/invalid */
int           scope_add_auto(const char *ip);   /* same, but not remembered over a restart */
int           scope_remove(const char *ip);  /* 1=removed, 0=not found */
int           scope_toggle(const char *ip);  /* 1=added, 0=removed, -1=full */
void          scope_clear(void);
int           scope_count(void);
int           scope_active(void);
int           scope_list(char out[][MAX_IP_LEN], int max_items);

/* Zero-Spoof classification */
int           scope_host_needs_arp_spoof(const char *ip);
ScopeHostMode scope_host_mode(const char *ip);
const char   *scope_host_mode_label(ScopeHostMode mode);

/* Push current watchlist into WARDEN IDS and ARBITER scopes */
void          scope_sync_engines(void);

/* Capture & selective ARP-MITM orchestration */
int           scope_capture_start_all(const ScanResults *scan);
int           scope_capture_start_for(const char *ip, const ScanResults *scan);
int           scope_capture_start_mitm_for(const char *ip, const ScanResults *scan);
void          scope_capture_stop_all(void);
void          scope_capture_set_demo_state(const char *iface);
void          scope_capture_get_state(ScopeCaptureState *out);

#endif /* ASHWIRE_SCOPE_MANAGER_H */
