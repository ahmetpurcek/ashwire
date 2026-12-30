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

#define SCOPE_LIST_MAX 8192   /* every device can be watched, and agents in other networks too */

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
/* Adds many at once and tells the engines once; `keep` = remembered over a restart. Returns how many are on the list. */
int           scope_add_many(const char ips[][MAX_IP_LEN], int n, int keep);
int           scope_remove(const char *ip);  /* 1=removed, 0=not found */
int           scope_toggle(const char *ip);  /* 1=added, 0=removed, -1=full */
void          scope_clear(void);
int           scope_count(void);
int           scope_active(void);
int           scope_list(char out[][MAX_IP_LEN], int max_items);

/* Setting capture_mode: whose traffic may be redirected through this machine (ARP).
 *   passive   only devices the administrator chose one by one
 *   mirror    none, the switch sends us a copy
 *   redirect  every watched device without an agent or flow data */
typedef enum { CAPTURE_PASSIVE = 0, CAPTURE_MIRROR, CAPTURE_REDIRECT } CapturePolicy;
CapturePolicy scope_capture_policy(void);
int           scope_capture_policy_valid(const char *name);

#define SCOPE_WATCH_REDIRECT "redirect"          /* stored with a chosen device */
int           scope_set_redirect(const char *ip, int on);   /* choose one device (adds it to the watchlist) */
void          scope_clear_redirects(void);
int           scope_redirect_wanted(void);
/* Devices to redirect, those with a rule, a limit or the administrator's own choice
 * first: only the first ARP_SPOOF_MAX_TARGETS are. */
int           scope_redirect_targets(const ScanResults *scan, CapturePolicy pol, Device *out /* MAX_DEVICES or NULL */);
int           scope_redirect_skipped(const ScanResults *scan);   /* wanted, but over that number */
int           scope_redirect_active(const char *ip);

/* Zero-Spoof classification */
int           scope_host_needs_arp_spoof(const char *ip);
ScopeHostMode scope_host_mode(const char *ip);
const char   *scope_host_mode_label(ScopeHostMode mode);

/* Push current watchlist into WARDEN IDS and ARBITER scopes */
void          scope_sync_engines(void);

/* Capture & selective ARP-MITM orchestration */
int           scope_capture_start(const ScanResults *scan, int listen_only);
/* Adapts redirection to the setting, the watchlist and the scan. begin=0 (engine
 * loop) only changes redirection that is already on. */
void          scope_capture_refresh(const ScanResults *scan, int begin);
void          scope_capture_stop_all(void);
void          scope_capture_set_demo_state(const char *iface);
void          scope_capture_get_state(ScopeCaptureState *out);

#endif /* ASHWIRE_SCOPE_MANAGER_H */
