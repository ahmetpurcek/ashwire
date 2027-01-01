/*
 * scope_manager.c — Thread-Safe Watchlist Scope & Capture Orchestrator
 */
#include "arp_block.h"
#include "scope_manager.h"
#include "networks.h"
#include "hands_off.h"
#include "agent_server.h"
#include "app_config.h"
#include "arbiter.h"
#include "arp_scanner.h"
#include "demo.h"
#include "flow_collector.h"
#include "siphon.h"
#include "slot_index.h"
#include "storage.h"
#include "warden.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static platform_mutex_t g_scope_lock, g_op_lock;
static int              g_scope_lock_init = 0;

static char g_scope_ips[SCOPE_LIST_MAX][MAX_IP_LEN];
static char g_scope_redirect[SCOPE_LIST_MAX];   /* chosen for ARP redirection one by one */
static int  g_scope_count = 0;
static SlotIndex g_scope_ix;

static int  g_cap_all = 0;
static char g_cap_ip[MAX_IP_LEN] = "";
static char g_cap_iface[MAX_IFACE_LEN] = "";

static void scope_lock_ensure(void) {
    if (!g_scope_lock_init) {
        if (slotidx_init(&g_scope_ix, SCOPE_LIST_MAX) != 0) abort();
        platform_mutex_init(&g_scope_lock);
        platform_mutex_init(&g_op_lock);
        g_scope_lock_init = 1;
    }
}

void scope_init(void) {
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    memset(g_scope_ips, 0, sizeof(g_scope_ips));
    memset(g_scope_redirect, 0, sizeof(g_scope_redirect));
    g_scope_count = 0;
    slotidx_clear(&g_scope_ix);
    g_cap_all = 0;
    g_cap_ip[0] = '\0';
    g_cap_iface[0] = '\0';
    platform_mutex_unlock(&g_scope_lock);
}

static void scope_empty(void);
static int  redirect_count(char *first);

void scope_cleanup(void) {
    scope_capture_stop_all();
    scope_empty();   /* the stored list stays */
}

static int scope_find_locked(const char *ip) {
    if (!ip || !ip[0]) return -1;
    int i = slotidx_first(&g_scope_ix, slotidx_hash_str(ip));
    while (i >= 0 && strcmp(g_scope_ips[i], ip) != 0) i = slotidx_next(&g_scope_ix, i);
    return i;
}

/* 1 = added, 0 = was there, -1 = full */
static int scope_insert_locked(const char *ip) {
    if (scope_find_locked(ip) >= 0) return 0;
    if (g_scope_count >= SCOPE_LIST_MAX) return -1;
    int i = g_scope_count++;
    snprintf(g_scope_ips[i], MAX_IP_LEN, "%s", ip);
    g_scope_redirect[i] = 0;
    slotidx_take(&g_scope_ix, slotidx_hash_str(g_scope_ips[i]));
    return 1;
}

int scope_has(const char *ip) {
    if (!ip || !ip[0]) return 0;
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int found = (scope_find_locked(ip) >= 0) ? 1 : 0;
    platform_mutex_unlock(&g_scope_lock);
    return found;
}

void scope_sync_engines(void) {
    scope_lock_ensure();
    char (*copy)[MAX_IP_LEN] = calloc(SCOPE_LIST_MAX, sizeof(*copy));
    if (!copy) return;
    int n = 0;
    platform_mutex_lock(&g_scope_lock);
    n = g_scope_count;
    if (n > IDS_SCOPE_MAX) n = IDS_SCOPE_MAX;
    if (n > SCOPE_LIST_MAX) n = SCOPE_LIST_MAX;
    for (int i = 0; i < n; i++) {
        memcpy(copy[i], g_scope_ips[i], MAX_IP_LEN);
        copy[i][MAX_IP_LEN - 1] = '\0';
    }
    platform_mutex_unlock(&g_scope_lock);

    if (n <= 0) {
        ids_scope_clear();
        arbiter_clear_scope();
    } else {
        const char **ptrs = malloc((size_t)n * sizeof(*ptrs));
        if (ptrs) {
            for (int i = 0; i < n; i++) ptrs[i] = copy[i];
            ids_scope_set(ptrs, n);
            arbiter_set_scope(ptrs, n);
            free(ptrs);
        }
    }
    free(copy);
}

int scope_add(const char *ip) {
    int rc = scope_add_auto(ip);
    if (rc >= 0 && !demo_is_active()) {
        platform_mutex_lock(&g_scope_lock);
        int at = scope_find_locked(ip), chosen = at >= 0 && g_scope_redirect[at];
        platform_mutex_unlock(&g_scope_lock);
        storage_state_put("watch", ip, chosen ? SCOPE_WATCH_REDIRECT : "");
    }
    return rc;
}

int scope_add_auto(const char *ip) {
    if (!ip || !ip[0]) return -1;
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int rc = scope_insert_locked(ip);
    platform_mutex_unlock(&g_scope_lock);
    if (rc > 0) scope_sync_engines();
    return rc;
}

int scope_add_many(const char ips[][MAX_IP_LEN], int n, int keep) {
    int added = 0, on = 0;
    keep = keep && !demo_is_active();
    scope_lock_ensure();
    for (int i = 0; ips && i < n; i++) {
        if (!ips[i][0]) continue;
        platform_mutex_lock(&g_scope_lock);
        int rc = scope_insert_locked(ips[i]);
        int chosen = rc == 0 && g_scope_redirect[scope_find_locked(ips[i])];
        platform_mutex_unlock(&g_scope_lock);
        added += rc > 0;
        on += rc >= 0;
        if (rc >= 0 && keep) storage_state_put("watch", ips[i], chosen ? SCOPE_WATCH_REDIRECT : "");
    }
    if (added) scope_sync_engines();
    return on;
}

int scope_remove(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (!demo_is_active()) storage_state_delete("watch", ip);
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int at = scope_find_locked(ip);
    if (at < 0) {
        platform_mutex_unlock(&g_scope_lock);
        return 0;
    }
    for (int i = at; i < g_scope_count - 1; i++) {
        snprintf(g_scope_ips[i], MAX_IP_LEN, "%s", g_scope_ips[i + 1]);
        g_scope_redirect[i] = g_scope_redirect[i + 1];
    }
    g_scope_ips[g_scope_count - 1][0] = '\0';
    g_scope_count--;
    slotidx_clear(&g_scope_ix);
    for (int i = 0; i < g_scope_count; i++) slotidx_take(&g_scope_ix, slotidx_hash_str(g_scope_ips[i]));
    platform_mutex_unlock(&g_scope_lock);

    scope_sync_engines();
    return 1;
}

int scope_toggle(const char *ip) {
    if (!ip || !ip[0]) return -1;
    if (scope_has(ip)) {
        scope_remove(ip);
        return 0;
    }
    return scope_add(ip) > 0 ? 1 : -1;
}

void scope_clear(void) {
    if (!demo_is_active()) storage_state_delete("watch", NULL);
    scope_empty();
}

static void scope_empty(void) {
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    memset(g_scope_ips, 0, sizeof(g_scope_ips));
    memset(g_scope_redirect, 0, sizeof(g_scope_redirect));
    g_scope_count = 0;
    slotidx_clear(&g_scope_ix);
    platform_mutex_unlock(&g_scope_lock);
    scope_sync_engines();
}

int scope_count(void) {
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int n = g_scope_count;
    platform_mutex_unlock(&g_scope_lock);
    return n;
}

int scope_active(void) {
    return scope_count() > 0;
}

int scope_list(char out[][MAX_IP_LEN], int max_items) {
    if (!out || max_items <= 0) return 0;
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int n = g_scope_count < max_items ? g_scope_count : max_items;
    for (int i = 0; i < n; i++) {
        memcpy(out[i], g_scope_ips[i], MAX_IP_LEN);
        out[i][MAX_IP_LEN - 1] = '\0';
    }
    platform_mutex_unlock(&g_scope_lock);
    return n;
}

int scope_host_needs_arp_spoof(const char *ip) {
    if (!ip || !ip[0]) return 0;
    /* Zero-Spoof rule: hosts with an active endpoint agent or router NetFlow/sFlow
     * telemetry are NEVER ARP-spoofed. */
    if (agent_server_has_host(ip)) return 0;
    if (flow_collector_has_host(ip)) return 0;
    return scope_has(ip);
}

ScopeHostMode scope_host_mode(const char *ip) {
    if (!ip || !ip[0]) return SCOPE_MODE_NONE;
    if (agent_server_has_host(ip)) return SCOPE_MODE_AGENT;
    if (flow_collector_has_host(ip)) return SCOPE_MODE_ROUTER_FLOW;
    if (scope_has(ip)) return SCOPE_MODE_WATCHED;
    return SCOPE_MODE_NONE;
}

const char *scope_host_mode_label(ScopeHostMode mode) {
    switch (mode) {
    case SCOPE_MODE_AGENT:       return "Agent";
    case SCOPE_MODE_ROUTER_FLOW: return "Router Flow";
    case SCOPE_MODE_WATCHED:     return "Watched";
    default:                     return "";
    }
}

/* ------------------------------------------------------------ redirection */

CapturePolicy scope_capture_policy(void) {
    char v[32] = "";
    ash_settings_get("capture_mode", v, sizeof(v));
    if (strcmp(v, "redirect") == 0) return CAPTURE_REDIRECT;
    if (strcmp(v, "mirror") == 0) return CAPTURE_MIRROR;
    return CAPTURE_PASSIVE;
}

int scope_capture_policy_valid(const char *name) {
    return name && (!strcmp(name, "passive") || !strcmp(name, "mirror") || !strcmp(name, "redirect"));
}

static void redirect_save(const char *ip, int on) {
    if (!demo_is_active()) storage_state_put("watch", ip, on ? SCOPE_WATCH_REDIRECT : "");
}

int scope_set_redirect(const char *ip, int on) {
    if (!ip || !ip[0] || (on && hands_off(ip, NULL))) return -1;
    if (on && scope_add_auto(ip) < 0) return -1;
    platform_mutex_lock(&g_scope_lock);
    int at = scope_find_locked(ip);
    if (at >= 0) g_scope_redirect[at] = on != 0;
    platform_mutex_unlock(&g_scope_lock);
    if (at >= 0) redirect_save(ip, on);
    return at >= 0 ? 0 : -1;
}

void scope_clear_redirects(void) {
    char ip[MAX_IP_LEN];
    while (redirect_count(ip) > 0) scope_set_redirect(ip, 0);
}

/* How many devices were chosen one by one; `first` gets one of them. */
static int redirect_count(char *first) {
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    int n = 0;
    for (int i = 0; i < g_scope_count; i++)
        if (g_scope_redirect[i] && n++ == 0) snprintf(first, MAX_IP_LEN, "%s", g_scope_ips[i]);
    platform_mutex_unlock(&g_scope_lock);
    return n;
}

/* 0 = no, 1 = only watched, 2 = chosen one by one or has a rule or limit of its own */
static int redirect_target(const char *ip, CapturePolicy pol) {
    if (pol == CAPTURE_MIRROR) return 0;
    platform_mutex_lock(&g_scope_lock);
    int at = scope_find_locked(ip), chosen = at >= 0 && g_scope_redirect[at];
    platform_mutex_unlock(&g_scope_lock);
    if (chosen) return 2;
    if (pol != CAPTURE_REDIRECT) return 0;
    int policy = arbiter_has_host_policy(ip);
    if (scope_host_needs_arp_spoof(ip)) return policy ? 2 : 1;
    return policy && !agent_server_has_host(ip) && !flow_collector_has_host(ip) ? 2 : 0;
}

int scope_redirect_wanted(void) {
    char ip[MAX_IP_LEN];
    CapturePolicy pol = scope_capture_policy();
    return pol == CAPTURE_REDIRECT || (pol == CAPTURE_PASSIVE && redirect_count(ip) > 0);
}

int scope_redirect_targets(const ScanResults *scan, CapturePolicy pol, Device *out) {
    int n = 0, first = 0;
    NetRange near[8];
    const int nears = scan && !demo_is_active() ? networks_of_card(scan->local_iface, near, 8) : 0;
    scope_lock_ensure();
    for (int i = 0; scan && i < scan->device_count && n < MAX_DEVICES; i++) {
        const Device *d = &scan->devices[i];
        if (!strcmp(d->ip, scan->gateway_ip) || !strcmp(d->ip, scan->local_ip)) continue;
        /* Never ARP-redirect quarantined hosts (would undo ARP-block blackhole every 1s) */
        if (arp_block_is_blocked(d->ip)) continue;
        int want = redirect_target(d->ip, pol);
        if (!want || hands_off(d->ip, d->mac) || !networks_have(near, nears, d->ip)) continue;      /* ARP ends at the router */
        if (out && want == 2) {   /* moves the first of the others to the end */
            out[n] = out[first];
            out[first++] = *d;
        } else if (out) {
            out[n] = *d;
        }
        n++;
    }
    return n;
}

int scope_redirect_skipped(const ScanResults *scan) {
    if (demo_is_active() || !arp_spoof_is_running()) return 0;
    int over = scope_redirect_targets(scan, scope_capture_policy(), NULL) - ARP_SPOOF_MAX_TARGETS;
    return over > 0 ? over : 0;
}

int scope_redirect_active(const char *ip) {
    if (!arp_spoof_is_running()) return 0;
    if (demo_is_active()) return redirect_target(ip, CAPTURE_PASSIVE) == 2;   /* chosen one by one */
    ScopeCaptureState c;
    scope_capture_get_state(&c);
    if (c.active_ip[0]) return strcmp(c.active_ip, ip) == 0;
    return c.capture_all && redirect_target(ip, scope_capture_policy()) && arp_spoof_has_target(ip);
}

/* ----------------------------------------------------------------- capture
 * g_op_lock: one caller at a time starts, stops or changes capture. */

static void cap_state_set(int all, const char *ip) {
    platform_mutex_lock(&g_scope_lock);
    g_cap_all = all;
    snprintf(g_cap_ip, sizeof(g_cap_ip), "%s", ip);
    platform_mutex_unlock(&g_scope_lock);
}

static time_t g_last_try;   /* a failed start is repeated every 30 s */

static void redirect_end(void) {
    g_last_try = 0;
    arp_spoof_stop();   /* sends the devices the true addresses */
    cap_state_set(0, "");
}

static void capture_stop_locked(void) {
    redirect_end();
    full_monitor_stop();
    full_monitor_pcap_record_stop();
    platform_mutex_lock(&g_scope_lock);
    g_cap_iface[0] = '\0';
    platform_mutex_unlock(&g_scope_lock);
}

static void refresh_locked(const ScanResults *scan, int begin) {
    if (!full_monitor_is_on()) return;
    ScopeCaptureState c;
    scope_capture_get_state(&c);
    int active = c.capture_all || c.active_ip[0];
    if (!scope_redirect_wanted()) {
        if (active) redirect_end();
        return;
    }
    if ((!active && !begin) || !scan->gateway_ip[0] || !scan->local_iface[0]) return;

    char one[MAX_IP_LEN] = "";
    CapturePolicy pol = scope_capture_policy();
    int again = begin || time(NULL) - g_last_try >= 30;

    if (pol == CAPTURE_PASSIVE && redirect_count(one) == 1) {
        /* A single chosen device: also its traffic to other local devices. */
        int same = strcmp(c.active_ip, one) == 0;
        if (same && (arp_spoof_is_running() || !again)) return;
        if (!same) redirect_end();
        cap_state_set(0, one);
        g_last_try = time(NULL);
        arp_spoof_sync_partners(scan->devices, scan->device_count, one, scan->local_ip, scan->gateway_ip);
        arp_spoof_set_full_mitm(1);
        arp_spoof_start(one, scan->gateway_ip, scan->local_iface);
        return;
    }

    Device *devs = calloc(MAX_DEVICES, sizeof(*devs));
    if (!devs) return;
    int n = scope_redirect_targets(scan, pol, devs);
    if (c.active_ip[0]) redirect_end();
    cap_state_set(1, "");
    if (!arp_spoof_is_running() && n > 0 && again) {
        g_last_try = time(NULL);
        arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
        arp_spoof_set_full_mitm(0);
        /* First start (it empties the target list), then fill the list, so
         * that the first round has all devices. */
        arp_spoof_start_all(scan->gateway_ip, scan->local_iface);
    }
    if (arp_spoof_is_running()) {
        arp_spoof_sync_targets(devs, n, scan->gateway_ip, scan->local_ip);
        static int told;   /* g_op_lock is held */
        int over = n > ARP_SPOOF_MAX_TARGETS ? n - ARP_SPOOF_MAX_TARGETS : 0;
        if (over != told && over)
            fprintf(stderr, "[SCOPE] %d devices are not redirected: at most %d can be. Use a mirror port, agents or the router for the rest\n",
                    over, ARP_SPOOF_MAX_TARGETS);
        told = over;
    }
    free(devs);
}

void scope_capture_refresh(const ScanResults *scan, int begin) {
    if (!scan || demo_is_active()) return;
    scope_lock_ensure();
    platform_mutex_lock(&g_op_lock);
    refresh_locked(scan, begin);
    platform_mutex_unlock(&g_op_lock);
}

void scope_capture_stop_all(void) {
    scope_lock_ensure();
    platform_mutex_lock(&g_op_lock);
    capture_stop_locked();
    platform_mutex_unlock(&g_op_lock);
}

int scope_capture_start(const ScanResults *scan, int listen_only) {
    if (!scan) return -1;
    scope_lock_ensure();
    platform_mutex_lock(&g_op_lock);
    capture_stop_locked();
    full_monitor_clear();
    platform_mutex_lock(&g_scope_lock);
    snprintf(g_cap_iface, sizeof(g_cap_iface), "%s", scan->local_iface);
    platform_mutex_unlock(&g_scope_lock);
    full_monitor_start(scan->local_iface[0] ? scan->local_iface : NULL);
    if (!listen_only) refresh_locked(scan, 1);
    platform_mutex_unlock(&g_op_lock);
    return 0;
}

void scope_capture_set_demo_state(const char *iface) {
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    g_cap_all = 1;
    g_cap_ip[0] = '\0';
    snprintf(g_cap_iface, sizeof(g_cap_iface), "%s", iface ? iface : "eth0");
    platform_mutex_unlock(&g_scope_lock);
}

void scope_capture_get_state(ScopeCaptureState *out) {
    if (!out) return;
    scope_lock_ensure();
    platform_mutex_lock(&g_scope_lock);
    out->capture_all = g_cap_all;
    snprintf(out->active_ip, sizeof(out->active_ip), "%s", g_cap_ip);
    snprintf(out->iface, sizeof(out->iface), "%s", g_cap_iface);
    out->watchlist_count = g_scope_count;
    platform_mutex_unlock(&g_scope_lock);
}
