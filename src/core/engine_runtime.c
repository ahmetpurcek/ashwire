/*
 * engine_runtime.c — Headless C11 Engine Scheduler & Daemon Main Loop
 */
#include "engine_runtime.h"
#include "aegis.h"
#include "agent_server.h"
#include "ai_llm.h"
#include "arbiter.h"
#include "arp_block.h"
#include "arp_scanner.h"
#include "demo.h"
#include "platform.h"
#include "restore.h"
#include "scope_manager.h"
#include "siphon.h"
#include "warden.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_rt_stop = 0;
static volatile int          g_rt_running = 0;

static platform_mutex_t g_rt_scan_lock;
static int              g_rt_scan_lock_init = 0;
static ScanResults      g_rt_scan;

static double g_last_maint_ts = 0.0;
static double g_last_aegis_ts = 0.0;

static void rt_lock_ensure(void) {
    if (!g_rt_scan_lock_init) {
        platform_mutex_init(&g_rt_scan_lock);
        g_rt_scan_lock_init = 1;
    }
}

static double rt_monotonic_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void rt_on_signal(int sig) {
    (void)sig;
    g_rt_stop = 1;
}

static int rt_aegis_watchlist_set_cb(const char *ip, int add) {
    int has = scope_has(ip);
    if (add && !has) return scope_add(ip) > 0 ? 1 : 0;
    if (!add && has) return scope_remove(ip) > 0 ? 1 : 0;
    return 0;
}

void engine_runtime_init(int demo_mode) {
    (void)demo_mode;
    rt_lock_ensure();
    g_rt_stop = 0;
    g_rt_running = 0;
    g_last_maint_ts = 0.0;
    g_last_aegis_ts = 0.0;

    platform_mutex_lock(&g_rt_scan_lock);
    memset(&g_rt_scan, 0, sizeof(g_rt_scan));
    platform_mutex_unlock(&g_rt_scan_lock);

    scope_init();
    aegis_set_watchlist_hooks(scope_has, rt_aegis_watchlist_set_cb);
}

static int rt_parse_mac(const char *s, unsigned char out[6]) {
    if (!s || strlen(s) < 17) return -1;
    unsigned int b[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) out[i] = (unsigned char)(b[i] & 0xFFu);
    return 0;
}

static void rt_sync_contexts(const ScanResults *snap) {
    if (!snap) return;
    ids_set_mac_context(snap->local_mac, snap->gateway_mac,
                        snap->gateway_ip, snap->local_ip);
    if (snap->network_range[0])
        ids_set_network_range(snap->network_range);

    arp_block_set_context(snap->local_iface, snap->local_mac,
                          snap->gateway_ip, snap->gateway_mac,
                          snap->local_ip);

    /* Keep ARBITER network context continuously synced even before SIPHON
     * opens pcap — required for tc/HTB rate limits, raw DNS/RST injection,
     * and iptables/nftables enforcement. */
    if (snap->local_iface[0])
        arbiter_set_iface(snap->local_iface);
    if (snap->local_ip[0])
        arbiter_set_own_ip(snap->local_ip);
    unsigned char mac[6];
    if (rt_parse_mac(snap->local_mac, mac) == 0)
        arbiter_set_own_mac(mac);
    if (rt_parse_mac(snap->gateway_mac, mac) == 0)
        arbiter_set_gateway_mac(mac);
    if (!demo_is_active() && snap->local_iface[0] &&
        !arbiter_fw_active() && geteuid() == 0) {
        arbiter_fw_init();
    }
}

void engine_runtime_setup_demo(void) {
    if (!demo_is_active()) return;

    ScanResults *snap = (ScanResults *)calloc(1, sizeof(*snap));
    if (!snap) return;
    scanner_get_results(snap);

    rt_lock_ensure();
    platform_mutex_lock(&g_rt_scan_lock);
    g_rt_scan = *snap;
    platform_mutex_unlock(&g_rt_scan_lock);

    for (int i = 0; i < snap->device_count; i++) {
        scope_add(snap->devices[i].ip);
    }
    scope_sync_engines();
    scope_capture_set_demo_state(snap->local_iface);

    rt_sync_contexts(snap);
    aegis_refresh_baseline(snap);
    free(snap);
    g_last_maint_ts = rt_monotonic_sec();
    g_last_aegis_ts = g_last_maint_ts;
}

void engine_runtime_tick(double now_sec) {
    rt_lock_ensure();

    ScopeCaptureState cst;
    scope_capture_get_state(&cst);

    if (demo_is_active() && (cst.capture_all || cst.active_ip[0])) {
        demo_tick(now_sec);
    }

    /* 2-second maintenance cycle: discovery snapshot, NIC hot-swap, contexts,
     * zero-spoof hybrid agent auto-watchlist, and selective ARP target sync. */
    if (g_last_maint_ts == 0.0 || (now_sec - g_last_maint_ts) >= 2.0) {
        ScanResults *snap = (ScanResults *)calloc(1, sizeof(*snap));
        if (snap) {
            scanner_get_results(snap);

            platform_mutex_lock(&g_rt_scan_lock);
            g_rt_scan = *snap;
            platform_mutex_unlock(&g_rt_scan_lock);

            /* Automatic interface hot-swap recovery (e.g. enp6s0 down -> wlan0 up) */
            if (!demo_is_active() && (cst.capture_all || cst.active_ip[0]) &&
                snap->local_iface[0] && cst.iface[0] &&
                strcmp(cst.iface, snap->local_iface) != 0) {
                fprintf(stderr,
                        "[ENGINE] Interface changed: %s -> %s, restarting capture\n",
                        cst.iface, snap->local_iface);
                int was_all = cst.capture_all;
                char saved_ip[MAX_IP_LEN];
                snprintf(saved_ip, sizeof(saved_ip), "%s", cst.active_ip);
                scope_capture_stop_all();
                if (was_all)
                    scope_capture_start_all(snap);
                else if (saved_ip[0])
                    scope_capture_start_for(saved_ip, snap);
            }

            rt_sync_contexts(snap);
            ai_llm_tick();

            /* Hybrid auto-watchlist: automatically register connected endpoint
             * agent IPs into monitored scope (Zero-Spoof). */
            char aips[AGENT_MAX_HOSTS][46];
            int an = agent_server_get_host_ips(aips, AGENT_MAX_HOSTS);
            for (int i = 0; i < an; i++) {
                scope_add_auto(aips[i]);
            }

            if (!demo_is_active() && cst.capture_all) {
                Device *mondevs = (Device *)calloc(MAX_DEVICES, sizeof(*mondevs));
                if (mondevs) {
                    int mcnt = 0;
                    for (int i = 0; i < snap->device_count && mcnt < MAX_DEVICES; i++) {
                        const char *dip = snap->devices[i].ip;
                        if (scope_host_needs_arp_spoof(dip) || arbiter_has_host_policy(dip))
                            mondevs[mcnt++] = snap->devices[i];
                    }
                    arp_spoof_sync_targets(mondevs, mcnt, snap->gateway_ip, snap->local_ip);
                    free(mondevs);
                }
            }
            /* After the first AEGIS round, which ends what expired while the engine was off. */
            if (g_last_aegis_ts != 0.0) restore_tick(snap);
            free(snap);
        }

        static int cycle;
        if (++cycle % 15 == 0) {
            ids_save_changed_rows();
            restore_heartbeat();
        }

        g_last_maint_ts = now_sec;
    }

    /* 500ms AEGIS autonomous SOAR evaluation + TTL expiration */
    if (g_last_aegis_ts == 0.0 || (now_sec - g_last_aegis_ts) >= 0.5) {
        ScanResults *snap = (ScanResults *)calloc(1, sizeof(*snap));
        if (snap) {
            engine_runtime_get_scan(snap);
            aegis_tick(snap);
            free(snap);
        }
        g_last_aegis_ts = now_sec;
    }
}

void engine_runtime_request_stop(void) {
    g_rt_stop = 1;
}

int engine_runtime_is_running(void) {
    return g_rt_running;
}

void engine_runtime_get_scan(ScanResults *out) {
    if (!out) return;
    rt_lock_ensure();
    platform_mutex_lock(&g_rt_scan_lock);
    *out = g_rt_scan;
    platform_mutex_unlock(&g_rt_scan_lock);
}

int engine_runtime_run(void) {
    g_rt_stop = 0;
    g_rt_running = 1;
    signal(SIGINT, rt_on_signal);
    signal(SIGTERM, rt_on_signal);

    while (!g_rt_stop) {
        engine_runtime_tick(rt_monotonic_sec());
        platform_sleep_ms(100);
    }

    g_rt_running = 0;
    scope_cleanup();   /* first: it gives redirected devices their route back */
    restore_stop();
    return 0;
}
