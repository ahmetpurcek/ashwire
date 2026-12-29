/*
 * restore.c — See restore.h. The state itself lives in SQLite: table
 * engine_state, and the ARBITER rule and rate limit tables.
 */
#include "restore.h"

#include "agent_server.h"
#include "app_config.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "demo.h"
#include "flow_collector.h"
#include "platform.h"
#include "probe_client.h"
#include "scope_manager.h"
#include "siphon.h"
#include "storage.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static platform_mutex_t  g_lock;
static int               g_lock_init;
static RestoreReport     g_rep;
static int               g_active;            /* restore_start() ran */
static long long         g_since;             /* older blocks were never in force after a restart */

/* What is still open. Only the engine thread uses these. */
static int               g_agent_port, g_agent_wait;
static int               g_flow_nf, g_flow_sf, g_flow_wait;
static StorageRateLimit *g_limits;
static int               g_limit_n;
static StorageState     *g_quar;
static int               g_quar_n;
static char              g_cap_want[80], g_cap_iface[MAX_IFACE_LEN], g_cap_gw[MAX_MAC_LEN];
static enum { CAP_IDLE, CAP_START, CAP_CONFIRM, CAP_REDIRECT, CAP_VERIFY } g_cap_pending;
static int               g_cap_skipped;
static char              g_cap_saved[200];

/* Redirection that brings the engine down must not come back again and again:
 * every crash leaves the redirected devices without a connection for a while. */
#define REDIRECT_MAX_TRIES     2
#define REDIRECT_STABLE_CYCLES 150   /* 5 minutes */
#define SENSOR_WAIT_CYCLES     30    /* 1 minute for agents to connect again: their hosts are never redirected */
static int               g_redirect_tries, g_redirect_stable;

static platform_thread_t g_prime_thr;
static int               g_prime_started;
static atomic_int        g_prime_stop, g_prime_done;

static void item_set(const char *what, RestoreState st, int done, int total, const char *detail) {
    platform_mutex_lock(&g_lock);
    RestoreItem *it = NULL;
    for (int i = 0; i < g_rep.n; i++)
        if (strcmp(g_rep.items[i].what, what) == 0) it = &g_rep.items[i];
    if (!it && g_rep.n < RESTORE_MAX_ITEMS) it = &g_rep.items[g_rep.n++];
    int changed = 0;
    if (it) {
        changed = !it->what[0] || it->state != st || strcmp(it->detail, detail) != 0;
        snprintf(it->what, sizeof(it->what), "%s", what);
        it->state = st;
        it->done = done;
        it->total = total;
        snprintf(it->detail, sizeof(it->detail), "%s", detail);
    }
    platform_mutex_unlock(&g_lock);
    static const char *const names[] = {"restored", "waiting", "not restored", "FAILED"};
    if (changed)
        fprintf(stderr, "[RESTORE]  %s: %s (%d of %d)%s%s\n", what, names[st], done, total,
                detail[0] ? ": " : "", detail);
}

static int run_get(const char *key, char *out, size_t sz) {
    StorageState s;
    out[0] = '\0';
    if (storage_state_load("run", key, &s, 1) != 1) return 0;
    snprintf(out, sz, "%s", s.val);
    return 1;
}

/* ------------------------------------------------------------- at the start */

static void start_watchlist(void) {
    StorageState *w = calloc(SCOPE_LIST_MAX, sizeof(*w));
    if (!w) return;
    int n = storage_state_load("watch", NULL, w, SCOPE_LIST_MAX), ok = 0;
    for (int i = 0; i < n; i++) ok += scope_add(w[i].key) >= 0;
    free(w);
    if (n) item_set("watchlist", ok == n ? RESTORE_OK : RESTORE_FAILED, ok, n, "");
}

static void try_agent_listener(void) {
    g_agent_wait = agent_server_start("0.0.0.0", g_agent_port, NULL) != 0;
    char d[96] = "";
    if (g_agent_wait) snprintf(d, sizeof(d), "port %d could not be opened", g_agent_port);
    item_set("agent listener", g_agent_wait ? RESTORE_WAITING : RESTORE_OK, !g_agent_wait, 1, d);
}

static void try_flow_collector(void) {
    g_flow_wait = flow_collector_start(g_flow_nf, g_flow_sf) != 0;
    item_set("flow collector", g_flow_wait ? RESTORE_WAITING : RESTORE_OK, !g_flow_wait, 1,
             g_flow_wait ? "the NetFlow and sFlow ports could not be opened" : "");
}

static void start_sensors(void) {
    char v[64];
    if (run_get("agent_port", v, sizeof(v)) && (g_agent_port = atoi(v)) > 0) try_agent_listener();
    if (run_get("flow_ports", v, sizeof(v)) && sscanf(v, "%d,%d", &g_flow_nf, &g_flow_sf) == 2 &&
        (g_flow_nf > 0 || g_flow_sf > 0))
        try_flow_collector();

    StorageState *p = calloc(PROBE_MAX_SENSORS, sizeof(*p));
    if (!p) return;
    int n = storage_state_load("probe", NULL, p, PROBE_MAX_SENSORS), ok = 0;
    for (int i = 0; i < n; i++) {
        /* name \t tcp \t tls \t token \t pin */
        char *f[5] = {"", "", "", "", ""}, *c = p[i].val;
        for (int k = 0; k < 5 && c; k++) {
            f[k] = c;
            if ((c = strchr(c, '\t'))) *c++ = '\0';
        }
        ok += probe_client_add_sensor(f[0], atoi(f[1]), p[i].key, atoi(f[2]), f[3], f[4]) >= 0;
    }
    free(p);
    if (n) item_set("remote probes", ok == n ? RESTORE_OK : RESTORE_FAILED, ok, n, "");
}

static void *prime_thread(void *arg) {
    (void)arg;
    arbiter_prime_rules(&g_prime_stop);
    g_prime_done = 1;
    return NULL;
}

static int load_limits(void) {
    int n = 0, all = storage_load_ratelimits(g_limits, ARB_RL_MAX);
    for (int i = 0; i < all; i++)
        if (g_limits[i].created_at >= g_since) g_limits[n++] = g_limits[i];
    return n;
}

static void start_blocks(void) {
    StorageArbiterRule *r = calloc(ARB_MAX_RULES, sizeof(*r));
    g_limits = calloc(ARB_RL_MAX, sizeof(*g_limits));
    g_quar = calloc(ARP_BLOCK_MAX_BLOCKED, sizeof(*g_quar));
    if (!r || !g_limits || !g_quar) {
        free(r);
        item_set("blocking rules", RESTORE_FAILED, 0, 0, "out of memory");
        return;
    }
    int total = storage_load_arbiter_rules(r, ARB_MAX_RULES), n = 0;
    for (int i = 0; i < total; i++)
        if (r[i].created_at >= g_since) r[n++] = r[i];
    g_limit_n = load_limits();
    g_quar_n = storage_state_load("quarantine", NULL, g_quar, ARP_BLOCK_MAX_BLOCKED);

    char v[64];
    if (run_get("sinkhole_ip", v, sizeof(v)) && v[0]) arbiter_set_sinkhole_ip(v);
    int paused = run_get("arbiter_paused", v, sizeof(v)) && atoi(v);
    if (paused) arbiter_set_enabled(0);

    if (!ash_settings_get_int(RESTORE_KEY_BLOCKS, 1)) {
        const char *off = "turned off in Settings";
        if (n) item_set("blocking rules", RESTORE_OFF, 0, n, off);
        if (g_limit_n) item_set("rate limits", RESTORE_OFF, 0, g_limit_n, off);
        if (g_quar_n) item_set("quarantines", RESTORE_OFF, 0, g_quar_n, off);
        g_limit_n = g_quar_n = 0;
    } else {
        int ok = 0;
        for (int i = 0; i < n; i++) ok += arbiter_restore_rule(r[i].ip, r[i].domain, r[i].mode) >= 0;
        if (n) item_set("blocking rules", ok == n ? RESTORE_OK : RESTORE_FAILED, ok, n,
                        paused ? "blocking was paused before the restart and still is" : "");
        if (g_limit_n) item_set("rate limits", RESTORE_WAITING, 0, g_limit_n, "waiting for the network");
        if (g_quar_n) item_set("quarantines", RESTORE_WAITING, 0, g_quar_n, "waiting for the network");
    }
    free(r);
}

static void start_capture(void) {
    /* mode \t interface \t gateway MAC */
    char *f[3] = {"", "", ""}, *c;
    char v[200];
    if (!run_get("capture", v, sizeof(v)) || !v[0]) return;
    snprintf(g_cap_saved, sizeof(g_cap_saved), "%s", v);
    c = v;
    for (int k = 0; k < 3 && c; k++) {
        f[k] = c;
        if ((c = strchr(c, '\t'))) *c++ = '\0';
    }
    snprintf(g_cap_want, sizeof(g_cap_want), "%s", f[0]);
    snprintf(g_cap_iface, sizeof(g_cap_iface), "%s", f[1]);
    snprintf(g_cap_gw, sizeof(g_cap_gw), "%s", f[2]);
    g_cap_pending = CAP_START;
    item_set("packet capture", RESTORE_WAITING, 0, 1, "waiting for the network interface");
    if (g_rep.clean_stop) storage_state_delete("run", "redirect_tries");
    else if (run_get("redirect_tries", v, sizeof(v))) g_redirect_tries = atoi(v);
}

void restore_start(void) {
    if (!g_lock_init) { platform_mutex_init(&g_lock); g_lock_init = 1; }
    if (demo_is_active() || !storage_is_ready() || g_active) return;
    memset(&g_rep, 0, sizeof(g_rep));
    g_rep.started_ts = time(NULL);

    StorageState hb;
    if (storage_state_load("run", "alive", &hb, 1) == 1) {
        g_rep.last_alive_ts = hb.created_at;
        g_rep.clean_stop = strcmp(hb.val, "stopped") == 0;
    }

    /* Earlier versions kept blocks in the database but did not put them back
     * unless told to. Those must not come into force by themselves now. */
    char v[32];
    if (!run_get("blocks_since", v, sizeof(v))) {
        snprintf(v, sizeof(v), "%lld",
                 ash_settings_get_int("arbiter_restore_on_start", 0) ? 0LL : (long long)time(NULL));
        storage_state_put("run", "blocks_since", v);
    }
    g_since = atoll(v);

    start_watchlist();
    start_sensors();
    start_blocks();
    start_capture();
    g_active = 1;
    restore_heartbeat();
}

/* ---------------------------------------------------- once the network is up */

static void tick_limits(const ScanResults *s) {
    if (!g_limit_n || !s->local_iface[0]) return;
    int ok = 0, err = 0, n = load_limits();   /* again: some may have ended meanwhile */
    for (int i = 0; i < n; i++) {
        int rc = arbiter_ratelimit_set(g_limits[i].ip, (int)g_limits[i].down_kbps, (int)g_limits[i].up_kbps);
        if (rc == ARB_RL_OK) ok++; else err = rc;
    }
    item_set("rate limits", err ? RESTORE_FAILED : RESTORE_OK, ok, n,
             err ? arbiter_ratelimit_strerror(err) : "");
    g_limit_n = 0;
}

/* A quarantine names an address of one network. It is put back only there, and
 * only while the address still belongs to the same device. */
static void tick_quarantines(const ScanResults *s) {
    if (!g_quar_n || !s->gateway_mac[0]) return;
    static int ok, moved, failed;
    int left = 0;
    for (int i = 0; i < g_quar_n; i++) {
        StorageState now;
        if (storage_state_load("quarantine", g_quar[i].key, &now, 1) != 1) continue;   /* ended meanwhile */
        /* device MAC \t gateway MAC */
        char mac[MAX_MAC_LEN] = "", gw[MAX_MAC_LEN] = "";
        const char *tab = strchr(g_quar[i].val, '\t');
        if (tab) {
            snprintf(mac, sizeof(mac), "%.*s", (int)(tab - g_quar[i].val), g_quar[i].val);
            snprintf(gw, sizeof(gw), "%s", tab + 1);
        }
        int other = 0, same = 0;
        for (int d = 0; mac[0] && d < s->device_count; d++) {
            if (strcmp(s->devices[d].ip, g_quar[i].key) != 0 || !s->devices[d].mac[0]) continue;
            if (strcasecmp(s->devices[d].mac, mac) == 0) same = 1; else other = 1;
        }
        /* Network not known when it was set: then the device itself must be here. */
        if (gw[0] ? strcasecmp(gw, s->gateway_mac) != 0 : !same) { g_quar[left++] = g_quar[i]; continue; }
        if (other) moved++;
        else if (arp_block_set(g_quar[i].key, mac, 1) > 0) ok++;
        else failed++;
    }
    g_quar_n = left;
    int total = left + ok + moved + failed;
    char d[160] = "";
    if (left) snprintf(d, sizeof(d), "%d not applied: set in another network, or the network is not known", left);
    else if (moved) snprintf(d, sizeof(d), "%d addresses are now used by a different device", moved);
    item_set("quarantines", left ? RESTORE_WAITING : (moved || failed) ? RESTORE_FAILED : RESTORE_OK, ok, total, d);
}

static int redirect_target_seen(const ScanResults *s) {
    const char *one = strncmp(g_cap_want, "one:", 4) == 0 ? g_cap_want + 4 : NULL;
    for (int i = 0; i < s->device_count; i++) {
        const char *ip = s->devices[i].ip;
        if (one ? strcmp(ip, one) == 0 : (scope_host_needs_arp_spoof(ip) || arbiter_has_host_policy(ip))) return 1;
    }
    return 0;
}

static void tick_capture(const ScanResults *s) {
    static int cycles, waited, attempts;
    waited++;
    int mode = full_monitor_get_mode();   /* 0 off, 1 only /proc/net, 2 packets */

    switch (g_cap_pending) {
    case CAP_START:
        if (!full_monitor_is_on()) {
            if (g_cap_iface[0] && strcmp(g_cap_iface, "any") != 0 && !platform_iface_is_valid(g_cap_iface)) return;
            full_monitor_start(g_cap_iface[0] ? g_cap_iface : NULL);
        }
        cycles = 0;
        g_cap_pending = CAP_CONFIRM;
        return;

    case CAP_CONFIRM:
        cycles++;
        if (mode == 0) {
            if (full_monitor_is_on()) return;   /* still opening */
            g_cap_pending = CAP_IDLE;
            item_set("packet capture", RESTORE_OFF, 0, 1, "monitoring was stopped");
            return;
        }
        if (mode == 1 && strcmp(g_cap_want, "proc") != 0) {
            item_set("packet capture", RESTORE_WAITING, 0, 1,
                     "the interface cannot be read: it is down, or root / CAP_NET_RAW is missing");
            if (cycles < 10) return;
            full_monitor_stop();
            g_cap_pending = CAP_START;
            return;
        }
        item_set("packet capture", RESTORE_OK, 1, 1, "");
        g_cap_pending = CAP_IDLE;
        if (strcmp(g_cap_want, "all") != 0 && strncmp(g_cap_want, "one:", 4) != 0) return;
        if (!ash_settings_get_int(RESTORE_KEY_REDIRECT, 1)) {
            g_cap_skipped = 1;
            item_set("traffic redirection", RESTORE_OFF, 0, 1,
                     "other devices' traffic is not seen or blocked until monitoring is started again");
            return;
        }
        if (g_redirect_tries >= REDIRECT_MAX_TRIES) {
            g_cap_skipped = 1;
            item_set("traffic redirection", RESTORE_OFF, 0, 1,
                     "Ashwire stopped unexpectedly soon after it was started. Start monitoring by hand if you want it back");
            return;
        }
        item_set("traffic redirection", RESTORE_WAITING, 0, 1, "waiting for the network");
        g_cap_pending = CAP_REDIRECT;
        return;

    case CAP_REDIRECT:
        if (mode == 0) {
            if (full_monitor_is_on()) return;
            g_cap_pending = CAP_IDLE;
            item_set("traffic redirection", RESTORE_OFF, 0, 1, "monitoring was stopped");
            return;
        }
        if (!arp_spoof_is_running()) {
            if (!s->gateway_mac[0] || !s->device_count) return;
            if (strcasecmp(g_cap_gw, s->gateway_mac) != 0) {
                item_set("traffic redirection", RESTORE_WAITING, 0, 1, "this is another network (different gateway)");
                return;
            }
            if ((g_agent_port > 0 || g_flow_nf > 0 || g_flow_sf > 0) && waited < SENSOR_WAIT_CYCLES) {
                item_set("traffic redirection", RESTORE_WAITING, 0, 1, "giving agents and routers a minute to report first");
                return;
            }
            if (!redirect_target_seen(s)) {
                item_set("traffic redirection", RESTORE_WAITING, 0, 1, "no watched device that needs it has been seen yet");
                return;
            }
            if (attempts > 0 && ++cycles < 15) return;   /* 30 s between attempts */
            attempts++;
            char v[16];
            snprintf(v, sizeof(v), "%d", g_redirect_tries + 1);
            storage_state_put("run", "redirect_tries", v);
            if (strncmp(g_cap_want, "one:", 4) == 0) scope_capture_start_mitm_for(g_cap_want + 4, s);
            else scope_capture_start_all(s);
        }
        cycles = 0;
        g_cap_pending = CAP_VERIFY;
        return;

    case CAP_VERIFY: {
        /* Its thread gives up by itself when the gateway does not answer. */
        ScopeCaptureState c;
        scope_capture_get_state(&c);
        if (!c.capture_all && !c.active_ip[0]) {
            g_cap_pending = CAP_IDLE;
            item_set("traffic redirection", RESTORE_OFF, 0, 1, "monitoring was stopped");
        } else if (!arp_spoof_is_running()) {
            int again = attempts < 5;
            item_set("traffic redirection", again ? RESTORE_WAITING : RESTORE_FAILED, 0, 1,
                     again ? "it could not be started, trying again" : "it could not be started");
            cycles = 0;
            g_cap_pending = again ? CAP_REDIRECT : CAP_IDLE;
        } else if (++cycles >= 5) {
            item_set("traffic redirection", RESTORE_OK, 1, 1, "");
            g_cap_pending = CAP_IDLE;
        }
        return;
    }
    default:
        return;
    }
}

/* Watching the engine instead of every button that can start or stop capture. */
static void remember_capture(const ScanResults *s) {
    if (g_cap_pending) return;
    ScopeCaptureState c;
    scope_capture_get_state(&c);
    char now[200] = "";
    if (full_monitor_get_mode() != 0) {
        const char *iface = c.iface[0] ? c.iface : full_monitor_opened_interface();
        if (iface[0] == '(') iface = "";
        /* What was asked for counts: redirection can pause by itself, for example while the link is down. */
        if (c.capture_all || c.active_ip[0]) {
            if (!s->gateway_mac[0]) return;
            g_cap_skipped = 0;
            snprintf(now, sizeof(now), "%s%s\t%s\t%s", c.active_ip[0] ? "one:" : "all", c.active_ip,
                     iface, s->gateway_mac);
        } else if (g_cap_skipped) {
            return;    /* keep "it was redirecting" until somebody decides */
        } else {
            snprintf(now, sizeof(now), "%s\t%s\t", full_monitor_get_mode() == 1 ? "proc" : "passive", iface);
        }
    } else {
        g_cap_skipped = 0;
    }
    if (strcmp(now, g_cap_saved) == 0) return;
    if (storage_state_put("run", "capture", now) == 0) snprintf(g_cap_saved, sizeof(g_cap_saved), "%s", now);
}

void restore_tick(const ScanResults *scan) {
    if (!g_active || !scan) return;
    static int cycle;
    if (++cycle % 5 == 0) {
        if (g_agent_wait) {
            AgentServerStats st;
            agent_server_get_stats(&st);
            char v[16];
            if (st.running) { g_agent_wait = 0; item_set("agent listener", RESTORE_OK, 1, 1, ""); }
            else if (run_get("agent_port", v, sizeof(v)) && (g_agent_port = atoi(v)) > 0) try_agent_listener();
            else { g_agent_wait = 0; item_set("agent listener", RESTORE_OFF, 0, 1, "stopped by an administrator"); }
        }
        if (g_flow_wait) {
            FlowCollectorStats st;
            flow_collector_get_stats(&st);
            char v[32];
            if (st.running) { g_flow_wait = 0; item_set("flow collector", RESTORE_OK, 1, 1, ""); }
            else if (run_get("flow_ports", v, sizeof(v)) && strcmp(v, "0,0") != 0) try_flow_collector();
            else { g_flow_wait = 0; item_set("flow collector", RESTORE_OFF, 0, 1, "stopped by an administrator"); }
        }
    }
    /* Name lookups can take long and must not hold up the engine. As root, the
     * firewall chain is created (and emptied) first by the engine loop. */
    if (!g_prime_started && arbiter_rule_count() > 0 && arbiter_is_enabled() && scan->local_iface[0] &&
        (geteuid() != 0 || arbiter_fw_active())) {
        g_prime_stop = 0;
        g_prime_started = platform_thread_create(&g_prime_thr, prime_thread, NULL) == 0;
    }
    tick_limits(scan);
    tick_quarantines(scan);
    tick_capture(scan);
    remember_capture(scan);
    if (g_redirect_stable <= REDIRECT_STABLE_CYCLES && arp_spoof_is_running() &&
        ++g_redirect_stable > REDIRECT_STABLE_CYCLES)
        storage_state_delete("run", "redirect_tries");
}

void restore_heartbeat(void) {
    if (g_active) storage_state_put("run", "alive", "running");
}

void restore_stop(void) {
    if (!g_active) return;
    storage_state_put("run", "alive", "stopped");
    /* A name lookup can hang for longer than systemd waits before it kills us. */
    g_prime_stop = 1;
    for (int i = 0; g_prime_started && !g_prime_done && i < 50; i++) platform_sleep_ms(100);
    if (g_prime_started && g_prime_done) platform_thread_join(g_prime_thr);
    else if (g_prime_started) platform_thread_detach(g_prime_thr);
    g_prime_started = 0;
    free(g_limits); g_limits = NULL; g_limit_n = 0;
    free(g_quar);   g_quar = NULL;   g_quar_n = 0;
    g_active = 0;
}

void restore_get_report(RestoreReport *out) {
    if (!g_lock_init) { memset(out, 0, sizeof(*out)); return; }
    platform_mutex_lock(&g_lock);
    *out = g_rep;
    platform_mutex_unlock(&g_lock);
}

/* -------------------------------------------------- changes by administrators */

void restore_note_agent_listener(int port) {
    char v[16];
    snprintf(v, sizeof(v), "%d", port);
    if (!demo_is_active()) storage_state_put("run", "agent_port", v);
}

void restore_note_flow_collector(int netflow, int sflow) {
    char v[32];
    snprintf(v, sizeof(v), "%d,%d", netflow, sflow);
    if (!demo_is_active()) storage_state_put("run", "flow_ports", v);
}

void restore_note_probe(const char *name, int use_tcp, const char *endpoint, int use_tls,
                        const char *token, const char *cert_pin) {
    char v[sizeof(((StorageState *)0)->val)], nm[64];
    snprintf(nm, sizeof(nm), "%s", name);
    for (char *c = nm; *c; c++) if (*c == '\t') *c = ' ';
    snprintf(v, sizeof(v), "%s\t%d\t%d\t%s\t%s", nm, use_tcp, use_tls, token, cert_pin);
    if (!demo_is_active()) storage_state_put("probe", endpoint, v);
}

void restore_forget_probe(const char *endpoint) {
    if (!demo_is_active()) storage_state_delete("probe", endpoint);
}
