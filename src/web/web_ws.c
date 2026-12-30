/*
 * web_ws.c — Real-Time WebSocket Event Bus (WSS /ws/live)
 *
 * Non-blocking producer ring buffer + dedicated 200ms coalescing broadcaster thread.
 * Packet capture / WARDEN threads NEVER block on slow browser clients.
 */
#include "web_ws.h"
#include "web_internal.h"
#include "aegis.h"
#include "agent_server.h"
#include "arp_scanner.h"
#include "atlas.h"
#include "engine_runtime.h"
#include "flow_collector.h"
#include "platform.h"
#include "probe_client.h"
#include "siphon.h"
#include "sonar.h"
#include "warden.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WS_MAX_CLIENTS  32
#define WS_RING_CAP     256
#define WS_PAYLOAD_MAX  1024

typedef struct {
    unsigned channel;
    char     type[32];
    char     payload[WS_PAYLOAD_MAX];
    uint64_t seq;
} WsEvent;

typedef struct {
    int                    used;
    int                    closing;
    int                    writing;
    struct mg_connection  *conn;
    unsigned               subs;
    uint64_t               last_seq;
    uint64_t               dropped;
    char                   sid[160];
    time_t                 last_auth_check;
} WsClient;

static platform_mutex_t  g_ws_lock;
static int               g_ws_lock_init = 0;
static _Atomic int       g_ws_run = 0;
static platform_thread_t g_ws_thr;
static int               g_ws_thr_live = 0;

static WsClient  g_clients[WS_MAX_CLIENTS];
static WsEvent   g_ring[WS_RING_CAP];
static uint64_t  g_ring_seq = 0;
static uint64_t  g_total_dropped = 0;

static void ws_lock_ensure(void) {
    if (!g_ws_lock_init) {
        platform_mutex_init(&g_ws_lock);
        g_ws_lock_init = 1;
    }
}

void web_ws_publish(unsigned channel_bit, const char *event_type, const char *payload_json) {
    if (!g_ws_lock_init || !g_ws_run) return;
    platform_mutex_lock(&g_ws_lock);
    uint64_t next = ++g_ring_seq;
    WsEvent *slot = &g_ring[next % WS_RING_CAP];
    slot->channel = channel_bit;
    slot->seq = next;
    snprintf(slot->type, sizeof(slot->type), "%s", event_type ? event_type : "event");
    snprintf(slot->payload, sizeof(slot->payload), "%s",
             (payload_json && payload_json[0]) ? payload_json : "{}");
    platform_mutex_unlock(&g_ws_lock);
}

static unsigned parse_channel_name(const char *name) {
    if (!name) return 0;
    if (strcmp(name, "alerts") == 0)         return WS_CH_ALERTS;
    if (strcmp(name, "devices") == 0)        return WS_CH_DEVICES;
    if (strcmp(name, "atlas_pulses") == 0)   return WS_CH_ATLAS_PULSES;
    if (strcmp(name, "siphon_live") == 0)    return WS_CH_SIPHON_LIVE;
    if (strcmp(name, "aegis_events") == 0)   return WS_CH_AEGIS_EVENTS;
    if (strcmp(name, "sonar_progress") == 0) return WS_CH_SONAR_PROGRESS;
    if (strcmp(name, "system_metrics") == 0) return WS_CH_SYSTEM_METRICS;
    if (strcmp(name, "all") == 0)            return 0x7Fu;
    return 0;
}

static int ws_origin_ok(const struct mg_connection *conn) {
    const char *origin = mg_get_header(conn, "Origin");
    if (!origin || !origin[0]) return 1; /* non-browser / same-origin client */
    const char *host = mg_get_header(conn, "Host");
    if (!host || !host[0]) return 0;
    const char *p = strstr(origin, "://");
    p = p ? (p + 3) : origin;
    char oh[160];
    snprintf(oh, sizeof(oh), "%s", p);
    char *slash = strchr(oh, '/');
    if (slash) *slash = '\0';
    if (strcasecmp(oh, host) == 0) return 1;
    if (web_is_dev_mode() && (strncmp(oh, "localhost:", 10) == 0 || strncmp(oh, "127.0.0.1:", 10) == 0))
        return 1;
    return 0;
}

int web_ws_connect_cb(const struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    if (!ws_origin_ok(conn)) return 1; /* reject cross-site WS upgrade */
    /* Require authenticated session cookie on WebSocket upgrade */
    char sid[160] = "";
    if (web_get_cookie((struct mg_connection *)conn, "ashwire_sid", sid, sizeof(sid)) != 0)
        return 1; /* reject upgrade */
    StorageWebSession sess;
    if (web_auth_verify_session(sid, &sess) != 0)
        return 1; /* reject upgrade */
    return 0; /* accept */
}

void web_ws_ready_cb(struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    char sid[160] = "";
    web_get_cookie(conn, "ashwire_sid", sid, sizeof(sid));
    ws_lock_ensure();
    int added = 0;
    platform_mutex_lock(&g_ws_lock);
    for (int i = 0; i < WS_MAX_CLIENTS; i++) {
        if (!g_clients[i].used) {
            memset(&g_clients[i], 0, sizeof(g_clients[i]));
            g_clients[i].used = 1;
            g_clients[i].conn = conn;
            g_clients[i].subs = WS_CH_ALERTS | WS_CH_DEVICES | WS_CH_AEGIS_EVENTS | WS_CH_SYSTEM_METRICS;
            g_clients[i].last_seq = g_ring_seq;
            g_clients[i].dropped = 0;
            snprintf(g_clients[i].sid, sizeof(g_clients[i].sid), "%.159s", sid);
            g_clients[i].last_auth_check = time(NULL);
            added = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ws_lock);

    mg_lock_connection(conn);
    if (!added) {
        mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_CONNECTION_CLOSE, "", 0);
    } else {
        const char *hello = "{\"type\":\"connected\",\"channels\":[\"alerts\",\"devices\",\"aegis_events\",\"system_metrics\"]}";
        mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, hello, strlen(hello));
    }
    mg_unlock_connection(conn);
}

int web_ws_data_cb(struct mg_connection *conn, int bits, char *data, size_t len, void *cbdata) {
    (void)cbdata;
    if ((bits & 0x0F) == MG_WEBSOCKET_OPCODE_CONNECTION_CLOSE) return 0;
    if ((bits & 0x0F) == MG_WEBSOCKET_OPCODE_PING) {
        mg_lock_connection(conn);
        mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_PONG, data, len);
        mg_unlock_connection(conn);
        return 1;
    }
    if ((bits & 0x0F) != MG_WEBSOCKET_OPCODE_TEXT || len == 0 || len > 4096) return 1;

    char *copy = (char *)malloc(len + 1);
    if (!copy) return 1;
    memcpy(copy, data, len);
    copy[len] = '\0';

    AiJsonVal *root = ai_json_parse(copy);
    free(copy);
    if (!root) return 1;

    const char *op = ai_json_obj_str(root, "op");
    if (op && strcmp(op, "subscribe") == 0) {
        const AiJsonVal *chs = ai_json_obj_get(root, "channels");
        unsigned mask = 0;
        if (chs && chs->type == AI_JSON_ARRAY) {
            for (size_t i = 0; i < ai_json_arr_len(chs); i++) {
                mask |= parse_channel_name(ai_json_as_str(ai_json_arr_get(chs, i)));
            }
        }
        ws_lock_ensure();
        platform_mutex_lock(&g_ws_lock);
        for (int i = 0; i < WS_MAX_CLIENTS; i++) {
            if (g_clients[i].used && g_clients[i].conn == conn) {
                g_clients[i].subs = mask;
                break;
            }
        }
        platform_mutex_unlock(&g_ws_lock);
    } else if (op && strcmp(op, "ping") == 0) {
        const char *pong = "{\"type\":\"pong\"}";
        mg_lock_connection(conn);
        mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, pong, strlen(pong));
        mg_unlock_connection(conn);
    }

    ai_json_free(root);
    return 1;
}

void web_ws_close_cb(const struct mg_connection *conn, void *cbdata) {
    (void)cbdata;
    ws_lock_ensure();
    platform_mutex_lock(&g_ws_lock);
    int idx = -1;
    for (int i = 0; i < WS_MAX_CLIENTS; i++) {
        if (g_clients[i].used && g_clients[i].conn == conn) {
            g_clients[i].closing = 1;
            idx = i;
            break;
        }
    }
    /* Wait briefly for any in-flight broadcaster write on this conn to finish before CivetWeb frees conn */
    while (idx >= 0 && g_clients[idx].writing) {
        platform_mutex_unlock(&g_ws_lock);
        platform_sleep_ms(2);
        platform_mutex_lock(&g_ws_lock);
    }
    if (idx >= 0) memset(&g_clients[idx], 0, sizeof(g_clients[idx]));
    platform_mutex_unlock(&g_ws_lock);
}

static void ws_emit_system_metrics(int device_count) {
    AgentServerStats ast;
    agent_server_get_stats(&ast);
    FlowCollectorStats fst;
    flow_collector_get_stats(&fst);
    ProbeClientState pst;
    probe_client_get_state(&pst);
    AegisStats ags;
    aegis_get_stats(&ags);
    FullStats fms;
    full_monitor_get_stats(&fms);

    IdsOpenAlerts open_al;
    ids_get_open_alerts(&open_al);
    IdsAgent ids;
    ids_get_state(&ids);

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"devices\":%d,\"packets\":%llu,\"alerts\":%llu,\"open_alerts\":%d,\"active_flows\":%u,"
             "\"agents_online\":%d,\"probes_online\":%d,\"netflow_running\":%d,"
             "\"aegis_pending\":%d,\"aegis_active\":%d,\"capture_mode\":%d,\"siphon_pkts\":%d}",
             device_count,
             (unsigned long long)ids.total_pkts_processed,
             (unsigned long long)ids.total_alerts,
             open_al.total,
             ids.active_flows,
             ast.connected_agents,
             pst.connected,
             fst.running,
             ags.pending_count,
             ags.active_count,
             full_monitor_get_mode(),
             fms.total);
    web_ws_publish(WS_CH_SYSTEM_METRICS, "system_metrics", payload);
}

static unsigned ws_any_subscribed_mask(void) {
    unsigned m = 0;
    platform_mutex_lock(&g_ws_lock);
    for (int i = 0; i < WS_MAX_CLIENTS; i++) {
        if (g_clients[i].used) m |= g_clients[i].subs;
    }
    platform_mutex_unlock(&g_ws_lock);
    return m;
}

static void *ws_broadcaster_fn(void *arg) {
    (void)arg;
    int tick = 0;
    uint64_t prev_alerts = 0;
    int prev_dev_cnt = -1;
    int prev_aegis_pending = -1, prev_aegis_active = -1;
    uint64_t prev_aegis_triggers = (uint64_t)-1;
    int pkt_cursor = full_monitor_packet_count();

    while (g_ws_run) {
        platform_sleep_ms(200);
        tick++;

        unsigned active_mask = ws_any_subscribed_mask();

        /* 1) WARDEN alerts delta */
        uint64_t cur_alerts = ids_alert_seq();
        if (cur_alerts != prev_alerts) {
            prev_alerts = cur_alerts;
            char p[128];
            snprintf(p, sizeof(p), "{\"total_alerts\":%llu}", (unsigned long long)prev_alerts);
            web_ws_publish(WS_CH_ALERTS, "alerts_updated", p);
        }

        /* 2) AEGIS event delta (including SIMULATE total_triggers updates) */
        if (active_mask & WS_CH_AEGIS_EVENTS) {
            AegisStats ags;
            aegis_get_stats(&ags);
            if (ags.pending_count != prev_aegis_pending ||
                ags.active_count != prev_aegis_active ||
                ags.total_triggers != prev_aegis_triggers) {
                prev_aegis_pending = ags.pending_count;
                prev_aegis_active = ags.active_count;
                prev_aegis_triggers = ags.total_triggers;
                char p[160];
                snprintf(p, sizeof(p), "{\"mode\":\"%s\",\"pending\":%d,\"active\":%d,\"total_triggers\":%llu}",
                         aegis_mode_name(ags.mode), ags.pending_count, ags.active_count,
                         (unsigned long long)ags.total_triggers);
                web_ws_publish(WS_CH_AEGIS_EVENTS, "aegis_events", p);
            }
        }

        /* 3) SIPHON live packet summary delta (only when subscribed; coalesced <= 12/batch) */
        if (active_mask & WS_CH_SIPHON_LIVE) {
            PacketRecord batch_pkts[12];
            int pn = full_monitor_get_new_packets(&pkt_cursor, batch_pkts, 12);
            if (pn > 0) {
                char p[256];
                snprintf(p, sizeof(p), "{\"count\":%d,\"latest_num\":%d,\"latest_proto\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\"}",
                         pn, batch_pkts[pn - 1].packet_number, batch_pkts[pn - 1].protocol,
                         batch_pkts[pn - 1].src_ip, batch_pkts[pn - 1].dst_ip);
                web_ws_publish(WS_CH_SIPHON_LIVE, "siphon_live", p);
            }
        }

        /* 4) ATLAS live host rates / pulses (every 400ms when subscribed) */
        if ((tick % 2) == 0 && (active_mask & WS_CH_ATLAS_PULSES)) {
            AtlasHostRate rates[16];
            int rn = atlas_get_host_rates(rates, 16);
            double tbps = 0.0, tpps = 0.0;
            for (int i = 0; i < rn; i++) {
                tbps += rates[i].bps_in + rates[i].bps_out;
                tpps += rates[i].pps;
            }
            char p[192];
            snprintf(p, sizeof(p), "{\"active_hosts\":%d,\"total_bps\":%.1f,\"total_pps\":%.1f}",
                     rn, tbps, tpps);
            web_ws_publish(WS_CH_ATLAS_PULSES, "atlas_pulses", p);
        }

        /* 5) SONAR scan progress (every 600ms while scanning) */
        if ((tick % 3) == 0 && (active_mask & WS_CH_SONAR_PROGRESS) && portscan_is_running()) {
            PortScanProgress sp;
            portscan_get_progress(&sp);
            char p[160];
            snprintf(p, sizeof(p), "{\"running\":true,\"targets\":%d,\"scanned\":%d,\"total\":%d,\"open\":%d}",
                     sp.targets, sp.ports_scanned, sp.ports_total, sp.open);
            web_ws_publish(WS_CH_SONAR_PROGRESS, "sonar_progress", p);
        }

        /* 6) Devices + System metrics heartbeat every 2 seconds */
        if ((tick % 10) == 0) {
            ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
            int dev_cnt = prev_dev_cnt >= 0 ? prev_dev_cnt : 0;
            if (scan) {
                engine_runtime_get_scan(scan);
                dev_cnt = scan->device_count;
                free(scan);
            }
            if (dev_cnt != prev_dev_cnt) {
                prev_dev_cnt = dev_cnt;
                char p[96];
                snprintf(p, sizeof(p), "{\"device_count\":%d}", prev_dev_cnt);
                web_ws_publish(WS_CH_DEVICES, "devices_updated", p);
            }
            ws_emit_system_metrics(dev_cnt);
        }

        /* Flush coalesced batch per subscribed client */
        time_t now_ts = time(NULL);
        for (int ci = 0; ci < WS_MAX_CLIENTS; ci++) {
            struct mg_connection *conn = NULL;
            AiBuf batch;
            ai_buf_init(&batch);
            uint64_t dropped_now = 0;
            int count = 0;
            int need_auth_check = 0;
            char sid_copy[160] = "";

            platform_mutex_lock(&g_ws_lock);
            if (g_clients[ci].used && !g_clients[ci].closing && g_clients[ci].conn) {
                if (now_ts - g_clients[ci].last_auth_check >= 15) {
                    need_auth_check = 1;
                    g_clients[ci].last_auth_check = now_ts;
                    snprintf(sid_copy, sizeof(sid_copy), "%.159s", g_clients[ci].sid);
                }
                uint64_t latest = g_ring_seq;
                uint64_t start = g_clients[ci].last_seq + 1;
                if (latest >= start) {
                    if (latest - start + 1 > WS_RING_CAP) {
                        uint64_t new_start = latest - WS_RING_CAP + 1;
                        dropped_now = new_start - start;
                        g_clients[ci].dropped += dropped_now;
                        g_total_dropped += dropped_now;
                        start = new_start;
                    }
                    ai_buf_append_str(&batch, "{\"type\":\"batch\",\"events\":[");
                    for (uint64_t s = start; s <= latest; s++) {
                        WsEvent *ev = &g_ring[s % WS_RING_CAP];
                        if (ev->seq != s) continue;
                        if ((ev->channel & g_clients[ci].subs) == 0) continue;
                        if (count > 0) ai_buf_append_char(&batch, ',');
                        ai_buf_append_str(&batch, "{\"seq\":");
                        ai_buf_appendf(&batch, "%llu,\"type\":", (unsigned long long)ev->seq);
                        ai_buf_append_json_str(&batch, ev->type);
                        ai_buf_append_str(&batch, ",\"data\":");
                        ai_buf_append_str(&batch, ev->payload);
                        ai_buf_append_char(&batch, '}');
                        count++;
                    }
                    ai_buf_append_str(&batch, "]");
                    if (dropped_now > 0) {
                        ai_buf_appendf(&batch, ",\"dropped\":%llu", (unsigned long long)dropped_now);
                    }
                    ai_buf_append_char(&batch, '}');
                    g_clients[ci].last_seq = latest;
                }
                if (need_auth_check || ((count > 0 || dropped_now > 0) && batch.data && batch.len > 0)) {
                    conn = g_clients[ci].conn;
                    g_clients[ci].writing = 1;
                }
            }
            platform_mutex_unlock(&g_ws_lock);

            int revoke = 0;
            if (conn && need_auth_check) {
                StorageWebSession sess;
                if (!sid_copy[0] || web_auth_verify_session(sid_copy, &sess) != 0)
                    revoke = 1;
            }
            int write_failed = 0;
            if (conn) {
                mg_lock_connection(conn);
                if (revoke) {
                    mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_CONNECTION_CLOSE, "", 0);
                    write_failed = 1;
                } else if ((count > 0 || dropped_now > 0) && batch.data && batch.len > 0) {
                    int wn = mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, batch.data, batch.len);
                    if (wn <= 0) write_failed = 1;
                }
                mg_unlock_connection(conn);

                platform_mutex_lock(&g_ws_lock);
                g_clients[ci].writing = 0;
                if (write_failed) {
                    g_clients[ci].closing = 1;
                    g_clients[ci].subs = 0;
                }
                platform_mutex_unlock(&g_ws_lock);
            }
            ai_buf_free(&batch);
        }
    }
    return NULL;
}

void web_ws_init(void) {
    ws_lock_ensure();
    platform_mutex_lock(&g_ws_lock);
    memset(g_clients, 0, sizeof(g_clients));
    memset(g_ring, 0, sizeof(g_ring));
    g_ring_seq = 0;
    g_total_dropped = 0;
    g_ws_run = 1;
    platform_mutex_unlock(&g_ws_lock);

    if (!g_ws_thr_live) {
        if (platform_thread_create(&g_ws_thr, ws_broadcaster_fn, NULL) == 0)
            g_ws_thr_live = 1;
    }
}

void web_ws_cleanup(void) {
    g_ws_run = 0;
    if (g_ws_thr_live) {
        platform_thread_join(g_ws_thr);
        g_ws_thr_live = 0;
    }
    if (g_ws_lock_init) {
        platform_mutex_lock(&g_ws_lock);
        memset(g_clients, 0, sizeof(g_clients));
        platform_mutex_unlock(&g_ws_lock);
    }
}

int web_ws_client_count(void) {
    if (!g_ws_lock_init) return 0;
    int n = 0;
    platform_mutex_lock(&g_ws_lock);
    for (int i = 0; i < WS_MAX_CLIENTS; i++)
        if (g_clients[i].used) n++;
    platform_mutex_unlock(&g_ws_lock);
    return n;
}

uint64_t web_ws_dropped_count(void) {
    if (!g_ws_lock_init) return 0;
    platform_mutex_lock(&g_ws_lock);
    uint64_t d = g_total_dropped;
    platform_mutex_unlock(&g_ws_lock);
    return d;
}
