/*
 * web_api_security.c — WARDEN, SIPHON, ATLAS, SONAR, ARBITER, AEGIS & DOSSIER REST APIs
 */
#include "web_internal.h"
#include "web_auth.h"

#include "aegis.h"
#include "app_config.h"
#include "arbiter.h"
#include "arbiter_backend.h"
#include "arbiter_ratelimit.h"
#include "atlas.h"
#include "audit_probe.h"
#include "behavior.h"
#include "cve_db.h"
#include "cve_nvd.h"
#include "feed_update.h"
#include "demo.h"
#include "device_risk.h"
#include "dossier.h"
#include "engine_runtime.h"
#include "filter_engine.h"
#include "flight_rec.h"
#include "object_export.h"
#include "scope_manager.h"
#include "siphon.h"
#include "siphon_replay.h"
#include "siphon_stats.h"
#include "sonar.h"
#include "sonar_import.h"
#include "sonar_yaml.h"
#include "storage.h"
#include "tcp_stream.h"
#include "telemetry_log.h"
#include "threat_intel.h"
#include "tls_decrypt.h"
#include "hands_off.h"
#include "switches.h"
#include "arp_block.h"
#include "warden_verdicts.h"
#include "warden.h"
#include "warden_sig.h"

#include <ctype.h>
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t g_web_pcap_upload_mu = PTHREAD_MUTEX_INITIALIZER;

/* Async background jobs for GeoIP DB download */
static volatile int g_web_dbip_busy = 0;
static char         g_web_dbip_msg[160] = "";
static void *web_dbip_worker(void *arg) {
    (void)arg;
    atlas_download_dbip_lite(g_web_dbip_msg, sizeof(g_web_dbip_msg));
    g_web_dbip_busy = 0;
    return NULL;
}

/* Async background runner for SONAR custom YAML probes */
static volatile int g_web_probes_busy = 0;
static int          g_web_probes_last_findings = 0;
static void *web_sonar_probes_worker(void *arg) {
    (void)arg;
    g_web_probes_last_findings = sonar_yaml_run_all_targets(1200);
    g_web_probes_busy = 0;
    return NULL;
}

static int require_admin(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (!ctx->is_admin) {
        web_send_error(conn, 403, "Admin role required for this action");
        return 0;
    }
    return 1;
}

static int ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    if (!hay || !hay[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void append_hex(AiBuf *b, const unsigned char *data, size_t len, size_t max_bytes) {
    static const char hx[] = "0123456789abcdef";
    if (len > max_bytes) len = max_bytes;
    ai_buf_append_char(b, '"');
    for (size_t i = 0; i < len; i++) {
        char pair[3] = { hx[data[i] >> 4], hx[data[i] & 0x0F], '\0' };
        ai_buf_append(b, pair, 2);
    }
    ai_buf_append_char(b, '"');
}

/* ==================== WARDEN ==================== */

/* Sorts ascending: false alarms & resolved last, then by severity, then newest first. */
static uint32_t alert_urgency_key(const IdsGuiAlert *a, int i) {
    int closed = (a->status == IDS_ALERT_STATUS_FALSEPOS || a->status == IDS_ALERT_STATUS_RESOLVED);
    return (uint32_t)closed << 20 |
           (uint32_t)(ASH_SEV_CRITICAL - ash_sev_parse(a->severity)) << 16 | (uint32_t)(0xFFFF - i);
}

static int cmp_u32(const void *pa, const void *pb) {
    uint32_t a = *(const uint32_t *)pa, b = *(const uint32_t *)pb;
    return (a > b) - (a < b);
}

/* Put on the list of devices that are never touched: what is in force against it ends now. */
static void web_let_go(const char *value) {
    ScanResults *scan = calloc(1, sizeof(*scan));
    if (!scan) return;
    scanner_get_results(scan);
    hands_off_learn(scan);
    for (int i = 0; i < scan->device_count; i++) {
        const Device *d = &scan->devices[i];
        if (strcasecmp(d->mac, value) && strcasecmp(d->ip, value)) continue;
        char err[200];
        arp_block_set(d->ip, d->mac, 0);
        scope_set_redirect(d->ip, 0);
        arbiter_ratelimit_remove(d->ip);
        if (switches_is_cut(d->ip)) switches_release(d->ip, err, sizeof(err));
        ArbiterRule r;
        for (int k = arbiter_rule_count() - 1; k >= 0; k--)
            if (arbiter_get_rule(k, &r) == 0 && !strcmp(r.ip, d->ip)) arbiter_remove_rule(k);
    }
    if (full_monitor_is_on()) scope_capture_refresh(scan, 1);
    free(scan);
}

static int handle_warden(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/warden/alerts") == 0 && strcmp(m, "GET") == 0) {
        char sev_f[24] = "", dir_f[24] = "", q[128] = "";
        web_get_query_param(conn, "severity", sev_f, sizeof(sev_f));
        web_get_query_param(conn, "direction", dir_f, sizeof(dir_f));
        web_get_query_param(conn, "q", q, sizeof(q));
        int scope_only = web_get_query_int(conn, "scope_only", 0);
        char seq_f[24] = "", sort[16] = "";
        web_get_query_param(conn, "seq", seq_f, sizeof(seq_f));
        web_get_query_param(conn, "sort", sort, sizeof(sort));
        const uint64_t only_seq = strtoull(seq_f, NULL, 10);
        const int by_urgency = strcmp(sort, "urgency") == 0;
        int offset = web_get_query_int(conn, "offset", 0);
        int limit = web_get_query_int(conn, "limit", 100);
        if (offset < 0) offset = 0;
        if (limit < 1) limit = 1;
        if (limit > IDS_MAX_GUI_ALERTS) limit = IDS_MAX_GUI_ALERTS;

        IdsGuiAlert *sn = (IdsGuiAlert *)calloc(IDS_MAX_GUI_ALERTS, sizeof(*sn));
        if (!sn) return web_send_error(conn, 500, "OOM");
        int n = ids_get_alerts_snapshot(sn, IDS_MAX_GUI_ALERTS);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"alerts\":[");
        int matched = 0, emitted = 0;
        uint32_t order[IDS_MAX_GUI_ALERTS];
        for (int i = 0; i < n; i++) order[i] = by_urgency ? alert_urgency_key(&sn[i], i) : (uint32_t)i;
        if (by_urgency) qsort(order, (size_t)n, sizeof(order[0]), cmp_u32);
        for (int k = 0; k < n; k++) {
            const int i = by_urgency ? 0xFFFF - (int)(order[k] & 0xFFFF) : (int)order[k];
            const IdsGuiAlert *a = &sn[i];
            if (only_seq && a->alert_seq != only_seq) continue;
            if (scope_only && !scope_has(a->src_ip) && !scope_has(a->dst_ip)) continue;
            if (sev_f[0] && strcasecmp(a->severity, sev_f) != 0) continue;
            if (dir_f[0] && strcasecmp(ids_direction_name(a->direction), dir_f) != 0) continue;
            if (q[0] && !ci_contains(a->sig_name, q) && !ci_contains(a->src_ip, q) &&
                !ci_contains(a->dst_ip, q) && !ci_contains(a->description, q) &&
                !ci_contains(a->mitre_id, q) && !ci_contains(a->mitre_tactic, q)) continue;
            if (matched >= offset && emitted < limit) {
                if (emitted > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "index", i);
                web_jb_kv_uint(&b, &f, "seq", (unsigned long long)a->alert_seq);
                web_jb_kv_str(&b, &f, "timestamp", a->timestamp);
                web_jb_kv_str(&b, &f, "sig_name", a->sig_name);
                web_jb_kv_str(&b, &f, "severity", a->severity);
                web_jb_kv_dbl(&b, &f, "score", a->score);
                web_jb_kv_int(&b, &f, "confidence", a->confidence);
                web_jb_kv_str(&b, &f, "src_ip", a->src_ip);
                web_jb_kv_int(&b, &f, "src_port", a->src_port);
                web_jb_kv_str(&b, &f, "dst_ip", a->dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", a->dst_port);
                web_jb_kv_str(&b, &f, "direction", ids_direction_name(a->direction));
                web_jb_kv_str(&b, &f, "mitre_tactic", a->mitre_tactic);
                web_jb_kv_str(&b, &f, "mitre_id", a->mitre_id);
                web_jb_kv_str(&b, &f, "sensor_id", a->sensor_id);
                web_jb_kv_str(&b, &f, "process_name", a->process_name);
                web_jb_kv_uint(&b, &f, "process_pid", a->process_pid);
                web_jb_kv_str(&b, &f, "username", a->username);
                web_jb_kv_int(&b, &f, "status", a->status);
                web_jb_kv_str(&b, &f, "note", a->note);
                web_jb_kv_str(&b, &f, "description", a->description);
                {
                    const char *ev_base = strrchr(a->evidence_pcap, '/');
                    web_jb_kv_str(&b, &f, "evidence_pcap",
                                  ev_base ? ev_base + 1 : a->evidence_pcap);
                }
                web_jb_kv_uint(&b, &f, "evidence_bits", a->evidence_bits);
                web_jb_kv_str(&b, &f, "fp_reason", a->fp_reason);
                web_jb_kv_bool(&b, &f, "doubtful", ids_alert_doubtful(a));
                web_jb_kv_uint(&b, &f, "repeats", a->repeats);
                web_jb_kv_int(&b, &f, "last_at", (long long)a->last_at);
                ai_buf_append_char(&b, '}');
                emitted++;
            }
            matched++;
        }
        IdsOpenAlerts op;
        ids_get_open_alerts(&op);
        IdsAgent ids;
        ids_get_state(&ids);
        ai_buf_appendf(&b, "],\"open\":{\"critical\":%d,\"high\":%d,\"medium\":%d,\"low\":%d,\"total\":%d,\"hidden\":%d},\"hide_doubtful\":%s",
                       op.critical, op.high, op.medium, op.low, op.total, op.hidden, ids_hides_doubtful() ? "true" : "false");
        ai_buf_appendf(&b, ",\"total\":%d,\"stats\":{\"packets\":%llu,\"alerts\":%llu,\"suppressed\":%llu,\"rules\":%d}}",
                       matched, (unsigned long long)ids.total_pkts_processed,
                       (unsigned long long)ids.total_alerts,
                       (unsigned long long)ids.suppressed_fps,
                       ids.rule_count);
        free(sn);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/alerts") == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ids_purge_alerts();
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.alerts_clear", "*", "", 200);
        return web_send_ok(conn, "Alerts cleared");
    }

    if (strncmp(u, "/api/warden/alerts/", 19) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        const char *id_str = u + 19;
        char *ep = NULL;
        unsigned long long raw_id = strtoull(id_str, &ep, 10);
        if (!id_str[0] || !ep || *ep != '\0')
            return web_send_error(conn, 400, "Invalid alert ID");
        char by[16] = "";
        web_get_query_param(conn, "by", by, sizeof(by));
        int ok = (strcmp(by, "seq") == 0)
                     ? ids_remove_alert_by_seq((uint64_t)raw_id)
                     : ids_remove_alert((int)raw_id);
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.alert_delete", id_str, "", ok ? 200 : 404);
        if (!ok) return web_send_error(conn, 404, "Alert not found");
        return web_send_ok(conn, "Alert deleted");
    }

    if (strncmp(u, "/api/warden/alerts/", 19) == 0 && strcmp(m, "PATCH") == 0) {
        const char *id_str = u + 19;
        char *ep = NULL;
        unsigned long long raw_id = strtoull(id_str, &ep, 10);
        if (!id_str[0] || !ep || *ep != '\0')
            return web_send_error(conn, 400, "Invalid alert ID");
        AiJsonVal *body = web_read_json(conn, 8192);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        char by[16] = "";
        web_get_query_param(conn, "by", by, sizeof(by));
        int use_seq = (strcmp(by, "seq") == 0);
        int updated = 0;
        int bad_status = 0;
        int st_val = -1;
        const AiJsonVal *st_field = ai_json_obj_get(body, "status");
        if (st_field) {
            st_val = ai_json_obj_int(body, "status", -1);
            if (st_val < 0) {
                const char *st_s = ai_json_obj_str(body, "status");
                if (st_s && st_s[0]) {
                    if (strcasecmp(st_s, "new") == 0) st_val = IDS_ALERT_STATUS_NEW;
                    else if (strcasecmp(st_s, "reviewing") == 0) st_val = IDS_ALERT_STATUS_REVIEWING;
                    else if (strcasecmp(st_s, "ack") == 0 || strcasecmp(st_s, "acknowledged") == 0) st_val = IDS_ALERT_STATUS_ACK;
                    else if (strcasecmp(st_s, "false_positive") == 0 || strcasecmp(st_s, "falsepos") == 0 || strcasecmp(st_s, "fp") == 0) st_val = IDS_ALERT_STATUS_FALSEPOS;
                    else if (strcasecmp(st_s, "resolved") == 0 || strcasecmp(st_s, "closed") == 0) st_val = IDS_ALERT_STATUS_RESOLVED;
                }
            }
            if (st_val < IDS_ALERT_STATUS_NEW || st_val > IDS_ALERT_STATUS_RESOLVED) {
                bad_status = 1;
            } else {
                updated |= use_seq ? ids_set_alert_status_by_seq((uint64_t)raw_id, st_val)
                                   : ids_set_alert_status((int)raw_id, st_val);
            }
        }
        const char *note = ai_json_obj_str(body, "note");
        if (!bad_status && note) {
            updated |= use_seq ? ids_set_alert_note_by_seq((uint64_t)raw_id, note)
                               : ids_set_alert_note((int)raw_id, note);
        }
        int want_suppress = ai_json_obj_bool(body, "suppress", 0);
        char sup_sig[64] = "", sup_ip[46] = "";
        if (!bad_status && updated && want_suppress && st_val == IDS_ALERT_STATUS_FALSEPOS && ctx->is_admin) {
            IdsGuiAlert *sn = (IdsGuiAlert *)calloc(IDS_MAX_GUI_ALERTS, sizeof(*sn));
            if (sn) {
                int n = ids_get_alerts_snapshot(sn, IDS_MAX_GUI_ALERTS);
                for (int i = 0; i < n; i++) {
                    if ((use_seq && sn[i].alert_seq == (uint64_t)raw_id) ||
                        (!use_seq && i == (int)raw_id)) {
                        snprintf(sup_sig, sizeof(sup_sig), "%s", sn[i].sig_name);
                        snprintf(sup_ip, sizeof(sup_ip), "%s", sn[i].src_ip);
                        break;
                    }
                }
                free(sn);
            }
        }
        ai_json_free(body);
        if (bad_status) return web_send_error(conn, 400, "Invalid triage status (must be 0..4)");
        if (sup_sig[0] || sup_ip[0]) {
            ids_suppress_add(sup_sig, sup_ip, "", "Marked False Positive via triage");
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.alert_triage", id_str, "", updated ? 200 : 404);
        if (!updated) return web_send_error(conn, 404, "Alert not found");
        return web_send_ok(conn, "Alert updated");
    }

    if (strcmp(u, "/api/warden/doubtful") == 0 && strcmp(m, "PUT") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 1024);
        const int hide = ai_json_obj_bool(body, "hide", 1);
        ai_json_free(body);
        ids_hide_doubtful(hide);
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.hide_doubtful", hide ? "on" : "off", "", 200);
        return web_send_ok(conn, hide ? "Alerts that are probably false are hidden" : "All alerts are shown");
    }

    if (strcmp(u, "/api/warden/verdicts") == 0) {
        if (strcmp(m, "GET") == 0) {
            Verdict *v = calloc(VERDICTS_MAX, sizeof(*v));
            const int n = v ? verdicts_list(v, VERDICTS_MAX) : 0;
            AiBuf b;
            ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"verdicts\":[");
            for (int i = 0; i < n; i++) {
                int f = 1;
                ai_buf_append_str(&b, i ? ",{" : "{");
                web_jb_kv_str(&b, &f, "sig", v[i].sig);
                web_jb_kv_str(&b, &f, "who", v[i].who);
                web_jb_kv_str(&b, &f, "severity", ash_sev_canonical((AshSeverity)v[i].severity));
                web_jb_kv_int(&b, &f, "since", (long long)v[i].since);
                web_jb_kv_int(&b, &f, "until", (long long)v[i].since + VERDICT_DAYS * 86400);
                web_jb_kv_uint(&b, &f, "held", v[i].held);
                web_jb_kv_int(&b, &f, "last", (long long)v[i].last);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            free(v);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            char sig[64] = "", who[46] = "";
            web_get_query_param(conn, "sig", sig, sizeof(sig));
            web_get_query_param(conn, "who", who, sizeof(who));
            const int gone = verdicts_forget(sig, who);
            web_auth_audit(&ctx->session, ctx->client_ip, "warden.verdict_forget", sig, who, gone ? 200 : 404);
            return gone ? web_send_ok(conn, "WARDEN raises this alert again") : web_send_error(conn, 404, "That is not on the list any more");
        }
    }

    if (strcmp(u, "/api/warden/suppress") == 0) {
        if (strcmp(m, "GET") == 0) {
            IdsSuppressRule *rules = (IdsSuppressRule *)calloc(512, sizeof(*rules));
            int n = rules ? ids_suppress_list(rules, 512) : 0;
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"rules\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "id", rules[i].id);
                web_jb_kv_str(&b, &f, "sig_pattern", rules[i].sig_pattern);
                web_jb_kv_str(&b, &f, "host_ip", rules[i].host_ip);
                web_jb_kv_str(&b, &f, "extra", rules[i].extra);
                web_jb_kv_str(&b, &f, "reason", rules[i].reason);
                web_jb_kv_int(&b, &f, "created_at", (long long)rules[i].created_at);
                web_jb_kv_int(&b, &f, "expires_at", (long long)rules[i].expires_at);
                ai_buf_append_char(&b, '}');
            }
            free(rules);
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *sig = ai_json_obj_str(body, "sig_pattern");
            const char *hip = ai_json_obj_str(body, "host_ip");
            const char *ext = ai_json_obj_str(body, "extra");
            const char *rsn = ai_json_obj_str(body, "reason");
            int ttl_sec = ai_json_obj_int(body, "ttl_sec", 0);
            int ttl_hours = ai_json_obj_int(body, "ttl_hours", 0);
            if (ttl_sec <= 0 && ttl_hours > 0) ttl_sec = ttl_hours * 3600;
            int has_sig = (sig && sig[0] != '\0');
            int has_hip = (hip && hip[0] != '\0');
            int has_ext = (ext && ext[0] != '\0');
            if (!has_sig && !has_hip && !has_ext) {
                ai_json_free(body);
                return web_send_error(conn, 400, "At least one match field (sig_pattern, host_ip, or extra) is required");
            }
            char sig_cp[128] = "";
            if (sig) snprintf(sig_cp, sizeof(sig_cp), "%.127s", sig);
            long long id = ids_suppress_add_ttl(sig ? sig : "", hip ? hip : "", ext ? ext : "", rsn ? rsn : "", ttl_sec);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "warden.suppress_add", sig_cp, "", id > 0 ? 200 : 400);
            if (id <= 0) return web_send_error(conn, 400, "Failed to add suppression rule");
            AiBuf b; ai_buf_init(&b);
            ai_buf_appendf(&b, "{\"ok\":true,\"id\":%lld,\"message\":\"Suppression rule added\"}", id);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
    }

    if (strncmp(u, "/api/warden/suppress/", 21) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        char *ep = NULL;
        long long id = strtoll(u + 21, &ep, 10);
        if (!ep || *ep != '\0' || id <= 0)
            return web_send_error(conn, 400, "Invalid suppression rule ID");
        int rc = ids_suppress_remove(id);
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.suppress_del", u + 21, "", rc == 0 ? 200 : 404);
        if (rc != 0) return web_send_error(conn, 404, "Suppression rule not found");
        return web_send_ok(conn, "Suppression removed");
    }

    if (strcmp(u, "/api/warden/risky-devices/reset") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ids_clear_host_data();
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.risky_reset", "*", "", 200);
        return web_send_ok(conn, "Host threat scores reset");
    }

    if (strcmp(u, "/api/warden/risky-devices") == 0 && strcmp(m, "GET") == 0) {
        IdsHostThreatSnapshot *hts = (IdsHostThreatSnapshot *)calloc(1, sizeof(*hts));
        IdsIncident *incs = (IdsIncident *)calloc(IDS_MAX_INCIDENTS, sizeof(*incs));
        if (!hts || !incs) { free(hts); free(incs); return web_send_error(conn, 500, "OOM"); }
        ids_get_host_threat_snapshot(hts);
        int inc_n = ids_get_incidents_snapshot(incs, 100);
        ScanResults *scan = calloc(1, sizeof(*scan));
        DeviceRisk *risks = calloc(MAX_DEVICES, sizeof(*risks));
        if (scan && risks) {
            engine_runtime_get_scan(scan);
            device_risk_table(scan, risks);
        }
        int at_risk = 0;
        for (int i = 0; i < hts->count; i++) {
            const IdsHostThreat *h = &hts->hosts[i];
            int matched_dev = 0;
            for (int d = 0; scan && risks && d < scan->device_count; d++) {
                if (strcmp(scan->devices[d].ip, h->ip) == 0) {
                    if (risks[d].grade >= DOSSIER_RISK_MEDIUM) at_risk++;
                    matched_dev = 1;
                    break;
                }
            }
            if (!matched_dev) {
                DeviceRiskInput din = {0};
                din.attack_score = (int)h->attack_score;
                din.ids_flags = h->flags;
                din.traffic_seen = 1;
                DeviceRisk dr = {0};
                device_risk_score(&din, &dr);
                if (dr.grade >= DOSSIER_RISK_MEDIUM || h->victim_score >= 15) at_risk++;
            }
        }

        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"host_count\":%d,\"at_risk\":%d,\"hosts\":[", hts->active_hosts, at_risk);
        for (int i = 0; i < hts->count && i < 200; i++) {      /* sorted: the most relevant first */
            const IdsHostThreat *h = &hts->hosts[i];
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "ip", h->ip);
            web_jb_kv_str(&b, &f, "hostname", h->hostname);
            web_jb_kv_uint(&b, &f, "attack_score", h->attack_score);
            web_jb_kv_uint(&b, &f, "victim_score", h->victim_score);
            int matched_dev = 0;
            for (int d = 0; scan && risks && d < scan->device_count; d++)
                if (strcmp(scan->devices[d].ip, h->ip) == 0) {
                    web_jb_kv_int(&b, &f, "risk", risks[d].total);
                    web_jb_kv_str(&b, &f, "risk_label", dossier_risk_label(risks[d].grade));
                    matched_dev = 1;
                    break;
                }
            if (!matched_dev) {
                DeviceRiskInput din = {0};
                din.attack_score = (int)h->attack_score;
                din.ids_flags = h->flags;
                din.traffic_seen = 1;
                DeviceRisk dr = {0};
                device_risk_score(&din, &dr);
                web_jb_kv_int(&b, &f, "risk", dr.total);
                web_jb_kv_str(&b, &f, "risk_label", dossier_risk_label(dr.grade));
            }
            web_jb_kv_uint(&b, &f, "flags", h->flags);
            web_jb_kv_str(&b, &f, "status", h->status);
            web_jb_kv_uint(&b, &f, "sent_pkts", (unsigned long long)h->total_sent);
            web_jb_kv_uint(&b, &f, "recv_pkts", (unsigned long long)h->total_recv);
            web_jb_kv_uint(&b, &f, "unique_ips", h->unique_target_ips);
            web_jb_kv_uint(&b, &f, "unique_ports", h->unique_target_ports);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"incidents\":[");
        for (int i = 0; i < inc_n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "attacker_ip", incs[i].attacker_ip);
            web_jb_kv_str(&b, &f, "victim_ip", incs[i].victim_ip);
            web_jb_kv_uint(&b, &f, "alert_count", incs[i].alert_count);
            web_jb_kv_int(&b, &f, "killchain", incs[i].killchain);
            web_jb_kv_str(&b, &f, "worst_severity", incs[i].worst_severity);
            web_jb_kv_dbl(&b, &f, "max_score", incs[i].max_score);
            web_jb_kv_str(&b, &f, "last_sig", incs[i].last_sig);
            web_jb_kv_int(&b, &f, "last_seen", (long long)incs[i].last_seen);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(hts);
        free(incs);
        free(scan);
        free(risks);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/traffic-log") == 0 && strcmp(m, "GET") == 0) {
        char kind[24] = "flows", q[512] = "";
        web_get_query_param(conn, "type", kind, sizeof(kind));
        web_get_query_param(conn, "q", q, sizeof(q));
        int limit = web_get_query_int(conn, "limit", 120);
        int use_archive = web_get_query_int(conn, "archive", 0);
        int days = web_get_query_int(conn, "days", 7);
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;

        TelemetryStats tst;
        telemetry_get_stats(&tst);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"type\":");
        ai_buf_append_json_str(&b, kind);
        ai_buf_appendf(&b, ",\"archive\":%s,\"days\":%d,\"counts\":{\"flows\":%d,\"dns\":%d,\"tls\":%d,\"http\":%d,\"smb\":%d},\"items\":[",
                       use_archive ? "true" : "false", days,
                       tst.flow_count, tst.dns_count, tst.tls_count, tst.http_count, tst.smb_count);

        if (use_archive) {
            const char *ak = NULL;
            if (strcmp(kind, "flows") == 0) ak = "flow";
            else if (strcmp(kind, "dns") == 0 || strcmp(kind, "tls") == 0 ||
                     strcmp(kind, "http") == 0 || strcmp(kind, "smb") == 0) ak = kind;
            TelArchiveHit *arr = (TelArchiveHit *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_search_archive(q, days, ak, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "ts", (long long)arr[i].ts);
                web_jb_kv_int(&b, &f, "last_seen", (long long)arr[i].ts);
                web_jb_kv_str(&b, &f, "kind", arr[i].kind);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_int(&b, &f, "src_port", arr[i].src_port);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", arr[i].dst_port);
                web_jb_kv_int(&b, &f, "proto", arr[i].proto);
                web_jb_kv_str(&b, &f, "direction", ids_direction_name(arr[i].direction));
                web_jb_kv_uint(&b, &f, "packets", (unsigned long long)arr[i].packets);
                web_jb_kv_uint(&b, &f, "bytes", (unsigned long long)arr[i].bytes);
                web_jb_kv_str(&b, &f, "domain", arr[i].domain);
                web_jb_kv_str(&b, &f, "query", arr[i].domain);
                web_jb_kv_str(&b, &f, "sni", arr[i].domain);
                web_jb_kv_str(&b, &f, "host", arr[i].domain);
                web_jb_kv_str(&b, &f, "ja3", arr[i].ja3);
                web_jb_kv_str(&b, &f, "ja4", arr[i].ja4);
                web_jb_kv_str(&b, &f, "process_name", arr[i].proc);
                web_jb_kv_str(&b, &f, "source", arr[i].source);
                web_jb_kv_str(&b, &f, "detail", arr[i].summary);
                web_jb_kv_bool(&b, &f, "ti_hit", arr[i].ti_hit);
                web_jb_kv_bool(&b, &f, "dga_suspect", arr[i].dga_suspect);
                /* Parse structured fields from archive summary for DNS/HTTP/SMB */
                if (strcmp(arr[i].kind, "dns") == 0) {
                    char qt[16] = "", rc_s[24] = "";
                    const char *sp = strchr(arr[i].summary, ' ');
                    if (sp && (size_t)(sp - arr[i].summary) < sizeof(qt)) {
                        memcpy(qt, arr[i].summary, (size_t)(sp - arr[i].summary));
                        qt[sp - arr[i].summary] = '\0';
                    }
                    const char *lp = strrchr(arr[i].summary, '(');
                    const char *rp = lp ? strchr(lp + 1, ')') : NULL;
                    if (lp && rp && (size_t)(rp - lp - 1) < sizeof(rc_s)) {
                        memcpy(rc_s, lp + 1, (size_t)(rp - lp - 1));
                        rc_s[rp - lp - 1] = '\0';
                    }
                    if (qt[0]) web_jb_kv_str(&b, &f, "qtype", qt);
                    if (rc_s[0]) web_jb_kv_str(&b, &f, "rcode", rc_s);
                } else if (strcmp(arr[i].kind, "http") == 0) {
                    char hm[16] = "", hu[160] = "";
                    int hst = 0;
                    const char *sp = strchr(arr[i].summary, ' ');
                    if (sp && (size_t)(sp - arr[i].summary) < sizeof(hm)) {
                        memcpy(hm, arr[i].summary, (size_t)(sp - arr[i].summary));
                        hm[sp - arr[i].summary] = '\0';
                        const char *u0 = sp + 1;
                        size_t dlen = strlen(arr[i].domain);
                        if (dlen > 0 && strncmp(u0, arr[i].domain, dlen) == 0) u0 += dlen;
                        const char *lp = strrchr(u0, '(');
                        if (lp) hst = atoi(lp + 1);
                        const char *ue = (lp && lp > u0 && lp[-1] == ' ') ? (lp - 1) : (u0 + strlen(u0));
                        size_t ul = (size_t)(ue - u0);
                        if (ul >= sizeof(hu)) ul = sizeof(hu) - 1;
                        memcpy(hu, u0, ul);
                        hu[ul] = '\0';
                    }
                    if (hm[0]) web_jb_kv_str(&b, &f, "method", hm);
                    if (hu[0]) web_jb_kv_str(&b, &f, "uri", hu);
                    if (hst > 0) web_jb_kv_int(&b, &f, "status_code", hst);
                } else if (strcmp(arr[i].kind, "smb") == 0) {
                    char svc[32] = "";
                    const char *sp = strchr(arr[i].summary, ' ');
                    size_t sl = sp ? (size_t)(sp - arr[i].summary) : strlen(arr[i].summary);
                    if (sl >= sizeof(svc)) sl = sizeof(svc) - 1;
                    memcpy(svc, arr[i].summary, sl);
                    svc[sl] = '\0';
                    if (svc[0]) web_jb_kv_str(&b, &f, "service", svc);
                }
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        } else if (strcmp(kind, "dns") == 0) {
            TelDnsEntry *arr = (TelDnsEntry *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_get_dns(q, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "ts", (long long)arr[i].ts);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_str(&b, &f, "query", arr[i].query);
                web_jb_kv_str(&b, &f, "qtype", arr[i].qtype);
                web_jb_kv_str(&b, &f, "rcode", arr[i].rcode);
                web_jb_kv_str(&b, &f, "answers", arr[i].answers);
                web_jb_kv_int(&b, &f, "min_ttl", (long long)arr[i].min_ttl);
                web_jb_kv_bool(&b, &f, "dga_suspect", arr[i].dga_suspect);
                web_jb_kv_bool(&b, &f, "ti_hit", arr[i].ti_hit);
                web_jb_kv_str(&b, &f, "process_name", arr[i].process_name);
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        } else if (strcmp(kind, "tls") == 0) {
            TelTlsEntry *arr = (TelTlsEntry *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_get_tls(q, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "ts", (long long)arr[i].ts);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", arr[i].dst_port);
                web_jb_kv_str(&b, &f, "sni", arr[i].sni);
                web_jb_kv_str(&b, &f, "ja3", arr[i].ja3);
                web_jb_kv_str(&b, &f, "ja4", arr[i].ja4);
                web_jb_kv_str(&b, &f, "ja3s", arr[i].ja3s);
                web_jb_kv_str(&b, &f, "ja4s", arr[i].ja4s);
                web_jb_kv_str(&b, &f, "ja4x", arr[i].ja4x);
                web_jb_kv_str(&b, &f, "cert_note", arr[i].cert_note);
                web_jb_kv_bool(&b, &f, "ti_hit", arr[i].ti_hit);
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        } else if (strcmp(kind, "http") == 0) {
            TelHttpEntry *arr = (TelHttpEntry *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_get_http(q, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "ts", (long long)arr[i].ts);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", arr[i].dst_port);
                web_jb_kv_str(&b, &f, "method", arr[i].method);
                web_jb_kv_str(&b, &f, "host", arr[i].host);
                web_jb_kv_str(&b, &f, "uri", arr[i].uri);
                web_jb_kv_str(&b, &f, "user_agent", arr[i].user_agent);
                web_jb_kv_str(&b, &f, "ja4h", arr[i].ja4h);
                web_jb_kv_int(&b, &f, "status_code", arr[i].status_code);
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        } else if (strcmp(kind, "smb") == 0) {
            TelSmbEntry *arr = (TelSmbEntry *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_get_smb(q, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "ts", (long long)arr[i].ts);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", arr[i].dst_port);
                web_jb_kv_str(&b, &f, "service", arr[i].service);
                web_jb_kv_str(&b, &f, "detail", arr[i].detail);
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        } else {
            TelFlowEntry *arr = (TelFlowEntry *)calloc((size_t)limit, sizeof(*arr));
            int n = arr ? telemetry_get_flows(q, arr, limit) : 0;
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "last_seen", (long long)arr[i].last_seen);
                web_jb_kv_str(&b, &f, "src_ip", arr[i].src_ip);
                web_jb_kv_int(&b, &f, "src_port", arr[i].src_port);
                web_jb_kv_str(&b, &f, "dst_ip", arr[i].dst_ip);
                web_jb_kv_int(&b, &f, "dst_port", arr[i].dst_port);
                web_jb_kv_int(&b, &f, "proto", arr[i].proto);
                web_jb_kv_str(&b, &f, "direction", ids_direction_name(arr[i].direction));
                web_jb_kv_uint(&b, &f, "packets", (unsigned long long)arr[i].packets);
                web_jb_kv_uint(&b, &f, "bytes", (unsigned long long)arr[i].bytes);
                web_jb_kv_str(&b, &f, "source", arr[i].source);
                web_jb_kv_str(&b, &f, "process_name", arr[i].process_name);
                web_jb_kv_bool(&b, &f, "ti_hit", arr[i].ti_hit);
                ai_buf_append_char(&b, '}');
            }
            free(arr);
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/traffic-log/pivot") == 0 && strcmp(m, "GET") == 0) {
        char kind[24] = "ip", val[160] = "";
        web_get_query_param(conn, "kind", kind, sizeof(kind));
        web_get_query_param(conn, "value", val, sizeof(val));
        int days = web_get_query_int(conn, "days", 7);
        if (!val[0]) return web_send_error(conn, 400, "value parameter is required");
        TelPivotHost hosts[64];
        int n = telemetry_pivot_hunt(kind, val, days, hosts, 64);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ok\":true,\"kind\":");
        ai_buf_append_json_str(&b, kind);
        ai_buf_append_str(&b, ",\"value\":");
        ai_buf_append_json_str(&b, val);
        ai_buf_append_str(&b, ",\"hosts\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "host_ip", hosts[i].host_ip);
            web_jb_kv_int(&b, &f, "first_seen", (long long)hosts[i].first_seen);
            web_jb_kv_int(&b, &f, "last_seen", (long long)hosts[i].last_seen);
            web_jb_kv_uint(&b, &f, "hit_count", (unsigned long long)hosts[i].hit_count);
            web_jb_kv_uint(&b, &f, "total_bytes", (unsigned long long)hosts[i].total_bytes);
            web_jb_kv_str(&b, &f, "protocols", hosts[i].protocols);
            web_jb_kv_str(&b, &f, "sample_detail", hosts[i].sample_detail);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/intel/sync") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        threat_intel_sync_async(0);
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.intel_sync", "feeds", "", 200);
        return web_send_ok(conn, "Threat intelligence sync started");
    }

    if (strcmp(u, "/api/warden/rules/list") == 0 && strcmp(m, "GET") == 0) {
        char q[128] = "";
        web_get_query_param(conn, "q", q, sizeof(q));
        int offset = web_get_query_int(conn, "offset", 0);
        int limit  = web_get_query_int(conn, "limit", 100);
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;
        WsRuleSummary *rows = (WsRuleSummary *)calloc((size_t)limit, sizeof(WsRuleSummary));
        if (!rows) return web_send_error(conn, 500, "Out of memory");
        int total = 0;
        int n = wardensig_ext_rule_list(rows, limit, offset, q[0] ? q : NULL, &total);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"total\":%d,\"offset\":%d,\"limit\":%d,\"rules\":[", total, offset, limit);
        for (int i = 0; i < n; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "sid", (long long)rows[i].sid);
            web_jb_kv_str(&b, &f, "sig", rows[i].sig);
            web_jb_kv_str(&b, &f, "severity", rows[i].sev);
            web_jb_kv_str(&b, &f, "mitre_tactic", rows[i].mitre_tactic);
            web_jb_kv_str(&b, &f, "mitre_id", rows[i].mitre_id);
            web_jb_kv_bool(&b, &f, "enabled", rows[i].enabled);
            web_jb_kv_int(&b, &f, "hits", (long long)rows[i].hits);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(rows);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/warden/rules/", 18) == 0 && strcmp(u, "/api/warden/rules/test") != 0 &&
        (strcmp(m, "PATCH") == 0 || strcmp(m, "PUT") == 0)) {
        if (!require_admin(conn, ctx)) return 403;
        uint32_t sid = (uint32_t)strtoul(u + 18, NULL, 10);
        if (sid == 0) return web_send_error(conn, 400, "Valid numeric SID required");
        AiJsonVal *body = web_read_json(conn, 4096);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        int rc_op = 0;
        const AiJsonVal *en = ai_json_obj_get(body, "enabled");
        if (en && en->type == AI_JSON_BOOL) {
            if (wardensig_ext_rule_set_enabled(sid, en->u.b ? 1 : 0) != 0) rc_op = -1;
        }
        const char *sev = ai_json_obj_str(body, "severity");
        if (sev && sev[0]) {
            if (wardensig_ext_rule_set_severity(sid, sev) != 0) rc_op = -1;
        }
        ai_json_free(body);
        if (rc_op != 0) return web_send_error(conn, 404, "SID not found");
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.rule_update", u + 18, "", 200);
        return web_send_json(conn, 200, "{\"ok\":true}");
    }

    if (strcmp(u, "/api/warden/rules/test") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, WEB_MAX_UPLOAD_DOC);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *rule_line = ai_json_obj_str(body, "rule");
        const char *sample = ai_json_obj_str(body, "sample");
        int sport = (int)ai_json_obj_int(body, "src_port", 54321);
        int dport = (int)ai_json_obj_int(body, "dst_port", 80);
        int proto = (int)ai_json_obj_int(body, "proto", 6);
        int matched = 0;
        char err[160] = "";
        int rc_dry = wardensig_ext_rule_test_dryrun(
            rule_line, (const uint8_t *)(sample ? sample : ""),
            sample ? (int)strlen(sample) : 0,
            (uint16_t)sport, (uint16_t)dport, (uint8_t)proto,
            &matched, err, sizeof(err));
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.rule_test", "suricata_rule", "", rc_dry == 0 ? 200 : 400);
        ai_json_free(body);
        if (rc_dry != 0) return web_send_error(conn, 400, err[0] ? err : "Rule parse error");
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"matched\":%s}", matched ? "true" : "false");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/rules") == 0) {
        if (strcmp(m, "GET") == 0) {
            ThreatIntelStats tis;
            threat_intel_get_stats(&tis);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "ext_rules_loaded", wardensig_ext_rule_count());
            web_jb_kv_int(&b, &f, "ext_rules_skipped", wardensig_ext_rule_skipped_count());
            web_jb_kv_int(&b, &f, "ioc_count", wardensig_ioc_count());
            web_jb_kv_int(&b, &f, "ti_ips", tis.ip_count);
            web_jb_kv_int(&b, &f, "ti_cidrs", tis.cidr_count);
            web_jb_kv_int(&b, &f, "ti_domains", tis.domain_count);
            web_jb_kv_int(&b, &f, "ti_ja3", tis.ja3_count);
            web_jb_kv_int(&b, &f, "ti_ja3s", tis.ja3s_count);
            web_jb_kv_bool(&b, &f, "ti_syncing", tis.syncing);
            web_jb_kv_str(&b, &f, "ti_status", tis.status);
            web_jb_kv_bool(&b, &f, "auto_update", ash_settings_get_int(FEED_UPDATE_SETTING, 1));
            ai_buf_append_str(&b, ",\"feeds\":[");
            for (int i = 0; i < TI_FEED_COUNT; i++) {
                static const char *const states[] = {"waiting", "ok", "failed", "needs_key", "off"};
                const ThreatIntelFeed *fd = &tis.feeds[i];
                if (i) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int ff = 1;
                web_jb_kv_str(&b, &ff, "name", fd->name);
                web_jb_kv_str(&b, &ff, "state", states[fd->state]);
                web_jb_kv_int(&b, &ff, "entries", i == TI_FEED_ET_RULES ? wardensig_ext_rule_count() : fd->entries);
                web_jb_kv_int(&b, &ff, "updated", (long long)fd->updated);
                web_jb_kv_str(&b, &ff, "error", fd->error);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_char(&b, ']');
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, WEB_MAX_UPLOAD_DOC);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *fname = ai_json_obj_str(body, "filename");
            const char *content = ai_json_obj_str(body, "content");
            if (!fname || !web_valid_filename(fname) || !content || !content[0]) {
                ai_json_free(body);
                return web_send_error(conn, 400, "Valid filename and non-empty rules content required");
            }
            /* Validate allowed rule file extensions */
            size_t flen = strlen(fname);
            int ext_ok = (flen > 6 && strcasecmp(fname + flen - 6, ".rules") == 0) ||
                         (flen > 4 && strcasecmp(fname + flen - 4, ".rls") == 0) ||
                         (flen > 4 && strcasecmp(fname + flen - 4, ".txt") == 0) ||
                         (flen > 5 && strcasecmp(fname + flen - 5, ".conf") == 0);
            if (!ext_ok) {
                ai_json_free(body);
                return web_send_error(conn, 400, "Rule filename must end with .rules, .rls, .txt, or .conf");
            }
            /* Line-by-line dry-run syntax validation before persisting */
            int valid_lines = 0;
            int line_no = 0;
            int first_err_line = 0;
            char first_err_msg[128] = "";
            const char *lp = content;
            while (*lp) {
                line_no++;
                const char *nl = strchr(lp, '\n');
                size_t llen = nl ? (size_t)(nl - lp) : strlen(lp);
                const char *s = lp;
                const char *e = lp + llen;
                while (s < e && (*s == ' ' || *s == '\t' || *s == '\r')) s++;
                while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) e--;
                if (s < e && *s != '#') {
                    size_t slen = (size_t)(e - s);
                    int act_ok = (slen > 6 && strncasecmp(s, "alert ", 6) == 0) ||
                                 (slen > 5 && strncasecmp(s, "drop ", 5) == 0) ||
                                 (slen > 7 && strncasecmp(s, "reject ", 7) == 0) ||
                                 (slen > 5 && strncasecmp(s, "pass ", 5) == 0);
                    const char *op = memchr(s, '(', slen);
                    const char *cp = (op && e[-1] == ')') ? (e - 1) : NULL;
                    if (!act_ok) {
                        if (!first_err_line) {
                            first_err_line = line_no;
                            snprintf(first_err_msg, sizeof(first_err_msg),
                                     "Syntax error on line %d: expected alert/drop/reject/pass action", line_no);
                        }
                    } else if (!op || !cp || cp <= op + 1) {
                        if (!first_err_line) {
                            first_err_line = line_no;
                            snprintf(first_err_msg, sizeof(first_err_msg),
                                     "Syntax error on line %d: missing rule options block (...)", line_no);
                        }
                    } else {
                        valid_lines++;
                    }
                }
                if (!nl) break;
                lp = nl + 1;
            }
            if (first_err_line > 0 || valid_lines == 0) {
                ai_json_free(body);
                return web_send_error(conn, 400,
                    first_err_msg[0] ? first_err_msg
                                     : "No valid Suricata rule lines found (expected alert/drop/reject/pass)");
            }
            char rdir[448], fpath[512], tmppath[528];
            if (ash_config_path("rules", rdir, sizeof(rdir)) != 0) {
                ai_json_free(body);
                return web_send_error(conn, 500, "Config dir unavailable");
            }
            ash_ensure_dir(rdir, 0700);
            snprintf(fpath, sizeof(fpath), "%s/%s", rdir, fname);
            snprintf(tmppath, sizeof(tmppath), "%s/.%s.tmp", rdir, fname);
            FILE *f = fopen(tmppath, "wb");
            if (!f) { ai_json_free(body); return web_send_error(conn, 500, "Write failed"); }
            size_t clen = strlen(content);
            int w_ok = (fwrite(content, 1, clen, f) == clen);
            fclose(f);
            if (!w_ok || rename(tmppath, fpath) != 0) {
                unlink(tmppath);
                ai_json_free(body);
                return web_send_error(conn, 500, "Failed saving rule file");
            }
            /* Rebuild Aho-Corasick automaton + update g_ids.rule_count atomically */
            int total_rules = ids_rules_reload();
            int ext_loaded  = wardensig_ext_rule_count();
            int ext_skipped = wardensig_ext_rule_skipped_count();
            char fname_copy[128];
            snprintf(fname_copy, sizeof(fname_copy), "%s", fname);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "warden.rules_upload", fname_copy, "", 200);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"ok\":true,\"filename\":");
            ai_buf_append_json_str(&b, fname_copy);
            ai_buf_appendf(&b, ",\"ext_rules_loaded\":%d,\"ext_rules_skipped\":%d,\"total_rules\":%d,"
                           "\"message\":\"Suricata rules uploaded and Aho-Corasick reloaded\"}",
                           ext_loaded, ext_skipped, total_rules);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
    }

    if (strcmp(u, "/api/warden/tuning") == 0) {
        if (strcmp(m, "GET") == 0) {
            BehaviorStats bst;
            behavior_get_stats(&bst);
            int learn_sec = 86400, min_samp = 5;
            uint64_t min_exfil_b = 10ULL * 1024ULL * 1024ULL;
            behavior_get_params(&learn_sec, &min_samp, &min_exfil_b);

            int idle_gap = 0, max_win = 0, min_span = 0, long_thr = 0;
            ids_get_scan_window_params(&idle_gap, &max_win, &min_span, &long_thr);

            AiBuf b; ai_buf_init(&b);
            ai_buf_appendf(&b,
                "{\"behavior\":{\"ready\":%s,\"profiled_hosts\":%d,\"learned_edges\":%d,"
                "\"anomalies_raised\":%llu,\"learning_sec\":%d,\"min_samples\":%d,\"min_exfil_mb\":%llu},"
                "\"scan_window\":{\"idle_gap_sec\":%d,\"max_window_sec\":%d,\"min_span_sec\":%d,\"long_unique_thr\":%d}}",
                bst.ready ? "true" : "false",
                bst.profiled_hosts, bst.learned_edges,
                (unsigned long long)bst.anomalies_raised,
                learn_sec, min_samp,
                (unsigned long long)(min_exfil_b / (1024ULL * 1024ULL)),
                idle_gap, max_win, min_span, long_thr);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");

            const AiJsonVal *beh = ai_json_obj_get(body, "behavior");
            if (beh && beh->type == AI_JSON_OBJECT) {
                int lsec = ai_json_obj_int(beh, "learning_sec", -1);
                int msmp = ai_json_obj_int(beh, "min_samples", 0);
                int exmb = ai_json_obj_int(beh, "min_exfil_mb", 0);
                if (lsec > 604800) lsec = 604800;
                if (msmp > 500) msmp = 500;
                if (exmb > 10240) exmb = 10240;
                uint64_t exb = exmb > 0 ? (uint64_t)exmb * 1024ULL * 1024ULL : 0ULL;
                behavior_set_params(lsec, msmp, exb);
                if (lsec >= 0) ash_settings_set_int("warden.beh_learning_sec", lsec);
                if (msmp > 0)  ash_settings_set_int("warden.beh_min_samples", msmp);
                if (exmb > 0)  ash_settings_set_int("warden.beh_min_exfil_mb", exmb);
            }
            const AiJsonVal *sw = ai_json_obj_get(body, "scan_window");
            if (sw && sw->type == AI_JSON_OBJECT) {
                int ig = ai_json_obj_int(sw, "idle_gap_sec", 0);
                int mw = ai_json_obj_int(sw, "max_window_sec", 0);
                int ms = ai_json_obj_int(sw, "min_span_sec", 0);
                int lt = ai_json_obj_int(sw, "long_unique_thr", 0);
                if (ig > 0) { if (ig < 5) ig = 5; if (ig > 3600) ig = 3600; }
                if (mw > 0) { if (mw < 30) mw = 30; if (mw > 86400) mw = 86400; }
                if (ms > 0) { if (ms < 1) ms = 1; if (ms > 3600) ms = 3600; }
                if (lt > 0) { if (lt < 3) lt = 3; if (lt > 500) lt = 500; }
                ids_set_scan_window_params(ig, mw, ms, lt);
                if (ig > 0) ash_settings_set_int("warden.scan_idle_gap", ig);
                if (mw > 0) ash_settings_set_int("warden.scan_max_window", mw);
                if (ms > 0) ash_settings_set_int("warden.scan_min_span", ms);
                if (lt > 0) ash_settings_set_int("warden.scan_long_thr", lt);
            }
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "warden.tuning_update", "warden", "", 200);
            return web_send_ok(conn, "Detection tuning updated");
        }
    }

    /* Is the device with this MAC address the router? */
    if (strcmp(u, "/api/warden/gateway") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 1024);
        const char *mac = body ? ai_json_obj_str(body, "mac") : NULL;
        char cp[18] = "";
        snprintf(cp, sizeof(cp), "%s", mac ? mac : "");
        int yes = body ? ai_json_obj_bool(body, "is_router", 0) : 0;
        ai_json_free(body);
        int rc = ids_gateway_decide(cp, yes);
        web_auth_audit(&ctx->session, ctx->client_ip, yes ? "warden.gateway_trust" : "warden.gateway_refuse", cp, "", rc == 0 ? 200 : 409);
        if (rc != 0) return web_send_error(conn, 409, "There is no question about this MAC address any more");
        return web_send_ok(conn, yes ? "The new router is trusted" : "The old router stays the trusted one");
    }

    if (strcmp(u, "/api/warden/behavior/reset") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        behavior_reset_persistent();
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.behavior_reset", "behavior", "", 200);
        return web_send_ok(conn, "Behavioral baseline reset");
    }

    if (strcmp(u, "/api/warden/behavior/whitelist") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 2048);
        const char *entry = body ? ai_json_obj_str(body, "entry") : NULL;
        if (!entry || !entry[0]) {
            if (body) ai_json_free(body);
            return web_send_error(conn, 400, "entry (domain or IP) required");
        }
        int rc_wl = behavior_beacon_whitelist_add(entry);
        char target_cp[64];
        snprintf(target_cp, sizeof(target_cp), "%.63s", entry);
        ai_json_free(body);
        if (rc_wl != 0) return web_send_error(conn, 400, "Whitelist full or invalid entry");
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.beacon_whitelist_add", target_cp, "", 200);
        return web_send_ok(conn, "Beacon whitelist entry added");
    }

    if (strcmp(u, "/api/warden/behavior/whitelist") == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        char entry_buf[64] = "";
        web_get_query_param(conn, "entry", entry_buf, sizeof(entry_buf));
        if (!entry_buf[0]) {
            AiJsonVal *body = web_read_json(conn, 2048);
            const char *eb = body ? ai_json_obj_str(body, "entry") : NULL;
            if (eb && eb[0]) snprintf(entry_buf, sizeof(entry_buf), "%.63s", eb);
            if (body) ai_json_free(body);
        }
        if (!entry_buf[0]) return web_send_error(conn, 400, "entry (domain or IP) required");
        if (behavior_beacon_whitelist_remove(entry_buf) != 0)
            return web_send_error(conn, 404, "Whitelist entry not found");
        web_auth_audit(&ctx->session, ctx->client_ip, "warden.beacon_whitelist_remove", entry_buf, "", 200);
        return web_send_ok(conn, "Beacon whitelist entry removed");
    }

    if (strcmp(u, "/api/warden/storylines") == 0 && strcmp(m, "GET") == 0) {
        IdsStoryline *rows = (IdsStoryline *)calloc(IDS_MAX_STORYLINES, sizeof(IdsStoryline));
        if (!rows) return web_send_error(conn, 500, "Out of memory");
        int n = ids_get_storylines_snapshot(rows, IDS_MAX_STORYLINES);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"count\":%d,\"storylines\":[", n);
        for (int i = 0; i < n; i++) {
            const IdsStoryline *st = &rows[i];
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_uint(&b, &f, "story_id", st->story_id);
            web_jb_kv_str(&b, &f, "root_attacker", st->root_attacker);
            web_jb_kv_int(&b, &f, "host_count", st->host_count);
            web_jb_kv_bool(&b, &f, "hosts_more", st->hosts_more);
            web_jb_kv_int(&b, &f, "tactic_count", st->tactic_count);
            web_jb_kv_int(&b, &f, "killchain", st->killchain);
            web_jb_kv_uint(&b, &f, "alert_count", st->alert_count);
            web_jb_kv_str(&b, &f, "worst_severity", st->worst_severity);
            web_jb_kv_dbl(&b, &f, "max_score", st->max_score);
            web_jb_kv_int(&b, &f, "first_seen", (long long)st->first_seen);
            web_jb_kv_int(&b, &f, "last_seen", (long long)st->last_seen);
            web_jb_kv_str(&b, &f, "narrative", st->narrative);
            ai_buf_append_str(&b, ",\"hosts\":[");
            for (int hi = 0; hi < st->host_count; hi++) {
                if (hi) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, st->hosts[hi]);
            }
            ai_buf_append_str(&b, "],\"tactics\":[");
            int tf = 0;
            for (int ti = 0; ti < IDS_MITRE_TACTIC_COUNT; ti++) {
                if (st->tactic_mask & (1u << ti)) {
                    if (tf++) ai_buf_append_char(&b, ',');
                    ai_buf_append_json_str(&b, ids_mitre_tactic_name(ti));
                }
            }
            ai_buf_append_str(&b, "],\"hops\":[");
            for (int pi = 0; pi < st->hop_count; pi++) {
                const IdsStoryHop *hp = &st->hops[pi];
                if (pi) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int hf = 1;
                web_jb_kv_str(&b, &hf, "src_ip", hp->src_ip);
                web_jb_kv_str(&b, &hf, "dst_ip", hp->dst_ip);
                web_jb_kv_str(&b, &hf, "sig", hp->sig);
                web_jb_kv_str(&b, &hf, "tactic", hp->tactic);
                web_jb_kv_str(&b, &hf, "mitre_id", hp->mitre_id);
                web_jb_kv_str(&b, &hf, "severity", hp->severity);
                web_jb_kv_int(&b, &hf, "ts", (long long)hp->ts);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
        }
        ai_buf_append_str(&b, "]}");
        free(rows);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/mitre-heatmap") == 0 && strcmp(m, "GET") == 0) {
        IdsMitreTacticCell cells[IDS_MITRE_TACTIC_COUNT];
        int n = ids_get_mitre_heatmap(cells, IDS_MITRE_TACTIC_COUNT);
        int covered = 0, strong = 0, partial = 0, blind = 0, total_rules = 0, total_alerts = 0;
        for (int i = 0; i < n; i++) {
            int tr = cells[i].builtin_rules + cells[i].ext_rules;
            total_rules += tr;
            total_alerts += cells[i].alert_count;
            if (strcmp(cells[i].coverage, "STRONG") == 0)       { strong++; covered++; }
            else if (strcmp(cells[i].coverage, "PARTIAL") == 0) { partial++; covered++; }
            else                                                { blind++; }
        }
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b,
            "{\"total_tactics\":%d,\"covered_tactics\":%d,\"strong_tactics\":%d,"
            "\"partial_tactics\":%d,\"blind_spots\":%d,\"total_rules\":%d,"
            "\"total_alerts\":%d,\"tactics\":[",
            n, covered, strong, partial, blind, total_rules, total_alerts);
        for (int i = 0; i < n; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "id", cells[i].id);
            web_jb_kv_str(&b, &f, "name", cells[i].name);
            web_jb_kv_int(&b, &f, "builtin_rules", cells[i].builtin_rules);
            web_jb_kv_int(&b, &f, "ext_rules", cells[i].ext_rules);
            web_jb_kv_int(&b, &f, "total_rules", cells[i].builtin_rules + cells[i].ext_rules);
            web_jb_kv_int(&b, &f, "alert_count", cells[i].alert_count);
            web_jb_kv_int(&b, &f, "crit_count", cells[i].crit_count);
            web_jb_kv_str(&b, &f, "coverage", cells[i].coverage);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/warden/behavior") == 0 && strcmp(m, "GET") == 0) {
        BehaviorStats st;
        behavior_get_stats(&st);
        BehProfileSummary *profs = (BehProfileSummary *)calloc(128, sizeof(BehProfileSummary));
        BehBeaconSummary  *bcs   = (BehBeaconSummary *)calloc(64, sizeof(BehBeaconSummary));
        int np = profs ? behavior_get_profiles(profs, 128) : 0;
        int nb = bcs   ? behavior_get_beacons(bcs, 64)    : 0;
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"stats\":{");
        int sf = 1;
        web_jb_kv_bool(&b, &sf, "ready", st.ready);
        web_jb_kv_int(&b, &sf, "profiled_hosts", st.profiled_hosts);
        web_jb_kv_int(&b, &sf, "learned_edges", st.learned_edges);
        web_jb_kv_int(&b, &sf, "learning_sec", st.learning_sec);
        web_jb_kv_int(&b, &sf, "tracked_beacons", st.tracked_beacons);
        web_jb_kv_int(&b, &sf, "alerted_beacons", st.alerted_beacons);
        web_jb_kv_int(&b, &sf, "whitelist_count", st.whitelist_count);
        web_jb_kv_uint(&b, &sf, "anomalies_raised", st.anomalies_raised);
        web_jb_kv_uint(&b, &sf, "batch_flushes", st.batch_flushes);
        ai_buf_append_str(&b, "},\"profiles\":[");
        for (int i = 0; i < np; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "host_ip", profs[i].host_ip);
            web_jb_kv_int(&b, &f, "first_seen", (long long)profs[i].first_seen);
            web_jb_kv_int(&b, &f, "samples", profs[i].samples);
            web_jb_kv_bool(&b, &f, "baseline_ready", profs[i].baseline_ready);
            web_jb_kv_int(&b, &f, "edge_count", profs[i].edge_count);
            web_jb_kv_int(&b, &f, "fp_count", profs[i].fp_count);
            web_jb_kv_int(&b, &f, "proc_count", profs[i].proc_count);
            web_jb_kv_int(&b, &f, "country_count", profs[i].country_count);
            web_jb_kv_int(&b, &f, "asn_count", profs[i].asn_count);
            web_jb_kv_int(&b, &f, "upload_count", profs[i].upload_count);
            web_jb_kv_dbl(&b, &f, "upload_mean", profs[i].upload_mean);
            web_jb_kv_uint(&b, &f, "active_hours_mask", profs[i].active_hours_mask);
            web_jb_kv_uint(&b, &f, "dow_mask", profs[i].dow_mask);
            web_jb_kv_str(&b, &f, "countries", profs[i].countries);
            web_jb_kv_str(&b, &f, "procs", profs[i].procs);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"beacons\":[");
        for (int i = 0; i < nb; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "src_ip", bcs[i].src_ip);
            web_jb_kv_str(&b, &f, "dst_ip", bcs[i].dst_ip);
            web_jb_kv_int(&b, &f, "dst_port", bcs[i].dst_port);
            web_jb_kv_str(&b, &f, "domain", bcs[i].domain);
            web_jb_kv_int(&b, &f, "samples", bcs[i].samples);
            web_jb_kv_dbl(&b, &f, "median_sec", bcs[i].median_sec);
            web_jb_kv_dbl(&b, &f, "jitter_pct", bcs[i].jitter_pct);
            web_jb_kv_dbl(&b, &f, "fft_score", bcs[i].fft_score);
            web_jb_kv_dbl(&b, &f, "size_cv", bcs[i].size_cv);
            web_jb_kv_int(&b, &f, "score", bcs[i].score);
            web_jb_kv_bool(&b, &f, "alerted", bcs[i].alerted);
            web_jb_kv_int(&b, &f, "level", bcs[i].level);
            web_jb_kv_dbl(&b, &f, "last_seen", bcs[i].last_seen);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"whitelist\":[");
        char wl_items[64][64];
        int nwl = behavior_beacon_whitelist_list(wl_items, 64);
        for (int i = 0; i < nwl; i++) {
            if (i) ai_buf_append_char(&b, ',');
            ai_buf_append_json_str(&b, wl_items[i]);
        }
        ai_buf_append_str(&b, "]}");
        free(profs);
        free(bcs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    return 0;
}

/* ==================== SIPHON ==================== */

typedef struct {
    int      active;
    char     filename[180];
    char     source[24];   /* "evidence" | "upload" */
    char     mode[24];     /* "inspect" | "ids_replay" */
    uint64_t packets;
    uint64_t bytes;
    uint64_t alerts;
    int      hosts;
    double   span_sec;
    time_t   loaded_at;
} SiphonLoadedPcap;

static pthread_mutex_t  g_loaded_pcap_mu = PTHREAD_MUTEX_INITIALIZER;
static SiphonLoadedPcap g_loaded_pcap;

static void siphon_loaded_pcap_set(const char *filename, const char *source, int run_ids,
                                   const SiphonReplayStats *st) {
    if (!st) return;
    const char *base = filename ? strrchr(filename, '/') : NULL;
    const char *clean = base ? base + 1 : (filename && filename[0] ? filename : "uploaded.pcap");
    const char *bs = strrchr(clean, '\\');
    if (bs && bs[1]) clean = bs + 1;
    pthread_mutex_lock(&g_loaded_pcap_mu);
    memset(&g_loaded_pcap, 0, sizeof(g_loaded_pcap));
    g_loaded_pcap.active = 1;
    snprintf(g_loaded_pcap.filename, sizeof(g_loaded_pcap.filename), "%.179s", clean);
    snprintf(g_loaded_pcap.source, sizeof(g_loaded_pcap.source), "%.23s", source ? source : "upload");
    snprintf(g_loaded_pcap.mode, sizeof(g_loaded_pcap.mode), "%s", run_ids ? "ids_replay" : "inspect");
    g_loaded_pcap.packets = st->packets;
    g_loaded_pcap.bytes = st->bytes;
    g_loaded_pcap.alerts = st->alerts;
    g_loaded_pcap.hosts = st->hosts;
    g_loaded_pcap.span_sec = (st->last_ts >= st->first_ts) ? (st->last_ts - st->first_ts) : 0.0;
    g_loaded_pcap.loaded_at = time(NULL);
    pthread_mutex_unlock(&g_loaded_pcap_mu);
}

static void siphon_loaded_pcap_clear(void) {
    full_monitor_hold_live(0);
    pthread_mutex_lock(&g_loaded_pcap_mu);
    memset(&g_loaded_pcap, 0, sizeof(g_loaded_pcap));
    pthread_mutex_unlock(&g_loaded_pcap_mu);
}

static void siphon_loaded_pcap_get(SiphonLoadedPcap *out) {
    if (!out) return;
    pthread_mutex_lock(&g_loaded_pcap_mu);
    *out = g_loaded_pcap;
    pthread_mutex_unlock(&g_loaded_pcap_mu);
}

static int handle_siphon(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/siphon/start") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 8192);
        const char *iface = body ? ai_json_obj_str(body, "iface") : NULL;
        const char *target = body ? ai_json_obj_str(body, "target_ip") : NULL;
        int passive_only = body ? ai_json_obj_bool(body, "passive", 0) : 0;
        int redirect_target = body ? ai_json_obj_bool(body, "redirect_target", 0) : 0;
        char target_cp[64] = "";
        if (target) snprintf(target_cp, sizeof(target_cp), "%.63s", target);
        ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
        if (scan) engine_runtime_get_scan(scan);
        int ok = 1;
        int cap_mode = 2, redirected = 0, over = 0;
        if (!demo_is_active() && scan) {
            if (iface && iface[0]) snprintf(scan->local_iface, sizeof(scan->local_iface), "%s", iface);
            if (!scan->local_iface[0]) platform_get_default_interface(scan->local_iface, sizeof(scan->local_iface));
            CapturePolicy pol = scope_capture_policy();
            if (redirect_target && target_cp[0] && !passive_only && pol != CAPTURE_MIRROR) {
                /* K1=A: user explicitly confirmed single-device ARP redirection from Siphon */
                if (scope_set_redirect(target_cp, 1) != 0 && hands_off(target_cp, NULL)) { free(scan); return web_send_error(conn, 409, HANDS_OFF_WHY); }
            } else if (pol == CAPTURE_REDIRECT && target_cp[0] && !passive_only) {
                scope_add(target_cp);
            }
            /* Preserve already-enabled per-device redirects in passive mode instead of silently killing them. */
            int listen_only = passive_only || !scope_redirect_wanted();
            scope_capture_start(scan, listen_only);
            if (!listen_only) redirected = scope_redirect_targets(scan, pol, NULL);
            if (redirected > ARP_SPOOF_MAX_TARGETS) over = redirected - ARP_SPOOF_MAX_TARGETS, redirected = ARP_SPOOF_MAX_TARGETS;
            /* monitor_thread opens pcap asynchronously; wait up to 1.5s for it to initialize */
            for (int w = 0; w < 150 && full_monitor_get_mode() == 0; w++)
                platform_sleep_ms(10);
            cap_mode = full_monitor_get_mode();
            if (cap_mode == 0) ok = 0;
        }
        free(scan);
        if (body) ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.start", target_cp, "", ok ? 200 : 500);
        if (!ok)
            return web_send_error(conn, 500, "Live packet capture requires root or CAP_NET_RAW (start ashwire with sudo)");
        siphon_loaded_pcap_clear();
        if (cap_mode == 1)
            return web_send_ok(conn, "Capture started in /proc/net fallback mode (run with sudo for full pcap/MITM)");
        char msg[240] = "Listening started. No traffic is redirected";
        int ml = 0;
        if (redirected) ml = snprintf(msg, sizeof(msg), "Monitoring started. Traffic of %d device%s is redirected through Ashwire",
                                      redirected, redirected == 1 ? "" : "s");
        if (over) snprintf(msg + ml, sizeof(msg) - (size_t)ml, ". %d more are over the limit: use a mirror port or agents for them", over);
        return web_send_ok(conn, msg);
    }

    if (strcmp(u, "/api/siphon/stop") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (!demo_is_active()) {
            scope_clear_redirects();
            scope_capture_stop_all();
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.stop", "", "", 200);
        return web_send_ok(conn, "Packet capture stopped");
    }

    if (strcmp(u, "/api/siphon/clear") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        full_monitor_clear();
        siphon_loaded_pcap_clear();
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.clear", "", "", 200);
        return web_send_ok(conn, "Packet buffer cleared");
    }

    if (strcmp(u, "/api/siphon/record") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        int start = body ? ai_json_obj_bool(body, "start", 1) : 1;
        const char *path = body ? ai_json_obj_str(body, "path") : NULL;
        int rc = 0;
        char full_path[512] = "";
        if (start) {
            const char *fname = (path && path[0]) ? path : "ashwire_capture.pcap";
            if (!web_valid_filename(fname)) {
                web_auth_audit(&ctx->session, ctx->client_ip, "siphon.record_start",
                               path ? path : "", "rejected path", 400);
                if (body) ai_json_free(body);
                return web_send_error(conn, 400, "Invalid capture filename (basename only, no path separators)");
            }
            char cdir[400];
            if (ash_data_path("captures", cdir, sizeof(cdir)) != 0)
                snprintf(cdir, sizeof(cdir), "/tmp/ashwire/captures");
            ash_ensure_dir(cdir, 0700);
            snprintf(full_path, sizeof(full_path), "%s/%s", cdir, fname);
            rc = full_monitor_pcap_record_start(full_path);
        } else {
            full_monitor_pcap_record_stop();
        }
        if (body) ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, start ? "siphon.record_start" : "siphon.record_stop",
                       full_path[0] ? full_path : "", "", rc == 0 ? 200 : 500);
        if (start && rc != 0) return web_send_error(conn, 500, "Failed to open PCAP file for recording");
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ok\":true,\"message\":");
        ai_buf_append_json_str(&b, start ? "PCAP disk recording started" : "PCAP disk recording stopped");
        ai_buf_append_str(&b, ",\"saved_path\":");
        ai_buf_append_json_str(&b, full_path);
        ai_buf_append_char(&b, '}');
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/siphon/evidence") == 0 && strcmp(m, "GET") == 0) {
        char edir[448];
        if (ash_data_path("evidence", edir, sizeof(edir)) != 0)
            snprintf(edir, sizeof(edir), "/tmp/ashwire/evidence");
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"files\":[");
        DIR *d = opendir(edir);
        int cnt = 0;
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL && cnt < 64) {
                if (ent->d_name[0] == '.') continue;
                size_t nl = strlen(ent->d_name);
                if ((nl > 5 && strcasecmp(ent->d_name + nl - 5, ".pcap") == 0) ||
                    (nl > 7 && strcasecmp(ent->d_name + nl - 7, ".pcapng") == 0)) {
                    if (cnt > 0) ai_buf_append_char(&b, ',');
                    ai_buf_append_json_str(&b, ent->d_name);
                    cnt++;
                }
            }
            closedir(d);
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/flight-recorder") == 0) {
        if (strcmp(m, "GET") == 0) {
            int pre_s = FLIGHT_REC_PRE_SECS, post_s = FLIGHT_REC_POST_SECS;
            flight_rec_get_window_sec(&pre_s, &post_s);
            const char *last_p = flight_rec_last_evidence_path();
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "active", flight_rec_active());
            web_jb_kv_int(&b, &f, "pre_sec", pre_s);
            web_jb_kv_int(&b, &f, "post_sec", post_s);
            web_jb_kv_int(&b, &f, "evidence_count", flight_rec_evidence_count());
            web_jb_kv_int(&b, &f, "pending_count", flight_rec_pending_count());
            web_jb_kv_str(&b, &f, "last_evidence_path", last_p ? last_p : "");
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            int pre_s = ai_json_obj_int(body, "pre_sec", FLIGHT_REC_PRE_SECS);
            int post_s = ai_json_obj_int(body, "post_sec", FLIGHT_REC_POST_SECS);
            ai_json_free(body);
            if (pre_s < 5 || pre_s > 60 || post_s < 5 || post_s > 300)
                return web_send_error(conn, 400, "Window must be pre: 5..60s, post: 5..300s");
            flight_rec_set_window_sec(pre_s, post_s);
            ash_settings_set_int("flight_rec_pre_sec", pre_s);
            ash_settings_set_int("flight_rec_post_sec", post_s);
            web_auth_audit(&ctx->session, ctx->client_ip, "siphon.flight_rec_config", "flight_rec", "", 200);
            return web_send_ok(conn, "Flight Recorder window updated");
        }
    }

    if (strcmp(u, "/api/siphon/flight-recorder/flush") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int before = flight_rec_pending_count();
        int rc_fl = flight_rec_flush_pending();
        int after = flight_rec_pending_count();
        int flushed = (rc_fl == 0 && before > after) ? (before - after) : 0;
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.flight_rec_flush", "flight_rec", "", rc_fl == 0 ? 200 : 500);
        if (rc_fl != 0) return web_send_error(conn, 500, "Flight Recorder is not active");
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"flushed\":%d,\"message\":\"Flushed %d pending evidence capture(s)\"}",
                       flushed, flushed);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/evidence/replay") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        const char *fname = body ? ai_json_obj_str(body, "filename") : NULL;
        int run_ids = body ? ai_json_obj_bool(body, "run_ids", 1) : 1;
        if (!fname || !web_valid_filename(fname)) {
            if (body) ai_json_free(body);
            return web_send_error(conn, 400, "Valid evidence filename required");
        }
        char edir[448], full[512];
        if (ash_data_path("evidence", edir, sizeof(edir)) != 0)
            snprintf(edir, sizeof(edir), "/tmp/ashwire/evidence");
        snprintf(full, sizeof(full), "%s/%s", edir, fname);
        char fname_cp[180] = "";
        snprintf(fname_cp, sizeof(fname_cp), "%.179s", fname);
        SiphonReplayStats st;
        memset(&st, 0, sizeof(st));
        int rc = siphon_open_recording(full, run_ids, &st);
        if (body) ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.evidence_open", fname_cp, run_ids ? "ids" : "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, st.err[0] ? st.err : "Evidence replay failed");
        siphon_loaded_pcap_set(fname_cp, "evidence", run_ids, &st);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ok\":true,\"filename\":");
        ai_buf_append_json_str(&b, fname_cp);
        ai_buf_appendf(&b, ",\"packets\":%llu,\"bytes\":%llu,\"alerts\":%llu,\"hosts\":%d}",
                       (unsigned long long)st.packets, (unsigned long long)st.bytes,
                       (unsigned long long)st.alerts, st.hosts);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/siphon/bpf") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        const char *expr = body ? ai_json_obj_str(body, "bpf") : "";
        char err[160] = "";
        int rc = full_monitor_set_bpf(expr ? expr : "", err, sizeof(err));
        char bpf_cp[64];
        snprintf(bpf_cp, sizeof(bpf_cp), "%.63s", expr ? expr : "");
        if (body) ai_json_free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.bpf", bpf_cp, "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, err[0] ? err : "Invalid BPF expression");
        return web_send_ok(conn, "BPF filter updated");
    }

    if (strcmp(u, "/api/siphon/export") == 0 && strcmp(m, "GET") == 0) {
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;
        if (!pkts || got <= 0) { free(pkts); return web_send_error(conn, 404, "No packets in buffer to export"); }
        char tmp[] = "/tmp/ashwire_siphon_XXXXXX";
        int efd = mkstemp(tmp);
        if (efd < 0) { free(pkts); return web_send_error(conn, 500, "Unable to create temp PCAP"); }
        close(efd);
        char err[160] = "";
        int rc = siphon_export_pcap(tmp, pkts, got, err, sizeof(err));
        free(pkts);
        if (rc <= 0) { unlink(tmp); return web_send_error(conn, 500, err[0] ? err : "PCAP export failed"); }
        int sr = web_send_file_download(conn, tmp, "application/vnd.tcpdump.pcap", "ashwire-capture.pcap");
        unlink(tmp);
        return sr;
    }

    if (strcmp(u, "/api/siphon/packets") == 0 && strcmp(m, "GET") == 0) {
        char expr[256] = "";
        web_get_query_param(conn, "filter", expr, sizeof(expr));
        int offset = web_get_query_int(conn, "offset", 0);
        int limit = web_get_query_int(conn, "limit", 100);
        if (offset < 0) offset = 0;
        if (limit < 1) limit = 1;
        if (limit > 500) limit = 500;

        int valid_expr = filter_engine_expr_valid(expr);
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;

        FullStats fst;
        full_monitor_get_stats(&fst);

        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"filter_valid\":%s,\"capture_mode\":%d,\"ring_total\":%d,\"packets\":[",
                       valid_expr ? "true" : "false", full_monitor_get_mode(), total_in_ring);
        int *match_idx = got > 0 ? (int *)malloc((size_t)got * sizeof(int)) : NULL;
        int matched = 0;
        for (int i = 0; i < got; i++) {
            if (expr[0] && valid_expr && !filter_engine_packet_matches(&pkts[i], expr)) continue;
            if (match_idx) match_idx[matched] = i;
            matched++;
        }
        /* Return the NEWEST `limit` matching packets (offset=0 => tail of ring),
         * kept in chronological order so live capture streams continuously. */
        int end_pos = matched - offset;
        if (end_pos < 0) end_pos = 0;
        int start_pos = end_pos - limit;
        if (start_pos < 0) start_pos = 0;
        int emitted = 0;
        for (int m_i = start_pos; match_idx && m_i < end_pos; m_i++) {
            int i = match_idx[m_i];
            if (emitted > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "num", pkts[i].packet_number);
            web_jb_kv_dbl(&b, &f, "ts", pkts[i].timestamp);
            web_jb_kv_str(&b, &f, "src_ip", pkts[i].src_ip);
            web_jb_kv_str(&b, &f, "src_port", pkts[i].src_port);
            web_jb_kv_str(&b, &f, "dst_ip", pkts[i].dst_ip);
            web_jb_kv_str(&b, &f, "dst_port", pkts[i].dst_port);
            web_jb_kv_str(&b, &f, "protocol", pkts[i].protocol);
            web_jb_kv_int(&b, &f, "length", pkts[i].length);
            web_jb_kv_str(&b, &f, "flags", pkts[i].flags);
            web_jb_kv_str(&b, &f, "domain", pkts[i].app_domain);
            web_jb_kv_str(&b, &f, "info", pkts[i].info);
            ai_buf_append_char(&b, '}');
            emitted++;
        }
        free(match_idx);
        char bpf_cur[160] = "", rec_path[256] = "", own_mac[32] = "", act_slots[512] = "";
        full_monitor_get_bpf(bpf_cur, sizeof(bpf_cur));
        full_monitor_pcap_record_path(rec_path, sizeof(rec_path));
        full_monitor_own_mac(own_mac, sizeof(own_mac));
        full_monitor_activity_slots(act_slots, sizeof(act_slots));
        ai_buf_appendf(&b, "],\"matched\":%d,\"bpf\":", matched);
        ai_buf_append_json_str(&b, bpf_cur);
        ai_buf_appendf(&b, ",\"recording\":%s,\"record_bytes\":%llu,\"record_path\":",
                       full_monitor_pcap_record_is_active() ? "true" : "false",
                       full_monitor_pcap_record_bytes());
        ai_buf_append_json_str(&b, rec_path);
        ai_buf_appendf(&b, ",\"arp_spoof_running\":%s,\"arp_spoof_targets\":%d,\"ipv4_fwd\":%d,\"ipv6_fwd\":%d,\"mirror_suspected\":%s,\"dai_warning\":%s,\"dai_text\":",
                       arp_spoof_is_running() ? "true" : "false",
                       arp_spoof_get_target_count(),
                       arp_spoof_ip_forward_status(),
                       arp_spoof_ipv6_forward_status(),
                       full_monitor_mirror_suspected() ? "true" : "false",
                       arp_spoof_dai_warning() ? "true" : "false");
        ai_buf_append_json_str(&b, arp_spoof_dai_warning_text() ? arp_spoof_dai_warning_text() : "");
        ai_buf_append_str(&b, ",\"own_mac\":");
        ai_buf_append_json_str(&b, own_mac);
        ai_buf_append_str(&b, ",\"activity_slots\":");
        ai_buf_append_json_str(&b, act_slots);
        SiphonLoadedPcap lpc;
        siphon_loaded_pcap_get(&lpc);
        if (lpc.active) {
            ai_buf_append_str(&b, ",\"loaded_pcap\":{");
            int lf = 1;
            web_jb_kv_bool(&b, &lf, "active", 1);
            web_jb_kv_str(&b, &lf, "filename", lpc.filename);
            web_jb_kv_str(&b, &lf, "source", lpc.source);
            web_jb_kv_str(&b, &lf, "mode", lpc.mode);
            web_jb_kv_uint(&b, &lf, "packets", (unsigned long long)lpc.packets);
            web_jb_kv_uint(&b, &lf, "bytes", (unsigned long long)lpc.bytes);
            web_jb_kv_uint(&b, &lf, "alerts", (unsigned long long)lpc.alerts);
            web_jb_kv_int(&b, &lf, "hosts", lpc.hosts);
            web_jb_kv_dbl(&b, &lf, "span_sec", lpc.span_sec);
            web_jb_kv_int(&b, &lf, "loaded_at", (long long)lpc.loaded_at);
            ai_buf_append_char(&b, '}');
        } else {
            ai_buf_append_str(&b, ",\"loaded_pcap\":null");
        }
        ai_buf_appendf(&b, ",\"stats\":{\"total\":%d,\"tcp\":%d,\"udp\":%d,\"dns\":%d,\"tls\":%d,\"http\":%d,\"arp\":%d,\"icmp\":%d,\"dhcp\":%d,\"pcap_recv\":%llu,\"pcap_drop\":%llu,\"pcap_ifdrop\":%llu}}",
                       fst.total, fst.tcp, fst.udp, fst.dns, fst.tls, fst.http, fst.arp, fst.icmp, fst.dhcp,
                       fst.pcap_recv, fst.pcap_drop, fst.pcap_ifdrop);
        free(pkts);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/siphon/packets/", 20) == 0 && strcmp(m, "GET") == 0) {
        long long want_num = strtoll(u + 20, NULL, 10);
        PacketRecord *found = (PacketRecord *)calloc(1, sizeof(*found));
        if (!found) return web_send_error(conn, 500, "OOM");
        if (!full_monitor_get_packet_by_num(want_num, found)) {
            free(found);
            return web_send_error(conn, 404, "Packet not found in ring buffer");
        }

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_int(&b, &f, "num", found->packet_number);
        web_jb_kv_dbl(&b, &f, "ts", found->timestamp);
        web_jb_kv_str(&b, &f, "src_ip", found->src_ip);
        web_jb_kv_str(&b, &f, "src_port", found->src_port);
        web_jb_kv_str(&b, &f, "dst_ip", found->dst_ip);
        web_jb_kv_str(&b, &f, "dst_port", found->dst_port);
        web_jb_kv_str(&b, &f, "src_mac", found->src_mac);
        web_jb_kv_str(&b, &f, "dst_mac", found->dst_mac);
        web_jb_kv_str(&b, &f, "protocol", found->protocol);
        web_jb_kv_int(&b, &f, "length", found->length);
        web_jb_kv_int(&b, &f, "ttl", found->ttl);
        web_jb_kv_str(&b, &f, "info", found->info);
        ai_buf_append_str(&b, ",\"layers\":[");
        for (int i = 0; i < found->layer_count && i < MAX_LAYERS; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int lf = 1;
            web_jb_kv_str(&b, &lf, "name", found->layers[i].name);
            web_jb_kv_str(&b, &lf, "summary", found->layers[i].summary);
            web_jb_kv_int(&b, &lf, "offset", found->layers[i].offset);
            web_jb_kv_int(&b, &lf, "length", found->layers[i].length);
            web_jb_kv_str(&b, &lf, "fields", found->layers[i].fields);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"raw_hex\":");
        append_hex(&b, found->raw_data, found->raw_len > 0 ? (size_t)found->raw_len : 0, MAX_RAW_SIZE);
        ai_buf_append_char(&b, '}');
        free(found);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/conversations") == 0 && strcmp(m, "GET") == 0) {
        int sort_mode = web_get_query_int(conn, "sort", 0);
        char only[MAX_IP_LEN] = "";
        web_get_query_param(conn, "ip", only, sizeof(only));
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;
        SiphonConversation *convs = (SiphonConversation *)calloc(SIPHON_CONV_MAX, sizeof(*convs));
        int n = (pkts && convs && got > 0) ? siphon_build_conversations(pkts, got, convs, SIPHON_CONV_MAX, sort_mode) : 0;

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"conversations\":[");
        for (int i = 0, sent = 0; i < n; i++) {
            if (only[0] && strcmp(convs[i].ip_a, only) != 0 && strcmp(convs[i].ip_b, only) != 0) continue;
            if (sent++) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "ip_a", convs[i].ip_a);
            web_jb_kv_str(&b, &f, "ip_b", convs[i].ip_b);
            web_jb_kv_str(&b, &f, "proto", convs[i].proto);
            web_jb_kv_str(&b, &f, "top_app", convs[i].top_app);
            web_jb_kv_int(&b, &f, "top_port", convs[i].top_port);
            web_jb_kv_uint(&b, &f, "total_pkts", convs[i].total_pkts);
            web_jb_kv_uint(&b, &f, "total_bytes", (unsigned long long)convs[i].total_bytes);
            web_jb_kv_uint(&b, &f, "pkts_ab", convs[i].pkts_ab);
            web_jb_kv_uint(&b, &f, "pkts_ba", convs[i].pkts_ba);
            web_jb_kv_uint(&b, &f, "bytes_ab", (unsigned long long)convs[i].bytes_ab);
            web_jb_kv_uint(&b, &f, "bytes_ba", (unsigned long long)convs[i].bytes_ba);
            web_jb_kv_dbl(&b, &f, "first_ts", convs[i].first_ts);
            web_jb_kv_dbl(&b, &f, "last_ts", convs[i].last_ts);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(pkts);
        free(convs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/iograph") == 0 && strcmp(m, "GET") == 0) {
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;
        SiphonIoGraph g;
        memset(&g, 0, sizeof(g));
        if (pkts && got > 0) siphon_build_io_graph(pkts, got, &g);
        free(pkts);

        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"bucket_sec\":%.3f,\"total_pkts\":%u,\"total_bytes\":%llu,\"buckets\":[",
                       g.bucket_sec, g.total_pkts, (unsigned long long)g.total_bytes);
        for (int i = 0; i < g.bucket_count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_appendf(&b, "{\"t\":%.3f,\"pkts\":%u,\"bytes\":%llu,\"tcp\":%u,\"udp\":%u,\"web\":%u,\"dns\":%u}",
                           g.buckets[i].t_start, g.buckets[i].pkts_all, (unsigned long long)g.buckets[i].bytes_all,
                           g.buckets[i].pkts_tcp, g.buckets[i].pkts_udp, g.buckets[i].pkts_web, g.buckets[i].pkts_dns);
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/stream") == 0 && strcmp(m, "GET") == 0) {
        char ipa[64] = "", ipb[64] = "";
        web_get_query_param(conn, "ip_a", ipa, sizeof(ipa));
        web_get_query_param(conn, "ip_b", ipb, sizeof(ipb));
        int pa = web_get_query_int(conn, "port_a", 0);
        int pb = web_get_query_int(conn, "port_b", 0);
        if (!ipa[0] || !ipb[0] || pa <= 0 || pb <= 0)
            return web_send_error(conn, 400, "ip_a, port_a, ip_b, port_b required");

        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;

        AiBuf c2s, s2c;
        ai_buf_init(&c2s);
        ai_buf_init(&s2c);
        /* Faz 1: Sequence-ordered TCP stream reassembly (deduplicates retransmits
         * and fixes out-of-order segments before Follow Stream & TLS decryption). */
        typedef struct {
            uint32_t seq;
            int      pkt_idx;
            int      pay_off;
            int      pay_len;
        } StreamSeg;
        StreamSeg *c_segs = got > 0 ? (StreamSeg *)calloc((size_t)got, sizeof(StreamSeg)) : NULL;
        StreamSeg *s_segs = got > 0 ? (StreamSeg *)calloc((size_t)got, sizeof(StreamSeg)) : NULL;
        int cn = 0, sn = 0;

        for (int i = 0; i < got; i++) {
            int sp = atoi(pkts[i].src_port), dp = atoi(pkts[i].dst_port);
            int dir = 0;
            if (strcmp(pkts[i].src_ip, ipa) == 0 && sp == pa &&
                strcmp(pkts[i].dst_ip, ipb) == 0 && dp == pb) {
                dir = 1;
            } else if (strcmp(pkts[i].src_ip, ipb) == 0 && sp == pb &&
                       strcmp(pkts[i].dst_ip, ipa) == 0 && dp == pa) {
                dir = 2;
            }
            if (!dir || pkts[i].raw_len <= 0) continue;
            int tcp_off = -1, pay_off = -1;
            for (int li = 0; li < pkts[i].layer_count && li < MAX_LAYERS; li++) {
                if (pkts[i].layers[li].type == LAYER_TCP) {
                    tcp_off = pkts[i].layers[li].offset;
                    pay_off = tcp_off + pkts[i].layers[li].length;
                    break;
                }
            }
            if (tcp_off < 0 || pay_off < 0 || pay_off >= pkts[i].raw_len ||
                tcp_off + 8 > pkts[i].raw_len) continue;
            const uint8_t *th = pkts[i].raw_data + tcp_off;
            uint32_t seq = ((uint32_t)th[4] << 24) | ((uint32_t)th[5] << 16) |
                           ((uint32_t)th[6] << 8)  | (uint32_t)th[7];
            int plen = pkts[i].raw_len - pay_off;
            /* Clamp Ethernet trailing padding via IPv4 total_len when present */
            for (int li = 0; li < pkts[i].layer_count && li < MAX_LAYERS; li++) {
                if (pkts[i].layers[li].type == LAYER_IPV4 &&
                    pkts[i].layers[li].offset + 4 <= pkts[i].raw_len) {
                    const uint8_t *iph = pkts[i].raw_data + pkts[i].layers[li].offset;
                    int tot = (iph[2] << 8) | iph[3];
                    int ip_end = pkts[i].layers[li].offset + tot;
                    if (ip_end >= pay_off && ip_end - pay_off < plen)
                        plen = ip_end - pay_off;
                    break;
                }
            }
            if (plen <= 0) continue;
            StreamSeg *arr = (dir == 1) ? c_segs : s_segs;
            int *cnt = (dir == 1) ? &cn : &sn;
            if (arr) {
                arr[*cnt].seq = seq;
                arr[*cnt].pkt_idx = i;
                arr[*cnt].pay_off = pay_off;
                arr[*cnt].pay_len = plen;
                (*cnt)++;
            }
        }

        /* Insertion sort by relative TCP seq (handles 32-bit wrap via signed diff) */
        for (int pass = 0; pass < 2; pass++) {
            StreamSeg *arr = (pass == 0) ? c_segs : s_segs;
            int cnt = (pass == 0) ? cn : sn;
            AiBuf *dst_buf = (pass == 0) ? &c2s : &s2c;
            if (!arr || cnt <= 0) continue;
            for (int i = 1; i < cnt; i++) {
                StreamSeg key = arr[i];
                int j = i - 1;
                while (j >= 0 && (int32_t)(arr[j].seq - key.seq) > 0) {
                    arr[j + 1] = arr[j];
                    j--;
                }
                arr[j + 1] = key;
            }
            uint32_t next_seq = arr[0].seq;
            int first_seg = 1;
            for (int i = 0; i < cnt; i++) {
                const uint8_t *seg_p = pkts[arr[i].pkt_idx].raw_data + arr[i].pay_off;
                int seg_len = arr[i].pay_len;
                if (first_seg) {
                    ai_buf_append(dst_buf, (const char *)seg_p, (size_t)seg_len);
                    next_seq = arr[i].seq + (uint32_t)seg_len;
                    first_seg = 0;
                } else {
                    int32_t diff = (int32_t)(arr[i].seq - next_seq);
                    if (diff < 0) {
                        int skip = -diff;
                        if (skip >= seg_len) continue; /* duplicate retransmit */
                        ai_buf_append(dst_buf, (const char *)(seg_p + skip), (size_t)(seg_len - skip));
                        next_seq += (uint32_t)(seg_len - skip);
                    } else {
                        ai_buf_append(dst_buf, (const char *)seg_p, (size_t)seg_len);
                        next_seq = arr[i].seq + (uint32_t)seg_len;
                    }
                }
            }
        }
        free(c_segs);
        free(s_segs);
        free(pkts);

        int force_raw = web_get_query_int(conn, "raw", 0);
        unsigned char *pc2s = NULL, *ps2c = NULL;
        size_t pc2s_len = 0, ps2c_len = 0;
        char dec_info[160] = "";
        int decrypted = 0;
        if (!force_raw && tls_keylog_count() > 0 && c2s.len > 0) {
            if (tls_decrypt_tcp_stream((const unsigned char *)c2s.data, c2s.len,
                                       (const unsigned char *)s2c.data, s2c.len,
                                       &pc2s, &pc2s_len, &ps2c, &ps2c_len,
                                       dec_info, sizeof(dec_info)) == 0) {
                decrypted = 1;
                /* Bridge decrypted TLS 1.3/1.2 plaintext into WARDEN once per unique stream
                 * (dedup cache prevents repeated UI stream views from injecting duplicate alerts). */
                static pthread_mutex_t s_dec_dedup_mu = PTHREAD_MUTEX_INITIALIZER;
                static char s_dec_keys[64][128];
                static int s_dec_head = 0;
                char dkey[128];
                snprintf(dkey, sizeof(dkey), "%.40s:%d->%.40s:%d|%zu|%zu",
                         ipa, pa, ipb, pb, pc2s_len, ps2c_len);
                int already_fed = 0;
                pthread_mutex_lock(&s_dec_dedup_mu);
                for (int dk = 0; dk < 64; dk++) {
                    if (s_dec_keys[dk][0] && strcmp(s_dec_keys[dk], dkey) == 0) {
                        already_fed = 1;
                        break;
                    }
                }
                if (!already_fed) {
                    snprintf(s_dec_keys[s_dec_head], sizeof(s_dec_keys[0]), "%s", dkey);
                    s_dec_head = (s_dec_head + 1) % 64;
                }
                pthread_mutex_unlock(&s_dec_dedup_mu);
                if (!already_fed) {
                    if (pc2s && pc2s_len > 0)
                        ids_process_decrypted_payload(ipa, ipb, (uint16_t)pa, (uint16_t)pb,
                                                      1, pc2s, (int)(pc2s_len > 16384 ? 16384 : pc2s_len));
                    if (ps2c && ps2c_len > 0)
                        ids_process_decrypted_payload(ipb, ipa, (uint16_t)pb, (uint16_t)pa,
                                                      0, ps2c, (int)(ps2c_len > 16384 ? 16384 : ps2c_len));
                }
            }
        }

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "decrypted", decrypted);
        web_jb_kv_str(&b, &f, "tls_info", dec_info);
        web_jb_kv_int(&b, &f, "c2s_bytes", (long long)(decrypted ? pc2s_len : c2s.len));
        web_jb_kv_int(&b, &f, "s2c_bytes", (long long)(decrypted ? ps2c_len : s2c.len));
        ai_buf_append_str(&b, ",\"c2s_hex\":");
        append_hex(&b, decrypted ? pc2s : (const unsigned char *)c2s.data,
                   decrypted ? pc2s_len : c2s.len, 16384);
        ai_buf_append_str(&b, ",\"s2c_hex\":");
        append_hex(&b, decrypted ? ps2c : (const unsigned char *)s2c.data,
                   decrypted ? ps2c_len : s2c.len, 16384);
        ai_buf_append_char(&b, '}');
        free(pc2s);
        free(ps2c);
        ai_buf_free(&c2s);
        ai_buf_free(&s2c);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/keylog") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        size_t blen = 0;
        char *body = web_read_body(conn, WEB_MAX_UPLOAD_DOC, &blen);
        if (!body || blen == 0) { free(body); return web_send_error(conn, 400, "Empty keylog payload"); }
        char kpath[512];
        if (ash_data_path("sslkeylog.txt", kpath, sizeof(kpath)) != 0)
            snprintf(kpath, sizeof(kpath), "/tmp/ashwire_sslkeylog.txt");
        FILE *f = fopen(kpath, "wb");
        if (!f) { free(body); return web_send_error(conn, 500, "Failed to save keylog"); }
        fwrite(body, 1, blen, f);
        fclose(f);
        free(body);
        int loaded = tls_keylog_load(kpath);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.keylog_upload", "sslkeylog.txt", "", loaded >= 0 ? 200 : 400);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"entries_loaded\":%d}", loaded);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/siphon/objects") == 0 && strcmp(m, "GET") == 0) {
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;
        CarvedObjectList list;
        memset(&list, 0, sizeof(list));
        if (pkts && got > 0) object_export_scan_packets(pkts, got, &list);
        free(pkts);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"objects\":[");
        for (int i = 0; i < list.count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "index", i);
            web_jb_kv_int(&b, &f, "packet_no", list.items[i].packet_no);
            web_jb_kv_str(&b, &f, "protocol", list.items[i].protocol);
            web_jb_kv_str(&b, &f, "src_ip", list.items[i].src_ip);
            web_jb_kv_str(&b, &f, "dst_ip", list.items[i].dst_ip);
            web_jb_kv_str(&b, &f, "filename", list.items[i].filename);
            web_jb_kv_str(&b, &f, "content_type", list.items[i].content_type);
            web_jb_kv_uint(&b, &f, "size", (unsigned long long)list.items[i].size);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        object_export_free(&list);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/siphon/objects/", 20) == 0 && strcmp(m, "GET") == 0) {
        int idx = -1;
        char trail = 0;
        if (sscanf(u + 20, "%d/download%c", &idx, &trail) != 1 || idx < 0)
            return web_send_error(conn, 404, "Carved object not found");
        int total_in_ring = full_monitor_packet_count();
        int fetch_n = total_in_ring;
        PacketRecord *pkts = fetch_n > 0 ? (PacketRecord *)calloc((size_t)fetch_n, sizeof(*pkts)) : NULL;
        int got = (pkts && fetch_n > 0) ? full_monitor_get_packets(pkts, fetch_n, 0) : 0;
        CarvedObjectList list;
        memset(&list, 0, sizeof(list));
        if (pkts && got > 0) object_export_scan_packets(pkts, got, &list);
        free(pkts);
        if (idx < 0 || idx >= list.count) {
            object_export_free(&list);
            return web_send_error(conn, 404, "Carved object not found");
        }
        int rc = web_send_mem_download(conn, list.items[idx].data, list.items[idx].size,
                                       "application/octet-stream", list.items[idx].filename);
        object_export_free(&list);
        return rc;
    }

    if (strcmp(u, "/api/siphon/pcap/upload") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        size_t blen = 0;
        char *body = web_read_body(conn, WEB_MAX_UPLOAD_PCAP, &blen);
        if (!body || blen < 24) { free(body); return web_send_error(conn, 400, "Invalid or too large PCAP upload"); }
        char tmp[] = "/tmp/ashwire_upload_XXXXXX";
        int ufd = mkstemp(tmp);
        if (ufd < 0) { free(body); return web_send_error(conn, 500, "Unable to stage PCAP"); }
        FILE *f = fdopen(ufd, "wb");
        if (!f) { close(ufd); unlink(tmp); free(body); return web_send_error(conn, 500, "Unable to stage PCAP"); }
        size_t wr = fwrite(body, 1, blen, f);
        fclose(f);
        free(body);
        if (wr != blen) { unlink(tmp); return web_send_error(conn, 500, "Unable to stage PCAP"); }

        int run_ids = web_get_query_int(conn, "run_ids", 1);
        char orig_name[180] = "";
        web_get_query_param(conn, "filename", orig_name, sizeof(orig_name));
        SiphonReplayStats st;
        pthread_mutex_lock(&g_web_pcap_upload_mu);
        int rc = siphon_open_recording(tmp, run_ids, &st);
        pthread_mutex_unlock(&g_web_pcap_upload_mu);
        unlink(tmp);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.pcap_upload",
                       orig_name[0] ? orig_name : "pcap", "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, st.err[0] ? st.err : "PCAP replay failed");
        siphon_loaded_pcap_set(orig_name[0] ? orig_name : "uploaded.pcap", "upload", run_ids, &st);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ok\":true,\"filename\":");
        ai_buf_append_json_str(&b, orig_name[0] ? orig_name : "uploaded.pcap");
        ai_buf_appendf(&b, ",\"packets\":%llu,\"bytes\":%llu,\"alerts\":%llu,\"hosts\":%d}",
                       (unsigned long long)st.packets, (unsigned long long)st.bytes,
                       (unsigned long long)st.alerts, st.hosts);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    /* Faz 4: Isolated Virtual-Clock PCAP Replay Sandbox (uploaded bytes OR existing evidence file) */
    if ((strcmp(u, "/api/siphon/pcap/sandbox") == 0 || strcmp(u, "/api/siphon/evidence/sandbox") == 0) &&
        strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        char target_path[512] = "";
        int unlink_after = 0;
        if (strcmp(u, "/api/siphon/evidence/sandbox") == 0) {
            AiJsonVal *body = web_read_json(conn, 2048);
            const char *fn = body ? ai_json_obj_str(body, "filename") : NULL;
            char fncp[180] = "";
            if (fn) snprintf(fncp, sizeof(fncp), "%.179s", fn);
            if (body) ai_json_free(body);
            if (!web_valid_filename(fncp)) return web_send_error(conn, 400, "Valid evidence filename required");
            char edir[300] = "";
            if (ash_data_path("evidence", edir, sizeof(edir)) != 0)
                snprintf(edir, sizeof(edir), "/tmp/ashwire/evidence");
            snprintf(target_path, sizeof(target_path), "%s/%s", edir, fncp);
        } else {
            size_t blen = 0;
            char *body = web_read_body(conn, WEB_MAX_UPLOAD_PCAP, &blen);
            if (!body || blen < 24) { free(body); return web_send_error(conn, 400, "Invalid or too large PCAP upload"); }
            snprintf(target_path, sizeof(target_path), "/tmp/ashwire_sandbox_XXXXXX");
            int sfd = mkstemp(target_path);
            if (sfd < 0) { free(body); return web_send_error(conn, 500, "Unable to stage sandbox PCAP"); }
            FILE *f = fdopen(sfd, "wb");
            if (!f) { close(sfd); unlink(target_path); free(body); return web_send_error(conn, 500, "Unable to stage sandbox PCAP"); }
            size_t wr = fwrite(body, 1, blen, f);
            fclose(f);
            free(body);
            if (wr != blen) { unlink(target_path); return web_send_error(conn, 500, "Unable to stage sandbox PCAP"); }
            unlink_after = 1;
        }

        SiphonSandboxReport *rep = (SiphonSandboxReport *)calloc(1, sizeof(*rep));
        if (!rep) {
            if (unlink_after) unlink(target_path);
            return web_send_error(conn, 500, "OOM");
        }
        int rc = siphon_replay_sandbox(target_path, 0, rep);
        if (unlink_after) unlink(target_path);
        web_auth_audit(&ctx->session, ctx->client_ip, "siphon.pcap_sandbox", "sandbox", "", rc == 0 ? 200 : 400);
        if (rc != 0) {
            char emsg[160];
            snprintf(emsg, sizeof(emsg), "%s", rep->err[0] ? rep->err : "Sandbox PCAP replay failed");
            free(rep);
            return web_send_error(conn, 400, emsg);
        }

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_bool(&b, &f, "ok", 1);
        web_jb_kv_bool(&b, &f, "isolated", 1);
        web_jb_kv_bool(&b, &f, "virtual_clock", 1);
        web_jb_kv_uint(&b, &f, "packets", (unsigned long long)rep->packets);
        web_jb_kv_uint(&b, &f, "bytes", (unsigned long long)rep->bytes);
        web_jb_kv_dbl(&b, &f, "span_sec", rep->span_sec);
        web_jb_kv_int(&b, &f, "datalink", rep->datalink);
        web_jb_kv_int(&b, &f, "alert_count", rep->alert_count);
        web_jb_kv_int(&b, &f, "beacon_count", rep->beacon_count);
        ai_buf_append_str(&b, ",\"alerts\":[");
        for (int i = 0; i < rep->alert_count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int af = 1;
            web_jb_kv_str(&b, &af, "ts", rep->alerts[i].timestamp);
            web_jb_kv_str(&b, &af, "sig_name", rep->alerts[i].sig_name);
            web_jb_kv_str(&b, &af, "severity", rep->alerts[i].severity);
            web_jb_kv_str(&b, &af, "src_ip", rep->alerts[i].src_ip);
            web_jb_kv_str(&b, &af, "dst_ip", rep->alerts[i].dst_ip);
            web_jb_kv_int(&b, &af, "dst_port", rep->alerts[i].dst_port);
            web_jb_kv_str(&b, &af, "mitre_tactic", rep->alerts[i].mitre_tactic);
            web_jb_kv_str(&b, &af, "mitre_id", rep->alerts[i].mitre_id);
            web_jb_kv_str(&b, &af, "description", rep->alerts[i].description);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"beacons\":[");
        for (int i = 0; i < rep->beacon_count; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_json_str(&b, rep->beacons[i]);
        }
        ai_buf_append_str(&b, "]}");
        free(rep);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strncmp(u, "/api/siphon/evidence/", 21) == 0 && strcmp(m, "GET") == 0) {
        const char *fname = u + 21;
        if (!web_valid_filename(fname))
            return web_send_error(conn, 400, "Invalid evidence filename");
        char edir[448], full[512];
        if (ash_data_path("evidence", edir, sizeof(edir)) != 0)
            snprintf(edir, sizeof(edir), "/tmp/ashwire/evidence");
        snprintf(full, sizeof(full), "%s/%s", edir, fname);
        return web_send_file_download(conn, full, "application/vnd.tcpdump.pcap", fname);
    }

    return 0;
}

/* ==================== ATLAS ==================== */

static int handle_atlas(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/atlas/graph") == 0 && strcmp(m, "GET") == 0) {
        int show_ext = web_get_query_int(conn, "external", 1);
        ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
        if (!scan) return web_send_error(conn, 500, "OOM");
        engine_runtime_get_scan(scan);
        ScopeCaptureState cst;
        scope_capture_get_state(&cst);
        char (*mips)[MAX_IP_LEN] = calloc(SCOPE_LIST_MAX, sizeof(*mips));
        if (!mips) { free(scan); return web_send_error(conn, 500, "OOM"); }
        int mcnt = scope_list(mips, SCOPE_LIST_MAX);

        AtlasGraph *g = (AtlasGraph *)calloc(1, sizeof(*g));
        if (!g) { free(mips); free(scan); return web_send_error(conn, 500, "OOM"); }
        atlas_update(scan, mips, mcnt, cst.capture_all, cst.active_ip,
                     show_ext, g);
        free(mips);
        free(scan);

        AtlasAttackPath paths[ATLAS_MAX_ATTACK_PATHS];
        int pn = atlas_get_attack_paths(paths, ATLAS_MAX_ATTACK_PATHS);

        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"summary\":{");
        int sf = 1;
        web_jb_kv_int(&b, &sf, "lan_count", g->lan_count);
        web_jb_kv_int(&b, &sf, "lan_total", g->lan_total);
        web_jb_kv_int(&b, &sf, "ext_count", g->ext_count);
        web_jb_kv_int(&b, &sf, "active_flows", g->active_flows);
        web_jb_kv_int(&b, &sf, "threat_nodes", g->threat_nodes);
        web_jb_kv_int(&b, &sf, "blocked_nodes", g->blocked_nodes);
        web_jb_kv_dbl(&b, &sf, "total_bps", g->total_bps);
        web_jb_kv_dbl(&b, &sf, "total_pps", g->total_pps);
        web_jb_kv_bool(&b, &sf, "mmdb_loaded", atlas_geoip_mmdb_loaded());
        web_jb_kv_bool(&b, &sf, "dbip_busy", g_web_dbip_busy ? 1 : 0);
        web_jb_kv_str(&b, &sf, "dbip_msg", g_web_dbip_msg);
        ai_buf_append_str(&b, "},\"nodes\":[");
        for (int i = 0; i < g->node_count; i++) {
            const AtlasNode *n = &g->nodes[i];
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "id", i);
            web_jb_kv_str(&b, &f, "key", n->key);
            web_jb_kv_str(&b, &f, "ip", n->ip);
            web_jb_kv_str(&b, &f, "mac", n->mac);
            web_jb_kv_str(&b, &f, "label", n->label);
            web_jb_kv_str(&b, &f, "hostname", n->hostname);
            web_jb_kv_str(&b, &f, "vendor", n->vendor);
            web_jb_kv_str(&b, &f, "device_type", n->device_type);
            web_jb_kv_str(&b, &f, "os_guess", n->os_guess);
            web_jb_kv_ipv6(&b, &f, n->mac);
            web_jb_kv_int(&b, &f, "kind", (int)n->kind);
            web_jb_kv_bool(&b, &f, "is_gateway", n->is_gateway);
            web_jb_kv_bool(&b, &f, "is_local", n->is_local);
            web_jb_kv_bool(&b, &f, "is_monitored", n->is_monitored);
            web_jb_kv_bool(&b, &f, "is_mitm_target", n->is_mitm_target);
            web_jb_kv_bool(&b, &f, "is_blocked", n->is_blocked);
            web_jb_kv_bool(&b, &f, "is_rate_limited", n->is_rate_limited);
            web_jb_kv_uint(&b, &f, "tx_bytes", (unsigned long long)n->tx_bytes);
            web_jb_kv_uint(&b, &f, "rx_bytes", (unsigned long long)n->rx_bytes);
            web_jb_kv_dbl(&b, &f, "bps_in", n->bps_in);
            web_jb_kv_dbl(&b, &f, "bps_out", n->bps_out);
            web_jb_kv_dbl(&b, &f, "pps", n->pps);
            web_jb_kv_str(&b, &f, "dominant_proto", n->dominant_proto);
            web_jb_kv_uint(&b, &f, "attack_score", n->attack_score);
            web_jb_kv_uint(&b, &f, "victim_score", n->victim_score);
            web_jb_kv_uint(&b, &f, "ids_flags", n->ids_flags);
            web_jb_kv_int(&b, &f, "alert_count", n->alert_count);
            web_jb_kv_int(&b, &f, "max_sev", n->max_sev);
            web_jb_kv_int(&b, &f, "open_ports", n->open_ports);
            web_jb_kv_int(&b, &f, "vuln_count", n->vuln_count);
            web_jb_kv_int(&b, &f, "crit_vulns", n->crit_vulns);
            web_jb_kv_dbl(&b, &f, "max_cvss", n->max_cvss);
            web_jb_kv_int(&b, &f, "arb_rule_count", n->arb_rule_count);
            web_jb_kv_int(&b, &f, "rl_down_kbps", n->rl_down_kbps);
            web_jb_kv_int(&b, &f, "rl_up_kbps", n->rl_up_kbps);
            web_jb_kv_bool(&b, &f, "aegis_protected", n->aegis_protected);
            web_jb_kv_int(&b, &f, "aegis_active_count", n->aegis_active_count);
            web_jb_kv_int(&b, &f, "aegis_pending_count", n->aegis_pending_count);
            web_jb_kv_str(&b, &f, "country", n->geo_country);
            web_jb_kv_str(&b, &f, "city", n->geo_city);
            web_jb_kv_str(&b, &f, "isp", n->geo_isp);
            web_jb_kv_str(&b, &f, "asn", n->geo_asn);
            web_jb_kv_str(&b, &f, "org", n->org_name);
            web_jb_kv_str(&b, &f, "domain", n->resolved_domain);
            web_jb_kv_str(&b, &f, "ptr_host", n->ptr_host);
            web_jb_kv_str(&b, &f, "service_hint", n->service_hint);
            web_jb_kv_int(&b, &f, "risk_score", n->risk_score);
            web_jb_kv_str(&b, &f, "risk_label", n->risk_label);
            web_jb_kv_int(&b, &f, "peer_count", n->peer_count);
            ai_buf_append_str(&b, ",\"top_domains\":[");
            for (int d = 0; d < n->top_domain_count; d++) {
                if (d > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, n->top_domains[d]);
            }
            ai_buf_append_str(&b, "],\"top_alerts\":[");
            for (int a = 0; a < n->top_alert_count; a++) {
                if (a > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, n->top_alerts[a]);
            }
            ai_buf_append_str(&b, "],\"open_port_list\":[");
            for (int p = 0; p < n->open_port_list_n; p++) {
                if (p > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, n->open_port_list[p]);
            }
            ai_buf_append_str(&b, "],\"ext_lan_peers\":[");
            for (int p = 0; p < n->ext_lan_peer_count; p++) {
                if (p > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, n->ext_lan_peers[p]);
            }
            ai_buf_append_str(&b, "]}");
        }
        ai_buf_append_str(&b, "],\"edges\":[");
        for (int i = 0; i < g->edge_count; i++) {
            const AtlasEdge *e = &g->edges[i];
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "src", e->src);
            web_jb_kv_int(&b, &f, "dst", e->dst);
            web_jb_kv_str(&b, &f, "proto", e->dominant_proto);
            web_jb_kv_dbl(&b, &f, "bps", e->bps);
            web_jb_kv_bool(&b, &f, "is_threat", e->is_attack);
            web_jb_kv_bool(&b, &f, "is_blocked", e->is_blocked);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"attack_paths\":[");
        for (int i = 0; i < pn; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "killchain", paths[i].killchain);
            web_jb_kv_dbl(&b, &f, "max_score", paths[i].max_score);
            web_jb_kv_str(&b, &f, "summary", paths[i].summary);
            ai_buf_append_str(&b, ",\"hops\":[");
            for (int h = 0; h < paths[i].hop_count; h++) {
                if (h > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_json_str(&b, paths[i].hops[h]);
            }
            ai_buf_append_str(&b, "]}");
        }
        ai_buf_append_str(&b, "]}");
        free(g);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/atlas/geoip-db/download") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (!g_web_dbip_busy) {
            g_web_dbip_busy = 1;
            snprintf(g_web_dbip_msg, sizeof(g_web_dbip_msg), "Downloading DB-IP Lite MMDB...");
            platform_thread_t t;
            if (platform_thread_create(&t, web_dbip_worker, NULL) == 0) platform_thread_detach(t);
            else g_web_dbip_busy = 0;
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "atlas.geoip_download", "dbip", "", 200);
        return web_send_ok(conn, "GeoIP database download started");
    }

    if (strncmp(u, "/api/atlas/geoip/", 17) == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        const char *ip = u + 17;
        atlas_request_geoip(ip);
        web_auth_audit(&ctx->session, ctx->client_ip, "atlas.geoip_lookup", ip, "", 200);
        char country[48] = "", org[64] = "", asn[64] = "";
        atlas_geoip_lookup_offline(ip, country, sizeof(country), org, sizeof(org), asn, sizeof(asn));
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_str(&b, &f, "ip", ip);
        web_jb_kv_str(&b, &f, "country", country);
        web_jb_kv_str(&b, &f, "org", org);
        web_jb_kv_str(&b, &f, "asn", asn);
        ai_buf_append_char(&b, '}');
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    return 0;
}

/* ==================== SONAR ==================== */

/* What a person looks for among thousands of targets: running, then the worst findings. */
static int sonar_cmp_relevance(const void *pa, const void *pb) {
    const PortScanTargetSummary *a = pa, *b = pb;
    if (a->is_scanning != b->is_scanning) return b->is_scanning - a->is_scanning;
    if (a->crit_vuln_count != b->crit_vuln_count) return b->crit_vuln_count - a->crit_vuln_count;
    if (a->total_vulns_found != b->total_vulns_found) return b->total_vulns_found - a->total_vulns_found;
    if (a->open_count != b->open_count) return b->open_count - a->open_count;
    return strcmp(a->target_ip, b->target_ip);
}

/* What the scan could not do as asked. Without it a limited scan looks like a clean device. */
static void sonar_jb_limits(AiBuf *b, int *first, int mask, int overflow, int cancelled) {
    static const struct { int bit; const char *name; } k[] = {
        { PS_DEGRADE_CONNECT, "connect" }, { PS_DEGRADE_RAW, "raw" },
        { PS_DEGRADE_MAC, "mac" }, { PS_DEGRADE_DECOY, "decoy" },
    };
    web_jb_kv_int(b, first, "results_overflow", overflow);
    web_jb_kv_bool(b, first, "cancelled", cancelled);
    ai_buf_append_str(b, ",\"limits\":[");
    for (size_t i = 0, n = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        if (!(mask & k[i].bit)) continue;
        if (n++) ai_buf_append_char(b, ',');
        ai_buf_append_json_str(b, k[i].name);
    }
    ai_buf_append_char(b, ']');
}

static int handle_sonar(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/sonar/scan") == 0) {
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 128 * 1024);      /* thousands of addresses */
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *target = ai_json_obj_str(body, "targets");
            const char *ports_s = ai_json_obj_str(body, "ports");
            int scan_type = ai_json_obj_int(body, "type", 0);
            int audit = ai_json_obj_bool(body, "audit", 0);
            if (!target || !target[0]) {
                ai_json_free(body);
                return web_send_error(conn, 400, "targets is required");
            }
            char (*expanded)[MAX_IP_LEN] = calloc(PS_MAX_TARGETS, sizeof(*expanded));
            const char **ptrs = calloc(PS_MAX_TARGETS, sizeof(*ptrs));
            char err[160] = "";
            int tn = expanded && ptrs ? portscan_expand_targets(target, expanded, PS_MAX_TARGETS, err, sizeof(err)) : 0;
            if (tn <= 0) { free(expanded); free(ptrs); ai_json_free(body); return web_send_error(conn, 400, err[0] ? err : "Invalid target"); }

            PortSpec spec;
            memset(&spec, 0, sizeof(spec));
            if (ports_s && ports_s[0] && strcasecmp(ports_s, "top100") != 0) {
                if (!portscan_parse_ports(ports_s, &spec, err, sizeof(err))) {
                    free(expanded);
                    free(ptrs);
                    ai_json_free(body);
                    return web_send_error(conn, 400, err[0] ? err : "Invalid port spec");
                }
            } else {
                portscan_spec_top(&spec, 100);
            }
            portscan_set_active_audit(audit);
            StealthConfig sc = STEALTH_CONFIG_DEFAULT;
            sc.timing_template = ai_json_obj_int(body, "timing", 3);
            if (sc.timing_template < 0) sc.timing_template = 0;
            if (sc.timing_template > 5) sc.timing_template = 5;
            if (ai_json_obj_get(body, "min_rate")) sc.min_rate = ai_json_obj_int(body, "min_rate", -1);
            if (ai_json_obj_get(body, "max_rate")) sc.max_rate = ai_json_obj_int(body, "max_rate", -1);
            if (ai_json_obj_get(body, "jitter")) sc.jitter_percent = ai_json_obj_int(body, "jitter", -1);
            if (ai_json_obj_get(body, "retransmits")) sc.max_retransmits = ai_json_obj_int(body, "retransmits", -1);
            if (ai_json_obj_get(body, "ttl_min")) sc.ttl_min = ai_json_obj_int(body, "ttl_min", 48);
            if (ai_json_obj_get(body, "ttl_max")) sc.ttl_max = ai_json_obj_int(body, "ttl_max", 128);
            if (ai_json_obj_get(body, "decoys")) {
                int dc = ai_json_obj_int(body, "decoys", 0);
                if (dc < 0) dc = 0;
                if (dc > PS_MAX_DECOYS) dc = PS_MAX_DECOYS;
                sc.decoy_count = dc;
            }
            sc.spoof_mac_enabled = ai_json_obj_bool(body, "mac_spoof", 0);
            sc.fragment_ip = ai_json_obj_bool(body, "fragment_ip", 0);
            sc.adaptive_timeout = ai_json_obj_bool(body, "adaptive_timeout", 1);
            sc.service_detect = ai_json_obj_bool(body, "service_detect", 1);
            int seq_mode = ai_json_obj_bool(body, "sequential", 0);
            portscan_set_stealth(sc);

            int spared = 0;
            for (int i = 0, k = 0, all = tn; i < all; i++) {
                if (hands_off(expanded[i], NULL)) { spared++; tn--; }
                else ptrs[k++] = expanded[i];
            }
            if (!tn && spared) {
                free(expanded);
                free(ptrs);
                ai_json_free(body);
                return web_send_error(conn, 409, HANDS_OFF_WHY);
            }
            if (demo_is_active()) {
                free(expanded);
                free(ptrs);
                ai_json_free(body);
                return web_send_error(conn, 409, "Active SONAR scans are disabled in demo mode");
            }
            int started = portscan_start_multi(ptrs, tn, (PortScanType)scan_type, &spec,
                                               seq_mode ? PS_MODE_SEQUENTIAL : PS_MODE_PARALLEL);
            free(expanded);
            free(ptrs);
            web_auth_audit(&ctx->session, ctx->client_ip, "sonar.scan_start", target, "", started ? 200 : 409);
            ai_json_free(body);
            if (!started) return web_send_error(conn, 409, "Failed to start SONAR scan (already running or invalid options)");
            return web_send_ok(conn, spared ? "SONAR scan started, without the devices that are never touched" : "SONAR scan started");
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            portscan_stop();
            web_auth_audit(&ctx->session, ctx->client_ip, "sonar.scan_stop", "", "", 200);
            return web_send_ok(conn, "SONAR scan stopped");
        }
    }

    if (strcmp(u, "/api/sonar/results") == 0 && strcmp(m, "GET") == 0) {
        char target_ip[MAX_IP_LEN] = "";
        web_get_query_param(conn, "ip", target_ip, sizeof(target_ip));

        if (target_ip[0]) {
            PortScanResults res;
            memset(&res, 0, sizeof(res));
            if (!portscan_get_results(target_ip, &res))
                return web_send_error(conn, 404, "Target scan results not found");
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "target_ip", res.target_ip);
            web_jb_kv_str(&b, &f, "os_guess", res.os_guess);
            web_jb_kv_int(&b, &f, "os_confidence", res.os_confidence);
            web_jb_kv_int(&b, &f, "open_count", res.open_count);
            web_jb_kv_int(&b, &f, "closed_count", res.closed_count);
            web_jb_kv_int(&b, &f, "filtered_count", res.filtered_count);
            web_jb_kv_int(&b, &f, "open_filtered_count", res.open_filtered_count);
            web_jb_kv_int(&b, &f, "total_scanned", res.total_scanned);
            web_jb_kv_int(&b, &f, "total_target_ports", res.total_target_ports);
            web_jb_kv_dbl(&b, &f, "scan_time_sec", res.scan_time_sec);
            web_jb_kv_dbl(&b, &f, "actual_pps", res.actual_pps);
            web_jb_kv_int(&b, &f, "total_vulns", res.total_vulns_found);
            web_jb_kv_dbl(&b, &f, "max_cvss", res.max_cvss);
            web_jb_kv_bool(&b, &f, "is_scanning", res.is_scanning);
            web_jb_kv_str(&b, &f, "scan_type", portscan_type_name(res.scan_type));
            sonar_jb_limits(&b, &f, res.degraded_mask, res.results_overflow, res.cancelled);
            ai_buf_append_str(&b, ",\"ports\":[");
            for (int i = 0; i < res.ports_count; i++) {
                const PortResult *pr = &res.ports[i];
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int pf = 1;
                web_jb_kv_int(&b, &pf, "port", pr->port);
                web_jb_kv_str(&b, &pf, "status", portscan_status_name(pr->status));
                web_jb_kv_str(&b, &pf, "service", pr->service);
                web_jb_kv_str(&b, &pf, "product", pr->product);
                web_jb_kv_str(&b, &pf, "version", pr->version);
                web_jb_kv_str(&b, &pf, "info", pr->info);
                web_jb_kv_str(&b, &pf, "banner", pr->banner);
                web_jb_kv_dbl(&b, &pf, "rtt_ms", pr->rtt_ms);
                web_jb_kv_int(&b, &pf, "ttl", pr->ttl);
                web_jb_kv_str(&b, &pf, "method", portscan_method_name(pr->actual_method));
                web_jb_kv_str(&b, &pf, "protocol",
                              pr->actual_method == PS_METHOD_UDP ? "udp" :
                              pr->actual_method == PS_METHOD_IP_PROTO ? "ip" : "tcp");
                web_jb_kv_int(&b, &pf, "version_confidence", pr->version_confidence);
                web_jb_kv_bool(&b, &pf, "is_ssl", pr->is_ssl);
                ai_buf_append_str(&b, ",\"vulns\":[");
                for (int v = 0; v < pr->vuln_count; v++) {
                    if (v > 0) ai_buf_append_char(&b, ',');
                    ai_buf_append_char(&b, '{');
                    int vf = 1;
                    web_jb_kv_str(&b, &vf, "cve", pr->vulns[v].cve_id);
                    web_jb_kv_str(&b, &vf, "severity", pr->vulns[v].severity);
                    web_jb_kv_dbl(&b, &vf, "cvss", pr->vulns[v].cvss);
                    web_jb_kv_bool(&b, &vf, "kev", pr->vulns[v].kev);
                    web_jb_kv_dbl(&b, &vf, "epss", pr->vulns[v].epss);
                    web_jb_kv_int(&b, &vf, "match_confidence", pr->vulns[v].match_confidence);
                    web_jb_kv_str(&b, &vf, "affected_range", pr->vulns[v].affected_range);
                    web_jb_kv_str(&b, &vf, "summary", pr->vulns[v].description);
                    web_jb_kv_str(&b, &vf, "recommendation", pr->vulns[v].recommendation);
                    ai_buf_append_char(&b, '}');
                }
                ai_buf_append_str(&b, "]}");
            }
            ai_buf_append_str(&b, "]}");
            portscan_free_results(&res);
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }

        PortScanTargetSummary *sums = calloc(PS_MAX_TARGETS, sizeof(*sums));
        if (!sums) return web_send_error(conn, 500, "OOM");
        int all = portscan_get_all_results(sums, PS_MAX_TARGETS), n = all;
        if (all > 500) {
            qsort(sums, (size_t)all, sizeof(*sums), sonar_cmp_relevance);
            n = 500;
        }
        CveDbInfo cinfo;
        cve_db_get_info(&cinfo);
        CveNvdInfo ninfo;
        cve_nvd_get_info(&ninfo);
        CveUpdateState cu;
        feed_update_cve_state(&cu);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"cve_updated\":%lld,\"running\":%s,\"cve_rules\":%d,\"cve_user_rules\":%d,\"nvd_rules\":%d,\"kev_count\":%d,\"audit_findings\":%d,\"cve_updating\":%s,\"cve_update_msg\":",
                       (long long)cu.updated, portscan_is_running() ? "true" : "false",
                       cinfo.rule_count, cinfo.user_rule_count,
                       ninfo.rule_count, ninfo.kev_count,
                       audit_store_finding_count(),
                       cu.running ? "true" : "false");
        ai_buf_append_json_str(&b, cu.message);
        ai_buf_appendf(&b, ",\"target_count\":%d,\"targets\":[", all);
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "target_ip", sums[i].target_ip);
            web_jb_kv_str(&b, &f, "scan_type", portscan_type_name(sums[i].scan_type));
            web_jb_kv_bool(&b, &f, "is_scanning", sums[i].is_scanning);
            web_jb_kv_bool(&b, &f, "scan_complete", sums[i].scan_complete);
            web_jb_kv_int(&b, &f, "open_count", sums[i].open_count);
            web_jb_kv_int(&b, &f, "total_scanned", sums[i].total_scanned);
            web_jb_kv_int(&b, &f, "total_target_ports", sums[i].total_target_ports);
            web_jb_kv_int(&b, &f, "total_vulns", sums[i].total_vulns_found);
            web_jb_kv_int(&b, &f, "crit_vulns", sums[i].crit_vuln_count);
            web_jb_kv_dbl(&b, &f, "max_cvss", sums[i].max_cvss);
            sonar_jb_limits(&b, &f, sums[i].degraded_mask, sums[i].results_overflow, sums[i].cancelled);
            ai_buf_append_char(&b, '}');
        }
        free(sums);
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sonar/import") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        size_t blen = 0;
        char *body = web_read_body(conn, WEB_MAX_UPLOAD_DOC, &blen);
        if (!body || blen == 0) { free(body); return web_send_error(conn, 400, "Empty scan import"); }
        SonarImportStats st;
        memset(&st, 0, sizeof(st));
        int rc = sonar_import_buffer(body, blen, &st);
        free(body);
        web_auth_audit(&ctx->session, ctx->client_ip, "sonar.import", sonar_import_format_name(st.format), "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, st.err[0] ? st.err : "Unsupported scan format");
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"format\":\"%s\",\"hosts\":%d,\"ports\":%d,\"vulns\":%d}",
                       sonar_import_format_name(st.format), st.hosts_imported, st.ports_imported, st.vulns_imported);
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/sonar/findings") == 0 && strcmp(m, "GET") == 0) {
        PortAuditReport *reps = calloc(PS_MAX_TARGETS, sizeof(*reps));      /* as many as the store holds */
        if (!reps) return web_send_error(conn, 500, "OOM");
        int n = portscan_get_audit_reports(reps, PS_MAX_TARGETS);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"findings\":[");
        int emitted = 0;
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < reps[i].finding_count; j++) {
                const AuditFinding *af = &reps[i].findings[j];
                if (emitted > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_str(&b, &f, "target_ip", reps[i].target_ip);
                web_jb_kv_int(&b, &f, "port", reps[i].port);
                web_jb_kv_str(&b, &f, "id", af->id);
                web_jb_kv_str(&b, &f, "severity", af->severity);
                web_jb_kv_str(&b, &f, "title", af->title);
                web_jb_kv_str(&b, &f, "evidence", af->evidence);
                web_jb_kv_str(&b, &f, "recommendation", af->recommendation);
                ai_buf_append_char(&b, '}');
                emitted++;
            }
        }
        free(reps);
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sonar/probes/run") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (demo_is_active()) return web_send_error(conn, 409, "Active YAML probes are disabled in demo mode");
        if (g_web_probes_busy) return web_send_error(conn, 409, "Custom YAML probe run already in progress");
        g_web_probes_busy = 1;
        pthread_t th;
        if (pthread_create(&th, NULL, web_sonar_probes_worker, NULL) == 0) {
            pthread_detach(th);
        } else {
            g_web_probes_busy = 0;
            return web_send_error(conn, 500, "Failed to launch probe worker");
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "sonar.probes_run", "probes", "", 202);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"started\":true,\"findings\":%d}", g_web_probes_last_findings);
        int rc = web_send_buf(conn, 202, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/sonar/cve/reload") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        cve_db_reload();
        portscan_recheck_vulns();
        web_auth_audit(&ctx->session, ctx->client_ip, "sonar.cve_reload", "cve_nvd", "", 200);
        return web_send_ok(conn, "CVE database reloaded");
    }

    if (strcmp(u, "/api/sonar/cve/update") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (demo_is_active()) return web_send_error(conn, 409, "CVE feed updates are disabled in demo mode");
        int rc_u = feed_update_cve_start();
        web_auth_audit(&ctx->session, ctx->client_ip, "sonar.cve_update", "cve_nvd", "", rc_u == 0 ? 200 : 409);
        if (rc_u < 0) return web_send_error(conn, 500, "Failed to start CVE feed update");
        if (rc_u > 0) return web_send_error(conn, 409, "CVE feed update already in progress");
        return web_send_ok(conn, "NVD/KEV/EPSS update started in background");
    }

    if (strcmp(u, "/api/sonar/probes") == 0) {
        if (strcmp(m, "GET") == 0) {
            SonarYamlProbe list[SONAR_YAML_MAX_PROBES];
            int n = sonar_yaml_list(list, SONAR_YAML_MAX_PROBES);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"probes\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_str(&b, &f, "id", list[i].id);
                web_jb_kv_str(&b, &f, "name", list[i].name);
                web_jb_kv_str(&b, &f, "severity", list[i].severity);
                web_jb_kv_str(&b, &f, "protocol", list[i].protocol);
                web_jb_kv_str(&b, &f, "path", list[i].path);
                web_jb_kv_str(&b, &f, "source_file", list[i].source_file);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, WEB_MAX_UPLOAD_DOC);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *fname = ai_json_obj_str(body, "filename");
            const char *yaml = ai_json_obj_str(body, "content");
            if (!fname || !web_valid_filename(fname) || !yaml || !yaml[0]) {
                ai_json_free(body);
                return web_send_error(conn, 400, "Valid filename and YAML content required");
            }
            size_t fnlen = strlen(fname);
            int yext_ok = (fnlen > 5 && strcasecmp(fname + fnlen - 5, ".yaml") == 0) ||
                          (fnlen > 4 && strcasecmp(fname + fnlen - 4, ".yml") == 0);
            if (!yext_ok) {
                ai_json_free(body);
                return web_send_error(conn, 400, "Probe filename must end with .yaml or .yml");
            }
            SonarYamlProbe parsed_probe;
            if (sonar_yaml_parse_buffer(yaml, strlen(yaml), fname, &parsed_probe) != 0) {
                ai_json_free(body);
                return web_send_error(conn, 400, "Invalid YAML probe syntax (requires id, name, protocol, path/payload)");
            }
            char pdir[448], fpath[512];
            ash_config_path("probes", pdir, sizeof(pdir));
            ash_ensure_dir(pdir, 0700);
            snprintf(fpath, sizeof(fpath), "%s/%s", pdir, fname);
            FILE *f = fopen(fpath, "wb");
            if (!f) { ai_json_free(body); return web_send_error(conn, 500, "Write failed"); }
            fwrite(yaml, 1, strlen(yaml), f);
            fclose(f);
            sonar_yaml_reload();
            web_auth_audit(&ctx->session, ctx->client_ip, "sonar.probe_upload", fname, "", 200);
            ai_json_free(body);
            return web_send_ok(conn, "Custom YAML probe uploaded");
        }
    }

    return 0;
}

/* ==================== ARBITER ==================== */

/* A rule for another device acts only while its traffic passes through here.
 * Redirecting it is the administrator's decision: tell them, do not just do it. */
enum { ROUTE_OK, ROUTE_NEEDS_REDIRECT, ROUTE_REDIRECTED, ROUTE_IMPOSSIBLE, ROUTE_LOCAL_ONLY, ROUTE_LIMIT };

static int policy_route(const char *ip, ScanResults *scan) {
    if (demo_is_active() || !scan) return ROUTE_OK;
    int pol = scope_capture_policy();
    int redirect = (pol == CAPTURE_REDIRECT);
    int is_wild = (strcmp(ip, "*") == 0);
    int remote = !is_wild && strcmp(ip, scan->local_ip) != 0 && strcmp(ip, scan->gateway_ip) != 0;
    /* Check CAPTURE_MIRROR BEFORE mirror_suspected() so SPAN mode is never misclassified */
    if (pol == CAPTURE_MIRROR) return ROUTE_IMPOSSIBLE;
    /* Wildcard '*' in passive mode without redirect only enforces on this host until LAN devices are redirected */
    if (is_wild && !redirect && !full_monitor_mirror_suspected() && !arp_spoof_is_running())
        return ROUTE_LOCAL_ONLY;
    /* Remote IP not present in local L2 ARP scan (e.g., remote Agent/NetFlow subnet) cannot be ARP-redirected */
    if (remote && scan->device_count > 0) {
        int in_lan = 0;
        for (int i = 0; i < scan->device_count; i++) {
            if (strcmp(scan->devices[i].ip, ip) == 0) { in_lan = 1; break; }
        }
        if (!in_lan) return ROUTE_IMPOSSIBLE;
    }
    if (remote && redirect) scope_add(ip);
    if (!full_monitor_is_on() && scan->local_iface[0]) scope_capture_start(scan, !remote);
    if (!remote || scope_redirect_active(ip) || full_monitor_mirror_suspected()) return ROUTE_OK;
    if (!redirect) return ROUTE_NEEDS_REDIRECT;
    scope_capture_refresh(scan, 1);
    if (scope_redirect_active(ip)) return ROUTE_REDIRECTED;
    return arp_spoof_get_target_count() >= ARP_SPOOF_MAX_TARGETS ? ROUTE_LIMIT : ROUTE_OK;
}

static int send_policy_ok(struct mg_connection *conn, const char *what, int route) {
    static const char *const more[] = {
        "",
        ", but it has no effect yet: the device's traffic does not pass through Ashwire. It needs ARP redirection",
        ". The device's traffic is now redirected through Ashwire (ARP)",
        ", but it cannot be enforced inline (device is outside local L2 ARP reach or SPAN/Mirror mode is active)",
        " (passive mode: applies to this host only until remote LAN devices are redirected or a router API backend is configured)",
        ", but it has no effect yet: the largest number of devices is already redirected. Use a mirror port, an agent or a router backend for this one",
    };
    char msg[256];
    snprintf(msg, sizeof(msg), "%s%s", what, more[route]);
    AiBuf b; ai_buf_init(&b);
    int f = 1;
    ai_buf_append_char(&b, '{');
    web_jb_kv_bool(&b, &f, "ok", 1);
    web_jb_kv_str(&b, &f, "message", msg);
    web_jb_kv_bool(&b, &f, "needs_redirect", route == ROUTE_NEEDS_REDIRECT);
    web_jb_kv_bool(&b, &f, "local_only", route == ROUTE_LOCAL_ONLY);
    web_jb_kv_bool(&b, &f, "over_limit", route == ROUTE_LIMIT);
    web_jb_kv_bool(&b, &f, "unreachable", route == ROUTE_IMPOSSIBLE);
    ai_buf_append_char(&b, '}');
    int rc = web_send_buf(conn, 200, &b);
    ai_buf_free(&b);
    return rc;
}

/* The policy engines keep CLOCK_MONOTONIC times; people read the clock on the wall. 0 stays 0. */
static long long wall_of_mono(double mono) {
    if (mono <= 0) return 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    double ago = (double)ts.tv_sec + (double)ts.tv_nsec / 1e9 - mono;
    return (long long)time(NULL) - (long long)(ago > 0 ? ago : 0);
}

static int handle_arbiter(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/arbiter/rules") == 0) {
        if (strcmp(m, "GET") == 0) {
            ArbiterStats st; arbiter_get_stats(&st);
            int n = arbiter_rule_count();
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"stats\":{");
            int sf = 1;
            web_jb_kv_bool(&b, &sf, "enabled", st.enabled);
            web_jb_kv_bool(&b, &sf, "raw_ready", st.raw_ready);
            web_jb_kv_bool(&b, &sf, "fw_ready", st.fw_ready);
            web_jb_kv_bool(&b, &sf, "mitm_running", arp_spoof_is_running());
            web_jb_kv_int(&b, &sf, "capture_mode", full_monitor_get_mode());
            web_jb_kv_uint(&b, &sf, "sinkholed", st.sinkholed);
            web_jb_kv_uint(&b, &sf, "rst_sent", st.rst_sent);
            web_jb_kv_uint(&b, &sf, "sent_total", st.sent_total);
            web_jb_kv_uint(&b, &sf, "icmp_sent", st.icmp_sent);
            web_jb_kv_uint(&b, &sf, "observed", st.observed);
            web_jb_kv_uint(&b, &sf, "fw_ip_rules", st.fw_ip_rules);
            web_jb_kv_uint(&b, &sf, "fw_dns_rules", st.fw_dns_rules);
            web_jb_kv_int(&b, &sf, "max_rules", ARB_MAX_RULES);
            web_jb_kv_str(&b, &sf, "sinkhole_ip", arbiter_get_sinkhole_ip());
            ai_buf_append_str(&b, "},\"rules\":[");
            for (int i = 0; i < n; i++) {
                ArbiterRule r;
                if (arbiter_get_rule(i, &r) != 0) continue;
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "index", i);
                web_jb_kv_str(&b, &f, "ip", r.ip);
                web_jb_kv_str(&b, &f, "domain", r.domain);
                web_jb_kv_int(&b, &f, "mode", r.mode);
                web_jb_kv_bool(&b, &f, "enabled", r.enabled);
                web_jb_kv_bool(&b, &f, "over_pause", r.over_pause);
                web_jb_kv_uint(&b, &f, "hits", r.hits);
                web_jb_kv_int(&b, &f, "last_hit", r.hits ? wall_of_mono(r.last_hit) : 0);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *ip = ai_json_obj_str(body, "ip");
            const char *dom = ai_json_obj_str(body, "domain");
            int mode = ai_json_obj_int(body, "mode", ARB_MODE_BOTH);
            if (!dom || !dom[0]) { ai_json_free(body); return web_send_error(conn, 400, "domain is required"); }
            const char *use_ip = (ip && ip[0]) ? ip : "*";

            /* Ensure Arbiter has network interface context before adding rule */
            ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
            if (scan) engine_runtime_get_scan(scan);
            if (!demo_is_active() && scan) {
                if (!scan->local_iface[0]) platform_get_default_interface(scan->local_iface, sizeof(scan->local_iface));
                if (scan->local_iface[0]) arbiter_set_iface(scan->local_iface);
                if (scan->local_ip[0]) arbiter_set_own_ip(scan->local_ip);
            }

            if (hands_off(use_ip, NULL)) { free(scan); return web_send_error(conn, 409, HANDS_OFF_WHY); }
            /* arbiter_add_rule() handles priming iptables/nftables and SQLite persistence */
            int rc = arbiter_add_rule(use_ip, dom, mode);
            if (rc >= 0) aegis_admin_took_over(AEGIS_ACT_ARBITER_BLK, use_ip, dom);

            /* Live enforcement bridge: remote LAN hosts need traffic routed via this
             * engine (MITM or SPAN) for DNS sinkhole / TCP RST / FORWARD DROP to act. */
            int route = rc >= 0 && !arbiter_backend_active() ? policy_route(use_ip, scan) : ROUTE_OK;
            if (scope_capture_policy() == CAPTURE_MIRROR) route = ROUTE_OK;   /* answers are injected there */
            free(scan);

            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.rule_add", dom, use_ip, rc >= 0 ? 200 : 400);
            ai_json_free(body);
            if (rc < 0) return web_send_error(conn, 400, "Failed to add block rule");
            return send_policy_ok(conn, "Domain block rule added", route);
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            char qip[ARB_IP_LEN] = "", qdom[ARB_DOMAIN_LEN] = "";
            web_get_query_param(conn, "ip", qip, sizeof(qip));
            web_get_query_param(conn, "domain", qdom, sizeof(qdom));
            if (!qdom[0]) return web_send_error(conn, 400, "domain query parameter required");
            int idx = arbiter_find_rule(qip[0] ? qip : "*", qdom);
            if (idx < 0) return web_send_error(conn, 404, "Rule not found");
            arbiter_remove_rule(idx);
            aegis_admin_took_over(AEGIS_ACT_ARBITER_BLK, qip[0] ? qip : "*", qdom);
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.rule_del", qdom, qip[0] ? qip : "*", 200);
            return web_send_ok(conn, "Rule removed");
        }
    }

    if (strcmp(u, "/api/arbiter/unblock") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *ip = ai_json_obj_str(body, "ip");
        const char *dom = ai_json_obj_str(body, "domain");
        char ip_cp[ARB_IP_LEN] = "", dom_cp[ARB_DOMAIN_LEN] = "";
        if (ip) snprintf(ip_cp, sizeof(ip_cp), "%s", ip);
        if (dom) snprintf(dom_cp, sizeof(dom_cp), "%s", dom);
        ai_json_free(body);
        if (!dom_cp[0]) return web_send_error(conn, 400, "domain is required");
        int nrem = arbiter_unblock_observed(ip_cp[0] ? ip_cp : "*", dom_cp);
        web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.unblock", dom_cp, ip_cp, nrem > 0 ? 200 : 404);
        if (nrem <= 0) return web_send_error(conn, 404, "No matching block rule found");
        return web_send_ok(conn, "Domain unblocked");
    }

    if (strcmp(u, "/api/arbiter/toggle") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 4096);
        if (body) {
            if (ai_json_obj_get(body, "enabled"))
                arbiter_set_enabled(ai_json_obj_bool(body, "enabled", 1));
            const char *sip = ai_json_obj_str(body, "sinkhole_ip");
            int sip_ok = !sip || !sip[0] || arbiter_validate_ipv4(sip);
            if (sip && sip[0] && sip_ok) arbiter_set_sinkhole_ip(sip);
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.toggle",
                           arbiter_is_enabled() ? "active" : "paused", sip && sip[0] ? sip : "", sip_ok ? 200 : 400);
            ai_json_free(body);
            if (!sip_ok) return web_send_error(conn, 400, "The sinkhole needs an IPv4 address");
        }
        return web_send_ok(conn, arbiter_is_enabled() ? "Arbiter blocking active" : "Arbiter blocking paused");
    }

    if (strncmp(u, "/api/arbiter/rules/", 19) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        if (strcmp(u + 19, "all") == 0) {
            arbiter_clear_rules();
            if (!demo_is_active()) arbiter_fw_clear();
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.rules_clear", "*", "", 200);
            return web_send_ok(conn, "All rules cleared");
        }
        int idx = atoi(u + 19);
        ArbiterRule r;
        if (arbiter_get_rule(idx, &r) == 0) {
            arbiter_remove_rule(idx);
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.rule_del", r.domain, r.ip, 200);
        }
        return web_send_ok(conn, "Rule removed");
    }

    if (strcmp(u, "/api/arbiter/observations") == 0 && strcmp(m, "GET") == 0) {
        /* ?ip= (several with commas), ?q= part of the name, ?blocked=1|0, ?limit= */
        char qip[1024] = "", q[ARB_DOMAIN_LEN] = "", qblk[4] = "", qlim[12] = "";
        web_get_query_param(conn, "ip", qip, sizeof(qip));
        web_get_query_param(conn, "q", q, sizeof(q));
        web_get_query_param(conn, "blocked", qblk, sizeof(qblk));
        web_get_query_param(conn, "limit", qlim, sizeof(qlim));
        int limit = qlim[0] ? atoi(qlim) : 1000;
        if (limit < 1 || limit > 5000) limit = 5000;
        ArbiterObs *obs = (ArbiterObs *)calloc(ARB_OBS_MAX, sizeof(*obs));
        if (!obs) return web_send_error(conn, 500, "OOM");
        int all = arbiter_observations(obs, ARB_OBS_MAX), n = 0, match = 0;
        for (int i = 0; i < all; i++) {
            if (qip[0]) {
                size_t l = strlen(obs[i].ip);
                const char *p = qip;
                while ((p = strstr(p, obs[i].ip)) != NULL &&
                       !((p == qip || p[-1] == ',') && (p[l] == ',' || !p[l]))) p += l;
                if (!p) continue;
            }
            if (q[0] && !strcasestr(obs[i].domain, q)) continue;
            if (qblk[0] && (qblk[0] == '1') != (obs[i].blocked != 0)) continue;
            match++;
            if (n < limit) obs[n++] = obs[i];
        }
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"total\":%d,\"matched\":%d,\"observations\":[", all, match);
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_str(&b, &f, "ip", obs[i].ip);
            web_jb_kv_str(&b, &f, "domain", obs[i].domain);
            web_jb_kv_int(&b, &f, "kind", obs[i].kind);
            web_jb_kv_uint(&b, &f, "count", obs[i].count);
            web_jb_kv_int(&b, &f, "last_seen", wall_of_mono(obs[i].last_seen));
            web_jb_kv_bool(&b, &f, "blocked", obs[i].blocked);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(obs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/arbiter/ratelimits") == 0) {
        if (strcmp(m, "GET") == 0) {
            ArbiterRateLimitRule *list = calloc(ARB_RL_MAX, sizeof(*list));
            if (!list) return web_send_error(conn, 500, "OOM");
            int total = 0;
            int n = arbiter_ratelimit_list(list, ARB_RL_MAX, &total);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"ratelimits\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_str(&b, &f, "ip", list[i].target_ip);
                web_jb_kv_int(&b, &f, "down_kbps", list[i].down_kbps);
                web_jb_kv_int(&b, &f, "up_kbps", list[i].up_kbps);
                web_jb_kv_bool(&b, &f, "applied", list[i].applied);
                web_jb_kv_int(&b, &f, "error", list[i].error);
                web_jb_kv_str(&b, &f, "error_text", arbiter_ratelimit_strerror(list[i].error));
                ai_buf_append_char(&b, '}');
            }
            free(list);
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *ip = ai_json_obj_str(body, "ip");
            int dn = ai_json_obj_int(body, "down_kbps", 0);
            int up = ai_json_obj_int(body, "up_kbps", 0);
            if (!ip || !ip[0]) { ai_json_free(body); return web_send_error(conn, 400, "ip is required"); }

            ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
            if (scan) engine_runtime_get_scan(scan);
            if (!demo_is_active() && scan) {
                if (!scan->local_iface[0]) platform_get_default_interface(scan->local_iface, sizeof(scan->local_iface));
                if (scan->local_iface[0]) arbiter_set_iface(scan->local_iface);
                if (scan->local_ip[0]) arbiter_set_own_ip(scan->local_ip);
            }

            int rc = arbiter_ratelimit_set(ip, dn, up);
            if (rc == ARB_RL_OK) aegis_admin_took_over(AEGIS_ACT_RATE_LIMIT, ip, NULL);
            int route = rc == ARB_RL_OK && (dn > 0 || up > 0) ? policy_route(ip, scan) : ROUTE_OK;
            free(scan);
            char p[96]; snprintf(p, sizeof(p), "{\"down\":%d,\"up\":%d}", dn, up);
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.ratelimit_set", ip, p, rc == ARB_RL_OK ? 200 : 400);
            ai_json_free(body);
            if (rc != ARB_RL_OK) return web_send_error(conn, 400, arbiter_ratelimit_strerror(rc));
            return send_policy_ok(conn, "Rate limit applied", route);
        }
    }

    if (strncmp(u, "/api/arbiter/ratelimits/", 24) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        const char *ip = u + 24;
        arbiter_ratelimit_remove(ip);
        aegis_admin_took_over(AEGIS_ACT_RATE_LIMIT, ip, NULL);
        web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.ratelimit_del", ip, "", 200);
        return web_send_ok(conn, "Rate limit removed");
    }

    if (strcmp(u, "/api/arbiter/backend") == 0) {
        if (strcmp(m, "GET") == 0) {
            ArbiterNftStatus nst;
            arbiter_nft_get_status(&nst);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_bool(&b, &f, "active", arbiter_backend_active());
            web_jb_kv_str(&b, &f, "type", arbiter_backend_type_name(arbiter_backend_active_type()));
            web_jb_kv_bool(&b, &f, "nft_available", nst.available);
            web_jb_kv_bool(&b, &f, "nft_ready", nst.ready);
            web_jb_kv_bool(&b, &f, "nft_named_sets", nst.named_sets);
            web_jb_kv_int(&b, &f, "nft_v4_elements", nst.v4_elements);
            web_jb_kv_int(&b, &f, "nft_v6_elements", nst.v6_elements);
            web_jb_kv_int(&b, &f, "nft_pair_elements", nst.pair_elements);
            web_jb_kv_str(&b, &f, "nft_table", nst.table_name);
            web_jb_kv_bool(&b, &f, "doh_block", arbiter_doh_block_get());
            if (strcmp(ctx->session.role, "admin") == 0) {
                ArbiterBackendConfig cfg; arbiter_backend_get_config(&cfg);
                ArbiterBackendCalls calls; arbiter_backend_get_calls(&calls);
                web_jb_kv_str(&b, &f, "endpoint", cfg.endpoint);
                web_jb_kv_str(&b, &f, "username", cfg.username);
                web_jb_kv_bool(&b, &f, "has_password", cfg.password[0] != '\0');
                web_jb_kv_bool(&b, &f, "has_token", cfg.token[0] != '\0');
                web_jb_kv_bool(&b, &f, "tls_verify", arbiter_backend_active() ? cfg.tls_verify : 1);
                web_jb_kv_uint(&b, &f, "calls_ok", calls.ok);
                web_jb_kv_uint(&b, &f, "calls_failed", calls.failed);
                web_jb_kv_int(&b, &f, "last_ok", (long long)calls.last_ok);
                web_jb_kv_int(&b, &f, "last_failed", (long long)calls.last_failed);
                memset(&cfg, 0, sizeof(cfg));
            }
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            int doh_err = 0;
            if (ai_json_obj_get(body, "doh_block")) {
                int doh = ai_json_obj_bool(body, "doh_block", 0);
                arbiter_doh_block_set(doh);
                if (!demo_is_active()) {
                    ash_settings_set_int("arbiter_doh_block", doh ? 1 : 0);
                    if (arbiter_doh_block_apply(doh) != 0) doh_err = 1;
                }
            }
            const char *btype = ai_json_obj_str(body, "type");
            int cfg_err = 0;
            if (btype && btype[0]) {
                int parsed = arbiter_backend_parse_type(btype);
                if (parsed < 0) {
                    cfg_err = 1;
                } else {
                    ArbiterBackendConfig cfg;
                    memset(&cfg, 0, sizeof(cfg));
                    cfg.type = (ArbiterBackendType)parsed;
                    const char *s;
                    if ((s = ai_json_obj_str(body, "endpoint")) != NULL) snprintf(cfg.endpoint, sizeof(cfg.endpoint), "%s", s);
                    if ((s = ai_json_obj_str(body, "username")) != NULL) snprintf(cfg.username, sizeof(cfg.username), "%s", s);
                    if ((s = ai_json_obj_str(body, "password")) != NULL) snprintf(cfg.password, sizeof(cfg.password), "%s", s);
                    if ((s = ai_json_obj_str(body, "token")) != NULL) snprintf(cfg.token, sizeof(cfg.token), "%s", s);
                    cfg.tls_verify = ai_json_obj_bool(body, "tls_verify", 1);
                    /* An empty secret keeps the saved one, but only for the same router:
                     * it must not travel to another address. */
                    ArbiterBackendConfig old; arbiter_backend_get_config(&old);
                    if (old.type == cfg.type && strcmp(old.endpoint, cfg.endpoint) == 0) {
                        if (!cfg.password[0]) snprintf(cfg.password, sizeof(cfg.password), "%s", old.password);
                        if (!cfg.token[0]) snprintf(cfg.token, sizeof(cfg.token), "%s", old.token);
                    }
                    memset(&old, 0, sizeof(old));
                    cfg.timeout_ms = 2500;
                    if (arbiter_backend_configure(&cfg) != 0) {
                        cfg_err = 1;
                    } else if (!demo_is_active()) {
                        ash_settings_set("arbiter_backend_type", arbiter_backend_type_name(cfg.type));
                        ash_settings_set("arbiter_backend_endpoint", cfg.endpoint);
                        ash_settings_set("arbiter_backend_user", cfg.username);
                        ash_settings_set("arbiter_backend_pass", cfg.password);
                        ash_settings_set("arbiter_backend_token", cfg.token);
                        ash_settings_set_int("arbiter_backend_tls_verify", cfg.tls_verify ? 1 : 0);
                    }
                }
            }
            web_auth_audit(&ctx->session, ctx->client_ip, "arbiter.backend_update", btype ? btype : "doh", "",
                           (cfg_err || doh_err) ? 400 : 200);
            ai_json_free(body);
            if (cfg_err) return web_send_error(conn, 400, "Invalid router backend type or endpoint URL");
            if (doh_err) return web_send_error(conn, 500, "Failed to apply DoH/DoT firewall rules (root required)");
            return web_send_ok(conn, "Arbiter backend updated");
        }
    }

    return 0;
}

/* ==================== AEGIS SOAR ==================== */

static int handle_aegis(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/aegis/mode") == 0) {
        if (strcmp(m, "GET") == 0) {
            AegisStats st; aegis_get_stats(&st);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "mode", (int)st.mode);
            web_jb_kv_str(&b, &f, "mode_name", aegis_mode_name(st.mode));
            web_jb_kv_int(&b, &f, "rule_count", st.rule_count);
            web_jb_kv_int(&b, &f, "enabled_rules", st.enabled_rules);
            web_jb_kv_int(&b, &f, "pending_count", st.pending_count);
            web_jb_kv_int(&b, &f, "active_count", st.active_count);
            web_jb_kv_int(&b, &f, "safelist_count", st.safelist_count);
            web_jb_kv_int(&b, &f, "baseline_count", st.baseline_count);
            web_jb_kv_uint(&b, &f, "total_triggers", (unsigned long long)st.total_triggers);
            web_jb_kv_uint(&b, &f, "total_applied", (unsigned long long)st.total_auto_applied);
            web_jb_kv_uint(&b, &f, "total_reverted", (unsigned long long)st.total_reverted);
            web_jb_kv_uint(&b, &f, "total_expired", (unsigned long long)st.total_expired);
            web_jb_kv_bool(&b, &f, "event_driven_active", st.event_driven_active);
            web_jb_kv_uint(&b, &f, "event_driven_hits", (unsigned long long)st.event_driven_hits);
            web_jb_kv_dbl(&b, &f, "avg_latency_ms", st.avg_latency_ms);
            web_jb_kv_uint(&b, &f, "webhook_queued", (unsigned long long)st.webhook_queued);
            web_jb_kv_uint(&b, &f, "webhook_sent", (unsigned long long)st.webhook_sent);
            web_jb_kv_uint(&b, &f, "webhook_failed", (unsigned long long)st.webhook_failed);
            web_jb_kv_int(&b, &f, "refcounted_blocks", st.refcounted_blocks);
            ai_buf_append_char(&b, '}');
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            int mode = ai_json_obj_int(body, "mode", (int)AEGIS_MODE_DRYRUN);
            if (mode < 0 || mode > 3) { ai_json_free(body); return web_send_error(conn, 400, "mode must be 0..3"); }
            aegis_set_mode((AegisMode)mode);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.mode_set", aegis_mode_name((AegisMode)mode), "", 200);
            return web_send_ok(conn, "AEGIS mode updated");
        }
    }

    if (strcmp(u, "/api/aegis/rules") == 0) {
        if (strcmp(m, "GET") == 0) {
            AegisRule rules[AEGIS_MAX_RULES];
            int n = aegis_get_rules(rules, AEGIS_MAX_RULES);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"rules\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "id", rules[i].id);
                web_jb_kv_str(&b, &f, "name", rules[i].name);
                web_jb_kv_bool(&b, &f, "enabled", rules[i].enabled);
                web_jb_kv_int(&b, &f, "trigger", (int)rules[i].trigger);
                web_jb_kv_str(&b, &f, "trigger_name", aegis_trigger_name(rules[i].trigger));
                web_jb_kv_int(&b, &f, "min_sev", rules[i].min_sev);
                web_jb_kv_int(&b, &f, "min_conf", rules[i].min_conf);
                web_jb_kv_dbl(&b, &f, "threshold_val", rules[i].threshold_val);
                web_jb_kv_str(&b, &f, "pattern", rules[i].pattern);
                web_jb_kv_str(&b, &f, "target_ip", rules[i].target_ip);
                web_jb_kv_str(&b, &f, "action_domain", rules[i].action_domain);
                web_jb_kv_str(&b, &f, "webhook_url", rules[i].webhook_url);
                web_jb_kv_str(&b, &f, "webhook_fmt", rules[i].webhook_fmt);
                web_jb_kv_bool(&b, &f, "has_webhook_auth", rules[i].webhook_auth[0] != '\0');
                web_jb_kv_int(&b, &f, "rl_down_kbps", rules[i].rl_down_kbps);
                web_jb_kv_int(&b, &f, "rl_up_kbps", rules[i].rl_up_kbps);
                web_jb_kv_uint(&b, &f, "actions", rules[i].actions);
                web_jb_kv_int(&b, &f, "ttl_sec", rules[i].ttl_sec);
                web_jb_kv_int(&b, &f, "cooldown_sec", rules[i].cooldown_sec);
                web_jb_kv_uint(&b, &f, "trigger_count", rules[i].trigger_count);
                web_jb_kv_int(&b, &f, "last_triggered", wall_of_mono(rules[i].last_triggered));
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "POST") == 0 || strcmp(m, "PUT") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 8192);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            AegisRule r;
            memset(&r, 0, sizeof(r));
            r.id = ai_json_obj_int(body, "id", 0);
            const char *nm = ai_json_obj_str(body, "name");
            snprintf(r.name, sizeof(r.name), "%s", (nm && nm[0]) ? nm : "Custom Rule");
            r.enabled = ai_json_obj_bool(body, "enabled", 1);
            r.trigger = (AegisTriggerKind)ai_json_obj_int(body, "trigger", 0);
            r.min_sev = ai_json_obj_int(body, "min_sev", 3);
            r.min_conf = ai_json_obj_int(body, "min_conf", 60);
            const AiJsonVal *tv = ai_json_obj_get(body, "threshold_val");
            r.threshold_val = (tv && tv->type == AI_JSON_NUMBER) ? (float)tv->u.num : 0.0f;
            const char *pat = ai_json_obj_str(body, "pattern");
            if (pat) snprintf(r.pattern, sizeof(r.pattern), "%s", pat);
            const char *tip = ai_json_obj_str(body, "target_ip");
            if (tip) snprintf(r.target_ip, sizeof(r.target_ip), "%s", tip);
            const char *adom = ai_json_obj_str(body, "action_domain");
            if (adom) snprintf(r.action_domain, sizeof(r.action_domain), "%s", adom);
            const char *wurl = ai_json_obj_str(body, "webhook_url");
            if (wurl) snprintf(r.webhook_url, sizeof(r.webhook_url), "%.255s", wurl);
            const char *wfmt = ai_json_obj_str(body, "webhook_fmt");
            if (wfmt) snprintf(r.webhook_fmt, sizeof(r.webhook_fmt), "%.23s", wfmt);
            const char *wauth = ai_json_obj_str(body, "webhook_auth");
            if (wauth) snprintf(r.webhook_auth, sizeof(r.webhook_auth), "%.127s", wauth);
            r.rl_down_kbps = ai_json_obj_int(body, "rl_down_kbps", 0);
            r.rl_up_kbps = ai_json_obj_int(body, "rl_up_kbps", 0);
            r.actions = (unsigned)ai_json_obj_int(body, "actions", (int)AEGIS_ACT_NOTIFY);
            r.ttl_sec = ai_json_obj_int(body, "ttl_sec", 300);
            r.cooldown_sec = ai_json_obj_int(body, "cooldown_sec", 60);
            /* A rule that can never fire, or that acts otherwise than written, is not saved. */
            const char *bad =
                (int)r.trigger < 0 || r.trigger >= AEGIS_TRG_COUNT ? "Unknown trigger" :
                r.min_sev < 1 || r.min_sev > 4 ? "min_sev must be 1..4" :
                r.min_conf < 0 || r.min_conf > 100 ? "min_conf must be 0..100" :
                r.ttl_sec < 0 || r.cooldown_sec < 0 || r.rl_down_kbps < 0 || r.rl_up_kbps < 0 || r.threshold_val < 0 ? "Times, limits and thresholds cannot be negative" :
                r.actions & ~0x1FFu ? "Unknown action" :
                r.target_ip[0] && !arbiter_validate_ip(r.target_ip) ? "target_ip is not an IP address" :
                r.trigger == AEGIS_TRG_DOMAIN && !r.pattern[0] ? "A site rule needs a pattern, or it never fires" :
                (r.actions & AEGIS_ACT_WEBHOOK) && strncmp(r.webhook_url, "https://", 8) != 0 && strncmp(r.webhook_url, "http://", 7) != 0 ? "The webhook needs an http(s) address" :
                (r.actions & AEGIS_ACT_ARBITER_BLK) && r.trigger != AEGIS_TRG_DOMAIN && !r.action_domain[0] ? "Blocking a site needs the name of the site" : NULL;
            if (bad) { ai_json_free(body); return web_send_error(conn, 400, bad); }
            int id = aegis_upsert_rule(&r);
            ai_json_free(body);
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.rule_upsert", r.name, "", id > 0 ? 200 : 400);
            if (id <= 0) return web_send_error(conn, 400, "Unable to save playbook rule (table full or invalid rule)");
            return web_send_ok(conn, "Playbook rule saved");
        }
    }

    if (strcmp(u, "/api/aegis/rules/reset") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        aegis_reset_default_rules();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.rules_reset", "*", "", 200);
        return web_send_ok(conn, "Default playbook rules restored");
    }

    if (strcmp(u, "/api/aegis/save") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int rc = aegis_save_config();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.save", "*", "", rc == 0 ? 200 : 500);
        if (rc != 0) return web_send_error(conn, 500, "The playbooks could not be written to disk");
        return web_send_ok(conn, "AEGIS playbooks saved");
    }

    if (strcmp(u, "/api/aegis/playbook-chain") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        AiJsonVal *body = web_read_json(conn, 2048);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *tip = ai_json_obj_str(body, "target_ip");
        const char *tmac = ai_json_obj_str(body, "target_mac");
        const char *rsn = ai_json_obj_str(body, "reason");
        char ip_cp[46] = "", mac_cp[24] = "", rsn_cp[128] = "";
        if (tip) snprintf(ip_cp, sizeof(ip_cp), "%.45s", tip);
        if (tmac) snprintf(mac_cp, sizeof(mac_cp), "%.23s", tmac);
        if (rsn) snprintf(rsn_cp, sizeof(rsn_cp), "%.127s", rsn);
        ai_json_free(body);
        if (!ip_cp[0]) return web_send_error(conn, 400, "target_ip is required");
        char summary[160] = "";
        int rc = aegis_run_playbook_chain(ip_cp, mac_cp, rsn_cp, summary, sizeof(summary));
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.playbook_chain", ip_cp, "", rc == 0 ? 200 : 400);
        if (rc != 0) return web_send_error(conn, 400, "Playbook chain failed");
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"ok\":true,\"summary\":");
        ai_buf_append_json_str(&b, summary);
        ai_buf_append_char(&b, '}');
        int sr = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return sr;
    }

    if (strcmp(u, "/api/aegis/safelist/trust-current") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
        if (scan) {
            engine_runtime_get_scan(scan);
            aegis_refresh_baseline(scan);
            free(scan);
        }
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.trust_current", "*", "", scan ? 200 : 500);
        return web_send_ok(conn, "Current LAN devices trusted in baseline");
    }

    if (strncmp(u, "/api/aegis/rules/", 17) == 0) {
        int id = atoi(u + 17);
        const char *sub = strchr(u + 17, '/');
        if (sub && strcmp(sub, "/test") == 0 && strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            int ok = aegis_test_rule_dryrun(id, "10.0.0.99");
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.rule_test", u + 17, "", ok ? 200 : 404);
            if (!ok) return web_send_error(conn, 404, "Playbook rule not found");
            return web_send_ok(conn, "Playbook simulated (dry-run)");
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            int removed = aegis_delete_rule(id);
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.rule_del", u + 17, "", removed ? 200 : 404);
            if (!removed) return web_send_error(conn, 404, "Playbook rule not found");
            return web_send_ok(conn, "Playbook rule deleted");
        }
        if (strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            int on = aegis_toggle_rule(id);
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.rule_toggle", u + 17, on > 0 ? "on" : "off", on >= 0 ? 200 : 404);
            if (on < 0) return web_send_error(conn, 404, "Playbook rule not found");
            return web_send_ok(conn, on ? "Playbook rule is on" : "Playbook rule is off");
        }
    }

    if (strcmp(u, "/api/aegis/events") == 0 && strcmp(m, "GET") == 0) {
        AegisEvent *evs = (AegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(*evs));
        if (!evs) return web_send_error(conn, 500, "OOM");
        int n = aegis_get_events(evs, AEGIS_MAX_EVENTS);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"events\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "id", evs[i].id);
            web_jb_kv_int(&b, &f, "created_ts", (long long)evs[i].created_ts);
            web_jb_kv_int(&b, &f, "expires_ts", (long long)evs[i].expires_ts);
            web_jb_kv_int(&b, &f, "status", (int)evs[i].status);
            web_jb_kv_str(&b, &f, "status_name", aegis_status_name(evs[i].status));
            web_jb_kv_str(&b, &f, "rule_name", evs[i].rule_name);
            web_jb_kv_str(&b, &f, "target_ip", evs[i].target_ip);
            web_jb_kv_str(&b, &f, "target_mac", evs[i].target_mac);
            web_jb_kv_str(&b, &f, "domain", evs[i].domain);
            web_jb_kv_str(&b, &f, "detail", evs[i].detail);
            web_jb_kv_str(&b, &f, "outcome", evs[i].outcome);
            web_jb_kv_uint(&b, &f, "actions", evs[i].actions);
            web_jb_kv_uint(&b, &f, "applied", evs[i].applied_actions);
            web_jb_kv_int(&b, &f, "rule_id", evs[i].rule_id);
            web_jb_kv_int(&b, &f, "trigger", (int)evs[i].trigger);
            web_jb_kv_int(&b, &f, "rl_down_kbps", evs[i].rl_down_kbps);
            web_jb_kv_int(&b, &f, "rl_up_kbps", evs[i].rl_up_kbps);
            const char *pc = strrchr(evs[i].pcap_path, '/');
            web_jb_kv_str(&b, &f, "pcap", pc ? pc + 1 : "");
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        free(evs);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/aegis/events") == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        aegis_clear_history();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.clear_history", "*", "", 200);
        return web_send_ok(conn, "AEGIS event history cleared");
    }

    if (strcmp(u, "/api/aegis/events/approve-all") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int n = aegis_approve_all_pending();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.approve_all", "*", "", 200);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"count\":%d,\"message\":\"Approved %d pending action(s)\"}", n, n);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/aegis/events/reject-all") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int n = aegis_reject_all_pending();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.reject_all", "*", "", 200);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"count\":%d,\"message\":\"Rejected %d pending action(s)\"}", n, n);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/aegis/events/", 18) == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int id = atoi(u + 18);
        const char *act = strchr(u + 18, '/');
        if (act) {
            act++;
            if (strcmp(act, "approve") == 0) {
                int ok = aegis_approve_event(id);
                web_auth_audit(&ctx->session, ctx->client_ip, "aegis.approve", u + 18, "", ok ? 200 : 409);
                if (!ok) return web_send_error(conn, 409, "Event not pending or protected by safelist");
                return web_send_ok(conn, "Action approved");
            }
            if (strcmp(act, "reject") == 0) {
                int ok = aegis_reject_event(id);
                web_auth_audit(&ctx->session, ctx->client_ip, "aegis.reject", u + 18, "", ok ? 200 : 404);
                if (!ok) return web_send_error(conn, 404, "Pending event not found");
                return web_send_ok(conn, "Action rejected");
            }
            if (strcmp(act, "revert") == 0) {
                int ok = aegis_revert_event(id);
                web_auth_audit(&ctx->session, ctx->client_ip, "aegis.revert", u + 18, "", ok ? 200 : 404);
                if (!ok) return web_send_error(conn, 404, "Active event not found");
                return web_send_ok(conn, "Action reverted");
            }
        }
    }

    if (strcmp(u, "/api/aegis/emergency-undo") == 0 && strcmp(m, "POST") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int n = aegis_revert_all_active();
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.emergency_undo", "*", "", 200);
        AiBuf b; ai_buf_init(&b);
        ai_buf_appendf(&b, "{\"ok\":true,\"reverted\":%d}", n);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/aegis/safelist") == 0) {
        if (strcmp(m, "GET") == 0) {
            AegisSafeEntry *list = calloc(AEGIS_MAX_SAFELIST, sizeof(*list));
            if (!list) return web_send_error(conn, 500, "OOM");
            int n = aegis_get_safelist(list, AEGIS_MAX_SAFELIST);
            AiBuf b; ai_buf_init(&b);
            ai_buf_append_str(&b, "{\"safelist\":[");
            for (int i = 0; i < n; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_int(&b, &f, "index", i);
                web_jb_kv_str(&b, &f, "value", list[i].value);
                web_jb_kv_str(&b, &f, "note", list[i].note);
                web_jb_kv_bool(&b, &f, "hands_off", list[i].hands_off);
                ai_buf_append_char(&b, '}');
            }
            free(list);
            ai_buf_append_str(&b, "],\"servers\":[");
            IdsInfraInfo srv[64];
            const int sn = ids_infra_list(srv, 64);
            for (int i = 0; i < sn; i++) {
                if (i > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int f = 1;
                web_jb_kv_str(&b, &f, "ip", srv[i].ip);
                web_jb_kv_str(&b, &f, "role", srv[i].role);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
            int rc = web_send_buf(conn, 200, &b);
            ai_buf_free(&b);
            return rc;
        }
        if (strcmp(m, "PUT") == 0 || strcmp(m, "POST") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            AiJsonVal *body = web_read_json(conn, 4096);
            if (!body) return web_send_error(conn, 400, "Invalid JSON");
            const char *given = ai_json_obj_str(body, "value");
            const char *note = ai_json_obj_str(body, "note");
            /* Compared letter by letter later on: a typo would protect nobody, silently. */
            char val[64] = "";
            unsigned x[6]; char end;
            if (given && sscanf(given, " %2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x %c", &x[0], &x[1], &x[2], &x[3], &x[4], &x[5], &end) == 6)
                snprintf(val, sizeof(val), "%02x:%02x:%02x:%02x:%02x:%02x", x[0], x[1], x[2], x[3], x[4], x[5]);
            else if (given && arbiter_validate_ip(given)) snprintf(val, sizeof(val), "%.63s", given);
            int added = val[0] ? aegis_safelist_add(val, note ? note : "") : -2;
            const AiJsonVal *all = ai_json_obj_get(body, "hands_off");
            if (added >= 0 && all && aegis_safelist_hands_off(val, note ? note : "", ai_json_obj_bool(body, "hands_off", 0)) > 0) {
                added = 1;
                if (ai_json_obj_bool(body, "hands_off", 0)) web_let_go(val);
            }
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.safelist_add", val[0] ? val : given ? given : "", "", added >= 0 ? 200 : 400);
            ai_json_free(body);
            if (added == -2) return web_send_error(conn, 400, "That is neither an IP nor a MAC address");
            if (added < 0) return web_send_error(conn, 400, "The list of safe devices is full");
            return web_send_ok(conn, added ? "Added to safe devices" : "It is on the list already");
        }
        if (strcmp(m, "DELETE") == 0) {
            if (!require_admin(conn, ctx)) return 403;
            char val[64] = "";
            web_get_query_param(conn, "value", val, sizeof(val));
            int ok = aegis_safelist_remove_value(val);
            web_auth_audit(&ctx->session, ctx->client_ip, "aegis.safelist_del", val, "", ok ? 200 : 404);
            if (!ok) return web_send_error(conn, 404, "It is not on the list");
            return web_send_ok(conn, "Removed from safe devices");
        }
    }

    if (strncmp(u, "/api/aegis/safelist/", 20) == 0 && strcmp(m, "DELETE") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        int ok = aegis_safelist_remove(atoi(u + 20));
        web_auth_audit(&ctx->session, ctx->client_ip, "aegis.safelist_del", u + 20, "by index", ok ? 200 : 404);
        if (!ok) return web_send_error(conn, 404, "It is not on the list");
        return web_send_ok(conn, "Removed from safe devices");
    }

    return 0;
}

/* ==================== DOSSIER ==================== */

static DossierSnapshot *build_live_dossier(void) {
    DossierSnapshot *snap = dossier_alloc_snapshot();
    if (!snap) return NULL;
    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    if (!scan) { dossier_free_snapshot(snap); return NULL; }
    engine_runtime_get_scan(scan);
    ScopeCaptureState cst;
    scope_capture_get_state(&cst);
    char (*mips)[MAX_IP_LEN] = calloc(SCOPE_LIST_MAX, sizeof(*mips));
    if (!mips) { free(scan); dossier_free_snapshot(snap); return NULL; }
    int mcnt = scope_list(mips, SCOPE_LIST_MAX);
    dossier_build_snapshot(scan, mips, mcnt, cst.capture_all, cst.active_ip, snap);
    free(mips);
    free(scan);
    return snap;
}

static int handle_dossier(struct mg_connection *conn, const WebReqCtx *ctx) {
    const char *m = ctx->method;
    const char *u = ctx->uri;

    if (strcmp(u, "/api/dossier/summary") == 0 && strcmp(m, "GET") == 0) {
        int offset = web_get_query_int(conn, "offset", 0);
        int limit  = web_get_query_int(conn, "limit", 0);
        char only[MAX_IP_LEN] = "";   /* one device: its report, advice and events */
        web_get_query_param(conn, "ip", only, sizeof(only));
        int events = web_get_query_int(conn, "events", 60);
        if (events < 0 || events > DOSSIER_MAX_TIMELINE) events = DOSSIER_MAX_TIMELINE;
        if (offset < 0) offset = 0;
        if (limit < 0) limit = 0;
        DossierSnapshot *snap = build_live_dossier();
        if (!snap) return web_send_error(conn, 500, "OOM");
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_char(&b, '{');
        int f = 1;
        web_jb_kv_str(&b, &f, "posture_grade", snap->posture_letter);
        web_jb_kv_str(&b, &f, "posture_basis", snap->posture_basis);
        web_jb_kv_int(&b, &f, "risk_avg", snap->risk_avg);
        web_jb_kv_int(&b, &f, "risk_max", snap->risk_max);
        web_jb_kv_int(&b, &f, "host_count", snap->host_count);
        web_jb_kv_int(&b, &f, "total_hosts", snap->host_count);
        web_jb_kv_int(&b, &f, "offset", offset);
        web_jb_kv_int(&b, &f, "limit", limit);
        web_jb_kv_int(&b, &f, "cnt_critical", snap->cnt_critical);
        web_jb_kv_int(&b, &f, "cnt_high", snap->cnt_high);
        web_jb_kv_int(&b, &f, "cnt_medium", snap->cnt_medium);
        web_jb_kv_int(&b, &f, "cnt_low", snap->cnt_low);
        web_jb_kv_int(&b, &f, "cnt_clean", snap->cnt_clean);
        web_jb_kv_int(&b, &f, "cnt_unmeasured", snap->cnt_unmeasured);
        web_jb_kv_int(&b, &f, "total_open_ports", snap->total_open_ports);
        web_jb_kv_int(&b, &f, "total_vulns", snap->total_vulns);
        web_jb_kv_int(&b, &f, "total_alerts", snap->total_alerts);
        ai_buf_append_str(&b, ",\"hosts\":[");
        int start = offset < snap->host_count ? offset : snap->host_count;
        int end = (limit > 0 && start + limit < snap->host_count) ? (start + limit) : snap->host_count;
        for (int i = start, sent = 0; i < end; i++) {
            const DossierHost *h = &snap->hosts[i];
            if (only[0] && strcmp(h->ip, only) != 0) continue;
            if (sent++) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int hf = 1;
            web_jb_kv_str(&b, &hf, "ip", h->ip);
            web_jb_kv_str(&b, &hf, "mac", h->mac);
            web_jb_kv_str(&b, &hf, "hostname", h->hostname);
            web_jb_kv_str(&b, &hf, "vendor", h->vendor);
            web_jb_kv_str(&b, &hf, "device_type", h->device_type);
            web_jb_kv_str(&b, &hf, "os_guess", h->os_guess);
            web_jb_kv_int(&b, &hf, "discovered_at", (long long)h->discovered_at);
            web_jb_kv_int(&b, &hf, "last_seen", (long long)h->last_seen);
            web_jb_kv_dbl(&b, &hf, "bps_in", h->bps_in);
            web_jb_kv_dbl(&b, &hf, "bps_out", h->bps_out);
            web_jb_kv_bool(&b, &hf, "is_gateway", h->is_gateway);
            web_jb_kv_bool(&b, &hf, "is_local", h->is_local);
            web_jb_kv_bool(&b, &hf, "is_arp_blocked", h->is_arp_blocked);
            web_jb_kv_int(&b, &hf, "risk_warden", h->risk_warden);
            web_jb_kv_int(&b, &hf, "risk_sonar", h->risk_sonar);
            web_jb_kv_bool(&b, &hf, "measured", h->risk_grade != DOSSIER_RISK_UNKNOWN);
            web_jb_kv_bool(&b, &hf, "port_scanned", h->port_scanned);
            web_jb_kv_int(&b, &hf, "scanned_at", (long long)h->scanned_at);
            web_jb_kv_bool(&b, &hf, "traffic_seen", h->traffic_seen);
            web_jb_kv_int(&b, &hf, "risk_total", h->risk_total);
            web_jb_kv_str(&b, &hf, "risk_label", dossier_risk_label(h->risk_grade));
            web_jb_kv_str(&b, &hf, "risk_reasons", h->risk_reasons);
            web_jb_kv_int(&b, &hf, "alert_total", h->alert_total);
            web_jb_kv_int(&b, &hf, "open_ports", h->open_ports_total);
            web_jb_kv_int(&b, &hf, "vuln_total", h->vuln_total);
            web_jb_kv_dbl(&b, &hf, "max_cvss", h->max_cvss);
            web_jb_kv_str(&b, &hf, "analyst_tag", h->analyst_tag);
            web_jb_kv_str(&b, &hf, "analyst_note", h->analyst_note);
            ai_buf_append_str(&b, ",\"ports\":[");
            for (int pi = 0; pi < h->port_count; pi++) {
                if (pi > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int pf = 1;
                web_jb_kv_int(&b, &pf, "port", h->ports[pi].port);
                web_jb_kv_str(&b, &pf, "service", h->ports[pi].service);
                web_jb_kv_str(&b, &pf, "product", h->ports[pi].product);
                web_jb_kv_str(&b, &pf, "version", h->ports[pi].version);
                web_jb_kv_str(&b, &pf, "info", h->ports[pi].info);
                web_jb_kv_bool(&b, &pf, "is_ssl", h->ports[pi].is_ssl);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "],\"cves\":[");
            for (int ci = 0; ci < h->cve_count; ci++) {
                if (ci > 0) ai_buf_append_char(&b, ',');
                ai_buf_append_char(&b, '{');
                int cf = 1;
                web_jb_kv_int(&b, &cf, "port", h->cves[ci].port);
                web_jb_kv_str(&b, &cf, "cve_id", h->cves[ci].cve_id);
                web_jb_kv_str(&b, &cf, "severity", h->cves[ci].severity);
                web_jb_kv_dbl(&b, &cf, "cvss", h->cves[ci].cvss);
                web_jb_kv_str(&b, &cf, "description", h->cves[ci].description);
                web_jb_kv_str(&b, &cf, "recommendation", h->cves[ci].recommendation);
                web_jb_kv_bool(&b, &cf, "kev", h->cves[ci].kev);
                web_jb_kv_dbl(&b, &cf, "epss", h->cves[ci].epss);
                ai_buf_append_char(&b, '}');
            }
            ai_buf_append_str(&b, "]}");
        }
        ai_buf_append_str(&b, "],\"recommendations\":[");
        for (int i = 0, sent = 0; i < snap->rec_count; i++) {
            if (only[0] && strcmp(snap->recs[i].host_ip, only) != 0) continue;
            if (sent++) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int rf = 1;
            web_jb_kv_int(&b, &rf, "priority", snap->recs[i].priority);
            web_jb_kv_str(&b, &rf, "category", snap->recs[i].category);
            web_jb_kv_str(&b, &rf, "host_ip", snap->recs[i].host_ip);
            web_jb_kv_str(&b, &rf, "title", snap->recs[i].title);
            web_jb_kv_str(&b, &rf, "action", snap->recs[i].action);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "],\"timeline\":[");
        for (int i = 0, sent = 0; i < snap->timeline_count && sent < events; i++) {
            if (only[0] && strcmp(snap->timeline[i].host_ip, only) != 0) continue;
            if (sent++) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int tf = 1;
            web_jb_kv_int(&b, &tf, "ts", (long long)snap->timeline[i].ts);
            web_jb_kv_str(&b, &tf, "time_str", snap->timeline[i].time_str);
            web_jb_kv_str(&b, &tf, "source", dossier_source_label(snap->timeline[i].source));
            web_jb_kv_int(&b, &tf, "severity", snap->timeline[i].severity);
            web_jb_kv_str(&b, &tf, "host_ip", snap->timeline[i].host_ip);
            web_jb_kv_str(&b, &tf, "title", snap->timeline[i].title);
            web_jb_kv_str(&b, &tf, "detail", snap->timeline[i].detail);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        dossier_free_snapshot(snap);
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/dossier/checks") == 0 && strcmp(m, "GET") == 0) {
        DossierSnapshot *snap = build_live_dossier();
        if (!snap) return web_send_error(conn, 500, "OOM");
        DossierComplianceRow rows[24];
        int n = dossier_build_compliance(snap, rows, 24);
        dossier_free_snapshot(snap);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"checks\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "index", i + 1);
            web_jb_kv_str(&b, &f, "domain", rows[i].domain);
            web_jb_kv_str(&b, &f, "cis_v8", rows[i].cis_v8);
            web_jb_kv_str(&b, &f, "iso_27001", rows[i].iso_27001);
            web_jb_kv_str(&b, &f, "nis2_kvkk", rows[i].nis2_kvkk);
            web_jb_kv_str(&b, &f, "status", rows[i].status);
            web_jb_kv_str(&b, &f, "evidence", rows[i].evidence);
            web_jb_kv_str(&b, &f, "remediation", rows[i].remediation);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(u, "/api/dossier/trend") == 0 && strcmp(m, "GET") == 0) {
        StorageRiskPoint pts[90];
        int n = storage_load_risk_snapshots(pts, 90);
        AiBuf b; ai_buf_init(&b);
        ai_buf_append_str(&b, "{\"points\":[");
        for (int i = 0; i < n; i++) {
            if (i > 0) ai_buf_append_char(&b, ',');
            ai_buf_append_char(&b, '{');
            int f = 1;
            web_jb_kv_int(&b, &f, "ts", (long long)pts[i].ts);
            web_jb_kv_str(&b, &f, "grade", pts[i].grade);
            web_jb_kv_dbl(&b, &f, "avg_score", pts[i].avg_score);
            web_jb_kv_int(&b, &f, "crit_cves", pts[i].crit_cves);
            web_jb_kv_int(&b, &f, "active_alerts", pts[i].active_alerts);
            web_jb_kv_int(&b, &f, "host_count", pts[i].host_count);
            ai_buf_append_char(&b, '}');
        }
        ai_buf_append_str(&b, "]}");
        int rc = web_send_buf(conn, 200, &b);
        ai_buf_free(&b);
        return rc;
    }

    if (strncmp(u, "/api/dossier/notes/", 19) == 0 && strcmp(m, "PUT") == 0) {
        if (!require_admin(conn, ctx)) return 403;
        const char *key = u + 19;
        AiJsonVal *body = web_read_json(conn, 8192);
        if (!body) return web_send_error(conn, 400, "Invalid JSON");
        const char *tag = ai_json_obj_str(body, "tag");
        const char *note = ai_json_obj_str(body, "note");
        dossier_set_note(key, tag ? tag : "", note ? note : "");
        web_auth_audit(&ctx->session, ctx->client_ip, "dossier.note_set", key, "", 200);
        ai_json_free(body);
        return web_send_ok(conn, "Device note saved");
    }

    if (strcmp(u, "/api/dossier/export") == 0 && strcmp(m, "POST") == 0) {
        AiJsonVal *body = web_read_json(conn, 8192);
        DossierExportOpts opts;
        dossier_default_export_opts(&opts);
        char export_dir[] = "/tmp/ashwire_export_XXXXXX";
        if (!mkdtemp(export_dir)) {
            if (body) ai_json_free(body);
            return web_send_error(conn, 500, "Failed to create secure temp directory");
        }
        snprintf(opts.output_dir, sizeof(opts.output_dir), "%s", export_dir);
        const char *fmt = body ? ai_json_obj_str(body, "format") : "html";
        const char *title = body ? ai_json_obj_str(body, "title") : NULL;
        const char *host_ip = body ? ai_json_obj_str(body, "host_ip") : NULL;
        if (title && title[0]) snprintf(opts.title, sizeof(opts.title), "%s", title);
        if (host_ip && host_ip[0]) {
            opts.scope = DOSSIER_SCOPE_HOST;
            snprintf(opts.target_ip, sizeof(opts.target_ip), "%s", host_ip);
        }
        if (body) {
            const char *s;
            if ((s = ai_json_obj_str(body, "company")) && s[0]) snprintf(opts.company, sizeof(opts.company), "%s", s);
            if ((s = ai_json_obj_str(body, "client")) && s[0]) snprintf(opts.client, sizeof(opts.client), "%s", s);
            if ((s = ai_json_obj_str(body, "analyst")) && s[0]) snprintf(opts.analyst, sizeof(opts.analyst), "%s", s);
            if ((s = ai_json_obj_str(body, "classification")) && s[0]) snprintf(opts.classification, sizeof(opts.classification), "%s", s);
            if ((s = ai_json_obj_str(body, "exec_summary")) && s[0]) snprintf(opts.exec_summary, sizeof(opts.exec_summary), "%s", s);
            if (ai_json_obj_get(body, "inc_inventory"))       opts.inc_inventory       = ai_json_obj_bool(body, "inc_inventory", 1);
            if (ai_json_obj_get(body, "inc_warden"))          opts.inc_warden          = ai_json_obj_bool(body, "inc_warden", 1);
            if (ai_json_obj_get(body, "inc_sonar"))           opts.inc_sonar           = ai_json_obj_bool(body, "inc_sonar", 1);
            if (ai_json_obj_get(body, "inc_arbiter"))         opts.inc_arbiter         = ai_json_obj_bool(body, "inc_arbiter", 1);
            if (ai_json_obj_get(body, "inc_aegis"))           opts.inc_aegis           = ai_json_obj_bool(body, "inc_aegis", 1);
            if (ai_json_obj_get(body, "inc_timeline"))        opts.inc_timeline        = ai_json_obj_bool(body, "inc_timeline", 1);
            if (ai_json_obj_get(body, "inc_recommendations")) opts.inc_recommendations = ai_json_obj_bool(body, "inc_recommendations", 1);
            if (ai_json_obj_get(body, "inc_notes"))           opts.inc_notes           = ai_json_obj_bool(body, "inc_notes", 1);
            if (ai_json_obj_get(body, "inc_compliance"))      opts.inc_compliance      = ai_json_obj_bool(body, "inc_compliance", 1);
        }

        const char *ctype = "text/html; charset=utf-8";
        const char *dl = "ashwire-report.html";
        if (fmt && strcasecmp(fmt, "pdf") == 0) { opts.format = DOSSIER_FMT_PDF; ctype = "application/pdf"; dl = "ashwire-report.pdf"; }
        else if (fmt && strcasecmp(fmt, "json") == 0) { opts.format = DOSSIER_FMT_JSON; ctype = "application/json"; dl = "ashwire-report.json"; }
        else if (fmt && strcasecmp(fmt, "md") == 0) { opts.format = DOSSIER_FMT_MARKDOWN; ctype = "text/markdown"; dl = "ashwire-report.md"; }
        else if (fmt && strcasecmp(fmt, "csv") == 0) { opts.format = DOSSIER_FMT_CSV; ctype = "text/csv"; dl = "ashwire-report.csv"; }
        else if (fmt && strcasecmp(fmt, "sarif") == 0) { opts.format = DOSSIER_FMT_SARIF; ctype = "application/sarif+json"; dl = "ashwire-report.sarif.json"; }
        else { opts.format = DOSSIER_FMT_HTML; }
        if (body) ai_json_free(body);

        DossierSnapshot *snap = build_live_dossier();
        if (!snap) { rmdir(export_dir); return web_send_error(conn, 500, "OOM"); }
        static _Atomic int s_pdf_in_flight = 0;
        if (opts.format == DOSSIER_FMT_PDF && atomic_exchange(&s_pdf_in_flight, 1) != 0) {
            dossier_free_snapshot(snap);
            rmdir(export_dir);
            return web_send_error(conn, 429, "A PDF export is already in progress; please retry shortly");
        }
        char produced[512] = "", err[256] = "";
        int rc = dossier_export_report(snap, &opts, produced, sizeof(produced), err, sizeof(err));
        if (opts.format == DOSSIER_FMT_PDF) atomic_store(&s_pdf_in_flight, 0);
        dossier_free_snapshot(snap);
        web_auth_audit(&ctx->session, ctx->client_ip, "dossier.export", dl, "", rc == 0 ? 200 : 500);
        if (rc != 0 || !produced[0]) {
            if (produced[0]) unlink(produced);
            rmdir(export_dir);
            return web_send_error(conn, 500, err[0] ? err : "Report export failed");
        }
        if (strstr(produced, "_short.pdf")) dl = "ashwire-device-list.pdf";   /* see dossier_export_report() */
        int sr = web_send_file_download(conn, produced, ctype, dl);
        unlink(produced);
        rmdir(export_dir);
        return sr;
    }

    return 0;
}

int web_api_handle_security(struct mg_connection *conn, const WebReqCtx *ctx) {
    if (strncmp(ctx->uri, "/api/warden/", 12) == 0)  return handle_warden(conn, ctx);
    if (strncmp(ctx->uri, "/api/siphon/", 12) == 0)  return handle_siphon(conn, ctx);
    if (strncmp(ctx->uri, "/api/atlas/", 11) == 0)   return handle_atlas(conn, ctx);
    if (strncmp(ctx->uri, "/api/sonar/", 11) == 0)   return handle_sonar(conn, ctx);
    if (strncmp(ctx->uri, "/api/arbiter/", 13) == 0) return handle_arbiter(conn, ctx);
    if (strncmp(ctx->uri, "/api/aegis/", 11) == 0)   return handle_aegis(conn, ctx);
    if (strncmp(ctx->uri, "/api/dossier/", 13) == 0) return handle_dossier(conn, ctx);
    return 0;
}
