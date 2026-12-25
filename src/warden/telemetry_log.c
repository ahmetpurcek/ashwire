/*
 * telemetry_log.c — Zeek-Style Live Protocol Meta-Log X-Ray Engine
 */
#include "telemetry_log.h"
#include "warden.h"
#include "platform.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static platform_mutex_t g_tel_lock;
static int              g_tel_lock_init = 0;
static int              g_tel_inited = 0;

static TelFlowEntry *g_flows = NULL;
static int           g_flow_head = 0, g_flow_count = 0;
static uint64_t      g_flow_total = 0;

static TelDnsEntry  *g_dns = NULL;
static int           g_dns_head = 0, g_dns_count = 0;
static uint64_t      g_dns_total = 0;

static TelTlsEntry  *g_tls = NULL;
static int           g_tls_head = 0, g_tls_count = 0;
static uint64_t      g_tls_total = 0;

static TelHttpEntry *g_http = NULL;
static int           g_http_head = 0, g_http_count = 0;
static uint64_t      g_http_total = 0;

static TelSmbEntry  *g_smb = NULL;
static int           g_smb_head = 0, g_smb_count = 0;
static uint64_t      g_smb_total = 0;

static void tel_lock_ensure(void) {
    if (!g_tel_lock_init) {
        platform_mutex_init(&g_tel_lock);
        g_tel_lock_init = 1;
    }
}

static void tel_alloc_locked(void) {
    if (g_tel_inited) return;
    g_flows = (TelFlowEntry *)calloc(TEL_CAP_FLOWS, sizeof(TelFlowEntry));
    g_dns   = (TelDnsEntry *)calloc(TEL_CAP_DNS, sizeof(TelDnsEntry));
    g_tls   = (TelTlsEntry *)calloc(TEL_CAP_TLS, sizeof(TelTlsEntry));
    g_http  = (TelHttpEntry *)calloc(TEL_CAP_HTTP, sizeof(TelHttpEntry));
    g_smb   = (TelSmbEntry *)calloc(TEL_CAP_SMB, sizeof(TelSmbEntry));
    g_tel_inited = 1;
}

void telemetry_init(void) {
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_cleanup(void) {
    if (!g_tel_lock_init) return;
    platform_mutex_lock(&g_tel_lock);
    free(g_flows); g_flows = NULL;
    free(g_dns);   g_dns = NULL;
    free(g_tls);   g_tls = NULL;
    free(g_http);  g_http = NULL;
    free(g_smb);   g_smb = NULL;
    g_flow_head = g_flow_count = 0;
    g_dns_head  = g_dns_count  = 0;
    g_tls_head  = g_tls_count  = 0;
    g_http_head = g_http_count = 0;
    g_smb_head  = g_smb_count  = 0;
    g_flow_total = g_dns_total = g_tls_total = g_http_total = g_smb_total = 0;
    g_tel_inited = 0;
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_clear(void) {
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    if (g_flows) memset(g_flows, 0, sizeof(TelFlowEntry) * TEL_CAP_FLOWS);
    if (g_dns)   memset(g_dns,   0, sizeof(TelDnsEntry)  * TEL_CAP_DNS);
    if (g_tls)   memset(g_tls,   0, sizeof(TelTlsEntry)  * TEL_CAP_TLS);
    if (g_http)  memset(g_http,  0, sizeof(TelHttpEntry) * TEL_CAP_HTTP);
    if (g_smb)   memset(g_smb,   0, sizeof(TelSmbEntry)  * TEL_CAP_SMB);
    g_flow_head = g_flow_count = 0;
    g_dns_head  = g_dns_count  = 0;
    g_tls_head  = g_tls_count  = 0;
    g_http_head = g_http_count = 0;
    g_smb_head  = g_smb_count  = 0;
    g_flow_total = g_dns_total = g_tls_total = g_http_total = g_smb_total = 0;
    platform_mutex_unlock(&g_tel_lock);
}

static float tel_domain_entropy(const char *dom) {
    if (!dom || !dom[0]) return 0.0f;
    /* Compute Shannon entropy on the leftmost label (subdomain / SLD) */
    const char *dot = strchr(dom, '.');
    size_t len = dot ? (size_t)(dot - dom) : strlen(dom);
    if (len < 3) return 0.0f;
    int freq[256] = {0};
    for (size_t i = 0; i < len; i++)
        freq[(unsigned char)tolower((unsigned char)dom[i])]++;
    double ent = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;
            ent -= p * log2(p);
        }
    }
    return (float)ent;
}

static const char *tel_proto_str(uint8_t proto) {
    if (proto == 6) return "TCP";
    if (proto == 17) return "UDP";
    if (proto == 1) return "ICMP";
    return "IP";
}

void telemetry_record_flow(const char *src_ip, uint16_t src_port,
                           const char *dst_ip, uint16_t dst_port,
                           uint8_t proto, uint8_t direction,
                           uint64_t pkts, uint64_t bytes,
                           const char *source, const char *process_name,
                           uint32_t pid, const char *username,
                           const char *state, int ti_hit) {
    if (!src_ip || !src_ip[0] || !dst_ip || !dst_ip[0]) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    if (!g_flows) { platform_mutex_unlock(&g_tel_lock); return; }

    time_t now = time(NULL);
    if (direction == IDS_DIR_UNKNOWN)
        direction = ids_classify_direction_str(src_ip, dst_ip);

    /* Aggregate recent matching 5-tuple within last 120 entries */
    int check_n = g_flow_count < 128 ? g_flow_count : 128;
    for (int k = 0; k < check_n; k++) {
        int idx = (g_flow_head - 1 - k + TEL_CAP_FLOWS) % TEL_CAP_FLOWS;
        TelFlowEntry *f = &g_flows[idx];
        if (f->proto == proto && f->src_port == src_port && f->dst_port == dst_port &&
            strcmp(f->src_ip, src_ip) == 0 && strcmp(f->dst_ip, dst_ip) == 0 &&
            (now - f->last_seen) <= 120) {
            f->last_seen = now;
            f->packets += pkts;
            f->bytes += bytes;
            if (process_name && process_name[0] && !f->process_name[0])
                snprintf(f->process_name, sizeof(f->process_name), "%.47s", process_name);
            if (pid > 0 && f->process_pid == 0) f->process_pid = pid;
            if (username && username[0] && !f->username[0])
                snprintf(f->username, sizeof(f->username), "%.31s", username);
            if (state && state[0])
                snprintf(f->state, sizeof(f->state), "%.15s", state);
            if (ti_hit) f->ti_hit = 1;
            platform_mutex_unlock(&g_tel_lock);
            return;
        }
    }

    TelFlowEntry *e = &g_flows[g_flow_head];
    memset(e, 0, sizeof(*e));
    e->first_seen = now;
    e->last_seen = now;
    snprintf(e->src_ip, sizeof(e->src_ip), "%.45s", src_ip);
    snprintf(e->dst_ip, sizeof(e->dst_ip), "%.45s", dst_ip);
    e->src_port = src_port;
    e->dst_port = dst_port;
    e->proto = proto;
    e->direction = direction;
    e->packets = pkts ? pkts : 1;
    e->bytes = bytes;
    snprintf(e->source, sizeof(e->source), "%.23s", (source && source[0]) ? source : "local");
    if (process_name && process_name[0])
        snprintf(e->process_name, sizeof(e->process_name), "%.47s", process_name);
    e->process_pid = pid;
    if (username && username[0])
        snprintf(e->username, sizeof(e->username), "%.31s", username);
    if (state && state[0])
        snprintf(e->state, sizeof(e->state), "%.15s", state);
    e->ti_hit = ti_hit ? 1 : 0;

    g_flow_head = (g_flow_head + 1) % TEL_CAP_FLOWS;
    if (g_flow_count < TEL_CAP_FLOWS) g_flow_count++;
    g_flow_total++;
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_record_dns_ex(const char *src_ip, const char *dst_ip,
                             const char *query, const char *qtype,
                             const char *rcode, int is_response,
                             int dga_suspect, int ti_hit,
                             const char *source, const char *process_name,
                             const char *answers, uint32_t min_ttl) {
    if (!query || !query[0]) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    if (!g_dns) { platform_mutex_unlock(&g_tel_lock); return; }

    TelDnsEntry *e = &g_dns[g_dns_head];
    memset(e, 0, sizeof(*e));
    e->ts = time(NULL);
    if (src_ip) snprintf(e->src_ip, sizeof(e->src_ip), "%.45s", src_ip);
    if (dst_ip) snprintf(e->dst_ip, sizeof(e->dst_ip), "%.45s", dst_ip);
    snprintf(e->query, sizeof(e->query), "%.159s", query);
    snprintf(e->qtype, sizeof(e->qtype), "%.11s", (qtype && qtype[0]) ? qtype : "A");
    snprintf(e->rcode, sizeof(e->rcode), "%.15s",
             (rcode && rcode[0]) ? rcode : (is_response ? "NOERROR" : "QUERY"));
    e->entropy = tel_domain_entropy(query);
    e->is_response = is_response ? 1 : 0;
    e->dga_suspect = (dga_suspect || (e->entropy >= 3.85f && strlen(query) >= 16)) ? 1 : 0;
    e->ti_hit = ti_hit ? 1 : 0;
    snprintf(e->source, sizeof(e->source), "%.23s", (source && source[0]) ? source : "local");
    if (process_name && process_name[0])
        snprintf(e->process_name, sizeof(e->process_name), "%.47s", process_name);
    if (answers && answers[0])
        snprintf(e->answers, sizeof(e->answers), "%.127s", answers);
    e->min_ttl = min_ttl;

    g_dns_head = (g_dns_head + 1) % TEL_CAP_DNS;
    if (g_dns_count < TEL_CAP_DNS) g_dns_count++;
    g_dns_total++;
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_record_dns(const char *src_ip, const char *dst_ip,
                          const char *query, const char *qtype,
                          const char *rcode, int is_response,
                          int dga_suspect, int ti_hit,
                          const char *source, const char *process_name) {
    telemetry_record_dns_ex(src_ip, dst_ip, query, qtype, rcode, is_response,
                            dga_suspect, ti_hit, source, process_name, NULL, 0);
}

void telemetry_record_tls_ex(const char *src_ip, const char *dst_ip,
                             uint16_t dst_port, uint8_t direction,
                             const char *sni, const char *ja3,
                             const char *ja4, const char *ja3s,
                             const char *ja4s, const char *ja4x,
                             const char *cert_note, int ti_hit) {
    if ((!sni || !sni[0]) && (!ja3 || !ja3[0]) && (!ja3s || !ja3s[0]) &&
        (!ja4 || !ja4[0]) && (!ja4s || !ja4s[0]) && (!ja4x || !ja4x[0])) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    if (!g_tls) { platform_mutex_unlock(&g_tel_lock); return; }

    TelTlsEntry *e = &g_tls[g_tls_head];
    memset(e, 0, sizeof(*e));
    e->ts = time(NULL);
    if (src_ip) snprintf(e->src_ip, sizeof(e->src_ip), "%.45s", src_ip);
    if (dst_ip) snprintf(e->dst_ip, sizeof(e->dst_ip), "%.45s", dst_ip);
    e->dst_port = dst_port;
    e->direction = direction ? direction : ids_classify_direction_str(src_ip, dst_ip);
    if (sni) snprintf(e->sni, sizeof(e->sni), "%.127s", sni);
    if (ja3) snprintf(e->ja3, sizeof(e->ja3), "%.39s", ja3);
    if (ja4) snprintf(e->ja4, sizeof(e->ja4), "%.47s", ja4);
    if (ja3s) snprintf(e->ja3s, sizeof(e->ja3s), "%.39s", ja3s);
    if (ja4s) snprintf(e->ja4s, sizeof(e->ja4s), "%.47s", ja4s);
    if (ja4x) snprintf(e->ja4x, sizeof(e->ja4x), "%.47s", ja4x);
    if (cert_note) snprintf(e->cert_note, sizeof(e->cert_note), "%.95s", cert_note);
    e->ti_hit = ti_hit ? 1 : 0;

    g_tls_head = (g_tls_head + 1) % TEL_CAP_TLS;
    if (g_tls_count < TEL_CAP_TLS) g_tls_count++;
    g_tls_total++;
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_record_tls(const char *src_ip, const char *dst_ip,
                          uint16_t dst_port, uint8_t direction,
                          const char *sni, const char *ja3,
                          const char *ja4, const char *ja3s,
                          const char *cert_note, int ti_hit) {
    telemetry_record_tls_ex(src_ip, dst_ip, dst_port, direction, sni, ja3,
                            ja4, ja3s, NULL, NULL, cert_note, ti_hit);
}

void telemetry_record_http_ex(const char *src_ip, const char *dst_ip,
                              uint16_t dst_port, uint8_t direction,
                              const char *method, const char *host,
                              const char *uri, const char *user_agent,
                              const char *ja4h, int status_code) {
    if ((!method || !method[0]) && (!uri || !uri[0]) && status_code <= 0) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    if (!g_http) { platform_mutex_unlock(&g_tel_lock); return; }

    TelHttpEntry *e = &g_http[g_http_head];
    memset(e, 0, sizeof(*e));
    e->ts = time(NULL);
    if (src_ip) snprintf(e->src_ip, sizeof(e->src_ip), "%.45s", src_ip);
    if (dst_ip) snprintf(e->dst_ip, sizeof(e->dst_ip), "%.45s", dst_ip);
    e->dst_port = dst_port;
    e->direction = direction ? direction : ids_classify_direction_str(src_ip, dst_ip);
    if (method) snprintf(e->method, sizeof(e->method), "%.11s", method);
    if (host) snprintf(e->host, sizeof(e->host), "%.95s", host);
    if (uri) snprintf(e->uri, sizeof(e->uri), "%.159s", uri);
    if (user_agent) snprintf(e->user_agent, sizeof(e->user_agent), "%.95s", user_agent);
    if (ja4h) snprintf(e->ja4h, sizeof(e->ja4h), "%.63s", ja4h);
    e->status_code = status_code;

    g_http_head = (g_http_head + 1) % TEL_CAP_HTTP;
    if (g_http_count < TEL_CAP_HTTP) g_http_count++;
    g_http_total++;
    platform_mutex_unlock(&g_tel_lock);
}

void telemetry_record_http(const char *src_ip, const char *dst_ip,
                           uint16_t dst_port, uint8_t direction,
                           const char *method, const char *host,
                           const char *uri, const char *user_agent,
                           int status_code) {
    telemetry_record_http_ex(src_ip, dst_ip, dst_port, direction, method,
                             host, uri, user_agent, NULL, status_code);
}

void telemetry_record_smb(const char *src_ip, const char *dst_ip,
                          uint16_t dst_port, uint8_t direction,
                          const char *service, const char *detail) {
    if (!service || !service[0]) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    tel_alloc_locked();
    if (!g_smb) { platform_mutex_unlock(&g_tel_lock); return; }

    TelSmbEntry *e = &g_smb[g_smb_head];
    memset(e, 0, sizeof(*e));
    e->ts = time(NULL);
    if (src_ip) snprintf(e->src_ip, sizeof(e->src_ip), "%.45s", src_ip);
    if (dst_ip) snprintf(e->dst_ip, sizeof(e->dst_ip), "%.45s", dst_ip);
    e->dst_port = dst_port;
    e->direction = direction ? direction : ids_classify_direction_str(src_ip, dst_ip);
    snprintf(e->service, sizeof(e->service), "%.15s", service);
    if (detail) snprintf(e->detail, sizeof(e->detail), "%.127s", detail);

    g_smb_head = (g_smb_head + 1) % TEL_CAP_SMB;
    if (g_smb_count < TEL_CAP_SMB) g_smb_count++;
    g_smb_total++;
    platform_mutex_unlock(&g_tel_lock);
}

/* ---------- Structured Query Matcher ---------- */

static int tel_ci_sub(const char *hay, const char *ndl) {
    if (!ndl || !ndl[0]) return 1;
    if (!hay || !hay[0]) return 0;
    return strcasestr(hay, ndl) != NULL;
}

typedef struct {
    const char *src_ip;
    const char *dst_ip;
    const char *domain;
    const char *ja3;
    const char *ja4;
    const char *dir;
    const char *proc;
    const char *proto;
    const char *source;
    const char *extra1;
    const char *extra2;
} TelSearchFields;

static int tel_match_query(const char *query, const TelSearchFields *f) {
    if (!query || !query[0]) return 1;
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", query);
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
        if (strncasecmp(tok, "ip:", 3) == 0) {
            const char *v = tok + 3;
            if (!tel_ci_sub(f->src_ip, v) && !tel_ci_sub(f->dst_ip, v)) return 0;
        } else if (strncasecmp(tok, "domain:", 7) == 0) {
            if (!tel_ci_sub(f->domain, tok + 7)) return 0;
        } else if (strncasecmp(tok, "ja4:", 4) == 0) {
            if (!tel_ci_sub(f->ja4, tok + 4)) return 0;
        } else if (strncasecmp(tok, "ja3:", 4) == 0) {
            if (!tel_ci_sub(f->ja3, tok + 4)) return 0;
        } else if (strncasecmp(tok, "dir:", 4) == 0) {
            if (!tel_ci_sub(f->dir, tok + 4)) return 0;
        } else if (strncasecmp(tok, "proc:", 5) == 0) {
            if (!tel_ci_sub(f->proc, tok + 5)) return 0;
        } else if (strncasecmp(tok, "proto:", 6) == 0) {
            if (!tel_ci_sub(f->proto, tok + 6)) return 0;
        } else if (strncasecmp(tok, "src:", 4) == 0) {
            if (!tel_ci_sub(f->source, tok + 4)) return 0;
        } else {
            if (!tel_ci_sub(f->src_ip, tok) && !tel_ci_sub(f->dst_ip, tok) &&
                !tel_ci_sub(f->domain, tok) && !tel_ci_sub(f->ja3, tok) &&
                !tel_ci_sub(f->ja4, tok) && !tel_ci_sub(f->dir, tok) &&
                !tel_ci_sub(f->proc, tok) && !tel_ci_sub(f->proto, tok) &&
                !tel_ci_sub(f->source, tok) && !tel_ci_sub(f->extra1, tok) &&
                !tel_ci_sub(f->extra2, tok))
                return 0;
        }
    }
    return 1;
}

int telemetry_get_flows(const char *query, TelFlowEntry *out, int max) {
    if (!out || max <= 0) return 0;
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_flows) {
        for (int k = 0; k < g_flow_count && n < max; k++) {
            int idx = (g_flow_head - 1 - k + TEL_CAP_FLOWS) % TEL_CAP_FLOWS;
            const TelFlowEntry *e = &g_flows[idx];
            char pbuf[24];
            snprintf(pbuf, sizeof(pbuf), "%u:%u", e->src_port, e->dst_port);
            TelSearchFields sf = {
                e->src_ip, e->dst_ip, "", "", "",
                ids_direction_name(e->direction), e->process_name,
                tel_proto_str(e->proto), e->source, e->username, pbuf
            };
            if (tel_match_query(query, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_dns(const char *query, TelDnsEntry *out, int max) {
    if (!out || max <= 0) return 0;
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_dns) {
        for (int k = 0; k < g_dns_count && n < max; k++) {
            int idx = (g_dns_head - 1 - k + TEL_CAP_DNS) % TEL_CAP_DNS;
            const TelDnsEntry *e = &g_dns[idx];
            TelSearchFields sf = {
                e->src_ip, e->dst_ip, e->query, "", "", "",
                e->process_name, "DNS", e->source, e->qtype, e->rcode
            };
            if (tel_match_query(query, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_tls(const char *query, TelTlsEntry *out, int max) {
    if (!out || max <= 0) return 0;
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_tls) {
        for (int k = 0; k < g_tls_count && n < max; k++) {
            int idx = (g_tls_head - 1 - k + TEL_CAP_TLS) % TEL_CAP_TLS;
            const TelTlsEntry *e = &g_tls[idx];
            TelSearchFields sf = {
                e->src_ip, e->dst_ip, e->sni, e->ja3, e->ja4,
                ids_direction_name(e->direction), "", "TLS", "local",
                e->ja3s, e->cert_note
            };
            if (tel_match_query(query, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_http(const char *query, TelHttpEntry *out, int max) {
    if (!out || max <= 0) return 0;
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_http) {
        for (int k = 0; k < g_http_count && n < max; k++) {
            int idx = (g_http_head - 1 - k + TEL_CAP_HTTP) % TEL_CAP_HTTP;
            const TelHttpEntry *e = &g_http[idx];
            TelSearchFields sf = {
                e->src_ip, e->dst_ip, e->host, "", "",
                ids_direction_name(e->direction), "", "HTTP", "local",
                e->uri, e->user_agent
            };
            if (tel_match_query(query, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_smb(const char *query, TelSmbEntry *out, int max) {
    if (!out || max <= 0) return 0;
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_smb) {
        for (int k = 0; k < g_smb_count && n < max; k++) {
            int idx = (g_smb_head - 1 - k + TEL_CAP_SMB) % TEL_CAP_SMB;
            const TelSmbEntry *e = &g_smb[idx];
            TelSearchFields sf = {
                e->src_ip, e->dst_ip, "", "", "",
                ids_direction_name(e->direction), "", e->service, "local",
                e->detail, ""
            };
            if (tel_match_query(query, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

void telemetry_get_stats(TelemetryStats *out) {
    if (!out) return;
    tel_lock_ensure();
    platform_mutex_lock(&g_tel_lock);
    out->flow_count = g_flow_count;
    out->dns_count  = g_dns_count;
    out->tls_count  = g_tls_count;
    out->http_count = g_http_count;
    out->smb_count  = g_smb_count;
    out->total_flows_seen = g_flow_total;
    out->total_dns_seen   = g_dns_total;
    out->total_tls_seen   = g_tls_total;
    out->total_http_seen  = g_http_total;
    out->total_smb_seen   = g_smb_total;
    platform_mutex_unlock(&g_tel_lock);
}
