/*
 * telemetry_log.c — Zeek-Style Live Protocol Meta-Log X-Ray Engine
 */
#include "telemetry_log.h"
#include "warden.h"
#include "storage.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static platform_mutex_t g_tel_lock = PTHREAD_MUTEX_INITIALIZER;
static int              g_tel_lock_init = 1;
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

/* Faz 4: Batched SQLite Telemetry Archive buffer (flushed outside g_tel_lock) */
#define TEL_ARCH_BATCH 32
static StorageTelemetryRow g_arch_buf[TEL_ARCH_BATCH];
static int                 g_arch_n = 0;

/* Per thread: only the thread that analyses a file is muted. */
static __thread int g_tel_sandbox_mute = 0;
static time_t       g_tel_last_prune   = 0;

void telemetry_set_sandbox_mute(int mute) {
    g_tel_sandbox_mute = mute ? 1 : 0;
}

static void tel_stage_archive_and_unlock(const StorageTelemetryRow *row) {
    StorageTelemetryRow batch[TEL_ARCH_BATCH];
    int bn = 0;
    if (row && !demo_is_active() && storage_is_ready()) {
        if (g_arch_n < TEL_ARCH_BATCH) g_arch_buf[g_arch_n++] = *row;
        if (g_arch_n >= TEL_ARCH_BATCH) {
            memcpy(batch, g_arch_buf, sizeof(batch));
            bn = g_arch_n;
            g_arch_n = 0;
        }
    }
    int do_prune = 0;
    time_t now = time(NULL);
    if (!demo_is_active() && storage_is_ready() && now - g_tel_last_prune >= 21600) {
        g_tel_last_prune = now;
        do_prune = 1;
    }
    platform_mutex_unlock(&g_tel_lock);
    if (bn > 0) storage_insert_telemetry_batch(batch, bn);
    if (do_prune) storage_prune_telemetry_archive(30);
}

void telemetry_flush_archive(void) {
    if (!g_tel_lock_init || demo_is_active() || !storage_is_ready()) return;
    StorageTelemetryRow batch[TEL_ARCH_BATCH];
    int bn = 0;
    int do_prune = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_arch_n > 0) {
        bn = g_arch_n;
        memcpy(batch, g_arch_buf, (size_t)bn * sizeof(StorageTelemetryRow));
        g_arch_n = 0;
    }
    time_t now = time(NULL);
    if (now - g_tel_last_prune >= 21600) {
        g_tel_last_prune = now;
        do_prune = 1;
    }
    platform_mutex_unlock(&g_tel_lock);
    if (bn > 0) storage_insert_telemetry_batch(batch, bn);
    if (do_prune) storage_prune_telemetry_archive(30);
}

static void tel_lock_ensure(void) {
    (void)g_tel_lock_init;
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
    if (!demo_is_active() && storage_is_ready()) {
        g_tel_last_prune = time(NULL);
        storage_prune_telemetry_archive(30);
    }
}

void telemetry_cleanup(void) {
    if (!g_tel_lock_init) return;
    telemetry_flush_archive();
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
    if (g_tel_sandbox_mute) return;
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

    StorageTelemetryRow ar;
    memset(&ar, 0, sizeof(ar));
    ar.ts = e->last_seen;
    snprintf(ar.kind, sizeof(ar.kind), "flow");
    snprintf(ar.src_ip, sizeof(ar.src_ip), "%.45s", e->src_ip);
    snprintf(ar.dst_ip, sizeof(ar.dst_ip), "%.45s", e->dst_ip);
    ar.src_port = e->src_port;
    ar.dst_port = e->dst_port;
    ar.proto = e->proto;
    ar.direction = e->direction;
    ar.bytes = e->bytes;
    ar.packets = e->packets;
    snprintf(ar.proc, sizeof(ar.proc), "%.47s", e->process_name);
    snprintf(ar.source, sizeof(ar.source), "%.23s", e->source);
    snprintf(ar.summary, sizeof(ar.summary), "%s:%u -> %s:%u (%s)",
             e->src_ip, (unsigned)e->src_port, e->dst_ip, (unsigned)e->dst_port, e->state);
    ar.ti_hit = e->ti_hit;
    tel_stage_archive_and_unlock(&ar);
}

void telemetry_record_dns_ex(const char *src_ip, const char *dst_ip,
                             const char *query, const char *qtype,
                             const char *rcode, int is_response,
                             int dga_suspect, int ti_hit,
                             const char *source, const char *process_name,
                             const char *answers, uint32_t min_ttl) {
    if (g_tel_sandbox_mute) return;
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

    StorageTelemetryRow ar;
    memset(&ar, 0, sizeof(ar));
    ar.ts = e->ts;
    snprintf(ar.kind, sizeof(ar.kind), "dns");
    snprintf(ar.src_ip, sizeof(ar.src_ip), "%.45s", e->src_ip);
    snprintf(ar.dst_ip, sizeof(ar.dst_ip), "%.45s", e->dst_ip);
    ar.dst_port = 53;
    ar.proto = 17;
    snprintf(ar.domain, sizeof(ar.domain), "%.159s", e->query);
    snprintf(ar.proc, sizeof(ar.proc), "%.47s", e->process_name);
    snprintf(ar.source, sizeof(ar.source), "%.23s", e->source);
    snprintf(ar.summary, sizeof(ar.summary), "%s %s (%s)", e->qtype, e->query, e->rcode);
    ar.ti_hit = e->ti_hit;
    ar.dga_suspect = e->dga_suspect;
    tel_stage_archive_and_unlock(&ar);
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
    if (g_tel_sandbox_mute) return;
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

    StorageTelemetryRow ar;
    memset(&ar, 0, sizeof(ar));
    ar.ts = e->ts;
    snprintf(ar.kind, sizeof(ar.kind), "tls");
    snprintf(ar.src_ip, sizeof(ar.src_ip), "%.45s", e->src_ip);
    snprintf(ar.dst_ip, sizeof(ar.dst_ip), "%.45s", e->dst_ip);
    ar.dst_port = e->dst_port;
    ar.proto = 6;
    ar.direction = e->direction;
    snprintf(ar.domain, sizeof(ar.domain), "%.159s", e->sni);
    snprintf(ar.ja3, sizeof(ar.ja3), "%.39s", e->ja3);
    snprintf(ar.ja4, sizeof(ar.ja4), "%.47s", e->ja4);
    snprintf(ar.source, sizeof(ar.source), "local");
    snprintf(ar.summary, sizeof(ar.summary), "SNI=%s JA4=%s %s", e->sni, e->ja4, e->cert_note);
    ar.ti_hit = e->ti_hit;
    tel_stage_archive_and_unlock(&ar);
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
    if (g_tel_sandbox_mute) return;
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

    StorageTelemetryRow ar;
    memset(&ar, 0, sizeof(ar));
    ar.ts = e->ts;
    snprintf(ar.kind, sizeof(ar.kind), "http");
    snprintf(ar.src_ip, sizeof(ar.src_ip), "%.45s", e->src_ip);
    snprintf(ar.dst_ip, sizeof(ar.dst_ip), "%.45s", e->dst_ip);
    ar.dst_port = e->dst_port;
    ar.proto = 6;
    ar.direction = e->direction;
    snprintf(ar.domain, sizeof(ar.domain), "%.159s", e->host);
    snprintf(ar.ja4, sizeof(ar.ja4), "%.47s", e->ja4h);
    snprintf(ar.source, sizeof(ar.source), "local");
    snprintf(ar.summary, sizeof(ar.summary), "%s %s%s (%d)", e->method, e->host, e->uri, e->status_code);
    tel_stage_archive_and_unlock(&ar);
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
    if (g_tel_sandbox_mute) return;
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

    StorageTelemetryRow ar;
    memset(&ar, 0, sizeof(ar));
    ar.ts = e->ts;
    snprintf(ar.kind, sizeof(ar.kind), "smb");
    snprintf(ar.src_ip, sizeof(ar.src_ip), "%.45s", e->src_ip);
    snprintf(ar.dst_ip, sizeof(ar.dst_ip), "%.45s", e->dst_ip);
    ar.dst_port = e->dst_port;
    ar.proto = 6;
    ar.direction = e->direction;
    snprintf(ar.source, sizeof(ar.source), "local");
    snprintf(ar.summary, sizeof(ar.summary), "[%s] %s", e->service, e->detail);
    tel_stage_archive_and_unlock(&ar);
}

/* ---------- Faz 4: Full KQL / Lucene Query Matcher (AND/OR/NOT, wildcards, numeric ops) ---------- */

static int tel_glob_ci(const char *pat, const char *str) {
    if (!pat || !pat[0]) return 1;
    if (!str || !str[0]) return 0;
    const char *p = pat, *s = str;
    const char *star_p = NULL, *star_s = NULL;
    while (*s) {
        if (*p == '*') {
            while (*p == '*') p++;
            if (!*p) return 1;
            star_p = p;
            star_s = s;
        } else if (*p == '?' || tolower((unsigned char)*p) == tolower((unsigned char)*s)) {
            p++;
            s++;
        } else if (star_p) {
            p = star_p;
            s = ++star_s;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

static int tel_match_str_val(const char *hay, const char *ndl) {
    if (!ndl || !ndl[0]) return 1;
    if (!hay || !hay[0]) return 0;
    if (strchr(ndl, '*') || strchr(ndl, '?'))
        return tel_glob_ci(ndl, hay);
    return strcasestr(hay, ndl) != NULL;
}

static double tel_parse_size_num(const char *s) {
    if (!s || !s[0]) return 0.0;
    char *end = NULL;
    double v = strtod(s, &end);
    if (end && *end) {
        if (strncasecmp(end, "GB", 2) == 0 || *end == 'g' || *end == 'G') v *= 1024.0 * 1024.0 * 1024.0;
        else if (strncasecmp(end, "MB", 2) == 0 || *end == 'm' || *end == 'M') v *= 1024.0 * 1024.0;
        else if (strncasecmp(end, "KB", 2) == 0 || *end == 'k' || *end == 'K') v *= 1024.0;
    }
    return v;
}

static int tel_cmp_num(double actual, const char *op, double rhs) {
    if (strcmp(op, ">")  == 0) return actual > rhs;
    if (strcmp(op, ">=") == 0) return actual >= rhs;
    if (strcmp(op, "<")  == 0) return actual < rhs;
    if (strcmp(op, "<=") == 0) return actual <= rhs;
    if (strcmp(op, "!=") == 0) return fabs(actual - rhs) > 1e-6;
    return fabs(actual - rhs) <= 1e-6;
}

typedef struct {
    const char *kind;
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
    uint64_t    bytes;
    uint64_t    packets;
    uint16_t    dst_port;
    int         status_code;
    float       entropy;
    int         ti_hit;
    int         dga_suspect;
} TelSearchFields;

static int tel_is_known_kql_key(const char *key) {
    static const char *const k_keys[] = {
        "bytes", "pkts", "packets", "port", "dport", "status", "entropy",
        "ti", "dga", "ip", "src_ip", "dst_ip", "domain", "sni", "host",
        "ja4", "ja4h", "ja3", "dir", "proc", "process", "proto", "src",
        "source", "kind", NULL
    };
    for (int i = 0; k_keys[i]; i++)
        if (strcasecmp(key, k_keys[i]) == 0) return 1;
    return 0;
}

static int tel_eval_atom(const char *tok, const TelSearchFields *f) {
    if (!tok || !tok[0]) return 1;
    /* Strip surrounding quotes if present */
    char buf[256];
    snprintf(buf, sizeof(buf), "%.255s", tok);
    size_t bl = strlen(buf);
    if (bl >= 2 && buf[0] == '"' && buf[bl - 1] == '"') {
        memmove(buf, buf + 1, bl - 2);
        buf[bl - 2] = '\0';
    }

    /* Check operator syntax: field>=val, field>val, field<=val, field<val, field!=val, field=val, field:val.
     * Ignore ':' inside bare IPv6 (2001:db8::1), MAC (aa:bb:...), or URLs unless prefix is a known KQL key. */
    static const char *const k_ops[] = { ">=", "<=", "!=", ">", "<", "=", ":", NULL };
    const char *op_pos = NULL;
    const char *op_str = NULL;
    for (int oi = 0; k_ops[oi]; oi++) {
        const char *p = strstr(buf, k_ops[oi]);
        if (p && p > buf && (!op_pos || p < op_pos)) {
            if (strcmp(k_ops[oi], ":") == 0) {
                char ktmp[32];
                size_t kl = (size_t)(p - buf);
                if (kl >= sizeof(ktmp)) continue;
                memcpy(ktmp, buf, kl);
                ktmp[kl] = '\0';
                if (!tel_is_known_kql_key(ktmp)) continue;
            }
            op_pos = p;
            op_str = k_ops[oi];
        }
    }

    if (op_pos && op_str) {
        char key[32];
        size_t kl = (size_t)(op_pos - buf);
        if (kl >= sizeof(key)) kl = sizeof(key) - 1;
        memcpy(key, buf, kl);
        key[kl] = '\0';
        char val_buf[256];
        snprintf(val_buf, sizeof(val_buf), "%.255s", op_pos + strlen(op_str));
        size_t vl = strlen(val_buf);
        if (vl >= 2 && val_buf[0] == '"' && val_buf[vl - 1] == '"') {
            memmove(val_buf, val_buf + 1, vl - 2);
            val_buf[vl - 2] = '\0';
        }
        const char *val = val_buf;
        int is_neq = (strcmp(op_str, "!=") == 0);

        if (strcasecmp(key, "bytes") == 0) {
            return tel_cmp_num((double)f->bytes, strcmp(op_str, ":") == 0 ? "=" : op_str,
                               tel_parse_size_num(val));
        }
        if (strcasecmp(key, "pkts") == 0 || strcasecmp(key, "packets") == 0) {
            return tel_cmp_num((double)f->packets, strcmp(op_str, ":") == 0 ? "=" : op_str,
                               atof(val));
        }
        if (strcasecmp(key, "port") == 0 || strcasecmp(key, "dport") == 0) {
            return tel_cmp_num((double)f->dst_port, strcmp(op_str, ":") == 0 ? "=" : op_str,
                               atof(val));
        }
        if (strcasecmp(key, "status") == 0) {
            return tel_cmp_num((double)f->status_code, strcmp(op_str, ":") == 0 ? "=" : op_str,
                               atof(val));
        }
        if (strcasecmp(key, "entropy") == 0) {
            return tel_cmp_num((double)f->entropy, strcmp(op_str, ":") == 0 ? "=" : op_str,
                               atof(val));
        }
        if (strcasecmp(key, "ti") == 0) {
            int want = (strcasecmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcasecmp(val, "yes") == 0);
            return is_neq ? (f->ti_hit != want) : (f->ti_hit == want);
        }
        if (strcasecmp(key, "dga") == 0) {
            int want = (strcasecmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcasecmp(val, "yes") == 0);
            return is_neq ? (f->dga_suspect != want) : (f->dga_suspect == want);
        }

        int m = 0;
        if (strcasecmp(key, "ip") == 0)
            m = tel_match_str_val(f->src_ip, val) || tel_match_str_val(f->dst_ip, val);
        else if (strcasecmp(key, "src_ip") == 0)
            m = tel_match_str_val(f->src_ip, val);
        else if (strcasecmp(key, "dst_ip") == 0)
            m = tel_match_str_val(f->dst_ip, val);
        else if (strcasecmp(key, "domain") == 0 || strcasecmp(key, "sni") == 0 || strcasecmp(key, "host") == 0)
            m = tel_match_str_val(f->domain, val);
        else if (strcasecmp(key, "ja4") == 0 || strcasecmp(key, "ja4h") == 0)
            m = tel_match_str_val(f->ja4, val);
        else if (strcasecmp(key, "ja3") == 0)
            m = tel_match_str_val(f->ja3, val);
        else if (strcasecmp(key, "dir") == 0)
            m = tel_match_str_val(f->dir, val);
        else if (strcasecmp(key, "proc") == 0 || strcasecmp(key, "process") == 0)
            m = tel_match_str_val(f->proc, val);
        else if (strcasecmp(key, "proto") == 0)
            m = tel_match_str_val(f->proto, val);
        else if (strcasecmp(key, "src") == 0 || strcasecmp(key, "source") == 0)
            m = tel_match_str_val(f->source, val);
        else if (strcasecmp(key, "kind") == 0)
            m = tel_match_str_val(f->kind, val);
        else
            m = tel_match_str_val(f->extra1, buf) || tel_match_str_val(f->extra2, buf);
        return is_neq ? !m : m;
    }

    return tel_match_str_val(f->src_ip, buf) || tel_match_str_val(f->dst_ip, buf) ||
           tel_match_str_val(f->domain, buf) || tel_match_str_val(f->ja3, buf) ||
           tel_match_str_val(f->ja4, buf) || tel_match_str_val(f->dir, buf) ||
           tel_match_str_val(f->proc, buf) || tel_match_str_val(f->proto, buf) ||
           tel_match_str_val(f->source, buf) || tel_match_str_val(f->extra1, buf) ||
           tel_match_str_val(f->extra2, buf);
}

/* Recursive-descent KQL/Lucene query parser with full parenthesis grouping,
 * quoted phrases, NOT/!/- negation, implicit/explicit AND, and OR precedence. */
typedef enum {
    KT_EOF = 0,
    KT_LPAREN,
    KT_RPAREN,
    KT_OR,
    KT_AND,
    KT_NOT,
    KT_ATOM
} KqlTokKind;

typedef struct {
    KqlTokKind kind;
    char       text[256];
} KqlTok;

typedef struct {
    KqlTok toks[96];
    int    n;
    int    pos;
} KqlParser;

static void kql_tokenize(const char *q, KqlParser *p) {
    p->n = 0;
    p->pos = 0;
    const char *s = q;
    while (*s && p->n < 96) {
        while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
        if (!*s) break;
        if (*s == '(') {
            p->toks[p->n++].kind = KT_LPAREN;
            s++;
            continue;
        }
        if (*s == ')') {
            p->toks[p->n++].kind = KT_RPAREN;
            s++;
            continue;
        }
        if (s[0] == '|' && s[1] == '|') {
            p->toks[p->n++].kind = KT_OR;
            s += 2;
            continue;
        }
        if (s[0] == '&' && s[1] == '&') {
            p->toks[p->n++].kind = KT_AND;
            s += 2;
            continue;
        }
        if ((*s == '!' || *s == '-') && (s[1] == '(' || s[1] == ' ' || s[1] == '\t' || s[1] == '\0')) {
            p->toks[p->n++].kind = KT_NOT;
            s++;
            continue;
        }
        char buf[256];
        size_t bl = 0;
        int in_quote = 0;
        while (*s && bl < sizeof(buf) - 1) {
            if (*s == '"') {
                in_quote = !in_quote;
                buf[bl++] = *s++;
                continue;
            }
            if (!in_quote && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n' ||
                              *s == '(' || *s == ')' ||
                              (s[0] == '|' && s[1] == '|') ||
                              (s[0] == '&' && s[1] == '&'))) {
                break;
            }
            buf[bl++] = *s++;
        }
        buf[bl] = '\0';
        if (bl == 0) continue;
        if (strcasecmp(buf, "or") == 0) {
            p->toks[p->n++].kind = KT_OR;
        } else if (strcasecmp(buf, "and") == 0) {
            p->toks[p->n++].kind = KT_AND;
        } else if (strcasecmp(buf, "not") == 0) {
            p->toks[p->n++].kind = KT_NOT;
        } else {
            p->toks[p->n].kind = KT_ATOM;
            snprintf(p->toks[p->n].text, sizeof(p->toks[p->n].text), "%s", buf);
            p->n++;
        }
    }
}

static int kql_parse_or(KqlParser *p, const TelSearchFields *f, int depth);

static int kql_parse_primary(KqlParser *p, const TelSearchFields *f, int depth) {
    if (depth > 16 || p->pos >= p->n) return 1;
    KqlTok *t = &p->toks[p->pos];
    if (t->kind == KT_NOT) {
        p->pos++;
        return !kql_parse_primary(p, f, depth + 1);
    }
    if (t->kind == KT_LPAREN) {
        p->pos++;
        int v = kql_parse_or(p, f, depth + 1);
        if (p->pos < p->n && p->toks[p->pos].kind == KT_RPAREN) p->pos++;
        return v;
    }
    if (t->kind == KT_ATOM) {
        p->pos++;
        const char *atom = t->text;
        int neg = 0;
        if ((atom[0] == '-' || atom[0] == '!') && atom[1]) {
            neg = 1;
            atom++;
        }
        int hit = tel_eval_atom(atom, f);
        return neg ? !hit : hit;
    }
    /* Unexpected token: consume safely */
    p->pos++;
    return 1;
}

static int kql_parse_and(KqlParser *p, const TelSearchFields *f, int depth) {
    int acc = kql_parse_primary(p, f, depth + 1);
    while (p->pos < p->n) {
        KqlTokKind k = p->toks[p->pos].kind;
        if (k == KT_OR || k == KT_RPAREN) break;
        if (k == KT_AND) {
            p->pos++;
            if (p->pos >= p->n) break;
        }
        int rhs = kql_parse_primary(p, f, depth + 1);
        acc = acc && rhs;
    }
    return acc;
}

static int kql_parse_or(KqlParser *p, const TelSearchFields *f, int depth) {
    int acc = kql_parse_and(p, f, depth + 1);
    while (p->pos < p->n && p->toks[p->pos].kind == KT_OR) {
        p->pos++;
        if (p->pos >= p->n) break;
        int rhs = kql_parse_and(p, f, depth + 1);
        acc = acc || rhs;
    }
    return acc;
}

static int tel_match_parsed(const KqlParser *tpl, const TelSearchFields *f) {
    if (!tpl || tpl->n == 0) return 1;
    KqlParser p = *tpl;
    p.pos = 0;
    return kql_parse_or(&p, f, 0);
}

static int tel_match_query(const char *query, const TelSearchFields *f) {
    if (!query || !query[0]) return 1;
    KqlParser p;
    kql_tokenize(query, &p);
    if (p.n == 0) return 1;
    return kql_parse_or(&p, f, 0);
}

int telemetry_get_flows(const char *query, TelFlowEntry *out, int max) {
    if (!out || max <= 0) return 0;
    KqlParser kp;
    kp.n = 0; kp.pos = 0;
    if (query && query[0]) kql_tokenize(query, &kp);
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
                "flow", e->src_ip, e->dst_ip, "", "", "",
                ids_direction_name(e->direction), e->process_name,
                tel_proto_str(e->proto), e->source, e->username, pbuf,
                e->bytes, e->packets, e->dst_port, 0, 0.0f, e->ti_hit, 0
            };
            if (tel_match_parsed(&kp, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_dns(const char *query, TelDnsEntry *out, int max) {
    if (!out || max <= 0) return 0;
    KqlParser kp;
    kp.n = 0; kp.pos = 0;
    if (query && query[0]) kql_tokenize(query, &kp);
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_dns) {
        for (int k = 0; k < g_dns_count && n < max; k++) {
            int idx = (g_dns_head - 1 - k + TEL_CAP_DNS) % TEL_CAP_DNS;
            const TelDnsEntry *e = &g_dns[idx];
            TelSearchFields sf = {
                "dns", e->src_ip, e->dst_ip, e->query, "", "", "",
                e->process_name, "DNS", e->source, e->qtype, e->rcode,
                0, 1, 53, 0, e->entropy, e->ti_hit, e->dga_suspect
            };
            if (tel_match_parsed(&kp, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_tls(const char *query, TelTlsEntry *out, int max) {
    if (!out || max <= 0) return 0;
    KqlParser kp;
    kp.n = 0; kp.pos = 0;
    if (query && query[0]) kql_tokenize(query, &kp);
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_tls) {
        for (int k = 0; k < g_tls_count && n < max; k++) {
            int idx = (g_tls_head - 1 - k + TEL_CAP_TLS) % TEL_CAP_TLS;
            const TelTlsEntry *e = &g_tls[idx];
            TelSearchFields sf = {
                "tls", e->src_ip, e->dst_ip, e->sni, e->ja3, e->ja4,
                ids_direction_name(e->direction), "", "TLS", "local",
                e->ja3s, e->cert_note,
                0, 1, e->dst_port, 0, 0.0f, e->ti_hit, 0
            };
            if (tel_match_parsed(&kp, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_http(const char *query, TelHttpEntry *out, int max) {
    if (!out || max <= 0) return 0;
    KqlParser kp;
    kp.n = 0; kp.pos = 0;
    if (query && query[0]) kql_tokenize(query, &kp);
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_http) {
        for (int k = 0; k < g_http_count && n < max; k++) {
            int idx = (g_http_head - 1 - k + TEL_CAP_HTTP) % TEL_CAP_HTTP;
            const TelHttpEntry *e = &g_http[idx];
            TelSearchFields sf = {
                "http", e->src_ip, e->dst_ip, e->host, "", e->ja4h,
                ids_direction_name(e->direction), "", "HTTP", "local",
                e->uri, e->user_agent,
                0, 1, e->dst_port, e->status_code, 0.0f, 0, 0
            };
            if (tel_match_parsed(&kp, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_get_smb(const char *query, TelSmbEntry *out, int max) {
    if (!out || max <= 0) return 0;
    KqlParser kp;
    kp.n = 0; kp.pos = 0;
    if (query && query[0]) kql_tokenize(query, &kp);
    tel_lock_ensure();
    int n = 0;
    platform_mutex_lock(&g_tel_lock);
    if (g_smb) {
        for (int k = 0; k < g_smb_count && n < max; k++) {
            int idx = (g_smb_head - 1 - k + TEL_CAP_SMB) % TEL_CAP_SMB;
            const TelSmbEntry *e = &g_smb[idx];
            TelSearchFields sf = {
                "smb", e->src_ip, e->dst_ip, "", "", "",
                ids_direction_name(e->direction), "", e->service, "local",
                e->detail, "",
                0, 1, e->dst_port, 0, 0.0f, 0, 0
            };
            if (tel_match_parsed(&kp, &sf)) out[n++] = *e;
        }
    }
    platform_mutex_unlock(&g_tel_lock);
    return n;
}

int telemetry_search_archive(const char *query, int days_back, const char *kind,
                             TelArchiveHit *out, int max) {
    if (!out || max <= 0) return 0;
    telemetry_flush_archive();
    int fetch_cap = max * 4;
    if (fetch_cap < 256) fetch_cap = 256;
    if (fetch_cap > 4096) fetch_cap = 4096;
    StorageTelemetryRow *rows = (StorageTelemetryRow *)calloc((size_t)fetch_cap, sizeof(StorageTelemetryRow));
    if (!rows) return 0;
    int rn = storage_query_telemetry_archive(days_back > 0 ? days_back : 7, kind, rows, fetch_cap);
    int n = 0;
    for (int i = 0; i < rn && n < max; i++) {
        const StorageTelemetryRow *r = &rows[i];
        TelSearchFields sf = {
            r->kind, r->src_ip, r->dst_ip, r->domain, r->ja3, r->ja4,
            ids_direction_name(r->direction), r->proc,
            (strcmp(r->kind, "flow") == 0) ? tel_proto_str(r->proto) : r->kind,
            r->source, r->summary, "",
            r->bytes, r->packets, r->dst_port, 0, 0.0f, r->ti_hit, r->dga_suspect
        };
        if (!tel_match_query(query, &sf)) continue;
        TelArchiveHit *h = &out[n++];
        memset(h, 0, sizeof(*h));
        h->ts          = r->ts;
        snprintf(h->kind,    sizeof(h->kind),    "%.11s",  r->kind);
        snprintf(h->src_ip,  sizeof(h->src_ip),  "%.45s",  r->src_ip);
        snprintf(h->dst_ip,  sizeof(h->dst_ip),  "%.45s",  r->dst_ip);
        h->src_port    = r->src_port;
        h->dst_port    = r->dst_port;
        h->proto       = r->proto;
        h->direction   = r->direction;
        h->bytes       = r->bytes;
        h->packets     = r->packets;
        snprintf(h->domain,  sizeof(h->domain),  "%.159s", r->domain);
        snprintf(h->ja3,     sizeof(h->ja3),     "%.39s",  r->ja3);
        snprintf(h->ja4,     sizeof(h->ja4),     "%.47s",  r->ja4);
        snprintf(h->proc,    sizeof(h->proc),    "%.47s",  r->proc);
        snprintf(h->source,  sizeof(h->source),  "%.23s",  r->source);
        snprintf(h->summary, sizeof(h->summary), "%.191s", r->summary);
        h->ti_hit      = r->ti_hit;
        h->dga_suspect = r->dga_suspect;
    }
    free(rows);
    return n;
}

static void pivot_add_host(TelPivotHost *out, int *n, int max,
                           const char *host_ip, time_t ts, uint64_t bytes,
                           const char *proto, const char *detail) {
    if (!host_ip || !host_ip[0]) return;
    for (int i = 0; i < *n; i++) {
        if (strcmp(out[i].host_ip, host_ip) == 0) {
            if (ts > 0 && (out[i].first_seen == 0 || ts < out[i].first_seen)) out[i].first_seen = ts;
            if (ts > out[i].last_seen) out[i].last_seen = ts;
            out[i].hit_count++;
            out[i].total_bytes += bytes;
            if (proto && proto[0] && !strstr(out[i].protocols, proto)) {
                size_t pl = strlen(out[i].protocols);
                if (pl + strlen(proto) + 3 < sizeof(out[i].protocols))
                    snprintf(out[i].protocols + pl, sizeof(out[i].protocols) - pl,
                             "%s%s", pl ? "," : "", proto);
            }
            return;
        }
    }
    if (*n >= max) return;
    TelPivotHost *h = &out[(*n)++];
    memset(h, 0, sizeof(*h));
    snprintf(h->host_ip, sizeof(h->host_ip), "%.45s", host_ip);
    h->first_seen = ts;
    h->last_seen  = ts;
    h->hit_count  = 1;
    h->total_bytes = bytes;
    if (proto && proto[0]) snprintf(h->protocols, sizeof(h->protocols), "%.63s", proto);
    if (detail && detail[0]) snprintf(h->sample_detail, sizeof(h->sample_detail), "%.159s", detail);
}

int telemetry_pivot_hunt(const char *kind, const char *value,
                         int include_archive_days,
                         TelPivotHost *out, int max) {
    if (!out || max <= 0 || !value || !value[0]) return 0;
    const char *k = (kind && kind[0]) ? kind : "ip";
    int n = 0;
    tel_lock_ensure();

    platform_mutex_lock(&g_tel_lock);
    /* Sweep all 5 live tables */
    if (g_flows && (strcasecmp(k, "ip") == 0 || strcasecmp(k, "proc") == 0)) {
        for (int i = 0; i < g_flow_count; i++) {
            const TelFlowEntry *e = &g_flows[i];
            int match = 0;
            const char *host = e->src_ip;
            if (strcasecmp(k, "ip") == 0) {
                if (strcmp(e->dst_ip, value) == 0) { match = 1; host = e->src_ip; }
                else if (strcmp(e->src_ip, value) == 0) { match = 1; host = e->dst_ip; }
            } else if (strcasecmp(k, "proc") == 0) {
                if (tel_match_str_val(e->process_name, value)) { match = 1; host = e->src_ip; }
            }
            if (match) {
                char det[160];
                snprintf(det, sizeof(det), "%s:%u -> %s:%u (%s)",
                         e->src_ip, e->src_port, e->dst_ip, e->dst_port,
                         e->process_name[0] ? e->process_name : tel_proto_str(e->proto));
                pivot_add_host(out, &n, max, host, e->last_seen, e->bytes, tel_proto_str(e->proto), det);
            }
        }
    }
    if (g_dns && (strcasecmp(k, "domain") == 0 || strcasecmp(k, "ip") == 0 || strcasecmp(k, "proc") == 0)) {
        for (int i = 0; i < g_dns_count; i++) {
            const TelDnsEntry *e = &g_dns[i];
            int match = (strcasecmp(k, "domain") == 0 && tel_match_str_val(e->query, value)) ||
                        (strcasecmp(k, "ip") == 0 && (strcmp(e->src_ip, value) == 0 || strcmp(e->dst_ip, value) == 0)) ||
                        (strcasecmp(k, "proc") == 0 && tel_match_str_val(e->process_name, value));
            if (match) {
                pivot_add_host(out, &n, max, e->src_ip, e->ts, 0, "DNS", e->query);
            }
        }
    }
    if (g_tls && (strcasecmp(k, "ja4") == 0 || strcasecmp(k, "ja3") == 0 ||
                  strcasecmp(k, "domain") == 0 || strcasecmp(k, "ip") == 0)) {
        for (int i = 0; i < g_tls_count; i++) {
            const TelTlsEntry *e = &g_tls[i];
            int match = (strcasecmp(k, "ja4") == 0 && tel_match_str_val(e->ja4, value)) ||
                        (strcasecmp(k, "ja3") == 0 && tel_match_str_val(e->ja3, value)) ||
                        (strcasecmp(k, "domain") == 0 && tel_match_str_val(e->sni, value)) ||
                        (strcasecmp(k, "ip") == 0 && (strcmp(e->src_ip, value) == 0 || strcmp(e->dst_ip, value) == 0));
            if (match) {
                const char *host = (strcasecmp(k, "ip") == 0 && strcmp(e->src_ip, value) == 0)
                                       ? e->dst_ip : e->src_ip;
                char det[160];
                snprintf(det, sizeof(det), "SNI=%s JA4=%s", e->sni, e->ja4);
                pivot_add_host(out, &n, max, host, e->ts, 0, "TLS", det);
            }
        }
    }
    if (g_http && (strcasecmp(k, "domain") == 0 || strcasecmp(k, "ja4") == 0 || strcasecmp(k, "ip") == 0)) {
        for (int i = 0; i < g_http_count; i++) {
            const TelHttpEntry *e = &g_http[i];
            int match = (strcasecmp(k, "domain") == 0 && tel_match_str_val(e->host, value)) ||
                        (strcasecmp(k, "ja4") == 0 && tel_match_str_val(e->ja4h, value)) ||
                        (strcasecmp(k, "ip") == 0 && (strcmp(e->src_ip, value) == 0 || strcmp(e->dst_ip, value) == 0));
            if (match) {
                const char *host = (strcasecmp(k, "ip") == 0 && strcmp(e->src_ip, value) == 0)
                                       ? e->dst_ip : e->src_ip;
                char det[160];
                snprintf(det, sizeof(det), "%s %s%s", e->method, e->host, e->uri);
                pivot_add_host(out, &n, max, host, e->ts, 0, "HTTP", det);
            }
        }
    }
    if (g_smb && (strcasecmp(k, "ip") == 0 || strcasecmp(k, "service") == 0 || strcasecmp(k, "proto") == 0)) {
        for (int i = 0; i < g_smb_count; i++) {
            const TelSmbEntry *e = &g_smb[i];
            int match = (strcasecmp(k, "ip") == 0 && (strcmp(e->src_ip, value) == 0 || strcmp(e->dst_ip, value) == 0)) ||
                        ((strcasecmp(k, "service") == 0 || strcasecmp(k, "proto") == 0) && tel_match_str_val(e->service, value));
            if (match) {
                const char *host = (strcasecmp(k, "ip") == 0 && strcmp(e->src_ip, value) == 0)
                                       ? e->dst_ip : e->src_ip;
                char det[160];
                snprintf(det, sizeof(det), "[%s] %s", e->service, e->detail);
                pivot_add_host(out, &n, max, host, e->ts, 0, e->service, det);
            }
        }
    }
    platform_mutex_unlock(&g_tel_lock);

    /* Also sweep persistent SQLite archive when requested */
    if (include_archive_days > 0) {
        char q[256];
        snprintf(q, sizeof(q), "%s:%s", k, value);
        TelArchiveHit *hits = (TelArchiveHit *)calloc(512, sizeof(TelArchiveHit));
        if (hits) {
            int hn = telemetry_search_archive(q, include_archive_days, NULL, hits, 512);
            for (int i = 0; i < hn; i++) {
                const char *host = (strcasecmp(k, "ip") == 0 && strcmp(hits[i].src_ip, value) == 0)
                                       ? hits[i].dst_ip : hits[i].src_ip;
                pivot_add_host(out, &n, max, host, hits[i].ts, hits[i].bytes,
                               hits[i].kind, hits[i].summary);
            }
            free(hits);
        }
    }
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
