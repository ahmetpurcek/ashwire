/*
 * siphon_stats.c — SIPHON Conversations & I/O Traffic Graph Analytics
 */
#include "siphon_stats.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *ss_norm_proto(const PacketRecord *p) {
    if (!p) return "OTHER";
    if (strcasecmp(p->protocol, "TCP") == 0 ||
        strcasecmp(p->protocol, "HTTP") == 0 || strcasecmp(p->protocol, "TLS") == 0 ||
        strcasecmp(p->protocol, "HTTPS") == 0 || strcasecmp(p->protocol, "SSH") == 0 ||
        strcasecmp(p->protocol, "SMB") == 0 || strcasecmp(p->protocol, "SMB2") == 0 ||
        strcasecmp(p->protocol, "FTP") == 0 || strcasecmp(p->protocol, "MQTT") == 0 ||
        strcasecmp(p->protocol, "MODBUS") == 0)
        return "TCP";
    if (strcasecmp(p->protocol, "UDP") == 0 ||
        strcasecmp(p->protocol, "DNS") == 0 || strcasecmp(p->protocol, "QUIC") == 0 ||
        strcasecmp(p->protocol, "DHCP") == 0 || strcasecmp(p->protocol, "MDNS") == 0 ||
        strcasecmp(p->protocol, "NTP") == 0 || strcasecmp(p->protocol, "SSDP") == 0 ||
        strcasecmp(p->protocol, "SNMP") == 0 || strcasecmp(p->protocol, "KERBEROS") == 0)
        return "UDP";
    if (strcasecmp(p->protocol, "ICMP") == 0 || strcasecmp(p->protocol, "ICMPv6") == 0)
        return "ICMP";
    if (strcasecmp(p->protocol, "ARP") == 0)
        return "ARP";
    return "OTHER";
}

static uint16_t ss_port_u16(const char *s) {
    if (!s || !s[0]) return 0;
    int v = atoi(s);
    return (v > 0 && v <= 65535) ? (uint16_t)v : 0;
}

static int ss_is_web_proto(const PacketRecord *p) {
    if (!p) return 0;
    if (strcasecmp(p->protocol, "TLS") == 0 || strcasecmp(p->protocol, "HTTPS") == 0 ||
        strcasecmp(p->protocol, "HTTP") == 0 || strcasecmp(p->protocol, "QUIC") == 0)
        return 1;
    uint16_t sp = ss_port_u16(p->src_port), dp = ss_port_u16(p->dst_port);
    return (sp == 80 || dp == 80 || sp == 443 || dp == 443 || sp == 8080 || dp == 8080 || sp == 8443 || dp == 8443);
}

static int ss_is_dns_proto(const PacketRecord *p) {
    if (!p) return 0;
    if (strcasecmp(p->protocol, "DNS") == 0 || strcasecmp(p->protocol, "MDNS") == 0)
        return 1;
    uint16_t sp = ss_port_u16(p->src_port), dp = ss_port_u16(p->dst_port);
    return (sp == 53 || dp == 53 || sp == 5353 || dp == 5353);
}

static int ss_cmp_bytes(const void *a, const void *b) {
    const SiphonConversation *ca = (const SiphonConversation *)a;
    const SiphonConversation *cb = (const SiphonConversation *)b;
    if (cb->total_bytes != ca->total_bytes) return (cb->total_bytes > ca->total_bytes) ? 1 : -1;
    if (cb->total_pkts != ca->total_pkts) return (cb->total_pkts > ca->total_pkts) ? 1 : -1;
    return 0;
}

static int ss_cmp_pkts(const void *a, const void *b) {
    const SiphonConversation *ca = (const SiphonConversation *)a;
    const SiphonConversation *cb = (const SiphonConversation *)b;
    if (cb->total_pkts != ca->total_pkts) return (cb->total_pkts > ca->total_pkts) ? 1 : -1;
    if (cb->total_bytes != ca->total_bytes) return (cb->total_bytes > ca->total_bytes) ? 1 : -1;
    return 0;
}

static int ss_cmp_dur(const void *a, const void *b) {
    const SiphonConversation *ca = (const SiphonConversation *)a;
    const SiphonConversation *cb = (const SiphonConversation *)b;
    double da = ca->last_ts - ca->first_ts;
    double db = cb->last_ts - cb->first_ts;
    if (db > da) return 1;
    if (db < da) return -1;
    return ss_cmp_bytes(a, b);
}

int siphon_build_conversations(const PacketRecord *pkts, int count,
                               SiphonConversation *out, int max_out, int sort_mode) {
    if (!pkts || count <= 0 || !out || max_out <= 0) return 0;
    int cap = max_out < SIPHON_CONV_MAX ? max_out : SIPHON_CONV_MAX;
    int n = 0;

    for (int i = 0; i < count; i++) {
        const PacketRecord *p = &pkts[i];
        const char *s = p->src_ip[0] ? p->src_ip : p->src_mac;
        const char *d = p->dst_ip[0] ? p->dst_ip : p->dst_mac;
        if (!s || !s[0] || !d || !d[0]) continue;

        const char *proto = ss_norm_proto(p);
        int swapped = (strcmp(s, d) > 0);
        const char *a = swapped ? d : s;
        const char *b = swapped ? s : d;

        int idx = -1;
        for (int k = 0; k < n; k++) {
            if (strcmp(out[k].ip_a, a) == 0 && strcmp(out[k].ip_b, b) == 0 &&
                strcmp(out[k].proto, proto) == 0) {
                idx = k;
                break;
            }
        }
        if (idx < 0) {
            if (n >= cap) continue;
            idx = n++;
            memset(&out[idx], 0, sizeof(out[idx]));
            snprintf(out[idx].ip_a, sizeof(out[idx].ip_a), "%s", a);
            snprintf(out[idx].ip_b, sizeof(out[idx].ip_b), "%s", b);
            snprintf(out[idx].proto, sizeof(out[idx].proto), "%s", proto);
            out[idx].first_ts = p->timestamp;
            out[idx].last_ts  = p->timestamp;
        }

        SiphonConversation *c = &out[idx];
        uint64_t blen = (uint64_t)(p->length > 0 ? p->length : p->raw_len);
        if (!swapped) {
            c->pkts_ab++;
            c->bytes_ab += blen;
        } else {
            c->pkts_ba++;
            c->bytes_ba += blen;
        }
        c->total_pkts++;
        c->total_bytes += blen;
        if (p->timestamp > 0.0) {
            if (c->first_ts <= 0.0 || p->timestamp < c->first_ts) c->first_ts = p->timestamp;
            if (p->timestamp > c->last_ts) c->last_ts = p->timestamp;
        }

        /* Track lower (service) port and application protocol name */
        uint16_t sp = ss_port_u16(p->src_port), dp = ss_port_u16(p->dst_port);
        uint16_t svc_p = (sp > 0 && dp > 0) ? (sp < dp ? sp : dp) : (dp ? dp : sp);
        if (svc_p > 0 && (c->top_port == 0 || svc_p < c->top_port)) c->top_port = svc_p;
        if (p->protocol[0] && strcasecmp(p->protocol, "TCP") != 0 &&
            strcasecmp(p->protocol, "UDP") != 0 && strcasecmp(p->protocol, "IP") != 0) {
            snprintf(c->top_app, sizeof(c->top_app), "%s", p->protocol);
        } else if (!c->top_app[0]) {
            snprintf(c->top_app, sizeof(c->top_app), "%s", proto);
        }
    }

    if (n > 1) {
        if (sort_mode == 1)      qsort(out, (size_t)n, sizeof(SiphonConversation), ss_cmp_pkts);
        else if (sort_mode == 2) qsort(out, (size_t)n, sizeof(SiphonConversation), ss_cmp_dur);
        else                     qsort(out, (size_t)n, sizeof(SiphonConversation), ss_cmp_bytes);
    }
    return n;
}

void siphon_build_io_graph(const PacketRecord *pkts, int count, SiphonIoGraph *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!pkts || count <= 0) return;

    double tmin = 0.0, tmax = 0.0;
    int have_ts = 0;
    for (int i = 0; i < count; i++) {
        if (pkts[i].timestamp > 0.0) {
            if (!have_ts) { tmin = tmax = pkts[i].timestamp; have_ts = 1; }
            else {
                if (pkts[i].timestamp < tmin) tmin = pkts[i].timestamp;
                if (pkts[i].timestamp > tmax) tmax = pkts[i].timestamp;
            }
        }
    }
    if (!have_ts) { tmin = 0.0; tmax = (double)count; }

    double span = tmax - tmin;
    double bsec = 1.0;
    int nb = 1;
    if (span <= 1.0) {
        bsec = 1.0;
        nb = 1;
    } else if (span <= (double)SIPHON_IO_BUCKETS) {
        bsec = 1.0;
        nb = (int)span + 1;
        if (nb > SIPHON_IO_BUCKETS) nb = SIPHON_IO_BUCKETS;
    } else {
        nb = SIPHON_IO_BUCKETS;
        bsec = span / (double)nb;
        if (bsec < 1.0) bsec = 1.0;
    }

    out->t_min = tmin;
    out->t_max = tmax;
    out->bucket_sec = bsec;
    out->bucket_count = nb;
    for (int b = 0; b < nb; b++)
        out->buckets[b].t_start = tmin + (double)b * bsec;

    for (int i = 0; i < count; i++) {
        const PacketRecord *p = &pkts[i];
        double ts = have_ts ? p->timestamp : (double)i;
        int bi = (int)((ts - tmin) / bsec);
        if (bi < 0) bi = 0;
        if (bi >= nb) bi = nb - 1;

        uint64_t blen = (uint64_t)(p->length > 0 ? p->length : p->raw_len);
        SiphonIoBucket *bk = &out->buckets[bi];
        bk->pkts_all++;
        bk->bytes_all += blen;
        out->total_pkts++;
        out->total_bytes += blen;

        const char *pr = ss_norm_proto(p);
        if (strcmp(pr, "TCP") == 0) { bk->pkts_tcp++; bk->bytes_tcp += blen; }
        else if (strcmp(pr, "UDP") == 0) { bk->pkts_udp++; bk->bytes_udp += blen; }
        if (ss_is_web_proto(p)) { bk->pkts_web++; bk->bytes_web += blen; }
        if (ss_is_dns_proto(p)) { bk->pkts_dns++; bk->bytes_dns += blen; }
    }

    for (int b = 0; b < nb; b++) {
        if (out->buckets[b].pkts_all > out->max_pkts) out->max_pkts = out->buckets[b].pkts_all;
        if (out->buckets[b].bytes_all > out->max_bytes) out->max_bytes = out->buckets[b].bytes_all;
    }
}
