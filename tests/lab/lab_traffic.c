#include "lab_traffic.h"

#include <arpa/inet.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const LabHost lab_office[H_COUNT] = {
    [H_GW]      = {"192.168.50.1",  "3C:37:86:10:00:01", "gateway",        "NETGEAR",         "Router/Gateway", RISK_NONE},
    [H_SENSOR]  = {"192.168.50.10", "00:0C:29:10:00:10", "ashwire-sensor", "VMware",          "Server",         RISK_NONE},
    [H_NAS]     = {"192.168.50.20", "00:11:32:10:00:20", "nas",            "Synology",        "NAS",            RISK_NONE},
    [H_PRINTER] = {"192.168.50.30", "00:1B:A9:10:00:30", "printer",        "Brother",         "Printer",        RISK_NONE},
    [H_LAPTOP1] = {"192.168.50.41", "A4:83:E7:10:00:41", "laptop-ayse",    "Apple",           "Computer",       RISK_NONE},
    [H_LAPTOP2] = {"192.168.50.42", "54:E1:AD:10:00:42", "laptop-mert",    "LCFC(HeFei)",     "Computer",       RISK_NONE},
    [H_DESKTOP] = {"192.168.50.43", "D8:BB:C1:10:00:43", "desktop-muh",    "Micro-Star",      "Computer",       RISK_NONE},
    [H_PHONE]   = {"192.168.50.61", "8C:F5:A3:10:00:61", "galaxy-s24",     "Samsung",         "Mobile",         RISK_NONE},
    [H_TV]      = {"192.168.50.62", "64:1C:B0:10:00:62", "meeting-tv",     "Samsung",         "IoT",            RISK_NONE},
    [H_CAMERA]  = {"192.168.50.70", "44:19:B6:10:00:70", "door-cam",       "Hikvision",       "IP Camera",      RISK_NONE},
    [H_DC]      = {"192.168.50.80", "00:15:5D:10:00:80", "dc01",           "Microsoft",       "Server",         RISK_NONE},
};

void lab_office_scan(ScanResults *out, int n) {
    memset(out, 0, sizeof(*out));
    time_t now = time(NULL);
    for (int i = 0; i < n && i < H_COUNT; i++) {
        const LabHost *h = &lab_office[i];
        Device *d = &out->devices[out->device_count++];
        snprintf(d->ip, sizeof(d->ip), "%s", h->ip);
        snprintf(d->mac, sizeof(d->mac), "%s", h->mac);
        snprintf(d->vendor, sizeof(d->vendor), "%s", h->vendor);
        snprintf(d->hostname, sizeof(d->hostname), "%s", h->hostname);
        snprintf(d->type, sizeof(d->type), "%s", h->type);
        d->risk = h->risk;
        d->is_gateway = (i == H_GW);
        d->is_local = (i == H_SENSOR);
        d->discovered_at = now - 86400;
        d->last_seen = now;
    }
    snprintf(out->gateway_ip, sizeof(out->gateway_ip), "%s", lab_office[H_GW].ip);
    snprintf(out->gateway_mac, sizeof(out->gateway_mac), "%s", lab_office[H_GW].mac);
    snprintf(out->local_ip, sizeof(out->local_ip), "%s", lab_office[H_SENSOR].ip);
    snprintf(out->local_mac, sizeof(out->local_mac), "%s", lab_office[H_SENSOR].mac);
    snprintf(out->local_iface, sizeof(out->local_iface), "lab0");
    snprintf(out->network_range, sizeof(out->network_range), "192.168.50.0/24");
    out->total = out->device_count;
    out->scan_count = 1;
    out->last_scan_time = now;
}

/* ------------------------------------------------------------ frame buffer */

typedef struct { double ts; uint32_t order; int len; uint8_t *data; } Frame;
struct LabCap { Frame *f; int n, cap; uint64_t rng; uint16_t ipid; int ipv6; };

LabCap *lab_cap_new(double start_ts, unsigned seed) {
    (void)start_ts;
    LabCap *c = (LabCap *)calloc(1, sizeof(*c));
    c->rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)seed << 17 | seed);
    return c;
}

double lab_rand(LabCap *c, double lo, double hi) {
    c->rng ^= c->rng << 13; c->rng ^= c->rng >> 7; c->rng ^= c->rng << 17;
    return lo + (hi - lo) * ((double)(c->rng >> 11) / 9007199254740992.0);
}

void lab_raw(LabCap *c, double ts, const uint8_t *frame, int len) {
    if (c->n == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 4096;
        c->f = (Frame *)realloc(c->f, (size_t)c->cap * sizeof(Frame));
    }
    Frame *f = &c->f[c->n];
    int wire = len < 60 ? 60 : len;            /* Ethernet minimum */
    f->ts = ts; f->order = (uint32_t)c->n; f->len = wire;
    f->data = (uint8_t *)calloc(1, (size_t)wire);
    memcpy(f->data, frame, (size_t)len);
    c->n++;
}

static int cmp_frame(const void *a, const void *b) {
    const Frame *x = (const Frame *)a, *y = (const Frame *)b;
    if (x->ts != y->ts) return x->ts < y->ts ? -1 : 1;
    return x->order < y->order ? -1 : 1;
}

static void to_ipv6(LabCap *c);

int lab_cap_write(LabCap *c, const char *path) {
    if (c->ipv6 || getenv("ASHWIRE_LAB_IPV6")) to_ipv6(c);
    qsort(c->f, (size_t)c->n, sizeof(Frame), cmp_frame);
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, 65535);
    pcap_dumper_t *d = pcap_dump_open(dead, path);
    if (!d) { fprintf(stderr, "%s\n", pcap_geterr(dead)); exit(1); }
    for (int i = 0; i < c->n; i++) {
        struct pcap_pkthdr h;
        memset(&h, 0, sizeof(h));
        h.ts.tv_sec = (time_t)c->f[i].ts;
        h.ts.tv_usec = (suseconds_t)((c->f[i].ts - (double)h.ts.tv_sec) * 1e6);
        h.caplen = h.len = (bpf_u_int32)c->f[i].len;
        pcap_dump((u_char *)d, &h, c->f[i].data);
        free(c->f[i].data);
    }
    pcap_dump_close(d);
    pcap_close(dead);
    int n = c->n;
    free(c->f);
    free(c);
    return n;
}

/* -------------------------------------------------------------- addressing */

static void parse_mac(const char *s, uint8_t out[6]) {
    unsigned b[6] = {0};
    sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]);
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)b[i];
}

/* L2 address of an IP as seen on the office segment: known hosts have their
 * own, unknown LAN hosts a derived one, everything else is behind the gateway. */
static void mac_of(const char *ip, uint8_t out[6]) {
    for (int i = 0; i < H_COUNT; i++)
        if (!strcmp(lab_office[i].ip, ip)) { parse_mac(lab_office[i].mac, out); return; }
    uint32_t a = ntohl(inet_addr(ip));
    if (a == 0xFFFFFFFFu || (a & 0xFFFFFF00u) == 0xC0A832FFu) { memset(out, 0xFF, 6); return; }
    if ((a >> 28) == 0xE) {
        out[0] = 0x01; out[1] = 0x00; out[2] = 0x5E;
        out[3] = (uint8_t)((a >> 16) & 0x7F); out[4] = (uint8_t)(a >> 8); out[5] = (uint8_t)a;
        return;
    }
    if ((a >> 8) == 0xC0A832u) {
        const uint8_t m[6] = {0x02, 0x1A, 0xB0, 0, 0, (uint8_t)a};
        memcpy(out, m, 6);
        return;
    }
    if ((a >> 16) == 0x0A1Eu) {                /* 10.30.0.0/16: the big site of test_lab_scale.c */
        const uint8_t m[6] = {0x02, 0x1A, 0xB0, 0x1E, (uint8_t)(a >> 8), (uint8_t)a};
        memcpy(out, m, 6);
        return;
    }
    parse_mac(lab_office[H_GW].mac, out);
}

static uint32_t sum16(const uint8_t *p, int n, uint32_t s) {
    for (int i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) s += (uint32_t)(p[n - 1] << 8);
    return s;
}
static uint16_t fold(uint32_t s) {
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}
static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xFFFF); }

/* -------------------------------------------------------------------- IPv6 */

void lab_cap_ipv6(LabCap *c) { c->ipv6 = 1; }

static int is_office(uint32_t ip) { return (ip >> 8) == 0xC0A832u || (ip >> 16) == 0x0A1Eu; }

/* Office devices share one documentation prefix (RFC 3849), the rest has another. */
static void ip6_of(uint32_t ip, int which, uint8_t out[16]) {
    const uint8_t office[8] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x50, 0x00, 0x01};
    const uint8_t rest[8] = {0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff};
    memset(out, 0, 16);
    memcpy(out, is_office(ip) ? office : rest, 8);
    if (is_office(ip)) put32(out + 8, 0x5A000000u + (uint32_t)which * 0x01020304u);
    put32(out + 12, ip);
}

void lab_ip6_text(const char *ip4, int which, char out[46]) {
    uint8_t a[16];
    ip6_of(ntohl(inet_addr(ip4)), which, a);
    inet_ntop(AF_INET6, a, out, 46);
}

/* Ethernet + IPv6 around an L4 segment whose checksum field sits at csum_off. */
static int build_ip6(uint8_t *f, const uint8_t *macs, const uint8_t s[16], const uint8_t d[16],
                     uint8_t proto, uint8_t hops, const uint8_t *l4, int l4len, int csum_off) {
    memcpy(f, macs, 12);
    put16(f + 12, 0x86DD);
    memset(f + 14, 0, 8);
    f[14] = 0x60;
    put16(f + 18, (unsigned)l4len);
    f[20] = proto;
    f[21] = hops;
    memcpy(f + 22, s, 16);
    memcpy(f + 38, d, 16);
    memcpy(f + 54, l4, (size_t)l4len);
    put16(f + 54 + csum_off, 0);
    put16(f + 54 + csum_off, fold(sum16(f + 54, l4len, sum16(f + 22, 32, 0) + proto + (uint32_t)l4len)));
    return 54 + l4len;
}

static void ndp(LabCap *c, double ts, int type, const uint8_t mac[6], const uint8_t s[16], const uint8_t target[16]) {
    uint8_t macs[12] = {0x33, 0x33, 0, 0, 0, 1}, m[32] = {0}, d[16] = {0xff, 0x02, [15] = 1}, f[128];
    memcpy(macs + 6, mac, 6);
    if (type == 135) {                          /* solicited-node group of the target */
        const uint8_t g[13] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff};
        memcpy(d, g, 13);
        memcpy(d + 13, target + 13, 3);
        macs[2] = 0xff;
        memcpy(macs + 3, target + 13, 3);
    }
    m[0] = (uint8_t)type;
    if (type == 136) m[4] = 0x20;
    memcpy(m + 8, target, 16);
    m[24] = type == 135 ? 1 : 2;
    m[25] = 1;
    memcpy(m + 26, mac, 6);
    lab_raw(c, ts, f, build_ip6(f, macs, s, d, 58, 255, m, 32, 2));
}

void lab_ndp(LabCap *c, double ts, int type, const char *smac, const char *src, const char *target) {
    uint8_t mac[6], s[16], t[16];
    parse_mac(smac, mac);
    if (inet_pton(AF_INET6, src, s) != 1 || inet_pton(AF_INET6, target, t) != 1) abort();
    ndp(c, ts, type, mac, s, t);
}

static void to_ipv6(LabCap *c) {
    static uint8_t known[3][1 << 17];
    memset(known, 0, sizeof(known));
    qsort(c->f, (size_t)c->n, sizeof(Frame), cmp_frame);
    int n = c->n;
    for (int i = 0; i < n; i++) {
        Frame fr = c->f[i];
        const uint8_t *ip = fr.data + 14, *l4 = ip + 20;
        if (fr.data[12] != 0x08 || fr.data[13] != 0x00 || (fr.data[0] & 1) || ip[0] != 0x45) continue;
        int l4len = (ip[2] << 8 | ip[3]) - 20, proto = ip[9];
        uint32_t s = (uint32_t)ip[12] << 24 | (uint32_t)ip[13] << 16 | (uint32_t)ip[14] << 8 | ip[15];
        uint32_t d = (uint32_t)ip[16] << 24 | (uint32_t)ip[17] << 16 | (uint32_t)ip[18] << 8 | ip[19];
        if (l4len < 8 || (proto == 17 && (l4[1] == 67 || l4[1] == 68) && !l4[0])) continue;
        uint8_t body[2048], src[16], dst[16];
        memcpy(body, l4, (size_t)l4len);
        if (proto == 1) body[0] = body[0] == 8 ? 128 : 129;
        /* Same for both directions of a connection. */
        int which = proto == 1 ? 0 : (int)(((unsigned)(l4[0] << 8 | l4[1]) + (unsigned)(l4[2] << 8 | l4[3])) % 3);
        ip6_of(s, which, src);
        ip6_of(d, which, dst);
        uint8_t *out = calloc(1, (size_t)(l4len + 80));
        int len = build_ip6(out, fr.data, src, dst, (uint8_t)(proto == 1 ? 58 : proto), ip[8], body, l4len,
                            proto == 6 ? 16 : proto == 17 ? 6 : 2);
        for (int e = 0; e < 2; e++) {
            uint32_t a = e ? d : s;
            uint8_t *k = &known[which][(a >> 16 == 0x0A1Eu ? 0x10000u : 0) | (a & 0xFFFF)];
            const uint8_t *mac = fr.data + (e ? 0 : 6);
            if (!is_office(a) || *k) continue;
            *k = 1;
            char m[18], ip4[16];
            snprintf(m, sizeof(m), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            snprintf(ip4, sizeof(ip4), "%u.%u.%u.%u", a >> 24, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF);
            lab_arp(c, fr.ts - 0.002, 2, m, ip4, lab_office[H_GW].mac, lab_office[H_GW].ip);
            ndp(c, fr.ts - 0.001, 136, mac, e ? dst : src, e ? dst : src);
        }
        free(fr.data);
        c->f[i].data = out;
        c->f[i].len = len < 60 ? 60 : len;
    }
}

/* Ethernet + IPv4 around an L4 segment whose checksum field sits at csum_off. */
static void emit_ip(LabCap *c, double ts, const char *src, const char *dst, uint8_t proto,
                    uint8_t *l4, int l4len, int csum_off) {
    uint8_t f[1600];
    memset(f, 0, 34);
    mac_of(dst, f);
    mac_of(src, f + 6);
    put16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45;
    put16(ip + 2, (unsigned)(20 + l4len));
    put16(ip + 4, ++c->ipid);
    put16(ip + 6, 0x4000);
    ip[8] = (uint8_t)(strncmp(src, "192.168.", 8) ? 54 : 64);
    ip[9] = proto;
    uint32_t s = inet_addr(src), d = inet_addr(dst);
    memcpy(ip + 12, &s, 4);
    memcpy(ip + 16, &d, 4);
    put16(ip + 10, fold(sum16(ip, 20, 0)));
    put16(l4 + csum_off, 0);
    uint32_t sum = proto == 1 ? 0 : sum16(ip + 12, 8, 0) + proto + (uint32_t)l4len;
    put16(l4 + csum_off, fold(sum16(l4, l4len, sum)));
    memcpy(f + 34, l4, (size_t)l4len);
    lab_raw(c, ts, f, 34 + l4len);
}

/* --------------------------------------------------------------------- TCP */

static void tcp_seg(LabCap *c, double ts, const char *src, const char *dst, uint16_t sp,
                    uint16_t dp, uint32_t seq, uint32_t ack, uint8_t flags,
                    const uint8_t *data, int len) {
    uint8_t t[1540];
    int hl = (flags & 0x02) ? 32 : 20;
    memset(t, 0, (size_t)hl);
    put16(t, sp); put16(t + 2, dp);
    put32(t + 4, seq); put32(t + 8, ack);
    t[12] = (uint8_t)(hl / 4 << 4);
    t[13] = flags;
    put16(t + 14, 64240);
    if (hl == 32) {                                   /* MSS, SACK-ok, WS */
        const uint8_t o[12] = {2, 4, 5, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2};
        memcpy(t + 20, o, 12);
    }
    if (len) memcpy(t + hl, data, (size_t)len);
    emit_ip(c, ts, src, dst, 6, t, hl + len, 16);
}

static double tcp_stream(LabCap *c, double ts, double rtt, const char *src, const char *dst,
                         uint16_t sp, uint16_t dp, uint32_t *seq, uint32_t ack,
                         const uint8_t *data, int len) {
    uint8_t filler[1448];
    for (int off = 0, seg = 0; off < len; seg++) {
        int n = len - off > 1448 ? 1448 : len - off;
        const uint8_t *p = data ? data + off : filler;
        if (!data) {
            if (off == 0 || seg % 16 == 0)            /* looks like ciphertext */
                for (int i = 0; i < 1448; i++) filler[i] = (uint8_t)lab_rand(c, 0, 256);
            if (off == 0) { filler[0] = 0x17; filler[1] = 3; filler[2] = 3; put16(filler + 3, 1443); }
        }
        tcp_seg(c, ts, src, dst, sp, dp, *seq, ack, (uint8_t)(off + n == len ? 0x18 : 0x10), p, n);
        *seq += (uint32_t)n;
        off += n;
        if (seg % 2 == 1 || off == len)
            tcp_seg(c, ts + rtt / 2, dst, src, dp, sp, ack, *seq, 0x10, NULL, 0);
        ts += seg % 10 == 9 ? rtt / 2 : 0.0002;
    }
    return ts + rtt / 2;
}

double lab_tcp(LabCap *c, double ts, const LabTcp *s) {
    double rtt = s->rtt > 0 ? s->rtt : 0.020;
    uint32_t a = (uint32_t)lab_rand(c, 1, 4e9), b = (uint32_t)lab_rand(c, 1, 4e9);
    tcp_seg(c, ts, s->client, s->server, s->sport, s->dport, a++, 0, 0x02, NULL, 0);
    tcp_seg(c, ts + rtt, s->server, s->client, s->dport, s->sport, b++, a, 0x12, NULL, 0);
    ts += rtt + 0.0003;
    tcp_seg(c, ts, s->client, s->server, s->sport, s->dport, a, b, 0x10, NULL, 0);
    if (s->request_len)
        ts = tcp_stream(c, ts + 0.0005, rtt, s->client, s->server, s->sport, s->dport, &a, b,
                        (const uint8_t *)s->request, s->request_len);
    if (s->upload_len)
        ts = tcp_stream(c, ts, rtt, s->client, s->server, s->sport, s->dport, &a, b, NULL, s->upload_len);
    if (s->response_len)
        ts = tcp_stream(c, ts + rtt / 2, rtt, s->server, s->client, s->dport, s->sport, &b, a, NULL, s->response_len);
    tcp_seg(c, ts, s->client, s->server, s->sport, s->dport, a++, b, 0x11, NULL, 0);
    tcp_seg(c, ts + rtt, s->server, s->client, s->dport, s->sport, b++, a, 0x11, NULL, 0);
    tcp_seg(c, ts + rtt + 0.0002, s->client, s->server, s->sport, s->dport, a, b, 0x10, NULL, 0);
    return ts + rtt + 0.0002;
}

void lab_tcp_flags(LabCap *c, double ts, const char *src, const char *dst,
                   uint16_t sport, uint16_t dport, uint8_t flags) {
    tcp_seg(c, ts, src, dst, sport, dport, (uint32_t)lab_rand(c, 1, 4e9), 0, flags, NULL, 0);
}

void lab_syn_closed(LabCap *c, double ts, const char *src, const char *dst,
                    uint16_t sport, uint16_t dport) {
    uint32_t a = (uint32_t)lab_rand(c, 1, 4e9);
    tcp_seg(c, ts, src, dst, sport, dport, a, 0, 0x02, NULL, 0);
    tcp_seg(c, ts + 0.0004, dst, src, dport, sport, 0, a + 1, 0x14, NULL, 0);
}

/* ---------------------------------------------------------- UDP, DNS, DHCP */

void lab_udp(LabCap *c, double ts, const char *src, const char *dst,
             uint16_t sport, uint16_t dport, const void *data, int len) {
    uint8_t u[1500];
    put16(u, sport); put16(u + 2, dport);
    put16(u + 4, (unsigned)(8 + len)); put16(u + 6, 0);
    if (len) memcpy(u + 8, data, (size_t)len);
    emit_ip(c, ts, src, dst, 17, u, 8 + len, 6);
}

static int dns_name(uint8_t *p, const char *name) {
    int n = 0;
    while (*name) {
        const char *dot = strchr(name, '.');
        int l = dot ? (int)(dot - name) : (int)strlen(name);
        p[n++] = (uint8_t)l;
        memcpy(p + n, name, (size_t)l);
        n += l;
        name += l + (dot ? 1 : 0);
    }
    p[n++] = 0;
    return n;
}

void lab_dns(LabCap *c, double ts, const char *client, const char *resolver,
             const char *name, const char *answer_ip) {
    uint8_t m[512];
    memset(m, 0, 12);
    uint16_t sport = (uint16_t)lab_rand(c, 32768, 60999);
    put16(m, (unsigned)lab_rand(c, 1, 65535));
    put16(m + 2, 0x0100);
    put16(m + 4, 1);
    int n = 12 + dns_name(m + 12, name);
    put16(m + n, 1); put16(m + n + 2, 1); n += 4;
    lab_udp(c, ts, client, resolver, sport, 53, m, n);
    put16(m + 2, answer_ip ? 0x8180 : 0x8183);
    if (answer_ip) {
        put16(m + 6, 1);
        put16(m + n, 0xC00C); put16(m + n + 2, 1); put16(m + n + 4, 1);
        put32(m + n + 6, 3600); put16(m + n + 10, 4);
        uint32_t a = inet_addr(answer_ip);
        memcpy(m + n + 12, &a, 4);
        n += 16;
    }
    lab_udp(c, ts + lab_rand(c, 0.004, 0.030), resolver, client, 53, sport, m, n);
}

void lab_dhcp_offer(LabCap *c, double ts, const char *server_mac, const char *server_ip,
                    const char *client_mac, const char *offered_ip, const char *router_ip) {
    uint8_t d[300];
    memset(d, 0, sizeof(d));
    d[0] = 2; d[1] = 1; d[2] = 6;
    put32(d + 4, (uint32_t)lab_rand(c, 1, 4e9));
    uint32_t v = inet_addr(offered_ip); memcpy(d + 16, &v, 4);
    v = inet_addr(server_ip); memcpy(d + 20, &v, 4);
    parse_mac(client_mac, d + 28);
    int o = 236;
    put32(d + o, 0x63825363); o += 4;
    d[o++] = 53; d[o++] = 1; d[o++] = 2;
    d[o++] = 54; d[o++] = 4; v = inet_addr(server_ip); memcpy(d + o, &v, 4); o += 4;
    d[o++] = 1; d[o++] = 4; put32(d + o, 0xFFFFFF00u); o += 4;
    d[o++] = 3; d[o++] = 4; v = inet_addr(router_ip); memcpy(d + o, &v, 4); o += 4;
    d[o++] = 6; d[o++] = 4; memcpy(d + o, &v, 4); o += 4;
    d[o++] = 255;
    int first = c->n;
    lab_udp(c, ts, server_ip, "255.255.255.255", 67, 68, d, (int)sizeof(d));
    parse_mac(server_mac, c->f[first].data + 6);      /* real L2 sender */
}

void lab_ping(LabCap *c, double ts, const char *src, const char *dst, int answered) {
    uint8_t m[64];
    for (int i = 0; i < 64; i++) m[i] = (uint8_t)i;
    m[0] = 8; m[1] = 0;
    put16(m + 4, 0x4321); put16(m + 6, (unsigned)(c->n & 0xFFFF));
    emit_ip(c, ts, src, dst, 1, m, 64, 2);
    if (answered) { m[0] = 0; emit_ip(c, ts + 0.001, dst, src, 1, m, 64, 2); }
}

void lab_arp(LabCap *c, double ts, int op, const char *smac, const char *sip,
             const char *tmac, const char *tip) {
    uint8_t f[42];
    memset(f, 0, sizeof(f));
    if (op == 1) memset(f, 0xFF, 6); else parse_mac(tmac, f);
    parse_mac(smac, f + 6);
    put16(f + 12, 0x0806);
    put16(f + 14, 1); put16(f + 16, 0x0800); f[18] = 6; f[19] = 4;
    put16(f + 20, (unsigned)op);
    parse_mac(smac, f + 22);
    uint32_t a = inet_addr(sip); memcpy(f + 28, &a, 4);
    if (op != 1) parse_mac(tmac, f + 32);
    a = inet_addr(tip); memcpy(f + 38, &a, 4);
    lab_raw(c, ts, f, 42);
}

/* --------------------------------------------------------------------- TLS */

static int client_hello(LabCap *c, uint8_t *p, const char *sni) {
    static const uint16_t ciphers[] = {0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
                                       0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035};
    int n = 9;
    put16(p + n, 0x0303); n += 2;
    for (int i = 0; i < 32; i++) p[n++] = (uint8_t)lab_rand(c, 0, 256);
    p[n++] = 32;
    for (int i = 0; i < 32; i++) p[n++] = (uint8_t)lab_rand(c, 0, 256);
    int nc = (int)(sizeof(ciphers) / sizeof(ciphers[0]));
    put16(p + n, (unsigned)(nc * 2)); n += 2;
    for (int i = 0; i < nc; i++, n += 2) put16(p + n, ciphers[i]);
    p[n++] = 1; p[n++] = 0;
    int ext = n; n += 2;
    int sl = (int)strlen(sni);
    if (sl) {                                       /* "" = client that sends no server name */
        put16(p + n, 0); put16(p + n + 2, (unsigned)(sl + 5)); put16(p + n + 4, (unsigned)(sl + 3));
        p[n + 6] = 0; put16(p + n + 7, (unsigned)sl);
        memcpy(p + n + 9, sni, (size_t)sl); n += 9 + sl;
    }
    static const uint8_t rest[] = {
        0x00, 0x17, 0, 0,  0xFF, 0x01, 0, 1, 0,
        0x00, 0x0A, 0, 8, 0, 6, 0, 0x1D, 0, 0x17, 0, 0x18,
        0x00, 0x0B, 0, 2, 1, 0,
        0x00, 0x10, 0, 14, 0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1',
        0x00, 0x0D, 0, 10, 0, 8, 4, 3, 8, 4, 4, 1, 5, 3,
        0x00, 0x2B, 0, 5, 4, 3, 4, 3, 3 };
    memcpy(p + n, rest, sizeof(rest)); n += (int)sizeof(rest);
    put16(p + ext, (unsigned)(n - ext - 2));
    p[0] = 0x16; p[1] = 3; p[2] = 1; put16(p + 3, (unsigned)(n - 5));
    p[5] = 1; p[6] = 0; put16(p + 7, (unsigned)(n - 9));
    return n;
}

double lab_tls(LabCap *c, double ts, const char *client, const char *server,
               uint16_t sport, const char *sni, int response_len, int upload_len) {
    uint8_t h[700];
    LabTcp t = {.client = client, .server = server, .sport = sport, .dport = 443,
                .request = h, .request_len = client_hello(c, h, sni),
                .response_len = response_len, .upload_len = upload_len,
                .rtt = lab_rand(c, 0.012, 0.060)};
    return lab_tcp(c, ts, &t);
}

/* -------------------------------------------------------------- benign day */

static const struct { const char *name, *ip; } k_sites[] = {
    {"www.google.com", "198.18.0.10"},          {"mail.google.com", "198.18.0.11"},
    {"outlook.office365.com", "198.18.0.20"},   {"teams.microsoft.com", "198.18.0.21"},
    {"login.microsoftonline.com", "198.18.0.22"}, {"www.hurriyet.com.tr", "198.18.1.10"},
    {"www.trendyol.com", "198.18.1.11"},        {"cdn.dsmcdn.com", "198.18.1.12"},
    {"github.com", "198.18.2.10"},              {"objects.githubusercontent.com", "198.18.2.11"},
    {"registry.npmjs.org", "198.18.2.12"},      {"static.xx.fbcdn.net", "198.18.3.10"},
    {"i.ytimg.com", "198.18.3.11"},             {"rr4---sn-u0g3uxax3-hxmk.googlevideo.com", "198.18.3.12"},
    {"d1a3f4spazzrp4.cloudfront.net", "198.18.3.13"}, {"fonts.gstatic.com", "198.18.0.12"},
    {"api.bankasya-internet.com.tr", "198.18.4.10"}, {"e-fatura.gib.gov.tr", "198.18.4.11"},
};
#define N_SITES ((int)(sizeof(k_sites) / sizeof(k_sites[0])))

static uint16_t eph(LabCap *c) { return (uint16_t)lab_rand(c, 32768, 60999); }

static void periodic_tls(LabCap *c, double a, double b, const char *host, const char *name,
                         const char *ip, double every, double jitter, int down, int up) {
    for (double t = a; t < b; t += every + lab_rand(c, -jitter, jitter))
        lab_tls(c, t, host, ip, eph(c), name, down, up);
}

void lab_benign_day(LabCap *c, double t0, double hours) {
    const double end = t0 + hours * 3600.0;
    const char *gw = lab_office[H_GW].ip;

    for (int h = H_NAS; h < H_COUNT; h++) {
        const LabHost *x = &lab_office[h];
        double t = t0 + lab_rand(c, 0, 600);
        lab_dhcp_offer(c, t, lab_office[H_GW].mac, gw, x->mac, x->ip, gw);
        for (; t < end; t += lab_rand(c, 240, 1200)) {          /* ARP cache refresh */
            lab_arp(c, t, 1, x->mac, x->ip, "00:00:00:00:00:00", gw);
            lab_arp(c, t + 0.0005, 2, lab_office[H_GW].mac, gw, x->mac, x->ip);
        }
        for (t = t0 + lab_rand(c, 0, 1024); t < end; t += 1024) { /* NTP */
            uint8_t ntp[48] = {0x23};
            uint16_t sp = eph(c);
            lab_udp(c, t, x->ip, "198.18.9.1", sp, 123, ntp, 48);
            ntp[0] = 0x24;
            lab_udp(c, t + 0.03, "198.18.9.1", x->ip, 123, sp, ntp, 48);
        }
        for (t = t0 + lab_rand(c, 0, 900); t < end; t += lab_rand(c, 600, 1800)) { /* mDNS */
            uint8_t m[256] = {0, 0, 0, 0, 0, 1};
            char svc[80];
            snprintf(svc, sizeof(svc), "%s.local", x->hostname);
            int n = 12 + dns_name(m + 12, svc);
            put16(m + n, 1); put16(m + n + 2, 1);
            lab_udp(c, t, x->ip, "224.0.0.251", 5353, 5353, m, n + 4);
        }
    }

    /* People browsing: a page is one lookup per name plus a burst of sessions. */
    const int people[] = {H_LAPTOP1, H_LAPTOP2, H_DESKTOP, H_PHONE};
    for (int p = 0; p < 4; p++) {
        const char *ip = lab_office[people[p]].ip;
        for (double t = t0 + lab_rand(c, 60, 900); t < end; t += lab_rand(c, 30, 420)) {
            int parts = 2 + (int)lab_rand(c, 0, 6);
            for (int i = 0; i < parts; i++) {
                int s = (int)lab_rand(c, 0, N_SITES);
                double at = t + lab_rand(c, 0, 1.5);
                lab_dns(c, at, ip, gw, k_sites[s].name, k_sites[s].ip);
                lab_tls(c, at + 0.05, ip, k_sites[s].ip, eph(c), k_sites[s].name,
                        (int)lab_rand(c, 3000, 40000), (int)lab_rand(c, 200, 2500));
            }
        }
    }

    /* Software that legitimately talks on a timer. */
    periodic_tls(c, t0 + 30, end, lab_office[H_LAPTOP1].ip, "client-lb.dropbox.com", "198.18.5.10", 60, 1.5, 700, 400);
    periodic_tls(c, t0 + 45, end, lab_office[H_DESKTOP].ip, "outlook.office365.com", "198.18.0.20", 120, 6, 1500, 600);
    periodic_tls(c, t0 + 20, end, lab_office[H_CAMERA].ip, "ie.hik-connect.com", "198.18.5.20", 30, 0.4, 350, 300);
    periodic_tls(c, t0 + 70, end, lab_office[H_TV].ip, "osb.samsungqbe.com", "198.18.5.30", 300, 10, 900, 500);

    /* File server and printer. */
    for (double t = t0 + 1200; t < end; t += lab_rand(c, 900, 2400)) {
        LabTcp smb = {.client = lab_office[H_DESKTOP].ip, .server = lab_office[H_NAS].ip,
                      .sport = eph(c), .dport = 445, .response_len = (int)lab_rand(c, 20000, 400000), .rtt = 0.001};
        lab_tcp(c, t, &smb);
        LabTcp ipp = {.client = lab_office[H_LAPTOP2].ip, .server = lab_office[H_PRINTER].ip,
                      .sport = eph(c), .dport = 631, .upload_len = (int)lab_rand(c, 8000, 90000), .response_len = 400, .rtt = 0.002};
        lab_tcp(c, t + 100, &ipp);
    }
    /* One OS update (down) and one off-site backup of 24 MB (up). */
    lab_tls(c, t0 + hours * 1800, lab_office[H_LAPTOP2].ip, "198.18.6.10", eph(c),
            "dl.delivery.mp.microsoft.com", 6000000, 900);
    lab_tls(c, end - 600, lab_office[H_NAS].ip, "198.18.6.20", eph(c),
            "s3.eu-central-1.amazonaws.com", 900, 24000000);
}
