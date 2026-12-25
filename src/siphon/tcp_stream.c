/*
 * tcp_stream.c — SIPHON TCP Stream Reassembly / Follow TCP Stream (Sprint 3)
 */
#include "tcp_stream.h"
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TS_MAX_STORED_BYTES (64u * 1024u * 1024u)

#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

typedef struct {
    uint32_t seq;
    uint32_t len;
    unsigned char *data;
} TsSeg;

typedef struct {
    TsSeg *segs;
    int n, cap;
    size_t stored_bytes;
    int has_syn;
    uint32_t syn_seq;
    uint64_t pkts;
    uint64_t bytes_seen;
} TsDir;

static int ts_append_seg(TsDir *d, uint32_t seq, const unsigned char *data,
                         int len) {
    if (len <= 0) return 0;
    if (d->stored_bytes + (size_t)len > TS_MAX_STORED_BYTES) return -1;
    if (d->n == d->cap) {
        int nc = d->cap ? d->cap * 2 : 64;
        TsSeg *ns = (TsSeg *)realloc(d->segs, (size_t)nc * sizeof(TsSeg));
        if (!ns) return -1;
        d->segs = ns;
        d->cap = nc;
    }
    unsigned char *copy = (unsigned char *)malloc((size_t)len);
    if (!copy) return -1;
    memcpy(copy, data, (size_t)len);
    d->segs[d->n].seq = seq;
    d->segs[d->n].len = (uint32_t)len;
    d->segs[d->n].data = copy;
    d->n++;
    d->stored_bytes += (size_t)len;
    return 0;
}

static void ts_free_dir(TsDir *d) {
    if (d->segs) {
        for (int i = 0; i < d->n; i++) free(d->segs[i].data);
        free(d->segs);
    }
    memset(d, 0, sizeof(*d));
}

static int ts_seg_cmp(const void *a, const void *b) {
    const TsSeg *x = (const TsSeg *)a;
    const TsSeg *y = (const TsSeg *)b;
    if (x->seq < y->seq) return -1;
    if (x->seq > y->seq) return 1;
    return 0;
}

/* Segmentleri seq'e gore siralayip zaman sirasindan bagimsiz birlestirir.
 * Wrap-around: 32-bit isaretli fark ile relatif offset hesaplanir. */
static int ts_reassemble(TsDir *d, size_t max_bytes, unsigned char **out,
                         size_t *out_len, int *truncated) {
    *out = NULL;
    *out_len = 0;
    *truncated = 0;
    if (d->n == 0) return 0;

    uint32_t base = d->segs[0].seq;
    for (int i = 1; i < d->n; i++) {
        if ((int32_t)(d->segs[i].seq - base) < 0) base = d->segs[i].seq;
    }
    if (d->has_syn) {
        uint32_t first = d->syn_seq + 1u;
        if ((int32_t)(first - base) < 0) base = first;
    }
    for (int i = 0; i < d->n; i++)
        d->segs[i].seq = (uint32_t)(d->segs[i].seq - base);
    qsort(d->segs, (size_t)d->n, sizeof(TsSeg), ts_seg_cmp);

    size_t cap = max_bytes ? max_bytes : TCP_STREAM_MAX_BYTES_DEFAULT;
    unsigned char *buf = (unsigned char *)malloc(cap ? cap : 1);
    if (!buf) return -1;

    size_t outn = 0;
    uint32_t cur = 0;
    int have_cur = 0;
    for (int i = 0; i < d->n; i++) {
        uint32_t rel = d->segs[i].seq;
        uint32_t len = d->segs[i].len;
        const unsigned char *p = d->segs[i].data;
        uint64_t end = (uint64_t)rel + len;
        if (have_cur && end <= (uint64_t)cur) continue;   /* eski / retransmit */
        if (have_cur && rel < cur) {
            uint32_t skip = cur - rel;
            if (skip >= len) continue;
            p += skip;
            len -= skip;
            rel = cur;
        }
        if (outn >= cap) {
            *truncated = 1;
            break;
        }
        size_t take = len;
        if (outn + take > cap) {
            take = cap - outn;
            *truncated = 1;
        }
        memcpy(buf + outn, p, take);
        outn += take;
        cur = rel + (uint32_t)take;
        have_cur = 1;
        if (*truncated) break;
    }
    if (outn == 0) {
        free(buf);
        return 0;
    }
    *out = buf;
    *out_len = outn;
    return 0;
}

/* Ethernet / SLL / SLL2 -> IPv4 + L4 ofset + IP payload sonu (Ethernet padding haric). */
static int ts_parse_frame(int dlt, const unsigned char *data, int caplen,
                          uint32_t *src_ip, uint32_t *dst_ip, int *proto,
                          int *l4off, int *ip_end) {
    int off;
    uint16_t et;
    if (dlt == DLT_EN10MB) {
        if (caplen < 14) return 0;
        et = (uint16_t)((data[12] << 8) | data[13]);
        off = 14;
    } else if (dlt == DLT_LINUX_SLL) {
        if (caplen < 16) return 0;
        et = (uint16_t)((data[14] << 8) | data[15]);
        off = 16;
    } else if (dlt == DLT_LINUX_SLL2) {
        if (caplen < 20) return 0;
        et = (uint16_t)((data[0] << 8) | data[1]);
        off = 20;
    } else {
        return 0;
    }
    for (int v = 0; v < 3 && (et == 0x8100 || et == 0x88a8 || et == 0x9100); v++) {
        if (off + 4 > caplen) return 0;
        et = (uint16_t)((data[off + 2] << 8) | data[off + 3]);
        off += 4;
    }
    if (et != 0x0800) return 0;
    if (off + 20 > caplen) return 0;
    const unsigned char *ip = data + off;
    if ((ip[0] >> 4) != 4) return 0;
    int ihl = (ip[0] & 0x0F) * 4;
    int tot = (ip[2] << 8) | ip[3];
    if (ihl < 20 || off + ihl > caplen) return 0;
    int end = caplen;
    if (tot >= ihl && off + tot < end) end = off + tot;
    *src_ip = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) |
              ((uint32_t)ip[14] << 8) | ip[15];
    *dst_ip = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) |
              ((uint32_t)ip[18] << 8) | ip[19];
    *proto = ip[9];
    *l4off = off + ihl;
    *ip_end = end;
    return 1;
}

int tcp_stream_follow_pcap(const char *pcap_path,
                           const char *ip_a, int port_a,
                           const char *ip_b, int port_b,
                           size_t max_bytes, TcpStreamPair *out,
                           char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (!pcap_path || !ip_a || !ip_b || !out) {
        if (err) snprintf(err, errsz, "Invalid parameter");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    snprintf(out->client_ip, sizeof(out->client_ip), "%s", ip_a);
    snprintf(out->server_ip, sizeof(out->server_ip), "%s", ip_b);
    out->client_port = port_a;
    out->server_port = port_b;

    struct in_addr ia, ib;
    if (inet_pton(AF_INET, ip_a, &ia) != 1 ||
        inet_pton(AF_INET, ip_b, &ib) != 1) {
        if (err) snprintf(err, errsz, "Invalid IPv4 address");
        return -1;
    }
    uint32_t a = ntohl(ia.s_addr);
    uint32_t b = ntohl(ib.s_addr);

    char eb[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *h = pcap_open_offline(pcap_path, eb);
    if (!h) {
        if (err) snprintf(err, errsz, "%s", eb[0] ? eb : "failed to open pcap");
        return -1;
    }
    int dlt = pcap_datalink(h);
    if (dlt != DLT_EN10MB && dlt != DLT_LINUX_SLL && dlt != DLT_LINUX_SLL2) {
        if (err) snprintf(err, errsz, "Unsupported datalink type: %d", dlt);
        pcap_close(h);
        return -1;
    }

    TsDir dirs[2];
    memset(dirs, 0, sizeof(dirs));
    int flow_seen = 0;
    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    int r;
    while ((r = pcap_next_ex(h, &hdr, &data)) == 1) {
        uint32_t sip, dip;
        int proto, l4off, ip_end;
        if (!ts_parse_frame(dlt, data, (int)hdr->caplen, &sip, &dip, &proto, &l4off, &ip_end))
            continue;
        if (proto != 6) continue;
        if (l4off + 20 > ip_end) continue;
        const unsigned char *tcp = data + l4off;
        int sport = (tcp[0] << 8) | tcp[1];
        int dport = (tcp[2] << 8) | tcp[3];
        int dir = -1;
        if (sip == a && dip == b && sport == port_a && dport == port_b) dir = 0;
        else if (sip == b && dip == a && sport == port_b && dport == port_a) dir = 1;
        if (dir < 0) continue;
        flow_seen = 1;
        uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
                       ((uint32_t)tcp[6] << 8) | tcp[7];
        int thl = ((tcp[12] >> 4) & 0x0F) * 4;
        if (thl < 20 || l4off + thl > ip_end) continue;
        unsigned char flags = tcp[13];
        if ((flags & 0x02) && !(flags & 0x10)) {
            dirs[dir].has_syn = 1;
            dirs[dir].syn_seq = seq;
        }
        int plen = ip_end - (l4off + thl);
        if (plen <= 0) continue;
        dirs[dir].pkts++;
        dirs[dir].bytes_seen += (uint64_t)plen;
        ts_append_seg(&dirs[dir], seq, tcp + thl, plen);
    }
    pcap_close(h);

    if (!flow_seen) {
        ts_free_dir(&dirs[0]);
        ts_free_dir(&dirs[1]);
        if (err)
            snprintf(err, errsz, "Flow not found in PCAP: %s:%d-%s:%d",
                     ip_a, port_a, ip_b, port_b);
        return -2;
    }

    ts_reassemble(&dirs[0], max_bytes, &out->c2s, &out->c2s_len,
                  &out->c2s_truncated);
    ts_reassemble(&dirs[1], max_bytes, &out->s2c, &out->s2c_len,
                  &out->s2c_truncated);
    out->c2s_pkts = dirs[0].pkts;
    out->s2c_pkts = dirs[1].pkts;
    out->c2s_bytes_seen = dirs[0].bytes_seen;
    out->s2c_bytes_seen = dirs[1].bytes_seen;
    ts_free_dir(&dirs[0]);
    ts_free_dir(&dirs[1]);
    return 0;
}

void tcp_stream_free(TcpStreamPair *p) {
    if (!p) return;
    free(p->c2s);
    free(p->s2c);
    memset(p, 0, sizeof(*p));
}

static void ts_print_ascii(const unsigned char *d, size_t n, FILE *out) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = d[i];
        if (c == '\n') fputc('\n', out);
        else if (c == '\r') { /* atla */ }
        else if (c == '\t') fputc('\t', out);
        else if (c >= 32 && c < 127) fputc((int)c, out);
        else fputc('.', out);
    }
    if (n && d[n - 1] != '\n') fputc('\n', out);
}

static void ts_print_hex(const unsigned char *d, size_t n, FILE *out) {
    for (size_t off = 0; off < n; off += 16) {
        fprintf(out, "%08zx  ", off);
        for (size_t i = 0; i < 16; i++) {
            if (off + i < n) fprintf(out, "%02x ", d[off + i]);
            else fputs("   ", out);
            if (i == 7) fputc(' ', out);
        }
        fputc(' ', out);
        for (size_t i = 0; i < 16 && off + i < n; i++) {
            unsigned char c = d[off + i];
            fputc((c >= 32 && c < 127) ? (int)c : '.', out);
        }
        fputc('\n', out);
    }
}

int tcp_stream_print(const TcpStreamPair *p, int hex_mode, FILE *out, int color) {
    if (!p || !out) return -1;
    const char *rc = color ? "\x1b[31m" : "";
    const char *bc = color ? "\x1b[34m" : "";
    const char *rs = color ? "\x1b[0m" : "";

    fprintf(out, "=== ISTEMCI %s:%d -> SUNUCU %s:%d (%zu bayt%s) ===\n",
            p->client_ip, p->client_port, p->server_ip, p->server_port,
            p->c2s_len, p->c2s_truncated ? ", kesildi" : "");
    fputs(rc, out);
    if (p->c2s_len) {
        if (hex_mode) ts_print_hex(p->c2s, p->c2s_len, out);
        else ts_print_ascii(p->c2s, p->c2s_len, out);
    } else {
        fputs("(veri yok)\n", out);
    }
    fputs(rs, out);

    fprintf(out, "=== SUNUCU %s:%d -> ISTEMCI %s:%d (%zu bayt%s) ===\n",
            p->server_ip, p->server_port, p->client_ip, p->client_port,
            p->s2c_len, p->s2c_truncated ? ", kesildi" : "");
    fputs(bc, out);
    if (p->s2c_len) {
        if (hex_mode) ts_print_hex(p->s2c, p->s2c_len, out);
        else ts_print_ascii(p->s2c, p->s2c_len, out);
    } else {
        fputs("(veri yok)\n", out);
    }
    fputs(rs, out);
    return 0;
}
