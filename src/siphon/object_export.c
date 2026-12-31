/*
 * object_export.c — HTTP & SMB2 File Carving (Export Objects) for SIPHON
 *
 * Reassembles HTTP response bodies (including chunked transfer-encoding) and
 * SMB2 READ/WRITE payloads from captured PacketRecords, infers filenames from
 * HTTP requests / Content-Disposition / SMB2 CREATE frames, and safely writes
 * carved files to disk.
 */
#include "object_export.h"

#include <ctype.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

static void oe_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, sz, "%s", src);
}

static void oe_sanitize_filename(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t w = 0;
    if (in) {
        const char *slash = strrchr(in, '/');
        const char *bslash = strrchr(in, '\\');
        const char *base = in;
        if (slash && slash + 1 > base) base = slash + 1;
        if (bslash && bslash + 1 > base) base = bslash + 1;
        for (const unsigned char *p = (const unsigned char *)base; *p && w + 1 < sz; p++) {
            if (*p == '?' || *p == '#' || *p == '&') break;
            if (isalnum(*p) || *p == '.' || *p == '-' || *p == '_')
                out[w++] = (char)*p;
            else if (*p == ' ')
                out[w++] = '_';
        }
    }
    while (w > 0 && (out[w - 1] == '.' || out[w - 1] == ' ')) w--;
    out[w] = '\0';
    if (w == 0 || strcmp(out, ".") == 0 || strcmp(out, "..") == 0)
        snprintf(out, sz, "object.bin");
}

static int oe_push(CarvedObjectList *list, const CarvedObject *obj) {
    if (!list || !obj || !obj->data || obj->size == 0) return -1;
    if (list->count >= OBJ_EXPORT_MAX_OBJECTS) return -1;
    if (list->count >= list->cap) {
        int nc = list->cap ? list->cap * 2 : 16;
        if (nc > OBJ_EXPORT_MAX_OBJECTS) nc = OBJ_EXPORT_MAX_OBJECTS;
        CarvedObject *ni = (CarvedObject *)realloc(list->items, (size_t)nc * sizeof(CarvedObject));
        if (!ni) return -1;
        list->items = ni;
        list->cap = nc;
    }
    list->items[list->count++] = *obj;
    return 0;
}

static const unsigned char *oe_tcp_payload(const PacketRecord *p, int *out_len) {
    *out_len = 0;
    if (!p || p->raw_len <= 0) return NULL;
    for (int i = 0; i < p->layer_count; i++) {
        if (p->layers[i].type == LAYER_TCP) {
            int end = p->layers[i].offset + p->layers[i].length;
            if (end >= 0 && end < p->raw_len) {
                *out_len = p->raw_len - end;
                return p->raw_data + end;
            }
            return NULL;
        }
    }
    return NULL;
}

static int oe_extract_header_val(const char *hdr, size_t hlen, const char *name,
                                 char *out, size_t osz) {
    size_t nlen = strlen(name);
    const char *p = hdr;
    const char *end = hdr + hlen;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (ll > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            const char *ve = p + ll;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == '\r' || ve[-1] == '\n' || ve[-1] == ' ')) ve--;
            size_t vl = (size_t)(ve - v);
            if (vl >= osz) vl = osz - 1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static unsigned char *oe_dechunk(const unsigned char *in, size_t len, size_t *out_len) {
    unsigned char *out = (unsigned char *)malloc(len + 1);
    if (!out) return NULL;
    size_t pos = 0, w = 0;
    while (pos < len) {
        size_t ls = pos;
        while (pos < len && in[pos] != '\n') pos++;
        if (pos >= len) break;
        char hex[32];
        size_t hl = pos - ls;
        if (hl >= sizeof(hex)) hl = sizeof(hex) - 1;
        memcpy(hex, in + ls, hl);
        hex[hl] = '\0';
        pos++; /* skip '\n' */
        char *ep = NULL;
        unsigned long csz = strtoul(hex, &ep, 16);
        if (ep == hex || csz == 0) break;
        if (pos + csz > len) csz = len - pos;
        memcpy(out + w, in + pos, csz);
        w += csz;
        pos += csz;
        while (pos < len && (in[pos] == '\r' || in[pos] == '\n')) pos++;
    }
    *out_len = w;
    return out;
}

/* Minimal zlib z_stream ABI for dynamic libz.so.1 gzip HTTP decompression */
typedef struct {
    const unsigned char *next_in;
    unsigned int         avail_in;
    unsigned long        total_in;
    unsigned char       *next_out;
    unsigned int         avail_out;
    unsigned long        total_out;
    const char          *msg;
    void                *state;
    void                *zalloc;
    void                *zfree;
    void                *opaque;
    int                  data_type;
    unsigned long        adler;
    unsigned long        reserved;
} OeZStream;

static unsigned char *oe_gunzip_mem(const unsigned char *in, size_t len, size_t *out_len) {
    if (!in || len < 10 || in[0] != 0x1f || in[1] != 0x8b) return NULL;
    void *dl = dlopen("libz.so.1", RTLD_LAZY);
    if (!dl) dl = dlopen("libz.so", RTLD_LAZY);
    if (!dl) return NULL;
    typedef int (*fn_init2_t)(OeZStream *, int, const char *, int);
    typedef int (*fn_inflate_t)(OeZStream *, int);
    typedef int (*fn_end_t)(OeZStream *);
    typedef const char *(*fn_ver_t)(void);
    fn_init2_t   p_init2   = (fn_init2_t)dlsym(dl, "inflateInit2_");
    fn_inflate_t p_inflate = (fn_inflate_t)dlsym(dl, "inflate");
    fn_end_t     p_end     = (fn_end_t)dlsym(dl, "inflateEnd");
    fn_ver_t     p_ver     = (fn_ver_t)dlsym(dl, "zlibVersion");
    if (!p_init2 || !p_inflate || !p_end || !p_ver) { dlclose(dl); return NULL; }

    OeZStream zs;
    memset(&zs, 0, sizeof(zs));
    zs.next_in  = in;
    zs.avail_in = (unsigned int)len;
    if (p_init2(&zs, 16 + 15, p_ver(), (int)sizeof(OeZStream)) != 0) {
        dlclose(dl);
        return NULL;
    }

    size_t cap = len * 4;
    if (cap < 4096) cap = 4096;
    if (cap > OBJ_EXPORT_MAX_BYTES) cap = OBJ_EXPORT_MAX_BYTES;
    unsigned char *out = (unsigned char *)malloc(cap);
    if (!out) { p_end(&zs); dlclose(dl); return NULL; }

    int rc = 0;
    size_t written = 0;
    for (;;) {
        if (written >= cap) {
            if (cap >= OBJ_EXPORT_MAX_BYTES) { rc = -1; break; }
            size_t nc = cap * 2;
            if (nc > OBJ_EXPORT_MAX_BYTES) nc = OBJ_EXPORT_MAX_BYTES;
            unsigned char *no = (unsigned char *)realloc(out, nc);
            if (!no) { rc = -1; break; }
            out = no;
            cap = nc;
        }
        zs.next_out  = out + written;
        zs.avail_out = (unsigned int)(cap - written);
        rc = p_inflate(&zs, 0);
        written = cap - zs.avail_out;
        if (rc == 1) break; /* Z_STREAM_END */
        if (rc != 0) break;
    }
    p_end(&zs);
    dlclose(dl);
    if (rc != 1 || written == 0) {
        free(out);
        return NULL;
    }
    *out_len = written;
    return out;
}

/* Flow accumulator for contiguous TCP payloads */
/* A flow has at least one packet, so this covers the whole packet buffer (4096). With
 * fewer a busy network lost every file after the first few hundred connections. */
#define OE_MAX_FLOWS 8192
typedef struct {
    char           src_ip[MAX_IP_LEN];
    char           dst_ip[MAX_IP_LEN];
    int            sport;
    int            dport;
    int            first_pkt_no;
    unsigned char *buf;
    size_t         len;
    size_t         cap;
    char           hint_name[128];
} OeFlow;

static OeFlow *oe_find_or_add_flow(OeFlow *flows, int *nf,
                                   const char *sip, int sp,
                                   const char *dip, int dp, int pkt_no, int max) {
    for (int i = 0; i < *nf; i++) {
        if (flows[i].sport == sp && flows[i].dport == dp &&
            strcmp(flows[i].src_ip, sip) == 0 && strcmp(flows[i].dst_ip, dip) == 0)
            return &flows[i];
    }
    if (*nf >= max) return NULL;
    OeFlow *f = &flows[(*nf)++];
    memset(f, 0, sizeof(*f));
    oe_copy(f->src_ip, sizeof(f->src_ip), sip);
    oe_copy(f->dst_ip, sizeof(f->dst_ip), dip);
    f->sport = sp;
    f->dport = dp;
    f->first_pkt_no = pkt_no;
    return f;
}

static void oe_flow_append(OeFlow *f, const unsigned char *data, size_t n) {
    if (!f || !data || n == 0) return;
    if (f->len + n > OBJ_EXPORT_MAX_BYTES) return;
    if (f->len + n > f->cap) {
        size_t nc = f->cap ? f->cap * 2 : 4096;
        while (nc < f->len + n) nc *= 2;
        if (nc > OBJ_EXPORT_MAX_BYTES) nc = OBJ_EXPORT_MAX_BYTES;
        unsigned char *nb = (unsigned char *)realloc(f->buf, nc);
        if (!nb) return;
        f->buf = nb;
        f->cap = nc;
    }
    memcpy(f->buf + f->len, data, n);
    f->len += n;
}

static const char *oe_find_req_hint(OeFlow *flows, int nf,
                                    const char *srv_ip, int srv_p,
                                    const char *cli_ip, int cli_p) {
    for (int i = 0; i < nf; i++) {
        if (flows[i].sport == cli_p && flows[i].dport == srv_p &&
            strcmp(flows[i].src_ip, cli_ip) == 0 && strcmp(flows[i].dst_ip, srv_ip) == 0 &&
            flows[i].hint_name[0])
            return flows[i].hint_name;
    }
    return NULL;
}

static void oe_extract_smb2_utf16_name(const unsigned char *p, size_t n, char *out, size_t osz) {
    size_t w = 0;
    for (size_t i = 0; i + 1 < n && w + 1 < osz; i += 2) {
        if (p[i] == 0 && p[i + 1] == 0) break;
        if (p[i + 1] == 0 && p[i] >= 0x20 && p[i] < 0x7f)
            out[w++] = (char)p[i];
    }
    out[w] = '\0';
}

int object_export_scan_packets(const PacketRecord *pkts, int count,
                               CarvedObjectList *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!pkts || count <= 0) return 0;

    const int max_flows = count < OE_MAX_FLOWS ? count : OE_MAX_FLOWS;
    OeFlow *flows = (OeFlow *)calloc((size_t)max_flows, sizeof(OeFlow));
    if (!flows) return -1;
    int nf = 0;

    /* Pass 1: Reassemble unidirectional TCP payloads + extract HTTP request URLs & SMB2 filenames */
    for (int i = 0; i < count; i++) {
        int plen = 0;
        const unsigned char *pl = oe_tcp_payload(&pkts[i], &plen);
        if (!pl || plen <= 0) continue;
        int sp = atoi(pkts[i].src_port);
        int dp = atoi(pkts[i].dst_port);
        if (sp <= 0 || dp <= 0) continue;

        OeFlow *f = oe_find_or_add_flow(flows, &nf, pkts[i].src_ip, sp,
                                        pkts[i].dst_ip, dp, pkts[i].packet_number, max_flows);
        if (!f) continue;

        /* Capture HTTP request URI as filename hint for the reverse response flow */
        if (plen > 8 && (memcmp(pl, "GET ", 4) == 0 || memcmp(pl, "POST ", 5) == 0)) {
            const char *uri = (const char *)pl + (pl[0] == 'G' ? 4 : 5);
            const char *sp2 = (const char *)memchr(uri, ' ', (size_t)(plen - (uri - (const char *)pl)));
            if (sp2 && sp2 > uri) {
                char raw_u[160];
                size_t ul = (size_t)(sp2 - uri);
                if (ul >= sizeof(raw_u)) ul = sizeof(raw_u) - 1;
                memcpy(raw_u, uri, ul);
                raw_u[ul] = '\0';
                oe_sanitize_filename(raw_u, f->hint_name, sizeof(f->hint_name));
            }
        }
        oe_flow_append(f, pl, (size_t)plen);
    }

    /* Pass 2: Carve HTTP responses and SMB2 READ/WRITE payloads */
    int obj_seq = 1;
    for (int i = 0; i < nf; i++) {
        OeFlow *f = &flows[i];
        if (!f->buf || f->len < 16) continue;

        /* --- HTTP response carving --- */
        size_t pos = 0;
        while (pos + 12 < f->len) {
            if (memcmp(f->buf + pos, "HTTP/1.", 7) != 0) {
                pos++;
                continue;
            }
            const unsigned char *sep = NULL;
            for (size_t k = pos; k + 3 < f->len; k++) {
                if (f->buf[k] == '\r' && f->buf[k + 1] == '\n' &&
                    f->buf[k + 2] == '\r' && f->buf[k + 3] == '\n') {
                    sep = f->buf + k;
                    break;
                }
            }
            if (!sep) break;
            size_t hlen = (size_t)(sep - (f->buf + pos));
            size_t body_off = (size_t)(sep - f->buf) + 4;
            size_t body_avail = (body_off < f->len) ? (f->len - body_off) : 0;

            char ctype[64] = "application/octet-stream";
            char cdisp[128] = "";
            char clen_s[32] = "";
            char te_s[32] = "";
            char ce_s[32] = "";
            oe_extract_header_val((const char *)(f->buf + pos), hlen, "Content-Type", ctype, sizeof(ctype));
            oe_extract_header_val((const char *)(f->buf + pos), hlen, "Content-Disposition", cdisp, sizeof(cdisp));
            oe_extract_header_val((const char *)(f->buf + pos), hlen, "Content-Length", clen_s, sizeof(clen_s));
            oe_extract_header_val((const char *)(f->buf + pos), hlen, "Transfer-Encoding", te_s, sizeof(te_s));
            oe_extract_header_val((const char *)(f->buf + pos), hlen, "Content-Encoding", ce_s, sizeof(ce_s));

            /* Strip ;charset=... from Content-Type */
            char *semi = strchr(ctype, ';');
            if (semi) *semi = '\0';

            size_t body_len = body_avail;
            if (clen_s[0]) {
                unsigned long cl = strtoul(clen_s, NULL, 10);
                if (cl > 0 && cl < body_len) body_len = (size_t)cl;
            }

            if (body_len > 0) {
                unsigned char *carved = NULL;
                size_t carved_len = 0;
                if (te_s[0] && strcasestr(te_s, "chunked")) {
                    carved = oe_dechunk(f->buf + body_off, body_len, &carved_len);
                } else {
                    carved = (unsigned char *)malloc(body_len);
                    if (carved) {
                        memcpy(carved, f->buf + body_off, body_len);
                        carved_len = body_len;
                    }
                }
                if (carved && carved_len > 0 && ce_s[0] && strcasestr(ce_s, "gzip")) {
                    size_t gunz_len = 0;
                    unsigned char *gunz = oe_gunzip_mem(carved, carved_len, &gunz_len);
                    if (gunz && gunz_len > 0) {
                        free(carved);
                        carved = gunz;
                        carved_len = gunz_len;
                    }
                }
                if (carved && carved_len > 0) {
                    CarvedObject obj;
                    memset(&obj, 0, sizeof(obj));
                    obj.packet_no = f->first_pkt_no;
                    oe_copy(obj.protocol, sizeof(obj.protocol), "HTTP");
                    oe_copy(obj.src_ip, sizeof(obj.src_ip), f->src_ip);
                    oe_copy(obj.dst_ip, sizeof(obj.dst_ip), f->dst_ip);
                    oe_copy(obj.content_type, sizeof(obj.content_type), ctype);
                    const char *fn_src = NULL;
                    if (cdisp[0]) {
                        const char *fp = strcasestr(cdisp, "filename=");
                        if (fp) {
                            fp += 9;
                            if (*fp == '"') fp++;
                            fn_src = fp;
                        }
                    }
                    if (!fn_src)
                        fn_src = oe_find_req_hint(flows, nf, f->src_ip, f->sport, f->dst_ip, f->dport);
                    if (fn_src && fn_src[0]) {
                        char clean[128];
                        oe_sanitize_filename(fn_src, clean, sizeof(clean));
                        char *q = strchr(clean, '"');
                        if (q) *q = '\0';
                        oe_copy(obj.filename, sizeof(obj.filename), clean);
                    } else {
                        const char *ext = strstr(ctype, "html") ? "html" :
                                          strstr(ctype, "json") ? "json" :
                                          strstr(ctype, "png")  ? "png" :
                                          strstr(ctype, "jpeg") ? "jpg" :
                                          strstr(ctype, "pdf")  ? "pdf" :
                                          strstr(ctype, "text") ? "txt" : "bin";
                        snprintf(obj.filename, sizeof(obj.filename), "http_%03d.%s", obj_seq++, ext);
                    }
                    obj.data = carved;
                    obj.size = carved_len;
                    if (oe_push(out, &obj) != 0) free(carved);
                } else {
                    free(carved);
                }
            }
            pos = body_off + body_len;
        }

        /* --- SMB2 carving (\xfeSMB over NetBIOS 4-byte framing) --- */
        char last_smb_name[128] = "";
        for (size_t s = 0; s + 72 < f->len; s++) {
            if (!(f->buf[s] == 0xFE && f->buf[s + 1] == 'S' &&
                  f->buf[s + 2] == 'M' && f->buf[s + 3] == 'B'))
                continue;
            uint16_t cmd = (uint16_t)(f->buf[s + 12] | ((uint16_t)f->buf[s + 13] << 8));
            uint32_t flags = (uint32_t)f->buf[s + 16] | ((uint32_t)f->buf[s + 17] << 8) |
                             ((uint32_t)f->buf[s + 18] << 16) | ((uint32_t)f->buf[s + 19] << 24);
            int is_resp = (flags & 0x00000001u) ? 1 : 0;

            if (cmd == 0x0005 && !is_resp && s + 120 < f->len) {
                /* SMB2 CREATE request: NameOffset at +108, NameLength at +110 */
                uint16_t noff = (uint16_t)(f->buf[s + 108] | ((uint16_t)f->buf[s + 109] << 8));
                uint16_t nlen = (uint16_t)(f->buf[s + 110] | ((uint16_t)f->buf[s + 111] << 8));
                if (noff >= 64 && nlen >= 2 && s + noff + nlen <= f->len) {
                    char tmp[128];
                    oe_extract_smb2_utf16_name(f->buf + s + noff, nlen, tmp, sizeof(tmp));
                    if (tmp[0]) oe_sanitize_filename(tmp, last_smb_name, sizeof(last_smb_name));
                }
            } else if (cmd == 0x0008 && is_resp && s + 80 <= f->len) {
                /* SMB2 READ response: DataOffset (u8) at +66, DataLength (u32) at +68 */
                uint8_t doff = f->buf[s + 66];
                uint32_t dlen = (uint32_t)f->buf[s + 68] | ((uint32_t)f->buf[s + 69] << 8) |
                                ((uint32_t)f->buf[s + 70] << 16) | ((uint32_t)f->buf[s + 71] << 24);
                if (doff >= 64 && dlen > 0 && s + doff < f->len) {
                    size_t avail = f->len - (s + doff);
                    if (dlen > avail) dlen = (uint32_t)avail;
                    unsigned char *carved = (unsigned char *)malloc(dlen);
                    if (carved) {
                        memcpy(carved, f->buf + s + doff, dlen);
                        CarvedObject obj;
                        memset(&obj, 0, sizeof(obj));
                        obj.packet_no = f->first_pkt_no;
                        oe_copy(obj.protocol, sizeof(obj.protocol), "SMB2");
                        oe_copy(obj.src_ip, sizeof(obj.src_ip), f->src_ip);
                        oe_copy(obj.dst_ip, sizeof(obj.dst_ip), f->dst_ip);
                        oe_copy(obj.content_type, sizeof(obj.content_type), "smb2/read");
                        if (last_smb_name[0]) oe_copy(obj.filename, sizeof(obj.filename), last_smb_name);
                        else snprintf(obj.filename, sizeof(obj.filename), "smb2_read_%03d.bin", obj_seq++);
                        obj.data = carved;
                        obj.size = dlen;
                        if (oe_push(out, &obj) != 0) free(carved);
                    }
                    s += doff + dlen - 1;
                }
            } else if (cmd == 0x0009 && !is_resp && s + 112 <= f->len) {
                /* SMB2 WRITE request: DataOffset (u16) at +66, Length (u32) at +68 */
                uint16_t doff = (uint16_t)(f->buf[s + 66] | ((uint16_t)f->buf[s + 67] << 8));
                uint32_t dlen = (uint32_t)f->buf[s + 68] | ((uint32_t)f->buf[s + 69] << 8) |
                                ((uint32_t)f->buf[s + 70] << 16) | ((uint32_t)f->buf[s + 71] << 24);
                if (doff >= 64 && dlen > 0 && s + doff < f->len) {
                    size_t avail = f->len - (s + doff);
                    if (dlen > avail) dlen = (uint32_t)avail;
                    unsigned char *carved = (unsigned char *)malloc(dlen);
                    if (carved) {
                        memcpy(carved, f->buf + s + doff, dlen);
                        CarvedObject obj;
                        memset(&obj, 0, sizeof(obj));
                        obj.packet_no = f->first_pkt_no;
                        oe_copy(obj.protocol, sizeof(obj.protocol), "SMB2");
                        oe_copy(obj.src_ip, sizeof(obj.src_ip), f->src_ip);
                        oe_copy(obj.dst_ip, sizeof(obj.dst_ip), f->dst_ip);
                        oe_copy(obj.content_type, sizeof(obj.content_type), "smb2/write");
                        if (last_smb_name[0]) oe_copy(obj.filename, sizeof(obj.filename), last_smb_name);
                        else snprintf(obj.filename, sizeof(obj.filename), "smb2_write_%03d.bin", obj_seq++);
                        obj.data = carved;
                        obj.size = dlen;
                        if (oe_push(out, &obj) != 0) free(carved);
                    }
                    s += doff + dlen - 1;
                }
            }
        }
    }

    for (int i = 0; i < nf; i++) free(flows[i].buf);
    free(flows);
    return out->count;
}

int object_export_save_one(const CarvedObject *obj, const char *dest_dir,
                           char *saved_path, size_t path_sz) {
    if (!obj || !obj->data || obj->size == 0 || !dest_dir || !dest_dir[0]) return -1;
    mkdir(dest_dir, 0755);
    char clean[128];
    oe_sanitize_filename(obj->filename, clean, sizeof(clean));
    char full[512];
    snprintf(full, sizeof(full), "%s/%s", dest_dir, clean);
    FILE *fp = fopen(full, "wb");
    if (!fp) return -1;
    size_t wr = fwrite(obj->data, 1, obj->size, fp);
    fclose(fp);
    if (wr != obj->size) return -1;
    if (saved_path && path_sz > 0) snprintf(saved_path, path_sz, "%s", full);
    return 0;
}

int object_export_save_all(const CarvedObjectList *list, const char *dest_dir,
                           int *saved_count) {
    if (saved_count) *saved_count = 0;
    if (!list || !dest_dir || !dest_dir[0]) return -1;
    mkdir(dest_dir, 0755);
    int ok = 0;
    for (int i = 0; i < list->count; i++) {
        char clean[128], full[512];
        oe_sanitize_filename(list->items[i].filename, clean, sizeof(clean));
        snprintf(full, sizeof(full), "%s/%03d_%s", dest_dir, i + 1, clean);
        FILE *fp = fopen(full, "wb");
        if (!fp) continue;
        if (fwrite(list->items[i].data, 1, list->items[i].size, fp) == list->items[i].size)
            ok++;
        fclose(fp);
    }
    if (saved_count) *saved_count = ok;
    return 0;
}

void object_export_free(CarvedObjectList *list) {
    if (!list) return;
    for (int i = 0; i < list->count; i++)
        free(list->items[i].data);
    free(list->items);
    memset(list, 0, sizeof(*list));
}
