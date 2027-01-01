/*
 * quic_sni.c — QUIC Initial paketinden istemci TLS SNI cikarimi.
 *
 * RFC 9001 geregi QUIC Initial paketleri, paketin DCID'sinden turetilen
 * SABIT tuz (salt) ile sifrelenir. Bu yuzden anahtar/IV/HP degerleri
 * elle turetilebilir; sunucu ile oturum kurmaya gerek yoktur.
 *
 * Akis:
 *   1. Uzun baslik (long header) + Initial tipi dogrula
 *   2. DCID -> HKDF-Extract(salt, DCID)
 *   3. "client in" (olmazsa "server in") -> quic key/iv/hp
 *   4. Header protection kaldir (hp ile AES-128-ECB maske)
 *   5. Nonce = iv XOR pn, AES-128-GCM coz (AAD = baslik, tag dogrulanmaz)
 *   6. Frame taramasi: CRYPTO (0x06) -> TLS ClientHello -> SNI
 *
 * OpenSSL yoksa derleme cikarim yapamaz: quic_sni_available() 0 doner ve
 * arbiter motoru ICMP fallback'e duser.
 */
#include "quic_sni.h"
#include "warden_gate.h"
#include "warden_sig.h"

#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>

/* RFC 9001 v1 Initial salt: 38762cf7f55934b34d179ae6a4c80cadccbb7f0a */
static const unsigned char QUIC_V1_SALT[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

/* RFC 9369 v2 Initial salt: 0dede3def700a6db819381be6e269dcbf9bd2ed9 */
static const unsigned char QUIC_V2_SALT[20] = {
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9
};

#define QUIC_VER_V1 0x00000001u
#define QUIC_VER_V2 0x6b3343cfu

/* Multi-packet QUIC Initial CRYPTO reassembly cache (handles Chrome/Firefox
 * post-quantum ML-KEM ClientHellos split across 2+ UDP Initial packets). */
#define QUIC_REASM_SLOTS 32
#define QUIC_REASM_BUF   4096
#define QUIC_REASM_TTL   15

typedef struct {
    int           active;
    unsigned char dcid[20];
    int           dcid_len;
    time_t        last_seen;
    unsigned char data[QUIC_REASM_BUF];
    unsigned char mask[QUIC_REASM_BUF / 8];
    int           max_end;
} QuicCryptoReasm;

static QuicCryptoReasm g_quic_reasm[QUIC_REASM_SLOTS];
static time_t          g_quic_virtual_ts = 0;
static pthread_mutex_t g_quic_lock = PTHREAD_MUTEX_INITIALIZER;

static WardenSwap g_sandbox_swap[] = {
    {g_quic_reasm, sizeof(g_quic_reasm), NULL},
    {&g_quic_virtual_ts, sizeof(g_quic_virtual_ts), NULL}
};
#define QUIC_SWAP_N 2

void quic_sni_set_virtual_clock(time_t ts) {
    pthread_mutex_lock(&g_quic_lock);
    g_quic_virtual_ts = ts > 0 ? ts : 0;
    pthread_mutex_unlock(&g_quic_lock);
}

int  quic_sni_sandbox_alloc(void) { return warden_swap_alloc(g_sandbox_swap, QUIC_SWAP_N); }
void quic_sni_sandbox_exchange(void) {
    pthread_mutex_lock(&g_quic_lock);
    warden_swap_exchange(g_sandbox_swap, QUIC_SWAP_N);
    pthread_mutex_unlock(&g_quic_lock);
}
void quic_sni_sandbox_free(void) { warden_swap_free(g_sandbox_swap, QUIC_SWAP_N); }

void quic_sni_reset(void) {
    pthread_mutex_lock(&g_quic_lock);
    memset(g_quic_reasm, 0, sizeof(g_quic_reasm));
    pthread_mutex_unlock(&g_quic_lock);
}

int quic_sni_available(void) { return 1; }

/* ---- HKDF-Expand (RFC 5869) ---- */
static int hkdf_expand(const unsigned char *prk, int prk_len,
                       const unsigned char *info, int info_len,
                       unsigned char *out, int out_len) {
    unsigned char t[32];
    int tlen = 0, done = 0;
    unsigned char counter = 1;
    while (done < out_len) {
        unsigned char buf[256];
        int bl = 0;
        if (tlen > 0) { memcpy(buf, t, (size_t)tlen); bl = tlen; }
        if (bl + info_len + 1 > (int)sizeof(buf)) return -1;
        memcpy(buf + bl, info, (size_t)info_len); bl += info_len;
        buf[bl++] = counter;
        unsigned int outl = 0;
        if (!HMAC(EVP_sha256(), prk, prk_len, buf, bl, t, &outl)) return -1;
        tlen = (int)outl;
        int take = (out_len - done) < tlen ? (out_len - done) : tlen;
        memcpy(out + done, t, (size_t)take);
        done += take;
        counter++;
    }
    return 0;
}

/* ---- HKDF-Expand-Label (TLS 1.3 yapisi) ---- */
static int expand_label(const unsigned char *secret, int secret_len,
                        const char *label, unsigned char *out, int out_len) {
    unsigned char info[96];
    int p = 0;
    info[p++] = (unsigned char)((out_len >> 8) & 0xFF);
    info[p++] = (unsigned char)(out_len & 0xFF);
    static const char prefix[] = "tls13 ";
    int pl = (int)(sizeof(prefix) - 1);
    int ll = (int)strlen(label);
    info[p++] = (unsigned char)(pl + ll);
    memcpy(info + p, prefix, (size_t)pl); p += pl;
    memcpy(info + p, label, (size_t)ll); p += ll;
    info[p++] = 0x00;   /* context length = 0 */
    return hkdf_expand(secret, secret_len, info, p, out, out_len);
}

/* DCID + version (v1/v2) + yon ("client in"/"server in") -> key(16)/iv(12)/hp(16) */
static int quic_derive(const unsigned char *dcid, int dcid_len, int is_v2, const char *dir,
                       unsigned char key[16], unsigned char iv[12], unsigned char hp[16]) {
    const unsigned char *salt = is_v2 ? QUIC_V2_SALT : QUIC_V1_SALT;
    unsigned char prk[32];
    unsigned int prk_len = 0;
    if (!HMAC(EVP_sha256(), salt, 20, dcid, dcid_len, prk, &prk_len))
        return -1;
    unsigned char secret[32];
    if (expand_label(prk, (int)prk_len, dir, secret, 32) != 0) return -1;
    if (expand_label(secret, 32, is_v2 ? "quicv2 key" : "quic key", key, 16) != 0) return -1;
    if (expand_label(secret, 32, is_v2 ? "quicv2 iv"  : "quic iv",  iv,  12) != 0) return -1;
    if (expand_label(secret, 32, is_v2 ? "quicv2 hp"  : "quic hp",  hp,  16) != 0) return -1;
    return 0;
}

/* Tek AES-128-ECB blogu (header protection maskesi icin) */
static int aes_ecb_block(const unsigned char key[16],
                         const unsigned char in[16], unsigned char out[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int outl = 0, fl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 ||
        EVP_EncryptUpdate(ctx, out, &outl, in, 16) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    EVP_EncryptFinal_ex(ctx, out + outl, &fl);
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ---- QUIC varint (RFC 9000 §16) ---- */
static int qv_decode(const unsigned char *p, int len, int *used, unsigned long long *val) {
    if (len < 1) return -1;
    int prefix = p[0] >> 6;
    int n = 1 << prefix;   /* 1,2,4,8 */
    if (len < n) return -1;
    unsigned long long v = (unsigned long long)(p[0] & 0x3f);
    for (int i = 1; i < n; i++) v = (v << 8) | p[i];
    *used = n;
    *val = v;
    return 0;
}

/* ---- TLS ClientHello icinden SNI (kucuk harfe cevirerek) ---- */
static int parse_sni(const unsigned char *d, int len, char *out, int out_len) {
    if (len < 4 || d[0] != 0x01) return 0;   /* HandshakeType = ClientHello */
    int hlen = (d[1] << 16) | (d[2] << 8) | d[3];
    int hend = 4 + hlen;
    if (hend > len) hend = len;

    int p = 4;
    p += 2;   /* legacy_version */
    p += 32;  /* random */
    if (p + 1 > hend) return 0;
    int sid = d[p]; p += 1 + sid;
    if (p + 2 > hend) return 0;
    int cs = (d[p] << 8) | d[p + 1]; p += 2 + cs;
    if (p + 1 > hend) return 0;
    int comp = d[p]; p += 1 + comp;
    if (p + 2 > hend) return 0;
    int ext_len = (d[p] << 8) | d[p + 1]; p += 2;
    int ext_end = p + ext_len;
    if (ext_end > hend) ext_end = hend;

    while (p + 4 <= ext_end) {
        int et = (d[p] << 8) | d[p + 1];
        int el = (d[p + 2] << 8) | d[p + 3];
        p += 4;
        if (p + el > ext_end) break;
        if (et == 0x0000) {   /* server_name */
            int q = p;
            if (q + 2 > p + el) return 0;
            int list_len = (d[q] << 8) | d[q + 1]; q += 2;
            int list_end = q + list_len;
            if (list_end > p + el) list_end = p + el;
            while (q + 3 <= list_end) {
                int ntype = d[q]; q++;
                int nlen = (d[q] << 8) | d[q + 1]; q += 2;
                if (q + nlen > list_end) break;
                if (ntype == 0 && nlen > 0) {
                    int c = nlen < out_len - 1 ? nlen : out_len - 1;
                    for (int i = 0; i < c; i++) {
                        char ch = (char)d[q + i];
                        out[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch - 'A' + 'a') : ch;
                    }
                    out[c] = '\0';
                    return 1;
                }
                q += nlen;
            }
            return 0;
        }
        p += el;
    }
    return 0;
}

/* Feed a CRYPTO frame chunk (offset, data, len) into the per-DCID reassembler.
 * Returns contiguous assembled length from offset 0 into out_buf (up to out_cap). */
static int quic_crypto_reassemble(const unsigned char *dcid, int dcid_len,
                                  unsigned long long off,
                                  const unsigned char *chunk, int clen,
                                  unsigned char *out_buf, int out_cap) {
    if (!dcid || dcid_len <= 0 || dcid_len > 20 || !chunk || clen <= 0) return 0;
    if (off >= (unsigned long long)QUIC_REASM_BUF) return 0;
    int ioff = (int)off;
    int take = clen;
    if (ioff + take > QUIC_REASM_BUF) take = QUIC_REASM_BUF - ioff;
    if (take <= 0) return 0;

    int contig = 0;
    pthread_mutex_lock(&g_quic_lock);
    time_t now = g_quic_virtual_ts > 0 ? g_quic_virtual_ts : time(NULL);
    int slot = -1, free_i = -1, old_i = 0;
    for (int i = 0; i < QUIC_REASM_SLOTS; i++) {
        if (g_quic_reasm[i].active && now - g_quic_reasm[i].last_seen > QUIC_REASM_TTL)
            g_quic_reasm[i].active = 0;
        if (g_quic_reasm[i].active && g_quic_reasm[i].dcid_len == dcid_len &&
            memcmp(g_quic_reasm[i].dcid, dcid, (size_t)dcid_len) == 0) {
            slot = i; break;
        }
        if (!g_quic_reasm[i].active && free_i < 0) free_i = i;
        if (g_quic_reasm[i].last_seen < g_quic_reasm[old_i].last_seen) old_i = i;
    }
    if (slot < 0) {
        slot = (free_i >= 0) ? free_i : old_i;
        memset(&g_quic_reasm[slot], 0, sizeof(QuicCryptoReasm));
        g_quic_reasm[slot].active = 1;
        g_quic_reasm[slot].dcid_len = dcid_len;
        memcpy(g_quic_reasm[slot].dcid, dcid, (size_t)dcid_len);
    }
    QuicCryptoReasm *s = &g_quic_reasm[slot];
    s->last_seen = now;
    memcpy(s->data + ioff, chunk, (size_t)take);
    for (int i = ioff; i < ioff + take; i++)
        s->mask[i >> 3] |= (unsigned char)(1u << (i & 7));
    if (ioff + take > s->max_end) s->max_end = ioff + take;

    while (contig < s->max_end && (s->mask[contig >> 3] & (1u << (contig & 7))))
        contig++;
    int copy_n = contig < out_cap ? contig : out_cap;
    if (copy_n > 0) memcpy(out_buf, s->data, (size_t)copy_n);
    /* Free slot once full ClientHello is assembled */
    if (copy_n >= 4 && s->data[0] == 0x01) {
        int chlen = (s->data[1] << 16) | (s->data[2] << 8) | s->data[3];
        if (chlen > 0 && 4 + chlen <= copy_n) s->active = 0;
    }
    pthread_mutex_unlock(&g_quic_lock);
    return copy_n;
}

static int inspect_clienthello(const unsigned char *buf, int len,
                               char *sni_out, int sni_len,
                               char *ja4_out, int ja4_len) {
    if (!buf || len < 4 || buf[0] != 0x01) return 0;
    int got_ja4 = 0, got_sni = 0;
    if (ja4_out && ja4_len >= 40) {
        char tmp_sni[256] = {0};
        if (wardensig_tls_clienthello_ex(buf, len, 1, NULL, 0,
                                         ja4_out, (size_t)ja4_len,
                                         tmp_sni, sizeof(tmp_sni)) > 0) {
            if (ja4_out[0]) got_ja4 = 1;
            if (tmp_sni[0] && sni_out && sni_len > 1) {
                size_t sl = strlen(tmp_sni);
                if ((int)sl >= sni_len) sl = (size_t)(sni_len - 1);
                memcpy(sni_out, tmp_sni, sl);
                sni_out[sl] = '\0';
                got_sni = 1;
            }
        }
    }
    if (!got_sni && sni_out && sni_len > 1) {
        if (parse_sni(buf, len, sni_out, sni_len)) got_sni = 1;
    }
    return got_sni || got_ja4;
}

/* Cozulen yukteki QUIC frame'lerini tara; CRYPTO -> ClientHello (single or multi-packet) -> SNI + JA4 */
static int scan_frames(const unsigned char *dcid, int dcid_len,
                       const unsigned char *pt, int len,
                       char *sni_out, int sni_len,
                       char *ja4_out, int ja4_len) {
    int p = 0;
    int saw_crypto = 0;
    unsigned char assembled[QUIC_REASM_BUF];
    int assembled_len = 0;
    while (p < len) {
        unsigned char t = pt[p];
        if (t == 0x00 || t == 0x01) { p++; continue; }   /* PADDING / PING */
        if (t == 0x06) {                                  /* CRYPTO */
            int u;
            unsigned long long off, ln;
            p++;
            if (qv_decode(pt + p, len - p, &u, &off) < 0) break;
            p += u;
            if (qv_decode(pt + p, len - p, &u, &ln) < 0) break;
            p += u;
            if (ln > (unsigned long long)(len - p)) break;
            saw_crypto = 1;
            if (off == 0 && ln >= 4 && pt[p] == 0x01) {
                int chlen = (pt[p + 1] << 16) | (pt[p + 2] << 8) | pt[p + 3];
                if (chlen > 0 && (unsigned long long)(4 + chlen) <= ln) {
                    /* Fast path: complete ClientHello in a single packet */
                    if (inspect_clienthello(pt + p, (int)ln, sni_out, sni_len, ja4_out, ja4_len))
                        return 1;
                }
            }
            /* Multi-packet ML-KEM ClientHello reassembly */
            assembled_len = quic_crypto_reassemble(dcid, dcid_len, off,
                                                   pt + p, (int)ln,
                                                   assembled, (int)sizeof(assembled));
            p += (int)ln;
            continue;
        }
        if (t == 0x02 || t == 0x03) {
            /* RFC 9000 §19.3 ACK frame: skip cleanly so following CRYPTO frames are parsed */
            int u;
            unsigned long long tmp_v = 0, range_cnt = 0;
            p++;
            if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) break;
            p += u; /* largest_ack */
            if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) break;
            p += u; /* ack_delay */
            if (qv_decode(pt + p, len - p, &u, &range_cnt) < 0) break;
            p += u; /* ack_range_count */
            if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) break;
            p += u; /* first_ack_range */
            if (range_cnt > 128) break;
            int bad = 0;
            for (unsigned long long ri = 0; ri < range_cnt; ri++) {
                if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) { bad = 1; break; }
                p += u; /* gap */
                if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) { bad = 1; break; }
                p += u; /* ack_range */
            }
            if (bad) break;
            if (t == 0x03) {
                for (int ei = 0; ei < 3; ei++) {
                    if (qv_decode(pt + p, len - p, &u, &tmp_v) < 0) { bad = 1; break; }
                    p += u;
                }
                if (bad) break;
            }
            continue;
        }
        break;   /* diger karmasik frame */
    }
    if (saw_crypto && assembled_len >= 4 && assembled[0] == 0x01) {
        int chlen = (assembled[1] << 16) | (assembled[2] << 8) | assembled[3];
        /* Inspect once full ClientHello is reassembled, or extract SNI if already present */
        if (chlen > 0 && 4 + chlen <= assembled_len) {
            if (inspect_clienthello(assembled, 4 + chlen, sni_out, sni_len, ja4_out, ja4_len))
                return 1;
        } else if (sni_out && sni_len > 1 && parse_sni(assembled, assembled_len, sni_out, sni_len)) {
            return 1;
        }
    }
    /* Yedek: dogrudan ClientHello imzasi ara */
    for (int i = 0; i + 4 <= len; i++) {
        if (pt[i] == 0x01) {
            int hl = (pt[i + 1] << 16) | (pt[i + 2] << 8) | pt[i + 3];
            if (hl > 0 && hl < 4096 && i + 4 + hl <= len) {
                if (inspect_clienthello(pt + i, 4 + hl, sni_out, sni_len, ja4_out, ja4_len))
                    return 1;
            }
        }
    }
    return 0;
}

/* Tek yonu (client/server) cozmeyi dene */
static int try_side(const unsigned char *data, int len, int pn_offset,
                    unsigned long long plen, const unsigned char *dcid, int dcid_len,
                    int is_v2, const char *dir,
                    char *sni_out, int sni_len, char *ja4_out, int ja4_len) {
    unsigned char key[16], iv[12], hp[16];
    if (quic_derive(dcid, dcid_len, is_v2, dir, key, iv, hp) != 0) return 0;

    /* sample = pn_offset + 4 .. +20 */
    if (pn_offset + 4 + 16 > len) return 0;
    unsigned char sample[16], mask[16];
    memcpy(sample, data + pn_offset + 4, 16);
    if (aes_ecb_block(hp, sample, mask) != 0) return 0;

    unsigned char b0 = (unsigned char)(data[0] ^ (mask[0] & 0x0f));
    int pnlen = (b0 & 0x03) + 1;
    if (pn_offset + pnlen > len) return 0;

    unsigned int pn = 0;
    for (int i = 0; i < pnlen; i++) {
        unsigned char pb = (unsigned char)(data[pn_offset + i] ^ mask[1 + i]);
        pn = (pn << 8) | pb;
    }

    int ct_off = pn_offset + pnlen;
    int ct_len = (int)plen - pnlen - 16;   /* tag 16 bayt */
    if (ct_len < 1 || ct_len > 4096) return 0;
    if (ct_off + ct_len + 16 > len) return 0;

    unsigned char aad[512];
    int aad_len = pn_offset + pnlen;
    if (aad_len > (int)sizeof(aad)) return 0;
    memcpy(aad, data, (size_t)aad_len);
    aad[0] = b0;
    for (int i = 0; i < pnlen; i++)
        aad[pn_offset + i] = (unsigned char)(data[pn_offset + i] ^ mask[1 + i]);

    unsigned char nonce[12];
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 4; i++)
        nonce[11 - i] ^= (unsigned char)((pn >> (8 * i)) & 0xFF);

    unsigned char pt[4096];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    int ok = 0, outl = 0, fl = 0, pt_len = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &outl, aad, aad_len) == 1 &&
        EVP_DecryptUpdate(ctx, pt, &outl, data + ct_off, ct_len) == 1) {
        pt_len = outl;
        /* Verify GCM tag so garbage/wrong-direction packets don't poison CRYPTO reassembly */
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                (void *)(data + ct_off + ct_len)) == 1 &&
            EVP_DecryptFinal_ex(ctx, pt + outl, &fl) == 1) {
            pt_len += fl;
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return 0;

    return scan_frames(dcid, dcid_len, pt, pt_len, sni_out, sni_len, ja4_out, ja4_len);
}

int quic_initial_inspect(const unsigned char *data, int len,
                         char *sni_out, int sni_len,
                         char *ja4_out, int ja4_len) {
    if (sni_out && sni_len > 0) sni_out[0] = '\0';
    if (ja4_out && ja4_len > 0) ja4_out[0] = '\0';
    if (!data || len < 40) return 0;

    if (!(data[0] & 0x80)) return 0;   /* long header degil */
    if (!(data[0] & 0x40)) return 0;   /* fixed bit = 1 */

    uint32_t ver = ((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) |
                   ((uint32_t)data[3] << 8)  | (uint32_t)data[4];
    int pkt_type = (data[0] >> 4) & 0x03;
    int is_v2 = 0;
    if (ver == QUIC_VER_V1) {
        if (pkt_type != 0x00) return 0;   /* v1 Initial = 0b00 */
    } else if (ver == QUIC_VER_V2) {
        if (pkt_type != 0x01) return 0;   /* RFC 9369 v2 Initial = 0b01 */
        is_v2 = 1;
    } else {
        return 0;
    }

    int p = 5;   /* byte0 + version(4) */
    if (p >= len) return 0;
    int dcid_len = data[p++];
    if (dcid_len < 1 || dcid_len > 20 || p + dcid_len > len) return 0;
    const unsigned char *dcid = data + p;
    p += dcid_len;

    if (p >= len) return 0;
    int scid_len = data[p++];
    if (p + scid_len > len) return 0;
    p += scid_len;

    int u;
    unsigned long long toklen;
    if (qv_decode(data + p, len - p, &u, &toklen) < 0) return 0;
    p += u;
    if (toklen > (unsigned long long)(len - p)) return 0;
    p += (int)toklen;

    unsigned long long plen;
    if (qv_decode(data + p, len - p, &u, &plen) < 0) return 0;
    p += u;
    int pn_offset = p;
    if (pn_offset >= len) return 0;
    if (plen > (unsigned long long)(len - pn_offset)) return 0;

    if (try_side(data, len, pn_offset, plen, dcid, dcid_len, is_v2, "client in",
                 sni_out, sni_len, ja4_out, ja4_len))
        return 1;
    if (try_side(data, len, pn_offset, plen, dcid, dcid_len, is_v2, "server in",
                 sni_out, sni_len, ja4_out, ja4_len))
        return 1;
    return 0;
}

int quic_sni_extract(const unsigned char *data, int len, char *out, int out_len) {
    if (!out || out_len <= 1) return 0;
    return quic_initial_inspect(data, len, out, out_len, NULL, 0);
}

#else  /* !HAVE_OPENSSL */

void quic_sni_reset(void) {}
int  quic_sni_sandbox_alloc(void) { return 0; }
void quic_sni_sandbox_exchange(void) {}
void quic_sni_sandbox_free(void) {}
int quic_sni_available(void) { return 0; }

int quic_initial_inspect(const unsigned char *data, int len,
                         char *sni_out, int sni_len,
                         char *ja4_out, int ja4_len) {
    (void)data; (void)len;
    if (sni_out && sni_len > 0) sni_out[0] = '\0';
    if (ja4_out && ja4_len > 0) ja4_out[0] = '\0';
    return 0;
}

int quic_sni_extract(const unsigned char *data, int len, char *out, int out_len) {
    (void)data; (void)len; (void)out; (void)out_len;
    if (out && out_len > 0) out[0] = '\0';
    return 0;
}

#endif /* HAVE_OPENSSL */
