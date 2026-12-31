/*
 * tls_decrypt.c — NSS SSLKEYLOGFILE parser + TLS 1.2 (AEAD & CBC) / 1.3 decryptor
 *
 * Supports:
 *  - TLS 1.3: CLIENT_TRAFFIC_SECRET_0 / SERVER_TRAFFIC_SECRET_0
 *             (AES-128-GCM-SHA256, AES-256-GCM-SHA384, CHACHA20-POLY1305-SHA256)
 *  - TLS 1.2: CLIENT_RANDOM (master secret + RFC 5246 PRF SHA-256/SHA-384)
 *             AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305,
 *             AES-128-CBC-SHA, AES-256-CBC-SHA, AES-128-CBC-SHA256,
 *             AES-256-CBC-SHA256, AES-256-CBC-SHA384
 */
#include "tls_decrypt.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#endif

#define TLS_KEYLOG_MAX 4096

typedef enum {
    KL_CLIENT_RANDOM = 1,
    KL_CLI_APP_0     = 2,
    KL_SRV_APP_0     = 3,
    KL_CLI_HS        = 4,
    KL_SRV_HS        = 5
} KeylogLabel;

typedef struct {
    KeylogLabel   label;
    unsigned char client_random[32];
    unsigned char secret[48];
    size_t        secret_len;
} KeylogEntry;

static KeylogEntry     *g_kl_entries = NULL;
static int              g_kl_count = 0;
static char             g_kl_path[512] = "";
static platform_mutex_t g_kl_mu;
static int              g_kl_mu_init = 0;

static void kl_lock_ensure(void) {
    if (!g_kl_mu_init) {
        platform_mutex_init(&g_kl_mu);
        g_kl_mu_init = 1;
    }
}

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, size_t max_bytes) {
    size_t n = 0;
    while (s[0] && s[1] && !isspace((unsigned char)s[0]) && n < max_bytes) {
        int hi = hex_nibble((unsigned char)s[0]);
        int lo = hex_nibble((unsigned char)s[1]);
        if (hi < 0 || lo < 0) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        s += 2;
    }
    return (int)n;
}

void tls_keylog_init(void) {
    kl_lock_ensure();
    const char *env = getenv("SSLKEYLOGFILE");
    if (env && env[0])
        tls_keylog_load(env);
}

void tls_keylog_cleanup(void) {
    if (!g_kl_mu_init) return;
    platform_mutex_lock(&g_kl_mu);
    free(g_kl_entries);
    g_kl_entries = NULL;
    g_kl_count = 0;
    g_kl_path[0] = '\0';
    platform_mutex_unlock(&g_kl_mu);
}

int tls_keylog_load(const char *path) {
    if (!path || !path[0]) return -1;
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    KeylogEntry *arr = (KeylogEntry *)calloc(TLS_KEYLOG_MAX, sizeof(KeylogEntry));
    if (!arr) { fclose(fp); return -1; }

    char line[512];
    int count = 0;
    int head = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p || *p == '#') continue;

        char lbl[64], cr_hex[128], sec_hex[160];
        if (sscanf(p, "%63s %127s %159s", lbl, cr_hex, sec_hex) != 3) continue;

        KeylogLabel ktype = (KeylogLabel)0;
        if (strcmp(lbl, "CLIENT_RANDOM") == 0)                   ktype = KL_CLIENT_RANDOM;
        else if (strcmp(lbl, "CLIENT_TRAFFIC_SECRET_0") == 0)    ktype = KL_CLI_APP_0;
        else if (strcmp(lbl, "SERVER_TRAFFIC_SECRET_0") == 0)    ktype = KL_SRV_APP_0;
        else if (strcmp(lbl, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == 0) ktype = KL_CLI_HS;
        else if (strcmp(lbl, "SERVER_HANDSHAKE_TRAFFIC_SECRET") == 0) ktype = KL_SRV_HS;
        else continue;

        KeylogEntry e;
        memset(&e, 0, sizeof(e));
        e.label = ktype;
        if (parse_hex(cr_hex, e.client_random, 32) != 32) continue;
        int slen = parse_hex(sec_hex, e.secret, sizeof(e.secret));
        if (slen != 32 && slen != 48) continue;
        e.secret_len = (size_t)slen;
        /* Ring overwrite so newer TLS sessions at the end of SSLKEYLOGFILE are kept */
        arr[head] = e;
        head = (head + 1) % TLS_KEYLOG_MAX;
        if (count < TLS_KEYLOG_MAX) count++;
    }
    fclose(fp);

    kl_lock_ensure();
    platform_mutex_lock(&g_kl_mu);
    free(g_kl_entries);
    g_kl_entries = arr;
    g_kl_count = count;
    snprintf(g_kl_path, sizeof(g_kl_path), "%s", path);
    platform_mutex_unlock(&g_kl_mu);
    return count;
}

int tls_keylog_count(void) {
    if (!g_kl_mu_init) return 0;
    platform_mutex_lock(&g_kl_mu);
    int n = g_kl_count;
    platform_mutex_unlock(&g_kl_mu);
    return n;
}

void tls_keylog_get_path(char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!g_kl_mu_init) return;
    platform_mutex_lock(&g_kl_mu);
    snprintf(out, out_sz, "%s", g_kl_path);
    platform_mutex_unlock(&g_kl_mu);
}

static int kl_lookup(KeylogLabel lbl, const unsigned char cr[32],
                     unsigned char *sec_out, size_t *sec_len) {
    if (!g_kl_mu_init) return 0;
    platform_mutex_lock(&g_kl_mu);
    int found = 0;
    for (int i = 0; i < g_kl_count; i++) {
        if (g_kl_entries[i].label == lbl &&
            memcmp(g_kl_entries[i].client_random, cr, 32) == 0) {
            memcpy(sec_out, g_kl_entries[i].secret, g_kl_entries[i].secret_len);
            *sec_len = g_kl_entries[i].secret_len;
            found = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_kl_mu);
    return found;
}

#ifdef HAVE_OPENSSL
static int hkdf_expand_label(const EVP_MD *md, const unsigned char *secret, size_t secret_len,
                             const char *label, unsigned char *out, size_t out_len) {
    /* RFC 8446 Section 7.1: HkdfLabel = length(2) || "tls13 " + label || context("") */
    size_t ll = strlen(label);
    unsigned char info[64];
    size_t pos = 0;
    info[pos++] = (unsigned char)((out_len >> 8) & 0xFF);
    info[pos++] = (unsigned char)(out_len & 0xFF);
    info[pos++] = (unsigned char)(6 + ll);
    memcpy(info + pos, "tls13 ", 6); pos += 6;
    memcpy(info + pos, label, ll);   pos += ll;
    info[pos++] = 0; /* empty context */

    /* HKDF-Expand single block (out_len <= 32 <= hash_len): HMAC(secret, info || 0x01) */
    info[pos++] = 0x01;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (!HMAC(md, secret, (int)secret_len, info, pos, digest, &dlen) || dlen < out_len)
        return -1;
    memcpy(out, digest, out_len);
    return 0;
}

static const EVP_CIPHER *tls13_cipher_for_suite(uint16_t suite, size_t *key_len,
                                                const EVP_MD **md_out) {
    switch (suite) {
    case 0x1301: /* TLS_AES_128_GCM_SHA256 */
        *key_len = 16; *md_out = EVP_sha256(); return EVP_aes_128_gcm();
    case 0x1302: /* TLS_AES_256_GCM_SHA384 */
        *key_len = 32; *md_out = EVP_sha384(); return EVP_aes_256_gcm();
    case 0x1303: /* TLS_CHACHA20_POLY1305_SHA256 */
        *key_len = 32; *md_out = EVP_sha256(); return EVP_chacha20_poly1305();
    default:
        return NULL;
    }
}

int tls13_decrypt_record(uint16_t cipher_suite,
                         const unsigned char *traffic_secret, size_t secret_len,
                         uint64_t seq, const unsigned char rec_hdr[5],
                         const unsigned char *ciphertext, size_t ct_len,
                         unsigned char *plain_out, size_t *plain_len,
                         uint8_t *inner_type) {
    if (!traffic_secret || !ciphertext || ct_len <= 16 || !plain_out || !plain_len)
        return -1;
    size_t klen = 0;
    const EVP_MD *md = NULL;
    const EVP_CIPHER *cipher = tls13_cipher_for_suite(cipher_suite, &klen, &md);
    if (!cipher || !md) return -1;

    unsigned char key[32], iv[12], nonce[12];
    if (hkdf_expand_label(md, traffic_secret, secret_len, "key", key, klen) != 0 ||
        hkdf_expand_label(md, traffic_secret, secret_len, "iv", iv, 12) != 0)
        return -1;

    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= (unsigned char)((seq >> (8 * i)) & 0xFF);

    size_t payload_len = ct_len - 16;
    const unsigned char *tag = ciphertext + payload_len;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int ok = 0, out1 = 0, out2 = 0;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &out1, rec_hdr, 5) == 1 &&
        EVP_DecryptUpdate(ctx, plain_out, &out1, ciphertext, (int)payload_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1 &&
        EVP_DecryptFinal_ex(ctx, plain_out + out1, &out2) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;

    size_t total = (size_t)(out1 + out2);
    /* Strip trailing zero padding and read TLSInnerPlaintext.type */
    while (total > 0 && plain_out[total - 1] == 0) total--;
    if (total == 0) return -1;
    if (inner_type) *inner_type = plain_out[total - 1];
    *plain_len = total - 1;
    return 0;
}

/* RFC 5246 P_hash(SHA-256 or SHA-384) for TLS 1.2 key expansion */
static int tls12_prf_hash(const EVP_MD *md, const unsigned char *secret, size_t slen,
                          const char *label,
                          const unsigned char *seed, size_t seed_len,
                          unsigned char *out, size_t out_len) {
    size_t hlen = (size_t)EVP_MD_size(md);
    size_t llen = strlen(label);
    unsigned char ls[128];
    if (llen + seed_len > sizeof(ls) || hlen > EVP_MAX_MD_SIZE) return -1;
    memcpy(ls, label, llen);
    memcpy(ls + llen, seed, seed_len);
    size_t lslen = llen + seed_len;

    unsigned char A[EVP_MAX_MD_SIZE], buf[EVP_MAX_MD_SIZE + sizeof(ls)], digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (!HMAC(md, secret, (int)slen, ls, lslen, A, &dlen) || dlen != hlen) return -1;

    size_t written = 0;
    while (written < out_len) {
        memcpy(buf, A, hlen);
        memcpy(buf + hlen, ls, lslen);
        if (!HMAC(md, secret, (int)slen, buf, hlen + lslen, digest, &dlen) || dlen != hlen)
            return -1;
        size_t take = (out_len - written < hlen) ? (out_len - written) : hlen;
        memcpy(out + written, digest, take);
        written += take;
        if (written < out_len) {
            if (!HMAC(md, secret, (int)slen, A, hlen, A, &dlen) || dlen != hlen) return -1;
        }
    }
    return 0;
}

typedef struct {
    int               is_cbc;
    int               is_chacha;
    const EVP_CIPHER *cipher;
    const EVP_MD     *prf_md;
    const EVP_MD     *mac_md;
    size_t            key_len;
    size_t            mac_len;
    size_t            iv_len;
} Tls12SuiteInfo;

static int tls12_suite_info(uint16_t suite, Tls12SuiteInfo *si) {
    memset(si, 0, sizeof(*si));
    si->prf_md = EVP_sha256();
    switch (suite) {
    /* TLS 1.2 AEAD: ChaCha20-Poly1305 */
    case 0xcca8: case 0xcca9: case 0xccaa:
        si->is_chacha = 1; si->cipher = EVP_chacha20_poly1305();
        si->key_len = 32; si->iv_len = 12; return 0;
    /* TLS 1.2 AEAD: AES-256-GCM-SHA384 */
    case 0xc030: case 0xc02c: case 0x009d: case 0x009f:
        si->cipher = EVP_aes_256_gcm(); si->prf_md = EVP_sha384();
        si->key_len = 32; si->iv_len = 4; return 0;
    /* TLS 1.2 AEAD: AES-128-GCM-SHA256 */
    case 0xc02f: case 0xc02b: case 0x009c: case 0x009e:
        si->cipher = EVP_aes_128_gcm();
        si->key_len = 16; si->iv_len = 4; return 0;
    /* TLS 1.2 CBC: AES-128-CBC-SHA */
    case 0x002f: case 0x0033: case 0xc013: case 0xc009:
        si->is_cbc = 1; si->cipher = EVP_aes_128_cbc(); si->mac_md = EVP_sha1();
        si->key_len = 16; si->mac_len = 20; si->iv_len = 16; return 0;
    /* TLS 1.2 CBC: AES-256-CBC-SHA */
    case 0x0035: case 0x0039: case 0xc014: case 0xc00a:
        si->is_cbc = 1; si->cipher = EVP_aes_256_cbc(); si->mac_md = EVP_sha1();
        si->key_len = 32; si->mac_len = 20; si->iv_len = 16; return 0;
    /* TLS 1.2 CBC: AES-128-CBC-SHA256 */
    case 0x003c: case 0x0067: case 0xc027: case 0xc023:
        si->is_cbc = 1; si->cipher = EVP_aes_128_cbc(); si->mac_md = EVP_sha256();
        si->key_len = 16; si->mac_len = 32; si->iv_len = 16; return 0;
    /* TLS 1.2 CBC: AES-256-CBC-SHA256 */
    case 0x003d: case 0x006b:
        si->is_cbc = 1; si->cipher = EVP_aes_256_cbc(); si->mac_md = EVP_sha256();
        si->key_len = 32; si->mac_len = 32; si->iv_len = 16; return 0;
    /* TLS 1.2 CBC: AES-256-CBC-SHA384 */
    case 0xc028: case 0xc024:
        si->is_cbc = 1; si->cipher = EVP_aes_256_cbc(); si->prf_md = EVP_sha384(); si->mac_md = EVP_sha384();
        si->key_len = 32; si->mac_len = 48; si->iv_len = 16; return 0;
    default:
        /* Fallback to AES-128-GCM for unknown AEAD suites */
        si->cipher = EVP_aes_128_gcm();
        si->key_len = 16; si->iv_len = 4; return 0;
    }
}

int tls12_decrypt_cbc_record(uint16_t cipher_suite,
                             const unsigned char *enc_key, size_t key_len,
                             const unsigned char *mac_key, size_t mac_len,
                             uint64_t seq, const unsigned char rec_hdr[5],
                             const unsigned char *body, size_t body_len,
                             unsigned char *plain_out, size_t *plain_len) {
    if (!enc_key || !mac_key || !rec_hdr || !body || !plain_out || !plain_len) return -1;
    Tls12SuiteInfo si;
    if (tls12_suite_info(cipher_suite, &si) != 0 || !si.is_cbc || !si.mac_md) return -1;
    if (key_len != si.key_len || mac_len != si.mac_len) return -1;
    if (body_len < 32 || ((body_len - 16) % 16) != 0) return -1;

    const unsigned char *explicit_iv = body;
    const unsigned char *ct = body + 16;
    size_t ct_len = body_len - 16;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int out1 = 0, out2 = 0, ok = 0;
    if (EVP_DecryptInit_ex(ctx, si.cipher, NULL, enc_key, explicit_iv) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_DecryptUpdate(ctx, plain_out, &out1, ct, (int)ct_len) == 1 &&
        EVP_DecryptFinal_ex(ctx, plain_out + out1, &out2) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;

    size_t dec_len = (size_t)(out1 + out2);
    if (dec_len < mac_len + 1) return -1;

    /* RFC 5246 §6.2.3.2 padding check (all pad+1 trailing bytes must equal pad) */
    uint8_t pad = plain_out[dec_len - 1];
    size_t pad_total = (size_t)pad + 1;
    if (pad_total + mac_len > dec_len) return -1;
    unsigned char bad_pad = 0;
    for (size_t i = dec_len - pad_total; i < dec_len; i++)
        bad_pad |= (unsigned char)(plain_out[i] ^ pad);
    if (bad_pad != 0) return -1;

    size_t msg_len = dec_len - pad_total - mac_len;
    const unsigned char *rec_mac = plain_out + msg_len;

    /* Verify HMAC(mac_key, seq(8) || type(1) || ver(2) || msg_len(2) || plaintext) */
    unsigned char mac_hdr[13];
    for (int i = 0; i < 8; i++) mac_hdr[i] = (unsigned char)((seq >> (56 - 8 * i)) & 0xFF);
    mac_hdr[8]  = rec_hdr[0];
    mac_hdr[9]  = rec_hdr[1];
    mac_hdr[10] = rec_hdr[2];
    mac_hdr[11] = (unsigned char)((msg_len >> 8) & 0xFF);
    mac_hdr[12] = (unsigned char)(msg_len & 0xFF);

    unsigned char calc_mac[EVP_MAX_MD_SIZE];
    unsigned int calc_len = 0;
    unsigned char *mac_in = (unsigned char *)malloc(13 + msg_len);
    if (!mac_in) return -1;
    memcpy(mac_in, mac_hdr, 13);
    if (msg_len > 0) memcpy(mac_in + 13, plain_out, msg_len);
    int mac_ok = (HMAC(si.mac_md, mac_key, (int)mac_len, mac_in, 13 + msg_len, calc_mac, &calc_len) != NULL &&
                  calc_len == mac_len);
    free(mac_in);
    if (!mac_ok) return -1;

    unsigned char mac_diff = 0;
    for (size_t i = 0; i < mac_len; i++) mac_diff |= (unsigned char)(calc_mac[i] ^ rec_mac[i]);
    if (mac_diff != 0) return -1;

    *plain_len = msg_len;
    return 0;
}

static int tls12_decrypt_aead_record(const EVP_CIPHER *cipher, int is_chacha,
                                     const unsigned char *key,
                                     const unsigned char *implicit_iv,
                                     uint64_t seq, const unsigned char rec_hdr[5],
                                     const unsigned char *body, size_t body_len,
                                     unsigned char *plain_out, size_t *plain_len) {
    unsigned char nonce[12];
    const unsigned char *ct;
    size_t ct_len;
    if (is_chacha) {
        /* RFC 7905 TLS 1.2 ChaCha20-Poly1305: 12-byte static IV XOR 64-bit seq, NO explicit nonce */
        if (body_len <= 16) return -1;
        memcpy(nonce, implicit_iv, 12);
        for (int i = 0; i < 8; i++)
            nonce[11 - i] ^= (unsigned char)((seq >> (8 * i)) & 0xFF);
        ct = body;
        ct_len = body_len - 16;
    } else {
        /* AES-GCM: 4-byte implicit IV || 8-byte explicit nonce */
        if (body_len <= 24) return -1;
        memcpy(nonce, implicit_iv, 4);
        memcpy(nonce + 4, body, 8);
        ct = body + 8;
        ct_len = body_len - 24;
    }
    const unsigned char *tag = ct + ct_len;

    /* TLS 1.2 AEAD AAD: seq(8) || type(1) || ver(2) || plaintext_len(2) */
    unsigned char aad[13];
    for (int i = 0; i < 8; i++) aad[i] = (unsigned char)((seq >> (56 - 8 * i)) & 0xFF);
    aad[8]  = rec_hdr[0];
    aad[9]  = rec_hdr[1];
    aad[10] = rec_hdr[2];
    aad[11] = (unsigned char)((ct_len >> 8) & 0xFF);
    aad[12] = (unsigned char)(ct_len & 0xFF);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int ok = 0, out1 = 0, out2 = 0;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &out1, aad, 13) == 1 &&
        EVP_DecryptUpdate(ctx, plain_out, &out1, ct, (int)ct_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) == 1 &&
        EVP_DecryptFinal_ex(ctx, plain_out + out1, &out2) == 1) {
        ok = 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;
    *plain_len = (size_t)(out1 + out2);
    return 0;
}
#else
int tls13_decrypt_record(uint16_t cipher_suite,
                         const unsigned char *traffic_secret, size_t secret_len,
                         uint64_t seq, const unsigned char rec_hdr[5],
                         const unsigned char *ciphertext, size_t ct_len,
                         unsigned char *plain_out, size_t *plain_len,
                         uint8_t *inner_type) {
    (void)cipher_suite; (void)traffic_secret; (void)secret_len; (void)seq;
    (void)rec_hdr; (void)ciphertext; (void)ct_len; (void)plain_out;
    (void)plain_len; (void)inner_type;
    return -1;
}
int tls12_decrypt_cbc_record(uint16_t cipher_suite,
                             const unsigned char *enc_key, size_t key_len,
                             const unsigned char *mac_key, size_t mac_len,
                             uint64_t seq, const unsigned char rec_hdr[5],
                             const unsigned char *body, size_t body_len,
                             unsigned char *plain_out, size_t *plain_len) {
    (void)cipher_suite; (void)enc_key; (void)key_len; (void)mac_key; (void)mac_len;
    (void)seq; (void)rec_hdr; (void)body; (void)body_len; (void)plain_out; (void)plain_len;
    return -1;
}
#endif

static int parse_client_hello_random(const unsigned char *buf, size_t len,
                                     unsigned char cr[32], size_t *start_off) {
    if (!buf || len < 43) return -1;
    size_t scan = (len > 4096) ? 4096 : len;
    for (size_t i = 0; i + 43 <= scan; i++) {
        if (buf[i] == 0x16 && buf[i + 1] == 0x03 && buf[i + 2] <= 0x04 && buf[i + 5] == 0x01) {
            memcpy(cr, buf + i + 11, 32);
            if (start_off) *start_off = i;
            return 0;
        }
    }
    return -1;
}

static int parse_server_hello(const unsigned char *buf, size_t len,
                              unsigned char sr[32], uint16_t *suite,
                              int *is_tls13, size_t *start_off) {
    if (!buf || len < 48) return -1;
    size_t scan = (len > 4096) ? 4096 : len;
    for (size_t i = 0; i + 48 <= scan; i++) {
        if (!(buf[i] == 0x16 && buf[i + 1] == 0x03 && buf[i + 2] <= 0x04 && buf[i + 5] == 0x02))
            continue;
        memcpy(sr, buf + i + 11, 32);
        size_t pos = i + 43;
        if (pos >= len) continue;
        uint8_t sid_len = buf[pos++];
        pos += sid_len;
        if (pos + 3 > len) continue;
        *suite = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
        pos += 3;
        *is_tls13 = (*suite >= 0x1301 && *suite <= 0x1305) ? 1 : 0;
        if (pos + 2 <= len) {
            uint16_t ext_len = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
            pos += 2;
            size_t end = (pos + ext_len <= len) ? (pos + ext_len) : len;
            while (pos + 4 <= end) {
                uint16_t et = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
                uint16_t el = (uint16_t)((buf[pos + 2] << 8) | buf[pos + 3]);
                pos += 4;
                if (et == 0x002b && el == 2 && pos + 2 <= end &&
                    buf[pos] == 0x03 && buf[pos + 1] == 0x04)
                    *is_tls13 = 1;
                pos += el;
            }
        }
        if (start_off) *start_off = i;
        return 0;
    }
    return -1;
}

static void append_bytes(unsigned char **buf, size_t *len, size_t *cap,
                         const unsigned char *src, size_t n) {
    if (!n) return;
    if (*len + n > *cap) {
        size_t nc = *cap ? *cap * 2 : 4096;
        while (nc < *len + n) nc *= 2;
        unsigned char *nb = (unsigned char *)realloc(*buf, nc);
        if (!nb) return;
        *buf = nb;
        *cap = nc;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
}

int tls_decrypt_tcp_stream(const unsigned char *c2s, size_t c2s_len,
                           const unsigned char *s2c, size_t s2c_len,
                           unsigned char **plain_c2s, size_t *plain_c2s_len,
                           unsigned char **plain_s2c, size_t *plain_s2c_len,
                           char *info_out, size_t info_sz) {
    if (plain_c2s) *plain_c2s = NULL;
    if (plain_c2s_len) *plain_c2s_len = 0;
    if (plain_s2c) *plain_s2c = NULL;
    if (plain_s2c_len) *plain_s2c_len = 0;
    if (info_out && info_sz) info_out[0] = '\0';

#ifndef HAVE_OPENSSL
    if (info_out && info_sz) snprintf(info_out, info_sz, "OpenSSL not compiled");
    return -1;
#else
    unsigned char cr[32], sr[32];
    uint16_t suite = 0;
    int is_tls13 = 0;
    size_t c_start = 0, s_start = 0;
    if (parse_client_hello_random(c2s, c2s_len, cr, &c_start) != 0 ||
        parse_server_hello(s2c, s2c_len, sr, &suite, &is_tls13, &s_start) != 0) {
        if (info_out && info_sz) snprintf(info_out, info_sz, "No TLS handshake in stream");
        return -1;
    }
    c2s += c_start; c2s_len -= c_start;
    s2c += s_start; s2c_len -= s_start;

    unsigned char *pc = NULL, *ps = NULL;
    size_t pcl = 0, pcc = 0, psl = 0, psc = 0;
    int dec_records = 0;

    if (is_tls13) {
        unsigned char csec[48], ssec[48];
        size_t cslen = 0, sslen = 0;
        int hc = kl_lookup(KL_CLI_APP_0, cr, csec, &cslen);
        int hs = kl_lookup(KL_SRV_APP_0, cr, ssec, &sslen);
        if (!hc && !hs) {
            if (info_out && info_sz) snprintf(info_out, info_sz, "TLS 1.3 handshake found, no matching keylog entry");
            return -1;
        }
        /* Scan application records in each direction (try both seq from 0 after HS records) */
        const unsigned char *dirs[2] = { c2s, s2c };
        size_t dlens[2] = { c2s_len, s2c_len };
        unsigned char *secs[2] = { hc ? csec : NULL, hs ? ssec : NULL };
        size_t slens[2] = { cslen, sslen };
        for (int d = 0; d < 2; d++) {
            if (!secs[d]) continue;
            size_t pos = 0;
            uint64_t app_seq = 0;
            while (pos + 5 <= dlens[d]) {
                uint8_t rtype = dirs[d][pos];
                uint16_t rlen = (uint16_t)((dirs[d][pos + 3] << 8) | dirs[d][pos + 4]);
                if (pos + 5 + rlen > dlens[d]) break;
                if (rtype == 0x17 && rlen > 16) {
                    unsigned char *tmp = (unsigned char *)malloc(rlen);
                    size_t plen = 0;
                    uint8_t itype = 0;
                    if (tmp) {
                        if (tls13_decrypt_record(suite, secs[d], slens[d], app_seq,
                                                 dirs[d] + pos, dirs[d] + pos + 5, rlen,
                                                 tmp, &plen, &itype) == 0) {
                            app_seq++;
                            if (itype == 0x17 && plen > 0) {
                                if (d == 0) append_bytes(&pc, &pcl, &pcc, tmp, plen);
                                else        append_bytes(&ps, &psl, &psc, tmp, plen);
                                dec_records++;
                            }
                        }
                        free(tmp);
                    }
                }
                pos += 5 + rlen;
            }
        }
        if (info_out && info_sz)
            snprintf(info_out, info_sz, "TLS 1.3 decrypted (%d records, suite 0x%04x)", dec_records, suite);
    } else {
        unsigned char msec[48];
        size_t mlen = 0;
        if (!kl_lookup(KL_CLIENT_RANDOM, cr, msec, &mlen)) {
            if (info_out && info_sz) snprintf(info_out, info_sz, "TLS 1.2 handshake found, no CLIENT_RANDOM match");
            return -1;
        }
        Tls12SuiteInfo si;
        tls12_suite_info(suite, &si);
        size_t kb_len = si.mac_len * 2 + si.key_len * 2 + si.iv_len * 2;
        unsigned char seed[64], kb[256];
        if (kb_len > sizeof(kb)) return -1;
        memcpy(seed, sr, 32);
        memcpy(seed + 32, cr, 32);
        if (tls12_prf_hash(si.prf_md, msec, mlen, "key expansion", seed, 64, kb, kb_len) != 0)
            return -1;

        const unsigned char *cmac = kb;
        const unsigned char *smac = kb + si.mac_len;
        const unsigned char *ckey = kb + si.mac_len * 2;
        const unsigned char *skey = ckey + si.key_len;
        const unsigned char *civ  = skey + si.key_len;
        const unsigned char *siv  = civ + si.iv_len;

        const unsigned char *dirs[2] = { c2s, s2c };
        size_t dlens[2] = { c2s_len, s2c_len };
        const unsigned char *keys[2] = { ckey, skey };
        const unsigned char *macs[2] = { cmac, smac };
        const unsigned char *ivs[2]  = { civ, siv };
        for (int d = 0; d < 2; d++) {
            size_t pos = 0;
            int after_ccs = 0;
            uint64_t seq = 0;
            while (pos + 5 <= dlens[d]) {
                uint8_t rtype = dirs[d][pos];
                uint16_t rlen = (uint16_t)((dirs[d][pos + 3] << 8) | dirs[d][pos + 4]);
                if (pos + 5 + rlen > dlens[d]) break;
                if (rtype == 0x14) { after_ccs = 1; seq = 0; }
                else if (after_ccs) {
                    size_t min_len = si.is_cbc ? 32 : (si.is_chacha ? 17 : 25);
                    if (rtype == 0x17 && rlen >= min_len) {
                        unsigned char *tmp = (unsigned char *)malloc(rlen);
                        size_t plen = 0;
                        if (tmp) {
                            int drc = si.is_cbc
                                ? tls12_decrypt_cbc_record(suite, keys[d], si.key_len,
                                                           macs[d], si.mac_len, seq,
                                                           dirs[d] + pos, dirs[d] + pos + 5, rlen,
                                                           tmp, &plen)
                                : tls12_decrypt_aead_record(si.cipher, si.is_chacha, keys[d], ivs[d], seq,
                                                            dirs[d] + pos, dirs[d] + pos + 5, rlen,
                                                            tmp, &plen);
                            if (drc == 0 && plen > 0) {
                                if (d == 0) append_bytes(&pc, &pcl, &pcc, tmp, plen);
                                else        append_bytes(&ps, &psl, &psc, tmp, plen);
                                dec_records++;
                            }
                            free(tmp);
                        }
                    }
                    seq++;
                }
                pos += 5 + rlen;
            }
        }
        if (info_out && info_sz)
            snprintf(info_out, info_sz, "TLS 1.2 %s decrypted (%d records, suite 0x%04x)",
                     si.is_cbc ? "CBC" : "AEAD", dec_records, suite);
    }

    if (dec_records == 0) {
        free(pc);
        free(ps);
        return -1;
    }
    if (plain_c2s) *plain_c2s = pc; else free(pc);
    if (plain_c2s_len) *plain_c2s_len = pcl;
    if (plain_s2c) *plain_s2c = ps; else free(ps);
    if (plain_s2c_len) *plain_s2c_len = psl;
    return 0;
#endif
}
