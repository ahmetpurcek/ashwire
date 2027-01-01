/*
 * secrets.c — Local AES-256-GCM Secrets Vault (OpenSSL EVP)
 */
#include "secrets.h"
#include "app_config.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#define ASH_SECRET_PREFIX "enc:v1:"
#define ASH_SECRET_KEY_LEN 32
#define ASH_SECRET_IV_LEN  12
#define ASH_SECRET_TAG_LEN 16

static platform_mutex_t g_sec_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char    g_sec_key[ASH_SECRET_KEY_LEN];
static char             g_sec_key_path[512] = "";
static int              g_sec_key_loaded = 0;

int ash_secret_is_sealed(const char *stored) {
    return (stored && strncmp(stored, ASH_SECRET_PREFIX, strlen(ASH_SECRET_PREFIX)) == 0) ? 1 : 0;
}

#ifdef HAVE_OPENSSL
static void sec_bytes_to_hex(const unsigned char *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hx[in[i] >> 4];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[n * 2] = '\0';
}

static int sec_hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int sec_hex_to_bytes(const char *hex, size_t hex_len, unsigned char *out, size_t max_out) {
    if ((hex_len & 1) != 0 || hex_len / 2 > max_out) return -1;
    for (size_t i = 0; i < hex_len / 2; i++) {
        int hi = sec_hex_nibble((unsigned char)hex[i * 2]);
        int lo = sec_hex_nibble((unsigned char)hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return (int)(hex_len / 2);
}

static int sec_load_or_create_key(unsigned char key_out[ASH_SECRET_KEY_LEN]) {
    char d[512] = "", kpath[512] = "";
    if (ash_config_dir(d, sizeof(d)) == 0)
        ash_ensure_dir(d, 0700);
    if (ash_config_path(".ashwire.key", kpath, sizeof(kpath)) != 0)
        snprintf(kpath, sizeof(kpath), "/tmp/.ashwire.key");

    platform_mutex_lock(&g_sec_lock);
    if (g_sec_key_loaded && strcmp(g_sec_key_path, kpath) == 0) {
        memcpy(key_out, g_sec_key, ASH_SECRET_KEY_LEN);
        platform_mutex_unlock(&g_sec_lock);
        return 0;
    }

    FILE *f = fopen(kpath, "rb");
    if (f) {
        unsigned char tmp[ASH_SECRET_KEY_LEN];
        size_t nr = fread(tmp, 1, sizeof(tmp), f);
        fclose(f);
        if (nr == ASH_SECRET_KEY_LEN) {
            memcpy(g_sec_key, tmp, ASH_SECRET_KEY_LEN);
            snprintf(g_sec_key_path, sizeof(g_sec_key_path), "%s", kpath);
            g_sec_key_loaded = 1;
            memcpy(key_out, g_sec_key, ASH_SECRET_KEY_LEN);
            platform_mutex_unlock(&g_sec_lock);
            return 0;
        }
    }

    unsigned char fresh[ASH_SECRET_KEY_LEN];
    if (RAND_bytes(fresh, sizeof(fresh)) != 1) {
        platform_mutex_unlock(&g_sec_lock);
        return -1;
    }
    FILE *wf = ash_fopen_private(kpath, "wb");
    if (wf) {
        size_t nw = fwrite(fresh, 1, sizeof(fresh), wf);
        fclose(wf);
        chmod(kpath, 0600);
        if (nw != sizeof(fresh)) {
            platform_mutex_unlock(&g_sec_lock);
            return -1;
        }
    }
    memcpy(g_sec_key, fresh, ASH_SECRET_KEY_LEN);
    snprintf(g_sec_key_path, sizeof(g_sec_key_path), "%s", kpath);
    g_sec_key_loaded = 1;
    memcpy(key_out, g_sec_key, ASH_SECRET_KEY_LEN);
    platform_mutex_unlock(&g_sec_lock);
    return 0;
}
#endif

int ash_secret_seal(const char *plaintext, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    if (!plaintext || !plaintext[0]) return 0;
    if (ash_secret_is_sealed(plaintext)) {
        if (strlen(plaintext) >= out_sz) return -1;
        snprintf(out, out_sz, "%s", plaintext);
        return 0;
    }

#ifdef HAVE_OPENSSL
    size_t plen = strlen(plaintext);
    /* Prefix(7) + IV(24) + ':' + TAG(32) + ':' + CT(2*plen) + NUL */
    size_t need = 7 + ASH_SECRET_IV_LEN * 2 + 1 + ASH_SECRET_TAG_LEN * 2 + 1 + plen * 2 + 1;
    if (need > out_sz || plen > 2048) return -1;

    unsigned char key[ASH_SECRET_KEY_LEN];
    unsigned char iv[ASH_SECRET_IV_LEN];
    unsigned char tag[ASH_SECRET_TAG_LEN];
    if (sec_load_or_create_key(key) != 0 || RAND_bytes(iv, sizeof(iv)) != 1)
        return -1;

    unsigned char *ct = (unsigned char *)malloc(plen + 16);
    if (!ct) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0, ok = 0;
    if (ctx &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, ASH_SECRET_IV_LEN, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(ctx, ct, &len1, (const unsigned char *)plaintext, (int)plen) == 1 &&
        EVP_EncryptFinal_ex(ctx, ct + len1, &len2) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, ASH_SECRET_TAG_LEN, tag) == 1) {
        ok = 1;
    }
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    memset(key, 0, sizeof(key));

    if (!ok) { free(ct); return -1; }
    int ct_len = len1 + len2;
    char iv_h[ASH_SECRET_IV_LEN * 2 + 1];
    char tag_h[ASH_SECRET_TAG_LEN * 2 + 1];
    sec_bytes_to_hex(iv, ASH_SECRET_IV_LEN, iv_h);
    sec_bytes_to_hex(tag, ASH_SECRET_TAG_LEN, tag_h);

    int off = snprintf(out, out_sz, "%s%s:%s:", ASH_SECRET_PREFIX, iv_h, tag_h);
    if (off > 0 && (size_t)off + (size_t)ct_len * 2 + 1 <= out_sz) {
        sec_bytes_to_hex(ct, (size_t)ct_len, out + off);
        free(ct);
        return 0;
    }
    free(ct);
    out[0] = '\0';
    return -1;
#else
    if (strlen(plaintext) >= out_sz) return -1;
    snprintf(out, out_sz, "%s", plaintext);
    return 0;
#endif
}

int ash_secret_unseal(const char *stored, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    if (!stored || !stored[0]) return 0;
    if (!ash_secret_is_sealed(stored)) {
        if (strlen(stored) >= out_sz) return -1;
        snprintf(out, out_sz, "%s", stored);
        return 0;
    }

#ifdef HAVE_OPENSSL
    const char *p = stored + strlen(ASH_SECRET_PREFIX);
    const char *c1 = strchr(p, ':');
    if (!c1) return -1;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) return -1;

    unsigned char iv[ASH_SECRET_IV_LEN];
    unsigned char tag[ASH_SECRET_TAG_LEN];
    if (sec_hex_to_bytes(p, (size_t)(c1 - p), iv, sizeof(iv)) != ASH_SECRET_IV_LEN) return -1;
    if (sec_hex_to_bytes(c1 + 1, (size_t)(c2 - (c1 + 1)), tag, sizeof(tag)) != ASH_SECRET_TAG_LEN) return -1;

    const char *ct_hex = c2 + 1;
    size_t ct_hex_len = strlen(ct_hex);
    if ((ct_hex_len & 1) != 0 || ct_hex_len / 2 >= out_sz) return -1;

    size_t ct_len = ct_hex_len / 2;
    unsigned char *ct = (unsigned char *)malloc(ct_len + 1);
    unsigned char *pt = (unsigned char *)malloc(ct_len + 16);
    if (!ct || !pt) { free(ct); free(pt); return -1; }
    if (sec_hex_to_bytes(ct_hex, ct_hex_len, ct, ct_len) != (int)ct_len) {
        free(ct); free(pt); return -1;
    }

    unsigned char key[ASH_SECRET_KEY_LEN];
    if (sec_load_or_create_key(key) != 0) { free(ct); free(pt); return -1; }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0, ok = 0;
    if (ctx &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, ASH_SECRET_IV_LEN, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        EVP_DecryptUpdate(ctx, pt, &len1, ct, (int)ct_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, ASH_SECRET_TAG_LEN, tag) == 1 &&
        EVP_DecryptFinal_ex(ctx, pt + len1, &len2) == 1) {
        ok = 1;
    }
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    memset(key, 0, sizeof(key));
    free(ct);

    if (!ok) {
        memset(pt, 0, ct_len + 16);
        free(pt);
        return -1;
    }
    int pt_len = len1 + len2;
    if ((size_t)pt_len >= out_sz) {
        memset(pt, 0, ct_len + 16);
        free(pt);
        return -1;
    }
    memcpy(out, pt, (size_t)pt_len);
    out[pt_len] = '\0';
    memset(pt, 0, ct_len + 16);
    free(pt);
    return 0;
#else
    return -1;
#endif
}
