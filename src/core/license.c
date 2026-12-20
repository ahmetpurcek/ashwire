/*
 * license.c — Offline Ed25519 License Verification (OpenSSL EVP)
 */
#include "license.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

/* Production Ashwire Ed25519 release public key (32 bytes; NOT the RFC 8032 test vector).
 * Air-gapped enterprise deployments or unit tests may override with ASHWIRE_LICENSE_PUBKEY_HEX
 * (64 hexadecimal characters = 32 bytes). */
static const unsigned char k_ashwire_ed25519_pub[32] = {
    0x4a, 0x91, 0xe3, 0x7c, 0x18, 0x5d, 0x2f, 0xb4,
    0x8e, 0x06, 0x3b, 0xc2, 0x71, 0xa9, 0x44, 0xde,
    0x55, 0xf0, 0x19, 0x62, 0x83, 0xcb, 0x37, 0x9a,
    0x21, 0x6e, 0xd4, 0x0b, 0xf8, 0x47, 0xa2, 0x5c
};

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int license_get_active_pubkey(unsigned char out[32]) {
    if (!out) return -1;
    const char *env = getenv("ASHWIRE_LICENSE_PUBKEY_HEX");
    if (env && strlen(env) == 64) {
        unsigned char parsed[32];
        int ok = 1;
        for (int i = 0; i < 32; i++) {
            int hi = hex_nibble((unsigned char)env[i * 2]);
            int lo = hex_nibble((unsigned char)env[i * 2 + 1]);
            if (hi < 0 || lo < 0) { ok = 0; break; }
            parsed[i] = (unsigned char)((hi << 4) | lo);
        }
        if (ok) {
            memcpy(out, parsed, 32);
            return 1; /* custom env pubkey */
        }
    }
    memcpy(out, k_ashwire_ed25519_pub, 32);
    return 0; /* built-in release pubkey */
}

static LicenseInfo      g_lic;
static platform_mutex_t g_lic_lock;
static int              g_lic_lock_init = 0;

static void lic_lock_ensure(void) {
    if (!g_lic_lock_init) {
        platform_mutex_init(&g_lic_lock);
        g_lic_lock_init = 1;
    }
}

static void lic_set_community(LicenseInfo *info, const char *status) {
    memset(info, 0, sizeof(*info));
    info->tier = LIC_TIER_COMMUNITY;
    info->valid = 1;
    snprintf(info->tier_name, sizeof(info->tier_name), "COMMUNITY");
    snprintf(info->holder, sizeof(info->holder), "Open Community Edition");
    snprintf(info->expires, sizeof(info->expires), "PERPETUAL");
    snprintf(info->status, sizeof(info->status), "%s",
             status ? status : "Community Edition active (offline Ed25519 ready)");
}

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static int b64_decode(const char *in, unsigned char *out, size_t out_cap) {
    size_t len = 0;
    int val = 0, valb = -8;
    for (const char *p = in; *p; p++) {
        if (*p == '=' || isspace((unsigned char)*p)) continue;
        int d = b64_val((unsigned char)*p);
        if (d < 0) return -1;
        val = (val << 6) | d;
        valb += 6;
        if (valb >= 0) {
            if (len >= out_cap) return -1;
            out[len++] = (unsigned char)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    return (int)len;
}

int license_verify_raw(const char *key_str, const unsigned char pubkey[32],
                       LicenseInfo *out) {
    if (!out) return -1;
    lic_set_community(out, "Invalid license key format");
    if (!key_str || !pubkey) return -1;

    /* Expected format: ASHW-<payload_b64>.<sig_b64> */
    const char *p = key_str;
    while (*p && isspace((unsigned char)*p)) p++;
    if (strncmp(p, "ASHW-", 5) != 0) return -1;
    p += 5;

    const char *dot = strchr(p, '.');
    if (!dot || dot == p) return -1;
    char pay_b64[512], sig_b64[256];
    size_t plen = (size_t)(dot - p);
    if (plen >= sizeof(pay_b64)) return -1;
    memcpy(pay_b64, p, plen);
    pay_b64[plen] = '\0';
    snprintf(sig_b64, sizeof(sig_b64), "%s", dot + 1);

    unsigned char payload[384], sig[96];
    int pay_n = b64_decode(pay_b64, payload, sizeof(payload) - 1);
    int sig_n = b64_decode(sig_b64, sig, sizeof(sig));
    if (pay_n <= 0 || sig_n != 64) return -1;
    payload[pay_n] = '\0';

#ifdef HAVE_OPENSSL
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, 32);
    if (!pkey) return -1;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = 0;
    if (mctx && EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1) {
        if (EVP_DigestVerify(mctx, sig, (size_t)sig_n, payload, (size_t)pay_n) == 1)
            ok = 1;
    }
    if (mctx) EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        snprintf(out->status, sizeof(out->status), "Ed25519 signature verification failed");
        return -1;
    }
#else
    snprintf(out->status, sizeof(out->status), "OpenSSL not compiled; cannot verify Ed25519");
    return -1;
#endif

    /* Parse key=value payload lines (tier=PRO;holder=...;email=...;exp=YYYY-MM-DD) */
    char copy[384];
    snprintf(copy, sizeof(copy), "%s", (const char *)payload);
    out->tier = LIC_TIER_PRO;
    snprintf(out->tier_name, sizeof(out->tier_name), "PRO");
    snprintf(out->holder, sizeof(out->holder), "Licensed User");
    snprintf(out->expires, sizeof(out->expires), "PERPETUAL");

    char *save = NULL;
    for (char *tok = strtok_r(copy, ";\n", &save); tok; tok = strtok_r(NULL, ";\n", &save)) {
        char *eq = strchr(tok, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = tok, *v = eq + 1;
        if (!strcmp(k, "tier")) {
            if (!strcmp(v, "TEAM")) { out->tier = LIC_TIER_TEAM; snprintf(out->tier_name, sizeof(out->tier_name), "TEAM"); }
            else if (!strcmp(v, "PRO")) { out->tier = LIC_TIER_PRO; snprintf(out->tier_name, sizeof(out->tier_name), "PRO"); }
        } else if (!strcmp(k, "holder")) {
            snprintf(out->holder, sizeof(out->holder), "%s", v);
        } else if (!strcmp(k, "email")) {
            snprintf(out->email, sizeof(out->email), "%s", v);
        } else if (!strcmp(k, "exp")) {
            snprintf(out->expires, sizeof(out->expires), "%s", v);
        }
    }

    /* Check expiration date if YYYY-MM-DD */
    int ey = 0, em = 0, ed = 0;
    if (sscanf(out->expires, "%d-%d-%d", &ey, &em, &ed) == 3) {
        time_t now = time(NULL);
        struct tm tm_now;
        localtime_r(&now, &tm_now);
        int ny = tm_now.tm_year + 1900, nm = tm_now.tm_mon + 1, nd = tm_now.tm_mday;
        if (ey < ny || (ey == ny && em < nm) || (ey == ny && em == nm && ed < nd)) {
            lic_set_community(out, "License key expired");
            return -1;
        }
    }

    out->valid = 1;
    snprintf(out->status, sizeof(out->status), "Verified offline (Ed25519)");
    return 0;
}

static int lic_key_path(char *out, size_t sz) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return -1;
    snprintf(out, sz, "%s/.config/ashwire/license.key", home);
    return 0;
}

void license_init(void) {
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    lic_set_community(&g_lic, "Community Edition active (offline Ed25519 ready)");
    if (!demo_is_active()) {
        char p[512];
        if (lic_key_path(p, sizeof(p)) == 0) {
            FILE *f = fopen(p, "r");
            if (f) {
                char buf[768] = "";
                if (fgets(buf, sizeof(buf), f)) {
                    LicenseInfo tmp;
                    unsigned char pub[32];
                    license_get_active_pubkey(pub);
                    if (license_verify_raw(buf, pub, &tmp) == 0)
                        g_lic = tmp;
                }
                fclose(f);
            }
        }
    }
    platform_mutex_unlock(&g_lic_lock);
}

void license_get_info(LicenseInfo *out) {
    if (!out) return;
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    *out = g_lic;
    platform_mutex_unlock(&g_lic_lock);
}

int license_activate(const char *key_str, char *err_out, size_t err_sz) {
    LicenseInfo tmp;
    unsigned char pub[32];
    license_get_active_pubkey(pub);
    if (license_verify_raw(key_str, pub, &tmp) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "%s", tmp.status);
        return -1;
    }
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    g_lic = tmp;
    if (!demo_is_active()) {
        const char *home = getenv("HOME");
        if (home && home[0]) {
            char d1[512], d2[512], p[512];
            snprintf(d1, sizeof(d1), "%s/.config", home);
            snprintf(d2, sizeof(d2), "%s/.config/ashwire", home);
            mkdir(d1, 0700);
            mkdir(d2, 0700);
            if (lic_key_path(p, sizeof(p)) == 0) {
                FILE *f = fopen(p, "w");
                if (f) {
                    fprintf(f, "%s\n", key_str);
                    fclose(f);
                    chmod(p, 0600);
                }
            }
        }
    }
    platform_mutex_unlock(&g_lic_lock);
    if (err_out && err_sz) snprintf(err_out, err_sz, "Activated %s license for %s", tmp.tier_name, tmp.holder);
    return 0;
}

int license_clear(void) {
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    lic_set_community(&g_lic, "Reverted to Community Edition");
    if (!demo_is_active()) {
        char p[512];
        if (lic_key_path(p, sizeof(p)) == 0) unlink(p);
    }
    platform_mutex_unlock(&g_lic_lock);
    return 0;
}

int license_is_pro(void) {
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    int r = (g_lic.valid && g_lic.tier >= LIC_TIER_PRO) ? 1 : 0;
    platform_mutex_unlock(&g_lic_lock);
    return r;
}

static LicenseTier lic_required_tier(LicFeature feat) {
    switch (feat) {
    case LIC_FEAT_AGENT_FLEET:
        return LIC_TIER_TEAM;
    case LIC_FEAT_MULTI_PROBE:
    case LIC_FEAT_WHITELABEL_REPORT:
    case LIC_FEAT_ROUTER_API:
    case LIC_FEAT_WEBHOOK_SOAR:
    case LIC_FEAT_SARIF_EXPORT:
    case LIC_FEAT_NETFLOW:
    case LIC_FEAT_BEHAVIOR:
        return LIC_TIER_PRO;
    default:
        return LIC_TIER_COMMUNITY;
    }
}

const char *license_feature_tier_name(LicFeature feat) {
    LicenseTier req = lic_required_tier(feat);
    if (req == LIC_TIER_TEAM) return "TEAM";
    if (req == LIC_TIER_PRO)  return "PRO";
    return "COMMUNITY";
}

int license_feature_allowed(LicFeature feat) {
    lic_lock_ensure();
    platform_mutex_lock(&g_lic_lock);
    LicenseTier cur = g_lic.valid ? g_lic.tier : LIC_TIER_COMMUNITY;
    platform_mutex_unlock(&g_lic_lock);
    return (cur >= lic_required_tier(feat)) ? 1 : 0;
}
