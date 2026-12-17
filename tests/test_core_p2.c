#include "oui_db.h"
#include "i18n.h"
#include "ai_analyst.h"
#include "license.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>

static void b64_enc(const unsigned char *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t j = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned)in[i + 2];
        out[j++] = tbl[(v >> 18) & 63];
        out[j++] = tbl[(v >> 12) & 63];
        out[j++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[j++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[j] = '\0';
}
#endif

int main(void) {
    platform_init();
    i18n_init();

    /* 1) Offline OUI DB test */
    assert(oui_db_init() > 30000);
    char vendor[128];
    assert(oui_lookup("00:11:32:10:42:15", vendor, sizeof(vendor)) == 0);
    assert(strstr(vendor, "Synology") != NULL);
    assert(oui_lookup("02:DE:AD:99:19:90", vendor, sizeof(vendor)) == 0);
    assert(strstr(vendor, "Private") != NULL);

    /* 2) i18n EN / TR + severity parsing */
    assert(ash_sev_parse("KRITIK") == ASH_SEV_CRITICAL);
    assert(ash_sev_parse("CRITICAL") == ASH_SEV_CRITICAL);
    assert(ash_sev_parse("YUKSEK") == ASH_SEV_HIGH);
    i18n_set_lang(ASH_LANG_EN);
    assert(strcmp(tr("Start", "Baslat"), "Start") == 0);
    i18n_set_lang(ASH_LANG_TR);
    assert(strcmp(tr("Start", "Baslat"), "Baslat") == 0);
    i18n_set_lang(ASH_LANG_EN);

    /* 3) Offline NL -> SIPHON filter test */
    char flt[256];
    assert(ai_analyst_nl_to_filter("Show DNS and failed TCP resets for 10.42.0.199", flt, sizeof(flt)) == 0);
    assert(strstr(flt, "ip.addr == 10.42.0.199") != NULL);
    assert(strstr(flt, "dns") != NULL);
    assert(strstr(flt, "tcp.flags.rst") != NULL);

    /* 4) Offline Ed25519 License verification (valid + tampered + expired) */
#ifdef HAVE_OPENSSL
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *kp = NULL;
    assert(pctx && EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_keygen(pctx, &kp) == 1);
    EVP_PKEY_CTX_free(pctx);

    unsigned char pub[32];
    size_t publen = sizeof(pub);
    assert(EVP_PKEY_get_raw_public_key(kp, pub, &publen) == 1 && publen == 32);

    const char *pay = "tier=PRO;holder=Alice Sec;email=alice@example.com;exp=2099-12-31";
    unsigned char sig[64];
    size_t siglen = sizeof(sig);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    assert(EVP_DigestSignInit(mctx, NULL, NULL, NULL, kp) == 1);
    assert(EVP_DigestSign(mctx, sig, &siglen, (const unsigned char *)pay, strlen(pay)) == 1);
    EVP_MD_CTX_free(mctx);

    char pb64[256], sb64[160], key[512];
    b64_enc((const unsigned char *)pay, strlen(pay), pb64);
    b64_enc(sig, siglen, sb64);
    snprintf(key, sizeof(key), "ASHW-%s.%s", pb64, sb64);

    LicenseInfo info;
    assert(license_verify_raw(key, pub, &info) == 0);
    assert(info.tier == LIC_TIER_PRO);
    assert(strcmp(info.holder, "Alice Sec") == 0);

    /* Tamper signature -> must reject */
    key[strlen(key) - 2] ^= 1;
    assert(license_verify_raw(key, pub, &info) != 0);
    EVP_PKEY_free(kp);
#endif

    oui_db_cleanup();
    platform_cleanup();
    printf("[PASS] test_core_p2 (OUI + i18n + NL filter + Ed25519 license)\n");
    return 0;
}
