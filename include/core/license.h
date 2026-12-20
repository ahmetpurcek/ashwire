/*
 * license.h — Offline Ed25519 License Verification Hook (Air-Gapped Friendly)
 *
 * Verifies signed license keys completely offline using OpenSSL EVP Ed25519.
 * Zero network telemetry / zero phone-home DRM.
 */
#ifndef ASHWIRE_LICENSE_H
#define ASHWIRE_LICENSE_H

#include <stddef.h>
#include <time.h>

typedef enum {
    LIC_TIER_COMMUNITY = 0,
    LIC_TIER_PRO       = 1,
    LIC_TIER_TEAM      = 2
} LicenseTier;

typedef enum {
    LIC_FEAT_MULTI_PROBE       = 0,  /* Multiple remote ashwire-probe sensors (PRO) */
    LIC_FEAT_WHITELABEL_REPORT = 1,  /* White-label DOSSIER PDF/HTML branding (PRO) */
    LIC_FEAT_ROUTER_API        = 2,  /* ARBITER router API block/unblock (PRO) */
    LIC_FEAT_WEBHOOK_SOAR      = 3,  /* AEGIS Slack/Splunk/TheHive/Jira webhooks (PRO) */
    LIC_FEAT_SARIF_EXPORT      = 4,  /* DOSSIER SARIF 2.1.0 & CSV CI/CD export (PRO) */
    LIC_FEAT_NETFLOW           = 5,  /* NetFlow v5/v9 + IPFIX + sFlow collector (PRO) */
    LIC_FEAT_BEHAVIOR          = 6,  /* 14-day behavioral baseline & jitter C2 (PRO) */
    LIC_FEAT_AGENT_FLEET       = 7   /* Unlimited endpoint agent fleet management (TEAM) */
} LicFeature;

typedef struct {
    LicenseTier tier;
    int         valid;
    char        tier_name[16];
    char        holder[96];
    char        email[96];
    char        expires[24];   /* YYYY-MM-DD or "PERPETUAL" */
    char        status[128];
} LicenseInfo;

void license_init(void);
void license_get_info(LicenseInfo *out);
int  license_activate(const char *key_str, char *err_out, size_t err_sz);
int  license_clear(void);
int  license_is_pro(void);
int  license_feature_allowed(LicFeature feat);
const char *license_feature_tier_name(LicFeature feat);
int  license_get_active_pubkey(unsigned char out[32]);

/* Pure verification helper (also used by unit tests with custom pubkey) */
int  license_verify_raw(const char *key_str, const unsigned char pubkey[32],
                        LicenseInfo *out);

#endif /* ASHWIRE_LICENSE_H */
