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

/* Pure verification helper (also used by unit tests with custom pubkey) */
int  license_verify_raw(const char *key_str, const unsigned char pubkey[32],
                        LicenseInfo *out);

#endif /* ASHWIRE_LICENSE_H */
