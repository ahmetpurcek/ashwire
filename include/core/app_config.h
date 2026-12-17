/*
 * app_config.h — Canonical Severity Enum, User Settings & FHS Asset Paths
 *
 * Preferences are persisted in ~/.config/ashwire/settings.conf
 * (skipped in --demo mode).
 */
#ifndef ASHWIRE_APP_CONFIG_H
#define ASHWIRE_APP_CONFIG_H

#include <stddef.h>

typedef enum {
    ASH_SEV_INFO     = 0,
    ASH_SEV_LOW      = 1,
    ASH_SEV_MEDIUM   = 2,
    ASH_SEV_HIGH     = 3,
    ASH_SEV_CRITICAL = 4
} AshSeverity;

/* Initialize user settings store */
void        ash_config_init(void);

/* Canonical English severity helpers */
AshSeverity ash_sev_parse(const char *sev);
const char *ash_sev_canonical(AshSeverity sev);
const char *ash_sev_label(AshSeverity sev);
const char *ash_sev_label_str(const char *sev);

/* Lightweight key=value settings persisted at ~/.config/ashwire/settings.conf */
int  ash_settings_get(const char *key, char *out, size_t out_sz);
int  ash_settings_get_int(const char *key, int default_val);
int  ash_settings_set(const char *key, const char *val);
int  ash_settings_set_int(const char *key, int val);

/* FHS-aware asset resolver:
 * 1) ~/.config/ashwire/<rel>
 * 2) ./assets/<rel>  or ./<rel>
 * 3) <exe_dir>/../assets/<rel>  or <exe_dir>/assets/<rel>
 * 4) ASHWIRE_DATA_DIR/<rel>  (/usr/share/ashwire/<rel>) */
int  ash_resolve_asset(const char *rel_path, char *out, size_t out_sz);

#endif /* ASHWIRE_APP_CONFIG_H */
