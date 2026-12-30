/*
 * app_config.h — Canonical Severity Enum, User Settings & Centralized FHS Paths
 *
 * Runtime directories resolve consistently across terminal, sudo, and systemd:
 *   1) CLI override (--config-dir / --data-dir)
 *   2) Environment override (ASHWIRE_CONFIG_DIR / ASHWIRE_DATA_DIR)
 *   3) System/root mode (euid == 0): /etc/ashwire and /var/lib/ashwire
 *   4) User mode: ~/.config/ashwire and ~/.local/share/ashwire
 *
 * Preferences are persisted in <config_dir>/settings.conf (skipped in --demo).
 */
#ifndef ASHWIRE_APP_CONFIG_H
#define ASHWIRE_APP_CONFIG_H

#include <stddef.h>
#include <stdio.h>

typedef enum {
    ASH_SEV_INFO     = 0,
    ASH_SEV_LOW      = 1,
    ASH_SEV_MEDIUM   = 2,
    ASH_SEV_HIGH     = 3,
    ASH_SEV_CRITICAL = 4
} AshSeverity;

/* Initialize settings store */
void        ash_config_init(void);

/* Override config/data directories (e.g. from --config-dir / --data-dir CLI flags) */
void        ash_set_config_dir(const char *dir);
void        ash_set_data_dir(const char *dir);

/* Centralized directory resolvers (return 0 on success, -1 on error) */
int         ash_config_dir(char *out, size_t out_sz);
int         ash_data_dir(char *out, size_t out_sz);
int         ash_log_dir(char *out, size_t out_sz);

/* Join path helper: <config_dir>/<rel> or <data_dir>/<rel> */
int         ash_config_path(const char *rel, char *out, size_t out_sz);
int         ash_data_path(const char *rel, char *out, size_t out_sz);

/* Recursive mkdir -p helper (returns 0 if dir exists or was created) */
int         ash_ensure_dir(const char *path, unsigned mode);

/* Create/open a file atomically with mode 0600 (eliminates 0644 TOCTOU window
 * for private keys, tokens, and configs). mode may be "w", "wb", "a", or "ab". */
FILE       *ash_fopen_private(const char *path, const char *mode);

/* Canonical English severity helpers */
AshSeverity ash_sev_parse(const char *sev);
const char *ash_sev_canonical(AshSeverity sev);
const char *ash_sev_label(AshSeverity sev);
const char *ash_sev_label_str(const char *sev);

/* Lightweight key=value settings persisted at <config_dir>/settings.conf */
int  ash_settings_get(const char *key, char *out, size_t out_sz);
int  ash_settings_get_int(const char *key, int default_val);
int  ash_settings_set(const char *key, const char *val);
int  ash_settings_set_int(const char *key, int val);

/* FHS-aware read-only asset resolver:
 * 1) <config_dir>/<rel>
 * 2) ./assets/<rel>  or ./<rel>
 * 3) <exe_dir>/../assets/<rel>  or <exe_dir>/assets/<rel>  or <exe_dir>/../share/ashwire/<rel>
 * 4) ASHWIRE_SHARE_DIR/<rel>  (/usr/share/ashwire/<rel>) */
int  ash_resolve_asset(const char *rel_path, char *out, size_t out_sz);

#endif /* ASHWIRE_APP_CONFIG_H */
