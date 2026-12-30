/*
 * app_config.c — Canonical Severity Enum, User Settings & FHS Asset Paths
 */
#include "app_config.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef ASHWIRE_DATA_DIR
#define ASHWIRE_DATA_DIR "/usr/share/ashwire"
#endif

#define ASH_SET_MAX 512

typedef struct {
    char key[64];
    char val[384];
} AshSetting;

static int               g_cfg_inited = 0;
static platform_mutex_t  g_set_lock;
static int               g_set_lock_init = 0;
static AshSetting        g_settings[ASH_SET_MAX];
static int               g_setting_count = 0;
static char              g_override_cfg_dir[512] = "";
static char              g_override_data_dir[512] = "";

static void set_lock_init(void) {
    if (!g_set_lock_init) {
        platform_mutex_init(&g_set_lock);
        g_set_lock_init = 1;
    }
}

static void strip_trailing_slashes(char *p) {
    if (!p) return;
    size_t n = strlen(p);
    while (n > 1 && p[n - 1] == '/') p[--n] = '\0';
}

void ash_set_config_dir(const char *dir) {
    if (dir && dir[0]) {
        snprintf(g_override_cfg_dir, sizeof(g_override_cfg_dir), "%s", dir);
        strip_trailing_slashes(g_override_cfg_dir);
    } else {
        g_override_cfg_dir[0] = '\0';
    }
    /* Reload settings from new directory on next access */
    set_lock_init();
    platform_mutex_lock(&g_set_lock);
    g_cfg_inited = 0;
    platform_mutex_unlock(&g_set_lock);
}

void ash_set_data_dir(const char *dir) {
    if (dir && dir[0]) {
        snprintf(g_override_data_dir, sizeof(g_override_data_dir), "%s", dir);
        strip_trailing_slashes(g_override_data_dir);
    } else {
        g_override_data_dir[0] = '\0';
    }
}

int ash_ensure_dir(const char *path, unsigned mode) {
    if (!path || !path[0]) return -1;
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    strip_trailing_slashes(tmp);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
                /* continue trying parent creation */
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        struct stat st;
        if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
        return -1;
    }
    return 0;
}

int ash_config_dir(char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    if (g_override_cfg_dir[0]) {
        snprintf(out, out_sz, "%s", g_override_cfg_dir);
        return 0;
    }
    const char *env = getenv("ASHWIRE_CONFIG_DIR");
    if (env && env[0]) {
        snprintf(out, out_sz, "%s", env);
        strip_trailing_slashes(out);
        return 0;
    }
    if (geteuid() == 0) {
        snprintf(out, out_sz, "/etc/ashwire");
        return 0;
    }
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0]) {
        snprintf(out, out_sz, "%s/ashwire", xdg);
        return 0;
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, out_sz, "%s/.config/ashwire", home);
        return 0;
    }
    snprintf(out, out_sz, "/tmp/ashwire/config");
    return 0;
}

int ash_data_dir(char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    if (g_override_data_dir[0]) {
        snprintf(out, out_sz, "%s", g_override_data_dir);
        return 0;
    }
    const char *env = getenv("ASHWIRE_DATA_DIR");
    if (env && env[0]) {
        snprintf(out, out_sz, "%s", env);
        strip_trailing_slashes(out);
        return 0;
    }
    if (geteuid() == 0) {
        snprintf(out, out_sz, "/var/lib/ashwire");
        return 0;
    }
    const char *xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0]) {
        snprintf(out, out_sz, "%s/ashwire", xdg);
        return 0;
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, out_sz, "%s/.local/share/ashwire", home);
        return 0;
    }
    snprintf(out, out_sz, "/tmp/ashwire/data");
    return 0;
}

int ash_log_dir(char *out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';
    const char *env = getenv("ASHWIRE_LOG_DIR");
    if (env && env[0]) {
        snprintf(out, out_sz, "%s", env);
        strip_trailing_slashes(out);
        return 0;
    }
    if (geteuid() == 0 && !g_override_data_dir[0]) {
        snprintf(out, out_sz, "/var/log/ashwire");
        return 0;
    }
    char d[480];
    if (ash_data_dir(d, sizeof(d)) != 0) return -1;
    snprintf(out, out_sz, "%s/logs", d);
    return 0;
}

int ash_config_path(const char *rel, char *out, size_t out_sz) {
    if (!rel || !rel[0] || !out || out_sz == 0) return -1;
    char dir[448];
    if (ash_config_dir(dir, sizeof(dir)) != 0) return -1;
    snprintf(out, out_sz, "%s/%s", dir, rel);
    return 0;
}

int ash_data_path(const char *rel, char *out, size_t out_sz) {
    if (!rel || !rel[0] || !out || out_sz == 0) return -1;
    char dir[448];
    if (ash_data_dir(dir, sizeof(dir)) != 0) return -1;
    snprintf(out, out_sz, "%s/%s", dir, rel);
    return 0;
}

static int settings_path(char *out, size_t out_sz) {
    return ash_config_path("settings.conf", out, out_sz);
}

static void settings_ensure_dir(void) {
    char d[512];
    if (ash_config_dir(d, sizeof(d)) == 0)
        ash_ensure_dir(d, 0700);
}

static void settings_load_locked(void) {
    char p[512];
    if (settings_path(p, sizeof(p)) != 0) return;
    FILE *f = fopen(p, "r");
    if (!f) return;
    g_setting_count = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq || eq == line) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "lang") == 0) continue;
        if (g_setting_count < ASH_SET_MAX) {
            snprintf(g_settings[g_setting_count].key,
                     sizeof(g_settings[g_setting_count].key), "%s", k);
            snprintf(g_settings[g_setting_count].val,
                     sizeof(g_settings[g_setting_count].val), "%s", v);
            g_setting_count++;
        }
    }
    fclose(f);
}

#include <fcntl.h>

FILE *ash_fopen_private(const char *path, const char *mode) {
    if (!path || !path[0] || !mode || !mode[0]) return NULL;
    int flags = O_WRONLY | O_CREAT;
    if (mode[0] == 'a') flags |= O_APPEND;
    else if (mode[0] == 'w') flags |= O_TRUNC;
    else return NULL;
    int fd = open(path, flags, 0600);
    if (fd < 0) return NULL;
    fchmod(fd, 0600);
    FILE *fp = fdopen(fd, mode);
    if (!fp) {
        close(fd);
        return NULL;
    }
    return fp;
}

static int settings_save_locked(void) {
    if (demo_is_active()) return 0;
    settings_ensure_dir();
    char p[512], tmp[528];
    if (settings_path(p, sizeof(p)) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", p);
    FILE *f = ash_fopen_private(tmp, "w");
    if (!f) return -1;
    fprintf(f, "# Ashwire user settings\n");
    for (int i = 0; i < g_setting_count; i++) {
        fprintf(f, "%s=%s\n", g_settings[i].key, g_settings[i].val);
    }
    fclose(f);
    if (rename(tmp, p) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

void ash_config_init(void) {
    set_lock_init();
    platform_mutex_lock(&g_set_lock);
    if (!g_cfg_inited) {
        g_cfg_inited = 1;
        if (!demo_is_active()) settings_load_locked();
    }
    platform_mutex_unlock(&g_set_lock);
}

AshSeverity ash_sev_parse(const char *sev) {
    if (!sev || !sev[0]) return ASH_SEV_INFO;
    if (strcasecmp(sev, "CRITICAL") == 0) return ASH_SEV_CRITICAL;
    if (strcasecmp(sev, "HIGH") == 0)     return ASH_SEV_HIGH;
    if (strcasecmp(sev, "MEDIUM") == 0)   return ASH_SEV_MEDIUM;
    if (strcasecmp(sev, "LOW") == 0)      return ASH_SEV_LOW;
    return ASH_SEV_INFO;
}

const char *ash_sev_canonical(AshSeverity sev) {
    switch (sev) {
    case ASH_SEV_CRITICAL: return "CRITICAL";
    case ASH_SEV_HIGH:     return "HIGH";
    case ASH_SEV_MEDIUM:   return "MEDIUM";
    case ASH_SEV_LOW:      return "LOW";
    default:               return "INFO";
    }
}

const char *ash_sev_label(AshSeverity sev) {
    return ash_sev_canonical(sev);
}

const char *ash_sev_label_str(const char *sev) {
    return ash_sev_canonical(ash_sev_parse(sev));
}

int ash_settings_get(const char *key, char *out, size_t out_sz) {
    if (!key || !out || out_sz == 0) return -1;
    out[0] = '\0';
    if (!g_cfg_inited) ash_config_init();
    platform_mutex_lock(&g_set_lock);
    for (int i = 0; i < g_setting_count; i++) {
        if (strcmp(g_settings[i].key, key) == 0) {
            snprintf(out, out_sz, "%s", g_settings[i].val);
            platform_mutex_unlock(&g_set_lock);
            return 0;
        }
    }
    platform_mutex_unlock(&g_set_lock);
    return -1;
}

int ash_settings_get_int(const char *key, int default_val) {
    char buf[64];
    if (ash_settings_get(key, buf, sizeof(buf)) != 0) return default_val;
    return atoi(buf);
}

int ash_settings_set(const char *key, const char *val) {
    if (!key || !key[0] || !val) return -1;
    if (!g_cfg_inited) ash_config_init();
    char clean[384];
    size_t j = 0;
    for (size_t i = 0; val[i] && j + 1 < sizeof(clean); i++) {
        if (val[i] == '\r' || val[i] == '\n') continue;
        clean[j++] = val[i];
    }
    clean[j] = '\0';

    platform_mutex_lock(&g_set_lock);
    int found = -1;
    for (int i = 0; i < g_setting_count; i++) {
        if (strcmp(g_settings[i].key, key) == 0) {
            found = i;
            break;
        }
    }
    if (found >= 0) {
        snprintf(g_settings[found].val, sizeof(g_settings[found].val), "%s", clean);
    } else if (g_setting_count < ASH_SET_MAX) {
        snprintf(g_settings[g_setting_count].key,
                 sizeof(g_settings[g_setting_count].key), "%s", key);
        snprintf(g_settings[g_setting_count].val,
                 sizeof(g_settings[g_setting_count].val), "%s", clean);
        g_setting_count++;
    } else {
        platform_mutex_unlock(&g_set_lock);
        return -1;
    }
    int rc = settings_save_locked();
    platform_mutex_unlock(&g_set_lock);
    return rc;
}

int ash_settings_set_int(const char *key, int val) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%d", val);
    return ash_settings_set(key, buf);
}

static int file_readable(const char *p) {
    struct stat st;
    return (p && p[0] && stat(p, &st) == 0 && S_ISREG(st.st_mode) &&
            access(p, R_OK) == 0);
}

int ash_resolve_asset(const char *rel_path, char *out, size_t out_sz) {
    if (!rel_path || !rel_path[0] || !out || out_sz == 0) return -1;
    out[0] = '\0';

    /* 1) <config_dir>/<rel> */
    if (ash_config_path(rel_path, out, out_sz) == 0 && file_readable(out))
        return 0;

    /* 2) ./assets/<rel> and ./<rel> */
    snprintf(out, out_sz, "assets/%s", rel_path);
    if (file_readable(out)) return 0;
    snprintf(out, out_sz, "%s", rel_path);
    if (file_readable(out)) return 0;

    /* 3) Executable directory: <exe_dir>/assets/<rel>, ../assets/<rel>, ../share/ashwire/<rel> */
    char exe[512];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *sl = strrchr(exe, '/');
        if (sl) {
            *sl = '\0';
            snprintf(out, out_sz, "%s/assets/%s", exe, rel_path);
            if (file_readable(out)) return 0;
            snprintf(out, out_sz, "%s/../assets/%s", exe, rel_path);
            if (file_readable(out)) return 0;
            snprintf(out, out_sz, "%s/../share/ashwire/%s", exe, rel_path);
            if (file_readable(out)) return 0;
        }
    }

    /* 4) System FHS data directory (/usr/share/ashwire/<rel>) */
    snprintf(out, out_sz, "%s/%s", ASHWIRE_DATA_DIR, rel_path);
    if (file_readable(out)) return 0;

    out[0] = '\0';
    return -1;
}
