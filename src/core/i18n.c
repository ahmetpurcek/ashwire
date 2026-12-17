/*
 * i18n.c — Internationalization (EN/TR), Severity Enum, Settings & Asset Paths
 */
#include "i18n.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef ASHWIRE_DATA_DIR
#define ASHWIRE_DATA_DIR "/usr/share/ashwire"
#endif

#define ASH_SET_MAX 128

typedef struct {
    char key[64];
    char val[384];
} AshSetting;

static AshLang           g_lang = ASH_LANG_EN;
static int               g_i18n_inited = 0;
static platform_mutex_t  g_set_lock;
static int               g_set_lock_init = 0;
static AshSetting        g_settings[ASH_SET_MAX];
static int               g_setting_count = 0;

static void set_lock_init(void) {
    if (!g_set_lock_init) {
        platform_mutex_init(&g_set_lock);
        g_set_lock_init = 1;
    }
}

static int settings_path(char *out, size_t out_sz) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return -1;
    snprintf(out, out_sz, "%s/.config/ashwire/settings.conf", home);
    return 0;
}

static void settings_ensure_dir(void) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return;
    char d1[512], d2[512];
    snprintf(d1, sizeof(d1), "%s/.config", home);
    snprintf(d2, sizeof(d2), "%s/.config/ashwire", home);
    mkdir(d1, 0700);
    mkdir(d2, 0700);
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

static int settings_save_locked(void) {
    if (demo_is_active()) return 0;
    settings_ensure_dir();
    char p[512], tmp[528];
    if (settings_path(p, sizeof(p)) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", p);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "# Ashwire user settings\n");
    for (int i = 0; i < g_setting_count; i++) {
        fprintf(f, "%s=%s\n", g_settings[i].key, g_settings[i].val);
    }
    fclose(f);
    chmod(tmp, 0600);
    if (rename(tmp, p) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

void i18n_init(void) {
    set_lock_init();
    platform_mutex_lock(&g_set_lock);
    if (!g_i18n_inited) {
        g_i18n_inited = 1;
        if (!demo_is_active()) settings_load_locked();
        const char *env_lang = getenv("ASHWIRE_LANG");
        if (env_lang && strcasecmp(env_lang, "tr") == 0) {
            g_lang = ASH_LANG_TR;
        } else if (env_lang && strcasecmp(env_lang, "en") == 0) {
            g_lang = ASH_LANG_EN;
        } else {
            for (int i = 0; i < g_setting_count; i++) {
                if (strcmp(g_settings[i].key, "lang") == 0) {
                    g_lang = (strcasecmp(g_settings[i].val, "tr") == 0)
                                 ? ASH_LANG_TR
                                 : ASH_LANG_EN;
                    break;
                }
            }
        }
    }
    platform_mutex_unlock(&g_set_lock);
}

AshLang i18n_get_lang(void) {
    return g_lang;
}

void i18n_set_lang(AshLang lang) {
    g_lang = (lang == ASH_LANG_TR) ? ASH_LANG_TR : ASH_LANG_EN;
    ash_settings_set("lang", g_lang == ASH_LANG_TR ? "tr" : "en");
}

const char *i18n_lang_code(void) {
    return (g_lang == ASH_LANG_TR) ? "TR" : "EN";
}

const char *tr(const char *en, const char *tr_s) {
    if (g_lang == ASH_LANG_TR && tr_s && tr_s[0]) return tr_s;
    return en ? en : "";
}

AshSeverity ash_sev_parse(const char *sev) {
    if (!sev || !sev[0]) return ASH_SEV_INFO;
    if (strcasecmp(sev, "CRITICAL") == 0 || strcasecmp(sev, "KRITIK") == 0 ||
        strcmp(sev, "KR\xC4\xB0T\xC4\xB0K") == 0)
        return ASH_SEV_CRITICAL;
    if (strcasecmp(sev, "HIGH") == 0 || strcasecmp(sev, "YUKSEK") == 0 ||
        strcmp(sev, "Y\xC3\x9CKSEK") == 0)
        return ASH_SEV_HIGH;
    if (strcasecmp(sev, "MEDIUM") == 0 || strcasecmp(sev, "ORTA") == 0)
        return ASH_SEV_MEDIUM;
    if (strcasecmp(sev, "LOW") == 0 || strcasecmp(sev, "DUSUK") == 0 ||
        strcmp(sev, "D\xC3\x9C\xC5\x9E\xC3\x9CK") == 0)
        return ASH_SEV_LOW;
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
    if (g_lang == ASH_LANG_TR) {
        switch (sev) {
        case ASH_SEV_CRITICAL: return "KR\xC4\xB0T\xC4\xB0K";
        case ASH_SEV_HIGH:     return "Y\xC3\x9CKSEK";
        case ASH_SEV_MEDIUM:   return "ORTA";
        case ASH_SEV_LOW:      return "D\xC3\x9C\xC5\x9E\xC3\x9CK";
        default:               return "B\xC4\xB0LG\xC4\xB0";
        }
    }
    return ash_sev_canonical(sev);
}

const char *ash_sev_label_str(const char *sev) {
    return ash_sev_label(ash_sev_parse(sev));
}

int ash_settings_get(const char *key, char *out, size_t out_sz) {
    if (!key || !out || out_sz == 0) return -1;
    out[0] = '\0';
    if (!g_i18n_inited) i18n_init();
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
    if (!g_i18n_inited) i18n_init();
    /* Sanitize newlines to keep conf line-oriented */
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

    /* 1) ~/.config/ashwire/<rel> */
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, out_sz, "%s/.config/ashwire/%s", home, rel_path);
        if (file_readable(out)) return 0;
    }

    /* 2) ./assets/<rel> and ./<rel> */
    snprintf(out, out_sz, "assets/%s", rel_path);
    if (file_readable(out)) return 0;
    snprintf(out, out_sz, "%s", rel_path);
    if (file_readable(out)) return 0;

    /* 3) Executable directory: <exe_dir>/assets/<rel> and <exe_dir>/../assets/<rel> */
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
