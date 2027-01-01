/* warden_verdicts.c — see warden_verdicts.h */
#include "warden_verdicts.h"
#include "storage.h"
#include "utils.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define KIND "false_alarm"

static Verdict         g_v[VERDICTS_MAX];
static int             g_n;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static int find(const char *sig, const char *who) {
    for (int i = 0; i < g_n; i++) if (!strcmp(g_v[i].sig, sig) && !strcasecmp(g_v[i].who, who)) return i;
    return -1;
}
static void key_of(char out[120], const char *sig, const char *who) { snprintf(out, 120, "%.45s|%.63s", who, sig); }

void verdicts_reset(void) {
    pthread_mutex_lock(&g_mu);
    g_n = 0;
    pthread_mutex_unlock(&g_mu);
}

void verdicts_load(void) {
    StorageState *st = storage_is_ready() ? calloc(VERDICTS_MAX, sizeof(*st)) : NULL;
    const int n = st ? storage_state_load(KIND, NULL, st, VERDICTS_MAX) : 0;
    const time_t old = time(NULL) - VERDICT_DAYS * 86400;
    pthread_mutex_lock(&g_mu);
    g_n = 0;
    for (int i = 0; i < n; i++) {
        const char *bar = strchr(st[i].key, '|');
        if (!bar || st[i].created_at < old) continue;
        Verdict *v = &g_v[g_n++];
        memset(v, 0, sizeof(*v));
        snprintf(v->who, sizeof(v->who), "%.*s", (int)(bar - st[i].key), st[i].key);
        snprintf(v->sig, sizeof(v->sig), "%.63s", bar + 1);
        v->severity = atoi(st[i].val);
        v->since = (time_t)st[i].created_at;
    }
    pthread_mutex_unlock(&g_mu);
    free(st);
}

int verdicts_learn(const char *sig, const char *who, int severity) {
    if (!sig || !sig[0] || !who || !who[0]) return -1;
    char key[120], val[12];
    pthread_mutex_lock(&g_mu);
    int i = find(sig, who);
    if (i < 0 && g_n < VERDICTS_MAX) {
        i = g_n++;
        memset(&g_v[i], 0, sizeof(g_v[i]));
        snprintf(g_v[i].sig, sizeof(g_v[i].sig), "%.63s", sig);
        snprintf(g_v[i].who, sizeof(g_v[i].who), "%.45s", who);
    }
    if (i >= 0) {
        if (severity > g_v[i].severity) g_v[i].severity = severity;
        g_v[i].since = time(NULL);
        severity = g_v[i].severity;
    }
    pthread_mutex_unlock(&g_mu);
    if (i < 0) return -1;
    key_of(key, sig, who);
    snprintf(val, sizeof(val), "%d", severity);
    if (storage_is_ready()) storage_state_put(KIND, key, val);
    return 0;
}

int verdicts_forget(const char *sig, const char *who) {
    if (!sig || !who) return 0;
    char key[120];
    pthread_mutex_lock(&g_mu);
    const int i = find(sig, who);
    if (i >= 0) { snprintf(key, sizeof(key), "%.45s|%.63s", g_v[i].who, g_v[i].sig); g_v[i] = g_v[--g_n]; }
    pthread_mutex_unlock(&g_mu);
    if (i >= 0 && storage_is_ready()) storage_state_delete(KIND, key);
    return i >= 0;
}

int verdicts_hit(const char *sig, const char *who, int severity) {
    int hit = 0;
    pthread_mutex_lock(&g_mu);
    const int i = g_n && sig && who ? find(sig, who) : -1;
    if (i >= 0) {
        const time_t now = time(NULL);
        hit = severity <= g_v[i].severity && now - g_v[i].since < VERDICT_DAYS * 86400;
        if (hit) { g_v[i].held++; g_v[i].last = now; }
    }
    pthread_mutex_unlock(&g_mu);
    return hit;
}

int verdicts_list(Verdict *out, int max) {
    pthread_mutex_lock(&g_mu);
    const int n = g_n < max ? g_n : max;
    memcpy(out, g_v, (size_t)n * sizeof(*out));
    pthread_mutex_unlock(&g_mu);
    return n;
}
