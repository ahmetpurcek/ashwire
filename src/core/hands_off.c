/* hands_off.c — see hands_off.h */
#include "hands_off.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define IPS 4
/* `value` is what the administrator chose. A device that got another address keeps the old ones for
 * a while: one too many protected is better than one too few. */
typedef struct { char value[64], mac[18], ip[IPS][46]; int next; } Entry;
static Entry           g_e[HANDS_OFF_MAX];
static int             g_n;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int     g_any;             /* nearly every network has none: then it costs nothing */

static int is_mac(const char *v) { return strlen(v) == 17 && v[2] == ':' && v[5] == ':'; }

static void add_ip(Entry *e, const char *ip) {
    for (int i = 0; i < IPS; i++) if (!strcasecmp(e->ip[i], ip)) return;
    snprintf(e->ip[e->next], sizeof(e->ip[0]), "%s", ip);
    e->next = (e->next + 1) % IPS;
}

void hands_off_set(const char (*values)[64], int n) {
    Entry *now = calloc(HANDS_OFF_MAX, sizeof(*now));
    if (!now) return;
    if (n > HANDS_OFF_MAX) n = HANDS_OFF_MAX;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < n; i++) {
        for (int k = 0; k < g_n; k++) if (!strcasecmp(g_e[k].value, values[i])) now[i] = g_e[k];
        snprintf(now[i].value, sizeof(now[i].value), "%s", values[i]);
        if (is_mac(values[i])) snprintf(now[i].mac, sizeof(now[i].mac), "%.17s", values[i]);
        else if (!now[i].ip[0][0]) add_ip(&now[i], values[i]);
    }
    memcpy(g_e, now, sizeof(g_e));
    g_n = n;
    g_any = n > 0;
    pthread_mutex_unlock(&g_mu);
    free(now);
}

void hands_off_learn(const ScanResults *scan) {
    if (!g_any || !scan) return;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_n; i++) {
        Entry *e = &g_e[i];
        for (int k = 0; k < scan->device_count; k++) {
            const Device *d = &scan->devices[k];
            if (!d->ip[0]) continue;
            if (is_mac(e->value) ? !strcasecmp(d->mac, e->mac) : 0) add_ip(e, d->ip);
            /* Chosen by its address: then it is the address that is protected, and who has it now. */
            else if (!is_mac(e->value) && !strcasecmp(d->ip, e->value)) snprintf(e->mac, sizeof(e->mac), "%s", d->mac);
        }
    }
    pthread_mutex_unlock(&g_mu);
}

int hands_off(const char *ip, const char *mac) {
    if (!g_any) return 0;
    int hit = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_n && !hit; i++) {
        hit = mac && mac[0] && g_e[i].mac[0] && !strcasecmp(g_e[i].mac, mac);
        for (int k = 0; k < IPS && !hit; k++) hit = ip && ip[0] && !strcasecmp(g_e[i].ip[k], ip);
    }
    pthread_mutex_unlock(&g_mu);
    return hit;
}
