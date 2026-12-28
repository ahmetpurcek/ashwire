/* warden_gate.c — see warden_gate.h */
#include "warden_gate.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static pthread_rwlock_t g_gate = PTHREAD_RWLOCK_INITIALIZER;
static atomic_int       g_waiting = 0;   /* live threads held up by a sandbox */
static __thread int     t_owner = 0;
static __thread int     t_depth = 0;     /* only the outermost live entry locks */

void warden_gate_live_enter(void) {
    if (t_owner || t_depth++ > 0) return;
    if (pthread_rwlock_tryrdlock(&g_gate) == 0) return;
    atomic_fetch_add(&g_waiting, 1);
    pthread_rwlock_rdlock(&g_gate);
    atomic_fetch_sub(&g_waiting, 1);
}

void warden_gate_live_leave(void) {
    if (!t_owner && --t_depth == 0) pthread_rwlock_unlock(&g_gate);
}

int warden_gate_live_waiting(void) {
    return atomic_load(&g_waiting) > 0;
}

void warden_gate_sandbox_enter(void) {
    pthread_rwlock_wrlock(&g_gate);
    t_owner = 1;
}

void warden_gate_sandbox_leave(void) {
    t_owner = 0;
    pthread_rwlock_unlock(&g_gate);
}

int warden_swap_alloc(WardenSwap *t, int n) {
    for (int i = 0; i < n; i++) {
        t[i].shadow = calloc(1, t[i].size);
        if (!t[i].shadow) {
            warden_swap_free(t, i);
            return -1;
        }
    }
    return 0;
}

void warden_swap_exchange(WardenSwap *t, int n) {
    unsigned char tmp[4096];
    for (int i = 0; i < n; i++) {
        unsigned char *a = t[i].live, *b = t[i].shadow;
        for (size_t left = t[i].size; left;) {
            size_t k = left < sizeof(tmp) ? left : sizeof(tmp);
            memcpy(tmp, a, k);
            memcpy(a, b, k);
            memcpy(b, tmp, k);
            a += k; b += k; left -= k;
        }
    }
}

void warden_swap_free(WardenSwap *t, int n) {
    for (int i = 0; i < n; i++) {
        free(t[i].shadow);
        t[i].shadow = NULL;
    }
}
