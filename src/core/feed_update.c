/*
 * feed_update.c — keeps the threat lists and the CVE data fresh on its own
 *
 * The age of a list is the age of its file, so a restart neither forgets it
 * nor downloads everything again.
 */
#include "feed_update.h"
#include "app_config.h"
#include "cve_db.h"
#include "cve_nvd.h"
#include "cve_update.h"
#include "demo.h"
#include "platform.h"
#include "sonar.h"
#include "threat_intel.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define DAY_SEC      86400
#define FIRST_SEC    120.0     /* let the engine and the network come up first */
#define LOOK_SEC     600.0
#define RETRY_SEC    3600.0    /* after a try that failed */

static pthread_mutex_t  g_lock = PTHREAD_MUTEX_INITIALIZER;
static platform_thread_t g_thread;
static int              g_have_thread;
static int              g_running;
static char             g_message[192];
static atomic_int       g_cancel;

static void cve_path(char *out, size_t n) {
    if (ash_config_path("cve_nvd.tsv", out, n) != 0) out[0] = '\0';
}

static time_t cve_time(void) {
    char p[512];
    struct stat st;
    cve_path(p, sizeof(p));
    return p[0] && stat(p, &st) == 0 ? st.st_mtime : 0;
}

static void *cve_worker(void *arg) {
    (void)arg;
    char path[512], err[160] = "", msg[sizeof(g_message)];
    cve_path(path, sizeof(path));
    CveUpdateStats st;
    memset(&st, 0, sizeof(st));
    int rc = cve_update_run_until(CVE_NVD_DEFAULT_URL, CVE_KEV_DEFAULT_URL, CVE_EPSS_DEFAULT_URL,
                                  path, 0, 0, &g_cancel, &st, err, sizeof(err));
    if (rc == 0 && !g_cancel) {
        cve_db_reload(); /* also reloads cve_nvd */
        portscan_recheck_vulns();
        snprintf(msg, sizeof(msg), "Updated: %d new or changed CVEs, %d rules in all (%d known to be exploited)",
                 st.nvd_cves, st.rules, st.kev_rules);
    } else {
        snprintf(msg, sizeof(msg), "Update failed: %.150s", err[0] ? err : "network/TLS error");
    }
    pthread_mutex_lock(&g_lock);
    snprintf(g_message, sizeof(g_message), "%s", msg);
    g_running = 0;
    pthread_mutex_unlock(&g_lock);
    return NULL;
}

int feed_update_cve_start(void) {
    pthread_mutex_lock(&g_lock);
    int rc = g_running;
    if (!rc) {
        if (g_have_thread) platform_thread_join(g_thread);     /* it has already ended */
        g_have_thread = 0;
        g_cancel = 0;
        g_running = 1;
        rc = platform_thread_create(&g_thread, cve_worker, NULL) == 0 ? 0 : -1;
        g_have_thread = rc == 0;
        g_running = rc == 0;
        if (rc == 0) snprintf(g_message, sizeof(g_message), "Fetching what changed at NVD, CISA KEV and EPSS...");
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

void feed_update_cve_state(CveUpdateState *out) {
    out->updated = cve_time();
    pthread_mutex_lock(&g_lock);
    out->running = g_running;
    snprintf(out->message, sizeof(out->message), "%s", g_message);
    pthread_mutex_unlock(&g_lock);
}

void feed_update_stop(void) {
    g_cancel = 1;
    pthread_mutex_lock(&g_lock);
    int have = g_have_thread;
    platform_thread_t t = g_thread;
    g_have_thread = 0;
    pthread_mutex_unlock(&g_lock);
    if (have) platform_thread_join(t);
}

void feed_update_tick(double now) {
    static double start = -1.0, look, ti_try = -RETRY_SEC, cve_try = -RETRY_SEC;
    if (start < 0.0 || now < start) { start = now; look = now + FIRST_SEC; ti_try = cve_try = now - RETRY_SEC; }
    if (now < look) return;
    look = now + LOOK_SEC;
    if (demo_is_active() || !ash_settings_get_int(FEED_UPDATE_SETTING, 1)) return;
    if (now - ti_try >= RETRY_SEC && threat_intel_due(DAY_SEC)) {
        ti_try = now;
        threat_intel_sync_async(DAY_SEC - (int)RETRY_SEC);
    }
    time_t age = time(NULL) - cve_time();
    if (now - cve_try >= RETRY_SEC && (age < 0 || age >= DAY_SEC)) {
        cve_try = now;
        feed_update_cve_start();
    }
}
