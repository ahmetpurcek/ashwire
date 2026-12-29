#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "lab.h"

#include "aegis.h"
#include "agent_server.h"
#include "ai_analyst.h"
#include "ai_llm.h"
#include "app_config.h"
#include "arbiter.h"
#include "arp_block.h"
#include "atlas.h"
#include "behavior.h"
#include "engine_runtime.h"
#include "restore.h"
#include "flow_collector.h"
#include "license.h"
#include "notifier.h"
#include "oui_db.h"
#include "platform.h"
#include "probe_client.h"
#include "siphon.h"
#include "sonar.h"
#include "storage.h"
#include "telemetry_log.h"
#include "threat_intel.h"
#include "feed_update.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <net/if.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_name[64];
static char g_dir[256];
static int  g_ok, g_failed, g_xfail, g_xpass;
static double g_clock = 1000.0;

/* ---------------------------------------------------------------- isolation */

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* 1 if loopback is the only interface this process can see. */
static int only_loopback(void) {
    struct if_nameindex *list = if_nameindex();
    if (!list) return 0;
    int only = 1;
    for (int i = 0; list[i].if_index; i++)
        if (strcmp(list[i].if_name, "lo") != 0) only = 0;
    if_freenameindex(list);
    return only;
}

static int loopback_up(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
    int rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
    if (rc == 0 && !(ifr.ifr_flags & IFF_UP)) {
        ifr.ifr_flags |= IFF_UP;
        rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    close(fd);
    return rc;
}

int lab_add_address(int n, const char *ip) {
    if (!only_loopback()) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo:%d", n);
    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    sa->sin_family = AF_INET;
    int rc = inet_pton(AF_INET, ip, &sa->sin_addr) == 1 ? ioctl(fd, SIOCSIFADDR, &ifr) : -1;
    close(fd);
    return rc;
}

static void skip(const char *why) {
    printf("SKIP %s: %s (errno: %s)\n", g_name, why, strerror(errno));
    fflush(stdout);
    _exit(LAB_SKIP);
}

void lab_isolate(const char *test_name) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(g_name, sizeof(g_name), "%s", test_name);

    unsigned uid = (unsigned)getuid(), gid = (unsigned)getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0) {
        char map[64];
        write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "%u %u 1", uid, uid);
        if (write_file("/proc/self/uid_map", map) != 0) skip("cannot map uid");
        snprintf(map, sizeof(map), "%u %u 1", gid, gid);
        if (write_file("/proc/self/gid_map", map) != 0) skip("cannot map gid");
        if (!only_loopback()) skip("namespace still shows real interfaces");
    } else if (!only_loopback()) {
        /* An empty namespace created by an outer sandbox is as good as our own. */
        skip("cannot create a private network namespace");
    }
    if (loopback_up() != 0) skip("cannot bring loopback up");

    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof(g_dir), "%s/ashwire-lab-XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) skip("cannot create a temporary directory");
    /* It is always early afternoon here: the tests look hours back, and WARDEN
     * rightly starts a new row at midnight. */
    char tz[16];
    time_t now = time(NULL);
    snprintf(tz, sizeof(tz), "LAB%+d", gmtime(&now)->tm_hour - 14);
    setenv("TZ", tz, 1);
    tzset();

    char p[320];
    lab_path(p, sizeof(p), "home");   mkdir(p, 0700); setenv("HOME", p, 1);
    lab_path(p, sizeof(p), "config"); mkdir(p, 0700); ash_set_config_dir(p);
    lab_path(p, sizeof(p), "data");   mkdir(p, 0700); ash_set_data_dir(p);
    unsetenv("XDG_CONFIG_HOME");
    unsetenv("XDG_DATA_HOME");
    unsetenv("SUDO_USER");
    printf("== %s (isolated: only `lo`; state in %s)\n", g_name, g_dir);
}

static int rm_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

int lab_finish(void) {
    if (g_dir[0] && strstr(g_dir, "/ashwire-lab-") && !getenv("ASHWIRE_LAB_KEEP"))
        nftw(g_dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
    const char *strict = getenv("ASHWIRE_LAB_STRICT");
    int bad = g_failed + g_xpass + ((strict && strict[0] == '1') ? g_xfail : 0);
    printf("== %s: %d ok, %d failed, %d known defects reproduced, %d unexpectedly fixed\n",
           g_name, g_ok, g_failed, g_xfail, g_xpass);
    fflush(stdout);
    return bad ? 1 : 0;
}

const char *lab_dir(void) { return g_dir; }

void lab_path(char *out, size_t sz, const char *rel) {
    snprintf(out, sz, "%s/%s", g_dir, rel);
}

/* ---------------------------------------------------------------- reporting */

void lab_section(const char *title) { printf("\n-- %s\n", title); }

int lab_check_(int ok, const char *file, int line, const char *expr, const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (ok) {
        g_ok++;
        printf("  ok    %s\n", msg);
    } else {
        g_failed++;
        printf("  FAIL  %s\n        %s:%d: %s\n", msg, file, line, expr);
    }
    return ok;
}

int lab_known_defect_(int ok, const char *file, int line, const char *id, const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (ok) {
        g_xpass++;
        printf("  XPASS [%s] defect not seen any more; the message was: %s\n        %s:%d: replace LAB_KNOWN_DEFECT with LAB_CHECK\n",
               id, msg, file, line);
    } else {
        g_xfail++;
        printf("  XFAIL [%s] %s\n", id, msg);
    }
    return ok;
}

void lab_note(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("  note  ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

/* ------------------------------------------------------------------- engine */

void lab_engine_start(void) {
    ash_config_init();
    platform_init();
    oui_db_init();
    LAB_CHECK(storage_init() == 0, "storage opened in the throwaway data directory");
    scanner_init();
    full_monitor_init();
    ids_init();
    arbiter_init();
    arp_block_init();
    portscan_init();
    atlas_init();
    atlas_set_geoip_online(0);
    aegis_init();
    dossier_init();
    notifier_init();
    license_init();
    ai_analyst_init();
    ai_llm_init();
    probe_client_init();
    telemetry_init();
    flow_collector_init();
    agent_server_init();
    ids_restore_from_storage(30);
    engine_runtime_init(0);
    restore_start();
    g_clock = 1000.0;
}

void lab_engine_stop(void) {
    restore_stop();
    arp_spoof_stop();
    agent_server_cleanup();
    flow_collector_cleanup();
    telemetry_cleanup();
    probe_client_cleanup();
    ai_analyst_cleanup();
    ai_llm_cleanup();
    notifier_cleanup();
    dossier_cleanup();
    aegis_cleanup();
    arp_block_cleanup();
    feed_update_stop();
    portscan_cleanup();
    full_monitor_cleanup();
    atlas_cleanup();
    ids_cleanup();
    behavior_cleanup();
    threat_intel_cleanup();
    scanner_cleanup();
    storage_cleanup();
    oui_db_cleanup();
    platform_cleanup();
}

void lab_engine_set_devices(const ScanResults *scan) {
    scanner_demo_set_results(scan);
    lab_engine_advance(3.0);
}

void lab_engine_advance(double seconds) {
    double end = g_clock + seconds;
    while (g_clock < end) {
        g_clock += 0.5;
        engine_runtime_tick(g_clock);
    }
}

void lab_boot(const char *title, void (*body)(void), int crash) {
    int p[2], sum[4] = {0, 1, 0, 0};
    const char *only = getenv("LAB_ONLY");        /* while working on one scenario */
    if (only && !strstr(title, only)) return;
    lab_section(title);
    fflush(stdout);
    if (pipe(p) != 0) { perror("pipe"); exit(1); }
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        g_ok = g_failed = g_xfail = g_xpass = 0;
        lab_engine_start();
        body();
        if (!crash) lab_engine_stop();
        int out[4] = {g_ok, g_failed, g_xfail, g_xpass};
        fflush(stdout);
        ssize_t w = write(p[1], out, sizeof(out));
        _exit(w == (ssize_t)sizeof(out) ? 0 : 1);
    }
    close(p[1]);
    int status = 0;
    if (read(p[0], sum, sizeof(sum)) != (ssize_t)sizeof(sum))
        printf("  FAIL  engine process died before finishing\n");
    close(p[0]);
    waitpid(pid, &status, 0);
    if (status != 0) printf("  FAIL  engine process ended with status 0x%x\n", status);
    g_ok += sum[0]; g_failed += sum[1] + (status != 0 && sum[1] == 0); g_xfail += sum[2]; g_xpass += sum[3];
}

/* ------------------------------------------------------------------ queries */

static IdsGuiAlert g_alerts[IDS_MAX_GUI_ALERTS];

int lab_alert_count(const char *sig) {
    int n = ids_get_alerts_snapshot(g_alerts, IDS_MAX_GUI_ALERTS), c = 0;
    for (int i = 0; i < n; i++)
        if (!sig || strstr(g_alerts[i].sig_name, sig)) c++;
    return c;
}

int lab_alert_find(const char *sig, IdsGuiAlert *out) {
    int n = ids_get_alerts_snapshot(g_alerts, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++)
        if (strstr(g_alerts[i].sig_name, sig)) {
            if (out) *out = g_alerts[i];
            return i;
        }
    return -1;
}

DossierSnapshot *lab_dossier(const ScanResults *scan) {
    DossierSnapshot *s = dossier_alloc_snapshot();
    if (!s) { printf("out of memory\n"); exit(1); }
    dossier_build_snapshot(scan, NULL, 0, 0, NULL, s);
    return s;
}

const DossierHost *lab_dossier_host(const DossierSnapshot *s, const char *ip) {
    for (int i = 0; i < s->host_count; i++)
        if (strcmp(s->hosts[i].ip, ip) == 0) return &s->hosts[i];
    return NULL;
}

void lab_compliance(const DossierSnapshot *s, LabCompliance *out) {
    memset(out, 0, sizeof(*out));
    out->n = dossier_build_compliance(s, out->rows, 32);
    for (int i = 0; i < out->n; i++) {
        if (!strcmp(out->rows[i].status, "PASS")) out->pass++;
        else if (!strcmp(out->rows[i].status, "FAIL")) out->fail++;
        else if (!strcmp(out->rows[i].status, DOSSIER_NOT_MEASURED)) out->unmeasured++;
        else out->warn++;
    }
}

const DossierComplianceRow *lab_compliance_row(const LabCompliance *c, const char *dom) {
    for (int i = 0; i < c->n; i++)
        if (strstr(c->rows[i].domain, dom)) return &c->rows[i];
    return NULL;
}
