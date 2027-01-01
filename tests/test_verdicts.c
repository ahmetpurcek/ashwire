/* "False alarm" is remembered, narrowly (warden_verdicts.h), and doubtful alerts can be hidden. */
#include "app_config.h"
#include "siphon.h"
#include "storage.h"
#include "warden.h"
#include "warden_verdicts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_bad, g_told;
static void check(int ok, const char *what) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); g_bad += !ok; }
static void told(const IdsGuiAlert *a, uint64_t seq, void *u) { (void)a; (void)seq; (void)u; g_told++; }

static IdsGuiAlert *last(void) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    const int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS);
    int at = -1;
    for (int i = 0; i < n; i++) if (at < 0 || a[i].alert_seq > a[at].alert_seq) at = i;
    return at < 0 ? NULL : &a[at];
}
/* As an agent or a probe reports it: every call is a new alert. */
static IdsGuiAlert *raise(const char *sig, const char *src, const char *dst, const char *sev, int conf) {
    IdsGuiAlert a = {0};
    snprintf(a.sig_name, sizeof(a.sig_name), "%s", sig);
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", src);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", dst);
    snprintf(a.severity, sizeof(a.severity), "%s", sev);
    snprintf(a.description, sizeof(a.description), "test %d", rand());
    a.confidence = (uint8_t)conf;
    ids_ingest_remote_alert(&a);
    return last();
}
static int open_now(void) { IdsOpenAlerts o; ids_get_open_alerts(&o); return o.total; }

int main(void) {
    char dir[] = "/tmp/ashwire-verdict-XXXXXX", cmd[80];
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    setenv("HOME", dir, 1);
    storage_init();
    full_monitor_init();
    ids_init();
    ids_add_alert_listener(told, NULL);

    const char *tv = "192.168.50.62";
    IdsGuiAlert *a = raise("Regular Calls", tv, "203.0.113.5", "MEDIUM", 60);
    check(a && a->status == 0 && open_now() == 1 && g_told == 1, "an alert is shown, counted and passed on");
    ids_set_alert_status_by_seq(a->alert_seq, IDS_ALERT_STATUS_FALSEPOS);
    a = raise("Regular Calls", tv, "203.0.113.9", "MEDIUM", 60);
    check(a->status == IDS_ALERT_STATUS_FALSEPOS && open_now() == 0 && g_told == 1, "called a false alarm, the same one comes in closed: not counted, passed on to nobody");
    check(strstr(a->fp_reason, "you called") != NULL, "and says why");
    a = raise("Regular Calls", tv, "203.0.113.9", "HIGH", 80);
    check(a->status == 0 && g_told == 2, "the same but worse is shown");
    a = raise("Regular Calls", "192.168.50.63", "203.0.113.9", "MEDIUM", 60);
    check(a->status == 0, "the same of another device is shown");
    a = raise("Port Scan", tv, "192.168.50.1", "MEDIUM", 60);
    check(a->status == 0, "another alert of the same device is shown");

    const int rows = open_now(), heard = g_told;
    raise("Port Scan", tv, "192.168.50.2", "MEDIUM", 60);
    check(open_now() == rows && g_told == heard + 1, "what goes on counts in the open alert; the automatic responses hear of it all the same");
    raise("Port Scan", tv, "192.168.50.2", "HIGH", 60);
    check(open_now() == rows + 1, "worse, it is a new one");
    Verdict v[4];
    check(verdicts_list(v, 4) == 1 && v[0].held == 1 && !strcmp(v[0].who, tv), "one verdict, used once");
    verdicts_reset();
    verdicts_load();
    check(raise("Regular Calls", tv, "203.0.113.9", "MEDIUM", 60)->status == IDS_ALERT_STATUS_FALSEPOS, "it is known after a restart");
    a = last();
    ids_set_alert_status_by_seq(a->alert_seq, IDS_ALERT_STATUS_NEW);
    check(raise("Regular Calls", tv, "203.0.113.9", "MEDIUM", 60)->status == 0 && verdicts_list(v, 4) == 0, "taken back, it is shown again");

    ids_purge_alerts();
    raise("Odd Name", tv, "203.0.113.9", "LOW", 20);
    raise("Something Bad", tv, "203.0.113.9", "HIGH", 30);
    raise("Something Sure", tv, "203.0.113.9", "LOW", 70);
    check(open_now() == 3, "doubtful alerts count as long as nobody hides them");
    ids_hide_doubtful(1);
    IdsOpenAlerts o;
    ids_get_open_alerts(&o);
    check(o.total == 2 && o.hidden == 1, "hidden, only the doubtful one is gone; high ones stay whatever their evidence");
    check(ash_settings_get_int(IDS_HIDE_DOUBTFUL, 0) == 1, "the choice is kept");
    ids_hide_doubtful(0);
    check(open_now() == 3, "and can be undone: nothing was deleted");

    ids_cleanup(); full_monitor_cleanup(); storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) g_bad++;
    printf("test_verdicts: %s\n", g_bad ? "FAILED" : "all passed");
    return g_bad != 0;
}
