/*
 * test_guard.c — What the automatic response may touch, and what the packet thread may wait for.
 *   1) alerts are stored by a thread of their own: a database that is busy stops nobody
 *   2) servers that others depend on are recognised, slowly, and remembered
 *   3) AEGIS spares them, asks with a warning, and fires for exact alert names
 */
#include "aegis.h"
#include "app_config.h"
#include "platform.h"
#include "storage.h"
#include "warden.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static char g_dir[] = "/tmp/ashwire-guard-XXXXXX";

static double mono(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void alert(const char *sig, const char *sev, const char *src, const char *dst) {
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "%s", sig);
    snprintf(a.severity, sizeof(a.severity), "%s", sev);
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", src);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", dst);
    snprintf(a.description, sizeof(a.description), "for the test");
    a.score = 0.8;
    a.confidence = 90;
    assert(ids_ingest_remote_alert(&a) >= 0);
}

static int stored(const char *sig, int status) {
    static StorageAlertRecord r[IDS_MAX_GUI_ALERTS];
    int n = storage_load_alerts(1, NULL, r, IDS_MAX_GUI_ALERTS), hits = 0;
    for (int i = 0; i < n; i++) hits += !strcmp(r[i].sig_name, sig) && (status < 0 || r[i].status == status);
    return hits;
}

/* ---- 1 */
static void test_writer(void) {
    void *so = dlopen("libsqlite3.so.0", RTLD_NOW);
    assert(so);
    int (*open_)(const char *, void **) = (int (*)(const char *, void **))dlsym(so, "sqlite3_open");
    int (*exec_)(void *, const char *, void *, void *, void *) = (int (*)(void *, const char *, void *, void *, void *))dlsym(so, "sqlite3_exec");
    int (*close_)(void *) = (int (*)(void *))dlsym(so, "sqlite3_close");
    char path[128];
    snprintf(path, sizeof(path), "%s/guard.db", g_dir);
    void *other = NULL;
    assert(open_(path, &other) == 0);

    assert(ids_writer_start() == 0);
    assert(exec_(other, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == 0);      /* somebody else writes */
    const double t0 = mono();
    for (int i = 0; i < 200; i++) {
        char ip[20];
        snprintf(ip, sizeof(ip), "192.168.50.%d", 20 + i);
        alert("Busy Disk", "MEDIUM", ip, "192.168.50.9");
    }
    const double took = mono() - t0;
    printf("  200 alerts while the database is locked: %.1f ms\n", took * 1000);
    assert(took < 0.5);
    usleep(300000);
    assert(exec_(other, "COMMIT;", NULL, NULL, NULL) == 0);

    /* Judged the moment it appears: the verdict must reach the disk, too. */
    alert("Judged At Once", "HIGH", "192.168.50.44", "192.168.50.9");
    assert(ids_set_alert_status_by_seq(ids_alert_seq(), IDS_ALERT_STATUS_FALSEPOS) == 1);
    assert(stored("Judged At Once", IDS_ALERT_STATUS_FALSEPOS) == 1);
    /* Deleted the moment it appears: it must not come back with the next start. */
    alert("Deleted At Once", "HIGH", "192.168.50.45", "192.168.50.9");
    assert(ids_remove_alert_by_seq(ids_alert_seq()) == 1);
    ids_writer_flush();
    assert(stored("Deleted At Once", -1) == 0);
    assert(stored("Busy Disk", -1) == 200);
    ids_purge_alerts();
    assert(stored("Busy Disk", -1) == 0);

    /* What waits when the program ends is still written. */
    for (int i = 0; i < 50; i++) alert("Last Words", "LOW", "192.168.50.46", "192.168.50.9");
    ids_cleanup();
    assert(stored("Last Words", -1) >= 1);
    close_(other);
    printf("  [OK] 1. alerts are stored without holding anybody up, and none is lost\n");
}

/* ---- 2 */
static double g_t = 1767000000.0;

static void dns_answer(const char *server, const char *client) {
    static const uint8_t dns[] = {0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
                                  0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7};
    uint8_t f[42 + sizeof(dns)] = {2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45};
    f[17] = (uint8_t)(sizeof(f) - 14);
    f[22] = 64; f[23] = 17;
    inet_pton(AF_INET, server, f + 26);
    inet_pton(AF_INET, client, f + 30);
    f[35] = 53; f[36] = 0xc0; f[39] = (uint8_t)(8 + sizeof(dns));
    memcpy(f + 42, dns, sizeof(dns));
    PacketRecord p;
    memset(&p, 0, sizeof(p));
    p.length = (int)sizeof(f);
    ids_set_virtual_clock(g_t);
    ids_process_packet_raw(&p, f, (int)sizeof(f));
}

static void start(void) {
    ids_init();
    ids_set_network_range("192.168.50.0/24");
    ids_scope_set_allow_all(1);
    ids_restore_from_storage(1);
}

static void test_servers(void) {
    char role[100];
    start();
    for (int i = 0; i < 20; i++, g_t += 600) {
        dns_answer("192.168.50.10", "192.168.50.41");      /* serves four */
        dns_answer("192.168.50.10", "192.168.50.42");
        dns_answer("192.168.50.10", "192.168.50.43");
        dns_answer("192.168.50.10", "192.168.50.44");
        dns_answer("192.168.50.66", "192.168.50.41");      /* serves one */
        dns_answer("203.0.113.53", "192.168.50.41");       /* not ours to protect */
        dns_answer("203.0.113.53", "192.168.50.42");
        dns_answer("203.0.113.53", "192.168.50.43");
        if (i == 3) assert(!ids_infra_role("192.168.50.10", role, sizeof(role)));      /* half an hour is not enough */
    }
    for (int i = 0; i < 5; i++) {                          /* many, but only since a minute */
        char ip[20];
        snprintf(ip, sizeof(ip), "192.168.50.%d", 100 + i);
        dns_answer("192.168.50.67", ip);
    }
    assert(ids_infra_role("192.168.50.10", role, sizeof(role)) && strstr(role, "DNS"));
    assert(!ids_infra_role("192.168.50.66", role, sizeof(role)));
    assert(!ids_infra_role("192.168.50.67", role, sizeof(role)));
    assert(!ids_infra_role("203.0.113.53", role, sizeof(role)));
    ids_set_virtual_clock(0);

    /* A restart does not make it forget, another network does. */
    ids_save_changed_rows();
    ids_cleanup();
    start();
    assert(ids_infra_role("192.168.50.10", role, sizeof(role)));
    ids_set_network_range("10.9.0.0/24");
    assert(!ids_infra_role("192.168.50.10", role, sizeof(role)));
    ids_cleanup();
    storage_set_network_id("02:00:00:00:00:99");
    start();
    assert(!ids_infra_role("192.168.50.10", role, sizeof(role)));
    ids_cleanup();
    storage_set_network_id("02:00:00:00:00:fe");
    start();
    assert(ids_infra_role("192.168.50.10", role, sizeof(role)));
    printf("  [OK] 2. servers are recognised after an hour and remembered per network\n");
}

/* ---- 3 */
static int event_of(const char *ip, const char *sig, AegisEvent *out) {
    static AegisEvent e[AEGIS_MAX_EVENTS];
    for (int tries = 0; tries < 20; tries++) {             /* answered on a thread of its own */
        const int n = aegis_get_events(e, AEGIS_MAX_EVENTS);
        for (int i = 0; i < n; i++)
            if (!strcmp(e[i].target_ip, ip) && strstr(e[i].detail, sig)) { *out = e[i]; return 1; }
        usleep(25000);
    }
    return 0;
}

static void test_aegis(void) {
    char path[128];
    snprintf(path, sizeof(path), "%s/aegis.conf", g_dir);
    FILE *fp = fopen(path, "w");      /* written by the version before, with one rule of the user's own */
    assert(fp);
    fprintf(fp, "MODE|1\nRULE|1|1|0|3|60|0|10|1000|500|300|0|Port Scan & Brute Force Brake|Port,Scan,Brute,Flood,SYN\n"
                "RULE|2|1|0|3|60|0|1|0|0|300|0|Mine|Port,Scan\n");
    fclose(fp);
    aegis_init();
    AegisRule r[AEGIS_MAX_RULES];
    const int n = aegis_get_rules(r, AEGIS_MAX_RULES);
    assert(n == 2 && strstr(r[0].pattern, "=* Brute Force") && !strcmp(r[1].pattern, "Port,Scan"));
    assert(strlen(r[0].pattern) < sizeof(r[0].pattern) - 1);
    assert(aegis_delete_rule(2) == 1);

    AegisEvent e;
    aegis_set_mode(AEGIS_MODE_DRYRUN);
    alert("SSH Brute Force", "HIGH", "192.168.50.41", "192.168.50.9");
    assert(event_of("192.168.50.41", "SSH Brute Force", &e) && e.status == AEGIS_EV_SIMULATED);
    alert("SSH Brute Force", "HIGH", "192.168.50.10", "192.168.50.9");
    assert(event_of("192.168.50.10", "SSH Brute Force", &e) && e.status == AEGIS_EV_BLOCKED_SAFE && strstr(e.outcome, "DNS"));

    /* The sender of these is forged, or the victim. */
    alert("SYN Flood (DDoS)", "CRITICAL", "192.168.50.42", "192.168.50.9");
    alert("Post-Exploitation Backdoor Port Opened", "CRITICAL", "192.168.50.43", "192.168.50.9");
    alert("SYN Flood", "HIGH", "192.168.50.44", "192.168.50.9");
    assert(event_of("192.168.50.44", "SYN Flood", &e) && e.status == AEGIS_EV_SIMULATED);
    assert(!event_of("192.168.50.42", "", &e) && !event_of("192.168.50.43", "", &e));

    /* A person may decide otherwise, and is told what hangs on it. */
    aegis_set_mode(AEGIS_MODE_APPROVAL);
    alert("RDP Brute Force", "HIGH", "192.168.50.10", "192.168.50.9");
    assert(event_of("192.168.50.10", "RDP Brute Force", &e) && e.status == AEGIS_EV_PENDING && strstr(e.detail, "Careful") && strstr(e.detail, "DNS"));
    aegis_set_mode(AEGIS_MODE_OFF);
    aegis_cleanup();
    printf("  [OK] 3. AEGIS fires for exact names and spares what others depend on\n");
}

int main(void) {
    char cmd[80], db[128];
    assert(mkdtemp(g_dir));
    ash_set_config_dir(g_dir);
    ash_set_data_dir(g_dir);
    setenv("HOME", g_dir, 1);
    platform_init();
    printf("=== test_guard ===\n");
    snprintf(db, sizeof(db), "%s/guard.db", g_dir);
    assert(storage_init_path(db) == 0);
    storage_set_network_id("02:00:00:00:00:fe");
    ids_init();
    test_writer();
    test_servers();
    test_aegis();
    ids_cleanup();
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) return 1;
    printf("=== test_guard: all passed ===\n");
    return 0;
}
