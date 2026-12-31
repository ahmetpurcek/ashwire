#include "storage.h"
#include "demo.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    platform_init();
    assert(storage_init_path(":memory:") == 0);
    assert(storage_is_ready() == 1);

    /* Device upsert & IP history */
    int is_new = storage_upsert_device("00:11:32:AA:BB:CC", "10.42.0.15",
                                       "nas-01", "Synology", "Linux", "NAS", 1700000000);
    assert(is_new == 1);
    int is_new2 = storage_upsert_device("00:11:32:AA:BB:CC", "10.42.0.16",
                                        "nas-01", "Synology", "Linux", "NAS", 1700000100);
    assert(is_new2 == 0);
    assert(storage_get_device_first_seen("00:11:32:AA:BB:CC") == 1700000000);

    /* Alerts & triage */
    assert(storage_save_alert(1700000200, "SQLi Test", "10.42.0.199", "10.42.0.10",
                              50000, 80, "CRITICAL", 0.95, 95, 0, "", "", "desc") == 0);
    assert(storage_update_alert_triage("SQLi Test", "10.42.0.199", 2, "Confirmed") == 0);

    /* SONAR scan & diff */
    StoragePortEntry p1[1] = {{22, "tcp", "ssh", "OpenSSH", "9.6p1", 1}};
    StorageSonarDiff d1;
    assert(storage_save_sonar_scan("10.42.0.10", "Linux", p1, 1, 1, &d1) == 0);
    assert(d1.prev_scan_exists == 0);

    StoragePortEntry p2[2] = {
        {22, "tcp", "ssh", "OpenSSH", "9.6p1", 1},
        {8080, "tcp", "http", "Jenkins", "2.440", 2}
    };
    StorageSonarDiff d2;
    assert(storage_save_sonar_scan("10.42.0.10", "Linux", p2, 2, 3, &d2) == 0);
    assert(d2.prev_scan_exists == 1);
    assert(d2.new_open_ports == 1);
    assert(d2.new_ports_list[0] == 8080);
    assert(d2.new_cves == 2);

    /* ARBITER rules persistence */
    assert(storage_save_arbiter_rule("10.42.0.50", "ads.example.com", 2) == 0);
    StorageArbiterRule rlist[8];
    assert(storage_load_arbiter_rules(rlist, 8) == 1);
    assert(strcmp(rlist[0].domain, "ads.example.com") == 0);
    assert(storage_delete_arbiter_rule("10.42.0.50", "ads.example.com") == 0);
    assert(storage_load_arbiter_rules(rlist, 8) == 0);

    /* Risk snapshots */
    assert(storage_record_risk_snapshot("D", 62.5f, 3, 5, 10) == 0);
    StorageRiskPoint pts[8];
    assert(storage_load_risk_snapshots(pts, 8) == 1);
    assert(strcmp(pts[0].grade, "D") == 0);
    /* hourly entries of one day do not push the days before off the list */
    for (int i = 0; i < 6; i++) assert(storage_record_risk_snapshot("C", 40.0f, 1, 1, 10) == 0);
    assert(storage_load_risk_snapshots(pts, 8) == 7);

    /* Backup test */
    const char *bk = "/tmp/ashwire_test_backup.db";
    unlink(bk);
    assert(storage_backup_to(bk) == 0);
    assert(access(bk, R_OK) == 0);
    unlink(bk);

    StorageStats st;
    storage_get_stats(&st);
    assert(st.ready == 1 && st.in_memory == 1 && st.device_count == 1 && st.scan_count == 2);

    storage_cleanup();
    platform_cleanup();
    printf("[PASS] test_storage\n");
    return 0;
}
