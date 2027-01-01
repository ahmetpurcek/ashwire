/*
 * test_log_import.c — The logs of Suricata (EVE) and Zeek, as these tools write them: followed
 * over rotation and restart, in every format, and with what does not belong into a log.
 */
#include "app_config.h"
#include "log_import.h"
#include "platform.h"
#include "storage.h"
#include "warden.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_dir[] = "/tmp/ashwire-logs-XXXXXX";

static const char *in(const char *name) {
    static char p[4][160];
    static int i;
    i = (i + 1) % 4;
    snprintf(p[i], sizeof(p[i]), "%s/%s", g_dir, name);
    return p[i];
}

static void put(const char *name, const char *mode, const char *text) {
    FILE *f = fopen(in(name), mode);
    assert(f);
    fputs(text, f);
    fclose(f);
}

static const char *when(int ago) {
    static char t[64];
    const time_t x = time(NULL) - ago + 3 * 3600;      /* as local time of a place with +0300 */
    struct tm tm;
    gmtime_r(&x, &tm);
    strftime(t, sizeof(t), "%Y-%m-%dT%H:%M:%S.123456+0300", &tm);
    return t;
}

static void eve(const char *mode, const char *sig, int level, const char *src, const char *more, int ago) {
    char l[1200];
    snprintf(l, sizeof(l),
             "{\"timestamp\":\"%s\",\"flow_id\":1676750115612680,\"in_iface\":\"eth0\",\"event_type\":\"alert\",\"src_ip\":\"%s\",\"src_port\":49152,\"dest_ip\":\"203.0.113.9\",\"dest_port\":80,"
             "\"proto\":\"TCP\",\"alert\":{\"action\":\"allowed\",\"gid\":1,\"signature_id\":2024897,\"rev\":1,\"signature\":\"%s\",\"category\":\"A Network Trojan was detected\",\"severity\":%d%s},"
             "\"app_proto\":\"http\"}\n", when(ago), src, sig, level, more);
    put("eve.json", mode, l);
}

static int alert(const char *sig, IdsGuiAlert *out) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS), hits = 0;
    for (int i = 0; i < n; i++) if (!strcmp(a[i].sig_name, sig)) { hits++; if (out) *out = a[i]; }
    return hits;
}

static LogSource source(const char *path) {
    LogSource l[LOG_IMPORT_MAX];
    const int n = log_import_list(l, LOG_IMPORT_MAX);
    for (int i = 0; i < n; i++) if (!strcmp(l[i].path, path)) return l[i];
    return (LogSource){.ok = -1};
}

int main(void) {
    char err[200], cmd[80], db[160];
    IdsGuiAlert a;
    assert(mkdtemp(g_dir));
    ash_set_config_dir(g_dir);
    ash_set_data_dir(g_dir);
    platform_init();
    snprintf(db, sizeof(db), "%s", in("t.db"));
    assert(storage_init_path(db) == 0);
    ids_init();
    printf("=== test_log_import ===\n");

    /* ---- Suricata */
    eve("w", "ET OLD NEWS", 1, "192.168.50.41", "", 5);
    assert(log_import_add(LOG_SURICATA, "edge", in("eve.json"), 0, err, sizeof(err)) == 0);
    log_import_poll();
    assert(alert("ET OLD NEWS", NULL) == 0);                                       /* was there before */
    eve("a", "ET MALWARE Something CnC", 1, "192.168.50.41", ",\"metadata\":{\"confidence\":[\"High\"],\"mitre_tactic_name\":[\"Command_And_Control\"],\"mitre_technique_id\":[\"T1071\"]}", 5);
    eve("a", "ET INFO Small thing", 3, "192.168.50.42", "", 5);
    eve("a", "ET HISTORY", 1, "192.168.50.43", "", 7200);                          /* two hours old */
    put("eve.json", "a", "{\"event_type\":\"stats\",\"x\":1}\nnot json at all \"event_type\":\"alert\"\n{\"event_type\":\"alert\",\"src_ip\":\"nonsense\",\"alert\":{\"signature\":\"BAD ADDRESS\"}}\n");
    log_import_poll();
    assert(alert("ET MALWARE Something CnC", &a) == 1 && !strcmp(a.severity, "HIGH") && a.confidence == 80 && !strcmp(a.mitre_id, "T1071") && !strcasecmp(a.mitre_tactic, "Command and Control"));
    assert(!strcmp(a.src_ip, "192.168.50.41") && !strcmp(a.dst_ip, "203.0.113.9") && a.dst_port == 80 && !strcmp(a.sensor_id, "suricata:edge") && strstr(a.description, "2024897"));
    assert(alert("ET INFO Small thing", &a) == 1 && !strcmp(a.severity, "LOW"));
    assert(alert("ET HISTORY", NULL) == 0 && alert("BAD ADDRESS", NULL) == 0);
    LogSource l = source(in("eve.json"));
    assert(l.ok == 1 && l.alerts == 2 && l.broken == 2);
    for (int i = 0; i < 50; i++) eve("a", "ET INFO Small thing", 3, "192.168.50.42", "", 1);
    log_import_poll();
    assert(alert("ET INFO Small thing", NULL) == 1 && source(in("eve.json")).repeats == 50);
    /* the answer gave it away; the rule says who attacks whom */
    eve("a", "ET ATTACK_RESPONSE id", 2, "192.168.50.80", ",\"source\":{\"ip\":\"203.0.113.9\",\"port\":80},\"target\":{\"ip\":\"192.168.50.80\",\"port\":49152}", 1);
    log_import_poll();
    assert(alert("ET ATTACK_RESPONSE id", &a) == 1 && !strcmp(a.src_ip, "203.0.113.9") && !strcmp(a.dst_ip, "192.168.50.80"));
    printf("  [OK] 1. alerts of Suricata, with their severity, certainty and technique\n");

    /* ---- rotation: what is written between the last look and the change must not be lost */
    eve("a", "ET LAST LINE", 2, "192.168.50.41", "", 1);
    assert(rename(in("eve.json"), in("eve.json.1")) == 0);
    eve("w", "ET FIRST LINE", 2, "192.168.50.41", "", 1);
    log_import_poll();
    assert(alert("ET LAST LINE", NULL) == 1 && alert("ET FIRST LINE", NULL) == 1);
    put("eve.json", "w", "");                                                      /* copytruncate */
    log_import_poll();
    eve("a", "ET AFTER CUT", 2, "192.168.50.41", "", 1);
    log_import_poll();
    assert(alert("ET AFTER CUT", NULL) == 1);
    /* half a line now, the rest later */
    put("eve.json", "a", "{\"event_type\":\"alert\",\"src_ip\":\"192.168.50.41\",\"dest_ip\":\"203.0.113.9\",\"alert\":{\"sev");
    log_import_poll();
    assert(alert("ET TWO HALVES", NULL) == 0);
    put("eve.json", "a", "erity\":2,\"signature\":\"ET TWO HALVES\"}}\n");
    log_import_poll();
    assert(alert("ET TWO HALVES", NULL) == 1);
    /* a line without an end, longer than all memory we give it */
    char *big = malloc(700001);
    memset(big, 'x', 700000);
    big[700000] = 0;
    put("eve.json", "a", big);
    log_import_poll();
    free(big);
    put("eve.json", "a", "\n");
    eve("a", "ET AFTER THE LONG ONE", 2, "192.168.50.41", "", 1);
    log_import_poll();
    assert(alert("ET AFTER THE LONG ONE", NULL) == 1);
    printf("  [OK] 2. nothing is lost or read twice when the file changes\n");

    /* ---- a restart */
    log_import_init();
    log_import_cleanup();
    eve("a", "ET WHILE AWAY", 2, "192.168.50.41", "", 1);
    log_import_init();
    for (int i = 0; i < 40 && !alert("ET WHILE AWAY", NULL); i++) platform_sleep_ms(50);
    assert(alert("ET WHILE AWAY", NULL) == 1 && alert("ET AFTER THE LONG ONE", NULL) == 1 && !strcmp(source(in("eve.json")).name, "edge"));
    log_import_cleanup();
    printf("  [OK] 3. after a restart it goes on where it was\n");

    /* ---- Zeek */
    char line[600];
    assert(mkdir(in("current"), 0755) == 0);
    log_import_init();
    log_import_cleanup();
    assert(log_import_add(LOG_ZEEK, "core", in("current/"), 1, err, sizeof(err)) == 0);
    log_import_poll();
    assert(source(in("current")).ok == 1 && strstr(source(in("current")).status, "Waits"));
    put("current/notice.log", "w", "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tnotice\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tnote\tmsg\tsub\tsrc\tdst\tp\n#types\ttime\tstring\n");
    snprintf(line, sizeof(line), "%ld.5\t-\t-\t-\t-\t-\tScan::Port_Scan\t192.168.50.66 scanned 15 ports\tlocal\t192.168.50.66\t192.168.50.80\t-\n"
                                 "%ld.6\tCx\t192.168.50.66\t40000\t192.168.50.80\t22\tSSH::Password_Guessing\tguessing passwords\t-\t192.168.50.66\t-\t-\n"
                                 "%ld.7\t-\t-\t-\t-\t-\tCaptureLoss::Too_Much_Loss\tlost\t-\t-\t-\t-\n", (long)time(NULL), (long)time(NULL), (long)time(NULL));
    put("current/notice.log", "a", line);
    snprintf(line, sizeof(line), "{\"ts\":%ld.1,\"id.orig_h\":\"192.168.50.41\",\"id.orig_p\":50000,\"id.resp_h\":\"198.51.100.7\",\"id.resp_p\":443,\"proto\":\"tcp\",\"orig_bytes\":1200,\"resp_bytes\":90000,\"orig_pkts\":12,\"resp_pkts\":70}\n", (long)time(NULL));
    put("current/conn.log", "w", line);
    log_import_poll();
    assert(alert("Port Scan (Zeek)", &a) == 1 && !strcmp(a.src_ip, "192.168.50.66") && !strcmp(a.dst_ip, "192.168.50.80") && !strcmp(a.mitre_id, "T1046") && !strcmp(a.sensor_id, "zeek:core"));
    assert(alert("Password Guessing (Zeek)", &a) == 1 && !strcmp(a.severity, "HIGH") && !strcmp(a.dst_ip, "192.168.50.80") && a.dst_port == 22);
    assert(alert("Too Much Loss (Zeek)", NULL) == 0);
    l = source(in("current"));
    assert(l.ok == 1 && !l.status[0] && l.connections == 1 && l.alerts == 2);
    /* the next hour: the folder gets new files, now with JSON */
    assert(rename(in("current/notice.log"), in("notice.old")) == 0);
    snprintf(line, sizeof(line), "{\"ts\":\"%s\",\"note\":\"HTTP::SQL_Injection_Attacker\",\"msg\":\"An SQL injection attacker was discovered!\",\"src\":\"198.51.100.66\",\"dst\":\"192.168.50.80\"}\n", when(1));
    put("current/notice.log", "w", line);
    log_import_poll();
    assert(alert("SQL Injection Attacker (Zeek)", &a) == 1 && !strcmp(a.src_ip, "198.51.100.66"));
    printf("  [OK] 4. notices and connections of Zeek, plain and JSON\n");

    /* ---- what is no log */
    log_import_cleanup();
    log_import_init();
    assert(source(in("eve.json")).ok >= 0 && source(in("current")).ok >= 0);
    assert(mkfifo(in("pipe"), 0600) == 0);
    assert(log_import_add(LOG_SURICATA, "", in("pipe"), 0, err, sizeof(err)) == -1 && strstr(err, "not a file"));
    assert(log_import_add(LOG_SURICATA, "", in("missing"), 0, err, sizeof(err)) == -1 && strstr(err, "no such file"));
    assert(log_import_add(LOG_SURICATA, "", "eve.json", 0, err, sizeof(err)) == -1);
    assert(log_import_add(LOG_ZEEK, "", in("nowhere"), 0, err, sizeof(err)) == -1);
    if (getuid() != 0) {
        put("secret.json", "w", "{}\n");
        assert(chmod(in("secret.json"), 0) == 0);
        assert(log_import_add(LOG_SURICATA, "", in("secret.json"), 0, err, sizeof(err)) == -1 && strstr(err, "may not read"));
    }
    assert(unlink(in("eve.json")) == 0 && mkfifo(in("eve.json"), 0600) == 0);      /* changed under its name */
    log_import_poll();
    log_import_poll();
    assert(source(in("eve.json")).ok == 0);
    assert(log_import_remove(in("eve.json")) == 1 && log_import_remove(in("eve.json")) == 0);
    log_import_cleanup();
    log_import_init();
    assert(source(in("eve.json")).ok == -1 && source(in("current")).ok >= 0);
    log_import_cleanup();
    printf("  [OK] 5. pipes, missing and forbidden files are refused in words\n");

    ids_cleanup();
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) return 1;
    printf("=== test_log_import: all passed ===\n");
    return 0;
}
