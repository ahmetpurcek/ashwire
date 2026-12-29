/*
 * Endpoint agents: identity, honesty of the reported data, loss of an agent.
 * Mock agents speak the real protocol (TLS + HMAC, JSON lines) over loopback.
 */
#include "lab.h"
#include "lab_client.h"
#include "lab_traffic.h"

#include "../../agent/core/agent_bytes.h"
#include "agent_server.h"
#include "platform.h"
#include "scope_manager.h"
#include "siphon_replay.h"
#include "threat_intel.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define PORT  19451
#define TOKEN "lab-only-shared-token"

static AgentHostInfo g_a[AGENT_MAX_HOSTS];
static IdsGuiAlert   g_all[IDS_MAX_GUI_ALERTS];

static int events(void) {
    AgentServerStats s;
    agent_server_get_stats(&s);
    return (int)s.events_rx;
}
/* Send and wait until the server has counted it. */
static void tell(LabAgent *a, const char *json) {
    int before = events();
    lab_agent_send(a, json);
    LAB_WAIT(events() > before, 3000);
    platform_sleep_ms(30);
}
static int connected(void) {
    AgentServerStats s;
    agent_server_get_stats(&s);
    return s.connected_agents;
}
static const char *ip_of(const char *host) {
    int n = agent_server_get_agents(g_a, AGENT_MAX_HOSTS);
    for (int i = 0; i < n; i++)
        if (!strcmp(g_a[i].hostname, host)) return g_a[i].ip;
    return "(none)";
}

static const char *id_of(const char *ip) {
    int n = agent_server_get_agents(g_a, AGENT_MAX_HOSTS);
    for (int i = 0; i < n; i++)
        if (!strcmp(g_a[i].ip, ip)) return g_a[i].agent_id;
    return "";
}

/* Let `sec` engine seconds pass; every half minute `n` machines put a frame on
 * the wire: op 1 = they ask for the gateway (awake), 2 = they only answer. */
static ScanResults g_net;
static void pass(int sec, int op, const char *const *ips, int n) {
    for (int t = 0; t < sec; t += 30) {
        LabCap *c = lab_cap_new((double)time(NULL), 5);
        for (int i = 0; i < n; i++)
            for (int d = 0; d < g_net.device_count; d++)
                if (!strcmp(g_net.devices[d].ip, ips[i]))
                    lab_arp(c, (double)time(NULL), op, g_net.devices[d].mac, ips[i], lab_office[H_GW].mac, lab_office[H_GW].ip);
        char path[320];
        SiphonReplayStats st;
        lab_path(path, sizeof(path), "arp.pcap");
        lab_cap_write(c, path);
        if (n) siphon_replay_file(path, 0, 1, &st);
        lab_engine_advance(30);
    }
}
static int quiet_alerts(const char *ip, IdsGuiAlert *out) {
    int n = ids_get_alerts_snapshot(g_all, IDS_MAX_GUI_ALERTS), c = 0;
    for (int i = 0; i < n; i++)
        if (strstr(g_all[i].sig_name, "Agent Stopped") && (!ip || !strcmp(g_all[i].src_ip, ip))) { c++; if (out) *out = g_all[i]; }
    return c;
}

/* What a running agent does: a heartbeat every second. */
static _Atomic int g_beat;
static void *beat(void *arg) {
    while (g_beat) {
        lab_agent_send((LabAgent *)arg, "{\"type\":\"heartbeat\",\"conns\":1,\"listeners\":1}");
        platform_sleep_ms(1000);
    }
    return NULL;
}

/* The agent's own arithmetic: the server adds up what it is told. */
static AgentConn g_known[4], g_now[4];
static int g_known_n;
static uint64_t reported_bytes(int first, uint64_t least, uint64_t total, int *told) {
    memset(g_now, 0, sizeof(g_now));
    snprintf(g_now[0].dst_ip, sizeof(g_now[0].dst_ip), "198.18.9.9");
    g_now[0].proto = 6; g_now[0].src_port = 40000; g_now[0].dst_port = 443; g_now[0].pid = 77;
    g_now[0].tx_bytes = total;
    ConnBytes due;
    *told = conn_bytes_due(g_known, g_known_n, first, least, &g_now[0], &due);
    g_known_n = conn_bytes_keep(g_known, g_known_n, g_now, 1, 1);
    return *told ? due.tx : 0;
}

static void t_bytes_once(void) {
    const uint64_t mb = 1024 * 1024;
    int r;
    uint64_t sum = 0;
    LAB_CHECK(reported_bytes(1, CONN_REPORT_ALL, 900 * mb, &r) == 0 && r, "a connection older than the agent is listed, its old bytes are not");
    sum += reported_bytes(0, CONN_REPORT_BUSY, 900 * mb + 40000, &r);
    LAB_CHECK(!r, "40 KB more is not worth a message yet");
    sum += reported_bytes(0, CONN_REPORT_BUSY, 900 * mb + 80000, &r);
    LAB_CHECK(r && sum == 80000, "80 KB is (%llu)", (unsigned long long)sum);
    sum += reported_bytes(0, CONN_REPORT_NEW, 903 * mb, &r);
    LAB_CHECK(!r, "nothing is written down for it while the server is away");
    sum += reported_bytes(0, CONN_REPORT_ALL, 0, &r);
    LAB_CHECK(r && sum == 80000, "a login while the kernel gives no numbers adds nothing");
    sum += reported_bytes(0, CONN_REPORT_ALL, 904 * mb, &r);
    sum += reported_bytes(0, CONN_REPORT_ALL, 904 * mb, &r);
    LAB_CHECK(r && sum == 4 * mb, "after three logins the server knows 4 MB (%.1f)", (double)sum / (double)mb);
    LAB_CHECK(reported_bytes(0, CONN_REPORT_BUSY, 5000, &r) == 5000 && r, "a new connection on the same ports starts from zero");

    /* The line breaks after the first of two entries. */
    AgentConn cur[2] = {g_known[0], g_known[0]};
    cur[1].src_port = 40001; cur[1].tx_bytes = 300;
    g_known[1] = cur[1]; g_known_n = 2;
    cur[0].tx_bytes = 700000; cur[1].tx_bytes = 800000;
    g_known_n = conn_bytes_keep(g_known, g_known_n, cur, 2, 1);
    LAB_CHECK(g_known_n == 2 && g_known[0].tx_bytes == 700000 && g_known[1].tx_bytes == 300,
              "a broken line forgets only what was not sent");
}

int main(void) {
    static ScanResults scan;
    lab_isolate("lab_agents");
    lab_boot("every byte once", t_bytes_once, 0);
    lab_engine_start();
    lab_office_scan(&scan, H_COUNT);
    lab_engine_set_devices(&scan);
    LAB_CHECK(agent_server_start("127.0.0.1", PORT, TOKEN) == 0, "agent listener started");

    const LabHost *l1 = &lab_office[H_LAPTOP1], *l2 = &lab_office[H_LAPTOP2];
    LabAgentId id1 = {l1->hostname, "macos", l1->ip, l1->mac};
    LabAgentId id2 = {l2->hostname, "windows", l2->ip, l2->mac};

    lab_section("authentication and normal operation");
    LAB_CHECK(lab_agent_connect(PORT, "wrong-token", &id1) == NULL, "wrong token refused");
    LabAgent *a1 = lab_agent_connect(PORT, TOKEN, &id1);
    LabAgent *a2 = lab_agent_connect(PORT, TOKEN, &id2);
    if (!LAB_CHECK(a1 && a2, "two agents connected")) return lab_finish();
    LAB_CHECK(connected() == 2 && !strcmp(ip_of(l1->hostname), l1->ip) && !strcmp(ip_of(l2->hostname), l2->ip),
              "both listed with their own address");
    tell(a1, "{\"type\":\"exec\",\"pid\":501,\"ppid\":1,\"proc\":\"Safari\",\"pproc\":\"launchd\",\"user\":\"ayse\","
             "\"exe\":\"/Applications/Safari.app/Contents/MacOS/Safari\",\"cmdline\":\"Safari\"}");
    LAB_CHECK(lab_alert_count(NULL) == 0, "ordinary process start raises nothing");
    tell(a2, "{\"type\":\"exec\",\"pid\":4242,\"ppid\":880,\"proc\":\"powershell.exe\",\"pproc\":\"winword.exe\",\"user\":\"mert\","
             "\"exe\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"cmdline\":\"powershell -enc SQBFAFgA\"}");
    IdsGuiAlert al;
    LAB_CHECK(lab_alert_find("Suspicious Process Tree", &al) >= 0 && !strcmp(al.src_ip, l2->ip),
              "Word starting encoded PowerShell is reported for %s", l2->ip);

    lab_section("legitimate software unpacked in a temp directory");
    int before = lab_alert_count(NULL);
    tell(a2, "{\"type\":\"exec\",\"pid\":5000,\"ppid\":4990,\"proc\":\"setup.exe\",\"pproc\":\"explorer.exe\",\"user\":\"mert\","
             "\"exe\":\"C:\\\\Users\\\\mert\\\\AppData\\\\Local\\\\Temp\\\\is-8F2K1.tmp\\\\setup.exe\",\"cmdline\":\"setup.exe /SILENT\"}");
    LAB_CHECK(lab_alert_count(NULL) == before, "an ordinary installer raises nothing");
    tell(a2, "{\"type\":\"conn\",\"src\":\"192.168.50.31\",\"sport\":50100,\"dst\":\"203.0.113.40\",\"dport\":443,\"proto\":6,"
             "\"state\":\"ESTAB\",\"proc\":\"setup.exe\",\"pid\":5000,\"ppid\":4990,\"pproc\":\"explorer.exe\",\"user\":\"mert\","
             "\"exe\":\"C:\\\\Users\\\\mert\\\\AppData\\\\Local\\\\Temp\\\\is-8F2K1.tmp\\\\setup.exe\"}");
    LAB_CHECK(lab_alert_find("Temp Program Contacted", &al) >= 0 && !strcmp(al.severity, "LOW") &&
              lab_alert_find("Suspicious Process Outbound", NULL) < 0, "its download is one LOW row: %s", al.description);
    static const struct { const char *what, *json; } bad_temp[] = {
        {"a document name with .exe behind it", "\"proc\":\"fatura.pdf.exe\",\"pproc\":\"explorer.exe\",\"exe\":\"C:\\\\Users\\\\mert\\\\AppData\\\\Local\\\\Temp\\\\fatura.pdf.exe\""},
        {"a Windows system name in Temp", "\"proc\":\"svchost.exe\",\"pproc\":\"explorer.exe\",\"exe\":\"C:\\\\Windows\\\\Temp\\\\svchost.exe\""},
        {"a program dropped by Word", "\"proc\":\"upd.exe\",\"pproc\":\"WINWORD.EXE\",\"exe\":\"C:\\\\Users\\\\mert\\\\AppData\\\\Local\\\\Temp\\\\upd.exe\""},
        {"a program in shared memory", "\"proc\":\"kworker\",\"pproc\":\"bash\",\"exe\":\"/dev/shm/kworker\""},
        {"a program dropped by the web server", "\"proc\":\"x\",\"pproc\":\"php-fpm\",\"exe\":\"/tmp/x\""},
    };
    for (unsigned i = 0; i < sizeof(bad_temp) / sizeof(bad_temp[0]); i++) {
        char js[512];
        AgentExecEvent ev[AGENT_MAX_EXEC_EVENTS];
        snprintf(js, sizeof(js), "{\"type\":\"exec\",\"pid\":%u,\"ppid\":7,\"user\":\"mert\",\"cmdline\":\"-\",%s}", 6000 + i, bad_temp[i].json);
        tell(a2, js);
        int n = agent_server_get_exec_events(ev, AGENT_MAX_EXEC_EVENTS), flagged = 0;
        for (int k = 0; k < n; k++) flagged |= ev[k].pid == 6000 + i && ev[k].suspicious;
        LAB_CHECK(flagged && lab_alert_find("Suspicious Process Execution", &al) >= 0, "still reported: %s", bad_temp[i].what);
    }

    lab_section("an agent may only speak for its own host");
    static const char feed[] = "198.51.100.200\n";
    threat_intel_parse_buffer(TI_FEED_FEODO, feed, sizeof(feed) - 1);
    tell(a1, "{\"type\":\"conn\",\"src\":\"192.168.50.80\",\"sport\":50000,\"dst\":\"198.51.100.200\",\"dport\":443,"
             "\"proto\":6,\"state\":\"ESTAB\",\"proc\":\"evil\",\"pid\":1,\"user\":\"x\",\"exe\":\"/usr/bin/evil\"}");
    LAB_CHECK(lab_alert_find("Threat Intel IP Match (Agent)", &al) >= 0 && !strcmp(al.src_ip, l1->ip),
              "agent on %s named the domain controller as source, the alert is filed against %s", l1->ip, al.src_ip);

    lab_section("an agent claims the address of another machine");
    LabAgentId liar = {"liar", "linux", "192.168.50.10", "02:00:00:00:09:01", .from = "192.168.50.77"};
    LabAgent *f = lab_add_address(1, "192.168.50.77") == 0 ? lab_agent_connect(PORT, TOKEN, &liar) : NULL;
    if (LAB_CHECK(f != NULL, "agent connected from 192.168.50.77 and says it is 192.168.50.10")) {
        LAB_CHECK(!strcmp(ip_of("liar"), "192.168.50.77"), "listed as %s", ip_of("liar"));
        tell(f, "{\"type\":\"heartbeat\",\"host\":\"liar\",\"ip\":\"192.168.50.10\",\"conns\":1,\"listeners\":1}");
        tell(f, "{\"type\":\"exec\",\"pid\":9,\"ppid\":8,\"proc\":\"sh\",\"pproc\":\"nginx\",\"user\":\"u\",\"exe\":\"/bin/sh\",\"cmdline\":\"sh\"}");
        int on_victim = 0, on_liar = 0, k = ids_get_alerts_snapshot(g_all, IDS_MAX_GUI_ALERTS);
        for (int i = 0; i < k; i++) {
            on_victim += !strcmp(g_all[i].src_ip, "192.168.50.10");
            on_liar += !strcmp(g_all[i].src_ip, "192.168.50.77");
        }
        LAB_CHECK(on_liar == 1 && on_victim == 0, "its alert is filed against 192.168.50.77 (%d), not 192.168.50.10 (%d)", on_liar, on_victim);
    }
    lab_agent_close(f);

    lab_section("the shared token alone is not an identity");
    LabAgentId none = {"no-id", "linux", "192.168.50.130", "02:00:00:00:03:01", .id = ""};
    LAB_CHECK(!lab_agent_connect(PORT, TOKEN, &none) && !strcmp(lab_agent_refusal(), "identity_required"),
              "agent without an identity refused (%s)", lab_agent_refusal());
    char stolen[48];
    snprintf(stolen, sizeof(stolen), "%s", id_of(l1->ip));
    LabAgentId thief = {l1->hostname, "macos", l1->ip, l1->mac, .id = stolen,
                        .key = "00000000000000000000000000000000000000000000000000000000000000ff"};
    LAB_CHECK(!lab_agent_connect(PORT, TOKEN, &thief) && !strcmp(lab_agent_refusal(), "identity_mismatch"),
              "somebody else with %s's id refused (%s)", l1->hostname, lab_agent_refusal());
    LAB_CHECK(lab_alert_find("Agent Identity Mismatch", &al) >= 0 && !strcmp(al.severity, "MEDIUM"),
              "and reported: %s", al.description);

    lab_section("two machines cloned from one image share a hostname");
    LabAgentId c1 = {"DESKTOP-CLONE", "windows", "192.168.50.101", "02:00:00:00:01:01"};
    LabAgentId c2 = {"DESKTOP-CLONE", "windows", "192.168.50.102", "02:00:00:00:01:02"};
    int base = connected();
    LabAgent *k1 = lab_agent_connect(PORT, TOKEN, &c1), *k2 = lab_agent_connect(PORT, TOKEN, &c2);
    LAB_CHECK(k1 && k2, "both clones authenticated on separate connections");
    LAB_CHECK(connected() == base + 2, "2 live connections, %d agents listed", connected() - base);
    if (k1) tell(k1, "{\"type\":\"exec\",\"pid\":9,\"ppid\":8,\"proc\":\"cmd.exe\",\"pproc\":\"excel.exe\",\"user\":\"u\","
                     "\"exe\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\",\"cmdline\":\"cmd /c whoami\"}");
    int found = 0, wrong = 0, n;
    n = ids_get_alerts_snapshot(g_all, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++) {
        if (!strstr(g_all[i].sig_name, "Process Tree")) continue;
        if (!strcmp(g_all[i].src_ip, c1.ip)) found = 1;
        if (!strcmp(g_all[i].src_ip, c2.ip)) wrong = 1;
    }
    LAB_CHECK(found && !wrong, "attack on clone 1 is reported for %s only", c1.ip);
    lab_agent_close(k1);
    lab_agent_close(k2);

    lab_section("the image already contained an agent identity");
    LabAgentId i1 = {"IMG-1", "windows", "192.168.50.111", "02:00:00:00:04:01", .id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    LabAgentId i2 = {"IMG-2", "windows", "192.168.50.112", "02:00:00:00:04:02", .id = i1.id};
    i1.key = i2.key = "1111111111111111111111111111111111111111111111111111111111111111";
    LabAgent *m1 = lab_agent_connect(PORT, TOKEN, &i1);
    pthread_t th;
    g_beat = 1;
    if (LAB_CHECK(m1 != NULL, "first machine online") && pthread_create(&th, NULL, beat, m1) == 0) {
        LAB_CHECK(!lab_agent_connect(PORT, TOKEN, &i2) && !strcmp(lab_agent_refusal(), "duplicate_identity"),
                  "second machine with the same id and key is told so (%s)", lab_agent_refusal());
        i2.id = i2.key = NULL;                       /* what agent/ does on that answer */
        LabAgent *m2 = lab_agent_connect(PORT, TOKEN, &i2);
        LAB_CHECK(m2 && !strcmp(ip_of("IMG-1"), i1.ip) && !strcmp(ip_of("IMG-2"), i2.ip), "with an identity of its own both are listed");
        lab_agent_close(m2);
        g_beat = 0;
        pthread_join(th, NULL);
        LabAgent *back = lab_agent_connect(PORT, TOKEN, &i1);   /* m1 is still open but silent */
        LAB_CHECK(back != NULL, "after a cut connection the same machine gets back in");
        lab_agent_close(back);
    }
    lab_agent_close(m1);

    lab_section("DHCP hands an old address to a different machine");
    LabAgentId old = {"old-laptop", "linux", "192.168.50.120", "02:00:00:00:02:01"};
    LabAgentId neu = {"new-tablet", "linux", "192.168.50.120", "02:00:00:00:02:02"};
    LabAgent *o = lab_agent_connect(PORT, TOKEN, &old);
    lab_agent_close(o);
    platform_sleep_ms(300);
    LabAgent *w = lab_agent_connect(PORT, TOKEN, &neu);
    LAB_CHECK(o && w, "old machine left, new one arrived");
    n = agent_server_get_agents(g_a, AGENT_MAX_HOSTS);
    int keep = 0;
    for (int i = 0; i < n; i++) if (!strcmp(g_a[i].hostname, "old-laptop")) keep = 1;
    LAB_CHECK(keep, "the old machine keeps its own record");
    lab_agent_close(w);

    lab_section("an agent goes silent (killed, uninstalled, powered off)");
    g_net = scan;
    const char *sleepy[] = {l2->ip};
    lab_agent_close(a2);
    LAB_WAIT(connected() == 1, 5000);
    LAB_CHECK(connected() == 1, "server noticed the disconnect");
    pass(900, 2, sleepy, 1);
    LAB_CHECK(!quiet_alerts(NULL, NULL), "asleep or off: the network card answers ARP at most, no alert");
    LAB_WAIT(connected() == 0, 3000);
    LAB_CHECK(connected() == 0, "an open connection without a heartbeat is not listed as online");
    pass(120, 1, sleepy, 1);
    LAB_CHECK(quiet_alerts(l2->ip, &al) == 1 && !strcmp(al.severity, "HIGH"),
              "machine up, agent gone after it had reported an attack: %s [%s]", al.description, al.severity);

    static LabAgentId crowd[12];
    static char names[12][24], addr[12][16], macs[12][18];
    const char *up[12];
    LabAgent *ca[12];
    for (int i = 0; i < 12; i++) {
        snprintf(names[i], sizeof(names[i]), "desk-%02d", i);
        snprintf(addr[i], sizeof(addr[i]), "192.168.50.%d", 200 + i);
        snprintf(macs[i], sizeof(macs[i]), "02:00:00:00:07:%02x", i);
        crowd[i] = (LabAgentId){names[i], "windows", addr[i], macs[i]};
        up[i] = addr[i];
        Device *d = &g_net.devices[g_net.device_count++];
        *d = g_net.devices[H_LAPTOP2];
        snprintf(d->ip, sizeof(d->ip), "%s", addr[i]);
        snprintf(d->mac, sizeof(d->mac), "%s", macs[i]);
    }
    lab_engine_set_devices(&g_net);
    ca[0] = lab_agent_connect(PORT, TOKEN, &crowd[0]);
    ca[1] = lab_agent_connect(PORT, TOKEN, &crowd[1]);
    ca[2] = lab_agent_connect(PORT, TOKEN, &crowd[2]);
    pass(60, 1, up, 3);
    lab_agent_close(ca[0]);
    lab_agent_close(ca[1]);
    lab_agent_close(ca[2]);
    LAB_WAIT(connected() == 0, 5000);
    pass(210, 1, up, 3);
    LAB_CHECK(!quiet_alerts(addr[0], NULL), "an update or a restart of a few minutes is no alert");
    LabAgentId reinst = {names[1], "windows", addr[1], macs[1], .id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                         .key = "2222222222222222222222222222222222222222222222222222222222222222"};
    LabAgent *ri = lab_agent_connect(PORT, TOKEN, &reinst);
    snprintf(g_net.devices[g_net.device_count - 10].mac, 18, "02:00:00:00:08:02");   /* DHCP gave desk-02's address away */
    lab_engine_set_devices(&g_net);
    pass(240, 1, up, 3);
    LAB_CHECK(quiet_alerts(addr[0], &al) == 1 && !strcmp(al.severity, "MEDIUM"), "%s [%s]", al.description, al.severity);
    LAB_CHECK(ri && !quiet_alerts(addr[1], NULL), "reinstalled with a new identity: not reported");
    LAB_CHECK(!quiet_alerts(addr[2], NULL), "address now used by another device: not reported");
    lab_agent_close(ri);

    for (int i = 3; i < 12; i++) ca[i] = lab_agent_connect(PORT, TOKEN, &crowd[i]);
    pass(60, 1, up + 3, 9);
    for (int i = 3; i < 12; i++) lab_agent_close(ca[i]);
    LAB_WAIT(connected() == 0, 5000);
    pass(420, 1, up + 3, 9);
    LAB_CHECK(quiet_alerts(addr[1], NULL) == 1, "the new agent on desk-01 went quiet later: one alert, none for its old identity");
    int rows = 0;
    for (int i = 3; i < 12; i++) rows += quiet_alerts(addr[i], NULL);
    LAB_CHECK(rows == 1 && lab_alert_find("Agent Stopped Reporting (Many)", &al) >= 0,
              "nine at once are one alert: %s [%s]", al.description, al.severity);

    lab_agent_close(a1);
    lab_section("the server restarts");
    LAB_WAIT(connected() == 0, 5000);
    char kept[48];
    snprintf(kept, sizeof(kept), "%s", id_of(l1->ip));
    agent_server_stop();
    agent_server_init();
    LAB_CHECK(agent_server_start("127.0.0.1", PORT, TOKEN) == 0 && kept[0] && !strcmp(kept, id_of(l1->ip)), "known agents are still listed");
    LAB_CHECK(!lab_agent_connect(PORT, TOKEN, &thief) && !strcmp(lab_agent_refusal(), "identity_mismatch"), "a stolen id is still refused");
    pass(420, 1, up, 1);
    int again = 0, m = agent_server_get_agents(g_a, AGENT_MAX_HOSTS);
    for (int i = 0; i < m; i++) if (!strcmp(g_a[i].hostname, names[0])) again = (int)g_a[i].alerts_raised;
    LAB_CHECK(again == 0, "a silence already reported is not reported again after a restart");
    a1 = lab_agent_connect(PORT, TOKEN, &id1);
    LAB_CHECK(a1 && agent_server_forget(kept) == -2, "the real one reconnects; a connected agent cannot be removed");
    lab_agent_close(a1);
    LAB_WAIT(connected() == 0, 5000);
    LAB_CHECK(agent_server_forget(kept) == 0 && !id_of(l1->ip)[0], "the record of one that is gone can");

    lab_section("a building full of agents");
    char ip[16];
    for (int i = 0; i < AGENT_MAX_HOSTS; i++) {
        snprintf(ip, sizeof(ip), "10.20.%d.%d", i / 250, 1 + i % 250);
        scope_add(ip);
    }
    LAB_CHECK(scope_has(ip), "all %d agents the server accepts are also watched", AGENT_MAX_HOSTS);
    lab_engine_stop();
    return lab_finish();
}
