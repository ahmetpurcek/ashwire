/*
 * Endpoint agents: identity, honesty of the reported data, loss of an agent.
 * Mock agents speak the real protocol (TLS + HMAC, JSON lines) over loopback.
 */
#include "lab.h"
#include "lab_client.h"
#include "lab_traffic.h"

#include "agent_server.h"
#include "platform.h"
#include "scope_manager.h"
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

/* What a running agent does: a heartbeat every second. */
static _Atomic int g_beat;
static void *beat(void *arg) {
    while (g_beat) {
        lab_agent_send((LabAgent *)arg, "{\"type\":\"heartbeat\",\"conns\":1,\"listeners\":1}");
        platform_sleep_ms(1000);
    }
    return NULL;
}

int main(void) {
    static ScanResults scan;
    lab_isolate("lab_agents");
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
    LAB_KNOWN_DEFECT("AGENT-TEMP", lab_alert_count(NULL) == before,
                     "an ordinary installer raises \"%s\" [%s]",
                     lab_alert_find("Suspicious Process Execution", &al) >= 0 ? al.sig_name : "-", al.severity);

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
        LabAgent *again = lab_agent_connect(PORT, TOKEN, &i1);   /* m1 is still open but silent */
        LAB_CHECK(again != NULL, "after a cut connection the same machine gets back in");
        lab_agent_close(again);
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
    before = lab_alert_count(NULL);
    lab_agent_close(a2);
    LAB_WAIT(connected() == 1, 5000);
    LAB_CHECK(connected() == 1, "server noticed the disconnect");
    lab_engine_advance(600);
    LAB_KNOWN_DEFECT("AGENT-SILENT", lab_alert_count(NULL) > before,
                     "no alert that %s stopped reporting", l2->hostname);

    lab_agent_close(a1);
    lab_section("the server restarts");
    LAB_WAIT(connected() == 0, 5000);
    char kept[48];
    snprintf(kept, sizeof(kept), "%s", id_of(l1->ip));
    agent_server_stop();
    agent_server_init();
    LAB_CHECK(agent_server_start("127.0.0.1", PORT, TOKEN) == 0 && kept[0] && !strcmp(kept, id_of(l1->ip)), "known agents are still listed");
    LAB_CHECK(!lab_agent_connect(PORT, TOKEN, &thief) && !strcmp(lab_agent_refusal(), "identity_mismatch"), "a stolen id is still refused");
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
