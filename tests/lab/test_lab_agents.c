/*
 * Endpoint agents: identity, honesty of the reported data, loss of an agent.
 * Mock agents speak the real protocol (TLS + HMAC, JSON lines) over loopback.
 */
#include "lab.h"
#include "lab_client.h"
#include "lab_traffic.h"

#include "agent_server.h"
#include "platform.h"
#include "threat_intel.h"

#include <stdio.h>
#include <string.h>

#define PORT  19451
#define TOKEN "lab-only-shared-token"

static AgentHostInfo g_a[AGENT_MAX_HOSTS];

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
    if (lab_alert_find("Threat Intel IP Match (Agent)", &al) >= 0)
        LAB_KNOWN_DEFECT("AGENT-FORGED-SRC", strcmp(al.src_ip, l1->ip) == 0,
                         "agent on %s framed the domain controller: \"%s\" [%s] is filed against %s",
                         l1->ip, al.sig_name, al.severity, al.src_ip);
    else
        LAB_CHECK(0, "control: connection to a listed address raises an alert");

    lab_section("two machines cloned from one image share a hostname");
    LabAgentId c1 = {"DESKTOP-CLONE", "windows", "192.168.50.101", "02:00:00:00:01:01"};
    LabAgentId c2 = {"DESKTOP-CLONE", "windows", "192.168.50.102", "02:00:00:00:01:02"};
    int base = connected();
    LabAgent *k1 = lab_agent_connect(PORT, TOKEN, &c1), *k2 = lab_agent_connect(PORT, TOKEN, &c2);
    LAB_CHECK(k1 && k2, "both clones authenticated on separate connections");
    LAB_KNOWN_DEFECT("AGENT-HOSTNAME-MERGE", connected() == base + 2,
                     "2 live connections, %d agent listed (address now %s)", connected() - base, ip_of("DESKTOP-CLONE"));
    if (k1) tell(k1, "{\"type\":\"exec\",\"pid\":9,\"ppid\":8,\"proc\":\"cmd.exe\",\"pproc\":\"excel.exe\",\"user\":\"u\","
                     "\"exe\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\",\"cmdline\":\"cmd /c whoami\"}");
    int found = 0, wrong = 0, n;
    static IdsGuiAlert all[IDS_MAX_GUI_ALERTS];
    n = ids_get_alerts_snapshot(all, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < n; i++) {
        if (!strstr(all[i].sig_name, "Process Tree")) continue;
        if (!strcmp(all[i].src_ip, c1.ip)) found = 1;
        if (!strcmp(all[i].src_ip, c2.ip)) wrong = 1;
    }
    LAB_KNOWN_DEFECT("AGENT-WRONG-HOST", found && !wrong,
                     "attack on clone 1 (%s) is reported for clone 2 (%s)", c1.ip, wrong ? c2.ip : "nobody");
    lab_agent_close(k1);
    lab_agent_close(k2);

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
    LAB_KNOWN_DEFECT("AGENT-IP-REUSE", keep, "the old machine's record was overwritten by the new one");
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
    lab_engine_stop();
    return lab_finish();
}
