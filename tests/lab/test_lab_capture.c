/*
 * What does "Start capture" do to other people's devices?
 * Drives the real HTTPS handlers; the ARP engine transmits into lab_wire.
 */
#include "lab.h"
#include "lab_client.h"
#include "lab_traffic.h"
#include "lab_wire.h"

#include "platform.h"
#include "scope_manager.h"
#include "siphon.h"
#include "web_server.h"
#include "web_tls.h"

#include <stdio.h>
#include <string.h>

static LabApi g_api;
static ScanResults g_scan;

static void put_mode(const char *mode) {
    char body[64];
    snprintf(body, sizeof(body), "{\"capture_mode\":\"%s\"}", mode);
    LAB_CHECK(lab_api(&g_api, "PUT", "/api/settings", body) == 200, "setting capture_mode=%s saved", mode);
    lab_api(&g_api, "GET", "/api/settings", NULL);
    char want[64];
    snprintf(want, sizeof(want), "\"capture_mode\":\"%s\"", mode);
    LAB_CHECK(strstr(g_api.body, want) != NULL, "setting reads back as %s", mode);
}

/* POST /api/siphon/start, let the ARP engine run 2.5 s, stop, return what it sent. */
static LabWireStats run_capture(const char *body) {
    LabWireStats w;
    lab_wire_reset();
    LAB_CHECK(lab_api(&g_api, "POST", "/api/siphon/start", body) == 200, "POST /api/siphon/start %s", body);
    for (int i = 0; i < 5; i++) { platform_sleep_ms(500); lab_engine_advance(2.0); }
    lab_wire_stats(&w);
    lab_wire_reset();
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");
    LAB_CHECK(!arp_spoof_is_running(), "stop ends ARP spoofing");
    if (w.forged_replies) {
        LabWireStats after;
        platform_sleep_ms(300);
        lab_wire_stats(&after);
        LAB_CHECK(after.restored >= w.victims, "true addresses sent back (%d corrections for %d victims)",
                  after.restored, w.victims);
    }
    return w;
}

int main(void) {
    lab_isolate("lab_capture");
    lab_office_scan(&g_scan, H_COUNT);
    lab_wire_attach(&g_scan);
    lab_engine_start();
    lab_engine_set_devices(&g_scan);

    WebTlsInfo ti;
    WebServerConfig cfg;
    LAB_CHECK(web_tls_ensure("127.0.0.1", &ti) == 0, "lab TLS certificate");
    web_server_default_config(&cfg);
    snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "127.0.0.1");
    snprintf(cfg.lan_ip, sizeof(cfg.lan_ip), "127.0.0.1");
    cfg.https_port = g_api.port = 18451;
    LAB_CHECK(web_server_start(&cfg) == 0 && lab_api_signin(&g_api) == 0, "control plane up, signed in");
    const int others = H_COUNT - 2;                      /* minus gateway and sensor */

    lab_section("control: an explicitly passive request is passive");
    LabWireStats w = run_capture("{\"passive\":true}");
    LAB_CHECK(w.forged_replies == 0, "passive:true -> %d forged ARP replies", w.forged_replies);

    lab_section("\"Passive First (zero ARP disruption)\" plus the UI's Start button");
    put_mode("passive");
    LAB_CHECK(scope_count() == 0, "watchlist is empty, the user selected nobody");
    w = run_capture("{}");
    int passive_victims = w.victims;
    LAB_KNOWN_DEFECT("CAPTURE-PASSIVE", w.forged_replies == 0,
                     "passive mode: %d forged ARP replies to %d devices in 2.5 s", w.forged_replies, w.victims);
    LAB_KNOWN_DEFECT("CAPTURE-MASS", scope_count() == 0 && w.victims == 0,
                     "nobody was selected: %d of %d other devices poisoned, watchlist grew to %d",
                     w.victims - lab_wire_is_victim(&w, lab_office[H_GW].ip), others, scope_count());
    scope_clear();

    put_mode("mirror");
    w = run_capture("{}");
    LAB_KNOWN_DEFECT("CAPTURE-MIRROR", w.forged_replies == 0,
                     "mirror-port mode also poisons %d devices (passive: %d), so the setting changes nothing",
                     w.victims, passive_victims);
    scope_clear();

    lab_section("one selected device");
    put_mode("passive");
    const char *one = lab_office[H_PHONE].ip;
    char body[96];
    scope_add(one);
    w = run_capture("{}");
    LAB_CHECK(w.victims == lab_wire_is_victim(&w, one) + lab_wire_is_victim(&w, lab_office[H_GW].ip),
              "nobody but the watched phone and the gateway is touched (%d devices)", w.victims);
    scope_clear();
    snprintf(body, sizeof(body), "{\"target_ip\":\"%s\",\"passive\":true}", one);
    w = run_capture(body);
    LAB_KNOWN_DEFECT("CAPTURE-TARGET-PASSIVE", w.forged_replies == 0,
                     "target_ip with passive:true still sends %d forged replies to %d devices",
                     w.forged_replies, w.victims);
    scope_clear();

    lab_section("a block rule for one device while in passive mode");
    lab_wire_reset();
    snprintf(body, sizeof(body), "{\"ip\":\"%s\",\"domain\":\"ads.example\",\"mode\":3}", one);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/arbiter/rules", body) == 200, "rule accepted: %.80s", g_api.body);
    platform_sleep_ms(1500);
    lab_wire_stats(&w);
    LAB_KNOWN_DEFECT("CAPTURE-RULE", w.forged_replies == 0 || strstr(g_api.body, "ARP") != NULL,
                     "adding the rule started ARP interception (%d forged replies, %d devices) without telling the user",
                     w.forged_replies, w.victims);
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");
    lab_api(&g_api, "DELETE", "/api/arbiter/rules/0", NULL);
    scope_clear();

    lab_section("switching interception off for one device");
    scope_add(one);
    scope_add(lab_office[H_LAPTOP1].ip);
    lab_api(&g_api, "POST", "/api/siphon/start", "{}");
    platform_sleep_ms(300);
    LAB_CHECK(full_monitor_get_mode() != 0, "capture runs with two devices on the watchlist");
    snprintf(body, sizeof(body), "/api/devices/%s/mitm", one);
    lab_api(&g_api, "POST", body, "{\"enable\":false}");
    LAB_KNOWN_DEFECT("CAPTURE-STOP-ONE", full_monitor_get_mode() != 0,
                     "disabling it for the phone also ended capture for the laptop, which is still on the watchlist (%d)",
                     scope_has(lab_office[H_LAPTOP1].ip));
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");

    web_server_stop();
    lab_engine_stop();
    return lab_finish();
}
