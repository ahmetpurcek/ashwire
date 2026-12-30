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

    const char *one = lab_office[H_PHONE].ip, *two = lab_office[H_LAPTOP1].ip, *gw = lab_office[H_GW].ip;
    char body[96], mitm_one[64], mitm_two[64];
    snprintf(mitm_one, sizeof(mitm_one), "/api/devices/%s/mitm", one);
    snprintf(mitm_two, sizeof(mitm_two), "/api/devices/%s/mitm", two);

    lab_section("\"Passive First (zero ARP disruption)\" plus the UI's Start button");
    put_mode("passive");
    LAB_CHECK(scope_count() == 0, "watchlist is empty, the user selected nobody");
    w = run_capture("{}");
    LAB_CHECK(w.forged_replies == 0 && scope_count() == 0,
              "passive mode: %d forged ARP replies, watchlist still has %d devices", w.forged_replies, scope_count());
    scope_add(one);
    w = run_capture("{}");
    LAB_CHECK(w.forged_replies == 0, "watching a device does not redirect it either (%d)", w.forged_replies);
    snprintf(body, sizeof(body), "{\"target_ip\":\"%s\"}", one);
    w = run_capture(body);
    LAB_CHECK(w.forged_replies == 0, "nor does capturing with a device selected (%d)", w.forged_replies);
    LAB_CHECK(lab_api(&g_api, "PUT", "/api/settings", "{\"capture_mode\":\"everything\"}") == 400 &&
              scope_capture_policy() == CAPTURE_PASSIVE, "an unknown mode is refused");

    lab_section("mirror mode");
    put_mode("mirror");
    w = run_capture("{}");
    LAB_CHECK(w.forged_replies == 0, "mirror-port mode sends no forged ARP (%d)", w.forged_replies);
    LAB_CHECK(lab_api(&g_api, "POST", mitm_one, "{\"enable\":true}") == 409 && !arp_spoof_is_running(),
              "redirecting one device is refused there: %.90s", g_api.body);

    lab_section("redirect mode, allowed in Settings");
    put_mode("redirect");
    w = run_capture("{}");
    LAB_CHECK(w.victims == 2 && lab_wire_is_victim(&w, one) && lab_wire_is_victim(&w, gw),
              "nobody but the watched phone and the gateway is touched (%d devices)", w.victims);
    w = run_capture("{\"passive\":true}");
    LAB_CHECK(w.forged_replies == 0, "an explicitly passive request still is (%d)", w.forged_replies);
    scope_clear();
    w = run_capture("{}");
    LAB_CHECK(w.forged_replies == 0 && scope_count() == 0, "with an empty watchlist nobody is touched (%d of %d devices)",
              w.victims, others);
    lab_api(&g_api, "POST", "/api/siphon/start", "{}");
    scope_add(one);
    lab_wire_reset();
    for (int i = 0; i < 15 && !(i > 2 && lab_wire_is_victim(&w, one)); i++) {
        platform_sleep_ms(300);
        lab_engine_advance(2.0);
        lab_wire_stats(&w);
    }
    LAB_CHECK(lab_wire_is_victim(&w, one), "a device watched later is redirected as well");
    put_mode("passive");
    LAB_CHECK(!arp_spoof_is_running() && full_monitor_get_mode() != 0,
              "switching back to passive ends redirection at once, listening goes on");
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");
    scope_clear();

    lab_section("a rule for one device while in passive mode");
    lab_wire_reset();
    snprintf(body, sizeof(body), "{\"ip\":\"%s\",\"domain\":\"ads.example\",\"mode\":3}", one);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/arbiter/rules", body) == 200 &&
              strstr(g_api.body, "\"needs_redirect\":true"), "the answer says what is missing: %.170s", g_api.body);
    platform_sleep_ms(1500);
    lab_wire_stats(&w);
    LAB_CHECK(w.forged_replies == 0 && scope_count() == 0, "adding the rule redirected nobody (%d)", w.forged_replies);
    LAB_CHECK(lab_api(&g_api, "POST", mitm_one, "{\"enable\":true}") == 200, "administrator agrees to redirect it");
    platform_sleep_ms(1500);
    lab_wire_stats(&w);
    LAB_CHECK(lab_wire_is_victim(&w, one) && scope_redirect_active(one), "now it is redirected");
    LAB_CHECK(lab_api(&g_api, "POST", "/api/arbiter/rules", body) == 200 &&
              strstr(g_api.body, "\"needs_redirect\":false"), "and further rules just work");

    lab_section("switching interception on and off device by device");
    LAB_CHECK(lab_api(&g_api, "POST", mitm_two, "{\"enable\":true}") == 200, "the laptop as well");
    platform_sleep_ms(1000);
    LAB_CHECK(scope_redirect_active(one) && scope_redirect_active(two) && arp_spoof_get_target_count() == 2,
              "the phone stays redirected (%d targets)", arp_spoof_get_target_count());
    lab_api(&g_api, "POST", mitm_one, "{\"enable\":false}");
    platform_sleep_ms(1000);
    LAB_CHECK(full_monitor_get_mode() != 0 && !scope_redirect_active(one) && scope_redirect_active(two),
              "disabling it for the phone leaves capture and the laptop alone");
    snprintf(body, sizeof(body), "/api/scope/watchlist/%s", two);
    lab_api(&g_api, "DELETE", body, NULL);
    LAB_CHECK(!arp_spoof_is_running() && full_monitor_get_mode() != 0,
              "a device taken off the watchlist gets its route back, listening goes on");
    lab_api(&g_api, "POST", mitm_two, "{\"enable\":true}");
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");
    w = run_capture("{}");
    LAB_CHECK(w.forged_replies == 0, "after Stop the choice is gone: Start only listens (%d)", w.forged_replies);
    snprintf(body, sizeof(body), "/api/devices/%s/mitm", gw);
    LAB_CHECK(lab_api(&g_api, "POST", body, "{\"enable\":true}") == 409, "the router itself cannot be chosen");
    lab_api(&g_api, "DELETE", "/api/arbiter/rules/0", NULL);
    scope_clear();

    lab_section("a large site: more devices than can be redirected");
    const int before = g_scan.device_count;
    static char many[600][MAX_IP_LEN];
    for (int i = 0; i < 600; i++) {
        Device *d = &g_scan.devices[g_scan.device_count++];
        *d = g_scan.devices[1];
        d->is_gateway = d->is_local = 0;
        snprintf(d->ip, sizeof(d->ip), "192.168.%d.%d", 60 + i / 200, 1 + i % 200);
        snprintf(d->mac, sizeof(d->mac), "00:50:56:00:%02x:%02x", i >> 8, i & 255);
        snprintf(many[i], sizeof(many[i]), "%s", d->ip);
    }
    lab_engine_set_devices(&g_scan);
    put_mode("redirect");
    LAB_CHECK(scope_add_many((const char (*)[MAX_IP_LEN])many, 600, 0) == 600, "600 devices watched");
    LAB_CHECK(lab_api(&g_api, "POST", "/api/siphon/start", "{}") == 200, "Start: %.120s", g_api.body);
    const char *last = many[599];
    LAB_CHECK(arp_spoof_get_target_count() == ARP_SPOOF_MAX_TARGETS && scope_redirect_active(many[0]) && !scope_redirect_active(last),
              "%d are redirected, and the last one is not shown as if it were", arp_spoof_get_target_count());
    lab_api(&g_api, "GET", "/api/system/status", NULL);
    LAB_CHECK(strstr(g_api.body, "\"redirect_skipped\":344"), "the status has the number as well");
    snprintf(body, sizeof(body), "{\"ip\":\"%s\",\"domain\":\"ads.example\",\"mode\":3}", last);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/arbiter/rules", body) == 200 &&
              strstr(g_api.body, "\"over_limit\":false") && scope_redirect_active(last) &&
              arp_spoof_get_target_count() == ARP_SPOOF_MAX_TARGETS, "a device with a rule goes first: %.150s", g_api.body);
    for (int i = 0; i < ARP_SPOOF_MAX_TARGETS; i++) scope_set_redirect(many[i], 1);
    snprintf(body, sizeof(body), "{\"ip\":\"%s\",\"domain\":\"ads.example\",\"mode\":3}", many[500]);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/arbiter/rules", body) == 200 &&
              strstr(g_api.body, "\"over_limit\":true") && strstr(g_api.body, "no effect yet"),
              "with all places taken the answer is honest: %.200s", g_api.body);
    lab_api(&g_api, "POST", "/api/siphon/stop", "{}");
    scope_clear();
    put_mode("passive");
    g_scan.device_count = before;
    lab_engine_set_devices(&g_scan);

    lab_section("zones: where the devices are");
    LAB_CHECK(lab_api(&g_api, "GET", "/api/zones", NULL) == 200 && strstr(g_api.body, "\"zones\":[]"), "none at first: %.80s", g_api.body);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/zones", "{\"name\":\"Office\",\"building\":\"Main\",\"level\":1,\"ranges\":[\"192.168.50.0/24\"]}") == 200 &&
              strstr(g_api.body, "\"id\":1"), "a zone with a range: %.140s", g_api.body);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/zones", "{\"name\":\"Lab\",\"ranges\":[\"192.168.50.0/99\"]}") == 400 &&
              strstr(g_api.body, "Not an address range"), "a wrong range is refused: %.100s", g_api.body);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/zones", "{\"name\":\"Lobby\",\"level\":0}") == 200, "a zone without a range");
    char assign[96];
    snprintf(assign, sizeof(assign), "{\"macs\":[\"%s\",\"nonsense\"]}", lab_office[H_PHONE].mac);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/zones/2/devices", assign) == 200 && strstr(g_api.body, "1 of 2"),
              "the phone is put into the lobby by hand: %.100s", g_api.body);
    LAB_CHECK(lab_api(&g_api, "POST", "/api/zones/9/devices", assign) == 400, "but not into a zone that does not exist");
    lab_api(&g_api, "GET", "/api/zones", NULL);
    LAB_CHECK(strstr(g_api.body, "\"name\":\"Lobby\",\"building\":\"\",\"level\":0,\"devices\":1"), "it is counted there: %.300s", g_api.body);
    lab_api(&g_api, "GET", "/api/devices", NULL);
    LAB_CHECK(strstr(g_api.body, "\"zone_id\":2,\"zone_by_hand\":true") && strstr(g_api.body, "\"zone_id\":1,\"zone_by_hand\":false") &&
              strstr(g_api.body, "\"switch_port\":") && strstr(g_api.body, "\"attack_score\":"), "the device list has zone, switch and attack score");
    LAB_CHECK(lab_api(&g_api, "PUT", "/api/zones/1", "{\"name\":\"Open office\",\"level\":3}") == 200 && strstr(g_api.body, "\"level\":3"), "renamed");
    LAB_CHECK(lab_api(&g_api, "DELETE", "/api/zones/2", NULL) == 200 && lab_api(&g_api, "DELETE", "/api/zones/2", NULL) == 404, "deleted once");

    web_server_stop();
    lab_engine_stop();
    return lab_finish();
}
