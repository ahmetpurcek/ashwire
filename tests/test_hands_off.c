/* hands_off.h: every tool refuses the device by itself, whoever asks. */
#include "aegis.h"
#include "app_config.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "hands_off.h"
#include "scope_manager.h"
#include "sonar.h"
#include "storage.h"
#include "switches.h"
#include "warden.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_bad;
static void check(int ok, const char *what) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); g_bad += !ok; }
#define IT    "10.9.0.16"
#define MAC   "02:00:00:00:00:16"
#define OTHER "10.9.0.17"

int main(void) {
    char dir[] = "/tmp/ashwire-hands-XXXXXX", err[300], cmd[80];
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    setenv("HOME", dir, 1);
    storage_init();
    scanner_init();
    ids_init();
    arbiter_init();
    portscan_init();
    aegis_init();

    ScanResults *scan = calloc(1, sizeof(*scan));
    scan->device_count = 2;
    snprintf(scan->devices[0].ip, sizeof(scan->devices[0].ip), IT);
    snprintf(scan->devices[0].mac, sizeof(scan->devices[0].mac), MAC);
    snprintf(scan->devices[1].ip, sizeof(scan->devices[1].ip), OTHER);
    snprintf(scan->devices[1].mac, sizeof(scan->devices[1].mac), "02:00:00:00:00:17");
    snprintf(scan->gateway_ip, sizeof(scan->gateway_ip), "10.9.0.1");

    check(!hands_off(IT, MAC), "nobody is on the list at first");
    check(aegis_safelist_hands_off(MAC, "lab", 1) == 1, "the device is put on it by its MAC address");
    hands_off_learn(scan);
    check(hands_off(IT, NULL) && hands_off(NULL, MAC) && hands_off(NULL, "02:00:00:00:00:16") && !hands_off(OTHER, "02:00:00:00:00:17"), "and known by either address");
    snprintf(scan->devices[0].ip, sizeof(scan->devices[0].ip), "10.9.0.99");
    hands_off_learn(scan);
    check(hands_off("10.9.0.99", NULL), "also with a new IP address");
    snprintf(scan->devices[0].ip, sizeof(scan->devices[0].ip), IT);

    arp_block_init();
    for (int i = 0; i < 100 && !arp_block_engine_ok(); i++) platform_sleep_ms(20);
    if (arp_block_engine_ok()) check(arp_block_set(IT, MAC, 1) == ARP_BLOCK_HANDS_OFF && !arp_block_is_blocked(IT), "it cannot be blocked");
    check(scope_set_redirect(IT, 1) != 0 && scope_set_redirect(OTHER, 1) == 0, "nor redirected");
    Device *out = calloc(MAX_DEVICES, sizeof(*out));
    const int n = scope_redirect_targets(scan, CAPTURE_REDIRECT, out);
    int among = 0;
    for (int i = 0; i < n; i++) among |= !strcmp(out[i].ip, IT);
    check(n == 1 && !among, "nor together with all watched devices");
    check(arbiter_add_rule(IT, "example.org", ARB_MODE_BOTH) < 0 && arbiter_add_rule_now(IT, "example.org", ARB_MODE_BOTH) < 0, "no site is blocked for it");
    arbiter_add_rule("*", "blocked.example", ARB_MODE_BOTH);
    check(arbiter_match(OTHER, "blocked.example", NULL) && !arbiter_match(IT, "blocked.example", NULL), "a site blocked for everybody is not blocked for it");
    check(arbiter_ratelimit_set(IT, 1000, 1000) == ARB_RL_ERR_HANDS_OFF, "it has no speed limit");
    PortSpec spec = {0};
    const char *t[] = {OTHER, IT};
    portscan_spec_top(&spec, 10);
    check(!portscan_start_multi(t, 2, PS_SCAN_CONNECT, &spec, PS_MODE_PARALLEL), "its ports are not scanned, not even among others");
    SwitchPlace p;
    check(switches_cut(IT, MAC, 1, 0, &p, err, sizeof(err)) != 0 && strstr(err, "never touches"), "its switch port is not closed");
    check(aegis_is_protected(IT, MAC, "10.9.0.1", "10.9.0.2") == 1, "AEGIS spares it");

    aegis_cleanup();
    const char (*none)[64] = NULL;
    hands_off_set(none, 0);
    check(!hands_off(IT, MAC), "(the list is emptied)");
    aegis_init();
    hands_off_learn(scan);
    check(hands_off(IT, MAC), "after a restart it is on the list again");
    check(aegis_safelist_hands_off(MAC, "", 0) == 1 && !hands_off(IT, MAC) && aegis_is_protected(IT, MAC, "", ""), "back to safe from AEGIS only");
    check(aegis_safelist_remove_value(MAC) == 1 && !aegis_is_protected(IT, MAC, "", ""), "and off the list");

    free(out); free(scan);
    aegis_cleanup(); arbiter_cleanup(); arp_block_cleanup(); ids_cleanup(); scanner_cleanup(); storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) g_bad++;
    printf("test_hands_off: %s\n", g_bad ? "FAILED" : "all passed");
    return g_bad != 0;
}
