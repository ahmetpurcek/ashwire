/* networks.h: the lists of the administrator, and what they change for WARDEN. */
#include "app_config.h"
#include "networks.h"
#include "siphon.h"
#include "warden.h"
#include "warden_sig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_bad;
static void check(int ok, const char *what) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); g_bad += !ok; }
#define IP(a, b, c, d) ((uint32_t)(a) << 24 | (b) << 16 | (c) << 8 | (d))

int main(void) {
    NetRange r[NETWORKS_MAX];
    char err[160], cards[NETWORKS_MAX_CARDS][MAX_IFACE_LEN], dir[] = "/tmp/ashwire-nets-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);

    check(networks_parse("10.20.0.0/24, 10.30.7.9/16\n193.140.60.0/24;", r, NETWORKS_MAX, err, sizeof(err)) == 3 && r[1].base == IP(10, 30, 0, 0) && r[1].mask == 0xFFFF0000u, "a list in any writing");
    check(networks_parse("", r, NETWORKS_MAX, err, sizeof(err)) == 0 && networks_parse(NULL, r, NETWORKS_MAX, err, sizeof(err)) == 0, "no list");
    static const char *const wrong[] = {"10.20.0.0", "10.20.0.0/", "10.20.0.0/33", "10.20.0.0/24x", "0.0.0.0/0", "10.20.0/24", "fd00::/8", "10.20.0.0/24 and more"};
    int refused = 0;
    for (int i = 0; i < 8; i++) refused += networks_parse(wrong[i], r, NETWORKS_MAX, err, sizeof(err)) == -1 && err[0];
    check(refused == 8, "what is no network is refused with a reason");
    check(networks_parse("10.0.0.0/8 10.0.0.0/8 10.0.0.0/8", r, 2, err, sizeof(err)) == -1, "and too many");
    check(networks_parse_cards("eth1, eth0.20 eth1", cards, NETWORKS_MAX_CARDS, err, sizeof(err)) == 2 && !strcmp(cards[1], "eth0.20"), "cards, each once");
    check(networks_parse_cards("-x", cards, 7, err, sizeof(err)) == -1 && networks_parse_cards("any", cards, 7, err, sizeof(err)) == -1 &&
          networks_parse_cards("eth0;rm$(x)", cards, 7, err, sizeof(err)) == -1 && networks_parse_cards("a b c d e f g h", cards, 7, err, sizeof(err)) == -1, "no options, no shell, no more than seven");

    full_monitor_init();
    ids_init();
    ids_set_network_range("192.168.50.0/24");
    const uint32_t lab = IP(193, 140, 60, 7), other = IP(193, 140, 61, 7);
    check(!wardensig_ip_is_private(lab) && !ids_ip_in_more_networks(lab), "a public address is the internet");
    ash_settings_set(NETWORKS_OWN_SETTING, "10.20.0.0/24 193.140.60.0/24");
    ash_settings_set(NETWORKS_CARDS_SETTING, "no-such-card");
    networks_apply();
    check(wardensig_ip_is_private(lab) && !wardensig_ip_is_private(other), "until it is on the list");
    check(networks_cards(cards, 7) == 1 && !strcmp(cards[0], "no-such-card"), "a card that is away stays on the list");
    for (int i = 0; i < 30; i++) {          /* more changes than there are copies */
        char s[40];
        snprintf(s, sizeof(s), "193.140.%d.0/24", i);
        ash_settings_set(NETWORKS_OWN_SETTING, s);
        networks_apply();
        if (!ids_ip_in_more_networks(IP(193, 140, i, 1)) || ids_ip_in_more_networks(IP(193, 140, i + 1, 1))) { check(0, "every change counts"); break; }
    }
    ash_settings_set(NETWORKS_OWN_SETTING, "");
    networks_apply();
    check(!ids_ip_in_more_networks(IP(193, 140, 29, 1)), "an empty list takes them all back");

    r[0] = (NetRange){IP(10, 9, 0, 0), 0xFFFFFF00u};
    check(networks_have(r, 1, "10.9.0.77") && !networks_have(r, 1, "10.20.0.77") && networks_have(r, 1, "fe80::1") && networks_have(r, 0, "10.20.0.77"), "near, far, IPv6, and not known");

    ids_cleanup();
    full_monitor_cleanup();
    char cmd[80];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) g_bad++;
    puts(g_bad ? "test_networks: FAILED" : "test_networks: all passed");
    return g_bad != 0;
}
