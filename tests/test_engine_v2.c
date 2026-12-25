/*
 * test_engine_v2.c — Unit Tests for Ashwire v2 Headless Core Refactor
 *
 * Verifies:
 *   1) Centralized FHS path overrides (ash_set_config_dir / ash_set_data_dir)
 *   2) Thread-safe scope_manager watchlist & Zero-Spoof agent/flow exemptions
 *   3) Headless engine_runtime demo setup & deterministic tick loop
 *   4) Router NetFlow/sFlow setup snippet generator (flow_collector)
 */
#include "app_config.h"
#include "demo.h"
#include "engine_runtime.h"
#include "flow_collector.h"
#include "platform.h"
#include "scope_manager.h"
#include "aegis.h"
#include "arbiter.h"
#include "arbiter_backend.h"
#include "arp_block.h"
#include "arp_scanner.h"
#include "atlas.h"
#include "siphon.h"
#include "warden.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static void test_centralized_paths(void) {
    char cfg[512], data[512], joined[512];

    ash_set_config_dir("/tmp/ashwire_test_cfg///");
    ash_set_data_dir("/tmp/ashwire_test_data/");

    assert(ash_config_dir(cfg, sizeof(cfg)) == 0);
    assert(strcmp(cfg, "/tmp/ashwire_test_cfg") == 0);

    assert(ash_data_dir(data, sizeof(data)) == 0);
    assert(strcmp(data, "/tmp/ashwire_test_data") == 0);

    assert(ash_config_path("aegis.conf", joined, sizeof(joined)) == 0);
    assert(strcmp(joined, "/tmp/ashwire_test_cfg/aegis.conf") == 0);

    assert(ash_data_path("ashwire.db", joined, sizeof(joined)) == 0);
    assert(strcmp(joined, "/tmp/ashwire_test_data/ashwire.db") == 0);

    assert(ash_ensure_dir("/tmp/ashwire_test_data/nested/dir", 0700) == 0);
    struct stat st;
    assert(stat("/tmp/ashwire_test_data/nested/dir", &st) == 0 && S_ISDIR(st.st_mode));

    /* Reset overrides */
    ash_set_config_dir(NULL);
    ash_set_data_dir(NULL);
    assert(ash_config_dir(cfg, sizeof(cfg)) == 0 && cfg[0] != '\0');
    assert(ash_data_dir(data, sizeof(data)) == 0 && data[0] != '\0');

    printf("[PASS] centralized FHS path resolver\n");
}

static void test_scope_manager(void) {
    scope_init();
    assert(scope_count() == 0);
    assert(!scope_active());

    assert(scope_add("192.168.1.50") == 1);
    assert(scope_add("192.168.1.50") == 0); /* duplicate ignored */
    assert(scope_add("192.168.1.51") == 1);
    assert(scope_count() == 2);
    assert(scope_active());
    assert(scope_has("192.168.1.50"));
    assert(scope_host_needs_arp_spoof("192.168.1.50") == 1);
    assert(scope_host_mode("192.168.1.50") == SCOPE_MODE_WATCHED);
    assert(strcmp(scope_host_mode_label(SCOPE_MODE_WATCHED), "Watched") == 0);
    assert(strcmp(scope_host_mode_label(SCOPE_MODE_AGENT), "Agent") == 0);
    assert(strcmp(scope_host_mode_label(SCOPE_MODE_ROUTER_FLOW), "Router Flow") == 0);

    char list[8][MAX_IP_LEN];
    int n = scope_list(list, 8);
    assert(n == 2);
    assert(strcmp(list[0], "192.168.1.50") == 0);
    assert(strcmp(list[1], "192.168.1.51") == 0);

    assert(scope_toggle("192.168.1.50") == 0); /* removed */
    assert(!scope_has("192.168.1.50"));
    assert(scope_count() == 1);

    scope_clear();
    assert(scope_count() == 0);

    printf("[PASS] scope_manager watchlist & zero-spoof classification\n");
}

static void test_router_snippets(void) {
    char buf[512];
    for (int i = 0; i < FC_ROUTER_COUNT; i++) {
        const char *name = flow_collector_router_name((FlowRouterKind)i);
        assert(name && strcmp(name, "Unknown") != 0);
        assert(flow_collector_router_snippet((FlowRouterKind)i, "10.0.0.5", 2055, buf, sizeof(buf)) == 0);
        assert(strstr(buf, "10.0.0.5") != NULL);
        assert(strstr(buf, "2055") != NULL);
    }
    assert(flow_collector_router_snippet(FC_ROUTER_COUNT, "10.0.0.5", 2055, buf, sizeof(buf)) == -1);
    printf("[PASS] flow_collector router setup snippets (%d vendors)\n", FC_ROUTER_COUNT);
}

static void test_engine_runtime_demo(void) {
    demo_set_active(1);
    assert(platform_init() == 0);
    scanner_init();
    full_monitor_init();
    ids_init();
    arbiter_init();
    arp_block_init();
    atlas_init();
    aegis_init();

    engine_runtime_init(1);
    demo_init_all();
    engine_runtime_setup_demo();

    assert(scope_count() > 0);
    ScopeCaptureState cst;
    scope_capture_get_state(&cst);
    assert(cst.capture_all == 1);

    /* Run several deterministic runtime ticks */
    engine_runtime_tick(1.0);
    engine_runtime_tick(1.6);
    engine_runtime_tick(3.5);

    ScanResults snap;
    engine_runtime_get_scan(&snap);
    assert(snap.device_count > 0);

    /* Verify engine_runtime propagated network context into ARBITER and wildcard priming works */
    assert(arbiter_raw_ready() == 1);
    assert(arbiter_backend_parse_type("local") == ARB_BACKEND_AUTO);
    assert(arbiter_add_rule("10.42.0.55", "blocked-test.example", ARB_MODE_BOTH) >= 0);
    assert(arbiter_has_host_policy("10.42.0.55") == 1);
    assert(arbiter_has_host_policy("10.42.0.99") == 0);
    assert(arbiter_add_rule("*", "wildcard-test.example", ARB_MODE_BOTH) >= 0);
    ArbiterStats ast;
    arbiter_get_stats(&ast);
    assert(ast.fw_ready == 1);
    assert(ast.fw_dns_rules > 0);

    scope_cleanup();
    aegis_cleanup();
    atlas_cleanup();
    arp_block_cleanup();
    arbiter_cleanup();
    ids_cleanup();
    full_monitor_cleanup();
    scanner_cleanup();
    platform_cleanup();
    demo_set_active(0);

    printf("[PASS] headless engine_runtime demo setup & scheduler ticks\n");
}

int main(void) {
    test_centralized_paths();
    test_scope_manager();
    test_router_snippets();
    test_engine_runtime_demo();
    printf("ALL test_engine_v2 CHECKS PASSED\n");
    return 0;
}
