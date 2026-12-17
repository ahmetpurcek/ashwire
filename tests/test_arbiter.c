#include "arbiter.h"
#include "demo.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    platform_init();
    demo_set_active(1); /* zero kernel iptables mutations during unit tests */
    arbiter_init();

    int r1 = arbiter_add_rule("10.42.0.50", "*.example.com", ARB_MODE_BOTH);
    assert(r1 >= 0);
    int r2 = arbiter_add_rule("*", "*tiktok*", ARB_MODE_RST);
    assert(r2 >= 0);
    assert(arbiter_rule_count() == 2);

    assert(arbiter_find_rule("10.42.0.50", "*.example.com") >= 0);
    assert(arbiter_find_rule("*", "*tiktok*") >= 0);

    ArbiterRule out;
    assert(arbiter_get_rule(0, &out) == 0);
    assert(strcmp(out.ip, "10.42.0.50") == 0);

    assert(arbiter_remove_rule(0) == 0);
    assert(arbiter_rule_count() == 1);

    arbiter_clear_rules();
    assert(arbiter_rule_count() == 0);

    arbiter_cleanup();
    platform_cleanup();
    printf("[PASS] test_arbiter\n");
    return 0;
}
