#include "oui_db.h"
#include "app_config.h"
#include "ai_analyst.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    platform_init();
    ash_config_init();

    /* 1) Offline OUI DB test */
    assert(oui_db_init() > 30000);
    char vendor[128];
    assert(oui_lookup("00:11:32:10:42:15", vendor, sizeof(vendor)) == 0);
    assert(strstr(vendor, "Synology") != NULL);
    assert(oui_lookup("02:DE:AD:99:19:90", vendor, sizeof(vendor)) == 0);
    assert(strstr(vendor, "Private") != NULL);

    /* 2) Canonical severity parsing */
    assert(ash_sev_parse("CRITICAL") == ASH_SEV_CRITICAL);
    assert(ash_sev_parse("HIGH") == ASH_SEV_HIGH);
    assert(ash_sev_parse("MEDIUM") == ASH_SEV_MEDIUM);
    assert(ash_sev_parse("LOW") == ASH_SEV_LOW);
    assert(strcmp(ash_sev_canonical(ASH_SEV_CRITICAL), "CRITICAL") == 0);

    /* 3) Offline NL -> SIPHON filter test */
    char flt[256];
    assert(ai_analyst_nl_to_filter("Show DNS and failed TCP resets for 10.42.0.199", flt, sizeof(flt)) == 0);
    assert(strstr(flt, "ip.addr == 10.42.0.199") != NULL);
    assert(strstr(flt, "dns") != NULL);
    assert(strstr(flt, "tcp.flags.rst") != NULL);

    oui_db_cleanup();
    platform_cleanup();
    printf("[PASS] test_core_p2 (OUI + config/severity + NL filter)\n");
    return 0;
}
