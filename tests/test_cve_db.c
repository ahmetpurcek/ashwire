#include "cve_db.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    platform_init();
    int loaded = cve_db_init();
    assert(loaded > 50);

    /* Semver range evaluation edge cases */
    assert(cve_db_version_in_range("9.6p1", "<4.4p1 || >=8.5p1,<9.8p1") == 1);
    assert(cve_db_version_in_range("9.8p1", "<4.4p1 || >=8.5p1,<9.8p1") == 0);
    assert(cve_db_version_in_range("8.4p1", "<4.4p1 || >=8.5p1,<9.8p1") == 0);
    assert(cve_db_version_in_range("2.4.49", "=2.4.49") == 1);
    assert(cve_db_version_in_range("2.4.50", ">=2.4.49,<=2.4.50") == 1);
    assert(cve_db_version_in_range("2.4.51", ">=2.4.49,<=2.4.50") == 0);

    /* OpenSSH 9.6p1 -> must match CVE-2024-6387 (regreSSHion) */
    VulnerabilityNote notes[16];
    int n = cve_db_match("OpenSSH", "ssh", "9.6p1", "", notes, 16);
    assert(n > 0);
    int found_regresshion = 0;
    for (int i = 0; i < n; i++) {
        if (strcmp(notes[i].cve_id, "CVE-2024-6387") == 0) found_regresshion = 1;
    }
    assert(found_regresshion == 1);

    /* Patched OpenSSH 9.9p2 -> must NOT match CVE-2024-6387 */
    n = cve_db_match("OpenSSH", "ssh", "9.9p2", "", notes, 16);
    for (int i = 0; i < n; i++) {
        assert(strcmp(notes[i].cve_id, "CVE-2024-6387") != 0);
    }

    /* Apache 2.4.49 -> must match CVE-2021-41773 / CVE-2021-42013 */
    n = cve_db_match("Apache httpd", "http", "2.4.49", "", notes, 16);
    assert(n >= 2);
    assert(notes[0].cvss >= notes[1].cvss); /* sorted descending */

    cve_db_cleanup();
    platform_cleanup();
    printf("[PASS] test_cve_db\n");
    return 0;
}
