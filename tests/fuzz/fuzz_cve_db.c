/*
 * fuzz_cve_db.c — opsiyonel libFuzzer hedefi (ASHWIRE_BUILD_FUZZERS=ON).
 * CVE eşleştirme katmanına rastgele hizmet/sürüm girdileri besler.
 */
#include "cve_db.h"
#include "cve_nvd.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 256) return 0;
    char buf[257];
    size_t n = size < 256 ? size : 256;
    memcpy(buf, data, n);
    buf[n] = '\0';
    for (size_t i = 0; i < n; i++)
        if (buf[i] == '\0' || buf[i] == '\n' || buf[i] == '\r' || buf[i] == '\t')
            buf[i] = ' ';
    char *sep = strchr(buf, '|');
    const char *svc = buf;
    const char *ver = "";
    if (sep) { *sep = '\0'; ver = sep + 1; }
    VulnerabilityNote out[8];
    memset(out, 0, sizeof(out));
    cve_db_init();
    int found = cve_db_match(svc, svc, ver, NULL, out, 8);
    (void)cve_nvd_match(svc, svc, ver, NULL, out, &found, 8);
    return 0;
}
