/*
 * fuzz_suricata_parser.c — libFuzzer target for Suricata rule parser, PCRE/ERE
 * compiler, byte_test/isdataat/distance/within evaluator, and dry-run matcher.
 */
#include "warden_sig.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 4 || size > 2048) return 0;

    /* Split input at first '\n' into [rule_line]\n[payload_bytes] */
    size_t split = size;
    for (size_t i = 0; i < size; i++) {
        if (data[i] == '\n') { split = i; break; }
    }
    if (split == 0 || split > 1024) split = size < 512 ? size : 512;

    char rule[1025];
    memcpy(rule, data, split);
    rule[split] = '\0';
    for (size_t i = 0; i < split; i++) {
        if (rule[i] == '\0' || rule[i] == '\r') rule[i] = ' ';
    }

    const uint8_t *payload = (split + 1 < size) ? (data + split + 1) : (const uint8_t *)"GET / HTTP/1.1\r\n\r\n";
    size_t plen = (split + 1 < size) ? (size - split - 1) : 18;

    int matched = 0;
    char err[128] = "";
    (void)wardensig_ext_rule_test_dryrun(rule, payload, (int)plen, 54321, 80, 6,
                                         &matched, err, sizeof(err));
    return 0;
}
