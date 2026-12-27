/*
 * fuzz_quic_sni.c — libFuzzer target for QUIC v1/v2 Initial decryption,
 * multi-packet CRYPTO frame reassembly, TLS ClientHello SNI & FoxIO q13 JA4.
 */
#include "quic_sni.h"
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 4096) return 0;

    char sni[256] = "";
    char ja4[64]  = "";
    (void)quic_sni_extract(data, (int)size, sni, (int)sizeof(sni));
    (void)quic_initial_inspect(data, (int)size, sni, (int)sizeof(sni), ja4, (int)sizeof(ja4));
    if (size > 64 && (data[0] & 0x07u) == 0) quic_sni_reset();
    return 0;
}
