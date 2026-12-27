/*
 * fuzz_atlas_mmdb.c — libFuzzer target for MaxMind MMDB binary tree & data
 * decoder (handles arbitrary malformed metadata, pointers, maps, arrays, IPv4/IPv6).
 */
#include "atlas_mmdb.h"
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 16 || size > 131072) return 0;

    AtlasMmdb *db = atlas_mmdb_open_mem(data, size);
    if (!db) return 0;

    char country[64] = "", city[64] = "", isp[64] = "", asn[32] = "";
    (void)atlas_mmdb_lookup(db, "8.8.8.8", country, sizeof(country),
                            city, sizeof(city), isp, sizeof(isp), asn, sizeof(asn));
    (void)atlas_mmdb_lookup(db, "1.1.1.1", country, sizeof(country),
                            city, sizeof(city), isp, sizeof(isp), asn, sizeof(asn));
    atlas_mmdb_close(db);
    return 0;
}
