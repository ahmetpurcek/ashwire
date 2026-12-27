/*
 * atlas_mmdb.h — Sprint 5: çevrimdışı MaxMind MMDB (GeoIP2) okuyucusu.
 * Harici libmaxminddb bağımlılığı olmadan ülke/şehir/ASN alanlarını okur.
 */
#ifndef ATLAS_MMDB_H
#define ATLAS_MMDB_H

#include <stddef.h>

typedef struct AtlasMmdb AtlasMmdb;

AtlasMmdb *atlas_mmdb_open(const char *path);
AtlasMmdb *atlas_mmdb_open_mem(const unsigned char *data, size_t len);
void       atlas_mmdb_close(AtlasMmdb *db);
int        atlas_mmdb_is_loaded(const AtlasMmdb *db);
int        atlas_mmdb_lookup(AtlasMmdb *db, const char *ipv4,
                             char *country, size_t country_sz,
                             char *city, size_t city_sz,
                             char *isp, size_t isp_sz,
                             char *asn, size_t asn_sz);

#endif /* ATLAS_MMDB_H */
