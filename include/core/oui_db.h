/*
 * oui_db.h — Offline IEEE OUI (MAC Vendor) Database with O(log N) binary search
 */
#ifndef ASHWIRE_OUI_DB_H
#define ASHWIRE_OUI_DB_H

#include <stddef.h>

/* Load assets/oui.tsv via FHS resolver; returns entry count or -1 on error */
int  oui_db_init(void);
void oui_db_cleanup(void);
int  oui_db_count(void);

/* Lookup MAC ("AA:BB:CC:DD:EE:FF" or "aa-bb-cc-..." or "AABBCC") -> vendor name.
 * Returns 0 if found, -1 if unknown. */
int  oui_lookup(const char *mac, char *vendor_out, size_t vendor_sz);

/* Heuristic device category from vendor name (e.g. "Apple/Mobile", "Router/AP",
 * "NAS/Storage", "IoT/Camera", "VM/Virtual", "Printer", "Embedded/IoT").
 * Returns NULL if no specific hint. */
const char *oui_guess_device_type(const char *vendor);

#endif /* ASHWIRE_OUI_DB_H */
