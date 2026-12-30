/*
 * zones.h — where devices are: an office, a floor, a department.
 *
 * A zone has a name, a building, a floor and address ranges. A device belongs to
 * the zone it was assigned to by hand, else to the zone with the narrowest range
 * that contains its address, else to none. By hand is for networks where one
 * range covers the whole building; it follows the device's MAC address.
 * Zones only describe. Nothing is blocked or watched because of one.
 */
#ifndef ASHWIRE_ZONES_H
#define ASHWIRE_ZONES_H

#include "platform.h"
#include <stddef.h>

#define ZONE_MAX          128
#define ZONE_MAX_RANGES   16
#define ZONE_MAX_ASSIGNED 8192
#define ZONE_RANGE_LEN    (MAX_IP_LEN + 5)   /* address/prefix */

typedef struct {
    int  id;                                  /* > 0; 0 = a new one */
    char name[64];
    char building[64];                        /* may be empty */
    int  level;                               /* floor: 0 = ground, below: negative */
    int  range_n;
    char range[ZONE_MAX_RANGES][ZONE_RANGE_LEN];
} Zone;

void zones_reload(void);                      /* read again from the database */
int  zones_list(Zone *out, int max);          /* by building, highest floor first */
int  zones_save(Zone *z, char *err, size_t err_sz);   /* its id, or -1 and why */
int  zones_delete(int id);                    /* 1 = gone, 0 = there was none */
/* id 0 = back to the address ranges. 0 = done, -1 = no such zone, not a MAC address, or full */
int  zones_assign(const char *mac, int id);
int  zones_of(const char *ip, const char *mac, int *by_hand);   /* id, 0 = none */

#endif
