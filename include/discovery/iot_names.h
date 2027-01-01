/*
 * iot_names.h — A lamp, a camera or a television, recognised by the cloud it talks to.
 *
 * The app of the maker asks for the same names as the device. What tells them apart is how little
 * else a device wants to know: a lamp asks for a handful of names, a phone for hundreds.
 */
#ifndef IOT_NAMES_H
#define IOT_NAMES_H

#include <stdint.h>

#define IOT_OTHERS 12

typedef struct {
    double   first;                     /* time of the first question; 0 = none */
    uint32_t other[IOT_OTHERS];         /* sites that belong to no maker */
    uint8_t  others, full;              /* full: too many, this is no such device */
    uint8_t  maker, mixed;              /* index + 1; mixed: several makers */
    uint16_t hits;
} IotNames;

/* A question for the DNS. */
void iot_names_note(IotNames *n, const char *name, double ts);
/* 1 = it is one: kind is "IoT", "IP Camera", "Media" or "Printer". */
int  iot_names_verdict(const IotNames *n, double ts, const char **kind, const char **maker);

#endif
