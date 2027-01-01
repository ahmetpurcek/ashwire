/*
 * hands_off.h — devices that no tool may touch.
 *
 * Ashwire sees them, watches their traffic where it passes anyway, and reports what it finds. It
 * never blocks, redirects, slows down or port-scans them, whoever asks: a person, AEGIS, the AI
 * Analyst or the API. That is why the tools themselves ask here, at their lowest level, and not
 * the buttons.
 *
 * The list is that of the safe devices of AEGIS (aegis_safelist_*), with a mark. A device is known
 * by its MAC address, so it stays protected with another IP address; the addresses it has now come
 * from the search for devices.
 */
#ifndef HANDS_OFF_H
#define HANDS_OFF_H

#include "arp_scanner.h"

#define HANDS_OFF_MAX 256
#define HANDS_OFF_WHY "This device is on the list of devices that Ashwire never touches"

/* The whole list: IP or MAC addresses. Replaces the one before. */
void hands_off_set(const char (*values)[64], int n);
/* Which addresses the devices have now. */
void hands_off_learn(const ScanResults *scan);
/* Either may be NULL or "". */
int  hands_off(const char *ip, const char *mac);

#endif
