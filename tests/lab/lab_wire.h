/*
 * lab_wire.h — In-memory Ethernet segment for the ARP engine
 *
 * The test executable is linked with `-Wl,--wrap=...` for the socket calls the
 * ARP code uses. Every AF_PACKET socket the engine opens becomes a virtual port
 * on this segment: frames it "sends" are recorded here and never reach the
 * kernel, and ARP requests for a mock device are answered from the inventory.
 * Interface "lab0" exists only in these wrappers.
 */
#ifndef ASHWIRE_LAB_WIRE_H
#define ASHWIRE_LAB_WIRE_H

#include "arp_scanner.h"

void lab_wire_attach(const ScanResults *devices);   /* who answers ARP */
void lab_wire_reset(void);                          /* forget recorded frames */

typedef struct {
    int frames;            /* everything the engine tried to transmit        */
    int arp_requests;      /* ordinary who-has                               */
    int forged_replies;    /* ARP replies binding a foreign IP to our MAC    */
    int restored;          /* ARP replies carrying the true owner's MAC      */
    int victims;           /* distinct devices that received a forged reply  */
    char victim_ip[64][MAX_IP_LEN];
} LabWireStats;
void lab_wire_stats(LabWireStats *out);
int  lab_wire_is_victim(const LabWireStats *s, const char *ip);

#endif
