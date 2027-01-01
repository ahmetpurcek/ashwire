/*
 * networks.h — a site has more than one network.
 *
 * Two lists of the administrator:
 *   extra_ifaces   more network cards to listen on, next to the main one: the mirror port of a
 *                  second switch, or a VLAN of its own (eth0.20). Cards with an address are
 *                  searched for devices too.
 *   own_networks   address ranges that belong to the site though no card of this computer is in
 *                  them: the VLANs on a mirrored trunk. Devices there are ours, not "the internet".
 * The ranges of the cards themselves count without being listed.
 *
 * Two networks with the same addresses cannot be told apart.
 */
#ifndef NETWORKS_H
#define NETWORKS_H

#include "platform.h"

#include <stdint.h>

#define NETWORKS_CARDS_SETTING "extra_ifaces"
#define NETWORKS_OWN_SETTING   "own_networks"
#define NETWORKS_MAX_CARDS 7
#define NETWORKS_MAX       32
#define NETWORKS_TEXT_MAX  250

typedef struct { uint32_t base, mask; } NetRange;

/* "10.20.0.0/24, 10.30.0.0/16": how many, or -1 with the reason in `err`. */
int  networks_parse(const char *list, NetRange *out, int max, char *err, int err_len);
/* "eth1, eth0.20": how many, or -1. Names of cards that are not there now are fine. */
int  networks_parse_cards(const char *list, char out[][MAX_IFACE_LEN], int max, char *err, int err_len);

/* Reads the settings and tells WARDEN what is ours and SIPHON where to listen. */
void networks_apply(void);
int  networks_cards(char out[][MAX_IFACE_LEN], int max);
/* The address is in a network of this card: ARP reaches it. 1 also when nothing is known. */
int  networks_on_link(const char *iface, const char *ip);
/* The same for many addresses: first the networks of the card, then each address. */
int  networks_of_card(const char *iface, NetRange *out, int max);
int  networks_have(const NetRange *nets, int n, const char *ip);

#endif
