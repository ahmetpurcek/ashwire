/*
 * device_addr.h — which device does an IPv6 address belong to?
 *
 * A device has one IPv4 address but several IPv6 ones, and changes the
 * temporary ones daily (RFC 8981). Judged address by address, one attacker is
 * many harmless devices. Neighbor Discovery tells the MAC behind each address
 * and ARP the IPv4 address of that MAC, so IPv6 traffic is counted under the
 * device's IPv4 address. A device without one goes by its first IPv6 address.
 *
 * WARDEN's tables are keyed by a 32-bit address. What has no IPv4 address gets
 * a number from 240.0.0.0/4 instead, which no real packet carries. It is only
 * valid inside this process: print it with devaddr_text().
 */
#ifndef DEVICE_ADDR_H
#define DEVICE_ADDR_H

#include <stddef.h>
#include <stdint.h>

#define DEVADDR_INSIDE 0x08000000u
#define DEVADDR_GROUP  0x04000000u      /* multicast: on this network, but not a device */

static inline int devaddr_is_id(uint32_t ip) { return (ip >> 28) == 0xF && ip != 0xFFFFFFFFu; }
static inline int devaddr_id_inside(uint32_t id) { return (id & DEVADDR_INSIDE) != 0; }

static inline int devaddr_id_is_device(uint32_t id) { return (id & (DEVADDR_INSIDE | DEVADDR_GROUP)) == DEVADDR_INSIDE; }

/* Host-order IPv4 address of the device, or its number. */
uint32_t devaddr_id(const uint8_t ip6[16]);
uint32_t devaddr_parse(const char *ip);              /* IPv4 or IPv6 text; 0 = neither */
int      devaddr_text(uint32_t id, char *out, size_t sz);   /* 0 = the number is no longer known */

int      devaddr_ip6(uint32_t id, uint8_t ip6[16]);         /* same, as an address */

/* An IPv6 address or network ("2001:db8::/32") of a threat list. */
typedef struct { uint8_t net[16]; int bits; } DevAddrNet;
int      devaddr_net_parse(const char *text, DevAddrNet *out);     /* 1 = it is one */
int      devaddr_net_has(const DevAddrNet *n, const uint8_t ip6[16]);

/* The address the device goes by, for an address one of its connections used. */
void     devaddr_device(const char *ip, char out[46]);

/* From Neighbor Discovery, which routers do not forward: the address is on this link. */
void devaddr_learn(const uint8_t ip6[16], const uint8_t mac[6]);
/* Register a trusted local LAN IPv6 prefix (from local NICs or config). */
void devaddr_add_prefix(const uint8_t ip6[16]);
void devaddr_init_local_prefixes(void);
/* From any packet that did not come through a router: only new addresses of a known prefix. */
void devaddr_seen(const uint8_t ip6[16], const uint8_t mac[6]);
void devaddr_set_ipv4(const uint8_t mac[6], uint32_t ip);
/* The device used this address, or says so: with ARP spoofing it may be another
 * device's. The first owner of an address and the first address of a device
 * count for as long as they are in use. */
void devaddr_claim_ipv4(const uint8_t mac[6], uint32_t ip, int64_t now);

/* The IPv6 addresses this device ("aa:bb:cc:dd:ee:ff") used last, latest first. */
#define DEVADDR_LIST 8
int  devaddr_list(const char *mac, char out[DEVADDR_LIST][46]);
void devaddr_reset(void);

void devaddr_sandbox_exchange(void);
void devaddr_sandbox_free(void);

#endif
