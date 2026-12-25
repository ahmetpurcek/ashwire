/*
 * warden_defrag.h — WARDEN v4 IPv4 & IPv6 Fragment Reassembly Engine
 *
 * Reassembles fragmented IPv4 packets and IPv6 Fragment Extension Header (44)
 * datagrams with bounded memory, 30s expiration, and RFC 815 / BSD-policy
 * overlapping-fragment evasion detection.
 */
#ifndef WARDEN_DEFRAG_H
#define WARDEN_DEFRAG_H

#include <stdint.h>
#include <time.h>

#define WD_MAX_PKT_SIZE  16384

/* Return values for warden_defrag_ipv4 / warden_defrag_ipv6 */
#define WD_NOT_FRAG       0   /* Packet is not fragmented; process directly */
#define WD_INCOMPLETE     1   /* Fragment buffered; waiting for remaining pieces */
#define WD_REASSEMBLED    2   /* Complete IP packet written to out_buf / *out_len */
#define WD_ERROR         -1   /* Malformed / oversized / dropped fragment */

void warden_defrag_init(void);
void warden_defrag_reset(void);
void warden_defrag_cleanup(void);

int warden_defrag_ipv4(const uint8_t *ip_pkt, int ip_len, time_t now,
                       uint8_t *out_buf, int out_cap, int *out_len,
                       int *overlap_evasion);

int warden_defrag_ipv6(const uint8_t *ip6_pkt, int ip6_len, int frag_hdr_off,
                       time_t now, uint8_t *out_buf, int out_cap, int *out_len,
                       int *overlap_evasion);

#endif /* WARDEN_DEFRAG_H */
