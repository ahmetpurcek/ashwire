/*
 * lab_traffic.h — Synthetic network: device inventory, protocol-correct frames, pcap output
 *
 * Every frame is fabricated here: valid IPv4/TCP/UDP checksums, complete TCP
 * sessions (handshake, data, ACKs, FIN), DNS answers that match their queries,
 * parseable TLS ClientHello records. Public addresses are from the RFC 5737 /
 * RFC 2544 documentation and benchmark ranges. Timing comes from a seeded
 * generator, so a failure is reproducible.
 */
#ifndef ASHWIRE_LAB_TRAFFIC_H
#define ASHWIRE_LAB_TRAFFIC_H

#include "arp_scanner.h"
#include <stdint.h>

typedef struct {
    const char *ip, *mac, *hostname, *vendor, *type;
    RiskLevel   risk;
} LabHost;

enum {                       /* index into lab_office[] */
    H_GW, H_SENSOR, H_NAS, H_PRINTER, H_LAPTOP1, H_LAPTOP2, H_DESKTOP,
    H_PHONE, H_TV, H_CAMERA, H_DC, H_COUNT
};
extern const LabHost lab_office[H_COUNT];

/* Discovery result for the first `n` office hosts (H_COUNT = all). */
void lab_office_scan(ScanResults *out, int n);

typedef struct LabCap LabCap;
LabCap *lab_cap_new(double start_ts, unsigned seed);
/* Sorts by time, writes a classic Ethernet pcap, frees `c`. Returns frame count. */
int     lab_cap_write(LabCap *c, const char *path);

/* Sends the unicast traffic over IPv6 instead when the file is written. Every
 * office device then uses three addresses side by side, a different one per
 * connection, announced by Neighbor Discovery. ASHWIRE_LAB_IPV6=1 does it for
 * every capture. */
void    lab_cap_ipv6(LabCap *c);
void    lab_ip6_text(const char *ip4, int which, char out[46]);   /* which = 0..2 */
/* Neighbor Discovery: 135 = asks for `target`, 136 = `target` is mine. */
void    lab_ndp(LabCap *c, double ts, int type, const char *smac, const char *src, const char *target);

double   lab_rand(LabCap *c, double lo, double hi);
void     lab_raw(LabCap *c, double ts, const uint8_t *frame, int len);

typedef struct {
    const char *client, *server;      /* dotted IPv4 */
    uint16_t    sport, dport;
    const void *request;  int request_len;
    int         response_len;         /* filler bytes sent back by the server */
    int         upload_len;           /* filler bytes sent after the request  */
    double      rtt;                  /* seconds, 0 = 20 ms */
} LabTcp;
/* Complete session; returns the time of the last frame. */
double lab_tcp(LabCap *c, double ts, const LabTcp *s);
void lab_tcp_flags(LabCap *c, double ts, const char *src, const char *dst,
                   uint16_t sport, uint16_t dport, uint8_t flags);
/* Probe answered by a closed port: SYN, RST/ACK. */
void lab_syn_closed(LabCap *c, double ts, const char *src, const char *dst,
                    uint16_t sport, uint16_t dport);

void lab_udp(LabCap *c, double ts, const char *src, const char *dst,
             uint16_t sport, uint16_t dport, const void *data, int len);
/* Query + answer. answer_ip NULL = NXDOMAIN. */
void lab_dns(LabCap *c, double ts, const char *client, const char *resolver,
             const char *name, const char *answer_ip);
void lab_ping(LabCap *c, double ts, const char *src, const char *dst, int answered);
/* op 1 = request, 2 = reply */
void lab_arp(LabCap *c, double ts, int op, const char *smac, const char *sip,
             const char *tmac, const char *tip);
void lab_dhcp_offer(LabCap *c, double ts, const char *server_mac, const char *server_ip,
                    const char *client_mac, const char *offered_ip, const char *router_ip);
/* TLS session: ClientHello with SNI, opaque response. */
double lab_tls(LabCap *c, double ts, const char *client, const char *server,
               uint16_t sport, const char *sni, int response_len, int upload_len);

/* One simulated working day (hours * 3600 s) of the office: DHCP, ARP, DNS, web
 * browsing, NTP, chat keepalives, cloud sync polling, printing, NAS file copies,
 * camera upload, OS update, nightly backup. Nothing in it is an attack. */
void lab_benign_day(LabCap *c, double ts0, double hours);

#endif
