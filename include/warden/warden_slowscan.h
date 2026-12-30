/*
 * warden_slowscan.h: port scans that are spread over hours.
 *
 * The rate based scan rules forget a device after a few minutes, so a scan with
 * long pauses (nmap -T1 waits 15 s, -T0 waits 5 min between probes) never adds
 * up. This module remembers for 24 hours which internal ports each device tried
 * and how that ended. Only failed attempts count: a real client knows which
 * services exist, somebody who is looking for them mostly runs into closed ports.
 */
#ifndef WARDEN_SLOWSCAN_H
#define WARDEN_SLOWSCAN_H

#include <stdint.h>

#define SLOWSCAN_WINDOW_SEC   86400
#define SLOWSCAN_PORTS        15   /* different closed ports on one device */
#define SLOWSCAN_HOSTS        25   /* different devices that refuse the same port */
#define SLOWSCAN_MARGIN       4    /* failures must outnumber successes by this much */

typedef enum { SLOWSCAN_NONE = 0, SLOWSCAN_ONE_HOST, SLOWSCAN_ONE_PORT } SlowScanKind;

typedef struct {
    int    failed;      /* refused or unanswered */
    int    answered;
    double first, last; /* first and last failed attempt */
    char   sample[48];  /* a few of the ports (ONE_HOST) or addresses (ONE_PORT) */
} SlowScanFinding;

/* Feed every TCP packet between two internal devices (addresses in host order).
 * On a finding *who and *target are the scanning device and the last target. */
SlowScanKind slowscan_feed(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                           uint8_t tcp_flags, double ts,
                           uint32_t *who, uint32_t *target, uint16_t *port,
                           SlowScanFinding *out);
/* Same for a finished TCP flow a router reports: `flags` are all flags of the
 * flow together. A client that only ever sent a SYN got no connection. */
SlowScanKind slowscan_feed_flow(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                                uint8_t flags, double ts,
                                uint32_t *who, uint32_t *target, uint16_t *port,
                                SlowScanFinding *out);
void slowscan_set_params(int window_sec, int port_thr);
void slowscan_reset(void);

#endif
