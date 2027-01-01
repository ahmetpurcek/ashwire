/*
 * warden_attempts.h — How did a TCP connection attempt end?
 *
 * A SYN alone says nothing: a browser sends dozens. What counts is the outcome. Refused or
 * unanswered attempts are what somebody collects who looks for open ports; connections that the
 * client never finishes are what a flood is made of.
 */
#ifndef WARDEN_ATTEMPTS_H
#define WARDEN_ATTEMPTS_H

#include <stdint.h>

#define ATTEMPT_ANSWER_SEC 3.0      /* no reply for this long = nobody there */

typedef struct {
    uint32_t src, dst;              /* host order, or device ids (device_addr.h) */
    uint16_t sport, dport;
    uint8_t  smac[6], dmac[6];
    uint8_t  src6[16], is6;         /* the address that was used, when src is a device */
    double   ts;                    /* of the SYN */
} Attempt;

typedef enum {
    ATTEMPT_FAILED = 1,     /* refused, unanswered, or dropped by the client right after the answer */
    ATTEMPT_UNFINISHED = 2  /* the client never completed the handshake (FAILED | UNFINISHED possible) */
} AttemptEnd;

typedef void (*attempt_fn)(const Attempt *a, int end);

/* Every TCP packet. Calls `fn` for attempts whose end is known now. */
void attempts_feed(const Attempt *pkt, uint8_t tcp_flags, double ts, attempt_fn fn);
/* Time goes by: attempts that nobody answered. Cheap, for every packet. */
void attempts_tick(double ts, attempt_fn fn);
void attempts_reset(void);
/* The analysis of a file has a table of its own. */
void attempts_sandbox_exchange(void);
void attempts_sandbox_free(void);

#endif
