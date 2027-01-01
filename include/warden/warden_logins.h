/*
 * warden_logins.h — Did a sign-in work, and how often did it not?
 *
 * Connections are not counted, a web application opens hundreds to its database. What counts is
 * the answer of the server. Most protocols say it in plain text. SSH hides it, but not its size:
 * the "success" message is the shortest one there is, always 16 bytes shorter than the "you may
 * try" before it (verified with OpenSSH and three ciphers; Zeek uses the same property).
 */
#ifndef WARDEN_LOGINS_H
#define WARDEN_LOGINS_H

#include <stdint.h>

typedef struct {
    uint32_t src, dst;
    uint16_t sport, dport;
    uint32_t seq;
    uint8_t  flags;
    const uint8_t *data;
    int      len;
} LoginPacket;

typedef struct {
    uint32_t client, server;
    uint16_t sport, port;       /* of the connection that made it clear */
    uint16_t kind;              /* the port this protocol normally has: 22 = SSH, 80 = web */
    int      failed;            /* refused sign-ins */
    int      span;              /* within so many seconds */
    int      said;              /* 1 = the server said so, 0 = only short, useless connections */
} LoginFinding;

typedef enum { LOGINS_NOTHING = 0, LOGINS_GUESSING, LOGINS_GUESSING_FAST, LOGINS_BROKEN_IN } LoginVerdict;

/* Every TCP packet. */
LoginVerdict logins_feed(const LoginPacket *p, double ts, LoginFinding *out);
/* An answer of a web server that is not in the packets as such (HTTP/2). */
LoginVerdict logins_web(uint32_t client, uint32_t server, uint16_t sport, uint16_t port, int status, double ts, LoginFinding *out);
void logins_reset(void);
void logins_sandbox_exchange(void);
void logins_sandbox_free(void);

#endif
