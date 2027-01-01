/*
 * warden_web.h — Attacks in web requests.
 *
 * A word is no attack: a wiki about Linux contains "/etc/passwd", and a shell script is copied
 * every day. An attack is a piece of a foreign language where a value belongs: SQL that closes a
 * quotation mark, a command behind a semicolon, a path that climbs out of its folder. So the
 * request is taken apart first, its disguise is removed, and each part is read for itself.
 */
#ifndef WARDEN_WEB_H
#define WARDEN_WEB_H

#include <stdint.h>

typedef struct {
    const char *sig, *severity;
    int         at_once;        /* dangerous whatever the server answers */
    char        excerpt[56];
} WebAttack;

/* The requests in a piece of a connection, client to server. Returns the number of findings. */
int web_attacks(const uint8_t *data, int len, WebAttack *out, int max);
/* Does a request begin here? */
int web_is_request(const uint8_t *p, int n);

#endif
