/*
 * warden_http.h — What a web server and its client really said.
 *
 * A request can be packed: in chunks, with gzip, or as HTTP/2 with compressed header lines. Whoever
 * searches the bytes on the wire finds nothing. This module follows such connections from their
 * beginning and hands out each message unpacked, in the form of HTTP/1.1, so that one set of rules
 * reads all of them.
 *
 * Everything has a limit, because an attacker writes the input: memory for each connection, the
 * size of each message, and how much is unpacked for a connection in all (Suricata had to learn
 * each of these: CVE-2025-64334, CVE-2026-46387, CVE-2026-63452).
 */
#ifndef WARDEN_HTTP_H
#define WARDEN_HTTP_H

#include <stdint.h>
#include <time.h>

enum {      /* what is wrong with a message */
    HTTP_TWO_LENGTHS = 1,       /* two ways to say how long it is: proxy and server may disagree */
    HTTP_ODD_CHUNKED = 2,       /* "chunked", written so that some do not recognise it */
    HTTP_BOMB        = 4,       /* a few bytes that unpack to a multiple of the limit */
    HTTP_LINE_BREAK  = 8,       /* HTTP/2: a line break within a header line */
    HTTP_HEADER_FLOOD = 16,     /* header lines without an end */
};

typedef struct {
    uint8_t  a[16], b[16];      /* who sends, who receives */
    uint16_t port_a, port_b;
} HttpKey;

typedef struct {
    int            to_server;
    uint32_t       stream;      /* HTTP/2: one of many exchanges in the connection; else 0 */
    int            status;      /* of an answer */
    unsigned       wrong;       /* HTTP_... */
    const uint8_t *text;        /* as HTTP/1.1, unpacked; valid during the call */
    int            len;
} HttpPiece;
typedef void (*http_piece_fn)(const HttpPiece *p, void *ctx);

enum { HTTP_BEGIN = 1, HTTP_LOST = 2, HTTP_END = 4 };
/* The next bytes that k->a sends to k->b. HTTP_BEGIN: a new connection. HTTP_LOST: something before
 * them is missing. HTTP_END: nothing more comes from there. Plain messages are not handed out:
 * they can be read as they are. */
void http_feed(const HttpKey *k, const uint8_t *d, int n, int how, http_piece_fn fn, void *ctx);
void http_reset(void);
void http_sandbox_exchange(void);
void http_sandbox_free(void);

/* gzip, zlib or raw deflate. Returns the bytes written (at most cap), -1 = not one of them.
 * *more: there would be more than cap. Half a message gives what is in the half. */
int http_inflate(const uint8_t *in, int n, uint8_t *out, int cap, int *more);

#endif
