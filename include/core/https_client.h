/*
 * https_client.h — one small HTTPS request, for the few places where the engine
 * talks to a server that the administrator named.
 */
#ifndef ASHWIRE_HTTPS_CLIENT_H
#define ASHWIRE_HTTPS_CLIENT_H

#include <stddef.h>

typedef struct {
    const char *method;        /* "GET" when NULL */
    const char *url;           /* https:// only */
    const char *headers;       /* extra lines, each ending in \r\n; NULL = none */
    const char *body;          /* NULL = none */
    const char *pin;           /* "sha256//<base64>" of the server's public key, as curl
                                * writes it. NULL = the system's certificate authorities */
    size_t      max_reply;     /* 0 = 256 KB */
} HttpsRequest;

/* Returns the HTTP status and *reply (NUL-terminated, free() it), or -1 and err.
 * Redirects are not followed. Takes 10 s at most for each network step. */
int https_send(const HttpsRequest *rq, char **reply, char *err, size_t err_sz);

/* 1 = a complete https:// address without user, blanks or control characters */
int https_url_ok(const char *url);

#endif
