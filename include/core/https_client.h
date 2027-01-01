/*
 * https_client.h — Shared HTTP/HTTPS client for Ashwire outbound requests
 * (webhooks, router backends, GeoIP lookup, and offline DB downloads).
 */
#ifndef ASHWIRE_HTTPS_CLIENT_H
#define ASHWIRE_HTTPS_CLIENT_H

#include <stddef.h>

typedef struct {
    const char *method;          /* "GET" when NULL */
    const char *url;             /* https:// by default; http:// if allow_http=1 */
    const char *headers;         /* extra lines, each ending in \r\n; NULL = none */
    const char *body;            /* NULL = none */
    const char *pin;             /* "sha256//<base64>" SPKI pin, or NULL for system CA */
    size_t      max_reply;       /* 0 = 256 KB */
    int         allow_http;      /* 0 = https:// only; 1 = allow http:// (LAN routers/webhooks) */
    int         insecure_tls;    /* 0 = verify peer cert (default); 1 = skip CA verify */
    int         timeout_ms;      /* 0 = 10000 ms per network step */
    int         no_redirects;    /* 0 = follow up to 3 redirects; 1 = return 3xx directly */
    char       *resp_headers;    /* optional caller buffer for raw response headers */
    size_t      resp_headers_sz; /* size of resp_headers buffer */
    char       *seen_pin;        /* optional, 56 bytes: the pin of the key that the server showed */
} HttpsRequest;

/* Returns HTTP status code and *reply (NUL-terminated; caller frees), or -1 and err. */
int https_send(const HttpsRequest *rq, char **reply, char *err, size_t err_sz);

/* Stream an HTTPS download directly to dest_path (supports chunked TE & up to 5 redirects).
 * Returns 0 on HTTP 200 with >= 1 byte written, -1 on error (unlinks partial dest_path). */
int https_download_file(const char *url, const char *dest_path,
                        int timeout_ms, char *err, size_t err_sz);

/* 1 = a complete https:// address without user, blanks or control characters */
int https_url_ok(const char *url);

#endif
