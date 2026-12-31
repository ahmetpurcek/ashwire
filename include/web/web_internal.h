/*
 * web_internal.h — Shared HTTP/JSON/Auth/Upload Helpers for src/web/
 */
#ifndef ASHWIRE_WEB_INTERNAL_H
#define ASHWIRE_WEB_INTERNAL_H

#include "civetweb.h"
#include "ai_json.h"
#include "web_auth.h"
#include "web_server.h"

#include <stddef.h>

#define WEB_MAX_JSON_BODY   (2u * 1024u * 1024u)
#define WEB_MAX_UPLOAD_PCAP (100u * 1024u * 1024u)
#define WEB_MAX_UPLOAD_DOC  (10u * 1024u * 1024u)

/* Common HTTP security headers included in every response.
 * Note: HSTS is intentionally omitted for self-signed local LAN IP certs so
 * browsers on other LAN devices can accept the local certificate before
 * installing ashwire-root-ca.crt. */
#define WEB_SEC_HEADERS \
    "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss: https:; font-src 'self' data:; frame-ancestors 'none'\r\n" \
    "X-Frame-Options: DENY\r\n" \
    "X-Content-Type-Options: nosniff\r\n" \
    "Referrer-Policy: no-referrer\r\n" \
    "Cache-Control: no-store\r\n"

/* Every open tab holds one worker thread for its live connection. There must be more
 * workers than tabs, or nobody gets an answer any more, not even the sign-in page. */
#define WEB_WS_MAX_CLIENTS 128
#define WEB_WORKERS        "192"

/* Request context populated by auth middleware */
typedef struct {
    int               authenticated;
    int               is_admin;
    StorageWebSession session;
    char              client_ip[64];
    char              method[16];
    char              uri[512];
} WebReqCtx;

/* HTTP helpers implemented in web_server.c */
int        web_is_dev_mode(void);
void       web_get_client_ip(struct mg_connection *conn, char *out, size_t sz);
int        web_get_cookie(struct mg_connection *conn, const char *name, char *out, size_t sz);
int        web_get_query_param(struct mg_connection *conn, const char *name, char *out, size_t sz);
int        web_get_query_int(struct mg_connection *conn, const char *name, int def_val);
char      *web_read_body(struct mg_connection *conn, size_t max_bytes, size_t *out_len);
AiJsonVal *web_read_json(struct mg_connection *conn, size_t max_bytes);

int        web_send_json(struct mg_connection *conn, int status, const char *json_str);
int        web_send_buf(struct mg_connection *conn, int status, const AiBuf *b);
int        web_send_error(struct mg_connection *conn, int status, const char *msg);
int        web_send_ok(struct mg_connection *conn, const char *msg);
int        web_send_file_download(struct mg_connection *conn, const char *filepath,
                                  const char *content_type, const char *download_name);
int        web_send_mem_download(struct mg_connection *conn, const void *data, size_t len,
                                 const char *content_type, const char *download_name);

/* Safe single-segment filename validator (blocks .., /, \, NUL, control chars) */
int        web_valid_filename(const char *name);

/* JSON builder convenience helpers */
void       web_jb_kv_str(AiBuf *b, int *first, const char *k, const char *v);
void web_jb_kv_ipv6(AiBuf *b, int *first, const char *mac);   /* "ipv6":[...] of this device */
void       web_jb_kv_int(AiBuf *b, int *first, const char *k, long long v);
void       web_jb_kv_uint(AiBuf *b, int *first, const char *k, unsigned long long v);
void       web_jb_kv_dbl(AiBuf *b, int *first, const char *k, double v);
void       web_jb_kv_bool(AiBuf *b, int *first, const char *k, int v);

/* Route group dispatchers (return 1 if handled, 0 if not matched) */
int        web_api_handle_core(struct mg_connection *conn, const WebReqCtx *ctx);
int        web_api_handle_security(struct mg_connection *conn, const WebReqCtx *ctx);

#endif /* ASHWIRE_WEB_INTERNAL_H */
