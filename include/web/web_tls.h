/*
 * web_tls.h — Automatic Local Root CA + SAN Server Certificate Lifecycle (OpenSSL)
 *
 * Generates <data_dir>/certs/ca.crt + ca.key and a CA-signed server.pem bundle
 * containing DNS:localhost, IP:127.0.0.1, and the detected LAN IPv4 address.
 * Supports installing custom enterprise/Let's Encrypt TLS cert + key pairs.
 */
#ifndef ASHWIRE_WEB_TLS_H
#define ASHWIRE_WEB_TLS_H

#include <stddef.h>

typedef struct {
    int  ready;
    int  is_custom;
    char ca_cert_path[512];
    char server_pem_path[512];
    char sha256_fp[65];
    char key_pin[56];       /* "sha256//<base64>" of the public key, as curl --pinnedpubkey takes it */
    char lan_ip[46];
} WebTlsInfo;

/* Ensure valid TLS certs exist (regenerates leaf if LAN IP changed). */
int  web_tls_ensure(const char *lan_ip, WebTlsInfo *out_info);

/* Validate & install user-supplied PEM cert + private key into <config_dir>/tls.{crt,key}. */
int  web_tls_install_custom(const char *cert_pem, size_t cert_len,
                            const char *key_pem, size_t key_len,
                            char *err_out, size_t err_sz);

void web_tls_get_info(WebTlsInfo *out);

#endif /* ASHWIRE_WEB_TLS_H */
