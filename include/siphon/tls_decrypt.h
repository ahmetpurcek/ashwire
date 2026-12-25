/*
 * tls_decrypt.h — SSLKEYLOGFILE TLS 1.2 / 1.3 Stream Decryption for SIPHON
 */
#ifndef ASHWIRE_TLS_DECRYPT_H
#define ASHWIRE_TLS_DECRYPT_H

#include <stddef.h>
#include <stdint.h>

void tls_keylog_init(void);
void tls_keylog_cleanup(void);
int  tls_keylog_load(const char *path); /* returns entries loaded, or -1 on error */
int  tls_keylog_count(void);
void tls_keylog_get_path(char *out, size_t out_sz);

/* Low-level TLS 1.3 AEAD record decryptor (exposed for unit tests & stream engine) */
int tls13_decrypt_record(uint16_t cipher_suite,
                         const unsigned char *traffic_secret, size_t secret_len,
                         uint64_t seq, const unsigned char rec_hdr[5],
                         const unsigned char *ciphertext, size_t ct_len,
                         unsigned char *plain_out, size_t *plain_len,
                         uint8_t *inner_type);

/* Low-level TLS 1.2 CBC (AES-128/256-CBC + HMAC-SHA1/256/384) record decryptor */
int tls12_decrypt_cbc_record(uint16_t cipher_suite,
                             const unsigned char *enc_key, size_t key_len,
                             const unsigned char *mac_key, size_t mac_len,
                             uint64_t seq, const unsigned char rec_hdr[5],
                             const unsigned char *body, size_t body_len,
                             unsigned char *plain_out, size_t *plain_len);

/* Decrypts TLS 1.2 / 1.3 Application Data records across a bidirectional TCP stream.
 * Returns 0 on success (at least one record decrypted), -1 if no matching key/TLS. */
int tls_decrypt_tcp_stream(const unsigned char *c2s, size_t c2s_len,
                           const unsigned char *s2c, size_t s2c_len,
                           unsigned char **plain_c2s, size_t *plain_c2s_len,
                           unsigned char **plain_s2c, size_t *plain_s2c_len,
                           char *info_out, size_t info_sz);

#endif /* ASHWIRE_TLS_DECRYPT_H */
