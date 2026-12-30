/*
 * quic_sni.h — QUIC Initial paketinden istemci TLS SNI cikarimi.
 *
 * Arbiter motoru, UDP/443 trafiginde (HTTP/3) hangi siteye
 * gidildigini gormek icin QUIC Initial paketini cozer: RFC 9001 geregi
 * Initial paketler, DCID turevli sabit tuz ile sifrelenir; bu yuzden
 * anahtar/IV/HP degerleri elle turetilebilir.
 *
 * OpenSSL (libcrypto) yoksa cikarim yapilamaz; quic_sni_available() 0 doner
 * ve motor ICMP fallback'e duser (istemciyi TCP/TLS'e zorlar).
 */
#ifndef QUIC_SNI_H
#define QUIC_SNI_H

/* data = UDP yuku basi (QUIC long header). Basariliysa 1 + out'a kucuk
 * harfli SNI yazilir, aksi halde 0. */
int quic_sni_extract(const unsigned char *data, int len, char *out, int out_len);

/* Faz 1: QUIC v1 & v2 (RFC 9369) + multi-packet ML-KEM CRYPTO reassembly.
 * Extracts lowercase SNI and FoxIO QUIC JA4 ("q13...") into sni_out / ja4_out.
 * Returns 1 if SNI or JA4 was extracted, 0 otherwise. */
int quic_initial_inspect(const unsigned char *data, int len,
                         char *sni_out, int sni_len,
                         char *ja4_out, int ja4_len);

#include <time.h>

/* Clear multi-packet QUIC CRYPTO reassembly cache (lifecycle / test reset). */
void quic_sni_reset(void);
void quic_sni_set_virtual_clock(time_t ts);

/* OpenSSL destegi derlenmis mi? 0 = yok. */
int quic_sni_available(void);

#endif /* QUIC_SNI_H */
