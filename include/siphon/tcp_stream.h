/*
 * tcp_stream.h — SIPHON TCP Stream Reassembly / Follow TCP Stream (Sprint 3)
 *
 * Offline PCAP'ten tek bir TCP akisinin iki yonunu seq numaralarina gore
 * (retransmit / out-of-order / overlap / wrap-aware) yeniden birlestirir.
 * CLI: ashwire --follow <pcap> --flow <ip>:<port>-<ip>:<port> [--hex]
 * Kutuphane API'si GUI "Follow TCP Stream" gorunumu icin de kullanilabilir.
 */
#ifndef TCP_STREAM_H
#define TCP_STREAM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define TCP_STREAM_MAX_BYTES_DEFAULT (4u * 1024u * 1024u)

typedef struct {
    char client_ip[46];
    char server_ip[46];
    int  client_port;
    int  server_port;

    unsigned char *c2s;          /* istemci -> sunucu birlesik veri */
    size_t c2s_len;
    int    c2s_truncated;
    unsigned char *s2c;          /* sunucu -> istemci birlesik veri */
    size_t s2c_len;
    int    s2c_truncated;

    uint64_t c2s_pkts, s2c_pkts;
    uint64_t c2s_bytes_seen, s2c_bytes_seen;
} TcpStreamPair;

/* pcap/pcapng dosyasindan akisi cikarir.
 * Donus: 0 basarili, -1 hata (err dolar), -2 akis bulunamadi. */
int  tcp_stream_follow_pcap(const char *pcap_path,
                            const char *ip_a, int port_a,
                            const char *ip_b, int port_b,
                            size_t max_bytes, TcpStreamPair *out,
                            char *err, size_t errsz);

void tcp_stream_free(TcpStreamPair *p);

/* Renkli (ANSI) ASCII / hex gorunum. color!=0 ise istemci kirmizi, sunucu mavi. */
int  tcp_stream_print(const TcpStreamPair *p, int hex_mode, FILE *out, int color);

#endif /* TCP_STREAM_H */
