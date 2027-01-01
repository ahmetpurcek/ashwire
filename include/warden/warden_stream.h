/*
 * warden_stream.h — WARDEN v4 Live Stateful TCP Stream Reassembly Engine
 *
 * Tracks bidirectional TCP flows (IPv4 & IPv6), real 3-way handshake state
 * (for Suricata flow:established), out-of-order segment reassembly, sliding
 * payload window (catches 2-segment split attacks), and overlapping-segment
 * chaff/evasion detection.
 */
#ifndef WARDEN_STREAM_H
#define WARDEN_STREAM_H

#include <stdint.h>
#include <time.h>

#define WST_WIN_SIZE     16384
#define WST_MAX_PIECES   17

void warden_stream_init(void);
void warden_stream_reset(void);
void warden_stream_cleanup(void);

/* Feed a TCP segment into the live reassembler.
 * - src/dst: 16-byte address (IPv4 stored in first 4 bytes, remaining 12 zeroed).
 * - Returns 1 if new contiguous payload bytes were assembled into out_stream
 *   (*out_len bytes, up to out_cap), 0 if control/retransmit/OOO-only.
 * - *out_established: 1 if real TCP 3-way handshake was observed (or bidirectional data).
 * - *out_overlap_evasion: 1 if an overlapping segment carried conflicting bytes. */
int warden_stream_feed(int is_ipv6, const uint8_t src[16], const uint8_t dst[16],
                       uint16_t sport, uint16_t dport, uint32_t seq,
                       uint8_t tcp_flags, const uint8_t *payload, int payload_len,
                       time_t now, uint8_t *out_stream, int out_cap, int *out_len,
                       int *out_established, int *out_overlap_evasion);

/* What the last call of warden_stream_feed() added to the stream, in order; valid until the next
 * call, for the thread that made it. *begin: a new connection, *lost: a hole was skipped before these bytes. */
typedef struct { const uint8_t *d; int n; } WstPiece;
int warden_stream_new(const WstPiece **out, int *begin, int *lost);

/* Holes in connections that were skipped: packets that the capture did not see. */
uint64_t warden_stream_gaps(void);

#endif /* WARDEN_STREAM_H */
