/*
 * warden_gate.h — keeps offline PCAP analysis and live detection apart.
 *
 * The sandbox borrows the detector tables: it swaps its own set in, works for a
 * few milliseconds, and swaps the live set back. While its set is in place it
 * holds the gate exclusively. Every other thread passes the gate as "live"
 * before it touches detector state, so it only ever sees live tables.
 * The thread that owns the sandbox passes freely. Live entries may nest.
 *
 * Lock order: gate first, then any module lock. A caller that holds a detector
 * lock (wardensig_lock, ...) and goes on to ids_* or behavior_* must enter the
 * gate before taking that lock.
 */
#ifndef WARDEN_GATE_H
#define WARDEN_GATE_H

#include <stddef.h>

void warden_gate_live_enter(void);
void warden_gate_live_leave(void);

/* Sandbox owner only. */
void warden_gate_sandbox_enter(void);
void warden_gate_sandbox_leave(void);
int  warden_gate_live_waiting(void);

/* One table that belongs to either side; shadow is allocated zeroed on demand. */
typedef struct {
    void  *live;
    size_t size;
    void  *shadow;
} WardenSwap;

/* Returns 0, or -1 if memory ran out (nothing swapped yet). */
int  warden_swap_alloc(WardenSwap *t, int n);
void warden_swap_exchange(WardenSwap *t, int n);
void warden_swap_free(WardenSwap *t, int n);

/* Per-module tables outside warden.c, called with the gate held exclusively. */
int  warden_stream_sandbox_alloc(void);
void warden_stream_sandbox_exchange(void);
void warden_stream_sandbox_free(void);
int  warden_defrag_sandbox_alloc(void);
void warden_defrag_sandbox_exchange(void);
void warden_defrag_sandbox_free(void);
int  wardensig_sandbox_alloc(void);
void wardensig_sandbox_exchange(void);
void wardensig_sandbox_free(void);
int  quic_sni_sandbox_alloc(void);
void quic_sni_sandbox_exchange(void);
void quic_sni_sandbox_free(void);
void slowscan_sandbox_exchange(void);
void slowscan_sandbox_free(void);

#endif
