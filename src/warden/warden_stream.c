/*
 * warden_stream.c — WARDEN v4 Live Stateful TCP Stream Reassembly & Overlap Evasion Detector
 */
#include "warden_stream.h"
#include "warden_gate.h"
#include "warden_web.h"
#include "slot_index.h"
#include "platform.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define WST_MAX_FLOWS      4096
#define WST_FLOW_TTL       120
#define WST_SLIDE_KEEP     4096
#define WST_MAX_OOO        8
_Static_assert(WST_MAX_PIECES >= 1 + 2 * WST_MAX_OOO, "room for every piece");
#define WST_MAX_OOO_BYTES  4096

typedef struct {
    int      used;
    uint32_t seq;
    int      len;
    uint8_t  data[WST_MAX_OOO_BYTES];
} WstOooSeg;

typedef struct {
    int       has_seq;
    uint32_t  base_seq;      /* seq corresponding to win[0] */
    uint32_t  next_seq;      /* next expected contiguous seq */
    int       win_len;
    int       fresh;         /* at the end of the window, not handed out yet */
    time_t    gap_since;     /* something is missing since then; 0 = nothing */
    uint8_t   win[WST_WIN_SIZE];
    WstOooSeg ooo[WST_MAX_OOO];
} WstDir;

typedef struct {
    int      is_ipv6;
    uint8_t  ep_a[16];
    uint8_t  ep_b[16];
    uint16_t port_a;
    uint16_t port_b;
    int      syn_seen;
    int      synack_seen;
    int      established;
    time_t   last_seen;
    WstDir   dir[2];         /* 0: ep_a -> ep_b, 1: ep_b -> ep_a */
} WstFlow;

static WstFlow        *g_wst_flows = NULL;   /* about 100 KB each, but only pages in use take memory */
static SlotIndex       g_wst_ix;
static pthread_mutex_t g_wst_lock  = PTHREAD_MUTEX_INITIALIZER;

static void wst_lock(void)   { pthread_mutex_lock(&g_wst_lock); }
static void wst_unlock(void) { pthread_mutex_unlock(&g_wst_lock); }

static void wst_ensure_locked(void) {
    if (!g_wst_flows)
        g_wst_flows = (WstFlow *)calloc(WST_MAX_FLOWS, sizeof(WstFlow));
    if (slotidx_init(&g_wst_ix, WST_MAX_FLOWS) != 0) {
        free(g_wst_flows);
        g_wst_flows = NULL;
    }
}

void warden_stream_init(void) {
    wst_lock();
    wst_ensure_locked();
    slotidx_clear(&g_wst_ix);
    wst_unlock();
}

void warden_stream_reset(void) {
    wst_lock();
    slotidx_clear(&g_wst_ix);
    wst_unlock();
}

void warden_stream_cleanup(void) {
    wst_lock();
    free(g_wst_flows);
    g_wst_flows = NULL;
    slotidx_free(&g_wst_ix);
    wst_unlock();
}

/* Empties a flow without touching the buffers. */
static void wst_blank(WstFlow *f) {
    for (int d = 0; d < 2; d++) {
        f->dir[d].has_seq = f->dir[d].win_len = f->dir[d].fresh = 0;
        f->dir[d].gap_since = 0;
        f->dir[d].base_seq = f->dir[d].next_seq = 0;
        for (int i = 0; i < WST_MAX_OOO; i++)
            if (f->dir[d].ooo[i].used) f->dir[d].ooo[i].used = 0;
    }
    f->syn_seen = f->synack_seen = f->established = 0;
}

static WstFlow *wst_get_flow_locked(int is_ipv6, const uint8_t src[16],
                                    const uint8_t dst[16], uint16_t sport,
                                    uint16_t dport, time_t now, int *dir_out) {
    wst_ensure_locked();
    if (!g_wst_flows) return NULL;
    /* Same value for both directions */
    uint32_t h = slotidx_hash_bytes(sport, src, 16) + slotidx_hash_bytes(dport, dst, 16);
    for (int i = slotidx_first(&g_wst_ix, h); i >= 0; i = slotidx_next(&g_wst_ix, i)) {
        WstFlow *f = &g_wst_flows[i];
        if (f->is_ipv6 != is_ipv6) continue;
        int fwd = f->port_a == sport && f->port_b == dport &&
                  memcmp(f->ep_a, src, 16) == 0 && memcmp(f->ep_b, dst, 16) == 0;
        if (!fwd && !(f->port_a == dport && f->port_b == sport &&
                      memcmp(f->ep_a, dst, 16) == 0 && memcmp(f->ep_b, src, 16) == 0)) continue;
        slotidx_touch(&g_wst_ix, i);
        if (now - f->last_seen <= WST_FLOW_TTL) {
            *dir_out = !fwd;
            return f;
        }
        wst_blank(f);           /* the same ports again, but another connection */
        memcpy(f->ep_a, src, 16);
        memcpy(f->ep_b, dst, 16);
        f->port_a = sport;
        f->port_b = dport;
        f->last_seen = now;
        *dir_out = 0;
        return f;
    }
    WstFlow *f = &g_wst_flows[slotidx_take(&g_wst_ix, h)];
    wst_blank(f);
    f->is_ipv6 = is_ipv6;
    memcpy(f->ep_a, src, 16);
    memcpy(f->ep_b, dst, 16);
    f->port_a = sport;
    f->port_b = dport;
    f->last_seen = now;
    *dir_out = 0;
    return f;
}

static _Thread_local WstPiece g_new[WST_MAX_PIECES];
static _Thread_local int      g_new_n, g_new_begin, g_new_lost;

int warden_stream_new(const WstPiece **out, int *begin, int *lost) {
    *out = g_new;
    *begin = g_new_begin;
    *lost = g_new_lost;
    return g_new_n;
}

static void wst_append_contig(WstDir *d, const uint8_t *data, int len) {
    if (len <= 0) return;
    if (g_new_n < (int)(sizeof(g_new) / sizeof(g_new[0]))) g_new[g_new_n++] = (WstPiece){data, len};
    else g_new_lost = 1;
    d->fresh += len;
    d->gap_since = 0;
    if (len >= WST_WIN_SIZE) {
        int drop = len - WST_WIN_SIZE;
        memcpy(d->win, data + drop, WST_WIN_SIZE);
        d->base_seq = d->next_seq + (uint32_t)drop;
        d->win_len = WST_WIN_SIZE;
        d->next_seq += (uint32_t)len;
        return;
    }
    if (d->win_len + len > WST_WIN_SIZE) {
        int keep = WST_SLIDE_KEEP;
        if (keep > d->win_len) keep = d->win_len;
        if (keep + len > WST_WIN_SIZE) keep = WST_WIN_SIZE - len;
        int drop = d->win_len - keep;
        if (drop > 0) {
            memmove(d->win, d->win + drop, (size_t)keep);
            d->base_seq += (uint32_t)drop;
            d->win_len = keep;
        }
    }
    memcpy(d->win + d->win_len, data, (size_t)len);
    d->win_len += len;
    d->next_seq += (uint32_t)len;
}

static int wst_check_overlap(const WstDir *d, uint32_t seq, const uint8_t *data, int len) {
    if (!d->has_seq || d->win_len <= 0 || len <= 0) return 0;
    int32_t off = (int32_t)(seq - d->base_seq);
    for (int i = 0; i < len; i++) {
        int pos = off + i;
        if (pos >= 0 && pos < d->win_len) {
            if (d->win[pos] != data[i]) return 1; /* conflicting overlap = evasion! */
        }
    }
    return 0;
}

static int wst_drain_ooo(WstDir *d, int *overlap_evasion) {
    int appended = 0;
    int progressed = 1;
    while (progressed) {
        progressed = 0;
        for (int i = 0; i < WST_MAX_OOO; i++) {
            if (!d->ooo[i].used) continue;
            int32_t diff = (int32_t)(d->ooo[i].seq - d->next_seq);
            if (diff <= 0) {
                if (wst_check_overlap(d, d->ooo[i].seq, d->ooo[i].data, d->ooo[i].len)) {
                    if (overlap_evasion) *overlap_evasion = 1;
                }
                uint32_t uskip = d->next_seq - d->ooo[i].seq;
                if (uskip < (uint32_t)d->ooo[i].len) {
                    int skip = (int)uskip;
                    wst_append_contig(d, d->ooo[i].data + skip, d->ooo[i].len - skip);
                    appended = 1;
                }
                d->ooo[i].used = 0;
                progressed = 1;
            }
        }
    }
    return appended;
}

static uint64_t g_wst_gaps;

uint64_t warden_stream_gaps(void) { return __atomic_load_n(&g_wst_gaps, __ATOMIC_RELAXED); }

/* A mirror port loses a segment now and then. It does not come again, the two that talk have it.
 * So after a moment reading goes on behind the hole, as a new beginning. */
static void wst_skip_gap(WstDir *d, uint32_t seq) {
    for (int i = 0; i < WST_MAX_OOO; i++)
        if (d->ooo[i].used && (int32_t)(d->ooo[i].seq - seq) < 0) seq = d->ooo[i].seq;
    d->base_seq = d->next_seq = seq;
    d->win_len = d->fresh = 0;
    d->gap_since = 0;
    g_new_lost = 1;
    __atomic_fetch_add(&g_wst_gaps, 1, __ATOMIC_RELAXED);
}

/* How much of the end of the window has to be read (again). A request is read as a whole. In a
 * long transfer only what is new counts, and a piece before it, for what was cut in two. */
#define WST_WHOLE   4096
#define WST_STEP    2048
#define WST_OVERLAP 1024
static int wst_due(WstDir *d, int last_piece) {
    const int whole = d->win[0] == 0x16 ? 2 * WST_WHOLE : d->win[0] >= 'A' && d->win[0] <= 'Z' && web_is_request(d->win, d->win_len) ? WST_WIN_SIZE - 1 : WST_WHOLE;
    if (d->win_len <= whole) { d->fresh = 0; return d->win_len; }
    if (d->fresh < WST_STEP && !last_piece) return 0;
    int n = d->fresh + WST_OVERLAP;
    d->fresh = 0;
    return n < d->win_len ? n : d->win_len;
}

int warden_stream_feed(int is_ipv6, const uint8_t src[16], const uint8_t dst[16],
                       uint16_t sport, uint16_t dport, uint32_t seq,
                       uint8_t tcp_flags, const uint8_t *payload, int payload_len,
                       time_t now, uint8_t *out_stream, int out_cap, int *out_len,
                       int *out_established, int *out_overlap_evasion) {
    g_new_n = g_new_begin = g_new_lost = 0;
    if (out_len) *out_len = 0;
    if (out_established) *out_established = 0;
    if (out_overlap_evasion) *out_overlap_evasion = 0;
    if (!src || !dst) return 0;
    if (now <= 0) now = time(NULL);

    int is_syn    = (tcp_flags & 0x02) && !(tcp_flags & 0x10);
    int is_synack = (tcp_flags & 0x12) == 0x12;
    int is_ack    = (tcp_flags & 0x10) != 0;
    int is_rstfin = (tcp_flags & 0x05) != 0;

    wst_lock();
    int di = 0;
    WstFlow *f = wst_get_flow_locked(is_ipv6, src, dst, sport, dport, now, &di);
    if (!f) { wst_unlock(); return 0; }
    f->last_seen = now;
    WstDir *d = &f->dir[di];

    if (is_syn) {
        f->syn_seen = 1;
        g_new_begin = 1;
        d->has_seq = 1;
        d->base_seq = seq + 1u;
        d->next_seq = seq + 1u;
        d->win_len = d->fresh = 0;
        d->gap_since = 0;
        for (int i = 0; i < WST_MAX_OOO; i++) d->ooo[i].used = 0;      /* not the 32 KB behind it */
    } else if (is_synack) {
        f->synack_seen = 1;
        d->has_seq = 1;
        d->base_seq = seq + 1u;
        d->next_seq = seq + 1u;
        d->win_len = d->fresh = 0;
        d->gap_since = 0;
        for (int i = 0; i < WST_MAX_OOO; i++) d->ooo[i].used = 0;      /* not the 32 KB behind it */
    } else if (is_ack) {
        if (f->syn_seen && f->synack_seen) f->established = 1;
    }

    int appended = 0;
    if (payload && payload_len > 0) {
        /* Mid-stream pickup (e.g., capture started after handshake) */
        if (!d->has_seq) {
            d->has_seq = 1;
            d->base_seq = seq;
            d->next_seq = seq;
            d->win_len = 0;
        }
        /* Bidirectional data or ACK+data after SYN-ACK marks flow established */
        if (is_ack && (f->synack_seen || f->dir[1 - di].win_len > 0))
            f->established = 1;

        int32_t diff = (int32_t)(seq - d->next_seq);
        if (diff > 0) {
            int held = 0;
            for (int i = 0; i < WST_MAX_OOO; i++) held += d->ooo[i].used;
            if (!d->gap_since) d->gap_since = now;
            if (held == WST_MAX_OOO || diff > WST_WIN_SIZE || now - d->gap_since >= 2) {
                wst_skip_gap(d, seq);
                appended |= wst_drain_ooo(d, out_overlap_evasion);
                diff = (int32_t)(seq - d->next_seq);
            }
        }
        if (diff == 0) {
            wst_append_contig(d, payload, payload_len);
            appended = 1;
            appended |= wst_drain_ooo(d, out_overlap_evasion);
        } else if (diff < 0) {
            /* Partial or full overlap with previously received stream data */
            if (wst_check_overlap(d, seq, payload, payload_len)) {
                if (out_overlap_evasion) *out_overlap_evasion = 1;
            }
            uint32_t uskip = d->next_seq - seq;
            if (uskip < (uint32_t)payload_len) {
                int skip = (int)uskip;
                wst_append_contig(d, payload + skip, payload_len - skip);
                appended = 1;
                appended |= wst_drain_ooo(d, out_overlap_evasion);
            }
        } else if (diff > 0 && diff <= WST_WIN_SIZE) {
            /* Out-of-order future segment: check conflicting overlap with queued OOO segs */
            int store_len = payload_len < WST_MAX_OOO_BYTES ? payload_len : WST_MAX_OOO_BYTES;
            for (int i = 0; i < WST_MAX_OOO; i++) {
                if (!d->ooo[i].used) continue;
                int32_t rel = (int32_t)(seq - d->ooo[i].seq);
                for (int k = 0; k < store_len; k++) {
                    int pos = rel + k;
                    if (pos >= 0 && pos < d->ooo[i].len && d->ooo[i].data[pos] != payload[k]) {
                        if (out_overlap_evasion) *out_overlap_evasion = 1;
                        break;
                    }
                }
            }
            for (int i = 0; i < WST_MAX_OOO; i++) {
                if (!d->ooo[i].used) {
                    d->ooo[i].used = 1;
                    d->ooo[i].seq = seq;
                    d->ooo[i].len = store_len;
                    memcpy(d->ooo[i].data, payload, (size_t)store_len);
                    break;
                }
            }
        }
    }

    if (out_established) *out_established = f->established;

    if (appended && out_stream && out_cap > 0 && d->win_len > 0) {
        /* A short segment is the end of what somebody had to say. */
        int copy = wst_due(d, payload_len < 1000 || is_rstfin);
        if (copy > out_cap) copy = out_cap;
        memcpy(out_stream, d->win + (d->win_len - copy), (size_t)copy);
        if (out_len) *out_len = copy;
    }

    if (is_rstfin && payload_len == 0) {
        /* Keep flow shortly so trailing packets still see established state */
        f->last_seen = now - (WST_FLOW_TTL - 10);
    }

    wst_unlock();
    return appended;
}

/* Detector state that must not be shared between live traffic and a sandbox. */
static WardenSwap g_sandbox_swap[] = {
    {&g_wst_flows, sizeof(g_wst_flows), NULL}, {&g_wst_ix, sizeof(g_wst_ix), NULL}
};
#define SANDBOX_SWAP_N (int)(sizeof(g_sandbox_swap) / sizeof(g_sandbox_swap[0]))

int warden_stream_sandbox_alloc(void) { return warden_swap_alloc(g_sandbox_swap, SANDBOX_SWAP_N); }
void warden_stream_sandbox_exchange(void) { warden_swap_exchange(g_sandbox_swap, SANDBOX_SWAP_N); }
void warden_stream_sandbox_free(void) {
    if (g_sandbox_swap[0].shadow) free(*(WstFlow **)g_sandbox_swap[0].shadow);
    if (g_sandbox_swap[1].shadow) slotidx_free(g_sandbox_swap[1].shadow);
    warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
}
