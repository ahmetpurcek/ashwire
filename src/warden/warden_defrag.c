/*
 * warden_defrag.c — WARDEN v4 IPv4 & IPv6 Defragmentation & Overlap Evasion Detector
 */
#include "warden_defrag.h"
#include "warden_gate.h"
#include "platform.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define WD_MAX_SLOTS     64
#define WD_TIMEOUT_SEC   30
#define WD_SEEN_BYTES    (WD_MAX_PKT_SIZE / 8)

typedef struct {
    int      active;
    int      is_ipv6;
    uint8_t  src[16];
    uint8_t  dst[16];
    uint32_t ident;
    uint8_t  proto;          /* IPv4 protocol or IPv6 upper-layer next_hdr */
    uint8_t  hdr[64];        /* Saved first-fragment IPv4 (up to 60B) or IPv6 (40B) header */
    int      hdr_len;
    uint8_t  data[WD_MAX_PKT_SIZE];
    uint8_t  seen[WD_SEEN_BYTES]; /* 1 bit per payload byte */
    int      total_len;      /* Known when MF==0 fragment arrives */
    int      have_last;
    int      have_first;
    int      overlap_seen;
    time_t   first_ts;
    time_t   last_ts;
} WdSlot;

static WdSlot         *g_wd_slots = NULL;
static pthread_mutex_t g_wd_lock  = PTHREAD_MUTEX_INITIALIZER;

static void wd_ensure_locked(void) {
    if (!g_wd_slots)
        g_wd_slots = (WdSlot *)calloc(WD_MAX_SLOTS, sizeof(WdSlot));
}

static void wd_lock(void)   { pthread_mutex_lock(&g_wd_lock); }
static void wd_unlock(void) { pthread_mutex_unlock(&g_wd_lock); }

void warden_defrag_init(void) {
    wd_lock();
    wd_ensure_locked();
    if (g_wd_slots) memset(g_wd_slots, 0, sizeof(WdSlot) * WD_MAX_SLOTS);
    wd_unlock();
}

void warden_defrag_reset(void) {
    wd_lock();
    if (g_wd_slots) memset(g_wd_slots, 0, sizeof(WdSlot) * WD_MAX_SLOTS);
    wd_unlock();
}

void warden_defrag_cleanup(void) {
    wd_lock();
    free(g_wd_slots);
    g_wd_slots = NULL;
    wd_unlock();
}

static WdSlot *wd_find_or_alloc_locked(int is_ipv6, const uint8_t src[16],
                                       const uint8_t dst[16], uint32_t ident,
                                       uint8_t proto, time_t now) {
    wd_ensure_locked();
    if (!g_wd_slots) return NULL;
    int empty = -1, oldest = 0;
    for (int i = 0; i < WD_MAX_SLOTS; i++) {
        WdSlot *s = &g_wd_slots[i];
        if (s->active && now - s->first_ts > WD_TIMEOUT_SEC) {
            s->active = 0;
        }
        if (s->active && s->is_ipv6 == is_ipv6 && s->ident == ident &&
            (is_ipv6 || s->proto == proto) &&
            memcmp(s->src, src, 16) == 0 && memcmp(s->dst, dst, 16) == 0) {
            return s;
        }
        if (!s->active && empty < 0) empty = i;
        if (s->active && g_wd_slots[oldest].active &&
            s->last_ts < g_wd_slots[oldest].last_ts) {
            oldest = i;
        }
    }
    int pick = (empty >= 0) ? empty : oldest;
    WdSlot *s = &g_wd_slots[pick];
    memset(s, 0, sizeof(*s));
    s->active = 1;
    s->is_ipv6 = is_ipv6;
    memcpy(s->src, src, 16);
    memcpy(s->dst, dst, 16);
    s->ident = ident;
    s->proto = proto;
    s->first_ts = now;
    s->last_ts = now;
    return s;
}

static int wd_is_complete(const WdSlot *s) {
    if (!s->have_first || !s->have_last || s->total_len <= 0) return 0;
    int full_bytes = s->total_len / 8;
    for (int i = 0; i < full_bytes; i++) {
        if (s->seen[i] != 0xFF) return 0;
    }
    int rem = s->total_len & 7;
    if (rem > 0) {
        uint8_t mask = (uint8_t)((1u << rem) - 1u);
        if ((s->seen[full_bytes] & mask) != mask) return 0;
    }
    return 1;
}

static int wd_insert_frag(WdSlot *s, int frag_off, const uint8_t *pay, int pay_len,
                          int more_frags, int *overlap_evasion) {
    if (frag_off < 0 || pay_len < 0) return -1;
    if (more_frags && pay_len == 0) return -1;
    if (frag_off + pay_len > WD_MAX_PKT_SIZE) return -1;

    /* Copy fragment bytes (first-writer / BSD policy) and detect conflicting overlaps */
    for (int i = 0; i < pay_len; i++) {
        int pos = frag_off + i;
        uint8_t bit = (uint8_t)(1u << (pos & 7));
        if (s->seen[pos >> 3] & bit) {
            if (s->data[pos] != pay[i]) {
                s->overlap_seen = 1;
                if (overlap_evasion) *overlap_evasion = 1;
            }
        } else {
            s->data[pos] = pay[i];
            s->seen[pos >> 3] |= bit;
        }
    }
    if (!more_frags) {
        int end_pos = frag_off + pay_len;
        if (s->have_last && s->total_len != end_pos) {
            s->overlap_seen = 1;
            if (overlap_evasion) *overlap_evasion = 1;
        }
        s->total_len = end_pos;
        s->have_last = 1;
    }
    return 0;
}

int warden_defrag_ipv4(const uint8_t *ip_pkt, int ip_len, time_t now,
                       uint8_t *out_buf, int out_cap, int *out_len,
                       int *overlap_evasion) {
    if (overlap_evasion) *overlap_evasion = 0;
    if (out_len) *out_len = 0;
    if (!ip_pkt || ip_len < 20) return WD_ERROR;

    int ihl = (ip_pkt[0] & 0x0F) * 4;
    if (ihl < 20 || ihl > ip_len || ihl > 60) return WD_ERROR;

    uint16_t ff = (uint16_t)((ip_pkt[6] << 8) | ip_pkt[7]);
    int mf = (ff & 0x2000) != 0;
    int frag_off = (ff & 0x1FFF) * 8;
    if (!mf && frag_off == 0) return WD_NOT_FRAG;

    int tot = (ip_pkt[2] << 8) | ip_pkt[3];
    int avail = ip_len;
    if (tot >= ihl && tot < avail) avail = tot;
    int pay_len = avail - ihl;
    if (pay_len <= 0) return WD_ERROR;

    uint8_t src[16] = {0}, dst[16] = {0};
    memcpy(src, ip_pkt + 12, 4);
    memcpy(dst, ip_pkt + 16, 4);
    uint32_t ident = (uint32_t)((ip_pkt[4] << 8) | ip_pkt[5]);
    uint8_t proto = ip_pkt[9];
    if (now <= 0) now = time(NULL);

    wd_lock();
    WdSlot *s = wd_find_or_alloc_locked(0, src, dst, ident, proto, now);
    if (!s) { wd_unlock(); return WD_ERROR; }
    s->last_ts = now;
    if (frag_off == 0) {
        memcpy(s->hdr, ip_pkt, (size_t)ihl);
        s->hdr_len = ihl;
        s->have_first = 1;
    }
    if (wd_insert_frag(s, frag_off, ip_pkt + ihl, pay_len, mf, overlap_evasion) != 0) {
        s->active = 0;
        wd_unlock();
        return WD_ERROR;
    }
    if (s->overlap_seen && overlap_evasion) *overlap_evasion = 1;

    if (!wd_is_complete(s)) {
        wd_unlock();
        return WD_INCOMPLETE;
    }

    int final_len = s->hdr_len + s->total_len;
    if (!out_buf || final_len > out_cap) {
        s->active = 0;
        wd_unlock();
        return WD_ERROR;
    }
    memcpy(out_buf, s->hdr, (size_t)s->hdr_len);
    out_buf[2] = (uint8_t)((final_len >> 8) & 0xFF);
    out_buf[3] = (uint8_t)(final_len & 0xFF);
    out_buf[6] = 0;
    out_buf[7] = 0;
    memcpy(out_buf + s->hdr_len, s->data, (size_t)s->total_len);
    if (out_len) *out_len = final_len;
    s->active = 0;
    wd_unlock();
    return WD_REASSEMBLED;
}

int warden_defrag_ipv6(const uint8_t *ip6_pkt, int ip6_len, int frag_hdr_off,
                       time_t now, uint8_t *out_buf, int out_cap, int *out_len,
                       int *overlap_evasion) {
    if (overlap_evasion) *overlap_evasion = 0;
    if (out_len) *out_len = 0;
    if (!ip6_pkt || ip6_len < 48 || frag_hdr_off < 40 || frag_hdr_off + 8 > ip6_len)
        return WD_ERROR;

    const uint8_t *fh = ip6_pkt + frag_hdr_off;
    uint8_t upper_nh = fh[0];
    uint16_t off_m = (uint16_t)((fh[2] << 8) | fh[3]);
    int frag_off = (off_m & 0xFFF8);
    int mf = (off_m & 0x0001) != 0;
    uint32_t ident = ((uint32_t)fh[4] << 24) | ((uint32_t)fh[5] << 16) |
                     ((uint32_t)fh[6] << 8) | (uint32_t)fh[7];

    int plen_hdr = (ip6_pkt[4] << 8) | ip6_pkt[5];
    int avail = ip6_len;
    if (40 + plen_hdr < avail) avail = 40 + plen_hdr;
    int pay_off = frag_hdr_off + 8;
    int pay_len = avail - pay_off;
    if (pay_len <= 0) return WD_ERROR;

    if (!mf && frag_off == 0) {
        /* Atomic IPv6 fragment: strip fragment header and return immediately */
        int final_len = 40 + pay_len;
        if (!out_buf || final_len > out_cap) return WD_ERROR;
        memcpy(out_buf, ip6_pkt, 40);
        out_buf[4] = (uint8_t)((pay_len >> 8) & 0xFF);
        out_buf[5] = (uint8_t)(pay_len & 0xFF);
        out_buf[6] = upper_nh;
        memcpy(out_buf + 40, ip6_pkt + pay_off, (size_t)pay_len);
        if (out_len) *out_len = final_len;
        return WD_REASSEMBLED;
    }

    uint8_t src[16], dst[16];
    memcpy(src, ip6_pkt + 8, 16);
    memcpy(dst, ip6_pkt + 24, 16);
    if (now <= 0) now = time(NULL);

    wd_lock();
    WdSlot *s = wd_find_or_alloc_locked(1, src, dst, ident, upper_nh, now);
    if (!s) { wd_unlock(); return WD_ERROR; }
    s->last_ts = now;
    if (frag_off == 0) {
        memcpy(s->hdr, ip6_pkt, 40);
        s->hdr_len = 40;
        s->proto = upper_nh;
        s->have_first = 1;
    }
    if (wd_insert_frag(s, frag_off, ip6_pkt + pay_off, pay_len, mf, overlap_evasion) != 0) {
        s->active = 0;
        wd_unlock();
        return WD_ERROR;
    }
    if (s->overlap_seen && overlap_evasion) *overlap_evasion = 1;

    if (!wd_is_complete(s)) {
        wd_unlock();
        return WD_INCOMPLETE;
    }

    int final_len = 40 + s->total_len;
    if (!out_buf || final_len > out_cap) {
        s->active = 0;
        wd_unlock();
        return WD_ERROR;
    }
    memcpy(out_buf, s->hdr, 40);
    out_buf[4] = (uint8_t)((s->total_len >> 8) & 0xFF);
    out_buf[5] = (uint8_t)(s->total_len & 0xFF);
    out_buf[6] = s->proto;
    memcpy(out_buf + 40, s->data, (size_t)s->total_len);
    if (out_len) *out_len = final_len;
    s->active = 0;
    wd_unlock();
    return WD_REASSEMBLED;
}

/* Detector state that must not be shared between live traffic and a sandbox. */
static WardenSwap g_sandbox_swap[] = {
    {&g_wd_slots, sizeof(g_wd_slots), NULL}
};
#define SANDBOX_SWAP_N (int)(sizeof(g_sandbox_swap) / sizeof(g_sandbox_swap[0]))

int warden_defrag_sandbox_alloc(void) { return warden_swap_alloc(g_sandbox_swap, SANDBOX_SWAP_N); }
void warden_defrag_sandbox_exchange(void) { warden_swap_exchange(g_sandbox_swap, SANDBOX_SWAP_N); }
void warden_defrag_sandbox_free(void) {
    if (g_sandbox_swap[0].shadow) free(*(WdSlot **)g_sandbox_swap[0].shadow);
    warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
}
