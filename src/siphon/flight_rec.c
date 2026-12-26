/*
 * flight_rec.c — SIPHON Rolling PCAP Flight Recorder (Sprint 3)
 *
 * Tasarim:
 *  - 64 MB dairesel bayt tamponu (kayit basligi + ham kare) canli yakalama
 *    thread'inde kilit altinda yazilir; 60 sn'den eski kayitlar budanir.
 *  - Alarm aninda (KRITIK/YUKSEK) alarmdan onceki 30 sn'lik pencere ring'den
 *    hemen kopyalanir (ring 60 sn tutsa bile kanit kaybolmaz), alarmdan
 *    sonraki 60 sn'lik kareler push() icinde eklenir.
 *  - Arka plan thread'i pencere dolunca pcap dosyasini yazar ve callback
 *    ile bildirir.
 */
#include "flight_rec.h"
#include "app_config.h"
#include <pcap.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define FR_HDR        32
#define FR_MAGIC      0x46524D31u   /* 'FRM1' */
#define FR_MAGIC_PAD  0x46525044u   /* 'FRPD' */
#define FR_MAX_PENDING 32
#define FR_PENDING_MAX_BYTES (16u * 1024u * 1024u)

#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

typedef struct {
    uint32_t magic;
    uint32_t caplen;
    uint32_t origlen;
    uint16_t dlt;
    uint16_t flags;
    double   ts;
    uint64_t reserved;
} FRRec;

typedef struct {
    unsigned char *data;
    int caplen;
    int origlen;
    double ts;
    int dlt;
} FrFrame;

typedef struct {
    int active;
    uint64_t seq;
    int is_ipv6;
    uint32_t ipa, ipb;
    uint8_t ip6a[16], ip6b[16];
    char ip_a[46];
    char ip_b[46];
    double t_alert;
    double t_end;
    FrFrame *pre;
    size_t npre, cpre;
    FrFrame *post;
    size_t npost, cpost;
    size_t bytes;
    int truncated;
} FRPending;

static platform_mutex_t g_fr_lock;
static int g_fr_inited = 0;
static unsigned char *g_fr_buf = NULL;
static size_t g_fr_cap = FLIGHT_REC_DEFAULT_BYTES;
static uint64_t g_fr_head = 0;
static uint64_t g_fr_tail = 0;
static int g_fr_frames = 0;
static int g_fr_pre_sec = FLIGHT_REC_PRE_SECS;
static int g_fr_post_sec = FLIGHT_REC_POST_SECS;
static FRPending g_fr_pending[FR_MAX_PENDING];
static volatile int g_fr_stop = 0;
static int g_fr_thread_started = 0;
static platform_thread_t g_fr_thread;
static int g_fr_listener_registered = 0;
static flight_evidence_cb_t g_fr_cb = NULL;
static void *g_fr_cb_user = NULL;
static char g_fr_last_path[512] = "";
static int g_fr_evidence_count = 0;

static double fr_now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
}

static uint32_t fr_ip4_host(const char *s) {
    struct in_addr in;
    if (!s || inet_pton(AF_INET, s, &in) != 1) return 0;
    const unsigned char *b = (const unsigned char *)&in.s_addr;
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

/* ---------- dairesel tampon ---------- */

static void fr_evict_one_locked(void) {
    if (!g_fr_buf || g_fr_tail >= g_fr_head) return;
    size_t pos = (size_t)(g_fr_tail % g_fr_cap);
    /* Ring sonunda baslik sigmayacak kadar bosluk kaldiysa baslik okumak
     * heap sinirini asar; bu konumu gecersiz sayip ring'i bosalt. */
    if (g_fr_cap - pos < sizeof(FRRec)) {
        g_fr_tail = g_fr_head;
        g_fr_frames = 0;
        return;
    }
    FRRec rec;
    memcpy(&rec, g_fr_buf + pos, sizeof(rec));
    uint64_t sz;
    if (rec.magic == FR_MAGIC_PAD) {
        sz = rec.caplen;
    } else if (rec.magic == FR_MAGIC) {
        sz = (uint64_t)FR_HDR + rec.caplen;
        if (g_fr_frames > 0) g_fr_frames--;
    } else {
        g_fr_tail = g_fr_head;
        g_fr_frames = 0;
        return;
    }
    if (sz == 0 || g_fr_tail + sz > g_fr_head) {
        g_fr_tail = g_fr_head;
        g_fr_frames = 0;
        return;
    }
    g_fr_tail += sz;
    if (g_fr_tail == g_fr_head) g_fr_frames = 0;
}

static void fr_trim_age_locked(double now_ts) {
    for (int guard = 0; guard < 4096 && g_fr_tail < g_fr_head; guard++) {
        size_t pos = (size_t)(g_fr_tail % g_fr_cap);
        if (g_fr_cap - pos < sizeof(FRRec)) break;  /* baslik okunamaz: dur */
        FRRec rec;
        memcpy(&rec, g_fr_buf + pos, sizeof(rec));
        if (rec.magic == FR_MAGIC_PAD) {
            fr_evict_one_locked();
            continue;
        }
        if (rec.magic != FR_MAGIC) break;
        if (now_ts - rec.ts > (double)FLIGHT_REC_DEFAULT_SECS)
            fr_evict_one_locked();
        else
            break;
    }
}

static void fr_write_locked(const unsigned char *frame, const FRRec *rec,
                            size_t caplen) {
    size_t need = FR_HDR + caplen;
    for (int guard = 0; guard < 200000; guard++) {
        if (g_fr_head == g_fr_tail) {
            g_fr_head = 0;
            g_fr_tail = 0;
            g_fr_frames = 0;
        }
        size_t pos = (size_t)(g_fr_head % g_fr_cap);
        size_t room = g_fr_cap - pos;

        /* Invaryant: bosluk (0, FR_HDR) araliginda kalmaz. Bozulmus ring
         * gorulurse guvenli tarafta kalip ring'i bosalt. */
        if (room < FR_HDR) {
            g_fr_head = 0;
            g_fr_tail = 0;
            g_fr_frames = 0;
            continue;
        }

        /* Kayit sigmiyorsa ya da yazilinca kuyrukta baslik sigmayacak
         * kadar bosluk kalacaksa (0 < after < FR_HDR) bu turda kayit
         * yazmak yerine tum boslugu PAD kaydiyla doldurup basa don.
         * Boylece kalan bosluk asla (0 < rem < FR_HDR) olmaz. */
        size_t after = (room >= need) ? (room - need) : 0;
        int need_pad = (room < need) || (after > 0 && after < FR_HDR);
        if (need_pad) {
            while (g_fr_tail < g_fr_head &&
                   (g_fr_cap - (g_fr_head - g_fr_tail)) < room)
                fr_evict_one_locked();
            if (g_fr_head == g_fr_tail) continue;  /* ring bos -> 0'dan basla */
            FRRec pr;
            memset(&pr, 0, sizeof(pr));
            pr.magic = FR_MAGIC_PAD;
            pr.caplen = (uint32_t)room;
            memcpy(g_fr_buf + pos, &pr, sizeof(pr));
            g_fr_head += room;   /* tam sinirda wrap: head % cap == 0 */
            continue;
        }

        /* Burada room >= need ve (after == 0 || after >= FR_HDR). */
        while (g_fr_tail < g_fr_head &&
               (g_fr_cap - (g_fr_head - g_fr_tail)) < need)
            fr_evict_one_locked();
        /* Dikkat: bos ring (head==tail==0) ilk yazimi engellememeli;
         * yalnizca tahliye sonrasi sifir olmayan head==tail reset gerektirir. */
        if (g_fr_head == g_fr_tail && g_fr_head != 0) continue;
        memcpy(g_fr_buf + pos, rec, sizeof(*rec));
        memcpy(g_fr_buf + pos + FR_HDR, frame, caplen);
        g_fr_head += need;
        g_fr_frames++;
        return;
    }
}

/* ---------- kare eslestirme ---------- */

static int fr_frame_matches(const unsigned char *frame, int caplen, int dlt,
                            const FRPending *p) {
    int off;
    uint16_t et;
    if (dlt == DLT_EN10MB) {
        if (caplen < 14) return 0;
        et = (uint16_t)((frame[12] << 8) | frame[13]);
        off = 14;
    } else if (dlt == DLT_LINUX_SLL) {
        if (caplen < 16) return 0;
        et = (uint16_t)((frame[14] << 8) | frame[15]);
        off = 16;
    } else if (dlt == DLT_LINUX_SLL2) {
        if (caplen < 20) return 0;
        et = (uint16_t)((frame[0] << 8) | frame[1]);
        off = 20;
    } else {
        return 0;
    }
    for (int v = 0; v < 3 && (et == 0x8100 || et == 0x88a8 || et == 0x9100); v++) {
        if (off + 4 > caplen) return 0;
        et = (uint16_t)((frame[off + 2] << 8) | frame[off + 3]);
        off += 4;
    }
    if (!p->is_ipv6 && et == 0x0800) {
        if (off + 20 > caplen) return 0;
        const unsigned char *ip = frame + off;
        uint32_t s = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) |
                     ((uint32_t)ip[14] << 8) | ip[15];
        uint32_t d = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) |
                     ((uint32_t)ip[18] << 8) | ip[19];
        return (s == p->ipa || s == p->ipb || d == p->ipa || d == p->ipb);
    }
    if (!p->is_ipv6 && et == 0x0806) {
        if (off + 28 > caplen) return 0;
        const unsigned char *ar = frame + off;
        uint32_t s = ((uint32_t)ar[14] << 24) | ((uint32_t)ar[15] << 16) |
                     ((uint32_t)ar[16] << 8) | ar[17];
        uint32_t t = ((uint32_t)ar[24] << 24) | ((uint32_t)ar[25] << 16) |
                     ((uint32_t)ar[26] << 8) | ar[27];
        return (s == p->ipa || s == p->ipb || t == p->ipa || t == p->ipb);
    }
    if (p->is_ipv6 && et == 0x86DD) {
        if (off + 40 > caplen) return 0;
        const unsigned char *ip6 = frame + off;
        const unsigned char *s = ip6 + 8;
        const unsigned char *d = ip6 + 24;
        return (memcmp(s, p->ip6a, 16) == 0 || memcmp(s, p->ip6b, 16) == 0 ||
                memcmp(d, p->ip6a, 16) == 0 || memcmp(d, p->ip6b, 16) == 0);
    }
    return 0;
}

/* ---------- bekleyen kanit kayitlari ---------- */

static int fr_pending_append(FRPending *p, const unsigned char *frame,
                             int caplen, int origlen, double ts, int dlt,
                             int is_pre) {
    if (p->bytes + (size_t)caplen > FR_PENDING_MAX_BYTES) return 0;
    FrFrame **arr = is_pre ? &p->pre : &p->post;
    size_t *n = is_pre ? &p->npre : &p->npost;
    size_t *cap = is_pre ? &p->cpre : &p->cpost;
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 64;
        FrFrame *na = (FrFrame *)realloc(*arr, nc * sizeof(FrFrame));
        if (!na) return 0;
        *arr = na;
        *cap = nc;
    }
    unsigned char *copy = (unsigned char *)malloc((size_t)caplen);
    if (!copy) return 0;
    memcpy(copy, frame, (size_t)caplen);
    FrFrame *f = &(*arr)[(*n)++];
    f->data = copy;
    f->caplen = caplen;
    f->origlen = origlen > 0 ? origlen : caplen;
    f->ts = ts;
    f->dlt = dlt;
    p->bytes += (size_t)caplen;
    return 1;
}

static void fr_pending_free(FRPending *p) {
    for (size_t i = 0; i < p->npre; i++) free(p->pre[i].data);
    for (size_t i = 0; i < p->npost; i++) free(p->post[i].data);
    free(p->pre);
    free(p->post);
    memset(p, 0, sizeof(*p));
}

static void fr_mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void fr_evidence_dir(char *out, size_t outsz) {
    if (ash_data_path("evidence", out, outsz) != 0)
        snprintf(out, outsz, "/tmp/ashwire/evidence");
}

static int fr_seal_write(const FRPending *p) {
    size_t total = p->npre + p->npost;
    if (total == 0) return -1;

    char dir[400];
    fr_evidence_dir(dir, sizeof(dir));
    fr_mkdir_p(dir);

    char path[512];
    snprintf(path, sizeof(path), "%s/alert_%llu.pcap", dir,
             (unsigned long long)p->seq);

    int dlt = p->npre ? p->pre[0].dlt : p->post[0].dlt;
    pcap_t *dead = pcap_open_dead(dlt, 262144);
    if (!dead) return -1;
    pcap_dumper_t *d = pcap_dump_open(dead, path);
    if (!d) {
        pcap_close(dead);
        return -1;
    }

    size_t written = 0;
    for (int pass = 0; pass < 2; pass++) {
        const FrFrame *arr = pass == 0 ? p->pre : p->post;
        size_t n = pass == 0 ? p->npre : p->npost;
        for (size_t i = 0; i < n; i++) {
            if (arr[i].dlt != dlt) continue;
            struct pcap_pkthdr h;
            memset(&h, 0, sizeof(h));
            h.ts.tv_sec = (time_t)arr[i].ts;
            h.ts.tv_usec = (suseconds_t)((arr[i].ts - (double)h.ts.tv_sec) * 1000000.0);
            h.caplen = (bpf_u_int32)arr[i].caplen;
            h.len = (bpf_u_int32)arr[i].origlen;
            pcap_dump((u_char *)d, &h, arr[i].data);
            written++;
        }
    }
    pcap_dump_close(d);
    pcap_close(dead);
    if (written == 0) {
        unlink(path);
        return -1;
    }

    flight_evidence_cb_t cb;
    void *cb_user;
    platform_mutex_lock(&g_fr_lock);
    snprintf(g_fr_last_path, sizeof(g_fr_last_path), "%s", path);
    g_fr_evidence_count++;
    cb = g_fr_cb;
    cb_user = g_fr_cb_user;
    platform_mutex_unlock(&g_fr_lock);
    ids_attach_evidence(p->seq, path);
    if (cb) cb(p->seq, path, cb_user);
    return 0;
}

static void fr_process_due(int force) {
    FRPending due[8];
    int nd = 0;
    double now = fr_now();
    platform_mutex_lock(&g_fr_lock);
    for (int i = 0; i < FR_MAX_PENDING && nd < 8; i++) {
        if (g_fr_pending[i].active &&
            (force || now >= g_fr_pending[i].t_end)) {
            due[nd++] = g_fr_pending[i];
            memset(&g_fr_pending[i], 0, sizeof(g_fr_pending[i]));
        }
    }
    platform_mutex_unlock(&g_fr_lock);

    for (int i = 0; i < nd; i++) {
        fr_seal_write(&due[i]);
        fr_pending_free(&due[i]);
    }
}

/* fr_process_due tek seferde en fazla 8 bekleyen kaydi isler; tumu
 * bitene kadar donguyle cagrilir. */
static void fr_flush_all_pending(void) {
    for (int guard = 0; guard < FR_MAX_PENDING + 1; guard++) {
        if (flight_rec_pending_count() == 0) break;
        fr_process_due(1);
    }
}

static void *fr_thread_main(void *arg) {
    (void)arg;
    while (!g_fr_stop) {
        platform_sleep_ms(200);
        fr_process_due(0);
    }
    return NULL;
}

/* ---------- genel API ---------- */

void flight_rec_init(void) {
    if (g_fr_inited) return;
    platform_mutex_init(&g_fr_lock);
    g_fr_buf = (unsigned char *)malloc(g_fr_cap);
    if (!g_fr_buf) {
        platform_mutex_destroy(&g_fr_lock);
        return;
    }
    g_fr_head = 0;
    g_fr_tail = 0;
    g_fr_frames = 0;
    memset(g_fr_pending, 0, sizeof(g_fr_pending));
    g_fr_stop = 0;
    g_fr_inited = 1;
    if (!g_fr_listener_registered) {
        if (ids_add_alert_listener(flight_rec_on_alert, NULL) == 0)
            g_fr_listener_registered = 1;
    }
    if (platform_thread_create(&g_fr_thread, fr_thread_main, NULL) == 0)
        g_fr_thread_started = 1;
}

void flight_rec_cleanup(void) {
    if (!g_fr_inited) return;
    g_fr_stop = 1;
    if (g_fr_thread_started) {
        platform_thread_join(g_fr_thread);
        g_fr_thread_started = 0;
    }
    fr_flush_all_pending();   /* bekleyen tum kanitlari simdi muhurle */

    g_fr_inited = 0;
    platform_mutex_lock(&g_fr_lock);
    for (int i = 0; i < FR_MAX_PENDING; i++) {
        if (g_fr_pending[i].active) fr_pending_free(&g_fr_pending[i]);
    }
    free(g_fr_buf);
    g_fr_buf = NULL;
    platform_mutex_unlock(&g_fr_lock);
    platform_mutex_destroy(&g_fr_lock);
}

int flight_rec_active(void) {
    return g_fr_inited;
}

void flight_rec_set_window_sec(int pre_sec, int post_sec) {
    if (g_fr_inited) platform_mutex_lock(&g_fr_lock);
    if (pre_sec >= 0) g_fr_pre_sec = pre_sec;
    if (post_sec >= 0) g_fr_post_sec = post_sec;
    if (g_fr_inited) platform_mutex_unlock(&g_fr_lock);
}

void flight_rec_get_window_sec(int *pre_sec, int *post_sec) {
    if (g_fr_inited) platform_mutex_lock(&g_fr_lock);
    if (pre_sec) *pre_sec = g_fr_pre_sec;
    if (post_sec) *post_sec = g_fr_post_sec;
    if (g_fr_inited) platform_mutex_unlock(&g_fr_lock);
}

void flight_rec_set_evidence_cb(flight_evidence_cb_t cb, void *user) {
    if (g_fr_inited) platform_mutex_lock(&g_fr_lock);
    g_fr_cb = cb;
    g_fr_cb_user = user;
    if (g_fr_inited) platform_mutex_unlock(&g_fr_lock);
}

const char *flight_rec_last_evidence_path(void) {
    return g_fr_last_path;
}

int flight_rec_evidence_count(void) {
    return g_fr_evidence_count;
}

int flight_rec_pending_count(void) {
    int n = 0;
    if (!g_fr_inited) return 0;
    platform_mutex_lock(&g_fr_lock);
    for (int i = 0; i < FR_MAX_PENDING; i++)
        if (g_fr_pending[i].active) n++;
    platform_mutex_unlock(&g_fr_lock);
    return n;
}

int flight_rec_flush_pending(void) {
    if (!g_fr_inited) return -1;
    fr_flush_all_pending();
    return 0;
}

void flight_rec_push(const unsigned char *frame, int caplen, int orig_len,
                     double ts, int dlt) {
    if (!g_fr_inited || !frame || caplen <= 0) return;
    if ((size_t)caplen + FR_HDR > g_fr_cap)
        caplen = (int)(g_fr_cap - FR_HDR);
    if (caplen <= 0) return;

    FRRec rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = FR_MAGIC;
    rec.caplen = (uint32_t)caplen;
    rec.origlen = (uint32_t)(orig_len > 0 ? orig_len : caplen);
    rec.dlt = (uint16_t)(dlt & 0xFFFF);
    rec.ts = ts;

    platform_mutex_lock(&g_fr_lock);
    fr_trim_age_locked(ts);
    fr_write_locked(frame, &rec, (size_t)caplen);

    /* Alarm sonrasi pencere: aktif kayitlara kareyi ekle */
    for (int i = 0; i < FR_MAX_PENDING; i++) {
        FRPending *p = &g_fr_pending[i];
        if (!p->active) continue;
        if (ts <= p->t_alert || ts > p->t_end) continue;
        if (!fr_frame_matches(frame, caplen, dlt, p)) continue;
        if (!fr_pending_append(p, frame, caplen, rec.origlen, ts, dlt, 0))
            p->truncated = 1;
    }
    platform_mutex_unlock(&g_fr_lock);
}

void flight_rec_on_alert(const IdsGuiAlert *a, uint64_t seq, void *user) {
    (void)user;
    if (!g_fr_inited || !a) return;
    AshSeverity sv = ash_sev_parse(a->severity);
    if (sv != ASH_SEV_CRITICAL && sv != ASH_SEV_HIGH)
        return;
    if (!a->src_ip[0] || !a->dst_ip[0]) return;

    int is_v6 = 0;
    uint32_t ipa = fr_ip4_host(a->src_ip);
    uint32_t ipb = fr_ip4_host(a->dst_ip);
    uint8_t ip6a[16] = {0}, ip6b[16] = {0};
    if (ipa == 0 || ipb == 0) {
        if (inet_pton(AF_INET6, a->src_ip, ip6a) == 1 &&
            inet_pton(AF_INET6, a->dst_ip, ip6b) == 1) {
            is_v6 = 1;
        } else {
            return;
        }
    }

    double now = fr_now();
    platform_mutex_lock(&g_fr_lock);

    int idx = -1;
    for (int i = 0; i < FR_MAX_PENDING; i++) {
        if (!g_fr_pending[i].active) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        /* Dolu: en eski (en kucuk seq) kaydin yerine gec */
        uint64_t oldest = UINT64_MAX;
        for (int i = 0; i < FR_MAX_PENDING; i++) {
            if (g_fr_pending[i].seq < oldest) {
                oldest = g_fr_pending[i].seq;
                idx = i;
            }
        }
        if (idx >= 0) fr_pending_free(&g_fr_pending[idx]);
    }
    if (idx < 0) {
        platform_mutex_unlock(&g_fr_lock);
        return;
    }

    FRPending *p = &g_fr_pending[idx];
    memset(p, 0, sizeof(*p));
    p->active = 1;
    p->seq = seq;
    p->is_ipv6 = is_v6;
    p->ipa = ipa;
    p->ipb = ipb;
    if (is_v6) {
        memcpy(p->ip6a, ip6a, 16);
        memcpy(p->ip6b, ip6b, 16);
    }
    snprintf(p->ip_a, sizeof(p->ip_a), "%s", a->src_ip);
    snprintf(p->ip_b, sizeof(p->ip_b), "%s", a->dst_ip);
    p->t_alert = now;
    p->t_end = now + (double)g_fr_post_sec;

    /* Alarmdan onceki pencereyi ring'den hemen kopyala */
    double t_start = now - (double)g_fr_pre_sec;
    uint64_t pos = g_fr_tail;
    while (pos < g_fr_head) {
        size_t off = (size_t)(pos % g_fr_cap);
        /* Ring sonunda FR_HDR'dan az bosluk varsa baslik okunamaz. */
        if (g_fr_cap - off < (size_t)FR_HDR) break;
        FRRec rec;
        memcpy(&rec, g_fr_buf + off, sizeof(rec));
        if (rec.magic == FR_MAGIC_PAD) {
            uint64_t sz = rec.caplen;
            if (sz == 0 || pos + sz > g_fr_head) break;
            pos += sz;
            continue;
        }
        if (rec.magic != FR_MAGIC) break;
        uint64_t sz = (uint64_t)FR_HDR + rec.caplen;
        if (pos + sz > g_fr_head) break;
        /* Kayit govdesi buffer sonunu asmamali (bozuk ring'e karsi). */
        if ((uint64_t)off + sz > (uint64_t)g_fr_cap) break;
        /* Include the triggering packet even with minor libpcap vs CLOCK_REALTIME skew */
        if (rec.ts >= t_start && rec.ts <= now + 0.05 &&
            fr_frame_matches(g_fr_buf + off + FR_HDR, (int)rec.caplen,
                             rec.dlt, p)) {
            if (!fr_pending_append(p, g_fr_buf + off + FR_HDR,
                                   (int)rec.caplen, (int)rec.origlen,
                                   rec.ts, rec.dlt, 1))
                p->truncated = 1;
        }
        pos += sz;
    }
    platform_mutex_unlock(&g_fr_lock);
}

int flight_rec_dump_ondemand(const char *filter_ip, int window_sec,
                             const char *out_path, uint32_t *pkts_out) {
    if (pkts_out) *pkts_out = 0;
    if (!out_path || !out_path[0]) return -1;
    if (window_sec <= 0 || window_sec > 300) window_sec = FLIGHT_REC_PRE_SECS;

    int use_filter = (filter_ip && filter_ip[0] && strcmp(filter_ip, "*") != 0);
    FRPending tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (use_filter) {
        struct in_addr a4;
        struct in6_addr a6;
        if (inet_pton(AF_INET, filter_ip, &a4) == 1) {
            tmp.ipa = ntohl(a4.s_addr);
            tmp.ipb = tmp.ipa;
        } else if (inet_pton(AF_INET6, filter_ip, &a6) == 1) {
            tmp.is_ipv6 = 1;
            memcpy(tmp.ip6a, &a6, 16);
            memcpy(tmp.ip6b, &a6, 16);
        } else {
            return -1;
        }
    }

    double now = fr_now();

    platform_mutex_lock(&g_fr_lock);
    if (!g_fr_inited || !g_fr_buf) {
        platform_mutex_unlock(&g_fr_lock);
        return -1;
    }

    /* Anchor to newest frame timestamp when replaying historical PCAPs (--replay) */
    double max_ts = 0.0;
    uint64_t scan = g_fr_tail;
    while (scan < g_fr_head) {
        size_t off = (size_t)(scan % g_fr_cap);
        if (g_fr_cap - off < (size_t)FR_HDR) break;
        FRRec rec;
        memcpy(&rec, g_fr_buf + off, sizeof(rec));
        if (rec.magic == FR_MAGIC_PAD) {
            uint64_t sz = rec.caplen;
            if (sz == 0 || scan + sz > g_fr_head) break;
            scan += sz;
            continue;
        }
        if (rec.magic != FR_MAGIC) break;
        uint64_t sz = (uint64_t)FR_HDR + rec.caplen;
        if (scan + sz > g_fr_head || (uint64_t)off + sz > (uint64_t)g_fr_cap) break;
        if (rec.ts > max_ts) max_ts = rec.ts;
        scan += sz;
    }
    double ref_ts = (max_ts > 0.0 && (now - max_ts) > (double)window_sec) ? max_ts : now;
    double t_start = ref_ts - (double)window_sec;

    uint64_t pos = g_fr_tail;
    while (pos < g_fr_head) {
        size_t off = (size_t)(pos % g_fr_cap);
        if (g_fr_cap - off < (size_t)FR_HDR) break;
        FRRec rec;
        memcpy(&rec, g_fr_buf + off, sizeof(rec));
        if (rec.magic == FR_MAGIC_PAD) {
            uint64_t sz = rec.caplen;
            if (sz == 0 || pos + sz > g_fr_head) break;
            pos += sz;
            continue;
        }
        if (rec.magic != FR_MAGIC) break;
        uint64_t sz = (uint64_t)FR_HDR + rec.caplen;
        if (pos + sz > g_fr_head || (uint64_t)off + sz > (uint64_t)g_fr_cap) break;
        if (rec.ts >= t_start && rec.ts <= ref_ts + 0.5) {
            if (!use_filter || fr_frame_matches(g_fr_buf + off + FR_HDR,
                                                (int)rec.caplen, rec.dlt, &tmp)) {
                if (!fr_pending_append(&tmp, g_fr_buf + off + FR_HDR,
                                       (int)rec.caplen, (int)rec.origlen,
                                       rec.ts, rec.dlt, 1))
                    break;
            }
        }
        pos += sz;
    }
    platform_mutex_unlock(&g_fr_lock);

    if (tmp.npre == 0) {
        fr_pending_free(&tmp);
        return -1;
    }

    int dlt = tmp.pre[0].dlt;
    pcap_t *dead = pcap_open_dead(dlt, 262144);
    if (!dead) { fr_pending_free(&tmp); return -1; }
    pcap_dumper_t *d = pcap_dump_open(dead, out_path);
    if (!d) { pcap_close(dead); fr_pending_free(&tmp); return -1; }

    uint32_t written = 0;
    for (size_t i = 0; i < tmp.npre; i++) {
        if (tmp.pre[i].dlt != dlt) continue;
        struct pcap_pkthdr h;
        memset(&h, 0, sizeof(h));
        h.ts.tv_sec = (time_t)tmp.pre[i].ts;
        h.ts.tv_usec = (suseconds_t)((tmp.pre[i].ts - (double)h.ts.tv_sec) * 1000000.0);
        h.caplen = (bpf_u_int32)tmp.pre[i].caplen;
        h.len = (bpf_u_int32)tmp.pre[i].origlen;
        pcap_dump((u_char *)d, &h, tmp.pre[i].data);
        written++;
    }
    pcap_dump_close(d);
    pcap_close(dead);
    fr_pending_free(&tmp);

    if (written == 0) {
        unlink(out_path);
        return -1;
    }
    if (pkts_out) *pkts_out = written;
    return 0;
}
