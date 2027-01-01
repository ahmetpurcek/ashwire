/*
 * arbiter.c — "Arbiter" motoru.
 *
 * siphon'un dissector'i her karede app_domain/domain_kind alanlarini
 * doldurur. Bu motor:
 *   1. Yabanci (kurticidan gelen) karelerdeki alan adlarini gozler
 *   2. Aktif kurallarla (IP + alan adi) eslestirir
 *   3. DNS sinkhole / TCP RST / QUIC ICMP unreachable enjekte eder
 *
 * Enjeksiyon raw_inject uzerinden yapilir; test sirasinda sink kancasi ile
 * gercek gonderim engellenir.
 */
#include "device_addr.h"
#include "warden.h"
#include "arbiter.h"
#include "scope_manager.h"
#include "arbiter_internal.h"
#include "arbiter_backend.h"
#include "storage.h"
#include "raw_inject.h"
#include "hands_off.h"
#include "demo.h"
#include "slot_index.h"
#include "device_addr.h"
#include "siphon.h"

#include <pthread.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/wait.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>

/* ==================================================================
 *   Durum
 * ================================================================== */

static atomic_int dc_inited = 0;
static platform_mutex_t dc_lock = PTHREAD_MUTEX_INITIALIZER;

static ArbiterRule dc_rules[ARB_MAX_RULES];
static _Atomic int dc_rule_count = 0;      /* changed under dc_lock; the capture asks without it */

/* The last ARBITER_OBS_EVENT_CAP events of a site: a ring that grows as it fills. */
typedef struct {
    ArbiterObsEvent *ev;
    int              cap, head, count;       /* head = next to be written */
} DcObsRing;

static ArbiterObs dc_obs[ARB_OBS_MAX];
static DcObsRing  dc_obs_ring[ARB_OBS_MAX];
static SlotIndex  dc_obs_ix;

static ArbiterStats dc_stats;

static char dc_scope[SCOPE_LIST_MAX][ARB_IP_LEN];
static int  dc_scope_count = 0;

static char dc_iface[64] = {0};
static unsigned char dc_own_mac[6];
static int  dc_own_mac_valid = 0;
static char dc_own_ip[ARB_IP_LEN] = {0};
static unsigned char dc_gw_mac[6];
static int  dc_gw_mac_valid = 0;

static RawInject dc_ri;
#define DC_OVER_PAUSE "over_pause"   /* kind in storage_state */
static atomic_int dc_enabled = 1;
static char dc_sinkhole_ip[ARB_IP_LEN] = "0.0.0.0";

/* Test kancasi */
static RawInjectSink dc_test_sink = NULL;
static void *dc_test_sink_ud = NULL;
static int   dc_test_raw_ok = 0;

/* ==================================================================
 *   Cekirdek (iptables) deterministik katman — durum
 * ================================================================== */
#define ARB_FW_CHAIN "ASHWIRE_SB"
#define ARB_FW_MAX   4096
#define ARB_FW_KEEP_SEC 3600
#define ARB_FW_LOOK_SEC 1500      /* look again before they expire */

enum { ARB_FW_KIND_IP = 0, ARB_FW_KIND_DNS = 1 };

typedef struct {
    char victim[ARB_IP_LEN];        /* somut kurban IP'si */
    char arg[ARB_DOMAIN_LEN];       /* bloklanan IP (IP) veya alan adi (DNS) */
    char owner_ip[ARB_IP_LEN];      /* bu kurali ureten ArbiterRule.ip */
    char owner_domain[ARB_DOMAIN_LEN]; /* ureten ArbiterRule.domain */
    int  kind;                     /* ARB_FW_KIND_* */
    int  fixed;                    /* the rule names the address itself */
    time_t seen;                   /* last time the site was at this address */
} DecFwEnt;

static DecFwEnt dc_fw[ARB_FW_MAX];
static int  dc_fw_count = 0;
static atomic_int dc_fw_ready = 0;
static int  dc_fw_use_nft = 0;      /* 1 = nftables primary (avoid iptables-nft duplication) */
static int  dc_fw_use_ipt = 0;      /* 1 = iptables primary/fallback */
static platform_mutex_t dc_fw_lock = PTHREAD_MUTEX_INITIALIZER;
static const char *dc_ipt_bin = NULL;
static const char *dc_ip6t_bin = NULL;

/* Gozlem aninda cozumleme onbellegi (LRU): ayni (kurban,alan adi) cifti icin
 * tekrar getaddrinfo yapilmasini onler. */
#define DEC_PRIME_MAX 512
static char dc_primed_key[DEC_PRIME_MAX][ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
static int  dc_primed_count = 0;

/* Async enforcement queue so arbiter_observe() never blocks capture thread */
#define DC_ENF_Q_MAX 256
enum { DC_ENF_RESOLVE = 1, DC_ENF_BLOCK_IP = 2, DC_ENF_BLOCK_DNS = 3 };
typedef struct {
    int  op;
    char victim[ARB_IP_LEN];
    char target[ARB_DOMAIN_LEN];
    char owner_ip[ARB_IP_LEN];
    char owner_domain[ARB_DOMAIN_LEN];
} DcEnfJob;

static DcEnfJob        dc_enf_q[DC_ENF_Q_MAX];
static int             dc_enf_head = 0, dc_enf_tail = 0, dc_enf_cnt = 0;
static pthread_mutex_t dc_enf_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  dc_enf_cv = PTHREAD_COND_INITIALIZER;
static pthread_t       dc_enf_thr;
static int             dc_enf_live = 0;
static atomic_int      dc_enf_run = 0;

static void dc_prime_resolve(const char *victim, const char *domain,
                             const char *owner_ip, const char *owner_domain);
static void dc_idle(void);

static void *dc_enf_worker_fn(void *arg) {
    (void)arg;
    while (dc_enf_run) {
        DcEnfJob job;
        int has = 0;
        pthread_mutex_lock(&dc_enf_mu);
        for (int nap = 0; dc_enf_cnt == 0 && dc_enf_run && nap < 10; nap++) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 100000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&dc_enf_cv, &dc_enf_mu, &ts);
        }
        if (dc_enf_cnt > 0) {
            job = dc_enf_q[dc_enf_head];
            dc_enf_head = (dc_enf_head + 1) % DC_ENF_Q_MAX;
            dc_enf_cnt--;
            has = 1;
        }
        pthread_mutex_unlock(&dc_enf_mu);
        if (!has && dc_inited && dc_enf_run) dc_idle();
        if (!has || !dc_inited) continue;
        if (job.op == DC_ENF_RESOLVE) {
            dc_prime_resolve(job.victim, job.target, job.owner_ip, job.owner_domain);
        } else if (job.op == DC_ENF_BLOCK_IP) {
            arbiter_fw_block_ip(job.victim, job.target, job.owner_ip, job.owner_domain);
        } else if (job.op == DC_ENF_BLOCK_DNS) {
            arbiter_fw_block_dns(job.victim, job.target, job.owner_ip, job.owner_domain);
        }
    }
    return NULL;
}

static void dc_enf_enqueue(int op, const char *victim, const char *target,
                           const char *owner_ip, const char *owner_domain) {
    if (!victim || !target || !dc_enf_run) return;
    pthread_mutex_lock(&dc_enf_mu);
    if (dc_enf_cnt < DC_ENF_Q_MAX) {
        DcEnfJob *j = &dc_enf_q[dc_enf_tail];
        j->op = op;
        snprintf(j->victim, sizeof(j->victim), "%s", victim);
        snprintf(j->target, sizeof(j->target), "%s", target);
        snprintf(j->owner_ip, sizeof(j->owner_ip), "%s", owner_ip ? owner_ip : "*");
        snprintf(j->owner_domain, sizeof(j->owner_domain), "%s", owner_domain ? owner_domain : "*");
        dc_enf_tail = (dc_enf_tail + 1) % DC_ENF_Q_MAX;
        dc_enf_cnt++;
        pthread_cond_signal(&dc_enf_cv);
    }
    pthread_mutex_unlock(&dc_enf_mu);
}

static double dc_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ==================================================================
 *   Yasam dongusu
 * ================================================================== */

static void dc_obs_clear(void) {
    for (int i = 0; i < dc_obs_ix.used; i++) free(dc_obs_ring[i].ev);
    memset(dc_obs_ring, 0, (size_t)dc_obs_ix.used * sizeof(dc_obs_ring[0]));
    memset(dc_obs, 0, (size_t)dc_obs_ix.used * sizeof(dc_obs[0]));
    slotidx_clear(&dc_obs_ix);
}

void arbiter_init(void) {
    if (dc_inited) return;
    memset(dc_rules, 0, sizeof(dc_rules));
    if (slotidx_init(&dc_obs_ix, ARB_OBS_MAX) != 0) abort();
    dc_obs_clear();
    memset(&dc_stats, 0, sizeof(dc_stats));
    memset(dc_scope, 0, sizeof(dc_scope));
    memset(dc_own_mac, 0, sizeof(dc_own_mac));
    memset(dc_gw_mac, 0, sizeof(dc_gw_mac));
    memset(&dc_ri, 0, sizeof(dc_ri));
    dc_ri.fd = -1;
    dc_ri.fd_inet = -1;
    dc_ri.fd_inet6 = -1;
    dc_rule_count = 0;
    dc_scope_count = 0;
    dc_own_mac_valid = 0;
    dc_gw_mac_valid = 0;
    dc_own_ip[0] = '\0';
    dc_iface[0] = '\0';
    dc_enabled = 1;
    strncpy(dc_sinkhole_ip, "0.0.0.0", sizeof(dc_sinkhole_ip) - 1);
    memset(dc_fw, 0, sizeof(dc_fw));
    dc_fw_count = 0;
    dc_fw_ready = 0;
    dc_fw_use_nft = 0;
    dc_fw_use_ipt = 0;
    dc_ipt_bin = NULL;
    dc_ip6t_bin = NULL;
    memset(dc_primed_key, 0, sizeof(dc_primed_key));
    dc_primed_count = 0;
    dc_inited = 1;
    pthread_mutex_lock(&dc_enf_mu);
    dc_enf_head = dc_enf_tail = dc_enf_cnt = 0;
    dc_enf_run = 1;
    if (!dc_enf_live && pthread_create(&dc_enf_thr, NULL, dc_enf_worker_fn, NULL) == 0)
        dc_enf_live = 1;
    pthread_mutex_unlock(&dc_enf_mu);
    /* Rate limiter alt sistemi (tc/htb) kendi mutex'ini burada kurar. */
    arbiter_ratelimit_init();
}

void arbiter_cleanup(void) {
    if (!dc_inited) return;
    dc_inited = 0;
    pthread_mutex_lock(&dc_enf_mu);
    dc_enf_run = 0;
    pthread_cond_broadcast(&dc_enf_cv);
    pthread_mutex_unlock(&dc_enf_mu);
    if (dc_enf_live) {
        pthread_join(dc_enf_thr, NULL);
        dc_enf_live = 0;
    }
    /* Cekirdek kurallarini kaldir + zinciri temizle (yetim kural birakma) */
    arbiter_ratelimit_cleanup();
    arbiter_fw_cleanup();
    platform_mutex_lock(&dc_lock);
    raw_inject_close(&dc_ri);
    for (int i = 0; i < ARB_OBS_MAX; i++) {
        free(dc_obs_ring[i].ev);
        dc_obs_ring[i].ev = NULL;
        dc_obs_ring[i].cap = dc_obs_ring[i].head = dc_obs_ring[i].count = 0;
    }
    slotidx_free(&dc_obs_ix);
    platform_mutex_unlock(&dc_lock);
}

/* ==================================================================
 *   Ag baglami
 * ================================================================== */

static void dc_ensure_raw(void) {
    if (dc_ri.ok) return;
    if (!dc_iface[0]) return;
    if (raw_inject_init(&dc_ri, dc_iface) == 0) {
        if (!dc_own_mac_valid && dc_ri.own_mac[0] | dc_ri.own_mac[1] |
            dc_ri.own_mac[2] | dc_ri.own_mac[3] | dc_ri.own_mac[4] | dc_ri.own_mac[5]) {
            memcpy(dc_own_mac, dc_ri.own_mac, 6);
            dc_own_mac_valid = 1;
        }
        fprintf(stderr, "[ARBITER] Ham enjeksiyon soketi hazir: %s\n", dc_iface);
    } else {
        fprintf(stderr, "[ARBITER] Ham soket acilamadi (%s) — "
                        "Arbiter enjeksiyonu devre disi\n", dc_iface);
    }
    if (dc_test_sink) raw_inject_set_sink(&dc_ri, dc_test_sink, dc_test_sink_ud);
}

/* Aktif yakalama arayuzunun adini kopyalar (tc/htb bu arayuzde kurulur). */
int dc_get_iface(char *out, size_t outsz) {
    if (!out || outsz == 0) return -1;
    out[0] = '\0';
    if (!dc_inited) return -1;
    platform_mutex_lock(&dc_lock);
    if (dc_iface[0]) {
        strncpy(out, dc_iface, outsz - 1);
        out[outsz - 1] = '\0';
    }
    platform_mutex_unlock(&dc_lock);
    return out[0] ? 0 : -1;
}

void arbiter_set_iface(const char *iface) {
    if (!dc_inited) arbiter_init();
    if (!iface || !iface[0] || strcmp(iface, "any") == 0) return;
    /* Siki arayuz adi allowlist'i (argv enjeksiyonu/gecersiz ad yok). */
    if (!platform_iface_is_valid(iface)) {
        fprintf(stderr, "[ARBITER] Rejected invalid interface name\n");
        return;
    }
    platform_mutex_lock(&dc_lock);
    if (strcmp(dc_iface, iface) != 0) {
        if (dc_ri.ok) { raw_inject_close(&dc_ri); }
        strncpy(dc_iface, iface, sizeof(dc_iface) - 1);
        dc_iface[sizeof(dc_iface) - 1] = '\0';
        if (!demo_is_active()) dc_ensure_raw();
    }
    platform_mutex_unlock(&dc_lock);
}

void arbiter_set_own_mac(const unsigned char mac[6]) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    memcpy(dc_own_mac, mac, 6);
    dc_own_mac_valid = 1;
    platform_mutex_unlock(&dc_lock);
}

void arbiter_set_own_ip(const char *ip) {
    if (!dc_inited) arbiter_init();
    if (ip && ip[0] && !arbiter_validate_ip(ip)) return;
    platform_mutex_lock(&dc_lock);
    if (ip) { strncpy(dc_own_ip, ip, sizeof(dc_own_ip) - 1); dc_own_ip[sizeof(dc_own_ip) - 1] = '\0'; }
    else dc_own_ip[0] = '\0';
    platform_mutex_unlock(&dc_lock);
}

int dc_is_own_ip_str(const char *ip) {
    if (!dc_inited || !ip || !ip[0]) return 0;
    platform_mutex_lock(&dc_lock);
    int eq = (dc_own_ip[0] && strcmp(ip, dc_own_ip) == 0);
    platform_mutex_unlock(&dc_lock);
    return eq;
}

void arbiter_set_gateway_mac(const unsigned char mac[6]) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    memcpy(dc_gw_mac, mac, 6);
    dc_gw_mac_valid = 1;
    platform_mutex_unlock(&dc_lock);
}

int arbiter_is_gateway_mac(const unsigned char mac[6]) {
    platform_mutex_lock(&dc_lock);
    const int is = dc_gw_mac_valid && !memcmp(dc_gw_mac, mac, 6);
    platform_mutex_unlock(&dc_lock);
    return is;
}

int arbiter_raw_ready(void) {
    if (!dc_inited) return 0;
    if (demo_is_active()) return 1;
    if (dc_test_raw_ok) return 1;
    platform_mutex_lock(&dc_lock);
    int ok = dc_ri.ok ? 1 : 0;
    platform_mutex_unlock(&dc_lock);
    return ok;
}

/* ==================================================================
 *   Global kontrol
 * ================================================================== */

/* A choice by hand is for all rules: none is an exception any more. */
static void dc_over_pause_end(void) {
    int any = 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++) {
        any |= dc_rules[i].over_pause;
        dc_rules[i].over_pause = 0;
    }
    platform_mutex_unlock(&dc_lock);
    if (any && !demo_is_active()) storage_state_delete(DC_OVER_PAUSE, NULL);
}

void arbiter_set_enabled(int on) {
    if (!dc_inited) arbiter_init();
    int was = dc_enabled;
    dc_over_pause_end();
    dc_enabled = on ? 1 : 0;
    if (was != dc_enabled && !demo_is_active())
        storage_state_put("run", "arbiter_paused", dc_enabled ? "0" : "1");
    /* Arbiter kapatilinca cekirdek kurallarini da kaldir: net erisim geri gelsin */
    if (!dc_enabled) {
        arbiter_fw_clear();
    } else if (!was) {
        /* Yeniden acilinca mevcut aktif kurallari cekirdege geri yukle */
        ArbiterRule copy[ARB_MAX_RULES];
        int n = 0;
        platform_mutex_lock(&dc_lock);
        for (int i = 0; i < dc_rule_count && n < ARB_MAX_RULES; i++) {
            if (dc_rules[i].enabled) copy[n++] = dc_rules[i];
        }
        platform_mutex_unlock(&dc_lock);
        for (int i = 0; i < n; i++)
            arbiter_fw_prime(copy[i].ip, copy[i].domain);
    }
}
int arbiter_is_enabled(void) {
    if (!dc_inited) return 0;
    return dc_enabled;
}

void arbiter_set_sinkhole_ip(const char *ip) {
    if (!dc_inited) arbiter_init();
    if (!ip || !ip[0]) return;
    platform_mutex_lock(&dc_lock);
    strncpy(dc_sinkhole_ip, ip, sizeof(dc_sinkhole_ip) - 1);
    dc_sinkhole_ip[sizeof(dc_sinkhole_ip) - 1] = '\0';
    platform_mutex_unlock(&dc_lock);
    if (!demo_is_active()) storage_state_put("run", "sinkhole_ip", ip);
}
const char *arbiter_get_sinkhole_ip(void) { return dc_sinkhole_ip; }

/* ==================================================================
 *   Kapsam (izleme listesi)
 * ================================================================== */

static int dc_scope_cmp(const void *a, const void *b) { return strcmp(a, b); }

void arbiter_set_scope(const char *ips[], int n) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    dc_scope_count = 0;
    if (ips) {
        for (int i = 0; i < n && dc_scope_count < SCOPE_LIST_MAX; i++) {
            if (!ips[i] || !ips[i][0]) continue;
            strncpy(dc_scope[dc_scope_count], ips[i], ARB_IP_LEN - 1);
            dc_scope[dc_scope_count][ARB_IP_LEN - 1] = '\0';
            dc_scope_count++;
        }
        qsort(dc_scope, (size_t)dc_scope_count, sizeof(dc_scope[0]), dc_scope_cmp);
    }
    platform_mutex_unlock(&dc_lock);
}

void arbiter_clear_scope(void) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    dc_scope_count = 0;
    platform_mutex_unlock(&dc_lock);
}

int arbiter_scope_contains(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (!dc_inited) return 1;
    platform_mutex_lock(&dc_lock);
    /* Kendi makinemizin IP'si her zaman kapsam icindedir */
    if (dc_own_ip[0] && strcmp(ip, dc_own_ip) == 0) {
        platform_mutex_unlock(&dc_lock);
        return 1;
    }
    if (dc_scope_count == 0) {         /* bos kapsam = tum ag */
        platform_mutex_unlock(&dc_lock);
        return 1;
    }
    if (bsearch(ip, dc_scope, (size_t)dc_scope_count, sizeof(dc_scope[0]), dc_scope_cmp) != NULL) {
        platform_mutex_unlock(&dc_lock);
        return 1;
    }
    /* Dual-stack IPv6 host matching via device_addr (MAC-linked IPv4/primary IP in scope) */
    if (strchr(ip, ':') != NULL) {
        char dev_ip[46] = "";
        devaddr_device(ip, dev_ip);
        if (dev_ip[0] && strcmp(dev_ip, ip) != 0 &&
            bsearch(dev_ip, dc_scope, (size_t)dc_scope_count, sizeof(dc_scope[0]), dc_scope_cmp) != NULL) {
            platform_mutex_unlock(&dc_lock);
            return 1;
        }
    }
    platform_mutex_unlock(&dc_lock);
    return 0;
}

/* ==================================================================
 *   Kural yonetimi
 * ================================================================== */

static void dc_norm_domain(const char *in, char *out, int out_len) {
    if (!out || out_len <= 0) return;
    out[0] = '\0';
    if (!in) return;
    int k = 0;
    for (const char *p = in; *p && k < out_len - 1; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        out[k++] = c;
    }
    out[k] = '\0';
    while (k > 0 && (out[k - 1] == '.' || out[k - 1] == ' ')) out[--k] = '\0';
}

static int dc_valid_mode(int mode) {
    return (mode == ARB_MODE_SINKHOLE || mode == ARB_MODE_RST || mode == ARB_MODE_BOTH) ? 1 : 0;
}

/* dc_lock tutulurken cagrilir; dc_domain_match kilit almaz (guvenli). */
static void dc_refresh_obs_blocked(void);

int arbiter_add_rule(const char *ip, const char *domain, int mode) {
    if (!dc_inited) arbiter_init();
    if (!domain || !domain[0]) return -1;
    if (!ip || !ip[0]) ip = "*";
    if (strcmp(ip, "*") != 0 && (!arbiter_validate_ip(ip) || hands_off(ip, NULL))) return -1;
    if (!dc_valid_mode(mode)) mode = ARB_MODE_BOTH;

    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0] || (strcmp(ndom, "*") != 0 && !arbiter_validate_domain(ndom))) return -1;

    platform_mutex_lock(&dc_lock);
    /* Ayni (ip, domain) varsa modunu guncelle ve kalici kaydet */
    for (int i = 0; i < dc_rule_count; i++) {
        if (strcmp(dc_rules[i].ip, ip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) {
            dc_rules[i].mode = mode;
            dc_rules[i].enabled = 1;
            dc_refresh_obs_blocked();
            platform_mutex_unlock(&dc_lock);
            if (storage_is_ready()) storage_save_arbiter_rule(ip, ndom, mode);
            return i;
        }
    }
    if (dc_rule_count >= ARB_MAX_RULES) { platform_mutex_unlock(&dc_lock); return -1; }
    ArbiterRule *r = &dc_rules[dc_rule_count];
    memset(r, 0, sizeof(*r));
    strncpy(r->ip, ip, ARB_IP_LEN - 1);
    strncpy(r->domain, ndom, ARB_DOMAIN_LEN - 1);
    r->mode = mode;
    r->enabled = 1;
    int idx = dc_rule_count++;
    platform_mutex_unlock(&dc_lock);

    /* Cekirdek katmanini ONLEYICI olarak kur: kural eklendigi andan itibaren
     * (kurban ilk paketi gondermese bile) engelleme aktif olur.
     * Paused: only saved. arbiter_set_enabled(1) fills the firewall. */
    if (dc_enabled) arbiter_fw_prime(ip, ndom);

    /* Gozlem kayitlarinin blocked bayraklarini tazele: yeni kural wildcard
     * (ornek "*" veya "*.x") ise eski gozlemler de kirmizi gostermeli. */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
    if (storage_is_ready()) storage_save_arbiter_rule(ip, ndom, mode);
    return idx;
}

static void dc_over_pause_key(char *out, size_t sz, const char *ip, const char *domain) {
    snprintf(out, sz, "%s %s", ip, domain);
}

int arbiter_add_rule_now(const char *ip, const char *domain, int mode) {
    int idx = arbiter_add_rule(ip, domain, mode);
    if (idx < 0 || dc_enabled) return idx;
    char ndom[ARB_DOMAIN_LEN], key[ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ip || !ip[0]) ip = "*";
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++)
        if (strcmp(dc_rules[i].ip, ip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) dc_rules[i].over_pause = 1;
    platform_mutex_unlock(&dc_lock);
    dc_over_pause_key(key, sizeof(key), ip, ndom);
    if (!demo_is_active()) storage_state_put(DC_OVER_PAUSE, key, "1");
    arbiter_fw_prime(ip, ndom);
    return idx;
}

int arbiter_restore_over_pause(void) {
    if (!dc_inited || dc_enabled) return 0;
    ArbiterRule *copy = calloc(ARB_MAX_RULES, sizeof(*copy));
    if (!copy) return 0;
    platform_mutex_lock(&dc_lock);
    int n = dc_rule_count, any = 0;
    if (n > 0) memcpy(copy, dc_rules, (size_t)n * sizeof(*copy));
    platform_mutex_unlock(&dc_lock);
    for (int k = 0; k < n; k++) {
        char key[ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
        StorageState st;
        dc_over_pause_key(key, sizeof(key), copy[k].ip, copy[k].domain);
        if (storage_state_load(DC_OVER_PAUSE, key, &st, 1) != 1) continue;
        platform_mutex_lock(&dc_lock);
        for (int i = 0; i < dc_rule_count; i++)
            if (strcmp(dc_rules[i].ip, copy[k].ip) == 0 && strcmp(dc_rules[i].domain, copy[k].domain) == 0) any = dc_rules[i].over_pause = 1;
        platform_mutex_unlock(&dc_lock);
    }
    free(copy);
    return any;
}

int arbiter_restore_rule(const char *ip, const char *domain, int mode) {
    if (!dc_inited) arbiter_init();
    if (!ip || !ip[0] || !domain || !domain[0]) return -1;
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0]) return -1;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++) {
        if (strcmp(dc_rules[i].ip, ip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) {
            dc_rules[i].mode = dc_valid_mode(mode) ? mode : ARB_MODE_BOTH;
            dc_rules[i].enabled = 1;
            platform_mutex_unlock(&dc_lock);
            return i;
        }
    }
    int idx = -1;
    if (dc_rule_count < ARB_MAX_RULES) {
        ArbiterRule *r = &dc_rules[dc_rule_count];
        memset(r, 0, sizeof(*r));
        snprintf(r->ip, sizeof(r->ip), "%s", ip);
        snprintf(r->domain, sizeof(r->domain), "%s", ndom);
        r->mode = dc_valid_mode(mode) ? mode : ARB_MODE_BOTH;
        r->enabled = 1;
        idx = dc_rule_count++;
    }
    platform_mutex_unlock(&dc_lock);
    return idx;
}

static void dc_prime_one(const ArbiterRule *r) {
    if (!dc_enabled && !r->over_pause) return;
    arbiter_fw_prime(r->ip, r->domain);
    if (!dc_inited) return;
    /* Removed or paused during the name lookup? */
    int there = 0, over = 0;
    platform_mutex_lock(&dc_lock);
    for (int k = 0; k < dc_rule_count && !there; k++) {
        there = strcmp(dc_rules[k].ip, r->ip) == 0 && strcmp(dc_rules[k].domain, r->domain) == 0;
        if (there) over = dc_rules[k].over_pause;
    }
    platform_mutex_unlock(&dc_lock);
    if (!there || (!dc_enabled && !over)) arbiter_fw_unblock_domain(r->ip, r->domain);
}

/* Nothing to do: look whether the sites are still where they were, one at a time. */
static void dc_idle(void) {
    static double sweep, round;
    static int at;
    const double now = dc_now();
    if (demo_is_active() || dc_test_sink) return;
    if (!sweep) { sweep = now + 60; round = now + ARB_FW_LOOK_SEC; }
    if (now >= sweep) { sweep = now + 60; arbiter_fw_sweep(time(NULL)); }
    if (now < round) return;
    ArbiterRule r;
    platform_mutex_lock(&dc_lock);
    const int have = at < dc_rule_count;
    if (have) r = dc_rules[at++];
    platform_mutex_unlock(&dc_lock);
    if (have) { dc_prime_one(&r); return; }
    at = 0;
    round = now + ARB_FW_LOOK_SEC;
    platform_mutex_lock(&dc_fw_lock);
    dc_primed_count = 0;
    platform_mutex_unlock(&dc_fw_lock);
}

void arbiter_prime_rules(atomic_int *stop) {
    if (!dc_inited) return;
    ArbiterRule *copy = calloc(ARB_MAX_RULES, sizeof(*copy));
    if (!copy) return;
    platform_mutex_lock(&dc_lock);
    int n = dc_inited ? dc_rule_count : 0;
    if (n > 0) memcpy(copy, dc_rules, (size_t)n * sizeof(*copy));
    platform_mutex_unlock(&dc_lock);
    for (int i = 0; i < n && dc_inited && (!stop || !*stop); i++) dc_prime_one(&copy[i]);
    free(copy);
}

int arbiter_remove_rule(int index) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    if (index < 0 || index >= dc_rule_count) { platform_mutex_unlock(&dc_lock); return -1; }
    char rip[ARB_IP_LEN], rdom[ARB_DOMAIN_LEN];
    strncpy(rip, dc_rules[index].ip, ARB_IP_LEN - 1); rip[ARB_IP_LEN - 1] = '\0';
    strncpy(rdom, dc_rules[index].domain, ARB_DOMAIN_LEN - 1); rdom[ARB_DOMAIN_LEN - 1] = '\0';
    int was_over = dc_rules[index].over_pause;
    for (int i = index; i < dc_rule_count - 1; i++) dc_rules[i] = dc_rules[i + 1];
    dc_rule_count--;
    platform_mutex_unlock(&dc_lock);
    if ((was_over || !dc_enabled) && !demo_is_active()) {
        char key[ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
        dc_over_pause_key(key, sizeof(key), rip, rdom);
        storage_state_delete(DC_OVER_PAUSE, key);
    }
    /* Bu kuralin kurdugu cekirdek DROP kurallarini kaldir */
    arbiter_fw_unblock_domain(rip, rdom);
    if (storage_is_ready()) storage_delete_arbiter_rule(rip, rdom);
    /* Kural silindigi icin eslesen gozlemlerin blocked bayragini temizle */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
    return 0;
}

void arbiter_clear_rules(void) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    dc_rule_count = 0;
    platform_mutex_unlock(&dc_lock);
    if (!demo_is_active()) {
        storage_clear_arbiter_rules();
        storage_state_delete(DC_OVER_PAUSE, NULL);
    }
    /* Tum cekirdek kurallarini temizle */
    arbiter_fw_clear();
    /* Tum gozlemler artik engelsiz */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
}

int arbiter_rule_count(void) { return dc_inited ? dc_rule_count : 0; }

int arbiter_get_rule(int index, ArbiterRule *out) {
    if (!dc_inited || !out) return -1;
    platform_mutex_lock(&dc_lock);
    if (index < 0 || index >= dc_rule_count) { platform_mutex_unlock(&dc_lock); return -1; }
    *out = dc_rules[index];
    platform_mutex_unlock(&dc_lock);
    return 0;
}

/* Genel joker (glob) eslesmesi: '*' sifir veya daha fazla karakterle eslesir.
 * Domain girdileri dc_norm_domain ile kucultulur; kural da kucultulmus saklanir
 * (bkz. arbiter_add_rule), bu yuzden ek kucultme gerekmez. */
static int dc_glob_match(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;            /* ardisik jokerleri yut */
            if (!*pat) return 1;                  /* son joker: geri kalan her sey */
            for (const char *s = str; ; s++) {
                if (dc_glob_match(pat, s)) return 1;
                if (!*s) break;
            }
            return 0;
        }
        if (*str != *pat) return 0;
        pat++; str++;
    }
    return *str == '\0';
}

/* Alan adi eslesmesi:
 *   "*"            -> tum alan adlari
 *   "*.youtube.com"-> youtube.com + alt alanlari (ozel; mevcut davranis)
 *   "*youtube.com" -> "youtube.com" ile bitenler (a.youtube.com, b.youtube.com)
 *   "*youtube*"    -> icinde "youtube" gecen her sey (youtube.com, myyoutube.net...)
 *   "youtube.com"  -> youtube.com + alt alanlari (joker yok) */
static int dc_domain_match(const char *rule, const char *domain) {
    if (!rule || !domain || !domain[0]) return 0;
    if (strcmp(rule, "*") == 0) return 1;

    if (strchr(rule, '*')) {
        /* "*.x" bicimi (x icinde baska joker yok): x + alt alanlari korunur */
        if (rule[0] == '*' && rule[1] == '.' && !strchr(rule + 2, '*'))
            return dc_domain_match(rule + 2, domain);
        return dc_glob_match(rule, domain);
    }

    /* Joker yok: tam eslesme veya alt alan */
    if (strcmp(domain, rule) == 0) return 1;
    size_t bl = strlen(rule);
    size_t dl = strlen(domain);
    if (dl > bl && strcmp(domain + (dl - bl), rule) == 0 && domain[dl - bl - 1] == '.')
        return 1;
    return 0;
}

/* dc_lock tutulurken cagrilir: tum gozlem kayitlarinin blocked bayragini
 * mevcut kurallara gore YENIDEN hesaplar. Kural ekleme/silme sonrasi eski
 * gozlemlerin kirmizi/kirmizi-degil durumu aninda dogru olur. */
static void dc_refresh_obs_blocked(void) {
    for (int i = 0; i < dc_obs_ix.used; i++) {
        ArbiterObs *o = &dc_obs[i];
        int blocked = 0;
        for (int j = 0; j < dc_rule_count && !blocked; j++) {
            ArbiterRule *r = &dc_rules[j];
            if (!r->enabled) continue;
            if (strcmp(r->ip, "*") != 0 && strcmp(r->ip, o->ip) != 0) continue;
            if (!dc_domain_match(r->domain, o->domain)) continue;
            blocked = 1;
        }
        o->blocked = blocked;
    }
}

int arbiter_match(const char *ip, const char *domain, ArbiterRule *out) {
    if (!dc_inited || !domain || !domain[0]) return 0;
    if (!ip || !ip[0]) ip = "";
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0] || hands_off(ip, NULL)) return 0;      /* rules for everybody do not mean them */
    int found = 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++) {
        ArbiterRule *r = &dc_rules[i];
        if (!r->enabled) continue;
        if (strcmp(r->ip, "*") != 0 && strcmp(r->ip, ip) != 0) continue;
        if (!dc_domain_match(r->domain, ndom)) continue;
        if (out) *out = *r;
        found = 1;
        break;
    }
    platform_mutex_unlock(&dc_lock);
    return found;
}

/* While paused: only a rule that works over the pause counts, also behind a wider paused one. */
static int dc_match_over_pause(const char *ip, const char *domain, ArbiterRule *out) {
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0] || hands_off(ip, NULL)) return 0;
    int found = 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count && !found; i++) {
        ArbiterRule *r = &dc_rules[i];
        if (!r->enabled || !r->over_pause) continue;
        if (strcmp(r->ip, "*") != 0 && strcmp(r->ip, ip) != 0) continue;
        if (!dc_domain_match(r->domain, ndom)) continue;
        *out = *r;
        found = 1;
    }
    platform_mutex_unlock(&dc_lock);
    return found;
}

int arbiter_find_rule(const char *ip, const char *domain) {
    if (!dc_inited) return -1;
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    const char *qip = (ip && ip[0]) ? ip : "*";
    platform_mutex_lock(&dc_lock);
    int res = -1;
    for (int i = 0; i < dc_rule_count; i++) {
        if (strcmp(dc_rules[i].ip, qip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) {
            res = i;
            break;
        }
    }
    platform_mutex_unlock(&dc_lock);
    return res;
}

int arbiter_has_host_policy(const char *ip) {
    if (!dc_inited || !ip || !ip[0]) return 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++) {
        if (dc_rules[i].enabled && (dc_enabled || dc_rules[i].over_pause) && strcmp(dc_rules[i].ip, ip) == 0) {
            platform_mutex_unlock(&dc_lock);
            return 1;
        }
    }
    platform_mutex_unlock(&dc_lock);
    ArbiterRateLimitRule rl;
    if (arbiter_ratelimit_get(ip, &rl) && rl.enabled && (rl.down_kbps > 0 || rl.up_kbps > 0))
        return 1;
    return 0;
}

/* ==================================================================
 *   Gozlem kaydi
 * ================================================================== */

/* Dissector alan-adini nerede buldu -> olay yontemi. domain_kind zaten
 * arbiter_observe() icindeki switch'in ayirt edicisidir; tahmin yok. */
static ArbiterObsMethod dc_obs_method_from_kind(unsigned char kind) {
    switch (kind) {
    case DOMAIN_KIND_DNS:  return ARBITER_OBS_METHOD_DNS;
    case DOMAIN_KIND_QUIC: return ARBITER_OBS_METHOD_QUIC;
    case DOMAIN_KIND_SNI:
    case DOMAIN_KIND_HTTP:
    default:               return ARBITER_OBS_METHOD_SNI;
    }
}

/* dc_lock tutulurken cagrilir. */
static void dc_obs_push_event(DcObsRing *r, time_t ts, const char *resolved_ip,
                              ArbiterObsMethod method) {
    if (r->count == r->cap && r->cap < ARBITER_OBS_EVENT_CAP) {
        int cap = r->cap ? r->cap * 4 : 4;              /* not full yet, so nothing has wrapped */
        ArbiterObsEvent *ev = realloc(r->ev, (size_t)cap * sizeof(*ev));
        if (!ev) return;
        r->ev = ev;
        r->head = r->count;
        r->cap = cap;
    }
    ArbiterObsEvent *ev = &r->ev[r->head];
    memset(ev, 0, sizeof(*ev));
    ev->ts = ts;
    ev->method = method;
    if (resolved_ip) snprintf(ev->resolved_ip, sizeof(ev->resolved_ip), "%s", resolved_ip);
    r->head = (r->head + 1) % r->cap;
    if (r->count < r->cap) r->count++;
}

static uint32_t dc_obs_hash(const char *ip, const char *domain) {
    return slotidx_hash_bytes(slotidx_hash_str(ip), domain, strlen(domain));
}

static int dc_obs_find(const char *ip, const char *domain) {
    int i = slotidx_first(&dc_obs_ix, dc_obs_hash(ip, domain));
    while (i >= 0 && (strcmp(dc_obs[i].domain, domain) != 0 || strcmp(dc_obs[i].ip, ip) != 0))
        i = slotidx_next(&dc_obs_ix, i);
    return i;
}

/* The entry of a site that was not seen yet; a full table gives up the one not seen the longest. */
static int dc_obs_new(const char *ip, const char *domain) {
    char kip[ARB_IP_LEN], kdom[ARB_DOMAIN_LEN];
    snprintf(kip, sizeof(kip), "%s", ip);
    snprintf(kdom, sizeof(kdom), "%s", domain);
    int i = slotidx_take(&dc_obs_ix, dc_obs_hash(kip, kdom));
    ArbiterObs *o = &dc_obs[i];
    memset(o, 0, sizeof(*o));
    memcpy(o->ip, kip, sizeof(o->ip));
    memcpy(o->domain, kdom, sizeof(o->domain));
    dc_obs_ring[i].head = dc_obs_ring[i].count = 0;     /* its memory is kept */
    return i;
}

static void dc_note_obs(const char *ip, const char *domain, unsigned char kind,
                        int blocked, const char *resolved_ip,
                        ArbiterObsMethod method) {
    /* dc_lock tutulurken cagrilir */
    time_t wall = time(NULL);
    int i = dc_obs_find(ip, domain);
    if (i >= 0) slotidx_touch(&dc_obs_ix, i);
    else i = dc_obs_new(ip, domain);
    ArbiterObs *o = &dc_obs[i];
    o->count++;
    o->last_seen = dc_now();
    o->kind = kind;
    o->blocked = blocked;
    dc_obs_push_event(&dc_obs_ring[i], wall, resolved_ip, method);
}

/* All of them in the order they were first seen, or the latest `max` when there are more. */
int arbiter_observation_count(void) {
    if (!dc_inited) return 0;
    platform_mutex_lock(&dc_lock);
    int n = dc_obs_ix.used;
    platform_mutex_unlock(&dc_lock);
    return n;
}

int arbiter_observations(ArbiterObs *out, int max) {
    if (!dc_inited || !out || max <= 0) return 0;
    platform_mutex_lock(&dc_lock);
    int n = dc_obs_ix.used < max ? dc_obs_ix.used : max;
    if (n == dc_obs_ix.used) memcpy(out, dc_obs, (size_t)n * sizeof(*out));
    else for (int k = 0, i = dc_obs_ix.newest; k < n; k++, i = dc_obs_ix.older[i]) out[k] = dc_obs[i];
    platform_mutex_unlock(&dc_lock);
    return n;
}

void arbiter_clear_observations(void) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    dc_obs_clear();
    platform_mutex_unlock(&dc_lock);
}

int arbiter_obs_events(const char *ip, const char *domain,
                       ArbiterObsEvent *out, int max_out,
                       int *returned, int *total_hits) {
    if (returned) *returned = 0;
    if (total_hits) *total_hits = 0;
    if (!dc_inited || !ip || !domain) return 0;

    platform_mutex_lock(&dc_lock);
    int i = dc_obs_find(ip, domain);
    if (i >= 0) {
        const DcObsRing *r = &dc_obs_ring[i];
        if (total_hits)
            *total_hits = (dc_obs[i].count > 2147483647UL) ? 2147483647 : (int)dc_obs[i].count;
        if (returned) *returned = r->count;
        for (int k = 0; out && k < max_out && k < r->count; k++)      /* newest first */
            out[k] = r->ev[(r->head - 1 - k + r->cap) % r->cap];
    }
    platform_mutex_unlock(&dc_lock);
    return i >= 0;
}

/* Bir gozlem satirinin "Ac" (engeli kaldir) islemi: (ip, domain) ile
 * ESLEMEN tum kurallari kaldirir — wildcard kurallar ("*", "*.x", "*x.com", "*x*") dahil.
 * Baska cihazlarin ayni alan adi kurallarina dokunmaz. Kaldirilan her kuralin
 * cekirdek (iptables) girdileri de temizlenir ve gozlem bayraklari tazelenir.
 * Kaldirilan kural sayisini dondurur (0 = eslesen kural yoktu). */
int arbiter_unblock_observed(const char *ip, const char *domain) {
    if (!dc_inited) arbiter_init();
    if (!domain || !domain[0]) return -1;
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0]) return -1;
    const char *qip = (ip && ip[0]) ? ip : "*";

    char rip[ARB_MAX_RULES][ARB_IP_LEN];
    char rdom[ARB_MAX_RULES][ARB_DOMAIN_LEN];
    int nrem = 0;

    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; ) {
        ArbiterRule *r = &dc_rules[i];
        int match = r->enabled &&
                    (strcmp(r->ip, "*") == 0 || strcmp(r->ip, qip) == 0) &&
                    dc_domain_match(r->domain, ndom);
        if (!match) { i++; continue; }
        if (nrem < ARB_MAX_RULES) {
            strncpy(rip[nrem], r->ip, ARB_IP_LEN - 1);
            rip[nrem][ARB_IP_LEN - 1] = '\0';
            strncpy(rdom[nrem], r->domain, ARB_DOMAIN_LEN - 1);
            rdom[nrem][ARB_DOMAIN_LEN - 1] = '\0';
            nrem++;
        }
        for (int k = i; k < dc_rule_count - 1; k++) dc_rules[k] = dc_rules[k + 1];
        dc_rule_count--;
        /* i'yi artirma: kaydirilan kural ayni indekse geldi */
    }
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);

    for (int j = 0; j < nrem; j++) {
        arbiter_fw_unblock_domain(rip[j], rdom[j]);
        if (storage_is_ready()) storage_delete_arbiter_rule(rip[j], rdom[j]);
    }
    return nrem;
}

void arbiter_get_stats(ArbiterStats *s) {
    if (!s) return;
    if (!dc_inited) { memset(s, 0, sizeof(*s)); return; }
    *s = dc_stats;
    s->enabled = dc_enabled;
    s->raw_ready = arbiter_raw_ready();
    s->scope_count = dc_scope_count;
    s->fw_ready = dc_fw_ready;
    /* Aktif cekirdek kural sayilarini (tur bazli) gercek listeden hesapla */
    unsigned long nip = 0, ndns = 0;
    platform_mutex_lock(&dc_fw_lock);
    for (int i = 0; i < dc_fw_count; i++) {
        if (dc_fw[i].kind == ARB_FW_KIND_IP) nip++; else ndns++;
    }
    platform_mutex_unlock(&dc_fw_lock);
    s->fw_ip_rules = nip;
    s->fw_dns_rules = ndns;
}

/* ==================================================================
 *   Enjeksiyon yardimcilari
 * ================================================================== */

static int dc_parse_mac(const char *s, unsigned char mac[6]) {
    if (!s || strlen(s) < 17) return -1;
    unsigned int m[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) mac[i] = (unsigned char)(m[i] & 0xFF);
    return 0;
}

static int dc_pkt_has_layer(const PacketRecord *pkt, PduLayerType t) {
    for (int i = 0; i < pkt->layer_count; i++)
        if (pkt->layers[i].type == t) return 1;
    return 0;
}

/* Kurban IP'si bu makinenin kendi IP'si mi? (tek-makine senaryosu) */
static int dc_is_own_ip(const char *ip) {
    return dc_is_own_ip_str(ip);
}

/* Extract QTYPE of the first DNS question from raw DNS message (0 on parse failure) */
static uint16_t dc_dns_qtype(const unsigned char *msg, int len) {
    if (!msg || len < 17) return 0;
    int pos = 12;
    while (pos < len) {
        unsigned char l = msg[pos];
        if (l == 0) { pos++; break; }
        if ((l & 0xC0) == 0xC0) { pos += 2; break; }
        pos += 1 + (int)l;
    }
    if (pos + 4 > len) return 0;
    return (uint16_t)(((unsigned)msg[pos] << 8) | msg[pos + 1]);
}

/* ---- DNS sinkhole: sahte yanit uret ve kurban'a gonder (IPv4 A + IPv6 AAAA + HTTPS RR) ---- */
static int dc_enforce_dns_sinkhole(const PacketRecord *pkt, int local) {
    if (pkt->dns_msg_len < 12 || pkt->dns_msg_len > DNS_MSG_MAX) return -1;
    unsigned char own_mac[6];
    int own_mac_ok = 0;
    char sh_ip[ARB_IP_LEN];
    platform_mutex_lock(&dc_lock);
    memcpy(own_mac, dc_own_mac, 6);
    own_mac_ok = dc_own_mac_valid;
    snprintf(sh_ip, sizeof(sh_ip), "%s", dc_sinkhole_ip);
    platform_mutex_unlock(&dc_lock);
    if (!local && (!pkt->src_mac[0] || !own_mac_ok)) return -1;

    uint16_t qtype = dc_dns_qtype(pkt->dns_msg, pkt->dns_msg_len);
    if (qtype == 0) qtype = 1; /* default A */

    unsigned char resp[DNS_MSG_MAX + 48];
    int qlen = pkt->dns_msg_len;
    memcpy(resp, pkt->dns_msg, (size_t)qlen);

    resp[2] = 0x81; resp[3] = 0x80;    /* QR=1, RD=1, RA=1, NOERROR */
    resp[4] = 0x00; resp[5] = 0x01;    /* QDCOUNT = 1 */
    resp[8] = 0x00; resp[9] = 0x00;    /* NSCOUNT = 0 */
    resp[10] = 0x00; resp[11] = 0x00;  /* ARCOUNT = 0 */

    int p = qlen;
    if (qtype == 1) {
        /* TYPE A -> sinkhole IPv4 (default 0.0.0.0) */
        resp[6] = 0x00; resp[7] = 0x01;
        resp[p++] = 0xC0; resp[p++] = 0x0C;
        resp[p++] = 0x00; resp[p++] = 0x01;
        resp[p++] = 0x00; resp[p++] = 0x01;
        resp[p++] = 0x00; resp[p++] = 0x00;
        resp[p++] = 0x00; resp[p++] = 0x3C;
        resp[p++] = 0x00; resp[p++] = 0x04;
        unsigned int a = 0, b = 0, c = 0, d = 0;
        if (sscanf(sh_ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) { a = b = c = d = 0; }
        resp[p++] = (unsigned char)(a & 0xFF);
        resp[p++] = (unsigned char)(b & 0xFF);
        resp[p++] = (unsigned char)(c & 0xFF);
        resp[p++] = (unsigned char)(d & 0xFF);
    } else if (qtype == 28) {
        /* TYPE AAAA -> :: (16 zero bytes) */
        resp[6] = 0x00; resp[7] = 0x01;
        resp[p++] = 0xC0; resp[p++] = 0x0C;
        resp[p++] = 0x00; resp[p++] = 0x1C;
        resp[p++] = 0x00; resp[p++] = 0x01;
        resp[p++] = 0x00; resp[p++] = 0x00;
        resp[p++] = 0x00; resp[p++] = 0x3C;
        resp[p++] = 0x00; resp[p++] = 0x10;
        memset(resp + p, 0, 16);
        p += 16;
    } else {
        /* TYPE HTTPS (65) / SVCB / other -> empty NOERROR (ANCOUNT=0) to strip ECH/QUIC hints */
        resp[6] = 0x00; resp[7] = 0x00;
    }

    unsigned short sport = (unsigned short)atoi(pkt->dst_port);  /* 53 */
    unsigned short dport = (unsigned short)atoi(pkt->src_port);  /* ephemeral */
    if (sport == 0) sport = 53;
    if (dport == 0) return -1;

    int is_v6 = (strchr(pkt->src_ip, ':') != NULL && strchr(pkt->dst_ip, ':') != NULL);
    int r;
    if (is_v6) {
        if (local) {
            unsigned char l4[4096];
            int n = ri_build_udp6(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                                  sport, dport, resp, p);
            r = (n < 0) ? -1
                        : raw_inject_send_ip6(&dc_ri, pkt->dst_ip, pkt->src_ip, 17, l4, n);
        } else {
            unsigned char dst_mac[6];
            if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
            r = raw_inject_udp6(&dc_ri, dst_mac, own_mac,
                                pkt->dst_ip, pkt->src_ip, sport, dport, resp, p);
        }
    } else if (local) {
        unsigned char l4[4096];
        int n = ri_build_udp(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                             sport, dport, resp, p);
        r = (n < 0) ? -1
                    : raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 17, l4, n);
    } else {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
        r = raw_inject_udp(&dc_ri, dst_mac, own_mac,
                           pkt->dst_ip, pkt->src_ip, sport, dport, resp, p);
    }
    if (r == 0) {
        __sync_fetch_and_add(&dc_stats.sinkholed, 1);
        __sync_fetch_and_add(&dc_stats.sent_total, 1);
    }
    return r;
}

/* ---- TCP RST: kurbanin baglantisini dusur (IPv4 + IPv6) ---- */
static int dc_enforce_rst(const PacketRecord *pkt, int local) {
    unsigned char own_mac[6], gw_mac[6];
    int own_mac_ok = 0, gw_mac_ok = 0;
    platform_mutex_lock(&dc_lock);
    memcpy(own_mac, dc_own_mac, 6);
    own_mac_ok = dc_own_mac_valid;
    memcpy(gw_mac, dc_gw_mac, 6);
    gw_mac_ok = dc_gw_mac_valid;
    platform_mutex_unlock(&dc_lock);

    if (!local && (!pkt->src_mac[0] || !own_mac_ok)) return -1;

    unsigned short sport = (unsigned short)atoi(pkt->dst_port);
    unsigned short dport = (unsigned short)atoi(pkt->src_port);
    if (sport == 0 || dport == 0) return -1;

    int is_v6 = (strchr(pkt->src_ip, ':') != NULL && strchr(pkt->dst_ip, ':') != NULL);
    int r;
    if (is_v6) {
        if (local) {
            unsigned char l4[4096];
            int n = ri_build_tcp6(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                                  sport, dport, pkt->tcp_ack, pkt->tcp_seq,
                                  0x14, NULL, 0);
            r = (n < 0) ? -1
                        : raw_inject_send_ip6(&dc_ri, pkt->dst_ip, pkt->src_ip, 6, l4, n);
        } else {
            unsigned char dst_mac[6];
            if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
            r = raw_inject_tcp6(&dc_ri, dst_mac, own_mac,
                                pkt->dst_ip, pkt->src_ip, sport, dport,
                                pkt->tcp_ack, pkt->tcp_seq, 0x14, NULL, 0);
        }
    } else if (local) {
        unsigned char l4[4096];
        int n = ri_build_tcp(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                             sport, dport, pkt->tcp_ack, pkt->tcp_seq,
                             0x14 /* RST|ACK */, NULL, 0);
        r = (n < 0) ? -1
                    : raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 6, l4, n);
    } else {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
        r = raw_inject_tcp(&dc_ri, dst_mac, own_mac,
                           pkt->dst_ip, pkt->src_ip, sport, dport,
                           pkt->tcp_ack, pkt->tcp_seq, 0x14 /* RST|ACK */,
                           NULL, 0);
    }
    if (r == 0) {
        __sync_fetch_and_add(&dc_stats.rst_sent, 1);
        __sync_fetch_and_add(&dc_stats.sent_total, 1);
    }

    if (!local && gw_mac_ok) {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) == 0) {
            int r2 = is_v6
                ? raw_inject_tcp6(&dc_ri, gw_mac, own_mac,
                                  pkt->src_ip, pkt->dst_ip, dport, sport,
                                  pkt->tcp_seq, pkt->tcp_ack, 0x04, NULL, 0)
                : raw_inject_tcp(&dc_ri, gw_mac, own_mac,
                                 pkt->src_ip, pkt->dst_ip, dport, sport,
                                 pkt->tcp_seq, pkt->tcp_ack, 0x04 /* RST */,
                                 NULL, 0);
            if (r2 == 0) {
                __sync_fetch_and_add(&dc_stats.rst_sent, 1);
                __sync_fetch_and_add(&dc_stats.sent_total, 1);
            }
        }
    }
    return r;
}

/* ---- QUIC: ICMP / ICMPv6 port unreachable ile istemciyi TCP/TLS'e zorla ---- */
static int dc_enforce_quic_icmp(const PacketRecord *pkt, int local) {
    unsigned char own_mac[6];
    int own_mac_ok = 0;
    platform_mutex_lock(&dc_lock);
    memcpy(own_mac, dc_own_mac, 6);
    own_mac_ok = dc_own_mac_valid;
    platform_mutex_unlock(&dc_lock);

    if (!local && (!pkt->src_mac[0] || !own_mac_ok)) return -1;

    unsigned short sport = (unsigned short)atoi(pkt->src_port);
    unsigned short dport = (unsigned short)atoi(pkt->dst_port);
    if (sport == 0 || dport == 0) return -1;

    /* Gonderilen orijinal UDP basligi (8 bayt) */
    unsigned char udp8[8];
    udp8[0] = (unsigned char)(sport >> 8); udp8[1] = (unsigned char)(sport & 0xFF);
    udp8[2] = (unsigned char)(dport >> 8); udp8[3] = (unsigned char)(dport & 0xFF);
    udp8[4] = 0x00; udp8[5] = 0x08;
    udp8[6] = 0x00; udp8[7] = 0x00;

    int is_v6 = (strchr(pkt->src_ip, ':') != NULL && strchr(pkt->dst_ip, ':') != NULL);
    int r;
    if (is_v6) {
        unsigned char orig6[40 + 8];
        int ol = ri_build_ipv6(orig6, (int)sizeof(orig6), pkt->src_ip, pkt->dst_ip, 17, udp8, 8);
        if (ol < 0) return -1;
        unsigned char body[4 + sizeof(orig6)];
        memset(body, 0, 4); /* unused 4 bytes */
        memcpy(body + 4, orig6, (size_t)ol);
        unsigned char icmp6[4 + sizeof(body)];
        int il = ri_build_icmpv6(icmp6, (int)sizeof(icmp6), pkt->dst_ip, pkt->src_ip,
                                 1 /* Dest Unreachable */, 4 /* Port Unreachable */,
                                 body, 4 + ol);
        if (il < 0) return -1;
        if (local) {
            r = raw_inject_send_ip6(&dc_ri, pkt->dst_ip, pkt->src_ip, 58 /* ICMPv6 */, icmp6, il);
        } else {
            unsigned char dst_mac[6];
            if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
            r = raw_inject_ip6(&dc_ri, dst_mac, own_mac, pkt->dst_ip, pkt->src_ip, 58, icmp6, il);
        }
    } else {
        unsigned char orig[20 + 8];
        int ol = ri_build_ipv4(orig, (int)sizeof(orig), pkt->src_ip, pkt->dst_ip,
                               17, udp8, 8);
        if (ol < 0) return -1;

        unsigned char icmp[8 + sizeof(orig)];
        icmp[0] = 3;   /* Destination Unreachable */
        icmp[1] = 3;   /* Port Unreachable */
        icmp[2] = 0x00; icmp[3] = 0x00;
        icmp[4] = 0x00; icmp[5] = 0x00; icmp[6] = 0x00; icmp[7] = 0x00;
        memcpy(icmp + 8, orig, (size_t)ol);
        unsigned short c = ri_checksum16(icmp, 8 + ol);
        icmp[2] = (unsigned char)(c >> 8);
        icmp[3] = (unsigned char)(c & 0xFF);

        if (local) {
            r = raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 1 /* ICMP */,
                                   icmp, 8 + ol);
        } else {
            unsigned char dst_mac[6];
            if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
            r = raw_inject_ip(&dc_ri, dst_mac, own_mac,
                              pkt->dst_ip, pkt->src_ip, 1 /* ICMP */,
                              icmp, 8 + ol);
        }
    }
    if (r == 0) {
        __sync_fetch_and_add(&dc_stats.icmp_sent, 1);
        __sync_fetch_and_add(&dc_stats.sent_total, 1);
    }
    return r;
}

/* ==================================================================
 *   Cekirdek (iptables) deterministik katman
 * ==================================================================
 *
 * Reaktif enjeksiyon "forward" ile YARISA girer: sahte DNS yaniti / RST
 * kurban paketi yola ciktiktan SONRA uretilir, bu yuzden gercek yanit
 * cogu zaman kazanir -> aralikli engelleme. Bu katman cekirdekte DROP
 * kurarak yarisi tamamen ortadan kaldirir:
 *
 *   - DNS (udp/tcp 53) : kurbanin ilgili alan adi sorgusu dusurulur;
 *                        boylece gercek yanit hic uretilmez -> sinkhole
 *                        her zaman kazanir.
 *   - SNI/HTTP/QUIC    : kurban <-> sunucu IP cifti (iki yon) dusurulur;
 *                        TLS/QUIC akisi hic gecmez.
 *
 * Tek kullanici zinciri (ASHWIRE_SB) FORWARD + INPUT + OUTPUT'a takilir:
 *   - FORWARD : ARP-spoof MITM altindaki kurban trafigi (victim != kendi IP)
 *   - OUTPUT  : kendi makinemiz hedef oldugunda giden trafik
 *   - INPUT   : kendi makinemiz hedef oldugunda gelen trafik
 */

const char *dc_ipt_path(void) {
    if (dc_ipt_bin) return dc_ipt_bin;
    static const char *cand[] = {
        "/usr/sbin/iptables", "/sbin/iptables",
        "/usr/bin/iptables",  "/bin/iptables",
        "iptables", NULL
    };
    for (int i = 0; cand[i]; i++) {
        if (strchr(cand[i], '/')) {
            if (access(cand[i], X_OK) == 0) { dc_ipt_bin = cand[i]; return dc_ipt_bin; }
        } else {
            dc_ipt_bin = cand[i];
            return dc_ipt_bin;
        }
    }
    return "iptables";
}

static const char *dc_ip6t_path(void) {
    if (dc_ip6t_bin) return dc_ip6t_bin;
    static const char *cand[] = {
        "/usr/sbin/ip6tables", "/sbin/ip6tables",
        "/usr/bin/ip6tables",  "/bin/ip6tables",
        "ip6tables", NULL
    };
    for (int i = 0; cand[i]; i++) {
        if (strchr(cand[i], '/')) {
            if (access(cand[i], X_OK) == 0) { dc_ip6t_bin = cand[i]; return dc_ip6t_bin; }
        } else {
            dc_ip6t_bin = cand[i];
            return dc_ip6t_bin;
        }
    }
    return "ip6tables";
}

/* Harici komutu calistir (fork+exec; kabuk yok -> injection yok).
 * Tum alt sistemler (iptables, tc, ip, modprobe) bu tek yolu kullanir. */
int dc_exec(char *const argv[]) {
    if (!arbiter_validate_argv((const char *const *)argv)) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
        execvp(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

/* dc_exec ile AYNI fork+exec yolunun cikti yakalayan varyanti: komutun
 * stdout'u out'a (en fazla outsz-1 bayt) kopyalanir. Yalnizca "tc qdisc show"
 * gibi kisa durum sorgularinda kullanilir; paket yolunda cagrilmaz. */
int dc_exec_out(char *const argv[], char *out, size_t outsz) {
    if (out && outsz) out[0] = '\0';
    if (!arbiter_validate_argv((const char *const *)argv)) return -1;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); if (dn > 2) close(dn); }
        close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }

    close(pfd[1]);
    size_t used = 0;
    char buf[512];
    ssize_t n;
    /* out dolu olsa bile boru sonuna kadar bosaltilir (cocuk bloklanmasin). */
    while ((n = read(pfd[0], buf, sizeof(buf))) > 0) {
        if (out && used + 1 < outsz) {
            size_t take = (size_t)n;
            if (take > outsz - 1 - used) take = outsz - 1 - used;
            memcpy(out + used, buf, take);
            used += take;
            out[used] = '\0';
        }
    }
    close(pfd[0]);

    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

/* argv[0] yerine cozumlenen iptables yolunu koyan yardimci kurucular */

/* dc_fw_lock tutulurken cagrilir */
static int arbiter_fw_init_locked(void) {
    if (dc_fw_ready) return 0;
    if (demo_is_active()) {
        dc_fw_ready = 1;
        dc_stats.fw_ready = 1;
        return 0;
    }

    const char *doh_env = getenv("ASHWIRE_BLOCK_DOH");
    if (doh_env && atoi(doh_env) != 0) arbiter_doh_block_set(1);
    arbiter_backend_configure_env();

    /* Prefer single primary IP backend: native nftables inet table when available,
     * falling back to iptables/ip6tables only if nftables init fails.
     * Keep iptables ASHWIRE_SB chain for DNS string matching when iptables works. */
    dc_fw_use_nft = (arbiter_nft_available() && arbiter_nft_init() == 0) ? 1 : 0;

    const char *bin = dc_ipt_path();
    int ipt_ok = 0;
    { char *a[] = {(char*)bin, "-N", ARB_FW_CHAIN, NULL}; dc_exec(a); }
    {
        char *fl[] = {(char*)bin, "-F", ARB_FW_CHAIN, NULL};
        if (dc_exec(fl) == 0) {
            ipt_ok = 1;
            const char *parents[] = { "FORWARD", "INPUT", "OUTPUT" };
            for (int i = 0; i < 3; i++) {
                char *chk[] = {(char*)bin, "-C", (char*)parents[i], "-j", ARB_FW_CHAIN, NULL};
                if (dc_exec(chk) != 0) {
                    char *add[] = {(char*)bin, "-I", (char*)parents[i], "1", "-j", ARB_FW_CHAIN, NULL};
                    if (dc_exec(add) != 0) ipt_ok = 0;
                }
            }
        }
    }
    dc_fw_use_ipt = ipt_ok;
    if (!dc_fw_use_nft && ipt_ok) {
        /* Also prepare ip6tables chain when nftables is unavailable */
        const char *bin6 = dc_ip6t_path();
        char *mk6[] = {(char*)bin6, "-N", ARB_FW_CHAIN, NULL};
        dc_exec(mk6);
        char *fl6[] = {(char*)bin6, "-F", ARB_FW_CHAIN, NULL};
        if (dc_exec(fl6) == 0) {
            const char *parents[] = { "FORWARD", "INPUT", "OUTPUT" };
            for (int i = 0; i < 3; i++) {
                char *chk6[] = {(char*)bin6, "-C", (char*)parents[i], "-j", ARB_FW_CHAIN, NULL};
                if (dc_exec(chk6) != 0) {
                    char *add6[] = {(char*)bin6, "-I", (char*)parents[i], "1", "-j", ARB_FW_CHAIN, NULL};
                    dc_exec(add6);
                }
            }
        }
    }

    dc_fw_count = 0;
    int ready = (dc_fw_use_nft || dc_fw_use_ipt || arbiter_backend_active()) ? 1 : 0;
    dc_fw_ready = ready;
    dc_stats.fw_ready = ready;
    if (ready) {
        if (arbiter_doh_block_get()) arbiter_doh_block_apply(1);
        fprintf(stderr, "[ARBITER] Kernel firewall layer ready (nft=%d, ipt=%d, chain %s)\n",
                dc_fw_use_nft, dc_fw_use_ipt, ARB_FW_CHAIN);
    } else {
        fprintf(stderr, "[ARBITER] Kernel firewall unavailable (need root/CAP_NET_ADMIN)\n");
    }
    return ready ? 0 : -1;
}

int arbiter_fw_init(void) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_fw_lock);
    int rc = arbiter_fw_init_locked();
    platform_mutex_unlock(&dc_fw_lock);
    return rc;
}

void arbiter_fw_cleanup(void) {
    if (!dc_inited) return;
    if (demo_is_active()) {
        platform_mutex_lock(&dc_fw_lock);
        dc_fw_count = 0;
        dc_fw_ready = 0;
        dc_stats.fw_ready = 0;
        platform_mutex_unlock(&dc_fw_lock);
        return;
    }
    const char *bin = dc_ipt_path();
    const char *bin6 = dc_ip6t_path();

    platform_mutex_lock(&dc_fw_lock);
    const char *parents[] = { "FORWARD", "INPUT", "OUTPUT" };
    if (dc_fw_use_ipt) {
        for (int i = 0; i < 3; i++) {
            char *a[] = {(char*)bin, "-D", (char*)parents[i], "-j", ARB_FW_CHAIN, NULL};
            dc_exec(a);
        }
        { char *a[] = {(char*)bin, "-F", ARB_FW_CHAIN, NULL}; dc_exec(a); }
        { char *a[] = {(char*)bin, "-X", ARB_FW_CHAIN, NULL}; dc_exec(a); }
        if (!dc_fw_use_nft) {
            for (int i = 0; i < 3; i++) {
                char *a[] = {(char*)bin6, "-D", (char*)parents[i], "-j", ARB_FW_CHAIN, NULL};
                dc_exec(a);
            }
            { char *a[] = {(char*)bin6, "-F", ARB_FW_CHAIN, NULL}; dc_exec(a); }
            { char *a[] = {(char*)bin6, "-X", ARB_FW_CHAIN, NULL}; dc_exec(a); }
        }
    }
    /* Also tear down ASHWIRE_DOH iptables/ip6tables/nft chains */
    arbiter_doh_block_apply(0);
    arbiter_nft_cleanup();
    arbiter_backend_cleanup();
    dc_fw_count = 0;
    dc_fw_ready = 0;
    dc_fw_use_nft = 0;
    dc_fw_use_ipt = 0;
    dc_stats.fw_ready = 0;
    platform_mutex_unlock(&dc_fw_lock);
}

/* dc_fw_lock tutulurken cagrilir */
static int dc_fw_find_exact(const char *victim, const char *arg, int kind,
                            const char *owner_ip, const char *owner_domain) {
    const char *oip = owner_ip ? owner_ip : "*";
    const char *odom = owner_domain ? owner_domain : "*";
    for (int i = 0; i < dc_fw_count; i++) {
        if (dc_fw[i].kind == kind &&
            strcmp(dc_fw[i].victim, victim) == 0 &&
            strcmp(dc_fw[i].arg, arg) == 0 &&
            strcmp(dc_fw[i].owner_ip, oip) == 0 &&
            strcmp(dc_fw[i].owner_domain, odom) == 0)
            return i;
    }
    return -1;
}

static int dc_fw_count_key(const char *victim, const char *arg, int kind) {
    int c = 0;
    for (int i = 0; i < dc_fw_count; i++) {
        if (dc_fw[i].kind == kind &&
            strcmp(dc_fw[i].victim, victim) == 0 &&
            strcmp(dc_fw[i].arg, arg) == 0)
            c++;
    }
    return c;
}

/* "*.site.com" -> "site.com"; 1 = it is an address */
static int dc_rule_base(const char *rule, char out[ARB_DOMAIN_LEN]) {
    while (*rule == '*' || *rule == '.') rule++;
    snprintf(out, ARB_DOMAIN_LEN, "%s", rule);
    return arbiter_validate_ip(out);
}

/* Large providers serve thousands of sites from one address: YouTube sits where Google's search
 * and mail do. Dropping that address takes them all. There, only the name is blocked. */
static int dc_address_shared(const char *ip, const char *owner_domain) {
    char base[ARB_DOMAIN_LEN];
    return owner_domain && !dc_rule_base(owner_domain, base) && ids_address_shared(ip, base);
}

static void dc_fw_store(const char *victim, const char *arg, int kind,
                        const char *owner_ip, const char *owner_domain) {
    if (dc_fw_count >= ARB_FW_MAX) return;
    DecFwEnt *e = &dc_fw[dc_fw_count++];
    memset(e, 0, sizeof(*e));
    strncpy(e->victim, victim, ARB_IP_LEN - 1);
    strncpy(e->arg, arg, ARB_DOMAIN_LEN - 1);
    strncpy(e->owner_ip, owner_ip ? owner_ip : "*", ARB_IP_LEN - 1);
    strncpy(e->owner_domain, owner_domain ? owner_domain : "*", ARB_DOMAIN_LEN - 1);
    e->kind = kind;
    e->seen = time(NULL);
    char base[ARB_DOMAIN_LEN];
    e->fixed = kind != ARB_FW_KIND_IP || dc_rule_base(e->owner_domain, base);
}

static void dc_fw_del_at(int i);

int arbiter_fw_block_ip(const char *victim, const char *ip,
                           const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !ip || !ip[0]) return -1;
    int ip_v4 = arbiter_validate_ipv4(ip);
    int ip_v6 = (!ip_v4) && arbiter_validate_ipv6(ip);
    if (!ip_v4 && !ip_v6) return -1;
    if (strcmp(victim, "*") != 0) {
        if ((ip_v4 && !arbiter_validate_ipv4(victim)) ||
            (ip_v6 && !arbiter_validate_ipv6(victim)))
            return -1;
    }
    if (!dc_inited) arbiter_init();
    const char *bin = ip_v6 ? dc_ip6t_path() : dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);
    if (!dc_fw_ready) arbiter_fw_init_locked();
    if (!dc_fw_ready) { platform_mutex_unlock(&dc_fw_lock); return -1; }
    const int had = dc_fw_find_exact(victim, ip, ARB_FW_KIND_IP, owner_ip, owner_domain);
    if (dc_address_shared(ip, owner_domain)) {
        if (had >= 0) dc_fw_del_at(had);
        platform_mutex_unlock(&dc_fw_lock);
        return 1;
    }
    if (had >= 0) {
        dc_fw[had].seen = time(NULL);
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }
    /* Shared CDN IP refcounting: if another owner rule already installed this (victim, ip)
     * in kernel/router, record the additional owner reference without duplicating kernel rules. */
    if (dc_fw_count_key(victim, ip, ARB_FW_KIND_IP) > 0) {
        dc_fw_store(victim, ip, ARB_FW_KIND_IP, owner_ip, owner_domain);
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }

    if (demo_is_active()) {
        dc_fw_store(victim, ip, ARB_FW_KIND_IP, owner_ip, owner_domain);
        dc_stats.fw_ip_rules = (unsigned long)dc_fw_count;
        __sync_fetch_and_add(&dc_stats.fw_events, 1);
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }

    int nft_ok = -1, ipt_ok = -1;
    /* Single primary kernel backend: use nftables when ready; fall back to iptables/ip6tables only if nft is absent/failed */
    if (dc_fw_use_nft) {
        nft_ok = arbiter_nft_block_ip(victim, ip);
    }
    if (nft_ok != 0 && dc_fw_use_ipt) {
        if (strcmp(victim, "*") != 0) {
            char *a[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-s", (char*)victim, "-d", (char*)ip,
                         "-j", "DROP", NULL};
            if (dc_exec(a) == 0) {
                char *b[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-s", (char*)ip, "-d", (char*)victim,
                             "-j", "DROP", NULL};
                if (dc_exec(b) == 0) {
                    ipt_ok = 0;
                } else {
                    char *roll[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-s", (char*)victim, "-d", (char*)ip,
                                    "-j", "DROP", NULL};
                    dc_exec(roll);
                }
            }
        } else {
            char *a[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-d", (char*)ip, "-j", "DROP", NULL};
            if (dc_exec(a) == 0) {
                char *b[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-s", (char*)ip, "-j", "DROP", NULL};
                if (dc_exec(b) == 0) {
                    ipt_ok = 0;
                } else {
                    char *roll[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-d", (char*)ip, "-j", "DROP", NULL};
                    dc_exec(roll);
                }
            }
        }
    }

    int rem_ok = arbiter_backend_active() ?
                 arbiter_backend_block_ip(victim, ip, owner_domain) : -1;
    if (ipt_ok != 0 && nft_ok != 0 && rem_ok != 0) {
        platform_mutex_unlock(&dc_fw_lock);
        return -1;
    }

    dc_fw_store(victim, ip, ARB_FW_KIND_IP, owner_ip, owner_domain);
    dc_stats.fw_ip_rules = (unsigned long)dc_fw_count;
    __sync_fetch_and_add(&dc_stats.fw_events, 1);
    platform_mutex_unlock(&dc_fw_lock);
    return 0;
}

/* DNS tel formati (wire) etiketleri uzunluk-onekli kodlar: "example.com"
 * telde '\x07example\x03com' seklinde gorunur; nokta KARAKTERI yoktur. Bu yuzden
 * duz '--string "example.com"' hicbir sorguya uymaz. Asagidaki yardimci, alan adini
 * '|07|example|03|com|00|' biciminde hex-string desenine cevirir. */
static int dc_dns_hexpattern(const char *domain, char *out, size_t outsz) {
    if (!domain || !domain[0] || !out || outsz < 16) return -1;
    size_t o = 0;
    const char *p = domain;
    while (*p == '*' || *p == '.') p++;   /* bastaki joker/kok nokta temizligi */
    int truncated = 0;                     /* icte/sonda joker: |00| eklenmez */
    while (*p) {
        if (*p == '*') { truncated = 1; break; }
        const char *dot  = strchr(p, '.');
        const char *star = strchr(p, '*');
        size_t len;
        if (star && (!dot || star < dot)) { len = (size_t)(star - p); truncated = 1; }
        else if (dot) len = (size_t)(dot - p);
        else          len = strlen(p);
        if (len == 0) { if (truncated) break; p = dot ? dot + 1 : p + 1; continue; }
        if (len > 63) return -1;          /* gecersiz DNS etiketi */
        int n = snprintf(out + o, outsz - o, "|%02x|", (unsigned)len);
        if (n < 0 || (size_t)n >= outsz - o) return -1;
        o += (size_t)n;
        for (size_t k = 0; k < len; k++) {
            unsigned char c = (unsigned char)p[k];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
            if (o + 1 >= outsz) return -1;
            out[o++] = (char)c;
        }
        if (truncated) break;
        if (!dot) break;
        p = dot + 1;
    }
    if (!truncated) {
        if (o + 4 >= outsz) return -1;
        memcpy(out + o, "|00|", 4); o += 4;
    }
    out[o] = '\0';
    return 0;
}

int arbiter_fw_block_dns(const char *victim, const char *domain,
                            const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !domain || !domain[0]) return -1;
    int is_wild = (strcmp(victim, "*") == 0);
    if (!is_wild && !arbiter_validate_ipv4(victim)) return -1;
    if (!arbiter_validate_domain(domain)) return -1;
    if (strcmp(domain, "*") == 0) return -1;   /* joker: string eslesmesi yok */
    if (!dc_inited) arbiter_init();
    const char *bin = dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);
    if (!dc_fw_ready) arbiter_fw_init_locked();
    if (!dc_fw_ready) { platform_mutex_unlock(&dc_fw_lock); return -1; }
    if (dc_fw_find_exact(victim, domain, ARB_FW_KIND_DNS, owner_ip, owner_domain) >= 0) {
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }
    if (dc_fw_count_key(victim, domain, ARB_FW_KIND_DNS) > 0) {
        dc_fw_store(victim, domain, ARB_FW_KIND_DNS, owner_ip, owner_domain);
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }

    if (demo_is_active()) {
        dc_fw_store(victim, domain, ARB_FW_KIND_DNS, owner_ip, owner_domain);
        dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
        __sync_fetch_and_add(&dc_stats.fw_events, 1);
        platform_mutex_unlock(&dc_fw_lock);
        return 0;
    }
    if (!dc_fw_use_ipt) { platform_mutex_unlock(&dc_fw_lock); return -1; }

    char pat[1024];
    if (dc_dns_hexpattern(domain, pat, sizeof(pat)) != 0) {
        platform_mutex_unlock(&dc_fw_lock);
        return -1;
    }

    const char *protos[] = { "udp", "tcp" };
    int ok = 0;
    for (int i = 0; i < 2; i++) {
        int rc;
        if (is_wild) {
            char *a[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-p", (char*)protos[i],
                         "--dport", "53", "-m", "string", "--hex-string", pat,
                         "--algo", "bm", "--icase", "-j", "DROP", NULL};
            rc = dc_exec(a);
        } else {
            char *a[] = {(char*)bin, "-A", ARB_FW_CHAIN, "-s", (char*)victim, "-p", (char*)protos[i],
                         "--dport", "53", "-m", "string", "--hex-string", pat,
                         "--algo", "bm", "--icase", "-j", "DROP", NULL};
            rc = dc_exec(a);
        }
        if (rc == 0) ok = i + 1;
    }
    if (!ok) { platform_mutex_unlock(&dc_fw_lock); return -1; }

    dc_fw_store(victim, domain, ARB_FW_KIND_DNS, owner_ip, owner_domain);
    dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
    __sync_fetch_and_add(&dc_stats.fw_events, 1);
    platform_mutex_unlock(&dc_fw_lock);
    return 0;
}

/* dc_fw_lock tutulurken cagrilir; i'inci girdiyi sil; baska sahip kalmadiysa cekirdekten sok */
static void dc_fw_del_at(int i) {
    DecFwEnt saved = dc_fw[i];
    for (int k = i; k < dc_fw_count - 1; k++) dc_fw[k] = dc_fw[k + 1];
    dc_fw_count--;
    if (demo_is_active()) return;
    /* Shared CDN IP / DNS refcount: if another active rule still owns (victim, arg, kind), keep kernel block */
    if (dc_fw_count_key(saved.victim, saved.arg, saved.kind) > 0) return;

    int is_v6 = arbiter_validate_ipv6(saved.arg);
    const char *bin = is_v6 ? dc_ip6t_path() : dc_ipt_path();
    int is_wild = (strcmp(saved.victim, "*") == 0);
    if (saved.kind == ARB_FW_KIND_IP) {
        if (dc_fw_use_nft) arbiter_nft_unblock_ip(saved.victim, saved.arg);
        if (arbiter_backend_active()) arbiter_backend_unblock_ip(saved.victim, saved.arg);
        if (dc_fw_use_ipt) {
            if (is_wild) {
                char *a[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-d", saved.arg, "-j", "DROP", NULL};
                dc_exec(a);
                char *b[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-s", saved.arg, "-j", "DROP", NULL};
                dc_exec(b);
            } else {
                char *a[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-s", saved.victim, "-d", saved.arg,
                             "-j", "DROP", NULL};
                dc_exec(a);
                char *b[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-s", saved.arg, "-d", saved.victim,
                             "-j", "DROP", NULL};
                dc_exec(b);
            }
        }
    } else if (dc_fw_use_ipt) {
        const char *protos[] = { "udp", "tcp" };
        char pat[1024];
        if (dc_dns_hexpattern(saved.arg, pat, sizeof(pat)) != 0) pat[0] = '\0';
        for (int j = 0; j < 2 && pat[0]; j++) {
            if (is_wild) {
                char *a[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-p", (char*)protos[j],
                             "--dport", "53", "-m", "string", "--hex-string", pat,
                             "--algo", "bm", "--icase", "-j", "DROP", NULL};
                dc_exec(a);
            } else {
                char *a[] = {(char*)bin, "-D", ARB_FW_CHAIN, "-s", saved.victim, "-p", (char*)protos[j],
                             "--dport", "53", "-m", "string", "--hex-string", pat,
                             "--algo", "bm", "--icase", "-j", "DROP", NULL};
                dc_exec(a);
            }
        }
    }
}

/* A site moves and others move in where it was. An address that nobody saw it at for an hour is
 * free again, and so is one that turns out to serve others. */
void arbiter_fw_sweep(time_t now) {
    if (!dc_inited || !dc_fw_ready) return;
    platform_mutex_lock(&dc_fw_lock);
    for (int i = dc_fw_count - 1; i >= 0; i--)
        if (!dc_fw[i].fixed && (now - dc_fw[i].seen > ARB_FW_KEEP_SEC || dc_address_shared(dc_fw[i].arg, dc_fw[i].owner_domain))) dc_fw_del_at(i);
    dc_stats.fw_ip_rules = dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
    platform_mutex_unlock(&dc_fw_lock);
}

void arbiter_fw_unblock_domain(const char *owner_ip, const char *owner_domain) {
    if (!dc_inited || !dc_fw_ready) return;
    const char *oip = (owner_ip && owner_ip[0]) ? owner_ip : "*";
    platform_mutex_lock(&dc_fw_lock);
    for (int i = dc_fw_count - 1; i >= 0; i--) {
        if (strcmp(dc_fw[i].owner_ip, oip) == 0 &&
            strcmp(dc_fw[i].owner_domain, owner_domain ? owner_domain : "*") == 0)
            dc_fw_del_at(i);
    }
    dc_stats.fw_ip_rules = (unsigned long)dc_fw_count;
    dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
    platform_mutex_unlock(&dc_fw_lock);
}

void arbiter_fw_clear(void) {
    if (!dc_inited || !dc_fw_ready) return;
    platform_mutex_lock(&dc_fw_lock);
    for (int i = dc_fw_count - 1; i >= 0; i--) dc_fw_del_at(i);
    platform_mutex_unlock(&dc_fw_lock);
    arbiter_nft_clear();
}

/* Kural olusturulur olusturulmaz cekirdek kurallarini KUR (onleyici):
 *   1. Alan adini KENDIMIZ cozumleriz (getaddrinfo) -> kurbanin ilk
 *      baglantisi dahi engellenir (onceden cozulmus/cached IP dahil).
 *   2. DNS string DROP: kurbanin bundan sonraki sorgusu cekirdekte duser,
 *      boylece gercek yanit hic uretilmez (yaris yok).
 * Joker: "*.x"/"*x.com" tabani somut koke indirilip cozumlenir; yalnizca
 * "*" veya icte jokerli ("*x*") hedefler onleyici IP kurulumundan muaftir.
 * Boyle durumlarda gozlem yolu somut kurban gordukce kurallari kurar. */
void arbiter_fw_prime(const char *owner_ip, const char *domain) {
    if (!dc_inited) arbiter_init();
    if (!owner_ip || !owner_ip[0]) owner_ip = "*";
    if (!domain || !domain[0] || strcmp(domain, "*") == 0) return;
    if (demo_is_active()) {
        const char *base = domain;
        while (*base == '*' || *base == '.') base++;
        if (!base[0]) return;
        struct in_addr tmp;
        if (inet_pton(AF_INET, base, &tmp) == 1)
            arbiter_fw_block_ip(owner_ip, base, owner_ip, domain);
        else
            arbiter_fw_block_dns(owner_ip, base, owner_ip, domain);
        return;
    }

    /* Bastaki joker/kok noktalari soy:
     *   "*.youtube.com" -> "youtube.com",  "*youtube.com" -> "youtube.com" */
    const char *base = domain;
    while (*base == '*' || *base == '.') base++;
    if (!base[0]) return;

    /* 1) Alan adini kendimiz cozumle (DNS kuralindan ONCE: kendi sorgumuz
     *    engellenmesin) ve IP DROP kurallarini kur. Icte kalan joker
     *    ("*youtube*") cozumlenemez; bu durumda IP katmani atlanir ve DNS
     *    deseni + gozlem yolu devreye girer. */
    if (!strchr(base, '*')) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_UNSPEC;   /* Resolve both IPv4 A and IPv6 AAAA */
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(base, NULL, &hints, &res) == 0) {
            for (struct addrinfo *p = res; p && dc_inited; p = p->ai_next) {
                char ipbuf[INET6_ADDRSTRLEN] = "";
                if (p->ai_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
                    if (sin) inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
                } else if (p->ai_family == AF_INET6) {
                    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ai_addr;
                    if (sin6) inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
                }
                if (ipbuf[0]) arbiter_fw_block_ip(owner_ip, ipbuf, owner_ip, domain);
            }
            freeaddrinfo(res);
        }
        if (!dc_inited) return;
    }

    /* 2) DNS string DROP (udp/tcp 53) - jokerli taban da desene cevrilir */
    arbiter_fw_block_dns(owner_ip, base, owner_ip, domain);
}

int arbiter_fw_active(void) { return dc_fw_ready ? 1 : 0; }

/* Gozlem aninda bir alan adini KENDIMIZ cozumler ve A kayitlarinin TAMAMINI
 * kurban icin IP DROP olarak kurar.
 *
 * Neden gerekli: bazi uygulamalar (or. Instagram) DNS sorgusu engellense bile
 * onbellekteki/jeton IP'lere ya da SNI gondermeyen dogrudan IP baglantilarla
 * erisir. Somut alan adini (or. DNS sorgu adi "graph.instagram.com" veya SNI
 * "i.instagram.com") cozumleyip IP katmanini ONCEDEN doldurunca, uygulama
 * SNI gostermeden o IP'ye baglansa dahi trafik duser.
 *
 * Ayni (kurban,alan adi) cifti icin tekrar getaddrinfo yapmamak uzere
 * onbelleklenir. dc_fw_lock, fw_block_ip cagrisindan ONCE birakilir. */
static void dc_prime_resolve(const char *victim, const char *domain,
                             const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !domain || !domain[0]) return;
    if (strcmp(domain, "*") == 0 || strcmp(victim, "*") == 0) return;

    /* Cozumleme onbellegi (LRU): bu cift icin zaten calistiysak cik. */
    char key[ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
    snprintf(key, sizeof(key), "%s|%s", victim, domain);
    platform_mutex_lock(&dc_fw_lock);
    for (int i = 0; i < dc_primed_count; i++) {
        if (strcmp(dc_primed_key[i], key) == 0) {
            /* Touch LRU: move to tail */
            if (i < dc_primed_count - 1) {
                char tmp[ARB_IP_LEN + ARB_DOMAIN_LEN + 2];
                memcpy(tmp, dc_primed_key[i], sizeof(tmp));
                memmove(dc_primed_key[i], dc_primed_key[i + 1],
                        (size_t)(dc_primed_count - 1 - i) * sizeof(dc_primed_key[0]));
                memcpy(dc_primed_key[dc_primed_count - 1], tmp, sizeof(tmp));
            }
            platform_mutex_unlock(&dc_fw_lock);
            return;
        }
    }
    if (dc_primed_count >= DEC_PRIME_MAX) {
        memmove(dc_primed_key[0], dc_primed_key[1],
                (size_t)(DEC_PRIME_MAX - 1) * sizeof(dc_primed_key[0]));
        dc_primed_count = DEC_PRIME_MAX - 1;
    }
    snprintf(dc_primed_key[dc_primed_count++], sizeof(dc_primed_key[0]), "%s", key);
    platform_mutex_unlock(&dc_fw_lock);

    const char *base = domain;
    while (*base == '*' || *base == '.') base++;
    if (!base[0] || strchr(base, '*')) return;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(base, NULL, &hints, &res) == 0) {
        for (struct addrinfo *p = res; p && dc_inited; p = p->ai_next) {
            char ipbuf[INET6_ADDRSTRLEN] = "";
            if (p->ai_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
                if (sin) inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
            } else if (p->ai_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)p->ai_addr;
                if (sin6) inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
            }
            if (ipbuf[0]) arbiter_fw_block_ip(victim, ipbuf, owner_ip, owner_domain);
        }
        freeaddrinfo(res);
    }
}

/* ==================================================================
 *   Gozle + uygula
 * ================================================================== */

void arbiter_observe(const PacketRecord *pkt) {
    if (!dc_inited) arbiter_init();
    if (!pkt) return;
    if (pkt->app_domain[0] == '\0') return;
    const char *victim = pkt->src_ip;
    if (!victim || !victim[0]) return;

    /* Kural var mi? (SPAN/mirror modunda kurali olan unwatched cihazlar da islenir) */
    ArbiterRule rule;
    char device[46];                       /* a rule names it by IPv4, also when it uses IPv6 */
    devaddr_device(victim, device);
    int matched = arbiter_match(device, pkt->app_domain, &rule);

    if (!arbiter_scope_contains(device) &&
        !(matched && (scope_capture_policy() == CAPTURE_MIRROR || full_monitor_mirror_suspected())))
        return;

    int is_tcp = dc_pkt_has_layer(pkt, LAYER_TCP);
    int is_udp = dc_pkt_has_layer(pkt, LAYER_UDP);

    /* Gozlem kaydi */
    platform_mutex_lock(&dc_lock);
    /* the address a lookup goes to is the name server, not the site */
    dc_note_obs(device, pkt->app_domain, pkt->domain_kind, matched, pkt->domain_kind == DOMAIN_KIND_DNS ? NULL : pkt->dst_ip,
                dc_obs_method_from_kind(pkt->domain_kind));
    platform_mutex_unlock(&dc_lock);

    __sync_fetch_and_add(&dc_stats.observed, 1);

    if (!dc_enabled) matched = dc_match_over_pause(device, pkt->app_domain, &rule);
    if (!matched) return;

    int local = dc_is_own_ip(victim);

    /* --- Cekirdek (nft/iptables/router) deterministik katman (ASENKRON kuyruk) ---
     * Capture thread'i asla getaddrinfo() / fork+exec / router HTTP uzerinde bloklanmaz! */
    if (!dc_test_sink) {
        const char *dstip = pkt->dst_ip;
        if (pkt->domain_kind == DOMAIN_KIND_DNS) {
            dc_enf_enqueue(DC_ENF_RESOLVE, device, pkt->app_domain, rule.ip, rule.domain);
            if (is_udp)
                dc_enf_enqueue(DC_ENF_BLOCK_DNS, device, pkt->app_domain, rule.ip, rule.domain);
        } else if (dstip && dstip[0] && strcmp(dstip, victim) != 0) {
            dc_enf_enqueue(DC_ENF_BLOCK_IP, victim, dstip, rule.ip, rule.domain);
            dc_enf_enqueue(DC_ENF_RESOLVE, device, pkt->app_domain, rule.ip, rule.domain);
        }
    }

    /* Ham enjeksiyon gerekli. Yerel (kendi IP) modda AF_PACKET olmasa bile
     * AF_INET ham soketi yeterlidir -> inited kontrolu de kabul edilir. */
    if (!dc_ri.ok && !dc_ri.inited && !dc_test_sink) {
        platform_mutex_lock(&dc_lock);
        dc_ensure_raw();
        platform_mutex_unlock(&dc_lock);
    }
    if (!dc_ri.ok && !dc_ri.inited && !dc_test_sink) return;

    int mode = rule.mode;
    int did = 0;

    switch (pkt->domain_kind) {
    case DOMAIN_KIND_DNS:
        if ((mode & ARB_MODE_SINKHOLE) && is_udp) {
            if (dc_enforce_dns_sinkhole(pkt, local) == 0) did = 1;
        } else if ((mode & ARB_MODE_RST) && is_tcp) {
            if (dc_enforce_rst(pkt, local) == 0) did = 1;
        }
        break;
    case DOMAIN_KIND_SNI:
    case DOMAIN_KIND_HTTP:
        if ((mode & ARB_MODE_RST) && is_tcp) {
            if (dc_enforce_rst(pkt, local) == 0) did = 1;
        }
        break;
    case DOMAIN_KIND_QUIC:
        /* RST ve BOTH modlari ICMP unreachable uretir; SINKHOLE tek basina uretmez */
        if (mode & ARB_MODE_RST) {
            if (dc_enforce_quic_icmp(pkt, local) == 0) did = 1;
        }
        break;
    default:
        break;
    }

    if (did) {
        platform_mutex_lock(&dc_lock);
        for (int i = 0; i < dc_rule_count; i++) {
            if (strcmp(dc_rules[i].ip, rule.ip) == 0 &&
                strcmp(dc_rules[i].domain, rule.domain) == 0) {
                dc_rules[i].hits++;
                dc_rules[i].last_hit = dc_now();
                break;
            }
        }
        platform_mutex_unlock(&dc_lock);
    }
}

/* ==================================================================
 *   Test kancalari
 * ================================================================== */

void arbiter_set_test_sink(RawInjectSink fn, void *ud) {
    if (!dc_inited) arbiter_init();
    dc_test_sink = fn;
    dc_test_sink_ud = ud;
    raw_inject_set_sink(&dc_ri, fn, ud);
}

void arbiter_set_test_iface_ok(int ok) {
    dc_test_raw_ok = ok ? 1 : 0;
}

/* ==================================================================
 *   Demo modu tohumlama
 * ================================================================== */

void arbiter_demo_seed_rule(const char *ip, const char *domain, int mode, unsigned long hits) {
    int idx = arbiter_add_rule(ip, domain, mode);
    if (idx < 0) return;
    platform_mutex_lock(&dc_lock);
    dc_rules[idx].hits = hits;
    dc_rules[idx].last_hit = dc_now();
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
}

void arbiter_demo_seed_obs(const char *ip, const char *domain, unsigned char kind,
                           unsigned long count, const char *resolved_ip,
                           ArbiterObsMethod method, int event_samples) {
    if (!dc_inited) arbiter_init();
    if (!ip || !ip[0] || !domain || !domain[0]) return;
    char ndom[ARB_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0]) return;

    platform_mutex_lock(&dc_lock);
    int i = dc_obs_find(ip, ndom);
    if (i < 0) i = dc_obs_new(ip, ndom);
    dc_obs[i].kind = kind;
    dc_obs[i].count = count;
    dc_obs[i].last_seen = dc_now();
    int n = event_samples < 1 ? 1 : event_samples > ARBITER_OBS_EVENT_CAP ? ARBITER_OBS_EVENT_CAP : event_samples;
    time_t now = time(NULL);
    for (int k = 0; k < n; k++)
        dc_obs_push_event(&dc_obs_ring[i], now - (n - 1 - k) * 35, resolved_ip, method);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
}

void arbiter_demo_seed_stats(unsigned long sinkholed, unsigned long rst_sent,
                             unsigned long icmp_sent, unsigned long observed,
                             unsigned long fw_events) {
    if (!dc_inited) arbiter_init();
    platform_mutex_lock(&dc_lock);
    dc_stats.sinkholed = sinkholed;
    dc_stats.rst_sent = rst_sent;
    dc_stats.icmp_sent = icmp_sent;
    dc_stats.observed = observed;
    dc_stats.sent_total = sinkholed + rst_sent + icmp_sent;
    dc_stats.fw_events = fw_events;
    platform_mutex_unlock(&dc_lock);
}

void arbiter_demo_bump_hit(int rule_idx, int is_dns, int is_quic) {
    if (!dc_inited) return;
    platform_mutex_lock(&dc_lock);
    dc_stats.observed++;
    if (rule_idx >= 0 && rule_idx < dc_rule_count && dc_rules[rule_idx].enabled && dc_enabled) {
        dc_rules[rule_idx].hits++;
        dc_rules[rule_idx].last_hit = dc_now();
        if (is_dns) dc_stats.sinkholed++;
        else if (is_quic) dc_stats.icmp_sent++;
        else dc_stats.rst_sent++;
        dc_stats.sent_total = dc_stats.sinkholed + dc_stats.rst_sent + dc_stats.icmp_sent;
    }
    platform_mutex_unlock(&dc_lock);
}
