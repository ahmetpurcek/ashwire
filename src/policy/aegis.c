/*
 * aegis.c — AEGIS Otonom Mudahale & Kural Motoru (Mini SOAR)
 *
 * Tum Ashwire sensorlerini (WARDEN, arp_scanner, ARBITER/SIPHON, SONAR,
 * ATLAS) periyodik olarak degerlendirir; guvenli, geri alinabilir,
 * sureli (TTL) ve kalici (disk) kurallarla mudahale eder.
 */
#include "slot_index.h"
#include "aegis.h"
#include "app_config.h"
#include "https_client.h"
#include "demo.h"
#include "warden.h"
#include "flight_rec.h"
#include "sonar.h"
#include "storage.h"
#include "arbiter.h"
#include "arbiter_backend.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "switches.h"
#include "hands_off.h"
#include "atlas.h"
#include "notifier.h"
#include "scope_manager.h"
#include "siphon.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

#define AG_COOL_MAX    16384   /* several rules on every device */

typedef struct {
    int    rule_id;
    char   target[96];
    double ts;
} AgCooldown;

static platform_mutex_t    g_ag_lock;
static int                 g_ag_inited = 0;

static AegisMode           g_ag_mode = AEGIS_MODE_DRYRUN;
static AegisRule           g_ag_rules[AEGIS_MAX_RULES];
static int                 g_ag_rule_n = 0;
static int                 g_ag_next_rule_id = 1;

static AegisEvent          g_ag_events[AEGIS_MAX_EVENTS];
static int                 g_ag_event_n = 0;
static int                 g_ag_next_ev_id = 1;

static AegisSafeEntry      g_ag_safe[AEGIS_MAX_SAFELIST];
static int                 g_ag_safe_n = 0;

/* Devices that are not new any more. Kept in the database, so that a device
 * which joins while the engine is off is still new at the next start. */
typedef struct { uint64_t mac; time_t seen; } AgKnown;
#define AG_KNOWN_SLOTS (AEGIS_MAX_BASELINE * 2)      /* power of 2 */
#define AG_KNOWN_SAVE_SEC 86400
static AgKnown             g_ag_known[AG_KNOWN_SLOTS];   /* mac 0 = free */
static int                 g_ag_base_n = 0;
static int                 g_ag_base_ready = 0;
static int                 g_ag_base_persist = 0;
static int                 g_ag_first_look = 0;      /* nothing was compared since the start */
static char                g_ag_net_gw[MAX_MAC_LEN]; /* gateway of the network that was recognised */
static int                 g_ag_net_ok = 0;
static double              g_ag_net_wait = 0.0;

static AgCooldown          g_ag_cools[AG_COOL_MAX];
static SlotIndex           g_ag_cool_ix;

static uint64_t            g_ag_stat_triggers = 0;
static uint64_t            g_ag_stat_applied  = 0;
static uint64_t            g_ag_stat_reverted = 0;
static uint64_t            g_ag_stat_expired  = 0;
static uint64_t            g_ag_last_alert_seq = 0;

static char                g_ag_cfg_path[256] = "";
static char                g_ag_gw_ip[MAX_IP_LEN] = "";
static char                g_ag_local_ip[MAX_IP_LEN] = "";

/* Fast IP->MAC cache refreshed on every aegis_tick() so live <5ms alerts and
 * playbook-chain can check MAC-based Safe List entries in O(1) without scan! */
#define AG_MAC_CACHE_SLOTS 4096
typedef struct {
    char ip[MAX_IP_LEN];
    char mac[MAX_MAC_LEN];
} AgIpMac;
static AgIpMac             g_ag_ipmac[AG_MAC_CACHE_SLOTS];
static uint32_t ag_str_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; s && *s; s++) { h ^= (unsigned char)*s; h *= 16777619u; }
    return h;
}
static void ag_ipmac_refresh_locked(const ScanResults *scan) {
    if (!scan || scan->device_count <= 0) return;
    memset(g_ag_ipmac, 0, sizeof(g_ag_ipmac));
    for (int i = 0; i < scan->device_count; i++) {
        if (!scan->devices[i].ip[0] || !scan->devices[i].mac[0]) continue;
        uint32_t idx = ag_str_hash(scan->devices[i].ip) & (AG_MAC_CACHE_SLOTS - 1);
        for (int p = 0; p < 16; p++) {
            AgIpMac *slot = &g_ag_ipmac[(idx + p) & (AG_MAC_CACHE_SLOTS - 1)];
            if (!slot->ip[0] || strcmp(slot->ip, scan->devices[i].ip) == 0) {
                snprintf(slot->ip, sizeof(slot->ip), "%s", scan->devices[i].ip);
                snprintf(slot->mac, sizeof(slot->mac), "%s", scan->devices[i].mac);
                break;
            }
        }
    }
}
static void ag_ipmac_lookup_locked(const char *ip, char *out, size_t sz) {
    if (!out || sz == 0) return;
    out[0] = '\0';
    if (!ip || !ip[0]) return;
    uint32_t idx = ag_str_hash(ip) & (AG_MAC_CACHE_SLOTS - 1);
    for (int p = 0; p < 16; p++) {
        const AgIpMac *slot = &g_ag_ipmac[(idx + p) & (AG_MAC_CACHE_SLOTS - 1)];
        if (!slot->ip[0]) return;
        if (strcmp(slot->ip, ip) == 0) {
            snprintf(out, sz, "%s", slot->mac);
            return;
        }
    }
}

static AegisWatchlistHasFn g_ag_wl_has = NULL;
static AegisWatchlistFn    g_ag_wl_set = NULL;

/* ===== Faz 4: Event-Driven Alert Queue (<5ms) + Async Retry/Backoff Webhook Queue ===== */
#define AG_LIVE_Q_CAP 128
#define AG_WH_Q_CAP    64

typedef struct {
    IdsGuiAlert alert;
    uint64_t    seq;
    double      enqueued_mono;
} AgLiveAlertItem;

typedef struct {
    AegisEvent ev;
    int        attempts;
    double     next_try_mono;
} AgWebhookItem;

static pthread_mutex_t g_ag_q_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_ag_q_cv = PTHREAD_COND_INITIALIZER;
static pthread_t       g_ag_worker_thr;
static int             g_ag_worker_live = 0;
static volatile int    g_ag_worker_run  = 0;
static int             g_ag_listener_reg = 0;

static AgLiveAlertItem g_ag_live_q[AG_LIVE_Q_CAP];
static int             g_ag_live_head = 0, g_ag_live_tail = 0, g_ag_live_cnt = 0;

static AgWebhookItem   g_ag_wh_q[AG_WH_Q_CAP];
static int             g_ag_wh_cnt = 0;

static uint64_t        g_ag_ev_driven_hits = 0;
static double          g_ag_ev_latency_sum_ms = 0.0;
static uint64_t        g_ag_wh_queued = 0;
static uint64_t        g_ag_wh_sent   = 0;
static uint64_t        g_ag_wh_failed = 0;

static void ag_fire_candidate_ex(const AegisRule *rule, const char *ip, const char *mac,
                                 const char *domain, const char *detail,
                                 const char *gw_ip, const char *local_ip,
                                 double now_mono, uint64_t alert_seq);
static void ag_fire_candidate(const AegisRule *rule, const char *ip, const char *mac,
                              const char *domain, const char *detail,
                              const char *gw_ip, const char *local_ip,
                              double now_mono);
static int  ag_target_matches(const AegisRule *r, const char *ip);

static void ag_persist_event_sqlite(const AegisEvent *ev) {
    if (!ev || ev->id <= 0 || demo_is_active() || !storage_is_ready()) return;
    StorageAegisEvent se;
    memset(&se, 0, sizeof(se));
    se.id              = ev->id;
    se.created_ts      = ev->created_ts;
    se.expires_ts      = ev->expires_ts;
    se.status          = (int)ev->status;
    se.rule_id         = ev->rule_id;
    snprintf(se.rule_name,   sizeof(se.rule_name),   "%.63s",  ev->rule_name);
    se.trigger_kind    = (int)ev->trigger;
    se.actions         = ev->actions;
    se.applied_actions = ev->applied_actions;
    snprintf(se.target_ip,   sizeof(se.target_ip),   "%.45s",  ev->target_ip);
    snprintf(se.target_mac,  sizeof(se.target_mac),  "%.17s",  ev->target_mac);
    snprintf(se.domain,      sizeof(se.domain),      "%.159s", ev->domain);
    snprintf(se.pcap_path,   sizeof(se.pcap_path),   "%.191s", ev->pcap_path);
    snprintf(se.webhook_url,  sizeof(se.webhook_url),  "%.255s", ev->webhook_url);
    snprintf(se.webhook_fmt,  sizeof(se.webhook_fmt),  "%.23s",  ev->webhook_fmt);
    snprintf(se.webhook_auth, sizeof(se.webhook_auth), "%.127s", ev->webhook_auth);
    snprintf(se.detail,       sizeof(se.detail),       "%.191s", ev->detail);
    snprintf(se.outcome,      sizeof(se.outcome),      "%.127s", ev->outcome);
    se.rl_down_kbps    = ev->rl_down_kbps;
    se.rl_up_kbps      = ev->rl_up_kbps;
    se.watchlist_added = ev->watchlist_added;
    storage_upsert_aegis_event(&se);
    if ((ev->id % 64) == 0) storage_prune_aegis_events(512);
}

static int ag_refcount_locked(unsigned action_bit, const char *target_ip,
                              const char *domain, int exclude_ev_id) {
    int cnt = 0;
    for (int i = 0; i < g_ag_event_n; i++) {
        const AegisEvent *e = &g_ag_events[i];
        if (e->id == exclude_ev_id) continue;
        if (e->status != AEGIS_EV_ACTIVE) continue;
        if (!(e->applied_actions & action_bit)) continue;
        if (target_ip && target_ip[0] && strcmp(e->target_ip, target_ip) != 0) continue;
        if (action_bit == AEGIS_ACT_ARBITER_BLK && domain && domain[0] &&
            strcasecmp(e->domain, domain) != 0) continue;
        cnt++;
    }
    return cnt;
}

int aegis_action_refcount(unsigned action_bit, const char *target_ip, const char *domain) {
    if (!g_ag_inited) return 0;
    platform_mutex_lock(&g_ag_lock);
    int c = ag_refcount_locked(action_bit, target_ip, domain, -1);
    platform_mutex_unlock(&g_ag_lock);
    return c;
}

/* ===== Yardimcilar ===== */
static double ag_now_mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int ag_sev_rank(const char *sev) {
    return (int)ash_sev_parse(sev);
}

static int ag_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    int check_left  = isalnum((unsigned char)needle[0]);
    int check_right = isalnum((unsigned char)needle[nlen - 1]);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            int left_ok  = (!check_left || p == hay || !isalnum((unsigned char)p[-1]));
            int right_ok = (!check_right || !isalnum((unsigned char)p[nlen]));
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

static int ag_glob_ci(const char *pat, const char *str) {
    const char *star_p = NULL, *star_s = NULL;
    while (*str) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            star_p = pat;
            star_s = str;
        } else if (*pat == '?' || tolower((unsigned char)*pat) == tolower((unsigned char)*str)) {
            pat++;
            str++;
        } else if (star_p) {
            pat = star_p;
            str = ++star_s;
        } else {
            return 0;
        }
    }
    while (*pat == '*') pat++;
    return *pat == '\0';
}

/* Virgulle ayrilmis desen listesi eslesmesi: wildcard (*,?) varsa glob,
 * yoksa buyuk/kucuk harf duyarsiz alt-metin eslesmesi. Bos desen = hepsi. */
static int ag_pattern_matches(const char *pattern_csv, const char *text) {
    if (!pattern_csv || !pattern_csv[0]) return 1;
    if (!text || !text[0]) return 0;

    char buf[160];
    snprintf(buf, sizeof(buf), "%.159s", pattern_csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        size_t l = strlen(tok);
        while (l > 0 && (tok[l - 1] == ' ' || tok[l - 1] == '\t')) tok[--l] = '\0';
        if (l == 0) continue;
        if (strchr(tok, '*') || strchr(tok, '?')) {
            if (ag_glob_ci(tok, text)) return 1;
        } else {
            if (ag_ci_contains(text, tok)) return 1;
        }
    }
    return 0;
}

/* The words of a rule against an alert. "=Name" is the exact name of a WARDEN rule (* and ? may
 * stand in it). Anything else is looked for in the name and the text, and the text can quote what
 * an attacker wrote. */
static int ag_alert_matches(const char *pattern_csv, const IdsGuiAlert *al) {
    if (!pattern_csv[0]) return 1;
    char buf[160], hay[220];
    snprintf(buf, sizeof(buf), "%.159s", pattern_csv);
    snprintf(hay, sizeof(hay), "%.63s %.127s", al->sig_name, al->description);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        for (size_t l = strlen(tok); l && (tok[l - 1] == ' ' || tok[l - 1] == '\t'); ) tok[--l] = '\0';
        if (tok[0] == '=' ? ag_glob_ci(tok + 1, al->sig_name) : tok[0] && ag_pattern_matches(tok, hay)) return 1;
    }
    return 0;
}

/* The rules that come with Ashwire, and the words they had before. "Flood" also met the flood with
 * forged senders, and "Port" a break-in where the named device is the victim. */
#define AG_SPOOF_RULES "=ARP Spoof / MITM Attack,=ARP IP Conflict (Spoof)"
#define AG_BRAKE_RULES "=Rapid TCP SYN Port Scan,=Horizontal Port Scan,=UDP Port Scan,=SYN Flood,=* Brute Force,=Login After Password Guessing"
static void ag_renew_pattern(AegisRule *r) {
    if (r->trigger != AEGIS_TRG_IDS_ALERT) return;
    if (!strcmp(r->pattern, "ARP,MITM,Spoof")) snprintf(r->pattern, sizeof(r->pattern), "%s", AG_SPOOF_RULES);
    else if (!strcmp(r->pattern, "Port,Scan,Brute,Flood,SYN")) snprintf(r->pattern, sizeof(r->pattern), "%s", AG_BRAKE_RULES);
}

static int ag_port_in_csv(const char *csv, int port) {
    if (!csv || !csv[0] || port <= 0) return 0;
    char buf[160];
    snprintf(buf, sizeof(buf), "%.159s", csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
        int p = atoi(tok);
        if (p > 0 && p == port) return 1;
    }
    return 0;
}

static void ag_resolve_cfg_path(void) {
    char d[240];
    if (ash_config_dir(d, sizeof(d)) == 0) {
        ash_ensure_dir(d, 0755);
        snprintf(g_ag_cfg_path, sizeof(g_ag_cfg_path), "%.230s/aegis.conf", d);
    } else {
        snprintf(g_ag_cfg_path, sizeof(g_ag_cfg_path), "/tmp/ashwire_aegis.conf");
    }
}

static void ag_sanitize_field(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < sz; i++) {
        char c = in[i];
        if (c == '\n' || c == '\r' || c == '|') c = ' ';
        out[j++] = c;
    }
    out[j] = '\0';
}

/* ===== Varsayilan Hazir Playbook Kurallari ===== */
static void ag_load_defaults_locked(void) {
    g_ag_rule_n = 0;
    g_ag_next_rule_id = 1;

    AegisRule r;

    /* 1. ARP Spoof / MITM Quarantine */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "ARP Spoof / MITM Quarantine");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_IDS_ALERT;
    r.min_sev = 4;
    r.min_conf = 70;
    snprintf(r.pattern, sizeof(r.pattern), "%s", AG_SPOOF_RULES);
    r.actions = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_PCAP_REC;
    r.ttl_sec = 300;
    r.cooldown_sec = 90;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 2. Port Scan & Brute Force Brake */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Port Scan & Brute Force Brake");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_IDS_ALERT;
    r.min_sev = 3;
    r.min_conf = 60;
    snprintf(r.pattern, sizeof(r.pattern), "%s", AG_BRAKE_RULES);
    r.actions = AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_WATCHLIST;
    r.rl_down_kbps = 1000;
    r.rl_up_kbps = 500;
    r.ttl_sec = 300;
    r.cooldown_sec = 120;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 3. Auto-Watch & Scan New Devices */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "New Device Watch + SONAR");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_NEW_DEVICE;
    r.min_sev = 1;
    r.min_conf = 0;
    r.actions = AEGIS_ACT_WATCHLIST | AEGIS_ACT_SONAR_SCAN;
    r.ttl_sec = 0;
    r.cooldown_sec = 300;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 4. Critical CVE & Risky Port Alert */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Critical CVE & Risky Port");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_SONAR_CVE;
    r.threshold_val = 8.0f;
    snprintf(r.pattern, sizeof(r.pattern), "23,445,3389,5900");
    r.actions = AEGIS_ACT_WATCHLIST | AEGIS_ACT_NOTIFY;
    r.ttl_sec = 0;
    r.cooldown_sec = 300;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 5. Suspicious / Miner Domain Blocker */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Suspicious / Miner Domain Block");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_DOMAIN;
    snprintf(r.pattern, sizeof(r.pattern), "*torproject*,*xmrig*,*coinhive*,*minexmr*,*pastebin*");
    r.actions = AEGIS_ACT_ARBITER_BLK;
    r.ttl_sec = 0;
    r.cooldown_sec = 60;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 6. Bandwidth Hog Rate Limiter */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Bandwidth Spike Cap");
    r.enabled = 0;
    r.trigger = AEGIS_TRG_TRAFFIC_SPIKE;
    r.threshold_val = 4096.0f; /* 4 MB/s */
    r.actions = AEGIS_ACT_RATE_LIMIT;
    r.rl_down_kbps = 5000;
    r.rl_up_kbps = 2000;
    r.ttl_sec = 300;
    r.cooldown_sec = 120;
    g_ag_rules[g_ag_rule_n++] = r;
}

/* ===== Beyaz Liste & Koruma Kontrolu (kilit icinden cagir) ===== */
static void ag_hands_off_tell(void);
/* hands_off() has a lock of its own and asks nobody. */
static int ag_is_protected_locked(const char *ip, const char *mac,
                                  const char *gw_ip, const char *local_ip) {
    if (hands_off(ip, mac)) return 1;
    if (ip && ip[0]) {
        /* Always protect loopback / unspecified addresses against self-lockout */
        if (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0 ||
            strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "::") == 0)
            return 1;
        if (gw_ip && gw_ip[0] && strcmp(ip, gw_ip) == 0) return 1;
        if (local_ip && local_ip[0] && strcmp(ip, local_ip) == 0) return 1;
    }
    for (int i = 0; i < g_ag_safe_n; i++) {
        if (ip && ip[0] && strcasecmp(g_ag_safe[i].value, ip) == 0) return 1;
        if (mac && mac[0] && strcasecmp(g_ag_safe[i].value, mac) == 0) return 1;
    }
    return 0;
}

static uint32_t ag_cool_hash(int rule_id, const char *target) {
    return slotidx_hash_bytes((uint32_t)rule_id * 2654435761u, target, strlen(target));
}

static int ag_cool_find(int rule_id, const char *target) {
    int i = slotidx_first(&g_ag_cool_ix, ag_cool_hash(rule_id, target));
    while (i >= 0 && (g_ag_cools[i].rule_id != rule_id || strcmp(g_ag_cools[i].target, target) != 0))
        i = slotidx_next(&g_ag_cool_ix, i);
    return i;
}

static int ag_cooldown_hit_locked(int rule_id, const char *target,
                                  int cooldown_sec, double now) {
    int i = cooldown_sec > 0 ? ag_cool_find(rule_id, target) : -1;
    return i >= 0 && now - g_ag_cools[i].ts < (double)cooldown_sec;
}

static void ag_cooldown_mark_locked(int rule_id, const char *target, double now) {
    if (slotidx_init(&g_ag_cool_ix, AG_COOL_MAX) != 0) return;
    int i = ag_cool_find(rule_id, target);
    if (i >= 0) slotidx_touch(&g_ag_cool_ix, i);
    else {
        i = slotidx_take(&g_ag_cool_ix, ag_cool_hash(rule_id, target));
        g_ag_cools[i].rule_id = rule_id;
        snprintf(g_ag_cools[i].target, sizeof(g_ag_cools[i].target), "%s", target);
    }
    g_ag_cools[i].ts = now;
}

static int ag_push_event_locked(const AegisEvent *ev) {
    if (g_ag_event_n >= AEGIS_MAX_EVENTS) {
        /* Evict oldest non-active, non-pending event; NEVER overwrite ACTIVE or PENDING! */
        int drop = -1;
        for (int i = 0; i < g_ag_event_n; i++) {
            if (g_ag_events[i].status != AEGIS_EV_ACTIVE &&
                g_ag_events[i].status != AEGIS_EV_PENDING) {
                drop = i;
                break;
            }
        }
        if (drop < 0) return -1;
        for (int i = drop; i < g_ag_event_n - 1; i++)
            g_ag_events[i] = g_ag_events[i + 1];
        g_ag_event_n--;
    }
    g_ag_events[g_ag_event_n] = *ev;
    g_ag_events[g_ag_event_n].id = g_ag_next_ev_id++;
    int id = g_ag_events[g_ag_event_n].id;
    g_ag_event_n++;
    return id;
}

/* ===== Aksiyon Uygulayici & Geri Alici (KILIT DISINDA CAGIRILIR!) ===== */
static void ag_append_txt(char *dst, size_t sz, const char *part) {
    if (!dst || !part || !part[0]) return;
    size_t l = strlen(dst);
    if (l + 4 >= sz) return;
    if (l > 0) snprintf(dst + l, sz - l, " + %s", part);
    else       snprintf(dst, sz, "%s", part);
}

/* ===== Webhook SOAR Dispatch (Slack / Discord / Splunk HEC / TheHive / Jira / Generic) ===== */
static void ag_json_esc(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 2 < sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r') { out[j++] = '\\'; out[j++] = 'r'; }
        else if (c == '\t') { out[j++] = '\\'; out[j++] = 't'; }
        else if (c >= 0x20) { out[j++] = (char)c; }
    }
    out[j] = '\0';
}

int aegis_dispatch_webhook(const AegisEvent *ev, char *err_out, size_t err_sz) {
    if (err_out && err_sz) err_out[0] = '\0';
    if (!ev || !ev->webhook_url[0]) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "missing webhook URL");
        return -1;
    }
    if (strncmp(ev->webhook_url, "https://", 8) != 0 && strncmp(ev->webhook_url, "http://", 7) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "URL must start with http:// or https://");
        return -1;
    }

    /* Build JSON payload by format */
    char erule[128], eip[64], emac[32], edom[192], edet[256], eout[192];
    ag_json_esc(ev->rule_name, erule, sizeof(erule));
    ag_json_esc(ev->target_ip, eip, sizeof(eip));
    ag_json_esc(ev->target_mac, emac, sizeof(emac));
    ag_json_esc(ev->domain, edom, sizeof(edom));
    ag_json_esc(ev->detail, edet, sizeof(edet));
    ag_json_esc(ev->outcome, eout, sizeof(eout));

    char body[1536];
    const char *fmt = ev->webhook_fmt[0] ? ev->webhook_fmt : "generic";
    if (strcasecmp(fmt, "slack") == 0) {
        snprintf(body, sizeof(body),
                 "{\"text\":\"[ASHWIRE AEGIS] *%s* triggered on `%s` (%s) — %s\"}",
                 erule, eip, aegis_trigger_name(ev->trigger), edet);
    } else if (strcasecmp(fmt, "discord") == 0) {
        snprintf(body, sizeof(body),
                 "{\"content\":\"**[ASHWIRE AEGIS]** %s on `%s` — %s\"}",
                 erule, eip, edet);
    } else if (strcasecmp(fmt, "splunk_hec") == 0 || strcasecmp(fmt, "splunk") == 0) {
        snprintf(body, sizeof(body),
                 "{\"time\":%ld,\"sourcetype\":\"ashwire:aegis\",\"event\":{"
                 "\"rule_id\":%d,\"rule\":\"%s\",\"trigger\":\"%s\","
                 "\"target_ip\":\"%s\",\"target_mac\":\"%s\",\"domain\":\"%s\","
                 "\"detail\":\"%s\",\"status\":\"%s\"}}",
                 (long)(ev->created_ts ? ev->created_ts : time(NULL)),
                 ev->rule_id, erule, aegis_trigger_name(ev->trigger),
                 eip, emac, edom, edet, aegis_status_name(ev->status));
    } else if (strcasecmp(fmt, "thehive") == 0) {
        snprintf(body, sizeof(body),
                 "{\"title\":\"[ASHWIRE] %s (%s)\",\"description\":\"%s\","
                 "\"type\":\"external\",\"source\":\"ashwire\","
                 "\"sourceRef\":\"aegis-%d-%ld\",\"severity\":3,"
                 "\"artifacts\":[{\"dataType\":\"ip\",\"data\":\"%s\"}]}",
                 erule, eip, edet, ev->rule_id,
                 (long)(ev->created_ts ? ev->created_ts : time(NULL)), eip);
    } else if (strcasecmp(fmt, "teams") == 0) {
        snprintf(body, sizeof(body),
                 "{\"@type\":\"MessageCard\",\"@context\":\"http://schema.org/extensions\","
                 "\"themeColor\":\"F54844\",\"summary\":\"[ASHWIRE AEGIS] %s\","
                 "\"title\":\"[ASHWIRE AEGIS] %s (%s)\",\"text\":\"%s\"}",
                 erule, erule, eip, edet);
    } else if (strcasecmp(fmt, "pagerduty") == 0) {
        char erkey[128] = "", epcap[256] = "";
        ag_json_esc(ev->webhook_auth, erkey, sizeof(erkey));
        ag_json_esc(ev->pcap_path, epcap, sizeof(epcap));
        snprintf(body, sizeof(body),
                 "{\"routing_key\":\"%s\",\"event_action\":\"trigger\","
                 "\"payload\":{\"summary\":\"[ASHWIRE] %s on %s: %s\","
                 "\"source\":\"%s\",\"severity\":\"critical\",\"component\":\"ashwire-aegis\","
                 "\"custom_details\":{\"rule_id\":%d,\"mac\":\"%s\",\"domain\":\"%s\",\"pcap\":\"%s\"}}}",
                 erkey, erule, eip, edet, eip, ev->rule_id, emac, edom, epcap);
    } else if (strcasecmp(fmt, "telegram") == 0) {
        char echat[128] = "";
        ag_json_esc(ev->webhook_auth, echat, sizeof(echat));
        snprintf(body, sizeof(body),
                 "{\"chat_id\":\"%s\",\"parse_mode\":\"Markdown\","
                 "\"text\":\"*[ASHWIRE AEGIS SOAR]*\\nRule: `%s`\\nHost: `%s`\\nDetail: %s\\nOutcome: %s\"}",
                 echat, erule, eip, edet, eout);
    } else if (strcasecmp(fmt, "wazuh") == 0) {
        snprintf(body, sizeof(body),
                 "{\"integration\":\"ashwire\",\"aegis\":{\"rule_id\":%d,\"rule\":\"%s\","
                 "\"trigger\":\"%s\",\"srcip\":\"%s\",\"mac\":\"%s\",\"domain\":\"%s\","
                 "\"detail\":\"%s\",\"status\":\"%s\",\"timestamp\":%ld}}",
                 ev->rule_id, erule, aegis_trigger_name(ev->trigger),
                 eip, emac, edom, edet, aegis_status_name(ev->status),
                 (long)(ev->created_ts ? ev->created_ts : time(NULL)));
    } else if (strcasecmp(fmt, "jira") == 0) {
        snprintf(body, sizeof(body),
                 "{\"fields\":{\"summary\":\"[ASHWIRE AEGIS] %s on %s\","
                 "\"description\":\"Trigger: %s\\nTarget: %s (%s)\\nDetail: %s\"}}",
                 erule, eip, aegis_trigger_name(ev->trigger), eip, emac, edet);
    } else {
        snprintf(body, sizeof(body),
                 "{\"source\":\"ashwire\",\"module\":\"aegis\",\"rule_id\":%d,"
                 "\"rule\":\"%s\",\"trigger\":\"%s\",\"target_ip\":\"%s\","
                 "\"target_mac\":\"%s\",\"domain\":\"%s\",\"detail\":\"%s\","
                 "\"outcome\":\"%s\",\"timestamp\":%ld}",
                 ev->rule_id, erule, aegis_trigger_name(ev->trigger),
                 eip, emac, edom, edet, eout,
                 (long)(ev->created_ts ? ev->created_ts : time(NULL)));
    }

    char hdrs[320] = "Content-Type: application/json\r\n";
    size_t hpos = strlen(hdrs);
    if (ev->webhook_auth[0] && !strpbrk(ev->webhook_auth, "\r\n")) {
        if (strcasecmp(fmt, "splunk_hec") == 0 || strcasecmp(fmt, "splunk") == 0) {
            snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Splunk %.127s\r\n", ev->webhook_auth);
        } else if (strcasecmp(fmt, "thehive") == 0) {
            snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Bearer %.127s\r\n", ev->webhook_auth);
        } else if (strcasecmp(fmt, "jira") == 0) {
            if (strncasecmp(ev->webhook_auth, "Basic ", 6) == 0 ||
                strncasecmp(ev->webhook_auth, "Bearer ", 7) == 0)
                snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: %.127s\r\n", ev->webhook_auth);
            else
                snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Bearer %.127s\r\n", ev->webhook_auth);
        } else if (strcasecmp(fmt, "pagerduty") != 0 && strcasecmp(fmt, "telegram") != 0) {
            if (strchr(ev->webhook_auth, ':') != NULL)
                snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "%.160s\r\n", ev->webhook_auth);
            else
                snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Bearer %.127s\r\n", ev->webhook_auth);
        }
    }

    HttpsRequest rq;
    memset(&rq, 0, sizeof(rq));
    rq.method = "POST";
    rq.url = ev->webhook_url;
    rq.headers = hdrs;
    rq.body = body;
    rq.allow_http = 1;
    rq.timeout_ms = 5000;
    rq.max_reply = 4096;

    char *reply = NULL;
    char herr[160] = "";
    int http_code = https_send(&rq, &reply, herr, sizeof(herr));
    free(reply);
    if (http_code < 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "%s", herr[0] ? herr : "webhook request failed");
        return -1;
    }
    if (http_code < 200 || http_code >= 300) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "HTTP %d", http_code);
        return -1;
    }
    return 0;
}

/* ===== What the administrator set by hand =====
 * AEGIS lifts only what it put in place itself. A block, limit or rule that was
 * there before it acted, or that the administrator took over since, stays. */

#define AG_UNDOABLE (AEGIS_ACT_WATCHLIST | AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_RATE_LIMIT | \
                     AEGIS_ACT_ARBITER_BLK | AEGIS_ACT_PCAP_REC)

static int ag_blocked_by_hand(const char *ip) {
    if (aegis_action_refcount(AEGIS_ACT_ARP_BLOCK, ip, NULL) > 0) return 0;
    if (arp_block_is_blocked(ip)) return 1;
    StorageState row;   /* after a start: known, but not applied again yet */
    return !demo_is_active() && storage_state_load("quarantine", ip, &row, 1) == 1;
}

typedef struct { char ip[MAX_IP_LEN]; int down, up; } AgLimit;
static AgLimit g_ag_hand_limit[ARB_RL_MAX];   /* limits waiting behind a stricter one from AEGIS */

static void ag_hand_limit_put(const char *ip, int down, int up) {
    platform_mutex_lock(&g_ag_lock);
    int at = -1;
    for (int i = 0; i < ARB_RL_MAX; i++) {
        if (strcmp(g_ag_hand_limit[i].ip, ip) == 0) { at = i; break; }
        if (at < 0 && !g_ag_hand_limit[i].ip[0]) at = i;
    }
    if (at >= 0) {
        snprintf(g_ag_hand_limit[at].ip, sizeof(g_ag_hand_limit[at].ip), "%s", down || up ? ip : "");
        g_ag_hand_limit[at].down = down;
        g_ag_hand_limit[at].up = up;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (demo_is_active()) return;
    char v[32];
    snprintf(v, sizeof(v), "%d %d", down, up);
    if (down || up) storage_state_put("limit_by_hand", ip, v);
    else            storage_state_delete("limit_by_hand", ip);
}

static int ag_hand_limit_get(const char *ip, int *down, int *up) {
    int found = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < ARB_RL_MAX && !found; i++) {
        if (!g_ag_hand_limit[i].ip[0] || strcmp(g_ag_hand_limit[i].ip, ip) != 0) continue;
        *down = g_ag_hand_limit[i].down;
        *up = g_ag_hand_limit[i].up;
        found = 1;
    }
    platform_mutex_unlock(&g_ag_lock);
    StorageState row;
    if (!found && !demo_is_active() && storage_state_load("limit_by_hand", ip, &row, 1) == 1)
        found = sscanf(row.val, "%d %d", down, up) == 2;
    return found;
}

/* The limit in force that AEGIS did not set. */
static int ag_limited_by_hand(const char *ip, int *down, int *up) {
    if (aegis_action_refcount(AEGIS_ACT_RATE_LIMIT, ip, NULL) > 0) return 0;
    ArbiterRateLimitRule r;
    if (arbiter_ratelimit_get(ip, &r)) {
        *down = r.down_kbps;
        *up = r.up_kbps;
        return *down > 0 || *up > 0;
    }
    if (demo_is_active()) return 0;
    int found = 0;
    StorageRateLimit *saved = calloc(ARB_RL_MAX, sizeof(*saved));
    int n = saved ? storage_load_ratelimits(saved, ARB_RL_MAX) : 0;
    for (int i = 0; i < n && !found; i++) {
        if (strcmp(saved[i].ip, ip) != 0) continue;
        *down = (int)saved[i].down_kbps;
        *up = (int)saved[i].up_kbps;
        found = 1;
    }
    free(saved);
    return found;
}

static int ag_stricter(int a, int b) { return !a ? b : !b ? a : a < b ? a : b; }   /* 0 = no limit */

void aegis_admin_took_over(unsigned action_bit, const char *target_ip, const char *domain) {
    if (!g_ag_inited || !target_ip || !target_ip[0]) return;
    if (action_bit & AEGIS_ACT_RATE_LIMIT) ag_hand_limit_put(target_ip, 0, 0);
    AegisEvent *changed = calloc(AEGIS_MAX_EVENTS, sizeof(*changed));
    int n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        AegisEvent *e = &g_ag_events[i];
        if (e->status != AEGIS_EV_ACTIVE || !(e->applied_actions & action_bit)) continue;
        if (strcmp(e->target_ip, target_ip) != 0) continue;
        if (action_bit == AEGIS_ACT_ARBITER_BLK && (!domain || strcasecmp(e->domain, domain) != 0)) continue;
        e->applied_actions &= ~action_bit;
        if (!(e->applied_actions & AG_UNDOABLE)) {
            e->status = AEGIS_EV_EXPIRED;
            e->expires_ts = 0;
            snprintf(e->outcome, sizeof(e->outcome), "Taken over by an administrator");
        }
        if (changed) changed[n++] = *e;
    }
    platform_mutex_unlock(&g_ag_lock);
    for (int i = 0; i < n; i++) ag_persist_event_sqlite(&changed[i]);
    free(changed);
}

static void ag_execute_actions_unlocked(AegisEvent *ev) {
    unsigned applied = 0;
    int any_fail = 0, by_hand = 0;
    char out[128] = "";

    /* 1. Izleme listesi */
    if ((ev->actions & AEGIS_ACT_WATCHLIST) && ev->target_ip[0] && g_ag_wl_set) {
        int already = (g_ag_wl_has && g_ag_wl_has(ev->target_ip));
        if (!already) {
            if (g_ag_wl_set(ev->target_ip, 1) > 0) {
                ev->watchlist_added = 1;
                applied |= AEGIS_ACT_WATCHLIST;
                ag_append_txt(out, sizeof(out), "Watchlist");
            }
        } else {
            applied |= AEGIS_ACT_WATCHLIST;
            ag_append_txt(out, sizeof(out), "Monitored");
        }
    }

    /* 2. ARP KES (kara delik karantina) */
    if ((ev->actions & AEGIS_ACT_ARP_BLOCK) && ev->target_ip[0]) {
        int mine = !ag_blocked_by_hand(ev->target_ip);
        int rc = arp_block_set(ev->target_ip, ev->target_mac, 1);
        if (rc >= 0 && !mine) {
            by_hand = 1;
            ag_append_txt(out, sizeof(out), "Already blocked by hand");
        } else if (rc >= 0) {
            applied |= AEGIS_ACT_ARP_BLOCK;
            ag_append_txt(out, sizeof(out), "ARP Cut");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), rc == ARP_BLOCK_HANDS_OFF ? "Never touched: it is on the list" : rc == ARP_BLOCK_FAR ? "Not cut off: in another network, ARP does not reach it" : "ARP error");
        }
        /* ARP keeps it from the router, the switch from its neighbours too. */
        if (!by_hand && switches_automatic()) {
            switches_cut_later(ev->target_ip, ev->target_mac);
            applied |= AEGIS_ACT_ARP_BLOCK;
            ag_append_txt(out, sizeof(out), "Switch asked to close its port");
        }
    }

    /* Check if target traffic actually passes through Ashwire for inline actions */
    int target_local = 0;
    platform_mutex_lock(&g_ag_lock);
    target_local = (g_ag_local_ip[0] && ev->target_ip[0] && strcmp(ev->target_ip, g_ag_local_ip) == 0);
    platform_mutex_unlock(&g_ag_lock);
    int inline_routed = demo_is_active() || target_local || scope_redirect_active(ev->target_ip) ||
                        arbiter_backend_active();

    /* 3. Hiz limiti (tc/HTB) */
    if ((ev->actions & AEGIS_ACT_RATE_LIMIT) && ev->target_ip[0]) {
        if (!inline_routed && scope_capture_policy() != CAPTURE_REDIRECT) {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "Rate skipped (passive: needs redirect)");
        } else {
            int dn = ev->rl_down_kbps > 0 ? ev->rl_down_kbps : 1000;
            int up = ev->rl_up_kbps > 0 ? ev->rl_up_kbps : 500;
            int hdn = 0, hup = 0;
            if (ag_limited_by_hand(ev->target_ip, &hdn, &hup)) ag_hand_limit_put(ev->target_ip, hdn, hup);
            else if (!ag_hand_limit_get(ev->target_ip, &hdn, &hup)) hdn = hup = 0;
            dn = ag_stricter(dn, hdn);
            up = ag_stricter(up, hup);
            int rc = arbiter_ratelimit_set(ev->target_ip, dn, up);
            if (rc == ARB_RL_OK) {
                applied |= AEGIS_ACT_RATE_LIMIT;
                char b[40];
                snprintf(b, sizeof(b), "Rate %d/%dk", dn, up);
                ag_append_txt(out, sizeof(out), b);
            } else {
                any_fail = 1;
                ag_append_txt(out, sizeof(out), "Rate error");
            }
        }
    }

    /* 4. ARBITER domain engeli */
    if ((ev->actions & AEGIS_ACT_ARBITER_BLK) && ev->target_ip[0] && ev->domain[0]) {
        int mine = arbiter_find_rule(ev->target_ip, ev->domain) < 0 ||
                   aegis_action_refcount(AEGIS_ACT_ARBITER_BLK, ev->target_ip, ev->domain) > 0;
        int rc = mine ? arbiter_add_rule_now(ev->target_ip, ev->domain, ARB_MODE_BOTH) : 0;
        if (!mine) {
            /* Paused by hand: this one works again, the others stay paused. */
            ArbiterRule hand;
            if (!arbiter_is_enabled() && arbiter_get_rule(arbiter_find_rule(ev->target_ip, ev->domain), &hand) == 0)
                arbiter_add_rule_now(hand.ip, hand.domain, hand.mode);
            by_hand = 1;
            ag_append_txt(out, sizeof(out), "Site already blocked by hand");
        } else if (rc >= 0) {
            applied |= AEGIS_ACT_ARBITER_BLK;
            if (!inline_routed && scope_capture_policy() != CAPTURE_MIRROR)
                ag_append_txt(out, sizeof(out), "ARBITER saved (passive: needs redirect)");
            else
                ag_append_txt(out, sizeof(out), "ARBITER Block");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "ARBITER error");
        }
    }

    /* 5. SONAR Top 100 tarama (baska tarama calismiyorsa) */
    if ((ev->actions & AEGIS_ACT_SONAR_SCAN) && ev->target_ip[0]) {
        if (!portscan_is_running()) {
            portscan_start_top(ev->target_ip, PS_SCAN_CONNECT);
            applied |= AEGIS_ACT_SONAR_SCAN;
            ag_append_txt(out, sizeof(out), "SONAR Top100");
        } else {
            ag_append_txt(out, sizeof(out), "SONAR busy");
        }
    }

    /* 6. Adli PCAP kaydi baslat */
    if (ev->actions & AEGIS_ACT_PCAP_REC) {
        if (!full_monitor_pcap_record_is_active()) {
            char ip_clean[48];
            size_t j = 0;
            for (size_t i = 0; ev->target_ip[i] && j + 1 < sizeof(ip_clean); i++) {
                char c = ev->target_ip[i];
                ip_clean[j++] = (isalnum((unsigned char)c) ? c : '_');
            }
            ip_clean[j] = '\0';
            time_t now = time(NULL);
            struct tm tm_s;
            localtime_r(&now, &tm_s);
            /* Next to the evidence of WARDEN: SIPHON lists it there, and nobody else can
             * put a link in the way as in /tmp. */
            char evdir[128];
            if (ash_data_path("evidence", evdir, sizeof(evdir)) != 0)
                snprintf(evdir, sizeof(evdir), "/tmp/ashwire/evidence");
            ash_ensure_dir(evdir, 0700);
            snprintf(ev->pcap_path, sizeof(ev->pcap_path),
                     "%s/aegis_%s_%04d%02d%02d_%02d%02d%02d.pcap", evdir,
                     ip_clean[0] ? ip_clean : "lan",
                     tm_s.tm_year + 1900, tm_s.tm_mon + 1, tm_s.tm_mday,
                     tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
            if (full_monitor_pcap_record_start(ev->pcap_path) == 0) {
                applied |= AEGIS_ACT_PCAP_REC;
                ag_append_txt(out, sizeof(out), "PCAP Record");
            } else {
                ev->pcap_path[0] = '\0';
                any_fail = 1;
                ag_append_txt(out, sizeof(out), "PCAP error");
            }
        } else {
            ag_append_txt(out, sizeof(out), "PCAP active");
        }
    }

    /* 7. Bildirim (Slack / Discord / Telegram / Email / Log notifier) */
    if (ev->actions & AEGIS_ACT_NOTIFY) {
        notifier_emit(NOTIF_EVT_AEGIS, "HIGH", ev->rule_name,
                      ev->target_ip, ev->domain[0] ? ev->domain : "-",
                      ev->detail);
        applied |= AEGIS_ACT_NOTIFY;
        ag_append_txt(out, sizeof(out), "Notified");
    }

    /* 8. Harici Webhook SOAR — Faz 4: non-blocking async queue with retry/backoff */
    if ((ev->actions & AEGIS_ACT_WEBHOOK) && ev->webhook_url[0]) {
        if (aegis_enqueue_webhook(ev) == 0) {
            applied |= AEGIS_ACT_WEBHOOK;
            ag_append_txt(out, sizeof(out), "Webhook queued");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "Webhook queue full");
        }
    }

    /* 9. Faz 4: Chained SOAR Playbook (FlightRec PCAP -> SONAR -> KEV Quarantine -> Evidence Notify) */
    if ((ev->actions & AEGIS_ACT_PLAYBOOK_CHAIN) && ev->target_ip[0]) {
        char csum[128] = "";
        int crc = aegis_run_playbook_chain(ev->target_ip, ev->target_mac, ev->detail, csum, sizeof(csum));
        if (crc == 0) {
            applied |= AEGIS_ACT_PLAYBOOK_CHAIN;
            ag_append_txt(out, sizeof(out), csum[0] ? csum : "Playbook Chain");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "Chain err");
        }
    }

    ev->applied_actions = applied;
    if (applied == 0 && any_fail) {
        ev->status = AEGIS_EV_FAILED;
    } else if (by_hand && !(applied & AG_UNDOABLE)) {
        ev->status = AEGIS_EV_EXPIRED;   /* nothing of ours to undo */
        ev->expires_ts = 0;
    } else {
        ev->status = AEGIS_EV_ACTIVE;
    }
    snprintf(ev->outcome, sizeof(ev->outcome), "%.127s",
             out[0] ? out : "Applied");
}

int aegis_run_playbook_chain(const char *target_ip, const char *target_mac,
                             const char *reason, char *summary_out, size_t sz) {
    if (summary_out && sz) summary_out[0] = '\0';
    if (!target_ip || !target_ip[0]) return -1;

    char steps[192] = "";
    char ev_pcap[256] = "";

    /* Step A: Grab on-demand Flight Recorder PCAP snapshot into <data_dir>/evidence/ */
    char evdir[224] = "";
    if (ash_data_path("evidence", evdir, sizeof(evdir)) != 0)
        snprintf(evdir, sizeof(evdir), "/tmp/ashwire/evidence");
    ash_ensure_dir(evdir, 0700);
    snprintf(ev_pcap, sizeof(ev_pcap), "%s/chain_%lld.pcap", evdir, (long long)time(NULL));
    uint32_t pkts = 0;
    if (flight_rec_dump_ondemand(target_ip, 30, ev_pcap, &pkts) == 0 && pkts > 0) {
        ag_append_txt(steps, sizeof(steps), "FlightRec PCAP");
    } else {
        ev_pcap[0] = '\0';
    }

    /* Resolve MAC from cache if caller did not supply it (so Safe List MAC protection works) */
    char resolved_mac[MAX_MAC_LEN] = "";
    if (target_mac && target_mac[0]) {
        snprintf(resolved_mac, sizeof(resolved_mac), "%.17s", target_mac);
    } else if (g_ag_inited) {
        platform_mutex_lock(&g_ag_lock);
        ag_ipmac_lookup_locked(target_ip, resolved_mac, sizeof(resolved_mac));
        platform_mutex_unlock(&g_ag_lock);
    }

    /* Step B: Evaluate existing SONAR findings FIRST, then trigger fresh async scan if idle */
    int has_kev = 0;
    float max_cvss = 0.0f;
    PortScanResults psr;
    memset(&psr, 0, sizeof(psr));
    if (portscan_get_results(target_ip, &psr)) {
        for (int i = 0; i < psr.ports_count; i++) {
            for (int c = 0; c < psr.ports[i].vuln_count; c++) {
                if (psr.ports[i].vulns[c].cvss > max_cvss)
                    max_cvss = psr.ports[i].vulns[c].cvss;
                if (psr.ports[i].vulns[c].kev) has_kev = 1;
            }
        }
        portscan_free_results(&psr);
    }
    if (!portscan_is_running()) {
        portscan_start_top(target_ip, PS_SCAN_CONNECT);
        ag_append_txt(steps, sizeof(steps), "SONAR Quick");
    }

    /* Step C: Auto-quarantine on existing CISA KEV / CVSS >= 9.0 with full AegisEvent TTL + revert tracking */
    int quarantined = 0;
    if (has_kev || max_cvss >= 9.0f) {
        char gw_cp[MAX_IP_LEN], loc_cp[MAX_IP_LEN];
        platform_mutex_lock(&g_ag_lock);
        snprintf(gw_cp, sizeof(gw_cp), "%s", g_ag_gw_ip);
        snprintf(loc_cp, sizeof(loc_cp), "%s", g_ag_local_ip);
        platform_mutex_unlock(&g_ag_lock);
        if (!aegis_is_protected(target_ip, resolved_mac, gw_cp, loc_cp)) {
            int mine = !ag_blocked_by_hand(target_ip);
            if (arp_block_set(target_ip, resolved_mac, 1) >= 0) {
                quarantined = mine;
                ag_append_txt(steps, sizeof(steps), !mine ? "Already blocked by hand"
                                                          : has_kev ? "KEV Quarantine" : "CVSS9+ Quarantine");
            }
        } else {
            ag_append_txt(steps, sizeof(steps), "Protected by safelist");
        }
    }

    /* Step D: Emit rich evidence summary card to Notifier (Telegram/Slack/Discord/Syslog) */
    char nmsg[256];
    snprintf(nmsg, sizeof(nmsg),
             "Chain [%s] | KEV=%s CVSS=%.1f | PCAP=%s | %s",
             steps[0] ? steps : "Triage",
             has_kev ? "YES" : "no", max_cvss,
             ev_pcap[0] ? ev_pcap : "none",
             (reason && reason[0]) ? reason : "CRITICAL SOAR Chain");
    notifier_emit(NOTIF_EVT_AEGIS, has_kev ? "CRITICAL" : "HIGH",
                  "AEGIS Playbook Chain", target_ip, "-", nmsg);
    ag_append_txt(steps, sizeof(steps), "Notified");

    /* Record real tracked AegisEvent so quarantine has TTL, refcount, and 1-click Undo */
    if (quarantined && g_ag_inited) {
        AegisEvent cev;
        memset(&cev, 0, sizeof(cev));
        cev.created_ts = time(NULL);
        cev.expires_ts = cev.created_ts + 600; /* 10-min TTL auto-revert */
        cev.status = AEGIS_EV_ACTIVE;
        cev.rule_id = 0;
        snprintf(cev.rule_name, sizeof(cev.rule_name), "Playbook Chain Quarantine");
        cev.trigger = AEGIS_TRG_SONAR_CVE;
        cev.actions = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_PLAYBOOK_CHAIN;
        cev.applied_actions = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_PLAYBOOK_CHAIN;
        snprintf(cev.target_ip, sizeof(cev.target_ip), "%.45s", target_ip);
        snprintf(cev.target_mac, sizeof(cev.target_mac), "%.17s", resolved_mac);
        snprintf(cev.pcap_path, sizeof(cev.pcap_path), "%.191s", ev_pcap);
        snprintf(cev.detail, sizeof(cev.detail), "%.191s", (reason && reason[0]) ? reason : "Playbook Chain");
        snprintf(cev.outcome, sizeof(cev.outcome), "%.127s", steps);
        platform_mutex_lock(&g_ag_lock);
        cev.id = ag_push_event_locked(&cev);
        if (cev.id > 0) g_ag_stat_applied++;
        platform_mutex_unlock(&g_ag_lock);
        if (cev.id > 0) ag_persist_event_sqlite(&cev);
    }

    if (summary_out && sz)
        snprintf(summary_out, sz, "%.127s", steps[0] ? steps : "Chain OK");
    return 0;
}

static void ag_revert_actions_unlocked(const AegisEvent *ev, char *out_msg, size_t out_sz) {
    out_msg[0] = '\0';
    int hold_arp = 0, hold_rl = 0, hold_arb = 0, hold_wl = 0;
    platform_mutex_lock(&g_ag_lock);
    if (ev->applied_actions & AEGIS_ACT_ARP_BLOCK)
        hold_arp = ag_refcount_locked(AEGIS_ACT_ARP_BLOCK, ev->target_ip, NULL, ev->id);
    if (ev->applied_actions & AEGIS_ACT_RATE_LIMIT)
        hold_rl = ag_refcount_locked(AEGIS_ACT_RATE_LIMIT, ev->target_ip, NULL, ev->id);
    if ((ev->applied_actions & AEGIS_ACT_ARBITER_BLK) && ev->domain[0])
        hold_arb = ag_refcount_locked(AEGIS_ACT_ARBITER_BLK, ev->target_ip, ev->domain, ev->id);
    if ((ev->applied_actions & AEGIS_ACT_WATCHLIST) && ev->watchlist_added)
        hold_wl = ag_refcount_locked(AEGIS_ACT_WATCHLIST, ev->target_ip, NULL, ev->id);
    platform_mutex_unlock(&g_ag_lock);

    if (ev->applied_actions & AEGIS_ACT_ARP_BLOCK) {
        if (hold_arp > 0) ag_append_txt(out_msg, out_sz, "ARP held (ref>1)");
        else {
            arp_block_set(ev->target_ip, ev->target_mac, 0);
            switches_release_later(ev->target_ip);
            ag_append_txt(out_msg, out_sz, "ARP restored");
        }
    }
    if (ev->applied_actions & AEGIS_ACT_RATE_LIMIT) {
        if (hold_rl > 0) ag_append_txt(out_msg, out_sz, "Rate held (ref>1)");
        else {
            int dn = 0, up = 0;
            if (ag_hand_limit_get(ev->target_ip, &dn, &up)) {
                /* Saved first: before the network is up the kernel rule cannot be set. */
                if (!demo_is_active()) storage_save_ratelimit(ev->target_ip, (uint32_t)dn, (uint32_t)up);
                arbiter_ratelimit_set(ev->target_ip, dn, up);
                ag_hand_limit_put(ev->target_ip, 0, 0);
                ag_append_txt(out_msg, out_sz, "Earlier limit back");
            } else {
                arbiter_ratelimit_remove(ev->target_ip);
                ag_append_txt(out_msg, out_sz, "Rate limit removed");
            }
        }
    }
    if ((ev->applied_actions & AEGIS_ACT_ARBITER_BLK) && ev->domain[0]) {
        if (hold_arb > 0) ag_append_txt(out_msg, out_sz, "ARBITER held (ref>1)");
        else {
            /* Remove ONLY the exact (target_ip, domain) rule added by AEGIS — never delete manual '*' rules! */
            int ridx = arbiter_find_rule(ev->target_ip, ev->domain);
            if (ridx >= 0) arbiter_remove_rule(ridx);
            ag_append_txt(out_msg, out_sz, "ARBITER unblocked");
        }
    }
    if ((ev->applied_actions & AEGIS_ACT_WATCHLIST) && ev->watchlist_added && g_ag_wl_set) {
        if (hold_wl > 0) ag_append_txt(out_msg, out_sz, "Watchlist held (ref>1)");
        else {
            g_ag_wl_set(ev->target_ip, 0);
            ag_append_txt(out_msg, out_sz, "Removed from watchlist");
        }
    }
    if ((ev->applied_actions & AEGIS_ACT_PCAP_REC) && ev->pcap_path[0]) {
        if (full_monitor_pcap_record_is_active()) {
            full_monitor_pcap_record_stop();
            ag_append_txt(out_msg, out_sz, "PCAP stopped");
        }
    }
    if (!out_msg[0]) snprintf(out_msg, out_sz, "Reverted");
}

/* ===== Faz 4: Real-Time (<5ms) WARDEN Alert Listener + Async Webhook Worker ===== */

int aegis_enqueue_webhook(const AegisEvent *ev) {
    if (!ev || !ev->webhook_url[0]) return -1;
    pthread_mutex_lock(&g_ag_q_mu);
    if (g_ag_wh_cnt >= AG_WH_Q_CAP) {
        pthread_mutex_unlock(&g_ag_q_mu);
        return -1;
    }
    AgWebhookItem *it = &g_ag_wh_q[g_ag_wh_cnt++];
    memset(it, 0, sizeof(*it));
    it->ev = *ev;
    it->attempts = 0;
    it->next_try_mono = ag_now_mono();
    g_ag_wh_queued++;
    pthread_cond_signal(&g_ag_q_cv);
    pthread_mutex_unlock(&g_ag_q_mu);
    return 0;
}

static void ag_process_live_alert(const AgLiveAlertItem *item) {
    if (!item || !g_ag_inited || demo_is_active()) return;
    const IdsGuiAlert *al = &item->alert;
    if (al->status == IDS_ALERT_STATUS_FALSEPOS ||
        al->status == IDS_ALERT_STATUS_ACK ||
        al->status == IDS_ALERT_STATUS_RESOLVED)
        return;

    AegisRule rules[AEGIS_MAX_RULES];
    int rn = 0;
    AegisMode mode = AEGIS_MODE_OFF;
    char gw_ip[MAX_IP_LEN], local_ip[MAX_IP_LEN];
    platform_mutex_lock(&g_ag_lock);
    if (item->seq > 0 && item->seq <= g_ag_last_alert_seq) {
        platform_mutex_unlock(&g_ag_lock);
        return; /* Already processed by aegis_tick() or earlier live event */
    }
    mode = g_ag_mode;
    rn = g_ag_rule_n;
    if (rn > 0) memcpy(rules, g_ag_rules, (size_t)rn * sizeof(AegisRule));
    snprintf(gw_ip, sizeof(gw_ip), "%s", g_ag_gw_ip);
    snprintf(local_ip, sizeof(local_ip), "%s", g_ag_local_ip);
    platform_mutex_unlock(&g_ag_lock);

    if (mode == AEGIS_MODE_OFF || rn <= 0) {
        platform_mutex_lock(&g_ag_lock);
        if (item->seq > g_ag_last_alert_seq) g_ag_last_alert_seq = item->seq;
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    int sev = ag_sev_rank(al->severity);
    const char *offender = al->src_ip[0] ? al->src_ip : al->dst_ip;
    if (!offender || !offender[0]) {
        platform_mutex_lock(&g_ag_lock);
        if (item->seq > g_ag_last_alert_seq) g_ag_last_alert_seq = item->seq;
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    /* Resolve MAC from IP->MAC cache so MAC-based Safe List entries protect live alerts */
    char offender_mac[MAX_MAC_LEN] = "";
    platform_mutex_lock(&g_ag_lock);
    ag_ipmac_lookup_locked(offender, offender_mac, sizeof(offender_mac));
    platform_mutex_unlock(&g_ag_lock);

    double now_mono = ag_now_mono();
    int matched_any = 0;
    for (int r = 0; r < rn; r++) {
        if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_IDS_ALERT) continue;
        if (!ag_target_matches(&rules[r], offender)) continue;
        if (sev < rules[r].min_sev) continue;
        if ((int)al->confidence < rules[r].min_conf) continue;
        if (!ag_alert_matches(rules[r].pattern, al)) continue;
        char det[192];
        snprintf(det, sizeof(det), "%.56s (%.15s, %%%u) -> %.45s:%u",
                 al->sig_name, al->severity, al->confidence,
                 al->dst_ip[0] ? al->dst_ip : "-", al->dst_port);
        ag_fire_candidate_ex(&rules[r], offender, offender_mac, "", det, gw_ip, local_ip, now_mono,
                             al->alert_seq ? al->alert_seq : item->seq);
        matched_any = 1;
    }
    platform_mutex_lock(&g_ag_lock);
    if (item->seq > g_ag_last_alert_seq) g_ag_last_alert_seq = item->seq;
    platform_mutex_unlock(&g_ag_lock);
    if (matched_any) {
        double lat_ms = (ag_now_mono() - item->enqueued_mono) * 1000.0;
        if (lat_ms < 0.0) lat_ms = 0.0;
        pthread_mutex_lock(&g_ag_q_mu);
        g_ag_ev_driven_hits++;
        g_ag_ev_latency_sum_ms += lat_ms;
        pthread_mutex_unlock(&g_ag_q_mu);
    }
}

static void ag_on_live_alert(const IdsGuiAlert *alert, uint64_t seq, void *user) {
    (void)user;
    if (!alert || !g_ag_worker_run) return;
    pthread_mutex_lock(&g_ag_q_mu);
    if (g_ag_live_cnt < AG_LIVE_Q_CAP) {
        AgLiveAlertItem *slot = &g_ag_live_q[g_ag_live_tail];
        slot->alert = *alert;
        slot->seq = seq;
        slot->enqueued_mono = ag_now_mono();
        g_ag_live_tail = (g_ag_live_tail + 1) % AG_LIVE_Q_CAP;
        g_ag_live_cnt++;
        pthread_cond_signal(&g_ag_q_cv);
    }
    pthread_mutex_unlock(&g_ag_q_mu);
}

static void *ag_worker_thread_fn(void *arg) {
    (void)arg;
    while (g_ag_worker_run) {
        AgLiveAlertItem aitem;
        int has_alert = 0;
        AgWebhookItem witem;
        int has_wh = 0;

        pthread_mutex_lock(&g_ag_q_mu);
        if (g_ag_live_cnt > 0) {
            aitem = g_ag_live_q[g_ag_live_head];
            g_ag_live_head = (g_ag_live_head + 1) % AG_LIVE_Q_CAP;
            g_ag_live_cnt--;
            has_alert = 1;
        } else if (g_ag_wh_cnt > 0) {
            double now = ag_now_mono();
            int pick = -1;
            for (int i = 0; i < g_ag_wh_cnt; i++) {
                if (g_ag_wh_q[i].next_try_mono <= now) { pick = i; break; }
            }
            if (pick >= 0) {
                witem = g_ag_wh_q[pick];
                for (int k = pick; k < g_ag_wh_cnt - 1; k++) g_ag_wh_q[k] = g_ag_wh_q[k + 1];
                g_ag_wh_cnt--;
                has_wh = 1;
            }
        }
        if (!has_alert && !has_wh && g_ag_worker_run) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 150000000L; /* 150 ms wakeup for webhook backoff retries */
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&g_ag_q_cv, &g_ag_q_mu, &ts);
        }
        pthread_mutex_unlock(&g_ag_q_mu);

        if (has_alert) {
            ag_process_live_alert(&aitem);
        }
        if (has_wh) {
            char werr[96] = "";
            if (aegis_dispatch_webhook(&witem.ev, werr, sizeof(werr)) == 0) {
                pthread_mutex_lock(&g_ag_q_mu);
                g_ag_wh_sent++;
                pthread_mutex_unlock(&g_ag_q_mu);
            } else {
                witem.attempts++;
                if (witem.attempts < 3 && g_ag_worker_run) {
                    /* Exponential backoff: 2s, 6s */
                    witem.next_try_mono = ag_now_mono() + (double)(witem.attempts == 1 ? 2 : 6);
                    pthread_mutex_lock(&g_ag_q_mu);
                    if (g_ag_wh_cnt < AG_WH_Q_CAP) g_ag_wh_q[g_ag_wh_cnt++] = witem;
                    pthread_mutex_unlock(&g_ag_q_mu);
                } else {
                    pthread_mutex_lock(&g_ag_q_mu);
                    g_ag_wh_failed++;
                    pthread_mutex_unlock(&g_ag_q_mu);
                }
            }
        }
    }
    return NULL;
}

/* ===== Yasam Dongusu ===== */
/* ===== Known devices ===== */
static uint64_t ag_mac_key(const char *mac) {
    unsigned b[6];
    if (!mac || sscanf(mac, "%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x%*1[:-]%2x",
                       &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
    uint64_t k = 0;
    for (int i = 0; i < 6; i++) k = k << 8 | b[i];
    return k;
}

static AgKnown *ag_known_slot(uint64_t key) {        /* its slot, or the free one it would take */
    uint32_t i = (uint32_t)((key * 0x9E3779B97F4A7C15ull) >> 40);
    while (g_ag_known[i % AG_KNOWN_SLOTS].mac && g_ag_known[i % AG_KNOWN_SLOTS].mac != key) i++;
    return &g_ag_known[i % AG_KNOWN_SLOTS];
}

static int ag_known_has(const char *mac) {
    uint64_t key = ag_mac_key(mac);
    return key && ag_known_slot(key)->mac;
}

static void ag_known_drop_oldest(void) {
    int old = -1;
    for (int i = 0; i < AG_KNOWN_SLOTS; i++)
        if (g_ag_known[i].mac && (old < 0 || g_ag_known[i].seen < g_ag_known[old].seen)) old = i;
    if (old < 0) return;
    if (g_ag_base_persist) {
        char key[MAX_MAC_LEN];
        uint64_t m = g_ag_known[old].mac;
        snprintf(key, sizeof(key), "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)(m >> 40 & 255), (unsigned)(m >> 32 & 255),
                 (unsigned)(m >> 24 & 255), (unsigned)(m >> 16 & 255), (unsigned)(m >> 8 & 255), (unsigned)(m & 255));
        storage_state_delete("known_mac", key);
    }
    g_ag_known[old].mac = 0;
    g_ag_base_n--;
    /* entries behind the hole may have been pushed past it */
    for (int i = (old + 1) % AG_KNOWN_SLOTS; g_ag_known[i].mac; i = (i + 1) % AG_KNOWN_SLOTS) {
        AgKnown k = g_ag_known[i];
        g_ag_known[i].mac = 0;
        *ag_known_slot(k.mac) = k;
    }
}

/* Under g_ag_lock. 1 = the record has to be written (new, or not written for a day). */
static int ag_known_add_locked(const char *mac, time_t seen) {
    uint64_t key = ag_mac_key(mac);
    if (!key) return 0;
    AgKnown *k = ag_known_slot(key);
    if (k->mac) {
        if (seen - k->seen < AG_KNOWN_SAVE_SEC) return 0;
        k->seen = seen;
        return 1;
    }
    if (g_ag_base_n >= AEGIS_MAX_BASELINE) {
        ag_known_drop_oldest();
        k = ag_known_slot(key);
    }
    k->mac = key;
    k->seen = seen;
    g_ag_base_n++;
    return 1;
}

static void ag_known_save(const char *mac) {
    char key[MAX_MAC_LEN];
    if (!g_ag_base_persist) return;
    snprintf(key, sizeof(key), "%s", mac);
    for (char *c = key; *c; c++) *c = *c == '-' ? ':' : (char)tolower((unsigned char)*c);
    storage_state_put("known_mac", key, "");
}

static void ag_known_load(void) {
    memset(g_ag_known, 0, sizeof(g_ag_known));
    g_ag_base_n = g_ag_base_ready = g_ag_net_ok = 0;
    g_ag_net_wait = 0.0;
    g_ag_base_persist = !demo_is_active() && storage_is_ready();
    if (!g_ag_base_persist) return;
    StorageState *st = calloc(AEGIS_MAX_BASELINE, sizeof(*st));
    int n = st ? storage_state_load("known_mac", NULL, st, AEGIS_MAX_BASELINE) : 0;
    for (int i = 0; i < n; i++) ag_known_add_locked(st[i].key, st[i].created_at);
    free(st);
    if (n == 0) {
        /* First start of a version that keeps this list: the inventory already
         * says which devices were here before. */
        StorageDeviceRecord *dv = calloc(AEGIS_MAX_BASELINE, sizeof(*dv));
        n = dv ? storage_load_devices(dv, AEGIS_MAX_BASELINE) : 0;
        for (int i = 0; i < n; i++)
            if (ag_known_add_locked(dv[i].mac, dv[i].last_seen)) ag_known_save(dv[i].mac);
        free(dv);
    }
    g_ag_base_ready = g_ag_base_n > 0;
    g_ag_first_look = g_ag_base_ready;
}

static void ag_known_learn(const ScanResults *scan) {
    time_t now = time(NULL);
    for (int i = 0; i < scan->device_count; i++) {
        platform_mutex_lock(&g_ag_lock);
        int save = ag_known_add_locked(scan->devices[i].mac, now);
        platform_mutex_unlock(&g_ag_lock);
        if (save) ag_known_save(scan->devices[i].mac);
    }
    platform_mutex_lock(&g_ag_lock);
    if (g_ag_base_n > 0) g_ag_base_ready = 1;
    g_ag_net_ok = g_ag_base_ready;
    g_ag_first_look = 0;
    snprintf(g_ag_net_gw, sizeof(g_ag_net_gw), "%s", scan->gateway_mac);
    platform_mutex_unlock(&g_ag_lock);
}

/* Is this a network whose devices we know? One known device is enough. In a
 * network without any, everything would be "new": it is learned instead.
 * 1 = devices can be compared now. */
static int ag_network_known(const ScanResults *scan, double now_mono) {
    platform_mutex_lock(&g_ag_lock);
    int ready = g_ag_base_ready, others = 0, known = ag_known_has(scan->gateway_mac);
    if (ready && g_ag_net_ok && (!scan->gateway_mac[0] || strcasecmp(g_ag_net_gw, scan->gateway_mac) == 0)) {
        platform_mutex_unlock(&g_ag_lock);
        return 1;
    }
    for (int i = 0; i < scan->device_count; i++) {
        const Device *d = &scan->devices[i];
        if (d->is_local || !d->mac[0] || strcmp(d->ip, scan->local_ip) == 0) continue;
        others++;
        known += ag_known_has(d->mac);
    }
    if (ready && known) {
        g_ag_net_ok = 1;
        g_ag_net_wait = 0.0;
        snprintf(g_ag_net_gw, sizeof(g_ag_net_gw), "%s", scan->gateway_mac);
    } else if (ready && (!others || !scan->gateway_mac[0])) {
        /* Too little to tell: the first scan may still be incomplete. */
        if (g_ag_net_wait == 0.0) g_ag_net_wait = now_mono;
        if (!others || now_mono - g_ag_net_wait < 60.0) {
            platform_mutex_unlock(&g_ag_lock);
            return 0;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (ready && known) return 1;
    if (ready)
        fprintf(stderr, "[AEGIS] No known device in this network (gateway %s): learning %d devices\n",
                scan->gateway_mac[0] ? scan->gateway_mac : "unknown", scan->device_count);
    ag_known_learn(scan);
    return g_ag_base_ready;
}

void aegis_init(void) {
    if (g_ag_inited) return;
    platform_mutex_init(&g_ag_lock);
    g_ag_inited = 1;
    ag_resolve_cfg_path();

    platform_mutex_lock(&g_ag_lock);
    g_ag_mode = AEGIS_MODE_DRYRUN;
    g_ag_last_alert_seq = 0;
    g_ag_event_n = 0;
    g_ag_next_ev_id = 1;
    ag_known_load();
    ag_load_defaults_locked();
    /* Pre-populate gateway & local IP so self-lockout protection works BEFORE first ARP scan */
    if (!demo_is_active()) {
        char gw[MAX_IP_LEN] = "", gw_mac[MAX_MAC_LEN] = "";
        if (platform_get_gateway(gw, sizeof(gw), gw_mac, sizeof(gw_mac)) == 0 && gw[0])
            snprintf(g_ag_gw_ip, sizeof(g_ag_gw_ip), "%s", gw);
        char ifname[64] = "", lip[MAX_IP_LEN] = "";
        if (platform_get_default_interface(ifname, (int)sizeof(ifname)) == 0 && ifname[0] &&
            platform_get_local_ip(ifname, lip, (int)sizeof(lip)) == 0 && lip[0])
            snprintf(g_ag_local_ip, sizeof(g_ag_local_ip), "%s", lip);
    }
    platform_mutex_unlock(&g_ag_lock);

    /* Kayitli konfigurasyon & kalici SQLite olay/TTL tablosunu yukle */
    if (!demo_is_active()) {
        aegis_load_config();
        if (storage_is_ready()) {
            StorageAegisEvent *saved = (StorageAegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(StorageAegisEvent));
            if (saved) {
                int sn = storage_load_aegis_events(saved, AEGIS_MAX_EVENTS);
                platform_mutex_lock(&g_ag_lock);
                for (int i = 0; i < sn && g_ag_event_n < AEGIS_MAX_EVENTS; i++) {
                    AegisEvent *dst = &g_ag_events[g_ag_event_n++];
                    memset(dst, 0, sizeof(*dst));
                    dst->id              = saved[i].id;
                    dst->created_ts      = saved[i].created_ts;
                    dst->expires_ts      = saved[i].expires_ts;
                    dst->status          = (AegisEventStatus)saved[i].status;
                    dst->rule_id         = saved[i].rule_id;
                    snprintf(dst->rule_name,   sizeof(dst->rule_name),   "%.63s",  saved[i].rule_name);
                    dst->trigger         = (AegisTriggerKind)saved[i].trigger_kind;
                    dst->actions         = saved[i].actions;
                    dst->applied_actions = saved[i].applied_actions;
                    snprintf(dst->target_ip,   sizeof(dst->target_ip),   "%.45s",  saved[i].target_ip);
                    snprintf(dst->target_mac,  sizeof(dst->target_mac),  "%.17s",  saved[i].target_mac);
                    snprintf(dst->domain,      sizeof(dst->domain),      "%.159s", saved[i].domain);
                    snprintf(dst->pcap_path,   sizeof(dst->pcap_path),   "%.191s", saved[i].pcap_path);
                    snprintf(dst->webhook_url,  sizeof(dst->webhook_url),  "%.255s", saved[i].webhook_url);
                    snprintf(dst->webhook_fmt,  sizeof(dst->webhook_fmt),  "%.23s",  saved[i].webhook_fmt);
                    snprintf(dst->webhook_auth, sizeof(dst->webhook_auth), "%.127s", saved[i].webhook_auth);
                    snprintf(dst->detail,       sizeof(dst->detail),       "%.191s", saved[i].detail);
                    snprintf(dst->outcome,     sizeof(dst->outcome),     "%.127s", saved[i].outcome);
                    dst->rl_down_kbps    = saved[i].rl_down_kbps;
                    dst->rl_up_kbps      = saved[i].rl_up_kbps;
                    dst->watchlist_added = saved[i].watchlist_added;
                    if (dst->id >= g_ag_next_ev_id) g_ag_next_ev_id = dst->id + 1;
                }
                platform_mutex_unlock(&g_ag_lock);
                free(saved);
            }
        }
    }

    /* Start event-driven alert & async webhook worker thread */
    pthread_mutex_lock(&g_ag_q_mu);
    g_ag_live_head = g_ag_live_tail = g_ag_live_cnt = 0;
    g_ag_wh_cnt = 0;
    g_ag_worker_run = 1;
    if (!g_ag_worker_live && pthread_create(&g_ag_worker_thr, NULL, ag_worker_thread_fn, NULL) == 0)
        g_ag_worker_live = 1;
    pthread_mutex_unlock(&g_ag_q_mu);

    if (!g_ag_listener_reg && ids_add_alert_listener(ag_on_live_alert, NULL) == 0)
        g_ag_listener_reg = 1;
}

void aegis_cleanup(void) {
    if (!g_ag_inited) return;
    if (g_ag_listener_reg) {
        ids_remove_alert_listener(ag_on_live_alert, NULL);
        g_ag_listener_reg = 0;
    }
    pthread_mutex_lock(&g_ag_q_mu);
    g_ag_worker_run = 0;
    pthread_cond_broadcast(&g_ag_q_cv);
    pthread_mutex_unlock(&g_ag_q_mu);
    if (g_ag_worker_live) {
        pthread_join(g_ag_worker_thr, NULL);
        g_ag_worker_live = 0;
    }
    if (!demo_is_active()) aegis_save_config();
    platform_mutex_destroy(&g_ag_lock);
    g_ag_inited = 0;
}

void aegis_on_alert_falsepos(uint64_t alert_seq) {
    if (!g_ag_inited || alert_seq == 0) return;
    AegisEvent cancelled[16];
    int cn = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_PENDING &&
            g_ag_events[i].alert_seq == alert_seq) {
            g_ag_events[i].status = AEGIS_EV_REJECTED;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome),
                     "Cancelled: alert marked False Positive");
            if (cn < 16) cancelled[cn++] = g_ag_events[i];
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    for (int i = 0; i < cn; i++) ag_persist_event_sqlite(&cancelled[i]);
}

void aegis_set_watchlist_hooks(AegisWatchlistHasFn has_fn, AegisWatchlistFn set_fn) {
    g_ag_wl_has = has_fn;
    g_ag_wl_set = set_fn;
}

/* ===== Mod & Disk Kaliciligi ===== */
void aegis_set_mode(AegisMode mode) {
    if (!g_ag_inited) aegis_init();
    if (mode < AEGIS_MODE_OFF || mode > AEGIS_MODE_AUTO) return;
    platform_mutex_lock(&g_ag_lock);
    g_ag_mode = mode;
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
}

AegisMode aegis_get_mode(void) {
    if (!g_ag_inited) return AEGIS_MODE_DRYRUN;
    platform_mutex_lock(&g_ag_lock);
    AegisMode m = g_ag_mode;
    platform_mutex_unlock(&g_ag_lock);
    return m;
}

int aegis_save_config(void) {
    if (demo_is_active()) return 0;
    if (!g_ag_inited || !g_ag_cfg_path[0]) return -1;
    char tmp_path[280];
    snprintf(tmp_path, sizeof(tmp_path), "%.255s.tmp", g_ag_cfg_path);

    FILE *fp = ash_fopen_private(tmp_path, "w");
    if (!fp) return -1;

    platform_mutex_lock(&g_ag_lock);
    fprintf(fp, "# Ashwire AEGIS Configuration v2\n");
    fprintf(fp, "MODE|%d\n", (int)g_ag_mode);
    for (int i = 0; i < g_ag_rule_n; i++) {
        const AegisRule *r = &g_ag_rules[i];
        char nm[64], pt[128], tip[MAX_IP_LEN], adom[MAX_DOMAIN_LEN], wurl[256], wfmt[24], wauth[128];
        ag_sanitize_field(r->name, nm, sizeof(nm));
        ag_sanitize_field(r->pattern, pt, sizeof(pt));
        ag_sanitize_field(r->target_ip, tip, sizeof(tip));
        ag_sanitize_field(r->action_domain, adom, sizeof(adom));
        ag_sanitize_field(r->webhook_url, wurl, sizeof(wurl));
        ag_sanitize_field(r->webhook_fmt, wfmt, sizeof(wfmt));
        ag_sanitize_field(r->webhook_auth, wauth, sizeof(wauth));
        fprintf(fp, "RULE|%d|%d|%d|%d|%d|%.2f|%u|%d|%d|%d|%d|%s|%s|%s|%s|%s|%s|%s\n",
                r->id, r->enabled, (int)r->trigger, r->min_sev, r->min_conf,
                r->threshold_val, r->actions, r->rl_down_kbps, r->rl_up_kbps,
                r->ttl_sec, r->cooldown_sec, nm, pt, tip, adom, wurl, wfmt, wauth);
    }
    for (int i = 0; i < g_ag_safe_n; i++) {
        char val[64], note[64];
        ag_sanitize_field(g_ag_safe[i].value, val, sizeof(val));
        ag_sanitize_field(g_ag_safe[i].note, note, sizeof(note));
        fprintf(fp, "%s|%s|%s\n", g_ag_safe[i].hands_off ? "HANDSOFF" : "SAFE", val, note);
    }
    platform_mutex_unlock(&g_ag_lock);

    fclose(fp);
    if (rename(tmp_path, g_ag_cfg_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

int aegis_load_config(void) {
    if (!g_ag_inited || !g_ag_cfg_path[0]) return -1;
    FILE *fp = fopen(g_ag_cfg_path, "r");
    if (!fp) return -1;

    AegisRule loaded_rules[AEGIS_MAX_RULES];
    int rn = 0, max_id = 0;
    static AegisSafeEntry loaded_safe[AEGIS_MAX_SAFELIST];   /* read once, at the start */
    int sn = 0;
    int loaded_mode = -1;

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;

        if (strncmp(line, "MODE|", 5) == 0) {
            int m = atoi(line + 5);
            if (m >= AEGIS_MODE_OFF && m <= AEGIS_MODE_AUTO) loaded_mode = m;
        } else if (strncmp(line, "RULE|", 5) == 0 && rn < AEGIS_MAX_RULES) {
            /* 13-18 fields: id|en|trg|sev|conf|thr|act|dn|up|ttl|cd|name|pat[|target_ip|action_domain|webhook_url|webhook_fmt|webhook_auth] */
            char *p = line + 5;
            char *fields[19];
            int nf = 0;
            while (nf < 18) {
                fields[nf++] = p;
                char *bar = strchr(p, '|');
                if (!bar) break;
                *bar = '\0';
                p = bar + 1;
            }
            if (nf >= 12) {
                AegisRule *r = &loaded_rules[rn];
                memset(r, 0, sizeof(*r));
                r->id            = atoi(fields[0]);
                r->enabled       = atoi(fields[1]) ? 1 : 0;
                int trg          = atoi(fields[2]);
                r->trigger       = (trg >= 0 && trg < AEGIS_TRG_COUNT) ? (AegisTriggerKind)trg : AEGIS_TRG_IDS_ALERT;
                r->min_sev       = atoi(fields[3]);
                r->min_conf      = atoi(fields[4]);
                r->threshold_val = (float)atof(fields[5]);
                r->actions       = (unsigned)strtoul(fields[6], NULL, 10);
                r->rl_down_kbps  = atoi(fields[7]);
                r->rl_up_kbps    = atoi(fields[8]);
                r->ttl_sec       = atoi(fields[9]);
                r->cooldown_sec  = atoi(fields[10]);
                snprintf(r->name, sizeof(r->name), "%.63s", fields[11]);
                if (nf >= 13) snprintf(r->pattern, sizeof(r->pattern), "%.127s", fields[12]);
                ag_renew_pattern(r);
                if (nf >= 14) snprintf(r->target_ip, sizeof(r->target_ip), "%.45s", fields[13]);
                if (nf >= 15) snprintf(r->action_domain, sizeof(r->action_domain), "%.159s", fields[14]);
                if (nf >= 16) snprintf(r->webhook_url, sizeof(r->webhook_url), "%.255s", fields[15]);
                if (nf >= 17) snprintf(r->webhook_fmt, sizeof(r->webhook_fmt), "%.23s", fields[16]);
                if (nf >= 18) snprintf(r->webhook_auth, sizeof(r->webhook_auth), "%.127s", fields[17]);
                if (r->id <= 0) r->id = max_id + 1;
                if (r->id > max_id) max_id = r->id;
                rn++;
            }
        } else if ((strncmp(line, "SAFE|", 5) == 0 || strncmp(line, "HANDSOFF|", 9) == 0) && sn < AEGIS_MAX_SAFELIST) {
            const int all = line[0] == 'H';
            char *p = line + (all ? 9 : 5);
            char *bar = strchr(p, '|');
            if (bar) {
                *bar = '\0';
                if (p[0]) {
                    snprintf(loaded_safe[sn].value, sizeof(loaded_safe[sn].value), "%.63s", p);
                    snprintf(loaded_safe[sn].note, sizeof(loaded_safe[sn].note), "%.63s", bar + 1);
                    loaded_safe[sn].hands_off = all;
                    sn++;
                }
            }
        }
    }
    fclose(fp);

    platform_mutex_lock(&g_ag_lock);
    if (loaded_mode >= 0) g_ag_mode = (AegisMode)loaded_mode;
    if (rn > 0) {
        memcpy(g_ag_rules, loaded_rules, (size_t)rn * sizeof(AegisRule));
        g_ag_rule_n = rn;
        g_ag_next_rule_id = max_id + 1;
    }
    if (sn > 0) {
        memcpy(g_ag_safe, loaded_safe, (size_t)sn * sizeof(AegisSafeEntry));
        g_ag_safe_n = sn;
    }
    platform_mutex_unlock(&g_ag_lock);
    ag_hands_off_tell();
    return 0;
}

void aegis_reset_default_rules(void) {
    if (!g_ag_inited) aegis_init();
    platform_mutex_lock(&g_ag_lock);
    ag_load_defaults_locked();
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
}

/* ===== Kural CRUD ===== */
int aegis_get_rules(AegisRule *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = g_ag_rule_n < max_count ? g_ag_rule_n : max_count;
    if (n > 0) memcpy(out, g_ag_rules, (size_t)n * sizeof(AegisRule));
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_upsert_rule(const AegisRule *rule) {
    if (!g_ag_inited || !rule || !rule->name[0]) return -1;
    platform_mutex_lock(&g_ag_lock);
    int res_id = -1;
    if (rule->id > 0) {
        for (int i = 0; i < g_ag_rule_n; i++) {
            if (g_ag_rules[i].id == rule->id) {
                uint32_t old_cnt = g_ag_rules[i].trigger_count;
                double old_ts = g_ag_rules[i].last_triggered;
                char old_auth[128];
                snprintf(old_auth, sizeof(old_auth), "%.127s", g_ag_rules[i].webhook_auth);
                g_ag_rules[i] = *rule;
                /* Preserve existing webhook_auth secret if caller left it blank on edit */
                if (!g_ag_rules[i].webhook_auth[0] && old_auth[0])
                    snprintf(g_ag_rules[i].webhook_auth, sizeof(g_ag_rules[i].webhook_auth), "%.127s", old_auth);
                if (g_ag_rules[i].actions == 0) g_ag_rules[i].actions = AEGIS_ACT_NOTIFY;
                if (g_ag_rules[i].cooldown_sec <= 0) g_ag_rules[i].cooldown_sec = 60;
                g_ag_rules[i].trigger_count = old_cnt;
                g_ag_rules[i].last_triggered = old_ts;
                res_id = rule->id;
                break;
            }
        }
    }
    if (res_id < 0 && g_ag_rule_n < AEGIS_MAX_RULES) {
        AegisRule nr = *rule;
        nr.id = g_ag_next_rule_id++;
        nr.trigger_count = 0;
        nr.last_triggered = 0.0;
        if (nr.actions == 0) nr.actions = AEGIS_ACT_NOTIFY;
        if (nr.cooldown_sec <= 0) nr.cooldown_sec = 60;
        g_ag_rules[g_ag_rule_n++] = nr;
        res_id = nr.id;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (res_id > 0) aegis_save_config();
    return res_id;
}

int aegis_delete_rule(int rule_id) {
    if (!g_ag_inited || rule_id <= 0) return 0;
    int removed = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) {
            for (int k = i; k < g_ag_rule_n - 1; k++)
                g_ag_rules[k] = g_ag_rules[k + 1];
            g_ag_rule_n--;
            removed = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (removed) aegis_save_config();
    return removed;
}

int aegis_toggle_rule(int rule_id) {
    if (!g_ag_inited || rule_id <= 0) return -1;
    int state = -1;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) {
            g_ag_rules[i].enabled = !g_ag_rules[i].enabled;
            state = g_ag_rules[i].enabled;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (state >= 0) aegis_save_config();
    return state;
}

/* ===== Beyaz Liste & Baseline ===== */
/* Every tool asks hands_off() itself; it gets a copy, so it never waits for AEGIS. */
static void ag_hands_off_tell(void) {
    char (*v)[64] = calloc(AEGIS_MAX_SAFELIST, sizeof(*v));
    if (!v) return;
    int n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_safe_n; i++) if (g_ag_safe[i].hands_off) snprintf(v[n++], 64, "%s", g_ag_safe[i].value);
    platform_mutex_unlock(&g_ag_lock);
    hands_off_set((const char (*)[64])v, n);
    free(v);
}

int aegis_safelist_hands_off(const char *ip_or_mac, const char *note, int on) {
    const int added = on ? aegis_safelist_add(ip_or_mac, note) : 0;
    if (added < 0) return -1;
    int changed = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_safe_n; i++)
        if (!strcasecmp(g_ag_safe[i].value, ip_or_mac) && g_ag_safe[i].hands_off != !!on) { g_ag_safe[i].hands_off = !!on; changed = 1; }
    platform_mutex_unlock(&g_ag_lock);
    if (changed) { ag_hands_off_tell(); aegis_save_config(); }
    return changed;
}

int aegis_get_safelist(AegisSafeEntry *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = g_ag_safe_n < max_count ? g_ag_safe_n : max_count;
    if (n > 0) memcpy(out, g_ag_safe, (size_t)n * sizeof(AegisSafeEntry));
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_safelist_add(const char *ip_or_mac, const char *note) {
    if (!g_ag_inited || !ip_or_mac || !ip_or_mac[0]) return -1;
    while (*ip_or_mac == ' ') ip_or_mac++;
    if (!ip_or_mac[0]) return -1;

    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_safe_n; i++) {
        if (strcasecmp(g_ag_safe[i].value, ip_or_mac) == 0) {
            platform_mutex_unlock(&g_ag_lock);
            return 0;
        }
    }
    if (g_ag_safe_n >= AEGIS_MAX_SAFELIST) {
        platform_mutex_unlock(&g_ag_lock);
        return -1;
    }
    snprintf(g_ag_safe[g_ag_safe_n].value, sizeof(g_ag_safe[g_ag_safe_n].value),
             "%.63s", ip_or_mac);
    g_ag_safe[g_ag_safe_n].hands_off = 0;
    snprintf(g_ag_safe[g_ag_safe_n].note, sizeof(g_ag_safe[g_ag_safe_n].note),
             "%.63s", (note && note[0]) ? note : "Trusted Device");
    g_ag_safe_n++;
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
    return 1;
}

int aegis_safelist_remove(int index) {
    if (!g_ag_inited) return 0;
    int removed = 0;
    platform_mutex_lock(&g_ag_lock);
    if (index >= 0 && index < g_ag_safe_n) {
        for (int k = index; k < g_ag_safe_n - 1; k++)
            g_ag_safe[k] = g_ag_safe[k + 1];
        g_ag_safe_n--;
        removed = 1;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (removed) { ag_hands_off_tell(); aegis_save_config(); }
    return removed;
}

int aegis_safelist_remove_value(const char *value) {
    if (!g_ag_inited || !value || !value[0]) return 0;
    int at = -1;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_safe_n && at < 0; i++)
        if (strcasecmp(g_ag_safe[i].value, value) == 0) at = i;
    if (at >= 0) {
        for (int k = at; k < g_ag_safe_n - 1; k++) g_ag_safe[k] = g_ag_safe[k + 1];
        g_ag_safe_n--;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (at >= 0) { ag_hands_off_tell(); aegis_save_config(); }
    return at >= 0;
}

int aegis_is_protected(const char *ip, const char *mac,
                       const char *gw_ip, const char *local_ip) {
    if (!g_ag_inited) return 0;
    platform_mutex_lock(&g_ag_lock);
    int p = ag_is_protected_locked(ip, mac, gw_ip, local_ip);
    platform_mutex_unlock(&g_ag_lock);
    char role[100];
    return p || hands_off(ip, mac) || ids_infra_role(ip, role, sizeof(role));
}

void aegis_refresh_baseline(const ScanResults *scan) {
    if (!g_ag_inited || !scan) return;
    ag_known_learn(scan);
}

/* ===== Tetikleyici Isleme (Aday Olayi Mod'a Gore Yurutur) ===== */
static void ag_fire_candidate_ex(const AegisRule *rule, const char *ip, const char *mac,
                                 const char *domain, const char *detail,
                                 const char *gw_ip, const char *local_ip,
                                 double now_mono, uint64_t alert_seq) {
    if (!rule || !ip || !ip[0]) return;

    char cool_key[96];
    if (domain && domain[0])
        snprintf(cool_key, sizeof(cool_key), "%.44s|%.48s", ip, domain);
    else
        snprintf(cool_key, sizeof(cool_key), "%.95s", ip);

    int blocked_safe = 0;
    AegisMode mode = AEGIS_MODE_OFF;
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.alert_seq = alert_seq;
    /* What others depend on is not cut off without a person. A rogue DHCP server is also one that
     * serves addresses: the alert about the service itself is no reason to spare it. */
    char role[100];
    const int serves = ids_infra_role(ip, role, sizeof(role)) && !(detail && strstr(detail, "DHCP"));

    platform_mutex_lock(&g_ag_lock);
    mode = g_ag_mode;
    if (mode == AEGIS_MODE_OFF) {
        platform_mutex_unlock(&g_ag_lock);
        return;
    }
    if (ag_cooldown_hit_locked(rule->id, cool_key, rule->cooldown_sec, now_mono)) {
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    /* Sadece yikici/kisitlayici aksiyonlar beyaz listede korunur
     * (izleme/bildirim/SONAR yine de guvenle calisabilir; ARP KES / HIZ / ARBITER engellenir). */
    unsigned restrictive = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_ARBITER_BLK;
    if ((rule->actions & restrictive) &&
        ag_is_protected_locked(ip, mac, gw_ip, local_ip)) {
        blocked_safe = 1;
    }
    const int spared = !blocked_safe && serves && (rule->actions & restrictive) && mode != AEGIS_MODE_APPROVAL;
    blocked_safe |= spared;

    ag_cooldown_mark_locked(rule->id, cool_key, now_mono);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule->id) {
            g_ag_rules[i].trigger_count++;
            g_ag_rules[i].last_triggered = now_mono;
            break;
        }
    }
    g_ag_stat_triggers++;

    time_t wall = time(NULL);
    ev.created_ts   = wall;
    ev.expires_ts   = (rule->ttl_sec > 0 && !blocked_safe && mode == AEGIS_MODE_AUTO)
                          ? (wall + rule->ttl_sec) : 0;
    ev.rule_id      = rule->id;
    snprintf(ev.rule_name, sizeof(ev.rule_name), "%.63s", rule->name);
    ev.trigger      = rule->trigger;
    ev.actions      = rule->actions;
    ev.rl_down_kbps = rule->rl_down_kbps;
    ev.rl_up_kbps   = rule->rl_up_kbps;
    snprintf(ev.webhook_url, sizeof(ev.webhook_url), "%.255s", rule->webhook_url);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "%.23s", rule->webhook_fmt);
    snprintf(ev.webhook_auth, sizeof(ev.webhook_auth), "%.127s", rule->webhook_auth);
    snprintf(ev.target_ip, sizeof(ev.target_ip), "%.45s", ip);
    if (mac && mac[0]) snprintf(ev.target_mac, sizeof(ev.target_mac), "%.17s", mac);
    {
        const char *eff_dom = rule->action_domain[0] ? rule->action_domain
                            : ((domain && domain[0]) ? domain : "");
        if (eff_dom[0]) snprintf(ev.domain, sizeof(ev.domain), "%.159s", eff_dom);
    }
    snprintf(ev.detail, sizeof(ev.detail), "%.191s", detail ? detail : "");
    if (serves && mode == AEGIS_MODE_APPROVAL)
        snprintf(ev.detail, sizeof(ev.detail), "%.90s. Careful, other devices need it: %.60s", detail ? detail : "", role);

    if (blocked_safe) {
        ev.status = AEGIS_EV_BLOCKED_SAFE;
        if (spared) snprintf(ev.outcome, sizeof(ev.outcome), "Spared, other devices need it: %.80s", role);
        else snprintf(ev.outcome, sizeof(ev.outcome), "Protected by safelist / gateway / local guard");
        ev.id = ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        ag_persist_event_sqlite(&ev);
        return;
    }

    if (mode == AEGIS_MODE_DRYRUN) {
        ev.status = AEGIS_EV_SIMULATED;
        snprintf(ev.outcome, sizeof(ev.outcome), "Simulation mode (no action taken)");
        ev.id = ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        ag_persist_event_sqlite(&ev);
        return;
    }

    if (mode == AEGIS_MODE_APPROVAL) {
        ev.status = AEGIS_EV_PENDING;
        snprintf(ev.outcome, sizeof(ev.outcome), "Awaiting approval");
        ev.id = ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        ag_persist_event_sqlite(&ev);
        return;
    }

    /* AEGIS_MODE_AUTO: kilidi birakip aksiyonu uygula, sonra sonucu kaydet */
    platform_mutex_unlock(&g_ag_lock);

    ag_execute_actions_unlocked(&ev);

    platform_mutex_lock(&g_ag_lock);
    if (ev.status == AEGIS_EV_ACTIVE) g_ag_stat_applied++;
    ev.id = ag_push_event_locked(&ev);
    platform_mutex_unlock(&g_ag_lock);
    ag_persist_event_sqlite(&ev);
}

static void ag_fire_candidate(const AegisRule *rule, const char *ip, const char *mac,
                              const char *domain, const char *detail,
                              const char *gw_ip, const char *local_ip,
                              double now_mono) {
    ag_fire_candidate_ex(rule, ip, mac, domain, detail, gw_ip, local_ip, now_mono, 0);
}

/* ===== Yardimci: hedef kapsam kontrolu + scan icinden IP->MAC bul ===== */
static int ag_target_matches(const AegisRule *r, const char *ip) {
    if (!r || !r->target_ip[0]) return 1;
    if (!ip || !ip[0]) return 0;
    return strcmp(r->target_ip, ip) == 0;
}

static void ag_find_mac(const ScanResults *scan, const char *ip, char *out, size_t sz) {
    out[0] = '\0';
    if (!ip || !ip[0]) return;
    platform_mutex_lock(&g_ag_lock);
    ag_ipmac_lookup_locked(ip, out, sz);
    platform_mutex_unlock(&g_ag_lock);
    if (out[0] || !scan) return;
    for (int i = 0; i < scan->device_count; i++) {
        if (strcmp(scan->devices[i].ip, ip) == 0) {
            snprintf(out, sz, "%s", scan->devices[i].mac);
            return;
        }
    }
}

/* ===== Periyodik Degerlendirme & TTL Motoru ===== */
void aegis_tick(const ScanResults *scan) {
    if (!g_ag_inited) aegis_init();
    double now_mono = ag_now_mono();
    time_t wall = time(NULL);

    if (scan) {
        platform_mutex_lock(&g_ag_lock);
        if (scan->gateway_ip[0]) snprintf(g_ag_gw_ip, sizeof(g_ag_gw_ip), "%s", scan->gateway_ip);
        if (scan->local_ip[0])   snprintf(g_ag_local_ip, sizeof(g_ag_local_ip), "%s", scan->local_ip);
        ag_ipmac_refresh_locked(scan);
        platform_mutex_unlock(&g_ag_lock);
    }

    /* 1. Sureli karantina (TTL) bitis kontrolu — mod ne olursa olsun calisir! */
    AegisEvent expired_list[16];
    int exp_n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n && exp_n < 16; i++) {
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE &&
            g_ag_events[i].expires_ts > 0 &&
            wall >= g_ag_events[i].expires_ts) {
            expired_list[exp_n++] = g_ag_events[i];
            g_ag_events[i].status = AEGIS_EV_EXPIRED;
            g_ag_stat_expired++;
        }
    }
    platform_mutex_unlock(&g_ag_lock);

    for (int i = 0; i < exp_n; i++) {
        char msg[128];
        ag_revert_actions_unlocked(&expired_list[i], msg, sizeof(msg));
        AegisEvent snap;
        int has_snap = 0;
        platform_mutex_lock(&g_ag_lock);
        for (int k = 0; k < g_ag_event_n; k++) {
            if (g_ag_events[k].id == expired_list[i].id) {
                snprintf(g_ag_events[k].outcome, sizeof(g_ag_events[k].outcome),
                         "Expired: %.105s", msg);
                snap = g_ag_events[k];
                has_snap = 1;
                break;
            }
        }
        platform_mutex_unlock(&g_ag_lock);
        if (has_snap) ag_persist_event_sqlite(&snap);
    }

    /* 2. Which devices are known: learned on the first start and in a new network */
    int can_compare = scan && scan->device_count > 0 && ag_network_known(scan, now_mono);

    /* Demo modunda yalnizca TTL geri sayim/bitis ve baseline kurulur;
     * hazir kurgulanmis olay akisi uzerine tekrarli otomatik alarm basilmaz. */
    if (demo_is_active()) return;

    /* 3. Mod KAPALI ise yeni kural degerlendirmesi yapma */
    AegisRule rules[AEGIS_MAX_RULES];
    int rn = 0;
    AegisMode mode = AEGIS_MODE_OFF;
    char gw_ip[MAX_IP_LEN], local_ip[MAX_IP_LEN];
    platform_mutex_lock(&g_ag_lock);
    mode = g_ag_mode;
    rn = g_ag_rule_n;
    if (rn > 0) memcpy(rules, g_ag_rules, (size_t)rn * sizeof(AegisRule));
    snprintf(gw_ip, sizeof(gw_ip), "%s", g_ag_gw_ip);
    snprintf(local_ip, sizeof(local_ip), "%s", g_ag_local_ip);
    platform_mutex_unlock(&g_ag_lock);

    if (mode == AEGIS_MODE_OFF || rn <= 0) return;

    /* Hangi tetikleyici turleri aktif kurallarda var? (yalnizca gerekenleri cek) */
    int need_ids = 0, need_dev = 0, need_dom = 0, need_cve = 0, need_trf = 0;
    for (int i = 0; i < rn; i++) {
        if (!rules[i].enabled) continue;
        switch (rules[i].trigger) {
        case AEGIS_TRG_IDS_ALERT:     need_ids = 1; break;
        case AEGIS_TRG_NEW_DEVICE:    need_dev = 1; break;
        case AEGIS_TRG_DOMAIN:        need_dom = 1; break;
        case AEGIS_TRG_SONAR_CVE:     need_cve = 1; break;
        case AEGIS_TRG_TRAFFIC_SPIKE: need_trf = 1; break;
        default: break;
        }
    }

    /* 4A. WARDEN IDS Alarmlari (yalnizca yeni canli alarmlar; SQLite'dan geri yuklenenler & ACK/FP atlanir) */
    if (need_ids) {
        static IdsGuiAlert alerts[IDS_MAX_GUI_ALERTS];
        int an = ids_get_alerts_snapshot(alerts, IDS_MAX_GUI_ALERTS);
        uint64_t restored_floor = ids_restored_max_seq();
        platform_mutex_lock(&g_ag_lock);
        if (g_ag_last_alert_seq < restored_floor) g_ag_last_alert_seq = restored_floor;
        uint64_t wm = g_ag_last_alert_seq;
        platform_mutex_unlock(&g_ag_lock);

        uint64_t max_seen = wm;
        for (int a = 0; a < an; a++) {
            const IdsGuiAlert *al = &alerts[a];
            if (al->alert_seq > 0) {
                if (al->alert_seq <= wm) continue;
                if (al->alert_seq > max_seen) max_seen = al->alert_seq;
            }
            if (al->status == IDS_ALERT_STATUS_FALSEPOS ||
                al->status == IDS_ALERT_STATUS_ACK ||
                al->status == IDS_ALERT_STATUS_RESOLVED) continue;
            int sev = ag_sev_rank(al->severity);
            const char *offender = al->src_ip[0] ? al->src_ip : al->dst_ip;
            if (!offender || !offender[0]) continue;
            char mac[MAX_MAC_LEN];
            ag_find_mac(scan, offender, mac, sizeof(mac));

            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_IDS_ALERT) continue;
                if (!ag_target_matches(&rules[r], offender)) continue;
                if (sev < rules[r].min_sev) continue;
                if ((int)al->confidence < rules[r].min_conf) continue;
                if (!ag_alert_matches(rules[r].pattern, al)) continue;
                char det[192];
                snprintf(det, sizeof(det), "%.56s (%.15s, %%%u) -> %.45s:%u",
                         al->sig_name, al->severity, al->confidence,
                         al->dst_ip[0] ? al->dst_ip : "-", al->dst_port);
                ag_fire_candidate_ex(&rules[r], offender, mac, "", det, gw_ip, local_ip, now_mono, al->alert_seq);
            }
        }
        if (max_seen > wm) {
            platform_mutex_lock(&g_ag_lock);
            if (max_seen > g_ag_last_alert_seq) g_ag_last_alert_seq = max_seen;
            platform_mutex_unlock(&g_ag_lock);
        }
    }

    /* 4B. Yeni / Bilinmeyen Cihaz (MAC) — single authoritative baseline for both AEGIS & Notifier */
    if (can_compare) {
        int at_start = 0;
        platform_mutex_lock(&g_ag_lock);
        at_start = g_ag_first_look;
        if (scan->device_count > 1) g_ag_first_look = 0;
        platform_mutex_unlock(&g_ag_lock);
        for (int d = 0; d < scan->device_count; d++) {
            const Device *dev = &scan->devices[d];
            if (!dev->ip[0] || !dev->mac[0]) continue;

            platform_mutex_lock(&g_ag_lock);
            int known = ag_known_has(dev->mac);
            int save = ag_known_add_locked(dev->mac, wall);
            platform_mutex_unlock(&g_ag_lock);
            if (save) ag_known_save(dev->mac);
            if (known || !save || dev->is_gateway || dev->is_local) continue;

            char ndet[192];
            snprintf(ndet, sizeof(ndet), "New MAC %s (%.60s) joined on %s%s",
                     dev->mac, dev->vendor[0] ? dev->vendor : "Unknown", dev->ip,
                     at_start ? " (joined while Ashwire was stopped)" : "");
            notifier_emit(NOTIF_EVT_NEW_MAC, "MEDIUM", "New Unknown Device on LAN",
                          dev->ip, gw_ip, ndet);

            if (!need_dev) continue;
            char hay[200];
            snprintf(hay, sizeof(hay), "%.63s %.63s %.63s", dev->vendor, dev->type, dev->hostname);
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_NEW_DEVICE) continue;
                if (!ag_target_matches(&rules[r], dev->ip)) continue;
                if (rules[r].pattern[0] && !ag_pattern_matches(rules[r].pattern, hay)) continue;
                char det[192];
                snprintf(det, sizeof(det), "New MAC: %s (%.60s)%s%s",
                         dev->mac, dev->vendor[0] ? dev->vendor : "Unknown vendor",
                         ag_mac_key(dev->mac) >> 41 & 1 ? ", random address as phones and laptops use" : "",
                         at_start ? ", joined before Ashwire was started" : "");
                ag_fire_candidate(&rules[r], dev->ip, dev->mac, "", det, gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4C. ARBITER / SIPHON Domain & SNI Gozlemleri (capped recent window to avoid 3.9MB copy/tick) */
    if (need_dom) {
        ArbiterObs *obs = (ArbiterObs *)calloc(1024, sizeof(*obs));
        int on = obs ? arbiter_observations(obs, 1024) : 0;
        for (int o = 0; o < on; o++) {
            if (!obs[o].ip[0] || !obs[o].domain[0] || obs[o].blocked) continue;
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_DOMAIN) continue;
                if (!ag_target_matches(&rules[r], obs[o].ip)) continue;
                if (!rules[r].pattern[0]) continue;
                if (!ag_pattern_matches(rules[r].pattern, obs[o].domain)) continue;
                char mac[MAX_MAC_LEN];
                ag_find_mac(scan, obs[o].ip, mac, sizeof(mac));
                char det[192];
                snprintf(det, sizeof(det), "Domain matched: %.120s (x%lu)",
                         obs[o].domain, obs[o].count);
                ag_fire_candidate(&rules[r], obs[o].ip, mac, obs[o].domain, det,
                                  gw_ip, local_ip, now_mono);
            }
        }
        free(obs);
    }

    /* 4D. SONAR Kritik CVE & Riskli Portlar */
    if (need_cve) {
        static PortScanTargetSummary sums[PS_MAX_TARGETS];
        int sn = portscan_get_all_results(sums, PS_MAX_TARGETS);
        for (int s = 0; s < sn; s++) {
            if (!sums[s].target_ip[0] || !sums[s].scan_complete) continue;
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_SONAR_CVE) continue;
                if (!ag_target_matches(&rules[r], sums[s].target_ip)) continue;
                int hit_cvss = (rules[r].threshold_val > 0.1f &&
                                sums[s].max_cvss >= rules[r].threshold_val);
                int hit_port = 0;
                int matched_port = 0;
                if (!hit_cvss && rules[r].pattern[0] && sums[s].open_count > 0) {
                    PortScanResults full;
                    memset(&full, 0, sizeof(full));
                    if (portscan_get_results(sums[s].target_ip, &full)) {
                        for (int p = 0; p < full.ports_count; p++) {
                            if (full.ports[p].status == PORT_OPEN &&
                                ag_port_in_csv(rules[r].pattern, full.ports[p].port)) {
                                hit_port = 1;
                                matched_port = full.ports[p].port;
                                break;
                            }
                        }
                        portscan_free_results(&full);
                    }
                }
                if (!hit_cvss && !hit_port) continue;
                char mac[MAX_MAC_LEN];
                ag_find_mac(scan, sums[s].target_ip, mac, sizeof(mac));
                char det[192];
                if (hit_cvss)
                    snprintf(det, sizeof(det), "SONAR CVSS %.1f (%d CVE, %d open ports)",
                             sums[s].max_cvss, sums[s].total_vulns_found, sums[s].open_count);
                else
                    snprintf(det, sizeof(det), "SONAR risky open port: %d (%d open ports)",
                             matched_port, sums[s].open_count);
                ag_fire_candidate(&rules[r], sums[s].target_ip, mac, "", det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4E. Canli Trafik Patlamasi (ATLAS hiz olceri) */
    if (need_trf) {
        static AtlasHostRate rates[ATLAS_MAX_RATES];
        int hrn = atlas_get_host_rates(rates, ATLAS_MAX_RATES);
        for (int h = 0; h < hrn; h++) {
            float total_kbps = (rates[h].bps_out + rates[h].bps_in) / 1024.0f;
            if (total_kbps <= 1.0f) continue;
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_TRAFFIC_SPIKE) continue;
                if (!ag_target_matches(&rules[r], rates[h].ip)) continue;
                float lim = rules[r].threshold_val > 10.0f ? rules[r].threshold_val : 2048.0f;
                if (total_kbps < lim) continue;
                char mac[MAX_MAC_LEN];
                ag_find_mac(scan, rates[h].ip, mac, sizeof(mac));
                char det[192];
                snprintf(det, sizeof(det), "Traffic spike: %.0f KB/s (threshold %.0f KB/s, %.0f pkt/s)",
                         total_kbps, lim, rates[h].pps);
                ag_fire_candidate(&rules[r], rates[h].ip, mac, "", det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }
}

/* ===== Olay / Onay / Geri Alma API ===== */
int aegis_get_events(AegisEvent *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = 0;
    /* En yeni ustte */
    for (int i = g_ag_event_n - 1; i >= 0 && n < max_count; i--) {
        out[n++] = g_ag_events[i];
    }
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_approve_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    AegisEvent ev;
    int found = 0;
    int blocked_safe = 0;
    int rule_ttl = 0;

    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_PENDING) {
            unsigned restrictive = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_ARBITER_BLK;
            char mac_chk[MAX_MAC_LEN] = "";
            if (g_ag_events[i].target_mac[0])
                snprintf(mac_chk, sizeof(mac_chk), "%s", g_ag_events[i].target_mac);
            else
                ag_ipmac_lookup_locked(g_ag_events[i].target_ip, mac_chk, sizeof(mac_chk));
            if ((g_ag_events[i].actions & restrictive) &&
                ag_is_protected_locked(g_ag_events[i].target_ip, mac_chk,
                                       g_ag_gw_ip, g_ag_local_ip)) {
                g_ag_events[i].status = AEGIS_EV_BLOCKED_SAFE;
                snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome),
                         "Protected by safelist / gateway / local guard");
                ev = g_ag_events[i];
                blocked_safe = 1;
                break;
            }
            /* Claim atomically; mark outcome="Executing..." so concurrent revert knows it is in-flight */
            g_ag_events[i].status = AEGIS_EV_ACTIVE;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome), "Executing...");
            ev = g_ag_events[i];
            found = 1;
            for (int r = 0; r < g_ag_rule_n; r++) {
                if (g_ag_rules[r].id == ev.rule_id) { rule_ttl = g_ag_rules[r].ttl_sec; break; }
            }
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (blocked_safe) {
        ag_persist_event_sqlite(&ev);
        return 0;
    }
    if (!found) return 0;

    ag_execute_actions_unlocked(&ev);
    if (ev.status == AEGIS_EV_ACTIVE && rule_ttl > 0) {
        ev.expires_ts = time(NULL) + rule_ttl;
    }

    int reverted_in_flight = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id) {
            if (g_ag_events[i].status == AEGIS_EV_REVERTED) {
                /* A concurrent revert won while we were executing: undo what we just applied! */
                reverted_in_flight = 1;
            } else {
                g_ag_events[i] = ev;
                if (ev.status == AEGIS_EV_ACTIVE) g_ag_stat_applied++;
            }
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (reverted_in_flight) {
        char rmsg[128];
        ag_revert_actions_unlocked(&ev, rmsg, sizeof(rmsg));
        return 0;
    }
    ag_persist_event_sqlite(&ev);
    return 1;
}

int aegis_reject_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    int ok = 0;
    AegisEvent snap;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[i].status = AEGIS_EV_REJECTED;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome), "Rejected by analyst");
            snap = g_ag_events[i];
            ok = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (ok) ag_persist_event_sqlite(&snap);
    return ok;
}

int aegis_approve_all_pending(void) {
    int ids[AEGIS_MAX_EVENTS], n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++)
        if (g_ag_events[i].status == AEGIS_EV_PENDING) ids[n++] = g_ag_events[i].id;
    platform_mutex_unlock(&g_ag_lock);
    int done = 0;
    for (int i = 0; i < n; i++) done += aegis_approve_event(ids[i]);
    return done;
}

int aegis_reject_all_pending(void) {
    AegisEvent *snaps = (AegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(*snaps));
    int done = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[i].status = AEGIS_EV_REJECTED;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome), "Rejected in batch");
            if (snaps && done < AEGIS_MAX_EVENTS) snaps[done] = g_ag_events[i];
            done++;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (snaps) {
        for (int i = 0; i < done && i < AEGIS_MAX_EVENTS; i++)
            ag_persist_event_sqlite(&snaps[i]);
        free(snaps);
    }
    return done;
}

int aegis_revert_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    AegisEvent ev;
    int found = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_ACTIVE) {
            ev = g_ag_events[i];
            g_ag_events[i].status = AEGIS_EV_REVERTED;
            g_ag_events[i].expires_ts = 0;
            g_ag_stat_reverted++;
            found = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (!found) return 0;

    char msg[128];
    ag_revert_actions_unlocked(&ev, msg, sizeof(msg));
    AegisEvent snap;
    int has_snap = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id) {
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome),
                     "Reverted: %.105s", msg);
            snap = g_ag_events[i];
            has_snap = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (has_snap) ag_persist_event_sqlite(&snap);
    return 1;
}

int aegis_revert_all_active(void) {
    int ids[AEGIS_MAX_EVENTS], n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++)
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE) ids[n++] = g_ag_events[i].id;
    platform_mutex_unlock(&g_ag_lock);
    int done = 0;
    for (int i = 0; i < n; i++) done += aegis_revert_event(ids[i]);
    return done;
}

void aegis_clear_history(void) {
    if (!g_ag_inited) return;
    platform_mutex_lock(&g_ag_lock);
    int w = 0;
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE ||
            g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[w++] = g_ag_events[i];
        }
    }
    g_ag_event_n = w;
    platform_mutex_unlock(&g_ag_lock);
    if (!demo_is_active() && storage_is_ready())
        storage_clear_aegis_history();
}

int aegis_test_rule_dryrun(int rule_id, const char *sample_ip) {
    if (!g_ag_inited || rule_id <= 0) return 0;
    AegisRule r;
    int found = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) { r = g_ag_rules[i]; found = 1; break; }
    }
    if (!found) {
        platform_mutex_unlock(&g_ag_lock);
        return 0;
    }
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.created_ts   = time(NULL);
    ev.status       = AEGIS_EV_SIMULATED;
    ev.rule_id      = r.id;
    snprintf(ev.rule_name, sizeof(ev.rule_name), "%.63s", r.name);
    ev.trigger      = r.trigger;
    ev.actions      = r.actions;
    ev.rl_down_kbps = r.rl_down_kbps;
    ev.rl_up_kbps   = r.rl_up_kbps;
    snprintf(ev.webhook_url, sizeof(ev.webhook_url), "%.255s", r.webhook_url);
    snprintf(ev.webhook_fmt, sizeof(ev.webhook_fmt), "%.23s", r.webhook_fmt);
    snprintf(ev.target_ip, sizeof(ev.target_ip), "%.45s",
             r.target_ip[0] ? r.target_ip
                            : ((sample_ip && sample_ip[0]) ? sample_ip : "192.168.0.99"));
    if (r.action_domain[0])
        snprintf(ev.domain, sizeof(ev.domain), "%.159s", r.action_domain);
    snprintf(ev.detail, sizeof(ev.detail), "Manual dry-run test (%s)", aegis_trigger_name(r.trigger));
    snprintf(ev.outcome, sizeof(ev.outcome), "Simulation succeeded (no network action)");
    ag_push_event_locked(&ev);
    platform_mutex_unlock(&g_ag_lock);
    return 1;
}

void aegis_get_stats(AegisStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_ag_inited) return;
    platform_mutex_lock(&g_ag_lock);
    out->mode               = g_ag_mode;
    out->rule_count         = g_ag_rule_n;
    out->safelist_count     = g_ag_safe_n;
    out->baseline_ready     = g_ag_base_ready;
    out->baseline_count     = g_ag_base_n;
    out->total_events       = g_ag_event_n;
    out->total_triggers     = g_ag_stat_triggers;
    out->total_auto_applied = g_ag_stat_applied;
    out->total_reverted     = g_ag_stat_reverted;
    out->total_expired      = g_ag_stat_expired;
    snprintf(out->config_path, sizeof(out->config_path), "%s", g_ag_cfg_path);
    for (int i = 0; i < g_ag_rule_n; i++)
        if (g_ag_rules[i].enabled) out->enabled_rules++;
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_PENDING) out->pending_count++;
        else if (g_ag_events[i].status == AEGIS_EV_ACTIVE) {
            out->active_count++;
            if (g_ag_events[i].applied_actions & (AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_ARBITER_BLK))
                out->refcounted_blocks++;
        }
    }
    platform_mutex_unlock(&g_ag_lock);

    pthread_mutex_lock(&g_ag_q_mu);
    out->event_driven_active = (g_ag_worker_live && g_ag_listener_reg) ? 1 : 0;
    out->event_driven_hits   = g_ag_ev_driven_hits;
    out->avg_latency_ms      = (g_ag_ev_driven_hits > 0)
                                   ? (g_ag_ev_latency_sum_ms / (double)g_ag_ev_driven_hits)
                                   : 0.0;
    out->webhook_queued      = g_ag_wh_queued;
    out->webhook_sent        = g_ag_wh_sent;
    out->webhook_failed      = g_ag_wh_failed;
    pthread_mutex_unlock(&g_ag_q_mu);
}

const char *aegis_mode_name(AegisMode m) {
    switch (m) {
    case AEGIS_MODE_OFF:      return "OFF";
    case AEGIS_MODE_DRYRUN:   return "SIMULATE";
    case AEGIS_MODE_APPROVAL: return "ASK ME";
    case AEGIS_MODE_AUTO:     return "AUTO";
    default:                  return "-";
    }
}

const char *aegis_trigger_name(AegisTriggerKind t) {
    switch (t) {
    case AEGIS_TRG_IDS_ALERT:     return "IDS Alert";
    case AEGIS_TRG_NEW_DEVICE:    return "New Device";
    case AEGIS_TRG_DOMAIN:        return "Domain / SNI";
    case AEGIS_TRG_SONAR_CVE:     return "CVE / Port";
    case AEGIS_TRG_TRAFFIC_SPIKE: return "Traffic Spike";
    default:                      return "Unknown";
    }
}

const char *aegis_status_name(AegisEventStatus s) {
    switch (s) {
    case AEGIS_EV_PENDING:      return "PENDING";
    case AEGIS_EV_SIMULATED:    return "SIMULATED";
    case AEGIS_EV_ACTIVE:       return "ACTIVE";
    case AEGIS_EV_REVERTED:     return "REVERTED";
    case AEGIS_EV_EXPIRED:      return "EXPIRED";
    case AEGIS_EV_REJECTED:     return "REJECTED";
    case AEGIS_EV_BLOCKED_SAFE: return "PROTECTED";
    case AEGIS_EV_FAILED:       return "FAILED";
    default:                    return "-";
    }
}

void aegis_demo_seed_state(AegisMode mode,
                           const AegisEvent *events, int ev_n,
                           const AegisSafeEntry *safe, int safe_n,
                           const uint32_t *rule_triggers, int trig_n,
                           uint64_t tot_trig, uint64_t tot_applied,
                           uint64_t tot_reverted, uint64_t tot_expired) {
    if (!g_ag_inited) aegis_init();
    double now_mono = ag_now_mono();
    platform_mutex_lock(&g_ag_lock);
    g_ag_mode = mode;
    if (rule_triggers && trig_n > 0) {
        int n = (trig_n < g_ag_rule_n) ? trig_n : g_ag_rule_n;
        for (int i = 0; i < n; i++) {
            g_ag_rules[i].trigger_count = rule_triggers[i];
            if (rule_triggers[i] > 0) g_ag_rules[i].last_triggered = now_mono - (double)(i * 45 + 12);
        }
    }
    g_ag_safe_n = 0;
    if (safe && safe_n > 0) {
        for (int i = 0; i < safe_n && g_ag_safe_n < AEGIS_MAX_SAFELIST; i++)
            g_ag_safe[g_ag_safe_n++] = safe[i];
    }
    g_ag_event_n = 0;
    g_ag_next_ev_id = 1;
    if (events && ev_n > 0) {
        for (int i = 0; i < ev_n && g_ag_event_n < AEGIS_MAX_EVENTS; i++) {
            g_ag_events[g_ag_event_n] = events[i];
            g_ag_events[g_ag_event_n].id = g_ag_next_ev_id++;
            g_ag_event_n++;
        }
    }
    g_ag_stat_triggers = tot_trig;
    g_ag_stat_applied  = tot_applied;
    g_ag_stat_reverted = tot_reverted;
    g_ag_stat_expired  = tot_expired;
    platform_mutex_unlock(&g_ag_lock);
}
