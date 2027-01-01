/*
 * arbiter.h — "Arbiter" motoru (per-IP per-site engelleme).
 *
 * Bir cihazin (IP) hangi alan adlarina gittigini YAPISAL olarak izler
 * (DNS/SNI/HTTP/QUIC; siphon dissector'i doldurur) ve secilen
 * (IP, alan adi) ciftleri icin trafigi bloklar:
 *
 *   - SINKHOLE : DNS sorgusuna sahte yanit (0.0.0.0) -> istemci cozemez
 *   - RST      : TCP RST enjekte et -> mevcut/olusan baglanti duser
 *   - BOTH     : ikisi birlikte
 *
 * QUIC (UDP/443) icin DNS ve RST ise yaramaz; istemciyi TCP/TLS'e zorlamak
 * uzere ICMP "port unreachable" enjekte edilir (best-effort).
 *
 * Uygulama, ARP spoof ile MITM konumundayken kurban istemciden/sunucudan
 * gecen kareleri sahtelemek icin raw_inject (AF_PACKET / pcap) kullanir.
 * Test sirasinda gercek kare GONDERILMEZ: raw_inject sink kancasi ile
 * yalnizca kurulan kare dogrulanir.
 */
#ifndef ARBITER_H
#define ARBITER_H

#include <stdatomic.h>
#include "siphon.h"
#include "arbiter_ratelimit.h"

#include <time.h>

#define ARB_MAX_RULES 1024
#define ARB_DOMAIN_LEN MAX_DOMAIN_LEN
#define ARB_IP_LEN     MAX_IP_LEN
#define ARB_OBS_MAX    16384

/* (IP, alan adi) cifti basina saklanan tekil olay sayisi. Sayaç (count) bu
 * degerden buyuk olabilir; yalnizca son CAP olay tutulur, eskiler ring
 * buffer tarafindan sessizce uzerine yazilir. */
#define ARBITER_OBS_EVENT_CAP 64

/* Uygulama modu (kural bazli) */
enum {
    ARB_MODE_SINKHOLE = 1,   /* yalnizca DNS sinkhole */
    ARB_MODE_RST      = 2,   /* yalnizca TCP RST (+QUIC ICMP) */
    ARB_MODE_BOTH     = 3    /* ikisi birlikte */
};

typedef struct {
    char ip[ARB_IP_LEN];        /* hedef cihaz IP ("*" = tum cihazlar) */
    char domain[ARB_DOMAIN_LEN];/* "facebook.com","*.youtube.com","*youtube.com","*youtube*","*" */
    int  mode;                 /* ARB_MODE_* */
    int  enabled;
    unsigned long hits;
    double last_hit;
    int  over_pause;           /* works although blocking is paused (AEGIS) */
} ArbiterRule;

/* Bir gozlemin geldigi yol: hangi dissector alan adini buldu. */
typedef enum {
    ARBITER_OBS_METHOD_DNS = 0,  /* DNS sorgu adi (udp/tcp 53) */
    ARBITER_OBS_METHOD_SNI,      /* TLS ClientHello SNI / HTTP Host */
    ARBITER_OBS_METHOD_QUIC      /* QUIC Initial icindeki SNI (udp/443) */
} ArbiterObsMethod;

/* Tek bir olay kaydi (ring buffer elemani). */
typedef struct {
    time_t           ts;                        /* olayin duvar saati zamani */
    char             resolved_ip[MAX_IP_LEN];   /* olayin hedef IP'si; DNS sorgusunda bos */
    ArbiterObsMethod method;
} ArbiterObsEvent;

/* Per-IP site gozlemi (GUI'de "hangi IP hangi siteye girdi" listesi) */
typedef struct {
    char ip[ARB_IP_LEN];
    char domain[ARB_DOMAIN_LEN];
    unsigned char kind;        /* DOMAIN_KIND_* */
    unsigned long count;
    double last_seen;
    int  blocked;              /* su an aktif kural eşleşiyor mu; olaylar: arbiter_obs_events() */
} ArbiterObs;

typedef struct {
    int    enabled;            /* global ac/kapa */
    int    raw_ready;          /* ham enjeksiyon hazir mi */
    int    scope_count;        /* izleme kapsami (0 = tum ag) */
    unsigned long sinkholed;   /* gonderilen sahte DNS yaniti */
    unsigned long rst_sent;    /* gonderilen TCP RST */
    unsigned long icmp_sent;   /* gonderilen ICMP unreachable */
    unsigned long observed;    /* islenen alan adi gozlemi */
    unsigned long sent_total;  /* toplam enjekte edilen kare */
    /* --- Cekirdek (iptables) deterministik katman --- */
    int    fw_ready;           /* ASHWIRE_SB zinciri + atlamalar aktif mi */
    unsigned long fw_ip_rules; /* aktif IP DROP kurali sayisi */
    unsigned long fw_dns_rules;/* aktif DNS string DROP kurali sayisi */
    unsigned long fw_events;   /* kac kez cekirdek kurali kuruldu */
} ArbiterStats;

/* ---- Yasam dongusu ---- */
void arbiter_init(void);
void arbiter_cleanup(void);

/* ---- Ag baglami (siphon tarafindan beslenir) ---- */
void arbiter_set_iface(const char *iface);      /* ham soketi bu arayuzde acar */
void arbiter_set_own_mac(const unsigned char mac[6]);
void arbiter_fw_sweep(time_t now);             /* called by its own thread; for tests */
int  arbiter_is_gateway_mac(const unsigned char mac[6]);
void arbiter_set_own_ip(const char *ip);
void arbiter_set_gateway_mac(const unsigned char mac[6]);
int  arbiter_raw_ready(void);

/* ---- Global kontrol ---- */
void arbiter_set_enabled(int on);
int  arbiter_is_enabled(void);

/* Sinkhole yanit IP'si (varsayilan "0.0.0.0") */
void arbiter_set_sinkhole_ip(const char *ip);
const char *arbiter_get_sinkhole_ip(void);

/* ---- Izleme kapsami (izleme listesi kopyasi; bos = tum ag) ---- */
void arbiter_set_scope(const char *ips[], int n);
void arbiter_clear_scope(void);
int  arbiter_scope_contains(const char *ip);

/* ---- Kural yonetimi ---- */
int  arbiter_add_rule(const char *ip, const char *domain, int mode);
/* Restart: puts a stored rule back into the table only; arbiter_prime_rules()
 * then resolves the names and fills the firewall (slow, own thread). */
int  arbiter_restore_rule(const char *ip, const char *domain, int mode);
void arbiter_prime_rules(atomic_int *stop);
/* Like arbiter_add_rule(), and in force at once even while blocking is paused. The
 * other rules stay paused. Pausing or resuming by hand ends this for all rules. */
int  arbiter_add_rule_now(const char *ip, const char *domain, int mode);
/* Restart: a stored rule that worked over the pause does so again. 1 = there is one. */
int  arbiter_restore_over_pause(void);
int  arbiter_remove_rule(int index);
void arbiter_clear_rules(void);
int  arbiter_rule_count(void);
int  arbiter_get_rule(int index, ArbiterRule *out);
int  arbiter_find_rule(const char *ip, const char *domain);
int  arbiter_has_host_policy(const char *ip);

/* ---- Eslesme (kural bul; out'a kopyalar) ---- */
int  arbiter_match(const char *ip, const char *domain, ArbiterRule *out);

/* ---- Gozlem + uygulama (siphon her yabanci karede cagirir) ---- */
void arbiter_observe(const PacketRecord *pkt);

/* ---- GUI gozlem listesi ---- */
int  arbiter_observations(ArbiterObs *out, int max);   /* last_hit, last_seen: CLOCK_MONOTONIC */
int  arbiter_observation_count(void);
void arbiter_clear_observations(void);

/* Tek bir (ip, domain) ciftinin saklanan olaylarini EN YENIDEN EN ESKIYE
 * kopyalar. out'a en fazla max_out kayit yazilir.
 *   returned   : events[] icinde sakli toplam olay sayisi (<= CAP). out'a
 *                kopyalanan sayi degil, SAKLANAN sayidir; cagiran taraf
 *                gorunen limiti bununla karsilastirir.
 *   total_hits : o ciftin toplam eslesme sayaci (x72 gibi).
 * Cift bulunamazsa 0, bulunursa 1 dondurur (iki out alani da 0'lanir).
 * Not: arbiter_observations() events[] dizisini KOPYALAMAZ (ozet alanlar). */
int  arbiter_obs_events(const char *ip, const char *domain,
                        ArbiterObsEvent *out, int max_out,
                        int *returned, int *total_hits);
/* Bir gozlemin engelini kaldir: (ip, domain) ile ESLEMEN tum kurallari
 * (wildcard dahil) siler, cekirdek girdilerini temizler, gozlem bayraklarini
 * tazeler. Kaldirilan kural sayisini dondurur. */
int  arbiter_unblock_observed(const char *ip, const char *domain);

/* ---- Istatistik ---- */
void arbiter_get_stats(ArbiterStats *s);

/* ---- Cekirdek (iptables) deterministik bloklama katmani ----------------
 * Reaktif enjeksiyonun forward ile yarisa girmesini (race) ortadan
 * kaldirmak icin, eslesen (kurban, hedef) icin cekirdek seviyesinde DROP
 * kurallari kurulur. Boylece gercek DNS yaniti / TLS akisi asla gecmez.
 */
int  arbiter_fw_init(void);           /* ASHWIRE_SB zinciri + atlamalar */
void arbiter_fw_cleanup(void);        /* atlamalari ve zinciri kaldir */
int  arbiter_fw_block_ip(const char *victim, const char *ip,
                            const char *owner_ip, const char *owner_domain);
int  arbiter_fw_block_dns(const char *victim, const char *domain,
                             const char *owner_ip, const char *owner_domain);
/* Kural eklendigi anda: alan adini kendimiz cozumle + IP/DNS DROP kur. */
void arbiter_fw_prime(const char *owner_ip, const char *domain);
void arbiter_fw_unblock_domain(const char *owner_ip, const char *owner_domain);
void arbiter_fw_clear(void);
int  arbiter_fw_active(void);

/* ---- Test kancasi: gercek ag yerine sink'e yonlendir ---- */
#include "raw_inject.h"
void arbiter_set_test_sink(RawInjectSink fn, void *ud);
void arbiter_set_test_iface_ok(int ok);   /* ham soket yokmus gibi davran */

/* ---- Demo modu tohumlama ---- */
void arbiter_demo_seed_rule(const char *ip, const char *domain, int mode, unsigned long hits);
void arbiter_demo_seed_obs(const char *ip, const char *domain, unsigned char kind,
                           unsigned long count, const char *resolved_ip,
                           ArbiterObsMethod method, int event_samples);
void arbiter_demo_seed_stats(unsigned long sinkholed, unsigned long rst_sent,
                             unsigned long icmp_sent, unsigned long observed,
                             unsigned long fw_events);
void arbiter_demo_bump_hit(int rule_idx, int is_dns, int is_quic);

#endif /* ARBITER_H */
