/*
 * arbiter_backend.h — Sprint 5: ARBITER ek backend katmani.
 *
 * Mevcut iptables (ASHWIRE_SB) kodu korunur. Bu modul:
 *   - native nftables katmanini ekler (nft varsa; yoksa iptables yolu calisir),
 *   - opsiyonel DoH/DoT engelleme kural setini (varsayilan KAPALI) yonetir,
 *   - MikroTik / OPNsense / pfSense / OpenWrt / UniFi icin HTTP/API
 *     surucu iskeleti ve ortak backend arayuzu saglar.
 */
#ifndef ARBITER_BACKEND_H
#define ARBITER_BACKEND_H

#include <stddef.h>
#include <time.h>

typedef enum {
    ARB_BACKEND_AUTO = 0,
    ARB_BACKEND_IPTABLES,
    ARB_BACKEND_NFTABLES,
    ARB_BACKEND_MIKROTIK,
    ARB_BACKEND_OPNSENSE,
    ARB_BACKEND_PFSENSE,
    ARB_BACKEND_OPENWRT,
    ARB_BACKEND_UNIFI
} ArbiterBackendType;

typedef struct {
    ArbiterBackendType type;
    char endpoint[256];      /* or. https://192.168.88.1 */
    char username[96];
    char password[128];
    char token[256];         /* Bearer / API key (varsa) */
    int  tls_verify;         /* 1 = sertifika dogrula (varsayilan) */
    int  timeout_ms;         /* varsayilan 2500 */
} ArbiterBackendConfig;

/* ---- Router / firewall backend arayuzu ---- */
int  arbiter_backend_parse_type(const char *name);
const char *arbiter_backend_type_name(ArbiterBackendType type);
int  arbiter_backend_configure(const ArbiterBackendConfig *cfg);
int  arbiter_backend_configure_env(void);
int  arbiter_backend_active(void);
ArbiterBackendType arbiter_backend_active_type(void);
/* The saved settings, for the admin page. The caller must never send the secrets out. */
void arbiter_backend_get_config(ArbiterBackendConfig *out);
/* What the router said to the blocks sent so far. Reset when another router is set. */
typedef struct { unsigned long ok, failed; time_t last_ok, last_failed; } ArbiterBackendCalls;
void arbiter_backend_get_calls(ArbiterBackendCalls *out);
int  arbiter_backend_block_ip(const char *victim, const char *ip,
                              const char *domain);
int  arbiter_backend_unblock_ip(const char *victim, const char *ip);
void arbiter_backend_cleanup(void);

/* ---- Native nftables Named Sets (IPv4+IPv6 O(1) lookup, timeout support) ---- */
typedef struct {
    int  available;
    int  ready;
    int  named_sets;
    int  v4_elements;
    int  v6_elements;
    int  pair_elements;
    char table_name[32];
} ArbiterNftStatus;

int  arbiter_nft_available(void);
int  arbiter_nft_init(void);
void arbiter_nft_cleanup(void);
int  arbiter_nft_block_ip(const char *victim, const char *ip);
int  arbiter_nft_block_ip_ttl(const char *victim, const char *ip, int ttl_sec);
int  arbiter_nft_unblock_ip(const char *victim, const char *ip);
void arbiter_nft_clear(void);
void arbiter_nft_get_status(ArbiterNftStatus *out);

/* ---- Opsiyonel DoH/DoT engelleme (varsayilan KAPALI) ---- */
void arbiter_doh_block_set(int enable);
int  arbiter_doh_block_get(void);
int  arbiter_doh_block_apply(int enable);

/* ---- Siki input allowlist dogrulamalari ---- */
int  arbiter_validate_ipv4(const char *ip);
int  arbiter_validate_ipv6(const char *ip);
int  arbiter_validate_ip(const char *ip);
int  arbiter_validate_domain(const char *domain);
int  arbiter_validate_iface(const char *iface);
int  arbiter_validate_argv(const char *const argv[]);

#endif /* ARBITER_BACKEND_H */
