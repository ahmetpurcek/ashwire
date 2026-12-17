/*
 * warden_sig.h — Sprint 2: WARDEN gelismis imza / tespit yardimcilari
 *
 *  - Tam payload (16 KB'a kadar) icin Aho-Corasick coklu desen motoru
 *  - HTTP normalizasyonu (URL decode, path normalize, lowercase)
 *  - Harici kural dosyalari (Suricata alt kumesi) + IOC yukleyici
 *  - TLS ClientHello -> JA3 / JA4 / SNI + bilinen kotu JA3 listesi
 *  - C2 beaconing (periyodiklik / varyasyon katsayisi)
 *  - Responder (LLMNR / NBT-NS / mDNS) ve SMB admin share tespiti
 *
 * warden.c'ye ekleme yapar; hicbir mevcut API/davranis kaldirilmaz.
 */
#ifndef WARDENSIG_H
#define WARDENSIG_H

#include <stdint.h>
#include <stddef.h>

/* ---- Aho-Corasick ---- */
#define WARDENSIG_MAX_PATTERNS 512
#define WARDENSIG_MAX_MATCHES  64

typedef struct {
    int tag;    /* >=0: yerlesik imza indeksi, <0: harici kural -(idx+1) */
    int pos;    /* yukteki baslangic ofseti */
    int len;    /* eslesen desen uzunlugu */
} WardensigMatch;

void wardensig_ac_reset(void);
int  wardensig_ac_add(const char *needle, int tag);
int  wardensig_ac_add_ext_rules(void);
int  wardensig_ac_build(void);
int  wardensig_ac_scan_ci(const uint8_t *p, int n,
                          WardensigMatch *out, int max_out);

/* ---- Harici kurallar ---- */
void wardensig_rules_reload(void);
int  wardensig_ext_rule_count(void);
int  wardensig_ext_rule_get(int idx, const char **sig, const char **sev,
                            double *score, int *request_only);
int  wardensig_ext_rule_by_tag(int tag, const char **sig, const char **sev,
                               double *score, int *request_only);

/* ---- HTTP normalizasyonu ---- */
int  wardensig_normalize_http(const uint8_t *in, int n, char *out, int outlen);

/* ---- IOC ---- */
void wardensig_ioc_reload(void);
int  wardensig_ioc_count(void);
int  wardensig_ioc_check_ip(uint32_t ip_be, char *hit, size_t hitlen);
int  wardensig_ioc_check_domain(const char *domain, char *hit, size_t hitlen);
int  wardensig_ioc_check_ja3(const char *ja3, char *hit, size_t hitlen);

/* ---- TLS ---- */
int  wardensig_tls_clienthello(const uint8_t *payload, int len,
                               char *ja3, size_t ja3len,
                               char *ja4, size_t ja4len,
                               char *sni, size_t snilen);
int  wardensig_ja3_known_bad(const char *ja3, const char **name);

/* ---- Beaconing ---- */
void wardensig_beacon_reset(void);
int  wardensig_beacon_observe(uint32_t src_ip, uint32_t dst_ip, uint16_t dport,
                              double ts, char *desc, size_t desclen);

/* ---- Responder + SMB ---- */
void wardensig_responder_reset(void);
int  wardensig_responder_response(uint32_t src_ip, int kind, double ts,
                                  char *desc, size_t desclen);
int  wardensig_smb_admin_share(const uint8_t *payload, int len,
                               char *desc, size_t desclen);

/* ---- Sprint 2.1: reload vs canli tarama kilidi ----
 * ids_ext_rebuild_ac() / rules_reload / ioc_reload cagrilari
 * wardensig_lock() ... wardensig_unlock() ile sarilmali; AC taramasi ve
 * IOC kontrolleri kilidi kendileri alir (ice ic cagri yok). */
void wardensig_lock(void);
void wardensig_unlock(void);

/* ---- Ag sinifi yardimcisi (host-order IP) ---- */
int  wardensig_ip_is_private(uint32_t ip_host);

/* ---- TLS sertifika anomalisi (TLS <= 1.2 Certificate) ----
 * Donus: 0 = anomali yok / ayristirilamadi, >0 = anomali bit maskesi:
 *   bit0 suresi dolmus, bit1 self-signed, bit2 IP-tabanli CN,
 *   bit3 kisa omurlu (<30 gun), bit4 cok yeni (<24 saat),
 *   bit5 rastgele/anlamsiz CN (veya CN+SAN bos) */
int  wardensig_tls_cert_anomaly(const uint8_t *payload, int len,
                                char *desc, size_t desclen);

/* ---- Veri sizdirma (anormal upload / disari hacim) ---- */
void wardensig_exfil_reset(void);
int  wardensig_exfil_observe(uint32_t src_ip, uint32_t dst_ip, int payload_len,
                             double ts, char *desc, size_t desclen);

/* ---- Kerberos AS-REP roasting / Kerberoasting ---- */
void wardensig_kerberos_reset(void);
/* kind: 1 = Kerberoasting (TGS-REQ etype 23 patlamasi),
 *       2 = AS-REP roasting (AS-REP etype 23 patlamasi) */
int  wardensig_kerberos_observe(uint32_t src_ip, uint32_t dst_ip,
                                const uint8_t *payload, int len, double ts,
                                int *kind, char *desc, size_t desclen);

#endif /* WARDENSIG_H */
