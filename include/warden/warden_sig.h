/*
 * warden_sig.h — Sprint 2: WARDEN gelismis imza / tespit yardimcilari
 *
 *  - Tam payload (16 KB'a kadar) icin coklu desen motoru (text_find.h)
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
#include <time.h>

/* ---- Texts of the rules, all at once ---- */
#define WARDENSIG_MAX_PATTERNS 65536
/* Rules whose text is in a packet. An ordinary web request has 250 of the public rules: with room for
 * 256 the rest was never looked at. */
#define WARDENSIG_MAX_MATCHES  4096

typedef struct {
    int tag;    /* >=0: yerlesik imza indeksi, <0: harici kural -(idx+1) */
    int pos;    /* yukteki baslangic ofseti */
    int len;    /* eslesen desen uzunlugu */
} WardensigMatch;

void wardensig_ac_reset(void);
int  wardensig_ac_add(const char *needle, int tag);
int  wardensig_ac_add_bytes(const uint8_t *bytes, int len, int tag);
int  wardensig_ac_add_ext_rules(void);
int  wardensig_ac_build(void);
unsigned wardensig_ac_gen(void);      /* changes with every rule set: older results are void */
int  wardensig_ac_scan_ci(const uint8_t *p, int n,
                          WardensigMatch *out, int max_out);

/* ---- Harici kurallar (Suricata 7 tam baslik + coklu content + hex + flow + flowbits + byte_test/jump + pcre) ---- */
typedef struct {
    uint8_t        proto;              /* 6=TCP, 17=UDP, 1=ICMP, 0=other */
    uint32_t       src_ip;             /* host byte order */
    uint32_t       dst_ip;             /* host byte order */
    uint16_t       src_port;
    uint16_t       dst_port;
    uint8_t        tcp_flags;
    int            is_request;         /* 1 = client->server (to_server), 0 = to_client */
    const uint8_t *payload;
    int            payload_len;
    const char    *tls_sni;            /* optional extracted SNI */
    const char    *dns_query;          /* optional extracted DNS QNAME */
    /* WARDEN v4 Suricata 7 extensions (all optional / zero-default) */
    int            established;        /* >0 = handshake observed, <0 = unestablished, 0 = unknown/legacy */
    const char    *ja3;                /* optional JA3 hash */
    const char    *ja4;                /* optional JA4 fingerprint */
    const char    *tls_cert_subject;   /* optional X.509 subject */
    const char    *tls_cert_issuer;    /* optional X.509 issuer */
    const char    *tls_cert_fp;        /* optional X.509 SHA-256 fingerprint */
    const char    *ssh_hassh;          /* optional SSH HASSH */
    int            is_ipv6;
    const uint8_t *src_ip6;
    const uint8_t *dst_ip6;
} WsPktView;

typedef struct {
    uint32_t sid;
    char     sig[64];
    char     sev[16];
    char     mitre_tactic[32];
    char     mitre_id[16];
    int      proto;
    int      enabled;
    uint64_t hits;
} WsRuleSummary;

void wardensig_rules_reload(void);
int  wardensig_rules_load_file(const char *path);
int  wardensig_rules_parse_line(const char *line);
void wardensig_rules_clear(void);
void wardensig_flowbits_reset(void);
void wardensig_set_virtual_clock(time_t ts);
int  wardensig_ext_rule_count(void);
int  wardensig_ext_rule_skipped_count(void);
int  wardensig_ext_rule_get(int idx, const char **sig, const char **sev,
                            double *score, int *request_only);
int  wardensig_ext_rule_get_meta(int idx, uint32_t *sid,
                                 const char **mitre_tactic,
                                 const char **mitre_id);
/* Full Suricata 7 verification (header + flow + flowbits + dsize/urilen/bsize +
 * all content clauses + byte_test/byte_jump/isdataat + pcre).
 * Returns 1 if rule[idx] strictly matches pv (and is enabled & not flowbits:noalert). */
int  wardensig_ext_rule_match(int idx, const WsPktView *pv);
/* Evaluate meta-buffer / non-anchored rules (tls.sni / dns.query / ja3 / ja4 / pcre-only) */
int  wardensig_ext_rule_scan_meta(const WsPktView *pv, int *out_idxs, int max_out);

/* Rule Management Center API (enable/disable SID, severity override, list, dry-run) */
int  wardensig_ext_rule_list(WsRuleSummary *out, int max, int offset,
                             const char *query, int *total_out);
int  wardensig_ext_rule_set_enabled(uint32_t sid, int enabled);
int  wardensig_ext_rule_set_severity(uint32_t sid, const char *sev);
int  wardensig_ext_rule_test_dryrun(const char *rule_line,
                                    const uint8_t *sample, int sample_len,
                                    uint16_t src_port, uint16_t dst_port,
                                    uint8_t proto, int *matched_out,
                                    char *err_out, size_t err_sz);

/* ---- HTTP normalizasyonu ---- */
int  wardensig_normalize_http(const uint8_t *in, int n, char *out, int outlen);

/* ---- IOC ---- */
void wardensig_ioc_reload(void);
int  wardensig_ioc_count(void);
int  wardensig_ioc_check_ip(uint32_t ip_be, char *hit, size_t hitlen);
int  wardensig_ioc_check_domain(const char *domain, char *hit, size_t hitlen);
int  wardensig_ioc_check_ja3(const char *ja3, char *hit, size_t hitlen);

/* ---- TLS & Full JA4+ / HASSH Family ---- */
int  wardensig_tls_clienthello(const uint8_t *payload, int len,
                               char *ja3, size_t ja3len,
                               char *ja4, size_t ja4len,
                               char *sni, size_t snilen);
int  wardensig_tls_clienthello_ex(const uint8_t *payload, int len, int is_quic,
                                  char *ja3, size_t ja3len,
                                  char *ja4, size_t ja4len,
                                  char *sni, size_t snilen);
int  wardensig_tls_serverhello(const uint8_t *payload, int len,
                               char *ja3s, size_t ja3slen);
int  wardensig_tls_serverhello_ex(const uint8_t *payload, int len, int is_quic,
                                  char *ja3s, size_t ja3slen,
                                  char *ja4s, size_t ja4slen);
int  wardensig_http_ja4h(const uint8_t *payload, int len,
                         char *ja4h, size_t ja4hlen);
int  wardensig_tls_cert_ja4x(const uint8_t *payload, int len,
                             char *ja4x, size_t ja4xlen,
                             char *subject_out, size_t subj_sz,
                             char *issuer_out, size_t iss_sz,
                             char *fp_out, size_t fp_sz);
int  wardensig_ssh_hassh(const uint8_t *payload, int len, int is_server,
                         char *hassh, size_t hasshlen);
int  wardensig_hassh_known_bad(const char *hassh, const char **name);
void wardensig_ja4ssh_reset(void);
int  wardensig_ja4ssh_observe(uint32_t src_ip, uint32_t dst_ip,
                              uint16_t src_port, uint16_t dst_port,
                              int is_client_to_server, int payload_len,
                              int is_ack_only, char *ja4ssh_out, size_t out_sz,
                              char *role_out, size_t role_sz);
int  wardensig_ja3_known_bad(const char *ja3, const char **name);
int  wardensig_ja3s_known_bad(const char *ja3s, const char **name);

/* ---- Beaconing ---- */
void wardensig_beacon_reset(void);

/* ---- Responder + SMB ---- */
void wardensig_responder_reset(void);
/* kind: 0 = LLMNR, 1 = NetBIOS, 2 = mDNS. 1 = this device answers for others, too. */
int  wardensig_name_answer(uint32_t src_ip, int kind, const uint8_t *payload, int len, double ts,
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
int  wardensig_ip_is_private(uint32_t ip_host);      /* private, or in the network set here */
void wardensig_set_home_net(uint32_t base, uint32_t mask);

/* ---- TLS sertifika anomalisi (TLS <= 1.2 Certificate) ----
 * Donus: 0 = anomali yok / ayristirilamadi, >0 = anomali bit maskesi:
 *   bit0 suresi dolmus, bit1 self-signed, bit2 IP-tabanli CN,
 *   bit3 kisa omurlu (<30 gun), bit4 cok yeni (<24 saat),
 *   bit5 rastgele/anlamsiz CN (veya CN+SAN bos) */
int  wardensig_tls_cert_anomaly(const uint8_t *payload, int len,
                                char *desc, size_t desclen);

/* ---- Veri sizdirma (anormal upload / disari hacim) ---- */
void wardensig_exfil_reset(void);
/* Same bookkeeping for the live path, reported every 64 KB sent out:
 * 0 = nothing to do, 1 = *fresh new bytes, 2 = and the transfer is large. */
int  wardensig_exfil_step(uint32_t src_ip, uint32_t dst_ip, int payload_len,
                          double ts, uint64_t *fresh);

/* ---- Kerberos AS-REP roasting / Kerberoasting ---- */
void wardensig_kerberos_reset(void);
/* kind: 1 = Kerberoasting (TGS-REQ etype 23 patlamasi),
 *       2 = AS-REP roasting (AS-REP etype 23 patlamasi) */
int  wardensig_kerberos_observe(uint32_t src_ip, uint32_t dst_ip,
                                const uint8_t *payload, int len, double ts,
                                int *kind, char *desc, size_t desclen);

#endif /* WARDENSIG_H */
