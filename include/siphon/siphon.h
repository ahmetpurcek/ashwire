/*
 * siphon.h — SIPHON Full Packet Capture Engine (Wireshark-style)
 */
#ifndef SIPHON_H
#define SIPHON_H

#include "platform.h"
#include "arp_scanner.h"

#include <stddef.h>
#include <string.h>

#define MAX_RAW_SIZE    2048
#define MAX_LAYERS      10

/* ===== Arbiter (per-IP per-site bloklama) için yapısal alanlar =====
 * Uygulama katmanında görülen alan adı (domain) bu alanlarda YAPISAL olarak
 * taşınır; böylece hem GUI listeleri hem de arbiter motoru tek bir
 * kaynaktan beslenir. (Eskiden yalnızca info string'ine gömülüyordu.) */
#define MAX_DOMAIN_LEN  256   /* normalize edilmiş alan adı (küçük harf). A name has at most 253; cut, it loses its end, and that says whose it is */
#define DNS_MSG_MAX     320   /* ham DNS başlığı + soru bölümü (sinkhole yanıtı) */

/* Alan adının hangi protokol katmanından çıkarıldığı */
enum {
    DOMAIN_KIND_NONE = 0,
    DOMAIN_KIND_DNS  = 1,   /* DNS sorgu adı (udp/53, tcp/53) */
    DOMAIN_KIND_SNI  = 2,   /* TLS ClientHello SNI (tcp/443, tcp/8443) */
    DOMAIN_KIND_HTTP = 3,   /* HTTP Host başlığı (tcp/80, tcp/8080) */
    DOMAIN_KIND_QUIC = 4    /* QUIC Initial içindeki TLS SNI (udp/443) */
};



typedef enum {
    LAYER_ETHERNET, LAYER_ARP, LAYER_IPV4, LAYER_IPV6,
    LAYER_TCP, LAYER_UDP, LAYER_ICMP,
    LAYER_DNS, LAYER_HTTP, LAYER_TLS, LAYER_DHCP,
    LAYER_MDNS, LAYER_LLMNR, LAYER_NETBIOS, LAYER_SSDP,
    LAYER_NTP, LAYER_SNMP, LAYER_SYSLOG, LAYER_TFTP,
    LAYER_STUN, LAYER_MYSQL, LAYER_POSTGRES, LAYER_REDIS,
    LAYER_MONGODB, LAYER_SSH, LAYER_FTP, LAYER_SMTP,
    LAYER_POP3, LAYER_IMAP, LAYER_RDP, LAYER_VNC,
    LAYER_DATA,
    /* Sprint 3: yeni uygulama katmani dissector'lari */
    LAYER_SMB2, LAYER_KERBEROS, LAYER_MQTT, LAYER_MODBUS,
    LAYER_UNKNOWN
} PduLayerType;

typedef struct {
    PduLayerType type;
    char name[32];
    char summary[256];
    int offset;
    int length;
    char fields[1024];
} PduLayer;

typedef struct {
    double timestamp;
    long long packet_number;
    char src_ip[MAX_IP_LEN];
    char dst_ip[MAX_IP_LEN];
    char src_mac[MAX_MAC_LEN];
    char dst_mac[MAX_MAC_LEN];
    char src_port[8];
    char dst_port[8];
    char protocol[32];
    char flags[32];
    char info[512];
    int length;
    int ttl;
    PduLayer layers[MAX_LAYERS];
    int layer_count;
    unsigned char raw_data[MAX_RAW_SIZE];
    int raw_len;

    /* ---- Yapısal uygulama katmanı alan adı (arbiter) ---- */
    char          app_domain[MAX_DOMAIN_LEN]; /* küçük harf, son nokta kırpılmış */
    unsigned char domain_kind;                /* DOMAIN_KIND_* */
    char          quic_ja4[48];               /* QUIC Initial JA4 (single-pass reassembly handoff) */

    /* ---- TCP başlık alanları (RST enjeksiyonu için) ---- */
    unsigned int  tcp_seq;
    unsigned int  tcp_ack;
    unsigned char tcp_flags;                  /* SYN/ACK/RST/... bit maskesi */

    /* ---- Ham DNS mesajı: başlık + soru bölümü (sinkhole yanıtı üretimi) ---- */
    unsigned char dns_msg[DNS_MSG_MAX];
    int           dns_msg_len;

    /* ---- 802.1Q / 802.1ad (QinQ) VLAN metadata (Sprint 1) ---- */
    int           vlan_count;          /* 0..3 etiket (dis -> ic) */
    unsigned short vlan_tpid[3];       /* 0x8100 / 0x88A8 / 0x9100 */
    unsigned short vlan_tci[3];        /* tam TCI (PCP+DEI+VID) */
    unsigned short vlan_id[3];         /* 12-bit VLAN ID */
} PacketRecord;

/* 13 of the 16 KB are the texts of the layers, and most packets have four of ten. What lies behind
 * layer_count is undefined: cleaning and copying it took a third of the time of a small packet. */
static inline void packet_record_clear(PacketRecord *p) {
    const size_t a = offsetof(PacketRecord, layers), b = offsetof(PacketRecord, layer_count);
    memset(p, 0, a);
    memset((char *)p + b, 0, sizeof(*p) - b);
}
static inline void packet_record_copy(PacketRecord *to, const PacketRecord *from) {
    const size_t a = offsetof(PacketRecord, layers), b = offsetof(PacketRecord, layer_count);
    memcpy(to, from, a + (size_t)from->layer_count * sizeof(from->layers[0]));
    memcpy((char *)to + b, (const char *)from + b, sizeof(*to) - b);
}

typedef struct {
    long long total;      /* 64 bits: a busy link counts 2^31 packets in a few days */
    long long tcp;
    long long udp;
    long long icmp;
    long long arp;
    long long dns;
    long long http;
    long long tls;
    long long dhcp;
    long long mdns;
    unsigned long long pcap_recv;
    unsigned long long pcap_drop;
    unsigned long long pcap_ifdrop;
} FullStats;

/* Is the sensor itself all right? A capture that died looks like a quiet network. */
enum { CAPTURE_OFF = 0, CAPTURE_OK = 1, CAPTURE_LOST = 2 };
typedef struct {
    int       state;            /* CAPTURE_* */
    char      iface[32];
    char      error[160];       /* why it was lost */
    time_t    since;            /* in this state since */
    int       restarts;         /* how often the card was opened again */
    long long last_frame_ts;    /* last packet of another device; 0 = none yet */
    double    drop_pct;         /* lost in the last minute */
    unsigned  rushes;           /* how often several threads had to help */
    double    load_pct;         /* how busy the busiest thread of the inspection was in the last minute */
} CaptureHealth;
void full_monitor_get_health(CaptureHealth *out);

void full_monitor_init(void);
void full_monitor_cleanup(void);
void full_monitor_set_ring_capacity(int cap);
int  full_monitor_get_ring_capacity(void);
int  full_monitor_set_bpf(const char *expr, char *err, size_t err_sz);
void full_monitor_get_bpf(char *out, size_t sz);
int  siphon_export_pcap(const char *path, const PacketRecord *pkts, int count,
                        char *err, size_t err_sz);
/* More cards to listen on next to the main one (networks.h). Takes effect at once. */
#define MORE_CARDS 7
void full_monitor_set_more_cards(const char (*names)[MAX_IFACE_LEN], int n);
typedef struct { char iface[32]; int state; char error[120]; unsigned long long packets; } CardHealth;   /* CAPTURE_* */
int  full_monitor_get_more_cards(CardHealth *out, int max);
void full_monitor_start(const char *iface);
void full_monitor_stop(void);

/* ---- Canlı NIC geçişi ---- */
/* Arayuz adini dogrular ve kaydeder; yakalama calisiyorsa canli gecis yapar.
 * "any" tum arayuzleri dinler. Donus 0 = kabul, -1 = gecersiz/gecis basarisiz. */
int         full_monitor_set_interface(const char *iface);
const char *full_monitor_opened_interface(void);
const char *full_monitor_desired_interface(void);
int  full_monitor_get_mode(void);  /* 0=kapalı, 1=procfs fallback, 2=pcap */
int  full_monitor_is_on(void);      /* started and not stopped; the interface may still be opening */
void full_monitor_clear(void);
/* 1: live packets are not stored for display, because a recording is open. */
void full_monitor_hold_live(int hold);
int  full_monitor_get_packets(PacketRecord *out, int max_count, int offset);
int  full_monitor_get_packet_by_num(long long num, PacketRecord *out);
int  full_monitor_get_filtered(PacketRecord *out, int max_count, const char *filter_proto);
/* Delta cekme: cursor'dan sonra gelen yeni paketleri dondurur (kronolojik).
 * Ring tasarsa en yeni max_count paket doldurulur. cursor giris/cikis olarak
 * kullanilir (son gorulen paket numarasi). */
int  full_monitor_get_new_packets(long long *cursor, PacketRecord *out, int max_count);
/* Ring'deki mevcut paket sayisi (kilitli okuma) */
int  full_monitor_packet_count(void);
/* Ring nesli: full_monitor_clear sonrasi degisir; GUI tam yenileme karari verir */
unsigned full_monitor_generation(void);
void full_monitor_get_stats(FullStats *s);

/* Yardımcı */
const char *svc_name(int port);
const char *ip_proto_name(int proto);

/* ===== ARP Spoof (MITM trafik yakalama) ===== */
void arp_spoof_start(const char *target_ip, const char *gateway_ip, const char *iface);
void arp_spoof_stop(void);
int  arp_spoof_is_running(void);
const char *arp_spoof_get_target(void);

/* Çoklu hedef (tüm ağ) ARP spoof — MITM ile tüm ağı dinle */
void arp_spoof_start_all(const char *gateway_ip, const char *iface);
void arp_spoof_sync_targets(const Device *devices, int count,
                            const char *gateway_ip, const char *local_ip);
int  arp_spoof_get_target_count(void);
/* All their traffic crosses this one machine, and all of them need their true
 * router address back at once when it stops: that bounds the number. */
#define ARP_SPOOF_MAX_TARGETS 256
int  arp_spoof_has_target(const char *ip);   /* 1 = really on the list, not only wanted */
void enable_ip_forward(void);
void disable_ip_forward(void);

/* Tam MITM (full mesh): tek hedef izlerken hedefin tum LAN partnerleriyle
 * trafigini de ele gecir (hedef <-> partner 2 yonlu ARP zehirleme) */
void arp_spoof_sync_partners(const Device *devices, int count,
                             const char *target_ip, const char *local_ip,
                             const char *gateway_ip);
void arp_spoof_set_full_mitm(int enabled);
int  arp_spoof_get_full_mitm(void);
int  arp_spoof_get_partner_count(void);
int  arp_spoof_ip_forward_status(void);
int  arp_spoof_ipv6_forward_status(void);

/* DAI / Client Isolation suphesi: zehirleme sonrasi 5 sn icinde
 * yonlendirilen tekil trafik gorulmediyse 1 olur. */
int  arp_spoof_dai_warning(void);
const char *arp_spoof_dai_warning_text(void);
int  arp_spoof_sent_restore_count(void);

/* IPv6 (NDP) spoof desteği */
void enable_ipv6_forward(void);
void disable_ipv6_forward(void);

/* ===== Tek kare dissect (yalıtılmış birim testi için) ===== */
int  full_monitor_dissect_frame(int datalink_type, const unsigned char *data,
                                int caplen, PacketRecord *out);
int  full_monitor_dissect_frame_sandbox(int datalink_type, const unsigned char *data,
                                        int caplen, PacketRecord *out);
/* Sprint 3: offline PCAP replay icin dissect + ring buffer + pasif kesif +
 * istatistik; aktif mudahale (arbiter/spoof) YAPMAZ. */
int  full_monitor_feed_frame(int datalink_type, const unsigned char *data,
                             int caplen, int orig_len, double ts,
                             PacketRecord *out);

/* ===== PCAP disk kaydı ===== */
int  full_monitor_pcap_record_start(const char *path);
void full_monitor_pcap_record_stop(void);
int  full_monitor_pcap_record_is_active(void);
void full_monitor_pcap_record_path(char *out, int max_len);
unsigned long long full_monitor_pcap_record_bytes(void);

/* ===== SPAN / mirror tespiti ===== */
int  full_monitor_get_foreign_frame_count(void);
int  full_monitor_mirror_suspected(void);
/* Yakalama arayuzunun kendi MAC'i ("aa:bb:cc:dd:ee:ff"), bilinmiyorsa bos */
int  full_monitor_own_mac(char *out, int max_len);

/* ===== Cihaz aktivite takibi ===== */
int  full_monitor_device_active(const char *ip, const char *mac, double window_sec);
/* Son 12 aktivite dilimini virgülle ayrılmış olarak döndürür: "ip|mac|proto,ip|mac|proto,..." */
int  full_monitor_activity_slots(char *out, int max_len);

/* ===== ARP spoof watchdog / son görülme ===== */
double arp_spoof_target_last_seen(const char *ip);

/* ===== Demo modu enjeksiyon & durum ===== */
void full_monitor_demo_inject_frame(const unsigned char *data, int caplen, double ts);
void full_monitor_demo_set_active(int on, const char *iface,
                                  const char *own_mac, const char *own_ip);

#endif /* NETWORK_MONITOR_H */



