/*
 * passive_discovery.h — Pasif Çoklu Protokol Cihaz Keşfi (Sprint 1)
 *
 * Sıfır paket gönderir: yakalama motoruna gelen ham Ethernet/SLL karelerini
 * dinler; ARP, DHCP (Opt 12/55/60), mDNS, SSDP/UPnP, NBNS, LLMNR, LLDP, CDP
 * ve IPv6 NDP (ICMPv6 135/136) mesajlarını ayrıştırıp cihaz envanterini
 * (hostname, MAC, IPv4/IPv6, işletim sistemi/cihaz tipi, model, servisler,
 * switch bilgisi) zenginleştirir.
 */
#ifndef PASSIVE_DISCOVERY_H
#define PASSIVE_DISCOVERY_H

#include "platform.h"

#define PASSIVE_MAX_HOSTS 4096

/* Datalink tipleri (libpcap sabitleriyle aynı; pcap.h bağımlılığı olmadan) */
#define PD_DLT_EN10MB     1
#define PD_DLT_LINUX_SLL  113
#define PD_DLT_LINUX_SLL2 276

/* Bilgi kaynağı bit maskesi */
#define PD_SRC_ARP   (1u << 0)
#define PD_SRC_DHCP  (1u << 1)
#define PD_SRC_MDNS  (1u << 2)
#define PD_SRC_SSDP  (1u << 3)
#define PD_SRC_NBNS  (1u << 4)
#define PD_SRC_LLMNR (1u << 5)
#define PD_SRC_LLDP  (1u << 6)
#define PD_SRC_CDP   (1u << 7)
#define PD_SRC_NDP   (1u << 8)

typedef struct {
    char ip[MAX_IP_LEN];             /* IPv4 (yoksa boş) */
    char ipv6[MAX_IP_LEN];           /* ilk görülen IPv6 (link-local dahil) */
    char mac[MAX_MAC_LEN];           /* büyük harf; yoksa boş */
    char hostname[MAX_HOSTNAME_LEN];
    char vendor_class[96];           /* DHCP Option 60 */
    char os_hint[24];                /* Apple/iOS, Windows, Android, Linux,
                                        IP Camera, Printer, Switch, Router... */
    char model[96];                  /* SSDP SERVER / mDNS TXT / LLDP sysdesc */
    char services[192];              /* virgülle ayrılmış mDNS/SSDP servisleri */
    char switch_name[96];            /* LLDP sysName / CDP Device ID */
    char switch_port[24];
    char mgmt_ip[MAX_IP_LEN];        /* LLDP/CDP yönetim IPv4 */
    unsigned char dhcp_opt55[64];    /* Parameter Request List (Opt 55) */
    int dhcp_opt55_len;
    unsigned int sources;            /* PD_SRC_* */
    int os_confidence;
    double last_seen;
} PassiveHost;

void passive_discovery_init(void);
void passive_discovery_reset(void);

/* Ham kareyi işler (datalink: PD_DLT_EN10MB / PD_DLT_LINUX_SLL / PD_DLT_LINUX_SLL2). Paket göndermez. */
void passive_discovery_observe_frame(int datalink_type,
                                     const unsigned char *frame, int caplen,
                                     double ts);

/* Hafif arka plan pasif keşif dinleyicisi (SIPHON capture kapalıyken çalışır;
 * root varsa BPF'li AF_PACKET, yoksa unprivileged mDNS/SSDP multicast dinler). */
void passive_discovery_start_listener(const char *iface);
void passive_discovery_set_listener_iface(const char *iface);
void passive_discovery_set_external_capture(int active);
void passive_discovery_stop_listener(void);

/* Thread-safe kopya; kopyalanan kayıt sayısını döndürür. */
int  passive_discovery_snapshot(PassiveHost *out, int max);

/* Active Auto-Profiler hooks: feed UDP mDNS/SSDP/NBNS replies or direct TCP/UPnP hints */
void passive_discovery_observe_udp(uint16_t port, const char *src_ip,
                                   const unsigned char *payload, int len, double ts);
void passive_discovery_inject_hint(const char *ip, const char *mac,
                                   const char *hostname, const char *os_hint,
                                   const char *model, const char *service,
                                   int confidence, double ts);

/* Kaynak maskesini "arp,dhcp,mdns" gibi metne çevirir. */
void passive_discovery_sources_string(unsigned int flags, char *out, int out_len);

#endif /* PASSIVE_DISCOVERY_H */
