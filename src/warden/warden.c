/*
 * warden.c — WARDEN Kural Tabanlı Ağ Saldırı Tespit Sistemi (IDS).
 * full_monitor paketlerini parse eder; eşik tabanlı kurallarla saldırı
 * tespiti yapar. Durum statik dizilerde (malloc yok) tutulur ve tek
 * mutex ile thread-safe çalışır.
 */

#include "device_addr.h"
#include "warden.h"
#include "demo.h"
#include "warden_defrag.h"
#include "warden_verdicts.h"
#include "arp_block.h"
#include "warden_gate.h"
#include "slot_index.h"
#include "warden_slowscan.h"
#include "warden_attempts.h"
#include "warden_logins.h"
#include "warden_web.h"
#include "warden_http.h"
#include "warden_stream.h"
#include "quic_sni.h"
#include "app_config.h"
#include "storage.h"
#include "notifier.h"
#include "warden_sig.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "behavior.h"
#include "atlas.h"
#include "sonar.h"
#include "aegis.h"
#include "arp_scanner.h"
#include <arpa/inet.h>
#include <math.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#ifndef DLT_EN10MB
#define DLT_EN10MB     1
#endif
#ifndef DLT_LINUX_SLL
#define DLT_LINUX_SLL  113
#endif
#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

/* ==================================================================
 *   PAKET PARSE — raw_data üzerinden bağımsız minimal parser
 *   (dissector'a bağımlılık yok, hızlı ve güvenilir)
 *   WARDEN v4: DLT_EN10MB/SLL/SLL2, VLAN/MPLS/PPPoE/GRE/VXLAN/Geneve/
 *   IP-in-IP decapsulation, IPv4 & IPv6 defragmentation, ICMPv6 & DHCPv6.
 * ================================================================== */

typedef struct {
    int      is_ipv4;
    int      is_ipv6;
    int      is_arp;
    int      is_icmp;
    int      is_icmpv6;
    int      is_dhcpv6;
    int      is_tcp;
    int      is_udp;
    int      is_dns;
    int      is_broadcast;
    int      is_multicast;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t  src_ip6[16];
    uint8_t  dst_ip6[16];
    char     src_ip_str[46];
    char     dst_ip_str[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t tcp_seq;
    uint8_t  tcp_flags;
    int      tcp_established;
    int      tunnel_depth;
    int      ip_frag_overlap;
    int      ip_frag_incomplete;
    uint8_t  icmpv6_type;
    uint8_t  ip6_hops;          /* 255 = sent on this link, no router in between */
    uint16_t icmpv6_ra_lifetime;
    uint8_t  icmpv6_target[16];
    uint8_t  dhcpv6_msgtype;
    int      arp_opcode;
    uint8_t  arp_sender_mac[6];
    uint32_t arp_sender_ip;
    uint8_t  src_mac[6];
    uint8_t  dst_mac[6];
    uint32_t arp_target_ip;   /* ARP hedef IP (cerceve byte 38-41) */
    const uint8_t *payload;   /* TCP/UDP L4 yuku (raw_data veya defrag_buf icinde) */
    int      payload_len;

    /* SOC v3: DNS/metadata ayristirma */
    int      dns_is_response;   /* DNS QR bayragi (yanit mi) */
    uint16_t dns_qdcount;       /* soru sayisi */
    uint16_t dns_qtype;         /* ilk sorunun QTYPE degeri (1=A, 16=TXT, 28=AAAA...) */
    uint8_t  dns_rcode;         /* DNS RCODE (0=NOERROR, 3=NXDOMAIN...) */
    char     dns_qname[256];    /* ilk sorunun adi */
    int      dns_qname_len;     /* qname'in tukettigi bayt */
    char     dns_answers[128];  /* Faz 1: cozulmus A/AAAA/CNAME yanitlari */
    uint32_t dns_ans_ips[8];    /* Faz 1: yanittaki IPv4 A kayitlari (host order) */
    int      dns_ans_ip_count;
    uint32_t dns_min_ttl;       /* Faz 1: yanit kayitlarindaki en dusuk TTL */
    int      dns_txt_bytes;     /* Faz 1: TXT/NULL/CNAME yanit bayt toplami */
    uint32_t mdns_ans_ip;       /* mDNS yaniti A-kaydi IP'si */
    char     nbns_name[64];     /* NetBIOS name that the sender registers as its own */
    int      dhcp_op;           /* 1=REQUEST 2=REPLY */
    uint32_t dhcp_yiaddr;       /* kiralanan IP */
    uint8_t  dhcp_chaddr[6];    /* istemci MAC */
    char     dhcp_hostname[64]; /* istemci adi (opsiyon 12) */
    uint8_t  dhcp_msgtype;      /* opsiyon 53: 1=DISCOVER 2=OFFER 3=REQ 5=ACK */
    uint32_t dhcp_server_id;    /* opsiyon 54: sunucu kimligi (0=yok) */
    uint32_t dhcp_router;       /* opsiyon 3: dagitilan ag gecidi (0=yok) */
    uint32_t dhcp_dns;          /* option 6: first name server (0 = none) */
    uint32_t dhcp_relay;        /* the relay it goes through (0 = none) */
    uint16_t vlan;              /* tag of the frame (0 = none) */
    uint32_t http_stream;       /* HTTP/2: which of the exchanges in this connection */
} IdsPktInfo;

static int ids_dns_name(const uint8_t *d, int dlen, int off, char *out, int outlen);
static void ids_decode_nbns(const uint8_t *in, int inlen, char *out, int outlen);
static void ids_ip_to_str(uint32_t ip, char *buf, int len);

static void ids_parse_dns_msg(const uint8_t *pay, int paylen, IdsPktInfo *pi) {
    if (!pay || paylen < 12) return;
    pi->dns_qdcount = (uint16_t)((pay[4] << 8) | pay[5]);
    uint16_t ancount = (uint16_t)((pay[6] << 8) | pay[7]);
    pi->dns_is_response = (pay[2] & 0x80) != 0;
    pi->dns_rcode = pay[3] & 0x0F;
    pi->is_dns = (pi->dns_qdcount > 0 || ancount > 0);
    int off = 12;
    for (int qi = 0; qi < pi->dns_qdcount && qi < 8 && off < paylen; qi++) {
        int q = ids_dns_name(pay, paylen, off,
                             qi == 0 ? pi->dns_qname : NULL,
                             qi == 0 ? (int)sizeof(pi->dns_qname) : 0);
        if (q <= 0) { off = paylen; break; }
        if (qi == 0) {
            pi->dns_qname_len = q;
            if (off + q + 2 <= paylen)
                pi->dns_qtype = (uint16_t)((pay[off + q] << 8) | pay[off + q + 1]);
        }
        off += q + 4; /* QTYPE + QCLASS */
    }
    /* Parse Answer RRs for responses (A, AAAA, CNAME, TXT, NULL) */
    if (pi->dns_is_response && ancount > 0 && off < paylen) {
        size_t au = 0;
        pi->dns_answers[0] = '\0';
        pi->dns_min_ttl = 0xFFFFFFFFu;
        int lim = ancount < 16 ? ancount : 16;
        for (int ai = 0; ai < lim && off < paylen; ai++) {
            int nlen = ids_dns_name(pay, paylen, off, NULL, 0);
            if (nlen <= 0 || off + nlen + 10 > paylen) break;
            off += nlen;
            uint16_t rtype = (uint16_t)((pay[off] << 8) | pay[off + 1]);
            uint32_t ttl   = ((uint32_t)pay[off + 4] << 24) | ((uint32_t)pay[off + 5] << 16) |
                             ((uint32_t)pay[off + 6] << 8)  | (uint32_t)pay[off + 7];
            uint16_t rdlen = (uint16_t)((pay[off + 8] << 8) | pay[off + 9]);
            off += 10;
            if (off + rdlen > paylen) break;
            if (ttl < pi->dns_min_ttl) pi->dns_min_ttl = ttl;
            if (rtype == 1 && rdlen == 4) {
                uint32_t ip = ((uint32_t)pay[off] << 24) | ((uint32_t)pay[off + 1] << 16) |
                              ((uint32_t)pay[off + 2] << 8) | (uint32_t)pay[off + 3];
                if (pi->dns_ans_ip_count < 8)
                    pi->dns_ans_ips[pi->dns_ans_ip_count++] = ip;
                char s[24];
                ids_ip_to_str(ip, s, (int)sizeof(s));
                if (au + strlen(s) + 2 < sizeof(pi->dns_answers)) {
                    int w = snprintf(pi->dns_answers + au, sizeof(pi->dns_answers) - au,
                                     "%s%s", au ? "," : "", s);
                    if (w > 0) au += (size_t)w;
                }
            } else if (rtype == 28 && rdlen == 16) {
                char s6[46];
                if (inet_ntop(AF_INET6, pay + off, s6, sizeof(s6)) &&
                    au + strlen(s6) + 2 < sizeof(pi->dns_answers)) {
                    int w = snprintf(pi->dns_answers + au, sizeof(pi->dns_answers) - au,
                                     "%s%s", au ? "," : "", s6);
                    if (w > 0) au += (size_t)w;
                }
            } else if (rtype == 16 || rtype == 10) {
                /* TXT (16) or NULL (10) response payload size (DNS tunneling signal) */
                pi->dns_txt_bytes += rdlen;
            } else if (rtype == 5) {
                char cn[128] = {0};
                if (ids_dns_name(pay, paylen, off, cn, (int)sizeof(cn)) > 0 && cn[0] &&
                    au + strlen(cn) + 2 < sizeof(pi->dns_answers)) {
                    int w = snprintf(pi->dns_answers + au, sizeof(pi->dns_answers) - au,
                                     "%s%s", au ? "," : "", cn);
                    if (w > 0) au += (size_t)w;
                }
            }
            off += rdlen;
        }
        if (pi->dns_min_ttl == 0xFFFFFFFFu) pi->dns_min_ttl = 0;
    }
}

static inline time_t ids_now_sec(void);

static void ids_parse_pkt_dlt(int dlt, const PacketRecord *pkt,
                              const uint8_t *r, int len,
                              IdsPktInfo *pi,
                              uint8_t *defrag_buf, int defrag_cap) {
    (void)pkt;
    memset(pi, 0, sizeof(*pi));
    if (!r || len < 14) return;

    uint16_t etype = 0;
    int l3off = 0;

    if (dlt == DLT_LINUX_SLL) {
        if (len < 16) return;
        uint16_t halen = (uint16_t)((r[4] << 8) | r[5]);
        if (halen == 6) memcpy(pi->src_mac, r + 6, 6);
        uint16_t pkttype = (uint16_t)((r[0] << 8) | r[1]);
        pi->is_broadcast = (pkttype == 1);
        pi->is_multicast = (pkttype == 2);
        etype = (uint16_t)((r[14] << 8) | r[15]);
        l3off = 16;
    } else if (dlt == DLT_LINUX_SLL2) {
        if (len < 20) return;
        etype = (uint16_t)((r[0] << 8) | r[1]);
        uint8_t pkttype = r[10];
        uint8_t halen = r[11];
        if (halen == 6) memcpy(pi->src_mac, r + 12, 6);
        pi->is_broadcast = (pkttype == 1);
        pi->is_multicast = (pkttype == 2);
        l3off = 20;
    } else {
        /* Default DLT_EN10MB (Ethernet) */
        memcpy(pi->dst_mac, r, 6);
        memcpy(pi->src_mac, r + 6, 6);
        etype = (uint16_t)((r[12] << 8) | r[13]);
        int all_ff = 1;
        for (int i = 0; i < 6; i++) if (r[i] != 0xFF) { all_ff = 0; break; }
        pi->is_broadcast = all_ff;
        pi->is_multicast = (r[0] & 1) && !all_ff;
        l3off = 14;
    }

    /* L2 encapsulation peel: 802.1Q/802.1ad VLAN, MPLS, PPPoE Session */
    for (int v = 0; v < 4; v++) {
        if (etype == 0x8100 || etype == 0x88A8 || etype == 0x9100) {
            if (l3off + 4 > len) return;
            etype = (uint16_t)((r[l3off + 2] << 8) | r[l3off + 3]);
            if (!pi->vlan) pi->vlan = (uint16_t)((r[l3off] << 8 | r[l3off + 1]) & 0x0FFF);
            l3off += 4;
        } else if (etype == 0x8847 || etype == 0x8848) {
            /* MPLS label stack (4 bytes each until BoS bit set) */
            int bos = 0, labels = 0;
            while (!bos && labels < 8 && l3off + 4 <= len) {
                bos = (r[l3off + 2] & 0x01) != 0;
                l3off += 4;
                labels++;
            }
            if (!bos || l3off >= len) return;
            pi->tunnel_depth++;
            uint8_t ver = (uint8_t)(r[l3off] >> 4);
            if (ver == 4) etype = 0x0800;
            else if (ver == 6) etype = 0x86DD;
            else return;
        } else if (etype == 0x8864) {
            /* PPPoE Session: 6B PPPoE + 2B PPP protocol */
            if (l3off + 8 > len) return;
            uint16_t ppp = (uint16_t)((r[l3off + 6] << 8) | r[l3off + 7]);
            l3off += 8;
            pi->tunnel_depth++;
            if (ppp == 0x0021) etype = 0x0800;
            else if (ppp == 0x0057) etype = 0x86DD;
            else return;
        } else {
            break;
        }
    }

    if (etype == 0x0806) {
        /* ARP */
        pi->is_arp = 1;
        if (l3off + 28 > len) return;
        const uint8_t *a = r + l3off;
        pi->arp_opcode = (a[6] << 8) | a[7];
        memcpy(pi->arp_sender_mac, a + 8, 6);
        pi->arp_sender_ip = (uint32_t)a[14] << 24 | (uint32_t)a[15] << 16 |
                            (uint32_t)a[16] << 8 | a[17];
        pi->arp_target_ip = (uint32_t)a[24] << 24 | (uint32_t)a[25] << 16 |
                            (uint32_t)a[26] << 8 | a[27];
        ids_ip_to_str(pi->arp_sender_ip, pi->src_ip_str, (int)sizeof(pi->src_ip_str));
        ids_ip_to_str(pi->arp_target_ip, pi->dst_ip_str, (int)sizeof(pi->dst_ip_str));
        return;
    }

    const uint8_t *cur = r + l3off;
    int cur_len = len - l3off;
    time_t now_ts = ids_now_sec();
    uint8_t proto = 0;
    const uint8_t *l4 = NULL;
    int l4len = 0;

    /* L3 + Tunnel decapsulation loop (IP-in-IP, GRE, VXLAN, Geneve; max 3 layers) */
    for (int layer = 0; layer < 4; layer++) {
        pi->is_ipv4 = 0;
        pi->is_ipv6 = 0;
        proto = 0;
        l4 = NULL;
        l4len = 0;

        if (etype == 0x0800) {
            if (cur_len < 20) return;
            const uint8_t *ip = cur;
            int ihl = (ip[0] & 0x0F) * 4;
            if ((ip[0] >> 4) != 4 || ihl < 20 || ihl > cur_len) return;
            int ip_tot = (ip[2] << 8) | ip[3];
            int ip_len = cur_len;
            if (ip_tot >= ihl && ip_tot < ip_len) ip_len = ip_tot;

            /* IPv4 Defragmentation */
            uint16_t frag_field = (uint16_t)((ip[6] << 8) | ip[7]);
            if (defrag_buf && defrag_cap >= 64 &&
                ((frag_field & 0x2000u) || (frag_field & 0x1FFFu))) {
                int dlen = 0, ovl = 0;
                int drc = warden_defrag_ipv4(ip, ip_len, now_ts,
                                             defrag_buf, defrag_cap, &dlen, &ovl);
                if (ovl) {
                    pi->ip_frag_overlap = 1;
                    pi->is_ipv4 = 1;
                    pi->src_ip = (uint32_t)ip[12] << 24 | (uint32_t)ip[13] << 16 |
                                 (uint32_t)ip[14] << 8 | ip[15];
                    pi->dst_ip = (uint32_t)ip[16] << 24 | (uint32_t)ip[17] << 16 |
                                 (uint32_t)ip[18] << 8 | ip[19];
                    ids_ip_to_str(pi->src_ip, pi->src_ip_str, (int)sizeof(pi->src_ip_str));
                    ids_ip_to_str(pi->dst_ip, pi->dst_ip_str, (int)sizeof(pi->dst_ip_str));
                }
                if (drc == WD_INCOMPLETE || drc == WD_ERROR) {
                    pi->ip_frag_incomplete = 1;
                    return;
                }
                if (drc == WD_REASSEMBLED && dlen >= 20) {
                    ip = defrag_buf;
                    ip_len = dlen;
                    ihl = (ip[0] & 0x0F) * 4;
                    if (ihl < 20 || ihl > ip_len) return;
                }
            }

            if (ihl + 4 > ip_len) return;
            pi->is_ipv4 = 1;
            pi->src_ip = (uint32_t)ip[12] << 24 | (uint32_t)ip[13] << 16 |
                         (uint32_t)ip[14] << 8 | ip[15];
            pi->dst_ip = (uint32_t)ip[16] << 24 | (uint32_t)ip[17] << 16 |
                         (uint32_t)ip[18] << 8 | ip[19];
            ids_ip_to_str(pi->src_ip, pi->src_ip_str, (int)sizeof(pi->src_ip_str));
            ids_ip_to_str(pi->dst_ip, pi->dst_ip_str, (int)sizeof(pi->dst_ip_str));
            proto = ip[9];
            l4 = ip + ihl;
            l4len = ip_len - ihl;
        } else if (etype == 0x86DD) {
            if (cur_len < 40) return;
            const uint8_t *ip6 = cur;
            if ((ip6[0] >> 4) != 6) return;
            int ip6_plen = (ip6[4] << 8) | ip6[5];
            int ip6_len = cur_len;
            if (40 + ip6_plen <= ip6_len) ip6_len = 40 + ip6_plen;

            uint8_t nh = ip6[6];
            int off = 40;
            int reassembled_once = 0;
            for (int ext = 0; ext < 8 && off < ip6_len; ext++) {
                if (nh == 0 || nh == 43 || nh == 60) {
                    if (off + 2 > ip6_len) return;
                    nh = ip6[off];
                    int elen = ((int)ip6[off + 1] + 1) * 8;
                    if (off + elen > ip6_len) return;
                    off += elen;
                } else if (nh == 51) {
                    /* Authentication Header */
                    if (off + 2 > ip6_len) return;
                    nh = ip6[off];
                    int elen = ((int)ip6[off + 1] + 2) * 4;
                    if (off + elen > ip6_len) return;
                    off += elen;
                } else if (nh == 44) {
                    /* IPv6 Fragment Extension Header */
                    if (off + 8 > ip6_len) return;
                    if (defrag_buf && defrag_cap >= 64 && !reassembled_once) {
                        int dlen = 0, ovl = 0;
                        int drc = warden_defrag_ipv6(ip6, ip6_len, off, now_ts,
                                                     defrag_buf, defrag_cap, &dlen, &ovl);
                        if (ovl) {
                            pi->ip_frag_overlap = 1;
                            pi->is_ipv6 = 1;
                            memcpy(pi->src_ip6, ip6 + 8, 16);
                            memcpy(pi->dst_ip6, ip6 + 24, 16);
                            inet_ntop(AF_INET6, pi->src_ip6, pi->src_ip_str, sizeof(pi->src_ip_str));
                            inet_ntop(AF_INET6, pi->dst_ip6, pi->dst_ip_str, sizeof(pi->dst_ip_str));
                        }
                        if (drc == WD_INCOMPLETE || drc == WD_ERROR) {
                            pi->ip_frag_incomplete = 1;
                            return;
                        }
                        if (drc == WD_REASSEMBLED && dlen >= 40) {
                            ip6 = defrag_buf;
                            ip6_len = dlen;
                            nh = ip6[6];
                            off = 40;
                            reassembled_once = 1;
                            continue;
                        }
                    }
                    /* Unfragmented (offset=0, M=0) or defrag unavailable */
                    nh = ip6[off];
                    off += 8;
                } else {
                    break;
                }
            }

            pi->is_ipv6 = 1;
            pi->ip6_hops = ip6[7];
            memcpy(pi->src_ip6, ip6 + 8, 16);
            memcpy(pi->dst_ip6, ip6 + 24, 16);
            inet_ntop(AF_INET6, pi->src_ip6, pi->src_ip_str, sizeof(pi->src_ip_str));
            inet_ntop(AF_INET6, pi->dst_ip6, pi->dst_ip_str, sizeof(pi->dst_ip_str));
            proto = nh;
            l4 = ip6 + off;
            l4len = ip6_len - off;
        } else {
            return;
        }

        /* Check for L3/L4 tunnels (only up to 3 decapsulation layers) */
        if (pi->tunnel_depth < 3) {
            if (proto == 4 && l4len >= 20) {
                /* IPv4-in-IP */
                etype = 0x0800; cur = l4; cur_len = l4len;
                pi->tunnel_depth++;
                continue;
            }
            if (proto == 41 && l4len >= 40) {
                /* IPv6-in-IP */
                etype = 0x86DD; cur = l4; cur_len = l4len;
                pi->tunnel_depth++;
                continue;
            }
            if (proto == 47 && l4len >= 4) {
                /* GRE */
                uint8_t flags = l4[0];
                uint16_t gproto = (uint16_t)((l4[2] << 8) | l4[3]);
                int ghdr = 4 + ((flags & 0x80) ? 4 : 0) +
                               ((flags & 0x20) ? 4 : 0) +
                               ((flags & 0x10) ? 4 : 0);
                if (ghdr < l4len) {
                    const uint8_t *inner = l4 + ghdr;
                    int ilen = l4len - ghdr;
                    if (gproto == 0x0800 || gproto == 0x86DD) {
                        etype = gproto; cur = inner; cur_len = ilen;
                        pi->tunnel_depth++;
                        continue;
                    } else if (gproto == 0x6558 && ilen >= 14) {
                        /* Transparent Ethernet Bridging */
                        uint16_t ie = (uint16_t)((inner[12] << 8) | inner[13]);
                        int ioff = 14;
                        if ((ie == 0x8100 || ie == 0x88A8) && ioff + 4 <= ilen) {
                            ie = (uint16_t)((inner[ioff + 2] << 8) | inner[ioff + 3]);
                            ioff += 4;
                        }
                        if (ie == 0x0800 || ie == 0x86DD) {
                            etype = ie; cur = inner + ioff; cur_len = ilen - ioff;
                            pi->tunnel_depth++;
                            continue;
                        }
                    }
                }
            }
            if (proto == 17 && l4len >= 16) {
                uint16_t udst = (uint16_t)((l4[2] << 8) | l4[3]);
                if (udst == 4789 && l4len >= 8 + 8 + 14 && (l4[8] & 0x08)) {
                    /* VXLAN: 8B UDP + 8B VXLAN + inner Ethernet */
                    const uint8_t *eth = l4 + 16;
                    int elen = l4len - 16;
                    uint16_t ie = (uint16_t)((eth[12] << 8) | eth[13]);
                    int ioff = 14;
                    if ((ie == 0x8100 || ie == 0x88A8) && ioff + 4 <= elen) {
                        ie = (uint16_t)((eth[ioff + 2] << 8) | eth[ioff + 3]);
                        ioff += 4;
                    }
                    if (ie == 0x0800 || ie == 0x86DD) {
                        etype = ie; cur = eth + ioff; cur_len = elen - ioff;
                        pi->tunnel_depth++;
                        continue;
                    }
                } else if (udst == 6081 && l4len >= 16) {
                    /* Geneve: 8B UDP + 8B Geneve + opt_len*4 */
                    int opt_len = (int)(l4[8] & 0x3F) * 4;
                    uint16_t gp = (uint16_t)((l4[10] << 8) | l4[11]);
                    int goff = 16 + opt_len;
                    if (goff < l4len) {
                        const uint8_t *inner = l4 + goff;
                        int ilen = l4len - goff;
                        if (gp == 0x0800 || gp == 0x86DD) {
                            etype = gp; cur = inner; cur_len = ilen;
                            pi->tunnel_depth++;
                            continue;
                        } else if (gp == 0x6558 && ilen >= 14) {
                            uint16_t ie = (uint16_t)((inner[12] << 8) | inner[13]);
                            int ioff = 14;
                            if (ie == 0x0800 || ie == 0x86DD) {
                                etype = ie; cur = inner + ioff; cur_len = ilen - ioff;
                                pi->tunnel_depth++;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        break;
    }

    if (proto == 6 && l4len >= 20) {
        pi->is_tcp = 1;
        pi->src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        pi->dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        pi->tcp_seq  = ((uint32_t)l4[4] << 24) | ((uint32_t)l4[5] << 16) |
                       ((uint32_t)l4[6] << 8)  | (uint32_t)l4[7];
        pi->tcp_flags = l4[13] & 0x3F;
        int doff = (l4[12] >> 4) * 4;
        if (doff >= 20 && l4len > doff) {
            pi->payload = l4 + doff;
            pi->payload_len = l4len - doff;
            /* DNS over TCP (RFC 1035): 2-byte length prefix followed by DNS message */
            if ((pi->dst_port == 53 || pi->src_port == 53) && pi->payload_len >= 14) {
                int dlen = (pi->payload[0] << 8) | pi->payload[1];
                if (dlen >= 12 && dlen + 2 <= pi->payload_len)
                    ids_parse_dns_msg(pi->payload + 2, dlen, pi);
            }
        }
    } else if (proto == 17 && l4len >= 8) {
        pi->is_udp = 1;
        pi->src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        pi->dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        const uint8_t *pay = l4 + 8;
        int paylen = l4len - 8;

        /* DNS (53): 12 baytlık başlık — sorgu VE yanıt (QR + RCODE + QNAME + QTYPE) */
        if ((pi->dst_port == 53 || pi->src_port == 53) && paylen >= 12) {
            ids_parse_dns_msg(pay, paylen, pi);
        }
        /* mDNS (5353): yanıt A-kaydı — soruları atla, C0 işaretçili yanıtı çöz */
        if (pi->dst_port == 5353 && paylen >= 12) {
            pi->dns_qdcount = (uint16_t)((pay[4] << 8) | pay[5]);
            pi->dns_is_response = (pay[2] & 0x80) != 0;
            pi->is_dns = (pi->dns_qdcount > 0);
            int off = 12;
            for (int q = 0; q < pi->dns_qdcount && off < paylen; q++) {
                int n = ids_dns_name(pay, paylen, off,
                                     q == 0 ? pi->dns_qname : NULL,
                                     q == 0 ? (int)sizeof(pi->dns_qname) : 0);
                if (n < 0) { off = paylen; break; }
                off += n + 4;   /* soru: isim + QTYPE + QCLASS */
            }
            if (off + 12 <= paylen && pay[off] == 0xC0) {
                uint16_t rtype = (uint16_t)((pay[off + 2] << 8) | pay[off + 3]);
                uint16_t rdlen = (uint16_t)((pay[off + 10] << 8) | pay[off + 11]);
                if (rtype == 1 && rdlen == 4 && off + 16 <= paylen) {
                    pi->mdns_ans_ip = ((uint32_t)pay[off + 12] << 24) |
                                      ((uint32_t)pay[off + 13] << 16) |
                                      ((uint32_t)pay[off + 14] << 8) | pay[off + 15];
                }
            }
        }
        /* DHCPv4 (67/68): sihirli cookie 0x63825363, opsiyon 12 = hostname */
        if (pi->is_ipv4 && (pi->dst_port == 67 || pi->dst_port == 68) && paylen >= 240) {
            if (pay[236] == 0x63 && pay[237] == 0x82 &&
                pay[238] == 0x53 && pay[239] == 0x63) {
                pi->dhcp_op = pay[0];
                pi->dhcp_yiaddr = ((uint32_t)pay[16] << 24) |
                                  ((uint32_t)pay[17] << 16) |
                                  ((uint32_t)pay[18] << 8) | pay[19];
                pi->dhcp_relay = (uint32_t)pay[24] << 24 | (uint32_t)pay[25] << 16 | (uint32_t)pay[26] << 8 | pay[27];
                memcpy(pi->dhcp_chaddr, pay + 28, 6);
                int o = 240;
                while (o + 1 < paylen) {
                    uint8_t opt = pay[o];
                    if (opt == 255) break;
                    if (opt == 0) { o++; continue; }
                    uint8_t ol = pay[o + 1];
                    if (o + 2 + ol > paylen) break;
                    if (opt == 12 && ol > 0 && ol < (int)sizeof(pi->dhcp_hostname)) {
                        memcpy(pi->dhcp_hostname, pay + o + 2, ol);
                        pi->dhcp_hostname[ol] = '\0';
                    }
                    if (opt == 53 && ol == 1) {
                        pi->dhcp_msgtype = pay[o + 2];
                    } else if (opt == 54 && ol == 4) {
                        pi->dhcp_server_id =
                            ((uint32_t)pay[o + 2] << 24) |
                            ((uint32_t)pay[o + 3] << 16) |
                            ((uint32_t)pay[o + 4] << 8) | pay[o + 5];
                    } else if (opt == 3 && ol >= 4 && !pi->dhcp_router) {
                        pi->dhcp_router =
                            ((uint32_t)pay[o + 2] << 24) |
                            ((uint32_t)pay[o + 3] << 16) |
                            ((uint32_t)pay[o + 4] << 8) | pay[o + 5];
                    }
                    else if (opt == 6 && ol >= 4 && !pi->dhcp_dns)
                        pi->dhcp_dns = (uint32_t)pay[o + 2] << 24 | (uint32_t)pay[o + 3] << 16 |
                                       (uint32_t)pay[o + 4] << 8 | pay[o + 5];
                    o += 2 + ol;
                }
            }
        }
        /* DHCPv6 (546/547): 1-byte msg-type + 3-byte transaction-id */
        if (pi->is_ipv6 && (pi->src_port == 547 || pi->dst_port == 546 ||
                            pi->src_port == 546 || pi->dst_port == 547) &&
            paylen >= 4) {
            pi->is_dhcpv6 = 1;
            pi->dhcpv6_msgtype = pay[0];
        }
        /* NetBIOS: only who registers a name has it. A question holds the name of somebody else, or
         * "*" for "tell me yours"; a group has many members. */
        if (pi->dst_port == 137 && paylen >= 68 && pay[12] == 0x20 && !(pay[2] & 0x80)) {
            const int op = pay[2] >> 3 & 15, kind = (pay[43] - 'A') << 4 | ((pay[44] - 'A') & 15);
            if ((op == 5 || op == 8 || op == 9) && (pay[50] & 0xC0) == 0xC0 && !(pay[62] & 0x80) && (kind == 0 || kind == 0x20))
                ids_decode_nbns(pay + 13, 30, pi->nbns_name, (int)sizeof(pi->nbns_name));
        }
        if (paylen > 0) {
            pi->payload = pay;
            pi->payload_len = paylen;
        }
    } else if (proto == 1 && l4len >= 4) {
        pi->is_icmp = 1;
    } else if (proto == 58 && l4len >= 4) {
        pi->is_icmpv6 = 1;
        pi->icmpv6_type = l4[0];
        if (pi->icmpv6_type == 134 && l4len >= 16) {
            /* ICMPv6 Router Advertisement: router lifetime at offset 6..7 */
            pi->icmpv6_ra_lifetime = (uint16_t)((l4[6] << 8) | l4[7]);
        } else if (pi->icmpv6_type == 136 && l4len >= 24) {
            /* ICMPv6 Neighbor Advertisement: target IPv6 at offset 8..23 */
            memcpy(pi->icmpv6_target, l4 + 8, 16);
        } else if (pi->icmpv6_type == 135 && l4len >= 24) {
            memcpy(pi->icmpv6_target, l4 + 8, 16);
        }
    }
}

static void ids_ip_to_str(uint32_t ip, char *buf, int len) {
    if (devaddr_is_id(ip) && devaddr_text(ip, buf, (size_t)len)) return;
    snprintf(buf, len, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
             (ip >> 8) & 0xFF, ip & 0xFF);
}

/* DNS isim cozucu (Faz 1): RFC 1035 0xC0 sikistirma isaretcilerini en fazla
 * 8 atlamayla dongu korumali cozer. Donus degeri: off noktasindan tuketilen
 * ham tel bayt sayisi (isaretciye gelindiyse 2 bayt dahil). */
static int ids_dns_name(const uint8_t *d, int dlen, int off, char *out, int outlen) {
    if (!d || off < 0 || off >= dlen) return -1;
    int o = off, w = 0, jumped = 0, consumed = 0, jumps = 0;
    int seen_ptrs[8];
    while (o < dlen) {
        uint8_t l = d[o];
        if (l == 0) {
            if (!jumped) consumed = (o - off) + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (o + 1 >= dlen) return -1;
            int ptr = ((int)(l & 0x3F) << 8) | d[o + 1];
            if (ptr >= dlen || ptr == o) return -1;
            for (int j = 0; j < jumps; j++) if (seen_ptrs[j] == ptr) return -1;
            if (jumps >= 8) return -1;
            seen_ptrs[jumps++] = ptr;
            if (!jumped) { consumed = (o - off) + 2; jumped = 1; }
            o = ptr;
            continue;
        }
        if (l & 0xC0) return -1;
        o++;
        if (o + l > dlen) return -1;
        if (out && w > 0 && w + 1 < outlen) out[w++] = '.';
        for (int i = 0; i < l; i++) {
            if (out && w + 1 < outlen) out[w++] = (char)d[o + i];
        }
        o += l;
    }
    if (!jumped && consumed == 0) consumed = o - off;
    if (out && outlen > 0) out[w < outlen ? w : outlen - 1] = '\0';
    return consumed > 0 ? consumed : -1;
}

/* NetBIOS 'A' kodlu ad cozucu: her karakter 2 bayt (nibble+'A').
 * Cozulen bosluk (dolgu) adi keser. */
static void ids_decode_nbns(const uint8_t *in, int inlen, char *out, int outlen) {
    int w = 0;
    for (int i = 0; i + 1 < inlen && w + 1 < outlen; i += 2) {
        char c = (char)(((in[i] - 'A') & 0x0F) << 4) |
                 (char)((in[i + 1] - 'A') & 0x0F);
        if (c == ' ') break;
        out[w++] = c;
    }
    out[w] = '\0';
}

/* ==================================================================
 *   IDS STATE
 * ================================================================== */

IdsAgent g_ids;

static platform_mutex_t g_ids_lock;
static platform_mutex_t g_pkt_lock = PTHREAD_MUTEX_INITIALIZER;
static platform_mutex_t g_sandbox_session_mu = PTHREAD_MUTEX_INITIALIZER;

/* The gate comes first: a live caller never sees the tables of a sandbox. */
static void ids_lock(void) {
    warden_gate_live_enter();
    platform_mutex_lock(&g_ids_lock);
}
static void ids_unlock(void) {
    platform_mutex_unlock(&g_ids_lock);
    warden_gate_live_leave();
}
static int g_ids_initialized = 0;

/* MAC/IP bağlamı (ARP zehirlenmesi + self-origin bastırma için) */
static uint8_t g_local_mac[6];
static uint8_t g_gateway_mac[6];
static _Atomic int      g_gateway_mac_valid = 0;
static _Atomic uint32_t g_gateway_ip = 0;
static _Atomic uint32_t g_local_ip = 0;
static _Atomic int      g_hide_doubtful = 0;      /* IDS_HIDE_DOUBTFUL */
/* The same for those who ask for every packet, without a lock and never half changed: ids_macs_publish() */
static _Atomic uint64_t g_local_mac_now, g_gateway_mac_now, g_gw_known_now[8];
static uint64_t mac48(const uint8_t m[6]) {
    return (uint64_t)m[0] << 40 | (uint64_t)m[1] << 32 | (uint64_t)m[2] << 24 | (uint64_t)m[3] << 16 | (uint64_t)m[4] << 8 | m[5];
}

/* Which MAC addresses may speak for the router. The system's own ARP table is no proof: after an
 * ARP attack it holds the attacker. So the first one is learned, and every other one needs the
 * word of an administrator. A pair of routers has two. Under g_ids_lock. */
#define GW_TRUST_MAX 8
static struct {
    uint8_t  mac[GW_TRUST_MAX][6];
    int      n;
    uint8_t  asked[6];          /* the new one, nobody has decided yet */
    int      state;             /* IDS_GW_* */
    time_t   since;
    uint8_t  refused[6];        /* "that is not my router": not asked again */
    int      has_refused;
} g_gw_trust;

/* After every change, still under g_ids_lock. */
static void ids_macs_publish(void) {
    g_local_mac_now = mac48(g_local_mac);
    g_gateway_mac_now = mac48(g_gateway_mac);
    for (int i = 0; i < GW_TRUST_MAX; i++) g_gw_known_now[i] = i < g_gw_trust.n ? mac48(g_gw_trust.mac[i]) : 0;
}

static int ids_gw_known(const uint8_t mac[6]) {
    const uint64_t m = mac48(mac);
    for (int i = 0; i < GW_TRUST_MAX; i++)
        if (m && g_gw_known_now[i] == m) return 1;
    return 0;
}

static int ids_is_gateway_mac(const uint8_t mac[6]) {
    return mac48(mac) == g_gateway_mac_now || ids_gw_known(mac);
}

/* ==================================================================
 *   SELF-ORIGINATION SUPPRESSION
 *   Kendi ürettiğimiz trafik (otomatik ARP/ping taraması, fallback
 *   sentetik çerçeveler) uyarı gürültüsü yaratmasın; yabancı MAC'ten
 *   gelen çerçeveler bastırılmaz (spoof'lu IP saldırgan olabilir).
 * ================================================================== */

static int ids_mac_zero(const uint8_t mac[6]) {
    for (int i = 0; i < 6; i++)
        if (mac[i] != 0) return 0;
    return 1;
}

/* The packet in hand came in from the network under our own MAC address (siphon/own_frames.c). */
static _Thread_local int t_forged_frame = 0;

static int ids_is_our_mac(const uint8_t mac[6]) {
    return !t_forged_frame && mac48(mac) == g_local_mac_now;
}

static int ids_is_self_originated(const IdsPktInfo *pi) {
    if (t_forged_frame) return 0;
    int have_local_mac = g_local_mac_now != 0;
    if (have_local_mac) {
        if (!ids_mac_zero(pi->src_mac)) {
            /* pcap mode: real frame — our own NIC MAC? */
            if (mac48(pi->src_mac) == g_local_mac_now) return 1;
            if (pi->is_arp && mac48(pi->arp_sender_mac) == g_local_mac_now) return 1;
            /* Foreign MAC: do NOT suppress (preserves ARP poisoning / IP conflict detection) */
            return 0;
        }
        if (pi->is_arp && !ids_mac_zero(pi->arp_sender_mac)) {
            return mac48(pi->arp_sender_mac) == g_local_mac_now;
        }
    }
    /* Fallback when g_local_mac is not yet known or frame has no L2 MAC (DLT_RAW / procfs):
     * check both IPv4 src_ip and ARP sender IP against g_local_ip. */
    if (g_local_ip) {
        if (pi->is_arp && pi->arp_sender_ip == g_local_ip) return 1;
        if (!pi->is_arp && pi->src_ip == g_local_ip) return 1;
    }
    return 0;
}

/* Alert ring buffer (kronolojik, en yeni sonda) */
static IdsGuiAlert g_alert_buf[IDS_MAX_ALERTS];
static int g_alert_count = 0;
/* Sprint 2: canli uyari akisi + monoton uyari numarasi */
static ids_alert_cb_t g_alert_cb = NULL;
static void *g_alert_cb_user = NULL;
static uint64_t g_alert_seq = 0;
static uint64_t g_alert_revision = 0;
static uint64_t g_restored_max_seq = 0;
/* Sprint 3: ek uyari dinleyicileri (flight recorder / kanit PCAP).
 * Mevcut tekli ids_register_alert_cb() API'si aynen korunur; bu dizi
 * yanina eklenen listener'lari tutar, kilit DISINDA cagrilir. */
#define IDS_MAX_ALERT_LISTENERS 8
static ids_alert_cb_t g_alert_listeners[IDS_MAX_ALERT_LISTENERS];
static void *g_alert_listener_users[IDS_MAX_ALERT_LISTENERS];
static int g_alert_listener_count = 0;

/* Faz 4: Virtual clock + isolated sandbox state */
static double       g_ids_virtual_ts     = 0.0;
static int          g_ids_sandbox_mode   = 0;
static IdsGuiAlert *g_ids_sandbox_sink   = NULL;
static int          g_ids_sandbox_cap    = 0;
static int         *g_ids_sandbox_cnt    = NULL;

static inline time_t ids_now_sec(void) {
    return (g_ids_virtual_ts > 0.0) ? (time_t)g_ids_virtual_ts : time(NULL);
}
static inline double ids_now_dbl(void) {
    return (g_ids_virtual_ts > 0.0) ? g_ids_virtual_ts : (double)time(NULL);
}

/* ==================================================================
 *   TRACKER — eşik analizi için akış sayaçları
 * ================================================================== */

typedef struct {
    char     key[96];
    uint32_t count;
    uint32_t unique[64];       /* farklı hedef/port hash'leri */
    int      unique_len;
    /* --- Port alanı için tam farklı-değer sayımı ---
     * unique[64] rapor için ilk 64 örneği tutar; 64'ten fazla farklı port
     * gören tarama doymasın diye sayım 65536 bitlik bitmap'e geçer (Snort
     * sfPortscan / Suricata yöntemi). Bitmap tembel ayrılır; 2-3 porta
     * dokunan normal akış hiç bellek harcamaz. */
    uint8_t *unique_bits;       /* 8192 bayt = 65536 bit (port alani) */
    uint32_t unique_bits_count; /* isaretli bit sayisi = farkli port sayisi */
    int      unique_bits_failed;/* 1 = calloc basarisiz, eski davranisa dus */
    /* --- UZUN UFUK (yavaş / hız sınırlamalı tarama) ---
     * Yukarıdaki count/unique_* KISA pencereyi (IDS_WINDOW_SEC, tumbling)
     * izler ve patlama halindeki taramayı yakalar. Yavaş tarama hiçbir kısa
     * pencereye eşiği dolduracak port bırakmadığı için ayrıca, aktivite
     * boşluğu ile kapanan bir UZUN UFUK izlenir. long_short_hit: kısa
     * pencere aynı ufukta tetiklendiyse uzun ufuk susar (çift rapor yok). */
    uint32_t long_count;
    uint32_t long_unique[64];
    int      long_unique_len;
    uint8_t *long_bits;         /* 65536 bit: port alani icin tam sayim */
    uint32_t long_bits_count;
    int      long_bits_failed;
    int      long_short_hit;
    time_t   long_start;
    time_t   long_last;
    time_t   long_last_alert;
    /* ---  Yatay tarama: özel (RFC1918) / genel hedef ayrımı --- */
    uint32_t private_dst_count;
    uint32_t public_dst_count;
    time_t   window_start;
    time_t   last_alert;
    int      active;
} IdsTracker;

static IdsTracker *g_trackers;
static SlotIndex   g_tracker_ix;

static uint32_t ids_hash_unique(uint32_t a, uint32_t b) {
    return a ^ (b * 2654435761u);
}

/* Port alani (0..65535) bitmap'i: 65536 bit = 8192 bayt. */
#define IDS_UNIQUE_BITS_BYTES 8192u

/* ===== UZUN UFUK AYARLARI ==============================
 * Varsayılanlar header sabitleridir; kalibrasyon kancası bunları değiştirir,
 * motor hiçbir yerde sabiti doğrudan kullanmaz (test gerçek davranışı ölçer). */
static int g_scan_idle_gap   = IDS_SCAN_IDLE_GAP_SEC;
static int g_scan_window_max = IDS_SCAN_LONG_WINDOW_SEC;
static int g_scan_min_span   = IDS_SCAN_MIN_SPAN_SEC;
static int g_scan_long_thr   = IDS_SCAN_LONG_UNIQUE;

void ids_set_scan_window_params(int idle_gap_sec, int max_window_sec,
                                int min_span_sec, int long_unique_thr) {
    ids_lock();
    if (idle_gap_sec    > 0) g_scan_idle_gap   = idle_gap_sec;
    if (max_window_sec  > 0) g_scan_window_max = max_window_sec;
    if (min_span_sec    > 0) g_scan_min_span   = min_span_sec;
    if (long_unique_thr > 0) g_scan_long_thr   = long_unique_thr;
    ids_unlock();
    slowscan_set_params(max_window_sec, long_unique_thr);
}

void ids_get_scan_window_params(int *idle_gap_sec, int *max_window_sec,
                                int *min_span_sec, int *long_unique_thr) {
    if (idle_gap_sec)    *idle_gap_sec    = g_scan_idle_gap;
    if (max_window_sec)  *max_window_sec  = g_scan_window_max;
    if (min_span_sec)    *min_span_sec    = g_scan_min_span;
    if (long_unique_thr) *long_unique_thr = g_scan_long_thr;
}

/* Tracker'i sifirlar; bitmap varsa once SERBEST birakir (yoksa geri
 * donusturulen her tracker bellek sizintisi olurdu). */
static void ids_tracker_clear(IdsTracker *t) {
    if (t->unique_bits) { free(t->unique_bits); t->unique_bits = NULL; }
    /* uzun ufuk bitmap'i de serbest birakilir (yoksa
     * geri donusturulen her tracker bellek sizintisi olurdu). */
    if (t->long_bits) { free(t->long_bits); t->long_bits = NULL; }
    memset(t, 0, sizeof(*t));
}

/* Only looks: never creates an entry. */
static IdsTracker *ids_tracker_peek(const char *key) {
    for (int i = slotidx_first(&g_tracker_ix, slotidx_hash_str(key)); i >= 0; i = slotidx_next(&g_tracker_ix, i))
        if (strcmp(g_trackers[i].key, key) == 0) {
            slotidx_touch(&g_tracker_ix, i);
            return &g_trackers[i];
        }
    return NULL;
}

static IdsTracker *ids_tracker_get(const char *key) {
    char k[sizeof(g_trackers->key)];
    snprintf(k, sizeof(k), "%s", key);
    IdsTracker *t = ids_tracker_peek(k);
    if (t) return t;
    t = &g_trackers[slotidx_take(&g_tracker_ix, slotidx_hash_str(k))];
    ids_tracker_clear(t);
    memcpy(t->key, k, sizeof(k));
    t->active = 1;
    t->window_start = ids_now_sec();
    return t;
}

static void ids_tracker_reset_if_expired(IdsTracker *t) {
    time_t now = ids_now_sec();
    if (now - t->window_start > IDS_WINDOW_SEC) {
        t->count = 0;
        t->unique_len = 0;
        /* Pencere kapandi: port bitmap'i de sifirlanir,
         * yoksa onceki pencerenin portlari yeni pencerede sayili kalir. */
        if (t->unique_bits) {
            memset(t->unique_bits, 0, IDS_UNIQUE_BITS_BYTES);
            t->unique_bits_count = 0;
        }
        t->private_dst_count = 0;
        t->public_dst_count = 0;
        t->window_start = now;
    }
}

static void ids_tracker_bump(IdsTracker *t, uint32_t unique_val) {
    ids_tracker_reset_if_expired(t);
    t->count++;
    if (unique_val != 0 && t->unique_len < 64) {
        int found = 0;
        for (int i = 0; i < t->unique_len; i++) {
            if (t->unique[i] == unique_val) { found = 1; break; }
        }
        if (!found) t->unique[t->unique_len++] = unique_val;
    }
}

/* Ornek dizisinden bitmap'e gecis. Yalnizca 65. farkli
 * port goruldugunde cagrilir; mevcut 64 ornek de bitmap'e islenir ki
 * sayac ilk andan itibaren TAM olsun. */
static int ids_tracker_bits_alloc(IdsTracker *t) {
    if (t->unique_bits) return 1;
    if (t->unique_bits_failed) return 0;
    t->unique_bits = (uint8_t *)calloc(1, IDS_UNIQUE_BITS_BYTES);
    if (!t->unique_bits) { t->unique_bits_failed = 1; return 0; }
    for (int i = 0; i < t->unique_len; i++) {
        uint32_t v = t->unique[i];
        if (v >= 65536u) continue;
        uint8_t bit = (uint8_t)(1u << (v & 7u));
        if (!(t->unique_bits[v >> 3] & bit)) {
            t->unique_bits[v >> 3] |= bit;
            t->unique_bits_count++;
        }
    }
    return 1;
}

static void ids_tracker_bits_add(IdsTracker *t, uint32_t v) {
    if (v >= 65536u) return;
    uint8_t bit = (uint8_t)(1u << (v & 7u));
    if (!(t->unique_bits[v >> 3] & bit)) {
        t->unique_bits[v >> 3] |= bit;
        t->unique_bits_count++;
    }
}

/* Port alanli kurallar bunu kullanir: farkli port sayisi 64'u asinca
 * sayac doyuma ugrar DEGIL, TAM saymaya devam eder. */
static void ids_tracker_bump_port(IdsTracker *t, uint32_t port) {
    ids_tracker_reset_if_expired(t);
    t->count++;
    if (port == 0) return;
    if (t->unique_bits) { ids_tracker_bits_add(t, port); return; }
    if (t->unique_len < 64) {
        for (int i = 0; i < t->unique_len; i++)
            if (t->unique[i] == port) return;
        t->unique[t->unique_len++] = port;
        return;
    }
    if (ids_tracker_bits_alloc(t)) ids_tracker_bits_add(t, port);
}

/* Kural esikleri ve uyari metni icin 'kac FARKLI port goruldu' degeri. */
static uint32_t ids_tracker_unique(const IdsTracker *t) {
    return t->unique_bits ? t->unique_bits_count : (uint32_t)t->unique_len;
}

/* ---- Uzun ufuk (yavaş tarama) yardımcıları ------------
 * Ufuk “aktivite boşluğu” (idle gap) veya azami ömür dolunca kapanıp
 * sıfırdan başlar (Zeek flow timeout / Snort sfPortscan mantığı): kapanış
 * paket sayısına değil ZAMANA bağlıdır. */
static void ids_tracker_long_reset(IdsTracker *t, time_t now) {
    t->long_count = 0;
    t->long_unique_len = 0;
    if (t->long_bits) {
        memset(t->long_bits, 0, IDS_UNIQUE_BITS_BYTES);
        t->long_bits_count = 0;
    }
    t->long_short_hit = 0;
    t->long_start = now;
    t->long_last  = now;
}

static void ids_tracker_long_tick(IdsTracker *t) {
    time_t now = ids_now_sec();
    if (t->long_start == 0 || t->long_last == 0) {
        t->long_start = now;
        t->long_last  = now;
        return;
    }
    if (now - t->long_last > g_scan_idle_gap ||
        now - t->long_start >= g_scan_window_max) {
        ids_tracker_long_reset(t, now);
    }
}

/* 65. farkli degerde ornek dizisinden bitmap'e gecis (kisa penceredeki
 * mantigin aynisi): farkli-port sayaci 64'te DOYUMA UGRAMAZ. */
static int ids_tracker_long_bits_alloc(IdsTracker *t) {
    if (t->long_bits) return 1;
    if (t->long_bits_failed) return 0;
    t->long_bits = (uint8_t *)calloc(1, IDS_UNIQUE_BITS_BYTES);
    if (!t->long_bits) { t->long_bits_failed = 1; return 0; }
    for (int i = 0; i < t->long_unique_len; i++) {
        uint32_t v = t->long_unique[i];
        if (v >= 65536u) continue;
        uint8_t bit = (uint8_t)(1u << (v & 7u));
        if (!(t->long_bits[v >> 3] & bit)) {
            t->long_bits[v >> 3] |= bit;
            t->long_bits_count++;
        }
    }
    return 1;
}

static void ids_tracker_long_bits_add(IdsTracker *t, uint32_t v) {
    if (v >= 65536u) return;
    uint8_t bit = (uint8_t)(1u << (v & 7u));
    if (!(t->long_bits[v >> 3] & bit)) {
        t->long_bits[v >> 3] |= bit;
        t->long_bits_count++;
    }
}

static void ids_tracker_long_bump(IdsTracker *t, uint32_t v) {
    time_t now = ids_now_sec();
    ids_tracker_long_tick(t);
    t->long_count++;
    t->long_last = now;
    if (v == 0) return;
    /* IP hedefli kurallarda (ping sweep / ARP taramasi / yatay tarama)
     * deger 65536'nin uzerindedir; 65536 bitlik bitmap yalnizca PORT alani
     * icindir. Bu kurallarin esikleri <= 24 oldugundan 64 ornek yeterlidir. */
    if (v >= 65536u) {
        if (t->long_unique_len < 64) {
            for (int i = 0; i < t->long_unique_len; i++)
                if (t->long_unique[i] == v) return;
            t->long_unique[t->long_unique_len++] = v;
        }
        return;
    }
    if (t->long_bits) { ids_tracker_long_bits_add(t, v); return; }
    if (t->long_unique_len < 64) {
        for (int i = 0; i < t->long_unique_len; i++)
            if (t->long_unique[i] == v) return;
        t->long_unique[t->long_unique_len++] = v;
        return;
    }
    if (ids_tracker_long_bits_alloc(t)) ids_tracker_long_bits_add(t, v);
}

static uint32_t ids_tracker_long_unique(const IdsTracker *t) {
    return t->long_bits ? t->long_bits_count : (uint32_t)t->long_unique_len;
}

/* Uzun ufuk tarama kapisi — uc kosul BIRLIKTE saglanmali:
 *  1) bu ufukta kisa pencere kurali hic tetiklenmedi (cift rapor yok),
 *  2) yeterince FARKLI deger goruldu (g_scan_long_thr),
 *  3) gozlem suresi min_span'i gecti (tarama gercekten “yavas”). */
static int ids_tracker_long_scan(const IdsTracker *t) {
    if (t->long_short_hit) return 0;
    if (ids_tracker_long_unique(t) < (uint32_t)g_scan_long_thr) return 0;
    if (t->long_last - t->long_start < (time_t)g_scan_min_span) return 0;
    return 1;
}

static int ids_tracker_can_alert(IdsTracker *t) {
    time_t now = ids_now_sec();
    if (now - t->last_alert < IDS_ALERT_COOLDOWN) return 0;
    t->last_alert = now;
    return 1;
}

/* ==================================================================
 *   ALERT ÜRETİMİ
 * ================================================================== */

#define IDS_BUILTIN_RULES 100      /* different names of alerts in WARDEN itself */

#define SCORE_KRITIK 0.95
#define SCORE_YUKSEK 0.75
#define SCORE_ORTA   0.50
#define SCORE_DUSUK  0.25

/* SOC v3: olay korelasyonu + Faz 2: Attack Storyline grafi (ids_raise_alert icinden cagrilir) */
static void ids_incident_update(uint32_t att, uint32_t vic, const char *sig,
                                const char *sev, double score);
static int  ids_is_self_control_plane(uint32_t dst_ip, uint16_t dst_port);
static void ids_check_post_exploit_backdoor(const IdsPktInfo *pi);
static int ids_is_context_row(const char *sig, const char *sev);
static void ids_storyline_correlate_locked(const char *src_ip, const char *dst_ip,
                                           const char *sig, const char *tactic,
                                           const char *mitre_id, const char *sev,
                                           double score, time_t ts);

/* LAN katmanı öne bildirimleri (uygulamaları ids_raise_alert'ten
 * sonraki bölümde) — uyarı üretimi host skorlarını besler. */
static uint32_t ids_sev_points(const char *sev);
static uint32_t ids_sig_flags(const char *sig);
static void ids_host_credit(uint32_t ip, uint32_t points, uint32_t flag);
static void ids_host_victim(uint32_t ip, uint32_t points, uint32_t flag);

/* Findings raised in the last 24 hours. The alert list is short: without this a
 * finding whose row was pushed out would be raised again by every packet. */
#define IDS_RAISED_MAX   32768  /* power of 2 */
#define IDS_RAISED_PROBE 16
#define IDS_RAISED_TTL   86400
typedef struct { uint64_t key; uint64_t src_sig; time_t raised; } IdsRaised;
static IdsRaised g_raised[IDS_RAISED_MAX];

static uint64_t ids_fnv1a_pair(const char *a, const char *b) {
    uint64_t h = 1469598103934665603ULL;
    if (a) for (const char *p = a; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
    h = (h ^ (uint8_t)'|') * 1099511628211ULL;
    if (b) for (const char *p = b; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
    return h;
}

static void ids_raised_forget_locked(const char *sig, const char *src_ip) {
    if (!sig || !sig[0]) return;
    uint64_t tag = ids_fnv1a_pair(sig, src_ip ? src_ip : "");
    uint64_t tag_any = ids_fnv1a_pair(sig, "");
    for (int i = 0; i < IDS_RAISED_MAX; i++) {
        if (g_raised[i].raised &&
            (g_raised[i].src_sig == tag || g_raised[i].src_sig == tag_any)) {
            g_raised[i].raised = 0;
        }
    }
}

/* --- Global uyarı bastırma (dedup) ---
 * Aynı (imza, saldırgan, kurban) üçlüsü IDS_DEDUP_TTL (120 sn) içinde
 * tekrar gelirse bastırılır (tekrarlı akışlar uyarı yağmuruna dönüşmesin).
 * ARP'de src_ip 0 kaldığı için saldırgan/kurban ham çerçevenin
 * sender/target IP'lerinden alınır. */
#define IDS_DEDUP_MAX 4096
#define IDS_DEDUP_TTL 120

typedef struct {
    char     key[96];
    time_t   ts;
} IdsDedupEntry;

static IdsDedupEntry *g_dedup;
static SlotIndex      g_dedup_ix;

static int ids_dedup_find(const char *key) {
    int i = slotidx_first(&g_dedup_ix, slotidx_hash_str(key));
    while (i >= 0 && strcmp(g_dedup[i].key, key) != 0) i = slotidx_next(&g_dedup_ix, i);
    return i;
}

/* 1 döner: yayınla; 0 döner: bastır (suppressed_fps++). */
static int ids_dedup_check(const char *sig, uint32_t att, uint32_t vic) {
    if (!sig) return 1;
    time_t now = ids_now_sec();
    char key[96];
    snprintf(key, sizeof(key), "%s|%u|%u", sig, att, vic);
    int i = ids_dedup_find(key);
    if (i >= 0 && now - g_dedup[i].ts <= IDS_DEDUP_TTL) {
        g_ids.suppressed_fps++;
        return 0;
    }
    /* Not moved up when repeated: the entry whose time ran out first goes first. */
    if (i >= 0) slotidx_touch(&g_dedup_ix, i);
    else i = slotidx_take(&g_dedup_ix, slotidx_hash_str(key));
    memcpy(g_dedup[i].key, key, sizeof(key));
    g_dedup[i].ts = now;
    return 1;
}

/* ---  Kanıt bitlerinden risk skoru (0-100) --- */
static uint8_t ids_calc_confidence(uint8_t ev, const char *sev) {
    int c = 0;
    if (ev & IDS_EV_THRESHOLD_MET)  c += 30;
    if (ev & IDS_EV_HANDSHAKE_SEEN) c += 20;
    if (ev & IDS_EV_REPEATED)       c += 15;
    if (ev & IDS_EV_MULTI_PORT)     c += 10;
    if (ev & IDS_EV_PAYLOAD_MATCH)  c += 15;
    if (ev & IDS_EV_EXTERNAL_SRC)   c += 10;
    if (ev & IDS_EV_KNOWN_BAD_PORT) c += 20;
    if (ev & IDS_EV_CONCLUSIVE)     c += 70;
    if (c > 100) c = 100;
    /* KRITIK şiddeti en az 50 güven ister: ciddi uyarı asla "emin değilim"
     * etiketiyle sulandırılmasın. */
    if (ash_sev_parse(sev) == ASH_SEV_CRITICAL && c < 50) c = 50;
    return (uint8_t)c;
}

/* Many ports in a few seconds. Programs with many partners reach a dozen; fifty is a scanner. */
static uint8_t ids_scan_evidence(int ports) {
    return IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED | (ports >= 50 ? IDS_EV_CONCLUSIVE : 0);
}

/* Şiddeti bir kademe düşür (düşük güven uyarısı için) */
static const char *ids_sev_downgrade(const char *sev) {
    switch (ash_sev_parse(sev)) {
    case ASH_SEV_CRITICAL: return "HIGH";
    case ASH_SEV_HIGH:     return "MEDIUM";
    case ASH_SEV_MEDIUM:   return "LOW";
    default:               return sev ? ash_sev_canonical(ash_sev_parse(sev)) : "LOW";
    }
}

/* ==================================================================
 *  NDR Faz 1: Direction Classification & MITRE ATT&CK Mapping
 * ================================================================== */

const char *ids_direction_name(uint8_t dir) {
    switch (dir) {
        case IDS_DIR_INBOUND:  return "INBOUND";
        case IDS_DIR_OUTBOUND: return "OUTBOUND";
        case IDS_DIR_LATERAL:  return "LATERAL";
        default:               return "UNKNOWN";
    }
}

static int ids_ip_host_is_internal(uint32_t ip_host) {
    if (ip_host == 0) return 0;
    if (devaddr_is_id(ip_host)) return devaddr_id_inside(ip_host);
    if (wardensig_ip_is_private(ip_host)) return 1;
    /* Link-local 169.254.0.0/16 & CGNAT 100.64.0.0/10 & loopback 127.0.0.0/8 */
    uint8_t a = (uint8_t)(ip_host >> 24);
    uint8_t b = (uint8_t)((ip_host >> 16) & 0xFF);
    if (a == 127) return 1;
    if (a == 169 && b == 254) return 1;
    if (a == 100 && (b >= 64 && b <= 127)) return 1;
    return 0;
}

static uint8_t ids_classify_direction_u32(uint32_t src_host, uint32_t dst_host, int is_arp) {
    if (is_arp) return IDS_DIR_LATERAL;
    if (src_host == 0 || dst_host == 0) return IDS_DIR_UNKNOWN;
    int s_in = ids_ip_host_is_internal(src_host);
    int d_in = ids_ip_host_is_internal(dst_host);
    if (s_in && d_in)   return IDS_DIR_LATERAL;
    if (!s_in && d_in)  return IDS_DIR_INBOUND;
    if (s_in && !d_in)  return IDS_DIR_OUTBOUND;
    return IDS_DIR_UNKNOWN;
}

uint8_t ids_classify_direction_str(const char *src_ip, const char *dst_ip) {
    if (!src_ip || !dst_ip) return IDS_DIR_UNKNOWN;
    return ids_classify_direction_u32(devaddr_parse(src_ip), devaddr_parse(dst_ip), 0);
}

void ids_lookup_mitre(const char *sig_name, char *tactic_out, size_t tsz,
                      char *id_out, size_t isz) {
    if (tactic_out && tsz) tactic_out[0] = '\0';
    if (id_out && isz) id_out[0] = '\0';
    if (!sig_name || !sig_name[0]) return;

    /* ATT&CK v19. The first match counts. What has no technique there gets none. */
    static const struct { const char *kw; const char *tactic; const char *id; } map[] = {
        { "SMB Lateral", "Lateral Movement", "T1021.002" },
        { "Kerberoast", "Credential Access", "T1558.003" },
        { "AS-REP", "Credential Access", "T1558.004" },
        { "LLMNR", "Credential Access", "T1557.001" },
        { "NBT-NS", "Credential Access", "T1557.001" },
        { "mDNS Poison", "Credential Access", "T1557.001" },
        { "ARP Spoof", "Credential Access", "T1557.002" },
        { "ARP IP", "Credential Access", "T1557.002" },
        { "Gateway MAC", "Credential Access", "T1557.002" },
        { "IP-MAC Binding", "Credential Access", "T1557.002" },
        { "Sensor MAC", "Credential Access", "T1557.002" },
        { "Router Adv", "Credential Access", "T1557" },
        { "NDP", "Credential Access", "T1557" },
        { "Second DHCP", "", "" },
        { "DHCP", "Credential Access", "T1557.003" },
        { "Fragment Overlap", "Stealth", "" },
        { "Segment Overlap", "Stealth", "" },
        { "Agent Identity", "Stealth", "T1036" },
        { "Agent Stopped", "Defense Impairment", "T1685" },
        { "Fast-Flux", "Command and Control", "T1568.001" },
        { "HASSH", "Command and Control", "T1071" },
        { "JA4SSH", "Command and Control", "T1572" },
        { "DNS-over-HTTPS", "Command and Control", "T1071.004" },
        { "Cleartext", "Credential Access", "T1040" },
        { "Credential", "Credential Access", "T1040" },
        { "Brute", "Credential Access", "T1110" },
        { "Password Guess", "Initial Access", "T1078" },
        { "Beaconing", "Command and Control", "T1071.001" },
        { "DGA", "Command and Control", "T1568.002" },
        { "DNS Tunnel", "Command and Control", "T1071.004" },
        { "JA3", "Command and Control", "T1071.001" },
        { "Tor Exit", "Command and Control", "T1090.003" },
        { "Threat Intel", "Command and Control", "T1071" },
        { "IOC Match", "Command and Control", "T1071" },
        { "TLS Cert", "Command and Control", "T1573" },
        { "Exfiltration", "Exfiltration", "T1041" },
        { "ARP Network", "Discovery", "T1018" },
        { "Ping Sweep", "Discovery", "T1018" },
        { "Port Scan", "Discovery", "T1046" },
        { "SYN Scan", "Discovery", "T1046" },
        { "FIN Scan", "Discovery", "T1046" },
        { "Stealth Scan", "Discovery", "T1046" },
        { "Xmas", "Discovery", "T1046" },
        { "Bogus TCP", "Discovery", "T1046" },
        { "NULL Scan", "Discovery", "T1046" },
        { "Web Scanner", "Reconnaissance", "T1595.002" },
        { "SQL", "Initial Access", "T1190" },
        { "XSS", "Initial Access", "T1190" },
        { "Request Smuggling", "Initial Access", "T1190" },
        { "Web Port", "Command and Control", "T1571" },
        { "Path Traversal", "Initial Access", "T1190" },
        { "Shellshock", "Initial Access", "T1190" },
        { "PHP", "Initial Access", "T1190" },
        { "Log4", "Initial Access", "T1190" },
        { "File Access", "Collection", "T1005" },
        { "Command Exec", "Execution", "T1059" },
        { "Command Inj", "Execution", "T1059" },
        { "Code Injection", "Execution", "T1059" },
        { "PowerShell", "Execution", "T1059.001" },
        { "Windows Command", "Execution", "T1059.003" },
        { "Shell Access", "Execution", "T1059.004" },
        { "Root Shell", "Execution", "T1059.004" },
        { "Reverse Shell", "Execution", "T1059.004" },
        { "Payload Download", "Command and Control", "T1105" },
        { "Shellcode", "Execution", "T1203" },
        { "Backdoor Port", "Command and Control", "T1571" },
        { "Meterpreter", "Command and Control", "T1071" },
        { "Header Flood", "Impact", "T1499" },
        { "Decompression Bomb", "Impact", "T1499" },
        { "Flood", "Impact", "T1498" },
        { "Broadcast", "Impact", "T1498" },
    };
    for (unsigned i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (strcasestr(sig_name, map[i].kw)) {
            if (tactic_out && tsz) snprintf(tactic_out, tsz, "%s", map[i].tactic);
            if (id_out && isz) snprintf(id_out, isz, "%s", map[i].id);
            return;
        }
    }
}

/* Alerts stored before, rules and sensors written before v19: "Defense Evasion" became two
 * tactics, and it was also what this program said when it knew nothing (with T1071). */
static void ids_mitre_current(const char *sig, char *tactic, size_t tsz, char *id, size_t isz) {
    if (strcasecmp(tactic, "Defense Evasion") != 0 && strcasecmp(tactic, "TA0005") != 0) return;
    if (!strncmp(id, "T1562", 5)) { snprintf(tactic, tsz, "Defense Impairment"); snprintf(id, isz, "T1685"); }
    else if (!strcmp(id, "T1071")) ids_lookup_mitre(sig, tactic, tsz, id, isz);
    else snprintf(tactic, tsz, "Stealth");
}

static __thread char g_ext_mitre_tactic[32];
static __thread char g_ext_mitre_id[16];

/* ==================================================================
 *  NDR Faz 3: Persistent FP Suppression + SONAR -> WARDEN Risk Boost
 * ================================================================== */
#define IDS_MAX_SUPPRESS 512
static IdsSuppressRule g_suppress[IDS_MAX_SUPPRESS];
static int             g_suppress_n = 0;

static int ids_suppress_host_match(const char *ip, const char *rule_ip) {
    if (!rule_ip || !rule_ip[0]) return 1;
    if (!ip || !ip[0]) return 0;
    const char *slash = strchr(rule_ip, '/');
    if (!slash) return strcmp(ip, rule_ip) == 0;
    /* CIDR match (IPv4 a.b.c.d/p or IPv6 via devaddr_net_parse) */
    unsigned a, b, c, d, pfx;
    if (sscanf(rule_ip, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &pfx) == 5 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255 && pfx <= 32) {
        struct in_addr ia;
        if (inet_pton(AF_INET, ip, &ia) != 1) return 0;
        uint32_t iph = ntohl(ia.s_addr);
        uint32_t net = (a << 24) | (b << 16) | (c << 8) | d;
        uint32_t mask = (pfx == 0) ? 0u : (~0u << (32u - pfx));
        return (iph & mask) == (net & mask);
    }
    struct in6_addr a6;
    DevAddrNet net6;
    if (inet_pton(AF_INET6, ip, &a6) == 1 && devaddr_net_parse(rule_ip, &net6)) {
        return devaddr_net_has(&net6, a6.s6_addr);
    }
    return 0;
}

void ids_writer_flush(void);
static void ids_infra_note(const IdsPktInfo *pi);
static void ids_infra_load(void);
static void ids_infra_forget(void);
static void ids_infra_save(void);
void ids_suppress_reload(void) {
    StorageSuppression *tmp = NULL;
    int n = 0;
    if (storage_is_ready()) {
        tmp = (StorageSuppression *)calloc(IDS_MAX_SUPPRESS, sizeof(*tmp));
        if (tmp) n = storage_load_suppressions(tmp, IDS_MAX_SUPPRESS);
    }
    ids_lock();
    g_suppress_n = 0;
    for (int i = 0; i < n && g_suppress_n < IDS_MAX_SUPPRESS; i++) {
        IdsSuppressRule *r = &g_suppress[g_suppress_n++];
        r->id = tmp[i].id;
        snprintf(r->sig_pattern, sizeof(r->sig_pattern), "%.63s", tmp[i].sig_pattern);
        snprintf(r->host_ip, sizeof(r->host_ip), "%.45s", tmp[i].host_ip);
        snprintf(r->extra, sizeof(r->extra), "%.63s", tmp[i].extra);
        snprintf(r->reason, sizeof(r->reason), "%.95s", tmp[i].reason);
        r->created_at = tmp[i].created_at;
        r->expires_at = tmp[i].expires_at;
    }
    ids_unlock();
    free(tmp);
}

static int ids_is_suppressed_locked(const char *sig_name, const char *src_ip,
                                    const char *dst_ip, const char *desc) {
    time_t now = time(NULL);
    for (int i = 0; i < g_suppress_n; i++) {
        const IdsSuppressRule *r = &g_suppress[i];
        /* Defense-in-depth: never allow an all-empty rule to blind the entire IDS */
        if (!r->sig_pattern[0] && !r->host_ip[0] && !r->extra[0])
            continue;
        if (r->expires_at > 0 && now >= r->expires_at)
            continue;
        if (r->sig_pattern[0] && (!sig_name || !strcasestr(sig_name, r->sig_pattern)))
            continue;
        if (r->host_ip[0] &&
            !ids_suppress_host_match(src_ip, r->host_ip) &&
            !ids_suppress_host_match(dst_ip, r->host_ip))
            continue;
        if (r->extra[0] && (!desc || !strcasestr(desc, r->extra)))
            continue;
        return 1;
    }
    return 0;
}

int ids_is_suppressed(const char *sig_name, const char *src_ip,
                      const char *dst_ip, const char *desc) {
    ids_lock();
    int hit = ids_is_suppressed_locked(sig_name, src_ip, dst_ip, desc);
    ids_unlock();
    return hit;
}

static void ids_story_status_changed_locked(const IdsGuiAlert *a, int before);
static void ids_story_forget_locked(const IdsGuiAlert *a);

long long ids_suppress_add_ttl(const char *sig_pattern, const char *host_ip,
                               const char *extra, const char *reason,
                               int ttl_sec) {
    ids_writer_flush();
    if ((!sig_pattern || !sig_pattern[0]) &&
        (!host_ip || !host_ip[0]) &&
        (!extra || !extra[0]))
        return -1;
    /* Reject overly broad /0 CIDR wildcards that would blind all hosts */
    if (host_ip && host_ip[0]) {
        const char *sl = strchr(host_ip, '/');
        if (sl && atoi(sl + 1) <= 0) return -1;
    }

    ids_lock();
    if (g_suppress_n >= IDS_MAX_SUPPRESS) {
        ids_unlock();
        return -1;
    }
    ids_unlock();

    time_t now = time(NULL);
    time_t exp = (ttl_sec > 0) ? (now + (time_t)ttl_sec) : 0;
    long long id = storage_is_ready()
                       ? storage_add_suppression_ttl(sig_pattern, host_ip, extra, reason, exp)
                       : (long long)(now & 0x7FFFFFFF);
    if (id <= 0) return -1;

    IdsGuiAlert *retro = (IdsGuiAlert *)calloc(IDS_MAX_ALERTS, sizeof(*retro));
    int retro_n = 0;

    ids_lock();
    if (g_suppress_n < IDS_MAX_SUPPRESS) {
        IdsSuppressRule *r = &g_suppress[g_suppress_n++];
        memset(r, 0, sizeof(*r));
        r->id = id;
        if (sig_pattern) snprintf(r->sig_pattern, sizeof(r->sig_pattern), "%.63s", sig_pattern);
        if (host_ip) snprintf(r->host_ip, sizeof(r->host_ip), "%.45s", host_ip);
        if (extra) snprintf(r->extra, sizeof(r->extra), "%.63s", extra);
        if (reason) snprintf(r->reason, sizeof(r->reason), "%.95s", reason);
        r->created_at = now;
        r->expires_at = exp;
        id = r->id;

        /* Retroactively mark matching open alerts as FALSEPOS */
        for (int i = 0; i < g_alert_count; i++) {
            IdsGuiAlert *a = &g_alert_buf[i];
            if (a->status == IDS_ALERT_STATUS_FALSEPOS ||
                a->status == IDS_ALERT_STATUS_RESOLVED)
                continue;
            if (ids_is_suppressed_locked(a->sig_name, a->src_ip, a->dst_ip, a->description)) {
                int before = a->status;
                a->status = IDS_ALERT_STATUS_FALSEPOS;
                ids_story_status_changed_locked(a, before);
                if (retro && retro_n < IDS_MAX_ALERTS) retro[retro_n++] = *a;
            }
        }
        g_alert_revision++;
    } else {
        ids_unlock();
        if (storage_is_ready()) storage_delete_suppression(id);
        free(retro);
        return -1;
    }
    ids_unlock();

    for (int i = 0; i < retro_n; i++) {
        if (storage_is_ready()) {
            if (retro[i].db_id > 0)
                storage_update_alert_triage_by_id(retro[i].db_id, retro[i].status, retro[i].note);
            else
                storage_update_alert_triage_ex(retro[i].sig_name, retro[i].src_ip, retro[i].dst_ip,
                                               retro[i].status, retro[i].note);
        }
        aegis_on_alert_falsepos(retro[i].alert_seq);
    }
    free(retro);
    return id;
}

long long ids_suppress_add(const char *sig_pattern, const char *host_ip,
                           const char *extra, const char *reason) {
    return ids_suppress_add_ttl(sig_pattern, host_ip, extra, reason, 0);
}

int ids_suppress_remove(long long id) {
    if (storage_is_ready()) storage_delete_suppression(id);
    int removed = 0;
    ids_lock();
    for (int i = 0; i < g_suppress_n; i++) {
        if (g_suppress[i].id == id) {
            memmove(&g_suppress[i], &g_suppress[i + 1],
                    (size_t)(g_suppress_n - 1 - i) * sizeof(IdsSuppressRule));
            g_suppress_n--;
            removed = 1;
            g_alert_revision++;
            break;
        }
    }
    ids_unlock();
    return removed ? 0 : -1;
}

int ids_suppress_list(IdsSuppressRule *out, int max) {
    if (!out || max <= 0) return 0;
    ids_lock();
    int n = g_suppress_n < max ? g_suppress_n : max;
    for (int i = 0; i < n; i++) out[i] = g_suppress[i];
    ids_unlock();
    return n;
}

int ids_suppress_count(void) {
    ids_lock();
    int n = g_suppress_n;
    ids_unlock();
    return n;
}

/* Faz 2: SONAR <-> WARDEN Smart Cross-Validation:
 *  1) Exploit/attack targeting an explicitly CLOSED/FILTERED port -> downgrade to Attempted/Blocked
 *  2) Exploit targeting an OPEN port with an active CISA KEV CVE -> CONFIRMED EXPLOITATION RISK (CRITICAL 100)
 *  3) Host with other known CVEs -> preserve SONAR CVE severity/score boost */
static int ids_is_scan_sig(const char *sig) {
    if (!sig) return 0;
    return (strcasestr(sig, "Scan") != NULL || strcasestr(sig, "Sweep") != NULL ||
            strcasestr(sig, "Tarama") != NULL);
}

static void ids_apply_sonar_risk_boost(const char *target_ip, uint16_t dst_port,
                                       const char *sig_name, char *sev_buf, size_t sev_sz,
                                       double *score, uint8_t *conf,
                                       char *desc, size_t desc_sz) {
    if (!target_ip || !target_ip[0]) return;

    /* Single-target SONAR lookup (avoids 650 KB PS_MAX_TARGETS allocation per alert) */
    PortScanResults ps;
    memset(&ps, 0, sizeof(ps));
    if (!portscan_get_results(target_ip, &ps)) {
        portscan_free_results(&ps);
        return;
    }

    /* Detailed port-level cross-validation (Closed port downgrade / Open port CISA KEV escalation) */
    if (dst_port > 0 && !ids_is_scan_sig(sig_name) && ps.ports && ps.ports_count > 0) {
        for (int pi = 0; pi < ps.ports_count; pi++) {
            const PortResult *pr = &ps.ports[pi];
            if (pr->port != (int)dst_port) continue;

            if (pr->status == PORT_CLOSED || pr->status == PORT_FILTERED) {
                AshSeverity sv = ash_sev_parse(sev_buf);
                if (sv == ASH_SEV_CRITICAL)      snprintf(sev_buf, sev_sz, "MEDIUM");
                else if (sv == ASH_SEV_HIGH)     snprintf(sev_buf, sev_sz, "LOW");
                else if (sv == ASH_SEV_MEDIUM)   snprintf(sev_buf, sev_sz, "LOW");
                if (*score <= 1.0) {
                    *score -= 0.35;
                    if (*score < 0.20) *score = 0.20;
                } else {
                    *score -= 3.5;
                    if (*score < 2.0) *score = 2.0;
                }
                if (conf && *conf > 35) *conf = 35;
                const char *tag = " [SONAR: Port Closed - Attempted/Blocked]";
                if (!strstr(desc, "[SONAR:") && strlen(desc) + strlen(tag) + 1 < desc_sz)
                    strcat(desc, tag);
                portscan_free_results(&ps);
                return;
            }

            if (pr->status == PORT_OPEN && pr->vuln_count > 0) {
                for (int vi = 0; vi < pr->vuln_count; vi++) {
                    if (pr->vulns[vi].kev) {
                        snprintf(sev_buf, sev_sz, "CRITICAL");
                        *score = (*score <= 1.0) ? 1.0 : 10.0;
                        if (conf) *conf = 100;
                        char tag[72];
                        snprintf(tag, sizeof(tag), " [CONFIRMED EXPLOITATION RISK: CISA KEV %.23s]",
                                 pr->vulns[vi].cve_id[0] ? pr->vulns[vi].cve_id : "CVE");
                        if (!strstr(desc, "CONFIRMED EXPLOITATION RISK") &&
                            strlen(desc) + strlen(tag) + 1 < desc_sz) {
                            strcat(desc, tag);
                        }
                        portscan_free_results(&ps);
                        return;
                    }
                }
            }
            break;
        }
    }

    /* Host-level CVE multiplier fallback using already-fetched single-target summary */
    if (ps.total_vulns_found > 0) {
        int crit_vulns = 0;
        if (ps.ports) {
            for (int pi = 0; pi < ps.ports_count; pi++) {
                for (int vi = 0; vi < ps.ports[pi].vuln_count; vi++) {
                    if (ash_sev_parse(ps.ports[pi].vulns[vi].severity) >= ASH_SEV_CRITICAL)
                        crit_vulns++;
                }
            }
        }
        if (*score <= 1.0) {
            *score += 0.15;
            if (*score > 1.0) *score = 1.0;
        } else {
            *score += 2.0;
            if (*score > 10.0) *score = 10.0;
        }
        AshSeverity sv = ash_sev_parse(sev_buf);
        if (sv == ASH_SEV_MEDIUM) snprintf(sev_buf, sev_sz, "HIGH");
        else if (sv == ASH_SEV_HIGH && (crit_vulns > 0 || ps.total_vulns_found >= 2))
            snprintf(sev_buf, sev_sz, "CRITICAL");
        char tag[48];
        snprintf(tag, sizeof(tag), " [SONAR: %d CVEs]", ps.total_vulns_found);
        if (!strstr(desc, "[SONAR:") && strlen(desc) + strlen(tag) + 1 < desc_sz)
            strcat(desc, tag);
    }
    portscan_free_results(&ps);
}

static int ids_check_post_exploitation_locked(const char *src_ip, const char *tactic,
                                              char *sev_buf, size_t sev_sz,
                                              double *score, uint8_t *conf,
                                              char *desc, size_t desc_sz);

static void ids_pi_endpoints_str(const IdsPktInfo *pi,
                                 char *att_s, size_t asz,
                                 char *vic_s, size_t vsz,
                                 uint32_t *att_u32, uint32_t *vic_u32) {
    if (pi->is_arp) {
        uint32_t att = pi->arp_sender_ip, vic = pi->arp_target_ip;
        ids_ip_to_str(att, att_s, (int)asz);
        ids_ip_to_str(vic, vic_s, (int)vsz);
        if (att_u32) *att_u32 = att;
        if (vic_u32) *vic_u32 = vic;
    } else {
        uint32_t att = pi->src_ip, vic = pi->dst_ip;
        ids_ip_to_str(att, att_s, (int)asz);
        ids_ip_to_str(vic, vic_s, (int)vsz);
        if (att_u32) *att_u32 = att;
        if (vic_u32) *vic_u32 = vic;
    }
}

/* Room for one more alert. A full list gives up its oldest LOW entry first, so
 * that minor findings on a large network cannot push a serious one out. */
static IdsGuiAlert *ids_alert_slot_locked(void) {
    if (g_alert_count < IDS_MAX_ALERTS) return &g_alert_buf[g_alert_count++];
    int drop = 0;
    while (drop < IDS_MAX_ALERTS && ash_sev_parse(g_alert_buf[drop].severity) > ASH_SEV_LOW) drop++;
    if (drop == IDS_MAX_ALERTS) drop = 0;
    memmove(&g_alert_buf[drop], &g_alert_buf[drop + 1],
            sizeof(IdsGuiAlert) * (size_t)(IDS_MAX_ALERTS - 1 - drop));
    return &g_alert_buf[IDS_MAX_ALERTS - 1];
}

/* ---- alerts go to the disk on a thread of their own ----
 * A write can wait for the disk or for a backup that holds the database. The thread that reads
 * packets must not wait with it: what it misses in that time is gone. Without ids_writer_start()
 * (tests, replay) a row is stored at once. */
#define IDS_WRITE_CAP 1024
typedef struct { IdsGuiAlert a; uint64_t seq; time_t at; } IdsWrite;
static IdsWrite       *g_wr;
static uint64_t        g_wr_in, g_wr_out;      /* g_wr_out: stored, not only taken */
static int             g_wr_run;
static pthread_t       g_wr_thread;
static pthread_mutex_t g_wr_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_wr_more = PTHREAD_COND_INITIALIZER, g_wr_done = PTHREAD_COND_INITIALIZER;

static int ids_store_now(const IdsGuiAlert *a, uint64_t seq, time_t at) {
    if (!storage_is_ready()) return 0;
    const long long id = storage_save_alert_ex_id(
        at, a->sig_name, a->src_ip, a->dst_ip, (int)a->src_port, (int)a->dst_port, a->severity, a->score,
        (int)a->confidence, a->status, a->note, a->evidence_pcap, a->description, (int)a->direction,
        a->mitre_tactic, a->mitre_id, a->sensor_id, a->process_name, (int)a->process_pid, a->username);
    if (id <= 0) return -1;
    ids_lock();
    for (int i = g_alert_count - 1; i >= 0; i--)
        if (g_alert_buf[i].alert_seq == seq) { g_alert_buf[i].db_id = id; break; }
    ids_unlock();
    return 0;
}

static void *ids_writer_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_wr_mu);
    while (g_wr_run || g_wr_out < g_wr_in) {
        if (g_wr_out == g_wr_in) { pthread_cond_wait(&g_wr_more, &g_wr_mu); continue; }
        const IdsWrite w = g_wr[g_wr_out % IDS_WRITE_CAP];
        pthread_mutex_unlock(&g_wr_mu);
        /* Each try already waits two seconds for a database in use. */
        for (int tries = 0; ids_store_now(&w.a, w.seq, w.at) != 0 && tries < 4; tries++) platform_sleep_ms(200);
        pthread_mutex_lock(&g_wr_mu);
        g_wr_out++;
        pthread_cond_broadcast(&g_wr_done);
    }
    pthread_mutex_unlock(&g_wr_mu);
    return NULL;
}

static void ids_store_alert(const IdsGuiAlert *a, uint64_t seq) {
    pthread_mutex_lock(&g_wr_mu);
    const int queued = g_wr_run && g_wr_in - g_wr_out < IDS_WRITE_CAP;
    if (queued) {
        g_wr[g_wr_in++ % IDS_WRITE_CAP] = (IdsWrite){.a = *a, .seq = seq, .at = time(NULL)};
        pthread_cond_signal(&g_wr_more);
    }
    pthread_mutex_unlock(&g_wr_mu);
    if (!queued) ids_store_now(a, seq, time(NULL));      /* better late than lost */
}

/* Everything raised before this call is stored when it returns. Whoever changes or deletes a
 * stored alert asks for this first. Never with ids_lock() held. */
void ids_writer_flush(void) {
    pthread_mutex_lock(&g_wr_mu);
    const uint64_t upto = g_wr_in;
    while (g_wr_run && g_wr_out < upto) pthread_cond_wait(&g_wr_done, &g_wr_mu);
    pthread_mutex_unlock(&g_wr_mu);
}

int ids_writer_start(void) {
    pthread_mutex_lock(&g_wr_mu);
    if (!g_wr_run && (g_wr || (g_wr = calloc(IDS_WRITE_CAP, sizeof(*g_wr))))) {
        g_wr_run = 1;
        if (pthread_create(&g_wr_thread, NULL, ids_writer_main, NULL) != 0) g_wr_run = 0;
    }
    const int on = g_wr_run;
    pthread_mutex_unlock(&g_wr_mu);
    return on ? 0 : -1;
}

static void ids_writer_stop(void) {
    pthread_mutex_lock(&g_wr_mu);
    const int was = g_wr_run;
    g_wr_run = 0;
    pthread_cond_signal(&g_wr_more);
    pthread_mutex_unlock(&g_wr_mu);
    if (!was) return;
    pthread_join(g_wr_thread, NULL);
    pthread_mutex_lock(&g_wr_mu);
    free(g_wr);
    g_wr = NULL;
    g_wr_in = g_wr_out = 0;
    pthread_cond_broadcast(&g_wr_done);
    pthread_mutex_unlock(&g_wr_mu);
}

/* The row names the device; which of its IPv6 addresses it used is said in the text. */
static void ids_describe(IdsGuiAlert *a, const IdsPktInfo *pi, const char *desc) {
    char via[64] = "";
    if (pi->is_ipv6 && pi->src_ip_str[0] && pi->src_ip && !devaddr_is_id(pi->src_ip))
        snprintf(via, sizeof(via), " [IPv6 %.45s]", pi->src_ip_str);
    size_t room = sizeof(a->description) - 1 - strlen(via);
    snprintf(a->description, sizeof(a->description), "%.*s%s", (int)room, desc, via);
}

static void ids_who(const char *ip, char out[46]);
/* A person judged the same alert of the same device: it comes in closed. */
static int ids_judged(const char *sig, const char *src_ip, const char *sev) {
    char who[46];
    if (g_ids_sandbox_mode) return 0;
    ids_who(src_ip, who);
    return verdicts_hit(sig, who, (int)ash_sev_parse(sev));
}
#define IDS_JUDGED "you called the same alert of this device a false alarm"

/* One matter, one open alert. What goes on and on (a device that looks around every minute, a program
 * that calls home) used to add a row every two minutes, and the one that mattered was lost among
 * them. So the open alert counts instead. A new one comes when it is worse than that, when somebody
 * closed the old one, or after a day without it. Scans and floods have many targets and are one
 * matter for each source. An agent names the program: another program, or another port that it opens,
 * is another matter. Under ids_lock(); -1 = there is none. */
#define IDS_MATTER_SEC 86400
static int ids_open_matter(const char *sig, const char *src, const char *dst, const char *sev, const IdsGuiAlert *remote, time_t now) {
    const IdsGuiAlert *rows = g_ids_sandbox_mode ? g_ids_sandbox_sink : g_alert_buf;
    const int n = !rows ? 0 : g_ids_sandbox_mode ? (g_ids_sandbox_cnt ? *g_ids_sandbox_cnt : 0) : g_alert_count;
    const int spread = ids_is_scan_sig(sig) || strstr(sig, "Storm") || strstr(sig, "Flood");
    for (int i = n - 1; i >= 0; i--) {
        const IdsGuiAlert *a = &rows[i];
        if (strcmp(a->sig_name, sig) || strcmp(a->src_ip, src) || (!spread && strcmp(a->dst_ip, dst))) continue;
        if (remote && (strcmp(a->process_name, remote->process_name) || strcmp(a->sensor_id, remote->sensor_id[0] ? remote->sensor_id : "probe:remote") || (!spread && a->dst_port != remote->dst_port))) continue;
        if (a->status == IDS_ALERT_STATUS_FALSEPOS || a->status == IDS_ALERT_STATUS_RESOLVED) return -1;
        return now - a->last_at < IDS_MATTER_SEC && ash_sev_parse(a->severity) >= ash_sev_parse(sev) ? i : -1;
    }
    return -1;
}

/* The open alert `at` counts once more. Called with ids_lock() held, returns without it. */
static void ids_again_unlock(int at, const IdsGuiAlert *now) {
    IdsGuiAlert *o = g_ids_sandbox_mode ? &g_ids_sandbox_sink[at] : &g_alert_buf[at];
    /* Another target of the same scan belongs to the story. */
    if (!g_ids_sandbox_mode && strcmp(o->dst_ip, now->dst_ip) && !ids_is_context_row(o->sig_name, o->severity))
        ids_storyline_correlate_locked(o->src_ip, now->dst_ip, o->sig_name, o->mitre_tactic, o->mitre_id, o->severity, o->score, ids_now_sec());
    o->repeats++;
    o->last_at = ids_now_sec();
    snprintf(o->description, sizeof(o->description), "%s", now->description);
    snprintf(o->dst_ip, sizeof(o->dst_ip), "%s", now->dst_ip);
    o->dst_port = now->dst_port;
    o->src_port = now->src_port;
    o->evidence_bits |= now->evidence_bits;
    o->text_changed = 1;
    if (now->confidence > o->confidence) o->confidence = now->confidence;
    if (g_ids_sandbox_mode) { ids_unlock(); return; }
    g_alert_revision++;
    const IdsGuiAlert again = *o;
    /* A number of its own: for the automatic responses it happens now, whatever they did before. */
    const uint64_t seq = ++g_alert_seq;
    ids_alert_cb_t hear[IDS_MAX_ALERT_LISTENERS];
    void *who[IDS_MAX_ALERT_LISTENERS];
    const int n = g_alert_listener_count < IDS_MAX_ALERT_LISTENERS ? g_alert_listener_count : IDS_MAX_ALERT_LISTENERS;
    memcpy(hear, g_alert_listeners, sizeof(hear));
    memcpy(who, g_alert_listener_users, sizeof(who));
    ids_unlock();
    for (int i = 0; i < n; i++) if (hear[i]) hear[i](&again, seq, who[i]);
}

/* The one place that makes an alert. Every caller says what it has seen (ev_bits). Without that
 * an alert is a guess and is shown as one.
 * Donus: >=0 alert indeksi, -1 dedup/kapali, -2 suppression kurali ile bastirildi. */
static int ids_raise_alert_ev(const char *sig, const char *sev, double score,
                              const IdsPktInfo *pi, const char *desc,
                              uint8_t ev_bits) {
    if (!g_ids.running) return -1;

    /* LAN katmanı saldırgan/kurban: ARP ve IPv6 dahil tum adres turleri */
    uint32_t att = 0, vic = 0;
    char att_s[46], vic_s[46];
    ids_pi_endpoints_str(pi, att_s, sizeof(att_s), vic_s, sizeof(vic_s), &att, &vic);

    /* Risk skoru + düşük kanıtta şiddet indirimi + SONAR risk boost (kilit DISINDA!) */
    uint8_t conf = ids_calc_confidence(ev_bits, sev);
    char fp_reason[64];
    fp_reason[0] = '\0';
    const char *out_sev_init = ash_sev_canonical(ash_sev_parse(sev));
    if (conf < 40) {
        out_sev_init = ids_sev_downgrade(out_sev_init);
        snprintf(fp_reason, sizeof(fp_reason),
                 "low evidence (confidence %u/100)", (unsigned)conf);
    }

    IdsGuiAlert prep;
    memset(&prep, 0, sizeof(prep));
    strncpy(prep.sig_name, sig, sizeof(prep.sig_name) - 1);
    snprintf(prep.src_ip, sizeof(prep.src_ip), "%s", att_s);
    snprintf(prep.dst_ip, sizeof(prep.dst_ip), "%s", vic_s);
    prep.src_port = pi->src_port;
    prep.dst_port = pi->dst_port;
    prep.score = score;
    strncpy(prep.severity, out_sev_init, sizeof(prep.severity) - 1);
    ids_describe(&prep, pi, desc);
    prep.confidence = conf;

    /* Check suppression and dedup BEFORE running expensive SONAR cross-validation */
    ids_lock();
    if (!g_ids_sandbox_mode &&
        (ids_is_suppressed_locked(sig, att_s, vic_s, desc) ||
         ids_is_suppressed_locked(sig, att_s, vic_s, prep.description))) {
        g_ids.suppressed_fps++;
        ids_unlock();
        return -2;
    }
    if (!ids_dedup_check(sig, att, vic)) {
        ids_unlock();
        return -1;
    }
    ids_unlock();

    /* SONAR cross-validation outside g_ids_lock so packet thread isn't stalled */
    ids_apply_sonar_risk_boost(prep.dst_ip, prep.dst_port, prep.sig_name,
                               prep.severity, sizeof(prep.severity),
                               &prep.score, &prep.confidence,
                               prep.description, sizeof(prep.description));

    const int judged = ids_judged(sig, att_s, prep.severity);

    ids_lock();
    if (!g_ids.running) {
        ids_unlock();
        return -1;
    }

    const int same = judged ? -1 : ids_open_matter(sig, att_s, vic_s, prep.severity, NULL, ids_now_sec());
    if (same >= 0) {
        prep.evidence_bits = ev_bits;
        if (!g_ids_sandbox_mode) ids_incident_update(att, vic, sig, prep.severity, score);
        ids_again_unlock(same, &prep);
        return g_ids_sandbox_mode ? 0 : same;
    }

    IdsGuiAlert sb_local;
    IdsGuiAlert *a;
    uint64_t my_seq = 0;
    if (g_ids_sandbox_mode) {
        a = &sb_local;
    } else {
        a = ids_alert_slot_locked();
        my_seq = ++g_alert_seq;
    }

    *a = prep;
    a->alert_seq = my_seq;
    a->last_at = ids_now_sec();
    a->evidence_bits = ev_bits;
    strncpy(a->fp_reason, fp_reason,
            sizeof(a->fp_reason) - 1);
    a->direction = ids_classify_direction_u32(att, vic, pi->is_arp);
    if (g_ext_mitre_id[0]) {
        snprintf(a->mitre_tactic, sizeof(a->mitre_tactic), "%s",
                 g_ext_mitre_tactic[0] ? g_ext_mitre_tactic : "Initial Access");
        snprintf(a->mitre_id, sizeof(a->mitre_id), "%s", g_ext_mitre_id);
        g_ext_mitre_tactic[0] = '\0';
        g_ext_mitre_id[0] = '\0';
        ids_mitre_current(sig, a->mitre_tactic, sizeof(a->mitre_tactic), a->mitre_id, sizeof(a->mitre_id));
    } else {
        ids_lookup_mitre(sig, a->mitre_tactic, sizeof(a->mitre_tactic),
                         a->mitre_id, sizeof(a->mitre_id));
    }
    ids_check_post_exploitation_locked(a->src_ip, a->mitre_tactic,
                                       a->severity, sizeof(a->severity),
                                       &a->score, &a->confidence,
                                       a->description, sizeof(a->description));
    const char *out_sev = a->severity;
    score = a->score;
    snprintf(a->sensor_id, sizeof(a->sensor_id), "%s", g_ids_sandbox_mode ? "sandbox" : "local");
    time_t now = ids_now_sec();
    struct tm tmv;
    if (localtime_r(&now, &tmv)) {
        strftime(a->timestamp, sizeof(a->timestamp), "%H:%M:%S", &tmv);
    } else {
        strncpy(a->timestamp, "--:--:--", sizeof(a->timestamp) - 1);
    }

    if (g_ids_sandbox_mode) {
        /* Isolated sandbox: capture alert in caller sink; ZERO live memory / SQLite / AEGIS / Notifier writes! */
        if (g_ids_sandbox_sink && g_ids_sandbox_cnt && *g_ids_sandbox_cnt < g_ids_sandbox_cap) {
            g_ids_sandbox_sink[(*g_ids_sandbox_cnt)++] = *a;
        }
        ids_unlock();
        return 0;
    }

    g_ids.total_alerts++;
    g_alert_revision++;

    if (judged && ash_sev_parse(a->severity) <= ash_sev_parse(prep.severity)) {
        a->status = IDS_ALERT_STATUS_FALSEPOS;
        snprintf(a->fp_reason, sizeof(a->fp_reason), "%s", IDS_JUDGED);
        g_ids.suppressed_fps++;
        IdsGuiAlert kept = *a;
        const int at = g_alert_count - 1;
        ids_unlock();
        ids_store_alert(&kept, my_seq);
        return at;
    }

    /* LAN katmanı: host skorları ve olay korelasyonu */
    {
        uint32_t pts = ids_sev_points(out_sev);
        uint32_t fl  = ids_sig_flags(sig);
        ids_host_credit(att, pts, fl);
        ids_host_victim(vic, pts, fl);
        ids_incident_update(att, vic, sig, out_sev, score);
    }
    /* Faz 2: Graph-Based Attack Storyline korelasyonu (IPv4 + IPv6) */
    ids_storyline_correlate_locked(att_s, vic_s, sig, a->mitre_tactic,
                                   a->mitre_id, out_sev, score, now);

    /* Sprint 2: uyariyi kilit altinda kopyala, kilidi birak, callback'i
     * kilit DISINDA cagir. seq yalnizca gercekten uretilen uyarilarda artar. */
    IdsGuiAlert out_copy = *a;
    ids_alert_cb_t cb = g_alert_cb;
    void *cb_user = g_alert_cb_user;
    ids_alert_cb_t lcbs[IDS_MAX_ALERT_LISTENERS];
    void *lusers[IDS_MAX_ALERT_LISTENERS];
    int ln = g_alert_listener_count;
    if (ln > IDS_MAX_ALERT_LISTENERS) ln = IDS_MAX_ALERT_LISTENERS;
    for (int li = 0; li < ln; li++) {
        lcbs[li] = g_alert_listeners[li];
        lusers[li] = g_alert_listener_users[li];
    }
    int ret = g_alert_count - 1;
    ids_unlock();
    ids_store_alert(&out_copy, my_seq);
    if (!(g_hide_doubtful && ids_alert_doubtful(&out_copy))) notifier_emit(NOTIF_EVT_ALERT, out_copy.severity, out_copy.sig_name,
                  out_copy.src_ip, out_copy.dst_ip, out_copy.description);
    if (cb) cb(&out_copy, my_seq, cb_user);
    for (int li = 0; li < ln; li++)
        if (lcbs[li]) lcbs[li](&out_copy, my_seq, lusers[li]);
    return ret;
}

/* --- UYARI BİRLEŞTİRME (alert consolidation) ---
 * Kural eşiği aşınca uyarı yayınlanır; IDS_ALERT_COOLDOWN (60 sn) içinde
 * aynı olay yeniden yayınlanmaz. Cooldown içinde gelen daha büyük kanıt
 * MEVCUT kayda işlenir (Suricata threshold+aggregation mantığı); yoksa
 * metin ilk tetiklenme anındaki küçük değerde donar kalırdı. */
/* Uyari kaydinin kimligini belirleyen kaynak/hedef IP: ARP'de ham
 * cercevedeki sender/target IP'leri (pi->src_ip/dst_ip ARP'de 0 kalir). */
static void ids_alert_endpoints(const IdsPktInfo *pi, uint32_t *att,
                                uint32_t *vic) {
    *att = pi->src_ip;
    *vic = pi->dst_ip;
    if (pi->is_arp) {
        *att = pi->arp_sender_ip;
        *vic = pi->arp_target_ip;
    }
}

/* Bastirma (dedup) kaydini serbest birakir. Yalnizca "uyari yayinlanamadi
 * VE listede guncellenecek satir yok" durumunda cagrilir. */
static void ids_dedup_release(const char *sig, uint32_t att, uint32_t vic) {
    if (!sig) return;
    char key[96];
    snprintf(key, sizeof(key), "%s|%u|%u", sig, att, vic);
    ids_lock();
    int i = ids_dedup_find(key);
    if (i >= 0) slotidx_drop(&g_dedup_ix, i);
    ids_unlock();
}

/* 1 doner: mevcut acik uyari satiri guncellendi; 0 doner: eslesen acik satir yok;
 * -1 doner: suppression kurali ile bastirildi. */
static int ids_aggregate_alert(const char *sig, const IdsPktInfo *pi,
                               const char *desc, uint8_t ev_bits, uint8_t conf) {
    if (!sig || !desc) return 0;
    char satt[46], svic[46];
    ids_pi_endpoints_str(pi, satt, sizeof(satt), svic, sizeof(svic), NULL, NULL);
    /* Scan/sweep/storm rules (including ARP Network Discovery Scan across 253 IPs)
     * MUST aggregate by (sig, src_ip) across distinct dst_ip targets so one scan
     * never explodes into 253 separate alert rows! */
    int two_pass = !pi->is_arp || ids_is_scan_sig(sig) ||
                   (strstr(sig, "Broadcast Storm") != NULL);
    int found = 0;

    ids_lock();
    if (!g_ids_sandbox_mode && ids_is_suppressed_locked(sig, satt, svic, desc)) {
        ids_unlock();
        return -1;
    }
    IdsGuiAlert *rows = g_ids_sandbox_mode ? g_ids_sandbox_sink : g_alert_buf;
    int row_count = g_ids_sandbox_mode ? (g_ids_sandbox_cnt ? *g_ids_sandbox_cnt : 0) : g_alert_count;
    if (!rows) row_count = 0;
    for (int pass = 0; pass < (two_pass ? 2 : 1) && !found; pass++) {
        for (int i = row_count - 1; i >= 0; i--) {
            IdsGuiAlert *a = &rows[i];
            if (a->status == IDS_ALERT_STATUS_FALSEPOS ||
                a->status == IDS_ALERT_STATUS_RESOLVED) continue;
            if (strcmp(a->sig_name, sig) != 0) continue;
            if (strcmp(a->src_ip, satt) != 0) continue;
            if (pass == 0 && strcmp(a->dst_ip, svic) != 0) continue;
            ids_describe(a, pi, desc);
            a->text_changed = 1;
            if (pass == 1) {
                strncpy(a->dst_ip, svic, sizeof(a->dst_ip) - 1);
                a->dst_ip[sizeof(a->dst_ip) - 1] = '\0';
                a->dst_port = pi->dst_port;
                a->src_port = pi->src_port;
            }
            if (conf > a->confidence) a->confidence = conf;
            a->evidence_bits |= ev_bits;
            if (a->confidence >= 40 &&
                (strstr(a->fp_reason, "low evidence") || strstr(a->fp_reason, "yetersiz kanit")))
                a->fp_reason[0] = '\0';
            if (!g_ids_sandbox_mode) g_alert_revision++;
            found = 1;
            break;
        }
    }
    ids_unlock();
    return found;
}

/* The open alert says MEDIUM and by now it is HIGH: that is news, for the people and for the
 * automatic responses. A changed text would reach neither. */
static int ids_got_worse(const char *sig, const char *sev, const IdsPktInfo *pi, uint8_t conf) {
    char s[46], d[46];
    ids_pi_endpoints_str(pi, s, sizeof(s), d, sizeof(d), NULL, NULL);
    const AshSeverity now = ash_sev_parse(conf < 40 ? ids_sev_downgrade(ash_sev_canonical(ash_sev_parse(sev))) : sev);
    int worse = 0;
    ids_lock();
    const IdsGuiAlert *rows = g_ids_sandbox_mode ? g_ids_sandbox_sink : g_alert_buf;
    for (int i = !rows ? -1 : (g_ids_sandbox_mode ? (g_ids_sandbox_cnt ? *g_ids_sandbox_cnt : 0) : g_alert_count) - 1; i >= 0; i--) {
        if (strcmp(rows[i].sig_name, sig) || strcmp(rows[i].src_ip, s) || strcmp(rows[i].dst_ip, d)) continue;
        worse = rows[i].status != IDS_ALERT_STATUS_FALSEPOS && ash_sev_parse(rows[i].severity) < now;
        break;
    }
    ids_unlock();
    return worse;
}

/* Esik asildi: ilk tetiklenmede yeni uyari yayinla; cooldown/dedup icinde
 * ise mevcut uyariyi guncelle. Uyari SAYISI sismez, metin guncel kalir. */
static void ids_raise_or_update(const char *sig, const char *sev, double score,
                                const IdsPktInfo *pi, const char *desc,
                                uint8_t ev_bits, IdsTracker *t) {
    uint8_t conf = ids_calc_confidence(ev_bits, sev);
    int published = -1;

    if (ids_got_worse(sig, sev, pi, conf)) {
        uint32_t a, v;
        ids_alert_endpoints(pi, &a, &v);
        ids_dedup_release(sig, a, v);
        if (ids_raise_alert_ev(sig, sev, score, pi, desc, ev_bits) != -1) return;
    }

    /* Kuralin kendi soguma (cooldown) penceresi dolduysa yeni satir yayinla
     * (ids_tracker_can_alert bu cagrida sogumayi silahlandirir). */
    if (t && ids_tracker_can_alert(t))
        published = ids_raise_alert_ev(sig, sev, score, pi, desc, ev_bits);
    if (published >= 0 || published == -2) return;

    /* Yayinlanamadi. Once olayin MEVCUT acik satirini guncellemeyi dene. */
    int agg = ids_aggregate_alert(sig, pi, desc, ev_bits, conf);
    if (agg != 0) return; /* 1 = updated, -1 = suppressed */

    /* Ne yayin ne guncellenecek satir var: dedup bastiriyor ama kayit
     * listede yok (liste temizlenmis / en eski kayit dusmus). Olay hala
     * surerken bastirma serbest birakilir ve olay yeniden yayinlanir. */
    uint32_t att, vic;
    ids_alert_endpoints(pi, &att, &vic);
    ids_dedup_release(sig, att, vic);
    int retry = ids_raise_alert_ev(sig, sev, score, pi, desc, ev_bits);
    if (retry >= 0 || retry == -2) return;
    /* Son care: motor durdurulmus olabilir (g_ids.running == 0). */
    ids_aggregate_alert(sig, pi, desc, ev_bits, conf);
}

/* Uzun ufuk uyarisi. ids_raise_or_update()'in uc adimli mantigini kullanir
 * ama AYRI bir soguma alani (long_last_alert) tutar: kisa pencerenin
 * sogumasi uzun ufkun raporunu geciktirmemeli, tersi de olmamali. */
static void ids_raise_or_update_long(const char *sig, const char *sev,
                                     double score, const IdsPktInfo *pi,
                                     const char *desc, uint8_t ev_bits,
                                     IdsTracker *t) {
    uint8_t conf = ids_calc_confidence(ev_bits, sev);
    time_t now = ids_now_sec();
    if (t && now - t->long_last_alert >= IDS_ALERT_COOLDOWN) {
        t->long_last_alert = now;
        int pub = ids_raise_alert_ev(sig, sev, score, pi, desc, ev_bits);
        if (pub >= 0 || pub == -2)
            return;
    }
    /* Yayinlanamadi: olayin MEVCUT acik satirini guncellemeyi dene. */
    if (ids_aggregate_alert(sig, pi, desc, ev_bits, conf) != 0) return;
    /* Ne yayin ne guncellenecek satir var (liste temizlenmis / dusmus):
     * bastirmayi serbest birakip olayi yeniden yayinla (sessiz kayip yok). */
    uint32_t att, vic;
    ids_alert_endpoints(pi, &att, &vic);
    ids_dedup_release(sig, att, vic);
    int retry = ids_raise_alert_ev(sig, sev, score, pi, desc, ev_bits);
    if (retry >= 0 || retry == -2) return;
    ids_aggregate_alert(sig, pi, desc, ev_bits, conf);
}

/* ==================================================================
 *   LAN KATMANI — ağ geneli akış tablosu + host tehdit skorlaması
 *   Tüm ağ trafiği bu makineden geçtiğinde her cihaz için tehdit skoru
 *   (0-100) hesaplanır; uyarı üretimi ve akış analizi bu skorları besler.
 * ================================================================== */

/* Uyarı önem derecesi -> host skor katkısı */
static uint32_t ids_sev_points(const char *sev) {
    switch (ash_sev_parse(sev)) {
    case ASH_SEV_CRITICAL: return 40;
    case ASH_SEV_HIGH:     return 20;
    case ASH_SEV_MEDIUM:   return 8;
    default:               return 2;
    }
}

/* A row that only records normal behaviour. It is listed, but it adds no risk
 * and opens no incident. A raised severity makes it an ordinary alert again. */
static int ids_is_context_row(const char *sig, const char *sev) {
    return ash_sev_parse(sev) <= ASH_SEV_LOW &&
           (strcmp(sig, "Beaconing (Unconfirmed)") == 0 ||
            strcmp(sig, "Large Upload (Normal For Device)") == 0);
}

/* İmza adı -> host tehdit bayrağı (IDS_F_*) */
static uint32_t ids_sig_flags(const char *sig) {
    if (!sig) return IDS_F_SCAN;
    /* Observations without proof of an attack put no label on the device. */
    if (strncmp(sig, "Beaconing (", 11) == 0 || strncmp(sig, "Large Upload (", 14) == 0 ||
        strncmp(sig, "Agent Identity", 14) == 0 || strncmp(sig, "Agent Stopped", 13) == 0 ||
        strncmp(sig, "Temp Program", 12) == 0) return 0;
    if (strstr(sig, "Credential") || strstr(sig, "Kimlik Bilgisi")) return IDS_F_CRED;
    if (strstr(sig, "DHCP")) return IDS_F_DHCP;
    if (strstr(sig, "Brute")) return IDS_F_BRUTEFORCE;
    if (strstr(sig, "Scan") || strstr(sig, "Tarama") || strstr(sig, "Sweep")) return IDS_F_SCAN;
    if (strstr(sig, "Flood") || strstr(sig, "DDoS") || strstr(sig, "Storm"))
        return IDS_F_FLOOD;
    if (strstr(sig, "Meterpreter") || strstr(sig, "Shellcode") ||
        strstr(sig, "Backdoor") || strstr(sig, "BackOrifice") ||
        strstr(sig, "RAT") || strstr(sig, "botnet") ||
        strstr(sig, "SQL") || strstr(sig, "XSS") ||
        strstr(sig, "Injection") || strstr(sig, "Enjeksiyon") ||
        strstr(sig, "Access") || strstr(sig, "Erisim") ||
        strstr(sig, "Execution") || strstr(sig, "Calistirma") ||
        strstr(sig, "Download") || strstr(sig, "Indirme") ||
        strstr(sig, "PowerShell") || strstr(sig, "Log4Shell") ||
        strstr(sig, "JNDI") || strstr(sig, "IOC") || strstr(sig, "JA3") ||
        strstr(sig, "Beacon") || strstr(sig, "Exfiltration") ||
        strstr(sig, "Lateral") || strstr(sig, "Kerberoast") ||
        strstr(sig, "Roasting"))
        return IDS_F_MALWARE;
    if (strstr(sig, "ARP") || strstr(sig, "MITM") || strstr(sig, "Spoof") ||
        strstr(sig, "Poison") || strstr(sig, "Conflict") ||
        strstr(sig, "Cakismasi") || strstr(sig, "Eslesme"))
        return IDS_F_ARPSPOOF;
    if (strstr(sig, "Tunnel") || strstr(sig, "Tunel") || strstr(sig, "DGA"))
        return IDS_F_TUNNEL;
    if (strstr(sig, "DNS"))
        return IDS_F_DNS;
    return IDS_F_SCAN;
}

/* ---- Akış tablosu (5-tuple) ---- */
typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;          /* 6=TCP, 17=UDP, 1=ICMP */
    uint64_t pkt_count;
    uint64_t byte_count;
    uint64_t beh_reported_bytes; /* behavior_observe_flow'a bildirilen byte */
    uint32_t syn_count;      /* ACK'sız SYN (tarama işareti) */
    uint32_t rst_count;
    time_t   first_seen;
    time_t   last_seen;
    int      active;
} IdsFlow;

static IdsFlow  *g_flows;
static SlotIndex g_flow_ix;

/* ---- Host tehdit kaydı (dahili, GUI snapshot'ına kopyalanır) ---- */
typedef struct {
    uint32_t ip;
    uint64_t sent_pkts;
    uint64_t recv_pkts;
    uint32_t flows_as_src;
    uint32_t flows_as_dst;
    uint32_t unique_target_ips;    /* demo data only: counted in the snapshot */
    uint32_t unique_target_ports;
    uint32_t attack_score;         /* 0-100 */
    uint32_t victim_score;         /* 0-100 */
    uint32_t flags;                /* IDS_F_* */
    char     hostname[64];         /* DHCP/mDNS/NetBIOS'tan ogrenilen ad */
    uint32_t dns_qcount;           /* gonderilen DNS sorgusu sayisi */
    uint32_t dns_dcount;           /* benzersiz, rastgele gorunumlu alan adi */
    char     dns_domains[40][128]; /* gorulen alan adlari (dedupe) */
    int      dns_pending_alert;    /* DGA uyarisi bekliyor */
    int      dns_pending_tunnel;   /* tunel sezgiseli tuttu */
    uint32_t dns_resp_count;       /* Faz 1: alinan toplam DNS yaniti */
    uint32_t dns_nxdomain_count;   /* different registered domains that do not exist */
    uint32_t dns_nx_seen[64];      /* their hashes */
    uint32_t dns_nx_made_up;       /* of these, names that a program made up */
    uint32_t dns_ok_seen[64];      /* domains that do exist */
    uint32_t dns_ok_count;
    int      dns_nx_alerted;       /* Faz 1: NXDOMAIN firtinasi uyarildi */
    int      dns_tunnel_hits;      /* Faz 1: 60 sn pencerede yuksek entropi / TXT hit */
    time_t   dns_tunnel_win;       /* Faz 1: tunel pencere baslangici */
    uint32_t dns_tunnel_dom, dns_tunnel_seen[10];      /* the domain, and the names below it */
    time_t   dns_win_start;        /* 5-dk kayan DNS pencere baslangici */
    uint32_t dns_last_server;      /* son sorgulanan DNS sunucusu IP */
    time_t   last_seen;
    int      active;
} IdsHost;

/* ---- Faz 1: Shannon Entropy + Fast-Flux C2 Tracker ---- */
static double ids_label_shannon_entropy(const char *s, int len) {
    if (!s || len <= 0) return 0.0;
    int freq[256] = {0};
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        freq[c]++;
    }
    double ent = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;
            ent -= p * log2(p);
        }
    }
    return ent;
}

#define IDS_FF_MAX    64
#define IDS_FF_WINDOW 600
#define IDS_FF_IPS    24
typedef struct {
    char     domain[128];
    uint32_t ips[IDS_FF_IPS];
    int      ip_count;
    int      changes;        /* answers that named a new address */
    uint32_t min_ttl;
    time_t   first_seen;
    time_t   last_seen;
    time_t   last_alert;
    int      active;
} IdsFastFlux;

static IdsFastFlux g_fastflux[IDS_FF_MAX];

static void ids_registrable_domain(const char *qname, char *out, int outsz);
static int  ids_dns_noise(const char *name);
static void ids_dns_points(uint32_t ip, uint32_t flag, uint32_t points, int alert);
static int  ids_domain_trusted(const char *reg);

/* Which names did the DNS give for an address? A program can write any name into its TLS greeting;
 * it cannot make the DNS say that google.com is at its own server. */
#define IDS_PDNS_MAX 16384
typedef struct { uint32_t ip, name[4]; int n; } IdsPdns;
static IdsPdns   g_pdns[IDS_PDNS_MAX];
static SlotIndex g_pdns_ix;

static IdsPdns *ids_pdns_locked(uint32_t ip, int create) {
    if (slotidx_init(&g_pdns_ix, IDS_PDNS_MAX) != 0) return NULL;
    for (int i = slotidx_first(&g_pdns_ix, ip); i >= 0; i = slotidx_next(&g_pdns_ix, i))
        if (g_pdns[i].ip == ip) { slotidx_touch(&g_pdns_ix, i); return &g_pdns[i]; }
    if (!create) return NULL;
    IdsPdns *p = &g_pdns[slotidx_take(&g_pdns_ix, ip)];
    *p = (IdsPdns){.ip = ip};
    return p;
}

static void ids_pdns_learn(const IdsPktInfo *pi) {
    char reg[128];
    ids_registrable_domain(pi->dns_qname, reg, (int)sizeof(reg));
    if (!reg[0]) return;
    for (char *c = reg; *c; c++) *c = (char)tolower((unsigned char)*c);
    const uint32_t h = slotidx_hash_str(reg);
    ids_lock();
    for (int k = 0; k < pi->dns_ans_ip_count; k++) {
        IdsPdns *p = ids_pdns_locked(pi->dns_ans_ips[k], 1);
        if (!p) break;
        int i = 0;
        while (i < p->n && p->name[i] != h) i++;
        if (i == p->n) { if (p->n < 4) p->n++; else { memmove(p->name, p->name + 1, 3 * sizeof(h)); i = 3; } p->name[i] = h; }
    }
    ids_unlock();
}

/* 1 = the DNS gave this address for sites of somebody else, too. "site": name, or a part of one. */
int ids_address_shared(const char *ip, const char *site) {
    char reg[128] = "";
    const uint32_t a = devaddr_parse(ip);
    if (!a || devaddr_is_id(a) || !g_ids_initialized) return 0;
    if (site && !strchr(site, '*')) ids_registrable_domain(site, reg, (int)sizeof(reg));
    for (char *c = reg; *c; c++) *c = (char)tolower((unsigned char)*c);
    const uint32_t h = reg[0] ? slotidx_hash_str(reg) : 0;
    int shared = 0;
    ids_lock();
    const IdsPdns *p = ids_pdns_locked(a, 0);
    if (p && !h) shared = p->n > 1;
    for (int i = 0; p && h && i < p->n; i++) shared |= p->name[i] != h;
    ids_unlock();
    return shared;
}

static void ids_fastflux_observe(const IdsPktInfo *pi) {
    if (!pi || !pi->dns_is_response || !pi->dns_qname[0] || pi->dns_ans_ip_count <= 0) return;
    char reg[128];
    ids_registrable_domain(pi->dns_qname, reg, (int)sizeof(reg));
    if (!reg[0] || ids_domain_trusted(reg)) return;
    /* One name with many addresses, not one owner with many names. */
    snprintf(reg, sizeof(reg), "%.127s", pi->dns_qname);
    /* Ignore local/noise domains */
    if (strstr(reg, ".local") || strstr(reg, ".arpa") || strstr(reg, ".lan")) return;

    time_t now = ids_now_sec();
    int slot = -1, free_i = -1, old_i = 0;
    for (int i = 0; i < IDS_FF_MAX; i++) {
        if (g_fastflux[i].active && now - g_fastflux[i].first_seen > IDS_FF_WINDOW)
            g_fastflux[i].active = 0;
        if (g_fastflux[i].active && strcasecmp(g_fastflux[i].domain, reg) == 0) {
            slot = i; break;
        }
        if (!g_fastflux[i].active && free_i < 0) free_i = i;
        if (g_fastflux[i].last_seen < g_fastflux[old_i].last_seen) old_i = i;
    }
    if (slot < 0) {
        slot = (free_i >= 0) ? free_i : old_i;
        memset(&g_fastflux[slot], 0, sizeof(IdsFastFlux));
        g_fastflux[slot].active = 1;
        snprintf(g_fastflux[slot].domain, sizeof(g_fastflux[slot].domain), "%s", reg);
        g_fastflux[slot].first_seen = now;
        g_fastflux[slot].min_ttl = 0xFFFFFFFFu;
    }
    IdsFastFlux *ff = &g_fastflux[slot];
    ff->last_seen = now;
    if (pi->dns_min_ttl < ff->min_ttl) ff->min_ttl = pi->dns_min_ttl;
    const int had = ff->ip_count;
    for (int k = 0; k < pi->dns_ans_ip_count; k++) {
        uint32_t ip = pi->dns_ans_ips[k];
        if (!ip || wardensig_ip_is_private(ip)) continue;
        int dup = 0;
        for (int j = 0; j < ff->ip_count; j++) if (ff->ips[j] == ip) { dup = 1; break; }
        if (!dup && ff->ip_count < IDS_FF_IPS) ff->ips[ff->ip_count++] = ip;
    }
    ff->changes += ff->ip_count > had;
    /* Load balancers sit side by side in a few networks. Hijacked computers are everywhere. */
    int nets = 0;
    for (int i = 0; i < ff->ip_count; i++) {
        int k = 0;
        while (k < i && (ff->ips[k] ^ ff->ips[i]) >> 16) k++;
        nets += k == i;
    }
    if (ff->ip_count >= 12 && nets >= 10 && ff->changes >= 4 && ff->min_ttl <= 300 &&
        (ff->last_alert == 0 || now - ff->last_alert >= IDS_ALERT_COOLDOWN * 5)) {
        ff->last_alert = now;
        char desc[192];
        snprintf(desc, sizeof(desc),
                 "%.60s moved over %d addresses in %d networks within %ds, each valid for %us",
                 ff->domain, ff->ip_count, nets, (int)(now - ff->first_seen), (unsigned)ff->min_ttl);
        ids_raise_alert_ev("Fast-Flux C2 Domain Detected", "HIGH",
                           SCORE_YUKSEK, pi, desc,
                           IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
    }
}

static int ids_is_known_doh_host(const char *sni) {
    if (!sni || !sni[0]) return 0;
    static const char *k_doh[] = {
        "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io",
        "doh.cleanbrowsing.org", "dns.adguard-dns.com", "doh.dns.sb"
    };
    for (unsigned i = 0; i < sizeof(k_doh) / sizeof(k_doh[0]); i++) {
        if (strcasecmp(sni, k_doh[i]) == 0) return 1;
    }
    return 0;
}

#define IDS_HOST_CAP_INTERNAL 8192   /* twice the largest scan: two addresses per device */
static IdsHost  *g_hosts;
static SlotIndex g_host_ix;

/* ---- SOC v3: DGA yanlis pozitif filtreleri ----
 * Normal gezinme trafigi (CDN alt alanlari, PTR, mDNS, yerel adlar)
 * DGA sayilmasin; yalnizca rastgele gorunumlu benzersiz kayit-edilebilir
 * alan adlari sayaca girer. */

/* Different made-up domains within five minutes */
#define DGA_MIN_DCOUNT        12

/* Bilinen guvenilir eTLD+1 alan adlari (CDN, bulut, olcekli servisler):
 * bu alanlarin sorgulari DGA/tunel sayilmaz; tam karsilastirma yapilir. */
static const char *k_dns_trusted_domains[] = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com",
    "googlevideo.com", "ggpht.com", "googleusercontent.com",
    "microsoft.com", "live.com", "msftncsi.com", "windowsupdate.com",
    "windows.com", "office.com", "office365.com", "microsoftonline.com",
    "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com",
    "amazon.com", "amazonaws.com", "cloudfront.net",
    "cloudflare.com", "cloudflare-dns.com", "akamai.net", "akamaiedge.net",
    "edgesuite.net", "edgekey.net", "fastly.net", "azureedge.net",
    "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com",
    "twitter.com", "x.com", "twimg.com", "linkedin.com",
    "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
    "github.com", "githubusercontent.com", "wikipedia.org", "wikimedia.org",
    "yahoo.com", "bing.com", "duckduckgo.com", "mozilla.org",
    "adobe.com", "adobedtm.com", "doubleclick.net", "googlesyndication.com",
    "w3.org", "ietf.org", "isc.org", "ntp.org",
    "anthropic.com", "claude.ai", "openai.com", "vercel.com", "vercel-dns.com",
    "netlify.com", "stripe.com", "discord.com", "discord.gg", "discordapp.com",
    "telegram.org", "steampowered.com", "steamcontent.com",
    "ubuntu.com", "debian.org", "kali.org", "pypi.org", "npmjs.org",
    "docker.io", "docker.com", "1e100.net", "azure.com", "msedge.net",
    "office.net", "cdn-apple.com", "a2z.com", "aws.dev", "fastlylb.net",
    "akamaized.net", "akadns.net", "sentry.io", "datadoghq.com",
    "slack.com", "zoom.us", "whatsapp.net", "cdninstagram.com", "tiktokcdn.com"
};

static int ids_domain_trusted(const char *reg) {
    for (size_t i = 0;
         i < sizeof(k_dns_trusted_domains) / sizeof(k_dns_trusted_domains[0]);
         i++) {
        if (strcmp(reg, k_dns_trusted_domains[i]) == 0) return 1;
    }
    return 0;
}

static const char *k_dns_noise_sfx[] = {
    ".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".corp", ".intranet", ".private"
};

/* Names that only mean something inside a network */
static int ids_dns_noise(const char *name) {
    const size_t n = strlen(name);
    if (!strchr(name, '.')) return 1;
    for (size_t i = 0; i < sizeof(k_dns_noise_sfx) / sizeof(k_dns_noise_sfx[0]); i++) {
        const size_t l = strlen(k_dns_noise_sfx[i]);
        if (n > l && !strcasecmp(name + n - l, k_dns_noise_sfx[i])) return 1;
    }
    return 0;
}

/* The part of a name that somebody registered: example.com, example.com.tr, example.github.io. */
static void ids_registrable_domain(const char *qname, char *out, int outsz) {
    const char *lb[16];
    int ll[16], ln = 0;
    const char *p = qname;
    while (*p && ln < 16) {
        const char *dot = strchr(p, '.');
        int l = dot ? (int)(dot - p) : (int)strlen(p);
        if (l <= 0) break;
        lb[ln] = p; ll[ln] = l; ln++;
        if (!dot) break;
        p = dot + 1;
    }
    if (ln == 0) { out[0] = '\0'; return; }
    int take = (ln >= 2) ? 2 : ln;
    if (ln >= 3) {
        /* Under many country codes names are given out one level lower: trendyol.com.tr. And some
         * providers let their customers choose the name in front of theirs. */
        static const char *const second[] = {
            "com", "co", "net", "org", "gov", "edu", "ac", "gen", "web", "info", "biz", "k12", "bel", "pol", "mil", "av",
            "dr", "bbs", "name", "tel", "kep", "tv", "ne", "or", "go", "gr", "ad", "lg", "ed", "nhs", "ltd", "plc", "me",
            "sch", "police", "id", "asn", "govt", "school", "geek", "iwi", "kiwi", "maori", "firm", "ind", "nic", "res",
            "gob", "nom", "sld", "art", "adv", "eng", "blog", "log", "jus", "leg", "muni", "idf", "gok", "gouv", "asso" };
        static const char *const open_to_all[] = {
            "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
            "herokuapp.com", "azurewebsites.net", "cloudapp.net", "onrender.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
            "duckdns.org", "ddns.net", "hopto.org", "zapto.org", "no-ip.org", "dyndns.org", "blogspot.com", "000webhostapp.com" };
        const int l2 = ll[ln - 2];
        if (ll[ln - 1] == 2)
            for (size_t i = 0; i < sizeof(second) / sizeof(second[0]) && take == 2; i++)
                if ((int)strlen(second[i]) == l2 && !strncasecmp(lb[ln - 2], second[i], (size_t)l2)) take = 3;
        for (size_t i = 0; i < sizeof(open_to_all) / sizeof(open_to_all[0]) && take == 2; i++)
            if (!strcasecmp(lb[ln - 2], open_to_all[i])) take = 3;
    }
    int off = ln - take; if (off < 0) off = 0;
    int total = 0;
    for (int i = off; i < ln; i++) {
        int c = snprintf(out + total, (size_t)(outsz - total),
                         (i == off) ? "%.*s" : ".%.*s", ll[i], lb[i]);
        if (c < 0 || total + c >= outsz) break;
        total += c;
    }
}

/* Was this name made up by a program? People choose names that can be spoken: some pairs of letters
 * hardly ever follow each other ("qz", "vk"). Of 167 well-known names one is mistaken; of random
 * ones with ten letters and more, 96 of 100 are recognised. Names put together from whole words
 * are not. */
static int ids_label_generated(const char *name) {
    /* bit b of row a: "ab" makes up less than 0.04 % of all pairs in English words and site names */
    static const uint32_t rare[26] = {
        0x0814201, 0x3e9b6ec, 0x2e1b26a, 0x2e9b6a6, 0x2010600, 0x3e5b6ce, 0x2e9962e,
        0x2e1beee, 0x1c10380, 0x3efbfee, 0x3fbd6ee, 0x2e3a2e6, 0x3eb2eec, 0x2c39a82,
        0x2010280, 0x3e1366e, 0x3efffff, 0x2c10280, 0x2a3026a, 0x2a1b66a, 0x3f14680,
        0x3ffbeee, 0x3fb9e6e, 0x3f77eef, 0x3fb46ee, 0x3fffeee };
    int pairs = 0, odd = 0, turns = 0, run = 0, longest = 0, n = 0;
    for (; name[n] && name[n] != '.'; n++) {
        const int c = tolower((unsigned char)name[n]), d = n ? tolower((unsigned char)name[n - 1]) : 0;
        if (!isalnum(c)) return 0;      /* a hyphen: somebody thought about it */
        if (n && !isdigit(c) != !isdigit(d)) turns++;
        if (n && isalpha(c) && isalpha(d)) { pairs++; odd += rare[d - 'a'] >> (c - 'a') & 1; }
        run = isalpha(c) && !strchr("aeiou", c) ? run + 1 : 0;
        if (run > longest) longest = run;
    }
    if (n < 7) return 0;
    return turns >= 4 || (pairs >= 5 && odd >= 3 && odd * 10 >= pairs * 3) || longest >= 7;
}

/* ---- SOC v3: korelasyonlu olay kayitlari (saldirgan->kurban cifti) ---- */
typedef struct {
    uint32_t attacker;
    uint32_t victim;
    uint32_t alert_count;
    uint32_t flags;
    int      killchain;
    char     worst_severity[16];
    double   max_score;
    char     last_sig[64];
    time_t   first_seen;
    time_t   last_seen;
    uint64_t order;
} IdsIncidentInt;
static uint64_t g_incident_order;

static IdsIncidentInt g_incidents[IDS_MAX_INCIDENTS];
static int g_incident_count = 0;

/* ---- Faz 2: Graph-Based Attack Storylines (64 aktif zincir, 30 dk pencere) ---- */
#define IDS_STORY_WINDOW_SEC 1800
static IdsStoryline g_storylines[IDS_MAX_STORYLINES];
static int          g_story_count = 0;
static uint32_t     g_story_seq   = 0;

/* Kapsam (CIDR) — verilmezse özel ağ aralıkları fallback */
static _Atomic uint64_t g_net = 0;             /* address and mask in one: every packet reads it, a scan changes it */
static _Atomic int      g_net_range_set = 0;
static uint32_t net_base(void) { return (uint32_t)(g_net >> 32); }
static uint32_t net_mask(void) { return (uint32_t)g_net; }
static void net_put(uint32_t base, uint32_t mask) { g_net = (uint64_t)base << 32 | mask; }
static int net_has(uint32_t ip) { const uint64_t n = g_net; return !((ip ^ (uint32_t)(n >> 32)) & (uint32_t)n); }

static time_t g_last_flow_analysis = 0;
static time_t g_last_score_decay = 0;

void ids_set_network_range(const char *cidr) {
    ids_lock();
    if (!cidr || !cidr[0]) {
        g_net_range_set = 0;
        ids_unlock();
        return;
    }
    unsigned int a, b, c, d, pp;
    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &pp) == 5 &&
        pp <= 32) {
        const uint32_t was = g_net_range_set ? net_base() : 0;
        const uint32_t base = ((uint32_t)a << 24) | ((uint32_t)b << 16) |
                     ((uint32_t)c << 8) | (uint32_t)d;
        net_put(base, (pp == 0) ? 0 : (0xFFFFFFFFu << (32 - pp)));
        g_net_range_set = 1;
        if (was && was != base) ids_infra_forget();      /* another network */
        if (pp >= 8) wardensig_set_home_net(base, net_mask());
    } else {
        g_net_range_set = 0;
    }
    ids_unlock();
}

/* Asked several times for every packet and changed by hand, so without a lock: a change goes into
 * another copy, and the old one stays untouched for the next seven. */
typedef struct { uint32_t base[IDS_MORE_NETS], mask[IDS_MORE_NETS]; int n; } IdsNets;
static IdsNets     g_more_nets[8];
static _Atomic int g_more_now;

void ids_set_more_networks(const uint32_t *base, const uint32_t *mask, int n) {
    ids_lock();
    const IdsNets *was = &g_more_nets[g_more_now];
    if (n > IDS_MORE_NETS) n = IDS_MORE_NETS;
    int same = was->n == n;
    for (int i = 0; i < n && same; i++) same = was->base[i] == (base[i] & mask[i]) && was->mask[i] == mask[i];
    if (!same) {
        const int next = (g_more_now + 1) % 8;
        IdsNets *to = &g_more_nets[next];
        for (int i = 0; i < n; i++) { to->base[i] = base[i] & mask[i]; to->mask[i] = mask[i]; }
        to->n = n;
        g_more_now = next;
    }
    ids_unlock();
}

int ids_ip_in_more_networks(uint32_t ip) {
    const IdsNets *m = &g_more_nets[g_more_now];
    for (int i = 0; i < m->n; i++)
        if ((ip & m->mask[i]) == m->base[i]) return 1;
    return 0;
}

/* IP, izlenen ağ kapsamında mı? (CIDR yoksa özel ağ fallback) */
static int ids_ip_in_scope(uint32_t ip) {
    if (devaddr_is_id(ip)) return 0;
    if (ids_ip_in_more_networks(ip)) return 1;
    if (g_net_range_set)
        return net_has(ip);
    uint8_t a = (uint8_t)(ip >> 24);
    if (a == 10) return 1;
    if (a == 172) {
        uint8_t b = (uint8_t)(ip >> 16);
        return (b >= 16 && b <= 31);
    }
    if (a == 192) return (uint8_t)(ip >> 16) == 168;
    if (a == 169) return (uint8_t)(ip >> 16) == 254;
    if (a == 127) return 1;
    return 0;
}

/* ---  RFC1918 + loopback + link-local + CGNAT özel adres mi? --- */
static int ids_ip_is_private(uint32_t ip) {
    if (devaddr_is_id(ip)) return devaddr_id_is_device(ip);
    if ((g_net_range_set && net_mask() && net_has(ip)) || ids_ip_in_more_networks(ip)) return 1;      /* ours, though public */
    uint8_t a = (uint8_t)(ip >> 24);
    uint8_t b = (uint8_t)(ip >> 16);
    if (a == 10) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    if (a == 192 && b == 168) return 1;
    if (a == 127) return 1;
    if (a == 169 && b == 254) return 1;
    if (a == 100 && b >= 64 && b <= 127) return 1; /* CGNAT 100.64.0.0/10 */
    return 0;
}

/* One of ours: in the scanned range or in another subnet of the site, whose
 * traffic arrives over a mirror port, a router's flow records or an agent. */
static int ids_ip_is_inside(uint32_t ip) {
    return ids_ip_in_scope(ip) || ids_ip_is_private(ip);
}

static int ids_is_web_port(uint16_t p) {
    return (p == 80 || p == 443 || p == 8080 || p == 8443);
}

static uint32_t ids_flow_hash(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp, uint8_t proto) {
    return slotidx_mix(slotidx_mix(slotidx_mix(src) ^ dst) ^ ((uint32_t)sp << 16 | dp)) ^ proto;
}

typedef struct {
    char     src[46], dst[46];
    uint16_t src_port, dst_port;
    uint8_t  proto, fdir;
    uint32_t dst_ip_u32;
    time_t   first_seen;
    uint64_t unreported;
} IdsFlowRepItem;

static int  ids_flow_report_collect(IdsFlow *f, int done, IdsFlowRepItem *out);
static void ids_flow_report_dispatch(const IdsFlowRepItem *r);

/* The flow's entry. A new one may take the place of the flow that was quiet the longest. */
static IdsFlow *ids_flow_get(uint32_t src, uint32_t dst, uint16_t sp,
                              uint16_t dp, uint8_t proto, int *created,
                              IdsFlowRepItem *evicted_out, int *has_evicted_out) {
    *created = 0;
    if (has_evicted_out) *has_evicted_out = 0;
    uint32_t h = ids_flow_hash(src, dst, sp, dp, proto);
    for (int i = slotidx_first(&g_flow_ix, h); i >= 0; i = slotidx_next(&g_flow_ix, i)) {
        IdsFlow *f = &g_flows[i];
        if (f->src_ip == src && f->dst_ip == dst &&
            f->src_port == sp && f->dst_port == dp && f->proto == proto) {
            slotidx_touch(&g_flow_ix, i);
            return f;
        }
    }
    IdsFlow *victim = &g_flows[slotidx_victim(&g_flow_ix)];
    if (victim->active && evicted_out && has_evicted_out)
        *has_evicted_out = ids_flow_report_collect(victim, 1, evicted_out);
    victim = &g_flows[slotidx_take(&g_flow_ix, h)];
    time_t now = ids_now_sec();
    memset(victim, 0, sizeof(*victim));
    victim->src_ip = src;
    victim->dst_ip = dst;
    victim->src_port = sp;
    victim->dst_port = dp;
    victim->proto = proto;
    victim->first_seen = now;
    victim->last_seen = now;
    victim->active = 1;
    *created = 1;
    return victim;
}

static int ids_host_find(uint32_t ip) {
    int i = slotidx_first(&g_host_ix, ip);
    while (i >= 0 && g_hosts[i].ip != ip) i = slotidx_next(&g_host_ix, i);
    return i;
}

static IdsHost *ids_host_get_or_create(uint32_t ip) {
    if (!ip || !g_hosts) return NULL;
    int i = ids_host_find(ip);
    if (i >= 0) slotidx_touch(&g_host_ix, i);
    else {
        i = slotidx_take(&g_host_ix, ip);
        memset(&g_hosts[i], 0, sizeof(g_hosts[i]));
        g_hosts[i].ip = ip;
        g_hosts[i].active = 1;
    }
    g_hosts[i].last_seen = ids_now_sec();
    return &g_hosts[i];
}

/* Uyarıdan gelen saldırı/kurban skoru (kapsamdaki hostlara) */
static void ids_host_credit(uint32_t ip, uint32_t points, uint32_t flag) {
    if (!ip || !points || !ids_ip_is_inside(ip)) return;
    IdsHost *h = ids_host_get_or_create(ip);
    if (!h) return;
    h->attack_score += points;
    if (h->attack_score > 100) h->attack_score = 100;
    h->flags |= flag;
}

static void ids_host_victim(uint32_t ip, uint32_t points, uint32_t flag) {
    if (!ip || !points || !ids_ip_is_inside(ip)) return;
    IdsHost *h = ids_host_get_or_create(ip);
    if (!h) return;
    h->victim_score += points;
    if (h->victim_score > 100) h->victim_score = 100;
    h->flags |= flag;
}

/* ---- SOC v3: host adi ogrenme ----
 * DHCP REQUEST (MAC -> bekleyen ad), DHCP ACK (MAC + yiaddr), mDNS A-kaydi
 * ve NBNS sorgulari IP -> ad ogretir; ilk ogrenilen ad kazanir. */
typedef struct {
    uint8_t  mac[6];
    char     name[64];
    time_t   ts;
} IdsNamePending;

#define IDS_NAME_PENDING 1024
static IdsNamePending g_name_pending[IDS_NAME_PENDING];
static int g_name_pending_count = 0;

static void ids_name_pending_set(const uint8_t mac[6], const char *name) {
    for (int i = 0; i < g_name_pending_count; i++) {
        if (memcmp(g_name_pending[i].mac, mac, 6) == 0) {
            strncpy(g_name_pending[i].name, name,
                    sizeof(g_name_pending[i].name) - 1);
            g_name_pending[i].ts = ids_now_sec();
            return;
        }
    }
    int i = g_name_pending_count;
    if (i < IDS_NAME_PENDING) g_name_pending_count++;
    else {
        i = 0;
        for (int k = 1; k < IDS_NAME_PENDING; k++)
            if (g_name_pending[k].ts < g_name_pending[i].ts) i = k;
    }
    memset(&g_name_pending[i], 0, sizeof(g_name_pending[i]));
    memcpy(g_name_pending[i].mac, mac, 6);
    strncpy(g_name_pending[i].name, name, sizeof(g_name_pending[i].name) - 1);
    g_name_pending[i].ts = ids_now_sec();
}

static const char *ids_name_pending_get(const uint8_t mac[6]) {
    for (int i = 0; i < g_name_pending_count; i++)
        if (memcmp(g_name_pending[i].mac, mac, 6) == 0)
            return g_name_pending[i].name;
    return NULL;
}

/* MAC/IP -> ad ogret; ilk ogrenilen kazanir */
static void ids_hostname_learn(uint32_t ip, const char *name) {
    if (!ip || !name || !name[0]) return;
    IdsHost *h = ids_host_get_or_create(ip);
    if (!h) return;
    if (!h->hostname[0])
        strncpy(h->hostname, name, sizeof(h->hostname) - 1);
}

/* mDNS yanitindaki A-kaydi IP'sine yanit adini bagla */
static void ids_hostname_from_mdns(const IdsPktInfo *pi) {
    if (!pi->mdns_ans_ip) return;
    if (!pi->dns_qname[0]) return;
    ids_hostname_learn(pi->mdns_ans_ip, pi->dns_qname);
}

/* Devices whose own traffic was analysed. Outlives the host table, which
 * forgets a device after a few quiet minutes. */
#define IDS_SEEN_MAX   32768   /* power of 2 */
#define IDS_SEEN_PROBE 16
#define IDS_SEEN_TTL   86400
typedef struct { uint32_t ip; uint32_t sent; time_t last; } IdsSeen;   /* sent: frames of its own */
static IdsSeen g_seen[IDS_SEEN_MAX];
static uint32_t ids_demo_parse_ip(const char *ip);

static IdsSeen *ids_seen_slot(uint32_t ip, int create) {
    uint32_t i = (ip * 2654435761u) >> 17;
    IdsSeen *old = NULL;
    for (int k = 0; k < IDS_SEEN_PROBE; k++) {
        IdsSeen *s = &g_seen[(i + (uint32_t)k) & (IDS_SEEN_MAX - 1)];
        if (s->ip == ip) return s;
        if (!old || s->last < old->last) old = s;
    }
    if (!create) return NULL;
    old->ip = ip;
    old->last = 0;
    old->sent = 0;
    return old;
}

static void ids_seen_mark(uint32_t src, uint32_t dst, time_t ts) {
    if (g_ids_sandbox_mode || src == g_local_ip || dst == g_local_ip ||
        (!devaddr_is_id(dst) && (dst >= 0xE0000000u || (dst & 0xFFu) == 0xFFu ||
        (net_mask() && (dst | net_mask()) == 0xFFFFFFFFu)))) return;
    if (src && ids_ip_is_inside(src)) ids_seen_slot(src, 1)->last = ts;
    IdsSeen *d = dst ? ids_seen_slot(dst, ids_ip_in_scope(dst)) : NULL;
    if (d) d->last = ts;
}

int ids_host_traffic_seen(const char *ip) {
    uint32_t raw = ids_demo_parse_ip(ip);
    if (!raw) return 0;
    ids_lock();
    const IdsSeen *s = ids_seen_slot(raw, 0);
    int seen = s && time(NULL) - s->last < IDS_SEEN_TTL;
    ids_unlock();
    return seen;
}

/* A sleeping computer is left out on purpose: its network card still answers
 * ARP, but asks for nothing and sends no IP. */
static void ids_sent_mark(const IdsPktInfo *pi) {
    uint32_t ip = pi->is_arp ? (pi->arp_opcode == 1 ? pi->arp_sender_ip : 0) : pi->src_ip;
    if (ip && !g_ids_sandbox_mode && ip != g_local_ip && ids_ip_is_inside(ip)) ids_seen_slot(ip, 1)->sent++;
}

uint32_t ids_host_sent_count(const char *ip) {
    uint32_t raw = ids_demo_parse_ip(ip);
    if (!raw) return 0;
    ids_lock();
    const IdsSeen *s = ids_seen_slot(raw, 0);
    uint32_t n = s ? s->sent : 0;
    ids_unlock();
    return n;
}

/* Her pakette çağrılır: akış sayacını ve host istatistiklerini günceller */
static void ids_flow_update(const IdsPktInfo *pi, const PacketRecord *pkt) {
    int raise_nx = 0, nx_sure = 0;
    IdsPktInfo nx_pi;
    char nx_desc[160] = "";
    int do_fastflux = 0;
    IdsFlowRepItem evicted_flow;
    int has_evicted = 0;

    ids_lock();
    ids_sent_mark(pi);
    if (pi->is_arp) {
        /* ARP: akış yok; yalnızca host görünürlüğü (last_seen) */
        if (pi->arp_sender_ip && ids_ip_is_inside(pi->arp_sender_ip)) {
            IdsHost *h = ids_host_get_or_create(pi->arp_sender_ip);
            if (h) h->last_seen = ids_now_sec();
        }
        ids_unlock();
        return;
    }

    uint8_t proto = pi->is_tcp ? 6 : (pi->is_udp ? 17 : (pi->is_icmp ? 1 : (pi->is_icmpv6 ? 58 : 0)));
    if (!proto) { ids_unlock(); return; }

    int created = 0;
    IdsFlow *f = ids_flow_get(pi->src_ip, pi->dst_ip, pi->src_port,
                              pi->dst_port, proto, &created,
                              &evicted_flow, &has_evicted);
    if (!f) { ids_unlock(); return; }
    f->pkt_count++;
    if (pkt && pkt->length > 0) f->byte_count += (uint32_t)pkt->length;
    if (pi->is_tcp) {
        int is_syn = (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10);
        if (is_syn) f->syn_count++;
        if (pi->tcp_flags & 0x04) f->rst_count++;
    }
    f->last_seen = ids_now_sec();
    if (!pi->is_broadcast && !pi->is_multicast) ids_seen_mark(pi->src_ip, pi->dst_ip, f->last_seen);

    /* Host sayaçları — yalnızca kapsamdaki IP'ler için host açılır */
    if (ids_ip_is_inside(pi->src_ip)) {
        IdsHost *h = ids_host_get_or_create(pi->src_ip);
        if (h) {
            h->sent_pkts++;
            h->last_seen = f->last_seen;
            if (created) h->flows_as_src++;
        }
    }
    /* Outside the scanned range a target may not exist at all: only one that has spoken counts. */
    if (pi->src_ip != pi->dst_ip && (ids_ip_in_scope(pi->dst_ip) || ids_host_find(pi->dst_ip) >= 0)) {
        IdsHost *h = ids_host_get_or_create(pi->dst_ip);
        if (h) {
            h->recv_pkts++;
            h->last_seen = f->last_seen;
            if (created) h->flows_as_dst++;
        }
    }

    /* ---- SOC v3: DNS/metadata ogrenme (yalnizca UDP) ---- */
    if (pi->is_udp) {
        IdsHost *sh = ids_ip_is_inside(pi->src_ip)
                          ? ids_host_get_or_create(pi->src_ip) : NULL;

        /* DHCP REQUEST: MAC -> ad bekle; DHCP ACK: MAC -> IP ad ogren */
        if ((pi->dst_port == 67 || pi->dst_port == 68) && pi->dhcp_op == 1 &&
            !ids_mac_zero(pi->dhcp_chaddr) && pi->dhcp_hostname[0]) {
            ids_name_pending_set(pi->dhcp_chaddr, pi->dhcp_hostname);
        }
        if ((pi->dst_port == 67 || pi->dst_port == 68) && pi->dhcp_op == 2 &&
            pi->dhcp_yiaddr && !ids_mac_zero(pi->dhcp_chaddr)) {
            const char *nm = ids_name_pending_get(pi->dhcp_chaddr);
            if (nm) ids_hostname_learn(pi->dhcp_yiaddr, nm);
        }
        /* mDNS yaniti: A-kaydi IP'sine ad bagla */
        if (pi->dst_port == 5353 && pi->dns_is_response && pi->mdns_ans_ip)
            ids_hostname_from_mdns(pi);
        /* NetBIOS: the name that the sender registers */
        if (pi->dst_port == 137 && pi->nbns_name[0] && sh)
            ids_hostname_learn(pi->src_ip, pi->nbns_name);

        /* DNS sorgusu VE yaniti (UDP/53 veya TCP/53): DGA (SLD + NXDOMAIN orani),
         * Shannon entropi + TXT boyutu DNS tunelleme, ve Fast-Flux C2 analizi. */
    }
    if ((pi->is_udp || pi->is_tcp) && (pi->dst_port == 53 || pi->src_port == 53) && pi->is_dns) {
        IdsHost *sh = ids_ip_is_inside(pi->src_ip)
                          ? ids_host_get_or_create(pi->src_ip) : NULL;
        time_t now = ids_now_sec();
        if (pi->dns_is_response) {
            /* Do not flag Ashwire's own local DNS lookups (PTR/GeoIP/feeds/browser) */
            int is_self_resp = (!g_ids_sandbox_mode && g_local_ip && pi->dst_ip == g_local_ip);
            IdsHost *ch = (!is_self_resp && ids_ip_is_inside(pi->dst_ip))
                              ? ids_host_get_or_create(pi->dst_ip) : NULL;
            if (ch) {
                if (ch->dns_win_start == 0 || now - ch->dns_win_start > 300) {
                    ch->dns_win_start = now;
                    ch->dns_resp_count = 0;
                    ch->dns_nxdomain_count = ch->dns_nx_made_up = ch->dns_ok_count = 0;
                    ch->dns_nx_alerted = 0;
                    ch->dns_qcount = 0;
                    ch->dns_dcount = 0;
                    ch->flags &= ~(IDS_F_DNS | IDS_F_TUNNEL);
                }
                ch->dns_last_server = pi->src_ip;
                ch->dns_resp_count++;
                char reg[256] = "";
                if (!ids_dns_noise(pi->dns_qname)) ids_registrable_domain(pi->dns_qname, reg, (int)sizeof(reg));
                if (reg[0] && (pi->dns_rcode == 3 || pi->dns_ans_ip_count > 0)) {
                    const int gone = pi->dns_rcode == 3;
                    uint32_t *seen = gone ? ch->dns_nx_seen : ch->dns_ok_seen, *n = gone ? &ch->dns_nxdomain_count : &ch->dns_ok_count;
                    const uint32_t hash = slotidx_hash_str(reg);
                    uint32_t k = 0;
                    while (k < *n && k < 64 && seen[k] != hash) k++;
                    if (k == *n && k < 64) {
                        seen[(*n)++] = hash;
                        if (gone) ch->dns_nx_made_up += (uint32_t)ids_label_generated(reg);
                    }
                }
                if (pi->dns_txt_bytes >= 180) {
                    if (ch->dns_tunnel_win == 0 || now - ch->dns_tunnel_win > 60) {
                        ch->dns_tunnel_win = now;
                        ch->dns_tunnel_hits = 0;
                    }
                    ch->dns_tunnel_hits++;
                    if (ch->dns_tunnel_hits >= 3) ch->dns_pending_tunnel = 1;
                }
                if (!ch->dns_nx_alerted && ch->dns_nxdomain_count >= 15 &&
                    ch->dns_nxdomain_count >= 2 * ch->dns_ok_count) {
                    ch->dns_nx_alerted = 1;
                    nx_sure = ch->dns_nx_made_up * 2 >= ch->dns_nxdomain_count;
                    nx_pi = *pi;
                    nx_pi.src_ip = pi->dst_ip;
                    nx_pi.dst_ip = pi->src_ip;
                    nx_pi.src_port = pi->dst_port;
                    nx_pi.dst_port = pi->src_port;
                    snprintf(nx_pi.src_ip_str, sizeof(nx_pi.src_ip_str), "%s", pi->dst_ip_str);
                    snprintf(nx_pi.dst_ip_str, sizeof(nx_pi.dst_ip_str), "%s", pi->src_ip_str);
                    snprintf(nx_desc, sizeof(nx_desc),
                             "%u different domains do not exist, %u do; %u of them look made up by a program",
                             ch->dns_nxdomain_count, ch->dns_ok_count, ch->dns_nx_made_up);
                    raise_nx = 1;
                }
            }
            if (!is_self_resp && pi->dns_ans_ip_count > 0) do_fastflux = 1;
        } else if (pi->dns_qdcount > 0 && pi->dns_qname[0] && sh) {
            if (sh->dns_win_start == 0 || now - sh->dns_win_start > 300) {
                sh->dns_win_start = now;
                sh->dns_resp_count = 0;
                sh->dns_nxdomain_count = sh->dns_nx_made_up = sh->dns_ok_count = 0;
                sh->dns_nx_alerted = 0;
                sh->dns_qcount = 0;
                sh->dns_dcount = 0;
                sh->flags &= ~(IDS_F_DNS | IDS_F_TUNNEL);
            }
            sh->dns_last_server = pi->dst_ip;
            const char *qn = pi->dns_qname;
            int noise = ids_dns_noise(qn);
            if (!noise) {
                char reg[256];
                ids_registrable_domain(qn, reg, (int)sizeof(reg));
                sh->dns_qcount++;
                if (!ids_domain_trusted(reg)) {
                    int dup = 0;
                    for (int i = 0; i < (int)sh->dns_dcount && i < 40; i++) {
                        if (strcmp(sh->dns_domains[i], reg) == 0) { dup = 1; break; }
                    }
                    if (!dup && sh->dns_dcount < 40 && ids_label_generated(reg)) {
                        strncpy(sh->dns_domains[sh->dns_dcount], reg,
                                sizeof(sh->dns_domains[0]) - 1);
                        sh->dns_dcount++;
                    }

                    /* Faz 1: Shannon-entropy DNS tunneling (requires >=24B high-entropy
                     * leftmost label repeated >=3x in 60s -> eliminates 1-packet vercel/CDN FPs!) */
                    const char *p = qn;
                    int l = 0;
                    while (*p && *p != '.') { l++; p++; }
                    int digits = 0, letters = 0;
                    for (int k = 0; k < l; k++) {
                        char c = qn[k];
                        if (c >= '0' && c <= '9') digits++;
                        else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) letters++;
                    }
                    if (l >= 24 && digits > 0 && letters > 0) {
                        double ent = ids_label_shannon_entropy(qn, l);
                        if (ent >= 3.6) {
                            if (sh->dns_tunnel_win == 0 || now - sh->dns_tunnel_win > 60) {
                                sh->dns_tunnel_win = now;
                                sh->dns_tunnel_hits = 0;
                            }
                            /* The same long name again is a cache that forgets. */
                            const uint32_t dom = slotidx_hash_str(reg), full = slotidx_hash_str(qn);
                            if (sh->dns_tunnel_dom != dom) { sh->dns_tunnel_dom = dom; sh->dns_tunnel_hits = 0; }
                            int k = 0;
                            while (k < sh->dns_tunnel_hits && k < 10 && sh->dns_tunnel_seen[k] != full) k++;
                            if (k == sh->dns_tunnel_hits && k < 10) sh->dns_tunnel_seen[sh->dns_tunnel_hits++] = full;
                            if (sh->dns_tunnel_hits >= 10) sh->dns_pending_tunnel = 1;
                        }
                    }
                }
            }
        }
    }
    ids_unlock();

    if (has_evicted) ids_flow_report_dispatch(&evicted_flow);
    if (pi->is_udp && pi->dhcp_op == 2 && pi->dhcp_msgtype == 5 && pi->dhcp_yiaddr && !ids_mac_zero(pi->dhcp_chaddr)) {
        char ip[46];
        ids_ip_to_str(pi->dhcp_yiaddr, ip, sizeof(ip));
        behavior_device_at(pi->dhcp_chaddr, ip);
    }
    if (raise_nx) {
        int ai = ids_raise_alert_ev("Suspected DGA (NXDOMAIN Storm)", nx_sure ? "CRITICAL" : "MEDIUM",
                                    nx_sure ? SCORE_KRITIK : SCORE_ORTA, &nx_pi, nx_desc,
                                    IDS_EV_REPEATED | IDS_EV_THRESHOLD_MET | (nx_sure ? IDS_EV_PAYLOAD_MATCH : 0));
        ids_dns_points(nx_pi.src_ip, IDS_F_DNS, 20, ai);
    }
    ids_infra_note(pi);
    if (do_fastflux) { ids_pdns_learn(pi); ids_fastflux_observe(pi); }
}

/* A muted rule (alert -2) must not make the device look bad by the back door. */
static void ids_dns_points(uint32_t ip, uint32_t flag, uint32_t points, int alert) {
    if (alert == -2) return;
    ids_lock();
    int i = ids_host_find(ip);
    if (i >= 0) {
        g_hosts[i].flags |= flag;
        g_hosts[i].attack_score += points;
        if (g_hosts[i].attack_score > 100) g_hosts[i].attack_score = 100;
    }
    ids_unlock();
}

/* Collect outgoing bytes of a flow while g_ids_lock is held. */
static int ids_flow_report_collect(IdsFlow *f, int done, IdsFlowRepItem *out) {
    uint64_t unreported = f->byte_count > f->beh_reported_bytes ? f->byte_count - f->beh_reported_bytes : 0;
    if (!unreported || (!done && unreported < (1ULL << 20))) return 0;
    uint8_t fdir = ids_classify_direction_u32(f->src_ip, f->dst_ip, 0);
    f->beh_reported_bytes = f->byte_count;
    if (fdir != IDS_DIR_OUTBOUND && fdir != IDS_DIR_LATERAL) return 0;
    ids_ip_to_str(f->src_ip, out->src, sizeof(out->src));
    ids_ip_to_str(f->dst_ip, out->dst, sizeof(out->dst));
    out->src_port = f->src_port;
    out->dst_port = f->dst_port;
    out->proto = f->proto;
    out->fdir = fdir;
    out->dst_ip_u32 = f->dst_ip;
    out->first_seen = f->first_seen;
    out->unreported = unreported;
    return 1;
}

static void ids_flow_report_dispatch(const IdsFlowRepItem *r) {
    behavior_observe_flow(r->src, r->dst, r->dst_port, r->proto, r->fdir, r->unreported, NULL, NULL);
    /* Faz 2: feed outbound flow closures & data bursts into 16K C2 beacon engine */
    if (r->fdir == IDS_DIR_OUTBOUND && !ids_is_self_control_plane(r->dst_ip_u32, r->dst_port)) {
        uint32_t bsz = (r->unreported > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)r->unreported;
        /* Dated by its start: dated by its end, a connection whose
         * SYN was already counted would count as a second callback. */
        ids_observe_beacon(r->src, r->dst, r->src_port, r->dst_port,
                           (double)r->first_seen, bsz, NULL);
    }
}

/* Saniyede bir: zaman aşımı, per-host analiz, skor bozunumu */
static void ids_flow_analysis(void) {
    ids_lock();
    time_t now = ids_now_sec();
    if (now - g_last_flow_analysis < 1) {
        ids_unlock();
        return;
    }
    g_last_flow_analysis = now;

    IdsFlowRepItem *reps = NULL;
    int rep_n = 0, rep_cap = 0;

    typedef struct {
        uint32_t    src_ip;
        uint32_t    dst_ip;
        const char *sig;
        const char *sev;
        double      score;
        uint8_t     ev;
        uint32_t    flag, points;
        char        desc[128];
    } PendDnsAlert;
    PendDnsAlert dns_alerts[32];
    int dns_alert_n = 0;

    int ac = 0, hc = 0;
    for (int i = 0; i < g_flow_ix.used; i++) {
        IdsFlow *f = &g_flows[i];
        if (!f->active) continue;
        int expired = (now - f->last_seen > IDS_FLOW_TIMEOUT);
        IdsFlowRepItem item;
        if (ids_flow_report_collect(f, expired, &item)) {
            if (rep_n >= rep_cap) {
                int nc = rep_cap ? rep_cap * 2 : 32;
                IdsFlowRepItem *nr = realloc(reps, (size_t)nc * sizeof(*nr));
                if (nr) { reps = nr; rep_cap = nc; }
            }
            if (rep_n < rep_cap) reps[rep_n++] = item;
        }
        if (expired) {
            f->active = 0;
            slotidx_drop(&g_flow_ix, i);
        } else ac++;
    }

    for (int hi = 0; hi < g_host_ix.used; hi++) {
        IdsHost *h = &g_hosts[hi];
        if (!h->active) continue;
        if (now - h->last_seen > IDS_HOST_TIMEOUT) {
            h->active = 0;
            slotidx_drop(&g_host_ix, hi);
            continue;
        }
        hc++;

        /* ---- SOC v3: DNS DGA / tunel analizi (saniyede bir) ---- */
        {
            int dga_hit = h->dns_dcount >= DGA_MIN_DCOUNT;
            if (dga_hit && !(h->flags & IDS_F_DNS)) {
                h->flags |= IDS_F_DNS;
                h->dns_pending_alert = 1;
            }
        }
        if (h->dns_pending_alert) {
            h->dns_pending_alert = 0;
            if (dns_alert_n < 32) {
                PendDnsAlert *pa = &dns_alerts[dns_alert_n++];
                pa->src_ip = h->ip;
                pa->dst_ip = h->dns_last_server ? h->dns_last_server : g_gateway_ip;
                pa->sig = "Suspected DGA (C2)";
                pa->sev = "HIGH";
                pa->ev = IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED;
                pa->flag = IDS_F_DNS;
                pa->points = 10;
                pa->score = SCORE_KRITIK;
                snprintf(pa->desc, sizeof(pa->desc),
                         "asked for %u domains that look made up by a program within 5 minutes", h->dns_dcount);
            }
        }
        if (h->dns_pending_tunnel) {
            h->dns_pending_tunnel = 0;
            if (!(h->flags & IDS_F_TUNNEL)) {
                h->flags |= IDS_F_TUNNEL;
                if (dns_alert_n < 32) {
                    PendDnsAlert *pa = &dns_alerts[dns_alert_n++];
                    pa->src_ip = h->ip;
                    pa->dst_ip = h->dns_last_server ? h->dns_last_server : g_gateway_ip;
                    pa->sig = "DNS Tunneling (C2)";
                    pa->sev = "CRITICAL";
                    pa->score = SCORE_KRITIK;
                    pa->ev = IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED | IDS_EV_PAYLOAD_MATCH;
                    pa->flag = IDS_F_TUNNEL;
                    pa->points = 15;
                    snprintf(pa->desc, sizeof(pa->desc),
                             "10 and more long, random names of one domain in a minute: data can travel in them");
                }
            }
        }

        if (g_last_score_decay == 0) g_last_score_decay = now;
        if (now - g_last_score_decay >= 30) {
            if (h->attack_score > 0) h->attack_score--;
            if (h->victim_score > 0) h->victim_score--;
        }
    }
    if (g_last_score_decay > 0 && now - g_last_score_decay >= 30)
        g_last_score_decay = now;

    g_ids.active_flows = (uint32_t)ac;
    g_ids.host_count = (uint32_t)hc;
    ids_unlock();

    for (int i = 0; i < rep_n; i++) ids_flow_report_dispatch(&reps[i]);
    free(reps);
    for (int i = 0; i < dns_alert_n; i++) {
        IdsPktInfo pi;
        memset(&pi, 0, sizeof(pi));
        pi.src_ip = dns_alerts[i].src_ip;
        pi.dst_ip = dns_alerts[i].dst_ip;
        pi.dst_port = 53;
        pi.is_udp = 1;
        int ai = ids_raise_alert_ev(dns_alerts[i].sig, dns_alerts[i].sev, dns_alerts[i].score,
                                    &pi, dns_alerts[i].desc, dns_alerts[i].ev);
        ids_dns_points(pi.src_ip, dns_alerts[i].flag, dns_alerts[i].points, ai);
    }
}

/* Saldırı skoruna göre azalan sıralama (snapshot için) */
static int ids_host_cmp_desc(const void *a, const void *b) {
    const IdsHostThreat *ha = (const IdsHostThreat *)a;
    const IdsHostThreat *hb = (const IdsHostThreat *)b;
    if (ha->attack_score != hb->attack_score)
        return ha->attack_score > hb->attack_score ? -1 : 1;
    if (ha->victim_score != hb->victim_score)
        return ha->victim_score > hb->victim_score ? -1 : 1;
    return strcmp(ha->ip, hb->ip);
}

static int ids_host_idx_cmp_desc(const void *a, const void *b) {
    int ia = *(const int *)a;
    int ib = *(const int *)b;
    const IdsHost *ha = &g_hosts[ia];
    const IdsHost *hb = &g_hosts[ib];
    if (ha->attack_score != hb->attack_score)
        return ha->attack_score > hb->attack_score ? -1 : 1;
    if (ha->victim_score != hb->victim_score)
        return ha->victim_score > hb->victim_score ? -1 : 1;
    return ha->ip < hb->ip ? -1 : (ha->ip > hb->ip ? 1 : 0);
}

/* What remains of a device's score and labels once the alerts an analyst marked
 * as false positive are taken out. attacker = 1: alerts it caused, 0: received. */
static void ids_without_dismissed(const char *ip, int attacker, uint32_t *score, uint32_t *flags) {
    uint32_t fp_flags = 0, live_flags = 0, fp_pts = 0, live_pts = 0;
    int fp = 0;
    if (!*score && !*flags) return;
    for (int i = 0; i < g_alert_count; i++) {
        const IdsGuiAlert *a = &g_alert_buf[i];
        if (strcmp(attacker ? a->src_ip : a->dst_ip, ip) != 0 ||
            ids_is_context_row(a->sig_name, a->severity)) continue;
        if (a->status == IDS_ALERT_STATUS_FALSEPOS ||
            a->status == IDS_ALERT_STATUS_RESOLVED) {
            fp++;
            fp_pts += ids_sev_points(a->severity);
            fp_flags |= ids_sig_flags(a->sig_name);
        } else {
            live_pts += ids_sev_points(a->severity);
            live_flags |= ids_sig_flags(a->sig_name);
        }
    }
    if (!fp) return;
    *flags &= ~(fp_flags & ~live_flags);
    /* With a full list, older alerts that still count are no longer in it. */
    uint32_t keep = live_pts;
    if (g_alert_count >= IDS_MAX_GUI_ALERTS && *score > fp_pts && *score - fp_pts > keep)
        keep = *score - fp_pts;
    if (*score > keep) *score = keep;
}

static int ids_incident_dismissed(const IdsIncidentInt *ic) {
    char att[46], vic[46];
    uint32_t fp = 0;
    ids_ip_to_str(ic->attacker, att, sizeof(att));
    ids_ip_to_str(ic->victim, vic, sizeof(vic));
    for (int i = 0; i < g_alert_count; i++) {
        const IdsGuiAlert *a = &g_alert_buf[i];
        if (strcmp(a->src_ip, att) != 0 || strcmp(a->dst_ip, vic) != 0 ||
            ids_is_context_row(a->sig_name, a->severity)) continue;
        if (a->status != IDS_ALERT_STATUS_FALSEPOS &&
            a->status != IDS_ALERT_STATUS_RESOLVED) return 0;
        fp++;
    }
    return fp > 0 && (g_alert_count < IDS_MAX_GUI_ALERTS || fp >= ic->alert_count);
}

int ids_get_host_threat_snapshot(IdsHostThreatSnapshot *out) {
    if (!out) return 0;
    ids_lock();
    memset(out, 0, sizeof(*out));
    out->window_start = time(NULL);

    /* Tüm aktif hostları toplayıp ÖNCE skora göre sırala, SONRA sınıra kadar al */
    int nh = g_host_ix.used, nf = g_flow_ix.used, active_n = 0;
    int *active_idx = malloc(sizeof(int) * (size_t)(nh + 1));
    /* The flows of each device: of[start[h] .. start[h + 1]) */
    int *start = calloc((size_t)nh + 2, sizeof(int));
    int *of = malloc(sizeof(int) * (2 * (size_t)nf + 1));
    int *ends = malloc(sizeof(int) * (2 * (size_t)nf + 1));
    if (!active_idx || !start || !of || !ends) { nh = nf = 0; }
    for (int i = 0; i < nh; i++)
        if (g_hosts[i].active) active_idx[active_n++] = i;
    if (active_n > 1)
        qsort(active_idx, (size_t)active_n, sizeof(int), ids_host_idx_cmp_desc);
    for (int fi = 0; fi < nf; fi++) {
        const IdsFlow *f = &g_flows[fi];
        int a = f->active ? ids_host_find(f->src_ip) : -1, b = f->active ? ids_host_find(f->dst_ip) : -1;
        if (a < 0 || a >= nh) a = -1;
        if (b < 0 || b >= nh) b = -1;
        if (a == b) a = b = -1;
        ends[2 * fi] = a;
        ends[2 * fi + 1] = b;
        if (a >= 0) start[a + 1]++;
        if (b >= 0) start[b + 1]++;
        out->total_flows += f->active != 0;
    }
    for (int i = 0; i < nh; i++) start[i + 1] += start[i];
    for (int e = 2 * nf - 1; e >= 0; e--)
        if (ends[e] >= 0) of[--start[ends[e] + 1]] = e / 2;
    /* start[h + 1] now holds where h begins; the next one's begin is where h ends. */
    if (nh) memmove(start, start + 1, sizeof(int) * (size_t)nh);
    int total_ends = 0;
    for (int e = 0; e < 2 * nf; e++) total_ends += ends[e] >= 0;
    if (nh) start[nh] = total_ends;

    int take = (active_n < IDS_MAX_HOSTS) ? active_n : IDS_MAX_HOSTS;
    out->active_hosts = active_n;
    int n = 0;
    for (int k_idx = 0; k_idx < take; k_idx++) {
        IdsHost *h = &g_hosts[active_idx[k_idx]];

        IdsHostThreat *t = &out->hosts[n];
        memset(t, 0, sizeof(*t));
        ids_ip_to_str(h->ip, t->ip, sizeof(t->ip));
        t->ip_raw = h->ip;
        t->is_gateway = (g_gateway_ip && h->ip == g_gateway_ip);
        t->is_local = (g_local_ip && h->ip == g_local_ip);
        t->attack_score = h->attack_score;
        t->victim_score = h->victim_score;
        t->total_sent = h->sent_pkts;
        t->total_recv = h->recv_pkts;
        t->flows_as_src = h->flows_as_src;
        t->flows_as_dst = h->flows_as_dst;
        t->flags = h->flags;
        ids_without_dismissed(t->ip, 1, &t->attack_score, &t->flags);
        ids_without_dismissed(t->ip, 0, &t->victim_score, &t->flags);
        t->last_seen = h->last_seen;
        strncpy(t->hostname, h->hostname, sizeof(t->hostname) - 1);

        /* En çok paket gidilen hedef / gelinen kaynak (64 kayıtlık özet) */
        typedef struct { uint32_t ip; uint64_t pkts; } PeerAgg;
        PeerAgg vp[64];
        PeerAgg ap[64];
        int vn = 0, an = 0;
        uint32_t uips[128], uports[128];
        int un_ips = 0, un_ports = 0;
        for (int o = start[active_idx[k_idx]]; o < start[active_idx[k_idx] + 1]; o++) {
            const IdsFlow *f = &g_flows[of[o]];
            if (f->src_ip == h->ip) {
                int u = 0;
                while (u < un_ips && uips[u] != f->dst_ip) u++;
                if (u == un_ips && u < 128) uips[un_ips++] = f->dst_ip;
                for (u = 0; u < un_ports && uports[u] != f->dst_port; u++) {}
                if (u == un_ports && u < 128 && f->dst_port) uports[un_ports++] = f->dst_port;
                int k = -1;
                for (int j = 0; j < vn; j++)
                    if (vp[j].ip == f->dst_ip) { k = j; break; }
                if (k < 0 && vn < 64) {
                    k = vn++;
                    vp[k].ip = f->dst_ip;
                    vp[k].pkts = 0;
                }
                if (k >= 0) vp[k].pkts += f->pkt_count;
            } else if (f->dst_ip == h->ip && f->src_ip != h->ip) {
                int k = -1;
                for (int j = 0; j < an; j++)
                    if (ap[j].ip == f->src_ip) { k = j; break; }
                if (k < 0 && an < 64) {
                    k = an++;
                    ap[k].ip = f->src_ip;
                    ap[k].pkts = 0;
                }
                if (k >= 0) ap[k].pkts += f->pkt_count;
            }
        }
        t->unique_target_ips = un_ips ? (uint32_t)un_ips : h->unique_target_ips;
        t->unique_target_ports = un_ports ? (uint32_t)un_ports : h->unique_target_ports;
        uint64_t maxp = 0;
        for (int j = 0; j < vn; j++) {
            if (vp[j].pkts > maxp) {
                maxp = vp[j].pkts;
                ids_ip_to_str(vp[j].ip, t->top_victim_ip, sizeof(t->top_victim_ip));
            }
        }
        maxp = 0;
        for (int j = 0; j < an; j++) {
            if (ap[j].pkts > maxp) {
                maxp = ap[j].pkts;
                ids_ip_to_str(ap[j].ip, t->top_attacker_ip,
                              sizeof(t->top_attacker_ip));
            }
        }

        if (t->attack_score >= 80)
            strncpy(t->status, "CRITICAL ATTACKER", sizeof(t->status) - 1);
        else if (t->attack_score >= 40)
            strncpy(t->status, "ATTACKER", sizeof(t->status) - 1);
        else if (t->attack_score >= 15)
            strncpy(t->status, "SUSPICIOUS", sizeof(t->status) - 1);
        else
            strncpy(t->status, "CLEAN", sizeof(t->status) - 1);
        n++;
    }

    qsort(out->hosts, n, sizeof(IdsHostThreat), ids_host_cmp_desc);
    out->count = n;

    ids_unlock();
    free(active_idx);
    free(start);
    free(of);
    free(ends);
    return n;
}

int ids_get_flows_snapshot(IdsFlowSnapshot *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    ids_lock();
    int n = 0;
    for (int i = g_flow_ix.newest; i >= 0 && n < max_count; i = g_flow_ix.older[i]) {
        const IdsFlow *f = &g_flows[i];
        if (!f->active || !f->src_ip || !f->dst_ip) continue;
        IdsFlowSnapshot *s = &out[n++];
        memset(s, 0, sizeof(*s));
        ids_ip_to_str(f->src_ip, s->src_ip, sizeof(s->src_ip));
        ids_ip_to_str(f->dst_ip, s->dst_ip, sizeof(s->dst_ip));
        s->src_port   = f->src_port;
        s->dst_port   = f->dst_port;
        s->proto      = f->proto;
        s->pkt_count  = f->pkt_count;
        s->byte_count = f->byte_count;
        s->last_seen  = f->last_seen;
    }
    ids_unlock();
    return n;
}

static void ids_table_clear(void *table, size_t entry, SlotIndex *ix) {
    if (table) memset(table, 0, entry * (size_t)ix->used);
    slotidx_clear(ix);
}

void ids_clear_host_data(void) {
    ids_lock();
    ids_table_clear(g_flows, sizeof(*g_flows), &g_flow_ix);
    ids_table_clear(g_hosts, sizeof(*g_hosts), &g_host_ix);
    memset(g_seen, 0, sizeof(g_seen));
    memset(g_name_pending, 0, sizeof(g_name_pending));
    g_name_pending_count = 0;
    memset(g_incidents, 0, sizeof(g_incidents));
    g_incident_count = 0;
    g_last_flow_analysis = 0;
    g_last_score_decay = 0;
    g_ids.active_flows = 0;
    g_ids.host_count = 0;
    g_ids.incident_count = 0;
    ids_unlock();
}

/* ==================================================================
 *   KURAL EŞİKLERİ
 * ================================================================== */

/* ---  "Ortak servis" portları: bilinmeyen yüksek port
 * dinleme tespitinde (level 0) bunlar şüphe sayılmaz (FP önleme) --- */
static int ids_port_is_common_service(uint16_t p) {
    switch (p) {
        case 21: case 22: case 23: case 25: case 53: case 67: case 68:
        case 80: case 110: case 123: case 137: case 138: case 139: case 143:
        case 161: case 389: case 443: case 445: case 465: case 514:
        case 587: case 631: case 636: case 873: case 993: case 995:
        case 1080: case 1433: case 1521: case 3306: case 3389: case 5432:
        case 5900: case 5901: case 6379: case 8080: case 8443: case 8888:
        case 11211: case 27017: case 5353:
            return 1;
        default:
            return 0;
    }
}

/* ---  Binary protokol portları: shellcode eşiği burada yükselir --- */
static int ids_port_is_binary_proto(uint16_t p) {
    switch (p) {
        case 445: case 139: case 137: case 138:   /* SMB/NetBIOS */
        case 3306: case 5432:                     /* MySQL/PostgreSQL */
        case 27017: case 6379: case 11211:        /* MongoDB/Redis/Memcached */
        case 3389: case 5900: case 5901:          /* RDP/VNC */
            return 1;
        default:
            return 0;
    }
}

/* ---  TLS portları: şifreli içerikte payload imzası aranmaz --- */
static int ids_port_is_tls(uint16_t p) {
    switch (p) {
        case 443: case 8443: case 465: case 993: case 995: case 587:
            return 1;
        default:
            return 0;
    }
}

static const char *brute_force_name(uint16_t dport) {
    switch (dport) {
        case 22:   return "SSH Brute Force";
        case 21:   return "FTP Brute Force";
        case 3389: return "RDP Brute Force";
        case 3306: return "MySQL Brute Force";
        case 5432: return "PostgreSQL Brute Force";
        case 6379: return "Redis Brute Force";
        case 23:   return "Telnet Brute Force";
        case 445:  return "SMB Brute Force";
        case 1433: return "SQL Server Brute Force";
        case 5900: return "VNC Brute Force";
        case 25: case 587: case 110: case 143: return "Mail Brute Force";
        default:   return "Web Login Brute Force";
    }
}

/* ==================================================================
 *   BINDING MAP — IP↔MAC esleme takibi (MAC degisimi / spoof icin)
 * ================================================================== */

#define IDS_BIND_MAX     8192
#define IDS_BIND_STABLE  5   /* [D6] degisiklik uyarisi icin gereken kararli gozlem */
#define IDS_BIND_ALERT_COOLDOWN 300 /* [D6] binding uyari susturma (sn) */
#define IDS_BIND_FAST_WIN 5   /* [D6] hizli (spoof) degisim penceresi (sn) */

typedef struct {
    uint32_t ip;
    uint8_t  mac[6];
    uint8_t  prev_mac[6];  /* [D6] degisiklik oncesi MAC (kanit/rapor) */
    int      mac_change_count; /* [D6] toplam MAC degisiklik sayisi */
    time_t   first_change; /* [D6] ilk degisiklik zamani */
    time_t   last_change;  /* [D6] son degisiklik zamani (hizli penceresi) */
    int      seen;          /* bu MAC ile gozlenme sayisi */
    time_t   last_seen;
    time_t   last_alert;
    int      valid;
} IdsBinding;

static IdsBinding *g_bindings;
static SlotIndex   g_binding_ix;

static int ids_binding_find(uint32_t ip) {
    int i = slotidx_first(&g_binding_ix, ip);
    while (i >= 0 && g_bindings[i].ip != ip) i = slotidx_next(&g_binding_ix, i);
    if (i >= 0) slotidx_touch(&g_binding_ix, i);
    return i;
}

/* Who did it, for a memory that outlives an IP address: the MAC address of a device of ours. */
static void ids_who(const char *ip, char out[46]) {
    char own[46];
    devaddr_device(ip, own);
    const uint32_t v4 = devaddr_parse(own);
    snprintf(out, 46, "%s", own[0] ? own : ip);
    if (!v4 || devaddr_is_id(v4)) return;
    ids_lock();
    const int at = g_bindings ? ids_binding_find(v4) : -1;
    if (at >= 0 && !ids_mac_zero(g_bindings[at].mac))
        snprintf(out, 46, "%02x:%02x:%02x:%02x:%02x:%02x", g_bindings[at].mac[0], g_bindings[at].mac[1], g_bindings[at].mac[2], g_bindings[at].mac[3], g_bindings[at].mac[4], g_bindings[at].mac[5]);
    ids_unlock();
}

static uint32_t ids_binding_find_ip_by_mac(const uint8_t mac[6], uint32_t exclude_ip) {
    if (ids_mac_zero(mac)) return 0;
    uint32_t found = 0;
    ids_lock();
    for (int i = 0; i < g_binding_ix.used; i++) {
        if (!g_bindings[i].valid || !g_bindings[i].ip) continue;
        if (g_bindings[i].ip == exclude_ip) continue;
        if (memcmp(g_bindings[i].mac, mac, 6) == 0) { found = g_bindings[i].ip; break; }
    }
    ids_unlock();
    return found;
}

static int ids_binding_new(uint32_t ip) {
    int i = slotidx_take(&g_binding_ix, ip);
    memset(&g_bindings[i], 0, sizeof(g_bindings[i]));
    g_bindings[i].ip = ip;
    return i;
}

/* Guvenilir taban kayitlari (kendi MAC / gateway) icin binding baslat */
static void ids_binding_seed(uint32_t ip, const uint8_t mac[6]) {
    if (!ip || ids_mac_zero(mac)) return;
    int i = ids_binding_find(ip);
    if (i < 0) i = ids_binding_new(ip);
    memcpy(g_bindings[i].mac, mac, 6);
    g_bindings[i].seen = IDS_BIND_STABLE;
    g_bindings[i].valid = 1;
    g_bindings[i].last_seen = ids_now_sec();
}

/* Paketlerden IP->MAC eslesmesini ogren; kararli eslesme degisirse uyar */
static void ids_learn_binding(const IdsPktInfo *pi) {
    uint32_t claim_ip;
    if (ids_mac_zero(pi->src_mac)) return;   /* sentetik cerceve: MAC yok */
    claim_ip = pi->is_arp ? pi->arp_sender_ip : pi->src_ip;
    if (!claim_ip) return;
    if (claim_ip == g_gateway_ip || claim_ip == g_local_ip) return;
    /* An address outside the network arrives with the MAC of whichever router brought it. */
    if (!pi->is_arp && !ids_ip_in_scope(claim_ip)) return;

    int raise = 0, fast = 0;
    char desc[160] = "";

    ids_lock();
    int i = ids_binding_find(claim_ip);
    if (i < 0) {
        i = ids_binding_new(claim_ip);
        memcpy(g_bindings[i].mac, pi->src_mac, 6);
        g_bindings[i].seen = 1;
        g_bindings[i].valid = 1;
        g_bindings[i].last_seen = ids_now_sec();
        ids_unlock();
        return;
    }
    IdsBinding *b = &g_bindings[i];
    if (memcmp(b->mac, pi->src_mac, 6) != 0) {
        if (b->seen >= IDS_BIND_STABLE) {
            time_t now = ids_now_sec();
            fast = (b->last_change &&
                    now - b->last_change <= IDS_BIND_FAST_WIN &&
                    b->mac_change_count >= 1);
            if (fast || now - b->last_alert >= IDS_BIND_ALERT_COOLDOWN) {
                char ip[46];
                ids_ip_to_str(claim_ip, ip, sizeof(ip));
                b->last_alert = now;
                if (fast) {
                    snprintf(desc, sizeof(desc),
                             "%s MAC changed %02x:%02x:%02x:%02x:%02x:%02x -> "
                             "%02x:%02x:%02x:%02x:%02x:%02x (%d changes in %ds - active spoof)",
                             ip,
                             b->mac[0], b->mac[1], b->mac[2],
                             b->mac[3], b->mac[4], b->mac[5],
                             pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                             pi->src_mac[3], pi->src_mac[4], pi->src_mac[5],
                             b->mac_change_count + 1, IDS_BIND_FAST_WIN);
                } else {
                    snprintf(desc, sizeof(desc),
                             "%s MAC changed %02x:%02x:%02x:%02x:%02x:%02x -> "
                             "%02x:%02x:%02x:%02x:%02x:%02x (spoof/roam?)",
                             ip,
                             b->mac[0], b->mac[1], b->mac[2],
                             b->mac[3], b->mac[4], b->mac[5],
                             pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                             pi->src_mac[3], pi->src_mac[4], pi->src_mac[5]);
                }
                raise = 1;
            }
        }
        /* Kanit izi: onceki MAC + zaman damgalari ve sayac guncellenir */
        time_t now = ids_now_sec();
        memcpy(b->prev_mac, b->mac, 6);
        if (b->first_change == 0) b->first_change = now;
        b->last_change = now;
        b->mac_change_count++;
        memcpy(b->mac, pi->src_mac, 6);
        /* Keep stabilized flag so a rapid second MAC flip triggers active spoof immediately */
        if (b->seen < IDS_BIND_STABLE) b->seen = 1;
    } else if (b->seen < IDS_BIND_STABLE) {
        b->seen++;
    }
    b->last_seen = ids_now_sec();
    ids_unlock();

    if (raise) {
        ids_raise_alert_ev(
            "IP-MAC Binding Change",
            fast ? "CRITICAL" : "HIGH",
            fast ? SCORE_KRITIK : SCORE_YUKSEK, pi, desc,
            fast ? (IDS_EV_REPEATED | IDS_EV_THRESHOLD_MET)
                 : IDS_EV_THRESHOLD_MET);
    }
}

/* ==================================================================
 *   PAYLOAD IMZA MOTORU — L7 iceriginde saldiri deseni arama
 * ================================================================== */

#define IDS_PAYLOAD_SCAN 16384 /* Sprint 2: tam payload (TLS haric, 16 KB) */

static int ids_mem_has_run(const uint8_t *p, int n, uint8_t byte, int min_run) {
    /* A run covers one of the places min_run - 1, 2 * min_run - 1, ...: look only there. */
    for (int i = min_run - 1; i < n; i += min_run) {
        if (p[i] != byte) continue;
        int a = i, b = i + 1;
        while (a > 0 && p[a - 1] == byte && b - a < min_run) a--;
        while (b < n && p[b] == byte && b - a < min_run) b++;
        if (b - a >= min_run) return 1;
    }
    return 0;
}

/* ---  Yüksek entropili (şifreli/komprese) payload mı?
 * TLS/şifreli tüneller ve arşiv akışları NOP/INT3 gibi yapısal imzaları
 * rastgele üretebildiği için burada kontrol atlanır (FP önleme). --- */
static int ids_payload_likely_encrypted(const IdsPktInfo *pi, const uint8_t *p, int n) {
    /* 1. Confirmed TLS application-data record header (0x17 0x03 0x01..0x04) */
    if (!p || n < 5) return 0;
    if (p[0] == 0x17 && p[1] == 0x03 && p[2] <= 0x04) return 1;
    /* 2. Mid-record TLS ciphertext continuation on TLS ports (a 16 KB TLS record
     *    spans ~11 TCP segments; segments 2..11 lack the 0x17 0x03 header).
     *    Cleartext HTTP/C2 hiding on 443 has high printable ASCII ratio and is
     *    NOT skipped; binary C2/SMB on non-TLS ports is NOT skipped either. */
    if (pi && (ids_port_is_tls(pi->src_port) || ids_port_is_tls(pi->dst_port)) && n >= 64) {
        int printable = 0;
        for (int i = 0; i < 64; i++) {
            uint8_t c = p[i];
            if ((c >= 0x20 && c < 0x7F) || c == '\r' || c == '\n' || c == '\t')
                printable++;
        }
        if (printable < 30) return 1;
    }
    return 0;
}

/* Payload'i alintiya cevir: basilabilir karakterler aynen, digerleri "..." */
static void ids_excerpt(const uint8_t *p, int n, char *out, int outlen) {
    int k = 0, i = 0;
    while (i < n && k + 1 < outlen) {
        unsigned char c = p[i];
        if (c >= 0x20 && c < 0x7F) {
            out[k++] = (char)c;
            i++;
        } else {
            if (outlen - k < 4) break;
            out[k++] = '.';
            out[k++] = '.';
            out[k++] = '.';
            while (i < n && !(p[i] >= 0x20 && p[i] < 0x7F)) i++;
        }
    }
    if (i < n && k + 3 < outlen) {
        out[k++] = '.';
        out[k++] = '.';
        out[k++] = '.';
    }
    out[k] = '\0';
}

static void ids_build_pkt_view(const IdsPktInfo *pi, const uint8_t *p, int scan,
                               int is_request, const char *sni, WsPktView *pv) {
    memset(pv, 0, sizeof(*pv));
    pv->proto = pi->is_tcp ? 6 : (pi->is_udp ? 17 : (pi->is_icmp ? 1 : (pi->is_icmpv6 ? 58 : 0)));
    pv->src_ip = pi->src_ip;
    pv->dst_ip = pi->dst_ip;
    pv->is_ipv6 = pi->is_ipv6;
    if (pi->is_ipv6) {
        pv->src_ip6 = pi->src_ip6;
        pv->dst_ip6 = pi->dst_ip6;
    }
    pv->src_port = pi->src_port;
    pv->dst_port = pi->dst_port;
    pv->tcp_flags = pi->tcp_flags;
    pv->established = pi->tcp_established ? 1 : 0;
    pv->is_request = is_request;
    pv->payload = p;
    pv->payload_len = scan;
    pv->tls_sni = (sni && sni[0]) ? sni : NULL;
    pv->dns_query = pi->dns_qname[0] ? pi->dns_qname : NULL;
}

/* ---- One packet on its way through the inspection (ids_intake, ids_prepare, ids_process_prepared) ---- */
typedef struct { const uint8_t *p; int n, count, cap; WardensigMatch *m; } IdsFound;
typedef struct {
    IdsFound raw, plain;       /* the bytes as they came; and written plainly, if they were not */
    uint8_t *text;             /* the latter */
    int      text_cap;
} IdsSearch;
struct IdsPrepared {
    IdsPktInfo pi;
    uint8_t   *whole;          /* a packet put together from fragments; pi.payload points into it */
    int        whole_cap;
    /* what this packet added to its connection */
    int        fed, established, overlap, begin, lost, pieces, stream_len;
    WstPiece   piece[WST_MAX_PIECES];
    uint8_t   *late;           /* pieces that had waited for an earlier one */
    int        late_cap;
    uint8_t    stream[WST_WIN_SIZE];
    /* texts of the rules in the packet and in the connection; of the rules numbered `gen`, 0 = not searched */
    unsigned   gen;
    IdsSearch  search[2];
};
static _Thread_local const IdsPrepared *t_prep = NULL;

static const IdsSearch *ids_searched(const uint8_t *p, int n) {
    if (!t_prep || !t_prep->gen || t_prep->gen != wardensig_ac_gen()) return NULL;
    for (int i = 0; i < 2; i++)
        if (t_prep->search[i].raw.p == p && t_prep->search[i].raw.n == n) return &t_prep->search[i];
    return NULL;
}

/* Sprint 2 + NDR Faz 1: search for the texts of all rules + strict Suricata rule verifier */
static void ids_payload_sig_scan(const IdsPktInfo *pi, const uint8_t *p,
                                 int scan, int is_request, const IdsFound *done) {
    WardensigMatch here[WARDENSIG_MAX_MATCHES];
    const WardensigMatch *ms = done ? done->m : here;
    const int nm = done ? done->count : wardensig_ac_scan_ci(p, scan, here, WARDENSIG_MAX_MATCHES);
    if (nm <= 0) return;
    WsPktView pv;
    ids_build_pkt_view(pi, p, scan, is_request, NULL, &pv);
    char k2[96], desc[192], ex[64];
    for (int m = 0; m < nm; m++) {
        int tag = ms[m].tag;
        const char *sig, *sev;
        double score;
        uint32_t ext_sid = 0;
        const char *mtac = NULL, *mid = NULL;
        int ridx = -tag - 1;
        if (tag >= 0 || wardensig_ext_rule_get(ridx, &sig, &sev, &score, NULL) != 0) continue;
        if (!wardensig_ext_rule_match(ridx, &pv)) continue;
        wardensig_ext_rule_get_meta(ridx, &ext_sid, &mtac, &mid);
        snprintf(k2, sizeof(k2), "X|%d|%u|%u", tag, pi->src_ip, pi->dst_ip);
        IdsTracker *tr = ids_tracker_get(k2);
        if (!tr) continue;
        ids_tracker_bump(tr, 0);
        if (!ids_tracker_can_alert(tr)) continue;
        int exlen = scan - ms[m].pos;
        if (exlen > 48) exlen = 48;
        if (exlen < 1) exlen = 1;
        ids_excerpt(p + ms[m].pos, exlen, ex, sizeof(ex));
        snprintf(desc, sizeof(desc), "Suricata SID:%u match: %s | excerpt: %s", ext_sid, sig ? sig : "?", ex);
        if (mid && mid[0]) {
            snprintf(g_ext_mitre_tactic, sizeof(g_ext_mitre_tactic), "%s", mtac ? mtac : "");
            snprintf(g_ext_mitre_id, sizeof(g_ext_mitre_id), "%s", mid);
        }
        ids_raise_alert_ev(sig ? sig : "External Rule Match", sev ? sev : "MEDIUM",
                           score, pi, desc, IDS_EV_PAYLOAD_MATCH);
    }
}

static void ids_ext_rebuild_ac(void) {
    wardensig_ac_reset();
    wardensig_ac_add_ext_rules();
    wardensig_ac_build();
}

static void ids_ti_on_et_rules_updated(void) {
    ids_rules_reload();
}

static void ids_web_forget(void);
static void ids_ext_engine_init(void) {
    int extn;
    threat_intel_init();
    threat_intel_set_rules_cb(ids_ti_on_et_rules_updated);
    warden_gate_live_enter();
    wardensig_lock();              /* Sprint 2.1: reload vs canli tarama kilidi */
    wardensig_rules_reload();
    ids_ext_rebuild_ac();
    wardensig_ioc_reload();
    wardensig_beacon_reset();
    wardensig_responder_reset();
    wardensig_exfil_reset();
    slowscan_reset();
    attempts_reset();
    ids_web_forget();
    logins_reset();
    http_reset();
    wardensig_kerberos_reset();
    wardensig_ja4ssh_reset();
    wardensig_flowbits_reset();
    extn = wardensig_ext_rule_count();
    wardensig_unlock();
    warden_gate_live_leave();
    g_ids.rule_count = IDS_BUILTIN_RULES + extn;
}

/* ---- Attacks on web servers (warden_web.h) ----
 * The internet knocks at every open web server, all day. Whether it matters is in the answer: so
 * an attack waits for it. Refused (4xx) it is LOW; answered, or not seen to be answered, it
 * stands. */
#define WEB_WAIT_MAX 128
#define WEB_WAIT_SEC 5
typedef struct {
    int        used;
    time_t     at;
    IdsPktInfo pi;
    char       sig[48], sev[12], desc[160];
} IdsWebWait;
static IdsWebWait g_web_wait[WEB_WAIT_MAX];
static int        g_web_waiting = 0;

static void ids_web_forget(void) {
    memset(g_web_wait, 0, sizeof(g_web_wait));
    g_web_waiting = 0;
}

static void ids_web_raise(IdsWebWait *w, int status) {
    char desc[192];
    const int refused = status >= 400 && status < 500;
    if (status) snprintf(desc, sizeof(desc), "%s (server answered %d)", w->desc, status);
    else snprintf(desc, sizeof(desc), "%s", w->desc);
    const char *sev = refused ? "LOW" : w->sev;
    const AshSeverity s = ash_sev_parse(sev);
    ids_raise_alert_ev(w->sig, sev, s == ASH_SEV_CRITICAL ? SCORE_KRITIK : s == ASH_SEV_HIGH ? SCORE_YUKSEK : s == ASH_SEV_MEDIUM ? SCORE_ORTA : SCORE_DUSUK,
                       &w->pi, desc, IDS_EV_PAYLOAD_MATCH | IDS_EV_HANDSHAKE_SEEN | (ids_ip_is_inside(w->pi.src_ip) ? IDS_EV_REPEATED : IDS_EV_EXTERNAL_SRC));
    if (w->used) { w->used = 0; g_web_waiting--; }
}

/* Every packet: an answer arrives, or none came. */
static void ids_web_answers(const IdsPktInfo *pi) {
    if (!g_web_waiting) return;
    const time_t now = ids_now_sec();
    const uint8_t *p = pi->payload;
    const int status = pi->is_tcp && p && pi->payload_len >= 12 && !memcmp(p, "HTTP/1.", 7) && isdigit(p[9]) ? atoi((const char[]){(char)p[9], (char)p[10], (char)p[11], 0}) : 0;
    for (int i = 0; i < WEB_WAIT_MAX; i++) {
        IdsWebWait *w = &g_web_wait[i];
        if (!w->used) continue;
        if (now - w->at >= WEB_WAIT_SEC || now < w->at) ids_web_raise(w, 0);
        else if (status && w->pi.src_ip == pi->dst_ip && w->pi.dst_ip == pi->src_ip && w->pi.src_port == pi->dst_port && w->pi.dst_port == pi->src_port && w->pi.http_stream == pi->http_stream)
            ids_web_raise(w, status);
    }
}

static void ids_check_web(const IdsPktInfo *pi) {
    WebAttack a[8];
    const int n = web_attacks(pi->payload, pi->payload_len, a, 8);
    for (int i = 0; i < n; i++) {
        char key[96];
        snprintf(key, sizeof(key), "WEB|%.40s|%u|%u|%u", a[i].sig, pi->src_ip, pi->dst_ip, pi->src_port);
        IdsTracker *t = ids_tracker_get(key);
        ids_tracker_bump(t, 0);
        if (!ids_tracker_can_alert(t)) continue;      /* the same piece again, put together with the next one */
        IdsWebWait one = {.at = ids_now_sec(), .pi = *pi}, *w = &one;
        for (int k = 0; k < WEB_WAIT_MAX && !a[i].at_once && pi->tcp_established && w == &one; k++)
            if (!g_web_wait[k].used) { w = &g_web_wait[k]; *w = one; w->used = 1; g_web_waiting++; }
        w->pi.payload = NULL;
        w->pi.payload_len = 0;
        snprintf(w->sig, sizeof(w->sig), "%s", a[i].sig);
        snprintf(w->sev, sizeof(w->sev), "%s", a[i].severity);
        snprintf(w->desc, sizeof(w->desc), "web request with %s", a[i].excerpt);
        if (w == &one) ids_web_raise(w, 0);
    }
}

/* What a program prints to the one who has taken over the computer */
static void ids_check_shell_output(const IdsPktInfo *pi) {
    if (!pi->is_tcp || pi->payload_len < 20 || ids_is_web_port(pi->src_port) || ids_is_web_port(pi->dst_port)) return;
    const void *root = memmem(pi->payload, (size_t)pi->payload_len, "uid=0(root) gid=0(root)", 23);
    const void *win = memmem(pi->payload, (size_t)pi->payload_len, "Microsoft Windows [Version ", 27);
    if (!root && !win) return;
    ids_raise_alert_ev(root ? "Root Shell Output" : "Windows Command Shell Output", "HIGH", SCORE_YUKSEK, pi,
                       root ? "the answer to \"id\", as root, in plain text on the network" : "a Windows command prompt, in plain text on the network",
                       IDS_EV_PAYLOAD_MATCH | IDS_EV_HANDSHAKE_SEEN | IDS_EV_KNOWN_BAD_PORT);
}

static int ids_payload_is_tls(const IdsPktInfo *pi, const uint8_t *p, int n) {
    return (ids_port_is_tls(pi->src_port) || ids_port_is_tls(pi->dst_port)) &&
           n >= 2 && p[0] >= 0x14 && p[0] <= 0x17 && p[1] == 0x03;
}

/* Text with something in it that can be written more simply. */
#define IDS_PLAIN_MAX(n) ((n) + 32)          /* it never gets longer */
static int ids_text_disguised(const uint8_t *p, int n) {
    int odd = memchr(p, '%', (size_t)n) || memchr(p, '+', (size_t)n);
    for (const uint8_t *q = p, *end = p + n - 1; !odd && q < end && (q = memchr(q, '/', (size_t)(end - q))); q++)
        odd = q[1] == '/' || q[1] == '.';
    if (!odd) return 0;
    const int chk = n < 64 ? n : 64;
    int pr = 0;
    for (int i = 0; i < chk; i++) pr += (p[i] >= 0x20 && p[i] < 0x7F) || p[i] == '\r' || p[i] == '\n' || p[i] == '\t';
    return pr * 10 >= chk * 7;
}

static void ids_check_payload_ex(const IdsPktInfo *pi, int bypass_tls_skip) {
    const uint8_t *p = pi->payload;
    int n = pi->payload_len;
    int scan, is_request;
    char k2[96];
    char desc[160];
    char ex[64];
    IdsTracker *tr;

    if (!p || n <= 0) return;
    /* WARDEN v4: Only skip TLS ports when payload genuinely starts with a TLS
     * record header (0x14..0x17 0x03) — cleartext C2/HTTP hiding on 443/8443
     * is now inspected instead of blindly bypassed! */
    if (!bypass_tls_skip && ids_payload_is_tls(pi, p, n)) return;
    scan = n < IDS_PAYLOAD_SCAN ? n : IDS_PAYLOAD_SCAN;

    /* Direction detection: default src_port >= 1024, overridden by explicit
     * HTTP request verb or HTTP/1.x|HTTP/2 response line (prevents FPs on
     * high-port HTTP servers like 3000/8000/8080!). */
    is_request = (pi->src_port >= 1024);
    if (n >= 7 && (memcmp(p, "HTTP/1.", 7) == 0 || memcmp(p, "HTTP/2 ", 7) == 0)) {
        is_request = 0;
    } else if (n >= 4 && (memcmp(p, "GET ", 4) == 0 || memcmp(p, "POST ", 5) == 0 ||
                          memcmp(p, "PUT ", 4) == 0 || memcmp(p, "HEAD ", 5) == 0 ||
                          memcmp(p, "DELETE ", 7) == 0 || memcmp(p, "PATCH ", 6) == 0 ||
                          memcmp(p, "OPTIONS ", 8) == 0)) {
        is_request = 1;
    }

    /* Yuksek entropili (sifreli/komprese) akis: L7 imzasi
     * ve sled aramasi anlamsizdir; rastgele baytlar yanlis eslesme yapar. */
    if (!bypass_tls_skip && ids_payload_likely_encrypted(pi, p, n)) return;

    if (pi->is_tcp) { ids_check_web(pi); ids_check_shell_output(pi); }

    /* Suricata rules, all at once */
    const IdsSearch *done = ids_searched(p, scan);
    ids_payload_sig_scan(pi, p, scan, is_request, done ? &done->raw : NULL);

    /* Non-anchored (PCRE-only / negated-content) Suricata rules.
     * Clear dns_query here because ids_ext_check() evaluates DNS/TLS/JA3/JA4/cert
     * meta-buffer rules once with the full context (avoids double DNS evaluation). */
    {
        WsPktView pv;
        ids_build_pkt_view(pi, p, scan, is_request, NULL, &pv);
        pv.dns_query = NULL;
        int midxs[8];
        int mn = wardensig_ext_rule_scan_meta(&pv, midxs, 8);
        for (int mi = 0; mi < mn; mi++) {
            const char *sig = NULL, *sev = NULL, *mtac = NULL, *mid = NULL;
            double sc = SCORE_ORTA;
            uint32_t sid = 0;
            if (wardensig_ext_rule_get(midxs[mi], &sig, &sev, &sc, NULL) != 0) continue;
            wardensig_ext_rule_get_meta(midxs[mi], &sid, &mtac, &mid);
            snprintf(k2, sizeof(k2), "XM|%d|%u", midxs[mi],
                     pi->src_ip);
            tr = ids_tracker_get(k2);
            if (!tr) continue;
            ids_tracker_bump(tr, 0);
            if (!ids_tracker_can_alert(tr)) continue;
            snprintf(desc, sizeof(desc), "Suricata SID:%u (PCRE/meta) match: %s",
                     sid, sig ? sig : "rule");
            if (mid && mid[0]) {
                snprintf(g_ext_mitre_tactic, sizeof(g_ext_mitre_tactic), "%s", mtac ? mtac : "");
                snprintf(g_ext_mitre_id, sizeof(g_ext_mitre_id), "%s", mid);
            }
            ids_raise_alert_ev(sig ? sig : "External Rule Match", sev ? sev : "MEDIUM",
                               sc, pi, desc, IDS_EV_PAYLOAD_MATCH);
        }
    }

    /* Written in a roundabout way (%XX, '+', "//", "/.")? Then the plain form is searched too. */
    if (done) {
        if (done->plain.n > 0) ids_payload_sig_scan(pi, done->plain.p, done->plain.n, is_request, &done->plain);
    } else if (ids_text_disguised(p, scan)) {
        char *nbuf = malloc(IDS_PLAIN_MAX(scan));
        const int nl = nbuf ? wardensig_normalize_http(p, scan, nbuf, IDS_PLAIN_MAX(scan)) : 0;
        if (nl > 0) ids_payload_sig_scan(pi, (const uint8_t *)nbuf, nl, is_request, NULL);
        free(nbuf);
    }

    int sl_edge = (!is_request ||
                   ids_port_is_binary_proto(pi->src_port) ||
                   ids_port_is_binary_proto(pi->dst_port)) ? 32 : 16;
    uint32_t src_key = pi->src_ip;
    if (ids_mem_has_run(p, n, 0x90, sl_edge)) {
        snprintf(k2, sizeof(k2), "G|NOP|%u", src_key);
        tr = ids_tracker_get(k2);
        if (tr) {
            ids_tracker_bump(tr, 0);
            if (ids_tracker_can_alert(tr)) {
                ids_excerpt(p, scan < 48 ? scan : 48, ex, sizeof(ex));
                snprintf(desc, sizeof(desc),
                         ">=%d consecutive NOP (0x90) | excerpt: %s", sl_edge, ex);
                ids_raise_alert_ev("Shellcode (NOP-sled)", "CRITICAL", SCORE_KRITIK,
                                pi, desc, IDS_EV_PAYLOAD_MATCH);
            }
        }
    }
    if (ids_mem_has_run(p, n, 0xCC, sl_edge)) {
        snprintf(k2, sizeof(k2), "G|INT3|%u", src_key);
        tr = ids_tracker_get(k2);
        if (tr) {
            ids_tracker_bump(tr, 0);
            if (ids_tracker_can_alert(tr)) {
                ids_excerpt(p, scan < 48 ? scan : 48, ex, sizeof(ex));
                snprintf(desc, sizeof(desc),
                         ">=%d consecutive INT3 (0xCC) | excerpt: %s", sl_edge, ex);
                ids_raise_alert_ev("Shellcode (INT3-sled)", "CRITICAL", SCORE_KRITIK,
                                pi, desc, IDS_EV_PAYLOAD_MATCH);
            }
        }
    }
}

static void ids_check_payload(const IdsPktInfo *pi) {
    ids_check_payload_ex(pi, 0);
}

/* ==================================================================
 *   SPRINT 2: IOC / JA3-JA4 / Beaconing / Responder / SMB motoru
 *   Payload imza taramasindan bagimsiz calisir (TLS portlari dahil).
 * ================================================================== */
static int ids_is_self_control_plane(uint32_t dst_ip, uint16_t dst_port) {
    if (!g_local_ip || dst_ip != g_local_ip) return 0;
    return (dst_port == 8443 || dst_port == 9444);
}

static int ids_judge_upload(const char *sensor_id, const char *src_ip, const char *dst_ip,
                            uint16_t src_port, uint16_t dst_port, double ts, const BehUpload *up);

static void ids_ext_check(const IdsPktInfo *pi, const PacketRecord *pkt) {
    if (!pi) return;
    double ts = pkt ? pkt->timestamp : 0;
    if (ts <= 0) ts = ids_now_dbl();
    char hit[128], desc[256];

    /* --- Telemetry Meta-Log: Flow + HTTP + SMB/SSH/RDP/Kerberos --- */
    char sip_s[46] = {0}, dip_s[46] = {0};
    uint8_t pdir = IDS_DIR_UNKNOWN;
    if (pi->is_ipv4 || pi->is_ipv6) {
        ids_ip_to_str(pi->src_ip, sip_s, sizeof(sip_s));
        ids_ip_to_str(pi->dst_ip, dip_s, sizeof(dip_s));
        pdir = ids_classify_direction_u32(pi->src_ip, pi->dst_ip, 0);
        uint8_t pr = pi->is_tcp ? 6 : (pi->is_udp ? 17 : (pi->is_icmp ? 1 : (pi->is_icmpv6 ? 58 : 0)));
        int ti_flow = 0;
        if (pi->src_ip && threat_intel_check_ip(htonl(pi->src_ip), NULL, 0, NULL, 0)) ti_flow = 1;
        if (!ti_flow && pi->dst_ip && threat_intel_check_ip(htonl(pi->dst_ip), NULL, 0, NULL, 0)) ti_flow = 1;
        telemetry_record_flow(sip_s, pi->src_port, dip_s, pi->dst_port, pr, pdir,
                              1, (uint64_t)(pkt && pkt->length > 0 ? pkt->length : pi->payload_len + 40),
                              "local", NULL, 0, NULL,
                              (pi->is_tcp && (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10)) ? "SYN" : "ESTAB",
                              ti_flow);

        /* HTTP request meta-log */
        if (pi->is_tcp && pi->payload && pi->payload_len >= 12) {
            const char *pp = (const char *)pi->payload;
            if (!strncmp(pp, "GET ", 4) || !strncmp(pp, "POST ", 5) ||
                !strncmp(pp, "PUT ", 4) || !strncmp(pp, "DELETE ", 7) ||
                !strncmp(pp, "HEAD ", 5) || !strncmp(pp, "PATCH ", 6) ||
                !strncmp(pp, "OPTIONS ", 8)) {
                char meth[12] = {0}, uri[160] = {0}, host[96] = {0}, ua[96] = {0};
                int n = pi->payload_len < 1024 ? pi->payload_len : 1024;
                char htmp[1025];
                memcpy(htmp, pp, (size_t)n);
                htmp[n] = '\0';
                char *sp1 = strchr(htmp, ' ');
                if (sp1 && (size_t)(sp1 - htmp) < sizeof(meth)) {
                    memcpy(meth, htmp, (size_t)(sp1 - htmp));
                    char *u = sp1 + 1;
                    char *sp2 = strpbrk(u, " \r\n");
                    size_t ul = sp2 ? (size_t)(sp2 - u) : strlen(u);
                    if (ul >= sizeof(uri)) ul = sizeof(uri) - 1;
                    memcpy(uri, u, ul);
                }
                char *hl = strcasestr(htmp, "\nHost:");
                if (hl) {
                    hl += 6; while (*hl == ' ' || *hl == '\t') hl++;
                    char *he = strpbrk(hl, "\r\n");
                    size_t hlen = he ? (size_t)(he - hl) : strlen(hl);
                    if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
                    memcpy(host, hl, hlen);
                }
                char *ual = strcasestr(htmp, "\nUser-Agent:");
                if (ual) {
                    ual += 12; while (*ual == ' ' || *ual == '\t') ual++;
                    char *ue = strpbrk(ual, "\r\n");
                    size_t ualen = ue ? (size_t)(ue - ual) : strlen(ual);
                    if (ualen >= sizeof(ua)) ualen = sizeof(ua) - 1;
                    memcpy(ua, ual, ualen);
                }
                char ja4h[64] = {0};
                wardensig_http_ja4h(pi->payload, pi->payload_len, ja4h, sizeof(ja4h));
                telemetry_record_http_ex(sip_s, dip_s, pi->dst_port, pdir,
                                         meth, host, uri, ua, ja4h, 0);
                /* DoH over HTTP/cleartext or decrypted TLS detection */
                if ((strstr(uri, "/dns-query") != NULL &&
                     (strcasestr(htmp, "application/dns-message") != NULL ||
                      strstr(uri, "dns=") != NULL))) {
                    char ddesc[192];
                    snprintf(ddesc, sizeof(ddesc),
                             "DNS-over-HTTPS (DoH) request to %s%s (JA4H=%s)",
                             host[0] ? host : dip_s, uri, ja4h[0] ? ja4h : "-");
                    ids_raise_alert_ev("DNS-over-HTTPS (DoH) Evasion Traffic", "MEDIUM",
                                       SCORE_ORTA, pi, ddesc, IDS_EV_PAYLOAD_MATCH);
                }
            } else if (pi->payload_len >= 12 && !strncmp(pp, "HTTP/1.", 7) && pp[8] == ' ') {
                int sc = atoi(pp + 9);
                if (sc >= 100 && sc <= 599) {
                    telemetry_record_http_ex(dip_s, sip_s, pi->src_port, pdir,
                                             "RESP", "", "", "", NULL, sc);
                }
            }
        }

        /* Auth / lateral service session meta-log */
        if (pi->is_tcp && (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10)) {
            const char *svc = NULL;
            if (pi->dst_port == 445 || pi->dst_port == 139) svc = "SMB";
            else if (pi->dst_port == 22) svc = "SSH";
            else if (pi->dst_port == 3389) svc = "RDP";
            else if (pi->dst_port == 5985 || pi->dst_port == 5986) svc = "WINRM";
            else if (pi->dst_port == 88) svc = "KERBEROS";
            else if (pi->dst_port == 21) svc = "FTP";
            else if (pi->dst_port == 23) svc = "TELNET";
            if (svc) {
                char sdet[96];
                snprintf(sdet, sizeof(sdet), "TCP SYN session -> :%u", pi->dst_port);
                telemetry_record_smb(sip_s, dip_s, pi->dst_port, pdir, svc, sdet);
            }
            /* Feed East-West lateral TCP SYN into behavioral baseline engine */
            if (pdir == IDS_DIR_LATERAL) {
                behavior_observe_flow(sip_s, dip_s, pi->dst_port, 6, pdir, 0, NULL, NULL);
            }
        }
    }

    /* --- IOC & Live Threat Intel: IP / CIDR --- */
    if (pi->is_ipv4 || pi->is_ipv6) {
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        /* warden IP'leri kanonik host-order; IOC/TI katmani network-order bekler */
        if (pi->src_ip && wardensig_ioc_check_ip(htonl(pi->src_ip), hit, sizeof(hit))) {
            snprintf(desc, sizeof(desc), "IOC Match (IP): %s", hit);
            ids_raise_alert_ev("IOC Match (IP)", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        } else if (pi->src_ip && threat_intel_check_ip(htonl(pi->src_ip), ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
            int is_tor = (strstr(ti_src, "Tor") != NULL);
            snprintf(desc, sizeof(desc), "[%s] %s (src)", ti_src, ti_lbl);
            ids_raise_alert_ev(is_tor ? "Tor Exit Node Traffic" : "Threat Intel IP Match",
                            is_tor ? "MEDIUM" : "CRITICAL",
                            is_tor ? SCORE_ORTA : SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        }
        if (pi->dst_ip && wardensig_ioc_check_ip(htonl(pi->dst_ip), hit, sizeof(hit))) {
            snprintf(desc, sizeof(desc), "IOC Match (IP): %s", hit);
            ids_raise_alert_ev("IOC Match (IP)", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        } else if (pi->dst_ip && threat_intel_check_ip(htonl(pi->dst_ip), ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
            int is_tor = (strstr(ti_src, "Tor") != NULL);
            snprintf(desc, sizeof(desc), "[%s] %s (dst)", ti_src, ti_lbl);
            ids_raise_alert_ev(is_tor ? "Tor Exit Node Traffic" : "Threat Intel IP Match",
                            is_tor ? "MEDIUM" : "CRITICAL",
                            is_tor ? SCORE_ORTA : SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        }
    }

    /* --- TLS ClientHello: JA3 / JA4 / SNI + DoH + QUIC v1/v2 ML-KEM --- */
    char sni[256] = {0};
    char ja3[64] = {0}, ja4[64] = {0};
    char cert_subj[128] = {0}, cert_iss[128] = {0}, cert_fp[72] = {0};
    char ssh_hassh[40] = {0};

    if (pi->is_tcp && pi->payload && pi->payload_len >= 6 &&
        pi->payload[0] == 0x16 && pi->payload[1] == 0x03 &&
        pi->payload[5] == 0x01) {
        if (wardensig_tls_clienthello(pi->payload, pi->payload_len,
                                      ja3, sizeof(ja3), ja4, sizeof(ja4),
                                      sni, sizeof(sni)) > 0) {
            const char *badname = NULL;
            int tls_ti = 0;
            if (ja3[0] && wardensig_ja3_known_bad(ja3, &badname)) {
                tls_ti = 1;
                snprintf(desc, sizeof(desc), "JA3=%s (%s) JA4=%s", ja3,
                         badname ? badname : "known bad", ja4);
                /* Programs share these: a fingerprint names a library, not a person. Only together
                 * with an address that is known to be bad does it say something. */
                char ti_s[32] = {0}, ti_l[48] = {0};
                if (threat_intel_check_ip(htonl(pi->dst_ip), ti_s, sizeof(ti_s), ti_l, sizeof(ti_l)))
                    ids_raise_alert_ev("Malicious TLS Fingerprint (JA3)", "CRITICAL",
                                       SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE | IDS_EV_PAYLOAD_MATCH);
                else
                    ids_raise_alert_ev("Known TLS Fingerprint (JA3)", "LOW",
                                       SCORE_DUSUK, pi, desc, IDS_EV_PAYLOAD_MATCH);
            }
            if (ja3[0] && wardensig_ioc_check_ja3(ja3, hit, sizeof(hit))) {
                tls_ti = 1;
                snprintf(desc, sizeof(desc), "IOC Match (JA3): %s | %s",
                         hit, ja3);
                ids_raise_alert_ev("IOC Match (JA3)", "CRITICAL",
                                SCORE_KRITIK, pi, desc, IDS_EV_PAYLOAD_MATCH);
            }
            if (sni[0] && wardensig_ioc_check_domain(sni, hit, sizeof(hit))) {
                tls_ti = 1;
                snprintf(desc, sizeof(desc), "IOC Match (Domain): %s | %s",
                         hit, sni);
                ids_raise_alert_ev("IOC Match (Domain)", "CRITICAL",
                                SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
            } else if (sni[0]) {
                char ti_src[48] = {0}, ti_lbl[64] = {0};
                if (threat_intel_check_domain(sni, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
                    tls_ti = 1;
                    snprintf(desc, sizeof(desc), "[%s] %s | SNI=%s", ti_src, ti_lbl, sni);
                    ids_raise_alert_ev("Threat Intel Domain Match", "CRITICAL",
                                    SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
                }
            }
            const char *note = badname ? badname : (ids_is_known_doh_host(sni) ? "DoH Resolver" : "");
            telemetry_record_tls(sip_s, dip_s, pi->dst_port, pdir,
                                 sni, ja3, ja4, "", note, tls_ti);
            /* Only a ClientHello seen in full can prove that the name is missing. */
            int whole_hello = 5 + ((pi->payload[3] << 8) | pi->payload[4]) <= pi->payload_len;
            if (!ids_is_self_control_plane(pi->dst_ip, pi->dst_port))
                ids_observe_beacon(sip_s, dip_s, pi->src_port, pi->dst_port, ts,
                                   (uint32_t)pi->payload_len,
                                   (sni[0] || whole_hello) ? sni : NULL);
            behavior_observe_flow(sip_s, dip_s, pi->dst_port, 6, pdir,
                                  (uint64_t)(pi->payload_len + 40), NULL, ja4);
        }
    }

    /* --- QUIC v1/v2 Initial (UDP/443, UDP/8443): Multi-packet ML-KEM SNI + QUIC JA4 ---
     * Reuse single-pass reassembly result from dissect_quic() when available so
     * multi-packet ML-KEM ClientHellos are not lost after slot release. */
    if (pi->is_udp && pi->payload && pi->payload_len >= 40 &&
        (pi->dst_port == 443 || pi->src_port == 443 ||
         pi->dst_port == 8443 || pi->src_port == 8443)) {
        int quic_ok = 0;
        if (pkt && pkt->domain_kind == DOMAIN_KIND_QUIC &&
            (pkt->app_domain[0] || pkt->quic_ja4[0])) {
            if (pkt->app_domain[0]) snprintf(sni, sizeof(sni), "%s", pkt->app_domain);
            if (pkt->quic_ja4[0])   snprintf(ja4, sizeof(ja4), "%s", pkt->quic_ja4);
            quic_ok = 1;
        } else {
            quic_ok = quic_initial_inspect(pi->payload, pi->payload_len,
                                           sni, (int)sizeof(sni),
                                           ja4, (int)sizeof(ja4));
        }
        if (quic_ok) {
            int q_ti = 0;
            if (sni[0] && wardensig_ioc_check_domain(sni, hit, sizeof(hit))) {
                q_ti = 1;
                snprintf(desc, sizeof(desc), "IOC Match (QUIC Domain): %s | %s (JA4=%s)",
                         hit, sni, ja4[0] ? ja4 : "-");
                ids_raise_alert_ev("IOC Match (Domain)", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
            } else if (sni[0]) {
                char ti_src[48] = {0}, ti_lbl[64] = {0};
                if (threat_intel_check_domain(sni, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
                    q_ti = 1;
                    snprintf(desc, sizeof(desc), "[%s] %s | QUIC SNI=%s JA4=%s",
                             ti_src, ti_lbl, sni, ja4[0] ? ja4 : "-");
                    ids_raise_alert_ev("Threat Intel Domain Match", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
                }
            }
            const char *qnote = ids_is_known_doh_host(sni) ? "QUIC DoH Resolver" : "QUIC Initial";
            telemetry_record_tls(sip_s, dip_s, pi->dst_port, pdir,
                                 sni, "", ja4, "", qnote, q_ti);
            if (!ids_is_self_control_plane(pi->dst_ip, pi->dst_port))
                ids_observe_beacon(sip_s, dip_s, pi->src_port, pi->dst_port, ts,
                                   (uint32_t)pi->payload_len, sni[0] ? sni : NULL);
            if (ja4[0])
                behavior_observe_flow(sip_s, dip_s, pi->dst_port, 17, pdir,
                                      (uint64_t)(pi->payload_len + 28), NULL, ja4);
        }
    }

    /* --- TLS ServerHello: JA3S + JA4S (C2 Server Fingerprint) --- */
    if (pi->is_tcp && pi->payload && pi->payload_len >= 44 &&
        pi->payload[0] == 0x16 && pi->payload[1] == 0x03 &&
        pi->payload[5] == 0x02) {
        char ja3s[64] = {0}, ja4s[64] = {0};
        if (wardensig_tls_serverhello_ex(pi->payload, pi->payload_len, 0,
                                         ja3s, sizeof(ja3s),
                                         ja4s, sizeof(ja4s)) > 0 && (ja3s[0] || ja4s[0])) {
            const char *badname = NULL;
            int s_ti = 0;
            if (ja3s[0] && wardensig_ja3s_known_bad(ja3s, &badname)) {
                s_ti = 1;
                char ti_s[32] = {0}, ti_l[48] = {0};
                int ip_corrob = threat_intel_check_ip(htonl(pi->src_ip), ti_s, sizeof(ti_s),
                                                      ti_l, sizeof(ti_l));
                int non_std_port = (pi->src_port != 443 && pi->src_port != 8443);
                if (ip_corrob) {
                    snprintf(desc, sizeof(desc), "JA3S=%s JA4S=%s (%s) + TI IP hit (%s)",
                             ja3s, ja4s, badname ? badname : "C2 server",
                             ti_l[0] ? ti_l : ti_s);
                    ids_raise_alert_ev("Malicious TLS Server Fingerprint (JA3S)",
                                    "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
                } else if (non_std_port) {
                    snprintf(desc, sizeof(desc), "JA3S=%s JA4S=%s (%s) on non-standard port %u",
                             ja3s, ja4s, badname ? badname : "C2 server", (unsigned)pi->src_port);
                    ids_raise_alert_ev("Suspicious TLS Server Fingerprint (JA3S)",
                                    "HIGH", SCORE_YUKSEK, pi, desc, IDS_EV_PAYLOAD_MATCH);
                } else {
                    snprintf(desc, sizeof(desc), "JA3S=%s JA4S=%s (%s) — TLS server fingerprint match",
                             ja3s, ja4s, badname ? badname : "known C2 profile");
                    ids_raise_alert_ev("Suspicious TLS Server Fingerprint (JA3S)",
                                    "MEDIUM", SCORE_ORTA, pi, desc, IDS_EV_PAYLOAD_MATCH);
                }
            }
            telemetry_record_tls_ex(sip_s, dip_s, pi->src_port, pdir,
                                    "", "", "", ja3s, ja4s, "",
                                    badname ? badname : "ServerHello", s_ti);
        }
    }

    /* --- TLS Certificate: JA4X + Subject/Issuer/SHA256 Fingerprint --- */
    if (pi->is_tcp && pi->payload && pi->payload_len >= 20 &&
        pi->payload[0] == 0x16 && pi->payload[1] == 0x03 &&
        (pi->payload[5] == 0x0B || pi->payload[5] == 0x02)) {
        char ja4x[48] = {0};
        if (wardensig_tls_cert_ja4x(pi->payload, pi->payload_len,
                                    ja4x, sizeof(ja4x),
                                    cert_subj, sizeof(cert_subj),
                                    cert_iss, sizeof(cert_iss),
                                    cert_fp, sizeof(cert_fp)) > 0) {
            telemetry_record_tls_ex(sip_s, dip_s, pi->src_port, pdir,
                                    cert_subj, "", "", "", "", ja4x,
                                    cert_iss[0] ? cert_iss : "Certificate", 0);
        }
    }

    /* --- SSH HASSH / HASSH-Server + JA4SSH behavioral profiling --- */
    if (pi->is_tcp && (pi->dst_port == 22 || pi->src_port == 22)) {
        int is_srv = (pi->src_port == 22);
        if (pi->payload && pi->payload_len >= 30 &&
            wardensig_ssh_hassh(pi->payload, pi->payload_len, is_srv,
                                ssh_hassh, sizeof(ssh_hassh)) > 0) {
            const char *hbad = NULL;
            char hdet[128];
            snprintf(hdet, sizeof(hdet), "%s=%s", is_srv ? "HASSH-S" : "HASSH", ssh_hassh);
            telemetry_record_smb(sip_s, dip_s, is_srv ? pi->src_port : pi->dst_port,
                                 pdir, "SSH", hdet);
            if (!is_srv && wardensig_hassh_known_bad(ssh_hassh, &hbad)) {
                snprintf(desc, sizeof(desc), "HASSH=%s (%s) -> %s:%u",
                         ssh_hassh, hbad ? hbad : "offensive tool",
                         dip_s, (unsigned)pi->dst_port);
                ids_raise_alert_ev("Known SSH Client Fingerprint (HASSH)", "LOW",
                                   SCORE_DUSUK, pi, desc, IDS_EV_PAYLOAD_MATCH);
            }
        }
        {
            int is_ack_only = (pi->payload_len == 0 && (pi->tcp_flags & 0x10) &&
                               !(pi->tcp_flags & 0x07));
            char j4s[64] = {0}, jrole[48] = {0};
            if (wardensig_ja4ssh_observe(pi->src_ip, pi->dst_ip, pi->src_port, pi->dst_port,
                                         !is_srv, pi->payload_len, is_ack_only,
                                         j4s, sizeof(j4s), jrole, sizeof(jrole))) {
                char jdet[128];
                snprintf(jdet, sizeof(jdet), "JA4SSH=%s (%s)", j4s, jrole);
                telemetry_record_smb(sip_s, dip_s, 22, pdir, "SSH", jdet);
                if (strstr(jrole, "Reverse")) {
                    ids_raise_alert_ev("Suspicious SSH Reverse Tunnel (JA4SSH)", "HIGH",
                                       SCORE_YUKSEK, pi, jdet,
                                       IDS_EV_REPEATED | IDS_EV_THRESHOLD_MET);
                }
            }
        }
    }

    /* --- Suricata Meta-Buffer Rules (tls.sni / dns.query / ja3 / ja4 / cert / hassh) --- */
    if (sni[0] || pi->dns_qname[0] || ja3[0] || ja4[0] ||
        cert_subj[0] || cert_iss[0] || cert_fp[0] || ssh_hassh[0]) {
        WsPktView pv;
        ids_build_pkt_view(pi, pi->payload, pi->payload_len,
                           pi->src_port >= 1024, sni, &pv);
        if (ja3[0])       pv.ja3 = ja3;
        if (ja4[0])       pv.ja4 = ja4;
        if (cert_subj[0]) pv.tls_cert_subject = cert_subj;
        if (cert_iss[0])  pv.tls_cert_issuer  = cert_iss;
        if (cert_fp[0])   pv.tls_cert_fp      = cert_fp;
        if (ssh_hassh[0]) pv.ssh_hassh        = ssh_hassh;
        int midxs[8];
        int mn = wardensig_ext_rule_scan_meta(&pv, midxs, 8);
        for (int i = 0; i < mn; i++) {
            const char *sig = NULL, *sev = NULL, *mtac = NULL, *mid = NULL;
            double sc = SCORE_ORTA;
            uint32_t sid = 0;
            if (wardensig_ext_rule_get(midxs[i], &sig, &sev, &sc, NULL) != 0) continue;
            wardensig_ext_rule_get_meta(midxs[i], &sid, &mtac, &mid);
            const char *ctx_val = sni[0] ? sni :
                                  (pi->dns_qname[0] ? pi->dns_qname :
                                   (ja4[0] ? ja4 : (ja3[0] ? ja3 :
                                    (ssh_hassh[0] ? ssh_hassh : cert_subj))));
            snprintf(desc, sizeof(desc), "Suricata SID:%u (%s) | %s",
                     sid, ctx_val && ctx_val[0] ? ctx_val : "meta", sig ? sig : "rule");
            if (mid && mid[0]) {
                snprintf(g_ext_mitre_tactic, sizeof(g_ext_mitre_tactic), "%s", mtac ? mtac : "");
                snprintf(g_ext_mitre_id, sizeof(g_ext_mitre_id), "%s", mid);
            }
            /* The rule names an exact host name, address or certificate. A fingerprint is shared. */
            uint8_t meta_ev = IDS_EV_PAYLOAD_MATCH;
            if (!sig || (!strcasestr(sig, "ja3") && !strcasestr(sig, "ja4") && !strcasestr(sig, "hassh") && !strcasestr(sig, "hash")))
                meta_ev |= IDS_EV_CONCLUSIVE;
            ids_raise_alert_ev(sig ? sig : "Suricata Meta Match", sev ? sev : "HIGH",
                            sc, pi, desc, meta_ev);
        }
    }

    /* --- IOC & Threat Intel: DNS / HTTP domain + DNS Meta-Log --- */
    if (pi->dns_qname[0]) {
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        int dns_ti = 0;
        if (wardensig_ioc_check_domain(pi->dns_qname, hit, sizeof(hit))) {
            dns_ti = 1;
            snprintf(desc, sizeof(desc), "IOC Match (Domain): %s | %s",
                     hit, pi->dns_qname);
            ids_raise_alert_ev("IOC Match (Domain)", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        } else if (threat_intel_check_domain(pi->dns_qname, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
            dns_ti = 1;
            snprintf(desc, sizeof(desc), "[%s] %s | DNS=%s", ti_src, ti_lbl, pi->dns_qname);
            ids_raise_alert_ev("Threat Intel Domain Match", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        }
        const char *qtype_s = "A";
        char qtype_buf[16];
        switch (pi->dns_qtype) {
            case 0:   qtype_s = "A"; break;
            case 1:   qtype_s = "A"; break;
            case 2:   qtype_s = "NS"; break;
            case 5:   qtype_s = "CNAME"; break;
            case 6:   qtype_s = "SOA"; break;
            case 12:  qtype_s = "PTR"; break;
            case 15:  qtype_s = "MX"; break;
            case 16:  qtype_s = "TXT"; break;
            case 28:  qtype_s = "AAAA"; break;
            case 33:  qtype_s = "SRV"; break;
            case 65:  qtype_s = "HTTPS"; break;
            case 255: qtype_s = "ANY"; break;
            default:
                snprintf(qtype_buf, sizeof(qtype_buf), "T%u", (unsigned)pi->dns_qtype);
                qtype_s = qtype_buf;
                break;
        }
        const char *rcode_s = "QUERY";
        if (pi->dns_is_response) {
            switch (pi->dns_rcode) {
                case 0:  rcode_s = "NOERROR"; break;
                case 1:  rcode_s = "FORMERR"; break;
                case 2:  rcode_s = "SERVFAIL"; break;
                case 3:  rcode_s = "NXDOMAIN"; break;
                case 4:  rcode_s = "NOTIMP"; break;
                case 5:  rcode_s = "REFUSED"; break;
                default: rcode_s = "ERR"; break;
            }
        }
        telemetry_record_dns_ex(sip_s, dip_s, pi->dns_qname, qtype_s, rcode_s,
                                pi->dns_is_response, 0, dns_ti, "local", NULL,
                                pi->dns_answers, pi->dns_min_ttl);
    }
    if (pkt && pkt->app_domain[0]) {
        char ti_src[48] = {0}, ti_lbl[64] = {0};
        if (wardensig_ioc_check_domain(pkt->app_domain, hit, sizeof(hit))) {
            snprintf(desc, sizeof(desc), "IOC Match (Domain): %s | %s",
                     hit, pkt->app_domain);
            ids_raise_alert_ev("IOC Match (Domain)", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        } else if (threat_intel_check_domain(pkt->app_domain, ti_src, sizeof(ti_src), ti_lbl, sizeof(ti_lbl))) {
            snprintf(desc, sizeof(desc), "[%s] %s | Host=%s", ti_src, ti_lbl, pkt->app_domain);
            ids_raise_alert_ev("Threat Intel Domain Match", "CRITICAL", SCORE_KRITIK, pi, desc, IDS_EV_CONCLUSIVE);
        }
    }

    /* --- Beaconing: saf TCP SYN (veri yok, IPv4 + IPv6) --- */
    if (pi->is_tcp && pi->payload_len == 0 &&
        (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10) &&
        !ids_is_self_control_plane(pi->dst_ip, pi->dst_port))
        ids_observe_beacon(sip_s, dip_s, pi->src_port, pi->dst_port, ts, 0,
                           (pkt && pkt->app_domain[0]) ? pkt->app_domain : NULL);

    /* --- Responder: LLMNR (5355) / NBT-NS (137) / mDNS (5353) --- */
    if (pi->is_udp && pi->payload && pi->payload_len >= 12 &&
        (pi->payload[2] & 0x80)) {
        int kind = -1;
        if (pi->src_port == 5355) kind = 0;
        else if (pi->src_port == 137) kind = 1;
        else if (pi->src_port == 5353) kind = 2;
        if (kind >= 0 &&
            wardensig_name_answer(pi->src_ip, kind, pi->payload, pi->payload_len, ts, desc, sizeof(desc))) {
            if (kind == 0)
                ids_raise_alert_ev("LLMNR Poisoning (Responder)", "CRITICAL",
                                SCORE_KRITIK, pi, desc, IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED | IDS_EV_PAYLOAD_MATCH);
            else if (kind == 1)
                ids_raise_alert_ev("NBT-NS Poisoning (Responder)", "CRITICAL",
                                SCORE_KRITIK, pi, desc, IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
            else
                ids_raise_alert_ev("mDNS Poisoning (Responder)", "HIGH",
                                SCORE_YUKSEK, pi, desc, IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
        }
    }

    /* --- SMB lateral hareket: admin share --- */
    if (pi->is_tcp && pi->payload && pi->payload_len > 0 &&
        (pi->dst_port == 445 || pi->dst_port == 139 || pi->src_port == 445)) {
        if (wardensig_smb_admin_share(pi->payload, pi->payload_len,
                                      desc, sizeof(desc))) {
            telemetry_record_smb(sip_s, dip_s, pi->dst_port, pdir, "SMB", desc);
            ids_raise_alert_ev("SMB Lateral Movement (Admin Share)", "HIGH",
                            SCORE_YUKSEK, pi, desc, IDS_EV_PAYLOAD_MATCH | IDS_EV_HANDSHAKE_SEEN | IDS_EV_REPEATED);
        }
    }

    /* --- TLS sunucu sertifikasi anomalisi (TLS <= 1.2 Certificate, tekli veya ServerHello ile birlesik) --- */
    if (pi->is_tcp && pi->payload && pi->payload_len >= 9 &&
        pi->payload[0] == 0x16 && pi->payload[1] == 0x03 &&
        (pi->payload[5] == 0x0B || pi->payload[5] == 0x02) &&
        pi->src_port < 1024 && !wardensig_ip_is_private(pi->src_ip)) {
        char cdesc[256];
        int cmask = wardensig_tls_cert_anomaly(pi->payload, pi->payload_len,
                                               cdesc, sizeof(cdesc));
        if (cmask) {
            const char *csev = (cmask & 1) ? "HIGH" : "MEDIUM";
            double cscore = (cmask & 1) ? SCORE_YUKSEK : SCORE_ORTA;
            ids_raise_alert_ev("TLS Certificate Anomaly", csev, cscore, pi, cdesc, IDS_EV_PAYLOAD_MATCH);
        }
    }

    /* --- Veri Sizdirma (Data Exfiltration) --- */
    if (pi->src_ip && pi->payload_len > 0) {
        uint64_t fresh = 0;
        int step = wardensig_exfil_step(pi->src_ip, pi->dst_ip, pi->payload_len, ts, &fresh);
        BehUpload up;
        if (step && behavior_upload_add(sip_s, fresh, ts, &up) && step == 2)
            ids_judge_upload("local", sip_s, dip_s, pi->src_port, pi->dst_port, ts, &up);
    }

    /* --- Kerberos: Kerberoasting / AS-REP roasting --- */
    if ((pi->is_tcp || pi->is_udp) && pi->payload && pi->payload_len >= 8 &&
        (pi->src_port == 88 || pi->dst_port == 88)) {
        int kk = 0;
        if (wardensig_kerberos_observe(pi->src_ip, pi->dst_ip, pi->payload,
                                       pi->payload_len, ts, &kk,
                                       desc, sizeof(desc))) {
            IdsPktInfo got = *pi;      /* the reply goes to the one who collects */
            got.src_ip = pi->dst_ip;
            got.dst_ip = pi->src_ip;
            got.src_port = pi->dst_port;
            got.dst_port = pi->src_port;
            snprintf(got.src_ip_str, sizeof(got.src_ip_str), "%s", pi->dst_ip_str);
            snprintf(got.dst_ip_str, sizeof(got.dst_ip_str), "%s", pi->src_ip_str);
            if (kk == 2)
                ids_raise_alert_ev("AS-REP Roasting", "HIGH", SCORE_YUKSEK, &got, desc, IDS_EV_THRESHOLD_MET | IDS_EV_PAYLOAD_MATCH | IDS_EV_REPEATED);
            else
                ids_raise_alert_ev(kk == 1 ? "Kerberoasting (RC4 Tickets)" : "Kerberoasting (Many Tickets)", kk == 1 ? "HIGH" : "MEDIUM",
                                   kk == 1 ? SCORE_YUKSEK : SCORE_ORTA, &got, desc,
                                   IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED | (kk == 1 ? IDS_EV_PAYLOAD_MATCH : 0));
        }
    }
}

/* ==================================================================
 *   AKILLI MAL-PORT / DİNLEME SERVİSİ MOTORU
 *   Sabit “4444 = Meterpreter” kalıbı yalnız hızlandırıcıdır; asıl soru
 *   “bir makinede dışarıya dinleme var mı”.
 *   level2 = bilinen kötü amaçlı port, HER yön (iç-iç dahil) — KRITIK
 *   level1 = şüpheli yüksek port, iç-iç hariç — YUKSEK
 *   level0 = bilinmeyen yüksek port, yerel dinleyici + dış istemci — ORTA
 *   Kapı: connection_count >= 2 VEYA (syn_seen && data_seen); count
 *   yalnız SYN-ACK ile artar; flows_as_dst >= 3 ise KRITIK -> YUKSEK.
 * ================================================================== */

#define IDS_MP_MAX        64
#define IDS_MP_TIMEOUT    300   /* pasif kayıt düşme süresi (sn) */
#define IDS_MP_ALERT_CD   120   /* aynı (listener,client,port) uyarı arası (sn) */

typedef struct {
    char     key[64];          /* "MP|<listener>|<client>|<port>" */
    uint32_t listener_ip;      /* dinleyen (hedef) taraf */
    uint32_t client_ip;        /* bağlanan (kaynak) taraf */
    uint16_t port;
    int      level;            /* 0=bilinmeyen yüksek port, 1=suspicious, 2=critical */
    int      syn_seen;         /* SYN gördük mü */
    int      synack_seen;      /* SYN-ACK gördük mü */
    int      data_seen;        /* veri paketi gördük mü */
    time_t   first_ts;         /* ilk görülme zamanı */
    time_t   last_seen;
    time_t   last_alert;
    uint32_t connection_count; /* SYN-ACK ile tamamlanan bağlantı sayısı */
    uint32_t attempt_count;    /* toplam SYN girişimi */
    int      active;
} IdsMalPortState;

static IdsMalPortState g_malport[IDS_MP_MAX];
static int g_malport_count = 0;

/* Bilinen kötü amaçlı/C2/RAT portları (level 2 — hızlandırıcı) */
static const uint16_t k_mal_ports_critical[] = {
    4444, 4445, 31337, 31338, 54320, 54321, 5555,
    6666, 6667, 1090, 1099, 1524, 1234, 12345, 27374, 22222
};
#define K_MAL_CRIT_N (int)(sizeof(k_mal_ports_critical) / sizeof(k_mal_ports_critical[0]))

/* Normal ağda nadir görülen yönetim/RAT benzeri yüksek
 * portlar (level 1 — iç-iç kullanım uyarı üretmez) */
static const uint16_t k_mal_ports_suspicious[] = {
    4443, 7001, 8001, 8081, 9001, 10001, 20000, 4446, 4555
};
#define K_MAL_SUSP_N (int)(sizeof(k_mal_ports_suspicious) / sizeof(k_mal_ports_suspicious[0]))

static int ids_malport_level(uint16_t port) {
    for (int i = 0; i < K_MAL_CRIT_N; i++)
        if (k_mal_ports_critical[i] == port) return 2;
    for (int i = 0; i < K_MAL_SUSP_N; i++)
        if (k_mal_ports_suspicious[i] == port) return 1;
    return 0;
}

static IdsMalPortState *ids_malport_find(uint32_t listener, uint32_t client,
                                         uint16_t port) {
    for (int i = 0; i < g_malport_count; i++) {
        IdsMalPortState *m = &g_malport[i];
        if (!m->active) continue;
        if (m->listener_ip == listener && m->client_ip == client &&
            m->port == port)
            return m;
        /* veri paketleri ters yönde gelebilir: listener/client takası */
        if (m->listener_ip == client && m->client_ip == listener &&
            m->port == port)
            return m;
    }
    return NULL;
}

static IdsMalPortState *ids_malport_alloc(uint32_t listener, uint32_t client,
                                          uint16_t port, int level) {
    time_t now = ids_now_sec();
    IdsMalPortState *victim = NULL;
    for (int i = 0; i < g_malport_count; i++) {
        IdsMalPortState *m = &g_malport[i];
        if (!m->active) { victim = m; break; }
    }
    if (!victim && g_malport_count < IDS_MP_MAX)
        victim = &g_malport[g_malport_count++];
    if (!victim) {
        /* Kap dolu: en eski kaydı geri dönüştür */
        victim = &g_malport[0];
        for (int i = 1; i < g_malport_count; i++)
            if (g_malport[i].last_seen < victim->last_seen)
                victim = &g_malport[i];
    }
    memset(victim, 0, sizeof(*victim));
    victim->active = 1;
    victim->listener_ip = listener;
    victim->client_ip = client;
    victim->port = port;
    victim->level = level;
    victim->first_ts = now;
    victim->last_seen = now;
    snprintf(victim->key, sizeof(victim->key), "MP|%u|%u|%u",
             listener, client, (unsigned)port);
    return victim;
}

/* Dinleyicinin hedef olduğu aktif akış sayısı (yerel servis istisnası) */
static int ids_flow_count_as_dst(uint32_t ip) {
    int c = 0;
    ids_lock();
    for (int i = 0; i < g_flow_ix.used; i++)
        if (g_flows[i].active && g_flows[i].dst_ip == ip) c++;
    ids_unlock();
    return c;
}

/* TCP paketini dinleme motoruna besler (ids_check_rules içinden çağrılır) */
static void ids_malport_feed(const IdsPktInfo *pi) {
    if (!pi->is_tcp || !pi->dst_port) return;

    /* Zaman asimi: IDS_MP_TIMEOUT (300 sn) sure pasif kalan kayitlar
     * dusulur — suphe zamanla gecerliligini yitirir; yoksa eski kayitlar
     * kabi doldurup gercek kayitlari geri donusturur (kayit basina bir
     * karsilastirma maliyeti). */
    time_t now0 = ids_now_sec();
    for (int i = 0; i < g_malport_count; i++) {
        if (g_malport[i].active &&
            now0 - g_malport[i].last_seen > IDS_MP_TIMEOUT)
            g_malport[i].active = 0;
    }

    int is_syn    = (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10);
    int is_synack = (pi->tcp_flags & 0x12) == 0x12;
    int has_data  = (pi->payload && pi->payload_len > 0);
    if (!is_syn && !is_synack && !has_data) return;

    /* Yön tayini: SYN'de dinleyici hedef (dst) taraftır; SYN-ACK'te
     * kaynak tarafa döner. Veri paketinde SYN yönü esas alınır. */
    uint32_t listener, client;
    uint16_t port;
    if (is_syn) {
        listener = pi->dst_ip;
        client   = pi->src_ip;
        port     = pi->dst_port;
    } else if (is_synack) {
        listener = pi->src_ip;
        client   = pi->dst_ip;
        port     = pi->src_port;
    } else {
        listener = pi->dst_ip;
        client   = pi->src_ip;
        port     = pi->dst_port;
    }
    if (!listener || !client) return;

    /* Tarama istemcisi ayrimi: ayni kaynak kisa pencerede 8+ farkli hedef
     * porta SYN attiysa bu port taramasidir; tarama SYN'leri dinleme kaniti
     * olarak kayda gecirilmez (taramayi S| kurali zaten alarmlar). */
    if (is_syn) {
        char sk[32];
        snprintf(sk, sizeof(sk), "S|%u", pi->src_ip);
        IdsTracker *st = ids_tracker_peek(sk);
        if (st) {
            ids_tracker_reset_if_expired(st);
            if (ids_tracker_unique(st) >= 8) return;   /* [17] tam sayac */
        }
    }

    IdsMalPortState *m = ids_malport_find(listener, client, port);

    /* Yetim SYN-ACK: eslesen SYN kaniti olmayan SYN-ACK dinleme kaniti
     * degildir. Self tarama SYN'leri bastirildiginda hedefin SYN-ACK
     * cevaplari yetim kalip YANLIS “Dinleme Servisi” alarmi uretiyordu. */
    if (is_synack && !m) return;

    /* Kayit yoksa olusturma kosullari:
     * - level 2 (critical): her yon, ic-ic dahil
     * - level 1 (suspicious): her yon (uyarida ic-ic elenir)
     * - level 0: yalniz SYN yonunde; yerel dinleyici + dis istemci +
     *   yuksek port + ortak servis degil */
    if (!m) {
        int lvl = ids_malport_level(port);
        if (lvl == 0) {
            if (!is_syn) return;                    /* bilinmeyen porta yalnız SYN açar */
            if (port < 1024) return;
            if (ids_port_is_common_service(port)) return;
            if (!ids_ip_is_inside(listener)) return; /* dinleyici yerel olmalı */
            if (ids_ip_is_inside(client)) return;    /* istemci dışarıdan olmalı */
        }
        m = ids_malport_alloc(listener, client, port, lvl);
    }
    if (!m) return;

    if (is_syn) {
        m->syn_seen = 1;
        m->attempt_count++;
    } else if (is_synack) {
        if (!m->syn_seen) return;  /* SYN'siz cevap sayılmaz */
        m->synack_seen = 1;
        m->connection_count++;
    } else {
        m->data_seen = 1;
    }
    m->last_seen = ids_now_sec();

    /* Kapi: gercek istemci temasi (SYN geldi + dinleyici SYN-ACK ile
     * cevapladi) ilk baglantida uyari uretir; eskiden 2. baglanti veya veri
     * bekleniyordu. Fallback modunda yalniz SYN gorulur (SYN-ACK yok),
     * o zaman bilincli olarak uyari verilmez. */
    int gate = (m->connection_count >= 2) ||
               (m->syn_seen && m->data_seen) ||
               (m->syn_seen && m->synack_seen);
    if (!gate) return;

    time_t now = m->last_seen;
    if (now - m->last_alert < IDS_MP_ALERT_CD) return;
    m->last_alert = now;

    /* Şiddet: level bazlı + yerel servis istisnası */
    const char *sev;
    double score;
    uint8_t ev = IDS_EV_THRESHOLD_MET | IDS_EV_KNOWN_BAD_PORT;
    if (m->level == 2) {
        sev = "CRITICAL"; score = SCORE_KRITIK;
        /* Dinleyici çok sayıda akışa hizmet veriyorsa gerçek bir yerel
         * servistir: KRITIK -> YUKSEK (FP önleme) */
        if (ids_flow_count_as_dst(listener) >= 3) {
            sev = "HIGH"; score = SCORE_YUKSEK;
        }
    } else if (m->level == 1) {
        /* İç-iç (local-local) şüpheli port kullanımı FP riski yüksek */
        if (ids_ip_is_inside(listener) && ids_ip_is_inside(client)) return;
        sev = "HIGH"; score = SCORE_YUKSEK;
    } else {
        if (ids_ip_is_inside(client)) return;        /* güvenlik kopyası */
        sev = "MEDIUM"; score = SCORE_ORTA;
        ev = IDS_EV_THRESHOLD_MET;                  /* KNOWN_BAD_PORT yok */
    }
    if (m->connection_count >= 2) ev |= IDS_EV_REPEATED;
    if (m->synack_seen)           ev |= IDS_EV_HANDSHAKE_SEEN;
    if (!ids_ip_is_inside(client)) ev |= IDS_EV_EXTERNAL_SRC;

    char desc[192];
    char lstr[46], cstr[46];
    long age = (long)(now - m->first_ts);
    ids_ip_to_str(listener, lstr, sizeof(lstr));
    ids_ip_to_str(client, cstr, sizeof(cstr));
    const char *lvl_name = (m->level == 2) ? "critical port" :
                           (m->level == 1) ? "suspicious port" : "high port";
    snprintf(desc, sizeof(desc),
             "%s:%u %s listener evidence: %u completed connections"
             " (SYN-ACK), %u SYN attempts, %s; first seen %ld s ago",
             lstr, (unsigned)m->port, lvl_name,
             (unsigned)m->connection_count, (unsigned)m->attempt_count,
             m->data_seen ? "data transfer observed" : "no data transfer",
             age);

    const char *sig = (m->level == 2) ? "Suspicious Listener (Critical Port)" :
                      (m->level == 1) ? "Suspicious Listener (High-Risk Port)" :
                                        "External Access to High Listener Port";
    int ai = ids_raise_alert_ev(sig, sev, score, pi, desc, ev);
    if (ai >= 0 && !g_ids_sandbox_mode) {
        /* Port sahibi saldırgandır: GUI yön göstergesi */
        ids_lock();
        g_alert_buf[ai].port_owner_attacker = 1;
        ids_unlock();
    }
}

/* ==================================================================
 *   DUZ METIN KIMLIK BILGISI (CLEARTEXT CREDENTIAL) DEDEKTORU
 *   Sifrelenmemis protokollerde tasinan kullanici adi/parola alanlarini
 *   payload icinde arar (yeni alarm sinifi):
 *     - HTTP Basic / Proxy Basic  (Authorization header, base64)
 *     - FTP  USER/PASS            (21)
 *     - POP3 USER/PASS            (110)
 *     - IMAP LOGIN                (143)
 *     - SMTP AUTH PLAIN / LOGIN   (25, 587)
 *     - Telnet login/password     (23, IAC temizlenir)
 *   Parola duz metni HICBIR ZAMAN alarm kaydina yazilmaz; kayitta yalnizca
 *   kullanici adi + maskeli parola + parola uzunlugu bulunur.
 * ================================================================== */

#define CW_SCAN_MAX     2048   /* payload'in taranan azami bayti */
#define CW_SESS_MAX     64     /* eszamanli kimlik bilgisi oturumu */
#define CW_SESS_TTL     120    /* oturum sessizlik zaman asimi (sn) */
#define CW_USER_MAX     32
#define CW_SECRET_MAX   128

typedef struct {
    uint32_t client_ip;
    uint32_t server_ip;
    uint16_t client_port;
    uint16_t server_port;
    char     proto[8];           /* FTP / POP3 / SMTP / TELNET */
    char     user[CW_USER_MAX];
    char     line[CW_SECRET_MAX];/* Telnet: parca parca gelen satir */
    int      line_len;
    int      login_prompt;       /* Telnet: login istemi goruldu */
    int      pass_prompt;        /* Telnet: parola istemi goruldu */
    int      got_user;
    int      got_pass;
    int      auth_login_step;    /* SMTP AUTH LOGIN: 1=user 2=pass 3=PLAIN blob */
    time_t   ts;
    int      active;
} CwSession;

static CwSession g_cw_sess[CW_SESS_MAX];
static int g_cw_sess_count = 0;

/* Oturum bul/olustur; dolduysa en eski kayit geri donusturulur. */
static CwSession *cw_session_get(uint32_t cip, uint32_t sip, uint16_t cport,
                                 uint16_t sport, const char *proto, int create) {
    time_t now = ids_now_sec();
    for (int i = 0; i < g_cw_sess_count; i++) {
        CwSession *s = &g_cw_sess[i];
        if (!s->active) continue;
        if (now - s->ts > CW_SESS_TTL) { s->active = 0; continue; }
        if (s->client_ip == cip && s->server_ip == sip &&
            s->client_port == cport && s->server_port == sport &&
            strcmp(s->proto, proto) == 0)
            return s;
    }
    if (!create) return NULL;
    CwSession *s = NULL;
    if (g_cw_sess_count < CW_SESS_MAX) {
        s = &g_cw_sess[g_cw_sess_count++];
    } else {
        s = &g_cw_sess[0];
        for (int i = 1; i < g_cw_sess_count; i++)
            if (g_cw_sess[i].ts < s->ts) s = &g_cw_sess[i];
    }
    memset(s, 0, sizeof(*s));
    s->client_ip = cip;
    s->server_ip = sip;
    s->client_port = cport;
    s->server_port = sport;
    snprintf(s->proto, sizeof(s->proto), "%s", proto);
    s->ts = now;
    s->active = 1;
    return s;
}

/* Finds text in bytes, upper and lower case alike. memchr() jumps to the rarest letter of the text,
 * once for each case: every packet comes through here. */
static const uint8_t *cw_find_ci(const uint8_t *h, int hlen, const char *needle) {
    const int nl = (int)strlen(needle);
    if (nl <= 0 || hlen < nl) return NULL;
    static const char often[] = " etaoinshrdlcumwfgypbvk";    /* not in here = rare */
    int at = 0, best = -1;
    for (int i = 0; i < nl; i++) {
        const char *o = strchr(often, tolower((unsigned char)needle[i]));
        const int rare = o ? (int)(o - often) : 99;
        if (rare > best) { best = rare; at = i; }
    }
    const int lo = tolower((unsigned char)needle[at]), up = toupper(lo);
    const uint8_t *const end = h + hlen - nl + at + 1;        /* the letter cannot be later */
    const uint8_t *a = memchr(h + at, lo, (size_t)(end - h - at)), *b = up != lo ? memchr(h + at, up, (size_t)(end - h - at)) : NULL;
    while (a || b) {
        const int first = a && (!b || a < b);
        const uint8_t *p = (first ? a : b) - at;
        if (strncasecmp((const char *)p, needle, (size_t)nl) == 0) return p;
        const uint8_t *next = p + at + 1;
        const uint8_t *q = next < end ? memchr(next, first ? lo : up, (size_t)(end - next)) : NULL;
        if (first) a = q; else b = q;
    }
    return NULL;
}

static int cw_b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Toleransli base64 cozucu: bosluk atlar, ilk '=' sonunda durur. */
static int cw_b64_decode(const uint8_t *in, int inlen, char *out, int outlen) {
    unsigned char q[4];
    int qn = 0, w = 0;
    if (outlen <= 0) return 0;
    for (int i = 0; i < inlen && w < outlen - 1; i++) {
        int c = in[i];
        int v;
        if (c == '=') break;
        v = cw_b64_val(c);
        if (v < 0) {
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            break;
        }
        q[qn++] = (unsigned char)v;
        if (qn == 4) {
            out[w++] = (char)((q[0] << 2) | (q[1] >> 4));
            if (w < outlen - 1)
                out[w++] = (char)(((q[1] & 0x0F) << 4) | (q[2] >> 2));
            if (w < outlen - 1)
                out[w++] = (char)(((q[2] & 0x03) << 6) | q[3]);
            qn = 0;
        }
    }
    if (qn >= 2 && w < outlen - 1) {
        out[w++] = (char)((q[0] << 2) | (q[1] >> 4));
        if (qn == 3 && w < outlen - 1)
            out[w++] = (char)(((q[1] & 0x0F) << 4) | (q[2] >> 2));
    }
    out[w] = '\0';
    return w;
}

/* Ad alanini yazdirilabilir ASCII'ye indirger (kontrol/8-bit -> '?'). */
static void cw_clean_user(const char *src, int srclen, char *out, int outlen) {
    int w = 0;
    if (!src || !out || outlen <= 0) return;
    if (srclen < 0) srclen = (int)strlen(src);
    while (srclen > 0 && (src[0] == '"' || src[0] == '\'')) { src++; srclen--; }
    while (srclen > 0 && (src[srclen - 1] == '"' || src[srclen - 1] == '\''))
        srclen--;
    for (int i = 0; i < srclen && w < outlen - 1; i++) {
        unsigned char c = (unsigned char)src[i];
        out[w++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    }
    out[w] = '\0';
}

/* Kimlik bilgisi alarmi: parola asla yazilmaz, yalnizca maskeli uzunluk. */
static void cw_raise(const char *sig, const char *proto, const IdsPktInfo *pi,
                     const char *user, int user_len, int secret_len,
                     uint32_t server_ip, uint16_t server_port) {
    char desc[128];
    char u[CW_USER_MAX];
    char srv[64];
    char key[96];
    IdsTracker *t;

    cw_clean_user(user, user_len, u, sizeof(u));
    if (!u[0]) snprintf(u, sizeof(u), "?");
    ids_ip_to_str(server_ip, srv, sizeof(srv));
    if (secret_len < 0) secret_len = 0;
    if (secret_len > 99) secret_len = 99;

    snprintf(desc, sizeof(desc),
             "%s | user=%s pass=******** (%d chars) | server %s:%u",
             proto, u, secret_len, srv, (unsigned)server_port);

    snprintf(key, sizeof(key), "CRED|%s|%u|%u", proto, pi->src_ip, pi->dst_ip);
    t = ids_tracker_get(key);
    if (!t) return;
    ids_tracker_bump(t, 0);
    if (!ids_tracker_can_alert(t)) return;
    ids_raise_alert_ev(sig, "HIGH", SCORE_YUKSEK, pi, desc,
                       IDS_EV_PAYLOAD_MATCH | IDS_EV_THRESHOLD_MET);
}

/* Bir sonraki boslukla ayrilmis/tirnakli token'i okur. */
static int cw_token(const uint8_t *p, int n, int *off, char *out, int outlen) {
    int i = *off, w = 0, quoted = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    if (i >= n) return 0;
    if (p[i] == '"') { quoted = 1; i++; }
    while (i < n) {
        uint8_t c = p[i];
        if (quoted) {
            if (c == '\\' && i + 1 < n) { i++; c = p[i]; }
            else if (c == '"') { i++; break; }
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            break;
        }
        if (w < outlen - 1)
            out[w++] = (char)((c >= 0x20 && c < 0x7F) ? c : '?');
        i++;
    }
    out[w] = '\0';
    *off = i;
    return w > 0;
}

/* Satir basindaki komutu (USER/PASS/AUTH...) buyuk-kucuk harf duyarsiz
 * eslestirir; degerin ofset/uzunlugunu dondurur. */
static int cw_line_cmd(const uint8_t *p, int n, const char *cmd,
                       int *voff, int *vlen) {
    int cl = (int)strlen(cmd);
    int i = 0;
    while (i < n && (p[i] == '\r' || p[i] == '\n' ||
                     p[i] == ' ' || p[i] == '\t')) i++;
    if (n - i < cl) return 0;
    for (int k = 0; k < cl; k++) {
        int a = p[i + k];
        int b = (unsigned char)cmd[k];
        if (a >= 'a' && a <= 'z') a -= 32;
        if (a != b) return 0;
    }
    i += cl;
    if (i < n && p[i] != ' ' && p[i] != '\t') return 0;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    *voff = i;
    *vlen = 0;
    while (i + *vlen < n && p[i + *vlen] != '\r' && p[i + *vlen] != '\n')
        (*vlen)++;
    while (*vlen > 0 &&
           (p[i + *vlen - 1] == ' ' || p[i + *vlen - 1] == '\t'))
        (*vlen)--;
    return (*vlen > 0);
}

/* HTTP Basic / Proxy Basic: Authorization header'indaki base64 cozulur. */
static void cw_check_http(const IdsPktInfo *pi, const uint8_t *p, int n) {
    static const char *k_hdr[2] = { "Authorization:", "Proxy-Authorization:" };
    char dec[CW_SECRET_MAX];
    char sig[64];

    if (!cw_find_ci(p, n, k_hdr[0])) return;       /* part of both */
    for (int h = 0; h < 2; h++) {
        const uint8_t *pos = cw_find_ci(p, n, k_hdr[h]);
        if (!pos) continue;
        int off = (int)(pos - p) + (int)strlen(k_hdr[h]);
        if (off >= n) continue;
        const uint8_t *sch = cw_find_ci(p + off, n - off, "basic");
        if (!sch) continue;
        int sp = (int)(sch - (p + off));
        if (sp > 8) continue;          /* sema header degerinin basinda olmali */
        int i = off + sp + 5;
        while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
        int start = i;
        while (i < n && p[i] != '\r' && p[i] != '\n') i++;
        if (i - start < 4 || i - start >= (int)sizeof(dec) * 2) continue;
        int dn = cw_b64_decode(p + start, i - start, dec, sizeof(dec));
        if (dn < 3) continue;
        char *colon = (char *)memchr(dec, ':', dn);
        if (!colon) continue;
        snprintf(sig, sizeof(sig), "Cleartext Credential (HTTP Basic)");
        cw_raise(sig, "HTTP Basic", pi, dec, (int)(colon - dec),
                 dn - (int)(colon - dec) - 1, pi->dst_ip, pi->dst_port);
        return;
    }
}

/* FTP/POP3: USER ile ogrenilen ad, PASS satirinda parola ile eslesir.
 * Tek TCP segmentinde pipelined USER\r\nPASS\r\n gelirse tum satirlar taranir. */
static void cw_check_userpass(const IdsPktInfo *pi, const uint8_t *p, int n,
                              const char *proto, uint16_t port) {
    int voff = 0, vlen = 0;
    char sig[64];
    if (pi->dst_port != port) return;

    CwSession *s = cw_session_get(pi->src_ip, pi->dst_ip, pi->src_port,
                                  pi->dst_port, proto, 1);
    if (!s) return;
    s->ts = ids_now_sec();

    int off = 0;
    while (off < n) {
        while (off < n && (p[off] == '\r' || p[off] == '\n')) off++;
        if (off >= n) break;
        int end = off;
        while (end < n && p[end] != '\r' && p[end] != '\n') end++;
        int llen = end - off;
        if (cw_line_cmd(p + off, llen, "USER", &voff, &vlen)) {
            cw_clean_user((const char *)p + off + voff, vlen, s->user, sizeof(s->user));
            s->got_user = s->user[0] ? 1 : 0;
        } else if (cw_line_cmd(p + off, llen, "PASS", &voff, &vlen)) {
            snprintf(sig, sizeof(sig), "Cleartext Credential (%s)", proto);
            cw_raise(sig, proto, pi, s->got_user ? s->user : "",
                     s->got_user ? (int)strlen(s->user) : 0, vlen,
                     pi->dst_ip, pi->dst_port);
            s->got_user = 0;
            s->user[0] = '\0';
        }
        off = end;
    }
}

/* IMAP: tek satirda gelen "<tag> LOGIN kullanici parola" komutu. */
static void cw_check_imap(const IdsPktInfo *pi, const uint8_t *p, int n) {
    const uint8_t *lg;
    char u[CW_USER_MAX], pw[CW_SECRET_MAX];
    char sig[64];
    int off;
    if (pi->dst_port != 143) return;
    lg = cw_find_ci(p, n, " login ");
    if (!lg) return;
    off = (int)(lg - p) + 7;
    if (!cw_token(p, n, &off, u, sizeof(u))) return;
    if (!cw_token(p, n, &off, pw, sizeof(pw))) return;
    if (!u[0] || !pw[0]) return;
    snprintf(sig, sizeof(sig), "Cleartext Credential (IMAP)");
    cw_raise(sig, "IMAP", pi, u, (int)strlen(u), (int)strlen(pw),
             pi->dst_ip, pi->dst_port);
}

/* SMTP AUTH PLAIN blob'u: [authzid] NUL authcid NUL passwd */
static void cw_smtp_plain(const IdsPktInfo *pi, const uint8_t *p, int n) {
    char dec[CW_SECRET_MAX];
    char sig[64];
    int f[3], fn = 1;
    int dn = cw_b64_decode(p, n, dec, sizeof(dec));
    if (dn <= 0) return;
    f[0] = 0;
    for (int i = 0; i < dn && fn < 3; i++) {
        if (dec[i] == '\0') f[fn++] = i + 1;
    }
    if (fn < 3) return;
    int ustart = f[fn - 2];
    int pstart = f[fn - 1];
    if (pstart >= dn) return;
    int ulen = (int)strlen(dec + ustart);
    int plen = (int)strlen(dec + pstart);
    if (plen <= 0) return;
    snprintf(sig, sizeof(sig), "Cleartext Credential (SMTP AUTH)");
    cw_raise(sig, "SMTP AUTH", pi, dec + ustart, ulen, plen,
             pi->dst_ip, pi->dst_port);
}

/* SMTP: AUTH PLAIN (tek satir) veya AUTH LOGIN (base64 satirlari).
 * Sunucunun 334 meydan okumasi hangi alanin beklendigini senkronlar;
 * bazi istemciler kullanici adini ilk yanitta (AUTH LOGIN <b64>) yollar. */
static void cw_check_smtp(const IdsPktInfo *pi, const uint8_t *p, int n) {
    int voff = 0, vlen = 0, off, end, dn;
    char mech[16];
    char dec[CW_SECRET_MAX];
    char sig[64];
    int is_srv = (pi->src_port == 25 || pi->src_port == 587);
    int is_cli = (pi->dst_port == 25 || pi->dst_port == 587);
    CwSession *s;
    if (!is_srv && !is_cli) return;

    /* Sunucu -> istemci: 334 meydan okumasi alan sirasini belirler. */
    if (is_srv) {
        s = cw_session_get(pi->dst_ip, pi->src_ip, pi->dst_port,
                           pi->src_port, "SMTP", 1);
        if (!s) return;
        const uint8_t *ch = cw_find_ci(p, n, "334");
        if (!ch) return;
        int coff = (int)(ch - p) + 3;
        while (coff < n && (p[coff] == ' ' || p[coff] == '\t')) coff++;
        end = coff;
        while (end < n && p[end] != '\r' && p[end] != '\n') end++;
        dn = cw_b64_decode(p + coff, end - coff, dec, sizeof(dec));
        if (dn > 0) {
            if (cw_find_ci((const uint8_t *)dec, dn, "assword"))
                s->auth_login_step = 2;
            else if (cw_find_ci((const uint8_t *)dec, dn, "sername"))
                s->auth_login_step = 1;
        }
        return;
    }

    s = cw_session_get(pi->src_ip, pi->dst_ip, pi->src_port,
                       pi->dst_port, "SMTP", 1);
    if (!s) return;
    s->ts = ids_now_sec();

    if (cw_line_cmd(p, n, "AUTH", &voff, &vlen)) {
        off = voff;
        if (!cw_token(p, n, &off, mech, sizeof(mech))) return;
        if (!strcmp(mech, "PLAIN") || !strcmp(mech, "plain")) {
            int bstart = off;
            while (bstart < n && (p[bstart] == ' ' || p[bstart] == '\t'))
                bstart++;
            int bend = bstart;
            while (bend < n && p[bend] != '\r' && p[bend] != '\n') bend++;
            if (bend > bstart) cw_smtp_plain(pi, p + bstart, bend - bstart);
            else s->auth_login_step = 3;   /* blob sonraki satirda */
        } else if (!strcmp(mech, "LOGIN") || !strcmp(mech, "login")) {
            int bstart = off;
            while (bstart < n && (p[bstart] == ' ' || p[bstart] == '\t'))
                bstart++;
            int bend = bstart;
            while (bend < n && p[bend] != '\r' && p[bend] != '\n') bend++;
            s->auth_login_step = 1;
            if (bend > bstart) {           /* ilk yanitta kullanici adi */
                dn = cw_b64_decode(p + bstart, bend - bstart, dec,
                                   sizeof(dec));
                if (dn > 0) {
                    cw_clean_user(dec, dn, s->user, sizeof(s->user));
                    s->got_user = s->user[0] ? 1 : 0;
                    s->auth_login_step = 2;
                }
            }
        } else {
            s->auth_login_step = 0;
        }
        return;
    }

    if (s->auth_login_step == 0) return;
    off = 0;
    while (off < n && (p[off] == '\r' || p[off] == '\n')) off++;
    end = off;
    while (end < n && p[end] != '\r' && p[end] != '\n') end++;
    if (end <= off) return;
    for (int i = off; i < end; i++) {
        if (p[i] != '=' && cw_b64_val(p[i]) < 0) {
            s->auth_login_step = 0;   /* base64 degil: komut akisi */
            return;
        }
    }
    if (s->auth_login_step == 3) {
        cw_smtp_plain(pi, p + off, end - off);
        s->auth_login_step = 0;
    } else if (s->auth_login_step == 1) {
        dn = cw_b64_decode(p + off, end - off, dec, sizeof(dec));
        if (dn <= 0) { s->auth_login_step = 0; return; }
        cw_clean_user(dec, dn, s->user, sizeof(s->user));
        s->got_user = s->user[0] ? 1 : 0;
        s->auth_login_step = 2;
    } else {
        const char *uname = s->got_user ? s->user : "";
        dn = cw_b64_decode(p + off, end - off, dec, sizeof(dec));
        if (dn <= 0) { s->auth_login_step = 0; return; }
        /* Hizalanma bozuksa parolayi kullanici adi alanina yazma */
        if (s->got_user && (int)strlen(s->user) == dn &&
            memcmp(s->user, dec, dn) == 0)
            uname = "";
        snprintf(sig, sizeof(sig), "Cleartext Credential (SMTP AUTH)");
        cw_raise(sig, "SMTP AUTH", pi, uname,
                 uname[0] ? (int)strlen(uname) : 0, dn,
                 pi->dst_ip, pi->dst_port);
        s->auth_login_step = 0;
    }
}

/* Telnet IAC (0xFF) müzakeresini temizler; SB alt-akislari atlanir. */
static int cw_telnet_clean(const uint8_t *in, int n, uint8_t *out, int outlen) {
    int i = 0, w = 0;
    while (i < n && w < outlen) {
        uint8_t c = in[i];
        if (c == 0xFF) {
            if (i + 1 >= n) break;
            uint8_t cmd = in[i + 1];
            if (cmd == 0xFA) {              /* SB ... IAC SE */
                i += 2;
                while (i + 1 < n && !(in[i] == 0xFF && in[i + 1] == 0xF0))
                    i++;
                i += 2;
                continue;
            }
            if (cmd >= 0xFB && cmd <= 0xFE) { i += 3; continue; }
            i += 2;
            continue;
        }
        out[w++] = c;
        i++;
    }
    return w;
}

/* Telnet: sunucu istemleri izlenir, istemci satiri CR/LF'te tamamlanir. */
static void cw_check_telnet(const IdsPktInfo *pi, const uint8_t *p, int n) {
    uint8_t clean[CW_SCAN_MAX];
    char sig[64];
    int cn;
    if (pi->src_port != 23 && pi->dst_port != 23) return;
    if (n > CW_SCAN_MAX) n = CW_SCAN_MAX;
    cn = cw_telnet_clean(p, n, clean, (int)sizeof(clean) - 1);
    if (cn <= 0) return;
    clean[cn] = '\0';

    if (pi->src_port == 23) {
        CwSession *s = cw_session_get(pi->dst_ip, pi->src_ip, pi->dst_port,
                                      pi->src_port, "TELNET", 1);
        int kind = 0;   /* paketteki SON istem gecerli: 1=kullanici 2=parola */
        if (!s) return;
        s->ts = ids_now_sec();
        for (int i = 0; i < cn; i++) {
            if (cw_find_ci(clean + i, cn - i, "login:") == clean + i ||
                cw_find_ci(clean + i, cn - i, "username:") == clean + i ||
                cw_find_ci(clean + i, cn - i, "user:") == clean + i)
                kind = 1;
            else if (cw_find_ci(clean + i, cn - i, "password:") == clean + i ||
                     cw_find_ci(clean + i, cn - i, "passcode:") == clean + i)
                kind = 2;
        }
        if (kind == 1) {          /* yeni oturum / basarisiz deneme dongusu */
            s->login_prompt = 1;
            s->pass_prompt = 0;
            s->got_user = 0;
        } else if (kind == 2) {
            s->pass_prompt = 1;
            s->login_prompt = 0;
        }
        return;
    }

    CwSession *s = cw_session_get(pi->src_ip, pi->dst_ip, pi->src_port,
                                  pi->dst_port, "TELNET", 1);
    if (!s) return;
    s->ts = ids_now_sec();
    for (int i = 0; i < cn; i++) {
        uint8_t c = clean[i];
        if (c == '\r' || c == '\n' || c == 0) {
            if (s->line_len > 0) {
                if (s->pass_prompt && !s->got_user) {
                    snprintf(sig, sizeof(sig),
                             "Cleartext Credential (Telnet)");
                    cw_raise(sig, "Telnet", pi, "", 0, s->line_len,
                             pi->dst_ip, pi->dst_port);
                    s->pass_prompt = 0;
                    s->got_user = 1;   /* tekrar alarmi engelle */
                } else if (s->pass_prompt) {
                    snprintf(sig, sizeof(sig),
                             "Cleartext Credential (Telnet)");
                    cw_raise(sig, "Telnet", pi,
                             s->got_user ? s->user : "",
                             s->got_user ? (int)strlen(s->user) : 0,
                             s->line_len, pi->dst_ip, pi->dst_port);
                    s->pass_prompt = 0;
                    s->got_user = 1;
                } else if (s->login_prompt) {
                    cw_clean_user(s->line, s->line_len, s->user,
                                  sizeof(s->user));
                    s->got_user = s->user[0] ? 1 : 0;
                    s->login_prompt = 0;
                    s->pass_prompt = 1;
                }
                s->line_len = 0;
            }
            continue;
        }
        if (c < 0x20 || c > 0x7E) continue;
        if (s->line_len < (int)sizeof(s->line) - 1)
            s->line[s->line_len++] = (char)c;
    }
}

/* Tum protokoller: tek giris noktasi. */
static void ids_check_cleartext_creds(const IdsPktInfo *pi) {
    const uint8_t *p = pi->payload;
    int n;
    if (!p || pi->payload_len <= 0) return;
    if (!pi->is_tcp) return;
    n = pi->payload_len;
    if (n > CW_SCAN_MAX) n = CW_SCAN_MAX;

    cw_check_http(pi, p, n);          /* port bagimsiz */
    if (pi->dst_port == 21)       cw_check_userpass(pi, p, n, "FTP", 21);
    else if (pi->dst_port == 110) cw_check_userpass(pi, p, n, "POP3", 110);
    else if (pi->dst_port == 143) cw_check_imap(pi, p, n);
    else if (pi->dst_port == 25 || pi->dst_port == 587 ||
             pi->src_port == 25 || pi->src_port == 587)
        cw_check_smtp(pi, p, n);
    if (pi->src_port == 23 || pi->dst_port == 23)
        cw_check_telnet(pi, p, n);
}

/* ==================================================================
 *   SAHTE DHCP / EVIL TWIN DEDEKTORU (yeni tespit sinifi)
 *   Veri kaynagi DHCP sunucu yanitlari (BOOTREPLY + OFFER/ACK); ARP
 *   spoof mantigindan tamamen ayridir.
 *     - Ayni L2 agda birden fazla DHCP sunucu kimligi (opsiyon 54)
 *     - Dagitilan ag gecidi (opsiyon 3) gercek ag gecidinden farkli
 *     - Ag gecidi kimligini kullanan sunucunun IP/MAC uyusmazligi
 *     - Ayni sunucu kimligi icin L2 kaynak MAC degisimi
 * ================================================================== */

#define IDS_DHCP_SRV_MAX  8
#define IDS_DHCP_SRV_TTL  900   /* sunucu kaydi zaman asimi (sn) */

typedef struct {
    uint32_t server_id;      /* opsiyon 54 (yoksa kaynak IP) */
    uint32_t src_ip;
    uint8_t  mac[6];         /* ilk gorulen L2 kaynak */
    uint32_t router_ip;      /* opsiyon 3 */
    uint32_t dns;            /* option 6 */
    uint32_t replies;
    time_t   first_seen;
    time_t   last_seen;
    time_t   mac_alert;
    int      active;
} IdsDhcpSrv;

static IdsDhcpSrv g_dhcp_srv[IDS_DHCP_SRV_MAX];
static int g_dhcp_srv_count = 0;

/* Devices that others depend on. An automatic answer that cuts off the name server hurts more than
 * most attacks. To count as one it has to serve three devices, over more than an hour: a program
 * that answers a few questions does not buy itself immunity. */
enum { INFRA_DNS, INFRA_DHCP, INFRA_SIGNIN };
static const char *const k_infra[] = {"name server (DNS)", "address server (DHCP)", "sign-in server (Kerberos)"};
#define IDS_INFRA_MAX     128
#define IDS_INFRA_CLIENTS 32
#define IDS_INFRA_MIN     3
#define IDS_INFRA_SEC     3600
#define IDS_INFRA_TTL     (14 * 86400)
typedef struct {
    uint32_t ip, client[IDS_INFRA_CLIENTS];
    int      kind, n, known, changed;
    time_t   first, last;
} IdsInfra;
static IdsInfra g_infra[IDS_INFRA_MAX];

static void ids_infra_seen(uint32_t ip, int kind, uint32_t client) {
    if (!ip || !client || ip == client || ip == g_local_ip || !ids_ip_is_inside(ip)) return;
    const time_t now = ids_now_sec();
    ids_lock();
    IdsInfra *s = NULL, *old = &g_infra[0];
    for (int i = 0; i < IDS_INFRA_MAX && !s; i++) {
        if (g_infra[i].ip == ip && g_infra[i].kind == kind) s = &g_infra[i];
        /* established ones go last */
        else if (g_infra[i].known < old->known || (g_infra[i].known == old->known && g_infra[i].last < old->last)) old = &g_infra[i];
    }
    if (!s) { s = old; *s = (IdsInfra){.ip = ip, .kind = kind, .first = now}; }
    s->last = now;
    int k = 0;
    while (k < s->n && s->client[k] != client) k++;
    if (k == s->n && s->n < IDS_INFRA_CLIENTS) s->client[s->n++] = client;
    if (!s->known && s->n >= IDS_INFRA_MIN && now - s->first >= IDS_INFRA_SEC) s->known = s->changed = 1;
    ids_unlock();
}

static void ids_infra_forget(void) { memset(g_infra, 0, sizeof(g_infra)); }

static void ids_infra_note(const IdsPktInfo *pi) {
    if (pi->is_udp && pi->src_port == 53 && pi->is_dns && pi->dns_is_response && pi->dns_rcode != 5) ids_infra_seen(pi->src_ip, INFRA_DNS, pi->dst_ip);
    else if (pi->is_udp && pi->dhcp_op == 2 && pi->dhcp_msgtype == 5)
        ids_infra_seen(pi->dhcp_server_id ? pi->dhcp_server_id : pi->src_ip, INFRA_DHCP, slotidx_hash_bytes(1, pi->dhcp_chaddr, 6) | 1u);
    else if (pi->src_port == 88 && pi->payload && pi->payload_len > 20) {
        const uint8_t tag = pi->is_tcp && !pi->payload[0] ? pi->payload[4] : pi->payload[0];
        if (tag == 0x6B || tag == 0x6D) ids_infra_seen(pi->src_ip, INFRA_SIGNIN, pi->dst_ip);
    }
}

int ids_infra_list(IdsInfraInfo *out, int max) {
    int n = 0;
    const time_t now = ids_now_sec();
    ids_lock();
    for (int i = 0; i < IDS_INFRA_MAX && n < max; i++) {
        const IdsInfra *s = &g_infra[i];
        if (!s->known || now - s->last > IDS_INFRA_TTL) continue;
        ids_ip_to_str(s->ip, out[n].ip, sizeof(out[n].ip));
        snprintf(out[n].role, sizeof(out[n].role), "%s", k_infra[s->kind]);
        n++;
    }
    ids_unlock();
    return n;
}

int ids_infra_role(const char *ip, char *role, size_t sz) {
    IdsInfraInfo all[IDS_INFRA_MAX];
    const int n = ip && ip[0] ? ids_infra_list(all, IDS_INFRA_MAX) : 0;
    role[0] = 0;
    for (int i = 0; i < n; i++)
        if (!strcmp(all[i].ip, ip)) snprintf(role + strlen(role), sz - strlen(role), "%s%s", role[0] ? ", " : "", all[i].role);
    return role[0] != 0;
}

/* Kept with the network it belongs to: another network has other servers at the same addresses. */
static void ids_infra_save(void) {
    IdsInfra todo[IDS_INFRA_MAX];
    int n = 0;
    ids_lock();
    for (int i = 0; i < IDS_INFRA_MAX; i++)
        if (g_infra[i].changed) { g_infra[i].changed = 0; todo[n++] = g_infra[i]; }
    ids_unlock();
    char net[64] = "";
    if (n) storage_get_network_id(net, sizeof(net));
    for (int i = 0; i < n; i++) {
        char key[160], ip[46];
        ids_ip_to_str(todo[i].ip, ip, sizeof(ip));
        snprintf(key, sizeof(key), "%s|%d|%s", ip, todo[i].kind, net);
        storage_state_put("infra", key, "");
    }
}

static void ids_infra_load(void) {
    StorageState *st = calloc(IDS_INFRA_MAX, sizeof(*st));
    char net[64] = "";
    storage_get_network_id(net, sizeof(net));
    const int n = st ? storage_state_load("infra", NULL, st, IDS_INFRA_MAX) : 0;
    int k = 0;
    ids_lock();
    memset(g_infra, 0, sizeof(g_infra));
    for (int i = 0; i < n; i++) {
        char *kind = strchr(st[i].key, '|'), *of = kind ? strchr(kind + 1, '|') : NULL;
        if (!of || strcmp(of + 1, net)) continue;
        *kind = 0;
        const int what = atoi(kind + 1);
        const uint32_t ip = devaddr_parse(st[i].key);
        if (ip && what >= INFRA_DNS && what <= INFRA_SIGNIN) g_infra[k++] = (IdsInfra){.ip = ip, .kind = what, .known = 1, .first = (time_t)st[i].created_at, .last = time(NULL)};
    }
    ids_unlock();
    free(st);
}

static void ids_check_dhcp(const IdsPktInfo *pi) {
    time_t now = ids_now_sec();
    char sid_s[24], gw_s[24], rtr_s[24], a_s[24], b_s[24];
    char desc[192];
    char key[96];
    IdsTracker *t;
    int idx = -1, active = 0;
    uint32_t sid;

    if (!pi->is_udp || pi->dhcp_op != 2) return;            /* BOOTREPLY */
    if (pi->dhcp_msgtype != 2 && pi->dhcp_msgtype != 5) return; /* OFFER/ACK */
    sid = pi->dhcp_server_id ? pi->dhcp_server_id : pi->src_ip;
    if (!sid) return;
    /* A mirror port shows the other VLANs, too: tagged, or on the way to their relay. They have
     * routers of their own. */
    if (g_net_range_set && pi->dhcp_yiaddr && !ids_ip_in_scope(pi->dhcp_yiaddr) && (pi->vlan || pi->dhcp_relay)) return;

    /* Sunucu kaydi: kimlige gore tekillestir, TTL ile dusur. */
    for (int i = 0; i < g_dhcp_srv_count; i++) {
        IdsDhcpSrv *s = &g_dhcp_srv[i];
        if (!s->active) continue;
        if (now - s->last_seen > IDS_DHCP_SRV_TTL) { s->active = 0; continue; }
        if (s->server_id == sid) idx = i;
    }

    if (idx < 0) {
        IdsDhcpSrv *s;
        if (g_dhcp_srv_count < IDS_DHCP_SRV_MAX) {
            s = &g_dhcp_srv[g_dhcp_srv_count++];
        } else {
            s = &g_dhcp_srv[0];
            for (int i = 1; i < g_dhcp_srv_count; i++)
                if (g_dhcp_srv[i].last_seen < s->last_seen) s = &g_dhcp_srv[i];
        }
        memset(s, 0, sizeof(*s));
        s->server_id = sid;
        s->src_ip = pi->src_ip;
        memcpy(s->mac, pi->src_mac, 6);
        s->router_ip = pi->dhcp_router;
        s->dns = pi->dhcp_dns;
        s->first_seen = now;
        s->last_seen = now;
        s->replies = 1;
        s->active = 1;
        idx = (int)(s - g_dhcp_srv);
    } else {
        IdsDhcpSrv *s = &g_dhcp_srv[idx];
        s->last_seen = now;
        s->replies++;
        if (pi->dhcp_router) s->router_ip = pi->dhcp_router;
        s->src_ip = pi->src_ip;
        /* Ayni sunucu kimligi, farkli L2 kaynak MAC: evil twin/MITM.
         * Degisim bir kez raporlanir, taban MAC guncellenir. */
        if (!ids_mac_zero(s->mac) && !ids_mac_zero(pi->src_mac) &&
            memcmp(s->mac, pi->src_mac, 6) != 0) {
            if (now - s->mac_alert >= IDS_ALERT_COOLDOWN * 5) {
                ids_ip_to_str(sid, sid_s, sizeof(sid_s));
                ids_ip_to_str(s->router_ip, rtr_s, sizeof(rtr_s));
                snprintf(desc, sizeof(desc),
                         "DHCP server %s changed source MAC "
                         "%02x:%02x:%02x:%02x:%02x:%02x -> "
                         "%02x:%02x:%02x:%02x:%02x:%02x "
                         "(advertised gateway %s) - suspected evil twin/MITM",
                         sid_s,
                         s->mac[0], s->mac[1], s->mac[2],
                         s->mac[3], s->mac[4], s->mac[5],
                         pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                         pi->src_mac[3], pi->src_mac[4], pi->src_mac[5],
                         rtr_s);
                snprintf(key, sizeof(key), "DHCP|MAC|%u", sid);
                t = ids_tracker_get(key);
                ids_raise_or_update("DHCP Server MAC Change (Evil Twin)",
                                    "CRITICAL", SCORE_KRITIK, pi, desc,
                                    IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
                s->mac_alert = now;
            }
            memcpy(s->mac, pi->src_mac, 6);
        }
    }

    /* (1) Rogue DHCP: ayni L2 agda birden fazla aktif sunucu kimligi. */
    {
        uint32_t first_other = 0, known_dns = 0;
        for (int i = 0; i < g_dhcp_srv_count; i++) {
            if (!g_dhcp_srv[i].active) continue;
            active++;
            if (g_dhcp_srv[i].server_id != sid && !first_other) {
                first_other = g_dhcp_srv[i].server_id;
                known_dns = g_dhcp_srv[i].dns;
            }
        }
        /* Two servers that hand out the same router and the same name server share the work, that
         * is how it is done. Somebody who wants to read along has to hand out something else. */
        const int same = pi->dhcp_router == g_gateway_ip && (!pi->dhcp_dns || !known_dns || pi->dhcp_dns == known_dns);
        if (active >= 2 && first_other) {
            uint32_t lo = (first_other < sid) ? first_other : sid;
            uint32_t hi = (first_other < sid) ? sid : first_other;
            ids_ip_to_str(lo, a_s, sizeof(a_s));
            ids_ip_to_str(hi, b_s, sizeof(b_s));
            snprintf(key, sizeof(key), same ? "DHCP|SECOND" : "DHCP|ROGUE");
            t = ids_tracker_get(key);
            if (same) {
                snprintf(desc, sizeof(desc), "%s and %s both hand out addresses, with the same router: a second server", a_s, b_s);
                ids_raise_or_update("Second DHCP Server", "LOW", SCORE_DUSUK, pi, desc, IDS_EV_REPEATED, t);
            } else {
                snprintf(desc, sizeof(desc), "%s and %s both hand out addresses, and %s names another %s", a_s, b_s,
                         sid == lo ? a_s : b_s, pi->dhcp_router != g_gateway_ip ? "router" : "name server");
                ids_raise_or_update("Rogue DHCP Server", "CRITICAL", SCORE_KRITIK, pi, desc,
                                    IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED | IDS_EV_PAYLOAD_MATCH, t);
            }
        }
    }

    /* (2) Dagitilan ag gecidi (opsiyon 3) gercek ag gecidinden farkli:
     * klasik evil twin (saldirgan kendini gateway olarak dagitir). */
    if (pi->dhcp_router && g_gateway_ip && pi->dhcp_router != g_gateway_ip) {
        ids_ip_to_str(pi->dhcp_router, rtr_s, sizeof(rtr_s));
        ids_ip_to_str(g_gateway_ip, gw_s, sizeof(gw_s));
        ids_ip_to_str(sid, sid_s, sizeof(sid_s));
        if (pi->dhcp_router == sid)
            snprintf(desc, sizeof(desc),
                     "DHCP %s advertises itself as gateway (%s); "
                     "real gateway is %s - evil twin", sid_s, rtr_s, gw_s);
        else
            snprintf(desc, sizeof(desc),
                     "DHCP %s advertises alternate gateway %s (real %s) "
                     "- evil twin / misconfiguration", sid_s, rtr_s, gw_s);
        snprintf(key, sizeof(key), "DHCP|GW|%u", sid);
        t = ids_tracker_get(key);
        ids_raise_or_update("Rogue DHCP Gateway (Evil Twin)", "CRITICAL",
                            SCORE_KRITIK, pi, desc,
                            IDS_EV_PAYLOAD_MATCH | IDS_EV_THRESHOLD_MET, t);
    }

    /* (3) Ag gecidi kimligini kullanan sunucunun IP/MAC uyusmazligi. */
    if (g_gateway_ip && sid == g_gateway_ip) {
        int ip_mis = (pi->src_ip != sid);
        int mac_mis = (g_gateway_mac_valid && g_gateway_mac_now &&
                       !ids_mac_zero(pi->src_mac) &&
                       !ids_is_gateway_mac(pi->src_mac) &&
                       !ids_is_our_mac(pi->src_mac));
        if (ip_mis || mac_mis) {
            ids_ip_to_str(g_gateway_ip, gw_s, sizeof(gw_s));
            snprintf(desc, sizeof(desc),
                     "DHCP uses gateway ID (%s) with mismatched %s%s%s "
                     "- evil twin/MITM (or DHCP relay)",
                     gw_s,
                     ip_mis ? "source IP" : "",
                     (ip_mis && mac_mis) ? " and " : "",
                     mac_mis ? "source MAC" : "");
            snprintf(key, sizeof(key), "DHCP|ID|%u", sid);
            t = ids_tracker_get(key);
            ids_raise_or_update("DHCP Gateway Identity Mismatch (Evil Twin)",
                                mac_mis ? "CRITICAL" : "MEDIUM",
                                mac_mis ? SCORE_KRITIK : SCORE_ORTA,
                                pi, desc,
                                IDS_EV_PAYLOAD_MATCH | IDS_EV_THRESHOLD_MET, t);
        }
    }
}

/* A connection attempt came to nothing (warden_attempts.h). Somebody who knows the network mostly
 * gets through; somebody who looks around mostly does not. So neither file sharing nor a browser
 * adds up here, whatever the number of their connections. The limits follow Zeek: 15 ports on one
 * device, 25 devices on one port. */
#define SCAN_PORTS 15
#define SCAN_HOSTS 25
static void ids_attempt_ended(const Attempt *a, int end) {
    if (!g_ids_sandbox_mode && g_local_ip && a->src == g_local_ip) return;      /* our own SONAR */
    IdsPktInfo pi;
    memset(&pi, 0, sizeof(pi));
    pi.is_tcp = 1;
    pi.tcp_flags = 0x02;
    pi.src_ip = a->src;
    pi.dst_ip = a->dst;
    pi.src_port = a->sport;
    pi.dst_port = a->dport;
    memcpy(pi.src_mac, a->smac, 6);
    memcpy(pi.dst_mac, a->dmac, 6);
    pi.is_ipv6 = a->is6;
    pi.is_ipv4 = !a->is6;
    memcpy(pi.src_ip6, a->src6, 16);
    char src[46];
    ids_ip_to_str(a->src, src, sizeof(src));
    if (!a->is6 || !inet_ntop(AF_INET6, a->src6, pi.src_ip_str, sizeof(pi.src_ip_str))) snprintf(pi.src_ip_str, sizeof(pi.src_ip_str), "%s", src);
    ids_ip_to_str(a->dst, pi.dst_ip_str, sizeof(pi.dst_ip_str));
    const char *s = src, *d = pi.dst_ip_str;
    char key[96], desc[192];
    IdsTracker *t;

    /* Flood: the client never finishes what it starts. */
    if (end & ATTEMPT_UNFINISHED) {
        snprintf(key, sizeof(key), "F|%u|%u", a->dst, a->dport);
        t = ids_tracker_get(key);
        ids_tracker_bump(t, a->src);
        const uint32_t all = t->count;
        /* Nobody answers: the server is gone, or its address is blocked here, and the program keeps
         * trying. A flood keeps a server busy that does answer, or is a good deal faster. */
        uint32_t silent = 0;
        if (end & ATTEMPT_FAILED) {
            snprintf(key, sizeof(key), "FS|%u|%u", a->dst, a->dport);
            IdsTracker *q = ids_tracker_get(key);
            ids_tracker_bump(q, a->src);
            silent = q->count;
            snprintf(key, sizeof(key), "F|%u|%u", a->dst, a->dport);
            t = ids_tracker_get(key);
        }
        if (all >= 150 && all < 500 && t->unique_len < 20 && silent * 10 >= all * 9) {
            snprintf(desc, sizeof(desc), "%s keeps trying %s:%u and gets no answer (%u times in %ds): server gone or blocked",
                     s, d, a->dport, all, IDS_WINDOW_SEC);
            ids_raise_or_update("Server Does Not Answer", "LOW", SCORE_DUSUK, &pi, desc, IDS_EV_THRESHOLD_MET, t);
        } else if (t->count >= 200 && t->unique_len >= 20) {
            snprintf(desc, sizeof(desc), "SYN flood against %s:%u from %u distinct sources (%u unfinished connections)",
                     d, a->dport, t->unique_len, t->count);
            ids_raise_or_update("SYN Flood (DDoS)", "CRITICAL", SCORE_KRITIK, &pi, desc,
                                IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
        } else if (t->count >= 150) {
            snprintf(desc, sizeof(desc), "%s floods %s:%u with connections that it never finishes (%u in %ds)",
                     s, d, a->dport, t->count, IDS_WINDOW_SEC);
            const int big = t->count >= 500;      /* fewer can be a program whose server is gone */
            ids_raise_or_update("SYN Flood", big ? "HIGH" : "MEDIUM", big ? SCORE_YUKSEK : SCORE_ORTA, &pi, desc,
                                IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
        }
    }
    if (!(end & ATTEMPT_FAILED)) return;

    /* Many ports of one device */
    snprintf(key, sizeof(key), "V|%u|%u", a->src, a->dst);
    t = ids_tracker_get(key);
    ids_tracker_bump_port(t, a->dport);
    ids_tracker_long_bump(t, a->dport);
    int ports = (int)ids_tracker_unique(t);
    if (ports >= SCAN_PORTS) {
        t->long_short_hit = 1;
        snprintf(desc, sizeof(desc), "%s tried %d ports of %s within %ds and got nowhere", s, ports, d, IDS_WINDOW_SEC);
        ids_raise_or_update("Rapid TCP SYN Port Scan", "HIGH", SCORE_YUKSEK, &pi, desc, ids_scan_evidence(ports), t);
    } else if (ids_tracker_long_scan(t)) {
        snprintf(desc, sizeof(desc), "%s tried %u ports of %s in %ds and got nowhere", s, ids_tracker_long_unique(t), d,
                 (int)(t->long_last - t->long_start));
        ids_raise_or_update_long("Slow TCP SYN Port Scan", "HIGH", SCORE_YUKSEK, &pi, desc,
                                 IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED, t);
    }

    /* One port of many devices. Without internet access every web page fails: that is no scan. */
    const int outside = !ids_ip_is_private(a->dst);
    if (outside && ids_is_web_port(a->dport)) return;
    snprintf(key, sizeof(key), "Y|%u|%u", a->src, a->dport);
    t = ids_tracker_get(key);
    ids_tracker_bump(t, a->dst);
    ids_tracker_long_bump(t, a->dst);
    /* Telnet, file sharing and the like have no business on the internet: fewer are enough. */
    if (t->unique_len >= (outside && a->dport < 1024 ? 12 : SCAN_HOSTS)) {
        t->long_short_hit = 1;
        snprintf(desc, sizeof(desc), "%s tried port %u on %d devices%s within %ds and got nowhere", s, a->dport, t->unique_len,
                 outside ? " on the internet" : "", IDS_WINDOW_SEC);
        ids_raise_or_update("Horizontal Port Scan", "HIGH", SCORE_YUKSEK, &pi, desc,
                            IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED | (t->unique_len >= 50 ? IDS_EV_CONCLUSIVE : 0), t);
    } else if (ids_tracker_long_scan(t)) {
        snprintf(desc, sizeof(desc), "%s tried port %u on %u devices in %ds and got nowhere", s, a->dport,
                 ids_tracker_long_unique(t), (int)(t->long_last - t->long_start));
        ids_raise_or_update_long("Slow Horizontal Port Scan", "HIGH", SCORE_YUKSEK, &pi, desc,
                                 IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT, t);
    }
}

/* Sign-ins that failed (warden_logins.h). */
static void ids_login_report(const IdsPktInfo *pi, LoginVerdict v, const LoginFinding *f) {
    if (!v || (!g_ids_sandbox_mode && g_local_ip && f->client == g_local_ip)) return;
    IdsPktInfo who = *pi;
    who.src_ip = f->client;
    who.dst_ip = f->server;
    who.src_port = f->sport;
    who.dst_port = f->port;
    who.payload = NULL;
    who.payload_len = 0;
    ids_ip_to_str(f->client, who.src_ip_str, sizeof(who.src_ip_str));
    ids_ip_to_str(f->server, who.dst_ip_str, sizeof(who.dst_ip_str));
    char desc[192], when[32];
    if (f->span >= 7200) snprintf(when, sizeof(when), "%d hours", f->span / 3600);
    else if (f->span > 120) snprintf(when, sizeof(when), "%d minutes", f->span / 60);
    else snprintf(when, sizeof(when), "a minute");
    if (v == LOGINS_BROKEN_IN) {
        snprintf(desc, sizeof(desc), "%s signed in to %s:%u after %d refused attempts: the password was guessed", who.src_ip_str, who.dst_ip_str, f->port, f->failed);
        ids_raise_alert_ev("Login After Password Guessing", "CRITICAL", SCORE_KRITIK, &who, desc, IDS_EV_CONCLUSIVE | IDS_EV_REPEATED);
        return;
    }
    const int fast = v == LOGINS_GUESSING_FAST;
    snprintf(desc, sizeof(desc), f->said ? "%s -> %s:%u refused %d sign-ins within %s" : "%s -> %s:%u %d short connections that led to nothing within %s",
             who.src_ip_str, who.dst_ip_str, f->port, f->failed, when);
    ids_raise_alert_ev(brute_force_name(f->kind), fast ? "CRITICAL" : "HIGH", fast ? SCORE_KRITIK : SCORE_YUKSEK, &who, desc,
                       IDS_EV_REPEATED | IDS_EV_THRESHOLD_MET | (f->said ? IDS_EV_CONCLUSIVE : IDS_EV_KNOWN_BAD_PORT) |
                       (ids_ip_is_inside(f->client) ? 0 : IDS_EV_EXTERNAL_SRC));
}

static void ids_check_logins(const IdsPktInfo *pi, double ts) {
    LoginPacket k = {.src = pi->src_ip, .dst = pi->dst_ip, .sport = pi->src_port, .dport = pi->dst_port, .seq = pi->tcp_seq,
                     .flags = pi->tcp_flags, .data = pi->payload, .len = pi->payload ? pi->payload_len : 0};
    LoginFinding f;
    ids_login_report(pi, logins_feed(&k, ts, &f), &f);
}

/* One message of a web connection, unpacked (warden_http.h). */
static void ids_http_piece(const HttpPiece *h, void *ctx) {
    IdsPktInfo pi = *(const IdsPktInfo *)ctx;
    pi.payload = h->text;
    pi.payload_len = h->len;
    pi.http_stream = h->stream;
    const uint8_t ev = IDS_EV_PAYLOAD_MATCH | IDS_EV_HANDSHAKE_SEEN | (ids_ip_is_inside(pi.src_ip) ? IDS_EV_REPEATED : IDS_EV_EXTERNAL_SRC);
    if (h->to_server && h->wrong & (HTTP_TWO_LENGTHS | HTTP_ODD_CHUNKED | HTTP_LINE_BREAK))
        ids_raise_alert_ev("HTTP Request Smuggling", "MEDIUM", SCORE_ORTA, &pi,
                           h->wrong & HTTP_LINE_BREAK ? "a header line with a line break in it: behind a proxy it becomes two"
                           : h->wrong & HTTP_TWO_LENGTHS ? "a request that says its length in two ways: a proxy and the server behind it can read it differently"
                                                         : "\"chunked\" written so that not every server recognises it", ev);
    if (h->to_server && h->wrong & HTTP_BOMB)
        ids_raise_alert_ev("HTTP Decompression Bomb", "MEDIUM", SCORE_ORTA, &pi, "a few bytes that unpack to a hundred times their size", ev);
    if (h->to_server && h->wrong & HTTP_HEADER_FLOOD)
        ids_raise_alert_ev("HTTP/2 Header Flood", "MEDIUM", SCORE_ORTA, &pi, "header lines without an end: they fill the memory of the server", ev);
    ids_web_answers(&pi);
    if (h->to_server) ids_check_cleartext_creds(&pi);
    else if (h->stream) {
        LoginFinding f;
        ids_login_report(&pi, logins_web(pi.dst_ip, pi.src_ip, pi.dst_port, pi.src_port, h->status, ids_now_dbl(), &f), &f);
    }
    ids_check_payload_ex(&pi, 1);
}

static void ids_http_feed(const IdsPktInfo *pi, const uint8_t *d, int n, int how) {
    HttpKey k;
    memset(&k, 0, sizeof(k));
    if (pi->is_ipv6) { memcpy(k.a, pi->src_ip6, 16); memcpy(k.b, pi->dst_ip6, 16); }
    else { memcpy(k.a, &pi->src_ip, 4); memcpy(k.b, &pi->dst_ip, 4); }
    k.port_a = pi->src_port;
    k.port_b = pi->dst_port;
    http_feed(&k, d, n, how, ids_http_piece, (void *)(uintptr_t)pi);
}

/* SSH goes through every firewall when it sits on the port of the web. */
static void ids_check_ssh_place(const IdsPktInfo *pi) {
    if (!pi->is_tcp || !pi->payload || pi->payload_len < 8 || memcmp(pi->payload, "SSH-", 4) || ids_ip_is_inside(pi->src_ip) == ids_ip_is_inside(pi->dst_ip)) return;
    const uint16_t p = pi->src_port < pi->dst_port ? pi->src_port : pi->dst_port;
    if (p != 443 && p != 80 && p != 53) return;
    IdsPktInfo who = *pi;
    if (p == pi->src_port) {      /* the server speaks; named is who connected */
        who.src_ip = pi->dst_ip; who.dst_ip = pi->src_ip; who.src_port = pi->dst_port; who.dst_port = pi->src_port;
        memcpy(who.src_ip6, pi->dst_ip6, 16); memcpy(who.dst_ip6, pi->src_ip6, 16);
        snprintf(who.src_ip_str, sizeof(who.src_ip_str), "%s", pi->dst_ip_str); snprintf(who.dst_ip_str, sizeof(who.dst_ip_str), "%s", pi->src_ip_str);
    }
    ids_raise_alert_ev("SSH On A Web Port", "MEDIUM", SCORE_ORTA, &who, "an SSH connection over a port that firewalls leave open for the web or for DNS", IDS_EV_PAYLOAD_MATCH | IDS_EV_HANDSHAKE_SEEN | IDS_EV_KNOWN_BAD_PORT);
}

static void ids_check_rules(const IdsPktInfo *pi) {
    char key[96];
    IdsTracker *t;
    /* ---------- 0. Yeni siniflar: duz metin kimlik bilgisi + DHCP ---------- */
    ids_check_cleartext_creds(pi);
    ids_check_ssh_place(pi);
    ids_check_dhcp(pi);

    /* ---------- 1. ARP Zehirlenmesi (sahte gateway: ARP Reply veya Gratuitous ARP) ---------- */
    if (pi->is_arp &&
        (pi->arp_opcode == 2 || (pi->arp_opcode == 1 && pi->arp_sender_ip == pi->arp_target_ip)) &&
        g_gateway_mac_valid && pi->arp_sender_ip == g_gateway_ip) {
        int is_ours = ids_is_our_mac(pi->arp_sender_mac);
        int is_real = ids_is_gateway_mac(pi->arp_sender_mac);
        if (!is_ours && !is_real) {
            char desc[160];
            char gw_ip_s[46];
            ids_ip_to_str(pi->arp_sender_ip, gw_ip_s, sizeof(gw_ip_s));
            /* Reverse MAC->IP lookup: attribute attack to real LAN host when known;
             * NEVER blame the victim gateway IP as the attacker when MAC is unknown! */
            IdsPktInfo att_pi = *pi;
            uint32_t real_att = ids_binding_find_ip_by_mac(pi->arp_sender_mac, pi->arp_sender_ip);
            if (real_att && real_att != g_gateway_ip && real_att != g_local_ip) {
                char real_s[46];
                ids_ip_to_str(real_att, real_s, sizeof(real_s));
                att_pi.arp_sender_ip = real_att;
                if (!att_pi.arp_target_ip) att_pi.arp_target_ip = g_gateway_ip;
                snprintf(desc, sizeof(desc),
                         "Host %s (MAC %02x:%02x:%02x:%02x:%02x:%02x) forged ARP %s for gateway (%s)",
                         real_s,
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5],
                         pi->arp_opcode == 2 ? "Reply" : "Gratuitous Request", gw_ip_s);
            } else {
                att_pi.arp_sender_ip = 0;
                att_pi.arp_target_ip = g_gateway_ip;
                snprintf(desc, sizeof(desc),
                         "Forged ARP %s for gateway (%s): unknown host MAC %02x:%02x:%02x:%02x:%02x:%02x",
                         pi->arp_opcode == 2 ? "Reply" : "Gratuitous Request", gw_ip_s,
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5]);
            }
            ids_raise_alert_ev("ARP Spoof / MITM Attack", "CRITICAL",
                            SCORE_KRITIK, &att_pi, desc, IDS_EV_CONCLUSIVE);
        }
    }

    /* ---------- 1b. ARP IP cakismasi: yabanci MAC yerel IP'yi sahipleniyor ---------- */
    /* Kendi MAC baglami (local_mac) henuz ogrenilmediyse bu kontrol
     * atlanir; aksi halde kendi gratuitous ARP'imiz "yabanci MAC yerel
     * IP'yi sahipleniyor" seklinde KRITIK FP uretiyordu (headless
     * baslangicinda local_mac bos oldugu icin gercek trafikle dogrulandi). */
    if (pi->is_arp && g_local_ip && g_local_mac_now &&
        pi->arp_sender_ip == g_local_ip) {
        int is_ours = ids_is_our_mac(pi->arp_sender_mac);
        if (!is_ours) {
            char desc[160];
            char loc_s[46];
            ids_ip_to_str(pi->arp_sender_ip, loc_s, sizeof(loc_s));
            IdsPktInfo att_pi = *pi;
            uint32_t real_att = ids_binding_find_ip_by_mac(pi->arp_sender_mac, pi->arp_sender_ip);
            if (real_att && real_att != g_local_ip && real_att != g_gateway_ip) {
                char real_s[46];
                ids_ip_to_str(real_att, real_s, sizeof(real_s));
                att_pi.arp_sender_ip = real_att;
                att_pi.arp_target_ip = g_local_ip;
                snprintf(desc, sizeof(desc),
                         "Host %s (MAC %02x:%02x:%02x:%02x:%02x:%02x) claiming local IP %s via ARP",
                         real_s,
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5], loc_s);
            } else {
                att_pi.arp_sender_ip = 0;
                att_pi.arp_target_ip = g_local_ip;
                snprintf(desc, sizeof(desc),
                         "Foreign MAC (%02x:%02x:%02x:%02x:%02x:%02x) claiming local IP %s via ARP",
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5], loc_s);
            }
            ids_raise_alert_ev("ARP IP Conflict (Spoof)", "CRITICAL",
                            SCORE_KRITIK, &att_pi, desc, IDS_EV_CONCLUSIVE);
        }
    }

    /* ---------- 1c. ARP taramasi: tek MAC'ten cok hedefe ARP istegi ---------- */
    /* A router asks for every device it has something for. That is its work. */
    if (pi->is_arp && pi->arp_opcode == 1 && !(g_gateway_mac_valid && ids_is_gateway_mac(pi->arp_sender_mac))) {
        snprintf(key, sizeof(key), "A|%02x%02x%02x%02x%02x%02x",
                 pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                 pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                 pi->arp_sender_mac[4], pi->arp_sender_mac[5]);
        t = ids_tracker_get(key);
        if (t) {
            ids_tracker_bump(t, pi->arp_target_ip);
            ids_tracker_long_bump(t, pi->arp_target_ip);   /* [18] uzun ufuk */
            if (t->count >= 20 && t->unique_len >= 8) {
                t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                char desc[160];
                char m[32];
                snprintf(m, sizeof(m), "%02x:%02x:%02x:%02x:%02x:%02x",
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5]);
                snprintf(desc, sizeof(desc),
                         "%s -> ARP requests to %u distinct IPs (%u pkts) - LAN discovery",
                         m, t->unique_len, t->count);
                /* Tarama surerken sayilar buyur: metin guncel kalir. */
                ids_raise_or_update("ARP Network Discovery Scan", "MEDIUM",
                                    SCORE_ORTA, pi, desc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
            }
            /* Yavas ARP sweep: 10 sn'de 8 farkli hedef
             * esigini hicbir pencere karşılamasa bile 24+ farkli hedefe
             * yayilan ARP istekleri ag kesfi sayilir. */
            if (ids_tracker_long_scan(t)) {
                char ldesc[192];
                char lm[32];
                snprintf(lm, sizeof(lm), "%02x:%02x:%02x:%02x:%02x:%02x",
                         pi->arp_sender_mac[0], pi->arp_sender_mac[1],
                         pi->arp_sender_mac[2], pi->arp_sender_mac[3],
                         pi->arp_sender_mac[4], pi->arp_sender_mac[5]);
                snprintf(ldesc, sizeof(ldesc),
                         "%s -> slow ARP sweep across %u distinct IPs "
                         "(%u pkts, %ds) - rate-limited discovery",
                         lm, ids_tracker_long_unique(t), t->long_count,
                         (int)(t->long_last - t->long_start));
                ids_raise_or_update_long("Slow ARP Network Scan",
                                         "MEDIUM", SCORE_ORTA, pi, ldesc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
            }
        }
    }

    /* ---------- 2. Dinleme servisi / kotu amacli port motoru ----------
     * Statik kotu amacli port tablosu kaldirildi (legit servisler FP
     * uretiyordu); yerine durum bilgili motor SYN/SYN-ACK/veri kaniti
     * biriktirir ve ancak connection_count >= 2 veya (syn_seen && data_seen)
     * kapisindan gecenleri uyarir. */
    if (pi->is_tcp) ids_malport_feed(pi);

    /* ---------- 3. TCP tabanlı tarama / saldırılar ---------- */
    if (pi->is_tcp) {
        int is_syn = (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10);
        int is_fin_only = (pi->tcp_flags == 0x01);
        int is_null = (pi->tcp_flags == 0x00);
        int is_xmas = (pi->tcp_flags == 0x29);

        /* How many ports it asked for; ids_malport_feed() tells a scan by it. What the attempts
         * came to is judged in ids_attempt_ended(). */
        if (is_syn) {
            snprintf(key, sizeof(key), "S|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) ids_tracker_bump_port(t, pi->dst_port);
        }

        /* Stealth tarama tipleri */
        if (is_fin_only) {
            snprintf(key, sizeof(key), "T|FIN|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump_port(t, pi->dst_port);
                ids_tracker_long_bump(t, pi->dst_port);   /* [18] uzun ufuk */
                if (t->count >= 15 && ids_tracker_unique(t) >= 5) {
                    t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                    char desc[128];
                    char s[46];
                    ids_ip_to_str(pi->src_ip, s, sizeof(s));
                    snprintf(desc, sizeof(desc),
                             "%s -> FIN-only stealth scan across %u ports (%u pkts)",
                             s, ids_tracker_unique(t), t->count);
                    ids_raise_or_update("TCP FIN Stealth Scan", "HIGH",
                                        SCORE_YUKSEK, pi, desc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
                /* Yavas FIN-only ("stealth") taramasi:
                 * nmap -sF -T1 gibi hiz sinirlamali taramalar 10 sn'de
                 * 15 FIN paketi birakmaz; uzun ufuk bunlari yakalar. */
                if (ids_tracker_long_scan(t)) {
                    char ldesc[160];
                    char ls[46];
                    ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
                    snprintf(ldesc, sizeof(ldesc),
                             "%s -> slow FIN-only stealth scan across %u ports "
                             "(%u pkts, %ds) - rate-limited",
                             ls, ids_tracker_long_unique(t), t->long_count,
                             (int)(t->long_last - t->long_start));
                    ids_raise_or_update_long("Slow TCP FIN Stealth Scan",
                                             "HIGH", SCORE_YUKSEK, pi,
                                             ldesc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
            }
        } else if (is_null) {
            snprintf(key, sizeof(key), "T|NULL|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump_port(t, pi->dst_port);
                ids_tracker_long_bump(t, pi->dst_port);   /* [18] uzun ufuk */
                if (t->count >= 15 && ids_tracker_unique(t) >= 5) {
                    t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                    char desc[128];
                    char s[46];
                    ids_ip_to_str(pi->src_ip, s, sizeof(s));
                    snprintf(desc, sizeof(desc),
                             "%s -> NULL stealth scan across %u ports (%u pkts)",
                             s, ids_tracker_unique(t), t->count);
                    ids_raise_or_update("TCP NULL Stealth Scan", "HIGH",
                                        SCORE_YUKSEK, pi, desc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
                /* Yavas flagsiz (NULL) tarama. */
                if (ids_tracker_long_scan(t)) {
                    char ldesc[160];
                    char ls[46];
                    ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
                    snprintf(ldesc, sizeof(ldesc),
                             "%s -> slow NULL stealth scan across %u ports "
                             "(%u pkts, %ds) - rate-limited",
                             ls, ids_tracker_long_unique(t), t->long_count,
                             (int)(t->long_last - t->long_start));
                    ids_raise_or_update_long("Slow TCP NULL Stealth Scan",
                                             "HIGH", SCORE_YUKSEK, pi,
                                             ldesc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
            }
        } else if (is_xmas) {
            snprintf(key, sizeof(key), "T|XMAS|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump_port(t, pi->dst_port);
                ids_tracker_long_bump(t, pi->dst_port);   /* [18] uzun ufuk */
                if (t->count >= 15 && ids_tracker_unique(t) >= 5) {
                    t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                    char desc[128];
                    char s[46];
                    ids_ip_to_str(pi->src_ip, s, sizeof(s));
                    snprintf(desc, sizeof(desc),
                             "%s -> Xmas (FIN+PSH+URG) stealth scan across %u ports (%u pkts)",
                             s, ids_tracker_unique(t), t->count);
                    ids_raise_or_update("TCP Xmas Stealth Scan", "HIGH",
                                        SCORE_YUKSEK, pi, desc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
                /* Yavas Xmas tarama. */
                if (ids_tracker_long_scan(t)) {
                    char ldesc[160];
                    char ls[46];
                    ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
                    snprintf(ldesc, sizeof(ldesc),
                             "%s -> slow Xmas stealth scan across %u ports "
                             "(%u pkts, %ds) - rate-limited",
                             ls, ids_tracker_long_unique(t), t->long_count,
                             (int)(t->long_last - t->long_start));
                    ids_raise_or_update_long("Slow TCP Xmas Stealth Scan",
                                             "HIGH", SCORE_YUKSEK, pi,
                                             ldesc,
                                        IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET, t);
                }
            }
        }

        /* Bogus bayrak kombinasyonlari (TCP yiginlari kabul etmez) */
        if (pi->tcp_flags == 0x03 || pi->tcp_flags == 0x05 ||
            pi->tcp_flags == 0x06) {
            const char *bogus = "SYN+FIN";
            if (pi->tcp_flags == 0x05)      bogus = "FIN+RST";
            else if (pi->tcp_flags == 0x06) bogus = "SYN+RST";
            snprintf(key, sizeof(key), "W|%02x|%u", pi->tcp_flags, pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump(t, ids_hash_unique(pi->dst_ip, pi->dst_port));
                if (t->count >= 4 && t->unique_len >= 2 && ids_tracker_can_alert(t)) {
                    char desc[128];
                    char sig[64];
                    char s[46];
                    ids_ip_to_str(pi->src_ip, s, sizeof(s));
                    snprintf(sig, sizeof(sig), "Bogus TCP Flags (%s)", bogus);
                    snprintf(desc, sizeof(desc),
                             "%s sent %u packets with illegal %s flags to %u targets/ports",
                             s, t->count, bogus, t->unique_len);
                    ids_raise_alert_ev(sig, "MEDIUM", SCORE_ORTA, pi, desc, IDS_EV_CONCLUSIVE | IDS_EV_THRESHOLD_MET);
                }
            }
        }
    }

    /* ---------- 4. UDP tarama / flood ---------- */
    if (pi->is_udp) {
        /* DNS cevaplari (kaynak port 53 -> yuksek hedef port) tarama gibi
         * gorunup yanlis pozitif uretiyordu; sayac yalnizca dusuk hedef
         * porta giden ve DNS kaynagi olmayan paketlerle beslenir. */
        if (pi->dst_port < 1024 && pi->src_port != 53) {
            snprintf(key, sizeof(key), "U|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump_port(t, pi->dst_port);
                ids_tracker_long_bump(t, pi->dst_port);   /* [18] uzun ufuk */
                if (t->count >= 15 && ids_tracker_unique(t) >= 8 &&
                    ids_tracker_can_alert(t)) {
                    t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                    ids_raise_alert_ev("UDP Port Scan", "MEDIUM", SCORE_ORTA, pi,
                                    "Single source probing many distinct UDP ports", IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED);
                }
                if (ids_tracker_long_scan(t)) {
                    char ldesc[160];
                    char ls[46];
                    ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
                    snprintf(ldesc, sizeof(ldesc),
                             "%s -> slow UDP scan across %u ports "
                             "(%u pkts, %ds) - rate-limited",
                             ls, ids_tracker_long_unique(t), t->long_count,
                             (int)(t->long_last - t->long_start));
                    ids_raise_or_update_long("Slow UDP Port Scan", "MEDIUM",
                                             SCORE_ORTA, pi, ldesc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED, t);
                }
            }
        }
        /* UDP Flood uses its own tracker UF|<src_ip> so UDP Port Scan's cooldown
         * never suppresses it, and it detects floods targeting any port (excl. QUIC/443 & DNS replies). */
        if (!(pi->src_port == 53 && pi->dst_port >= 1024) &&
            pi->dst_port != 443 && pi->src_port != 443) {
            /* A call, a game or a tunnel is a conversation. A flood gets no answer. */
            snprintf(key, sizeof(key), "UF|%u|%u", pi->dst_ip, pi->src_ip);
            IdsTracker *back = ids_tracker_peek(key);
            if (back) ids_tracker_reset_if_expired(back);
            const uint32_t answers = back ? back->count : 0;
            snprintf(key, sizeof(key), "UF|%u|%u", pi->src_ip, pi->dst_ip);
            t = ids_tracker_get(key);
            if (!pi->is_multicast && !pi->is_broadcast) ids_tracker_bump_port(t, pi->dst_port);
            if (t->count >= 5000 && answers < t->count / 100 && ids_tracker_can_alert(t)) {
                char fdesc[160], fs[46], fd[46];
                ids_ip_to_str(pi->src_ip, fs, sizeof(fs));
                ids_ip_to_str(pi->dst_ip, fd, sizeof(fd));
                snprintf(fdesc, sizeof(fdesc), "%s sent %u UDP packets to %s within %ds and got %u back",
                         fs, t->count, fd, IDS_WINDOW_SEC, answers);
                ids_raise_alert_ev("UDP Flood", "MEDIUM", SCORE_ORTA, pi, fdesc, IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
            }
        }

        /* DNS anomali: tek kaynaktan aşırı sorgu.
         *  Esik 50 -> 150, sev ORTA -> DUSUK: normal aglarda
         * sistem/yedekleme trafigi tek kaynaktan yuzlerce sorgu uretebilir. */
        if (pi->is_dns && pi->dst_port == 53) {
            /* Yalnizca gercek DNS (53) sayilir. mDNS (5353) parse sirasinda
             * is_dns=1 aliyor; yerel multicast kesif sorgularinin DNS
             * anomali/tunneling sayacina sizmasi FP uretiyordu. */
            snprintf(key, sizeof(key), "D|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump(t, 0);
                if (t->count >= 150 && ids_tracker_can_alert(t))
                    ids_raise_alert_ev("DNS Anomaly", "LOW", SCORE_DUSUK, pi,
                                       "Excessive DNS query burst from single host (tunneling/flood?)",
                                       IDS_EV_REPEATED);
            }
        }
    }

    /* ---------- 5. ICMP flood / ping sweep ----------
     * Ping sweep sayaci yalniz yerel (RFC1918) hedeflere beslenir; dis IP'lere
     * tek tek ping (8.8.8.8 erisim testleri) tarama sayilmaz. Sweep esigi 20,
     * flood esigi 300'dur (monitoring araclari da ICMP uretir). */
    if (pi->is_icmp || (pi->is_icmpv6 && pi->icmpv6_type == 128)) {
        if (ids_ip_is_private(pi->dst_ip)) {
            snprintf(key, sizeof(key), "I|%u", pi->src_ip);
            t = ids_tracker_get(key);
            if (t) {
                ids_tracker_bump(t, pi->dst_ip);
                ids_tracker_long_bump(t, pi->dst_ip);     /* [18] uzun ufuk */
                if (t->unique_len >= 20 && ids_tracker_can_alert(t)) {
                    t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
                    ids_raise_alert_ev("Ping Sweep", "MEDIUM", SCORE_ORTA, pi,
                                    "ICMP probes to many distinct local hosts (network discovery)", IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
                }
                if (ids_tracker_long_scan(t)) {
                    char ldesc[160];
                    char ls[46];
                    ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
                    snprintf(ldesc, sizeof(ldesc),
                             "%s -> slow ICMP ping sweep across %u local hosts "
                             "(%u pkts, %ds) - rate-limited",
                             ls, ids_tracker_long_unique(t), t->long_count,
                             (int)(t->long_last - t->long_start));
                    ids_raise_or_update_long("Slow Ping Sweep", "MEDIUM",
                                             SCORE_ORTA, pi, ldesc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
                }
            }
        }
        snprintf(key, sizeof(key), "IF|%u", pi->src_ip);
        t = ids_tracker_get(key);
        if (t) {
            ids_tracker_bump(t, 0);
            if (t->count >= 300 && ids_tracker_can_alert(t))
                ids_raise_alert_ev("ICMP Flood", "MEDIUM", SCORE_ORTA, pi,
                                "Excessive ICMP traffic from single source", IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED);
        }
    }

    /* ---------- 6. Broadcast / multicast storm (per-source MAC/IP) ---------- */
    if (pi->is_broadcast || pi->is_multicast) {
        if (!ids_mac_zero(pi->src_mac)) {
            snprintf(key, sizeof(key), "%s|%02x%02x%02x%02x%02x%02x",
                     pi->is_ipv6 ? "B6" : "B",
                     pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                     pi->src_mac[3], pi->src_mac[4], pi->src_mac[5]);
        } else {
            uint32_t bsrc = pi->is_arp ? pi->arp_sender_ip : pi->src_ip;
            snprintf(key, sizeof(key), "%s|%u", pi->is_ipv6 ? "B6" : "B", bsrc);
        }
        t = ids_tracker_get(key);
        if (t) {
            ids_tracker_bump(t, pi->is_arp ? pi->arp_target_ip : pi->dst_ip);
            /* Per-source threshold: single host emitting >= 500 broadcast/multicast
             * frames within 10s, consolidated into 1 alert row via ids_raise_or_update. */
            if (t->count >= 500) {
                char bdesc[160];
                snprintf(bdesc, sizeof(bdesc),
                         "Excessive broadcast/multicast traffic storm (%u pkts in %ds)",
                         t->count, IDS_WINDOW_SEC);
                ids_raise_or_update("Broadcast Storm", "MEDIUM", SCORE_ORTA, pi,
                                    bdesc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_REPEATED, t);
            }
        }
    }

    /* ---------- 7. L7 payload imza taramasi ---------- */
    ids_check_payload(pi);
}

/* ==================================================================
 *   WARDEN v4: IPv6 SECURITY DETECTORS (Rogue RA, NDP Spoof, DHCPv6,
 *   IPv6 Port Scan, IPv6 L7/Creds)
 * ================================================================== */
#define IDS_RA6_MAX    8
#define IDS_NDP6_MAX   8192
#define IDS_DHCP6_MAX  8
#define IDS_V6_TTL     900

typedef struct {
    uint8_t ip6[16];
    uint8_t mac[6];
    time_t  last_seen;
    int     active;
} IdsV6Binding;

static IdsV6Binding g_ra6_routers[IDS_RA6_MAX];
static int g_ra6_count = 0;

static IdsV6Binding g_ndp6_bindings[IDS_NDP6_MAX];
static int g_ndp6_count = 0;

static IdsV6Binding g_dhcp6_srv[IDS_DHCP6_MAX];
static int g_dhcp6_count = 0;

static int ids_ip6_is_zero(const uint8_t ip6[16]) {
    for (int i = 0; i < 16; i++) if (ip6[i] != 0) return 0;
    return 1;
}

static int ids_is_v6_router(const uint8_t mac[6]) {
    if (g_gateway_mac_valid && ids_is_gateway_mac(mac)) return 1;
    for (int i = 0; i < g_ra6_count; i++)
        if (g_ra6_routers[i].active && memcmp(g_ra6_routers[i].mac, mac, 6) == 0) return 1;
    return 0;
}

/* Which IPv4 address belongs to this MAC? Learned from unwatched devices too:
 * they are the other end of what the watched ones do. */
static void ids_v4_owner(const IdsPktInfo *pi) {
    uint32_t ip = pi->is_arp ? pi->arp_sender_ip : pi->src_ip;
    if (!ids_ip_in_scope(ip) || ip == g_gateway_ip || ip == g_local_ip || mac48(pi->src_mac) == g_local_mac_now ||
        (g_gateway_mac_valid && ids_is_gateway_mac(pi->src_mac))) return;
    devaddr_claim_ipv4(pi->src_mac, ip, ids_now_sec());
}

/* From here on the packet belongs to devices, not to addresses. */
static void ids_v6_devices(IdsPktInfo *pi) {
    if (pi->is_icmpv6 && pi->ip6_hops == 255 && !ids_mac_zero(pi->src_mac)) {
        int ours = mac48(pi->src_mac) == g_local_mac_now;
        if (pi->icmpv6_type == 134 && pi->icmpv6_ra_lifetime && !ours && !g_ids_sandbox_mode) arp_block_router_spoke();
        if (ours && g_local_ip) devaddr_set_ipv4(pi->src_mac, g_local_ip);
        if (g_gateway_mac_valid && g_gateway_ip && ids_is_gateway_mac(pi->src_mac))
            devaddr_set_ipv4(pi->src_mac, g_gateway_ip);
        if (pi->icmpv6_type >= 133 && pi->icmpv6_type <= 136) devaddr_learn(pi->src_ip6, pi->src_mac);
        if (pi->icmpv6_type == 136) devaddr_learn(pi->icmpv6_target, pi->src_mac);
    } else if (!ids_is_v6_router(pi->src_mac)) {
        devaddr_seen(pi->src_ip6, pi->src_mac);
    }
    pi->src_ip = devaddr_id(pi->src_ip6);
    pi->dst_ip = devaddr_id(pi->dst_ip6);
}

static void ids_check_ipv6_rules(const IdsPktInfo *pi) {
    time_t now = ids_now_sec();
    char desc[192], key[96];

    /* 1. Rogue IPv6 Router Advertisement (ICMPv6 type 134) */
    if (pi->is_icmpv6 && pi->icmpv6_type == 134) {
        int rogue_gw = (g_gateway_mac_valid && !ids_mac_zero(pi->src_mac) &&
                        !ids_is_gateway_mac(pi->src_mac) &&
                        !ids_is_our_mac(pi->src_mac));
        int idx = -1, active = 0;
        for (int i = 0; i < g_ra6_count; i++) {
            if (!g_ra6_routers[i].active) continue;
            if (now - g_ra6_routers[i].last_seen > IDS_V6_TTL) {
                g_ra6_routers[i].active = 0;
                continue;
            }
            active++;
            if (memcmp(g_ra6_routers[i].ip6, pi->src_ip6, 16) == 0 &&
                memcmp(g_ra6_routers[i].mac, pi->src_mac, 6) == 0)
                idx = i;
        }
        if (idx < 0) {
            IdsV6Binding *b = NULL;
            if (g_ra6_count < IDS_RA6_MAX) {
                b = &g_ra6_routers[g_ra6_count++];
            } else {
                /* Prefer inactive slot, otherwise oldest non-gateway router (preserve legitimate gateway) */
                int evict = -1;
                for (int i = 0; i < IDS_RA6_MAX; i++) {
                    if (!g_ra6_routers[i].active) { evict = i; break; }
                }
                if (evict < 0) {
                    for (int i = 0; i < IDS_RA6_MAX; i++) {
                        int is_gw = (g_gateway_mac_valid && ids_is_gateway_mac(g_ra6_routers[i].mac));
                        if (is_gw) continue;
                        if (evict < 0 || g_ra6_routers[i].last_seen < g_ra6_routers[evict].last_seen)
                            evict = i;
                    }
                }
                if (evict < 0) evict = IDS_RA6_MAX - 1;
                b = &g_ra6_routers[evict];
            }
            memset(b, 0, sizeof(*b));
            memcpy(b->ip6, pi->src_ip6, 16);
            memcpy(b->mac, pi->src_mac, 6);
            b->last_seen = now;
            b->active = 1;
            active++;
        } else {
            g_ra6_routers[idx].last_seen = now;
        }

        if (rogue_gw || (active >= 2 && pi->icmpv6_ra_lifetime > 0)) {
            snprintf(desc, sizeof(desc),
                     "Rogue IPv6 Router Advertisement from %s "
                     "(MAC %02x:%02x:%02x:%02x:%02x:%02x, lifetime=%us) - MITM6/SLAAC hijack",
                     pi->src_ip_str,
                     pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                     pi->src_mac[3], pi->src_mac[4], pi->src_mac[5],
                     (unsigned)pi->icmpv6_ra_lifetime);
            ids_raise_alert_ev("Rogue IPv6 Router Advertisement", "CRITICAL",
                               SCORE_KRITIK, pi, desc,
                               IDS_EV_PAYLOAD_MATCH | IDS_EV_THRESHOLD_MET);
        }
    }

    /* 2. IPv6 NDP Neighbor Advertisement Spoofing (ICMPv6 type 136) */
    if (pi->is_icmpv6 && pi->icmpv6_type == 136 &&
        !ids_ip6_is_zero(pi->icmpv6_target) && !ids_mac_zero(pi->src_mac)) {
        int found = -1;
        for (int i = 0; i < g_ndp6_count; i++) {
            if (!g_ndp6_bindings[i].active) continue;
            if (now - g_ndp6_bindings[i].last_seen > IDS_V6_TTL) {
                g_ndp6_bindings[i].active = 0;
                continue;
            }
            if (memcmp(g_ndp6_bindings[i].ip6, pi->icmpv6_target, 16) == 0) {
                found = i;
                break;
            }
        }
        if (found >= 0) {
            IdsV6Binding *b = &g_ndp6_bindings[found];
            b->last_seen = now;
            if (memcmp(b->mac, pi->src_mac, 6) != 0) {
                char tgt_s[46];
                inet_ntop(AF_INET6, pi->icmpv6_target, tgt_s, sizeof(tgt_s));
                snprintf(desc, sizeof(desc),
                         "IPv6 NDP Neighbor Advertisement for %s changed MAC "
                         "%02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x",
                         tgt_s,
                         b->mac[0], b->mac[1], b->mac[2], b->mac[3], b->mac[4], b->mac[5],
                         pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                         pi->src_mac[3], pi->src_mac[4], pi->src_mac[5]);
                ids_raise_alert_ev("IPv6 NDP Spoofing (NA MAC Change)", "CRITICAL",
                                   SCORE_KRITIK, pi, desc,
                                   IDS_EV_PAYLOAD_MATCH | IDS_EV_REPEATED);
                memcpy(b->mac, pi->src_mac, 6);
            }
        } else {
            IdsV6Binding *b = NULL;
            if (g_ndp6_count < IDS_NDP6_MAX) {
                b = &g_ndp6_bindings[g_ndp6_count++];
            } else {
                b = &g_ndp6_bindings[0];
                for (int i = 1; i < IDS_NDP6_MAX; i++)
                    if (g_ndp6_bindings[i].last_seen < b->last_seen)
                        b = &g_ndp6_bindings[i];
            }
            memset(b, 0, sizeof(*b));
            memcpy(b->ip6, pi->icmpv6_target, 16);
            memcpy(b->mac, pi->src_mac, 6);
            b->last_seen = now;
            b->active = 1;
        }
    }

    /* 3. Rogue DHCPv6 Server (Advertise=2 / Reply=7 from UDP/547) */
    if (pi->is_dhcpv6 && (pi->dhcpv6_msgtype == 2 || pi->dhcpv6_msgtype == 7)) {
        int idx = -1, active = 0, mac_changed = 0;
        for (int i = 0; i < g_dhcp6_count; i++) {
            if (!g_dhcp6_srv[i].active) continue;
            if (now - g_dhcp6_srv[i].last_seen > IDS_V6_TTL) {
                g_dhcp6_srv[i].active = 0;
                continue;
            }
            active++;
            if (memcmp(g_dhcp6_srv[i].ip6, pi->src_ip6, 16) == 0) {
                idx = i;
                if (!ids_mac_zero(g_dhcp6_srv[i].mac) && !ids_mac_zero(pi->src_mac) &&
                    memcmp(g_dhcp6_srv[i].mac, pi->src_mac, 6) != 0)
                    mac_changed = 1;
            }
        }
        if (idx < 0) {
            IdsV6Binding *b = NULL;
            if (g_dhcp6_count < IDS_DHCP6_MAX) {
                b = &g_dhcp6_srv[g_dhcp6_count++];
            } else {
                int evict = -1;
                for (int i = 0; i < IDS_DHCP6_MAX; i++) {
                    if (!g_dhcp6_srv[i].active) { evict = i; break; }
                }
                if (evict < 0) {
                    for (int i = 0; i < IDS_DHCP6_MAX; i++) {
                        int is_gw = (g_gateway_mac_valid && ids_is_gateway_mac(g_dhcp6_srv[i].mac));
                        if (is_gw) continue;
                        if (evict < 0 || g_dhcp6_srv[i].last_seen < g_dhcp6_srv[evict].last_seen)
                            evict = i;
                    }
                }
                if (evict < 0) evict = IDS_DHCP6_MAX - 1;
                b = &g_dhcp6_srv[evict];
            }
            memset(b, 0, sizeof(*b));
            memcpy(b->ip6, pi->src_ip6, 16);
            memcpy(b->mac, pi->src_mac, 6);
            b->last_seen = now;
            b->active = 1;
            active++;
        } else {
            g_dhcp6_srv[idx].last_seen = now;
            if (mac_changed) memcpy(g_dhcp6_srv[idx].mac, pi->src_mac, 6);
        }
        int gw_mismatch = (g_gateway_mac_valid && !ids_mac_zero(pi->src_mac) &&
                           !ids_is_gateway_mac(pi->src_mac) &&
                           !ids_is_our_mac(pi->src_mac));
        if (active >= 2 || mac_changed || gw_mismatch) {
            snprintf(desc, sizeof(desc),
                     "Rogue DHCPv6 Server (%s, msg=%u, MAC %02x:%02x:%02x:%02x:%02x:%02x) "
                     "- suspected mitm6 DNS takeover",
                     pi->src_ip_str, (unsigned)pi->dhcpv6_msgtype,
                     pi->src_mac[0], pi->src_mac[1], pi->src_mac[2],
                     pi->src_mac[3], pi->src_mac[4], pi->src_mac[5]);
            ids_raise_alert_ev("Rogue DHCPv6 Server", "CRITICAL",
                               SCORE_KRITIK, pi, desc,
                               IDS_EV_PAYLOAD_MATCH | IDS_EV_THRESHOLD_MET);
        }
    }

    /* 4. Neighbor Discovery sweep: the ARP scan of IPv6. A router asks for many
     * neighbors itself when somebody outside scans the network. */
    if (pi->is_icmpv6 && pi->icmpv6_type == 135 && !ids_ip6_is_zero(pi->src_ip6) && !ids_is_v6_router(pi->src_mac)) {
        snprintf(key, sizeof(key), "N6|%u", pi->src_ip);
        IdsTracker *t = ids_tracker_get(key);
        if (t) {
            uint32_t what = slotidx_hash_bytes(0, pi->icmpv6_target, 16);
            ids_tracker_bump(t, what);
            ids_tracker_long_bump(t, what);
            int fast = t->count >= 20 && t->unique_len >= 8, slow = ids_tracker_long_scan(t);
            if (fast) t->long_short_hit = 1;
            if (fast || slow) {
                snprintf(desc, sizeof(desc), "asked for %u different IPv6 neighbors (%u requests) - LAN discovery",
                         fast ? (unsigned)t->unique_len : ids_tracker_long_unique(t), fast ? t->count : t->long_count);
                (fast ? ids_raise_or_update : ids_raise_or_update_long)
                    ("IPv6 Neighbor Discovery Scan", "MEDIUM", SCORE_ORTA, pi, desc, 0, t);
            }
        }
    }
}

/* ==================================================================
 *   IZLEME KAPSAMI (scope) — binary IPv4 + IPv6 scope matching
 *   (no per-packet snprintf/strcmp overhead).
 * ================================================================== */
static uint32_t g_scope_v4[IDS_SCOPE_MAX];
static int      g_scope_v4_count = 0;
static uint8_t  g_scope_v6[IDS_SCOPE_MAX][16];
static int      g_scope_v6_count = 0;
static int      g_scope_allow_all = 0;   /* Sprint 3: replay icin kapsam muafiyeti */

static int ids_cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static int ids_cmp_ip6(const void *a, const void *b) { return memcmp(a, b, 16); }

/* Both lists are sorted: every packet is looked up here. */
static int ids_scope_has_v4(uint32_t ip) {
    return ip && bsearch(&ip, g_scope_v4, (size_t)g_scope_v4_count, sizeof(g_scope_v4[0]), ids_cmp_u32);
}

static int ids_scope_has_v6(const uint8_t ip6[16]) {
    return bsearch(ip6, g_scope_v6, (size_t)g_scope_v6_count, sizeof(g_scope_v6[0]), ids_cmp_ip6) != NULL;
}

static int ids_ip6_is_local(const uint8_t ip6[16]) {
    /* fe80::/10 link-local, fc00::/7 ULA, ff02::/16 link-local multicast, ::1 */
    if (ip6[0] == 0xFE && (ip6[1] & 0xC0) == 0x80) return 1;
    if ((ip6[0] & 0xFE) == 0xFC) return 1;
    if (ip6[0] == 0xFF && ip6[1] == 0x02) return 1;
    int loop = 1;
    for (int i = 0; i < 15; i++) if (ip6[i] != 0) { loop = 0; break; }
    if (loop && ip6[15] == 1) return 1;
    return 0;
}

static int ids_scope_any(void) {
    ids_lock();
    int any = g_scope_allow_all || g_scope_v4_count > 0 || g_scope_v6_count > 0;
    ids_unlock();
    return any;
}

static int ids_scope_allows(const IdsPktInfo *pi) {
    int ok = 0;
    ids_lock();
    if (g_scope_allow_all) {
        ok = 1;
    } else if (g_scope_v4_count > 0 || g_scope_v6_count > 0) {
        if (pi->is_ipv4 &&
            (ids_scope_has_v4(pi->src_ip) || ids_scope_has_v4(pi->dst_ip))) {
            ok = 1;
        } else if (pi->is_arp &&
                   (ids_scope_has_v4(pi->arp_sender_ip) ||
                    ids_scope_has_v4(pi->arp_target_ip))) {
            ok = 1;
        } else if (pi->is_ipv6) {
            /* A watched device is watched on all its addresses. */
            if (ids_scope_has_v4(pi->src_ip) || ids_scope_has_v4(pi->dst_ip)) {
                ok = 1;
            } else if (ids_scope_has_v6(pi->src_ip6) || ids_scope_has_v6(pi->dst_ip6)) {
                ok = 1;
            } else if (g_scope_v4_count > 0 &&
                       (pi->is_icmpv6 || pi->is_dhcpv6 ||
                        ids_ip6_is_local(pi->src_ip6) || ids_ip6_is_local(pi->dst_ip6))) {
                /* When LAN monitoring is active via IPv4 scope, never blind
                 * LAN-local IPv6 traffic (Rogue RA / NDP Spoof / DHCPv6). */
                ok = 1;
            }
        }
    }
    ids_unlock();
    return ok;
}

void ids_scope_set(const char *ips[], int n) {
    ids_lock();
    g_scope_v4_count = 0;
    g_scope_v6_count = 0;
    memset(g_scope_v4, 0, sizeof(g_scope_v4));
    memset(g_scope_v6, 0, sizeof(g_scope_v6));
    if (ips && n > 0) {
        for (int i = 0; i < n; i++) {
            if (!ips[i] || !ips[i][0]) continue;
            struct in_addr a4;
            struct in6_addr a6;
            if (inet_pton(AF_INET, ips[i], &a4) == 1) {
                if (g_scope_v4_count < IDS_SCOPE_MAX)
                    g_scope_v4[g_scope_v4_count++] = ntohl(a4.s_addr);
            } else if (inet_pton(AF_INET6, ips[i], &a6) == 1) {
                if (g_scope_v6_count < IDS_SCOPE_MAX) {
                    memcpy(g_scope_v6[g_scope_v6_count++], a6.s6_addr, 16);
                }
            }
        }
    }
    qsort(g_scope_v4, (size_t)g_scope_v4_count, sizeof(g_scope_v4[0]), ids_cmp_u32);
    qsort(g_scope_v6, (size_t)g_scope_v6_count, sizeof(g_scope_v6[0]), ids_cmp_ip6);
    ids_unlock();
}

void ids_scope_clear(void) {
    ids_lock();
    g_scope_v4_count = 0;
    g_scope_v6_count = 0;
    memset(g_scope_v4, 0, sizeof(g_scope_v4));
    memset(g_scope_v6, 0, sizeof(g_scope_v6));
    g_scope_allow_all = 0;
    ids_unlock();
}

void ids_scope_set_allow_all(int enable) {
    ids_lock();
    g_scope_allow_all = enable ? 1 : 0;
    ids_unlock();
}

/* ==================================================================
 *   PUBLIC API
 * ================================================================== */

/* The tables that grow with the network. Memory is only used up as they fill. */
static int ids_tables_alloc(void) {
    if (!g_trackers) g_trackers = calloc(IDS_MAX_TRACKERS, sizeof(*g_trackers));
    if (!g_dedup)    g_dedup    = calloc(IDS_DEDUP_MAX, sizeof(*g_dedup));
    if (!g_flows)    g_flows    = calloc(IDS_MAX_FLOWS, sizeof(*g_flows));
    if (!g_hosts)    g_hosts    = calloc(IDS_HOST_CAP_INTERNAL, sizeof(*g_hosts));
    if (!g_bindings) g_bindings = calloc(IDS_BIND_MAX, sizeof(*g_bindings));
    int bad = !g_trackers || !g_dedup || !g_flows || !g_hosts || !g_bindings;
    bad |= slotidx_init(&g_tracker_ix, IDS_MAX_TRACKERS) != 0;
    bad |= slotidx_init(&g_dedup_ix, IDS_DEDUP_MAX) != 0;
    bad |= slotidx_init(&g_flow_ix, IDS_MAX_FLOWS) != 0;
    bad |= slotidx_init(&g_host_ix, IDS_HOST_CAP_INTERNAL) != 0;
    bad |= slotidx_init(&g_binding_ix, IDS_BIND_MAX) != 0;
    return bad ? -1 : 0;
}

static void ids_tables_free(void) {
    for (int i = 0; i < g_tracker_ix.used; i++) ids_tracker_clear(&g_trackers[i]);
    free(g_trackers); free(g_dedup); free(g_flows); free(g_hosts); free(g_bindings);
    g_trackers = NULL; g_dedup = NULL; g_flows = NULL; g_hosts = NULL; g_bindings = NULL;
    slotidx_free(&g_tracker_ix);
    slotidx_free(&g_dedup_ix);
    slotidx_free(&g_flow_ix);
    slotidx_free(&g_host_ix);
    slotidx_free(&g_binding_ix);
    slotidx_free(&g_pdns_ix);
}

static void ids_tables_clear(void) {
    slotidx_clear(&g_pdns_ix);
    for (int i = 0; i < g_tracker_ix.used; i++) ids_tracker_clear(&g_trackers[i]);
    ids_table_clear(g_trackers, sizeof(*g_trackers), &g_tracker_ix);
    ids_table_clear(g_dedup, sizeof(*g_dedup), &g_dedup_ix);
    ids_table_clear(g_flows, sizeof(*g_flows), &g_flow_ix);
    ids_table_clear(g_hosts, sizeof(*g_hosts), &g_host_ix);
    ids_table_clear(g_bindings, sizeof(*g_bindings), &g_binding_ix);
}

void ids_init(void) {
    if (g_ids_initialized) return;
    ids_tables_clear();
    if (ids_tables_alloc() != 0) {
        fprintf(stderr, "[WARDEN] Not enough memory for the detection tables\n");
        abort();
    }
    platform_mutex_init(&g_ids_lock);
    memset(&g_ids, 0, sizeof(g_ids));
    memset(g_alert_buf, 0, sizeof(g_alert_buf));
    g_alert_count = 0;
    g_alert_seq = 0;
    g_alert_revision = 0;
    g_restored_max_seq = 0;
    memset(g_malport, 0, sizeof(g_malport));
    g_malport_count = 0;
    /* Duz metin kimlik bilgisi oturumlari + DHCP sunucu tabani */
    memset(g_cw_sess, 0, sizeof(g_cw_sess));
    g_cw_sess_count = 0;
    memset(g_dhcp_srv, 0, sizeof(g_dhcp_srv));
    memset(g_infra, 0, sizeof(g_infra));
    g_dhcp_srv_count = 0;
    g_ids.suppressed_fps = 0;
    memset(g_local_mac, 0, sizeof(g_local_mac));
    memset(g_gateway_mac, 0, sizeof(g_gateway_mac));
    g_local_mac_now = g_gateway_mac_now = 0;
    memset(&g_gw_trust, 0, sizeof(g_gw_trust));
    g_gateway_mac_valid = 0;
    g_gateway_ip = 0;
    g_local_ip = 0;
    /* LAN katmanı */
    memset(g_seen, 0, sizeof(g_seen));
    memset(g_name_pending, 0, sizeof(g_name_pending));
    g_name_pending_count = 0;
    memset(g_incidents, 0, sizeof(g_incidents));
    g_incident_count = 0;
    g_ids.incident_count = 0;
    net_put(0, 0);
    g_net_range_set = 0;
    g_last_flow_analysis = 0;
    g_last_score_decay = 0;
    g_ids.active_flows = 0;
    g_ids.host_count = 0;
    g_ids.running = 1;
    g_ids.rule_count = IDS_BUILTIN_RULES;
    /* Izleme kapsami varsayilan: BOS = hicbir sey izlenmez. GUI listesi
     * bos oldugu surece IDS pasif kalir. */
    g_scope_v4_count = 0;
    g_scope_v6_count = 0;
    g_scope_allow_all = 0;
    memset(g_scope_v4, 0, sizeof(g_scope_v4));
    memset(g_scope_v6, 0, sizeof(g_scope_v6));
    memset(g_ra6_routers, 0, sizeof(g_ra6_routers));
    g_ra6_count = 0;
    memset(g_ndp6_bindings, 0, sizeof(g_ndp6_bindings));
    g_ndp6_count = 0;
    memset(g_dhcp6_srv, 0, sizeof(g_dhcp6_srv));
    g_dhcp6_count = 0;
    memset(g_fastflux, 0, sizeof(g_fastflux));
    warden_defrag_init();
    warden_stream_init();
    quic_sni_reset();
    devaddr_init_local_prefixes();
    g_ids_initialized = 1;
    ids_ext_engine_init();
    ids_suppress_reload();
    verdicts_load();
    g_hide_doubtful = ash_settings_get_int(IDS_HIDE_DOUBTFUL, 0) != 0;
    behavior_init();
    /* Restore persisted detection tuning parameters if previously saved */
    {
        int bl = ash_settings_get_int("warden.beh_learning_sec", -1);
        int bm = ash_settings_get_int("warden.beh_min_samples", 0);
        int be = ash_settings_get_int("warden.beh_min_exfil_mb", 0);
        if (bl >= 0 || bm > 0 || be > 0) {
            behavior_set_params(bl, bm, be > 0 ? (uint64_t)be * 1024ULL * 1024ULL : 0ULL);
        }
        int ig = ash_settings_get_int("warden.scan_idle_gap", 0);
        int mw = ash_settings_get_int("warden.scan_max_window", 0);
        int ms = ash_settings_get_int("warden.scan_min_span", 0);
        int lt = ash_settings_get_int("warden.scan_long_thr", 0);
        if (ig > 0 || mw > 0 || ms > 0 || lt > 0) {
            ids_set_scan_window_params(ig, mw, ms, lt);
        }
    }
}

void ids_cleanup(void) {
    if (!g_ids_initialized) return;
    ids_writer_stop();
    ids_save_changed_rows();
    g_ids.running = 0;
    ids_lock();
    ids_tables_clear();
    ids_tables_free();
    ids_unlock();
    /* Sprint 2.1: AC dugum/desen bellegini serbest birak (reload sonrasi
     * sizinti ve sonraki ids_init icin temiz durum). */
    warden_gate_live_enter();
    wardensig_lock();
    wardensig_rules_clear();
    wardensig_ac_reset();
    wardensig_beacon_reset();
    wardensig_responder_reset();
    wardensig_exfil_reset();
    slowscan_reset();
    attempts_reset();
    ids_web_forget();
    logins_reset();
    http_reset();
    wardensig_kerberos_reset();
    wardensig_ja4ssh_reset();
    wardensig_flowbits_reset();
    wardensig_unlock();
    warden_gate_live_leave();
    warden_defrag_cleanup();
    warden_stream_cleanup();
    quic_sni_reset();
    memset(g_storylines, 0, sizeof(g_storylines));
    g_story_count = 0;
    platform_mutex_destroy(&g_ids_lock);
    g_ids_initialized = 0;
}

void ids_register_alert_cb(ids_alert_cb_t cb, void *user) {
    if (g_ids_initialized) ids_lock();
    g_alert_cb = cb;
    g_alert_cb_user = user;
    if (g_ids_initialized) ids_unlock();
}

int ids_add_alert_listener(ids_alert_cb_t cb, void *user) {
    if (!cb) return -1;
    if (g_ids_initialized) ids_lock();
    int rc = -1;
    for (int i = 0; i < g_alert_listener_count; i++) {
        if (g_alert_listeners[i] == cb && g_alert_listener_users[i] == user) {
            rc = 0;
            break;
        }
    }
    if (rc < 0 && g_alert_listener_count < IDS_MAX_ALERT_LISTENERS) {
        g_alert_listeners[g_alert_listener_count] = cb;
        g_alert_listener_users[g_alert_listener_count] = user;
        g_alert_listener_count++;
        rc = 0;
    }
    if (g_ids_initialized) ids_unlock();
    return rc;
}

void ids_remove_alert_listener(ids_alert_cb_t cb, void *user) {
    if (!cb) return;
    if (g_ids_initialized) ids_lock();
    for (int i = 0; i < g_alert_listener_count; i++) {
        if (g_alert_listeners[i] == cb &&
            (user == NULL || g_alert_listener_users[i] == user)) {
            if (i + 1 < g_alert_listener_count) {
                memmove(&g_alert_listeners[i], &g_alert_listeners[i + 1],
                        sizeof(g_alert_listeners[0]) * (size_t)(g_alert_listener_count - 1 - i));
                memmove(&g_alert_listener_users[i], &g_alert_listener_users[i + 1],
                        sizeof(g_alert_listener_users[0]) * (size_t)(g_alert_listener_count - 1 - i));
            }
            g_alert_listener_count--;
            g_alert_listeners[g_alert_listener_count] = NULL;
            g_alert_listener_users[g_alert_listener_count] = NULL;
            i--;
        }
    }
    if (g_ids_initialized) ids_unlock();
}

uint64_t ids_alert_seq(void) {
    if (!g_ids_initialized) return 0;
    ids_lock();
    uint64_t v = g_alert_seq;
    ids_unlock();
    return v;
}

uint64_t ids_alert_revision(void) {
    if (!g_ids_initialized) return 0;
    ids_lock();
    uint64_t v = g_alert_revision;
    ids_unlock();
    return v;
}

uint64_t ids_restored_max_seq(void) {
    if (!g_ids_initialized) return 0;
    ids_lock();
    uint64_t v = g_restored_max_seq;
    ids_unlock();
    return v;
}

int ids_rules_reload(void) {
    if (!g_ids_initialized) return 0;
    warden_gate_live_enter();
    ids_lock();
    wardensig_lock();              /* Sprint 2.1: reload vs canli tarama kilidi */
    wardensig_rules_reload();
    ids_ext_rebuild_ac();
    wardensig_ioc_reload();
    g_ids.rule_count = IDS_BUILTIN_RULES + wardensig_ext_rule_count();
    wardensig_unlock();
    int rc = g_ids.rule_count;
    ids_unlock();
    warden_gate_live_leave();
    return rc;
}

/* Lokal kaynakli (self) SYN taramasi: kendi makinemizden disariya port
 * taramasi genel kurallara takilmaz (self trafik FP onlemek icin bastirilir).
 * Bu kural yalnizca TCP SYN sayar; ayni kaynaktan cok sayida FARKLI hedef
 * porta SYN gidince uyarir. Normal tarayici 2-3 porta dokunur. */
static void ids_check_local_scan(const IdsPktInfo *pi) {
    char key[64];
    IdsTracker *t;
    if (!pi->is_tcp) return;
    /* Do not flag Ashwire's own SONAR port scanner or Discovery Auto-Profiler as a rogue Local-Origin Port Scan */
    if (!g_ids_sandbox_mode && (portscan_is_running() || scanner_is_profiling())) return;
    int is_syn = (pi->tcp_flags & 0x02) && !(pi->tcp_flags & 0x10);
    if (!is_syn) return;
    snprintf(key, sizeof(key), "L|%u", pi->src_ip);
    t = ids_tracker_get(key);
    if (t) {
        ids_tracker_bump_port(t, pi->dst_port);
        ids_tracker_long_bump(t, pi->dst_port);           /* [18] uzun ufuk */
        /* Esik yalnizca unique_len uzerinde tutulur: retransmit'siz 8/15 SYN
         * birakan nmap 'count >= 16' kosulunu saglayamiyordu (dogrulanmis
         * yanlis negatif). count her zaman unique_len'den buyuktur; ayrica
         * count esigi gereksiz ve zararlidir. */
        if (ids_tracker_unique(t) >= 8) {
            t->long_short_hit = 1;   /* [18] kisa pencere yakaladi */
            char desc[128];
            char s[46];
            ids_ip_to_str(pi->src_ip, s, sizeof(s));
            snprintf(desc, sizeof(desc),
                     "%s -> outbound SYN scan across %u distinct ports (%u pkts)",
                     s, ids_tracker_unique(t), t->count);
            ids_raise_or_update("Local-Origin Port Scan", "HIGH",
                                SCORE_YUKSEK, pi, desc,
                                        ids_scan_evidence(ids_tracker_unique(t)), t);
        }
        if (ids_tracker_long_scan(t)) {
            char ldesc[160];
            char ls[46];
            ids_ip_to_str(pi->src_ip, ls, sizeof(ls));
            snprintf(ldesc, sizeof(ldesc),
                     "%s -> slow outbound SYN scan across %u distinct ports "
                     "(%u pkts, %ds) - rate-limited scan",
                     ls, ids_tracker_long_unique(t), t->long_count,
                     (int)(t->long_last - t->long_start));
            ids_raise_or_update_long("Slow Local-Origin Port Scan",
                                     "HIGH", SCORE_YUKSEK, pi, ldesc,
                                        IDS_EV_THRESHOLD_MET | IDS_EV_MULTI_PORT | IDS_EV_REPEATED, t);
        }
    }
}

static void ids_check_slow_scan(const IdsPktInfo *pi, double ts);

static uint8_t *ids_grow(uint8_t **buf, int *cap, int need) {
    if (*cap < need) {
        free(*buf);
        *buf = malloc((size_t)need);
        *cap = *buf ? need : 0;
    }
    return *buf;
}

/* First step, in the order of arrival: reads the packet, with fragments and segments put together.
 * It is little work, so the thread that captures does it. */
static void ids_intake_gated(IdsPrepared *q, int dlt, const PacketRecord *pkt, const uint8_t *raw, int raw_len) {
    q->gen = 0;
    q->fed = q->pieces = q->stream_len = 0;
    q->established = q->overlap = q->begin = q->lost = 0;
    IdsPktInfo *pi = &q->pi;
    uint8_t whole[WD_MAX_PKT_SIZE];
    ids_parse_pkt_dlt(dlt, pkt, raw, raw_len, pi, whole, (int)sizeof(whole));
    if (pi->payload >= whole && pi->payload < whole + sizeof(whole)) {
        const uint8_t *own = ids_grow(&q->whole, &q->whole_cap, pi->payload_len);
        if (own) memcpy(q->whole, pi->payload, (size_t)pi->payload_len);
        else pi->payload_len = 0;
        pi->payload = own;
    }
    if (pi->is_ipv6) ids_v6_devices(pi);
    else if (pi->is_ipv4 || pi->is_arp) ids_v4_owner(pi);

    /* Live Stateful TCP Stream Reassembly (IPv4 & IPv6) */
    if (pi->ip_frag_incomplete || !pi->is_tcp || !(pi->is_ipv4 || pi->is_ipv6) || !ids_scope_allows(pi) || ids_is_self_originated(pi)) return;
    uint8_t src16[16] = {0}, dst16[16] = {0};
    if (pi->is_ipv6) {
        memcpy(src16, pi->src_ip6, 16);
        memcpy(dst16, pi->dst_ip6, 16);
    } else {
        uint32_t s_be = htonl(pi->src_ip);
        uint32_t d_be = htonl(pi->dst_ip);
        memcpy(src16, &s_be, 4);
        memcpy(dst16, &d_be, 4);
    }
    q->fed = 1;
    if (!warden_stream_feed(pi->is_ipv6, src16, dst16, pi->src_port, pi->dst_port, pi->tcp_seq, pi->tcp_flags,
                            pi->payload, pi->payload_len, ids_now_sec(), q->stream, (int)sizeof(q->stream),
                            &q->stream_len, &q->established, &q->overlap)) q->stream_len = 0;
    const WstPiece *fresh;
    q->pieces = warden_stream_new(&fresh, &q->begin, &q->lost);
    int late = 0;
    for (int i = 0; i < q->pieces; i++) {
        q->piece[i] = fresh[i];
        if (fresh[i].d < pi->payload || fresh[i].d >= pi->payload + pi->payload_len) late += fresh[i].n;
    }
    if (!late) return;
    /* Those lie in the connection, where the next packet may overwrite them. */
    uint8_t *to = ids_grow(&q->late, &q->late_cap, late);
    if (!to) { q->pieces = 0; q->lost = 1; return; }
    for (int i = 0; i < q->pieces; i++) {
        WstPiece *w = &q->piece[i];
        if (w->d >= pi->payload && w->d < pi->payload + pi->payload_len) continue;
        memcpy(to, w->d, (size_t)w->n);
        w->d = to;
        to += w->n;
    }
}

/* The connection says more than the packet alone. */
static int ids_stream_tells_more(const IdsPrepared *q) {
    const IdsPktInfo *pi = &q->pi;
    return q->stream_len > 0 && (q->stream_len > pi->payload_len ||
           (pi->payload && q->stream_len == pi->payload_len && memcmp(q->stream, pi->payload, (size_t)q->stream_len) != 0));
}

/* WARDEN v4: DLT-aware packet pipeline with IP defrag, tunnels, IPv6, and live TCP stream reassembly */
static void ids_process_packet_gated(const IdsPrepared *q, const PacketRecord *pkt) {
    IdsPktInfo pi = q->pi;

    if (pi.ip_frag_overlap && ids_scope_allows(&pi)) {
        char desc[160];
        snprintf(desc, sizeof(desc),
                 "Conflicting overlapping IP fragments from %s -> %s (evasion attempt)",
                 pi.src_ip_str[0] ? pi.src_ip_str : "?",
                 pi.dst_ip_str[0] ? pi.dst_ip_str : "?");
        ids_raise_alert_ev("IP Fragment Overlap Evasion Attempt", "HIGH",
                           SCORE_YUKSEK, &pi, desc, IDS_EV_PAYLOAD_MATCH);
    }
    if (pi.ip_frag_incomplete) return;
    if (!pi.is_ipv4 && !pi.is_ipv6 && !pi.is_arp) return;

    /* Somebody who borrows the address of the sensor hides from it. That concerns the whole
     * network, whoever is watched. */
    if (t_forged_frame && ids_scope_any()) {
        char desc[192], ip[46];
        ids_ip_to_str(pi.is_arp ? pi.arp_sender_ip : pi.src_ip, ip, sizeof(ip));
        snprintf(desc, sizeof(desc),
                 "Frame for %s came in with the MAC of this sensor, which never sent it: a device hides behind it", ip);
        ids_raise_alert_ev("Sensor MAC Address Forged", "HIGH", SCORE_YUKSEK, &pi, desc, IDS_EV_CONCLUSIVE);
    }

    /* IZLEME KAPSAMI: bos liste = izleme kapali (hicbir paket islenmez);
     * dolu liste = yalnizca listedeki IP'lere ait paketler geciyor. */
    if (!ids_scope_allows(&pi)) {
        /* Somebody who hands out addresses or pretends to be the router does it to everybody. */
        const int router_claim = pi.is_arp && g_gateway_ip && pi.arp_sender_ip == g_gateway_ip;
        if ((router_claim || (pi.is_udp && pi.dhcp_op == 2)) && ids_scope_any() && !ids_is_self_originated(&pi))
            ids_check_rules(&pi);
        return;
    }

    int self_pkt = ids_is_self_originated(&pi);
    ids_web_answers(&pi);

    /* Before our own packets are left out: they are the answers to what others try on us. */
    const double seen_at = pkt->timestamp > 0 ? pkt->timestamp : ids_now_dbl();
    if (pi.is_tcp && pi.src_ip && pi.dst_ip) {
        Attempt at = {.src = pi.src_ip, .dst = pi.dst_ip, .sport = pi.src_port, .dport = pi.dst_port};
        memcpy(at.smac, pi.src_mac, 6);
        memcpy(at.dmac, pi.dst_mac, 6);
        if ((at.is6 = (uint8_t)pi.is_ipv6)) memcpy(at.src6, pi.src_ip6, 16);
        attempts_feed(&at, pi.tcp_flags, seen_at, ids_attempt_ended);
        ids_check_logins(&pi, seen_at);
    } else attempts_tick(seen_at, ids_attempt_ended);

    /* Self SYN-ACK istisnasi */
    if (self_pkt && pi.is_tcp && ((pi.tcp_flags & 0x12) == 0x12))
        ids_malport_feed(&pi);

    if (self_pkt) {
        ids_check_local_scan(&pi);
        return;
    }

    /* LAN katmanı: IPv4/ARP akış ve host tablosu (sandbox modunda izole kopyalar uzerinde calisir) */
    ids_flow_update(&pi, pkt);
    ids_flow_analysis();

    ids_lock();
    g_ids.total_pkts_processed++;
    ids_unlock();
    if (pi.is_tcp && ((pi.tcp_flags & 0x16) != 0) &&
        ids_ip_is_private(pi.src_ip) && ids_ip_is_private(pi.dst_ip))
        ids_check_slow_scan(&pi, (pkt->timestamp > 0) ? pkt->timestamp : ids_now_dbl());

    if (q->fed) {
        pi.tcp_established = q->established;
        for (int i = 0; i < q->pieces || (!i && (q->begin || q->lost)); i++)
            ids_http_feed(&pi, i < q->pieces ? q->piece[i].d : NULL, i < q->pieces ? q->piece[i].n : 0, i ? 0 : (q->begin ? HTTP_BEGIN : 0) | (q->lost ? HTTP_LOST : 0));
        if (pi.tcp_flags & 0x05) ids_http_feed(&pi, NULL, 0, HTTP_END);
        if (q->overlap) {
            char desc[192];
            snprintf(desc, sizeof(desc),
                     "Conflicting overlapping TCP segments on %s:%u -> %s:%u (chaff/evasion)",
                     pi.src_ip_str, (unsigned)pi.src_port,
                     pi.dst_ip_str, (unsigned)pi.dst_port);
            /* What slips past a sensor this way goes to a server. In an answer it is nearly always
             * a box on the way that cut the stream anew. */
            const int answer = pi.src_port < pi.dst_port;
            ids_raise_alert_ev("TCP Segment Overlap Evasion Attempt", answer ? "MEDIUM" : "HIGH",
                               answer ? SCORE_ORTA : SCORE_YUKSEK, &pi, desc, IDS_EV_PAYLOAD_MATCH);
        }
    }

    /* Faz 2: Post-exploitation newly opened backdoor listening port check (TCP SYN+ACK) */
    if (pi.is_tcp && (pi.tcp_flags & 0x12) == 0x12 && pi.src_port > 0) {
        ids_check_post_exploit_backdoor(&pi);
    }

    if (pi.is_ipv6) ids_check_ipv6_rules(&pi);
    else ids_learn_binding(&pi);
    ids_check_rules(&pi);
    ids_ext_check(&pi, pkt);

    /* Multi-segment / out-of-order reassembled TCP payload inspection:
     * catches split SQLi/XSS/C2/cleartext creds AND multi-segment TLS ML-KEM
     * ClientHello / Server Certificate handshakes across TCP segments! */
    if (ids_stream_tells_more(q)) {
        IdsPktInfo spi = pi;
        spi.payload = q->stream;
        spi.payload_len = q->stream_len;
        ids_check_cleartext_creds(&spi);
        ids_check_payload(&spi);
        if (q->stream_len > pi.payload_len && q->stream_len >= 9 &&
            q->stream[0] == 0x16 && q->stream[1] == 0x03) {
            ids_ext_check(&spi, pkt);
        }
    }

    ids_lock();
    g_ids.active_trackers = g_tracker_ix.used;
    ids_unlock();
}

static int ids_wanted(const PacketRecord *pkt, const uint8_t *raw, int raw_len) {
    return g_ids.running && pkt && raw && raw_len >= 14;
}

void ids_process_packet_dlt(int dlt, const PacketRecord *pkt,
                            const uint8_t *raw, int raw_len) {
    static IdsPrepared q;                   /* under g_pkt_lock */
    warden_gate_live_enter();
    platform_mutex_lock(&g_pkt_lock);
    if (ids_wanted(pkt, raw, raw_len)) {
        ids_intake_gated(&q, dlt, pkt, raw, raw_len);
        ids_process_packet_gated(&q, pkt);
    }
    platform_mutex_unlock(&g_pkt_lock);
    warden_gate_live_leave();
}

void ids_process_forged_dlt(int dlt, const PacketRecord *pkt,
                            const uint8_t *raw, int raw_len) {
    t_forged_frame = 1;
    ids_process_packet_dlt(dlt, pkt, raw, raw_len);
    t_forged_frame = 0;
}

IdsPrepared *ids_prepared_new(void) { return calloc(1, sizeof(IdsPrepared)); }

void ids_prepared_free(IdsPrepared *q) {
    if (!q) return;
    for (int i = 0; i < 2; i++) {
        free(q->search[i].raw.m);
        free(q->search[i].plain.m);
        free(q->search[i].text);
    }
    free(q->whole);
    free(q->late);
    free(q);
}

void ids_intake(IdsPrepared *q, int dlt, const PacketRecord *pkt, const uint8_t *raw, int raw_len, int forged) {
    memset(&q->pi, 0, sizeof(q->pi));
    if (!ids_wanted(pkt, raw, raw_len)) { q->gen = 0; q->fed = q->pieces = q->stream_len = 0; return; }
    warden_gate_live_enter();
    t_forged_frame = forged;
    ids_intake_gated(q, dlt, pkt, raw, raw_len);
    t_forged_frame = 0;
    warden_gate_live_leave();
}

static int ids_find_ahead(IdsFound *f, const uint8_t *p, int n) {
    WardensigMatch m[WARDENSIG_MAX_MATCHES];
    const int k = wardensig_ac_scan_ci(p, n, m, WARDENSIG_MAX_MATCHES);
    if (k > f->cap) {
        free(f->m);
        f->cap = 0;
        if (!(f->m = malloc((size_t)k * sizeof(*f->m)))) return -1;
        f->cap = k;
    }
    if (k > 0) memcpy(f->m, m, (size_t)k * sizeof(*m));
    f->p = p;
    f->n = n;
    f->count = k;
    return 0;
}

static void ids_search_ahead(IdsSearch *s, const IdsPktInfo *pi, const uint8_t *p, int len) {
    const int n = len < IDS_PAYLOAD_SCAN ? len : IDS_PAYLOAD_SCAN;
    if (!p || n <= 0 || ids_payload_is_tls(pi, p, len) || ids_payload_likely_encrypted(pi, p, len)) return;
    if (ids_text_disguised(p, n)) {
        uint8_t *text = ids_grow(&s->text, &s->text_cap, IDS_PLAIN_MAX(n));
        const int k = text ? wardensig_normalize_http(p, n, (char *)text, IDS_PLAIN_MAX(n)) : 0;
        if (!text || (k > 0 && ids_find_ahead(&s->plain, text, k) != 0)) return;
    }
    if (ids_find_ahead(&s->raw, p, n) != 0) s->raw.p = NULL;
}

void ids_prepare(IdsPrepared *q) {
    for (int i = 0; i < 2; i++) {
        q->search[i].raw.p = q->search[i].plain.p = NULL;
        q->search[i].raw.n = q->search[i].plain.n = 0;
    }
    warden_gate_live_enter();
    const unsigned gen = wardensig_ac_gen();
    if (q->pi.payload && ids_scope_allows(&q->pi)) {
        ids_search_ahead(&q->search[0], &q->pi, q->pi.payload, q->pi.payload_len);
        if (ids_stream_tells_more(q)) ids_search_ahead(&q->search[1], &q->pi, q->stream, q->stream_len);
        q->gen = gen;
    }
    warden_gate_live_leave();
}

void ids_process_prepared(const IdsPrepared *q, const PacketRecord *pkt, int forged) {
    if (!g_ids.running) return;
    warden_gate_live_enter();
    platform_mutex_lock(&g_pkt_lock);
    t_prep = q;
    t_forged_frame = forged;
    ids_process_packet_gated(q, pkt);
    t_forged_frame = 0;
    t_prep = NULL;
    platform_mutex_unlock(&g_pkt_lock);
    warden_gate_live_leave();
}

void ids_process_packet_raw(const PacketRecord *pkt, const uint8_t *raw, int raw_len) {
    ids_process_packet_dlt(DLT_EN10MB, pkt, raw, raw_len);
}

void ids_process_packet(const PacketRecord *pkt) {
    if (!pkt) return;
    ids_process_packet_dlt(DLT_EN10MB, pkt, pkt->raw_data, pkt->raw_len);
}

/* WARDEN v4: Inspect decrypted TLS 1.3/1.2 application-layer plaintext */
static void ids_process_decrypted_gated(const char *src_ip, const char *dst_ip,
                                   uint16_t src_port, uint16_t dst_port,
                                   int is_client_to_server,
                                   const uint8_t *payload, int payload_len) {
    if (!g_ids.running || !payload || payload_len <= 0) return;
    IdsPktInfo pi;
    memset(&pi, 0, sizeof(pi));
    pi.is_tcp = 1;
    pi.tcp_flags = 0x18; /* PSH+ACK */
    pi.tcp_established = 1;
    pi.src_port = is_client_to_server ? (src_port >= 1024 ? src_port : 54321) : src_port;
    pi.dst_port = dst_port;
    pi.payload = payload;
    pi.payload_len = payload_len;

    struct in_addr sa4, da4;
    struct in6_addr sa6, da6;
    if (src_ip && dst_ip &&
        inet_pton(AF_INET, src_ip, &sa4) == 1 &&
        inet_pton(AF_INET, dst_ip, &da4) == 1) {
        pi.is_ipv4 = 1;
        pi.src_ip = ntohl(sa4.s_addr);
        pi.dst_ip = ntohl(da4.s_addr);
        snprintf(pi.src_ip_str, sizeof(pi.src_ip_str), "%s", src_ip);
        snprintf(pi.dst_ip_str, sizeof(pi.dst_ip_str), "%s", dst_ip);
    } else if (src_ip && dst_ip &&
               inet_pton(AF_INET6, src_ip, &sa6) == 1 &&
               inet_pton(AF_INET6, dst_ip, &da6) == 1) {
        pi.is_ipv6 = 1;
        memcpy(pi.src_ip6, sa6.s6_addr, 16);
        memcpy(pi.dst_ip6, da6.s6_addr, 16);
        snprintf(pi.src_ip_str, sizeof(pi.src_ip_str), "%s", src_ip);
        snprintf(pi.dst_ip_str, sizeof(pi.dst_ip_str), "%s", dst_ip);
        pi.src_ip = devaddr_id(pi.src_ip6);
        pi.dst_ip = devaddr_id(pi.dst_ip6);
    } else {
        return;
    }

    ids_web_answers(&pi);
    ids_check_cleartext_creds(&pi);
    ids_check_payload_ex(&pi, 1);
    ids_ext_check(&pi, NULL);
    ids_http_feed(&pi, payload, payload_len, 0);
}

void ids_process_decrypted_payload(const char *src_ip, const char *dst_ip,
                                   uint16_t src_port, uint16_t dst_port,
                                   int is_client_to_server,
                                   const uint8_t *payload, int payload_len) {
    warden_gate_live_enter();
    platform_mutex_lock(&g_pkt_lock);
    ids_process_decrypted_gated(src_ip, dst_ip, src_port, dst_port,
                                is_client_to_server, payload, payload_len);
    platform_mutex_unlock(&g_pkt_lock);
    warden_gate_live_leave();
}

int ids_get_alerts_snapshot(IdsGuiAlert *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    ids_lock();
    /* Too many to show: leave out the oldest LOW ones first, then the oldest. */
    int skip = (g_alert_count > max_count) ? g_alert_count - max_count : 0;
    int low = 0, n = 0;
    for (int i = 0; skip && i < g_alert_count; i++)
        low += ash_sev_parse(g_alert_buf[i].severity) <= ASH_SEV_LOW;
    int skip_low = (low < skip) ? low : skip, skip_other = skip - skip_low;
    for (int i = 0; i < g_alert_count; i++) {
        int *left = (skip && ash_sev_parse(g_alert_buf[i].severity) <= ASH_SEV_LOW) ? &skip_low : &skip_other;
        if (*left > 0) { (*left)--; continue; }
        out[n++] = g_alert_buf[i];
    }
    ids_unlock();
    return n;
}

int  ids_hides_doubtful(void) { return g_hide_doubtful; }
void ids_hide_doubtful(int on) {
    g_hide_doubtful = on != 0;
    ash_settings_set_int(IDS_HIDE_DOUBTFUL, on != 0);
    ids_lock();
    g_alert_revision++;
    ids_unlock();
}
int ids_alert_doubtful(const IdsGuiAlert *a) { return a->confidence < 40 && ash_sev_parse(a->severity) < ASH_SEV_HIGH; }

void ids_get_open_alerts(IdsOpenAlerts *out) {
    memset(out, 0, sizeof(*out));
    ids_lock();
    for (int i = 0; i < g_alert_count; i++) {
        if (g_alert_buf[i].status == IDS_ALERT_STATUS_FALSEPOS ||
            g_alert_buf[i].status == IDS_ALERT_STATUS_RESOLVED) continue;
        if (g_hide_doubtful && ids_alert_doubtful(&g_alert_buf[i])) { out->hidden++; continue; }
        int sev = ash_sev_parse(g_alert_buf[i].severity);
        if (sev >= ASH_SEV_CRITICAL) out->critical++;
        else if (sev == ASH_SEV_HIGH) out->high++;
        else if (sev == ASH_SEV_MEDIUM) out->medium++;
        else out->low++;
        out->total++;
    }
    ids_unlock();
}

void ids_clear_alerts(void) {
    ids_lock();
    memset(g_alert_buf, 0, sizeof(g_alert_buf));
    g_alert_count = 0;
    g_restored_max_seq = 0;
    memset(g_raised, 0, sizeof(g_raised));
    g_alert_revision++;
    ids_unlock();
}

void ids_purge_alerts(void) {
    ids_writer_flush();
    ids_lock();
    memset(g_alert_buf, 0, sizeof(g_alert_buf));
    g_alert_count = 0;
    g_restored_max_seq = 0;
    memset(g_raised, 0, sizeof(g_raised));
    memset(g_incidents, 0, sizeof(g_incidents));
    g_incident_count = 0;
    g_ids.incident_count = 0;
    memset(g_storylines, 0, sizeof(g_storylines));
    g_story_count = 0;
    g_alert_revision++;
    ids_unlock();
    if (storage_is_ready()) storage_clear_alerts();
}

/* Tek bir uyariyi dizinden siler; sonraki kayitlari bir sola kaydirir.
 * Dizini 0..g_alert_count-1 arasinda olmali (GUI snapshot indeksi). */
int ids_remove_alert(int index) {
    ids_writer_flush();
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    if (index >= 0 && index < g_alert_count) {
        cp = g_alert_buf[index];
        if (index + 1 < g_alert_count) {
            memmove(&g_alert_buf[index], &g_alert_buf[index + 1],
                    sizeof(IdsGuiAlert) * (size_t)(g_alert_count - index - 1));
        }
        g_alert_count--;
        memset(&g_alert_buf[g_alert_count], 0, sizeof(IdsGuiAlert));
        ids_story_forget_locked(&cp);
        ids_raised_forget_locked(cp.sig_name, cp.src_ip);
        g_alert_revision++;
        ok = 1;
    }
    ids_unlock();
    if (ok && storage_is_ready()) {
        if (cp.db_id > 0) storage_delete_alert_by_id(cp.db_id);
        else storage_delete_alert(cp.sig_name, cp.src_ip, cp.dst_ip);
    }
    return ok;
}

int ids_remove_alert_by_seq(uint64_t seq) {
    ids_writer_flush();
    if (seq == 0) return 0;
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    for (int i = g_alert_count - 1; i >= 0; i--) {
        if (g_alert_buf[i].alert_seq == seq) {
            cp = g_alert_buf[i];
            if (i + 1 < g_alert_count) {
                memmove(&g_alert_buf[i], &g_alert_buf[i + 1],
                        sizeof(IdsGuiAlert) * (size_t)(g_alert_count - i - 1));
            }
            g_alert_count--;
            memset(&g_alert_buf[g_alert_count], 0, sizeof(IdsGuiAlert));
            ids_story_forget_locked(&cp);
            ids_raised_forget_locked(cp.sig_name, cp.src_ip);
            g_alert_revision++;
            ok = 1;
            break;
        }
    }
    ids_unlock();
    if (ok && storage_is_ready()) {
        if (cp.db_id > 0) storage_delete_alert_by_id(cp.db_id);
        else storage_delete_alert(cp.sig_name, cp.src_ip, cp.dst_ip);
    }
    return ok;
}

/* ---- SOC v3: kill chain asamasi (imza adindan) ---- */
static int ids_killchain_for_sig(const char *sig) {
    if (!sig) return 2;
    if (strstr(sig, "Tarama") || strstr(sig, "Sweep") || strstr(sig, "Scan"))
        return 1;   /* kesif */
    if (strstr(sig, "DGA") || strstr(sig, "Tunel") || strstr(sig, "C2") ||
        strstr(sig, "Komut") || strstr(sig, "Botnet"))
        return 3;   /* C2 / etki */
    return 2;       /* sizma */
}

/* Ayni saldirgan->kurban ciftini 600 sn pencerede birlestir (LRU/TTL tahliyeli) */
static void ids_incident_update_at(uint32_t att, uint32_t vic, const char *sig,
                                   const char *sev, double score, time_t ts) {
    if (!att || !vic) return;
    if (ts <= 0) ts = time(NULL);
    for (int i = 0; i < g_incident_count; i++) {
        IdsIncidentInt *ic = &g_incidents[i];
        if (ic->attacker == att && ic->victim == vic) {
            if (ts >= ic->last_seen && ts - ic->last_seen > 600) continue;   /* yeni pencere */
            if (ic->last_seen > ts && ic->last_seen - ts > 600) continue;
            ic->alert_count++;
            ic->order = ++g_incident_order;
            ic->flags |= ids_sig_flags(sig);
            if (score > ic->max_score) ic->max_score = score;
            if (sev && (!ic->worst_severity[0] ||
                        ash_sev_parse(sev) > ash_sev_parse(ic->worst_severity))) {
                snprintf(ic->worst_severity, sizeof(ic->worst_severity), "%s",
                         ash_sev_canonical(ash_sev_parse(sev)));
            }
            strncpy(ic->last_sig, sig, sizeof(ic->last_sig) - 1);
            int kc = ids_killchain_for_sig(sig);
            if (kc > ic->killchain) ic->killchain = kc;
            if (ts < ic->first_seen) ic->first_seen = ts;
            if (ts > ic->last_seen)  ic->last_seen = ts;
            return;
        }
    }
    IdsIncidentInt *ic = NULL;
    if (g_incident_count < IDS_MAX_INCIDENTS) {
        ic = &g_incidents[g_incident_count++];
    } else {
        /* Evict first expired (>600s) incident, or else oldest last_seen */
        int victim_i = 0;
        for (int i = 0; i < IDS_MAX_INCIDENTS; i++) {
            if (ts - g_incidents[i].last_seen > 600) { victim_i = i; break; }
            const IdsIncidentInt *a = &g_incidents[i], *b = &g_incidents[victim_i];
            if (a->last_seen < b->last_seen || (a->last_seen == b->last_seen && a->order < b->order)) victim_i = i;
        }
        ic = &g_incidents[victim_i];
    }
    memset(ic, 0, sizeof(*ic));
    ic->attacker = att;
    ic->victim = vic;
    ic->alert_count = 1;
    ic->flags = ids_sig_flags(sig);
    ic->killchain = ids_killchain_for_sig(sig);
    ic->max_score = score;
    if (sev) snprintf(ic->worst_severity, sizeof(ic->worst_severity), "%s",
                      ash_sev_canonical(ash_sev_parse(sev)));
    strncpy(ic->last_sig, sig, sizeof(ic->last_sig) - 1);
    ic->first_seen = ic->last_seen = ts;
    ic->order = ++g_incident_order;
}

static void ids_incident_update(uint32_t att, uint32_t vic, const char *sig,
                                const char *sev, double score) {
    ids_incident_update_at(att, vic, sig, sev, score, time(NULL));
}

/* En son gorulen once (snapshot siralama) */
static int ids_incident_cmp_last(const void *a, const void *b) {
    const IdsIncident *ia = (const IdsIncident *)a;
    const IdsIncident *ib = (const IdsIncident *)b;
    if (ia->last_seen != ib->last_seen)
        return ia->last_seen > ib->last_seen ? -1 : 1;
    return ia->order > ib->order ? -1 : ia->order < ib->order;
}

int ids_get_incidents_snapshot(IdsIncident *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    IdsIncident *all = calloc(IDS_MAX_INCIDENTS, sizeof(*all));
    if (!all) return 0;
    ids_lock();
    int n = 0;
    for (int k = 0; k < g_incident_count; k++) {
        IdsIncidentInt *ic = &g_incidents[k];
        if (ids_incident_dismissed(ic)) continue;
        IdsIncident *o = &all[n++];
        ids_ip_to_str(ic->attacker, o->attacker_ip, sizeof(o->attacker_ip));
        ids_ip_to_str(ic->victim, o->victim_ip, sizeof(o->victim_ip));
        o->alert_count = ic->alert_count;
        o->flags = ic->flags;
        o->killchain = ic->killchain;
        snprintf(o->worst_severity, sizeof(o->worst_severity), "%s", ic->worst_severity);
        o->max_score = ic->max_score;
        snprintf(o->last_sig, sizeof(o->last_sig), "%s", ic->last_sig);
        o->first_seen = ic->first_seen;
        o->last_seen = ic->last_seen;
        o->order = ic->order;
    }
    g_ids.incident_count = (uint32_t)n;
    ids_unlock();
    qsort(all, (size_t)n, sizeof(*all), ids_incident_cmp_last);
    if (n > max_count) n = max_count;
    memcpy(out, all, sizeof(*all) * (size_t)n);
    free(all);
    return n;
}

/* ==================================================================
 *  FAZ 2: GRAPH-BASED ATTACK STORYLINES + 15-TACTIC MITRE ATT&CK MATRIX
 * ================================================================== */

typedef struct {
    const char *id;
    const char *name;
    int         builtin_rules;
} IdsMitreTacticSpec;

/* ATT&CK v19, in the order of the matrix */
enum { TAC_RECON, TAC_RESOURCE, TAC_INITIAL, TAC_EXECUTION, TAC_PERSISTENCE, TAC_PRIVILEGE, TAC_STEALTH, TAC_IMPAIRMENT,
       TAC_CREDENTIAL, TAC_DISCOVERY, TAC_LATERAL, TAC_COLLECTION, TAC_C2, TAC_EXFIL, TAC_IMPACT };

static const IdsMitreTacticSpec k_mitre_tactics[IDS_MITRE_TACTIC_COUNT] = {
    { "TA0043", "Reconnaissance", 1 },
    { "TA0042", "Resource Development", 0 },
    { "TA0001", "Initial Access", 9 },
    { "TA0002", "Execution", 5 },
    { "TA0003", "Persistence", 0 },
    { "TA0004", "Privilege Escalation", 0 },
    { "TA0005", "Stealth", 3 },
    { "TA0112", "Defense Impairment", 1 },
    { "TA0006", "Credential Access", 23 },
    { "TA0007", "Discovery", 11 },
    { "TA0008", "Lateral Movement", 2 },
    { "TA0009", "Collection", 0 },
    { "TA0011", "Command and Control", 15 },
    { "TA0010", "Exfiltration", 2 },
    { "TA0040", "Impact", 6 }
};

const char *ids_mitre_tactic_name(int i) {
    return i >= 0 && i < IDS_MITRE_TACTIC_COUNT ? k_mitre_tactics[i].name : "";
}

static int ids_mitre_tactic_index(const char *tactic) {
    if (!tactic || !tactic[0]) return -1;
    for (int i = 0; i < IDS_MITRE_TACTIC_COUNT; i++) {
        if (strcasecmp(tactic, k_mitre_tactics[i].name) == 0 ||
            strcasecmp(tactic, k_mitre_tactics[i].id) == 0)
            return i;
    }
    static const struct { const char *part; int i; } also[] = {
        {"Recon", TAC_RECON}, {"Resource", TAC_RESOURCE}, {"Initial", TAC_INITIAL}, {"Exec", TAC_EXECUTION}, {"Persist", TAC_PERSISTENCE},
        {"Priv", TAC_PRIVILEGE}, {"Impair", TAC_IMPAIRMENT}, {"Evasion", TAC_STEALTH}, {"Stealth", TAC_STEALTH}, {"Cred", TAC_CREDENTIAL},
        {"Discov", TAC_DISCOVERY}, {"Lateral", TAC_LATERAL}, {"Collect", TAC_COLLECTION}, {"Command", TAC_C2}, {"C2", TAC_C2},
        {"Exfil", TAC_EXFIL}, {"Impact", TAC_IMPACT}};
    for (unsigned i = 0; i < sizeof(also) / sizeof(*also); i++)
        if (strcasestr(tactic, also[i].part)) return also[i].i;
    return -1;
}

static int ids_killchain_for_tactic_or_sig(const char *tactic, const char *sig) {
    switch (ids_mitre_tactic_index(tactic)) {
    case -1: return ids_killchain_for_sig(sig);
    case TAC_RECON: case TAC_DISCOVERY: return 1;
    case TAC_C2: case TAC_EXFIL: case TAC_IMPACT: return 3;
    default: return 2;
    }
}

static int ids_story_valid_ip(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "::") == 0 ||
        strcmp(ip, "255.255.255.255") == 0 || strcmp(ip, "-") == 0)
        return 0;
    return 1;
}

static int ids_story_has_host(const IdsStoryline *st, const char *ip) {
    if (!ids_story_valid_ip(ip)) return 0;
    for (int i = 0; i < st->host_count; i++) {
        if (strcmp(st->hosts[i], ip) == 0) return 1;
    }
    return 0;
}

static void ids_story_add_host(IdsStoryline *st, const char *ip) {
    if (!ids_story_valid_ip(ip)) return;
    if (ids_story_has_host(st, ip)) return;
    if (st->host_count < IDS_STORY_MAX_HOSTS) {
        snprintf(st->hosts[st->host_count++], sizeof(st->hosts[0]), "%.45s", ip);
    } else {
        st->hosts_more = 1;
    }
}

static void ids_story_add_hop(IdsStoryline *st, const IdsStoryHop *hop) {
    /* Deduplicate identical (src, dst, sig) hop by refreshing its timestamp */
    for (int i = st->hop_count - 1; i >= 0; i--) {
        if (strcmp(st->hops[i].src_ip, hop->src_ip) == 0 &&
            strcmp(st->hops[i].dst_ip, hop->dst_ip) == 0 &&
            strcmp(st->hops[i].sig, hop->sig) == 0) {
            if (hop->ts > st->hops[i].ts) st->hops[i].ts = hop->ts;
            if (hop->first_ts < st->hops[i].first_ts) st->hops[i].first_ts = hop->first_ts;
            if (ash_sev_parse(hop->severity) > ash_sev_parse(st->hops[i].severity))
                snprintf(st->hops[i].severity, sizeof(st->hops[i].severity), "%.15s", hop->severity);
            return;
        }
    }
    if (st->hop_count >= IDS_STORY_MAX_HOPS) {
        /* The least serious step goes, the oldest of them first: how it began stays readable. */
        int out = 0;
        for (int i = 1; i < st->hop_count; i++)
            if (ash_sev_parse(st->hops[i].severity) < ash_sev_parse(st->hops[out].severity)) out = i;
        memmove(&st->hops[out], &st->hops[out + 1], sizeof(IdsStoryHop) * (size_t)(st->hop_count - out - 1));
        st->hop_count--;
        st->hops_dropped = 1;
    }
    st->hops[st->hop_count++] = *hop;
}

/* Who is behind it: not simply the source of the first alert, which may be a
 * harmless scan that touched the same devices. Among the sources of serious steps
 * it is the one that no other of them attacked before; several: the most serious. */
static void ids_story_find_root(IdsStoryline *st) {
    static const int weight[] = { 1, 1, 4, 10, 20 };   /* by ash_sev_parse() */
    int serious = 0, best = -1, best_w = 0;
    for (int i = 0; i < st->hop_count; i++)
        if (st->hops[i].src_ip[0] && ash_sev_parse(st->hops[i].severity) >= ASH_SEV_MEDIUM) serious = 1;
    for (int pass = 0; pass < 2 && best < 0; pass++) {   /* 2nd: they attack each other in a circle */
        for (int i = 0; i < st->hop_count; i++) {
            const IdsStoryHop *h = &st->hops[i];
            if (!h->src_ip[0] || (serious && ash_sev_parse(h->severity) < ASH_SEV_MEDIUM)) continue;
            int w = 0, first = 1, hit_before = 0;
            for (int k = 0; k < st->hop_count; k++) {
                const IdsStoryHop *o = &st->hops[k];
                int sev = (int)ash_sev_parse(o->severity);
                int earlier = o->first_ts != h->first_ts ? o->first_ts < h->first_ts : k < i;
                if (strcmp(o->src_ip, h->src_ip) == 0) {
                    if (earlier && !(serious && sev < ASH_SEV_MEDIUM)) first = 0;
                    w += weight[sev < 0 ? 0 : sev > 4 ? 4 : sev];
                } else if (earlier && o->src_ip[0] && sev >= ASH_SEV_HIGH && strcmp(o->dst_ip, h->src_ip) == 0) {
                    hit_before = 1;
                }
            }
            if (!first || (hit_before && pass == 0)) continue;   /* judged at its first step */
            if (w > best_w) { best_w = w; best = i; }
        }
    }
    if (best >= 0) snprintf(st->root_attacker, sizeof(st->root_attacker), "%.45s", st->hops[best].src_ip);
}

static void ids_story_rebuild_narrative(IdsStoryline *st) {
    ids_story_find_root(st);
    int tc = 0;
    char tlist[160] = "";
    size_t off = 0;
    for (int i = 0; i < IDS_MITRE_TACTIC_COUNT; i++) {
        if (st->tactic_mask & (1u << i)) {
            tc++;
            if (off + 8 < sizeof(tlist)) {
                off += (size_t)snprintf(tlist + off, sizeof(tlist) - off, "%s%s",
                                        (tc > 1) ? " -> " : "",
                                        k_mitre_tactics[i].name);
            }
        }
    }
    st->tactic_count = tc;
    if (tlist[0]) {
        snprintf(st->narrative, sizeof(st->narrative),
                 "%s -> %d%s host%s · %d ATT&CK tactic%s (%s)",
                 st->root_attacker[0] ? st->root_attacker : "unknown",
                 st->host_count, st->hosts_more ? "+" : "", st->host_count == 1 ? "" : "s",
                 tc, tc == 1 ? "" : "s", tlist);
    } else {
        snprintf(st->narrative, sizeof(st->narrative),
                 "%s -> %d%s host%s · %u correlated alert%s",
                 st->root_attacker[0] ? st->root_attacker : "unknown",
                 st->host_count, st->hosts_more ? "+" : "", st->host_count == 1 ? "" : "s",
                 (unsigned)st->alert_count, st->alert_count == 1 ? "" : "s");
    }
}

static int ids_host_recently_exploited_locked(const char *host_ip) {
    if (!ids_story_valid_ip(host_ip)) return 0;
    time_t now = ids_now_sec();
    for (int i = 0; i < g_story_count; i++) {
        const IdsStoryline *st = &g_storylines[i];
        if (now - st->last_seen > IDS_STORY_WINDOW_SEC) continue;
        for (int hi = 0; hi < st->hop_count; hi++) {
            const IdsStoryHop *hp = &st->hops[hi];
            if (strcmp(hp->dst_ip, host_ip) != 0) continue;
            /* An attempt that the server refused is LOW. The internet makes thousands a day. */
            if (ash_sev_parse(hp->severity) < ASH_SEV_HIGH) continue;
            int hti = ids_mitre_tactic_index(hp->tactic);
            if (hti == TAC_INITIAL || hti == TAC_EXECUTION) return 1; /* Initial Access or Execution victim */
        }
    }
    return 0;
}

static int ids_is_classic_backdoor_port(uint16_t p) {
    return (p == 4444 || p == 1337 || p == 31337 || p == 9001 ||
            p == 5555 || p == 6666 || p == 7777 || p == 8888 || p == 12345);
}

static void ids_check_post_exploit_backdoor(const IdsPktInfo *pi) {
    if (!pi || !pi->is_tcp || (pi->tcp_flags & 0x12) != 0x12 || pi->src_port == 0) return;
    char host_s[46] = "";
    if (pi->src_ip) ids_ip_to_str(pi->src_ip, host_s, sizeof(host_s));
    if (!host_s[0]) return;

    ids_lock();
    int exploited = ids_host_recently_exploited_locked(host_s);
    ids_unlock();
    if (!exploited) return;

    int is_new_port = 0;
    PortScanResults ps;
    memset(&ps, 0, sizeof(ps));
    if (portscan_get_results(host_s, &ps) && ps.ports && ps.ports_count > 0) {
        int was_open = 0;
        for (int i = 0; i < ps.ports_count; i++) {
            if (ps.ports[i].port == (int)pi->src_port && ps.ports[i].status == PORT_OPEN) {
                was_open = 1;
                break;
            }
        }
        if (!was_open) is_new_port = 1;
        portscan_free_results(&ps);
    } else {
        portscan_free_results(&ps);
        if (ids_is_classic_backdoor_port(pi->src_port)) is_new_port = 1;
    }

    if (is_new_port) {
        char desc[192];
        snprintf(desc, sizeof(desc),
                 "Exploited host %s opened new listening port %u (SYN+ACK) [POST-EXPLOITATION CONFIRMED]",
                 host_s, (unsigned)pi->src_port);
        ids_raise_alert_ev("Post-Exploitation Backdoor Port Opened", "CRITICAL",
                           1.0, pi, desc, IDS_EV_CONCLUSIVE);
    }
}

static int ids_check_post_exploitation_locked(const char *src_ip, const char *tactic,
                                              char *sev_buf, size_t sev_sz,
                                              double *score, uint8_t *conf,
                                              char *desc, size_t desc_sz) {
    if (!ids_story_valid_ip(src_ip) || !tactic || !tactic[0]) return 0;
    int ti = ids_mitre_tactic_index(tactic);
    /* Only trigger when host initiates post-compromise activity: Lateral Movement, C2, Exfil */
    if (ti != TAC_LATERAL && ti != TAC_C2 && ti != TAC_EXFIL) return 0;
    /* Ordinary or doubtful things do not become a break-in because somebody knocked before. */
    if (ash_sev_parse(sev_buf) < ASH_SEV_HIGH || (conf && *conf < 40)) return 0;

    if (ids_host_recently_exploited_locked(src_ip)) {
        snprintf(sev_buf, sev_sz, "CRITICAL");
        *score = (*score <= 1.0) ? 1.0 : 10.0;
        if (conf && *conf < 80) *conf = 80;
        const char *tag = " [POST-EXPLOITATION CONFIRMED]";
        if (!strstr(desc, "POST-EXPLOITATION CONFIRMED") &&
            strlen(desc) + strlen(tag) + 1 < desc_sz) {
            strcat(desc, tag);
        }
        return 1;
    }
    return 0;
}

static void ids_story_sort_hops_chronological(IdsStoryline *st) {
    /* Stable insertion sort by timestamp ascending (<= 16 elements) */
    for (int i = 1; i < st->hop_count; i++) {
        IdsStoryHop key = st->hops[i];
        int j = i - 1;
        while (j >= 0 && st->hops[j].ts > key.ts) {
            st->hops[j + 1] = st->hops[j];
            j--;
        }
        st->hops[j + 1] = key;
    }
}

static int ids_story_is_infra_hub(const char *ip) {
    if (!ip || !ip[0]) return 0;
    if (g_gateway_ip) {
        char gw[46];
        ids_ip_to_str(g_gateway_ip, gw, sizeof(gw));
        if (strcmp(ip, gw) == 0) return 1;
    }
    if (strcmp(ip, "1.1.1.1") == 0 || strcmp(ip, "8.8.8.8") == 0 ||
        strcmp(ip, "8.8.4.4") == 0 || strcmp(ip, "9.9.9.9") == 0)
        return 1;
    return 0;
}

static void ids_storyline_correlate_locked(const char *src_ip, const char *dst_ip,
                                           const char *sig, const char *tactic,
                                           const char *mitre_id, const char *sev,
                                           double score, time_t ts) {
    int valid_src = ids_story_valid_ip(src_ip);
    int valid_dst = ids_story_valid_ip(dst_ip);
    if (!valid_src && !valid_dst) return;
    if (ts <= 0) ts = time(NULL);

    /* Find active storylines (within 30-min window) sharing src_ip or non-hub dst_ip.
     * Avoid collapsing unrelated attacks just because both touch the gateway or public DNS. */
    int match_dst = valid_dst && !ids_story_is_infra_hub(dst_ip);
    int matched[IDS_MAX_STORYLINES];
    int match_n = 0;
    for (int i = 0; i < g_story_count; i++) {
        IdsStoryline *st = &g_storylines[i];
        time_t diff = (ts >= st->last_seen) ? (ts - st->last_seen) : (st->last_seen - ts);
        if (diff > IDS_STORY_WINDOW_SEC) continue;
        if ((valid_src && ids_story_has_host(st, src_ip)) ||
            (match_dst && ids_story_has_host(st, dst_ip))) {
            matched[match_n++] = i;
        }
    }

    int primary_idx = -1;
    if (match_n == 0) {
        if (g_story_count < IDS_MAX_STORYLINES) {
            primary_idx = g_story_count++;
        } else {
            /* Evict first expired storyline, or else oldest last_seen */
            int evict = 0;
            for (int i = 0; i < IDS_MAX_STORYLINES; i++) {
                if (ts - g_storylines[i].last_seen > IDS_STORY_WINDOW_SEC) { evict = i; break; }
                if (g_storylines[i].last_seen < g_storylines[evict].last_seen) evict = i;
            }
            primary_idx = evict;
        }
        IdsStoryline *st = &g_storylines[primary_idx];
        memset(st, 0, sizeof(*st));
        st->story_id = ++g_story_seq;
        snprintf(st->root_attacker, sizeof(st->root_attacker), "%.45s",
                 valid_src ? src_ip : dst_ip);
        st->first_seen = ts;
        st->last_seen  = ts;
    } else {
        primary_idx = matched[0];
        /* Merge any secondary connected components into primary */
        for (int m = match_n - 1; m >= 1; m--) {
            int sec_idx = matched[m];
            IdsStoryline *pri = &g_storylines[primary_idx];
            IdsStoryline *sec = &g_storylines[sec_idx];
            for (int hi = 0; hi < sec->host_count; hi++)
                ids_story_add_host(pri, sec->hosts[hi]);
            for (int pi = 0; pi < sec->hop_count; pi++)
                ids_story_add_hop(pri, &sec->hops[pi]);
            pri->tactic_mask |= sec->tactic_mask;
            pri->alert_count += sec->alert_count;
            if (sec->killchain > pri->killchain) pri->killchain = sec->killchain;
            if (sec->max_score > pri->max_score) pri->max_score = sec->max_score;
            if (ash_sev_parse(sec->worst_severity) > ash_sev_parse(pri->worst_severity))
                snprintf(pri->worst_severity, sizeof(pri->worst_severity), "%.15s", sec->worst_severity);
            if (sec->first_seen < pri->first_seen) pri->first_seen = sec->first_seen;
            pri->hosts_more |= sec->hosts_more;
            pri->hops_dropped |= sec->hops_dropped;
            if (sec->last_seen > pri->last_seen) pri->last_seen = sec->last_seen;
            /* Remove secondary by shifting */
            if (sec_idx + 1 < g_story_count) {
                memmove(&g_storylines[sec_idx], &g_storylines[sec_idx + 1],
                        sizeof(IdsStoryline) * (size_t)(g_story_count - sec_idx - 1));
            }
            g_story_count--;
        }
    }

    IdsStoryline *st = &g_storylines[primary_idx];
    if (valid_src) ids_story_add_host(st, src_ip);
    if (valid_dst) ids_story_add_host(st, dst_ip);

    IdsStoryHop hop;
    memset(&hop, 0, sizeof(hop));
    if (valid_src) snprintf(hop.src_ip, sizeof(hop.src_ip), "%.45s", src_ip);
    if (valid_dst) snprintf(hop.dst_ip, sizeof(hop.dst_ip), "%.45s", dst_ip);
    snprintf(hop.sig, sizeof(hop.sig), "%.63s", sig ? sig : "Alert");
    if (tactic && tactic[0]) snprintf(hop.tactic, sizeof(hop.tactic), "%.31s", tactic);
    if (mitre_id && mitre_id[0]) snprintf(hop.mitre_id, sizeof(hop.mitre_id), "%.15s", mitre_id);
    const char *csev = ash_sev_canonical(ash_sev_parse(sev ? sev : "MEDIUM"));
    snprintf(hop.severity, sizeof(hop.severity), "%.15s", csev);
    hop.ts = hop.first_ts = ts;
    ids_story_add_hop(st, &hop);
    ids_story_sort_hops_chronological(st);

    st->alert_count++;
    int ti = ids_mitre_tactic_index(tactic);
    if (ti >= 0) st->tactic_mask |= (1u << ti);
    int kc = ids_killchain_for_tactic_or_sig(tactic, sig);
    if (kc > st->killchain) st->killchain = kc;
    if (score > st->max_score) st->max_score = score;
    if (!st->worst_severity[0] || ash_sev_parse(csev) > ash_sev_parse(st->worst_severity))
        snprintf(st->worst_severity, sizeof(st->worst_severity), "%.15s", csev);
    if (ts < st->first_seen) st->first_seen = ts;
    if (ts > st->last_seen)  st->last_seen  = ts;

    ids_story_rebuild_narrative(st);
}

/* An alert was marked a false positive, resolved, or deleted: its step no longer belongs to a story. */
static void ids_story_forget_locked(const IdsGuiAlert *a) {
    for (int i = 0; i < g_alert_count; i++) {
        const IdsGuiAlert *o = &g_alert_buf[i];
        if (o->status != IDS_ALERT_STATUS_FALSEPOS &&
            o->status != IDS_ALERT_STATUS_RESOLVED &&
            strcmp(o->sig_name, a->sig_name) == 0 &&
            strcmp(o->src_ip, a->src_ip) == 0 && strcmp(o->dst_ip, a->dst_ip) == 0)
            return;   /* the same step also stands on an alert that is still open */
    }
    for (int s = 0; s < g_story_count; s++) {
        IdsStoryline *st = &g_storylines[s];
        int at = -1;
        for (int i = 0; i < st->hop_count && at < 0; i++)
            if (strncmp(st->hops[i].sig, a->sig_name, sizeof(st->hops[i].sig) - 1) == 0 &&
                strcmp(st->hops[i].src_ip, a->src_ip) == 0 && strcmp(st->hops[i].dst_ip, a->dst_ip) == 0)
                at = i;
        if (at < 0) continue;
        memmove(&st->hops[at], &st->hops[at + 1], sizeof(IdsStoryHop) * (size_t)(st->hop_count - at - 1));
        st->hop_count--;
        if (st->alert_count > 1) st->alert_count--;
        if (st->hop_count == 0) {
            memmove(st, st + 1, sizeof(*st) * (size_t)(g_story_count - s - 1));
            g_story_count--;
            s--;
            continue;
        }
        if (!st->hops_dropped) {   /* every step is still here: the summary follows from them */
            st->host_count = st->hosts_more = st->killchain = 0;
            st->tactic_mask = 0;
            st->worst_severity[0] = '\0';
            for (int i = 0; i < st->hop_count; i++) {
                const IdsStoryHop *h = &st->hops[i];
                ids_story_add_host(st, h->src_ip);
                ids_story_add_host(st, h->dst_ip);
                int ti = ids_mitre_tactic_index(h->tactic), kc = ids_killchain_for_tactic_or_sig(h->tactic, h->sig);
                if (ti >= 0) st->tactic_mask |= (1u << ti);
                if (kc > st->killchain) st->killchain = kc;
                if (!st->worst_severity[0] || ash_sev_parse(h->severity) > ash_sev_parse(st->worst_severity))
                    snprintf(st->worst_severity, sizeof(st->worst_severity), "%s", h->severity);
            }
        }
        ids_story_rebuild_narrative(st);
    }
}

/* The analyst changed the status of one alert. */
static void ids_story_status_changed_locked(const IdsGuiAlert *a, int before) {
    int was = (before == IDS_ALERT_STATUS_FALSEPOS || before == IDS_ALERT_STATUS_RESOLVED);
    int is  = (a->status == IDS_ALERT_STATUS_FALSEPOS || a->status == IDS_ALERT_STATUS_RESOLVED);
    if (was == is || ids_is_context_row(a->sig_name, a->severity)) return;
    if (is) ids_story_forget_locked(a);
    else    ids_storyline_correlate_locked(a->src_ip, a->dst_ip, a->sig_name, a->mitre_tactic, a->mitre_id,
                                           a->severity, a->score, time(NULL));
}

static int ids_storyline_cmp(const void *a, const void *b) {
    const IdsStoryline *sa = (const IdsStoryline *)a;
    const IdsStoryline *sb = (const IdsStoryline *)b;
    if (sb->tactic_count != sa->tactic_count) return sb->tactic_count - sa->tactic_count;
    if (sb->killchain != sa->killchain)       return sb->killchain - sa->killchain;
    if (sb->alert_count != sa->alert_count)   return (sb->alert_count > sa->alert_count) ? 1 : -1;
    if (sb->last_seen != sa->last_seen)       return (sb->last_seen > sa->last_seen) ? 1 : -1;
    return 0;
}

int ids_get_storylines_snapshot(IdsStoryline *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    ids_lock();
    int n = (g_story_count < max_count) ? g_story_count : max_count;
    for (int i = 0; i < n; i++) out[i] = g_storylines[i];
    ids_unlock();
    if (n > 1) qsort(out, (size_t)n, sizeof(IdsStoryline), ids_storyline_cmp);
    return n;
}

int ids_get_mitre_heatmap(IdsMitreTacticCell *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    int n = (max_count < IDS_MITRE_TACTIC_COUNT) ? max_count : IDS_MITRE_TACTIC_COUNT;
    for (int i = 0; i < n; i++) {
        memset(&out[i], 0, sizeof(out[i]));
        snprintf(out[i].id, sizeof(out[i].id), "%.11s", k_mitre_tactics[i].id);
        snprintf(out[i].name, sizeof(out[i].name), "%.31s", k_mitre_tactics[i].name);
        out[i].builtin_rules = k_mitre_tactics[i].builtin_rules;
    }

    /* Count live enabled Suricata rules per tactic (outside g_ids_lock) */
    int total_ext = wardensig_ext_rule_count();
    if (total_ext > 0) {
        WsRuleSummary *batch = (WsRuleSummary *)malloc(sizeof(WsRuleSummary) * 256);
        if (batch) {
            for (int off = 0; off < total_ext; off += 256) {
                int got = wardensig_ext_rule_list(batch, 256, off, NULL, NULL);
                if (got <= 0) break;
                for (int r = 0; r < got; r++) {
                    if (!batch[r].enabled) continue;
                    int ti = ids_mitre_tactic_index(batch[r].mitre_tactic);
                    if (ti < 0) {
                        char tb[32] = "", idb[16] = "";
                        ids_lookup_mitre(batch[r].sig, tb, sizeof(tb), idb, sizeof(idb));
                        ti = ids_mitre_tactic_index(tb);
                    }
                    if (ti >= 0 && ti < n) out[ti].ext_rules++;
                }
            }
            free(batch);
        }
    }

    /* Count open (non-FP, non-resolved) live alerts in WARDEN buffer per tactic */
    ids_lock();
    for (int i = 0; i < g_alert_count; i++) {
        const IdsGuiAlert *al = &g_alert_buf[i];
        if (al->status == IDS_ALERT_STATUS_FALSEPOS ||
            al->status == IDS_ALERT_STATUS_RESOLVED) continue;
        int ti = ids_mitre_tactic_index(al->mitre_tactic);
        if (ti < 0) {
            char tb[32] = "", idb[16] = "";
            ids_lookup_mitre(al->sig_name, tb, sizeof(tb), idb, sizeof(idb));
            ti = ids_mitre_tactic_index(tb);
        }
        if (ti >= 0 && ti < n) {
            out[ti].alert_count++;
            int sv = ash_sev_parse(al->severity);
            if (sv >= ASH_SEV_HIGH) out[ti].crit_count++;
        }
    }
    ids_unlock();

    for (int i = 0; i < n; i++) {
        int tot = out[i].builtin_rules + out[i].ext_rules;
        if (tot >= 3)      snprintf(out[i].coverage, sizeof(out[i].coverage), "STRONG");
        else if (tot >= 1) snprintf(out[i].coverage, sizeof(out[i].coverage), "PARTIAL");
        else               snprintf(out[i].coverage, sizeof(out[i].coverage), "BLIND_SPOT");
    }
    return n;
}

/* Only people come here (the API). Another status than "false alarm" takes the verdict back. */
static void ids_verdict_given(const IdsGuiAlert *a, int status) {
    char who[46];
    ids_who(a->src_ip, who);
    if (status == IDS_ALERT_STATUS_FALSEPOS) verdicts_learn(a->sig_name, who, (int)ash_sev_parse(a->severity));
    else verdicts_forget(a->sig_name, who);
}

/* Uyari triyaji: durum guncelle (index/durum gecersizse 0) */
int ids_set_alert_status(int index, int status) {
    ids_writer_flush();
    if (status < IDS_ALERT_STATUS_NEW || status > IDS_ALERT_STATUS_RESOLVED)
        return 0;
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    if (index >= 0 && index < g_alert_count) {
        int before = g_alert_buf[index].status;
        g_alert_buf[index].status = status;
        cp = g_alert_buf[index];
        ids_story_status_changed_locked(&cp, before);
        if (status == IDS_ALERT_STATUS_RESOLVED)
            ids_raised_forget_locked(cp.sig_name, cp.src_ip);
        g_alert_revision++;
        ok = 1;
    }
    ids_unlock();
    if (ok) {
        if (storage_is_ready()) {
            if (cp.db_id > 0)
                storage_update_alert_triage_by_id(cp.db_id, cp.status, cp.note);
            else
                storage_update_alert_triage_ex(cp.sig_name, cp.src_ip, cp.dst_ip, cp.status, cp.note);
        }
        ids_verdict_given(&cp, status);
        if (status == IDS_ALERT_STATUS_FALSEPOS)
            aegis_on_alert_falsepos(cp.alert_seq);
    }
    return ok;
}

/* Uyari triyaji: analist notu yaz */
int ids_set_alert_note(int index, const char *note) {
    ids_writer_flush();
    if (!note) return 0;
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    if (index >= 0 && index < g_alert_count) {
        snprintf(g_alert_buf[index].note, sizeof(g_alert_buf[index].note), "%s", note);
        cp = g_alert_buf[index];
        g_alert_revision++;
        ok = 1;
    }
    ids_unlock();
    if (ok && storage_is_ready()) {
        if (cp.db_id > 0)
            storage_update_alert_triage_by_id(cp.db_id, cp.status, cp.note);
        else
            storage_update_alert_triage_ex(cp.sig_name, cp.src_ip, cp.dst_ip, cp.status, cp.note);
    }
    return ok;
}

int ids_set_alert_status_by_seq(uint64_t seq, int status) {
    ids_writer_flush();
    if (seq == 0 || status < IDS_ALERT_STATUS_NEW || status > IDS_ALERT_STATUS_RESOLVED)
        return 0;
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    for (int i = g_alert_count - 1; i >= 0; i--) {
        if (g_alert_buf[i].alert_seq == seq) {
            int before = g_alert_buf[i].status;
            g_alert_buf[i].status = status;
            cp = g_alert_buf[i];
            ids_story_status_changed_locked(&cp, before);
            if (status == IDS_ALERT_STATUS_RESOLVED)
                ids_raised_forget_locked(cp.sig_name, cp.src_ip);
            g_alert_revision++;
            ok = 1;
            break;
        }
    }
    ids_unlock();
    if (ok) {
        if (storage_is_ready()) {
            if (cp.db_id > 0)
                storage_update_alert_triage_by_id(cp.db_id, cp.status, cp.note);
            else
                storage_update_alert_triage_ex(cp.sig_name, cp.src_ip, cp.dst_ip, cp.status, cp.note);
        }
        ids_verdict_given(&cp, status);
        if (status == IDS_ALERT_STATUS_FALSEPOS)
            aegis_on_alert_falsepos(cp.alert_seq);
    }
    return ok;
}

int ids_set_alert_note_by_seq(uint64_t seq, const char *note) {
    ids_writer_flush();
    if (seq == 0 || !note) return 0;
    int ok = 0;
    IdsGuiAlert cp;
    memset(&cp, 0, sizeof(cp));
    ids_lock();
    for (int i = g_alert_count - 1; i >= 0; i--) {
        if (g_alert_buf[i].alert_seq == seq) {
            snprintf(g_alert_buf[i].note, sizeof(g_alert_buf[i].note), "%s", note);
            cp = g_alert_buf[i];
            g_alert_revision++;
            ok = 1;
            break;
        }
    }
    ids_unlock();
    if (ok && storage_is_ready()) {
        if (cp.db_id > 0)
            storage_update_alert_triage_by_id(cp.db_id, cp.status, cp.note);
        else
            storage_update_alert_triage_ex(cp.sig_name, cp.src_ip, cp.dst_ip, cp.status, cp.note);
    }
    return ok;
}

/* One caller at a time: the trusted addresses of a router are read from the disk first. */
static pthread_mutex_t g_gw_ctx_mu = PTHREAD_MUTEX_INITIALIZER;

static int ids_parse_mac(const char *s, uint8_t out[6]) {
    unsigned b[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)b[i];
    return !ids_mac_zero(out);
}

static uint32_t ids_parse_ip4(const char *s) {
    unsigned a, b, c, d;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    return (a & 255) << 24 | (b & 255) << 16 | (c & 255) << 8 | (d & 255);
}

static void ids_mac_text(const uint8_t m[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int ids_gw_keeps(void) {
    return !g_ids_sandbox_mode && !demo_is_active() && storage_is_ready();
}

/* "aa:bb:..,cc:dd:.." of this router as an administrator left it */
static int ids_gw_load(const char *ip, uint8_t mac[GW_TRUST_MAX][6]) {
    StorageState st;
    int n = 0;
    if (!ip[0] || !ids_gw_keeps() || storage_state_load("gateway_mac", ip, &st, 1) != 1) return 0;
    for (const char *p = st.val; p && *p && n < GW_TRUST_MAX; p = strchr(p, ',') ? strchr(p, ',') + 1 : NULL)
        if (ids_parse_mac(p, mac[n])) n++;
    return n;
}

static void ids_gw_save(const char *ip, const uint8_t mac[GW_TRUST_MAX][6], int n) {
    char val[GW_TRUST_MAX * 18 + 1] = "", one[18];
    if (!ip[0] || !ids_gw_keeps()) return;
    for (int i = 0; i < n; i++) {
        ids_mac_text(mac[i], one);
        snprintf(val + strlen(val), sizeof(val) - strlen(val), "%s%s", i ? "," : "", one);
    }
    storage_state_put("gateway_mac", ip, val);
}

static void ids_gw_add_locked(const uint8_t mac[6]) {
    if (ids_gw_known(mac)) return;
    if (g_gw_trust.n == GW_TRUST_MAX)      /* the oldest goes */
        memmove(g_gw_trust.mac[0], g_gw_trust.mac[1], (size_t)(--g_gw_trust.n) * 6);
    memcpy(g_gw_trust.mac[g_gw_trust.n++], mac, 6);
    ids_macs_publish();
}

static void ids_gw_report(uint32_t gw, const uint8_t now[6], const uint8_t before[6], int adopted) {
    char desc[256], a[18], b[18], ip[46];
    ids_mac_text(now, a);
    ids_mac_text(before, b);
    ids_ip_to_str(gw, ip, sizeof(ip));
    snprintf(desc, sizeof(desc),
             adopted ? "Router %s has MAC %s, last time %s: a new router, another network or an ARP attack"
                     : "Router %s is suddenly at %s, trusted is %s: a new router or an ARP attack",
             ip, a, b);
    IdsPktInfo pi;
    memset(&pi, 0, sizeof(pi));
    pi.is_arp = 1;
    pi.arp_opcode = 2;
    memcpy(pi.src_mac, now, 6);
    memcpy(pi.arp_sender_mac, now, 6);
    uint32_t who = ids_binding_find_ip_by_mac(now, gw);
    pi.arp_sender_ip = who != gw && who != g_local_ip ? who : 0;      /* never the router itself */
    pi.arp_target_ip = gw;
    ids_raise_alert_ev("Gateway MAC Address Changed", "HIGH", SCORE_YUKSEK, &pi, desc, IDS_EV_CONCLUSIVE);
}

void ids_set_mac_context(const char *local_mac, const char *gateway_mac,
                         const char *gateway_ip, const char *local_ip) {
    uint8_t gm[6], lm[6], saved[GW_TRUST_MAX][6], before[6] = {0};
    int have_gm = ids_parse_mac(gateway_mac, gm), have_lm = ids_parse_mac(local_mac, lm);
    uint32_t gip = ids_parse_ip4(gateway_ip), lip = ids_parse_ip4(local_ip);
    /* This computer is not its own router: that is our own redirection, looked at from behind. */
    if (have_gm && have_lm && memcmp(gm, lm, 6) == 0) have_gm = 0;
    char gw_id[24] = "", key[46] = "";
    int report = 0, save = 0, saved_n = 0;

    pthread_mutex_lock(&g_gw_ctx_mu);
    ids_lock();
    if (!gip) gip = g_gateway_ip;
    int other_router = gip != g_gateway_ip || !g_gateway_mac_valid;
    ids_unlock();
    if (gip) ids_ip_to_str(gip, key, sizeof(key));
    if (other_router && have_gm) saved_n = ids_gw_load(key, saved);

    ids_lock();
    if (have_gm && g_ids_sandbox_mode) {
        memcpy(g_gateway_mac, gm, 6);
        g_gateway_mac_valid = 1;
    } else if (have_gm) {
        /* With a new address of our own this is another network, or the same one after a pause. */
        int fresh = other_router || (lip && g_local_ip && lip != g_local_ip);
        if (other_router) {
            memset(&g_gw_trust, 0, sizeof(g_gw_trust));
            memcpy(g_gw_trust.mac, saved, (size_t)saved_n * 6);
            g_gw_trust.n = saved_n;
            ids_macs_publish();
        }
        if (!g_gw_trust.n) {
            ids_gw_add_locked(gm);      /* the first time: there is nothing to compare with */
            save = 1;
        }
        if (ids_gw_known(gm)) {
            memcpy(g_gateway_mac, gm, 6);
            g_gateway_mac_valid = 1;
            g_gw_trust.state = IDS_GW_OK;
        } else if (g_gw_trust.has_refused && memcmp(g_gw_trust.refused, gm, 6) == 0) {
            /* decided: an attack. The alerts go on, the question does not. */
        } else if (g_gw_trust.state == IDS_GW_OK || memcmp(g_gw_trust.asked, gm, 6) != 0) {
            memcpy(before, g_gw_trust.mac[g_gw_trust.n - 1], 6);
            if (g_gateway_mac_valid && !fresh) memcpy(before, g_gateway_mac, 6);
            memcpy(g_gw_trust.asked, gm, 6);
            g_gw_trust.since = ids_now_sec();
            g_gw_trust.state = fresh ? IDS_GW_ADOPTED : IDS_GW_CHANGED;
            if (fresh) memcpy(g_gateway_mac, gm, 6);
            g_gateway_mac_valid = 1;
            report = 1;
        }
    }
    if (have_lm) memcpy(g_local_mac, lm, 6);
    ids_macs_publish();
    if (gip) g_gateway_ip = gip;
    if (lip) g_local_ip = lip;
    if (g_gateway_mac_valid && !g_ids_sandbox_mode) ids_mac_text(g_gateway_mac, gw_id);

    /* Kapsam: acikca CIDR verilmediyse yerel IP'den sinifli agi turet.
     * Boylece LAN tespiti 'Aga Tara' sonucuna bagimli kalmaz; izleme
     * baslar baslamaz dogru alt ag kapsami hazirdir. */
    if (!g_net_range_set && g_local_ip) {
        uint8_t a = (uint8_t)(g_local_ip >> 24);
        uint8_t b2 = (uint8_t)(g_local_ip >> 16);
        uint32_t bits = 24;
        if (a == 10) bits = 8;
        else if (a == 172 && b2 >= 16 && b2 <= 31) bits = 12;
        else if (a == 192 && b2 == 168) bits = 16;
        const uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - bits));
        net_put(g_local_ip & mask, mask);
        g_net_range_set = 1;
    }

    /* Binding map'ine guvenilir taban kayitlarini ekle */
    if (g_bindings) {
        if (g_gateway_mac_valid) ids_binding_seed(g_gateway_ip, g_gateway_mac);
        ids_binding_seed(g_local_ip, g_local_mac);
    }
    int adopted = g_gw_trust.state == IDS_GW_ADOPTED;
    ids_unlock();

    if (gw_id[0] && storage_is_ready()) storage_set_network_id(gw_id);
    if (save) {
        uint8_t first[GW_TRUST_MAX][6] = {{0}};
        memcpy(first[0], gm, 6);
        ids_gw_save(key, first, 1);
    }
    if (report) ids_gw_report(gip, gm, before, adopted);
    pthread_mutex_unlock(&g_gw_ctx_mu);
}

void ids_get_gateway_state(IdsGatewayState *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    ids_lock();
    out->state = g_gw_trust.state;
    out->since = g_gw_trust.since;
    if (g_gateway_ip) ids_ip_to_str(g_gateway_ip, out->ip, sizeof(out->ip));
    if (g_gateway_mac_valid) ids_mac_text(g_gateway_mac, out->mac);
    if (g_gw_trust.n) ids_mac_text(g_gw_trust.mac[g_gw_trust.n - 1], out->trusted_mac);
    if (out->state != IDS_GW_OK) ids_mac_text(g_gw_trust.asked, out->new_mac);
    ids_unlock();
}

int ids_gateway_decide(const char *mac, int is_router) {
    uint8_t m[6], all[GW_TRUST_MAX][6];
    char key[46] = "";
    int rc = -1, n = 0;
    if (!ids_parse_mac(mac, m)) return -1;
    pthread_mutex_lock(&g_gw_ctx_mu);
    ids_lock();
    if (g_gw_trust.state != IDS_GW_OK && memcmp(g_gw_trust.asked, m, 6) == 0) {
        rc = 0;
        if (is_router) {
            ids_gw_add_locked(m);
            memcpy(g_gateway_mac, m, 6);
            g_gw_trust.has_refused = 0;
        } else {
            memcpy(g_gw_trust.refused, m, 6);
            g_gw_trust.has_refused = 1;
            memcpy(g_gateway_mac, g_gw_trust.mac[g_gw_trust.n - 1], 6);
        }
        ids_macs_publish();
        g_gw_trust.state = IDS_GW_OK;
        n = g_gw_trust.n;
        memcpy(all, g_gw_trust.mac, sizeof(all));
        if (g_gateway_ip) ids_ip_to_str(g_gateway_ip, key, sizeof(key));
        if (g_bindings) ids_binding_seed(g_gateway_ip, g_gateway_mac);
    }
    ids_unlock();
    if (rc == 0 && is_router) ids_gw_save(key, all, n);
    pthread_mutex_unlock(&g_gw_ctx_mu);
    return rc;
}

/* ========== Demo modu tohumlama ========== */
static uint32_t ids_demo_parse_ip(const char *ip) {
    return devaddr_parse(ip);
}

void ids_demo_seed_alert(const IdsGuiAlert *a) {
    if (!a) return;
    ids_lock();
    if (g_alert_count < IDS_MAX_GUI_ALERTS) {
        IdsGuiAlert *dst = &g_alert_buf[g_alert_count++];
        *dst = *a;
        if (!dst->alert_seq) dst->alert_seq = ++g_alert_seq;
        if (dst->direction == IDS_DIR_UNKNOWN)
            dst->direction = ids_classify_direction_str(dst->src_ip, dst->dst_ip);
        if (!dst->mitre_id[0])
            ids_lookup_mitre(dst->sig_name, dst->mitre_tactic, sizeof(dst->mitre_tactic),
                             dst->mitre_id, sizeof(dst->mitre_id));
        if (!dst->sensor_id[0])
            snprintf(dst->sensor_id, sizeof(dst->sensor_id), "local");
        if (dst->status != IDS_ALERT_STATUS_FALSEPOS)
            ids_storyline_correlate_locked(dst->src_ip, dst->dst_ip, dst->sig_name,
                                           dst->mitre_tactic, dst->mitre_id,
                                           dst->severity, dst->score, time(NULL));
    }
    ids_unlock();
}

void ids_demo_seed_host(const char *ip, const char *hostname,
                        uint32_t attack_score, uint32_t victim_score,
                        uint64_t sent_pkts, uint64_t recv_pkts,
                        uint32_t flows_as_src, uint32_t flows_as_dst,
                        uint32_t unique_target_ips, uint32_t unique_target_ports,
                        uint32_t flags) {
    uint32_t raw = ids_demo_parse_ip(ip);
    if (!raw) return;
    ids_lock();
    IdsHost *h = ids_host_get_or_create(raw);
    if (h) {
        h->sent_pkts = sent_pkts;
        h->recv_pkts = recv_pkts;
        h->flows_as_src = flows_as_src;
        h->flows_as_dst = flows_as_dst;
        h->unique_target_ips = unique_target_ips;
        h->unique_target_ports = unique_target_ports;
        h->attack_score = attack_score;
        h->victim_score = victim_score;
        h->flags = flags;
        if (hostname) strncpy(h->hostname, hostname, sizeof(h->hostname) - 1);
        h->last_seen = time(NULL);
        h->active = 1;
        if (sent_pkts + recv_pkts) ids_seen_slot(raw, 1)->last = h->last_seen;
    }
    ids_unlock();
}

void ids_demo_seed_flow(const char *src_ip, const char *dst_ip,
                        uint16_t src_port, uint16_t dst_port,
                        uint8_t proto, uint64_t pkt_count, uint64_t byte_count) {
    uint32_t s = ids_demo_parse_ip(src_ip);
    uint32_t d = ids_demo_parse_ip(dst_ip);
    if (!s || !d) return;
    ids_lock();
    if (!g_flows) { ids_unlock(); return; }
    int created;
    IdsFlowRepItem evicted_flow;
    int has_evicted = 0;
    IdsFlow *f = ids_flow_get(s, d, src_port, dst_port, proto, &created,
                              &evicted_flow, &has_evicted);
    f->pkt_count = pkt_count;
    f->byte_count = byte_count;
    f->first_seen = time(NULL) - 180;
    f->last_seen = time(NULL);
    ids_unlock();
    if (has_evicted) ids_flow_report_dispatch(&evicted_flow);
}

void ids_demo_seed_incident(const char *attacker_ip, const char *victim_ip,
                            uint32_t alert_count, uint32_t flags, int killchain,
                            const char *worst_severity, double max_score,
                            const char *last_sig, time_t first_seen, time_t last_seen) {
    uint32_t att = ids_demo_parse_ip(attacker_ip);
    uint32_t vic = ids_demo_parse_ip(victim_ip);
    if (!att || !vic) return;
    ids_lock();
    if (g_incident_count < IDS_MAX_INCIDENTS) {
        IdsIncidentInt *ic = &g_incidents[g_incident_count++];
        memset(ic, 0, sizeof(*ic));
        ic->attacker = att;
        ic->victim = vic;
        ic->alert_count = alert_count;
        ic->flags = flags;
        ic->killchain = killchain;
        if (worst_severity) strncpy(ic->worst_severity, worst_severity, sizeof(ic->worst_severity) - 1);
        ic->max_score = max_score;
        if (last_sig) strncpy(ic->last_sig, last_sig, sizeof(ic->last_sig) - 1);
        ic->first_seen = first_seen;
        ic->last_seen = last_seen;
        ic->order = ++g_incident_order;
        g_ids.incident_count = (uint32_t)g_incident_count;
    }
    ids_unlock();
}

void ids_get_state(IdsAgent *out) {
    ids_lock();
    *out = g_ids;
    ids_unlock();
}

void ids_demo_count_packet(void) {
    ids_lock();
    g_ids.total_pkts_processed++;
    ids_unlock();
}

void ids_demo_set_stats(uint64_t pkts, uint64_t alerts, int trackers,
                        uint32_t active_flows, uint32_t host_count,
                        uint64_t suppressed_fps) {
    ids_lock();
    g_ids.running = 1;
    g_ids.total_pkts_processed = pkts;
    g_ids.total_alerts = alerts;
    g_ids.active_trackers = trackers;
    g_ids.active_flows = active_flows;
    g_ids.host_count = host_count;
    g_ids.suppressed_fps = suppressed_fps;
    ids_unlock();
}

int ids_restore_from_storage(int days_back) {
    if (!storage_is_ready()) return 0;
    ids_infra_load();
    StorageAlertRecord *recs = (StorageAlertRecord *)calloc(IDS_MAX_GUI_ALERTS, sizeof(StorageAlertRecord));
    if (!recs) return 0;
    char net_id[64] = "";
    storage_get_network_id(net_id, sizeof(net_id));
    int n = 0;
    if (net_id[0]) {
        StorageState prev_gw;
        int has_prev = storage_state_load("network", "last_gateway_mac", &prev_gw, 1);
        int include_untagged = (!has_prev || strcasecmp(prev_gw.val, net_id) == 0);
        n = storage_load_alerts_for_network(days_back > 0 ? days_back : 30, NULL,
                                            net_id, include_untagged, recs, IDS_MAX_GUI_ALERTS);
    } else {
        n = storage_load_alerts(days_back > 0 ? days_back : 30, NULL, recs, IDS_MAX_GUI_ALERTS);
    }
    if (n <= 0) { free(recs); return 0; }

    /* Insert oldest -> newest so WARDEN's chronological buffer preserves order */
    time_t now_ts = time(NULL);
    struct tm now_tm;
    localtime_r(&now_ts, &now_tm);

    char own_ip_s[46] = "";
    long long *stale_self_ids = (long long *)calloc((size_t)n, sizeof(long long));
    int stale_self_n = 0;

    ids_lock();
    if (g_local_ip) ids_ip_to_str(g_local_ip, own_ip_s, sizeof(own_ip_s));
    int added = 0;
    for (int i = n - 1; i >= 0; i--) {
        if (g_alert_count >= IDS_MAX_ALERTS) break;
        /* Purge stale self-originated L2/ARP/Broadcast scan artifacts that could only
         * come from a prior startup before local MAC/IP context was populated. */
        if (own_ip_s[0] && strcmp(recs[i].src_ip, own_ip_s) == 0 &&
            (strcmp(recs[i].sig_name, "Broadcast Storm") == 0 ||
             strcmp(recs[i].sig_name, "ARP Network Discovery Scan") == 0 ||
             strcmp(recs[i].sig_name, "Slow ARP Network Scan") == 0 ||
             strcmp(recs[i].sig_name, "ARP Spoof / MITM Attack") == 0 ||
             strcmp(recs[i].sig_name, "ARP IP Conflict (Spoof)") == 0 ||
             strcmp(recs[i].sig_name, "IPv6 Neighbor Discovery Scan") == 0)) {
            if (stale_self_ids && recs[i].id > 0) stale_self_ids[stale_self_n++] = recs[i].id;
            continue;
        }
        IdsGuiAlert *dst = &g_alert_buf[g_alert_count++];
        memset(dst, 0, sizeof(*dst));
        dst->alert_seq = ++g_alert_seq;
        dst->db_id = recs[i].id;
        dst->last_at = (time_t)recs[i].ts;
        snprintf(dst->sig_name, sizeof(dst->sig_name), "%.63s", recs[i].sig_name);
        snprintf(dst->src_ip, sizeof(dst->src_ip), "%.45s", recs[i].src_ip);
        snprintf(dst->dst_ip, sizeof(dst->dst_ip), "%.45s", recs[i].dst_ip);
        dst->src_port = (uint16_t)recs[i].src_port;
        dst->dst_port = (uint16_t)recs[i].dst_port;
        struct tm tmv;
        if (recs[i].ts > 0 && localtime_r(&recs[i].ts, &tmv)) {
            if (tmv.tm_year == now_tm.tm_year && tmv.tm_yday == now_tm.tm_yday)
                snprintf(dst->timestamp, sizeof(dst->timestamp), "%02d:%02d:%02d",
                         tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
            else
                snprintf(dst->timestamp, sizeof(dst->timestamp), "%02d-%02d %02d:%02d",
                         tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min);
        } else {
            snprintf(dst->timestamp, sizeof(dst->timestamp), "--:--:--");
        }
        dst->score = recs[i].score;
        snprintf(dst->severity, sizeof(dst->severity), "%.15s",
                 ash_sev_canonical(ash_sev_parse(recs[i].severity)));
        snprintf(dst->description, sizeof(dst->description), "%.127s", recs[i].description);
        dst->status = recs[i].status;
        snprintf(dst->note, sizeof(dst->note), "%.255s", recs[i].analyst_note);
        dst->confidence = (uint8_t)(recs[i].confidence < 0 ? 0 : (recs[i].confidence > 100 ? 100 : recs[i].confidence));
        dst->direction = (uint8_t)(recs[i].direction > 0 ? recs[i].direction
                                                         : ids_classify_direction_str(dst->src_ip, dst->dst_ip));
        if (recs[i].mitre_id[0]) {
            snprintf(dst->mitre_tactic, sizeof(dst->mitre_tactic), "%.31s", recs[i].mitre_tactic);
            snprintf(dst->mitre_id, sizeof(dst->mitre_id), "%.15s", recs[i].mitre_id);
            ids_mitre_current(dst->sig_name, dst->mitre_tactic, sizeof(dst->mitre_tactic), dst->mitre_id, sizeof(dst->mitre_id));
        } else {
            ids_lookup_mitre(dst->sig_name, dst->mitre_tactic, sizeof(dst->mitre_tactic),
                             dst->mitre_id, sizeof(dst->mitre_id));
        }
        snprintf(dst->sensor_id, sizeof(dst->sensor_id), "%.31s",
                 recs[i].sensor_id[0] ? recs[i].sensor_id : "local");
        snprintf(dst->process_name, sizeof(dst->process_name), "%.63s", recs[i].process_name);
        dst->process_pid = (uint32_t)(recs[i].process_pid > 0 ? recs[i].process_pid : 0);
        snprintf(dst->username, sizeof(dst->username), "%.31s", recs[i].username);
        snprintf(dst->evidence_pcap, sizeof(dst->evidence_pcap), "%.127s", recs[i].evidence_pcap);

        /* Rebuild Threat Map & Correlated Incidents for restored open (non-FP, non-resolved) alerts */
        if (dst->status != IDS_ALERT_STATUS_FALSEPOS &&
            dst->status != IDS_ALERT_STATUS_RESOLVED &&
            !ids_is_context_row(dst->sig_name, dst->severity)) {
            uint32_t sip = ids_demo_parse_ip(dst->src_ip);
            uint32_t dip = ids_demo_parse_ip(dst->dst_ip);
            uint32_t pts = (uint32_t)(dst->score * 100.0);
            if (pts < 15) pts = 15;
            if (pts > 100) pts = 100;
            uint32_t flg = ids_sig_flags(dst->sig_name);
            time_t rec_ts = (recs[i].ts > 0) ? recs[i].ts : now_ts;
            if (sip) {
                IdsHost *sh = ids_host_get_or_create(sip);
                if (sh) {
                    if (pts > sh->attack_score) sh->attack_score = pts;
                    sh->flags |= flg;
                    if (rec_ts > sh->last_seen) sh->last_seen = rec_ts;
                }
            }
            if (dip && dip != sip) {
                IdsHost *dh = ids_host_get_or_create(dip);
                if (dh) {
                    uint32_t vpts = pts > 10 ? pts - 10 : pts;
                    if (vpts > dh->victim_score) dh->victim_score = vpts;
                    if (rec_ts > dh->last_seen) dh->last_seen = rec_ts;
                }
            }
            if (sip && dip) {
                ids_incident_update_at(sip, dip, dst->sig_name, dst->severity, dst->score, rec_ts);
            }
            ids_storyline_correlate_locked(dst->src_ip, dst->dst_ip, dst->sig_name,
                                           dst->mitre_tactic, dst->mitre_id,
                                           dst->severity, dst->score, rec_ts);
        }
        added++;
    }
    if (added > 0) {
        g_ids.total_alerts += (uint64_t)added;
        g_restored_max_seq = g_alert_seq;
        g_alert_revision++;
    }
    ids_unlock();
    if (stale_self_ids) {
        for (int i = 0; i < stale_self_n; i++)
            storage_delete_alert_by_id(stale_self_ids[i]);
        free(stale_self_ids);
    }
    free(recs);
    return added;
}

int ids_attach_evidence(uint64_t alert_seq, const char *pcap_path) {
    ids_writer_flush();
    if (!alert_seq || !pcap_path || !pcap_path[0]) return -1;
    char sig[64] = {0}, src[46] = {0}, dst[46] = {0};
    long long db_id = 0;
    int found = 0;
    ids_lock();
    for (int i = g_alert_count - 1; i >= 0; i--) {
        if (g_alert_buf[i].alert_seq == alert_seq) {
            snprintf(g_alert_buf[i].evidence_pcap, sizeof(g_alert_buf[i].evidence_pcap),
                     "%.127s", pcap_path);
            snprintf(sig, sizeof(sig), "%s", g_alert_buf[i].sig_name);
            snprintf(src, sizeof(src), "%s", g_alert_buf[i].src_ip);
            snprintf(dst, sizeof(dst), "%s", g_alert_buf[i].dst_ip);
            db_id = g_alert_buf[i].db_id;
            g_alert_revision++;
            found = 1;
            break;
        }
    }
    ids_unlock();
    if (found && storage_is_ready()) {
        if (db_id > 0) storage_update_alert_evidence_by_id(db_id, pcap_path);
        else storage_update_alert_evidence(sig, src, dst, pcap_path);
    }
    return found ? 0 : -1;
}

/* ---------------- periodic connections: timing + evidence ---------------- */

/* One finding, three levels (index 1..3 = LOW, MEDIUM, HIGH). */
typedef struct { const char *sig, *sev; double score; uint8_t conf; } IdsLevel;

static const IdsLevel k_beacon_level[] = {
    [IDS_BEACON_TIMING]     = { "Beaconing (Unconfirmed)",          "LOW",    SCORE_DUSUK,  30 },
    [IDS_BEACON_SUSPICIOUS] = { "Beaconing (Suspicious)",           "MEDIUM", SCORE_ORTA,   55 },
    [IDS_BEACON_C2]         = { "C2 Beaconing (Periodic Callback)", "HIGH",   SCORE_YUKSEK, 90 },
};
#define IDS_BEACON_CORROBORATE_SEC 86400

static int ids_sig_weak_corroboration(const char *sig) {
    if (!sig) return 1;
    return (strstr(sig, "Local-Origin Port Scan") != NULL ||
            strstr(sig, "ARP Network Discovery Scan") != NULL ||
            strstr(sig, "Fast-Flux") != NULL ||
            strstr(sig, "Rare Outbound Fingerprint") != NULL ||
            strstr(sig, "mDNS Poisoning") != NULL ||
            strstr(sig, "TCP Segment Overlap") != NULL);
}

/* Another serious alert caused by this device, not dismissed by the analyst.
 * Being scanned does not count: that says nothing about this device. */
static int ids_host_other_threat_locked(const char *ip, const char *except, char *sig, size_t sigsz) {
    if (g_ids_sandbox_mode) {
        int n = g_ids_sandbox_cnt ? *g_ids_sandbox_cnt : 0;
        for (int i = 0; g_ids_sandbox_sink && i < n; i++) {
            const IdsGuiAlert *a = &g_ids_sandbox_sink[i];
            if (strcmp(a->src_ip, ip) != 0 || strstr(a->sig_name, except) ||
                ids_sig_weak_corroboration(a->sig_name) ||
                ash_sev_parse(a->severity) < ASH_SEV_HIGH) continue;
            snprintf(sig, sigsz, "%s", a->sig_name);
            return 1;
        }
        return 0;
    }
    time_t now = ids_now_sec();
    for (int i = 0; i < g_story_count; i++) {
        for (int k = 0; k < g_storylines[i].hop_count; k++) {
            const IdsStoryHop *hp = &g_storylines[i].hops[k];
            if (strcmp(hp->src_ip, ip) != 0 || strstr(hp->sig, except) ||
                ids_sig_weak_corroboration(hp->sig) ||
                ash_sev_parse(hp->severity) < ASH_SEV_HIGH ||
                now - hp->ts > IDS_BEACON_CORROBORATE_SEC) continue;
            int dismissed = 0;
            for (int r = 0; r < g_alert_count && !dismissed; r++)
                dismissed = (g_alert_buf[r].status == IDS_ALERT_STATUS_FALSEPOS ||
                             g_alert_buf[r].status == IDS_ALERT_STATUS_RESOLVED) &&
                            strcmp(g_alert_buf[r].sig_name, hp->sig) == 0 &&
                            strcmp(g_alert_buf[r].src_ip, ip) == 0 &&
                            (!hp->dst_ip[0] || strcmp(g_alert_buf[r].dst_ip, hp->dst_ip) == 0);
            if (dismissed) continue;
            snprintf(sig, sigsz, "%s", hp->sig);
            return 1;
        }
    }
    return 0;
}

/* A destination half the network uses is more likely a service than an implant. */
static int ids_beacon_common(const BehBeaconEvidence *ev) {
    return ev->peers >= 3 && ev->peers * 2 >= ev->devices;
}

/* Decides the level and says why, in words an analyst can check. */
static int ids_beacon_level(const char *src_ip, const char *dst_ip,
                            const BehBeaconEvidence *ev, char *why, size_t whysz) {
    char hit[128] = "", tsrc[48] = "", tlbl[64] = "", sig[64] = "";
    int tor = 0;
    uint32_t dst_be = htonl(devaddr_parse(dst_ip));
    if (dst_be) {
        if (wardensig_ioc_check_ip(dst_be, hit, sizeof(hit))) {
            snprintf(why, whysz, "address on IOC list");
            return IDS_BEACON_C2;
        }
        if (threat_intel_check_ip(dst_be, tsrc, sizeof(tsrc), tlbl, sizeof(tlbl))) {
            tor = strstr(tsrc, "Tor") != NULL;
            if (!tor) {
                snprintf(why, whysz, "address on %.24s list", tsrc);
                return IDS_BEACON_C2;
            }
        }
    }
    if (ev->domain[0] &&
        (wardensig_ioc_check_domain(ev->domain, hit, sizeof(hit)) ||
         threat_intel_check_domain(ev->domain, tsrc, sizeof(tsrc), tlbl, sizeof(tlbl)))) {
        snprintf(why, whysz, "name on threat list");
        return IDS_BEACON_C2;
    }
    ids_lock();
    int exploited = !g_ids_sandbox_mode && ids_host_recently_exploited_locked(src_ip);
    int other = ids_host_other_threat_locked(src_ip, "Beaconing", sig, sizeof(sig));
    ids_unlock();
    if (exploited) {
        snprintf(why, whysz, "device was just attacked");
        return IDS_BEACON_C2;
    }
    if (other) {
        snprintf(why, whysz, "device also raised \"%.32s\"", sig);
        return IDS_BEACON_C2;
    }
    if (tor) {
        snprintf(why, whysz, "Tor exit node");
        return IDS_BEACON_SUSPICIOUS;
    }
    if (ev->unnamed_tls && !ids_beacon_common(ev)) {
        snprintf(why, whysz, "TLS without server name");
        return IDS_BEACON_SUSPICIOUS;
    }
    snprintf(why, whysz, "timing only, no threat evidence");
    return IDS_BEACON_TIMING;
}

static void ids_level_fill(IdsGuiAlert *a, const IdsLevel *lv, const char *src_ip,
                           const char *dst_ip, uint16_t src_port, uint16_t dst_port) {
    memset(a, 0, sizeof(*a));
    snprintf(a->sig_name, sizeof(a->sig_name), "%s", lv->sig);
    snprintf(a->severity, sizeof(a->severity), "%s", lv->sev);
    a->score = lv->score;
    a->confidence = lv->conf;
    snprintf(a->src_ip, sizeof(a->src_ip), "%.45s", src_ip);
    snprintf(a->dst_ip, sizeof(a->dst_ip), "%.45s", dst_ip);
    a->src_port = src_port;
    a->dst_port = dst_port;
    a->direction = IDS_DIR_OUTBOUND;
    snprintf(a->sensor_id, sizeof(a->sensor_id), "local");
}

/* Raises the row unless the analyst muted it. Rules written before the levels
 * existed name the HIGH signature, so they mute the lower levels too. */
static int ids_level_raise(const IdsLevel *levels, const IdsGuiAlert *a) {
    ids_lock();
    int muted = !g_ids_sandbox_mode &&
                ids_is_suppressed_locked(levels[3].sig, a->src_ip, a->dst_ip, a->description);
    if (muted) g_ids.suppressed_fps++;
    ids_unlock();
    return !muted && ids_ingest_remote_alert(a) >= 0;
}

typedef enum {
    IDS_ROW_PAIR,        /* same device, same destination and port */
    IDS_ROW_ANY_DEVICE,  /* one row for every device that talks to the destination */
    IDS_ROW_ANY_TARGET,  /* one row for whatever this device does */
} IdsRowMatch;

/* 1: this connection already has a row at this level or above.
 * match: which rows describe the same thing.
 * day: a MEDIUM or HIGH row only counts if its text starts with this day (or NULL). */
static int ids_level_update(const IdsLevel *levels, const IdsGuiAlert *n, int level,
                            IdsRowMatch match, const char *day) {
    int found = 0;
    ids_lock();
    IdsGuiAlert *rows = g_ids_sandbox_mode ? g_ids_sandbox_sink : g_alert_buf;
    int cnt = g_ids_sandbox_mode ? (g_ids_sandbox_cnt ? *g_ids_sandbox_cnt : 0) : g_alert_count;
    for (int i = rows ? cnt - 1 : -1; i >= 0 && !found; i--) {
        IdsGuiAlert *a = &rows[i];
        if (a->status == IDS_ALERT_STATUS_RESOLVED) continue;
        if (match != IDS_ROW_ANY_DEVICE && strcmp(a->src_ip, n->src_ip) != 0) continue;
        if (match != IDS_ROW_ANY_TARGET &&
            (a->dst_port != n->dst_port || strcmp(a->dst_ip, n->dst_ip) != 0)) continue;
        for (int l = level; l <= 3; l++) {
            if (strcmp(a->sig_name, levels[l].sig) != 0) continue;
            if (day && l > 1 && strncmp(a->description, day, strlen(day)) != 0) continue;
            found = 1;
            if (l == level && a->status != IDS_ALERT_STATUS_FALSEPOS) {
                snprintf(a->description, sizeof(a->description), "%s", n->description);
                a->text_changed = 1;
            }
        }
    }
    ids_unlock();
    return found;
}

static IdsRaised *ids_raised_locked(const char *key) {
    uint64_t h = 1469598103934665603ULL;
    for (const char *p = key; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
    IdsRaised *e = NULL;
    for (uint32_t p = 0; p < IDS_RAISED_PROBE; p++) {
        IdsRaised *c = &g_raised[(h + p) & (IDS_RAISED_MAX - 1)];
        if (c->key == h) return c;
        if (!e || c->raised < e->raised) e = c;
    }
    *e = (IdsRaised){.key = h};
    return e;
}

/* The stored record must follow the row: a theft grows after its first alert. */
void ids_save_changed_rows(void) {
    if (!storage_is_ready()) return;
    ids_writer_flush();
    ids_infra_save();
    IdsGuiAlert *rows = (IdsGuiAlert *)malloc(sizeof(g_alert_buf));
    if (!rows) return;
    int n = 0;
    ids_lock();
    for (int i = 0; i < g_alert_count; i++) {
        if (!g_alert_buf[i].text_changed) continue;
        g_alert_buf[i].text_changed = 0;
        rows[n++] = g_alert_buf[i];
    }
    ids_unlock();
    for (int i = 0; i < n; i++) {
        if (rows[i].db_id > 0)
            storage_update_alert_description_by_id(rows[i].db_id, rows[i].description);
        else
            storage_update_alert_description(rows[i].sig_name, rows[i].src_ip, rows[i].dst_ip, rows[i].description);
    }
    free(rows);
}

/* Raises the finding, or refreshes the row it already has. 1 = new alert. */
static int ids_level_report(const IdsLevel *levels, const IdsGuiAlert *n, int level,
                            IdsRowMatch match, const char *day) {
    int found = ids_level_update(levels, n, level, match, day);

    char key[220];
    snprintf(key, sizeof(key), "%s|%s|%s|%u|%s", n->sig_name,
             match == IDS_ROW_ANY_DEVICE ? "" : n->src_ip,
             match == IDS_ROW_ANY_TARGET ? "" : n->dst_ip,
             match == IDS_ROW_ANY_TARGET ? 0u : n->dst_port, (day && level > 1) ? day : "");
    uint64_t src_sig = ids_fnv1a_pair(n->sig_name, match == IDS_ROW_ANY_DEVICE ? "" : n->src_ip);
    time_t now = time(NULL);
    int live = 0, known = 0;
    ids_lock();
    if (!g_ids_sandbox_mode) {
        live = 1;
        IdsRaised *e = ids_raised_locked(key);
        known = e->raised && now - e->raised < IDS_RAISED_TTL;
        if (found && !known) { e->raised = now; e->src_sig = src_sig; }   /* row restored from disk */
    }
    ids_unlock();
    if (found || known || !ids_level_raise(levels, n)) return 0;
    if (live) {
        ids_lock();
        IdsRaised *e = ids_raised_locked(key);
        e->raised = now;
        e->src_sig = src_sig;
        ids_unlock();
    }
    return 1;
}

/* 0 = the DNS knows this address under other names only, or the device asks the DNS and never got
 * this address. 1 = fits, or nobody can say. */
static int ids_name_fits(const char *name, const char *dst_ip, const char *src_ip) {
    char reg[128];
    const uint32_t ip = devaddr_parse(dst_ip), who = devaddr_parse(src_ip);
    ids_registrable_domain(name, reg, (int)sizeof(reg));
    if (!reg[0] || !ip || devaddr_is_id(ip)) return 1;
    for (char *c = reg; *c; c++) *c = (char)tolower((unsigned char)*c);
    const uint32_t h = slotidx_hash_str(reg);
    int fits = 1;
    ids_lock();
    const IdsPdns *p = ids_pdns_locked(ip, 0);
    if (p) { fits = 0; for (int i = 0; i < p->n; i++) fits |= p->name[i] == h; }
    else {
        const int i = ids_host_find(who);
        fits = i < 0 || !g_hosts[i].dns_ok_count || ids_now_sec() - g_hosts[i].dns_win_start > 1800;
    }
    ids_unlock();
    if (fits) return 1;
    /* The owner of the address, if the offline database is there: GOOGLE for google.com */
    char country[40] = "", org[48] = "", asn[64] = "", brand[64];
    snprintf(brand, sizeof(brand), "%.63s", reg);
    char *dot = strchr(brand, '.');
    if (dot) *dot = 0;
    return atlas_geoip_lookup_offline(dst_ip, country, sizeof(country), org, sizeof(org), asn, sizeof(asn)) == 0 && strlen(brand) >= 4 &&
           (strcasestr(org, brand) || strcasestr(asn, brand));
}

void ids_observe_beacon(const char *src_addr, const char *dst_addr,
                        uint16_t src_port, uint16_t dst_port, double ts,
                        uint32_t bytes, const char *domain) {
    char src_ip[46], dst_ip[46];
    devaddr_device(src_addr, src_ip);
    devaddr_device(dst_addr, dst_ip);
    /* A callback leaves the network. Internal pollers and inbound probes do not. */
    if (ids_classify_direction_str(src_ip, dst_ip) != IDS_DIR_OUTBOUND) return;
    /* Well-known names are left out, so a false one must not look like one. */
    char claimed[96];
    if (domain && domain[0] && !ids_name_fits(domain, dst_ip, src_ip)) {
        snprintf(claimed, sizeof(claimed), "%.40s (not its address)", domain);
        domain = claimed;
    }
    BehBeaconEvidence ev;
    if (!behavior_observe_beacon_str(src_ip, dst_ip, dst_port, ts, bytes, domain, NULL, 0) ||
        !behavior_beacon_evidence(src_ip, dst_ip, dst_port, &ev)) return;

    char why[80];
    int level = ids_beacon_level(src_ip, dst_ip, &ev, why, sizeof(why));
    /* A person who opens the same site 8 times can look roughly regular by
     * chance. Without other evidence a loose rhythm needs a longer record. */
    if (level == IDS_BEACON_TIMING && ev.cv > 0.25 && ev.total < 24) {
        behavior_beacon_clear_alerted(src_ip, dst_ip, dst_port);
        return;
    }
    behavior_beacon_set_level(src_ip, dst_ip, dst_port, level);

    IdsGuiAlert a;
    ids_level_fill(&a, &k_beacon_level[level], src_ip, dst_ip, src_port, dst_port);
    snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "Command and Control");
    snprintf(a.mitre_id, sizeof(a.mitre_id), "T1071.001");
    snprintf(a.description, sizeof(a.description), "%s: every %.0fs, %d calls in %.1fh, %d of %d devices%s%s",
             why, ev.median_sec, ev.total, (ev.last_seen - ev.first_seen) / 3600.0,
             ev.peers, ev.devices, ev.domain[0] ? ", " : "", ev.domain);

    ids_level_report(k_beacon_level, &a, level,
                     (level == IDS_BEACON_TIMING && ids_beacon_common(&ev))
                         ? IDS_ROW_ANY_DEVICE : IDS_ROW_PAIR, NULL);
}

/* ---------------- port scans spread over hours ---------------- */

static const IdsLevel k_slowscan_level[] = {
    [2] = { "Slow Port Scan (Failed Connections)", "MEDIUM", SCORE_ORTA,   55 },
    [3] = { "Slow Port Scan (Suspicious Device)",  "HIGH",   SCORE_YUKSEK, 85 },
};

/* The rate based rules already reported this device as a scanner today. */
static int ids_scan_reported_locked(const char *ip) {
    int n = (g_ids_sandbox_mode && g_ids_sandbox_cnt) ? *g_ids_sandbox_cnt : 0;
    for (int i = 0; g_ids_sandbox_sink && i < n; i++) {
        const IdsGuiAlert *a = &g_ids_sandbox_sink[i];
        if (strcmp(a->src_ip, ip) == 0 && strstr(a->sig_name, "Port Scan") &&
            strncmp(a->sig_name, "Slow Port Scan (", 16) != 0) return 1;
    }
    time_t now = ids_now_sec();
    for (int i = 0; i < g_story_count; i++)
        for (int k = 0; k < g_storylines[i].hop_count; k++) {
            const IdsStoryHop *hp = &g_storylines[i].hops[k];
            if (strcmp(hp->src_ip, ip) == 0 && strstr(hp->sig, "Port Scan") &&
                strncmp(hp->sig, "Slow Port Scan (", 16) != 0 &&
                now - hp->ts <= SLOWSCAN_WINDOW_SEC) return 1;
        }
    return 0;
}

static void ids_report_slow_scan(SlowScanKind kind, const char *sensor_id, uint32_t who, uint32_t target,
                                 uint16_t port, double ts, const SlowScanFinding *fp);

static void ids_check_slow_scan(const IdsPktInfo *pi, double ts) {
    uint32_t who = 0, target = 0;
    uint16_t port = 0;
    SlowScanFinding f;
    SlowScanKind kind = slowscan_feed(pi->src_ip, pi->dst_ip, pi->src_port, pi->dst_port,
                                      pi->tcp_flags, ts, &who, &target, &port, &f);
    if (kind != SLOWSCAN_NONE) ids_report_slow_scan(kind, "local", who, target, port, ts, &f);
}

static void ids_report_slow_scan(SlowScanKind kind, const char *sensor_id, uint32_t who, uint32_t target,
                                 uint16_t port, double ts, const SlowScanFinding *fp) {
    const SlowScanFinding f = *fp;
    char src[46], dst[46], sig[64] = "", why[64] = "";
    ids_ip_to_str(who, src, sizeof(src));
    ids_ip_to_str(target, dst, sizeof(dst));
    ids_lock();
    int reported = ids_scan_reported_locked(src);
    int other = ids_host_other_threat_locked(src, "Port Scan", sig, sizeof(sig));
    int exploited = !g_ids_sandbox_mode && ids_host_recently_exploited_locked(src);
    ids_unlock();
    if (reported) return;
    if (exploited)  snprintf(why, sizeof(why), "; device was just attacked");
    else if (other) snprintf(why, sizeof(why), "; also raised \"%.24s\"", sig);

    int level = (other || exploited) ? 3 : 2;
    IdsGuiAlert a;
    ids_level_fill(&a, &k_slowscan_level[level], src, dst, 0,
                   kind == SLOWSCAN_ONE_PORT ? port : 0);
    snprintf(a.sensor_id, sizeof(a.sensor_id), "%.31s", sensor_id);
    a.direction = IDS_DIR_LATERAL;
    snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "Discovery");
    snprintf(a.mitre_id, sizeof(a.mitre_id), "T1046");
    char day[16] = "";
    time_t t = (time_t)ts;
    struct tm tmv;
    if (localtime_r(&t, &tmv)) strftime(day, sizeof(day), "%Y-%m-%d", &tmv);
    double span = f.last - f.first;
    if (kind == SLOWSCAN_ONE_HOST)
        snprintf(a.description, sizeof(a.description),
                 "%s: %d closed ports on %s in %.1fh (%s..), %d answered%s",
                 day, f.failed, dst, span / 3600.0, f.sample, f.answered, why);
    else
        snprintf(a.description, sizeof(a.description),
                 "%s: port %u failed on %d devices in %.1fh (%s..), %d answered%s",
                 day, port, f.failed, span / 3600.0, f.sample, f.answered, why);
    ids_level_report(k_slowscan_level, &a, level, IDS_ROW_ANY_TARGET, day);
}

/* ---------------- large uploads: compared with the device itself ---------------- */

static const IdsLevel k_upload_level[] = {
    [1] = { "Large Upload (Normal For Device)", "LOW",    SCORE_DUSUK,  30 },
    [2] = { "Large Upload (Still Learning)",    "MEDIUM", SCORE_ORTA,   55 },
    [3] = { "Data Exfiltration Anomaly",        "HIGH",   SCORE_YUKSEK, 85 },
};

static int ids_judge_upload(const char *sensor_id, const char *src_ip, const char *dst_ip,
                            uint16_t src_port, uint16_t dst_port, double ts, const BehUpload *up) {
    const double mb = 1024.0 * 1024.0;
    int level = !up->learned ? 2 : (up->today > up->busiest * BEH_UPLOAD_FACTOR ? 3 : 1);
    IdsGuiAlert a;
    ids_level_fill(&a, &k_upload_level[level], src_ip, dst_ip, src_port, dst_port);
    snprintf(a.sensor_id, sizeof(a.sensor_id), "%.31s", sensor_id);
    snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "Exfiltration");
    snprintf(a.mitre_id, sizeof(a.mitre_id), "T1041");
    /* The day belongs to the finding: the same theft tomorrow is a new alert. */
    char day[16] = "";
    time_t t = (time_t)ts;
    struct tm tmv;
    if (localtime_r(&t, &tmv)) strftime(day, sizeof(day), "%Y-%m-%d", &tmv);
    if (level == 2)
        snprintf(a.description, sizeof(a.description),
                 "%s: device sent %.1f MB out, its normal day is not known yet", day, (double)up->today / mb);
    else
        snprintf(a.description, sizeof(a.description),
                 "%s: device sent %.1f MB out, %.1fx its busiest day so far (%.1f MB)", day,
                 (double)up->today / mb, (double)up->today / (double)up->busiest, (double)up->busiest / mb);
    return ids_level_report(k_upload_level, &a, level, IDS_ROW_PAIR, day);
}

/* What one device sent to one destination today, per reporting source. */
typedef struct { uint64_t key, bytes; int day; } IdsPairDay;
#define IDS_PAIR_MAX   65536    /* power of 2 */
#define IDS_PAIR_PROBE 8
static IdsPairDay g_pair_day[IDS_PAIR_MAX];

static uint64_t ids_pair_today(int source, const char *src_ip, const char *dst_ip, uint64_t bytes, double now) {
    char k[100];
    snprintf(k, sizeof(k), "%d|%s|%s", source, src_ip, dst_ip);
    uint64_t h = 1469598103934665603ULL;
    for (const char *p = k; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
    time_t t = (time_t)now;
    struct tm tmv;
    int day = localtime_r(&t, &tmv) ? tmv.tm_year * 400 + tmv.tm_yday + 1 : 1;
    ids_lock();
    IdsPairDay *e = NULL;
    for (uint32_t p = 0; p < IDS_PAIR_PROBE; p++) {
        IdsPairDay *c = &g_pair_day[(h + p) & (IDS_PAIR_MAX - 1)];
        if (c->key == h) { e = c; break; }
        if (!e || c->day < e->day || (c->day == e->day && c->bytes < e->bytes)) e = c;
    }
    if (e->key != h || e->day != day) *e = (IdsPairDay){.key = h, .day = day};
    uint64_t sum = e->bytes += bytes;
    ids_unlock();
    return sum;
}

static int ids_observe_upload_at(const char *sensor_id, const char *src_addr, const char *dst_addr,
                                 uint16_t src_port, uint16_t dst_port, uint64_t bytes, double now) {
    char src_ip[46], dst_ip[46];
    devaddr_device(src_addr, src_ip);
    devaddr_device(dst_addr, dst_ip);
    const uint64_t mb = 1024 * 1024;
    if (now <= 0.0) now = ids_now_dbl();
    int source = strncmp(sensor_id, "agent:", 6) == 0 ? BEH_UP_AGENT : BEH_UP_ROUTER;
    BehUpload up;
    if (!bytes || !behavior_upload_add_from(source, src_ip, bytes, now, &up)) return 0;
    uint64_t pair = ids_pair_today(source, src_ip, dst_ip, bytes, now);
    int unusual = up.learned && up.today > up.busiest * BEH_UPLOAD_FACTOR;
    if (pair < (unusual ? 8 : 50) * mb) return 0;
    return ids_judge_upload(sensor_id, src_ip, dst_ip, src_port, dst_port, now, &up);
}

int ids_observe_upload(const char *sensor_id, const char *src_addr, const char *dst_addr,
                       uint16_t src_port, uint16_t dst_port, uint64_t bytes) {
    return ids_observe_upload_at(sensor_id, src_addr, dst_addr, src_port, dst_port, bytes, ids_now_dbl());
}

/* ---------------- finished flows reported by a router ---------------- */

/* Connections leaving the network. A long one is exported in pieces, and it may
 * pass two routers: the one that reported it first stays in charge of it. */
typedef struct { uint64_t key, router; double end; } IdsFlowConn;
#define IDS_FLOWCONN_MAX   32768   /* power of 2 */
#define IDS_FLOWCONN_PROBE 8
#define IDS_FLOWCONN_GAP   20.0    /* routers end a silent flow after 15 s */
static IdsFlowConn g_flow_conn[IDS_FLOWCONN_MAX];

static uint64_t ids_str_hash(const char *p) {
    uint64_t h = 1469598103934665603ULL;
    for (; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
    return h;
}

enum { IDS_FLOW_NEW, IDS_FLOW_MORE, IDS_FLOW_DUPLICATE };

static int ids_flow_place(const char *router, const IdsFlowRecord *f) {
    char k[120];
    snprintf(k, sizeof(k), "%s|%u|%s|%u|%u", f->src_ip, f->src_port, f->dst_ip, f->dst_port, f->proto);
    uint64_t h = ids_str_hash(k), who = ids_str_hash(router);
    int place = IDS_FLOW_NEW;
    ids_lock();
    IdsFlowConn *e = NULL;
    for (uint32_t p = 0; p < IDS_FLOWCONN_PROBE; p++) {
        IdsFlowConn *c = &g_flow_conn[(h + p) & (IDS_FLOWCONN_MAX - 1)];
        if (c->key == h) { e = c; break; }
        if (!e || c->end < e->end) e = c;
    }
    if (e->key == h && f->start <= e->end + IDS_FLOWCONN_GAP)
        place = e->router == who ? IDS_FLOW_MORE : IDS_FLOW_DUPLICATE;
    else
        *e = (IdsFlowConn){.key = h, .router = who};
    if (place != IDS_FLOW_DUPLICATE && f->end > e->end) e->end = f->end;
    ids_unlock();
    return place;
}

int ids_observe_flow_record(const char *sensor_id, const IdsFlowRecord *f) {
    if (!f->src_ip || !f->dst_ip || f->start <= 0.0) return 0;
    int alert = 0;
    const int tcp = f->proto == 6;
    uint32_t src = ids_demo_parse_ip(f->src_ip), dst = ids_demo_parse_ip(f->dst_ip);
    warden_gate_live_enter();
    if (ids_classify_direction_str(f->src_ip, f->dst_ip) == IDS_DIR_OUTBOUND) {
        int place = ids_flow_place(sensor_id, f);
        if (place != IDS_FLOW_DUPLICATE)
            alert = ids_observe_upload_at(sensor_id, f->src_ip, f->dst_ip, f->src_port, f->dst_port,
                                          f->bytes, f->end > 0.0 ? f->end : f->start);
        /* The flags tell the start of a TCP connection; a server's replies are no callback. */
        int call = tcp ? f->tcp_flags < 0 || (f->tcp_flags & 0x02) : f->proto == 17;
        if (f->src_port < 1024 && f->dst_port >= 1024) call = 0;
        if (place == IDS_FLOW_NEW && call && !f->sampled)
            ids_observe_beacon(f->src_ip, f->dst_ip, f->src_port, f->dst_port, f->start,
                               f->bytes > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)f->bytes, NULL);
    } else if (tcp && f->tcp_flags >= 0 && !f->sampled && src && dst &&
               ids_ip_is_private(src) && ids_ip_is_private(dst)) {
        uint32_t who = 0, target = 0;
        uint16_t port = 0;
        SlowScanFinding sf;
        SlowScanKind kind = slowscan_feed_flow(src, dst, f->src_port, f->dst_port, (uint8_t)f->tcp_flags,
                                               f->start, &who, &target, &port, &sf);
        if (kind != SLOWSCAN_NONE) ids_report_slow_scan(kind, sensor_id, who, target, port, f->start, &sf);
    }
    warden_gate_live_leave();
    return alert;
}

int ids_ingest_remote_alert(const IdsGuiAlert *reported) {
    if (!reported || !reported->sig_name[0]) return -1;
    if (!g_ids.running) ids_init();

    IdsGuiAlert named = *reported, *remote = &named;
    devaddr_device(reported->src_ip, named.src_ip);
    devaddr_device(reported->dst_ip, named.dst_ip);
    if (strcmp(named.src_ip, reported->src_ip) != 0) {
        char via[64];
        snprintf(via, sizeof(via), " [IPv6 %.45s]", reported->src_ip);
        snprintf(named.description, sizeof(named.description), "%.*s%s",
                 (int)(sizeof(named.description) - 1 - strlen(via)), reported->description, via);
    }

    uint32_t att = ids_demo_parse_ip(remote->src_ip);
    uint32_t vic = ids_demo_parse_ip(remote->dst_ip);
    char boost_sev[16];
    snprintf(boost_sev, sizeof(boost_sev), "%.15s", ash_sev_canonical(ash_sev_parse(remote->severity)));
    double boost_score = remote->score;
    char boost_desc[128];
    snprintf(boost_desc, sizeof(boost_desc), "%.127s", remote->description);
    uint8_t boost_conf = remote->confidence ? remote->confidence : 90;
    ids_apply_sonar_risk_boost(remote->dst_ip, remote->dst_port, remote->sig_name,
                               boost_sev, sizeof(boost_sev),
                               &boost_score, &boost_conf,
                               boost_desc, sizeof(boost_desc));
    const char *out_sev = ash_sev_canonical(ash_sev_parse(boost_sev));

    ids_lock();
    if (g_ids_sandbox_mode) {
        /* Raised by the behaviour engine about the file under analysis. */
        if (ids_dedup_check(remote->sig_name, att, vic) && g_ids_sandbox_sink &&
            g_ids_sandbox_cnt && *g_ids_sandbox_cnt < g_ids_sandbox_cap) {
            IdsGuiAlert *r = &g_ids_sandbox_sink[(*g_ids_sandbox_cnt)++];
            *r = *remote;
            r->alert_seq = 0;
            r->score = boost_score;
            r->confidence = boost_conf;
            snprintf(r->severity, sizeof(r->severity), "%.15s", out_sev);
            snprintf(r->description, sizeof(r->description), "%.127s", boost_desc);
            snprintf(r->sensor_id, sizeof(r->sensor_id), "sandbox");
            time_t now = ids_now_sec();
            struct tm tmv;
            if (localtime_r(&now, &tmv))
                strftime(r->timestamp, sizeof(r->timestamp), "%H:%M:%S", &tmv);
        }
        ids_unlock();
        return 0;
    }
    if (ids_is_suppressed_locked(remote->sig_name, remote->src_ip, remote->dst_ip, boost_desc)) {
        g_ids.suppressed_fps++;
        ids_unlock();
        return -1;
    }
    ids_unlock();
    const int judged = ids_judged(remote->sig_name, remote->src_ip, out_sev);
    const int judged_sev = (int)ash_sev_parse(out_sev);
    ids_lock();
    const int same = judged ? -1 : ids_open_matter(remote->sig_name, remote->src_ip, remote->dst_ip, out_sev, remote, ids_now_sec());
    if (same >= 0) {
        IdsGuiAlert now = *remote;
        now.confidence = boost_conf;
        snprintf(now.description, sizeof(now.description), "%.127s", boost_desc);
        ids_again_unlock(same, &now);
        return same;
    }
    IdsGuiAlert *a = ids_alert_slot_locked();
    *a = *remote;
    a->score = boost_score;
    a->confidence = boost_conf;
    snprintf(a->description, sizeof(a->description), "%.127s", boost_desc);
    uint64_t my_seq = ++g_alert_seq;
    a->alert_seq = my_seq;
    a->repeats = 0;
    a->last_at = ids_now_sec();
    snprintf(a->severity, sizeof(a->severity), "%.15s", out_sev);
    if (!a->timestamp[0]) {
        time_t now = time(NULL);
        struct tm tmv;
        if (localtime_r(&now, &tmv))
            strftime(a->timestamp, sizeof(a->timestamp), "%H:%M:%S", &tmv);
        else
            snprintf(a->timestamp, sizeof(a->timestamp), "--:--:--");
    }
    if (a->direction == IDS_DIR_UNKNOWN)
        a->direction = ids_classify_direction_str(a->src_ip, a->dst_ip);
    if (!a->mitre_id[0])
        ids_lookup_mitre(a->sig_name, a->mitre_tactic, sizeof(a->mitre_tactic),
                         a->mitre_id, sizeof(a->mitre_id));
    ids_mitre_current(a->sig_name, a->mitre_tactic, sizeof(a->mitre_tactic), a->mitre_id, sizeof(a->mitre_id));
    if (!a->sensor_id[0])
        snprintf(a->sensor_id, sizeof(a->sensor_id), "probe:remote");
    ids_check_post_exploitation_locked(a->src_ip, a->mitre_tactic,
                                       a->severity, sizeof(a->severity),
                                       &a->score, &a->confidence,
                                       a->description, sizeof(a->description));
    out_sev = a->severity;

    g_ids.total_alerts++;
    g_alert_revision++;
    if (judged && (int)ash_sev_parse(out_sev) <= judged_sev) {
        a->status = IDS_ALERT_STATUS_FALSEPOS;
        snprintf(a->fp_reason, sizeof(a->fp_reason), "%s", IDS_JUDGED);
        g_ids.suppressed_fps++;
        IdsGuiAlert kept = *a;
        const int at = g_alert_count - 1;
        ids_unlock();
        ids_store_alert(&kept, my_seq);
        return at;
    }
    int context = ids_is_context_row(a->sig_name, out_sev);
    if ((att || vic) && !context) {
        uint32_t pts = ids_sev_points(out_sev);
        uint32_t fl  = ids_sig_flags(a->sig_name);
        if (att) ids_host_credit(att, pts, fl);
        if (vic) ids_host_victim(vic, pts, fl);
        if (att && vic) ids_incident_update(att, vic, a->sig_name, out_sev, a->score);
    }
    if (!context)
        ids_storyline_correlate_locked(a->src_ip, a->dst_ip, a->sig_name,
                                       a->mitre_tactic, a->mitre_id,
                                       out_sev, a->score, time(NULL));

    IdsGuiAlert out_copy = *a;
    ids_alert_cb_t cb = g_alert_cb;
    void *cb_user = g_alert_cb_user;
    ids_alert_cb_t lcbs[IDS_MAX_ALERT_LISTENERS];
    void *lusers[IDS_MAX_ALERT_LISTENERS];
    int ln = g_alert_listener_count;
    if (ln > IDS_MAX_ALERT_LISTENERS) ln = IDS_MAX_ALERT_LISTENERS;
    for (int li = 0; li < ln; li++) {
        lcbs[li] = g_alert_listeners[li];
        lusers[li] = g_alert_listener_users[li];
    }
    int ret = g_alert_count - 1;
    ids_unlock();

    ids_store_alert(&out_copy, my_seq);
    if (!(g_hide_doubtful && ids_alert_doubtful(&out_copy))) notifier_emit(NOTIF_EVT_ALERT, out_copy.severity, out_copy.sig_name,
                  out_copy.src_ip, out_copy.dst_ip, out_copy.description);
    if (cb) cb(&out_copy, my_seq, cb_user);
    for (int li = 0; li < ln; li++)
        if (lcbs[li]) lcbs[li](&out_copy, my_seq, lusers[li]);
    return ret;
}

void ids_ingest_remote_flow(const char *sensor_id, const char *src_ip,
                            const char *dst_ip, uint16_t src_port,
                            uint16_t dst_port, uint8_t proto,
                            uint64_t pkt_count, uint64_t byte_count) {
    (void)sensor_id;
    uint32_t sip = ids_demo_parse_ip(src_ip);
    uint32_t dip = ids_demo_parse_ip(dst_ip);
    if (!sip || !dip) return;
    IdsFlowRepItem evicted_flow;
    int has_evicted = 0;
    ids_lock();
    if (!g_flows || !g_hosts) { ids_unlock(); return; }
    time_t now = ids_now_sec();
    int created = 0;
    IdsFlow *f = ids_flow_get(sip, dip, src_port, dst_port, proto, &created,
                              &evicted_flow, &has_evicted);
    if (f) {
        f->pkt_count += pkt_count;
        f->byte_count += byte_count;
        /* Remote flow callers already report to behavior_observe_flow(); mark bytes
         * reported so ids_flow_analysis() does not double-count them. */
        f->beh_reported_bytes = f->byte_count;
        f->last_seen = now;
        if (created) g_ids.active_flows++;
    }
    if (ids_ip_is_inside(sip)) {
        int existed = (ids_host_find(sip) >= 0);
        IdsHost *sh = ids_host_get_or_create(sip);
        if (sh) {
            sh->sent_pkts += pkt_count;
            sh->last_seen = now;
            if (created) sh->flows_as_src++;
            if (!existed) g_ids.host_count++;
        }
    }
    if (sip != dip && (ids_ip_in_scope(dip) || ids_host_find(dip) >= 0)) {
        int existed = (ids_host_find(dip) >= 0);
        IdsHost *dh = ids_host_get_or_create(dip);
        if (dh) {
            dh->recv_pkts += pkt_count;
            dh->last_seen = now;
            if (created) dh->flows_as_dst++;
            if (!existed) g_ids.host_count++;
        }
    }
    ids_seen_mark(sip, dip, now);
    g_ids.total_pkts_processed += pkt_count;
    ids_unlock();
    if (has_evicted) ids_flow_report_dispatch(&evicted_flow);
}

/* ==================== Faz 4: Virtual Clock & Isolated PCAP Sandbox ==================== */

#define SB(v) {&v, sizeof(v), NULL}
/* Every table a packet can change. New detector state belongs in this list
 * (or in the list of its own module), otherwise a file leaks into live. */
static WardenSwap g_sandbox_swap[] = {
    SB(g_ids), SB(g_alert_count), SB(g_ids_virtual_ts), SB(g_scope_allow_all),
    SB(g_ids_sandbox_mode), SB(g_ids_sandbox_sink), SB(g_ids_sandbox_cap), SB(g_ids_sandbox_cnt),
    SB(g_trackers), SB(g_tracker_ix), SB(g_dedup), SB(g_dedup_ix),
    SB(g_flows), SB(g_flow_ix), SB(g_hosts), SB(g_host_ix), SB(g_seen),
    SB(g_bindings), SB(g_binding_ix), SB(g_fastflux), SB(g_pdns), SB(g_pdns_ix),
    SB(g_malport), SB(g_malport_count), SB(g_cw_sess), SB(g_cw_sess_count),
    SB(g_infra), SB(g_dhcp_srv), SB(g_dhcp_srv_count), SB(g_dhcp6_srv), SB(g_dhcp6_count),
    SB(g_ra6_routers), SB(g_ra6_count), SB(g_ndp6_bindings), SB(g_ndp6_count),
    SB(g_incidents), SB(g_incident_count),
    SB(g_storylines), SB(g_story_count), SB(g_story_seq),
    SB(g_name_pending), SB(g_name_pending_count),
    SB(g_web_wait), SB(g_web_waiting), SB(g_raised), SB(g_pair_day), SB(g_flow_conn),
    SB(g_last_flow_analysis), SB(g_last_score_decay),
};
#undef SB
#define SANDBOX_SWAP_N ((int)(sizeof(g_sandbox_swap) / sizeof(g_sandbox_swap[0])))

static void ids_sandbox_exchange(void) {
    platform_mutex_lock(&g_ids_lock);
    warden_swap_exchange(g_sandbox_swap, SANDBOX_SWAP_N);
    platform_mutex_unlock(&g_ids_lock);
    warden_stream_sandbox_exchange();
    warden_defrag_sandbox_exchange();
    wardensig_sandbox_exchange();
    quic_sni_sandbox_exchange();
    slowscan_sandbox_exchange();
    attempts_sandbox_exchange();
    logins_sandbox_exchange();
    http_sandbox_exchange();
    devaddr_sandbox_exchange();
    behavior_sandbox_exchange();
}

static void ids_sandbox_enter(void) {
    warden_gate_sandbox_enter();
    ids_sandbox_exchange();
    telemetry_set_sandbox_mute(1);
}

static void ids_sandbox_leave(void) {
    telemetry_set_sandbox_mute(0);
    ids_sandbox_exchange();
    warden_gate_sandbox_leave();
}

static void ids_sandbox_release(void) {
    warden_swap_free(g_sandbox_swap, SANDBOX_SWAP_N);
    warden_stream_sandbox_free();
    warden_defrag_sandbox_free();
    wardensig_sandbox_free();
    quic_sni_sandbox_free();
    slowscan_sandbox_free();
    attempts_sandbox_free();
    logins_sandbox_free();
    http_sandbox_free();
    devaddr_sandbox_free();
    behavior_sandbox_free();
}

void ids_set_virtual_clock(double ts_sec) {
    ids_lock();
    g_ids_virtual_ts = (ts_sec > 0.0) ? ts_sec : 0.0;
    ids_unlock();
    wardensig_set_virtual_clock(ts_sec > 0.0 ? (time_t)ts_sec : 0);
    quic_sni_set_virtual_clock(ts_sec > 0.0 ? (time_t)ts_sec : 0);
}

int ids_sandbox_begin(IdsGuiAlert *sink, int sink_cap, int *sink_count) {
    if (!g_ids_initialized) ids_init();
    platform_mutex_lock(&g_sandbox_session_mu);
    if (warden_swap_alloc(g_sandbox_swap, SANDBOX_SWAP_N) != 0) {
        platform_mutex_unlock(&g_sandbox_session_mu);
        return -1;
    }
    if (warden_stream_sandbox_alloc() != 0 || warden_defrag_sandbox_alloc() != 0 ||
        wardensig_sandbox_alloc() != 0 || quic_sni_sandbox_alloc() != 0 ||
        behavior_sandbox_alloc() != 0) {
        ids_sandbox_release();
        platform_mutex_unlock(&g_sandbox_session_mu);
        return -1;
    }
    if (sink_count) *sink_count = 0;
    ids_sandbox_enter();
    if (ids_tables_alloc() != 0) {
        ids_sandbox_end();
        return -1;
    }
    g_ids.running      = 1;
    g_ids_sandbox_sink = sink;
    g_ids_sandbox_cap  = (sink && sink_cap > 0) ? sink_cap : 0;
    g_ids_sandbox_cnt  = sink_count;
    g_ids_sandbox_mode = 1;
    return 0;
}

/* The traffic is over, the clock goes on: what still waits for an answer will not get one. */
void ids_settle(double last_ts) {
    warden_gate_live_enter();
    platform_mutex_lock(&g_pkt_lock);
    if (g_ids.running) {
        IdsPktInfo none;
        memset(&none, 0, sizeof(none));
        ids_set_virtual_clock(last_ts + 6.0);
        attempts_tick(last_ts + 6.0, ids_attempt_ended);
        ids_web_answers(&none);
        ids_flow_analysis();
    }
    platform_mutex_unlock(&g_pkt_lock);
    warden_gate_live_leave();
}

void ids_sandbox_yield(void) {
    if (!warden_gate_live_waiting()) return;
    ids_sandbox_leave();
    platform_sleep_ms(1);
    ids_sandbox_enter();
}

void ids_sandbox_end(void) {
    ids_tables_free();
    ids_sandbox_leave();
    ids_sandbox_release();
    platform_mutex_unlock(&g_sandbox_session_mu);
}
