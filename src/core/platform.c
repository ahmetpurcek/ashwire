/*
 * platform.c — Platform Soyutlama Katmanı Uygulaması (Linux)
 *
 * Kabuk (popen/system) KULLANILMAZ. Ağ bilgileri /proc, /sys ve
 * getifaddrs() üzerinden doğrudan okunur; böylece komut enjeksiyonu
 * yüzeyi oluşmaz ve harici araçlara bağımlılık kalmaz.
 */
#include "platform.h"
#include <sys/resource.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <netpacket/packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <poll.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>

/* ========== Başlatma / Temizlik ========== */
int platform_init(void) {
    /* Every agent and every browser holds a connection, and the usual limit is
     * 1024. Nothing here uses select(), which could not go beyond that. */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65536 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max < 65536 ? rl.rlim_max : 65536;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    return 0;
}

void platform_cleanup(void) {
}

/* ========== İç Yardımcılar ========== */

/* Küçük bir metin dosyasını güvenle okur (yol kullanıcı girdisi içermez). */
static int read_text_file(const char *path, char *buf, size_t len) {
    if (!path || !buf || len == 0) return -1;
    buf[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(buf, (int)len, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    char *nl = strpbrk(buf, "\r\n");
    if (nl) *nl = '\0';
    return 0;
}

/* /proc/net/route hex alanı ("0100A8C0") -> "192.168.0.1".
 * Cekirdek adresi little-endian u32 olarak yazdigi icin ciftler tersten
 * okunur; bu donusum endian bagimsizdir. */
static int proc_route_hex_to_ip(const char *hex, char *out, size_t out_len) {
    if (!hex || !out || out_len == 0) return -1;
    unsigned int x0 = 0, x1 = 0, x2 = 0, x3 = 0;
    if (strlen(hex) < 8) return -1;
    if (sscanf(hex, "%2x%2x%2x%2x", &x0, &x1, &x2, &x3) != 4) return -1;
    snprintf(out, out_len, "%u.%u.%u.%u", x3 & 0xFF, x2 & 0xFF,
             x1 & 0xFF, x0 & 0xFF);
    return 0;
}

/* /proc/net/route'tan en dusuk metric'li default route'u bulur. */
static int parse_default_route(char *iface_out, size_t iface_len,
                               char *gw_out, size_t gw_len) {
    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) return -1;

    char line[512];
    if (!fgets(line, sizeof(line), fp)) {   /* baslik */
        fclose(fp);
        return -1;
    }

    char best[64] = {0};
    char best_gw_hex[24] = {0};
    unsigned long best_metric = ~0UL;

    while (fgets(line, sizeof(line), fp)) {
        char name[64] = {0}, gwhex[24] = {0};
        unsigned int dest = 0, flags = 0;
        unsigned long metric = 0;
        int refcnt = 0, use = 0;
        /* Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT */
        if (sscanf(line, "%63s %x %23s %x %d %d %lu",
                   name, &dest, gwhex, &flags, &refcnt, &use, &metric) < 7)
            continue;
        if (dest != 0 || !(flags & 0x1)) continue;   /* RTF_UP */
        if (metric < best_metric) {
            best_metric = metric;
            snprintf(best, sizeof(best), "%s", name);
            snprintf(best_gw_hex, sizeof(best_gw_hex), "%s", gwhex);
        }
    }
    fclose(fp);
    if (!best[0]) return -1;

    if (iface_out && iface_len) {
        strncpy(iface_out, best, iface_len - 1);
        iface_out[iface_len - 1] = '\0';
    }
    if (gw_out && gw_len) {
        if (proc_route_hex_to_ip(best_gw_hex, gw_out, gw_len) != 0)
            gw_out[0] = '\0';
    }
    return 0;
}

/* Netmask (network byte order) -> prefix uzunlugu (0..32) */
static int prefix_from_mask(const struct in_addr *mask) {
    if (!mask) return 24;
    uint32_t m = ntohl(mask->s_addr);
    int p = 0;
    while (p < 32 && (m & 0x80000000u)) {
        p++;
        m <<= 1;
    }
    return p;
}

/* Cekirdek ARP komsu tablosundan SIOCGARP ioctl ile MAC okur.
 * /proc/net/arp dosyasina erisim yoktur; aga paket gonderilmez. */
int platform_get_mac_for_ip(const char *ip, const char *want_iface,
                            char *mac_out, int mac_len) {
    if (!ip || !ip[0] || !mac_out || mac_len <= 0) return -1;
    mac_out[0] = '\0';

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct arpreq req;
    memset(&req, 0, sizeof(req));
    struct sockaddr_in *sin = (struct sockaddr_in *)&req.arp_pa;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (want_iface && want_iface[0])
        snprintf(req.arp_dev, sizeof(req.arp_dev), "%.*s", IFNAMSIZ - 1, want_iface);

    if (ioctl(fd, SIOCGARP, &req) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    if (!(req.arp_flags & ATF_COM)) return -1;
    const unsigned char *m = (const unsigned char *)req.arp_ha.sa_data;
    int all_zero = 1;
    for (int i = 0; i < 6; i++) if (m[i]) { all_zero = 0; break; }
    if (all_zero) return -1;
    snprintf(mac_out, (size_t)mac_len, "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    return 0;
}

/* ========== Ağ Bilgisi ========== */
int platform_get_default_interface(char *iface, int len) {
    if (!iface || len <= 0) return -1;
    char name[IFNAMSIZ] = {0};
    if (parse_default_route(name, sizeof(name), NULL, 0) == 0 && name[0]) {
        snprintf(iface, (size_t)len, "%s", name);
        return 0;
    }
    snprintf(iface, (size_t)len, "eth0");
    return -1;
}

int platform_iface_is_valid(const char *iface) {
    if (!iface || !iface[0]) return 0;
    size_t len = strlen(iface);
    if (len >= IFNAMSIZ) return 0;
    if (iface[0] == '-' || iface[0] == '.') return 0;   /* argv secenek enjeksiyonu */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)iface[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return if_nametoindex(iface) != 0 ? 1 : 0;
}

static int iface_list_find(PlatformIface *arr, int n, const char *name) {
    for (int i = 0; i < n; i++)
        if (strcmp(arr[i].name, name) == 0) return i;
    return -1;
}

static void iface_fill_sysfs(PlatformIface *p) {
    char path[300];
    char buf[64];

    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", p->name);
    if (read_text_file(path, buf, sizeof(buf)) == 0) {
        snprintf(p->operstate, sizeof(p->operstate), "%.15s", buf);
    } else {
        snprintf(p->operstate, sizeof(p->operstate), "%s",
                 p->is_up ? "up" : "down");
    }

    snprintf(path, sizeof(path), "/sys/class/net/%s/speed", p->name);
    if (read_text_file(path, buf, sizeof(buf)) == 0) {
        long v = strtol(buf, NULL, 10);
        if (v > 0 && v <= 1000000) p->speed_mbps = (unsigned int)v;
    }

    snprintf(path, sizeof(path), "/sys/class/net/%s/mtu", p->name);
    if (read_text_file(path, buf, sizeof(buf)) == 0) {
        long v = strtol(buf, NULL, 10);
        if (v > 0 && v <= 1000000) p->mtu = (unsigned int)v;
    }

    snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", p->name);
    if (access(path, F_OK) == 0) p->is_wireless = 1;
    else {
        snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", p->name);
        if (access(path, F_OK) == 0) p->is_wireless = 1;
    }

    if (p->is_loopback) {
        snprintf(p->kind, sizeof(p->kind), "loopback");
    } else if (p->is_wireless) {
        snprintf(p->kind, sizeof(p->kind), "wireless");
    } else if (strncmp(p->name, "docker", 6) == 0 ||
               strncmp(p->name, "br-", 3) == 0 ||
               strncmp(p->name, "veth", 4) == 0 ||
               strncmp(p->name, "virbr", 5) == 0 ||
               strncmp(p->name, "vnet", 4) == 0 ||
               strncmp(p->name, "tun", 3) == 0 ||
               strncmp(p->name, "tap", 3) == 0 ||
               strncmp(p->name, "wg", 2) == 0 ||
               strncmp(p->name, "zt", 2) == 0 ||
               (p->flags & IFF_NOARP)) {
        snprintf(p->kind, sizeof(p->kind), "virtual");
    } else {
        snprintf(p->kind, sizeof(p->kind), "wired");
    }
}

static int iface_list_cmp(const void *a, const void *b) {
    const PlatformIface *x = (const PlatformIface *)a;
    const PlatformIface *y = (const PlatformIface *)b;

    int sx = (x->is_default ? 100 : 0) + (x->is_up ? 30 : 0) +
             (x->has_ipv4 ? 20 : 0) + (x->is_loopback ? -10 : 0);
    int sy = (y->is_default ? 100 : 0) + (y->is_up ? 30 : 0) +
             (y->has_ipv4 ? 20 : 0) + (y->is_loopback ? -10 : 0);
    if (sx != sy) return sy - sx;
    return strcmp(x->name, y->name);
}

int platform_list_interfaces(PlatformIface *out, int max) {
    if (!out || max <= 0) return 0;
    memset(out, 0, sizeof(PlatformIface) * (size_t)max);

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0;

    int n = 0;
    /* 1) AF_PACKET: isim, MAC, bayraklar */
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_PACKET) continue;
        int idx = iface_list_find(out, n, ifa->ifa_name);
        if (idx < 0) {
            if (n >= max) continue;
            idx = n++;
            snprintf(out[idx].name, sizeof(out[idx].name), "%s", ifa->ifa_name);
        }
        PlatformIface *p = &out[idx];
        p->flags = ifa->ifa_flags;
        p->is_up = (ifa->ifa_flags & IFF_UP) ? 1 : 0;
        p->is_running = (ifa->ifa_flags & IFF_RUNNING) ? 1 : 0;
        p->is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) ? 1 : 0;

        struct sockaddr_ll *sll = (struct sockaddr_ll *)ifa->ifa_addr;
        if (sll->sll_halen >= 6) {
            const unsigned char *m = sll->sll_addr;
            int all_zero = 1;
            for (int k = 0; k < 6; k++) if (m[k]) { all_zero = 0; break; }
            if (!all_zero) {
                snprintf(p->mac, sizeof(p->mac),
                         "%02X:%02X:%02X:%02X:%02X:%02X",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
            }
        }
    }

    /* 2) AF_INET: birincil IPv4 + netmask + CIDR + ag adresi */
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        int idx = iface_list_find(out, n, ifa->ifa_name);
        if (idx < 0) {
            if (n >= max) continue;
            idx = n++;
            snprintf(out[idx].name, sizeof(out[idx].name), "%s", ifa->ifa_name);
            out[idx].flags = ifa->ifa_flags;
            out[idx].is_up = (ifa->ifa_flags & IFF_UP) ? 1 : 0;
            out[idx].is_running = (ifa->ifa_flags & IFF_RUNNING) ? 1 : 0;
            out[idx].is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) ? 1 : 0;
        }
        PlatformIface *p = &out[idx];
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t addr_host = ntohl(sin->sin_addr.s_addr);
        int is_link_local = ((addr_host & 0xFFFF0000u) == 0xA9FE0000u); /* 169.254.0.0/16 */
        if (p->has_ipv4) {
            /* Onceki IP link-local (APIPA) ve yeni IP gercek LAN IP ise degistir */
            struct in_addr prev_a;
            int prev_ll = (inet_pton(AF_INET, p->ip, &prev_a) == 1) &&
                          ((ntohl(prev_a.s_addr) & 0xFFFF0000u) == 0xA9FE0000u);
            if (!prev_ll || is_link_local) continue;
        }

        struct sockaddr_in *nm = (struct sockaddr_in *)ifa->ifa_netmask;
        char ip[INET_ADDRSTRLEN] = {0}, mask[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        int prefix = 24;
        uint32_t mask_host = 0xFFFFFF00u;
        if (nm) {
            inet_ntop(AF_INET, &nm->sin_addr, mask, sizeof(mask));
            prefix = prefix_from_mask(&nm->sin_addr);
            mask_host = ntohl(nm->sin_addr.s_addr);
        } else {
            snprintf(mask, sizeof(mask), "255.255.255.0");
        }
        uint32_t net_host = addr_host & mask_host;

        snprintf(p->ip, sizeof(p->ip), "%s", ip);
        snprintf(p->netmask, sizeof(p->netmask), "%s", mask);
        snprintf(p->cidr, sizeof(p->cidr), "%s/%d", ip, prefix);
        snprintf(p->network, sizeof(p->network), "%u.%u.%u.%u/%d",
                 (net_host >> 24) & 0xFF, (net_host >> 16) & 0xFF,
                 (net_host >> 8) & 0xFF, net_host & 0xFF, prefix);
        p->has_ipv4 = 1;
    }
    freeifaddrs(ifap);

    char def_iface[IFNAMSIZ] = {0};
    if (parse_default_route(def_iface, sizeof(def_iface), NULL, 0) != 0)
        def_iface[0] = '\0';

    for (int i = 0; i < n; i++) {
        PlatformIface *p = &out[i];
        if (def_iface[0] && strcmp(p->name, def_iface) == 0) p->is_default = 1;
        iface_fill_sysfs(p);
    }

    qsort(out, (size_t)n, sizeof(PlatformIface), iface_list_cmp);
    return n;
}

int platform_get_iface_subnets(const char *iface, char out[][MAX_IP_LEN + 8], int max) {
    if (!iface || !iface[0] || !out || max <= 0) return 0;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0;

    int count = 0;
    char ll_fallback[MAX_IP_LEN + 8] = {0};
    for (struct ifaddrs *ifa = ifap; ifa && count < max; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, iface) != 0) continue;

        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        struct sockaddr_in *nm = (struct sockaddr_in *)ifa->ifa_netmask;
        uint32_t addr_h = ntohl(sin->sin_addr.s_addr);
        uint32_t mask_h = nm ? ntohl(nm->sin_addr.s_addr) : 0xFFFFFF00u;
        int prefix = nm ? prefix_from_mask(&nm->sin_addr) : 24;
        if (prefix <= 0 || prefix > 32) {
            mask_h = 0xFFFFFF00u;
            prefix = 24;
        }
        uint32_t net_h = addr_h & mask_h;
        char net_s[MAX_IP_LEN + 8];
        snprintf(net_s, sizeof(net_s), "%u.%u.%u.%u/%d",
                 (net_h >> 24) & 0xFF, (net_h >> 16) & 0xFF,
                 (net_h >> 8) & 0xFF, net_h & 0xFF, prefix);

        if ((addr_h & 0xFFFF0000u) == 0xA9FE0000u) {
            if (!ll_fallback[0]) snprintf(ll_fallback, sizeof(ll_fallback), "%s", net_s);
            continue;
        }
        int dup = 0;
        for (int i = 0; i < count; i++) {
            if (strcmp(out[i], net_s) == 0) { dup = 1; break; }
        }
        if (!dup) {
            snprintf(out[count], MAX_IP_LEN + 8, "%s", net_s);
            count++;
        }
    }
    freeifaddrs(ifap);
    if (count == 0 && ll_fallback[0]) {
        snprintf(out[0], MAX_IP_LEN + 8, "%s", ll_fallback);
        count = 1;
    }
    return count;
}

static int neigh_mac_valid(const unsigned char m[6]) {
    static const unsigned char zero[6] = {0};
    if (memcmp(m, zero, 6) == 0) return 0;
    if (m[0] & 0x01) return 0;   /* multicast / broadcast */
    return 1;
}

static int neigh_add_unique(PlatformNeighbor *out, int count, int max,
                            const char *ip, const char *mac,
                            const char *iface, int reachable) {
    if (count >= max || !ip || !ip[0] || !mac || !mac[0]) return count;
    for (int i = 0; i < count; i++) {
        if (strcmp(out[i].ip, ip) == 0) {
            if (reachable && !out[i].reachable) {
                snprintf(out[i].mac, sizeof(out[i].mac), "%s", mac);
                out[i].reachable = 1;
            }
            return count;
        }
    }
    memset(&out[count], 0, sizeof(out[count]));
    snprintf(out[count].ip, sizeof(out[count].ip), "%s", ip);
    snprintf(out[count].mac, sizeof(out[count].mac), "%s", mac);
    if (iface && iface[0])
        snprintf(out[count].iface, sizeof(out[count].iface), "%s", iface);
    out[count].reachable = reachable ? 1 : 0;
    return count + 1;
}

static int neighbors_from_netlink(const char *iface, PlatformNeighbor *out, int max) {
    unsigned int want_idx = 0;
    if (iface && iface[0]) {
        want_idx = if_nametoindex(iface);
        if (want_idx == 0) return -1;
    }

    int fd = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
    if (fd < 0) return -1;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }

    struct {
        struct nlmsghdr nh;
        struct ndmsg    ndm;
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nh.nlmsg_type  = RTM_GETNEIGH;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq   = 1;
    req.ndm.ndm_family = AF_INET;
    if (want_idx > 0) req.ndm.ndm_ifindex = (int)want_idx;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }

    int count = 0;
    int done = 0;
    unsigned char buf[16384];
    for (int iter = 0; iter < 64 && !done; iter++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 200);
        if (pr <= 0) break;

        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 0) break;

        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
             NLMSG_OK(nh, (unsigned int)n);
             nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type == NLMSG_DONE) { done = 1; break; }
            if (nh->nlmsg_type == NLMSG_ERROR) { done = 1; break; }
            if (nh->nlmsg_type != RTM_NEWNEIGH) continue;
            if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) continue;

            struct ndmsg *ndm = (struct ndmsg *)NLMSG_DATA(nh);
            if (ndm->ndm_family != AF_INET) continue;
            if (want_idx > 0 && (unsigned int)ndm->ndm_ifindex != want_idx) continue;

            /* Yalnizca gecerli/tamamlanmis komsu durumlari */
            if (ndm->ndm_state & (NUD_FAILED | NUD_INCOMPLETE | NUD_NOARP)) continue;
            if (!(ndm->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY |
                                    NUD_PROBE | NUD_PERMANENT)))
                continue;

            int rtalen = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct ndmsg));
            if (rtalen < 0) continue;

            char ip[MAX_IP_LEN] = {0};
            char mac[MAX_MAC_LEN] = {0};
            int have_ip = 0, have_mac = 0;
            for (struct rtattr *rta = (struct rtattr *)((unsigned char *)ndm + NLMSG_ALIGN(sizeof(struct ndmsg)));
                 RTA_OK(rta, rtalen);
                 rta = RTA_NEXT(rta, rtalen)) {
                if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) == 4) {
                    if (inet_ntop(AF_INET, RTA_DATA(rta), ip, sizeof(ip)))
                        have_ip = 1;
                } else if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) >= 6) {
                    const unsigned char *m = (const unsigned char *)RTA_DATA(rta);
                    if (neigh_mac_valid(m)) {
                        snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                                 m[0], m[1], m[2], m[3], m[4], m[5]);
                        have_mac = 1;
                    }
                }
            }
            if (have_ip && have_mac && strcmp(ip, "0.0.0.0") != 0) {
                char ifname[IFNAMSIZ] = {0};
                if (iface && iface[0]) snprintf(ifname, sizeof(ifname), "%s", iface);
                else if_indextoname((unsigned int)ndm->ndm_ifindex, ifname);
                int reach = (ndm->ndm_state & (NUD_REACHABLE | NUD_DELAY |
                                               NUD_PROBE | NUD_PERMANENT)) != 0;
                count = neigh_add_unique(out, count, max, ip, mac, ifname, reach);
            }
        }
    }
    close(fd);
    return count;
}

static int neighbors_from_proc_arp(const char *iface, PlatformNeighbor *out, int max) {
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) return 0;
    char line[256];
    if (!fgets(line, sizeof(line), fp)) { fclose(fp); return 0; }

    int count = 0;
    while (fgets(line, sizeof(line), fp) && count < max) {
        char ip[64] = {0}, hw[16] = {0}, flags[16] = {0}, mac[32] = {0}, mask[16] = {0}, dev[32] = {0};
        if (sscanf(line, "%63s %15s %15s %31s %15s %31s",
                   ip, hw, flags, mac, mask, dev) < 6)
            continue;
        if (iface && iface[0] && strcmp(dev, iface) != 0) continue;
        unsigned int fl = 0;
        if (sscanf(flags, "%x", &fl) != 1 || !(fl & ATF_COM)) continue;
        unsigned int b[6];
        if (sscanf(mac, "%x:%x:%x:%x:%x:%x",
                   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
            continue;
        unsigned char mb[6];
        for (int i = 0; i < 6; i++) mb[i] = (unsigned char)b[i];
        if (!neigh_mac_valid(mb)) continue;
        char mac_up[MAX_MAC_LEN];
        snprintf(mac_up, sizeof(mac_up), "%02X:%02X:%02X:%02X:%02X:%02X",
                 mb[0], mb[1], mb[2], mb[3], mb[4], mb[5]);
        count = neigh_add_unique(out, count, max, ip, mac_up, dev, 1);
    }
    fclose(fp);
    return count;
}

int platform_get_neighbors(const char *iface, PlatformNeighbor *out, int max) {
    if (!out || max <= 0) return 0;
    int n = neighbors_from_netlink(iface, out, max);
    if (n >= 0) return n;
    return neighbors_from_proc_arp(iface, out, max);
}

int platform_get_local_ip(const char *iface, char *ip, int len) {
    if (!iface || !ip || len <= 0) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
        close(fd);
        /* Fallback: UDP trick (paket gonderilmez, sadece route secimi) */
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(80);
        inet_pton(AF_INET, "8.8.8.8", &addr.sin_addr);

        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) return -1;
        connect(s, (struct sockaddr *)&addr, sizeof(addr));

        struct sockaddr_in local;
        socklen_t local_len = sizeof(local);
        getsockname(s, (struct sockaddr *)&local, &local_len);
        inet_ntop(AF_INET, &local.sin_addr, ip, (socklen_t)len);
        close(s);
        return 0;
    }

    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    inet_ntop(AF_INET, &sa->sin_addr, ip, (socklen_t)len);
    close(fd);
    return 0;
}

int platform_get_local_mac(const char *iface, char *mac, int len) {
    if (!iface || !mac || len <= 0) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd);
        snprintf(mac, (size_t)len, "00:00:00:00:00:00");
        return -1;
    }

    unsigned char *m = (unsigned char *)ifr.ifr_hwaddr.sa_data;
    snprintf(mac, (size_t)len, "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    close(fd);
    return 0;
}

int platform_get_gateway(char *ip, int len, char *mac, int mac_len) {
    if (!ip || len <= 0) return -1;
    char def_iface[IFNAMSIZ] = {0};
    char gw[INET_ADDRSTRLEN] = {0};

    if (parse_default_route(def_iface, sizeof(def_iface),
                            gw, sizeof(gw)) != 0 || !gw[0])
        return -1;

    snprintf(ip, (size_t)len, "%s", gw);
    if (mac && mac_len > 0) {
        mac[0] = '\0';
        /* Cekirdek komsu tablosundan SIOCGARP ile gateway MAC'i */
        platform_get_mac_for_ip(gw, def_iface, mac, mac_len);
    }
    return 0;
}

int platform_get_network_range(const char *iface, const char *local_ip,
                               char *range, int len) {
    if (!range || len <= 0) return -1;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) == 0 && ifap) {
        struct ifaddrs *pick = NULL;
        /* 1) iface + local_ip tam eslesmesi, 2) iface'in ilk IPv4'u */
        for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!ifa->ifa_name) continue;
            if (iface && iface[0] && strcmp(ifa->ifa_name, iface) != 0) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
            if (local_ip && local_ip[0] && strcmp(ip, local_ip) == 0) {
                pick = ifa;
                break;
            }
            if (!pick) pick = ifa;
        }
        if (pick) {
            struct sockaddr_in *sin = (struct sockaddr_in *)pick->ifa_addr;
            struct sockaddr_in *nm = (struct sockaddr_in *)pick->ifa_netmask;
            uint32_t mask_host = nm ? ntohl(nm->sin_addr.s_addr) : 0xFFFFFF00u;
            int prefix = nm ? prefix_from_mask(&nm->sin_addr) : 24;
            if (prefix <= 0 || prefix > 32) {
                mask_host = 0xFFFFFF00u;
                prefix = 24;
            }
            uint32_t net_host = ntohl(sin->sin_addr.s_addr) & mask_host;
            snprintf(range, (size_t)len, "%u.%u.%u.%u/%d",
                     (net_host >> 24) & 0xFF, (net_host >> 16) & 0xFF,
                     (net_host >> 8) & 0xFF, net_host & 0xFF, prefix);
            freeifaddrs(ifap);
            return 0;
        }
        freeifaddrs(ifap);
    }

    /* Fallback: /24 varsay */
    {
        int a = 0, b = 0, c = 0, d = 0;
        if (local_ip && sscanf(local_ip, "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
            snprintf(range, (size_t)len, "%d.%d.%d.0/24", a, b, c);
            return 0;
        }
    }
    return -1;
}

int platform_get_hostname(const char *ip, char *hostname, int len) {
    if (!ip || !hostname || len <= 0) return -1;
    hostname[0] = '\0';
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) return -1;

    char host[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), host, sizeof(host),
                    NULL, 0, 0) == 0) {
        /* IP'nin kendisini hostname olarak döndürmeyi engelle */
        if (strcmp(host, ip) != 0) {
            snprintf(hostname, (size_t)len, "%s", host);
            return 0;
        }
    }
    hostname[0] = '\0';
    return -1;
}

/* ========== Thread ========== */
int platform_thread_create(platform_thread_t *thread, void *(*func)(void*), void *arg) {
    return pthread_create(thread, NULL, func, arg);
}

void platform_thread_detach(platform_thread_t thread) {
    pthread_detach(thread);
}

int platform_thread_join(platform_thread_t thread) {
    return pthread_join(thread, NULL);
}

/* ========== Mutex ========== */
int platform_mutex_init(platform_mutex_t *mutex) {
    return pthread_mutex_init(mutex, NULL);
}

void platform_mutex_lock(platform_mutex_t *mutex) {
    pthread_mutex_lock(mutex);
}

void platform_mutex_unlock(platform_mutex_t *mutex) {
    pthread_mutex_unlock(mutex);
}

void platform_mutex_destroy(platform_mutex_t *mutex) {
    pthread_mutex_destroy(mutex);
}

/* ========== Ortak Fonksiyonlar ========== */
void platform_sleep_ms(unsigned int ms) {
    usleep(ms * 1000);
}

const char *platform_path_separator(void) {
    return "/";
}
