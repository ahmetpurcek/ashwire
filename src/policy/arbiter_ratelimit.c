/*
 * arbiter_ratelimit.c — Arbiter per-IP bant genisligi sinirlama.
 *
 * TEK YOL: tc/HTB + iptables mangle MARK. Userspace token-bucket yok,
 * sessiz fallback yok. Komutlar arbiter.c'deki tek yurutme yolundan
 * (dc_exec: fork + execv, kabuk yok) gecer.
 *
 * Kurulan yapi (LAN arayuzu = <if>):
 *
 *   INDIRME (gateway -> istemci)
 *     iptables -t mangle -A POSTROUTING -o <if> -d <ip> -j MARK --set-mark <m>
 *     tc qdisc  add dev <if> root handle 1: htb            (yoksa)
 *     tc class  replace dev <if> parent 1: classid 1:<s> htb rate <d>kbit ceil <d>kbit
 *     tc filter add dev <if> parent 1: protocol all handle <m> fw flowid 1:<s>
 *
 *   YUKLEME (istemci -> gateway)
 *     tc qdisc  add dev <if> handle ffff: ingress           (yoksa)
 *     tc filter add dev <if> parent ffff: pref 1 protocol all \
 *                u32 match u32 0 0 action mirred egress redirect dev ifb0
 *     tc qdisc  add dev ifb0 root handle 2: htb             (yoksa)
 *     tc class  replace dev ifb0 parent 2: classid 2:<s> htb rate <u>kbit ceil <u>kbit
 *     iptables -t mangle -A PREROUTING -i <if> -s <ip> -j MARK --set-mark <m>
 *     tc filter add dev ifb0 parent 2: protocol all handle <m> fw flowid 2:<s>
 *
 *   ifb0 secimi: tc ingress qdisc'i yalnizca police/drop yapabilir, HTB ile
 *   gercek sekillendirme yapamaz. Bu yuzden yukleme yonu ifb0'a yonlendirilip
 *   oradaki HTB class'i ile sinirlanir. ifb0 modulu/cihazi yoksa olusturulur;
 *   basarisiz olursa islem TAMAMEN geri alinir ve ARB_RL_ERR_IFB doner
 *   (kismi uygulama birakilmaz).
 *
 * Kaldirma: mark kurallari, filtreler ve class'lar tek tek silinir. Sonuc
 * tablo bosaldiginda bizim kurdugumuz kok qdisc / ingress / ifb0 de kaldirilir;
 * baska bir aracin kurdugu qdisc'e dokunulmaz (sahiplik bayraklari).
 *
 * Kilit: tek bir dc_rl_lock tabloyu, kompaksiyonu ve cekirdek durumunu
 * korur. Kayit basina ayri mutex KULLANILMAZ: kaldirma sirasinda dizi
 * sikistirildigi icin kayit basina kilit, tasinan kayitla yarisirdi.
 * Kilit altinda canli bir kayit memset ile sifirlanmaz; yalnizca yeni
 * ayrilan slot sifirlanir.
 */
#include "hands_off.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arbiter_internal.h"
#include "arbiter_backend.h"
#include "demo.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#define RL_TAG "[ARBITER][RL]"

/* tc class minor = mark'in alt 16 biti: 1..ARB_RL_MAX */
#define ARB_RL_MARK_BASE 0xAB000000u
#define ARB_RL_IFB       "ifb0"
#define ARB_RL_IFB_QDISC "2:"
#define ARB_RL_LAN_QDISC "1:"

static ArbiterRateLimitRule dc_rl[ARB_RL_MAX];
static int dc_rl_count = 0;
static platform_mutex_t dc_rl_lock;
static platform_mutex_t dc_rl_boot = PTHREAD_MUTEX_INITIALIZER;
static int dc_rl_inited = 0;

/* Arac yollari (bir kez cozulur): 0 = bilinmiyor, 1 = var, -1 = yok */
static char dc_tc_path[PATH_MAX];
static int  dc_tc_state = 0;
static char dc_ip_path[PATH_MAX];
static int  dc_ip_state = 0;
static char dc_mp_path[PATH_MAX];
static int  dc_mp_state = 0;

/* Cekirdek tarafinda BIZIM kurdugumuz nesneler (temizlikte yalnizca bunlar
 * kaldirilir; onceden var olan qdisc/ifb cihazina dokunulmaz). */
static int dc_rl_own_root = 0;
static int dc_rl_own_ingress = 0;
static int dc_rl_have_redirect = 0;
static int dc_rl_ifb_ready = 0;
static int dc_rl_own_ifb_dev = 0;
static int dc_rl_own_ifb_root = 0;

/* ==================================================================
 *   Arac cozumleme + komut yurutme
 * ================================================================== */

static int dc_rl_tool(const char *name, char *out, size_t outsz) {
    static const char *dirs[] = {
        "/usr/sbin", "/sbin", "/usr/bin", "/bin",
        "/usr/local/sbin", "/usr/local/bin", NULL
    };
    char cand[PATH_MAX];
    for (int i = 0; dirs[i]; i++) {
        snprintf(cand, sizeof(cand), "%s/%s", dirs[i], name);
        if (access(cand, X_OK) == 0) {
            strncpy(out, cand, outsz - 1);
            out[outsz - 1] = '\0';
            return 0;
        }
    }
    const char *path = getenv("PATH");
    if (path) {
        char buf[4096];
        strncpy(buf, path, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        char *save = NULL;
        for (char *d = strtok_r(buf, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
            if (!d[0]) continue;
            snprintf(cand, sizeof(cand), "%s/%s", d, name);
            if (access(cand, X_OK) == 0) {
                strncpy(out, cand, outsz - 1);
                out[outsz - 1] = '\0';
                return 0;
            }
        }
    }
    return -1;
}

/* tc bulunamazsa NULL: cagiran taraf ARB_RL_ERR_TC dondurur (sessiz yutma yok). */
static const char *dc_rl_tc(void) {
    if (dc_tc_state == 0) {
        if (dc_rl_tool("tc", dc_tc_path, sizeof(dc_tc_path)) == 0) {
            dc_tc_state = 1;
        } else {
            dc_tc_state = -1;
            fprintf(stderr, "%s tc binary bulunamadi — rate limit uygulanamaz\n", RL_TAG);
        }
    }
    return dc_tc_state == 1 ? dc_tc_path : NULL;
}

static const char *dc_rl_ip_tool(void) {
    if (dc_ip_state == 0) {
        dc_ip_state = (dc_rl_tool("ip", dc_ip_path, sizeof(dc_ip_path)) == 0) ? 1 : -1;
    }
    return dc_ip_state == 1 ? dc_ip_path : NULL;
}

static const char *dc_rl_modprobe(void) {
    if (dc_mp_state == 0) {
        dc_mp_state = (dc_rl_tool("modprobe", dc_mp_path, sizeof(dc_mp_path)) == 0) ? 1 : -1;
    }
    return dc_mp_state == 1 ? dc_mp_path : NULL;
}

/* dc_exec uzerinden tc komutu; basarisizlikta -1 (komut stderr'e loglanir). */
static int dc_tc_exec(char *const argv[]) {
    int rc = dc_exec(argv);
    if (rc != 0) {
        fprintf(stderr, "%s komut basarisiz (rc=%d):", RL_TAG, rc);
        for (int i = 0; argv[i] && i < 7; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, "\n");
        return -1;
    }
    return 0;
}

/* tc <obj> <op> dev <dev> <serbest argumanlar...> (NULL ile biter) */
static int dc_tc_cmd(const char *tc, const char *obj, const char *op,
                     const char *dev, ...) {
    char *argv[24];
    int n = 0;
    argv[n++] = (char *)tc;
    argv[n++] = (char *)obj;
    argv[n++] = (char *)op;
    if (dev && dev[0]) {
        argv[n++] = (char *)"dev";
        argv[n++] = (char *)dev;
    }
    va_list ap;
    va_start(ap, dev);
    const char *a;
    while ((a = va_arg(ap, const char *)) != NULL && n < 23) argv[n++] = (char *)a;
    va_end(ap);
    argv[n] = NULL;
    return dc_tc_exec(argv);
}

/* mangle MARK helpers removed: u32 L3 match filters are used directly on tc HTB/IFB */

/* ==================================================================
 *   Kok qdisc / ifb hatti
 * ================================================================== */

static int dc_rl_link_mbps(const char *iface) {
    char p[128];
    snprintf(p, sizeof(p), "/sys/class/net/%.63s/speed", iface);
    FILE *f = fopen(p, "r");
    if (!f) return 1000;
    int sp = 0;
    if (fscanf(f, "%d", &sp) != 1 || sp < 100 || sp > 100000) sp = 1000;
    fclose(f);
    return sp;
}

static int dc_rl_ensure_root(const char *tc, const char *iface) {
    char out[2048];
    char *show[] = {(char *)tc, "qdisc", "show", "dev", (char *)iface, NULL};
    if (dc_exec_out(show, out, sizeof(out)) != 0) return -1;

    if (!strstr(out, "htb 1:")) {
        /* Modern Linux interfaces (wlan0/eth0) already carry a default kernel
         * root qdisc (mq / fq_codel / noqueue / pfifo_fast), so 'add' returns
         * EEXIST. Use 'replace' with a link-speed default class 1:9999 so
         * non-throttled hosts remain completely unrestricted (including 2.5G/10G NICs). */
        char rate_str[32];
        snprintf(rate_str, sizeof(rate_str), "%dmbit", dc_rl_link_mbps(iface));
        if (dc_tc_cmd(tc, "qdisc", "replace", iface, "root", "handle", "1:",
                      "htb", "default", "9999", NULL) != 0)
            return -1;
        dc_tc_cmd(tc, "class", "replace", iface, "parent", "1:",
                  "classid", "1:9999", "htb", "rate", rate_str, "ceil",
                  rate_str, NULL);
        dc_rl_own_root = 1;
    }
    return 0;
}

/* ifb0 + ingress yonlendirmesi (yukleme yonu icin). Basarisizsa -1. */
static int dc_rl_ensure_ifb(const char *tc, const char *iface) {
    if (dc_rl_ifb_ready) return 0;

    /* ifb modulu (built-in olabilir; modprobe yoksa da denenir) */
    const char *mp = dc_rl_modprobe();
    if (mp) {
        char *a[] = {(char *)mp, "ifb", NULL};
        dc_exec(a);
    }

    const char *iptool = dc_rl_ip_tool();
    if (!iptool) {
        fprintf(stderr, "%s 'ip' binary bulunamadi — ifb kurulamaz\n", RL_TAG);
        return -1;
    }

    char out[2048];
    char *show_ifb[] = {(char *)iptool, "link", "show", (char *)ARB_RL_IFB, NULL};
    if (dc_exec_out(show_ifb, out, sizeof(out)) != 0) {
        char *add[] = {(char *)iptool, "link", "add", (char *)ARB_RL_IFB,
                       "type", "ifb", NULL};
        if (dc_exec(add) != 0) return -1;
        dc_rl_own_ifb_dev = 1;
    }
    {
        char *up[] = {(char *)iptool, "link", "set", (char *)ARB_RL_IFB, "up", NULL};
        if (dc_exec(up) != 0) return -1;
    }

    /* LAN ingress qdisc'i (yoksa) */
    char *qshow[] = {(char *)tc, "qdisc", "show", "dev", (char *)iface, NULL};
    if (dc_exec_out(qshow, out, sizeof(out)) != 0) return -1;
    if (!strstr(out, "ingress")) {
        if (dc_tc_cmd(tc, "qdisc", "add", iface, "handle", "ffff:",
                      "ingress", NULL) != 0)
            return -1;
        dc_rl_own_ingress = 1;
    }

    /* Tum ingress'i ifb0'a yonlendir. pref 1 kullanilir ki temizlikte
     * yalnizca BU filtre silinsin (baskasinin ingress filtresi kalmasin).
     * Once ayni pref varsa sil: onceki calismadan kalan filtre EEXIST
     * yuzunden yeniden kurulumu engellemesin. */
    dc_tc_cmd(tc, "filter", "del", iface, "parent", "ffff:", "pref", "1", NULL);
    if (dc_tc_cmd(tc, "filter", "add", iface, "parent", "ffff:", "pref", "1",
                  "protocol", "all", "u32", "match", "u32", "0", "0",
                  "action", "mirred", "egress", "redirect", "dev", ARB_RL_IFB,
                  NULL) != 0)
        return -1;
    dc_rl_have_redirect = 1;

    /* ifb0 kok htb (yoksa) — default 9999 sinirsiz sinifa gider */
    char *show2[] = {(char *)tc, "qdisc", "show", "dev", (char *)ARB_RL_IFB, NULL};
    if (dc_exec_out(show2, out, sizeof(out)) != 0) return -1;
    if (!strstr(out, "htb 2:")) {
        if (dc_tc_cmd(tc, "qdisc", "replace", ARB_RL_IFB, "root", "handle", "2:",
                      "htb", "default", "9999", NULL) != 0)
            return -1;
        dc_tc_cmd(tc, "class", "replace", ARB_RL_IFB, "parent", "2:",
                  "classid", "2:9999", "htb", "rate", "1000mbit", "ceil",
                  "1000mbit", NULL);
        dc_rl_own_ifb_root = 1;
    }

    dc_rl_ifb_ready = 1;
    return 0;
}

/* Tablo bosaldiginda: yalnizca bizim kurdugumuz nesneleri kaldir. */
static void dc_rl_teardown(void) {
    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();

    if (tc && have_iface && dc_rl_have_redirect) {
        dc_tc_cmd(tc, "filter", "del", iface, "parent", "ffff:", "pref", "1", NULL);
        dc_rl_have_redirect = 0;
    }
    if (tc && dc_rl_own_ifb_root) {
        dc_tc_cmd(tc, "qdisc", "del", ARB_RL_IFB, "root", NULL);
        dc_rl_own_ifb_root = 0;
    }
    if (tc && have_iface && dc_rl_own_ingress) {
        dc_tc_cmd(tc, "qdisc", "del", iface, "ingress", NULL);
        dc_rl_own_ingress = 0;
    }
    if (dc_rl_own_ifb_dev) {
        const char *iptool = dc_rl_ip_tool();
        if (iptool) {
            char *down[] = {(char *)iptool, "link", "set", (char *)ARB_RL_IFB,
                            "down", NULL};
            char *del[]  = {(char *)iptool, "link", "del", (char *)ARB_RL_IFB, NULL};
            dc_exec(down);
            dc_exec(del);
        }
        dc_rl_own_ifb_dev = 0;
    }
    dc_rl_ifb_ready = 0;
    if (tc && have_iface && dc_rl_own_root) {
        dc_tc_cmd(tc, "qdisc", "del", iface, "root", NULL);
        dc_rl_own_root = 0;
    }
}

/* The device behind an IPv4 address, if it is a neighbour and not the router: behind that address
 * would be everybody. */
static int dc_rl_mac(const char *iface, const char *ip, char out[18]) {
    struct arpreq q;
    memset(&q, 0, sizeof(q));
    struct sockaddr_in *a = (struct sockaddr_in *)&q.arp_pa;
    a->sin_family = AF_INET;
    snprintf(q.arp_dev, sizeof(q.arp_dev), "%.15s", iface);
    const int fd = inet_pton(AF_INET, ip, &a->sin_addr) == 1 ? socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
    if (fd < 0) return -1;
    const int ok = ioctl(fd, SIOCGARP, &q) == 0 && (q.arp_flags & ATF_COM);
    close(fd);
    const unsigned char *m = (const unsigned char *)q.arp_ha.sa_data;
    if (!ok || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) || arbiter_is_gateway_mac(m)) return -1;
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return 0;
}

/* All IPv6 of the device goes into the same class: one limit, however many addresses. */
static void dc_rl_ipv6(const char *tc, const char *dev, const char *parent, unsigned slot, const char *dir, const char *mac, const char *cls) {
    char prio[16];
    snprintf(prio, sizeof(prio), "%u", slot + ARB_RL_MAX);
    dc_tc_cmd(tc, "filter", "del", dev, "parent", parent, "prio", prio, NULL);
    if (mac) dc_tc_cmd(tc, "filter", "add", dev, "parent", parent, "protocol", "ipv6", "prio", prio, "u32", "match", "ether", dir, mac, "flowid", cls, NULL);
}

/* ==================================================================
 *   Cekirdek kural kur / sok  (dc_rl_lock tutulur)
 * ================================================================== */

static int dc_rl_kernel_apply(const char *tc, const char *ipt,
                              const char *iface, ArbiterRateLimitRule *r) {
    if (!r || !arbiter_validate_ip(r->target_ip)) return ARB_RL_ERR_ARGS;
    if (!iface || !arbiter_validate_iface(iface)) return ARB_RL_ERR_IFACE;
    if (demo_is_active()) {
        r->down_eff_kbps = r->down_kbps;
        r->up_eff_kbps = r->up_kbps;
        return ARB_RL_OK;
    }
    int is_v6 = arbiter_validate_ipv6(r->target_ip);
    int is_own = dc_is_own_ip_str(r->target_ip);
    const char *proto_kw = is_v6 ? "ipv6" : "ip";
    const char *match_kw = is_v6 ? "ip6"  : "ip";
    unsigned slot = r->mark & 0xFFFFu;
    char cls_lan[32], cls_ifb[32], rate[32], prio[16], ip_cidr[64];

    snprintf(cls_lan, sizeof(cls_lan), "1:%u", slot);
    snprintf(cls_ifb, sizeof(cls_ifb), "2:%u", slot);
    snprintf(prio, sizeof(prio), "%u", slot);
    snprintf(ip_cidr, sizeof(ip_cidr), "%s/%d", r->target_ip, is_v6 ? 128 : 32);
    char mac[18];
    const int by_mac = !is_v6 && !is_own && dc_rl_mac(iface, r->target_ip, mac) == 0;

    /* Direction mapping:
     * - Remote LAN host (MITM forwarded): egress(LAN) = download (dst=host), ingress(ifb0) = upload (src=host)
     * - Own host (this machine):          egress(LAN) = upload (src=own),    ingress(ifb0) = download (dst=own) */
    int egress_kbps  = is_own ? r->up_kbps   : r->down_kbps;
    int ingress_kbps = is_own ? r->down_kbps : r->up_kbps;
    const char *egress_dir  = is_own ? "src" : "dst";
    const char *ingress_dir = is_own ? "dst" : "src";

    /* --- Egress shaping on LAN root HTB --- */
    if (egress_kbps > 0) {
        if (dc_rl_ensure_root(tc, iface) != 0) return ARB_RL_ERR_TC;

        snprintf(rate, sizeof(rate), "%dkbit", egress_kbps);
        if (dc_tc_cmd(tc, "class", "replace", iface, "parent", "1:",
                      "classid", cls_lan, "htb", "rate", rate, "ceil", rate,
                      NULL) != 0)
            return ARB_RL_ERR_TC;

        dc_tc_cmd(tc, "filter", "del", iface, "parent", "1:", "prio", prio, NULL);
        if (dc_tc_cmd(tc, "filter", "add", iface, "parent", "1:", "protocol",
                      proto_kw, "prio", prio, "u32", "match", match_kw, egress_dir, ip_cidr,
                      "flowid", cls_lan, NULL) != 0)
            return ARB_RL_ERR_TC;
        if (by_mac) dc_rl_ipv6(tc, iface, "1:", slot, "dst", mac, cls_lan);
        if (is_own) r->up_eff_kbps = egress_kbps;
        else        r->down_eff_kbps = egress_kbps;
    }

    /* --- Ingress shaping on IFB0 --- */
    if (ingress_kbps > 0) {
        if (dc_rl_ensure_ifb(tc, iface) != 0) return ARB_RL_ERR_IFB;

        snprintf(rate, sizeof(rate), "%dkbit", ingress_kbps);
        if (dc_tc_cmd(tc, "class", "replace", ARB_RL_IFB, "parent", "2:",
                      "classid", cls_ifb, "htb", "rate", rate, "ceil", rate,
                      NULL) != 0)
            return ARB_RL_ERR_IFB;

        dc_tc_cmd(tc, "filter", "del", ARB_RL_IFB, "parent", "2:", "prio", prio, NULL);
        if (dc_tc_cmd(tc, "filter", "add", ARB_RL_IFB, "parent", "2:",
                      "protocol", proto_kw, "prio", prio, "u32", "match", match_kw, ingress_dir,
                      ip_cidr, "flowid", cls_ifb, NULL) != 0)
            return ARB_RL_ERR_IFB;
        if (by_mac) dc_rl_ipv6(tc, ARB_RL_IFB, "2:", slot, "src", mac, cls_ifb);
        if (is_own) r->down_eff_kbps = ingress_kbps;
        else        r->up_eff_kbps = ingress_kbps;
    }
    (void)ipt;
    return ARB_RL_OK;
}

/* Kaydin cekirdek tarafini tamamen sok. iface NULL ise iptables adimi atlanir
 * (arayuz kaybolduysa en azindan tc tarafi temizlenir). */
static void dc_rl_kernel_clear(const char *tc, const char *ipt,
                               const char *iface, ArbiterRateLimitRule *r) {
    if (demo_is_active() || !r->mark) {
        r->applied = 0;
        r->down_eff_kbps = 0;
        r->up_eff_kbps = 0;
        return;
    }

    unsigned slot = r->mark & 0xFFFFu;
    char cls_lan[32], cls_ifb[32], prio[16];
    snprintf(cls_lan, sizeof(cls_lan), "1:%u", slot);
    snprintf(cls_ifb, sizeof(cls_ifb), "2:%u", slot);
    snprintf(prio, sizeof(prio), "%u", slot);
    (void)ipt;

    if (tc && iface && iface[0]) {
        dc_tc_cmd(tc, "filter", "del", iface, "parent", "1:", "prio", prio, NULL);
        if (arbiter_validate_ipv4(r->target_ip)) dc_rl_ipv6(tc, iface, "1:", slot, NULL, NULL, NULL);
        dc_tc_cmd(tc, "class", "del", iface, "parent", "1:", "classid",
                  cls_lan, NULL);
        if (dc_rl_ifb_ready) {
            dc_tc_cmd(tc, "filter", "del", ARB_RL_IFB, "parent", "2:", "prio",
                      prio, NULL);
            if (arbiter_validate_ipv4(r->target_ip)) dc_rl_ipv6(tc, ARB_RL_IFB, "2:", slot, NULL, NULL, NULL);
            dc_tc_cmd(tc, "class", "del", ARB_RL_IFB, "parent", "2:",
                      "classid", cls_ifb, NULL);
        }
    }

    r->applied = 0;
    r->down_eff_kbps = 0;
    r->up_eff_kbps = 0;
    r->mark = 0;
}

/* ==================================================================
 *   Tablo yardimcilari (dc_rl_lock tutulur)
 * ================================================================== */

static int dc_rl_find_locked(const char *ip) {
    for (int i = 0; i < dc_rl_count; i++)
        if (strcmp(dc_rl[i].target_ip, ip) == 0) return i;
    return -1;
}

/* Kullanilmayan en kucuk class minor'ini bul (1..ARB_RL_MAX). */
static unsigned dc_rl_alloc_slot_locked(void) {
    for (unsigned s = 1; s <= (unsigned)ARB_RL_MAX; s++) {
        int used = 0;
        for (int i = 0; i < dc_rl_count; i++) {
            if ((dc_rl[i].mark & 0xFFFFu) == s) { used = 1; break; }
        }
        if (!used) return s;
    }
    return 0;
}

static void dc_rl_remove_locked(const char *ip, const char *tc,
                                const char *ipt, const char *iface) {
    int i = dc_rl_find_locked(ip);
    if (i < 0) return;
    dc_rl_kernel_clear(tc, ipt, iface, &dc_rl[i]);
    /* Dizi sikistirma: kayitlar kopyalanir, canli kayit sifirlanmaz. */
    for (int k = i; k < dc_rl_count - 1; k++) dc_rl[k] = dc_rl[k + 1];
    dc_rl_count--;
    if (dc_rl_count == 0) dc_rl_teardown();
}

static int dc_rl_valid_ip(const char *ip) {
    return arbiter_validate_ip(ip);
}

/* ==================================================================
 *   Yasam dongusu
 * ================================================================== */

void arbiter_ratelimit_init(void) {
    platform_mutex_lock(&dc_rl_boot);
    if (!dc_rl_inited) {
        memset(dc_rl, 0, sizeof(dc_rl));   /* tablo henuz kimseye acik degil */
        dc_rl_count = 0;
        platform_mutex_init(&dc_rl_lock);
        dc_rl_inited = 1;
    }
    platform_mutex_unlock(&dc_rl_boot);
}

void arbiter_ratelimit_cleanup(void) {
    if (!dc_rl_inited) return;

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    for (int i = 0; i < dc_rl_count; i++)
        dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, &dc_rl[i]);
    dc_rl_count = 0;
    dc_rl_teardown();
    platform_mutex_unlock(&dc_rl_lock);
    /* Preserve persisted SQLite rate limits across clean restarts */
}

/* ==================================================================
 *   Public API
 * ================================================================== */

int arbiter_ratelimit_set(const char *ip, int down_kbps, int up_kbps) {
    arbiter_ratelimit_init();
    if (!dc_rl_valid_ip(ip)) return ARB_RL_ERR_ARGS;
    if (down_kbps < 0 || up_kbps < 0) return ARB_RL_ERR_ARGS;
    if (down_kbps > ARB_RL_MAX_KBPS || up_kbps > ARB_RL_MAX_KBPS)
        return ARB_RL_ERR_ARGS;
    if (down_kbps == 0 && up_kbps == 0) {
        arbiter_ratelimit_remove(ip);
        return ARB_RL_OK;
    }
    if (hands_off(ip, NULL)) return ARB_RL_ERR_HANDS_OFF;

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc  = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    int rc = ARB_RL_OK;
    platform_mutex_lock(&dc_rl_lock);

    int idx = dc_rl_find_locked(ip);
    int existed = (idx >= 0);
    if (!existed) {
        if (dc_rl_count >= ARB_RL_MAX) {
            platform_mutex_unlock(&dc_rl_lock);
            return ARB_RL_ERR_FULL;
        }
        idx = dc_rl_count++;
        ArbiterRateLimitRule *n = &dc_rl[idx];
        memset(n, 0, sizeof(*n));          /* YENI slot: kimse okumuyor */
        strncpy(n->target_ip, ip, sizeof(n->target_ip) - 1);
        n->enabled = 1;
    }

    ArbiterRateLimitRule *r = &dc_rl[idx];

    /* Once ESKI degerlerle cekirdek kurallarini sok: boylece up_kbps 0'a
     * cekildiginde de eski yukleme class'i kaldirilir. */
    if (existed) dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, r);

    /* Mark/slot her zaman dolu olmali (onceki temizlik sifirlamis olabilir). */
    if (!r->mark) r->mark = ARB_RL_MARK_BASE | dc_rl_alloc_slot_locked();

    r->down_kbps = down_kbps;
    r->up_kbps = up_kbps;
    r->enabled = 1;
    r->error = ARB_RL_OK;
    r->applied = 0;

    if (demo_is_active()) {
        r->down_eff_kbps = r->down_kbps;
        r->up_eff_kbps = r->up_kbps;
        r->applied = 1;
        rc = ARB_RL_OK;
    } else if (!have_iface) {
        rc = ARB_RL_ERR_IFACE;
    } else if (!tc) {
        rc = ARB_RL_ERR_TC;
    } else {
        rc = dc_rl_kernel_apply(tc, ipt, iface, r);
        if (rc == ARB_RL_OK) {
            r->applied = 1;
        } else {
            /* Kismi kurulum birakma: ne varsa geri al ve baska aktif kural yoksa qdisc temizle. */
            dc_rl_kernel_clear(tc, ipt, iface, r);
            int any_applied = 0;
            for (int k = 0; k < dc_rl_count; k++)
                if (dc_rl[k].applied) { any_applied = 1; break; }
            if (!any_applied) dc_rl_teardown();
        }
    }

    if (rc != ARB_RL_OK) {
        r->error = rc;
        r->enabled = 0;   /* Failed rule must not trigger unnecessary ARP redirection */
    }

    platform_mutex_unlock(&dc_rl_lock);

    if (rc == ARB_RL_OK && !demo_is_active())
        storage_save_ratelimit(ip, (uint32_t)down_kbps, (uint32_t)up_kbps);
    if (rc == ARB_RL_OK) {
        fprintf(stderr, "%s %s -> down %dkbit / up %dkbit\n",
                RL_TAG, ip, down_kbps, up_kbps);
    }
    return rc;
}

int arbiter_ratelimit_get(const char *ip, ArbiterRateLimitRule *out) {
    arbiter_ratelimit_init();
    if (!ip || !out) return 0;
    platform_mutex_lock(&dc_rl_lock);
    int i = dc_rl_find_locked(ip);
    if (i >= 0) *out = dc_rl[i];           /* kilit altinda kopyala */
    platform_mutex_unlock(&dc_rl_lock);
    return i >= 0 ? 1 : 0;
}

void arbiter_ratelimit_remove(const char *ip) {
    arbiter_ratelimit_init();
    if (!ip || !ip[0]) return;

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    dc_rl_remove_locked(ip, tc, ipt, have_iface ? iface : NULL);
    platform_mutex_unlock(&dc_rl_lock);
    if (!demo_is_active()) storage_delete_ratelimit(ip);
}

void arbiter_ratelimit_clear_all(void) {
    arbiter_ratelimit_init();

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    for (int i = 0; i < dc_rl_count; i++)
        dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, &dc_rl[i]);
    dc_rl_count = 0;
    dc_rl_teardown();
    platform_mutex_unlock(&dc_rl_lock);
    /* Preserve persisted SQLite rate limits across clean restarts */
}

int arbiter_ratelimit_list(ArbiterRateLimitRule *out, int max, int *count) {
    arbiter_ratelimit_init();
    if (count) *count = 0;

    platform_mutex_lock(&dc_rl_lock);
    int n = 0;
    if (out && max > 0) {
        n = dc_rl_count < max ? dc_rl_count : max;
        if (n > 0) memcpy(out, dc_rl, (size_t)n * sizeof(*out));
    }
    if (count) *count = dc_rl_count;
    platform_mutex_unlock(&dc_rl_lock);
    return n;
}

const char *arbiter_ratelimit_strerror(int code) {
    switch (code) {
    case ARB_RL_OK:           return "ok";
    case ARB_RL_ERR_ARGS:     return "invalid IP or rate value";
    case ARB_RL_ERR_TC:       return "tc not found or command failed";
    case ARB_RL_ERR_IPTABLES: return "iptables unavailable";
    case ARB_RL_ERR_IFACE:    return "unknown network interface";
    case ARB_RL_ERR_IFB:      return "ifb/ingress setup failed";
    case ARB_RL_ERR_FULL:     return "rate limit table full";
    case ARB_RL_ERR_HANDS_OFF: return HANDS_OFF_WHY;
    case ARB_RL_ERR_NOTFOUND: return "entry not found";
    default:                  return "unknown error";
    }
}
