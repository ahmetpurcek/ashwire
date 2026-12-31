/*
 * arbiter_backend.c — Sprint 5: nftables ek katmani, DoH/DoT ve router API.
 *
 * Tasarim ilkesi: iptables ASHWIRE_SB kodu arbiter.c'de kalir; buradaki
 * nftables kodu onun yaninda ek bir katman olarak calisir. nft yoksa
 * hicbir sey degismez, mevcut iptables akisi aynen devam eder.
 */
#include "arbiter_backend.h"
#include "arbiter_internal.h"
#include "https_client.h"
#include "platform.h"
#include "demo.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

/* ==================== Dogrulama (input allowlist) ==================== */

int arbiter_validate_ipv4(const char *ip) {
    struct in_addr a;
    return (ip && ip[0] && inet_pton(AF_INET, ip, &a) == 1) ? 1 : 0;
}

int arbiter_validate_ipv6(const char *ip) {
    struct in6_addr a6;
    return (ip && ip[0] && strchr(ip, ':') != NULL &&
            inet_pton(AF_INET6, ip, &a6) == 1) ? 1 : 0;
}

int arbiter_validate_ip(const char *ip) {
    return arbiter_validate_ipv4(ip) || arbiter_validate_ipv6(ip);
}

int arbiter_validate_iface(const char *iface) {
    return platform_iface_is_valid(iface);
}

int arbiter_validate_domain(const char *domain) {
    if (!domain || !domain[0] || strlen(domain) >= 160) return 0;
    for (const unsigned char *p = (const unsigned char *)domain; *p; p++) {
        if (!(isalnum(*p) || *p == '.' || *p == '-' || *p == '_' || *p == '*'))
            return 0;
    }
    return 1;
}

int arbiter_validate_argv(const char *const argv[]) {
    if (!argv || !argv[0] || !argv[0][0]) return 0;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    static const char *const allowed[] = {
        "iptables", "ip6tables", "nft", "tc", "ip", "modprobe", NULL
    };
    int ok = 0;
    for (int i = 0; allowed[i]; i++)
        if (strcmp(base, allowed[i]) == 0) { ok = 1; break; }
    if (!ok) return 0;
    if (argv[0][0] == '/' && strstr(argv[0], "..")) return 0;
    for (int i = 0; argv[i]; i++) {
        size_t len = strlen(argv[i]);
        if (len == 0 || len > 1024) return 0;
        for (size_t k = 0; k < len; k++) {
            unsigned char c = (unsigned char)argv[i][k];
            if (c < 0x20 || c == 0x7f) return 0;   /* CR/LF/kontrol yok */
        }
    }
    return 1;
}

/* ==================== nftables ek katmani ==================== */

static char g_nft_path[PATH_MAX];
static int  g_nft_state = 0;      /* 0=bilinmiyor, 1=var, -1=yok */
static int  g_nft_ready = 0;
static int  g_nft_named_sets = 0;
static int  g_nft_v4_cnt = 0;
static int  g_nft_v6_cnt = 0;
static int  g_nft_pair_cnt = 0;
static int  g_doh_enabled = 0;
static int  g_doh_applied = 0;
static pthread_mutex_t g_nft_mu = PTHREAD_MUTEX_INITIALIZER;

int arbiter_nft_available(void) {
    if (g_nft_state != 0) return g_nft_state == 1;
    static const char *cand[] = {
        "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft", NULL
    };
    for (int i = 0; cand[i]; i++) {
        if (access(cand[i], X_OK) == 0) {
            snprintf(g_nft_path, sizeof(g_nft_path), "%s", cand[i]);
            g_nft_state = 1;
            return 1;
        }
    }
    g_nft_state = -1;
    return 0;
}

static int nft_execv(const char *arg1, ...) {
    if (!g_nft_ready && g_doh_applied == 0 && g_nft_state != 1) {
        if (!arbiter_nft_available()) return -1;
    }
    if (g_nft_state != 1) return -1;
    char *argv[32];
    int n = 0;
    argv[n++] = g_nft_path;
    va_list ap;
    va_start(ap, arg1);
    const char *a = arg1;
    while (a && n < 31) {
        argv[n++] = (char *)a;
        a = va_arg(ap, const char *);
    }
    va_end(ap);
    argv[n] = NULL;
    return dc_exec(argv);
}

int arbiter_nft_init(void) {
    if (!arbiter_nft_available()) return -1;
    if (g_nft_ready) return 0;

    /* Yetim kalmis eski tabloyu temizle; hata normaldir. */
    nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
    if (nft_execv("add", "table", "inet", "ashwire_sb", NULL) != 0)
        return -1;

    const char *hooks[] = { "input", "forward", "output" };
    for (int i = 0; i < 3; i++) {
        if (nft_execv("add", "chain", "inet", "ashwire_sb", hooks[i],
                      "{", "type", "filter", "hook", hooks[i],
                      "priority", "0", ";", "policy", "accept", ";", "}",
                      NULL) != 0) {
            nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
            return -1;
        }
    }
    if (nft_execv("add", "chain", "inet", "ashwire_sb", "ashwire_sb", NULL) != 0 ||
        nft_execv("add", "chain", "inet", "ashwire_sb", "ashwire_doh", NULL) != 0) {
        nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
        return -1;
    }

    /* Faz 4: O(1) nftables Named Sets for IPv4 + IPv6 + Victim-Dest Pairs (no handle fragility!) */
    int sets_ok = 1;
    if (nft_execv("add", "set", "inet", "ashwire_sb", "blocked_v4",
                  "{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "}", NULL) != 0)
        sets_ok = 0;
    if (nft_execv("add", "set", "inet", "ashwire_sb", "blocked_v6",
                  "{", "type", "ipv6_addr", ";", "flags", "timeout", ";", "}", NULL) != 0)
        sets_ok = 0;
    if (nft_execv("add", "set", "inet", "ashwire_sb", "blocked_pairs_v4",
                  "{", "type", "ipv4_addr", ".", "ipv4_addr", ";", "flags", "timeout", ";", "}", NULL) != 0)
        sets_ok = 0;
    if (nft_execv("add", "set", "inet", "ashwire_sb", "blocked_pairs_v6",
                  "{", "type", "ipv6_addr", ".", "ipv6_addr", ";", "flags", "timeout", ";", "}", NULL) != 0)
        sets_ok = 0;

    if (sets_ok) {
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb", "ip", "daddr", "@blocked_v4", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb", "ip", "saddr", "@blocked_v4", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb", "ip6", "daddr", "@blocked_v6", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb", "ip6", "saddr", "@blocked_v6", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip", "saddr", ".", "ip", "daddr", "@blocked_pairs_v4", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip", "daddr", ".", "ip", "saddr", "@blocked_pairs_v4", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip6", "saddr", ".", "ip6", "daddr", "@blocked_pairs_v6", "drop", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  "ip6", "daddr", ".", "ip6", "saddr", "@blocked_pairs_v6", "drop", NULL);
        g_nft_named_sets = 1;
    }

    for (int i = 0; i < 3; i++) {
        nft_execv("add", "rule", "inet", "ashwire_sb", hooks[i],
                  "jump", "ashwire_sb", NULL);
        nft_execv("add", "rule", "inet", "ashwire_sb", hooks[i],
                  "jump", "ashwire_doh", NULL);
    }
    g_nft_ready = 1;
    g_nft_v4_cnt = g_nft_v6_cnt = g_nft_pair_cnt = 0;
    if (g_doh_enabled) arbiter_doh_block_apply(1);
    fprintf(stderr, "[ARBITER] nftables ek katmani hazir (inet ashwire_sb, named_sets=%d)\n",
            g_nft_named_sets);
    return 0;
}

void arbiter_nft_cleanup(void) {
    if (g_nft_state == 1) {
        nft_execv("delete", "table", "inet", "ashwire_sb", NULL);
    }
    g_nft_ready = 0;
    g_nft_named_sets = 0;
    g_nft_v4_cnt = g_nft_v6_cnt = g_nft_pair_cnt = 0;
    g_doh_applied = 0;
}

void arbiter_nft_clear(void) {
    if (!g_nft_ready) return;
    if (g_nft_named_sets) {
        nft_execv("flush", "set", "inet", "ashwire_sb", "blocked_v4", NULL);
        nft_execv("flush", "set", "inet", "ashwire_sb", "blocked_v6", NULL);
        nft_execv("flush", "set", "inet", "ashwire_sb", "blocked_pairs_v4", NULL);
        nft_execv("flush", "set", "inet", "ashwire_sb", "blocked_pairs_v6", NULL);
    } else {
        nft_execv("flush", "chain", "inet", "ashwire_sb", "ashwire_sb", NULL);
    }
    g_nft_v4_cnt = g_nft_v6_cnt = g_nft_pair_cnt = 0;
}

int arbiter_nft_block_ip_ttl(const char *victim, const char *ip, int ttl_sec) {
    int ip_v4 = arbiter_validate_ipv4(ip);
    int ip_v6 = (!ip_v4) && arbiter_validate_ipv6(ip);
    if (!ip_v4 && !ip_v6) return -1;

    int is_all = (!victim || !victim[0] || strcmp(victim, "*") == 0);
    if (!is_all) {
        int v_v4 = arbiter_validate_ipv4(victim);
        int v_v6 = (!v_v4) && arbiter_validate_ipv6(victim);
        if ((ip_v4 && !v_v4) || (ip_v6 && !v_v6)) return -1;
    }
    if (!arbiter_nft_available()) return -1;
    if (!g_nft_ready && arbiter_nft_init() != 0) return -1;

    if (g_nft_named_sets) {
        char tbuf[24];
        if (ttl_sec > 0) snprintf(tbuf, sizeof(tbuf), "%ds", ttl_sec);
        if (is_all) {
            const char *setname = ip_v6 ? "blocked_v6" : "blocked_v4";
            int rc = (ttl_sec > 0)
                ? nft_execv("add", "element", "inet", "ashwire_sb", setname,
                            "{", ip, "timeout", tbuf, "}", NULL)
                : nft_execv("add", "element", "inet", "ashwire_sb", setname,
                            "{", ip, "}", NULL);
            if (rc != 0) return -1;
            if (ip_v6) g_nft_v6_cnt++;
            else       g_nft_v4_cnt++;
            return 0;
        }
        const char *pset = ip_v6 ? "blocked_pairs_v6" : "blocked_pairs_v4";
        int rc = (ttl_sec > 0)
            ? nft_execv("add", "element", "inet", "ashwire_sb", pset,
                        "{", victim, ".", ip, "timeout", tbuf, "}", NULL)
            : nft_execv("add", "element", "inet", "ashwire_sb", pset,
                        "{", victim, ".", ip, "}", NULL);
        if (rc != 0) return -1;
        g_nft_pair_cnt++;
        return 0;
    }

    /* Fallback if kernel nftables doesn't support timeout sets */
    const char *fam = ip_v6 ? "ip6" : "ip";
    if (is_all) {
        return nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                         fam, "daddr", ip, "drop", NULL) == 0 ? 0 : -1;
    }
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
                  fam, "saddr", victim, fam, "daddr", ip, "drop", NULL) != 0)
        return -1;
    nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_sb",
              fam, "saddr", ip, fam, "daddr", victim, "drop", NULL);
    return 0;
}

int arbiter_nft_block_ip(const char *victim, const char *ip) {
    return arbiter_nft_block_ip_ttl(victim, ip, 0);
}

static int nft_delete_rules_matching(const char *needle1, const char *needle2) {
    if (g_nft_state != 1 || !needle1 || !needle1[0]) return -1;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    char *argv[] = { g_nft_path, "-a", "list", "chain", "inet", "ashwire_sb", "ashwire_sb", NULL };
    if (!arbiter_validate_argv((const char *const *)argv)) {
        close(pfd[0]); close(pfd[1]);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        close(pfd[1]);
        execv(g_nft_path, argv);
        _exit(127);
    }
    close(pfd[1]);
    char *buf = (char *)calloc(1, 65536);
    size_t used = 0;
    if (buf) {
        while (used + 1 < 65536) {
            ssize_t n = read(pfd[0], buf + used, 65535 - used);
            if (n <= 0) break;
            used += (size_t)n;
        }
        buf[used] = '\0';
    }
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!buf || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return -1;
    }

    int deleted = 0;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (!strstr(line, needle1)) continue;
        if (needle2 && needle2[0] && !strstr(line, needle2)) continue;
        const char *hp = strstr(line, "# handle ");
        if (!hp) continue;
        hp += 9;
        while (*hp == ' ' || *hp == '\t') hp++;
        char hstr[24];
        size_t o = 0;
        while (isdigit((unsigned char)*hp) && o + 1 < sizeof(hstr)) hstr[o++] = *hp++;
        hstr[o] = '\0';
        if (o > 0 && nft_execv("delete", "rule", "inet", "ashwire_sb", "ashwire_sb",
                               "handle", hstr, NULL) == 0) {
            deleted++;
        }
    }
    free(buf);
    return deleted > 0 ? 0 : -1;
}

int arbiter_nft_unblock_ip(const char *victim, const char *ip) {
    int ip_v4 = arbiter_validate_ipv4(ip);
    int ip_v6 = (!ip_v4) && arbiter_validate_ipv6(ip);
    if (!g_nft_ready || (!ip_v4 && !ip_v6)) return -1;

    int is_all = (!victim || !victim[0] || strcmp(victim, "*") == 0);
    if (!is_all) {
        int v_v4 = arbiter_validate_ipv4(victim);
        int v_v6 = (!v_v4) && arbiter_validate_ipv6(victim);
        if ((ip_v4 && !v_v4) || (ip_v6 && !v_v6)) return -1;
    }

    if (g_nft_named_sets) {
        if (is_all) {
            const char *setname = ip_v6 ? "blocked_v6" : "blocked_v4";
            int rc = nft_execv("delete", "element", "inet", "ashwire_sb", setname,
                               "{", ip, "}", NULL);
            if (rc == 0) {
                if (ip_v6 && g_nft_v6_cnt > 0) g_nft_v6_cnt--;
                else if (ip_v4 && g_nft_v4_cnt > 0) g_nft_v4_cnt--;
            }
            return rc == 0 ? 0 : -1;
        }
        const char *pset = ip_v6 ? "blocked_pairs_v6" : "blocked_pairs_v4";
        int rc = nft_execv("delete", "element", "inet", "ashwire_sb", pset,
                           "{", victim, ".", ip, "}", NULL);
        if (rc == 0 && g_nft_pair_cnt > 0) g_nft_pair_cnt--;
        return rc == 0 ? 0 : -1;
    }

    const char *fam = ip_v6 ? "ip6" : "ip";
    char n1[96], n2[96];
    if (is_all) {
        snprintf(n1, sizeof(n1), "%s daddr %s", fam, ip);
        return nft_delete_rules_matching(n1, "drop");
    }
    int r1, r2;
    snprintf(n1, sizeof(n1), "%s saddr %s", fam, victim);
    snprintf(n2, sizeof(n2), "%s daddr %s", fam, ip);
    r1 = nft_delete_rules_matching(n1, n2);
    snprintf(n1, sizeof(n1), "%s saddr %s", fam, ip);
    snprintf(n2, sizeof(n2), "%s daddr %s", fam, victim);
    r2 = nft_delete_rules_matching(n1, n2);
    return (r1 == 0 || r2 == 0) ? 0 : -1;
}

void arbiter_nft_get_status(ArbiterNftStatus *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_nft_mu);
    out->available     = arbiter_nft_available();
    out->ready         = g_nft_ready;
    out->named_sets    = g_nft_named_sets;
    out->v4_elements   = g_nft_v4_cnt;
    out->v6_elements   = g_nft_v6_cnt;
    out->pair_elements = g_nft_pair_cnt;
    snprintf(out->table_name, sizeof(out->table_name), "inet ashwire_sb");
    pthread_mutex_unlock(&g_nft_mu);
}

/* ---------- Opsiyonel DoH/DoT engelleme -------------------------------- */

void arbiter_doh_block_set(int enable) {
    g_doh_enabled = enable ? 1 : 0;
}

int arbiter_doh_block_get(void) { return g_doh_enabled; }

static int find_bin(const char *const cands[], char *out, size_t sz) {
    for (int i = 0; cands[i]; i++) {
        if (access(cands[i], X_OK) == 0) {
            snprintf(out, sz, "%s", cands[i]);
            return 1;
        }
    }
    return 0;
}

static int ipt_doh_apply_family(const char *bin, int enable, const char *const list[]) {
    if (!bin || !bin[0]) return 0;
    char *chains[3] = { "INPUT", "FORWARD", "OUTPUT" };
    char *fl[] = { (char *)bin, "-F", "ASHWIRE_DOH", NULL };
    if (!enable) {
        dc_exec(fl);
        for (int i = 0; i < 3; i++) {
            char *del[] = { (char *)bin, "-D", chains[i], "-j", "ASHWIRE_DOH", NULL };
            dc_exec(del);
        }
        char *x[] = { (char *)bin, "-X", "ASHWIRE_DOH", NULL };
        dc_exec(x);
        return 1;
    }
    char *mk[] = { (char *)bin, "-N", "ASHWIRE_DOH", NULL };
    dc_exec(mk);
    dc_exec(fl);
    for (int i = 0; i < 3; i++) {
        char *chk[] = { (char *)bin, "-C", chains[i], "-j", "ASHWIRE_DOH", NULL };
        if (dc_exec(chk) != 0) {
            char *ins[] = { (char *)bin, "-I", chains[i], "1", "-j", "ASHWIRE_DOH", NULL };
            dc_exec(ins);
        }
    }
    int ok = 1;
    char *dot_u[] = { (char *)bin, "-A", "ASHWIRE_DOH", "-p", "udp", "--dport", "853", "-j", "DROP", NULL };
    char *dot_t[] = { (char *)bin, "-A", "ASHWIRE_DOH", "-p", "tcp", "--dport", "853", "-j", "DROP", NULL };
    if (dc_exec(dot_u) != 0) ok = 0;
    if (dc_exec(dot_t) != 0) ok = 0;
    for (int i = 0; list[i]; i++) {
        char *r_t[] = { (char *)bin, "-A", "ASHWIRE_DOH", "-d", (char *)list[i],
                        "-p", "tcp", "--dport", "443", "-j", "DROP", NULL };
        char *r_u[] = { (char *)bin, "-A", "ASHWIRE_DOH", "-d", (char *)list[i],
                        "-p", "udp", "--dport", "443", "-j", "DROP", NULL };
        if (dc_exec(r_t) != 0) ok = 0;
        if (dc_exec(r_u) != 0) ok = 0;
    }
    return ok;
}

int arbiter_doh_block_apply(int enable) {
    g_doh_enabled = enable ? 1 : 0;

    /* Expanded DoH IPv4 + IPv6 resolver blocklist (Cloudflare, Google, Quad9,
     * OpenDNS, AdGuard, NextDNS, Mullvad, ControlD, CleanBrowsing, LibreDNS). */
    static const char *const doh_v4[] = {
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11",
        "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
        "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
        "45.90.28.0/24", "45.90.30.0/24",
        "194.242.2.2", "194.242.2.3", "194.242.2.4",
        "76.76.2.0", "76.76.10.0",
        "185.228.168.9", "185.228.169.9", "185.228.168.168",
        "116.202.176.26", "146.112.41.2", NULL
    };
    static const char *const doh_v6[] = {
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2606:4700:4700::1112", "2606:4700:4700::1002",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2620:fe::fe", "2620:fe::9",
        "2620:119:35::35", "2620:119:53::53",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "2a07:a8c0::/32", "2a07:a8c1::/32",
        "2a0d:2a00:1::2", "2a0d:2a00:2::2", NULL
    };

    /* Fallback path: if nftables is unavailable, use iptables + ip6tables ASHWIRE_DOH chain */
    if (!g_nft_ready && (!arbiter_nft_available() || (g_doh_enabled && arbiter_nft_init() != 0))) {
        static const char *const ipt4_cands[] = { "/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables", NULL };
        static const char *const ipt6_cands[] = { "/usr/sbin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables", NULL };
        char b4[PATH_MAX] = "", b6[PATH_MAX] = "";
        int h4 = find_bin(ipt4_cands, b4, sizeof(b4));
        int h6 = find_bin(ipt6_cands, b6, sizeof(b6));
        if (!h4 && !h6) return g_doh_enabled ? -1 : 0;
        int ok4 = h4 ? ipt_doh_apply_family(b4, g_doh_enabled, doh_v4) : 1;
        int ok6 = h6 ? ipt_doh_apply_family(b6, g_doh_enabled, doh_v6) : 1;
        g_doh_applied = (g_doh_enabled && ok4 && ok6) ? 1 : 0;
        fprintf(stderr, "[ARBITER] DoH/DoT iptables+ip6tables fallback %s\n",
                g_doh_enabled ? (g_doh_applied ? "active" : "partial") : "cleared");
        return (!g_doh_enabled || g_doh_applied) ? 0 : -1;
    }

    /* Primary path: native nftables inet table (IPv4 + IPv6 unified) */
    nft_execv("flush", "chain", "inet", "ashwire_sb", "ashwire_doh", NULL);
    g_doh_applied = 0;
    if (!g_doh_enabled) return 0;

    int ok = 1;
    /* DoT: TCP/UDP 853 */
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                  "udp", "dport", "853", "drop", NULL) != 0) ok = 0;
    if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                  "tcp", "dport", "853", "drop", NULL) != 0) ok = 0;

    for (int i = 0; doh_v4[i]; i++) {
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip", "daddr", doh_v4[i], "tcp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip", "daddr", doh_v4[i], "udp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
    }
    for (int i = 0; doh_v6[i]; i++) {
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip6", "daddr", doh_v6[i], "tcp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
        if (nft_execv("add", "rule", "inet", "ashwire_sb", "ashwire_doh",
                      "ip6", "daddr", doh_v6[i], "udp", "dport", "443",
                      "drop", NULL) != 0) ok = 0;
    }
    g_doh_applied = ok;
    fprintf(stderr, "[ARBITER] DoH/DoT IPv4+IPv6 blocking %s\n", ok ? "active" : "partial");
    return ok ? 0 : -1;
}

/* ==================== Router / firewall HTTP backend ==================== */

static ArbiterBackendConfig g_cfg;
static int g_cfg_active = 0;
static ArbiterBackendCalls g_calls;
static platform_mutex_t g_cfg_lock;
static int g_cfg_lock_init = 0;

static void ab_cfg_lock(void) {
    if (!g_cfg_lock_init) {
        platform_mutex_init(&g_cfg_lock);
        g_cfg_lock_init = 1;
    }
    platform_mutex_lock(&g_cfg_lock);
}

static void ab_cfg_unlock(void) {
    platform_mutex_unlock(&g_cfg_lock);
}

static int ab_has_ctl(const char *s) {
    if (!s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 1;
    }
    return 0;
}

int arbiter_backend_parse_type(const char *name) {
    if (!name) return -1;
    if (!strcasecmp(name, "auto") || !strcasecmp(name, "local")) return ARB_BACKEND_AUTO;
    if (!strcasecmp(name, "iptables")) return ARB_BACKEND_IPTABLES;
    if (!strcasecmp(name, "nftables") || !strcasecmp(name, "nft"))
        return ARB_BACKEND_NFTABLES;
    if (!strcasecmp(name, "mikrotik")) return ARB_BACKEND_MIKROTIK;
    if (!strcasecmp(name, "opnsense")) return ARB_BACKEND_OPNSENSE;
    if (!strcasecmp(name, "pfsense")) return ARB_BACKEND_PFSENSE;
    if (!strcasecmp(name, "openwrt")) return ARB_BACKEND_OPENWRT;
    if (!strcasecmp(name, "unifi")) return ARB_BACKEND_UNIFI;
    return -1;
}

const char *arbiter_backend_type_name(ArbiterBackendType type) {
    switch (type) {
    case ARB_BACKEND_AUTO: return "auto";
    case ARB_BACKEND_IPTABLES: return "iptables";
    case ARB_BACKEND_NFTABLES: return "nftables";
    case ARB_BACKEND_MIKROTIK: return "mikrotik";
    case ARB_BACKEND_OPNSENSE: return "opnsense";
    case ARB_BACKEND_PFSENSE: return "pfsense";
    case ARB_BACKEND_OPENWRT: return "openwrt";
    case ARB_BACKEND_UNIFI: return "unifi";
    default: return "unknown";
    }
}

static void ab_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, sz, "%s", src);
}

int arbiter_backend_configure(const ArbiterBackendConfig *cfg) {
    if (!cfg) return -1;
    int t = (int)cfg->type;
    if (t < ARB_BACKEND_AUTO || t > ARB_BACKEND_UNIFI) return -1;
    if (t <= ARB_BACKEND_NFTABLES) {
        ab_cfg_lock();
        memset(&g_cfg, 0, sizeof(g_cfg));
        memset(&g_calls, 0, sizeof(g_calls));
        g_cfg.type = cfg->type;
        g_cfg_active = 0;
        ab_cfg_unlock();
        return 0;
    }
    if (!cfg->endpoint[0]) return -1;
    if (ab_has_ctl(cfg->token) || ab_has_ctl(cfg->username) || ab_has_ctl(cfg->password))
        return -1;
    if (cfg->endpoint[0]) {
        size_t el = strlen(cfg->endpoint);
        if (el >= sizeof(g_cfg.endpoint)) return -1;
        for (size_t i = 0; i < el; i++) {
            unsigned char c = (unsigned char)cfg->endpoint[i];
            if (c <= 0x20 || c == 0x7f || c == '"' || c == '\'') return -1;
        }
    }
    ab_cfg_lock();
    if (g_cfg.type != cfg->type || strcmp(g_cfg.endpoint, cfg->endpoint) != 0)
        memset(&g_calls, 0, sizeof(g_calls));
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.type = cfg->type;
    ab_copy(g_cfg.endpoint, sizeof(g_cfg.endpoint), cfg->endpoint);
    ab_copy(g_cfg.username, sizeof(g_cfg.username), cfg->username);
    ab_copy(g_cfg.password, sizeof(g_cfg.password), cfg->password);
    ab_copy(g_cfg.token, sizeof(g_cfg.token), cfg->token);
    g_cfg.tls_verify = cfg->tls_verify;
    g_cfg.timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 2500;
    g_cfg_active = 1;
    ab_cfg_unlock();
    return 0;
}

int arbiter_backend_configure_env(void) {
    const char *name = getenv("ASHWIRE_FW_BACKEND");
    if (!name || !name[0]) return 0;
    int type = arbiter_backend_parse_type(name);
    if (type < 0) {
        fprintf(stderr, "[ARBITER] Gecersiz ASHWIRE_FW_BACKEND: %s\n", name);
        return -1;
    }
    if (type == ARB_BACKEND_IPTABLES || type == ARB_BACKEND_NFTABLES ||
        type == ARB_BACKEND_AUTO)
        return 0;   /* yerel katmanlar arbiter.c/nft tarafindan yonetilir */
    ArbiterBackendConfig c;
    memset(&c, 0, sizeof(c));
    c.type = (ArbiterBackendType)type;
    ab_copy(c.endpoint, sizeof(c.endpoint), getenv("ASHWIRE_FW_ENDPOINT"));
    ab_copy(c.username, sizeof(c.username), getenv("ASHWIRE_FW_USER"));
    ab_copy(c.password, sizeof(c.password), getenv("ASHWIRE_FW_PASSWORD"));
    ab_copy(c.token, sizeof(c.token), getenv("ASHWIRE_FW_TOKEN"));
    const char *v = getenv("ASHWIRE_FW_TLS_VERIFY");
    c.tls_verify = (v && strcmp(v, "0") == 0) ? 0 : 1;
    const char *to = getenv("ASHWIRE_FW_TIMEOUT_MS");
    c.timeout_ms = (to && atoi(to) > 0) ? atoi(to) : 2500;
    if (arbiter_backend_configure(&c) != 0) {
        fprintf(stderr, "[ARBITER] Router backend yapilandirilamadi\n");
        return -1;
    }
    fprintf(stderr, "[ARBITER] Router backend: %s (%s)\n",
            arbiter_backend_type_name(c.type), c.endpoint);
    return 0;
}

int arbiter_backend_active(void) {
    ab_cfg_lock();
    int a = g_cfg_active;
    ab_cfg_unlock();
    return a;
}

ArbiterBackendType arbiter_backend_active_type(void) {
    ab_cfg_lock();
    ArbiterBackendType t = g_cfg_active ? g_cfg.type : ARB_BACKEND_AUTO;
    ab_cfg_unlock();
    return t;
}

void arbiter_backend_get_config(ArbiterBackendConfig *out) {
    ab_cfg_lock();
    *out = g_cfg;
    ab_cfg_unlock();
}

void arbiter_backend_get_calls(ArbiterBackendCalls *out) {
    ab_cfg_lock();
    *out = g_calls;
    ab_cfg_unlock();
}

void arbiter_backend_cleanup(void) {
    ab_cfg_lock();
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg_active = 0;
    ab_cfg_unlock();
}

/* ---- Kucuk HTTP/HTTPS istemcisi + Base64 ---- */

static void ab_b64_encode(const char *in, char *out, size_t outsz) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in), o = 0;
    for (size_t i = 0; i < len && o + 4 < outsz; i += 3) {
        unsigned v = ((unsigned char)in[i]) << 16;
        if (i + 1 < len) v |= ((unsigned char)in[i + 1]) << 8;
        if (i + 2 < len) v |= (unsigned char)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
}

static int ab_parse_url(const char *url, int *is_tls, char *host, size_t hsz,
                        int *port, char *base_path, size_t psz) {
    if (!url || !url[0]) return -1;
    const char *p = url;
    *is_tls = 0;
    if (!strncasecmp(p, "https://", 8)) { *is_tls = 1; p += 8; }
    else if (!strncasecmp(p, "http://", 7)) { *is_tls = 0; p += 7; }
    else return -1;
    const char *slash = strchr(p, '/');
    const char *end = slash ? slash : p + strlen(p);
    const char *colon = NULL;
    for (const char *q = p; q < end; q++) if (*q == ':') colon = q;
    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(end - p);
    if (hlen == 0 || hlen >= hsz) return -1;
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)p[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == ':' || c == '_'))
            return -1;
    }
    memcpy(host, p, hlen); host[hlen] = '\0';
    if (host[0] == '-' || host[0] == '.') return -1;
    *port = *is_tls ? 443 : 80;
    if (colon) {
        int pv = atoi(colon + 1);
        if (pv <= 0 || pv > 65535) return -1;
        *port = pv;
    }
    if (slash) ab_copy(base_path, psz, slash);
    else base_path[0] = '\0';
    return 0;
}

static int ab_http_req(const ArbiterBackendConfig *cfg, const char *method,
                       const char *api_path, const char *extra_hdrs,
                       const char *body, char *resp, size_t resp_sz) {
    int is_tls = 0, port = 0;
    char host[128], base_path[128];
    if (ab_parse_url(cfg->endpoint, &is_tls, host, sizeof(host),
                     &port, base_path, sizeof(base_path)) != 0)
        return -1;
    if (!api_path || api_path[0] != '/') return -1;

    int v6 = strchr(host, ':') != NULL;
    char full_url[640];
    snprintf(full_url, sizeof(full_url), "%s://%s%s%s:%d%s%s",
             is_tls ? "https" : "http",
             v6 ? "[" : "", host, v6 ? "]" : "", port,
             base_path, api_path);

    char hdrs[1600] = "";
    size_t hpos = 0;
    if (body) {
        int n = snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Content-Type: application/json\r\n");
        if (n > 0) hpos += (size_t)n;
    }
    if (!extra_hdrs || !strstr(extra_hdrs, "Cookie:")) {
        if (cfg->token[0]) {
            int n = snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Bearer %s\r\n", cfg->token);
            if (n > 0 && hpos + (size_t)n < sizeof(hdrs)) hpos += (size_t)n;
        } else if (cfg->username[0]) {
            char cred[256], b64[384];
            snprintf(cred, sizeof(cred), "%s:%s", cfg->username, cfg->password);
            ab_b64_encode(cred, b64, sizeof(b64));
            int n = snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "Authorization: Basic %s\r\n", b64);
            if (n > 0 && hpos + (size_t)n < sizeof(hdrs)) hpos += (size_t)n;
        }
    }
    if (extra_hdrs && extra_hdrs[0]) {
        snprintf(hdrs + hpos, sizeof(hdrs) - hpos, "%s", extra_hdrs);
    }

    char raw_hdrs[2048] = "";
    HttpsRequest rq;
    memset(&rq, 0, sizeof(rq));
    rq.method = (method && method[0]) ? method : (body ? "POST" : "GET");
    rq.url = full_url;
    rq.headers = hdrs[0] ? hdrs : NULL;
    rq.body = body;
    rq.allow_http = 1;
    rq.insecure_tls = !cfg->tls_verify;
    rq.timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 4000;
    rq.no_redirects = 1;
    rq.max_reply = 65536;
    if (resp && resp_sz > 1) {
        rq.resp_headers = raw_hdrs;
        rq.resp_headers_sz = sizeof(raw_hdrs);
    }

    char *reply = NULL;
    char err[128] = "";
    int code = https_send(&rq, &reply, err, sizeof(err));
    if (resp && resp_sz > 1) {
        if (code >= 0) {
            snprintf(resp, resp_sz, "%s\r\n\r\n%s", raw_hdrs, reply ? reply : "");
        } else {
            resp[0] = '\0';
        }
    }
    free(reply);
    return (code >= 200 && code < 300) ? 0 : -1;
}

static void ab_json_escape(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    size_t o = 0;
    if (!in) { out[0] = '\0'; return; }
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        if (*p == '"' || *p == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\'; out[o++] = (char)*p;
        } else if (*p < 0x20) {
            if (o + 6 >= outsz) break;
            o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", *p);
        } else {
            out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
}

static int ab_extract_hdr(const char *resp, const char *name, char *out, size_t outsz) {
    if (!resp || !name || !out || outsz == 0) return 0;
    out[0] = '\0';
    size_t nlen = strlen(name);
    for (const char *p = resp; p && *p; ) {
        const char *nl = strstr(p, "\r\n");
        if (p == nl) break; /* end of headers */
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            const char *end = nl ? nl : (v + strlen(v));
            /* For Set-Cookie, keep name=value before ';' */
            const char *semi = (strcasecmp(name, "Set-Cookie") == 0) ? memchr(v, ';', (size_t)(end - v)) : NULL;
            if (semi && semi < end) end = semi;
            size_t len = (size_t)(end - v);
            if (len >= outsz) len = outsz - 1;
            memcpy(out, v, len);
            out[len] = '\0';
            return 1;
        }
        p = nl ? (nl + 2) : NULL;
    }
    return 0;
}

static int ab_extract_json_id(const char *resp, const char *key, char *out, size_t outsz) {
    if (!resp || !key || !out || outsz == 0) return 0;
    out[0] = '\0';
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(resp, pat);
    if (!p) return 0;
    p += strlen(pat);
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < outsz) out[o++] = *p++;
    out[o] = '\0';
    return o > 0;
}

/* UniFi Controller login -> Cookie + X-Csrf-Token */
static int ab_unifi_login(const ArbiterBackendConfig *cfg, char *hdrs_out, size_t hdrs_sz) {
    char u[128], p[128], body[320], resp[4096] = {0};
    ab_json_escape(cfg->username, u, sizeof(u));
    ab_json_escape(cfg->password, p, sizeof(p));
    snprintf(body, sizeof(body), "{\"username\":\"%s\",\"password\":\"%s\"}", u, p);
    if (ab_http_req(cfg, "POST", "/api/auth/login", NULL, body, resp, sizeof(resp)) != 0 &&
        ab_http_req(cfg, "POST", "/api/login", NULL, body, resp, sizeof(resp)) != 0)
        return -1;
    char cookie[512] = {0}, csrf[256] = {0};
    ab_extract_hdr(resp, "Set-Cookie", cookie, sizeof(cookie));
    ab_extract_hdr(resp, "X-Csrf-Token", csrf, sizeof(csrf));
    if (cookie[0] && csrf[0])
        snprintf(hdrs_out, hdrs_sz, "Cookie: %s\r\nX-Csrf-Token: %s\r\n", cookie, csrf);
    else if (cookie[0])
        snprintf(hdrs_out, hdrs_sz, "Cookie: %s\r\n", cookie);
    else if (csrf[0])
        snprintf(hdrs_out, hdrs_sz, "X-Csrf-Token: %s\r\n", csrf);
    else
        hdrs_out[0] = '\0';
    return 0;
}

static void ab_uci_safe_id(const char *src, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    size_t j = 0;
    for (size_t i = 0; src && src[i] && j + 1 < outsz; i++) {
        unsigned char c = (unsigned char)src[i];
        out[j++] = isalnum(c) ? (char)c : '_';
    }
    out[j] = '\0';
}

/* Extract JSON string or integer field from a single JSON object containing match_val */
static int ab_extract_matching_json_id(const char *resp, const char *match_val,
                                       const char *id_key, char *out, size_t outsz) {
    if (!resp || !match_val || !match_val[0] || !id_key || !out || outsz == 0) return 0;
    out[0] = '\0';
    const char *hit = strstr(resp, match_val);
    while (hit) {
        /* Find enclosing '{' and '}' of the rule object */
        const char *obj_start = hit;
        while (obj_start > resp && *obj_start != '{') obj_start--;
        const char *obj_end = strchr(hit, '}');
        if (obj_start && *obj_start == '{' && obj_end && obj_end > obj_start) {
            char pat[48];
            snprintf(pat, sizeof(pat), "\"%s\"", id_key);
            const char *idp = strstr(obj_start, pat);
            while (idp && idp < obj_end) {
                const char *v = idp + strlen(pat);
                while (v < obj_end && (*v == ' ' || *v == '\t')) v++;
                if (v < obj_end && *v == ':') {
                    v++;
                    while (v < obj_end && (*v == ' ' || *v == '\t')) v++;
                    size_t o = 0;
                    if (v < obj_end && *v == '"') {
                        v++;
                        while (v < obj_end && *v && *v != '"' && o + 1 < outsz) out[o++] = *v++;
                    } else if (v < obj_end && (*v == '-' || isdigit((unsigned char)*v))) {
                        while (v < obj_end && (isdigit((unsigned char)*v) || *v == '-') && o + 1 < outsz)
                            out[o++] = *v++;
                    }
                    out[o] = '\0';
                    if (o > 0) return 1;
                }
                idp = strstr(idp + 1, pat);
            }
        }
        hit = strstr(hit + 1, match_val);
    }
    return 0;
}

static int ab_ubus_ok(const char *resp) {
    if (!resp || !resp[0]) return 1;
    if (strstr(resp, "\"error\"") != NULL) return 0;
    return 1;
}

/* Full protocol-accurate router drivers: block + commit/reconfigure/reload */
static int ab_driver_block(const ArbiterBackendConfig *cfg, const char *victim,
                           const char *ip, const char *domain) {
    if (!arbiter_validate_ipv4(ip)) return -1;
    int is_wild = (!victim || !victim[0] || strcmp(victim, "*") == 0);
    if (!is_wild && !arbiter_validate_ipv4(victim))
        return -1;
    if (domain && !arbiter_validate_domain(domain)) domain = "*";
    char dv[80], dd[180], body[1024];
    ab_json_escape(is_wild ? "*" : victim, dv, sizeof(dv));
    ab_json_escape(domain ? domain : "ashwire", dd, sizeof(dd));

    switch (cfg->type) {
    case ARB_BACKEND_MIKROTIK:
        if (!is_wild) {
            /* Per-victim scoped forward drop rule (does not block other LAN devices) */
            snprintf(body, sizeof(body),
                     "{\"chain\":\"forward\",\"action\":\"drop\","
                     "\"src-address\":\"%s\",\"dst-address\":\"%s\","
                     "\"comment\":\"ashwire_sb:%s:%s\"}",
                     dv, ip, dv, ip);
            return ab_http_req(cfg, "POST", "/rest/ip/firewall/filter/add",
                               NULL, body, NULL, 0);
        }
        snprintf(body, sizeof(body),
                 "{\"list\":\"ashwire_sb\",\"address\":\"%s\",\"comment\":\"%s:%s\"}",
                 ip, dv, dd);
        return ab_http_req(cfg, "POST", "/rest/ip/firewall/address-list/add",
                           NULL, body, NULL, 0);

    case ARB_BACKEND_OPNSENSE:
        if (!is_wild) {
            /* Per-victim firewall filter rule instead of global LAN alias */
            snprintf(body, sizeof(body),
                     "{\"rule\":{\"enabled\":\"1\",\"action\":\"block\",\"quick\":\"1\","
                     "\"interface\":\"lan\",\"direction\":\"in\",\"ipprotocol\":\"inet\","
                     "\"source_net\":\"%s/32\",\"destination_net\":\"%s/32\","
                     "\"description\":\"ashwire_sb:%s:%s\"}}",
                     dv, ip, dv, ip);
            if (ab_http_req(cfg, "POST", "/api/firewall/filter/addRule",
                            NULL, body, NULL, 0) != 0)
                return -1;
            return ab_http_req(cfg, "POST", "/api/firewall/filter/apply",
                               NULL, "{}", NULL, 0);
        }
        snprintf(body, sizeof(body),
                 "{\"address\":\"%s\",\"description\":\"%s:%s\"}", ip, dv, dd);
        if (ab_http_req(cfg, "POST", "/api/firewall/alias_util/add/ashwire_sb",
                        NULL, body, NULL, 0) != 0)
            return -1;
        return ab_http_req(cfg, "POST", "/api/firewall/alias/reconfigure",
                           NULL, "{}", NULL, 0);

    case ARB_BACKEND_PFSENSE:
        if (!is_wild) {
            snprintf(body, sizeof(body),
                     "{\"type\":\"block\",\"interface\":[\"lan\"],\"ipprotocol\":\"inet\","
                     "\"source\":\"%s/32\",\"destination\":\"%s/32\","
                     "\"descr\":\"ashwire_sb:%s:%s\"}",
                     dv, ip, dv, ip);
            if (ab_http_req(cfg, "POST", "/api/v2/firewall/rule",
                            NULL, body, NULL, 0) != 0)
                return -1;
            return ab_http_req(cfg, "POST", "/api/v2/firewall/apply",
                               NULL, "{}", NULL, 0);
        }
        snprintf(body, sizeof(body),
                 "{\"alias\":\"ashwire_sb\",\"address\":\"%s\",\"detail\":\"%s:%s\"}",
                 ip, dv, dd);
        if (ab_http_req(cfg, "POST", "/api/v2/firewall/alias_util/add",
                        NULL, body, NULL, 0) != 0)
            return -1;
        return ab_http_req(cfg, "POST", "/api/v2/firewall/apply",
                           NULL, "{}", NULL, 0);

    case ARB_BACKEND_OPENWRT: {
        char tok_esc[256], ip_id[64], v_id[64], sec[128];
        ab_json_escape(cfg->token, tok_esc, sizeof(tok_esc));
        ab_uci_safe_id(ip, ip_id, sizeof(ip_id));
        if (!is_wild) {
            ab_uci_safe_id(victim, v_id, sizeof(v_id));
            snprintf(sec, sizeof(sec), "ashwire_%s_%s", v_id, ip_id);
            snprintf(body, sizeof(body),
                     "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"add\","
                     "{\"config\":\"firewall\",\"type\":\"rule\",\"name\":\"%s\",\"values\":"
                     "{\"name\":\"ashwire_sb\",\"src\":\"lan\",\"dest\":\"wan\","
                     "\"src_ip\":\"%s\",\"dest_ip\":\"%s\",\"target\":\"DROP\"}}]}",
                     tok_esc, sec, dv, ip);
        } else {
            snprintf(sec, sizeof(sec), "ashwire_%s", ip_id);
            snprintf(body, sizeof(body),
                     "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"add\","
                     "{\"config\":\"firewall\",\"type\":\"rule\",\"name\":\"%s\",\"values\":"
                     "{\"name\":\"ashwire_sb\",\"src\":\"lan\",\"dest\":\"wan\",\"dest_ip\":\"%s\",\"target\":\"DROP\"}}]}",
                     tok_esc, sec, ip);
        }
        char uresp[1024] = {0};
        if (ab_http_req(cfg, "POST", "/ubus", NULL, body, uresp, sizeof(uresp)) != 0 || !ab_ubus_ok(uresp))
            return -1;
        snprintf(body, sizeof(body),
                 "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"commit\",{\"config\":\"firewall\"}]}",
                 tok_esc);
        if (ab_http_req(cfg, "POST", "/ubus", NULL, body, uresp, sizeof(uresp)) != 0 || !ab_ubus_ok(uresp))
            return -1;
        snprintf(body, sizeof(body),
                 "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"call\",\"params\":[\"%s\",\"service\",\"event\",{\"type\":\"config.change\",\"data\":{\"package\":\"firewall\"}}]}",
                 tok_esc);
        return (ab_http_req(cfg, "POST", "/ubus", NULL, body, uresp, sizeof(uresp)) == 0 && ab_ubus_ok(uresp)) ? 0 : -1;
    }

    case ARB_BACKEND_UNIFI: {
        char hdrs[1024] = {0};
        if (ab_unifi_login(cfg, hdrs, sizeof(hdrs)) != 0) return -1;
        if (is_wild) {
            /* Omit src_address on wildcard — UniFi rejects literal "*" */
            snprintf(body, sizeof(body),
                     "{\"name\":\"ashwire_sb_all_%s\",\"action\":\"drop\",\"ruleset\":\"LAN_OUT\","
                     "\"dst_address\":\"%s\",\"enabled\":true}",
                     ip, ip);
        } else {
            snprintf(body, sizeof(body),
                     "{\"name\":\"ashwire_sb_%s_%s\",\"action\":\"drop\",\"ruleset\":\"LAN_OUT\","
                     "\"src_address\":\"%s\",\"dst_address\":\"%s\",\"enabled\":true}",
                     dv, ip, dv, ip);
        }
        return ab_http_req(cfg, "POST", "/proxy/network/api/s/default/rest/firewallrule",
                           hdrs, body, NULL, 0);
    }
    default:
        return -1;
    }
}

int arbiter_backend_block_ip(const char *victim, const char *ip,
                             const char *domain) {
    ArbiterBackendConfig cfg_copy;
    ab_cfg_lock();
    int active = g_cfg_active;
    cfg_copy = g_cfg;
    ab_cfg_unlock();
    if (!active || cfg_copy.type <= ARB_BACKEND_NFTABLES) return -1;
    int rc = ab_driver_block(&cfg_copy, victim, ip, domain);
    ab_cfg_lock();
    if (rc == 0) { g_calls.ok++; g_calls.last_ok = time(NULL); }
    else         { g_calls.failed++; g_calls.last_failed = time(NULL); }
    ab_cfg_unlock();
    return rc;
}

int arbiter_backend_unblock_ip(const char *victim, const char *ip) {
    if (!arbiter_validate_ipv4(ip)) return -1;
    int is_wild = (!victim || !victim[0] || strcmp(victim, "*") == 0);
    if (!is_wild && !arbiter_validate_ipv4(victim)) return -1;
    ArbiterBackendConfig cfg_copy;
    ab_cfg_lock();
    int active = g_cfg_active;
    cfg_copy = g_cfg;
    ab_cfg_unlock();
    if (!active || cfg_copy.type <= ARB_BACKEND_NFTABLES) return -1;

    char body[1024];
    size_t resp_sz = 65536;
    char *resp = (char *)calloc(1, resp_sz);
    if (!resp) return -1;
    int rc = -1;
    switch (cfg_copy.type) {
    case ARB_BACKEND_MIKROTIK: {
        if (!is_wild) {
            char qpath[256], tag[128], rid[64] = {0};
            snprintf(tag, sizeof(tag), "ashwire_sb:%s:%s", victim, ip);
            snprintf(qpath, sizeof(qpath), "/rest/ip/firewall/filter?comment=%s", tag);
            if (ab_http_req(&cfg_copy, "GET", qpath, NULL, NULL, resp, resp_sz) != 0) break;
            if (!ab_extract_matching_json_id(resp, tag, ".id", rid, sizeof(rid))) break;
            char dpath[256];
            snprintf(dpath, sizeof(dpath), "/rest/ip/firewall/filter/%s", rid);
            rc = ab_http_req(&cfg_copy, "DELETE", dpath, NULL, NULL, NULL, 0);
            break;
        }
        char qpath[256];
        snprintf(qpath, sizeof(qpath), "/rest/ip/firewall/address-list?list=ashwire_sb&address=%s", ip);
        if (ab_http_req(&cfg_copy, "GET", qpath, NULL, NULL, resp, resp_sz) != 0) break;
        char rid[64] = {0};
        if (!ab_extract_matching_json_id(resp, ip, ".id", rid, sizeof(rid))) break;
        char dpath[256];
        snprintf(dpath, sizeof(dpath), "/rest/ip/firewall/address-list/%s", rid);
        rc = ab_http_req(&cfg_copy, "DELETE", dpath, NULL, NULL, NULL, 0);
        break;
    }
    case ARB_BACKEND_OPNSENSE:
        if (!is_wild) {
            char tag[128], uuid[64] = {0}, dpath[256];
            snprintf(tag, sizeof(tag), "ashwire_sb:%s:%s", victim, ip);
            if (ab_http_req(&cfg_copy, "GET", "/api/firewall/filter/searchRule", NULL, NULL, resp, resp_sz) != 0)
                break;
            if (!ab_extract_matching_json_id(resp, tag, "uuid", uuid, sizeof(uuid))) break;
            snprintf(dpath, sizeof(dpath), "/api/firewall/filter/delRule/%s", uuid);
            if (ab_http_req(&cfg_copy, "POST", dpath, NULL, "{}", NULL, 0) != 0) break;
            rc = ab_http_req(&cfg_copy, "POST", "/api/firewall/filter/apply", NULL, "{}", NULL, 0);
            break;
        }
        snprintf(body, sizeof(body), "{\"address\":\"%s\"}", ip);
        if (ab_http_req(&cfg_copy, "POST", "/api/firewall/alias_util/delete/ashwire_sb",
                        NULL, body, NULL, 0) != 0)
            break;
        rc = ab_http_req(&cfg_copy, "POST", "/api/firewall/alias/reconfigure",
                         NULL, "{}", NULL, 0);
        break;

    case ARB_BACKEND_PFSENSE:
        if (!is_wild) {
            char tag[128], rid[64] = {0}, dpath[256];
            snprintf(tag, sizeof(tag), "ashwire_sb:%s:%s", victim, ip);
            if (ab_http_req(&cfg_copy, "GET", "/api/v2/firewall/rules", NULL, NULL, resp, resp_sz) != 0)
                break;
            if (!ab_extract_matching_json_id(resp, tag, "id", rid, sizeof(rid))) break;
            snprintf(dpath, sizeof(dpath), "/api/v2/firewall/rule?id=%s", rid);
            if (ab_http_req(&cfg_copy, "DELETE", dpath, NULL, NULL, NULL, 0) != 0) break;
            rc = ab_http_req(&cfg_copy, "POST", "/api/v2/firewall/apply", NULL, "{}", NULL, 0);
            break;
        }
        snprintf(body, sizeof(body), "{\"alias\":\"ashwire_sb\",\"address\":\"%s\"}", ip);
        if (ab_http_req(&cfg_copy, "DELETE", "/api/v2/firewall/alias_util/delete",
                        NULL, body, NULL, 0) != 0)
            break;
        rc = ab_http_req(&cfg_copy, "POST", "/api/v2/firewall/apply",
                         NULL, "{}", NULL, 0);
        break;

    case ARB_BACKEND_OPENWRT: {
        char tok_esc[256], ip_id[64], v_id[64], sec[128];
        ab_json_escape(cfg_copy.token, tok_esc, sizeof(tok_esc));
        ab_uci_safe_id(ip, ip_id, sizeof(ip_id));
        if (!is_wild) {
            ab_uci_safe_id(victim, v_id, sizeof(v_id));
            snprintf(sec, sizeof(sec), "ashwire_%s_%s", v_id, ip_id);
        } else {
            snprintf(sec, sizeof(sec), "ashwire_%s", ip_id);
        }
        snprintf(body, sizeof(body),
                 "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"delete\","
                 "{\"config\":\"firewall\",\"section\":\"%s\"}]}",
                 tok_esc, sec);
        if (ab_http_req(&cfg_copy, "POST", "/ubus", NULL, body, resp, resp_sz) != 0 || !ab_ubus_ok(resp)) break;
        snprintf(body, sizeof(body),
                 "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"commit\",{\"config\":\"firewall\"}]}",
                 tok_esc);
        if (ab_http_req(&cfg_copy, "POST", "/ubus", NULL, body, resp, resp_sz) != 0 || !ab_ubus_ok(resp)) break;
        snprintf(body, sizeof(body),
                 "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"call\",\"params\":[\"%s\",\"service\",\"event\",{\"type\":\"config.change\",\"data\":{\"package\":\"firewall\"}}]}",
                 tok_esc);
        rc = (ab_http_req(&cfg_copy, "POST", "/ubus", NULL, body, resp, resp_sz) == 0 && ab_ubus_ok(resp)) ? 0 : -1;
        break;
    }

    case ARB_BACKEND_UNIFI: {
        char hdrs[1024] = {0};
        if (ab_unifi_login(&cfg_copy, hdrs, sizeof(hdrs)) != 0) break;
        if (ab_http_req(&cfg_copy, "GET", "/proxy/network/api/s/default/rest/firewallrule",
                        hdrs, NULL, resp, resp_sz) != 0)
            break;
        char target_name[128], rid[64] = {0};
        if (is_wild)
            snprintf(target_name, sizeof(target_name), "\"name\":\"ashwire_sb_all_%s\"", ip);
        else
            snprintf(target_name, sizeof(target_name), "\"name\":\"ashwire_sb_%s_%s\"", victim, ip);
        /* Strictly match our rule's exact name (or legacy ashwire_sb_<ip>); never delete an unrelated rule! */
        int found = ab_extract_matching_json_id(resp, target_name, "_id", rid, sizeof(rid));
        if (!found) {
            snprintf(target_name, sizeof(target_name), "\"name\":\"ashwire_sb_%s\"", ip);
            found = ab_extract_matching_json_id(resp, target_name, "_id", rid, sizeof(rid));
        }
        if (!found) break;
        char dpath[256];
        snprintf(dpath, sizeof(dpath), "/proxy/network/api/s/default/rest/firewallrule/%s", rid);
        rc = ab_http_req(&cfg_copy, "DELETE", dpath, hdrs, NULL, NULL, 0);
        break;
    }
    default:
        break;
    }
    free(resp);
    return rc;
}
