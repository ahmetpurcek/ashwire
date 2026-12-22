/*
 * agent_linux.c — Zero-Driver Linux Collector (/proc/net + /proc/<pid>/fd) & OpenSSL TLS
 */
#include "agent_common.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

const char *agent_os_name(void) { return "linux"; }

void agent_sleep_ms(int ms) {
    if (ms > 0) usleep((useconds_t)ms * 1000u);
}

void agent_get_hostname(char *out, size_t sz) {
    if (!out || sz == 0) return;
    if (gethostname(out, sz - 1) != 0 || !out[0])
        snprintf(out, sz, "linux-host");
    out[sz - 1] = '\0';
}

void agent_get_primary_ip(char *out, size_t sz) {
    if (!out || sz == 0) return;
    snprintf(out, sz, "127.0.0.1");
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (ifa->ifa_name && strcmp(ifa->ifa_name, "lo") == 0) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        char ip[46] = {0};
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) && strncmp(ip, "127.", 4) != 0) {
            snprintf(out, sz, "%s", ip);
            break;
        }
    }
    freeifaddrs(ifap);
}

static int linux_read_iface_mac(const char *ifname, char *out, size_t sz) {
    if (!ifname || !ifname[0] || !out || sz < 18) return 0;
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/address", ifname);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[32] = {0};
    int ok = 0;
    if (fgets(buf, sizeof(buf), f)) {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
            buf[--n] = '\0';
        if (n == 17 && strcmp(buf, "00:00:00:00:00:00") != 0) {
            for (size_t i = 0; i < 17; i++)
                out[i] = (char)toupper((unsigned char)buf[i]);
            out[17] = '\0';
            ok = 1;
        }
    }
    fclose(f);
    return ok;
}

void agent_get_primary_mac(char *out, size_t sz) {
    if (!out || sz == 0) return;
    out[0] = '\0';
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    /* First prefer the interface carrying our primary non-loopback IPv4 */
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, "lo") == 0) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        char ip[46] = {0};
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) && strncmp(ip, "127.", 4) != 0) {
            if (linux_read_iface_mac(ifa->ifa_name, out, sz)) {
                freeifaddrs(ifap);
                return;
            }
        }
    }
    /* Fallback: first non-loopback interface with a non-zero MAC */
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, "lo") == 0) continue;
        if (linux_read_iface_mac(ifa->ifa_name, out, sz)) break;
    }
    freeifaddrs(ifap);
}

static void linux_mkdir_p(const char *dir) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0700);
            *p = '/';
        }
    }
    mkdir(tmp, 0700);
}

int agent_config_path(char *out, size_t sz) {
    if (!out || sz < 32) return -1;
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[448];
    if (xdg && xdg[0])
        snprintf(dir, sizeof(dir), "%s/ashwire", xdg);
    else if (home && home[0])
        snprintf(dir, sizeof(dir), "%s/.config/ashwire", home);
    else
        snprintf(dir, sizeof(dir), "/tmp/ashwire-agent");
    linux_mkdir_p(dir);
    snprintf(out, sz, "%s/agent.conf", dir);
    return 0;
}

static int linux_autostart_path(char *out, size_t sz) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    char dir[448];
    if (xdg && xdg[0])
        snprintf(dir, sizeof(dir), "%s/autostart", xdg);
    else if (home && home[0])
        snprintf(dir, sizeof(dir), "%s/.config/autostart", home);
    else
        return -1;
    linux_mkdir_p(dir);
    snprintf(out, sz, "%s/ashwire-agent.desktop", dir);
    return 0;
}

int agent_autostart_get(void) {
    char p[512];
    if (linux_autostart_path(p, sizeof(p)) != 0) return 0;
    return access(p, F_OK) == 0 ? 1 : 0;
}

int agent_autostart_set(int enabled) {
    char p[512];
    if (linux_autostart_path(p, sizeof(p)) != 0) return -1;
    if (!enabled) {
        unlink(p);
        return 0;
    }
    char exe[512] = "/usr/bin/ashwire-agent";
    ssize_t rl = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (rl > 0) exe[rl] = '\0';
    FILE *f = fopen(p, "w");
    if (!f) return -1;
    fprintf(f,
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Ashwire Agent\n"
            "Comment=Ashwire Endpoint Telemetry Agent\n"
            "Exec=\"%s\" --tray\n"
            "Icon=ashwire\n"
            "Terminal=false\n"
            "X-GNOME-Autostart-enabled=true\n",
            exe);
    fclose(f);
    return 0;
}

/* ---------- /proc/<pid> socket inode -> process map ---------- */
#define INODE_MAP_CAP 4096

typedef struct {
    unsigned long inode;
    uint32_t      pid;
    char          proc[64];
    char          user[32];
    char          exe[192];
} InodeProc;

static void read_proc_meta(uint32_t pid, char *proc, size_t psz,
                           char *user, size_t usz, char *exe, size_t esz) {
    proc[0] = user[0] = exe[0] = '\0';
    char path[128];
    snprintf(path, sizeof(path), "/proc/%u/comm", pid);
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(proc, (int)psz, f)) {
            size_t n = strlen(proc);
            while (n > 0 && (proc[n - 1] == '\n' || proc[n - 1] == '\r')) proc[--n] = '\0';
        }
        fclose(f);
    }
    snprintf(path, sizeof(path), "/proc/%u/exe", pid);
    ssize_t rl = readlink(path, exe, esz - 1);
    if (rl > 0) exe[rl] = '\0';

    snprintf(path, sizeof(path), "/proc/%u/status", pid);
    f = fopen(path, "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "Uid:", 4) == 0) {
                unsigned int uid = 0;
                if (sscanf(line + 4, "%u", &uid) == 1) {
                    struct passwd *pw = getpwuid((uid_t)uid);
                    if (pw && pw->pw_name) snprintf(user, usz, "%.31s", pw->pw_name);
                    else snprintf(user, usz, "%u", uid);
                }
                break;
            }
        }
        fclose(f);
    }
}

static int build_inode_map(InodeProc *map, int cap) {
    DIR *procdir = opendir("/proc");
    if (!procdir) return 0;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(procdir)) && cnt < cap) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        uint32_t pid = (uint32_t)strtoul(de->d_name, NULL, 10);
        char fddir_path[128];
        snprintf(fddir_path, sizeof(fddir_path), "/proc/%u/fd", pid);
        DIR *fddir = opendir(fddir_path);
        if (!fddir) continue;
        char proc[64] = {0}, user[32] = {0}, exe[192] = {0};
        int meta_loaded = 0;
        struct dirent *fde;
        while ((fde = readdir(fddir)) && cnt < cap) {
            if (fde->d_name[0] == '.') continue;
            char lpath[256], target[128];
            snprintf(lpath, sizeof(lpath), "/proc/%u/fd/%s", pid, fde->d_name);
            ssize_t r = readlink(lpath, target, sizeof(target) - 1);
            if (r <= 0) continue;
            target[r] = '\0';
            if (strncmp(target, "socket:[", 8) == 0) {
                unsigned long ino = strtoul(target + 8, NULL, 10);
                if (ino == 0) continue;
                if (!meta_loaded) {
                    read_proc_meta(pid, proc, sizeof(proc), user, sizeof(user), exe, sizeof(exe));
                    meta_loaded = 1;
                }
                map[cnt].inode = ino;
                map[cnt].pid = pid;
                snprintf(map[cnt].proc, sizeof(map[cnt].proc), "%s", proc);
                snprintf(map[cnt].user, sizeof(map[cnt].user), "%s", user);
                snprintf(map[cnt].exe, sizeof(map[cnt].exe), "%s", exe);
                cnt++;
            }
        }
        closedir(fddir);
    }
    closedir(procdir);
    return cnt;
}

static const InodeProc *find_inode(const InodeProc *map, int n, unsigned long ino) {
    if (ino == 0) return NULL;
    for (int i = 0; i < n; i++)
        if (map[i].inode == ino) return &map[i];
    return NULL;
}

static void parse_proc_net4(const char *path, uint8_t proto,
                            const InodeProc *imap, int icnt,
                            AgentConn *out, int max, int *n) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[512];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return; } /* header */
    while (fgets(line, sizeof(line), f) && *n < max) {
        unsigned int sip = 0, dip = 0, sp = 0, dp = 0, st = 0;
        unsigned long ino = 0;
        if (sscanf(line, " %*d: %8x:%4x %8x:%4x %2x %*8x:%*8x %*2x:%*8x %*8x %*u %*d %lu",
                   &sip, &sp, &dip, &dp, &st, &ino) < 6)
            continue;
        int is_listen = (proto == 6 && st == 0x0A) || (proto == 17 && dip == 0 && dp == 0 && sp > 0);
        if (!is_listen && (dip == 0 || (proto == 6 && st != 0x01 && st != 0x02)))
            continue;
        AgentConn *c = &out[*n];
        memset(c, 0, sizeof(*c));
        struct in_addr sa = { .s_addr = sip }, da = { .s_addr = dip };
        inet_ntop(AF_INET, &sa, c->src_ip, sizeof(c->src_ip));
        inet_ntop(AF_INET, &da, c->dst_ip, sizeof(c->dst_ip));
        c->src_port = (uint16_t)sp;
        c->dst_port = (uint16_t)dp;
        c->proto = proto;
        c->is_listen = (uint8_t)(is_listen ? 1 : 0);
        snprintf(c->state, sizeof(c->state), "%s",
                 is_listen ? "LISTEN" : (st == 0x02 ? "SYN_SENT" : (proto == 17 ? "UDP" : "ESTAB")));
        const InodeProc *ip = find_inode(imap, icnt, ino);
        if (ip) {
            c->pid = ip->pid;
            snprintf(c->proc, sizeof(c->proc), "%s", ip->proc);
            snprintf(c->user, sizeof(c->user), "%s", ip->user);
            snprintf(c->exe, sizeof(c->exe), "%s", ip->exe);
        }
        (*n)++;
    }
    fclose(f);
}

static void parse_proc_net6_addr(const char *hex32, char *out, size_t outsz, int *is_zero) {
    uint32_t w[4] = {0};
    if (sscanf(hex32, "%8x%8x%8x%8x", &w[0], &w[1], &w[2], &w[3]) != 4) {
        snprintf(out, outsz, "::");
        if (is_zero) *is_zero = 1;
        return;
    }
    if (is_zero) *is_zero = (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0);
    /* IPv4-mapped IPv6 (::ffff:a.b.c.d) -> emit clean IPv4 string */
    if (w[0] == 0 && w[1] == 0 && w[2] == htonl(0x0000FFFFu)) {
        struct in_addr a4 = { .s_addr = w[3] };
        inet_ntop(AF_INET, &a4, out, (socklen_t)outsz);
        return;
    }
    struct in6_addr a6;
    memcpy(&a6, w, 16);
    inet_ntop(AF_INET6, &a6, out, (socklen_t)outsz);
}

static void parse_proc_net6(const char *path, uint8_t proto,
                            const InodeProc *imap, int icnt,
                            AgentConn *out, int max, int *n) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[512];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return; }
    while (fgets(line, sizeof(line), f) && *n < max) {
        char sh[40] = {0}, dh[40] = {0};
        unsigned int sp = 0, dp = 0, st = 0;
        unsigned long ino = 0;
        if (sscanf(line, " %*d: %32[0-9A-Fa-f]:%4x %32[0-9A-Fa-f]:%4x %2x %*8x:%*8x %*2x:%*8x %*8x %*u %*d %lu",
                   sh, &sp, dh, &dp, &st, &ino) < 6)
            continue;
        int dzero = 0;
        AgentConn *c = &out[*n];
        memset(c, 0, sizeof(*c));
        parse_proc_net6_addr(sh, c->src_ip, sizeof(c->src_ip), NULL);
        parse_proc_net6_addr(dh, c->dst_ip, sizeof(c->dst_ip), &dzero);
        int is_listen = (proto == 6 && st == 0x0A) || (proto == 17 && dzero && dp == 0 && sp > 0);
        if (!is_listen && (dzero || (proto == 6 && st != 0x01 && st != 0x02)))
            continue;
        c->src_port = (uint16_t)sp;
        c->dst_port = (uint16_t)dp;
        c->proto = proto;
        c->is_listen = (uint8_t)(is_listen ? 1 : 0);
        snprintf(c->state, sizeof(c->state), "%s",
                 is_listen ? "LISTEN" : (st == 0x02 ? "SYN_SENT" : (proto == 17 ? "UDP" : "ESTAB")));
        const InodeProc *ip = find_inode(imap, icnt, ino);
        if (ip) {
            c->pid = ip->pid;
            snprintf(c->proc, sizeof(c->proc), "%s", ip->proc);
            snprintf(c->user, sizeof(c->user), "%s", ip->user);
            snprintf(c->exe, sizeof(c->exe), "%s", ip->exe);
        }
        (*n)++;
    }
    fclose(f);
}

int agent_collect_conns(AgentConn *out, int max) {
    if (!out || max <= 0) return 0;
    InodeProc *imap = (InodeProc *)calloc(INODE_MAP_CAP, sizeof(InodeProc));
    int icnt = imap ? build_inode_map(imap, INODE_MAP_CAP) : 0;
    int n = 0;
    parse_proc_net4("/proc/net/tcp",  6,  imap, icnt, out, max, &n);
    parse_proc_net6("/proc/net/tcp6", 6,  imap, icnt, out, max, &n);
    parse_proc_net4("/proc/net/udp",  17, imap, icnt, out, max, &n);
    parse_proc_net6("/proc/net/udp6", 17, imap, icnt, out, max, &n);
    free(imap);
    return n;
}

int agent_collect_dns(AgentDnsItem *out, int max) {
    (void)out; (void)max;
    /* Linux does not expose a global unprivileged DNS cache file; DNS is captured via /proc + server */
    return 0;
}

/* ---------- OpenSSL TLS 1.2/1.3 + Cert Pin + HMAC-SHA256 ---------- */

struct AgentTlsConn {
    int      fd;
    SSL_CTX *ctx;
    SSL     *ssl;
};

static void norm_hex(const char *in, char *out, size_t sz) {
    size_t o = 0;
    if (in) for (; *in && o + 1 < sz; in++)
        if (isxdigit((unsigned char)*in)) out[o++] = (char)tolower((unsigned char)*in);
    out[o] = '\0';
}

AgentTlsConn *agent_tls_connect(const char *host, const char *port,
                                const char *expected_pin_hex,
                                char *err_out, size_t err_sz) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        if (err_out) snprintf(err_out, err_sz, "DNS/address resolution failed");
        return NULL;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {4, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (err_out) snprintf(err_out, err_sz, "TCP connect failed");
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return NULL; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return NULL; }
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        if (err_out) snprintf(err_out, err_sz, "TLS handshake failed");
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return NULL;
    }

    if (expected_pin_hex && expected_pin_hex[0]) {
        X509 *cert = SSL_get_peer_certificate(ssl);
        char got[65] = {0}, want[96] = {0};
        norm_hex(expected_pin_hex, want, sizeof(want));
        if (cert) {
            unsigned char md[32]; unsigned int mdlen = 0;
            if (X509_digest(cert, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
                static const char hx[] = "0123456789abcdef";
                for (int i = 0; i < 32; i++) {
                    got[i * 2] = hx[md[i] >> 4];
                    got[i * 2 + 1] = hx[md[i] & 0x0F];
                }
                got[64] = '\0';
            }
            X509_free(cert);
        }
        if (!got[0] || strcasecmp(got, want) != 0) {
            if (err_out) snprintf(err_out, err_sz, "TLS cert pin mismatch");
            SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            return NULL;
        }
    }

    AgentTlsConn *c = (AgentTlsConn *)calloc(1, sizeof(AgentTlsConn));
    c->fd = fd; c->ctx = ctx; c->ssl = ssl;
    return c;
}

int agent_tls_send_all(AgentTlsConn *c, const char *data, size_t len) {
    if (!c || !c->ssl) return -1;
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(c->ssl, data + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int agent_tls_readline(AgentTlsConn *c, char *out, size_t outsz) {
    if (!c || !c->ssl || !out || outsz == 0) return -1;
    size_t len = 0;
    while (len + 1 < outsz) {
        char ch;
        int n = SSL_read(c->ssl, &ch, 1);
        if (n <= 0) return -1;
        if (ch == '\n') { out[len] = '\0'; return (int)len; }
        if (ch != '\r') out[len++] = ch;
    }
    out[len] = '\0';
    return (int)len;
}

void agent_tls_close(AgentTlsConn *c) {
    if (!c) return;
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); }
    if (c->ctx) SSL_CTX_free(c->ctx);
    if (c->fd >= 0) close(c->fd);
    free(c);
}

int agent_hmac_sha256_hex(const char *key, const char *msg, char out_hex[65]) {
    unsigned char mac[32];
    unsigned int maclen = 0;
    if (!HMAC(EVP_sha256(), key, (int)strlen(key),
              (const unsigned char *)msg, strlen(msg), mac, &maclen))
        return -1;
    static const char hx[] = "0123456789abcdef";
    for (unsigned int i = 0; i < maclen && i < 32; i++) {
        out_hex[i * 2]     = hx[mac[i] >> 4];
        out_hex[i * 2 + 1] = hx[mac[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return 0;
}
