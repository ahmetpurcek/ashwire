/*
 * agent_macos.c — Zero-Driver macOS Collector (libproc.h) & OpenSSL TLS
 *
 * Built natively on macOS (or GitHub Actions macos-latest runner) without kernel
 * extensions or NetworkExtension signing.
 */
#include "agent_common.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <net/if_dl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

const char *agent_os_name(void) { return "macos"; }

void agent_sleep_ms(int ms) {
    if (ms > 0) usleep((useconds_t)ms * 1000u);
}

void agent_get_hostname(char *out, size_t sz) {
    if (gethostname(out, sz - 1) != 0 || !out[0])
        snprintf(out, sz, "macos-host");
    out[sz - 1] = '\0';
}

void agent_get_primary_ip(char *out, size_t sz) {
    snprintf(out, sz, "127.0.0.1");
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (ifa->ifa_name && strncmp(ifa->ifa_name, "lo", 2) == 0) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        char ip[46] = {0};
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) && strncmp(ip, "127.", 4) != 0) {
            snprintf(out, sz, "%s", ip);
            break;
        }
    }
    freeifaddrs(ifap);
}

void agent_get_primary_mac(char *out, size_t sz) {
    if (!out || sz < 18) return;
    out[0] = '\0';
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    char pref_if[32] = {0};
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!ifa->ifa_name || strncmp(ifa->ifa_name, "lo", 2) == 0) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        char ip[46] = {0};
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) && strncmp(ip, "127.", 4) != 0) {
            snprintf(pref_if, sizeof(pref_if), "%s", ifa->ifa_name);
            break;
        }
    }
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_LINK) continue;
        if (!ifa->ifa_name || strncmp(ifa->ifa_name, "lo", 2) == 0) continue;
        if (pref_if[0] && strcmp(ifa->ifa_name, pref_if) != 0) continue;
        struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
        if (sdl->sdl_alen == 6) {
            const unsigned char *m = (const unsigned char *)LLADDR(sdl);
            if (m[0] || m[1] || m[2] || m[3] || m[4] || m[5]) {
                snprintf(out, sz, "%02X:%02X:%02X:%02X:%02X:%02X",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
                freeifaddrs(ifap);
                return;
            }
        }
    }
    freeifaddrs(ifap);
}

static void mac_mkdir_p(const char *dir) {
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
    const char *home = getenv("HOME");
    char dir[448];
    if (home && home[0])
        snprintf(dir, sizeof(dir), "%s/Library/Application Support/Ashwire", home);
    else
        snprintf(dir, sizeof(dir), "/tmp/ashwire-agent");
    mac_mkdir_p(dir);
    snprintf(out, sz, "%s/agent.conf", dir);
    return 0;
}

static int mac_plist_path(char *out, size_t sz) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return -1;
    char dir[448];
    snprintf(dir, sizeof(dir), "%s/Library/LaunchAgents", home);
    mac_mkdir_p(dir);
    snprintf(out, sz, "%s/com.ashwire.agent.plist", dir);
    return 0;
}

int agent_autostart_get(void) {
    char p[512];
    if (mac_plist_path(p, sizeof(p)) != 0) return 0;
    return access(p, F_OK) == 0 ? 1 : 0;
}

int agent_autostart_set(int enabled) {
    char p[512];
    if (mac_plist_path(p, sizeof(p)) != 0) return -1;
    if (!enabled) {
        unlink(p);
        return 0;
    }
    char exe[512] = "/Applications/AshwireAgent.app/Contents/MacOS/ashwire-agent";
    char resolved[512] = {0};
    uint32_t esz = (uint32_t)sizeof(exe);
    if (_NSGetExecutablePath(exe, &esz) == 0 && realpath(exe, resolved) != NULL) {
        snprintf(exe, sizeof(exe), "%s", resolved);
    }
    FILE *f = fopen(p, "w");
    if (!f) return -1;
    fprintf(f,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n"
            "  <key>Label</key><string>com.ashwire.agent</string>\n"
            "  <key>ProgramArguments</key>\n"
            "  <array>\n"
            "    <string>%s</string>\n"
            "    <string>--tray</string>\n"
            "  </array>\n"
            "  <key>RunAtLoad</key><true/>\n"
            "  <key>KeepAlive</key><false/>\n"
            "</dict>\n"
            "</plist>\n",
            exe);
    fclose(f);
    return 0;
}

int agent_collect_conns(AgentConn *out, int max) {
    if (!out || max <= 0) return 0;
    int pid_bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (pid_bytes <= 0) return 0;
    int pid_cap = pid_bytes / (int)sizeof(pid_t) + 64;
    pid_t *pids = (pid_t *)calloc((size_t)pid_cap, sizeof(pid_t));
    if (!pids) return 0;
    int pid_n = proc_listpids(PROC_ALL_PIDS, 0, pids, pid_cap * (int)sizeof(pid_t)) / (int)sizeof(pid_t);
    int n = 0;

    for (int i = 0; i < pid_n && n < max; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int fdb = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdb <= 0) continue;
        struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)fdb);
        if (!fds) continue;
        int fdn = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fdb) / (int)sizeof(struct proc_fdinfo);

        char exe[PROC_PIDPATHINFO_MAXSIZE] = {0};
        char proc[64] = {0}, pproc[64] = {0}, user[32] = {0}, sha256[65] = {0};
        uint32_t ppid = 0;
        struct proc_bsdinfo bsd;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) == (int)sizeof(bsd)) {
            snprintf(proc, sizeof(proc), "%.63s", bsd.pbi_name[0] ? bsd.pbi_name : bsd.pbi_comm);
            ppid = (uint32_t)bsd.pbi_ppid;
            struct passwd *pw = getpwuid(bsd.pbi_uid);
            if (pw && pw->pw_name) snprintf(user, sizeof(user), "%.31s", pw->pw_name);
            if (ppid > 0) {
                struct proc_bsdinfo pbsd;
                if (proc_pidinfo((int)ppid, PROC_PIDTBSDINFO, 0, &pbsd, sizeof(pbsd)) == (int)sizeof(pbsd))
                    snprintf(pproc, sizeof(pproc), "%.63s", pbsd.pbi_name[0] ? pbsd.pbi_name : pbsd.pbi_comm);
            }
        }
        proc_pidpath(pid, exe, sizeof(exe));
        if (exe[0]) {
            struct stat st;
            if (stat(exe, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 64 * 1024 * 1024) {
                FILE *hf = fopen(exe, "rb");
                if (hf) {
                    EVP_MD_CTX *mc = EVP_MD_CTX_new();
                    if (mc && EVP_DigestInit_ex(mc, EVP_sha256(), NULL) == 1) {
                        unsigned char hbuf[16384];
                        size_t hr;
                        while ((hr = fread(hbuf, 1, sizeof(hbuf), hf)) > 0) EVP_DigestUpdate(mc, hbuf, hr);
                        unsigned char md[32]; unsigned int mdlen = 0;
                        if (EVP_DigestFinal_ex(mc, md, &mdlen) == 1 && mdlen == 32) {
                            static const char hx[] = "0123456789abcdef";
                            for (int b = 0; b < 32; b++) { sha256[b*2]=hx[md[b]>>4]; sha256[b*2+1]=hx[md[b]&0x0F]; }
                            sha256[64] = '\0';
                        }
                    }
                    if (mc) EVP_MD_CTX_free(mc);
                    fclose(hf);
                }
            }
        }

        for (int fi = 0; fi < fdn && n < max; fi++) {
            if (fds[fi].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            if (proc_pidfdinfo(pid, fds[fi].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si)) != (int)sizeof(si))
                continue;
            if (si.psi.soi_family != AF_INET) continue;
            int is_tcp = (si.psi.soi_kind == SOCKINFO_TCP);
            int is_udp = (si.psi.soi_kind == SOCKINFO_IN && si.psi.soi_protocol == IPPROTO_UDP);
            if (!is_tcp && !is_udp) continue;

            struct in_sockinfo *in = is_tcp ? &si.psi.soi_proto.pri_tcp.tcpsi_ini
                                            : &si.psi.soi_proto.pri_in;
            int is_listen = (is_tcp && si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) ||
                            (is_udp && in->insi_fport == 0 && in->insi_lport != 0);
            if (!is_listen && is_tcp &&
                si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_ESTABLISHED &&
                si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_SYN_SENT)
                continue;

            AgentConn *c = &out[n];
            memset(c, 0, sizeof(*c));
            inet_ntop(AF_INET, &in->insi_laddr.ina_46.i46a_addr4, c->src_ip, sizeof(c->src_ip));
            inet_ntop(AF_INET, &in->insi_faddr.ina_46.i46a_addr4, c->dst_ip, sizeof(c->dst_ip));
            c->src_port = ntohs((uint16_t)in->insi_lport);
            c->dst_port = is_listen ? 0 : ntohs((uint16_t)in->insi_fport);
            c->proto = is_tcp ? 6 : 17;
            c->is_listen = (uint8_t)(is_listen ? 1 : 0);
            snprintf(c->state, sizeof(c->state), "%s", is_listen ? "LISTEN" : (is_tcp ? "ESTAB" : "UDP"));
            c->pid = (uint32_t)pid;
            c->ppid = ppid;
            snprintf(c->proc, sizeof(c->proc), "%s", proc);
            snprintf(c->pproc, sizeof(c->pproc), "%s", pproc);
            snprintf(c->user, sizeof(c->user), "%s", user);
            snprintf(c->exe, sizeof(c->exe), "%.191s", exe);
            snprintf(c->sha256, sizeof(c->sha256), "%s", sha256);
            n++;
        }
        free(fds);
    }
    free(pids);
    return n;
}

int agent_collect_dns(AgentDnsItem *out, int max) {
    (void)out; (void)max;
    return 0;
}

/* OpenSSL TLS transport (shared with POSIX) */
struct AgentTlsConn { int fd; SSL_CTX *ctx; SSL *ssl; };

static void norm_hex(const char *in, char *out, size_t sz) {
    size_t o = 0;
    if (in) for (; *in && o + 1 < sz; in++)
        if (isxdigit((unsigned char)*in)) out[o++] = (char)tolower((unsigned char)*in);
    out[o] = '\0';
}

AgentTlsConn *agent_tls_connect_mtls(const char *host, const char *port,
                                     const char *expected_pin_hex,
                                     const char *client_cert_path,
                                     const char *client_key_path,
                                     const char *ca_cert_path,
                                     char *err_out, size_t err_sz) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        if (err_out) snprintf(err_out, err_sz, "DNS resolution failed");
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
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) { if (err_out) snprintf(err_out, err_sz, "TCP connect failed"); return NULL; }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return NULL; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (client_cert_path && client_cert_path[0] && client_key_path && client_key_path[0]) {
        if (SSL_CTX_use_certificate_file(ctx, client_cert_path, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, client_key_path, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            if (err_out) snprintf(err_out, err_sz, "Failed to load mTLS client cert/key");
            SSL_CTX_free(ctx); close(fd); return NULL;
        }
    }
    if (ca_cert_path && ca_cert_path[0]) {
        if (SSL_CTX_load_verify_locations(ctx, ca_cert_path, NULL) != 1) {
            if (err_out) snprintf(err_out, err_sz, "Failed to load Local CA cert");
            SSL_CTX_free(ctx); close(fd); return NULL;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        if (err_out) snprintf(err_out, err_sz, "TLS/mTLS handshake failed");
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return NULL;
    }
    if (expected_pin_hex && expected_pin_hex[0]) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509 *cert = SSL_get1_peer_certificate(ssl);
#else
        X509 *cert = SSL_get_peer_certificate(ssl);
#endif
        char got[65] = {0}, want[96] = {0};
        norm_hex(expected_pin_hex, want, sizeof(want));
        if (cert) {
            unsigned char md[32]; unsigned int mdlen = 0;
            if (X509_digest(cert, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
                static const char hx[] = "0123456789abcdef";
                for (int i = 0; i < 32; i++) { got[i*2]=hx[md[i]>>4]; got[i*2+1]=hx[md[i]&0x0F]; }
                got[64] = '\0';
            }
            X509_free(cert);
        }
        if (!got[0] || strcasecmp(got, want) != 0) {
            if (err_out) snprintf(err_out, err_sz, "TLS cert pin mismatch");
            SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return NULL;
        }
    }
    AgentTlsConn *c = (AgentTlsConn *)calloc(1, sizeof(AgentTlsConn));
    c->fd = fd; c->ctx = ctx; c->ssl = ssl;
    return c;
}

int agent_tls_send_all(AgentTlsConn *c, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(c->ssl, data + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int agent_tls_readline(AgentTlsConn *c, char *out, size_t outsz) {
    size_t len = 0;
    while (len + 1 < outsz) {
        char ch;
        if (SSL_read(c->ssl, &ch, 1) <= 0) return -1;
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
    unsigned char mac[32]; unsigned int maclen = 0;
    if (!HMAC(EVP_sha256(), key, (int)strlen(key), (const unsigned char *)msg, strlen(msg), mac, &maclen))
        return -1;
    static const char hx[] = "0123456789abcdef";
    for (unsigned int i = 0; i < maclen && i < 32; i++) {
        out_hex[i*2]=hx[mac[i]>>4]; out_hex[i*2+1]=hx[mac[i]&0x0F];
    }
    out_hex[64] = '\0';
    return 0;
}

const char *agent_telemetry_mode(void) { return "libproc+macos"; }
void agent_kernel_events_start(void) {}
void agent_kernel_events_stop(void) {}
int  agent_collect_execs(AgentExecItem *out, int max) { (void)out; (void)max; return 0; }
int  agent_spool_path(char *out, size_t sz) {
    char cfg[512];
    if (agent_config_path(cfg, sizeof(cfg)) != 0) return -1;
    char *sep = strrchr(cfg, '/');
    if (!sep) return -1;
    *sep = '\0';
    snprintf(out, sz, "%s/agent_spool.jsonl", cfg);
    return 0;
}
AgentTlsConn *agent_tls_connect(const char *host, const char *port,
                                const char *expected_pin_hex,
                                char *err_out, size_t err_sz) {
    return agent_tls_connect_mtls(host, port, expected_pin_hex, NULL, NULL, NULL, err_out, err_sz);
}
