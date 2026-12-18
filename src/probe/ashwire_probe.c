/*
 * ashwire_probe.c — Sprint 5: 7/24 headless ashwire-probe sensör daemon'u.
 *
 * Mevcut monolitik ashwire binary'sinden AYRI bir CMake hedefidir; GUI ve
 * --demo akışına dokunmaz. WARDEN IDS'ini pasif yakalamayla çalıştırır;
 * durum ve alarmları Unix domain socket (+ opsiyonel TLS TCP) üzerinden
 * satır-bazlı JSON olarak yayınlar.
 */
#include "platform.h"
#include "warden.h"
#include "siphon.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#define PROBE_MAX_CLIENTS 32
#define PROBE_DEFAULT_SOCKET "/run/ashwire-probe.sock"

typedef struct {
    int  used;
    int  fd;
    int  is_tls;
#ifdef HAVE_OPENSSL
    SSL *ssl;
#else
    void *ssl;
#endif
} ProbeClient;

typedef struct {
    int  fd;
    int  is_tls;
    int  started;
    pthread_t thr;
} ProbeListener;

static ProbeClient g_clients[PROBE_MAX_CLIENTS];
static pthread_mutex_t g_clients_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_stop = 0;
static time_t g_start_time = 0;
static char g_iface_name[64] = "auto";
static int g_verbose = 1;
static int g_status_interval = 5;
#ifdef HAVE_OPENSSL
static SSL_CTX *g_ssl_ctx = NULL;
#endif

static void probe_on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void probe_json_escape(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!in) return;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            if (o + 2 >= outsz) break;
            out[o++] = ' ';
        } else if (c < 0x20) {
            if (o + 6 >= outsz) break;
            o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static void probe_status_line(char *out, size_t outsz) {
    char iface[128];
    probe_json_escape(g_iface_name, iface, sizeof(iface));
    long uptime = g_start_time ? (long)(time(NULL) - g_start_time) : 0;
    if (uptime < 0) uptime = 0;
    snprintf(out, outsz,
             "{\"type\":\"status\",\"uptime\":%ld,\"iface\":\"%s\","
             "\"capture\":\"%s\",\"packets\":%llu,\"alerts\":%llu,"
             "\"suppressed\":%llu,\"trackers\":%d,\"flows\":%u,\"hosts\":%u,"
             "\"rules\":%d}\n",
             uptime, iface, capture_mode_name(full_monitor_get_capture_mode()),
             (unsigned long long)g_ids.total_pkts_processed,
             (unsigned long long)g_ids.total_alerts,
             (unsigned long long)g_ids.suppressed_fps,
             g_ids.active_trackers, g_ids.active_flows, g_ids.host_count,
             g_ids.rule_count);
}

static int probe_send_locked(int idx, const char *line) {
    ProbeClient *c = &g_clients[idx];
    if (!c->used || c->fd < 0) return -1;
    size_t len = strlen(line), off = 0;
    while (off < len) {
#ifdef HAVE_OPENSSL
        if (c->is_tls && c->ssl) {
            int n = SSL_write(c->ssl, line + off, (int)(len - off));
            if (n <= 0) return -1;
            off += (size_t)n;
            continue;
        }
#endif
        ssize_t n = send(c->fd, line + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void probe_close_locked(int idx) {
    ProbeClient *c = &g_clients[idx];
    if (!c->used) return;
#ifdef HAVE_OPENSSL
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
#endif
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    c->used = 0;
    c->is_tls = 0;
}

static void probe_broadcast(const char *line) {
    if (!line || !line[0]) return;
    pthread_mutex_lock(&g_clients_mu);
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++) {
        if (!g_clients[i].used) continue;
        if (probe_send_locked(i, line) != 0) probe_close_locked(i);
    }
    pthread_mutex_unlock(&g_clients_mu);
}

static void probe_send_status_one(int idx) {
    char line[1024];
    probe_status_line(line, sizeof(line));
    pthread_mutex_lock(&g_clients_mu);
    if (probe_send_locked(idx, line) != 0) probe_close_locked(idx);
    pthread_mutex_unlock(&g_clients_mu);
}

static int probe_register_client(int fd, int is_tls, void *ssl) {
    pthread_mutex_lock(&g_clients_mu);
    int idx = -1;
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++) {
        if (!g_clients[i].used) {
            idx = i;
            g_clients[i].used = 1;
            g_clients[i].fd = fd;
            g_clients[i].is_tls = is_tls;
#ifdef HAVE_OPENSSL
            g_clients[i].ssl = (SSL *)ssl;
#else
            g_clients[i].ssl = NULL;
            (void)ssl;
#endif
            break;
        }
    }
    pthread_mutex_unlock(&g_clients_mu);
    return idx;
}

static void probe_alert_cb(const IdsGuiAlert *a, uint64_t seq, void *user) {
    (void)user;
    if (!a) return;
    char sig[256], desc[512], sev[64], ts[96], src[96], dst[96];
    probe_json_escape(a->sig_name, sig, sizeof(sig));
    probe_json_escape(a->description, desc, sizeof(desc));
    probe_json_escape(a->severity, sev, sizeof(sev));
    probe_json_escape(a->timestamp, ts, sizeof(ts));
    probe_json_escape(a->src_ip, src, sizeof(src));
    probe_json_escape(a->dst_ip, dst, sizeof(dst));
    char line[2048];
    snprintf(line, sizeof(line),
             "{\"type\":\"alarm\",\"seq\":%llu,\"ts\":\"%s\",\"sig\":\"%s\","
             "\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,"
             "\"score\":%.1f,\"severity\":\"%s\",\"confidence\":%u,"
             "\"description\":\"%s\"}\n",
             (unsigned long long)seq, ts, sig, src, dst,
             (unsigned)a->src_port, (unsigned)a->dst_port, a->score,
             sev, (unsigned)a->confidence, desc);
    probe_broadcast(line);
    if (g_verbose)
        fprintf(stderr, "[PROBE][ALARM] #%llu %s %s -> %s\n",
                (unsigned long long)seq, a->severity, a->sig_name, a->description);
}

static void *probe_accept_thread(void *arg) {
    ProbeListener *l = (ProbeListener *)arg;
    while (!g_stop && l->fd >= 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(l->fd, &rfds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
        int r = select(l->fd + 1, &rfds, NULL, NULL, &tv);
        if (r <= 0) continue;
        int cfd = accept(l->fd, NULL, NULL);
        if (cfd < 0) continue;
        struct timeval io = {2, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));

        void *ssl = NULL;
#ifdef HAVE_OPENSSL
        if (l->is_tls) {
            if (!g_ssl_ctx) { close(cfd); continue; }
            SSL *s = SSL_new(g_ssl_ctx);
            if (!s) { close(cfd); continue; }
            SSL_set_fd(s, cfd);
            if (SSL_accept(s) != 1) {
                SSL_free(s);
                close(cfd);
                continue;
            }
            ssl = s;
        }
#else
        if (l->is_tls) { close(cfd); continue; }
#endif
        int idx = probe_register_client(cfd, l->is_tls, ssl);
        if (idx < 0) {
#ifdef HAVE_OPENSSL
            if (ssl) { SSL_free((SSL *)ssl); ssl = NULL; }
#endif
            close(cfd);
            continue;
        }
        probe_send_status_one(idx);
    }
    return NULL;
}

static void *probe_status_thread(void *arg) {
    (void)arg;
    int ticks = 0;
    int interval = g_status_interval > 0 ? g_status_interval : 5;
    while (!g_stop) {
        platform_sleep_ms(250);
        ticks++;
        if (ticks >= interval * 4) {
            ticks = 0;
            char line[1024];
            probe_status_line(line, sizeof(line));
            probe_broadcast(line);
        }
    }
    return NULL;
}

static int probe_bind_unix(const char *path) {
    if (!path || !path[0]) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    unlink(path);
    mode_t old_umask = umask(0077);
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_umask);
    if (rc != 0) { close(fd); return -1; }
    chmod(path, 0660);
    if (listen(fd, 8) != 0) { close(fd); unlink(path); return -1; }
    return fd;
}

static int probe_bind_tcp(const char *host, int port) {
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    const char *h = (host && host[0]) ? host : "127.0.0.1";
    if (getaddrinfo(h, portstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 8) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void probe_usage(const char *argv0) {
    printf(
        "Kullanim: %s [SECENEKLER]\n"
        "  --iface <ad>            Yakalama arayuzu (varsayilan: otomatik)\n"
        "  --scope <ip,ip,...>     Izleme kapsami (bos = tum paketler)\n"
        "  --unix-socket <yol|none> Unix socket yolu (varsayilan: %s)\n"
        "  --tls-port <port>       Opsiyonel TLS TCP dinleme portu (0 = kapali)\n"
        "  --tls-bind <ip>         TLS TCP bind adresi (varsayilan: 127.0.0.1)\n"
        "  --tls-cert <dosya>      TLS sertifikasi (PEM)\n"
        "  --tls-key <dosya>       TLS ozel anahtari (PEM)\n"
        "  --local-ip/--local-mac  Kendi IP/MAC baglami\n"
        "  --gateway-ip/--gateway-mac  Gateway IP/MAC baglami\n"
        "  --status-interval <sn>  Periyodik status araligi (varsayilan: 5)\n"
        "  --duration <sn>         Calisma suresi (0 = sonsuz)\n"
        "  --quiet                 Alarm/status stderr loglarini kapat\n"
        "  --help                  Bu yardimi goster\n\n"
        "Cikti: satir-bazli JSON {\"type\":\"status\"...} / {\"type\":\"alarm\"...}\n",
        argv0, PROBE_DEFAULT_SOCKET);
}

int main(int argc, char *argv[]) {
    const char *iface = NULL;
    const char *scope_arg = NULL;
    const char *unix_path = PROBE_DEFAULT_SOCKET;
    int unix_path_explicit = 0;
    const char *tls_bind = "127.0.0.1";
    int tls_port = 0;
    const char *tls_cert = NULL;
    const char *tls_key = NULL;
    const char *local_ip = NULL;
    const char *local_mac = NULL;
    const char *gateway_ip = NULL;
    const char *gateway_mac = NULL;
    int duration = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            probe_usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--iface") && i + 1 < argc) iface = argv[++i];
        else if (!strcmp(argv[i], "--scope") && i + 1 < argc) scope_arg = argv[++i];
        else if (!strcmp(argv[i], "--unix-socket") && i + 1 < argc) {
            unix_path = argv[++i];
            unix_path_explicit = 1;
        } else if (!strcmp(argv[i], "--tls-port") && i + 1 < argc) tls_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--tls-bind") && i + 1 < argc) tls_bind = argv[++i];
        else if (!strcmp(argv[i], "--tls-cert") && i + 1 < argc) tls_cert = argv[++i];
        else if (!strcmp(argv[i], "--tls-key") && i + 1 < argc) tls_key = argv[++i];
        else if (!strcmp(argv[i], "--local-ip") && i + 1 < argc) local_ip = argv[++i];
        else if (!strcmp(argv[i], "--local-mac") && i + 1 < argc) local_mac = argv[++i];
        else if (!strcmp(argv[i], "--gateway-ip") && i + 1 < argc) gateway_ip = argv[++i];
        else if (!strcmp(argv[i], "--gateway-mac") && i + 1 < argc) gateway_mac = argv[++i];
        else if (!strcmp(argv[i], "--status-interval") && i + 1 < argc) g_status_interval = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--quiet")) g_verbose = 0;
        else {
            fprintf(stderr, "Bilinmeyen secenek: %s\n", argv[i]);
            probe_usage(argv[0]);
            return 2;
        }
    }
    if (g_status_interval < 1) g_status_interval = 5;
    if (tls_port > 65535 || tls_port < 0) { fprintf(stderr, "Gecersiz TLS portu\n"); return 2; }
    if (tls_port > 0 && (!tls_cert || !tls_key)) {
        fprintf(stderr, "--tls-port icin --tls-cert ve --tls-key zorunlu\n");
        return 2;
    }
    if (iface && iface[0]) snprintf(g_iface_name, sizeof(g_iface_name), "%.63s", iface);
    else snprintf(g_iface_name, sizeof(g_iface_name), "auto");

    if (geteuid() != 0 && g_verbose)
        fprintf(stderr, "[PROBE] Running without root; falling back to procfs if pcap lacks capabilities.\n");
    if (platform_init() != 0) { fprintf(stderr, "Platform initialization failed\n"); return 1; }
    full_monitor_set_ring_capacity(512);
    full_monitor_init();
    ids_init();
    ids_register_alert_cb(probe_alert_cb, NULL);

    /* Kapsam: --scope varsa onu uygula; yoksa 7/24 sensor tum paketleri islesin. */
    if (scope_arg && scope_arg[0]) {
        static char store[IDS_SCOPE_MAX][16];
        const char *ips[IDS_SCOPE_MAX];
        int n = 0;
        char *copy = strdup(scope_arg);
        if (copy) {
            char *save = NULL;
            for (char *tok = strtok_r(copy, ",", &save); tok && n < IDS_SCOPE_MAX;
                 tok = strtok_r(NULL, ",", &save)) {
                while (*tok == ' ') tok++;
                if (!tok[0]) continue;
                snprintf(store[n], sizeof(store[n]), "%.15s", tok);
                ips[n] = store[n];
                n++;
            }
            free(copy);
        }
        ids_scope_set(ips, n);
        if (n == 0 && g_verbose)
            fprintf(stderr, "[PROBE] UYARI: gecerli --scope yok; paket islenmeyecek.\n");
    } else {
        ids_scope_set_allow_all(1);
    }

    char own_mac[32] = {0};
    if (!local_mac && full_monitor_own_mac(own_mac, sizeof(own_mac)) == 0 && own_mac[0])
        local_mac = own_mac;
    ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);

    signal(SIGINT, probe_on_signal);
    signal(SIGTERM, probe_on_signal);
    signal(SIGPIPE, SIG_IGN);

    g_start_time = time(NULL);
    full_monitor_set_capture_mode(CAPTURE_MODE_PASSIVE);
    full_monitor_start(iface);

    /* Kendi MAC'i capture basladiktan sonra tekrar dene. */
    if (!local_mac || !local_mac[0]) {
        char late[32] = {0};
        if (full_monitor_own_mac(late, sizeof(late)) == 0 && late[0]) {
            local_mac = late;
            ids_set_mac_context(local_mac, gateway_mac, gateway_ip, local_ip);
        }
    }

    int unix_fd = -1;
    char fallback_sock[128] = {0};
    if (strcmp(unix_path, "none") != 0) {
        unix_fd = probe_bind_unix(unix_path);
        if (unix_fd < 0 && !unix_path_explicit) {
            snprintf(fallback_sock, sizeof(fallback_sock), "/tmp/ashwire-probe-%u.sock",
                     (unsigned)getuid());
            unix_fd = probe_bind_unix(fallback_sock);
            if (unix_fd >= 0) unix_path = fallback_sock;
        }
        if (unix_fd < 0 && tls_port <= 0) {
            fprintf(stderr, "[PROBE] Unix socket acilamadi: %s\n", unix_path);
            full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
            return 1;
        }
    }

#ifdef HAVE_OPENSSL
    if (tls_port > 0) {
        g_ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!g_ssl_ctx ||
            SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION) != 1 ||
            SSL_CTX_use_certificate_chain_file(g_ssl_ctx, tls_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(g_ssl_ctx, tls_key, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(g_ssl_ctx) != 1) {
            fprintf(stderr, "[PROBE] TLS sertifika/anahtar yuklenemedi\n");
            if (g_ssl_ctx) { SSL_CTX_free(g_ssl_ctx); g_ssl_ctx = NULL; }
            if (unix_fd >= 0) close(unix_fd);
            if (unix_fd >= 0) unlink(unix_path);
            full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
            return 1;
        }
    }
#else
    if (tls_port > 0) {
        fprintf(stderr, "[PROBE] OpenSSL olmadan TLS TCP kullanilamaz\n");
        if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
        full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
        return 1;
    }
#endif

    ProbeListener listeners[2];
    memset(listeners, 0, sizeof(listeners));
    int nlisten = 0;
    if (unix_fd >= 0) {
        listeners[nlisten].fd = unix_fd;
        listeners[nlisten].is_tls = 0;
        if (pthread_create(&listeners[nlisten].thr, NULL, probe_accept_thread, &listeners[nlisten]) == 0) {
            listeners[nlisten].started = 1;
            nlisten++;
        } else {
            close(unix_fd); unlink(unix_path);
        }
    }
    int tls_fd = -1;
    if (tls_port > 0) {
        tls_fd = probe_bind_tcp(tls_bind, tls_port);
        if (tls_fd < 0) {
            if (nlisten == 0) {
                fprintf(stderr, "[PROBE] TLS TCP acilamadi: %s:%d\n", tls_bind, tls_port);
                if (unix_fd >= 0) { close(unix_fd); unlink(unix_path); }
                full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
                return 1;
            }
            fprintf(stderr, "[PROBE] TLS TCP acilamadi: %s:%d (Unix socket aktif)\n",
                    tls_bind, tls_port);
        } else {
            listeners[nlisten].fd = tls_fd;
            listeners[nlisten].is_tls = 1;
            if (pthread_create(&listeners[nlisten].thr, NULL, probe_accept_thread, &listeners[nlisten]) == 0) {
                listeners[nlisten].started = 1;
                nlisten++;
            } else {
                close(tls_fd);
            }
        }
    }
    if (nlisten == 0) {
        fprintf(stderr, "[PROBE] Hicbir dinleme kanali acilamadi\n");
        full_monitor_stop(); full_monitor_cleanup(); ids_cleanup(); platform_cleanup();
        return 1;
    }

    pthread_t status_thr;
    int status_started = 0;
    if (pthread_create(&status_thr, NULL, probe_status_thread, NULL) == 0)
        status_started = 1;

    if (g_verbose) {
        fprintf(stderr, "[PROBE] Calisiyor: iface=%s capture=%s unix=%s tls=%s%d\n",
                g_iface_name, capture_mode_name(full_monitor_get_capture_mode()),
                unix_fd >= 0 ? unix_path : "kapali",
                tls_port > 0 ? (tls_bind ? tls_bind : "127.0.0.1") : "kapali:",
                tls_port);
        fflush(stderr);
    }

    time_t start = time(NULL);
    while (!g_stop) {
        platform_sleep_ms(100);
        if (duration > 0 && (time(NULL) - start) >= duration) break;
    }

    g_stop = 1;
    for (int i = 0; i < nlisten; i++) {
        if (listeners[i].started) pthread_join(listeners[i].thr, NULL);
    }
    if (status_started) pthread_join(status_thr, NULL);
    pthread_mutex_lock(&g_clients_mu);
    for (int i = 0; i < PROBE_MAX_CLIENTS; i++)
        if (g_clients[i].used) probe_close_locked(i);
    pthread_mutex_unlock(&g_clients_mu);
    for (int i = 0; i < nlisten; i++)
        if (listeners[i].fd >= 0) close(listeners[i].fd);
    if (unix_fd >= 0) unlink(unix_path);
#ifdef HAVE_OPENSSL
    if (g_ssl_ctx) { SSL_CTX_free(g_ssl_ctx); g_ssl_ctx = NULL; }
#endif
    full_monitor_stop();
    full_monitor_cleanup();
    ids_cleanup();
    platform_cleanup();
    return 0;
}
