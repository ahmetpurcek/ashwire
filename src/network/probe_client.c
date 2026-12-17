/*
 * probe_client.c — Background Reader for Local Unix / Remote TCP ashwire-probe
 */
#include "probe_client.h"
#include "platform.h"

#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static ProbeClientState  g_ps;
static platform_mutex_t  g_plock;
static int               g_plock_init = 0;
static volatile int      g_prun = 0;
static int               g_pfd = -1;
static platform_thread_t g_pth;
static int               g_pth_live = 0;

static void plock_ensure(void) {
    if (!g_plock_init) {
        platform_mutex_init(&g_plock);
        g_plock_init = 1;
    }
}

static void push_line_locked(const char *line) {
    if (!line || !line[0]) return;
    if (g_ps.line_count < PROBE_MAX_LOG_LINES) {
        snprintf(g_ps.lines[g_ps.line_count++], sizeof(g_ps.lines[0]), "%.190s", line);
    } else {
        memmove(&g_ps.lines[0], &g_ps.lines[1],
                sizeof(g_ps.lines[0]) * (PROBE_MAX_LOG_LINES - 1));
        snprintf(g_ps.lines[PROBE_MAX_LOG_LINES - 1], sizeof(g_ps.lines[0]), "%.190s", line);
    }
    g_ps.events_rx++;
    g_ps.last_rx_ts = time(NULL);
}

static void *probe_reader_fn(void *arg) {
    (void)arg;
    char buf[1024];
    char acc[512];
    size_t alen = 0;

    while (g_prun && g_pfd >= 0) {
        ssize_t n = recv(g_pfd, buf, sizeof(buf) - 1, 0);
        if (n < 0) {
            platform_sleep_ms(100);
            continue;
        }
        if (n == 0) {
            platform_mutex_lock(&g_plock);
            g_ps.connected = 0;
            snprintf(g_ps.status, sizeof(g_ps.status), "Sensor disconnected");
            platform_mutex_unlock(&g_plock);
            break;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n' || buf[i] == '\r') {
                if (alen > 0) {
                    acc[alen] = '\0';
                    platform_mutex_lock(&g_plock);
                    push_line_locked(acc);
                    platform_mutex_unlock(&g_plock);
                    alen = 0;
                }
            } else if (alen + 1 < sizeof(acc)) {
                acc[alen++] = buf[i];
            }
        }
    }
    if (g_pfd >= 0) { close(g_pfd); g_pfd = -1; }
    g_prun = 0;
    return NULL;
}

void probe_client_init(void) {
    plock_ensure();
    platform_mutex_lock(&g_plock);
    memset(&g_ps, 0, sizeof(g_ps));
    snprintf(g_ps.endpoint, sizeof(g_ps.endpoint), "/run/ashwire-probe.sock");
    snprintf(g_ps.status, sizeof(g_ps.status), "Idle — not connected");
    platform_mutex_unlock(&g_plock);
}

void probe_client_disconnect(void) {
    g_prun = 0;
    if (g_pfd >= 0) { shutdown(g_pfd, SHUT_RDWR); close(g_pfd); g_pfd = -1; }
    if (g_pth_live) {
        platform_thread_join(g_pth);
        g_pth_live = 0;
    }
    if (g_plock_init) {
        platform_mutex_lock(&g_plock);
        g_ps.connected = 0;
        snprintf(g_ps.status, sizeof(g_ps.status), "Disconnected");
        platform_mutex_unlock(&g_plock);
    }
}

void probe_client_cleanup(void) {
    probe_client_disconnect();
}

int probe_client_connect(int use_tcp, const char *endpoint) {
    probe_client_disconnect();
    if (!endpoint || !endpoint[0]) return -1;
    plock_ensure();

    int fd = -1;
    if (!use_tcp) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            struct sockaddr_un su;
            memset(&su, 0, sizeof(su));
            su.sun_family = AF_UNIX;
            snprintf(su.sun_path, sizeof(su.sun_path), "%s", endpoint);
            struct timeval tv = {2, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) {
                close(fd);
                fd = -1;
            }
        }
    } else {
        char host[160], pstr[16] = "9443";
        snprintf(host, sizeof(host), "%s", endpoint);
        char *col = strrchr(host, ':');
        if (col) { *col = '\0'; snprintf(pstr, sizeof(pstr), "%s", col + 1); }
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, pstr, &hints, &res) == 0 && res) {
            fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
            if (fd >= 0) {
                struct timeval tv = {3, 0};
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                    close(fd);
                    fd = -1;
                }
            }
            freeaddrinfo(res);
        }
    }

    platform_mutex_lock(&g_plock);
    g_ps.use_tcp = use_tcp ? 1 : 0;
    snprintf(g_ps.endpoint, sizeof(g_ps.endpoint), "%s", endpoint);
    if (fd < 0) {
        g_ps.connected = 0;
        snprintf(g_ps.status, sizeof(g_ps.status), "Failed to connect to %.80s", endpoint);
        platform_mutex_unlock(&g_plock);
        return -1;
    }
    g_pfd = fd;
    g_ps.connected = 1;
    snprintf(g_ps.status, sizeof(g_ps.status), "Connected to %.80s", endpoint);
    g_prun = 1;
    if (platform_thread_create(&g_pth, probe_reader_fn, NULL) == 0)
        g_pth_live = 1;
    platform_mutex_unlock(&g_plock);
    return 0;
}

void probe_client_get_state(ProbeClientState *out) {
    if (!out) return;
    plock_ensure();
    platform_mutex_lock(&g_plock);
    *out = g_ps;
    platform_mutex_unlock(&g_plock);
}
