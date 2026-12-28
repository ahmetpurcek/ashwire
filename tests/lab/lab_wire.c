#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "lab_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define LAB_IFINDEX 7001
#define MAX_PORTS   32
#define MAX_REC     20000

int     __real_socket(int, int, int);
int     __real_close(int);
int     __real_bind(int, const struct sockaddr *, socklen_t);
ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
ssize_t __real_recvfrom(int, void *, size_t, int, struct sockaddr *, socklen_t *);
int     __real_ioctl(int, unsigned long, ...);
unsigned __real_if_nametoindex(const char *);

typedef struct { int fd; uint8_t reply[42]; int has_reply; } Port;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static Port     g_port[MAX_PORTS];
static uint8_t  g_rec[MAX_REC][42];
static int      g_nrec, g_total;
static struct { uint32_t ip; uint8_t mac[6]; } g_dev[256];
static int      g_ndev;
static uint8_t  g_own_mac[6];
static uint32_t g_own_ip;

static void mac_parse(const char *s, uint8_t out[6]) {
    unsigned b[6] = {0};
    sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]);
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)b[i];
}

void lab_wire_attach(const ScanResults *s) {
    pthread_mutex_lock(&g_mu);
    g_ndev = 0;
    for (int i = 0; i < s->device_count && g_ndev < 256; i++) {
        g_dev[g_ndev].ip = inet_addr(s->devices[i].ip);
        mac_parse(s->devices[i].mac, g_dev[g_ndev++].mac);
    }
    mac_parse(s->local_mac, g_own_mac);
    g_own_ip = inet_addr(s->local_ip);
    pthread_mutex_unlock(&g_mu);
}

void lab_wire_reset(void) {
    pthread_mutex_lock(&g_mu);
    g_nrec = g_total = 0;
    pthread_mutex_unlock(&g_mu);
}

/* call with g_mu held */
static Port *port_of(int fd) {
    for (int i = 0; i < MAX_PORTS; i++)
        if (fd > 0 && g_port[i].fd == fd) return &g_port[i];
    return NULL;
}

int __wrap_socket(int domain, int type, int proto) {
    if (domain != AF_PACKET) return __real_socket(domain, type, proto);
    int fd = __real_socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);   /* placeholder fd */
    if (fd < 0) return fd;
    pthread_mutex_lock(&g_mu);
    Port *p = NULL;
    for (int i = 0; i < MAX_PORTS && !p; i++)
        if (g_port[i].fd <= 0) p = &g_port[i];
    if (p) { memset(p, 0, sizeof(*p)); p->fd = fd; }
    pthread_mutex_unlock(&g_mu);
    if (!p) { __real_close(fd); errno = EMFILE; return -1; }
    return fd;
}

int __wrap_close(int fd) {
    pthread_mutex_lock(&g_mu);
    Port *p = port_of(fd);
    if (p) p->fd = 0;
    pthread_mutex_unlock(&g_mu);
    return __real_close(fd);
}

int __wrap_bind(int fd, const struct sockaddr *a, socklen_t l) {
    pthread_mutex_lock(&g_mu);
    int virt = port_of(fd) != NULL;
    pthread_mutex_unlock(&g_mu);
    return virt ? 0 : __real_bind(fd, a, l);
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *a, socklen_t al) {
    pthread_mutex_lock(&g_mu);
    Port *p = port_of(fd);
    if (!p) {
        pthread_mutex_unlock(&g_mu);
        return __real_sendto(fd, buf, len, flags, a, al);
    }
    const uint8_t *f = (const uint8_t *)buf;
    g_total++;
    if (len >= 42 && g_nrec < MAX_REC) memcpy(g_rec[g_nrec++], f, 42);
    if (len >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1) {
        uint32_t want;
        memcpy(&want, f + 38, 4);
        for (int i = 0; i < g_ndev; i++) {
            if (g_dev[i].ip != want) continue;
            uint8_t *r = p->reply;                     /* the mock device answers */
            memcpy(r, f + 6, 6); memcpy(r + 6, g_dev[i].mac, 6);
            memcpy(r + 12, f + 12, 8);
            r[20] = 0; r[21] = 2;
            memcpy(r + 22, g_dev[i].mac, 6); memcpy(r + 28, &want, 4);
            memcpy(r + 32, f + 22, 10);
            p->has_reply = 1;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return (ssize_t)len;
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *a, socklen_t *al) {
    pthread_mutex_lock(&g_mu);
    Port *p = port_of(fd);
    if (!p) {
        pthread_mutex_unlock(&g_mu);
        return __real_recvfrom(fd, buf, len, flags, a, al);
    }
    ssize_t n = -1;
    if (p->has_reply && len >= 42) {
        memcpy(buf, p->reply, 42);
        p->has_reply = 0;
        n = 42;
    } else errno = EAGAIN;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int __wrap_ioctl(int fd, unsigned long req, ...) {
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (req == SIOCGIFHWADDR || req == SIOCGIFADDR) {
        struct ifreq *ifr = (struct ifreq *)arg;
        if (!strcmp(ifr->ifr_name, "lab0")) {
            if (req == SIOCGIFHWADDR) memcpy(ifr->ifr_hwaddr.sa_data, g_own_mac, 6);
            else ((struct sockaddr_in *)&ifr->ifr_addr)->sin_addr.s_addr = g_own_ip;
            return 0;
        }
    }
    return __real_ioctl(fd, req, arg);
}

unsigned __wrap_if_nametoindex(const char *name) {
    return !strcmp(name, "lab0") ? LAB_IFINDEX : __real_if_nametoindex(name);
}

int lab_wire_is_victim(const LabWireStats *s, const char *ip) {
    for (int i = 0; i < s->victims; i++)
        if (!strcmp(s->victim_ip[i], ip)) return 1;
    return 0;
}

void lab_wire_stats(LabWireStats *out) {
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_mu);
    out->frames = g_total;
    for (int i = 0; i < g_nrec; i++) {
        const uint8_t *f = g_rec[i];
        if (f[12] != 0x08 || f[13] != 0x06) continue;
        if (f[21] == 1) { out->arp_requests++; continue; }
        uint32_t sender;
        memcpy(&sender, f + 28, 4);
        for (int d = 0; d < g_ndev; d++)
            if (g_dev[d].ip == sender && !memcmp(f + 22, g_dev[d].mac, 6)) out->restored++;
        if (memcmp(f + 22, g_own_mac, 6) != 0 || sender == g_own_ip) continue;
        out->forged_replies++;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, f + 38, ip, sizeof(ip));
        if (!lab_wire_is_victim(out, ip) && out->victims < 64)
            snprintf(out->victim_ip[out->victims++], MAX_IP_LEN, "%s", ip);
    }
    pthread_mutex_unlock(&g_mu);
}
