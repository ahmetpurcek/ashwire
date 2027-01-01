/*
 * own_frames.c — Which frames did this machine really send? See own_frames.h.
 */
#include "own_frames.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void own_frames_init(OwnFrames *o, const uint8_t mac[6], own_ip_fn own_ip) {
    memset(o, 0, sizeof(*o));
    memcpy(o->mac, mac, 6);
    o->own_ip = own_ip;
}

static uint64_t mix(uint64_t h, const uint8_t *p, int n) {
    for (int i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211ULL;
    return h;
}

/* What the frame says, without what changes on the way (VLAN tag, padding, checksums, the cutting
 * of large segments). 0 = nothing that could be forged to a purpose. *ours: it speaks for this
 * machine itself. */
static uint64_t said_key(const OwnFrames *o, const uint8_t *f, int len, int *ours) {
    *ours = 0;
    int off = 12;
    while (off + 4 <= len && ((f[off] == 0x81 && f[off + 1] == 0x00) || (f[off] == 0x88 && f[off + 1] == 0xA8))) off += 4;
    if (off + 2 > len) return 0;
    int type = f[off] << 8 | f[off + 1];
    const uint8_t *p = f + off + 2;
    int n = len - off - 2;
    uint64_t h = mix(14695981039346656037ULL, f + off, 2);
    if (type == ETH_P_ARP) {
        if (n < 28) return 0;
        /* operation, sender MAC, sender IP, target IP */
        *ours = memcmp(p + 8, o->mac, 6) == 0 && o->own_ip(AF_INET, p + 14);
        return mix(mix(h, p + 6, 12), p + 24, 4);
    }
    if (type == ETH_P_IP) {
        if (n < 20) return 0;
        *ours = o->own_ip(AF_INET, p + 12);
        return mix(h, p + 12, 8);
    }
    if (type == ETH_P_IPV6) {
        if (n < 40) return 0;
        *ours = o->own_ip(AF_INET6, p + 8);
        return mix(h, p + 8, 32);
    }
    return 0;
}

int own_frames_judge(OwnFrames *o, int outgoing, const uint8_t *frame, int len, double now) {
    if (len < 14 || memcmp(frame + 6, o->mac, 6) != 0) return 0;
    int ours;
    uint64_t key = said_key(o, frame, len, &ours);
    if (!key || ours) return 0;
    /* Two places per key: a newcomer takes the older one. */
    OwnSaid *a = &o->said[key & (OWN_SAID_SLOTS - 1)], *b = &o->said[(key >> 32) & (OWN_SAID_SLOTS - 1)];
    OwnSaid *hit = a->key == key ? a : b->key == key ? b : NULL;
    if (outgoing) {
        if (!hit) hit = a->sent_at <= b->sent_at ? a : b;
        hit->key = key;
        hit->sent_at = now;
        return 0;
    }
    return !hit || now - hit->sent_at > OWN_ECHO_SEC;
}

int own_frames_open(const char *iface, const uint8_t mac[6]) {
    unsigned idx = iface ? if_nametoindex(iface) : 0;
    if (!idx) return -1;
    /* Nothing arrives before the filter is in place: protocol 0 until bind(). */
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    uint32_t hi = (uint32_t)mac[0] << 24 | (uint32_t)mac[1] << 16 | (uint32_t)mac[2] << 8 | mac[3];
    uint32_t lo = (uint32_t)mac[4] << 8 | mac[5];
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 0, 6),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 10),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, lo, 0, 4),
        /* Of what we send only the addresses matter, of what comes in everything. */
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 96),
        BPF_STMT(BPF_RET | BPF_K, 0x40000),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = { .len = sizeof(code) / sizeof(code[0]), .filter = code };
    struct packet_mreq mr = { .mr_ifindex = (int)idx, .mr_type = PACKET_MR_PROMISC };
    struct sockaddr_ll sa = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)idx };
    int room = 2 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &room, sizeof(room)) != 0)
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room));
    (void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) != 0 ||
        bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int own_frames_read(int fd, uint8_t *buf, int cap, int *outgoing) {
    struct sockaddr_ll from;
    socklen_t fl = sizeof(from);
    ssize_t n;
    memset(&from, 0, sizeof(from));
    do n = recvfrom(fd, buf, (size_t)cap, 0, (struct sockaddr *)&from, &fl); while (n < 0 && errno == EINTR);
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    *outgoing = from.sll_pkttype == PACKET_OUTGOING;
    return (int)n;
}
