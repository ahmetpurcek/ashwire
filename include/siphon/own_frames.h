/*
 * own_frames.h — Which frames did this machine really send?
 *
 * A frame is not ours because it carries our MAC address: anybody on the LAN can write that
 * address into a frame. The kernel knows the direction of every frame, libpcap does not pass it
 * on for Ethernet. A packet socket of our own asks the kernel, only for frames with our source
 * address, so it costs next to nothing.
 *
 * What comes in with our address is either an echo (a mirror port or an access point sends our
 * own frame back) or forged. An echo says something that we said a moment ago.
 */
#ifndef ASHWIRE_OWN_FRAMES_H
#define ASHWIRE_OWN_FRAMES_H

#include <stdint.h>

/* Is this one of the addresses of this machine? family is AF_INET or AF_INET6. */
typedef int (*own_ip_fn)(int family, const uint8_t *addr);

typedef struct {
    uint64_t key;
    double   sent_at;
} OwnSaid;

#define OWN_SAID_SLOTS 4096      /* power of two */
#define OWN_ECHO_SEC   5.0       /* an echo comes back at once; this leaves room for a slow switch */

typedef struct {
    uint8_t   mac[6];
    own_ip_fn own_ip;
    OwnSaid   said[OWN_SAID_SLOTS];
} OwnFrames;

void own_frames_init(OwnFrames *o, const uint8_t mac[6], own_ip_fn own_ip);

/* One Ethernet frame with our source address. 1 = it came in and we never sent it. */
int  own_frames_judge(OwnFrames *o, int outgoing, const uint8_t *frame, int len, double now);

/* The socket. -1: not possible here (no right, no such card). */
int  own_frames_open(const char *iface, const uint8_t mac[6]);
/* Next frame: its length, 0 = none waiting, -1 = the socket is broken. */
int  own_frames_read(int fd, uint8_t *buf, int cap, int *outgoing);

#endif
