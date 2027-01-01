/*
 * switches.h — cutting a device off where its cable ends.
 *
 * ARP blocking keeps a device from the router; the neighbours in its network stay in reach, and in
 * another network it does not work at all. The switch can do both, but a wrong port takes many
 * devices with it. So a port is closed only if it is certain that nothing but the device is behind
 * it. It is never closed when
 *   - it leads to another switch, a router or an access point (LLDP), or is a bundle of ports,
 *   - the router, this computer, a name or sign-in server or a protected device is behind it,
 *   - several devices are behind it. A person may still do it for up to three, AEGIS never.
 *
 * SNMP serves the switches that let it close ports: Cisco Catalyst and Business, HPE ProCurve and
 * Aruba 2xxx-5xxx, HPE/H3C Comware, Huawei S, Extreme, Dell, D-Link, TP-Link, Zyxel, Netgear.
 * Three others have an interface of their own: Aruba CX, MikroTik (RouterOS 7), UniFi.
 * Juniper lets SNMP only read.
 */
#ifndef ASHWIRE_SWITCHES_H
#define ASHWIRE_SWITCHES_H

#include "platform.h"

#include <time.h>

#define SWITCHES_MAX 32
#define SWITCH_SHARED_MAX 3        /* devices on one port that a person may cut off together */

typedef enum { SWITCH_SNMP2, SWITCH_SNMP3, SWITCH_ARUBA_CX, SWITCH_MIKROTIK, SWITCH_UNIFI, SWITCH_KINDS } SwitchKind;
extern const char *const k_switch_kind[SWITCH_KINDS];     /* "snmp2", "snmp3", "aruba_cx", "mikrotik", "unifi" */

typedef struct {
    int        id;                 /* 0 = new */
    SwitchKind kind;
    char       name[32], host[64];
    int        port;               /* 0 = the usual one */
    char       user[48], site[32]; /* site: UniFi, "default" */
    int        sha256;             /* SNMP 3: SHA-256, not SHA-1 */
    char       pin[56];            /* key of the switch, "sha256//..." */
    int        automatic;          /* AEGIS may close ports here */
    char       secret[64];         /* community or password; never leaves this computer */
    char       secret2[64];        /* SNMP 3: password of the encryption */
    /* what the last look said */
    time_t     looked;
    int        ok;
    char       model[96], status[200];
} Switch;

typedef struct {
    int  switch_id;
    char switch_name[32], port[48], note[64];      /* note: what the administrator wrote on the port */
    int  ifindex;
    int  devices;                  /* behind the port, this one included */
    int  closed;                   /* by us */
    char refuse[200];              /* why it must not be closed; "" = it may be */
} SwitchPlace;

typedef struct { char ip[MAX_IP_LEN], mac[MAX_MAC_LEN], port[48], switch_name[32]; int switch_id, by_aegis; time_t at; } SwitchCut;

void switches_init(void);
void switches_cleanup(void);

int  switches_list(Switch *out, int max);          /* without the secrets */
int  switches_save(Switch *s, char *err, size_t err_len);      /* empty secrets: as before. 0 or -1 */
int  switches_remove(int id, char *err, size_t err_len);
/* Asks the switch who it is and whether its ports may be changed. Changes nothing. */
int  switches_look(int id, char *err, size_t err_len);

/* These talk to switches and take seconds. */
int  switches_find(const char *ip, const char *mac, SwitchPlace *out, char *err, size_t err_len);
int  switches_cut(const char *ip, const char *mac, int shared, int by_aegis, SwitchPlace *out, char *err, size_t err_len);
int  switches_release(const char *ip, char *err, size_t err_len);
/* The same for AEGIS, done by a thread of its own; what came of it goes to the notifications. */
int  switches_automatic(void);                     /* a switch allows it */
void switches_cut_later(const char *ip, const char *mac);
void switches_release_later(const char *ip);

int  switches_is_cut(const char *ip);
int  switches_cuts(SwitchCut *out, int max);

#endif
