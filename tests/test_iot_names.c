/*
 * test_iot_names.c — Recognising devices by what they announce and what they ask the DNS for,
 * through the passive discovery, frame by frame.
 */
#include "passive_discovery.h"
#include "platform.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static double T = 1767200000;

static void frame(int host, int sport, int dport, const uint8_t *b, int n) {
    uint8_t f[900] = {2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, (uint8_t)host, 8, 0, 0x45};
    f[16] = (uint8_t)((28 + n) >> 8); f[17] = (uint8_t)(28 + n);
    f[22] = 64; f[23] = 17;
    f[26] = 192; f[27] = 168; f[28] = 50; f[29] = (uint8_t)host;
    f[30] = 192; f[31] = 168; f[32] = 50; f[33] = 1;
    f[34] = (uint8_t)(sport >> 8); f[35] = (uint8_t)sport; f[36] = (uint8_t)(dport >> 8); f[37] = (uint8_t)dport;
    f[38] = (uint8_t)((8 + n) >> 8); f[39] = (uint8_t)(8 + n);
    memcpy(f + 42, b, (size_t)n);
    passive_discovery_observe_frame(PD_DLT_EN10MB, f, 42 + n, T);
}

static int name(uint8_t *o, const char *s) {
    int n = 0;
    while (*s) { const char *d = strchr(s, '.'); const int l = d ? (int)(d - s) : (int)strlen(s); o[n++] = (uint8_t)l; memcpy(o + n, s, (size_t)l); n += l; s += l + (d != NULL); }
    o[n++] = 0;
    return n;
}

static void arp(int host) {
    uint8_t f[60] = {255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 1, (uint8_t)host, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 1, (uint8_t)host, 192, 168, 50, (uint8_t)host};
    f[38] = 192; f[39] = 168; f[40] = 50; f[41] = 1;
    passive_discovery_observe_frame(PD_DLT_EN10MB, f, 60, T);
}

static void ask(int host, const char *s) {
    uint8_t d[300] = {0, 1, 1, 0, 0, 1};
    int n = 12 + name(d + 12, s);
    d[n + 1] = 1; d[n + 3] = 1;
    frame(host, 40000, 53, d, n + 4);
    T += 20;
}

/* mDNS: "here is one of these" */
static void announce(int host, const char *service) {
    uint8_t d[300] = {0, 0, 0x84, 0, 0, 0, 0, 1};
    int n = 12 + name(d + 12, service);
    d[n + 1] = 12; d[n + 3] = 1; d[n + 7] = 120;
    const int l = name(d + n + 10, "thing.local");
    d[n + 9] = (uint8_t)l;
    frame(host, 5353, 5353, d, n + 10 + l);
}

static PassiveHost host(int h) {
    static PassiveHost all[64];
    char ip[20];
    snprintf(ip, sizeof(ip), "192.168.50.%d", h);
    const int n = passive_discovery_snapshot(all, 64);
    for (int i = 0; i < n; i++) if (!strcmp(all[i].ip, ip)) return all[i];
    return (PassiveHost){.ip = ""};
}

int main(void) {
    char s[64];
    passive_discovery_init();
    printf("=== test_iot_names ===\n");
    enum { LAMP = 10, PHONE, CAMERA, PHONE2, LOCK, MAC, FRESH, TV };
    for (int h = LAMP; h <= TV; h++) arp(h);

    for (int i = 0; i < 30; i++) { ask(LAMP, "a1.tuyaeu.com"); ask(LAMP, i % 2 ? "m1.tuyaeu.com" : "0.pool.ntp.org"); T += 900; }
    assert(!strcmp(host(LAMP).os_hint, "IoT") && !strcmp(host(LAMP).model, "Tuya"));

    /* The phone of the one who owns the lamp: the same names, and its whole life. */
    for (int i = 0; i < 30; i++) { ask(PHONE, "a1.tuyaeu.com"); snprintf(s, sizeof(s), "www.site%d.com", i); ask(PHONE, s); T += 900; }
    assert(!host(PHONE).os_hint[0]);
    for (int i = 0; i < 30; i++) { ask(PHONE2, i % 2 ? "a1.tuyaeu.com" : "api.ring.com"); T += 900; }
    assert(!host(PHONE2).os_hint[0]);

    for (int i = 0; i < 30; i++) { ask(CAMERA, i % 3 ? "litedev.ezvizlife.com" : "www.google.com"); T += 900; }
    assert(!strcmp(host(CAMERA).os_hint, "IP Camera") && !strcmp(host(CAMERA).model, "EZVIZ"));
    for (int i = 0; i < 20; i++) ask(FRESH, "a1.tuyaeu.com");
    assert(!host(FRESH).os_hint[0]);                 /* a few minutes prove nothing */
    printf("  [OK] 1. a lamp and a camera by their cloud, but not the phones with their apps\n");

    announce(LOCK, "_hap._tcp.local");
    assert(!strcmp(host(LOCK).os_hint, "IoT"));      /* an accessory for HomeKit is not from Apple */
    announce(MAC, "_companion-link._tcp.local");
    announce(MAC, "_hap._tcp.local");
    assert(!strcmp(host(MAC).os_hint, "Apple/iOS"));
    announce(TV, "_spotify-connect._tcp.local");
    assert(!strcmp(host(TV).os_hint, "Media"));
    printf("  [OK] 2. accessories, speakers and real Apple devices by what they announce\n");

    /* Questions of another network come with the MAC address of the router. */
    uint8_t d[300] = {0, 1, 1, 0, 0, 1};
    const int n = 12 + name(d + 12, "a1.tuyaeu.com");
    uint8_t f[400] = {2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, LAMP, 8, 0, 0x45};
    f[17] = (uint8_t)(32 + n); f[22] = 63; f[23] = 17; f[26] = 10; f[27] = 9; f[28] = 9; f[29] = 9; f[35] = 99; f[37] = 53; f[39] = (uint8_t)(12 + n);
    memcpy(f + 42, d, (size_t)n + 4);
    passive_discovery_observe_frame(PD_DLT_EN10MB, f, 46 + n, T);
    assert(!strcmp(host(LAMP).ip, "192.168.50.10"));
    printf("  [OK] 3. a question that was passed on changes no address\n=== test_iot_names: all passed ===\n");
    return 0;
}
