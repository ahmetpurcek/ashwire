/* networks.c — see networks.h */
#include "networks.h"
#include "app_config.h"
#include "siphon.h"
#include "warden.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static char            g_cards[NETWORKS_MAX_CARDS][MAX_IFACE_LEN];
static int             g_card_n;

/* The next word of a list with commas, spaces or line ends between; "" at the end. */
static const char *word(const char *s, char *out, size_t sz) {
    while (*s == ',' || *s == ';' || isspace((unsigned char)*s)) s++;
    size_t n = 0;
    while (*s && *s != ',' && *s != ';' && !isspace((unsigned char)*s)) { if (n + 1 < sz) out[n++] = *s; s++; }
    out[n] = 0;
    return s;
}

static int range_of(const char *text, NetRange *out) {
    char ip[32];
    snprintf(ip, sizeof(ip), "%s", text);
    char *slash = strchr(ip, '/'), *end = NULL;
    if (!slash) return -1;
    *slash = 0;
    const long bits = strtol(slash + 1, &end, 10);
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1 || !slash[1] || *end || bits < 8 || bits > 32) return -1;
    out->mask = ~0u << (32 - bits);
    out->base = ntohl(a.s_addr) & out->mask;
    return 0;
}

int networks_parse(const char *list, NetRange *out, int max, char *err, int err_len) {
    char w[64];
    int n = 0;
    if (err && err_len) err[0] = 0;
    for (const char *s = word(list ? list : "", w, sizeof(w)); w[0]; s = word(s, w, sizeof(w))) {
        NetRange r;
        if (range_of(w, &r) != 0) {
            if (err) snprintf(err, (size_t)err_len, "\"%.40s\" is not a network. Write it like 10.20.0.0/24", w);
            return -1;
        }
        if (n == max) {
            if (err) snprintf(err, (size_t)err_len, "At most %d networks", max);
            return -1;
        }
        out[n++] = r;
    }
    return n;
}

int networks_parse_cards(const char *list, char out[][MAX_IFACE_LEN], int max, char *err, int err_len) {
    char w[64];
    int n = 0;
    if (err && err_len) err[0] = 0;
    for (const char *s = word(list ? list : "", w, sizeof(w)); w[0]; s = word(s, w, sizeof(w))) {
        int ok = w[0] != '-' && strlen(w) < 16 && strcmp(w, "any") != 0, twice = 0;
        for (const char *c = w; *c; c++) ok = ok && (isalnum((unsigned char)*c) || strchr("._-", *c));
        if (!ok) {
            if (err) snprintf(err, (size_t)err_len, "\"%.40s\" is not the name of a network card", w);
            return -1;
        }
        for (int i = 0; i < n; i++) twice |= !strcmp(out[i], w);
        if (twice) continue;
        if (n == max) {
            if (err) snprintf(err, (size_t)err_len, "At most %d more network cards", max);
            return -1;
        }
        snprintf(out[n++], MAX_IFACE_LEN, "%s", w);
    }
    return n;
}

void networks_apply(void) {
    char text[400] = "", cards[NETWORKS_MAX_CARDS][MAX_IFACE_LEN];
    NetRange own[NETWORKS_MAX + NETWORKS_MAX_CARDS * 4];
    ash_settings_get(NETWORKS_CARDS_SETTING, text, sizeof(text));
    int nc = networks_parse_cards(text, cards, NETWORKS_MAX_CARDS, NULL, 0);
    if (nc < 0) nc = 0;
    text[0] = 0;
    ash_settings_get(NETWORKS_OWN_SETTING, text, sizeof(text));
    int n = networks_parse(text, own, NETWORKS_MAX, NULL, 0);
    if (n < 0) n = 0;
    for (int i = 0; i < nc; i++) {
        char sub[4][MAX_IP_LEN + 8];
        const int k = platform_get_iface_subnets(cards[i], sub, 4);
        for (int j = 0; j < k; j++) n += range_of(sub[j], &own[n]) == 0;
    }
    pthread_mutex_lock(&g_mu);
    memcpy(g_cards, cards, sizeof(g_cards));
    g_card_n = nc;
    pthread_mutex_unlock(&g_mu);
    uint32_t base[NETWORKS_MAX + NETWORKS_MAX_CARDS * 4], mask[NETWORKS_MAX + NETWORKS_MAX_CARDS * 4];
    for (int i = 0; i < n; i++) { base[i] = own[i].base; mask[i] = own[i].mask; }
    ids_set_more_networks(base, mask, n);
    full_monitor_set_more_cards((const char (*)[MAX_IFACE_LEN])cards, nc);
}

int networks_cards(char out[][MAX_IFACE_LEN], int max) {
    pthread_mutex_lock(&g_mu);
    const int n = g_card_n < max ? g_card_n : max;
    for (int i = 0; i < n; i++) memcpy(out[i], g_cards[i], MAX_IFACE_LEN);
    pthread_mutex_unlock(&g_mu);
    return n;
}

int networks_of_card(const char *iface, NetRange *out, int max) {
    char sub[8][MAX_IP_LEN + 8];
    int n = 0;
    const int k = iface && iface[0] ? platform_get_iface_subnets(iface, sub, 8) : 0;
    for (int i = 0; i < k && n < max; i++) n += range_of(sub[i], &out[n]) == 0;
    return n;
}

int networks_have(const NetRange *nets, int n, const char *ip) {
    struct in_addr a;
    if (!n || !ip || inet_pton(AF_INET, ip, &a) != 1) return 1;      /* IPv6: every device has a link address */
    for (int i = 0; i < n; i++)
        if ((ntohl(a.s_addr) & nets[i].mask) == nets[i].base) return 1;
    return 0;
}

int networks_on_link(const char *iface, const char *ip) {
    NetRange r[8];
    return networks_have(r, networks_of_card(iface, r, 8), ip);
}
