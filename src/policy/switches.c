/* switches.c — see switches.h */
#include "switches.h"

#include "aegis.h"
#include "ai_json.h"
#include "app_config.h"
#include "arp_scanner.h"
#include "demo.h"
#include "hands_off.h"
#include "https_client.h"
#include "notifier.h"
#include "secrets.h"
#include "snmp.h"
#include "storage.h"
#include "warden.h"

#include <ctype.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

const char *const k_switch_kind[SWITCH_KINDS] = {"snmp2", "snmp3", "aruba_cx", "mikrotik", "unifi"};

#define ROWS_MAX 32768
#define CUTS_MAX 256
#define STATE    "switch_cut"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;       /* the lists */
static pthread_mutex_t g_op = PTHREAD_MUTEX_INITIALIZER;       /* one change on the switches at a time; taken before g_mu */
static Switch          g_sw[SWITCHES_MAX];
static int             g_sw_n;
static SwitchCut       g_cut[CUTS_MAX];
static int             g_cut_if[CUTS_MAX];                     /* the interface number, for SNMP */
static int             g_cut_n;

static int say(char *err, size_t n, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int say(char *err, size_t n, const char *fmt, ...) {
    va_list va;
    va_start(va, fmt);
    if (err && n) vsnprintf(err, n, fmt, va);
    va_end(va);
    return -1;
}

static int mac_read(const char *s, uint8_t m[6]) {
    unsigned b[6];
    if (!s || (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", b, b + 1, b + 2, b + 3, b + 4, b + 5) != 6 && sscanf(s, "%2x-%2x-%2x-%2x-%2x-%2x", b, b + 1, b + 2, b + 3, b + 4, b + 5) != 6)) return -1;
    for (int i = 0; i < 6; i++) m[i] = (uint8_t)b[i];
    return 0;
}

/* ------------------------------------------------------------- what is behind which port */

typedef struct { uint8_t mac[6]; int at; char port[48]; } Row;      /* at: number of the port for SNMP */
typedef struct { Row *r; int n, cap; } Rows;

static int row_add(Rows *t, const uint8_t mac[6], int at, const char *port) {
    if (mac[0] & 1) return 1;                         /* groups are no devices */
    if (t->n == t->cap) {
        if (t->cap >= ROWS_MAX) return 0;
        const int cap = t->cap ? t->cap * 2 : 256;
        Row *r = realloc(t->r, (size_t)cap * sizeof(*r));
        if (!r) return 0;
        t->r = r;
        t->cap = cap;
    }
    Row *r = &t->r[t->n++];
    memset(r, 0, sizeof(*r));
    memcpy(r->mac, mac, 6);
    r->at = at;
    snprintf(r->port, sizeof(r->port), "%s", port);
    return 1;
}
static int row_same(const Row *a, const Row *b) { return a->at == b->at && !strcmp(a->port, b->port); }
static const Row *row_of(const Rows *t, const uint8_t mac[6]) {
    for (int i = 0; i < t->n; i++) if (!memcmp(t->r[i].mac, mac, 6)) return &t->r[i];
    return NULL;
}
/* Different devices behind a port: a device in two VLANs has two rows. */
static int row_count(const Rows *t, const Row *port) {
    int n = 0;
    for (int i = 0; i < t->n; i++) {
        if (!row_same(&t->r[i], port)) continue;
        int again = 0;
        for (int k = 0; k < i && !again; k++) again = row_same(&t->r[k], port) && !memcmp(t->r[k].mac, t->r[i].mac, 6);
        n += !again;
    }
    return n;
}

/* ------------------------------------------------------------- SNMP */

#define O_NAME   "1.3.6.1.2.1.31.1.1.1.1"
#define O_ALIAS  "1.3.6.1.2.1.31.1.1.1.18"
#define O_TYPE   "1.3.6.1.2.1.2.2.1.3"
#define O_DESCR  "1.3.6.1.2.1.2.2.1.2"
#define O_ADMIN  "1.3.6.1.2.1.2.2.1.7"
#define O_QFDB   "1.3.6.1.2.1.17.7.1.2.2.1.2"
#define O_FDB    "1.3.6.1.2.1.17.4.3.1.2"
#define O_PORTIF "1.3.6.1.2.1.17.1.4.1.2"
#define O_LLDP_CAP  "1.0.8802.1.1.2.1.4.1.1.12"
#define O_LLDP_PORT "1.0.8802.1.1.2.1.3.7.1.3"
#define O_CISCO_VLAN "1.3.6.1.4.1.9.9.46.1.3.1.1.2"

static SnmpSession *snmp_to(const Switch *s, int vlan, char *err, size_t n) {
    SnmpTarget t = {.port = s->port, .version = s->kind == SWITCH_SNMP3 ? 3 : 2, .sha256 = s->sha256, .timeout_ms = 1500};
    snprintf(t.host, sizeof(t.host), "%s", s->host);
    if (t.version == 2) {
        if (vlan) snprintf(t.community, sizeof(t.community), "%.56s@%d", s->secret, vlan);
        else snprintf(t.community, sizeof(t.community), "%s", s->secret);
    } else {
        snprintf(t.user, sizeof(t.user), "%s", s->user);
        snprintf(t.auth_pass, sizeof(t.auth_pass), "%s", s->secret);
        snprintf(t.priv_pass, sizeof(t.priv_pass), "%s", s->secret2);
        if (vlan) snprintf(t.context, sizeof(t.context), "vlan-%d", vlan);
    }
    return snmp_open(&t, err, n);
}

typedef struct { Rows *rows; int skip; } MacWalk;     /* skip: numbers in front of the MAC address */
static int each_mac(const SnmpVar *v, void *arg) {
    MacWalk *w = arg;
    if (v->oid.n != w->skip + 6 || v->num <= 0) return 1;
    uint8_t m[6];
    for (int i = 0; i < 6; i++) m[i] = (uint8_t)v->oid.id[w->skip + i];
    return row_add(w->rows, m, (int)v->num, "");
}

typedef struct { int from[1024], to[1024], n; } PortMap;
static int each_port(const SnmpVar *v, void *arg) {
    PortMap *p = arg;
    if (p->n < 1024) { p->from[p->n] = (int)v->oid.id[v->oid.n - 1]; p->to[p->n++] = (int)v->num; }
    return 1;
}
/* The table counts ports its own way; the interfaces have other numbers. */
static void to_interfaces(SnmpSession *c, Rows *t, int first) {
    PortMap *p = calloc(1, sizeof(*p));
    if (!p) { t->n = first; return; }
    snmp_walk(c, O_PORTIF, 1024, each_port, p);
    int keep = first;
    for (int i = first; i < t->n; i++) {
        int at = 0;
        for (int k = 0; k < p->n && !at; k++) if (p->from[k] == t->r[i].at) at = p->to[k];
        if (!at) continue;
        t->r[keep] = t->r[i];
        t->r[keep++].at = at;
    }
    t->n = keep;
    free(p);
}

typedef struct { int id[256], n; } Vlans;
static int each_vlan(const SnmpVar *v, void *arg) {
    Vlans *l = arg;
    const int id = (int)v->oid.id[v->oid.n - 1];
    if (v->num == 1 && id > 0 && (id < 1002 || id > 1005) && l->n < 256) l->id[l->n++] = id;
    return 1;
}

static int snmp_rows(const Switch *s, SnmpSession *c, Rows *t, char *err, size_t n) {
    MacWalk q = {t, 14}, d = {t, 11};
    if (snmp_walk(c, O_QFDB, ROWS_MAX, each_mac, &q) < 0) return say(err, n, "%s", snmp_error(c));
    if (!t->n && snmp_walk(c, O_FDB, ROWS_MAX, each_mac, &d) < 0) return say(err, n, "%s", snmp_error(c));
    to_interfaces(c, t, 0);
    /* Catalyst: one table for each VLAN, under a name of its own. */
    Vlans *l = calloc(1, sizeof(*l));
    if (l && snmp_walk(c, O_CISCO_VLAN, 1100, each_vlan, l) > 0)
        for (int i = 0; i < l->n; i++) {
            if (l->id[i] == 1 && t->n) continue;
            SnmpSession *v = snmp_to(s, l->id[i], NULL, 0);
            const int first = t->n;
            if (v && snmp_walk(v, O_FDB, ROWS_MAX, each_mac, &d) > 0) to_interfaces(v, t, first);
            else t->n = first;
            snmp_close(v);
        }
    free(l);
    return t->n ? 0 : say(err, n, "The switch shows no table of its devices. On Cisco switches version 3 needs the rights for \"vlan-\" contexts");
}

static void snmp_text(SnmpSession *c, const char *table, int at, char *out, size_t n) {
    char oid[80];
    SnmpVar v;
    snprintf(oid, sizeof(oid), "%s.%d", table, at);
    out[0] = 0;
    if (snmp_get(c, oid, &v) != 0 || v.type != SNMP_TEXT) return;
    snprintf(out, n, "%.*s", (int)n - 1, (char *)v.text);
    for (char *p = out; *p; p++) if ((unsigned char)*p < 32) *p = ' ';
}
static int snmp_number(SnmpSession *c, const char *table, int at, int def) {
    char oid[80];
    SnmpVar v;
    snprintf(oid, sizeof(oid), "%s.%d", table, at);
    return snmp_get(c, oid, &v) == 0 && v.type != SNMP_NOTHING ? (int)v.num : def;
}

/* LLDP: another box that passes traffic on. Its ports have numbers of their own again, and not every
 * maker uses those of the interfaces, so the name of the port counts too. */
typedef struct { int nums[64], n; } Ports;
static int each_neighbour(const SnmpVar *v, void *arg) {
    Ports *p = arg;
    if (v->type == SNMP_TEXT && v->len > 0 && (v->text[0] & 0x38) && v->oid.n >= 3 && p->n < 64) p->nums[p->n++] = (int)v->oid.id[v->oid.n - 2];
    return 1;
}
static int snmp_uplink(SnmpSession *c, const Row *r) {
    Ports p = {.n = 0};
    char name[64], descr[64], local[64];
    if (snmp_walk(c, O_LLDP_CAP, 4096, each_neighbour, &p) <= 0) return 0;
    snmp_text(c, O_DESCR, r->at, descr, sizeof(descr));
    snmp_text(c, O_NAME, r->at, name, sizeof(name));
    for (int i = 0; i < p.n; i++) {
        snmp_text(c, O_LLDP_PORT, p.nums[i], local, sizeof(local));
        if (p.nums[i] == r->at || (local[0] && (!strcasecmp(local, name) || !strcasecmp(local, descr) || atoi(local) == r->at))) return 1;
    }
    return 0;
}

/* What changes a port returns 0, -1 if it is not known what happened, or: */
#define REFUSED (-2)          /* the switch said no, nothing has changed */

static int snmp_admin(SnmpSession *c, int at, int up, char *err, size_t n) {
    char oid[80];
    snprintf(oid, sizeof(oid), "%s.%d", O_ADMIN, at);
    if (snmp_set_number(c, oid, SNMP_NUMBER, up ? 1 : 2) != 0) { say(err, n, "%s", snmp_error(c)); return snmp_refused(c) ? REFUSED : -1; }
    for (int i = 0; i < 6; i++) {
        if (snmp_number(c, O_ADMIN, at, 0) == (up ? 1 : 2)) return 0;
        usleep(300000);
    }
    return say(err, n, "The switch took the order, but the port is still %s", up ? "closed" : "open");
}

/* ------------------------------------------------------------- the others: JSON over HTTPS */

typedef struct { const Switch *s; char base[160], head[1400]; } Web;

static int web_ask(Web *w, const char *method, const char *path, const char *type, const char *body, char *heads, size_t heads_n, char **reply, char *err, size_t n) {
    char url[420], head[1500], why[160] = "";
    snprintf(url, sizeof(url), "%s%s", w->base, path);
    snprintf(head, sizeof(head), "%s%s%s%s", w->head, type ? "Content-Type: " : "", type ? type : "", type ? "\r\n" : "");
    char *r = NULL;
    const HttpsRequest rq = {.method = method, .url = url, .headers = head, .body = body, .pin = w->s->pin[0] ? w->s->pin : NULL, .max_reply = 8 * 1024 * 1024,
                             .timeout_ms = 6000, .no_redirects = 1, .resp_headers = heads, .resp_headers_sz = heads_n};
    const int code = https_send(&rq, &r, why, sizeof(why));
    if (reply && code >= 200 && code < 300) *reply = r; else free(r);
    if (code >= 200 && code < 300) return 0;
    if (code == 401 || code == 403) { say(err, n, "The switch does not accept this user and password, or the user may not do that"); return REFUSED; }
    if (code >= 400 && code < 500) { say(err, n, "The switch answers with error %d", code); return REFUSED; }
    if (code > 0) return say(err, n, "The switch answers with error %d", code);
    return say(err, n, "%s", why[0] ? why : "The switch does not answer");
}

static AiJsonVal *web_json(Web *w, const char *path, char *err, size_t n) {
    char *r = NULL;
    if (web_ask(w, "GET", path, NULL, NULL, NULL, 0, &r, err, n) != 0) return NULL;
    AiJsonVal *v = ai_json_parse(r ? r : "");
    free(r);
    if (!v) say(err, n, "The answer of the switch cannot be read");
    return v;
}

static void form_text(const char *s, char *out, size_t n) {
    size_t k = 0;
    for (; *s && k + 4 < n; s++) k += (size_t)(isalnum((unsigned char)*s) ? snprintf(out + k, n - k, "%c", *s) : snprintf(out + k, n - k, "%%%02X", (unsigned char)*s));
    out[k] = 0;
}

/* Collects the cookies of an answer and the token against forged requests. */
static void web_keep(Web *w, const char *heads) {
    char cookies[1000] = "", token[300] = "";
    size_t c = 0;
    for (const char *p = heads; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL) {
        const char *v = NULL;
        if (!strncasecmp(p, "set-cookie:", 11)) v = p + 11;
        else if (!strncasecmp(p, "x-csrf-token:", 13)) {
            v = p + 13 + strspn(p + 13, " ");
            snprintf(token, sizeof(token), "%.*s", (int)strcspn(v, "\r\n"), v);
            continue;
        }
        if (!v) continue;
        v += strspn(v, " ");
        const int k = (int)strcspn(v, ";\r\n");
        if (c + (size_t)k + 3 < sizeof(cookies)) c += (size_t)snprintf(cookies + c, sizeof(cookies) - c, "%s%.*s", c ? "; " : "", k, v);
    }
    w->head[0] = 0;
    size_t at = 0;
    if (c) at = (size_t)snprintf(w->head, sizeof(w->head), "Cookie: %s\r\n", cookies);
    if (token[0] && at < sizeof(w->head)) snprintf(w->head + at, sizeof(w->head) - at, "X-Csrf-Token: %s\r\n", token);
}

static int web_open(Web *w, const Switch *s, char *err, size_t n) {
    memset(w, 0, sizeof(*w));
    w->s = s;
    const int v6 = strchr(s->host, ':') != NULL;
    char at[90], heads[6000] = "", user[150], pass[200], body[500];
    snprintf(at, sizeof(at), "https://%s%s%s", v6 ? "[" : "", s->host, v6 ? "]" : "");
    if (s->port) snprintf(w->base, sizeof(w->base), "%s:%d", at, s->port); else snprintf(w->base, sizeof(w->base), "%s", at);
    if (s->kind == SWITCH_MIKROTIK) {
        static const char k[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        char plain[120], b64[170];
        const int len = snprintf(plain, sizeof(plain), "%s:%s", s->user, s->secret);
        int o = 0;
        for (int i = 0; i < len; i += 3) {
            const unsigned v = (unsigned)(uint8_t)plain[i] << 16 | (i + 1 < len ? (unsigned)(uint8_t)plain[i + 1] << 8 : 0) | (i + 2 < len ? (uint8_t)plain[i + 2] : 0);
            b64[o++] = k[v >> 18]; b64[o++] = k[v >> 12 & 63]; b64[o++] = i + 1 < len ? k[v >> 6 & 63] : '='; b64[o++] = i + 2 < len ? k[v & 63] : '=';
        }
        b64[o] = 0;
        snprintf(w->head, sizeof(w->head), "Authorization: Basic %s\r\n", b64);
        return 0;
    }
    if (s->kind == SWITCH_ARUBA_CX) {
        form_text(s->user, user, sizeof(user));
        form_text(s->secret, pass, sizeof(pass));
        snprintf(body, sizeof(body), "username=%s&password=%s", user, pass);
        snprintf(w->head, sizeof(w->head), "x-use-csrf-token: true\r\n");
        strncat(w->base, "/rest/v10.04", sizeof(w->base) - strlen(w->base) - 1);
        if (web_ask(w, "POST", "/login", "application/x-www-form-urlencoded", body, heads, sizeof(heads), NULL, err, n) != 0) return -1;
        web_keep(w, heads);
        return 0;
    }
    AiBuf b;
    ai_buf_init(&b);
    ai_buf_append_str(&b, "{\"username\":");
    ai_buf_append_json_str(&b, s->user);
    ai_buf_append_str(&b, ",\"password\":");
    ai_buf_append_json_str(&b, s->secret);
    ai_buf_append_str(&b, "}");
    snprintf(body, sizeof(body), "%s", b.data);
    ai_buf_free(&b);
    /* A UniFi console first, then the program on a computer of its own. */
    int rc = web_ask(w, "POST", "/api/auth/login", "application/json", body, heads, sizeof(heads), NULL, err, n);
    if (rc == 0) strncat(w->base, "/proxy/network", sizeof(w->base) - strlen(w->base) - 1);
    else rc = web_ask(w, "POST", "/api/login", "application/json", body, heads, sizeof(heads), NULL, err, n);
    if (rc == 0) web_keep(w, heads);
    return rc;
}

/* A switch has room for a few sessions only. */
static void web_close(Web *w) {
    if (w->s->kind == SWITCH_ARUBA_CX) web_ask(w, "POST", "/logout", NULL, NULL, NULL, 0, NULL, NULL, 0);
}

static int web_rows(Web *w, Rows *t, char *err, size_t n) {
    uint8_t mac[6];
    AiJsonVal *v = web_json(w, w->s->kind == SWITCH_ARUBA_CX ? "/system/vlans/%2A/macs?depth=2" : "/rest/interface/bridge/host", err, n);
    if (!v) return -1;
    if (w->s->kind == SWITCH_ARUBA_CX) {
        for (size_t i = 0; v->type == AI_JSON_OBJECT && i < v->u.obj.count; i++) {
            const AiJsonVal *vlan = v->u.obj.members[i].val;
            for (size_t k = 0; vlan->type == AI_JSON_OBJECT && k < vlan->u.obj.count; k++) {
                const AiJsonVal *m = vlan->u.obj.members[k].val, *port = ai_json_obj_get(m, "port");
                if (mac_read(ai_json_obj_str(m, "mac_addr"), mac) == 0 && port && port->type == AI_JSON_OBJECT && port->u.obj.count) row_add(t, mac, 0, port->u.obj.members[0].key);
            }
        }
    } else
        for (size_t i = 0; i < ai_json_arr_len(v); i++) {
            const AiJsonVal *h = ai_json_arr_get(v, i);
            const char *local = ai_json_obj_str(h, "local"), *on = ai_json_obj_str(h, "on-interface");
            if (!on) on = ai_json_obj_str(h, "interface");
            if (on && !(local && !strcmp(local, "true")) && mac_read(ai_json_obj_str(h, "mac-address"), mac) == 0) row_add(t, mac, 0, on);
        }
    ai_json_free(v);
    return 0;
}

static int has_word(const char *s, const char *word) { return s && strcasestr(s, word) != NULL; }

/* 1: something that passes traffic on is behind the port. -1: it cannot be told. */
static int web_uplink(Web *w, const char *port) {
    char path[200], name[120];
    form_text(port, name, sizeof(name));
    if (w->s->kind == SWITCH_ARUBA_CX) snprintf(path, sizeof(path), "/system/interfaces/%s/lldp_neighbors?depth=2", name);
    else snprintf(path, sizeof(path), "/rest/ip/neighbor");
    AiJsonVal *v = web_json(w, path, NULL, 0);
    if (!v) return -1;
    int up = 0;
    if (w->s->kind == SWITCH_ARUBA_CX) {
        for (size_t i = 0; v->type == AI_JSON_OBJECT && i < v->u.obj.count && !up; i++) {
            const AiJsonVal *info = ai_json_obj_get(v->u.obj.members[i].val, "neighbor_info");
            const char *cap = ai_json_obj_str(info, "chassis_capability_enabled");
            if (!cap) cap = ai_json_obj_str(info, "chassis_capability_available");
            up = has_word(cap, "bridge") || has_word(cap, "router") || has_word(cap, "wlan");
        }
    } else
        for (size_t i = 0; i < ai_json_arr_len(v) && !up; i++) {
            const AiJsonVal *nb = ai_json_arr_get(v, i);
            const char *on = ai_json_obj_str(nb, "interface"), *cap = ai_json_obj_str(nb, "system-caps-enabled");
            const size_t k = strlen(port);
            /* "ether5" or "ether5,bridge" */
            if (on && !strncmp(on, port, k) && (!on[k] || on[k] == ',')) up = has_word(cap, "bridge") || has_word(cap, "router") || has_word(cap, "wlan");
        }
    ai_json_free(v);
    return up;
}

static int web_admin(Web *w, const char *port, const char *mac, int up, char *err, size_t n) {
    char path[260], body[200], name[120];
    int rc;
    if (w->s->kind == SWITCH_ARUBA_CX) {
        form_text(port, name, sizeof(name));
        snprintf(path, sizeof(path), "/system/interfaces/%s", name);
        snprintf(body, sizeof(body), "{\"user_config\":{\"admin\":\"%s\"}}", up ? "up" : "down");
        if ((rc = web_ask(w, "PATCH", path, "application/json", body, NULL, 0, NULL, err, n)) != 0) return rc;
        AiJsonVal *v = web_json(w, path, err, n);
        const char *is = ai_json_obj_str(ai_json_obj_get(v, "user_config"), "admin");
        const int ok = is && !strcmp(is, up ? "up" : "down");
        ai_json_free(v);
        return ok ? 0 : say(err, n, "The switch took the order, but the port is still %s", up ? "closed" : "open");
    }
    if (w->s->kind == SWITCH_MIKROTIK) {
        AiJsonVal *v = web_json(w, "/rest/interface/ethernet", err, n);
        char id[24] = "";
        for (size_t i = 0; i < ai_json_arr_len(v); i++) {
            const AiJsonVal *e = ai_json_arr_get(v, i);
            const char *nm = ai_json_obj_str(e, "name"), *x = ai_json_obj_str(e, ".id");
            if (nm && x && !strcmp(nm, port)) snprintf(id, sizeof(id), "%s", x);
        }
        ai_json_free(v);
        if (!id[0] || id[0] != '*' || !id[1] || id[1 + strspn(id + 1, "0123456789ABCDEFabcdef")]) return say(err, n, "%s is no cable port of this switch", port);
        snprintf(path, sizeof(path), "/rest/interface/ethernet/%s", id);
        snprintf(body, sizeof(body), "{\"disabled\":\"%s\"}", up ? "false" : "true");
        if ((rc = web_ask(w, "PATCH", path, "application/json", body, NULL, 0, NULL, err, n)) != 0) return rc;
        v = web_json(w, path, err, n);
        const char *is = ai_json_obj_str(v, "disabled");
        const int ok = is && !strcmp(is, up ? "false" : "true");
        ai_json_free(v);
        return ok ? 0 : say(err, n, "The switch took the order, but the port is still %s", up ? "closed" : "open");
    }
    /* UniFi blocks the device, not the port: on cable and on Wi-Fi, wherever it plugs in. */
    char low[18];
    snprintf(low, sizeof(low), "%s", mac);
    for (char *p = low; *p; p++) *p = (char)tolower((unsigned char)*p);
    form_text(w->s->site[0] ? w->s->site : "default", name, sizeof(name));
    snprintf(path, sizeof(path), "/api/s/%s/cmd/stamgr", name);
    snprintf(body, sizeof(body), "{\"cmd\":\"%s\",\"mac\":\"%s\"}", up ? "unblock-sta" : "block-sta", low);
    return web_ask(w, "POST", path, "application/json", body, NULL, 0, NULL, err, n);
}

/* ------------------------------------------------------------- may this port be closed? */

/* Another device behind the port that must not lose its network. */
static int port_guard(const Rows *t, const Row *port, const uint8_t me[6], char *why, size_t n) {
    ScanResults *scan = calloc(1, sizeof(*scan));
    if (!scan) return say(why, n, "Out of memory");
    scanner_get_results(scan);
    PlatformIface list[32];
    const int cards = platform_list_interfaces(list, 32);
    IdsGatewayState gw;
    ids_get_gateway_state(&gw);
    int bad = 0;
    uint8_t m[6];
    for (int i = 0; i < t->n && !bad; i++) {
        const Row *r = &t->r[i];
        if (!row_same(r, port)) continue;
        const int self = !memcmp(r->mac, me, 6);
        char text[18];
        snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", r->mac[0], r->mac[1], r->mac[2], r->mac[3], r->mac[4], r->mac[5]);
        if (hands_off(NULL, text)) { bad = say(why, n, "A device that Ashwire never touches is behind the port"); break; }
        for (int k = 0; k < cards && !bad; k++)
            if (mac_read(list[k].mac, m) == 0 && !memcmp(m, r->mac, 6)) bad = say(why, n, "This computer itself is behind the port");
        if (!bad && (mac_read(gw.mac, m) == 0 || mac_read(scan->gateway_mac, m) == 0) && !memcmp(m, r->mac, 6)) bad = say(why, n, "The router is behind the port");
        for (int k = 0; k < scan->device_count && !bad; k++) {
            const Device *d = &scan->devices[k];
            char role[120];
            if (mac_read(d->mac, m) != 0 || memcmp(m, r->mac, 6)) continue;
            if (ids_infra_role(d->ip, role, sizeof(role))) bad = say(why, n, "%s%.45s, a %.90s, is behind the port", self ? "" : "", d->ip, role);
            else if (aegis_is_protected(d->ip, d->mac, scan->gateway_ip, scan->local_ip)) bad = say(why, n, "%.45s is behind the port and protected in AEGIS", d->ip);
        }
    }
    free(scan);
    return bad ? 1 : 0;
}

/* One switch. 0: the device is there; 1: it is not; -1: no answer. */
static int place_on(const Switch *s, const uint8_t mac[6], SwitchPlace *p, char *err, size_t n) {
    Rows t = {0};
    SnmpSession *c = NULL;
    Web w;
    int rc = -1, web = 0;
    memset(p, 0, sizeof(*p));
    p->switch_id = s->id;
    snprintf(p->switch_name, sizeof(p->switch_name), "%s", s->name);
    if (s->kind <= SWITCH_SNMP3) {
        if (!(c = snmp_to(s, 0, err, n)) || snmp_rows(s, c, &t, err, n) != 0) goto done;
    } else {
        if (web_open(&w, s, err, n) != 0) goto done;
        web = 1;
        if (s->kind == SWITCH_UNIFI) {
            char path[200], site[100], m[18];
            form_text(s->site[0] ? s->site : "default", site, sizeof(site));
            snprintf(m, sizeof(m), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            snprintf(path, sizeof(path), "/api/s/%s/stat/sta", site);
            AiJsonVal *v = web_json(&w, path, err, n);
            if (!v) goto done;
            const AiJsonVal *all = ai_json_obj_get(v, "data");
            rc = 1;
            for (size_t i = 0; i < ai_json_arr_len(all); i++) {
                const AiJsonVal *d = ai_json_arr_get(all, i);
                const char *is = ai_json_obj_str(d, "mac");
                if (!is || strcasecmp(is, m)) continue;
                rc = 0;
                p->devices = 1;
                if (ai_json_obj_bool(d, "is_wired", 0)) snprintf(p->port, sizeof(p->port), "port %d", ai_json_obj_int(d, "sw_port", 0));
                else snprintf(p->port, sizeof(p->port), "Wi-Fi %.36s", ai_json_obj_str(d, "essid") ? ai_json_obj_str(d, "essid") : "");
                row_add(&t, mac, 0, p->port);
                if (port_guard(&t, &t.r[0], mac, p->refuse, sizeof(p->refuse)) == 0) p->refuse[0] = 0;
            }
            ai_json_free(v);
            goto done;
        }
        if (web_rows(&w, &t, err, n) != 0) goto done;
    }
    const Row *r = row_of(&t, mac);
    if (!r) { rc = 1; goto done; }
    rc = 0;
    p->ifindex = r->at;
    p->devices = row_count(&t, r);
    int uplink, bundle = 0;
    if (c) {
        snmp_text(c, O_NAME, r->at, p->port, sizeof(p->port));
        if (!p->port[0]) snmp_text(c, O_DESCR, r->at, p->port, sizeof(p->port));
        snmp_text(c, O_ALIAS, r->at, p->note, sizeof(p->note));
        const int type = snmp_number(c, O_TYPE, r->at, 0);
        bundle = type != 6 && type != 117 && type != 62 && type != 69;       /* only real Ethernet ports */
        uplink = snmp_uplink(c, r);
    } else {
        snprintf(p->port, sizeof(p->port), "%s", r->port);
        bundle = !strncasecmp(r->port, "lag", 3) || !strncasecmp(r->port, "bond", 4) || !strncasecmp(r->port, "vxlan", 5);
        uplink = web_uplink(&w, r->port);
    }
    if (bundle) say(p->refuse, sizeof(p->refuse), "%.40s is a bundle of ports or no cable port: it leads to more than one device", p->port);
    else if (uplink > 0) say(p->refuse, sizeof(p->refuse), "%.40s leads to another switch, a router or an access point", p->port);
    else if (port_guard(&t, r, mac, p->refuse, sizeof(p->refuse)) == 0) {
        p->refuse[0] = 0;
        if (uplink < 0) say(p->refuse, sizeof(p->refuse), "The switch does not say what %.40s leads to", p->port);
        else if (p->devices > SWITCH_SHARED_MAX) say(p->refuse, sizeof(p->refuse), "%d devices are behind %.40s", p->devices, p->port);
    }
done:
    snmp_close(c);
    if (web) web_close(&w);
    free(t.r);
    return rc;
}

/* ------------------------------------------------------------- the lists */

static void keys(int id, char pub[24], char one[24], char two[24]) {
    snprintf(pub, 24, "switch.%d", id);
    snprintf(one, 24, "switch.%d.s1", id);
    snprintf(two, 24, "switch.%d.s2", id);
}

static int has_ctl(const char *s) { for (; *s; s++) if ((unsigned char)*s < 32 || *s == '|' || *s == 127) return 1; return 0; }

static void store(const Switch *s) {
    char a[24], b[24], c[24], line[380], sealed[380];
    keys(s->id, a, b, c);
    snprintf(line, sizeof(line), "1|%s|%s|%s|%d|%s|%s|%d|%d|%s", k_switch_kind[s->kind], s->name, s->host, s->port, s->user, s->site, s->sha256, s->automatic, s->pin);
    ash_settings_set(a, line);
    if (ash_secret_seal(s->secret, sealed, sizeof(sealed)) == 0) ash_settings_set(b, sealed);
    if (ash_secret_seal(s->secret2, sealed, sizeof(sealed)) == 0) ash_settings_set(c, sealed);
}

static int load(int id, Switch *s) {
    char a[24], b[24], c[24], line[380] = "", sealed[380] = "", *f[10], *p = line;
    memset(s, 0, sizeof(*s));
    keys(id, a, b, c);
    ash_settings_get(a, line, sizeof(line));
    int n = 0;
    while (n < 10 && p) f[n++] = strsep(&p, "|");
    if (n != 10 || strcmp(f[0], "1")) return -1;
    s->kind = SWITCH_KINDS;
    for (int k = 0; k < SWITCH_KINDS; k++) if (!strcmp(f[1], k_switch_kind[k])) s->kind = (SwitchKind)k;
    if (s->kind == SWITCH_KINDS) return -1;
    s->id = id;
    snprintf(s->name, sizeof(s->name), "%s", f[2]);
    snprintf(s->host, sizeof(s->host), "%s", f[3]);
    s->port = atoi(f[4]);
    snprintf(s->user, sizeof(s->user), "%s", f[5]);
    snprintf(s->site, sizeof(s->site), "%s", f[6]);
    s->sha256 = atoi(f[7]);
    s->automatic = atoi(f[8]);
    snprintf(s->pin, sizeof(s->pin), "%s", f[9]);
    ash_settings_get(b, sealed, sizeof(sealed));
    if (ash_secret_unseal(sealed, s->secret, sizeof(s->secret)) != 0) snprintf(s->status, sizeof(s->status), "The stored password cannot be read. Enter it again");
    sealed[0] = 0;
    ash_settings_get(c, sealed, sizeof(sealed));
    if (ash_secret_unseal(sealed, s->secret2, sizeof(s->secret2)) != 0) s->secret2[0] = 0;
    return 0;
}

static int sw_get(int id, Switch *out) {
    int found = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_sw_n && !found; i++) if (g_sw[i].id == id) { *out = g_sw[i]; found = 1; }
    pthread_mutex_unlock(&g_mu);
    return found;
}

int switches_list(Switch *out, int max) {
    pthread_mutex_lock(&g_mu);
    const int n = g_sw_n < max ? g_sw_n : max;
    for (int i = 0; i < n; i++) {
        out[i] = g_sw[i];
        memset(out[i].secret, 0, sizeof(out[i].secret));
        memset(out[i].secret2, 0, sizeof(out[i].secret2));
    }
    pthread_mutex_unlock(&g_mu);
    return n;
}

int switches_save(Switch *s, char *err, size_t n) {
    if ((unsigned)s->kind >= SWITCH_KINDS) return say(err, n, "Choose how to talk to the switch");
    if (!s->host[0] || s->host[strspn(s->host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-_")]) return say(err, n, "The address of the switch is missing or not an address");
    if (has_ctl(s->name) || has_ctl(s->user) || has_ctl(s->site)) return say(err, n, "Names must not have a | or line breaks");
    if (s->port < 0 || s->port > 65535) return say(err, n, "The port is a number up to 65535");
    if (s->pin[0] && (strncmp(s->pin, "sha256//", 8) || strlen(s->pin) != 52)) return say(err, n, "The key of the switch has the form sha256//...");
    if (!s->name[0]) snprintf(s->name, sizeof(s->name), "%.31s", s->host);
    Switch was;
    const int had = s->id && sw_get(s->id, &was);
    if (s->id && !had) return say(err, n, "There is no such switch any more");
    /* A stored password goes only to the address it was entered for. */
    const int moved = had && (strcmp(was.host, s->host) || was.port != s->port || strcmp(was.pin, s->pin));
    if (had && !moved) {
        if (!s->secret[0]) memcpy(s->secret, was.secret, sizeof(s->secret));
        if (!s->secret2[0] && s->kind == was.kind) memcpy(s->secret2, was.secret2, sizeof(s->secret2));
    }
    if (!s->secret[0]) return say(err, n, moved ? "Enter the password again: the address or the key has changed" : s->kind == SWITCH_SNMP2 ? "The community is missing" : "The password is missing");
    if (s->kind != SWITCH_SNMP2 && !s->user[0]) return say(err, n, "The user is missing");
    if (s->kind == SWITCH_SNMP3 && (strlen(s->secret) < 8 || (s->secret2[0] && strlen(s->secret2) < 8))) return say(err, n, "Passwords of SNMP 3 have at least 8 characters");
    pthread_mutex_lock(&g_mu);
    int at = -1;
    for (int i = 0; i < g_sw_n; i++) if (g_sw[i].id == s->id) at = i;
    if (at < 0 && g_sw_n < SWITCHES_MAX) {
        for (s->id = 1; s->id <= SWITCHES_MAX; s->id++) {
            int used = 0;
            for (int i = 0; i < g_sw_n; i++) used |= g_sw[i].id == s->id;
            if (!used) break;
        }
        at = g_sw_n++;
    }
    if (at >= 0) {
        s->looked = 0;
        s->ok = 0;
        s->model[0] = s->status[0] = 0;
        g_sw[at] = *s;
    }
    pthread_mutex_unlock(&g_mu);
    if (at < 0) return say(err, n, "%d switches are the most", SWITCHES_MAX);
    store(s);
    return 0;
}

int switches_remove(int id, char *err, size_t n) {
    char a[24], b[24], c[24];
    int rc = -1;
    pthread_mutex_lock(&g_mu);
    int held = 0;
    for (int i = 0; i < g_cut_n; i++) held += g_cut[i].switch_id == id;
    for (int i = 0; i < g_sw_n && !held && rc; i++)
        if (g_sw[i].id == id) {
            memmove(&g_sw[i], &g_sw[i + 1], (size_t)(g_sw_n - i - 1) * sizeof(*g_sw));
            memset(&g_sw[--g_sw_n], 0, sizeof(*g_sw));
            rc = 0;
        }
    pthread_mutex_unlock(&g_mu);
    if (held) return say(err, n, "%d device%s cut off at this switch. Put %s back first", held, held == 1 ? " is" : "s are", held == 1 ? "it" : "them");
    if (rc) return say(err, n, "There is no such switch any more");
    keys(id, a, b, c);
    ash_settings_set(a, "");
    ash_settings_set(b, "");
    ash_settings_set(c, "");
    return 0;
}

/* ------------------------------------------------------------- a look at the switch */

typedef struct { int at; } FreePort;
static int each_admin(const SnmpVar *v, void *arg) {
    FreePort *f = arg;
    if (v->num == 1) f->at = (int)v->oid.id[v->oid.n - 1];
    return !f->at;
}

int switches_look(int id, char *err, size_t n) {
    Switch s;
    char why[200] = "", model[96] = "";
    int rc = -1, devices = 0;
    if (!sw_get(id, &s)) return say(err, n, "There is no such switch any more");
    Rows t = {0};
    if (s.kind <= SWITCH_SNMP3) {
        SnmpSession *c = snmp_to(&s, 0, why, sizeof(why));
        SnmpVar v;
        if (c && snmp_get(c, "1.3.6.1.2.1.1.1.0", &v) == 0) {
            snprintf(model, sizeof(model), "%.*s", (int)strcspn((char *)v.text, "\r\n"), (char *)v.text);
            FreePort f = {0};
            char oid[80];
            if (snmp_rows(&s, c, &t, why, sizeof(why)) == 0) {
                /* May it be changed? An open port is told to be open. That changes nothing. */
                snmp_walk(c, O_ADMIN, 4096, each_admin, &f);
                snprintf(oid, sizeof(oid), "%s.%d", O_ADMIN, f.at);
                if (!f.at || snmp_set_number(c, oid, SNMP_NUMBER, 1) != 0) say(why, sizeof(why), "Ashwire can read this switch, but not close its ports: %s", f.at ? snmp_error(c) : "it shows none that is open");
                else rc = 0;
            }
        } else if (c) say(why, sizeof(why), "%s", snmp_error(c));
        snmp_close(c);
    } else {
        Web w;
        if (web_open(&w, &s, why, sizeof(why)) == 0) {
            if (s.kind == SWITCH_UNIFI) {
                char path[160], site[100];
                form_text(s.site[0] ? s.site : "default", site, sizeof(site));
                snprintf(path, sizeof(path), "/api/s/%s/stat/sta", site);
                AiJsonVal *v = web_json(&w, path, why, sizeof(why));
                if (v) { rc = 0; devices = (int)ai_json_arr_len(ai_json_obj_get(v, "data")); snprintf(model, sizeof(model), "UniFi Network"); }
                ai_json_free(v);
            } else {
                rc = web_rows(&w, &t, why, sizeof(why));
                AiJsonVal *v = rc ? NULL : web_json(&w, s.kind == SWITCH_ARUBA_CX ? "/system?attributes=platform_name,software_version" : "/rest/system/resource", NULL, 0);
                const char *a = ai_json_obj_str(v, s.kind == SWITCH_ARUBA_CX ? "platform_name" : "board-name"), *b = ai_json_obj_str(v, s.kind == SWITCH_ARUBA_CX ? "software_version" : "version");
                snprintf(model, sizeof(model), "%s %.40s %.30s", s.kind == SWITCH_ARUBA_CX ? "Aruba CX" : "MikroTik", a ? a : "", b ? b : "");
                ai_json_free(v);
            }
            web_close(&w);
        }
        if (rc && !s.pin[0] && strstr(why, "not trusted")) {
            /* Nothing was sent. Which key is it? Another connection, which also sends nothing. */
            char pin[56] = "", url[120], x[160];
            const int v6 = strchr(s.host, ':') != NULL;
            snprintf(url, sizeof(url), "https://%s%s%s:%d/", v6 ? "[" : "", s.host, v6 ? "]" : "", s.port ? s.port : 443);
            const HttpsRequest rq = {.url = url, .pin = "-", .seen_pin = pin, .timeout_ms = 6000};
            char *r = NULL;
            https_send(&rq, &r, x, sizeof(x));
            free(r);
            if (pin[0]) say(why, sizeof(why), "Its certificate is its own, so its key has to be confirmed: %s", pin);
        }
    }
    if (t.n) {
        for (int i = 0; i < t.n; i++) { int again = 0; for (int k = 0; k < i && !again; k++) again = !memcmp(t.r[i].mac, t.r[k].mac, 6); devices += !again; }
    }
    free(t.r);
    if (rc == 0) snprintf(why, sizeof(why), "Ready: %d device%s", devices, devices == 1 ? "" : "s");
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_sw_n; i++)
        if (g_sw[i].id == id) {
            g_sw[i].looked = time(NULL);
            g_sw[i].ok = rc == 0;
            snprintf(g_sw[i].model, sizeof(g_sw[i].model), "%s", model);
            snprintf(g_sw[i].status, sizeof(g_sw[i].status), "%s", why);
        }
    pthread_mutex_unlock(&g_mu);
    return rc == 0 ? 0 : say(err, n, "%s", why);
}

/* ------------------------------------------------------------- find, cut, release */

static int find_locked(const char *mac, int automatic_only, SwitchPlace *out, Switch *on, char *err, size_t n) {
    uint8_t m[6];
    Switch *all = calloc(SWITCHES_MAX, sizeof(*all));
    if (!all) return say(err, n, "Out of memory");
    if (mac_read(mac, m) != 0) { free(all); return say(err, n, "The MAC address of the device is not known"); }
    pthread_mutex_lock(&g_mu);
    const int count = g_sw_n;
    memcpy(all, g_sw, (size_t)count * sizeof(*all));
    pthread_mutex_unlock(&g_mu);
    int found = 0, mute = 0;
    char why[200] = "", first[260] = "";
    for (int i = 0; i < count; i++) {
        SwitchPlace p;
        const int rc = place_on(&all[i], m, &p, why, sizeof(why));
        if (rc < 0 && !mute++) snprintf(first, sizeof(first), "%.31s: %.200s", all[i].name, why);
        if (rc != 0) continue;
        /* Every switch on the way knows the device. Its own port is the one with the fewest behind
         * it that leads to no other switch. */
        const int better = !found || (out->refuse[0] && !p.refuse[0]) || (!out->refuse[0] == !p.refuse[0] && p.devices < out->devices);
        if (better) { *out = p; *on = all[i]; }
        found = 1;
    }
    memset(all, 0, sizeof(*all) * SWITCHES_MAX);
    free(all);
    if (!count) return say(err, n, "No switch is set up. Add it under Sensors, Switches");
    /* A switch that does not answer could be the one it is plugged into. */
    if (!found) return say(err, n, mute ? "%s" : "None of the switches knows this device%s", mute ? first : "");
    if (strstr(out->refuse, "leads to") && mute) say(out->refuse, sizeof(out->refuse), "It is only seen on the way to another switch, and not every switch answers (%.120s)", first);
    if (automatic_only && mute) return say(err, n, "Not every switch answers, so its own port is not certain (%s)", first);
    return 0;
}

int switches_find(const char *ip, const char *mac, SwitchPlace *out, char *err, size_t n) {
    Switch on;
    (void)ip;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_op);
    const int rc = find_locked(mac, 0, out, &on, err, n);
    pthread_mutex_unlock(&g_op);
    return rc;
}

static int cut_at(const char *ip) {
    for (int i = 0; i < g_cut_n; i++) if (!strcmp(g_cut[i].ip, ip)) return i;
    return -1;
}

static void cut_forget(const char *ip) {
    pthread_mutex_lock(&g_mu);
    const int i = cut_at(ip);
    if (i >= 0) {
        g_cut[i] = g_cut[--g_cut_n];
        g_cut_if[i] = g_cut_if[g_cut_n];
    }
    pthread_mutex_unlock(&g_mu);
    storage_state_delete(STATE, ip);
}

static int port_set(const Switch *s, const char *port, int ifindex, const char *mac, int up, char *err, size_t n) {
    int rc = REFUSED;        /* before the order is given nothing can change */
    if (s->kind <= SWITCH_SNMP3) {
        SnmpSession *c = snmp_to(s, 0, err, n);
        if (c) rc = snmp_admin(c, ifindex, up, err, n);
        snmp_close(c);
    } else {
        Web w;
        if (web_open(&w, s, err, n) == 0) { rc = web_admin(&w, port, mac, up, err, n); web_close(&w); }
    }
    return rc;
}

int switches_cut(const char *ip, const char *mac, int shared, int by_aegis, SwitchPlace *out, char *err, size_t n) {
    Switch on;
    memset(out, 0, sizeof(*out));
    if (demo_is_active()) return say(err, n, "Not in the demo network");
    if (!ip || !ip[0]) return say(err, n, "Which device?");
    if (hands_off(ip, mac)) return say(err, n, "%s", HANDS_OFF_WHY);
    pthread_mutex_lock(&g_op);
    int rc = -1;
    if (switches_is_cut(ip)) { say(err, n, "It is cut off at the switch already"); goto done; }
    if (find_locked(mac, by_aegis, out, &on, err, n) != 0) goto done;
    if (out->refuse[0]) { say(err, n, "Not closed: %s", out->refuse); goto done; }
    if (by_aegis && !on.automatic) { say(err, n, "AEGIS may not close ports on %s", on.name); goto done; }
    if (out->devices > 1 && (by_aegis || !shared)) { say(err, n, "Not closed: %d devices are behind %s", out->devices, out->port); goto done; }
    /* Written down before it happens: if Ashwire stops in between, the port is not forgotten. */
    char val[300];
    snprintf(val, sizeof(val), "%d|%d|%d|%s|%s", on.id, out->ifindex, by_aegis, mac, out->port);
    pthread_mutex_lock(&g_mu);
    const int room = g_cut_n < CUTS_MAX;
    if (room) {
        SwitchCut *c = &g_cut[g_cut_n];
        memset(c, 0, sizeof(*c));
        snprintf(c->ip, sizeof(c->ip), "%s", ip);
        snprintf(c->mac, sizeof(c->mac), "%s", mac);
        snprintf(c->port, sizeof(c->port), "%s", out->port);
        snprintf(c->switch_name, sizeof(c->switch_name), "%s", on.name);
        c->switch_id = on.id;
        c->by_aegis = by_aegis;
        c->at = time(NULL);
        g_cut_if[g_cut_n++] = out->ifindex;
    }
    pthread_mutex_unlock(&g_mu);
    if (!room) { say(err, n, "%d closed ports are the most", CUTS_MAX); goto done; }
    storage_state_put(STATE, ip, val);
    rc = port_set(&on, out->port, out->ifindex, mac, 0, err, n);
    if (rc == REFUSED) { rc = -1; cut_forget(ip); }
    else if (rc != 0) {
        /* Perhaps the order arrived and only the answer did not. Open again, then forget. */
        char x[200];
        if (port_set(&on, out->port, out->ifindex, mac, 1, x, sizeof(x)) == 0) cut_forget(ip);
        else if (err && n) {
            char said[200];
            snprintf(said, sizeof(said), "%.190s", err);
            say(err, n, "%s. Whether %s is closed is not known, so it stays on the list", said, out->port);
        }
    } else out->closed = 1;
done:
    memset(&on, 0, sizeof(on));
    pthread_mutex_unlock(&g_op);
    return rc;
}

int switches_release(const char *ip, char *err, size_t n) {
    SwitchCut c;
    Switch s;
    int at = 0;
    pthread_mutex_lock(&g_op);
    pthread_mutex_lock(&g_mu);
    const int i = cut_at(ip);
    if (i >= 0) { c = g_cut[i]; at = g_cut_if[i]; }
    pthread_mutex_unlock(&g_mu);
    int rc = -1;
    if (i < 0) say(err, n, "It is not cut off at a switch");
    else if (!sw_get(c.switch_id, &s)) say(err, n, "The switch is no longer set up");
    else if ((rc = port_set(&s, c.port, at, c.mac, 1, err, n)) == 0) cut_forget(ip);
    pthread_mutex_unlock(&g_op);
    return rc;
}

int switches_is_cut(const char *ip) {
    pthread_mutex_lock(&g_mu);
    const int i = ip ? cut_at(ip) : -1;
    pthread_mutex_unlock(&g_mu);
    return i >= 0;
}

int switches_cuts(SwitchCut *out, int max) {
    pthread_mutex_lock(&g_mu);
    const int n = g_cut_n < max ? g_cut_n : max;
    memcpy(out, g_cut, (size_t)n * sizeof(*out));
    pthread_mutex_unlock(&g_mu);
    return n;
}

int switches_automatic(void) {
    int any = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_sw_n; i++) any |= g_sw[i].automatic;
    pthread_mutex_unlock(&g_mu);
    return any;
}

/* ------------------------------------------------------------- for AEGIS */

typedef struct { char ip[MAX_IP_LEN], mac[MAX_MAC_LEN]; int cut; } Job;
static Job             g_job[64];
static int             g_job_n, g_job_run, g_job_live;
static pthread_t       g_job_thread;
static pthread_cond_t  g_job_more = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t g_job_mu = PTHREAD_MUTEX_INITIALIZER;

/* What a person closed stays closed. */
static int by_aegis(const char *ip) {
    pthread_mutex_lock(&g_mu);
    const int i = cut_at(ip), yes = i >= 0 && g_cut[i].by_aegis;
    pthread_mutex_unlock(&g_mu);
    return yes;
}

static void *job_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_job_mu);
    while (g_job_run) {
        if (!g_job_n) { pthread_cond_wait(&g_job_more, &g_job_mu); continue; }
        const Job j = g_job[0];
        memmove(g_job, g_job + 1, (size_t)--g_job_n * sizeof(*g_job));
        pthread_mutex_unlock(&g_job_mu);
        char err[260] = "", text[400];
        SwitchPlace p;
        if (j.cut) {
            if (switches_cut(j.ip, j.mac, 0, 1, &p, err, sizeof(err)) == 0) {
                snprintf(text, sizeof(text), "AEGIS closed %.47s on %.31s", p.port, p.switch_name);
                notifier_emit(NOTIF_EVT_AEGIS, "HIGH", "A switch port was closed", j.ip, j.mac, text);
            } else notifier_emit(NOTIF_EVT_AEGIS, "HIGH", "A device could not be cut off", j.ip, j.mac, err);
        } else if (by_aegis(j.ip) && switches_release(j.ip, err, sizeof(err)) != 0)
            notifier_emit(NOTIF_EVT_AEGIS, "HIGH", "A switch port is still closed", j.ip, "", err);
        pthread_mutex_lock(&g_job_mu);
    }
    pthread_mutex_unlock(&g_job_mu);
    return NULL;
}

static void later(const char *ip, const char *mac, int cut) {
    pthread_mutex_lock(&g_job_mu);
    if (!g_job_live) { g_job_run = 1; g_job_live = pthread_create(&g_job_thread, NULL, job_main, NULL) == 0; }
    if (g_job_live && g_job_n < 64) {
        Job *j = &g_job[g_job_n++];
        snprintf(j->ip, sizeof(j->ip), "%s", ip);
        snprintf(j->mac, sizeof(j->mac), "%s", mac);
        j->cut = cut;
        pthread_cond_signal(&g_job_more);
    }
    pthread_mutex_unlock(&g_job_mu);
}
void switches_cut_later(const char *ip, const char *mac) { later(ip, mac ? mac : "", 1); }
/* Also if nothing is closed yet: the order to close may still wait in front of this one. */
void switches_release_later(const char *ip) { if (switches_automatic() || by_aegis(ip)) later(ip, "", 0); }

void switches_init(void) {
    if (demo_is_active()) return;
    pthread_mutex_lock(&g_mu);
    g_sw_n = g_cut_n = 0;
    for (int id = 1; id <= SWITCHES_MAX; id++) if (load(id, &g_sw[g_sw_n]) == 0) g_sw_n++;
    StorageState *st = calloc(CUTS_MAX, sizeof(*st));
    const int n = st ? storage_state_load(STATE, NULL, st, CUTS_MAX) : 0;
    for (int i = 0; i < n; i++) {
        SwitchCut *c = &g_cut[g_cut_n];
        memset(c, 0, sizeof(*c));
        int at = 0;
        if (sscanf(st[i].val, "%d|%d|%d|%17[^|]|%47[^\n]", &c->switch_id, &at, &c->by_aegis, c->mac, c->port) != 5) continue;
        snprintf(c->ip, sizeof(c->ip), "%.45s", st[i].key);
        c->at = (time_t)st[i].created_at;
        for (int k = 0; k < g_sw_n; k++) if (g_sw[k].id == c->switch_id) snprintf(c->switch_name, sizeof(c->switch_name), "%s", g_sw[k].name);
        g_cut_if[g_cut_n++] = at;
    }
    free(st);
    pthread_mutex_unlock(&g_mu);
}

void switches_cleanup(void) {
    pthread_mutex_lock(&g_job_mu);
    const int live = g_job_live;
    g_job_run = g_job_live = 0;
    pthread_cond_broadcast(&g_job_more);
    pthread_mutex_unlock(&g_job_mu);
    if (live) pthread_join(g_job_thread, NULL);
    pthread_mutex_lock(&g_mu);
    memset(g_sw, 0, sizeof(g_sw));
    g_sw_n = g_cut_n = 0;
    pthread_mutex_unlock(&g_mu);
}
