/*
 * log_import.c — see log_import.h
 */
#include "log_import.h"
#include "ai_json.h"
#include "app_config.h"
#include "behavior.h"
#include "demo.h"
#include "platform.h"
#include "slot_index.h"
#include "storage.h"
#include "telemetry_log.h"
#include "warden.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIND        "log_source"        /* in storage_state */
#define LINE_MAX_   (256 * 1024)        /* with the packet in it, an entry can be long */
#define ROUND_MAX   (8 * 1024 * 1024)   /* read per file and second */
#define OLD_SEC     3600                /* older entries are history */
#define REPEAT_SEC  600
#define SEEN        4096
#define COLUMNS     64

typedef struct {
    int      fd;                        /* -1 = not open */
    ino_t    ino;
    off_t    at;
    char    *buf;
    int      n, skip;                   /* skip: the rest of a line that is too long */
    char     column[COLUMNS][32];       /* Zeek without JSON: names of its columns */
    int      columns;
} Tail;

typedef struct {
    LogSource s;
    int       used;
    Tail      t[2];                     /* Zeek: notice.log, conn.log */
    off_t     saved[2];
} Source;

static Source          g_src[LOG_IMPORT_MAX];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_t       g_thread;
static _Atomic int     g_run;

/* The same finding about the same two: once in ten minutes. */
typedef struct { uint64_t key; time_t at; } Seen;
static Seen g_seen[SEEN];

static int repeated(const char *what, const char *src, const char *dst, time_t now) {
    const uint64_t k = ((uint64_t)slotidx_hash_str(what) << 32 | slotidx_hash_str(src)) ^ ((uint64_t)slotidx_hash_str(dst) * 0x9E3779B97F4A7C15ull);
    Seen *old = NULL;
    for (int i = 0; i < 8; i++) {
        Seen *s = &g_seen[(k + (uint64_t)i) % SEEN];
        if (s->key == k && now - s->at < REPEAT_SEC) return 1;
        if (!old || s->at < old->at) old = s;
    }
    *old = (Seen){k, now};
    return 0;
}

static int is_ip(const char *s) { unsigned char b[16]; return s && (inet_pton(AF_INET, s, b) == 1 || inet_pton(AF_INET6, s, b) == 1); }

/* -------------------------------------------------------------------- an entry */

typedef struct {
    const char *src, *dst;
    int         sport, dport, proto;
    double      ts, pkts, bytes;        /* ts 0 = unknown */
} Who;

static void say_alert(Source *s, const Who *w, const char *sig, const char *sev, int conf, const char *desc, const char *tactic, const char *technique) {
    const time_t now = time(NULL);
    s->s.last = now;
    if (w->ts > 0 && now - w->ts > OLD_SEC) return;
    if (!is_ip(w->src) || (w->dst && w->dst[0] && !is_ip(w->dst))) { s->s.broken++; return; }
    if (repeated(sig, w->src, w->dst ? w->dst : "", now)) { s->s.repeats++; return; }
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "%s", sig);
    for (char *c = a.sig_name; *c; c++) if ((unsigned char)*c < 32) *c = ' ';
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", w->src);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", w->dst && w->dst[0] ? w->dst : "0.0.0.0");
    a.src_port = (uint16_t)w->sport;
    a.dst_port = (uint16_t)w->dport;
    snprintf(a.severity, sizeof(a.severity), "%s", sev);
    const AshSeverity v = ash_sev_parse(sev);
    a.score = v == ASH_SEV_CRITICAL ? 0.95 : v == ASH_SEV_HIGH ? 0.85 : v == ASH_SEV_MEDIUM ? 0.6 : 0.3;
    a.confidence = (uint8_t)conf;
    snprintf(a.description, sizeof(a.description), "%s", desc);
    for (char *c = a.description; *c; c++) if ((unsigned char)*c < 32) *c = ' ';
    if (technique && technique[0]) {
        snprintf(a.mitre_id, sizeof(a.mitre_id), "%s", technique);
        snprintf(a.mitre_tactic, sizeof(a.mitre_tactic), "%s", tactic ? tactic : "");
        for (char *c = a.mitre_tactic; *c; c++) if (*c == '_') *c = ' ';
    }
    snprintf(a.sensor_id, sizeof(a.sensor_id), "%s:%.20s", s->s.kind == LOG_ZEEK ? "zeek" : "suricata", s->s.name);
    if (ids_ingest_remote_alert(&a) >= 0) s->s.alerts++;
}

static void say_flow(Source *s, const Who *w) {
    s->s.last = time(NULL);
    if (!is_ip(w->src) || !is_ip(w->dst)) { s->s.broken++; return; }
    if (w->ts > 0 && s->s.last - w->ts > OLD_SEC) return;
    const uint64_t pkts = w->pkts >= 1 ? (uint64_t)w->pkts : 1, bytes = w->bytes > 0 ? (uint64_t)w->bytes : 0;
    const uint8_t dir = ids_classify_direction_str(w->src, w->dst);
    char id[32];
    snprintf(id, sizeof(id), "%s:%.20s", s->s.kind == LOG_ZEEK ? "zeek" : "suricata", s->s.name);
    ids_ingest_remote_flow(id, w->src, w->dst, (uint16_t)w->sport, (uint16_t)w->dport, (uint8_t)w->proto, pkts, bytes);
    telemetry_record_flow(w->src, (uint16_t)w->sport, w->dst, (uint16_t)w->dport, (uint8_t)w->proto, dir, pkts, bytes, id, "", 0, "", "", 0);
    behavior_observe_flow(w->src, w->dst, (uint16_t)w->dport, (uint8_t)w->proto, dir, bytes, "", NULL);
    s->s.connections++;
}

static int proto_of(const char *p) { return !p ? 0 : !strcasecmp(p, "tcp") ? 6 : !strcasecmp(p, "udp") ? 17 : !strncasecmp(p, "icmp", 4) ? 1 : !strncasecmp(p, "ipv6-icmp", 9) ? 58 : 0; }

/* "2027-01-01T12:00:00.123456+0300", also with Z */
static double time_of(const char *t) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    const char *e = t ? strptime(t, "%Y-%m-%dT%H:%M:%S", &tm) : NULL;
    if (!e) return 0;
    if (*e == '.') for (e++; isdigit((unsigned char)*e); e++) ;
    int h = 0, m = 0;
    if ((*e == '+' || *e == '-') && sscanf(e + 1, "%2d%*[:]%2d", &h, &m) < 2) sscanf(e + 1, "%2d%2d", &h, &m);
    return (double)(timegm(&tm) - (*e == '-' ? -1 : 1) * (h * 3600 + m * 60));
}

static double num(const AiJsonVal *o, const char *key) {
    const AiJsonVal *v = ai_json_obj_get(o, key);
    return v && v->type == AI_JSON_NUMBER && isfinite(v->u.num) ? v->u.num : 0;
}
/* A number that has to fit */
static int whole(const AiJsonVal *o, const char *key, int max) { const double d = num(o, key); return d >= 0 && d <= max ? (int)d : 0; }
static const char *first(const AiJsonVal *o, const char *key) {
    const AiJsonVal *v = ai_json_obj_get(o, key);
    return ai_json_arr_len(v) ? ai_json_as_str(ai_json_arr_get(v, 0)) : ai_json_as_str(v);
}

/* ------------------------------------------------------------------- Suricata */

static void suricata_line(Source *s, const char *line) {
    /* Most lines are of no interest. Parsing each costs more than all the rest. */
    const int alert = strstr(line, "\"event_type\":\"alert\"") != NULL;
    if (!alert && !(s->s.flows && strstr(line, "\"event_type\":\"flow\""))) return;
    AiJsonVal *j = ai_json_parse(line);
    if (!j) { s->s.broken++; return; }
    Who w = {.src = ai_json_obj_str(j, "src_ip"), .dst = ai_json_obj_str(j, "dest_ip"), .sport = whole(j, "src_port", 65535), .dport = whole(j, "dest_port", 65535),
             .proto = proto_of(ai_json_obj_str(j, "proto")), .ts = time_of(ai_json_obj_str(j, "timestamp"))};
    const char *type = ai_json_obj_str(j, "event_type");
    const AiJsonVal *a = ai_json_obj_get(j, "alert"), *f = ai_json_obj_get(j, "flow");
    if (type && !strcmp(type, "alert") && a) {
        const char *sig = ai_json_obj_str(a, "signature"), *cat = ai_json_obj_str(a, "category"), *act = ai_json_obj_str(a, "action");
        const AiJsonVal *meta = ai_json_obj_get(a, "metadata"), *from = ai_json_obj_get(a, "source"), *to = ai_json_obj_get(a, "target");
        /* The rule says who attacks whom: the packet that gave it away may be the answer. */
        if (from && to && is_ip(ai_json_obj_str(from, "ip")) && is_ip(ai_json_obj_str(to, "ip")) && w.src && strcmp(ai_json_obj_str(from, "ip"), w.src)) {
            const Who x = w;
            w.src = ai_json_obj_str(from, "ip"); w.dst = ai_json_obj_str(to, "ip");
            w.sport = x.dport; w.dport = x.sport;
        }
        const int level = whole(a, "severity", 255), sid = whole(a, "signature_id", 0x7fffffff);
        const char *sure = first(meta, "confidence");
        const int conf = !sure ? 60 : !strcasecmp(sure, "High") ? 80 : !strcasecmp(sure, "Low") ? 35 : 60;
        char desc[128];
        snprintf(desc, sizeof(desc), "%.70s (Suricata rule %d%s)", cat && cat[0] ? cat : "no category", sid, act && !strcmp(act, "blocked") ? ", blocked there" : "");
        if (sig && sig[0]) say_alert(s, &w, sig, level == 1 ? "HIGH" : level == 2 ? "MEDIUM" : "LOW", conf, desc, first(meta, "mitre_tactic_name"), first(meta, "mitre_technique_id"));
        else s->s.broken++;
    } else if (type && !strcmp(type, "flow") && f && s->s.flows) {
        w.pkts = num(f, "pkts_toserver") + num(f, "pkts_toclient");
        w.bytes = num(f, "bytes_toserver") + num(f, "bytes_toclient");
        say_flow(s, &w);
    }
    ai_json_free(j);
}

/* ----------------------------------------------------------------------- Zeek */

/* Zeek gives no severity. These are worth more or less than a look. */
static const struct { const char *note, *sev; } k_notes[] = {
    {"SSH::Password_Guessing", "HIGH"}, {"SSH::Login_By_Password_Guesser", "CRITICAL"}, {"FTP::Bruteforcing", "HIGH"}, {"HTTP::SQL_Injection_Attacker", "HIGH"},
    {"HTTP::SQL_Injection_Victim", "HIGH"}, {"Intel::Notice", "HIGH"}, {"TeamCymruMalwareHashRegistry::Match", "HIGH"}, {"Heartbleed::SSL_Heartbeat_Attack_Success", "CRITICAL"},
    {"Heartbleed::SSL_Heartbeat_Attack", "HIGH"}, {"Scan::", "MEDIUM"}, {"SSL::", "LOW"}, {"Traceroute::", "LOW"}, {"Software::", "LOW"}, {"SSH::Interesting_Hostname_Login", "MEDIUM"}};
/* About Zeek itself, not about the network */
static const char *const k_own[] = {"CaptureLoss::", "PacketFilter::", "Weird::", "Stats::", "Notice::Tally", "Profiling::"};

static void zeek_notice(Source *s, const Who *w, const char *note, const char *msg) {
    if (!note || !note[0]) { s->s.broken++; return; }
    for (unsigned i = 0; i < sizeof(k_own) / sizeof(*k_own); i++) if (!strncmp(note, k_own[i], strlen(k_own[i]))) return;
    const char *sev = "MEDIUM";
    for (unsigned i = 0; i < sizeof(k_notes) / sizeof(*k_notes); i++) if (!strncmp(note, k_notes[i].note, strlen(k_notes[i].note))) { sev = k_notes[i].sev; break; }
    char name[64], desc[128];
    const char *short_ = strstr(note, "::");
    snprintf(name, sizeof(name), "%.50s (Zeek)", short_ ? short_ + 2 : note);
    for (char *c = name; *c; c++) if (*c == '_') *c = ' ';
    snprintf(desc, sizeof(desc), "%.90s (%.32s)", msg && msg[0] ? msg : "no text", note);
    say_alert(s, w, name, sev, 65, desc, NULL, NULL);
}

static int column(const Tail *t, char **cell, int n, const char *name, const char **out) {
    for (int i = 0; i < t->columns && i < n; i++)
        if (!strcmp(t->column[i], name)) { *out = !strcmp(cell[i], "-") || !strcmp(cell[i], "(empty)") ? NULL : cell[i]; return *out != NULL; }
    *out = NULL;
    return 0;
}

static void zeek_columns(Tail *t, char *names) {
    char *save = NULL;
    t->columns = 0;
    for (char *c = strtok_r(names, "\t\r\n", &save); c && t->columns < COLUMNS; c = strtok_r(NULL, "\t\r\n", &save)) snprintf(t->column[t->columns++], sizeof(t->column[0]), "%s", c);
}

static void zeek_line(Source *s, Tail *t, int conn, char *line) {
    Who w = {0};
    if (line[0] == '#') {
        if (!strncmp(line, "#fields\t", 8)) zeek_columns(t, line + 8);
        return;
    }
    const char *note = NULL, *msg = NULL, *v;
    AiJsonVal *j = NULL;
    if (line[0] == '{') {
        if (!(j = ai_json_parse(line))) { s->s.broken++; return; }
        const AiJsonVal *ts = ai_json_obj_get(j, "ts");
        w.ts = ts && ts->type == AI_JSON_NUMBER ? num(j, "ts") : time_of(ai_json_as_str(ts));
        w.src = ai_json_obj_str(j, conn ? "id.orig_h" : "src");
        w.dst = ai_json_obj_str(j, conn ? "id.resp_h" : "dst");
        if (!w.src) w.src = ai_json_obj_str(j, "id.orig_h");
        if (!w.dst) w.dst = ai_json_obj_str(j, "id.resp_h");
        w.sport = whole(j, "id.orig_p", 65535);
        w.dport = whole(j, "id.resp_p", 65535);
        if (!w.dport) w.dport = whole(j, "p", 65535);
        w.proto = proto_of(ai_json_obj_str(j, "proto"));
        w.pkts = num(j, "orig_pkts") + num(j, "resp_pkts");
        w.bytes = num(j, "orig_bytes") + num(j, "resp_bytes");
        note = ai_json_obj_str(j, "note");
        msg = ai_json_obj_str(j, "msg");
    } else {
        char *cell[COLUMNS];
        int n = 0;
        for (char *c = line; c && n < COLUMNS; n++) { cell[n] = c; if ((c = strchr(c, '\t'))) *c++ = 0; }
        if (!t->columns || n < t->columns) { s->s.broken++; return; }
        if (column(t, cell, n, "ts", &v)) w.ts = isdigit((unsigned char)v[0]) && !strchr(v, 'T') ? atof(v) : time_of(v);
        if (!conn) { column(t, cell, n, "src", &w.src); column(t, cell, n, "dst", &w.dst); }
        if (!w.src) column(t, cell, n, "id.orig_h", &w.src);
        if (!w.dst) column(t, cell, n, "id.resp_h", &w.dst);
        if (column(t, cell, n, "id.orig_p", &v)) w.sport = atoi(v);
        if (column(t, cell, n, "id.resp_p", &v) || column(t, cell, n, "p", &v)) w.dport = atoi(v);
        if (column(t, cell, n, "proto", &v)) w.proto = proto_of(v);
        if (column(t, cell, n, "orig_pkts", &v)) w.pkts += atof(v);
        if (column(t, cell, n, "resp_pkts", &v)) w.pkts += atof(v);
        if (column(t, cell, n, "orig_bytes", &v)) w.bytes += atof(v);
        if (column(t, cell, n, "resp_bytes", &v)) w.bytes += atof(v);
        column(t, cell, n, "note", &note);
        column(t, cell, n, "msg", &msg);
    }
    if (conn) say_flow(s, &w);
    else zeek_notice(s, &w, note, msg);
    ai_json_free(j);
}

/* ------------------------------------------------------------------- following */

static void tail_close(Tail *t) {
    if (t->fd >= 0) close(t->fd);
    t->fd = -1;
    t->n = t->skip = 0;
}

static int tail_open(Source *s, Tail *t, const char *path, int at_end) {
    struct stat st;
    /* O_NONBLOCK: a pipe under this name must not stop us */
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        const int e = errno;
        if (fd >= 0) { close(fd); snprintf(s->s.status, sizeof(s->s.status), "This is not a file: %.120s", path); }
        else if (e == EACCES) snprintf(s->s.status, sizeof(s->s.status), "Ashwire may not read %.120s", path);
        else snprintf(s->s.status, sizeof(s->s.status), "%s: %.120s", e == ENOENT ? "There is no such file yet" : strerror(e), path);
        return -1;
    }
    if (!t->buf && !(t->buf = malloc(LINE_MAX_ + 1))) { close(fd); return -1; }
    const int same = t->ino == st.st_ino && t->at <= st.st_size && t->at > 0;
    t->fd = fd;
    t->ino = st.st_ino;
    if (!same) t->at = at_end ? st.st_size : 0;
    t->n = t->skip = 0;
    if (t->at > 0) {            /* the names of the columns stand at the beginning */
        char head[4096];
        const ssize_t n = pread(fd, head, sizeof(head) - 1, 0);
        head[n > 0 ? n : 0] = 0;
        char *f = strstr(head, "#fields\t"), *e = f ? strchr(f, '\n') : NULL;
        if (e) { *e = 0; zeek_columns(t, f + 8); }
    }
    return 0;
}

static void tail_read(Source *s, Tail *t, int conn) {
    for (long total = 0; total < ROUND_MAX;) {
        const ssize_t n = pread(t->fd, t->buf + t->n, (size_t)(LINE_MAX_ - t->n), t->at);
        if (n <= 0) return;
        t->at += n;
        total += n;
        t->n += (int)n;
        char *p = t->buf, *end = t->buf + t->n, *nl;
        while ((nl = memchr(p, '\n', (size_t)(end - p)))) {
            *nl = 0;
            if (nl > p && nl[-1] == '\r') nl[-1] = 0;
            if (t->skip) t->skip = 0;
            else if (*p) {
                s->s.lines++;
                if (s->s.kind == LOG_ZEEK) zeek_line(s, t, conn, p); else suricata_line(s, p);
            }
            p = nl + 1;
        }
        t->n = (int)(end - p);
        if (t->n == LINE_MAX_) { t->n = 0; t->skip = 1; s->s.broken++; }
        else if (t->n) memmove(t->buf, p, (size_t)t->n);
    }
}

static void tail_follow(Source *s, int which) {
    Tail *t = &s->t[which];
    char path[240];
    if (s->s.kind == LOG_ZEEK) snprintf(path, sizeof(path), "%s/%s", s->s.path, which ? "conn.log" : "notice.log");
    else snprintf(path, sizeof(path), "%s", s->s.path);
    if (t->fd < 0 && tail_open(s, t, path, 0) != 0) {
        /* Zeek makes notice.log with its first notice. */
        s->s.ok = s->s.kind == LOG_ZEEK && access(s->s.path, R_OK | X_OK) == 0 && access(path, F_OK) != 0;
        if (s->s.ok) snprintf(s->s.status, sizeof(s->s.status), "Waits for the first entry");
        return;
    }
    s->s.ok = 1;
    s->s.status[0] = 0;
    struct stat here, there;
    if (fstat(t->fd, &here) == 0 && here.st_size < t->at) { t->at = 0; t->n = 0; }      /* emptied in place */
    tail_read(s, t, which);
    /* Another file under this name: the old one is read to its end, so it can go. */
    if (stat(path, &there) == 0 && there.st_ino != t->ino && fstat(t->fd, &here) == 0 && t->at >= here.st_size) {
        tail_close(t);
        t->ino = 0;
        t->at = 0;
        if (tail_open(s, t, path, 0) == 0) tail_read(s, t, which);
        else s->s.ok = 0;
    }
}

static void save(Source *s) {
    char v[256];
    if (demo_is_active() || !storage_is_ready()) return;
    snprintf(v, sizeof(v), "%d\t%d\t%llu\t%lld\t%llu\t%lld\t%s", (int)s->s.kind, s->s.flows, (unsigned long long)s->t[0].ino, (long long)(s->t[0].at - s->t[0].n),
             (unsigned long long)s->t[1].ino, (long long)(s->t[1].at - s->t[1].n), s->s.name);
    storage_state_put(KIND, s->s.path, v);
    for (int i = 0; i < 2; i++) s->saved[i] = s->t[i].at;
}

void log_import_poll(void) {
    static int round;
    pthread_mutex_lock(&g_mu);
    round++;
    for (int i = 0; i < LOG_IMPORT_MAX; i++) {
        Source *s = &g_src[i];
        if (!s->used) continue;
        tail_follow(s, 0);
        if (s->s.kind == LOG_ZEEK && s->s.flows) { const int ok = s->s.ok; char was[160]; snprintf(was, sizeof(was), "%s", s->s.status); tail_follow(s, 1); if (!ok || was[0]) { s->s.ok = ok; snprintf(s->s.status, sizeof(s->s.status), "%s", was); } }
        if (round % 10 == 0 && (s->saved[0] != s->t[0].at || s->saved[1] != s->t[1].at)) save(s);
    }
    pthread_mutex_unlock(&g_mu);
}

static void *reader(void *arg) {
    (void)arg;
    while (g_run) {
        log_import_poll();
        for (int i = 0; i < 10 && g_run; i++) platform_sleep_ms(100);
    }
    return NULL;
}

static Source *find(const char *path) {
    for (int i = 0; i < LOG_IMPORT_MAX; i++) if (g_src[i].used && !strcmp(g_src[i].s.path, path)) return &g_src[i];
    return NULL;
}

static Source *place(LogKind kind, const char *name, const char *path, int flows) {
    Source *s = find(path);
    for (int i = 0; i < LOG_IMPORT_MAX && !s; i++) if (!g_src[i].used) { s = &g_src[i]; memset(s, 0, sizeof(*s)); s->t[0].fd = s->t[1].fd = -1; }
    if (!s) return NULL;
    s->used = 1;
    s->s.kind = kind;
    s->s.flows = flows;
    snprintf(s->s.name, sizeof(s->s.name), "%s", name);
    snprintf(s->s.path, sizeof(s->s.path), "%s", path);
    return s;
}

static void clear(Source *s) {
    for (int i = 0; i < 2; i++) { tail_close(&s->t[i]); free(s->t[i].buf); }
    memset(s, 0, sizeof(*s));
    s->t[0].fd = s->t[1].fd = -1;
}

int log_import_add(LogKind kind, const char *name, const char *path, int flows, char *err, size_t err_sz) {
#define NO(why) do { snprintf(err, err_sz, "%s", why); return -1; } while (0)
    char p[200], n[32], test[240];
    if (!path || path[0] != '/' || strlen(path) >= sizeof(p) - 12 || strpbrk(path, "\t\r\n") || strstr(path, "/../")) NO("Give the whole path, beginning with /");
    snprintf(p, sizeof(p), "%s", path);
    for (size_t l = strlen(p); l > 1 && p[l - 1] == '/'; ) p[--l] = 0;
    struct stat st;
    if (kind == LOG_ZEEK && stat(p, &st) == 0 && S_ISREG(st.st_mode)) { char *cut = strrchr(p, '/'); if (cut > p) *cut = 0; }      /* notice.log itself was given */
    snprintf(n, sizeof(n), "%s", name && name[0] ? name : kind == LOG_ZEEK ? "zeek" : "suricata");
    for (char *c = n; *c; c++) if (*c == '\t' || (unsigned char)*c < 32) *c = ' ';
    if (kind == LOG_ZEEK && (stat(p, &st) != 0 || !S_ISDIR(st.st_mode))) NO(errno == EACCES ? "Ashwire may not read this folder" : "There is no such folder");
    if (kind == LOG_SURICATA) {
        const int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        const int e = errno, file = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
        if (fd >= 0) close(fd);
        if (!file) NO(fd >= 0 ? "This is not a file" : e == EACCES ? "Ashwire may not read this file" : "There is no such file");
    }
    pthread_mutex_lock(&g_mu);
    const int had = find(p) != NULL;
    Source *s = place(kind, n, p, flows);
    if (s && !had)
        for (int i = 0; i < (kind == LOG_ZEEK ? 2 : 1); i++) {      /* from now on */
            snprintf(test, sizeof(test), kind == LOG_ZEEK ? "%s/%s" : "%s", p, i ? "conn.log" : "notice.log");
            tail_open(s, &s->t[i], test, 1);
        }
    if (s) { s->s.ok = 1; s->s.status[0] = 0; save(s); }
    pthread_mutex_unlock(&g_mu);
    if (!s) NO("Eight sources are the most");
    return 0;
#undef NO
}

int log_import_remove(const char *path) {
    pthread_mutex_lock(&g_mu);
    Source *s = path ? find(path) : NULL;
    if (s) { clear(s); storage_state_delete(KIND, path); }
    pthread_mutex_unlock(&g_mu);
    return s != NULL;
}

int log_import_list(LogSource *out, int max) {
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < LOG_IMPORT_MAX && n < max; i++) if (g_src[i].used) out[n++] = g_src[i].s;
    pthread_mutex_unlock(&g_mu);
    return n;
}

void log_import_init(void) {
    pthread_mutex_lock(&g_mu);
    if (!g_run) {
        for (int i = 0; i < LOG_IMPORT_MAX; i++) if (!g_src[i].used) g_src[i].t[0].fd = g_src[i].t[1].fd = -1;
        StorageState *st = demo_is_active() ? NULL : calloc(LOG_IMPORT_MAX, sizeof(*st));
        const int n = st ? storage_state_load(KIND, NULL, st, LOG_IMPORT_MAX) : 0;
        for (int i = 0; i < n; i++) {
            int kind, flows, at = 0;
            unsigned long long ino[2];
            long long off[2];
            if (sscanf(st[i].val, "%d\t%d\t%llu\t%lld\t%llu\t%lld\t%n", &kind, &flows, &ino[0], &off[0], &ino[1], &off[1], &at) < 6 || !at) continue;
            Source *s = place(kind ? LOG_ZEEK : LOG_SURICATA, st[i].val + at, st[i].key, flows);
            for (int k = 0; s && k < 2; k++) { s->t[k].ino = (ino_t)ino[k]; s->t[k].at = (off_t)off[k]; }
        }
        free(st);
        g_run = 1;
        if (pthread_create(&g_thread, NULL, reader, NULL) != 0) g_run = 0;
    }
    pthread_mutex_unlock(&g_mu);
}

void log_import_cleanup(void) {
    if (g_run) { g_run = 0; pthread_join(g_thread, NULL); }
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < LOG_IMPORT_MAX; i++) if (g_src[i].used) { save(&g_src[i]); clear(&g_src[i]); }
    pthread_mutex_unlock(&g_mu);
}
