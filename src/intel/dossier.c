/*
 * dossier.c — DOSSIER Cihaz 360 Derece Risk Profili & Tek Tik Rapor Motoru
 *
 * Tum Ashwire motorlarini birlestirir:
 *  - arp_scanner, arp_block, WARDEN (IDS + Incident), SONAR (Port + CVE),
 *    ARBITER (Kural + Gozlem + Olaylar + Rate Limit), AEGIS (SOAR), ATLAS (Canli Hiz)
 *  - Kalici cihaz analist notlari (~/.config/ashwire/dossier_notes.conf)
 *  - Kendi icinde tam HTML (SVG grafik + yazdirilabilir PDF temasi + JS filtre),
 *    Markdown (.md) ve yapisal JSON (.json) tek tik rapor uretimi.
 */
#include "slot_index.h"
#include "dossier.h"
#include "device_risk.h"
#include "storage.h"
#include "app_config.h"
#include "demo.h"
#include "arp_block.h"
#include "atlas.h"
#include "threat_intel.h"
#include "behavior.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "arbiter_backend.h"
#include "probe_client.h"
#include "warden_sig.h"
#include "audit_probe.h"
#include "flight_rec.h"
#include "scope_manager.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <math.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ===== Kalici Analist Notlari Durumu ===== */
static platform_mutex_t g_dos_lock;
static int              g_dos_inited = 0;
static DossierNoteEntry g_dos_notes[DOSSIER_MAX_NOTES];
static int              g_dos_note_n = 0;
static char             g_dos_note_path[320] = "";

/* ===== Yardimci: Kullanici Ev Dizini (sudo altinda gercek kullaniciyi bulur) ===== */
static void dos_resolve_user_home(char *out, size_t sz, uid_t *uid_out, gid_t *gid_out) {
    if (uid_out) *uid_out = getuid();
    if (gid_out) *gid_out = getgid();
    const char *sudo_u = getenv("SUDO_USER");
    if (geteuid() == 0 && sudo_u && sudo_u[0] && strcmp(sudo_u, "root") != 0) {
        struct passwd *pw = getpwnam(sudo_u);
        if (pw && pw->pw_dir && pw->pw_dir[0]) {
            snprintf(out, sz, "%s", pw->pw_dir);
            if (uid_out) *uid_out = pw->pw_uid;
            if (gid_out) *gid_out = pw->pw_gid;
            return;
        }
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, sz, "%s", home);
        return;
    }
    snprintf(out, sz, "/tmp");
}

static void dos_fix_owner(const char *path) {
    if (geteuid() != 0 || !path || !path[0]) return;
    const char *su = getenv("SUDO_UID");
    const char *sg = getenv("SUDO_GID");
    if (su && sg && su[0] && sg[0]) {
        uid_t u = (uid_t)strtoul(su, NULL, 10);
        gid_t g = (gid_t)strtoul(sg, NULL, 10);
        if (u > 0) {
            if (chown(path, u, g) != 0) { /* best effort */ }
        }
    }
}

static int dos_mkdir_p(const char *dir) {
    if (!dir || !dir[0]) return -1;
    char tmp[320];
    snprintf(tmp, sizeof(tmp), "%.315s", dir);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) == 0) dos_fix_owner(tmp);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) == 0) {
        dos_fix_owner(tmp);
        return 0;
    }
    struct stat st;
    if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
    return -1;
}

static void dos_sanitize_pipe(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < sz; i++) {
        char c = in[i];
        if (c == '\n' || c == '\r' || c == '|') c = ' ';
        out[j++] = c;
    }
    out[j] = '\0';
}

/* ===== Kalici Analist Notlari API ===== */
static void dos_load_notes_locked(void) {
    g_dos_note_n = 0;
    if (!g_dos_note_path[0]) return;
    FILE *fp = fopen(g_dos_note_path, "r");
    if (!fp) return;
    char line[1280];
    while (fgets(line, sizeof(line), fp) && g_dos_note_n < DOSSIER_MAX_NOTES) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;
        char *p1 = strchr(line, '|');
        if (!p1) continue;
        *p1++ = '\0';
        char *p2 = strchr(p1, '|');
        if (!p2) continue;
        *p2++ = '\0';
        if (!line[0]) continue;
        DossierNoteEntry *e = &g_dos_notes[g_dos_note_n++];
        snprintf(e->key, sizeof(e->key), "%.63s", line);
        snprintf(e->tag, sizeof(e->tag), "%.39s", p1);
        snprintf(e->note, sizeof(e->note), "%.1023s", p2);
    }
    fclose(fp);
}

static int dos_save_notes_locked(void) {
    if (demo_is_active()) return 0;
    if (!g_dos_note_path[0]) return -1;
    FILE *fp = fopen(g_dos_note_path, "w");
    if (!fp) return -1;
    fprintf(fp, "# Ashwire DOSSIER Analist Notlari (key|tag|note)\n");
    for (int i = 0; i < g_dos_note_n; i++) {
        char k[64], t[40], n[1024];
        dos_sanitize_pipe(g_dos_notes[i].key, k, sizeof(k));
        dos_sanitize_pipe(g_dos_notes[i].tag, t, sizeof(t));
        dos_sanitize_pipe(g_dos_notes[i].note, n, sizeof(n));
        if (k[0] && (t[0] || n[0])) fprintf(fp, "%s|%s|%s\n", k, t, n);
    }
    fclose(fp);
    dos_fix_owner(g_dos_note_path);
    return 0;
}

void dossier_init(void) {
    if (g_dos_inited) return;
    platform_mutex_init(&g_dos_lock);
    g_dos_inited = 1;

    char cfg_dir[260];
    if (ash_config_dir(cfg_dir, sizeof(cfg_dir)) == 0) {
        ash_ensure_dir(cfg_dir, 0755);
        snprintf(g_dos_note_path, sizeof(g_dos_note_path), "%.255s/dossier_notes.conf", cfg_dir);
    } else {
        snprintf(g_dos_note_path, sizeof(g_dos_note_path), "/tmp/ashwire_dossier_notes.conf");
    }

    platform_mutex_lock(&g_dos_lock);
    if (!demo_is_active()) dos_load_notes_locked();
    platform_mutex_unlock(&g_dos_lock);
}

void dossier_cleanup(void) {
    if (!g_dos_inited) return;
    platform_mutex_destroy(&g_dos_lock);
    g_dos_inited = 0;
}

int dossier_set_note(const char *key, const char *tag, const char *note) {
    if (!g_dos_inited) dossier_init();
    if (!key || !key[0]) return -1;

    char sk[64], st[40], sn[1024];
    dos_sanitize_pipe(key, sk, sizeof(sk));
    dos_sanitize_pipe(tag ? tag : "", st, sizeof(st));
    dos_sanitize_pipe(note ? note : "", sn, sizeof(sn));

    platform_mutex_lock(&g_dos_lock);
    int idx = -1;
    for (int i = 0; i < g_dos_note_n; i++) {
        if (strcasecmp(g_dos_notes[i].key, sk) == 0) {
            idx = i;
            break;
        }
    }
    if (!st[0] && !sn[0]) {
        if (idx >= 0) {
            for (int j = idx; j + 1 < g_dos_note_n; j++) g_dos_notes[j] = g_dos_notes[j + 1];
            g_dos_note_n--;
        }
    } else {
        if (idx < 0) {
            if (g_dos_note_n >= DOSSIER_MAX_NOTES) {
                platform_mutex_unlock(&g_dos_lock);
                return -1;
            }
            idx = g_dos_note_n++;
        }
        snprintf(g_dos_notes[idx].key, sizeof(g_dos_notes[idx].key), "%.63s", sk);
        snprintf(g_dos_notes[idx].tag, sizeof(g_dos_notes[idx].tag), "%.39s", st);
        snprintf(g_dos_notes[idx].note, sizeof(g_dos_notes[idx].note), "%.1023s", sn);
    }
    int rc = dos_save_notes_locked();
    platform_mutex_unlock(&g_dos_lock);
    return rc;
}

int dossier_get_note(const char *mac, const char *ip,
                     char *tag_out, size_t tag_sz,
                     char *note_out, size_t note_sz) {
    if (tag_out && tag_sz) tag_out[0] = '\0';
    if (note_out && note_sz) note_out[0] = '\0';
    if (!g_dos_inited) dossier_init();

    platform_mutex_lock(&g_dos_lock);
    int found = -1;
    if (mac && mac[0]) {
        for (int i = 0; i < g_dos_note_n; i++) {
            if (strcasecmp(g_dos_notes[i].key, mac) == 0) { found = i; break; }
        }
    }
    if (found < 0 && ip && ip[0]) {
        for (int i = 0; i < g_dos_note_n; i++) {
            if (strcmp(g_dos_notes[i].key, ip) == 0) { found = i; break; }
        }
    }
    if (found >= 0) {
        if (tag_out && tag_sz) snprintf(tag_out, tag_sz, "%s", g_dos_notes[found].tag);
        if (note_out && note_sz) snprintf(note_out, note_sz, "%s", g_dos_notes[found].note);
    }
    platform_mutex_unlock(&g_dos_lock);
    return (found >= 0) ? 1 : 0;
}

void dossier_default_report_dir(char *out, size_t sz) {
    char home[220];
    dos_resolve_user_home(home, sizeof(home), NULL, NULL);
    snprintf(out, sz, "%.210s/ashwire_reports", home);
}

void dossier_default_export_opts(DossierExportOpts *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->format = DOSSIER_FMT_HTML;
    opts->scope  = DOSSIER_SCOPE_NETWORK;
    snprintf(opts->title, sizeof(opts->title), "Ashwire Network Security Audit Report");
    const char *u = getenv("SUDO_USER");
    if (!u || !u[0]) u = getenv("USER");
    snprintf(opts->analyst, sizeof(opts->analyst), "%.60s",
             (u && u[0]) ? u : "Security Analyst");
    dossier_default_report_dir(opts->output_dir, sizeof(opts->output_dir));
    opts->inc_inventory       = 1;
    opts->inc_warden          = 1;
    opts->inc_sonar           = 1;
    opts->inc_arbiter         = 1;
    opts->inc_aegis           = 1;
    opts->inc_timeline        = 1;
    opts->inc_recommendations = 1;
    opts->inc_notes           = 1;
    opts->inc_compliance      = 1;
    snprintf(opts->classification, sizeof(opts->classification), "CONFIDENTIAL");
    ash_settings_get("whitelabel_company", opts->company, sizeof(opts->company));
    ash_settings_get("whitelabel_client", opts->client, sizeof(opts->client));
}

/* ===== Yardimci Isimlendiriciler & Zaman Cozumleme ===== */
const char *dossier_risk_label(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return "CRITICAL";
    case DOSSIER_RISK_HIGH:     return "HIGH";
    case DOSSIER_RISK_MEDIUM:   return "MEDIUM";
    case DOSSIER_RISK_LOW:      return "LOW";
    case DOSSIER_RISK_UNKNOWN:  return DOSSIER_NOT_MEASURED;
    default:                    return "CLEAN";
    }
}

const char *dossier_source_label(DossierSourceKind s) {
    switch (s) {
    case DOSSIER_SRC_WARDEN:  return "WARDEN";
    case DOSSIER_SRC_SONAR:   return "SONAR";
    case DOSSIER_SRC_ARBITER: return "ARBITER";
    case DOSSIER_SRC_AEGIS:   return "AEGIS";
    default:                  return "INVENTORY";
    }
}

const char *dossier_sev_label(int sev) {
    if (sev >= 4) return "CRITICAL";
    if (sev == 3) return "HIGH";
    if (sev == 2) return "MEDIUM";
    if (sev == 1) return "LOW";
    return "INFO";
}

const char *dossier_killchain_label(int kc) {
    if (kc >= 3) return "C2 / Impact";
    if (kc == 2) return "Intrusion / Access";
    return "Recon";
}

static int dos_sev_rank(const char *s) {
    AshSeverity sv = ash_sev_parse(s);
    if (sv == ASH_SEV_CRITICAL) return 4;
    if (sv == ASH_SEV_HIGH)     return 3;
    if (sv == ASH_SEV_MEDIUM)   return 2;
    return 1;
}

static void dos_fmt_hms(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tm_s;
    if (localtime_r(&ts, &tm_s))
        snprintf(out, sz, "%02d:%02d:%02d", tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
    else
        snprintf(out, sz, "-");
}

static void dos_fmt_dt(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tm_s;
    if (localtime_r(&ts, &tm_s))
        strftime(out, sz, "%Y-%m-%d %H:%M:%S", &tm_s);
    else
        snprintf(out, sz, "-");
}

static time_t dos_parse_ts_str(const char *s, time_t fallback) {
    if (!s || !s[0]) return fallback;
    int Y = 0, M = 0, D = 0, h = 0, m = 0, sec = 0;
    struct tm tm_s;
    localtime_r(&fallback, &tm_s);
    if (sscanf(s, "%d-%d-%d %d:%d:%d", &Y, &M, &D, &h, &m, &sec) == 6) {
        tm_s.tm_year = Y - 1900;
        tm_s.tm_mon  = M - 1;
        tm_s.tm_mday = D;
        tm_s.tm_hour = h;
        tm_s.tm_min  = m;
        tm_s.tm_sec  = sec;
        time_t t = mktime(&tm_s);
        return (t > 0) ? t : fallback;
    }
    if (sscanf(s, "%d:%d:%d", &h, &m, &sec) == 3) {
        tm_s.tm_hour = h;
        tm_s.tm_min  = m;
        tm_s.tm_sec  = sec;
        time_t t = mktime(&tm_s);
        if (t > 0 && fallback > 0 && t > fallback + 3600)
            t -= 86400; /* Wrapped across midnight: belongs to previous day */
        return (t > 0) ? t : fallback;
    }
    return fallback;
}

static void dos_fmt_ids_flags(uint32_t f, char *out, size_t sz) {
    out[0] = '\0';
    if (!f) return;
    static const struct { uint32_t bit; const char *name; } map[] = {
        { IDS_F_SCAN,       "Port Scan" },
        { IDS_F_SWEEP,      "Network Sweep" },
        { IDS_F_BRUTEFORCE, "Brute Force" },
        { IDS_F_FLOOD,      "Flood / DoS" },
        { IDS_F_MALWARE,    "Malware / Exploit" },
        { IDS_F_ARPSPOOF,   "ARP Spoof" },
        { IDS_F_DNS,        "DNS Anomaly" },
        { IDS_F_TUNNEL,     "DNS Tunnel / C2" },
        { IDS_F_CRED,       "Cleartext Credentials" },
        { IDS_F_DHCP,       "Rogue DHCP" },
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (f & map[i].bit) {
            int n = snprintf(out + pos, sz - pos, "%s%s", pos ? ", " : "", map[i].name);
            if (n < 0 || pos + (size_t)n >= sz) break;
            pos += (size_t)n;
        }
    }
}

static void dos_append_reason(char *buf, size_t sz, const char *part) {
    if (!part || !part[0]) return;
    size_t len = strlen(buf);
    if (len + 4 >= sz) return;
    snprintf(buf + len, sz - len, "%s%s", len ? " · " : "", part);
}

/* ===== Snapshot Ayirma & Birlesim ===== */
DossierSnapshot *dossier_alloc_snapshot(void) {
    return (DossierSnapshot *)calloc(1, sizeof(DossierSnapshot));
}

static void dos_free_hosts(DossierSnapshot *s) {
    for (int i = 0; i < s->host_count; i++) {
        DossierHost *h = &s->hosts[i];
        free(h->alerts); free(h->incidents); free(h->ports);
        free(h->cves); free(h->domains); free(h->aegis_events);
    }
    s->host_count = 0;
}

void dossier_free_snapshot(DossierSnapshot *snap) {
    if (snap) dos_free_hosts(snap);
    free(snap);
}

/* The next free entry of a device's list, or NULL when the list is full. */
#define DOS_LIST_ADD(list, count, max) dos_list_add((void **)&(list), &(count), max, sizeof(*(list)))
static void *dos_list_add(void **list, int *count, int max, size_t size) {
    int n = *count;
    if (n >= max) return NULL;
    if (n == 0 || (n >= 8 && (n & (n - 1)) == 0)) {   /* full at 8, 16, 32, ... */
        void *more = realloc(*list, (size_t)(n ? n * 2 : 8) * size);
        if (!more) return NULL;
        *list = more;
    }
    char *slot = (char *)*list + (size_t)n * size;
    memset(slot, 0, size);
    (*count)++;
    return slot;
}

/* The scanner names some kinds of devices in Turkish. A report has one language. */
static const char *dos_type_name(const char *type) {
    static const char *const names[][2] = {
        { "Bilgisayar", "Computer" }, { "Mobil", "Phone or tablet" }, { "Bilinmeyen", "Not identified" },
        { "IP Kamera", "Camera" }, { "Sanal", "Virtual machine" },
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strstr(type, names[i][0])) return names[i][1];
    return type;
}

/* While a report is built, slot i of the index is out->hosts[i]. */
static DossierHost *dos_find_host(const SlotIndex *ix, DossierSnapshot *out, const char *ip) {
    int i = slotidx_first(ix, slotidx_hash_str(ip));
    while (i >= 0 && strcmp(out->hosts[i].ip, ip) != 0) i = slotidx_next(ix, i);
    return i >= 0 && ip[0] ? &out->hosts[i] : NULL;
}

static DossierHost *dos_find_or_add_host(SlotIndex *ix, DossierSnapshot *out, const char *ip) {
    if (!ip[0]) return NULL;
    DossierHost *h = dos_find_host(ix, out, ip);
    if (h || out->host_count >= DOSSIER_MAX_HOSTS) return h;
    h = &out->hosts[out->host_count++];
    memset(h, 0, sizeof(*h));
    snprintf(h->ip, sizeof(h->ip), "%.45s", ip);
    snprintf(h->device_type, sizeof(h->device_type), "Network Device");
    snprintf(h->ids_status, sizeof(h->ids_status), "CLEAN");
    slotidx_take(ix, slotidx_hash_str(h->ip));
    return h;
}

static void dos_push_timeline(DossierSnapshot *out, time_t ts, DossierSourceKind src,
                              int sev, const char *host_ip,
                              const char *title, const char *detail) {
    DossierTimelineEvent *e;
    if (out->timeline_count < DOSSIER_MAX_TIMELINE) e = &out->timeline[out->timeline_count++];
    else {
        /* Full: the least severe entry gives way, the oldest of them first. */
        e = &out->timeline[0];
        for (int i = 1; i < DOSSIER_MAX_TIMELINE; i++) {
            DossierTimelineEvent *c = &out->timeline[i];
            if (c->severity < e->severity || (c->severity == e->severity && c->ts < e->ts)) e = c;
        }
        if (sev < e->severity || (sev == e->severity && ts <= e->ts)) return;
    }
    memset(e, 0, sizeof(*e));
    e->ts = ts;
    dos_fmt_hms(ts, e->time_str, sizeof(e->time_str));
    e->source = src;
    e->severity = sev;
    snprintf(e->host_ip, sizeof(e->host_ip), "%.45s", (host_ip && host_ip[0]) ? host_ip : "*");
    snprintf(e->title, sizeof(e->title), "%.79s", title ? title : "");
    snprintf(e->detail, sizeof(e->detail), "%.191s", detail ? detail : "");
}

static void dos_push_rec(DossierSnapshot *out, int prio, const char *cat,
                         const char *host_ip, const char *title, const char *action) {
    if (!title || !title[0]) return;
    /* Tekrarlayan (host_ip + title) onerileri tekillestir */
    for (int i = 0; i < out->rec_count; i++) {
        if (strcmp(out->recs[i].host_ip, host_ip ? host_ip : "*") == 0 &&
            strcmp(out->recs[i].title, title) == 0) {
            if (prio > out->recs[i].priority) out->recs[i].priority = prio;
            return;
        }
    }
    DossierRec *r;
    if (out->rec_count < DOSSIER_MAX_RECS) r = &out->recs[out->rec_count++];
    else {
        r = &out->recs[0];
        for (int i = 1; i < DOSSIER_MAX_RECS; i++)
            if (out->recs[i].priority < r->priority) r = &out->recs[i];
        if (prio <= r->priority) return;
    }
    r->priority = prio;
    snprintf(r->category, sizeof(r->category), "%.23s", cat ? cat : "GENERAL");
    snprintf(r->host_ip, sizeof(r->host_ip), "%.45s", (host_ip && host_ip[0]) ? host_ip : "*");
    snprintf(r->title, sizeof(r->title), "%.95s", title);
    snprintf(r->action, sizeof(r->action), "%.255s", action ? action : "");
}

static int dos_cmp_host_risk(const void *pa, const void *pb) {
    const DossierHost *a = (const DossierHost *)pa;
    const DossierHost *b = (const DossierHost *)pb;
    if (b->risk_total != a->risk_total) return b->risk_total - a->risk_total;
    if (b->alert_total != a->alert_total) return b->alert_total - a->alert_total;
    if (b->vuln_total != a->vuln_total) return b->vuln_total - a->vuln_total;
    if (b->open_ports_total != a->open_ports_total) return b->open_ports_total - a->open_ports_total;
    return strcmp(a->ip, b->ip);
}

static int dos_cmp_timeline_desc(const void *pa, const void *pb) {
    const DossierTimelineEvent *a = (const DossierTimelineEvent *)pa;
    const DossierTimelineEvent *b = (const DossierTimelineEvent *)pb;
    if (b->ts != a->ts) return (b->ts > a->ts) ? 1 : -1;
    if (b->severity != a->severity) return b->severity - a->severity;
    return strcmp(a->title, b->title);
}

static int dos_cmp_rec_desc(const void *pa, const void *pb) {
    const DossierRec *a = (const DossierRec *)pa;
    const DossierRec *b = (const DossierRec *)pb;
    if (b->priority != a->priority) return b->priority - a->priority;
    return strcmp(a->host_ip, b->host_ip);
}

static int dos_cmp_cve_desc(const void *pa, const void *pb) {
    const DossierCve *a = (const DossierCve *)pa;
    const DossierCve *b = (const DossierCve *)pb;
    if (b->cvss > a->cvss) return 1;
    if (b->cvss < a->cvss) return -1;
    return strcmp(a->cve_id, b->cve_id);
}

static int dos_cmp_dom_desc(const void *pa, const void *pb) {
    const DossierDomain *a = (const DossierDomain *)pa;
    const DossierDomain *b = (const DossierDomain *)pb;
    if (b->blocked != a->blocked) return b->blocked - a->blocked;
    if (b->count != a->count) return (b->count > a->count) ? 1 : -1;
    return strcmp(a->domain, b->domain);
}

void dossier_build_snapshot(const ScanResults *scan,
                            const char mon_ips[][MAX_IP_LEN], int mon_count,
                            int capture_all, const char *capture_ip,
                            DossierSnapshot *out) {
    if (!out) return;
    if (!g_dos_inited) dossier_init();

    dos_free_hosts(out);
    memset(out, 0, sizeof(*out));
    SlotIndex ix = {0};
    if (slotidx_init(&ix, DOSSIER_MAX_HOSTS) != 0) return;
    time_t now = time(NULL);
    out->generated_at = now;
    out->mon_count    = mon_count;
    out->mitm_active  = (capture_all && mon_count > 0) || (capture_ip && capture_ip[0]);

    if (scan) {
        snprintf(out->network_range, sizeof(out->network_range), "%.31s", scan->network_range);
        snprintf(out->local_iface, sizeof(out->local_iface), "%.31s", scan->local_iface);
        snprintf(out->gateway_ip, sizeof(out->gateway_ip), "%.45s", scan->gateway_ip);
        snprintf(out->gateway_mac, sizeof(out->gateway_mac), "%.17s", scan->gateway_mac);
        snprintf(out->local_ip, sizeof(out->local_ip), "%.45s", scan->local_ip);
        snprintf(out->local_mac, sizeof(out->local_mac), "%.17s", scan->local_mac);
    }

    /* 1. Envanter cihazlari (arp_scanner) */
    if (scan) {
        for (int i = 0; i < scan->device_count; i++) {
            const Device *d = &scan->devices[i];
            if (!d->ip[0]) continue;
            DossierHost *h = dos_find_or_add_host(&ix, out, d->ip);
            if (!h) continue;
            h->in_inventory = 1;
            snprintf(h->mac, sizeof(h->mac), "%.17s", d->mac);
            snprintf(h->vendor, sizeof(h->vendor), "%.63s", d->vendor);
            snprintf(h->hostname, sizeof(h->hostname), "%.63s", d->hostname);
            if (d->type[0]) snprintf(h->device_type, sizeof(h->device_type), "%.63s", dos_type_name(d->type));
            h->discovered_at = d->discovered_at;
            h->last_seen     = d->last_seen;
            h->is_gateway    = d->is_gateway || (scan->gateway_ip[0] && strcmp(d->ip, scan->gateway_ip) == 0);
            h->is_local      = d->is_local || (scan->local_ip[0] && strcmp(d->ip, scan->local_ip) == 0);
            if (d->discovered_at > 0) {
                char det[160];
                snprintf(det, sizeof(det), "%.20s · %.48s · %.48s",
                         d->mac[0] ? d->mac : "-",
                         d->vendor[0] ? d->vendor : "Unknown vendor",
                         h->device_type);
                dos_push_timeline(out, d->discovered_at, DOSSIER_SRC_INVENTORY, 0,
                                  d->ip, "Host discovered on LAN", det);
            }
        }
    }

    /* 2. Motor anlik goruntuleri (heap/static — stack tasmasini onler) */
    IdsHostThreatSnapshot *ids_hosts = (IdsHostThreatSnapshot *)calloc(1, sizeof(IdsHostThreatSnapshot));
    IdsGuiAlert           *ids_alerts = (IdsGuiAlert *)calloc(IDS_MAX_GUI_ALERTS, sizeof(IdsGuiAlert));
    IdsIncident           *ids_incs = (IdsIncident *)calloc(IDS_MAX_INCIDENTS, sizeof(IdsIncident));
    ArbiterObs            *arb_obs = (ArbiterObs *)calloc(ARB_OBS_MAX, sizeof(ArbiterObs));
    AegisEvent            *aeg_evs = (AegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(AegisEvent));
    AtlasHostRate         *rates = (AtlasHostRate *)calloc(ATLAS_MAX_RATES, sizeof(AtlasHostRate));

    int ids_alert_n = ids_alerts ? ids_get_alerts_snapshot(ids_alerts, IDS_MAX_GUI_ALERTS) : 0;
    int ids_inc_n   = ids_incs ? ids_get_incidents_snapshot(ids_incs, IDS_MAX_INCIDENTS) : 0;
    int arb_obs_n   = arb_obs ? arbiter_observations(arb_obs, ARB_OBS_MAX) : 0;
    int aeg_ev_n    = aeg_evs ? aegis_get_events(aeg_evs, AEGIS_MAX_EVENTS) : 0;
    int rate_n      = rates ? atlas_get_host_rates(rates, ATLAS_MAX_RATES) : 0;
    if (ids_hosts) ids_get_host_threat_snapshot(ids_hosts);

    AegisStats aeg_st;
    aegis_get_stats(&aeg_st);
    out->aegis_mode = aeg_st.mode;

    /* WARDEN host tehdit skorlari */
    if (ids_hosts) {
        for (int i = 0; i < ids_hosts->count; i++) {
            const IdsHostThreat *ht = &ids_hosts->hosts[i];
            if (!ht->ip[0]) continue;
            DossierHost *h = dos_find_or_add_host(&ix, out, ht->ip);
            if (!h) continue;
            h->attack_score = ht->attack_score;
            h->victim_score = ht->victim_score;
            h->ids_flags    = ht->flags;
            if (ht->status[0]) snprintf(h->ids_status, sizeof(h->ids_status), "%.23s", ht->status);
            if (!h->hostname[0] && ht->hostname[0])
                snprintf(h->hostname, sizeof(h->hostname), "%.63s", ht->hostname);
            if (ht->last_seen > h->last_seen) h->last_seen = ht->last_seen;
        }
    }

    /* WARDEN alarmlari */
    for (int i = 0; i < ids_alert_n; i++) {
        const IdsGuiAlert *a = &ids_alerts[i];
        int sr = dos_sev_rank(a->severity);
        int is_fp = (a->status == IDS_ALERT_STATUS_FALSEPOS);
        time_t ets = dos_parse_ts_str(a->timestamp, now);

        if (is_fp || a->status == IDS_ALERT_STATUS_ACK) out->alerts_triaged++;
        if (!is_fp) {
            out->total_alerts++;
            if (sr >= 4) out->alerts_crit++;
            else if (sr == 3) out->alerts_high++;
            else if (sr == 2) out->alerts_med++;
            if (sr >= 3 && a->status == IDS_ALERT_STATUS_NEW) out->alerts_untriaged++;
            char det[192];
            snprintf(det, sizeof(det), "%.40s -> %.40s:%u (Conf %u%%) · %.72s",
                     a->src_ip, a->dst_ip, (unsigned)a->dst_port,
                     (unsigned)a->confidence, a->description);
            dos_push_timeline(out, ets, DOSSIER_SRC_WARDEN, sr,
                              a->src_ip[0] ? a->src_ip : a->dst_ip,
                              a->sig_name, det);
        }

        const char *ips[2] = { a->src_ip, a->dst_ip };
        for (int side = 0; side < 2; side++) {
            const char *hip = ips[side];
            if (!hip || !hip[0]) continue;
            if (side == 1 && strcmp(a->src_ip, a->dst_ip) == 0) continue;
            /* Sadece mevcut LAN/izlenen cihazlara ekle (rastgele dis IP'lerle listeyi sisirme) */
            DossierHost *h = dos_find_host(&ix, out, hip);
            if (!h) continue;

            if (is_fp || a->status == IDS_ALERT_STATUS_RESOLVED) {
                if (is_fp) h->alert_fp++;
                continue;
            }
            h->alert_total++;
            if (sr >= 4) h->alert_crit++;
            else if (sr == 3) h->alert_high++;
            else if (sr == 2) h->alert_med++;
            else h->alert_low++;
            if (side == 0) {
                if (sr >= 4) h->att_crit++;
                else if (sr == 3) h->att_high++;
                else if (sr == 2) h->att_med++;
                else h->att_low++;
            } else {
                if (sr >= 4) h->vic_crit++;
                else if (sr == 3) h->vic_high++;
                else if (sr == 2) h->vic_med++;
                else h->vic_low++;
            }
            DossierAlert *da = DOS_LIST_ADD(h->alerts, h->alert_count, DOSSIER_HOST_ALERTS);
            if (da) {
                snprintf(da->sig_name, sizeof(da->sig_name), "%.63s", a->sig_name);
                snprintf(da->other_ip, sizeof(da->other_ip), "%.45s",
                         side == 0 ? a->dst_ip : a->src_ip);
                da->is_attacker = (side == 0) ? 1 : 0;
                da->dst_port    = a->dst_port;
                snprintf(da->severity, sizeof(da->severity), "%.15s", a->severity);
                da->sev_rank    = sr;
                da->confidence  = a->confidence;
                da->status      = a->status;
                snprintf(da->timestamp, sizeof(da->timestamp), "%.31s", a->timestamp);
                da->ts_epoch    = ets;
                snprintf(da->description, sizeof(da->description), "%.127s", a->description);
                snprintf(da->note, sizeof(da->note), "%.127s", a->note);
            }
        }
    }

    /* WARDEN korelasyonlu olaylar (Killchain Incidents) */
    out->total_incidents = ids_inc_n;
    for (int i = 0; i < ids_inc_n; i++) {
        const IdsIncident *inc = &ids_incs[i];
        int sr = dos_sev_rank(inc->worst_severity);
        char det[192];
        snprintf(det, sizeof(det), "%.40s -> %.40s · %u alerts · Stage: %s · %.48s",
                 inc->attacker_ip, inc->victim_ip, inc->alert_count,
                 dossier_killchain_label(inc->killchain), inc->last_sig);
        dos_push_timeline(out, inc->last_seen > 0 ? inc->last_seen : now,
                          DOSSIER_SRC_WARDEN, sr, inc->attacker_ip,
                          "Correlated Attack Incident", det);

        for (int side = 0; side < 2; side++) {
            if (side && strcmp(inc->attacker_ip, inc->victim_ip) == 0) break;
            DossierHost *h = dos_find_host(&ix, out, side ? inc->victim_ip : inc->attacker_ip);
            if (h) {
                if (side == 0) h->att_incidents++;
                else h->vic_incidents++;
                DossierIncident *di = DOS_LIST_ADD(h->incidents, h->incident_count, DOSSIER_HOST_INCIDENTS);
                if (di) {
                    snprintf(di->attacker_ip, sizeof(di->attacker_ip), "%.45s", inc->attacker_ip);
                    snprintf(di->victim_ip, sizeof(di->victim_ip), "%.45s", inc->victim_ip);
                    di->alert_count = inc->alert_count;
                    di->flags       = inc->flags;
                    di->killchain   = inc->killchain;
                    snprintf(di->worst_severity, sizeof(di->worst_severity), "%.15s", inc->worst_severity);
                    di->max_score   = inc->max_score;
                    snprintf(di->last_sig, sizeof(di->last_sig), "%.63s", inc->last_sig);
                    di->first_seen  = inc->first_seen;
                    di->last_seen   = inc->last_seen;
                }
            }
        }
    }

    /* ARBITER kurallari */
    int rcnt = arbiter_rule_count();
    out->total_arb_rules = rcnt;
    for (int i = 0; i < rcnt; i++) {
        ArbiterRule rl;
        if (arbiter_get_rule(i, &rl) != 0) continue;
        out->total_arb_hits += rl.hits;
        DossierHost *h = dos_find_host(&ix, out, rl.ip);
        if (h) {
            h->arb_rule_count++;
            h->arb_hits += rl.hits;
        }
    }

    /* ARBITER domain gozlemleri & son olay zaman damgalari */
    for (int i = 0; i < arb_obs_n; i++) {
        const ArbiterObs *o = &arb_obs[i];
        if (!o->ip[0] || !o->domain[0]) continue;
        DossierHost *h = dos_find_host(&ix, out, o->ip);
        if (!h) continue;
        h->domain_total++;
        if (o->blocked) h->domain_blocked++;

        /* En guncel olay zaman damgasini cek */
        ArbiterObsEvent evs[2];
        int ev_ret = 0, ev_tot = 0;
        time_t dts = now;
        if (arbiter_obs_events(o->ip, o->domain, evs, 2, &ev_ret, &ev_tot) && ev_ret > 0) {
            if (evs[0].ts > 0) dts = evs[0].ts;
            if (o->blocked) {
                char det[192];
                snprintf(det, sizeof(det), "Domain: %.80s -> %.40s (x%lu)",
                         o->domain, evs[0].resolved_ip[0] ? evs[0].resolved_ip : "-", o->count);
                dos_push_timeline(out, dts, DOSSIER_SRC_ARBITER, 2, o->ip,
                                  "ARBITER Access Blocked", det);
            }
        }

        DossierDomain *dd = DOS_LIST_ADD(h->domains, h->domain_count, DOSSIER_HOST_DOMAINS);
        if (dd) {
            snprintf(dd->domain, sizeof(dd->domain), "%.95s", o->domain);
            dd->count   = o->count;
            dd->blocked = o->blocked;
            dd->kind    = o->kind;
            dd->last_ts = dts;
        }
    }

    /* AEGIS olaylari */
    for (int i = 0; i < aeg_ev_n; i++) {
        const AegisEvent *ae = &aeg_evs[i];
        int sev = (ae->status == AEGIS_EV_ACTIVE) ? 3
                  : (ae->status == AEGIS_EV_PENDING ? 3
                     : (ae->status == AEGIS_EV_FAILED ? 2 : 1));
        char ttl_t[80];
        snprintf(ttl_t, sizeof(ttl_t), "AEGIS: %.56s [%s]",
                 ae->rule_name, aegis_status_name(ae->status));
        dos_push_timeline(out, ae->created_ts > 0 ? ae->created_ts : now,
                          DOSSIER_SRC_AEGIS, sev, ae->target_ip, ttl_t,
                          ae->detail[0] ? ae->detail : ae->outcome);

        if (ae->status == AEGIS_EV_ACTIVE) out->total_aegis_active++;
        if (ae->status == AEGIS_EV_PENDING) out->total_aegis_pending++;

        DossierHost *h = dos_find_host(&ix, out, ae->target_ip);
        if (h) {
            if (ae->status == AEGIS_EV_ACTIVE) {
                h->aegis_active_count++;
                if (ae->expires_ts > now) {
                    int rem = (int)(ae->expires_ts - now);
                    if (h->aegis_ttl_rem_sec == 0 || rem < h->aegis_ttl_rem_sec)
                        h->aegis_ttl_rem_sec = rem;
                }
            } else if (ae->status == AEGIS_EV_PENDING) {
                h->aegis_pending_count++;
            }
            DossierAegisEv *de = DOS_LIST_ADD(h->aegis_events, h->aegis_event_count, DOSSIER_HOST_AEGIS);
            if (de) {
                de->id              = ae->id;
                de->created_ts      = ae->created_ts;
                de->expires_ts      = ae->expires_ts;
                de->status          = ae->status;
                snprintf(de->rule_name, sizeof(de->rule_name), "%.63s", ae->rule_name);
                de->trigger         = ae->trigger;
                de->actions         = ae->actions;
                de->applied_actions = ae->applied_actions;
                snprintf(de->domain, sizeof(de->domain), "%.95s", ae->domain);
                snprintf(de->detail, sizeof(de->detail), "%.159s", ae->detail);
                snprintf(de->outcome, sizeof(de->outcome), "%.95s", ae->outcome);
                snprintf(de->pcap_path, sizeof(de->pcap_path), "%.159s", ae->pcap_path);
            }
        }
    }

    /* 3. Her cihaz icin SONAR, Rate Limit, ATLAS hiz, ARP KES, AEGIS koruma, Not & Risk */
    int risk_sum = 0;
    int unscanned_count = 0;
    DossierHost *known;
    for (int m = 0; mon_ips && m < mon_count; m++)
        if ((known = dos_find_host(&ix, out, mon_ips[m]))) known->is_monitored = 1;
    for (int r = 0; r < rate_n; r++)
        if ((known = dos_find_host(&ix, out, rates[r].ip))) {
            known->bps_in  = rates[r].bps_in;
            known->bps_out = rates[r].bps_out;
            known->pps     = rates[r].pps;
        }

    for (int i = 0; i < out->host_count; i++) {
        DossierHost *h = &out->hosts[i];

        h->is_mitm_target  = (demo_is_active() && capture_all && h->is_monitored && !h->is_gateway && !h->is_local) ||
                             (capture_ip && capture_ip[0] && strcmp(capture_ip, h->ip) == 0) ||
                             scope_redirect_active(h->ip);
        h->is_arp_blocked  = arp_block_is_blocked(h->ip);
        if (h->is_arp_blocked) out->total_arp_blocked++;
        h->aegis_protected = aegis_is_protected(h->ip, h->mac, out->gateway_ip, out->local_ip);

        /* ARBITER hiz limiti */
        ArbiterRateLimitRule rl;
        if (arbiter_ratelimit_get(h->ip, &rl) && rl.enabled) {
            h->is_rate_limited = 1;
            h->rl_down_kbps    = rl.down_kbps;
            h->rl_up_kbps      = rl.up_kbps;
        }

        /* Domainleri sirala (engelliler + en sik) */
        if (h->domain_count > 1)
            qsort(h->domains, (size_t)h->domain_count, sizeof(DossierDomain), dos_cmp_dom_desc);

        /* SONAR sonuclari (bellek sizintisiz) */
        PortScanResults psr;
        memset(&psr, 0, sizeof(psr));
        int port_points = 0;
        if (portscan_get_results(h->ip, &psr)) {
            port_points = portscan_port_points(&psr);
            h->sonar_scanned        = (psr.scan_complete || psr.total_scanned > 0 || psr.open_count > 0);
            h->sonar_scanning       = psr.is_scanning;
            h->scanned_at           = psr.finished_at;
            int worst_sev = 0, worst_port = 0;
            char worst_id[24] = "", worst_text[101] = "";
            float worst_cvss = -1.0f;
            h->port_scanned         = psr.scan_complete && !psr.cancelled && psr.total_scanned > 0;
            h->cve_checked          = h->port_scanned && (psr.open_count == 0 || psr.version_detected > 0 ||
                                                          psr.total_vulns_found > 0);
            h->open_ports_total     = psr.open_count;
            h->filtered_ports_total = psr.filtered_count;
            h->vuln_total           = psr.total_vulns_found;
            h->vuln_crit            = psr.crit_vuln_count;
            h->vuln_high            = psr.high_vuln_count;
            h->vuln_med             = psr.med_vuln_count;
            h->vuln_low             = psr.low_vuln_count;
            h->max_cvss             = psr.max_cvss;
            if (psr.os_guess[0]) {
                snprintf(h->os_guess, sizeof(h->os_guess), "%.63s", psr.os_guess);
                h->os_confidence = psr.os_confidence;
            }
            out->total_open_ports += psr.open_count;
            out->total_vulns      += psr.total_vulns_found;
            out->total_crit_vulns += psr.crit_vuln_count;

            for (int p = 0; p < psr.ports_count; p++) {
                const PortResult *pr = &psr.ports[p];
                if (pr->status != PORT_OPEN && pr->status != PORT_OPEN_FILTERED) continue;
                DossierPort *dp = DOS_LIST_ADD(h->ports, h->port_count, DOSSIER_HOST_PORTS);
                if (dp) {
                    dp->port   = pr->port;
                    dp->status = pr->status;
                    dp->is_ssl = pr->is_ssl;
                    snprintf(dp->service, sizeof(dp->service), "%.23s",
                             pr->service[0] ? pr->service : portscan_service_name(pr->port));
                    snprintf(dp->product, sizeof(dp->product), "%.47s", pr->product);
                    snprintf(dp->version, sizeof(dp->version), "%.31s", pr->version);
                    snprintf(dp->info, sizeof(dp->info), "%.95s", pr->info);
                }
                for (int v = 0; v < pr->vuln_count && h->cve_count < DOSSIER_HOST_CVES; v++) {
                    const VulnerabilityNote *vn = &pr->vulns[v];
                    /* Ayni CVE cift yazilmasin */
                    int dup = 0;
                    for (int c = 0; c < h->cve_count; c++) {
                        if (strcmp(h->cves[c].cve_id, vn->cve_id) == 0 &&
                            h->cves[c].port == pr->port) { dup = 1; break; }
                    }
                    if (dup) continue;
                    DossierCve *dc = DOS_LIST_ADD(h->cves, h->cve_count, DOSSIER_HOST_CVES);
                    if (!dc) break;
                    dc->port = pr->port;
                    snprintf(dc->cve_id, sizeof(dc->cve_id), "%.23s", vn->cve_id);
                    snprintf(dc->severity, sizeof(dc->severity), "%.11s", vn->severity);
                    dc->cvss = vn->cvss;
                    snprintf(dc->description, sizeof(dc->description), "%.191s", vn->description);
                    snprintf(dc->recommendation, sizeof(dc->recommendation), "%.191s", vn->recommendation);
                    snprintf(dc->affected_range, sizeof(dc->affected_range), "%.47s", vn->affected_range);
                    dc->kev = vn->kev;
                    dc->epss = vn->epss;
                    dc->match_confidence = vn->match_confidence;

                    int vsr = dos_sev_rank(vn->severity);
                    if (vn->cvss > worst_cvss) {
                        worst_cvss = vn->cvss; worst_port = pr->port; worst_sev = vsr;
                        snprintf(worst_id, sizeof(worst_id), "%.23s", vn->cve_id);
                        snprintf(worst_text, sizeof(worst_text), "%.100s", vn->description);
                    }
                    char rtitle[96];
                    snprintf(rtitle, sizeof(rtitle), "%s (Port %d · CVSS %.1f)",
                             vn->cve_id, pr->port, vn->cvss);
                    dos_push_rec(out, vsr, "SONAR", h->ip, rtitle,
                                 vn->recommendation[0] ? vn->recommendation : vn->description);
                }
            }
            /* A scan is one event, at the time it ended. An event for each CVE, stamped with
             * the present, pushed what really happened off the list. */
            if (h->scanned_at > 0) {
                char ttl_s[80], tdet[192];
                if (worst_id[0]) {
                    snprintf(ttl_s, sizeof(ttl_s), "Port scan: %d known CVE%s", psr.total_vulns_found, psr.total_vulns_found == 1 ? "" : "s");
                    snprintf(tdet, sizeof(tdet), "%d open ports. The worst is %s on port %d, CVSS %.1f: %s",
                             psr.open_count, worst_id, worst_port, worst_cvss, worst_text);
                } else {
                    snprintf(ttl_s, sizeof(ttl_s), "Port scan: no known CVE");
                    snprintf(tdet, sizeof(tdet), "%d open ports", psr.open_count);
                }
                dos_push_timeline(out, h->scanned_at, DOSSIER_SRC_SONAR, worst_sev, h->ip, ttl_s, tdet);
            }
            if (h->cve_count > 1)
                qsort(h->cves, (size_t)h->cve_count, sizeof(DossierCve), dos_cmp_cve_desc);
            portscan_free_results(&psr);
        }
        if (!h->sonar_scanned && !h->is_local) unscanned_count++;
        IdsAgent ids;
        ids_get_state(&ids);
        h->traffic_seen = h->is_local ? ids.total_pkts_processed > 0 : ids_host_traffic_seen(h->ip);
        if (h->in_inventory && !h->is_local) {
            out->cov_devices++;
            out->cov_scanned += h->port_scanned;
            out->cov_cve     += h->cve_checked;
            out->cov_traffic += h->traffic_seen;
        }

        /* Analist notu */
        dossier_get_note(h->mac, h->ip,
                         h->analyst_tag, sizeof(h->analyst_tag),
                         h->analyst_note, sizeof(h->analyst_note));

        /* ===== 4. Seffaf 0-100 Risk Kirilimi ===== */
        /* Only findings add risk. A block, a limit or a quarantine is the answer to
         * a finding: it must not make the device look worse. */
        int weak_ports = 0;
        for (int p = 0; p < h->port_count; p++) {
            const char *why = NULL, *fix = NULL;
            int rlvl = portscan_risky_port(h->ports[p].port, &why, &fix);
            if (rlvl > 0) dos_push_rec(out, rlvl, "SONAR", h->ip, why, fix);
            weak_ports += rlvl > 0;
        }
        DeviceRiskInput in = {
            .attack_score = (int)h->attack_score, .ids_flags = h->ids_flags,
            .alert_crit = h->att_crit, .alert_high = h->att_high, .alert_med = h->att_med, .alert_low = h->att_low,
            .incidents = h->att_incidents,
            .victim_crit = h->vic_crit, .victim_high = h->vic_high, .victim_med = h->vic_med, .victim_low = h->vic_low,
            .victim_incidents = h->vic_incidents,
            .vuln_crit = h->vuln_crit, .vuln_high = h->vuln_high, .vuln_med = h->vuln_med, .vuln_low = h->vuln_low,
            .max_cvss = h->max_cvss, .port_points = port_points, .open_ports = h->open_ports_total,
            .traffic_seen = h->traffic_seen, .port_scanned = h->port_scanned,
        };
        DeviceRisk risk;
        device_risk_score(&in, &risk);
        h->risk_warden = risk.warden;
        h->risk_sonar  = risk.sonar;
        h->risk_total  = risk.total;
        h->risk_grade  = risk.grade;

        /* Human-readable risk summary */
        h->risk_reasons[0] = '\0';
        char rtmp[64];
        if (h->vuln_crit > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d critical CVE", h->vuln_crit);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        } else if (h->vuln_high > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d high CVE", h->vuln_high);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        }
        if (h->alert_crit + h->alert_high > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d critical/high IDS alerts", h->alert_crit + h->alert_high);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        }
        if (h->ids_flags) {
            char fbuf[80];
            dos_fmt_ids_flags(h->ids_flags, fbuf, sizeof(fbuf));
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), fbuf);
        }
        if (h->is_arp_blocked)
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), "ARP Cut active");
        if (h->aegis_active_count > 0)
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), "AEGIS response active");
        if (!h->risk_reasons[0]) {
            if (h->open_ports_total > 0) {
                if (weak_ports) snprintf(h->risk_reasons, sizeof(h->risk_reasons), "%d open ports, %d of them easy to attack", h->open_ports_total, weak_ports);
                else snprintf(h->risk_reasons, sizeof(h->risk_reasons), "%d open ports (no critical findings)", h->open_ports_total);
            } else {
                snprintf(h->risk_reasons, sizeof(h->risk_reasons), "%s",
                         h->traffic_seen && h->port_scanned ? "No notable threat findings"
                         : h->traffic_seen ? "No findings in its traffic; ports not scanned"
                         : h->port_scanned ? "No findings in the port scan; its traffic is not seen"
                         : "Not measured: ports not scanned, traffic not seen");
            }
        }

        /* WARDEN automated hardening recommendations */
        if (h->ids_flags & IDS_F_ARPSPOOF) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "ARP Spoofing / MITM suspected",
                         "Enable Dynamic ARP Inspection (DAI) on the switch and isolate the host with AEGIS/ARP Cut until investigated.");
        }
        if (h->ids_flags & IDS_F_CRED) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "Cleartext credential exposure",
                         "Disable unencrypted HTTP/FTP/Telnet/IMAP sessions, enforce TLS/HTTPS, and rotate exposed passwords.");
        }
        if (h->ids_flags & IDS_F_DHCP) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "Rogue DHCP server detected",
                         "Enable DHCP Snooping on switch ports and mark only the authorized DHCP uplink as trusted.");
        }
        if (h->ids_flags & (IDS_F_TUNNEL | IDS_F_MALWARE)) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "DNS Tunnel / C2 or malicious traffic detected",
                         "Quarantine the host, start a forensic PCAP capture, and restrict outbound DNS to internal resolvers.");
        }
        if (h->ids_flags & IDS_F_BRUTEFORCE) {
            dos_push_rec(out, 3, "WARDEN", h->ip, "Brute-force authentication attempts",
                         "Enforce fail2ban / lockout thresholds and switch SSH to key-based authentication.");
        }
        if (h->ids_flags & (IDS_F_SCAN | IDS_F_SWEEP)) {
            dos_push_rec(out, 2, "WARDEN", h->ip, "Network/port reconnaissance detected",
                         "If not an authorized assessment, add the host to Watchlist and tighten internal VLAN ACLs.");
        }

        /* Ag ozet dagilimi */
        risk_sum += h->risk_total;
        if (h->risk_total > out->risk_max) out->risk_max = h->risk_total;
        switch (h->risk_grade) {
        case DOSSIER_RISK_CRITICAL: out->cnt_critical++; break;
        case DOSSIER_RISK_HIGH:     out->cnt_high++; break;
        case DOSSIER_RISK_MEDIUM:   out->cnt_medium++; break;
        case DOSSIER_RISK_LOW:      out->cnt_low++; break;
        case DOSSIER_RISK_UNKNOWN:  out->cnt_unmeasured++; break;
        default:                    out->cnt_clean++; break;
        }
    }

    /* Network-wide recommendations */
    if (unscanned_count > 0) {
        char rt[96], ra[256];
        snprintf(rt, sizeof(rt), "%d hosts missing SONAR port/CVE scan", unscanned_count);
        snprintf(ra, sizeof(ra),
                 "Run a SONAR Top 100 + service/version scan to close visibility gaps across the LAN.");
        dos_push_rec(out, 1, "INVENTORY", "*", rt, ra);
    }
    if (out->total_aegis_pending > 0) {
        char rt[96];
        snprintf(rt, sizeof(rt), "%d AEGIS actions awaiting approval", out->total_aegis_pending);
        dos_push_rec(out, 3, "AEGIS", "*", rt,
                     "Review and approve or reject pending actions in AEGIS > ACTIVITY.");
    }
    if (out->aegis_mode == AEGIS_MODE_OFF && (out->cnt_critical > 0 || out->cnt_high > 0)) {
        dos_push_rec(out, 2, "AEGIS", "*", "AEGIS is OFF while high-risk findings exist",
                     "Switch AEGIS to ASK ME or SIMULATE mode to prepare automated containment for critical alerts.");
    }

    /* Ag durusu puani ve harf notu */
    out->risk_avg = (out->host_count > 0) ? (risk_sum / out->host_count) : 0;
    int posture_sc = (out->risk_max * 6 + out->risk_avg * 4) / 10;
    if (out->cnt_critical > 0 || posture_sc >= 75)      snprintf(out->posture_letter, 4, "F");
    else if (out->cnt_high > 0 || posture_sc >= 55)     snprintf(out->posture_letter, 4, "D");
    else if (out->cnt_medium > 0 || posture_sc >= 32)   snprintf(out->posture_letter, 4, "C");
    else if (out->cnt_low > 0 || posture_sc >= 14)      snprintf(out->posture_letter, 4, "B");
    else                                                snprintf(out->posture_letter, 4, "A");

    /* Findings are enough for a bad grade. A good one also says that nothing was
     * found, so most of the network must have been looked at. */
    int enough = out->cov_scanned * 2 > out->cov_devices && out->cov_traffic * 2 > out->cov_devices;
    int good = out->posture_letter[0] == 'A' || out->posture_letter[0] == 'B';
    if (good && !enough) snprintf(out->posture_letter, sizeof(out->posture_letter), "N/A");
    if (out->cov_devices == 0)
        snprintf(out->posture_basis, sizeof(out->posture_basis), "No other device has been discovered yet.");
    else snprintf(out->posture_basis, sizeof(out->posture_basis),
             "Ports scanned on %d of %d devices, traffic seen from %d.%s",
             out->cov_scanned, out->cov_devices, out->cov_traffic,
             enough ? "" : good ? " A good grade needs more than half of the devices for both."
                                : " The grade rests on the findings so far; the rest is not measured.");

    /* Sirala */
    if (out->host_count > 1)
        qsort(out->hosts, (size_t)out->host_count, sizeof(DossierHost), dos_cmp_host_risk);
    if (out->timeline_count > 1)
        qsort(out->timeline, (size_t)out->timeline_count, sizeof(DossierTimelineEvent), dos_cmp_timeline_desc);
    if (out->rec_count > 1)
        qsort(out->recs, (size_t)out->rec_count, sizeof(DossierRec), dos_cmp_rec_desc);

    /* Persist hourly network risk snapshot for DOSSIER trend chart */
    if (!demo_is_active() && storage_is_ready() && out->host_count > 0 && out->posture_letter[0] != 'N') {
        static time_t last_snap_ts = 0;
        time_t now_ts = time(NULL);
        if (last_snap_ts == 0 || (now_ts - last_snap_ts) >= 3600) {
            last_snap_ts = now_ts;
            storage_record_risk_snapshot(out->posture_letter, (float)out->risk_avg,
                                         out->total_crit_vulns, out->total_alerts,
                                         out->host_count);
        }
    }

    slotidx_free(&ix);
    free(ids_hosts);
    free(ids_alerts);
    free(ids_incs);
    free(arb_obs);
    free(aeg_evs);
    free(rates);
}

/* ===== Kacis Yardimcilari (HTML / Markdown / JSON) ===== */
static void dos_fputs_html(FILE *fp, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '&':  fputs("&amp;", fp); break;
        case '<':  fputs("&lt;", fp); break;
        case '>':  fputs("&gt;", fp); break;
        case '"':  fputs("&quot;", fp); break;
        case '\'': fputs("&#39;", fp); break;
        default:   fputc(*p, fp); break;
        }
    }
}

static void dos_fputs_md(FILE *fp, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        if (*p == '|') fputs("\\|", fp);
        else if (*p == '\n' || *p == '\r') fputc(' ', fp);
        else fputc(*p, fp);
    }
}

static void dos_fputs_json(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", (unsigned)*p);
                else fputc(*p, fp);
                break;
            }
        }
    }
    fputc('"', fp);
}

static const char *dos_grade_css(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return "crit";
    case DOSSIER_RISK_HIGH:     return "high";
    case DOSSIER_RISK_MEDIUM:   return "med";
    case DOSSIER_RISK_LOW:      return "low";
    case DOSSIER_RISK_UNKNOWN:  return "info";
    default:                    return "clean";
    }
}

static const char *dos_sev_css(int sev) {
    if (sev >= 4) return "crit";
    if (sev == 3) return "high";
    if (sev == 2) return "med";
    if (sev == 1) return "low";
    return "info";
}

static void dos_auto_exec_summary(const DossierSnapshot *snap,
                                  const DossierHost *single,
                                  char *out, size_t sz) {
    if (single) {
        char risk_buf[48];
        if (single->risk_grade == DOSSIER_RISK_UNKNOWN)
            snprintf(risk_buf, sizeof(risk_buf), "Not measured");
        else
            snprintf(risk_buf, sizeof(risk_buf), "%d/100 (%s)",
                     single->risk_total, dossier_risk_label(single->risk_grade));
        snprintf(out, sz,
                 "360° security assessment for %.45s (%.32s%s%.32s) calculated a composite risk score of "
                 "%s. Recorded %d open ports, %d CVEs (%d critical), "
                 "%d WARDEN IDS alerts, %d ARBITER domain observations (%d blocked), and %d AEGIS events. "
                 "Primary risk driver: %.120s.",
                 single->ip, single->device_type,
                 single->vendor[0] ? " / " : "", single->vendor,
                 risk_buf,
                 single->open_ports_total, single->vuln_total, single->vuln_crit,
                 single->alert_total, single->domain_total, single->domain_blocked,
                 single->aegis_event_count, single->risk_reasons);
    } else {
        snprintf(out, sz,
                 "Assessed %d hosts on %.31s (%.24s). %s%s%s %s The numbers so far "
                 "(average risk %d/100, peak %d/100) include %d critical and %d high-risk hosts. "
                 "Engines reported %d open ports, %d CVEs (%d critical), %d WARDEN alerts, %d correlated incidents, "
                 "%lu ARBITER blocks, and %d active AEGIS responses.",
                 snap->host_count,
                 snap->network_range[0] ? snap->network_range : "Local LAN",
                 snap->local_iface[0] ? snap->local_iface : "-",
                 snap->posture_letter[0] == 'N' ? "No overall security grade is given" : "The overall security grade is '",
                 snap->posture_letter[0] == 'N' ? "" : snap->posture_letter,
                 snap->posture_letter[0] == 'N' ? "." : "'.", snap->posture_basis,
                 snap->risk_avg, snap->risk_max, snap->cnt_critical, snap->cnt_high,
                 snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
                 snap->total_alerts, snap->total_incidents, snap->total_arb_hits,
                 snap->total_aegis_active);
    }
}

/* ===== 1. HTML Rapor Uretici (Kendi Icinde Tam + SVG + PDF Print + JS Filtre) ===== */
static int dos_export_html(FILE *fp, const DossierSnapshot *snap,
                           const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));

    char auto_sum[1024];
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    int gauge_val = single ? single->risk_total : snap->risk_max;
    double circ = 2.0 * 3.14159265 * 44.0;
    double dash = circ * (1.0 - ((double)gauge_val / 100.0));
    int unmeasured = single ? single->risk_grade == DOSSIER_RISK_UNKNOWN : snap->posture_letter[0] == 'N' && gauge_val == 0;
    char gauge_txt[12];
    if (unmeasured) snprintf(gauge_txt, sizeof(gauge_txt), "-");
    else snprintf(gauge_txt, sizeof(gauge_txt), "%d", gauge_val);
    const char *gauge_col = (unmeasured || (!single && snap->posture_letter[0] == 'N')) ? "#8a847e"
                            : (gauge_val >= 80) ? "#f54844"
                            : (gauge_val >= 60 ? "#ff842c"
                               : (gauge_val >= 35 ? "#fab024" : "#26d67e"));

    fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
          "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>", fp);
    dos_fputs_html(fp, opts->title[0] ? opts->title : "Ashwire DOSSIER Report");
    fputs("</title>\n<style>\n"
          ":root{--bg:#121216;--panel:#1c1c21;--surf:#24242a;--bd:#3c3836;--txt:#ece8e2;"
          "--sec:#bcb6ae;--dim:#8a847e;--red:#f0343a;--amb:#fab024;--grn:#26d67e;--org:#ff842c;}\n"
          "body.light{--bg:#f6f7f9;--panel:#ffffff;--surf:#f1f3f5;--bd:#d8dce2;--txt:#181a1f;"
          "--sec:#464b54;--dim:#6a707c;}\n"
          "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);"
          "font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:24px}\n"
          ".wrap{max-width:1160px;margin:0 auto}\n"
          ".hdr{background:var(--panel);border:1px solid var(--bd);border-top:3px solid var(--red);"
          "border-radius:10px;padding:22px 24px;display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap}\n"
          ".brand{font-size:11px;letter-spacing:2.4px;color:var(--red);font-weight:700;text-transform:uppercase}\n"
          "h1{margin:4px 0 8px;font-size:24px;line-height:1.25}\n"
          ".meta{color:var(--sec);font-size:12.5px;display:flex;flex-wrap:wrap;gap:14px}\n"
          ".actions{display:flex;gap:8px;margin-top:12px}\n"
          ".btn{background:var(--surf);color:var(--txt);border:1px solid var(--bd);padding:6px 12px;"
          "border-radius:6px;cursor:pointer;font-size:12px;font-weight:600}\n"
          ".btn:hover{border-color:var(--amb);color:var(--amb)}\n"
          ".btn.pri{border-color:var(--red);color:var(--red)}\n"
          ".gauge{display:flex;align-items:center;gap:14px;background:var(--surf);padding:12px 16px;border-radius:10px;border:1px solid var(--bd)}\n"
          ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}\n"
          ".kpi{background:var(--panel);border:1px solid var(--bd);border-radius:8px;padding:14px 16px}\n"
          ".kpi .k{font-size:11px;letter-spacing:1px;color:var(--dim);text-transform:uppercase}\n"
          ".kpi .v{font-size:24px;font-weight:700;margin:4px 0 2px}.kpi .s{font-size:12px;color:var(--sec)}\n"
          ".sec{background:var(--panel);border:1px solid var(--bd);border-radius:10px;padding:18px 20px;margin:16px 0}\n"
          "h2{margin:0 0 12px;font-size:15px;letter-spacing:1px;text-transform:uppercase;display:flex;align-items:center;gap:8px}\n"
          "h2::before{content:'';width:4px;height:15px;background:var(--red);border-radius:2px;display:inline-block}\n"
          "h3{margin:14px 0 8px;font-size:13px;color:var(--amb);text-transform:uppercase;letter-spacing:.7px}\n"
          ".pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:.4px}\n"
          ".crit{background:rgba(245,72,68,.18);color:#f54844;border:1px solid rgba(245,72,68,.45)}\n"
          ".high{background:rgba(255,132,44,.18);color:#ff842c;border:1px solid rgba(255,132,44,.45)}\n"
          ".med{background:rgba(250,176,36,.18);color:#fab024;border:1px solid rgba(250,176,36,.45)}\n"
          ".low{background:rgba(38,214,126,.14);color:#26d67e;border:1px solid rgba(38,214,126,.35)}\n"
          ".clean,.info{background:rgba(138,132,126,.16);color:var(--sec);border:1px solid rgba(138,132,126,.35)}\n"
          "table{width:100%;border-collapse:collapse;font-size:12.5px}\n"
          "th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--bd);vertical-align:top}\n"
          "th{font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);background:var(--surf)}\n"
          ".bar-bg{height:8px;background:var(--bg);border-radius:99px;overflow:hidden;border:1px solid var(--bd)}\n"
          ".bar-fg{height:100%;border-radius:99px}\n"
          ".rbreak{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:10px 0}\n"
          ".rb-item{background:var(--surf);padding:10px 12px;border-radius:8px;border:1px solid var(--bd)}\n"
          ".host-card{background:var(--surf);border:1px solid var(--bd);border-radius:9px;padding:16px;margin:14px 0;page-break-inside:avoid}\n"
          ".host-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid var(--bd);padding-bottom:10px;margin-bottom:10px}\n"
          ".filter-bar{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}\n"
          ".filter-bar input,.filter-bar select{background:var(--surf);color:var(--txt);border:1px solid var(--bd);border-radius:6px;padding:6px 10px;font-size:12.5px}\n"
          ".note-box{background:rgba(250,176,36,.09);border-left:3px solid var(--amb);padding:10px 12px;border-radius:4px;margin:8px 0;font-size:13px}\n"
          ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}\n"
          ".footer{text-align:center;color:var(--dim);font-size:11.5px;margin-top:26px;padding-top:12px;border-top:1px solid var(--bd)}\n"
          "@media print{body{background:#fff;color:#111;padding:0;--bg:#fff;--panel:#fff;--surf:#f5f6f8;--bd:#d0d5dd;--txt:#111;--sec:#444;--dim:#666}"
          ".actions,.filter-bar{display:none!important}.sec,.hdr,.host-card{box-shadow:none}}\n"
          "</style>\n</head>\n<body>\n<div class=\"wrap\">\n", fp);

    /* Header + SVG Risk Gauge (with White-Label Branding & Classification) */
    fputs("<div class=\"hdr\"><div><div class=\"brand\">", fp);
    if (opts->company[0]) {
        dos_fputs_html(fp, opts->company);
        fputs(" · SECURITY AUDIT", fp);
    } else {
        fputs("ASHWIRE · DOSSIER 360° REPORT", fp);
    }
    if (opts->classification[0]) {
        fputs(" &nbsp;<span class=\"pill crit\">", fp);
        dos_fputs_html(fp, opts->classification);
        fputs("</span>", fp);
    }
    fputs("</div><h1>", fp);
    dos_fputs_html(fp, opts->title[0] ? opts->title : "Ashwire Security Report");
    fputs("</h1><div class=\"meta\">", fp);
    if (opts->client[0]) {
        fputs("<span><b>Client:</b> ", fp);
        dos_fputs_html(fp, opts->client);
        fputs("</span>", fp);
    }
    fputs("<span><b>Date:</b> ", fp);
    dos_fputs_html(fp, gen_dt);
    fputs("</span><span><b>Analyst:</b> ", fp);
    dos_fputs_html(fp, opts->analyst[0] ? opts->analyst : "-");
    fputs("</span><span><b>Network:</b> ", fp);
    dos_fputs_html(fp, snap->network_range[0] ? snap->network_range : "-");
    fputs(" (", fp);
    dos_fputs_html(fp, snap->local_iface[0] ? snap->local_iface : "-");
    fputs(")</span><span><b>Scope:</b> ", fp);
    if (single) {
        fputs("Single Host (", fp);
        dos_fputs_html(fp, single->ip);
        fputs(")", fp);
    } else {
        fputs("Full Local Network", fp);
    }
    fputs("</span></div><div class=\"actions\">"
          "<button class=\"btn pri\" onclick=\"window.print()\">Print / Save PDF</button>"
          "<button class=\"btn\" onclick=\"document.body.classList.toggle('light')\">Dark / Light Theme</button>"
          "</div></div>\n", fp);

    fprintf(fp,
            "<div class=\"gauge\">"
            "<svg width=\"104\" height=\"104\" viewBox=\"0 0 104 104\">"
            "<circle cx=\"52\" cy=\"52\" r=\"44\" fill=\"none\" stroke=\"#2b2d34\" stroke-width=\"9\"/>"
            "<circle cx=\"52\" cy=\"52\" r=\"44\" fill=\"none\" stroke=\"%s\" stroke-width=\"9\" "
            "stroke-linecap=\"round\" stroke-dasharray=\"%.2f\" stroke-dashoffset=\"%.2f\" "
            "transform=\"rotate(-90 52 52)\"/>"
            "<text x=\"52\" y=\"50\" text-anchor=\"middle\" fill=\"currentColor\" font-size=\"22\" font-weight=\"700\">%s</text>"
            "<text x=\"52\" y=\"67\" text-anchor=\"middle\" fill=\"#8a847e\" font-size=\"10\">/ 100 RISK</text>"
            "</svg><div><div style=\"font-size:11px;color:var(--dim);text-transform:uppercase\">%s</div>"
            "<div style=\"font-size:26px;font-weight:800;color:%s\">%s</div>"
            "<div style=\"font-size:12px;color:var(--sec)\">",
            gauge_col, circ, dash, gauge_txt,
            single ? "HOST RISK LEVEL" : "NETWORK POSTURE",
            gauge_col,
            single ? dossier_risk_label(single->risk_grade) : snap->posture_letter);
    dos_fputs_html(fp, single ? single->device_type : (snap->mitm_active ? "Active MITM Monitoring" : "Passive Analysis"));
    fputs("</div></div></div></div>\n", fp);

    /* Executive Summary */
    fputs("<div class=\"sec\"><h2>Executive Summary</h2><p style=\"margin:0;color:var(--sec)\">", fp);
    dos_fputs_html(fp, exec_txt);
    fputs("</p>", fp);

    /* Inline SVG Risk Trend Chart from SQLite3 risk_snapshots */
    if (!single) {
        StorageRiskPoint pts[30];
        int pn = storage_load_risk_snapshots(pts, 30);
        if (pn >= 2) {
            fputs("<h3 style=\"margin-top:16px\">Historical Risk Score Trend</h3>"
                  "<svg width=\"100%\" height=\"110\" viewBox=\"0 0 600 110\" style=\"background:var(--surf);border:1px solid var(--bd);border-radius:6px\">"
                  "<line x1=\"32\" y1=\"20\" x2=\"586\" y2=\"20\" stroke=\"#2b2d34\" stroke-dasharray=\"3,3\"/>"
                  "<line x1=\"32\" y1=\"55\" x2=\"586\" y2=\"55\" stroke=\"#2b2d34\" stroke-dasharray=\"3,3\"/>"
                  "<line x1=\"32\" y1=\"90\" x2=\"586\" y2=\"90\" stroke=\"#2b2d34\"/>"
                  "<text x=\"6\" y=\"24\" fill=\"#8a847e\" font-size=\"9\">100</text>"
                  "<text x=\"10\" y=\"59\" fill=\"#8a847e\" font-size=\"9\">50</text>"
                  "<text x=\"16\" y=\"94\" fill=\"#8a847e\" font-size=\"9\">0</text>"
                  "<polyline fill=\"none\" stroke=\"#fab024\" stroke-width=\"2.2\" points=\"", fp);
            for (int i = 0; i < pn; i++) {
                float x = 36.0f + (546.0f * (float)i) / (float)(pn - 1);
                float sc = pts[i].avg_score;
                if (sc < 0.0f) sc = 0.0f;
                if (sc > 100.0f) sc = 100.0f;
                float y = 90.0f - (sc * 0.70f);
                fprintf(fp, "%.1f,%.1f ", x, y);
            }
            fputs("\"/>", fp);
            for (int i = 0; i < pn; i++) {
                float x = 36.0f + (546.0f * (float)i) / (float)(pn - 1);
                float sc = pts[i].avg_score;
                if (sc < 0.0f) sc = 0.0f;
                if (sc > 100.0f) sc = 100.0f;
                float y = 90.0f - (sc * 0.70f);
                fprintf(fp, "<circle cx=\"%.1f\" cy=\"%.1f\" r=\"3.2\" fill=\"#f54844\"/>", x, y);
            }
            fputs("</svg>", fp);
        }
    }

    /* Compliance Mapping Matrix (CIS v8, ISO 27001:2022, NIS2, KVKK) — 12 Evidence-Backed Controls */
    if (opts->inc_compliance) {
        DossierComplianceRow crows[20];
        int cn = dossier_build_compliance(snap, crows, 20);
        fputs("<h3 style=\"margin-top:16px\">Evidence-Backed Compliance Control Matrix (CIS v8 · ISO 27001:2022 · NIS2 · KVKK)</h3>"
              "<table><thead><tr><th>Control Domain</th><th>CIS v8</th><th>ISO 27001:2022</th><th>NIS2 / KVKK</th><th>Status</th><th>Live Evidence</th><th>Remediation</th></tr></thead><tbody>", fp);
        for (int ci = 0; ci < cn; ci++) {
            const char *pcls = (strcmp(crows[ci].status, DOSSIER_NOT_MEASURED) == 0) ? "info"
                             : (strcmp(crows[ci].status, "FAIL") == 0) ? "crit"
                             : (strcmp(crows[ci].status, "WARN") == 0) ? "med" : "low";
            fputs("<tr><td><b>", fp); dos_fputs_html(fp, crows[ci].domain);
            fputs("</b></td><td class=\"mono\">", fp); dos_fputs_html(fp, crows[ci].cis_v8);
            fputs("</td><td class=\"mono\">", fp); dos_fputs_html(fp, crows[ci].iso_27001);
            fputs("</td><td class=\"mono\">", fp); dos_fputs_html(fp, crows[ci].nis2_kvkk);
            fprintf(fp, "</td><td><span class=\"pill %s\">", pcls);
            dos_fputs_html(fp, crows[ci].status);
            fputs("</span></td><td>", fp); dos_fputs_html(fp, crows[ci].evidence);
            fputs("</td><td class=\"mono\">", fp); dos_fputs_html(fp, crows[ci].remediation);
            fputs("</td></tr>\n", fp);
        }
        fputs("</tbody></table>", fp);
    }
    fputs("</div>\n", fp);

    /* KPI Cards */
    if (!single) {
        fprintf(fp,
                "<div class=\"kpi-grid\">"
                "<div class=\"kpi\"><div class=\"k\">Total Hosts</div><div class=\"v\">%d</div><div class=\"s\">%d on watchlist</div></div>"
                "<div class=\"kpi\"><div class=\"k\">Critical / High</div><div class=\"v\" style=\"color:%s\">%d / %d</div><div class=\"s\">Avg Risk: %d/100</div></div>"
                "<div class=\"kpi\"><div class=\"k\">WARDEN Alerts</div><div class=\"v\" style=\"color:%s\">%d</div><div class=\"s\">%d correlated incidents</div></div>"
                "<div class=\"kpi\"><div class=\"k\">SONAR Ports / CVEs</div><div class=\"v\" style=\"color:%s\">%d / %d</div><div class=\"s\">%d critical CVEs</div></div>"
                "<div class=\"kpi\"><div class=\"k\">ARBITER / AEGIS</div><div class=\"v\" style=\"color:#fab024\">%lu / %d</div><div class=\"s\">blocks / active responses</div></div>"
                "</div>\n",
                snap->host_count, snap->mon_count,
                (snap->cnt_critical > 0) ? "#f54844" : "#26d67e",
                snap->cnt_critical, snap->cnt_high, snap->risk_avg,
                (snap->total_alerts > 0) ? "#ff842c" : "#26d67e",
                snap->total_alerts, snap->total_incidents,
                (snap->total_crit_vulns > 0) ? "#f54844" : "#fab024",
                snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
                snap->total_arb_hits, snap->total_aegis_active);

        /* SVG Risk Distribution Bar */
        int tot_h = snap->host_count > 0 ? snap->host_count : 1;
        fputs("<div class=\"sec\"><h2>Network Risk Distribution</h2>"
              "<svg width=\"100%\" height=\"26\" viewBox=\"0 0 600 26\" preserveAspectRatio=\"none\" style=\"border-radius:6px;overflow:hidden\">\n", fp);
        double x = 0.0;
        const int cnts[6] = { snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean, snap->cnt_unmeasured };
        const char *cols[6] = { "#f54844", "#ff842c", "#fab024", "#5eb878", "#26d67e", "#8a847e" };
        for (int c = 0; c < 6; c++) {
            double w = 600.0 * ((double)cnts[c] / (double)tot_h);
            if (w > 0.5) {
                fprintf(fp, "<rect x=\"%.1f\" y=\"0\" width=\"%.1f\" height=\"26\" fill=\"%s\"/>", x, w, cols[c]);
                x += w;
            }
        }
        fprintf(fp, "</svg><div class=\"meta\" style=\"margin-top:8px\">"
                    "<span class=\"pill crit\">CRITICAL: %d</span>"
                    "<span class=\"pill high\">HIGH: %d</span>"
                    "<span class=\"pill med\">MEDIUM: %d</span>"
                    "<span class=\"pill low\">LOW: %d</span>"
                    "<span class=\"pill clean\">CLEAN: %d</span>"
                    "<span class=\"pill info\">NOT MEASURED: %d</span></div></div>\n",
                snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean, snap->cnt_unmeasured);
    }

    /* Network Inventory Table */
    if (!single && opts->inc_inventory) {
        fputs("<div class=\"sec\"><h2>Network Inventory &amp; Risk Ranking</h2>"
              "<div class=\"filter-bar\">"
              "<input id=\"invQ\" placeholder=\"Search IP, MAC, vendor, hostname...\" oninput=\"fltInv()\">"
              "<select id=\"invG\" onchange=\"fltInv()\">"
              "<option value=\"\">All Risk Levels</option>"
              "<option value=\"crit\">Critical</option><option value=\"high\">High</option>"
              "<option value=\"med\">Medium</option><option value=\"low\">Low</option>"
              "<option value=\"clean\">Clean</option><option value=\"info\">Not measured</option></select></div>"
              "<table id=\"invTbl\"><thead><tr><th>Host / IP</th><th>MAC &amp; Vendor</th><th>Type / OS</th>"
              "<th>Risk</th><th>Ports / CVEs</th><th>IDS</th><th>Status</th></tr></thead><tbody>\n", fp);
        for (int i = 0; i < snap->host_count; i++) {
            const DossierHost *h = &snap->hosts[i];
            fprintf(fp, "<tr data-g=\"%s\"><td><b class=\"mono\">", dos_grade_css(h->risk_grade));
            dos_fputs_html(fp, h->ip);
            fputs("</b>", fp);
            if (h->hostname[0]) {
                fputs("<br><span style=\"color:var(--dim)\">", fp);
                dos_fputs_html(fp, h->hostname);
                fputs("</span>", fp);
            }
            if (opts->inc_notes && h->analyst_tag[0]) {
                fputs(" <span class=\"pill med\">", fp);
                dos_fputs_html(fp, h->analyst_tag);
                fputs("</span>", fp);
            }
            fputs("</td><td class=\"mono\">", fp);
            dos_fputs_html(fp, h->mac[0] ? h->mac : "-");
            fputs("<br><span style=\"color:var(--sec);font-family:inherit\">", fp);
            dos_fputs_html(fp, h->vendor[0] ? h->vendor : "-");
            fputs("</span></td><td>", fp);
            dos_fputs_html(fp, h->device_type);
            if (h->os_guess[0]) {
                fputs("<br><span style=\"color:var(--dim)\">", fp);
                dos_fputs_html(fp, h->os_guess);
                fputs("</span>", fp);
            }
            if (h->risk_grade == DOSSIER_RISK_UNKNOWN) {
                fprintf(fp, "</td><td><span class=\"pill info\">NOT MEASURED</span></td>");
            } else {
                fprintf(fp, "</td><td><span class=\"pill %s\">%d · %s</span></td>",
                        dos_grade_css(h->risk_grade), h->risk_total, dossier_risk_label(h->risk_grade));
            }
            fprintf(fp, "<td>%d ports · %d CVEs</td><td>%d alerts</td><td>%s%s%s%s</td></tr>\n",
                    h->open_ports_total, h->vuln_total, h->alert_total,
                    h->is_gateway ? "GW " : "",
                    h->is_local ? "LOCAL " : "",
                    h->is_arp_blocked ? "ARP-CUT " : "",
                    h->aegis_active_count > 0 ? "AEGIS " : (h->is_monitored ? "WATCHED" : "UNWATCHED"));
        }
        fputs("</tbody></table></div>\n", fp);
    }

    /* Detailed 360 Host Profiles */
    fputs("<div class=\"sec\"><h2>Host 360° Security Profiles</h2>\n", fp);
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        fputs("<div class=\"host-card\"><div class=\"host-top\"><div>"
              "<span class=\"mono\" style=\"font-size:16px;font-weight:700\">", fp);
        dos_fputs_html(fp, h->ip);
        fputs("</span> ", fp);
        if (h->hostname[0]) {
            fputs("<span style=\"color:var(--sec)\">(", fp);
            dos_fputs_html(fp, h->hostname);
            fputs(")</span> ", fp);
        }
        if (h->is_gateway) fputs("<span class=\"pill med\">GATEWAY</span> ", fp);
        if (h->is_local)   fputs("<span class=\"pill low\">THIS HOST</span> ", fp);
        if (h->is_arp_blocked) fputs("<span class=\"pill crit\">ARP CUT</span> ", fp);
        if (h->aegis_protected) fputs("<span class=\"pill low\">AEGIS PROTECTED</span> ", fp);
        if (opts->inc_notes && h->analyst_tag[0]) {
            fputs("<span class=\"pill med\">", fp);
            dos_fputs_html(fp, h->analyst_tag);
            fputs("</span> ", fp);
        }
        fputs("<div style=\"font-size:12px;color:var(--dim);margin-top:3px\">", fp);
        dos_fputs_html(fp, h->device_type);
        if (h->mac[0]) { fputs(" · ", fp); dos_fputs_html(fp, h->mac); }
        if (h->vendor[0]) { fputs(" · ", fp); dos_fputs_html(fp, h->vendor); }
        if (h->os_guess[0]) { fputs(" · OS: ", fp); dos_fputs_html(fp, h->os_guess); }
        if (h->risk_grade == DOSSIER_RISK_UNKNOWN) {
            fputs("</div></div><div><span class=\"pill info\" style=\"font-size:13px\">RISK NOT MEASURED</span></div></div>\n", fp);
        } else {
            fprintf(fp, "</div></div><div><span class=\"pill %s\" style=\"font-size:13px\">RISK %d/100 · %s</span></div></div>\n",
                    dos_grade_css(h->risk_grade), h->risk_total, dossier_risk_label(h->risk_grade));
        }

        /* 4-component risk breakdown */
        fprintf(fp,
                "<div class=\"rbreak\">"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>WARDEN IDS</b><span>%d / 65</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#f54844\"></div></div></div>"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>SONAR Ports &amp; CVEs</b><span>%d / 35</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#ff842c\"></div></div></div>"
                "</div><div style=\"font-size:12px;color:var(--sec);margin-bottom:6px\"><b>Risk Summary:</b> ",
                h->risk_warden, (h->risk_warden * 100) / 65,
                h->risk_sonar,  (h->risk_sonar  * 100) / 35);
        dos_fputs_html(fp, h->risk_reasons);
        fputs("</div>\n", fp);

        if (opts->inc_notes && h->analyst_note[0]) {
            fputs("<div class=\"note-box\"><b>Analyst Note:</b> ", fp);
            dos_fputs_html(fp, h->analyst_note);
            fputs("</div>\n", fp);
        }

        /* SONAR Ports & CVEs */
        if (opts->inc_sonar && (h->port_count > 0 || h->cve_count > 0)) {
            fputs("<h3>SONAR · Open Ports &amp; Vulnerabilities</h3>", fp);
            if (h->port_count > 0) {
                fputs("<table><thead><tr><th>Port</th><th>Service</th><th>Product / Version</th><th>Details</th></tr></thead><tbody>", fp);
                for (int p = 0; p < h->port_count; p++) {
                    const DossierPort *dp = &h->ports[p];
                    fprintf(fp, "<tr><td class=\"mono\"><b>%d</b>%s</td><td>", dp->port, dp->is_ssl ? " (TLS)" : "");
                    dos_fputs_html(fp, dp->service);
                    fputs("</td><td>", fp);
                    dos_fputs_html(fp, dp->product[0] ? dp->product : "-");
                    if (dp->version[0]) { fputc(' ', fp); dos_fputs_html(fp, dp->version); }
                    fputs("</td><td style=\"color:var(--sec)\">", fp);
                    dos_fputs_html(fp, dp->info[0] ? dp->info : "-");
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
            if (h->cve_count > 0) {
                fputs("<table style=\"margin-top:8px\"><thead><tr><th>CVE</th><th>CVSS</th><th>Port</th><th>Description &amp; Remediation</th></tr></thead><tbody>", fp);
                for (int c = 0; c < h->cve_count; c++) {
                    const DossierCve *dc = &h->cves[c];
                    fputs("<tr><td class=\"mono\"><b>", fp);
                    dos_fputs_html(fp, dc->cve_id);
                    fprintf(fp, "</b></td><td><span class=\"pill %s\">%.1f</span></td><td class=\"mono\">%d</td><td>",
                            dos_sev_css(dos_sev_rank(dc->severity)), dc->cvss, dc->port);
                    dos_fputs_html(fp, dc->description);
                    if (dc->recommendation[0]) {
                        fputs("<br><span style=\"color:var(--grn)\"><b>Remediation:</b> ", fp);
                        dos_fputs_html(fp, dc->recommendation);
                        fputs("</span>", fp);
                    }
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* WARDEN Alerts & Incidents */
        if (opts->inc_warden && (h->alert_count > 0 || h->incident_count > 0)) {
            fputs("<h3>WARDEN · IDS Alerts &amp; Correlation</h3>", fp);
            if (h->alert_count > 0) {
                fputs("<table><thead><tr><th>Time</th><th>Severity</th><th>Signature</th><th>Peer IP</th><th>Conf</th><th>Description</th></tr></thead><tbody>", fp);
                for (int a = 0; a < h->alert_count; a++) {
                    const DossierAlert *da = &h->alerts[a];
                    fputs("<tr><td class=\"mono\">", fp);
                    dos_fputs_html(fp, da->timestamp[0] ? da->timestamp : "-");
                    fprintf(fp, "</td><td><span class=\"pill %s\">%s</span></td><td><b>",
                            dos_sev_css(da->sev_rank), dossier_sev_label(da->sev_rank));
                    dos_fputs_html(fp, da->sig_name);
                    fprintf(fp, "</b></td><td class=\"mono\">%s ", da->is_attacker ? "→" : "←");
                    dos_fputs_html(fp, da->other_ip);
                    fprintf(fp, "</td><td>%u%%</td><td>", (unsigned)da->confidence);
                    dos_fputs_html(fp, da->description);
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* ARBITER Domains */
        if (opts->inc_arbiter && (h->domain_count > 0 || h->is_rate_limited || h->arb_rule_count > 0)) {
            fprintf(fp, "<h3>ARBITER · Domain Observations (%d) &amp; Policies (%d rules · %lu blocks%s)</h3>",
                    h->domain_total, h->arb_rule_count, h->arb_hits,
                    h->is_rate_limited ? " · Rate Limit Active" : "");
            if (h->domain_count > 0) {
                fputs("<table><thead><tr><th>Domain</th><th>Hits</th><th>Status</th></tr></thead><tbody>", fp);
                for (int d = 0; d < h->domain_count; d++) {
                    fputs("<tr><td class=\"mono\">", fp);
                    dos_fputs_html(fp, h->domains[d].domain);
                    fprintf(fp, "</td><td>%lu</td><td><span class=\"pill %s\">%s</span></td></tr>\n",
                            h->domains[d].count,
                            h->domains[d].blocked ? "crit" : "clean",
                            h->domains[d].blocked ? "BLOCKED" : "ALLOWED");
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* AEGIS Autonomous Responses */
        if (opts->inc_aegis && h->aegis_event_count > 0) {
            fputs("<h3>AEGIS · Autonomous Response History</h3>"
                  "<table><thead><tr><th>Time</th><th>Rule</th><th>Status</th><th>Detail</th></tr></thead><tbody>", fp);
            for (int e = 0; e < h->aegis_event_count; e++) {
                char et[16];
                dos_fmt_hms(h->aegis_events[e].created_ts, et, sizeof(et));
                fprintf(fp, "<tr><td class=\"mono\">%s</td><td><b>", et);
                dos_fputs_html(fp, h->aegis_events[e].rule_name);
                fputs("</b></td><td><span class=\"pill med\">", fp);
                dos_fputs_html(fp, aegis_status_name(h->aegis_events[e].status));
                fputs("</span></td><td>", fp);
                dos_fputs_html(fp, h->aegis_events[e].detail[0] ? h->aegis_events[e].detail : h->aegis_events[e].outcome);
                fputs("</td></tr>\n", fp);
            }
            fputs("</tbody></table>\n", fp);
        }

        fputs("</div>\n", fp);
    }
    fputs("</div>\n", fp);

    /* Automated Hardening & Remediation Recommendations */
    if (opts->inc_recommendations) {
        fputs("<div class=\"sec\"><h2>Prioritized Hardening &amp; Remediation Actions</h2>", fp);
        int shown = 0;
        fputs("<table><thead><tr><th>Priority</th><th>Source</th><th>Target</th><th>Finding &amp; Recommended Action</th></tr></thead><tbody>\n", fp);
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            shown++;
            fprintf(fp, "<tr><td><span class=\"pill %s\">%s</span></td><td>",
                    dos_sev_css(r->priority), dossier_sev_label(r->priority));
            dos_fputs_html(fp, r->category);
            fputs("</td><td class=\"mono\">", fp);
            dos_fputs_html(fp, r->host_ip);
            fputs("</td><td><b>", fp);
            dos_fputs_html(fp, r->title);
            fputs("</b><br><span style=\"color:var(--sec)\">", fp);
            dos_fputs_html(fp, r->action);
            fputs("</span></td></tr>\n", fp);
        }
        if (shown == 0) {
            fputs("<tr><td colspan=\"4\" style=\"color:var(--grn)\">No critical or urgent hardening actions required.</td></tr>\n", fp);
        }
        fputs("</tbody></table></div>\n", fp);
    }

    /* Unified Chronological Timeline */
    if (opts->inc_timeline) {
        fputs("<div class=\"sec\"><h2>Unified Event Timeline</h2>"
              "<div class=\"filter-bar\">"
              "<input id=\"tlQ\" placeholder=\"Search timeline...\" oninput=\"fltTl()\">"
              "<select id=\"tlS\" onchange=\"fltTl()\">"
              "<option value=\"\">All Sources</option>"
              "<option value=\"WARDEN\">WARDEN</option><option value=\"SONAR\">SONAR</option>"
              "<option value=\"ARBITER\">ARBITER</option><option value=\"AEGIS\">AEGIS</option>"
              "<option value=\"INVENTORY\">INVENTORY</option></select></div>"
              "<table id=\"tlTbl\"><thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Host</th><th>Event</th><th>Detail</th></tr></thead><tbody>\n", fp);
        int shown = 0;
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            shown++;
            const char *sl = dossier_source_label(ev->source);
            fprintf(fp, "<tr data-s=\"%s\"><td class=\"mono\">", sl);
            dos_fputs_html(fp, ev->time_str);
            fprintf(fp, "</td><td><b>%s</b></td><td><span class=\"pill %s\">%s</span></td><td class=\"mono\">",
                    sl, dos_sev_css(ev->severity), dossier_sev_label(ev->severity));
            dos_fputs_html(fp, ev->host_ip);
            fputs("</td><td><b>", fp);
            dos_fputs_html(fp, ev->title);
            fputs("</b></td><td style=\"color:var(--sec)\">", fp);
            dos_fputs_html(fp, ev->detail);
            fputs("</td></tr>\n", fp);
        }
        if (shown == 0) {
            fputs("<tr><td colspan=\"6\" style=\"color:var(--dim)\">No recorded timeline events.</td></tr>\n", fp);
        }
        fputs("</tbody></table></div>\n", fp);
    }

    fputs("<div class=\"footer\">Generated locally by Ashwire DOSSIER 360° Audit Engine · ", fp);
    dos_fputs_html(fp, gen_dt);
    fputs("</div></div>\n<script>\n"
          "function fltInv(){var q=(document.getElementById('invQ').value||'').toLowerCase();"
          "var g=document.getElementById('invG').value;document.querySelectorAll('#invTbl tbody tr').forEach(function(r){"
          "var ok=(!g||r.dataset.g===g)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}\n"
          "function fltTl(){var q=(document.getElementById('tlQ').value||'').toLowerCase();"
          "var s=document.getElementById('tlS').value;document.querySelectorAll('#tlTbl tbody tr').forEach(function(r){"
          "var ok=(!s||r.dataset.s===s)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}\n"
          "</script>\n</body>\n</html>\n", fp);
    return 0;
}

/* ===== 2. Markdown (.md) Rapor Uretici ===== */
static int dos_export_md(FILE *fp, const DossierSnapshot *snap,
                         const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32], auto_sum[768];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    fprintf(fp, "# %s\n\n", opts->title[0] ? opts->title : "Ashwire DOSSIER Report");
    fprintf(fp, "- **Generated:** %s\n", gen_dt);
    fprintf(fp, "- **Analyst:** %s\n", opts->analyst[0] ? opts->analyst : "-");
    if (opts->company[0]) { fputs("- **Prepared by:** ", fp); dos_fputs_md(fp, opts->company); fputc('\n', fp); }
    if (opts->client[0]) { fputs("- **Prepared for:** ", fp); dos_fputs_md(fp, opts->client); fputc('\n', fp); }
    if (opts->classification[0]) { fputs("- **Classification:** ", fp); dos_fputs_md(fp, opts->classification); fputc('\n', fp); }
    fprintf(fp, "- **Network / Interface:** `%s` (`%s`)\n",
            snap->network_range[0] ? snap->network_range : "-",
            snap->local_iface[0] ? snap->local_iface : "-");
    if (single) {
        if (single->risk_grade == DOSSIER_RISK_UNKNOWN)
            fprintf(fp, "- **Scope:** Single Host (`%s` · Risk **Not measured**)\n\n", single->ip);
        else
            fprintf(fp, "- **Scope:** Single Host (`%s` · Risk `%d/100` — **%s**)\n\n",
                    single->ip, single->risk_total, dossier_risk_label(single->risk_grade));
    } else {
        fprintf(fp, "- **Scope:** Full Network (%d hosts · Posture **%s** · Avg Risk `%d/100` · Peak `%d/100`)\n\n",
                snap->host_count, snap->posture_letter, snap->risk_avg, snap->risk_max);
    }

    fprintf(fp, "## Executive Summary\n\n%s\n\n", exec_txt);

    if (opts->inc_compliance) {
        DossierComplianceRow crows[20];
        int cn = dossier_build_compliance(snap, crows, 20);
        fprintf(fp, "## Compliance Control Matrix (CIS v8 · ISO 27001:2022 · NIS2 · KVKK)\n\n"
                    "| Control Domain | CIS v8 | ISO 27001 | NIS2 / KVKK | Status | Evidence |\n"
                    "|---|---|---|---|---|---|\n");
        for (int ci = 0; ci < cn; ci++) {
            fputs("| ", fp); dos_fputs_md(fp, crows[ci].domain);
            fputs(" | `", fp); dos_fputs_md(fp, crows[ci].cis_v8);
            fputs("` | `", fp); dos_fputs_md(fp, crows[ci].iso_27001);
            fputs("` | `", fp); dos_fputs_md(fp, crows[ci].nis2_kvkk);
            fputs("` | **", fp); dos_fputs_md(fp, crows[ci].status);
            fputs("** | ", fp); dos_fputs_md(fp, crows[ci].evidence);
            fputs(" |\n", fp);
        }
        fputc('\n', fp);
    }

    if (!single) {
        fprintf(fp, "| Metric | Value |\n|---|---|\n");
        fprintf(fp, "| Total Hosts / Watchlist | %d / %d |\n", snap->host_count, snap->mon_count);
        fprintf(fp, "| Risk Distribution | Critical: %d · High: %d · Medium: %d · Low: %d · Clean: %d · Not measured: %d |\n",
                snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean, snap->cnt_unmeasured);
        fprintf(fp, "| WARDEN Alerts / Incidents | %d / %d |\n", snap->total_alerts, snap->total_incidents);
        fprintf(fp, "| SONAR Open Ports / CVEs | %d / %d (%d critical) |\n",
                snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns);
        fprintf(fp, "| ARBITER Rules / Blocks | %d / %lu |\n", snap->total_arb_rules, snap->total_arb_hits);
        fprintf(fp, "| AEGIS Mode / Active Responses | %s / %d |\n\n",
                aegis_mode_name(snap->aegis_mode), snap->total_aegis_active);
    }

    if (!single && opts->inc_inventory) {
        fprintf(fp, "## Network Inventory\n\n"
                    "| IP | MAC | Vendor / Type | Risk | Ports/CVEs | IDS | Status |\n"
                    "|---|---|---|---|---|---|---|\n");
        for (int i = 0; i < snap->host_count; i++) {
            const DossierHost *h = &snap->hosts[i];
            fprintf(fp, "| `%s` | `%s` | ", h->ip, h->mac[0] ? h->mac : "-");
            dos_fputs_md(fp, h->vendor[0] ? h->vendor : h->device_type);
            if (h->risk_grade == DOSSIER_RISK_UNKNOWN) {
                fprintf(fp, " | Not measured | %d / %d | %d | %s |\n",
                        h->open_ports_total, h->vuln_total, h->alert_total,
                        h->is_arp_blocked ? "ARP CUT" : (h->is_monitored ? "WATCHED" : "UNWATCHED"));
            } else {
                fprintf(fp, " | **%d** (%s) | %d / %d | %d | %s |\n",
                        h->risk_total, dossier_risk_label(h->risk_grade),
                        h->open_ports_total, h->vuln_total, h->alert_total,
                        h->is_arp_blocked ? "ARP CUT" : (h->is_monitored ? "WATCHED" : "UNWATCHED"));
            }
        }
        fputc('\n', fp);
    }

    fprintf(fp, "## Host 360° Profiles\n\n");
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        if (h->risk_grade == DOSSIER_RISK_UNKNOWN)
            fprintf(fp, "### `%s` — %s (Risk: Not measured)\n\n", h->ip, h->device_type);
        else
            fprintf(fp, "### `%s` — %s (Risk: %d/100 · %s)\n\n",
                    h->ip, h->device_type, h->risk_total, dossier_risk_label(h->risk_grade));
        fprintf(fp, "- **Identity:** MAC `%s` · Vendor: %s · Hostname: %s · OS: %s\n",
                h->mac[0] ? h->mac : "-", h->vendor[0] ? h->vendor : "-",
                h->hostname[0] ? h->hostname : "-", h->os_guess[0] ? h->os_guess : "-");
        fprintf(fp, "- **Risk Breakdown:** WARDEN `%d/65` · SONAR `%d/35` (%s)\n",
                h->risk_warden, h->risk_sonar, h->risk_reasons);
        if (opts->inc_notes && (h->analyst_tag[0] || h->analyst_note[0])) {
            fprintf(fp, "- **Analyst Tag / Note:** `%s` — %s\n",
                    h->analyst_tag[0] ? h->analyst_tag : "-",
                    h->analyst_note[0] ? h->analyst_note : "-");
        }
        fputc('\n', fp);

        if (opts->inc_sonar && h->port_count > 0) {
            fprintf(fp, "#### Open Ports & Services\n| Port | Service | Product / Version | Details |\n|---|---|---|---|\n");
            for (int p = 0; p < h->port_count; p++) {
                fprintf(fp, "| `%d` | ", h->ports[p].port);
                dos_fputs_md(fp, h->ports[p].service);
                fputs(" | ", fp);
                dos_fputs_md(fp, h->ports[p].product[0] ? h->ports[p].product : "-");
                if (h->ports[p].version[0]) { fputc(' ', fp); dos_fputs_md(fp, h->ports[p].version); }
                fputs(" | ", fp);
                dos_fputs_md(fp, h->ports[p].info[0] ? h->ports[p].info : "-");
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
        if (opts->inc_sonar && h->cve_count > 0) {
            fprintf(fp, "#### Matched CVEs\n| CVE | CVSS | Port | Description | Remediation |\n|---|---|---|---|---|\n");
            for (int c = 0; c < h->cve_count; c++) {
                fprintf(fp, "| `%s` | %.1f | %d | ", h->cves[c].cve_id, h->cves[c].cvss, h->cves[c].port);
                dos_fputs_md(fp, h->cves[c].description);
                fputs(" | ", fp);
                dos_fputs_md(fp, h->cves[c].recommendation);
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
        if (opts->inc_warden && h->alert_count > 0) {
            fprintf(fp, "#### WARDEN IDS Alerts\n| Time | Severity | Signature | Peer IP | Confidence |\n|---|---|---|---|---|\n");
            for (int a = 0; a < h->alert_count; a++) {
                fprintf(fp, "| %s | %s | ", h->alerts[a].timestamp, dossier_sev_label(h->alerts[a].sev_rank));
                dos_fputs_md(fp, h->alerts[a].sig_name);
                fprintf(fp, " | `%s` | %u%% |\n", h->alerts[a].other_ip, (unsigned)h->alerts[a].confidence);
            }
            fputc('\n', fp);
        }
        if (opts->inc_arbiter && h->domain_count > 0) {
            fprintf(fp, "#### ARBITER Observed Domains\n| Domain | Hits | Status |\n|---|---|---|\n");
            for (int d = 0; d < h->domain_count; d++) {
                fputs("| `", fp);
                dos_fputs_md(fp, h->domains[d].domain);
                fprintf(fp, "` | %lu | %s |\n", h->domains[d].count, h->domains[d].blocked ? "BLOCKED" : "ALLOWED");
            }
            fputc('\n', fp);
        }
        if (opts->inc_aegis && h->aegis_event_count > 0) {
            fprintf(fp, "#### AEGIS Autonomous Responses\n| Time | Rule | Status | Detail |\n|---|---|---|---|\n");
            for (int e = 0; e < h->aegis_event_count; e++) {
                char et[16];
                dos_fmt_hms(h->aegis_events[e].created_ts, et, sizeof(et));
                fprintf(fp, "| %s | ", et);
                dos_fputs_md(fp, h->aegis_events[e].rule_name);
                fprintf(fp, " | %s | ", aegis_status_name(h->aegis_events[e].status));
                dos_fputs_md(fp, h->aegis_events[e].detail[0] ? h->aegis_events[e].detail : h->aegis_events[e].outcome);
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
    }

    if (opts->inc_recommendations) {
        fprintf(fp, "## Prioritized Hardening & Remediation Actions\n\n");
        int n = 0;
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            n++;
            fprintf(fp, "%d. **[%s · %s · `%s`]** **%s** — %s\n",
                    n, dossier_sev_label(r->priority), r->category, r->host_ip, r->title, r->action);
        }
        if (n == 0) fprintf(fp, "_No critical or urgent hardening actions required._\n");
        fputc('\n', fp);
    }

    if (opts->inc_timeline) {
        fprintf(fp, "## Unified Event Timeline\n\n"
                    "| Time | Source | Severity | Host | Event | Detail |\n"
                    "|---|---|---|---|---|---|\n");
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            fprintf(fp, "| %s | %s | %s | `%s` | ",
                    ev->time_str, dossier_source_label(ev->source),
                    dossier_sev_label(ev->severity), ev->host_ip);
            dos_fputs_md(fp, ev->title);
            fputs(" | ", fp);
            dos_fputs_md(fp, ev->detail);
            fputs(" |\n", fp);
        }
        fputc('\n', fp);
    }
    return 0;
}

/* ===== 3. JSON (.json) Rapor Uretici ===== */
static int dos_export_json(FILE *fp, const DossierSnapshot *snap,
                           const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32], auto_sum[768];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    fputs("{\n  \"meta\": {\n    \"generator\": \"Ashwire DOSSIER\",\n    \"generated_at\": ", fp);
    dos_fputs_json(fp, gen_dt);
    fputs(",\n    \"title\": ", fp);
    dos_fputs_json(fp, opts->title);
    fputs(",\n    \"analyst\": ", fp);
    dos_fputs_json(fp, opts->analyst);
    fputs(",\n    \"company\": ", fp);
    dos_fputs_json(fp, opts->company);
    fputs(",\n    \"client\": ", fp);
    dos_fputs_json(fp, opts->client);
    fputs(",\n    \"classification\": ", fp);
    dos_fputs_json(fp, opts->classification);
    fputs(",\n    \"scope\": ", fp);
    dos_fputs_json(fp, single ? "host" : "network");
    fputs(",\n    \"target_ip\": ", fp);
    dos_fputs_json(fp, single ? single->ip : "*");
    fputs(",\n    \"executive_summary\": ", fp);
    dos_fputs_json(fp, exec_txt);
    fputs("\n  },\n  \"network\": {\n    \"range\": ", fp);
    dos_fputs_json(fp, snap->network_range);
    fputs(",\n    \"interface\": ", fp);
    dos_fputs_json(fp, snap->local_iface);
    fputs(",\n    \"gateway_ip\": ", fp);
    dos_fputs_json(fp, snap->gateway_ip);
    fputs(",\n    \"local_ip\": ", fp);
    dos_fputs_json(fp, snap->local_ip);
    fprintf(fp, ",\n    \"posture_grade\": \"%s\",\n    \"posture_basis\": ", snap->posture_letter);
    dos_fputs_json(fp, snap->posture_basis);
    fprintf(fp, ",\n"
                "    \"devices_to_measure\": %d,\n    \"devices_port_scanned\": %d,\n    \"devices_traffic_seen\": %d,\n    \"risk_avg\": %d,\n    \"risk_max\": %d,\n"
                "    \"host_count\": %d,\n    \"alerts_total\": %d,\n    \"incidents_total\": %d,\n"
                "    \"open_ports_total\": %d,\n    \"vulns_total\": %d,\n    \"crit_vulns_total\": %d,\n"
                "    \"arbiter_hits\": %lu,\n    \"aegis_active\": %d\n  },\n",
            snap->cov_devices, snap->cov_scanned, snap->cov_traffic,
            snap->risk_avg, snap->risk_max, snap->host_count, snap->total_alerts, snap->total_incidents,
            snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
            snap->total_arb_hits, snap->total_aegis_active);

    fputs("  \"hosts\": [\n", fp);
    int hfirst = 1;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        if (!hfirst) fputs(",\n", fp);
        hfirst = 0;
        fputs("    {\n      \"ip\": ", fp); dos_fputs_json(fp, h->ip);
        fputs(", \"mac\": ", fp); dos_fputs_json(fp, h->mac);
        fputs(", \"vendor\": ", fp); dos_fputs_json(fp, h->vendor);
        fputs(", \"hostname\": ", fp); dos_fputs_json(fp, h->hostname);
        fputs(", \"device_type\": ", fp); dos_fputs_json(fp, h->device_type);
        fputs(", \"os_guess\": ", fp); dos_fputs_json(fp, h->os_guess);
        fprintf(fp, ",\n      \"risk\": {\"measured\": %s, \"total\": %d, \"grade\": \"%s\", \"warden\": %d, \"sonar\": %d, \"reasons\": ",
                h->risk_grade != DOSSIER_RISK_UNKNOWN ? "true" : "false",
                h->risk_total, dossier_risk_label(h->risk_grade),
                h->risk_warden, h->risk_sonar);
        dos_fputs_json(fp, h->risk_reasons);
        fputs("},\n", fp);
        if (opts->inc_notes) {
            fputs("      \"analyst\": {\"tag\": ", fp); dos_fputs_json(fp, h->analyst_tag);
            fputs(", \"note\": ", fp); dos_fputs_json(fp, h->analyst_note);
            fputs("},\n", fp);
        }
        /* SONAR */
        fputs("      \"ports\": [", fp);
        if (opts->inc_sonar) {
            for (int p = 0; p < h->port_count; p++) {
                if (p > 0) fputs(", ", fp);
                fprintf(fp, "{\"port\": %d, \"service\": ", h->ports[p].port);
                dos_fputs_json(fp, h->ports[p].service);
                fputs(", \"product\": ", fp); dos_fputs_json(fp, h->ports[p].product);
                fputs(", \"version\": ", fp); dos_fputs_json(fp, h->ports[p].version);
                fputc('}', fp);
            }
        }
        fputs("],\n      \"cves\": [", fp);
        if (opts->inc_sonar) {
            for (int c = 0; c < h->cve_count; c++) {
                if (c > 0) fputs(", ", fp);
                fputs("{\"id\": ", fp); dos_fputs_json(fp, h->cves[c].cve_id);
                fprintf(fp, ", \"port\": %d, \"cvss\": %.1f, \"severity\": ", h->cves[c].port, h->cves[c].cvss);
                dos_fputs_json(fp, h->cves[c].severity);
                fputs(", \"recommendation\": ", fp); dos_fputs_json(fp, h->cves[c].recommendation);
                fputc('}', fp);
            }
        }
        fputs("],\n      \"alerts\": [", fp);
        if (opts->inc_warden) {
            for (int a = 0; a < h->alert_count; a++) {
                if (a > 0) fputs(", ", fp);
                fputs("{\"timestamp\": ", fp); dos_fputs_json(fp, h->alerts[a].timestamp);
                fputs(", \"severity\": ", fp); dos_fputs_json(fp, dossier_sev_label(h->alerts[a].sev_rank));
                fputs(", \"signature\": ", fp); dos_fputs_json(fp, h->alerts[a].sig_name);
                fprintf(fp, ", \"confidence\": %u}", (unsigned)h->alerts[a].confidence);
            }
        }
        fputs("],\n      \"domains\": [", fp);
        if (opts->inc_arbiter) {
            for (int d = 0; d < h->domain_count; d++) {
                if (d > 0) fputs(", ", fp);
                fputs("{\"domain\": ", fp); dos_fputs_json(fp, h->domains[d].domain);
                fprintf(fp, ", \"count\": %lu, \"blocked\": %s}",
                        h->domains[d].count, h->domains[d].blocked ? "true" : "false");
            }
        }
        fputs("],\n      \"aegis_events\": [", fp);
        if (opts->inc_aegis) {
            for (int e = 0; e < h->aegis_event_count; e++) {
                if (e > 0) fputs(", ", fp);
                fputs("{\"rule\": ", fp); dos_fputs_json(fp, h->aegis_events[e].rule_name);
                fputs(", \"status\": ", fp); dos_fputs_json(fp, aegis_status_name(h->aegis_events[e].status));
                fputs(", \"detail\": ", fp); dos_fputs_json(fp, h->aegis_events[e].detail);
                fputc('}', fp);
            }
        }
        fputs("]\n    }", fp);
    }
    fputs("\n  ],\n  \"recommendations\": [\n", fp);
    if (opts->inc_recommendations) {
        int rfirst = 1;
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            if (!rfirst) fputs(",\n", fp);
            rfirst = 0;
            fputs("    {\"priority\": ", fp); dos_fputs_json(fp, dossier_sev_label(r->priority));
            fputs(", \"category\": ", fp); dos_fputs_json(fp, r->category);
            fputs(", \"host_ip\": ", fp); dos_fputs_json(fp, r->host_ip);
            fputs(", \"title\": ", fp); dos_fputs_json(fp, r->title);
            fputs(", \"action\": ", fp); dos_fputs_json(fp, r->action);
            fputc('}', fp);
        }
    }
    fputs("\n  ],\n  \"compliance\": [\n", fp);
    if (opts->inc_compliance) {
        DossierComplianceRow crows[20];
        int cn = dossier_build_compliance(snap, crows, 20);
        for (int ci = 0; ci < cn; ci++) {
            if (ci > 0) fputs(",\n", fp);
            fputs("    {\"domain\": ", fp); dos_fputs_json(fp, crows[ci].domain);
            fputs(", \"cis_v8\": ", fp); dos_fputs_json(fp, crows[ci].cis_v8);
            fputs(", \"iso_27001\": ", fp); dos_fputs_json(fp, crows[ci].iso_27001);
            fputs(", \"nis2_kvkk\": ", fp); dos_fputs_json(fp, crows[ci].nis2_kvkk);
            fputs(", \"status\": ", fp); dos_fputs_json(fp, crows[ci].status);
            fputs(", \"evidence\": ", fp); dos_fputs_json(fp, crows[ci].evidence);
            fputs(", \"remediation\": ", fp); dos_fputs_json(fp, crows[ci].remediation);
            fputc('}', fp);
        }
    }
    fputs("\n  ],\n  \"timeline\": [\n", fp);
    if (opts->inc_timeline) {
        int tfirst = 1;
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            if (!tfirst) fputs(",\n", fp);
            tfirst = 0;
            fputs("    {\"time\": ", fp); dos_fputs_json(fp, ev->time_str);
            fputs(", \"source\": ", fp); dos_fputs_json(fp, dossier_source_label(ev->source));
            fputs(", \"severity\": ", fp); dos_fputs_json(fp, dossier_sev_label(ev->severity));
            fputs(", \"host_ip\": ", fp); dos_fputs_json(fp, ev->host_ip);
            fputs(", \"title\": ", fp); dos_fputs_json(fp, ev->title);
            fputs(", \"detail\": ", fp); dos_fputs_json(fp, ev->detail);
            fputc('}', fp);
        }
    }
    fputs("\n  ]\n}\n", fp);
    return 0;
}

/* ===== Evidence-Backed Compliance Matrix =====
 * PASS needs evidence: a control nobody looked at is NOT MEASURED, one that was
 * looked at in part is WARN. */
int dossier_build_compliance(const DossierSnapshot *snap,
                             DossierComplianceRow *out, int max_rows) {
    if (!snap || !out || max_rows <= 0) return 0;
    int n = 0;

    /* Collect real cross-engine telemetry */
    ThreatIntelStats ti;  threat_intel_get_stats(&ti);
    BehaviorStats beh;    behavior_get_stats(&beh);
    AgentServerStats ag;  agent_server_get_stats(&ag);
    FlowCollectorStats fl; flow_collector_get_stats(&fl);
    ProbeClientState pr;  probe_client_get_state(&pr);
    AegisStats aeg;       aegis_get_stats(&aeg);
    int suri_rules = wardensig_ext_rule_count();
    int sup_rules  = ids_suppress_count();
    int doh_blk    = arbiter_doh_block_get();
    int db_ready   = storage_is_ready();

    const char *const NM = DOSSIER_NOT_MEASURED;
    int hosts_with_mac = 0, risky_ports = 0, tls_ports = 0, passing = 0, isolated = 0, serious = 0;
    int dev = snap->cov_devices;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (h->mac[0]) hosts_with_mac++;
        passing += h->is_mitm_target && h->in_inventory && !h->is_local;
        if (h->risk_grade >= DOSSIER_RISK_HIGH) {
            serious++;
            isolated += h->is_arp_blocked != 0;
        }
        for (int p = 0; p < h->port_count; p++) {
            int pt = h->ports[p].port;
            tls_ports += h->ports[p].is_ssl != 0;
            if (pt == 21 || pt == 23 || pt == 445 || pt == 3389 || pt == 5900 || pt == 6379 || pt == 27017)
                risky_ports++;
        }
    }

    #define PUSH_CROW(dom, cis, iso, nk, st, ev_fmt, rem, ...) do { \
        if (n < max_rows) { \
            DossierComplianceRow *r = &out[n++]; \
            memset(r, 0, sizeof(*r)); \
            snprintf(r->domain, sizeof(r->domain), "%s", dom); \
            snprintf(r->cis_v8, sizeof(r->cis_v8), "%s", cis); \
            snprintf(r->iso_27001, sizeof(r->iso_27001), "%s", iso); \
            snprintf(r->nis2_kvkk, sizeof(r->nis2_kvkk), "%s", nk); \
            snprintf(r->status, sizeof(r->status), "%s", st); \
            snprintf(r->evidence, sizeof(r->evidence), ev_fmt, ##__VA_ARGS__); \
            snprintf(r->remediation, sizeof(r->remediation), "%s", rem); \
        } \
    } while (0)

    /* 1. Asset Inventory */
    PUSH_CROW("Asset Inventory & Discovery", "CIS 1.1, 1.2", "A.5.9", "Art.21(2)(a) / Tech-01",
              snap->host_count > 0 ? "PASS" : NM,
              "%d hosts discovered (%d with MAC/OUI, %d watched)",
              "Run continuous passive + ARP discovery and tag business-critical hosts in DOSSIER",
              snap->host_count, hosts_with_mac, snap->mon_count);

    /* 2. Vulnerability Management */
    const char *v_st = snap->total_crit_vulns > 0 ? "FAIL" : snap->total_vulns > 0 ? "WARN"
                     : snap->cov_cve == 0 ? NM : snap->cov_cve < dev ? "WARN" : "PASS";
    PUSH_CROW("Vulnerability & Patch Mgmt", "CIS 7.1, 7.4", "A.8.8", "Art.21(2)(e) / Tech-03",
              v_st,
              "%d of %d devices checked for known CVEs; %d CVEs found (%d critical)",
              "Patch critical CVEs immediately; run SONAR --audit weekly on all LAN segments",
              snap->cov_cve, dev, snap->total_vulns, snap->total_crit_vulns);

    /* 3. Network Intrusion Detection */
    const char *ids_st = (snap->alerts_crit > 0 || snap->total_incidents > 0) ? "FAIL"
                       : (snap->alerts_high + snap->alerts_med > 0) ? "WARN"
                       : snap->cov_traffic == 0 ? NM : snap->cov_traffic * 2 <= dev ? "WARN" : "PASS";
    PUSH_CROW("Network Intrusion Detection", "CIS 13.3, 13.6", "A.8.16", "Art.21(2)(b) / Tech-07",
              ids_st,
              "Traffic of %d of %d devices analysed; %d alerts (%d critical, %d high), %d incidents, %d extra rules",
              "Investigate open WARDEN incidents and deploy 24/7 ashwire-probe on core SPAN port",
              snap->cov_traffic, dev, snap->total_alerts, snap->alerts_crit, snap->alerts_high,
              snap->total_incidents, suri_rules);

    /* 4. Threat Intelligence Integration */
    int ti_total = ti.ip_count + ti.cidr_count + ti.domain_count + ti.ja3_count + ti.ja3s_count;
    PUSH_CROW("Threat Intelligence Feeds", "CIS 13.4", "A.5.7", "Art.21(2)(b)",
              ti.ip_count + ti.cidr_count + ti.domain_count > 0 ? "PASS" : "WARN",   /* the built-in fingerprints are no feed */
              "%d IOCs active (JA3:%d, JA3S:%d, IPs:%d, CIDRs:%d, Domains:%d)",
              "Click SYNC TI in WARDEN to refresh Abuse.ch SSLBL, Feodo, ThreatFox, URLhaus & Spamhaus",
              ti_total, ti.ja3_count, ti.ja3s_count, ti.ip_count, ti.cidr_count, ti.domain_count);

    /* 5. Behavioral Anomaly & C2 Detection */
    BehProfileSummary *prof = calloc((size_t)beh.profiled_hosts + 1, sizeof(*prof));
    int learned = 0, pn = prof ? behavior_get_profiles(prof, beh.profiled_hosts + 1) : 0;
    for (int i = 0; i < pn; i++) learned += prof[i].baseline_ready;
    free(prof);
    PUSH_CROW("Behavioral Baseline & C2", "CIS 13.11", "A.8.16", "Art.21(2)(b)",
              beh.anomalies_raised > 0 ? "FAIL" : beh.profiled_hosts == 0 ? NM
                  : learned * 2 <= beh.profiled_hosts ? "WARN" : "PASS",
              "Baseline learned for %d of %d devices with traffic, %d internal connections, %llu anomalies",
              "Review anomalous upload spikes, new lateral edges and jittered C2 beacons in WARDEN",
              learned, beh.profiled_hosts, beh.learned_edges, (unsigned long long)beh.anomalies_raised);

    /* 6. Zero-Spoof Telemetry Coverage */
    int zs_sources = ag.connected_agents + fl.observed_hosts + pr.connected;
    PUSH_CROW("Zero-Spoof Visibility", "CIS 13.1", "A.8.20", "Art.21(2)(a)",
              zs_sources > 0 ? "PASS" : "WARN",
              "%d endpoint agents, %d NetFlow/sFlow hosts, %d remote probes active",
              "Deploy ashwire-agent on workstations/servers and enable router NetFlow/IPFIX export",
              ag.connected_agents, fl.observed_hosts, pr.connected);

    /* 7. Port & Service Hardening */
    const char *p_st = risky_ports > 0 ? "FAIL" : snap->total_open_ports > 0 ? "WARN"
                     : snap->cov_scanned == 0 ? NM : snap->cov_scanned < dev ? "WARN" : "PASS";
    PUSH_CROW("Port & Service Hardening", "CIS 4.8", "A.8.20", "Art.21(2)(a) / Tech-02",
              p_st,
              "%d of %d devices port-scanned; %d open ports (%d high-risk: FTP/Telnet/SMB/RDP/VNC/Redis/MongoDB)",
              "Close unused ports via host firewall (ufw/nftables) and disable cleartext protocols",
              snap->cov_scanned, dev, snap->total_open_ports, risky_ports);

    /* 8. Encrypted DNS / DoH Egress Control */
    PUSH_CROW("DNS & DoH Egress Filtering", "CIS 9.2", "A.8.22", "Art.21(2)(h)",
              doh_blk && passing * 2 > dev ? "PASS" : "WARN",
              "DoH/DoT block: %s; it acts on the %d of %d devices whose traffic passes through; %d domain rules, %lu blocks",
              "Enable ARBITER DoH/DoT blocking (IPv4+IPv6) and configure router API backend",
              doh_blk ? "ENABLED" : "DISABLED", passing, dev, snap->total_arb_rules, snap->total_arb_hits);

    /* 9. Autonomous Containment & SOAR */
    const char *aeg_st = snap->aegis_mode == AEGIS_MODE_OFF ? "FAIL"
                       : snap->aegis_mode == AEGIS_MODE_DRYRUN || aeg.enabled_rules == 0 ? "WARN" : "PASS";
    PUSH_CROW("Incident Containment (SOAR)", "CIS 17.4", "A.5.25", "Art.23 / Breach-72h",
              aeg_st,
              "AEGIS mode=%s, %d/%d rules enabled, %d safelist guards, %d active interventions",
              "Set AEGIS to ASK ME or AUTO and attach Slack/Splunk/TheHive webhook playbooks",
              aegis_mode_name(snap->aegis_mode), aeg.enabled_rules, aeg.rule_count,
              aeg.safelist_count, snap->total_aegis_active);

    /* 10. Audit Log & Forensic Retention */
    int days = ash_settings_get_int("retention_days", 90);
    PUSH_CROW("Forensic Log Retention", "CIS 8.2, 8.5", "A.8.15", "Art.21(2)(b) / Tech-06",
              db_ready && days >= 90 && flight_rec_active() ? "PASS" : "WARN",
              "Database: %s; LOW and MEDIUM alerts kept %d days, HIGH and CRITICAL not deleted; packet recorder: %s",
              "Keep SQLite retention >= 90 days and archive WARDEN evidence PCAPs off-host",
              db_ready ? "ready" : "NOT AVAILABLE", days, flight_rec_active() ? "running" : "OFF");

    /* 11. Alert Triage & False-Positive Governance */
    PUSH_CROW("Alert Triage & Suppression", "CIS 13.8", "A.5.26", "Art.21(2)(b)",
              snap->alerts_untriaged > 0 ? "WARN" : snap->alerts_triaged > 0 ? "PASS" : NM,
              "%d critical/high alerts wait for a decision, %d alerts decided; %d suppression rules",
              "Review and suppress verified benign signatures; resolve all critical alerts",
              snap->alerts_untriaged, snap->alerts_triaged, sup_rules);

    /* 12. Are the devices with serious findings cut off? Whether the network is
     * divided into segments is nothing Ashwire measures, so it is not claimed. */
    PUSH_CROW("Isolation of High-Risk Devices", "CIS 12.2", "A.8.22", "Art.21(2)(a)",
              serious == 0 ? (snap->posture_letter[0] == 'N' || snap->host_count == 0 ? NM : "PASS")
                  : isolated == serious ? "PASS" : snap->cnt_critical > 0 ? "FAIL" : "WARN",
              "%d critical and %d high-risk devices, %d of them quarantined; grade %s, average risk %d/100",
              "Isolate critical-risk hosts into a quarantine VLAN and remediate exposed services",
              snap->cnt_critical, snap->cnt_high, isolated, snap->posture_letter, snap->risk_avg);

    /* 13. Active Misconfiguration Audit (SONAR audit_probe) */
    PortAuditReport *areps = calloc(128, sizeof(*areps));
    int arn = areps ? portscan_get_audit_reports(areps, 128) : 0;
    int checked = 0, checked_tls = 0;
    audit_store_checked(&checked, &checked_tls);
    int audit_total = 0, audit_crit = 0, tls_issues = 0;
    for (int i = 0; i < arn; i++) {
        for (int f = 0; f < areps[i].finding_count; f++) {
            audit_total++;
            if (strcasecmp(areps[i].findings[f].severity, "CRITICAL") == 0 ||
                strcasecmp(areps[i].findings[f].severity, "HIGH") == 0)
                audit_crit++;
            if (strstr(areps[i].findings[f].id, "tls") || strstr(areps[i].findings[f].id, "ssl"))
                tls_issues++;
        }
    }
    free(areps);
    const char *aud_st = audit_crit > 0 ? "FAIL" : audit_total > 0 ? "WARN" : checked == 0 ? NM : "PASS";
    PUSH_CROW("Service Misconfig Audit", "CIS 4.1, 4.7", "A.8.9", "Art.21(2)(a) / Tech-04",
              aud_st,
              "%d services checked; %d misconfig findings (%d high/crit: SMB/Redis/FTP/SNMP)",
              "Run SONAR with Active Audit enabled and remediate unauthenticated/weak services",
              checked, audit_total, audit_crit);

    /* 14. TLS & Cryptographic Hygiene */
    const char *tls_st = tls_issues > 0 ? "FAIL" : checked_tls == 0 ? NM : checked_tls < tls_ports ? "WARN" : "PASS";
    PUSH_CROW("TLS & Crypto Hygiene", "CIS 3.10", "A.8.24", "Art.21(2)(h)",
              tls_st,
              "%d of %d known TLS services checked; %d weak protocol, cipher or certificate findings",
              "Enforce TLS 1.2+/1.3, replace expired/self-signed certs, and monitor JA3/JA4/JA3S",
              checked_tls, tls_ports > checked_tls ? tls_ports : checked_tls, tls_issues);

    /* 15. Endpoint Process Attribution (ashwire-agent) */
    PUSH_CROW("Endpoint Process Telemetry", "CIS 8.11, 10.5", "A.8.16", "Art.21(2)(b)",
              ag.connected_agents > 0 ? "PASS" : "WARN",
              "%d connected agents (%d total seen), %llu process events, %llu agent alerts",
              "Deploy lightweight zero-driver ashwire-agent on Linux/Windows/macOS endpoints",
              ag.connected_agents, ag.total_agents,
              (unsigned long long)ag.events_rx, (unsigned long long)ag.alerts_raised);

    /* 16. Remote Sensor Encryption & Auth (ashwire-probe TLS 1.3 + HMAC) */
    ProbeSensorInfo psens[PROBE_MAX_SENSORS];
    int psn = probe_client_get_sensors(psens, PROBE_MAX_SENSORS);
    int tls_probes = 0;
    for (int i = 0; i < psn; i++) if (psens[i].use_tls || !psens[i].use_tcp) tls_probes++;
    PUSH_CROW("Sensor Transport Security", "CIS 12.6", "A.8.24", "Art.21(2)(h)",
              psn == 0 ? NM : tls_probes == psn ? "PASS" : "FAIL",
              "%d/%d remote probes using TLS 1.3/Unix + HMAC-SHA256 (%d online)",
              "Require TLS 1.3 + SHA-256 cert pinning + HMAC token on all remote ashwire-probe nodes",
              tls_probes, psn, pr.connected);

    #undef PUSH_CROW
    return n;
}

/* ===== RFC 4180 CSV Disa Aktarimi (formula-injection hardened) ===== */
static void dos_fputs_csv(FILE *fp, const char *s) {
    const char *p = s ? s : "";
    fputc('"', fp);
    if (p[0] == '=' || p[0] == '+' || p[0] == '-' || p[0] == '@' || p[0] == '\t')
        fputc('\'', fp);
    for (; *p; p++) {
        if (*p == '"') fputs("\"\"", fp);
        else if (*p == '\n' || *p == '\r') fputc(' ', fp);
        else fputc(*p, fp);
    }
    fputc('"', fp);
}

static int dos_export_csv(FILE *fp, const DossierSnapshot *snap,
                          const DossierExportOpts *opts, const DossierHost *single) {
    fputs("record_type,ip,mac,hostname,vendor,risk_score,risk_grade,severity,id_or_sig,port,detail_or_evidence,remediation\n", fp);
    /* 1. Host inventory rows */
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        fputs("HOST,", fp);
        dos_fputs_csv(fp, h->ip); fputc(',', fp);
        dos_fputs_csv(fp, h->mac); fputc(',', fp);
        dos_fputs_csv(fp, h->hostname); fputc(',', fp);
        dos_fputs_csv(fp, h->vendor); fputc(',', fp);
        if (h->risk_grade == DOSSIER_RISK_UNKNOWN)
            fputs("\"Not measured\",", fp);
        else
            fprintf(fp, "%d,", h->risk_total);
        dos_fputs_csv(fp, dossier_risk_label(h->risk_grade)); fputc(',', fp);
        dos_fputs_csv(fp, h->ids_status); fputc(',', fp);
        dos_fputs_csv(fp, h->device_type); fputc(',', fp);
        fprintf(fp, "%d,", h->open_ports_total);
        dos_fputs_csv(fp, h->risk_reasons); fputc(',', fp);
        dos_fputs_csv(fp, h->analyst_note); fputc('\n', fp);

        /* 2. Host WARDEN alerts */
        if (opts->inc_warden) {
            for (int a = 0; a < h->alert_count; a++) {
                const DossierAlert *al = &h->alerts[a];
                fputs("ALERT,", fp);
                dos_fputs_csv(fp, h->ip); fputc(',', fp);
                dos_fputs_csv(fp, h->mac); fputc(',', fp);
                dos_fputs_csv(fp, h->hostname); fputc(',', fp);
                dos_fputs_csv(fp, al->other_ip); fputc(',', fp);
                if (h->risk_grade == DOSSIER_RISK_UNKNOWN)
            fputs("\"Not measured\",", fp);
        else
            fprintf(fp, "%d,", h->risk_total);
                dos_fputs_csv(fp, dossier_risk_label(h->risk_grade)); fputc(',', fp);
                dos_fputs_csv(fp, dossier_sev_label(al->sev_rank)); fputc(',', fp);
                dos_fputs_csv(fp, al->sig_name); fputc(',', fp);
                fprintf(fp, "%u,", (unsigned)al->dst_port);
                dos_fputs_csv(fp, al->description); fputc(',', fp);
                dos_fputs_csv(fp, al->note); fputc('\n', fp);
            }
        }
        /* 3. Host SONAR CVEs */
        if (opts->inc_sonar) {
            for (int c = 0; c < h->cve_count; c++) {
                const DossierCve *cv = &h->cves[c];
                fputs("CVE,", fp);
                dos_fputs_csv(fp, h->ip); fputc(',', fp);
                dos_fputs_csv(fp, h->mac); fputc(',', fp);
                dos_fputs_csv(fp, h->hostname); fputc(',', fp);
                dos_fputs_csv(fp, h->vendor); fputc(',', fp);
                fprintf(fp, "%.1f,", cv->cvss);
                dos_fputs_csv(fp, dossier_risk_label(h->risk_grade)); fputc(',', fp);
                dos_fputs_csv(fp, cv->severity); fputc(',', fp);
                dos_fputs_csv(fp, cv->cve_id); fputc(',', fp);
                fprintf(fp, "%d,", cv->port);
                dos_fputs_csv(fp, cv->description); fputc(',', fp);
                dos_fputs_csv(fp, cv->recommendation); fputc('\n', fp);
            }
        }
    }
    /* 4. Compliance controls */
    if (opts->inc_compliance) {
        DossierComplianceRow crows[20];
        int cn = dossier_build_compliance(snap, crows, 20);
        for (int i = 0; i < cn; i++) {
            fputs("COMPLIANCE,", fp);
            dos_fputs_csv(fp, "*"); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].cis_v8); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].iso_27001); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].nis2_kvkk); fputc(',', fp);
            fputs("0,", fp);
            dos_fputs_csv(fp, crows[i].status); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].status); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].domain); fputc(',', fp);
            fputs("0,", fp);
            dos_fputs_csv(fp, crows[i].evidence); fputc(',', fp);
            dos_fputs_csv(fp, crows[i].remediation); fputc('\n', fp);
        }
    }
    return 0;
}

/* ===== SARIF 2.1.0 Disa Aktarimi (GitHub Advanced Security / CI/CD / SIEM uyumlu) ===== */
static const char *dos_sarif_level(int sev_rank) {
    if (sev_rank >= 3) return "error";
    if (sev_rank == 2) return "warning";
    return "note";
}

static int dos_export_sarif(FILE *fp, const DossierSnapshot *snap,
                            const DossierExportOpts *opts, const DossierHost *single) {
    fputs("{\n"
          "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n"
          "  \"version\": \"2.1.0\",\n"
          "  \"runs\": [\n"
          "    {\n"
          "      \"tool\": {\n"
          "        \"driver\": {\n"
          "          \"name\": \"Ashwire NDR\",\n"
          "          \"version\": \"1.0.0\",\n"
          "          \"informationUri\": \"https://ashwire.io\",\n"
          "          \"rules\": [\n"
          "            {\"id\": \"WARDEN-ALERT\", \"name\": \"WardenNetworkAlert\", \"shortDescription\": {\"text\": \"Network intrusion or anomaly detected by Ashwire WARDEN\"}},\n"
          "            {\"id\": \"SONAR-CVE\", \"name\": \"SonarVulnerability\", \"shortDescription\": {\"text\": \"Known vulnerability (CVE) identified on exposed network service\"}},\n"
          "            {\"id\": \"COMPLIANCE-FAIL\", \"name\": \"ComplianceControlFailure\", \"shortDescription\": {\"text\": \"CIS v8 / ISO 27001 / NIS2 / KVKK compliance control failure\"}}\n"
          "          ]\n"
          "        }\n"
          "      },\n"
          "      \"results\": [\n", fp);

    int first = 1;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;

        if (opts->inc_warden) {
            for (int a = 0; a < h->alert_count; a++) {
                const DossierAlert *al = &h->alerts[a];
                if (!first) fputs(",\n", fp);
                first = 0;
                char msg[320];
                snprintf(msg, sizeof(msg), "[%s] %s on %s:%u — %s",
                         dossier_sev_label(al->sev_rank), al->sig_name,
                         h->ip, (unsigned)al->dst_port, al->description);
                fputs("        {\"ruleId\": \"WARDEN-ALERT\", \"level\": ", fp);
                dos_fputs_json(fp, dos_sarif_level(al->sev_rank));
                fputs(", \"message\": {\"text\": ", fp);
                dos_fputs_json(fp, msg);
                fputs("}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ", fp);
                char uri[96];
                snprintf(uri, sizeof(uri), "network://%s:%u", h->ip, (unsigned)al->dst_port);
                dos_fputs_json(fp, uri);
                fputs("}}}], \"properties\": {\"signature\": ", fp);
                dos_fputs_json(fp, al->sig_name);
                fputs(", \"host\": ", fp);
                dos_fputs_json(fp, h->ip);
                fprintf(fp, ", \"confidence\": %u}}", (unsigned)al->confidence);
            }
        }
        if (opts->inc_sonar) {
            for (int c = 0; c < h->cve_count; c++) {
                const DossierCve *cv = &h->cves[c];
                if (!first) fputs(",\n", fp);
                first = 0;
                int srank = (cv->cvss >= 9.0f) ? 4 : (cv->cvss >= 7.0f ? 3 : (cv->cvss >= 4.0f ? 2 : 1));
                char msg[384];
                snprintf(msg, sizeof(msg), "%s (CVSS %.1f) on %s:%d — %s",
                         cv->cve_id, cv->cvss, h->ip, cv->port, cv->description);
                fputs("        {\"ruleId\": \"SONAR-CVE\", \"level\": ", fp);
                dos_fputs_json(fp, dos_sarif_level(srank));
                fputs(", \"message\": {\"text\": ", fp);
                dos_fputs_json(fp, msg);
                fputs("}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ", fp);
                char uri[96];
                snprintf(uri, sizeof(uri), "network://%s:%d", h->ip, cv->port);
                dos_fputs_json(fp, uri);
                fputs("}}}], \"properties\": {\"cve\": ", fp);
                dos_fputs_json(fp, cv->cve_id);
                fprintf(fp, ", \"cvss\": %.1f, \"kev\": %s}}", cv->cvss, cv->kev ? "true" : "false");
            }
        }
    }

    if (opts->inc_compliance) {
        DossierComplianceRow crows[20];
        int cn = dossier_build_compliance(snap, crows, 20);
        for (int i = 0; i < cn; i++) {
            if (strcmp(crows[i].status, "PASS") == 0) continue;
            if (!first) fputs(",\n", fp);
            first = 0;
            char msg[384];
            snprintf(msg, sizeof(msg), "[%s] %s (%s / %s): %s — Remediation: %s",
                     crows[i].status, crows[i].domain, crows[i].cis_v8,
                     crows[i].iso_27001, crows[i].evidence, crows[i].remediation);
            /* SARIF: "open" = not enough information to decide, which allows no level */
            int open = strcmp(crows[i].status, DOSSIER_NOT_MEASURED) == 0;
            fprintf(fp, "        {\"ruleId\": \"COMPLIANCE-FAIL\", \"kind\": \"%s\", \"level\": ", open ? "open" : "fail");
            dos_fputs_json(fp, open ? "none" : strcmp(crows[i].status, "FAIL") == 0 ? "error" : "warning");
            fputs(", \"message\": {\"text\": ", fp);
            dos_fputs_json(fp, msg);
            fputs("}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": \"network://lan\"}}}]}", fp);
        }
    }

    fputs("\n      ]\n    }\n  ]\n}\n", fp);
    return 0;
}

/* A browser or a renderer has no business with root. As root this process becomes the user
 * who called sudo, or nobody. */
static void dos_plain_user(uid_t *u, gid_t *g) {
    const char *su = getenv("SUDO_UID"), *sg = getenv("SUDO_GID");
    unsigned long uu = su ? strtoul(su, NULL, 10) : 0, gg = sg ? strtoul(sg, NULL, 10) : 0;
    *u = uu > 0 ? (uid_t)uu : 65534;
    *g = uu > 0 && gg > 0 ? (gid_t)gg : 65534;
}

/* Runs a program without root in `dir`, which belongs to that user. 0 when it ended well. */
static int dos_run_plain(char *const argv[], const char *dir, int max_sec) {
    /* Prepare privilege-drop IDs and child environment BEFORE fork() (async-signal-safe) */
    int need_drop = (geteuid() == 0);
    uid_t u = 65534;
    gid_t g = 65534;
    if (need_drop) dos_plain_user(&u, &g);
    const char *path_v = getenv("PATH");
    char env_path[512], env_home[256];
    snprintf(env_path, sizeof(env_path), "PATH=%s",
             (path_v && path_v[0]) ? path_v : "/usr/local/bin:/usr/bin:/bin");
    snprintf(env_home, sizeof(env_home), "HOME=%.240s", dir);
    char *child_env[] = { env_path, env_home, NULL };

    if (need_drop && lchown(dir, u, g) != 0) return -1;      /* it may be ours since the last attempt */

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        /* Close inherited file descriptors (sockets, SQLite DBs, pipes) */
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        setpgid(0, 0);
        if (need_drop) {
            if (setgroups(0, NULL) != 0 || setgid(g) != 0 || setuid(u) != 0) _exit(126);
        }
        if (chdir(dir) != 0) _exit(125);
        execvpe(argv[0], argv, child_env);
        _exit(127);
    }
    int st = 0;
    for (int i = 0; i < max_sec * 20; i++) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
        if (w < 0 && errno != EINTR) return -1;
        usleep(50000);
    }
    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return -1;
}

/* Takes the finished file out of a directory that another user owns: no link, a real PDF. The
 * directory and the file are made ours for that: the service runs as root without the right to
 * look into the directories of others. */
static int dos_take_pdf(const char *dir, const char *from, const char *to) {
    if (geteuid() == 0 && (lchown(dir, 0, 0) != 0 || lchown(from, 0, 0) != 0)) { /* open() tells */ }
    int in = open(from, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat sb;
    char buf[65536];
    if (in < 0) return -1;
    if (fstat(in, &sb) != 0 || !S_ISREG(sb.st_mode) || pread(in, buf, 5, 0) != 5 || memcmp(buf, "%PDF-", 5) != 0) { close(in); return -1; }
    int out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600), rc = out < 0 ? -1 : 0;
    for (ssize_t n; rc == 0 && (n = read(in, buf, sizeof(buf))) != 0;)
        if (n < 0 || write(out, buf, (size_t)n) != n) rc = -1;
    close(in);
    if (out >= 0 && close(out) != 0) rc = -1;
    return rc;
}

static int dos_find_exe(const char *name, char *out, size_t out_sz);

/* The HTML report as a PDF. The work is done in a directory of its own that belongs to the
 * user without root: the place of the report itself is closed to them. */
static int dos_render_pdf(const char *pdf_path, const DossierSnapshot *snap, const DossierExportOpts *opts, const DossierHost *single) {
    char dir[] = "/tmp/ashwire_pdf_XXXXXX", html[64], made[64], url[80], pdf_arg[96], data_arg[96], exe[256];
    if (!mkdtemp(dir)) return -1;
    snprintf(html, sizeof(html), "%s/report.html", dir);
    snprintf(made, sizeof(made), "%s/report.pdf", dir);
    snprintf(url, sizeof(url), "file://%s", html);
    snprintf(pdf_arg, sizeof(pdf_arg), "--print-to-pdf=%s", made);
    snprintf(data_arg, sizeof(data_arg), "--user-data-dir=%s/profile", dir);
    int hfd = open(html, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644), ok = -1;
    FILE *fp = hfd >= 0 ? fdopen(hfd, "w") : NULL;
    if (fp) {
        dos_export_html(fp, snap, opts, single);
        fclose(fp);
        if (geteuid() == 0) {
            uid_t u; gid_t g;
            dos_plain_user(&u, &g);
            if (chmod(html, 0644) != 0 || chown(dir, u, g) != 0) { /* the tools fail then, and that is noticed */ }
        }
        static const char *const chromes[] = { "chromium", "google-chrome", "chromium-browser" };
        for (size_t i = 0; ok != 0 && i < sizeof(chromes) / sizeof(chromes[0]); i++)
            if (dos_find_exe(chromes[i], exe, sizeof(exe)) == 0) {
                char *av[] = { exe, "--headless", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer", data_arg, pdf_arg, url, NULL };
                ok = dos_run_plain(av, dir, 60) == 0 ? dos_take_pdf(dir, made, pdf_path) : -1;
            }
        if (ok != 0 && dos_find_exe("weasyprint", exe, sizeof(exe)) == 0) {
            char *av[] = { exe, html, made, NULL };
            ok = dos_run_plain(av, dir, 90) == 0 ? dos_take_pdf(dir, made, pdf_path) : -1;
        }
        if (ok != 0 && dos_find_exe("wkhtmltopdf", exe, sizeof(exe)) == 0) {
            char *av[] = { exe, "--quiet", html, made, NULL };
            ok = dos_run_plain(av, dir, 60) == 0 ? dos_take_pdf(dir, made, pdf_path) : -1;
        }
    } else if (hfd >= 0) close(hfd);
    /* Emptied by the user it belongs to, so that root follows no link left in there. */
    char *empty[] = { "find", ".", "-mindepth", "1", "-delete", NULL };
    dos_run_plain(empty, dir, 10);
    /* In /tmp only the owner may remove it. */
    if ((geteuid() == 0 && lchown(dir, 0, 0) != 0) || rmdir(dir) != 0) { /* something is left in /tmp */ }
    return ok;
}

static void pdf_esc_text(const char *in, char *out, size_t sz) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 2 < sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '(' || c == ')' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else if (c >= 32 && c < 127) { out[j++] = (char)c; }
        else if (c >= 128) { out[j++] = ' '; }
    }
    out[j] = '\0';
}

static int dos_find_exe(const char *name, char *out, size_t out_sz) {
    if (!name || !name[0] || !out || out_sz == 0) return -1;
    static const char *dirs[] = { "/usr/bin", "/usr/local/bin", "/bin", "/snap/bin" };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        snprintf(out, out_sz, "%s/%s", dirs[i], name);
        if (access(out, X_OK) == 0) return 0;
    }
    const char *path_env = getenv("PATH");
    if (path_env && path_env[0]) {
        const char *p = path_env;
        while (*p) {
            const char *colon = strchr(p, ':');
            size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
            if (dlen > 0 && dlen + strlen(name) + 2 < out_sz) {
                memcpy(out, p, dlen);
                out[dlen] = '/';
                snprintf(out + dlen + 1, out_sz - dlen - 1, "%s", name);
                if (access(out, X_OK) == 0) return 0;
            }
            if (!colon) break;
            p = colon + 1;
        }
    }
    out[0] = '\0';
    return -1;
}

/* Built-in multi-page native PDF 1.4 fallback when weasyprint/chromium/wkhtmltopdf are unavailable */
static int dos_write_native_pdf(const char *pdf_path, const DossierSnapshot *snap,
                                const DossierExportOpts *opts, const DossierHost *single) {
    FILE *f = fopen(pdf_path, "wb");
    if (!f) return -1;

    int total_hosts = single ? 1 : snap->host_count;
    const int per_first = 40;
    const int per_next  = 46;
    int pages = 1;
    if (total_hosts > per_first) {
        pages += (total_hosts - per_first + per_next - 1) / per_next;
    }
    if (pages > 128) pages = 128;

    int total_objs = 3 + pages * 2; /* 1:Catalog, 2:Pages, 3:Font, then pairs (Page, Content) */
    long *off = (long *)calloc((size_t)total_objs + 1, sizeof(long));
    if (!off) { fclose(f); return -1; }

    fputs("%PDF-1.4\n", f);
    off[1] = ftell(f);
    fputs("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n", f);

    off[2] = ftell(f);
    fprintf(f, "2 0 obj << /Type /Pages /Kids [");
    for (int p = 0; p < pages; p++) {
        fprintf(f, "%s%d 0 R", p ? " " : "", 4 + p * 2);
    }
    fprintf(f, "] /Count %d >> endobj\n", pages);

    off[3] = ftell(f);
    fputs("3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n", f);

    char t1[160], t2[160], t3[160];
    pdf_esc_text(opts->title[0] ? opts->title : "Ashwire Security Report", t1, sizeof(t1));
    pdf_esc_text(opts->company[0] ? opts->company : "Ashwire SOC", t2, sizeof(t2));
    pdf_esc_text(opts->classification[0] ? opts->classification : "CONFIDENTIAL", t3, sizeof(t3));

    int h_idx = 0;
    for (int p = 0; p < pages; p++) {
        int page_obj = 4 + p * 2;
        int cont_obj = 5 + p * 2;
        char stream[16384];
        size_t sp = 0;
        int nw = 0;
        if (p == 0) {
            nw = snprintf(stream + sp, sizeof(stream) - sp,
                "BT /F1 15 Tf 44 760 Td (%s) Tj /F1 9 Tf 0 -18 Td (%s | %s | Page 1/%d) Tj "
                "0 -18 Td (Network: %s | Grade: %s | Hosts: %d | Alerts: %d | CVEs: %d [%d crit]) Tj 0 -10 Td () Tj ",
                t1, t2, t3, pages,
                snap->network_range[0] ? snap->network_range : "LAN",
                snap->posture_letter, snap->host_count, snap->total_alerts,
                snap->total_vulns, snap->total_crit_vulns);
        } else {
            nw = snprintf(stream + sp, sizeof(stream) - sp,
                "BT /F1 9 Tf 44 760 Td (%s - Hosts continued | Page %d/%d) Tj 0 -10 Td () Tj ",
                t1, p + 1, pages);
        }
        if (nw > 0 && (size_t)nw < sizeof(stream) - sp) sp += (size_t)nw;

        int limit = (p == 0) ? per_first : per_next;
        for (int row = 0; row < limit && h_idx < total_hosts && sp + 240 < sizeof(stream); row++, h_idx++) {
            const DossierHost *h = single ? single : &snap->hosts[h_idx];
            char line[224], esc[280], rstr[32];
            if (h->risk_grade == DOSSIER_RISK_UNKNOWN)
                snprintf(rstr, sizeof(rstr), "Not measured");
            else
                snprintf(rstr, sizeof(rstr), "%d/100 (%s)", h->risk_total, dossier_risk_label(h->risk_grade));
            snprintf(line, sizeof(line), "%.45s  (%.40s)  Risk:%s  Ports:%d  CVEs:%d  Alerts:%d",
                     h->ip, h->hostname[0] ? h->hostname : h->device_type,
                     rstr, h->open_ports_total, h->vuln_total, h->alert_total);
            pdf_esc_text(line, esc, sizeof(esc));
            nw = snprintf(stream + sp, sizeof(stream) - sp, "0 -15 Td (%s) Tj ", esc);
            if (nw > 0 && sp + (size_t)nw < sizeof(stream)) sp += (size_t)nw;
            else break;
        }
        if (sp + 4 < sizeof(stream)) {
            nw = snprintf(stream + sp, sizeof(stream) - sp, "ET\n");
            if (nw > 0 && sp + (size_t)nw < sizeof(stream)) sp += (size_t)nw;
        }

        off[page_obj] = ftell(f);
        fprintf(f, "%d 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                   "/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >> endobj\n",
                page_obj, cont_obj);
        off[cont_obj] = ftell(f);
        fprintf(f, "%d 0 obj << /Length %zu >> stream\n%sendstream\nendobj\n",
                cont_obj, sp, stream);
    }

    long xref = ftell(f);
    fprintf(f, "xref\n0 %d\n0000000000 65535 f \n", total_objs + 1);
    for (int i = 1; i <= total_objs; i++) fprintf(f, "%010ld 00000 n \n", off[i]);
    fprintf(f, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%ld\n%%%%EOF\n",
            total_objs + 1, xref);
    free(off);
    fclose(f);
    return 0;
}

/* ===== Genel Disa Aktarma Giris Noktasi ===== */
int dossier_export_report(const DossierSnapshot *snap,
                          const DossierExportOpts *opts,
                          char *out_path, size_t out_path_sz,
                          char *err_out, size_t err_sz) {
    if (out_path && out_path_sz) out_path[0] = '\0';
    if (err_out && err_sz) err_out[0] = '\0';
    if (!snap || !opts) {
        if (err_out) snprintf(err_out, err_sz, "Invalid report parameters.");
        return -1;
    }

    const DossierHost *single = NULL;
    if (opts->scope == DOSSIER_SCOPE_HOST) {
        for (int i = 0; i < snap->host_count; i++) {
            if (strcmp(snap->hosts[i].ip, opts->target_ip) == 0) {
                single = &snap->hosts[i];
                break;
            }
        }
        if (!single) {
            if (err_out) snprintf(err_out, err_sz, "Selected host not found in snapshot.");
            return -1;
        }
    }

    char dir[260];
    if (opts->output_dir[0]) {
        if (opts->output_dir[0] == '~' && (opts->output_dir[1] == '/' || opts->output_dir[1] == '\0')) {
            char home[200];
            dos_resolve_user_home(home, sizeof(home), NULL, NULL);
            snprintf(dir, sizeof(dir), "%.180s%.75s", home, opts->output_dir + 1);
        } else {
            snprintf(dir, sizeof(dir), "%.255s", opts->output_dir);
        }
    } else {
        dossier_default_report_dir(dir, sizeof(dir));
    }

    if (dos_mkdir_p(dir) != 0) {
        if (err_out) snprintf(err_out, err_sz, "Failed to create output directory: %.120s", dir);
        return -1;
    }

    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char ts[24];
    strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmv);

    const char *ext = (opts->format == DOSSIER_FMT_HTML) ? "html"
                      : (opts->format == DOSSIER_FMT_MARKDOWN ? "md"
                      : (opts->format == DOSSIER_FMT_PDF ? "pdf"
                      : (opts->format == DOSSIER_FMT_CSV ? "csv"
                      : (opts->format == DOSSIER_FMT_SARIF ? "sarif" : "json"))));

    char fname[128];
    if (single) {
        char sip[48];
        size_t j = 0;
        for (size_t i = 0; single->ip[i] && j + 1 < sizeof(sip); i++) {
            char c = single->ip[i];
            sip[j++] = (isalnum((unsigned char)c)) ? c : '_';
        }
        sip[j] = '\0';
        snprintf(fname, sizeof(fname), "ashwire_host_%.40s_%s.%s", sip, ts, ext);
    } else {
        snprintf(fname, sizeof(fname), "ashwire_network_report_%s.%s", ts, ext);
    }

    char full[400];
    size_t dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/') dir[--dlen] = '\0';
    snprintf(full, sizeof(full), "%.255s/%.127s", dir, fname);

    if (opts->format == DOSSIER_FMT_PDF) {
        int pdf_ok = dos_render_pdf(full, snap, opts, single);
        if (pdf_ok != 0) {
            /* No program here can do it. The device list alone is not the report that was asked
             * for, so its name says so and the console tells the user. */
            char *dot = strrchr(full, '.');
            if (dot && (size_t)(dot - full) + 11 < sizeof(full)) snprintf(dot, sizeof(full) - (size_t)(dot - full), "_short.pdf");
            pdf_ok = dos_write_native_pdf(full, snap, opts, single);
        }
        dos_fix_owner(full);
        if (out_path && out_path_sz) snprintf(out_path, out_path_sz, "%s", full);
        return pdf_ok;
    }

    FILE *fp = fopen(full, "w");
    if (!fp) {
        if (err_out) snprintf(err_out, err_sz, "Failed to write file: %s", strerror(errno));
        return -1;
    }

    int rc = 0;
    if (opts->format == DOSSIER_FMT_HTML)          rc = dos_export_html(fp, snap, opts, single);
    else if (opts->format == DOSSIER_FMT_MARKDOWN) rc = dos_export_md(fp, snap, opts, single);
    else if (opts->format == DOSSIER_FMT_CSV)      rc = dos_export_csv(fp, snap, opts, single);
    else if (opts->format == DOSSIER_FMT_SARIF)    rc = dos_export_sarif(fp, snap, opts, single);
    else                                           rc = dos_export_json(fp, snap, opts, single);

    fclose(fp);
    dos_fix_owner(full);
    if (out_path && out_path_sz) snprintf(out_path, out_path_sz, "%s", full);
    return rc;
}
