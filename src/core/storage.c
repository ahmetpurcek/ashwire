/*
 * storage.c — SQLite3 Persistent Store loaded dynamically via libsqlite3.so.0
 *
 * Uses WAL journal mode, parameterized prepared statements (zero SQL injection),
 * automatic :memory: isolation in --demo mode, and clean retention + backup.
 */
#include "storage.h"
#include "demo.h"
#include "platform.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Minimal SQLite3 C ABI definitions (standard stable ABI since SQLite 3.0) */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK         0
#define SQLITE_ROW        100
#define SQLITE_DONE       101
#define SQLITE_TRANSIENT  ((void (*)(void *))-1)

typedef int (*fn_open_t)(const char *, sqlite3 **);
typedef int (*fn_close_t)(sqlite3 *);
typedef int (*fn_exec_t)(sqlite3 *, const char *, void *, void *, char **);
typedef void (*fn_free_t)(void *);
typedef int (*fn_prepare_v2_t)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
typedef int (*fn_step_t)(sqlite3_stmt *);
typedef int (*fn_finalize_t)(sqlite3_stmt *);
typedef int (*fn_bind_text_t)(sqlite3_stmt *, int, const char *, int, void (*)(void *));
typedef int (*fn_bind_int_t)(sqlite3_stmt *, int, int);
typedef int (*fn_bind_int64_t)(sqlite3_stmt *, int, long long);
typedef int (*fn_bind_double_t)(sqlite3_stmt *, int, double);
typedef int (*fn_col_int_t)(sqlite3_stmt *, int);
typedef long long (*fn_col_int64_t)(sqlite3_stmt *, int);
typedef double (*fn_col_double_t)(sqlite3_stmt *, int);
typedef const unsigned char *(*fn_col_text_t)(sqlite3_stmt *, int);
typedef long long (*fn_last_rowid_t)(sqlite3 *);
typedef int (*fn_busy_timeout_t)(sqlite3 *, int);

static void             *g_sql_dl = NULL;
static fn_open_t         p_open = NULL;
static fn_close_t        p_close = NULL;
static fn_exec_t         p_exec = NULL;
static fn_free_t         p_free = NULL;
static fn_prepare_v2_t   p_prepare = NULL;
static fn_step_t         p_step = NULL;
static fn_finalize_t     p_finalize = NULL;
static fn_bind_text_t    p_bind_text = NULL;
static fn_bind_int_t     p_bind_int = NULL;
static fn_bind_int64_t   p_bind_int64 = NULL;
static fn_bind_double_t  p_bind_double = NULL;
static fn_col_int_t      p_col_int = NULL;
static fn_col_int64_t    p_col_int64 = NULL;
static fn_col_double_t   p_col_double = NULL;
static fn_col_text_t     p_col_text = NULL;
static fn_last_rowid_t   p_last_rowid = NULL;
static fn_busy_timeout_t p_busy_timeout = NULL;

static sqlite3          *g_db = NULL;
static char              g_db_path[512] = "";
static int               g_in_memory = 0;
static platform_mutex_t  g_st_lock;
static int               g_st_lock_init = 0;

static void st_lock_ensure(void) {
    if (!g_st_lock_init) {
        platform_mutex_init(&g_st_lock);
        g_st_lock_init = 1;
    }
}

static int load_sqlite_lib(void) {
    if (g_sql_dl) return 0;
    const char *cands[] = {
        "libsqlite3.so.0",
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
        "/usr/lib/libsqlite3.so.0",
        "libsqlite3.so"
    };
    for (unsigned i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        g_sql_dl = dlopen(cands[i], RTLD_LAZY);
        if (g_sql_dl) break;
    }
    if (!g_sql_dl) return -1;

    p_open         = (fn_open_t)dlsym(g_sql_dl, "sqlite3_open");
    p_close        = (fn_close_t)dlsym(g_sql_dl, "sqlite3_close");
    p_exec         = (fn_exec_t)dlsym(g_sql_dl, "sqlite3_exec");
    p_free         = (fn_free_t)dlsym(g_sql_dl, "sqlite3_free");
    p_prepare      = (fn_prepare_v2_t)dlsym(g_sql_dl, "sqlite3_prepare_v2");
    p_step         = (fn_step_t)dlsym(g_sql_dl, "sqlite3_step");
    p_finalize     = (fn_finalize_t)dlsym(g_sql_dl, "sqlite3_finalize");
    p_bind_text    = (fn_bind_text_t)dlsym(g_sql_dl, "sqlite3_bind_text");
    p_bind_int     = (fn_bind_int_t)dlsym(g_sql_dl, "sqlite3_bind_int");
    p_bind_int64   = (fn_bind_int64_t)dlsym(g_sql_dl, "sqlite3_bind_int64");
    p_bind_double  = (fn_bind_double_t)dlsym(g_sql_dl, "sqlite3_bind_double");
    p_col_int      = (fn_col_int_t)dlsym(g_sql_dl, "sqlite3_column_int");
    p_col_int64    = (fn_col_int64_t)dlsym(g_sql_dl, "sqlite3_column_int64");
    p_col_double   = (fn_col_double_t)dlsym(g_sql_dl, "sqlite3_column_double");
    p_col_text     = (fn_col_text_t)dlsym(g_sql_dl, "sqlite3_column_text");
    p_last_rowid   = (fn_last_rowid_t)dlsym(g_sql_dl, "sqlite3_last_insert_rowid");
    p_busy_timeout = (fn_busy_timeout_t)dlsym(g_sql_dl, "sqlite3_busy_timeout");

    if (!p_open || !p_close || !p_exec || !p_prepare || !p_step ||
        !p_finalize || !p_bind_text || !p_bind_int || !p_bind_int64 ||
        !p_bind_double || !p_col_int || !p_col_int64 || !p_col_double ||
        !p_col_text || !p_last_rowid) {
        dlclose(g_sql_dl);
        g_sql_dl = NULL;
        return -1;
    }
    return 0;
}

static void ensure_data_dir(void) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return;
    char d1[512], d2[512], d3[512];
    snprintf(d1, sizeof(d1), "%s/.local", home);
    snprintf(d2, sizeof(d2), "%s/.local/share", home);
    snprintf(d3, sizeof(d3), "%s/.local/share/ashwire", home);
    mkdir(d1, 0700);
    mkdir(d2, 0700);
    mkdir(d3, 0700);
}

static int exec_sql_locked(const char *sql) {
    if (!g_db || !sql) return -1;
    char *err = NULL;
    int rc = p_exec(g_db, sql, NULL, NULL, &err);
    if (err) {
        fprintf(stderr, "[STORAGE] SQL error: %s\n", err);
        if (p_free) p_free(err);
    }
    return (rc == SQLITE_OK) ? 0 : -1;
}

static int init_schema_locked(void) {
    static const char *schema =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA foreign_keys=ON;"
        "CREATE TABLE IF NOT EXISTS devices ("
        "  mac TEXT PRIMARY KEY,"
        "  last_ip TEXT,"
        "  hostname TEXT,"
        "  vendor TEXT,"
        "  os_guess TEXT,"
        "  device_type TEXT,"
        "  first_seen INTEGER,"
        "  last_seen INTEGER,"
        "  is_trusted INTEGER DEFAULT 0,"
        "  custom_label TEXT DEFAULT '',"
        "  notes TEXT DEFAULT ''"
        ");"
        "CREATE TABLE IF NOT EXISTS device_ip_history ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  mac TEXT NOT NULL,"
        "  ip TEXT NOT NULL,"
        "  seen_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_iph_mac ON device_ip_history(mac, seen_at);"
        "CREATE TABLE IF NOT EXISTS warden_alerts ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  sig_name TEXT NOT NULL,"
        "  src_ip TEXT,"
        "  dst_ip TEXT,"
        "  src_port INTEGER,"
        "  dst_port INTEGER,"
        "  severity TEXT,"
        "  score REAL,"
        "  confidence INTEGER,"
        "  status INTEGER DEFAULT 0,"
        "  analyst_note TEXT DEFAULT '',"
        "  evidence_pcap TEXT DEFAULT '',"
        "  description TEXT DEFAULT ''"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_wa_ts ON warden_alerts(ts);"
        "CREATE TABLE IF NOT EXISTS sonar_scans ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  started_at INTEGER NOT NULL,"
        "  target_ip TEXT NOT NULL,"
        "  open_ports INTEGER DEFAULT 0,"
        "  vuln_count INTEGER DEFAULT 0,"
        "  os_guess TEXT DEFAULT ''"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_ss_ip ON sonar_scans(target_ip, started_at);"
        "CREATE TABLE IF NOT EXISTS sonar_ports ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  scan_id INTEGER NOT NULL,"
        "  target_ip TEXT NOT NULL,"
        "  port INTEGER NOT NULL,"
        "  proto TEXT,"
        "  service TEXT,"
        "  product TEXT,"
        "  version TEXT,"
        "  cve_count INTEGER DEFAULT 0,"
        "  recorded_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_sp_scan ON sonar_ports(scan_id);"
        "CREATE TABLE IF NOT EXISTS arbiter_rules ("
        "  ip TEXT NOT NULL,"
        "  domain TEXT NOT NULL,"
        "  mode INTEGER DEFAULT 0,"
        "  created_at INTEGER NOT NULL,"
        "  PRIMARY KEY(ip, domain)"
        ");"
        "CREATE TABLE IF NOT EXISTS arbiter_ratelimits ("
        "  ip TEXT PRIMARY KEY,"
        "  down_kbps INTEGER NOT NULL,"
        "  up_kbps INTEGER NOT NULL,"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS risk_snapshots ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  grade TEXT NOT NULL,"
        "  avg_score REAL NOT NULL,"
        "  crit_cves INTEGER NOT NULL,"
        "  active_alerts INTEGER NOT NULL,"
        "  host_count INTEGER NOT NULL"
        ");";
    return exec_sql_locked(schema);
}

int storage_init_path(const char *custom_path) {
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    if (g_db) {
        platform_mutex_unlock(&g_st_lock);
        return 0;
    }
    if (load_sqlite_lib() != 0) {
        fprintf(stderr, "[STORAGE] libsqlite3.so.0 not found; persistence disabled\n");
        platform_mutex_unlock(&g_st_lock);
        return -1;
    }

    const char *path = NULL;
    if (custom_path && custom_path[0]) {
        path = custom_path;
        g_in_memory = (strcmp(custom_path, ":memory:") == 0) ? 1 : 0;
    } else if (demo_is_active()) {
        path = ":memory:";
        g_in_memory = 1;
    } else {
        ensure_data_dir();
        const char *home = getenv("HOME");
        if (!home || !home[0]) {
            path = ":memory:";
            g_in_memory = 1;
        } else {
            snprintf(g_db_path, sizeof(g_db_path),
                     "%s/.local/share/ashwire/ashwire.db", home);
            path = g_db_path;
            g_in_memory = 0;
        }
    }
    if (path != g_db_path)
        snprintf(g_db_path, sizeof(g_db_path), "%s", path);

    if (p_open(g_db_path, &g_db) != SQLITE_OK || !g_db) {
        fprintf(stderr, "[STORAGE] Failed to open SQLite DB: %s\n", g_db_path);
        if (g_db) { p_close(g_db); g_db = NULL; }
        platform_mutex_unlock(&g_st_lock);
        return -1;
    }
    if (p_busy_timeout) p_busy_timeout(g_db, 2000);
    if (!g_in_memory) chmod(g_db_path, 0600);

    if (init_schema_locked() != 0) {
        p_close(g_db);
        g_db = NULL;
        platform_mutex_unlock(&g_st_lock);
        return -1;
    }

    /* Seed demo trend points in :memory: so DOSSIER risk trend chart looks alive in --demo */
    if (demo_is_active()) {
        time_t now = time(NULL);
        static const struct { int days_ago; const char *g; double sc; int cve; int al; int h; } pts[] = {
            { 28, "D",  68.5, 9, 22, 11 },
            { 21, "D+", 61.0, 8, 19, 11 },
            { 14, "C",  53.4, 6, 16, 11 },
            {  7, "C+", 47.2, 5, 14, 11 },
            {  2, "B-", 41.8, 4, 12, 11 },
            {  0, "C",  49.6, 5, 14, 11 },
        };
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db,
                "INSERT INTO risk_snapshots(ts,grade,avg_score,crit_cves,active_alerts,host_count)"
                " VALUES(?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            for (unsigned i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) {
                p_bind_int64(st, 1, (long long)(now - (time_t)pts[i].days_ago * 86400));
                p_bind_text(st, 2, pts[i].g, -1, SQLITE_TRANSIENT);
                p_bind_double(st, 3, pts[i].sc);
                p_bind_int(st, 4, pts[i].cve);
                p_bind_int(st, 5, pts[i].al);
                p_bind_int(st, 6, pts[i].h);
                p_step(st);
                p_finalize(st);
                st = NULL;
                if (i + 1 < sizeof(pts) / sizeof(pts[0])) {
                    if (p_prepare(g_db,
                            "INSERT INTO risk_snapshots(ts,grade,avg_score,crit_cves,active_alerts,host_count)"
                            " VALUES(?,?,?,?,?,?)", -1, &st, NULL) != SQLITE_OK)
                        break;
                }
            }
            if (st) p_finalize(st);
        }
    }

    platform_mutex_unlock(&g_st_lock);
    fprintf(stderr, "[STORAGE] SQLite3 ready (%s)\n", g_db_path);
    return 0;
}

int storage_init(void) {
    return storage_init_path(NULL);
}

void storage_cleanup(void) {
    if (!g_st_lock_init) return;
    platform_mutex_lock(&g_st_lock);
    if (g_db) {
        p_close(g_db);
        g_db = NULL;
    }
    platform_mutex_unlock(&g_st_lock);
}

int storage_is_ready(void) {
    return g_db != NULL;
}

static int query_count_locked(const char *sql) {
    sqlite3_stmt *st = NULL;
    int val = 0;
    if (p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (p_step(st) == SQLITE_ROW) val = p_col_int(st, 0);
        p_finalize(st);
    }
    return val;
}

void storage_get_stats(StorageStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_st_lock_init) return;
    platform_mutex_lock(&g_st_lock);
    if (!g_db) {
        platform_mutex_unlock(&g_st_lock);
        return;
    }
    out->ready = 1;
    out->in_memory = g_in_memory;
    snprintf(out->db_path, sizeof(out->db_path), "%s", g_db_path);
    out->device_count   = query_count_locked("SELECT COUNT(*) FROM devices");
    out->alert_count    = query_count_locked("SELECT COUNT(*) FROM warden_alerts");
    out->scan_count     = query_count_locked("SELECT COUNT(*) FROM sonar_scans");
    out->rule_count     = query_count_locked("SELECT COUNT(*) FROM arbiter_rules");
    out->snapshot_count = query_count_locked("SELECT COUNT(*) FROM risk_snapshots");
    if (!g_in_memory) {
        struct stat st;
        if (stat(g_db_path, &st) == 0) out->db_bytes = (uint64_t)st.st_size;
    }
    platform_mutex_unlock(&g_st_lock);
}

int storage_upsert_device(const char *mac, const char *ip, const char *hostname,
                          const char *vendor, const char *os_guess,
                          const char *device_type, time_t seen_at) {
    if (!mac || !mac[0] || !g_db) return -1;
    if (seen_at <= 0) seen_at = time(NULL);

    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }

    int existed = 0;
    char prev_ip[MAX_IP_LEN] = "";
    sqlite3_stmt *st = NULL;
    if (p_prepare(g_db, "SELECT last_ip FROM devices WHERE mac=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) {
            existed = 1;
            const unsigned char *t = p_col_text(st, 0);
            if (t) snprintf(prev_ip, sizeof(prev_ip), "%s", (const char *)t);
        }
        p_finalize(st);
    }

    if (!existed) {
        if (p_prepare(g_db,
                "INSERT INTO devices(mac,last_ip,hostname,vendor,os_guess,device_type,first_seen,last_seen)"
                " VALUES(?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
            p_bind_text(st, 2, ip ? ip : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 3, hostname ? hostname : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 4, vendor ? vendor : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 5, os_guess ? os_guess : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 6, device_type ? device_type : "", -1, SQLITE_TRANSIENT);
            p_bind_int64(st, 7, (long long)seen_at);
            p_bind_int64(st, 8, (long long)seen_at);
            p_step(st);
            p_finalize(st);
        }
    } else {
        if (p_prepare(g_db,
                "UPDATE devices SET last_ip=COALESCE(NULLIF(?,''),last_ip),"
                " hostname=COALESCE(NULLIF(?,''),hostname),"
                " vendor=COALESCE(NULLIF(?,''),vendor),"
                " os_guess=COALESCE(NULLIF(?,''),os_guess),"
                " device_type=COALESCE(NULLIF(?,''),device_type),"
                " last_seen=? WHERE mac=?", -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, ip ? ip : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 2, hostname ? hostname : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 3, vendor ? vendor : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 4, os_guess ? os_guess : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 5, device_type ? device_type : "", -1, SQLITE_TRANSIENT);
            p_bind_int64(st, 6, (long long)seen_at);
            p_bind_text(st, 7, mac, -1, SQLITE_TRANSIENT);
            p_step(st);
            p_finalize(st);
        }
    }

    if (ip && ip[0] && (!existed || strcmp(prev_ip, ip) != 0)) {
        if (p_prepare(g_db,
                "INSERT INTO device_ip_history(mac,ip,seen_at) VALUES(?,?,?)",
                -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
            p_bind_text(st, 2, ip, -1, SQLITE_TRANSIENT);
            p_bind_int64(st, 3, (long long)seen_at);
            p_step(st);
            p_finalize(st);
        }
    }

    platform_mutex_unlock(&g_st_lock);
    return existed ? 0 : 1;
}

time_t storage_get_device_first_seen(const char *mac) {
    if (!mac || !mac[0] || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    time_t res = 0;
    sqlite3_stmt *st = NULL;
    if (g_db && p_prepare(g_db, "SELECT first_seen FROM devices WHERE mac=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) res = (time_t)p_col_int64(st, 0);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return res;
}

int storage_set_device_meta(const char *mac, int is_trusted,
                            const char *custom_label, const char *notes) {
    if (!mac || !mac[0] || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE devices SET is_trusted=?, custom_label=?, notes=? WHERE mac=?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, is_trusted ? 1 : 0);
        p_bind_text(st, 2, custom_label ? custom_label : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, notes ? notes : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, mac, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_save_alert(time_t ts, const char *sig_name, const char *src_ip,
                       const char *dst_ip, int src_port, int dst_port,
                       const char *severity, double score, int confidence,
                       int status, const char *analyst_note,
                       const char *evidence_pcap, const char *description) {
    if (!sig_name || !g_db) return -1;
    if (ts <= 0) ts = time(NULL);
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO warden_alerts(ts,sig_name,src_ip,dst_ip,src_port,dst_port,"
            "severity,score,confidence,status,analyst_note,evidence_pcap,description)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)ts);
        p_bind_text(st, 2, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, src_ip ? src_ip : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, dst_ip ? dst_ip : "", -1, SQLITE_TRANSIENT);
        p_bind_int(st, 5, src_port);
        p_bind_int(st, 6, dst_port);
        p_bind_text(st, 7, severity ? severity : "LOW", -1, SQLITE_TRANSIENT);
        p_bind_double(st, 8, score);
        p_bind_int(st, 9, confidence);
        p_bind_int(st, 10, status);
        p_bind_text(st, 11, analyst_note ? analyst_note : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 12, evidence_pcap ? evidence_pcap : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 13, description ? description : "", -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_triage(const char *sig_name, const char *src_ip,
                                int status, const char *analyst_note) {
    if (!sig_name || !src_ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE warden_alerts SET status=?, analyst_note=? "
            "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? ORDER BY id DESC LIMIT 1)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, status);
        p_bind_text(st, 2, analyst_note ? analyst_note : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, src_ip, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_save_sonar_scan(const char *target_ip, const char *os_guess,
                            const StoragePortEntry *ports, int port_count,
                            int total_vulns, StorageSonarDiff *diff_out) {
    if (!target_ip || !target_ip[0] || !g_db) return -1;
    if (diff_out) memset(diff_out, 0, sizeof(*diff_out));

    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }

    /* Compute diff against previous scan of same target_ip */
    long long prev_scan_id = 0;
    int prev_vulns = 0;
    int prev_ports[256];
    int prev_pn = 0;
    sqlite3_stmt *st = NULL;
    if (p_prepare(g_db,
            "SELECT id, vuln_count FROM sonar_scans WHERE target_ip=? ORDER BY id DESC LIMIT 1",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, target_ip, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) {
            prev_scan_id = p_col_int64(st, 0);
            prev_vulns = p_col_int(st, 1);
        }
        p_finalize(st);
    }
    if (prev_scan_id > 0) {
        if (p_prepare(g_db, "SELECT port FROM sonar_ports WHERE scan_id=?",
                      -1, &st, NULL) == SQLITE_OK) {
            p_bind_int64(st, 1, prev_scan_id);
            while (p_step(st) == SQLITE_ROW && prev_pn < 256)
                prev_ports[prev_pn++] = p_col_int(st, 0);
            p_finalize(st);
        }
    }

    time_t now = time(NULL);
    long long scan_id = 0;
    if (p_prepare(g_db,
            "INSERT INTO sonar_scans(started_at,target_ip,open_ports,vuln_count,os_guess)"
            " VALUES(?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)now);
        p_bind_text(st, 2, target_ip, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 3, port_count);
        p_bind_int(st, 4, total_vulns);
        p_bind_text(st, 5, os_guess ? os_guess : "", -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) scan_id = p_last_rowid(g_db);
        p_finalize(st);
    }

    if (scan_id > 0 && ports && port_count > 0) {
        for (int i = 0; i < port_count; i++) {
            if (p_prepare(g_db,
                    "INSERT INTO sonar_ports(scan_id,target_ip,port,proto,service,product,version,cve_count,recorded_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
                p_bind_int64(st, 1, scan_id);
                p_bind_text(st, 2, target_ip, -1, SQLITE_TRANSIENT);
                p_bind_int(st, 3, ports[i].port);
                p_bind_text(st, 4, ports[i].proto, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 5, ports[i].service, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 6, ports[i].product, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 7, ports[i].version, -1, SQLITE_TRANSIENT);
                p_bind_int(st, 8, ports[i].cve_count);
                p_bind_int64(st, 9, (long long)now);
                p_step(st);
                p_finalize(st);
            }
        }
    }

    if (diff_out && prev_scan_id > 0) {
        diff_out->prev_scan_exists = 1;
        diff_out->new_cves = total_vulns - prev_vulns;
        for (int i = 0; i < port_count; i++) {
            int found = 0;
            for (int k = 0; k < prev_pn; k++)
                if (prev_ports[k] == ports[i].port) { found = 1; break; }
            if (!found) {
                diff_out->new_open_ports++;
                if (diff_out->new_ports_n < 32)
                    diff_out->new_ports_list[diff_out->new_ports_n++] = ports[i].port;
            }
        }
        for (int k = 0; k < prev_pn; k++) {
            int still = 0;
            for (int i = 0; i < port_count; i++)
                if (ports[i].port == prev_ports[k]) { still = 1; break; }
            if (!still) diff_out->closed_ports++;
        }
    }

    platform_mutex_unlock(&g_st_lock);
    return (scan_id > 0) ? 0 : -1;
}

int storage_save_arbiter_rule(const char *ip, const char *domain, int mode) {
    if (!ip || !domain || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR REPLACE INTO arbiter_rules(ip,domain,mode,created_at) VALUES(?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, domain, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 3, mode);
        p_bind_int64(st, 4, (long long)time(NULL));
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_delete_arbiter_rule(const char *ip, const char *domain) {
    if (!ip || !domain || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM arbiter_rules WHERE ip=? AND domain=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, domain, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_arbiter_rules(StorageArbiterRule *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db, "SELECT ip, domain, mode FROM arbiter_rules ORDER BY created_at ASC",
                          -1, &st, NULL) == SQLITE_OK) {
        while (p_step(st) == SQLITE_ROW && n < max) {
            const unsigned char *ip = p_col_text(st, 0);
            const unsigned char *dm = p_col_text(st, 1);
            snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip ? (const char *)ip : "");
            snprintf(out[n].domain, sizeof(out[n].domain), "%s", dm ? (const char *)dm : "");
            out[n].mode = p_col_int(st, 2);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_save_ratelimit(const char *ip, uint32_t down_kbps, uint32_t up_kbps) {
    if (!ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR REPLACE INTO arbiter_ratelimits(ip,down_kbps,up_kbps,created_at) VALUES(?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, ip, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 2, (int)down_kbps);
        p_bind_int(st, 3, (int)up_kbps);
        p_bind_int64(st, 4, (long long)time(NULL));
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_delete_ratelimit(const char *ip) {
    if (!ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM arbiter_ratelimits WHERE ip=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, ip, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_ratelimits(StorageRateLimit *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db, "SELECT ip, down_kbps, up_kbps FROM arbiter_ratelimits",
                          -1, &st, NULL) == SQLITE_OK) {
        while (p_step(st) == SQLITE_ROW && n < max) {
            const unsigned char *ip = p_col_text(st, 0);
            snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip ? (const char *)ip : "");
            out[n].down_kbps = (uint32_t)p_col_int(st, 1);
            out[n].up_kbps = (uint32_t)p_col_int(st, 2);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_record_risk_snapshot(const char *grade, float avg_score,
                                 int crit_cves, int active_alerts,
                                 int host_count) {
    if (!grade || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO risk_snapshots(ts,grade,avg_score,crit_cves,active_alerts,host_count)"
            " VALUES(?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)time(NULL));
        p_bind_text(st, 2, grade, -1, SQLITE_TRANSIENT);
        p_bind_double(st, 3, (double)avg_score);
        p_bind_int(st, 4, crit_cves);
        p_bind_int(st, 5, active_alerts);
        p_bind_int(st, 6, host_count);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_risk_snapshots(StorageRiskPoint *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT ts,grade,avg_score,crit_cves,active_alerts,host_count "
            "FROM (SELECT * FROM risk_snapshots ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            out[n].ts = (time_t)p_col_int64(st, 0);
            const unsigned char *g = p_col_text(st, 1);
            snprintf(out[n].grade, sizeof(out[n].grade), "%s", g ? (const char *)g : "C");
            out[n].avg_score = (float)p_col_double(st, 2);
            out[n].crit_cves = p_col_int(st, 3);
            out[n].active_alerts = p_col_int(st, 4);
            out[n].host_count = p_col_int(st, 5);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_apply_retention(int keep_days) {
    if (keep_days < 1 || !g_db) return -1;
    time_t cutoff = time(NULL) - (time_t)keep_days * 86400;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    if (g_db && p_prepare(g_db,
            "DELETE FROM warden_alerts WHERE ts < ? AND severity IN ('LOW','MEDIUM','DUSUK','ORTA')",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)cutoff);
        p_step(st);
        p_finalize(st);
    }
    if (g_db && p_prepare(g_db,
            "DELETE FROM device_ip_history WHERE seen_at < ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)cutoff);
        p_step(st);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return 0;
}

int storage_backup_to(const char *dest_path) {
    if (!dest_path || !dest_path[0] || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }
    /* Use SQLite VACUUM INTO ? (atomic, safe with WAL & even works for :memory:) */
    sqlite3_stmt *st = NULL;
    int rc = -1;
    unlink(dest_path);
    if (p_prepare(g_db, "VACUUM INTO ?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, dest_path, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}
