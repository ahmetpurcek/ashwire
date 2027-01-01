/*
 * storage.c — SQLite3 Persistent Store loaded dynamically via libsqlite3.so.0
 *
 * Uses WAL journal mode, parameterized prepared statements (zero SQL injection),
 * automatic :memory: isolation in --demo mode, and clean retention + backup.
 */
#include "storage.h"
#include "app_config.h"
#include "demo.h"
#include "platform.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <unistd.h>

/* Minimal SQLite3 C ABI definitions (standard stable ABI since SQLite 3.0) */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK             0
#define SQLITE_ROW            100
#define SQLITE_DONE           101
#define SQLITE_OPEN_READONLY  0x00000001
#define SQLITE_TRANSIENT      ((void (*)(void *))-1)

typedef int (*fn_open_t)(const char *, sqlite3 **);
typedef int (*fn_open_v2_t)(const char *, sqlite3 **, int, const char *);
typedef int (*fn_close_t)(sqlite3 *);
typedef int (*fn_exec_t)(sqlite3 *, const char *, void *, void *, char **);
typedef void (*fn_free_t)(void *);
typedef int (*fn_prepare_v2_t)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
typedef int (*fn_step_t)(sqlite3_stmt *);
typedef int (*fn_reset_t)(sqlite3_stmt *);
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
typedef int (*fn_changes_t)(sqlite3 *);

static void             *g_sql_dl = NULL;
static fn_open_t         p_open = NULL;
static fn_open_v2_t      p_open_v2 = NULL;
static fn_close_t        p_close = NULL;
static fn_exec_t         p_exec = NULL;
static fn_free_t         p_free = NULL;
static fn_prepare_v2_t   p_prepare = NULL;
static fn_step_t         p_step = NULL;
static fn_reset_t        p_reset = NULL;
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
static fn_changes_t      p_changes = NULL;

static _Atomic(sqlite3 *)  g_db = NULL;      /* set under g_st_lock; storage_is_ready() asks without it */
static sqlite3          *g_ro_db = NULL; /* Dedicated read-only WAL connection for lock-free concurrent reads */
static char              g_db_path[512] = "";
static char              g_network_id[64] = "";
static int               g_in_memory = 0;
static platform_mutex_t  g_st_lock;
static platform_mutex_t  g_ro_lock;
static int               g_st_lock_init = 0;

static void st_lock_ensure(void) {
    if (!g_st_lock_init) {
        platform_mutex_init(&g_st_lock);
        platform_mutex_init(&g_ro_lock);
        g_st_lock_init = 1;
    }
}

/* Acquire read-only WAL connection when available (file-backed DB), or fall back
 * seamlessly to the primary write connection (e.g. :memory: DB). */
static int st_read_lock(sqlite3 **db_out) {
    st_lock_ensure();
    platform_mutex_lock(&g_ro_lock);
    if (g_ro_db) {
        *db_out = g_ro_db;
        return 1;
    }
    platform_mutex_unlock(&g_ro_lock);
    platform_mutex_lock(&g_st_lock);
    *db_out = g_db;
    return 0;
}

static void st_read_unlock(int used_ro) {
    if (used_ro) platform_mutex_unlock(&g_ro_lock);
    else         platform_mutex_unlock(&g_st_lock);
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
    p_open_v2      = (fn_open_v2_t)dlsym(g_sql_dl, "sqlite3_open_v2");
    p_close        = (fn_close_t)dlsym(g_sql_dl, "sqlite3_close");
    p_exec         = (fn_exec_t)dlsym(g_sql_dl, "sqlite3_exec");
    p_free         = (fn_free_t)dlsym(g_sql_dl, "sqlite3_free");
    p_prepare      = (fn_prepare_v2_t)dlsym(g_sql_dl, "sqlite3_prepare_v2");
    p_step         = (fn_step_t)dlsym(g_sql_dl, "sqlite3_step");
    p_reset        = (fn_reset_t)dlsym(g_sql_dl, "sqlite3_reset");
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
    p_changes      = (fn_changes_t)dlsym(g_sql_dl, "sqlite3_changes");

    if (!p_open || !p_close || !p_exec || !p_prepare || !p_step || !p_reset ||
        !p_finalize || !p_bind_text || !p_bind_int || !p_bind_int64 ||
        !p_bind_double || !p_col_int || !p_col_int64 || !p_col_double ||
        !p_col_text || !p_last_rowid || !p_changes) {
        dlclose(g_sql_dl);
        g_sql_dl = NULL;
        return -1;
    }
    return 0;
}

static void ensure_data_dir(void) {
    char d[512];
    if (ash_data_dir(d, sizeof(d)) == 0)
        ash_ensure_dir(d, 0700);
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
        "  description TEXT DEFAULT '',"
        "  direction INTEGER DEFAULT 0,"
        "  mitre_tactic TEXT DEFAULT '',"
        "  mitre_id TEXT DEFAULT '',"
        "  sensor_id TEXT DEFAULT 'local',"
        "  process_name TEXT DEFAULT '',"
        "  process_pid INTEGER DEFAULT 0,"
        "  username TEXT DEFAULT '',"
        "  network_id TEXT DEFAULT ''"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_wa_ts ON warden_alerts(ts);"
        "CREATE INDEX IF NOT EXISTS idx_wa_sig_src ON warden_alerts(sig_name, src_ip, dst_ip);"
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
        "CREATE TABLE IF NOT EXISTS engine_state ("
        "  kind TEXT NOT NULL,"
        "  key TEXT NOT NULL,"
        "  val TEXT NOT NULL,"
        "  created_at INTEGER NOT NULL,"
        "  PRIMARY KEY(kind, key)"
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
        ");"
        "CREATE TABLE IF NOT EXISTS behavior_profiles ("
        "  host_ip TEXT PRIMARY KEY,"
        "  first_seen INTEGER NOT NULL,"
        "  samples INTEGER DEFAULT 0,"
        "  upload_count INTEGER DEFAULT 0,"
        "  upload_mean REAL DEFAULT 0.0,"
        "  upload_m2 REAL DEFAULT 0.0"
        ");"
        "CREATE TABLE IF NOT EXISTS behavior_edges ("
        "  host_ip TEXT NOT NULL,"
        "  peer_ip TEXT NOT NULL,"
        "  dst_port INTEGER NOT NULL,"
        "  first_seen INTEGER NOT NULL,"
        "  PRIMARY KEY(host_ip, peer_ip, dst_port)"
        ");"
        "CREATE TABLE IF NOT EXISTS behavior_attrs ("
        "  host_ip TEXT NOT NULL,"
        "  kind TEXT NOT NULL,"
        "  val TEXT NOT NULL,"
        "  first_seen INTEGER NOT NULL,"
        "  PRIMARY KEY(host_ip, kind, val)"
        ");"
        "CREATE TABLE IF NOT EXISTS warden_suppressions ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  sig_pattern TEXT NOT NULL DEFAULT '',"
        "  host_ip TEXT NOT NULL DEFAULT '',"
        "  extra TEXT NOT NULL DEFAULT '',"
        "  reason TEXT NOT NULL DEFAULT '',"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS ai_sessions ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  title TEXT NOT NULL,"
        "  context_tab TEXT DEFAULT '',"
        "  context_ip TEXT DEFAULT '',"
        "  created_at INTEGER NOT NULL,"
        "  updated_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_ais_upd ON ai_sessions(updated_at DESC);"
        "CREATE TABLE IF NOT EXISTS ai_messages ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  session_id INTEGER NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,"
        "  role TEXT NOT NULL,"
        "  content TEXT NOT NULL,"
        "  action_json TEXT DEFAULT '',"
        "  action_state INTEGER DEFAULT 0,"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_aim_sid ON ai_messages(session_id, id);"
        "CREATE TABLE IF NOT EXISTS web_users ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  username TEXT UNIQUE NOT NULL,"
        "  role TEXT NOT NULL DEFAULT 'admin',"
        "  pass_salt TEXT NOT NULL,"
        "  pass_hash TEXT NOT NULL,"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS web_recovery_codes ("
        "  username TEXT NOT NULL,"
        "  code_hash TEXT NOT NULL,"
        "  PRIMARY KEY(username, code_hash)"
        ");"
        "CREATE TABLE IF NOT EXISTS web_sessions ("
        "  sid TEXT PRIMARY KEY,"
        "  user_id INTEGER NOT NULL,"
        "  username TEXT NOT NULL,"
        "  role TEXT NOT NULL,"
        "  csrf_token TEXT NOT NULL,"
        "  client_ip TEXT DEFAULT '',"
        "  created_at INTEGER NOT NULL,"
        "  expires_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_ws_exp ON web_sessions(expires_at);"
        "CREATE TABLE IF NOT EXISTS audit_log ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  username TEXT NOT NULL,"
        "  client_ip TEXT DEFAULT '',"
        "  action TEXT NOT NULL,"
        "  target TEXT DEFAULT '',"
        "  params_json TEXT DEFAULT '',"
        "  result_code INTEGER DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_aud_ts ON audit_log(ts DESC);"
        "CREATE TABLE IF NOT EXISTS aegis_events ("
        "  id INTEGER PRIMARY KEY,"
        "  created_ts INTEGER NOT NULL,"
        "  expires_ts INTEGER DEFAULT 0,"
        "  status INTEGER NOT NULL,"
        "  rule_id INTEGER DEFAULT 0,"
        "  rule_name TEXT DEFAULT '',"
        "  trigger_kind INTEGER DEFAULT 0,"
        "  actions INTEGER DEFAULT 0,"
        "  applied_actions INTEGER DEFAULT 0,"
        "  target_ip TEXT DEFAULT '',"
        "  target_mac TEXT DEFAULT '',"
        "  domain TEXT DEFAULT '',"
        "  pcap_path TEXT DEFAULT '',"
        "  webhook_url TEXT DEFAULT '',"
        "  webhook_fmt TEXT DEFAULT '',"
        "  webhook_auth TEXT DEFAULT '',"
        "  detail TEXT DEFAULT '',"
        "  outcome TEXT DEFAULT '',"
        "  rl_down_kbps INTEGER DEFAULT 0,"
        "  rl_up_kbps INTEGER DEFAULT 0,"
        "  watchlist_added INTEGER DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_agev_ts ON aegis_events(created_ts DESC);"
        "CREATE TABLE IF NOT EXISTS telemetry_archive ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  kind TEXT NOT NULL,"
        "  src_ip TEXT DEFAULT '',"
        "  dst_ip TEXT DEFAULT '',"
        "  src_port INTEGER DEFAULT 0,"
        "  dst_port INTEGER DEFAULT 0,"
        "  proto INTEGER DEFAULT 0,"
        "  direction INTEGER DEFAULT 0,"
        "  bytes INTEGER DEFAULT 0,"
        "  packets INTEGER DEFAULT 0,"
        "  domain TEXT DEFAULT '',"
        "  ja3 TEXT DEFAULT '',"
        "  ja4 TEXT DEFAULT '',"
        "  proc TEXT DEFAULT '',"
        "  source TEXT DEFAULT '',"
        "  summary TEXT DEFAULT '',"
        "  ti_hit INTEGER DEFAULT 0,"
        "  dga_suspect INTEGER DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_ta_ts ON telemetry_archive(ts DESC);"
        "CREATE INDEX IF NOT EXISTS idx_ta_src ON telemetry_archive(src_ip);"
        "CREATE INDEX IF NOT EXISTS idx_ta_dst ON telemetry_archive(dst_ip);"
        "CREATE INDEX IF NOT EXISTS idx_ta_dom ON telemetry_archive(domain);"
        "CREATE INDEX IF NOT EXISTS idx_ta_ja4 ON telemetry_archive(ja4);";
    int rc = exec_sql_locked(schema);
    if (rc != 0) return rc;
    /* Safe idempotent column migrations for existing ashwire.db files */
    static const char *migrations[] = {
        "ALTER TABLE warden_alerts ADD COLUMN direction INTEGER DEFAULT 0;",
        "ALTER TABLE warden_alerts ADD COLUMN mitre_tactic TEXT DEFAULT '';",
        "ALTER TABLE warden_alerts ADD COLUMN mitre_id TEXT DEFAULT '';",
        "ALTER TABLE warden_alerts ADD COLUMN sensor_id TEXT DEFAULT 'local';",
        "ALTER TABLE warden_alerts ADD COLUMN process_name TEXT DEFAULT '';",
        "ALTER TABLE warden_alerts ADD COLUMN process_pid INTEGER DEFAULT 0;",
        "ALTER TABLE warden_alerts ADD COLUMN username TEXT DEFAULT '';",
        "ALTER TABLE behavior_profiles ADD COLUMN up_day INTEGER DEFAULT 0;",
        "ALTER TABLE behavior_profiles ADD COLUMN up_today INTEGER DEFAULT 0;",
        "ALTER TABLE behavior_profiles ADD COLUMN up_max INTEGER DEFAULT 0;",
        "ALTER TABLE web_users ADD COLUMN last_login INTEGER DEFAULT 0;",
        "ALTER TABLE web_users ADD COLUMN totp_secret TEXT DEFAULT '';",
        "ALTER TABLE web_users ADD COLUMN totp_last INTEGER DEFAULT 0;",
        "ALTER TABLE aegis_events ADD COLUMN webhook_auth TEXT DEFAULT '';",
        "ALTER TABLE warden_alerts ADD COLUMN network_id TEXT DEFAULT '';",
        "ALTER TABLE warden_suppressions ADD COLUMN expires_at INTEGER DEFAULT 0;"
    };
    for (unsigned i = 0; i < sizeof(migrations) / sizeof(migrations[0]); i++) {
        char *err = NULL;
        (void)p_exec(g_db, migrations[i], NULL, NULL, &err);
        if (err && p_free) p_free(err);
    }
    return 0;
}

/* ---- restoring a backup ----
 * The engine keeps much of the database in memory, so it is exchanged before it
 * is opened, never underneath a running engine. */

static int restore_paths(char *db, char *staged, size_t sz) {
    if (demo_is_active() || ash_data_path("ashwire.db", db, sz) != 0) return -1;
    return snprintf(staged, sz, "%s.restore", db) < (int)sz ? 0 : -1;
}

/* the write-ahead log belongs to the database: it is found by its name */
static int db_move(const char *from, const char *to) {
    static const char *const ext[] = { "-wal", "-shm" };
    char a[600], b[600];
    for (int i = 0; i < 2; i++) {
        snprintf(b, sizeof(b), "%s%s", to, ext[i]);
        unlink(b);
    }
    if (rename(from, to) != 0) return -1;
    snprintf(a, sizeof(a), "%s-wal", from);
    snprintf(b, sizeof(b), "%s-wal", to);
    int rc = access(a, F_OK) == 0 ? rename(a, b) : 0;
    snprintf(a, sizeof(a), "%s-shm", from);
    unlink(a);
    return rc;
}

static void db_remove(const char *path) {
    char p[600];
    unlink(path);
    snprintf(p, sizeof(p), "%s-wal", path); unlink(p);
    snprintf(p, sizeof(p), "%s-shm", path); unlink(p);
    snprintf(p, sizeof(p), "%s-journal", path); unlink(p);
}

static long long one_number(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (p_prepare(db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (p_step(st) == SQLITE_ROW) v = p_col_int64(st, 0);
        p_finalize(st);
    }
    return v;
}

/* The file comes from outside: checked as https://www.sqlite.org/security.html asks. */
static const char *backup_problem(const char *path) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    const char *why = NULL;
    int sound = 0;
    if (p_open(path, &db) != SQLITE_OK || !db) {
        if (db) p_close(db);
        return "This is not an Ashwire backup";
    }
    (void)p_exec(db, "PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA mmap_size=0;", NULL, NULL, NULL);
    if (p_prepare(db, "PRAGMA quick_check(1)", -1, &st, NULL) == SQLITE_OK) {
        if (p_step(st) == SQLITE_ROW) {
            const unsigned char *t = p_col_text(st, 0);
            sound = t && strcmp((const char *)t, "ok") == 0;
        }
        p_finalize(st);
    }
    if (!sound) why = "The file is damaged or is not an Ashwire backup";
    else if (one_number(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN "
                            "('web_users','web_sessions','audit_log','devices','warden_alerts','engine_state')") != 6)
        why = "This is not an Ashwire backup";
    else if (one_number(db, "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('trigger','view') "
                            "OR sql LIKE '%VIRTUAL%'") != 0)
        why = "The file holds parts that Ashwire never writes";
    else if (one_number(db, "SELECT COUNT(*) FROM web_users WHERE role='admin' AND length(pass_hash)=64") < 1)
        why = "The backup has no administrator, nobody could sign in";
    else if (p_exec(db, "DELETE FROM web_sessions; PRAGMA journal_mode=DELETE;", NULL, NULL, NULL) != SQLITE_OK)
        why = "The backup could not be prepared";
    if (p_close(db) != SQLITE_OK && !why) why = "The backup could not be prepared";
    return why;
}

int storage_restore_stage(StorageReadCb read_cb, void *ctx, char *err, size_t err_sz) {
    char db[512], staged[512], tmp[540], buf[16384];
    const char *why = NULL;
    st_lock_ensure();
    if (restore_paths(db, staged, sizeof(db)) != 0) {
        snprintf(err, err_sz, "A demo has no database to restore");
        return -1;
    }
    platform_mutex_lock(&g_st_lock);
    int lib = load_sqlite_lib();
    platform_mutex_unlock(&g_st_lock);
    ensure_data_dir();
    snprintf(tmp, sizeof(tmp), "%s.upload-XXXXXX", db);
    int fd = lib == 0 ? mkstemp(tmp) : -1;
    if (fd < 0) {
        snprintf(err, err_sz, "Cannot write to the data directory");
        return -1;
    }
    int n;
    size_t total_written = 0;
    const size_t max_backup_bytes = 256ULL * 1024ULL * 1024ULL;
    while (!why && (n = read_cb(ctx, buf, sizeof(buf))) != 0) {
        if (n < 0) why = "The file did not arrive completely";
        else if (total_written + (size_t)n > max_backup_bytes) why = "The backup file exceeds the 256 MB limit";
        for (int off = 0; !why && off < n; ) {
            ssize_t w = write(fd, buf + off, (size_t)(n - off));
            if (w <= 0) why = "Not enough disk space";
            else { off += (int)w; total_written += (size_t)w; }
        }
    }
    if (fsync(fd) != 0 && !why) why = "Not enough disk space";
    close(fd);
    if (!why) why = backup_problem(tmp);
    if (!why && rename(tmp, staged) != 0) why = "Cannot write to the data directory";
    db_remove(tmp);
    if (why) snprintf(err, err_sz, "%s", why);
    return why ? -1 : 0;
}

int storage_restore_pending(void) {
    char db[512], staged[512];
    return restore_paths(db, staged, sizeof(db)) == 0 && access(staged, F_OK) == 0;
}

int storage_restore_cancel(void) {
    char db[512], staged[512];
    return restore_paths(db, staged, sizeof(db)) == 0 && unlink(staged) == 0 ? 0 : -1;
}

/* 1 = the database was exchanged */
static int restore_apply(void) {
    char db[512], staged[512], old[540];
    if (!storage_restore_pending() || restore_paths(db, staged, sizeof(db)) != 0) return 0;
    snprintf(old, sizeof(old), "%s.before-restore", db);
    if (access(db, F_OK) == 0 && db_move(db, old) != 0) {
        fprintf(stderr, "[STORAGE] Restore skipped: cannot set the current database aside\n");
        return 0;
    }
    if (rename(staged, db) != 0) {
        db_move(old, db);
        fprintf(stderr, "[STORAGE] Restore failed, the previous database stays in use\n");
        return 0;
    }
    fprintf(stderr, "[STORAGE] Backup restored. The previous database is %s\n", old);
    return 1;
}

static void restore_undo(void) {
    char db[512], staged[512], old[540], bad[540];
    if (restore_paths(db, staged, sizeof(db)) != 0) return;
    snprintf(old, sizeof(old), "%s.before-restore", db);
    snprintf(bad, sizeof(bad), "%s.restore-failed", db);
    if (access(old, F_OK) == 0 && db_move(db, bad) == 0) db_move(old, db);
    fprintf(stderr, "[STORAGE] The restored backup does not open, the previous database is back\n");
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
    int restored = 0;
    if (custom_path && custom_path[0]) {
        path = custom_path;
        g_in_memory = (strcmp(custom_path, ":memory:") == 0) ? 1 : 0;
    } else if (demo_is_active()) {
        path = ":memory:";
        g_in_memory = 1;
    } else {
        ensure_data_dir();
        if (ash_data_path("ashwire.db", g_db_path, sizeof(g_db_path)) != 0) {
            path = ":memory:";
            g_in_memory = 1;
        } else {
            path = g_db_path;
            g_in_memory = 0;
            restored = restore_apply();
        }
    }
    if (path != g_db_path)
        snprintf(g_db_path, sizeof(g_db_path), "%s", path);

reopen:
    sqlite3 *opened = NULL;
    const int open_rc = p_open(g_db_path, &opened);
    g_db = opened;
    if (open_rc != SQLITE_OK || !opened) {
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
        if (restored) {
            restored = 0;
            restore_undo();
            goto reopen;
        }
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

    if (!g_in_memory && p_open_v2) {
        sqlite3 *ro = NULL;
        if (p_open_v2(g_db_path, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK && ro) {
            if (p_busy_timeout) p_busy_timeout(ro, 5000);
            p_exec(ro, "PRAGMA query_only=ON;", NULL, NULL, NULL);
            platform_mutex_lock(&g_ro_lock);
            if (g_ro_db) p_close(g_ro_db);
            g_ro_db = ro;
            platform_mutex_unlock(&g_ro_lock);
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
    platform_mutex_lock(&g_ro_lock);
    if (g_ro_db) {
        p_close(g_ro_db);
        g_ro_db = NULL;
    }
    platform_mutex_unlock(&g_ro_lock);
    platform_mutex_lock(&g_st_lock);
    if (g_db) {
        p_close(g_db);
        g_db = NULL;
    }
    g_network_id[0] = '\0';
    platform_mutex_unlock(&g_st_lock);
}

int storage_is_ready(void) {
    return g_db != NULL;
}

static int query_count_db(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    int val = 0;
    if (db && p_prepare(db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (p_step(st) == SQLITE_ROW) val = p_col_int(st, 0);
        p_finalize(st);
    }
    return val;
}

void storage_get_stats(StorageStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_st_lock_init || !g_db) return;
    sqlite3 *db = NULL;
    int ro = st_read_lock(&db);
    if (!db) {
        st_read_unlock(ro);
        return;
    }
    out->ready = 1;
    out->in_memory = g_in_memory;
    snprintf(out->db_path, sizeof(out->db_path), "%s", g_db_path);
    out->device_count   = query_count_db(db, "SELECT COUNT(*) FROM devices");
    out->alert_count    = query_count_db(db, "SELECT COUNT(*) FROM warden_alerts");
    out->scan_count     = query_count_db(db, "SELECT COUNT(*) FROM sonar_scans");
    out->rule_count     = query_count_db(db, "SELECT COUNT(*) FROM arbiter_rules");
    out->snapshot_count = query_count_db(db, "SELECT COUNT(*) FROM risk_snapshots");
    if (!g_in_memory) {
        struct stat st;
        if (stat(g_db_path, &st) == 0) out->db_bytes = (uint64_t)st.st_size;
    }
    st_read_unlock(ro);
}

static int st_is_generic_vendor(const char *v) {
    if (!v || !v[0]) return 1;
    return strcasecmp(v, "Unknown") == 0 ||
           strcasecmp(v, "Bilinmiyor") == 0 ||
           strcasecmp(v, "Private / Randomized MAC") == 0 ||
           strcasecmp(v, "Yerel / Rastgele MAC") == 0;
}

static int st_is_generic_type(const char *t) {
    if (!t || !t[0]) return 1;
    return strcasecmp(t, "Bilinmeyen") == 0 ||
           strcasecmp(t, "Bilinmeyen Cihaz") == 0 ||
           strcasecmp(t, "Unknown") == 0 ||
           strcasecmp(t, "Not identified") == 0;
}

static int st_is_uuid_hostname(const char *s) {
    if (!s || !s[0]) return 0;
    if (!strncasecmp(s, "uuid:", 5) || !strncasecmp(s, "urn:uuid:", 9)) return 1;
    size_t n = strlen(s);
    if (n > 6 && strcasecmp(s + n - 6, ".local") == 0) n -= 6;
    if (n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') {
        int ok = 1;
        for (size_t i = 0; i < 36; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) continue;
            if (!isxdigit((unsigned char)s[i])) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    size_t hex_cnt = 0, digit_cnt = 0, alpha_hex = 0, other_cnt = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '-' || c == '_') continue;
        if (isxdigit(c)) {
            hex_cnt++;
            if (isdigit(c)) digit_cnt++;
            else alpha_hex++;
        } else {
            other_cnt++;
        }
    }
    return (other_cnt == 0 && hex_cnt >= 20 && digit_cnt >= 3 && alpha_hex >= 3);
}

int storage_upsert_device(const char *mac, const char *ip, const char *hostname,
                          const char *vendor, const char *os_guess,
                          const char *device_type, time_t seen_at) {
    if (!mac || !mac[0] || !g_db) return -1;
    if (seen_at <= 0) seen_at = time(NULL);

    const char *clean_host = (hostname && !st_is_uuid_hostname(hostname)) ? hostname : "";

    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }

    int existed = 0;
    char prev_ip[MAX_IP_LEN] = "";
    char prev_host[MAX_HOSTNAME_LEN] = "";
    sqlite3_stmt *st = NULL;
    if (p_prepare(g_db, "SELECT last_ip, hostname FROM devices WHERE mac=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) {
            existed = 1;
            const unsigned char *t = p_col_text(st, 0);
            if (t) snprintf(prev_ip, sizeof(prev_ip), "%s", (const char *)t);
            const unsigned char *h = p_col_text(st, 1);
            if (h) snprintf(prev_host, sizeof(prev_host), "%s", (const char *)h);
        }
        p_finalize(st);
    }

    if (!existed) {
        if (p_prepare(g_db,
                "INSERT INTO devices(mac,last_ip,hostname,vendor,os_guess,device_type,first_seen,last_seen)"
                " VALUES(?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
            p_bind_text(st, 2, ip ? ip : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 3, clean_host, -1, SQLITE_TRANSIENT);
            p_bind_text(st, 4, vendor ? vendor : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 5, os_guess ? os_guess : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 6, device_type ? device_type : "", -1, SQLITE_TRANSIENT);
            p_bind_int64(st, 7, (long long)seen_at);
            p_bind_int64(st, 8, (long long)seen_at);
            p_step(st);
            p_finalize(st);
        }
    } else {
        /* Never overwrite an informative saved vendor/device_type with generic placeholders,
         * but ALWAYS purge previously saved ephemeral UUID hostnames! */
        const char *upd_vendor = st_is_generic_vendor(vendor) ? "" : vendor;
        const char *upd_type   = st_is_generic_type(device_type) ? "" : device_type;
        int purge_prev_host = st_is_uuid_hostname(prev_host);
        const char *sql = purge_prev_host
            ? "UPDATE devices SET last_ip=COALESCE(NULLIF(?,''),last_ip),"
              " hostname=?,"
              " vendor=COALESCE(NULLIF(?,''),vendor),"
              " os_guess=COALESCE(NULLIF(?,''),os_guess),"
              " device_type=COALESCE(NULLIF(?,''),device_type),"
              " last_seen=? WHERE mac=?"
            : "UPDATE devices SET last_ip=COALESCE(NULLIF(?,''),last_ip),"
              " hostname=COALESCE(NULLIF(?,''),hostname),"
              " vendor=COALESCE(NULLIF(?,''),vendor),"
              " os_guess=COALESCE(NULLIF(?,''),os_guess),"
              " device_type=COALESCE(NULLIF(?,''),device_type),"
              " last_seen=? WHERE mac=?";
        if (p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, ip ? ip : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 2, clean_host, -1, SQLITE_TRANSIENT);
            p_bind_text(st, 3, upd_vendor ? upd_vendor : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 4, os_guess ? os_guess : "", -1, SQLITE_TRANSIENT);
            p_bind_text(st, 5, upd_type ? upd_type : "", -1, SQLITE_TRANSIENT);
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
    sqlite3 *db = NULL;
    int ro = st_read_lock(&db);
    time_t res = 0;
    sqlite3_stmt *st = NULL;
    if (db && p_prepare(db, "SELECT first_seen FROM devices WHERE mac=?",
                        -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, mac, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) res = (time_t)p_col_int64(st, 0);
        p_finalize(st);
    }
    st_read_unlock(ro);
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

void storage_set_network_id(const char *net_id) {
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    if (!net_id || !net_id[0]) {
        g_network_id[0] = '\0';
    } else {
        size_t i = 0;
        for (; net_id[i] && i + 1 < sizeof(g_network_id); i++) {
            char c = net_id[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            g_network_id[i] = c;
        }
        g_network_id[i] = '\0';
    }
    platform_mutex_unlock(&g_st_lock);
}

void storage_get_network_id(char *out, size_t sz) {
    if (!out || sz == 0) return;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    snprintf(out, sz, "%s", g_network_id);
    platform_mutex_unlock(&g_st_lock);
}

long long storage_save_alert_ex_id(time_t ts, const char *sig_name, const char *src_ip,
                                   const char *dst_ip, int src_port, int dst_port,
                                   const char *severity, double score, int confidence,
                                   int status, const char *analyst_note,
                                   const char *evidence_pcap, const char *description,
                                   int direction, const char *mitre_tactic,
                                   const char *mitre_id, const char *sensor_id,
                                   const char *process_name, int process_pid,
                                   const char *username) {
    if (!sig_name || !g_db) return -1;
    if (ts <= 0) ts = time(NULL);
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    long long row_id = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO warden_alerts(ts,sig_name,src_ip,dst_ip,src_port,dst_port,"
            "severity,score,confidence,status,analyst_note,evidence_pcap,description,"
            "direction,mitre_tactic,mitre_id,sensor_id,process_name,process_pid,username,network_id)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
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
        p_bind_int(st, 14, direction);
        p_bind_text(st, 15, mitre_tactic ? mitre_tactic : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 16, mitre_id ? mitre_id : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 17, (sensor_id && sensor_id[0]) ? sensor_id : "local", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 18, process_name ? process_name : "", -1, SQLITE_TRANSIENT);
        p_bind_int(st, 19, process_pid);
        p_bind_text(st, 20, username ? username : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 21, g_network_id, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) row_id = p_last_rowid(g_db);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return row_id;
}

int storage_save_alert_ex(time_t ts, const char *sig_name, const char *src_ip,
                          const char *dst_ip, int src_port, int dst_port,
                          const char *severity, double score, int confidence,
                          int status, const char *analyst_note,
                          const char *evidence_pcap, const char *description,
                          int direction, const char *mitre_tactic,
                          const char *mitre_id, const char *sensor_id,
                          const char *process_name, int process_pid,
                          const char *username) {
    return storage_save_alert_ex_id(ts, sig_name, src_ip, dst_ip, src_port, dst_port,
                                    severity, score, confidence, status, analyst_note,
                                    evidence_pcap, description, direction, mitre_tactic,
                                    mitre_id, sensor_id, process_name, process_pid,
                                    username) > 0 ? 0 : -1;
}

int storage_save_alert(time_t ts, const char *sig_name, const char *src_ip,
                       const char *dst_ip, int src_port, int dst_port,
                       const char *severity, double score, int confidence,
                       int status, const char *analyst_note,
                       const char *evidence_pcap, const char *description) {
    return storage_save_alert_ex(ts, sig_name, src_ip, dst_ip, src_port, dst_port,
                                 severity, score, confidence, status, analyst_note,
                                 evidence_pcap, description, 0, "", "", "local", "", 0, "");
}

int storage_update_alert_evidence_by_id(long long id, const char *evidence_pcap) {
    if (id <= 0 || !evidence_pcap || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "UPDATE warden_alerts SET evidence_pcap=? WHERE id=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, evidence_pcap, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 2, id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_evidence(const char *sig_name, const char *src_ip,
                                  const char *dst_ip, const char *evidence_pcap) {
    if (!sig_name || !src_ip || !evidence_pcap || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE warden_alerts SET evidence_pcap=? "
            "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? AND dst_ip=? ORDER BY id DESC LIMIT 1)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, evidence_pcap, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, src_ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, dst_ip ? dst_ip : "", -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_description_by_id(long long id, const char *description) {
    if (id <= 0 || !description || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "UPDATE warden_alerts SET description=? WHERE id=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, description, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 2, id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_description(const char *sig_name, const char *src_ip,
                                     const char *dst_ip, const char *description) {
    if (!sig_name || !src_ip || !description || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE warden_alerts SET description=? "
            "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? AND dst_ip=? ORDER BY id DESC LIMIT 1)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, description, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, src_ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, dst_ip ? dst_ip : "", -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_triage_by_id(long long id, int status,
                                      const char *analyst_note) {
    if (id <= 0 || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE warden_alerts SET status=?, analyst_note=? WHERE id=?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, status);
        p_bind_text(st, 2, analyst_note ? analyst_note : "", -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 3, id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_triage_ex(const char *sig_name, const char *src_ip,
                                   const char *dst_ip, int status,
                                   const char *analyst_note) {
    if (!sig_name || !src_ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    int has_dst = (dst_ip && dst_ip[0]);
    const char *sql = has_dst
        ? "UPDATE warden_alerts SET status=?, analyst_note=? "
          "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? AND dst_ip=? ORDER BY id DESC LIMIT 1)"
        : "UPDATE warden_alerts SET status=?, analyst_note=? "
          "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? ORDER BY id DESC LIMIT 1)";
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, status);
        p_bind_text(st, 2, analyst_note ? analyst_note : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, src_ip, -1, SQLITE_TRANSIENT);
        if (has_dst) p_bind_text(st, 5, dst_ip, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_update_alert_triage(const char *sig_name, const char *src_ip,
                                int status, const char *analyst_note) {
    return storage_update_alert_triage_ex(sig_name, src_ip, NULL, status, analyst_note);
}

int storage_delete_alert_by_id(long long id) {
    if (id <= 0 || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM warden_alerts WHERE id=?",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_delete_alert(const char *sig_name, const char *src_ip, const char *dst_ip) {
    if (!sig_name || !src_ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "DELETE FROM warden_alerts "
            "WHERE id=(SELECT id FROM warden_alerts WHERE sig_name=? AND src_ip=? AND dst_ip=? ORDER BY id DESC LIMIT 1)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, sig_name, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, src_ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, dst_ip ? dst_ip : "", -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_clear_alerts(void) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    int rc = -1;
    if (g_db && p_exec(g_db, "DELETE FROM warden_alerts;", NULL, NULL, NULL) == SQLITE_OK)
        rc = 0;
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
    int tx_ok = (p_exec(g_db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK);
    if (tx_ok && p_prepare(g_db,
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
        if (p_prepare(g_db,
                "INSERT INTO sonar_ports(scan_id,target_ip,port,proto,service,product,version,cve_count,recorded_at)"
                " VALUES(?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            for (int i = 0; i < port_count; i++) {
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
                p_reset(st);
            }
            p_finalize(st);
        }
    }
    if (tx_ok) {
        if (p_exec(g_db, scan_id > 0 ? "COMMIT;" : "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK)
            scan_id = 0;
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
            if (!still) {
                diff_out->closed_ports++;
                if (diff_out->closed_ports_n < 32)
                    diff_out->closed_ports_list[diff_out->closed_ports_n++] = prev_ports[k];
            }
        }
    }

    platform_mutex_unlock(&g_st_lock);
    return (scan_id > 0) ? 0 : -1;
}

static void st_col_copy(sqlite3_stmt *st, int col, char *dst, size_t sz) {
    if (!dst || sz == 0) return;
    const unsigned char *s = p_col_text(st, col);
    snprintf(dst, sz, "%s", s ? (const char *)s : "");
}

int storage_load_devices(StorageDeviceRecord *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    const char *sql =
        "SELECT d.mac, d.last_ip, d.hostname, d.vendor, d.os_guess, d.device_type, "
        "       d.first_seen, d.last_seen, d.is_trusted, d.custom_label, d.notes, "
        "       (SELECT COUNT(DISTINCT ip) FROM device_ip_history h WHERE h.mac = d.mac) "
        "FROM devices d ORDER BY d.last_seen DESC LIMIT ?";
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageDeviceRecord *r = &out[n];
            memset(r, 0, sizeof(*r));
            st_col_copy(st, 0, r->mac, sizeof(r->mac));
            st_col_copy(st, 1, r->last_ip, sizeof(r->last_ip));
            st_col_copy(st, 2, r->hostname, sizeof(r->hostname));
            st_col_copy(st, 3, r->vendor, sizeof(r->vendor));
            st_col_copy(st, 4, r->os_guess, sizeof(r->os_guess));
            st_col_copy(st, 5, r->device_type, sizeof(r->device_type));
            r->first_seen      = (time_t)p_col_int64(st, 6);
            r->last_seen       = (time_t)p_col_int64(st, 7);
            r->is_trusted      = p_col_int(st, 8);
            st_col_copy(st, 9, r->custom_label, sizeof(r->custom_label));
            st_col_copy(st, 10, r->notes, sizeof(r->notes));
            r->ip_change_count = p_col_int(st, 11);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_load_ip_history(const char *mac_or_null, StorageIpHistoryRecord *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    int has_mac = (mac_or_null && mac_or_null[0]);
    const char *sql = has_mac
        ? "SELECT h.mac, h.ip, h.seen_at, COALESCE(d.hostname,''), COALESCE(d.vendor,'') "
          "FROM device_ip_history h LEFT JOIN devices d ON d.mac = h.mac "
          "WHERE h.mac = ? ORDER BY h.seen_at DESC, h.id DESC LIMIT ?"
        : "SELECT h.mac, h.ip, h.seen_at, COALESCE(d.hostname,''), COALESCE(d.vendor,'') "
          "FROM device_ip_history h LEFT JOIN devices d ON d.mac = h.mac "
          "ORDER BY h.seen_at DESC, h.id DESC LIMIT ?";
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (has_mac) {
            p_bind_text(st, 1, mac_or_null, -1, SQLITE_TRANSIENT);
            p_bind_int(st, 2, max);
        } else {
            p_bind_int(st, 1, max);
        }
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageIpHistoryRecord *r = &out[n];
            memset(r, 0, sizeof(*r));
            st_col_copy(st, 0, r->mac, sizeof(r->mac));
            st_col_copy(st, 1, r->ip, sizeof(r->ip));
            r->seen_at = (time_t)p_col_int64(st, 2);
            st_col_copy(st, 3, r->hostname, sizeof(r->hostname));
            st_col_copy(st, 4, r->vendor, sizeof(r->vendor));
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_load_alerts_for_network(int days_back, const char *severity_or_null,
                                    const char *network_id, int include_untagged,
                                    StorageAlertRecord *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    time_t cutoff = (days_back > 0) ? (time(NULL) - (time_t)days_back * 86400) : 0;
    int has_sev = (severity_or_null && severity_or_null[0] &&
                   strcmp(severity_or_null, "ALL") != 0);
    int has_net = (network_id && network_id[0]);
    char sql[512];
    snprintf(sql, sizeof(sql),
             "SELECT id, ts, sig_name, src_ip, dst_ip, src_port, dst_port, severity, "
             "       score, confidence, status, analyst_note, evidence_pcap, description, "
             "       direction, mitre_tactic, mitre_id, sensor_id, process_name, process_pid, username "
             "FROM warden_alerts WHERE ts >= ?%s%s "
             "ORDER BY ts DESC, id DESC LIMIT ?",
             has_sev ? " AND severity = ?" : "",
             has_net ? (include_untagged ? " AND (network_id = ? OR network_id = '')"
                                         : " AND network_id = ?") : "");
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        int col = 1;
        p_bind_int64(st, col++, (long long)cutoff);
        if (has_sev) p_bind_text(st, col++, severity_or_null, -1, SQLITE_TRANSIENT);
        if (has_net) p_bind_text(st, col++, network_id, -1, SQLITE_TRANSIENT);
        p_bind_int(st, col++, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageAlertRecord *r = &out[n];
            memset(r, 0, sizeof(*r));
            r->id         = p_col_int64(st, 0);
            r->ts         = (time_t)p_col_int64(st, 1);
            st_col_copy(st, 2, r->sig_name, sizeof(r->sig_name));
            st_col_copy(st, 3, r->src_ip, sizeof(r->src_ip));
            st_col_copy(st, 4, r->dst_ip, sizeof(r->dst_ip));
            r->src_port   = p_col_int(st, 5);
            r->dst_port   = p_col_int(st, 6);
            st_col_copy(st, 7, r->severity, sizeof(r->severity));
            r->score      = p_col_double(st, 8);
            r->confidence = p_col_int(st, 9);
            r->status     = p_col_int(st, 10);
            st_col_copy(st, 11, r->analyst_note, sizeof(r->analyst_note));
            st_col_copy(st, 12, r->evidence_pcap, sizeof(r->evidence_pcap));
            st_col_copy(st, 13, r->description, sizeof(r->description));
            r->direction  = p_col_int(st, 14);
            st_col_copy(st, 15, r->mitre_tactic, sizeof(r->mitre_tactic));
            st_col_copy(st, 16, r->mitre_id, sizeof(r->mitre_id));
            st_col_copy(st, 17, r->sensor_id, sizeof(r->sensor_id));
            st_col_copy(st, 18, r->process_name, sizeof(r->process_name));
            r->process_pid = p_col_int(st, 19);
            st_col_copy(st, 20, r->username, sizeof(r->username));
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_load_alerts(int days_back, const char *severity_or_null,
                        StorageAlertRecord *out, int max) {
    return storage_load_alerts_for_network(days_back, severity_or_null, NULL, 1, out, max);
}

static int st_load_ports_for_scan_locked(long long scan_id, int *ports_out, int cap) {
    sqlite3_stmt *st = NULL;
    int pn = 0;
    if (p_prepare(g_db, "SELECT port FROM sonar_ports WHERE scan_id=?",
                  -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, scan_id);
        while (p_step(st) == SQLITE_ROW && pn < cap)
            ports_out[pn++] = p_col_int(st, 0);
        p_finalize(st);
    }
    return pn;
}

int storage_load_sonar_scans(StorageSonarScanRecord *out, int max) {
    return storage_load_sonar_scans_of(NULL, out, max);
}

int storage_load_sonar_scans_of(const char *ip, StorageSonarScanRecord *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    const char *sql =
        "SELECT id, started_at, target_ip, open_ports, vuln_count, os_guess "
        "FROM sonar_scans WHERE ?1 = '' OR target_ip = ?1 ORDER BY started_at DESC, id DESC LIMIT ?2";
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, ip ? ip : "", -1, SQLITE_TRANSIENT);
        p_bind_int(st, 2, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageSonarScanRecord *r = &out[n];
            memset(r, 0, sizeof(*r));
            r->scan_id    = p_col_int64(st, 0);
            r->started_at = (time_t)p_col_int64(st, 1);
            st_col_copy(st, 2, r->target_ip, sizeof(r->target_ip));
            r->open_ports = p_col_int(st, 3);
            r->vuln_count = p_col_int(st, 4);
            st_col_copy(st, 5, r->os_guess, sizeof(r->os_guess));
            n++;
        }
        p_finalize(st);
    }

    /* Compute Attack Surface Diff for each scan against the previous scan of the same target_ip */
    for (int i = 0; i < n; i++) {
        long long prev_id = 0;
        int prev_vulns = 0;
        if (p_prepare(g_db,
                "SELECT id, vuln_count FROM sonar_scans "
                "WHERE target_ip=? AND id < ? ORDER BY id DESC LIMIT 1",
                -1, &st, NULL) == SQLITE_OK) {
            p_bind_text(st, 1, out[i].target_ip, -1, SQLITE_TRANSIENT);
            p_bind_int64(st, 2, out[i].scan_id);
            if (p_step(st) == SQLITE_ROW) {
                prev_id    = p_col_int64(st, 0);
                prev_vulns = p_col_int(st, 1);
            }
            p_finalize(st);
        }
        if (prev_id > 0) {
            int cur_ports[256], prev_ports[256];
            int cur_n  = st_load_ports_for_scan_locked(out[i].scan_id, cur_ports, 256);
            int prev_n = st_load_ports_for_scan_locked(prev_id, prev_ports, 256);
            StorageSonarDiff *df = &out[i].diff;
            df->prev_scan_exists = 1;
            df->new_cves = out[i].vuln_count - prev_vulns;
            for (int c = 0; c < cur_n; c++) {
                int found = 0;
                for (int p = 0; p < prev_n; p++)
                    if (prev_ports[p] == cur_ports[c]) { found = 1; break; }
                if (!found) {
                    df->new_open_ports++;
                    if (df->new_ports_n < 32)
                        df->new_ports_list[df->new_ports_n++] = cur_ports[c];
                }
            }
            for (int p = 0; p < prev_n; p++) {
                int still = 0;
                for (int c = 0; c < cur_n; c++)
                    if (cur_ports[c] == prev_ports[p]) { still = 1; break; }
                if (!still) {
                    df->closed_ports++;
                    if (df->closed_ports_n < 32)
                        df->closed_ports_list[df->closed_ports_n++] = prev_ports[p];
                }
            }
        }
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_load_sonar_ports(long long scan_id, StoragePortEntry *out, int max) {
    if (!out || max <= 0 || !g_db || scan_id <= 0) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT port, proto, service, product, version, cve_count "
            "FROM sonar_ports WHERE scan_id=? ORDER BY port ASC LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, scan_id);
        p_bind_int(st, 2, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            StoragePortEntry *r = &out[n];
            memset(r, 0, sizeof(*r));
            r->port = p_col_int(st, 0);
            st_col_copy(st, 1, r->proto, sizeof(r->proto));
            st_col_copy(st, 2, r->service, sizeof(r->service));
            st_col_copy(st, 3, r->product, sizeof(r->product));
            st_col_copy(st, 4, r->version, sizeof(r->version));
            r->cve_count = p_col_int(st, 5);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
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

int storage_clear_arbiter_rules(void) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM arbiter_rules", -1, &st, NULL) == SQLITE_OK) {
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
    if (g_db && p_prepare(g_db, "SELECT ip, domain, mode, created_at FROM arbiter_rules ORDER BY created_at ASC",
                          -1, &st, NULL) == SQLITE_OK) {
        while (p_step(st) == SQLITE_ROW && n < max) {
            const unsigned char *ip = p_col_text(st, 0);
            const unsigned char *dm = p_col_text(st, 1);
            snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip ? (const char *)ip : "");
            snprintf(out[n].domain, sizeof(out[n].domain), "%s", dm ? (const char *)dm : "");
            out[n].mode = p_col_int(st, 2);
            out[n].created_at = p_col_int64(st, 3);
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

int storage_clear_ratelimits(void) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    int rc = exec_sql_locked("DELETE FROM arbiter_ratelimits;");
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_ratelimits(StorageRateLimit *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db, "SELECT ip, down_kbps, up_kbps, created_at FROM arbiter_ratelimits",
                          -1, &st, NULL) == SQLITE_OK) {
        while (p_step(st) == SQLITE_ROW && n < max) {
            const unsigned char *ip = p_col_text(st, 0);
            snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip ? (const char *)ip : "");
            out[n].down_kbps = (uint32_t)p_col_int(st, 1);
            out[n].up_kbps = (uint32_t)p_col_int(st, 2);
            out[n].created_at = p_col_int64(st, 3);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_state_put(const char *kind, const char *key, const char *val) {
    if (!kind || !key || !val || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "INSERT OR REPLACE INTO engine_state(kind,key,val,created_at) VALUES(?,?,?,?)",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, kind, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, key, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, val, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 4, (long long)time(NULL));
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_state_delete(const char *kind, const char *key) {
    if (!kind || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, key ? "DELETE FROM engine_state WHERE kind=? AND key=?"
                                    : "DELETE FROM engine_state WHERE kind=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, kind, -1, SQLITE_TRANSIENT);
        if (key) p_bind_text(st, 2, key, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_state_load(const char *kind, const char *key, StorageState *out, int max) {
    if (!kind || !out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db, key ? "SELECT key, val, created_at FROM engine_state WHERE kind=? AND key=?"
                                    : "SELECT key, val, created_at FROM engine_state WHERE kind=? ORDER BY created_at, rowid",
                          -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, kind, -1, SQLITE_TRANSIENT);
        if (key) p_bind_text(st, 2, key, -1, SQLITE_TRANSIENT);
        while (n < max && p_step(st) == SQLITE_ROW) {
            const unsigned char *k = p_col_text(st, 0), *v = p_col_text(st, 1);
            snprintf(out[n].key, sizeof(out[n].key), "%s", k ? (const char *)k : "");
            snprintf(out[n].val, sizeof(out[n].val), "%s", v ? (const char *)v : "");
            out[n].created_at = p_col_int64(st, 2);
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
            /* Every entry of the last day, and before that the last one of each day: the
             * hourly entries alone would fill the list within a few days. */
            "SELECT ts,grade,avg_score,crit_cves,active_alerts,host_count "
            "FROM (SELECT * FROM risk_snapshots WHERE ts >= CAST(strftime('%s','now') AS INTEGER) - 86400 "
            "OR id IN (SELECT MAX(id) FROM risk_snapshots GROUP BY date(ts,'unixepoch','localtime')) "
            "ORDER BY ts DESC LIMIT ?) ORDER BY ts ASC",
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

int storage_save_behavior_profile(const StorageBehProfile *p) {
    if (!p || !p->host_ip[0] || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR REPLACE INTO behavior_profiles(host_ip,first_seen,samples,upload_count,upload_mean,upload_m2,up_day,up_today,up_max)"
            " VALUES(?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, p->host_ip, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 2, (long long)p->first_seen);
        p_bind_int(st, 3, p->samples);
        p_bind_int(st, 4, p->upload_count);
        p_bind_double(st, 5, p->upload_mean);
        p_bind_double(st, 6, p->upload_m2);
        p_bind_int(st, 7, p->up_day);
        p_bind_int64(st, 8, p->up_today);
        p_bind_int64(st, 9, p->up_max);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_behavior_profiles(StorageBehProfile *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT host_ip,first_seen,samples,upload_count,upload_mean,upload_m2,up_day,up_today,up_max FROM behavior_profiles LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            st_col_copy(st, 0, out[n].host_ip, sizeof(out[n].host_ip));
            out[n].first_seen = (time_t)p_col_int64(st, 1);
            out[n].samples = p_col_int(st, 2);
            out[n].upload_count = p_col_int(st, 3);
            out[n].upload_mean = p_col_double(st, 4);
            out[n].upload_m2 = p_col_double(st, 5);
            out[n].up_day   = p_col_int(st, 6);
            out[n].up_today = p_col_int64(st, 7);
            out[n].up_max   = p_col_int64(st, 8);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_save_behavior_edge(const char *host_ip, const char *peer_ip, int dst_port, time_t first_seen) {
    if (!host_ip || !peer_ip || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR IGNORE INTO behavior_edges(host_ip,peer_ip,dst_port,first_seen) VALUES(?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, host_ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, peer_ip, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 3, dst_port);
        p_bind_int64(st, 4, (long long)first_seen);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_behavior_edges(StorageBehEdge *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT host_ip,peer_ip,dst_port,first_seen FROM behavior_edges LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            st_col_copy(st, 0, out[n].host_ip, sizeof(out[n].host_ip));
            st_col_copy(st, 1, out[n].peer_ip, sizeof(out[n].peer_ip));
            out[n].dst_port = p_col_int(st, 2);
            out[n].first_seen = (time_t)p_col_int64(st, 3);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_save_behavior_batch(const StorageBehProfile *profs, int nprofs,
                                const StorageBehEdge *edges, int nedges,
                                const StorageBehAttr *attrs, int nattrs) {
    if (!g_db) return -1;
    if (nprofs <= 0 && nedges <= 0 && nattrs <= 0) return 0;
    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }
    if (p_exec(g_db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        platform_mutex_unlock(&g_st_lock);
        return -1;
    }
    int rc = 0;
    if (profs && nprofs > 0) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db,
                "INSERT OR REPLACE INTO behavior_profiles(host_ip,first_seen,samples,upload_count,upload_mean,upload_m2,up_day,up_today,up_max)"
                " VALUES(?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            for (int i = 0; i < nprofs; i++) {
                if (!profs[i].host_ip[0]) continue;
                p_bind_text(st, 1, profs[i].host_ip, -1, SQLITE_TRANSIENT);
                p_bind_int64(st, 2, (long long)profs[i].first_seen);
                p_bind_int(st, 3, profs[i].samples);
                p_bind_int(st, 4, profs[i].upload_count);
                p_bind_double(st, 5, profs[i].upload_mean);
                p_bind_double(st, 6, profs[i].upload_m2);
                p_bind_int(st, 7, profs[i].up_day);
                p_bind_int64(st, 8, profs[i].up_today);
                p_bind_int64(st, 9, profs[i].up_max);
                if (p_step(st) != SQLITE_DONE) rc = -1;
                p_reset(st);
            }
            p_finalize(st);
        } else {
            rc = -1;
        }
    }
    if (edges && nedges > 0) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db,
                "INSERT OR IGNORE INTO behavior_edges(host_ip,peer_ip,dst_port,first_seen) VALUES(?,?,?,?)",
                -1, &st, NULL) == SQLITE_OK) {
            for (int i = 0; i < nedges; i++) {
                if (!edges[i].host_ip[0] || !edges[i].peer_ip[0]) continue;
                p_bind_text(st, 1, edges[i].host_ip, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 2, edges[i].peer_ip, -1, SQLITE_TRANSIENT);
                p_bind_int(st, 3, edges[i].dst_port);
                p_bind_int64(st, 4, (long long)edges[i].first_seen);
                if (p_step(st) != SQLITE_DONE) rc = -1;
                p_reset(st);
            }
            p_finalize(st);
        } else {
            rc = -1;
        }
    }
    if (attrs && nattrs > 0) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db,
                "INSERT OR REPLACE INTO behavior_attrs(host_ip,kind,val,first_seen) VALUES(?,?,?,?)",
                -1, &st, NULL) == SQLITE_OK) {
            for (int i = 0; i < nattrs; i++) {
                if (!attrs[i].host_ip[0] || !attrs[i].kind[0] || !attrs[i].val[0]) continue;
                p_bind_text(st, 1, attrs[i].host_ip, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 2, attrs[i].kind, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 3, attrs[i].val, -1, SQLITE_TRANSIENT);
                p_bind_int64(st, 4, (long long)attrs[i].first_seen);
                if (p_step(st) != SQLITE_DONE) rc = -1;
                p_reset(st);
            }
            p_finalize(st);
        } else {
            rc = -1;
        }
    }
    if (p_exec(g_db, rc == 0 ? "COMMIT;" : "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK)
        rc = -1;
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_behavior_attrs(StorageBehAttr *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT host_ip,kind,val,first_seen FROM behavior_attrs LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            st_col_copy(st, 0, out[n].host_ip, sizeof(out[n].host_ip));
            st_col_copy(st, 1, out[n].kind, sizeof(out[n].kind));
            st_col_copy(st, 2, out[n].val, sizeof(out[n].val));
            out[n].first_seen = (time_t)p_col_int64(st, 3);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_delete_behavior_attr(const char *host_ip, const char *kind, const char *val) {
    if (!host_ip || !kind || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db) {
        if (val && val[0]) {
            if (p_prepare(g_db,
                    "DELETE FROM behavior_attrs WHERE host_ip=? AND kind=? AND val=?",
                    -1, &st, NULL) == SQLITE_OK) {
                p_bind_text(st, 1, host_ip, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 2, kind, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 3, val, -1, SQLITE_TRANSIENT);
                if (p_step(st) == SQLITE_DONE) rc = 0;
                p_finalize(st);
            }
        } else {
            if (p_prepare(g_db,
                    "DELETE FROM behavior_attrs WHERE host_ip=? AND kind=?",
                    -1, &st, NULL) == SQLITE_OK) {
                p_bind_text(st, 1, host_ip, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 2, kind, -1, SQLITE_TRANSIENT);
                if (p_step(st) == SQLITE_DONE) rc = 0;
                p_finalize(st);
            }
        }
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_behavior_move(const char *old_ip, const char *new_ip) {
    static const char *const sql[] = {
        "DELETE FROM behavior_profiles WHERE host_ip=?1", "DELETE FROM behavior_edges WHERE host_ip=?1", "DELETE FROM behavior_attrs WHERE host_ip=?1",
        "UPDATE OR REPLACE behavior_profiles SET host_ip=?1 WHERE host_ip=?2", "UPDATE OR REPLACE behavior_edges SET host_ip=?1 WHERE host_ip=?2",
        "UPDATE OR REPLACE behavior_attrs SET host_ip=?1 WHERE host_ip=?2" };
    if (!g_db || !new_ip || !new_ip[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    int rc = g_db ? 0 : -1, tx = g_db && p_exec(g_db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK;
    for (int i = 0; g_db && i < (old_ip ? 6 : 3); i++) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db, sql[i], -1, &st, NULL) != SQLITE_OK) { rc = -1; continue; }
        p_bind_text(st, 1, new_ip, -1, SQLITE_TRANSIENT);
        if (i >= 3) p_bind_text(st, 2, old_ip, -1, SQLITE_TRANSIENT);
        if (p_step(st) != SQLITE_DONE) rc = -1;
        p_finalize(st);
    }
    if (tx) p_exec(g_db, "COMMIT;", NULL, NULL, NULL);
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_clear_behavior(void) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    int rc = -1;
    if (g_db &&
        p_exec(g_db, "DELETE FROM behavior_profiles; DELETE FROM behavior_edges; DELETE FROM behavior_attrs;",
               NULL, NULL, NULL) == SQLITE_OK) {
        rc = 0;
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

long long storage_add_suppression_ttl(const char *sig_pattern, const char *host_ip,
                                      const char *extra, const char *reason,
                                      time_t expires_at) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    long long id = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO warden_suppressions(sig_pattern,host_ip,extra,reason,created_at,expires_at) VALUES(?,?,?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, sig_pattern ? sig_pattern : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, host_ip ? host_ip : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, extra ? extra : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, reason ? reason : "", -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 5, (long long)time(NULL));
        p_bind_int64(st, 6, (long long)(expires_at > 0 ? expires_at : 0));
        if (p_step(st) == SQLITE_DONE) id = p_last_rowid(g_db);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return id;
}

long long storage_add_suppression(const char *sig_pattern, const char *host_ip,
                                  const char *extra, const char *reason) {
    return storage_add_suppression_ttl(sig_pattern, host_ip, extra, reason, 0);
}

int storage_delete_suppression(long long id) {
    if (id <= 0 || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM warden_suppressions WHERE id=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_suppressions(StorageSuppression *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    sqlite3 *db = NULL;
    int ro = st_read_lock(&db);
    sqlite3_stmt *st = NULL;
    int n = 0;
    time_t now = time(NULL);
    if (db && p_prepare(db,
            "SELECT id,sig_pattern,host_ip,extra,reason,created_at,COALESCE(expires_at,0) "
            "FROM warden_suppressions WHERE COALESCE(expires_at,0)=0 OR expires_at>? ORDER BY id DESC LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)now);
        p_bind_int(st, 2, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].id = p_col_int64(st, 0);
            st_col_copy(st, 1, out[n].sig_pattern, sizeof(out[n].sig_pattern));
            st_col_copy(st, 2, out[n].host_ip, sizeof(out[n].host_ip));
            st_col_copy(st, 3, out[n].extra, sizeof(out[n].extra));
            st_col_copy(st, 4, out[n].reason, sizeof(out[n].reason));
            out[n].created_at = (time_t)p_col_int64(st, 5);
            out[n].expires_at = (time_t)p_col_int64(st, 6);
            n++;
        }
        p_finalize(st);
    }
    st_read_unlock(ro);
    return n;
}

int storage_apply_retention(int keep_days) {
    if (keep_days < 1 || !g_db) return -1;
    time_t now = time(NULL);
    time_t cutoff = now - (time_t)keep_days * 86400;
    /* Keep audit logs longer (at least 90 days or 3x keep_days) */
    int audit_days = keep_days * 3;
    if (audit_days < 90) audit_days = 90;
    time_t audit_cutoff = now - (time_t)audit_days * 86400;

    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }
    int tx = (p_exec(g_db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK);
    static const struct { const char *sql; int use_audit; } k_prune[] = {
        { "DELETE FROM warden_alerts WHERE ts < ? AND (severity IN ('LOW','MEDIUM') OR status IN (3,4))", 0 },
        { "DELETE FROM device_ip_history WHERE seen_at < ?", 0 },
        { "DELETE FROM aegis_events WHERE created_ts < ? AND status NOT IN (0, 2)", 0 },
        { "DELETE FROM telemetry_archive WHERE ts < ?", 0 },
        { "DELETE FROM warden_suppressions WHERE expires_at > 0 AND expires_at < ?", 0 },
        { "DELETE FROM sonar_ports WHERE recorded_at < ?", 0 },
        { "DELETE FROM sonar_scans WHERE started_at < ?", 0 },
        { "DELETE FROM audit_log WHERE ts < ?", 1 },
        { NULL, 0 }
    };
    for (int i = 0; k_prune[i].sql; i++) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db, k_prune[i].sql, -1, &st, NULL) == SQLITE_OK) {
            p_bind_int64(st, 1, (long long)(k_prune[i].use_audit ? audit_cutoff : cutoff));
            p_step(st);
            p_finalize(st);
        }
    }
    if (tx) p_exec(g_db, "COMMIT;", NULL, NULL, NULL);
    platform_mutex_unlock(&g_st_lock);
    return 0;
}

int storage_backup_to(const char *dest_path) {
    if (!dest_path || !dest_path[0] || !g_db) return -1;
    char tmp_path[600];
    snprintf(tmp_path, sizeof(tmp_path), "%.580s.tmp.%d", dest_path, (int)getpid());
    platform_mutex_lock(&g_st_lock);
    if (!g_db) { platform_mutex_unlock(&g_st_lock); return -1; }
    /* Atomic VACUUM INTO temp file then rename so existing backups are never corrupted on failure */
    sqlite3_stmt *st = NULL;
    int rc = -1;
    unlink(tmp_path);
    if (p_prepare(g_db, "VACUUM INTO ?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, tmp_path, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    if (rc == 0) {
        chmod(tmp_path, 0600);
        if (rename(tmp_path, dest_path) != 0) {
            unlink(tmp_path);
            return -1;
        }
    } else {
        unlink(tmp_path);
    }
    return rc;
}

/* ==================== AI Chat Sessions & Messages ==================== */

long long storage_ai_create_session(const char *title, const char *context_tab, const char *context_ip) {
    if (!g_db) return -1;
    time_t now = time(NULL);
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    long long id = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO ai_sessions(title,context_tab,context_ip,created_at,updated_at) VALUES(?,?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, (title && title[0]) ? title : "New Chat", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, context_tab ? context_tab : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, context_ip ? context_ip : "", -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 4, (long long)now);
        p_bind_int64(st, 5, (long long)now);
        if (p_step(st) == SQLITE_DONE) id = p_last_rowid(g_db);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return id;
}

int storage_ai_update_session_title(long long session_id, const char *title) {
    if (session_id <= 0 || !title || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE ai_sessions SET title=?, updated_at=? WHERE id=?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, title, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 2, (long long)time(NULL));
        p_bind_int64(st, 3, session_id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_ai_delete_session(long long session_id) {
    if (session_id <= 0 || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM ai_messages WHERE session_id=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, session_id);
        p_step(st);
        p_finalize(st);
    }
    if (g_db && p_prepare(g_db, "DELETE FROM ai_sessions WHERE id=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, session_id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_ai_list_sessions(StorageAiSession *out, int max) {
    if (!out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT s.id, s.title, s.context_tab, s.context_ip, s.created_at, s.updated_at, "
            "  (SELECT COUNT(*) FROM ai_messages m WHERE m.session_id = s.id) "
            "FROM ai_sessions s ORDER BY s.updated_at DESC, s.id DESC LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].id = p_col_int64(st, 0);
            st_col_copy(st, 1, out[n].title, sizeof(out[n].title));
            st_col_copy(st, 2, out[n].context_tab, sizeof(out[n].context_tab));
            st_col_copy(st, 3, out[n].context_ip, sizeof(out[n].context_ip));
            out[n].created_at = (time_t)p_col_int64(st, 4);
            out[n].updated_at = (time_t)p_col_int64(st, 5);
            out[n].message_count = p_col_int(st, 6);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

long long storage_ai_append_message(long long session_id, const char *role,
                                    const char *content, const char *action_json,
                                    int action_state) {
    if (session_id <= 0 || !g_db) return -1;
    time_t now = time(NULL);
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    long long id = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO ai_messages(session_id,role,content,action_json,action_state,created_at) VALUES(?,?,?,?,?,?)",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, session_id);
        p_bind_text(st, 2, (role && role[0]) ? role : "user", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, content ? content : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, action_json ? action_json : "", -1, SQLITE_TRANSIENT);
        p_bind_int(st, 5, action_state);
        p_bind_int64(st, 6, (long long)now);
        if (p_step(st) == SQLITE_DONE) id = p_last_rowid(g_db);
        p_finalize(st);
    }
    if (id > 0 && p_prepare(g_db, "UPDATE ai_sessions SET updated_at=? WHERE id=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)now);
        p_bind_int64(st, 2, session_id);
        p_step(st);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return id;
}

int storage_ai_load_messages(long long session_id, StorageAiMessage *out, int max) {
    if (session_id <= 0 || !out || max <= 0 || !g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT id, session_id, role, content, action_json, action_state, created_at "
            "FROM ai_messages WHERE session_id=? ORDER BY id ASC LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, session_id);
        p_bind_int(st, 2, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].id = p_col_int64(st, 0);
            out[n].session_id = p_col_int64(st, 1);
            st_col_copy(st, 2, out[n].role, sizeof(out[n].role));
            st_col_copy(st, 3, out[n].content, sizeof(out[n].content));
            st_col_copy(st, 4, out[n].action_json, sizeof(out[n].action_json));
            out[n].action_state = p_col_int(st, 5);
            out[n].created_at = (time_t)p_col_int64(st, 6);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_ai_update_action_state(long long message_id, int action_state) {
    if (message_id <= 0 || !g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "UPDATE ai_messages SET action_state=? WHERE id=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, action_state);
        p_bind_int64(st, 2, message_id);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

/* ==================== Web Control Panel: Users, Sessions & Audit Log ==================== */

int storage_web_user_count(void) {
    if (!g_db) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int count = 0;
    if (g_db && p_prepare(g_db, "SELECT COUNT(*) FROM web_users", -1, &st, NULL) == SQLITE_OK) {
        if (p_step(st) == SQLITE_ROW) count = p_col_int(st, 0);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return count;
}

/* Runs one statement whose parameters are all text. Returns the changed rows, -1 = failed. */
static int run_text_locked(const char *sql, int n, const char *const *v) {
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (!g_db || p_prepare(g_db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    for (int i = 0; i < n; i++) p_bind_text(st, i + 1, v[i], -1, SQLITE_TRANSIENT);
    if (p_step(st) == SQLITE_DONE) rc = p_changes(g_db);
    p_finalize(st);
    return rc;
}

static int run_text(const char *sql, int n, const char *const *v) {
    for (int i = 0; i < n; i++) if (!v[i]) return -1;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    int rc = run_text_locked(sql, n, v);
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

void storage_web_user_seen(const char *username) {
    run_text("UPDATE web_users SET last_login=CAST(strftime('%s','now') AS INTEGER) WHERE username=?",
             1, (const char *[]){ username });
}

int storage_web_user_delete(const char *username) {
    const char *v[] = { username };
    if (!username) return 0;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    int done = 0;
    if (g_db && exec_sql_locked("BEGIN IMMEDIATE") == 0) {
        done = run_text_locked("DELETE FROM web_users WHERE username=? AND (role<>'admin' OR "
                               "(SELECT COUNT(*) FROM web_users WHERE role='admin')>1)", 1, v) == 1;
        if (done) {
            run_text_locked("DELETE FROM web_sessions WHERE username=?", 1, v);
            run_text_locked("DELETE FROM web_recovery_codes WHERE username=?", 1, v);
        }
        exec_sql_locked(done ? "COMMIT" : "ROLLBACK");
    }
    platform_mutex_unlock(&g_st_lock);
    return done;
}

int storage_web_user_set_role(const char *username, const char *role) {
    if (!username || !role) return 0;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    int done = 0;
    if (g_db && exec_sql_locked("BEGIN IMMEDIATE") == 0) {
        done = run_text_locked("UPDATE web_users SET role=?1 WHERE username=?2 AND (role<>'admin' OR ?1='admin' OR "
                               "(SELECT COUNT(*) FROM web_users WHERE role='admin')>1)",
                               2, (const char *[]){ role, username }) == 1;
        /* a session carries the role it was opened with */
        if (done) run_text_locked("DELETE FROM web_sessions WHERE username=?", 1, (const char *[]){ username });
        exec_sql_locked(done ? "COMMIT" : "ROLLBACK");
    }
    platform_mutex_unlock(&g_st_lock);
    return done;
}

int storage_web_totp_set(const char *username, const char *secret,
                         const char (*code_hashes)[65], int count) {
    if (!username || !secret) return -1;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    int rc = -1;
    if (g_db && exec_sql_locked("BEGIN IMMEDIATE") == 0) {
        rc = run_text_locked("UPDATE web_users SET totp_secret=?, totp_last=0 WHERE username=?",
                             2, (const char *[]){ secret, username }) == 1 ? 0 : -1;
        if (rc == 0 && run_text_locked("DELETE FROM web_recovery_codes WHERE username=?", 1, &username) < 0) rc = -1;
        for (int i = 0; rc == 0 && i < count; i++)
            if (run_text_locked("INSERT INTO web_recovery_codes(username,code_hash) VALUES(?,?)",
                                2, (const char *[]){ username, code_hashes[i] }) != 1) rc = -1;
        if (exec_sql_locked(rc == 0 ? "COMMIT" : "ROLLBACK") != 0) rc = -1;
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_totp_use(const char *username, long long step) {
    char s[24];
    snprintf(s, sizeof(s), "%lld", step);
    return run_text("UPDATE web_users SET totp_last=CAST(?1 AS INTEGER) WHERE username=?2 "
                    "AND totp_last<CAST(?1 AS INTEGER)", 2, (const char *[]){ s, username }) == 1;
}

int storage_web_recovery_use(const char *username, const char *code_hash) {
    return run_text("DELETE FROM web_recovery_codes WHERE username=? AND code_hash=?",
                    2, (const char *[]){ username, code_hash }) == 1;
}

int storage_web_recovery_left(const char *username) {
    int n = 0;
    sqlite3_stmt *st = NULL;
    if (!username) return 0;
    st_lock_ensure();
    platform_mutex_lock(&g_st_lock);
    if (g_db && p_prepare(g_db, "SELECT COUNT(*) FROM web_recovery_codes WHERE username=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) n = p_col_int(st, 0);
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_web_session_delete_others(const char *username, const char *keep_sid) {
    return run_text("DELETE FROM web_sessions WHERE username=? AND sid<>?",
                    2, (const char *[]){ username, keep_sid }) < 0 ? -1 : 0;
}

int storage_web_user_create(const char *username, const char *role,
                            const char *pass_salt, const char *pass_hash) {
    if (!g_db || !username || !username[0] || !pass_salt || !pass_hash) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO web_users(username, role, pass_salt, pass_hash, created_at) "
            "VALUES(?, ?, ?, ?, ?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, (role && role[0]) ? role : "admin", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, pass_salt, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, pass_hash, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 5, (long long)time(NULL));
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_user_update_password(const char *username,
                                     const char *pass_salt, const char *pass_hash) {
    if (!g_db || !username || !username[0] || !pass_salt || !pass_hash) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "UPDATE web_users SET pass_salt=?, pass_hash=? WHERE username=?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, pass_salt, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 2, pass_hash, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, username, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_user_get(const char *username, StorageWebUser *out) {
    if (!g_db || !username || !username[0] || !out) return -1;
    memset(out, 0, sizeof(*out));
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "SELECT id, username, role, pass_salt, pass_hash, created_at, last_login, totp_secret "
            "FROM web_users WHERE username=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) {
            out->id = p_col_int64(st, 0);
            st_col_copy(st, 1, out->username, sizeof(out->username));
            st_col_copy(st, 2, out->role, sizeof(out->role));
            st_col_copy(st, 3, out->pass_salt, sizeof(out->pass_salt));
            st_col_copy(st, 4, out->pass_hash, sizeof(out->pass_hash));
            out->created_at = (time_t)p_col_int64(st, 5);
            out->last_login = (time_t)p_col_int64(st, 6);
            st_col_copy(st, 7, out->totp_secret, sizeof(out->totp_secret));
            rc = 0;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_user_list(StorageWebUser *out, int max) {
    if (!g_db || !out || max <= 0) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT id, username, role, created_at, last_login, totp_secret FROM web_users ORDER BY id ASC LIMIT ?",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].id = p_col_int64(st, 0);
            st_col_copy(st, 1, out[n].username, sizeof(out[n].username));
            st_col_copy(st, 2, out[n].role, sizeof(out[n].role));
            out[n].created_at = (time_t)p_col_int64(st, 3);
            out[n].last_login = (time_t)p_col_int64(st, 4);
            st_col_copy(st, 5, out[n].totp_secret, sizeof(out[n].totp_secret));
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_web_session_create(const StorageWebSession *s) {
    if (!g_db || !s || !s->sid[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR REPLACE INTO web_sessions"
            "(sid, user_id, username, role, csrf_token, client_ip, created_at, expires_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, s->sid, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 2, s->user_id);
        p_bind_text(st, 3, s->username, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, s->role, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 5, s->csrf_token, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 6, s->client_ip, -1, SQLITE_TRANSIENT);
        p_bind_int64(st, 7, (long long)s->created_at);
        p_bind_int64(st, 8, (long long)s->expires_at);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_session_get(const char *sid, StorageWebSession *out) {
    if (!g_db || !sid || !sid[0] || !out) return -1;
    memset(out, 0, sizeof(*out));
    sqlite3 *db = NULL;
    int ro = st_read_lock(&db);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (db && p_prepare(db,
            /* the role as it is now; no session outlives its user */
            "SELECT s.sid, s.user_id, s.username, u.role, s.csrf_token, s.client_ip, s.created_at, s.expires_at "
            "FROM web_sessions s JOIN web_users u ON u.id=s.user_id AND u.username=s.username WHERE s.sid=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, sid, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_ROW) {
            st_col_copy(st, 0, out->sid, sizeof(out->sid));
            out->user_id = p_col_int64(st, 1);
            st_col_copy(st, 2, out->username, sizeof(out->username));
            st_col_copy(st, 3, out->role, sizeof(out->role));
            st_col_copy(st, 4, out->csrf_token, sizeof(out->csrf_token));
            st_col_copy(st, 5, out->client_ip, sizeof(out->client_ip));
            out->created_at = (time_t)p_col_int64(st, 6);
            out->expires_at = (time_t)p_col_int64(st, 7);
            rc = 0;
        }
        p_finalize(st);
    }
    st_read_unlock(ro);
    return rc;
}

int storage_web_session_touch(const char *sid, time_t new_expires) {
    if (!g_db || !sid || !sid[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "UPDATE web_sessions SET expires_at=? WHERE sid=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)new_expires);
        p_bind_text(st, 2, sid, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_session_delete(const char *sid) {
    if (!g_db || !sid || !sid[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM web_sessions WHERE sid=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, sid, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_session_delete_user(const char *username) {
    if (!g_db || !username || !username[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM web_sessions WHERE username=?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_web_session_prune_expired(time_t now) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM web_sessions WHERE expires_at < ?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)now);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_audit_append(const char *username, const char *client_ip,
                         const char *action, const char *target,
                         const char *params_json, int result_code) {
    if (!g_db || !action || !action[0]) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT INTO audit_log(ts, username, client_ip, action, target, params_json, result_code) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)time(NULL));
        p_bind_text(st, 2, (username && username[0]) ? username : "system", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 3, client_ip ? client_ip : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 4, action, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 5, target ? target : "", -1, SQLITE_TRANSIENT);
        p_bind_text(st, 6, params_json ? params_json : "", -1, SQLITE_TRANSIENT);
        p_bind_int(st, 7, result_code);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_audit_load(StorageAuditRecord *out, int max, int offset) {
    if (!g_db || !out || max <= 0) return 0;
    if (offset < 0) offset = 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (g_db && p_prepare(g_db,
            "SELECT id, ts, username, client_ip, action, target, params_json, result_code "
            "FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        p_bind_int(st, 2, offset);
        while (p_step(st) == SQLITE_ROW && n < max) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].id = p_col_int64(st, 0);
            out[n].ts = (time_t)p_col_int64(st, 1);
            st_col_copy(st, 2, out[n].username, sizeof(out[n].username));
            st_col_copy(st, 3, out[n].client_ip, sizeof(out[n].client_ip));
            st_col_copy(st, 4, out[n].action, sizeof(out[n].action));
            st_col_copy(st, 5, out[n].target, sizeof(out[n].target));
            st_col_copy(st, 6, out[n].params_json, sizeof(out[n].params_json));
            out[n].result_code = p_col_int(st, 7);
            n++;
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

/* ==================== Faz 4: AEGIS SOAR Event & TTL Persistence ==================== */

int storage_upsert_aegis_event(const StorageAegisEvent *ev) {
    if (!g_db || !ev || ev->id <= 0) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "INSERT OR REPLACE INTO aegis_events("
            "id, created_ts, expires_ts, status, rule_id, rule_name, trigger_kind, "
            "actions, applied_actions, target_ip, target_mac, domain, pcap_path, "
            "webhook_url, webhook_fmt, webhook_auth, detail, outcome, rl_down_kbps, rl_up_kbps, watchlist_added"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, ev->id);
        p_bind_int64(st, 2, (long long)ev->created_ts);
        p_bind_int64(st, 3, (long long)ev->expires_ts);
        p_bind_int(st, 4, ev->status);
        p_bind_int(st, 5, ev->rule_id);
        p_bind_text(st, 6, ev->rule_name, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 7, ev->trigger_kind);
        p_bind_int(st, 8, (int)ev->actions);
        p_bind_int(st, 9, (int)ev->applied_actions);
        p_bind_text(st, 10, ev->target_ip, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 11, ev->target_mac, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 12, ev->domain, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 13, ev->pcap_path, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 14, ev->webhook_url, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 15, ev->webhook_fmt, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 16, ev->webhook_auth, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 17, ev->detail, -1, SQLITE_TRANSIENT);
        p_bind_text(st, 18, ev->outcome, -1, SQLITE_TRANSIENT);
        p_bind_int(st, 19, ev->rl_down_kbps);
        p_bind_int(st, 20, ev->rl_up_kbps);
        p_bind_int(st, 21, ev->watchlist_added);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_load_aegis_events(StorageAegisEvent *out, int max) {
    if (!g_db || !out || max <= 0) return 0;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    /* Load newest `max` events (ordered ascending by id for in-memory chronological order) */
    if (g_db && p_prepare(g_db,
            "SELECT id, created_ts, expires_ts, status, rule_id, rule_name, trigger_kind, "
            "actions, applied_actions, target_ip, target_mac, domain, pcap_path, "
            "webhook_url, webhook_fmt, webhook_auth, detail, outcome, rl_down_kbps, rl_up_kbps, watchlist_added "
            "FROM (SELECT * FROM aegis_events ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
            -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, max);
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageAegisEvent *e = &out[n++];
            memset(e, 0, sizeof(*e));
            e->id              = p_col_int(st, 0);
            e->created_ts      = (time_t)p_col_int64(st, 1);
            e->expires_ts      = (time_t)p_col_int64(st, 2);
            e->status          = p_col_int(st, 3);
            e->rule_id         = p_col_int(st, 4);
            st_col_copy(st, 5, e->rule_name, sizeof(e->rule_name));
            e->trigger_kind    = p_col_int(st, 6);
            e->actions         = (unsigned)p_col_int(st, 7);
            e->applied_actions = (unsigned)p_col_int(st, 8);
            st_col_copy(st, 9,  e->target_ip,    sizeof(e->target_ip));
            st_col_copy(st, 10, e->target_mac,   sizeof(e->target_mac));
            st_col_copy(st, 11, e->domain,       sizeof(e->domain));
            st_col_copy(st, 12, e->pcap_path,    sizeof(e->pcap_path));
            st_col_copy(st, 13, e->webhook_url,  sizeof(e->webhook_url));
            st_col_copy(st, 14, e->webhook_fmt,  sizeof(e->webhook_fmt));
            st_col_copy(st, 15, e->webhook_auth, sizeof(e->webhook_auth));
            st_col_copy(st, 16, e->detail,       sizeof(e->detail));
            st_col_copy(st, 17, e->outcome,      sizeof(e->outcome));
            e->rl_down_kbps    = p_col_int(st, 18);
            e->rl_up_kbps      = p_col_int(st, 19);
            e->watchlist_added = p_col_int(st, 20);
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_clear_aegis_history(void) {
    if (!g_db) return -1;
    platform_mutex_lock(&g_st_lock);
    /* Keep ACTIVE (2) and PENDING (0) events; delete completed/simulated/reverted/rejected/expired/protected/failed */
    int rc = exec_sql_locked("DELETE FROM aegis_events WHERE status NOT IN (0, 2);");
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_prune_aegis_events(int keep_max) {
    if (!g_db || keep_max < 64) return -1;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db,
            "DELETE FROM aegis_events WHERE status NOT IN (0, 2) AND id NOT IN "
            "(SELECT id FROM aegis_events ORDER BY id DESC LIMIT ?)", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int(st, 1, keep_max);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

/* ==================== Faz 4: Historical Telemetry Archive ==================== */

int storage_insert_telemetry_batch(const StorageTelemetryRow *rows, int count) {
    if (!g_db || !rows || count <= 0) return -1;
    platform_mutex_lock(&g_st_lock);
    int rc = -1;
    if (g_db && exec_sql_locked("BEGIN TRANSACTION;") == 0) {
        sqlite3_stmt *st = NULL;
        if (p_prepare(g_db,
                "INSERT INTO telemetry_archive("
                "ts, kind, src_ip, dst_ip, src_port, dst_port, proto, direction, "
                "bytes, packets, domain, ja3, ja4, proc, source, summary, ti_hit, dga_suspect"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
            rc = 0;
            for (int i = 0; i < count; i++) {
                const StorageTelemetryRow *r = &rows[i];
                p_bind_int64(st, 1, (long long)r->ts);
                p_bind_text(st, 2, r->kind, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 3, r->src_ip, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 4, r->dst_ip, -1, SQLITE_TRANSIENT);
                p_bind_int(st, 5, (int)r->src_port);
                p_bind_int(st, 6, (int)r->dst_port);
                p_bind_int(st, 7, (int)r->proto);
                p_bind_int(st, 8, (int)r->direction);
                p_bind_int64(st, 9, (long long)r->bytes);
                p_bind_int64(st, 10, (long long)r->packets);
                p_bind_text(st, 11, r->domain, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 12, r->ja3, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 13, r->ja4, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 14, r->proc, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 15, r->source, -1, SQLITE_TRANSIENT);
                p_bind_text(st, 16, r->summary, -1, SQLITE_TRANSIENT);
                p_bind_int(st, 17, r->ti_hit);
                p_bind_int(st, 18, r->dga_suspect);
                if (p_step(st) != SQLITE_DONE) { rc = -1; break; }
                p_reset(st);
            }
            p_finalize(st);
        }
        exec_sql_locked(rc == 0 ? "COMMIT;" : "ROLLBACK;");
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}

int storage_query_telemetry_archive(int days_back, const char *kind,
                                    StorageTelemetryRow *out, int max) {
    if (!g_db || !out || max <= 0) return 0;
    if (days_back <= 0 || days_back > 365) days_back = 7;
    time_t cutoff = time(NULL) - (time_t)days_back * 86400;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int n = 0;
    const char *sql = (kind && kind[0])
        ? "SELECT id, ts, kind, src_ip, dst_ip, src_port, dst_port, proto, direction, "
          "bytes, packets, domain, ja3, ja4, proc, source, summary, ti_hit, dga_suspect "
          "FROM telemetry_archive WHERE ts >= ? AND kind = ? ORDER BY ts DESC LIMIT ?"
        : "SELECT id, ts, kind, src_ip, dst_ip, src_port, dst_port, proto, direction, "
          "bytes, packets, domain, ja3, ja4, proc, source, summary, ti_hit, dga_suspect "
          "FROM telemetry_archive WHERE ts >= ? ORDER BY ts DESC LIMIT ?";
    if (g_db && p_prepare(g_db, sql, -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)cutoff);
        if (kind && kind[0]) {
            p_bind_text(st, 2, kind, -1, SQLITE_TRANSIENT);
            p_bind_int(st, 3, max);
        } else {
            p_bind_int(st, 2, max);
        }
        while (p_step(st) == SQLITE_ROW && n < max) {
            StorageTelemetryRow *r = &out[n++];
            memset(r, 0, sizeof(*r));
            r->id        = p_col_int64(st, 0);
            r->ts        = (time_t)p_col_int64(st, 1);
            st_col_copy(st, 2, r->kind, sizeof(r->kind));
            st_col_copy(st, 3, r->src_ip, sizeof(r->src_ip));
            st_col_copy(st, 4, r->dst_ip, sizeof(r->dst_ip));
            r->src_port  = (uint16_t)p_col_int(st, 5);
            r->dst_port  = (uint16_t)p_col_int(st, 6);
            r->proto     = (uint8_t)p_col_int(st, 7);
            r->direction = (uint8_t)p_col_int(st, 8);
            r->bytes     = (uint64_t)p_col_int64(st, 9);
            r->packets   = (uint64_t)p_col_int64(st, 10);
            st_col_copy(st, 11, r->domain, sizeof(r->domain));
            st_col_copy(st, 12, r->ja3, sizeof(r->ja3));
            st_col_copy(st, 13, r->ja4, sizeof(r->ja4));
            st_col_copy(st, 14, r->proc, sizeof(r->proc));
            st_col_copy(st, 15, r->source, sizeof(r->source));
            st_col_copy(st, 16, r->summary, sizeof(r->summary));
            r->ti_hit      = p_col_int(st, 17);
            r->dga_suspect = p_col_int(st, 18);
        }
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return n;
}

int storage_prune_telemetry_archive(int keep_days) {
    if (!g_db) return -1;
    if (keep_days <= 0) keep_days = 30;
    time_t cutoff = time(NULL) - (time_t)keep_days * 86400;
    platform_mutex_lock(&g_st_lock);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (g_db && p_prepare(g_db, "DELETE FROM telemetry_archive WHERE ts < ?", -1, &st, NULL) == SQLITE_OK) {
        p_bind_int64(st, 1, (long long)cutoff);
        if (p_step(st) == SQLITE_DONE) rc = 0;
        p_finalize(st);
    }
    platform_mutex_unlock(&g_st_lock);
    return rc;
}
