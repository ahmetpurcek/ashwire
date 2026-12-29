/*
 * test_accounts.c — users, passwords, two-step sign-in and restoring a backup.
 * Everything happens in a temporary directory; no network.
 */
#undef NDEBUG
#include "app_config.h"
#include "platform.h"
#include "storage.h"
#include "web_auth.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PW_A "correct horse staple 1"
#define PW_B "another long sentence 2"

static char g_dir[64], g_err[160];
static int  g_wait;

static int from_file(void *f, char *buf, int max) {
    size_t n = fread(buf, 1, (size_t)max, f);
    return n ? (int)n : 0;
}

static int stage(const char *path) {
    FILE *f = fopen(path, "rb");
    assert(f);
    int rc = storage_restore_stage(from_file, f, g_err, sizeof(g_err));
    fclose(f);
    return rc;
}

static int cut_off(void *ctx, char *buf, int max) {
    int *left = ctx;
    (void)max;
    memset(buf, 'x', 10);
    return (*left)-- > 0 ? 10 : -1;
}

static void sh(const char *cmd) { assert(system(cmd) == 0); }

static const char *in_dir(const char *name) {
    static char p[4][160];
    static int i;
    i = (i + 1) % 4;
    snprintf(p[i], sizeof(p[i]), "%s/%s", g_dir, name);
    return p[i];
}

static int leftovers(void) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ls %s | grep -q upload", g_dir);
    return system(cmd) == 0;
}

static void test_passwords(void) {
    static const char *const bad[] = { "", "short", "14characters!!", "aaaaaaaaaaaaaaaaaaaa", "ababababababababababab",
                                       "my name is alice ok", "the ashwire console", "password password 9", NULL };
    for (int i = 0; bad[i]; i++) assert(web_auth_create_user("alice", bad[i], "admin", g_err, sizeof(g_err)) == -1);
    char longest[140];
    for (int i = 0; i < 129; i++) longest[i] = (char)('a' + i % 26);
    longest[129] = '\0';
    assert(web_auth_create_user("alice", longest, "admin", g_err, sizeof(g_err)) == -1);
    assert(web_auth_create_user("alice", PW_A, "admin", g_err, sizeof(g_err)) == 0);
    assert(web_auth_create_user("alice", PW_A, "admin", g_err, sizeof(g_err)) == -1);
    printf("[PASS] length and content of passwords\n");
}

static void test_totp_vectors(void) {
    /* RFC 6238 appendix B, SHA-1; the last six of the eight digits */
    static const struct { long long t; const char *code; } v[] = {
        { 59, "287082" }, { 1111111109, "081804" }, { 1111111111, "050471" },
        { 1234567890, "005924" }, { 2000000000, "279037" }, { 20000000000LL, "353130" } };
    char out[7];
    for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        assert(web_auth_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", v[i].t / 30, out) == 0);
        assert(strcmp(out, v[i].code) == 0);
    }
    assert(web_auth_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1", 1, out) == -1);
    assert(web_auth_totp_code("SHORT", 1, out) == -1 && web_auth_totp_code(NULL, 1, out) == -1);
    printf("[PASS] RFC 6238 test vectors\n");
}

static void test_own_account(void) {
    StorageWebSession here, there, s;
    char secret[WEB_TOTP_SECRET_LEN + 1], code[7], old[7], wrong[7], rec[WEB_RECOVERY_CODES][WEB_RECOVERY_LEN + 1];
    assert(web_auth_login("alice", PW_A, "10.0.0.1", &here, &g_wait) == 0);
    assert(web_auth_login("alice", PW_A, "10.0.0.2", &there, &g_wait) == 0);

    assert(web_auth_change_password(&here, "wrong", PW_B, g_err, sizeof(g_err)) == -1);
    assert(web_auth_change_password(&here, PW_A, "short", g_err, sizeof(g_err)) == -1);
    assert(web_auth_change_password(&here, PW_A, PW_A, g_err, sizeof(g_err)) == -1);
    assert(web_auth_change_password(&here, PW_A, NULL, g_err, sizeof(g_err)) == -1);
    assert(web_auth_verify_session(there.sid, &s) == 0);
    assert(web_auth_change_password(&here, PW_A, PW_B, g_err, sizeof(g_err)) == 0);
    assert(web_auth_verify_session(here.sid, &s) == 0 && web_auth_verify_session(there.sid, &s) != 0);
    assert(web_auth_login("alice", PW_A, "10.0.0.2", &s, &g_wait) == -1);
    printf("[PASS] own password: needs the old one, ends the other sessions\n");

    assert(web_auth_totp_new(secret) == 0 && strlen(secret) == WEB_TOTP_SECRET_LEN);
    long long step = time(NULL) / 30;
    web_auth_totp_code(secret, step - 40, old);
    assert(web_auth_totp_enable(&here, "wrong", secret, old, rec, g_err, sizeof(g_err)) == -1);
    assert(web_auth_totp_enable(&here, PW_B, secret, old, rec, g_err, sizeof(g_err)) == -1);
    assert(web_auth_totp_enable(&here, PW_B, "nonsense", old, rec, g_err, sizeof(g_err)) == -1);
    assert(web_auth_login("alice", PW_B, "10.0.0.2", &s, &g_wait) == 0);      /* still off */
    web_auth_totp_code(secret, step - 1, code);
    if (time(NULL) / 30 != step) web_auth_totp_code(secret, step, code);
    assert(web_auth_totp_enable(&here, PW_B, secret, code, rec, g_err, sizeof(g_err)) == 0);
    assert(web_auth_verify_session(s.sid, &s) != 0);
    assert(storage_web_recovery_left("alice") == WEB_RECOVERY_CODES);

    assert(web_auth_login("alice", PW_B, "10.0.0.2", &s, &g_wait) == -3);
    assert(web_auth_login_code("alice", "wrong", code, "10.0.0.2", &s, &g_wait) == -1);
    assert(web_auth_login_code("alice", PW_B, code, "10.0.0.2", &s, &g_wait) == -4);      /* used to switch it on */
    web_auth_totp_code(secret, time(NULL) / 30 + 1, code);
    assert(web_auth_login_code("alice", PW_B, code, "10.0.0.2", &s, &g_wait) == 0);
    assert(web_auth_login_code("alice", PW_B, code, "10.0.0.2", &s, &g_wait) == -4);      /* once only */
    printf("[PASS] two-step sign-in: every code works once\n");

    char typed[24];
    snprintf(typed, sizeof(typed), " %.5s %s ", rec[3], rec[3] + 6);
    for (char *c = typed; *c; c++) if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
    assert(web_auth_login_code("alice", PW_B, typed, "10.0.0.2", &s, &g_wait) == 0);
    assert(web_auth_login_code("alice", PW_B, rec[3], "10.0.0.2", &s, &g_wait) == -4);
    assert(storage_web_recovery_left("alice") == WEB_RECOVERY_CODES - 1);
    printf("[PASS] recovery codes\n");

    /* guessing from many addresses is stopped per account; the counter needs the password */
    snprintf(wrong, sizeof(wrong), "%s", "000000");
    for (int i = 0; i < 5; i++) {
        char ip[24];
        snprintf(ip, sizeof(ip), "10.9.0.%d", i);
        assert(web_auth_login_code("alice", "wrong", wrong, ip, &s, &g_wait) == -1);
    }
    int rc = 0, tries = 0;
    for (; tries < 9 && rc != -2; tries++) {
        char ip[24];
        snprintf(ip, sizeof(ip), "10.8.0.%d", tries);
        rc = web_auth_login_code("alice", PW_B, wrong, ip, &s, &g_wait);
        assert(rc == -4 || rc == -2);
    }
    assert(rc == -2 && tries >= 5 && g_wait > 0);
    assert(web_auth_login_code("alice", PW_B, rec[4], "10.7.0.1", &s, &g_wait) == -2);
    printf("[PASS] guessing codes from many addresses is stopped\n");

    assert(web_auth_totp_disable(&here, "wrong", g_err, sizeof(g_err)) == -1);
    assert(web_auth_totp_disable(&here, PW_B, g_err, sizeof(g_err)) == 0);
    assert(storage_web_recovery_left("alice") == 0);
    assert(web_auth_login("alice", PW_B, "10.0.0.3", &s, &g_wait) == 0);
}

static void test_other_accounts(void) {
    StorageWebSession al, bob, s;
    StorageWebUser u;
    assert(web_auth_login("alice", PW_B, "10.0.0.1", &al, &g_wait) == 0);
    assert(web_auth_create_user("bob.b", PW_A, "analyst", g_err, sizeof(g_err)) == 0);
    assert(web_auth_login("bob.b", PW_A, "10.0.0.4", &bob, &g_wait) == 0);
    assert(storage_web_user_get("bob.b", &u) == 0 && u.last_login >= u.created_at);

    assert(web_auth_update_user(&al, "alice", "analyst", NULL, 0, g_err, sizeof(g_err)) == -1);
    assert(web_auth_update_user(&al, "nobody", "admin", NULL, 0, g_err, sizeof(g_err)) == -1);
    assert(web_auth_update_user(&al, "bob.b", "root", NULL, 0, g_err, sizeof(g_err)) == -1);
    assert(web_auth_update_user(&al, "bob.b", NULL, "short", 0, g_err, sizeof(g_err)) == -1);
    assert(web_auth_verify_session(bob.sid, &s) == 0 && !web_auth_is_admin(&s));
    assert(web_auth_update_user(&al, "bob.b", "admin", NULL, 0, g_err, sizeof(g_err)) == 0);
    assert(web_auth_verify_session(bob.sid, &s) != 0);

    /* bob takes alice's rights and account; then he is the last one and stays */
    assert(web_auth_login("bob.b", PW_A, "10.0.0.4", &bob, &g_wait) == 0 && web_auth_is_admin(&bob));
    assert(web_auth_update_user(&bob, "alice", "analyst", NULL, 0, g_err, sizeof(g_err)) == 0);
    assert(web_auth_verify_session(al.sid, &s) != 0);
    assert(storage_web_user_set_role("bob.b", "analyst") == 0 && storage_web_user_delete("bob.b") == 0);
    assert(web_auth_delete_user(&bob, "bob.b", g_err, sizeof(g_err)) == -1);
    assert(web_auth_login("alice", PW_B, "10.0.0.1", &al, &g_wait) == 0);
    assert(web_auth_delete_user(&bob, "alice", g_err, sizeof(g_err)) == 0);
    assert(web_auth_verify_session(al.sid, &s) != 0 && storage_web_user_get("alice", &u) != 0);
    assert(web_auth_delete_user(&bob, "alice", g_err, sizeof(g_err)) == -1);
    assert(web_auth_update_user(&bob, "alice", NULL, NULL, 1, g_err, sizeof(g_err)) == -1);

    /* a lost phone: another administrator, or whoever has the machine */
    char secret[WEB_TOTP_SECRET_LEN + 1];
    assert(web_auth_create_user("admin", PW_A, "analyst", g_err, sizeof(g_err)) == 0);
    web_auth_totp_new(secret);
    assert(storage_web_totp_set("admin", secret, NULL, 0) == 0);
    assert(web_auth_login("admin", PW_A, "10.0.0.5", &s, &g_wait) == -3);
    assert(web_auth_update_user(&bob, "admin", NULL, NULL, 1, g_err, sizeof(g_err)) == 0);
    assert(web_auth_login("admin", PW_A, "10.0.0.5", &s, &g_wait) == 0);
    assert(storage_web_totp_set("admin", secret, NULL, 0) == 0);
    assert(web_auth_reset_admin_password("admin", PW_B, g_err, sizeof(g_err)) == 0);
    assert(web_auth_login("admin", PW_B, "10.0.0.5", &s, &g_wait) == 0 && web_auth_is_admin(&s));
    assert(web_auth_update_user(&bob, "admin", NULL, PW_A, 0, g_err, sizeof(g_err)) == 0);
    assert(web_auth_login("admin", PW_A, "10.0.0.5", &s, &g_wait) == 0);
    printf("[PASS] other accounts: role, password, deletion, never without an administrator\n");
}

static void test_restore(void) {
    StorageWebUser u;
    StorageWebSession s;
    char cmd[600];
    /* the backup knows bob.b and admin; afterwards carol is added and bob.b deleted */
    assert(storage_backup_to(in_dir("good.db")) == 0);
    assert(web_auth_create_user("carol", PW_A, "admin", g_err, sizeof(g_err)) == 0);
    assert(storage_web_user_delete("bob.b") == 1);

    snprintf(cmd, sizeof(cmd), "cd %s && head -c 40000 good.db > cut.db && echo hello > text.db && : > empty.db", g_dir);
    sh(cmd);
    assert(stage(in_dir("cut.db")) == -1 && stage(in_dir("text.db")) == -1 && stage(in_dir("empty.db")) == -1);
    int left = 3;
    assert(storage_restore_stage(cut_off, &left, g_err, sizeof(g_err)) == -1 && strstr(g_err, "completely"));
    if (system("python3 -c 'import sqlite3'") == 0) {
        static const char *const spoil[] = {
            "CREATE TRIGGER t AFTER INSERT ON audit_log BEGIN DELETE FROM web_users; END",
            "CREATE VIEW v AS SELECT * FROM web_users", "DROP TABLE warden_alerts",
            "UPDATE web_users SET role=\"analyst\"" };
        for (int i = 0; i < 4; i++) {
            snprintf(cmd, sizeof(cmd), "cp %s/good.db %s/bad.db && python3 -c \"import sqlite3,sys;"
                     "c=sqlite3.connect(sys.argv[1]);c.execute(sys.argv[2]);c.commit()\" %s/bad.db '%s'",
                     g_dir, g_dir, g_dir, spoil[i]);
            sh(cmd);
            assert(stage(in_dir("bad.db")) == -1);
        }
    }
    assert(!storage_restore_pending() && storage_restore_cancel() == -1 && !leftovers());
    printf("[PASS] damaged, foreign and tampered files are refused, nothing is left behind\n");

    assert(stage(in_dir("good.db")) == 0 && storage_restore_pending() && !leftovers());
    assert(storage_web_user_get("carol", &u) == 0);              /* the running engine is untouched */
    assert(storage_restore_cancel() == 0 && !storage_restore_pending());
    assert(stage(in_dir("good.db")) == 0);
    struct stat st;
    assert(stat(in_dir("ashwire.db.restore"), &st) == 0 && (st.st_mode & 077) == 0);
    assert(web_auth_login("admin", PW_A, "10.0.0.6", &s, &g_wait) == 0);
    storage_cleanup();
    assert(storage_init() == 0 && !storage_restore_pending());
    assert(storage_web_user_get("carol", &u) != 0 && storage_web_user_get("bob.b", &u) == 0);
    assert(web_auth_verify_session(s.sid, &s) != 0);
    assert(web_auth_login("admin", PW_A, "10.0.0.6", &s, &g_wait) == 0);
    assert(access(in_dir("ashwire.db.before-restore"), F_OK) == 0);

    /* and back again with the database that was set aside */
    assert(stage(in_dir("ashwire.db.before-restore")) == 0);
    storage_cleanup();
    assert(storage_init() == 0);
    assert(storage_web_user_get("carol", &u) == 0 && storage_web_user_get("bob.b", &u) != 0);

    /* a restored file that does not open: the previous database comes back */
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "cp %s/text.db %s/ashwire.db.restore", g_dir, g_dir);
    sh(cmd);
    assert(storage_init() == 0 && storage_web_user_get("carol", &u) == 0 && !storage_restore_pending());

    /* a new machine without a database */
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -f %s/ashwire.db*", g_dir);
    sh(cmd);
    assert(stage(in_dir("good.db")) == 0);
    assert(storage_init() == 0 && storage_web_user_get("bob.b", &u) == 0);
    printf("[PASS] restore at the next start, undo, and on a new machine\n");
}

int main(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/ashwire_acc_XXXXXX");
    assert(mkdtemp(g_dir));
    ash_set_config_dir(g_dir);
    ash_set_data_dir(g_dir);
    platform_init();
    assert(storage_init() == 0);
    web_auth_init();
    test_passwords();
    test_totp_vectors();
    test_own_account();
    test_other_accounts();
    test_restore();
    storage_cleanup();
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    sh(cmd);
    printf("ALL test_accounts CHECKS PASSED\n");
    return 0;
}
