/*
 * web_auth.c — Authentication, PBKDF2-HMAC-SHA256, Sessions, CSRF, Brute-Force & RBAC
 */
#include "web_auth.h"
#include "app_config.h"
#include "demo.h"
#include "platform.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#define BF_SLOTS 128

typedef struct {
    char   key[112]; /* "ip|user" or "ip|*" */
    int    failures;
    time_t lock_until;
    time_t last_fail;
} BruteSlot;

static BruteSlot        g_bf[BF_SLOTS];
static platform_mutex_t g_auth_lock, g_setup_lock;
static int              g_auth_lock_init = 0;

static void auth_lock_ensure(void) {
    if (!g_auth_lock_init) {
        platform_mutex_init(&g_auth_lock);
        platform_mutex_init(&g_setup_lock);
        g_auth_lock_init = 1;
    }
}

static void bytes_to_hex(const unsigned char *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hx[in[i] >> 4];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[n * 2] = '\0';
}

static int hex_to_bytes(const char *hex, unsigned char *out, size_t max_out) {
    if (!hex) return -1;
    size_t len = strlen(hex);
    if ((len & 1) != 0 || len / 2 > max_out) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        unsigned v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (unsigned char)v;
    }
    return (int)(len / 2);
}

static int random_hex(size_t nbytes, char *out) {
    unsigned char buf[64];
    if (nbytes > sizeof(buf)) return -1;
#ifdef HAVE_OPENSSL
    if (RAND_bytes(buf, (int)nbytes) != 1) return -1;
    bytes_to_hex(buf, nbytes, out);
    return 0;
#else
    (void)out;
    return -1; /* Fail closed without CSPRNG */
#endif
}

static int pbkdf2_hash_password(const char *password, const char *salt_hex, char hash_hex[65]) {
    unsigned char salt[32];
    int slen = hex_to_bytes(salt_hex, salt, sizeof(salt));
    if (slen <= 0) return -1;
    unsigned char dk[32];
#ifdef HAVE_OPENSSL
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, slen, WEB_AUTH_PBKDF2_ITERS,
                          EVP_sha256(), sizeof(dk), dk) != 1)
        return -1;
    bytes_to_hex(dk, sizeof(dk), hash_hex);
    return 0;
#else
    (void)password; (void)dk; (void)hash_hex;
    return -1; /* Fail closed without OpenSSL PBKDF2 */
#endif
}

static int const_time_streq(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb || la == 0) return 0;
#ifdef HAVE_OPENSSL
    return CRYPTO_memcmp(a, b, la) == 0 ? 1 : 0;
#else
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
#endif
}

static int valid_username(const char *u) {
    if (!u) return 0;
    size_t n = strlen(u);
    if (n < 3 || n > 48) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)u[i];
        if (!isalnum(c) && c != '_' && c != '-' && c != '.') return 0;
    }
    return 1;
}

void web_auth_init(void) {
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    memset(g_bf, 0, sizeof(g_bf));
    platform_mutex_unlock(&g_auth_lock);

    if (storage_is_ready()) {
        storage_web_session_prune_expired(time(NULL));
        /* In --demo mode, pre-seed a demo admin account so the live showcase works immediately */
        if (demo_is_active() && storage_web_user_count() == 0) {
            char err[128];
            web_auth_create_user("admin", "ashwire-demo", "admin", err, sizeof(err));
        }
    }
}

int web_auth_is_configured(void) {
    return storage_web_user_count() > 0 ? 1 : 0;
}

/* ---- first administrator ---- */

static const char k_code_abc[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   /* 32, without I O 0 1 */
/* 32^10 codes: guessing is hopeless, so there is no lockout that a stranger
 * could use to keep the real administrator out. */

static int setup_code_valid(const char *c) {
    if (strlen(c) != WEB_SETUP_CODE_LEN) return 0;
    for (int i = 0; i < WEB_SETUP_CODE_LEN; i++)
        if (i == 5 ? c[i] != '-' : !strchr(k_code_abc, c[i])) return 0;
    return 1;
}

static void setup_code_locked(char out[WEB_SETUP_CODE_LEN + 1]) {
    static char code[WEB_SETUP_CODE_LEN + 1];
    char path[512] = "", dir[448];
    if (ash_config_dir(dir, sizeof(dir)) != 0 || ash_ensure_dir(dir, 0700) != 0 ||
        ash_config_path("setup_code", path, sizeof(path)) != 0) path[0] = '\0';
    if (!code[0] && path[0]) {
        char line[32] = "";
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        ssize_t n = fd >= 0 ? read(fd, line, sizeof(line) - 1) : 0;
        if (fd >= 0) close(fd);
        line[n > 0 ? strcspn(line, "\r\n") : 0] = '\0';
        if (setup_code_valid(line)) snprintf(code, sizeof(code), "%s", line);
    }
#ifdef HAVE_OPENSSL
    unsigned char rnd[WEB_SETUP_CODE_LEN];
    if (!code[0] && RAND_bytes(rnd, sizeof(rnd)) == 1) {
        for (int i = 0; i < WEB_SETUP_CODE_LEN; i++) code[i] = i == 5 ? '-' : k_code_abc[rnd[i] & 31];
        if (path[0]) unlink(path);
        int fd = !path[0] ? -1 : open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            if (dprintf(fd, "%s\n", code) < 0) unlink(path);
            close(fd);
        }
    }
#endif
    snprintf(out, WEB_SETUP_CODE_LEN + 1, "%s", code);
}

static void setup_code_forget(void) {
    char path[512];
    if (ash_config_path("setup_code", path, sizeof(path)) == 0) unlink(path);
}

void web_auth_setup_code(char out[WEB_SETUP_CODE_LEN + 1]) {
    out[0] = '\0';
    if (web_auth_is_configured()) { setup_code_forget(); return; }
    auth_lock_ensure();
    platform_mutex_lock(&g_setup_lock);
    setup_code_locked(out);
    platform_mutex_unlock(&g_setup_lock);
}

int web_auth_first_admin(const char *given, const char *username, const char *password,
                         char *err_out, size_t err_sz) {
    char want[WEB_SETUP_CODE_LEN + 1], got[WEB_SETUP_CODE_LEN + 1] = "";
    auth_lock_ensure();
    platform_mutex_lock(&g_setup_lock);      /* two visitors at once: only one gets through */
    int rc = -3;
    if (!web_auth_is_configured()) {
        /* typed by hand: small letters, spaces and a missing dash are fine */
        int n = 0;
        for (const char *c = given ? given : ""; *c && n < WEB_SETUP_CODE_LEN; c++) {
            if (!isalnum((unsigned char)*c)) continue;
            if (n == 5) got[n++] = '-';
            got[n++] = (char)toupper((unsigned char)*c);
        }
        setup_code_locked(want);
        if (!want[0] || !const_time_streq(want, got)) rc = -2;
        else rc = web_auth_create_user(username, password, "admin", err_out, err_sz) == 0 ? 0 : -1;
        if (rc == 0) setup_code_forget();
    }
    platform_mutex_unlock(&g_setup_lock);
    return rc;
}

int web_auth_create_user(const char *username, const char *password,
                         const char *role, char *err_out, size_t err_sz) {
    if (err_out && err_sz) err_out[0] = '\0';
    if (!valid_username(username)) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Username must be 3-48 alphanumeric/_/-/. characters");
        return -1;
    }
    if (!password || strlen(password) < 8 || strlen(password) > 128) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Password must be 8-128 characters");
        return -1;
    }
    if (!role || (strcmp(role, "admin") != 0 && strcmp(role, "analyst") != 0)) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Role must be 'admin' or 'analyst'");
        return -1;
    }
    const char *r = role;

    char salt_hex[65], hash_hex[65];
    if (random_hex(16, salt_hex) != 0 || pbkdf2_hash_password(password, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Cryptographic key derivation failed");
        return -1;
    }
    if (storage_web_user_create(username, r, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "User already exists or storage unavailable");
        return -1;
    }
    storage_audit_append(username, "local", "user.create", username, r, 0);
    return 0;
}

int web_auth_reset_admin_password(const char *username, const char *new_password,
                                  char *err_out, size_t err_sz) {
    if (err_out && err_sz) err_out[0] = '\0';
    if (!username || !username[0]) username = "admin";
    if (!new_password || strlen(new_password) < 8 || strlen(new_password) > 128) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Password must be 8-128 characters");
        return -1;
    }
    StorageWebUser existing;
    if (storage_web_user_get(username, &existing) != 0) {
        return web_auth_create_user(username, new_password, "admin", err_out, err_sz);
    }
    char salt_hex[65], hash_hex[65];
    if (random_hex(16, salt_hex) != 0 || pbkdf2_hash_password(new_password, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Key derivation failed");
        return -1;
    }
    if (storage_web_user_update_password(username, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Database update failed");
        return -1;
    }
    storage_web_session_delete_user(username);
    storage_audit_append(username, "local", "auth.password_reset", username, "", 0);
    return 0;
}

static void bf_make_key(const char *ip, const char *user, char *out, size_t sz) {
    snprintf(out, sz, "%.45s|%.60s",
             (ip && ip[0]) ? ip : "unknown",
             (user && user[0]) ? user : "*");
}

static int bf_check_key_locked(const char *key, time_t now, int *retry_after_sec) {
    for (int i = 0; i < BF_SLOTS; i++) {
        if (g_bf[i].key[0] && strcmp(g_bf[i].key, key) == 0) {
            if (g_bf[i].lock_until > now) {
                if (retry_after_sec) *retry_after_sec = (int)(g_bf[i].lock_until - now);
                return 1;
            }
            break;
        }
    }
    return 0;
}

static int bf_check_locked(const char *ip, const char *user, int *retry_after_sec) {
    if (!ip || !ip[0]) return 0;
    auth_lock_ensure();
    time_t now = time(NULL);
    char k_pair[112], k_ip[112];
    bf_make_key(ip, user, k_pair, sizeof(k_pair));
    bf_make_key(ip, "*", k_ip, sizeof(k_ip));
    platform_mutex_lock(&g_auth_lock);
    int locked = bf_check_key_locked(k_pair, now, retry_after_sec) ||
                 bf_check_key_locked(k_ip, now, retry_after_sec);
    platform_mutex_unlock(&g_auth_lock);
    return locked;
}

static void bf_record_key_locked(const char *key, time_t now, int t1, int t2, int t3) {
    int slot = -1, oldest = 0;
    for (int i = 0; i < BF_SLOTS; i++) {
        if (g_bf[i].key[0] && strcmp(g_bf[i].key, key) == 0) { slot = i; break; }
        if (!g_bf[i].key[0] && slot < 0) slot = i;
        if (g_bf[i].last_fail < g_bf[oldest].last_fail) oldest = i;
    }
    if (slot < 0) slot = oldest;
    if (strcmp(g_bf[slot].key, key) != 0) {
        memset(&g_bf[slot], 0, sizeof(g_bf[slot]));
        snprintf(g_bf[slot].key, sizeof(g_bf[slot].key), "%s", key);
    }
    if (now - g_bf[slot].last_fail > 900) g_bf[slot].failures = 0;
    g_bf[slot].failures++;
    g_bf[slot].last_fail = now;
    if (g_bf[slot].failures >= t3) g_bf[slot].lock_until = now + 300;
    else if (g_bf[slot].failures >= t2) g_bf[slot].lock_until = now + 120;
    else if (g_bf[slot].failures >= t1) g_bf[slot].lock_until = now + 30;
}

static void bf_record_fail(const char *ip, const char *user) {
    if (!ip || !ip[0]) return;
    auth_lock_ensure();
    time_t now = time(NULL);
    char k_pair[112], k_ip[112];
    bf_make_key(ip, user, k_pair, sizeof(k_pair));
    bf_make_key(ip, "*", k_ip, sizeof(k_ip));
    platform_mutex_lock(&g_auth_lock);
    if (user && user[0]) bf_record_key_locked(k_pair, now, 5, 10, 15);
    /* Aggregate per-IP bucket prevents username-spraying and is never cleared by another account login */
    bf_record_key_locked(k_ip, now, 15, 30, 45);
    platform_mutex_unlock(&g_auth_lock);
}

static void bf_clear_pair(const char *ip, const char *user) {
    if (!ip || !ip[0] || !user || !user[0]) return;
    auth_lock_ensure();
    char k_pair[112];
    bf_make_key(ip, user, k_pair, sizeof(k_pair));
    platform_mutex_lock(&g_auth_lock);
    for (int i = 0; i < BF_SLOTS; i++) {
        if (g_bf[i].key[0] && strcmp(g_bf[i].key, k_pair) == 0) {
            memset(&g_bf[i], 0, sizeof(g_bf[i]));
            break;
        }
    }
    platform_mutex_unlock(&g_auth_lock);
}

int web_auth_login(const char *username, const char *password, const char *client_ip,
                   StorageWebSession *out_session, int *retry_after_sec) {
    if (retry_after_sec) *retry_after_sec = 0;
    const char *ip = (client_ip && client_ip[0]) ? client_ip : "unknown";
    if (bf_check_locked(ip, username, retry_after_sec)) {
        storage_audit_append(username ? username : "unknown", ip, "auth.locked_out", ip, "", 429);
        return -2;
    }
    if (!username || !password || !username[0] || !password[0]) {
        bf_record_fail(ip, username);
        return -1;
    }

    StorageWebUser u;
    if (storage_web_user_get(username, &u) != 0) {
        /* Constant-work dummy hash to mitigate user enumeration timing */
        char dummy[65];
        pbkdf2_hash_password(password, "00112233445566778899aabbccddeeff", dummy);
        bf_record_fail(ip, username);
        storage_audit_append(username, ip, "auth.login_failed", username, "", 401);
        return -1;
    }

    char calc[65];
    if (pbkdf2_hash_password(password, u.pass_salt, calc) != 0 ||
        !const_time_streq(calc, u.pass_hash)) {
        bf_record_fail(ip, username);
        storage_audit_append(username, ip, "auth.login_failed", username, "", 401);
        return -1;
    }

    bf_clear_pair(ip, username);
    time_t now = time(NULL);
    StorageWebSession s;
    memset(&s, 0, sizeof(s));
    if (random_hex(32, s.sid) != 0 || random_hex(16, s.csrf_token) != 0) return -1;
    s.user_id = u.id;
    snprintf(s.username, sizeof(s.username), "%s", u.username);
    snprintf(s.role, sizeof(s.role), "%s", u.role);
    snprintf(s.client_ip, sizeof(s.client_ip), "%s", ip);
    s.created_at = now;
    s.expires_at = now + WEB_AUTH_SESSION_TTL_SEC;

    if (storage_web_session_create(&s) != 0) return -1;
    storage_audit_append(u.username, ip, "auth.login", u.username, "", 200);
    if (out_session) *out_session = s;
    return 0;
}

int web_auth_verify_session(const char *sid, StorageWebSession *out_session) {
    if (!sid || strlen(sid) < 32) return -1;
    StorageWebSession s;
    if (storage_web_session_get(sid, &s) != 0) return -1;
    time_t now = time(NULL);
    if (s.expires_at < now) {
        storage_web_session_delete(sid);
        return -1;
    }
    /* Sliding TTL refresh when more than 1 hour elapsed */
    if (s.expires_at - now < (WEB_AUTH_SESSION_TTL_SEC - 3600)) {
        s.expires_at = now + WEB_AUTH_SESSION_TTL_SEC;
        storage_web_session_touch(sid, s.expires_at);
    }
    if (out_session) *out_session = s;
    return 0;
}

void web_auth_logout(const char *sid, const char *client_ip) {
    if (!sid || !sid[0]) return;
    StorageWebSession s;
    if (storage_web_session_get(sid, &s) == 0) {
        storage_audit_append(s.username, client_ip ? client_ip : "", "auth.logout", s.username, "", 200);
    }
    storage_web_session_delete(sid);
}

int web_auth_verify_csrf(const StorageWebSession *s, const char *provided_csrf) {
    if (!s || !provided_csrf) return 0;
    return const_time_streq(s->csrf_token, provided_csrf);
}

int web_auth_is_admin(const StorageWebSession *s) {
    return (s && strcmp(s->role, "admin") == 0) ? 1 : 0;
}

void web_auth_audit(const StorageWebSession *s, const char *client_ip,
                    const char *action, const char *target,
                    const char *params_json, int result_code) {
    storage_audit_append(s ? s->username : "anonymous",
                         client_ip ? client_ip : "",
                         action, target ? target : "",
                         params_json ? params_json : "",
                         result_code);
}
