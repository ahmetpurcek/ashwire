/*
 * web_auth.c — Authentication, PBKDF2-HMAC-SHA256, Sessions, CSRF, Brute-Force & RBAC
 */
#include "web_auth.h"
#include "app_config.h"
#include "demo.h"
#include "platform.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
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
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

#define BF_SLOTS      128
#define TOTP_BF_SLOTS 64

typedef struct {
    char   key[112]; /* "ip|user" or "ip|*" */
    int    failures;
    time_t lock_until;
    time_t last_fail;
} BruteSlot;

static BruteSlot        g_bf[BF_SLOTS];
static BruteSlot        g_totp_bf[TOTP_BF_SLOTS]; /* dedicated table: immune to IP-login flood eviction */
static BruteSlot        g_user_bf[TOTP_BF_SLOTS]; /* dedicated per-account password-spray table */
static BruteSlot        g_known_bf[TOTP_BF_SLOTS]; /* browsers that signed in before, and open sessions */
static char             g_setup_code[WEB_SETUP_CODE_LEN + 1];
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

/* A stored salt is "600000:hex". Without a number it is from the time of 210,000 rounds. */
#define OLD_ROUNDS 210000
static int rounds_of(const char *salt) {
    const int n = strchr(salt, ':') ? atoi(salt) : OLD_ROUNDS;
    return n >= 1000 && n <= 10000000 ? n : OLD_ROUNDS;
}

static int pbkdf2_hash_password(const char *password, const char *stored_salt, int rounds, char hash_hex[65]) {
    const char *colon = strchr(stored_salt, ':'), *salt_hex = colon ? colon + 1 : stored_salt;
    unsigned char salt[32];
    int slen = hex_to_bytes(salt_hex, salt, sizeof(salt));
    if (slen <= 0) return -1;
    unsigned char dk[32];
#ifdef HAVE_OPENSSL
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, slen, rounds,
                          EVP_sha256(), sizeof(dk), dk) != 1)
        return -1;
    bytes_to_hex(dk, sizeof(dk), hash_hex);
    return 0;
#else
    (void)password; (void)dk; (void)hash_hex; (void)rounds;
    return -1; /* Fail closed without OpenSSL PBKDF2 */
#endif
}

static int new_hash(const char *password, char salt_hex[65], char hash_hex[65]) {
    char rnd[33];
    if (random_hex(16, rnd) != 0) return -1;
    snprintf(salt_hex, 65, "%d:%s", WEB_AUTH_PBKDF2_ITERS, rnd);
    return pbkdf2_hash_password(password, salt_hex, WEB_AUTH_PBKDF2_ITERS, hash_hex);
}

static int say(char *err, size_t err_sz, const char *why) {
    if (err && err_sz) snprintf(err, err_sz, "%s", why);
    return -1;
}

/* NULL = fine */
static const char *password_problem(const char *username, const char *p) {
    size_t n = p ? strlen(p) : 0;
    if (n < WEB_AUTH_MIN_PASSWORD) return "Use at least 15 characters. A few words in a row work well";
    if (n > 128) return "Use at most 128 characters";
    int kinds = 0;
    char seen[256] = { 0 };
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)tolower((unsigned char)p[i]);
        if (!seen[c]) { seen[c] = 1; kinds++; }
    }
    if (kinds < 6) return "This password repeats the same few characters";
    if ((username && username[0] && strcasestr(p, username)) || strcasestr(p, "ashwire") ||
        strcasestr(p, "1234567") || strcasestr(p, "qwerty") || strcasestr(p, "password"))
        return "Leave out the user name, the product name and well-known passwords";
    return NULL;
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
    memset(g_totp_bf, 0, sizeof(g_totp_bf));
    platform_mutex_unlock(&g_auth_lock);
    platform_mutex_lock(&g_setup_lock);
    memset(g_setup_code, 0, sizeof(g_setup_code));
    platform_mutex_unlock(&g_setup_lock);

    if (storage_is_ready()) {
        storage_web_session_prune_expired(time(NULL));
        /* In --demo mode, pre-seed a demo admin account so the live showcase works immediately */
        if (demo_is_active() && storage_web_user_count() == 0) {
            char salt[65], hash[65];
            if (new_hash("ashwire-demo", salt, hash) == 0) storage_web_user_create("admin", "admin", salt, hash);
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
    char path[512] = "", dir[448];
    if (ash_config_dir(dir, sizeof(dir)) != 0 || ash_ensure_dir(dir, 0700) != 0 ||
        ash_config_path("setup_code", path, sizeof(path)) != 0) path[0] = '\0';
    if (!g_setup_code[0] && path[0]) {
        char line[32] = "";
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        ssize_t n = fd >= 0 ? read(fd, line, sizeof(line) - 1) : 0;
        if (fd >= 0) close(fd);
        line[n > 0 ? strcspn(line, "\r\n") : 0] = '\0';
        if (setup_code_valid(line)) snprintf(g_setup_code, sizeof(g_setup_code), "%s", line);
    }
#ifdef HAVE_OPENSSL
    unsigned char rnd[WEB_SETUP_CODE_LEN];
    if (!g_setup_code[0] && RAND_bytes(rnd, sizeof(rnd)) == 1) {
        for (int i = 0; i < WEB_SETUP_CODE_LEN; i++) g_setup_code[i] = i == 5 ? '-' : k_code_abc[rnd[i] & 31];
        g_setup_code[WEB_SETUP_CODE_LEN] = '\0';
        if (path[0]) unlink(path);
        int fd = !path[0] ? -1 : open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            if (dprintf(fd, "%s\n", g_setup_code) < 0) unlink(path);
            close(fd);
        }
    }
#endif
    snprintf(out, WEB_SETUP_CODE_LEN + 1, "%s", g_setup_code);
}

static void setup_code_forget_locked(void) {
    memset(g_setup_code, 0, sizeof(g_setup_code));
    char path[512];
    if (ash_config_path("setup_code", path, sizeof(path)) == 0) unlink(path);
}

void web_auth_setup_code(char out[WEB_SETUP_CODE_LEN + 1]) {
    out[0] = '\0';
    auth_lock_ensure();
    platform_mutex_lock(&g_setup_lock);
    if (web_auth_is_configured()) {
        setup_code_forget_locked();
    } else {
        setup_code_locked(out);
    }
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
        if (rc == 0) setup_code_forget_locked();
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
    const char *weak = password_problem(username, password);
    if (weak) return say(err_out, err_sz, weak);
    if (!role || (strcmp(role, "admin") != 0 && strcmp(role, "analyst") != 0)) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Role must be 'admin' or 'analyst'");
        return -1;
    }
    const char *r = role;

    char salt_hex[65], hash_hex[65];
    if (new_hash(password, salt_hex, hash_hex) != 0) {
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
    const char *weak = password_problem(username, new_password);
    if (weak) return say(err_out, err_sz, weak);
    StorageWebUser existing;
    if (storage_web_user_get(username, &existing) != 0) {
        return web_auth_create_user(username, new_password, "admin", err_out, err_sz);
    }
    char salt_hex[65], hash_hex[65];
    if (new_hash(new_password, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Key derivation failed");
        return -1;
    }
    if (storage_web_user_update_password(username, salt_hex, hash_hex) != 0) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Database update failed");
        return -1;
    }
    /* Whoever can start this on the machine has lost the phone or the password. */
    storage_web_totp_set(username, "", NULL, 0);
    storage_web_user_set_role(username, "admin");
    storage_web_session_delete_user(username);
    storage_audit_append(username, "local", "auth.password_reset", username, "", 0);
    return 0;
}

/* Who has one IPv6 address has the 18 trillion others of its network, too. */
static const char *bf_place(const char *ip, char out[46]) {
    struct in6_addr a;
    if (!strchr(ip, ':') || inet_pton(AF_INET6, ip, &a) != 1 || IN6_IS_ADDR_V4MAPPED(&a)) { snprintf(out, 46, "%.45s", ip); return out; }
    memset(a.s6_addr + 8, 0, 8);
    inet_ntop(AF_INET6, &a, out, 46);
    return out;
}

static void bf_make_key(const char *ip, const char *user, char *out, size_t sz) {
    char place[46];
    snprintf(out, sz, "%.45s|%.60s",
             (ip && ip[0]) ? bf_place(ip, place) : "unknown",
             (user && user[0]) ? user : "*");
}

static int bf_check_table_locked(BruteSlot *tbl, int slots, const char *key, time_t now, int *retry_after_sec) {
    for (int i = 0; i < slots; i++) {
        if (tbl[i].key[0] && strcmp(tbl[i].key, key) == 0) {
            if (tbl[i].lock_until > now) {
                if (retry_after_sec) *retry_after_sec = (int)(tbl[i].lock_until - now);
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
    int locked = bf_check_table_locked(g_bf, BF_SLOTS, k_pair, now, retry_after_sec) ||
                 bf_check_table_locked(g_bf, BF_SLOTS, k_ip, now, retry_after_sec) ||
                 ((user && user[0]) && bf_check_table_locked(g_user_bf, TOTP_BF_SLOTS, user, now, retry_after_sec));
    platform_mutex_unlock(&g_auth_lock);
    return locked;
}

static void bf_record_table_locked(BruteSlot *tbl, int slots, const char *key, time_t now, int t1, int t2, int t3) {
    int slot = -1, oldest = 0;
    for (int i = 0; i < slots; i++) {
        if (tbl[i].key[0] && strcmp(tbl[i].key, key) == 0) { slot = i; break; }
        if (!tbl[i].key[0] && slot < 0) slot = i;
        if (tbl[i].last_fail < tbl[oldest].last_fail) oldest = i;
    }
    if (slot < 0) slot = oldest;
    if (strcmp(tbl[slot].key, key) != 0) {
        memset(&tbl[slot], 0, sizeof(tbl[slot]));
        snprintf(tbl[slot].key, sizeof(tbl[slot].key), "%s", key);
    }
    if (now - tbl[slot].last_fail > 900) tbl[slot].failures = 0;
    tbl[slot].failures++;
    tbl[slot].last_fail = now;
    if (tbl[slot].failures >= t3) tbl[slot].lock_until = now + 300;
    else if (tbl[slot].failures >= t2) tbl[slot].lock_until = now + 120;
    else if (tbl[slot].failures >= t1) tbl[slot].lock_until = now + 30;
}

static void bf_record_fail(const char *ip, const char *user) {
    if (!ip || !ip[0]) return;
    auth_lock_ensure();
    time_t now = time(NULL);
    char k_pair[112], k_ip[112];
    bf_make_key(ip, user, k_pair, sizeof(k_pair));
    bf_make_key(ip, "*", k_ip, sizeof(k_ip));
    platform_mutex_lock(&g_auth_lock);
    if (user && user[0]) bf_record_table_locked(g_bf, BF_SLOTS, k_pair, now, 5, 10, 15);
    /* Aggregate per-IP bucket prevents username-spraying and is never cleared by another account login */
    bf_record_table_locked(g_bf, BF_SLOTS, k_ip, now, 15, 30, 45);
    platform_mutex_unlock(&g_auth_lock);
}

static void user_bf_record_fail(const char *user) {
    if (!user || !user[0]) return;
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    bf_record_table_locked(g_user_bf, TOTP_BF_SLOTS, user, time(NULL), 15, 30, 45);
    platform_mutex_unlock(&g_auth_lock);
}

static int totp_bf_check_locked(const char *user, int *retry_after_sec) {
    if (!user || !user[0]) return 0;
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    int locked = bf_check_table_locked(g_totp_bf, TOTP_BF_SLOTS, user, time(NULL), retry_after_sec);
    platform_mutex_unlock(&g_auth_lock);
    return locked;
}

static void totp_bf_record_fail(const char *user) {
    if (!user || !user[0]) return;
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    bf_record_table_locked(g_totp_bf, TOTP_BF_SLOTS, user, time(NULL), 5, 10, 15);
    platform_mutex_unlock(&g_auth_lock);
}

static void totp_bf_clear(const char *user) {
    if (!user || !user[0]) return;
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    for (int i = 0; i < TOTP_BF_SLOTS; i++) {
        if (g_totp_bf[i].key[0] && strcmp(g_totp_bf[i].key, user) == 0) {
            memset(&g_totp_bf[i], 0, sizeof(g_totp_bf[i]));
            break;
        }
    }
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
    for (int i = 0; i < TOTP_BF_SLOTS; i++) {
        if (g_user_bf[i].key[0] && strcmp(g_user_bf[i].key, user) == 0) {
            memset(&g_user_bf[i], 0, sizeof(g_user_bf[i]));
            break;
        }
    }
    platform_mutex_unlock(&g_auth_lock);
}

static int known_locked(const char *known, int *retry_after_sec) {
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    const int locked = bf_check_table_locked(g_known_bf, TOTP_BF_SLOTS, known, time(NULL), retry_after_sec);
    platform_mutex_unlock(&g_auth_lock);
    return locked;
}

static void known_fail(const char *known) {
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    bf_record_table_locked(g_known_bf, TOTP_BF_SLOTS, known, time(NULL), 5, 10, 15);
    platform_mutex_unlock(&g_auth_lock);
}

static void known_clear(const char *known) {
    auth_lock_ensure();
    platform_mutex_lock(&g_auth_lock);
    for (int i = 0; i < TOTP_BF_SLOTS; i++)
        if (!strcmp(g_known_bf[i].key, known)) memset(&g_known_bf[i], 0, sizeof(g_known_bf[i]));
    platform_mutex_unlock(&g_auth_lock);
}

/* ---- browsers that signed in before (OWASP, device cookies) ----
 * "nonce.mac", and the mac binds it to the account and to its password. */
static int device_mac(const StorageWebUser *u, const char *nonce, char hex[65]) {
#ifdef HAVE_OPENSSL
    static char key[65];
    auth_lock_ensure();
    platform_mutex_lock(&g_setup_lock);
    if (!key[0]) {
        StorageState st;
        if (storage_state_load("auth", "device_key", &st, 1) == 1 && strlen(st.val) == 64) snprintf(key, sizeof(key), "%s", st.val);
        else if (random_hex(32, key) == 0) storage_state_put("auth", "device_key", key);
    }
    char use[65];
    memcpy(use, key, sizeof(use));
    platform_mutex_unlock(&g_setup_lock);
    char text[260];
    unsigned char md[32];
    unsigned n = 0;
    snprintf(text, sizeof(text), "%s|%.64s|%.32s", u->username, u->pass_salt, nonce);
    if (!use[0] || !HMAC(EVP_sha256(), use, 64, (const unsigned char *)text, strlen(text), md, &n) || n != 32) return -1;
    bytes_to_hex(md, 32, hex);
    return 0;
#else
    (void)u; (void)nonce; (void)hex;
    return -1;
#endif
}

static int device_known(const StorageWebUser *u, const char *cookie) {
    char nonce[33], mac[65];
    if (!cookie || strlen(cookie) != WEB_DEVICE_LEN || cookie[32] != '.') return 0;
    snprintf(nonce, sizeof(nonce), "%.32s", cookie);
    return device_mac(u, nonce, mac) == 0 && const_time_streq(mac, cookie + 33);
}

static void device_new(const StorageWebUser *u, char out[WEB_DEVICE_LEN + 1]) {
    char nonce[33], mac[65];
    out[0] = '\0';
    if (random_hex(16, nonce) == 0 && device_mac(u, nonce, mac) == 0) snprintf(out, WEB_DEVICE_LEN + 1, "%s.%s", nonce, mac);
}

/* Right password, old rounds: this is the only moment when it can be made stronger. */
static void renew_hash(StorageWebUser *u, const char *password) {
    char salt[65], hash[65];
    if (rounds_of(u->pass_salt) >= WEB_AUTH_PBKDF2_ITERS) return;
    if (new_hash(password, salt, hash) != 0 || storage_web_user_update_password(u->username, salt, hash) != 0) return;
    snprintf(u->pass_salt, sizeof(u->pass_salt), "%s", salt);
    snprintf(u->pass_hash, sizeof(u->pass_hash), "%s", hash);
}

/* 0 = right, -1 = wrong, -2 = locked. A right answer does not clear the counter yet.
 * known: a name for the browser or session that is trusted, or NULL. It has a counter of its own. */
static int check_password(const char *username, const char *password, const char *ip, const char *known,
                          StorageWebUser *u, int *retry_after_sec) {
    if (retry_after_sec) *retry_after_sec = 0;
    if (known ? known_locked(known, retry_after_sec) : bf_check_locked(ip, username, retry_after_sec)) {
        storage_audit_append(username ? username : "unknown", ip, "auth.locked_out", ip, "", 429);
        return -2;
    }
    if (!username || !password || !username[0] || !password[0]) {
        known ? known_fail(known) : bf_record_fail(ip, username);
        return -1;
    }
    char calc[65];
    int user_exists = (storage_web_user_get(username, u) == 0);
    if (!user_exists) {
        /* Constant-work dummy hash to mitigate user enumeration timing */
        pbkdf2_hash_password(password, "00112233445566778899aabbccddeeff", WEB_AUTH_PBKDF2_ITERS, calc);
    } else {
        const int rounds = rounds_of(u->pass_salt);
        if (pbkdf2_hash_password(password, u->pass_salt, rounds, calc) == 0 && const_time_streq(calc, u->pass_hash)) {
            renew_hash(u, password);
            return 0;
        }
        /* as long as for a name that does not exist */
        if (rounds < WEB_AUTH_PBKDF2_ITERS) pbkdf2_hash_password(password, "00112233445566778899aabbccddeeff", WEB_AUTH_PBKDF2_ITERS - rounds, calc);
    }
    if (known) known_fail(known);
    else {
        bf_record_fail(ip, username);
        if (user_exists) user_bf_record_fail(username);
    }
    storage_audit_append(username, ip, "auth.login_failed", username, "", 401);
    return -1;
}

/* ---- two-step sign-in: RFC 6238 with SHA-1, 6 digits, 30 s, what every app reads ---- */

static const char k_b32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
#define TOTP_KEY_LEN (WEB_TOTP_SECRET_LEN * 5 / 8)

static int b32_decode(const char *s, unsigned char key[TOTP_KEY_LEN]) {
    if (!s || strlen(s) != WEB_TOTP_SECRET_LEN) return -1;
    unsigned acc = 0;
    int bits = 0, n = 0;
    for (; *s; s++) {
        const char *at = strchr(k_b32, *s);
        if (!at) return -1;
        acc = (acc << 5) | (unsigned)(at - k_b32);
        bits += 5;
        if (bits >= 8) { bits -= 8; key[n++] = (unsigned char)(acc >> bits); acc &= (1u << bits) - 1; }
    }
    return 0;
}

int web_auth_totp_new(char secret[WEB_TOTP_SECRET_LEN + 1]) {
    secret[0] = '\0';
#ifdef HAVE_OPENSSL
    unsigned char rnd[WEB_TOTP_SECRET_LEN];
    if (RAND_bytes(rnd, sizeof(rnd)) != 1) return -1;
    for (int i = 0; i < WEB_TOTP_SECRET_LEN; i++) secret[i] = k_b32[rnd[i] & 31];
    secret[WEB_TOTP_SECRET_LEN] = '\0';
    return 0;
#else
    return -1;
#endif
}

int web_auth_totp_code(const char *secret, long long step, char out[7]) {
    unsigned char key[TOTP_KEY_LEN], msg[8], mac[64];
    unsigned len = 0;
    out[0] = '\0';
    if (b32_decode(secret, key) != 0) return -1;
    for (int i = 7; i >= 0; i--) { msg[i] = (unsigned char)step; step >>= 8; }
#ifdef HAVE_OPENSSL
    if (!HMAC(EVP_sha1(), key, sizeof(key), msg, sizeof(msg), mac, &len)) return -1;
#endif
    if (len != 20) return -1;
    int o = mac[19] & 15;
    unsigned v = ((mac[o] & 0x7Fu) << 24) | ((unsigned)mac[o + 1] << 16) | ((unsigned)mac[o + 2] << 8) | mac[o + 3];
    snprintf(out, 7, "%06u", v % 1000000u);
    return 0;
}

/* The step the code belongs to, one step early or late is fine; 0 = no match */
static long long totp_match(const char *secret, const char *code) {
    long long now = (long long)time(NULL) / 30, hit = 0;
    char want[7];
    for (int d = -1; d <= 1; d++)
        if (web_auth_totp_code(secret, now + d, want) == 0 && const_time_streq(want, code)) hit = now + d;
    return hit;
}

static int sha256_hex(const char *code, char hex[65]) {
#ifdef HAVE_OPENSSL
    unsigned char md[32];
    unsigned n = 0;
    if (EVP_Digest(code, strlen(code), md, &n, EVP_sha256(), NULL) != 1 || n != 32) return -1;
    bytes_to_hex(md, 32, hex);
    return 0;
#else
    (void)code; (void)hex;
    return -1;
#endif
}

/* 1 = a code of the app, 2 = a recovery code, 0 = wrong or used before */
static int second_factor_ok(const StorageWebUser *u, const char *given) {
    char c[16] = "", hex[65];
    int n = 0;
    for (; given && *given && n < 15; given++)
        if (isalnum((unsigned char)*given)) c[n++] = (char)toupper((unsigned char)*given);
    c[n] = '\0';
    if (n == 6) {
        long long step = totp_match(u->totp_secret, c);
        return step > 0 && storage_web_totp_use(u->username, step);
    }
    if (n != WEB_RECOVERY_LEN - 1 || sha256_hex(c, hex) != 0) return 0;
    return storage_web_recovery_use(u->username, hex) ? 2 : 0;
}

static void sessions_end_others(const StorageWebSession *s) {
    char key[65];
    if (sha256_hex(s->sid, key) == 0) storage_web_session_delete_others(s->username, key);
}

static int open_session(const StorageWebUser *u, const char *ip, StorageWebSession *out_session) {
    time_t now = time(NULL);
    StorageWebSession s;
    memset(&s, 0, sizeof(s));
    if (random_hex(32, s.sid) != 0 || random_hex(16, s.csrf_token) != 0) return -1;
    s.user_id = u->id;
    snprintf(s.username, sizeof(s.username), "%s", u->username);
    snprintf(s.role, sizeof(s.role), "%s", u->role);
    snprintf(s.client_ip, sizeof(s.client_ip), "%s", ip);
    s.created_at = now;
    s.expires_at = now + WEB_AUTH_SESSION_TTL_SEC;

    /* A copy of the database must not open the console: it gets the hash of the cookie. */
    StorageWebSession kept = s;
    if (sha256_hex(s.sid, kept.sid) != 0 || storage_web_session_create(&kept) != 0) return -1;
    storage_web_user_seen(u->username);
    storage_audit_append(u->username, ip, "auth.login", u->username, "", 200);
    if (out_session) *out_session = s;
    return 0;
}

int web_auth_login(const char *username, const char *password, const char *client_ip,
                   StorageWebSession *out_session, int *retry_after_sec) {
    return web_auth_login_code(username, password, NULL, client_ip, out_session, retry_after_sec);
}

int web_auth_login_code(const char *username, const char *password, const char *code,
                        const char *client_ip, StorageWebSession *out_session, int *retry_after_sec) {
    return web_auth_login_device(username, password, code, client_ip, NULL, out_session, retry_after_sec, NULL);
}

int web_auth_login_device(const char *username, const char *password, const char *code, const char *client_ip,
                          const char *device, StorageWebSession *out_session, int *retry_after_sec, char device_out[WEB_DEVICE_LEN + 1]) {
    const char *ip = (client_ip && client_ip[0]) ? client_ip : "unknown";
    StorageWebUser u;
    char known[40] = "";
    if (device_out) device_out[0] = '\0';
    if (device && username && username[0] && storage_web_user_get(username, &u) == 0 && device_known(&u, device)) snprintf(known, sizeof(known), "dev|%.32s", device);
    int rc = check_password(username, password, ip, known[0] ? known : NULL, &u, retry_after_sec);
    if (rc != 0) return rc;

    if (u.totp_secret[0]) {
        if (!code || !code[0]) return -3;
        /* Six digits can be guessed from many addresses at once, so these attempts are
         * counted per account in a dedicated table immune to login-IP flood eviction. */
        if (totp_bf_check_locked(u.username, retry_after_sec)) return -2;
        int kind = second_factor_ok(&u, code);
        if (!kind) {
            totp_bf_record_fail(u.username);
            known[0] ? known_fail(known) : bf_record_fail(ip, username);
            storage_audit_append(u.username, ip, "auth.code_failed", u.username, "", 401);
            return -4;
        }
        totp_bf_clear(u.username);
        if (kind == 2) storage_audit_append(u.username, ip, "auth.recovery_code_used", u.username, "", 200);
    }

    /* A known browser says nothing about those who are locked out. */
    known[0] ? known_clear(known) : bf_clear_pair(ip, username);
    if (device_out) device_new(&u, device_out);
    return open_session(&u, ip, out_session);
}

/* ---- one's own account ---- */

static int confirm_password(const StorageWebSession *s, const char *password, StorageWebUser *u,
                            char *err, size_t err_sz) {
    int wait = 0;
    char known[40], key[65];
    if (sha256_hex(s->sid, key) != 0) return say(err, err_sz, "The password could not be checked");
    snprintf(known, sizeof(known), "ses|%.32s", key);
    int rc = check_password(s->username, password, s->client_ip, known, u, &wait);
    if (rc == -2) snprintf(err, err_sz, "Too many failed attempts. Try again in %d s", wait);
    else if (rc != 0) snprintf(err, err_sz, "The current password is not right");
    else known_clear(known);
    return rc;
}

int web_auth_change_password(const StorageWebSession *s, const char *current, const char *wanted,
                             char *err, size_t err_sz) {
    StorageWebUser u;
    char salt[65], hash[65];
    int rc = confirm_password(s, current, &u, err, err_sz);
    if (rc != 0) return rc;
    const char *weak = password_problem(s->username, wanted);
    if (!weak && strcmp(current, wanted) == 0) weak = "This is the password you already have";
    if (weak) return say(err, err_sz, weak);
    if (new_hash(wanted, salt, hash) != 0 || storage_web_user_update_password(s->username, salt, hash) != 0)
        return say(err, err_sz, "The password could not be saved");
    sessions_end_others(s);
    return 0;
}

int web_auth_totp_enable(const StorageWebSession *s, const char *password, const char *secret, const char *code,
                         char recovery[WEB_RECOVERY_CODES][WEB_RECOVERY_LEN + 1], char *err, size_t err_sz) {
    StorageWebUser u;
    char hashes[WEB_RECOVERY_CODES][65];
    int rc = confirm_password(s, password, &u, err, err_sz);
    if (rc != 0) return rc;
    char clean_code[16] = "";
    int cn = 0;
    for (const char *p = code ? code : ""; *p && cn < 15; p++) {
        if (isdigit((unsigned char)*p)) clean_code[cn++] = *p;
    }
    clean_code[cn] = '\0';
    long long step = (cn == 6) ? totp_match(secret, clean_code) : 0;
    if (step == 0)
        return say(err, err_sz, "The code does not match. Check that the clocks of the phone and of this machine are right");
#ifdef HAVE_OPENSSL
    for (int i = 0; i < WEB_RECOVERY_CODES; i++) {
        unsigned char rnd[WEB_RECOVERY_LEN];
        char plain[WEB_RECOVERY_LEN];
        if (RAND_bytes(rnd, sizeof(rnd)) != 1) return say(err, err_sz, "No random numbers");
        for (int k = 0, n = 0; k < WEB_RECOVERY_LEN; k++) {
            recovery[i][k] = k == 5 ? '-' : k_code_abc[rnd[k] & 31];
            if (k != 5) plain[n++] = recovery[i][k];
        }
        recovery[i][WEB_RECOVERY_LEN] = plain[WEB_RECOVERY_LEN - 1] = '\0';
        if (sha256_hex(plain, hashes[i]) != 0) return say(err, err_sz, "No random numbers");
    }
#endif
    if (storage_web_totp_set(s->username, secret, (const char (*)[65])hashes, WEB_RECOVERY_CODES) != 0)
        return say(err, err_sz, "Two-step sign-in could not be saved");
    storage_web_totp_use(s->username, step);
    sessions_end_others(s);
    return 0;
}

int web_auth_totp_disable(const StorageWebSession *s, const char *password, char *err, size_t err_sz) {
    StorageWebUser u;
    int rc = confirm_password(s, password, &u, err, err_sz);
    if (rc != 0) return rc;
    if (storage_web_totp_set(s->username, "", NULL, 0) != 0)
        return say(err, err_sz, "The change could not be saved");
    sessions_end_others(s);
    return 0;
}

/* ---- somebody else's account ---- */

int web_auth_update_user(const StorageWebSession *by, const char *username, const char *role,
                         const char *password, int totp_off, char *err, size_t err_sz) {
    StorageWebUser u;
    char salt[65], hash[65];
    if (storage_web_user_get(username, &u) != 0) return say(err, err_sz, "There is no such user");
    if (strcmp(by->username, u.username) == 0) return say(err, err_sz, "Change your own account under My account");
    if (role && strcmp(role, "admin") != 0 && strcmp(role, "analyst") != 0)
        return say(err, err_sz, "Role must be 'admin' or 'analyst'");
    const char *weak = password ? password_problem(username, password) : NULL;
    if (weak) return say(err, err_sz, weak);
    if (role && strcmp(role, u.role) != 0 && !storage_web_user_set_role(username, role))
        return say(err, err_sz, "The last administrator must stay one");
    if (password && (new_hash(password, salt, hash) != 0 || storage_web_user_update_password(username, salt, hash) != 0))
        return say(err, err_sz, "The password could not be saved");
    if (totp_off && storage_web_totp_set(username, "", NULL, 0) != 0)
        return say(err, err_sz, "The change could not be saved");
    storage_web_session_delete_user(username);
    return 0;
}

int web_auth_delete_user(const StorageWebSession *by, const char *username, char *err, size_t err_sz) {
    if (username && strcmp(by->username, username) == 0) return say(err, err_sz, "You cannot delete your own account");
    return storage_web_user_delete(username) ? 0 : say(err, err_sz, "There is no such user, or it is the last administrator");
}

#define WEB_AUTH_SESSION_ABS_MAX_SEC (7 * 86400)

static int web_auth_verify_session_impl(const char *sid, StorageWebSession *out_session, int allow_slide) {
    if (!sid || strlen(sid) < 32) return -1;
    StorageWebSession s;
    char key[65];
    if (sha256_hex(sid, key) != 0 || storage_web_session_get(key, &s) != 0) return -1;
    snprintf(s.sid, sizeof(s.sid), "%s", sid);
    time_t now = time(NULL);
    if (s.expires_at < now || (s.created_at > 0 && now - s.created_at > WEB_AUTH_SESSION_ABS_MAX_SEC)) {
        storage_web_session_delete(key);
        return -1;
    }
    /* Sliding TTL refresh only on active user HTTP requests, capped by absolute max lifetime */
    if (allow_slide && s.expires_at - now < (WEB_AUTH_SESSION_TTL_SEC - 3600)) {
        time_t next_exp = now + WEB_AUTH_SESSION_TTL_SEC;
        if (s.created_at > 0 && next_exp > s.created_at + WEB_AUTH_SESSION_ABS_MAX_SEC)
            next_exp = s.created_at + WEB_AUTH_SESSION_ABS_MAX_SEC;
        s.expires_at = next_exp;
        storage_web_session_touch(key, s.expires_at);
    }
    if (out_session) *out_session = s;
    return 0;
}

int web_auth_verify_session(const char *sid, StorageWebSession *out_session) {
    return web_auth_verify_session_impl(sid, out_session, 1);
}

int web_auth_verify_session_readonly(const char *sid, StorageWebSession *out_session) {
    return web_auth_verify_session_impl(sid, out_session, 0);
}

void web_auth_logout(const char *sid, const char *client_ip) {
    if (!sid || !sid[0]) return;
    StorageWebSession s;
    char key[65];
    if (sha256_hex(sid, key) != 0) return;
    if (storage_web_session_get(key, &s) == 0) {
        storage_audit_append(s.username, client_ip ? client_ip : "", "auth.logout", s.username, "", 200);
    }
    storage_web_session_delete(key);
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
