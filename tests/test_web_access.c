/*
 * test_web_access.c — What a stolen database and a stranger on the network can do to the console.
 *   1) old password hashes get 600,000 rounds at the next sign-in
 *   2) the database keeps hashes of the sessions, not the sessions
 *   3) guessing from many addresses locks out strangers, not the browser of the administrator
 *   4) the list of networks that may open the console
 */
#include "app_config.h"
#include "platform.h"
#include "storage.h"
#include "web_auth.h"
#include "web_server.h"

#include <assert.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PASS "four words in a row"

static void test_rounds(void) {
    const char *salt = "000102030405060708090a0b0c0d0e0f";
    unsigned char raw[16], dk[32];
    char hash[65];
    for (int i = 0; i < 16; i++) raw[i] = (unsigned char)i;
    assert(PKCS5_PBKDF2_HMAC(PASS, (int)strlen(PASS), raw, 16, 210000, EVP_sha256(), 32, dk) == 1);
    for (int i = 0; i < 32; i++) sprintf(hash + 2 * i, "%02x", dk[i]);
    assert(storage_web_user_create("veteran", "admin", salt, hash) == 0);      /* as an older version stored it */

    StorageWebUser u;
    StorageWebSession s;
    int wait = 0;
    assert(web_auth_login("veteran", "not this one here", "192.168.50.9", &s, &wait) == -1);
    assert(storage_web_user_get("veteran", &u) == 0 && !strcmp(u.pass_hash, hash));      /* a wrong one changes nothing */
    assert(web_auth_login("veteran", PASS, "192.168.50.9", &s, &wait) == 0);
    assert(storage_web_user_get("veteran", &u) == 0 && !strncmp(u.pass_salt, "600000:", 7) && strcmp(u.pass_hash, hash) && strlen(u.pass_hash) == 64);
    assert(web_auth_login("veteran", PASS, "192.168.50.9", &s, &wait) == 0);
    assert(web_auth_login("veteran", "not this one here", "192.168.50.9", &s, &wait) == -1);
    printf("  [OK] 1. old hashes are renewed at the sign-in\n");
}

static void test_sessions(void) {
    StorageWebSession s, t;
    int wait = 0;
    assert(web_auth_login("veteran", PASS, "192.168.50.9", &s, &wait) == 0);
    assert(storage_web_session_get(s.sid, &t) != 0);                 /* the cookie is not in the database */
    assert(web_auth_verify_session(s.sid, &t) == 0 && !strcmp(t.sid, s.sid) && !strcmp(t.username, "veteran"));
    StorageWebSession other, kept;
    assert(web_auth_login("veteran", PASS, "192.168.50.10", &other, &wait) == 0);
    char err[200];
    assert(web_auth_change_password(&s, PASS, "five other words in a row", err, sizeof(err)) == 0);
    assert(web_auth_verify_session(s.sid, &kept) == 0);              /* the one who changed it stays */
    assert(web_auth_verify_session(other.sid, &kept) != 0);
    web_auth_logout(s.sid, "192.168.50.9");
    assert(web_auth_verify_session(s.sid, &kept) != 0);
    printf("  [OK] 2. the database keeps hashes of the sessions only\n");
}

static void test_strangers(void) {
    char err[200], dev[WEB_DEVICE_LEN + 1], dev2[WEB_DEVICE_LEN + 1], none[WEB_DEVICE_LEN + 1];
    StorageWebSession s;
    int wait = 0;
    assert(web_auth_create_user("boss", PASS, "admin", err, sizeof(err)) == 0);
    assert(web_auth_create_user("clerk", PASS, "analyst", err, sizeof(err)) == 0);
    assert(web_auth_login_device("boss", PASS, NULL, "192.168.50.20", NULL, &s, &wait, dev) == 0 && strlen(dev) == WEB_DEVICE_LEN);
    for (int i = 0; i < 15; i++) {
        char ip[20];
        snprintf(ip, sizeof(ip), "10.9.%d.7", i);
        assert(web_auth_login("boss", "a wrong password", ip, &s, &wait) == -1);
    }
    assert(web_auth_login("boss", PASS, "10.10.0.1", &s, &wait) == -2 && wait > 0);
    assert(web_auth_login_device("boss", PASS, NULL, "192.168.50.20", "", &s, &wait, none) == -2 && !none[0]);
    assert(web_auth_login_device("boss", PASS, NULL, "192.168.50.20", dev, &s, &wait, dev2) == 0);      /* gets in */
    assert(web_auth_login("boss", PASS, "10.10.0.1", &s, &wait) == -2);                                 /* the others stay out */

    /* The cookie is bound to the account, cannot be made up, and has a limit of its own. */
    dev[40] = dev[40] == 'a' ? 'b' : 'a';
    assert(web_auth_login_device("boss", PASS, NULL, "10.10.0.2", dev, &s, &wait, none) == -2);
    for (int i = 0; i < 5; i++) assert(web_auth_login_device("boss", "a wrong password", NULL, "10.10.0.3", dev2, &s, &wait, none) == -1);
    assert(web_auth_login_device("boss", PASS, NULL, "10.10.0.3", dev2, &s, &wait, none) == -2);
    for (int i = 0; i < 5; i++) assert(web_auth_login_device("clerk", "a wrong password", NULL, "10.11.0.1", dev2, &s, &wait, none) == -1);
    assert(web_auth_login_device("clerk", PASS, NULL, "10.11.0.1", dev2, &s, &wait, none) == -2);

    /* One IPv6 network is one place, however many addresses it has. */
    for (int i = 0; i < 5; i++) {
        char ip[40];
        snprintf(ip, sizeof(ip), "2001:db8:1:2::%x", i + 1);
        assert(web_auth_login("nobody", "a wrong password", ip, &s, &wait) == -1);
    }
    assert(web_auth_login("nobody", "a wrong password", "2001:db8:1:2:ffff::9", &s, &wait) == -2);
    assert(web_auth_login("nobody", "a wrong password", "2001:db8:1:3::9", &s, &wait) == -1);
    printf("  [OK] 3. strangers cannot lock out a browser that is known\n");
}

static void test_networks(void) {
    char err[200];
#define MAY(list, ip) (web_access_check(list, ip, err, sizeof(err)) == 0)
    assert(MAY("", "203.0.113.5"));
    assert(MAY("192.168.10.0/24", "192.168.10.77") && MAY("192.168.10.0/24", "::ffff:192.168.10.77"));
    assert(!MAY("192.168.10.0/24", "192.168.11.1") && strstr(err, "lock yourself out"));
    assert(MAY("192.168.10.0/24", "127.0.0.1") && MAY("192.168.10.0/24", "::1"));
    assert(MAY("10.0.0.0/8; 192.168.10.5\n2001:db8:10::/60", "2001:db8:10:f::1") && !MAY("2001:db8:10::/60", "2001:db8:10:10::1"));
    assert(MAY("172.16.0.0/12", "172.31.255.255") && !MAY("172.16.0.0/12", "172.32.0.0") && !MAY("192.168.10.5", "192.168.10.6"));
    const char *bad[] = {"192.168.10.0/33", "192.168.10.0/", "192.168.10.0/x", "192.168.10", "office", "0.0.0.0/0", "::/0", "1.2.3.4/8/8"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) assert(!MAY(bad[i], "127.0.0.1") && strstr(err, "no address"));
    char longer[400];
    memset(longer, ' ', sizeof(longer));
    longer[sizeof(longer) - 1] = 0;
    assert(!MAY(longer, "127.0.0.1"));
    printf("  [OK] 4. only the networks in the list open the console\n");
}

int main(void) {
    char dir[] = "/tmp/ashwire-access-XXXXXX", cmd[80], db[80];
    assert(mkdtemp(dir));
    ash_set_config_dir(dir);
    ash_set_data_dir(dir);
    platform_init();
    printf("=== test_web_access ===\n");
    snprintf(db, sizeof(db), "%s/t.db", dir);
    assert(storage_init_path(db) == 0);
    web_auth_init();
    test_rounds();
    test_sessions();
    test_strangers();
    test_networks();
    storage_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) return 1;
    printf("=== test_web_access: all passed ===\n");
    return 0;
}
