/*
 * test_phase5_fixes.c — Regression tests for Phase 5 fixes:
 *   1. TOTP brute-force table immunity to login-IP flood eviction (>128 IPs)
 *   2. web_auth_totp_enable() space/hyphen stripping
 *   3. setup_code_forget() static buffer zeroing across config re-init
 *   4. ash_settings_set() 512 capacity + error return when full
 *   5. https_client GET omits Content-Length: 0 and follows 302 redirect
 */
#include "app_config.h"
#include "https_client.h"
#include "platform.h"
#include "storage.h"
#include "web_auth.h"
#include "web_tls.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

static void test_totp_and_setup_code_fixes(void) {
    char dir1[] = "/tmp/ashwire_p5_auth1_XXXXXX";
    char dir2[] = "/tmp/ashwire_p5_auth2_XXXXXX";
    assert(mkdtemp(dir1) != NULL);
    assert(mkdtemp(dir2) != NULL);

    ash_set_config_dir(dir1);
    ash_set_data_dir(dir1);
    assert(storage_init() == 0);
    web_auth_init();

    /* 1. Setup code generation & zeroing on first_admin completion */
    char code1[WEB_SETUP_CODE_LEN + 1] = "";
    web_auth_setup_code(code1);
    assert(strlen(code1) == WEB_SETUP_CODE_LEN);

    char err[160] = "";
    const char *pw = "correct-horse-battery-staple-42";
    assert(web_auth_first_admin(code1, "admin", pw, err, sizeof(err)) == 0);

    char after[WEB_SETUP_CODE_LEN + 1] = "stale";
    web_auth_setup_code(after);
    assert(after[0] == '\0');

    /* 2. web_auth_totp_enable() strips spaces and hyphens from code */
    StorageWebSession sess;
    int retry = 0;
    assert(web_auth_login("admin", pw, "10.0.0.1", &sess, &retry) == 0);

    char secret[WEB_TOTP_SECRET_LEN + 1] = "";
    assert(web_auth_totp_new(secret) == 0);
    char raw_code[7] = "";
    long long step = (long long)time(NULL) / 30;
    assert(web_auth_totp_code(secret, step, raw_code) == 0);

    char spaced_code[16];
    snprintf(spaced_code, sizeof(spaced_code), "%.3s-%.3s ", raw_code, raw_code + 3);
    char rec[WEB_RECOVERY_CODES][WEB_RECOVERY_LEN + 1];
    assert(web_auth_totp_enable(&sess, pw, secret, spaced_code, rec, err, sizeof(err)) == 0);

    /* 3. TOTP brute-force lockout must survive >128 distinct-IP login floods */
    for (int i = 0; i < 5; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "192.0.2.%d", i + 1);
        int rc = web_auth_login_code("admin", pw, "000000", ip, &sess, &retry);
        assert(rc == -4);
    }
    /* Confirm TOTP is locked from a fresh IP */
    retry = 0;
    assert(web_auth_login_code("admin", pw, "000000", "198.51.100.1", &sess, &retry) == -2);
    assert(retry > 0);

    /* Flood 150 distinct IPs (> BF_SLOTS=128) through normal password failures */
    for (int i = 0; i < 150; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "10.99.%d.%d", i / 250, (i % 250) + 1);
        int rc = web_auth_login("nonexistent_user", "wrong-password-123456", ip, &sess, &retry);
        assert(rc == -1);
    }

    /* TOTP lockout MUST STILL HOLD (not evicted from g_bf[128]!) */
    retry = 0;
    int rc_after_flood = web_auth_login_code("admin", pw, "000000", "198.51.100.2", &sess, &retry);
    assert(rc_after_flood == -2);
    assert(retry > 0);

    storage_cleanup();

    /* Switch to fresh dir2: setup_code must NOT return stale code1 from static memory */
    ash_set_config_dir(dir2);
    ash_set_data_dir(dir2);
    assert(storage_init() == 0);
    char code2[WEB_SETUP_CODE_LEN + 1] = "";
    web_auth_setup_code(code2);
    assert(strlen(code2) == WEB_SETUP_CODE_LEN);
    assert(strcmp(code1, code2) != 0);
    storage_cleanup();

    printf("[PASS] test_totp_and_setup_code_fixes\n");
}

static void test_settings_capacity_512(void) {
    char dir[] = "/tmp/ashwire_p5_cfg_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    ash_set_config_dir(dir);
    ash_config_init();

    char key[64], val[64];
    for (int i = 0; i < 512; i++) {
        snprintf(key, sizeof(key), "p5_key_%03d", i);
        snprintf(val, sizeof(val), "val_%03d", i);
        assert(ash_settings_set(key, val) == 0);
    }
    /* Updating an existing key still succeeds */
    assert(ash_settings_set("p5_key_000", "updated") == 0);
    char out[64] = "";
    assert(ash_settings_get("p5_key_000", out, sizeof(out)) == 0);
    assert(strcmp(out, "updated") == 0);

    /* Adding a 513th distinct key fails explicitly with -1 (no silent drop) */
    assert(ash_settings_set("p5_key_overflow", "nope") == -1);

    printf("[PASS] test_settings_capacity_512\n");
}

#ifdef HAVE_OPENSSL
typedef struct {
    int        listen_fd;
    char       pem_path[512];
    int        saw_step1_no_cl;
    int        saw_step2;
} MockTlsServer;

static void *mock_tls_thread(void *arg) {
    MockTlsServer *srv = (MockTlsServer *)arg;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx != NULL);
    assert(SSL_CTX_use_certificate_chain_file(ctx, srv->pem_path) == 1);
    assert(SSL_CTX_use_PrivateKey_file(ctx, srv->pem_path, SSL_FILETYPE_PEM) == 1);

    for (int req = 0; req < 2; req++) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            char buf[2048];
            int n = SSL_read(ssl, buf, (int)sizeof(buf) - 1);
            if (n > 0) {
                buf[n] = '\0';
                if (strstr(buf, "GET /step1 ")) {
                    if (strstr(buf, "Content-Length:") == NULL &&
                        strstr(buf, "content-length:") == NULL) {
                        srv->saw_step1_no_cl = 1;
                    }
                    const char *r1 =
                        "HTTP/1.1 302 Found\r\n"
                        "Location: /step2\r\n"
                        "Content-Length: 0\r\n"
                        "Connection: close\r\n\r\n";
                    SSL_write(ssl, r1, (int)strlen(r1));
                } else if (strstr(buf, "GET /step2 ")) {
                    srv->saw_step2 = 1;
                    const char *r2 =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: 11\r\n"
                        "Connection: close\r\n\r\n"
                        "{\"ok\":true}";
                    SSL_write(ssl, r2, (int)strlen(r2));
                }
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(cfd);
    }
    SSL_CTX_free(ctx);
    return NULL;
}

static void test_https_client_get_and_redirect(void) {
    char dir[] = "/tmp/ashwire_p5_tls_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    ash_set_config_dir(dir);

    WebTlsInfo ti;
    assert(web_tls_ensure("127.0.0.1", &ti) == 0);
    assert(ti.server_pem_path[0] != '\0');
    assert(ti.key_pin[0] != '\0');

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t sl = sizeof(sa);
    assert(getsockname(lfd, (struct sockaddr *)&sa, &sl) == 0);
    int port = ntohs(sa.sin_port);

    MockTlsServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    snprintf(srv.pem_path, sizeof(srv.pem_path), "%s", ti.server_pem_path);

    pthread_t thr;
    assert(pthread_create(&thr, NULL, mock_tls_thread, &srv) == 0);

    char url[128];
    snprintf(url, sizeof(url), "https://127.0.0.1:%d/step1", port);
    HttpsRequest rq;
    memset(&rq, 0, sizeof(rq));
    rq.method = "GET";
    rq.url = url;
    rq.pin = ti.key_pin;

    char *reply = NULL;
    char err[160] = "";
    int status = https_send(&rq, &reply, err, sizeof(err));
    pthread_join(thr, NULL);
    close(lfd);

    assert(status == 200);
    assert(reply != NULL && strcmp(reply, "{\"ok\":true}") == 0);
    assert(srv.saw_step1_no_cl == 1);
    assert(srv.saw_step2 == 1);
    free(reply);

    printf("[PASS] test_https_client_get_and_redirect\n");
}
#endif

int main(void) {
    assert(platform_init() == 0);
    test_totp_and_setup_code_fixes();
    test_settings_capacity_512();
#ifdef HAVE_OPENSSL
    test_https_client_get_and_redirect();
#endif
    platform_cleanup();
    printf("ALL PHASE 5 REGRESSION TESTS PASSED!\n");
    return 0;
}
