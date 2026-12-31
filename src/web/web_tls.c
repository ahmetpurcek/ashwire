/*
 * web_tls.c — Automatic Local Root CA + SAN Server Certificate Lifecycle (OpenSSL 3)
 */
#include "web_tls.h"
#include "app_config.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

static WebTlsInfo       g_tls_info;
static platform_mutex_t g_tls_lock;
static int              g_tls_lock_init = 0;

static void tls_lock_ensure(void) {
    if (!g_tls_lock_init) {
        platform_mutex_init(&g_tls_lock);
        g_tls_lock_init = 1;
    }
}

#ifdef HAVE_OPENSSL
static int add_ext(X509 *cert, X509 *issuer, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)val);
    if (!ex) return -1;
    int rc = X509_add_ext(cert, ex, -1) == 1 ? 0 : -1;
    X509_EXTENSION_free(ex);
    return rc;
}

static EVP_PKEY *gen_ec_key(void) {
    return EVP_EC_gen("P-256");
}

static void compute_cert_fp(X509 *cert, char out[65]) {
    out[0] = '\0';
    unsigned char md[SHA256_DIGEST_LENGTH];
    unsigned int mdlen = 0;
    if (X509_digest(cert, EVP_sha256(), md, &mdlen) == 1 && mdlen == 32) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            out[i * 2]     = hx[md[i] >> 4];
            out[i * 2 + 1] = hx[md[i] & 0x0F];
        }
        out[64] = '\0';
    }
    unsigned char *der = NULL, b64[48];
    int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    if (n > 0 && EVP_Digest(der, (size_t)n, md, &mdlen, EVP_sha256(), NULL) == 1 && EVP_EncodeBlock(b64, md, 32) == 44)
        snprintf(g_tls_info.key_pin, sizeof(g_tls_info.key_pin), "sha256//%s", (char *)b64);
    OPENSSL_free(der);
}

static int random_serial(X509 *cert) {
    unsigned char buf[16];
    if (RAND_bytes(buf, sizeof(buf)) != 1) return -1;
    buf[0] &= 0x7F; /* positive */
    BIGNUM *bn = BN_bin2bn(buf, sizeof(buf), NULL);
    if (!bn) return -1;
    ASN1_INTEGER *ai = BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(cert));
    BN_free(bn);
    return ai ? 0 : -1;
}

static int load_or_create_ca(const char *ca_crt_path, const char *ca_key_path,
                             X509 **ca_cert_out, EVP_PKEY **ca_key_out) {
    FILE *fc = fopen(ca_crt_path, "r");
    FILE *fk = fopen(ca_key_path, "r");
    if (fc && fk) {
        X509 *c = PEM_read_X509(fc, NULL, NULL, NULL);
        EVP_PKEY *k = PEM_read_PrivateKey(fk, NULL, NULL, NULL);
        fclose(fc);
        fclose(fk);
        if (c && k) {
            *ca_cert_out = c;
            *ca_key_out = k;
            return 0;
        }
        if (c) X509_free(c);
        if (k) EVP_PKEY_free(k);
    } else {
        if (fc) fclose(fc);
        if (fk) fclose(fk);
    }

    EVP_PKEY *key = gen_ec_key();
    if (!key) return -1;
    X509 *cert = X509_new();
    if (!cert) { EVP_PKEY_free(key); return -1; }

    X509_set_version(cert, 2);
    random_serial(cert);
    X509_gmtime_adj(X509_getm_notBefore(cert), -300);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3650L * 24 * 3600);
    X509_set_pubkey(cert, key);

    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (const unsigned char *)"Ashwire Security", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"Ashwire Local Root CA", -1, -1, 0);
    X509_set_issuer_name(cert, name);

    add_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign");
    add_ext(cert, cert, NID_subject_key_identifier, "hash");

    if (X509_sign(cert, key, EVP_sha256()) <= 0) {
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }

    FILE *wc = fopen(ca_crt_path, "w");
    FILE *wk = ash_fopen_private(ca_key_path, "w");
    if (!wc || !wk) {
        if (wc) fclose(wc);
        if (wk) fclose(wk);
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }
    PEM_write_X509(wc, cert);
    PEM_write_PrivateKey(wk, key, NULL, NULL, 0, NULL, NULL);
    fclose(wc);
    fclose(wk);
    chmod(ca_crt_path, 0644);
    chmod(ca_key_path, 0600);

    *ca_cert_out = cert;
    *ca_key_out = key;
    return 0;
}

static int write_leaf_bundle(const char *server_pem_path, X509 *ca_cert, EVP_PKEY *ca_key,
                             const char *lan_ip, char fp_out[65]) {
    /* A new address or date needs a new certificate, not a new key: other sites
     * and running installers recognise this machine by its key. */
    EVP_PKEY *key = NULL;
    FILE *old = fopen(server_pem_path, "r");
    if (old) {
        key = PEM_read_PrivateKey(old, NULL, NULL, NULL);
        fclose(old);
    }
    if (!key) key = gen_ec_key();
    if (!key) return -1;
    X509 *cert = X509_new();
    if (!cert) { EVP_PKEY_free(key); return -1; }

    X509_set_version(cert, 2);
    random_serial(cert);
    X509_gmtime_adj(X509_getm_notBefore(cert), -300);
    X509_gmtime_adj(X509_getm_notAfter(cert), 825L * 24 * 3600);
    X509_set_pubkey(cert, key);

    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (const unsigned char *)"Ashwire Security", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)(lan_ip && lan_ip[0] ? lan_ip : "localhost"),
                               -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(ca_cert));

    char san[512];
    size_t pos = (size_t)snprintf(san, sizeof(san), "DNS:localhost,IP:127.0.0.1");
    if (lan_ip && lan_ip[0] && strcmp(lan_ip, "127.0.0.1") != 0 && pos < sizeof(san)) {
        pos += (size_t)snprintf(san + pos, sizeof(san) - pos, ",IP:%s", lan_ip);
    }
    PlatformIface ifaces[16];
    int nif = platform_list_interfaces(ifaces, 16);
    for (int i = 0; i < nif && pos + 24 < sizeof(san); i++) {
        if (!ifaces[i].ip[0] || strcmp(ifaces[i].ip, "127.0.0.1") == 0) continue;
        if (lan_ip && strcmp(ifaces[i].ip, lan_ip) == 0) continue;
        if (strstr(san, ifaces[i].ip) != NULL) continue;
        pos += (size_t)snprintf(san + pos, sizeof(san) - pos, ",IP:%s", ifaces[i].ip);
    }

    add_ext(cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
    add_ext(cert, ca_cert, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    add_ext(cert, ca_cert, NID_ext_key_usage, "serverAuth");
    add_ext(cert, ca_cert, NID_subject_alt_name, san);
    add_ext(cert, ca_cert, NID_authority_key_identifier, "keyid:always");

    if (X509_sign(cert, ca_key, EVP_sha256()) <= 0) {
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }

    compute_cert_fp(cert, fp_out);

    FILE *f = ash_fopen_private(server_pem_path, "w");
    if (!f) {
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }
    PEM_write_X509(f, cert);
    PEM_write_X509(f, ca_cert);
    PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    chmod(server_pem_path, 0600);

    X509_free(cert);
    EVP_PKEY_free(key);
    return 0;
}

static int file_exists_readable(const char *p) {
    struct stat st;
    return p && p[0] && stat(p, &st) == 0 && S_ISREG(st.st_mode) && access(p, R_OK) == 0;
}
#endif

int web_tls_ensure(const char *lan_ip, WebTlsInfo *out_info) {
    tls_lock_ensure();
#ifndef HAVE_OPENSSL
    (void)lan_ip; (void)out_info;
    return -1;
#else
    platform_mutex_lock(&g_tls_lock);
    memset(&g_tls_info, 0, sizeof(g_tls_info));

    char certs_dir[448];
    if (ash_data_path("certs", certs_dir, sizeof(certs_dir)) != 0)
        snprintf(certs_dir, sizeof(certs_dir), "/tmp/ashwire/certs");
    ash_ensure_dir(certs_dir, 0700);

    char ca_crt[512], ca_key[512], srv_pem[512], ip_tag[512];
    snprintf(ca_crt, sizeof(ca_crt), "%s/ca.crt", certs_dir);
    snprintf(ca_key, sizeof(ca_key), "%s/ca.key", certs_dir);
    snprintf(srv_pem, sizeof(srv_pem), "%s/server.pem", certs_dir);
    snprintf(ip_tag, sizeof(ip_tag), "%s/server.san", certs_dir);

    /* Check custom user-installed TLS cert/key in <config_dir>/tls.{crt,key} */
    char custom_crt[512], custom_key[512], custom_pem[512];
    if (ash_config_path("tls.crt", custom_crt, sizeof(custom_crt)) == 0 &&
        ash_config_path("tls.key", custom_key, sizeof(custom_key)) == 0 &&
        file_exists_readable(custom_crt) && file_exists_readable(custom_key)) {
        snprintf(custom_pem, sizeof(custom_pem), "%s/custom_bundle.pem", certs_dir);
        FILE *fc = fopen(custom_crt, "r");
        FILE *fk = fopen(custom_key, "r");
        X509 *xc = fc ? PEM_read_X509(fc, NULL, NULL, NULL) : NULL;
        EVP_PKEY *xk = fk ? PEM_read_PrivateKey(fk, NULL, NULL, NULL) : NULL;
        if (fc) fclose(fc);
        if (fk) fclose(fk);
        if (xc && xk && X509_check_private_key(xc, xk) == 1) {
            FILE *out = ash_fopen_private(custom_pem, "w");
            if (out) {
                FILE *rc = fopen(custom_crt, "r");
                FILE *rk = fopen(custom_key, "r");
                char buf[4096];
                size_t n;
                if (rc) { while ((n = fread(buf, 1, sizeof(buf), rc)) > 0) fwrite(buf, 1, n, out); fclose(rc); }
                fprintf(out, "\n");
                if (rk) { while ((n = fread(buf, 1, sizeof(buf), rk)) > 0) fwrite(buf, 1, n, out); fclose(rk); }
                fclose(out);
                chmod(custom_pem, 0600);
                compute_cert_fp(xc, g_tls_info.sha256_fp);
                g_tls_info.ready = 1;
                g_tls_info.is_custom = 1;
                snprintf(g_tls_info.ca_cert_path, sizeof(g_tls_info.ca_cert_path), "%s", custom_crt);
                snprintf(g_tls_info.server_pem_path, sizeof(g_tls_info.server_pem_path), "%s", custom_pem);
                snprintf(g_tls_info.lan_ip, sizeof(g_tls_info.lan_ip), "%s", lan_ip ? lan_ip : "");
                X509_free(xc);
                EVP_PKEY_free(xk);
                if (out_info) *out_info = g_tls_info;
                platform_mutex_unlock(&g_tls_lock);
                return 0;
            }
        }
        if (xc) X509_free(xc);
        if (xk) EVP_PKEY_free(xk);
    }

    X509 *ca_cert = NULL;
    EVP_PKEY *ca_key_p = NULL;
    if (load_or_create_ca(ca_crt, ca_key, &ca_cert, &ca_key_p) != 0) {
        platform_mutex_unlock(&g_tls_lock);
        return -1;
    }

    int need_leaf = !file_exists_readable(srv_pem);
    const char *want_ip = (lan_ip && lan_ip[0]) ? lan_ip : "127.0.0.1";
    if (!need_leaf) {
        char saved_ip[64] = "";
        FILE *ft = fopen(ip_tag, "r");
        if (ft) {
            if (fgets(saved_ip, sizeof(saved_ip), ft)) {
                char *nl = strpbrk(saved_ip, "\r\n");
                if (nl) *nl = '\0';
            }
            fclose(ft);
        }
        if (strcmp(saved_ip, want_ip) != 0) need_leaf = 1;
        FILE *fs = fopen(srv_pem, "r");
        X509 *lc = fs ? PEM_read_X509(fs, NULL, NULL, NULL) : NULL;
        time_t soon = time(NULL) + 30L * 24 * 3600;
        if (!lc || X509_cmp_time(X509_get0_notAfter(lc), &soon) < 0) need_leaf = 1;     /* runs out within a month */
        X509_free(lc);
        if (fs) fclose(fs);
    }

    if (need_leaf) {
        if (write_leaf_bundle(srv_pem, ca_cert, ca_key_p, want_ip, g_tls_info.sha256_fp) != 0) {
            X509_free(ca_cert);
            EVP_PKEY_free(ca_key_p);
            platform_mutex_unlock(&g_tls_lock);
            return -1;
        }
        FILE *ft = fopen(ip_tag, "w");
        if (ft) { fprintf(ft, "%s\n", want_ip); fclose(ft); }
    } else {
        FILE *fs = fopen(srv_pem, "r");
        if (fs) {
            X509 *lc = PEM_read_X509(fs, NULL, NULL, NULL);
            fclose(fs);
            if (lc) {
                compute_cert_fp(lc, g_tls_info.sha256_fp);
                X509_free(lc);
            }
        }
    }

    X509_free(ca_cert);
    EVP_PKEY_free(ca_key_p);

    g_tls_info.ready = 1;
    g_tls_info.is_custom = 0;
    snprintf(g_tls_info.ca_cert_path, sizeof(g_tls_info.ca_cert_path), "%s", ca_crt);
    snprintf(g_tls_info.server_pem_path, sizeof(g_tls_info.server_pem_path), "%s", srv_pem);
    snprintf(g_tls_info.lan_ip, sizeof(g_tls_info.lan_ip), "%s", want_ip);

    if (out_info) *out_info = g_tls_info;
    platform_mutex_unlock(&g_tls_lock);
    return 0;
#endif
}

int web_tls_install_custom(const char *cert_pem, size_t cert_len,
                           const char *key_pem, size_t key_len,
                           char *err_out, size_t err_sz) {
    if (err_out && err_sz) err_out[0] = '\0';
#ifndef HAVE_OPENSSL
    (void)cert_pem; (void)cert_len; (void)key_pem; (void)key_len;
    if (err_out && err_sz) snprintf(err_out, err_sz, "OpenSSL not enabled");
    return -1;
#else
    if (!cert_pem || cert_len == 0 || !key_pem || key_len == 0 ||
        cert_len > 256 * 1024 || key_len > 256 * 1024) {
        if (err_out && err_sz) snprintf(err_out, err_sz, "Invalid certificate or key size");
        return -1;
    }

    BIO *bc = BIO_new_mem_buf(cert_pem, (int)cert_len);
    BIO *bk = BIO_new_mem_buf(key_pem, (int)key_len);
    X509 *xc = bc ? PEM_read_bio_X509(bc, NULL, NULL, NULL) : NULL;
    EVP_PKEY *xk = bk ? PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL) : NULL;
    if (bc) BIO_free(bc);
    if (bk) BIO_free(bk);

    if (!xc || !xk) {
        if (xc) X509_free(xc);
        if (xk) EVP_PKEY_free(xk);
        if (err_out && err_sz) snprintf(err_out, err_sz, "Failed to parse PEM certificate or private key");
        return -1;
    }
    if (X509_check_private_key(xc, xk) != 1) {
        X509_free(xc);
        EVP_PKEY_free(xk);
        if (err_out && err_sz) snprintf(err_out, err_sz, "Private key does not match certificate");
        return -1;
    }
    X509_free(xc);
    EVP_PKEY_free(xk);

    char cfg_dir[448], crt_path[512], key_path[512];
    if (ash_config_dir(cfg_dir, sizeof(cfg_dir)) != 0) return -1;
    ash_ensure_dir(cfg_dir, 0700);
    snprintf(crt_path, sizeof(crt_path), "%s/tls.crt", cfg_dir);
    snprintf(key_path, sizeof(key_path), "%s/tls.key", cfg_dir);

    FILE *fc = fopen(crt_path, "wb");
    FILE *fk = ash_fopen_private(key_path, "wb");
    if (!fc || !fk) {
        if (fc) fclose(fc);
        if (fk) fclose(fk);
        if (err_out && err_sz) snprintf(err_out, err_sz, "Unable to write TLS files");
        return -1;
    }
    fwrite(cert_pem, 1, cert_len, fc);
    fwrite(key_pem, 1, key_len, fk);
    fclose(fc);
    fclose(fk);
    chmod(crt_path, 0644);
    chmod(key_path, 0600);

    char lan_copy[MAX_IP_LEN] = "";
    tls_lock_ensure();
    platform_mutex_lock(&g_tls_lock);
    snprintf(lan_copy, sizeof(lan_copy), "%s", g_tls_info.lan_ip);
    platform_mutex_unlock(&g_tls_lock);
    return web_tls_ensure(lan_copy, NULL);
#endif
}

void web_tls_get_info(WebTlsInfo *out) {
    if (!out) return;
    tls_lock_ensure();
    platform_mutex_lock(&g_tls_lock);
    *out = g_tls_info;
    platform_mutex_unlock(&g_tls_lock);
}
