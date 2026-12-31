/*
 * sensor_ca.c — Persistent Local CA, mTLS Client Enrollment & Revocation Registry
 */
#include "slot_index.h"
#include "sensor_ca.h"
#include "app_config.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

typedef struct {
    int    used;
    char   token[65];
    char   label[64];
    time_t expires_at;
} SensorEnrollToken;

static pthread_mutex_t   g_ca_lock = PTHREAD_MUTEX_INITIALIZER;
static int               g_ca_ready = 0;
static int               g_ca_mtls_req = 0;
static char              g_pki_dir[256] = "";
static char              g_ca_cert_path[512] = "";
static char              g_ca_key_path[512] = "";
static char              g_srv_cert_path[512] = "";
static char              g_srv_key_path[512] = "";
static char              g_certs_db_path[512] = "";
static char              g_ca_fp[65] = "";
static char              g_srv_fp[65] = "";

static SensorCertRecord  g_certs[SENSOR_CA_MAX_CERTS];
static int               g_cert_count = 0;
static SlotIndex         g_cert_ix;       /* by serial; slot = position in g_certs */
static SensorEnrollToken g_tokens[SENSOR_CA_MAX_TOKENS];

static uint32_t ca_serial_hash(const char *serial) {
    char low[40];
    size_t n = 0;
    for (; serial[n] && n < sizeof(low); n++) low[n] = (char)tolower((unsigned char)serial[n]);
    return slotidx_hash_bytes(0, low, n);
}

#ifdef HAVE_OPENSSL
static X509             *g_ca_x509 = NULL;
static EVP_PKEY         *g_ca_pkey = NULL;

static void ca_hex_encode(const unsigned char *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hx[in[i] >> 4];
        out[i * 2 + 1] = hx[in[i] & 0x0F];
    }
    out[n * 2] = '\0';
}

static int ca_x509_sha256_hex(X509 *cert, char out[65]) {
    out[0] = '\0';
    if (!cert) return -1;
    unsigned char md[32];
    unsigned int mdlen = 0;
    if (X509_digest(cert, EVP_sha256(), md, &mdlen) != 1 || mdlen != 32) return -1;
    ca_hex_encode(md, 32, out);
    return 0;
}

static EVP_PKEY *ca_gen_rsa2048(void) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    if (!kctx) return NULL;
    if (EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

static int ca_add_ext(X509 *cert, X509 *issuer, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)val);
    if (!ext) return -1;
    int ok = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1 ? 0 : -1;
}

static int ca_set_random_serial(X509 *cert, char *serial_hex_out, size_t ser_sz) {
    unsigned char sb[12];
    if (RAND_bytes(sb, sizeof(sb)) != 1) return -1;
    sb[0] = (unsigned char)((sb[0] & 0x3Fu) | 0x40u); /* positive, always 2 hex digits (0x40..0x7f) */
    BIGNUM *bn = BN_bin2bn(sb, sizeof(sb), NULL);
    if (!bn) return -1;
    ASN1_INTEGER *ai = BN_to_ASN1_INTEGER(bn, NULL);
    BN_free(bn);
    if (!ai) return -1;
    X509_set_serialNumber(cert, ai);
    ASN1_INTEGER_free(ai);
    if (serial_hex_out && ser_sz >= sizeof(sb) * 2 + 1)
        ca_hex_encode(sb, sizeof(sb), serial_hex_out);
    return 0;
}

static int ca_write_x509_file(const char *path, X509 *cert, mode_t mode) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    int ok = PEM_write_X509(f, cert);
    fclose(f);
    if (ok != 1) return -1;
    chmod(path, mode);
    return 0;
}

static int ca_write_pkey_file(const char *path, EVP_PKEY *pkey, mode_t mode) {
    FILE *f = ash_fopen_private(path, "w");
    if (!f) return -1;
    int ok = PEM_write_PrivateKey(f, pkey, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    if (ok != 1) return -1;
    if (mode != 0600) chmod(path, mode);
    return 0;
}

static X509 *ca_read_x509_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    X509 *c = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    return c;
}

static EVP_PKEY *ca_read_pkey_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    EVP_PKEY *k = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    return k;
}

static int ca_x509_to_pem(X509 *cert, char *out, size_t out_sz) {
    if (!cert || !out || out_sz < 64) return -1;
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return -1;
    int rc = -1;
    if (PEM_write_bio_X509(bio, cert) == 1) {
        char *data = NULL;
        long len = BIO_get_mem_data(bio, &data);
        if (len > 0 && (size_t)len < out_sz) {
            memcpy(out, data, (size_t)len);
            out[len] = '\0';
            rc = 0;
        }
    }
    BIO_free(bio);
    return rc;
}

static int ca_pkey_to_pem(EVP_PKEY *pkey, char *out, size_t out_sz) {
    if (!pkey || !out || out_sz < 64) return -1;
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return -1;
    int rc = -1;
    if (PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
        char *data = NULL;
        long len = BIO_get_mem_data(bio, &data);
        if (len > 0 && (size_t)len < out_sz) {
            memcpy(out, data, (size_t)len);
            out[len] = '\0';
            rc = 0;
        }
    }
    BIO_free(bio);
    return rc;
}

static void ca_sanitize_cn(const char *in, char *out, size_t out_sz) {
    size_t o = 0;
    if (in) {
        for (; *in && o + 1 < out_sz; in++) {
            unsigned char c = (unsigned char)*in;
            if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':')
                out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    if (!out[0]) snprintf(out, out_sz, "ashwire-agent");
}

static void ca_save_registry_locked(void) {
    if (!g_certs_db_path[0]) return;
    char tmp_path[544];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_certs_db_path);
    FILE *f = fopen(tmp_path, "w");
    if (!f) return;
    for (int i = 0; i < g_cert_count; i++) {
        const SensorCertRecord *r = &g_certs[i];
        fprintf(f, "%s\t%s\t%lld\t%lld\t%d\t%lld\t%s\n",
                r->serial, r->cn, (long long)r->issued_at, (long long)r->expires_at,
                r->revoked, (long long)r->revoked_at, r->reason[0] ? r->reason : "-");
    }
    fclose(f);
    chmod(tmp_path, 0600);
    rename(tmp_path, g_certs_db_path);
}

static void ca_index_locked(void) {
    if (slotidx_init(&g_cert_ix, SENSOR_CA_MAX_CERTS) != 0) return;
    slotidx_clear(&g_cert_ix);
    for (int i = 0; i < g_cert_count; i++) slotidx_take(&g_cert_ix, ca_serial_hash(g_certs[i].serial));
}

static void ca_load_registry_locked(void) {
    g_cert_count = 0;
    ca_index_locked();
    if (!g_certs_db_path[0]) return;
    FILE *f = fopen(g_certs_db_path, "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f) && g_cert_count < SENSOR_CA_MAX_CERTS) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (!line[0]) continue;
        SensorCertRecord r;
        memset(&r, 0, sizeof(r));
        long long iss = 0, exp = 0, rev_at = 0;
        char reason[64] = "";
        int fields = sscanf(line, "%39[^\t]\t%63[^\t]\t%lld\t%lld\t%d\t%lld\t%63[^\n]",
                            r.serial, r.cn, &iss, &exp, &r.revoked, &rev_at, reason);
        if (fields >= 6 && r.serial[0]) {
            r.issued_at  = (time_t)iss;
            r.expires_at = (time_t)exp;
            r.revoked_at = (time_t)rev_at;
            if (fields >= 7 && strcmp(reason, "-") != 0)
                snprintf(r.reason, sizeof(r.reason), "%.63s", reason);
            g_certs[g_cert_count++] = r;
        }
    }
    fclose(f);
    ca_index_locked();
}

static X509 *ca_sign_leaf_locked(const char *cn, EVP_PKEY *leaf_pub,
                                 int is_server, long valid_sec,
                                 char *serial_out, size_t ser_sz) {
    if (!g_ca_x509 || !g_ca_pkey || !leaf_pub) return NULL;
    X509 *cert = X509_new();
    if (!cert) return NULL;
    X509_set_version(cert, 2);
    if (ca_set_random_serial(cert, serial_out, ser_sz) != 0) {
        X509_free(cert);
        return NULL;
    }
    X509_gmtime_adj(X509_get_notBefore(cert), -60);
    X509_gmtime_adj(X509_get_notAfter(cert), valid_sec);
    X509_set_pubkey(cert, leaf_pub);

    X509_NAME *subj = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subj, "O", MBSTRING_ASC,
                               (const unsigned char *)"Ashwire Sensor PKI", -1, -1, 0);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(g_ca_x509));

    ca_add_ext(cert, g_ca_x509, NID_basic_constraints, "critical,CA:FALSE");
    ca_add_ext(cert, g_ca_x509, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    ca_add_ext(cert, g_ca_x509, NID_ext_key_usage, is_server ? "serverAuth" : "clientAuth");
    if (is_server) {
        char san[512] = "DNS:ashwire-agent-server,DNS:localhost,IP:127.0.0.1,IP:::1";
        struct ifaddrs *ifap = NULL;
        if (getifaddrs(&ifap) == 0) {
            int added = 0;
            for (struct ifaddrs *ifa = ifap; ifa && added < 4; ifa = ifa->ifa_next) {
                if (!ifa->ifa_addr) continue;
                if (ifa->ifa_name && strcmp(ifa->ifa_name, "lo") == 0) continue;
                char ipbuf[64] = "";
                if (ifa->ifa_addr->sa_family == AF_INET) {
                    const struct sockaddr_in *s4 = (const struct sockaddr_in *)ifa->ifa_addr;
                    if (!inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf))) continue;
                    if (strncmp(ipbuf, "127.", 4) == 0) continue;
                } else if (ifa->ifa_addr->sa_family == AF_INET6) {
                    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
                    if (!inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf))) continue;
                    if (strcmp(ipbuf, "::1") == 0 || strncasecmp(ipbuf, "fe80:", 5) == 0) continue;
                } else {
                    continue;
                }
                char tag[80];
                snprintf(tag, sizeof(tag), ",IP:%s", ipbuf);
                if (!strstr(san, tag) && strlen(san) + strlen(tag) + 1 < sizeof(san)) {
                    strcat(san, tag);
                    added++;
                }
            }
            freeifaddrs(ifap);
        }
        ca_add_ext(cert, g_ca_x509, NID_subject_alt_name, san);
    }
    ca_add_ext(cert, g_ca_x509, NID_subject_key_identifier, "hash");
    ca_add_ext(cert, g_ca_x509, NID_authority_key_identifier, "keyid:always");

    if (X509_sign(cert, g_ca_pkey, EVP_sha256()) == 0) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static int ca_ensure_root_and_server_locked(void) {
    char ddir[384] = "";
    if (ash_data_dir(ddir, sizeof(ddir)) != 0 || !ddir[0])
        snprintf(ddir, sizeof(ddir), "/tmp/ashwire-data");
    ash_ensure_dir(ddir, 0700);
    snprintf(g_pki_dir, sizeof(g_pki_dir), "%.240s/pki", ddir);
    ash_ensure_dir(g_pki_dir, 0700);

    snprintf(g_ca_cert_path,  sizeof(g_ca_cert_path),  "%s/ca.crt",     g_pki_dir);
    snprintf(g_ca_key_path,   sizeof(g_ca_key_path),   "%s/ca.key",     g_pki_dir);
    snprintf(g_srv_cert_path, sizeof(g_srv_cert_path), "%s/server.crt", g_pki_dir);
    snprintf(g_srv_key_path,  sizeof(g_srv_key_path),  "%s/server.key", g_pki_dir);
    snprintf(g_certs_db_path, sizeof(g_certs_db_path), "%s/certs.tsv",  g_pki_dir);

    /* Load or generate persistent Root CA */
    if (g_ca_x509) { X509_free(g_ca_x509); g_ca_x509 = NULL; }
    if (g_ca_pkey) { EVP_PKEY_free(g_ca_pkey); g_ca_pkey = NULL; }

    g_ca_x509 = ca_read_x509_file(g_ca_cert_path);
    g_ca_pkey = ca_read_pkey_file(g_ca_key_path);
    if (!g_ca_x509 || !g_ca_pkey || X509_check_private_key(g_ca_x509, g_ca_pkey) != 1) {
        if (g_ca_x509) { X509_free(g_ca_x509); g_ca_x509 = NULL; }
        if (g_ca_pkey) { EVP_PKEY_free(g_ca_pkey); g_ca_pkey = NULL; }

        g_ca_pkey = ca_gen_rsa2048();
        if (!g_ca_pkey) return -1;
        g_ca_x509 = X509_new();
        if (!g_ca_x509) { EVP_PKEY_free(g_ca_pkey); g_ca_pkey = NULL; return -1; }
        X509_set_version(g_ca_x509, 2);
        ca_set_random_serial(g_ca_x509, NULL, 0);
        X509_gmtime_adj(X509_get_notBefore(g_ca_x509), -60);
        X509_gmtime_adj(X509_get_notAfter(g_ca_x509), 10L * 365L * 24L * 3600L);
        X509_set_pubkey(g_ca_x509, g_ca_pkey);

        X509_NAME *name = X509_get_subject_name(g_ca_x509);
        X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                   (const unsigned char *)"Ashwire Security", -1, -1, 0);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"Ashwire Local Sensor CA", -1, -1, 0);
        X509_set_issuer_name(g_ca_x509, name);

        ca_add_ext(g_ca_x509, g_ca_x509, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
        ca_add_ext(g_ca_x509, g_ca_x509, NID_key_usage, "critical,keyCertSign,cRLSign");
        ca_add_ext(g_ca_x509, g_ca_x509, NID_subject_key_identifier, "hash");

        if (X509_sign(g_ca_x509, g_ca_pkey, EVP_sha256()) == 0 ||
            ca_write_x509_file(g_ca_cert_path, g_ca_x509, 0644) != 0 ||
            ca_write_pkey_file(g_ca_key_path, g_ca_pkey, 0600) != 0) {
            X509_free(g_ca_x509); g_ca_x509 = NULL;
            EVP_PKEY_free(g_ca_pkey); g_ca_pkey = NULL;
            return -1;
        }
    }
    ca_x509_sha256_hex(g_ca_x509, g_ca_fp);

    /* Load or generate persistent CA-signed Server Certificate */
    X509 *srv = ca_read_x509_file(g_srv_cert_path);
    EVP_PKEY *skey = ca_read_pkey_file(g_srv_key_path);
    int srv_ok = 0;
    if (srv && skey && X509_check_private_key(srv, skey) == 1 &&
        X509_verify(srv, g_ca_pkey) == 1) {
        srv_ok = 1;
    }
    if (!srv_ok) {
        if (srv)  X509_free(srv);
        if (skey) EVP_PKEY_free(skey);
        skey = ca_gen_rsa2048();
        if (!skey) return -1;
        srv = ca_sign_leaf_locked("ashwire-agent-server", skey, 1,
                                  3L * 365L * 24L * 3600L, NULL, 0);
        if (!srv ||
            ca_write_x509_file(g_srv_cert_path, srv, 0644) != 0 ||
            ca_write_pkey_file(g_srv_key_path, skey, 0600) != 0) {
            if (srv) X509_free(srv);
            EVP_PKEY_free(skey);
            return -1;
        }
    }
    ca_x509_sha256_hex(srv, g_srv_fp);
    X509_free(srv);
    EVP_PKEY_free(skey);

    ca_load_registry_locked();
    g_ca_mtls_req = ash_settings_get_int("sensors.mtls_required", 0) ? 1 : 0;
    g_ca_ready = 1;
    return 0;
}

static int ca_record_cert_locked(const char *serial, const char *cn, time_t now, time_t exp) {
    if (g_cert_count >= SENSOR_CA_MAX_CERTS) {
        /* One that expired is refused anyway. Never evict an unexpired revoked cert (fail closed). */
        int drop = -1, valid = -1;
        for (int i = 0; i < g_cert_count && drop < 0; i++) {
            if (g_certs[i].expires_at < now) drop = i;
            else if (valid < 0 && !g_certs[i].revoked) valid = i;
        }
        if (drop < 0) drop = valid;
        if (drop < 0) return -1; /* Registry full of active revoked certificates */
        memmove(&g_certs[drop], &g_certs[drop + 1], sizeof(SensorCertRecord) * (size_t)(g_cert_count - 1 - drop));
        g_cert_count--;
        ca_index_locked();
    }
    SensorCertRecord *r = &g_certs[g_cert_count++];
    memset(r, 0, sizeof(*r));
    snprintf(r->serial, sizeof(r->serial), "%.39s", serial);
    snprintf(r->cn, sizeof(r->cn), "%.63s", cn);
    r->issued_at  = now;
    r->expires_at = exp;
    if (g_cert_ix.bucket) slotidx_take(&g_cert_ix, ca_serial_hash(r->serial));
    ca_save_registry_locked();
    return 0;
}
#endif

int sensor_ca_init(void) {
#ifndef HAVE_OPENSSL
    return -1;
#else
    pthread_mutex_lock(&g_ca_lock);
    int rc = ca_ensure_root_and_server_locked();
    pthread_mutex_unlock(&g_ca_lock);
    return rc;
#endif
}

void sensor_ca_cleanup(void) {
    pthread_mutex_lock(&g_ca_lock);
#ifdef HAVE_OPENSSL
    if (g_ca_x509) { X509_free(g_ca_x509); g_ca_x509 = NULL; }
    if (g_ca_pkey) { EVP_PKEY_free(g_ca_pkey); g_ca_pkey = NULL; }
#endif
    g_ca_ready = 0;
    g_cert_count = 0;
    slotidx_clear(&g_cert_ix);
    memset(g_tokens, 0, sizeof(g_tokens));
    pthread_mutex_unlock(&g_ca_lock);
}

int sensor_ca_get_paths(char *ca_cert, size_t csz,
                        char *srv_cert, size_t scsz,
                        char *srv_key, size_t sksz) {
    pthread_mutex_lock(&g_ca_lock);
#ifdef HAVE_OPENSSL
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
#endif
    int ok = g_ca_ready ? 0 : -1;
    if (ok == 0) {
        if (ca_cert && csz)   snprintf(ca_cert, csz, "%s", g_ca_cert_path);
        if (srv_cert && scsz) snprintf(srv_cert, scsz, "%s", g_srv_cert_path);
        if (srv_key && sksz)  snprintf(srv_key, sksz, "%s", g_srv_key_path);
    }
    pthread_mutex_unlock(&g_ca_lock);
    return ok;
}

void sensor_ca_get_info(SensorCaInfo *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_ca_lock);
#ifdef HAVE_OPENSSL
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
#endif
    out->ready = g_ca_ready;
    out->mtls_required = g_ca_mtls_req;
    out->issued_count = g_cert_count;
    snprintf(out->ca_fp, sizeof(out->ca_fp), "%s", g_ca_fp);
    snprintf(out->server_fp, sizeof(out->server_fp), "%s", g_srv_fp);
    snprintf(out->pki_dir, sizeof(out->pki_dir), "%s", g_pki_dir);
    for (int i = 0; i < g_cert_count; i++) {
        if (g_certs[i].revoked) out->revoked_count++;
        else out->active_count++;
    }
    time_t now = time(NULL);
    for (int i = 0; i < SENSOR_CA_MAX_TOKENS; i++) {
        if (g_tokens[i].used && g_tokens[i].expires_at > now)
            out->pending_tokens++;
    }
    pthread_mutex_unlock(&g_ca_lock);
}

void sensor_ca_set_mtls_required(int required) {
    pthread_mutex_lock(&g_ca_lock);
    g_ca_mtls_req = required ? 1 : 0;
    pthread_mutex_unlock(&g_ca_lock);
    ash_settings_set_int("sensors.mtls_required", required ? 1 : 0);
}

int sensor_ca_get_mtls_required(void) {
    pthread_mutex_lock(&g_ca_lock);
    int r = g_ca_mtls_req;
    pthread_mutex_unlock(&g_ca_lock);
    return r;
}

int sensor_ca_create_enroll_token(const char *label, int ttl_sec,
                                  char *token_out, size_t tsz) {
#ifndef HAVE_OPENSSL
    (void)label; (void)ttl_sec; (void)token_out; (void)tsz;
    return -1;
#else
    if (!token_out || tsz < 33) return -1;
    if (ttl_sec <= 0 || ttl_sec > 86400) ttl_sec = 900;
    unsigned char raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1) return -1;
    char hex[33];
    ca_hex_encode(raw, sizeof(raw), hex);

    time_t now = time(NULL);
    pthread_mutex_lock(&g_ca_lock);
    int slot = -1;
    for (int i = 0; i < SENSOR_CA_MAX_TOKENS; i++) {
        if (!g_tokens[i].used || g_tokens[i].expires_at <= now) { slot = i; break; }
    }
    if (slot < 0) slot = 0;
    memset(&g_tokens[slot], 0, sizeof(g_tokens[slot]));
    g_tokens[slot].used = 1;
    snprintf(g_tokens[slot].token, sizeof(g_tokens[slot].token), "%s", hex);
    ca_sanitize_cn(label && label[0] ? label : "agent", g_tokens[slot].label, sizeof(g_tokens[slot].label));
    g_tokens[slot].expires_at = now + ttl_sec;
    pthread_mutex_unlock(&g_ca_lock);

    snprintf(token_out, tsz, "%s", hex);
    return 0;
#endif
}

int sensor_ca_consume_enroll_token(const char *token, char *label_out, size_t lsz) {
#ifndef HAVE_OPENSSL
    (void)token; (void)label_out; (void)lsz;
    return -1;
#else
    if (!token || strlen(token) < 16) return -1;
    time_t now = time(NULL);
    int ok = -1;
    pthread_mutex_lock(&g_ca_lock);
    for (int i = 0; i < SENSOR_CA_MAX_TOKENS; i++) {
        if (!g_tokens[i].used) continue;
        if (g_tokens[i].expires_at <= now) { g_tokens[i].used = 0; continue; }
        size_t tl = strlen(g_tokens[i].token);
        if (strlen(token) == tl && CRYPTO_memcmp(token, g_tokens[i].token, tl) == 0) {
            if (label_out && lsz) snprintf(label_out, lsz, "%s", g_tokens[i].label);
            g_tokens[i].used = 0; /* single-use! */
            memset(g_tokens[i].token, 0, sizeof(g_tokens[i].token));
            ok = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_ca_lock);
    return ok;
#endif
}

int sensor_ca_sign_csr(const char *agent_cn, const char *csr_pem,
                       char *cert_pem_out, size_t cert_sz,
                       char *ca_pem_out, size_t ca_sz,
                       char *serial_out, size_t ser_sz) {
#ifndef HAVE_OPENSSL
    (void)agent_cn; (void)csr_pem; (void)cert_pem_out; (void)cert_sz;
    (void)ca_pem_out; (void)ca_sz; (void)serial_out; (void)ser_sz;
    return -1;
#else
    if (!csr_pem || !csr_pem[0] || !cert_pem_out || cert_sz < 512) return -1;
    BIO *bio = BIO_new_mem_buf(csr_pem, -1);
    if (!bio) return -1;
    X509_REQ *req = PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!req) return -1;

    EVP_PKEY *pub = X509_REQ_get_pubkey(req);
    if (!pub || X509_REQ_verify(req, pub) != 1) {
        if (pub) EVP_PKEY_free(pub);
        X509_REQ_free(req);
        return -1;
    }
    /* Enforce minimum public key strength (reject weak RSA/DSA < 2048 or EC < 256) */
    int ktype = EVP_PKEY_base_id(pub);
    int kbits = EVP_PKEY_bits(pub);
    if (((ktype == EVP_PKEY_RSA || ktype == EVP_PKEY_DSA) && kbits < 2048) ||
        (ktype == EVP_PKEY_EC && kbits < 256)) {
        EVP_PKEY_free(pub);
        X509_REQ_free(req);
        return -1;
    }

    char cn[64] = "";
    if (agent_cn && agent_cn[0]) {
        ca_sanitize_cn(agent_cn, cn, sizeof(cn));
    } else {
        X509_NAME *sn = X509_REQ_get_subject_name(req);
        char raw_cn[64] = "";
        if (sn) X509_NAME_get_text_by_NID(sn, NID_commonName, raw_cn, (int)sizeof(raw_cn));
        ca_sanitize_cn(raw_cn, cn, sizeof(cn));
    }
    X509_REQ_free(req);

    int rc = -1;
    pthread_mutex_lock(&g_ca_lock);
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
    if (g_ca_ready && g_ca_x509 && g_ca_pkey) {
        char ser[40] = "";
        long valid_sec = 365L * 24L * 3600L;
        X509 *cert = ca_sign_leaf_locked(cn, pub, 0, valid_sec, ser, sizeof(ser));
        if (cert) {
            if (ca_x509_to_pem(cert, cert_pem_out, cert_sz) == 0) {
                if (ca_pem_out && ca_sz > 0)
                    ca_x509_to_pem(g_ca_x509, ca_pem_out, ca_sz);
                if (serial_out && ser_sz)
                    snprintf(serial_out, ser_sz, "%s", ser);
                time_t now = time(NULL);
                if (ca_record_cert_locked(ser, cn, now, now + valid_sec) == 0)
                    rc = 0;
            }
            X509_free(cert);
        }
    }
    pthread_mutex_unlock(&g_ca_lock);
    EVP_PKEY_free(pub);
    return rc;
#endif
}

int sensor_ca_issue_client_cert(const char *agent_cn,
                                char *cert_pem_out, size_t cert_sz,
                                char *key_pem_out, size_t key_sz,
                                char *ca_pem_out, size_t ca_sz,
                                char *serial_out, size_t ser_sz) {
#ifndef HAVE_OPENSSL
    (void)agent_cn; (void)cert_pem_out; (void)cert_sz;
    (void)key_pem_out; (void)key_sz; (void)ca_pem_out; (void)ca_sz;
    (void)serial_out; (void)ser_sz;
    return -1;
#else
    if (!cert_pem_out || cert_sz < 512 || !key_pem_out || key_sz < 512) return -1;
    char cn[64];
    ca_sanitize_cn(agent_cn, cn, sizeof(cn));

    EVP_PKEY *ckey = ca_gen_rsa2048();
    if (!ckey) return -1;

    int rc = -1;
    pthread_mutex_lock(&g_ca_lock);
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
    if (g_ca_ready && g_ca_x509 && g_ca_pkey) {
        char ser[40] = "";
        long valid_sec = 365L * 24L * 3600L;
        X509 *cert = ca_sign_leaf_locked(cn, ckey, 0, valid_sec, ser, sizeof(ser));
        if (cert) {
            if (ca_x509_to_pem(cert, cert_pem_out, cert_sz) == 0 &&
                ca_pkey_to_pem(ckey, key_pem_out, key_sz) == 0) {
                if (ca_pem_out && ca_sz > 0)
                    ca_x509_to_pem(g_ca_x509, ca_pem_out, ca_sz);
                if (serial_out && ser_sz)
                    snprintf(serial_out, ser_sz, "%s", ser);
                time_t now = time(NULL);
                if (ca_record_cert_locked(ser, cn, now, now + valid_sec) == 0)
                    rc = 0;
            }
            X509_free(cert);
        }
    }
    pthread_mutex_unlock(&g_ca_lock);
    EVP_PKEY_free(ckey);
    return rc;
#endif
}

int sensor_ca_read_ca_pem(char *out, size_t out_sz) {
#ifndef HAVE_OPENSSL
    (void)out; (void)out_sz;
    return -1;
#else
    if (!out || out_sz < 64) return -1;
    int rc = -1;
    pthread_mutex_lock(&g_ca_lock);
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
    if (g_ca_x509) rc = ca_x509_to_pem(g_ca_x509, out, out_sz);
    pthread_mutex_unlock(&g_ca_lock);
    return rc;
#endif
}

int sensor_ca_revoke(const char *serial_or_cn, const char *reason) {
    if (!serial_or_cn || !serial_or_cn[0]) return -1;
    int hit = 0;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_ca_lock);
    for (int i = 0; i < g_cert_count; i++) {
        if (strcasecmp(g_certs[i].serial, serial_or_cn) == 0 ||
            strcasecmp(g_certs[i].cn, serial_or_cn) == 0) {
            g_certs[i].revoked = 1;
            g_certs[i].revoked_at = now;
            snprintf(g_certs[i].reason, sizeof(g_certs[i].reason), "%.63s",
                     (reason && reason[0]) ? reason : "Revoked by administrator");
            for (char *rp = g_certs[i].reason; *rp; rp++) {
                if (*rp == '\t' || *rp == '\r' || *rp == '\n') *rp = ' ';
            }
            hit++;
        }
    }
#ifdef HAVE_OPENSSL
    if (hit > 0) ca_save_registry_locked();
#endif
    pthread_mutex_unlock(&g_ca_lock);
    return hit > 0 ? 0 : -1;
}

int sensor_ca_is_revoked(const char *serial_hex) {
    if (!serial_hex || !serial_hex[0]) return 0;
    pthread_mutex_lock(&g_ca_lock);
    int i;
    if (g_cert_ix.bucket) {
        i = slotidx_first(&g_cert_ix, ca_serial_hash(serial_hex));
        while (i >= 0 && strcasecmp(g_certs[i].serial, serial_hex) != 0) i = slotidx_next(&g_cert_ix, i);
    } else {
        i = g_cert_count - 1;
        while (i >= 0 && strcasecmp(g_certs[i].serial, serial_hex) != 0) i--;
    }
    int rev = i >= 0 && g_certs[i].revoked;
    pthread_mutex_unlock(&g_ca_lock);
    return rev;
}

int sensor_ca_list_certs(SensorCertRecord *out, int max) {
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_ca_lock);
#ifdef HAVE_OPENSSL
    if (!g_ca_ready) ca_ensure_root_and_server_locked();
#endif
    int n = (g_cert_count < max) ? g_cert_count : max;
    /* Newest first */
    for (int i = 0; i < n; i++)
        out[i] = g_certs[g_cert_count - 1 - i];
    pthread_mutex_unlock(&g_ca_lock);
    return n;
}
