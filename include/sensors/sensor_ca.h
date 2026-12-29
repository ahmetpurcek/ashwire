/*
 * sensor_ca.h — Persistent Local CA, mTLS Client Certificate Enrollment & Revocation (Faz 3)
 *
 * Replaces ephemeral self-signed certs with a persistent Local Root CA stored in
 * <ASHWIRE_DATA_DIR>/pki/ (ca.crt, ca.key, server.crt, server.key, certs.tsv):
 *   - Persistent CA-signed server certificate (survives restarts; pins stay valid!)
 *   - One-time enrollment bootstrap tokens -> CSR signing or keypair issuance
 *   - Per-agent mTLS X.509v3 client certificates with device-level revocation (CRL)
 */
#ifndef ASHWIRE_SENSOR_CA_H
#define ASHWIRE_SENSOR_CA_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define SENSOR_CA_MAX_CERTS  16384   /* several for every agent: each renewal adds one */
#define SENSOR_CA_MAX_TOKENS  32

typedef struct {
    char   serial[40];       /* lowercase hex serial */
    char   cn[64];           /* agent hostname / ID */
    time_t issued_at;
    time_t expires_at;
    int    revoked;
    time_t revoked_at;
    char   reason[64];
} SensorCertRecord;

typedef struct {
    int  ready;
    int  mtls_required;
    int  issued_count;
    int  active_count;
    int  revoked_count;
    int  pending_tokens;
    char ca_fp[65];          /* SHA-256 hex of Local CA */
    char server_fp[65];      /* SHA-256 hex of CA-signed server cert */
    char pki_dir[256];
} SensorCaInfo;

int  sensor_ca_init(void);
void sensor_ca_cleanup(void);

int  sensor_ca_get_paths(char *ca_cert, size_t csz,
                         char *srv_cert, size_t scsz,
                         char *srv_key, size_t sksz);
void sensor_ca_get_info(SensorCaInfo *out);
void sensor_ca_set_mtls_required(int required);
int  sensor_ca_get_mtls_required(void);

/* One-time enrollment tokens (single-use, TTL-enforced) */
int  sensor_ca_create_enroll_token(const char *label, int ttl_sec,
                                   char *token_out, size_t tsz);
int  sensor_ca_consume_enroll_token(const char *token, char *label_out, size_t lsz);

/* Sign an agent-submitted PEM CSR using Local CA -> returns CA-signed client cert PEM */
int  sensor_ca_sign_csr(const char *agent_cn, const char *csr_pem,
                        char *cert_pem_out, size_t cert_sz,
                        char *ca_pem_out, size_t ca_sz,
                        char *serial_out, size_t ser_sz);

/* Issue a complete RSA-2048 keypair + CA-signed client cert PEM (1-click admin / agent enroll) */
int  sensor_ca_issue_client_cert(const char *agent_cn,
                                 char *cert_pem_out, size_t cert_sz,
                                 char *key_pem_out, size_t key_sz,
                                 char *ca_pem_out, size_t ca_sz,
                                 char *serial_out, size_t ser_sz);

/* Read Local CA PEM (for agents to pin/trust the Local CA) */
int  sensor_ca_read_ca_pem(char *out, size_t out_sz);

/* Revocation & Registry */
int  sensor_ca_revoke(const char *serial_or_cn, const char *reason);
int  sensor_ca_is_revoked(const char *serial_hex);
int  sensor_ca_list_certs(SensorCertRecord *out, int max);

#endif /* ASHWIRE_SENSOR_CA_H */
