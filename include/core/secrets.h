/*
 * secrets.h — Local AES-256-GCM Secrets Vault for stored Ashwire credentials
 *
 * Encrypts sensitive persisted values (AI API keys, SMTP passwords, webhook
 * tokens/HMAC secrets) with a machine-local 256-bit key stored in
 * <config_dir>/.ashwire.key (0600). Plaintext values without the "enc:v1:"
 * prefix are transparently accepted by ash_secret_unseal() for backward
 * compatibility and upgraded on next save.
 */
#ifndef ASHWIRE_SECRETS_H
#define ASHWIRE_SECRETS_H

#include <stddef.h>

/* Returns 1 if `stored` is already encrypted ("enc:v1:..."), else 0. */
int ash_secret_is_sealed(const char *stored);

/* Encrypts `plaintext` -> "enc:v1:<iv>:<tag>:<ct>" into `out`.
 * Empty input produces empty output and returns 0. */
int ash_secret_seal(const char *plaintext, char *out, size_t out_sz);

/* Decrypts "enc:v1:..." into `out`, or passes through legacy plaintext.
 * Returns 0 on success, -1 on authentication failure or truncated buffer. */
int ash_secret_unseal(const char *stored, char *out, size_t out_sz);

#endif /* ASHWIRE_SECRETS_H */
