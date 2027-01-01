/*
 * web_auth.h — Authentication, PBKDF2-HMAC-SHA256, Sessions, CSRF, Brute-Force & RBAC
 */
#ifndef ASHWIRE_WEB_AUTH_H
#define ASHWIRE_WEB_AUTH_H

#include "storage.h"
#include <stddef.h>

#define WEB_AUTH_SESSION_TTL_SEC (12 * 3600)
#define WEB_AUTH_PBKDF2_ITERS    600000      /* OWASP, for PBKDF2 with SHA-256 */

void web_auth_init(void);

/* Returns 1 if at least one admin user exists in SQLite */
int  web_auth_is_configured(void);

/* The first administrator needs this code, so that only somebody with access to
 * this machine can claim a fresh installation. It is kept in <config>/setup_code
 * (0600) until setup is done. "" when setup is done or no code can be made. */
#define WEB_SETUP_CODE_LEN 11   /* XXXXX-XXXXX */
void web_auth_setup_code(char out[WEB_SETUP_CODE_LEN + 1]);
/* 0 = first admin created, -1 = refused (err), -2 = wrong code,
 * -3 = setup was already done */
int  web_auth_first_admin(const char *code, const char *username, const char *password,
                          char *err_out, size_t err_sz);

/* NIST SP 800-63B-4: 15 characters where the password is the only factor, and no
 * rules about which kinds of characters. Passwords set earlier keep working. */
#define WEB_AUTH_MIN_PASSWORD 15

/* First-run setup or CLI --reset-admin; the reset also turns two-step sign-in off */
int  web_auth_create_user(const char *username, const char *password,
                          const char *role, char *err_out, size_t err_sz);
int  web_auth_reset_admin_password(const char *username, const char *new_password,
                                   char *err_out, size_t err_sz);

/* Authenticate user with per-IP brute-force lockout.
 * Returns 0 on success (fills out_session), -2 if locked out (retry_after_sec set),
 * -1 on invalid credentials. */
int  web_auth_login(const char *username, const char *password, const char *client_ip,
                    StorageWebSession *out_session, int *retry_after_sec);

/* The same for accounts with two-step sign-in: code is from the app or a recovery
 * code. -3 = the password is right and a code is needed, -4 = wrong code. */
int  web_auth_login_code(const char *username, const char *password, const char *code,
                         const char *client_ip, StorageWebSession *out_session, int *retry_after_sec);

/* The same from a browser that may carry the cookie of an earlier sign-in. Who guesses passwords
 * from many addresses locks the account for strangers, but not for a browser that is known.
 * device_out gets the new cookie. */
#define WEB_DEVICE_LEN 97
#define WEB_DEVICE_TTL_SEC (90 * 86400)
int  web_auth_login_device(const char *username, const char *password, const char *code, const char *client_ip,
                           const char *device, StorageWebSession *out_session, int *retry_after_sec, char device_out[WEB_DEVICE_LEN + 1]);

/* ---- one's own account ---- each needs the current password again.
 * 0 = done, -1 = refused (err), -2 = too many attempts (err) */
int  web_auth_change_password(const StorageWebSession *s, const char *current, const char *wanted,
                              char *err, size_t err_sz);
#define WEB_TOTP_SECRET_LEN 32          /* base32, 160 bits */
#define WEB_RECOVERY_CODES  10
#define WEB_RECOVERY_LEN    11          /* XXXXX-XXXXX */
int  web_auth_totp_new(char secret[WEB_TOTP_SECRET_LEN + 1]);
int  web_auth_totp_code(const char *secret, long long step, char out[7]);   /* RFC 6238, 30 s */
int  web_auth_totp_enable(const StorageWebSession *s, const char *password, const char *secret, const char *code,
                          char recovery[WEB_RECOVERY_CODES][WEB_RECOVERY_LEN + 1], char *err, size_t err_sz);
int  web_auth_totp_disable(const StorageWebSession *s, const char *password, char *err, size_t err_sz);

/* ---- an administrator changes somebody else's account ---- NULL / 0 = leave it.
 * Ends that person's sessions. The last administrator cannot be lost. */
int  web_auth_update_user(const StorageWebSession *by, const char *username, const char *role,
                          const char *password, int totp_off, char *err, size_t err_sz);
int  web_auth_delete_user(const StorageWebSession *by, const char *username, char *err, size_t err_sz);

/* Validate session cookie (refreshes sliding TTL); returns 0 if valid */
int  web_auth_verify_session(const char *sid, StorageWebSession *out_session);
/* Validate session without sliding TTL (used by background WebSocket heartbeat checks) */
int  web_auth_verify_session_readonly(const char *sid, StorageWebSession *out_session);
void web_auth_logout(const char *sid, const char *client_ip);

/* Constant-time CSRF token check */
int  web_auth_verify_csrf(const StorageWebSession *s, const char *provided_csrf);

/* RBAC helper: returns 1 if session has admin privileges */
int  web_auth_is_admin(const StorageWebSession *s);

/* Audit convenience wrapper */
void web_auth_audit(const StorageWebSession *s, const char *client_ip,
                    const char *action, const char *target,
                    const char *params_json, int result_code);

#endif /* ASHWIRE_WEB_AUTH_H */
