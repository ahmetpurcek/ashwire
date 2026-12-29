/*
 * web_auth.h — Authentication, PBKDF2-HMAC-SHA256, Sessions, CSRF, Brute-Force & RBAC
 */
#ifndef ASHWIRE_WEB_AUTH_H
#define ASHWIRE_WEB_AUTH_H

#include "storage.h"
#include <stddef.h>

#define WEB_AUTH_SESSION_TTL_SEC (12 * 3600)
#define WEB_AUTH_PBKDF2_ITERS    210000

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

/* First-run setup or CLI --reset-admin (min password length 8) */
int  web_auth_create_user(const char *username, const char *password,
                          const char *role, char *err_out, size_t err_sz);
int  web_auth_reset_admin_password(const char *username, const char *new_password,
                                   char *err_out, size_t err_sz);

/* Authenticate user with per-IP brute-force lockout.
 * Returns 0 on success (fills out_session), -2 if locked out (retry_after_sec set),
 * -1 on invalid credentials. */
int  web_auth_login(const char *username, const char *password, const char *client_ip,
                    StorageWebSession *out_session, int *retry_after_sec);

/* Validate session cookie (refreshes sliding TTL); returns 0 if valid */
int  web_auth_verify_session(const char *sid, StorageWebSession *out_session);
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
