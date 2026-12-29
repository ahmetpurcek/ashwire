/*
 * web_sso.h — signing in with the organisation's own account (OpenID Connect):
 * Microsoft Entra ID, Google Workspace, Keycloak, Authentik, Okta and others.
 *
 * Authorization code flow with PKCE, state and nonce. Nobody gets in just because
 * the organisation knows them: an administrator adds each person first.
 */
#ifndef ASHWIRE_WEB_SSO_H
#define ASHWIRE_WEB_SSO_H

#include <stddef.h>

/* The text of the sign-in button; "" = not set up */
void web_sso_button(char *out, size_t sz);

/* Reads the claims of an ID token that came straight from the token endpoint.
 * NULL = fine (name and sub are filled), else what is wrong with it. */
const char *web_sso_check_token(const char *id_token, const char *issuer, const char *client_id,
                                const char *nonce, long long now,
                                char name[64], char sub[256]);
#endif
