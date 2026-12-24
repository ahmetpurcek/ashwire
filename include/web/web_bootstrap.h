/*
 * web_bootstrap.h — Self-Hosted 1-Click Agent & Probe Bootstrap Distribution
 */
#ifndef ASHWIRE_WEB_BOOTSTRAP_H
#define ASHWIRE_WEB_BOOTSTRAP_H

#include "web_internal.h"
#include <time.h>

#define BOOTSTRAP_TOKEN_TTL_SEC (15 * 60)

typedef struct {
    char   token[65];
    time_t expires_at;
    int    max_uses;
    int    uses;
} BootstrapTokenInfo;

void web_bootstrap_init(void);
int  web_bootstrap_create_token(int max_uses, BootstrapTokenInfo *out);
int  web_bootstrap_validate_token(const char *token, int consume);

/* CivetWeb request handler for /bootstrap/ routes */
int  web_bootstrap_handle(struct mg_connection *conn);

#endif /* ASHWIRE_WEB_BOOTSTRAP_H */
