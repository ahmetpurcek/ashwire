/*
 * web_server.h — Embedded C11 HTTPS + WebSocket Control Plane (CivetWeb + OpenSSL)
 */
#ifndef ASHWIRE_WEB_SERVER_H
#define ASHWIRE_WEB_SERVER_H

#include <stddef.h>

typedef struct {
    char bind_addr[64];   /* default "0.0.0.0" (or "127.0.0.1" for local-only) */
    int  https_port;      /* default 8443 */
    int  http_redirect_port; /* optional 0 = disabled, else 301 -> HTTPS */
    int  web_dev_mode;    /* 1 = --web-dev (API/WS only, relaxed localhost CORS for dev proxy) */
    char lan_ip[46];      /* auto-detected LAN IP for TLS SAN & bootstrap scripts */
} WebServerConfig;

typedef struct {
    int  running;
    int  https_port;
    int  web_dev_mode;
    char bind_addr[64];
    char lan_ip[46];
    char cert_fp[65];
    char key_pin[56];
    char local_url[128];
    char network_url[128];
} WebServerInfo;

void web_server_default_config(WebServerConfig *cfg);
int  web_server_start(const WebServerConfig *cfg);
void web_server_stop(void);
int  web_server_is_running(void);
void web_server_get_info(WebServerInfo *out);

/* Networks that may open the console ("192.168.10.0/24, 2001:db8::/64"); "" = all. */
#define WEB_ACCESS_SETTING "web_allow"
#define WEB_ACCESS_MAX     250       /* a setting that is cut would open or close something else */
int  web_access_check(const char *list, const char *client_ip, char *err, size_t err_sz);   /* 0 = fine, and the asker stays in */
void web_access_reload(void);

#endif /* ASHWIRE_WEB_SERVER_H */
