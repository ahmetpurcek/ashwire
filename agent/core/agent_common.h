/*
 * agent_common.h — Cross-Platform Zero-Driver Endpoint Agent Shared Definitions (Faz 3)
 */
#ifndef ASHWIRE_AGENT_COMMON_H
#define ASHWIRE_AGENT_COMMON_H

#include <stddef.h>
#include <stdint.h>

#define AGENT_MAX_CONNS 512
#define AGENT_MAX_DNS   128
#define AGENT_MAX_EXECS 128

typedef struct {
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;       /* 6=TCP, 17=UDP */
    uint8_t  is_listen;   /* 1=listening socket */
    char     state[16];   /* ESTAB, LISTEN, SYN_SENT, UDP */
    uint32_t pid;
    uint32_t ppid;
    char     proc[64];
    char     pproc[64];
    char     user[32];
    char     exe[192];
    char     cmdline[256];
    char     sha256[65];
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t tx_pkts;
    uint64_t rx_pkts;
} AgentConn;

typedef struct {
    uint32_t pid;
    uint32_t ppid;
    char     proc[64];
    char     pproc[64];
    char     user[32];
    char     exe[192];
    char     cmdline[256];
    char     sha256[65];
} AgentExecItem;

typedef struct {
    char query[160];
    char proc[64];
} AgentDnsItem;

typedef struct AgentTlsConn AgentTlsConn;

/* Platform-specific identity & collectors (agent/platform/) */
const char *agent_os_name(void);
const char *agent_telemetry_mode(void);
void        agent_get_hostname(char *out, size_t sz);
void        agent_get_primary_ip(char *out, size_t sz);
void        agent_get_primary_mac(char *out, size_t sz);
void        agent_kernel_events_start(void);
void        agent_kernel_events_stop(void);
int         agent_collect_conns(AgentConn *out, int max);
int         agent_collect_execs(AgentExecItem *out, int max);
int         agent_collect_dns(AgentDnsItem *out, int max);
void        agent_sleep_ms(int ms);
int         agent_random_bytes(unsigned char *out, size_t n);

/* Platform-specific config/spool paths & auto-start at boot/startup */
int         agent_config_path(char *out, size_t sz);
int         agent_spool_path(char *out, size_t sz);
int         agent_autostart_get(void);
int         agent_autostart_set(int enabled);

/* Platform-specific TLS + mTLS + HMAC-SHA256 transport */
AgentTlsConn *agent_tls_connect(const char *host, const char *port,
                                const char *expected_pin_hex,
                                char *err_out, size_t err_sz);
AgentTlsConn *agent_tls_connect_mtls(const char *host, const char *port,
                                     const char *expected_pin_hex,
                                     const char *client_cert_path,
                                     const char *client_key_path,
                                     const char *ca_cert_path,
                                     char *err_out, size_t err_sz);
int           agent_tls_send_all(AgentTlsConn *c, const char *data, size_t len);
int           agent_tls_readline(AgentTlsConn *c, char *out, size_t outsz);
void          agent_tls_close(AgentTlsConn *c);
int           agent_hmac_sha256_hex(const char *key, const char *msg, char out_hex[65]);

#endif /* ASHWIRE_AGENT_COMMON_H */
