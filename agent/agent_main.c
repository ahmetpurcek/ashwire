/*
 * agent_main.c — Standalone Lightweight Endpoint Agent (Linux / Windows / macOS)
 *
 * Zero GUI, zero libpcap/Npcap drivers. Collects active network connections,
 * listening sockets, and DNS cache with process/PID/user/executable attribution
 * and streams them over TLS 1.2/1.3 + HMAC-SHA256 to the Ashwire Agent Server.
 */
#include "agent_common.h"

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile int g_agent_stop = 0;

static void on_sig(int s) {
    (void)s;
    g_agent_stop = 1;
}

static void json_esc(const char *in, char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!in) return;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\'; out[o++] = (char)c;
        } else if (c < 0x20) {
            out[o++] = ' ';
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
    if (!json || !key || !out || outsz == 0) return 0;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return 0;
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < outsz) {
        if (*p == '\\' && p[1]) { p++; out[o++] = *p++; }
        else out[o++] = *p++;
    }
    out[o] = '\0';
    return 1;
}

static int conn_same(const AgentConn *a, const AgentConn *b) {
    return a->proto == b->proto && a->is_listen == b->is_listen &&
           a->src_port == b->src_port && a->dst_port == b->dst_port &&
           a->pid == b->pid &&
           strcmp(a->src_ip, b->src_ip) == 0 &&
           strcmp(a->dst_ip, b->dst_ip) == 0;
}

static int conn_in_list(const AgentConn *list, int n, const AgentConn *c) {
    for (int i = 0; i < n; i++)
        if (conn_same(&list[i], c)) return 1;
    return 0;
}

static int dns_in_list(const AgentDnsItem *list, int n, const char *q) {
    for (int i = 0; i < n; i++)
        if (strcmp(list[i].query, q) == 0) return 1;
    return 0;
}

static void usage(const char *argv0) {
    printf("Usage: %s --server <host:port> --token <secret> [OPTIONS]\n"
           "  --server <host:port>   Ashwire Agent Server address (default port 9444)\n"
           "  --token <secret>       HMAC-SHA256 auth token (or ASHWIRE_AGENT_TOKEN)\n"
           "  --name <hostname>      Override reported hostname\n"
           "  --ip <ip>              Override reported primary LAN IP\n"
           "  --pin <sha256>         Optional server TLS cert SHA-256 fingerprint pin\n"
           "  --interval <ms>        Poll interval in ms (default: 2000)\n"
           "  --duration <sec>       Run duration in seconds (0 = infinite)\n"
           "  --quiet                Suppress stderr info logs\n",
           argv0);
}

int main(int argc, char *argv[]) {
    const char *server = NULL;
    const char *token = getenv("ASHWIRE_AGENT_TOKEN");
    const char *name_ov = NULL;
    const char *ip_ov = NULL;
    const char *pin = NULL;
    int interval_ms = 2000;
    int duration = 0;
    int quiet = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(argv[0]); return 0; }
        else if (!strcmp(argv[i], "--server") && i + 1 < argc) server = argv[++i];
        else if (!strcmp(argv[i], "--token") && i + 1 < argc) token = argv[++i];
        else if (!strcmp(argv[i], "--name") && i + 1 < argc) name_ov = argv[++i];
        else if (!strcmp(argv[i], "--ip") && i + 1 < argc) ip_ov = argv[++i];
        else if (!strcmp(argv[i], "--pin") && i + 1 < argc) pin = argv[++i];
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc) interval_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--quiet")) quiet = 1;
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); usage(argv[0]); return 2; }
    }
    if (!server || !server[0] || !token || !token[0]) {
        fprintf(stderr, "Error: --server and --token are required.\n");
        usage(argv[0]);
        return 2;
    }
    if (interval_ms < 250) interval_ms = 250;

    char host[160], port[16] = "9444";
    snprintf(host, sizeof(host), "%s", server);
    char *col = strrchr(host, ':');
    if (col) { *col = '\0'; snprintf(port, sizeof(port), "%s", col + 1); }

    char hostname[48] = {0}, primary_ip[46] = {0};
    if (name_ov && name_ov[0]) snprintf(hostname, sizeof(hostname), "%.47s", name_ov);
    else agent_get_hostname(hostname, sizeof(hostname));
    if (ip_ov && ip_ov[0]) snprintf(primary_ip, sizeof(primary_ip), "%.45s", ip_ov);
    else agent_get_primary_ip(primary_ip, sizeof(primary_ip));

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif

    AgentConn *prev_conns = (AgentConn *)calloc(AGENT_MAX_CONNS, sizeof(AgentConn));
    AgentConn *cur_conns  = (AgentConn *)calloc(AGENT_MAX_CONNS, sizeof(AgentConn));
    AgentDnsItem *prev_dns = (AgentDnsItem *)calloc(AGENT_MAX_DNS, sizeof(AgentDnsItem));
    AgentDnsItem *cur_dns  = (AgentDnsItem *)calloc(AGENT_MAX_DNS, sizeof(AgentDnsItem));
    if (!prev_conns || !cur_conns || !prev_dns || !cur_dns) return 1;

    time_t start_ts = time(NULL);
    int backoff_ms = 1000;

    while (!g_agent_stop) {
        if (duration > 0 && (time(NULL) - start_ts) >= duration) break;

        char err[160] = {0};
        AgentTlsConn *conn = agent_tls_connect(host, port, pin, err, sizeof(err));
        if (!conn) {
            if (!quiet) fprintf(stderr, "[AGENT] Connect failed (%s): %s; retrying in %ds\n",
                                server, err[0] ? err : "unreachable", backoff_ms / 1000);
            for (int w = 0; w < backoff_ms && !g_agent_stop; w += 100) agent_sleep_ms(100);
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }

        /* Challenge-Response HMAC-SHA256 Auth */
        char line[1024] = {0};
        char type[32] = {0}, nonce[96] = {0};
        if (agent_tls_readline(conn, line, sizeof(line)) <= 0 ||
            !json_get_str(line, "type", type, sizeof(type)) ||
            strcmp(type, "challenge") != 0 ||
            !json_get_str(line, "nonce", nonce, sizeof(nonce))) {
            agent_tls_close(conn);
            agent_sleep_ms(1000);
            continue;
        }

        char hmac_hex[65] = {0};
        if (agent_hmac_sha256_hex(token, nonce, hmac_hex) != 0) {
            agent_tls_close(conn);
            return 1;
        }

        char h_esc[96], ip_esc[96], auth_msg[512];
        json_esc(hostname, h_esc, sizeof(h_esc));
        json_esc(primary_ip, ip_esc, sizeof(ip_esc));
        snprintf(auth_msg, sizeof(auth_msg),
                 "{\"type\":\"auth\",\"hmac\":\"%s\",\"host\":\"%s\",\"os\":\"%s\",\"ip\":\"%s\"}\n",
                 hmac_hex, h_esc, agent_os_name(), ip_esc);
        if (agent_tls_send_all(conn, auth_msg, strlen(auth_msg)) != 0 ||
            agent_tls_readline(conn, line, sizeof(line)) <= 0 ||
            !json_get_str(line, "type", type, sizeof(type)) ||
            strcmp(type, "auth_ok") != 0) {
            if (!quiet) fprintf(stderr, "[AGENT] Authentication rejected by %s (check --token)\n", server);
            agent_tls_close(conn);
            free(prev_conns); free(cur_conns); free(prev_dns); free(cur_dns);
            return 3;
        }

        backoff_ms = 1000;
        if (!quiet) fprintf(stderr, "[AGENT] Connected to %s (host=%s os=%s ip=%s)\n",
                            server, hostname, agent_os_name(), primary_ip);

        int prev_n = 0, prev_dn = 0;
        while (!g_agent_stop) {
            if (duration > 0 && (time(NULL) - start_ts) >= duration) break;
            int n = agent_collect_conns(cur_conns, AGENT_MAX_CONNS);
            int live_conns = 0, listen_cnt = 0;
            int send_err = 0;

            for (int i = 0; i < n; i++) {
                if (cur_conns[i].is_listen) listen_cnt++;
                else live_conns++;
                if (conn_in_list(prev_conns, prev_n, &cur_conns[i])) continue;

                char pe[128], ue[64], ee[384], msg[1024];
                json_esc(cur_conns[i].proc, pe, sizeof(pe));
                json_esc(cur_conns[i].user, ue, sizeof(ue));
                json_esc(cur_conns[i].exe, ee, sizeof(ee));
                if (cur_conns[i].is_listen) {
                    snprintf(msg, sizeof(msg),
                             "{\"type\":\"listen\",\"ip\":\"%s\",\"port\":%u,\"proto\":%u,"
                             "\"proc\":\"%s\",\"pid\":%u,\"user\":\"%s\",\"exe\":\"%s\"}\n",
                             cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                             (unsigned)cur_conns[i].proto, pe, (unsigned)cur_conns[i].pid, ue, ee);
                } else {
                    snprintf(msg, sizeof(msg),
                             "{\"type\":\"conn\",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,"
                             "\"proto\":%u,\"state\":\"%s\",\"proc\":\"%s\",\"pid\":%u,"
                             "\"user\":\"%s\",\"exe\":\"%s\"}\n",
                             cur_conns[i].src_ip, (unsigned)cur_conns[i].src_port,
                             cur_conns[i].dst_ip, (unsigned)cur_conns[i].dst_port,
                             (unsigned)cur_conns[i].proto, cur_conns[i].state,
                             pe, (unsigned)cur_conns[i].pid, ue, ee);
                }
                if (agent_tls_send_all(conn, msg, strlen(msg)) != 0) { send_err = 1; break; }
            }
            if (send_err) break;

            int dn = agent_collect_dns(cur_dns, AGENT_MAX_DNS);
            for (int i = 0; i < dn; i++) {
                if (dns_in_list(prev_dns, prev_dn, cur_dns[i].query)) continue;
                char qe[256], pe[128], msg[512];
                json_esc(cur_dns[i].query, qe, sizeof(qe));
                json_esc(cur_dns[i].proc, pe, sizeof(pe));
                snprintf(msg, sizeof(msg), "{\"type\":\"dns\",\"query\":\"%s\",\"proc\":\"%s\"}\n", qe, pe);
                if (agent_tls_send_all(conn, msg, strlen(msg)) != 0) { send_err = 1; break; }
            }
            if (send_err) break;

            /* Heartbeat */
            char hb[256];
            snprintf(hb, sizeof(hb),
                     "{\"type\":\"heartbeat\",\"ip\":\"%s\",\"conns\":%d,\"listeners\":%d}\n",
                     ip_esc, live_conns, listen_cnt);
            if (agent_tls_send_all(conn, hb, strlen(hb)) != 0) break;

            memcpy(prev_conns, cur_conns, (size_t)n * sizeof(AgentConn));
            prev_n = n;
            memcpy(prev_dns, cur_dns, (size_t)dn * sizeof(AgentDnsItem));
            prev_dn = dn;

            for (int w = 0; w < interval_ms && !g_agent_stop; w += 100) {
                if (duration > 0 && (time(NULL) - start_ts) >= duration) break;
                agent_sleep_ms(100);
            }
        }
        agent_tls_close(conn);
    }

    free(prev_conns); free(cur_conns); free(prev_dns); free(cur_dns);
    return 0;
}
