/*
 * sonar_yaml.c — SONAR Custom YAML Probe Engine (Pure C11, zero external YAML deps)
 */
#include "sonar_yaml.h"
#include "audit_probe.h"
#include "app_config.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

static SonarYamlProbe   g_probes[SONAR_YAML_MAX_PROBES];
static int              g_probe_count = 0;
static platform_mutex_t g_yaml_lock;
static int              g_yaml_lock_init = 0;

static void sy_lock_ensure(void) {
    if (!g_yaml_lock_init) {
        platform_mutex_init(&g_yaml_lock);
        g_yaml_lock_init = 1;
    }
}

static void sy_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, sz, "%s", src);
}

static char *sy_trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static void sy_strip_quotes(char *s) {
    size_t n = strlen(s);
    if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') || (s[0] == '\'' && s[n - 1] == '\''))) {
        memmove(s, s + 1, n - 2);
        s[n - 2] = '\0';
    }
}

static size_t sy_unescape_str(const char *src, char *dst, size_t dst_sz) {
    size_t w = 0;
    for (const char *r = src; *r && w + 1 < dst_sz; r++) {
        if (*r == '\\' && r[1]) {
            r++;
            if (*r == 'r')      dst[w++] = '\r';
            else if (*r == 'n') dst[w++] = '\n';
            else if (*r == 't') dst[w++] = '\t';
            else if (*r == '0') dst[w++] = '\0';
            else if (*r == 'x' && isxdigit((unsigned char)r[1]) && isxdigit((unsigned char)r[2])) {
                char hx[3] = { r[1], r[2], '\0' };
                dst[w++] = (char)strtol(hx, NULL, 16);
                r += 2;
            } else {
                dst[w++] = *r;
            }
        } else {
            dst[w++] = *r;
        }
    }
    dst[w] = '\0';
    return w;
}

/* Parse inline YAML array "[a, b, c]" or comma-separated values */
static void sy_parse_int_list(const char *val, int *arr, int *cnt, int max) {
    char tmp[256];
    sy_copy(tmp, sizeof(tmp), val);
    char *p = tmp;
    while (*p) {
        while (*p && (*p == '[' || *p == ']' || *p == ',' || isspace((unsigned char)*p))) p++;
        if (!*p) break;
        int v = atoi(p);
        if (v > 0 && *cnt < max) arr[(*cnt)++] = v;
        while (*p && *p != ',' && *p != ']' && !isspace((unsigned char)*p)) p++;
    }
}

static void sy_parse_str_list_inline(const char *val, char arr[][96], int *cnt, int max) {
    const char *p = val;
    while (*p && *cnt < max) {
        while (*p && (*p == '[' || *p == ']' || *p == ',' || isspace((unsigned char)*p))) p++;
        if (!*p) break;
        char item[96];
        size_t i = 0;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            while (*p && *p != q && i + 1 < sizeof(item)) {
                if (*p == '\\' && p[1]) p++;
                item[i++] = *p++;
            }
            if (*p == q) p++;
        } else {
            while (*p && *p != ',' && *p != ']' && i + 1 < sizeof(item)) item[i++] = *p++;
            while (i > 0 && isspace((unsigned char)item[i - 1])) i--;
        }
        item[i] = '\0';
        if (item[0]) sy_copy(arr[(*cnt)++], 96, item);
    }
}

static void sy_parse_svc_list_inline(const char *val, char arr[][24], int *cnt, int max) {
    const char *p = val;
    while (*p && *cnt < max) {
        while (*p && (*p == '[' || *p == ']' || *p == ',' || *p == '"' || *p == '\'' || isspace((unsigned char)*p))) p++;
        if (!*p) break;
        char item[24];
        size_t i = 0;
        while (*p && *p != ',' && *p != ']' && *p != '"' && *p != '\'' && !isspace((unsigned char)*p) && i + 1 < sizeof(item))
            item[i++] = *p++;
        item[i] = '\0';
        if (item[0]) sy_copy(arr[(*cnt)++], 24, item);
    }
}

int sonar_yaml_parse_buffer(const char *yaml, size_t len, const char *src_name,
                            SonarYamlProbe *out) {
    if (!yaml || len == 0 || !out) return -1;
    memset(out, 0, sizeof(*out));
    sy_copy(out->severity, sizeof(out->severity), "MEDIUM");
    sy_copy(out->protocol, sizeof(out->protocol), "http");
    sy_copy(out->method, sizeof(out->method), "GET");
    sy_copy(out->path, sizeof(out->path), "/");
    if (src_name) sy_copy(out->source_file, sizeof(out->source_file), src_name);

    char *copy = (char *)malloc(len + 1);
    if (!copy) return -1;
    memcpy(copy, yaml, len);
    copy[len] = '\0';

    /* Track current list key for multi-line YAML lists (- "item") */
    enum { LIST_NONE = 0, LIST_PORTS, LIST_SERVICES, LIST_STATUS, LIST_CONTAINS, LIST_NOT_CONTAINS } list_ctx = LIST_NONE;

    char *save = NULL;
    for (char *raw = strtok_r(copy, "\n", &save); raw; raw = strtok_r(NULL, "\n", &save)) {
        /* Strip trailing \r */
        size_t rl = strlen(raw);
        while (rl > 0 && (raw[rl - 1] == '\r' || raw[rl - 1] == ' ' || raw[rl - 1] == '\t'))
            raw[--rl] = '\0';

        /* Strip inline comments outside quotes */
        int in_q = 0;
        char qc = 0;
        for (char *c = raw; *c; c++) {
            if (!in_q && (*c == '"' || *c == '\'')) { in_q = 1; qc = *c; }
            else if (in_q && *c == qc) { in_q = 0; }
            else if (!in_q && *c == '#' && (c == raw || isspace((unsigned char)c[-1]))) {
                *c = '\0';
                break;
            }
        }

        char *line = sy_trim(raw);
        if (!line[0]) continue;

        /* Multi-line YAML sequence item: "- value" */
        if (line[0] == '-' && (line[1] == ' ' || line[1] == '\t')) {
            char *item = sy_trim(line + 1);
            sy_strip_quotes(item);
            if (!item[0]) continue;
            if (list_ctx == LIST_PORTS && out->port_count < 16) {
                int pv = atoi(item);
                if (pv > 0) out->ports[out->port_count++] = pv;
            } else if (list_ctx == LIST_SERVICES && out->service_count < 8) {
                sy_copy(out->services[out->service_count++], 24, item);
            } else if (list_ctx == LIST_STATUS && out->status_count < 8) {
                int sv = atoi(item);
                if (sv > 0) out->status_codes[out->status_count++] = sv;
            } else if (list_ctx == LIST_CONTAINS && out->contains_count < 8) {
                sy_copy(out->contains[out->contains_count++], 96, item);
            } else if (list_ctx == LIST_NOT_CONTAINS && out->not_contains_count < 4) {
                sy_copy(out->not_contains[out->not_contains_count++], 96, item);
            }
            continue;
        }

        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *key = sy_trim(line);
        char *val = sy_trim(colon + 1);

        list_ctx = LIST_NONE;

        if (strcasecmp(key, "id") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->id, sizeof(out->id), val);
        } else if (strcasecmp(key, "name") == 0 || strcasecmp(key, "title") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->name, sizeof(out->name), val);
        } else if (strcasecmp(key, "severity") == 0) {
            sy_strip_quotes(val);
            for (char *c = val; *c; c++) *c = (char)toupper((unsigned char)*c);
            sy_copy(out->severity, sizeof(out->severity), val);
        } else if (strcasecmp(key, "protocol") == 0) {
            sy_strip_quotes(val);
            for (char *c = val; *c; c++) *c = (char)tolower((unsigned char)*c);
            sy_copy(out->protocol, sizeof(out->protocol), val);
        } else if (strcasecmp(key, "ports") == 0) {
            if (val[0]) sy_parse_int_list(val, out->ports, &out->port_count, 16);
            else        list_ctx = LIST_PORTS;
        } else if (strcasecmp(key, "services") == 0) {
            if (val[0]) sy_parse_svc_list_inline(val, out->services, &out->service_count, 8);
            else        list_ctx = LIST_SERVICES;
        } else if (strcasecmp(key, "method") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->method, sizeof(out->method), val);
        } else if (strcasecmp(key, "path") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->path, sizeof(out->path), val);
        } else if (strcasecmp(key, "header") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->header, sizeof(out->header), val);
        } else if (strcasecmp(key, "payload") == 0) {
            sy_strip_quotes(val);
            out->payload_len = sy_unescape_str(val, out->payload, sizeof(out->payload));
        } else if (strcasecmp(key, "status") == 0) {
            if (val[0]) sy_parse_int_list(val, out->status_codes, &out->status_count, 8);
            else        list_ctx = LIST_STATUS;
        } else if (strcasecmp(key, "contains") == 0) {
            if (val[0]) sy_parse_str_list_inline(val, out->contains, &out->contains_count, 8);
            else        list_ctx = LIST_CONTAINS;
        } else if (strcasecmp(key, "not_contains") == 0) {
            if (val[0]) sy_parse_str_list_inline(val, out->not_contains, &out->not_contains_count, 4);
            else        list_ctx = LIST_NOT_CONTAINS;
        } else if (strcasecmp(key, "condition") == 0) {
            sy_strip_quotes(val);
            out->match_or = (strcasecmp(val, "or") == 0) ? 1 : 0;
        } else if (strcasecmp(key, "recommendation") == 0 || strcasecmp(key, "remediation") == 0) {
            sy_strip_quotes(val);
            sy_copy(out->recommendation, sizeof(out->recommendation), val);
        }
    }
    free(copy);

    if (!out->id[0] || !out->name[0]) return -1;
    if (out->contains_count == 0 && out->status_count == 0) return -1;
    return 0;
}

int sonar_yaml_add_probe(const SonarYamlProbe *p) {
    if (!p || !p->id[0]) return -1;
    sy_lock_ensure();
    platform_mutex_lock(&g_yaml_lock);
    for (int i = 0; i < g_probe_count; i++) {
        if (strcmp(g_probes[i].id, p->id) == 0) {
            g_probes[i] = *p;
            platform_mutex_unlock(&g_yaml_lock);
            return 0;
        }
    }
    if (g_probe_count >= SONAR_YAML_MAX_PROBES) {
        platform_mutex_unlock(&g_yaml_lock);
        return -1;
    }
    g_probes[g_probe_count++] = *p;
    platform_mutex_unlock(&g_yaml_lock);
    return 0;
}

void sonar_yaml_clear(void) {
    sy_lock_ensure();
    platform_mutex_lock(&g_yaml_lock);
    g_probe_count = 0;
    platform_mutex_unlock(&g_yaml_lock);
}

int sonar_yaml_load_dir(const char *dir) {
    if (!dir || !dir[0]) return 0;
    DIR *d = opendir(dir);
    if (!d) return 0;
    int loaded = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        size_t nl = strlen(ent->d_name);
        int is_yaml = (nl > 5 && strcasecmp(ent->d_name + nl - 5, ".yaml") == 0) ||
                      (nl > 4 && strcasecmp(ent->d_name + nl - 4, ".yml") == 0);
        if (!is_yaml) continue;

        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/%s", dir, ent->d_name);
        FILE *fp = fopen(fpath, "rb");
        if (!fp) continue;
        char buf[8192];
        size_t nr = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[nr] = '\0';

        SonarYamlProbe pr;
        if (sonar_yaml_parse_buffer(buf, nr, ent->d_name, &pr) == 0) {
            if (sonar_yaml_add_probe(&pr) == 0) loaded++;
        }
    }
    closedir(d);
    return loaded;
}

int sonar_yaml_reload(void) {
    sonar_yaml_clear();
    int total = 0;

    const char *env = getenv("ASHWIRE_PROBES_DIR");
    if (env && env[0]) {
        total += sonar_yaml_load_dir(env);
        return total;
    }

    char asset_dir[512] = "";
    if (ash_resolve_asset("probes", asset_dir, sizeof(asset_dir)) == 0)
        total += sonar_yaml_load_dir(asset_dir);
    if (total == 0)
        total += sonar_yaml_load_dir("assets/probes");

    char udir[320];
    if (ash_config_path("probes", udir, sizeof(udir)) == 0)
        total += sonar_yaml_load_dir(udir);
    return total;
}

int sonar_yaml_init(void) {
    sy_lock_ensure();
    return sonar_yaml_reload();
}

int sonar_yaml_count(void) {
    sy_lock_ensure();
    platform_mutex_lock(&g_yaml_lock);
    int n = g_probe_count;
    platform_mutex_unlock(&g_yaml_lock);
    return n;
}

int sonar_yaml_list(SonarYamlProbe *out, int max) {
    if (!out || max <= 0) return 0;
    sy_lock_ensure();
    platform_mutex_lock(&g_yaml_lock);
    int n = g_probe_count < max ? g_probe_count : max;
    for (int i = 0; i < n; i++) out[i] = g_probes[i];
    platform_mutex_unlock(&g_yaml_lock);
    return n;
}

/* ===== Network Execution Helpers ===== */
static int sy_connect_tcp(const char *ip, int port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        if (poll(&pfd, 1, timeout_ms) <= 0) { close(fd); return -1; }
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
            close(fd); return -1;
        }
    }
    fcntl(fd, F_SETFL, fl);
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

static int sy_exchange(const char *ip, int port, int use_tls, int timeout_ms,
                       const char *send_buf, size_t send_len,
                       char *resp_buf, size_t resp_cap) {
    int fd = sy_connect_tcp(ip, port, timeout_ms);
    if (fd < 0) return -1;
    int total = 0;

#ifdef HAVE_OPENSSL
    if (use_tls) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); return -1; }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        SSL *ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) == 1) {
            if (send_buf && send_len > 0)
                SSL_write(ssl, send_buf, (int)send_len);
            while (total < (int)(resp_cap - 1)) {
                int n = SSL_read(ssl, resp_buf + total, (int)(resp_cap - 1 - (size_t)total));
                if (n <= 0) break;
                total += n;
                if (total >= 4096) break;
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        resp_buf[total] = '\0';
        return total;
    }
#else
    (void)use_tls;
#endif

    if (send_buf && send_len > 0) {
        ssize_t s = send(fd, send_buf, send_len, MSG_NOSIGNAL);
        (void)s;
    }
    while (total < (int)(resp_cap - 1)) {
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1 - (size_t)total, 0);
        if (n <= 0) break;
        total += (int)n;
        if (total >= 4096) break;
    }
    close(fd);
    resp_buf[total] = '\0';
    return total;
}

static int sy_ci_memmem(const char *hay, int hlen, const char *needle) {
    if (!hay || hlen <= 0 || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    if ((size_t)hlen < nlen) return 0;
    for (int p = 0; (size_t)p + nlen <= (size_t)hlen; p++) {
        size_t i = 0;
        while (i < nlen && tolower((unsigned char)hay[p + (int)i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nlen) return 1;
    }
    return 0;
}

static int sy_probe_applies(const SonarYamlProbe *pr, int port, const char *service) {
    int port_match = (pr->port_count == 0);
    for (int i = 0; i < pr->port_count; i++) {
        if (pr->ports[i] == port) { port_match = 1; break; }
    }
    int svc_match = 0;
    if (service && service[0]) {
        for (int i = 0; i < pr->service_count; i++) {
            if (strcasecmp(pr->services[i], service) == 0) { svc_match = 1; break; }
        }
    }
    if (pr->port_count > 0 && pr->service_count > 0) return port_match || svc_match;
    if (pr->service_count > 0) return svc_match;
    return port_match;
}

int sonar_yaml_run_port(const char *ip, int port, const char *service, int is_ssl,
                        int timeout_ms, PortAuditReport *out) {
    if (!ip || !ip[0] || port <= 0 || !out) return 0;
    SonarYamlProbe list[SONAR_YAML_MAX_PROBES];
    int pn = sonar_yaml_list(list, SONAR_YAML_MAX_PROBES);
    if (pn == 0) {
        sonar_yaml_init();
        pn = sonar_yaml_list(list, SONAR_YAML_MAX_PROBES);
    }
    if (pn == 0) return 0;

    int tmo = timeout_ms;
    if (tmo < 250) tmo = 250;
    if (tmo > 2500) tmo = 2500;

    int added = 0;
    char resp[8192];
    for (int i = 0; i < pn && out->finding_count < PS_MAX_AUDIT_FINDINGS; i++) {
        const SonarYamlProbe *pr = &list[i];
        if (!sy_probe_applies(pr, port, service)) continue;

        char req[512];
        size_t req_len = 0;
        int is_http = (strcmp(pr->protocol, "http") == 0 || strcmp(pr->protocol, "https") == 0);
        int use_tls = is_ssl || (strcmp(pr->protocol, "https") == 0) || port == 443 || port == 8443;

        if (is_http) {
            /* Reject CRLF injection in method/path/header */
            if (strpbrk(pr->method, "\r\n") || strpbrk(pr->path, "\r\n") ||
                (pr->header[0] && strpbrk(pr->header, "\r\n")))
                continue;
            if (pr->header[0]) {
                req_len = (size_t)snprintf(req, sizeof(req),
                    "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Ashwire-SONAR/1.0\r\n%s\r\nConnection: close\r\n\r\n",
                    pr->method, pr->path, ip, port, pr->header);
            } else {
                req_len = (size_t)snprintf(req, sizeof(req),
                    "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Ashwire-SONAR/1.0\r\nConnection: close\r\n\r\n",
                    pr->method, pr->path, ip, port);
            }
        } else {
            req_len = pr->payload_len;
            if (req_len >= sizeof(req)) req_len = sizeof(req) - 1;
            if (req_len > 0) memcpy(req, pr->payload, req_len);
        }

        int rlen = sy_exchange(ip, port, is_http ? use_tls : 0, tmo, req, req_len, resp, sizeof(resp));
        if (rlen <= 0) continue;

        /* Check HTTP status code matcher */
        if (is_http && pr->status_count > 0) {
            int code = 0;
            if (strncmp(resp, "HTTP/", 5) == 0) {
                const char *sp = strchr(resp, ' ');
                if (sp) code = atoi(sp + 1);
            }
            int st_ok = 0;
            for (int k = 0; k < pr->status_count; k++)
                if (pr->status_codes[k] == code) { st_ok = 1; break; }
            if (!st_ok) continue;
        }

        /* Check not_contains anti-FP matchers */
        int blocked = 0;
        for (int k = 0; k < pr->not_contains_count; k++) {
            if (sy_ci_memmem(resp, rlen, pr->not_contains[k])) { blocked = 1; break; }
        }
        if (blocked) continue;

        /* Check contains matchers (AND or OR) */
        int matched = 1;
        if (pr->contains_count > 0) {
            if (pr->match_or) {
                matched = 0;
                for (int k = 0; k < pr->contains_count; k++) {
                    if (sy_ci_memmem(resp, rlen, pr->contains[k])) { matched = 1; break; }
                }
            } else {
                for (int k = 0; k < pr->contains_count; k++) {
                    if (!sy_ci_memmem(resp, rlen, pr->contains[k])) { matched = 0; break; }
                }
            }
        }
        if (!matched) continue;

        AuditFinding *f = &out->findings[out->finding_count++];
        memset(f, 0, sizeof(*f));
        snprintf(f->id, sizeof(f->id), "%.23s", pr->id);
        sy_copy(f->severity, sizeof(f->severity), pr->severity);
        sy_copy(f->title, sizeof(f->title), pr->name);
        if (is_http)
            snprintf(f->evidence, sizeof(f->evidence), "YAML probe '%s' matched %s %s (%d bytes)",
                     pr->id, pr->method, pr->path, rlen);
        else
            snprintf(f->evidence, sizeof(f->evidence), "YAML TCP probe '%s' matched on port %d (%d bytes)",
                     pr->id, port, rlen);
        sy_copy(f->recommendation, sizeof(f->recommendation),
                pr->recommendation[0] ? pr->recommendation : "Review exposed service configuration");
        added++;
    }
    return added;
}

int sonar_yaml_run_all_targets(int timeout_ms) {
    PortScanTargetSummary *sum = calloc(PS_MAX_TARGETS, sizeof(*sum));
    if (!sum) return 0;
    int tn = portscan_get_all_results(sum, PS_MAX_TARGETS);
    int total_findings = 0;
    for (int i = 0; i < tn; i++) {
        PortScanResults res;
        memset(&res, 0, sizeof(res));
        if (!portscan_get_results(sum[i].target_ip, &res)) continue;
        for (int p = 0; p < res.ports_count; p++) {
            if (res.ports[p].status != PORT_OPEN) continue;
            PortAuditReport rep;
            memset(&rep, 0, sizeof(rep));
            sy_copy(rep.target_ip, sizeof(rep.target_ip), res.target_ip);
            rep.port = res.ports[p].port;
            int nf = sonar_yaml_run_port(res.target_ip, res.ports[p].port,
                                         res.ports[p].service, res.ports[p].is_ssl,
                                         timeout_ms, &rep);
            if (nf > 0) {
                audit_store_add(&rep);
                total_findings += nf;
            }
        }
        portscan_free_results(&res);
    }
    free(sum);
    return total_findings;
}
