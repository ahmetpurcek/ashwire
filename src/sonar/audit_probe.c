/*
 * audit_probe.c — SONAR aktif yapilandirma denetimi (Sprint 4)
 *
 * Kisa timeout'lu ve salt-okunur (durum degistirmeyen) kontroller:
 *   - SMB (445): imzalama zorunlu mu, SMBv1 etkin mi
 *   - Redis (6379): NOAUTH yok mu (PING/INFO)
 *   - FTP (21): anonim giris
 *   - Docker API (2375): /version kimlik dogrulamasiz
 *   - Elasticsearch (9200): / cluster bilgisi
 *   - Memcached (11211): stats
 *   - SNMP (161/udp): public/private community
 *   - RTSP (554): OPTIONS
 *   - TLS: sertifika suresi/self-signed/hostname, TLS 1.0, zayif sifre
 *   - HTTP: eksik guvenlik basliklari, dizin listeleme, .git/HEAD, .env
 *
 * Varsayilan tarama bu modulu cagirmaz; yalnizca aktif denetim acildiginda
 * (portscan_set_active_audit(1) / ashwire --scan --audit) calisir.
 */
#include "audit_probe.h"
#include "sonar_yaml.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

/* ================= Yardimcilar ================= */

static void ap_copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void ap_sanitize(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t w = 0;
    for (size_t i = 0; src[i] && w + 1 < n; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c < 32 || c == 127) continue;
        dst[w++] = (char)c;
    }
    while (w > 0 && dst[w - 1] == ' ') w--;
    dst[w] = '\0';
}

static int ap_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++)
        if (strncasecmp(p, needle, nl) == 0) return 1;
    return 0;
}

static void ap_add(PortAuditReport *out, const char *id, const char *sev,
                   const char *title, const char *evidence,
                   const char *rec) {
    if (!out || out->finding_count >= PS_MAX_AUDIT_FINDINGS) return;
    AuditFinding *f = &out->findings[out->finding_count++];
    memset(f, 0, sizeof(*f));
    ap_copy(f->id, sizeof(f->id), id);
    ap_copy(f->severity, sizeof(f->severity), sev);
    ap_copy(f->title, sizeof(f->title), title);
    ap_sanitize(f->evidence, sizeof(f->evidence), evidence);
    ap_copy(f->recommendation, sizeof(f->recommendation), rec);
}

static int ap_connect(const char *ip, int port, int tmo) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) { close(fd); return -1; }

    int rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc != 0) {
        struct pollfd p = { fd, POLLOUT, 0 };
        if (poll(&p, 1, tmo) <= 0) { close(fd); return -1; }
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            close(fd);
            return -1;
        }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl);
    return fd;
}

static int ap_send_all(int fd, const void *buf, int len) {
    const unsigned char *p = (const unsigned char *)buf;
    int sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, (size_t)(len - sent), MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (int)n;
    }
    return 0;
}

static int ap_read(int fd, char *buf, int cap, int first_tmo, int idle_ms) {
    int total = 0;
    if (cap <= 0) return 0;
    for (;;) {
        struct pollfd p = { fd, POLLIN, 0 };
        int tmo = (total == 0) ? first_tmo : idle_ms;
        int rc = poll(&p, 1, tmo);
        if (rc <= 0) break;
        int room = cap - 1 - total;
        if (room <= 0) break;
        ssize_t n = recv(fd, buf + total, (size_t)room, 0);
        if (n <= 0) break;
        total += (int)n;
        if (total >= cap - 1) break;
    }
    buf[total] = '\0';
    return total;
}

/* ================= HTTP yardimcilari ================= */

static int ap_http_get_ex(const char *ip, int port, const char *path,
                          char *resp, int cap, int tmo, int use_tls) {
    if (!resp || cap < 2) return -1;
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return -1;
    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ashwire-audit/1.0\r\n"
                        "Accept: */*\r\nConnection: close\r\n\r\n", path, ip);
    if (rlen <= 0) { close(fd); return -1; }
    if (!use_tls) {
        if (ap_send_all(fd, req, rlen) != 0) { close(fd); return -1; }
        int n = ap_read(fd, resp, cap, tmo, 120);
        close(fd);
        return n;
    }
#ifdef HAVE_OPENSSL
    struct timeval tv = { tmo / 1000, (tmo % 1000) * 1000 };
    if (tv.tv_sec == 0 && tv.tv_usec == 0) tv.tv_sec = 1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl = ctx ? SSL_new(ctx) : NULL;
    int total = -1;
    if (ssl) {
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) == 1 && SSL_write(ssl, req, rlen) == rlen) {
            total = 0;
            while (total + 1 < cap) {
                int r = SSL_read(ssl, resp + total, cap - 1 - total);
                if (r <= 0) break;
                total += r;
            }
            resp[total] = '\0';
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ctx) SSL_CTX_free(ctx);
    close(fd);
    return total;
#else
    close(fd);
    return -1;
#endif
}

static int ap_http_get(const char *ip, int port, const char *path,
                       char *resp, int cap, int tmo) {
    return ap_http_get_ex(ip, port, path, resp, cap, tmo, 0);
}

static int ap_http_status(const char *resp, int n) {
    if (n < 12 || strncmp(resp, "HTTP/", 5) != 0) return 0;
    return atoi(resp + 9);
}

static const char *ap_http_body(const char *resp) {
    const char *hb = strstr(resp, "\r\n\r\n");
    return hb ? hb + 4 : resp + strlen(resp);
}

static int ap_has_header(const char *resp, int n, const char *name) {
    const char *hb = strstr(resp, "\r\n\r\n");
    int hlen = hb ? (int)(hb - resp) : n;
    const char *le = memchr(resp, '\n', (size_t)hlen);
    if (!le) return 0;
    const char *p = le + 1;
    size_t nl = strlen(name);
    while (p < resp + hlen) {
        const char *e = memchr(p, '\n', (size_t)(resp + hlen - p));
        size_t ll = e ? (size_t)(e - p) : (size_t)(resp + hlen - p);
        if (ll > nl && strncasecmp(p, name, nl) == 0 && p[nl] == ':') return 1;
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

/* "key": "deger" / "key": 123 -> ilk degeri out'a kopyalar. */
static int ap_json_value(const char *body, const char *key, char *out, size_t n) {
    char pat[80];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '"') p++;
    size_t i = 0;
    while (*p && *p != '"' && *p != ',' && *p != '}' &&
           *p != '\r' && *p != '\n' && i + 1 < n)
        out[i++] = *p++;
    out[i] = '\0';
    return i > 0;
}

/* ================= SMB (445) ================= */

static int ap_smb2_negotiate(const char *ip, int port, int tmo,
                             unsigned short *sec_mode, unsigned short *dialect) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return -1;

    unsigned char msg[160];
    memset(msg, 0, sizeof(msg));
    /* NetBIOS surekli: 00 + 3 bayt uzunluk (msg[1..3]) */
    unsigned char *h = msg + 4;
    h[0] = 0xFE; h[1] = 'S'; h[2] = 'M'; h[3] = 'B';
    h[4] = 64; h[5] = 0;          /* StructureSize */
    h[12] = 0; h[13] = 0;         /* Command = NEGOTIATE */
    h[14] = 1; h[15] = 0;         /* CreditRequest */
    /* MessageId 0, SessionId 0, Signature 0 (zaten sifir) */

    unsigned char *b = msg + 68;
    b[0] = 36; b[1] = 0;          /* StructureSize 36 */
    b[2] = 4;  b[3] = 0;          /* DialectCount = 4 */
    b[4] = 1;  b[5] = 0;          /* SecurityMode = signing enabled */

    static const unsigned short dialects[4] = { 0x0202, 0x0210, 0x0300, 0x0311 };
    int p = 68 + 36;
    for (int i = 0; i < 4; i++) {
        msg[p++] = (unsigned char)(dialects[i] & 0xFF);
        msg[p++] = (unsigned char)(dialects[i] >> 8);
    }
    int smb_len = p - 4;
    msg[1] = (unsigned char)((smb_len >> 16) & 0xFF);
    msg[2] = (unsigned char)((smb_len >> 8) & 0xFF);
    msg[3] = (unsigned char)(smb_len & 0xFF);

    if (ap_send_all(fd, msg, p) != 0) { close(fd); return -1; }
    unsigned char resp[4096];
    int n = ap_read(fd, (char *)resp, (int)sizeof(resp), tmo, 120);
    close(fd);
    if (n < 74) return -1;
    if (!(resp[4] == 0xFE && resp[5] == 'S' && resp[6] == 'M' && resp[7] == 'B'))
        return -1;
    *sec_mode = (unsigned short)(resp[70] | (resp[71] << 8));
    *dialect  = (unsigned short)(resp[72] | (resp[73] << 8));
    return 0;
}

static int ap_smb1_negotiate(const char *ip, int port, int tmo, int *positive) {
    *positive = 0;
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return -1;

    unsigned char msg[96];
    memset(msg, 0, sizeof(msg));
    unsigned char *h = msg + 4;
    h[0] = 0xFF; h[1] = 'S'; h[2] = 'M'; h[3] = 'B';
    h[4] = 0x72;                  /* SMB_COM_NEGOTIATE */
    h[9] = 0x18;                  /* Flags */
    h[10] = 0x07; h[11] = 0xC8;   /* Flags2 */
    h[26] = 0x34; h[27] = 0x12;   /* PID */

    unsigned char *b = msg + 36;
    b[0] = 0;                     /* WordCount */
    b[1] = 12; b[2] = 0;          /* ByteCount = 12 */
    static const unsigned char dial[12] = {
        0x02, 'N', 'T', ' ', 'L', 'M', ' ', '0', '.', '1', '2', 0x00
    };
    memcpy(b + 3, dial, 12);
    int p = 36 + 3 + 12;
    int smb_len = p - 4;
    msg[1] = (unsigned char)((smb_len >> 16) & 0xFF);
    msg[2] = (unsigned char)((smb_len >> 8) & 0xFF);
    msg[3] = (unsigned char)(smb_len & 0xFF);

    if (ap_send_all(fd, msg, p) != 0) { close(fd); return -1; }
    unsigned char resp[4096];
    int n = ap_read(fd, (char *)resp, (int)sizeof(resp), tmo, 120);
    close(fd);
    if (n >= 13 && resp[4] == 0xFF && resp[5] == 'S' && resp[6] == 'M' &&
        resp[7] == 'B' && resp[8] == 0x72) {
        unsigned long status = ((unsigned long)resp[9] << 24) |
                               ((unsigned long)resp[10] << 16) |
                               ((unsigned long)resp[11] << 8) | resp[12];
        if (status == 0) *positive = 1;
    }
    return 0;
}

static void ap_check_smb(const char *ip, int port, int tmo, PortAuditReport *out) {
    unsigned short sm = 0, dl = 0;
    if (ap_smb2_negotiate(ip, port, tmo, &sm, &dl) == 0) {
        char ev[140];
        snprintf(ev, sizeof(ev),
                 "SMB2 NEGOTIATE SecurityMode=0x%04x dialect=0x%04x", sm, dl);
        if ((sm & 0x0002) == 0) {
            if (sm & 0x0001) {
                ap_add(out, "smb_signing_optional", "MEDIUM",
                       "SMB signing not required (relay risk)", ev,
                       "Enforce SMB signing (GPO: Digitally sign communications always)");
            } else {
                ap_add(out, "smb_signing_disabled", "HIGH",
                       "SMB signing disabled", ev,
                       "Enable SMB signing and disable SMBv1");
            }
        }
    }
    int pos = 0;
    if (ap_smb1_negotiate(ip, port, tmo, &pos) == 0 && pos == 1) {
        ap_add(out, "smb_v1", "HIGH", "SMBv1 (CIFS) enabled",
               "SMB_COM_NEGOTIATE reply received (status=0)",
               "Disable SMBv1; enforce SMB2/SMB3 only");
    }
}

/* ================= Redis (6379) ================= */

static void ap_check_redis(const char *ip, int port, int tmo, PortAuditReport *out) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return;
    const char *ping = "*1\r\n$4\r\nPING\r\n";
    if (ap_send_all(fd, ping, (int)strlen(ping)) != 0) { close(fd); return; }
    char resp[1024];
    int n = ap_read(fd, resp, (int)sizeof(resp), tmo, 100);
    if (n > 0 && strstr(resp, "+PONG")) {
        char ver[48] = "";
        const char *info = "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n";
        if (ap_send_all(fd, info, (int)strlen(info)) == 0) {
            char r2[4096];
            int n2 = ap_read(fd, r2, (int)sizeof(r2), tmo, 100);
            if (n2 > 0) {
                char *vp = strstr(r2, "redis_version:");
                if (vp) {
                    vp += strlen("redis_version:");
                    int i = 0;
                    while (*vp && *vp != '\r' && *vp != '\n' && i < 47)
                        ver[i++] = *vp++;
                    ver[i] = '\0';
                }
            }
        }
        char ev[160];
        snprintf(ev, sizeof(ev), "PING -> +PONG%s%s",
                 ver[0] ? "; redis_version:" : "", ver);
        ap_add(out, "redis_noauth", "HIGH", "Redis accessible without authentication", ev,
               "Configure requirepass; bind Redis to localhost or trusted network");
    }
    close(fd);
}

/* ================= FTP (21) ================= */

static void ap_check_ftp(const char *ip, int port, int tmo, PortAuditReport *out) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return;
    char buf[512];
    int n = ap_read(fd, buf, (int)sizeof(buf), tmo, 100);
    if (n <= 0 || !strstr(buf, "220")) { close(fd); return; }

    char code_user[16] = "";
    if (ap_send_all(fd, "USER anonymous\r\n", 16) == 0) {
        n = ap_read(fd, buf, (int)sizeof(buf), tmo, 100);
        if (n > 0) ap_copy(code_user, sizeof(code_user), buf);
    }
    int anon = 0;
    if (strstr(code_user, "230")) {
        anon = 1;
    } else if (strstr(code_user, "331")) {
        if (ap_send_all(fd, "PASS anonymous@example.com\r\n", 28) == 0) {
            n = ap_read(fd, buf, (int)sizeof(buf), tmo, 100);
            if (n > 0 && strstr(buf, "230")) anon = 1;
        }
    }
    if (anon) {
        char ev[150];
        snprintf(ev, sizeof(ev), "USER anonymous -> 331/230; PASS -> 230 (+230 anonim giris)");
        ap_add(out, "ftp_anonymous", "HIGH", "Anonymous FTP login enabled", ev,
               "Disable anonymous FTP and migrate to SFTP/FTPS");
    }
    close(fd);
}

/* ================= Docker API (2375) ================= */

static void ap_check_docker(const char *ip, int port, int tmo, PortAuditReport *out) {
    char resp[8192];
    int n = ap_http_get(ip, port, "/version", resp, (int)sizeof(resp), tmo);
    if (n <= 0) return;
    int st = ap_http_status(resp, n);
    const char *body = ap_http_body(resp);
    if (st == 200 && strstr(body, "\"ApiVersion\"")) {
        char ver[40] = "", api[40] = "";
        ap_json_value(body, "Version", ver, sizeof(ver));
        ap_json_value(body, "ApiVersion", api, sizeof(api));
        char ev[140];
        snprintf(ev, sizeof(ev), "GET /version -> 200; Version=%s ApiVersion=%s",
                 ver[0] ? ver : "?", api[0] ? api : "?");
        ap_add(out, "docker_api", "HIGH",
               "Unauthenticated Docker API exposed (2375)", ev,
               "Close 2375/TCP; use mutual-TLS authenticated port 2376");
    }
}

/* ================= Elasticsearch (9200) ================= */

static void ap_check_elasticsearch(const char *ip, int port, int tmo, PortAuditReport *out) {
    char resp[8192];
    int n = ap_http_get(ip, port, "/", resp, (int)sizeof(resp), tmo);
    if (n <= 0) return;
    int st = ap_http_status(resp, n);
    const char *body = ap_http_body(resp);
    if (st == 200 && (strstr(body, "\"cluster_name\"") || strstr(body, "\"lucene_version\""))) {
        char cluster[64] = "", ver[40] = "";
        ap_json_value(body, "cluster_name", cluster, sizeof(cluster));
        ap_json_value(body, "number", ver, sizeof(ver));
        char ev[150];
        snprintf(ev, sizeof(ev), "GET / -> 200; cluster_name=%s version=%s",
                 cluster[0] ? cluster : "?", ver[0] ? ver : "?");
        ap_add(out, "elasticsearch_open", "HIGH",
               "Unauthenticated Elasticsearch cluster exposed", ev,
               "Enable X-Pack Security / authentication and restrict network access");
    }
}

/* ================= Memcached (11211) ================= */

static void ap_check_memcached(const char *ip, int port, int tmo, PortAuditReport *out) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return;
    if (ap_send_all(fd, "stats\r\n", 7) != 0) { close(fd); return; }
    char resp[4096];
    int n = ap_read(fd, resp, (int)sizeof(resp), tmo, 100);
    close(fd);
    if (n > 0 && strstr(resp, "STAT ") && strstr(resp, "END")) {
        char line[120] = "";
        const char *p = strstr(resp, "STAT ");
        int i = 0;
        while (p && *p && *p != '\r' && *p != '\n' && i < 110) line[i++] = *p++;
        line[i] = '\0';
        char ev[140];
        snprintf(ev, sizeof(ev), "stats -> %s", line[0] ? line : "STAT ... END");
        ap_add(out, "memcached_open", "HIGH", "Unauthenticated Memcached exposed", ev,
               "Bind Memcached to localhost/private network and enable SASL");
    }
}

/* ================= RTSP (554) ================= */

static void ap_check_rtsp(const char *ip, int port, int tmo, PortAuditReport *out) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return;
    char req[256];
    snprintf(req, sizeof(req),
             "OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: ashwire-audit\r\n\r\n",
             ip, port);
    if (ap_send_all(fd, req, (int)strlen(req)) != 0) { close(fd); return; }
    char resp[1024];
    int n = ap_read(fd, resp, (int)sizeof(resp), tmo, 100);
    close(fd);
    if (n > 0 && strstr(resp, "RTSP/1.0 200")) {
        char line[100] = "";
        int i = 0;
        const char *p = resp;
        while (*p && *p != '\r' && *p != '\n' && i < 90) line[i++] = *p++;
        line[i] = '\0';
        ap_add(out, "rtsp_open", "LOW",
               "RTSP OPTIONS responded without authentication", line,
               "Enforce RTSP authentication and restrict network access");
    }
}

/* ================= SNMP (161/udp) ================= */

static int ap_snmp_build(const char *community, unsigned char *out, int cap) {
    int cl = (int)strlen(community);
    if (cap < 64 + cl) return 0;
    int off = 0;
    out[off++] = 0x30; out[off++] = 0;   /* uzunluk sonra */
    out[off++] = 0x02; out[off++] = 0x01; out[off++] = 0x01; /* version 2c */
    out[off++] = 0x04; out[off++] = (unsigned char)cl;
    memcpy(out + off, community, (size_t)cl); off += cl;

    out[off++] = 0xA0; out[off++] = 0x19; /* GetRequest */
    out[off++] = 0x02; out[off++] = 0x01; out[off++] = 0x01;
    out[off++] = 0x02; out[off++] = 0x01; out[off++] = 0x00;
    out[off++] = 0x02; out[off++] = 0x01; out[off++] = 0x00;
    out[off++] = 0x30; out[off++] = 0x0E;
    out[off++] = 0x30; out[off++] = 0x0C;
    out[off++] = 0x06; out[off++] = 0x08;
    static const unsigned char oid[8] = {0x2B,0x06,0x01,0x02,0x01,0x01,0x01,0x00};
    memcpy(out + off, oid, 8); off += 8;
    out[off++] = 0x05; out[off++] = 0x00;

    out[1] = (unsigned char)(off - 2);
    return off;
}

static void ap_check_snmp(const char *ip, int port, int tmo, PortAuditReport *out) {
    static const char *const communities[] = { "public", "private" };
    for (int ci = 0; ci < 2; ci++) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return;
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, ip, &a.sin_addr);

        unsigned char req[128];
        int rl = ap_snmp_build(communities[ci], req, (int)sizeof(req));
        if (rl <= 0) { close(fd); return; }
        if (sendto(fd, req, (size_t)rl, 0, (struct sockaddr *)&a, sizeof(a)) < 0) {
            close(fd);
            continue;
        }
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, tmo > 500 ? 500 : tmo) > 0) {
            unsigned char resp[1024];
            ssize_t n = recvfrom(fd, resp, sizeof(resp) - 1, 0, NULL, NULL);
            if (n > 10 && resp[0] == 0x30) {
                /* Yanitta community dizgisi gectiyse dogrula */
                int found = 0;
                for (ssize_t i = 0; i + (ssize_t)strlen(communities[ci]) <= n; i++) {
                    if (memcmp(resp + i, communities[ci], strlen(communities[ci])) == 0) {
                        found = 1;
                        break;
                    }
                }
                if (found) {
                    char printable[120] = "";
                    int w = 0;
                    for (ssize_t i = 0; i < n && w < 110; i++) {
                        unsigned char c = resp[i];
                        if (c >= 32 && c < 127) printable[w++] = (char)c;
                        else if (w > 0 && printable[w - 1] != ' ') printable[w++] = ' ';
                    }
                    printable[w] = '\0';
                    char ev[160];
                    snprintf(ev, sizeof(ev), "SNMPv2c community=%s yanit alindi; %s",
                             communities[ci], printable[0] ? printable : "sysDescr");
                    ap_add(out, "snmp_default_community", "HIGH",
                           "SNMP responds to default community string", ev,
                           "Migrate to SNMPv3; rotate default community strings and restrict access");
                    close(fd);
                    return;
                }
            }
        }
        close(fd);
    }
}

/* ================= HTTP hijyeni ================= */

static void ap_check_web(const char *ip, int port, int tmo, int use_tls, PortAuditReport *out) {
    char resp[16384];
    int n = ap_http_get_ex(ip, port, "/", resp, (int)sizeof(resp), tmo, use_tls);
    if (n <= 0) return;
    int st = ap_http_status(resp, n);
    if (st <= 0) return;

    if (use_tls && !ap_has_header(resp, n, "Strict-Transport-Security")) {
        char ev[120];
        snprintf(ev, sizeof(ev), "HTTPS GET / -> %d without Strict-Transport-Security", st);
        ap_add(out, "web_missing_hsts", "LOW",
               "Missing HSTS (Strict-Transport-Security) header", ev,
               "Add Strict-Transport-Security: max-age=31536000; includeSubDomains");
    }

    static const char *const hdrs[][2] = {
        { "Content-Security-Policy", "CSP" },
        { "X-Content-Type-Options", "X-Content-Type-Options" },
        { "X-Frame-Options", "X-Frame-Options" },
        { "Referrer-Policy", "Referrer-Policy" },
    };
    char missing[120] = "";
    int nmiss = 0;
    for (int i = 0; i < 4; i++) {
        if (!ap_has_header(resp, n, hdrs[i][0])) {
            nmiss++;
            if (missing[0]) strncat(missing, ", ", sizeof(missing) - strlen(missing) - 1);
            strncat(missing, hdrs[i][1], sizeof(missing) - strlen(missing) - 1);
        }
    }
    if (nmiss >= 2) {
        char ev[160];
        snprintf(ev, sizeof(ev), "%s GET / -> %d, missing: %s", use_tls ? "HTTPS" : "HTTP", st, missing);
        ap_add(out, "web_missing_headers", "LOW",
               "Missing HTTP security headers", ev,
               "Add CSP, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy headers");
    }

    const char *body = ap_http_body(resp);
    if (strstr(body, "Index of /")) {
        char ev[100];
        snprintf(ev, sizeof(ev), "GET / -> %d; govdede 'Index of /' bulundu", st);
        ap_add(out, "web_dir_listing", "MEDIUM", "Open directory listing (Index of /)", ev,
               "Disable directory indexing (Options -Indexes) and restrict access");
    }

    /* /.git/HEAD */
    char r2[2048];
    int n2 = ap_http_get_ex(ip, port, "/.git/HEAD", r2, (int)sizeof(r2), tmo, use_tls);
    if (n2 > 0 && ap_http_status(r2, n2) == 200) {
        const char *b2 = ap_http_body(r2);
        if (strncmp(b2, "ref: ", 5) == 0) {
            ap_add(out, "web_git_exposed", "HIGH", "Exposed Git repository (.git/HEAD)", b2,
                   "Remove .git from web root and deny external access");
        }
    }

    /* /.env */
    char r3[4096];
    int n3 = ap_http_get_ex(ip, port, "/.env", r3, (int)sizeof(r3), tmo, use_tls);
    if (n3 > 0 && ap_http_status(r3, n3) == 200) {
        const char *b3 = ap_http_body(r3);
        if (!ap_contains_ci(b3, "<html") && strchr(b3, '=')) {
            char keys[100] = "";
            const char *p = b3;
            int count = 0;
            while (*p && count < 3) {
                const char *nl = strchr(p, '\n');
                const char *le = nl ? nl : p + strlen(p);
                const char *eq = memchr(p, '=', (size_t)(le - p));
                if (eq && eq > p) {
                    char k[40];
                    size_t kl = (size_t)(eq - p);
                    if (kl > 0 && kl < sizeof(k)) {
                        for (size_t i = 0; i < kl; i++) {
                            unsigned char c = (unsigned char)p[i];
                            k[i] = (isalnum(c) || c == '_') ? (char)c : '?';
                        }
                        k[kl] = '\0';
                        if (keys[0]) strncat(keys, ", ", sizeof(keys) - strlen(keys) - 1);
                        strncat(keys, k, sizeof(keys) - strlen(keys) - 1);
                        count++;
                    }
                }
                if (!nl) break;
                p = nl + 1;
            }
            char ev[160];
            snprintf(ev, sizeof(ev), "GET /.env -> 200; anahtarlar: %s",
                     keys[0] ? keys : "?");
            ap_add(out, "web_env_exposed", "HIGH", "Exposed .env configuration file", ev,
                   "Remove .env from web root, rotate leaked secrets, and block access");
        }
    }
}

/* ================= TLS denetimi (opsiyonel flag) ================= */

static _Thread_local unsigned int g_ap_rng = 0;
static unsigned int ap_rand(void) {
    if (!g_ap_rng)
        g_ap_rng = (unsigned int)time(NULL) ^ ((unsigned int)getpid() << 16) ^
                   (unsigned int)(uintptr_t)&g_ap_rng ^ 0x9e3779b9u;
    g_ap_rng ^= g_ap_rng << 13;
    g_ap_rng ^= g_ap_rng >> 17;
    g_ap_rng ^= g_ap_rng << 5;
    return g_ap_rng;
}

static void ap_put16(unsigned char *p, int v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static int ap_build_client_hello(const char *sni, unsigned char *out, int cap,
                                 int maxver, int weak_only) {
    if (cap < 512) return 0;
    int p = 0;
    out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
    int rec_len = p; p += 2;
    out[p++] = 0x01;
    int hs_len = p; p += 3;
    out[p++] = (unsigned char)(maxver >> 8);
    out[p++] = (unsigned char)(maxver & 0xFF);
    for (int i = 0; i < 32; i++) out[p++] = (unsigned char)ap_rand();
    out[p++] = 32;
    for (int i = 0; i < 32; i++) out[p++] = (unsigned char)ap_rand();

    static const unsigned short suites_tls12[] = {
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc030,
        0xcca8, 0xcca9, 0x009c, 0x009d, 0x002f, 0x0035
    };
    static const unsigned short suites_tls10[] = {
        0xc013, 0xc014, 0x002f, 0x0035, 0x0033, 0x0039, 0x000a, 0x0005
    };
    static const unsigned short suites_weak[] = { 0x000a, 0x0005, 0x0004 };

    const unsigned short *suites = suites_tls12;
    int ns = (int)(sizeof(suites_tls12) / sizeof(suites_tls12[0]));
    if (weak_only) {
        suites = suites_weak; ns = 3;
    } else if (maxver == 0x0301) {
        suites = suites_tls10;
        ns = (int)(sizeof(suites_tls10) / sizeof(suites_tls10[0]));
    }

    ap_put16(out + p, ns * 2); p += 2;
    for (int i = 0; i < ns; i++) { ap_put16(out + p, suites[i]); p += 2; }
    out[p++] = 1; out[p++] = 0;

    int ext_len = p; p += 2;

    int nlen = (int)strlen(sni);
    if (nlen > 100) nlen = 100;
    ap_put16(out + p, 0x0000); p += 2;
    ap_put16(out + p, 5 + nlen); p += 2;
    ap_put16(out + p, 3 + nlen); p += 2;
    out[p++] = 0;
    ap_put16(out + p, nlen); p += 2;
    memcpy(out + p, sni, (size_t)nlen); p += nlen;

    ap_put16(out + p, 0x000a); p += 2;
    ap_put16(out + p, 6); p += 2;
    ap_put16(out + p, 4); p += 2;
    ap_put16(out + p, 0x001d); p += 2;
    ap_put16(out + p, 0x0017); p += 2;

    if (!weak_only) {
        ap_put16(out + p, 0x000b); p += 2;
        ap_put16(out + p, 2); p += 2;
        out[p++] = 1; out[p++] = 0;

        static const unsigned short sigs[] = {
            0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501
        };
        int nsig = 7;
        ap_put16(out + p, 0x000d); p += 2;
        ap_put16(out + p, 2 + nsig * 2); p += 2;
        ap_put16(out + p, nsig * 2); p += 2;
        for (int i = 0; i < nsig; i++) { ap_put16(out + p, sigs[i]); p += 2; }

        ap_put16(out + p, 0x0010); p += 2;
        ap_put16(out + p, 14); p += 2;
        ap_put16(out + p, 12); p += 2;
        out[p++] = 2; out[p++] = 'h'; out[p++] = '2';
        out[p++] = 8;
        memcpy(out + p, "http/1.1", 8); p += 8;
    }

    if (maxver == 0x0303) {
        ap_put16(out + p, 0x002b); p += 2;
        ap_put16(out + p, 3); p += 2;
        out[p++] = 2;
        ap_put16(out + p, 0x0303); p += 2;
    }

    ap_put16(out + ext_len, p - ext_len - 2);
    int hl = p - (hs_len + 3);
    out[hs_len] = (unsigned char)(hl >> 16);
    out[hs_len + 1] = (unsigned char)(hl >> 8);
    out[hs_len + 2] = (unsigned char)hl;
    int rl = p - 5;
    out[rec_len] = (unsigned char)(rl >> 8);
    out[rec_len + 1] = (unsigned char)rl;
    return p;
}

static int ap_tls_handshake(const char *ip, int port, int maxver, int weak_only,
                            int tmo, int *out_ver, int *out_cipher,
                            unsigned char **out_hs, int *out_hslen) {
    int fd = ap_connect(ip, port, tmo);
    if (fd < 0) return 0;

    unsigned char hello[600];
    int hn = ap_build_client_hello(ip, hello, (int)sizeof(hello), maxver, weak_only);
    if (hn <= 0 || ap_send_all(fd, hello, hn) != 0) { close(fd); return 0; }

    unsigned char *resp = (unsigned char *)malloc(32769);
    if (!resp) { close(fd); return 0; }
    int rn = 0;
    for (;;) {
        if (rn >= 32768) break;
        int n = ap_read(fd, (char *)resp + rn, 32768 - rn,
                        rn == 0 ? tmo : 150, 100);
        if (n <= 0) break;
        rn += n;
        if (rn > 16384) break;
    }
    close(fd);

    if (rn < 5 || resp[0] != 0x16) { free(resp); return 0; }

    unsigned char *hs = (unsigned char *)malloc(65536);
    if (!hs) { free(resp); return 0; }
    int hlen = 0;
    int off = 0;
    while (off + 5 <= rn) {
        int type = resp[off];
        int len = (resp[off + 3] << 8) | resp[off + 4];
        if (len <= 0 || off + 5 + len > rn) break;
        if (type == 22 && hlen + len <= 65536) {
            memcpy(hs + hlen, resp + off + 5, (size_t)len);
            hlen += len;
        }
        off += 5 + len;
    }
    free(resp);

    int pos = 0, got = 0, ver = 0, cipher = 0;
    while (pos + 4 <= hlen) {
        int mt = hs[pos];
        int ml = (hs[pos + 1] << 16) | (hs[pos + 2] << 8) | hs[pos + 3];
        int body = pos + 4;
        if (ml <= 0 || body + ml > hlen) break;
        if (mt == 2 && ml >= 38) {
            int q = body;
            ver = (hs[q] << 8) | hs[q + 1];
            q += 2 + 32;
            int sid = hs[q++];
            q += sid;
            if (q + 3 <= body + ml) {
                cipher = (hs[q] << 8) | hs[q + 1];
                q += 3;
                if (q + 2 <= body + ml) {
                    int extl = (hs[q] << 8) | hs[q + 1];
                    q += 2;
                    int end = q + extl;
                    if (end > body + ml) end = body + ml;
                    while (q + 4 <= end) {
                        int et = (hs[q] << 8) | hs[q + 1];
                        int el = (hs[q + 2] << 8) | hs[q + 3];
                        q += 4;
                        if (el < 0 || q + el > end) break;
                        if (et == 43 && el >= 2)
                            ver = (hs[q] << 8) | hs[q + 1];
                        q += el;
                    }
                }
            }
            got = 1;
        }
        pos = body + ml;
    }

    if (!got) { free(hs); return 0; }
    if (out_ver) *out_ver = ver;
    if (out_cipher) *out_cipher = cipher;
    if (out_hs && out_hslen) {
        *out_hs = hs;
        *out_hslen = hlen;
    } else {
        free(hs);
    }
    return 1;
}

static int ap_tls_find_cert(const unsigned char *hs, int hlen,
                            const unsigned char **der, int *derlen) {
    int pos = 0;
    while (pos + 4 <= hlen) {
        int mt = hs[pos];
        int ml = (hs[pos + 1] << 16) | (hs[pos + 2] << 8) | hs[pos + 3];
        int body = pos + 4;
        if (ml <= 0 || body + ml > hlen) break;
        if (mt == 11 && ml >= 6) {
            int q = body + 3;   /* certificate_list uzunlugu */
            if (q + 3 <= body + ml) {
                int clen = (hs[q] << 16) | (hs[q + 1] << 8) | hs[q + 2];
                q += 3;
                if (clen > 0 && q + clen <= body + ml) {
                    *der = hs + q;
                    *derlen = clen;
                    return 1;
                }
            }
        }
        pos = body + ml;
    }
    return 0;
}

#ifdef HAVE_OPENSSL
static void ap_tls_x509_checks(const unsigned char *der, int derlen,
                               const char *ip, PortAuditReport *out) {
    const unsigned char *p = der;
    X509 *cert = d2i_X509(NULL, &p, derlen);
    if (!cert) return;

    char cn[128] = "";
    X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                              cn, sizeof(cn));

    const ASN1_TIME *na = X509_get0_notAfter(cert);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    if (ASN1_TIME_to_tm(na, &tmv)) {
        time_t exp = timegm(&tmv);
        time_t now = time(NULL);
        double days = difftime(exp, now) / 86400.0;
        char when[48];
        strftime(when, sizeof(when), "%Y-%m-%d", &tmv);
        if (days < 0) {
            char ev[140];
            snprintf(ev, sizeof(ev), "notAfter=%s; CN=%s",
                     when, cn[0] ? cn : "-");
            ap_add(out, "tls_cert_expired", "HIGH",
                   "TLS certificate expired", ev,
                   "Renew the certificate and update the chain");
        } else if (days < 30.0) {
            char ev[140];
            snprintf(ev, sizeof(ev), "notAfter=%s (%.0f days left)", when, days);
            ap_add(out, "tls_cert_expiring", "MEDIUM",
                   "TLS certificate expires within 30 days", ev,
                   "Renew the certificate proactively");
        }
    }

    if (X509_NAME_cmp(X509_get_subject_name(cert),
                      X509_get_issuer_name(cert)) == 0) {
        char ev[140];
        snprintf(ev, sizeof(ev), "subject=issuer; CN=%s", cn[0] ? cn : "-");
        ap_add(out, "tls_cert_selfsigned", "MEDIUM",
               "Self-signed TLS certificate", ev,
               "Deploy a certificate signed by a trusted CA");
    }

    int hostok = X509_check_ip_asc(cert, ip, 0);
    if (hostok != 1) hostok = X509_check_host(cert, ip, 0, 0, NULL);
    if (hostok != 1) {
        char ev[150];
        snprintf(ev, sizeof(ev), "CN=%s does not match target %s",
                 cn[0] ? cn : "-", ip);
        ap_add(out, "tls_hostname_mismatch", "MEDIUM",
               "TLS certificate hostname mismatch", ev,
               "Match certificate SAN/CN entries to the target hostname");
    }
    X509_free(cert);
}
#endif

/* 1 = the port spoke TLS, so the checks say something about it */
static int ap_check_tls(const char *ip, int port, int tmo, PortAuditReport *out) {
    int ver = 0, cipher = 0, spoke = 0;
    unsigned char *hs = NULL;
    int hslen = 0;

    /* 1) TLS 1.2 (sertifika duz metin gelir) */
    if (ap_tls_handshake(ip, port, 0x0303, 0, tmo, &ver, &cipher, &hs, &hslen) == 1) {
        const unsigned char *der = NULL;
        int derlen = 0;
        spoke = 1;
        if (hs && ap_tls_find_cert(hs, hslen, &der, &derlen)) {
#ifdef HAVE_OPENSSL
            ap_tls_x509_checks(der, derlen, ip, out);
#else
            (void)der; (void)derlen;
#endif
        }
    }
    free(hs);
    hs = NULL;

    /* 2) TLS 1.0 destegi */
    ver = 0; cipher = 0;
    if (ap_tls_handshake(ip, port, 0x0301, 0, tmo, &ver, &cipher, NULL, NULL) == 1 &&
        ver == 0x0301) {
        spoke = 1;
        ap_add(out, "tls_weak_protocol", "MEDIUM",
               "TLS 1.0 supported (deprecated protocol)",
               "ClientHello TLS 1.0 -> ServerHello TLS 1.0",
               "Enforce TLS 1.2+ (preferably TLS 1.3) only");
    }

    /* 3) Zayif sifre paketi destegi */
    ver = 0; cipher = 0;
    if (ap_tls_handshake(ip, port, 0x0303, 1, tmo, &ver, &cipher, NULL, NULL) == 1) {
        spoke = 1;
        if (cipher == 0x000a || cipher == 0x0005 || cipher == 0x0004 ||
            cipher == 0x0003 || cipher == 0x0001 || cipher == 0x0002) {
            char ev[80];
            snprintf(ev, sizeof(ev),
                     "Server selected weak cipher suite: 0x%04x", cipher);
            ap_add(out, "tls_weak_cipher", "HIGH",
                   "Weak TLS cipher suite supported", ev,
                   "Disable RC4, 3DES, NULL, and EXPORT cipher suites");
        }
    }
    return spoke;
}

/* ================= Depo ================= */

#define AUDIT_STORE_MAX 4096

static platform_mutex_t g_store_lock = PTHREAD_MUTEX_INITIALIZER;
static PortAuditReport *g_store = NULL;
static int              g_store_count = 0;
static int              g_checked = 0, g_checked_tls = 0;

static void store_alloc_locked(void) {
    if (!g_store) g_store = (PortAuditReport *)calloc(AUDIT_STORE_MAX, sizeof(PortAuditReport));
}

void audit_store_clear(void) {
    platform_mutex_lock(&g_store_lock);
    g_store_count = g_checked = g_checked_tls = 0;
    platform_mutex_unlock(&g_store_lock);
}

void audit_store_clear_ip(const char *ip) {
    if (!ip || !ip[0]) return;
    platform_mutex_lock(&g_store_lock);
    if (g_store) {
        int w = 0;
        for (int i = 0; i < g_store_count; i++) {
            if (strcmp(g_store[i].target_ip, ip) != 0)
                g_store[w++] = g_store[i];
        }
        g_store_count = w;
    }
    platform_mutex_unlock(&g_store_lock);
}

int audit_store_add(const PortAuditReport *r) {
    if (!r) return 0;
    platform_mutex_lock(&g_store_lock);
    store_alloc_locked();
    int added = 0;
    if (g_store) {
        for (int i = 0; i < g_store_count; i++) {
            if (g_store[i].port == r->port && strcmp(g_store[i].target_ip, r->target_ip) == 0) {
                /* Merge new findings into existing report instead of overwriting prior findings */
                PortAuditReport *dst = &g_store[i];
                for (int k = 0; k < r->finding_count && dst->finding_count < PS_MAX_AUDIT_FINDINGS; k++) {
                    int dup = 0;
                    for (int e = 0; e < dst->finding_count; e++) {
                        if (strcmp(dst->findings[e].id, r->findings[k].id) == 0 &&
                            strcmp(dst->findings[e].title, r->findings[k].title) == 0) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup) dst->findings[dst->finding_count++] = r->findings[k];
                }
                platform_mutex_unlock(&g_store_lock);
                return 1;
            }
        }
        if (g_store_count < AUDIT_STORE_MAX) {
            g_store[g_store_count++] = *r;
            added = 1;
        }
    }
    platform_mutex_unlock(&g_store_lock);
    return added;
}

static void audit_store_note_checked(int tls) {
    platform_mutex_lock(&g_store_lock);
    g_checked++;
    g_checked_tls += tls;
    platform_mutex_unlock(&g_store_lock);
}

void audit_store_checked(int *ports, int *tls_ports) {
    platform_mutex_lock(&g_store_lock);
    *ports = g_checked;
    *tls_ports = g_checked_tls;
    platform_mutex_unlock(&g_store_lock);
}

int audit_store_count(void) {
    platform_mutex_lock(&g_store_lock);
    int n = g_store_count;
    platform_mutex_unlock(&g_store_lock);
    return n;
}

int audit_store_finding_count(void) {
    platform_mutex_lock(&g_store_lock);
    int total = 0;
    if (g_store) {
        for (int i = 0; i < g_store_count; i++)
            total += g_store[i].finding_count;
    }
    platform_mutex_unlock(&g_store_lock);
    return total;
}

int audit_store_get(PortAuditReport *out, int max) {
    if (!out || max <= 0) return 0;
    platform_mutex_lock(&g_store_lock);
    int n = 0;
    if (g_store) {
        n = g_store_count < max ? g_store_count : max;
        for (int i = 0; i < n; i++) out[i] = g_store[i];
    }
    platform_mutex_unlock(&g_store_lock);
    return n;
}

/* ================= Dispatcher ================= */

int audit_probe_port(const char *ip, int port, const char *service, int is_ssl,
                     int timeout_ms, PortAuditReport *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!ip || !ip[0] || port <= 0 || port > 65535) return 0;
    ap_copy(out->target_ip, sizeof(out->target_ip), ip);
    out->port = port;

    int tmo = timeout_ms;
    if (tmo < 250) tmo = 250;
    if (tmo > 2000) tmo = 2000;

    const char *svc = service ? service : "";
    int did = 0, spoke_tls = 0;

    if (port == 161) {
        ap_check_snmp(ip, port, tmo, out);
        did = 1;
    }
    if (port == 445 || !strcasecmp(svc, "smb") || !strcasecmp(svc, "microsoft-ds")) {
        ap_check_smb(ip, port, tmo, out);
        did = 1;
    }
    if (port == 6379 || !strcasecmp(svc, "redis")) {
        ap_check_redis(ip, port, tmo, out);
        did = 1;
    }
    if (port == 21 || !strcasecmp(svc, "ftp")) {
        ap_check_ftp(ip, port, tmo, out);
        did = 1;
    }
    if (port == 2375 || !strcasecmp(svc, "docker")) {
        ap_check_docker(ip, port, tmo, out);
        did = 1;
    }
    if (port == 9200 || !strcasecmp(svc, "elasticsearch")) {
        ap_check_elasticsearch(ip, port, tmo, out);
        did = 1;
    }
    if (port == 11211 || !strcasecmp(svc, "memcached")) {
        ap_check_memcached(ip, port, tmo, out);
        did = 1;
    }
    if (port == 554 || port == 8554 || !strcasecmp(svc, "rtsp")) {
        ap_check_rtsp(ip, port, tmo, out);
        did = 1;
    }

    int tls = is_ssl ||
        port == 443 || port == 8443 || port == 9443 || port == 465 ||
        port == 636 || port == 993 || port == 995 || port == 990 || port == 5986 ||
        !strcasecmp(svc, "https") || !strcasecmp(svc, "ssl") ||
        !strcasecmp(svc, "imaps") || !strcasecmp(svc, "smtps") ||
        !strcasecmp(svc, "ldaps");
    if (tls) {
        spoke_tls = ap_check_tls(ip, port, tmo, out);
        did = 1;
    }

    int web = !strcasecmp(svc, "http") || !strcasecmp(svc, "http-alt") ||
              !strcasecmp(svc, "http-proxy") ||
              port == 80 || port == 8080 || port == 8000 || port == 8008 ||
              port == 8081 || port == 8088 || port == 8888 || port == 3000 ||
              port == 5000 || port == 9000 || port == 9090 || port == 10000;
    int https_web = !strcasecmp(svc, "https") || port == 443 || port == 8443 || port == 9443;
    if (web || (https_web && spoke_tls)) {
        ap_check_web(ip, port, tmo, https_web ? 1 : 0, out);
        did = 1;
    }

    /* Run user & built-in custom YAML probes matching this port/service */
    sonar_yaml_run_port(ip, port, svc, tls, tmo, out);

    if (did) audit_store_note_checked(spoke_tls);
    return out->finding_count;
}
