/*
 * agent_windows.c — Zero-Driver, Zero-DLL Native Win32 Collector + Schannel TLS + BCrypt HMAC
 *
 * Cross-compiles cleanly with x86_64-w64-mingw32-gcc using only standard Windows
 * system libraries (-lws2_32 -liphlpapi -lsecur32 -lcrypt32 -lbcrypt -ladvapi32).
 * Zero Npcap, zero OpenSSL DLLs.
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0601
#include "agent_common.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sspi.h>
#include <schannel.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *agent_os_name(void) { return "windows"; }

void agent_sleep_ms(int ms) {
    if (ms > 0) Sleep((DWORD)ms);
}

void agent_get_hostname(char *out, size_t sz) {
    DWORD n = (DWORD)(sz - 1);
    if (!GetComputerNameA(out, &n) || !out[0])
        snprintf(out, sz, "windows-host");
}

static void wsa_ensure(void) {
    static int init = 0;
    if (!init) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        init = 1;
    }
}

void agent_get_primary_ip(char *out, size_t sz) {
    wsa_ensure();
    snprintf(out, sz, "127.0.0.1");
    ULONG buflen = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buflen);
    if (!addrs) return;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                             NULL, addrs, &buflen) == ERROR_SUCCESS) {
        for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
                continue;
            for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
                    char ip[46] = {0};
                    if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) &&
                        strncmp(ip, "127.", 4) != 0 && strncmp(ip, "169.254.", 8) != 0) {
                        snprintf(out, sz, "%s", ip);
                        free(addrs);
                        return;
                    }
                }
            }
        }
    }
    free(addrs);
}

void agent_get_primary_mac(char *out, size_t sz) {
    if (!out || sz < 18) return;
    out[0] = '\0';
    wsa_ensure();
    ULONG buflen = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buflen);
    if (!addrs) return;
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                             NULL, addrs, &buflen) == ERROR_SUCCESS) {
        /* Prefer adapter carrying our primary non-loopback/non-APIPA IPv4 */
        for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                a->PhysicalAddressLength != 6)
                continue;
            for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
                    char ip[46] = {0};
                    if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) &&
                        strncmp(ip, "127.", 4) != 0 && strncmp(ip, "169.254.", 8) != 0) {
                        const BYTE *m = a->PhysicalAddress;
                        snprintf(out, sz, "%02X:%02X:%02X:%02X:%02X:%02X",
                                 m[0], m[1], m[2], m[3], m[4], m[5]);
                        free(addrs);
                        return;
                    }
                }
            }
        }
        /* Fallback: first physical up adapter */
        for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                a->PhysicalAddressLength != 6)
                continue;
            const BYTE *m = a->PhysicalAddress;
            if (m[0] || m[1] || m[2] || m[3] || m[4] || m[5]) {
                snprintf(out, sz, "%02X:%02X:%02X:%02X:%02X:%02X",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
                break;
            }
        }
    }
    free(addrs);
}

int agent_random_bytes(unsigned char *out, size_t n) {
    return BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

int agent_config_path(char *out, size_t sz) {
    if (!out || sz < 32) return -1;
    char appdata[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata));
    char dir[MAX_PATH] = {0};
    if (n > 0 && n < sizeof(appdata)) {
        snprintf(dir, sizeof(dir), "%s\\Ashwire", appdata);
    } else {
        snprintf(dir, sizeof(dir), ".");
    }
    CreateDirectoryA(dir, NULL);
    snprintf(out, sz, "%s\\agent.conf", dir);
    return 0;
}

static const char *WIN_RUN_SUBKEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char *WIN_RUN_VAL    = "AshwireAgent";

int agent_autostart_get(void) {
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, WIN_RUN_SUBKEY, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return 0;
    DWORD type = 0, cb = 0;
    LONG rc = RegQueryValueExA(hk, WIN_RUN_VAL, NULL, &type, NULL, &cb);
    RegCloseKey(hk);
    return (rc == ERROR_SUCCESS && cb > 0) ? 1 : 0;
}

int agent_autostart_set(int enabled) {
    HKEY hk = NULL;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, WIN_RUN_SUBKEY, 0, NULL, 0,
                        KEY_WRITE, NULL, &hk, NULL) != ERROR_SUCCESS)
        return -1;
    LONG rc;
    if (!enabled) {
        rc = RegDeleteValueA(hk, WIN_RUN_VAL);
        RegCloseKey(hk);
        return (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) ? 0 : -1;
    }
    char exe[MAX_PATH] = {0};
    if (GetModuleFileNameA(NULL, exe, sizeof(exe)) == 0) {
        RegCloseKey(hk);
        return -1;
    }
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --tray", exe);
    rc = RegSetValueExA(hk, WIN_RUN_VAL, 0, REG_SZ,
                        (const BYTE *)cmd, (DWORD)(strlen(cmd) + 1));
    RegCloseKey(hk);
    return (rc == ERROR_SUCCESS) ? 0 : -1;
}

static void win_proc_info(DWORD pid, char *proc, size_t psz,
                          char *user, size_t usz, char *exe, size_t esz) {
    proc[0] = user[0] = exe[0] = '\0';
    if (pid == 0) { snprintf(proc, psz, "System Idle"); return; }
    if (pid == 4) { snprintf(proc, psz, "System"); snprintf(user, usz, "SYSTEM"); return; }
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return;
    DWORD elen = (DWORD)(esz - 1);
    if (QueryFullProcessImageNameA(hp, 0, exe, &elen)) {
        const char *base = strrchr(exe, '\\');
        snprintf(proc, psz, "%s", base ? base + 1 : exe);
    }
    HANDLE tok = NULL;
    if (OpenProcessToken(hp, TOKEN_QUERY, &tok)) {
        DWORD tlen = 0;
        GetTokenInformation(tok, TokenUser, NULL, 0, &tlen);
        if (tlen > 0 && tlen < 4096) {
            TOKEN_USER *tu = (TOKEN_USER *)malloc(tlen);
            if (tu && GetTokenInformation(tok, TokenUser, tu, tlen, &tlen)) {
                char uname[64] = {0}, dom[64] = {0};
                DWORD ulen = sizeof(uname) - 1, dlen = sizeof(dom) - 1;
                SID_NAME_USE use;
                if (LookupAccountSidA(NULL, tu->User.Sid, uname, &ulen, dom, &dlen, &use))
                    snprintf(user, usz, "%.31s", uname);
            }
            free(tu);
        }
        CloseHandle(tok);
    }
    CloseHandle(hp);
}

int agent_collect_conns(AgentConn *out, int max) {
    if (!out || max <= 0) return 0;
    wsa_ensure();
    int n = 0;

    /* TCP IPv4 with owner PID */
    DWORD sz = 0;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (sz > 0) {
        PMIB_TCPTABLE_OWNER_PID tbl = (PMIB_TCPTABLE_OWNER_PID)malloc(sz);
        if (tbl && GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            for (DWORD i = 0; i < tbl->dwNumEntries && n < max; i++) {
                MIB_TCPROW_OWNER_PID *r = &tbl->table[i];
                int is_listen = (r->dwState == MIB_TCP_STATE_LISTEN);
                if (!is_listen && r->dwState != MIB_TCP_STATE_ESTAB && r->dwState != MIB_TCP_STATE_SYN_SENT)
                    continue;
                AgentConn *c = &out[n];
                memset(c, 0, sizeof(*c));
                struct in_addr sa = { .s_addr = r->dwLocalAddr };
                struct in_addr da = { .s_addr = r->dwRemoteAddr };
                inet_ntop(AF_INET, &sa, c->src_ip, sizeof(c->src_ip));
                inet_ntop(AF_INET, &da, c->dst_ip, sizeof(c->dst_ip));
                c->src_port = ntohs((uint16_t)r->dwLocalPort);
                c->dst_port = is_listen ? 0 : ntohs((uint16_t)r->dwRemotePort);
                c->proto = 6;
                c->is_listen = (uint8_t)(is_listen ? 1 : 0);
                snprintf(c->state, sizeof(c->state), "%s",
                         is_listen ? "LISTEN" : (r->dwState == MIB_TCP_STATE_SYN_SENT ? "SYN_SENT" : "ESTAB"));
                c->pid = (uint32_t)r->dwOwningPid;
                win_proc_info(r->dwOwningPid, c->proc, sizeof(c->proc),
                              c->user, sizeof(c->user), c->exe, sizeof(c->exe));
                n++;
            }
        }
        free(tbl);
    }

    /* TCP IPv6 with owner PID */
    sz = 0;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (sz > 0) {
        PMIB_TCP6TABLE_OWNER_PID tbl6 = (PMIB_TCP6TABLE_OWNER_PID)malloc(sz);
        if (tbl6 && GetExtendedTcpTable(tbl6, &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            for (DWORD i = 0; i < tbl6->dwNumEntries && n < max; i++) {
                MIB_TCP6ROW_OWNER_PID *r = &tbl6->table[i];
                int is_listen = (r->dwState == MIB_TCP_STATE_LISTEN);
                if (!is_listen && r->dwState != MIB_TCP_STATE_ESTAB && r->dwState != MIB_TCP_STATE_SYN_SENT)
                    continue;
                AgentConn *c = &out[n];
                memset(c, 0, sizeof(*c));
                inet_ntop(AF_INET6, r->ucLocalAddr, c->src_ip, sizeof(c->src_ip));
                inet_ntop(AF_INET6, r->ucRemoteAddr, c->dst_ip, sizeof(c->dst_ip));
                c->src_port = ntohs((uint16_t)r->dwLocalPort);
                c->dst_port = is_listen ? 0 : ntohs((uint16_t)r->dwRemotePort);
                c->proto = 6;
                c->is_listen = (uint8_t)(is_listen ? 1 : 0);
                snprintf(c->state, sizeof(c->state), "%s",
                         is_listen ? "LISTEN" : (r->dwState == MIB_TCP_STATE_SYN_SENT ? "SYN_SENT" : "ESTAB"));
                c->pid = (uint32_t)r->dwOwningPid;
                win_proc_info(r->dwOwningPid, c->proc, sizeof(c->proc),
                              c->user, sizeof(c->user), c->exe, sizeof(c->exe));
                n++;
            }
        }
        free(tbl6);
    }

    /* UDP IPv4 listeners with owner PID */
    sz = 0;
    GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (sz > 0) {
        PMIB_UDPTABLE_OWNER_PID utbl = (PMIB_UDPTABLE_OWNER_PID)malloc(sz);
        if (utbl && GetExtendedUdpTable(utbl, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            for (DWORD i = 0; i < utbl->dwNumEntries && n < max; i++) {
                MIB_UDPROW_OWNER_PID *r = &utbl->table[i];
                uint16_t lp = ntohs((uint16_t)r->dwLocalPort);
                if (lp == 0) continue;
                AgentConn *c = &out[n];
                memset(c, 0, sizeof(*c));
                struct in_addr sa = { .s_addr = r->dwLocalAddr };
                inet_ntop(AF_INET, &sa, c->src_ip, sizeof(c->src_ip));
                snprintf(c->dst_ip, sizeof(c->dst_ip), "0.0.0.0");
                c->src_port = lp;
                c->proto = 17;
                c->is_listen = 1;
                snprintf(c->state, sizeof(c->state), "LISTEN");
                c->pid = (uint32_t)r->dwOwningPid;
                win_proc_info(r->dwOwningPid, c->proc, sizeof(c->proc),
                              c->user, sizeof(c->user), c->exe, sizeof(c->exe));
                n++;
            }
        }
        free(utbl);
    }
    return n;
}

typedef struct _WIN_DNS_CACHE_ENTRY {
    struct _WIN_DNS_CACHE_ENTRY *pNext;
    PWSTR pszName;
    unsigned short wType;
    unsigned short wDataLength;
    unsigned long dwFlags;
} WIN_DNS_CACHE_ENTRY;
typedef int (WINAPI *fn_DnsGetCacheDataTable)(WIN_DNS_CACHE_ENTRY **);

int agent_collect_dns(AgentDnsItem *out, int max) {
    if (!out || max <= 0) return 0;
    HMODULE mod = LoadLibraryA("dnsapi.dll");
    if (!mod) return 0;
    fn_DnsGetCacheDataTable fn = (fn_DnsGetCacheDataTable)GetProcAddress(mod, "DnsGetCacheDataTable");
    int n = 0;
    if (fn) {
        WIN_DNS_CACHE_ENTRY *head = NULL;
        if (fn(&head) && head) {
            for (WIN_DNS_CACHE_ENTRY *e = head; e && n < max; e = e->pNext) {
                if (!e->pszName) continue;
                char name[160] = {0};
                if (WideCharToMultiByte(CP_UTF8, 0, e->pszName, -1, name, sizeof(name) - 1, NULL, NULL) > 0 &&
                    strchr(name, '.')) {
                    snprintf(out[n].query, sizeof(out[n].query), "%s", name);
                    snprintf(out[n].proc, sizeof(out[n].proc), "dnscache");
                    n++;
                }
            }
        }
    }
    FreeLibrary(mod);
    return n;
}

/* ---------- Native Win32 Schannel TLS 1.2/1.3 Client ---------- */

struct AgentTlsConn {
    SOCKET                  sock;
    CredHandle              cred;
    CtxtHandle              ctxt;
    SecPkgContext_StreamSizes sizes;
    int                     has_cred;
    int                     has_ctxt;
    uint8_t                 enc_buf[32768];
    size_t                  enc_len;
    uint8_t                 plain_buf[32768];
    size_t                  plain_off;
    size_t                  plain_len;
};

static int sock_send_raw(SOCKET s, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = send(s, (const char *)(buf + off), (int)(len - off), 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    uint8_t md[32];
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return -1;
    if (BCryptCreateHash(alg, &hh, NULL, 0, NULL, 0, 0) != 0) { BCryptCloseAlgorithmProvider(alg, 0); return -1; }
    BCryptHashData(hh, (PUCHAR)data, (ULONG)len, 0);
    BCryptFinishHash(hh, md, sizeof(md), 0);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hx[md[i] >> 4];
        out_hex[i * 2 + 1] = hx[md[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return 0;
}

static void win_norm_hex(const char *in, char *out, size_t sz) {
    size_t o = 0;
    if (in) for (; *in && o + 1 < sz; in++)
        if (isxdigit((unsigned char)*in)) out[o++] = (char)tolower((unsigned char)*in);
    out[o] = '\0';
}

AgentTlsConn *agent_tls_connect(const char *host, const char *port,
                                const char *expected_pin_hex,
                                char *err_out, size_t err_sz) {
    wsa_ensure();
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        if (err_out) snprintf(err_out, err_sz, "DNS resolution failed");
        return NULL;
    }
    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD tv = 4000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) {
        if (err_out) snprintf(err_out, err_sz, "TCP connect failed");
        return NULL;
    }

    AgentTlsConn *c = (AgentTlsConn *)calloc(1, sizeof(AgentTlsConn));
    c->sock = s;

    SCHANNEL_CRED scred;
    memset(&scred, 0, sizeof(scred));
    scred.dwVersion = SCHANNEL_CRED_VERSION;
    scred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    if (AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL,
                                  &scred, NULL, NULL, &c->cred, NULL) != SEC_E_OK) {
        if (err_out) snprintf(err_out, err_sz, "Schannel AcquireCredentialsHandle failed");
        closesocket(s); free(c); return NULL;
    }
    c->has_cred = 1;

    DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                  ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                  ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD out_flags = 0;

    SecBuffer out_b = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc out_d = { SECBUFFER_VERSION, 1, &out_b };
    SECURITY_STATUS st = InitializeSecurityContextA(
        &c->cred, NULL, (SEC_CHAR *)host, flags, 0, 0, NULL, 0,
        &c->ctxt, &out_d, &out_flags, NULL);
    if (st != SEC_I_CONTINUE_NEEDED) {
        if (err_out) snprintf(err_out, err_sz, "Schannel init failed");
        agent_tls_close(c); return NULL;
    }
    c->has_ctxt = 1;
    if (out_b.cbBuffer > 0 && out_b.pvBuffer) {
        int rc = sock_send_raw(c->sock, (const uint8_t *)out_b.pvBuffer, out_b.cbBuffer);
        FreeContextBuffer(out_b.pvBuffer);
        if (rc != 0) { agent_tls_close(c); return NULL; }
    }

    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (c->enc_len == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (c->enc_len >= sizeof(c->enc_buf)) { agent_tls_close(c); return NULL; }
            int r = recv(c->sock, (char *)(c->enc_buf + c->enc_len),
                         (int)(sizeof(c->enc_buf) - c->enc_len), 0);
            if (r <= 0) {
                if (err_out) snprintf(err_out, err_sz, "TLS handshake recv failed");
                agent_tls_close(c); return NULL;
            }
            c->enc_len += (size_t)r;
        }
        SecBuffer in_b[2] = {
            { (unsigned long)c->enc_len, SECBUFFER_TOKEN, c->enc_buf },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc in_d = { SECBUFFER_VERSION, 2, in_b };
        out_b.cbBuffer = 0; out_b.BufferType = SECBUFFER_TOKEN; out_b.pvBuffer = NULL;
        st = InitializeSecurityContextA(&c->cred, &c->ctxt, (SEC_CHAR *)host, flags, 0, 0,
                                        &in_d, 0, NULL, &out_d, &out_flags, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
        if (out_b.cbBuffer > 0 && out_b.pvBuffer) {
            int rc = sock_send_raw(c->sock, (const uint8_t *)out_b.pvBuffer, out_b.cbBuffer);
            FreeContextBuffer(out_b.pvBuffer);
            if (rc != 0) { agent_tls_close(c); return NULL; }
        }
        if (in_b[1].BufferType == SECBUFFER_EXTRA && in_b[1].cbBuffer > 0) {
            memmove(c->enc_buf, c->enc_buf + (c->enc_len - in_b[1].cbBuffer), in_b[1].cbBuffer);
            c->enc_len = in_b[1].cbBuffer;
        } else {
            c->enc_len = 0;
        }
        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
            if (err_out) snprintf(err_out, err_sz, "TLS handshake rejected (0x%lx)", (unsigned long)st);
            agent_tls_close(c); return NULL;
        }
    }

    if (QueryContextAttributesA(&c->ctxt, SECPKG_ATTR_STREAM_SIZES, &c->sizes) != SEC_E_OK) {
        agent_tls_close(c); return NULL;
    }

    /* Optional SHA-256 certificate pin verification */
    if (expected_pin_hex && expected_pin_hex[0]) {
        PCCERT_CONTEXT pcert = NULL;
        char got[65] = {0}, want[96] = {0};
        win_norm_hex(expected_pin_hex, want, sizeof(want));
        if (QueryContextAttributesA(&c->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &pcert) == SEC_E_OK && pcert) {
            sha256_bytes_hex(pcert->pbCertEncoded, pcert->cbCertEncoded, got);
            CertFreeCertificateContext(pcert);
        }
        if (!got[0] || _stricmp(got, want) != 0) {
            if (err_out) snprintf(err_out, err_sz, "TLS cert pin mismatch");
            agent_tls_close(c); return NULL;
        }
    }
    return c;
}

int agent_tls_send_all(AgentTlsConn *c, const char *data, size_t len) {
    if (!c || !c->has_ctxt) return -1;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > c->sizes.cbMaximumMessage) chunk = c->sizes.cbMaximumMessage;
        size_t total = c->sizes.cbHeader + chunk + c->sizes.cbTrailer;
        uint8_t *buf = (uint8_t *)malloc(total);
        if (!buf) return -1;
        memcpy(buf + c->sizes.cbHeader, data + off, chunk);
        SecBuffer sb[4] = {
            { c->sizes.cbHeader, SECBUFFER_STREAM_HEADER, buf },
            { (unsigned long)chunk, SECBUFFER_DATA, buf + c->sizes.cbHeader },
            { c->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, buf + c->sizes.cbHeader + chunk },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc sd = { SECBUFFER_VERSION, 4, sb };
        if (EncryptMessage(&c->ctxt, 0, &sd, 0) != SEC_E_OK) { free(buf); return -1; }
        int rc = sock_send_raw(c->sock, buf, sb[0].cbBuffer + sb[1].cbBuffer + sb[2].cbBuffer);
        free(buf);
        if (rc != 0) return -1;
        off += chunk;
    }
    return 0;
}

static int win_tls_fill_plain(AgentTlsConn *c) {
    while (c->plain_off >= c->plain_len) {
        c->plain_off = c->plain_len = 0;
        if (c->enc_len == 0) {
            int r = recv(c->sock, (char *)c->enc_buf, (int)sizeof(c->enc_buf), 0);
            if (r <= 0) return -1;
            c->enc_len = (size_t)r;
        }
        SecBuffer sb[4] = {
            { (unsigned long)c->enc_len, SECBUFFER_DATA, c->enc_buf },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc sd = { SECBUFFER_VERSION, 4, sb };
        SECURITY_STATUS st = DecryptMessage(&c->ctxt, &sd, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            if (c->enc_len >= sizeof(c->enc_buf)) return -1;
            int r = recv(c->sock, (char *)(c->enc_buf + c->enc_len),
                         (int)(sizeof(c->enc_buf) - c->enc_len), 0);
            if (r <= 0) return -1;
            c->enc_len += (size_t)r;
            continue;
        }
        if (st != SEC_E_OK) return -1;
        size_t extra_len = 0;
        uint8_t *extra_ptr = NULL;
        for (int i = 0; i < 4; i++) {
            if (sb[i].BufferType == SECBUFFER_DATA && sb[i].cbBuffer > 0) {
                size_t copy = sb[i].cbBuffer < sizeof(c->plain_buf) ? sb[i].cbBuffer : sizeof(c->plain_buf);
                memcpy(c->plain_buf, sb[i].pvBuffer, copy);
                c->plain_len = copy;
            } else if (sb[i].BufferType == SECBUFFER_EXTRA && sb[i].cbBuffer > 0) {
                extra_ptr = (uint8_t *)sb[i].pvBuffer;
                extra_len = sb[i].cbBuffer;
            }
        }
        if (extra_ptr && extra_len > 0) {
            memmove(c->enc_buf, extra_ptr, extra_len);
            c->enc_len = extra_len;
        } else {
            c->enc_len = 0;
        }
    }
    return 0;
}

int agent_tls_readline(AgentTlsConn *c, char *out, size_t outsz) {
    if (!c || !out || outsz == 0) return -1;
    size_t len = 0;
    while (len + 1 < outsz) {
        if (c->plain_off >= c->plain_len) {
            if (win_tls_fill_plain(c) != 0) return -1;
        }
        char ch = (char)c->plain_buf[c->plain_off++];
        if (ch == '\n') { out[len] = '\0'; return (int)len; }
        if (ch != '\r') out[len++] = ch;
    }
    out[len] = '\0';
    return (int)len;
}

void agent_tls_close(AgentTlsConn *c) {
    if (!c) return;
    if (c->has_ctxt) DeleteSecurityContext(&c->ctxt);
    if (c->has_cred) FreeCredentialsHandle(&c->cred);
    if (c->sock != INVALID_SOCKET) closesocket(c->sock);
    free(c);
}

int agent_hmac_sha256_hex(const char *key, const char *msg, char out_hex[65]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    uint8_t mac[32];
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
        return -1;
    if (BCryptCreateHash(alg, &hh, NULL, 0, (PUCHAR)key, (ULONG)strlen(key), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return -1;
    }
    BCryptHashData(hh, (PUCHAR)msg, (ULONG)strlen(msg), 0);
    BCryptFinishHash(hh, mac, sizeof(mac), 0);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hx[mac[i] >> 4];
        out_hex[i * 2 + 1] = hx[mac[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return 0;
}

const char *agent_telemetry_mode(void) { return "iphlpapi+win32"; }
void agent_kernel_events_start(void) {}
void agent_kernel_events_stop(void) {}
int  agent_collect_execs(AgentExecItem *out, int max) { (void)out; (void)max; return 0; }
int  agent_spool_path(char *out, size_t sz) {
    char cfg[512];
    if (agent_config_path(cfg, sizeof(cfg)) != 0) return -1;
    char *sep = strrchr(cfg, '\\');
    if (!sep) sep = strrchr(cfg, '/');
    if (!sep) return -1;
    *sep = '\0';
    snprintf(out, sz, "%s\\agent_spool.jsonl", cfg);
    return 0;
}
AgentTlsConn *agent_tls_connect_mtls(const char *host, const char *port,
                                     const char *expected_pin_hex,
                                     const char *client_cert_path,
                                     const char *client_key_path,
                                     const char *ca_cert_path,
                                     char *err_out, size_t err_sz) {
    (void)client_cert_path; (void)client_key_path; (void)ca_cert_path;
    return agent_tls_connect(host, port, expected_pin_hex, err_out, err_sz);
}
