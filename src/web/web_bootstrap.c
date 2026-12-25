/*
 * web_bootstrap.c — Self-Hosted 1-Click Agent & Probe Bootstrap Distribution
 *
 * Issues short-lived (15 min) enrollment tokens and dynamically generates
 * pre-configured install scripts (Windows PowerShell, Linux/macOS sh, Probe sh)
 * plus binary downloads from <data_dir>/binaries/ (with ./dist/ dev fallback).
 */
#include "web_bootstrap.h"
#include "agent_server.h"
#include "app_config.h"
#include "platform.h"
#include "web_server.h"
#include "web_tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#define BOOT_MAX_TOKENS 32

typedef struct {
    int  used;
    BootstrapTokenInfo info;
} TokenSlot;

static TokenSlot        g_tokens[BOOT_MAX_TOKENS];
static platform_mutex_t g_boot_lock;
static int              g_boot_lock_init = 0;

static void boot_lock_ensure(void) {
    if (!g_boot_lock_init) {
        platform_mutex_init(&g_boot_lock);
        g_boot_lock_init = 1;
    }
}

void web_bootstrap_init(void) {
    boot_lock_ensure();
    platform_mutex_lock(&g_boot_lock);
    memset(g_tokens, 0, sizeof(g_tokens));
    platform_mutex_unlock(&g_boot_lock);
}

int web_bootstrap_create_token(int max_uses, BootstrapTokenInfo *out) {
    boot_lock_ensure();
    if (max_uses <= 0 || max_uses > 100) max_uses = 5;

    unsigned char raw[24];
#ifdef HAVE_OPENSSL
    if (RAND_bytes(raw, sizeof(raw)) != 1) return -1;
#else
    for (size_t i = 0; i < sizeof(raw); i++) raw[i] = (unsigned char)(rand() & 0xFF);
#endif
    static const char hx[] = "0123456789abcdef";
    char tok[65];
    for (size_t i = 0; i < sizeof(raw); i++) {
        tok[i * 2]     = hx[raw[i] >> 4];
        tok[i * 2 + 1] = hx[raw[i] & 0x0F];
    }
    tok[sizeof(raw) * 2] = '\0';

    time_t now = time(NULL);
    platform_mutex_lock(&g_boot_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < BOOT_MAX_TOKENS; i++) {
        if (!g_tokens[i].used || g_tokens[i].info.expires_at < now) { slot = i; break; }
        if (g_tokens[i].info.expires_at < g_tokens[oldest].info.expires_at) oldest = i;
    }
    if (slot < 0) slot = oldest;

    g_tokens[slot].used = 1;
    snprintf(g_tokens[slot].info.token, sizeof(g_tokens[slot].info.token), "%s", tok);
    g_tokens[slot].info.expires_at = now + BOOTSTRAP_TOKEN_TTL_SEC;
    g_tokens[slot].info.max_uses = max_uses;
    g_tokens[slot].info.uses = 0;
    if (out) *out = g_tokens[slot].info;
    platform_mutex_unlock(&g_boot_lock);
    return 0;
}

int web_bootstrap_validate_token(const char *token, int consume) {
    if (!token || strlen(token) < 32) return 0;
    boot_lock_ensure();
    time_t now = time(NULL);
    int ok = 0;
    platform_mutex_lock(&g_boot_lock);
    for (int i = 0; i < BOOT_MAX_TOKENS; i++) {
        if (!g_tokens[i].used) continue;
        if (g_tokens[i].info.expires_at < now) {
            g_tokens[i].used = 0;
            continue;
        }
        size_t len = strlen(g_tokens[i].info.token);
        if (strlen(token) == len) {
#ifdef HAVE_OPENSSL
            int eq = (CRYPTO_memcmp(g_tokens[i].info.token, token, len) == 0);
#else
            int eq = (strcmp(g_tokens[i].info.token, token) == 0);
#endif
            if (eq) {
                if (g_tokens[i].info.uses < g_tokens[i].info.max_uses) {
                    ok = 1;
                    if (consume) {
                        g_tokens[i].info.uses++;
                        if (g_tokens[i].info.uses >= g_tokens[i].info.max_uses)
                            g_tokens[i].used = 0;
                    }
                }
                break;
            }
        }
    }
    platform_mutex_unlock(&g_boot_lock);
    return ok;
}

static int sha256_file_hex(const char *path, char out[65]) {
    out[0] = '\0';
#ifndef HAVE_OPENSSL
    (void)path;
    return -1;
#else
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        fclose(f);
        return -1;
    }
    unsigned char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);
    fclose(f);
    unsigned char md[32];
    unsigned int mdlen = 0;
    int ok = (EVP_DigestFinal_ex(ctx, md, &mdlen) == 1 && mdlen == 32);
    EVP_MD_CTX_free(ctx);
    if (!ok) return -1;
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2]     = hx[md[i] >> 4];
        out[i * 2 + 1] = hx[md[i] & 0x0F];
    }
    out[64] = '\0';
    return 0;
#endif
}

static int find_binary_asset(const char *const names[], int count, char *out, size_t out_sz) {
    char bin_dir[448] = "";
    ash_data_path("binaries", bin_dir, sizeof(bin_dir));
    const char *dirs[3] = { bin_dir, "dist", "/usr/share/ashwire/binaries" };
    for (int d = 0; d < 3; d++) {
        if (!dirs[d] || !dirs[d][0]) continue;
        for (int i = 0; i < count; i++) {
            char cand[512];
            snprintf(cand, sizeof(cand), "%s/%s", dirs[d], names[i]);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode) && access(cand, R_OK) == 0) {
                snprintf(out, out_sz, "%s", cand);
                return 0;
            }
        }
    }
    return -1;
}

static int send_text_script(struct mg_connection *conn, const char *ctype, const char *body) {
    size_t len = strlen(body);
    mg_printf(conn,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: %s\r\n"
              "Content-Length: %zu\r\n"
              WEB_SEC_HEADERS
              "\r\n",
              ctype, len);
    mg_write(conn, body, len);
    return 200;
}

int web_bootstrap_handle(struct mg_connection *conn) {
    const struct mg_request_info *ri = mg_get_request_info(conn);
    const char *uri = ri->local_uri ? ri->local_uri : "";

    char tok[96] = "";
    web_get_query_param(conn, "token", tok, sizeof(tok));

    /* Scripts do not consume the final download use so script + binary download both succeed */
    int is_download = (strncmp(uri, "/bootstrap/download/", 20) == 0);
    if (!web_bootstrap_validate_token(tok, is_download ? 1 : 0)) {
        return web_send_error(conn, 403, "Invalid or expired enrollment token");
    }

    WebServerInfo wsi;
    web_server_get_info(&wsi);
    AgentServerStats ast;
    agent_server_get_stats(&ast);

    const char *lan_ip = wsi.lan_ip[0] ? wsi.lan_ip : "127.0.0.1";
    int web_port = wsi.https_port > 0 ? wsi.https_port : 8443;
    int agent_port = ast.port > 0 ? ast.port : 9444;
    const char *secret = ast.token[0] ? ast.token : "<START_AGENT_SERVER_FIRST>";
    const char *pin = ast.cert_fp[0] ? ast.cert_fp : "";

    if (strcmp(uri, "/bootstrap/install.ps1") == 0) {
        char win_path[512] = "", win_sha[65] = "";
        static const char *wc[] = { "ashwire-agent-2.0.0-win64-portable.exe", "ashwire-agent.exe" };
        if (find_binary_asset(wc, 2, win_path, sizeof(win_path)) == 0)
            sha256_file_hex(win_path, win_sha);

        AiBuf b;
        ai_buf_init(&b);
        ai_buf_appendf(&b,
            "$ErrorActionPreference = 'Stop'\n"
            "$ServerUrl = 'https://%s:%d'\n"
            "$AgentServer = '%s:%d'\n"
            "$Token = '%s'\n"
            "$Pin = '%s'\n"
            "$ExpectedSha = '%s'\n"
            "if ($Token -eq '<START_AGENT_SERVER_FIRST>') { throw 'Start the Device Agent listener in Ashwire Sensors & Agents first.' }\n"
            "$InstallDir = Join-Path $env:LOCALAPPDATA 'AshwireAgent'\n"
            "$ConfigDir  = Join-Path $env:APPDATA 'AshwireAgent'\n"
            "New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir | Out-Null\n"
            "$ExePath = Join-Path $InstallDir 'ashwire-agent.exe'\n"
            "$DlUrl = \"$ServerUrl/bootstrap/download/windows?token=%s\"\n"
            "Write-Host '[Ashwire] Downloading Windows Endpoint Agent...' -ForegroundColor Cyan\n"
            "if (Get-Command curl.exe -ErrorAction SilentlyContinue) {\n"
            "  & curl.exe -kfsSL $DlUrl -o $ExePath\n"
            "  if ($LASTEXITCODE -ne 0) { throw 'Failed to download Windows agent binary from Ashwire server.' }\n"
            "} elseif ($PSVersionTable.PSVersion.Major -ge 6) {\n"
            "  Invoke-WebRequest -SkipCertificateCheck -Uri $DlUrl -OutFile $ExePath\n"
            "} else {\n"
            "  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\n"
            "  [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }\n"
            "  Invoke-WebRequest -UseBasicParsing -Uri $DlUrl -OutFile $ExePath\n"
            "}\n"
            "if ($ExpectedSha) {\n"
            "  $ActualSha = (Get-FileHash -Algorithm SHA256 $ExePath).Hash.ToLower()\n"
            "  if ($ActualSha -ne $ExpectedSha) { Remove-Item -Force $ExePath; throw 'SHA-256 verification failed' }\n"
            "}\n"
            "$Cfg = @\"\n"
            "server=$AgentServer\n"
            "token=$Token\n"
            "pin=$Pin\n"
            "auto_connect=1\n"
            "\"@\n"
            "Set-Content -Path (Join-Path $ConfigDir 'agent.conf') -Value $Cfg -Encoding ASCII\n"
            "& $ExePath --autostart-on | Out-Null\n"
            "Start-Process -FilePath $ExePath -ArgumentList '--tray'\n"
            "Write-Host '[Ashwire] Endpoint Agent installed and running in System Tray.' -ForegroundColor Green\n",
            lan_ip, web_port, lan_ip, agent_port, secret, pin, win_sha, tok);
        int rc = send_text_script(conn, "text/plain; charset=utf-8", b.data ? b.data : "");
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(uri, "/bootstrap/install.sh") == 0) {
        char lin_path[512] = "", lin_sha[65] = "", hl_path[512] = "", hl_sha[65] = "";
        static const char *lc[] = { "ashwire-agent-2.0.0-linux-x64", "ashwire-agent" };
        static const char *hc[] = { "ashwire-agent-headless-2.0.0-linux-x64", "ashwire-agent-headless" };
        if (find_binary_asset(lc, 2, lin_path, sizeof(lin_path)) == 0) sha256_file_hex(lin_path, lin_sha);
        if (find_binary_asset(hc, 2, hl_path, sizeof(hl_path)) == 0) sha256_file_hex(hl_path, hl_sha);

        AiBuf b;
        ai_buf_init(&b);
        ai_buf_appendf(&b,
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            "SERVER_URL='https://%s:%d'\n"
            "AGENT_SERVER='%s:%d'\n"
            "SECRET='%s'\n"
            "PIN='%s'\n"
            "SHA_TRAY='%s'\n"
            "SHA_HEADLESS='%s'\n"
            "if [ \"$(id -u)\" -ne 0 ]; then echo '[Ashwire] Please run with sudo (e.g. ... | sudo sh)' >&2; exit 1; fi\n"
            "if [ \"$SECRET\" = '<START_AGENT_SERVER_FIRST>' ]; then echo '[Ashwire] Start the Device Agent listener in Ashwire first.' >&2; exit 1; fi\n"
            "command -v curl >/dev/null 2>&1 || { echo '[Ashwire] curl is required.' >&2; exit 1; }\n"
            "OS=$(uname -s | tr '[:upper:]' '[:lower:]')\n"
            "echo '[Ashwire] Installing Endpoint Agent for' \"$OS\" '...'\n"
            "if [ \"$OS\" = 'linux' ]; then\n"
            "  DL='linux-headless'; EXPECT=\"$SHA_HEADLESS\"\n"
            "  if [ -n \"${DISPLAY:-}\" ] && [ -n \"$SHA_TRAY\" ]; then DL='linux'; EXPECT=\"$SHA_TRAY\"; fi\n"
            "  curl -kfsSL \"$SERVER_URL/bootstrap/download/$DL?token=%s\" -o /usr/local/bin/ashwire-agent\n"
            "  if [ -n \"$EXPECT\" ] && command -v sha256sum >/dev/null 2>&1; then\n"
            "    ACTUAL=$(sha256sum /usr/local/bin/ashwire-agent | awk '{print $1}')\n"
            "    if [ \"$ACTUAL\" != \"$EXPECT\" ]; then rm -f /usr/local/bin/ashwire-agent; echo 'SHA-256 mismatch' >&2; exit 1; fi\n"
            "  fi\n"
            "  chmod 0755 /usr/local/bin/ashwire-agent\n"
            "  mkdir -p /etc/ashwire-agent\n"
            "  printf 'server=%%s\\ntoken=%%s\\npin=%%s\\nauto_connect=1\\n' \"$AGENT_SERVER\" \"$SECRET\" \"$PIN\" > /etc/ashwire-agent/agent.conf\n"
            "  chmod 0600 /etc/ashwire-agent/agent.conf\n"
            "  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n"
            "    cat > /etc/systemd/system/ashwire-agent.service <<EOF\n"
            "[Unit]\nDescription=Ashwire Endpoint Agent\nAfter=network-online.target\n"
            "[Service]\nType=simple\nExecStart=/usr/local/bin/ashwire-agent --headless --server \"$AGENT_SERVER\" --token \"$SECRET\"\nRestart=always\nRestartSec=5\n"
            "[Install]\nWantedBy=multi-user.target\nEOF\n"
            "    systemctl daemon-reload && systemctl enable --now ashwire-agent.service\n"
            "  fi\n"
            "  echo '[Ashwire] Linux Endpoint Agent installed and running.'\n"
            "else\n"
            "  echo '[Ashwire] Download macOS installer from' \"$SERVER_URL/bootstrap/download/macos?token=%s\"\n"
            "fi\n",
            lan_ip, web_port, lan_ip, agent_port, secret, pin, lin_sha, hl_sha, tok, tok);
        int rc = send_text_script(conn, "text/x-shellscript; charset=utf-8", b.data ? b.data : "");
        ai_buf_free(&b);
        return rc;
    }

    if (strcmp(uri, "/bootstrap/install-probe.sh") == 0) {
        char prb_path[512] = "", prb_sha[65] = "";
        static const char *pc[] = { "ashwire-probe-2.0.0-linux-x64", "ashwire-probe" };
        if (find_binary_asset(pc, 2, prb_path, sizeof(prb_path)) == 0) sha256_file_hex(prb_path, prb_sha);

        AiBuf b;
        ai_buf_init(&b);
        ai_buf_appendf(&b,
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            "SERVER_URL='https://%s:%d'\n"
            "EXPECT='%s'\n"
            "if [ \"$(id -u)\" -ne 0 ]; then echo '[Ashwire] Please run with sudo (e.g. ... | sudo sh)' >&2; exit 1; fi\n"
            "command -v curl >/dev/null 2>&1 || { echo '[Ashwire] curl is required.' >&2; exit 1; }\n"
            "echo '[Ashwire] Installing 24/7 Headless DPI Probe...'\n"
            "curl -kfsSL \"$SERVER_URL/bootstrap/download/probe?token=%s\" -o /usr/local/bin/ashwire-probe\n"
            "if [ -n \"$EXPECT\" ] && command -v sha256sum >/dev/null 2>&1; then\n"
            "  ACTUAL=$(sha256sum /usr/local/bin/ashwire-probe | awk '{print $1}')\n"
            "  if [ \"$ACTUAL\" != \"$EXPECT\" ]; then rm -f /usr/local/bin/ashwire-probe; echo 'SHA-256 mismatch' >&2; exit 1; fi\n"
            "fi\n"
            "chmod 0755 /usr/local/bin/ashwire-probe\n"
            "command -v setcap >/dev/null 2>&1 && setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/ashwire-probe || true\n"
            "echo '[Ashwire] Probe installed at /usr/local/bin/ashwire-probe.'\n",
            lan_ip, web_port, prb_sha, tok);
        int rc = send_text_script(conn, "text/x-shellscript; charset=utf-8", b.data ? b.data : "");
        ai_buf_free(&b);
        return rc;
    }

    if (is_download) {
        const char *plat = uri + 20;
        char filepath[512] = "";
        const char *dl_name = "ashwire-binary";

        if (strcmp(plat, "windows") == 0) {
            static const char *c[] = { "ashwire-agent-2.0.0-win64-portable.exe", "ashwire-agent.exe" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "ashwire-agent.exe";
        } else if (strcmp(plat, "windows-setup") == 0) {
            static const char *c[] = { "AshwireAgentSetup-2.0.0-win64.exe", "AshwireAgentSetup.exe" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "AshwireAgentSetup.exe";
        } else if (strcmp(plat, "linux") == 0) {
            static const char *c[] = { "ashwire-agent-2.0.0-linux-x64", "ashwire-agent" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "ashwire-agent";
        } else if (strcmp(plat, "linux-headless") == 0) {
            static const char *c[] = { "ashwire-agent-headless-2.0.0-linux-x64", "ashwire-agent-headless" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "ashwire-agent-headless";
        } else if (strcmp(plat, "probe") == 0) {
            static const char *c[] = { "ashwire-probe-2.0.0-linux-x64", "ashwire-probe" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "ashwire-probe";
        } else if (strcmp(plat, "macos") == 0) {
            static const char *c[] = { "AshwireAgent-2.0.0-macos-arm64.dmg", "ashwire-agent-2.0.0-macos" };
            if (find_binary_asset(c, 2, filepath, sizeof(filepath)) == 0) dl_name = "AshwireAgent.dmg";
        } else {
            return web_send_error(conn, 404, "Unknown platform");
        }

        if (!filepath[0])
            return web_send_error(conn, 404, "Prebuilt binary not staged in binaries/ or dist/");
        return web_send_file_download(conn, filepath, "application/octet-stream", dl_name);
    }

    return web_send_error(conn, 404, "Unknown bootstrap endpoint");
}
