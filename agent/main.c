/*
 * main.c — Ashwire Cross-Platform Endpoint Agent Entry Point
 *
 * Modes:
 *   1. Desktop Tray / Menu Bar (default when launched without --server / --headless):
 *      Shows a compact GlobalProtect-style setup/status window (Server + Secret Token +
 *      Auto-Start) and minimizes silently to the OS System Tray / Menu Bar.
 *      Pass --tray (used by OS autostart) to start directly minimized in the tray.
 *   2. Headless CLI Mode (--server <ip:port> --token <secret> or --headless):
 *      Streams process/socket/DNS telemetry without opening any GUI (ideal for servers,
 *      GPO scripts, systemd units, and automated tests).
 */
#include "agent_core.h"
#include "agent_ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

static void print_usage(const char *argv0) {
    fprintf(stderr,
            "Ashwire Endpoint Agent (Zero-Driver · TLS 1.3 + HMAC-SHA256)\n"
            "Usage:\n"
            "  %s                          Open System Tray / Menu Bar app\n"
            "  %s --tray                   Start minimized in System Tray & auto-connect\n"
            "  %s --server <ip:port> --token <secret> [options]\n"
            "Options:\n"
            "  --headless                  Run in terminal/daemon mode (no GUI)\n"
            "  --pin <sha256>              Pin Ashwire server TLS certificate SHA-256\n"
            "  --cert <file>               mTLS client certificate PEM\n"
            "  --key <file>                mTLS client private key PEM\n"
            "  --ca <file>                 Local CA certificate PEM to verify server\n"
            "  --name <hostname>           Override reported hostname\n"
            "  --ip <ipv4>                 Override reported primary IP\n"
            "  --mac <AA:BB:CC:DD:EE:FF>   Override reported primary MAC\n"
            "  --interval <ms>             Poll interval in ms (default: 1000)\n"
            "  --duration <sec>            Stop cleanly after N seconds (default: 0=forever)\n"
            "  --autostart-on              Enable start at system boot\n"
            "  --autostart-off             Disable start at system boot\n"
            "  --quiet                     Suppress stderr log messages\n",
            argv0, argv0, argv0);
}

static int run_interactive_cli_setup(AgentConfig *cfg) {
    printf("=== Ashwire Endpoint Agent (CLI Setup) ===\n");
    printf("Device : %s (%s)\n", cfg->hostname, agent_os_name());
    printf("IP/MAC : %s / %s\n\n", cfg->ip, cfg->mac[0] ? cfg->mac : "unknown");

    char buf[192];
    printf("Ashwire Server [e.g. 192.168.1.10:9444]: ");
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) return 1;
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = '\0';
    if (!buf[0]) { fprintf(stderr, "Server address is required.\n"); return 1; }
    snprintf(cfg->server, sizeof(cfg->server), "%.191s", buf);

    printf("Secret Token: ");
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) return 1;
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = '\0';
    if (!buf[0]) { fprintf(stderr, "Secret token is required.\n"); return 1; }
    snprintf(cfg->token, sizeof(cfg->token), "%.127s", buf);

    cfg->auto_connect = 1;
    agent_config_save(cfg);
    printf("Configuration saved. Connecting...\n");
    return 0;
}

int main(int argc, char **argv) {
    AgentConfig cfg;
    agent_config_defaults(&cfg);

    int cli_mode = 0;
    int tray_minimized = 0;
    int duration = 0;
    int has_server_arg = 0;
    int has_token_arg = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            snprintf(cfg.server, sizeof(cfg.server), "%.191s", argv[++i]);
            has_server_arg = 1;
            cli_mode = 1;
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            snprintf(cfg.token, sizeof(cfg.token), "%.127s", argv[++i]);
            has_token_arg = 1;
            cli_mode = 1;
        } else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            snprintf(cfg.pin, sizeof(cfg.pin), "%.95s", argv[++i]);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            snprintf(cfg.client_cert, sizeof(cfg.client_cert), "%.255s", argv[++i]);
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            snprintf(cfg.client_key, sizeof(cfg.client_key), "%.255s", argv[++i]);
        } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            snprintf(cfg.ca_cert, sizeof(cfg.ca_cert), "%.255s", argv[++i]);
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            snprintf(cfg.hostname, sizeof(cfg.hostname), "%.63s", argv[++i]);
            cfg.host_override = 1;
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            snprintf(cfg.ip, sizeof(cfg.ip), "%.45s", argv[++i]);
            cfg.ip_override = 1;
        } else if (strcmp(argv[i], "--mac") == 0 && i + 1 < argc) {
            snprintf(cfg.mac, sizeof(cfg.mac), "%.17s", argv[++i]);
            cfg.mac_override = 1;
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            cfg.interval_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration = atoi(argv[++i]);
            cli_mode = 1;
        } else if (strcmp(argv[i], "--quiet") == 0) {
            cfg.quiet = 1;
        } else if (strcmp(argv[i], "--headless") == 0 || strcmp(argv[i], "--cli") == 0) {
            cli_mode = 1;
        } else if (strcmp(argv[i], "--tray") == 0 || strcmp(argv[i], "--minimized") == 0) {
            tray_minimized = 1;
        } else if (strcmp(argv[i], "--autostart-on") == 0) {
            return agent_autostart_set(1) == 0 ? 0 : 1;
        } else if (strcmp(argv[i], "--autostart-off") == 0) {
            return agent_autostart_set(0) == 0 ? 0 : 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (!cli_mode) {
        int ui_rc = agent_ui_run(tray_minimized);
        if (ui_rc >= 0) return ui_rc;
        /* Headless environment (e.g. Linux server without DISPLAY): fall back cleanly */
        cli_mode = 1;
    }

    if (!has_server_arg && !has_token_arg && !cfg.client_cert[0]) {
        if (agent_config_load(&cfg) != 0) {
            if (run_interactive_cli_setup(&cfg) != 0) return 1;
        }
    } else if (!cfg.server[0] || (!cfg.token[0] && (!cfg.client_cert[0] || !cfg.client_key[0]))) {
        fprintf(stderr, "Error: --server and (--token or --cert + --key) are required in CLI mode.\n");
        print_usage(argv[0]);
        return 1;
    }

    return agent_core_run_blocking(&cfg, duration);
}

#ifdef _WIN32
/* Allow linking with -mwindows (zero console flash on double-click) while still
 * supporting CLI flags when invoked from PowerShell / cmd.exe */
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nShowCmd) {
    (void)hInst; (void)hPrev; (void)lpCmdLine; (void)nShowCmd;
    return main(__argc, __argv);
}
#endif
