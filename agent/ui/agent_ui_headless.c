/*
 * agent_ui_headless.c — Zero-X11 / Zero-D-Bus Headless UI Stub for Linux Servers
 *
 * Returning -1 from agent_ui_run() tells agent/main.c to seamlessly run in
 * headless CLI/daemon mode with zero GUI library dependencies.
 */
#include "agent_ui.h"

int agent_ui_run(int start_minimized) {
    (void)start_minimized;
    return -1;
}
