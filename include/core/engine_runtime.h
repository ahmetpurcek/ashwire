/*
 * engine_runtime.h — Headless C11 Engine Scheduler & Daemon Main Loop
 *
 * Pure C11 deterministic runtime scheduler suitable for both foreground
 * terminal execution and 24/7 systemd service operation.
 */
#ifndef ASHWIRE_ENGINE_RUNTIME_H
#define ASHWIRE_ENGINE_RUNTIME_H

#include "arp_scanner.h"

/* Initialize core orchestration hooks (AEGIS watchlist callbacks, scope state). */
void engine_runtime_init(int demo_mode);

/* Populate scope, MAC/ARP contexts, and AEGIS baseline in --demo mode. */
void engine_runtime_setup_demo(void);

/* Execute one scheduler tick at monotonic timestamp now_sec (unit-testable). */
void engine_runtime_tick(double now_sec);

/* Blocking main loop until SIGINT/SIGTERM or engine_runtime_request_stop(). */
int  engine_runtime_run(void);

/* Signal-safe stop request. */
void engine_runtime_request_stop(void);
int  engine_runtime_is_running(void);

/* Thread-safe snapshot of latest scan results maintained by the runtime loop. */
void engine_runtime_get_scan(ScanResults *out);

/* Immediately pull the latest scanner results into the runtime snapshot. */
void engine_runtime_refresh_scan(void);

#endif /* ASHWIRE_ENGINE_RUNTIME_H */
