/*
 * probe_client.h — GUI Client for Remote/Local 24/7 ashwire-probe Sensor Daemon
 */
#ifndef ASHWIRE_PROBE_CLIENT_H
#define ASHWIRE_PROBE_CLIENT_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define PROBE_MAX_LOG_LINES 32

typedef struct {
    int      connected;
    int      use_tcp;          /* 0=Unix socket, 1=TCP host:port */
    char     endpoint[192];    /* /run/ashwire-probe.sock or host:port */
    uint64_t events_rx;
    time_t   last_rx_ts;
    char     status[128];
    char     lines[PROBE_MAX_LOG_LINES][192];
    int      line_count;
} ProbeClientState;

void probe_client_init(void);
void probe_client_cleanup(void);
int  probe_client_connect(int use_tcp, const char *endpoint);
void probe_client_disconnect(void);
void probe_client_get_state(ProbeClientState *out);

#endif /* ASHWIRE_PROBE_CLIENT_H */
