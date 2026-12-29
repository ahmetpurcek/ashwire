/*
 * restore.h — Brings back what the administrator had switched on before the
 * engine stopped: watchlist, sensors, packet capture, blocks and quarantines.
 */
#ifndef ASHWIRE_RESTORE_H
#define ASHWIRE_RESTORE_H

#include "arp_scanner.h"

/* Settings (settings.conf). */
#define RESTORE_KEY_BLOCKS   "restore_blocks_on_start"     /* default 1 */
#define RESTORE_KEY_REDIRECT "restore_redirect_on_start"   /* default 0: it sends ARP to every watched device */

typedef enum {
    RESTORE_OK = 0,
    RESTORE_WAITING,   /* tried again on every engine cycle */
    RESTORE_OFF,       /* not done because of a setting */
    RESTORE_FAILED
} RestoreState;

typedef struct {
    char         what[24];
    RestoreState state;
    int          done, total;
    char         detail[160];
} RestoreItem;

#define RESTORE_MAX_ITEMS 10
typedef struct {
    long long   started_ts;
    long long   last_alive_ts;   /* 0 = first start */
    int         clean_stop;
    int         n;
    RestoreItem items[RESTORE_MAX_ITEMS];
} RestoreReport;

void restore_start(void);                       /* after engine_runtime_init() */
void restore_tick(const ScanResults *scan);     /* every 2 s: what needs the network, and remembering the capture state */
void restore_heartbeat(void);
void restore_stop(void);                        /* clean shutdown, before the modules are cleaned up */
void restore_get_report(RestoreReport *out);

/* Called where the administrator changes these. */
void restore_note_agent_listener(int port);                 /* 0 = off */
void restore_note_flow_collector(int netflow, int sflow);   /* 0,0 = off */
void restore_note_probe(const char *name, int use_tcp, const char *endpoint, int use_tls,
                        const char *token, const char *cert_pin);
void restore_forget_probe(const char *endpoint);

#endif
