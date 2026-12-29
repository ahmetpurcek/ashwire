/*
 * feed_update.h — keeps the threat lists and the CVE data fresh on its own
 */
#ifndef ASHWIRE_FEED_UPDATE_H
#define ASHWIRE_FEED_UPDATE_H

#include <time.h>

#define FEED_UPDATE_SETTING "auto_update"     /* 1 = once a day (default), 0 = only by hand */

typedef struct {
    int    running;
    time_t updated;       /* when the CVE data in use was fetched, 0 = never (sample data) */
    char   message[192];  /* outcome of the last try, "" = none since start */
} CveUpdateState;

/* Called by the engine loop. Starts what is a day old, in the background. */
void feed_update_tick(double now_sec);

/* 0 = started, 1 = already running, -1 = could not start */
int  feed_update_cve_start(void);
void feed_update_cve_state(CveUpdateState *out);

/* Ends a running CVE update and waits for it. */
void feed_update_stop(void);

#endif /* ASHWIRE_FEED_UPDATE_H */
