/*
 * log_import.h — What Suricata and Zeek found, read from their log files.
 *
 * Followed like `tail -F`: a rotated file is read to its end, then the new one. After a restart it
 * goes on where it was. Only new entries count, a log of last year raises no alerts today.
 */
#ifndef LOG_IMPORT_H
#define LOG_IMPORT_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define LOG_IMPORT_MAX 8

typedef enum { LOG_SURICATA = 0, LOG_ZEEK = 1 } LogKind;

typedef struct {
    LogKind  kind;
    char     name[32], path[200];       /* Suricata: eve.json. Zeek: its folder "current" */
    int      flows;                     /* connections, too: for a place that Ashwire does not see */
    int      ok;
    char     status[160];               /* what is wrong, in words */
    uint64_t lines, alerts, repeats, connections, broken;
    time_t   last;                      /* entry */
} LogSource;

void log_import_init(void);             /* goes on with the sources of the last time */
void log_import_cleanup(void);
/* 0 = added (or changed), -1 = refused (err) */
int  log_import_add(LogKind kind, const char *name, const char *path, int flows, char *err, size_t err_sz);
int  log_import_remove(const char *path);      /* 1 = removed */
int  log_import_list(LogSource *out, int max);

/* One round of reading, as its own thread does it every second. For tests. */
void log_import_poll(void);

#endif
