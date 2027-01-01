/*
 * warden_verdicts.h — what people decided about alerts.
 *
 * "False alarm" on an alert is remembered: the same alert from the same device is closed when it
 * comes again. It is still written down and can be looked at, but it is not counted, notifies
 * nobody, and AEGIS does not act on it. Muting a rule is different: then there is no alert at all.
 *
 * A verdict is narrow, for hiding is dangerous:
 *   - one rule, one device (by its MAC address where it is known, so a borrowed IP address does not
 *     inherit it),
 *   - only up to the severity that was judged: the same alert, but worse, is new,
 *   - for 90 days since somebody last said so.
 */
#ifndef WARDEN_VERDICTS_H
#define WARDEN_VERDICTS_H

#include <time.h>

#define VERDICTS_MAX 512
#define VERDICT_DAYS 90

typedef struct {
    char     sig[64], who[46];     /* who: MAC or IP address */
    int      severity;             /* AshSeverity */
    time_t   since;
    unsigned held;                 /* how many came since the engine started */
    time_t   last;
} Verdict;

void verdicts_load(void);
void verdicts_reset(void);                                     /* memory only */
int  verdicts_learn(const char *sig, const char *who, int severity);   /* 0, or -1: full */
int  verdicts_forget(const char *sig, const char *who);        /* 1 = there was one */
int  verdicts_hit(const char *sig, const char *who, int severity);
int  verdicts_list(Verdict *out, int max);

#endif
