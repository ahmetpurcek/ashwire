/*
 * capture_lanes.h — many hands, one decision.
 *
 * Taking a packet apart and searching it for the texts of the rules needs nothing but the packet,
 * and is most of the work: any number of threads do it side by side. What follows compares packets
 * with one another (who scans, who answers whom, which name belongs to which address). That is done
 * by one thread, in the order of arrival, so the result is the same as with a single thread. One
 * big transfer is spread as well as a thousand small ones.
 *
 *     capture thread ──▶ batches ──▶ workers: work() ──▶ one thread: judge(), in order
 */
#ifndef CAPTURE_LANES_H
#define CAPTURE_LANES_H

typedef struct CaptureLanes CaptureLanes;

typedef struct {
    void *(*slot_new)(void);
    void  (*slot_free)(void *slot);
    void  (*work)(void *slot);        /* any worker, any order */
    void  (*judge)(void *slot);       /* one thread, in order */
} LaneOps;

/* How many workers this computer should have; 0 = it has too few cores, stay with one thread.
 * ASHWIRE_CAPTURE_WORKERS overrides it (0-16). */
int  lanes_default_workers(void);

/* NULL if threads or memory cannot be had. The rest is for one thread, the one that captures. */
CaptureLanes *lanes_open(int workers, const LaneOps *ops);
void *lanes_next(CaptureLanes *l);    /* an empty slot; waits while all are in use. NULL = no memory */
void  lanes_push(CaptureLanes *l);    /* the slot is filled */
void  lanes_send(CaptureLanes *l);    /* do not wait for the batch to become full */
int   lanes_busy(const CaptureLanes *l);   /* something is not judged yet */
void  lanes_drain(CaptureLanes *l);   /* until everything is judged */
void  lanes_close(CaptureLanes *l);   /* drains first */
/* Seconds of processor time so far: the thread that judges, and a worker on average. */
void  lanes_cpu(CaptureLanes *l, double *judge, double *worker);

#endif
