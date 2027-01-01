/* capture_lanes.c — see capture_lanes.h */
#include "capture_lanes.h"

#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define BATCH   32       /* packets that change hands together: one lock for all of them */
#define BATCHES 32
#define WORKERS 16

typedef struct { void *slot[BATCH]; int n, ready; } Batch;

struct CaptureLanes {
    LaneOps         ops;
    Batch           batch[BATCHES];
    unsigned        sent, taken, judged;      /* batches so far; sent >= taken >= judged */
    int             fill;                     /* slots filled in the batch `sent`, capture thread only */
    int             stop, workers;
    pthread_mutex_t mu;
    pthread_cond_t  work, done, room;
    pthread_t       worker[WORKERS], judge;
};

static void *worker_main(void *arg) {
    CaptureLanes *l = arg;
    pthread_mutex_lock(&l->mu);
    for (;;) {
        while (l->taken == l->sent && !l->stop) pthread_cond_wait(&l->work, &l->mu);
        if (l->taken == l->sent) break;
        const unsigned at = l->taken++;
        Batch *b = &l->batch[at % BATCHES];
        pthread_mutex_unlock(&l->mu);
        for (int i = 0; i < b->n; i++) l->ops.work(b->slot[i]);
        pthread_mutex_lock(&l->mu);
        b->ready = 1;
        if (at == l->judged) pthread_cond_signal(&l->done);
    }
    pthread_mutex_unlock(&l->mu);
    return NULL;
}

static void *judge_main(void *arg) {
    CaptureLanes *l = arg;
    pthread_mutex_lock(&l->mu);
    for (;;) {
        Batch *b = &l->batch[l->judged % BATCHES];
        while (!(l->judged != l->sent && b->ready) && !(l->stop && l->judged == l->sent)) pthread_cond_wait(&l->done, &l->mu);
        if (l->judged == l->sent) break;
        pthread_mutex_unlock(&l->mu);
        for (int i = 0; i < b->n; i++) l->ops.judge(b->slot[i]);
        pthread_mutex_lock(&l->mu);
        b->ready = b->n = 0;
        l->judged++;
        pthread_cond_signal(&l->room);
    }
    pthread_mutex_unlock(&l->mu);
    return NULL;
}

int lanes_default_workers(void) {
    const char *s = getenv("ASHWIRE_CAPTURE_WORKERS");
    if (s && *s) {
        const int n = atoi(s);
        return n < 0 ? 0 : n > WORKERS ? WORKERS : n;
    }
    /* One core for the capture, one for the decisions. More than six workers find nothing to do:
     * the decisions are the limit then. */
    const long cores = sysconf(_SC_NPROCESSORS_ONLN);
    return cores < 3 ? 0 : cores > 8 ? 6 : (int)cores - 2;
}

CaptureLanes *lanes_open(int workers, const LaneOps *ops) {
    if (workers <= 0) return NULL;
    CaptureLanes *l = calloc(1, sizeof(*l));
    if (!l) return NULL;
    l->ops = *ops;
    pthread_mutex_init(&l->mu, NULL);
    pthread_cond_init(&l->work, NULL);
    pthread_cond_init(&l->done, NULL);
    pthread_cond_init(&l->room, NULL);
    if (pthread_create(&l->judge, NULL, judge_main, l) != 0) {
        free(l);
        return NULL;
    }
    while (l->workers < workers && l->workers < WORKERS && pthread_create(&l->worker[l->workers], NULL, worker_main, l) == 0) l->workers++;
    if (!l->workers) { lanes_close(l); return NULL; }
    return l;
}

void *lanes_next(CaptureLanes *l) {
    Batch *b = &l->batch[l->sent % BATCHES];       /* only this thread changes `sent` */
    if (!l->fill) {
        pthread_mutex_lock(&l->mu);
        while (l->sent - l->judged == BATCHES) pthread_cond_wait(&l->room, &l->mu);
        pthread_mutex_unlock(&l->mu);
    }
    if (!b->slot[l->fill]) b->slot[l->fill] = l->ops.slot_new();
    return b->slot[l->fill];
}

void lanes_push(CaptureLanes *l) {
    if (++l->fill == BATCH) lanes_send(l);
}

void lanes_send(CaptureLanes *l) {
    if (!l->fill) return;
    pthread_mutex_lock(&l->mu);
    l->batch[l->sent % BATCHES].n = l->fill;
    l->sent++;
    pthread_cond_signal(&l->work);
    pthread_mutex_unlock(&l->mu);
    l->fill = 0;
}

int lanes_busy(const CaptureLanes *l) {
    CaptureLanes *m = (CaptureLanes *)l;
    pthread_mutex_lock(&m->mu);
    const int busy = l->fill || l->judged != l->sent;
    pthread_mutex_unlock(&m->mu);
    return busy;
}

void lanes_drain(CaptureLanes *l) {
    lanes_send(l);
    pthread_mutex_lock(&l->mu);
    while (l->judged != l->sent) pthread_cond_wait(&l->room, &l->mu);
    pthread_mutex_unlock(&l->mu);
}

void lanes_close(CaptureLanes *l) {
    if (!l) return;
    if (l->workers) lanes_drain(l);
    pthread_mutex_lock(&l->mu);
    l->stop = 1;
    pthread_cond_broadcast(&l->work);
    pthread_cond_broadcast(&l->done);
    pthread_mutex_unlock(&l->mu);
    for (int i = 0; i < l->workers; i++) pthread_join(l->worker[i], NULL);
    pthread_join(l->judge, NULL);
    for (int b = 0; b < BATCHES; b++)
        for (int i = 0; i < BATCH; i++)
            if (l->batch[b].slot[i]) l->ops.slot_free(l->batch[b].slot[i]);
    pthread_mutex_destroy(&l->mu);
    pthread_cond_destroy(&l->work);
    pthread_cond_destroy(&l->done);
    pthread_cond_destroy(&l->room);
    free(l);
}

static double cpu_of(pthread_t t) {
    clockid_t c;
    struct timespec ts;
    return pthread_getcpuclockid(t, &c) == 0 && clock_gettime(c, &ts) == 0 ? (double)ts.tv_sec + ts.tv_nsec / 1e9 : 0.0;
}

void lanes_cpu(CaptureLanes *l, double *judge, double *worker) {
    *judge = cpu_of(l->judge);
    *worker = 0.0;
    for (int i = 0; i < l->workers; i++) *worker += cpu_of(l->worker[i]) / l->workers;
}
