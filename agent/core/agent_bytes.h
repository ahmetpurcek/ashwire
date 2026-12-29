/*
 * agent_bytes.h — how many bytes of a connection to report.
 *
 * The kernel counts from the start of a connection. The server adds up what it
 * is told, so every byte must be reported exactly once, also when the agent
 * loses the server, repeats its list after a new login, or is restarted.
 *
 * `known` holds the connections already reported, with the totals reported so
 * far. After conn_bytes_due() the entry `c` is ready to be stored there.
 */
#ifndef AGENT_BYTES_H
#define AGENT_BYTES_H

#include "agent_common.h"

#include <string.h>

typedef struct { uint64_t tx, rx, tx_pkts, rx_pkts; } ConnBytes;

#define CONN_REPORT_ALL   0ULL             /* new login: the server wants the whole list */
#define CONN_REPORT_BUSY  65536ULL         /* online: known connections once this much is new */
#define CONN_REPORT_NEW   UINT64_MAX       /* offline: only connections not seen before */

static inline const AgentConn *find_prev_conn(const AgentConn *list, int n, const AgentConn *c) {
    for (int i = 0; i < n; i++) {
        if (list[i].proto == c->proto && list[i].is_listen == c->is_listen &&
            list[i].src_port == c->src_port && list[i].dst_port == c->dst_port &&
            list[i].pid == c->pid &&
            strcmp(list[i].dst_ip, c->dst_ip) == 0)
            return &list[i];
    }
    return NULL;
}

static inline uint64_t conn_grown(uint64_t *total, uint64_t reported) {
    if (*total > reported) return *total - reported;
    *total = reported;             /* not readable this time: keep what was reported */
    return 0;
}

/* 1 = report `c` with the bytes in `due`. `first`: the agent has just started.
 * Nobody knows how old the bytes of connections that are already open are, and
 * an earlier run may have reported them. */
static inline int conn_bytes_due(const AgentConn *known, int known_n, int first, uint64_t least,
                                 AgentConn *c, ConnBytes *due) {
    const AgentConn *p = find_prev_conn(known, known_n, c);
    if (p && c->tx_bytes > 0 && c->tx_bytes < p->tx_bytes) p = NULL;   /* same ports, new connection */
    memset(due, 0, sizeof(*due));
    if (!p) {
        if (!first) *due = (ConnBytes){c->tx_bytes, c->rx_bytes, c->tx_pkts, c->rx_pkts};
        return 1;
    }
    due->tx      = conn_grown(&c->tx_bytes, p->tx_bytes);
    due->rx      = conn_grown(&c->rx_bytes, p->rx_bytes);
    due->tx_pkts = conn_grown(&c->tx_pkts, p->tx_pkts);
    due->rx_pkts = conn_grown(&c->rx_pkts, p->rx_pkts);
    if (least == CONN_REPORT_ALL || (!c->is_listen && (due->tx >= least || due->rx >= least))) return 1;
    c->tx_bytes = p->tx_bytes;     /* small drips add up until they are worth a report */
    c->rx_bytes = p->rx_bytes;
    c->tx_pkts  = p->tx_pkts;
    c->rx_pkts  = p->rx_pkts;
    return 0;
}

/* The connection to the server broke after `done` of `n` entries: remember
 * those as reported and the others as they were before. Returns the new count. */
static inline int conn_bytes_keep(AgentConn *known, int known_n, AgentConn *cur, int n, int done) {
    int keep = done;
    for (int i = done; i < n; i++) {
        const AgentConn *p = find_prev_conn(known, known_n, &cur[i]);
        if (p) cur[keep++] = *p;
    }
    memcpy(known, cur, (size_t)keep * sizeof(AgentConn));
    return keep;
}

#endif
