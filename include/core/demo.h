/*
 * demo.h — Ashwire Demo / Showcase Mode (--demo)
 *
 * Populates all backend engines (ARP discovery, ATLAS, WARDEN, SIPHON, SONAR,
 * ARBITER, AEGIS, DOSSIER) with consistent synthetic lab data without touching
 * real network sockets, iptables/tc rules, or disk config/DB files.
 */
#ifndef DEMO_H
#define DEMO_H

int  demo_is_active(void);
void demo_set_active(int active);

/* Populate all backend engines with synthetic demo data (after init). */
void demo_init_all(void);

/* Periodic tick: feeds live packet stream, ATLAS pulses, and counters. */
void demo_tick(double now_sec);

#endif /* DEMO_H */
