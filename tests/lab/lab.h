/*
 * lab.h — Ashwire Lab: offline behaviour tests against synthetic devices and traffic
 *
 * Safety contract, enforced by lab_isolate() before any engine code runs:
 *   - the process lives in its own network namespace with nothing but `lo`,
 *     so no packet can reach a real network even if a test is wrong;
 *   - config, data and home directories are throwaway directories.
 * If the kernel refuses the namespace the test exits 77 (CTest: "skipped")
 * instead of running without isolation.
 *
 * Reporting:
 *   LAB_CHECK          must hold; a failure fails the test.
 *   LAB_KNOWN_DEFECT   states the CORRECT behaviour for a defect that exists
 *                      today. While the defect exists it prints XFAIL and the
 *                      test stays green. Once the product is fixed it prints
 *                      XPASS and FAILS, so the marker has to be turned into a
 *                      LAB_CHECK. ASHWIRE_LAB_STRICT=1 makes XFAIL fail too
 *                      (use it as a release gate).
 *   LAB_NOTE           prints a measured value without judging it.
 */
#ifndef ASHWIRE_LAB_H
#define ASHWIRE_LAB_H

#include "arp_scanner.h"
#include "dossier.h"
#include "warden.h"

#include <stddef.h>

#define LAB_SKIP 77

void lab_isolate(const char *test_name);
/* Give the private loopback one more address. 0 on success. */
int  lab_add_address(int n, const char *ip);   /* call first in main() */
int  lab_finish(void);                     /* return this from main() */

const char *lab_dir(void);                 /* throwaway root, removed by lab_finish */
void lab_path(char *out, size_t sz, const char *rel);

void lab_section(const char *title);
int  lab_check_(int ok, const char *file, int line, const char *expr, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));
int  lab_known_defect_(int ok, const char *file, int line, const char *id, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));
void lab_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#define LAB_CHECK(cond, ...)            lab_check_(!!(cond), __FILE__, __LINE__, #cond, __VA_ARGS__)
#define LAB_KNOWN_DEFECT(id, cond, ...) lab_known_defect_(!!(cond), __FILE__, __LINE__, id, __VA_ARGS__)

/* Engine lifecycle: same module order as src/main.c, without the web server
 * and without the active ARP sweep thread. */
void lab_engine_start(void);
void lab_engine_stop(void);
/* Publish mock devices as the discovery result and let the runtime pick it up. */
void lab_engine_set_devices(const ScanResults *scan);
/* Advance the runtime scheduler by `seconds` of its own monotonic clock. */
void lab_engine_advance(double seconds);

/* Run one engine lifetime in a child process, so the next one starts with
 * pristine statics and only what is on disk. `crash` = die without cleanup. */
void lab_boot(const char *title, void (*body)(void), int crash);

/* Alert helpers (live engine state) */
int  lab_alert_count(const char *sig_substr);          /* NULL = all */
int  lab_alert_find(const char *sig_substr, IdsGuiAlert *out);

/* DOSSIER helpers. The snapshot must be freed with dossier_free_snapshot(). */
DossierSnapshot *lab_dossier(const ScanResults *scan);
const DossierHost *lab_dossier_host(const DossierSnapshot *s, const char *ip);
typedef struct {
    DossierComplianceRow rows[32];
    int n, pass, warn, fail, unmeasured;
} LabCompliance;
void lab_compliance(const DossierSnapshot *s, LabCompliance *out);
const DossierComplianceRow *lab_compliance_row(const LabCompliance *c, const char *domain_substr);

/* Poll `expr` for up to `ms` milliseconds. */
#define LAB_WAIT(expr, ms) \
    do { for (int w_ = 0; w_ < (ms) / 10 && !(expr); w_++) platform_sleep_ms(10); } while (0)

#endif
