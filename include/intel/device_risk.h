/*
 * device_risk.h — The one risk score (0-100) of a device
 *
 * Every screen, report and API shows this number. Two parts: what WARDEN saw
 * the device do or suffer (0-65) and what SONAR found open on it (0-35).
 * Blocks, limits and quarantines add nothing: they answer a finding.
 */
#ifndef ASHWIRE_DEVICE_RISK_H
#define ASHWIRE_DEVICE_RISK_H

#include "arp_scanner.h"
#include "dossier.h"

typedef struct {
    int      attack_score;                    /* WARDEN host score, 0-100 */
    uint32_t ids_flags;                       /* IDS_F_* */
    int      alert_crit, alert_high, alert_med, alert_low;   /* alerts caused by this device (src) */
    int      incidents;                       /* incidents where this device is attacker */
    int      victim_crit, victim_high, victim_med, victim_low; /* alerts targeting this device (dst) */
    int      victim_incidents;                /* incidents where this device is victim */
    int      vuln_crit, vuln_high, vuln_med, vuln_low;
    float    max_cvss;
    int      port_points;                     /* portscan_port_points() of the open ports */
    int      open_ports;
    int      traffic_seen, port_scanned;      /* neither: not measured */
} DeviceRiskInput;

typedef struct {
    int              warden, sonar, total;
    DossierRiskGrade grade;
    int              attack_score;            /* what it does to others, 0-100; only from device_risk_table() */
} DeviceRisk;

void device_risk_score(const DeviceRiskInput *in, DeviceRisk *out);
/* Score every device of the scan from the live engines; out[i] belongs to devices[i]. */
void device_risk_table(const ScanResults *scan, DeviceRisk *out);

#endif
