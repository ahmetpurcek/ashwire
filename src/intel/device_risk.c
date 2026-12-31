#include "slot_index.h"
#include "device_risk.h"

#include "app_config.h"
#include "sonar.h"
#include "warden.h"

#include <stdlib.h>
#include <string.h>

void device_risk_score(const DeviceRiskInput *in, DeviceRisk *out) {
    /* WARDEN (0-65): attacker activity carries full weight; being targeted (victim)
     * carries a bounded informational weight so an idle clean device that gets
     * scanned or ARP-spoofed never saturates to HIGH Risk 65. */
    int rw = in->attack_score * 30 / 100;
    rw += in->alert_crit * 14 + in->alert_high * 8 + in->alert_med * 3;
    rw += in->alert_low < 3 ? in->alert_low : 3;   /* many minor findings are still minor */
    if (in->ids_flags & (IDS_F_ARPSPOOF | IDS_F_MALWARE | IDS_F_TUNNEL | IDS_F_DHCP)) rw += 12;
    if (in->ids_flags & (IDS_F_CRED | IDS_F_BRUTEFORCE)) rw += 8;
    if (in->ids_flags & (IDS_F_SCAN | IDS_F_SWEEP | IDS_F_FLOOD)) rw += 5;
    if (in->incidents > 0) rw += 8;

    int rv = in->victim_crit * 4 + in->victim_high * 2 + (in->victim_med > 0 ? 1 : 0);
    if (in->victim_incidents > 0) rv += 2;
    if (rv > 12) rv = 12;
    rw += rv;

    if (rw > 40) rw = 40;
    out->warden = rw * 65 / 40;

    /* SONAR (0-35) */
    int rs = in->vuln_crit * 16 + in->vuln_high * 9 + in->vuln_med * 4 + in->vuln_low;
    if (in->max_cvss >= 9.0f && rs < 22) rs = 22;
    else if (in->max_cvss >= 7.0f && rs < 14) rs = 14;
    rs += in->port_points;
    if (in->open_ports >= 12) rs += 5;
    else if (in->open_ports >= 5) rs += 2;
    out->sonar = rs > 35 ? 35 : rs;

    int t = out->total = out->warden + out->sonar;
    out->grade = t >= 80 ? DOSSIER_RISK_CRITICAL : t >= 60 ? DOSSIER_RISK_HIGH : t >= 35 ? DOSSIER_RISK_MEDIUM
               : t >= 15 ? DOSSIER_RISK_LOW : DOSSIER_RISK_CLEAN;
    if (t == 0 && !in->traffic_seen && !in->port_scanned) out->grade = DOSSIER_RISK_UNKNOWN;
}

typedef struct {
    const ScanResults *scan;
    SlotIndex          ix;       /* slot = position in scan->devices */
    DeviceRiskInput   *in;
} RiskTable;

static DeviceRiskInput *find(const RiskTable *t, const char *ip) {
    int i = slotidx_first(&t->ix, slotidx_hash_str(ip));
    while (i >= 0 && strcmp(t->scan->devices[i].ip, ip) != 0) i = slotidx_next(&t->ix, i);
    return i >= 0 && ip[0] ? &t->in[i] : NULL;
}

typedef struct {
    IdsHostThreatSnapshot hosts;
    IdsGuiAlert           alerts[IDS_MAX_GUI_ALERTS];
    IdsIncident           incidents[IDS_MAX_INCIDENTS];
    PortScanTargetSummary scans[PS_MAX_TARGETS];
} RiskSources;

void device_risk_table(const ScanResults *scan, DeviceRisk *out) {
    int n = scan->device_count;
    if (n <= 0) return;
    memset(out, 0, (size_t)n * sizeof(*out));
    for (int i = 0; i < n; i++) out[i].grade = DOSSIER_RISK_UNKNOWN;
    DeviceRiskInput *in = calloc((size_t)n, sizeof(*in)), *d;
    RiskTable t = {.scan = scan, .in = in};
    RiskSources *src = calloc(1, sizeof(*src));
    if (!in || !src || slotidx_init(&t.ix, n) != 0) goto done;
    for (int i = 0; i < n; i++) slotidx_take(&t.ix, slotidx_hash_str(scan->devices[i].ip));

    ids_get_host_threat_snapshot(&src->hosts);
    for (int i = 0; i < src->hosts.count; i++)
        if ((d = find(&t, src->hosts.hosts[i].ip))) {
            d->attack_score = (int)src->hosts.hosts[i].attack_score;
            d->ids_flags    = src->hosts.hosts[i].flags;
        }
    int k = ids_get_alerts_snapshot(src->alerts, IDS_MAX_GUI_ALERTS);
    for (int i = 0; i < k; i++) {
        const IdsGuiAlert *a = &src->alerts[i];
        if (a->status == IDS_ALERT_STATUS_FALSEPOS ||
            a->status == IDS_ALERT_STATUS_RESOLVED) continue;
        int sev = ash_sev_parse(a->severity);
        if ((d = find(&t, a->src_ip)))
            (*(sev >= ASH_SEV_CRITICAL ? &d->alert_crit : sev == ASH_SEV_HIGH ? &d->alert_high
               : sev == ASH_SEV_MEDIUM ? &d->alert_med : &d->alert_low))++;
        if (strcmp(a->src_ip, a->dst_ip) != 0 && (d = find(&t, a->dst_ip)))
            (*(sev >= ASH_SEV_CRITICAL ? &d->victim_crit : sev == ASH_SEV_HIGH ? &d->victim_high
               : sev == ASH_SEV_MEDIUM ? &d->victim_med : &d->victim_low))++;
    }
    k = ids_get_incidents_snapshot(src->incidents, IDS_MAX_INCIDENTS);
    for (int i = 0; i < k; i++) {
        if ((d = find(&t, src->incidents[i].attacker_ip))) d->incidents++;
        if (strcmp(src->incidents[i].attacker_ip, src->incidents[i].victim_ip) != 0 &&
            (d = find(&t, src->incidents[i].victim_ip))) d->victim_incidents++;
    }
    k = portscan_get_all_results(src->scans, PS_MAX_TARGETS);
    for (int i = 0; i < k; i++) {
        const PortScanTargetSummary *s = &src->scans[i];
        if (!(d = find(&t, s->target_ip))) continue;
        d->vuln_crit = s->crit_vuln_count;
        d->vuln_high = s->high_vuln_count;
        d->vuln_med  = s->med_vuln_count;
        d->vuln_low  = s->low_vuln_count;
        d->max_cvss  = s->max_cvss;
        d->open_ports   = s->open_count;
        d->port_points  = s->port_points;
        d->port_scanned = s->scan_complete && !s->cancelled && s->total_scanned > 0;
    }
    IdsAgent ids;
    ids_get_state(&ids);
    for (int i = 0; i < n; i++) {
        const Device *dv = &scan->devices[i];
        int local = dv->is_local || (scan->local_ip[0] && strcmp(dv->ip, scan->local_ip) == 0);
        in[i].traffic_seen = local ? ids.total_pkts_processed > 0 : ids_host_traffic_seen(dv->ip);
        device_risk_score(&in[i], &out[i]);
        out[i].attack_score = in[i].attack_score;
    }
done:
    free(in);
    slotidx_free(&t.ix);
    free(src);
}
