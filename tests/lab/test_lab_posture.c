/*
 * DOSSIER grading and compliance: what does it claim, given what was measured?
 */
#include "lab.h"
#include "lab_traffic.h"

#include "app_config.h"
#include "arbiter.h"
#include "flight_rec.h"
#include "platform.h"
#include "siphon.h"
#include "siphon_replay.h"

#include <pcap.h>
#include <stdio.h>
#include <string.h>

/* Controls that can only be judged from traffic, scans or connected sensors. */
static const struct { const char *id, *domain, *needs; } k_measured[] = {
    {"POSTURE-VULN",   "Vulnerability",       "a vulnerability scan"},
    {"POSTURE-IDS",    "Network Intrusion",   "analysed packets"},
    {"POSTURE-PORTS",  "Port & Service",      "a port scan"},
    {"POSTURE-TRIAGE", "Alert Triage",        "alerts that were triaged"},
    {"POSTURE-SEGM",   "Segmentation",        "observed traffic between hosts"},
    {"POSTURE-TLS",    "TLS & Crypto",        "observed TLS sessions or a TLS audit"},
    {"POSTURE-BEHAV",  "Behavioral Baseline", "a learned baseline"},
    {"POSTURE-SENSOR", "Sensor Transport",    "at least one remote sensor"},
};

static void judge_unmeasured(const char *state, const DossierSnapshot *s) {
    LabCompliance c;
    lab_compliance(s, &c);
    LAB_CHECK(c.n == 16, "%s: matrix has %d controls", state, c.n);
    LAB_CHECK(g_ids.total_pkts_processed == 0 && s->total_alerts == 0 && s->total_open_ports == 0,
              "%s: precondition holds, 0 packets analysed, 0 alerts, 0 ports scanned", state);
    lab_note("%s: grade %s, compliance %d PASS / %d WARN / %d FAIL", state,
             s->posture_letter, c.pass, c.warn, c.fail);
    LAB_KNOWN_DEFECT("POSTURE-GRADE", strchr("ABCDF", s->posture_letter[0]) == NULL,
                     "%s: nothing was measured, yet the network is graded \"%s\"", state, s->posture_letter);
    for (size_t i = 0; i < sizeof(k_measured) / sizeof(k_measured[0]); i++) {
        const DossierComplianceRow *r = lab_compliance_row(&c, k_measured[i].domain);
        if (!LAB_CHECK(r != NULL, "%s: control \"%s\" exists", state, k_measured[i].domain)) continue;
        /* An inventory without scans is already WARN for vulnerability management. */
        if (strcmp(r->status, "PASS") != 0) { lab_note("%s: %s is %s", state, r->domain, r->status); continue; }
        LAB_KNOWN_DEFECT(k_measured[i].id, 0, "%s: \"%s\" is PASS without %s (evidence: %.90s)",
                         state, r->domain, k_measured[i].needs, r->evidence);
    }
}

static void observe_pcap(const char *path) {            /* ARBITER's packet path */
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *h = pcap_open_offline(path, err);
    struct pcap_pkthdr *hd;
    const u_char *d;
    while (h && pcap_next_ex(h, &hd, &d) == 1) {
        PacketRecord p;
        memset(&p, 0, sizeof(p));
        if (full_monitor_dissect_frame(DLT_EN10MB, d, (int)hd->caplen, &p)) arbiter_observe(&p);
    }
    if (h) pcap_close(h);
}

int main(void) {
    static ScanResults scan, none;
    char path[320];
    lab_isolate("lab_posture");
    lab_engine_start();
    lab_office_scan(&scan, H_COUNT);

    lab_section("engine just installed: no device, no packet");
    DossierSnapshot *s = lab_dossier(&none);
    judge_unmeasured("empty", s);
    dossier_free_snapshot(s);

    lab_section("11 devices discovered, still no packet and no scan");
    lab_engine_set_devices(&scan);
    s = lab_dossier(&scan);
    LAB_CHECK(s->host_count == H_COUNT, "all %d mock devices are in the report", s->host_count);
    judge_unmeasured("inventory only", s);
    dossier_free_snapshot(s);

    lab_section("evidence text versus the actual configuration");
    LabCompliance c;
    ash_settings_set_int("retention_days", 7);
    s = lab_dossier(&scan);
    lab_compliance(s, &c);
    const DossierComplianceRow *r = lab_compliance_row(&c, "Forensic Log");
    LAB_KNOWN_DEFECT("POSTURE-RETENTION", strstr(r->evidence, "90d") == NULL,
                     "retention is set to 7 days, evidence says \"%s\"", r->evidence);
    LAB_CHECK(!flight_rec_active(), "flight recorder is not running");
    LAB_KNOWN_DEFECT("POSTURE-RECORDER", strstr(r->evidence, "evidence active") == NULL,
                     "flight recorder is off, the same line reports it active");
    ash_settings_set_int("retention_days", 90);
    r = lab_compliance_row(&c, "DNS & DoH");
    LAB_CHECK(strcmp(r->status, "PASS") != 0, "DoH control is not PASS without a rule");
    dossier_free_snapshot(s);

    arbiter_add_rule("*", "one-unrelated-site.example", ARB_MODE_BOTH);
    s = lab_dossier(&scan);
    lab_compliance(s, &c);
    r = lab_compliance_row(&c, "DNS & DoH");
    LAB_KNOWN_DEFECT("POSTURE-DOH", strcmp(r->status, "PASS") != 0,
                     "one rule for an unrelated site turns \"%s\" to PASS while: %.60s", r->domain, r->evidence);
    dossier_free_snapshot(s);
    arbiter_clear_rules();

    lab_section("blocking sites for a device must not make that device look compromised");
    const char *tv = lab_office[H_TV].ip;
    LabCap *cap = lab_cap_new(0, 11);
    double t0 = (double)time(NULL) - 60;
    for (int i = 0; i < 30; i++) {
        char name[64];
        snprintf(name, sizeof(name), "ads%d.example", i % 6);
        lab_dns(cap, t0 + i, tv, lab_office[H_GW].ip, name, "198.18.7.7");
    }
    lab_path(path, sizeof(path), "ads.pcap");
    lab_cap_write(cap, path);
    s = lab_dossier(&scan);
    int before = lab_dossier_host(s, tv)->risk_total;
    dossier_free_snapshot(s);
    for (int i = 0; i < 6; i++) {
        char name[64];
        snprintf(name, sizeof(name), "ads%d.example", i);
        arbiter_add_rule(tv, name, ARB_MODE_BOTH);
    }
    arbiter_set_enabled(1);
    observe_pcap(path);
    s = lab_dossier(&scan);
    const DossierHost *h = lab_dossier_host(s, tv);
    LAB_CHECK(before == 0, "meeting-room TV starts at risk 0");
    LAB_KNOWN_DEFECT("POSTURE-BLOCK-RISK", h->risk_total <= before,
                     "blocking 6 ad domains raised the TV from risk %d to %d (%s) and the network to grade %s",
                     before, h->risk_total, dossier_risk_label(h->risk_grade), s->posture_letter);
    dossier_free_snapshot(s);
    arbiter_clear_rules();
    arbiter_clear_observations();

    lab_section("a real attack is reflected, and triage takes it back");
    const char *bad = lab_office[H_LAPTOP2].ip;
    cap = lab_cap_new(0, 12);
    for (int i = 0; i < 300; i++)
        lab_syn_closed(cap, t0 + i * 0.02, bad, lab_office[H_DC].ip, (uint16_t)(40000 + i), (uint16_t)(1 + i * 7));
    lab_path(path, sizeof(path), "scan.pcap");
    lab_cap_write(cap, path);
    SiphonReplayStats st;
    int rc = siphon_replay_file(path, 0, 1, &st);
    LAB_CHECK(rc == 0 && st.packets == 600, "replayed %d packets", (int)st.packets);
    IdsGuiAlert al;
    LAB_CHECK(lab_alert_find("Rapid TCP SYN Port Scan", &al) >= 0 && !strcmp(al.src_ip, bad),
              "port scan detected and attributed to %s", bad);
    s = lab_dossier(&scan);
    h = lab_dossier_host(s, bad);
    LAB_CHECK(h->risk_total > 0 && strcmp(s->posture_letter, "A") != 0,
              "attacker risk %d (%s), network grade %s", h->risk_total, h->risk_reasons, s->posture_letter);
    int attacked = h->risk_total;
    dossier_free_snapshot(s);

    int n = lab_alert_count(NULL);
    for (int i = 0; i < n; i++) ids_set_alert_status(i, IDS_ALERT_STATUS_FALSEPOS);
    s = lab_dossier(&scan);
    h = lab_dossier_host(s, bad);
    LAB_KNOWN_DEFECT("POSTURE-FP", h->risk_total == 0,
                     "all %d alerts marked false positive, host risk only falls %d -> %d (%s), grade stays %s",
                     n, attacked, h->risk_total, h->risk_reasons, s->posture_letter);
    dossier_free_snapshot(s);

    lab_engine_stop();
    return lab_finish();
}
