/*
 * DOSSIER grading and compliance: what does it claim, given what was measured?
 */
#include "lab.h"
#include "lab_traffic.h"

#include "app_config.h"
#include "arbiter.h"
#include "atlas.h"
#include "device_risk.h"
#include "flight_rec.h"
#include "platform.h"
#include "sonar.h"
#include "siphon.h"
#include "siphon_replay.h"

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Controls that can only be judged from traffic, scans or connected sensors. */
static const struct { const char *domain, *needs; } k_measured[] = {
    {"Vulnerability",       "a vulnerability scan"},
    {"Network Intrusion",   "analysed packets"},
    {"Port & Service",      "a port scan"},
    {"Alert Triage",        "alerts that were triaged"},
    {"Isolation",           "any device being judged"},
    {"TLS & Crypto",        "observed TLS sessions or a TLS audit"},
    {"Behavioral Baseline", "a learned baseline"},
    {"Sensor Transport",    "at least one remote sensor"},
};

static void judge_unmeasured(const char *state, const DossierSnapshot *s) {
    LabCompliance c;
    lab_compliance(s, &c);
    LAB_CHECK(c.n == 16, "%s: matrix has %d controls", state, c.n);
    LAB_CHECK(g_ids.total_pkts_processed == 0 && s->total_alerts == 0 && s->total_open_ports == 0,
              "%s: precondition holds, 0 packets analysed, 0 alerts, 0 ports scanned", state);
    lab_note("%s: grade %s, compliance %d PASS / %d WARN / %d FAIL / %d not measured", state,
             s->posture_letter, c.pass, c.warn, c.fail, c.unmeasured);
    LAB_CHECK(!strcmp(s->posture_letter, "N/A"), "%s: nothing was measured, so no grade (%s)", state, s->posture_basis);
    LAB_CHECK(s->cnt_clean == 0 && s->cnt_unmeasured == s->host_count,
              "%s: no device is called clean, %d of %d not measured", state, s->cnt_unmeasured, s->host_count);
    for (size_t i = 0; i < sizeof(k_measured) / sizeof(k_measured[0]); i++) {
        const DossierComplianceRow *r = lab_compliance_row(&c, k_measured[i].domain);
        if (!LAB_CHECK(r != NULL, "%s: control \"%s\" exists", state, k_measured[i].domain)) continue;
        LAB_CHECK(strcmp(r->status, DOSSIER_NOT_MEASURED) == 0, "%s: \"%s\" is %s without %s (%.110s)",
                  state, r->domain, r->status, k_measured[i].needs, r->evidence);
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

/* Report, device list and map must give a device the same number. */
static void same_risk(const ScanResults *scan, const char *when, const char *who) {
    static AtlasGraph g;
    static DeviceRisk risk[MAX_DEVICES];
    DossierSnapshot *s = lab_dossier(scan);
    device_risk_table(scan, risk);
    atlas_update(scan, NULL, 0, 0, NULL, 1, (AtlasLayoutMode)0, 0.05f, &g);
    int differ = 0, seen = 0, shown = -1;
    for (int i = 0; i < scan->device_count; i++) {
        const DossierHost *h = lab_dossier_host(s, scan->devices[i].ip);
        for (int k = 0; h && k < g.node_count; k++) {
            if (strcmp(g.nodes[k].ip, h->ip) != 0) continue;
            seen++;
            if (h->risk_total != risk[i].total || h->risk_total != g.nodes[k].risk_score ||
                strcmp(dossier_risk_label(h->risk_grade), g.nodes[k].risk_label) != 0 || h->risk_grade != risk[i].grade) {
                differ++;
                lab_note("%s: report %d, list %d, map %d", h->ip, h->risk_total, risk[i].total, g.nodes[k].risk_score);
            }
            if (who && !strcmp(who, h->ip)) shown = h->risk_total;
        }
    }
    LAB_CHECK(seen == scan->device_count && !differ, "%s: report, list and map agree on all %d devices (%s: %d)", when, seen,
              who ? who : "-", shown);
    dossier_free_snapshot(s);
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
    same_risk(&scan, "nothing measured", NULL);

    lab_section("evidence text versus the actual configuration");
    LabCompliance c;
    ash_settings_set_int("retention_days", 7);
    s = lab_dossier(&scan);
    lab_compliance(s, &c);
    const DossierComplianceRow *r = lab_compliance_row(&c, "Forensic Log");
    LAB_CHECK(strstr(r->evidence, "kept 7 days") && strcmp(r->status, "PASS") != 0,
              "retention is set to 7 days, evidence says \"%s\"", r->evidence);
    LAB_CHECK(!flight_rec_active(), "flight recorder is not running");
    LAB_CHECK(strstr(r->evidence, "recorder: OFF") != NULL, "flight recorder is off and the same line says so");
    ash_settings_set_int("retention_days", 90);
    r = lab_compliance_row(&c, "DNS & DoH");
    LAB_CHECK(strcmp(r->status, "PASS") != 0, "DoH control is not PASS without a rule");
    dossier_free_snapshot(s);

    arbiter_add_rule("*", "one-unrelated-site.example", ARB_MODE_BOTH);
    s = lab_dossier(&scan);
    lab_compliance(s, &c);
    r = lab_compliance_row(&c, "DNS & DoH");
    LAB_CHECK(strcmp(r->status, "PASS") != 0,
              "one rule for an unrelated site does not turn \"%s\" to PASS: %.90s", r->domain, r->evidence);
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
    LAB_CHECK(h->domain_blocked > 0 && h->risk_total <= before,
              "blocking 6 ad domains leaves the TV at risk %d -> %d (%s), network grade %s",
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
    same_risk(&scan, "after the attack", bad);

    int n = lab_alert_count(NULL);
    for (int i = 0; i < n; i++) ids_set_alert_status(i, IDS_ALERT_STATUS_FALSEPOS);
    s = lab_dossier(&scan);
    h = lab_dossier_host(s, bad);
    LAB_CHECK(h->risk_total == 0 && s->total_incidents == 0 && s->total_alerts == 0,
              "all %d alerts marked false positive: host risk %d -> %d (%s), grade %s",
                     n, attacked, h->risk_total, h->risk_reasons, s->posture_letter);
    lab_compliance(s, &c);
    LAB_CHECK(!strcmp(lab_compliance_row(&c, "Triage")->status, "PASS"), "every alert was decided: triage is PASS");
    dossier_free_snapshot(s);

    lab_section("one of several alerts is dismissed: the rest still counts");
    IdsHostThreatSnapshot *ht = calloc(1, sizeof(*ht));
    ids_set_alert_status(0, IDS_ALERT_STATUS_NEW);
    s = lab_dossier(&scan);
    h = lab_dossier_host(s, bad);
    LAB_CHECK(h->risk_total > 0 && s->total_alerts == 1, "one alert taken back into account: risk %d", h->risk_total);
    dossier_free_snapshot(s);
    ids_set_alert_status(0, IDS_ALERT_STATUS_FALSEPOS);
    ids_get_host_threat_snapshot(ht);
    for (int i = 0; i < ht->count; i++)
        if (!strcmp(ht->hosts[i].ip, bad))
            LAB_CHECK(ht->hosts[i].attack_score == 0 && !(ht->hosts[i].flags & IDS_F_SCAN),
                      "WARDEN itself agrees: score %u, flags 0x%x", ht->hosts[i].attack_score, ht->hosts[i].flags);
    free(ht);

    lab_section("a grade is earned by looking at most of the network");
    int others = 0;
    for (int i = 0; i < H_COUNT; i++) others += !scan.devices[i].is_local && strcmp(scan.devices[i].ip, scan.local_ip);
    int scanned = 0, half = others / 2;
    for (int round = 0; round < 3; round++) {
        /* 0: half of the devices scanned, 1: all scanned but traffic missing, 2: both */
        for (int i = 0; i < H_COUNT && (round > 0 || scanned < half); i++) {
            const Device *d = &scan.devices[i];
            if (d->is_local || !strcmp(d->ip, scan.local_ip)) continue;
            PortScanResults r;
            memset(&r, 0, sizeof(r));
            snprintf(r.target_ip, sizeof(r.target_ip), "%s", d->ip);
            r.closed_count = r.total_scanned = r.total_target_ports = 100;
            r.scan_complete = 1;
            portscan_import_add_target(&r);
            scanned++;
        }
        if (round == 0 || round == 2) {
            /* round 0: broadcasts of everybody, which prove nothing. round 2: real traffic */
            cap = lab_cap_new(0, 20 + round);
            for (int i = 0; i < H_COUNT; i++)
                lab_udp(cap, t0 + i, scan.devices[i].ip, round ? "198.18.9.9" : "255.255.255.255",
                        (uint16_t)(41000 + i), 9999, NULL, 0);
            lab_path(path, sizeof(path), round ? "own.pcap" : "bcast.pcap");
            lab_cap_write(cap, path);
            rc = siphon_replay_file(path, 0, 1, &st);
            LAB_CHECK(rc == 0 && st.packets == H_COUNT, "replayed %d packets", (int)st.packets);
        }
        s = lab_dossier(&scan);
        lab_compliance(s, &c);
        const char *ports = lab_compliance_row(&c, "Port & Service")->status;
        const char *ids = lab_compliance_row(&c, "Network Intrusion")->status;
        lab_note("round %d: grade %s, ports %s, IDS %s. %s", round, s->posture_letter, ports, ids, s->posture_basis);
        if (round < 2)
            LAB_CHECK(!strcmp(s->posture_letter, "N/A") && s->cov_traffic < s->cov_devices / 2,
                      "round %d: no good grade while most traffic is unseen", round);
        else
            LAB_CHECK(!strcmp(s->posture_letter, "A") && !strcmp(ids, "PASS"), "everything looked at, nothing found: grade A");
        LAB_CHECK(!strcmp(ports, round ? "PASS" : "WARN"), "round %d: port control is %s (%d of %d scanned)",
                  round, ports, s->cov_scanned, s->cov_devices);
        dossier_free_snapshot(s);
    }

    lab_section("a server with 30 open ports: Telnet comes last, one critical hole");
    PortScanResults big;
    PortResult *pr = calloc(30, sizeof(*pr));
    memset(&big, 0, sizeof(big));
    snprintf(big.target_ip, sizeof(big.target_ip), "%s", lab_office[H_NAS].ip);
    big.scan_complete = 1;
    big.total_scanned = 1000;
    big.open_count = big.ports_count = big.version_detected = 30;
    for (int i = 0; i < 30; i++) { pr[i].port = i < 29 ? 8000 + i : 23; pr[i].status = PORT_OPEN; }
    pr[0].vuln_count = 1;
    snprintf(pr[0].vulns[0].cve_id, sizeof(pr[0].vulns[0].cve_id), "CVE-2099-0001");
    snprintf(pr[0].vulns[0].severity, sizeof(pr[0].vulns[0].severity), "CRITICAL");
    pr[0].vulns[0].cvss = big.max_cvss = 9.8f;
    big.crit_vuln_count = big.total_vulns_found = big.vuln_ports_count = 1;
    big.ports = pr;
    portscan_import_add_target(&big);
    free(pr);
    s = lab_dossier(&scan);
    h = lab_dossier_host(s, big.target_ip);
    LAB_CHECK(h->risk_sonar == 33, "22 for the hole, 6 for Telnet beyond the 24 ports listed, 5 for the many ports: %d", h->risk_sonar);
    dossier_free_snapshot(s);
    same_risk(&scan, "after the port scan", big.target_ip);

    lab_section("the exported reports say it too");
    DossierExportOpts o;
    char out[400], err[256];
    dossier_default_export_opts(&o);
    lab_path(o.output_dir, sizeof(o.output_dir), "reports");
    s = lab_dossier(&none);
    static const struct { DossierExportFormat f; const char *want; } k_out[] = {
        {DOSSIER_FMT_HTML, "No overall security grade is given"}, {DOSSIER_FMT_MARKDOWN, "No overall security grade is given"},
        {DOSSIER_FMT_JSON, "\"posture_grade\": \"N/A\""}, {DOSSIER_FMT_CSV, "NOT MEASURED"}, {DOSSIER_FMT_SARIF, "\"kind\": \"open\", \"level\": \"none\""},
    };
    for (size_t i = 0; i < sizeof(k_out) / sizeof(k_out[0]); i++) {
        o.format = k_out[i].f;
        int ok = dossier_export_report(s, &o, out, sizeof(out), err, sizeof(err)) == 0, hit = 0;
        FILE *f = ok ? fopen(out, "r") : NULL;
        static char line[65536];
        while (f && !hit && fgets(line, sizeof(line), f)) hit = strstr(line, k_out[i].want) != NULL;
        if (f) fclose(f);
        LAB_CHECK(hit, "format %d contains: %s", (int)k_out[i].f, k_out[i].want);
    }
    dossier_free_snapshot(s);

    lab_engine_stop();
    return lab_finish();
}
