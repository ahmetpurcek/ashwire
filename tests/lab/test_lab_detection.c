/*
 * WARDEN against labelled synthetic traffic, on the capture's own clock.
 * An attack counts as detected only when the expected signature fires AND
 * names the right host; "some alert appeared" is not enough.
 */
#include "lab.h"
#include "lab_traffic.h"

#include "app_config.h"
#include "behavior.h"
#include "platform.h"
#include "siphon_replay.h"
#include "storage.h"
#include "threat_intel.h"
#include "warden_sig.h"
#include "warden_slowscan.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const double T0 = 1767600000.0;          /* fixed capture time */
static ScanResults g_scan;
static SiphonSandboxReport g_rep;

static void replay(LabCap *c, const char *name) {
    char path[320], rel[64];
    snprintf(rel, sizeof(rel), "%s.pcap", name);
    lab_path(path, sizeof(path), rel);
    int n = lab_cap_write(c, path);
    int rc = siphon_replay_sandbox(path, 0, &g_rep);
    LAB_CHECK(rc == 0 && (int)g_rep.packets == n, "%s: engine consumed all %d packets (%.0f s of traffic)",
              name, n, g_rep.span_sec);
}

static const IdsGuiAlert *hit(const char *sig, const char *offender) {
    for (int i = 0; i < g_rep.alert_count; i++)
        if (strstr(g_rep.alerts[i].sig_name, sig) &&
            (!offender || !strcmp(g_rep.alerts[i].src_ip, offender) || !strcmp(g_rep.alerts[i].dst_ip, offender)))
            return &g_rep.alerts[i];
    return NULL;
}

static void list_alerts(void) {
    for (int i = 0; i < g_rep.alert_count && i < 12; i++)
        lab_note("alert: %s [%s] %s -> %s | %.90s", g_rep.alerts[i].sig_name, g_rep.alerts[i].severity,
                 g_rep.alerts[i].src_ip, g_rep.alerts[i].dst_ip, g_rep.alerts[i].description);
}

static int expect(const char *what, const char *sig, const char *offender) {
    const IdsGuiAlert *a = hit(sig, offender);
    int ok = LAB_CHECK(a != NULL, "%s -> \"%s\" naming %s", what, sig, offender);
    if (!ok) list_alerts();
    return ok;
}

static LabCap *syn_scan(double gap, int ports, int seed) {
    LabCap *c = lab_cap_new(T0, (unsigned)seed);
    for (int i = 0; i < ports; i++)
        lab_syn_closed(c, T0 + i * gap, lab_office[H_LAPTOP2].ip, lab_office[H_DC].ip,
                       (uint16_t)(41000 + i), (uint16_t)(20 + i * 3));
    return c;
}

static const char *gw, *bad;

static void setup(void) {
    lab_office_scan(&g_scan, H_COUNT);
    lab_engine_set_devices(&g_scan);
    gw = lab_office[H_GW].ip;
    bad = lab_office[H_LAPTOP2].ip;
}

static void t_portscan(void) {
    setup();
    replay(syn_scan(0.02, 200, 1), "portscan");
    expect("SYN scan of 200 ports in 4 s", "Rapid TCP SYN Port Scan", bad);
}

static void t_slowscan(void) {
    setup();
    replay(syn_scan(2.0, 60, 2), "slowscan");
    expect("rate-limited scan, one port every 2 s", "Slow TCP SYN Port Scan", bad);
}

static void t_bruteforce(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 3);
    for (int i = 0; i < 40; i++) {
        LabTcp s = {.client = bad, .server = lab_office[H_NAS].ip, .sport = (uint16_t)(42000 + i), .dport = 22,
                    .request = "SSH-2.0-OpenSSH_9.6\r\n", .request_len = 21, .response_len = 900, .rtt = 0.002};
        lab_tcp(c, T0 + i * 0.4, &s);
    }
    replay(c, "ssh_bruteforce");
    expect("40 SSH logins in 16 s", "SSH Brute Force", bad);
}

static void t_arpspoof(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 4);
    for (int i = 0; i < 30; i++)
        lab_arp(c, T0 + i, 2, lab_office[H_LAPTOP2].mac, gw, lab_office[H_LAPTOP1].mac, lab_office[H_LAPTOP1].ip);
    replay(c, "arp_spoof");
    if (LAB_CHECK(hit("ARP Spoof", NULL) != NULL, "gateway impersonation by ARP reply -> \"ARP Spoof / MITM Attack\""))
        lab_note("description: %s", hit("ARP Spoof", NULL)->description);
}

static void t_roguedhcp(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 5);
    lab_dhcp_offer(c, T0, lab_office[H_GW].mac, gw, lab_office[H_PHONE].mac, lab_office[H_PHONE].ip, gw);
    lab_dhcp_offer(c, T0 + 30, lab_office[H_LAPTOP2].mac, bad, lab_office[H_PHONE].mac, "192.168.50.199", bad);
    replay(c, "rogue_dhcp");
    expect("second DHCP server announcing itself as router", "Rogue DHCP", bad);
}

static void t_dnstunnel(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 6);
    for (int i = 0; i < 250; i++) {
        char name[128], label[49];
        for (int k = 0; k < 48; k++) label[k] = "abcdefghijklmnopqrstuvwxyz234567"[(int)lab_rand(c, 0, 32)];
        label[48] = 0;
        snprintf(name, sizeof(name), "%s.%d.t.exfil-lab.example", label, i);
        lab_dns(c, T0 + i * 0.3, bad, gw, name, "198.18.8.8");
    }
    replay(c, "dns_tunnel");
    expect("250 long encoded DNS labels in 75 s", "DNS Tunneling", bad);
}

/* The address as it is written in the capture. */
static const char *out_ip(const char *ip) {
    static char v6[46];
    if (!getenv("ASHWIRE_LAB_IPV6")) return ip;
    lab_ip6_text(ip, 0, v6);
    return v6;
}

#define C2_IP "198.18.200.66"

static void callbacks(LabCap *c, double start, int n, const char *who, const char *name) {
    for (int i = 0; i < n; i++)
        lab_tls(c, start + i * 60 + lab_rand(c, -3, 3), who, C2_IP, (uint16_t)(43000 + i), name, 420, 300);
}

/* Sleep 60 s with 45% jitter, a common implant setting. */
static void t_beacon_jitter(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 21);
    double t = T0;
    for (int i = 0; i < 90; i++, t += 60 * lab_rand(c, 0.55, 1.45))
        lab_tls(c, t, bad, C2_IP, (uint16_t)(43000 + i), "cdn-update-sync.example", 420, 300);
    replay(c, "c2_jitter");
    expect("callback with 45 percent jitter", "Beaconing", bad);
}

/* Exactly one row about the callback, with this name and severity. */
static void expect_beacon(const char *what, const char *sig, const char *sev, const char *who) {
    int rows = 0, right = 0;
    const char *desc = "-";
    for (int i = 0; i < g_rep.alert_count; i++) {
        const IdsGuiAlert *a = &g_rep.alerts[i];
        if (!strstr(a->sig_name, "Beaconing") || strcmp(a->src_ip, who)) continue;
        rows++;
        if (!strcmp(a->sig_name, sig) && !strcmp(a->severity, sev)) { right++; desc = a->description; }
    }
    if (!LAB_CHECK(rows == 1 && right == 1, "%s -> one %s row \"%s\" (%d rows) | %s", what, sev, sig, rows, desc))
        list_alerts();
}

/* TLS callback every 60 s, 5% jitter, 90 min. Only the evidence differs. */
static void t_beacon(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 7);
    callbacks(c, T0, 90, bad, "cdn-update-sync.example");
    replay(c, "c2_beacon");
    expect_beacon("regular timing, nothing else", "Beaconing (Unconfirmed)", "LOW", bad);
}

static void t_beacon_unnamed(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 7);
    callbacks(c, T0, 90, bad, "");
    replay(c, "c2_unnamed");
    expect_beacon("TLS without a server name", "Beaconing (Suspicious)", "MEDIUM", bad);
}

static void t_beacon_common(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 7);
    const int all[] = {H_LAPTOP1, H_LAPTOP2, H_DESKTOP, H_PHONE};
    for (int i = 0; i < 4; i++) callbacks(c, T0 + 7 * i, 90, lab_office[all[i]].ip, "");
    replay(c, "c2_common");
    int rows = 0;
    for (int i = 0; i < g_rep.alert_count; i++) rows += strstr(g_rep.alerts[i].sig_name, "Beaconing") != NULL;
    const IdsGuiAlert *a = hit("Beaconing (Unconfirmed)", NULL);
    LAB_CHECK(rows == 1 && a && !strcmp(a->severity, "LOW"),
              "nameless TLS that every device uses -> one LOW row for all of them (%d rows) | %s", rows, a ? a->description : "-");
}

static void t_beacon_ioc(void) {
    setup();
    char dir[512], file[600];
    LAB_CHECK(ash_config_path("ioc", dir, sizeof(dir)) == 0, "threat list folder");
    mkdir(dir, 0700);
    snprintf(file, sizeof(file), "%s/lab.txt", dir);
    FILE *f = fopen(file, "w");
    if (f) { fprintf(f, "%s\n", out_ip(C2_IP)); fclose(f); }
    wardensig_ioc_reload();
    LabCap *c = lab_cap_new(T0, 7);
    callbacks(c, T0, 90, bad, "cdn-update-sync.example");
    replay(c, "c2_ioc");
    expect_beacon("address on the threat list", "C2 Beaconing (Periodic Callback)", "HIGH", bad);
    unlink(file);
}

/* A name may have 253 characters, and who it belongs to stands at its end. */
static void t_long_name(void) {
    setup();
    char dir[512], file[600], pad[200], own[240], feed[240];
    LAB_CHECK(ash_config_path("ioc", dir, sizeof(dir)) == 0, "threat list folder");
    mkdir(dir, 0700);
    snprintf(file, sizeof(file), "%s/lab.txt", dir);
    FILE *f = fopen(file, "w");
    if (f) { fprintf(f, "listed-by-us.example\n"); fclose(f); }
    wardensig_ioc_reload();
    static const char feed_text[] = "\"1\",\"2027-01-01 10:00:00\",\"http://listed-by-feed.example/x\",\"online\",\"2027-01-01\",\"malware_download\",\"\",\"\",\"\"\n";
    LAB_CHECK(threat_intel_parse_buffer(TI_FEED_URLHAUS, feed_text, strlen(feed_text)) == 1, "the feed holds the name");
    memset(pad, 'a', sizeof(pad));
    pad[63] = pad[127] = pad[191] = '.'; pad[192] = '\0';
    snprintf(own, sizeof(own), "%slisted-by-us.example", pad);
    snprintf(feed, sizeof(feed), "%slisted-by-feed.example", pad);
    for (int i = 0; i < 4; i++) {
        LabCap *c = lab_cap_new(T0, 7);
        const char *name = i % 2 ? feed : own;
        if (i < 2) lab_dns(c, T0, bad, gw, name, C2_IP);
        else lab_tls(c, T0, bad, out_ip(C2_IP), 50123, name, 900, 300);
        replay(c, "long_name");
        const char *sig = i % 2 ? "Threat Intel Domain Match" : "IOC Match (Domain)";
        LAB_CHECK(hit(sig, NULL) != NULL, "%s, %d characters long, %s", i % 2 ? "a name on a feed" : "a name on the own list", (int)strlen(name), i < 2 ? "asked for in DNS" : "in TLS");
    }
    unlink(file);
}

static int live_rows(const char *sig, IdsGuiAlert *last) {
    static IdsGuiAlert all[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(all, IDS_MAX_GUI_ALERTS), rows = 0;
    for (int i = 0; i < n; i++)
        if (!strcmp(all[i].sig_name, sig)) { rows++; *last = all[i]; }
    return rows;
}

static void live(LabCap *c, const char *name) {
    char path[320];
    lab_path(path, sizeof(path), name);
    lab_cap_write(c, path);
    SiphonReplayStats st;
    LAB_CHECK(siphon_replay_file(path, 0, 1, &st) == 0, "%s fed to the live engine", name);
}

/* Evidence that arrives later must raise an already reported connection. */
static void t_beacon_escalates(void) {
    setup();
    const double t = (double)time(NULL) - 7200;
    IdsGuiAlert a = {0};
    LabCap *c = lab_cap_new(t, 7);
    callbacks(c, t, 60, bad, "cdn-update-sync.example");
    live(c, "live_callbacks.pcap");
    int low = live_rows("Beaconing (Unconfirmed)", &a);
    LAB_CHECK(low == 1 && !strcmp(a.severity, "LOW"), "60 callbacks are one LOW row (%d) | %s", low, a.description);
    LAB_CHECK(a.confidence < 60, "confidence %d is below what the default AEGIS rules act on", a.confidence);

    c = lab_cap_new(t + 3700, 1);
    for (int i = 0; i < 200; i++)
        lab_syn_closed(c, t + 3700 + i * 0.02, bad, lab_office[H_DC].ip, (uint16_t)(41000 + i), (uint16_t)(20 + i * 3));
    live(c, "live_scan.pcap");
    c = lab_cap_new(t + 3720, 8);
    callbacks(c, t + 3720, 10, bad, "cdn-update-sync.example");
    live(c, "live_callbacks2.pcap");
    int high = live_rows("C2 Beaconing (Periodic Callback)", &a);
    LAB_CHECK(high == 1 && ash_sev_parse(a.severity) >= ASH_SEV_HIGH,
              "the same device then scans the network: one %s row (%d) | %s", a.severity, high, a.description);
    ids_clear_alerts();
    ids_purge_alerts();
}

#define DAY 86400.0
#define CLOUD "198.18.6.20"
#define DROP  "198.18.66.6"

static int upload_rows(const char *sev, const char *dst) {
    int n = 0;
    for (int i = 0; i < g_rep.alert_count; i++) {
        const IdsGuiAlert *a = &g_rep.alerts[i];
        n += !strcmp(a->mitre_id, "T1041") && !strcmp(a->severity, sev) && !strcmp(a->dst_ip, out_ip(dst));
    }
    return n;
}

static void nightly_backup(LabCap *c, double start, int nights) {
    for (int d = 0; d < nights; d++)
        lab_tls(c, start + d * DAY, lab_office[H_NAS].ip, CLOUD, (uint16_t)(44000 + d),
                "s3.eu-central-1.amazonaws.com", 900, 24000000);
}

static void t_backup(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 31);
    nightly_backup(c, T0, 5);
    replay(c, "nightly_backup");
    LAB_CHECK(upload_rows("HIGH", CLOUD) == 0, "a 24 MB backup five nights in a row is never HIGH");
    LAB_CHECK(upload_rows("MEDIUM", CLOUD) >= 1, "while the device is being learned it is MEDIUM (%d)", upload_rows("MEDIUM", CLOUD));
    LAB_CHECK(upload_rows("LOW", CLOUD) == 1, "after that it is one LOW row (%d)", upload_rows("LOW", CLOUD));
    list_alerts();
}

static void t_theft_after_backup(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 31);
    nightly_backup(c, T0, 4);
    lab_tls(c, T0 + 3 * DAY + 7200, lab_office[H_NAS].ip, DROP, 45000, "files.example", 900, 80000000);
    lab_tls(c, T0 + 4 * DAY + 7200, lab_office[H_NAS].ip, DROP, 45001, "files.example", 900, 300000000);
    replay(c, "theft_after_backup");
    LAB_CHECK(upload_rows("HIGH", DROP) == 2, "the file server then sends 80 MB and next day 300 MB elsewhere: two HIGH alerts (%d)",
              upload_rows("HIGH", DROP));
    LAB_CHECK(upload_rows("HIGH", CLOUD) == 0, "its backup is still not HIGH");
    list_alerts();
}

static void t_theft_quiet_device(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 32);
    for (int d = 0; d < 3; d++)
        lab_tls(c, T0 + d * DAY, lab_office[H_CAMERA].ip, CLOUD, (uint16_t)(44000 + d), "ie.hik-connect.com", 900, 200000);
    lab_tls(c, T0 + 3 * DAY, lab_office[H_CAMERA].ip, DROP, 45000, "files.example", 900, 6000000);
    replay(c, "theft_quiet_device");
    LAB_CHECK(upload_rows("HIGH", DROP) == 1, "a camera that sends 0.2 MB a day sends 6 MB: HIGH (%d)", upload_rows("HIGH", DROP));
    list_alerts();
}

/* What was learned must survive a restart. */
static void t_upload_learn(void) {
    setup();
    behavior_set_params(0, 1, 0);
    double t = (double)time(NULL) - 3 * DAY;
    LabCap *c = lab_cap_new(t, 33);
    nightly_backup(c, t, 3);
    lab_tls(c, t + 3 * DAY - 60, lab_office[H_NAS].ip, CLOUD, 44100, "s3.eu-central-1.amazonaws.com", 900, 100000);
    live(c, "live_backups.pcap");
    behavior_flush();
    ids_clear_alerts();
    ids_purge_alerts();
}

static void t_upload_after_restart(void) {
    setup();
    behavior_set_params(0, 1, 0);
    double t = (double)time(NULL) - 20;
    LabCap *c = lab_cap_new(t, 34);
    lab_tls(c, t, lab_office[H_NAS].ip, DROP, 45000, "files.example", 900, 120000000);
    live(c, "live_theft.pcap");
    IdsGuiAlert a = {0};
    int n = live_rows("Data Exfiltration Anomaly", &a);
    LAB_CHECK(n == 1, "after a restart 120 MB is still compared with the learned 24 MB: HIGH (%d) | %s", n, a.description);
    ids_clear_alerts();
    ids_purge_alerts();
}

/* A busy network must not push a serious alert out of the list. */
static void t_full_list(void) {
    setup();
    IdsGuiAlert a = {0}, last = {0};
    snprintf(a.sig_name, sizeof(a.sig_name), "Lab Serious");
    snprintf(a.severity, sizeof(a.severity), "HIGH");
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", bad);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", C2_IP);
    ids_ingest_remote_alert(&a);
    snprintf(a.sig_name, sizeof(a.sig_name), "Lab Minor");
    snprintf(a.severity, sizeof(a.severity), "LOW");
    for (int i = 0; i < IDS_MAX_ALERTS + 50; i++) ids_ingest_remote_alert(&a);
    LAB_CHECK(live_rows("Lab Serious", &last) == 1, "a HIGH alert is still shown after %d LOW ones", IDS_MAX_ALERTS + 50);
    ids_clear_alerts();
    ids_purge_alerts();
}

static void t_pingsweep(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 8);
    for (int i = 100; i < 160; i++) {
        char ip[16];
        snprintf(ip, sizeof(ip), "192.168.50.%d", i);
        lab_ping(c, T0 + (i - 100) * 0.05, bad, ip, 0);
    }
    replay(c, "ping_sweep");
    expect("ICMP sweep of 60 addresses", "Ping Sweep", bad);
}

/* One row about the scan, whichever rule found it. */
static void expect_scan(const char *what, const char *sev, const char *who) {
    int rows = 0;
    const IdsGuiAlert *a = NULL;
    for (int i = 0; i < g_rep.alert_count; i++)
        if (strstr(g_rep.alerts[i].sig_name, "Port Scan") && !strcmp(g_rep.alerts[i].src_ip, who)) { rows++; a = &g_rep.alerts[i]; }
    if (!LAB_CHECK(rows == 1 && !strcmp(a->severity, sev), "%s -> one %s row (%d) | %s: %s", what, sev, rows,
                   a ? a->sig_name : "-", a ? a->description : "-"))
        list_alerts();
}

static void t_slow35(void) { setup(); replay(syn_scan(35.0, 120, 9), "scan_35s"); expect_scan("one closed port every 35 s", "MEDIUM", bad); }
static void t_slow_t1(void) { setup(); replay(syn_scan(15.0, 100, 10), "scan_t1"); expect_scan("nmap -T1 pace, one every 15 s", "MEDIUM", bad); }
static void t_slow_t0(void) { setup(); replay(syn_scan(300.0, 60, 11), "scan_t0"); expect_scan("nmap -T0 pace, one every 5 min", "MEDIUM", bad); }
static void t_fast_once(void) { setup(); replay(syn_scan(0.5, 1500, 12), "scan_fast_long"); LAB_CHECK(hit("Slow Port Scan (", bad) == NULL && hit("Port Scan", bad), "a fast scan is not reported a second time as a slow one"); }

static void t_slow_sweep(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 13);
    for (int i = 0; i < 60; i++) {
        char ip[16];
        snprintf(ip, sizeof(ip), "192.168.50.%d", 100 + i);
        lab_tcp_flags(c, T0 + i * 120, bad, ip, (uint16_t)(41000 + i), 445, 0x02);   /* nobody there: no reply */
    }
    replay(c, "slow_sweep");
    expect_scan("port 445 tried on another address every 2 min, no replies", "MEDIUM", bad);
}

static void t_slow_suspicious(void) {
    setup();
    LabCap *c = syn_scan(60.0, 60, 14);
    for (int i = 0; i < 40; i++) {
        LabTcp s = {.client = bad, .server = lab_office[H_NAS].ip, .sport = (uint16_t)(52000 + i), .dport = 22,
                    .request = "SSH-2.0-OpenSSH_9.6\r\n", .request_len = 21, .response_len = 900, .rtt = 0.002};
        lab_tcp(c, T0 + 120 + i * 0.4, &s);
    }
    replay(c, "slow_suspicious");
    expect_scan("the same device also guesses SSH passwords", "HIGH", bad);
}

/* A monitoring server that polls 200 live services and finds 30 PCs switched off. */
static void t_monitoring(void) {
    setup();
    const char *srv = lab_office[H_DC].ip;
    LabCap *c = lab_cap_new(T0, 15);
    for (int r = 0; r < 4; r++)
        for (int i = 0; i < 90; i++) {
            char ip[16];
            snprintf(ip, sizeof(ip), "192.168.50.%d", 100 + i);
            double t = T0 + r * 3600 + i * 30;
            if (i % 3 == 0) { lab_tcp_flags(c, t, srv, ip, (uint16_t)(41000 + r * 100 + i), 135, 0x02); continue; }
            LabTcp s = {.client = srv, .server = ip, .sport = (uint16_t)(41000 + r * 100 + i), .dport = 135, .response_len = 300, .rtt = 0.002};
            lab_tcp(c, t, &s);
        }
    replay(c, "monitoring");
    LAB_CHECK(hit("Slow Port Scan (", srv) == NULL, "a server that polls 90 PCs, a third of them switched off, is not a slow scan");
    list_alerts();
}

/* A sensor that sees only what the clients send must not invent failures. */
static void t_one_way(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 16);
    for (int i = 0; i < 60; i++) {
        double t = T0 + i * 120;
        uint16_t sp = (uint16_t)(41000 + i), dp = (uint16_t)(8000 + i);
        lab_tcp_flags(c, t, bad, lab_office[H_NAS].ip, sp, dp, 0x02);
        lab_tcp_flags(c, t + 0.01, bad, lab_office[H_NAS].ip, sp, dp, 0x10);
    }
    replay(c, "one_way");
    LAB_CHECK(hit("Port Scan", bad) == NULL, "60 working connections seen from one side only are not a scan");
}

static void t_benign(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 42);
    lab_benign_day(c, T0, 8.0);
    replay(c, "benign_day");
    struct { char key[160]; int n; char desc[128]; } seen[SIPHON_SANDBOX_MAX_ALERTS];
    int kinds = 0;
    for (int i = 0; i < g_rep.alert_count; i++) {
        const IdsGuiAlert *a = &g_rep.alerts[i];
        char key[160];
        snprintf(key, sizeof(key), "%s [%s] %s -> %s", a->sig_name, a->severity, a->src_ip, a->dst_ip);
        int k = 0;
        while (k < kinds && strcmp(seen[k].key, key)) k++;
        if (k == kinds) { snprintf(seen[kinds].key, sizeof(seen[0].key), "%s", key); snprintf(seen[kinds].desc, sizeof(seen[0].desc), "%s", a->description); seen[kinds++].n = 0; }
        seen[k].n++;
    }
    for (int k = 0; k < kinds; k++) lab_note("%3dx %s | %s", seen[k].n, seen[k].key, seen[k].desc);
    LAB_CHECK(hit("Slow Port Scan (", NULL) == NULL, "no slow scan in ordinary traffic");
    int c2 = 0, beacons = 0, other = 0;
    for (int i = 0; i < g_rep.alert_count; i++) {
        const IdsGuiAlert *a = &g_rep.alerts[i];
        int serious = ash_sev_parse(a->severity) >= ASH_SEV_HIGH;
        if (strstr(a->sig_name, "Beaconing")) { beacons++; c2 += serious; } else other += serious;
    }
    LAB_CHECK(c2 == 0, "no HIGH/CRITICAL C2 alert in 8 h of traffic without any attack");
    LAB_CHECK(beacons <= 4, "4 programs run on a timer, %d periodic connections reported", beacons);
    LAB_CHECK(other == 0, "no other HIGH/CRITICAL alert in the same traffic (%d)", other);
}

/* ---------------- how the findings behave in the rest of the application ---------------- */

static const IdsHostThreat *threat(const char *ip) {
    static IdsHostThreatSnapshot snap;
    static const IdsHostThreat none;
    ids_get_host_threat_snapshot(&snap);
    for (int i = 0; i < snap.count; i++)
        if (!strcmp(snap.hosts[i].ip, ip)) return &snap.hosts[i];
    return &none;
}

static void minor_is_minor(const char *when) {
    const IdsHostThreat *h = threat(bad);
    LAB_CHECK(!(h->flags & (IDS_F_MALWARE | IDS_F_SCAN)) && h->attack_score < 10,
              "%s: normal periodic connections and backups do not mark the device (flags 0x%x, score %u)",
              when, h->flags, h->attack_score);
    DossierSnapshot *d = lab_dossier(&g_scan);
    const DossierHost *dh = lab_dossier_host(d, bad);
    LAB_CHECK(dh && dh->risk_warden <= 5 && d->total_incidents == 0,
              "%s: report gives it %d of 65 detection risk points, %d incidents", when,
              dh ? dh->risk_warden : -1, d->total_incidents);
    dossier_free_snapshot(d);
}

static void t_minor_rows(void) {
    setup();
    double t = (double)time(NULL) - 4000;
    for (int k = 0; k < 12; k++) {
        char dst[16];
        snprintf(dst, sizeof(dst), "198.18.7.%d", 10 + k);
        for (int i = 0; i < 30; i++) ids_observe_beacon(bad, dst, 50000, 443, t + i * 60 + k, 400, "sync.example");
    }
    IdsGuiAlert a;
    int n = live_rows("Beaconing (Unconfirmed)", &a);
    LAB_CHECK(n == 12, "12 periodic destinations are 12 LOW rows (%d)", n);
    minor_is_minor("live");
}
static void t_minor_rows_restart(void) {
    setup();
    IdsGuiAlert a;
    LAB_CHECK(live_rows("Beaconing (Unconfirmed)", &a) == 12, "the rows are back after a restart");
    minor_is_minor("after a restart");
    ids_purge_alerts();
}

static void t_no_churn(void) {
    setup();
    IdsGuiAlert a = {0};
    snprintf(a.sig_name, sizeof(a.sig_name), "Lab Serious");
    snprintf(a.severity, sizeof(a.severity), "HIGH");
    snprintf(a.src_ip, sizeof(a.src_ip), "%s", lab_office[H_TV].ip);
    snprintf(a.dst_ip, sizeof(a.dst_ip), "%s", C2_IP);
    for (int i = 0; i < IDS_MAX_ALERTS; i++) ids_ingest_remote_alert(&a);
    static StorageAlertRecord r[2048];
    double t = (double)time(NULL) - 9000;
    for (int i = 0; i < 120; i++)
        for (int k = 0; k < 2; k++)
            ids_observe_beacon(bad, k ? "198.18.7.10" : "198.18.7.11", 50000, 443, t + i * 60 + k, 400, "sync.example");
    int n = storage_load_alerts(1, NULL, r, 2048), rows = 0;
    for (int i = 0; i < n; i++) rows += !strcmp(r[i].sig_name, "Beaconing (Unconfirmed)");
    LAB_CHECK(rows == 2, "alert list full of serious alerts: 2 periodic connections are raised 2 times, not at every call (%d)", rows);
    ids_purge_alerts();
}

/* Uploads are counted per calendar day: just after midnight the minutes before
 * now belong to two of them, so then the scene plays before midnight. */
static double same_day_now(void) {
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    int today = tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec;
    return (double)now - (today < 600 ? today + 60 : 0);
}

/* The stored record must show the final size, not the size at the first alert. */
static void t_stored_text(void) {
    setup();
    behavior_reset_persistent();      /* earlier scenarios may have begun a later day */
    behavior_set_params(0, 1, 0);
    double t = same_day_now() - 3 * DAY;
    LabCap *c = lab_cap_new(t, 41);
    nightly_backup(c, t, 3);
    live(c, "stored_learn.pcap");
    c = lab_cap_new(t + 3 * DAY - 300, 42);
    for (int i = 0; i < 4; i++)
        lab_tls(c, t + 3 * DAY - 300 + i * 70, lab_office[H_NAS].ip, DROP, (uint16_t)(45000 + i), "files.example", 900, 80000000);
    live(c, "stored_theft.pcap");
    lab_engine_advance(40);
    static StorageAlertRecord r[256];
    int n = storage_load_alerts(1, "HIGH", r, 256);
    double mb = 0;
    for (int i = 0; i < n; i++)
        if (!strcmp(r[i].sig_name, "Data Exfiltration Anomaly"))
            sscanf(strstr(r[i].description, "sent ") ? strstr(r[i].description, "sent ") : "", "sent %lf", &mb);
    IdsGuiAlert a = {0};
    live_rows("Data Exfiltration Anomaly", &a);
    lab_note("live row: %s", a.description);
    LAB_CHECK(mb > 230, "a 305 MB theft is stored as %.0f MB", mb);
    ids_purge_alerts();
}

/* A router that exports NetFlow must be judged like captured traffic. */
static void t_netflow_upload(void) {
    setup();
    behavior_set_params(0, 1, 0);
    double t = (double)time(NULL) - 3 * DAY;
    BehUpload up;
    const char *pc = lab_office[H_DESKTOP].ip;
    const uint64_t MB = 1024 * 1024;
    for (int d = 0; d < 3; d++) behavior_upload_add(pc, 60 * MB, t + d * DAY, &up);
    IdsGuiAlert a = {0};
    ids_observe_upload("netflow:lab", pc, CLOUD, 44000, 443, 60 * MB);
    LAB_CHECK(live_rows("Data Exfiltration Anomaly", &a) == 0 && live_rows("Large Upload (Normal For Device)", &a) == 1 &&
              !strcmp(a.sensor_id, "netflow:lab"), "the usual 60 MB backup seen by a router is LOW | %s", a.description);
    ids_observe_upload("netflow:lab", pc, DROP, 44001, 443, 300 * MB);
    LAB_CHECK(live_rows("Data Exfiltration Anomaly", &a) == 1, "300 MB to another place is HIGH | %s", a.description);
    ids_purge_alerts();
}

static void t_spike_agrees(void) {
    setup();
    behavior_set_params(0, 5, 0);
    BehUpload up;
    const char *nas = "192.168.50.77";
    double now = (double)time(NULL);
    behavior_upload_add(nas, 24000000, now - DAY, &up);
    behavior_upload_add(nas, 1000, now, &up);
    for (int i = 0; i < 30; i++) behavior_observe_flow(nas, CLOUD, 443, 6, IDS_DIR_OUTBOUND, 20000 + i, NULL, NULL);
    behavior_observe_flow(nas, CLOUD, 443, 6, IDS_DIR_OUTBOUND, 24000000, NULL, NULL);
    IdsGuiAlert a = {0};
    LAB_CHECK(live_rows("Behavioral Anomaly: Upload Spike", &a) == 0, "the usual 24 MB backup is not a HIGH upload spike | %s", a.description);
    behavior_observe_flow(nas, CLOUD, 443, 6, IDS_DIR_OUTBOUND, 240000000, NULL, NULL);
    LAB_CHECK(live_rows("Behavioral Anomaly: Upload Spike", &a) == 1, "ten times that is | %s", a.description);
    ids_purge_alerts();
}

/* Devices that keep trying a printer that is gone must not hide the ones that
 * try a port every 5 minutes. */
static void t_slow_in_crowd(void) {
    setup();
    slowscan_reset();
    enum { SCANNERS = 20, CROWD = 300 };
    const uint32_t first = 0x0A0A0A01u;
    uint32_t who, target;
    uint16_t port;
    SlowScanFinding f;
    int found[SCANNERS] = {0}, wrong = 0, seen = 0;
    for (int m = 0; m < 40; m++)
        for (int s = 0; s < 12; s += 3) {
            double t = T0 + m * 300 + s;
            for (uint32_t d = 0; d < CROWD; d++)
                wrong += slowscan_feed(0x0A140000u + d, 0x0A0B0009u, 40000, 9100, 0x02, t + d * 0.001,
                                       &who, &target, &port, &f) != SLOWSCAN_NONE;
            for (uint32_t k = 0; s == 9 && k < SCANNERS; k++)
                if (slowscan_feed(first + k, 0x0A0B0002u, 40000, (uint16_t)(20 + m), 0x02, t + 1 + k * 0.001,
                                  &who, &target, &port, &f) && who == first + k) found[k] = 1;
        }
    for (int k = 0; k < SCANNERS; k++) seen += found[k];
    LAB_CHECK(seen == SCANNERS && !wrong, "%d of %d slow scanners found among %d busy devices, %d false", seen, SCANNERS, CROWD, wrong);
    slowscan_reset();
}

/* Risk without an alert cannot be checked, explained or dismissed by anybody. */
static void t_ordinary_use(void) {
    setup();
    const double t = (double)time(NULL) - 60;
    LabCap *c = lab_cap_new(t, 21);
    char ip[16];
    for (int i = 0; i < 40; i++) {                /* a laptop opens web pages: many addresses, parallel connections */
        snprintf(ip, sizeof(ip), "198.18.3.%d", 1 + i % 20);
        lab_tls(c, t + i * 0.2, lab_office[H_LAPTOP1].ip, ip, (uint16_t)(50000 + i), "site.example", 4000, 300);
    }
    static const int who[] = {H_LAPTOP1, H_LAPTOP2, H_DESKTOP, H_PHONE, H_TV, H_PRINTER};
    for (int i = 0; i < 72; i++)                  /* everybody uses the web application in the office */
        lab_tls(c, t + 10 + i * 0.5, lab_office[who[i % 6]].ip, lab_office[H_NAS].ip, (uint16_t)(52000 + i), "files.office.example", 4000, 300);
    live(c, "ordinary_use.pcap");
    platform_sleep_ms(1500);                      /* the tables are looked at once a second, when a packet arrives */
    c = lab_cap_new(t + 50, 22);
    lab_tls(c, t + 50, lab_office[H_LAPTOP1].ip, "198.18.3.1", 50999, "site.example", 400, 300);
    live(c, "one_more_page.pcap");
    static IdsHostThreatSnapshot ht;
    static IdsGuiAlert all[IDS_MAX_GUI_ALERTS];
    int n = ids_get_alerts_snapshot(all, IDS_MAX_GUI_ALERTS), odd = 0;
    ids_get_host_threat_snapshot(&ht);
    for (int i = 0; i < n; i++) lab_note("%s [%s] %s -> %s | %s", all[i].sig_name, all[i].severity, all[i].src_ip, all[i].dst_ip, all[i].description);
    for (int i = 0; i < ht.count; i++) {
        int rows = 0;
        for (int k = 0; k < n; k++) rows += !strcmp(all[k].src_ip, ht.hosts[i].ip) || !strcmp(all[k].dst_ip, ht.hosts[i].ip);
        if (rows || (!ht.hosts[i].flags && !ht.hosts[i].attack_score && !ht.hosts[i].victim_score)) continue;
        odd++;
        lab_note("%s: labels 0x%x, attack %u, target %u, no alert", ht.hosts[i].ip, ht.hosts[i].flags,
                 (unsigned)ht.hosts[i].attack_score, (unsigned)ht.hosts[i].victim_score);
    }
    LAB_CHECK(ht.count >= 3 && n == 0, "%d devices, %d alerts from browsing and a busy web application", ht.count, n);
    LAB_CHECK(!odd, "no device carries a threat label or score without an alert (%d do)", odd);
}

int main(void) {
    lab_isolate("lab_detection");
    /* One process per scenario: detector state must not carry over. */
    lab_boot("SYN port scan", t_portscan, 0);
    lab_boot("rate-limited port scan", t_slowscan, 0);
    lab_boot("SSH brute force", t_bruteforce, 0);
    lab_boot("ARP spoofing", t_arpspoof, 0);
    lab_boot("rogue DHCP server", t_roguedhcp, 0);
    lab_boot("DNS tunnel", t_dnstunnel, 0);
    lab_boot("periodic callback, no other evidence", t_beacon, 0);
    lab_boot("periodic callback, heavy jitter", t_beacon_jitter, 0);
    lab_boot("periodic callback, TLS without a name", t_beacon_unnamed, 0);
    lab_boot("periodic callback used by the whole office", t_beacon_common, 0);
    lab_boot("periodic callback to a listed address", t_beacon_ioc, 0);
    lab_boot("a listed name behind a very long one", t_long_name, 0);
    lab_boot("periodic callback, then the device attacks", t_beacon_escalates, 0);
    lab_boot("alert list full of minor findings", t_full_list, 0);
    lab_boot("nightly backup", t_backup, 0);
    lab_boot("data theft from a device that also runs backups", t_theft_after_backup, 0);
    lab_boot("data theft from a quiet device", t_theft_quiet_device, 0);
    lab_boot("upload volume is learned", t_upload_learn, 0);
    lab_boot("data theft after a restart", t_upload_after_restart, 0);
    lab_boot("ping sweep", t_pingsweep, 0);
    lab_boot("slow scan, 35 s", t_slow35, 0);
    lab_boot("slow scan, nmap -T1", t_slow_t1, 0);
    lab_boot("slow scan, nmap -T0", t_slow_t0, 0);
    lab_boot("slow sweep of one port", t_slow_sweep, 0);
    lab_boot("slow scan by a suspicious device", t_slow_suspicious, 0);
    lab_boot("fast scan", t_fast_once, 0);
    lab_boot("monitoring server", t_monitoring, 0);
    lab_boot("one-way capture", t_one_way, 0);
    lab_boot("8 hours of ordinary office traffic", t_benign, 0);
    lab_boot("minor findings in risk score and report", t_minor_rows, 0);
    lab_boot("minor findings after a restart", t_minor_rows_restart, 0);
    lab_boot("full list, two periodic connections", t_no_churn, 0);
    lab_boot("size of a theft in the stored record", t_stored_text, 0);
    lab_boot("uploads reported by NetFlow", t_netflow_upload, 0);
    lab_boot("upload spike rule and learned volume", t_spike_agrees, 0);
    lab_boot("slow scans among 300 busy devices", t_slow_in_crowd, 0);
    lab_boot("ordinary use puts no label on a device", t_ordinary_use, 0);
    return lab_finish();
}
