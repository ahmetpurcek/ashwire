/*
 * WARDEN against labelled synthetic traffic, on the capture's own clock.
 * An attack counts as detected only when the expected signature fires AND
 * names the right host; "some alert appeared" is not enough.
 */
#include "lab.h"
#include "lab_traffic.h"

#include "platform.h"
#include "siphon_replay.h"

#include <stdio.h>
#include <string.h>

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

static void t_beacon(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 7);
    for (int i = 0; i < 90; i++) {
        double t = T0 + i * 60 + lab_rand(c, -3, 3);
        lab_tls(c, t, bad, "198.18.200.66", (uint16_t)(43000 + i), "cdn-update-sync.example", 420, 300);
    }
    replay(c, "c2_beacon");
    expect("TLS callback every 60 s, 5% jitter, 90 min", "Beaconing", bad);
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

/* nmap -T0/-T1 style: every gap is longer than the tracker's idle timeout. */
static void t_veryslow(void) {
    setup();
    replay(syn_scan(35.0, 120, 9), "very_slow_scan");
    int gap, win, span, uniq;
    ids_get_scan_window_params(&gap, &win, &span, &uniq);
    LAB_KNOWN_DEFECT("DETECT-SLOWSCAN", hit("Port Scan", bad) != NULL,
                     "120 ports probed one every 35 s for 70 min: no scan alert (idle gap %d s, window %d s, %d ports)",
                     gap, win, uniq);
}

static void t_benign(void) {
    setup();
    LabCap *c = lab_cap_new(T0, 42);
    lab_benign_day(c, T0, 8.0);
    replay(c, "benign_day");
    struct { char key[160]; int n; char desc[128]; } seen[SIPHON_SANDBOX_MAX_ALERTS];
    int kinds = 0, high = 0;
    for (int i = 0; i < g_rep.alert_count; i++) {
        const IdsGuiAlert *a = &g_rep.alerts[i];
        char key[160];
        snprintf(key, sizeof(key), "%s [%s] %s -> %s", a->sig_name, a->severity, a->src_ip, a->dst_ip);
        high += !strcmp(a->severity, "HIGH") || !strcmp(a->severity, "CRITICAL");
        int k = 0;
        while (k < kinds && strcmp(seen[k].key, key)) k++;
        if (k == kinds) { snprintf(seen[kinds].key, sizeof(seen[0].key), "%s", key); snprintf(seen[kinds].desc, sizeof(seen[0].desc), "%s", a->description); seen[kinds++].n = 0; }
        seen[k].n++;
    }
    for (int k = 0; k < kinds; k++) lab_note("%3dx %s | %s", seen[k].n, seen[k].key, seen[k].desc);
    LAB_KNOWN_DEFECT("DETECT-FALSEPOS", high == 0,
                     "%d HIGH/CRITICAL alerts%s about %d connections in 8 h of traffic without any attack", high,
                     g_rep.alert_count == SIPHON_SANDBOX_MAX_ALERTS ? " (report is full, real number is higher)" : "", kinds);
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
    lab_boot("C2 beacon", t_beacon, 0);
    lab_boot("ping sweep", t_pingsweep, 0);
    lab_boot("blind spot: scan slower than the tracker's idle gap", t_veryslow, 0);
    lab_boot("8 hours of ordinary office traffic", t_benign, 0);
    return lab_finish();
}
