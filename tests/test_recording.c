/*
 * A recording is judged by its own clock (siphon_replay_recording), and a NetBIOS question does not
 * name the one who asks. Both were found with five minutes of a real network.
 */
#include "siphon.h"
#include "siphon_replay.h"
#include "warden.h"

#include <arpa/inet.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_path[] = "/tmp/ashwire-rec-XXXXXX";
static pcap_dumper_t *g_out;
static double T;

static void put(const uint8_t *f, int n) {
    struct pcap_pkthdr h = {.ts = {(time_t)T, (suseconds_t)((T - (double)(time_t)T) * 1e6)}, .caplen = (bpf_u_int32)n, .len = (bpf_u_int32)n};
    pcap_dump((u_char *)g_out, &h, f);
}
static void arp_ask(int who, int whom) {
    uint8_t f[60] = {255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, (uint8_t)who, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, (uint8_t)who, 10, 7, 0, (uint8_t)who};
    f[38] = 10; f[39] = 7; f[41] = (uint8_t)whom;
    put(f, 60);
}
/* `op` 0: a question, 5: a registration. kind: the 16th character. */
static void netbios(int who, const char *name, int kind, int op, int group) {
    uint8_t f[14 + 28 + 68] = {255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, (uint8_t)who, 8, 0, 0x45}, *ip = f + 14, *m = ip + 28;
    const int n = op ? 68 : 50;
    ip[3] = (uint8_t)(28 + n); ip[8] = 64; ip[9] = 17; ip[12] = 10; ip[13] = 7; ip[15] = (uint8_t)who; ip[16] = 10; ip[17] = 7; ip[19] = 255;
    ip[21] = 137; ip[23] = 137; ip[25] = (uint8_t)(8 + n);
    m[2] = (uint8_t)(op << 3 | 1); m[3] = 0x10; m[5] = 1; m[11] = op ? 1 : 0; m[12] = 32;
    for (int i = 0; i < 16; i++) {
        const int c = i == 15 ? kind : i < (int)strlen(name) ? name[i] : name[0] == '*' ? 0 : ' ';
        m[13 + 2 * i] = (uint8_t)('A' + (c >> 4)); m[14 + 2 * i] = (uint8_t)('A' + (c & 15));
    }
    m[47] = 32; m[49] = 1;
    if (op) { m[50] = 0xC0; m[51] = 12; m[53] = 32; m[55] = 1; m[61] = 6; m[62] = group ? 0x80 : 0; m[64] = 10; m[65] = 7; m[67] = (uint8_t)who; }
    put(f, 14 + 28 + n);
}

static int g_alerts, g_bad;
static void look(void (*make)(void)) {
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, 65535);
    g_out = pcap_dump_open(dead, g_path);
    T = 1700000000.0;
    make();
    pcap_dump_close(g_out);
    pcap_close(dead);
    full_monitor_init();
    ids_init();
    ids_set_network_range("10.7.0.0/24");
    SiphonReplayStats st;
    if (siphon_replay_recording(g_path, 0, &st) != 0) { printf("  FAIL  %s\n", st.err); _exit(1); }
    g_alerts = (int)st.alerts;
}
static int has(const char *sig) {
    static IdsGuiAlert a[IDS_MAX_GUI_ALERTS];
    const int n = ids_get_alerts_snapshot(a, IDS_MAX_GUI_ALERTS);
    int k = 0;
    for (int i = 0; i < n; i++) { k += strstr(a[i].sig_name, sig) != NULL; if (getenv("V")) printf("    %s: %s\n", a[i].sig_name, a[i].description); }
    return k;
}
static const char *name_of(const char *ip) {
    static IdsHostThreatSnapshot s;
    ids_get_host_threat_snapshot(&s);
    for (int i = 0; i < s.count; i++) if (!strcmp(s.hosts[i].ip, ip)) return s.hosts[i].hostname;
    return "";
}

static void quiet_net(void) { for (int i = 0; i < 3000; i++) { arp_ask(1 + i % 3, 10 + i % 5); T += 0.2; } }
static void real_storm(void) { for (int i = 0; i < 6000; i++) { arp_ask(9, 10); T += 0.001; } }
static void names(void) {
    netbios(20, "*", 0, 0, 0); T += 1;
    netbios(21, "FILESERVER", 0x20, 0, 0); T += 1;
    netbios(22, "WORKGROUP", 0, 5, 1); T += 1;
    netbios(23, "RECEPTION", 0, 5, 0); T += 1;
}
static int t_quiet(void) { look(quiet_net); return g_alerts == 0; }
static int t_storm(void) { look(real_storm); return has("Broadcast Storm") == 1; }
static int t_asks(void) { look(names); return !name_of("10.7.0.20")[0] && !name_of("10.7.0.21")[0]; }
static int t_group(void) { look(names); return !name_of("10.7.0.22")[0]; }
static int t_own(void) { look(names); return !strcasecmp(name_of("10.7.0.23"), "RECEPTION"); }

int main(void) {
    static const struct { const char *what; int (*run)(void); } t[] = {
        {"ten minutes of ordinary broadcasts are no storm, however fast they are read", t_quiet}, {"a real storm is one", t_storm},
        {"who asks for a name does not get it", t_asks}, {"nor does a member of a group", t_group}, {"who registers it does", t_own}};
    const int fd = mkstemp(g_path);
    if (fd < 0) return 1;
    close(fd);
    for (int i = 0; i < 5; i++) {
        fflush(stdout);
        const pid_t p = fork();
        if (!p) _exit(!t[i].run());
        int st = 0;
        waitpid(p, &st, 0);
        const int ok = WIFEXITED(st) && !WEXITSTATUS(st);
        printf("  %s  %s\n", ok ? "ok  " : "FAIL", t[i].what);
        g_bad += !ok;
    }
    unlink(g_path);
    printf("test_recording: %s\n", g_bad ? "FAILED" : "all passed");
    return g_bad != 0;
}
