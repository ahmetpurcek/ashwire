/*
 * Cutting a device off at its switch (switches.h), against the real SNMP server of net-snmp and an
 * HTTPS server that answers like Aruba CX, MikroTik and UniFi (tests/switch_sim.py). Everything is
 * on the loopback of this computer. Exit code 77: python3, openssl or snmpd is missing.
 */
#include "app_config.h"
#include "arp_scanner.h"
#include "platform.h"
#include "snmp.h"
#include "storage.h"
#include "switches.h"
#include "warden.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_bad;
static char g_dir[] = "/tmp/ashwire-switch-XXXXXX", g_err[300];
static void check(int ok, const char *what) {
    printf("  %s  %s%s%s\n", ok ? "ok  " : "FAIL", what, ok || !g_err[0] ? "" : "  -- ", ok ? "" : g_err);
    fflush(stdout);
    g_bad += !ok;
}
static int sh(const char *fmt, const char *a) { char c[900]; snprintf(c, sizeof(c), fmt, a, a, a, a, a, a); const int r = system(c); return WIFEXITED(r) ? WEXITSTATUS(r) : 1; }
static const char *mac(int n) { static char m[4][18]; static int i; i = (i + 1) % 4; snprintf(m[i], 18, "02:00:00:00:00:%02X", n); return m[i]; }

static int is_closed(const char *what) {
    char p[80], line[100];
    int hit = 0;
    snprintf(p, sizeof(p), "%s/state", g_dir);
    FILE *f = fopen(p, "r");
    while (f && fgets(line, sizeof(line), f)) { line[strcspn(line, "\n")] = 0; hit |= !strcmp(line, what); }
    if (f) fclose(f);
    return hit;
}

static pid_t run(char *const argv[]) {
    const pid_t pid = fork();
    if (!pid) {
        char log[80];
        snprintf(log, sizeof(log), "%s/log", g_dir);
        if (!freopen(log, "a", stdout) || !freopen(log, "a", stderr)) _exit(1);
        execvp(argv[0], argv);
        _exit(127);
    }
    return pid;
}
static void stop(pid_t p) { if (p > 0) { kill(p, SIGTERM); waitpid(p, NULL, 0); } }

static Switch sw(SwitchKind k, int port, const char *user, const char *a, const char *b) {
    Switch s = {.kind = k, .port = port};
    snprintf(s.name, sizeof(s.name), "%s", k_switch_kind[k]);
    snprintf(s.host, sizeof(s.host), "127.0.0.1");
    snprintf(s.user, sizeof(s.user), "%s", user);
    snprintf(s.secret, sizeof(s.secret), "%s", a);
    snprintf(s.secret2, sizeof(s.secret2), "%s", b);
    return s;
}

/* Everything that every kind has to do. `five`, `seven`: how the switch calls the two ports. */
static void round_trip(Switch *s, const char *five, const char *port5, const char *seven) {
    SwitchPlace p;
    g_err[0] = 0;
    printf(" %s\n", s->name);
    check(switches_save(s, g_err, sizeof(g_err)) == 0 && switches_look(s->id, g_err, sizeof(g_err)) == 0, "answers and may be changed");
    Switch l[4];
    check(switches_list(l, 4) == 1 && l[0].ok && strstr(l[0].status, "Ready") && l[0].model[0] && !l[0].secret[0] && !l[0].secret2[0], "the list has the model and no password");
    printf("        %s | %s\n", l[0].model, l[0].status);
    check(switches_find("10.0.0.5", mac(5), &p, g_err, sizeof(g_err)) == 0 && !p.refuse[0] && !strcmp(p.port, port5) && p.devices == 1, "finds the port of a device");
    check(switches_cut("10.0.0.5", mac(5), 0, 0, &p, g_err, sizeof(g_err)) == 0 && is_closed(five) && switches_is_cut("10.0.0.5"), "closes it");
    check(switches_cut("10.0.0.5", mac(5), 0, 0, &p, g_err, sizeof(g_err)) != 0, "not twice");
    check(switches_remove(s->id, g_err, sizeof(g_err)) != 0, "the switch cannot be forgotten meanwhile");
    switches_cleanup();
    switches_init();
    SwitchCut c[2];
    check(switches_cuts(c, 2) == 1 && !strcmp(c[0].ip, "10.0.0.5") && !strcmp(c[0].port, port5) && !strcmp(c[0].switch_name, s->name), "after a restart it is still known");
    check(switches_release("10.0.0.5", g_err, sizeof(g_err)) == 0 && !is_closed(five) && !switches_is_cut("10.0.0.5"), "and opened again");
    check(switches_cut("10.0.0.254", mac(0xfe), 0, 0, &p, g_err, sizeof(g_err)) != 0 && strstr(g_err, "router"), "never the port of the router");
    if (s->kind != SWITCH_UNIFI) {
        check(switches_cut("10.0.0.8", mac(8), 1, 0, &p, g_err, sizeof(g_err)) != 0 && strstr(g_err, "another switch"), "never the way to another switch");
        check(switches_cut("10.0.0.9", mac(9), 1, 0, &p, g_err, sizeof(g_err)) != 0 && strstr(g_err, "bundle"), "never a bundle");
        check(switches_cut("10.0.0.61", mac(0x61), 1, 0, &p, g_err, sizeof(g_err)) != 0 && p.devices == 4, "never a port with four devices");
        check(switches_cut("10.0.0.71", mac(0x71), 0, 0, &p, g_err, sizeof(g_err)) != 0 && p.devices == 2 && !is_closed(seven), "one with two only if that is wanted");
        check(switches_cut("10.0.0.71", mac(0x71), 1, 0, &p, g_err, sizeof(g_err)) == 0 && is_closed(seven) && switches_release("10.0.0.71", g_err, sizeof(g_err)) == 0, "then yes");
    }
    check(switches_cut("10.0.0.5", mac(5), 0, 1, &p, g_err, sizeof(g_err)) != 0 && !is_closed(five), "AEGIS not without leave");
    Switch again = *s;
    again.automatic = 1;
    again.secret[0] = again.secret2[0] = 0;
    check(switches_save(&again, g_err, sizeof(g_err)) == 0 && switches_automatic(), "the password need not be entered again for a change");
    if (s->kind != SWITCH_UNIFI) check(switches_cut("10.0.0.71", mac(0x71), 1, 1, &p, g_err, sizeof(g_err)) != 0 && !is_closed(seven), "AEGIS never takes a neighbour along");
    switches_cut_later("10.0.0.5", mac(5));
    for (int i = 0; i < 400 && !(is_closed(five) && switches_is_cut("10.0.0.5")); i++) platform_sleep_ms(20);
    check(is_closed(five), "with leave it closes the port in the background");
    platform_sleep_ms(300);
    switches_release_later("10.0.0.5");
    for (int i = 0; i < 400 && switches_is_cut("10.0.0.5"); i++) platform_sleep_ms(20);
    check(!is_closed(five) && !switches_is_cut("10.0.0.5"), "and opens it again");
    Switch thief = *s;
    thief.secret[0] = thief.secret2[0] = 0;
    thief.port++;
    check(switches_save(&thief, g_err, sizeof(g_err)) != 0 && strstr(g_err, "again"), "a stored password is not sent to another address");
    Switch wrong = *s;
    snprintf(wrong.secret, sizeof(wrong.secret), "wrong-passw0rd");
    check(switches_save(&wrong, g_err, sizeof(g_err)) == 0 && switches_look(s->id, g_err, sizeof(g_err)) != 0, "a wrong password is said");
    printf("        %s\n", g_err);
    *s = again;
}

static void forget_all(void) {
    Switch l[SWITCHES_MAX];
    const int n = switches_list(l, SWITCHES_MAX);
    for (int i = 0; i < n; i++) if (switches_remove(l[i].id, g_err, sizeof(g_err)) != 0) check(0, "the switch is forgotten");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    char sim[600], cwd[400], port[8], cert[80], key[80], state[80], conf[80];
    if (sh("command -v python3 >/dev/null && command -v openssl >/dev/null && command -v snmpd >/dev/null%.0s", "") != 0 || !getcwd(cwd, sizeof(cwd)) || !mkdtemp(g_dir)) {
        printf("SKIP: python3, openssl and snmpd are needed\n");
        return 77;
    }
    snprintf(sim, sizeof(sim), "%s/tests/switch_sim.py", cwd);
    snprintf(cert, sizeof(cert), "%s/cert", g_dir);
    snprintf(key, sizeof(key), "%s/key", g_dir);
    snprintf(state, sizeof(state), "%s/state", g_dir);
    snprintf(conf, sizeof(conf), "%s/conf", g_dir);
    if (sh("openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=switch -keyout %s/key -out %s/cert 2>/dev/null", g_dir) != 0) return 77;
    ash_set_config_dir(g_dir);
    ash_set_data_dir(g_dir);
    storage_init();
    scanner_init();
    ids_init();
    ids_set_mac_context("02:00:00:00:00:aa", "02:00:00:00:00:fe", "10.0.0.254", "10.0.0.1");
    switches_init();
    SwitchPlace p;
    check(switches_cut("10.0.0.5", mac(5), 0, 0, &p, g_err, sizeof(g_err)) != 0 && strstr(g_err, "No switch"), "without a switch it says where to add one");

    /* ---- SNMP ---- */
    const int base = 20000 + getpid() % 20000;
    FILE *f = fopen(conf, "w");
    fprintf(f, "agentaddress udp:127.0.0.1:%d\nrwcommunity lab-secret 127.0.0.1\nrocommunity read-only 127.0.0.1\ncreateUser ash SHA \"auth-passw0rd\" AES \"priv-passw0rd\"\n"
               "createUser sha2 SHA-256 \"auth-passw0rd\" AES \"priv-passw0rd\"\nrwuser ash priv\nrwuser sha2 priv\n", base);
    static const char *const sub[] = {".1.3.6.1.2.1.17", ".1.3.6.1.2.1.2", ".1.3.6.1.2.1.31", ".1.0.8802"};
    for (int i = 0; i < 4; i++) fprintf(f, "pass_persist %s /usr/bin/env python3 %s snmp %s\n", sub[i], sim, state);
    fclose(f);
    setenv("SNMP_PERSISTENT_DIR", g_dir, 1);
    setenv("MIBS", "", 1);
    char *const snmpd[] = {"snmpd", "-f", "-Lo", "-C", "-c", conf, "-I", "vacm_conf,vacm_vars,usmConf,usmUser,usmStats,snmpEngine,snmpv3mibs,snmpMPDStats,system_mib,pass,pass_persist", NULL};
    pid_t agent = run(snmpd);
    SnmpTarget t = {.port = base, .version = 2, .timeout_ms = 300};
    snprintf(t.host, sizeof(t.host), "127.0.0.1");
    snprintf(t.community, sizeof(t.community), "lab-secret");
    SnmpVar v = {0};
    for (int i = 0; i < 25; i++) { SnmpSession *s = snmp_open(&t, NULL, 0); const int ok = s && snmp_get(s, "1.3.6.1.2.1.1.1.0", &v) == 0; snmp_close(s); if (ok) break; platform_sleep_ms(200); }
    check(v.type == SNMP_TEXT && v.len > 3, "net-snmp answers");
    Switch a = sw(SWITCH_SNMP2, base, "", "lab-secret", ""), b = sw(SWITCH_SNMP3, base, "ash", "auth-passw0rd", "priv-passw0rd"), c = sw(SWITCH_SNMP3, base, "sha2", "auth-passw0rd", "priv-passw0rd");
    c.sha256 = 1;
    round_trip(&a, "105", "Gi1/0/5", "107");
    forget_all();
    round_trip(&b, "105", "Gi1/0/5", "107");
    forget_all();
    check(switches_save(&c, g_err, sizeof(g_err)) == 0 && switches_look(c.id, g_err, sizeof(g_err)) == 0, "SHA-256 as well");
    c.secret2[0] = 0;
    snprintf(c.secret2, sizeof(c.secret2), "other-passw0rd");
    check(switches_save(&c, g_err, sizeof(g_err)) == 0 && switches_look(c.id, g_err, sizeof(g_err)) != 0, "a wrong password of the encryption is noticed");
    forget_all();
    Switch ro = sw(SWITCH_SNMP2, base, "", "read-only", "");
    check(switches_save(&ro, g_err, sizeof(g_err)) == 0 && switches_look(ro.id, g_err, sizeof(g_err)) != 0 && strstr(g_err, "not close"), "a community that may only read is told apart");
    printf("        %s\n", g_err);
    check(switches_cut("10.0.0.5", mac(5), 0, 0, &p, g_err, sizeof(g_err)) != 0 && !is_closed("105"), "and closes nothing");
    forget_all();
    /* One switch of two is silent. */
    a.id = 0; a.automatic = 1; snprintf(a.secret, sizeof(a.secret), "lab-secret");
    Switch mute = sw(SWITCH_SNMP2, base + 1, "", "x", "");
    check(switches_save(&a, g_err, sizeof(g_err)) == 0 && switches_save(&mute, g_err, sizeof(g_err)) == 0 &&
          switches_cut("10.0.0.5", mac(5), 0, 1, &p, g_err, sizeof(g_err)) != 0 && strstr(g_err, "Not every switch"), "AEGIS waits if one switch is silent: it might be the right one");
    check(switches_remove(mute.id, g_err, sizeof(g_err)) == 0, "a switch is taken off the list");
    /* The switch goes away while a port is closed. */
    check(switches_cut("10.0.0.5", mac(5), 0, 0, &p, g_err, sizeof(g_err)) == 0, "closed");
    stop(agent);
    check(switches_release("10.0.0.5", g_err, sizeof(g_err)) != 0 && switches_is_cut("10.0.0.5"), "if the switch does not answer, the closed port is not forgotten");
    agent = run(snmpd);
    for (int i = 0; i < 25 && switches_release("10.0.0.5", g_err, sizeof(g_err)) != 0; i++) platform_sleep_ms(200);
    check(!switches_is_cut("10.0.0.5") && !is_closed("105"), "and opened when it is back");
    stop(agent);
    forget_all();

    /* ---- HTTPS ---- */
    static const struct { SwitchKind kind; const char *five, *port5, *seven; } web[] = {
        {SWITCH_ARUBA_CX, "1/1/5", "1/1/5", "1/1/7"}, {SWITCH_MIKROTIK, "ether5", "ether5", "ether7"}, {SWITCH_UNIFI, "02:00:00:00:00:05", "port 5", ""}};
    for (int i = 0; i < 3; i++) {
        snprintf(port, sizeof(port), "%d", base + 2 + i);
        char *const argv[] = {"python3", sim, "https", (char *)k_switch_kind[web[i].kind], port, cert, key, state, NULL};
        const pid_t srv = run(argv);
        platform_sleep_ms(700);
        Switch s = sw(web[i].kind, base + 2 + i, "ash", "p%ss wort+1", "");
        g_err[0] = 0;
        for (int k = 0; k < 10 && !strstr(g_err, "sha256//"); k++) { s.id ? 0 : switches_save(&s, g_err, sizeof(g_err)); switches_look(s.id, g_err, sizeof(g_err)); if (!strstr(g_err, "sha256//")) platform_sleep_ms(300); }
        const char *pin = strstr(g_err, "sha256//");
        check(pin != NULL, "a certificate of its own is not trusted until its key is confirmed");
        if (pin) snprintf(s.pin, sizeof(s.pin), "%.52s", pin);
        round_trip(&s, web[i].five, web[i].port5, web[i].seven);
        Switch other = s;
        other.pin[10] = other.pin[10] == 'A' ? 'B' : 'A';
        snprintf(other.secret, sizeof(other.secret), "p%%ss wort+1");
        check(switches_save(&other, g_err, sizeof(g_err)) == 0 && switches_look(s.id, g_err, sizeof(g_err)) != 0 && strstr(g_err, "another key"), "with another key nothing is sent");
        forget_all();
        stop(srv);
    }

    switches_cleanup();
    ids_cleanup();
    scanner_cleanup();
    storage_cleanup();
    sh("rm -rf %s", g_dir);
    printf("=== test_switches: %s ===\n", g_bad ? "FAILED" : "all passed");
    return g_bad != 0;
}
