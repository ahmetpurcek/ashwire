/*
 * test_lab_feeds.c — do the threat lists and the CVE data stay right while they
 * update themselves? The "internet" is a small web server on the private
 * loopback of this test; nothing leaves the process.
 */
#include "lab.h"
#include "app_config.h"
#include "cve_nvd.h"
#include "cve_update.h"
#include "device_addr.h"
#include "feed_update.h"
#include "platform.h"
#include "threat_intel.h"
#include "warden_sig.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

/* ------------------------------------------------------------ the internet */

typedef struct { const char *path; int status; const char *body; size_t len; long claim; } Page;
static Page            g_pages[24];
static int             g_npages, g_port, g_hits;
static char            g_last[2048];          /* last request for the NVD page */
static pthread_mutex_t g_plock = PTHREAD_MUTEX_INITIALIZER;

static void page(const char *path, int status, const char *body, long claim) {
    pthread_mutex_lock(&g_plock);
    int i = 0;
    while (i < g_npages && strcmp(g_pages[i].path, path)) i++;
    if (i == g_npages) g_npages++;
    g_pages[i] = (Page){path, status, body, strlen(body), claim};
    pthread_mutex_unlock(&g_plock);
}

static int hits(void) { pthread_mutex_lock(&g_plock); int h = g_hits; g_hits = 0; pthread_mutex_unlock(&g_plock); return h; }

static void *serve(void *arg) {
    int l = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(l, NULL, NULL);
        if (c < 0) return NULL;
        char rq[2048] = "", url[1900] = "", h[200];
        ssize_t n = recv(c, rq, sizeof(rq) - 1, 0);
        if (n > 0) sscanf(rq, "GET %1899s", url);
        pthread_mutex_lock(&g_plock);
        g_hits++;
        if (!strncmp(url, "/nvd", 4)) snprintf(g_last, sizeof(g_last), "%s", url);
        Page p = {"", 404, "no", 2, 0};
        for (int i = 0; i < g_npages; i++)
            if (!strncmp(url, g_pages[i].path, strlen(g_pages[i].path)) && (!strstr(g_pages[i].path, "#") )) p = g_pages[i];
        for (int i = 0; i < g_npages; i++) {          /* "/nvd#1": page of the list that starts at entry 1 */
            const char *hash = strchr(g_pages[i].path, '#');
            char want[40];
            if (!hash || strncmp(url, g_pages[i].path, (size_t)(hash - g_pages[i].path))) continue;
            snprintf(want, sizeof(want), "startIndex=%s", hash + 1);
            const char *at = strstr(url, want);
            if (at && (at[strlen(want)] == '\0' || at[strlen(want)] == '&')) p = g_pages[i];
        }
        pthread_mutex_unlock(&g_plock);
        int hl = snprintf(h, sizeof(h), "HTTP/1.1 %d X\r\nContent-Length: %ld\r\nConnection: close\r\n\r\n",
                          p.status, p.claim ? p.claim : (long)p.len);
        send(c, h, (size_t)hl, MSG_NOSIGNAL);
        for (size_t o = 0; o < p.len; ) {
            ssize_t s = send(c, p.body + o, p.len - o, MSG_NOSIGNAL);
            if (s <= 0) break;
            o += (size_t)s;
        }
        close(c);
    }
}

static void internet(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sl = sizeof(a);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    pthread_t t;
    LAB_CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 16) == 0 &&
              getsockname(l, (struct sockaddr *)&a, &sl) == 0 && pthread_create(&t, NULL, serve, (void *)(intptr_t)l) == 0,
              "a stand-in for the internet runs on the private loopback");
    pthread_detach(t);
    g_port = ntohs(a.sin_port);
}

static void site(const char *env, const char *path) {
    char u[128];
    snprintf(u, sizeof(u), "http://127.0.0.1:%d%s", g_port, path);
    setenv(env, u, 1);
}

/* ------------------------------------------------------------ threat lists */

static int bad_ip(const char *ip) { char s[64], l[64]; return threat_intel_check_ip(htonl(devaddr_parse(ip)), s, sizeof(s), l, sizeof(l)); }
static int bad_name(const char *n) { char s[64], l[64]; return threat_intel_check_domain(n, s, sizeof(s), l, sizeof(l)); }
static ThreatIntelFeed feed(TiFeedKind k) { static ThreatIntelStats st; threat_intel_get_stats(&st); return st.feeds[k]; }

static char *day(int ago) {
    static char b[4][16];
    static int i;
    time_t t = time(NULL) - ago * 86400;
    struct tm tmv;
    gmtime_r(&t, &tmv);
    i = (i + 1) % 4;
    strftime(b[i], sizeof(b[i]), "%Y-%m-%d", &tmv);
    return b[i];
}

#define FOX(id, what, type, sure) \
    "\"%s 10:00:00\", \"" id "\", \"" what "\", \"" type "\", \"botnet_cc\", \"win.x\", \"None\", \"Sliver\", \"\", \"" sure "\", \"False\"\n"

static void age_file(const char *dir_env, const char *name, int days) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", getenv(dir_env), name);
    struct utimbuf u = {time(NULL) - days * 86400, time(NULL) - days * 86400};
    LAB_CHECK(utime(p, &u) == 0, "%s is now %d days old", name, days);
}

static char *rule_file(size_t size, int version) {
    char *b = malloc(size + 400);
    size_t n = (size_t)sprintf(b, "# rules %d\nalert tcp any any -> any any (msg:\"first\"; content:\"aaaa1\"; sid:%d1; rev:1;)\n", version, version);
    memset(b + n, '#', size - n);
    for (size_t i = n + 100; i < size; i += 100) b[i] = '\n';
    b[size - 1] = '\n';
    sprintf(b + size, "alert tcp any any -> any any (msg:\"last\"; content:\"zzzz9\"; sid:%d2; rev:1;)\n", version);
    return b;
}

static void t_lists(void) {
    char dir[300], rules[320];
    lab_path(dir, sizeof(dir), "ti");
    lab_path(rules, sizeof(rules), "ti-rules");
    setenv("ASHWIRE_TI_DIR", dir, 1);
    setenv("ASHWIRE_RULES_DIR", rules, 1);
    internet();
    site("ASHWIRE_TI_SSLBL_JA3_URL", "/ja3");
    site("ASHWIRE_TI_SSLBL_IP_URL", "/sslip");
    site("ASHWIRE_TI_FEODO_URL", "/feodo");
    site("ASHWIRE_TI_SPAMHAUS_URL", "/drop");
    site("ASHWIRE_TI_SPAMHAUS6_URL", "/drop6");
    site("ASHWIRE_TI_TOR_URL", "/tor");
    site("ASHWIRE_TI_ET_RULES_URL", "/rules");

    LAB_CHECK(feed(TI_FEED_THREATFOX).state == TI_STATE_NEEDS_KEY && feed(TI_FEED_URLHAUS).state == TI_STATE_NEEDS_KEY,
              "without the free abuse.ch key ThreatFox and URLhaus say that they need it");
    LAB_CHECK(!threat_intel_key_valid("short") && !threat_intel_key_valid("0123456789abcdef/../../x") &&
              threat_intel_key_valid("0123456789abcdef0123456789abcdef0123456789abcdef"), "only something like a key is taken as a key");
    site("ASHWIRE_TI_THREATFOX_URL", "/fox");
    site("ASHWIRE_TI_URLHAUS_URL", "/haus");

    char fox1[2000], fox2[1000], *big = rule_file(12u * 1024 * 1024, 71);
    snprintf(fox1, sizeof(fox1), "# ThreatFox\n"
             FOX("101", "198.18.90.1:443", "ip:port", "100") FOX("102", "c2.example", "domain", "90")
             FOX("103", "https://github.com/a/b.exe", "url", "100") FOX("104", "198.18.90.4:80", "ip:port", "25")
             FOX("105", "http://gate.example/x.php", "url", "75") FOX("106", "198.18.90.6:80", "ip:port", "100"),
             day(0), day(0), day(0), day(0), day(0), day(29));
    page("/fox", 200, fox1, 0);
    page("/haus", 200, "# URLhaus\n"
         "\"1\",\"2026-12-28\",\"http://198.18.91.1:8080/i\",\"online\",\"2026-12-28\",\"malware_download\",\"elf\",\"x\",\"y\"\n"
         "\"2\",\"2026-12-28\",\"http://198.18.91.2/i\",\"offline\",\"\",\"malware_download\",\"elf\",\"x\",\"y\"\n"
         "\"3\",\"2026-12-28\",\"https://drop.example/a.zip\",\"online\",\"\",\"malware_download\",\"a,b\",\"x\",\"y\"\n"
         "\"4\",\"2026-12-28\",\"https://raw.githubusercontent.com/a/b\",\"online\",\"\",\"malware_download\",\"z\",\"x\",\"y\"\n", 0);
    page("/ja3", 200, "# JA3\nabcdef0123456789abcdef0123456789,2020-01-01,2021-01-01,Adware\n", 0);
    page("/sslip", 200, "# nothing listed today\n", 0);
    page("/feodo", 200, "# feodo\n198.18.92.1\n", 0);
    page("/drop", 200, "; DROP\n198.18.93.0/24 ; SBL1\n", 0);
    page("/drop6", 200, "; DROPv6\n2001:db8:bad::/48 ; SBL2\n", 0);
    page("/tor", 200, "198.18.94.1\n", 0);
    page("/rules", 200, big, 0);

    LAB_CHECK(threat_intel_sync_now() == TI_FEED_COUNT, "all %d lists arrive", TI_FEED_COUNT);
    LAB_CHECK(bad_ip("198.18.90.1") && bad_ip("198.18.91.1") && bad_ip("198.18.92.1") && bad_ip("198.18.93.7") && bad_ip("198.18.94.1") &&
              bad_ip("2001:db8:bad:1::7") && !bad_ip("2001:db8:bae::7") && bad_name("c2.example") && bad_name("drop.example") && bad_name("gate.example"), "their addresses and names are known");
    LAB_CHECK(!bad_name("github.com") && !bad_name("raw.githubusercontent.com"), "one bad file on GitHub does not make GitHub a threat");
    LAB_CHECK(!bad_ip("198.18.90.4") && !bad_ip("198.18.91.2"), "unsure and taken-down entries are left out");
    LAB_CHECK(feed(TI_FEED_SSLBL_IP).state == TI_STATE_OK && feed(TI_FEED_SSLBL_IP).entries == 0, "a list that is empty at its source is not an error");
    LAB_CHECK(wardensig_ext_rule_count() == 2, "a 12 MB rule file is loaded to its last line (%d of 2 rules)", wardensig_ext_rule_count());
    LAB_CHECK(!threat_intel_due(86400), "nothing is due right after an update");

    lab_section("the next day everything goes wrong");
    snprintf(fox2, sizeof(fox2), "# ThreatFox\n" FOX("201", "198.18.90.9:443", "ip:port", "100"), day(0));
    page("/fox", 200, fox2, 0);
    page("/feodo", 500, "sorry", 0);
    page("/drop", 200, "<html>Please log in to the hotel network</html>", 0);
    page("/tor", 200, "198.18.94.2\n", 5000);
    char *half = rule_file(4096, 72);
    page("/rules", 200, half, 900000);
    threat_intel_sync_now();
    LAB_CHECK(bad_ip("198.18.92.1") && bad_ip("198.18.93.7") && bad_ip("198.18.94.1") && !bad_ip("198.18.94.2"),
              "a server error, a login page and half a list do not replace the lists that work");
    LAB_CHECK(wardensig_ext_rule_count() == 2, "half a rule file does not replace the rules");
    LAB_CHECK(feed(TI_FEED_FEODO).state == TI_STATE_FAILED && strstr(feed(TI_FEED_FEODO).error, "500") && feed(TI_FEED_SPAMHAUS).error[0] &&
              feed(TI_FEED_ET_RULES).state == TI_STATE_FAILED, "each of them says what went wrong: \"%s\"", feed(TI_FEED_SPAMHAUS).error);
    LAB_CHECK(bad_ip("198.18.90.9") && bad_ip("198.18.90.1") && bad_name("c2.example"),
              "ThreatFox lists two days only: what it named yesterday is still known");

    lab_section("a month later");
    age_file("ASHWIRE_TI_DIR", "tor_exits.txt", 31);
    age_file("ASHWIRE_TI_DIR", "spamhaus_drop.txt", 2);
    char p[512];
    snprintf(p, sizeof(p), "%s/threatfox.csv", dir);
    FILE *f = fopen(p, "a");
    if (f) { fprintf(f, FOX("90", "198.18.90.50:1", "ip:port", "100"), day(31)); fclose(f); }
    threat_intel_load_cache();
    LAB_CHECK(!bad_ip("198.18.94.1"), "addresses from a list nobody could renew for 30 days accuse nobody any more");
    LAB_CHECK(bad_ip("198.18.93.7") && time(NULL) - feed(TI_FEED_SPAMHAUS).updated > 86400, "after a restart the age of a list is still known");
    LAB_CHECK(threat_intel_due(86400), "a two-day-old list is due");
    threat_intel_sync_now();
    LAB_CHECK(!bad_ip("198.18.90.50") && bad_ip("198.18.90.1"), "ThreatFox entries leave after 30 days");
    free(big); free(half);
}

static void t_by_itself(void) {
    char dir[300], rules[320];
    lab_path(dir, sizeof(dir), "ti2");
    lab_path(rules, sizeof(rules), "ti2-rules");
    setenv("ASHWIRE_TI_DIR", dir, 1);
    setenv("ASHWIRE_RULES_DIR", rules, 1);
    internet();
    static const char *const off[] = {"ASHWIRE_TI_SSLBL_JA3_URL", "ASHWIRE_TI_SSLBL_IP_URL", "ASHWIRE_TI_THREATFOX_URL",
                                      "ASHWIRE_TI_URLHAUS_URL", "ASHWIRE_TI_SPAMHAUS_URL", "ASHWIRE_TI_SPAMHAUS6_URL", "ASHWIRE_TI_TOR_URL", "ASHWIRE_TI_ET_RULES_URL"};
    for (size_t i = 0; i < sizeof(off) / sizeof(off[0]); i++) setenv(off[i], "disabled", 1);
    site("ASHWIRE_TI_FEODO_URL", "/feodo");
    site("ASHWIRE_NVD_URL", "/nvd");
    page("/feodo", 200, "198.18.92.1\n", 0);

    ash_settings_set_int(FEED_UPDATE_SETTING, 0);
    for (double t = 1000; t < 6000; t += 2) feed_update_tick(t);
    platform_sleep_ms(300);
    LAB_CHECK(hits() == 0 && !bad_ip("198.18.92.1"), "turned off: nothing is fetched");
    ash_settings_set_int(FEED_UPDATE_SETTING, 1);
    feed_update_tick(10.0);
    for (double t = 12; t < 128; t += 2) feed_update_tick(t);
    platform_sleep_ms(300);
    LAB_CHECK(hits() == 0, "the first two minutes after a start are left alone");
    for (double t = 128; t < 760; t += 2) feed_update_tick(t);
    LAB_WAIT(bad_ip("198.18.92.1"), 5000);
    LAB_CHECK(bad_ip("198.18.92.1"), "then a list that is missing is fetched without anybody asking");
    int n = hits();
    for (double t = 760; t < 40000; t += 2) feed_update_tick(t);
    platform_sleep_ms(300);
    CveUpdateState cu;
    LAB_WAIT((feed_update_cve_state(&cu), !cu.running), 30000);
    LAB_CHECK(!cu.running && !cu.updated && strstr(cu.message, "failed"),
              "without a connection the CVE update says so: %s", cu.message);
    LAB_CHECK(n >= 1 && threat_intel_due(86400) == 0 && hits() == 0, "and not again on the same day");
    feed_update_stop();
}

/* ------------------------------------------------------------ CVE data */

#define CPE(vendor, product, target) "cpe:2.3:a:" vendor ":" product ":*:*:*:*:*:" target ":*:*"
#define CVE(id, metric, score, sev, cpe, end) \
    "{\"cve\":{\"id\":\"" id "\",\"descriptions\":[{\"lang\":\"en\",\"value\":\"text of " id "\"}]," \
    "\"metrics\":{\"" metric "\":[{\"cvssData\":{\"baseScore\":" score ",\"baseSeverity\":\"" sev "\"}}]}," \
    "\"configurations\":[{\"nodes\":[{\"cpeMatch\":[{\"vulnerable\":true,\"criteria\":\"" cpe "\"" end "}]}]}]}}"
#define UPTO(v) ",\"versionEndExcluding\":\"" v "\""

static int match(const char *product, const char *version, const char *cve, VulnerabilityNote *hit) {
    static VulnerabilityNote v[16];
    int n = 0;
    cve_nvd_match(product, "", version, "", v, &n, 16);
    for (int i = 0; i < n; i++)
        if (!cve || !strcmp(v[i].cve_id, cve)) { if (hit) *hit = v[i]; return n; }
    return 0;
}

static void t_cve(void) {
    char out[320], kev[96], epss[96], err[200];
    lab_path(out, sizeof(out), "cve_nvd.tsv");
    setenv("ASHWIRE_CVE_NVD_DB", out, 1);
    internet();
    site("ASHWIRE_NVD_URL", "/nvd");
    snprintf(kev, sizeof(kev), "http://127.0.0.1:%d/kev", g_port);
    snprintf(epss, sizeof(epss), "http://127.0.0.1:%d/epss", g_port);
    page("/kev", 200, "{\"vulnerabilities\":[]}", 0);
    page("/epss", 200, "cve,epss\nCVE-2026-0001,0.5\n", 0);
    page("/nvd#0", 200, "{\"totalResults\":5,\"vulnerabilities\":["
         CVE("CVE-2026-0001", "cvssMetricV31", "7.5", "HIGH", CPE("apache", "http_server", "*"), UPTO("2.4.60")) ","
         CVE("CVE-2026-0002", "cvssMetricV40", "9.3", "CRITICAL", CPE("openbsd", "openssh", "*"), UPTO("9.9")) ","
         CVE("CVE-2026-0003", "cvssMetricV31", "9.8", "CRITICAL", CPE("someone", "nginx", "wordpress"), UPTO("9.0")) "]}", 0);
    page("/nvd#3", 200, "{\"totalResults\":5,\"vulnerabilities\":["
         CVE("CVE-2026-0004", "cvssMetricV31", "5.0", "MEDIUM", CPE("someone", "server", "*"), UPTO("99")) ","
         CVE("CVE-2026-0005", "cvssMetricV31", "8.0", "HIGH", CPE("redis", "redis", "*"), "") "]}", 0);
    CveUpdateStats st;
    int rc = cve_update_run(CVE_NVD_DEFAULT_URL, kev, epss, out, 0, 0, &st, err, sizeof(err));
    LAB_CHECK(rc == 0 && st.nvd_cves == 5 && st.pages == 2, "the first update reads every page (%d CVEs, %d pages) %s", st.nvd_cves, st.pages, err);
    cve_nvd_reload();
    VulnerabilityNote v;
    LAB_CHECK(match("Apache", "2.4.50", "CVE-2026-0001", &v) && !match("Apache", "2.4.61", NULL, NULL), "a hole of the Apache web server is found under the name the server uses");
    LAB_CHECK(match("OpenSSH", "9.6p1", "CVE-2026-0002", &v) && !strcmp(v.severity, "CRITICAL") && v.cvss > 9.0f, "a CVE with only a version 4 score is as serious as it is");
    LAB_CHECK(!match("nginx", "1.18.0", NULL, NULL), "a WordPress plug-in called nginx is not the nginx server");
    LAB_CHECK(!match("HTTP Server", "1.0", NULL, NULL), "a product that is just called \"server\" does not match every server");
    time_t done = cve_update_complete_to(out);
    LAB_CHECK(done && time(NULL) - done < 60, "the file remembers that it is complete up to now");

    lab_section("later updates ask only for what changed");
    page("/kev", 200, "{\"vulnerabilities\":[{\"cveID\":\"CVE-2026-0002\",\"vendorProject\":\"OpenBSD\",\"product\":\"OpenSSH\",\"vulnerabilityName\":\"n\",\"shortDescription\":\"d\",\"requiredAction\":\"patch\"}]}", 0);
    page("/nvd#0", 200, "{\"totalResults\":1,\"vulnerabilities\":["
         CVE("CVE-2026-0001", "cvssMetricV31", "7.5", "HIGH", CPE("apache", "http_server", "*"), UPTO("2.4.40")) "]}", 0);
    rc = cve_update_run(CVE_NVD_DEFAULT_URL, kev, epss, out, 0, 0, &st, err, sizeof(err));
    char *from = strstr(g_last, "lastModStartDate=");
    LAB_CHECK(rc == 0 && st.nvd_cves == 1 && st.kept >= 1 && from && !strncmp(from + 17, day(1), 10), "asked from %.10s on, %d older rows kept", from ? from + 17 : "?", st.kept);
    cve_nvd_reload();
    LAB_CHECK(!match("Apache", "2.4.50", NULL, NULL) && match("Apache", "2.4.39", "CVE-2026-0001", NULL), "NVD's correction replaces the old range");
    LAB_CHECK(match("OpenSSH", "9.6p1", "CVE-2026-0002", &v) && v.kev, "an unchanged CVE stays, and learns that it is exploited now");

    lab_section("an update that breaks off changes nothing");
    page("/nvd#0", 200, "{\"totalResults\":4000,\"vulnerabilities\":[]}", 0);
    rc = cve_update_run(CVE_NVD_DEFAULT_URL, kev, epss, out, 0, 0, &st, err, sizeof(err));
    LAB_CHECK(rc != 0 && err[0] && cve_update_complete_to(out) >= done, "NVD sends less than it announced: %s", err);
    page("/nvd#0", 403, "blocked", 0);
    atomic_int stop = 1;
    rc = cve_update_run_until(CVE_NVD_DEFAULT_URL, kev, epss, out, 0, 0, &stop, &st, err, sizeof(err));
    cve_nvd_reload();
    LAB_CHECK(rc != 0 && match("Apache", "2.4.39", "CVE-2026-0001", NULL) && match("OpenSSH", "9.6p1", "CVE-2026-0002", NULL), "the data is still there (%s)", err);
}

int main(void) {
    lab_isolate("lab_feeds");
    lab_boot("threat lists", t_lists, 0);
    lab_boot("updates without anybody asking", t_by_itself, 0);
    lab_boot("CVE data", t_cve, 0);
    return lab_finish();
}
