/*
 * test_phase4_fixes.c — Phase 4 regression tests (SONAR, ATLAS, DOSSIER, AI)
 */
#include "ai_analyst.h"
#include "ai_json.h"
#include "ai_tools.h"
#include "app_config.h"
#include "atlas.h"
#include "atlas_mmdb.h"
#include "demo.h"
#include "dossier.h"
#include "platform.h"
#include "sonar.h"
#include "storage.h"
#include "warden.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_last_focus_tab[32] = "";
static char g_last_focus_param[256] = "";
static void test_focus_hook(const char *tab, const char *param) {
    snprintf(g_last_focus_tab, sizeof(g_last_focus_tab), "%s", tab ? tab : "");
    snprintf(g_last_focus_param, sizeof(g_last_focus_param), "%s", param ? param : "");
}

static void test_sonar_fixes(void) {
    /* 1. Continuous 1-65535 range parses cleanly to PS_SPEC_RANGE */
    PortSpec spec;
    char err[128] = "";
    assert(portscan_parse_ports("1-65535", &spec, err, sizeof(err)) == 1);
    assert(spec.kind == PS_SPEC_RANGE);
    assert(spec.start_port == 1 && spec.end_port == 65535);

    /* 2. Clean IANA + enterprise service table (no garbage omg/cplscrambler/exlm-agent) */
    assert(strcmp(portscan_service_name(990), "ftps") == 0);
    assert(strcmp(portscan_service_name(1194), "openvpn") == 0);
    assert(strcmp(portscan_service_name(3306), "mysql") == 0);
    assert(strcmp(portscan_service_name(3389), "ms-wbt-server") == 0);
    assert(strcmp(portscan_service_name(5432), "postgresql") == 0);
    assert(strcmp(portscan_service_name(6379), "redis") == 0);
    assert(strcmp(portscan_service_name(8080), "http-proxy") == 0);
    assert(strcmp(portscan_service_name(9200), "elasticsearch") == 0);
    assert(strcmp(portscan_service_name(27017), "mongodb") == 0);
    assert(strcmp(portscan_service_name(1086), "unknown") == 0);
    assert(strcmp(portscan_service_name(3070), "unknown") == 0);

    /* 3. IPv6 target expansion works */
    char out_ips[8][MAX_IP_LEN];
    int n = portscan_expand_targets("10.0.0.5,2001:db8::1,fe80::2", out_ips, 8, err, sizeof(err));
    assert(n == 3);
    assert(strcmp(out_ips[0], "10.0.0.5") == 0);
    assert(strcmp(out_ips[1], "2001:db8::1") == 0);
    assert(strcmp(out_ips[2], "fe80::2") == 0);

    printf("  [OK] SONAR 1-65535 range, clean service table & IPv6 target expansion\n");
}

static void test_atlas_fixes(void) {
    atlas_init();

    /* IPv6 packet ingestion & offline GeoIP */
    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    snprintf(pkt.src_ip, sizeof(pkt.src_ip), "fd00::10");
    snprintf(pkt.dst_ip, sizeof(pkt.dst_ip), "2606:4700:4700::1111");
    snprintf(pkt.protocol, sizeof(pkt.protocol), "TLS");
    snprintf(pkt.dst_port, sizeof(pkt.dst_port), "443");
    pkt.length = 512;
    atlas_ingest_packet(&pkt);

    char cc[40] = "", org[48] = "", asn[64] = "";
    assert(atlas_geoip_lookup_offline("2606:4700:4700::1111", cc, sizeof(cc),
                                      org, sizeof(org), asn, sizeof(asn)) == 0);
    assert(strstr(org, "Cloudflare") != NULL);

    /* Seeded GeoIP (state == 2) must NOT be wiped by atlas_request_geoip */
    atlas_demo_seed_geo("198.51.100.42", "c2.example", "ptr.example",
                        "DE", "Frankfurt", "TestISP", "AS64500", "TestOrg");
    atlas_request_geoip("198.51.100.42");
    cc[0] = org[0] = asn[0] = '\0';
    assert(atlas_geoip_lookup_offline("198.51.100.42", cc, sizeof(cc),
                                      org, sizeof(org), asn, sizeof(asn)) == 0);
    assert(strcmp(cc, "DE") == 0 && strcmp(org, "TestOrg") == 0);

    /* Synthetic gateway risk_label is NOT MEASURED */
    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    assert(scan != NULL);
    snprintf(scan->gateway_ip, sizeof(scan->gateway_ip), "10.99.0.1");
    snprintf(scan->gateway_mac, sizeof(scan->gateway_mac), "aa:bb:cc:dd:ee:01");
    AtlasGraph *g = (AtlasGraph *)calloc(1, sizeof(*g));
    assert(g != NULL);
    atlas_update(scan, NULL, 0, 0, NULL, 1, ATLAS_LAYOUT_ORBIT, 0.05f, g);
    assert(g->gw_idx >= 0);
    assert(strcmp(g->nodes[g->gw_idx].risk_label, "NOT MEASURED") == 0);
    free(g);
    free(scan);

    atlas_cleanup();
    /* Verify re-init after slotidx_free works cleanly */
    atlas_init();
    atlas_cleanup();
    printf("  [OK] ATLAS IPv6 ingest/GeoIP, cache preservation, synthetic GW & slotidx cleanup\n");
}

static void test_dossier_fixes(const char *tmpdir) {
    dossier_init();

    /* 1. 1024-byte analyst note round-trip */
    char long_note[900];
    memset(long_note, 'A', sizeof(long_note) - 1);
    long_note[sizeof(long_note) - 1] = '\0';
    assert(dossier_set_note("aa:bb:cc:11:22:33", "CRITICAL-DB", long_note) == 0);
    char tag_out[40] = "", note_out[1024] = "";
    assert(dossier_get_note("aa:bb:cc:11:22:33", "10.99.0.50",
                            tag_out, sizeof(tag_out), note_out, sizeof(note_out)) == 1);
    assert(strcmp(tag_out, "CRITICAL-DB") == 0);
    assert(strlen(note_out) == strlen(long_note));

    /* 2. False-positive alert excluded from DossierHost->alerts[] and exports */
    IdsGuiAlert a;
    memset(&a, 0, sizeof(a));
    snprintf(a.sig_name, sizeof(a.sig_name), "FP_LEAK_SENTINEL_SIG");
    snprintf(a.severity, sizeof(a.severity), "HIGH");
    a.score = 7.5;
    a.confidence = 80;
    snprintf(a.src_ip, sizeof(a.src_ip), "10.99.0.50");
    snprintf(a.dst_ip, sizeof(a.dst_ip), "10.99.0.1");
    a.dst_port = 443;
    snprintf(a.description, sizeof(a.description), "Should be filtered when FP");
    assert(ids_ingest_remote_alert(&a) == 0);

    IdsGuiAlert snap_al[64];
    int an = ids_get_alerts_snapshot(snap_al, 64);
    uint64_t fp_seq = 0;
    for (int i = 0; i < an; i++) {
        if (strcmp(snap_al[i].sig_name, "FP_LEAK_SENTINEL_SIG") == 0) {
            fp_seq = snap_al[i].alert_seq;
            break;
        }
    }
    assert(fp_seq > 0);
    assert(ids_set_alert_status_by_seq(fp_seq, IDS_ALERT_STATUS_FALSEPOS) == 1);

    ScanResults *scan = (ScanResults *)calloc(1, sizeof(*scan));
    assert(scan != NULL);
    snprintf(scan->network_range, sizeof(scan->network_range), "10.99.0.0/24");
    snprintf(scan->local_ip, sizeof(scan->local_ip), "10.99.0.2");
    snprintf(scan->gateway_ip, sizeof(scan->gateway_ip), "10.99.0.1");
    /* Seed 50 hosts so multi-page native PDF is also exercised */
    scan->device_count = 50;
    for (int i = 0; i < 50; i++) {
        snprintf(scan->devices[i].ip, MAX_IP_LEN, "10.99.0.%d", 10 + i);
        snprintf(scan->devices[i].mac, MAX_MAC_LEN, "aa:bb:cc:11:22:%02x", i);
    }
    snprintf(scan->devices[40].ip, MAX_IP_LEN, "10.99.0.50");
    snprintf(scan->devices[40].mac, MAX_MAC_LEN, "aa:bb:cc:11:22:33");

    DossierSnapshot *ds = dossier_alloc_snapshot();
    assert(ds != NULL);
    dossier_build_snapshot(scan, NULL, 0, 0, NULL, ds);
    free(scan);

    const DossierHost *h50 = NULL;
    for (int i = 0; i < ds->host_count; i++) {
        if (strcmp(ds->hosts[i].ip, "10.99.0.50") == 0) { h50 = &ds->hosts[i]; break; }
    }
    assert(h50 != NULL);
    assert(h50->alert_fp >= 1);
    assert(h50->alert_count == 0); /* FP must NEVER enter h->alerts[] */

    /* Export JSON & MD with inc_compliance=1 and check FP absence + compliance presence + Not measured */
    DossierExportOpts opts;
    dossier_default_export_opts(&opts);
    snprintf(opts.output_dir, sizeof(opts.output_dir), "%s", tmpdir);
    opts.format = DOSSIER_FMT_JSON;
    opts.inc_compliance = 1;
    char outp[512] = "", err[256] = "";
    assert(dossier_export_report(ds, &opts, outp, sizeof(outp), err, sizeof(err)) == 0);
    FILE *jf = fopen(outp, "r");
    assert(jf != NULL);
    fseek(jf, 0, SEEK_END);
    long jsz = ftell(jf);
    fseek(jf, 0, SEEK_SET);
    char *jbuf = (char *)calloc(1, (size_t)jsz + 1);
    assert(jbuf != NULL && fread(jbuf, 1, (size_t)jsz, jf) == (size_t)jsz);
    fclose(jf);
    assert(strstr(jbuf, "FP_LEAK_SENTINEL_SIG") == NULL);
    assert(strstr(jbuf, "\"compliance\":") != NULL);
    assert(strstr(jbuf, "\"measured\": false") != NULL);
    free(jbuf);

    opts.format = DOSSIER_FMT_MARKDOWN;
    assert(dossier_export_report(ds, &opts, outp, sizeof(outp), err, sizeof(err)) == 0);
    FILE *mf = fopen(outp, "r");
    assert(mf != NULL);
    fseek(mf, 0, SEEK_END);
    long msz = ftell(mf);
    fseek(mf, 0, SEEK_SET);
    char *mbuf = (char *)calloc(1, (size_t)msz + 1);
    assert(mbuf != NULL && fread(mbuf, 1, (size_t)msz, mf) == (size_t)msz);
    fclose(mf);
    assert(strstr(mbuf, "FP_LEAK_SENTINEL_SIG") == NULL);
    assert(strstr(mbuf, "Compliance Control Matrix") != NULL);
    assert(strstr(mbuf, "Not measured") != NULL);
    free(mbuf);

    dossier_free_snapshot(ds);
    dossier_cleanup();
    printf("  [OK] DOSSIER 1024-byte notes, FP exclusion, compliance MD/JSON & Not measured\n");
}

static void test_ai_fixes(void) {
    /* 1. Safe Suricata rule generator: no generic GET/SSH-2.0/SMB/dns rules without IOC */
    char out[4096] = "";
    int cnt = ai_tools_generate_alert_proposals(501, "SSH Brute Force",
                                                "10.0.0.5", "10.0.0.20", 22,
                                                "Repeated failed logins",
                                                out, sizeof(out));
    assert(cnt == 3);
    assert(strstr(out, "\"add_suricata_rule\"") == NULL);
    assert(strstr(out, "SSH-2.0") == NULL);
    assert(strstr(out, "GET ") == NULL);

    /* 2. With specific DNS IOC, generates dns.query rule */
    cnt = ai_tools_generate_alert_proposals(502, "DGA Beacon",
                                            "10.0.0.5", "8.8.8.8", 53,
                                            "High entropy DNS=xj92k1a.evil-c2.example",
                                            out, sizeof(out));
    assert(cnt == 3);
    assert(strstr(out, "\"add_suricata_rule\"") != NULL);
    assert(strstr(out, "xj92k1a.evil-c2.example") != NULL);

    /* 3. telemetry_hunt routes to WARDEN with kql: prefix */
    AiActionUiHooks hooks;
    memset(&hooks, 0, sizeof(hooks));
    hooks.on_focus_host = test_focus_hook;
    char msg[256] = "";
    assert(ai_tools_execute_action(
        "{\"action_type\":\"telemetry_hunt\",\"value\":\"ip:10.0.0.5 and dir:outbound\"}",
        &hooks, msg, sizeof(msg)) == 0);
    assert(strcmp(g_last_focus_tab, "WARDEN") == 0);
    assert(strncmp(g_last_focus_param, "kql:ip:10.0.0.5", 15) == 0);

    /* 4. Mutating signed AI action rejected when demo mode is active */
    demo_set_active(1);
    char pid[40] = "";
    assert(ai_tools_register_proposal("save_dossier_note", "10.0.0.5", "test", "", pid, sizeof(pid)) == 0);
    char demo_act[256];
    snprintf(demo_act, sizeof(demo_act),
             "{\"proposal_id\":\"%s\",\"action_type\":\"save_dossier_note\",\"target_ip\":\"10.0.0.5\",\"value\":\"test\"}",
             pid);
    assert(ai_tools_execute_signed_action(demo_act, NULL, msg, sizeof(msg)) < 0);
    assert(strstr(msg, "demo") != NULL);
    demo_set_active(0);

    printf("  [OK] AI safe Suricata proposals, WARDEN KQL hunt routing & demo guard\n");
}

int main(void) {
    char tmpdir[128];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/ash_p4_test_%d_%ld", (int)getpid(), (long)time(NULL));
    mkdir(tmpdir, 0700);
    setenv("HOME", tmpdir, 1);
    setenv("XDG_CONFIG_HOME", tmpdir, 1);
    setenv("ASHWIRE_CONFIG_DIR", tmpdir, 1);

    demo_set_active(0);
    platform_init();
    ash_config_init();
    char dbp[256];
    snprintf(dbp, sizeof(dbp), "%s/p4.db", tmpdir);
    assert(storage_init_path(dbp) == 0);
    ids_init();

    test_sonar_fixes();
    test_atlas_fixes();
    test_dossier_fixes(tmpdir);
    test_ai_fixes();

    ids_cleanup();
    storage_cleanup();
    platform_cleanup();

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", tmpdir);
    (void)system(cmd);

    printf("[PASS] test_phase4_fixes\n");
    return 0;
}
