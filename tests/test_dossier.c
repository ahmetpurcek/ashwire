#include "dossier.h"
#include "demo.h"
#include "storage.h"
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int file_contains(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)calloc(1, (size_t)sz + 1);
    if (!buf) { fclose(f); return 0; }
    size_t r = fread(buf, 1, (size_t)sz, f);
    buf[r] = '\0';
    fclose(f);
    int found = (strstr(buf, needle) != NULL);
    free(buf);
    return found;
}

/* A scan is one event at the time it ended, no CVE is lost, and the report has one language. */
static void test_scan_in_the_report(void) {
    enum { PORTS = 4, EACH = 8 };
    PortResult *ports = calloc(PORTS, sizeof(*ports));
    PortScanResults r;
    memset(&r, 0, sizeof(r));
    snprintf(r.target_ip, sizeof(r.target_ip), "10.99.0.7");
    for (int p = 0; p < PORTS; p++) {
        ports[p].port = 8000 + p;
        ports[p].status = PORT_OPEN;
        for (int v = 0; v < EACH; v++) {
            VulnerabilityNote *n = &ports[p].vulns[ports[p].vuln_count++];
            snprintf(n->cve_id, sizeof(n->cve_id), "CVE-2030-%d%03d", p + 1, v);
            snprintf(n->severity, sizeof(n->severity), "HIGH");
            snprintf(n->recommendation, sizeof(n->recommendation), "Upgrade to 1.%d.0+", v);
            n->cvss = 7.0f + 0.1f * (float)p;
        }
    }
    r.ports = ports;
    r.ports_count = r.ports_capacity = r.open_count = PORTS;
    r.total_scanned = r.total_target_ports = PORTS;
    r.total_vulns_found = r.high_vuln_count = PORTS * EACH;
    r.scan_complete = 1;
    r.finished_at = time(NULL) - 7200;
    portscan_demo_add_target(&r);

    ScanResults *scan = calloc(1, sizeof(*scan));
    scan->device_count = 1;
    snprintf(scan->devices[0].ip, sizeof(scan->devices[0].ip), "10.99.0.7");
    snprintf(scan->devices[0].type, sizeof(scan->devices[0].type), "Bilgisayar");
    DossierSnapshot *snap = dossier_alloc_snapshot();
    dossier_build_snapshot(scan, NULL, 0, 0, NULL, snap);
    const DossierHost *h = NULL;
    for (int i = 0; i < snap->host_count; i++) if (!strcmp(snap->hosts[i].ip, "10.99.0.7")) h = &snap->hosts[i];
    assert(h && h->cve_count == PORTS * EACH);
    assert(h->scanned_at == r.finished_at);
    assert(!strcmp(h->device_type, "Computer"));
    int events = 0;
    for (int i = 0; i < snap->timeline_count; i++)
        if (snap->timeline[i].source == DOSSIER_SRC_SONAR && !strcmp(snap->timeline[i].host_ip, "10.99.0.7")) {
            events++;
            assert(snap->timeline[i].ts == r.finished_at);
        }
    assert(events == 1);

    DossierExportOpts opts;
    char path[400], err[256];
    dossier_default_export_opts(&opts);
    snprintf(opts.output_dir, sizeof(opts.output_dir), "/tmp/ashwire_test_reports");
    snprintf(opts.client, sizeof(opts.client), "Target Bank");
    snprintf(opts.classification, sizeof(opts.classification), "INTERNAL");
    opts.format = DOSSIER_FMT_MARKDOWN;
    assert(dossier_export_report(snap, &opts, path, sizeof(path), err, sizeof(err)) == 0);
    assert(file_contains(path, "Target Bank") == 1 && file_contains(path, "INTERNAL") == 1);
    unlink(path);
    opts.format = DOSSIER_FMT_JSON;
    assert(dossier_export_report(snap, &opts, path, sizeof(path), err, sizeof(err)) == 0);
    assert(file_contains(path, "\"client\": \"Target Bank\"") == 1);
    unlink(path);
    dossier_free_snapshot(snap);
    free(scan);
    free(ports);
}

int main(void) {
    platform_init();
    demo_set_active(1);
    storage_init_path(":memory:");
    dossier_init();

    DossierSnapshot *snap = dossier_alloc_snapshot();
    assert(snap != NULL);
    snprintf(snap->network_range, sizeof(snap->network_range), "10.42.0.0/24");
    snprintf(snap->posture_letter, sizeof(snap->posture_letter), "D");
    snap->host_count = 1;
    snap->risk_avg = 72;
    snap->risk_max = 72;
    snap->cnt_high = 1;
    snprintf(snap->hosts[0].ip, sizeof(snap->hosts[0].ip), "10.42.0.10");
    snprintf(snap->hosts[0].hostname, sizeof(snap->hosts[0].hostname), "<script>alert(1)</script>");
    snap->hosts[0].risk_total = 72;
    snap->hosts[0].risk_grade = DOSSIER_RISK_HIGH;

    DossierExportOpts opts;
    dossier_default_export_opts(&opts);
    snprintf(opts.output_dir, sizeof(opts.output_dir), "/tmp/ashwire_test_reports");
    snprintf(opts.company, sizeof(opts.company), "Acme Sec <Corp>");
    snprintf(opts.client, sizeof(opts.client), "Target Bank");
    snprintf(opts.classification, sizeof(opts.classification), "CONFIDENTIAL");
    opts.inc_compliance = 1;

    char path[400], err[256];

    /* 1) HTML export + XSS escape verification + Compliance matrix */
    opts.format = DOSSIER_FMT_HTML;
    assert(dossier_export_report(snap, &opts, path, sizeof(path), err, sizeof(err)) == 0);
    assert(file_contains(path, "&lt;script&gt;alert(1)&lt;/script&gt;") == 1);
    assert(file_contains(path, "<script>alert(1)</script>") == 0);
    assert(file_contains(path, "CIS 7.1") == 1);
    assert(file_contains(path, "Acme Sec &lt;Corp&gt;") == 1);
    unlink(path);

    /* 2) JSON export */
    opts.format = DOSSIER_FMT_JSON;
    assert(dossier_export_report(snap, &opts, path, sizeof(path), err, sizeof(err)) == 0);
    assert(file_contains(path, "\"posture_grade\": \"D\"") == 1);
    unlink(path);

    /* 3) PDF export (weasyprint/chromium/native PDF header %PDF-) */
    opts.format = DOSSIER_FMT_PDF;
    assert(dossier_export_report(snap, &opts, path, sizeof(path), err, sizeof(err)) == 0);
    assert(file_contains(path, "%PDF-") == 1);
    /* The short list only where nothing on this computer can print a page. */
    int tools = access("/usr/bin/chromium", X_OK) == 0 || access("/usr/bin/weasyprint", X_OK) == 0 || access("/usr/bin/google-chrome", X_OK) == 0;
    if (tools) assert(strstr(path, "_short.pdf") == NULL);
    unlink(path);

    dossier_free_snapshot(snap);
    test_scan_in_the_report();
    dossier_cleanup();
    storage_cleanup();
    platform_cleanup();
    printf("[PASS] test_dossier (HTML XSS escape + Compliance + JSON + PDF)\n");
    return 0;
}
