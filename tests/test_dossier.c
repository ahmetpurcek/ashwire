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
    unlink(path);

    dossier_free_snapshot(snap);
    dossier_cleanup();
    storage_cleanup();
    platform_cleanup();
    printf("[PASS] test_dossier (HTML XSS escape + Compliance + JSON + PDF)\n");
    return 0;
}
