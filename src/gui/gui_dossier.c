/*
 * gui_dossier.c — DOSSIER 360° Host Risk Profile & 1-Click Report Center
 *
 * 3 streamlined subtabs faithful to Ashwire's tactical dark UI:
 *  - DEVICES  : Risk-ranked LAN host list + unified 360° profile (Risk breakdown,
 *               analyst note, SONAR/CVE, WARDEN, ARBITER, AEGIS, host actions)
 *  - TIMELINE : Unified chronological event stream across all engines
 *  - EXPORT   : Clean 2-step Basic export (Scope + Format) with collapsed Advanced Options
 */
#include "gui_internal.h"
#include "storage.h"

/* ===== Module State ===== */
static DossierSnapshot  *g_dos_snap          = NULL;
static double            g_dos_last_refresh  = -10.0;
static int               g_dos_force_refresh = 1;
static int               g_dos_subtab        = 0; /* 0=DEVICES, 1=TIMELINE, 2=HISTORY, 3=COMPLIANCE, 4=EXPORT */
static int               g_comp_filter       = 0; /* 0=ALL, 1=FAIL, 2=WARN, 3=PASS */
static float             g_comp_scroll       = 0.0f;

/* Time-Travel SQLite History subtab state */
static int                    g_hist_view      = 0; /* 0=SCAN DIFFS, 1=ALERTS (30d), 2=DEVICES & IP */
static int                    g_hist_dirty     = 1;
static double                 g_hist_last_ts   = -10.0;
static char                   g_hist_sev[16]   = "ALL";
static char                   g_hist_search[64]= "";
static bool                   g_hist_s_edit    = false;
static float                  g_hist_scroll    = 0.0f;
static float                  g_hist_rscroll   = 0.0f;
static int                    g_hist_sel_idx   = 0;
static StorageDeviceRecord   *g_hist_devs      = NULL;
static int                    g_hist_dev_n     = 0;
static StorageIpHistoryRecord *g_hist_ips      = NULL;
static int                    g_hist_ip_n      = 0;
static StorageAlertRecord    *g_hist_alerts    = NULL;
static int                    g_hist_alert_n   = 0;
static StorageSonarScanRecord *g_hist_scans    = NULL;
static int                    g_hist_scan_n    = 0;
static StoragePortEntry       g_hist_ports[64];
static int                    g_hist_port_n    = 0;
static long long              g_hist_port_sid  = -1;

/* Host list & selection */
static char              g_dos_sel_ip[MAX_IP_LEN] = "";
static char              g_dos_search[64]    = "";
static bool              g_dos_search_edit   = false;
static int               g_dos_sort          = 0; /* 0=RISK, 1=IP, 2=ALERTS, 3=PORTS */
static float             g_dos_list_scroll   = 0.0f;

/* Profile & persistent analyst note editor */
static float             g_dos_prof_scroll    = 0.0f;
static float             g_dos_prof_content_h = 0.0f;
static char              g_dos_note_loaded_ip[MAX_IP_LEN] = "";
static char              g_dos_tag_buf[40]    = "";
static char              g_dos_note_buf[256]  = "";
static int               g_dos_note_edit      = 0; /* 0=none, 1=tag, 2=note */

/* Timeline filters */
static int               g_tl_scope_host     = 0; /* 0=Full Network, 1=Selected Host */
static int               g_tl_src_filter     = -1; /* -1=All, 0..4=DossierSourceKind */
static int               g_tl_min_sev        = 0;  /* 0=All, 2=Med+, 3=High+, 4=Crit */
static char              g_tl_search[64]     = "";
static bool              g_tl_search_edit    = false;
static float             g_tl_scroll         = 0.0f;

/* Export Studio state */
static int               g_exp_inited        = 0;
static int               g_exp_advanced      = 0; /* Collapsed by default for 1-click simplicity */
static DossierExportOpts g_exp_opts;
static int               g_exp_edit_box      = 0; /* 0=none, 1=title, 2=analyst, 3=summary, 4=dir */
static float             g_exp_rec_scroll    = 0.0f;
static char              g_last_exp_path[400]  = "";
static char              g_last_html_path[400] = "";

/* Status banner */
static char              g_dos_notice[192]   = "";
static double            g_dos_notice_ts     = -10.0;
static int               g_dos_notice_err    = 0;

/* ===== Helpers ===== */
static void dos_ui_msg(int is_err, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_dos_notice, sizeof(g_dos_notice), fmt, ap);
    va_end(ap);
    g_dos_notice_err = is_err;
    g_dos_notice_ts  = GetTime();
}

static int dos_ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    if (!hay || !hay[0]) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k] &&
               tolower((unsigned char)p[k]) == tolower((unsigned char)needle[k])) {
            k++;
        }
        if (k == nl) return 1;
    }
    return 0;
}

static Color dos_grade_color(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return COLOR_RED;
    case DOSSIER_RISK_HIGH:     return COLOR_ORANGE;
    case DOSSIER_RISK_MEDIUM:   return COLOR_ACCENT2;
    case DOSSIER_RISK_LOW:      return COLOR_OK;
    default:                    return COLOR_TEXT_DIM;
    }
}

static Color dos_sev_color(int sev) {
    if (sev >= 4) return COLOR_RED;
    if (sev == 3) return COLOR_ORANGE;
    if (sev == 2) return COLOR_ACCENT2;
    if (sev == 1) return COLOR_GREEN;
    return COLOR_TEXT_DIM;
}

static Color dos_src_color(DossierSourceKind s) {
    switch (s) {
    case DOSSIER_SRC_WARDEN:  return COLOR_RED;
    case DOSSIER_SRC_SONAR:   return COLOR_ACCENT2;
    case DOSSIER_SRC_ARBITER: return COLOR_SOFT_ORANGE;
    case DOSSIER_SRC_AEGIS:   return COLOR_ORANGE;
    default:                  return COLOR_GREEN;
    }
}

static Color dos_posture_color(const char *letter) {
    if (!letter || !letter[0]) return COLOR_TEXT_SEC;
    if (letter[0] == 'F') return COLOR_RED;
    if (letter[0] == 'D') return COLOR_ORANGE;
    if (letter[0] == 'C') return COLOR_ACCENT2;
    return COLOR_GREEN;
}

static void dos_fmt_hms_ui(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tmv;
    if (localtime_r(&ts, &tmv))
        snprintf(out, sz, "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    else
        snprintf(out, sz, "-");
}

static void dos_fmt_rate_ui(float bps, char *out, size_t sz) {
    if (bps < 1.0f)                   snprintf(out, sz, "0 B/s");
    else if (bps < 1024.0f)           snprintf(out, sz, "%.0f B/s", bps);
    else if (bps < 1024.0f * 1024.0f) snprintf(out, sz, "%.1f KB/s", bps / 1024.0f);
    else                              snprintf(out, sz, "%.2f MB/s", bps / (1024.0f * 1024.0f));
}

static int dos_btn_in_clip(Rectangle r, Rectangle clip, const char *lbl,
                           Color col, int enabled, int fsz) {
    if (r.y + r.height < clip.y || r.y > clip.y + clip.height) return 0;
    int in_clip = CheckCollisionPointRec(GetMousePosition(), clip);
    int clk = ui_action_btn(r, lbl, col, enabled, fsz);
    return (clk && in_clip);
}

static void dos_sync_note_editor(const DossierHost *h) {
    if (!h) {
        g_dos_note_loaded_ip[0] = '\0';
        g_dos_tag_buf[0] = '\0';
        g_dos_note_buf[0] = '\0';
        g_dos_note_edit = 0;
        return;
    }
    if (strcmp(g_dos_note_loaded_ip, h->ip) != 0) {
        snprintf(g_dos_note_loaded_ip, sizeof(g_dos_note_loaded_ip), "%s", h->ip);
        snprintf(g_dos_tag_buf, sizeof(g_dos_tag_buf), "%s", h->analyst_tag);
        snprintf(g_dos_note_buf, sizeof(g_dos_note_buf), "%s", h->analyst_note);
        g_dos_note_edit = 0;
    }
}

static void dos_do_export(DossierExportFormat fmt, DossierExportScope scope, const char *target_ip) {
    if (!g_dos_snap) return;
    if (!g_exp_inited) {
        dossier_default_export_opts(&g_exp_opts);
        g_exp_inited = 1;
    }
    DossierExportOpts run = g_exp_opts;
    run.format = fmt;
    run.scope  = scope;
    if (scope == DOSSIER_SCOPE_HOST && target_ip && target_ip[0]) {
        snprintf(run.target_ip, sizeof(run.target_ip), "%.45s", target_ip);
        if (strcmp(run.title, "Ashwire Network Security Audit Report") == 0) {
            snprintf(run.title, sizeof(run.title), "Host 360° Security Dossier — %.45s", target_ip);
        }
    }
    char out_p[400] = "", err[192] = "";
    if (dossier_export_report(g_dos_snap, &run, out_p, sizeof(out_p), err, sizeof(err)) == 0) {
        snprintf(g_last_exp_path, sizeof(g_last_exp_path), "%s", out_p);
        if (fmt == DOSSIER_FMT_HTML)
            snprintf(g_last_html_path, sizeof(g_last_html_path), "%s", out_p);
        const char *fn = strrchr(out_p, '/');
        dos_ui_msg(0, "Report saved: %.140s", fn ? fn + 1 : out_p);
    } else {
        dos_ui_msg(1, "Export failed: %.140s", err[0] ? err : "unknown error");
    }
}

/* ===== External Host Focus (1-click jump from DASHBOARD / ATLAS) ===== */
void gui_dossier_focus_ip(const char *ip) {
    if (ip && ip[0]) {
        snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%.45s", ip);
        g_dos_note_loaded_ip[0] = '\0';
        g_dos_prof_scroll = 0.0f;
        g_dos_prof_content_h = 0.0f;
    }
    g_dos_subtab = 0;
    g_dos_force_refresh = 1;
    g_active_tab = TAB_DOSSIER;
}

void gui_dossier_open_subtab(int subtab) {
    if (subtab >= 0 && subtab < 5) g_dos_subtab = subtab;
    g_dos_force_refresh = 1;
    g_active_tab = TAB_DOSSIER;
}

void gui_dossier_cleanup(void) {
    if (g_dos_snap) {
        dossier_free_snapshot(g_dos_snap);
        g_dos_snap = NULL;
    }
    free(g_hist_devs);   g_hist_devs = NULL;   g_hist_dev_n = 0;
    free(g_hist_ips);    g_hist_ips = NULL;    g_hist_ip_n = 0;
    free(g_hist_alerts); g_hist_alerts = NULL; g_hist_alert_n = 0;
    free(g_hist_scans);  g_hist_scans = NULL;  g_hist_scan_n = 0;
}

/* ===== Subtab 0: DEVICES ===== */
static const DossierSnapshot *g_sort_snap_ctx = NULL;
static int dos_host_idx_cmp(const void *pa, const void *pb) {
    int ia = *(const int *)pa;
    int ib = *(const int *)pb;
    const DossierHost *a = &g_sort_snap_ctx->hosts[ia];
    const DossierHost *b = &g_sort_snap_ctx->hosts[ib];
    if (g_dos_sort == 1) return strcmp(a->ip, b->ip);
    if (g_dos_sort == 2) {
        if (b->alert_total != a->alert_total) return b->alert_total - a->alert_total;
        return b->risk_total - a->risk_total;
    }
    if (g_dos_sort == 3) {
        if (b->open_ports_total != a->open_ports_total) return b->open_ports_total - a->open_ports_total;
        return b->vuln_total - a->vuln_total;
    }
    if (b->risk_total != a->risk_total) return b->risk_total - a->risk_total;
    return strcmp(a->ip, b->ip);
}

static void dos_draw_risk_bar(int x, int y, int w, const char *label,
                              int val, int max_v, Color col) {
    char vtxt[24];
    snprintf(vtxt, sizeof(vtxt), "%d / %d", val, max_v);
    int vw = ui_text_w(vtxt, 7);
    ui_clip_text(x, y, 7, COLOR_TEXT_SEC, w - vw - 6, label);
    DrawTextC(vtxt, x + w - vw, y, 7, val > 0 ? col : COLOR_TEXT_DIM);

    Rectangle bg = {(float)x, (float)(y + 14), (float)w, 7.0f};
    DrawRectangleRounded(bg, 0.5f, 4, COLOR_TERMINAL_BG);
    if (val > 0 && max_v > 0) {
        float fw = (float)w * ((float)val / (float)max_v);
        if (fw > (float)w) fw = (float)w;
        if (fw < 4.0f) fw = 4.0f;
        DrawRectangleRounded((Rectangle){bg.x, bg.y, fw, bg.height}, 0.5f, 4, col);
    }
}

static void dos_draw_subtab_profile(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    int left_w = (pw < 980) ? 248 : 278;
    int right_w = pw - left_w - 8;
    if (right_w < 320) right_w = 320;

    Rectangle lp = {(float)px, (float)py, (float)left_w, (float)ph};
    Rectangle rp = {(float)(px + left_w + 12), (float)py, (float)(right_w - 4), (float)ph};
    DrawRoundedPanel(lp, COLOR_PANEL, COLOR_BORDER_SUBTLE);
    DrawRoundedPanel(rp, COLOR_PANEL, COLOR_BORDER_SUBTLE);

    /* ---- LEFT: Risk-Ranked Host List ---- */
    int lx = px + 12, ly = py + 12, lw = left_w - 24;
    char lcnt[24];
    snprintf(lcnt, sizeof(lcnt), "%d devices", snap->host_count);
    ui_section_header(lx, ly, lw, "Network Devices", COLOR_ACCENT, lcnt, COLOR_TEXT_DIM);
    ly += 20;

    int has_q = (g_dos_search[0] != '\0');
    int clrw = has_q ? 22 : 0;
    Rectangle sb = {(float)lx, (float)ly, (float)(lw - (has_q ? clrw + 4 : 0)), 24};
    if (GuiTextBox(sb, g_dos_search, (int)sizeof(g_dos_search), g_dos_search_edit))
        g_dos_search_edit = !g_dos_search_edit;
    ui_placeholder(sb, g_dos_search, g_dos_search_edit, "Search IP, name, vendor, label...", 0);
    if (has_q && ui_action_btn((Rectangle){(float)(lx + lw - clrw), (float)ly, (float)clrw, 24},
                               "x", COLOR_TEXT_DIM, 1, 9)) {
        g_dos_search[0] = '\0';
        g_dos_list_scroll = 0.0f;
    }
    ly += 30;

    static const char *slbls[4] = { "Risk", "IP", "Alerts", "Ports" };
    int sx = lx;
    for (int s = 0; s < 4; s++) {
        int sw0 = ui_text_w(slbls[s], 7) + 14;
        if (sx + sw0 > lx + lw) sw0 = (lx + lw) - sx;
        if (ui_toggle_chip((Rectangle){(float)sx, (float)ly, (float)sw0, 21},
                           slbls[s], g_dos_sort == s, COLOR_ACCENT2, 1, 7)) {
            g_dos_sort = s;
            g_dos_list_scroll = 0.0f;
        }
        sx += sw0 + 4;
    }
    ly += 27;

    int idxs[DOSSIER_MAX_HOSTS];
    int match_n = 0;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (g_dos_search[0]) {
            if (!dos_ci_contains(h->ip, g_dos_search) &&
                !dos_ci_contains(h->mac, g_dos_search) &&
                !dos_ci_contains(h->vendor, g_dos_search) &&
                !dos_ci_contains(h->hostname, g_dos_search) &&
                !dos_ci_contains(h->device_type, g_dos_search) &&
                !dos_ci_contains(h->analyst_tag, g_dos_search))
                continue;
        }
        idxs[match_n++] = i;
    }
    if (match_n > 1) {
        g_sort_snap_ctx = snap;
        qsort(idxs, (size_t)match_n, sizeof(int), dos_host_idx_cmp);
    }

    int lh = (py + ph - 10) - ly;
    if (lh < 40) lh = 40;
    Rectangle lr = {(float)lx, (float)ly, (float)lw, (float)lh};
    DrawRectangleRounded(lr, ui_roundness(lr, 4.0f), 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, ui_roundness(lr, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, 85));

    const int row_h = 44;
    float content_h = (float)(match_n * row_h + 6);
    float max_sc = content_h - (float)lh;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_dos_list_scroll -= w * 36.0f;
    }
    if (g_dos_list_scroll < 0.0f) g_dos_list_scroll = 0.0f;
    if (g_dos_list_scroll > max_sc) g_dos_list_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (lw - 8) : (lw - 2);
    BeginScissorModeScaled(lx + 1, ly + 1, sc_w, lh - 2);
    if (match_n == 0) {
        DrawTextC("No matching hosts.", lx + 10, ly + 12, 8, COLOR_TEXT_DIM);
    }
    for (int k = 0; k < match_n; k++) {
        const DossierHost *h = &snap->hosts[idxs[k]];
        int ry0 = ly + 3 + k * row_h - (int)g_dos_list_scroll;
        if (ry0 + row_h < ly || ry0 > ly + lh) continue;

        int is_sel = (strcmp(h->ip, g_dos_sel_ip) == 0);
        Rectangle rr = {(float)(lx + 3), (float)ry0, (float)(sc_w - 4), (float)(row_h - 4)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), lr);
        Color gc = dos_grade_color(h->risk_grade);

        float rrn = ui_roundness(rr, 4.0f);
        if (is_sel) {
            DrawRectangleRounded(rr, rrn, 4, COLOR_SELECTED);
            DrawRectangle((int)rr.x + 1, (int)rr.y + 6, 2, (int)rr.height - 12, COLOR_SELECTED_BAR);
        } else if (hov) {
            DrawRectangleRounded(rr, rrn, 4, (Color){255, 255, 255, 9});
        } else if (k & 1) {
            DrawRectangleRounded(rr, rrn, 4, (Color){255, 255, 255, 3});
        }

        char rb[20];
        snprintf(rb, sizeof(rb), "%d", h->risk_total);
        int rbw = ui_text_w(rb, 7) + 12;
        char hdr[64];
        if (h->is_gateway)      snprintf(hdr, sizeof(hdr), "Router · %.38s", h->ip);
        else if (h->is_local)   snprintf(hdr, sizeof(hdr), "This PC · %.36s", h->ip);
        else                    snprintf(hdr, sizeof(hdr), "%.45s", h->ip);

        DrawCircle((int)rr.x + 9, (int)rr.y + 11, 2.5f, gc);
        ui_clip_text((int)rr.x + 17, (int)rr.y + 5, 8, is_sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                     (int)rr.width - 25 - rbw, hdr);
        ui_pill_badge((int)(rr.x + rr.width) - rbw - 4, (int)rr.y + 4, rb, 7, gc);

        char ind[48] = "";
        if (h->is_arp_blocked)         snprintf(ind, sizeof(ind), "Blocked");
        else if (h->vuln_crit > 0)     snprintf(ind, sizeof(ind), "%d CVE%s", h->vuln_total, h->vuln_total == 1 ? "" : "s");
        else if (h->alert_total > 0)   snprintf(ind, sizeof(ind), "%d alert%s", h->alert_total, h->alert_total == 1 ? "" : "s");
        else if (h->open_ports_total > 0) snprintf(ind, sizeof(ind), "%d port%s", h->open_ports_total, h->open_ports_total == 1 ? "" : "s");
        else if (h->analyst_tag[0])    snprintf(ind, sizeof(ind), "%.10s", h->analyst_tag);
        int iw = ind[0] ? (ui_text_w(ind, 7) + 8) : 0;

        const char *sub = h->hostname[0] ? h->hostname
                          : (h->vendor[0] ? h->vendor : h->device_type);
        ui_clip_text((int)rr.x + 17, (int)rr.y + 23, 7, COLOR_TEXT_DIM,
                     (int)rr.width - 25 - iw, sub);
        if (ind[0]) {
            Color ic = h->is_arp_blocked ? COLOR_RED
                       : (h->vuln_crit > 0 || h->alert_crit > 0 ? COLOR_RED : COLOR_SOFT_ORANGE);
            DrawTextC(ind, (int)(rr.x + rr.width) - iw, (int)rr.y + 24, 7, ic);
        }

        if (hov && !ui_input_locked() && IsMouseButtonPressed(MOUSE_BUTTON_RIGHT)) {
            ui_host_cmenu_open(h->ip, h->mac, GetMousePosition());
        }
        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%s", h->ip);
            g_dos_prof_scroll = 0.0f;
            g_dos_prof_content_h = 0.0f;
            g_dos_note_loaded_ip[0] = '\0';
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
        draw_custom_scrollbar((float)(lx + lw - 6), (float)(ly + 2), 5.0f,
                              (float)(lh - 4), content_h, &g_dos_list_scroll);

    /* ---- RIGHT: Selected Host 360° Scrollable Profile ---- */
    const DossierHost *sel = NULL;
    for (int i = 0; i < snap->host_count; i++) {
        if (strcmp(snap->hosts[i].ip, g_dos_sel_ip) == 0) { sel = &snap->hosts[i]; break; }
    }
    if (!sel && snap->host_count > 0) {
        sel = &snap->hosts[0];
        snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%s", sel->ip);
    }
    dos_sync_note_editor(sel);

    int rx = (int)rp.x + 12, ry = (int)rp.y + 10, rw = (int)rp.width - 24, rh = (int)rp.height - 20;
    if (!sel) {
        DrawTextC("No hosts discovered yet. Wait for the network scan to finish.",
                  rx, ry + 20, 9, COLOR_TEXT_DIM);
        return;
    }

    Rectangle clip = {(float)rx, (float)ry, (float)rw, (float)rh};
    float pmax = g_dos_prof_content_h - (float)rh;
    if (pmax < 0.0f) pmax = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), clip)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_dos_prof_scroll -= w * 40.0f;
    }
    if (g_dos_prof_scroll < 0.0f) g_dos_prof_scroll = 0.0f;
    if (g_dos_prof_scroll > pmax) g_dos_prof_scroll = pmax;

    int cw = (pmax > 0.0f) ? (rw - 10) : rw;
    BeginScissorModeScaled(rx, ry, cw + 1, rh);
    int y = ry - (int)g_dos_prof_scroll;
    int y0 = y;
    Color gc = dos_grade_color(sel->risk_grade);

    /* 1. HERO IDENTITY & 1-CLICK EXPORT CARD */
    int hero_h = 114;
    Rectangle heror = {(float)rx, (float)y, (float)cw, (float)hero_h};
    DrawRectangleRounded(heror, ui_roundness(heror, 4.0f), 6, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx(heror, ui_roundness(heror, 4.0f), 6, 1.0f, ui_alpha(COLOR_BORDER, 95));

    int rbox_w = 108;
    Rectangle rbox = {(float)(rx + cw - rbox_w - 10), (float)(y + 10), (float)rbox_w, 60};
    DrawRectangleRounded(rbox, ui_roundness(rbox, 4.0f), 5, ui_alpha(gc, 20));
    DrawRectangleRoundedLinesEx(rbox, ui_roundness(rbox, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, 85));
    char rnum[16];
    snprintf(rnum, sizeof(rnum), "%d", sel->risk_total);
    int rnw = ui_text_w(rnum, 20);
    DrawTextBold(rnum, (int)(rbox.x + (rbox.width - rnw) / 2), (int)rbox.y + 6, 20, 1.0f, gc);
    const char *glbl = dossier_risk_label(sel->risk_grade);
    int glw = ui_text_w(glbl, 7);
    DrawTextC(glbl, (int)(rbox.x + (rbox.width - glw) / 2), (int)rbox.y + 32, 7, gc);
    int sub_w = ui_text_w("Risk / 100", 7);
    DrawTextC("Risk / 100", (int)(rbox.x + (rbox.width - sub_w) / 2), (int)rbox.y + 45, 7, COLOR_TEXT_DIM);

    int text_lim = cw - rbox_w - 28;
    DrawCircle(rx + 14, y + 19, 4.0f, gc);
    DrawTextBold(sel->ip, rx + 24, y + 12, 13, 0.8f, COLOR_TEXT);
    int bx = rx + 24 + ui_text_w_sp(sel->ip, 13, 0.8f) + 10;
    int blim = rx + text_lim;
    if (sel->is_gateway && bx + 64 < blim)
        bx += ui_pill_badge(bx, y + 11, "Router", 7, COLOR_ACCENT2) + 5;
    if (sel->is_local && bx + 66 < blim)
        bx += ui_pill_badge(bx, y + 11, "This PC", 7, COLOR_OK) + 5;
    if (sel->is_arp_blocked && bx + 64 < blim)
        bx += ui_pill_badge(bx, y + 11, "Blocked", 7, COLOR_RED) + 5;
    if (sel->aegis_protected && bx + 78 < blim)
        bx += ui_pill_badge(bx, y + 11, "Protected", 7, COLOR_OK) + 5;
    else if (sel->aegis_active_count > 0 && bx + 88 < blim)
        bx += ui_pill_badge(bx, y + 11, "Auto-Defense", 7, COLOR_ORANGE) + 5;
    if (sel->analyst_tag[0] && bx + ui_text_w(sel->analyst_tag, 7) + 14 < blim)
        ui_pill_badge(bx, y + 11, sel->analyst_tag, 7, COLOR_ACCENT2);

    char id1[220];
    snprintf(id1, sizeof(id1), "%.44s%s%.24s%s%.64s%s%.48s",
             sel->device_type,
             sel->mac[0] ? " · " : "", sel->mac,
             sel->vendor[0] ? " · " : "", sel->vendor,
             sel->hostname[0] ? " · " : "", sel->hostname);
    ui_clip_text(rx + 12, y + 34, 8, COLOR_TEXT_SEC, text_lim, id1);

    char t1[16], t2[16], rin[20], rout[20], id2[192];
    dos_fmt_hms_ui(sel->discovered_at, t1, sizeof(t1));
    dos_fmt_hms_ui(sel->last_seen, t2, sizeof(t2));
    dos_fmt_rate_ui(sel->bps_in, rin, sizeof(rin));
    dos_fmt_rate_ui(sel->bps_out, rout, sizeof(rout));
    snprintf(id2, sizeof(id2), "OS: %.36s · First seen: %s · Last seen: %s · Down %s · Up %s",
             sel->os_guess[0] ? sel->os_guess : "Unknown", t1, t2, rin, rout);
    ui_clip_text(rx + 12, y + 52, 7, COLOR_TEXT_DIM, text_lim, id2);

    /* Bottom Action & 1-Click Export Bar */
    DrawRectangle(rx + 8, y + 76, cw - 16, 1, COLOR_BORDER_SUBTLE);
    int ax = rx + 10, ay = y + 83;
    int bw_sn = ui_text_w("Scan Ports", 7) + 16;
    int bw_sp = ui_text_w("Packets", 7) + 16;
    int bw_ar = ui_text_w("Block / Limit", 7) + 16;
    int bw_ag = ui_text_w("Auto-Defense", 7) + 16;
    int bw_ai = ui_text_w("Ask AI", 7) + 16;
    Rectangle r_sn = {(float)ax, (float)ay, (float)bw_sn, 23};
    if (dos_btn_in_clip(r_sn, clip, "Scan Ports", COLOR_TEXT_SEC, 1, 7))
        gui_sonar_focus_ip(sel->ip);
    ui_tooltip(r_sn, "Scan this device for open ports and vulnerabilities in SONAR");
    ax += bw_sn + 5;
    Rectangle r_sp = {(float)ax, (float)ay, (float)bw_sp, 23};
    if (dos_btn_in_clip(r_sp, clip, "Packets", COLOR_TEXT_SEC, 1, 7))
        gui_siphon_filter_ip(sel->ip);
    ui_tooltip(r_sp, "Inspect live network packets for this device in SIPHON");
    ax += bw_sp + 5;
    Rectangle r_ar = {(float)ax, (float)ay, (float)bw_ar, 23};
    if (dos_btn_in_clip(r_ar, clip, "Block / Limit", COLOR_TEXT_SEC, !sel->is_gateway, 7))
        gui_arbiter_focus_ip(sel->ip);
    ui_tooltip(r_ar, "Block websites or set speed limits for this device in ARBITER");
    ax += bw_ar + 5;
    Rectangle r_ag = {(float)ax, (float)ay, (float)bw_ag, 23};
    if (dos_btn_in_clip(r_ag, clip, "Auto-Defense", COLOR_TEXT_SEC, 1, 7))
        g_active_tab = TAB_AEGIS;
    ui_tooltip(r_ag, "Open automated response playbooks in AEGIS");
    ax += bw_ag + 5;
    Rectangle r_ai = {(float)ax, (float)ay, (float)bw_ai, 23};
    if (dos_btn_in_clip(r_ai, clip, "Ask AI", COLOR_ACCENT2, 1, 7)) {
        char ctx[1024];
        snprintf(ctx, sizeof(ctx),
                 "Provide a concise risk brief and step-by-step hardening plan for this host.\n"
                 "Host: %s | MAC: %s | Vendor: %s | Hostname: %s | OS: %s\n"
                 "Risk Score: %d/100 (WARDEN %d/40, SONAR %d/35, ARBITER %d/15, AEGIS %d/10)\n"
                 "Open Ports: %d | CVEs: %d (Crit %d, High %d) | IDS Alerts: %d\n"
                 "Key Risk Factors: %s",
                 sel->ip, sel->mac, sel->vendor, sel->hostname,
                 sel->os_guess[0] ? sel->os_guess : "Unknown",
                 sel->risk_total, sel->risk_warden, sel->risk_sonar,
                 sel->risk_arbiter, sel->risk_aegis,
                 sel->open_ports_total, sel->vuln_total, sel->vuln_crit, sel->vuln_high,
                 sel->alert_total, sel->risk_reasons);
        gui_ai_open_analysis(sel->ip, ctx);
    }
    ui_tooltip(r_ai, "Ask Ashwire AI to summarize risks and suggest fixes");
    ax += bw_ai + 5;

    int ex = rx + cw - 10;
    int ej_w = ui_text_w("JSON", 7) + 16;
    int em_w = ui_text_w("MD", 7) + 16;
    int eh_w = ui_text_w("HTML", 7) + 16;
    ex -= ej_w;
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, (float)ej_w, 23}, clip, "JSON", COLOR_TEXT_SEC, 1, 7))
        dos_do_export(DOSSIER_FMT_JSON, DOSSIER_SCOPE_HOST, sel->ip);
    ex -= (em_w + 4);
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, (float)em_w, 23}, clip, "MD", COLOR_TEXT_SEC, 1, 7))
        dos_do_export(DOSSIER_FMT_MARKDOWN, DOSSIER_SCOPE_HOST, sel->ip);
    ex -= (eh_w + 4);
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, (float)eh_w, 23}, clip, "HTML", COLOR_TEXT_SEC, 1, 7))
        dos_do_export(DOSSIER_FMT_HTML, DOSSIER_SCOPE_HOST, sel->ip);
    int lbl_ew = ui_text_w("Export:", 7);
    if (ex - ax > lbl_ew + 12)
        DrawTextC("Export:", ex - lbl_ew - 8, ay + 6, 7, COLOR_TEXT_DIM);

    y += hero_h + 12;

    /* 2. RISK BREAKDOWN CARD */
    ui_section_header(rx, y, cw, "Security Risk Breakdown (0-100)", gc, sel->risk_reasons, COLOR_TEXT_SEC);
    y += 18;
    int rb_h = 84;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)rb_h}, 0.05f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)rb_h},
                                0.05f, 5, 1.0f, COLOR_BORDER_SUBTLE);
    int half = (cw - 32) / 2;
    dos_draw_risk_bar(rx + 10, y + 10, half, "WARDEN · Threat Alerts",
                      sel->risk_warden, 40, COLOR_RED);
    dos_draw_risk_bar(rx + 22 + half, y + 10, half, "SONAR · Open Ports & Vulnerabilities",
                      sel->risk_sonar, 35, COLOR_ORANGE);
    dos_draw_risk_bar(rx + 10, y + 46, half, "ARBITER · Website Blocks & Limits",
                      sel->risk_arbiter, 15, COLOR_ACCENT2);
    dos_draw_risk_bar(rx + 22 + half, y + 46, half, "AEGIS · Auto-Defense Actions",
                      sel->risk_aegis, 10, COLOR_OK);
    y += rb_h + 12;

    /* 3. ANALYST TAG & NOTE */
    ui_section_header(rx, y, cw, "Device Label & Notes", COLOR_ACCENT2, "saved locally", COLOR_TEXT_DIM);
    y += 18;
    int nt_h = 44;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)nt_h}, 0.05f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)nt_h},
                                0.05f, 5, 1.0f, COLOR_BORDER_SUBTLE);
    int tag_w = 140;
    int save_w = ui_text_w("Save", 7) + 20, clr_w = 26;
    int note_w = cw - tag_w - save_w - clr_w - 36;
    if (note_w < 100) note_w = 100;

    Rectangle tb1 = {(float)(rx + 8), (float)(y + 10), (float)tag_w, 24};
    if (GuiTextBox(tb1, g_dos_tag_buf, (int)sizeof(g_dos_tag_buf), g_dos_note_edit == 1))
        g_dos_note_edit = (g_dos_note_edit == 1) ? 0 : 1;
    ui_placeholder(tb1, g_dos_tag_buf, g_dos_note_edit == 1, "Label (e.g. Server)", 0);

    Rectangle tb2 = {tb1.x + tb1.width + 6.0f, (float)(y + 10), (float)note_w, 24};
    if (GuiTextBox(tb2, g_dos_note_buf, (int)sizeof(g_dos_note_buf), g_dos_note_edit == 2))
        g_dos_note_edit = (g_dos_note_edit == 2) ? 0 : 2;
    ui_placeholder(tb2, g_dos_note_buf, g_dos_note_edit == 2,
                   "Add a note to remember about this device...", 0);

    const char *nkey = sel->mac[0] ? sel->mac : sel->ip;
    if (dos_btn_in_clip((Rectangle){tb2.x + tb2.width + 6.0f, (float)(y + 10), (float)save_w, 24},
                        clip, "Save", COLOR_ACCENT2, 1, 7)) {
        if (dossier_set_note(nkey, g_dos_tag_buf, g_dos_note_buf) == 0) {
            g_dos_force_refresh = 1;
            dos_ui_msg(0, "Device note saved (%s).", sel->ip);
        } else {
            dos_ui_msg(1, "Failed to save device note.");
        }
    }
    if (dos_btn_in_clip((Rectangle){tb2.x + tb2.width + save_w + 10.0f, (float)(y + 10), (float)clr_w, 24},
                        clip, "x", COLOR_RED, 1, 9)) {
        g_dos_tag_buf[0] = '\0';
        g_dos_note_buf[0] = '\0';
        dossier_set_note(nkey, "", "");
        g_dos_force_refresh = 1;
        dos_ui_msg(0, "Device note cleared (%s).", sel->ip);
    }
    y += nt_h + 12;

    /* 4. SONAR · PORTS & CVES */
    char shdr[64];
    if (sel->sonar_scanning)     snprintf(shdr, sizeof(shdr), "Scanning...");
    else if (sel->sonar_scanned) snprintf(shdr, sizeof(shdr), "%d open ports · %d CVEs (max %.1f)",
                                          sel->open_ports_total, sel->vuln_total, sel->max_cvss);
    else                         snprintf(shdr, sizeof(shdr), "Not scanned yet");
    ui_section_header(rx, y, cw, "Open Ports & Known Vulnerabilities (SONAR)", COLOR_ACCENT2, shdr,
                      sel->vuln_crit > 0 ? COLOR_RED : COLOR_TEXT_DIM);
    y += 18;
    int s_h = 32;
    if (sel->port_count > 0) s_h = 26 + sel->port_count * 22;
    if (sel->cve_count > 0)  s_h += 22 + sel->cve_count * 38;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)s_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)s_h},
                                0.04f, 5, 1.0f, COLOR_BORDER_SUBTLE);
    int sy = y + 8;
    if (sel->port_count == 0 && sel->cve_count == 0) {
        DrawTextC("No open ports or known flaws recorded yet. Click 'Scan Ports' above to check this device.",
                  rx + 10, sy + 2, 7, COLOR_TEXT_DIM);
    } else {
        if (sel->port_count > 0) {
            DrawTextC("Port", rx + 10, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("Service", rx + 76, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("Software / Version", rx + 162, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("Details / Encryption", rx + 332, sy, 7, COLOR_TEXT_DIM);
            sy += 16;
            for (int p = 0; p < sel->port_count; p++) {
                const DossierPort *dp = &sel->ports[p];
                char pt[20];
                snprintf(pt, sizeof(pt), "%d%s", dp->port, dp->is_ssl ? " TLS" : "");
                DrawTextC(pt, rx + 10, sy, 8, COLOR_ACCENT2);
                ui_clip_text(rx + 76, sy, 8, COLOR_TEXT, 80, dp->service);
                char pv[88];
                snprintf(pv, sizeof(pv), "%.44s%s%.30s",
                         dp->product[0] ? dp->product : "-",
                         dp->version[0] ? " " : "", dp->version);
                ui_clip_text(rx + 162, sy, 7, COLOR_TEXT_SEC, 162, pv);
                if (cw > 360)
                    ui_clip_text(rx + 332, sy, 7, COLOR_TEXT_DIM, cw - 342,
                                 dp->info[0] ? dp->info : "-");
                sy += 22;
            }
        }
        if (sel->cve_count > 0) {
            sy += 4;
            DrawTextC("Matched Vulnerabilities", rx + 10, sy, 7, COLOR_ORANGE);
            sy += 16;
            for (int c = 0; c < sel->cve_count; c++) {
                const DossierCve *dc = &sel->cves[c];
                Color cc = cve_severity_color(dc->severity);
                char cv[16];
                snprintf(cv, sizeof(cv), "%.1f", dc->cvss);
                int cx0 = rx + 10;
                int clim = rx + cw - 12;
                cx0 += ui_pill_badge(cx0, sy, cv, 7, cc) + 4;
                if (dc->kev && cx0 + ui_text_w("KEV", 7) + 12 < clim)
                    cx0 += ui_pill_badge(cx0, sy, "KEV", 7, COLOR_RED) + 4;
                if (dc->epss > 0.001f) {
                    char eb[20];
                    snprintf(eb, sizeof(eb), "EPSS %.0f%%", dc->epss * 100.0f);
                    if (cx0 + ui_text_w(eb, 7) + 12 < clim)
                        cx0 += ui_pill_badge(cx0, sy, eb, 7, COLOR_ORANGE) + 4;
                }
                if (dc->match_confidence > 0 && dc->match_confidence < 70 &&
                    cx0 + ui_text_w("BACKPORT?", 7) + 12 < clim)
                    cx0 += ui_pill_badge(cx0, sy, "BACKPORT?", 7, COLOR_AMBER) + 4;
                char ct[256];
                snprintf(ct, sizeof(ct), "%s (Port %d) · %.190s", dc->cve_id, dc->port, dc->description);
                if (clim - cx0 > 40)
                    ui_clip_text(cx0 + 2, sy + 2, 7, COLOR_TEXT, clim - cx0 - 2, ct);
                if (dc->recommendation[0]) {
                    char rec[210];
                    snprintf(rec, sizeof(rec), "Fix: %.190s", dc->recommendation);
                    ui_clip_text(rx + 18, sy + 19, 7, COLOR_GREEN, cw - 28, rec);
                }
                sy += 38;
            }
        }
    }
    y += s_h + 12;

    /* 5. WARDEN · IDS ALERTS & CORRELATION */
    char whdr[64];
    snprintf(whdr, sizeof(whdr), "Attacker: %u · Target: %u · %d alerts · %d incidents",
             sel->attack_score, sel->victim_score, sel->alert_total, sel->incident_count);
    ui_section_header(rx, y, cw, "Threat Alerts & Incidents (WARDEN)", COLOR_RED, whdr,
                      sel->alert_total > 0 ? COLOR_RED : COLOR_TEXT_DIM);
    y += 18;
    int w_h = 32;
    if (sel->incident_count > 0 || sel->alert_count > 0) {
        w_h = 16 + sel->incident_count * 24 + sel->alert_count * 22;
        if (sel->alert_count > 0) w_h += 16;
    }
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)w_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)w_h},
                                0.04f, 5, 1.0f, ui_alpha(sel->alert_total > 0 ? COLOR_RED : COLOR_BORDER, 130));
    int wy = y + 8;
    if (sel->incident_count == 0 && sel->alert_count == 0) {
        DrawTextC("No WARDEN IDS alerts or correlated incidents recorded for this host.",
                  rx + 10, wy + 2, 7, COLOR_TEXT_DIM);
    } else {
        for (int i = 0; i < sel->incident_count; i++) {
            const DossierIncident *inc = &sel->incidents[i];
            int bw0 = ui_pill_badge(rx + 10, wy, dossier_killchain_label(inc->killchain), 7, COLOR_RED);
            char iln[160];
            snprintf(iln, sizeof(iln), "%s -> %s · %u alerts · %.60s",
                     inc->attacker_ip, inc->victim_ip, inc->alert_count, inc->last_sig);
            ui_clip_text(rx + 16 + bw0, wy + 2, 7, COLOR_TEXT, cw - bw0 - 26, iln);
            wy += 24;
        }
        if (sel->alert_count > 0) {
            DrawTextC("TIME", rx + 10, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("SEV", rx + 80, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("SIGNATURE", rx + 148, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("PEER / CONF", rx + cw - 160, wy, 7, COLOR_TEXT_DIM);
            wy += 16;
            for (int a = 0; a < sel->alert_count; a++) {
                const DossierAlert *da = &sel->alerts[a];
                Color sc = dos_sev_color(da->sev_rank);
                ui_clip_text(rx + 10, wy, 7, COLOR_TEXT_DIM, 66, da->timestamp);
                DrawTextC(dossier_sev_label(da->sev_rank), rx + 80, wy, 7, sc);
                ui_clip_text(rx + 148, wy, 7, COLOR_TEXT, cw - 318, da->sig_name);
                char ci[64];
                snprintf(ci, sizeof(ci), "%s %.26s · %u%%",
                         da->is_attacker ? "->" : "<-", da->other_ip, (unsigned)da->confidence);
                ui_clip_text(rx + cw - 160, wy, 7, COLOR_TEXT_SEC, 150, ci);
                wy += 22;
            }
        }
    }
    y += w_h + 12;

    /* 6. ARBITER · DOMAINS & POLICY */
    char ahdr[64];
    if (sel->is_rate_limited)
        snprintf(ahdr, sizeof(ahdr), "%d rules · %lu blocks · Limit %d/%d kbps",
                 sel->arb_rule_count, sel->arb_hits, sel->rl_down_kbps, sel->rl_up_kbps);
    else
        snprintf(ahdr, sizeof(ahdr), "%d rules · %lu blocks · %d domains",
                 sel->arb_rule_count, sel->arb_hits, sel->domain_total);
    ui_section_header(rx, y, cw, "Visited Sites & Access Policy (ARBITER)", COLOR_SOFT_ORANGE, ahdr, COLOR_TEXT_DIM);
    y += 18;
    int a_h = (sel->domain_count > 0) ? (16 + sel->domain_count * 22) : 32;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)a_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)a_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int ay0 = y + 8;
    if (sel->domain_count == 0) {
        DrawTextC("No observed DNS/SNI domains recorded for this host.", rx + 10, ay0 + 2, 7, COLOR_TEXT_DIM);
    } else {
        for (int d = 0; d < sel->domain_count; d++) {
            const DossierDomain *dd = &sel->domains[d];
            ui_clip_text(rx + 10, ay0, 7, dd->blocked ? COLOR_RED : COLOR_GREEN, cw - 140, dd->domain);
            char cnts[24];
            snprintf(cnts, sizeof(cnts), "x%lu", dd->count);
            DrawTextC(cnts, rx + cw - 122, ay0, 7, COLOR_TEXT_DIM);
            DrawTextC(dd->blocked ? "BLOCKED" : "ALLOWED", rx + cw - 68, ay0, 7,
                      dd->blocked ? COLOR_RED : COLOR_TEXT_DIM);
            ay0 += 22;
        }
    }
    y += a_h + 12;

    /* 7. AEGIS · AUTONOMOUS RESPONSES */
    char eghdr[64];
    snprintf(eghdr, sizeof(eghdr), "%d active · %d pending · %d total",
             sel->aegis_active_count, sel->aegis_pending_count, sel->aegis_event_count);
    ui_section_header(rx, y, cw, "Auto-Defense Activity (AEGIS)", COLOR_ORANGE, eghdr, COLOR_TEXT_DIM);
    y += 18;
    int eg_h = (sel->aegis_event_count > 0) ? (16 + sel->aegis_event_count * 24) : 32;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)eg_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)eg_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int ey = y + 8;
    if (sel->aegis_event_count == 0) {
        DrawTextC(sel->aegis_protected
                      ? "Host is protected by Safelist / System Guard (exempt from auto-blocking)."
                      : "No AEGIS responses triggered for this host.",
                  rx + 10, ey + 2, 7, sel->aegis_protected ? COLOR_GREEN : COLOR_TEXT_DIM);
    } else {
        for (int e = 0; e < sel->aegis_event_count; e++) {
            const DossierAegisEv *ae = &sel->aegis_events[e];
            char ts[16];
            dos_fmt_hms_ui(ae->created_ts, ts, sizeof(ts));
            DrawTextC(ts, rx + 10, ey + 2, 7, COLOR_TEXT_DIM);
            int bw0 = ui_pill_badge(rx + 68, ey, aegis_status_name(ae->status), 7,
                                    ae->status == AEGIS_EV_ACTIVE ? COLOR_GREEN : COLOR_ACCENT2);
            char eln[160];
            snprintf(eln, sizeof(eln), "%.48s · %.80s", ae->rule_name,
                     ae->detail[0] ? ae->detail : ae->outcome);
            ui_clip_text(rx + 74 + bw0, ey + 2, 7, COLOR_TEXT_SEC, cw - bw0 - 84, eln);
            ey += 24;
        }
    }
    y += eg_h + 12;

    /* 8. HOST HARDENING RECOMMENDATIONS */
    int host_recs[32], hr_n = 0;
    for (int i = 0; i < snap->rec_count && hr_n < 32; i++) {
        if (strcmp(snap->recs[i].host_ip, sel->ip) == 0) host_recs[hr_n++] = i;
    }
    char rhdr[32];
    snprintf(rhdr, sizeof(rhdr), "%d actions", hr_n);
    ui_section_header(rx, y, cw, "Recommended Security Fixes", COLOR_OK, rhdr, COLOR_TEXT_DIM);
    y += 18;
    int rec_h = (hr_n > 0) ? (14 + hr_n * 38) : 32;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)rec_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)rec_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int rcy = y + 8;
    if (hr_n == 0) {
        DrawTextC("No urgent hardening actions required for this host.", rx + 10, rcy + 2, 7, COLOR_GREEN);
    } else {
        for (int k = 0; k < hr_n; k++) {
            const DossierRec *r = &snap->recs[host_recs[k]];
            Color pc = dos_sev_color(r->priority);
            int bw0 = ui_pill_badge(rx + 10, rcy, dossier_sev_label(r->priority), 7, pc);
            ui_clip_text(rx + 16 + bw0, rcy + 2, 8, COLOR_TEXT, cw - bw0 - 26, r->title);
            ui_clip_text(rx + 16, rcy + 19, 7, COLOR_TEXT_SEC, cw - 26, r->action);
            rcy += 38;
        }
    }
    y += rec_h + 12;

    EndScissorMode();
    g_dos_prof_content_h = (float)(y - y0 + 6);
    if (g_dos_prof_content_h > (float)rh) {
        draw_custom_scrollbar((float)(rx + rw - 5), (float)ry, 5.0f,
                              (float)rh, g_dos_prof_content_h, &g_dos_prof_scroll);
    }
}

/* ===== Subtab 1: TIMELINE ===== */
static void dos_draw_subtab_timeline(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    DrawRoundedPanel((Rectangle){(float)px, (float)py, (float)pw, (float)ph}, COLOR_PANEL, COLOR_BORDER);
    int cx = px + 12, cy = py + 10, cw = pw - 24;

    /* Filter Bar (content-sized chips) */
    int bx = cx;
    int fn_w = ui_text_w("FULL NETWORK", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)fn_w, 22},
                       "FULL NETWORK", !g_tl_scope_host, COLOR_ACCENT, 1, 7)) {
        g_tl_scope_host = 0; g_tl_scroll = 0.0f;
    }
    bx += fn_w + 5;
    char shlbl[40];
    snprintf(shlbl, sizeof(shlbl), "HOST: %.20s", g_dos_sel_ip[0] ? g_dos_sel_ip : "-");
    int shw = ui_text_w(shlbl, 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)shw, 22},
                       shlbl, g_tl_scope_host, COLOR_ACCENT2, g_dos_sel_ip[0] != '\0', 7)) {
        g_tl_scope_host = 1; g_tl_scroll = 0.0f;
    }
    bx += shw + 10;

    static const char *srcs[6] = { "ALL", "WARDEN", "SONAR", "ARBITER", "AEGIS", "INVENTORY" };
    static const int   sval[6] = { -1, DOSSIER_SRC_WARDEN, DOSSIER_SRC_SONAR,
                                   DOSSIER_SRC_ARBITER, DOSSIER_SRC_AEGIS, DOSSIER_SRC_INVENTORY };
    Color scols[6] = { COLOR_TEXT_SEC, COLOR_RED, COLOR_ACCENT2, COLOR_SOFT_ORANGE, COLOR_ORANGE, COLOR_GREEN };
    for (int s = 0; s < 6; s++) {
        int sw0 = ui_text_w(srcs[s], 7) + 14;
        if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)sw0, 22},
                           srcs[s], g_tl_src_filter == sval[s], scols[s], 1, 7)) {
            g_tl_src_filter = sval[s]; g_tl_scroll = 0.0f;
        }
        bx += sw0 + 4;
    }
    bx += 8;

    static const char *sevs[4] = { "ALL", "MED+", "HIGH+", "CRIT" };
    static const int   svv[4]  = { 0, 2, 3, 4 };
    for (int v = 0; v < 4; v++) {
        int vw = ui_text_w(sevs[v], 7) + 12;
        if (bx + vw < cx + cw - 140) {
            if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)vw, 22},
                               sevs[v], g_tl_min_sev == svv[v], dos_sev_color(svv[v]), 1, 7)) {
                g_tl_min_sev = svv[v]; g_tl_scroll = 0.0f;
            }
            bx += vw + 4;
        }
    }

    int q_w = (cx + cw) - bx - 6;
    if (q_w > 190) q_w = 190;
    if (q_w >= 90) {
        Rectangle qb = {(float)(cx + cw - q_w), (float)cy, (float)q_w, 22};
        if (GuiTextBox(qb, g_tl_search, (int)sizeof(g_tl_search), g_tl_search_edit))
            g_tl_search_edit = !g_tl_search_edit;
        ui_placeholder(qb, g_tl_search, g_tl_search_edit, "Search events...", 0);
    }
    cy += 30;

    int idxs[DOSSIER_MAX_TIMELINE];
    int match_n = 0;
    for (int i = 0; i < snap->timeline_count; i++) {
        const DossierTimelineEvent *ev = &snap->timeline[i];
        if (g_tl_scope_host && g_dos_sel_ip[0] && strcmp(ev->host_ip, g_dos_sel_ip) != 0) continue;
        if (g_tl_src_filter >= 0 && (int)ev->source != g_tl_src_filter) continue;
        if (ev->severity < g_tl_min_sev) continue;
        if (g_tl_search[0]) {
            if (!dos_ci_contains(ev->host_ip, g_tl_search) &&
                !dos_ci_contains(ev->title, g_tl_search) &&
                !dos_ci_contains(ev->detail, g_tl_search)) continue;
        }
        idxs[match_n++] = i;
    }

    char thdr[80];
    snprintf(thdr, sizeof(thdr), "%d / %d events · click row to inspect host", match_n, snap->timeline_count);
    ui_section_header(cx, cy, cw, "UNIFIED EVENT TIMELINE", COLOR_ACCENT2, thdr, COLOR_TEXT_DIM);
    cy += 18;

    int th = (py + ph - 10) - cy;
    if (th < 50) return;
    Rectangle tr = {(float)cx, (float)cy, (float)cw, (float)th};
    DrawRectangleRounded(tr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(tr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    DrawRectangle(cx + 1, cy + 1, cw - 2, 22, COLOR_SURFACE);
    DrawTextC("TIME",     cx + 10,  cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("SOURCE",   cx + 76,  cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("SEVERITY", cx + 158, cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("HOST",     cx + 228, cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("EVENT",    cx + 340, cy + 6, 7, COLOR_TEXT_DIM);
    if (cw > 590) DrawTextC("DETAIL", cx + 556, cy + 6, 7, COLOR_TEXT_DIM);

    int body_y = cy + 24;
    int body_h = th - 25;
    const int row_h = 28;
    float content_h = (float)(match_n * row_h + 6);
    float max_sc = content_h - (float)body_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), tr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_tl_scroll -= w * 38.0f;
    }
    if (g_tl_scroll < 0.0f) g_tl_scroll = 0.0f;
    if (g_tl_scroll > max_sc) g_tl_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 8) : (cw - 2);
    BeginScissorModeScaled(cx + 1, body_y, sc_w, body_h);
    if (match_n == 0) {
        DrawTextC("No timeline events match the current filter.", cx + 12, body_y + 12, 8, COLOR_TEXT_DIM);
    }
    for (int k = 0; k < match_n; k++) {
        const DossierTimelineEvent *ev = &snap->timeline[idxs[k]];
        int ry0 = body_y + 2 + k * row_h - (int)g_tl_scroll;
        if (ry0 + row_h < body_y || ry0 > body_y + body_h) continue;

        Rectangle rr = {(float)(cx + 3), (float)ry0, (float)(sc_w - 4), (float)(row_h - 2)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), tr);
        if (hov) DrawRectangleRounded(rr, 0.14f, 4, COLOR_PANEL_HOVER);
        else if (k % 2 == 1) DrawRectangleRec(rr, ui_alpha(COLOR_SURFACE, 65));

        DrawTextC(ev->time_str, cx + 10, ry0 + 8, 7, COLOR_TEXT_DIM);
        DrawTextC(dossier_source_label(ev->source), cx + 76, ry0 + 8, 7, dos_src_color(ev->source));
        DrawTextC(dossier_sev_label(ev->severity), cx + 158, ry0 + 8, 7, dos_sev_color(ev->severity));
        ui_clip_text(cx + 228, ry0 + 8, 7, COLOR_ACCENT2, 106, ev->host_ip);
        int title_w = (cw > 590) ? 208 : (sc_w - 350);
        ui_clip_text(cx + 340, ry0 + 8, 7, COLOR_TEXT, title_w, ev->title);
        if (cw > 590) {
            ui_clip_text(cx + 556, ry0 + 8, 7, COLOR_TEXT_SEC, sc_w - 564, ev->detail);
        }

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
            ev->host_ip[0] && strcmp(ev->host_ip, "*") != 0) {
            gui_dossier_focus_ip(ev->host_ip);
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
        draw_custom_scrollbar((float)(cx + cw - 6), (float)body_y, 5.0f,
                              (float)(body_h - 2), content_h, &g_tl_scroll);
}

/* ===== Subtab 2: EXPORT (Top Compact Export Bar + Full-Width Live Preview) ===== */
static void dos_draw_subtab_studio(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    if (!g_exp_inited) {
        dossier_default_export_opts(&g_exp_opts);
        g_exp_inited = 1;
    }

    int cw = pw - 24;
    int cx = px + 12;

    /* Pre-calculate exact section chip rows for the collapsible Options drawer */
    struct { const char *lbl; int *ptr; Color col; } secs[8] = {
        { "INVENTORY",       &g_exp_opts.inc_inventory,       COLOR_TEXT_SEC },
        { "WARDEN IDS",      &g_exp_opts.inc_warden,          COLOR_RED },
        { "SONAR / CVE",     &g_exp_opts.inc_sonar,           COLOR_ACCENT2 },
        { "ARBITER",         &g_exp_opts.inc_arbiter,         COLOR_SOFT_ORANGE },
        { "AEGIS SOAR",      &g_exp_opts.inc_aegis,           COLOR_ORANGE },
        { "TIMELINE",        &g_exp_opts.inc_timeline,        COLOR_ACCENT2 },
        { "RECOMMENDATIONS", &g_exp_opts.inc_recommendations, COLOR_GREEN },
        { "ANALYST NOTES",   &g_exp_opts.inc_notes,           COLOR_GREEN },
    };
    int sec_rows = 1;
    if (g_exp_advanced) {
        int sx = cx + 74;
        for (int i = 0; i < 8; i++) {
            int sw0 = ui_text_w(secs[i].lbl, 7) + 16;
            if (sx > cx + 74 && sx + sw0 > cx + cw) {
                sx = cx + 74;
                sec_rows++;
            }
            sx += sw0 + 5;
        }
    }

    int has_last = (g_last_exp_path[0] != '\0');
    int last_h   = has_last ? 32 : 0;
    int drawer_h = g_exp_advanced ? (150 + sec_rows * 26) : 0;
    int top_h    = 48 + last_h + drawer_h;

    /* ---- TOP PANEL: Compact Export Strip + Collapsible Options Drawer ---- */
    Rectangle tp = {(float)px, (float)py, (float)pw, (float)top_h};
    DrawRoundedPanel(tp, COLOR_PANEL, COLOR_BORDER);

    int ty = py + 11;
    {
        /* Far right: OPTIONS drawer toggle */
        const char *adv_lbl = g_exp_advanced ? "OPTIONS v" : "OPTIONS >";
        int adv_w = ui_text_w(adv_lbl, 7) + 20;
        if (ui_toggle_chip((Rectangle){(float)(cx + cw - adv_w), (float)ty, (float)adv_w, 26},
                           adv_lbl, g_exp_advanced, COLOR_TEXT_SEC, 1, 7)) {
            g_exp_advanced = !g_exp_advanced;
            g_exp_edit_box = 0;
        }
        int bar_lim = (cx + cw - adv_w) - 10;

        /* Left: Scope chips */
        int bx = cx;
        DrawTextC("SCOPE:", bx, ty + 7, 7, COLOR_TEXT_DIM);
        bx += ui_text_w("SCOPE:", 7) + 8;

        const char *sc1 = "FULL NETWORK";
        int sc1w = ui_text_w(sc1, 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)bx, (float)ty, (float)sc1w, 26},
                           sc1, g_exp_opts.scope == DOSSIER_SCOPE_NETWORK, COLOR_ACCENT, 1, 7)) {
            g_exp_opts.scope = DOSSIER_SCOPE_NETWORK;
        }
        bx += sc1w + 5;

        char hbtn[48];
        snprintf(hbtn, sizeof(hbtn), "HOST: %.20s", g_dos_sel_ip[0] ? g_dos_sel_ip : "none");
        int sc2w = ui_text_w(hbtn, 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)bx, (float)ty, (float)sc2w, 26},
                           hbtn, g_exp_opts.scope == DOSSIER_SCOPE_HOST,
                           COLOR_ACCENT2, g_dos_sel_ip[0] != '\0', 7)) {
            g_exp_opts.scope = DOSSIER_SCOPE_HOST;
        }
        bx += sc2w + 12;

        /* Divider */
        DrawRectangle(bx, ty + 3, 1, 20, ui_alpha(COLOR_BORDER, 130));
        bx += 12;

        /* Middle: 1-Click Format Export Buttons */
        int can_exp = (g_exp_opts.scope == DOSSIER_SCOPE_NETWORK) || (g_dos_sel_ip[0] != '\0');
        DrawTextC("EXPORT:", bx, ty + 7, 7, COLOR_TEXT_DIM);
        bx += ui_text_w("EXPORT:", 7) + 8;

        struct { const char *lbl; Color col; int kind; } fbtns[7] = {
            { "HTML",  COLOR_ACCENT,      0 },
            { "PDF",   COLOR_RED,         4 },
            { "MD",    COLOR_ACCENT2,     1 },
            { "JSON",  COLOR_GREEN,       2 },
            { "CSV",   COLOR_AMBER,       5 },
            { "SARIF", COLOR_ACCENT2,     6 },
            { "ALL",   COLOR_SOFT_ORANGE, 3 },
        };
        for (int i = 0; i < 7; i++) {
            int fw = ui_text_w(fbtns[i].lbl, 7) + 14;
            if (bx + fw > bar_lim) break;
            if (ui_action_btn((Rectangle){(float)bx, (float)ty, (float)fw, 26},
                              fbtns[i].lbl, fbtns[i].col, can_exp, 7)) {
                if (fbtns[i].kind == 0)
                    dos_do_export(DOSSIER_FMT_HTML, g_exp_opts.scope, g_dos_sel_ip);
                else if (fbtns[i].kind == 4)
                    dos_do_export(DOSSIER_FMT_PDF, g_exp_opts.scope, g_dos_sel_ip);
                else if (fbtns[i].kind == 1)
                    dos_do_export(DOSSIER_FMT_MARKDOWN, g_exp_opts.scope, g_dos_sel_ip);
                else if (fbtns[i].kind == 2)
                    dos_do_export(DOSSIER_FMT_JSON, g_exp_opts.scope, g_dos_sel_ip);
                else if (fbtns[i].kind == 5)
                    dos_do_export(DOSSIER_FMT_CSV, g_exp_opts.scope, g_dos_sel_ip);
                else if (fbtns[i].kind == 6)
                    dos_do_export(DOSSIER_FMT_SARIF, g_exp_opts.scope, g_dos_sel_ip);
                else {
                    dos_do_export(DOSSIER_FMT_MARKDOWN, g_exp_opts.scope, g_dos_sel_ip);
                    dos_do_export(DOSSIER_FMT_JSON, g_exp_opts.scope, g_dos_sel_ip);
                    dos_do_export(DOSSIER_FMT_CSV, g_exp_opts.scope, g_dos_sel_ip);
                    dos_do_export(DOSSIER_FMT_SARIF, g_exp_opts.scope, g_dos_sel_ip);
                    dos_do_export(DOSSIER_FMT_HTML, g_exp_opts.scope, g_dos_sel_ip);
                    dos_do_export(DOSSIER_FMT_PDF, g_exp_opts.scope, g_dos_sel_ip);
                    dos_ui_msg(0, "Exported all 6 formats (HTML + PDF + MD + JSON + CSV + SARIF).");
                }
            }
            bx += fw + 4;
        }
        ty += 34;
    }

    /* Optional 1-line Last Exported Report strip */
    if (has_last) {
        Rectangle lb = {(float)cx, (float)ty, (float)cw, 26.0f};
        DrawRectangleRounded(lb, 0.14f, 4, ui_alpha(COLOR_OK, 20));
        DrawRectangleRoundedLinesEx(lb, 0.14f, 4, 1.0f, ui_alpha(COLOR_OK, 135));

        const char *open_target = g_last_html_path[0] ? g_last_html_path : g_last_exp_path;
        int ow2 = ui_text_w("COPY PATH", 7) + 16;
        int ow1 = ui_text_w("OPEN IN BROWSER", 7) + 16;
        int rx2 = cx + cw - 4 - ow2;
        int rx1 = rx2 - 5 - ow1;

        if (ui_action_btn((Rectangle){(float)rx1, (float)(ty + 3), (float)ow1, 20},
                          "OPEN IN BROWSER", COLOR_ACCENT2, open_target[0] != '\0', 7)) {
            if (dossier_open_in_browser(open_target) == 0)
                dos_ui_msg(0, "Opening report in browser...");
            else
                dos_ui_msg(1, "Could not launch browser (xdg-open).");
        }
        if (ui_action_btn((Rectangle){(float)rx2, (float)(ty + 3), (float)ow2, 20},
                          "COPY PATH", COLOR_TEXT_SEC, 1, 7)) {
            SetClipboardText(g_last_exp_path);
            dos_ui_msg(0, "Report file path copied to clipboard.");
        }

        DrawTextC("SAVED:", cx + 8, ty + 7, 7, COLOR_GREEN);
        ui_clip_text(cx + 54, ty + 7, 7, COLOR_TEXT, rx1 - (cx + 62), g_last_exp_path);
        ty += 32;
    }

    /* Collapsible Full-Width Options Drawer */
    if (g_exp_advanced) {
        DrawRectangle(cx, ty + 2, cw, 1, ui_alpha(COLOR_BORDER, 100));
        ty += 10;

        /* Row A: 3 balanced columns (Title | Analyst | Output Folder) */
        int c1w = (cw - 16) * 36 / 100;
        int c2w = (cw - 16) * 24 / 100;
        int c3w = cw - 16 - c1w - c2w;
        int x1 = cx;
        int x2 = x1 + c1w + 8;
        int x3 = x2 + c2w + 8;

        DrawTextC("REPORT TITLE",  x1, ty, 7, COLOR_TEXT_DIM);
        DrawTextC("ANALYST NAME",  x2, ty, 7, COLOR_TEXT_DIM);
        DrawTextC("OUTPUT FOLDER", x3, ty, 7, COLOR_TEXT_DIM);
        ty += 14;

        Rectangle r_title = {(float)x1, (float)ty, (float)c1w, 23};
        if (GuiTextBox(r_title, g_exp_opts.title, (int)sizeof(g_exp_opts.title), g_exp_edit_box == 1))
            g_exp_edit_box = (g_exp_edit_box == 1) ? 0 : 1;

        Rectangle r_anl = {(float)x2, (float)ty, (float)c2w, 23};
        if (GuiTextBox(r_anl, g_exp_opts.analyst, (int)sizeof(g_exp_opts.analyst), g_exp_edit_box == 2))
            g_exp_edit_box = (g_exp_edit_box == 2) ? 0 : 2;

        Rectangle r_dir = {(float)x3, (float)ty, (float)c3w, 23};
        if (GuiTextBox(r_dir, g_exp_opts.output_dir, (int)sizeof(g_exp_opts.output_dir), g_exp_edit_box == 4))
            g_exp_edit_box = (g_exp_edit_box == 4) ? 0 : 4;
        ty += 31;

        /* Row A2: White-Label Branding (Company | Client | Classification + Compliance) */
        DrawTextC("WHITE-LABEL COMPANY", x1, ty, 7, COLOR_TEXT_DIM);
        DrawTextC("CLIENT / ORG",        x2, ty, 7, COLOR_TEXT_DIM);
        DrawTextC("CLASSIFICATION & COMPLIANCE", x3, ty, 7, COLOR_TEXT_DIM);
        ty += 14;
        Rectangle r_cmp = {(float)x1, (float)ty, (float)c1w, 23};
        if (GuiTextBox(r_cmp, g_exp_opts.company, (int)sizeof(g_exp_opts.company), g_exp_edit_box == 5))
            g_exp_edit_box = (g_exp_edit_box == 5) ? 0 : 5;
        Rectangle r_cli = {(float)x2, (float)ty, (float)c2w, 23};
        if (GuiTextBox(r_cli, g_exp_opts.client, (int)sizeof(g_exp_opts.client), g_exp_edit_box == 6))
            g_exp_edit_box = (g_exp_edit_box == 6) ? 0 : 6;
        {
            static const char *const clss[3] = { "CONFIDENTIAL", "INTERNAL", "PUBLIC" };
            int clx = x3;
            for (int ci = 0; ci < 3; ci++) {
                int clw = ui_text_w(clss[ci], 7) + 12;
                if (clx + clw > x3 + c3w - 78) break;
                int act = (strcmp(g_exp_opts.classification, clss[ci]) == 0);
                if (ui_toggle_chip((Rectangle){(float)clx, (float)ty, (float)clw, 22},
                                   clss[ci], act, ci == 0 ? COLOR_RED : COLOR_ACCENT2, 1, 7))
                    snprintf(g_exp_opts.classification, sizeof(g_exp_opts.classification), "%s", clss[ci]);
                clx += clw + 4;
            }
            if (ui_toggle_chip((Rectangle){(float)clx, (float)ty, 74.0f, 22},
                               "CIS/ISO/KVKK", g_exp_opts.inc_compliance, COLOR_GREEN, 1, 7))
                g_exp_opts.inc_compliance = !g_exp_opts.inc_compliance;
        }
        ty += 31;

        /* Row B: Full-width Executive Summary */
        DrawTextC("EXECUTIVE SUMMARY (optional — auto-generated if empty)", cx, ty, 7, COLOR_TEXT_DIM);
        ty += 14;
        Rectangle sbox = {(float)cx, (float)ty, (float)cw, 23};
        if (GuiTextBox(sbox, g_exp_opts.exec_summary, (int)sizeof(g_exp_opts.exec_summary), g_exp_edit_box == 3))
            g_exp_edit_box = (g_exp_edit_box == 3) ? 0 : 3;
        ui_placeholder(sbox, g_exp_opts.exec_summary, g_exp_edit_box == 3,
                       "e.g. Internal LAN security audit conducted for Q4...", 0);
        ty += 32;

        /* Row C: Included Section Toggles */
        DrawTextC("SECTIONS:", cx, ty + 5, 7, COLOR_ACCENT2);
        int fx = cx + 74, fy = ty;
        for (int i = 0; i < 8; i++) {
            int sw0 = ui_text_w(secs[i].lbl, 7) + 16;
            if (fx > cx + 74 && fx + sw0 > cx + cw) {
                fx = cx + 74;
                fy += 26;
            }
            if (ui_toggle_chip((Rectangle){(float)fx, (float)fy, (float)sw0, 21},
                               secs[i].lbl, *secs[i].ptr, secs[i].col, 1, 7)) {
                *secs[i].ptr = !(*secs[i].ptr);
            }
            fx += sw0 + 5;
        }
    }

    /* ---- BOTTOM PANEL: Full-Width Live Report Preview ---- */
    int bot_y = py + top_h + 8;
    int bot_h = (py + ph) - bot_y;
    if (bot_h < 120) return;

    Rectangle bp = {(float)px, (float)bot_y, (float)pw, (float)bot_h};
    DrawRoundedPanel(bp, COLOR_PANEL, COLOR_BORDER);

    int ry = bot_y + 12;
    char pv_hint[112];
    snprintf(pv_hint, sizeof(pv_hint), "%s · %d hosts · output: %.28s",
             snap->network_range[0] ? snap->network_range : "LAN",
             snap->host_count, g_exp_opts.output_dir);
    ui_section_header(cx, ry, cw, "LIVE REPORT PREVIEW", COLOR_ACCENT2, pv_hint, COLOR_TEXT_DIM);
    ry += 21;

    /* 4 Equal Horizontal KPI Cards across full width */
    int kw = (cw - 24) / 4;
    const int kh = 58;
    char k1[16], k1s[36], k2[24], k2s[36], k3[24], k3s[36], k4[24], k4s[36];
    snprintf(k1, sizeof(k1), "%s", snap->posture_letter);
    snprintf(k1s, sizeof(k1s), "Avg: %d · Peak: %d/100", snap->risk_avg, snap->risk_max);
    snprintf(k2, sizeof(k2), "%d / %d", snap->cnt_critical + snap->cnt_high, snap->host_count);
    snprintf(k2s, sizeof(k2s), "%d crit · %d high", snap->cnt_critical, snap->cnt_high);
    snprintf(k3, sizeof(k3), "%d", snap->total_alerts + snap->total_vulns);
    snprintf(k3s, sizeof(k3s), "%d alerts · %d CVEs", snap->total_alerts, snap->total_vulns);
    snprintf(k4, sizeof(k4), "%d / %lu", snap->total_aegis_active, snap->total_arb_hits);
    snprintf(k4s, sizeof(k4s), "AEGIS active · Arbiter blocks");

    draw_stat_card((Rectangle){(float)cx, (float)ry, (float)kw, (float)kh},
                   "NETWORK POSTURE", k1, dos_posture_color(snap->posture_letter), k1s);
    draw_stat_card((Rectangle){(float)(cx + (kw + 8) * 1), (float)ry, (float)kw, (float)kh},
                   "AT-RISK HOSTS", k2, (snap->cnt_critical > 0) ? COLOR_RED : COLOR_GREEN, k2s);
    draw_stat_card((Rectangle){(float)(cx + (kw + 8) * 2), (float)ry, (float)kw, (float)kh},
                   "TOTAL FINDINGS", k3, (snap->total_crit_vulns > 0 || snap->total_alerts > 0) ? COLOR_ORANGE : COLOR_TEXT, k3s);
    int last_kw = cw - (kw + 8) * 3;
    draw_stat_card((Rectangle){(float)(cx + (kw + 8) * 3), (float)ry, (float)last_kw, (float)kh},
                   "DEFENSE & BLOCKS", k4, COLOR_ACCENT2, k4s);
    ry += kh + 10;

    /* Full-Width Risk Distribution Bar */
    DrawRectangleRounded((Rectangle){(float)cx, (float)ry, (float)cw, 38}, 0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)ry, (float)cw, 38},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    int bar_x = cx + 10, bar_y = ry + 8, bar_w = cw - 20;
    DrawRectangleRounded((Rectangle){(float)bar_x, (float)bar_y, (float)bar_w, 8}, 0.4f, 4, COLOR_TERMINAL_BG);
    int tot = snap->host_count > 0 ? snap->host_count : 1;
    const int dcnt[5] = { snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean };
    Color dcol[5] = { COLOR_RED, COLOR_ORANGE, COLOR_ACCENT2, COLOR_OK, COLOR_BORDER };
    float cur_x = (float)bar_x;
    for (int i = 0; i < 5; i++) {
        if (dcnt[i] <= 0) continue;
        float w = (float)bar_w * ((float)dcnt[i] / (float)tot);
        if (w < 3.0f) w = 3.0f;
        if (cur_x + w > (float)(bar_x + bar_w)) w = (float)(bar_x + bar_w) - cur_x;
        DrawRectangleRec((Rectangle){cur_x, (float)bar_y, w, 8.0f}, dcol[i]);
        cur_x += w;
    }
    char dleg[112];
    snprintf(dleg, sizeof(dleg), "Critical: %d    High: %d    Medium: %d    Low: %d    Clean: %d",
             snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean);
    ui_clip_text(cx + 10, ry + 21, 7, COLOR_TEXT_SEC, cw - 20, dleg);
    ry += 46;

    /* Full-Width Prioritized Hardening Actions */
    char rhdr[56];
    snprintf(rhdr, sizeof(rhdr), "%d prioritized actions · click row to inspect host", snap->rec_count);
    ui_section_header(cx, ry, cw, "PRIORITIZED HARDENING ACTIONS", COLOR_GREEN, rhdr, COLOR_TEXT_DIM);
    ry += 18;

    int rec_h = (bot_y + bot_h - 10) - ry;
    if (rec_h < 46) return;
    Rectangle rr = {(float)cx, (float)ry, (float)cw, (float)rec_h};
    DrawRectangleRounded(rr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(rr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    const int rrow_h = 48;
    float rcontent_h = (float)(snap->rec_count * rrow_h + 6);
    float rmax_sc = rcontent_h - (float)rec_h;
    if (rmax_sc < 0.0f) rmax_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), rr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_exp_rec_scroll -= w * 36.0f;
    }
    if (g_exp_rec_scroll < 0.0f) g_exp_rec_scroll = 0.0f;
    if (g_exp_rec_scroll > rmax_sc) g_exp_rec_scroll = rmax_sc;

    int rsc_w = rmax_sc > 0.0f ? (cw - 8) : (cw - 2);
    BeginScissorModeScaled(cx + 1, ry + 1, rsc_w, rec_h - 2);
    if (snap->rec_count == 0) {
        DrawTextC("No critical or urgent hardening actions found.",
                  cx + 12, ry + 14, 8, COLOR_GREEN);
    }
    for (int i = 0; i < snap->rec_count; i++) {
        const DossierRec *r = &snap->recs[i];
        int yrow = ry + 3 + i * rrow_h - (int)g_exp_rec_scroll;
        if (yrow + rrow_h < ry || yrow > ry + rec_h) continue;
        Rectangle item = {(float)(cx + 4), (float)yrow, (float)(rsc_w - 6), (float)(rrow_h - 4)};
        int hov = CheckCollisionPointRec(GetMousePosition(), item) &&
                  CheckCollisionPointRec(GetMousePosition(), rr);
        DrawRectangleRounded(item, 0.10f, 4, hov ? COLOR_PANEL_HOVER : COLOR_SURFACE);
        Color pc = dos_sev_color(r->priority);
        DrawRectangle((int)item.x + 1, (int)item.y + 4, 3, (int)item.height - 8, pc);

        int bx0 = (int)item.x + 9;
        bx0 += ui_pill_badge(bx0, (int)item.y + 5, dossier_sev_label(r->priority), 7, pc) + 5;
        bx0 += ui_pill_badge(bx0, (int)item.y + 5, r->category, 7, COLOR_TEXT_DIM) + 6;
        char tline[160];
        snprintf(tline, sizeof(tline), "%s · %.110s", r->host_ip, r->title);
        ui_clip_text(bx0, (int)item.y + 7, 7, COLOR_TEXT, (int)(item.x + item.width) - bx0 - 8, tline);
        ui_clip_text((int)item.x + 10, (int)item.y + 25, 7, COLOR_TEXT_SEC, (int)item.width - 18, r->action);

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
            r->host_ip[0] && strcmp(r->host_ip, "*") != 0) {
            gui_dossier_focus_ip(r->host_ip);
        }
    }
    EndScissorMode();
    if (rmax_sc > 0.0f)
        draw_custom_scrollbar((float)(cx + cw - 6), (float)(ry + 2), 5.0f,
                              (float)(rec_h - 4), rcontent_h, &g_exp_rec_scroll);
}

static void dos_fmt_dt_ui(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tmv;
    if (localtime_r(&ts, &tmv))
        snprintf(out, sz, "%04d-%02d-%02d %02d:%02d",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min);
    else
        snprintf(out, sz, "-");
}

static void dos_hist_reload(void) {
    if (!storage_is_ready()) return;
    if (!g_hist_devs)   g_hist_devs   = (StorageDeviceRecord *)calloc(128, sizeof(StorageDeviceRecord));
    if (!g_hist_ips)    g_hist_ips    = (StorageIpHistoryRecord *)calloc(256, sizeof(StorageIpHistoryRecord));
    if (!g_hist_alerts) g_hist_alerts = (StorageAlertRecord *)calloc(256, sizeof(StorageAlertRecord));
    if (!g_hist_scans)  g_hist_scans  = (StorageSonarScanRecord *)calloc(128, sizeof(StorageSonarScanRecord));
    if (g_hist_devs)   g_hist_dev_n   = storage_load_devices(g_hist_devs, 128);
    if (g_hist_ips)    g_hist_ip_n    = storage_load_ip_history(NULL, g_hist_ips, 256);
    if (g_hist_alerts) g_hist_alert_n = storage_load_alerts(30, g_hist_sev, g_hist_alerts, 256);
    if (g_hist_scans)  g_hist_scan_n  = storage_load_sonar_scans(g_hist_scans, 128);
    g_hist_port_sid = -1;
    g_hist_port_n = 0;
    g_hist_dirty = 0;
    g_hist_last_ts = GetTime();
}

/* ===== Subtab 2: Time-Travel SQLite History & Attack Surface Diff ===== */
static void dos_draw_subtab_history(int x, int y, int w, int h) {
    double now = GetTime();
    if (g_hist_dirty || (now - g_hist_last_ts) >= 5.0)
        dos_hist_reload();

    /* Top control bar */
    Rectangle bar = {(float)x, (float)y, (float)w, 38};
    DrawRectangleRounded(bar, 0.06f, 5, COLOR_PANEL);
    DrawRectangleRoundedLinesEx(bar, 0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    int bx = x + 10, by = y + 8;
    const char *views[3] = { "ATTACK SURFACE DIFFS", "30-DAY ALERT ARCHIVE", "DEVICES & IP HISTORY" };
    Color vcols[3] = { COLOR_ACCENT2, COLOR_RED, COLOR_GREEN };
    for (int i = 0; i < 3; i++) {
        int vw = ui_text_w(views[i], 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)vw, 22},
                           views[i], g_hist_view == i, vcols[i], 1, 7)) {
            if (g_hist_view != i) {
                g_hist_view = i;
                g_hist_scroll = 0.0f;
                g_hist_rscroll = 0.0f;
                g_hist_sel_idx = 0;
            }
        }
        bx += vw + 6;
    }

    if (g_hist_view == 1) {
        static const char *sevs[5] = { "ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW" };
        Color scols[5] = { COLOR_TEXT_SEC, COLOR_RED, COLOR_ORANGE, COLOR_ACCENT2, COLOR_GREEN };
        bx += 6;
        for (int s = 0; s < 5; s++) {
            int sw = ui_text_w(sevs[s], 7) + 12;
            if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)sw, 22},
                               sevs[s], strcmp(g_hist_sev, sevs[s]) == 0, scols[s], 1, 7)) {
                snprintf(g_hist_sev, sizeof(g_hist_sev), "%s", sevs[s]);
                g_hist_dirty = 1;
                g_hist_scroll = 0.0f;
            }
            bx += sw + 4;
        }
    }

    int sw = 200;
    if (bx + sw + 90 < x + w) {
        Rectangle sb = {(float)(x + w - sw - 88), (float)by, (float)sw, 22};
        if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
            g_hist_s_edit = CheckCollisionPointRec(GetMousePosition(), sb);
        GuiTextBox(sb, g_hist_search, (int)sizeof(g_hist_search), g_hist_s_edit);
        ui_placeholder(sb, g_hist_search, g_hist_s_edit, "Filter IP / MAC / sig...", 0);
    }
    if (ui_action_btn((Rectangle){(float)(x + w - 82), (float)by, 74, 22},
                      "RELOAD", COLOR_ACCENT2, 1, 7)) {
        g_hist_dirty = 1;
    }

    int py = y + 46, ph = h - 46;
    if (ph < 100) ph = 100;

    if (!storage_is_ready()) {
        Rectangle nr = {(float)x, (float)py, (float)w, (float)ph};
        DrawRectangleRounded(nr, 0.03f, 5, COLOR_PANEL);
        DrawTextC("SQLite storage unavailable (libsqlite3 not loaded).",
                  x + 16, py + 20, 9, COLOR_TEXT_DIM);
        return;
    }

    if (g_hist_view == 0) {
        /* Left: Historical SONAR scans with Attack Surface Diff badges; Right: Ports & Diff breakdown */
        int lw = (int)((float)w * 0.54f);
        int rw = w - lw - 10;
        Rectangle lr = {(float)x, (float)py, (float)lw, (float)ph};
        Rectangle rr = {(float)(x + lw + 10), (float)py, (float)rw, (float)ph};
        DrawRectangleRounded(lr, 0.02f, 5, COLOR_PANEL);
        DrawRectangleRoundedLinesEx(lr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
        DrawRectangleRounded(rr, 0.02f, 5, COLOR_PANEL);
        DrawRectangleRoundedLinesEx(rr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

        char hdr[96];
        snprintf(hdr, sizeof(hdr), "PERSISTED SONAR SCANS (%d) · ATTACK SURFACE DIFF", g_hist_scan_n);
        ui_section_header(x + 10, py + 8, lw - 20, hdr, COLOR_ACCENT2, "SQLite WAL", COLOR_TEXT_DIM);

        int ly = py + 32, lh = ph - 38;
        const int row_h = 46;
        int match_idx[128], mc = 0;
        for (int i = 0; i < g_hist_scan_n && mc < 128; i++) {
            if (g_hist_search[0] &&
                !dos_ci_contains(g_hist_scans[i].target_ip, g_hist_search) &&
                !dos_ci_contains(g_hist_scans[i].os_guess, g_hist_search))
                continue;
            match_idx[mc++] = i;
        }
        if (g_hist_sel_idx >= mc) g_hist_sel_idx = mc > 0 ? mc - 1 : 0;

        float content_h = (float)(mc * row_h + 6);
        float max_sc = content_h - (float)lh;
        if (max_sc < 0.0f) max_sc = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), lr)) {
            float mw = GetMouseWheelMove();
            if (mw != 0.0f) g_hist_scroll -= mw * 38.0f;
        }
        if (g_hist_scroll < 0.0f) g_hist_scroll = 0.0f;
        if (g_hist_scroll > max_sc) g_hist_scroll = max_sc;

        BeginScissorModeScaled(x + 2, ly, lw - 10, lh);
        if (mc == 0) {
            DrawTextC("No persisted SONAR scans yet. Run a scan in SONAR to track attack surface drift.",
                      x + 14, ly + 16, 8, COLOR_TEXT_DIM);
        }
        for (int k = 0; k < mc; k++) {
            const StorageSonarScanRecord *s = &g_hist_scans[match_idx[k]];
            int ry = ly + 2 + k * row_h - (int)g_hist_scroll;
            if (ry + row_h < ly || ry > ly + lh) continue;
            Rectangle item = {(float)(x + 8), (float)ry, (float)(lw - 22), (float)(row_h - 4)};
            int sel = (k == g_hist_sel_idx);
            int hov = CheckCollisionPointRec(GetMousePosition(), item) &&
                      CheckCollisionPointRec(GetMousePosition(), lr);
            DrawRectangleRounded(item, 0.10f, 4,
                                 sel ? ui_alpha(COLOR_ACCENT2, 32) : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE));
            if (sel) DrawRectangle((int)item.x + 1, (int)item.y + 4, 3, (int)item.height - 8, COLOR_ACCENT2);

            char dt[32];
            dos_fmt_dt_ui(s->started_at, dt, sizeof(dt));
            DrawTextBold(s->target_ip, (int)item.x + 10, (int)item.y + 6, 9, 1.0f, COLOR_TEXT);
            DrawTextC(dt, (int)item.x + 10, (int)item.y + 24, 7, COLOR_TEXT_DIM);
            if (s->os_guess[0])
                ui_clip_text((int)item.x + 124, (int)item.y + 24, 7, COLOR_TEXT_SEC, 180, s->os_guess);

            int px = (int)(item.x + item.width) - 8;
            char pbuf[48];
            if (s->diff.prev_scan_exists) {
                if (s->diff.new_open_ports > 0) {
                    snprintf(pbuf, sizeof(pbuf), "+%d PORT", s->diff.new_open_ports);
                    int pw = ui_text_w(pbuf, 7) + 12;
                    px -= pw;
                    ui_pill_badge(px, (int)item.y + 6, pbuf, 7, COLOR_RED);
                    px -= 5;
                }
                if (s->diff.closed_ports > 0) {
                    snprintf(pbuf, sizeof(pbuf), "-%d CLOSED", s->diff.closed_ports);
                    int pw = ui_text_w(pbuf, 7) + 12;
                    px -= pw;
                    ui_pill_badge(px, (int)item.y + 6, pbuf, 7, COLOR_GREEN);
                    px -= 5;
                }
                if (s->diff.new_cves != 0) {
                    snprintf(pbuf, sizeof(pbuf), "%+d CVE", s->diff.new_cves);
                    int pw = ui_text_w(pbuf, 7) + 12;
                    px -= pw;
                    ui_pill_badge(px, (int)item.y + 6, pbuf, 7, s->diff.new_cves > 0 ? COLOR_ORANGE : COLOR_GREEN);
                    px -= 5;
                }
                if (s->diff.new_open_ports == 0 && s->diff.closed_ports == 0 && s->diff.new_cves == 0) {
                    int pw = ui_text_w("NO DRIFT", 7) + 12;
                    px -= pw;
                    ui_pill_badge(px, (int)item.y + 6, "NO DRIFT", 7, COLOR_TEXT_DIM);
                    px -= 5;
                }
            } else {
                int pw = ui_text_w("BASELINE", 7) + 12;
                px -= pw;
                ui_pill_badge(px, (int)item.y + 6, "BASELINE", 7, COLOR_ACCENT2);
                px -= 5;
            }
            snprintf(pbuf, sizeof(pbuf), "%d open · %d CVE", s->open_ports, s->vuln_count);
            int sw2 = ui_text_w(pbuf, 7);
            DrawTextC(pbuf, (int)(item.x + item.width) - sw2 - 10, (int)item.y + 24, 7, COLOR_TEXT_SEC);

            if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                g_hist_sel_idx = k;
                g_hist_rscroll = 0.0f;
            }
        }
        EndScissorMode();
        if (max_sc > 0.0f)
            draw_custom_scrollbar((float)(x + lw - 6), (float)ly, 5.0f, (float)lh, content_h, &g_hist_scroll);

        /* Right pane: Selected scan port list & diff details */
        int rx = x + lw + 20, ry0 = py + 8;
        if (mc > 0 && g_hist_sel_idx < mc) {
            const StorageSonarScanRecord *sel_s = &g_hist_scans[match_idx[g_hist_sel_idx]];
            if (g_hist_port_sid != sel_s->scan_id) {
                g_hist_port_n = storage_load_sonar_ports(sel_s->scan_id, g_hist_ports, 64);
                g_hist_port_sid = sel_s->scan_id;
            }
            char rhdr[96];
            snprintf(rhdr, sizeof(rhdr), "SCAN #%lld · %s", sel_s->scan_id, sel_s->target_ip);
            ui_section_header(rx, ry0, rw - 20, rhdr, COLOR_ACCENT2,
                              sel_s->os_guess[0] ? sel_s->os_guess : "OS unknown", COLOR_TEXT_DIM);
            int cur_y = ry0 + 26;

            if (sel_s->diff.prev_scan_exists) {
                char dsum[256] = "Diff vs previous scan: ";
                size_t off = strlen(dsum);
                if (sel_s->diff.new_ports_n > 0) {
                    off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "New open [");
                    for (int p = 0; p < sel_s->diff.new_ports_n && off + 10 < sizeof(dsum); p++)
                        off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "%s%d", p ? "," : "", sel_s->diff.new_ports_list[p]);
                    off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "]  ");
                }
                if (sel_s->diff.closed_ports_n > 0) {
                    off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "Closed [");
                    for (int p = 0; p < sel_s->diff.closed_ports_n && off + 10 < sizeof(dsum); p++)
                        off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "%s%d", p ? "," : "", sel_s->diff.closed_ports_list[p]);
                    off += (size_t)snprintf(dsum + off, sizeof(dsum) - off, "]  ");
                }
                if (sel_s->diff.new_ports_n == 0 && sel_s->diff.closed_ports_n == 0 && sel_s->diff.new_cves == 0)
                    snprintf(dsum + off, sizeof(dsum) - off, "No port or CVE changes detected.");
                Rectangle db = {(float)rx, (float)cur_y, (float)(rw - 20), 26};
                DrawRectangleRounded(db, 0.14f, 4, COLOR_SURFACE2);
                ui_clip_text(rx + 8, cur_y + 7, 7,
                             sel_s->diff.new_open_ports > 0 ? COLOR_RED : COLOR_GREEN,
                             rw - 36, dsum);
                cur_y += 32;
            }

            DrawTextC("PORT", rx + 6, cur_y, 7, COLOR_TEXT_DIM);
            DrawTextC("SERVICE", rx + 70, cur_y, 7, COLOR_TEXT_DIM);
            DrawTextC("PRODUCT / VERSION", rx + 150, cur_y, 7, COLOR_TEXT_DIM);
            DrawTextC("CVEs", rx + rw - 64, cur_y, 7, COLOR_TEXT_DIM);
            cur_y += 16;

            int plh = (py + ph) - cur_y - 8;
            if (plh < 40) plh = 40;
            float p_content = (float)(g_hist_port_n * 22 + 4);
            float p_max_sc = p_content - (float)plh;
            if (p_max_sc < 0.0f) p_max_sc = 0.0f;
            if (CheckCollisionPointRec(GetMousePosition(), rr) && p_max_sc > 0.0f) {
                float mw = GetMouseWheelMove();
                if (mw != 0.0f) g_hist_rscroll -= mw * 36.0f;
            }
            if (g_hist_rscroll < 0.0f) g_hist_rscroll = 0.0f;
            if (g_hist_rscroll > p_max_sc) g_hist_rscroll = p_max_sc;

            BeginScissorModeScaled(rx, cur_y, rw - (p_max_sc > 0.0f ? 26 : 20), plh);
            for (int p = 0; p < g_hist_port_n; p++) {
                int pyrow = cur_y + p * 22 - (int)g_hist_rscroll;
                if (pyrow + 22 < cur_y || pyrow > cur_y + plh) continue;
                const StoragePortEntry *pe = &g_hist_ports[p];
                int is_new = 0;
                for (int np = 0; np < sel_s->diff.new_ports_n; np++)
                    if (sel_s->diff.new_ports_list[np] == pe->port) { is_new = 1; break; }
                char pstr[24], pv[128], cstr[16];
                snprintf(pstr, sizeof(pstr), "%d/%s", pe->port, pe->proto[0] ? pe->proto : "tcp");
                snprintf(pv, sizeof(pv), "%s %s", pe->product, pe->version);
                snprintf(cstr, sizeof(cstr), "%d", pe->cve_count);
                DrawTextMono(pstr, rx + 6, pyrow + 3, 7, is_new ? COLOR_RED : COLOR_ACCENT2);
                ui_clip_text(rx + 70, pyrow + 3, 7, COLOR_TEXT, 76, pe->service[0] ? pe->service : "-");
                ui_clip_text(rx + 150, pyrow + 3, 7, COLOR_TEXT_SEC, rw - 226, pv);
                DrawTextMono(cstr, rx + rw - 64, pyrow + 3, 7, pe->cve_count > 0 ? COLOR_ORANGE : COLOR_TEXT_DIM);
            }
            EndScissorMode();
            if (p_max_sc > 0.0f)
                draw_custom_scrollbar((float)(x + lw + 10 + rw - 8), (float)cur_y,
                                      5.0f, (float)plh, p_content, &g_hist_rscroll);
        } else {
            ui_section_header(rx, ry0, rw - 20, "SCAN DETAILS", COLOR_ACCENT2, "", COLOR_TEXT_DIM);
            DrawTextC("Select a historical scan on the left.", rx, ry0 + 34, 8, COLOR_TEXT_DIM);
        }
    } else if (g_hist_view == 1) {
        /* 30-Day Persisted WARDEN Alert Archive */
        Rectangle ar = {(float)x, (float)py, (float)w, (float)ph};
        DrawRectangleRounded(ar, 0.02f, 5, COLOR_PANEL);
        DrawRectangleRoundedLinesEx(ar, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

        int match_idx[256], mc = 0;
        for (int i = 0; i < g_hist_alert_n && mc < 256; i++) {
            const StorageAlertRecord *a = &g_hist_alerts[i];
            if (g_hist_search[0] &&
                !dos_ci_contains(a->sig_name, g_hist_search) &&
                !dos_ci_contains(a->src_ip, g_hist_search) &&
                !dos_ci_contains(a->dst_ip, g_hist_search) &&
                !dos_ci_contains(a->description, g_hist_search))
                continue;
            match_idx[mc++] = i;
        }

        char hdr[96];
        snprintf(hdr, sizeof(hdr), "30-DAY WARDEN ALERT ARCHIVE (%d stored alerts)", mc);
        ui_section_header(x + 12, py + 8, w - 24, hdr, COLOR_RED, "Persisted across restarts", COLOR_TEXT_DIM);

        int ly = py + 34, lh = ph - 40;
        const int row_h = 34;
        float content_h = (float)(mc * row_h + 6);
        float max_sc = content_h - (float)lh;
        if (max_sc < 0.0f) max_sc = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), ar)) {
            float mw = GetMouseWheelMove();
            if (mw != 0.0f) g_hist_scroll -= mw * 40.0f;
        }
        if (g_hist_scroll < 0.0f) g_hist_scroll = 0.0f;
        if (g_hist_scroll > max_sc) g_hist_scroll = max_sc;

        BeginScissorModeScaled(x + 2, ly, w - 12, lh);
        if (mc == 0) {
            DrawTextC("No archived WARDEN alerts match the current filter.", x + 14, ly + 16, 8, COLOR_TEXT_DIM);
        }
        for (int k = 0; k < mc; k++) {
            const StorageAlertRecord *a = &g_hist_alerts[match_idx[k]];
            int ry = ly + 2 + k * row_h - (int)g_hist_scroll;
            if (ry + row_h < ly || ry > ly + lh) continue;
            Rectangle item = {(float)(x + 8), (float)ry, (float)(w - 22), (float)(row_h - 3)};
            DrawRectangleRounded(item, 0.08f, 4, (k & 1) ? COLOR_SURFACE : COLOR_SURFACE2);
            int sev_i = (strcmp(a->severity, "CRITICAL") == 0) ? 4 :
                        (strcmp(a->severity, "HIGH") == 0) ? 3 :
                        (strcmp(a->severity, "MEDIUM") == 0) ? 2 : 1;
            Color sc = dos_sev_color(sev_i);
            char dt[32], flow[96];
            dos_fmt_dt_ui(a->ts, dt, sizeof(dt));
            snprintf(flow, sizeof(flow), "%s -> %s:%d", a->src_ip, a->dst_ip, a->dst_port);

            int cx0 = (int)item.x + 8;
            cx0 += ui_pill_badge(cx0, (int)item.y + 7, a->severity, 7, sc) + 8;
            DrawTextMono(dt, cx0, (int)item.y + 9, 7, COLOR_TEXT_DIM);
            cx0 += 116;
            ui_clip_text(cx0, (int)item.y + 9, 8, COLOR_TEXT, 230, a->sig_name);
            cx0 += 238;
            ui_clip_text(cx0, (int)item.y + 9, 7, COLOR_ACCENT2, 220, flow);
            cx0 += 226;
            int rem = (int)(item.x + item.width) - cx0 - 8;
            if (rem > 40)
                ui_clip_text(cx0, (int)item.y + 9, 7, COLOR_TEXT_SEC, rem, a->description);
        }
        EndScissorMode();
        if (max_sc > 0.0f)
            draw_custom_scrollbar((float)(x + w - 8), (float)ly, 5.0f, (float)lh, content_h, &g_hist_scroll);
    } else {
        /* Persisted Device Inventory + IP Change History */
        int lw = (int)((float)w * 0.56f);
        int rw = w - lw - 10;
        Rectangle lr = {(float)x, (float)py, (float)lw, (float)ph};
        Rectangle rr = {(float)(x + lw + 10), (float)py, (float)rw, (float)ph};
        DrawRectangleRounded(lr, 0.02f, 5, COLOR_PANEL);
        DrawRectangleRoundedLinesEx(lr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
        DrawRectangleRounded(rr, 0.02f, 5, COLOR_PANEL);
        DrawRectangleRoundedLinesEx(rr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

        int match_idx[128], mc = 0;
        for (int i = 0; i < g_hist_dev_n && mc < 128; i++) {
            const StorageDeviceRecord *d = &g_hist_devs[i];
            if (g_hist_search[0] &&
                !dos_ci_contains(d->last_ip, g_hist_search) &&
                !dos_ci_contains(d->mac, g_hist_search) &&
                !dos_ci_contains(d->hostname, g_hist_search) &&
                !dos_ci_contains(d->vendor, g_hist_search))
                continue;
            match_idx[mc++] = i;
        }
        if (g_hist_sel_idx >= mc) g_hist_sel_idx = mc > 0 ? mc - 1 : 0;

        char hdr[96];
        snprintf(hdr, sizeof(hdr), "PERSISTED DEVICE INVENTORY (%d MACs)", mc);
        ui_section_header(x + 10, py + 8, lw - 20, hdr, COLOR_GREEN, "First/Last Seen", COLOR_TEXT_DIM);

        int ly = py + 32, lh = ph - 38;
        const int row_h = 46;
        float content_h = (float)(mc * row_h + 6);
        float max_sc = content_h - (float)lh;
        if (max_sc < 0.0f) max_sc = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), lr)) {
            float mw = GetMouseWheelMove();
            if (mw != 0.0f) g_hist_scroll -= mw * 38.0f;
        }
        if (g_hist_scroll < 0.0f) g_hist_scroll = 0.0f;
        if (g_hist_scroll > max_sc) g_hist_scroll = max_sc;

        BeginScissorModeScaled(x + 2, ly, lw - 10, lh);
        if (mc == 0) {
            DrawTextC("No persisted devices recorded in SQLite yet.", x + 14, ly + 16, 8, COLOR_TEXT_DIM);
        }
        for (int k = 0; k < mc; k++) {
            const StorageDeviceRecord *d = &g_hist_devs[match_idx[k]];
            int ry = ly + 2 + k * row_h - (int)g_hist_scroll;
            if (ry + row_h < ly || ry > ly + lh) continue;
            Rectangle item = {(float)(x + 8), (float)ry, (float)(lw - 22), (float)(row_h - 4)};
            int sel = (k == g_hist_sel_idx);
            int hov = CheckCollisionPointRec(GetMousePosition(), item) &&
                      CheckCollisionPointRec(GetMousePosition(), lr);
            DrawRectangleRounded(item, 0.10f, 4,
                                 sel ? ui_alpha(COLOR_GREEN, 32) : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE));
            if (sel) DrawRectangle((int)item.x + 1, (int)item.y + 4, 3, (int)item.height - 8, COLOR_GREEN);

            char fs[32], ls[32], sub[140], ipb[24];
            dos_fmt_dt_ui(d->first_seen, fs, sizeof(fs));
            dos_fmt_dt_ui(d->last_seen, ls, sizeof(ls));
            snprintf(sub, sizeof(sub), "%s · %s · First: %s", d->mac, d->vendor[0] ? d->vendor : "-", fs);
            DrawTextBold(d->last_ip, (int)item.x + 10, (int)item.y + 6, 9, 1.0f, COLOR_TEXT);
            if (d->hostname[0])
                ui_clip_text((int)item.x + 126, (int)item.y + 7, 8, COLOR_TEXT_SEC, 180, d->hostname);
            ui_clip_text((int)item.x + 10, (int)item.y + 24, 7, COLOR_TEXT_DIM, (int)item.width - 130, sub);

            if (d->ip_change_count > 1) {
                snprintf(ipb, sizeof(ipb), "%d IPs", d->ip_change_count);
                int pw = ui_text_w(ipb, 7) + 12;
                ui_pill_badge((int)(item.x + item.width) - pw - 8, (int)item.y + 6, ipb, 7, COLOR_AMBER);
            }
            int lsw = ui_text_w(ls, 7);
            DrawTextC(ls, (int)(item.x + item.width) - lsw - 8, (int)item.y + 24, 7, COLOR_TEXT_DIM);

            if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                g_hist_sel_idx = k;
                g_hist_rscroll = 0.0f;
            }
        }
        EndScissorMode();
        if (max_sc > 0.0f)
            draw_custom_scrollbar((float)(x + lw - 6), (float)ly, 5.0f, (float)lh, content_h, &g_hist_scroll);

        /* Right pane: IP Change History (for selected MAC or all) */
        int rx = x + lw + 20, ry0 = py + 8;
        const char *sel_mac = (mc > 0 && g_hist_sel_idx < mc) ? g_hist_devs[match_idx[g_hist_sel_idx]].mac : NULL;
        char rhdr[96];
        snprintf(rhdr, sizeof(rhdr), "IP CHANGE HISTORY%s%s", sel_mac ? " · " : "", sel_mac ? sel_mac : "");
        ui_section_header(rx, ry0, rw - 20, rhdr, COLOR_AMBER, "DHCP / ARP Lease Log", COLOR_TEXT_DIM);

        int rly = py + 34, rlh = ph - 40;
        int ip_match_n = 0;
        for (int i = 0; i < g_hist_ip_n; i++) {
            if (sel_mac && sel_mac[0] && strcasecmp(g_hist_ips[i].mac, sel_mac) != 0) continue;
            ip_match_n++;
        }
        float ip_content = (float)(ip_match_n * 26 + 4);
        float ip_max_sc = ip_content - (float)rlh;
        if (ip_max_sc < 0.0f) ip_max_sc = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), rr) && ip_max_sc > 0.0f) {
            float mw = GetMouseWheelMove();
            if (mw != 0.0f) g_hist_rscroll -= mw * 36.0f;
        }
        if (g_hist_rscroll < 0.0f) g_hist_rscroll = 0.0f;
        if (g_hist_rscroll > ip_max_sc) g_hist_rscroll = ip_max_sc;

        BeginScissorModeScaled(rx, rly, rw - (ip_max_sc > 0.0f ? 26 : 20), rlh);
        int shown = 0;
        for (int i = 0; i < g_hist_ip_n; i++) {
            const StorageIpHistoryRecord *ih = &g_hist_ips[i];
            if (sel_mac && sel_mac[0] && strcasecmp(ih->mac, sel_mac) != 0) continue;
            int ryrow = rly + shown * 26 - (int)g_hist_rscroll;
            shown++;
            if (ryrow + 26 < rly || ryrow > rly + rlh) continue;
            char dt[32];
            dos_fmt_dt_ui(ih->seen_at, dt, sizeof(dt));
            DrawTextMono(dt, rx + 4, ryrow + 5, 7, COLOR_TEXT_DIM);
            DrawTextMono(ih->ip, rx + 118, ryrow + 5, 8, COLOR_ACCENT2);
            ui_clip_text(rx + 230, ryrow + 5, 7, COLOR_TEXT_SEC, rw - 260,
                         ih->hostname[0] ? ih->hostname : ih->mac);
        }
        if (shown == 0)
            DrawTextC("No IP change history entries recorded for this MAC.", rx + 4, rly + 12, 8, COLOR_TEXT_DIM);
        EndScissorMode();
        if (ip_max_sc > 0.0f)
            draw_custom_scrollbar((float)(x + lw + 10 + rw - 8), (float)rly,
                                  5.0f, (float)rlh, ip_content, &g_hist_rscroll);
    }
}

/* ===== Subtab 3: LIVE 16-CONTROL EVIDENCE-BACKED COMPLIANCE ===== */
static void dos_draw_subtab_compliance(int x, int y, int w, int h, const DossierSnapshot *snap) {
    DossierComplianceRow rows[20];
    int n = dossier_build_compliance(snap, rows, 20);
    int n_pass = 0, n_warn = 0, n_fail = 0;
    for (int i = 0; i < n; i++) {
        if (strcmp(rows[i].status, "PASS") == 0) n_pass++;
        else if (strcmp(rows[i].status, "WARN") == 0) n_warn++;
        else n_fail++;
    }
    int score = n > 0 ? ((n_pass * 100 + n_warn * 50) / n) : 0;

    /* Top KPI Strip (58px so sub-text never clips border) */
    int kpi_h = 58;
    int kw = (w - 24) / 4;
    draw_stat_card((Rectangle){(float)x, (float)y, (float)kw, (float)kpi_h},
                   "COMPLIANCE SCORE", TextFormat("%d%%", score),
                   score >= 80 ? COLOR_GREEN : (score >= 55 ? COLOR_AMBER : COLOR_RED),
                   "CIS v8 · ISO 27001 · NIS2 · KVKK");
    draw_stat_card((Rectangle){(float)(x + (kw + 8) * 1), (float)y, (float)kw, (float)kpi_h},
                   "CONTROLS PASS", TextFormat("%d / %d", n_pass, n), COLOR_GREEN, "Verified by live evidence");
    draw_stat_card((Rectangle){(float)(x + (kw + 8) * 2), (float)y, (float)kw, (float)kpi_h},
                   "WARNINGS", TextFormat("%d", n_warn), COLOR_AMBER, "Action recommended");
    draw_stat_card((Rectangle){(float)(x + (kw + 8) * 3), (float)y, (float)(w - (kw + 8) * 3), (float)kpi_h},
                   "FAILURES", TextFormat("%d", n_fail), n_fail > 0 ? COLOR_RED : COLOR_GREEN,
                   n_fail > 0 ? "Immediate remediation needed" : "No critical failures");

    int py = y + kpi_h + 10;
    int ph = (y + h) - py;
    if (ph < 100) return;
    Rectangle pr = {(float)x, (float)py, (float)w, (float)ph};
    DrawRoundedPanel(pr, COLOR_PANEL, COLOR_BORDER);

    /* Filter chips + Quick Export */
    int fx = x + 12, fy = py + 10;
    static const char *flbls[4] = {"ALL (16)", "FAIL", "WARN", "PASS"};
    Color fcols[4] = {COLOR_ACCENT2, COLOR_RED, COLOR_AMBER, COLOR_GREEN};
    for (int i = 0; i < 4; i++) {
        int fw = ui_text_w(flbls[i], 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)fx, (float)fy, (float)fw, 22.0f},
                           flbls[i], g_comp_filter == i, fcols[i], 1, 7)) {
            g_comp_filter = i;
            g_comp_scroll = 0.0f;
        }
        fx += fw + 5;
    }
    if (ui_action_btn((Rectangle){(float)(x + w - 216), (float)fy, 98.0f, 22.0f},
                      "EXPORT SARIF", COLOR_ACCENT2, 1, 7)) {
        dos_do_export(DOSSIER_FMT_SARIF, DOSSIER_SCOPE_NETWORK, "");
    }
    if (ui_action_btn((Rectangle){(float)(x + w - 112), (float)fy, 100.0f, 22.0f},
                      "EXPORT HTML", COLOR_GREEN, 1, 7)) {
        dos_do_export(DOSSIER_FMT_HTML, DOSSIER_SCOPE_NETWORK, "");
    }

    int c_st  = x + 16;
    int c_dom = x + 76;
    int dom_w = (w - 100) * 24 / 100;
    if (dom_w < 150) dom_w = 150;
    int c_fw  = c_dom + dom_w + 10;
    int fw_w  = (w - 100) * 18 / 100;
    if (fw_w < 120) fw_w = 120;
    int c_ev  = c_fw + fw_w + 10;
    int ev_w  = (x + w - 22) - c_ev;

    int hy = fy + 28;
    DrawTextC("STATUS", c_st, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("SECURITY CHECK", c_dom, hy, 7, COLOR_ACCENT2);
    DrawTextC("STANDARD", c_fw, hy, 7, COLOR_TEXT_DIM);
    if (ev_w > 60) DrawTextC("FINDING & RECOMMENDED FIX", c_ev, hy, 7, COLOR_TEXT_DIM);
    DrawRectangle(x + 8, hy + 14, w - 16, 1, ui_alpha(COLOR_BORDER, 90));

    int ly = hy + 18, lh = (py + ph - 10) - ly;
    if (lh < 40) return;
    int vis[20], vn = 0;
    for (int i = 0; i < n; i++) {
        if (g_comp_filter == 1 && strcmp(rows[i].status, "FAIL") != 0) continue;
        if (g_comp_filter == 2 && strcmp(rows[i].status, "WARN") != 0) continue;
        if (g_comp_filter == 3 && strcmp(rows[i].status, "PASS") != 0) continue;
        vis[vn++] = i;
    }

    const int row_h = 46;
    float content_h = (float)(vn * row_h + 6);
    float max_sc = content_h - (float)lh;
    if (max_sc < 0.0f) max_sc = 0.0f;
    Rectangle lr = {(float)x, (float)ly, (float)w, (float)lh};
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float mw = GetMouseWheelMove();
        if (mw != 0.0f) g_comp_scroll -= mw * 36.0f;
    }
    if (g_comp_scroll < 0.0f) g_comp_scroll = 0.0f;
    if (g_comp_scroll > max_sc) g_comp_scroll = max_sc;

    BeginScissorModeScaled(x + 6, ly, w - 16, lh);
    for (int k = 0; k < vn; k++) {
        const DossierComplianceRow *r = &rows[vis[k]];
        int y0 = ly + 2 + k * row_h - (int)g_comp_scroll;
        if (y0 + row_h < ly || y0 > ly + lh) continue;
        Color sc = (strcmp(r->status, "FAIL") == 0) ? COLOR_RED
                 : (strcmp(r->status, "WARN") == 0 ? COLOR_AMBER : COLOR_GREEN);
        Rectangle item = {(float)(x + 8), (float)y0, (float)(w - 22), (float)(row_h - 4)};
        DrawRectangleRounded(item, 0.08f, 4, (k & 1) ? COLOR_SURFACE2 : COLOR_SURFACE);
        DrawRectangle((int)item.x + 1, (int)item.y + 5, 3, (int)item.height - 10, sc);

        ui_pill_badge(c_st, y0 + 11, r->status, 7, sc);
        ui_clip_text(c_dom, y0 + 7, 8, COLOR_TEXT, dom_w, r->domain);
        ui_clip_text(c_dom, y0 + 23, 7, COLOR_TEXT_DIM, dom_w, r->nis2_kvkk);

        char fw_s[64];
        snprintf(fw_s, sizeof(fw_s), "%s · %s", r->cis_v8, r->iso_27001);
        ui_clip_text(c_fw, y0 + 13, 7, COLOR_ACCENT2, fw_w, fw_s);

        if (ev_w > 60) {
            ui_clip_text(c_ev, y0 + 7, 7, COLOR_TEXT_SEC, ev_w, r->evidence);
            ui_clip_text(c_ev, y0 + 23, 7, COLOR_TEXT_DIM, ev_w, r->remediation);
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
        draw_custom_scrollbar((float)(x + w - 10), (float)ly, 5.0f, (float)lh, content_h, &g_comp_scroll);
}

/* ===== Main DOSSIER Tab ===== */
void draw_panel_dossier(int W, int H) {
    if (!g_dos_snap) {
        g_dos_snap = dossier_alloc_snapshot();
        g_dos_force_refresh = 1;
    }
    if (!g_dos_snap) return;

    double now = GetTime();
    if (g_dos_force_refresh || (now - g_dos_last_refresh) >= 2.0) {
        dossier_build_snapshot(&g_scan, g_mon_ips, g_mon_count,
                               g_capture_all, g_capture_active_ip, g_dos_snap);
        g_dos_last_refresh  = now;
        g_dos_force_refresh = 0;
    }

    const int pad = UI_SPACE_4;
    int sub_y = GUI_HEADER_H;

    static const char *st_labels[5] = { "Devices", "Timeline", "History", "Security Checks", "Export Report" };
    Color st_cols[5] = { COLOR_ACCENT, COLOR_ACCENT2, COLOR_AMBER, COLOR_OK, COLOR_SOFT_ORANGE };
    int hit = subtab_bar(W, 16, sub_y, st_labels, st_cols, 5, g_dos_subtab);
    if (hit >= 0) {
        if (hit != g_dos_subtab) {
            g_dos_subtab = hit;
            g_dos_search_edit = false;
            g_tl_search_edit  = false;
            g_hist_s_edit     = false;
            g_dos_note_edit   = 0;
            g_exp_edit_box    = 0;
            if (g_dos_subtab == 2) g_hist_dirty = 1;
        }
    }

    int ref_w = ui_text_w("Refresh", 7) + 18;
    Rectangle ref_btn = {(float)(W - pad - ref_w), (float)(sub_y + 7), (float)ref_w, 22};
    if (ui_action_btn(ref_btn, "Refresh", COLOR_TEXT_SEC, 1, 7)) {
        g_dos_force_refresh = 1;
        dos_ui_msg(0, "DOSSIER snapshot refreshed from all engines.");
    }

    char post_txt[48];
    snprintf(post_txt, sizeof(post_txt), "Grade: %s · Avg Risk %d/100",
             g_dos_snap->posture_letter, g_dos_snap->risk_avg);
    int pw_txt = ui_text_w(post_txt, 7) + 16;
    if ((int)ref_btn.x - pw_txt - 12 > (W / 2) + 120) {
        ui_pill_badge((int)ref_btn.x - pw_txt - 8, sub_y + 9, post_txt, 7,
                      dos_posture_color(g_dos_snap->posture_letter));
    }

    int body_y = sub_y + GUI_SUBBAR_H + 8;
    if (g_dos_notice[0] && (now - g_dos_notice_ts) < 4.5) {
        Color nc = g_dos_notice_err ? COLOR_RED : COLOR_GREEN;
        Rectangle nr = {(float)pad, (float)body_y, (float)(W - pad * 2), 24};
        DrawRectangleRounded(nr, 0.2f, 5, ui_alpha(nc, 28));
        DrawRectangleRoundedLinesEx(nr, 0.2f, 5, 1.0f, ui_alpha(nc, 165));
        DrawCircle(pad + 10, body_y + 12, 3.0f, nc);
        ui_clip_text(pad + 18, body_y + 7, 8, COLOR_TEXT, W - pad * 2 - 28, g_dos_notice);
        body_y += 30;
    }

    int body_h = H - body_y - pad;
    if (body_h < 140) body_h = 140;

    if (g_dos_subtab == 0) {
        dos_draw_subtab_profile(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    } else if (g_dos_subtab == 1) {
        dos_draw_subtab_timeline(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    } else if (g_dos_subtab == 2) {
        dos_draw_subtab_history(pad, body_y, W - pad * 2, body_h);
    } else if (g_dos_subtab == 3) {
        dos_draw_subtab_compliance(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    } else {
        dos_draw_subtab_studio(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    }
}
