/*
 * gui_aegis.c — AEGIS Autonomous Defense & Playbook Engine (Mini SOAR)
 *
 * 3 streamlined subtabs faithful to Ashwire's tactical dark UI:
 *  - RULES    : Scannable IF -> THEN rule cards + 3-step Rule Builder (Basic/Advanced)
 *  - ACTIVITY : Pending approval queue + revertible intervention timeline
 *  - SAFELIST : Immutable system guards (Gateway/Local) + trusted hosts + baseline MACs
 */
#include "gui_internal.h"

/* ===== Module State ===== */
static int   g_ag_subtab       = 0; /* 0=RULES, 1=ACTIVITY, 2=SAFELIST */
static float g_ag_scroll_rules = 0.0f;
static float g_ag_scroll_pend  = 0.0f;
static float g_ag_scroll_hist  = 0.0f;
static float g_ag_scroll_safe  = 0.0f;
static float g_ag_scroll_base  = 0.0f;
static int   g_ag_hist_filter  = 0; /* 0=ALL, 1=ACTIVE, 2=SIMULATED, 3=REVERTED, 4=PROTECTED */

/* Status banner */
static char   g_ag_notice[160] = "";
static double g_ag_notice_ts   = -10.0;

/* Guided full-pane rule builder state */
static int       g_ed_open            = 0;
static AegisRule g_ed_rule;
static int       g_ed_edit_box        = 0; /* 0=none, 1=name, 2=pattern, 3=target_ip, 4=act_dom, 5=rl_dn, 6=rl_up, 7=trf */
static float     g_ed_scroll          = 0.0f;
static float     g_ed_content_h       = 420.0f;
static int       g_ed_target_specific = 0;
static int       g_ed_dom_specific    = 0;
static char      g_ed_rl_dn_s[16]     = "1000";
static char      g_ed_rl_up_s[16]     = "500";
static char      g_ed_trf_s[16]       = "2048";

/* Safelist form */
static char g_sf_val[64]  = "";
static char g_sf_note[64] = "";
static int  g_sf_edit     = 0; /* 0=none, 1=val, 2=note */

/* ===== Helpers ===== */
static void ag_ui_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ag_notice, sizeof(g_ag_notice), fmt, ap);
    va_end(ap);
    g_ag_notice_ts = GetTime();
}

static Color ag_mode_color(AegisMode m) {
    switch (m) {
    case AEGIS_MODE_OFF:      return COLOR_TEXT_DIM;
    case AEGIS_MODE_DRYRUN:   return COLOR_SOFT_ORANGE;
    case AEGIS_MODE_APPROVAL: return COLOR_ACCENT2;
    case AEGIS_MODE_AUTO:     return COLOR_GREEN;
    default:                  return COLOR_TEXT_DIM;
    }
}

static Color ag_status_color(AegisEventStatus s) {
    switch (s) {
    case AEGIS_EV_PENDING:      return COLOR_ACCENT2;
    case AEGIS_EV_SIMULATED:    return COLOR_SOFT_ORANGE;
    case AEGIS_EV_ACTIVE:       return COLOR_GREEN;
    case AEGIS_EV_REVERTED:     return COLOR_TEXT_DIM;
    case AEGIS_EV_EXPIRED:      return COLOR_YELLOW;
    case AEGIS_EV_REJECTED:     return COLOR_TEXT_DIM;
    case AEGIS_EV_BLOCKED_SAFE: return COLOR_ACCENT2;
    case AEGIS_EV_FAILED:       return COLOR_RED;
    default:                    return COLOR_TEXT_SEC;
    }
}

static const char *ag_sev_label(int sev) {
    if (sev >= 4) return "CRITICAL";
    if (sev == 3) return "HIGH+";
    if (sev == 2) return "MEDIUM+";
    return "LOW+";
}

static void ag_fmt_ttl(int sec, char *out, size_t sz) {
    if (sec <= 0)        snprintf(out, sz, "Permanent");
    else if (sec < 60)   snprintf(out, sz, "%ds", sec);
    else if (sec < 3600) snprintf(out, sz, "%dm", sec / 60);
    else                 snprintf(out, sz, "%dh", sec / 3600);
}

static void ag_fmt_hms(time_t ts, char *out, size_t sz) {
    struct tm tm_s;
    localtime_r(&ts, &tm_s);
    snprintf(out, sz, "%02d:%02d:%02d", tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
}

static void ag_fmt_trigger_summary(const AegisRule *r, char *out, size_t sz) {
    switch (r->trigger) {
    case AEGIS_TRG_IDS_ALERT:
        snprintf(out, sz, "WARDEN · %s · Conf >= %d%%%s%s",
                 ag_sev_label(r->min_sev), r->min_conf,
                 r->pattern[0] ? " · " : "", r->pattern);
        break;
    case AEGIS_TRG_NEW_DEVICE:
        snprintf(out, sz, "New MAC joins LAN%s%s",
                 r->pattern[0] ? " · " : "", r->pattern);
        break;
    case AEGIS_TRG_DOMAIN:
        snprintf(out, sz, "Domain / SNI matches %s",
                 r->pattern[0] ? r->pattern : "(any)");
        break;
    case AEGIS_TRG_SONAR_CVE:
        snprintf(out, sz, "SONAR · CVSS >= %.1f%s%s",
                 r->threshold_val,
                 r->pattern[0] ? " or Ports: " : "", r->pattern);
        break;
    case AEGIS_TRG_TRAFFIC_SPIKE:
        snprintf(out, sz, "Traffic >= %.0f KB/s (%.1f MB/s)",
                 r->threshold_val, r->threshold_val / 1024.0f);
        break;
    default:
        snprintf(out, sz, "-");
        break;
    }
}

static void ag_draw_action_pills(int x, int y, int max_x, unsigned acts,
                                 int dn_kbps, int up_kbps, const char *dom) {
    int cx = x;
    struct { unsigned bit; const char *lbl; Color col; } items[] = {
        { AEGIS_ACT_ARP_BLOCK,   "Isolate Device", COLOR_RED },
        { AEGIS_ACT_RATE_LIMIT,  NULL,             COLOR_ACCENT2 },
        { AEGIS_ACT_ARBITER_BLK, NULL,             COLOR_ACCENT },
        { AEGIS_ACT_WATCHLIST,   "Watch",          COLOR_OK },
        { AEGIS_ACT_SONAR_SCAN,  "Port Scan",      COLOR_SOFT_ORANGE },
        { AEGIS_ACT_PCAP_REC,    "Save Packets",   COLOR_YELLOW },
        { AEGIS_ACT_WEBHOOK,     "Webhook",        COLOR_AMBER },
        { AEGIS_ACT_NOTIFY,      "Notify",         COLOR_TEXT_SEC },
    };
    char rl_buf[40], dm_buf[56];
    for (int i = 0; i < (int)(sizeof(items) / sizeof(items[0])); i++) {
        if (!(acts & items[i].bit)) continue;
        const char *lbl = items[i].lbl;
        if (items[i].bit == AEGIS_ACT_RATE_LIMIT) {
            snprintf(rl_buf, sizeof(rl_buf), "Speed Cap %.1f/%.1fM",
                     (double)(dn_kbps > 0 ? dn_kbps : 1000) / 1000.0,
                     (double)(up_kbps > 0 ? up_kbps : 500) / 1000.0);
            lbl = rl_buf;
        } else if (items[i].bit == AEGIS_ACT_ARBITER_BLK) {
            if (dom && dom[0])
                snprintf(dm_buf, sizeof(dm_buf), "Block %.24s", dom);
            else
                snprintf(dm_buf, sizeof(dm_buf), "Block Domain");
            lbl = dm_buf;
        }
        int pw = ui_text_w(lbl, 7) + 12;
        if (cx + pw > max_x) break;
        cx += ui_pill_badge(cx, y, lbl, 7, items[i].col) + 5;
    }
}

static void ag_ed_sync_buffers_from_rule(void) {
    g_ed_target_specific = (g_ed_rule.target_ip[0] != '\0');
    g_ed_dom_specific    = (g_ed_rule.action_domain[0] != '\0') ||
                           (g_ed_rule.trigger != AEGIS_TRG_DOMAIN);
    snprintf(g_ed_rl_dn_s, sizeof(g_ed_rl_dn_s), "%d",
             g_ed_rule.rl_down_kbps > 0 ? g_ed_rule.rl_down_kbps : 1000);
    snprintf(g_ed_rl_up_s, sizeof(g_ed_rl_up_s), "%d",
             g_ed_rule.rl_up_kbps > 0 ? g_ed_rule.rl_up_kbps : 500);
    snprintf(g_ed_trf_s, sizeof(g_ed_trf_s), "%.0f",
             g_ed_rule.threshold_val >= 64.0f ? g_ed_rule.threshold_val : 2048.0f);
    g_ed_scroll = 0.0f;
}

static void ag_ed_start_new(void) {
    memset(&g_ed_rule, 0, sizeof(g_ed_rule));
    g_ed_rule.id            = 0;
    snprintf(g_ed_rule.name, sizeof(g_ed_rule.name), "New Defense Rule");
    g_ed_rule.enabled       = 1;
    g_ed_rule.trigger       = AEGIS_TRG_IDS_ALERT;
    g_ed_rule.min_sev       = 3;
    g_ed_rule.min_conf      = 70;
    g_ed_rule.threshold_val = 8.0f;
    g_ed_rule.actions       = AEGIS_ACT_WATCHLIST | AEGIS_ACT_RATE_LIMIT;
    g_ed_rule.rl_down_kbps  = 1000;
    g_ed_rule.rl_up_kbps    = 500;
    g_ed_rule.ttl_sec       = 300;
    g_ed_rule.cooldown_sec  = 60;
    ag_ed_sync_buffers_from_rule();
    g_ed_open               = 1;
    g_ed_edit_box           = 1;
}

static void ag_ed_open_existing(const AegisRule *r) {
    g_ed_rule = *r;
    ag_ed_sync_buffers_from_rule();
    g_ed_open     = 1;
    g_ed_edit_box = 0;
}

static void ag_fmt_rule_sentence(const AegisRule *r, int target_spec, int dom_spec,
                                 char *line1, size_t s1, char *line2, size_t s2) {
    const char *who = (target_spec && r->target_ip[0]) ? r->target_ip : "any LAN host";
    char who_buf[64];
    if (target_spec && r->target_ip[0])
        snprintf(who_buf, sizeof(who_buf), "host %s", r->target_ip);
    else if (target_spec)
        snprintf(who_buf, sizeof(who_buf), "(select target IP)");
    else
        snprintf(who_buf, sizeof(who_buf), "%s", who);

    switch (r->trigger) {
    case AEGIS_TRG_IDS_ALERT:
        snprintf(line1, s1, "WHEN %s triggers a %s WARDEN alert (conf >= %d%%%s%s)",
                 who_buf, ag_sev_label(r->min_sev), r->min_conf,
                 r->pattern[0] ? ", sig: " : "", r->pattern);
        break;
    case AEGIS_TRG_NEW_DEVICE:
        snprintf(line1, s1, "WHEN a new unknown MAC joins the LAN (%s%s%s)",
                 who_buf, r->pattern[0] ? ", filter: " : "", r->pattern);
        break;
    case AEGIS_TRG_DOMAIN:
        snprintf(line1, s1, "WHEN %s visits domain matching %s",
                 who_buf, r->pattern[0] ? r->pattern : "(enter pattern)");
        break;
    case AEGIS_TRG_SONAR_CVE:
        if (r->threshold_val > 0.1f && r->pattern[0])
            snprintf(line1, s1, "WHEN %s has SONAR CVSS >= %.1f or open ports [%s]",
                     who_buf, r->threshold_val, r->pattern);
        else if (r->threshold_val > 0.1f)
            snprintf(line1, s1, "WHEN %s has SONAR vulnerability with CVSS >= %.1f",
                     who_buf, r->threshold_val);
        else
            snprintf(line1, s1, "WHEN %s exposes risky open ports [%s]",
                     who_buf, r->pattern[0] ? r->pattern : "(enter ports)");
        break;
    case AEGIS_TRG_TRAFFIC_SPIKE:
        snprintf(line1, s1, "WHEN %s exceeds %.0f KB/s (%.1f MB/s) live traffic",
                 who_buf, r->threshold_val, r->threshold_val / 1024.0f);
        break;
    default:
        snprintf(line1, s1, "WHEN rule triggers on %s", who_buf);
        break;
    }

    char acts[192] = "";
    size_t al = 0;
    #define AG_ADD_ACT(fmt, ...) do { \
        if (al < sizeof(acts) - 4) { \
            if (al > 0) al += (size_t)snprintf(acts + al, sizeof(acts) - al, " + "); \
            al += (size_t)snprintf(acts + al, sizeof(acts) - al, fmt, ##__VA_ARGS__); \
        } \
    } while (0)
    if (r->actions & AEGIS_ACT_ARP_BLOCK)   AG_ADD_ACT("ARP Cut");
    if (r->actions & AEGIS_ACT_RATE_LIMIT)
        AG_ADD_ACT("Rate Limit %.1f/%.1f Mbps",
                   (double)(r->rl_down_kbps > 0 ? r->rl_down_kbps : 1000) / 1000.0,
                   (double)(r->rl_up_kbps > 0 ? r->rl_up_kbps : 500) / 1000.0);
    if (r->actions & AEGIS_ACT_ARBITER_BLK) {
        if ((r->trigger != AEGIS_TRG_DOMAIN || dom_spec) && r->action_domain[0])
            AG_ADD_ACT("Block %s", r->action_domain);
        else if (r->trigger == AEGIS_TRG_DOMAIN && !dom_spec)
            AG_ADD_ACT("Block matched domain");
        else
            AG_ADD_ACT("Block (set domain!)");
    }
    if (r->actions & AEGIS_ACT_WATCHLIST)   AG_ADD_ACT("Watchlist");
    if (r->actions & AEGIS_ACT_SONAR_SCAN)  AG_ADD_ACT("SONAR Top100");
    if (r->actions & AEGIS_ACT_PCAP_REC)    AG_ADD_ACT("Record PCAP");
    if (r->actions & AEGIS_ACT_WEBHOOK)
        AG_ADD_ACT("Webhook (%s)", r->webhook_fmt[0] ? r->webhook_fmt : "generic");
    if (r->actions & AEGIS_ACT_NOTIFY)      AG_ADD_ACT("Alert");
    #undef AG_ADD_ACT
    if (!acts[0]) snprintf(acts, sizeof(acts), "(select at least one action)");

    char ttl_s[24];
    ag_fmt_ttl(r->ttl_sec, ttl_s, sizeof(ttl_s));
    snprintf(line2, s2, "THEN %s  ->  Duration: %s · Cooldown: %ds",
             acts, ttl_s, r->cooldown_sec);
}

/* ===== Left Backbone Panel ===== */
static void ag_draw_left_backbone(int x, int y, int w, int h,
                                  const AegisStats *st,
                                  const AegisEvent *events, int ev_n) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, COLOR_BORDER_SUBTLE);
    int cx = x + UI_SPACE_4, cy = y + UI_SPACE_3, cw = w - UI_SPACE_4 * 2;

    Color mc = ag_mode_color(st->mode);
    DrawTextBold("AEGIS", cx, cy, 12, 0.4f, COLOR_TEXT);
    {
        const char *mn = aegis_mode_name(st->mode);
        int mw = ui_text_w(mn, 7);
        DrawTextC(mn, cx + cw - mw, cy + 2, 7, mc);
    }
    cy += 18;
    ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw, "Automatic Threat Response");
    cy += 20;

    ui_section_header(cx, cy, cw, "Response Mode", COLOR_ACCENT, "", COLOR_TEXT_DIM);
    cy += 18;

    /* 4 Mode Chips */
    const int bh = 24;
    {
        struct { AegisMode m; const char *lbl; Color col; const char *msg; const char *tip; } modes[4] = {
            { AEGIS_MODE_OFF,      "Off",      COLOR_TEXT_DIM,    "AEGIS paused.",
              "Automatic responses are disabled." },
            { AEGIS_MODE_DRYRUN,   "Simulate", COLOR_SOFT_ORANGE, "Simulate mode: logs matches without modifying traffic.",
              "Test rules safely — logs what would happen without blocking anything." },
            { AEGIS_MODE_APPROVAL, "Ask Me",   COLOR_ACCENT2,     "Ask Me mode: matches wait in Activity for approval.",
              "Recommended: asks for your 1-click approval before taking action." },
            { AEGIS_MODE_AUTO,     "Auto",     COLOR_OK,          "Auto mode active. Safe devices & timers enabled.",
              "Automatically applies and later reverts actions when rules trigger." },
        };
        int mx = cx, my = cy;
        for (int i = 0; i < 4; i++) {
            int mw = ui_text_w(modes[i].lbl, 7) + 20;
            if (mw > cw) mw = cw;
            if (mx > cx && mx + mw > cx + cw) {
                mx = cx;
                my += bh + 6;
            }
            Rectangle mr = {(float)mx, (float)my, (float)mw, (float)bh};
            if (ui_toggle_chip(mr, modes[i].lbl, st->mode == modes[i].m, modes[i].col, 1, 7)) {
                aegis_set_mode(modes[i].m);
                ag_ui_msg("%s", modes[i].msg);
            }
            ui_tooltip(mr, modes[i].tip);
            mx += mw + 6;
        }
        cy = my + bh + 10;
    }

    const char *mdesc =
        (st->mode == AEGIS_MODE_OFF)      ? "Paused — active timers still expire safely."
        : (st->mode == AEGIS_MODE_DRYRUN) ? "Dry-run — logs actions without changing traffic."
        : (st->mode == AEGIS_MODE_APPROVAL) ? "Waits for your 1-click approval before acting."
                                          : "Automatically blocks & restores devices.";
    Rectangle mbox = {(float)cx, (float)cy, (float)cw, 28};
    DrawCardPanel(mbox, COLOR_PANEL, COLOR_BORDER_SUBTLE);
    DrawCircle(cx + 11, cy + 14, 2.7f, mc);
    ui_clip_text(cx + 21, cy + 9, 7, COLOR_TEXT_SEC, cw - 28, mdesc);
    cy += 36;

    /* 2x2 KPI Cards */
    int bw = (cw - 8) / 2;
    const int kh = 58;
    char v1[24], v2[24], v3[24], v4[24], s4[32];
    snprintf(v1, sizeof(v1), "%d / %d", st->enabled_rules, st->rule_count);
    snprintf(v2, sizeof(v2), "%d", st->pending_count);
    snprintf(v3, sizeof(v3), "%d", st->active_count);
    snprintf(v4, sizeof(v4), "%llu", (unsigned long long)st->total_triggers);
    snprintf(s4, sizeof(s4), "%llu applied · %llu undone",
             (unsigned long long)st->total_auto_applied,
             (unsigned long long)st->total_reverted);

    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)bw, (float)kh},
                   "Enabled Rules", v1, COLOR_TEXT, "active playbooks");
    draw_stat_card((Rectangle){(float)(cx + bw + 8), (float)cy, (float)bw, (float)kh},
                   "Pending", v2, st->pending_count > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM,
                   st->pending_count > 0 ? "awaiting approval" : "queue empty");
    cy += kh + 8;
    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)bw, (float)kh},
                   "Active Actions", v3, st->active_count > 0 ? COLOR_RED : COLOR_OK,
                   st->active_count > 0 ? "can be undone" : "none active");
    draw_stat_card((Rectangle){(float)(cx + bw + 8), (float)cy, (float)bw, (float)kh},
                   "Triggers", v4, COLOR_SOFT_ORANGE, s4);
    cy += kh + 14;

    /* Controls */
    ui_section_header(cx, cy, cw, "Quick Controls", COLOR_ACCENT2, "", COLOR_TEXT_DIM);
    cy += 18;

    {
        const char *em_lbl = "Undo All Active Actions";
        int em_w = ui_text_w(em_lbl, 8) + 22;
        if (em_w > cw) em_w = cw;
        if (ui_btn_danger((Rectangle){(float)cx, (float)cy, (float)em_w, 26},
                          em_lbl, st->active_count > 0, 8)) {
            int n = aegis_revert_all_active();
            blocklist_refresh();
            ag_ui_msg("Emergency undo: %d active responses reverted.", n);
        }
        cy += 32;

        char base_lbl[40];
        snprintf(base_lbl, sizeof(base_lbl), "Trust Current Devices (%d)", st->baseline_count);
        int b1w = ui_text_w(base_lbl, 7) + 18;
        int b2w = ui_text_w("Reset Defaults", 7) + 18;
        int bx = cx, by0 = cy;
        if (ui_btn_neutral((Rectangle){(float)bx, (float)by0, (float)b1w, 24},
                           base_lbl, g_scan.device_count > 0, 7)) {
            aegis_refresh_baseline(&g_scan);
            ag_ui_msg("Saved %d LAN devices as known baseline.", g_scan.device_count);
        }
        bx += b1w + 6;
        if (bx + b2w > cx + cw) { bx = cx; by0 += 28; }
        if (ui_btn_neutral((Rectangle){(float)bx, (float)by0, (float)b2w, 24},
                           "Reset Defaults", 1, 7)) {
            aegis_reset_default_rules();
            g_ed_open = 0;
            ag_ui_msg("Restored 6 default playbook rules.");
        }
        cy = by0 + 30;
    }

    if (g_ag_notice[0] && (GetTime() - g_ag_notice_ts) < 5.0) {
        ui_clip_text(cx, cy, 7, COLOR_GREEN, cw, g_ag_notice);
        cy += 16;
    }

    /* Recent Activity Mini-Feed */
    cy += 4;
    ui_section_header(cx, cy, cw, "RECENT ACTIVITY", COLOR_SOFT_ORANGE,
                      ev_n > 0 ? "latest" : "empty", COLOR_TEXT_DIM);
    cy += 18;

    int feed_h = (y + h - 12) - cy;
    if (feed_h >= 48) {
        Rectangle fr = {(float)cx, (float)cy, (float)cw, (float)feed_h};
        DrawRectangleRounded(fr, 0.04f, 5, COLOR_TERMINAL_BG);
        DrawRectangleRoundedLinesEx(fr, 0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));

        if (ev_n == 0) {
            ui_clip_text(cx + 10, cy + 12, 8, COLOR_TEXT_DIM, cw - 20, "No rules triggered yet.");
            ui_clip_text(cx + 10, cy + 28, 7, COLOR_TEXT_DIM, cw - 20, "Click TEST on any rule to simulate.");
        } else {
            BeginScissorModeScaled(cx + 2, cy + 2, cw - 4, feed_h - 4);
            int fy = cy + 6;
            for (int i = 0; i < ev_n && fy + 30 <= cy + feed_h; i++) {
                const AegisEvent *e = &events[i];
                Color sc = ag_status_color(e->status);
                char hms[12];
                ag_fmt_hms(e->created_ts, hms, sizeof(hms));
                DrawCircle(cx + 10, fy + 6, 2.5f, sc);
                DrawTextC(hms, cx + 18, fy + 1, 7, COLOR_TEXT_DIM);
                ui_clip_text(cx + 68, fy + 1, 7, COLOR_TEXT, cw - 74, e->rule_name);
                char sub[128];
                snprintf(sub, sizeof(sub), "%s · %s", e->target_ip, aegis_status_name(e->status));
                ui_clip_text(cx + 18, fy + 15, 7, sc, cw - 24, sub);
                fy += 32;
            }
            EndScissorMode();
        }
    }
}

/* ===== Full-Pane Guided Rule Builder (Scrollable + Pinned Summary & Footer) ===== */
static void ag_draw_full_rule_builder(int rx, int ry, int rw, int rh) {
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    /* 1. Fixed Top Bar */
    int back_w = ui_text_w("< BACK TO RULES", 7) + 20;
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)back_w, 23},
                      "< BACK TO RULES", COLOR_TEXT_SEC, 1, 7)) {
        g_ed_open = 0;
        g_ed_edit_box = 0;
        return;
    }
    const char *title = (g_ed_rule.id > 0) ? "EDIT PLAYBOOK RULE" : "NEW PLAYBOOK RULE";
    DrawTextC(title, cx + back_w + 12, cy + 5, 10, COLOR_TEXT);
    char badge[24];
    if (g_ed_rule.id > 0) snprintf(badge, sizeof(badge), "RULE #%d", g_ed_rule.id);
    else                  snprintf(badge, sizeof(badge), "DRAFT");
    int bw_id = ui_text_w(badge, 7) + 14;
    ui_pill_badge(cx + cw - bw_id, cy + 3, badge, 7, COLOR_ACCENT2);
    cy += 31;
    DrawRectangle(cx, cy, cw, 1, ui_alpha(COLOR_BORDER, 110));
    cy += 8;

    /* Reserve fixed pinned bottom footer (Live Summary box + Save/Cancel) */
    const int footer_h = 92;
    int body_y = cy;
    int body_h = (ry + rh - 10) - footer_h - body_y;
    if (body_h < 80) body_h = 80;

    Rectangle body_rec = {(float)cx, (float)body_y, (float)cw, (float)body_h};
    float max_sc = g_ed_content_h - (float)body_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), body_rec)) {
        float wh = GetMouseWheelMove();
        if (wh != 0.0f) g_ed_scroll -= wh * 34.0f;
    }
    if (g_ed_scroll < 0.0f) g_ed_scroll = 0.0f;
    if (g_ed_scroll > max_sc) g_ed_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 10) : cw;
    BeginScissorModeScaled(cx, body_y, sc_w, body_h);
    int y = body_y + 2 - (int)g_ed_scroll;
    int y_start = y;
    int iw = sc_w - 4; /* card width */

    /* ---- CARD 1: RULE NAME & TARGET SCOPE (WHO) ---- */
    {
        /* Pre-compute card height based on specific host toggle */
        int host_chips_h = 0;
        if (g_ed_target_specific && g_scan.device_count > 0) {
            int qx_sim = cx + 12 + 76;
            int rows_sim = 1;
            int shown = 0;
            for (int d = 0; d < g_scan.device_count && shown < 12; d++) {
                if (!g_scan.devices[d].ip[0] || g_scan.devices[d].is_gateway || g_scan.devices[d].is_local) continue;
                int qw = ui_text_w(g_scan.devices[d].ip, 7) + 16;
                if (qx_sim > cx + 12 + 76 && qx_sim + qw > cx + iw - 12) {
                    qx_sim = cx + 12 + 76;
                    rows_sim++;
                }
                qx_sim += qw + 5;
                shown++;
            }
            if (shown > 0) host_chips_h = rows_sim * 25 + 4;
        }
        int c1_h = 96 + (g_ed_target_specific ? (30 + host_chips_h) : 0);
        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)iw, (float)c1_h}, 0.04f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)iw, (float)c1_h},
                                    0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 145));

        int kx = cx + 12, ky = y + 10, kw = iw - 24;
        ui_section_header(kx, ky, kw, "1. NAME & TARGET HOST", COLOR_ACCENT,
                          g_ed_target_specific ? "Single host scope" : "All LAN hosts", COLOR_TEXT_DIM);
        ky += 21;

        DrawTextC("Rule Name:", kx, ky + 6, 8, COLOR_TEXT_SEC);
        int name_w = kw - 84;
        if (name_w > 440) name_w = 440;
        Rectangle r_nm = {(float)(kx + 84), (float)ky, (float)name_w, 24};
        if (GuiTextBox(r_nm, g_ed_rule.name, (int)sizeof(g_ed_rule.name), g_ed_edit_box == 1))
            g_ed_edit_box = (g_ed_edit_box == 1) ? 0 : 1;
        ky += 31;

        DrawTextC("Applies To:", kx, ky + 5, 8, COLOR_TEXT_SEC);
        int sx = kx + 84;
        int w_any = ui_text_w("ANY LAN HOST", 7) + 18;
        int w_one = ui_text_w("SPECIFIC HOST IP", 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)sx, (float)ky, (float)w_any, 22},
                           "ANY LAN HOST", !g_ed_target_specific, COLOR_GREEN, 1, 7)) {
            g_ed_target_specific = 0;
            g_ed_rule.target_ip[0] = '\0';
            if (g_ed_edit_box == 3) g_ed_edit_box = 0;
        }
        sx += w_any + 6;
        if (ui_toggle_chip((Rectangle){(float)sx, (float)ky, (float)w_one, 22},
                           "SPECIFIC HOST IP", g_ed_target_specific, COLOR_ACCENT2, 1, 7)) {
            g_ed_target_specific = 1;
            g_ed_edit_box = 3;
        }
        ky += 28;

        if (g_ed_target_specific) {
            DrawTextC("Target IP:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            Rectangle r_tip = {(float)(kx + 84), (float)ky, 200.0f, 23};
            if (GuiTextBox(r_tip, g_ed_rule.target_ip, (int)sizeof(g_ed_rule.target_ip), g_ed_edit_box == 3))
                g_ed_edit_box = (g_ed_edit_box == 3) ? 0 : 3;
            ui_placeholder(r_tip, g_ed_rule.target_ip, g_ed_edit_box == 3, "e.g. 192.168.0.15", 0);
            if (!g_ed_rule.target_ip[0])
                DrawTextC("Required: pick a host below or type an IP", kx + 294, ky + 6, 7, COLOR_ORANGE);
            ky += 29;

            if (host_chips_h > 0) {
                DrawTextC("Quick pick:", kx, ky + 5, 7, COLOR_TEXT_DIM);
                int qx = kx + 76, qy = ky;
                int shown = 0;
                for (int d = 0; d < g_scan.device_count && shown < 12; d++) {
                    const Device *dev = &g_scan.devices[d];
                    if (!dev->ip[0] || dev->is_gateway || dev->is_local) continue;
                    int qw = ui_text_w(dev->ip, 7) + 16;
                    if (qx > kx + 76 && qx + qw > kx + kw) {
                        qx = kx + 76;
                        qy += 25;
                    }
                    int sel_ip = (strcmp(g_ed_rule.target_ip, dev->ip) == 0);
                    if (ui_toggle_chip((Rectangle){(float)qx, (float)qy, (float)qw, 21},
                                       dev->ip, sel_ip, COLOR_ACCENT2, 1, 7)) {
                        snprintf(g_ed_rule.target_ip, sizeof(g_ed_rule.target_ip), "%.45s", dev->ip);
                        g_ed_edit_box = 0;
                    }
                    qx += qw + 5;
                    shown++;
                }
            }
        }
        y += c1_h + 10;
    }

    /* ---- CARD 2: TRIGGER CONDITION (WHEN) ---- */
    {
        int c2_h = (g_ed_rule.trigger == AEGIS_TRG_IDS_ALERT) ? 152
                 : (g_ed_rule.trigger == AEGIS_TRG_SONAR_CVE) ? 124
                 : (g_ed_rule.trigger == AEGIS_TRG_TRAFFIC_SPIKE) ? 124
                 : 112;
        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)iw, (float)c2_h}, 0.04f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)iw, (float)c2_h},
                                    0.04f, 5, 1.0f, ui_alpha(COLOR_ACCENT2, 140));

        int kx = cx + 12, ky = y + 10, kw = iw - 24;
        ui_section_header(kx, ky, kw, "2. TRIGGER CONDITION (WHEN)", COLOR_ACCENT2,
                          aegis_trigger_name(g_ed_rule.trigger), COLOR_ACCENT2);
        ky += 21;

        static const char *const t_lbls[AEGIS_TRG_COUNT] = {
            "IDS ALERT", "NEW DEVICE", "DOMAIN / SNI", "CVE / PORT", "TRAFFIC SPIKE"
        };
        int tx = kx;
        for (int i = 0; i < AEGIS_TRG_COUNT; i++) {
            int tw_i = ui_text_w(t_lbls[i], 7) + 18;
            if (ui_toggle_chip((Rectangle){(float)tx, (float)ky, (float)tw_i, 23},
                               t_lbls[i], g_ed_rule.trigger == (AegisTriggerKind)i,
                               COLOR_ACCENT2, 1, 7)) {
                g_ed_rule.trigger = (AegisTriggerKind)i;
                if (i == AEGIS_TRG_TRAFFIC_SPIKE && g_ed_rule.threshold_val < 256.0f) {
                    g_ed_rule.threshold_val = 2048.0f;
                    snprintf(g_ed_trf_s, sizeof(g_ed_trf_s), "2048");
                }
                if (i == AEGIS_TRG_SONAR_CVE && g_ed_rule.threshold_val > 10.0f)
                    g_ed_rule.threshold_val = 8.0f;
                if (i == AEGIS_TRG_DOMAIN)
                    g_ed_dom_specific = (g_ed_rule.action_domain[0] != '\0');
                else
                    g_ed_dom_specific = 1;
            }
            tx += tw_i + 5;
        }
        ky += 30;

        if (g_ed_rule.trigger == AEGIS_TRG_IDS_ALERT) {
            DrawTextC("Min Severity:", kx, ky + 5, 7, COLOR_TEXT_DIM);
            int px = kx + 92;
            static const char *const sl[4] = {"LOW+", "MEDIUM+", "HIGH+", "CRITICAL"};
            for (int s = 1; s <= 4; s++) {
                int sw = ui_text_w(sl[s - 1], 7) + 16;
                if (ui_toggle_chip((Rectangle){(float)px, (float)ky, (float)sw, 22},
                                   sl[s - 1], g_ed_rule.min_sev == s,
                                   s == 4 ? COLOR_RED : (s == 3 ? COLOR_ORANGE : COLOR_ACCENT2), 1, 7))
                    g_ed_rule.min_sev = s;
                px += sw + 5;
            }
            ky += 28;

            DrawTextC("Min Confidence:", kx, ky + 5, 7, COLOR_TEXT_DIM);
            px = kx + 92;
            static const int cfs[4] = {0, 50, 70, 85};
            static const char *const cfl[4] = {"Any (0%)", "50%+", "70%+", "85%+"};
            for (int k = 0; k < 4; k++) {
                int sw = ui_text_w(cfl[k], 7) + 16;
                if (ui_toggle_chip((Rectangle){(float)px, (float)ky, (float)sw, 22},
                                   cfl[k], g_ed_rule.min_conf == cfs[k], COLOR_SOFT_ORANGE, 1, 7))
                    g_ed_rule.min_conf = cfs[k];
                px += sw + 5;
            }
            ky += 28;

            DrawTextC("Signature Filter:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            int pw_b = kw - 92;
            if (pw_b > 420) pw_b = 420;
            Rectangle r_pat = {(float)(kx + 92), (float)ky, (float)pw_b, 23};
            if (GuiTextBox(r_pat, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            ui_placeholder(r_pat, g_ed_rule.pattern, g_ed_edit_box == 2,
                           "Optional comma list: ARP, Brute, SQLi, PortScan (empty = any)", 0);
        } else if (g_ed_rule.trigger == AEGIS_TRG_NEW_DEVICE) {
            DrawTextC("Vendor / Type:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            int pw_b = kw - 92;
            if (pw_b > 420) pw_b = 420;
            Rectangle r_pat = {(float)(kx + 92), (float)ky, (float)pw_b, 23};
            if (GuiTextBox(r_pat, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            ui_placeholder(r_pat, g_ed_rule.pattern, g_ed_edit_box == 2,
                           "Optional filter e.g. Espressif, Android (empty = any unknown MAC)", 0);
            ky += 29;
            DrawTextC("Triggers when a MAC address not present in Known Baseline joins the LAN.",
                      kx, ky, 7, COLOR_TEXT_DIM);
        } else if (g_ed_rule.trigger == AEGIS_TRG_DOMAIN) {
            DrawTextC("Domain Pattern:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            int pw_b = kw - 96;
            if (pw_b > 420) pw_b = 420;
            Rectangle r_pat = {(float)(kx + 96), (float)ky, (float)pw_b, 23};
            if (GuiTextBox(r_pat, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            ui_placeholder(r_pat, g_ed_rule.pattern, g_ed_edit_box == 2,
                           "Required: wildcard CSV e.g. *tiktok*,*torproject*,*mining*", 0);
            ky += 29;
            DrawTextC(g_ed_rule.pattern[0]
                          ? "Matches DNS queries, TLS SNI, HTTP Host, and QUIC SNI observed by ARBITER."
                          : "Enter at least one domain pattern (wildcards * supported).",
                      kx, ky, 7, g_ed_rule.pattern[0] ? COLOR_TEXT_DIM : COLOR_ORANGE);
        } else if (g_ed_rule.trigger == AEGIS_TRG_SONAR_CVE) {
            DrawTextC("Min CVSS:", kx, ky + 5, 7, COLOR_TEXT_DIM);
            int px = kx + 92;
            static const float cvs[4] = {0.0f, 7.0f, 8.0f, 9.0f};
            static const char *const cvl[4] = {"Off", "7.0+ (High)", "8.0+ (Severe)", "9.0+ (Crit)"};
            for (int k = 0; k < 4; k++) {
                int sw = ui_text_w(cvl[k], 7) + 16;
                if (ui_toggle_chip((Rectangle){(float)px, (float)ky, (float)sw, 22},
                                   cvl[k], fabsf(g_ed_rule.threshold_val - cvs[k]) < 0.2f,
                                   k == 0 ? COLOR_TEXT_SEC : COLOR_RED, 1, 7))
                    g_ed_rule.threshold_val = cvs[k];
                px += sw + 5;
            }
            ky += 29;
            DrawTextC("Risky Ports:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            int pw_b = kw - 92;
            if (pw_b > 360) pw_b = 360;
            Rectangle r_pat = {(float)(kx + 92), (float)ky, (float)pw_b, 23};
            if (GuiTextBox(r_pat, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            ui_placeholder(r_pat, g_ed_rule.pattern, g_ed_edit_box == 2,
                           "Optional open port CSV e.g. 23,445,3389,5900", 0);
        } else if (g_ed_rule.trigger == AEGIS_TRG_TRAFFIC_SPIKE) {
            DrawTextC("Speed Limit:", kx, ky + 5, 7, COLOR_TEXT_DIM);
            int px = kx + 92;
            static const float ths[4] = {1024.0f, 2048.0f, 4096.0f, 10240.0f};
            static const char *const thl[4] = {"1 MB/s", "2 MB/s", "4 MB/s", "10 MB/s"};
            for (int k = 0; k < 4; k++) {
                int sw = ui_text_w(thl[k], 7) + 16;
                if (ui_toggle_chip((Rectangle){(float)px, (float)ky, (float)sw, 22},
                                   thl[k], fabsf(g_ed_rule.threshold_val - ths[k]) < 50.0f,
                                   COLOR_ACCENT2, 1, 7)) {
                    g_ed_rule.threshold_val = ths[k];
                    snprintf(g_ed_trf_s, sizeof(g_ed_trf_s), "%.0f", ths[k]);
                }
                px += sw + 5;
            }
            ky += 29;
            DrawTextC("Custom KB/s:", kx, ky + 6, 7, COLOR_TEXT_DIM);
            Rectangle r_trf = {(float)(kx + 92), (float)ky, 110.0f, 23};
            if (GuiTextBox(r_trf, g_ed_trf_s, (int)sizeof(g_ed_trf_s), g_ed_edit_box == 7))
                g_ed_edit_box = (g_ed_edit_box == 7) ? 0 : 7;
            float parsed_trf = (float)atof(g_ed_trf_s);
            if (parsed_trf >= 64.0f) g_ed_rule.threshold_val = parsed_trf;
            DrawTextC("Triggers when combined RX+TX speed on a host exceeds threshold.",
                      kx + 212, ky + 6, 7, COLOR_TEXT_DIM);
        }
        y += c2_h + 10;
    }

    /* ---- CARD 3: ACTIONS & INLINE PARAMETERS (THEN DO THIS) ---- */
    {
        int has_rl  = (g_ed_rule.actions & AEGIS_ACT_RATE_LIMIT) != 0;
        int has_blk = (g_ed_rule.actions & AEGIS_ACT_ARBITER_BLK) != 0;
        int has_wh  = (g_ed_rule.actions & AEGIS_ACT_WEBHOOK) != 0;
        int info_lines = 0;
        if (g_ed_rule.actions & AEGIS_ACT_ARP_BLOCK)  info_lines++;
        if (g_ed_rule.actions & AEGIS_ACT_WATCHLIST)  info_lines++;
        if (g_ed_rule.actions & AEGIS_ACT_SONAR_SCAN) info_lines++;
        if (g_ed_rule.actions & AEGIS_ACT_PCAP_REC)   info_lines++;
        if (g_ed_rule.actions & AEGIS_ACT_NOTIFY)     info_lines++;

        /* Simulate chip row wrap for action buttons */
        struct { unsigned bit; const char *lbl; Color col; } acts[8] = {
            { AEGIS_ACT_ARP_BLOCK,   "ARP CUT",      COLOR_RED },
            { AEGIS_ACT_RATE_LIMIT,  "RATE LIMIT",   COLOR_ACCENT2 },
            { AEGIS_ACT_ARBITER_BLK, "BLOCK DOMAIN", COLOR_ACCENT },
            { AEGIS_ACT_WATCHLIST,   "WATCHLIST",    COLOR_GREEN },
            { AEGIS_ACT_SONAR_SCAN,  "SONAR SCAN",   COLOR_SOFT_ORANGE },
            { AEGIS_ACT_PCAP_REC,    "RECORD PCAP",  COLOR_YELLOW },
            { AEGIS_ACT_WEBHOOK,     "WEBHOOK",      COLOR_AMBER },
            { AEGIS_ACT_NOTIFY,      "ALERT ONLY",   COLOR_TEXT_SEC },
        };
        int chip_rows = 1;
        {
            int ax = cx + 12;
            for (int i = 0; i < 8; i++) {
                int aw_i = ui_text_w(acts[i].lbl, 7) + 18;
                if (ax > cx + 12 && ax + aw_i > cx + iw - 12) {
                    ax = cx + 12;
                    chip_rows++;
                }
                ax += aw_i + 5;
            }
        }

        int rl_box_h  = has_rl  ? 84 : 0;
        int blk_box_h = has_blk ? (g_ed_rule.trigger == AEGIS_TRG_DOMAIN ? (g_ed_dom_specific ? 84 : 56) : 58) : 0;
        int wh_box_h  = has_wh  ? 106 : 0;
        int notes_h   = (info_lines > 0) ? (info_lines * 18 + 8) : 0;
        int c3_h = 44 + chip_rows * 27 + (has_rl ? rl_box_h + 8 : 0)
                 + (has_blk ? blk_box_h + 8 : 0) + (has_wh ? wh_box_h + 8 : 0) + notes_h;

        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)iw, (float)c3_h}, 0.04f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)iw, (float)c3_h},
                                    0.04f, 5, 1.0f, ui_alpha(COLOR_GREEN, 135));

        int kx = cx + 12, ky = y + 10, kw = iw - 24;
        ui_section_header(kx, ky, kw, "3. RESPONSE ACTIONS (THEN DO THIS)", COLOR_GREEN,
                          "Select one or more actions — settings appear below", COLOR_TEXT_DIM);
        ky += 22;

        int ax = kx, ay = ky;
        for (int i = 0; i < 8; i++) {
            int on = (g_ed_rule.actions & acts[i].bit) != 0;
            int aw_i = ui_text_w(acts[i].lbl, 7) + 18;
            if (ax > kx && ax + aw_i > kx + kw) {
                ax = kx;
                ay += 27;
            }
            if (ui_toggle_chip((Rectangle){(float)ax, (float)ay, (float)aw_i, 23},
                               acts[i].lbl, on, acts[i].col, 1, 7)) {
                g_ed_rule.actions ^= acts[i].bit;
                if (acts[i].bit == AEGIS_ACT_RATE_LIMIT && (g_ed_rule.actions & AEGIS_ACT_RATE_LIMIT)) {
                    if (g_ed_rule.rl_down_kbps <= 0) g_ed_rule.rl_down_kbps = 1000;
                    if (g_ed_rule.rl_up_kbps <= 0)   g_ed_rule.rl_up_kbps   = 500;
                    snprintf(g_ed_rl_dn_s, sizeof(g_ed_rl_dn_s), "%d", g_ed_rule.rl_down_kbps);
                    snprintf(g_ed_rl_up_s, sizeof(g_ed_rl_up_s), "%d", g_ed_rule.rl_up_kbps);
                }
                if (acts[i].bit == AEGIS_ACT_ARBITER_BLK && (g_ed_rule.actions & AEGIS_ACT_ARBITER_BLK)) {
                    if (g_ed_rule.trigger != AEGIS_TRG_DOMAIN) g_ed_dom_specific = 1;
                }
            }
            ax += aw_i + 5;
        }
        ky = ay + 30;

        /* Inline RATE LIMIT configuration box */
        if (has_rl) {
            Rectangle rlb = {(float)kx, (float)ky, (float)kw, (float)rl_box_h};
            DrawRectangleRounded(rlb, 0.06f, 4, COLOR_TERMINAL_BG);
            DrawRectangleRoundedLinesEx(rlb, 0.06f, 4, 1.0f, ui_alpha(COLOR_ACCENT2, 150));

            int rx0 = kx + 10, ry0 = ky + 7;
            DrawTextC("RATE LIMIT SETTINGS", rx0, ry0, 7, COLOR_ACCENT2);
            DrawTextC("Caps download/upload speed on the triggered host via tc/HTB",
                      rx0 + ui_text_w("RATE LIMIT SETTINGS", 7) + 12, ry0, 7, COLOR_TEXT_DIM);
            ry0 += 19;

            DrawTextC("Presets:", rx0, ry0 + 5, 7, COLOR_TEXT_DIM);
            int px = rx0 + 58;
            static const int dn[4] = {500, 1000, 5000, 10000};
            static const int up[4] = {250, 500, 2000, 5000};
            static const char *const rl[4] = {"0.5 / 0.25 Mbps", "1 / 0.5 Mbps", "5 / 2 Mbps", "10 / 5 Mbps"};
            for (int k = 0; k < 4; k++) {
                int w_c = ui_text_w(rl[k], 7) + 14;
                if (px + w_c > kx + kw - 8) break;
                if (ui_toggle_chip((Rectangle){(float)px, (float)ry0, (float)w_c, 21},
                                   rl[k],
                                   g_ed_rule.rl_down_kbps == dn[k] && g_ed_rule.rl_up_kbps == up[k],
                                   COLOR_ACCENT2, 1, 7)) {
                    g_ed_rule.rl_down_kbps = dn[k];
                    g_ed_rule.rl_up_kbps   = up[k];
                    snprintf(g_ed_rl_dn_s, sizeof(g_ed_rl_dn_s), "%d", dn[k]);
                    snprintf(g_ed_rl_up_s, sizeof(g_ed_rl_up_s), "%d", up[k]);
                }
                px += w_c + 5;
            }
            ry0 += 27;

            DrawTextC("Down (kbps):", rx0, ry0 + 5, 7, COLOR_TEXT_SEC);
            Rectangle r_dn = {(float)(rx0 + 82), (float)ry0, 84.0f, 22};
            if (GuiTextBox(r_dn, g_ed_rl_dn_s, (int)sizeof(g_ed_rl_dn_s), g_ed_edit_box == 5))
                g_ed_edit_box = (g_ed_edit_box == 5) ? 0 : 5;

            DrawTextC("Up (kbps):", rx0 + 180, ry0 + 5, 7, COLOR_TEXT_SEC);
            Rectangle r_up = {(float)(rx0 + 246), (float)ry0, 84.0f, 22};
            if (GuiTextBox(r_up, g_ed_rl_up_s, (int)sizeof(g_ed_rl_up_s), g_ed_edit_box == 6))
                g_ed_edit_box = (g_ed_edit_box == 6) ? 0 : 6;

            int v_dn = atoi(g_ed_rl_dn_s);
            int v_up = atoi(g_ed_rl_up_s);
            g_ed_rule.rl_down_kbps = (v_dn > 0) ? v_dn : 0;
            g_ed_rule.rl_up_kbps   = (v_up > 0) ? v_up : 0;

            char mbps_s[48];
            snprintf(mbps_s, sizeof(mbps_s), "= %.2f / %.2f Mbps",
                     (double)g_ed_rule.rl_down_kbps / 1000.0,
                     (double)g_ed_rule.rl_up_kbps / 1000.0);
            DrawTextC(mbps_s, rx0 + 342, ry0 + 5, 7,
                      (v_dn > 0 && v_up > 0) ? COLOR_GREEN : COLOR_RED);

            ky += rl_box_h + 8;
        }

        /* Inline BLOCK DOMAIN configuration box */
        if (has_blk) {
            Rectangle bdb = {(float)kx, (float)ky, (float)kw, (float)blk_box_h};
            DrawRectangleRounded(bdb, 0.06f, 4, (Color){26, 16, 18, 255});
            DrawRectangleRoundedLinesEx(bdb, 0.06f, 4, 1.0f, ui_alpha(COLOR_ACCENT, 160));

            int bx0 = kx + 10, by0 = ky + 7;
            DrawTextC("BLOCK DOMAIN SETTINGS", bx0, by0, 7, COLOR_ACCENT);
            DrawTextC("Adds ARBITER DNS sinkhole + TCP RST rule for the triggered host",
                      bx0 + ui_text_w("BLOCK DOMAIN SETTINGS", 7) + 12, by0, 7, COLOR_TEXT_DIM);
            by0 += 19;

            if (g_ed_rule.trigger == AEGIS_TRG_DOMAIN) {
                int wm = ui_text_w("BLOCK MATCHED DOMAIN", 7) + 16;
                int ws = ui_text_w("BLOCK SPECIFIC DOMAIN", 7) + 16;
                if (ui_toggle_chip((Rectangle){(float)bx0, (float)by0, (float)wm, 21},
                                   "BLOCK MATCHED DOMAIN", !g_ed_dom_specific, COLOR_GREEN, 1, 7)) {
                    g_ed_dom_specific = 0;
                    g_ed_rule.action_domain[0] = '\0';
                    if (g_ed_edit_box == 4) g_ed_edit_box = 0;
                }
                if (ui_toggle_chip((Rectangle){(float)(bx0 + wm + 6), (float)by0, (float)ws, 21},
                                   "BLOCK SPECIFIC DOMAIN", g_ed_dom_specific, COLOR_ACCENT, 1, 7)) {
                    g_ed_dom_specific = 1;
                    g_ed_edit_box = 4;
                }
                by0 += 27;
            }

            if (g_ed_rule.trigger != AEGIS_TRG_DOMAIN || g_ed_dom_specific) {
                DrawTextC("Domain to block:", bx0, by0 + 5, 7, COLOR_TEXT_SEC);
                int dw = kw - 122;
                if (dw > 320) dw = 320;
                Rectangle r_dm = {(float)(bx0 + 104), (float)by0, (float)dw, 22};
                if (GuiTextBox(r_dm, g_ed_rule.action_domain, (int)sizeof(g_ed_rule.action_domain),
                               g_ed_edit_box == 4))
                    g_ed_edit_box = (g_ed_edit_box == 4) ? 0 : 4;
                ui_placeholder(r_dm, g_ed_rule.action_domain, g_ed_edit_box == 4,
                               "e.g. tiktok.com or c2.bad.net", 0);
                if (!g_ed_rule.action_domain[0])
                    DrawTextC("Required", bx0 + 112 + dw, by0 + 5, 7, COLOR_RED);
            }
            ky += blk_box_h + 8;
        }

        /* Inline WEBHOOK SOAR configuration box */
        if (has_wh) {
            Rectangle whb = {(float)kx, (float)ky, (float)kw, (float)wh_box_h};
            DrawRectangleRounded(whb, 0.06f, 4, (Color){24, 20, 14, 255});
            DrawRectangleRoundedLinesEx(whb, 0.06f, 4, 1.0f, ui_alpha(COLOR_AMBER, 160));

            int wx0 = kx + 10, wy0 = ky + 7;
            DrawTextC("WEBHOOK SOAR SETTINGS", wx0, wy0, 7, COLOR_AMBER);
            DrawTextC("HTTP/HTTPS POST payload on trigger",
                      wx0 + ui_text_w("WEBHOOK SOAR SETTINGS", 7) + 12, wy0, 7, COLOR_TEXT_DIM);
            wy0 += 19;

            DrawTextC("Format:", wx0, wy0 + 4, 7, COLOR_TEXT_DIM);
            int fx0 = wx0 + 52;
            static const char *const wfmts[9] = {
                "generic", "slack", "discord", "teams", "pagerduty",
                "splunk_hec", "thehive", "jira", "wazuh"
            };
            int wrapped = 0;
            for (int k = 0; k < 9; k++) {
                int w_c = ui_text_w(wfmts[k], 7) + 12;
                if (fx0 > wx0 + 52 && fx0 + w_c > kx + kw - 8) {
                    fx0 = wx0 + 52;
                    wy0 += 23;
                    wrapped = 1;
                }
                int sel = (g_ed_rule.webhook_fmt[0] ? strcasecmp(g_ed_rule.webhook_fmt, wfmts[k]) == 0 : k == 0);
                if (ui_toggle_chip((Rectangle){(float)fx0, (float)wy0, (float)w_c, 20},
                                   wfmts[k], sel, COLOR_AMBER, 1, 7)) {
                    snprintf(g_ed_rule.webhook_fmt, sizeof(g_ed_rule.webhook_fmt), "%s", wfmts[k]);
                }
                fx0 += w_c + 4;
            }
            wy0 += wrapped ? 26 : 30;

            DrawTextC("URL:", wx0, wy0 + 5, 7, COLOR_TEXT_SEC);
            int uw = kw - 58;
            Rectangle r_wh = {(float)(wx0 + 38), (float)wy0, (float)uw, 22};
            if (GuiTextBox(r_wh, g_ed_rule.webhook_url, (int)sizeof(g_ed_rule.webhook_url),
                           g_ed_edit_box == 7))
                g_ed_edit_box = (g_ed_edit_box == 7) ? 0 : 7;
            ui_placeholder(r_wh, g_ed_rule.webhook_url, g_ed_edit_box == 7,
                           "https://hooks.slack.com/services/... or http://siem:8088/services/collector", 0);
            ky += wh_box_h + 8;
        }

        /* Crisp 1-line explanations for every other enabled action */
        if (info_lines > 0) {
            ky += 2;
            if (g_ed_rule.actions & AEGIS_ACT_ARP_BLOCK) {
                ui_clip_text(kx + 4, ky, 7, COLOR_RED, kw - 8,
                             "• ARP CUT: Isolates the triggered host from gateway & LAN (reversible).");
                ky += 18;
            }
            if (g_ed_rule.actions & AEGIS_ACT_WATCHLIST) {
                ui_clip_text(kx + 4, ky, 7, COLOR_GREEN, kw - 8,
                             "• WATCHLIST: Adds the triggered host to active monitoring scope.");
                ky += 18;
            }
            if (g_ed_rule.actions & AEGIS_ACT_SONAR_SCAN) {
                ui_clip_text(kx + 4, ky, 7, COLOR_SOFT_ORANGE, kw - 8,
                             "• SONAR SCAN: Launches an automatic Top-100 port scan on the host.");
                ky += 18;
            }
            if (g_ed_rule.actions & AEGIS_ACT_PCAP_REC) {
                ui_clip_text(kx + 4, ky, 7, COLOR_YELLOW, kw - 8,
                             "• RECORD PCAP: Starts forensic packet capture to /tmp/ashwire_aegis_*.pcap.");
                ky += 18;
            }
            if (g_ed_rule.actions & AEGIS_ACT_NOTIFY) {
                ui_clip_text(kx + 4, ky, 7, COLOR_TEXT_SEC, kw - 8,
                             "• ALERT ONLY: Logs the trigger in Activity timeline without changing traffic.");
                ky += 18;
            }
        }
        y += c3_h + 10;
    }

    /* ---- CARD 4: DURATION & COOLDOWN (HOW LONG) ---- */
    {
        const int c4_h = 92;
        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)iw, (float)c4_h}, 0.04f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)iw, (float)c4_h},
                                    0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 145));

        int kx = cx + 12, ky = y + 10, kw = iw - 24;
        ui_section_header(kx, ky, kw, "4. DURATION & COOLDOWN", COLOR_SOFT_ORANGE,
                          "Auto-revert timer & repeat guard", COLOR_TEXT_DIM);
        ky += 21;

        DrawTextC("Auto-Revert:", kx, ky + 5, 7, COLOR_TEXT_SEC);
        int ox = kx + 86;
        static const int ttls[5] = {0, 60, 300, 900, 3600};
        static const char *const tlbl[5] = {"Permanent", "1 min", "5 min", "15 min", "1 hour"};
        for (int k = 0; k < 5; k++) {
            int w_c = ui_text_w(tlbl[k], 7) + 16;
            if (ui_toggle_chip((Rectangle){(float)ox, (float)ky, (float)w_c, 22},
                               tlbl[k], g_ed_rule.ttl_sec == ttls[k], COLOR_SOFT_ORANGE, 1, 7))
                g_ed_rule.ttl_sec = ttls[k];
            ox += w_c + 5;
        }
        ky += 28;

        DrawTextC("Cooldown:", kx, ky + 5, 7, COLOR_TEXT_SEC);
        ox = kx + 86;
        static const int cds[4] = {15, 30, 60, 300};
        static const char *const cdl[4] = {"15s", "30s", "60s", "5 min"};
        for (int k = 0; k < 4; k++) {
            int w_c = ui_text_w(cdl[k], 7) + 16;
            if (ui_toggle_chip((Rectangle){(float)ox, (float)ky, (float)w_c, 22},
                               cdl[k], g_ed_rule.cooldown_sec == cds[k], COLOR_TEXT_SEC, 1, 7))
                g_ed_rule.cooldown_sec = cds[k];
            ox += w_c + 5;
        }
        y += c4_h + 10;
    }

    g_ed_content_h = (float)(y - y_start + 8);
    EndScissorMode();

    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 6), (float)body_y, 5.0f,
                              (float)body_h, g_ed_content_h, &g_ed_scroll);
    }

    /* 2. Pinned Bottom Footer: Live Rule Sentence Summary + Save / Cancel */
    int fy = ry + rh - footer_h - 8;
    DrawRectangle(cx, fy, cw, 1, ui_alpha(COLOR_BORDER, 130));
    fy += 8;

    /* Live Plain-English Summary Box */
    char sum1[320], sum2[320];
    ag_fmt_rule_sentence(&g_ed_rule, g_ed_target_specific, g_ed_dom_specific,
                         sum1, sizeof(sum1), sum2, sizeof(sum2));
    Rectangle sum_box = {(float)cx, (float)fy, (float)cw, 46.0f};
    DrawRectangleRounded(sum_box, ui_roundness(sum_box, 4.0f), 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(sum_box, ui_roundness(sum_box, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, 100));
    ui_clip_text(cx + 10, fy + 7, 7, COLOR_TEXT, cw - 18, sum1);
    ui_clip_text(cx + 10, fy + 25, 7, COLOR_GREEN, cw - 18, sum2);
    fy += 54;

    /* Validation */
    const char *err = NULL;
    if (!g_ed_rule.name[0])
        err = "Enter a rule name.";
    else if (g_ed_target_specific && !g_ed_rule.target_ip[0])
        err = "Enter or pick a target host IP.";
    else if (g_ed_rule.trigger == AEGIS_TRG_DOMAIN && !g_ed_rule.pattern[0])
        err = "Enter a domain pattern to match.";
    else if (g_ed_rule.actions == 0)
        err = "Select at least one response action.";
    else if ((g_ed_rule.actions & AEGIS_ACT_RATE_LIMIT) &&
             (g_ed_rule.rl_down_kbps <= 0 || g_ed_rule.rl_up_kbps <= 0))
        err = "Rate Limit requires Down and Up kbps > 0.";
    else if ((g_ed_rule.actions & AEGIS_ACT_ARBITER_BLK) &&
             (g_ed_rule.trigger != AEGIS_TRG_DOMAIN || g_ed_dom_specific) &&
             !g_ed_rule.action_domain[0])
        err = "Specify the domain to block in Block Domain settings.";

    int save_w = ui_text_w("SAVE RULE", 8) + 28;
    int canc_w = ui_text_w("CANCEL", 8) + 24;
    if (ui_action_btn((Rectangle){(float)cx, (float)fy, (float)save_w, 26},
                      "SAVE RULE", COLOR_GREEN, err == NULL, 8)) {
        if (!g_ed_target_specific) g_ed_rule.target_ip[0] = '\0';
        if (g_ed_rule.trigger == AEGIS_TRG_DOMAIN && !g_ed_dom_specific)
            g_ed_rule.action_domain[0] = '\0';
        aegis_upsert_rule(&g_ed_rule);
        g_ed_open = 0;
        g_ed_edit_box = 0;
        ag_ui_msg("Rule saved: %s", g_ed_rule.name);
    }
    if (ui_action_btn((Rectangle){(float)(cx + save_w + 8), (float)fy, (float)canc_w, 26},
                      "CANCEL", COLOR_TEXT_DIM, 1, 8)) {
        g_ed_open = 0;
        g_ed_edit_box = 0;
    }
    if (err) {
        ui_clip_text(cx + save_w + canc_w + 20, fy + 8, 7, COLOR_RED,
                     cw - save_w - canc_w - 24, err);
    }
}

/* ===== Subtab 0: RULES ===== */
static void ag_draw_subtab_rules(int rx, int ry, int rw, int rh) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_SURFACE, COLOR_BORDER_SUBTLE);

    /* Full-pane Guided Builder takes over the right panel cleanly */
    if (g_ed_open) {
        ag_draw_full_rule_builder(rx, ry, rw, rh);
        return;
    }

    int cx = rx + UI_SPACE_4, cy = ry + UI_SPACE_3, cw = rw - UI_SPACE_4 * 2;

    static AegisRule rules[AEGIS_MAX_RULES];
    int rn = aegis_get_rules(rules, AEGIS_MAX_RULES);

    char hdr[48];
    snprintf(hdr, sizeof(hdr), "Playbook Rules (%d)", rn);
    int new_w  = ui_text_w("+ New Rule", 8) + 22;
    int save_w = ui_text_w("Save", 8) + 20;
    ui_section_header(cx, cy + 5, cw - new_w - save_w - 14, hdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);

    if (ui_btn_neutral((Rectangle){(float)(cx + cw - new_w - save_w - 6), (float)cy,
                                   (float)save_w, 25},
                       "Save", 1, 8)) {
        if (aegis_save_config() == 0) ag_ui_msg("Playbook rules saved to disk.");
        else ag_ui_msg("Failed to save rules.");
    }
    if (ui_btn_primary((Rectangle){(float)(cx + cw - new_w), (float)cy, (float)new_w, 25},
                       "+ New Rule", 1, 8)) {
        ag_ed_start_new();
    }
    cy += 34;

    int list_h = (ry + rh - 12) - cy;
    if (list_h < 60) return;

    Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(lr, ui_roundness(lr, 4.0f), 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, ui_roundness(lr, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, 85));

    const int card_h = 88;
    const int gap = 6;
    float content_h = (float)(rn * (card_h + gap) + 12);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float wh = GetMouseWheelMove();
        if (wh != 0.0f) g_ag_scroll_rules -= wh * 36.0f;
    }
    if (g_ag_scroll_rules < 0.0f) g_ag_scroll_rules = 0.0f;
    if (g_ag_scroll_rules > max_sc) g_ag_scroll_rules = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 10) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    for (int i = 0; i < rn; i++) {
        const AegisRule *r = &rules[i];
        int y0 = cy + 6 + i * (card_h + gap) - (int)g_ag_scroll_rules;
        if (y0 + card_h < cy || y0 > cy + list_h) continue;

        Rectangle cr = {(float)(cx + 6), (float)y0, (float)(sc_w - 12), (float)card_h};
        float crn = ui_roundness(cr, 4.0f);
        Color bd = r->enabled ? ui_alpha(COLOR_BORDER, 100) : ui_alpha(COLOR_BORDER, 55);
        DrawRectangleRounded(cr, crn, 5, r->enabled ? COLOR_SURFACE : (Color){18, 18, 21, 220});
        DrawRectangleRoundedLinesEx(cr, crn, 5, 1.0f, bd);

        /* Top row: Rule name + target pill + action buttons */
        int bx = (int)(cr.x + cr.width) - 8;
        int del_w = ui_text_w("Delete", 7) + 14;
        int edt_w = ui_text_w("Edit", 7) + 16;
        int tst_w = ui_text_w("Test", 7) + 16;
        int tog_w = ui_text_w("OFF", 7) + 24;

        bx -= del_w;
        if (ui_btn_ghost((Rectangle){(float)bx, (float)(y0 + 7), (float)del_w, 21},
                         "Delete", 1, 1, 7)) {
            aegis_delete_rule(r->id);
            ag_ui_msg("Rule deleted.");
        }
        bx -= (edt_w + 4);
        if (ui_btn_neutral((Rectangle){(float)bx, (float)(y0 + 7), (float)edt_w, 21},
                           "Edit", 1, 7)) {
            ag_ed_open_existing(r);
        }
        bx -= (tst_w + 4);
        if (ui_btn_neutral((Rectangle){(float)bx, (float)(y0 + 7), (float)tst_w, 21},
                           "Test", 1, 7)) {
            const char *sip = r->target_ip[0]
                                  ? r->target_ip
                                  : ((g_scan.device_count > 0 && !g_scan.devices[0].is_gateway)
                                         ? g_scan.devices[0].ip : "192.168.0.99");
            aegis_test_rule_dryrun(r->id, sip);
            ag_ui_msg("Dry-run test logged (%s) -> check Activity.", r->name);
        }
        bx -= (tog_w + 4);
        if (ui_toggle_dot((Rectangle){(float)bx, (float)(y0 + 7), (float)tog_w, 21},
                          r->enabled ? "On" : "Off", r->enabled, COLOR_OK, 1, 7)) {
            aegis_toggle_rule(r->id);
        }

        char cnt_s[24];
        snprintf(cnt_s, sizeof(cnt_s), "x%u", r->trigger_count);
        int cnt_w = ui_text_w(cnt_s, 7) + 12;
        bx -= (cnt_w + 6);
        ui_pill_badge(bx, y0 + 9, cnt_s, 7,
                      r->trigger_count > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM);

        char scope_s[56];
        if (r->target_ip[0]) snprintf(scope_s, sizeof(scope_s), "Device %s", r->target_ip);
        else                 snprintf(scope_s, sizeof(scope_s), "Any Device");
        int sc_pw = ui_text_w(scope_s, 7) + 12;
        bx -= (sc_pw + 6);
        ui_pill_badge(bx, y0 + 9, scope_s, 7,
                      r->target_ip[0] ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

        ui_clip_text((int)cr.x + 12, y0 + 10, 9,
                     r->enabled ? COLOR_TEXT : COLOR_TEXT_DIM,
                     bx - ((int)cr.x + 18), r->name);

        /* Middle row: When summary */
        char trg_s[192];
        ag_fmt_trigger_summary(r, trg_s, sizeof(trg_s));
        DrawTextBold("When:", (int)cr.x + 12, y0 + 36, 7, 0.2f, COLOR_ACCENT2);
        ui_clip_text((int)cr.x + 52, y0 + 36, 8,
                     r->enabled ? COLOR_TEXT_SEC : COLOR_TEXT_DIM,
                     (int)cr.width - 64, trg_s);

        /* Bottom row: Do pills + Expiry/Wait */
        char ttl_s[24], meta_s[64];
        ag_fmt_ttl(r->ttl_sec, ttl_s, sizeof(ttl_s));
        snprintf(meta_s, sizeof(meta_s), "Duration: %s · Cooldown: %ds", ttl_s, r->cooldown_sec);
        int mw = ui_text_w(meta_s, 7);
        DrawTextC(meta_s, (int)(cr.x + cr.width) - mw - 12, y0 + 62, 7, COLOR_TEXT_MUTED);

        DrawTextBold("Do:", (int)cr.x + 12, y0 + 62, 7, 0.2f, COLOR_OK);
        ag_draw_action_pills((int)cr.x + 52, y0 + 59,
                             (int)(cr.x + cr.width) - mw - 20,
                             r->actions, r->rl_down_kbps, r->rl_up_kbps,
                             r->action_domain);
    }
    EndScissorMode();

    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                              (float)(list_h - 6), content_h, &g_ag_scroll_rules);
    }
}

/* ===== Subtab 1: ACTIVITY (Approvals + History) ===== */
static void ag_draw_subtab_history(int rx, int ry, int rw, int rh,
                                   const AegisEvent *events, int ev_n) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    int pend_idx[AEGIS_MAX_EVENTS];
    int pn = 0;
    for (int i = 0; i < ev_n; i++) {
        if (events[i].status == AEGIS_EV_PENDING) pend_idx[pn++] = i;
    }

    /* 1. Pending Approval Queue */
    if (pn > 0) {
        char phdr[56];
        snprintf(phdr, sizeof(phdr), "PENDING APPROVAL (%d)", pn);
        int ra_w = ui_text_w("REJECT ALL", 7) + 18;
        int aa_w = ui_text_w("APPROVE ALL", 7) + 18;
        ui_section_header(cx, cy + 4, cw - ra_w - aa_w - 14, phdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);
        if (ui_action_btn((Rectangle){(float)(cx + cw - aa_w - ra_w - 6), (float)cy, (float)aa_w, 22},
                          "APPROVE ALL", COLOR_GREEN, 1, 7)) {
            int c = aegis_approve_all_pending();
            blocklist_refresh();
            ag_ui_msg("Approved and applied %d pending actions.", c);
        }
        if (ui_action_btn((Rectangle){(float)(cx + cw - ra_w), (float)cy, (float)ra_w, 22},
                          "REJECT ALL", COLOR_RED, 1, 7)) {
            int c = aegis_reject_all_pending();
            ag_ui_msg("Rejected %d pending actions.", c);
        }
        cy += 27;

        const int p_row = 58;
        int box_h = pn * p_row + 10;
        if (box_h > 186) box_h = 186;
        Rectangle pr = {(float)cx, (float)cy, (float)cw, (float)box_h};
        DrawRectangleRounded(pr, ui_roundness(pr, 4.0f), 5, COLOR_TERMINAL_BG);
        DrawRectangleRoundedLinesEx(pr, ui_roundness(pr, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, 100));

        float pc_h = (float)(pn * p_row + 8);
        float pmax = pc_h - (float)box_h;
        if (pmax < 0.0f) pmax = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), pr)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_pend -= wh * 28.0f;
        }
        if (g_ag_scroll_pend < 0.0f) g_ag_scroll_pend = 0.0f;
        if (g_ag_scroll_pend > pmax) g_ag_scroll_pend = pmax;

        int psw = pmax > 0.0f ? (cw - 10) : (cw - 2);
        BeginScissorModeScaled(cx + 1, cy + 1, psw, box_h - 2);
        for (int k = 0; k < pn; k++) {
            const AegisEvent *e = &events[pend_idx[k]];
            int y0 = cy + 5 + k * p_row - (int)g_ag_scroll_pend;
            if (y0 + p_row < cy || y0 > cy + box_h) continue;

            Rectangle cr = {(float)(cx + 6), (float)y0, (float)(psw - 12), (float)(p_row - 6)};
            DrawRectangleRounded(cr, ui_roundness(cr, 4.0f), 4, COLOR_SURFACE);
            DrawRectangleRoundedLinesEx(cr, ui_roundness(cr, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 95));

            int ok_w = ui_text_w("APPROVE", 7) + 18;
            int no_w = ui_text_w("REJECT", 7) + 18;
            if (ui_action_btn((Rectangle){(float)(cr.x + cr.width - ok_w - no_w - 12), (float)(y0 + 14), (float)ok_w, 24},
                              "APPROVE", COLOR_GREEN, 1, 7)) {
                aegis_approve_event(e->id);
                blocklist_refresh();
                ag_ui_msg("Response applied (%s).", e->target_ip);
            }
            if (ui_action_btn((Rectangle){(float)(cr.x + cr.width - no_w - 6), (float)(y0 + 14), (float)no_w, 24},
                              "REJECT", COLOR_RED, 1, 7)) {
                aegis_reject_event(e->id);
                ag_ui_msg("Response rejected.");
            }

            char hms[12];
            ag_fmt_hms(e->created_ts, hms, sizeof(hms));
            DrawTextC(hms, (int)cr.x + 8, y0 + 8, 7, COLOR_TEXT_DIM);
            int ip_pw = ui_text_w(e->target_ip, 7) + 14;
            int ip_x = (int)(cr.x + cr.width) - ok_w - no_w - ip_pw - 20;
            ui_clip_text((int)cr.x + 60, y0 + 7, 9, COLOR_TEXT, ip_x - ((int)cr.x + 68), e->rule_name);
            ui_pill_badge(ip_x, y0 + 6, e->target_ip, 7, COLOR_ACCENT2);
            ui_clip_text((int)cr.x + 8, y0 + 29, 7, COLOR_TEXT_SEC,
                         (int)cr.width - ok_w - no_w - 28, e->detail);
        }
        EndScissorMode();
        if (pmax > 0.0f)
            draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                                  (float)(box_h - 6), pc_h, &g_ag_scroll_pend);
        cy += box_h + 12;
    }

    /* 2. Action Log & Filter Chips */
    int clr_w = ui_text_w("CLEAR LOG", 7) + 18;
    ui_section_header(cx, cy + 4, cw - clr_w - 12, "ACTION HISTORY", COLOR_SOFT_ORANGE, "", COLOR_TEXT_DIM);
    if (ui_action_btn((Rectangle){(float)(cx + cw - clr_w), (float)cy, (float)clr_w, 22},
                      "CLEAR LOG", COLOR_TEXT_DIM, ev_n > 0, 7)) {
        aegis_clear_history();
        ag_ui_msg("Cleared inactive history (active & pending entries kept).");
    }
    cy += 27;

    static const char *const fl[5] = {"ALL", "ACTIVE", "SIMULATED", "REVERTED / EXPIRED", "PROTECTED"};
    int fx = cx;
    for (int i = 0; i < 5; i++) {
        int fw = ui_text_w(fl[i], 7) + 18;
        if (ui_toggle_chip((Rectangle){(float)fx, (float)cy, (float)fw, 21},
                           fl[i], g_ag_hist_filter == i, COLOR_ACCENT2, 1, 7)) {
            g_ag_hist_filter = i;
            g_ag_scroll_hist = 0.0f;
        }
        fx += fw + 5;
    }
    cy += 27;

    int vis[AEGIS_MAX_EVENTS];
    int vn = 0;
    for (int i = 0; i < ev_n; i++) {
        AegisEventStatus s = events[i].status;
        if (g_ag_hist_filter == 1 && s != AEGIS_EV_ACTIVE) continue;
        if (g_ag_hist_filter == 2 && s != AEGIS_EV_SIMULATED) continue;
        if (g_ag_hist_filter == 3 && s != AEGIS_EV_REVERTED && s != AEGIS_EV_EXPIRED && s != AEGIS_EV_REJECTED) continue;
        if (g_ag_hist_filter == 4 && s != AEGIS_EV_BLOCKED_SAFE) continue;
        vis[vn++] = i;
    }

    int list_h = (ry + rh - 12) - cy;
    if (list_h < 60) return;
    Rectangle hr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(hr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(hr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));

    if (vn == 0) {
        DrawTextC("No matching activity records.", cx + 12, cy + 14, 8, COLOR_TEXT_DIM);
        return;
    }

    const int eh = 72;
    const int gap = 6;
    float content_h = (float)(vn * (eh + gap) + 10);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), hr)) {
        float wh = GetMouseWheelMove();
        if (wh != 0.0f) g_ag_scroll_hist -= wh * 36.0f;
    }
    if (g_ag_scroll_hist < 0.0f) g_ag_scroll_hist = 0.0f;
    if (g_ag_scroll_hist > max_sc) g_ag_scroll_hist = max_sc;

    time_t wall = time(NULL);
    int sc_w = max_sc > 0.0f ? (cw - 10) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    for (int k = 0; k < vn; k++) {
        const AegisEvent *e = &events[vis[k]];
        int y0 = cy + 5 + k * (eh + gap) - (int)g_ag_scroll_hist;
        if (y0 + eh < cy || y0 > cy + list_h) continue;

        Color sc = ag_status_color(e->status);
        Rectangle cr = {(float)(cx + 6), (float)y0, (float)(sc_w - 12), (float)eh};
        DrawRectangleRounded(cr, 0.06f, 4, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx(cr, 0.06f, 4, 1.0f,
                                    e->status == AEGIS_EV_ACTIVE ? ui_alpha(sc, 165)
                                                                 : ui_alpha(COLOR_BORDER, 120));
        DrawRectangle((int)cr.x + 1, (int)cr.y + 7, 3, eh - 14, sc);

        int rx_end = (int)(cr.x + cr.width) - 8;
        if (e->status == AEGIS_EV_ACTIVE) {
            int rev_w = ui_text_w("REVERT", 7) + 18;
            rx_end -= rev_w;
            if (ui_action_btn((Rectangle){(float)rx_end, (float)(y0 + 7), (float)rev_w, 21},
                              "REVERT", COLOR_RED, 1, 7)) {
                aegis_revert_event(e->id);
                blocklist_refresh();
                ag_ui_msg("Reverted action for %s.", e->target_ip);
            }
            if (e->expires_ts > wall) {
                int rem = (int)(e->expires_ts - wall);
                char ttl_b[24];
                snprintf(ttl_b, sizeof(ttl_b), "%02d:%02d", rem / 60, rem % 60);
                int tw = ui_text_w(ttl_b, 7) + 12;
                rx_end -= (tw + 5);
                ui_pill_badge(rx_end, y0 + 8, ttl_b, 7, COLOR_YELLOW);
            }
        }

        char hms[12];
        ag_fmt_hms(e->created_ts, hms, sizeof(hms));
        int lx = (int)cr.x + 12;
        DrawTextC(hms, lx, y0 + 10, 7, COLOR_TEXT_DIM);
        lx += 54;
        lx += ui_pill_badge(lx, y0 + 8, aegis_status_name(e->status), 7, sc) + 6;
        lx += ui_pill_badge(lx, y0 + 8, e->target_ip, 7, COLOR_TEXT_SEC) + 8;
        ui_clip_text(lx, y0 + 10, 8, COLOR_TEXT, rx_end - lx - 8, e->rule_name);

        ui_clip_text((int)cr.x + 12, y0 + 31, 7, COLOR_TEXT_SEC,
                     (int)cr.width - 24, e->detail);

        ui_clip_text((int)cr.x + 12, y0 + 50, 7, sc,
                     (int)cr.width / 2 - 16, e->outcome);
        ag_draw_action_pills((int)cr.x + (int)cr.width / 2, y0 + 48,
                             (int)(cr.x + cr.width) - 8,
                             e->actions, e->rl_down_kbps, e->rl_up_kbps,
                             e->domain);
    }
    EndScissorMode();

    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                              (float)(list_h - 6), content_h, &g_ag_scroll_hist);
    }
}

/* ===== Subtab 2: SAFELIST & BASELINE ===== */
static void ag_draw_subtab_safelist(int rx, int ry, int rw, int rh) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    /* 1. Immutable System Protection */
    ui_section_header(cx, cy, cw, "SYSTEM PROTECTED (IMMUTABLE)", COLOR_GREEN,
                      "Always exempt from ARP Cut & Rate Limit", COLOR_TEXT_DIM);
    cy += 19;

    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 48},
                         0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 48},
                                0.08f, 5, 1.0f, ui_alpha(COLOR_GREEN, 130));
    int half = cw / 2;
    draw_dot_label(cx + 10, cy + 9, COLOR_ACCENT2, "Default Gateway", 8, COLOR_TEXT);
    ui_clip_text(cx + 22, cy + 26, 8, COLOR_ACCENT2, half - 32,
                 g_scan.gateway_ip[0] ? g_scan.gateway_ip : "not detected");
    draw_dot_label(cx + half + 6, cy + 9, COLOR_GREEN, "This Host (Ashwire)", 8, COLOR_TEXT);
    ui_clip_text(cx + half + 18, cy + 26, 8, COLOR_GREEN, half - 28,
                 g_scan.local_ip[0] ? g_scan.local_ip : "not detected");
    cy += 58;

    /* 2. Add Trusted Host Form */
    ui_section_header(cx, cy, cw, "ADD TRUSTED HOST", COLOR_ACCENT2,
                      "IP or MAC", COLOR_TEXT_DIM);
    cy += 19;

    int add_w = ui_text_w("+ ADD", 8) + 22;
    int f1_w = (cw - add_w - 12) / 2;
    int f2_w = cw - add_w - 12 - f1_w;
    Rectangle b1 = {(float)cx, (float)cy, (float)f1_w, 24};
    Rectangle b2 = {(float)(cx + f1_w + 6), (float)cy, (float)f2_w, 24};
    if (GuiTextBox(b1, g_sf_val, (int)sizeof(g_sf_val), g_sf_edit == 1))
        g_sf_edit = (g_sf_edit == 1) ? 0 : 1;
    ui_placeholder(b1, g_sf_val, g_sf_edit == 1, "IP or MAC address...", 0);

    if (GuiTextBox(b2, g_sf_note, (int)sizeof(g_sf_note), g_sf_edit == 2))
        g_sf_edit = (g_sf_edit == 2) ? 0 : 2;
    ui_placeholder(b2, g_sf_note, g_sf_edit == 2, "Label (e.g. NAS, Workstation)", 0);

    if (ui_action_btn((Rectangle){(float)(cx + cw - add_w), (float)cy, (float)add_w, 24},
                      "+ ADD", COLOR_GREEN, g_sf_val[0] != '\0', 8)) {
        if (aegis_safelist_add(g_sf_val, g_sf_note) > 0) {
            ag_ui_msg("Added to safelist: %s", g_sf_val);
            g_sf_val[0] = '\0';
            g_sf_note[0] = '\0';
            g_sf_edit = 0;
        } else {
            ag_ui_msg("Already in safelist or limit reached.");
        }
    }
    cy += 30;

    if (g_scan.device_count > 0) {
        DrawTextC("Quick add:", cx, cy + 5, 7, COLOR_TEXT_DIM);
        int qx = cx + 62;
        for (int i = 0; i < g_scan.device_count; i++) {
            const Device *d = &g_scan.devices[i];
            if (!d->ip[0] || d->is_gateway || d->is_local) continue;
            if (aegis_is_protected(d->ip, d->mac, g_scan.gateway_ip, g_scan.local_ip)) continue;
            int qw = ui_text_w(d->ip, 7) + 16;
            if (qx + qw > cx + cw) break;
            if (ui_action_btn((Rectangle){(float)qx, (float)cy, (float)qw, 20},
                              d->ip, COLOR_SOFT_ORANGE, 1, 7)) {
                aegis_safelist_add(d->ip, d->hostname[0] ? d->hostname : d->vendor);
                ag_ui_msg("Added to safelist: %s", d->ip);
            }
            qx += qw + 5;
        }
        cy += 26;
    }

    /* 3. Bottom Split: Trusted Hosts | Known Baseline MACs */
    int rem_h = (ry + rh - 12) - cy;
    if (rem_h < 60) return;

    int col1_w = (cw - 10) * 58 / 100;
    int col2_w = cw - 10 - col1_w;
    int col2_x = cx + col1_w + 10;

    static AegisSafeEntry safe_list[AEGIS_MAX_SAFELIST];
    int sn = aegis_get_safelist(safe_list, AEGIS_MAX_SAFELIST);
    static char base_macs[AEGIS_MAX_BASELINE][MAX_MAC_LEN];
    int bn = aegis_get_baseline_macs(base_macs, AEGIS_MAX_BASELINE);

    char shdr[48], bhdr[48];
    snprintf(shdr, sizeof(shdr), "TRUSTED HOSTS (%d)", sn);
    snprintf(bhdr, sizeof(bhdr), "KNOWN BASELINE MACS (%d)", bn);
    ui_section_header(cx, cy, col1_w, shdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);
    ui_section_header(col2_x, cy, col2_w, bhdr, COLOR_SOFT_ORANGE, "", COLOR_TEXT_DIM);
    cy += 18;
    rem_h -= 18;

    Rectangle sr = {(float)cx, (float)cy, (float)col1_w, (float)rem_h};
    DrawRectangleRounded(sr, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(sr, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    if (sn == 0) {
        ui_clip_text(cx + 10, cy + 12, 8, COLOR_TEXT_DIM, col1_w - 20,
                     "No custom entries (Gateway & This Host are always protected).");
    } else {
        const int rh_i = 32;
        float ch_s = (float)(sn * rh_i + 8);
        float ms = ch_s - (float)rem_h;
        if (ms < 0.0f) ms = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), sr)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_safe -= wh * 28.0f;
        }
        if (g_ag_scroll_safe < 0.0f) g_ag_scroll_safe = 0.0f;
        if (g_ag_scroll_safe > ms) g_ag_scroll_safe = ms;

        int sw1 = ms > 0.0f ? (col1_w - 8) : (col1_w - 2);
        BeginScissorModeScaled(cx + 1, cy + 1, sw1, rem_h - 2);
        for (int i = 0; i < sn; i++) {
            int y0 = cy + 4 + i * rh_i - (int)g_ag_scroll_safe;
            if (y0 + rh_i < cy || y0 > cy + rem_h) continue;
            Rectangle rr = {(float)(cx + 4), (float)y0, (float)(sw1 - 8), (float)(rh_i - 4)};
            DrawRectangleRounded(rr, 0.16f, 4, COLOR_SURFACE);
            int kw = ui_text_w("REMOVE", 7) + 16;
            if (ui_action_btn((Rectangle){(float)(rr.x + rr.width - kw - 4), (float)(y0 + 4), (float)kw, 20},
                              "REMOVE", COLOR_RED, 1, 7)) {
                aegis_safelist_remove(i);
                ag_ui_msg("Removed from safelist.");
                break;
            }
            DrawCircle(cx + 13, y0 + 14, 2.8f, COLOR_GREEN);
            ui_clip_text(cx + 22, y0 + 9, 8, COLOR_TEXT, 140, safe_list[i].value);
            ui_clip_text(cx + 166, y0 + 9, 7, COLOR_TEXT_SEC,
                         (int)rr.width - 166 - kw - 12, safe_list[i].note);
        }
        EndScissorMode();
        if (ms > 0.0f)
            draw_custom_scrollbar((float)(cx + col1_w - 6), (float)(cy + 2), 5.0f,
                                  (float)(rem_h - 4), ch_s, &g_ag_scroll_safe);
    }

    Rectangle br = {(float)col2_x, (float)cy, (float)col2_w, (float)rem_h};
    DrawRectangleRounded(br, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(br, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    if (bn == 0) {
        ui_clip_text(col2_x + 10, cy + 12, 8, COLOR_TEXT_DIM, col2_w - 20,
                     "Waiting for initial LAN scan...");
    } else {
        const int rh_b = 24;
        float ch_b = (float)(bn * rh_b + 8);
        float mb = ch_b - (float)rem_h;
        if (mb < 0.0f) mb = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), br)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_base -= wh * 26.0f;
        }
        if (g_ag_scroll_base < 0.0f) g_ag_scroll_base = 0.0f;
        if (g_ag_scroll_base > mb) g_ag_scroll_base = mb;

        int sw2 = mb > 0.0f ? (col2_w - 8) : (col2_w - 2);
        BeginScissorModeScaled(col2_x + 1, cy + 1, sw2, rem_h - 2);
        for (int i = 0; i < bn; i++) {
            int y0 = cy + 4 + i * rh_b - (int)g_ag_scroll_base;
            if (y0 + rh_b < cy || y0 > cy + rem_h) continue;
            DrawCircle(col2_x + 11, y0 + 11, 2.2f, COLOR_SOFT_ORANGE);
            ui_clip_text(col2_x + 20, y0 + 6, 8, COLOR_TEXT_SEC, sw2 - 26, base_macs[i]);
        }
        EndScissorMode();
        if (mb > 0.0f)
            draw_custom_scrollbar((float)(col2_x + col2_w - 6), (float)(cy + 2), 5.0f,
                                  (float)(rem_h - 4), ch_b, &g_ag_scroll_base);
    }
}

/* ===== Main AEGIS Tab ===== */
void draw_panel_aegis(int W, int H) {
    AegisStats st;
    aegis_get_stats(&st);

    static AegisEvent events[AEGIS_MAX_EVENTS];
    int ev_n = aegis_get_events(events, AEGIS_MAX_EVENTS);

    char tab1_lbl[36];
    if (st.pending_count > 0)
        snprintf(tab1_lbl, sizeof(tab1_lbl), "Activity & Approvals (%d)", st.pending_count);
    else
        snprintf(tab1_lbl, sizeof(tab1_lbl), "Activity & Approvals");

    const char *sub_labels[3] = { "Playbook Rules", tab1_lbl, "Safe Devices" };
    const Color sub_cols[3]   = { COLOR_ACCENT, COLOR_ACCENT2, COLOR_OK };
    int clicked = subtab_bar(W, 16, GUI_HEADER_H, sub_labels, sub_cols, 3, g_ag_subtab);
    if (clicked >= 0) g_ag_subtab = clicked;

    const int pad = UI_SPACE_4;
    int py = GUI_HEADER_H + GUI_SUBBAR_H + UI_SPACE_3;
    int ph = H - py - pad;
    if (ph < 180) ph = 180;

    int lw = (W < 1040) ? 312 : 344;
    int rx = pad + lw + UI_SPACE_3;
    int rw = W - rx - pad;
    if (rw < 320) rw = 320;

    ag_draw_left_backbone(pad, py, lw, ph, &st, events, ev_n);

    if (g_ag_subtab == 0) {
        ag_draw_subtab_rules(rx, py, rw, ph);
    } else if (g_ag_subtab == 1) {
        ag_draw_subtab_history(rx, py, rw, ph, events, ev_n);
    } else {
        ag_draw_subtab_safelist(rx, py, rw, ph);
    }
}
