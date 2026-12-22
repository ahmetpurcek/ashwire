/*
 * gui_warden.c — WARDEN (IDS alarm, tehdit haritasi ve SOC triyaj) paneli
 *
 * Ashwire arayuz modulu — Sonar/Audit 2-bolgeli tasarim dili:
 *   Sol  : WARDEN motor ozeti, arama/onem/FP filtresi, etkilesimli
 *          TEHDIT HARITASI (Host Risk + Korelasyonlu Olaylar).
 *   Sag  : 4'lu kompakt onem karti, TEHDIT ALARMLARI tablosu ve
 *          secili alarm icin kanit/guven/triyaj detay karti.
 */
#include "gui_internal.h"
#include "warden_sig.h"
#include "threat_intel.h"
#include "telemetry_log.h"
#include "flight_rec.h"
#include "behavior.h"
#include "storage.h"

/* ===== Modul durumu ===== */
static float g_scroll_alerts = 0.0f;
static float g_scroll_map    = 0.0f;
static float g_scroll_xray   = 0.0f;

static char  g_w_search[64]  = {0};
static int   g_w_search_edit = 0;
static int   g_w_hide_fp     = 0;
static int   g_w_dir_filter  = 0; /* 0=ALL, 1=INBOUND, 2=OUTBOUND, 3=LATERAL */
static int   g_w_right_mode  = 0; /* 0=ALERTS, 1=TRAFFIC LOG, 2=RULES & BASELINE */
static float g_scroll_sup    = 0.0f;
static float g_scroll_beh_p  = 0.0f;
static char  g_sup_sig[64]   = "";
static char  g_sup_ip[46]    = "";
static char  g_sup_rsn[64]   = "";
static int   g_sup_edit      = 0;

void gui_warden_open_view(int right_mode, int dir_filter) {
  if (right_mode >= 0 && right_mode <= 2) g_w_right_mode = right_mode;
  else if (right_mode > 2) g_w_right_mode = 2;
  if (dir_filter >= 0 && dir_filter <= 3) g_w_dir_filter = dir_filter;
  g_active_tab = TAB_WARDEN;
}
static int   g_w_xray_tab    = 0; /* 0=FLOWS, 1=DNS, 2=TLS, 3=HTTP, 4=SMB/AUTH */
static char  g_w_xray_q[96]  = {0};
static int   g_w_xray_q_edit = 0;
static int   g_w_map_mode    = 0; /* 0 = Host Tehdit Haritasi, 1 = Korelasyonlu Olaylar */

/* Secili alarm (stabil kimlik: snapshot indeksi + son secim) */
static int   g_w_sel_raw       = -1;
static int   g_w_detail_closed = 0;
static int   g_w_note_loaded_raw = -1;
static char  g_w_note_buf[256] = {0};
static int   g_w_note_edit     = 0;

void gui_warden_focus_alert(int raw_idx) {
  g_active_tab = TAB_WARDEN;
  g_w_right_mode = 0;
  g_w_detail_closed = 0;
  g_w_search[0] = '\0';
  g_w_dir_filter = 0;
  g_ids_sev_filter = -1;
  g_w_scope_only = 0;
  if (raw_idx >= 0 && raw_idx < g_ids_alert_count) {
    if (g_ids_alerts_snapshot[raw_idx].status == IDS_ALERT_STATUS_FALSEPOS)
      g_w_hide_fp = 0;
    g_w_sel_raw = raw_idx;
    g_w_note_loaded_raw = -1;
  }
  ids_rebuild_alert_view();
}

/* Periyodik tehdit haritasi / korelasyonlu olay onbellegi (1 Hz) */
static IdsHostThreatSnapshot g_w_hosts;
static IdsIncident           g_w_incidents[32];
static int                   g_w_inc_n     = 0;
static double                g_w_last_sync = -10.0;

/* ===== Yardimcilar ===== */
static int w_ci_contains(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int w_alert_matches_search(const IdsGuiAlert *al) {
  if (!g_w_search[0]) return 1;
  if (w_ci_contains(al->sig_name, g_w_search)) return 1;
  if (w_ci_contains(al->src_ip, g_w_search)) return 1;
  if (w_ci_contains(al->dst_ip, g_w_search)) return 1;
  if (w_ci_contains(al->description, g_w_search)) return 1;
  if (w_ci_contains(al->fp_reason, g_w_search)) return 1;
  if (w_ci_contains(al->mitre_id, g_w_search)) return 1;
  if (w_ci_contains(al->mitre_tactic, g_w_search)) return 1;
  if (w_ci_contains(al->sensor_id, g_w_search)) return 1;
  if (w_ci_contains(ids_direction_name(al->direction), g_w_search)) return 1;
  char pbuf[32];
  snprintf(pbuf, sizeof(pbuf), "%u:%u", al->src_port, al->dst_port);
  return w_ci_contains(pbuf, g_w_search);
}

static const char *w_dir_short(uint8_t dir) {
  switch (dir) {
    case IDS_DIR_INBOUND:  return "IN";
    case IDS_DIR_OUTBOUND: return "OUT";
    case IDS_DIR_LATERAL:  return "LAT";
    default:               return "--";
  }
}

static Color w_dir_color(uint8_t dir) {
  switch (dir) {
    case IDS_DIR_INBOUND:  return COLOR_ORANGE;
    case IDS_DIR_OUTBOUND: return COLOR_RED;
    case IDS_DIR_LATERAL:  return COLOR_ACCENT2;
    default:               return COLOR_TEXT_DIM;
  }
}

static const char *w_status_short(int st) {
  switch (st) {
    case IDS_ALERT_STATUS_REVIEWING: return "REVIEW";
    case IDS_ALERT_STATUS_ACK:       return "ACK";
    case IDS_ALERT_STATUS_FALSEPOS:  return "FP";
    default:                         return "NEW";
  }
}

static Color w_status_color(int st) {
  switch (st) {
    case IDS_ALERT_STATUS_REVIEWING: return COLOR_SOFT_ORANGE;
    case IDS_ALERT_STATUS_ACK:       return COLOR_GREEN;
    case IDS_ALERT_STATUS_FALSEPOS:  return COLOR_TEXT_DIM;
    default:                         return COLOR_ACCENT2;
  }
}

static Color w_host_risk_color(uint32_t atk, uint32_t vic) {
  if (atk >= 60) return COLOR_RED;
  if (atk >= 30) return COLOR_ORANGE;
  if (atk >= 10 || vic >= 30) return COLOR_ACCENT2;
  return COLOR_GREEN;
}

static const char *w_host_status_tr(const IdsHostThreat *h) {
  if (h->attack_score >= 60) return "CRITICAL";
  if (h->attack_score >= 30) return "ATTACKER";
  if (h->attack_score >= 10 || h->victim_score >= 30) return "SUSPECT";
  return "CLEAN";
}

static const char *w_killchain_tr(int kc) {
  switch (kc) {
    case 1:  return "RECON";
    case 3:  return "C2 / IMPACT";
    default: return "INTRUSION";
  }
}

static Color w_killchain_color(int kc) {
  switch (kc) {
    case 1:  return COLOR_ACCENT2;
    case 3:  return COLOR_RED;
    default: return COLOR_ORANGE;
  }
}

/* Kompakt ac/kapa anahtari (sola yasli etiket + sagda anahtar) */
static int w_switch(int label_x, Rectangle r, int on, const char *label) {
  ui_textsel_register_btn(r);
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  int lmax = (int)r.x - label_x - 8;
  if (lmax > 10) {
    ui_textsel_push_suppress();
    ui_clip_text(label_x, (int)(r.y + (r.height - 8) * 0.5f), 8,
                 COLOR_TEXT_SEC, lmax, label);
    ui_textsel_pop_suppress();
  }
  DrawRectangleRounded(r, 1.0f, 8, on ? ui_alpha(COLOR_GREEN, 56) : COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(r, 1.0f, 8, 1.0f,
                              on ? ui_alpha(COLOR_GREEN, 110)
                                 : ui_alpha(COLOR_BORDER, 95));
  float kx = on ? r.x + r.width - r.height + 2.0f : r.x + 2.0f;
  DrawCircle((int)(kx + (r.height - 4.0f) * 0.5f),
             (int)(r.y + r.height * 0.5f), r.height * 0.5f - 3.0f,
             on ? COLOR_GREEN : COLOR_TEXT_DIM);
  if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return !on;
  return on;
}

/* Host tehdit bayraklarini kompakt rozetler olarak cizer */
static void w_draw_host_flags(int x, int y, int maxw, uint32_t flags) {
  static const struct { uint32_t bit; const char *lbl; Color col; } tbl[] = {
    { IDS_F_MALWARE,    "MAL",   COLOR_RED },
    { IDS_F_ARPSPOOF,   "ARP",   COLOR_RED },
    { IDS_F_TUNNEL,     "C2",    COLOR_RED },
    { IDS_F_FLOOD,      "FLOOD", COLOR_ORANGE },
    { IDS_F_BRUTEFORCE, "BRUTE", COLOR_ORANGE },
    { IDS_F_SCAN,       "SCAN",  COLOR_ACCENT2 },
    { IDS_F_SWEEP,      "SWEEP", COLOR_ACCENT2 },
    { IDS_F_DNS,        "DNS",   COLOR_SOFT_ORANGE },
  };
  int bx = x;
  int lim = x + maxw;
  for (unsigned i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
    if (!(flags & tbl[i].bit)) continue;
    int need = ui_text_w(tbl[i].lbl, 7) + 10;
    if (bx + need > lim) break;
    bx += ui_pill_badge(bx, y, tbl[i].lbl, 7, tbl[i].col) + 4;
  }
}

static void w_refresh_snapshots(void) {
  double now = GetTime();
  if (now - g_w_last_sync < 1.0) return;
  g_w_last_sync = now;
  ids_get_host_threat_snapshot(&g_w_hosts);
  g_w_inc_n = ids_get_incidents_snapshot(g_w_incidents, 32);
}

/* ===== Sol Panel: Motor Ozeti + Filtre + Tehdit Haritasi ===== */
static void w_draw_left(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;

  /* Ust baslik + motor canli durumu */
  DrawTextC("WARDEN IDS", cx, cy, 12, COLOR_TEXT);
  {
    int monitoring = (g_capture_all || g_capture_active_ip[0]);
    int active = (g_ids.running && monitoring && g_mon_count > 0);
    const char *st = active ? "ACTIVE" : (g_ids.running ? "STANDBY" : "OFFLINE");
    Color sc = active ? COLOR_GREEN
                      : (g_ids.running ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, active);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  char scope_hint[48];
  snprintf(scope_hint, sizeof(scope_hint), "%d hosts in scope", g_mon_count);
  ui_section_header(cx, cy, cw, "ENGINE SUMMARY", COLOR_ACCENT, scope_hint,
                    g_mon_count > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  cy += 17;

  {
    Rectangle mb = {(float)cx, (float)cy, (float)cw, 64.0f};
    DrawRectangleRounded(mb, 0.04f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(mb, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

    int colw = (cw - 20) / 2;
    int c1x = cx + 8;
    int c2x = cx + 12 + colw;
    char v1[32], v2[32], v3[32], v4[32], v5[32], v6[32];
    int ioc_n = wardensig_ioc_count();
    if (ioc_n > 0) snprintf(v1, sizeof(v1), "%d · %d IOC", g_ids.rule_count, ioc_n);
    else           snprintf(v1, sizeof(v1), "%d", g_ids.rule_count);
    snprintf(v2, sizeof(v2), "%lu", (unsigned long)g_ids.total_pkts_processed);
    snprintf(v3, sizeof(v3), "%d", g_ids.active_trackers);
    snprintf(v4, sizeof(v4), "%lu", (unsigned long)g_ids.total_alerts);
    snprintf(v5, sizeof(v5), "%lu", (unsigned long)g_ids.suppressed_fps);
    snprintf(v6, sizeof(v6), "%u", (unsigned)g_ids.incident_count);

    struct {
      const char *l1; const char *val1; Color col1;
      const char *l2; const char *val2; Color col2;
    } rows[3] = {
      { "Rules",        v1, COLOR_TEXT,        "Packets",    v2, COLOR_TEXT },
      { "Active Flows", v3, COLOR_ACCENT2,     "Alerts",     v4, COLOR_ACCENT },
      { "Suppressed",   v5, COLOR_GREEN,       "Incidents",  v6, COLOR_SOFT_ORANGE },
    };

    for (int i = 0; i < 3; i++) {
      int ry = cy + 7 + i * 18;
      DrawTextC(rows[i].l1, c1x, ry + 1, 7, COLOR_TEXT_DIM);
      int vw1 = ui_text_w(rows[i].val1, 8);
      DrawTextC(rows[i].val1, c1x + colw - vw1 - 4, ry, 8, rows[i].col1);

      DrawTextC(rows[i].l2, c2x, ry + 1, 7, COLOR_TEXT_DIM);
      int vw2 = ui_text_w(rows[i].val2, 8);
      DrawTextC(rows[i].val2, c2x + colw - vw2 - 2, ry, 8, rows[i].col2);
    }
  }
  cy += 70;

  /* Sprint 2+3 + NDR Faz 1: Rules/IOC reload, Live Threat Intel Sync & Evidence PCAP */
  {
    ThreatIntelStats tis;
    threat_intel_get_stats(&tis);
    int ti_total = tis.ip_count + tis.cidr_count + tis.domain_count + tis.ja3_count + tis.ja3s_count;
    int skipped = wardensig_ext_rule_skipped_count();
    char tline[192];
    if (tis.syncing)
      snprintf(tline, sizeof(tline), "Threat feeds: %s", tis.status);
    else if (skipped > 0)
      snprintf(tline, sizeof(tline), "Threat feeds: %d indicators (%d rules skipped)", ti_total, skipped);
    else
      snprintf(tline, sizeof(tline), "Threat feeds: %d known malicious IPs & domains", ti_total);
    ui_clip_text(cx, cy, 7, tis.syncing ? COLOR_ACCENT2 : COLOR_TEXT_DIM, cw, tline);
    cy += 14;

    int ev_n = flight_rec_evidence_count();
    char evlbl[24];
    snprintf(evlbl, sizeof(evlbl), ev_n > 0 ? "PCAP (%d)" : "PCAP", ev_n);
    const char *tilbl = tis.syncing ? "UPDATING..." : "UPDATE FEEDS";
    int bw1 = ui_text_w("RELOAD", 7) + 14;
    int bw2 = ui_text_w(tilbl, 7) + 14;
    int bw3 = ui_text_w(evlbl, 7) + 14;
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw1, 20.0f},
                      "RELOAD", COLOR_ACCENT2, 1, 7)) {
      int rc = ids_rules_reload();
      char msg[112];
      snprintf(msg, sizeof(msg), "WARDEN reloaded: %d rules (%d skipped) · %d IOCs",
               rc, wardensig_ext_rule_skipped_count(), wardensig_ioc_count());
      mon_notice_set(msg);
    }
    if (ui_action_btn((Rectangle){(float)(cx + bw1 + 6), (float)cy, (float)bw2, 20.0f},
                      tilbl, tis.syncing ? COLOR_AMBER : COLOR_GREEN, !tis.syncing, 7)) {
      threat_intel_sync_async();
      mon_notice_set("Threat Intel sync started (Abuse.ch / Spamhaus / Tor / ET Open)...");
    }
    if (ui_action_btn((Rectangle){(float)(cx + bw1 + bw2 + 12), (float)cy, (float)bw3, 20.0f},
                      evlbl, ev_n > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_SEC, 1, 7)) {
      gui_siphon_open_pcap(NULL);
    }
  }
  cy += 25;

  {
    int any_f = (g_ids_sev_filter >= 0 || g_w_dir_filter > 0 || g_w_search[0] || g_w_hide_fp || g_w_scope_only);
    ui_section_header(cx, cy, cw, "FILTERS", COLOR_ACCENT2, any_f ? "filtered" : "all",
                      any_f ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
  }
  cy += 17;

  {
    int has_s = (g_w_search[0] != '\0');
    Rectangle clr_r = {(float)(cx + cw - 22), (float)cy, 22.0f, 23.0f};
    Rectangle sbox = {(float)cx, (float)cy, (float)(has_s ? cw - 26 : cw), 23.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), sbox))
        g_w_search_edit = 1;
      else
        g_w_search_edit = 0;
    }
    GuiTextBox(sbox, g_w_search, (int)sizeof(g_w_search), g_w_search_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_w_search_edit = 0;
    if (!has_s && !g_w_search_edit) {
      DrawTextC("Search IP, signature, port...", cx + 7, cy + 7, 7,
                ui_alpha(COLOR_TEXT_DIM, 160));
    }
    if (has_s && ui_action_btn(clr_r, "X", COLOR_RED, 1, 8)) {
      g_w_search[0] = '\0';
      g_w_search_edit = 0;
      g_scroll_alerts = 0;
    }
  }
  cy += 28;

  {
    const char *flabels[] = { "ALL", "CRIT", "HIGH", "MED", "LOW" };
    int fvals[]           = { -1, 0, 1, 2, 3 };
    Color fcols[]         = { COLOR_ACCENT2, COLOR_RED, COLOR_ORANGE,
                              COLOR_YELLOW, COLOR_GREEN };
    int fx = cx;
    for (int i = 0; i < 5; i++) {
      int bw = ui_text_w(flabels[i], 7) + 14;
      if (fx + bw > cx + cw) bw = (cx + cw) - fx;
      if (bw < 24) break;
      Rectangle r = {(float)fx, (float)cy, (float)bw, 20.0f};
      int sel = (g_ids_sev_filter == fvals[i]);
      if (ui_toggle_chip(r, flabels[i], sel, fcols[i], 1, 7)) {
        g_ids_sev_filter = (g_ids_sev_filter == fvals[i]) ? -1 : fvals[i];
        g_scroll_alerts = 0;
        ids_rebuild_alert_view();
      }
      fx += bw + 4;
    }
  }
  cy += 24;

  /* Direction filter chips: ALL | INBOUND | OUTBOUND | LATERAL */
  {
    const char *dlabels[] = { "ALL DIR", "INBOUND", "OUTBOUND", "LATERAL" };
    Color dcols[]         = { COLOR_TEXT_SEC, COLOR_ORANGE, COLOR_RED, COLOR_ACCENT2 };
    int dx = cx;
    for (int i = 0; i < 4; i++) {
      int bw = ui_text_w(dlabels[i], 7) + 12;
      if (dx + bw > cx + cw) bw = (cx + cw) - dx;
      if (bw < 28) break;
      Rectangle r = {(float)dx, (float)cy, (float)bw, 19.0f};
      int sel = (g_w_dir_filter == i);
      if (ui_toggle_chip(r, dlabels[i], sel, dcols[i], 1, 7)) {
        g_w_dir_filter = (g_w_dir_filter == i) ? 0 : i;
        g_scroll_alerts = 0;
      }
      dx += bw + 4;
    }
  }
  cy += 24;

  g_w_hide_fp = w_switch(
      cx, (Rectangle){(float)(cx + cw - 30), (float)cy, 30.0f, 14.0f},
      g_w_hide_fp, "Hide false positives (FP)");
  cy += 20;

  {
    int prev_sc = g_w_scope_only;
    g_w_scope_only = w_switch(
        cx, (Rectangle){(float)(cx + cw - 30), (float)cy, 30.0f, 14.0f},
        g_w_scope_only, "Watchlist hosts only");
    if (g_w_scope_only != prev_sc) {
      g_scroll_alerts = 0;
      ids_rebuild_alert_view();
    }
  }
  cy += 22;

  {
    int risky_n = 0;
    for (int i = 0; i < g_w_hosts.count; i++)
      if (g_w_hosts.hosts[i].attack_score >= 10 ||
          g_w_hosts.hosts[i].victim_score >= 30)
        risky_n++;
    char mhint[48];
    if (g_w_map_mode == 0)
      snprintf(mhint, sizeof(mhint), "%d hosts · %d risky", g_w_hosts.count,
               risky_n);
    else
      snprintf(mhint, sizeof(mhint), "%d incidents", g_w_inc_n);
    ui_section_header(cx, cy, cw, "THREAT MAP", COLOR_RED, mhint,
                      risky_n > 0 ? COLOR_ORANGE : COLOR_TEXT_DIM);
  }
  cy += 17;

  {
    char hlbl[32], olbl[32];
    snprintf(hlbl, sizeof(hlbl), "HOSTS (%d)", g_w_hosts.count);
    snprintf(olbl, sizeof(olbl), "INCIDENTS (%d)", g_w_inc_n);
    int rw_btn = ui_text_w("RESET", 7) + 14;
    int avail = cw - rw_btn - 8;
    int hw = ui_text_w(hlbl, 7) + 14;
    int ow = ui_text_w(olbl, 7) + 14;
    if (hw + ow + 4 > avail) {
      hw = (avail - 4) / 2;
      ow = avail - 4 - hw;
    }
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)hw, 20.0f},
                       hlbl, g_w_map_mode == 0, COLOR_ACCENT2, 1, 7)) {
      g_w_map_mode = 0;
      g_scroll_map = 0;
    }
    if (ui_toggle_chip((Rectangle){(float)(cx + hw + 4), (float)cy, (float)ow, 20.0f},
                       olbl, g_w_map_mode == 1, COLOR_ACCENT2, 1, 7)) {
      g_w_map_mode = 1;
      g_scroll_map = 0;
    }
    Rectangle rst = {(float)(cx + cw - rw_btn), (float)cy, (float)rw_btn, 20.0f};
    if (ui_action_btn(rst, "RESET", COLOR_RED, g_w_hosts.count > 0, 7)) {
      ids_clear_host_data();
      g_w_last_sync = -10.0;
      w_refresh_snapshots();
    }
  }
  cy += 26;

  /* Harita ic liste kutusu */
  int footer_h = 18;
  int map_h = (y + h - footer_h) - cy;
  if (map_h < 60) map_h = 60;
  Rectangle mb = {(float)cx, (float)cy, (float)cw, (float)map_h};
  DrawRectangleRounded(mb, ui_roundness(mb, 4.0f), 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(mb, ui_roundness(mb, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 85));

  int item_h = 48;
  int count  = (g_w_map_mode == 0) ? g_w_hosts.count : g_w_inc_n;
  float content_h = (float)(count * item_h + 4);
  float max_sc = content_h - (float)map_h;
  if (max_sc < 0) max_sc = 0;
  if (g_scroll_map > max_sc) g_scroll_map = max_sc;
  if (g_scroll_map < 0) g_scroll_map = 0;

  if (CheckCollisionPointRec(GetMousePosition(), mb) && max_sc > 0) {
    g_scroll_map -= GetMouseWheelMove() * 28.0f;
    if (g_scroll_map < 0) g_scroll_map = 0;
    if (g_scroll_map > max_sc) g_scroll_map = max_sc;
  }

  BeginScissorModeScaled(cx + 1, cy + 1, max_sc > 0 ? (cw - 8) : (cw - 2),
                         map_h - 2);
  if (count == 0) {
    if (g_w_map_mode == 0) {
      DrawTextC("No host traffic observed yet.", cx + 10, cy + 10, 8,
                COLOR_TEXT_DIM);
      DrawTextC("Start monitoring to populate the threat map.", cx + 10,
                cy + 26, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    } else {
      DrawTextC("No correlated incidents.", cx + 10, cy + 10, 8, COLOR_TEXT_DIM);
      DrawTextC("Attacker -> target chains appear here.", cx + 10,
                cy + 26, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    }
  } else if (g_w_map_mode == 0) {
    /* Host Risk Haritasi */
    for (int i = 0; i < g_w_hosts.count; i++) {
      int ry = cy + 3 + i * item_h - (int)g_scroll_map;
      if (ry + item_h < cy || ry > cy + map_h) continue;

      IdsHostThreat *ht = &g_w_hosts.hosts[i];
      int row_w = cw - (max_sc > 0 ? 12 : 6);
      Rectangle row = {(float)(cx + 3), (float)ry, (float)row_w,
                       (float)(item_h - 3)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int filtered = (g_w_search[0] && strcmp(g_w_search, ht->ip) == 0);
      Color rc = w_host_risk_color(ht->attack_score, ht->victim_score);

      if (filtered) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangle((int)row.x + 1, ry + 5, 2, item_h - 13, COLOR_ACCENT);
      } else if (hov) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, (Color){255, 255, 255, 9});
      } else if (i & 1) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, (Color){255, 255, 255, 3});
      }

      /* Satir 1: risk LED + IP + durum rozeti */
      DrawCircle((int)row.x + 9, ry + 10, 2.5f, rc);
      const char *st_lbl = w_host_status_tr(ht);
      int st_w = ui_text_w(st_lbl, 7) + 12;
      int ip_max = row_w - 22 - st_w - 6;
      ui_clip_text((int)row.x + 17, ry + 5, 9, COLOR_TEXT, ip_max, ht->ip);
      ui_pill_badge((int)(row.x + row.width) - st_w - 4, ry + 3, st_lbl, 7, rc);

      /* Satir 2: gorsel saldiri/kurban risk cubugu + skor */
      char scbuf[32];
      snprintf(scbuf, sizeof(scbuf), "A:%u  V:%u", ht->attack_score,
               ht->victim_score);
      int scw = ui_text_w(scbuf, 7);
      int bar_x = (int)row.x + 17;
      int bar_w = row_w - 24 - scw - 8;
      if (bar_w > 24) {
        float frac = (float)(ht->attack_score > ht->victim_score
                                 ? ht->attack_score
                                 : ht->victim_score) / 100.0f;
        if (frac > 1.0f) frac = 1.0f;
        Rectangle track = {(float)bar_x, (float)(ry + 21), (float)bar_w, 3.0f};
        DrawRectangleRounded(track, 0.5f, 4, (Color){255, 255, 255, 16});
        if (frac > 0.01f)
          DrawRectangleRounded((Rectangle){track.x, track.y, bar_w * frac, 3.0f},
                               0.5f, 4, rc);
      }
      DrawTextC(scbuf, (int)(row.x + row.width) - scw - 5, ry + 18, 7,
                COLOR_TEXT_SEC);

      /* Satir 3: tehdit bayraklari veya hedef/port ozeti */
      if (ht->flags) {
        w_draw_host_flags((int)row.x + 17, ry + 28, row_w - 22, ht->flags);
      } else {
        char info[96];
        snprintf(info, sizeof(info), "%u dst IPs · %u ports · %lu pkt",
                 ht->unique_target_ips, ht->unique_target_ports,
                 (unsigned long)(ht->total_sent + ht->total_recv));
        ui_clip_text((int)row.x + 17, ry + 30, 7, COLOR_TEXT_DIM, row_w - 24,
                     info);
      }

      /* Tikla: bu IP'ye gore alarm tablosunu filtrele / temizle */
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (filtered) {
          g_w_search[0] = '\0';
        } else {
          snprintf(g_w_search, sizeof(g_w_search), "%s", ht->ip);
        }
        g_scroll_alerts = 0;
      }
    }
  } else {
    /* Korelasyonlu Olaylar (Kill-Chain) */
    for (int i = 0; i < g_w_inc_n; i++) {
      int ry = cy + 3 + i * item_h - (int)g_scroll_map;
      if (ry + item_h < cy || ry > cy + map_h) continue;

      IdsIncident *inc = &g_w_incidents[i];
      int row_w = cw - (max_sc > 0 ? 12 : 6);
      Rectangle row = {(float)(cx + 3), (float)ry, (float)row_w,
                       (float)(item_h - 3)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int filtered = (g_w_search[0] && strcmp(g_w_search, inc->attacker_ip) == 0);
      Color sc = severity_color(inc->worst_severity);

      if (filtered) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangle((int)row.x + 1, ry + 5, 2, item_h - 13, COLOR_ACCENT);
      } else if (hov) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, (Color){255, 255, 255, 9});
      } else if (i & 1) {
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4, (Color){255, 255, 255, 3});
      }

      DrawRectangle((int)row.x + 1, ry + 5, 2, item_h - 13, sc);

      /* Satir 1: Saldirgan -> Kurban + Kill-chain rozeti */
      const char *kcl = w_killchain_tr(inc->killchain);
      int kcw = ui_text_w(kcl, 7) + 12;
      char pair[120];
      snprintf(pair, sizeof(pair), "%.45s → %.45s", inc->attacker_ip, inc->victim_ip);
      ui_clip_text((int)row.x + 10, ry + 5, 8, COLOR_TEXT, row_w - 18 - kcw,
                   pair);
      ui_pill_badge((int)(row.x + row.width) - kcw - 4, ry + 3, kcl, 7,
                    w_killchain_color(inc->killchain));

      /* Satir 2: son imza + uyari sayisi */
      char cnt[24];
      snprintf(cnt, sizeof(cnt), "%u alerts", inc->alert_count);
      int cntw = ui_text_w(cnt, 7);
      ui_clip_text((int)row.x + 10, ry + 19, 7, COLOR_TEXT_SEC,
                   row_w - 22 - cntw, inc->last_sig);
      DrawTextC(cnt, (int)(row.x + row.width) - cntw - 5, ry + 19, 7, sc);

      if (inc->flags)
        w_draw_host_flags((int)row.x + 10, ry + 29, row_w - 16, inc->flags);

      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (filtered) g_w_search[0] = '\0';
        else          snprintf(g_w_search, sizeof(g_w_search), "%.45s", inc->attacker_ip);
        g_scroll_alerts = 0;
      }
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)map_h,
                          content_h, &g_scroll_map);

  ui_clip_text(cx, y + h - 15, 7, COLOR_TEXT_DIM, cw,
               "Click a row to filter alerts by IP");
}

/* Word-wrap regular UI text cleanly onto up to 2 lines using real pixel width */
static void w_draw_wrapped_2lines(int x, int y, int max_w, int font_sz, Color col, const char *text) {
  if (!text || !text[0]) {
    DrawTextC("-", x, y, font_sz, COLOR_TEXT_DIM);
    return;
  }
  if (ui_text_w(text, font_sz) <= max_w) {
    DrawTextC(text, x, y, font_sz, col);
    return;
  }
  char l1[256] = "";
  const char *p = text;
  while (*p) {
    const char *ws = p;
    while (*ws == ' ') ws++;
    if (!*ws) { p = ws; break; }
    const char *we = ws;
    while (*we && *we != ' ') we++;
    size_t tl = (size_t)(we - ws);
    char cand[256];
    if (l1[0]) snprintf(cand, sizeof(cand), "%s %.*s", l1, (int)tl, ws);
    else       snprintf(cand, sizeof(cand), "%.*s", (int)tl, ws);
    if (ui_text_w(cand, font_sz) <= max_w) {
      snprintf(l1, sizeof(l1), "%s", cand);
      p = we;
    } else if (l1[0]) {
      break;
    } else {
      ui_clip_text(x, y, font_sz, col, max_w, text);
      return;
    }
  }
  DrawTextC(l1, x, y, font_sz, col);
  while (*p == ' ') p++;
  if (*p) ui_clip_text(x, y + 14, font_sz, col, max_w, p);
}

/* ===== Alt Sag Kart: Gelismis Alarm Inceleme, Kanit PCAP, Not & Triyaj ===== */
static void w_draw_detail(int x, int y, int w, int h, int raw_idx,
                          int *removed_raw_out) {
  IdsGuiAlert *al = &g_ids_alerts_snapshot[raw_idx];
  Color sc = severity_color(al->severity);

  if (g_w_note_loaded_raw != raw_idx) {
    snprintf(g_w_note_buf, sizeof(g_w_note_buf), "%s", al->note);
    g_w_note_loaded_raw = raw_idx;
    g_w_note_edit = 0;
  }

  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 115));

  int cx = x + 10;
  int cw = w - 20;

  /* --- Satir 1: Baslik + imza + onem/yon/MITRE/risk/guven + sensor + zaman + X --- */
  DrawTextC("ALERT DETAILS", cx, y + 8, 9, COLOR_TEXT);

  Rectangle xbtn = {(float)(x + w - 28), (float)(y + 5), 18.0f, 18.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8)) {
    g_w_detail_closed = 1;
    g_w_sel_raw = -1;
    return;
  }

  char ts_src[64];
  if (al->sensor_id[0] && strcmp(al->sensor_id, "local") != 0)
    snprintf(ts_src, sizeof(ts_src), "%s  ·  %s", al->sensor_id, al->timestamp);
  else
    snprintf(ts_src, sizeof(ts_src), "%s", al->timestamp);
  int tsw = ui_text_w(ts_src, 8);
  int tsx = (int)xbtn.x - 10 - tsw;
  DrawTextC(ts_src, tsx, y + 8, 8, COLOR_TEXT_DIM);

  int bx = cx + ui_text_w("ALERT DETAILS", 9) + 10;
  int lim = tsx - 10;

  char riskb[32], confb[32];
  snprintf(riskb, sizeof(riskb), "Risk %.0f%%", al->score * 100.0);
  snprintf(confb, sizeof(confb), "Conf %u%%", (unsigned)al->confidence);
  Color confc = al->confidence >= 80 ? COLOR_GREEN
                                     : (al->confidence >= 50 ? COLOR_ACCENT2
                                                             : COLOR_TEXT_SEC);

  int b_need = ui_text_w(sev_tr(al->severity), 7) + 14 +
               ui_text_w(riskb, 7) + 14 + ui_text_w(confb, 7) + 14;
  int sig_max = lim - bx - b_need - 8;
  if (sig_max > 60) {
    ui_clip_text(bx, y + 7, 10, COLOR_TEXT, sig_max, al->sig_name);
    int sw = ui_text_w(al->sig_name, 10);
    if (sw > sig_max) sw = sig_max;
    bx += sw + 10;
  }
  if (bx + ui_text_w(sev_tr(al->severity), 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 6, sev_tr(al->severity), 7, sc) + 5;
  if (al->direction != IDS_DIR_UNKNOWN &&
      bx + ui_text_w(ids_direction_name(al->direction), 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 6, ids_direction_name(al->direction), 7,
                        w_dir_color(al->direction)) + 5;
  if (al->mitre_id[0] && bx + ui_text_w(al->mitre_id, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 6, al->mitre_id, 7, COLOR_ACCENT2) + 5;
  if (bx + ui_text_w(riskb, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 6, riskb, 7, sc) + 5;
  if (bx + ui_text_w(confb, 7) + 12 <= lim)
    ui_pill_badge(bx, y + 6, confb, 7, confc);

  DrawRectangle(x + 6, y + 27, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* --- Satir 2: Saldirgan -> Hedef + surec/taktik --- */
  const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
  uint16_t a_port  = al->port_owner_attacker ? al->dst_port : al->src_port;
  const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
  uint16_t v_port  = al->port_owner_attacker ? al->src_port : al->dst_port;

  char flow[256];
  if (al->process_name[0])
    snprintf(flow, sizeof(flow), "%s:%u  ->  %s:%u  ·  %s (PID %u / %s)",
             a_ip, a_port, v_ip, v_port, al->process_name,
             (unsigned)al->process_pid, al->username);
  else if (al->mitre_tactic[0])
    snprintf(flow, sizeof(flow), "%s:%u  ->  %s:%u  ·  %s",
             a_ip, a_port, v_ip, v_port, al->mitre_tactic);
  else
    snprintf(flow, sizeof(flow), "%s:%u  ->  %s:%u", a_ip, a_port, v_ip, v_port);

  DrawTextC("FLOW", cx, y + 35, 7, COLOR_TEXT_DIM);
  {
    int flow_max = cw - 54;
    if (al->fp_reason[0] && flow_max > 220) flow_max = (cw - 54) * 58 / 100;
    ui_clip_text(cx + 54, y + 34, 9, COLOR_ACCENT2, flow_max, flow);
    if (al->fp_reason[0]) {
      int fw = ui_text_w(flow, 9);
      if (fw > flow_max) fw = flow_max;
      int fx = cx + 54 + fw + 14;
      int fmax = (x + w - 10) - fx;
      if (fmax > 60) {
        char fpb[96];
        snprintf(fpb, sizeof(fpb), "FP Hint: %s", al->fp_reason);
        ui_clip_text(fx, y + 35, 8, COLOR_SOFT_ORANGE, fmax, fpb);
      }
    }
  }

  /* --- Satir 3: Tam aciklama (2 satira temiz sarilir, ortadan kesilmez) --- */
  DrawTextC("DETAIL", cx, y + 53, 7, COLOR_TEXT_DIM);
  w_draw_wrapped_2lines(cx + 54, y + 52, cw - 54, 8, COLOR_TEXT_SEC,
                        al->description[0] ? al->description : "No additional description recorded.");

  /* --- Satir 4: Kanit rozetleri + PCAP durumu (sol) | Analist Notu + SAVE (sag) --- */
  int row4_y = y + 84;
  int left_half = (cw - 14) * 54 / 100;
  int right_x   = cx + left_half + 14;
  int right_w   = (cx + cw) - right_x;

  DrawTextC("PROOF", cx, row4_y + 4, 7, COLOR_TEXT_DIM);
  {
    static const struct { uint8_t bit; const char *lbl; Color col; } evs[] = {
      { IDS_EV_PAYLOAD_MATCH,  "PAYLOAD",    COLOR_RED },
      { IDS_EV_KNOWN_BAD_PORT, "RISKY PORT", COLOR_RED },
      { IDS_EV_EXTERNAL_SRC,   "EXTERNAL",   COLOR_RED },
      { IDS_EV_MULTI_PORT,     "MULTI-PORT", COLOR_ORANGE },
      { IDS_EV_REPEATED,       "REPEATED",   COLOR_ORANGE },
      { IDS_EV_HANDSHAKE_SEEN, "HANDSHAKE",  COLOR_SOFT_ORANGE },
      { IDS_EV_THRESHOLD_MET,  "THRESHOLD",  COLOR_ACCENT2 },
    };
    int ex = cx + 54;
    int elim = cx + left_half;
    int drawn = 0;
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
      if (!(al->evidence_bits & evs[i].bit)) continue;
      int need = ui_text_w(evs[i].lbl, 7) + 12;
      if (ex + need > elim) break;
      ex += ui_pill_badge(ex, row4_y + 1, evs[i].lbl, 7, evs[i].col) + 4;
      drawn++;
    }
    if (!drawn) {
      DrawTextC("Signature match", ex, row4_y + 4, 7, COLOR_TEXT_DIM);
    }
  }

  /* PCAP dosya durumu satiri */
  int pcap_y = row4_y + 24;
  int has_pcap = (al->evidence_pcap[0] != '\0' && FileExists(al->evidence_pcap));
  DrawTextC("PCAP", cx, pcap_y + 3, 7, COLOR_TEXT_DIM);
  if (has_pcap) {
    const char *bn = strrchr(al->evidence_pcap, '/');
    const char *show_p = bn ? (bn + 1) : al->evidence_pcap;
    ui_clip_text(cx + 54, pcap_y + 3, 7, COLOR_GREEN, left_half - 54, show_p);
  } else if (al->evidence_pcap[0]) {
    ui_clip_text(cx + 54, pcap_y + 3, 7, COLOR_AMBER, left_half - 54, "PCAP file moved or deleted from disk");
  } else {
    ui_clip_text(cx + 54, pcap_y + 3, 7, COLOR_TEXT_DIM, left_half - 54, "No packet capture attached to this alert");
  }

  /* Sag yari: Analist notu (SQLite'a kalici kaydedilir) */
  if (right_w > 150) {
    DrawTextC("NOTE", right_x, row4_y + 5, 7, COLOR_TEXT_DIM);
    int save_w = ui_text_w("SAVE", 7) + 16;
    Rectangle nbox = {(float)(right_x + 36), (float)row4_y, (float)(right_w - 36 - save_w - 6), 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
      g_w_note_edit = CheckCollisionPointRec(GetMousePosition(), nbox) ? 1 : 0;
    ui_textbox(nbox, g_w_note_buf, (int)sizeof(g_w_note_buf), g_w_note_edit != 0);
    if (g_w_note_edit && IsKeyPressed(KEY_ESCAPE)) g_w_note_edit = 0;
    if (!g_w_note_buf[0] && !g_w_note_edit)
      ui_clip_text((int)nbox.x + 6, (int)nbox.y + 6, 7, COLOR_TEXT_DIM, (int)nbox.width - 10,
                   "Add investigation note...");
    Rectangle sbtn = {nbox.x + nbox.width + 6.0f, (float)row4_y, (float)save_w, 22.0f};
    int changed = (strcmp(g_w_note_buf, al->note) != 0);
    if (ui_action_btn(sbtn, "SAVE", changed ? COLOR_GREEN : COLOR_TEXT_SEC, changed, 7) ||
        (g_w_note_edit && IsKeyPressed(KEY_ENTER))) {
      ids_set_alert_note(raw_idx, g_w_note_buf);
      snprintf(al->note, sizeof(al->note), "%s", g_w_note_buf);
      g_w_note_edit = 0;
      mon_notice_set("Investigation note saved");
    }
    /* Quick host actions below note */
    int qx = right_x + 36;
    int can_blk = (a_ip && a_ip[0] && strcmp(a_ip, g_scan.local_ip) != 0 &&
                   strcmp(a_ip, g_scan.gateway_ip) != 0 && arp_block_engine_ok());
    int is_blk = can_blk && arp_block_is_blocked(a_ip);
    int dos_w = ui_text_w("HOST DOSSIER", 7) + 14;
    if (ui_action_btn((Rectangle){(float)qx, (float)pcap_y, (float)dos_w, 20.0f},
                      "HOST DOSSIER", COLOR_ACCENT2, a_ip && a_ip[0], 7)) {
      gui_dossier_focus_ip(a_ip);
    }
    qx += dos_w + 6;
    const char *blbl = is_blk ? "UNBLOCK IP" : "BLOCK IP";
    int blw = ui_text_w(blbl, 7) + 14;
    if (qx + blw <= right_x + right_w &&
        ui_action_btn((Rectangle){(float)qx, (float)pcap_y, (float)blw, 20.0f},
                      blbl, is_blk ? COLOR_GREEN : COLOR_RED, can_blk, 7)) {
      const char *mac = "";
      for (int di = 0; di < g_scan.device_count; di++) {
        if (strcmp(g_scan.devices[di].ip, a_ip) == 0) { mac = g_scan.devices[di].mac; break; }
      }
      arp_block_set(a_ip, mac, is_blk ? 0 : 1);
      mon_notice_set(is_blk ? "Host restored from ARP block" : "Attacker IP isolated via ARP block");
    }
  }

  int div_y = y + h - 34;
  DrawRectangle(x + 6, div_y, w - 12, 1, ui_alpha(COLOR_BORDER, 80));

  int ty = div_y + 7;
  DrawTextC("TRIAGE", cx, ty + 5, 7, COLOR_TEXT_DIM);

  int del_w = ui_text_w("DELETE", 7) + 16;
  Rectangle delb = {(float)(x + w - 10 - del_w), (float)ty, (float)del_w, 20.0f};
  if (ui_action_btn(delb, "DELETE", COLOR_RED, 1, 7)) {
    *removed_raw_out = raw_idx;
  }

  int sup_w = ui_text_w("MUTE", 7) + 14;
  Rectangle supb = {delb.x - 6.0f - (float)sup_w, (float)ty, (float)sup_w, 20.0f};
  if (ui_action_btn(supb, "MUTE", COLOR_AMBER, 1, 7)) {
    ids_suppress_add(al->sig_name, a_ip, "", "Muted from WARDEN");
    ids_set_alert_status(raw_idx, IDS_ALERT_STATUS_FALSEPOS);
    al->status = IDS_ALERT_STATUS_FALSEPOS;
    char msg[112];
    snprintf(msg, sizeof(msg), "Muted '%s' for %s", al->sig_name, a_ip);
    mon_notice_set(msg);
  }

  const char *ev_lbl = has_pcap ? "OPEN PCAP" : "PCAP ARCHIVE";
  int ev_w = ui_text_w(ev_lbl, 7) + 14;
  Rectangle evb = {supb.x - 6.0f - (float)ev_w, (float)ty, (float)ev_w, 20.0f};
  if (ui_action_btn(evb, ev_lbl, has_pcap ? COLOR_GREEN : COLOR_TEXT_SEC, 1, 7)) {
    gui_siphon_open_pcap(has_pcap ? al->evidence_pcap : NULL);
  }

  int sip_w = ui_text_w("LIVE PACKETS", 7) + 14;
  Rectangle sipb = {evb.x - 6.0f - (float)sip_w, (float)ty, (float)sip_w, 20.0f};
  if (ui_action_btn(sipb, "LIVE PACKETS", COLOR_ACCENT2, a_ip && a_ip[0], 7)) {
    gui_siphon_filter_ip(a_ip);
  }

  int ai_w = ui_text_w("AI EXPLAIN", 7) + 14;
  Rectangle aib = {sipb.x - 6.0f - (float)ai_w, (float)ty, (float)ai_w, 20.0f};
  if (ui_action_btn(aib, "AI EXPLAIN", COLOR_ACCENT2, 1, 7)) {
    char ctx[768];
    snprintf(ctx, sizeof(ctx),
             "Explain this WARDEN IDS alert, assess true/false positive likelihood, and suggest containment.\n"
             "Signature: %s | Severity: %s | Risk: %.0f%% | Confidence: %d%%\n"
             "Flow: %s:%d -> %s:%d | Time: %s\n"
             "Detail: %s",
             al->sig_name, ash_sev_label_str(al->severity),
             al->score * 100.0, al->confidence,
             al->src_ip, al->src_port, al->dst_ip, al->dst_port,
             al->timestamp, al->description);
    gui_ai_open_analysis(al->src_ip, ctx);
  }

  int compact_tr = (w < 740);
  struct { int st; const char *lbl; Color col; } trs[4] = {
    { IDS_ALERT_STATUS_NEW,       "NEW",       COLOR_ACCENT2 },
    { IDS_ALERT_STATUS_REVIEWING, "REVIEWING", COLOR_SOFT_ORANGE },
    { IDS_ALERT_STATUS_ACK,       "CONFIRMED", COLOR_GREEN },
    { IDS_ALERT_STATUS_FALSEPOS,  compact_tr ? "FP" : "FALSE POS", COLOR_TEXT_DIM },
  };
  int tx = cx + 52;
  int tlim = (int)aib.x - 8;
  for (int i = 0; i < 4; i++) {
    int bw = ui_text_w(trs[i].lbl, 7) + 14;
    if (tx + bw > tlim) break;
    Rectangle r = {(float)tx, (float)ty, (float)bw, 20.0f};
    if (ui_toggle_chip(r, trs[i].lbl, al->status == trs[i].st, trs[i].col, 1, 7)) {
      if (ids_set_alert_status(raw_idx, trs[i].st)) {
        al->status = trs[i].st;
      }
    }
    tx += bw + 4;
  }
}

/* ===== Simple 3-Mode Bar Helper for WARDEN Right Panel ===== */
static int w_draw_mode_bar(int rx, int py) {
  int hx = rx + 10;
  if (ui_toggle_chip((Rectangle){(float)hx, (float)(py + 6), 72.0f, 20.0f},
                     "ALERTS", g_w_right_mode == 0, COLOR_RED, 1, 7)) {
    g_w_right_mode = 0;
    return 1;
  }
  if (ui_toggle_chip((Rectangle){(float)(hx + 76), (float)(py + 6), 92.0f, 20.0f},
                     "TRAFFIC LOG", g_w_right_mode == 1, COLOR_ACCENT2, 1, 7)) {
    g_w_right_mode = 1;
    g_scroll_xray = 0;
    return 1;
  }
  char rlbl[36];
  int sn = ids_suppress_count();
  if (sn > 0) snprintf(rlbl, sizeof(rlbl), "RULES & MUTED (%d)", sn);
  else        snprintf(rlbl, sizeof(rlbl), "RULES & BASELINE");
  int rw_b = ui_text_w(rlbl, 7) + 16;
  if (ui_toggle_chip((Rectangle){(float)(hx + 172), (float)(py + 6), (float)rw_b, 20.0f},
                     rlbl, g_w_right_mode == 2 || g_w_right_mode == 3, COLOR_AMBER, 1, 7)) {
    g_w_right_mode = 2;
    g_scroll_sup = 0.0f;
    return 1;
  }
  return 0;
}

/* ===== Traffic Log Panel (Flows / DNS / TLS / HTTP / SMB) ===== */
static void w_draw_xray_panel(int rx, int py, int rw, int rem_h) {
  TelemetryStats ts;
  telemetry_get_stats(&ts);

  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)rw, (float)rem_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  if (w_draw_mode_bar(rx, py)) return;
  int clr_w = ui_text_w("CLEAR", 7) + 16;
  if (ui_action_btn((Rectangle){(float)(rx + rw - 10 - clr_w), (float)(py + 6), (float)clr_w, 20.0f},
                    "CLEAR", COLOR_RED, 1, 7)) {
    telemetry_clear();
    g_scroll_xray = 0;
  }
  DrawRectangle(rx + 6, py + 30, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));

  char lbls[5][28];
  snprintf(lbls[0], sizeof(lbls[0]), "Flows (%d)", ts.flow_count);
  snprintf(lbls[1], sizeof(lbls[1]), "DNS (%d)", ts.dns_count);
  snprintf(lbls[2], sizeof(lbls[2]), "TLS (%d)", ts.tls_count);
  snprintf(lbls[3], sizeof(lbls[3]), "HTTP (%d)", ts.http_count);
  snprintf(lbls[4], sizeof(lbls[4]), "SMB (%d)", ts.smb_count);

  int qy = py + 36;
  int tx = rx + 10;
  for (int i = 0; i < 5; i++) {
    int tw = ui_text_w(lbls[i], 7) + 14;
    if (ui_toggle_chip((Rectangle){(float)tx, (float)qy, (float)tw, 22.0f},
                       lbls[i], g_w_xray_tab == i, COLOR_GREEN, 1, 7)) {
      g_w_xray_tab = i;
      g_scroll_xray = 0;
    }
    tx += tw + 4;
  }

  int qx = tx + 8;
  int qw = (rx + rw - 10) - qx;
  int top;
  if (qw >= 180) {
    Rectangle qbox = {(float)qx, (float)qy, (float)qw, 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
      g_w_xray_q_edit = CheckCollisionPointRec(GetMousePosition(), qbox) ? 1 : 0;
    ui_textbox(qbox, g_w_xray_q, (int)sizeof(g_w_xray_q), g_w_xray_q_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE)) g_w_xray_q_edit = 0;
    if (!g_w_xray_q[0] && !g_w_xray_q_edit)
      ui_clip_text(qx + 8, qy + 6, 7, ui_alpha(COLOR_TEXT_DIM, 165), qw - 14,
                   "Filter by IP, domain, app...");
    top = qy + 28;
  } else {
    int qy2 = qy + 26;
    Rectangle qbox = {(float)(rx + 10), (float)qy2, (float)(rw - 20), 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
      g_w_xray_q_edit = CheckCollisionPointRec(GetMousePosition(), qbox) ? 1 : 0;
    ui_textbox(qbox, g_w_xray_q, (int)sizeof(g_w_xray_q), g_w_xray_q_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE)) g_w_xray_q_edit = 0;
    if (!g_w_xray_q[0] && !g_w_xray_q_edit)
      ui_clip_text(rx + 18, qy2 + 6, 7, ui_alpha(COLOR_TEXT_DIM, 165), rw - 36,
                   "Filter by IP, domain, or app name...");
    top = qy2 + 28;
  }
  int rows_h = (py + rem_h) - top - 6;
  if (rows_h < 40) rows_h = 40;
  DrawRectangle(rx + 6, top - 3, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));

  int row_h = 22;
  int count = 0;
  static TelFlowEntry s_flows[256];
  static TelDnsEntry  s_dns[256];
  static TelTlsEntry  s_tls[256];
  static TelHttpEntry s_http[256];
  static TelSmbEntry  s_smb[256];

  if (g_w_xray_tab == 0) count = telemetry_get_flows(g_w_xray_q, s_flows, 256);
  else if (g_w_xray_tab == 1) count = telemetry_get_dns(g_w_xray_q, s_dns, 256);
  else if (g_w_xray_tab == 2) count = telemetry_get_tls(g_w_xray_q, s_tls, 256);
  else if (g_w_xray_tab == 3) count = telemetry_get_http(g_w_xray_q, s_http, 256);
  else count = telemetry_get_smb(g_w_xray_q, s_smb, 256);

  if (count == 0) {
    DrawTextC("No telemetry records match yet — start capture, NetFlow collector, or connect an endpoint agent.",
              rx + 14, top + 16, 8, COLOR_TEXT_DIM);
    return;
  }

  float content_h = (float)(count * row_h);
  float max_sc = content_h - (float)rows_h;
  if (max_sc < 0) max_sc = 0;
  if (g_scroll_xray > max_sc) g_scroll_xray = max_sc;
  if (g_scroll_xray < 0) g_scroll_xray = 0;
  Rectangle area = {(float)rx, (float)top, (float)rw, (float)rows_h};
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_scroll_xray -= GetMouseWheelMove() * 32.0f;
    if (g_scroll_xray < 0) g_scroll_xray = 0;
    if (g_scroll_xray > max_sc) g_scroll_xray = max_sc;
  }

  BeginScissorModeScaled(rx + 2, top, max_sc > 0 ? (rw - 10) : (rw - 4), rows_h);
  for (int i = 0; i < count; i++) {
    int iy = top + i * row_h - (int)g_scroll_xray;
    if (iy + row_h < top || iy > top + rows_h) continue;
    if (i & 1) DrawRectangle(rx + 4, iy, rw - 12, row_h, (Color){255, 255, 255, 4});

    char line[256];
    Color lc = COLOR_TEXT_SEC;
    if (g_w_xray_tab == 0) {
      const TelFlowEntry *f = &s_flows[i];
      ui_pill_badge(rx + 8, iy + 3, w_dir_short(f->direction), 7, w_dir_color(f->direction));
      if (f->ti_hit) lc = COLOR_RED;
      char pinfo[80] = "";
      if (f->process_name[0])
        snprintf(pinfo, sizeof(pinfo), "  proc=%s(%u/%s)", f->process_name, f->process_pid, f->username);
      snprintf(line, sizeof(line), "%s:%u -> %s:%u  [%s · %s · %llu pkts · %llu B]%s",
               f->src_ip, f->src_port, f->dst_ip, f->dst_port,
               f->proto == 6 ? "TCP" : (f->proto == 17 ? "UDP" : "IP"),
               f->source, (unsigned long long)f->packets, (unsigned long long)f->bytes, pinfo);
      ui_clip_text(rx + 46, iy + 6, 7, lc, rw - 60, line);
    } else if (g_w_xray_tab == 1) {
      const TelDnsEntry *d = &s_dns[i];
      if (d->ti_hit) lc = COLOR_RED;
      else if (d->dga_suspect) lc = COLOR_ORANGE;
      snprintf(line, sizeof(line), "%s  ->  %s  [%s · %s · H=%.2f%s · %s%s%s]",
               d->src_ip, d->query, d->qtype, d->rcode, d->entropy,
               d->dga_suspect ? " DGA?" : "", d->source,
               d->process_name[0] ? " proc=" : "", d->process_name);
      ui_clip_text(rx + 10, iy + 6, 7, lc, rw - 24, line);
    } else if (g_w_xray_tab == 2) {
      const TelTlsEntry *t = &s_tls[i];
      ui_pill_badge(rx + 8, iy + 3, w_dir_short(t->direction), 7, w_dir_color(t->direction));
      if (t->ti_hit) lc = COLOR_RED;
      snprintf(line, sizeof(line), "%s -> %s:%u  SNI=%s  JA3=%.12s  JA4=%s  JA3S=%.12s  %s",
               t->src_ip, t->dst_ip, t->dst_port, t->sni[0] ? t->sni : "-",
               t->ja3[0] ? t->ja3 : "-", t->ja4[0] ? t->ja4 : "-",
               t->ja3s[0] ? t->ja3s : "-", t->cert_note);
      ui_clip_text(rx + 46, iy + 6, 7, lc, rw - 60, line);
    } else if (g_w_xray_tab == 3) {
      const TelHttpEntry *h = &s_http[i];
      ui_pill_badge(rx + 8, iy + 3, w_dir_short(h->direction), 7, w_dir_color(h->direction));
      snprintf(line, sizeof(line), "%s -> %s:%u  %s %s%s  UA=%s",
               h->src_ip, h->dst_ip, h->dst_port, h->method, h->host, h->uri, h->user_agent);
      ui_clip_text(rx + 46, iy + 6, 7, COLOR_TEXT_SEC, rw - 60, line);
    } else {
      const TelSmbEntry *s = &s_smb[i];
      ui_pill_badge(rx + 8, iy + 3, w_dir_short(s->direction), 7, w_dir_color(s->direction));
      ui_pill_badge(rx + 46, iy + 3, s->service, 7, COLOR_ORANGE);
      snprintf(line, sizeof(line), "%s -> %s:%u  %s", s->src_ip, s->dst_ip, s->dst_port, s->detail);
      ui_clip_text(rx + 106, iy + 6, 7, COLOR_TEXT_SEC, rw - 120, line);
    }
  }
  EndScissorMode();
  if (max_sc > 0)
    draw_custom_scrollbar((float)(rx + rw - 6), (float)top, 5.0f,
                          (float)rows_h, content_h, &g_scroll_xray);
}

/* ===== Unified Rules, Muted Alerts & Traffic Baseline Panel ===== */
static void w_draw_rules_and_baseline(int rx, int py, int rw, int rem_h) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)rw, (float)rem_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));
  if (w_draw_mode_bar(rx, py)) return;
  DrawRectangle(rx + 6, py + 30, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));

  /* Top Half: Muted / Ignored Alerts (FP Suppression) */
  int y = py + 38;
  int top_h = (rem_h - 56) / 2;
  if (top_h < 120) top_h = 120;

  IdsSuppressRule rules[64];
  int rn = ids_suppress_list(rules, 64);
  ui_section_header(rx + 10, y, rw - 20, "MUTED ALERTS (FALSE POSITIVE LIST)",
                    COLOR_AMBER, TextFormat("%d rules", rn), COLOR_TEXT_DIM);
  y += 22;

  /* Simple 1-row Add Mute Rule */
  int sw1 = (rw - 120) * 45 / 100;
  int sw2 = (rw - 120) * 25 / 100;
  int sw3 = (rw - 120) - sw1 - sw2 - 12;
  Rectangle r_sig = {(float)(rx + 10), (float)y, (float)sw1, 22.0f};
  Rectangle r_ip  = {(float)(rx + 14 + sw1), (float)y, (float)sw2, 22.0f};
  Rectangle r_rsn = {(float)(rx + 18 + sw1 + sw2), (float)y, (float)sw3, 22.0f};
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (CheckCollisionPointRec(GetMousePosition(), r_sig)) g_sup_edit = 1;
    else if (CheckCollisionPointRec(GetMousePosition(), r_ip)) g_sup_edit = 2;
    else if (CheckCollisionPointRec(GetMousePosition(), r_rsn)) g_sup_edit = 3;
    else g_sup_edit = 0;
  }
  ui_textbox(r_sig, g_sup_sig, (int)sizeof(g_sup_sig), g_sup_edit == 1);
  if (!g_sup_sig[0] && g_sup_edit != 1) ui_clip_text(rx + 16, y + 6, 7, COLOR_TEXT_DIM, sw1 - 10, "Alert name to mute...");
  ui_textbox(r_ip, g_sup_ip, (int)sizeof(g_sup_ip), g_sup_edit == 2);
  if (!g_sup_ip[0] && g_sup_edit != 2) ui_clip_text(rx + 20 + sw1, y + 6, 7, COLOR_TEXT_DIM, sw2 - 10, "Device IP (or *)");
  ui_textbox(r_rsn, g_sup_rsn, (int)sizeof(g_sup_rsn), g_sup_edit == 3);
  if (!g_sup_rsn[0] && g_sup_edit != 3) ui_clip_text(rx + 24 + sw1 + sw2, y + 6, 7, COLOR_TEXT_DIM, sw3 - 10, "Note");
  if (ui_btn_primary((Rectangle){(float)(rx + rw - 86), (float)y, 76.0f, 22.0f},
                     "+ MUTE", g_sup_sig[0] != '\0', 7)) {
    ids_suppress_add(g_sup_sig, g_sup_ip[0] ? g_sup_ip : "*", "",
                     g_sup_rsn[0] ? g_sup_rsn : "Muted by user");
    g_sup_sig[0] = '\0'; g_sup_ip[0] = '\0'; g_sup_rsn[0] = '\0'; g_sup_edit = 0;
    mon_notice_set("Alert muted");
  }
  y += 28;

  int list_h = top_h - 52;
  if (list_h < 50) list_h = 50;
  Rectangle lbox = {(float)(rx + 10), (float)y, (float)(rw - 20), (float)list_h};
  DrawRectangleRounded(lbox, 0.03f, 4, COLOR_TERMINAL_BG);
  if (rn == 0) {
    ui_clip_text(rx + 20, y + 12, 8, COLOR_TEXT_DIM, rw - 40,
                 "No muted alerts. Select any alert in ALERTS and click SUPPRESS to silence false positives.");
  } else {
    const int rh = 24;
    float ch = (float)(rn * rh + 6), msc = ch - (float)list_h;
    if (msc < 0.0f) msc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lbox)) {
      float wh = GetMouseWheelMove();
      if (wh != 0.0f) g_scroll_sup -= wh * 28.0f;
    }
    if (g_scroll_sup < 0.0f) g_scroll_sup = 0.0f;
    if (g_scroll_sup > msc) g_scroll_sup = msc;
    BeginScissorModeScaled(rx + 12, y + 2, rw - 28, list_h - 4);
    for (int i = 0; i < rn; i++) {
      int ry0 = y + 4 + i * rh - (int)g_scroll_sup;
      if (ry0 + rh < y || ry0 > y + list_h) continue;
      int w_sig = (rw - 120) * 45 / 100;
      ui_clip_text(rx + 16, ry0 + 4, 8, COLOR_TEXT, w_sig, rules[i].sig_pattern);
      ui_clip_text(rx + 24 + w_sig, ry0 + 4, 7, COLOR_ACCENT2, 110, rules[i].host_ip[0] ? rules[i].host_ip : "*");
      if (ui_action_btn((Rectangle){(float)(rx + rw - 80), (float)(ry0 + 1), 62.0f, 19.0f},
                        "REMOVE", COLOR_RED, 1, 7)) {
        ids_suppress_remove(rules[i].id);
        break;
      }
    }
    EndScissorMode();
  }

  /* Bottom Half: Normal Traffic Learning (Behavioral Baseline — plain language) */
  int by = y + list_h + 14;
  int bh = (py + rem_h - 10) - by;
  if (bh < 80) return;

  BehaviorStats bs;
  behavior_get_stats(&bs);
  ui_section_header(rx + 10, by, rw - 240, "BEHAVIOR LEARNING (UNUSUAL TRAFFIC DETECTION)",
                    COLOR_GREEN, TextFormat("%d devices · %llu anomalies",
                    bs.profiled_hosts, (unsigned long long)bs.anomalies_raised), COLOR_TEXT_DIM);

  int bx = rx + rw - 10;
  if (ui_action_btn((Rectangle){(float)(bx - 64), (float)(by - 2), 64.0f, 20.0f}, "RESET", COLOR_RED, 1, 7)) {
    behavior_reset();
    mon_notice_set("Behavior baseline reset");
  }
  bx -= 70;
  if (ui_toggle_chip((Rectangle){(float)(bx - 68), (float)(by - 2), 68.0f, 20.0f},
                     "24h Learn", bs.learning_sec >= 86400, COLOR_ACCENT2, 1, 7))
    behavior_set_params(86400, 5, 10ULL * 1024 * 1024);
  bx -= 74;
  if (ui_toggle_chip((Rectangle){(float)(bx - 60), (float)(by - 2), 60.0f, 20.0f},
                     "Instant", bs.learning_sec == 0, COLOR_GREEN, 1, 7))
    behavior_set_params(0, 5, 2ULL * 1024 * 1024);

  int bly = by + 24;
  int blh = (py + rem_h - 10) - bly;
  if (blh < 36) return;
  Rectangle bbox = {(float)(rx + 10), (float)bly, (float)(rw - 20), (float)blh};
  DrawRectangleRounded(bbox, 0.03f, 4, COLOR_TERMINAL_BG);

  StorageBehProfile profs[64];
  int pn = storage_is_ready() ? storage_load_behavior_profiles(profs, 64) : 0;
  if (pn == 0) {
    ui_clip_text(rx + 20, bly + 12, 8, COLOR_TEXT_DIM, rw - 40,
                 "Automatically learns each device's normal upload volume and internal connections, then alerts on spikes.");
  } else {
    float pch = (float)(pn * 22 + 8), pmax = pch - (float)blh;
    if (pmax < 0.0f) pmax = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), bbox)) {
      float mw = GetMouseWheelMove();
      if (mw != 0.0f) g_scroll_beh_p -= mw * 28.0f;
    }
    if (g_scroll_beh_p < 0.0f) g_scroll_beh_p = 0.0f;
    if (g_scroll_beh_p > pmax) g_scroll_beh_p = pmax;
    BeginScissorModeScaled(rx + 12, bly + 2, rw - 28, blh - 4);
    for (int i = 0; i < pn; i++) {
      int y0 = bly + 4 + i * 22 - (int)g_scroll_beh_p;
      if (y0 + 22 < bly || y0 > bly + blh) continue;
      char ln[128];
      snprintf(ln, sizeof(ln), "%-15.15s   Normal upload: %.1f KB   (%d samples)",
               profs[i].host_ip, profs[i].upload_mean / 1024.0, profs[i].samples);
      ui_clip_text(rx + 18, y0 + 4, 7, COLOR_TEXT_SEC, rw - 36, ln);
    }
    EndScissorMode();
  }
}

/* ========== Ana WARDEN Paneli ========== */
void draw_panel_warden(int W, int H) {
  w_refresh_snapshots();

  int y0      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int total_h = H - y0 - pad;
  if (total_h < 220) total_h = 220;

  /* 1) Sol Bolge: Motor Ozeti + Filtre + Tehdit Haritasi */
  int left_w = (W < 1040) ? 290 : 312;
  w_draw_left(pad, y0, left_w, total_h);

  /* 2) Sag Bolge: 4'lu Onem Karti + Alarm Tablosu + Detay Karti */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 300) rw = 300;

  /* Ham sayaclar (severity filtresinden BAGIMSIZ — kartlar sifirlanmaz;
   * g_w_scope_only==0 iken tum canli + kayitli alarmlar her zaman gorunur) */
  int cnt_kritik = 0, cnt_yuksek = 0, cnt_orta = 0, cnt_dusuk = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    IdsGuiAlert *va = &g_ids_alerts_snapshot[i];
    if (g_w_scope_only) {
      int is_remote = (va->sensor_id[0] != '\0' && strcmp(va->sensor_id, "local") != 0);
      if (!is_remote && !mon_list_has(va->src_ip) && !mon_list_has(va->dst_ip)) continue;
    }
    if (g_w_hide_fp && va->status == IDS_ALERT_STATUS_FALSEPOS) continue;
    if (g_w_dir_filter > 0 && va->direction != (uint8_t)g_w_dir_filter) continue;
    AshSeverity sv = ash_sev_parse(va->severity);
    if (sv == ASH_SEV_CRITICAL) cnt_kritik++;
    else if (sv == ASH_SEV_HIGH) cnt_yuksek++;
    else if (sv == ASH_SEV_MEDIUM) cnt_orta++;
    else cnt_dusuk++;
  }

  /* 2a) Ust 4'lu kompakt onem karti (tiklaninca filtre ac/kapa) */
  int top_h = 56;
  int cgap = 8;
  int cw = (rw - cgap * 3) / 4;
  struct { const char *label; const char *sub; int val; Color col; } cats[4] = {
    { "CRITICAL", "Immediate action", cnt_kritik, COLOR_RED },
    { "HIGH",     "Priority review",  cnt_yuksek, COLOR_ORANGE },
    { "MEDIUM",   "Monitor closely",  cnt_orta,   COLOR_YELLOW },
    { "LOW",      "Informational",    cnt_dusuk,  COLOR_GREEN },
  };
  for (int i = 0; i < 4; i++) {
    int cx = rx + i * (cw + cgap);
    int wcard = (i == 3) ? (rx + rw - cx) : cw;
    Rectangle cr = {(float)cx, (float)y0, (float)wcard, (float)top_h};
    char nbuf[16];
    snprintf(nbuf, sizeof(nbuf), "%d", cats[i].val);
    draw_stat_card(cr, cats[i].label, nbuf, cats[i].col, cats[i].sub);

    int active = (g_ids_sev_filter == i);
    int hov = CheckCollisionPointRec(GetMousePosition(), cr);
    if (active) {
      DrawRectangleRoundedLinesEx(cr, ui_roundness(cr, 4.0f), 6, 1.2f,
                                  ui_alpha(COLOR_ACCENT, 185));
    } else if (hov) {
      DrawRectangleRoundedLinesEx(cr, ui_roundness(cr, 4.0f), 6, 1.0f,
                                  ui_alpha(COLOR_BORDER, 210));
    }
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      g_ids_sev_filter = active ? -1 : i;
      g_scroll_alerts = 0;
      ids_rebuild_alert_view();
    }
  }

  /* Gorunum listesi: kapsam + severity + direction + arama + FP gizle */
  int view_raw[IDS_MAX_GUI_ALERTS];
  int view_n = 0;
  for (int i = 0; i < g_ids_alert_view_count; i++) {
    int raw = g_ids_alert_map[i];
    IdsGuiAlert *al = &g_ids_alerts_snapshot[raw];
    if (g_w_hide_fp && al->status == IDS_ALERT_STATUS_FALSEPOS) continue;
    if (g_w_dir_filter > 0 && al->direction != (uint8_t)g_w_dir_filter) continue;
    if (!w_alert_matches_search(al)) continue;
    view_raw[view_n++] = raw;
  }

  /* Secili alarm gorunumde mi kontrol et; yoksa ve kapatilmadiysa en yeniyi sec */
  int sel_valid = 0;
  if (g_w_sel_raw >= 0) {
    for (int i = 0; i < view_n; i++) {
      if (view_raw[i] == g_w_sel_raw) { sel_valid = 1; break; }
    }
  }
  if (!sel_valid) {
    if (view_n > 0 && !g_w_detail_closed) {
      g_w_sel_raw = view_raw[view_n - 1]; /* en yeni alarm */
      sel_valid = 1;
    } else {
      g_w_sel_raw = -1;
    }
  }

  int py = y0 + top_h + gap;
  int rem_h = (y0 + total_h) - py;
  if (g_w_right_mode == 1) {
    w_draw_xray_panel(rx, py, rw, rem_h);
    return;
  }
  if (g_w_right_mode == 2 || g_w_right_mode == 3) {
    w_draw_rules_and_baseline(rx, py, rw, rem_h);
    return;
  }
  int det_h = (sel_valid && rem_h >= 290) ? 180 : 0;
  int tbl_h = det_h > 0 ? (rem_h - det_h - gap) : rem_h;

  /* 2b) Tehdit Alarmlari Tablosu */
  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)rw, (float)tbl_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  /* Baslik + sade 3-mod gecisi + TEMIZLE */
  {
    if (w_draw_mode_bar(rx, py)) return;
    int bx = rx + 318;
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", view_n);
    bx += ui_pill_badge(bx, py + 7, cnt, 7,
                        view_n > 0 ? COLOR_RED : COLOR_TEXT_DIM) + 8;

    int clrw = ui_text_w("CLEAR", 7) + 18;
    Rectangle clr_btn = {(float)(rx + rw - 10 - clrw), (float)(py + 6),
                         (float)clrw, 20.0f};
    if (ui_action_btn(clr_btn, "CLEAR", COLOR_RED, g_ids_alert_count > 0, 7)) {
      ids_clear_alerts();
      if (storage_is_ready()) storage_clear_alerts();
      g_ids_alert_count =
          ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
      ids_rebuild_alert_view();
      g_w_sel_raw = -1;
      g_w_note_loaded_raw = -1;
      g_scroll_alerts = 0;
      view_n = 0;
      sel_valid = 0;
    }

    if (g_w_search[0]) {
      char fb[80];
      snprintf(fb, sizeof(fb), "FILTER: %s  x", g_w_search);
      int fw = ui_text_w(fb, 7) + 14;
      if (bx + fw < (int)clr_btn.x - 8) {
        Rectangle fr = {(float)bx, (float)(py + 6), (float)fw, 20.0f};
        if (ui_action_btn(fr, fb, COLOR_ACCENT2, 1, 7)) {
          g_w_search[0] = '\0';
          g_scroll_alerts = 0;
        }
      }
    }
  }

  DrawRectangle(rx + 6, py + 30, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int show_conf = (rw >= 640);
  int c_sev  = rx + 10;
  int c_dir  = rx + 70;
  int c_time = rx + 104;
  int c_sig  = rx + 184;
  int c_del  = rx + rw - 30;
  int c_st   = c_del - 62;
  int c_conf = show_conf ? (c_st - 46) : c_st;
  int c_risk = c_conf - 46;
  int mid_avail = c_risk - c_sig - 12;
  if (mid_avail < 40) mid_avail = 40;
  int sig_w  = (mid_avail * 46) / 100;
  if (sig_w < 60) sig_w = mid_avail / 2;
  int c_flow = c_sig + sig_w + 8;
  int flow_w = c_risk - c_flow - 8;
  if (flow_w < 0) flow_w = 0;

  int hy = py + 35;
  DrawTextC("SEV", c_sev, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("DIR", c_dir, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("TIME", c_time, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("SIGNATURE / MITRE", c_sig, hy, 7, COLOR_ACCENT2);
  if (flow_w > 30) DrawTextC("ATTACKER -> TARGET", c_flow, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("RISK", c_risk, hy, 7, COLOR_TEXT_DIM);
  if (show_conf) DrawTextC("CONF", c_conf, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("STATUS", c_st, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(rx + 6, hy + 13, rw - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int top = hy + 16;
  int rows_h = tbl_h - (top - py) - 6;
  if (rows_h < 24) rows_h = 24;

  int removed_raw = -1;

  if (view_n == 0) {
    int midx = rx + rw / 2;
    int midy = top + rows_h / 2 - 12;
    int max_ew = rw - 24;
    draw_shield_icon((float)midx, (float)(midy - 8), 26.0f,
                     ui_alpha(COLOR_GREEN, 24), COLOR_GREEN);
    const char *m1 = (g_ids_alert_count > 0 && (g_w_search[0] || g_ids_sev_filter >= 0 || g_w_dir_filter > 0 || g_w_hide_fp || g_w_scope_only))
                         ? "No threat alerts match the current filter."
                         : "No threat alerts recorded.";
    int m1w = ui_text_w(m1, 10);
    int m1x = (m1w < max_ew) ? (midx - m1w / 2) : (rx + 12);
    ui_clip_text(m1x, midy + 18, 10, COLOR_GREEN, max_ew, m1);
    const char *m2;
    if (g_ids_alert_count > 0 && g_w_scope_only)
      m2 = "Watchlist-only filter is active — turn it off on the left to view all alerts.";
    else if (g_ids_alert_count > 0)
      m2 = "Clear search or severity filters on the left to view all alerts.";
    else if (!(g_capture_all || g_capture_active_ip[0]))
      m2 = "IDS standing by — click START in the top bar or connect a Sensor.";
    else
      m2 = "Monitoring active — no suspicious activity detected yet.";
    int m2w = ui_text_w(m2, 8);
    int m2x = (m2w < max_ew) ? (midx - m2w / 2) : (rx + 12);
    ui_clip_text(m2x, midy + 36, 8, COLOR_TEXT_DIM, max_ew, m2);
  } else {
    int row_h = 26;
    float content_h = (float)(view_n * row_h);
    float max_sc = content_h - (float)rows_h;
    if (max_sc < 0) max_sc = 0;
    if (g_scroll_alerts > max_sc) g_scroll_alerts = max_sc;
    if (g_scroll_alerts < 0) g_scroll_alerts = 0;

    Rectangle area = {(float)rx, (float)top, (float)rw, (float)rows_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_scroll_alerts -= GetMouseWheelMove() * 32.0f;
      if (g_scroll_alerts < 0) g_scroll_alerts = 0;
      if (g_scroll_alerts > max_sc) g_scroll_alerts = max_sc;
    }

    BeginScissorModeScaled(rx + 2, top, max_sc > 0 ? (rw - 10) : (rw - 4),
                           rows_h);
    for (int vi = view_n - 1; vi >= 0; vi--) {
      int draw_i = view_n - 1 - vi;
      int iy = top + draw_i * row_h - (int)g_scroll_alerts;
      if (iy + row_h < top || iy > top + rows_h) continue;

      int raw = view_raw[vi];
      IdsGuiAlert *al = &g_ids_alerts_snapshot[raw];
      Color sc = severity_color(al->severity);
      int is_sel = (raw == g_w_sel_raw);

      int row_w = rw - (max_sc > 0 ? 16 : 8);
      Rectangle rr = {(float)(rx + 4), (float)iy, (float)row_w, (float)row_h};
      int hov = CheckCollisionPointRec(GetMousePosition(), rr);

      if (is_sel) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangle((int)rr.x, iy + 2, 2, row_h - 4, sc);
      } else if (hov) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, (Color){255, 255, 255, 8});
      } else if (draw_i & 1) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, (Color){255, 255, 255, 3});
      }

      /* Onem & Yon rozetleri */
      ui_pill_badge(c_sev, iy + 5, sev_tr(al->severity), 7, sc);
      ui_pill_badge(c_dir, iy + 5, w_dir_short(al->direction), 7, w_dir_color(al->direction));

      /* Zaman (bugunse HH:MM:SS, gecmisse MM-DD HH:MM) */
      ui_clip_text(c_time, iy + 8, 7, COLOR_TEXT_DIM, 74, al->timestamp);

      /* Imza + MITRE ID + PCAP gostergesi */
      Color sigc = (al->status == IDS_ALERT_STATUS_FALSEPOS)
                       ? COLOR_TEXT_DIM
                       : COLOR_TEXT;
      int has_ev_pcap = (al->evidence_pcap[0] != '\0' && FileExists(al->evidence_pcap));
      int sig_lim = sig_w - (has_ev_pcap ? 38 : 0);
      if (sig_lim < 40) sig_lim = sig_w;
      char sigdisp[96];
      if (al->mitre_id[0])
        snprintf(sigdisp, sizeof(sigdisp), "%s [%s]", al->sig_name, al->mitre_id);
      else
        snprintf(sigdisp, sizeof(sigdisp), "%s", al->sig_name);
      ui_clip_text(c_sig, iy + 7, 8, sigc, sig_lim, sigdisp);
      if (has_ev_pcap && sig_w > 70)
        ui_pill_badge(c_sig + sig_w - 34, iy + 5, "PCAP", 7, COLOR_GREEN);

      /* Saldirgan -> Hedef */
      const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
      uint16_t a_port  = al->port_owner_attacker ? al->dst_port : al->src_port;
      const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
      uint16_t v_port  = al->port_owner_attacker ? al->src_port : al->dst_port;
      char fbuf[140];
      snprintf(fbuf, sizeof(fbuf), "%s:%u → %s:%u", a_ip, a_port, v_ip, v_port);
      ui_clip_text(c_flow, iy + 8, 7, COLOR_TEXT_SEC, flow_w, fbuf);

      char rbuf[16];
      snprintf(rbuf, sizeof(rbuf), "%.0f%%", al->score * 100.0);
      DrawTextC(rbuf, c_risk, iy + 8, 8, sc);

      if (show_conf) {
        char cbuf[16];
        snprintf(cbuf, sizeof(cbuf), "%u%%", (unsigned)al->confidence);
        Color cc = al->confidence >= 80 ? COLOR_GREEN
                                        : (al->confidence >= 50 ? COLOR_ACCENT2
                                                                : COLOR_TEXT_DIM);
        DrawTextC(cbuf, c_conf, iy + 8, 8, cc);
      }

      /* Triyaj durumu */
      ui_pill_badge(c_st, iy + 5, w_status_short(al->status), 7,
                    w_status_color(al->status));

      /* Satir silme (X) */
      Rectangle db = {(float)c_del, (float)(iy + 4), 18.0f, 18.0f};
      int over_d = CheckCollisionPointRec(GetMousePosition(), db);
      if (ui_btn_ghost(db, "x", 1, 1, 8)) {
        removed_raw = raw;
        break;
      }

      if (hov && !over_d && !ui_input_locked() &&
          IsMouseButtonPressed(MOUSE_BUTTON_RIGHT)) {
        ui_host_cmenu_open(al->src_ip, "", GetMousePosition());
      }
      if (hov && !over_d && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_w_sel_raw = raw;
        g_w_detail_closed = 0;
      }
    }
    EndScissorMode();

    if (max_sc > 0)
      draw_custom_scrollbar((float)(rx + rw - 6), (float)top, 5.0f,
                            (float)rows_h, content_h, &g_scroll_alerts);
  }

  /* 2c) Secili Alarm Detayi + Kanitlar + Triyaj */
  if (det_h > 0 && sel_valid && removed_raw < 0) {
    w_draw_detail(rx, py + tbl_h + gap, rw, det_h, g_w_sel_raw, &removed_raw);
  }

  /* Tek alarm silme sonrasi snapshot'i yenile */
  if (removed_raw >= 0) {
    ids_remove_alert(removed_raw);
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();
    if (g_w_sel_raw == removed_raw) g_w_sel_raw = -1;
    else if (g_w_sel_raw > removed_raw) g_w_sel_raw--;
  }
}
