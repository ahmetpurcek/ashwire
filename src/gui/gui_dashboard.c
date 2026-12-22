/*
 * gui_dashboard.c — Dashboard, header, sekmeler, cihaz/panel cizimleri, capture
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"
#include "passive_discovery.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "probe_client.h"
#include <stdlib.h>

/* ===== Modul durumu ===== */
ScanResults g_scan;
ScanLog g_scanlog;
static float g_scroll_devices = 0;
char g_selected_device_ip[MAX_IP_LEN] = {0};
double g_last_refresh = -10.0;
float g_scroll_device_detail = 0;
char g_capture_active_ip[MAX_IP_LEN] = {0}; /* aktif trafik izleme yapilan cihaz */
int g_capture_all = 0; /* tum ag izleme (ARP spoof + full_monitor) aktif */
char g_capture_iface[MAX_IFACE_LEN] = {0}; /* izlemenin actigi arayuz (failover icin) */
static ArpBlockSnapshot g_arp_block;     /* Agdan Kesme (ARP) engel listesi */
static float g_scroll_blk = 0;           /* engellenen cihazlar listesi scroll */
static float g_scroll_mon_list = 0;
static float g_scroll_scanlog = 0;       /* tarama kayitlari scroll */
static float g_scroll_dash_alerts = 0;   /* son alarmlar listesi scroll */
static char  g_dash_filter[64] = {0};    /* sol cihaz listesi arama filtresi */
static int   g_dash_filter_edit = 0;

/* --- NIC / CIDR / PPS Ayar Modali & Pasif Kesif Modali (Sprint 1 GUI) --- */
static int           g_dash_cfg_open = 0;
static int           g_dash_cfg_just_opened = 0;
static PlatformIface g_dash_ifaces[32];
static int           g_dash_iface_n = 0;
static float         g_dash_iface_scroll = 0;
static char          g_dash_cidr_in[48] = {0};
static char          g_dash_pps_in[16] = "400";
static int           g_dash_cidr_edit = 0;
static int           g_dash_pps_edit = 0;

static int           g_dash_passive_open = 0;
static int           g_dash_passive_just_opened = 0;
static int           g_dash_dai_notified = 0;
static PassiveHost  *g_dash_ph_cache = NULL;
static int           g_dash_ph_n = 0;
static double        g_dash_ph_ts = -10.0;

static void *dash_rescan_thread(void *arg) {
  (void)arg;
  scanner_full_scan();
  return NULL;
}

static void dash_trigger_rescan(void) {
  platform_thread_t t;
  if (platform_thread_create(&t, dash_rescan_thread, NULL) == 0)
    platform_thread_detach(t);
}

static void dash_refresh_passive_cache(void) {
  double now = GetTime();
  if (now - g_dash_ph_ts < 1.5) return;
  g_dash_ph_ts = now;
  if (!g_dash_ph_cache)
    g_dash_ph_cache = (PassiveHost *)calloc(256, sizeof(PassiveHost));
  if (!g_dash_ph_cache) return;
  g_dash_ph_n = passive_discovery_snapshot(g_dash_ph_cache, 256);
}

static const PassiveHost *dash_find_passive_host(const char *ip, const char *mac) {
  dash_refresh_passive_cache();
  if (!g_dash_ph_cache || g_dash_ph_n <= 0) return NULL;
  for (int i = 0; i < g_dash_ph_n; i++) {
    if (ip && ip[0] && g_dash_ph_cache[i].ip[0] &&
        strcmp(g_dash_ph_cache[i].ip, ip) == 0)
      return &g_dash_ph_cache[i];
    if (mac && mac[0] && g_dash_ph_cache[i].mac[0] &&
        strcasecmp(g_dash_ph_cache[i].mac, mac) == 0)
      return &g_dash_ph_cache[i];
  }
  return NULL;
}

static void dash_open_netcfg(void) {
  g_dash_iface_n = platform_list_interfaces(g_dash_ifaces, 32);
  g_dash_iface_scroll = 0;
  scanner_get_cidr(g_dash_cidr_in, (int)sizeof(g_dash_cidr_in));
  snprintf(g_dash_pps_in, sizeof(g_dash_pps_in), "%d", scanner_get_pps());
  g_dash_cidr_edit = 0;
  g_dash_pps_edit = 0;
  g_dash_passive_open = 0;
  g_dash_cfg_open = 1;
  g_dash_cfg_just_opened = 1;
}

/* ===== Dosya ici prototipler ===== */
static const char *mon_list_mac_of(const char *ip);
static int  dash_ci_contains(const char *hay, const char *needle);
static int  dash_dev_matches(const Device *d);
static void draw_dash_devices_panel(int x, int y, int w, int h, int blk_eng);
static void draw_mon_list_panel(int rx, int ry, int rw, int rh);
static void draw_blocked_list_panel(int x, int y, int w, int h, int blk_eng);
static void draw_right_panel_logs(int rx, int ry, int rw, int rh);
static void draw_right_panel_device(int rx, int ry, int rw, int rh);
static void dash_draw_netcfg_modal(int W, int H);
static void dash_draw_passive_modal(int W, int H);

int gui_dashboard_modal_open(void) {
  return (g_dash_cfg_open || g_dash_passive_open);
}

static int           g_dash_mid_tab = 0; /* 0=WATCHLIST, 1=BLOCKED, 2=SCAN LOGS */

void dash_open_netcfg_ext(void) {
  g_active_tab = TAB_DASHBOARD;
  dash_open_netcfg();
}

void dash_open_passive_ext(void) {
  g_active_tab = TAB_DASHBOARD;
  g_dash_cfg_open = 0;
  g_dash_passive_open = 1;
  g_dash_passive_just_opened = 1;
}

/* ========== Birlesik HUD Ust Baslik (Eski Temiz Ust Panel — 9 Sekme) ========== */
void draw_header(int W) {
  const int H = GUI_HEADER_H;
  DrawRectangle(0, 0, W, H, COLOR_HEADER_BG);
  DrawRectangle(0, H - 1, W, 1, ui_alpha(COLOR_BORDER, 140));

  /* Sol: AW vektor logosu + ASHWIRE + dikey ayrac */
  draw_ashwire_logo(14.0f, 10.0f, 28.0f, 21.0f);
  DrawTextBold("ASHWIRE", 48, 14, 14, 1.4f, COLOR_TEXT);
  int div_x = 48 + ui_bold_w_sp("ASHWIRE", 14, 1.4f) + 12;
  DrawRectangle(div_x, 12, 1, H - 24, ui_alpha(COLOR_BORDER, 95));
  int left_end = div_x + 14;

  /* Sag kume (soldan saga): [IDLE/MONITORING] [START/STOP] | [AI] | [SETTINGS] | [Saat] */
  char clock[16];
  time_now_hms(clock, sizeof(clock));
  int cw = ui_text_w(clock, 10);
  int cw_fixed = ui_text_w("88:88:88", 10);
  if (cw > cw_fixed) cw_fixed = cw;

  int clock_x     = W - cw_fixed - 12 + (cw_fixed - cw) / 2;
  int clock_led_x = W - cw_fixed - 21;
  int div3_x      = clock_led_x - 10;

  int set_w       = ui_text_w("SETTINGS", 7) + 16;
  Rectangle set_btn  = {(float)(div3_x - 8 - set_w), 10.0f, (float)set_w, 22.0f};
  int div2_x      = (int)set_btn.x - 8;

  int ai_w        = 34;
  Rectangle ai_btn   = {(float)(div2_x - 8 - ai_w), 10.0f, (float)ai_w, 22.0f};
  int div1_x      = (int)ai_btn.x - 8;

  int mon_w       = 62;
  Rectangle mon_btn  = {(float)(div1_x - 8 - mon_w), 10.0f, (float)mon_w, 22.0f};

  int monitoring = (g_capture_all || g_capture_active_ip[0]);
  Color stc = (g_ids.running && monitoring) ? COLOR_GREEN : COLOR_TEXT_DIM;
  const char *stt = (g_ids.running && monitoring) ? "MONITORING" : "IDLE";
  int stw = ui_text_w(stt, 7);
  int stx = (int)mon_btn.x - 10 - stw;
  int fixed_right_bound = (int)mon_btn.x - 10;

  /* Ust sekme sirasi (orijinal temiz Ashwire sirasi + SENSORS) */
  static const struct { GuiTab tab; const char *lbl; } nav[TAB_COUNT] = {
    { TAB_DASHBOARD, "DASHBOARD" },
    { TAB_ATLAS,     "ATLAS"     },
    { TAB_WARDEN,    "WARDEN"    },
    { TAB_SENSORS,   "SENSORS"   },
    { TAB_SIPHON,    "SIPHON"    },
    { TAB_SONAR,     "SONAR"     },
    { TAB_ARBITER,   "ARBITER"   },
    { TAB_AEGIS,     "AEGIS"     },
    { TAB_DOSSIER,   "DOSSIER"   },
  };

  AegisStats aegis_hdr;   aegis_get_stats(&aegis_hdr);
  AgentServerStats ast;   agent_server_get_stats(&ast);
  FlowCollectorStats fst; flow_collector_get_stats(&fst);
  ProbeClientState pst;   probe_client_get_state(&pst);
  int aegis_dot = (aegis_hdr.pending_count > 0 || aegis_hdr.active_count > 0);
  int sens_dot  = (ast.connected_agents > 0 || pst.connected > 0 || fst.running);
  int ward_crit = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    if (g_ids_alerts_snapshot[i].status != IDS_ALERT_STATUS_FALSEPOS &&
        ash_sev_parse(g_ids_alerts_snapshot[i].severity) >= ASH_SEV_HIGH) {
      ward_crit = 1;
      break;
    }
  }

  int font_sz = (W < 1260) ? 9 : 10;
  float tab_sp = 0.5f;
  int tws[TAB_COUNT];
  int sum_tw = 0;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    tws[i] = ui_text_w_sp(nav[i].lbl, font_sz, tab_sp);
    sum_tw += tws[i];
  }
  if (aegis_dot) sum_tw += 10;
  if (sens_dot)  sum_tw += 10;
  if (ward_crit) sum_tw += 10;

  int avail_w = fixed_right_bound - left_end - 12;
  int tab_gap = 16;
  if ((int)TAB_COUNT > 1) {
    int max_gap = (avail_w - sum_tw) / ((int)TAB_COUNT - 1);
    if (max_gap < tab_gap) tab_gap = max_gap;
  }
  if (tab_gap < 8) tab_gap = 8;

  int tx = left_end;
  int hpad = tab_gap / 2 - 1;
  if (hpad > 6) hpad = 6;
  if (hpad < 2) hpad = 2;
  int ty = (H - font_sz) / 2;

  for (int i = 0; i < (int)TAB_COUNT; i++) {
    int tw = tws[i];
    int has_dot = ((nav[i].tab == TAB_AEGIS && aegis_dot) ||
                   (nav[i].tab == TAB_SENSORS && sens_dot) ||
                   (nav[i].tab == TAB_WARDEN && ward_crit));
    int extra = has_dot ? 10 : 0;
    if (tx + tw + extra > fixed_right_bound) break;

    Rectangle hit = {(float)(tx - hpad), 4.0f, (float)(tw + extra + hpad * 2), (float)(H - 8)};
    ui_textsel_register_btn(hit);
    int hover = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), hit);

    Font tf = ui_pick_font(font_sz);
    Color tc = (nav[i].tab == g_active_tab || hover) ? COLOR_TEXT : COLOR_TEXT_DIM;
    if (tf.texture.id > 0 && tf.texture.id != GetFontDefault().texture.id) {
      DrawTextEx(tf, nav[i].lbl, (Vector2){(float)tx, (float)ty}, (float)font_sz, tab_sp, tc);
    } else {
      DrawText(nav[i].lbl, tx, ty, font_sz, tc);
    }

    if (nav[i].tab == g_active_tab) {
      DrawRectangle(tx, H - 2, tw, 2, COLOR_ACCENT);
    }
    if (has_dot) {
      Color dc = (nav[i].tab == TAB_WARDEN) ? COLOR_RED
               : (nav[i].tab == TAB_SENSORS ? COLOR_GREEN
               : (aegis_hdr.pending_count > 0 ? COLOR_ACCENT2 : COLOR_GREEN));
      DrawCircle(tx + tw + 6, ty + font_sz / 2, 2.3f, dc);
    }

    if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      g_active_tab = nav[i].tab;
      if (nav[i].tab == TAB_DASHBOARD) {
        g_scroll_devices = 0;
        g_selected_packet_num = -1;
      }
    }
    tx += tw + extra + tab_gap;
  }
  int tabs_end = tx - tab_gap;

  /* Bosluk yetiyorsa IDLE/MONITORING durumu (asla sekmelerle cakismaz!) */
  if (stx - 16 > tabs_end) {
    DrawCircle(stx - 8, H / 2, 2.5f, stc);
    DrawTextC(stt, stx, (H - 9) / 2, 7, (g_ids.running && monitoring) ? COLOR_TEXT_SEC : COLOR_TEXT_DIM);
  }

  /* START / STOP CTA */
  {
    int mhov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), mon_btn);
    ui_textsel_register_btn(mon_btn);
    float rn = ui_roundness(mon_btn, 4.0f);
    if (monitoring) {
      DrawRectangleRounded(mon_btn, rn, 6, mhov ? (Color){72, 38, 40, 255} : (Color){54, 34, 36, 255});
      DrawRectangleRoundedLinesEx(mon_btn, rn, 6, 1.0f, ui_alpha(COLOR_RED, mhov ? 130 : 75));
    } else {
      DrawRectangleRounded(mon_btn, rn, 6, mhov ? COLOR_CTA_HOVER : COLOR_CTA);
      DrawRectangleRoundedLinesEx(mon_btn, rn, 6, 1.0f, mhov ? ui_alpha(COLOR_ACCENT2, 175) : COLOR_CTA_BORDER);
    }
    const char *mlbl = monitoring ? "STOP" : "START";
    int mlw = ui_text_w(mlbl, 8);
    ui_textsel_push_suppress();
    DrawTextC(mlbl, (int)roundf(mon_btn.x + (mon_btn.width - (float)mlw) * 0.5f),
              (int)roundf(mon_btn.y + (mon_btn.height - 10.0f) * 0.5f), 8,
              monitoring ? (mhov ? COLOR_TEXT : (Color){226, 148, 148, 255})
                         : (mhov ? COLOR_TEXT : COLOR_CTA_TEXT));
    ui_textsel_pop_suppress();
    if (mhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (monitoring) capture_stop_all();
      else capture_start_all();
    }
  }

  DrawRectangle(div1_x, 13, 1, H - 26, ui_alpha(COLOR_BORDER, 90));

  {
    AiConfig aic;
    ai_analyst_get_config(&aic);
    if (ui_toggle_dot(ai_btn, "AI", aic.enabled, COLOR_GREEN, 1, 7)) {
      gui_ai_open_network_overview();
    }
  }

  DrawRectangle(div2_x, 13, 1, H - 26, ui_alpha(COLOR_BORDER, 90));
  if (ui_btn_neutral(set_btn, "SETTINGS", 1, 7)) {
    gui_settings_open(0);
  }

  DrawRectangle(div3_x, 13, 1, H - 26, ui_alpha(COLOR_BORDER, 90));
  DrawCircle(clock_led_x, H / 2, 2.3f, COLOR_GREEN);
  DrawTextC(clock, clock_x, (H - 11) / 2, 10, COLOR_TEXT_SEC);
}

void draw_soc_shell(int W, int H, int sw) {
  (void)H; (void)sw;
  draw_header(W);
}

/* Ust uyari rozeti: panellerden SONRA cizilir (4 sn sonra kendiliginden kaybolur) */
void draw_header_notice(int W) {
  if (arp_spoof_is_running() && arp_spoof_dai_warning()) {
    if (!g_dash_dai_notified) {
      g_dash_dai_notified = 1;
      mon_notice_set("No forwarded traffic in 5s — target idle or switch DAI active");
    }
  } else {
    g_dash_dai_notified = 0;
  }

  if (!g_mon_notice[0] || (GetTime() - g_mon_notice_ts) >= 4.0) return;
  const int H = GUI_HEADER_H;
  int ny = H + 6;
  int nw = ui_text_w(g_mon_notice, 8);
  int bw = nw + 28;
  if (bw > W - 28) bw = W - 28;
  int nx = W - 14 - bw;
  if (nx < 12) nx = 12;
  Rectangle sh = {(float)(nx + 2), (float)(ny + 2), (float)bw, 24.0f};
  Rectangle nb = {(float)nx, (float)ny, (float)bw, 24.0f};
  float rn = ui_roundness(nb, 4.0f);
  DrawRectangleRounded(sh, rn, 4, (Color){0, 0, 0, 120});
  DrawRectangleRounded(nb, rn, 4, COLOR_PANEL);
  DrawRectangleRoundedLinesEx(nb, rn, 4, 1.0f, COLOR_BORDER);
  DrawCircle(nx + 10, ny + 12, 2.6f, COLOR_AMBER);
  ui_clip_text(nx + 18, ny + 7, 8, COLOR_TEXT, bw - 26, g_mon_notice);
}

/* ========== Stat Card (sade notr telemetri karti — kalin sol cizgi yok) ========== */
void draw_stat_card(Rectangle r, const char *label, const char *value,
                    Color valColor, const char *sub) {
  DrawRoundedPanel(r, COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  int compact = (r.height <= 58.0f);
  int val_sz  = compact ? 14 : 18;
  int lbl_y   = (int)r.y + 7;
  int val_y   = (int)r.y + (compact ? 20 : 23);
  int sub_y   = (int)r.y + (compact ? 39 : 46);

  DrawCircle((int)r.x + 12, lbl_y + 4, 2.5f, valColor);
  ui_clip_text((int)r.x + 20, lbl_y, 7, COLOR_TEXT_DIM, (int)r.width - 26,
               label ? label : "");

  ui_clip_text((int)r.x + 11, val_y, val_sz, valColor, (int)r.width - 20,
               value ? value : "-");
  if (sub && sub[0]) {
    ui_clip_text((int)r.x + 11, sub_y, 7, COLOR_TEXT_DIM, (int)r.width - 20,
                 sub);
  }
}

/* Engellenen cihaz listesini motor snapshot'u ile tazele */
void blocklist_refresh(void) { arp_block_get_snapshot(&g_arp_block); }

static const char *mon_list_mac_of(const char *ip) {
  for (int i = 0; i < g_scan.device_count; i++)
    if (strcmp(g_scan.devices[i].ip, ip) == 0) return g_scan.devices[i].mac;
  return NULL;
}

static int dash_ci_contains(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int dash_dev_matches(const Device *d) {
  if (!g_dash_filter[0]) return 1;
  return dash_ci_contains(d->ip, g_dash_filter) ||
         dash_ci_contains(d->mac, g_dash_filter) ||
         dash_ci_contains(d->hostname, g_dash_filter) ||
         dash_ci_contains(d->vendor, g_dash_filter);
}

/* ========== Sol Bolge: Agdaki Cihazlar + Arama/Filtre ========== */
static void draw_dash_devices_panel(int x, int y, int w, int h, int blk_eng) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;

  DrawTextC("LAN HOSTS", cx, cy, 12, COLOR_TEXT);
  {
    const char *st = g_scan.is_scanning ? "SCANNING" : "READY";
    Color sc = g_scan.is_scanning ? COLOR_ACCENT2 : COLOR_GREEN;
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, g_scan.is_scanning);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  int match_idx[MAX_DEVICES];
  int match_n = 0;
  for (int i = 0; i < g_scan.device_count && match_n < MAX_DEVICES; i++) {
    if (dash_dev_matches(&g_scan.devices[i])) match_idx[match_n++] = i;
  }

  char hint[64];
  if (g_dash_filter[0])
    snprintf(hint, sizeof(hint), "%d / %d hosts", match_n, g_scan.device_count);
  else
    snprintf(hint, sizeof(hint), "%d hosts · %d watched", g_scan.device_count,
             g_mon_count);
  ui_section_header(cx, cy, cw, "DISCOVERED", COLOR_ACCENT, hint,
                    COLOR_TEXT_DIM);
  cy += 17;

  {
    int has_f = (g_dash_filter[0] != '\0');
    Rectangle clr_r = {(float)(cx + cw - 22), (float)cy, 22.0f, 23.0f};
    Rectangle fbox = {(float)cx, (float)cy, (float)(has_f ? cw - 26 : cw), 23.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), fbox))
        g_dash_filter_edit = 1;
      else
        g_dash_filter_edit = 0;
    }
    GuiTextBox(fbox, g_dash_filter, (int)sizeof(g_dash_filter),
               g_dash_filter_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dash_filter_edit = 0;
    if (!has_f && !g_dash_filter_edit) {
      DrawTextC("Filter IP, MAC, hostname, vendor...", cx + 7, cy + 7, 7,
                ui_alpha(COLOR_TEXT_DIM, 160));
    }
    if (has_f && ui_action_btn(clr_r, "X", COLOR_RED, 1, 8)) {
      g_dash_filter[0] = '\0';
      g_dash_filter_edit = 0;
      g_scroll_devices = 0;
    }
  }
  cy += 29;

  DrawTextC("HOST / MAC", cx + 4, cy, 7, COLOR_TEXT_DIM);
  {
    const char *rh = "SCOPE / CUT";
    DrawTextC(rh, cx + cw - ui_text_w(rh, 7) - 4, cy, 7, COLOR_TEXT_DIM);
  }
  cy += 14;

  int footer_h = 22;
  int list_h = (y + h - footer_h) - cy;
  if (list_h < 40) list_h = 40;
  Rectangle lb = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(lb, ui_roundness(lb, 4.0f), 6, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lb, ui_roundness(lb, 4.0f), 6, 1.0f, ui_alpha(COLOR_BORDER, 90));

  int item_h = 40;
  float content_h = (float)match_n * item_h + 4.0f;
  float max_scroll = content_h - (float)list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (g_scroll_devices > max_scroll) g_scroll_devices = max_scroll;
  if (g_scroll_devices < 0) g_scroll_devices = 0;

  if (CheckCollisionPointRec(GetMousePosition(), lb) && max_scroll > 0) {
    g_scroll_devices -= GetMouseWheelMove() * 32.0f;
    if (g_scroll_devices < 0) g_scroll_devices = 0;
    if (g_scroll_devices > max_scroll) g_scroll_devices = max_scroll;
  }

  BeginScissorModeScaled(cx + 1, cy + 1,
                         max_scroll > 0 ? (cw - 8) : (cw - 2), list_h - 2);
  if (match_n == 0) {
    const char *empty_msg =
        g_scan.device_count == 0
            ? "Scanning LAN for hosts..."
            : "No hosts match the filter.";
    DrawTextC(empty_msg, cx + 10, cy + 12, 8, COLOR_TEXT_DIM);
  }

  for (int vi = 0; vi < match_n; vi++) {
    int iy = cy + 2 + vi * item_h - (int)g_scroll_devices;
    if (iy + item_h < cy || iy > cy + list_h) continue;

    Device *d = &g_scan.devices[match_idx[vi]];
    int row_w = cw - (max_scroll > 0 ? 12 : 6);
    Rectangle item_r = {(float)(cx + 3), (float)iy, (float)row_w,
                        (float)(item_h - 2)};
    int is_sel   = (strcmp(d->ip, g_selected_device_ip) == 0);
    int is_gw    = (strcmp(d->ip, g_scan.gateway_ip) == 0);
    int is_local = (strcmp(d->ip, g_scan.local_ip) == 0);
    int is_blk   = arp_block_is_blocked(d->ip);
    int mon_act  = mon_list_has(d->ip);
    int hover    = CheckCollisionPointRec(GetMousePosition(), item_r);

    float irn = ui_roundness(item_r, 4.0f);
    if (is_sel) {
      DrawRectangleRounded(item_r, irn, 4, COLOR_SELECTED);
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 6, 2,
                    (int)item_r.height - 12, COLOR_SELECTED_BAR);
      if (is_blk) {
        DrawRectangleRoundedLinesEx(item_r, irn, 4, 1.0f, ui_alpha(COLOR_SELECTED_BAR, 110));
      }
    } else if (is_blk) {
      DrawRectangleRounded(item_r, irn, 4,
                           ui_alpha(COLOR_RED, hover ? 26 : 15));
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 6, 2,
                    (int)item_r.height - 12, COLOR_RED);
    } else if (hover) {
      DrawRectangleRounded(item_r, irn, 4, (Color){255, 255, 255, 9});
    } else if (vi & 1) {
      DrawRectangleRounded(item_r, irn, 4, (Color){255, 255, 255, 3});
    }

    Rectangle tbtn = {item_r.x + item_r.width - 42, (float)(iy + 8), 38, 22};
    Rectangle mbtn = {tbtn.x - 62, (float)(iy + 8), 58, 22};
    int over_mbtn = CheckCollisionPointRec(GetMousePosition(), mbtn);
    int over_tbtn = CheckCollisionPointRec(GetMousePosition(), tbtn);

    if (ui_toggle_dot(mbtn, "WATCH", mon_act, COLOR_GREEN, 1, 7)) {
      mon_list_toggle(d->ip);
      continue;
    }

    int can_toggle = blk_eng && !is_gw && !is_local;
    if (ui_btn_ghost(tbtn, is_blk ? "FIX" : "CUT", !is_blk, can_toggle, 7)) {
      arp_block_set(d->ip, d->mac, is_blk ? 0 : 1);
      arp_block_get_snapshot(&g_arp_block);
      continue;
    }

    Color dotc = is_blk ? COLOR_RED
                        : (mon_act ? COLOR_GREEN
                                   : (is_gw ? COLOR_ACCENT2 : COLOR_TEXT_DIM));
    DrawCircle((int)item_r.x + 10, iy + 11, 2.5f, dotc);

    int text_x = (int)item_r.x + 19;
    int text_lim = (int)mbtn.x - 6;

    const char *pill_txt = NULL;
    Color pill_col = COLOR_GREEN;
    if (is_blk) {
      pill_txt = "CUT"; pill_col = COLOR_RED;
    } else if (is_gw) {
      pill_txt = "GW"; pill_col = COLOR_ACCENT2;
    } else if (is_local) {
      pill_txt = "LOCAL"; pill_col = COLOR_GREEN;
    } else {
      const char *mlbl = mon_host_mode_label(d->ip, &pill_col);
      if (mlbl[0]) pill_txt = mlbl;
    }
    int pill_need = pill_txt ? (ui_text_w(pill_txt, 7) + 14) : 0;

    int ip_max_w = text_lim - text_x - pill_need;
    if (ip_max_w < 68) {
      pill_txt = NULL;
      ip_max_w = text_lim - text_x;
    }
    ui_clip_text(text_x, iy + 5, 9, is_blk ? COLOR_RED : COLOR_TEXT, ip_max_w,
                 d->ip);

    if (pill_txt) {
      int ipw = ui_text_w(d->ip, 9);
      if (ipw > ip_max_w) ipw = ip_max_w;
      int px = text_x + ipw + 6;
      if (px + ui_text_w(pill_txt, 7) + 10 <= text_lim)
        ui_pill_badge(px, iy + 3, pill_txt, 7, pill_col);
    }

    char sub[160];
    const char *extra = d->hostname[0] ? d->hostname : d->vendor;
    if (extra && extra[0])
      snprintf(sub, sizeof(sub), "%s  ·  %s", d->mac, extra);
    else
      snprintf(sub, sizeof(sub), "%s", d->mac[0] ? d->mac : "--:--:--:--:--:--");
    ui_clip_text(text_x, iy + 22, 7, COLOR_TEXT_DIM, text_lim - text_x, sub);

    /* Satir secimi (butonlara tiklanmadiysa) */
    if (hover && !over_mbtn && !over_tbtn && !ui_input_locked() &&
        IsMouseButtonPressed(MOUSE_BUTTON_RIGHT)) {
      ui_host_cmenu_open(d->ip, d->mac, GetMousePosition());
    }
    if (hover && !over_mbtn && !over_tbtn &&
        IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (is_sel) {
        g_selected_device_ip[0] = '\0';
        g_selected_packet_num = -1;
      } else {
        strncpy(g_selected_device_ip, d->ip, MAX_IP_LEN - 1);
        g_selected_device_ip[MAX_IP_LEN - 1] = '\0';
        g_scroll_device_detail = 0;
        g_selected_packet_num = -1;
      }
    }
  }
  EndScissorMode();

  if (max_scroll > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)list_h,
                          content_h, &g_scroll_devices);

  int fy = y + h - 16;
  DrawTextC("Refresh: auto (15s)", cx, fy, 7, COLOR_TEXT_DIM);
  char sbuf[32];
  snprintf(sbuf, sizeof(sbuf), "Scan #%d", g_scan.scan_count);
  DrawTextC(sbuf, cx + cw - ui_text_w(sbuf, 7), fy, 7, COLOR_TEXT_DIM);
}

static void draw_mon_list_panel(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  int cx = rx + 10;
  int cw = rw - 20;

  DrawTextC("WATCHLIST", cx, ry + 9, 9, COLOR_TEXT);

  const char *add_lbl = (rw < 260) ? "ALL" : "ADD ALL";
  int clear_w = ui_text_w("CLEAR", 7) + 16;
  int add_w   = ui_text_w(add_lbl, 7) + 16;
  Rectangle mcb = {(float)(rx + rw - 10 - clear_w), (float)(ry + 6),
                   (float)clear_w, 20.0f};
  Rectangle mab = {mcb.x - 4.0f - (float)add_w, (float)(ry + 6),
                   (float)add_w, 20.0f};
  {
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", g_mon_count);
    int bx = cx + ui_text_w("WATCHLIST", 9) + 7;
    if (bx + ui_text_w(cnt, 7) + 14 < (int)mab.x) {
      ui_pill_badge(bx, ry + 7, cnt, 7,
                    g_mon_count > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
    }
  }

  if (ui_btn_neutral(mab, add_lbl, g_scan.device_count > 0, 7)) {
    for (int i = 0; i < g_scan.device_count; i++) {
      const char *dip = g_scan.devices[i].ip;
      if (!dip[0] || mon_list_has(dip)) continue;
      if (mon_list_toggle(dip) < 0) break;
    }
  }
  if (ui_btn_danger(mcb, "CLEAR", g_mon_count > 0, 7)) {
    g_mon_count = 0;
    g_scroll_mon_list = 0;
    mon_list_sync_scope();
    if (g_capture_all || g_capture_active_ip[0]) capture_stop_all();
  }

  DrawRectangle(rx + 8, ry + 30, rw - 16, 1, ui_alpha(COLOR_BORDER, 75));

  int list_top = ry + 35;
  int list_h   = rh - 54;
  if (list_h < 24) list_h = 24;

  if (g_mon_count == 0) {
    ui_clip_text(cx, list_top + 4, 8, COLOR_TEXT_DIM, cw,
                 "Empty — click WATCH on any host or ADD ALL.");
    ui_clip_text(cx, list_top + 21, 7, ui_alpha(COLOR_TEXT_DIM, 160), cw,
                 "Monitoring, ARP MITM, and IDS apply only to watched hosts.");
  } else {
    int item_h = 26;
    float content_h = (float)(g_mon_count * item_h);
    float max_scroll = content_h - (float)list_h;
    if (max_scroll < 0) max_scroll = 0;
    if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;
    if (g_scroll_mon_list < 0) g_scroll_mon_list = 0;

    Rectangle area = {(float)rx, (float)list_top, (float)rw, (float)list_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_scroll > 0) {
      g_scroll_mon_list -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_mon_list < 0) g_scroll_mon_list = 0;
      if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;
    }

    BeginScissorModeScaled(rx + 4, list_top,
                           max_scroll > 0 ? (rw - 12) : (rw - 8), list_h);
    for (int i = 0; i < g_mon_count; i++) {
      int iy = list_top + i * item_h - (int)g_scroll_mon_list;
      if (iy + item_h < list_top || iy > list_top + list_h) continue;
      int row_w = rw - (max_scroll > 0 ? 18 : 12);
      Rectangle row = {(float)(rx + 6), (float)iy, (float)row_w,
                       (float)(item_h - 2)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int sel = (strcmp(g_mon_ips[i], g_selected_device_ip) == 0);

      if (sel) {
        DrawRectangleRounded(row, ui_roundness(row, 3.0f), 4, COLOR_SELECTED);
        DrawRectangle((int)row.x + 1, (int)row.y + 4, 2,
                      (int)row.height - 8, COLOR_SELECTED_BAR);
      } else if (hov) {
        DrawRectangleRounded(row, ui_roundness(row, 3.0f), 4, (Color){255, 255, 255, 9});
      } else if (i & 1) {
        DrawRectangleRounded(row, ui_roundness(row, 3.0f), 4, (Color){255, 255, 255, 3});
      }

      Color mcol = COLOR_GREEN;
      const char *mlbl = mon_host_mode_label(g_mon_ips[i], &mcol);
      DrawCircle((int)row.x + 8, iy + 11, 2.5f, mcol);

      Rectangle xb = {row.x + row.width - 22, (float)(iy + 3), 18.0f, 16.0f};
      int over_x = CheckCollisionPointRec(GetMousePosition(), xb);

      int ip_x = (int)row.x + 17;
      DrawTextC(g_mon_ips[i], ip_x, iy + 6, 9, COLOR_TEXT);

      int badge_w = mlbl[0] ? (ui_text_w(mlbl, 7) + 12) : 0;
      int badge_x = (int)xb.x - 4 - badge_w;
      if (mlbl[0] && badge_x > ip_x + ui_text_w(g_mon_ips[i], 9) + 6) {
        ui_pill_badge(badge_x, iy + 3, mlbl, 7, mcol);
      }

      const char *mm = mon_list_mac_of(g_mon_ips[i]);
      if (mm && mm[0]) {
        int mac_x = ip_x + ui_text_w(g_mon_ips[i], 9) + 8;
        int mac_max = (mlbl[0] ? badge_x : (int)xb.x) - 6 - mac_x;
        if (mac_max > 42)
          ui_clip_text(mac_x, iy + 7, 7, COLOR_TEXT_DIM, mac_max, mm);
      }

      if (ui_btn_ghost(xb, "x", 1, 1, 8)) {
        mon_list_remove_at(i);
        break;
      }
      if (hov && !over_x && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        strncpy(g_selected_device_ip, g_mon_ips[i], MAX_IP_LEN - 1);
        g_selected_device_ip[MAX_IP_LEN - 1] = '\0';
        g_scroll_device_detail = 0;
        g_selected_packet_num = -1;
        break;
      }
    }
    EndScissorMode();
    if (max_scroll > 0)
      draw_custom_scrollbar((float)(rx + rw - 7), (float)list_top, 5.0f,
                            (float)list_h, content_h, &g_scroll_mon_list);
  }

  const char *foot = mon_list_active()
                         ? "Scope active: capture & IDS monitor listed hosts."
                         : "Scope idle: add at least one host to start monitoring.";
  ui_clip_text(cx, ry + rh - 15, 7, COLOR_TEXT_DIM, cw, foot);
}

static void draw_blocked_list_panel(int x, int y, int w, int h, int blk_eng) {
  int blk_n = g_arp_block.count;
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  int cx = x + 10;
  int cw = w - 20;

  int mot_left = x + w - 10;
  {
    const char *mst = blk_eng ? "ENGINE OK" : "NO ENGINE";
    Color msc = blk_eng ? COLOR_GREEN : COLOR_RED;
    int mw = ui_text_w(mst, 7);
    int mx = x + w - 10 - mw;
    mot_left = mx - 14;
    DrawCircle(mx - 7, y + 13, 2.5f, msc);
    DrawTextC(mst, mx, y + 10, 7, COLOR_TEXT_DIM);
  }

  int title_max = mot_left - cx - 4;
  ui_clip_text(cx, y + 9, 9, COLOR_TEXT,
               title_max > 40 ? title_max : 40, "ARP BLOCKLIST");
  if (blk_n > 0) {
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", blk_n);
    int bx = cx + ui_text_w("ARP BLOCKLIST", 9) + 7;
    if (bx + ui_text_w(cnt, 7) + 12 < mot_left)
      ui_pill_badge(bx, y + 7, cnt, 7, COLOR_RED);
  }

  DrawRectangle(x + 8, y + 30, w - 16, 1, ui_alpha(COLOR_BORDER, 75));

  int blist_top = y + 35;
  int blist_h   = h - 54;
  if (blist_h < 24) blist_h = 24;

  if (blk_n == 0) {
    ui_clip_text(
        cx, blist_top + 4, 8,
        blk_eng ? COLOR_TEXT_DIM : ui_alpha(COLOR_RED, 180), cw,
        blk_eng ? "No blocked hosts — click CUT on any host to isolate."
                : "ARP engine offline (requires root / cap_net_raw).");
  } else {
    int row_h = 32;
    float content_h = (float)(blk_n * row_h);
    float max_blk = content_h - (float)blist_h;
    if (max_blk < 0) max_blk = 0;
    if (g_scroll_blk > max_blk) g_scroll_blk = max_blk;
    if (g_scroll_blk < 0) g_scroll_blk = 0;

    Rectangle area = {(float)x, (float)blist_top, (float)w, (float)blist_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_blk > 0) {
      g_scroll_blk -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_blk < 0) g_scroll_blk = 0;
      if (g_scroll_blk > max_blk) g_scroll_blk = max_blk;
    }

    BeginScissorModeScaled(x + 4, blist_top,
                           max_blk > 0 ? (w - 12) : (w - 8), blist_h);
    for (int i = 0; i < blk_n; i++) {
      ArpBlockEntry *be = &g_arp_block.entries[i];
      int by = blist_top + i * row_h - (int)g_scroll_blk;
      if (by + row_h < blist_top || by > blist_top + blist_h) continue;

      int row_w = w - (max_blk > 0 ? 18 : 12);
      Rectangle brow = {(float)(x + 6), (float)by, (float)row_w,
                        (float)(row_h - 2)};
      int bhov = CheckCollisionPointRec(GetMousePosition(), brow);
      if (bhov)
        DrawRectangleRounded(brow, 0.14f, 4, ui_alpha(COLOR_RED, 22));
      else if (i & 1)
        DrawRectangleRounded(brow, 0.14f, 4, (Color){255, 255, 255, 3});

      DrawCircle((int)brow.x + 8, by + 14, 2.5f, COLOR_RED);

      int rw_b = ui_text_w("RESTORE", 7) + 16;
      Rectangle rbtn = {brow.x + brow.width - (float)rw_b - 2, (float)(by + 5), (float)rw_b, 20.0f};
      int text_max = (int)rbtn.x - 6 - ((int)brow.x + 17);
      ui_clip_text((int)brow.x + 17, by + 3, 9, COLOR_RED, text_max, be->ip);

      char meta[96];
      snprintf(meta, sizeof(meta), "%s  ·  %s",
               be->mac[0] ? be->mac : "--:--:--:--:--:--",
               be->blocked_at[0] ? be->blocked_at : "--:--:--");
      ui_clip_text((int)brow.x + 17, by + 17, 7, COLOR_TEXT_DIM, text_max,
                   meta);

      if (ui_action_btn(rbtn, "RESTORE", COLOR_GREEN, 1, 7)) {
        arp_block_set(be->ip, be->mac, 0);
        arp_block_get_snapshot(&g_arp_block);
        break;
      }
    }
    EndScissorMode();
    if (max_blk > 0)
      draw_custom_scrollbar((float)(x + w - 7), (float)blist_top, 5.0f,
                            (float)blist_h, content_h, &g_scroll_blk);
  }

  ui_clip_text(cx, y + h - 15, 7, COLOR_TEXT_DIM, cw,
               "ARP black-hole isolates selected hosts from the network.");
}

/* ========== Main Dashboard Panel (Clean 2-Zone Layout — Simple & Readable) ========== */
void draw_panel_dashboard(int W, int H) {
  int y0      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int total_h = H - y0 - pad;
  if (total_h < 200) total_h = 200;

  int blk_eng = arp_block_engine_ok();
  int modal_open = (g_dash_cfg_open || g_dash_passive_open);
  if (modal_open) ui_set_input_locked(1);

  /* 1) Sol Bolge: LAN Cihazlari (kompakt genislik) */
  int left_w = (W < 1080) ? 316 : 348;
  draw_dash_devices_panel(pad, y0, left_w, total_h, blk_eng);

  /* 2) Sag Bolge: 3 Sade Ozet Karti + Izleme/Engellenenler + Detay/Kayitlar */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 300) rw = 300;

  /* 2a) 3 Ferah KPI Karti (5 sıkısık kart degil, temiz 3 kart) */
  int top_h = 58;
  int card_gap = 8;
  int cw = (rw - card_gap * 2) / 3;

  AgentServerStats ast;   agent_server_get_stats(&ast);
  FlowCollectorStats fst; flow_collector_get_stats(&fst);
  ProbeClientState pst;   probe_client_get_state(&pst);

  int n_active = 0, n_crit = 0, n_high = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    if (g_ids_alerts_snapshot[i].status == IDS_ALERT_STATUS_FALSEPOS) continue;
    n_active++;
    AshSeverity sv = ash_sev_parse(g_ids_alerts_snapshot[i].severity);
    if (sv == ASH_SEV_CRITICAL) n_crit++;
    else if (sv == ASH_SEV_HIGH) n_high++;
  }
  int active_sources = ast.connected_agents + pst.connected + (fst.running ? 1 : 0);

  Rectangle c1 = {(float)rx, (float)y0, (float)cw, (float)top_h};
  Rectangle c2 = {(float)(rx + cw + card_gap), (float)y0, (float)cw, (float)top_h};
  int c3x = rx + (cw + card_gap) * 2;
  int c3w = rx + rw - c3x;
  Rectangle c3 = {(float)c3x, (float)y0, (float)c3w, (float)top_h};

  /* Kart 1: NETWORK & HOSTS */
  draw_stat_card(c1, "DEVICES", TextFormat("%d", g_scan.total), COLOR_ACCENT,
                 TextFormat("%s · %s",
                            g_scan.local_iface[0] ? g_scan.local_iface : "auto",
                            g_scan.network_range[0] ? g_scan.network_range : "scanning..."));
  {
    int cfgw = ui_text_w("NIC/CFG", 7) + 12;
    Rectangle cfgb = {(float)(rx + cw - cfgw - 6), (float)(y0 + 5), (float)cfgw, 17.0f};
    if (!modal_open && ui_action_btn(cfgb, "NIC/CFG", COLOR_ACCENT2, 1, 7)) {
      dash_open_netcfg();
    }
  }

  /* Kart 2: THREATS (tikla -> WARDEN) */
  draw_stat_card(c2, "THREATS", TextFormat("%d", n_active),
                 n_crit > 0 ? COLOR_RED : (n_high > 0 ? COLOR_ORANGE : (n_active > 0 ? COLOR_ACCENT2 : COLOR_GREEN)),
                 n_crit + n_high > 0
                   ? TextFormat("%d critical · %d high", n_crit, n_high)
                   : (n_active > 0 ? "Click to inspect in WARDEN" : "No active threats"));

  /* Kart 3: SENSORS (tikla -> SENSORS) */
  draw_stat_card(c3, "SENSORS", active_sources > 0 ? TextFormat("%d active", active_sources) : "Local only",
                 active_sources > 0 ? COLOR_GREEN : COLOR_TEXT_SEC,
                 TextFormat("Agents: %d · Flow: %s · Probes: %d",
                            ast.connected_agents, fst.running ? "On" : "Off", pst.connected));

  if (!modal_open && !ui_input_locked() && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    Vector2 mp = GetMousePosition();
    if (CheckCollisionPointRec(mp, c2))      gui_warden_open_view(0, 0);
    else if (CheckCollisionPointRec(mp, c3)) gui_sensors_open(0);
  }

  /* 2b) Orta satir: yan yana Watchlist ve Blocked Devices (eski sade duzen) */
  int mid_y = y0 + top_h + gap;
  int mid_h = (total_h - top_h - gap * 2) * 40 / 100;
  if (mid_h < 164) mid_h = 164;
  if (mid_h > 224) mid_h = 224;
  int half_w = (rw - gap) / 2;

  draw_mon_list_panel(rx, mid_y, half_w, mid_h);
  draw_blocked_list_panel(rx + half_w + gap, mid_y, rw - half_w - gap, mid_h, blk_eng);

  /* 2c) Alt bolge: cihaz seciliyse Cihaz Detayi + altta Kayitlar;
   * secili degilse sade RECENT ALERTS | SCAN LOGS paneli. */
  int bot_y = mid_y + mid_h + gap;
  int bot_h = (y0 + total_h) - bot_y;
  if (bot_h < 80) bot_h = 80;

  if (g_selected_device_ip[0]) {
    int det_h = 132;
    if (bot_h - det_h - gap < 90) det_h = bot_h / 2;
    if (det_h < 100) det_h = 100;
    draw_right_panel_device(rx, bot_y, rw, det_h);
    int log_y = bot_y + det_h + gap;
    int log_h = (bot_y + bot_h) - log_y;
    if (log_h >= 64) draw_right_panel_logs(rx, log_y, rw, log_h);
  } else {
    /* Sade alt panel: RECENT ALERTS varsa goster, SCAN LOGS ile tek tik gecis */
    int th = 26;
    int vis_alerts = 0;
    for (int i = 0; i < g_ids_alert_count; i++)
      if (g_ids_alerts_snapshot[i].status != IDS_ALERT_STATUS_FALSEPOS) vis_alerts++;
    char ralbl[36];
    if (vis_alerts > 0) snprintf(ralbl, sizeof(ralbl), "RECENT ALERTS (%d)", vis_alerts);
    else                snprintf(ralbl, sizeof(ralbl), "RECENT ALERTS");
    int raw_w = ui_text_w(ralbl, 7) + 18;
    if (ui_toggle_chip((Rectangle){(float)rx, (float)bot_y, (float)raw_w, 22.0f},
                       ralbl, g_dash_mid_tab == 0, COLOR_RED, 1, 7))
      g_dash_mid_tab = 0;
    if (ui_toggle_chip((Rectangle){(float)(rx + raw_w + 6), (float)bot_y, 92.0f, 22.0f},
                       "SCAN LOGS", g_dash_mid_tab == 1, COLOR_ACCENT2, 1, 7))
      g_dash_mid_tab = 1;
    if (g_dash_mid_tab == 0 && vis_alerts > 0) {
      int ow = ui_text_w("OPEN IN WARDEN", 7) + 16;
      if (ui_action_btn((Rectangle){(float)(rx + rw - ow), (float)bot_y, (float)ow, 22.0f},
                        "OPEN IN WARDEN", COLOR_ACCENT2, 1, 7))
        gui_warden_open_view(0, 0);
    }

    if (g_dash_mid_tab == 1) {
      draw_right_panel_logs(rx, bot_y + th, rw, bot_h - th);
    } else {
      Rectangle ap = {(float)rx, (float)(bot_y + th), (float)rw, (float)(bot_h - th)};
      DrawRoundedPanel(ap, COLOR_PANEL, COLOR_BORDER);
      int ax = rx + 10, ay = bot_y + th + 8, aw = rw - 20, ah = bot_h - th - 16;
      if (vis_alerts == 0) {
        ui_clip_text(ax + 2, ay + 6, 8, COLOR_TEXT_DIM, aw - 4,
                     "No threats detected yet. Add devices to Watchlist and click START, or connect a Sensor.");
      } else {
        int idxs[IDS_MAX_GUI_ALERTS], in = 0;
        for (int i = g_ids_alert_count - 1; i >= 0 && in < IDS_MAX_GUI_ALERTS; i--) {
          if (g_ids_alerts_snapshot[i].status == IDS_ALERT_STATUS_FALSEPOS) continue;
          idxs[in++] = i;
        }
        const int row_h = 44;
        float content_h = (float)(in * row_h + 4);
        float max_sc = content_h - (float)ah;
        if (max_sc < 0.0f) max_sc = 0.0f;
        if (g_scroll_dash_alerts > max_sc) g_scroll_dash_alerts = max_sc;
        if (g_scroll_dash_alerts < 0.0f) g_scroll_dash_alerts = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), ap) && max_sc > 0.0f) {
          g_scroll_dash_alerts -= GetMouseWheelMove() * 34.0f;
          if (g_scroll_dash_alerts < 0.0f) g_scroll_dash_alerts = 0.0f;
          if (g_scroll_dash_alerts > max_sc) g_scroll_dash_alerts = max_sc;
        }

        int list_w = max_sc > 0.0f ? (aw - 10) : aw;
        BeginScissorModeScaled(ax, ay, list_w, ah);
        for (int k = 0; k < in; k++) {
          int raw = idxs[k];
          const IdsGuiAlert *al = &g_ids_alerts_snapshot[raw];
          int ry0 = ay + k * row_h - (int)g_scroll_dash_alerts;
          if (ry0 + row_h < ay || ry0 > ay + ah) continue;

          Rectangle rr = {(float)ax, (float)ry0, (float)list_w, (float)(row_h - 4)};
          int hov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), rr) &&
                    CheckCollisionPointRec(GetMousePosition(), ap);
          Color sc = severity_color(al->severity);
          DrawRectangleRounded(rr, 0.08f, 4,
                               hov ? COLOR_PANEL_HOVER : ((k & 1) ? COLOR_SURFACE2 : COLOR_SURFACE));
          DrawRectangle((int)rr.x + 1, (int)rr.y + 4, 2, (int)rr.height - 8, sc);

          /* Right side of Line 1: [PCAP] button (if captured) + Status + Timestamp */
          int right_x = ax + list_w - 6;
          int over_pcap = 0;
          int has_pcap = (al->evidence_pcap[0] != '\0' && FileExists(al->evidence_pcap));
          if (has_pcap) {
            int pw_b = ui_text_w("PCAP", 7) + 12;
            Rectangle pb = {(float)(right_x - pw_b), (float)(ry0 + 3), (float)pw_b, 17.0f};
            over_pcap = CheckCollisionPointRec(GetMousePosition(), pb);
            if (ui_action_btn(pb, "PCAP", COLOR_SOFT_ORANGE, 1, 7)) {
              gui_siphon_open_pcap(al->evidence_pcap);
            }
            right_x -= (pw_b + 6);
          }
          const char *st_s = (al->status == IDS_ALERT_STATUS_ACK) ? "CONFIRMED"
                           : (al->status == IDS_ALERT_STATUS_REVIEWING ? "REVIEW" : "NEW");
          Color st_c = (al->status == IDS_ALERT_STATUS_ACK) ? COLOR_GREEN
                     : (al->status == IDS_ALERT_STATUS_REVIEWING ? COLOR_SOFT_ORANGE : COLOR_ACCENT2);
          int stw = ui_text_w(st_s, 7) + 10;
          right_x -= stw;
          ui_pill_badge(right_x, ry0 + 3, st_s, 7, st_c);
          right_x -= 8;

          int tsw = ui_text_w(al->timestamp, 7);
          right_x -= tsw;
          DrawTextC(al->timestamp, right_x, ry0 + 6, 7, COLOR_TEXT_DIM);
          right_x -= 8;

          /* Left side of Line 1: [SEV] [DIR] Signature [MITRE] */
          int cx0 = ax + 8;
          cx0 += ui_pill_badge(cx0, ry0 + 3, al->severity, 7, sc) + 5;
          if (al->direction != IDS_DIR_UNKNOWN) {
            const char *dl = (al->direction == IDS_DIR_INBOUND) ? "IN"
                           : (al->direction == IDS_DIR_OUTBOUND ? "OUT" : "LAT");
            Color dc = (al->direction == IDS_DIR_OUTBOUND) ? COLOR_RED
                     : (al->direction == IDS_DIR_INBOUND ? COLOR_ORANGE : COLOR_ACCENT2);
            cx0 += ui_pill_badge(cx0, ry0 + 3, dl, 7, dc) + 5;
          }
          char title[112];
          if (al->mitre_id[0]) snprintf(title, sizeof(title), "%s  [%s]", al->sig_name, al->mitre_id);
          else                 snprintf(title, sizeof(title), "%s", al->sig_name);
          if (right_x > cx0 + 40)
            ui_clip_text(cx0, ry0 + 5, 8, COLOR_TEXT, right_x - cx0, title);

          /* Line 2: Attacker -> Target · Description / Reason */
          const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
          uint16_t a_port  = al->port_owner_attacker ? al->dst_port : al->src_port;
          const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
          uint16_t v_port  = al->port_owner_attacker ? al->src_port : al->dst_port;
          char sub[220];
          if (al->description[0])
            snprintf(sub, sizeof(sub), "%s:%u -> %s:%u  ·  %s",
                     a_ip, (unsigned)a_port, v_ip, (unsigned)v_port, al->description);
          else
            snprintf(sub, sizeof(sub), "%s:%u -> %s:%u  ·  Risk %.0f%% · Conf %u%%",
                     a_ip, (unsigned)a_port, v_ip, (unsigned)v_port,
                     al->score * 100.0, (unsigned)al->confidence);
          ui_clip_text(ax + 8, ry0 + 23, 7, COLOR_TEXT_SEC, list_w - 16, sub);

          if (hov && !over_pcap && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            gui_warden_focus_alert(raw);
          }
        }
        EndScissorMode();
        if (max_sc > 0.0f)
          draw_custom_scrollbar((float)(ax + aw - 6), (float)ay, 5.0f, (float)ah,
                                content_h, &g_scroll_dash_alerts);
      }
    }
  }

  if (modal_open) ui_set_input_locked(0);
  if (g_dash_cfg_open)     dash_draw_netcfg_modal(W, H);
  if (g_dash_passive_open) dash_draw_passive_modal(W, H);
}

/* --- Trafik yakalama yardimcilari (per-device capture) --- */
void capture_stop_all(void) {
  if (arp_spoof_is_running()) arp_spoof_stop();
  full_monitor_stop();
  full_monitor_pcap_record_stop();
  /* DURDURMA PAKETLERI SILMEZ: kullanici trafigi durdurup geriye donuk
     inceleme yapabilsin. Buffer'lar Temizle butonu ile ayrıca silinir. */
  g_capture_active_ip[0] = '\0';
  g_capture_all = 0;
  g_capture_iface[0] = '\0';
  /* SIPHON akis kilidi pasif duruma doner, listeye yansir */
  g_nm_flow_paused = 0;
  g_nm_flow_dirty = 1;
}

/* Tum ag izleme: full_monitor + gateway ARP spoof (tum cihazlar) */
void capture_start_all(void) {
  /* BOS liste = izleme kapsami yok: tum agi izlemeye CALISMA. Kullanici
   * once 'TUMUNU EKLE' / IZLE ile cihazlari listeye almalidir. */
  if (g_mon_count == 0) {
    mon_notice_set("Watchlist is empty: add hosts first (click ADD ALL)");
    return;
  }
  capture_stop_all();
  full_monitor_clear();
  g_capture_all = 1;
  /* Paket yakalama, trafigin ve ARP spoof'un actigi arayuzde olmali
     (enp6s0); aksi halde otomatik secim wlan0'a takilir ve hic paket
     gorunmez. */
  snprintf(g_capture_iface, sizeof(g_capture_iface), "%s", g_scan.local_iface);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);
  arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
  arp_spoof_set_full_mitm(0);
  if (g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    /* Selective ARP targets: Agent & NetFlow hosts are strictly excluded
     * (Zero-Spoof); manually added non-agent hosts (phones, TVs, IoT) enter
     * the ARP spoof target list automatically. */
    static Device spoof_devs[MAX_DEVICES];
    int scnt = 0;
    for (int mi = 0; mi < g_scan.device_count && scnt < MAX_DEVICES; mi++)
      if (mon_host_needs_arp_spoof(g_scan.devices[mi].ip))
        spoof_devs[scnt++] = g_scan.devices[mi];
    arp_spoof_sync_targets(spoof_devs, scnt, g_scan.gateway_ip, g_scan.local_ip);
    if (scnt > 0)
      arp_spoof_start_all(g_scan.gateway_ip, g_scan.local_iface);
  }
}

void capture_start_for(const char *ip) {
  /* Once varsa eskisini durdur */
  capture_stop_all();

  /* NOT: buffer temizlenmez. Cihaz listesinde tiklama/yeniden secim
   * sirasinda liste bosalmasin; gecmis gercek paketler korunur ve
   * gorunum hedef filtresiyle cizilir. Tam silme yalnizca "Temizle"
   * butonu ile yapilir. */

  /* Hedef IP'yi kaydet */
  strncpy(g_capture_active_ip, ip, MAX_IP_LEN - 1);

  /* pcap'i baslat — spoof/trafik arayuzuyle ayni NIC (default route) */
  snprintf(g_capture_iface, sizeof(g_capture_iface), "%s", g_scan.local_iface);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);

  /* Yerel cihaz degilse ve pasif mod secilmediyse ARP spoof baslat.
   * TAM MITM: hedefin LAN'daki diger TUM cihazlarla olan trafigi de
   * bizden gecsin (hedef <-> partner 2 yonlu zehirleme). Boylece hedef
   * TV'ye, laptop'a vs. ne gonderiyorsa paketleri gorunur olur. */
  int is_local = (strcmp(ip, g_scan.local_ip) == 0);
  int allow_spoof = (!is_local && mon_host_needs_arp_spoof(ip));
  if (allow_spoof && g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    arp_spoof_sync_partners(g_scan.devices, g_scan.device_count,
                            ip, g_scan.local_ip, g_scan.gateway_ip);
    arp_spoof_set_full_mitm(1);
    arp_spoof_start(ip, g_scan.gateway_ip, g_scan.local_iface);
  } else {
    arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
    arp_spoof_set_full_mitm(0);
  }
}

/* Alt sag panel: Tarama kayitlari (SENTINEL AUDIT CANLI LOG ile birebir dil) */
static void draw_right_panel_logs(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 95));

  char sc[32];
  snprintf(sc, sizeof(sc), "Scan #%d", g_scan.scan_count);
  int sc_x = rx + rw - ui_text_w(sc, 7) - 12;
  DrawTextC(sc, sc_x, ry + 10, 7, COLOR_TEXT_DIM);

  int cx = rx + 10;
  DrawTextC("SCAN LOGS", cx, ry + 9, 9, COLOR_TEXT);
  int sub_x = cx + ui_text_w("SCAN LOGS", 9) + 12;
  int sub_max = sc_x - 10 - sub_x;
  if (sub_max > 40)
    ui_clip_text(sub_x, ry + 10, 7, COLOR_TEXT_DIM, sub_max,
                 "scanner.log  ·  newest first");

  Rectangle lr = {(float)(rx + 10), (float)(ry + 27), (float)(rw - 20),
                  (float)(rh - 35)};
  if (lr.height < 24.0f) return;

  DrawRectangleRounded(lr, ui_roundness(lr, 4.0f), 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, ui_roundness(lr, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 75));

  int line_h = 16;
  int total = g_scanlog.count;
  float content_h = (float)(total * line_h + 8);
  float max_sc = content_h - lr.height;
  if (max_sc < 0) max_sc = 0;
  if (g_scroll_scanlog > max_sc) g_scroll_scanlog = max_sc;
  if (g_scroll_scanlog < 0) g_scroll_scanlog = 0;

  if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0) {
    g_scroll_scanlog -= GetMouseWheelMove() * 32.0f;
    if (g_scroll_scanlog < 0) g_scroll_scanlog = 0;
    if (g_scroll_scanlog > max_sc) g_scroll_scanlog = max_sc;
  }

  BeginScissorModeScaled((int)lr.x + 2, (int)lr.y + 2, (int)lr.width - 10,
                         (int)lr.height - 4);
  if (total == 0) {
    DrawTextC("Waiting for initial network scan...", (int)lr.x + 8, (int)lr.y + 8,
              8, COLOR_TEXT_DIM);
  } else {
    int maxw = (int)lr.width - 18;
    for (int i = 0; i < total; i++) {
      int ly = (int)lr.y + 5 + i * line_h - (int)g_scroll_scanlog;
      if (ly + line_h < (int)lr.y || ly > (int)(lr.y + lr.height)) continue;
      /* En yeni kayit en ustte */
      int rev = total - 1 - i;
      int idx =
          (g_scanlog.write_idx - total + rev + MAX_SCAN_LOG_LINES * 2) %
          MAX_SCAN_LOG_LINES;
      if (idx < 0 || idx >= MAX_SCAN_LOG_LINES) continue;
      const char *ln = g_scanlog.lines[idx];
      Color lc = COLOR_TEXT_SEC;
      if (str_contains(ln, "hata") || str_contains(ln, "HATA") ||
          str_contains(ln, "basarisiz"))
        lc = COLOR_RED;
      else if (str_contains(ln, "bulundu") || str_contains(ln, "tamamlandi") ||
               str_contains(ln, "tamam"))
        lc = COLOR_GREEN;
      else if (str_contains(ln, "baslatiliyor") || str_contains(ln, "tarama"))
        lc = COLOR_ACCENT2;

      ui_clip_text((int)lr.x + 8, ly, 8, lc, maxw, ln);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar(lr.x + lr.width - 6, lr.y + 2, 5.0f, lr.height - 4,
                          content_h, &g_scroll_scanlog);
}

/* Alt sag ust kart: Secili cihaz detayi (kompakt 2-sutunlu taktik kart) */
static void draw_right_panel_device(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 115));

  int cx = rx + 10;
  int cw = rw - 20;

  Rectangle xbtn = {(float)(rx + rw - 28), (float)(ry + 6), 18.0f, 18.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8)) {
    g_selected_device_ip[0] = '\0';
    return;
  }

  DrawTextC("HOST DETAILS", cx, ry + 9, 9, COLOR_TEXT);
  int bx = cx + ui_text_w("HOST DETAILS", 9) + 10;
  int ip_lim = (int)xbtn.x - 10 - bx;
  if (ip_lim > 40) {
    ui_clip_text(bx, ry + 8, 10, COLOR_ACCENT2, ip_lim, g_selected_device_ip);
    int ipw = ui_text_w(g_selected_device_ip, 10);
    if (ipw > ip_lim) ipw = ip_lim;
    bx += ipw + 10;
  }

  Device *dev = NULL;
  for (int i = 0; i < g_scan.device_count; i++) {
    if (strcmp(g_scan.devices[i].ip, g_selected_device_ip) == 0) {
      dev = &g_scan.devices[i];
      break;
    }
  }

  int is_gw    = dev && (strcmp(dev->ip, g_scan.gateway_ip) == 0);
  int is_local = dev && (strcmp(dev->ip, g_scan.local_ip) == 0);
  int mon_in   = dev && mon_list_has(dev->ip);
  int blk_act  = dev && arp_block_is_blocked(dev->ip);

  if (dev) {
    int badge_lim = (int)xbtn.x - 8;
    const char *role = is_gw ? "GATEWAY"
                             : (is_local ? "THIS HOST" : "LAN CLIENT");
    Color rolec = is_gw ? COLOR_ACCENT2 : (is_local ? COLOR_GREEN : COLOR_TEXT_SEC);
    if (bx + ui_text_w(role, 7) + 12 <= badge_lim)
      bx += ui_pill_badge(bx, ry + 7, role, 7, rolec) + 5;
    if (mon_in) {
      Color mcol = COLOR_GREEN;
      const char *mlbl = mon_host_mode_label(dev->ip, &mcol);
      const char *use = mlbl[0] ? mlbl : "WATCHED";
      if (bx + ui_text_w(use, 7) + 12 <= badge_lim)
        bx += ui_pill_badge(bx, ry + 7, use, 7, mcol) + 5;
    }
    if (blk_act && bx + ui_text_w("ARP CUT", 7) + 12 <= badge_lim)
      ui_pill_badge(bx, ry + 7, "ARP CUT", 7, COLOR_RED);
  }

  DrawRectangle(rx + 6, ry + 29, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  if (!dev) {
    DrawTextC("Host details unavailable.", cx, ry + 38, 9, COLOR_TEXT_DIM);
    return;
  }

  char last_seen[32] = "-";
  if (dev->last_seen > 0) {
    struct tm tmv;
    time_t lt = dev->last_seen;
    localtime_r(&lt, &tmv);
    strftime(last_seen, sizeof(last_seen), "%H:%M:%S", &tmv);
  }

  int col_gap = 16;
  int col_w   = (cw - col_gap) / 2;
  int c1x     = cx;
  int c2x     = cx + col_w + col_gap;
  int lbl_w   = 82;
  int gy      = ry + 36;

  const PassiveHost *ph = dash_find_passive_host(dev->ip, dev->mac);
  const char *hn = dev->hostname[0] ? dev->hostname
                                    : (ph && ph->hostname[0] ? ph->hostname : "-");
  const char *vnd = dev->vendor[0] ? dev->vendor
                                   : (ph && ph->os_hint[0] ? ph->os_hint : "-");

  struct {
    const char *l1; const char *v1; Color c1;
    const char *l2; const char *v2; Color c2;
  } grid[3] = {
    { "IP ADDRESS",  dev->ip[0] ? dev->ip : "-", COLOR_TEXT,
      "HOSTNAME",    hn, (hn[0] && hn[0] != '-') ? COLOR_TEXT : COLOR_TEXT_DIM },
    { "MAC ADDRESS", dev->mac[0] ? dev->mac : "-", COLOR_TEXT_SEC,
      dev->vendor[0] ? "VENDOR" : "OS / HINT", vnd,
      (vnd[0] && vnd[0] != '-') ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM },
    { "LAST SEEN",   last_seen, COLOR_GREEN,
      "SCOPE",       mon_in ? "On Watchlist" : "Not watched",
      mon_in ? COLOR_GREEN : COLOR_TEXT_DIM },
  };

  int row_step = (rh < 124) ? 15 : 18;
  for (int i = 0; i < 3; i++) {
    int yrow = gy + i * row_step;
    DrawTextC(grid[i].l1, c1x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c1x + lbl_w, yrow, 9, grid[i].c1, col_w - lbl_w, grid[i].v1);

    DrawTextC(grid[i].l2, c2x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c2x + lbl_w, yrow, 9, grid[i].c2, col_w - lbl_w, grid[i].v2);
  }

  int div_y = ry + rh - 34;
  DrawRectangle(rx + 6, div_y, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));

  int ay = div_y + 6;
  const char *mlab = mon_in ? "REMOVE WATCH" : "ADD TO WATCHLIST";
  int mw = ui_text_w(mlab, 8) + 22;
  Rectangle monb = {(float)cx, (float)ay, (float)mw, 22.0f};
  if (ui_action_btn(monb, mlab, mon_in ? COLOR_RED : COLOR_GREEN, 1, 8)) {
    mon_list_toggle(dev->ip);
  }

  int blk_off = !g_arp_block.engine_ok || is_gw || is_local;
  const char *alab = blk_act ? "RESTORE ARP" : "ARP CUT";
  int aw = ui_text_w(alab, 8) + 22;
  Rectangle abtn = {monb.x + monb.width + 8.0f, (float)ay, (float)aw, 22.0f};
  if (ui_action_btn(abtn, alab, blk_act ? COLOR_ACCENT2 : COLOR_RED, !blk_off,
                    8)) {
    arp_block_set(dev->ip, dev->mac, blk_act ? 0 : 1);
    arp_block_get_snapshot(&g_arp_block);
  }

  int dw = ui_text_w("DOSSIER 360°", 8) + 20;
  Rectangle dbtn = {abtn.x + abtn.width + 8.0f, (float)ay, (float)dw, 22.0f};
  if (ui_action_btn(dbtn, "DOSSIER 360°", COLOR_ACCENT2, 1, 8)) {
    gui_dossier_focus_ip(dev->ip);
  }

  int next_x = (int)(dbtn.x + dbtn.width) + 8;
  int pw = ui_text_w("FINGERPRINT", 8) + 18;
  if (next_x + pw <= rx + rw - 10) {
    Rectangle pbtn = {(float)next_x, (float)ay, (float)pw, 22.0f};
    if (ui_action_btn(pbtn, "FINGERPRINT", ph ? COLOR_GREEN : COLOR_TEXT_SEC,
                      1, 8)) {
      g_dash_cfg_open = 0;
      g_dash_passive_open = 1;
      g_dash_passive_just_opened = 1;
    }
    next_x += pw + 10;
  }

  const char *hint;
  if (is_gw || is_local)
    hint = "Gateway and local host cannot be blocked.";
  else if (!g_arp_block.engine_ok)
    hint = "ARP engine offline (requires root / cap_net_raw).";
  else if (blk_act)
    hint = "Host isolated via ARP black-hole.";
  else if (mon_in)
    hint = "Packet capture, ARP SPOOF, and IDS active.";
  else
    hint = "Choose an action to watch or isolate this host.";

  int hmax = (rx + rw - 10) - next_x;
  if (hmax > 80) ui_clip_text(next_x, ay + 7, 7, COLOR_TEXT_DIM, hmax, hint);
}

/* ========== Modal: NIC / CIDR / PPS Yapilandirmasi ========== */
static void dash_draw_netcfg_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 155});

  int mw = 560;
  if (mw > W - 40) mw = W - 40;
  int mh = 390;
  if (mh > H - 70) mh = H - 70;
  int mx = (W - mw) / 2;
  int my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};

  DrawRectangleRounded((Rectangle){mr.x + 3, mr.y + 4, mr.width, mr.height},
                       ui_roundness(mr, 5.0f), 6, (Color){0, 0, 0, 130});
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14;
  int cw = mw - 28;
  int cy = my + 12;

  DrawTextC("INTERFACE & DISCOVERY SETTINGS", cx, cy, 10, COLOR_TEXT);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_dash_cfg_open = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 8;

  /* Arayuz listesi */
  char cur_if[MAX_IFACE_LEN] = {0};
  scanner_get_interface(cur_if, (int)sizeof(cur_if));
  const char *opened = full_monitor_opened_interface();
  char ihint[80];
  snprintf(ihint, sizeof(ihint), "active: %s",
           cur_if[0] ? cur_if : (opened && opened[0] ? opened : "auto"));
  ui_section_header(cx, cy, cw, "NETWORK INTERFACES", COLOR_GREEN, ihint, COLOR_GREEN);
  cy += 18;

  int list_h = mh - 188;
  if (list_h < 88) list_h = 88;
  Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(lr, 0.03f, 4, (Color){16, 16, 18, 255});
  DrawRectangleRoundedLinesEx(lr, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  int row_h = 24;
  float content_h = (float)(g_dash_iface_n * row_h + 6);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dash_iface_scroll > max_sc) g_dash_iface_scroll = max_sc;
  if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0) {
    g_dash_iface_scroll -= GetMouseWheelMove() * 28.0f;
    if (g_dash_iface_scroll < 0) g_dash_iface_scroll = 0;
    if (g_dash_iface_scroll > max_sc) g_dash_iface_scroll = max_sc;
  }

  BeginScissorModeScaled((int)lr.x + 2, (int)lr.y + 2, (int)lr.width - 10, (int)lr.height - 4);
  for (int i = 0; i < g_dash_iface_n; i++) {
    int ry = (int)lr.y + 4 + i * row_h - (int)g_dash_iface_scroll;
    if (ry + row_h < (int)lr.y || ry > (int)(lr.y + lr.height)) continue;
    const PlatformIface *fi = &g_dash_ifaces[i];
    int sel = (cur_if[0] && strcmp(cur_if, fi->name) == 0) ||
              (!cur_if[0] && g_scan.local_iface[0] && strcmp(g_scan.local_iface, fi->name) == 0);
    Rectangle rr = {(float)(cx + 4), (float)ry, (float)(cw - 14), (float)(row_h - 2)};
    int hov = CheckCollisionPointRec(GetMousePosition(), rr);
    if (sel) {
      DrawRectangleRec(rr, ui_alpha(COLOR_GREEN, 28));
      DrawRectangle((int)rr.x, ry + 1, 2, row_h - 4, COLOR_GREEN);
    } else if (hov) {
      DrawRectangleRec(rr, (Color){255, 255, 255, 10});
    }
    draw_led(rr.x + 10.0f, (float)(ry + 11), 2.5f, fi->is_up ? COLOR_GREEN : COLOR_TEXT_DIM, 0);
    ui_clip_text((int)rr.x + 18, ry + 6, 8, sel ? COLOR_TEXT : COLOR_TEXT_SEC, 96, fi->name);
    ui_clip_text((int)rr.x + 118, ry + 6, 8, fi->has_ipv4 ? COLOR_ACCENT2 : COLOR_TEXT_DIM,
                 124, fi->ip[0] ? fi->ip : "-");
    ui_clip_text((int)rr.x + 246, ry + 6, 7, COLOR_TEXT_DIM, 130, fi->mac[0] ? fi->mac : "-");
    const char *knd = fi->is_wireless ? "WIFI" : (fi->is_loopback ? "LO" : (fi->kind[0] ? fi->kind : "ETH"));
    ui_clip_text((int)rr.x + 382, ry + 6, 7, fi->is_default ? COLOR_GREEN : COLOR_TEXT_DIM,
                 (int)rr.width - 388, fi->is_default ? "DEFAULT" : knd);

    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      scanner_set_interface(fi->name);
      full_monitor_set_interface(fi->name);
      strncpy(g_capture_iface, fi->name, sizeof(g_capture_iface) - 1);
      g_capture_iface[sizeof(g_capture_iface) - 1] = '\0';
      char msg[96];
      snprintf(msg, sizeof(msg), "Interface switched to %.31s", fi->name);
      mon_notice_set(msg);
      dash_trigger_rescan();
    }
  }
  EndScissorMode();
  if (max_sc > 0)
    draw_custom_scrollbar(lr.x + lr.width - 6, lr.y + 2, 5.0f, lr.height - 4,
                          content_h, &g_dash_iface_scroll);

  cy += list_h + 12;

  /* CIDR & PPS ayarlari (2 temiz sutun) */
  int colw = (cw - 12) / 2;
  DrawTextC("CUSTOM CIDR (empty = auto subnet)", cx, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("ARP SCAN RATE (PPS, 100-2000)", cx + colw + 12, cy, 7, COLOR_TEXT_DIM);
  cy += 14;

  Rectangle cidr_box = {(float)cx, (float)cy, (float)colw, 24.0f};
  Rectangle pps_box  = {(float)(cx + colw + 12), (float)cy, (float)colw, 24.0f};
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    g_dash_cidr_edit = CheckCollisionPointRec(GetMousePosition(), cidr_box);
    g_dash_pps_edit  = CheckCollisionPointRec(GetMousePosition(), pps_box);
  }
  GuiTextBox(cidr_box, g_dash_cidr_in, (int)sizeof(g_dash_cidr_in), g_dash_cidr_edit != 0);
  if (!g_dash_cidr_in[0] && !g_dash_cidr_edit)
    ui_clip_text((int)cidr_box.x + 7, (int)cidr_box.y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 150),
                 colw - 14, "e.g. 192.168.1.0/24 or 10.0.0.0/22");
  GuiTextBox(pps_box, g_dash_pps_in, (int)sizeof(g_dash_pps_in), g_dash_pps_edit != 0);
  cy += 34;

  /* Alt istatistik satiri */
  int s_sent = 0, s_rep = 0, s_pas = 0, s_ms = 0;
  scanner_get_last_scan_stats(&s_sent, &s_rep, &s_pas, &s_ms);
  char sline[128];
  snprintf(sline, sizeof(sline), "Last ARP sweep: %d sent · %d replies · %d passive · %d ms",
           s_sent, s_rep, s_pas, s_ms);
  ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw, sline);

  /* Alt butonlar */
  int by = my + mh - 34;
  int bw1 = ui_text_w("APPLY & RESCAN", 8) + 22;
  int bw2 = ui_text_w("RESET AUTO", 8) + 20;
  int bw3 = ui_text_w("CLOSE", 8) + 20;
  if (ui_btn_primary((Rectangle){(float)cx, (float)by, (float)bw1, 24.0f},
                     "APPLY & RESCAN", 1, 8)) {
    scanner_set_cidr(g_dash_cidr_in);
    int pps = atoi(g_dash_pps_in);
    if (pps >= 50 && pps <= 5000) scanner_set_pps(pps);
    dash_trigger_rescan();
    mon_notice_set("Discovery config applied — rescanning LAN");
    g_dash_cfg_open = 0;
  }
  if (ui_action_btn((Rectangle){(float)(cx + bw1 + 8), (float)by, (float)bw2, 24.0f},
                    "RESET AUTO", COLOR_ACCENT2, 1, 8)) {
    scanner_set_interface("");
    scanner_set_cidr("");
    scanner_set_pps(400);
    g_dash_cidr_in[0] = '\0';
    snprintf(g_dash_pps_in, sizeof(g_dash_pps_in), "400");
    dash_trigger_rescan();
    mon_notice_set("Interface & CIDR reset to auto");
  }
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - bw3), (float)by, (float)bw3, 24.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8)) {
    g_dash_cfg_open = 0;
  }

  /* Modal disina tiklaninca kapat (acildigi ayni karede kapanmasin!) */
  if (g_dash_cfg_just_opened) {
    g_dash_cfg_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_dash_cfg_open = 0;
  }
}

/* ========== Modal: Secili Cihaz Pasif Kesif Parmak Izi ========== */
static void dash_draw_passive_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 155});

  int mw = 520;
  if (mw > W - 40) mw = W - 40;
  int mh = 310;
  if (mh > H - 70) mh = H - 70;
  int mx = (W - mw) / 2;
  int my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};

  DrawRectangleRounded((Rectangle){mr.x + 3, mr.y + 4, mr.width, mr.height},
                       ui_roundness(mr, 5.0f), 6, (Color){0, 0, 0, 130});
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14;
  int cw = mw - 28;
  int cy = my + 12;

  char hdr[96];
  snprintf(hdr, sizeof(hdr), "HOST FINGERPRINT · %s", g_selected_device_ip);
  ui_clip_text(cx, cy, 10, COLOR_TEXT, cw - 34, hdr);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_dash_passive_open = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 10;

  const Device *dev = NULL;
  for (int i = 0; i < g_scan.device_count; i++) {
    if (strcmp(g_scan.devices[i].ip, g_selected_device_ip) == 0) {
      dev = &g_scan.devices[i];
      break;
    }
  }
  const PassiveHost *ph = dev ? dash_find_passive_host(dev->ip, dev->mac) : NULL;

  if (!ph) {
    ui_clip_text(cx, cy + 12, 9, COLOR_TEXT_DIM, cw,
                 "No DHCP / mDNS / SSDP / LLDP / NDP fingerprint observed yet.");
    ui_clip_text(cx, cy + 32, 8, COLOR_TEXT_DIM, cw,
                 "Start monitoring to collect host OS, model, and service metadata.");
  } else {
    char srcs[96] = "-";
    passive_discovery_sources_string(ph->sources, srcs, (int)sizeof(srcs));
    char osbuf[64];
    if (ph->os_hint[0])
      snprintf(osbuf, sizeof(osbuf), "%s (%d%% confidence)", ph->os_hint, ph->os_confidence);
    else
      snprintf(osbuf, sizeof(osbuf), "-");
    char swbuf[128];
    if (ph->switch_name[0] || ph->switch_port[0])
      snprintf(swbuf, sizeof(swbuf), "%s%s%s",
               ph->switch_name[0] ? ph->switch_name : "-",
               ph->switch_port[0] ? " · Port " : "", ph->switch_port);
    else
      snprintf(swbuf, sizeof(swbuf), "-");

    struct { const char *k; const char *v; Color c; } rows[8] = {
      { "SOURCES",      srcs[0] ? srcs : "-", COLOR_GREEN },
      { "OS / TYPE",    osbuf, COLOR_ACCENT2 },
      { "HOSTNAME",     ph->hostname[0] ? ph->hostname : "-", COLOR_TEXT },
      { "IPv6",         ph->ipv6[0] ? ph->ipv6 : "-", COLOR_TEXT_SEC },
      { "MODEL / DESC", ph->model[0] ? ph->model : "-", COLOR_TEXT_SEC },
      { "DHCP VENDOR",  ph->vendor_class[0] ? ph->vendor_class : "-", COLOR_SOFT_ORANGE },
      { "SERVICES",     ph->services[0] ? ph->services : "-", COLOR_TEXT_SEC },
      { "SWITCH / PORT",swbuf, COLOR_ACCENT2 },
    };
    int lbl_w = 112;
    for (int i = 0; i < 8; i++) {
      int ry = cy + i * 24;
      if (ry + 20 > my + mh - 40) break;
      DrawTextC(rows[i].k, cx, ry + 2, 7, COLOR_TEXT_DIM);
      ui_clip_text(cx + lbl_w, ry + 1, 8, rows[i].c, cw - lbl_w, rows[i].v);
    }
  }

  int bw = ui_text_w("CLOSE", 8) + 22;
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - bw), (float)(my + mh - 34),
                                (float)bw, 24.0f}, "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_dash_passive_open = 0;

  if (g_dash_passive_just_opened) {
    g_dash_passive_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_dash_passive_open = 0;
  }
}
