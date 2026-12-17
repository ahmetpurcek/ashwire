/*
 * gui_dashboard.c — Dashboard, header, sekmeler, cihaz/panel cizimleri, capture
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"
#include "passive_discovery.h"
#include <stdlib.h>

/* ===== Modul durumu ===== */
ScanResults g_scan;
ScanLog g_scanlog;
static float g_scroll_devices = 0;
char g_selected_device_ip[MAX_IP_LEN] = {0};
double g_last_refresh = 0;
float g_scroll_device_detail = 0;
char g_capture_active_ip[MAX_IP_LEN] = {0}; /* aktif trafik izleme yapilan cihaz */
int g_capture_all = 0; /* tum ag izleme (ARP spoof + full_monitor) aktif */
char g_capture_iface[MAX_IFACE_LEN] = {0}; /* izlemenin actigi arayuz (failover icin) */
static ArpBlockSnapshot g_arp_block;     /* Agdan Kesme (ARP) engel listesi */
static float g_scroll_blk = 0;           /* engellenen cihazlar listesi scroll */
static float g_scroll_mon_list = 0;
static float g_scroll_scanlog = 0;       /* tarama kayitlari scroll */
static char  g_dash_filter[64] = {0};    /* sol cihaz listesi arama filtresi */
static int   g_dash_filter_edit = 0;
static int   g_dash_qs_dismissed = 0;    /* dismissible 4-step Quick-Start strip */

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

/* ========== Birlesik HUD Header (ASHWIRE + Sekmeler + Durum) ========== */
void draw_header(int W) {
  const int H = GUI_HEADER_H;
  DrawRectangle(0, 0, W, H, COLOR_HEADER_BG);
  DrawRectangle(0, H - 1, W, 1, ui_alpha(COLOR_BORDER, 150));

  /* Ustte 2px kor-amber neon gradient */
  DrawRectangleGradientH(0, 0, W, 2, COLOR_ACCENT, COLOR_ACCENT2);

  /* Tarama isigi: her ~8 sn'de saga dogru akan vurgu (HUD efekti) */
  {
    float now = (float)fmod(GetTime(), 8.0f);
    float bx = (now / 8.0f) * (W + 260) - 130;
    DrawRectangleGradientH((int)bx, 2, 130, 1,
                  ui_alpha(COLOR_ACCENT, 0), ui_alpha(COLOR_ACCENT, 110));
    DrawRectangleGradientH((int)bx + 130, 2, 130,
                  1, ui_alpha(COLOR_ACCENT, 110), ui_alpha(COLOR_ACCENT, 0));
  }

  /* Sol: Kor Dugum AW vektor logosu + kalin ASHWIRE basligi + dikey ayrac */
  draw_ashwire_logo(14.0f, 10.0f, 28.0f, 21.0f);
  DrawTextBold("ASHWIRE", 48, 14, 14, 1.6f, COLOR_TEXT);
  int div_x = 48 + ui_bold_w_sp("ASHWIRE", 14, 1.6f) + 12;
  DrawRectangle(div_x, 11, 1, H - 22, ui_alpha(COLOR_BORDER, 130));
  int left_end = div_x + 14;

  /* Sag kume (soldan saga): [Izleme Bilgileri] | [AI] | [SETTINGS] | [Saat] */
  char clock[16];
  time_now_hms(clock, sizeof(clock));
  int cw = ui_text_w(clock, 10);
  int cw_fixed = ui_text_w("88:88:88", 10);
  if (cw > cw_fixed) cw_fixed = cw;

  int clock_x     = W - cw_fixed - 12 + (cw_fixed - cw) / 2;
  int clock_led_x = W - cw_fixed - 21;
  int div3_x      = clock_led_x - 10;

  int set_w       = ui_text_w("SETTINGS", 7) + 14;
  Rectangle set_btn  = {(float)(div3_x - 8 - set_w), 10.0f, (float)set_w, 22.0f};
  int div2_x      = (int)set_btn.x - 8;

  int ai_w        = 28;
  Rectangle ai_btn   = {(float)(div2_x - 8 - ai_w), 10.0f, (float)ai_w, 22.0f};
  int div1_x      = (int)ai_btn.x - 8;

  int mon_w       = 68;
  int mode_w      = 62;
  Rectangle mon_btn  = {(float)(div1_x - 8 - mon_w), 10.0f, (float)mon_w, 22.0f};
  Rectangle mode_btn = {mon_btn.x - 6.0f - (float)mode_w, 10.0f, (float)mode_w, 22.0f};

  int monitoring = (g_capture_all || g_capture_active_ip[0]);
  int is_passive = (full_monitor_get_capture_mode() == CAPTURE_MODE_PASSIVE);
  Color stc = (g_ids.running && monitoring) ? COLOR_GREEN : COLOR_TEXT_DIM;
  const char *stt = (g_ids.running && monitoring) ? "MONITORING" : "IDLE";
  int stw = ui_text_w(stt, 7);
  int stw_max = ui_text_w("MONITORING", 7);
  int stx = (int)mode_btn.x - 8 - stw;
  int fixed_right_bound = (int)mode_btn.x - 8 - stw_max - 20;

  /* Sola hizali Docked ana sekmeler (her cozunurlukte sifir kayma) */
  const char *labels[] = {"DASHBOARD", "ATLAS", "WARDEN", "SIPHON",
                            "SONAR", "ARBITER", "AEGIS", "DOSSIER"};
  AegisStats aegis_hdr;
  aegis_get_stats(&aegis_hdr);
  int font_sz = (W < 1180) ? 10 : 11;
  float tab_sp = 0.7f;
  int tws[TAB_COUNT];
  int sum_tw = 0;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    tws[i] = ui_text_w_sp(labels[i], font_sz, tab_sp);
    sum_tw += tws[i];
  }
  int avail_w = fixed_right_bound - left_end - 8;
  int tab_gap = 18;
  if ((int)TAB_COUNT > 1) {
    int max_gap = (avail_w - sum_tw) / ((int)TAB_COUNT - 1);
    if (max_gap < tab_gap) tab_gap = max_gap;
  }
  if (tab_gap < 9) tab_gap = 9;

  int tx = left_end;

  int hpad = tab_gap / 2 - 1;
  if (hpad > 7) hpad = 7;
  if (hpad < 3) hpad = 3;
  int ty = (H - font_sz) / 2;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    int tw = tws[i];
    Rectangle hit = {(float)(tx - hpad), 5.0f, (float)(tw + hpad * 2), (float)(H - 10)};
    ui_textsel_register_btn(hit);
    int hover = CheckCollisionPointRec(GetMousePosition(), hit);

    Font tf = ui_pick_font(font_sz);
    if (i == (int)g_active_tab) {
      if (tf.texture.id > 0 && tf.texture.id != GetFontDefault().texture.id) {
        DrawTextEx(tf, labels[i], (Vector2){(float)tx, (float)ty},
                   (float)font_sz, tab_sp, COLOR_TEXT);
      } else {
        DrawText(labels[i], tx, ty, font_sz, COLOR_TEXT);
      }
      /* Aktif sekme: yazinin hemen altinda net kirmizi cizgi (kutu yok) */
      DrawRectangle(tx, ty + font_sz + 3, tw, 2, COLOR_ACCENT);
    } else {
      Color tc = hover ? COLOR_TEXT : COLOR_TEXT_DIM;
      if (tf.texture.id > 0 && tf.texture.id != GetFontDefault().texture.id) {
        DrawTextEx(tf, labels[i], (Vector2){(float)tx, (float)ty},
                   (float)font_sz, tab_sp, tc);
      } else {
        DrawText(labels[i], tx, ty, font_sz, tc);
      }
    }

    if (i == (int)TAB_AEGIS) {
      if (aegis_hdr.pending_count > 0) {
        draw_led((float)(tx + tw + 5), (float)(ty + 2), 2.5f, COLOR_ACCENT2, 1);
      } else if (aegis_hdr.active_count > 0) {
        draw_led((float)(tx + tw + 5), (float)(ty + 2), 2.3f, COLOR_GREEN, 0);
      }
    }

    if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      g_active_tab = i;
      if (i == TAB_DASHBOARD) {
        g_selected_device_ip[0] = '\0';
        g_scroll_devices = 0;
        g_selected_packet_num = -1;
      }
    }
    tx += tw + tab_gap;
  }
  int tabs_end = tx - tab_gap;

  /* 1) Izleme bilgileri: Durum + SPOOF/PASSIVE + START/STOP */
  if (stx - 14 > tabs_end) {
    draw_led((float)(stx - 9), (float)(H / 2), 2.6f, stc, monitoring);
    DrawTextC(stt, stx, (H - 9) / 2, 7, stc);
  }

  /* Capture mode toggle (SPOOF / PASSIVE) — tam yatay + dikey ortali */
  {
    int pmhov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), mode_btn);
    ui_textsel_register_btn(mode_btn);
    Color mcol = is_passive ? COLOR_TEXT_SEC : COLOR_AMBER;
    DrawRectangleRounded(mode_btn, 0.28f, 8, ui_alpha(mcol, pmhov ? 55 : 26));
    DrawRectangleRoundedLinesEx(mode_btn, 0.28f, 8, 1.0f,
                                ui_alpha(mcol, pmhov ? 210 : 120));
    const char *plbl = is_passive ? "PASSIVE" : "SPOOF";
    int plw = ui_bold_w_sp(plbl, 8, 0.5f);
    int px = (int)roundf(mode_btn.x + (mode_btn.width - (float)plw) * 0.5f);
    int py = (int)roundf(mode_btn.y + (mode_btn.height - 10.0f) * 0.5f);
    ui_textsel_push_suppress();
    DrawTextBold(plbl, px, py, 8, 0.5f, mcol);
    ui_textsel_pop_suppress();
    if (pmhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (is_passive) {
        full_monitor_set_capture_mode(CAPTURE_MODE_ACTIVE_GW_MITM);
        mon_notice_set("Capture mode: SPOOF (ARP spoof enabled)");
      } else {
        full_monitor_set_capture_mode(CAPTURE_MODE_PASSIVE);
        mon_notice_set("Capture mode: PASSIVE (SPAN/promiscuous, no ARP spoof)");
      }
      if (g_capture_all) {
        capture_start_all();
      } else if (g_capture_active_ip[0]) {
        char tip[MAX_IP_LEN];
        strncpy(tip, g_capture_active_ip, sizeof(tip) - 1);
        tip[sizeof(tip) - 1] = '\0';
        capture_start_for(tip);
      }
    }
  }

  /* START / STOP butonu — tam yatay + dikey ortali */
  {
    int mhov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), mon_btn);
    ui_textsel_register_btn(mon_btn);
    Color bcol = monitoring ? COLOR_RED : COLOR_GREEN;
    DrawRectangleRounded(mon_btn, 0.28f, 8, ui_alpha(bcol, mhov ? 68 : 38));
    DrawRectangleRoundedLinesEx(mon_btn, 0.28f, 8, 1.0f,
                                ui_alpha(bcol, mhov ? 220 : 125));
    const char *mlbl = monitoring ? "STOP" : "START";
    int mlw = ui_bold_w_sp(mlbl, 9, 0.6f);
    int mx = (int)roundf(mon_btn.x + (mon_btn.width - (float)mlw) * 0.5f);
    int my = (int)roundf(mon_btn.y + (mon_btn.height - 11.0f) * 0.5f);
    ui_textsel_push_suppress();
    DrawTextBold(mlbl, mx, my, 9, 0.6f, bcol);
    ui_textsel_pop_suppress();
    if (mhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (monitoring)
        capture_stop_all();
      else
        capture_start_all();
    }
  }

  /* Ayrac 1: Izleme | AI */
  DrawRectangle(div1_x, 12, 1, H - 24, ui_alpha(COLOR_BORDER, 130));

  /* 2) AI Security Analyst butonu */
  {
    int ahov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), ai_btn);
    AiConfig aic;
    ai_analyst_get_config(&aic);
    int ai_on = aic.enabled;
    Color acol = ai_on ? COLOR_GREEN : COLOR_ACCENT2;
    ui_textsel_register_btn(ai_btn);
    DrawRectangleRounded(ai_btn, 0.28f, 8,
                         ahov ? ui_alpha(acol, 52)
                              : (ai_on ? ui_alpha(COLOR_GREEN, 26) : COLOR_SURFACE2));
    DrawRectangleRoundedLinesEx(ai_btn, 0.28f, 8, 1.0f,
                                ui_alpha(ai_on ? COLOR_GREEN : (ahov ? COLOR_ACCENT2 : COLOR_BORDER),
                                         ahov ? 220 : 150));
    int tw = ui_text_w("AI", 7);
    int ax = (int)roundf(ai_btn.x + (ai_btn.width - (float)tw) * 0.5f);
    int ay = (int)roundf(ai_btn.y + (ai_btn.height - 9.0f) * 0.5f);
    ui_textsel_push_suppress();
    DrawTextC("AI", ax, ay, 7,
              ahov ? COLOR_TEXT : (ai_on ? COLOR_GREEN : COLOR_ACCENT2));
    ui_textsel_pop_suppress();
    if (ahov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      gui_ai_open_network_overview();
    }
  }

  /* Ayrac 2: AI | SETTINGS */
  DrawRectangle(div2_x, 12, 1, H - 24, ui_alpha(COLOR_BORDER, 130));

  /* 3) SETTINGS butonu */
  {
    int chov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), set_btn);
    ui_textsel_register_btn(set_btn);
    DrawRectangleRounded(set_btn, 0.28f, 8,
                         chov ? ui_alpha(COLOR_ACCENT2, 48) : COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx(set_btn, 0.28f, 8, 1.0f,
                                ui_alpha(COLOR_BORDER, chov ? 220 : 140));
    int sw = ui_text_w("SETTINGS", 7);
    int sx = (int)roundf(set_btn.x + (set_btn.width - (float)sw) * 0.5f);
    int sy = (int)roundf(set_btn.y + (set_btn.height - 9.0f) * 0.5f);
    ui_textsel_push_suppress();
    DrawTextC("SETTINGS", sx, sy, 7, chov ? COLOR_TEXT : COLOR_TEXT_SEC);
    ui_textsel_pop_suppress();
    if (chov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      gui_settings_open(0);
    }
  }

  /* Ayrac 3: SETTINGS | Saat */
  DrawRectangle(div3_x, 12, 1, H - 24, ui_alpha(COLOR_BORDER, 130));

  /* 4) Saat */
  draw_led((float)clock_led_x, (float)(H / 2), 2.5f, COLOR_GREEN, 0);
  DrawTextC(clock, clock_x, (H - 11) / 2, 10, COLOR_TEXT_SEC);
}

/* Ust uyari rozeti: panellerden SONRA cizilir (4 sn sonra kendiliginden kaybolur) */
void draw_header_notice(int W) {
  /* DAI uyarisi oturum basina yalniz 1 kez kisa 4 sn bildirim olarak gosterilir;
   * ekrani kalici olarak kapatmaz. */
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
  int nw = ui_text_w(g_mon_notice, 9);
  int bw = nw + 20;
  if (bw > W - 28) bw = W - 28;
  int nx = W - 14 - bw;
  if (nx < 12) nx = 12;
  Rectangle sh = {(float)(nx + 2), (float)(ny + 2), (float)bw, 22.0f};
  Rectangle nb = {(float)nx, (float)ny, (float)bw, 22.0f};
  DrawRectangleRounded(sh, 0.30f, 4, (Color){0, 0, 0, 140});
  DrawRectangleRounded(nb, 0.30f, 4, (Color){16, 16, 20, 248});
  DrawRectangleRoundedLinesEx(nb, 0.30f, 4, 1.0f, ui_alpha(COLOR_AMBER, 210));
  ui_clip_text(nx + 10, ny + 5, 9, COLOR_AMBER, bw - 20, g_mon_notice);
}

/* ========== Stat Card (Sonar/Audit kompakt telemetri karti) ========== */
void draw_stat_card(Rectangle r, const char *label, const char *value,
                    Color valColor, const char *sub) {
  DrawRoundedPanel(r, COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Sol ince vurgu cizgisi */
  DrawRectangle((int)r.x + 1, (int)r.y + 7, 2, (int)r.height - 14,
                ui_alpha(valColor, 145));

  int compact = (r.height <= 58.0f);
  int val_sz  = compact ? 14 : 18;
  int lbl_y   = (int)r.y + 6;
  int val_y   = (int)r.y + (compact ? 19 : 22);
  int sub_y   = (int)r.y + (compact ? 38 : 45);

  /* Top mini label + status dot (7 -> 9pt effective) */
  DrawCircle((int)r.x + 13, lbl_y + 4, 2.5f, valColor);
  ui_clip_text((int)r.x + 21, lbl_y, 7, COLOR_TEXT_DIM, (int)r.width - 28,
               label ? label : "");

  ui_clip_text((int)r.x + 12, val_y, val_sz, valColor, (int)r.width - 20,
               value ? value : "-");
  if (sub && sub[0]) {
    ui_clip_text((int)r.x + 12, sub_y, 7, COLOR_TEXT_SEC, (int)r.width - 20,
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
  DrawRectangleRounded(lb, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(lb, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

  int item_h = 44;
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
    int iy = cy + 3 + vi * item_h - (int)g_scroll_devices;
    if (iy + item_h < cy || iy > cy + list_h) continue;

    Device *d = &g_scan.devices[match_idx[vi]];
    int row_w = cw - (max_scroll > 0 ? 12 : 6);
    Rectangle item_r = {(float)(cx + 3), (float)iy, (float)row_w,
                        (float)(item_h - 3)};
    int is_sel   = (strcmp(d->ip, g_selected_device_ip) == 0);
    int is_gw    = (strcmp(d->ip, g_scan.gateway_ip) == 0);
    int is_local = (strcmp(d->ip, g_scan.local_ip) == 0);
    int is_blk   = arp_block_is_blocked(d->ip);
    int mon_act  = mon_list_has(d->ip);
    int hover    = CheckCollisionPointRec(GetMousePosition(), item_r);

    /* Satir zemini (SONAR satir hiyerarsisi) */
    if (is_sel) {
      DrawRectangleRounded(item_r, 0.14f, 5, ui_alpha(COLOR_ACCENT, 28));
      DrawRectangleRoundedLinesEx(item_r, 0.14f, 5, 1.0f,
                                  ui_alpha(COLOR_ACCENT, 120));
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 5, 2,
                    (int)item_r.height - 10, COLOR_ACCENT);
    } else if (is_blk) {
      DrawRectangleRounded(item_r, 0.14f, 5,
                           ui_alpha(COLOR_RED, hover ? 28 : 16));
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 5, 2,
                    (int)item_r.height - 10, COLOR_RED);
    } else if (hover) {
      DrawRectangleRounded(item_r, 0.14f, 5, (Color){255, 255, 255, 10});
    } else if (vi & 1) {
      DrawRectangleRounded(item_r, 0.14f, 5, (Color){255, 255, 255, 3});
    }

    Rectangle tbtn = {item_r.x + item_r.width - 44, (float)(iy + 9), 40, 22};
    Rectangle mbtn = {tbtn.x - 58, (float)(iy + 9), 54, 22};
    int over_mbtn = CheckCollisionPointRec(GetMousePosition(), mbtn);
    int over_tbtn = CheckCollisionPointRec(GetMousePosition(), tbtn);

    if (ui_toggle_chip(mbtn, "WATCH", mon_act, COLOR_GREEN, 1, 7)) {
      mon_list_toggle(d->ip);
      continue;
    }

    int can_toggle = blk_eng && !is_gw && !is_local;
    Color bcol = is_blk ? COLOR_ACCENT2 : COLOR_RED;
    if (ui_action_btn(tbtn, is_blk ? "FIX" : "CUT", bcol, can_toggle, 7)) {
      arp_block_set(d->ip, d->mac, is_blk ? 0 : 1);
      arp_block_get_snapshot(&g_arp_block);
      continue;
    }

    Color dotc = is_blk ? COLOR_RED
                        : (mon_act ? COLOR_GREEN
                                   : (is_gw ? COLOR_ACCENT2 : COLOR_TEXT_DIM));
    DrawCircle((int)item_r.x + 10, iy + 12, 2.5f, dotc);

    int text_x = (int)item_r.x + 19;
    int text_lim = (int)mbtn.x - 6;

    const char *pill_txt = is_blk ? "CUT"
                                  : (is_gw ? "GW"
                                           : (is_local ? "LOCAL" : NULL));
    Color pill_col = is_blk ? COLOR_RED
                            : (is_gw ? COLOR_ACCENT2 : COLOR_GREEN);
    int pill_need = pill_txt ? (ui_text_w(pill_txt, 7) + 16) : 0;

    int ip_max_w = text_lim - text_x - pill_need;
    if (ip_max_w < 68) {
      pill_txt = NULL;
      ip_max_w = text_lim - text_x;
    }
    ui_clip_text(text_x, iy + 6, 9, is_blk ? COLOR_RED : COLOR_TEXT, ip_max_w,
                 d->ip);

    if (pill_txt) {
      int ipw = ui_text_w(d->ip, 9);
      if (ipw > ip_max_w) ipw = ip_max_w;
      int px = text_x + ipw + 6;
      if (px + ui_text_w(pill_txt, 7) + 10 <= text_lim)
        ui_pill_badge(px, iy + 4, pill_txt, 7, pill_col);
    }

    char sub[160];
    const char *extra = d->hostname[0] ? d->hostname : d->vendor;
    if (extra && extra[0])
      snprintf(sub, sizeof(sub), "%s  ·  %s", d->mac, extra);
    else
      snprintf(sub, sizeof(sub), "%s", d->mac[0] ? d->mac : "--:--:--:--:--:--");
    ui_clip_text(text_x, iy + 24, 7, COLOR_TEXT_DIM, text_lim - text_x, sub);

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
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = rx + 10;
  int cw = rw - 20;

  DrawRectangle(cx, ry + 10, 3, 10, COLOR_GREEN);
  DrawTextC("WATCHLIST", cx + 9, ry + 9, 9, COLOR_TEXT);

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
    int bx = cx + 9 + ui_text_w("WATCHLIST", 9) + 6;
    if (bx + ui_text_w(cnt, 7) + 14 < (int)mab.x) {
      ui_pill_badge(bx, ry + 7, cnt, 7,
                    g_mon_count > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
    }
  }

  if (ui_action_btn(mab, add_lbl, COLOR_ACCENT2,
                    g_scan.device_count > 0, 7)) {
    for (int i = 0; i < g_scan.device_count; i++) {
      const char *dip = g_scan.devices[i].ip;
      if (!dip[0] || mon_list_has(dip)) continue;
      if (mon_list_toggle(dip) < 0) break;
    }
  }
  if (ui_action_btn(mcb, "CLEAR", COLOR_RED, g_mon_count > 0, 7)) {
    g_mon_count = 0;
    g_scroll_mon_list = 0;
    mon_list_sync_scope();
    if (g_capture_all || g_capture_active_ip[0]) capture_stop_all();
  }

  DrawRectangle(rx + 6, ry + 30, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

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
        DrawRectangleRounded(row, 0.16f, 4, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangleRoundedLinesEx(row, 0.16f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.16f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.16f, 4, (Color){255, 255, 255, 3});
      }

      DrawCircle((int)row.x + 8, iy + 11, 2.5f, COLOR_GREEN);

      Rectangle xb = {row.x + row.width - 22, (float)(iy + 3), 18.0f, 16.0f};
      int over_x = CheckCollisionPointRec(GetMousePosition(), xb);

      int ip_x = (int)row.x + 17;
      DrawTextC(g_mon_ips[i], ip_x, iy + 6, 9, COLOR_TEXT);

      const char *mm = mon_list_mac_of(g_mon_ips[i]);
      if (mm && mm[0]) {
        int mac_x = ip_x + ui_text_w(g_mon_ips[i], 9) + 10;
        int mac_max = (int)xb.x - 6 - mac_x;
        if (mac_max > 40)
          ui_clip_text(mac_x, iy + 7, 7, COLOR_TEXT_DIM, mac_max, mm);
      }

      if (ui_action_btn(xb, "X", COLOR_RED, 1, 7)) {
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
  Color bdr = blk_n > 0 ? ui_alpha(COLOR_RED, 130)
                        : ui_alpha(COLOR_BORDER, 130);
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, bdr);

  int cx = x + 10;
  int cw = w - 20;

  int mot_left = x + w - 10;
  {
    const char *mst = blk_eng ? "ENGINE OK" : "NO ENGINE";
    Color msc = blk_eng ? COLOR_GREEN : COLOR_RED;
    int mw = ui_text_w(mst, 7);
    int mx = x + w - 10 - mw;
    mot_left = mx - 14;
    draw_led((float)(mx - 7), (float)(y + 13), 2.5f, msc, 0);
    DrawTextC(mst, mx, y + 10, 7, msc);
  }

  DrawRectangle(cx, y + 10, 3, 10, COLOR_RED);
  int title_max = mot_left - (cx + 9) - 4;
  ui_clip_text(cx + 9, y + 9, 9, blk_n > 0 ? COLOR_RED : COLOR_TEXT,
               title_max > 40 ? title_max : 40, "ARP BLOCKLIST");
  if (blk_n > 0) {
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", blk_n);
    int bx = cx + 9 + ui_text_w("ARP BLOCKLIST", 9) + 6;
    if (bx + ui_text_w(cnt, 7) + 12 < mot_left)
      ui_pill_badge(bx, y + 7, cnt, 7, COLOR_RED);
  }

  DrawRectangle(x + 6, y + 30, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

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

/* ========== Main Dashboard Panel (2-Zone Layout + Dismissible Quick-Start) ========== */
void draw_panel_dashboard(int W, int H) {
  int y0      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;

  /* Dismissible compact 4-step Quick-Start strip */
  if (!g_dash_qs_dismissed) {
    int qs_h = 30;
    Rectangle qr = {(float)pad, (float)y0, (float)(W - pad * 2), (float)qs_h};
    DrawRoundedPanel(qr, COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));
    DrawRectangle(pad + 1, y0 + 5, 2, qs_h - 10, COLOR_ACCENT2);

    int s1_ok = (g_scan.device_count > 0);
    int s2_ok = (g_mon_count > 0);
    int s3_ok = (g_capture_all || g_capture_active_ip[0] != '\0');

    int qx = pad + 12;
    DrawTextC("WORKFLOW:", qx, y0 + 10, 7, COLOR_TEXT_DIM);
    qx += ui_text_w("WORKFLOW:", 7) + 10;

    struct { const char *lbl; int done; int action; } steps[4] = {
      { "1. Scan LAN",          s1_ok, 0 },
      { "2. Add to Watchlist",  s2_ok, 1 },
      { "3. Start Monitoring",  s3_ok, 2 },
      { "4. Inspect & Report",  0,     3 },
    };
    int xlim = W - pad - 30;
    for (int i = 0; i < 4; i++) {
      int sw = ui_text_w(steps[i].lbl, 7) + 20;
      if (qx + sw > xlim) break;
      Color sc = steps[i].done ? COLOR_GREEN : (i == 3 ? COLOR_ACCENT2 : COLOR_TEXT_SEC);
      Rectangle sr = {(float)qx, (float)(y0 + 5), (float)sw, 20.0f};
      int en = (i == 0) ? 0 : ((i == 1) ? (s1_ok && !s2_ok) : ((i == 2) ? (s2_ok && !s3_ok) : 1));
      if (ui_toggle_chip(sr, steps[i].lbl, steps[i].done, sc, en || steps[i].done, 7)) {
        if (i == 1 && s1_ok && !s2_ok) {
          for (int k = 0; k < g_scan.device_count; k++) {
            const char *dip = g_scan.devices[k].ip;
            if (!dip[0] || mon_list_has(dip)) continue;
            if (mon_list_toggle(dip) < 0) break;
          }
        } else if (i == 2 && s2_ok && !s3_ok) {
          capture_start_all();
        } else if (i == 3) {
          g_active_tab = TAB_DOSSIER;
        }
      }
      qx += sw + 6;
      if (i < 3 && qx + 14 < xlim) {
        DrawTextC("->", qx, y0 + 10, 7, COLOR_TEXT_DIM);
        qx += 16;
      }
    }

    if (ui_action_btn((Rectangle){(float)(W - pad - 24), (float)(y0 + 5), 18.0f, 20.0f},
                      "x", COLOR_TEXT_DIM, 1, 8)) {
      g_dash_qs_dismissed = 1;
    }
    y0 += qs_h + 8;
  }

  int total_h = H - y0 - pad;
  if (total_h < 200) total_h = 200;

  int blk_eng = arp_block_engine_ok();
  int modal_open = (g_dash_cfg_open || g_dash_passive_open);
  if (modal_open) ui_set_input_locked(1);

  int left_w = (W < 1020) ? 330 : 396;
  draw_dash_devices_panel(pad, y0, left_w, total_h, blk_eng);

  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 300) rw = 300;

  int top_h = 56;
  int card_gap = 8;
  int cw = (rw - card_gap * 2) / 3;
  char buf[64], sub[128];

  snprintf(buf, sizeof(buf), "%d", g_scan.total);
  snprintf(sub, sizeof(sub), "Net: %s",
           g_scan.network_range[0] ? g_scan.network_range : "...");
  draw_stat_card((Rectangle){(float)rx, (float)y0, (float)cw, (float)top_h},
                 "HOSTS", buf, COLOR_ACCENT, sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.gateway_ip[0] ? g_scan.gateway_ip : "...");
  snprintf(sub, sizeof(sub), "MAC: %s",
           g_scan.gateway_mac[0] ? g_scan.gateway_mac : "-");
  draw_stat_card(
      (Rectangle){(float)(rx + cw + card_gap), (float)y0, (float)cw, (float)top_h},
      "GATEWAY", buf, COLOR_ACCENT2, sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.local_ip[0] ? g_scan.local_ip : "...");
  snprintf(sub, sizeof(sub), "%s",
           g_scan.local_iface[0] ? g_scan.local_iface : "no interface");
  int c3x = rx + (cw + card_gap) * 2;
  int c3w = rx + rw - c3x;
  draw_stat_card(
      (Rectangle){(float)c3x, (float)y0, (float)c3w, (float)top_h},
      "THIS HOST", buf, COLOR_GREEN, sub);
  {
    int cfgw = ui_text_w("NIC/CFG", 7) + 12;
    if (cfgw < 50) cfgw = 50;
    Rectangle cfgb = {(float)(c3x + c3w - cfgw - 6), (float)(y0 + 5),
                      (float)cfgw, 17.0f};
    if (!g_dash_cfg_open && !g_dash_passive_open &&
        ui_action_btn(cfgb, "NIC/CFG", COLOR_ACCENT2, 1, 7)) {
      dash_open_netcfg();
    }
  }

  /* 2b) Orta satir: yan yana Izleme Listesi ve Engellenen Cihazlar */
  int mid_y = y0 + top_h + gap;
  int mid_h = (total_h - top_h - gap * 2) * 39 / 100;
  if (mid_h < 164) mid_h = 164;
  if (mid_h > 220) mid_h = 220;
  int half_w = (rw - gap) / 2;

  draw_mon_list_panel(rx, mid_y, half_w, mid_h);
  draw_blocked_list_panel(rx + half_w + gap, mid_y, rw - half_w - gap, mid_h,
                          blk_eng);

  /* 2c) Alt bolge: cihaz seciliyse kompakt Cihaz Detayi + altta Tarama Kayitlari;
   * secili degilse Tarama Kayitlari tam yukseklik. */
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
    draw_right_panel_logs(rx, bot_y, rw, bot_h);
  }

  /* Ortalanmis modallar: tum panellerin ustunde cizilir (sifir tasma, arka tiklama kilitli) */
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
  strncpy(g_capture_iface, g_scan.local_iface, MAX_IFACE_LEN - 1);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);
  arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
  arp_spoof_set_full_mitm(0);
  if (full_monitor_get_capture_mode() != CAPTURE_MODE_PASSIVE &&
      g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    full_monitor_set_capture_mode(CAPTURE_MODE_ACTIVE_GW_MITM);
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
  strncpy(g_capture_iface, g_scan.local_iface, MAX_IFACE_LEN - 1);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);

  /* Yerel cihaz degilse ve pasif mod secilmediyse ARP spoof baslat.
   * TAM MITM: hedefin LAN'daki diger TUM cihazlarla olan trafigi de
   * bizden gecsin (hedef <-> partner 2 yonlu zehirleme). Boylece hedef
   * TV'ye, laptop'a vs. ne gonderiyorsa paketleri gorunur olur. */
  int is_local = (strcmp(ip, g_scan.local_ip) == 0);
  if (!is_local && full_monitor_get_capture_mode() != CAPTURE_MODE_PASSIVE &&
      g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    full_monitor_set_capture_mode(CAPTURE_MODE_ACTIVE_FULL_MITM);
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
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  char sc[32];
  snprintf(sc, sizeof(sc), "Scan #%d", g_scan.scan_count);
  int sc_x = rx + rw - ui_text_w(sc, 7) - 12;
  DrawTextC(sc, sc_x, ry + 10, 7, COLOR_TEXT_DIM);

  int cx = rx + 10;
  DrawRectangle(cx, ry + 10, 3, 10, COLOR_ACCENT2);
  DrawTextC("SCAN LOGS", cx + 9, ry + 9, 9, COLOR_TEXT);
  int sub_x = cx + 9 + ui_text_w("SCAN LOGS", 9) + 12;
  int sub_max = sc_x - 10 - sub_x;
  if (sub_max > 40)
    ui_clip_text(sub_x, ry + 10, 7, COLOR_TEXT_DIM, sub_max,
                 "scanner.log  ·  newest first");

  Rectangle lr = {(float)(rx + 10), (float)(ry + 27), (float)(rw - 20),
                  (float)(rh - 35)};
  if (lr.height < 24.0f) return;

  DrawRectangleRounded(lr, 0.025f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 90));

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
                   COLOR_SURFACE, ui_alpha(COLOR_ACCENT, 115));

  int cx = rx + 10;
  int cw = rw - 20;

  Rectangle xbtn = {(float)(rx + rw - 28), (float)(ry + 6), 18.0f, 18.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8)) {
    g_selected_device_ip[0] = '\0';
    return;
  }

  DrawRectangle(cx, ry + 10, 3, 10, COLOR_ACCENT);
  DrawTextC("HOST DETAILS", cx + 9, ry + 9, 9, COLOR_TEXT);
  int bx = cx + 9 + ui_text_w("HOST DETAILS", 9) + 10;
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
    if (mon_in && bx + ui_text_w("WATCHED", 7) + 12 <= badge_lim)
      bx += ui_pill_badge(bx, ry + 7, "WATCHED", 7, COLOR_GREEN) + 5;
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
  int pw = ui_text_w("PASSIVE INFO", 8) + 18;
  if (next_x + pw <= rx + rw - 10) {
    Rectangle pbtn = {(float)next_x, (float)ay, (float)pw, 22.0f};
    if (ui_action_btn(pbtn, "PASSIVE INFO", ph ? COLOR_GREEN : COLOR_TEXT_SEC,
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
                       0.04f, 6, (Color){0, 0, 0, 130});
  DrawRoundedPanel(mr, COLOR_PANEL, ui_alpha(COLOR_ACCENT2, 180));

  int cx = mx + 14;
  int cw = mw - 28;
  int cy = my + 12;

  DrawRectangle(cx, cy + 2, 3, 12, COLOR_ACCENT2);
  DrawTextC("INTERFACE & DISCOVERY SETTINGS", cx + 10, cy, 10, COLOR_TEXT);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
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
  if (ui_action_btn((Rectangle){(float)cx, (float)by, (float)bw1, 24.0f},
                    "APPLY & RESCAN", COLOR_GREEN, 1, 8)) {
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
                       0.04f, 6, (Color){0, 0, 0, 130});
  DrawRoundedPanel(mr, COLOR_PANEL, ui_alpha(COLOR_GREEN, 170));

  int cx = mx + 14;
  int cw = mw - 28;
  int cy = my + 12;

  DrawRectangle(cx, cy + 2, 3, 12, COLOR_GREEN);
  char hdr[96];
  snprintf(hdr, sizeof(hdr), "PASSIVE DISCOVERY · %s", g_selected_device_ip);
  ui_clip_text(cx + 10, cy, 10, COLOR_TEXT, cw - 34, hdr);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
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
                 "No passive DHCP / mDNS / SSDP / LLDP / NDP fingerprint observed yet.");
    ui_clip_text(cx, cy + 32, 8, COLOR_TEXT_DIM, cw,
                 "Start monitoring to passively collect host metadata with zero packets sent.");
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
