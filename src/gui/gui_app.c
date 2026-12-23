/*
 * gui_app.c — uygulama yasam dongusu ve ana cizim dongusu
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"
#include "demo.h"
#include "agent_server.h"

/* ===== Modul durumu ===== */
GuiTab g_active_tab = TAB_DASHBOARD;
static double g_aegis_last_tick = -10.0;
static double g_last_input_ts = 0.0;
static Vector2 g_prev_mouse = {-1.0f, -1.0f};
static int g_cur_target_fps = 60;
static char g_screenshot_dir[512] = "";
static int g_screenshot_tab = 0;
static int g_screenshot_wait = 0;
static int g_screenshot_done = 0;

void gui_set_screenshot_dir(const char *dir) {
  if (dir && dir[0]) {
    snprintf(g_screenshot_dir, sizeof(g_screenshot_dir), "%s", dir);
    g_screenshot_tab = 0;
    g_screenshot_wait = 0;
    g_screenshot_done = 0;
  } else {
    g_screenshot_dir[0] = '\0';
  }
}

static Font load_font_tier(const char *path, int px, const int *cps, int n) {
  Font f = LoadFontEx(path, px, (int *)cps, n);
  if (f.texture.id > 0) {
    /* Bilinear without trilinear mip-blending keeps small & medium UI text razor sharp */
    SetTextureFilter(f.texture, TEXTURE_FILTER_BILINEAR);
  }
  return f;
}

static int build_unicode_codepoints(int *cps, int max_n) {
  int n = 0;
  for (int cp = 0x20; cp < 0x7F && n < max_n; cp++)   cps[n++] = cp; /* ASCII */
  for (int cp = 0xA0; cp < 0x0180 && n < max_n; cp++) cps[n++] = cp; /* Latin-1 + Ext-A (TR) */
  static const int extras[] = {
      0x2013, 0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2026,
      0x2190, 0x2191, 0x2192, 0x2193, 0x2194,
      0x221E, 0x2248, 0x2260, 0x2264, 0x2265,
      0x25B2, 0x25B4, 0x25B6, 0x25B8, 0x25BC, 0x25BE, 0x25C0,
      0x2713, 0x2715
  };
  for (unsigned k = 0; k < sizeof(extras) / sizeof(extras[0]) && n < max_n; k++)
    cps[n++] = extras[k];
  return n;
}

static int aegis_wl_set_cb(const char *ip, int add) {
  if (!ip || !ip[0]) return 0;
  int has = mon_list_has(ip);
  if (add && !has) return mon_list_toggle(ip) > 0 ? 1 : 0;
  if (!add && has) return mon_list_toggle(ip) == 0 ? 1 : 0;
  return 0;
}

/* ========== Public API ========== */
void gui_init(int width, int height) {
  (void)width;
  (void)height;

  /* Pencere: boyutlandirilabilir + 4x MSAA */
  if (g_screenshot_dir[0]) {
    SetConfigFlags(FLAG_MSAA_4X_HINT | FLAG_WINDOW_UNDECORATED);
    InitWindow(width > 0 ? width : 1920, height > 0 ? height : 1080, "Ashwire");
  } else {
    SetConfigFlags(FLAG_WINDOW_RESIZABLE | FLAG_MSAA_4X_HINT);
    InitWindow(1280, 720, "Ashwire");
  }

  /* Masaustu / gorev cubugu pencere ikonu (FHS + proje yolu) */
  {
    const char *app_dir = GetApplicationDirectory();
    char fhs_icon[512] = "";
    ash_resolve_asset("icons/ashwire-256.png", fhs_icon, sizeof(fhs_icon));
    const char *icands[] = {
      fhs_icon[0] ? fhs_icon : "",
      TextFormat("%s../assets/icons/ashwire-256.png", app_dir),
      TextFormat("%sassets/icons/ashwire-256.png", app_dir),
      "assets/icons/ashwire-256.png",
      "/usr/share/icons/hicolor/256x256/apps/ashwire.png",
    };
    for (int i = 0; i < (int)(sizeof(icands) / sizeof(icands[0])); i++) {
      if (icands[i][0] && FileExists(icands[i])) {
        Image icon = LoadImage(icands[i]);
        if (icon.data) {
          SetWindowIcon(icon);
          UnloadImage(icon);
        }
        break;
      }
    }
  }

  /* FLAG_WINDOW_MAXIMIZED bayragi raylib'de güvenilir çalışmıyor;
   * MaximizeWindow() ile açıkça maximize ediyoruz. */
  if (!g_screenshot_dir[0]) {
    MaximizeWindow();
    SetWindowMinSize(800, 600);
  }

  SetTargetFPS(60);
  g_cur_target_fps = 60;
  g_last_input_ts = GetTime();

  /* raygui style — Ashwire Obsidian dark theme (strictly sampled palette) */
  GuiSetStyle(DEFAULT, TEXT_SIZE, 12);
  GuiSetStyle(DEFAULT, BACKGROUND_COLOR, ColorToInt(COLOR_PANEL));
  GuiSetStyle(BUTTON, BASE_COLOR_NORMAL, ColorToInt(COLOR_SURFACE2));
  GuiSetStyle(BUTTON, BASE_COLOR_FOCUSED, ColorToInt(COLOR_PANEL_HOVER));
  GuiSetStyle(BUTTON, BASE_COLOR_PRESSED, ColorToInt(COLOR_SURFACE));
  GuiSetStyle(BUTTON, TEXT_COLOR_NORMAL, ColorToInt(COLOR_TEXT_SEC));
  GuiSetStyle(BUTTON, TEXT_COLOR_FOCUSED, ColorToInt(COLOR_TEXT));
  GuiSetStyle(BUTTON, TEXT_COLOR_PRESSED, ColorToInt(COLOR_TEXT));
  GuiSetStyle(BUTTON, BORDER_COLOR_NORMAL, ColorToInt(ui_alpha(COLOR_BORDER, 95)));
  GuiSetStyle(BUTTON, BORDER_COLOR_FOCUSED, ColorToInt(ui_alpha(COLOR_BORDER, 180)));
  GuiSetStyle(BUTTON, BORDER_WIDTH, 1);

  /* Text inputs — calm obsidian inset; focus darkens interior with blinking '|' caret */
  GuiSetStyle(TEXTBOX, BASE_COLOR_NORMAL, ColorToInt(COLOR_TERMINAL_BG));
  GuiSetStyle(TEXTBOX, BASE_COLOR_FOCUSED, ColorToInt(COLOR_TERMINAL_BG));
  GuiSetStyle(TEXTBOX, BASE_COLOR_PRESSED, ColorToInt((Color){6, 6, 8, 255}));
  GuiSetStyle(TEXTBOX, TEXT_COLOR_NORMAL, ColorToInt(COLOR_TEXT));
  GuiSetStyle(TEXTBOX, TEXT_COLOR_FOCUSED, ColorToInt(COLOR_TEXT));
  GuiSetStyle(TEXTBOX, TEXT_COLOR_PRESSED, ColorToInt(COLOR_TEXT));
  GuiSetStyle(TEXTBOX, BORDER_COLOR_NORMAL, ColorToInt(ui_alpha(COLOR_BORDER, 100)));
  GuiSetStyle(TEXTBOX, BORDER_COLOR_FOCUSED, ColorToInt(ui_alpha(COLOR_BORDER, 118)));
  GuiSetStyle(TEXTBOX, BORDER_COLOR_PRESSED, ColorToInt(ui_alpha(COLOR_BORDER, 108)));
  GuiSetStyle(TEXTBOX, BORDER_WIDTH, 1);

  /* Cok kademeli keskin TTF Font yukleme (DejaVuSans + JetBrainsMono, tam Unicode).
   * 64px tek atlas downscale bulanikligini ve eksik glif '?' hatalarini tamamen giderir. */
  {
    int cps[512];
    int n = build_unicode_codepoints(cps, 512);

    char ui_path[512] = "";
    if (ash_resolve_asset("fonts/DejaVuSans.ttf", ui_path, sizeof(ui_path)) != 0) {
      if (FileExists("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
        snprintf(ui_path, sizeof(ui_path), "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf");
      else
        ash_resolve_asset("fonts/Roboto-Regular.ttf", ui_path, sizeof(ui_path));
    }

    if (ui_path[0] && FileExists(ui_path)) {
      g_font_sm     = load_font_tier(ui_path, 28, cps, n);
      g_font_md     = load_font_tier(ui_path, 44, cps, n);
      g_custom_font = load_font_tier(ui_path, 72, cps, n);
      TraceLog(LOG_INFO, "FONT: %s loaded (3 HD tiers: 28/44/72px, %d glyphs)", ui_path, n);
    } else {
      TraceLog(LOG_WARNING, "FONT: UI font not found, falling back to default font");
    }

    char bold_path[512] = "";
    if (ash_resolve_asset("fonts/DejaVuSans-Bold.ttf", bold_path, sizeof(bold_path)) != 0) {
      if (FileExists("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"))
        snprintf(bold_path, sizeof(bold_path), "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf");
    }
    if (bold_path[0] && FileExists(bold_path)) {
      g_bold_font_sm = load_font_tier(bold_path, 28, cps, n);
      g_bold_font_md = load_font_tier(bold_path, 44, cps, n);
      g_bold_font_lg = load_font_tier(bold_path, 72, cps, n);
      TraceLog(LOG_INFO, "FONT: %s loaded (3 bold HD tiers: 28/44/72px)", bold_path);
    }

    char mono_path[512] = "";
    if (ash_resolve_asset("fonts/JetBrainsMono-Regular.ttf", mono_path, sizeof(mono_path)) != 0) {
      if (FileExists("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf"))
        snprintf(mono_path, sizeof(mono_path),
                 "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf");
    }
    if (mono_path[0] && FileExists(mono_path)) {
      g_mono_font_sm = load_font_tier(mono_path, 28, cps, n);
      g_mono_font_md = load_font_tier(mono_path, 44, cps, n);
      TraceLog(LOG_INFO, "FONT: %s loaded (mono HD tiers: 28/44px, %d glyphs)", mono_path, n);
    }
  }
  if (g_font_md.texture.id > 0) {
    GuiSetFont(g_font_md);
  } else if (g_font_sm.texture.id > 0) {
    GuiSetFont(g_font_sm);
  } else if (g_custom_font.texture.id > 0) {
    GuiSetFont(g_custom_font);
  }

  /* AEGIS izleme listesi kancalari + P2 moduller */
  aegis_set_watchlist_hooks(mon_list_has, aegis_wl_set_cb);
  gui_p2_init();
}

void gui_cleanup(void) {
  gui_atlas_cleanup();
  gui_dossier_cleanup();
  gui_sonar_cleanup();
  dui_job_shutdown();
  if (g_font_sm.texture.id > 0) UnloadFont(g_font_sm);
  if (g_font_md.texture.id > 0) UnloadFont(g_font_md);
  if (g_custom_font.texture.id > 0) UnloadFont(g_custom_font);
  if (g_bold_font_sm.texture.id > 0) UnloadFont(g_bold_font_sm);
  if (g_bold_font_md.texture.id > 0) UnloadFont(g_bold_font_md);
  if (g_bold_font_lg.texture.id > 0) UnloadFont(g_bold_font_lg);
  if (g_mono_font_sm.texture.id > 0) UnloadFont(g_mono_font_sm);
  if (g_mono_font_md.texture.id > 0) UnloadFont(g_mono_font_md);
  CloseWindow();
}

int gui_should_close(void) { return g_screenshot_done || WindowShouldClose(); }

Font  gui_font(void)  { return g_custom_font; }

float gui_scale(void) { return g_ui_scale; }

void gui_draw(void) {
  int monitor = GetCurrentMonitor();
  int m_height = g_screenshot_dir[0] ? GetScreenHeight() : GetMonitorHeight(monitor);
  if (m_height <= 0) m_height = GetScreenHeight();

  /* Monitor cozunurlugune gore olcek (720p -> 1.0, 1080p -> 1.5, 2K -> 2.0, 4K -> 3.0) */
  g_ui_scale = (float)m_height / 720.0f;
  if (g_ui_scale < 0.8f)
    g_ui_scale = 0.8f;
  g_phys_scale = g_ui_scale;

  int W = GetScreenWidth();
  int H = GetScreenHeight();

  /* Mantiksal (Logical) ekran boyutunu hesapla */
  int V_WIDTH = (int)(W / g_ui_scale);
  int V_HEIGHT = (int)(H / g_ui_scale);

  /* Mouse koordinatlarini logical koordinatlara cevir */
  SetMouseScale(1.0f / g_ui_scale, 1.0f / g_ui_scale);
  SetMouseOffset(0, 0);

  /* Periyodik veri yenileme (her 2 saniye) + uyarlamali 60 FPS enerji tasarrufu */
  double now = GetTime();
  {
    Vector2 mp_raw = GetMousePosition();
    int active_evt =
        (fabsf(mp_raw.x - g_prev_mouse.x) > 0.5f ||
         fabsf(mp_raw.y - g_prev_mouse.y) > 0.5f ||
         IsMouseButtonDown(MOUSE_BUTTON_LEFT) ||
         IsMouseButtonDown(MOUSE_BUTTON_RIGHT) ||
         fabsf(GetMouseWheelMove()) > 0.01f ||
         GetKeyPressed() != 0);
    g_prev_mouse = mp_raw;
    if (active_evt) g_last_input_ts = now;

    int want_fps = 60;
    if (!IsWindowFocused()) {
      want_fps = 12;
    } else if (g_active_tab == TAB_ATLAS || (now - g_last_input_ts) < 5.0 ||
               portscan_is_running()) {
      want_fps = 60;
    } else {
      want_fps = 24;
    }
    if (want_fps != g_cur_target_fps) {
      SetTargetFPS(want_fps);
      g_cur_target_fps = want_fps;
    }
  }
  if (demo_is_active() && (g_capture_all || g_capture_active_ip[0])) {
    demo_tick(now);
  }
  if (now - g_last_refresh > 2.0) {
    scanner_get_results(&g_scan);
    scanner_get_log(&g_scanlog);

    /* Arayuz degisti (enp6s0 dustu -> wlan0 kaldi): aktif izleme eski
       NIC'e takili kalmasin; yeni default-route arayuzunde yeniden
       baslat (spoof dahil). Tarayici her taramada local_iface'i
       canli gunceller. */
    if ((g_capture_all || g_capture_active_ip[0]) && g_scan.local_iface[0] &&
        g_capture_iface[0] && strcmp(g_capture_iface, g_scan.local_iface) != 0) {
      fprintf(stderr,
              "[GUI] Interface changed: %s -> %s, restarting capture\n",
              g_capture_iface, g_scan.local_iface);
      int was_all = g_capture_all;
      char saved_ip[MAX_IP_LEN];
      strncpy(saved_ip, g_capture_active_ip, MAX_IP_LEN - 1);
      capture_stop_all();
      if (was_all)
        capture_start_all();
      else if (saved_ip[0])
        capture_start_for(saved_ip);
    }

    ids_set_mac_context(g_scan.local_mac, g_scan.gateway_mac,
                        g_scan.gateway_ip, g_scan.local_ip);
    arp_block_set_context(g_scan.local_iface, g_scan.local_mac,
                          g_scan.gateway_ip, g_scan.gateway_mac,
                          g_scan.local_ip);
    blocklist_refresh();
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();

    /* Hybrid auto-watchlist: automatically register connected endpoint agent
     * IPs into the monitored scope (marked AGENT / Zero-Spoof). */
    {
      char aips[AGENT_MAX_HOSTS][46];
      int an = agent_server_get_host_ips(aips, AGENT_MAX_HOSTS);
      for (int ai = 0; ai < an; ai++) {
        mon_list_add(aips[ai]);
      }
    }

    if (g_capture_all) {
      /* Selective ARP-Spoof rule: ONLY manually added non-agent / non-NetFlow
       * devices (phones, IoT, cameras) receive ARP spoof. Agent & NetFlow
       * hosts are strictly excluded (Zero-Spoof). */
      static Device mondevs[MAX_DEVICES];
      int mcnt = 0;
      for (int mi = 0; mi < g_scan.device_count && mcnt < MAX_DEVICES; mi++)
        if (mon_host_needs_arp_spoof(g_scan.devices[mi].ip))
          mondevs[mcnt++] = g_scan.devices[mi];
      arp_spoof_sync_targets(mondevs, mcnt, g_scan.gateway_ip,
                             g_scan.local_ip);
    }
    g_last_refresh = now;
  }

  /* AEGIS otonom mudahale motoru: her 0.5 sn'de tum sensorleri degerlendir + TTL */
  if (now - g_aegis_last_tick >= 0.5) {
    aegis_tick(&g_scan);
    blocklist_refresh();
    g_aegis_last_tick = now;
  }

  BeginDrawing();
  ClearBackground(COLOR_BG);

  /* Vektorel zoom islemini uygulayan kamera */
  Camera2D camera = {0};
  camera.zoom = g_ui_scale;
  BeginMode2D(camera);

  /* Metin secimi & sag-tik kopyalama menusu — kare basi hazirlik */
  ui_textsel_begin_frame(V_WIDTH, V_HEIGHT);
  gui_ux_handle_shortcuts();

  int set_modal = gui_settings_is_open();
  int ux_modal  = gui_ux_modal_open();
  int ai_hover  = (!set_modal && !ux_modal) ? gui_ai_captures_mouse(V_WIDTH, V_HEIGHT) : 0;
  int global_modal = (set_modal || ux_modal);
  int tab_modal = ((g_active_tab == TAB_DASHBOARD && gui_dashboard_modal_open()) ||
                   (g_active_tab == TAB_SIPHON && gui_siphon_modal_open()) ||
                   (g_active_tab == TAB_SONAR && gui_sonar_modal_open()));

  /* Ust baslik: herhangi bir global veya sekme modali acikken kilitlenir */
  if (global_modal || tab_modal) ui_set_input_locked(1);
  draw_header(V_WIDTH);
  if (global_modal || tab_modal) ui_set_input_locked(0);

  /* Sekme icerigi: non-blocking AI penceresi yalnizca fare ustundeyken alttaki tiklamayi tutar */
  if (global_modal || ai_hover) ui_set_input_locked(1);

  switch (g_active_tab) {
  case TAB_DASHBOARD:
    draw_panel_dashboard(V_WIDTH, V_HEIGHT);
    break;
  case TAB_WARDEN:
    draw_panel_warden(V_WIDTH, V_HEIGHT);
    break;
  case TAB_ATLAS:
    draw_panel_atlas(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SENSORS:
    draw_panel_sensors(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SIPHON:
    draw_panel_siphon(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SONAR:
    draw_panel_sonar(V_WIDTH, V_HEIGHT);
    break;
  case TAB_DOSSIER:
    draw_panel_dossier(V_WIDTH, V_HEIGHT);
    break;
  case TAB_ARBITER:
    draw_panel_arbiter(V_WIDTH, V_HEIGHT);
    break;
  case TAB_AEGIS:
    draw_panel_aegis(V_WIDTH, V_HEIGHT);
    break;
  default:
    break;
  }

  if (global_modal || ai_hover) ui_set_input_locked(0);

  /* Yüzen kenar AI kulakçığı & non-blocking chatbot penceresi (Settings/UX modali altinda kilitli) */
  if (set_modal || ux_modal) ui_set_input_locked(1);
  gui_ai_draw_modal(V_WIDTH, V_HEIGHT);
  if (set_modal || ux_modal) ui_set_input_locked(0);

  /* Global modallar katman sirasina gore cizilir */
  if (set_modal) {
    if (ux_modal) ui_set_input_locked(1);
    gui_settings_draw_modal(V_WIDTH, V_HEIGHT);
    if (ux_modal) ui_set_input_locked(0);
  }
  gui_ux_draw_overlays(V_WIDTH, V_HEIGHT);

  /* Ust uyari rozeti: tum panellerin USTUNDE cizilir */
  draw_header_notice(V_WIDTH);

  /* Deferred hover tooltips (above panels & modals, below right-click menu) */
  ui_draw_tooltip_overlay(V_WIDTH, V_HEIGHT);

  /* Metin secimi vurgusu, sag-tik menusu ve kopyalama bildirimi (en ustte) */
  ui_textsel_end_frame(V_WIDTH, V_HEIGHT);

  EndMode2D();
  EndDrawing();

  /* Otomatik ekran goruntusu yakalama modu (--screenshots <dir>) */
  if (g_screenshot_dir[0] && !g_screenshot_done) {
    static const char *tab_names[TAB_COUNT] = {
      "dashboard", "atlas", "warden", "sensors", "siphon",
      "sonar", "arbiter", "aegis", "dossier"
    };
    if (g_screenshot_wait == 0) {
      g_active_tab = (GuiTab)g_screenshot_tab;
    }
    g_screenshot_wait++;
    if (g_screenshot_wait >= 18) {
      char outpath[640];
      snprintf(outpath, sizeof(outpath), "%s/%s.png",
               g_screenshot_dir, tab_names[g_screenshot_tab]);
      TakeScreenshot(outpath);
      g_screenshot_tab++;
      g_screenshot_wait = 0;
      if (g_screenshot_tab >= TAB_COUNT) {
        g_screenshot_done = 1;
      } else {
        g_active_tab = (GuiTab)g_screenshot_tab;
      }
    }
  }

  /* Input state reset (sistem diger elemanlari etkilemesin diye) */
  SetMouseScale(1, 1);
}

void gui_select_device(const char *ip) {
  strncpy(g_selected_device_ip, ip, MAX_IP_LEN - 1);
  g_scroll_device_detail = 0;
}

void demo_setup_gui(void) {
  if (!demo_is_active()) return;
  scanner_get_results(&g_scan);
  scanner_get_log(&g_scanlog);

  /* Tum kesfedilen cihazlari Izleme Listesine ekle -> WARDEN + ARBITER kapsaminda */
  for (int i = 0; i < g_scan.device_count; i++) {
    if (!mon_list_has(g_scan.devices[i].ip))
      mon_list_toggle(g_scan.devices[i].ip);
  }
  mon_list_sync_scope();

  /* Aktif ag izleme durumunu ac */
  g_capture_all = 1;
  g_capture_active_ip[0] = '\0';
  strncpy(g_capture_iface, g_scan.local_iface, MAX_IFACE_LEN - 1);
  g_nm_flow_dirty = 1;

  ids_set_mac_context(g_scan.local_mac, g_scan.gateway_mac,
                      g_scan.gateway_ip, g_scan.local_ip);
  arp_block_set_context(g_scan.local_iface, g_scan.local_mac,
                        g_scan.gateway_ip, g_scan.gateway_mac,
                        g_scan.local_ip);
  blocklist_refresh();
  g_ids_alert_count =
      ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
  ids_rebuild_alert_view();

  /* AEGIS baseline'ini hemen olustur */
  aegis_refresh_baseline(&g_scan);

  /* SIPHON acildiginda saldirganin canli paketleri + PDU/Hex hazir gorunsun */
  gui_siphon_select_target("10.42.0.199");
  g_selected_packet_num = 89; /* HTTP SQLi paketi (10.42.0.199 -> 10.42.0.10) */

  g_last_refresh = GetTime();
}
