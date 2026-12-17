/*
 * gui_ux.c — Power-User UX: Global Shortcuts, F1 Help Modal,
 *            Unified Host Right-Click Context Menu & First-Run Onboarding
 */
#include "gui_internal.h"
#include "demo.h"

/* ===== 1. Unified Host Row Right-Click Context Menu ===== */
typedef struct {
  int     open;
  int     just_opened;
  char    ip[MAX_IP_LEN];
  char    mac[MAX_MAC_LEN];
  Vector2 pos;
  Rectangle rect;
} HostCtxMenu;

static HostCtxMenu g_hcm = {0};

/* ===== 2. Keyboard Shortcuts Help Modal (F1) ===== */
static int g_help_open = 0;
static int g_help_just_opened = 0;

/* ===== 3. First-Run Onboarding Modal ===== */
static int g_onb_open = 0;
static int g_onb_checked = 0;
static int g_onb_step = 0;
static PlatformIface g_onb_ifaces[16];
static int g_onb_iface_n = 0;

void ui_host_cmenu_open(const char *ip, const char *mac, Vector2 mp) {
  if (!ip || !ip[0]) return;
  memset(&g_hcm, 0, sizeof(g_hcm));
  g_hcm.open = 1;
  g_hcm.just_opened = 1;
  snprintf(g_hcm.ip, sizeof(g_hcm.ip), "%s", ip);
  if (mac && mac[0]) snprintf(g_hcm.mac, sizeof(g_hcm.mac), "%s", mac);
  g_hcm.pos = mp;
}

int ui_host_cmenu_is_open(void) { return g_hcm.open; }
int gui_ux_modal_open(void) { return g_help_open || g_onb_open || g_hcm.open; }

void gui_ux_handle_shortcuts(void) {
  if (ui_input_locked() && !g_help_open && !g_onb_open) return;

  /* F1: toggle shortcut help */
  if (IsKeyPressed(KEY_F1)) {
    g_help_open = !g_help_open;
    if (g_help_open) g_help_just_opened = 1;
    return;
  }

  int alt  = IsKeyDown(KEY_LEFT_ALT) || IsKeyDown(KEY_RIGHT_ALT);
  int ctrl = IsKeyDown(KEY_LEFT_CONTROL) || IsKeyDown(KEY_RIGHT_CONTROL);

  /* Alt+1..8: instant tab navigation */
  if (alt) {
    for (int k = 0; k < (int)TAB_COUNT && k < 8; k++) {
      if (IsKeyPressed(KEY_ONE + k)) {
        g_active_tab = (GuiTab)k;
        return;
      }
    }
  }

  /* Ctrl+, : open Settings Hub */
  if (ctrl && IsKeyPressed(KEY_COMMA)) {
    gui_settings_open(0);
    return;
  }

  /* Ctrl+E : jump directly to DOSSIER Report Studio */
  if (ctrl && IsKeyPressed(KEY_E)) {
    g_active_tab = TAB_DOSSIER;
    mon_notice_set(tr("Switched to DOSSIER Report Studio (Ctrl+E)",
                      "DOSSIER Rapor Studyosu acildi (Ctrl+E)"));
    return;
  }

  /* Space on SIPHON (when no modal open): pause/resume live packet stream */
  if (!g_help_open && !g_onb_open && !gui_settings_is_open() &&
      !gui_ai_modal_is_open() && !gui_siphon_modal_open() &&
      g_active_tab == TAB_SIPHON && IsKeyPressed(KEY_SPACE)) {
    g_nm_flow_paused = !g_nm_flow_paused;
    mon_notice_set(g_nm_flow_paused ? "SIPHON stream paused (Space)"
                                    : "SIPHON stream resumed (Space)");
  }
}

static void draw_host_cmenu(int W, int H) {
  if (!g_hcm.open) return;

  int has_mac = (g_hcm.mac[0] != '\0');
  int watched = mon_list_has(g_hcm.ip);

  struct { const char *lbl; int id; } items[8];
  int n = 0;
  items[n++] = (typeof(items[0])){ "Copy IP Address",      1 };
  if (has_mac)
    items[n++] = (typeof(items[0])){ "Copy MAC Address",   2 };
  items[n++] = (typeof(items[0])){ "Inspect in SIPHON",    3 };
  items[n++] = (typeof(items[0])){ "Scan with SONAR",      4 };
  items[n++] = (typeof(items[0])){ "Open 360° DOSSIER",    5 };
  items[n++] = (typeof(items[0])){ "Policy in ARBITER",    6 };
  items[n++] = (typeof(items[0])){ watched ? "Remove from Watchlist" : "Add to Watchlist", 7 };
  items[n++] = (typeof(items[0])){ "Analyze with AI (Opt-in)", 8 };

  float mw = 196.0f;
  float mh = 26.0f + (float)n * 24.0f + 6.0f;
  float mx = g_hcm.pos.x + 2.0f;
  float my = g_hcm.pos.y + 2.0f;
  if (mx + mw > (float)W - 6.0f) mx = (float)W - 6.0f - mw;
  if (my + mh > (float)H - 6.0f) my = (float)H - 6.0f - mh;
  if (mx < 6.0f) mx = 6.0f;
  if (my < 6.0f) my = 6.0f;
  Rectangle r = {mx, my, mw, mh};
  g_hcm.rect = r;

  ui_textsel_register_btn(r);
  ui_textsel_push_suppress();
  DrawRectangleRounded((Rectangle){r.x + 2, r.y + 3, r.width, r.height},
                       0.10f, 6, (Color){0, 0, 0, 140});
  DrawRectangleRounded(r, 0.10f, 6, (Color){20, 20, 24, 252});
  DrawRectangleRoundedLinesEx(r, 0.10f, 6, 1.0f, ui_alpha(COLOR_ACCENT2, 190));

  ui_clip_text((int)r.x + 10, (int)r.y + 6, 7, COLOR_ACCENT2, (int)r.width - 20, g_hcm.ip);
  DrawRectangle((int)r.x + 6, (int)r.y + 21, (int)r.width - 12, 1, ui_alpha(COLOR_BORDER, 110));

  Vector2 mp = GetMousePosition();
  int click = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  if (g_hcm.just_opened) { g_hcm.just_opened = 0; click = 0; }

  float y = r.y + 25.0f;
  for (int i = 0; i < n; i++) {
    Rectangle rr = {r.x + 4.0f, y, r.width - 8.0f, 22.0f};
    int hov = CheckCollisionPointRec(mp, rr);
    if (hov) DrawRectangleRounded(rr, 0.2f, 4, ui_alpha(COLOR_ACCENT2, 52));
    ui_clip_text((int)rr.x + 8, (int)rr.y + 6, 8, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                 (int)rr.width - 14, items[i].lbl);
    if (hov && click) {
      switch (items[i].id) {
      case 1: SetClipboardText(g_hcm.ip); mon_notice_set("IP copied to clipboard"); break;
      case 2: SetClipboardText(g_hcm.mac); mon_notice_set("MAC copied to clipboard"); break;
      case 3: gui_siphon_filter_ip(g_hcm.ip); break;
      case 4: gui_sonar_focus_ip(g_hcm.ip); break;
      case 5: gui_dossier_focus_ip(g_hcm.ip); break;
      case 6: gui_arbiter_focus_ip(g_hcm.ip); break;
      case 7: mon_list_toggle(g_hcm.ip); break;
      case 8: {
        char ctx[512];
        snprintf(ctx, sizeof(ctx), "Host IP: %s | MAC: %s | Monitored: %s | Network: %s",
                 g_hcm.ip, g_hcm.mac[0] ? g_hcm.mac : "unknown",
                 watched ? "yes" : "no", g_scan.network_range);
        gui_ai_open_analysis(g_hcm.ip, ctx);
        break;
      }
      }
      g_hcm.open = 0;
    }
    y += 24.0f;
  }
  ui_textsel_pop_suppress();

  if (IsKeyPressed(KEY_ESCAPE) ||
      (click && !CheckCollisionPointRec(mp, r)) ||
      fabsf(GetMouseWheelMove()) > 0.01f) {
    g_hcm.open = 0;
  }
}

static void draw_help_modal(int W, int H) {
  if (!g_help_open) return;
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
  int mw = 460, mh = 320;
  int mx = (W - mw) / 2, my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
  DrawRoundedPanel(mr, (Color){20, 20, 23, 255}, ui_alpha(COLOR_ACCENT2, 185));
  DrawRectangle(mx + 12, my + 12, 3, 12, COLOR_ACCENT2);
  DrawTextBold(tr("KEYBOARD SHORTCUTS (F1)", "KLAVYE KISAYOLLARI (F1)"),
               mx + 22, my + 11, 10, 0.8f, COLOR_TEXT);
  if (ui_action_btn((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 22.0f, 20.0f},
                    "X", COLOR_RED, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_help_open = 0;
    return;
  }

  static const struct { const char *k; const char *d; } rows[] = {
      { "Alt + 1 .. 8",  "Switch directly between DASHBOARD .. DOSSIER tabs" },
      { "Ctrl + ,",      "Open Settings, SQLite DB, Notifications, AI & Probe hub" },
      { "Ctrl + E",      "Jump to DOSSIER Report Studio (HTML / PDF / MD / JSON)" },
      { "Space",         "Pause / Resume live packet capture in SIPHON" },
      { "Right-Click",   "Host quick actions (Copy IP/MAC, SIPHON, SONAR, ARBITER)" },
      { "Ctrl + C",      "Copy highlighted text selection to clipboard" },
      { "F1",            "Toggle this keyboard shortcuts reference" },
      { "Esc",           "Close active modal, drawer, or selection" },
  };
  int y = my + 42;
  for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    DrawRectangleRounded((Rectangle){(float)(mx + 14), (float)y, 92.0f, 22.0f},
                         0.22f, 4, COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx((Rectangle){(float)(mx + 14), (float)y, 92.0f, 22.0f},
                                0.22f, 4, 1.0f, ui_alpha(COLOR_BORDER, 140));
    DrawTextMono(rows[i].k, mx + 20, y + 6, 7, COLOR_ACCENT2);
    ui_clip_text(mx + 116, y + 6, 8, COLOR_TEXT_SEC, mw - 130, rows[i].d);
    y += 28;
  }
  if (ui_action_btn((Rectangle){(float)(mx + mw - 86), (float)(my + mh - 34), 72.0f, 24.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_help_open = 0;

  if (g_help_just_opened) g_help_just_opened = 0;
  else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
           !CheckCollisionPointRec(GetMousePosition(), mr))
    g_help_open = 0;
}

static void draw_onboarding_modal(int W, int H) {
  if (!g_onb_checked) {
    g_onb_checked = 1;
    if (!demo_is_active() && ash_settings_get_int("onboarding_done", 0) == 0) {
      g_onb_open = 1;
      g_onb_step = 0;
      g_onb_iface_n = platform_list_interfaces(g_onb_ifaces, 16);
    }
  }
  if (!g_onb_open) return;

  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 175});
  int mw = 540, mh = 340;
  int mx = (W - mw) / 2, my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
  DrawRoundedPanel(mr, (Color){20, 20, 23, 255}, ui_alpha(COLOR_ACCENT, 190));

  draw_ashwire_logo((float)(mx + 16), (float)(my + 12), 28.0f, 21.0f);
  DrawTextBold(tr("WELCOME TO ASHWIRE — QUICK SETUP", "ASHWIRE HOS GELDINIZ — HIZLI KURULUM"),
               mx + 52, my + 15, 10, 0.8f, COLOR_TEXT);

  /* Step pills */
  static const char *const slbls[3] = { "1. INTERFACE", "2. CAPTURE MODE", "3. READY" };
  int sx = mx + 16, sy = my + 44;
  for (int i = 0; i < 3; i++) {
    int sw = ui_text_w(slbls[i], 7) + 18;
    if (ui_toggle_chip((Rectangle){(float)sx, (float)sy, (float)sw, 21.0f},
                       slbls[i], g_onb_step == i, COLOR_ACCENT, 1, 7))
      g_onb_step = i;
    sx += sw + 6;
  }
  DrawRectangle(mx + 14, sy + 28, mw - 28, 1, ui_alpha(COLOR_BORDER, 110));

  int cx = mx + 18, cy = sy + 40, cw = mw - 36;
  if (g_onb_step == 0) {
    DrawTextC(tr("Select the network interface to monitor:", "Izlenecek ag arayuzunu secin:"),
              cx, cy, 8, COLOR_TEXT_SEC);
    cy += 22;
    int shown = g_onb_iface_n < 6 ? g_onb_iface_n : 6;
    char cur[MAX_IFACE_LEN] = "";
    scanner_get_interface(cur, sizeof(cur));
    for (int i = 0; i < shown; i++) {
      const PlatformIface *fi = &g_onb_ifaces[i];
      if (fi->is_loopback) continue;
      char lbl[96];
      snprintf(lbl, sizeof(lbl), "%s  (%s)  %s", fi->name,
               fi->ip[0] ? fi->ip : "no-ip", fi->is_default ? "[DEFAULT]" : "");
      int act = (strcmp(cur, fi->name) == 0) ||
                ((!cur[0] || strcmp(cur, "auto") == 0) && fi->is_default);
      if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)cw, 24.0f},
                         lbl, act, COLOR_GREEN, 1, 8)) {
        scanner_set_interface(fi->name);
        full_monitor_set_interface(fi->name);
      }
      cy += 28;
    }
  } else if (g_onb_step == 1) {
    int is_p = (full_monitor_get_capture_mode() == CAPTURE_MODE_PASSIVE);
    DrawTextC(tr("Choose your default capture mode:", "Varsayilan yakalama modunu secin:"),
              cx, cy, 8, COLOR_TEXT_SEC);
    cy += 26;
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)cw, 36.0f},
                       "ACTIVE SPOOF (Recommended for Home/Lab LANs — full MITM inspection)",
                       !is_p, COLOR_AMBER, 1, 8))
      full_monitor_set_capture_mode(CAPTURE_MODE_ACTIVE_GW_MITM);
    cy += 44;
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)cw, 36.0f},
                       "PASSIVE / SPAN (Zero ARP packets — ideal for enterprise switch mirror ports)",
                       is_p, COLOR_GREEN, 1, 8))
      full_monitor_set_capture_mode(CAPTURE_MODE_PASSIVE);
    cy += 48;
    DrawTextC("You can switch SPOOF / PASSIVE anytime from the top bar.",
              cx, cy, 7, COLOR_TEXT_DIM);
  } else {
    DrawTextC("Everything is configured and ready:", cx, cy, 9, COLOR_TEXT);
    cy += 24;
    DrawTextC("• Add devices to the Watchlist on DASHBOARD, then click START in the top bar.",
              cx, cy, 8, COLOR_TEXT_SEC);
    cy += 20;
    DrawTextC("• Right-click any host row for quick actions (SIPHON, SONAR, DOSSIER, ARBITER).",
              cx, cy, 8, COLOR_TEXT_SEC);
    cy += 20;
    DrawTextC("• Press F1 anytime for keyboard shortcuts, or click CFG for Notifications/AI/DB.",
              cx, cy, 8, COLOR_TEXT_SEC);
  }

  /* Footer buttons */
  int fy = my + mh - 36;
  if (ui_action_btn((Rectangle){(float)cx, (float)fy, 86.0f, 24.0f},
                    "SKIP", COLOR_TEXT_DIM, 1, 8)) {
    ash_settings_set_int("onboarding_done", 1);
    g_onb_open = 0;
  }
  if (g_onb_step < 2) {
    if (ui_action_btn((Rectangle){(float)(mx + mw - 104), (float)fy, 88.0f, 24.0f},
                      "NEXT ->", COLOR_ACCENT, 1, 8))
      g_onb_step++;
  } else {
    if (ui_action_btn((Rectangle){(float)(mx + mw - 134), (float)fy, 118.0f, 24.0f},
                      "FINISH & SCAN", COLOR_GREEN, 1, 8)) {
      ash_settings_set_int("onboarding_done", 1);
      g_onb_open = 0;
    }
  }
}

void gui_ux_draw_overlays(int W, int H) {
  draw_host_cmenu(W, H);
  draw_help_modal(W, H);
  draw_onboarding_modal(W, H);
}
