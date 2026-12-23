/*
 * gui_settings.c — Centered Settings & Integrations Hub Modal
 *
 * Sub-tabs:
 *   0: GENERAL & STORAGE (Language EN/TR, GeoIP, Auto-Restore, SQLite3 stats/prune/backup)
 *   1: NOTIFICATIONS     (Telegram, Slack, Discord, Webhook+HMAC, Syslog CEF, JSONL, Test)
 *   2: AI ANALYST        (BYOK / Local Ollama — opt-in, wired in Step 5)
 *   3: REMOTE PROBE      (24/7 ashwire-probe client — wired in Step 5)
 *   4: LICENSE           (Offline Ed25519 tier status — wired in Step 5)
 */
#include "gui_internal.h"
#include "notifier.h"
#include "storage.h"
#include "oui_db.h"
#include "atlas_mmdb.h"

static int  g_set_open = 0;
static int  g_set_just_opened = 0;
static int  g_set_tab = 0;
static int  g_set_edit = 0; /* active textbox id */

static NotifierConfig g_ncfg;
static int  g_ncfg_loaded = 0;
static char g_ncfg_port_str[16] = "514";
static char g_ncfg_rate_str[16] = "10";
static char g_set_msg[160] = "";
static double g_set_msg_ts = -10.0;
static char g_backup_path[256] = "";
static volatile int g_test_busy = 0;
static char g_test_res[160] = "";

/* Optional hooks filled in by Step 5 / NDR Phase 2 modules */
typedef void (*SettingsTabDrawFn)(int cx, int cy, int cw, int ch, int *edit_id);
static SettingsTabDrawFn g_ext_tab_fn[4] = {NULL, NULL, NULL, NULL};

void gui_settings_register_tab(int slot, void (*fn)(int, int, int, int, int *)) {
  if (slot >= 0 && slot < 4) g_ext_tab_fn[slot] = fn;
}

static void set_toast(const char *msg) {
  snprintf(g_set_msg, sizeof(g_set_msg), "%s", msg ? msg : "");
  g_set_msg_ts = GetTime();
}

void gui_settings_open(int tab) {
  if (tab >= 0 && tab < 6) g_set_tab = tab;
  g_set_open = 1;
  g_set_just_opened = 1;
  g_set_edit = 0;
  notifier_get_config(&g_ncfg);
  g_ncfg_loaded = 1;
  snprintf(g_ncfg_port_str, sizeof(g_ncfg_port_str), "%d",
           g_ncfg.syslog_port > 0 ? g_ncfg.syslog_port : 514);
  snprintf(g_ncfg_rate_str, sizeof(g_ncfg_rate_str), "%d",
           g_ncfg.rate_limit_per_min > 0 ? g_ncfg.rate_limit_per_min : 10);
  if (!g_backup_path[0]) {
    const char *home = getenv("HOME");
    if (home && home[0])
      snprintf(g_backup_path, sizeof(g_backup_path), "%s/ashwire_backup.db", home);
    else
      snprintf(g_backup_path, sizeof(g_backup_path), "/tmp/ashwire_backup.db");
  }
}

int gui_settings_is_open(void) { return g_set_open; }

static void *test_thread_fn(void *arg) {
  (void)arg;
  char msg[160] = "";
  notifier_send_test(msg, sizeof(msg));
  snprintf(g_test_res, sizeof(g_test_res), "%s", msg);
  g_test_busy = 0;
  return NULL;
}

static int set_tb(int id, Rectangle r, char *buf, int sz) {
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (CheckCollisionPointRec(GetMousePosition(), r)) g_set_edit = id;
    else if (g_set_edit == id) g_set_edit = 0;
  }
  int ret = ui_textbox(r, buf, sz, g_set_edit == id);
  if (ret) g_set_edit = (g_set_edit == id) ? 0 : id;
  return ret;
}

static void draw_tab_general(int cx, int cy, int cw, int ch) {
  (void)ch;
  int y = cy;

  /* 1. Core Preferences */
  ui_section_header(cx, y, cw, "General Preferences", COLOR_ACCENT,
                    "~/.config/ashwire/settings.conf", COLOR_TEXT_DIM);
  y += 24;

  int lx = cx + 166;
  int geo_on = ash_settings_get_int("geoip_online", 0);
  DrawTextC("Map Location Lookup:", cx, y + 4, 8, COLOR_TEXT_SEC);
  if (ui_toggle_chip((Rectangle){(float)lx, (float)y, 118.0f, 22.0f},
                     "Offline Database", !geo_on, COLOR_ACCENT2, 1, 7)) {
    atlas_set_geoip_online(0);
    ash_settings_set_int("geoip_online", 0);
    set_toast("GeoIP set to Offline database only");
  }
  if (ui_toggle_chip((Rectangle){(float)(lx + 124), (float)y, 110.0f, 22.0f},
                     "Online Fallback", geo_on, COLOR_ORANGE, 1, 7)) {
    atlas_set_geoip_online(1);
    ash_settings_set_int("geoip_online", 1);
    set_toast("GeoIP set to Online fallback");
  }
  char mmdb_s[64];
  snprintf(mmdb_s, sizeof(mmdb_s), "Vendor DB: %d entries", oui_db_count());
  DrawTextC(mmdb_s, lx + 244, y + 5, 7, COLOR_TEXT_DIM);
  y += 30;

  int arb_auto = ash_settings_get_int("arbiter_restore_on_start", 0);
  DrawTextC("Restore Rules on Startup:", cx, y + 4, 8, COLOR_TEXT_SEC);
  if (ui_toggle_chip((Rectangle){(float)lx, (float)y, 134.0f, 22.0f},
                     arb_auto ? "Auto-Restore On" : "Manual Only",
                     arb_auto, COLOR_ACCENT2, 1, 7)) {
    ash_settings_set_int("arbiter_restore_on_start", !arb_auto);
    set_toast(!arb_auto ? "ARBITER rules will restore on startup"
                        : "ARBITER auto-restore disabled");
  }
  y += 38;

  /* 2. SQLite3 Persistent Storage */
  StorageStats st;
  storage_get_stats(&st);
  char dbs[64];
  snprintf(dbs, sizeof(dbs), "%s · %.1f KB",
           st.ready ? (st.in_memory ? "Demo (In-Memory)" : "Active") : "Offline",
           (double)st.db_bytes / 1024.0);
  ui_section_header(cx, y, cw, "Local History Database (SQLite)",
                    COLOR_ACCENT2, dbs, st.ready ? COLOR_OK : COLOR_RED);
  y += 22;

  Rectangle box = {(float)cx, (float)y, (float)cw, 76.0f};
  DrawRectangleRounded(box, ui_roundness(box, UI_RADIUS_CARD), 5, COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(box, ui_roundness(box, UI_RADIUS_CARD), 5, 1.0f, COLOR_BORDER_SUBTLE);
  char row1[160], row2[192];
  snprintf(row1, sizeof(row1),
           "Devices: %d   ·   Alerts: %d   ·   Port Scans: %d   ·   Block Rules: %d   ·   Snapshots: %d",
           st.device_count, st.alert_count, st.scan_count, st.rule_count, st.snapshot_count);
  snprintf(row2, sizeof(row2), "File: %.170s", st.db_path[0] ? st.db_path : "-");
  ui_clip_text(cx + 12, y + 12, 8, COLOR_TEXT, cw - 24, row1);
  ui_clip_text(cx + 12, y + 34, 7, COLOR_TEXT_DIM, cw - 24, row2);
  ui_clip_text(cx + 12, y + 52, 7, COLOR_TEXT_SEC, cw - 24,
               "Retention: automatically removes Low/Medium alerts and IP history older than 90 days.");
  y += 88;

  /* Backup & Prune controls */
  DrawTextC("Backup File:", cx, y + 5, 8, COLOR_TEXT_SEC);
  int bbtn_w = 104, pbtn_w = 110;
  int tb_w = cw - 92 - bbtn_w - pbtn_w - 16;
  if (tb_w < 140) tb_w = 140;
  set_tb(101, (Rectangle){(float)(cx + 92), (float)y, (float)tb_w, 24.0f},
         g_backup_path, (int)sizeof(g_backup_path));
  if (ui_action_btn((Rectangle){(float)(cx + 92 + tb_w + 6), (float)y, (float)bbtn_w, 24.0f},
                    "Backup DB", COLOR_ACCENT2, st.ready, 7)) {
    if (storage_backup_to(g_backup_path) == 0)
      set_toast("Database backed up successfully");
    else
      set_toast("Backup failed (check path permissions)");
  }
  if (ui_action_btn((Rectangle){(float)(cx + 92 + tb_w + bbtn_w + 12), (float)y, (float)pbtn_w, 24.0f},
                    "Clean >90 Days", COLOR_ORANGE, st.ready, 7)) {
    storage_apply_retention(90);
    set_toast("Old low/medium alerts & IP history cleaned");
  }
}

static void draw_tab_notifications(int cx, int cy, int cw, int ch) {
  (void)ch;
  if (!g_ncfg_loaded) { notifier_get_config(&g_ncfg); g_ncfg_loaded = 1; }
  if (g_test_res[0]) {
    set_toast(g_test_res);
    g_test_res[0] = '\0';
  }

  int y = cy;
  NotifierStats ns;
  notifier_get_stats(&ns);
  char stbuf[96];
  snprintf(stbuf, sizeof(stbuf), "OK:%llu  Fail:%llu  Suppressed:%llu",
           (unsigned long long)ns.sent_ok, (unsigned long long)ns.sent_fail,
           (unsigned long long)ns.suppressed);
  ui_section_header(cx, y, cw, "Notifications & Alert Forwarding",
                    COLOR_ACCENT2, stbuf, COLOR_TEXT_DIM);
  y += 22;

  /* Master enable + trigger chips */
  int x = cx;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, 88.0f, 22.0f},
                     g_ncfg.enabled ? "Enabled" : "Disabled",
                     g_ncfg.enabled, COLOR_ACCENT2, 1, 7))
    g_ncfg.enabled = !g_ncfg.enabled;
  x += 94;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, 114.0f, 22.0f},
                     "Crit/High Threats", g_ncfg.trig_crit_high, COLOR_RED, 1, 7))
    g_ncfg.trig_crit_high = !g_ncfg.trig_crit_high;
  x += 120;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, 84.0f, 22.0f},
                     "New Device", g_ncfg.trig_new_mac, COLOR_AMBER, 1, 7))
    g_ncfg.trig_new_mac = !g_ncfg.trig_new_mac;
  x += 90;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, 86.0f, 22.0f},
                     "Critical CVE", g_ncfg.trig_crit_cve, COLOR_ORANGE, 1, 7))
    g_ncfg.trig_crit_cve = !g_ncfg.trig_crit_cve;
  x += 92;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, 86.0f, 22.0f},
                     "Auto-Defense", g_ncfg.trig_aegis, COLOR_ACCENT2, 1, 7))
    g_ncfg.trig_aegis = !g_ncfg.trig_aegis;
  x += 94;
  DrawTextC("Max/m:", x, y + 5, 7, COLOR_TEXT_DIM);
  set_tb(201, (Rectangle){(float)(x + 42), (float)y, 44.0f, 22.0f},
         g_ncfg_rate_str, (int)sizeof(g_ncfg_rate_str));
  y += 30;

  /* Row helper widths */
  int c_tog = 88;
  int f_x = cx + c_tog + 8;
  int f_w = cw - c_tog - 8;

  /* Telegram */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "TELEGRAM", g_ncfg.tg_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.tg_enabled = !g_ncfg.tg_enabled;
  int t_tok_w = (f_w * 64) / 100;
  Rectangle r202 = {(float)f_x, (float)y, (float)t_tok_w, 22.0f};
  set_tb(202, r202, g_ncfg.tg_bot_token, (int)sizeof(g_ncfg.tg_bot_token));
  ui_placeholder(r202, g_ncfg.tg_bot_token, g_set_edit == 202, "Bot token (12345:ABC...)", 0);
  Rectangle r203 = {(float)(f_x + t_tok_w + 6), (float)y, (float)(f_w - t_tok_w - 6), 22.0f};
  set_tb(203, r203, g_ncfg.tg_chat_id, (int)sizeof(g_ncfg.tg_chat_id));
  ui_placeholder(r203, g_ncfg.tg_chat_id, g_set_edit == 203, "Chat ID", 0);
  y += 28;

  /* Slack */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "SLACK", g_ncfg.slack_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.slack_enabled = !g_ncfg.slack_enabled;
  Rectangle r204 = {(float)f_x, (float)y, (float)f_w, 22.0f};
  set_tb(204, r204, g_ncfg.slack_webhook, (int)sizeof(g_ncfg.slack_webhook));
  ui_placeholder(r204, g_ncfg.slack_webhook, g_set_edit == 204, "https://hooks.slack.com/services/...", 0);
  y += 28;

  /* Discord */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "DISCORD", g_ncfg.discord_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.discord_enabled = !g_ncfg.discord_enabled;
  Rectangle r205 = {(float)f_x, (float)y, (float)f_w, 22.0f};
  set_tb(205, r205, g_ncfg.discord_webhook, (int)sizeof(g_ncfg.discord_webhook));
  ui_placeholder(r205, g_ncfg.discord_webhook, g_set_edit == 205, "https://discord.com/api/webhooks/...", 0);
  y += 28;

  /* Generic JSON Webhook + HMAC */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "WEBHOOK", g_ncfg.webhook_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.webhook_enabled = !g_ncfg.webhook_enabled;
  int wh_u_w = (f_w * 64) / 100;
  Rectangle r206 = {(float)f_x, (float)y, (float)wh_u_w, 22.0f};
  set_tb(206, r206, g_ncfg.webhook_url, (int)sizeof(g_ncfg.webhook_url));
  ui_placeholder(r206, g_ncfg.webhook_url, g_set_edit == 206, "https://hooks.example.com/ashwire", 0);
  Rectangle r207 = {(float)(f_x + wh_u_w + 6), (float)y, (float)(f_w - wh_u_w - 6), 22.0f};
  set_tb(207, r207, g_ncfg.webhook_hmac, (int)sizeof(g_ncfg.webhook_hmac));
  ui_placeholder(r207, g_ncfg.webhook_hmac, g_set_edit == 207, "HMAC-SHA256 secret", 0);
  y += 28;

  /* Syslog RFC5424 + CEF */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "SYSLOG CEF", g_ncfg.syslog_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.syslog_enabled = !g_ncfg.syslog_enabled;
  int sl_h_w = f_w - 134;
  Rectangle r208 = {(float)f_x, (float)y, (float)sl_h_w, 22.0f};
  set_tb(208, r208, g_ncfg.syslog_host, (int)sizeof(g_ncfg.syslog_host));
  ui_placeholder(r208, g_ncfg.syslog_host, g_set_edit == 208, "SIEM host / IP (Wazuh, Splunk, Graylog)", 0);
  set_tb(209, (Rectangle){(float)(f_x + sl_h_w + 6), (float)y, 58.0f, 22.0f},
         g_ncfg_port_str, (int)sizeof(g_ncfg_port_str));
  if (ui_toggle_chip((Rectangle){(float)(f_x + sl_h_w + 70), (float)y, 64.0f, 22.0f},
                     g_ncfg.syslog_tcp ? "TCP" : "UDP", g_ncfg.syslog_tcp, COLOR_ACCENT2, 1, 7))
    g_ncfg.syslog_tcp = !g_ncfg.syslog_tcp;
  y += 28;

  /* Rolling JSONL log */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, (float)c_tog, 22.0f},
                     "JSONL LOG", g_ncfg.jsonl_enabled, COLOR_GREEN, 1, 7))
    g_ncfg.jsonl_enabled = !g_ncfg.jsonl_enabled;
  set_tb(210, (Rectangle){(float)f_x, (float)y, (float)f_w, 22.0f},
         g_ncfg.jsonl_path, (int)sizeof(g_ncfg.jsonl_path));
  y += 32;

  /* Save & Send Test */
  if (ui_btn_primary((Rectangle){(float)cx, (float)y, 122.0f, 25.0f},
                     "Save Settings", 1, 8)) {
    g_ncfg.syslog_port = atoi(g_ncfg_port_str);
    g_ncfg.rate_limit_per_min = atoi(g_ncfg_rate_str);
    notifier_set_config(&g_ncfg);
    set_toast("Notification settings saved");
  }
  if (ui_action_btn((Rectangle){(float)(cx + 130), (float)y, 120.0f, 25.0f},
                    g_test_busy ? "Sending..." : "Send Test",
                    COLOR_ACCENT2, !g_test_busy, 8)) {
    g_ncfg.syslog_port = atoi(g_ncfg_port_str);
    g_ncfg.rate_limit_per_min = atoi(g_ncfg_rate_str);
    notifier_set_config(&g_ncfg);
    g_test_busy = 1;
    platform_thread_t th;
    if (platform_thread_create(&th, test_thread_fn, NULL) == 0)
      platform_thread_detach(th);
    else
      g_test_busy = 0;
  }
}

void gui_settings_draw_modal(int W, int H) {
  if (!g_set_open) return;

  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 165});
  int mw = W - 120;
  if (mw > 760) mw = 760;
  if (mw < 560) mw = 560;
  int mh = H - 100;
  if (mh > 520) mh = 520;
  if (mh < 400) mh = 400;
  int mx = (W - mw) / 2;
  int my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};

  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);
  ui_draw_brand_strip(mx + 1, my + 1, mw - 2, 2);
  DrawTextBold("Settings & Integrations",
               mx + 16, my + 14, 11, 0.5f, COLOR_TEXT);

  Rectangle xbtn = {(float)(mx + mw - 32), (float)(my + 10), 22.0f, 22.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_set_open = 0;
    return;
  }

  /* Sub-tab strip inside modal */
  static const char *const t_lbls[6] = {
      "General & Storage", "Notifications", "AI Assistant", "Remote Probes", "Agents & Flows", "License"
  };
  int tx = mx + 16;
  int ty = my + 38;
  for (int i = 0; i < 6; i++) {
    int tw = ui_text_w(t_lbls[i], 7) + 14;
    if (ui_toggle_chip((Rectangle){(float)tx, (float)ty, (float)tw, 22.0f},
                       t_lbls[i], g_set_tab == i, COLOR_ACCENT2, 1, 7)) {
      g_set_tab = i;
      g_set_edit = 0;
    }
    tx += tw + 5;
  }
  DrawRectangle(mx + 14, ty + 28, mw - 28, 1, COLOR_BORDER_SUBTLE);

  int cx = mx + 16;
  int cy = ty + 36;
  int cw = mw - 32;
  int ch = (my + mh - 42) - cy;

  if (g_set_tab == 0) {
    draw_tab_general(cx, cy, cw, ch);
  } else if (g_set_tab == 1) {
    draw_tab_notifications(cx, cy, cw, ch);
  } else if (g_set_tab >= 2 && g_set_tab <= 5) {
    int slot = g_set_tab - 2;
    if (g_ext_tab_fn[slot]) {
      g_ext_tab_fn[slot](cx, cy, cw, ch, &g_set_edit);
    } else {
      DrawTextC("Module loading...", cx, cy + 12, 8, COLOR_TEXT_DIM);
    }
  }

  /* Footer status + Close button */
  int fy = my + mh - 34;
  if (g_set_msg[0] && (GetTime() - g_set_msg_ts) < 6.0) {
    ui_clip_text(cx, fy + 6, 8, COLOR_GREEN, cw - 90, g_set_msg);
  }
  if (ui_action_btn((Rectangle){(float)(mx + mw - 88), (float)fy, 72.0f, 24.0f},
                    "Close", COLOR_TEXT_SEC, 1, 8)) {
    g_set_open = 0;
  }

  if (g_set_just_opened) {
    g_set_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_set_open = 0;
  }
}
