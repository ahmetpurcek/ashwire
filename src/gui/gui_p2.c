/*
 * gui_p2.c — Settings Tabs for AI Analyst (Ollama/BYOK), Remote Sensor
 *            (ashwire-probe), Offline Ed25519 License, plus AI Analysis Modal.
 */
#include "gui_internal.h"
#include "ai_analyst.h"
#include "probe_client.h"
#include "license.h"

/* ===== Settings Tab 2: AI ANALYST ===== */
static AiConfig g_ai_ui;
static int      g_ai_ui_loaded = 0;
static char     g_nl_query[192] = "";
static char     g_nl_out[192] = "";
static char     g_ai_status[160] = "";

/* ===== Settings Tab 3: REMOTE PROBE ===== */
static int      g_pr_tcp = 0;
static char     g_pr_ep[192] = "/run/ashwire-probe.sock";

/* ===== Settings Tab 4: LICENSE ===== */
static char     g_lic_input[512] = "";
static char     g_lic_msg[160] = "";

/* ===== Standalone AI Host Analysis Modal ===== */
static int      g_aim_open = 0;
static int      g_aim_just_opened = 0;
static volatile int g_aim_busy = 0;
static char     g_aim_ip[MAX_IP_LEN] = "";
static char     g_aim_ctx[2048] = "";
static char     g_aim_prompt[256] = "";
static int      g_aim_prompt_edit = 0;
static char     g_aim_result[4096] = "";

static int p2_tb(int id, Rectangle r, char *buf, int sz, int *edit_id) {
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (CheckCollisionPointRec(GetMousePosition(), r)) *edit_id = id;
    else if (*edit_id == id) *edit_id = 0;
  }
  int ret = ui_textbox(r, buf, sz, *edit_id == id);
  if (ret) *edit_id = (*edit_id == id) ? 0 : id;
  return ret;
}

static void draw_tab_ai(int cx, int cy, int cw, int ch, int *edit_id) {
  (void)ch;
  if (!g_ai_ui_loaded) { ai_analyst_get_config(&g_ai_ui); g_ai_ui_loaded = 1; }
  int y = cy;

  ui_section_header(cx, y, cw, "AI SECURITY ANALYST (OPT-IN / ZERO TELEMETRY)",
                    COLOR_ACCENT2, g_ai_ui.enabled ? "ACTIVE" : "OFF (default)",
                    g_ai_ui.enabled ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;

  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, 118.0f, 22.0f},
                     g_ai_ui.enabled ? "AI ENABLED" : "AI DISABLED",
                     g_ai_ui.enabled, COLOR_GREEN, 1, 7))
    g_ai_ui.enabled = !g_ai_ui.enabled;
  if (ui_toggle_chip((Rectangle){(float)(cx + 126), (float)y, 126.0f, 22.0f},
                     "LOCAL OLLAMA", g_ai_ui.provider == AI_PROVIDER_OLLAMA, COLOR_ACCENT2, 1, 7)) {
    g_ai_ui.provider = AI_PROVIDER_OLLAMA;
    snprintf(g_ai_ui.endpoint, sizeof(g_ai_ui.endpoint), "http://localhost:11434/api/generate");
    snprintf(g_ai_ui.model, sizeof(g_ai_ui.model), "llama3.2");
  }
  if (ui_toggle_chip((Rectangle){(float)(cx + 258), (float)y, 146.0f, 22.0f},
                     "OPENAI-COMPAT BYOK", g_ai_ui.provider == AI_PROVIDER_OPENAI, COLOR_AMBER, 1, 7)) {
    g_ai_ui.provider = AI_PROVIDER_OPENAI;
    snprintf(g_ai_ui.endpoint, sizeof(g_ai_ui.endpoint), "https://api.openai.com/v1/chat/completions");
    snprintf(g_ai_ui.model, sizeof(g_ai_ui.model), "gpt-4o-mini");
  }
  y += 32;

  DrawTextC("Endpoint URL:", cx, y + 5, 8, COLOR_TEXT_SEC);
  p2_tb(301, (Rectangle){(float)(cx + 104), (float)y, (float)(cw - 104), 22.0f},
        g_ai_ui.endpoint, (int)sizeof(g_ai_ui.endpoint), edit_id);
  y += 28;

  DrawTextC("Model Name:", cx, y + 5, 8, COLOR_TEXT_SEC);
  p2_tb(302, (Rectangle){(float)(cx + 104), (float)y, 210.0f, 22.0f},
        g_ai_ui.model, (int)sizeof(g_ai_ui.model), edit_id);
  DrawTextC("API Key:", cx + 324, y + 5, 8, COLOR_TEXT_SEC);
  p2_tb(303, (Rectangle){(float)(cx + 382), (float)y, (float)(cw - 382), 22.0f},
        g_ai_ui.api_key, (int)sizeof(g_ai_ui.api_key), edit_id);
  if (!g_ai_ui.api_key[0] && *edit_id != 303)
    DrawTextC("(optional for local Ollama)", cx + 388, y + 6, 7, COLOR_TEXT_DIM);
  y += 32;

  if (ui_action_btn((Rectangle){(float)cx, (float)y, 120.0f, 24.0f},
                    "SAVE AI CONFIG", COLOR_GREEN, 1, 8)) {
    ai_analyst_set_config(&g_ai_ui);
    snprintf(g_ai_status, sizeof(g_ai_status), "AI Analyst configuration saved.");
  }
  if (g_ai_status[0])
    ui_clip_text(cx + 132, y + 6, 8, COLOR_GREEN, cw - 136, g_ai_status);
  y += 38;

  /* Natural Language -> SIPHON Display Filter generator */
  ui_section_header(cx, y, cw, "NATURAL LANGUAGE -> SIPHON DISPLAY FILTER",
                    COLOR_SOFT_ORANGE, "Works offline + with AI", COLOR_TEXT_DIM);
  y += 20;
  p2_tb(304, (Rectangle){(float)cx, (float)y, (float)(cw - 122), 23.0f},
        g_nl_query, (int)sizeof(g_nl_query), edit_id);
  if (!g_nl_query[0] && *edit_id != 304)
    DrawTextC("e.g. Show DNS and failed TCP resets for 10.42.0.199", cx + 6, y + 6, 7, COLOR_TEXT_DIM);
  if (ui_action_btn((Rectangle){(float)(cx + cw - 114), (float)y, 114.0f, 23.0f},
                    "BUILD FILTER", COLOR_ACCENT2, g_nl_query[0] != '\0', 7)) {
    ai_analyst_nl_to_filter(g_nl_query, g_nl_out, sizeof(g_nl_out));
  }
  y += 30;
  if (g_nl_out[0]) {
    Rectangle r = {(float)cx, (float)y, (float)(cw - 118), 24.0f};
    DrawRectangleRounded(r, 0.14f, 4, COLOR_SURFACE2);
    DrawTextMono(g_nl_out, cx + 8, y + 6, 8, COLOR_GREEN);
    if (ui_action_btn((Rectangle){(float)(cx + cw - 110), (float)y, 110.0f, 24.0f},
                      "OPEN IN SIPHON", COLOR_GREEN, 1, 7)) {
      gui_siphon_filter_ip(g_nl_out);
      SetClipboardText(g_nl_out);
    }
  }
}

static void draw_tab_probe(int cx, int cy, int cw, int ch, int *edit_id) {
  ProbeClientState ps;
  probe_client_get_state(&ps);
  int y = cy;

  char hint[96];
  snprintf(hint, sizeof(hint), "%s · Events: %llu",
           ps.connected ? "CONNECTED" : "DISCONNECTED",
           (unsigned long long)ps.events_rx);
  ui_section_header(cx, y, cw, "REMOTE 24/7 SENSOR (ashwire-probe)",
                    COLOR_GREEN, hint, ps.connected ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;

  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, 108.0f, 22.0f},
                     "UNIX SOCKET", !g_pr_tcp, COLOR_ACCENT2, 1, 7)) {
    g_pr_tcp = 0;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "/run/ashwire-probe.sock");
  }
  if (ui_toggle_chip((Rectangle){(float)(cx + 114), (float)y, 104.0f, 22.0f},
                     "REMOTE TCP", g_pr_tcp, COLOR_AMBER, 1, 7)) {
    g_pr_tcp = 1;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "127.0.0.1:9443");
  }
  int epx = cx + 226;
  int epw = cw - 226 - 102;
  if (epw < 120) epw = 120;
  p2_tb(401, (Rectangle){(float)epx, (float)y, (float)epw, 22.0f},
        g_pr_ep, (int)sizeof(g_pr_ep), edit_id);
  if (ui_action_btn((Rectangle){(float)(epx + epw + 6), (float)y, 96.0f, 22.0f},
                    ps.connected ? "DISCONNECT" : "CONNECT",
                    ps.connected ? COLOR_RED : COLOR_GREEN, 1, 7)) {
    if (ps.connected) probe_client_disconnect();
    else probe_client_connect(g_pr_tcp, g_pr_ep);
  }
  y += 30;

  draw_led((float)(cx + 6), (float)(y + 6), 3.0f, ps.connected ? COLOR_GREEN : COLOR_TEXT_DIM, ps.connected);
  ui_clip_text(cx + 16, y + 1, 8, COLOR_TEXT_SEC, cw - 20, ps.status);
  y += 22;

  int lh = (cy + ch) - y - 6;
  if (lh < 80) lh = 80;
  Rectangle lr = {(float)cx, (float)y, (float)cw, (float)lh};
  DrawRectangleRounded(lr, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));
  if (ps.line_count == 0) {
    ui_clip_text(cx + 10, y + 12, 8, COLOR_TEXT_DIM, cw - 20,
                 "Start sensor: sudo ./build/ashwire-probe --iface eth0 --socket /run/ashwire-probe.sock");
  } else {
    int max_r = (lh - 10) / 16;
    int start = ps.line_count > max_r ? ps.line_count - max_r : 0;
    int ly = y + 6;
    for (int i = start; i < ps.line_count; i++) {
      ui_clip_text(cx + 8, ly, 7, COLOR_TEXT_SEC, cw - 16, ps.lines[i]);
      ly += 16;
    }
  }
}

static void draw_tab_license(int cx, int cy, int cw, int ch, int *edit_id) {
  (void)ch;
  LicenseInfo lic;
  license_get_info(&lic);
  int y = cy;

  ui_section_header(cx, y, cw, "OFFLINE ED25519 LICENSE (AIR-GAPPED READY)",
                    COLOR_ACCENT2, lic.tier_name,
                    lic.tier >= LIC_TIER_PRO ? COLOR_GREEN : COLOR_ACCENT2);
  y += 22;

  Rectangle card = {(float)cx, (float)y, (float)cw, 84.0f};
  DrawRectangleRounded(card, 0.06f, 4, COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(card, 0.06f, 4, 1.0f, ui_alpha(COLOR_BORDER, 130));
  char l1[192], l2[192];
  snprintf(l1, sizeof(l1), "Edition: %.15s   |   Holder: %.80s   |   Expires: %.23s",
           lic.tier_name, lic.holder, lic.expires);
  snprintf(l2, sizeof(l2), "Verification: %s", lic.status);
  ui_clip_text(cx + 12, y + 12, 9, COLOR_TEXT, cw - 24, l1);
  ui_clip_text(cx + 12, y + 36, 8, COLOR_GREEN, cw - 24, l2);
  ui_clip_text(cx + 12, y + 58, 7, COLOR_TEXT_DIM, cw - 24,
               "Zero internet phone-home: keys are verified locally using OpenSSL EVP Ed25519.");
  y += 98;

  DrawTextC("Activate License Key (ASHW-<payload>.<signature>):", cx, y, 8, COLOR_TEXT_SEC);
  y += 18;
  p2_tb(501, (Rectangle){(float)cx, (float)y, (float)cw, 24.0f},
        g_lic_input, (int)sizeof(g_lic_input), edit_id);
  y += 32;

  if (ui_action_btn((Rectangle){(float)cx, (float)y, 126.0f, 24.0f},
                    "ACTIVATE KEY", COLOR_GREEN, g_lic_input[0] != '\0', 8)) {
    license_activate(g_lic_input, g_lic_msg, sizeof(g_lic_msg));
  }
  if (ui_action_btn((Rectangle){(float)(cx + 134), (float)y, 126.0f, 24.0f},
                    "REVERT COMMUNITY", COLOR_TEXT_SEC, lic.tier >= LIC_TIER_PRO, 8)) {
    license_clear();
    snprintf(g_lic_msg, sizeof(g_lic_msg), "Reverted to Community Edition.");
  }
  if (g_lic_msg[0])
    ui_clip_text(cx, y + 32, 8, COLOR_ACCENT2, cw, g_lic_msg);
}

static void *ai_modal_worker(void *arg) {
  (void)arg;
  char full_prompt[2400];
  if (g_aim_prompt[0]) {
    snprintf(full_prompt, sizeof(full_prompt),
             "Analyst Question: %s\n\nTelemetry Context:\n%s",
             g_aim_prompt, g_aim_ctx);
  } else {
    snprintf(full_prompt, sizeof(full_prompt), "%s", g_aim_ctx);
  }
  ai_analyst_analyze(full_prompt, g_aim_result, sizeof(g_aim_result));
  g_aim_busy = 0;
  return NULL;
}

static void ai_launch_worker(void) {
  AiConfig c;
  ai_analyst_get_config(&c);
  if (!c.enabled) {
    snprintf(g_aim_result, sizeof(g_aim_result),
             "AI Analyst is currently OFF (opt-in, zero telemetry by default).\n\n"
             "Captured Telemetry Context:\n%s\n\n"
             "Tip: Click 'AI SETTINGS' below to enable Local Ollama (100%% offline)\n"
             "or connect an OpenAI-compatible BYOK API key for live AI triage,\n"
             "attack explanation, and remediation playbooks.",
             g_aim_ctx[0] ? g_aim_ctx : "No specific target context selected.");
    return;
  }
  snprintf(g_aim_result, sizeof(g_aim_result), "Analyzing telemetry via %s (%s)...",
           c.provider == AI_PROVIDER_OLLAMA ? "Local Ollama" : "OpenAI BYOK", c.model);
  if (!g_aim_busy) {
    g_aim_busy = 1;
    platform_thread_t th;
    if (platform_thread_create(&th, ai_modal_worker, NULL) == 0)
      platform_thread_detach(th);
    else
      g_aim_busy = 0;
  }
}

void gui_ai_open_analysis(const char *ip, const char *context_text) {
  snprintf(g_aim_ip, sizeof(g_aim_ip), "%s", ip ? ip : "");
  snprintf(g_aim_ctx, sizeof(g_aim_ctx), "%s", context_text ? context_text : "");
  g_aim_prompt[0] = '\0';
  g_aim_prompt_edit = 0;
  g_aim_open = 1;
  g_aim_just_opened = 1;
  ai_launch_worker();
}

void gui_ai_open_network_overview(void) {
  int crit = 0, high = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    AshSeverity sv = ash_sev_parse(g_ids_alerts_snapshot[i].severity);
    if (sv == ASH_SEV_CRITICAL) crit++;
    else if (sv == ASH_SEV_HIGH) high++;
  }
  AegisStats ast;
  aegis_get_stats(&ast);
  char ctx[1024];
  snprintf(ctx, sizeof(ctx),
           "Provide an executive LAN security triage & prioritized remediation plan.\n"
           "Subnet: %s | Interface: %s | Gateway: %s\n"
           "Discovered Hosts: %d | Watchlisted: %d | Active Capture: %s\n"
           "WARDEN Alerts: %d total (%d CRITICAL, %d HIGH)\n"
           "AEGIS SOAR: %u active interventions, %u pending approvals.",
           g_scan.network_range[0] ? g_scan.network_range : "unknown",
           g_scan.local_iface[0] ? g_scan.local_iface : "auto",
           g_scan.gateway_ip[0] ? g_scan.gateway_ip : "unknown",
           g_scan.device_count, g_mon_count,
           (g_capture_all || g_capture_active_ip[0]) ? "ACTIVE" : "IDLE",
           g_ids_alert_count, crit, high,
           ast.active_count, ast.pending_count);
  gui_ai_open_analysis("", ctx);
}

int gui_ai_modal_is_open(void) { return g_aim_open; }

void gui_ai_draw_modal(int W, int H) {
  if (!g_aim_open) return;
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 165});
  int mw = W - 160;
  if (mw > 720) mw = 720;
  if (mw < 500) mw = 500;
  int mh = H - 120;
  if (mh > 500) mh = 500;
  if (mh < 360) mh = 360;
  int mx = (W - mw) / 2, my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
  DrawRoundedPanel(mr, (Color){20, 20, 23, 255}, ui_alpha(COLOR_ACCENT2, 185));

  AiConfig cfg;
  ai_analyst_get_config(&cfg);
  char hdr[112];
  snprintf(hdr, sizeof(hdr), "AI SECURITY ANALYST — %s",
           g_aim_ip[0] ? g_aim_ip : "NETWORK OVERVIEW");
  DrawRectangle(mx + 12, my + 12, 3, 12, COLOR_ACCENT2);
  DrawTextBold(hdr, mx + 22, my + 11, 10, 0.8f, COLOR_TEXT);

  const char *st_lbl = cfg.enabled
      ? (cfg.provider == AI_PROVIDER_OLLAMA ? "OLLAMA READY" : "BYOK READY")
      : "OFFLINE / DISABLED";
  int st_w = ui_text_w(st_lbl, 7) + 14;
  ui_pill_badge(mx + mw - 38 - st_w, my + 9, st_lbl, 7,
                cfg.enabled ? COLOR_GREEN : COLOR_TEXT_DIM);

  if (ui_action_btn((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 22.0f, 20.0f},
                    "X", COLOR_RED, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_aim_open = 0;
    g_aim_prompt_edit = 0;
    return;
  }

  /* Optional follow-up question input bar */
  int py = my + 36;
  int run_w = 88;
  Rectangle pbox = {(float)(mx + 14), (float)py, (float)(mw - 28 - run_w - 6), 23.0f};
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    g_aim_prompt_edit = CheckCollisionPointRec(GetMousePosition(), pbox) ? 1 : 0;
  }
  ui_textbox(pbox, g_aim_prompt, (int)sizeof(g_aim_prompt), g_aim_prompt_edit != 0);
  if (!g_aim_prompt[0] && !g_aim_prompt_edit) {
    ui_clip_text((int)pbox.x + 8, py + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160),
                 (int)pbox.width - 16,
                 "Ask a follow-up question (e.g. 'How do I patch this host?') and click RUN AI...");
  }
  int run_click = ui_action_btn((Rectangle){pbox.x + pbox.width + 6.0f, (float)py, (float)run_w, 23.0f},
                                g_aim_busy ? "RUNNING..." : "RUN AI", COLOR_ACCENT2, !g_aim_busy, 7);
  if (run_click || (g_aim_prompt_edit && IsKeyPressed(KEY_ENTER) && !g_aim_busy)) {
    g_aim_prompt_edit = 0;
    ai_launch_worker();
  }

  Rectangle box = {(float)(mx + 14), (float)(py + 30), (float)(mw - 28), (float)(mh - 112)};
  DrawRectangleRounded(box, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(box, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

  /* Simple wrapped line rendering */
  int y = (int)box.y + 8;
  int maxy = (int)(box.y + box.height) - 16;
  const char *p = g_aim_result;
  while (*p && y < maxy) {
    char line[116];
    int j = 0;
    while (*p && *p != '\n' && j < 100) line[j++] = *p++;
    if (*p == '\n') p++;
    line[j] = '\0';
    ui_clip_text((int)box.x + 10, y, 8, COLOR_TEXT_SEC, (int)box.width - 20, line);
    y += 16;
  }

  int fy = my + mh - 34;
  int bx = mx + 14;
  if (ui_action_btn((Rectangle){(float)bx, (float)fy, 152.0f, 24.0f},
                    "SAVE TO DOSSIER", COLOR_GREEN, !g_aim_busy && g_aim_ip[0], 7)) {
    char short_note[240];
    snprintf(short_note, sizeof(short_note), "%.235s", g_aim_result);
    for (char *q = short_note; *q; q++) if (*q == '\n' || *q == '\r') *q = ' ';
    dossier_set_note(g_aim_ip, "AI-Reviewed", short_note);
    mon_notice_set("AI summary saved to DOSSIER analyst note");
  }
  bx += 158;
  if (ui_action_btn((Rectangle){(float)bx, (float)fy, 64.0f, 24.0f},
                    "COPY", COLOR_TEXT_SEC, !g_aim_busy && g_aim_result[0], 7)) {
    SetClipboardText(g_aim_result);
    mon_notice_set("AI analysis copied to clipboard");
  }
  bx += 70;
  if (ui_action_btn((Rectangle){(float)bx, (float)fy, 102.0f, 24.0f},
                    "AI SETTINGS", COLOR_ACCENT2, 1, 7)) {
    g_aim_open = 0;
    g_aim_prompt_edit = 0;
    gui_settings_open(2);
    return;
  }
  if (ui_action_btn((Rectangle){(float)(mx + mw - 86), (float)fy, 72.0f, 24.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8)) {
    g_aim_open = 0;
    g_aim_prompt_edit = 0;
  }

  if (g_aim_just_opened) g_aim_just_opened = 0;
  else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
           !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_aim_open = 0;
    g_aim_prompt_edit = 0;
  }
}

void gui_p2_init(void) {
  gui_settings_register_tab(0, draw_tab_ai);
  gui_settings_register_tab(1, draw_tab_probe);
  gui_settings_register_tab(2, draw_tab_license);
}
