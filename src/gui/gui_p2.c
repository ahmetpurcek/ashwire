/*
 * gui_p2.c — Settings Tabs for AI Analyst (Ollama/BYOK), Remote Sensor
 *            (ashwire-probe), Offline Ed25519 License, plus AI Analysis Modal.
 */
#include "gui_internal.h"
#include "ai_analyst.h"
#include "probe_client.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "license.h"

/* ===== Settings Tab 2: AI ANALYST ===== */
static AiConfig     g_ai_ui;
static int          g_ai_ui_loaded = 0;
static char         g_nl_query[192] = "";
static char         g_nl_out[192] = "";
static char         g_ai_status[256] = "";
static int          g_ai_status_err = 0;
static volatile int g_ai_test_busy = 0;
static AiConfig     g_ai_test_cfg;

/* ===== Settings Tab 3: REMOTE PROBE (Multi-Sensor TLS + HMAC) ===== */
static int      g_pr_tcp = 1;
static int      g_pr_tls = 1;
static char     g_pr_name[32] = "dmz-gw";
static char     g_pr_ep[192] = "127.0.0.1:9443";
static char     g_pr_tok[128] = "";
static char     g_pr_pin[96] = "";

/* ===== Settings Tab 4: AGENTS & NETFLOW (Zero-Spoof) ===== */
static char     g_ag_port[12] = "9444";
static char     g_nf_port[12] = "2055";
static char     g_sf_port[12] = "6343";
static int      g_rtr_snip    = 0; /* 0=OPNsense, 1=MikroTik, 2=UniFi, 3=OpenWrt */

/* ===== Settings Tab 5: LICENSE ===== */
static char     g_lic_input[512] = "";
static char     g_lic_msg[160] = "";

/* ===== Standalone AI Host Analysis Modal ===== */
static int          g_aim_open = 0;
static int          g_aim_just_opened = 0;
static volatile int g_aim_busy = 0;
static char         g_aim_ip[MAX_IP_LEN] = "";
static char         g_aim_ctx[2048] = "";
static char         g_aim_prompt[256] = "";
static int          g_aim_prompt_edit = 0;
static char         g_aim_result[4096] = "";
static float        g_aim_scroll = 0.0f;

static void *ai_test_worker(void *arg) {
  (void)arg;
  char msg[256] = "";
  int rc = ai_analyst_test(&g_ai_test_cfg, msg, sizeof(msg));
  g_ai_status_err = (rc != 0);
  snprintf(g_ai_status, sizeof(g_ai_status), "%s", msg);
  g_ai_test_busy = 0;
  return NULL;
}

static int p2_tb(int id, Rectangle r, char *buf, int sz, int *edit_id) {
  int clicked_inside = 0;
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (CheckCollisionPointRec(GetMousePosition(), r)) {
      *edit_id = id;
      clicked_inside = 1;
    } else if (*edit_id == id) {
      *edit_id = 0;
    }
  }
  int ret = ui_textbox(r, buf, sz, *edit_id == id);
  if (ret && !clicked_inside && *edit_id == id) *edit_id = 0;
  return ret;
}

static int ai_preset_active(const char *substr, AiProvider prov) {
  if (g_ai_ui.provider != prov) return 0;
  if (!substr || !substr[0]) return 1;
  return strstr(g_ai_ui.endpoint, substr) != NULL;
}

static void ai_apply_preset(AiProvider prov, const char *ep, const char *model,
                            const char *label, int *edit_id) {
  *edit_id = 0;
  g_ai_ui.provider = prov;
  g_ai_ui.enabled = 1;
  snprintf(g_ai_ui.endpoint, sizeof(g_ai_ui.endpoint), "%s", ep);
  snprintf(g_ai_ui.model, sizeof(g_ai_ui.model), "%s", model);
  ai_analyst_set_config(&g_ai_ui);
  g_ai_status_err = 0;
  if (prov == AI_PROVIDER_OLLAMA) {
    snprintf(g_ai_status, sizeof(g_ai_status),
             "Switched to %s — click TEST CONNECTION to verify local Ollama.", label);
  } else {
    snprintf(g_ai_status, sizeof(g_ai_status),
             "Switched to %s — paste your API key, then click SAVE / TEST.", label);
  }
}

static void draw_tab_ai(int cx, int cy, int cw, int ch, int *edit_id) {
  (void)ch;
  if (!g_ai_ui_loaded) { ai_analyst_get_config(&g_ai_ui); g_ai_ui_loaded = 1; }
  int y = cy;

  ui_section_header(cx, y, cw, "AI SECURITY ANALYST (OPT-IN / ZERO TELEMETRY)",
                    COLOR_ACCENT2, g_ai_ui.enabled ? "ACTIVE" : "OFF (default)",
                    g_ai_ui.enabled ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;

  /* Row 1: Master enable + Provider presets (auto-applies & saves immediately) */
  int px = cx;
  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 76.0f, 22.0f},
                     g_ai_ui.enabled ? "AI: ON" : "AI: OFF",
                     g_ai_ui.enabled, COLOR_GREEN, 1, 7)) {
    g_ai_ui.enabled = !g_ai_ui.enabled;
    ai_analyst_set_config(&g_ai_ui);
    g_ai_status_err = 0;
    snprintf(g_ai_status, sizeof(g_ai_status),
             g_ai_ui.enabled ? "AI Analyst enabled." : "AI Analyst disabled.");
  }
  px += 82;

  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 70.0f, 22.0f},
                     "OLLAMA", ai_preset_active(NULL, AI_PROVIDER_OLLAMA), COLOR_ACCENT2, 1, 7)) {
    ai_apply_preset(AI_PROVIDER_OLLAMA, "http://localhost:11434/api/generate",
                    "llama3.2", "Local Ollama", edit_id);
  }
  px += 75;

  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 90.0f, 22.0f},
                     "OPENAI GPT", ai_preset_active("openai.com", AI_PROVIDER_OPENAI), COLOR_GREEN, 1, 7)) {
    ai_apply_preset(AI_PROVIDER_OPENAI, "https://api.openai.com/v1/chat/completions",
                    "gpt-4o-mini", "OpenAI GPT", edit_id);
  }
  px += 95;

  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 68.0f, 22.0f},
                     "GEMINI", ai_preset_active("googleapis.com", AI_PROVIDER_OPENAI), COLOR_AMBER, 1, 7)) {
    ai_apply_preset(AI_PROVIDER_OPENAI, "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                    "gemini-2.5-flash", "Google Gemini", edit_id);
  }
  px += 73;

  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 68.0f, 22.0f},
                     "CLAUDE", ai_preset_active(NULL, AI_PROVIDER_ANTHROPIC), COLOR_SOFT_ORANGE, 1, 7)) {
    ai_apply_preset(AI_PROVIDER_ANTHROPIC, "https://api.anthropic.com/v1/messages",
                    "claude-sonnet-4-20250514", "Anthropic Claude", edit_id);
  }
  px += 73;

  int is_other_oai = (g_ai_ui.provider == AI_PROVIDER_OPENAI &&
                      !strstr(g_ai_ui.endpoint, "openai.com") &&
                      !strstr(g_ai_ui.endpoint, "googleapis.com"));
  if (ui_toggle_chip((Rectangle){(float)px, (float)y, 96.0f, 22.0f},
                     "GROQ / CUSTOM", is_other_oai, COLOR_TEXT_SEC, 1, 7)) {
    ai_apply_preset(AI_PROVIDER_OPENAI, "https://api.groq.com/openai/v1/chat/completions",
                    "llama-3.3-70b-versatile", "Groq / Custom OpenAI-Compat", edit_id);
  }
  y += 30;

  DrawTextC("Endpoint URL:", cx, y + 5, 8, COLOR_TEXT_SEC);
  p2_tb(301, (Rectangle){(float)(cx + 100), (float)y, (float)(cw - 100), 22.0f},
        g_ai_ui.endpoint, (int)sizeof(g_ai_ui.endpoint), edit_id);
  y += 28;

  DrawTextC("Model Name:", cx, y + 5, 8, COLOR_TEXT_SEC);
  p2_tb(302, (Rectangle){(float)(cx + 100), (float)y, 190.0f, 22.0f},
        g_ai_ui.model, (int)sizeof(g_ai_ui.model), edit_id);

  DrawTextC("API Key:", cx + 298, y + 5, 8, COLOR_TEXT_SEC);
  int kb_x = cx + 354;
  int paste_w = 50, clr_w = 34;
  int kb_w = (cx + cw) - kb_x - paste_w - clr_w - 8;
  if (kb_w < 100) kb_w = 100;
  p2_tb(303, (Rectangle){(float)kb_x, (float)y, (float)kb_w, 22.0f},
        g_ai_ui.api_key, (int)sizeof(g_ai_ui.api_key), edit_id);
  if (!g_ai_ui.api_key[0] && *edit_id != 303) {
    ui_clip_text(kb_x + 6, y + 6, 7, COLOR_TEXT_DIM, kb_w - 10,
                 g_ai_ui.provider == AI_PROVIDER_OLLAMA
                     ? "(optional for local Ollama)"
                     : "sk-... / AIza... / sk-ant-...");
  }
  if (ui_action_btn((Rectangle){(float)(kb_x + kb_w + 4), (float)y, (float)paste_w, 22.0f},
                    "PASTE", COLOR_ACCENT2, 1, 7)) {
    const char *clip = GetClipboardText();
    if (clip && clip[0]) {
      snprintf(g_ai_ui.api_key, sizeof(g_ai_ui.api_key), "%s", clip);
      ai_analyst_set_config(&g_ai_ui);
      g_ai_status_err = 0;
      snprintf(g_ai_status, sizeof(g_ai_status), "API key pasted & saved.");
    }
  }
  if (ui_action_btn((Rectangle){(float)(kb_x + kb_w + paste_w + 8), (float)y, (float)clr_w, 22.0f},
                    "CLR", COLOR_RED, g_ai_ui.api_key[0] != '\0', 7)) {
    g_ai_ui.api_key[0] = '\0';
    ai_analyst_set_config(&g_ai_ui);
    g_ai_status_err = 0;
    snprintf(g_ai_status, sizeof(g_ai_status), "API key cleared.");
  }
  y += 30;

  if (ui_btn_primary((Rectangle){(float)cx, (float)y, 114.0f, 24.0f},
                     "SAVE CONFIG", 1, 7)) {
    ai_analyst_set_config(&g_ai_ui);
    g_ai_status_err = 0;
    snprintf(g_ai_status, sizeof(g_ai_status), "Saved: %s (%s)",
             g_ai_ui.model[0] ? g_ai_ui.model : "default", g_ai_ui.endpoint);
  }
  if (ui_action_btn((Rectangle){(float)(cx + 120), (float)y, 132.0f, 24.0f},
                    g_ai_test_busy ? "TESTING..." : "TEST CONNECTION",
                    COLOR_ACCENT2, !g_ai_test_busy, 7)) {
    ai_analyst_set_config(&g_ai_ui);
    g_ai_test_cfg = g_ai_ui;
    g_ai_test_busy = 1;
    g_ai_status_err = 0;
    snprintf(g_ai_status, sizeof(g_ai_status), "Testing %s...", g_ai_ui.endpoint);
    platform_thread_t th;
    if (platform_thread_create(&th, ai_test_worker, NULL) == 0)
      platform_thread_detach(th);
    else
      g_ai_test_busy = 0;
  }
  if (g_ai_status[0])
    ui_clip_text(cx + 260, y + 6, 7, g_ai_status_err ? COLOR_RED : COLOR_GREEN,
                 cw - 264, g_ai_status);
  y += 36;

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
  ProbeSensorInfo sensors[PROBE_MAX_SENSORS];
  int sn = probe_client_get_sensors(sensors, PROBE_MAX_SENSORS);
  int y = cy;

  char hint[128];
  snprintf(hint, sizeof(hint), "%d/%d ONLINE · Alerts->WARDEN: %llu · Events: %llu",
           ps.connected, ps.sensor_count,
           (unsigned long long)ps.alerts_ingested,
           (unsigned long long)ps.events_rx);
  ui_section_header(cx, y, cw, "MULTI-SENSOR 24/7 FLEET (ashwire-probe TLS + HMAC)",
                    COLOR_GREEN, hint, ps.connected > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;

  /* Row 1: Mode + Name + Endpoint + Add Sensor */
  if (ui_toggle_chip((Rectangle){(float)cx, (float)y, 76.0f, 22.0f},
                     "UNIX", !g_pr_tcp, COLOR_ACCENT2, 1, 7)) {
    g_pr_tcp = 0;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "/run/ashwire-probe.sock");
  }
  if (ui_toggle_chip((Rectangle){(float)(cx + 80), (float)y, 82.0f, 22.0f},
                     "TLS TCP", g_pr_tcp, COLOR_GREEN, 1, 7)) {
    g_pr_tcp = 1;
    g_pr_tls = 1;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "127.0.0.1:9443");
  }
  int nx = cx + 168;
  p2_tb(400, (Rectangle){(float)nx, (float)y, 92.0f, 22.0f},
        g_pr_name, (int)sizeof(g_pr_name), edit_id);
  int epx = nx + 98;
  int epw = cw - (epx - cx) - 102;
  if (epw < 110) epw = 110;
  p2_tb(401, (Rectangle){(float)epx, (float)y, (float)epw, 22.0f},
        g_pr_ep, (int)sizeof(g_pr_ep), edit_id);
  if (ui_action_btn((Rectangle){(float)(epx + epw + 6), (float)y, 96.0f, 22.0f},
                    "+ ADD SENSOR", COLOR_GREEN, sn < PROBE_MAX_SENSORS, 7)) {
    probe_client_add_sensor(g_pr_name, g_pr_tcp, g_pr_ep, g_pr_tls, g_pr_tok, g_pr_pin);
  }
  y += 28;

  /* Row 2: Auth Token + Optional SHA-256 Cert Pin */
  DrawTextC("TOKEN", cx, y + 6, 7, COLOR_TEXT_DIM);
  int tw = (cw - 110) / 2;
  if (tw < 90) tw = 90;
  p2_tb(402, (Rectangle){(float)(cx + 42), (float)y, (float)tw, 21.0f},
        g_pr_tok, (int)sizeof(g_pr_tok), edit_id);
  int px = cx + 42 + tw + 8;
  DrawTextC("PIN", px, y + 6, 7, COLOR_TEXT_DIM);
  int pw = (cx + cw) - (px + 26);
  if (pw < 60) pw = 60;
  p2_tb(403, (Rectangle){(float)(px + 26), (float)y, (float)pw, 21.0f},
        g_pr_pin, (int)sizeof(g_pr_pin), edit_id);
  y += 28;

  /* Configured sensors list */
  int list_h = sn > 0 ? (sn * 24 + 8) : 28;
  if (list_h > 110) list_h = 110;
  Rectangle sr = {(float)cx, (float)y, (float)cw, (float)list_h};
  DrawRectangleRounded(sr, 0.04f, 4, COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(sr, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));
  if (sn == 0) {
    ui_clip_text(cx + 10, y + 8, 7, COLOR_TEXT_DIM, cw - 20,
                 "No sensors added. Start probe: sudo ./build/ashwire-probe --name dmz --tls-port 9443 --token <secret>");
  } else {
    int sy = y + 4;
    for (int i = 0; i < sn && sy + 22 <= y + list_h; i++) {
      Color scol = sensors[i].connected ? COLOR_GREEN
                   : (sensors[i].state == PROBE_STATE_AUTH_FAILED ||
                      sensors[i].state == PROBE_STATE_PIN_MISMATCH) ? COLOR_RED
                   : COLOR_AMBER;
      draw_led((float)(cx + 10), (float)(sy + 9), 3.0f, scol, sensors[i].connected);
      char row[220];
      snprintf(row, sizeof(row), "%s  (%s%s)  ·  %s  ·  %llu alerts",
               sensors[i].name, sensors[i].use_tls ? "TLS " : "",
               sensors[i].endpoint, sensors[i].status,
               (unsigned long long)sensors[i].alerts_ingested);
      ui_clip_text(cx + 20, sy + 4, 7, COLOR_TEXT_SEC, cw - 92, row);
      if (ui_action_btn((Rectangle){(float)(cx + cw - 68), (float)(sy + 1), 62.0f, 19.0f},
                        "REMOVE", COLOR_RED, 1, 7)) {
        probe_client_remove_sensor(sensors[i].id);
        break;
      }
      sy += 24;
    }
  }
  y += list_h + 8;

  /* Live stream log */
  int lh = (cy + ch) - y - 6;
  if (lh < 70) lh = 70;
  Rectangle lr = {(float)cx, (float)y, (float)cw, (float)lh};
  DrawRectangleRounded(lr, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));
  if (ps.line_count == 0) {
    ui_clip_text(cx + 10, y + 10, 7, COLOR_TEXT_DIM, cw - 20,
                 "Remote sensor alarms feed directly into WARDEN, ATLAS, DOSSIER & SQLite.");
  } else {
    int max_r = (lh - 10) / 15;
    int start = ps.line_count > max_r ? ps.line_count - max_r : 0;
    int ly = y + 6;
    for (int i = start; i < ps.line_count; i++) {
      ui_clip_text(cx + 8, ly, 7, COLOR_TEXT_SEC, cw - 16, ps.lines[i]);
      ly += 15;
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

  if (ui_btn_primary((Rectangle){(float)cx, (float)y, 126.0f, 24.0f},
                     "ACTIVATE KEY", g_lic_input[0] != '\0', 8)) {
    license_activate(g_lic_input, g_lic_msg, sizeof(g_lic_msg));
  }
  if (ui_action_btn((Rectangle){(float)(cx + 134), (float)y, 126.0f, 24.0f},
                    "REVERT COMMUNITY", COLOR_TEXT_SEC, lic.tier >= LIC_TIER_PRO, 8)) {
    license_clear();
    snprintf(g_lic_msg, sizeof(g_lic_msg), "Reverted to Community Edition.");
  }
  if (g_lic_msg[0])
    ui_clip_text(cx, y + 32, 8, COLOR_ACCENT2, cw, g_lic_msg);
  y += 58;

  /* Edition Feature Entitlement Matrix (live license_feature_allowed) */
  ui_section_header(cx, y, cw, "EDITION FEATURE ENTITLEMENTS (COMMUNITY vs PRO vs TEAM)",
                    COLOR_ACCENT2, lic.tier_name,
                    lic.tier >= LIC_TIER_PRO ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;
  static const struct { LicFeature feat; const char *name; } frows[8] = {
    { LIC_FEAT_MULTI_PROBE,       "Multi-Sensor 24/7 ashwire-probe Fleet (TLS 1.3 + HMAC)" },
    { LIC_FEAT_NETFLOW,           "NetFlow v5/v9 + IPFIX + sFlow Zero-Spoof Collector" },
    { LIC_FEAT_BEHAVIOR,          "14-Day Behavioral Baseline & Jitter-Tolerant C2" },
    { LIC_FEAT_ROUTER_API,        "ARBITER Router API Auto-Quarantine (5 Vendors)" },
    { LIC_FEAT_WEBHOOK_SOAR,      "AEGIS Webhook SOAR (Slack/Splunk/TheHive/Wazuh)" },
    { LIC_FEAT_WHITELABEL_REPORT, "DOSSIER White-Label PDF/HTML Client Reports" },
    { LIC_FEAT_SARIF_EXPORT,      "DOSSIER 16-Control Compliance + CSV & SARIF 2.1.0" },
    { LIC_FEAT_AGENT_FLEET,       "Unlimited Cross-Platform ashwire-agent Fleet" },
  };
  for (int i = 0; i < 8; i++) {
    int ok = license_feature_allowed(frows[i].feat);
    const char *req = license_feature_tier_name(frows[i].feat);
    Rectangle rr = {(float)cx, (float)y, (float)cw, 22.0f};
    DrawRectangleRounded(rr, 0.12f, 4, (i & 1) ? COLOR_SURFACE2 : COLOR_SURFACE);
    ui_clip_text(cx + 10, y + 5, 7, ok ? COLOR_TEXT : COLOR_TEXT_SEC, cw - 150, frows[i].name);
    ui_pill_badge(cx + cw - 134, y + 3, req, 7,
                  strcmp(req, "TEAM") == 0 ? COLOR_AMBER : COLOR_ACCENT2);
    ui_pill_badge(cx + cw - 72, y + 3, ok ? "UNLOCKED" : "LOCKED", 7,
                  ok ? COLOR_GREEN : COLOR_TEXT_DIM);
    y += 25;
  }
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
  const char *prov_name = (c.provider == AI_PROVIDER_OLLAMA) ? "Local Ollama"
                        : (c.provider == AI_PROVIDER_ANTHROPIC) ? "Anthropic Claude"
                        : (strstr(c.endpoint, "googleapis.com") ? "Google Gemini"
                        : (strstr(c.endpoint, "openai.com") ? "OpenAI GPT" : "OpenAI-Compat"));
  snprintf(g_aim_result, sizeof(g_aim_result), "Analyzing telemetry via %s (%s)...",
           prov_name, c.model[0] ? c.model : "default");
  g_aim_scroll = 0.0f;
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
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  AiConfig cfg;
  ai_analyst_get_config(&cfg);
  char hdr[112];
  snprintf(hdr, sizeof(hdr), "AI SECURITY ANALYST — %s",
           g_aim_ip[0] ? g_aim_ip : "NETWORK OVERVIEW");
  DrawTextBold(hdr, mx + 14, my + 11, 10, 0.7f, COLOR_TEXT);

  char st_lbl[72];
  if (!cfg.enabled) {
    snprintf(st_lbl, sizeof(st_lbl), "OFFLINE / DISABLED");
  } else {
    const char *pn = (cfg.provider == AI_PROVIDER_OLLAMA) ? "OLLAMA"
                   : (cfg.provider == AI_PROVIDER_ANTHROPIC) ? "CLAUDE"
                   : (strstr(cfg.endpoint, "googleapis.com") ? "GEMINI"
                   : (strstr(cfg.endpoint, "openai.com") ? "OPENAI" : "CUSTOM"));
    snprintf(st_lbl, sizeof(st_lbl), "%s · %.28s", pn, cfg.model[0] ? cfg.model : "model");
  }
  int st_w = ui_text_w(st_lbl, 7) + 14;
  ui_pill_badge(mx + mw - 38 - st_w, my + 9, st_lbl, 7,
                cfg.enabled ? COLOR_GREEN : COLOR_TEXT_DIM);

  if (ui_btn_ghost((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 22.0f, 20.0f},
                   "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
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
  int run_click = ui_btn_primary((Rectangle){pbox.x + pbox.width + 6.0f, (float)py, (float)run_w, 23.0f},
                                 g_aim_busy ? "RUNNING..." : "RUN AI", !g_aim_busy, 7);
  if (run_click || (g_aim_prompt_edit && IsKeyPressed(KEY_ENTER) && !g_aim_busy)) {
    g_aim_prompt_edit = 0;
    ai_launch_worker();
  }

  Rectangle box = {(float)(mx + 14), (float)(py + 30), (float)(mw - 28), (float)(mh - 112)};
  DrawRectangleRounded(box, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(box, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

  /* Word-wrapped & scrollable output rendering */
  if (CheckCollisionPointRec(GetMousePosition(), box)) {
    g_aim_scroll -= GetMouseWheelMove() * 28.0f;
  }
  static char wlines[160][120];
  int nlines = 0;
  int max_px = (int)box.width - 28;
  const char *p = g_aim_result;
  while (*p && nlines < 160) {
    if (*p == '\n') {
      wlines[nlines++][0] = '\0';
      p++;
      continue;
    }
    char line[120];
    int j = 0, last_sp = -1;
    const char *start = p;
    while (*p && *p != '\n' && j < 114) {
      if (*p == ' ') last_sp = j;
      line[j++] = *p++;
      line[j] = '\0';
      if (ui_text_w(line, 8) > max_px && j > 8) {
        if (last_sp > 4) {
          j = last_sp;
          p = start + last_sp + 1;
        } else {
          j--;
          p--;
        }
        line[j] = '\0';
        break;
      }
    }
    if (*p == '\n') p++;
    snprintf(wlines[nlines++], sizeof(wlines[0]), "%s", line);
  }
  float content_h = (float)(nlines * 16 + 16);
  float view_h = box.height;
  float max_sc = content_h > view_h ? (content_h - view_h) : 0.0f;
  if (g_aim_scroll < 0.0f) g_aim_scroll = 0.0f;
  if (g_aim_scroll > max_sc) g_aim_scroll = max_sc;

  BeginScissorModeScaled((int)box.x + 2, (int)box.y + 2, (int)box.width - 10, (int)box.height - 4);
  int y0 = (int)(box.y + 8 - g_aim_scroll);
  for (int i = 0; i < nlines; i++) {
    int ly = y0 + i * 16;
    if (ly + 16 < (int)box.y || ly > (int)(box.y + box.height)) continue;
    Color lc = (wlines[i][0] == '1' || wlines[i][0] == '2' || wlines[i][0] == '3' ||
                wlines[i][0] == '#') ? COLOR_ACCENT2 : COLOR_TEXT_SEC;
    DrawTextC(wlines[i], (int)box.x + 10, ly, 8, lc);
  }
  EndScissorMode();
  if (max_sc > 0.0f) {
    draw_custom_scrollbar(box.x + box.width - 7, box.y + 4, 4,
                          box.height - 8, content_h, &g_aim_scroll);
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

static void draw_tab_agents_flows(int cx, int cy, int cw, int ch, int *edit_id) {
  AgentServerStats as;
  agent_server_get_stats(&as);
  FlowCollectorStats fc;
  flow_collector_get_stats(&fc);
  int y = cy;

  /* ---- Section 1: Endpoint Agent Server (TLS 1.3 + HMAC-SHA256) ---- */
  char ahint[112];
  snprintf(ahint, sizeof(ahint), "%s · %d/%d agents · %llu events · %llu alerts",
           as.running ? "ONLINE" : "STOPPED", as.connected_agents, as.total_agents,
           (unsigned long long)as.events_rx, (unsigned long long)as.alerts_raised);
  ui_section_header(cx, y, cw, "ENDPOINT AGENTS (Windows / macOS / Linux · ZERO-SPOOF)",
                    COLOR_GREEN, ahint, as.running ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 20;

  DrawTextC("PORT", cx, y + 6, 7, COLOR_TEXT_DIM);
  p2_tb(450, (Rectangle){(float)(cx + 34), (float)y, 58.0f, 21.0f}, g_ag_port, (int)sizeof(g_ag_port), edit_id);
  if (ui_action_btn((Rectangle){(float)(cx + 98), (float)y, 82.0f, 21.0f},
                    as.running ? "STOP" : "START TLS",
                    as.running ? COLOR_RED : COLOR_GREEN, 1, 7)) {
    if (as.running) agent_server_stop();
    else agent_server_start("0.0.0.0", atoi(g_ag_port) > 0 ? atoi(g_ag_port) : 9444, NULL);
  }
  if (ui_action_btn((Rectangle){(float)(cx + 186), (float)y, 94.0f, 21.0f},
                    "COPY TOKEN", COLOR_ACCENT2, as.token[0] != '\0', 7)) {
    SetClipboardText(as.token);
    mon_notice_set("Agent auth token copied to clipboard");
  }
  if (ui_action_btn((Rectangle){(float)(cx + 286), (float)y, 114.0f, 21.0f},
                    "COPY CMD (WIN/LIN)", COLOR_ACCENT2, as.token[0] != '\0', 7)) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ashwire-agent --server %s:%d --token %s",
             g_scan.local_ip[0] ? g_scan.local_ip : "127.0.0.1",
             as.port > 0 ? as.port : 9444, as.token);
    SetClipboardText(cmd);
    mon_notice_set("Agent launch command copied to clipboard");
  }
  if (as.cert_fp[0]) {
    char fpb[48];
    snprintf(fpb, sizeof(fpb), "PIN: %.16s...", as.cert_fp);
    ui_clip_text(cx + 408, y + 6, 7, COLOR_TEXT_DIM, cw - 408, fpb);
  }
  y += 26;

  /* Connected Agents list (compact) */
  AgentHostInfo ags[16];
  int an = agent_server_get_agents(ags, 16);
  int ah = an > 0 ? (an * 20 + 8) : 26;
  if (ah > 88) ah = 88;
  Rectangle ar = {(float)cx, (float)y, (float)cw, (float)ah};
  DrawRectangleRounded(ar, 0.04f, 4, COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(ar, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));
  if (an == 0) {
    char sample[192];
    snprintf(sample, sizeof(sample),
             "Connected agents auto-join Watchlist as [AGENT · ZERO-SPOOF]. Token: %.24s...",
             as.token[0] ? as.token : "(start server)");
    ui_clip_text(cx + 8, y + 7, 7, COLOR_TEXT_DIM, cw - 16, sample);
  } else {
    int ay = y + 4;
    for (int i = 0; i < an && ay + 18 <= y + ah; i++) {
      draw_led((float)(cx + 10), (float)(ay + 7), 2.8f,
               ags[i].connected ? COLOR_GREEN : COLOR_TEXT_DIM, ags[i].connected);
      char row[192];
      snprintf(row, sizeof(row), "%s (%s) · %s [ZERO-SPOOF] · %u conns · %u listen · %llu alerts",
               ags[i].hostname, ags[i].os, ags[i].ip, ags[i].active_conns,
               ags[i].listen_ports, (unsigned long long)ags[i].alerts_raised);
      ui_clip_text(cx + 20, ay + 2, 7, COLOR_TEXT_SEC, cw - 28, row);
      ay += 20;
    }
  }
  y += ah + 12;

  /* ---- Section 2: NetFlow v5/v9 / IPFIX & sFlow v5 Collector ---- */
  char fhint[128];
  snprintf(fhint, sizeof(fhint), "%s · v5:%llu v9:%llu IPFIX:%llu sFlow:%llu · %d hosts",
           fc.running ? "LISTENING" : "STOPPED",
           (unsigned long long)fc.flows_v5, (unsigned long long)fc.flows_v9,
           (unsigned long long)fc.flows_ipfix, (unsigned long long)fc.flows_sflow,
           fc.observed_hosts);
  ui_section_header(cx, y, cw, "ROUTER FLOW COLLECTOR (NetFlow v5/v9 · IPFIX · sFlow v5)",
                    COLOR_ACCENT2, fhint, fc.running ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 20;

  DrawTextC("NF/IPFIX", cx, y + 6, 7, COLOR_TEXT_DIM);
  p2_tb(451, (Rectangle){(float)(cx + 56), (float)y, 54.0f, 21.0f}, g_nf_port, (int)sizeof(g_nf_port), edit_id);
  DrawTextC("sFLOW", cx + 118, y + 6, 7, COLOR_TEXT_DIM);
  p2_tb(452, (Rectangle){(float)(cx + 156), (float)y, 54.0f, 21.0f}, g_sf_port, (int)sizeof(g_sf_port), edit_id);
  if (ui_action_btn((Rectangle){(float)(cx + 218), (float)y, 96.0f, 21.0f},
                    fc.running ? "STOP UDP" : "START UDP",
                    fc.running ? COLOR_RED : COLOR_GREEN, 1, 7)) {
    if (fc.running) flow_collector_stop();
    else flow_collector_start(atoi(g_nf_port), atoi(g_sf_port));
  }
  ui_clip_text(cx + 322, y + 6, 7, COLOR_TEXT_DIM, cw - 322, fc.status);
  y += 26;

  /* Router quick-config snippets */
  static const char *const rnames[4] = { "OPNsense", "MikroTik", "UniFi / Edge", "OpenWrt" };
  int rx = cx;
  for (int i = 0; i < 4; i++) {
    int rw = ui_text_w(rnames[i], 7) + 14;
    if (ui_toggle_chip((Rectangle){(float)rx, (float)y, (float)rw, 19.0f},
                       rnames[i], g_rtr_snip == i, COLOR_ACCENT2, 1, 7))
      g_rtr_snip = i;
    rx += rw + 4;
  }
  const char *lip = g_scan.local_ip[0] ? g_scan.local_ip : "<ASHWIRE_IP>";
  char snip[256];
  if (g_rtr_snip == 0)
    snprintf(snip, sizeof(snip), "OPNsense UI -> Reporting -> NetFlow: Listening=LAN, Version=v9, Destinations=%s:%s", lip, g_nf_port);
  else if (g_rtr_snip == 1)
    snprintf(snip, sizeof(snip), "/ip/traffic-flow set enabled=yes interfaces=all ; /ip/traffic-flow/target add dst-address=%s port=%s version=9", lip, g_nf_port);
  else if (g_rtr_snip == 2)
    snprintf(snip, sizeof(snip), "UniFi Network -> Settings -> System -> Integrations -> NetFlow: Collector=%s Port=%s Version=9", lip, g_nf_port);
  else
    snprintf(snip, sizeof(snip), "opkg install softflowd && softflowd -i br-lan -v 9 -n %s:%s", lip, g_nf_port);

  if (ui_action_btn((Rectangle){(float)(cx + cw - 86), (float)y, 86.0f, 19.0f},
                    "COPY SNIPPET", COLOR_GREEN, 1, 7)) {
    SetClipboardText(snip);
    mon_notice_set("Router NetFlow config copied to clipboard");
  }
  y += 24;

  int rem_h = (cy + ch) - y - 4;
  if (rem_h < 34) rem_h = 34;
  Rectangle sbox = {(float)cx, (float)y, (float)cw, (float)rem_h};
  DrawRectangleRounded(sbox, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(sbox, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));
  ui_clip_text(cx + 8, y + 8, 7, COLOR_GREEN, cw - 16, snip);
  if (rem_h >= 40)
    ui_clip_text(cx + 8, y + 24, 7, COLOR_TEXT_DIM, cw - 16,
                 "Tip: Phones/IoT without agents can either flow via Router NetFlow (Zero-Spoof) or be manually watched with ARP-MITM.");
}

void gui_p2_init(void) {
  gui_settings_register_tab(0, draw_tab_ai);
  gui_settings_register_tab(1, draw_tab_probe);
  gui_settings_register_tab(2, draw_tab_agents_flows);
  gui_settings_register_tab(3, draw_tab_license);
}
