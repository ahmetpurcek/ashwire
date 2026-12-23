/*
 * gui_p2.c — Settings Tabs for AI Analyst (Ollama/BYOK), Remote Sensor
 *            (ashwire-probe), Offline Ed25519 License, plus AI Analysis Modal.
 */
#include "gui_internal.h"
#include "ai_analyst.h"
#include "ai_llm.h"
#include "probe_client.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "license.h"

/* ===== Settings Tab 2: AI ASSISTANT (Zero-Config Single API Key + Built-In Local AI) ===== */
static char             g_ai_key_ui[256] = "";
static int              g_ai_ui_loaded = 0;
static int              g_ai_key_reveal = 0;
static char             g_ai_status[256] = "";
static int              g_ai_status_err = 0;
static volatile int     g_ai_test_busy = 0;
static AiConfig         g_ai_test_cfg;
static platform_mutex_t g_ai_st_lock;
static int              g_ai_st_lock_init = 0;

static void ai_st_lock_ensure(void) {
  if (!g_ai_st_lock_init) {
    platform_mutex_init(&g_ai_st_lock);
    g_ai_st_lock_init = 1;
  }
}

static void ai_st_set(int err, const char *msg) {
  ai_st_lock_ensure();
  platform_mutex_lock(&g_ai_st_lock);
  g_ai_status_err = err;
  snprintf(g_ai_status, sizeof(g_ai_status), "%s", msg ? msg : "");
  platform_mutex_unlock(&g_ai_st_lock);
}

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

static void *ai_test_worker(void *arg) {
  (void)arg;
  char msg[256] = "";
  int rc = ai_analyst_test(&g_ai_test_cfg, msg, sizeof(msg));
  ai_st_set(rc != 0, msg);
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

static void draw_tab_ai(int cx, int cy, int cw, int ch, int *edit_id) {
  (void)ch;
  ai_st_lock_ensure();
  if (!g_ai_ui_loaded) {
    AiConfig cur;
    ai_analyst_get_config(&cur);
    snprintf(g_ai_key_ui, sizeof(g_ai_key_ui), "%s", cur.api_key);
    g_ai_ui_loaded = 1;
  }

  AiLlmStatus lst;
  ai_llm_get_status(&lst);
  const char *det_name = NULL;
  char det_ep[256], det_mdl[96];
  AiProvider det_prov = ai_detect_provider_from_key(
      g_ai_key_ui, det_ep, sizeof(det_ep), det_mdl, sizeof(det_mdl), &det_name);

  int y = cy;
  const char *hdr_badge = (det_prov == AI_PROVIDER_BUILTIN) ? "BUILT-IN (0 RAM IDLE)"
                        : (det_prov == AI_PROVIDER_UNKNOWN) ? "INVALID KEY"
                        : det_name;
  Color hdr_col = (det_prov == AI_PROVIDER_UNKNOWN) ? COLOR_RED : COLOR_GREEN;
  ui_section_header(cx, y, cw, "AI ASSISTANT (ZERO-CONFIG)",
                    COLOR_ACCENT2, hdr_badge, hdr_col);
  y += 24;

  /* 1. Built-in On-Demand Local AI Status Card */
  Rectangle lcard = { (float)cx, (float)y, (float)cw, 82.0f };
  DrawRectangleRounded(lcard, 0.06f, 4, COLOR_SURFACE2);
  DrawRectangleRoundedLinesEx(lcard, 0.06f, 4, 1.0f, ui_alpha(COLOR_BORDER, 130));
  char l1[160], l2[192];
  snprintf(l1, sizeof(l1), "Built-in Local AI: %s  (~%llu MB · RAM %d MB)",
           lst.profile_name, (unsigned long long)lst.model_est_mb, lst.ram_mb);
  snprintf(l2, sizeof(l2),
           det_prov == AI_PROVIDER_BUILTIN
               ? "Active default · Loads only while chat is open (0 MB RAM when closed). Status: %.80s"
               : "Standby (overridden by your Cloud API Key below · 0 MB RAM used).",
           lst.status_msg);
  ui_clip_text(cx + 12, y + 10, 8, COLOR_TEXT, cw - 126, l1);
  ui_clip_text(cx + 12, y + 32, 7, COLOR_TEXT_SEC, cw - 24, l2);

  if (lst.state == AI_LLM_STATE_DOWNLOADING) {
    float pct = (lst.dl_total > 0) ? ((float)lst.dl_bytes / (float)lst.dl_total) : 0.0f;
    char dls[128];
    if (lst.dl_total > 0) {
      snprintf(dls, sizeof(dls), "%.56s (%.0f / %.0f MB · %.0f%%)",
               lst.status_msg[0] ? lst.status_msg : "Downloading",
               (double)lst.dl_bytes / (1024.0 * 1024.0),
               (double)lst.dl_total / (1024.0 * 1024.0),
               pct * 100.0f);
    } else {
      snprintf(dls, sizeof(dls), "%.96s", lst.status_msg[0] ? lst.status_msg : "Downloading...");
    }
    ui_clip_text(cx + 12, y + 54, 7, COLOR_ACCENT2, cw - 120, dls);
    if (ui_action_btn((Rectangle){ (float)(cx + cw - 96), (float)(y + 48), 84.0f, 22.0f },
                      "CANCEL", COLOR_RED, 1, 7)) {
      ai_llm_cancel_download();
    }
  } else if (lst.model_present && lst.engine_found) {
    ui_clip_text(cx + 12, y + 54, 7, COLOR_GREEN, cw - 140,
                 "Engine + model installed on disk · Zero rate limit · 100% private.");
    if (ui_action_btn((Rectangle){ (float)(cx + cw - 110), (float)(y + 48), 98.0f, 22.0f },
                      "REMOVE MODEL", COLOR_RED, 1, 7)) {
      ai_llm_remove_model();
      ai_st_set(0, "Local model removed from disk.");
    }
  } else {
    ui_clip_text(cx + 12, y + 54, 7,
                 lst.state == AI_LLM_STATE_ERROR ? COLOR_RED : COLOR_TEXT_DIM,
                 cw - 146,
                 lst.state == AI_LLM_STATE_ERROR
                     ? lst.status_msg
                     : "Not installed yet. Click DOWNLOAD AI or paste your own API Key below.");
    if (ui_action_btn((Rectangle){ (float)(cx + cw - 120), (float)(y + 48), 108.0f, 22.0f },
                      "DOWNLOAD AI", COLOR_ACCENT2, 1, 7)) {
      ai_llm_start_download();
    }
  }
  y += 98;

  /* 2. Single Optional BYOK Cloud API Key (Zero Model/Endpoint Selection) */
  DrawTextC("Custom Cloud API Key (Optional — auto-detects OpenAI, Gemini, Claude, Groq, OpenRouter, xAI):",
            cx, y, 8, COLOR_TEXT_SEC);
  y += 20;

  int eye_w = 50, paste_w = 54, clr_w = 42;
  int kb_w = cw - eye_w - paste_w - clr_w - 14;
  if (kb_w < 160) kb_w = 160;
  Rectangle krect = { (float)cx, (float)y, (float)kb_w, 24.0f };

  if (g_ai_key_reveal || *edit_id == 303 || !g_ai_key_ui[0]) {
    p2_tb(303, krect, g_ai_key_ui, (int)sizeof(g_ai_key_ui), edit_id);
    if (!g_ai_key_ui[0] && *edit_id != 303) {
      ui_clip_text(cx + 8, y + 7, 7, COLOR_TEXT_DIM, kb_w - 16,
                   "Leave empty for Built-in Local AI, or paste sk-... / AIza... / sk-ant-...");
    }
  } else {
    /* Masked view when not editing */
    DrawRectangleRounded(krect, 0.14f, 4, COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx(krect, 0.14f, 4, 1.0f, COLOR_BORDER);
    char masked[64];
    size_t kl = strlen(g_ai_key_ui);
    if (kl > 10)
      snprintf(masked, sizeof(masked), "%.6s••••••••••••%.4s", g_ai_key_ui, g_ai_key_ui + kl - 4);
    else
      snprintf(masked, sizeof(masked), "••••••••••••");
    ui_clip_text(cx + 8, y + 7, 8, COLOR_TEXT, kb_w - 16, masked);
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && CheckCollisionPointRec(GetMousePosition(), krect)) {
      *edit_id = 303;
    }
  }

  int bx = cx + kb_w + 5;
  if (ui_action_btn((Rectangle){ (float)bx, (float)y, (float)eye_w, 24.0f },
                    g_ai_key_reveal ? "HIDE" : "SHOW", COLOR_TEXT_SEC, g_ai_key_ui[0] != '\0', 7)) {
    g_ai_key_reveal = !g_ai_key_reveal;
  }
  bx += eye_w + 4;
  if (ui_action_btn((Rectangle){ (float)bx, (float)y, (float)paste_w, 24.0f },
                    "PASTE", COLOR_ACCENT2, 1, 7)) {
    const char *clip = GetClipboardText();
    if (clip && clip[0]) {
      snprintf(g_ai_key_ui, sizeof(g_ai_key_ui), "%s", clip);
      int rc = ai_analyst_set_api_key(g_ai_key_ui);
      if (rc == 0) {
        ai_llm_stop_now();
        ai_st_set(0, "API key pasted & saved (provider auto-detected).");
      } else {
        ai_st_set(1, "Unrecognized key prefix — check your API key.");
      }
    }
  }
  bx += paste_w + 4;
  if (ui_action_btn((Rectangle){ (float)bx, (float)y, (float)clr_w, 24.0f },
                    "CLR", COLOR_RED, g_ai_key_ui[0] != '\0', 7)) {
    g_ai_key_ui[0] = '\0';
    g_ai_key_reveal = 0;
    *edit_id = 0;
    ai_analyst_set_api_key("");
    ai_st_set(0, "API key cleared — switched back to Built-in Local AI.");
  }
  y += 30;

  /* Auto-detected provider line */
  char det_line[160];
  if (det_prov == AI_PROVIDER_BUILTIN) {
    snprintf(det_line, sizeof(det_line), "Active mode: Built-in Local AI (no API key needed)");
  } else if (det_prov == AI_PROVIDER_UNKNOWN) {
    snprintf(det_line, sizeof(det_line), "Unrecognized API key prefix (expected sk-..., AIza..., sk-ant-..., gsk_..., sk-or-..., xai-...)");
  } else {
    snprintf(det_line, sizeof(det_line), "Detected: %s · Endpoint & model configured automatically", det_name);
  }
  ui_clip_text(cx, y, 7, (det_prov == AI_PROVIDER_UNKNOWN) ? COLOR_RED : COLOR_GREEN, cw, det_line);
  y += 24;

  /* Save & Test button + live thread-safe status */
  if (ui_btn_primary((Rectangle){ (float)cx, (float)y, 134.0f, 25.0f },
                     g_ai_test_busy ? "TESTING..." : "SAVE & TEST",
                     !g_ai_test_busy, 7)) {
    *edit_id = 0;
    int rc = ai_analyst_set_api_key(g_ai_key_ui);
    if (rc != 0) {
      ai_st_set(1, "Invalid API key format.");
    } else {
      if (g_ai_key_ui[0]) ai_llm_stop_now();
      ai_analyst_get_config(&g_ai_test_cfg);
      g_ai_test_busy = 1;
      ai_st_set(0, "Testing connection...");
      platform_thread_t th;
      if (platform_thread_create(&th, ai_test_worker, NULL) == 0)
        platform_thread_detach(th);
      else
        g_ai_test_busy = 0;
    }
  }

  char st_snap[256];
  int st_err = 0;
  platform_mutex_lock(&g_ai_st_lock);
  snprintf(st_snap, sizeof(st_snap), "%s", g_ai_status);
  st_err = g_ai_status_err;
  platform_mutex_unlock(&g_ai_st_lock);
  if (st_snap[0]) {
    ui_clip_text(cx + 144, y + 6, 7, st_err ? COLOR_RED : COLOR_GREEN, cw - 148, st_snap);
  }

  y += 42;
  ui_clip_text(cx, y, 7, COLOR_TEXT_DIM, cw,
               "Tip: Click or drag the semi-circular AI tab on the window edge (or press Ctrl+Shift+A) to chat anytime.");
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

/* Standalone floating AI widget now lives in src/gui/gui_ai.c */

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
