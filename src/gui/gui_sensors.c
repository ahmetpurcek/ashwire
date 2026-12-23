/*
 * gui_sensors.c — Simple, Compact Sensors Screen (TAB_SENSORS)
 *
 * Matches Ashwire's compact left-panel (~300px) & natural-width button language:
 *   0: AGENTS        — Background agent for Linux, Windows & macOS
 *   1: ROUTER FLOWS  — Receive NetFlow / sFlow from your router
 *   2: REMOTE PROBES — Connect a 24/7 Linux packet sensor
 */
#include "gui_internal.h"
#include "agent_server.h"
#include "flow_collector.h"
#include "probe_client.h"

static int   g_sens_subtab = 0; /* 0=AGENTS, 1=ROUTER FLOWS, 2=REMOTE PROBES */
static int   g_sens_edit   = 0;

static char  g_as_port[16] = "9444";
static char  g_as_tok[128] = "";
static int   g_as_os_tab   = 0; /* 0=Linux, 1=Windows, 2=macOS */
static float g_as_scroll   = 0.0f;

static char  g_fc_nf[16]   = "2055";
static char  g_fc_sf[16]   = "6343";
static int   g_fc_rtr_tab  = 0;

static int   g_pr_tcp      = 1;
static int   g_pr_adv_open = 0;
static char  g_pr_name[32] = "office-gw";
static char  g_pr_ep[192]  = "127.0.0.1:9443";
static char  g_pr_tok[128] = "";
static char  g_pr_pin[96]  = "";
static float g_pr_scroll   = 0.0f;

void gui_sensors_open(int subtab) {
  if (subtab >= 0 && subtab < 3) g_sens_subtab = subtab;
  else g_sens_subtab = 0;
  g_active_tab = TAB_SENSORS;
}

static void sens_tb(int id, Rectangle r, char *buf, int sz) {
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (CheckCollisionPointRec(GetMousePosition(), r)) g_sens_edit = id;
    else if (g_sens_edit == id) g_sens_edit = 0;
  }
  if (ui_textbox(r, buf, sz, g_sens_edit == id))
    g_sens_edit = (g_sens_edit == id) ? 0 : id;
}

/* ===== Tab 0: AGENTS ===== */
static void sens_draw_agents(int px, int py, int pw, int ph) {
  AgentServerStats ast;
  agent_server_get_stats(&ast);
  AgentHostInfo agents[AGENT_MAX_HOSTS];
  int an = agent_server_get_agents(agents, AGENT_MAX_HOSTS);

  int lw = (pw < 1040) ? 312 : 344;
  int rw = pw - lw - UI_SPACE_3;
  Rectangle lp = {(float)px, (float)py, (float)lw, (float)ph};
  Rectangle rp = {(float)(px + lw + UI_SPACE_3), (float)py, (float)rw, (float)ph};
  DrawRoundedPanel(lp, COLOR_SURFACE, COLOR_BORDER_SUBTLE);
  DrawRoundedPanel(rp, COLOR_SURFACE, COLOR_BORDER_SUBTLE);

  /* LEFT: Compact Controls */
  int x = px + UI_SPACE_4, y = py + UI_SPACE_4, w = lw - UI_SPACE_4 * 2;
  ui_section_header(x, y, w, "Device Agents", COLOR_ACCENT2,
                    ast.running ? "Listening" : "Stopped",
                    ast.running ? COLOR_OK : COLOR_TEXT_DIM);
  y += 20;
  ui_clip_text(x, y, 7, COLOR_TEXT_DIM, w, "Install a lightweight agent on PCs for direct monitoring.");
  y += 20;

  DrawTextC("Port", x, y + 6, 7, COLOR_TEXT_DIM);
  sens_tb(601, (Rectangle){(float)(x + 36), (float)y, 64.0f, 24.0f}, g_as_port, (int)sizeof(g_as_port));
  DrawTextC("Secret", x + 108, y + 6, 7, COLOR_TEXT_DIM);
  int tw_in = w - 150;
  if (tw_in < 70) tw_in = 70;
  Rectangle tok_r = {(float)(x + 150), (float)y, (float)tw_in, 24.0f};
  sens_tb(602, tok_r, g_as_tok, (int)sizeof(g_as_tok));
  ui_placeholder(tok_r, g_as_tok, g_sens_edit == 602, "auto-generated", 0);
  y += 34;

  if (!ast.running) {
    int bw = ui_text_w("Start Listener", 8) + 28;
    if (ui_btn_primary((Rectangle){(float)x, (float)y, (float)bw, 26.0f},
                       "Start Listener", 1, 8)) {
      int p = atoi(g_as_port);
      if (agent_server_start("0.0.0.0", p > 0 ? p : 9444, g_as_tok[0] ? g_as_tok : NULL) == 0)
        mon_notice_set("Agent listener started");
      else
        mon_notice_set("Could not start agent listener");
    }
  } else {
    int bw = ui_text_w("Stop Listener", 8) + 28;
    if (ui_btn_danger((Rectangle){(float)x, (float)y, (float)bw, 26.0f},
                      "Stop Listener", 1, 8)) {
      agent_server_stop();
      mon_notice_set("Agent listener stopped");
    }
  }
  y += 40;

  ui_section_header(x, y, w, "Quick Install Command", COLOR_ACCENT2, "Pick OS", COLOR_TEXT_MUTED);
  y += 22;

  static const char *os_lbls[3] = {"Linux", "Windows", "macOS"};
  int ox = x;
  for (int i = 0; i < 3; i++) {
    int ow = ui_text_w(os_lbls[i], 7) + 18;
    if (ui_toggle_chip((Rectangle){(float)ox, (float)y, (float)ow, 22.0f},
                       os_lbls[i], g_as_os_tab == i, COLOR_ACCENT2, 1, 7))
      g_as_os_tab = i;
    ox += ow + 6;
  }
  y += 30;

  const char *srv_ip = g_scan.local_ip[0] ? g_scan.local_ip : "<THIS_PC_IP>";
  int srv_port = ast.port > 0 ? ast.port : (atoi(g_as_port) > 0 ? atoi(g_as_port) : 9444);
  char cmd[512];
  if (g_as_os_tab == 0) {
    snprintf(cmd, sizeof(cmd), "./ashwire-agent --server %s:%d --token %s",
             srv_ip, srv_port, ast.token[0] ? ast.token : "<SECRET>");
  } else if (g_as_os_tab == 1) {
    snprintf(cmd, sizeof(cmd), ".\\ashwire-agent.exe --server %s:%d --token %s",
             srv_ip, srv_port, ast.token[0] ? ast.token : "<SECRET>");
  } else {
    snprintf(cmd, sizeof(cmd), "sudo ./ashwire-agent --server %s:%d --token %s",
             srv_ip, srv_port, ast.token[0] ? ast.token : "<SECRET>");
  }

  /* Word-wrap command using actual monospace pixel width (never split IP:port or flags mid-token) */
  char lines[8][160];
  int nlines = 0;
  {
    int max_px = w - 16;
    if (max_px < 120) max_px = 120;
    const char *p = cmd;
    while (*p && nlines < 8) {
      while (*p == ' ') p++;
      if (!*p) break;
      char cur[160] = "";
      while (*p) {
        const char *ws = p;
        while (*ws == ' ') ws++;
        if (!*ws) { p = ws; break; }
        const char *we = ws;
        while (*we && *we != ' ') we++;
        size_t tlen = (size_t)(we - ws);
        char tok[160];
        if (tlen >= sizeof(tok)) tlen = sizeof(tok) - 1;
        memcpy(tok, ws, tlen);
        tok[tlen] = '\0';

        char cand[160];
        if (cur[0]) snprintf(cand, sizeof(cand), "%s %s", cur, tok);
        else        snprintf(cand, sizeof(cand), "%s", tok);

        if (ui_mono_w(cand, 7) <= max_px) {
          snprintf(cur, sizeof(cur), "%s", cand);
          p = we;
        } else if (cur[0]) {
          /* Token doesn't fit on current line: push to next line cleanly without splitting it */
          break;
        } else {
          /* Single token itself is wider than the whole box (e.g. long hex secret): fit exact pixel width */
          size_t fit = 1;
          while (fit < tlen) {
            char sub[160];
            memcpy(sub, ws, fit + 1);
            sub[fit + 1] = '\0';
            if (ui_mono_w(sub, 7) > max_px) break;
            fit++;
          }
          memcpy(cur, ws, fit);
          cur[fit] = '\0';
          p = ws + fit;
          break;
        }
      }
      if (cur[0]) {
        snprintf(lines[nlines++], sizeof(lines[0]), "%s", cur);
      }
    }
  }

  int box_h = nlines * 16 + 16;
  if (box_h < 50) box_h = 50;
  Rectangle cbox = {(float)x, (float)y, (float)w, (float)box_h};
  DrawCardPanel(cbox, COLOR_TERMINAL_BG, COLOR_BORDER_SUBTLE);
  BeginScissorModeScaled(x + 2, y + 2, w - 4, box_h - 4);
  for (int li = 0; li < nlines; li++) {
    DrawTextMono(lines[li], x + 10, y + 9 + li * 16, 7, COLOR_YELLOW);
  }
  EndScissorMode();
  y += box_h + 10;

  int cpw = ui_text_w("Copy Command", 8) + 22;
  if (ui_btn_neutral((Rectangle){(float)x, (float)y, (float)cpw, 24.0f},
                     "Copy Command", 1, 8)) {
    SetClipboardText(cmd);
    mon_notice_set("Install command copied to clipboard");
  }

  /* RIGHT: Connected Devices */
  int rx = (int)rp.x + UI_SPACE_4, ry = (int)rp.y + UI_SPACE_4, rw_in = (int)rp.width - UI_SPACE_4 * 2;
  ui_section_header(rx, ry, rw_in, "Connected Devices", COLOR_OK,
                    TextFormat("%d online", ast.connected_agents), COLOR_TEXT_DIM);
  ry += 24;

  int c_host = rx + 8;
  int c_ip   = rx + rw_in * 27 / 100;
  int c_mac  = rx + rw_in * 44 / 100;
  int c_conn = rx + rw_in * 63 / 100;
  int c_al   = rx + rw_in * 79 / 100;
  DrawTextC("Device & OS", c_host, ry, 7, COLOR_TEXT_MUTED);
  DrawTextC("IP Address", c_ip, ry, 7, COLOR_TEXT_MUTED);
  DrawTextC("MAC Address", c_mac, ry, 7, COLOR_TEXT_MUTED);
  DrawTextC("Activity", c_conn, ry, 7, COLOR_TEXT_MUTED);
  DrawTextC("Alerts", c_al, ry, 7, COLOR_TEXT_MUTED);
  ry += 16;
  DrawRectangle(rx, ry, rw_in, 1, COLOR_BORDER_SUBTLE);
  ry += 8;

  int lh = (py + ph - UI_SPACE_4) - ry;
  if (lh < 40) lh = 40;
  Rectangle lr = {(float)rx, (float)ry, (float)rw_in, (float)lh};
  DrawCardPanel(lr, COLOR_TERMINAL_BG, COLOR_BORDER_SUBTLE);
  if (an == 0) {
    ui_clip_text(rx + 16, ry + 18, 9, COLOR_TEXT, rw_in - 32, "No device agents connected yet");
    ui_clip_text(rx + 16, ry + 38, 8, COLOR_TEXT_DIM, rw_in - 32,
                 "1. Click Start Listener on the left.  2. Copy the command and run it on any PC you want to monitor.");
    return;
  }

  const int row_h = 32;
  float content_h = (float)(an * row_h + 6);
  float max_sc = content_h - (float)lh;
  if (max_sc < 0.0f) max_sc = 0.0f;
  if (CheckCollisionPointRec(GetMousePosition(), lr)) {
    float wh = GetMouseWheelMove();
    if (wh != 0.0f) g_as_scroll -= wh * 32.0f;
  }
  if (g_as_scroll < 0.0f) g_as_scroll = 0.0f;
  if (g_as_scroll > max_sc) g_as_scroll = max_sc;

  BeginScissorModeScaled(rx + 2, ry + 2, rw_in - 10, lh - 4);
  for (int i = 0; i < an; i++) {
    int y0 = ry + 4 + i * row_h - (int)g_as_scroll;
    if (y0 + row_h < ry || y0 > ry + lh) continue;
    const AgentHostInfo *a = &agents[i];
    Rectangle row = {(float)(rx + 4), (float)y0, (float)(rw_in - 14), (float)(row_h - 4)};
    DrawRectangleRounded(row, 0.10f, 4, (i & 1) ? COLOR_SURFACE2 : COLOR_SURFACE);
    draw_led((float)(c_host + 4), (float)(y0 + 14), 3.0f, a->connected ? COLOR_GREEN : COLOR_TEXT_DIM, a->connected);
    char hlbl[72];
    snprintf(hlbl, sizeof(hlbl), "%s (%s)", a->hostname[0] ? a->hostname : "device", a->os[0] ? a->os : "os");
    ui_clip_text(c_host + 14, y0 + 8, 8, COLOR_TEXT, (c_ip - c_host) - 18, hlbl);
    ui_clip_text(c_ip, y0 + 8, 8, COLOR_ACCENT2, (c_mac - c_ip) - 8, a->ip);
    ui_clip_text(c_mac, y0 + 9, 7, COLOR_TEXT_SEC, (c_conn - c_mac) - 8,
                 a->mac[0] ? a->mac : "—");
    DrawTextMono(TextFormat("%u conn · %u port", a->active_conns, a->listen_ports),
                 c_conn, y0 + 9, 7, COLOR_TEXT_SEC);
    DrawTextMono(TextFormat("%llu", (unsigned long long)a->alerts_raised),
                 c_al, y0 + 9, 8, a->alerts_raised > 0 ? COLOR_RED : COLOR_TEXT_DIM);

    if (ui_action_btn((Rectangle){(float)(rx + rw_in - 74), (float)(y0 + 4), 60.0f, 20.0f},
                      "INSPECT", COLOR_ACCENT2, 1, 7))
      gui_dossier_focus_ip(a->ip);
  }
  EndScissorMode();
  if (max_sc > 0.0f)
    draw_custom_scrollbar((float)(rx + rw_in - 7), (float)ry, 5.0f, (float)lh, content_h, &g_as_scroll);
}

/* ===== Tab 1: ROUTER FLOWS ===== */
static void sens_draw_netflow(int px, int py, int pw, int ph) {
  FlowCollectorStats fst;
  flow_collector_get_stats(&fst);

  int lw = (pw < 1040) ? 286 : 308;
  int rw = pw - lw - 10;
  Rectangle lp = {(float)px, (float)py, (float)lw, (float)ph};
  Rectangle rp = {(float)(px + lw + 10), (float)py, (float)rw, (float)ph};
  DrawRoundedPanel(lp, COLOR_PANEL, COLOR_BORDER);
  DrawRoundedPanel(rp, COLOR_PANEL, COLOR_BORDER);

  int x = px + 12, y = py + 12, w = lw - 24;
  ui_section_header(x, y, w, "ROUTER FLOWS", COLOR_ACCENT2,
                    fst.running ? "Listening" : "Stopped",
                    fst.running ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 20;
  ui_clip_text(x, y, 7, COLOR_TEXT_DIM, w, "See phones, TVs & IoT via your router.");
  y += 18;

  DrawTextC("NETFLOW", x, y + 5, 7, COLOR_TEXT_DIM);
  sens_tb(611, (Rectangle){(float)(x + 56), (float)y, 58.0f, 22.0f}, g_fc_nf, (int)sizeof(g_fc_nf));
  DrawTextC("sFLOW", x + 124, y + 5, 7, COLOR_TEXT_DIM);
  sens_tb(612, (Rectangle){(float)(x + 166), (float)y, 58.0f, 22.0f}, g_fc_sf, (int)sizeof(g_fc_sf));
  y += 30;

  if (!fst.running) {
    int bw = ui_text_w("START", 8) + 28;
    if (ui_btn_primary((Rectangle){(float)x, (float)y, (float)bw, 24.0f},
                       "START", 1, 8)) {
      int nfp = atoi(g_fc_nf), sfp = atoi(g_fc_sf);
      if (flow_collector_start(nfp > 0 ? nfp : 2055, sfp > 0 ? sfp : 6343) == 0)
        mon_notice_set("Router flow receiver started");
      else
        mon_notice_set("Could not open UDP ports");
    }
  } else {
    int bw = ui_text_w("STOP", 8) + 28;
    if (ui_btn_danger((Rectangle){(float)x, (float)y, (float)bw, 24.0f},
                      "STOP", 1, 8)) {
      flow_collector_stop();
      mon_notice_set("Router flow receiver stopped");
    }
  }
  y += 36;

  int kw = (w - 8) / 2;
  unsigned long long tot_flows = fst.flows_v5 + fst.flows_v9 + fst.flows_ipfix + fst.flows_sflow;
  draw_stat_card((Rectangle){(float)x, (float)y, (float)kw, 56.0f},
                 "FLOWS", TextFormat("%llu", tot_flows), COLOR_ACCENT2,
                 fst.last_exporter[0] ? fst.last_exporter : "Waiting");
  draw_stat_card((Rectangle){(float)(x + kw + 8), (float)y, (float)kw, 56.0f},
                 "DEVICES", TextFormat("%d", fst.observed_hosts), COLOR_GREEN,
                 TextFormat("%llu alerts", (unsigned long long)fst.alerts_raised));

  /* RIGHT: Router Setup Guide */
  int rx = (int)rp.x + 12, ry = (int)rp.y + 12, rw_in = (int)rp.width - 24;
  ui_section_header(rx, ry, rw_in, "ROUTER SETUP", COLOR_GREEN,
                    "Select your router", COLOR_TEXT_DIM);
  ry += 22;

  static const char *rtrs[6] = {"OPNsense", "pfSense", "MikroTik", "UniFi", "OpenWrt", "Cisco"};
  int tx = rx;
  for (int i = 0; i < 6; i++) {
    int tw = ui_text_w(rtrs[i], 7) + 16;
    if (tx > rx && tx + tw > rx + rw_in) { tx = rx; ry += 24; }
    if (ui_toggle_chip((Rectangle){(float)tx, (float)ry, (float)tw, 20.0f},
                       rtrs[i], g_fc_rtr_tab == i, COLOR_ACCENT2, 1, 7))
      g_fc_rtr_tab = i;
    tx += tw + 5;
  }
  ry += 28;

  const char *lip = g_scan.local_ip[0] ? g_scan.local_ip : "<THIS_PC_IP>";
  int nfp = fst.netflow_port > 0 ? fst.netflow_port : 2055;
  char snip[512];
  if (g_fc_rtr_tab == 0) {
    snprintf(snip, sizeof(snip),
             "OPNsense -> Reporting -> NetFlow\n"
             "Interfaces: LAN, WAN\n"
             "Version: 9 (or IPFIX)\n"
             "Destination: %s:%d", lip, nfp);
  } else if (g_fc_rtr_tab == 1) {
    snprintf(snip, sizeof(snip),
             "pfSense -> Install softflowd -> Services -> softflowd\n"
             "Interface: LAN\n"
             "Host: %s   Port: %d   Version: 9", lip, nfp);
  } else if (g_fc_rtr_tab == 2) {
    snprintf(snip, sizeof(snip),
             "/ip traffic-flow set enabled=yes interfaces=all\n"
             "/ip traffic-flow target add dst-address=%s port=%d version=ipfix", lip, nfp);
  } else if (g_fc_rtr_tab == 3) {
    snprintf(snip, sizeof(snip),
             "UniFi -> Settings -> System -> Integrations -> NetFlow\n"
             "Enable: ON\n"
             "Server: %s   Port: %d   Version: 9", lip, nfp);
  } else if (g_fc_rtr_tab == 4) {
    snprintf(snip, sizeof(snip),
             "opkg update && opkg install softflowd\n"
             "uci set softflowd.@softflowd[0].enabled='1'\n"
             "uci set softflowd.@softflowd[0].host_port='%s:%d'\n"
             "uci commit softflowd && /etc/init.d/softflowd restart", lip, nfp);
  } else {
    snprintf(snip, sizeof(snip),
             "flow exporter ASHWIRE\n"
             "  destination %s\n"
             "  transport udp %d\n"
             "  export-protocol ipfix", lip, nfp);
  }

  int box_h = 128;
  Rectangle sbox = {(float)rx, (float)ry, (float)rw_in, (float)box_h};
  DrawRectangleRounded(sbox, 0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(sbox, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));
  BeginScissorModeScaled(rx + 2, ry + 2, rw_in - 4, box_h - 4);
  int sy = ry + 10;
  char tmp[512];
  snprintf(tmp, sizeof(tmp), "%s", snip);
  char *save = NULL;
  for (char *ln = strtok_r(tmp, "\n", &save); ln && sy < ry + box_h - 10; ln = strtok_r(NULL, "\n", &save)) {
    ui_clip_text(rx + 10, sy, 8, COLOR_GREEN, rw_in - 20, ln);
    sy += 19;
  }
  EndScissorMode();
  ry += box_h + 10;

  int cpw = ui_text_w("COPY SETUP", 7) + 20;
  if (ui_action_btn((Rectangle){(float)rx, (float)ry, (float)cpw, 22.0f},
                    "COPY SETUP", COLOR_GREEN, 1, 7)) {
    SetClipboardText(snip);
    mon_notice_set("Router setup copied");
  }
}

/* ===== Tab 2: REMOTE PROBES ===== */
static void sens_draw_probes(int px, int py, int pw, int ph) {
  ProbeClientState ps;
  probe_client_get_state(&ps);
  ProbeSensorInfo sensors[PROBE_MAX_SENSORS];
  int sn = probe_client_get_sensors(sensors, PROBE_MAX_SENSORS);

  int lw = (pw < 1040) ? 286 : 308;
  int rw = pw - lw - 10;
  Rectangle lp = {(float)px, (float)py, (float)lw, (float)ph};
  Rectangle rp = {(float)(px + lw + 10), (float)py, (float)rw, (float)ph};
  DrawRoundedPanel(lp, COLOR_PANEL, COLOR_BORDER);
  DrawRoundedPanel(rp, COLOR_PANEL, COLOR_BORDER);

  int x = px + 12, y = py + 12, w = lw - 24;
  ui_section_header(x, y, w, "ADD SENSOR", COLOR_GREEN,
                    TextFormat("%d online", ps.connected),
                    ps.connected > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  y += 22;

  int rw1 = ui_text_w("Remote", 7) + 18;
  int rw2 = ui_text_w("Local", 7) + 18;
  if (ui_toggle_chip((Rectangle){(float)x, (float)y, (float)rw1, 20.0f}, "Remote", g_pr_tcp, COLOR_GREEN, 1, 7)) {
    g_pr_tcp = 1;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "127.0.0.1:9443");
  }
  if (ui_toggle_chip((Rectangle){(float)(x + rw1 + 6), (float)y, (float)rw2, 20.0f}, "Local", !g_pr_tcp, COLOR_ACCENT2, 1, 7)) {
    g_pr_tcp = 0;
    snprintf(g_pr_ep, sizeof(g_pr_ep), "/run/ashwire-probe.sock");
  }
  y += 28;

  DrawTextC("NAME", x, y, 7, COLOR_TEXT_DIM); y += 12;
  sens_tb(621, (Rectangle){(float)x, (float)y, (float)w, 22.0f}, g_pr_name, (int)sizeof(g_pr_name)); y += 28;

  DrawTextC("ADDRESS", x, y, 7, COLOR_TEXT_DIM); y += 12;
  sens_tb(622, (Rectangle){(float)x, (float)y, (float)w, 22.0f}, g_pr_ep, (int)sizeof(g_pr_ep)); y += 28;

  DrawTextC("TOKEN", x, y, 7, COLOR_TEXT_DIM); y += 12;
  sens_tb(623, (Rectangle){(float)x, (float)y, (float)w, 22.0f}, g_pr_tok, (int)sizeof(g_pr_tok)); y += 28;

  if (ui_collapsible_header((Rectangle){(float)x, (float)y, (float)w, 24.0f},
                            "Advanced Security", "TLS cert pin", &g_pr_adv_open)) {
    g_sens_edit = 0;
  }
  y += 30;
  if (g_pr_adv_open) {
    DrawTextC("TLS Certificate Pin (optional SHA-256)", x, y, 7, COLOR_TEXT_DIM); y += 14;
    sens_tb(624, (Rectangle){(float)x, (float)y, (float)w, 24.0f}, g_pr_pin, (int)sizeof(g_pr_pin)); y += 32;
  }

  int cbw = ui_text_w("Connect Sensor", 8) + 26;
  if (ui_btn_primary((Rectangle){(float)x, (float)y, (float)cbw, 26.0f},
                     "Connect Sensor", sn < PROBE_MAX_SENSORS, 8)) {
    probe_client_add_sensor(g_pr_name, g_pr_tcp, g_pr_ep, g_pr_tcp, g_pr_tok, g_pr_pin);
    mon_notice_set("Sensor added");
  }

  /* RIGHT: Connected Sensors + Recent Activity */
  int rx = (int)rp.x + 12, ry = (int)rp.y + 12, rw_in = (int)rp.width - 24;
  ui_section_header(rx, ry, rw_in, "CONNECTED SENSORS", COLOR_GREEN,
                    TextFormat("%llu alerts", (unsigned long long)ps.alerts_ingested), COLOR_TEXT_DIM);
  ry += 22;

  int list_h = (ph - 58) / 2;
  if (list_h < 100) list_h = 100;
  Rectangle lr = {(float)rx, (float)ry, (float)rw_in, (float)list_h};
  DrawRectangleRounded(lr, 0.03f, 4, COLOR_SURFACE);
  DrawRectangleRoundedLinesEx(lr, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  if (sn == 0) {
    ui_clip_text(rx + 12, ry + 14, 8, COLOR_TEXT_DIM, rw_in - 24,
                 "No remote sensors connected. Add one on the left.");
  } else {
    float p_ch = (float)(sn * 30 + 8), p_max = p_ch - (float)list_h;
    if (p_max < 0.0f) p_max = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
      float mw = GetMouseWheelMove();
      if (mw != 0.0f) g_pr_scroll -= mw * 28.0f;
    }
    if (g_pr_scroll < 0.0f) g_pr_scroll = 0.0f;
    if (g_pr_scroll > p_max) g_pr_scroll = p_max;
    BeginScissorModeScaled(rx + 2, ry + 2, rw_in - 8, list_h - 4);
    int sy = ry + 6 - (int)g_pr_scroll;
    for (int i = 0; i < sn; i++) {
      Color sc = sensors[i].connected ? COLOR_GREEN : COLOR_AMBER;
      Rectangle row = {(float)(rx + 6), (float)sy, (float)(rw_in - 16), 26.0f};
      DrawRectangleRounded(row, 0.10f, 4, (i & 1) ? COLOR_SURFACE2 : COLOR_PANEL);
      draw_led((float)(rx + 16), (float)(sy + 13), 3.0f, sc, sensors[i].connected);
      char info[220];
      snprintf(info, sizeof(info), "%s  (%s)  ·  %s", sensors[i].name, sensors[i].endpoint, sensors[i].status);
      ui_clip_text(rx + 26, sy + 7, 8, COLOR_TEXT_SEC, rw_in - 98, info);
      if (ui_action_btn((Rectangle){(float)(rx + rw_in - 72), (float)(sy + 3), 58.0f, 20.0f},
                        "REMOVE", COLOR_RED, 1, 7)) {
        probe_client_remove_sensor(sensors[i].id);
        break;
      }
      sy += 30;
    }
    EndScissorMode();
  }
  ry += list_h + 12;

  ui_section_header(rx, ry, rw_in, "RECENT ACTIVITY", COLOR_ACCENT2, "", COLOR_TEXT_DIM);
  ry += 20;
  int lh = (py + ph - 12) - ry;
  if (lh < 60) lh = 60;
  Rectangle sr = {(float)rx, (float)ry, (float)rw_in, (float)lh};
  DrawRectangleRounded(sr, 0.03f, 4, COLOR_TERMINAL_BG);
  if (ps.line_count == 0) {
    DrawTextC("Waiting for sensor events...", rx + 10, ry + 10, 8, COLOR_TEXT_DIM);
  } else {
    int max_r = (lh - 10) / 16;
    int start = ps.line_count > max_r ? ps.line_count - max_r : 0;
    int ly = ry + 8;
    for (int i = start; i < ps.line_count; i++) {
      ui_clip_text(rx + 10, ly, 7, COLOR_TEXT_SEC, rw_in - 20, ps.lines[i]);
      ly += 16;
    }
  }
}

void draw_panel_sensors(int W, int H) {
  const int pad = UI_SPACE_4;
  int sub_y = GUI_HEADER_H;
  static const char *labels[3] = { "Device Agents", "Router Flows", "Remote Probes" };
  Color cols[3] = { COLOR_OK, COLOR_ACCENT2, COLOR_ACCENT };
  int hit = subtab_bar(W, 16, sub_y, labels, cols, 3, g_sens_subtab);
  if (hit >= 0) {
    g_sens_subtab = hit;
    g_sens_edit = 0;
  }

  int py = sub_y + GUI_SUBBAR_H + UI_SPACE_3;
  int ph = H - py - pad;
  int pw = W - pad * 2;
  if (ph < 180) ph = 180;

  if (g_sens_subtab == 0)      sens_draw_agents(pad, py, pw, ph);
  else if (g_sens_subtab == 1) sens_draw_netflow(pad, py, pw, ph);
  else                         sens_draw_probes(pad, py, pw, ph);
}
