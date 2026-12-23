/*
 * gui_siphon.c — SIPHON paket yakalama/analiz paneli (Wireshark 3-bolmeli)
 *
 * Ashwire arayuz modulu — Sonar/Audit tasarim dili:
 *   Sol  : Hedef IP secimi, yakalama/akis kontrolu, ARP spoof sagligi,
 *          duzenlenebilir PCAP kaydi, protokol dagilimi (FullStats) ve aktivite.
 *   Sag  : Wireshark display filtre cubugu + hizli protokol cipleri +
 *          zaman formati (Saat/Goreli/Delta) + paket listesi (mevcut delta ring,
 *          scrollbar ve auto-scroll mantigi BIREBIR korunur) +
 *          secili paket icin bolunmus PDU Katman Agaci & vurgulu Hex/ASCII dump.
 */
#include "gui_internal.h"
#include "siphon_replay.h"
#include "siphon_stats.h"
#include "tcp_stream.h"
#include "object_export.h"
#include "tls_decrypt.h"
#include "flight_rec.h"
#include <dirent.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>

/* ===== SIPHON display buffer (heap-allocated; eliminates 500 MB static .bss) ===== */
#define NM_DISPLAY_MAX  4096
#define NM_DELTA_MAX    512
#define NM_DELTA_BUDGET 1024

/* ===== Modul durumu ===== */
static float g_scroll_nm_flows   = 0;
int          g_selected_packet_num = -1;
static float g_scroll_pdu_detail = 0;
static float g_scroll_hex_dump   = 0;
static int   g_selected_layer    = -1;
static float g_scroll_nm_devices = 0;
static char  g_nm_target[MAX_IP_LEN] = {0};
static int   g_nm_prev_packet_count  = 0;
static int   g_nm_auto_scroll        = 1;
int          g_nm_flow_paused        = 0;
int          g_nm_flow_dirty         = 1;

static char  g_pkt_filter[256]      = {0};
static char  g_pkt_filter_prev[256] = {0};
static int   g_pkt_filter_active    = 0;
static int   g_nm_hide_own_arp      = 1;
static int   g_pcap_rec_fail        = 0;
static int   g_nm_time_mode         = 0; /* 0=Saat, 1=Goreli, 2=Delta */

static char  g_pcap_path[192] = "/tmp/ashwire.pcap";
static int   g_pcap_path_edit = 0;

/* BPF capture filter + SSLKEYLOGFILE + Export Objects + Filtered PCAP export state */
static char  g_bpf_input[192]  = "";
static int   g_bpf_edit        = 0;
static char  g_bpf_status[128] = "";
static int   g_bpf_err         = 0;

static char  g_keylog_input[256] = "";
static int   g_keylog_edit       = 0;
static char  g_keylog_status[128]= "";

static int   g_obj_modal_open        = 0;
static int   g_obj_modal_just_opened = 0;
static CarvedObjectList g_obj_list   = {0};
static float g_obj_scroll            = 0.0f;
static char  g_obj_dir[192]          = "/tmp/ashwire_objects";
static int   g_obj_dir_edit          = 0;
static char  g_obj_status[160]       = "";

static unsigned char *g_stream_dec_c2s = NULL;
static size_t         g_stream_dec_c2s_len = 0;
static unsigned char *g_stream_dec_s2c = NULL;
static size_t         g_stream_dec_s2c_len = 0;
static int            g_stream_has_dec = 0;
static int            g_stream_show_dec = 1;
static char           g_stream_dec_info[128] = "";
static int            g_nm_target_autoscroll = 0;

/* --- Sprint 3 GUI: PCAP Replay & Evidence Modali + Follow TCP Stream Modali --- */
static int   g_pcap_modal_open = 0;
static int   g_pcap_modal_just_opened = 0;
static char  g_pcap_open_path[256] = "";
static int   g_pcap_open_edit = 0;
static char  g_pcap_loaded_path[256] = "";
static char  g_pcap_modal_status[192] = "";
static int   g_pcap_modal_err = 0;
static volatile int g_pcap_replay_busy = 0;
static volatile int g_pcap_browse_busy = 0;
static char  g_pcap_browse_res[256] = "";
static volatile int g_pcap_browse_ready = 0;
static char  g_ev_files[48][256];
static int   g_ev_count = 0;
static float g_ev_scroll = 0;

static int           g_stream_modal_open = 0;
static int           g_stream_modal_just_opened = 0;
static int           g_stream_hex_mode = 0;
static float         g_stream_scroll = 0;
static TcpStreamPair g_stream_pair;
static int           g_stream_has_data = 0;
static char          g_stream_err[160] = "";
static char          g_stream_title[128] = "";

/* --- Faz 4: SIPHON Conversations & I/O Traffic Graph Modals --- */
static int                 g_conv_modal_open = 0;
static int                 g_conv_modal_just_opened = 0;
static int                 g_conv_sort = 0; /* 0=Bytes, 1=Pkts, 2=Duration */
static float               g_conv_scroll = 0.0f;
static SiphonConversation  g_convs[SIPHON_CONV_MAX];
static int                 g_conv_count = 0;

static int                 g_io_modal_open = 0;
static int                 g_io_modal_just_opened = 0;
static int                 g_io_unit_bytes = 0; /* 0=Packets, 1=KB */
static int                 g_io_show_tcp = 1;
static int                 g_io_show_udp = 1;
static int                 g_io_show_web = 1;
static int                 g_io_show_dns = 1;
static SiphonIoGraph       g_io_graph;

static void nm_draw_conv_modal(int W, int H);
static void nm_draw_io_modal(int W, int H);

static void nm_refresh_evidence_list(void) {
  g_ev_count = 0;
  char dir[320];
  const char *xdg = getenv("XDG_DATA_HOME");
  const char *home = getenv("HOME");
  if (xdg && xdg[0]) snprintf(dir, sizeof(dir), "%s/ashwire/evidence", xdg);
  else if (home && home[0]) snprintf(dir, sizeof(dir), "%s/.local/share/ashwire/evidence", home);
  else snprintf(dir, sizeof(dir), "/tmp/ashwire/evidence");

  DIR *d = opendir(dir);
  if (!d) return;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL && g_ev_count < 48) {
    if (ent->d_name[0] == '.') continue;
    size_t n = strlen(ent->d_name);
    if ((n > 5 && strcasecmp(ent->d_name + n - 5, ".pcap") == 0) ||
        (n > 7 && strcasecmp(ent->d_name + n - 7, ".pcapng") == 0)) {
      snprintf(g_ev_files[g_ev_count], sizeof(g_ev_files[0]), "%.180s/%.64s",
               dir, ent->d_name);
      g_ev_count++;
    }
  }
  closedir(d);
}

static void *nm_browse_thread(void *arg) {
  (void)arg;
  int pfd[2];
  if (pipe(pfd) == 0) {
    pid_t pid = fork();
    if (pid == 0) {
      close(pfd[0]);
      dup2(pfd[1], 1);
      int dn = open("/dev/null", O_WRONLY);
      if (dn >= 0) { dup2(dn, 2); if (dn > 2) close(dn); }
      close(pfd[1]);
      char *zargv[] = {
        "zenity", "--file-selection", "--title=Open PCAP / PCAPNG",
        "--file-filter=PCAP (*.pcap *.pcapng) | *.pcap *.pcapng",
        "--file-filter=All files | *", NULL
      };
      execvp("zenity", zargv);
      char *kargv[] = { "kdialog", "--getopenfilename", ".", "*.pcap *.pcapng", NULL };
      execvp("kdialog", kargv);
      _exit(127);
    }
    close(pfd[1]);
    char out[256] = {0};
    ssize_t n = read(pfd[0], out, sizeof(out) - 1);
    close(pfd[0]);
    int st = 0;
    if (pid > 0) waitpid(pid, &st, 0);
    if (n > 0) {
      while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
      if (out[0]) {
        snprintf(g_pcap_browse_res, sizeof(g_pcap_browse_res), "%s", out);
        g_pcap_browse_ready = 1;
      }
    }
  }
  g_pcap_browse_busy = 0;
  return NULL;
}

typedef struct {
  char path[512];
  int  run_ids; /* 0 = read-only SIPHON inspection, 1 = offline WARDEN IDS replay */
} NmReplayArg;

static void *nm_replay_thread(void *arg) {
  NmReplayArg *ra = (NmReplayArg *)arg;
  if (!ra || !ra->path[0]) { free(ra); g_pcap_replay_busy = 0; return NULL; }
  capture_stop_all();
  full_monitor_clear();
  if (ra->run_ids) atlas_set_offline_mode(1);
  SiphonReplayStats st;
  int rc = siphon_replay_file_ex(ra->path, 0, 1, ra->run_ids, &st);
  if (ra->run_ids) atlas_set_offline_mode(0);
  if (rc == 0) {
    snprintf(g_pcap_loaded_path, sizeof(g_pcap_loaded_path), "%s", ra->path);
    snprintf(g_nm_target, sizeof(g_nm_target), "*");
    g_nm_flow_dirty = 1;
    g_scroll_nm_flows = 0;
    g_selected_packet_num = -1;
    g_pcap_modal_err = 0;
    if (ra->run_ids) {
      snprintf(g_pcap_modal_status, sizeof(g_pcap_modal_status),
               "Replayed %llu pkts through WARDEN · %llu alerts · %d hosts",
               (unsigned long long)st.packets, (unsigned long long)st.alerts, st.hosts);
    } else {
      snprintf(g_pcap_modal_status, sizeof(g_pcap_modal_status),
               "Opened %llu packets in SIPHON (read-only)",
               (unsigned long long)st.packets);
    }
    mon_notice_set(g_pcap_modal_status);
  } else {
    g_pcap_modal_err = 1;
    snprintf(g_pcap_modal_status, sizeof(g_pcap_modal_status),
             "Failed: %s", st.err[0] ? st.err : "cannot open PCAP");
  }
  free(ra);
  g_pcap_replay_busy = 0;
  return NULL;
}

static void nm_start_replay_ex(const char *path, int run_ids) {
  if (!path || !path[0] || g_pcap_replay_busy) return;
  NmReplayArg *ra = (NmReplayArg *)calloc(1, sizeof(NmReplayArg));
  if (!ra) return;
  snprintf(ra->path, sizeof(ra->path), "%s", path);
  ra->run_ids = run_ids ? 1 : 0;
  g_pcap_replay_busy = 1;
  g_pcap_modal_err = 0;
  snprintf(g_pcap_modal_status, sizeof(g_pcap_modal_status),
           run_ids ? "Replaying PCAP through WARDEN..." : "Opening PCAP in SIPHON...");
  platform_thread_t t;
  if (platform_thread_create(&t, nm_replay_thread, ra) == 0) {
    platform_thread_detach(t);
  } else {
    free(ra);
    g_pcap_replay_busy = 0;
  }
}

void gui_siphon_open_pcap(const char *path) {
  g_active_tab = TAB_SIPHON;
  nm_refresh_evidence_list();
  if (path && path[0]) {
    snprintf(g_pcap_open_path, sizeof(g_pcap_open_path), "%s", path);
    /* Read-only inspection by default so viewing an old evidence PCAP never
     * triggers duplicate live WARDEN alerts while monitoring is IDLE. */
    nm_start_replay_ex(path, 0);
  } else {
    g_pcap_modal_open = 1;
    g_pcap_modal_just_opened = 1;
  }
}

static void nm_open_tcp_stream(const PacketRecord *sel_p);
static void nm_draw_pcap_modal(int W, int H);
static void nm_draw_stream_modal(int W, int H);
static void nm_draw_objects_modal(int W, int H);

int gui_siphon_modal_open(void) {
  return (g_pcap_modal_open || g_stream_modal_open || g_obj_modal_open ||
          g_conv_modal_open || g_io_modal_open);
}

int gui_siphon_text_editing(void) {
  return (g_pkt_filter_active || g_pcap_path_edit || g_bpf_edit ||
          g_keylog_edit || g_pcap_open_edit || g_obj_dir_edit);
}

static PacketRecord *nm_all_packets = NULL;
static PacketRecord *nm_dev_packets = NULL;
static PacketRecord *nm_delta_buf   = NULL;
static int          nm_dpc            = 0;
static int          nm_dstart         = 0;
static int          nm_cursor         = 0;
static unsigned     nm_fm_gen         = 0;
static double       g_nm_last_refresh = 0.0;

static int nm_bufs_ensure(void) {
  if (!nm_all_packets)
    nm_all_packets = (PacketRecord *)calloc(NM_DISPLAY_MAX, sizeof(PacketRecord));
  if (!nm_dev_packets)
    nm_dev_packets = (PacketRecord *)calloc(NM_DISPLAY_MAX, sizeof(PacketRecord));
  if (!nm_delta_buf)
    nm_delta_buf   = (PacketRecord *)calloc(NM_DELTA_MAX, sizeof(PacketRecord));
  return (nm_all_packets && nm_dev_packets && nm_delta_buf) ? 0 : -1;
}

static FullStats    g_nm_stats;
static double       g_nm_stats_ts = -10.0;

static PacketRecord *nm_disp_get(int i) {
  return &nm_dev_packets[(nm_dstart + i) % NM_DISPLAY_MAX];
}

static void nm_disp_append(const PacketRecord *p) {
  if (!nm_dev_packets) return;
  int w = (nm_dstart + nm_dpc) % NM_DISPLAY_MAX;
  nm_dev_packets[w] = *p;
  if (nm_dpc < NM_DISPLAY_MAX)
    nm_dpc++;
  else
    nm_dstart = (nm_dstart + 1) % NM_DISPLAY_MAX;
}

static void nm_try_decrypt_stream(void) {
  free(g_stream_dec_c2s); g_stream_dec_c2s = NULL; g_stream_dec_c2s_len = 0;
  free(g_stream_dec_s2c); g_stream_dec_s2c = NULL; g_stream_dec_s2c_len = 0;
  g_stream_has_dec = 0;
  g_stream_dec_info[0] = '\0';
  if (!g_stream_has_data || tls_keylog_count() <= 0) return;
  if (tls_decrypt_tcp_stream(g_stream_pair.c2s, g_stream_pair.c2s_len,
                             g_stream_pair.s2c, g_stream_pair.s2c_len,
                             &g_stream_dec_c2s, &g_stream_dec_c2s_len,
                             &g_stream_dec_s2c, &g_stream_dec_s2c_len,
                             g_stream_dec_info, sizeof(g_stream_dec_info)) == 0) {
    g_stream_has_dec = 1;
    g_stream_show_dec = 1;
  }
}

static void nm_open_tcp_stream(const PacketRecord *sel_p) {
  if (!sel_p || !sel_p->src_ip[0] || !sel_p->dst_ip[0] ||
      !sel_p->src_port[0] || !sel_p->dst_port[0])
    return;
  tcp_stream_free(&g_stream_pair);
  memset(&g_stream_pair, 0, sizeof(g_stream_pair));
  g_stream_has_data = 0;
  g_stream_err[0] = '\0';
  g_stream_scroll = 0;
  g_stream_modal_open = 1;
  g_stream_modal_just_opened = 1;

  int pa = atoi(sel_p->src_port);
  int pb = atoi(sel_p->dst_port);
  snprintf(g_stream_title, sizeof(g_stream_title),
           "TCP STREAM · %s:%d <-> %s:%d", sel_p->src_ip, pa, sel_p->dst_ip, pb);

  const char *src_pcap = g_pcap_loaded_path[0] ? g_pcap_loaded_path : NULL;
  if (src_pcap && access(src_pcap, R_OK) == 0) {
    int rc = tcp_stream_follow_pcap(src_pcap, sel_p->src_ip, pa,
                                    sel_p->dst_ip, pb, 512u * 1024u,
                                    &g_stream_pair, g_stream_err, sizeof(g_stream_err));
    if (rc == 0) {
      g_stream_has_data = 1;
      nm_try_decrypt_stream();
      return;
    }
  }

  snprintf(g_stream_pair.client_ip, sizeof(g_stream_pair.client_ip), "%s", sel_p->src_ip);
  snprintf(g_stream_pair.server_ip, sizeof(g_stream_pair.server_ip), "%s", sel_p->dst_ip);
  g_stream_pair.client_port = pa;
  g_stream_pair.server_port = pb;
  size_t cap_c = 65536, cap_s = 65536;
  g_stream_pair.c2s = (unsigned char *)malloc(cap_c);
  g_stream_pair.s2c = (unsigned char *)malloc(cap_s);
  if (!g_stream_pair.c2s || !g_stream_pair.s2c) {
    tcp_stream_free(&g_stream_pair);
    snprintf(g_stream_err, sizeof(g_stream_err), "Out of memory");
    return;
  }
  for (int i = 0; i < nm_dpc; i++) {
    const PacketRecord *p = nm_disp_get(i);
    int fwd = (strcmp(p->src_ip, sel_p->src_ip) == 0 && strcmp(p->dst_ip, sel_p->dst_ip) == 0 &&
               atoi(p->src_port) == pa && atoi(p->dst_port) == pb);
    int rev = (strcmp(p->src_ip, sel_p->dst_ip) == 0 && strcmp(p->dst_ip, sel_p->src_ip) == 0 &&
               atoi(p->src_port) == pb && atoi(p->dst_port) == pa);
    if (!fwd && !rev) continue;
    int off = -1, len = 0;
    for (int li = 0; li < p->layer_count; li++) {
      if (p->layers[li].type == LAYER_TCP) {
        int end = p->layers[li].offset + p->layers[li].length;
        if (end >= 0 && end < p->raw_len) {
          off = end;
          len = p->raw_len - end;
        }
        break;
      }
    }
    if (off < 0 || len <= 0) continue;
    if (fwd) {
      g_stream_pair.c2s_pkts++;
      g_stream_pair.c2s_bytes_seen += (uint64_t)len;
      size_t take = (g_stream_pair.c2s_len + (size_t)len <= cap_c) ? (size_t)len : (cap_c - g_stream_pair.c2s_len);
      if (take > 0) { memcpy(g_stream_pair.c2s + g_stream_pair.c2s_len, p->raw_data + off, take); g_stream_pair.c2s_len += take; }
    } else {
      g_stream_pair.s2c_pkts++;
      g_stream_pair.s2c_bytes_seen += (uint64_t)len;
      size_t take = (g_stream_pair.s2c_len + (size_t)len <= cap_s) ? (size_t)len : (cap_s - g_stream_pair.s2c_len);
      if (take > 0) { memcpy(g_stream_pair.s2c + g_stream_pair.s2c_len, p->raw_data + off, take); g_stream_pair.s2c_len += take; }
    }
  }
  if (g_stream_pair.c2s_len == 0 && g_stream_pair.s2c_len == 0) {
    snprintf(g_stream_err, sizeof(g_stream_err),
             "No TCP payload bytes in this flow (only handshake/ACKs). Open a PCAP for full seq reassembly.");
  } else {
    g_stream_has_data = 1;
    nm_try_decrypt_stream();
  }
}

static int nm_filter_match(const PacketRecord *p, const char *own_mac,
                           int have_own_mac) {
  if (strcmp(g_nm_target, "*") == 0)
    return filter_engine_packet_matches(p, g_pkt_filter);
  if (g_nm_hide_own_arp && have_own_mac &&
      strcmp(p->src_mac, own_mac) == 0)
    return 0;
  if (strcmp(p->src_ip, g_nm_target) == 0 ||
      strcmp(p->dst_ip, g_nm_target) == 0 ||
      strcmp(p->src_mac, g_nm_target) == 0 ||
      strcmp(p->dst_mac, g_nm_target) == 0)
    return filter_engine_packet_matches(p, g_pkt_filter);
  return 0;
}

static void nm_set_filter(const char *expr) {
  snprintf(g_pkt_filter, sizeof(g_pkt_filter), "%s", expr ? expr : "");
  snprintf(g_pkt_filter_prev, sizeof(g_pkt_filter_prev), "%s", g_pkt_filter);
  g_pkt_filter_active = 0;
  g_scroll_nm_flows = 0;
  g_nm_auto_scroll = 1;
  g_nm_prev_packet_count = 0;
  g_nm_flow_dirty = 1;
}

void gui_siphon_filter_ip(const char *ip) {
  if (!ip || !ip[0]) return;
  char expr[96];
  snprintf(expr, sizeof(expr), "ip.addr == %s", ip);
  nm_set_filter(expr);
  g_active_tab = TAB_SIPHON;
}

void gui_siphon_set_filter(const char *expr) {
  if (!expr) return;
  nm_set_filter(expr);
  g_active_tab = TAB_SIPHON;
}

void gui_siphon_select_target(const char *ip) {
  if (!ip || !ip[0]) return;
  strncpy(g_nm_target, ip, MAX_IP_LEN - 1);
  g_nm_target[MAX_IP_LEN - 1] = '\0';
  g_nm_target_autoscroll = 1;
  g_nm_flow_dirty = 1;
}

static int nm_switch(int label_x, Rectangle r, int on, const char *label) {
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

static Color nm_layer_color(const PduLayer *l) {
  if (!l) return COLOR_TEXT_SEC;
  switch (l->type) {
    case LAYER_ETHERNET: return COLOR_YELLOW;
    case LAYER_ARP:      return COLOR_YELLOW;
    case LAYER_IPV4:
    case LAYER_IPV6:     return COLOR_ACCENT;
    case LAYER_TCP:      return COLOR_SOFT_ORANGE;
    case LAYER_UDP:      return COLOR_ACCENT2;
    case LAYER_ICMP:     return COLOR_RED;
    case LAYER_DNS:
    case LAYER_HTTP:
    case LAYER_TLS:
    case LAYER_DHCP:
    case LAYER_MDNS:     return COLOR_GREEN;
    case LAYER_SMB2:
    case LAYER_KERBEROS: return COLOR_ORANGE;
    case LAYER_MQTT:
    case LAYER_MODBUS:   return COLOR_YELLOW;
    default:             return COLOR_TEXT_SEC;
  }
}

static const char *nm_domain_kind_lbl(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return "DNS";
    case DOMAIN_KIND_SNI:  return "SNI";
    case DOMAIN_KIND_HTTP: return "HOST";
    case DOMAIN_KIND_QUIC: return "QUIC";
    default:               return "DOM";
  }
}

/* ========== Alt Inspector: PDU Katman Agaci + Vurgulu Hex/ASCII ========== */
static void nm_draw_inspector(int x, int y, int w, int h,
                              const PacketRecord *sel_p) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 105));

  int cx = x + 10;
  char buf[256];

  /* Sag ust: X kapat + Akisi Takip Et (Follow Stream) */
  Rectangle xbtn = {(float)(x + w - 28), (float)(y + 6), 18.0f, 18.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8)) {
    g_selected_packet_num = -1;
    g_selected_layer = -1;
    g_scroll_pdu_detail = 0;
    g_scroll_hex_dump = 0;
    return;
  }

  int can_follow = (sel_p->src_ip[0] && sel_p->dst_ip[0] &&
                    sel_p->src_port[0] && sel_p->dst_port[0]);
  int is_udp_pkt = 0;
  for (int li = 0; li < sel_p->layer_count; li++)
    if (sel_p->layers[li].type == LAYER_UDP) is_udp_pkt = 1;

  int fw = ui_text_w("FILTER FLOW", 7) + 14;
  Rectangle fbtn = {xbtn.x - 6.0f - (float)fw, (float)(y + 6), (float)fw, 18.0f};
  if (ui_action_btn(fbtn, "FILTER FLOW", COLOR_ACCENT2, can_follow, 7)) {
    char expr[256];
    snprintf(expr, sizeof(expr),
             "ip.addr == %s and ip.addr == %s and %s.port == %s and %s.port == %s",
             sel_p->src_ip, sel_p->dst_ip,
             is_udp_pkt ? "udp" : "tcp", sel_p->src_port,
             is_udp_pkt ? "udp" : "tcp", sel_p->dst_port);
    nm_set_filter(expr);
  }

  int lim = (int)fbtn.x - 8;
  if (can_follow && !is_udp_pkt) {
    int sw = ui_text_w("TCP STREAM", 7) + 14;
    Rectangle sbtn = {fbtn.x - 6.0f - (float)sw, (float)(y + 6), (float)sw, 18.0f};
    if (ui_action_btn(sbtn, "TCP STREAM", COLOR_GREEN, 1, 7)) {
      nm_open_tcp_stream(sel_p);
    }
    lim = (int)sbtn.x - 8;
  }

  /* Sol ust: Paket basligi + protokol + VLAN + boyut + Domain/SNI rozeti */
  snprintf(buf, sizeof(buf), "PACKET #%d", sel_p->packet_number);
  DrawTextC(buf, cx, y + 9, 9, COLOR_TEXT);
  int bx = cx + ui_text_w(buf, 9) + 8;

  if (bx + ui_text_w(sel_p->protocol, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, sel_p->protocol, 7,
                        proto_color(sel_p->protocol)) + 5;

  if (sel_p->vlan_count > 0) {
    char vbuf[24];
    snprintf(vbuf, sizeof(vbuf), "VLAN %u", (unsigned)sel_p->vlan_id[0]);
    if (bx + ui_text_w(vbuf, 7) + 12 <= lim)
      bx += ui_pill_badge(bx, y + 7, vbuf, 7, COLOR_ACCENT2) + 5;
  }

  snprintf(buf, sizeof(buf), "%d B", sel_p->length);
  if (bx + ui_text_w(buf, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, buf, 7, COLOR_TEXT_SEC) + 5;

  if (sel_p->flags[0]) {
    if (bx + ui_text_w(sel_p->flags, 7) + 12 <= lim)
      bx += ui_pill_badge(bx, y + 7, sel_p->flags, 7, COLOR_ACCENT2) + 5;
  }

  /* Yapısal domain/SNI rozeti (tikla: domain filtresi uygula) */
  if (sel_p->app_domain[0] && lim - bx > 70) {
    char dbuf[192];
    snprintf(dbuf, sizeof(dbuf), "%s: %s", nm_domain_kind_lbl(sel_p->domain_kind),
             sel_p->app_domain);
    int dw = ui_text_w(dbuf, 7) + 14;
    if (bx + dw > lim) dw = lim - bx;
    Rectangle dr = {(float)bx, (float)(y + 6), (float)dw, 18.0f};
    if (ui_action_btn(dr, dbuf, COLOR_SOFT_ORANGE, 1, 7)) {
      char dexpr[220];
      snprintf(dexpr, sizeof(dexpr), "domain == %s", sel_p->app_domain);
      nm_set_filter(dexpr);
    }
  }

  DrawRectangle(x + 6, y + 29, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Bolunmus govde: Sol = PDU Katman Agaci, Sag = Hex/ASCII Dump */
  int body_y = y + 34;
  int body_h = h - 42;
  if (body_h < 40) return;

  int split_gap = 8;
  int left_w = (w - 20 - split_gap) * 48 / 100;
  if (left_w < 200) left_w = (w - 20 - split_gap) / 2;
  int right_x = cx + left_w + split_gap;
  int right_w = (x + w - 10) - right_x;

  /* Secili katmanin Hex/ASCII byte araligi */
  int hl_start = -1, hl_end = -1;
  Color hl_col = COLOR_ACCENT2;
  const char *hl_name = NULL;
  if (g_selected_layer >= 0 && g_selected_layer < sel_p->layer_count) {
    const PduLayer *sl = &sel_p->layers[g_selected_layer];
    if (sl->length > 0 && sl->offset >= 0) {
      hl_start = sl->offset;
      hl_end   = sl->offset + sl->length;
      hl_col   = nm_layer_color(sl);
      hl_name  = sl->name;
    }
  }

  /* ---- Sol: PDU Katman Agaci ---- */
  {
    Rectangle pa = {(float)cx, (float)body_y, (float)left_w, (float)body_h};
    DrawRectangleRounded(pa, ui_roundness(pa, 4.0f), 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(pa, ui_roundness(pa, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 80));

    /* Toplam icerik yuksekligi */
    int content_h = 6;
    for (int i = 0; i < sel_p->layer_count; i++) {
      content_h += 25;
      if (g_selected_layer == i) {
        int lines = 1;
        for (int k = 0; sel_p->layers[i].fields[k]; k++)
          if (sel_p->layers[i].fields[k] == '\n') lines++;
        content_h += lines * 15 + 10;
      }
    }
    float max_sc = (float)content_h - (float)body_h;
    if (max_sc < 0) max_sc = 0;
    if (g_scroll_pdu_detail > max_sc) g_scroll_pdu_detail = max_sc;
    if (g_scroll_pdu_detail < 0) g_scroll_pdu_detail = 0;

    if (CheckCollisionPointRec(GetMousePosition(), pa) && max_sc > 0) {
      g_scroll_pdu_detail -= GetMouseWheelMove() * 24.0f;
      if (g_scroll_pdu_detail < 0) g_scroll_pdu_detail = 0;
      if (g_scroll_pdu_detail > max_sc) g_scroll_pdu_detail = max_sc;
    }

    int sc_w = max_sc > 0 ? (left_w - 8) : (left_w - 2);
    BeginScissorModeScaled(cx + 1, body_y + 1, sc_w, body_h - 2);
    int cy2 = body_y + 4 - (int)g_scroll_pdu_detail;
    int row_w = left_w - (max_sc > 0 ? 14 : 8);

    for (int i = 0; i < sel_p->layer_count; i++) {
      const PduLayer *l = &sel_p->layers[i];
      Color lc = nm_layer_color(l);
      int open = (g_selected_layer == i);

      Rectangle lr = {(float)(cx + 4), (float)cy2, (float)row_w, 22.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), lr);
      float lrn = ui_roundness(lr, 4.0f);
      DrawRectangleRounded(lr, lrn, 4,
                           open ? ui_alpha(lc, 24)
                                : (hov ? (Color){255, 255, 255, 9}
                                       : COLOR_SURFACE));
      if (open) {
        DrawRectangle((int)lr.x, (int)lr.y + 3, 2, (int)lr.height - 6, lc);
      }

      /* [+]/[-] dugmesi — cercevesiz yumusak ton */
      Rectangle tb = {lr.x + 5, lr.y + 3, 15, 16};
      ui_textsel_register_btn(tb);
      DrawRectangleRounded(tb, ui_roundness(tb, 3.0f), 3, ui_alpha(lc, 30));
      ui_textsel_push_suppress();
      DrawTextC(open ? "-" : "+", (int)tb.x + 4, (int)tb.y + 3, 9, lc);
      ui_textsel_pop_suppress();

      /* Sagda byte araligi etiketi */
      char obuf[32];
      int obw = 0;
      if (l->length > 0) {
        snprintf(obuf, sizeof(obuf), "%dB", l->length);
        obw = ui_text_w(obuf, 7) + 8;
        DrawTextC(obuf, (int)(lr.x + lr.width) - obw + 2, (int)lr.y + 6, 7,
                  COLOR_TEXT_DIM);
      }

      char lhead[320];
      snprintf(lhead, sizeof(lhead), "%s: %s", l->name, l->summary);
      int max_lh = row_w - 28 - obw;
      ui_clip_text((int)lr.x + 24, (int)lr.y + 6, 8, open ? COLOR_TEXT : lc,
                   max_lh, lhead);

      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_selected_layer = open ? -1 : i;
      }
      cy2 += 25;

      if (open) {
        int lines = 1;
        for (int k = 0; l->fields[k]; k++)
          if (l->fields[k] == '\n') lines++;
        int fbox_h = lines * 15 + 6;
        Rectangle fb = {(float)(cx + 10), (float)cy2, (float)(row_w - 8),
                        (float)fbox_h};
        DrawRectangleRounded(fb, 0.06f, 4, (Color){14, 14, 16, 255});
        DrawRectangle((int)fb.x, (int)fb.y + 3, 2, fbox_h - 6, ui_alpha(lc, 160));

        int fy = cy2 + 3;
        char tmpf[1024];
        strncpy(tmpf, l->fields, sizeof(tmpf) - 1);
        tmpf[sizeof(tmpf) - 1] = '\0';
        char *line = strtok(tmpf, "\n");
        while (line != NULL) {
          ui_clip_text((int)fb.x + 8, fy, 8, COLOR_TEXT_SEC, (int)fb.width - 12,
                       line);
          fy += 15;
          line = strtok(NULL, "\n");
        }
        cy2 += fbox_h + 4;
      }
    }
    EndScissorMode();

    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + left_w - 6), (float)(body_y + 2), 5.0f,
                            (float)(body_h - 4), (float)content_h,
                            &g_scroll_pdu_detail);
  }

  /* ---- Sag: Hex & ASCII Dump (Katman Byte Vurgulu) ---- */
  {
    Rectangle ha = {(float)right_x, (float)body_y, (float)right_w, (float)body_h};
    DrawRectangleRounded(ha, ui_roundness(ha, 4.0f), 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(ha, ui_roundness(ha, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 80));

    /* Ust bilgi seridi */
    int htop_h = 18;
    DrawTextC("HEX / ASCII", right_x + 8, body_y + 5, 7, COLOR_ACCENT2);
    if (hl_name) {
      snprintf(buf, sizeof(buf), "%s  [0x%04X..0x%04X] · %d B", hl_name,
               (unsigned)hl_start, (unsigned)(hl_end - 1), hl_end - hl_start);
      int hx = right_x + 8 + ui_text_w("HEX / ASCII", 7) + 10;
      ui_clip_text(hx, body_y + 5, 7, hl_col, (right_x + right_w - 8) - hx, buf);
    } else {
      snprintf(buf, sizeof(buf), "0x0000-0x%04X · click a layer to highlight bytes",
               sel_p->raw_len > 0 ? (unsigned)(sel_p->raw_len - 1) : 0u);
      int hx = right_x + 8 + ui_text_w("HEX / ASCII", 7) + 10;
      ui_clip_text(hx, body_y + 5, 7, COLOR_TEXT_DIM,
                   (right_x + right_w - 8) - hx, buf);
    }
    DrawRectangle(right_x + 4, body_y + htop_h, right_w - 8, 1,
                  ui_alpha(COLOR_BORDER, 70));

    int hview_y = body_y + htop_h + 2;
    int hview_h = body_h - htop_h - 4;
    int nrows = (sel_p->raw_len + 15) / 16;
    int hrow_h = 15;
    float hcontent = (float)(nrows * hrow_h + 6);
    float hmax = hcontent - (float)hview_h;
    if (hmax < 0) hmax = 0;
    if (g_scroll_hex_dump > hmax) g_scroll_hex_dump = hmax;
    if (g_scroll_hex_dump < 0) g_scroll_hex_dump = 0;

    if (CheckCollisionPointRec(GetMousePosition(), ha) && hmax > 0) {
      g_scroll_hex_dump -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_hex_dump < 0) g_scroll_hex_dump = 0;
      if (g_scroll_hex_dump > hmax) g_scroll_hex_dump = hmax;
    }

    /* Sabit hizali sutun koordinatlari (sag kenarda ASCII tasmamasi icin kontrollu) */
    int avail_w = right_w - (hmax > 0 ? 18 : 12);
    int show_ascii = (avail_w >= 400);
    int cell_w = (avail_w >= 460) ? 16 : 14;
    int off_x  = right_x + 8;
    int hex_x  = off_x + 36;
    int asc_x  = hex_x + 16 * cell_w + 12;

    BeginScissorModeScaled(right_x + 2, hview_y,
                           hmax > 0 ? (right_w - 9) : (right_w - 4), hview_h);
    for (int r = 0; r < sel_p->raw_len; r += 16) {
      int ry = hview_y + 3 + (r / 16) * hrow_h - (int)g_scroll_hex_dump;
      if (ry + hrow_h < hview_y || ry > hview_y + hview_h) continue;

      char offb[12];
      snprintf(offb, sizeof(offb), "%04X", (unsigned)r & 0xFFFFu);
      DrawTextMono(offb, off_x, ry + 2, 8, COLOR_TEXT_DIM);

      for (int c2 = 0; c2 < 16 && r + c2 < sel_p->raw_len; c2++) {
        int bi = r + c2;
        int bx = hex_x + c2 * cell_w + (c2 >= 8 ? 6 : 0);
        int in_hl = (hl_start >= 0 && bi >= hl_start && bi < hl_end);

        if (in_hl) {
          DrawRectangle(bx - 1, ry + 1, cell_w, hrow_h - 1, ui_alpha(hl_col, 44));
        }
        char hb[4];
        snprintf(hb, sizeof(hb), "%02X", sel_p->raw_data[bi]);
        DrawTextMono(hb, bx, ry + 2, 8, in_hl ? hl_col : COLOR_TEXT_SEC);

        if (show_ascii) {
          int ax = asc_x + c2 * 7;
          if (in_hl) {
            DrawRectangle(ax, ry + 1, 7, hrow_h - 1, ui_alpha(hl_col, 44));
          }
          unsigned char ch = sel_p->raw_data[bi];
          char ab[2] = { (char)((ch >= 32 && ch <= 126) ? ch : '.'), '\0' };
          DrawTextMono(ab, ax, ry + 2, 8,
                       in_hl ? hl_col : ((ch >= 32 && ch <= 126) ? COLOR_TEXT : COLOR_TEXT_DIM));
        }
      }
    }
    EndScissorMode();

    if (hmax > 0)
      draw_custom_scrollbar((float)(right_x + right_w - 6), (float)hview_y,
                            5.0f, (float)hview_h, hcontent, &g_scroll_hex_dump);
  }
}

/* ========== Ana SIPHON Paneli ========== */
void draw_panel_siphon(int W, int H) {
  if (nm_bufs_ensure() != 0) return;
  int py      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int panel_h = H - py - pad;
  if (panel_h < 220) panel_h = 220;
  int modal_open = (g_pcap_modal_open || g_stream_modal_open || g_obj_modal_open);
  if (modal_open) ui_set_input_locked(1);
  char buf[256];

  /* Protokol istatistiklerini 0.5 sn'de bir tazele */
  if (GetTime() - g_nm_stats_ts >= 0.5) {
    g_nm_stats_ts = GetTime();
    full_monitor_get_stats(&g_nm_stats);
  }

  int ctrl_w   = (W < 1020) ? 284 : 316;
  int rx       = pad + ctrl_w + gap;
  int result_w = W - rx - pad;
  if (result_w < 320) result_w = 320;

  int capture_for_this =
      (g_capture_all ||
       (g_capture_active_ip[0] && g_nm_target[0] &&
        strcmp(g_capture_active_ip, g_nm_target) == 0));
  int show_packets = (g_capture_all || g_nm_target[0]);

  /* ===== Paket akis senkronizasyonu (DELTA + TAM YENILEME — BIREBIR KORUNUR) ===== */
  char own_mac_buf[MAX_MAC_LEN] = "";
  int have_own_mac =
      (full_monitor_own_mac(own_mac_buf, sizeof(own_mac_buf)) == 0);
  int c0 = full_monitor_packet_count();

  int nm_do_full = 0;
  if (show_packets && g_nm_target[0]) {
    unsigned gencur = full_monitor_generation();
    if (gencur != nm_fm_gen) {
      g_nm_flow_dirty = 1;
      nm_fm_gen = gencur;
    }
    int mode = full_monitor_get_mode();
    double nowt = GetTime();
    if (mode == 2 && !g_nm_flow_dirty && !g_nm_flow_paused) {
      int budget = NM_DELTA_BUDGET;
      while (budget > 0) {
        int want = (budget < NM_DELTA_MAX) ? budget : NM_DELTA_MAX;
        int got = full_monitor_get_new_packets(&nm_cursor, nm_delta_buf, want);
        if (got <= 0) break;
        for (int i = 0; i < got; i++) {
          if (nm_filter_match(&nm_delta_buf[i], own_mac_buf, have_own_mac))
            nm_disp_append(&nm_delta_buf[i]);
        }
        budget -= got;
      }
      g_nm_last_refresh = nowt;
    } else if ((mode != 0 || g_nm_flow_dirty) &&
               (!g_nm_flow_paused || g_nm_flow_dirty)) {
      if (g_nm_flow_dirty ||
          (!g_nm_flow_paused && (nowt - g_nm_last_refresh) >= 0.1)) {
        nm_do_full = 1;
        g_nm_last_refresh = nowt;
      }
    }
  } else {
    nm_dpc = 0;
    nm_dstart = 0;
    nm_cursor = 0;
    g_nm_flow_dirty = 1;
  }
  if (nm_do_full) {
    g_nm_flow_dirty = 0;
    nm_dpc = 0;
    nm_dstart = 0;
    int c = full_monitor_get_packets(nm_all_packets, NM_DISPLAY_MAX, 0);
    for (int i = 0; i < c; i++) {
      if (nm_filter_match(&nm_all_packets[i], own_mac_buf, have_own_mac))
        nm_disp_append(&nm_all_packets[i]);
    }
    nm_cursor = (c > 0) ? nm_all_packets[c - 1].packet_number : 0;
  }

  /* ==================== SOL PANEL: KONTROLLER ==================== */
  {
    int lx = pad + 12;
    int lw = ctrl_w - 24;
    int cy = py + 10;

    DrawRoundedPanel((Rectangle){(float)pad, (float)py, (float)ctrl_w,
                                 (float)panel_h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

    /* Baslik + Yakalama Modu */
    DrawTextC("SIPHON", lx, cy, 12, COLOR_TEXT);
    {
      int mode = full_monitor_get_mode();
      const char *mstr = (mode == 2) ? "PCAP" : (mode == 1) ? "PROCFS" : "OFF";
      Color mc = (mode == 2) ? COLOR_GREEN
                             : (mode == 1 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
      int mw = ui_text_w(mstr, 7);
      int mx = pad + ctrl_w - 12 - mw;
      draw_led((float)(mx - 8), (float)(cy + 7), 2.8f, mc, mode != 0);
      DrawTextC(mstr, mx, cy + 3, 7, mc);
    }
    cy += 22;

    /* --- 1. Hedef IP secimi --- */
    {
      char hhint[64];
      if (g_nm_target[0])
        snprintf(hhint, sizeof(hhint), "%s", g_nm_target);
      else
        snprintf(hhint, sizeof(hhint), "%d watched", g_mon_count);
      ui_section_header(lx, cy, lw, "TARGET HOST", COLOR_ACCENT, hhint,
                        g_nm_target[0] ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    }
    cy += 15;

    int ip_list_h = 112;
    Rectangle ip_area = {(float)lx, (float)cy, (float)lw, (float)ip_list_h};
    DrawRectangleRounded(ip_area, ui_roundness(ip_area, 4.0f), 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(ip_area, ui_roundness(ip_area, 4.0f), 4, 1.0f,
                                ui_alpha(COLOR_BORDER, 85));

    int item_h = 22;
    float ip_content = (float)(g_mon_count * item_h + 4);
    float ip_max_scroll = ip_content - (float)ip_list_h;
    if (ip_max_scroll < 0) ip_max_scroll = 0;
    if (g_nm_target_autoscroll && g_nm_target[0]) {
      for (int i = 0; i < g_mon_count; i++) {
        if (strcmp(g_nm_target, g_mon_ips[i]) == 0) {
          float target_y = (float)(i * item_h);
          if (target_y < g_scroll_nm_devices || target_y + item_h > g_scroll_nm_devices + ip_list_h)
            g_scroll_nm_devices = target_y - (float)(ip_list_h - item_h);
          break;
        }
      }
      g_nm_target_autoscroll = 0;
    }
    if (g_scroll_nm_devices > ip_max_scroll) g_scroll_nm_devices = ip_max_scroll;
    if (g_scroll_nm_devices < 0) g_scroll_nm_devices = 0;
    if (CheckCollisionPointRec(GetMousePosition(), ip_area) && ip_max_scroll > 0) {
      g_scroll_nm_devices -= GetMouseWheelMove() * 22.0f;
      if (g_scroll_nm_devices < 0) g_scroll_nm_devices = 0;
      if (g_scroll_nm_devices > ip_max_scroll) g_scroll_nm_devices = ip_max_scroll;
    }

    BeginScissorModeScaled(lx + 1, cy + 1,
                           ip_max_scroll > 0 ? (lw - 8) : (lw - 2),
                           ip_list_h - 2);
    if (g_mon_count == 0) {
      ui_clip_text(lx + 8, cy + 10, 8, COLOR_TEXT_DIM, lw - 16,
                   "Watchlist empty — add hosts in Dashboard.");
    }
    for (int i = 0; i < g_mon_count; i++) {
      int iy = cy + 2 + i * item_h - (int)g_scroll_nm_devices;
      if (iy + item_h < cy || iy > cy + ip_list_h) continue;
      int rw_row = lw - (ip_max_scroll > 0 ? 12 : 6);
      Rectangle db = {(float)(lx + 3), (float)iy, (float)rw_row,
                      (float)(item_h - 2)};
      int sel = (strcmp(g_nm_target, g_mon_ips[i]) == 0);
      int hov = CheckCollisionPointRec(GetMousePosition(), db);
      if (sel) {
        DrawRectangleRounded(db, ui_roundness(db, 3.0f), 4, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangle((int)db.x + 1, (int)db.y + 3, 2, (int)db.height - 6,
                      COLOR_ACCENT);
      } else if (hov) {
        DrawRectangleRounded(db, ui_roundness(db, 3.0f), 4, (Color){255, 255, 255, 9});
      }
      DrawCircle((int)db.x + 9, (int)db.y + 9, 2.2f,
                 sel ? COLOR_ACCENT : COLOR_GREEN);
      ui_clip_text((int)db.x + 17, (int)db.y + 5, 8,
                   sel ? COLOR_TEXT : COLOR_TEXT_SEC, rw_row - 22, g_mon_ips[i]);
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        strncpy(g_nm_target, g_mon_ips[i], MAX_IP_LEN - 1);
        g_nm_target[MAX_IP_LEN - 1] = '\0';
        g_selected_packet_num = -1;
        g_selected_layer = -1;
        g_nm_prev_packet_count = 0;
        g_nm_auto_scroll = 1;
        g_scroll_nm_flows = 0;
        g_nm_flow_dirty = 1;
      }
    }
    EndScissorMode();
    if (ip_max_scroll > 0)
      draw_custom_scrollbar((float)(lx + lw - 5), (float)cy, 5.0f,
                            (float)ip_list_h, ip_content, &g_scroll_nm_devices);
    cy += ip_list_h + 10;

    /* --- 2. Akis Kontrolu & MITM Sagligi --- */
    {
      const char *ahint = (g_capture_all || g_capture_active_ip[0])
                              ? (g_nm_flow_paused ? "paused" : "live")
                              : "idle";
      Color ahc = (g_capture_all || g_capture_active_ip[0])
                      ? (g_nm_flow_paused ? COLOR_ACCENT2 : COLOR_GREEN)
                      : COLOR_TEXT_DIM;
      ui_section_header(lx, cy, lw, "STREAM CONTROL", COLOR_GREEN, ahint, ahc);
    }
    cy += 16;

    {
      int monitoring = (g_capture_all || g_capture_active_ip[0]);
      const char *flbl = g_nm_flow_paused ? "RESUME" : "PAUSE";
      int w1 = ui_text_w(flbl, 8) + 20;
      int w2 = ui_text_w("CLEAR BUFFER", 8) + 20;
      if (ui_action_btn((Rectangle){(float)lx, (float)cy, (float)w1, 22.0f},
                        flbl, g_nm_flow_paused ? COLOR_GREEN : COLOR_ACCENT2,
                        monitoring, 8)) {
        g_nm_flow_paused = !g_nm_flow_paused;
        g_nm_flow_dirty = 1;
      }
      if (ui_action_btn((Rectangle){(float)(lx + w1 + 6), (float)cy, (float)w2, 22.0f},
                        "CLEAR BUFFER", COLOR_RED, c0 > 0 || nm_dpc > 0, 8)) {
        full_monitor_clear();
        g_scroll_nm_flows = 0;
        g_nm_auto_scroll = 1;
        g_nm_prev_packet_count = 0;
        g_selected_packet_num = -1;
        g_selected_layer = -1;
        g_scroll_pdu_detail = 0;
        g_scroll_hex_dump = 0;
        g_nm_flow_dirty = 1;
      }
    }
    cy += 28;

    /* Kendi ARP trafigini gizle anahtari */
    {
      int prev = g_nm_hide_own_arp;
      g_nm_hide_own_arp = nm_switch(
          lx, (Rectangle){(float)(lx + lw - 30), (float)cy, 30.0f, 14.0f},
          g_nm_hide_own_arp, "Hide local ARP traffic");
      if (g_nm_hide_own_arp != prev) g_nm_flow_dirty = 1;
    }
    cy += 20;

    /* MITM / ARP spoof durum kutusu */
    if (capture_for_this || g_capture_all) {
      int spoof_on = arp_spoof_is_running();
      int mitm     = arp_spoof_get_full_mitm();
      int pcount   = arp_spoof_get_partner_count();
      int fwd4     = arp_spoof_ip_forward_status();
      int fwd6     = arp_spoof_ipv6_forward_status();
      int wlan     = (g_scan.local_iface[0] == 'w' && g_scan.local_iface[1] == 'l');

      int box_h = 44 + (!spoof_on ? 14 : 0) + (wlan ? 14 : 0);
      Rectangle mb = {(float)lx, (float)cy, (float)lw, (float)box_h};
      DrawRectangleRounded(mb, ui_roundness(mb, 4.0f), 4, COLOR_TERMINAL_BG);
      DrawRectangleRoundedLinesEx(mb, ui_roundness(mb, 4.0f), 4, 1.0f,
                                  ui_alpha(COLOR_BORDER, 90));

      int my = cy + 6;
      draw_led((float)(lx + 9), (float)(my + 5), 2.5f,
               spoof_on ? COLOR_GREEN : COLOR_RED, spoof_on);
      DrawTextC(spoof_on ? "ARP SPOOF: ACTIVE" : "ARP SPOOF: OFF",
                lx + 17, my, 8, spoof_on ? COLOR_GREEN : COLOR_RED);
      snprintf(buf, sizeof(buf), "v4:%s v6:%s",
               fwd4 == 1 ? "ON" : (fwd4 == 0 ? "OFF" : "?"),
               fwd6 == 1 ? "ON" : (fwd6 == 0 ? "OFF" : "?"));
      DrawTextC(buf, lx + lw - ui_text_w(buf, 7) - 6, my + 1, 7,
                fwd4 == 1 ? COLOR_TEXT_SEC : COLOR_ACCENT2);
      my += 15;

      if (mitm)
        snprintf(buf, sizeof(buf), "FULL MITM: target <-> %d hosts", pcount);
      else if (g_capture_all)
        snprintf(buf, sizeof(buf), "%d hosts monitored via gateway",
                 arp_spoof_get_target_count());
      else
        snprintf(buf, sizeof(buf), "Target packet capture");
      ui_clip_text(lx + 8, my, 7, mitm ? COLOR_SOFT_ORANGE : COLOR_TEXT_SEC,
                   lw - 16, buf);
      my += 14;

      if (!spoof_on) {
        ui_clip_text(lx + 8, my, 7, COLOR_RED, lw - 16,
                     "Requires root / cap_net_raw.");
        my += 14;
      }
      if (wlan) {
        ui_clip_text(lx + 8, my, 7, COLOR_ACCENT2, lw - 16,
                     "Wi-Fi note: Ethernet / SPAN recommended.");
      }
      cy += box_h + 10;
    } else {
      cy += 4;
    }

    /* --- 3. PCAP Disk Kaydi (duzenlenebilir yol + zaman damgali ad) --- */
    {
      int rec = full_monitor_pcap_record_is_active();
      char rhint[48];
      if (rec)
        snprintf(rhint, sizeof(rhint), "%.1f KB",
                 full_monitor_pcap_record_bytes() / 1024.0);
      else
        snprintf(rhint, sizeof(rhint), "ready");
      ui_section_header(lx, cy, lw, "PCAP RECORDING", COLOR_ACCENT2, rhint,
                        rec ? COLOR_GREEN : COLOR_TEXT_DIM);
    }
    cy += 15;

    {
      int rec = full_monitor_pcap_record_is_active();
      int ts_w = ui_text_w("STAMP", 7) + 14;
      Rectangle pbox = {(float)lx, (float)cy, (float)(lw - ts_w - 4), 21.0f};
      Rectangle tbtn = {pbox.x + pbox.width + 4.0f, (float)cy, (float)ts_w, 21.0f};
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (!rec && CheckCollisionPointRec(GetMousePosition(), pbox)) {
          g_pcap_path_edit = 1;
          g_pkt_filter_active = 0;
        } else {
          g_pcap_path_edit = 0;
        }
      }
      if (rec) {
        char active_path[192];
        full_monitor_pcap_record_path(active_path, sizeof(active_path));
        DrawRectangleRounded(pbox, 0.12f, 4, (Color){18, 18, 20, 255});
        DrawRectangleRoundedLinesEx(pbox, 0.12f, 4, 1.0f,
                                    ui_alpha(COLOR_GREEN, 130));
        ui_clip_text((int)pbox.x + 6, (int)pbox.y + 6, 7, COLOR_TEXT_SEC,
                     (int)pbox.width - 12,
                     active_path[0] ? active_path : g_pcap_path);
      } else {
        GuiTextBox(pbox, g_pcap_path, (int)sizeof(g_pcap_path),
                   g_pcap_path_edit != 0);
        if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
          g_pcap_path_edit = 0;
      }
      if (ui_action_btn(tbtn, "STAMP", COLOR_ACCENT2, !rec, 7)) {
        time_t now = time(NULL);
        struct tm tmv;
        localtime_r(&now, &tmv);
        snprintf(g_pcap_path, sizeof(g_pcap_path),
                 "/tmp/ashwire_%04d%02d%02d_%02d%02d%02d.pcap",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
      }
      cy += 26;

      int can_rec = (g_capture_all || g_capture_active_ip[0] != '\0');
      const char *rlbl = rec ? "STOP RECORDING" : "RECORD PCAP";
      int rbw = ui_text_w(rlbl, 8) + (rec ? 36 : 24);
      if (rbw > lw) rbw = lw;
      Rectangle rbtn = {(float)lx, (float)cy, (float)rbw, 22.0f};
      if (rec) {
        if (ui_action_btn(rbtn, rlbl, COLOR_RED, 1, 8)) {
          full_monitor_pcap_record_stop();
          g_pcap_rec_fail = 0;
        }
        draw_led(rbtn.x + 10.0f, rbtn.y + 11.0f, 3.0f, COLOR_RED, 1);
      } else {
        if (ui_action_btn(rbtn, rlbl, COLOR_GREEN, can_rec, 8)) {
          const char *path = g_pcap_path[0] ? g_pcap_path : "/tmp/ashwire.pcap";
          g_pcap_rec_fail = (full_monitor_pcap_record_start(path) != 0);
        }
      }
      cy += 26;
      if (g_pcap_rec_fail) {
        ui_clip_text(lx, cy, 7, COLOR_RED, lw,
                     "Cannot start recording (capture active & path writable).");
        cy += 14;
      }
    }
    cy += 6;

    /* --- 3b. BPF Capture Filter & SSLKEYLOGFILE TLS Decryption --- */
    if (cy + 94 < py + panel_h - 110) {
      ui_section_header(lx, cy, lw, "BPF & TLS KEYLOG", COLOR_AMBER,
                        tls_keylog_count() > 0 ? "keylog ON" : "optional",
                        tls_keylog_count() > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
      cy += 15;

      int apw = ui_text_w("BPF", 7) + 14;
      Rectangle bpf_box = {(float)lx, (float)cy, (float)(lw - apw - 4), 20.0f};
      Rectangle bpf_btn = {bpf_box.x + bpf_box.width + 4.0f, (float)cy, (float)apw, 20.0f};
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (CheckCollisionPointRec(GetMousePosition(), bpf_box)) {
          g_bpf_edit = 1; g_keylog_edit = 0; g_pcap_path_edit = 0; g_pkt_filter_active = 0;
        } else {
          g_bpf_edit = 0;
        }
      }
      int bpf_ent = GuiTextBox(bpf_box, g_bpf_input, (int)sizeof(g_bpf_input), g_bpf_edit != 0);
      if (!g_bpf_input[0] && !g_bpf_edit)
        ui_clip_text((int)bpf_box.x + 6, (int)bpf_box.y + 5, 7, COLOR_TEXT_DIM,
                     (int)bpf_box.width - 10, "BPF: e.g. tcp port 443");
      if (ui_action_btn(bpf_btn, "BPF", COLOR_AMBER, 1, 7) || (bpf_ent && g_bpf_edit)) {
        char berr[128] = "";
        if (full_monitor_set_bpf(g_bpf_input, berr, sizeof(berr)) == 0) {
          g_bpf_err = 0;
          snprintf(g_bpf_status, sizeof(g_bpf_status),
                   g_bpf_input[0] ? "BPF applied" : "BPF cleared");
        } else {
          g_bpf_err = 1;
          snprintf(g_bpf_status, sizeof(g_bpf_status), "BPF error: %.80s", berr);
        }
        g_bpf_edit = 0;
      }
      cy += 24;

      int klw = ui_text_w("LOAD", 7) + 14;
      Rectangle kl_box = {(float)lx, (float)cy, (float)(lw - klw - 4), 20.0f};
      Rectangle kl_btn = {kl_box.x + kl_box.width + 4.0f, (float)cy, (float)klw, 20.0f};
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (CheckCollisionPointRec(GetMousePosition(), kl_box)) {
          g_keylog_edit = 1; g_bpf_edit = 0; g_pcap_path_edit = 0; g_pkt_filter_active = 0;
        } else {
          g_keylog_edit = 0;
        }
      }
      int kl_ent = GuiTextBox(kl_box, g_keylog_input, (int)sizeof(g_keylog_input), g_keylog_edit != 0);
      if (!g_keylog_input[0] && !g_keylog_edit)
        ui_clip_text((int)kl_box.x + 6, (int)kl_box.y + 5, 7, COLOR_TEXT_DIM,
                     (int)kl_box.width - 10, "SSLKEYLOGFILE path...");
      if (ui_action_btn(kl_btn, "LOAD", COLOR_GREEN, g_keylog_input[0] != '\0', 7) ||
          (kl_ent && g_keylog_edit && g_keylog_input[0])) {
        int n = tls_keylog_load(g_keylog_input);
        if (n >= 0) snprintf(g_keylog_status, sizeof(g_keylog_status), "Loaded %d TLS secrets", n);
        else        snprintf(g_keylog_status, sizeof(g_keylog_status), "Cannot read keylog file");
        g_keylog_edit = 0;
      }
      cy += 22;
      if (g_bpf_status[0] || g_keylog_status[0]) {
        const char *st_txt = g_bpf_err ? g_bpf_status : (g_keylog_status[0] ? g_keylog_status : g_bpf_status);
        ui_clip_text(lx, cy, 7, g_bpf_err ? COLOR_RED : COLOR_GREEN, lw, st_txt);
        cy += 13;
      }
      cy += 4;
    }

    /* --- 4. Protokol Dagilimi (FullStats — yeni Wireshark ozeti) --- */
    {
      int footer_need = 56;
      int rem = (py + panel_h - footer_need) - cy;
      if (rem >= 80) {
        char thint[32];
        snprintf(thint, sizeof(thint), "%d total", g_nm_stats.total);
        ui_section_header(lx, cy, lw, "PROTOCOL MIX", COLOR_SOFT_ORANGE,
                          thint, COLOR_TEXT_DIM);
        cy += 15;

        Rectangle sb = {(float)lx, (float)cy, (float)lw, 74.0f};
        DrawRectangleRounded(sb, 0.04f, 4, (Color){18, 18, 20, 255});
        DrawRectangleRoundedLinesEx(sb, 0.04f, 4, 1.0f,
                                    ui_alpha(COLOR_BORDER, 110));

        int colw = (lw - 20) / 2;
        int c1x = lx + 8;
        int c2x = lx + 12 + colw;
        struct {
          const char *n1; int v1; Color c1;
          const char *n2; int v2; Color c2;
        } pstats[4] = {
          { "TCP",  g_nm_stats.tcp,  COLOR_SOFT_ORANGE, "UDP",  g_nm_stats.udp,  COLOR_ACCENT2 },
          { "DNS",  g_nm_stats.dns,  COLOR_GREEN,       "TLS",  g_nm_stats.tls,  COLOR_GREEN },
          { "HTTP", g_nm_stats.http, COLOR_GREEN,       "ARP",  g_nm_stats.arp,  COLOR_YELLOW },
          { "ICMP", g_nm_stats.icmp, COLOR_RED,         "DHCP", g_nm_stats.dhcp + g_nm_stats.mdns, COLOR_TEXT_SEC },
        };
        for (int i = 0; i < 4; i++) {
          int ry = cy + 7 + i * 16;
          char nb[16];
          DrawCircle(c1x + 3, ry + 5, 2.3f, pstats[i].c1);
          DrawTextC(pstats[i].n1, c1x + 10, ry, 7, COLOR_TEXT_SEC);
          snprintf(nb, sizeof(nb), "%d", pstats[i].v1);
          DrawTextC(nb, c1x + colw - ui_text_w(nb, 7) - 4, ry, 7,
                    pstats[i].v1 > 0 ? pstats[i].c1 : COLOR_TEXT_DIM);

          DrawCircle(c2x + 3, ry + 5, 2.3f, pstats[i].c2);
          DrawTextC(pstats[i].n2, c2x + 10, ry, 7, COLOR_TEXT_SEC);
          snprintf(nb, sizeof(nb), "%d", pstats[i].v2);
          DrawTextC(nb, c2x + colw - ui_text_w(nb, 7) - 2, ry, 7,
                    pstats[i].v2 > 0 ? pstats[i].c2 : COLOR_TEXT_DIM);
        }
        cy += 82;
      }
    }

    /* --- Alt: Aktivite Dilimleri (son 12) + Kendi MAC --- */
    {
      int ly = py + panel_h - 48;
      DrawRectangle(lx, ly, lw, 1, ui_alpha(COLOR_BORDER, 90));
      DrawTextC("ACTIVITY (last 12)", lx, ly + 7, 7, COLOR_TEXT_DIM);
      if (have_own_mac) {
        DrawTextC(own_mac_buf, lx + lw - ui_text_w(own_mac_buf, 7), ly + 7, 7,
                  COLOR_TEXT_DIM);
      }

      char slots[512];
      int nslots = full_monitor_activity_slots(slots, sizeof(slots));
      const char *atoks[12];
      int nt = 0;
      {
        char *p = slots;
        while (p && *p && nt < 12) {
          char *comma = strchr(p, ',');
          if (comma) *comma = '\0';
          if (*p) atoks[nt++] = p;
          if (!comma) break;
          p = comma + 1;
        }
      }
      for (int i = 0; i < 12; i++) {
        int idx = nt - 1 - i;
        int sx = lx + i * 14 + 3;
        Color sc = (Color){54, 52, 50, 255};
        if (idx >= 0) {
          const char *pr = atoks[idx] ? strrchr(atoks[idx], '|') : NULL;
          pr = pr ? pr + 1 : "";
          sc = (idx < nslots) ? proto_color(pr) : (Color){54, 52, 50, 255};
        }
        DrawCircle(sx, ly + 24, 3.0f, sc);
      }
      if (nt > 0 && atoks[0]) {
        char ipx[128];
        size_t plen = strcspn(atoks[0], "|");
        if (plen >= sizeof(ipx)) plen = sizeof(ipx) - 1;
        memcpy(ipx, atoks[0], plen);
        ipx[plen] = '\0';
        snprintf(buf, sizeof(buf), "last: %s (%d active)", ipx, nslots);
        ui_clip_text(lx, ly + 33, 7, COLOR_TEXT_DIM, lw, buf);
      } else {
        ui_clip_text(lx, ly + 33, 7, COLOR_TEXT_DIM, lw,
                     "Waiting for live traffic...");
      }
    }
  }

  /* ==================== SAG WORKSPACE (WIRESHARK 3-BOLME) ==================== */
  /* Secili paketi bul */
  PacketRecord *sel_p = NULL;
  int sel_disp_idx = -1;
  if (g_selected_packet_num != -1) {
    for (int i = 0; i < nm_dpc; i++) {
      if (nm_disp_get(i)->packet_number == g_selected_packet_num) {
        sel_p = nm_disp_get(i);
        sel_disp_idx = i;
        break;
      }
    }
    if (!sel_p) {
      g_selected_packet_num = -1;
      g_selected_layer = -1;
    }
  }

  /* Klavye gezintisi (metin kutulari odakta degilken: Yukari/Asagi/Esc) */
  if (!g_pkt_filter_active && !g_pcap_path_edit && nm_dpc > 0) {
    if (IsKeyPressed(KEY_ESCAPE) && g_selected_packet_num != -1) {
      g_selected_packet_num = -1;
      g_selected_layer = -1;
      sel_p = NULL;
      sel_disp_idx = -1;
    } else if (IsKeyPressed(KEY_DOWN)) {
      int nxt = (sel_disp_idx < 0) ? 0 : (sel_disp_idx + 1 < nm_dpc ? sel_disp_idx + 1 : sel_disp_idx);
      sel_p = nm_disp_get(nxt);
      sel_disp_idx = nxt;
      g_selected_packet_num = sel_p->packet_number;
      g_selected_layer = -1;
      g_scroll_pdu_detail = 0;
      g_scroll_hex_dump = 0;
    } else if (IsKeyPressed(KEY_UP) && sel_disp_idx > 0) {
      int prv = sel_disp_idx - 1;
      sel_p = nm_disp_get(prv);
      sel_disp_idx = prv;
      g_selected_packet_num = sel_p->packet_number;
      g_selected_layer = -1;
      g_scroll_pdu_detail = 0;
      g_scroll_hex_dump = 0;
    }
  }

  int insp_h = (sel_p && panel_h >= 340) ? (panel_h * 45 / 100) : 0;
  if (insp_h > 0 && insp_h < 180) insp_h = 180;
  if (insp_h > 310) insp_h = 310;
  int list_panel_h = insp_h > 0 ? (panel_h - insp_h - gap) : panel_h;

  /* --- Ust Bolme: Paket Listesi --- */
  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)result_w,
                               (float)list_panel_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Baslik + paket sayaci + zaman formati cipleri */
  {
    /* Sag: Zaman formati secici (TIME / REL / DELTA) + OPEN PCAP / EVIDENCE */
    const char *tmodes[3] = { "TIME", "REL", "DELTA" };
    int tws[3];
    int total_tw = 0;
    for (int i = 0; i < 3; i++) {
      tws[i] = ui_text_w(tmodes[i], 7) + 12;
      total_tw += tws[i] + (i > 0 ? 3 : 0);
    }
    int tx = rx + result_w - 10 - total_tw;
    int tlim = tx - 10;
    for (int i = 0; i < 3; i++) {
      if (ui_toggle_chip((Rectangle){(float)tx, (float)(py + 6), (float)tws[i], 18.0f},
                         tmodes[i], g_nm_time_mode == i, COLOR_ACCENT2, 1, 7))
        g_nm_time_mode = i;
      tx += tws[i] + 3;
    }

    int opw = ui_text_w("OPEN PCAP", 7) + 14;
    int opx = tlim - opw;
    if (opx > rx + 210) {
      if (ui_action_btn((Rectangle){(float)opx, (float)(py + 6), (float)opw, 18.0f},
                        "OPEN PCAP", COLOR_GREEN, 1, 7)) {
        nm_refresh_evidence_list();
        g_pcap_modal_open = 1;
        g_pcap_modal_just_opened = 1;
      }
      tlim = opx - 6;
    }
    {
      int exw = ui_text_w("EXPORT PCAP", 7) + 12;
      int exx = tlim - exw;
      if (exx > rx + 260) {
        if (ui_action_btn((Rectangle){(float)exx, (float)(py + 6), (float)exw, 18.0f},
                          "EXPORT PCAP", COLOR_ACCENT2, nm_dpc > 0, 7)) {
          time_t now = time(NULL);
          struct tm tmv;
          localtime_r(&now, &tmv);
          char outp[256], perr[128] = "";
          snprintf(outp, sizeof(outp), "/tmp/ashwire_filtered_%04d%02d%02d_%02d%02d%02d.pcap",
                   tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                   tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
          PacketRecord *flat = (PacketRecord *)malloc((size_t)nm_dpc * sizeof(PacketRecord));
          if (flat) {
            for (int k = 0; k < nm_dpc; k++) flat[k] = *nm_disp_get(k);
            int wn = siphon_export_pcap(outp, flat, nm_dpc, perr, sizeof(perr));
            free(flat);
            if (wn > 0) {
              char msg[192];
              snprintf(msg, sizeof(msg), "Exported %d filtered packets -> %s", wn, outp);
              mon_notice_set(msg);
            } else {
              mon_notice_set(perr[0] ? perr : "PCAP export failed");
            }
          }
        }
        tlim = exx - 6;
      }
    }
    {
      int obw = ui_text_w("OBJECTS", 7) + 12;
      int obx = tlim - obw;
      if (obx > rx + 260) {
        if (ui_action_btn((Rectangle){(float)obx, (float)(py + 6), (float)obw, 18.0f},
                          "OBJECTS", COLOR_SOFT_ORANGE, nm_dpc > 0, 7)) {
          object_export_free(&g_obj_list);
          PacketRecord *flat = (PacketRecord *)malloc((size_t)nm_dpc * sizeof(PacketRecord));
          if (flat) {
            for (int k = 0; k < nm_dpc; k++) flat[k] = *nm_disp_get(k);
            object_export_scan_packets(flat, nm_dpc, &g_obj_list);
            free(flat);
          }
          g_obj_scroll = 0.0f;
          g_obj_status[0] = '\0';
          g_obj_modal_open = 1;
          g_obj_modal_just_opened = 1;
        }
        tlim = obx - 6;
      }
    }
    {
      int iow = ui_text_w("I/O GRAPH", 7) + 12;
      int iox = tlim - iow;
      if (iox > rx + 240) {
        if (ui_action_btn((Rectangle){(float)iox, (float)(py + 6), (float)iow, 18.0f},
                          "I/O GRAPH", COLOR_GREEN, nm_dpc > 0, 7)) {
          PacketRecord *flat = (PacketRecord *)malloc((size_t)nm_dpc * sizeof(PacketRecord));
          if (flat) {
            for (int k = 0; k < nm_dpc; k++) flat[k] = *nm_disp_get(k);
            siphon_build_io_graph(flat, nm_dpc, &g_io_graph);
            free(flat);
          }
          g_io_modal_open = 1;
          g_io_modal_just_opened = 1;
        }
        tlim = iox - 6;
      }
    }
    {
      int cvw = ui_text_w("CONV", 7) + 12;
      int cvx = tlim - cvw;
      if (cvx > rx + 230) {
        if (ui_action_btn((Rectangle){(float)cvx, (float)(py + 6), (float)cvw, 18.0f},
                          "CONV", COLOR_ACCENT2, nm_dpc > 0, 7)) {
          PacketRecord *flat = (PacketRecord *)malloc((size_t)nm_dpc * sizeof(PacketRecord));
          if (flat) {
            for (int k = 0; k < nm_dpc; k++) flat[k] = *nm_disp_get(k);
            g_conv_count = siphon_build_conversations(flat, nm_dpc, g_convs, SIPHON_CONV_MAX, g_conv_sort);
            free(flat);
          }
          g_conv_scroll = 0.0f;
          g_conv_modal_open = 1;
          g_conv_modal_just_opened = 1;
        }
        tlim = cvx - 6;
      }
    }
    int ev_n = flight_rec_evidence_count();
    int ev_p = flight_rec_pending_count();
    if (flight_rec_active() || ev_n > 0) {
      char evlbl[36];
      if (ev_p > 0) snprintf(evlbl, sizeof(evlbl), "EVIDENCE %d+%d", ev_n, ev_p);
      else          snprintf(evlbl, sizeof(evlbl), "EVIDENCE %d", ev_n);
      int evw = ui_text_w(evlbl, 7) + 14;
      int evx = tlim - evw;
      if (evx > rx + 210) {
        if (ui_action_btn((Rectangle){(float)evx, (float)(py + 6), (float)evw, 18.0f},
                          evlbl, ev_n > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_SEC, 1, 7)) {
          nm_refresh_evidence_list();
          g_pcap_modal_open = 1;
          g_pcap_modal_just_opened = 1;
        }
        tlim = evx - 6;
      }
    }

    int hx = rx + 10;
    if (strcmp(g_nm_target, "*") == 0)
      snprintf(buf, sizeof(buf), "TRAFFIC  ·  PCAP REPLAY");
    else if (g_nm_target[0])
      snprintf(buf, sizeof(buf), "TRAFFIC  ·  %s", g_nm_target);
    else
      snprintf(buf, sizeof(buf), "PACKET STREAM");
    DrawTextC(buf, hx, py + 9, 9, COLOR_TEXT);
    int bx = hx + ui_text_w(buf, 9) + 8;

    char pcnt[48];
    snprintf(pcnt, sizeof(pcnt), "%d pkts", nm_dpc);
    if (bx + ui_text_w(pcnt, 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, pcnt, 7,
                          nm_dpc > 0 ? COLOR_GREEN : COLOR_TEXT_DIM) + 5;

    if (g_nm_flow_paused && bx + ui_text_w("PAUSED", 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, "PAUSED", 7, COLOR_ACCENT2) + 5;
    else if (show_packets && !capture_for_this && c0 > 0 &&
             bx + ui_text_w("STOPPED", 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, "STOPPED", 7, COLOR_ACCENT2) + 5;

    if (capture_for_this && full_monitor_mirror_suspected()) {
      char mbuf[64];
      snprintf(mbuf, sizeof(mbuf), "MIRROR? %d",
               full_monitor_get_foreign_frame_count());
      if (bx + ui_text_w(mbuf, 7) + 12 <= tlim)
        ui_pill_badge(bx, py + 7, mbuf, 7, COLOR_ORANGE);
    }
  }

  int hdr_y = py + 29;
  DrawRectangle(rx + 6, hdr_y, result_w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* --- Wireshark Display Filtre Cubugu --- */
  int fb_y = hdr_y + 6;
  int fv = (g_pkt_filter[0] == '\0') || filter_engine_expr_valid(g_pkt_filter);
  int has_flt = (g_pkt_filter[0] != '\0');
  {
    DrawTextC("Filter:", rx + 10, fb_y + 6, 9, COLOR_TEXT_SEC);
    int fx = rx + 50;
    int clr_w = has_flt ? 22 : 0;
    int ai_fw = ui_text_w("AI FILTER", 7) + 14;
    int bad_w = (!fv) ? (ui_text_w("INVALID", 7) + 16) : 0;
    int fbw = (rx + result_w - 10) - fx - ai_fw - 6 - clr_w - bad_w - (has_flt ? 4 : 0) - (bad_w ? 4 : 0);
    if (fbw < 80) fbw = 80;

    Rectangle fbb = {(float)fx, (float)fb_y, (float)fbw, 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), fbb)) {
        g_pkt_filter_active = 1;
        g_pcap_path_edit = 0;
      } else {
        g_pkt_filter_active = 0;
      }
    }
    GuiTextBox(fbb, g_pkt_filter, (int)sizeof(g_pkt_filter),
               g_pkt_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_TAB) ||
        IsKeyPressed(KEY_ESCAPE))
      g_pkt_filter_active = 0;

    /* Wireshark gecerlilik cercevesi: gecerli=yesil, gecersiz=kirmizi */
    if (!fv) {
      DrawRectangleLinesEx(fbb, 1.3f, COLOR_RED);
      ui_pill_badge(fx + fbw + 4, fb_y + 5, "INVALID", 7, COLOR_RED);
    } else if (has_flt) {
      DrawRectangleLinesEx(fbb, 1.2f, ui_alpha(COLOR_GREEN, 190));
    }

    if (!has_flt && !g_pkt_filter_active) {
      ui_clip_text(fx + 7, fb_y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 155),
                   fbw - 14,
                   "e.g. !arp and tcp.port == 443 · or type plain English & click AI FILTER");
    }

    /* AI FILTER: converts plain English query into SIPHON display filter (works offline) */
    int right_edge = rx + result_w - 10;
    if (has_flt) {
      Rectangle fcbtn = {(float)(right_edge - 22), (float)fb_y, 22.0f, 22.0f};
      if (ui_action_btn(fcbtn, "X", COLOR_RED, 1, 8)) {
        nm_set_filter("");
      }
      right_edge -= 26;
    }
    Rectangle afbtn = {(float)(right_edge - ai_fw), (float)fb_y, (float)ai_fw, 22.0f};
    if (ui_action_btn(afbtn, "AI FILTER", COLOR_ACCENT2, 1, 7)) {
      if (has_flt) {
        char built[256] = "";
        if (ai_analyst_nl_to_filter(g_pkt_filter, built, sizeof(built)) == 0 && built[0]) {
          nm_set_filter(built);
          char nmsg[300];
          snprintf(nmsg, sizeof(nmsg), "AI Filter: %.240s", built);
          mon_notice_set(nmsg);
        } else {
          mon_notice_set("AI Filter: try e.g. 'show dns and tcp resets for 10.42.0.199'");
        }
      } else {
        if (g_nm_target[0] && strcmp(g_nm_target, "*") != 0) {
          char smart[160];
          snprintf(smart, sizeof(smart), "ip.addr == %s and !arp", g_nm_target);
          nm_set_filter(smart);
          mon_notice_set("AI Filter: non-ARP traffic for selected host (type English query for custom filters)");
        } else {
          nm_set_filter("dns or http or tls or tcp.flags.rst");
          mon_notice_set("AI Filter: applied high-signal protocol preset (or type English & click AI FILTER)");
        }
      }
    }

    if (strcmp(g_pkt_filter, g_pkt_filter_prev) != 0) {
      strncpy(g_pkt_filter_prev, g_pkt_filter, sizeof(g_pkt_filter_prev) - 1);
      g_pkt_filter_prev[sizeof(g_pkt_filter_prev) - 1] = '\0';
      g_scroll_nm_flows = 0;
      g_nm_auto_scroll = 1;
      g_nm_prev_packet_count = 0;
      g_nm_flow_dirty = 1;
    }
  }

  /* --- Hizli Protokol Filtre Cipleri --- */
  int chip_y = fb_y + 27;
  {
    static const struct { const char *lbl; const char *expr; Color col; } qf[] = {
      { "ALL",  "",     COLOR_ACCENT2 },
      { "TCP",  "tcp",  COLOR_SOFT_ORANGE },
      { "UDP",  "udp",  COLOR_ACCENT2 },
      { "DNS",  "dns",  COLOR_GREEN },
      { "HTTP", "http", COLOR_GREEN },
      { "TLS",  "tls",  COLOR_GREEN },
      { "QUIC", "quic", COLOR_GREEN },
      { "ARP",  "arp",  COLOR_YELLOW },
      { "ICMP", "icmp", COLOR_RED },
      { "!ARP", "!arp", COLOR_ACCENT2 },
      { "SMB2", "smb2", COLOR_ORANGE },
      { "KRB",  "kerberos", COLOR_ORANGE },
      { "MQTT", "mqtt", COLOR_YELLOW },
      { "MODBUS", "modbus", COLOR_YELLOW },
    };
    int qx = rx + 10;
    int qlim = rx + result_w - 10;
    for (unsigned i = 0; i < sizeof(qf) / sizeof(qf[0]); i++) {
      int qw = ui_text_w(qf[i].lbl, 7) + 14;
      if (qx + qw > qlim) break;
      int act = (strcasecmp(g_pkt_filter, qf[i].expr) == 0);
      if (ui_toggle_chip((Rectangle){(float)qx, (float)chip_y, (float)qw, 18.0f},
                         qf[i].lbl, act, qf[i].col, 1, 7)) {
        nm_set_filter(act && i > 0 ? "" : qf[i].expr);
      }
      qx += qw + 4;
    }
  }

  /* --- Tablo Sutun Basliklari --- */
  int tbl_y = chip_y + 24;
  int c_no   = rx + 10;
  int c_time = rx + 56;
  int c_src  = rx + 122;
  int c_dst  = rx + 234;
  int c_pro  = rx + 346;
  int c_len  = rx + 404;
  int c_info = rx + 448;

  DrawTextC("NO", c_no, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC(g_nm_time_mode == 0 ? "TIME"
                                : (g_nm_time_mode == 1 ? "REL" : "DELTA"),
            c_time, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("SOURCE", c_src, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("DESTINATION", c_dst, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("PROTO", c_pro, tbl_y, 7, COLOR_ACCENT2);
  DrawTextC("LEN", c_len, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("INFO", c_info, tbl_y, 7, COLOR_TEXT_DIM);
  DrawRectangle(rx + 6, tbl_y + 12, result_w - 12, 1, ui_alpha(COLOR_BORDER, 70));
  tbl_y += 15;

  /* --- Paket Listesi (SCROLLBAR VE AUTO-SCROLL MANTIGI BIREBIR KORUNUR) --- */
  if (nm_dpc == 0) {
    const char *msg;
    if (!g_nm_target[0])
      msg = "Select a target host on the left.";
    else if (!capture_for_this)
      msg = "Monitoring is idle — click START in the top bar.";
    else if (g_pkt_filter[0])
      msg = "No packets match the current display filter.";
    else
      msg = "No packets captured yet.";
    int max_ew = result_w - 24;
    int mw = ui_text_w(msg, 10);
    int mx = (mw < max_ew) ? (rx + result_w / 2 - mw / 2) : (rx + 12);
    ui_clip_text(mx, tbl_y + (py + list_panel_h - tbl_y) / 2 - 6, 10,
                 COLOR_TEXT_DIM, max_ew, msg);
  } else {
    int lh = list_panel_h - (tbl_y - py) - 4;
    if (lh < 20) lh = 20;
    float ms = nm_dpc * 20 - lh;
    if (ms < 0)
      ms = 0;
    if (g_scroll_nm_flows > ms)
      g_scroll_nm_flows = ms;

    float scroll_threshold = 4.0f; /* px tolerans */

    Rectangle fa = {(float)rx, (float)tbl_y, (float)result_w, (float)lh};
    float wheel = GetMouseWheelMove();
    if (CheckCollisionPointRec(GetMousePosition(), fa) && wheel != 0.0f) {
      g_scroll_nm_flows -= wheel * 25;
      if (g_scroll_nm_flows < 0)
        g_scroll_nm_flows = 0;
      if (g_scroll_nm_flows > ms)
        g_scroll_nm_flows = ms;
      g_nm_auto_scroll = (g_scroll_nm_flows >= ms - scroll_threshold);
    }

    if (nm_dpc > g_nm_prev_packet_count && g_nm_auto_scroll && ms > 0) {
      g_scroll_nm_flows = ms;
    }
    if (g_scroll_nm_flows >= ms - scroll_threshold) {
      g_nm_auto_scroll = 1;
    }
    g_nm_prev_packet_count = nm_dpc;

    double t0 = nm_disp_get(0)->timestamp;
    BeginScissorModeScaled(rx + 2, tbl_y, result_w - 14, lh);
    for (int i = 0; i < nm_dpc; i++) {
      int iy = tbl_y + i * 20 - (int)g_scroll_nm_flows;
      if (iy + 20 < tbl_y || iy > tbl_y + lh)
        continue;
      PacketRecord *p = nm_disp_get(i);
      int is_sel = (p->packet_number == g_selected_packet_num);

      Rectangle pr = {(float)(rx + 4), (float)iy, (float)(result_w - 18), 19.0f};
      int hover = CheckCollisionPointRec(GetMousePosition(), pr);
      if (is_sel) {
        DrawRectangleRec(pr, ui_alpha(COLOR_ACCENT, 30));
        DrawRectangle((int)pr.x, iy + 1, 2, 17, COLOR_ACCENT);
      } else if (hover) {
        DrawRectangleRec(pr, (Color){255, 255, 255, 10});
      } else {
        DrawRectangleRec(pr, (i % 2 == 0) ? (Color){18, 18, 20, 255}
                                          : COLOR_SURFACE);
      }

      Color pc = proto_color(p->protocol);
      char sbuf[32];
      snprintf(sbuf, sizeof(sbuf), "%d", p->packet_number);
      ui_clip_text(c_no, iy + 4, 8, COLOR_TEXT_DIM, 42, sbuf);

      if (g_nm_time_mode == 0) {
        time_t ts = (time_t)p->timestamp;
        struct tm tmv;
        if (localtime_r(&ts, &tmv))
          snprintf(sbuf, sizeof(sbuf), "%02d:%02d:%02d",
                   tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
        else
          sbuf[0] = '\0';
      } else if (g_nm_time_mode == 1) {
        double dt = p->timestamp - t0;
        if (dt < 0.0) dt = 0.0;
        snprintf(sbuf, sizeof(sbuf), "+%.2fs", dt);
      } else {
        double dt = (i > 0) ? (p->timestamp - nm_disp_get(i - 1)->timestamp) : 0.0;
        if (dt < 0.0) dt = 0.0;
        if (dt < 1.0) snprintf(sbuf, sizeof(sbuf), "+%.0fms", dt * 1000.0);
        else          snprintf(sbuf, sizeof(sbuf), "+%.2fs", dt);
      }
      ui_clip_text(c_time, iy + 4, 8, COLOR_TEXT_SEC, 62, sbuf);

      ui_clip_text(c_src, iy + 4, 8, COLOR_TEXT, 108,
                   p->src_ip[0] ? p->src_ip : p->src_mac);
      ui_clip_text(c_dst, iy + 4, 8, COLOR_TEXT, 108,
                   p->dst_ip[0] ? p->dst_ip : p->dst_mac);
      ui_clip_text(c_pro, iy + 4, 8, pc, 54, p->protocol);

      snprintf(sbuf, sizeof(sbuf), "%d", p->length);
      ui_clip_text(c_len, iy + 4, 8, COLOR_TEXT_SEC, 40, sbuf);

      char infoshort[160];
      strncpy(infoshort, p->info, sizeof(infoshort) - 1);
      infoshort[sizeof(infoshort) - 1] = '\0';
      for (int c = 0; c < (int)sizeof(infoshort) - 1 && infoshort[c]; c++)
        if (infoshort[c] == '\n' || infoshort[c] == '\r') infoshort[c] = ' ';
      int max_info_px = (rx + result_w - 20) - c_info;
      if (max_info_px > 20)
        ui_clip_text(c_info, iy + 4, 8, COLOR_TEXT_DIM, max_info_px, infoshort);

      if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (is_sel) {
          g_selected_packet_num = -1;
          g_selected_layer = -1;
        } else {
          g_selected_packet_num = p->packet_number;
          g_scroll_pdu_detail = 0;
          g_scroll_hex_dump = 0;
          g_selected_layer = -1;
        }
      }
    }
    EndScissorMode();
    draw_custom_scrollbar((float)(rx + result_w - 10), (float)tbl_y, 10.0f,
                          (float)lh, (float)(nm_dpc * 20), &g_scroll_nm_flows);
  }

  /* --- Alt Bolme: Wireshark PDU + Vurgulu Hex/ASCII Inspector --- */
  if (insp_h > 0 && sel_p) {
    nm_draw_inspector(rx, py + list_panel_h + gap, result_w, insp_h, sel_p);
  }

  /* --- Ortalanmis Modallar (PCAP Replay / Evidence + Follow TCP Stream) --- */
  if (modal_open) ui_set_input_locked(0);
  if (g_pcap_browse_ready) {
    g_pcap_browse_ready = 0;
    snprintf(g_pcap_open_path, sizeof(g_pcap_open_path), "%s", g_pcap_browse_res);
  }
  if (g_pcap_modal_open)   nm_draw_pcap_modal(W, H);
  if (g_stream_modal_open) nm_draw_stream_modal(W, H);
  if (g_obj_modal_open)    nm_draw_objects_modal(W, H);
  if (g_conv_modal_open)   nm_draw_conv_modal(W, H);
  if (g_io_modal_open)     nm_draw_io_modal(W, H);
}

/* ========== Modal: PCAP Replay & Flight Recorder Evidence ========== */
static void nm_draw_pcap_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 155});
  int mw = 580;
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

  DrawTextC("OPEN PCAP / PCAPNG & FLIGHT RECORDER EVIDENCE", cx, cy, 10, COLOR_TEXT);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_pcap_modal_open = 0;
    g_pcap_open_edit = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 10;

  DrawTextC("PCAP FILE PATH (OPEN inspects packets read-only; REPLAY + IDS runs WARDEN)", cx, cy, 7, COLOR_TEXT_DIM);
  cy += 14;
  int brw = ui_text_w("BROWSE", 8) + 16;
  int opw = ui_text_w(g_pcap_replay_busy ? "LOADING..." : "OPEN", 8) + 18;
  int rpw = ui_text_w("REPLAY + IDS", 7) + 14;
  int inw = cw - brw - opw - rpw - 18;
  if (inw < 120) inw = 120;
  Rectangle pbox = {(float)cx, (float)cy, (float)inw, 24.0f};
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
    g_pcap_open_edit = CheckCollisionPointRec(GetMousePosition(), pbox);
  int ent = GuiTextBox(pbox, g_pcap_open_path, (int)sizeof(g_pcap_open_path),
                       g_pcap_open_edit != 0);
  if (!g_pcap_open_path[0] && !g_pcap_open_edit)
    ui_clip_text((int)pbox.x + 7, (int)pbox.y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 150),
                 inw - 14, "/path/to/capture.pcap or .pcapng");

  if (ui_action_btn((Rectangle){pbox.x + pbox.width + 6, (float)cy, (float)brw, 24.0f},
                    "BROWSE", COLOR_ACCENT2, !g_pcap_browse_busy, 8)) {
    g_pcap_browse_busy = 1;
    platform_thread_t t;
    if (platform_thread_create(&t, nm_browse_thread, NULL) == 0)
      platform_thread_detach(t);
    else
      g_pcap_browse_busy = 0;
  }
  if ((ui_action_btn((Rectangle){pbox.x + pbox.width + brw + 12, (float)cy, (float)opw, 24.0f},
                     g_pcap_replay_busy ? "LOADING..." : "OPEN",
                     COLOR_GREEN, !g_pcap_replay_busy && g_pcap_open_path[0] != '\0', 8) ||
       (ent && g_pcap_open_path[0] && !g_pcap_replay_busy))) {
    nm_start_replay_ex(g_pcap_open_path, 0);
  }
  if (ui_action_btn((Rectangle){pbox.x + pbox.width + brw + opw + 18, (float)cy, (float)rpw, 24.0f},
                    "REPLAY + IDS", COLOR_AMBER, !g_pcap_replay_busy && g_pcap_open_path[0] != '\0', 7)) {
    nm_start_replay_ex(g_pcap_open_path, 1);
  }
  cy += 30;

  if (g_pcap_modal_status[0]) {
    ui_clip_text(cx, cy, 8, g_pcap_modal_err ? COLOR_RED : COLOR_GREEN, cw,
                 g_pcap_modal_status);
    cy += 16;
  }

  /* Flight Recorder durum + kanit listesi */
  char frh[96];
  snprintf(frh, sizeof(frh), "%s · %d sealed · %d pending",
           flight_rec_active() ? "ACTIVE" : "IDLE",
           flight_rec_evidence_count(), flight_rec_pending_count());
  ui_section_header(cx, cy, cw, "FLIGHT RECORDER EVIDENCE", COLOR_SOFT_ORANGE,
                    frh, flight_rec_active() ? COLOR_GREEN : COLOR_TEXT_DIM);
  cy += 18;

  int list_h = (my + mh - 42) - cy;
  if (list_h < 90) list_h = 90;
  Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(lr, 0.03f, 4, (Color){16, 16, 18, 255});
  DrawRectangleRoundedLinesEx(lr, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  if (g_ev_count == 0) {
    ui_clip_text(cx + 10, cy + 12, 8, COLOR_TEXT_DIM, cw - 20,
                 "No sealed evidence PCAPs yet (~/.local/share/ashwire/evidence/).");
    ui_clip_text(cx + 10, cy + 30, 7, COLOR_TEXT_DIM, cw - 20,
                 "Critical/High WARDEN alerts automatically capture 30s pre + 60s post frames.");
  } else {
    int row_h = 24;
    float content_h = (float)(g_ev_count * row_h + 6);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_ev_scroll > max_sc) g_ev_scroll = max_sc;
    if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0) {
      g_ev_scroll -= GetMouseWheelMove() * 28.0f;
      if (g_ev_scroll < 0) g_ev_scroll = 0;
      if (g_ev_scroll > max_sc) g_ev_scroll = max_sc;
    }
    BeginScissorModeScaled((int)lr.x + 2, (int)lr.y + 2, (int)lr.width - 10, (int)lr.height - 4);
    for (int i = 0; i < g_ev_count; i++) {
      int ry = (int)lr.y + 4 + i * row_h - (int)g_ev_scroll;
      if (ry + row_h < (int)lr.y || ry > (int)(lr.y + lr.height)) continue;
      Rectangle rr = {(float)(cx + 4), (float)ry, (float)(cw - 14), (float)(row_h - 2)};
      int hov = CheckCollisionPointRec(GetMousePosition(), rr);
      if (hov) DrawRectangleRec(rr, (Color){255, 255, 255, 10});
      const char *base = strrchr(g_ev_files[i], '/');
      base = base ? base + 1 : g_ev_files[i];
      ui_clip_text((int)rr.x + 8, ry + 5, 8, COLOR_SOFT_ORANGE, (int)rr.width - 134, base);
      Rectangle opb = {rr.x + rr.width - 124, (float)(ry + 2), 54.0f, 18.0f};
      Rectangle rpb = {rr.x + rr.width - 66,  (float)(ry + 2), 62.0f, 18.0f};
      int over_rp = CheckCollisionPointRec(GetMousePosition(), rpb);
      if (ui_action_btn(rpb, "IDS RUN", COLOR_AMBER, !g_pcap_replay_busy, 7)) {
        snprintf(g_pcap_open_path, sizeof(g_pcap_open_path), "%s", g_ev_files[i]);
        nm_start_replay_ex(g_ev_files[i], 1);
      } else if (ui_action_btn(opb, "OPEN", COLOR_GREEN, !g_pcap_replay_busy, 7) ||
                 (hov && !over_rp && IsMouseButtonPressed(MOUSE_BUTTON_LEFT))) {
        snprintf(g_pcap_open_path, sizeof(g_pcap_open_path), "%s", g_ev_files[i]);
        nm_start_replay_ex(g_ev_files[i], 0);
      }
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar(lr.x + lr.width - 6, lr.y + 2, 5.0f, lr.height - 4,
                            content_h, &g_ev_scroll);
  }

  /* Alt butonlar */
  int by = my + mh - 34;
  int fw = ui_text_w("FLUSH PENDING", 8) + 18;
  int rfw = ui_text_w("REFRESH", 8) + 18;
  int clw = ui_text_w("CLOSE", 8) + 20;
  if (ui_action_btn((Rectangle){(float)cx, (float)by, (float)fw, 24.0f},
                    "FLUSH PENDING", COLOR_ACCENT2, flight_rec_pending_count() > 0, 8)) {
    flight_rec_flush_pending();
    nm_refresh_evidence_list();
  }
  if (ui_action_btn((Rectangle){(float)(cx + fw + 8), (float)by, (float)rfw, 24.0f},
                    "REFRESH", COLOR_TEXT_SEC, 1, 8)) {
    nm_refresh_evidence_list();
  }
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 24.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8)) {
    g_pcap_modal_open = 0;
  }
  if (g_pcap_modal_just_opened) {
    g_pcap_modal_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_pcap_modal_open = 0;
  }
}

/* ========== Modal: Follow TCP Stream (Reassembled ASCII / Hex) ========== */
static void nm_draw_stream_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
  int mw = W - 120;
  if (mw > 840) mw = 840;
  if (mw < 420) mw = W - 36;
  int mh = H - 110;
  if (mh > 540) mh = 540;
  if (mh < 260) mh = H - 60;
  int mx = (W - mw) / 2;
  int my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};

  DrawRectangleRounded((Rectangle){mr.x + 3, mr.y + 4, mr.width, mr.height},
                       ui_roundness(mr, 5.0f), 6, (Color){0, 0, 0, 140});
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14;
  int cw = mw - 28;
  int cy = my + 12;

  ui_clip_text(cx, cy, 10, COLOR_TEXT, cw - 150, g_stream_title);

  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_stream_modal_open = 0;
    return;
  }
  int aw = 52, hw = 44;
  int tx_right = (int)xbtn.x - 10;
  if (ui_toggle_chip((Rectangle){(float)(tx_right - hw), (float)(my + 8), (float)hw, 20.0f},
                     "HEX", g_stream_hex_mode, COLOR_ACCENT2, 1, 7))
    g_stream_hex_mode = 1;
  tx_right -= hw + 4;
  if (ui_toggle_chip((Rectangle){(float)(tx_right - aw), (float)(my + 8), (float)aw, 20.0f},
                     "ASCII", !g_stream_hex_mode, COLOR_GREEN, 1, 7))
    g_stream_hex_mode = 0;
  tx_right -= aw + 6;
  if (g_stream_has_dec) {
    int dw = 92;
    if (ui_toggle_chip((Rectangle){(float)(tx_right - dw), (float)(my + 8), (float)dw, 20.0f},
                       g_stream_show_dec ? "TLS PLAIN" : "TLS RAW",
                       g_stream_show_dec, COLOR_AMBER, 1, 7))
      g_stream_show_dec = !g_stream_show_dec;
  }

  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 8;

  const unsigned char *view_c2s = (g_stream_has_dec && g_stream_show_dec) ? g_stream_dec_c2s : g_stream_pair.c2s;
  size_t view_c2s_len = (g_stream_has_dec && g_stream_show_dec) ? g_stream_dec_c2s_len : g_stream_pair.c2s_len;
  const unsigned char *view_s2c = (g_stream_has_dec && g_stream_show_dec) ? g_stream_dec_s2c : g_stream_pair.s2c;
  size_t view_s2c_len = (g_stream_has_dec && g_stream_show_dec) ? g_stream_dec_s2c_len : g_stream_pair.s2c_len;

  char sm[220];
  snprintf(sm, sizeof(sm), "Client -> Server: %zu B (%llu pkts)   |   Server -> Client: %zu B (%llu pkts)%s%s",
           view_c2s_len, (unsigned long long)g_stream_pair.c2s_pkts,
           view_s2c_len, (unsigned long long)g_stream_pair.s2c_pkts,
           g_stream_dec_info[0] ? "   |   " : "", g_stream_dec_info);
  ui_clip_text(cx, cy, 7, g_stream_has_dec ? COLOR_GREEN : COLOR_TEXT_SEC, cw, sm);
  cy += 16;

  int body_h = (my + mh - 40) - cy;
  if (body_h < 80) body_h = 80;
  Rectangle br = {(float)cx, (float)cy, (float)cw, (float)body_h};
  DrawRectangleRounded(br, 0.02f, 4, (Color){12, 12, 14, 255});
  DrawRectangleRoundedLinesEx(br, 0.02f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  if (!g_stream_has_data) {
    ui_clip_text(cx + 12, cy + 14, 8, COLOR_AMBER, cw - 24,
                 g_stream_err[0] ? g_stream_err : "No stream payload.");
  } else {
    int cols = g_stream_hex_mode ? 16 : 88;
    int line_h = 15;
    int l_c2s = (int)((view_c2s_len + (size_t)cols - 1) / (size_t)cols);
    int l_s2c = (int)((view_s2c_len + (size_t)cols - 1) / (size_t)cols);
    if (l_c2s > 400) l_c2s = 400;
    if (l_s2c > 400) l_s2c = 400;
    int total_lines = 2 + l_c2s + 2 + l_s2c;
    float content_h = (float)(total_lines * line_h + 12);
    float max_sc = content_h - (float)body_h;
    if (max_sc < 0) max_sc = 0;
    if (g_stream_scroll > max_sc) g_stream_scroll = max_sc;
    if (CheckCollisionPointRec(GetMousePosition(), br) && max_sc > 0) {
      g_stream_scroll -= GetMouseWheelMove() * 36.0f;
      if (g_stream_scroll < 0) g_stream_scroll = 0;
      if (g_stream_scroll > max_sc) g_stream_scroll = max_sc;
    }

    BeginScissorModeScaled((int)br.x + 2, (int)br.y + 2, (int)br.width - 10, (int)br.height - 4);
    int cur_l = 0;
    for (int dir = 0; dir < 2; dir++) {
      const unsigned char *buf = (dir == 0) ? view_c2s : view_s2c;
      size_t blen = (dir == 0) ? view_c2s_len : view_s2c_len;
      int nlines = (dir == 0) ? l_c2s : l_s2c;
      Color dcol = (dir == 0) ? COLOR_SOFT_ORANGE : COLOR_GREEN;
      int hy = (int)br.y + 6 + cur_l * line_h - (int)g_stream_scroll;
      if (hy + line_h >= (int)br.y && hy <= (int)(br.y + br.height)) {
        ui_clip_text((int)br.x + 8, hy, 8, dcol, cw - 20,
                     dir == 0 ? "=== CLIENT -> SERVER ===" : "=== SERVER -> CLIENT ===");
      }
      cur_l++;
      for (int li = 0; li < nlines; li++) {
        int ry = (int)br.y + 6 + cur_l * line_h - (int)g_stream_scroll;
        cur_l++;
        if (ry + line_h < (int)br.y || ry > (int)(br.y + br.height)) continue;
        size_t off = (size_t)li * (size_t)cols;
        size_t cnt = (off + (size_t)cols <= blen) ? (size_t)cols : (blen - off);
        char line[200];
        int p = 0;
        if (g_stream_hex_mode) {
          p += snprintf(line + p, sizeof(line) - (size_t)p, "%04zX  ", off);
          for (size_t k = 0; k < cnt && p < 140; k++)
            p += snprintf(line + p, sizeof(line) - (size_t)p, "%02X ", buf[off + k]);
          p += snprintf(line + p, sizeof(line) - (size_t)p, " ");
          for (size_t k = 0; k < cnt && p + 2 < (int)sizeof(line); k++) {
            unsigned char ch = buf[off + k];
            line[p++] = (ch >= 32 && ch <= 126) ? (char)ch : '.';
          }
          line[p] = '\0';
        } else {
          for (size_t k = 0; k < cnt && p + 2 < (int)sizeof(line); k++) {
            unsigned char ch = buf[off + k];
            line[p++] = (ch >= 32 && ch <= 126) ? (char)ch : '.';
          }
          line[p] = '\0';
        }
        ui_clip_text((int)br.x + 8, ry, 8, dcol, cw - 22, line);
      }
      cur_l++;
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar(br.x + br.width - 6, br.y + 2, 5.0f, br.height - 4,
                            content_h, &g_stream_scroll);
  }

  int by = my + mh - 32;
  int clw = ui_text_w("CLOSE", 8) + 20;
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 22.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_stream_modal_open = 0;
  if (g_stream_modal_just_opened) {
    g_stream_modal_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_stream_modal_open = 0;
  }
}

/* ========== Modal: Export Objects (HTTP / SMB2 File Carving) ========== */
static void nm_draw_objects_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
  int mw = W - 140;
  if (mw > 760) mw = 760;
  if (mw < 420) mw = W - 36;
  int mh = H - 140;
  if (mh > 460) mh = 460;
  if (mh < 260) mh = H - 60;
  int mx = (W - mw) / 2;
  int my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};

  DrawRectangleRounded((Rectangle){mr.x + 3, mr.y + 4, mr.width, mr.height},
                       ui_roundness(mr, 5.0f), 6, (Color){0, 0, 0, 140});
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14, cw = mw - 28, cy = my + 12;
  char title[96];
  snprintf(title, sizeof(title), "EXPORT OBJECTS (HTTP & SMB2 CARVING) · %d FOUND", g_obj_list.count);
  DrawTextC(title, cx, cy, 10, COLOR_TEXT);
  Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
  if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
    g_obj_modal_open = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 8;

  DrawTextC("Output Dir:", cx, cy + 5, 8, COLOR_TEXT_SEC);
  int saw = ui_text_w("SAVE ALL", 8) + 18;
  Rectangle dbox = {(float)(cx + 76), (float)cy, (float)(cw - 76 - saw - 8), 22.0f};
  if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
    g_obj_dir_edit = CheckCollisionPointRec(GetMousePosition(), dbox);
  GuiTextBox(dbox, g_obj_dir, (int)sizeof(g_obj_dir), g_obj_dir_edit != 0);
  if (ui_action_btn((Rectangle){dbox.x + dbox.width + 8.0f, (float)cy, (float)saw, 22.0f},
                    "SAVE ALL", COLOR_GREEN, g_obj_list.count > 0, 8)) {
    int n = 0;
    if (object_export_save_all(&g_obj_list, g_obj_dir, &n) == 0)
      snprintf(g_obj_status, sizeof(g_obj_status), "Saved %d object(s) to %s", n, g_obj_dir);
    else
      snprintf(g_obj_status, sizeof(g_obj_status), "Failed to save objects");
  }
  cy += 30;

  int bh = (my + mh - 42) - cy;
  if (bh < 80) bh = 80;
  Rectangle br = {(float)cx, (float)cy, (float)cw, (float)bh};
  DrawRectangleRounded(br, 0.02f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(br, 0.02f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  const int row_h = 30;
  float ch_tot = (float)(g_obj_list.count * row_h + 6);
  float max_sc = ch_tot - (float)bh;
  if (max_sc < 0) max_sc = 0;
  if (CheckCollisionPointRec(GetMousePosition(), br) && max_sc > 0) {
    g_obj_scroll -= GetMouseWheelMove() * 32.0f;
    if (g_obj_scroll < 0) g_obj_scroll = 0;
    if (g_obj_scroll > max_sc) g_obj_scroll = max_sc;
  }

  BeginScissorModeScaled((int)br.x + 2, (int)br.y + 2, (int)br.width - 10, (int)br.height - 4);
  if (g_obj_list.count == 0) {
    DrawTextC("No carved HTTP responses or SMB2 file transfers in the current filtered view.",
              cx + 12, cy + 16, 8, COLOR_TEXT_DIM);
  }
  for (int i = 0; i < g_obj_list.count; i++) {
    const CarvedObject *o = &g_obj_list.items[i];
    int ry = cy + 4 + i * row_h - (int)g_obj_scroll;
    if (ry + row_h < cy || ry > cy + bh) continue;
    Rectangle rr = {(float)(cx + 6), (float)ry, (float)(cw - 20), (float)(row_h - 3)};
    DrawRectangleRounded(rr, 0.08f, 4, (i & 1) ? COLOR_SURFACE : COLOR_SURFACE2);
    int rx0 = (int)rr.x + 6;
    rx0 += ui_pill_badge(rx0, (int)rr.y + 5, o->protocol, 7,
                         strcmp(o->protocol, "HTTP") == 0 ? COLOR_GREEN : COLOR_SOFT_ORANGE) + 8;
    ui_clip_text(rx0, (int)rr.y + 7, 8, COLOR_TEXT, 180, o->filename);
    rx0 += 186;
    ui_clip_text(rx0, (int)rr.y + 7, 7, COLOR_TEXT_SEC, 140, o->content_type);
    rx0 += 146;
    char szb[64];
    snprintf(szb, sizeof(szb), "%zu B · %s", o->size, o->src_ip);
    ui_clip_text(rx0, (int)rr.y + 7, 7, COLOR_TEXT_DIM, (int)(rr.x + rr.width) - rx0 - 66, szb);
    if (ui_action_btn((Rectangle){rr.x + rr.width - 58.0f, rr.y + 4.0f, 52.0f, 19.0f},
                      "SAVE", COLOR_ACCENT2, 1, 7)) {
      char sp[256] = "";
      if (object_export_save_one(o, g_obj_dir, sp, sizeof(sp)) == 0)
        snprintf(g_obj_status, sizeof(g_obj_status), "Saved: %s", sp);
      else
        snprintf(g_obj_status, sizeof(g_obj_status), "Failed to save %s", o->filename);
    }
  }
  EndScissorMode();
  if (max_sc > 0)
    draw_custom_scrollbar(br.x + br.width - 6, br.y + 2, 5.0f, br.height - 4, ch_tot, &g_obj_scroll);

  int by = my + mh - 32;
  if (g_obj_status[0])
    ui_clip_text(cx, by + 5, 8, COLOR_GREEN, cw - 90, g_obj_status);
  int clw = ui_text_w("CLOSE", 8) + 20;
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 22.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_obj_modal_open = 0;

  if (g_obj_modal_just_opened) {
    g_obj_modal_just_opened = 0;
  } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
             !CheckCollisionPointRec(GetMousePosition(), mr)) {
    g_obj_modal_open = 0;
  }
}

static void nm_fmt_bytes(uint64_t b, char *out, size_t sz) {
  if (b >= 1024ULL * 1024ULL)      snprintf(out, sz, "%.1f MB", (double)b / (1024.0 * 1024.0));
  else if (b >= 1024ULL)           snprintf(out, sz, "%.1f KB", (double)b / 1024.0);
  else                             snprintf(out, sz, "%llu B", (unsigned long long)b);
}

/* ========== Modal: SIPHON Conversations (A <-> B bidirectional stats) ========== */
static void nm_draw_conv_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
  int mw = 780;
  if (mw > W - 40) mw = W - 40;
  int mh = 460;
  if (mh > H - 60) mh = H - 60;
  int mx = (W - mw) / 2, my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14, cw = mw - 28, cy = my + 12;
  DrawTextC("CONVERSATIONS (ENDPOINT PAIRS)", cx, cy, 10, COLOR_TEXT);
  if (ui_btn_ghost((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f}, "x", 1, 1, 8) ||
      IsKeyPressed(KEY_ESCAPE)) {
    g_conv_modal_open = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 8;

  /* Sort chips + Refresh */
  DrawTextC("SORT:", cx, cy + 5, 7, COLOR_TEXT_DIM);
  static const char *slbls[3] = { "BYTES", "PACKETS", "DURATION" };
  int sx = cx + 40;
  for (int i = 0; i < 3; i++) {
    int sw = ui_text_w(slbls[i], 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)sx, (float)cy, (float)sw, 20.0f},
                       slbls[i], g_conv_sort == i, COLOR_ACCENT2, 1, 7)) {
      g_conv_sort = i;
      PacketRecord *flat = (PacketRecord *)malloc((size_t)(nm_dpc > 0 ? nm_dpc : 1) * sizeof(PacketRecord));
      if (flat && nm_dpc > 0) {
        for (int k = 0; k < nm_dpc; k++) flat[k] = *nm_disp_get(k);
        g_conv_count = siphon_build_conversations(flat, nm_dpc, g_convs, SIPHON_CONV_MAX, g_conv_sort);
      }
      free(flat);
      g_conv_scroll = 0.0f;
    }
    sx += sw + 5;
  }
  char chint[64];
  snprintf(chint, sizeof(chint), "%d conversations · click row to filter", g_conv_count);
  int hw = ui_text_w(chint, 7);
  DrawTextC(chint, cx + cw - hw, cy + 5, 7, COLOR_TEXT_DIM);
  cy += 28;

  /* Proportional table headers */
  int c_a   = cx + 8;
  int c_b   = cx + cw * 22 / 100;
  int c_pr  = cx + cw * 44 / 100;
  int c_ab  = cx + cw * 57 / 100;
  int c_ba  = cx + cw * 71 / 100;
  int c_tot = cx + cw * 85 / 100;
  DrawTextC("ENDPOINT A", c_a, cy, 7, COLOR_ACCENT2);
  DrawTextC("ENDPOINT B", c_b, cy, 7, COLOR_ACCENT2);
  DrawTextC("PROTO / APP", c_pr, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("A -> B", c_ab, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("B -> A", c_ba, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("TOTAL", c_tot, cy, 7, COLOR_TEXT_DIM);
  cy += 14;
  DrawRectangle(cx, cy, cw, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 4;

  int lh = (my + mh - 44) - cy;
  if (lh < 80) lh = 80;
  Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)lh};
  DrawRectangleRounded(lr, 0.03f, 4, COLOR_TERMINAL_BG);

  if (g_conv_count == 0) {
    DrawTextC("No conversations in current packet view.", cx + 12, cy + 14, 8, COLOR_TEXT_DIM);
  } else {
    const int row_h = 26;
    float content_h = (float)(g_conv_count * row_h + 6);
    float max_sc = content_h - (float)lh;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0.0f) {
      g_conv_scroll -= GetMouseWheelMove() * 32.0f;
      if (g_conv_scroll < 0.0f) g_conv_scroll = 0.0f;
      if (g_conv_scroll > max_sc) g_conv_scroll = max_sc;
    }
    BeginScissorModeScaled(cx + 2, cy + 2, cw - 10, lh - 4);
    for (int i = 0; i < g_conv_count; i++) {
      int ry0 = cy + 3 + i * row_h - (int)g_conv_scroll;
      if (ry0 + row_h < cy || ry0 > cy + lh) continue;
      const SiphonConversation *cv = &g_convs[i];
      Rectangle rr = {(float)(cx + 4), (float)ry0, (float)(cw - 14), (float)(row_h - 2)};
      int hov = CheckCollisionPointRec(GetMousePosition(), rr) && CheckCollisionPointRec(GetMousePosition(), lr);
      DrawRectangleRounded(rr, 0.08f, 4, hov ? COLOR_PANEL_HOVER : ((i & 1) ? COLOR_SURFACE2 : COLOR_SURFACE));

      ui_clip_text(c_a, ry0 + 6, 8, COLOR_TEXT, c_b - c_a - 8, cv->ip_a);
      ui_clip_text(c_b, ry0 + 6, 8, COLOR_TEXT_SEC, c_pr - c_b - 8, cv->ip_b);
      char plbl[40];
      if (cv->top_port > 0) snprintf(plbl, sizeof(plbl), "%s/%s:%u", cv->proto, cv->top_app, (unsigned)cv->top_port);
      else                  snprintf(plbl, sizeof(plbl), "%s", cv->proto);
      ui_clip_text(c_pr, ry0 + 6, 7, proto_color(cv->top_app), c_ab - c_pr - 6, plbl);

      char ab_s[32], ba_s[32], tot_s[48], b1[20], b2[20], bt[20];
      nm_fmt_bytes(cv->bytes_ab, b1, sizeof(b1));
      nm_fmt_bytes(cv->bytes_ba, b2, sizeof(b2));
      nm_fmt_bytes(cv->total_bytes, bt, sizeof(bt));
      snprintf(ab_s, sizeof(ab_s), "%u · %s", cv->pkts_ab, b1);
      snprintf(ba_s, sizeof(ba_s), "%u · %s", cv->pkts_ba, b2);
      snprintf(tot_s, sizeof(tot_s), "%u · %s", cv->total_pkts, bt);
      ui_clip_text(c_ab, ry0 + 6, 7, COLOR_TEXT_SEC, c_ba - c_ab - 6, ab_s);
      ui_clip_text(c_ba, ry0 + 6, 7, COLOR_TEXT_SEC, c_tot - c_ba - 6, ba_s);
      ui_clip_text(c_tot, ry0 + 6, 7, COLOR_GREEN, (cx + cw - 12) - c_tot, tot_s);

      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        char fexpr[160];
        snprintf(fexpr, sizeof(fexpr), "ip.addr == %s and ip.addr == %s", cv->ip_a, cv->ip_b);
        nm_set_filter(fexpr);
        g_conv_modal_open = 0;
        mon_notice_set("Filtered SIPHON packets to selected conversation");
        break;
      }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
      draw_custom_scrollbar((float)(cx + cw - 7), (float)cy, 5.0f, (float)lh, content_h, &g_conv_scroll);
  }

  int by = my + mh - 34;
  int clw = ui_text_w("CLOSE", 8) + 20;
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 22.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_conv_modal_open = 0;

  if (g_conv_modal_just_opened) g_conv_modal_just_opened = 0;
  else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && !CheckCollisionPointRec(GetMousePosition(), mr))
    g_conv_modal_open = 0;
}

/* ========== Modal: SIPHON I/O Traffic Graph ========== */
static void nm_draw_io_modal(int W, int H) {
  DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
  int mw = 760;
  if (mw > W - 40) mw = W - 40;
  int mh = 430;
  if (mh > H - 60) mh = H - 60;
  int mx = (W - mw) / 2, my = (H - mh) / 2;
  Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
  DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

  int cx = mx + 14, cw = mw - 28, cy = my + 12;
  DrawTextC("I/O TRAFFIC GRAPH", cx, cy, 10, COLOR_TEXT);
  if (ui_btn_ghost((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f}, "x", 1, 1, 8) ||
      IsKeyPressed(KEY_ESCAPE)) {
    g_io_modal_open = 0;
    return;
  }
  cy += 24;
  DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 8;

  /* Unit & series toggles */
  int tx = cx;
  int w_p = ui_text_w("PACKETS", 7) + 16;
  int w_b = ui_text_w("BYTES / KB", 7) + 16;
  if (ui_toggle_chip((Rectangle){(float)tx, (float)cy, (float)w_p, 20.0f},
                     "PACKETS", !g_io_unit_bytes, COLOR_ACCENT2, 1, 7))
    g_io_unit_bytes = 0;
  tx += w_p + 5;
  if (ui_toggle_chip((Rectangle){(float)tx, (float)cy, (float)w_b, 20.0f},
                     "BYTES / KB", g_io_unit_bytes, COLOR_ACCENT2, 1, 7))
    g_io_unit_bytes = 1;
  tx += w_b + 14;

  struct { const char *lbl; int *flag; Color col; } ser[4] = {
    { "TCP",     &g_io_show_tcp, COLOR_SOFT_ORANGE },
    { "UDP",     &g_io_show_udp, COLOR_ACCENT2 },
    { "TLS/WEB", &g_io_show_web, COLOR_GREEN },
    { "DNS",     &g_io_show_dns, COLOR_YELLOW },
  };
  for (int i = 0; i < 4; i++) {
    int sw = ui_text_w(ser[i].lbl, 7) + 14;
    if (ui_toggle_chip((Rectangle){(float)tx, (float)cy, (float)sw, 20.0f},
                       ser[i].lbl, *ser[i].flag, ser[i].col, 1, 7))
      *ser[i].flag = !(*ser[i].flag);
    tx += sw + 5;
  }

  char sum_s[64], tb[24];
  nm_fmt_bytes(g_io_graph.total_bytes, tb, sizeof(tb));
  snprintf(sum_s, sizeof(sum_s), "%u pkts · %s · %.1fs/bin",
           g_io_graph.total_pkts, tb, g_io_graph.bucket_sec);
  int sum_w = ui_text_w(sum_s, 7);
  if (cx + cw - sum_w > tx + 8)
    DrawTextC(sum_s, cx + cw - sum_w, cy + 5, 7, COLOR_TEXT_DIM);
  cy += 28;

  int gh = (my + mh - 52) - cy;
  if (gh < 140) gh = 140;
  Rectangle gr = {(float)cx, (float)cy, (float)cw, (float)gh};
  DrawRectangleRounded(gr, 0.03f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(gr, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

  int nb = g_io_graph.bucket_count;
  if (nb <= 0 || g_io_graph.total_pkts == 0) {
    DrawTextC("No traffic data in current SIPHON view.", cx + 14, cy + 16, 8, COLOR_TEXT_DIM);
  } else {
    int pad_l = 52, pad_r = 14, pad_t = 16, pad_b = 26;
    int px = cx + pad_l;
    int py = cy + pad_t;
    int pw = cw - pad_l - pad_r;
    int ph = gh - pad_t - pad_b;
    double max_val = g_io_unit_bytes ? (double)g_io_graph.max_bytes : (double)g_io_graph.max_pkts;
    if (max_val < 1.0) max_val = 1.0;

    /* Horizontal grid lines + Y axis labels */
    for (int g = 0; g <= 4; g++) {
      int gy = py + ph - (ph * g) / 4;
      DrawLine(px, gy, px + pw, gy, ui_alpha(COLOR_BORDER, g == 0 ? 150 : 60));
      char ylbl[24];
      double v = max_val * ((double)g / 4.0);
      if (g_io_unit_bytes) nm_fmt_bytes((uint64_t)v, ylbl, sizeof(ylbl));
      else                 snprintf(ylbl, sizeof(ylbl), "%.0f", v);
      int yw = ui_text_w(ylbl, 7);
      DrawTextC(ylbl, px - yw - 6, gy - 4, 7, COLOR_TEXT_DIM);
    }

    /* All-traffic translucent bars */
    float step = (float)pw / (float)nb;
    float bar_w = step > 3.0f ? (step - 1.5f) : step;
    if (bar_w < 1.5f) bar_w = 1.5f;
    for (int i = 0; i < nb; i++) {
      double v = g_io_unit_bytes ? (double)g_io_graph.buckets[i].bytes_all
                                 : (double)g_io_graph.buckets[i].pkts_all;
      float bh = (float)((v / max_val) * (double)ph);
      if (bh > 0.5f) {
        DrawRectangle((int)(px + i * step), (int)(py + ph - bh),
                      (int)bar_w, (int)bh, ui_alpha(COLOR_TEXT_SEC, 42));
      }
    }

    /* Overlay protocol polylines */
    for (int s = 0; s < 4; s++) {
      if (!(*ser[s].flag)) continue;
      for (int i = 1; i < nb; i++) {
        double v0 = 0.0, v1 = 0.0;
        const SiphonIoBucket *b0 = &g_io_graph.buckets[i - 1];
        const SiphonIoBucket *b1 = &g_io_graph.buckets[i];
        if (s == 0) { v0 = g_io_unit_bytes ? (double)b0->bytes_tcp : (double)b0->pkts_tcp;
                      v1 = g_io_unit_bytes ? (double)b1->bytes_tcp : (double)b1->pkts_tcp; }
        else if (s == 1) { v0 = g_io_unit_bytes ? (double)b0->bytes_udp : (double)b0->pkts_udp;
                           v1 = g_io_unit_bytes ? (double)b1->bytes_udp : (double)b1->pkts_udp; }
        else if (s == 2) { v0 = g_io_unit_bytes ? (double)b0->bytes_web : (double)b0->pkts_web;
                           v1 = g_io_unit_bytes ? (double)b1->bytes_web : (double)b1->pkts_web; }
        else             { v0 = g_io_unit_bytes ? (double)b0->bytes_dns : (double)b0->pkts_dns;
                           v1 = g_io_unit_bytes ? (double)b1->bytes_dns : (double)b1->pkts_dns; }
        Vector2 p0 = { (float)px + ((float)(i - 1) + 0.5f) * step, (float)(py + ph) - (float)((v0 / max_val) * ph) };
        Vector2 p1 = { (float)px + ((float)i + 0.5f) * step,       (float)(py + ph) - (float)((v1 / max_val) * ph) };
        DrawLineEx(p0, p1, 1.8f, ser[s].col);
      }
    }

    /* X axis start / mid / end time labels */
    int idxs[3] = { 0, nb / 2, nb - 1 };
    for (int k = 0; k < 3; k++) {
      if (k == 1 && nb < 4) continue;
      if (k == 2 && nb < 2) continue;
      time_t ts = (time_t)g_io_graph.buckets[idxs[k]].t_start;
      struct tm tmv;
      char tbuf[24] = "0s";
      if (ts > 100000 && localtime_r(&ts, &tmv))
        snprintf(tbuf, sizeof(tbuf), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
      else
        snprintf(tbuf, sizeof(tbuf), "+%.0fs", g_io_graph.buckets[idxs[k]].t_start - g_io_graph.t_min);
      int tw = ui_text_w(tbuf, 7);
      int lx = px + (int)((float)idxs[k] * step);
      if (k == 2) lx = px + pw - tw;
      else if (k == 1) lx -= tw / 2;
      DrawTextC(tbuf, lx, py + ph + 8, 7, COLOR_TEXT_DIM);
    }

    /* Interactive hover crosshair + tooltip */
    Vector2 mp = GetMousePosition();
    Rectangle plot_r = {(float)px, (float)py, (float)pw, (float)ph};
    if (CheckCollisionPointRec(mp, plot_r)) {
      int bi = (int)((mp.x - (float)px) / step);
      if (bi < 0) bi = 0;
      if (bi >= nb) bi = nb - 1;
      float hx = (float)px + ((float)bi + 0.5f) * step;
      DrawLine((int)hx, py, (int)hx, py + ph, ui_alpha(COLOR_ACCENT, 170));
      const SiphonIoBucket *bk = &g_io_graph.buckets[bi];
      char bt[24], tip[140];
      nm_fmt_bytes(bk->bytes_all, bt, sizeof(bt));
      snprintf(tip, sizeof(tip), "+%.0fs: %u pkts (%s) · TCP:%u UDP:%u WEB:%u DNS:%u",
               bk->t_start - g_io_graph.t_min, bk->pkts_all, bt,
               bk->pkts_tcp, bk->pkts_udp, bk->pkts_web, bk->pkts_dns);
      int tip_w = ui_text_w(tip, 7) + 16;
      int tip_x = (int)hx + 8;
      if (tip_x + tip_w > cx + cw - 6) tip_x = (int)hx - tip_w - 8;
      if (tip_x < px + 4) tip_x = px + 4;
      Rectangle tr = {(float)tip_x, (float)(py + 6), (float)tip_w, 20.0f};
      DrawRectangleRounded(tr, 0.2f, 4, (Color){18, 18, 22, 235});
      DrawRectangleRoundedLinesEx(tr, 0.2f, 4, 1.0f, ui_alpha(COLOR_ACCENT2, 160));
      DrawTextC(tip, tip_x + 8, py + 11, 7, COLOR_TEXT);
    }
  }

  int by = my + mh - 36;
  int clw = ui_text_w("CLOSE", 8) + 20;
  if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 22.0f},
                    "CLOSE", COLOR_TEXT_SEC, 1, 8))
    g_io_modal_open = 0;

  if (g_io_modal_just_opened) g_io_modal_just_opened = 0;
  else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && !CheckCollisionPointRec(GetMousePosition(), mr))
    g_io_modal_open = 0;
}
