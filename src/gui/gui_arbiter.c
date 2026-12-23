/*
 * gui_arbiter.c — ARBITER (Site Engelleme, Hiz Sinirlama ve Ziyaret Gecmisi)
 *
 * Ashwire arayuz modulu — Sonar/Audit 2-bolgeli tasarim dili:
 *   Ust  : Yalin subtab_bar (BLOCKLIST · RATE LIMITER · HISTORY)
 *   Sol  : Paylasilan ARBITER motor kontrolu (ACIK/KAPALI, RAW/iptables,
 *          Sinkhole/RST/ICMP/DROP telemetrisi) + ortak Hedef IP secimi
 *   Sag  : Aktif alt sekmenin calisma alani:
 *            - BLOCKLIST    : Kural olusturma (Site/Mod/Sinkhole) + Siteler/IP'ler
 *                             gorunum gecisli aktif kurallar (mod + hit sayaci)
 *            - RATE LIMITER : Hiz siniri + hizli on-ayarlar + tc/HTB tablosu
 *            - HISTORY      : Yontem filtreli canli gozlemler + olay gecmisi
 */
#include "gui_internal.h"
#include "arbiter_backend.h"

#define ARB_UI_SEL_MAX 128

typedef struct {
  char ip[ARB_IP_LEN];
  char domain[ARB_DOMAIN_LEN];
} DecUiOp;

typedef struct {
  platform_mutex_t lock;
  int lock_init;
  platform_thread_t th;
  int thread_live;
  volatile int active;
  volatile int cancel;
  volatile int done;
  int op;                    /* 0 = uygula, 1 = kaldir */
  int mode;
  int total;
  volatile int processed;
  volatile int ok;
  volatile int skipped;
  volatile int failed;
  DecUiOp *ops;
  char current[ARB_IP_LEN + ARB_DOMAIN_LEN + 8];
  double started;
} DecUiJob;

/* ===== Modul durumu ===== */
static int   g_dec_subtab    = 0; /* 0=blocklist 1=ratelimit 2=history 3=gateway/doh */
static int   g_dec_gw_type   = ARB_BACKEND_AUTO;
static char  g_dec_gw_ep[256]   = "";
static char  g_dec_gw_user[96]  = "";
static char  g_dec_gw_pass[128] = "";
static char  g_dec_gw_tok[256]  = "";
static int   g_dec_gw_tls_ver   = 1;
static int   g_dec_gw_edit      = 0; /* 1=ep 2=user 3=pass 4=tok */
static float g_dec_gw_scroll    = 0.0f;
static int   g_dec_blk_view  = 0; /* 0=Siteler, 1=IP'ler */
static char  g_dec_domain[ARB_DOMAIN_LEN] = {0};
static int   g_dec_domain_active = 0;
static int   g_dec_mode      = ARB_MODE_BOTH;
static char  g_dec_sinkhole[ARB_IP_LEN] = "0.0.0.0";
static int   g_dec_sinkhole_active = 0;

static char  g_dec_sel_ips[ARB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_sel_count = 0;
static char  g_dec_ip_filter[64] = {0};
static int   g_dec_ip_filter_active = 0;
static float g_dec_scroll_ips = 0.0f;

static char  g_dec_dom_filter[64] = {0};
static int   g_dec_dom_filter_active = 0;
static float g_dec_scroll_doms = 0.0f;
static char  g_dec_open_dom[ARB_DOMAIN_LEN] = {0};
static char  g_dec_unb_ips[ARB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_unb_count = 0;

static char  g_dec_vis_filter[64] = {0};
static int   g_dec_vis_filter_active = 0;
static int   g_dec_hist_method = 0; /* 0=Tumu, 1=DNS, 2=SNI/HTTP, 3=QUIC, 4=Engelli */
static float g_dec_hist_scroll = 0.0f;
static int   g_dec_hist_sel = 0;    /* 0=Tum IP'ler, >0=g_mon_ips[sel-1] */

static char  g_dec_status[224] = {0};
static double g_dec_status_ts = 0.0;

static ArbiterRule g_dec_rules_snap[ARB_MAX_RULES];
static int         g_dec_snap_n = 0;
static char        g_dec_dom_list[ARB_MAX_RULES][ARB_DOMAIN_LEN];
static char        g_dec_rule_ips[ARB_MAX_RULES][ARB_IP_LEN];
static DecUiJob    g_dec_job = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* Rate Limiter durumu */
static ArbiterRateLimitRule g_dec_rl_snap[ARB_RL_MAX];
static int   g_dec_rl_n = 0;
static int   g_dec_rl_total = 0;
static char  g_dec_rl_down[16] = "20";
static char  g_dec_rl_up[16]   = "5";
static int   g_dec_rl_down_active = 0;
static int   g_dec_rl_up_active   = 0;
static float g_dec_rl_scroll = 0.0f;

/* Motor istatistik onbellegi */
static ArbiterStats g_arb_stats;
static double       g_arb_stats_ts = -10.0;

/* History + Blocklist genisleme durumu */
#define DUI_EXP_MAX    64
#define DUI_EXP_STEP   20
#define DUI_EXP_INDENT 28
#define DUI_EXP_LINE_H 18
#define DUI_EXP_HEAD_H 16
#define DUI_EXP_PAD    6

typedef struct {
  char ip[MAX_IP_LEN];
  char domain[ARB_DOMAIN_LEN];
  int  shown;
} DecUiExp;

static DecUiExp g_dec_exp[DUI_EXP_MAX];
static int      g_dec_exp_count = 0;
static int      g_dec_hrow[ARB_OBS_MAX];
static int      g_dec_hrow_rh[ARB_OBS_MAX];

static DecUiExp g_blk_exp[DUI_EXP_MAX];
static int      g_blk_exp_n = 0;

/* ===== Yardimcilar ===== */
static void dui_unfocus_all(void) {
  g_dec_domain_active     = 0;
  g_dec_sinkhole_active   = 0;
  g_dec_ip_filter_active  = 0;
  g_dec_dom_filter_active = 0;
  g_dec_vis_filter_active = 0;
  g_dec_rl_down_active    = 0;
  g_dec_rl_up_active      = 0;
  g_dec_gw_edit           = 0;
}

static void dui_status_set(const char *msg) {
  if (!msg) msg = "";
  snprintf(g_dec_status, sizeof(g_dec_status), "%s", msg);
  g_dec_status_ts = GetTime();
}

static void dui_statusf(const char *fmt, ...) {
  char b[sizeof(g_dec_status)];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  dui_status_set(b);
}

static void dui_trim(char *s) {
  if (!s) return;
  char *p = s;
  while (*p && isspace((unsigned char)*p)) p++;
  if (p != s) memmove(s, p, strlen(p) + 1);
  int n = (int)strlen(s);
  while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static void dui_lower(char *s) {
  if (!s) return;
  for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static int dui_ci_contains(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int dui_in_monitor(const char *ip) {
  if (!ip || !ip[0]) return 0;
  for (int i = 0; i < g_mon_count; i++)
    if (strcmp(g_mon_ips[i], ip) == 0) return 1;
  return 0;
}

static int dui_sel_has(const char *ip) {
  for (int i = 0; i < g_dec_sel_count; i++)
    if (strcmp(g_dec_sel_ips[i], ip) == 0) return 1;
  return 0;
}

static int dui_sel_add(const char *ip) {
  if (!ip || !ip[0] || dui_sel_has(ip)) return 0;
  if (g_dec_sel_count >= ARB_UI_SEL_MAX) return -1;
  snprintf(g_dec_sel_ips[g_dec_sel_count], MAX_IP_LEN, "%.45s", ip);
  g_dec_sel_count++;
  return 1;
}

void gui_arbiter_focus_ip(const char *ip) {
  if (!ip || !ip[0]) return;
  g_dec_sel_count = 0;
  dui_sel_add(ip);
  g_active_tab = TAB_ARBITER;
}

static void dui_sel_del(const char *ip) {
  for (int i = 0; i < g_dec_sel_count; i++) {
    if (strcmp(g_dec_sel_ips[i], ip) != 0) continue;
    for (int k = i; k < g_dec_sel_count - 1; k++)
      strcpy(g_dec_sel_ips[k], g_dec_sel_ips[k + 1]);
    g_dec_sel_count--;
    return;
  }
}

static int dui_unb_has(const char *ip) {
  for (int i = 0; i < g_dec_unb_count; i++)
    if (strcmp(g_dec_unb_ips[i], ip) == 0) return 1;
  return 0;
}

static void dui_unb_toggle(const char *ip) {
  for (int i = 0; i < g_dec_unb_count; i++) {
    if (strcmp(g_dec_unb_ips[i], ip) != 0) continue;
    for (int k = i; k < g_dec_unb_count - 1; k++)
      strcpy(g_dec_unb_ips[k], g_dec_unb_ips[k + 1]);
    g_dec_unb_count--;
    return;
  }
  if (g_dec_unb_count >= ARB_UI_SEL_MAX) return;
  snprintf(g_dec_unb_ips[g_dec_unb_count], MAX_IP_LEN, "%.45s", ip);
  g_dec_unb_count++;
}

static void dui_prune_sel(void) {
  int w = 0;
  for (int i = 0; i < g_dec_sel_count; i++) {
    if (!dui_in_monitor(g_dec_sel_ips[i])) continue;
    if (w != i) strcpy(g_dec_sel_ips[w], g_dec_sel_ips[i]);
    w++;
  }
  g_dec_sel_count = w;
}

static int dui_sel_count_cur(void) {
  int n = 0;
  for (int i = 0; i < g_mon_count; i++)
    if (dui_sel_has(g_mon_ips[i])) n++;
  return n;
}

static int dui_snap_rules(void) {
  int n = 0, rc = arbiter_rule_count();
  if (rc > ARB_MAX_RULES) rc = ARB_MAX_RULES;
  for (int i = 0; i < rc && n < ARB_MAX_RULES; i++)
    if (arbiter_get_rule(i, &g_dec_rules_snap[n]) == 0) n++;
  g_dec_snap_n = n;
  return n;
}

static int dui_ip_site_count(const char *ip) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].ip, ip) == 0) n++;
  return n;
}

static unsigned long dui_ip_hit_sum(const char *ip) {
  unsigned long h = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].ip, ip) == 0) h += g_dec_rules_snap[i].hits;
  return h;
}

static int dui_dom_ip_count(const char *dom) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].domain, dom) == 0) n++;
  return n;
}

static unsigned long dui_dom_hit_sum(const char *dom) {
  unsigned long h = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].domain, dom) == 0) h += g_dec_rules_snap[i].hits;
  return h;
}

static int dui_cmp_dom(const void *a, const void *b) {
  return strcmp((const char *)a, (const char *)b);
}

static int dui_dom_list_build(void) {
  int c = 0;
  for (int i = 0; i < g_dec_snap_n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_dec_dom_list[k], g_dec_rules_snap[i].domain) == 0) { f = 1; break; }
    if (f) continue;
    snprintf(g_dec_dom_list[c], ARB_DOMAIN_LEN, "%s", g_dec_rules_snap[i].domain);
    c++;
  }
  qsort(g_dec_dom_list, (size_t)c, ARB_DOMAIN_LEN, dui_cmp_dom);
  return c;
}

static int dui_rule_ip_list_build(void) {
  int c = 0;
  for (int i = 0; i < g_dec_snap_n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_dec_rule_ips[k], g_dec_rules_snap[i].ip) == 0) { f = 1; break; }
    if (f) continue;
    snprintf(g_dec_rule_ips[c], ARB_IP_LEN, "%.45s", g_dec_rules_snap[i].ip);
    c++;
  }
  qsort(g_dec_rule_ips, (size_t)c, ARB_IP_LEN, dui_cmp_dom);
  return c;
}

static const char *dui_mode_label(int mode) {
  if (mode == ARB_MODE_SINKHOLE) return "DNS";
  if (mode == ARB_MODE_RST)      return "RST";
  return "BOTH";
}

static Color dui_mode_color(int mode) {
  if (mode == ARB_MODE_SINKHOLE) return COLOR_SOFT_ORANGE;
  if (mode == ARB_MODE_RST)      return COLOR_ORANGE;
  return COLOR_RED;
}

/* ---- Arka plan islem (birebir korunur) ---- */
static void *dui_job_worker(void *arg) {
  DecUiJob *j = (DecUiJob *)arg;
  for (int i = 0; i < j->total; i++) {
    if (j->cancel) break;
    DecUiOp *o = &j->ops[i];
    platform_mutex_lock(&j->lock);
    snprintf(j->current, sizeof(j->current), "%s → %s", o->domain, o->ip);
    platform_mutex_unlock(&j->lock);

    if (j->op == 0) {
      int existed = (arbiter_find_rule(o->ip, o->domain) >= 0);
      int r = arbiter_add_rule(o->ip, o->domain, j->mode);
      if (r >= 0) {
        if (existed) __sync_add_and_fetch(&j->skipped, 1);
        else __sync_add_and_fetch(&j->ok, 1);
      } else {
        __sync_add_and_fetch(&j->failed, 1);
      }
    } else {
      int idx = arbiter_find_rule(o->ip, o->domain);
      if (idx >= 0) {
        if (arbiter_remove_rule(idx) == 0)
          __sync_add_and_fetch(&j->ok, 1);
        else
          __sync_add_and_fetch(&j->failed, 1);
      } else {
        __sync_add_and_fetch(&j->skipped, 1);
      }
    }
    __sync_add_and_fetch(&j->processed, 1);
  }
  platform_mutex_lock(&j->lock);
  j->done = 1;
  j->active = 0;
  platform_mutex_unlock(&j->lock);
  return NULL;
}

static int dui_job_launch(DecUiOp *ops, int total, int op, int mode) {
  if (!g_dec_job.lock_init) {
    platform_mutex_init(&g_dec_job.lock);
    g_dec_job.lock_init = 1;
  }
  g_dec_job.ops = ops;
  g_dec_job.total = total;
  g_dec_job.op = op;
  g_dec_job.mode = mode;
  g_dec_job.processed = 0;
  g_dec_job.ok = 0;
  g_dec_job.skipped = 0;
  g_dec_job.failed = 0;
  g_dec_job.cancel = 0;
  g_dec_job.done = 0;
  g_dec_job.active = 1;
  g_dec_job.started = GetTime();
  g_dec_job.current[0] = '\0';

  if (platform_thread_create(&g_dec_job.th, dui_job_worker, &g_dec_job) != 0) {
    free(ops);
    g_dec_job.ops = NULL;
    g_dec_job.active = 0;
    g_dec_job.total = 0;
    dui_status_set("Failed to start background task.");
    return -1;
  }
  g_dec_job.thread_live = 1;
  dui_statusf("%s started (0/%d)...", op ? "Unblock" : "Block", total);
  return 0;
}

static void dui_job_reap(void) {
  if (!g_dec_job.thread_live || !g_dec_job.done) return;
  platform_thread_join(g_dec_job.th);

  int op, ok, skipped, failed, processed, total, canceled;
  platform_mutex_lock(&g_dec_job.lock);
  op        = g_dec_job.op;
  ok        = g_dec_job.ok;
  skipped   = g_dec_job.skipped;
  failed    = g_dec_job.failed;
  processed = g_dec_job.processed;
  total     = g_dec_job.total;
  canceled  = g_dec_job.cancel;
  platform_mutex_unlock(&g_dec_job.lock);

  g_dec_job.thread_live = 0;
  g_dec_job.active = 0;
  free(g_dec_job.ops);
  g_dec_job.ops = NULL;

  if (canceled) {
    dui_statusf("Cancelled (%d/%d).", processed, total);
  } else if (op == 0) {
    dui_statusf("Blocked: %d added, %d existed, %d failed.",
                ok, skipped, failed);
  } else {
    dui_statusf("Removed: %d unblocked, %d not found, %d failed.",
                ok, skipped, failed);
  }
}

void dui_job_shutdown(void) {
  if (!g_dec_job.thread_live) return;
  g_dec_job.cancel = 1;
  platform_thread_join(g_dec_job.th);
  g_dec_job.thread_live = 0;
  g_dec_job.active = 0;
  free(g_dec_job.ops);
  g_dec_job.ops = NULL;
}

/* ---- Blocklist islemleri ---- */
static int dui_do_ban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("Operation in progress, please wait.");
    return -1;
  }
  char dom[ARB_DOMAIN_LEN];
  snprintf(dom, sizeof(dom), "%s", g_dec_domain);
  dui_trim(dom);
  dui_lower(dom);
  if (!dom[0]) {
    dui_status_set("Enter a domain or pattern first.");
    return -1;
  }
  int nip = dui_sel_count_cur();
  if (nip <= 0) {
    dui_status_set("Select at least one host IP on the left.");
    return -1;
  }
  if (arbiter_rule_count() >= ARB_MAX_RULES) {
    dui_statusf("Rule limit reached (%d).", ARB_MAX_RULES);
    return -1;
  }

  DecUiOp *ops = (DecUiOp *)malloc((size_t)nip * sizeof(DecUiOp));
  if (!ops) {
    dui_status_set("Out of memory.");
    return -1;
  }
  int k = 0;
  for (int i = 0; i < g_mon_count && k < nip; i++) {
    const char *ip = g_mon_ips[i];
    if (!dui_sel_has(ip)) continue;
    snprintf(ops[k].ip, ARB_IP_LEN, "%.45s", ip);
    snprintf(ops[k].domain, ARB_DOMAIN_LEN, "%s", dom);
    k++;
  }
  if (dui_job_launch(ops, k, 0, g_dec_mode) == 0) {
    snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%s", dom);
    g_dec_domain[0] = '\0';
  }
  return 0;
}

static int dui_do_unban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("Operation in progress, please wait.");
    return -1;
  }
  if (!g_dec_open_dom[0] || g_dec_unb_count <= 0) {
    dui_status_set("Check host IPs to unblock first.");
    return -1;
  }
  DecUiOp *ops = (DecUiOp *)malloc((size_t)g_dec_unb_count * sizeof(DecUiOp));
  if (!ops) {
    dui_status_set("Out of memory.");
    return -1;
  }
  for (int i = 0; i < g_dec_unb_count; i++) {
    snprintf(ops[i].ip, ARB_IP_LEN, "%.45s", g_dec_unb_ips[i]);
    snprintf(ops[i].domain, ARB_DOMAIN_LEN, "%s", g_dec_open_dom);
  }
  int n = g_dec_unb_count;
  if (dui_job_launch(ops, n, 1, g_dec_mode) == 0) g_dec_unb_count = 0;
  return 0;
}

static void dui_remove_one(const char *ip, const char *domain) {
  if (g_dec_job.thread_live) {
    dui_status_set("Operation in progress, please wait.");
    return;
  }
  int idx = arbiter_find_rule(ip, domain);
  if (idx < 0) {
    dui_status_set("Rule not found.");
    return;
  }
  if (arbiter_remove_rule(idx) == 0)
    dui_statusf("Removed %s -> %s.", domain, ip);
  else
    dui_status_set("Failed to remove rule.");
}

/* ---- Cizim kucuk yardimcilari ---- */
static int dui_check(Rectangle r, int on, Color col) {
  ui_textsel_register_btn(r);
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  DrawRectangleRounded(r, 0.25f, 3,
                       on ? ui_alpha(col, 68) : (Color){255, 255, 255, 10});
  DrawRectangleRoundedLinesEx(r, 0.25f, 3, 1.0f,
                              on ? col : ui_alpha(COLOR_BORDER, hov ? 220 : 155));
  if (on) {
    DrawLineEx((Vector2){r.x + 2.5f, r.y + r.height * 0.52f},
               (Vector2){r.x + r.width * 0.44f, r.y + r.height - 2.8f},
               1.6f, COLOR_TEXT);
    DrawLineEx((Vector2){r.x + r.width * 0.44f, r.y + r.height - 2.8f},
               (Vector2){r.x + r.width - 2.4f, r.y + 2.6f},
               1.6f, COLOR_TEXT);
  }
  return hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static void dui_chevron(float cx, float cy, int open, Color c) {
  if (open)
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx + 7.0f, cy},
                 (Vector2){cx + 3.5f, cy + 5.5f}, c);
  else
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx, cy + 7.0f},
                 (Vector2){cx + 5.5f, cy + 3.5f}, c);
}

static void dui_progress_bar(Rectangle r, float pct, Color col) {
  if (pct < 0) pct = 0;
  if (pct > 1) pct = 1;
  DrawRectangleRounded(r, 0.5f, 4, (Color){255, 255, 255, 16});
  if (pct > 0.001f)
    DrawRectangleRounded((Rectangle){r.x, r.y, r.width * pct, r.height},
                         0.5f, 4, col);
}

/* ---- Rate Limiter yardimcilari ---- */
static int dui_rl_find(const char *ip, ArbiterRateLimitRule *out) {
  for (int i = 0; i < g_dec_rl_n; i++) {
    if (strcmp(g_dec_rl_snap[i].target_ip, ip) != 0) continue;
    if (out) *out = g_dec_rl_snap[i];
    return 1;
  }
  return 0;
}

static void dui_rl_fmt(char *out, size_t n, int kbps) {
  if (kbps <= 0) snprintf(out, n, "Unlimited");
  else if (kbps >= 1000) snprintf(out, n, "%.1f Mbps", (double)kbps / 1000.0);
  else snprintf(out, n, "%d kbps", kbps);
}

static const char *dui_rl_err_short(int code) {
  switch (code) {
    case ARB_RL_ERR_TC:       return "no tc";
    case ARB_RL_ERR_IPTABLES: return "no iptables";
    case ARB_RL_ERR_IFACE:    return "no iface";
    case ARB_RL_ERR_IFB:      return "no ifb";
    case ARB_RL_ERR_ARGS:     return "bad IP";
    case ARB_RL_ERR_FULL:     return "table full";
    default:                  return "error";
  }
}

static int dui_rl_input_kbps(const char *txt) {
  double v = atof(txt);
  if (v < 0) v = 0;
  if (v > 100000.0) v = 100000.0;
  return (int)(v * 1000.0 + 0.5);
}

static int dui_rl_sel_limited(void) {
  int n = 0;
  ArbiterRateLimitRule r;
  for (int i = 0; i < g_mon_count; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (arbiter_ratelimit_get(g_mon_ips[i], &r) &&
        (r.down_kbps > 0 || r.up_kbps > 0)) n++;
  }
  return n;
}

static void dui_rl_apply_selected(void) {
  int dk = dui_rl_input_kbps(g_dec_rl_down);
  int uk = dui_rl_input_kbps(g_dec_rl_up);
  if (dk <= 0 && uk <= 0) {
    dui_status_set("Enter a download or upload limit (Mbps).");
    return;
  }
  const char *ips[ARB_UI_SEL_MAX];
  int n = 0;
  for (int i = 0; i < g_mon_count && n < ARB_UI_SEL_MAX; i++)
    if (dui_sel_has(g_mon_ips[i])) ips[n++] = g_mon_ips[i];
  if (n == 0) {
    dui_status_set("Select at least one host IP on the left.");
    return;
  }
  int rc = arbiter_ratelimit_apply_bulk(ips, n, dk, uk);
  if (rc == ARB_RL_OK)
    dui_statusf("Applied to %d hosts: DN %.1f / UP %.1f Mbps",
                n, dk / 1000.0, uk / 1000.0);
  else
    dui_statusf("Rate limit failed: %s", arbiter_ratelimit_strerror(rc));
}

static void dui_rl_remove_selected(void) {
  const char *ips[ARB_UI_SEL_MAX];
  int n = 0;
  ArbiterRateLimitRule r;
  for (int i = 0; i < g_mon_count && n < ARB_UI_SEL_MAX; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (!arbiter_ratelimit_get(g_mon_ips[i], &r)) continue;
    ips[n++] = g_mon_ips[i];
  }
  if (n == 0) {
    dui_status_set("No active limits on selected hosts.");
    return;
  }
  arbiter_ratelimit_remove_bulk(ips, n);
  dui_statusf("Removed rate limits from %d hosts.", n);
}

/* ---- Genisleme yardimcilari (Blocklist & History ayri) ---- */
static int blk_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_blk_exp_n; i++)
    if (strcmp(g_blk_exp[i].ip, ip) == 0 &&
        strcmp(g_blk_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int  dui_blk_ip_open(const char *ip)  { return blk_exp_find(ip, "") >= 0; }
static int  dui_blk_dom_open(const char *d)  { return blk_exp_find("", d) >= 0; }
static void blk_exp_toggle(const char *ip, const char *domain) {
  int i = blk_exp_find(ip, domain);
  if (i >= 0) {
    for (int k = i; k < g_blk_exp_n - 1; k++) g_blk_exp[k] = g_blk_exp[k + 1];
    g_blk_exp_n--;
    return;
  }
  if (g_blk_exp_n >= DUI_EXP_MAX) {
    for (int k = 1; k < g_blk_exp_n; k++) g_blk_exp[k - 1] = g_blk_exp[k];
    g_blk_exp_n--;
  }
  DecUiExp *e = &g_blk_exp[g_blk_exp_n++];
  memset(e, 0, sizeof(*e));
  snprintf(e->ip, sizeof(e->ip), "%.45s", ip);
  snprintf(e->domain, sizeof(e->domain), "%.159s", domain);
}
static void dui_blk_ip_toggle(const char *ip) { blk_exp_toggle(ip, ""); }
static void dui_blk_dom_toggle(const char *d) { blk_exp_toggle("", d); }

static int dui_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_dec_exp_count; i++)
    if (strcmp(g_dec_exp[i].ip, ip) == 0 &&
        strcmp(g_dec_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int  dui_exp_has(const char *ip, const char *domain)   { return dui_exp_find(ip, domain) >= 0; }
static int  dui_exp_shown(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  return i >= 0 ? g_dec_exp[i].shown : 0;
}
static void dui_exp_clear(void) { g_dec_exp_count = 0; }
static void dui_exp_toggle(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i >= 0) {
    for (int k = i; k < g_dec_exp_count - 1; k++) g_dec_exp[k] = g_dec_exp[k + 1];
    g_dec_exp_count--;
    return;
  }
  if (g_dec_exp_count >= DUI_EXP_MAX) {
    for (int k = 1; k < g_dec_exp_count; k++) g_dec_exp[k - 1] = g_dec_exp[k];
    g_dec_exp_count--;
  }
  DecUiExp *e = &g_dec_exp[g_dec_exp_count++];
  memset(e, 0, sizeof(*e));
  snprintf(e->ip, sizeof(e->ip), "%.45s", ip);
  snprintf(e->domain, sizeof(e->domain), "%.159s", domain);
  e->shown = DUI_EXP_STEP;
}
static void dui_exp_more(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i >= 0 && g_dec_exp[i].shown < ARBITER_OBS_EVENT_CAP)
    g_dec_exp[i].shown += DUI_EXP_STEP;
}
static int dui_exp_rows(int shown, int stored) {
  int rows = shown < stored ? shown : stored;
  return rows > 0 ? rows : 0;
}
static int dui_exp_detail_h(int stored, int shown, int hits) {
  int h = DUI_EXP_PAD + DUI_EXP_HEAD_H + dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  if (shown < stored) h += 22;
  if (hits > stored)  h += 14;
  return h + DUI_EXP_PAD;
}
static Rectangle dui_exp_more_rect(int x, int row_y, int stored, int shown) {
  int dy = row_y + 24;
  int by = dy + DUI_EXP_PAD + DUI_EXP_HEAD_H +
           dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  return (Rectangle){(float)(x + 10 + DUI_EXP_INDENT), (float)(by + 4),
                     148.0f, 17.0f};
}

static void dui_obs_time(char *out, size_t n, time_t ts) {
  if (ts <= 0) { snprintf(out, n, "-"); return; }
  time_t now = time(NULL);
  struct tm tv, nv;
  localtime_r(&ts, &tv);
  localtime_r(&now, &nv);
  if (tv.tm_year == nv.tm_year && tv.tm_yday == nv.tm_yday)
    strftime(out, n, "%H:%M:%S", &tv);
  else
    strftime(out, n, "%d.%m %H:%M", &tv);
}

static const char *dui_obs_method_label(ArbiterObsMethod m) {
  switch (m) {
    case ARBITER_OBS_METHOD_DNS:  return "DNS";
    case ARBITER_OBS_METHOD_QUIC: return "QUIC";
    case ARBITER_OBS_METHOD_SNI:
    default:                      return "TLS SNI";
  }
}

static Color dui_obs_method_color(ArbiterObsMethod m) {
  switch (m) {
    case ARBITER_OBS_METHOD_DNS:  return COLOR_SOFT_ORANGE;
    case ARBITER_OBS_METHOD_QUIC: return COLOR_ACCENT2;
    case ARBITER_OBS_METHOD_SNI:
    default:                      return COLOR_GREEN;
  }
}

static const char *dui_obs_kind_label(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return "DNS";
    case DOMAIN_KIND_QUIC: return "QUIC";
    case DOMAIN_KIND_HTTP: return "HTTP";
    case DOMAIN_KIND_SNI:  return "TLS SNI";
    default:               return "OBS";
  }
}

static Color dui_obs_kind_color(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return COLOR_SOFT_ORANGE;
    case DOMAIN_KIND_QUIC: return COLOR_ACCENT2;
    case DOMAIN_KIND_HTTP:
    case DOMAIN_KIND_SNI:  return COLOR_GREEN;
    default:               return COLOR_TEXT_DIM;
  }
}

/* ==================================================================
 *  SOL OMURGA: ARBITER MOTORU + PAYLASILAN HEDEF IP SECIMI
 * ================================================================== */
static int g_dec_tel_open = 0;  /* progressive disclosure: low-level engine telemetry */
static int g_dec_mode_open = 0; /* progressive disclosure: DNS/RST/Sinkhole options */

static void dui_draw_left_backbone(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, COLOR_BORDER_SUBTLE);

  int cx = x + UI_SPACE_4;
  int cw = w - UI_SPACE_4 * 2;
  int cy = y + UI_SPACE_3;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int en = arbiter_is_enabled();

  DrawTextBold("ARBITER", cx, cy, 12, 0.4f, COLOR_TEXT);
  {
    const char *st = en ? "Active" : "Paused";
    Color sc = en ? COLOR_OK : COLOR_RED;
    int stw = ui_text_w(st, 7);
    int stx = x + w - UI_SPACE_4 - stw;
    if (en) draw_ember_dot((float)(stx - 9), (float)(cy + 7), 2.8f);
    else    DrawCircle(stx - 9, cy + 7, 2.5f, sc);
    DrawTextC(st, stx, cy + 2, 7, sc);
  }
  cy += 18;
  ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw, "Website Blocking & Speed Limits");
  cy += 20;

  {
    const char *mlbl = en ? "Pause Blocking" : "Enable Blocking";
    int mw = ui_text_w(mlbl, 8) + 26;
    if (mw > cw) mw = cw;
    Rectangle mbtn = {(float)cx, (float)cy, (float)mw, 26.0f};
    if (en ? ui_btn_danger(mbtn, mlbl, 1, 8) : ui_btn_primary(mbtn, mlbl, 1, 8)) {
      arbiter_set_enabled(!en);
      dui_status_set(en ? "Arbiter blocking paused." : "Arbiter blocking enabled.");
    }
  }
  cy += 34;

  /* Progressive disclosure: Engine Telemetry */
  {
    char khint[36];
    snprintf(khint, sizeof(khint), "%d active rules", g_dec_snap_n);
    Rectangle tr = {(float)cx, (float)cy, (float)cw, 24.0f};
    ui_collapsible_header(tr, "Engine Telemetry", khint, &g_dec_tel_open);
    ui_tooltip(tr, "Low-level firewall & packet injection counters (iptables, nftables, DNS sinkhole)");
    cy += 30;
  }

  if (g_dec_tel_open) {
    Rectangle mb = {(float)cx, (float)cy, (float)cw, 80.0f};
    DrawCardPanel(mb, COLOR_TERMINAL_BG, COLOR_BORDER_SUBTLE);

    int colw = (cw - 20) / 2;
    int c1x = cx + 8;
    int c2x = cx + 12 + colw;

    DrawCircle(c1x + 3, cy + 11, 2.5f, g_arb_stats.raw_ready ? COLOR_OK : COLOR_RED);
    DrawTextC("Raw Inject", c1x + 10, cy + 6, 7,
              g_arb_stats.raw_ready ? COLOR_OK : COLOR_RED);
    int nft_ok = arbiter_nft_available();
    int fw_any = (g_arb_stats.fw_ready || nft_ok);
    DrawCircle(c2x + 3, cy + 11, 2.5f, fw_any ? COLOR_OK : COLOR_RED);
    DrawTextC(nft_ok ? (g_arb_stats.fw_ready ? "IPT + NFT" : "nftables") : "iptables",
              c2x + 10, cy + 6, 7, fw_any ? COLOR_OK : COLOR_RED);

    DrawRectangle(cx + 6, cy + 21, cw - 12, 1, COLOR_BORDER_SUBTLE);

    char v1[24], v2[24], v3[24], v4[24], v5[24], v6[24];
    snprintf(v1, sizeof(v1), "%lu", g_arb_stats.sinkholed);
    snprintf(v2, sizeof(v2), "%lu", g_arb_stats.rst_sent);
    snprintf(v3, sizeof(v3), "%lu", g_arb_stats.icmp_sent);
    snprintf(v4, sizeof(v4), "%lu", g_arb_stats.fw_ip_rules);
    snprintf(v5, sizeof(v5), "%lu", g_arb_stats.fw_dns_rules);
    snprintf(v6, sizeof(v6), "%lu", g_arb_stats.observed);

    struct {
      const char *l1; const char *val1; Color col1;
      const char *l2; const char *val2; Color col2;
    } srows[3] = {
      { "DNS Blocks", v1, COLOR_SOFT_ORANGE, "TCP Reset", v2, COLOR_RED },
      { "QUIC Drop",  v3, COLOR_ACCENT2,     "IP Rules",  v4, COLOR_ORANGE },
      { "DNS Rules",  v5, COLOR_RED,         "Observed",  v6, COLOR_OK },
    };
    for (int i = 0; i < 3; i++) {
      int ry = cy + 27 + i * 17;
      DrawTextC(srows[i].l1, c1x, ry + 1, 7, COLOR_TEXT_DIM);
      DrawTextMono(srows[i].val1, c1x + colw - ui_mono_w(srows[i].val1, 8) - 4,
                   ry, 8, srows[i].col1);
      DrawTextC(srows[i].l2, c2x, ry + 1, 7, COLOR_TEXT_DIM);
      DrawTextMono(srows[i].val2, c2x + colw - ui_mono_w(srows[i].val2, 8) - 2,
                   ry, 8, srows[i].col2);
    }
    cy += 88;
  }

  int is_hist = (g_dec_subtab == 2);
  int nsel = dui_sel_count_cur();
  {
    char ihint[48];
    if (is_hist) {
      if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count)
        snprintf(ihint, sizeof(ihint), "%.20s", g_mon_ips[g_dec_hist_sel - 1]);
      else
        snprintf(ihint, sizeof(ihint), "All (%d)", g_mon_count);
    } else {
      snprintf(ihint, sizeof(ihint), "%d of %d selected", nsel, g_mon_count);
    }
    ui_section_header(cx, cy, cw,
                      is_hist ? "Filter by Device" : "Select Devices",
                      COLOR_ACCENT2, ihint,
                      (is_hist ? (g_dec_hist_sel > 0 ? COLOR_OK : COLOR_TEXT_MUTED)
                               : (nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_MUTED)));
  }
  cy += 18;

  {
    int has_f = (g_dec_ip_filter[0] != '\0');
    Rectangle clr = {(float)(cx + cw - 22), (float)cy, 22.0f, 23.0f};
    Rectangle sbox = {(float)cx, (float)cy, (float)(has_f ? cw - 26 : cw), 23.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), sbox)) {
        dui_unfocus_all();
        g_dec_ip_filter_active = 1;
      } else {
        g_dec_ip_filter_active = 0;
      }
    }
    GuiTextBox(sbox, g_dec_ip_filter, (int)sizeof(g_dec_ip_filter),
               g_dec_ip_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dec_ip_filter_active = 0;
    ui_placeholder(sbox, g_dec_ip_filter, g_dec_ip_filter_active != 0, "Search IP...", 0);
    if (has_f && ui_action_btn(clr, "X", COLOR_RED, 1, 8)) {
      g_dec_ip_filter[0] = '\0';
      g_dec_ip_filter_active = 0;
      g_dec_scroll_ips = 0;
    }
  }
  cy += 28;

  if (is_hist) {
    int aw = ui_text_w("All Watched Devices", 7) + 20;
    if (aw > cw) aw = cw;
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)aw, 21.0f},
                       "All Watched Devices", g_dec_hist_sel == 0,
                       COLOR_ACCENT2, 1, 7)) {
      g_dec_hist_sel = 0;
      g_dec_hist_scroll = 0;
    }
  } else {
    int w1 = ui_text_w("Select All", 7) + 18;
    int w2 = ui_text_w("Clear", 7) + 18;
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)w1, 21.0f},
                      "Select All", COLOR_ACCENT2, g_mon_count > 0, 7)) {
      g_dec_sel_count = 0;
      for (int i = 0; i < g_mon_count; i++) dui_sel_add(g_mon_ips[i]);
      dui_statusf("Selected %d devices.", dui_sel_count_cur());
    }
    if (ui_action_btn((Rectangle){(float)(cx + w1 + 6), (float)cy, (float)w2, 21.0f},
                      "Clear", COLOR_TEXT_DIM, g_dec_sel_count > 0, 7)) {
      g_dec_sel_count = 0;
      dui_status_set("Selection cleared.");
    }
  }
  cy += 26;

  /* IP liste kutusu */
  int foot_h = 20;
  int list_h = (y + h - foot_h) - cy;
  if (list_h < 60) list_h = 60;
  Rectangle area = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(area, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(area, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 115));

  int match_i[MON_LIST_MAX];
  int match_n = 0;
  for (int i = 0; i < g_mon_count; i++) {
    if (dui_ci_contains(g_mon_ips[i], g_dec_ip_filter)) match_i[match_n++] = i;
  }

  int row_h = 28;
  float content_h = (float)(match_n * row_h + 4);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_scroll_ips > max_sc) g_dec_scroll_ips = max_sc;
  if (g_dec_scroll_ips < 0) g_dec_scroll_ips = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_scroll_ips -= GetMouseWheelMove() * 28.0f;
    if (g_dec_scroll_ips < 0) g_dec_scroll_ips = 0;
    if (g_dec_scroll_ips > max_sc) g_dec_scroll_ips = max_sc;
  }

  BeginScissorModeScaled(cx + 1, cy + 1, max_sc > 0 ? (cw - 8) : (cw - 2),
                         list_h - 2);
  if (g_mon_count == 0) {
    ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                 "Watchlist is empty.");
    ui_clip_text(cx + 8, cy + 26, 7, ui_alpha(COLOR_TEXT_DIM, 160), cw - 16,
                 "Add hosts in Dashboard > Watchlist.");
  } else if (match_n == 0) {
    ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                 "No matching IPs.");
  }

  for (int vi = 0; vi < match_n; vi++) {
    int idx = match_i[vi];
    const char *ip = g_mon_ips[idx];
    int ry = cy + 2 + vi * row_h - (int)g_dec_scroll_ips;
    if (ry + row_h < cy || ry > cy + list_h) continue;

    int rw_row = cw - (max_sc > 0 ? 12 : 6);
    Rectangle row = {(float)(cx + 3), (float)ry, (float)rw_row,
                     (float)(row_h - 2)};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = is_hist ? (g_dec_hist_sel == idx + 1) : dui_sel_has(ip);

    if (sel) {
      Color sc = is_hist ? COLOR_GREEN : COLOR_ACCENT2;
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(sc, 26));
      DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f, ui_alpha(sc, 125));
      DrawRectangle((int)row.x + 1, ry + 4, 2, row_h - 10, sc);
    } else if (hov) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    } else if (vi & 1) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
    }

    int text_x = (int)row.x + 24;
    if (is_hist) {
      DrawCircle((int)row.x + 11, ry + 13, 2.5f,
                 sel ? COLOR_GREEN : COLOR_TEXT_DIM);
      text_x = (int)row.x + 20;
      if (hov && mclick) {
        g_dec_hist_sel = sel ? 0 : (idx + 1);
        g_dec_hist_scroll = 0;
      }
    } else {
      Rectangle cb = {row.x + 6, row.y + 6, 13.0f, 13.0f};
      int over_cb = CheckCollisionPointRec(GetMousePosition(), cb);
      if (dui_check(cb, sel, COLOR_ACCENT2) || (hov && mclick && !over_cb)) {
        if (sel) dui_sel_del(ip);
        else     dui_sel_add(ip);
      }
    }

    /* Sag durum rozetleri: ban sayisi + hiz limiti */
    int right_lim = (int)(row.x + row.width) - 5;
    ArbiterRateLimitRule rl;
    if (dui_rl_find(ip, &rl) && (rl.error != 0 || rl.down_kbps > 0 || rl.up_kbps > 0)) {
      char rlb[24];
      Color rlc;
      if (rl.error != 0) {
        snprintf(rlb, sizeof(rlb), "ERR");
        rlc = COLOR_RED;
      } else {
        int limk = rl.down_kbps > 0 ? rl.down_kbps : rl.up_kbps;
        if (limk >= 1000) snprintf(rlb, sizeof(rlb), "%.0fM", limk / 1000.0);
        else              snprintf(rlb, sizeof(rlb), "%dk", limk);
        rlc = rl.applied ? COLOR_GREEN : COLOR_ACCENT2;
      }
      int pw = ui_text_w(rlb, 7) + 10;
      right_lim -= pw;
      ui_pill_badge(right_lim, ry + 7, rlb, 7, rlc);
      right_lim -= 4;
    }

    int bcnt = dui_ip_site_count(ip);
    if (bcnt > 0) {
      char bb[24];
      snprintf(bb, sizeof(bb), "%d ban", bcnt);
      int pw = ui_text_w(bb, 7) + 10;
      right_lim -= pw;
      ui_pill_badge(right_lim, ry + 7, bb, 7, COLOR_RED);
      right_lim -= 4;
    }

    ui_clip_text(text_x, ry + 8, 9, sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                 right_lim - text_x, ip);
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)list_h,
                          content_h, &g_dec_scroll_ips);

  /* Alt durum mesaji */
  const char *fmsg = g_dec_status[0]
                         ? g_dec_status
                         : "Scope: Dashboard Watchlist";
  Color fcol = (g_dec_status[0] && (GetTime() - g_dec_status_ts < 8.0))
                   ? COLOR_ACCENT2
                   : COLOR_TEXT_DIM;
  ui_clip_text(cx, y + h - 14, 7, fcol, cw, fmsg);
}

/* ==================================================================
 *  ALT SEKME 0: BLOCKLIST (Kural Olusturma + Siteler/IP'ler Listesi)
 * ================================================================== */
static void dui_draw_blocklist_right(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int nsel   = dui_sel_count_cur();

  /* --- Top Card: Block a Website / Domain + Collapsible Advanced Blocking Options --- */
  int job_on = g_dec_job.thread_live;
  int top_h  = (g_dec_mode_open ? 128 : 96) + (job_on ? 28 : 0);
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)top_h},
                   COLOR_SURFACE, COLOR_BORDER_SUBTLE);

  int cx = x + UI_SPACE_4;
  int cw = w - UI_SPACE_4 * 2;
  {
    char hint[56];
    snprintf(hint, sizeof(hint),
             nsel > 0 ? "Applies to %d selected device(s)" : "Check devices on the left first", nsel);
    ui_section_header(cx, y + 12, cw, "Block a Website or Domain", COLOR_ACCENT, hint,
                      nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_MUTED);
  }

  int r1y = y + 34;
  int ban_w = ui_text_w("Block", 9) + 34;
  int lbl_w = 112;
  int in_x  = cx + lbl_w;
  int in_w  = cw - lbl_w - ban_w - 8;
  if (in_w < 100) in_w = 100;

  DrawTextC("Website / Rule:", cx, r1y + 7, 8, COLOR_TEXT_SEC);
  Rectangle in = {(float)in_x, (float)r1y, (float)in_w, 26.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), in)) {
      dui_unfocus_all();
      g_dec_domain_active = 1;
    } else {
      g_dec_domain_active = 0;
    }
  }
  int entered = GuiTextBox(in, g_dec_domain, (int)sizeof(g_dec_domain),
                           g_dec_domain_active != 0);
  ui_placeholder(in, g_dec_domain, g_dec_domain_active != 0,
                 "e.g. instagram.com, *.youtube.com, *tiktok*", 0);

  Rectangle bb = {(float)(in_x + in_w + 8), (float)r1y, (float)ban_w, 26.0f};
  if (ui_btn_primary(bb, "Block",
                     !job_on && nsel > 0 && g_dec_domain[0] != '\0', 9))
    dui_do_ban();
  if (entered && g_dec_domain[0] && nsel > 0) dui_do_ban();

  int r2y = r1y + 34;
  {
    const char *mcur = (g_dec_mode == ARB_MODE_SINKHOLE) ? "DNS Sinkhole"
                       : (g_dec_mode == ARB_MODE_RST ? "TCP Reset" : "DNS + Reset (recommended)");
    char msub[72];
    snprintf(msub, sizeof(msub), "%s · %s", mcur, g_dec_sinkhole);
    Rectangle mr = {(float)cx, (float)r2y, (float)cw, 22.0f};
    ui_collapsible_header(mr, "Blocking Method & Sinkhole IP", msub, &g_dec_mode_open);
    ui_tooltip(mr, "Advanced: choose how blocked connections are dropped (DNS Sinkhole vs TCP RST)");
  }
  int cur_y = r2y + 28;
  if (g_dec_mode_open) {
    DrawTextC("Method:", cx, cur_y + 5, 8, COLOR_TEXT_SEC);
    int modes[3]        = { ARB_MODE_SINKHOLE, ARB_MODE_RST, ARB_MODE_BOTH };
    const char *mlab[3] = { "DNS Only", "TCP Reset", "Both" };
    int mx = cx + lbl_w;
    for (int m = 0; m < 3; m++) {
      int mw = ui_text_w(mlab[m], 7) + 16;
      Rectangle r = {(float)mx, (float)cur_y, (float)mw, 22.0f};
      if (ui_toggle_chip(r, mlab[m], g_dec_mode == modes[m], COLOR_ACCENT2, 1, 7))
        g_dec_mode = modes[m];
      mx += mw + 6;
    }

    int sx = mx + 12;
    int slbl_w = ui_text_w("Redirect IP:", 8) + 8;
    if (sx + slbl_w + 114 <= x + w - 16) {
      DrawTextC("Redirect IP:", sx, cur_y + 5, 8, COLOR_TEXT_SEC);
      Rectangle sbox = {(float)(sx + slbl_w), (float)cur_y, 114.0f, 22.0f};
      if (mclick) {
        if (CheckCollisionPointRec(GetMousePosition(), sbox)) {
          dui_unfocus_all();
          g_dec_sinkhole_active = 1;
        } else {
          g_dec_sinkhole_active = 0;
        }
      }
      if (GuiTextBox(sbox, g_dec_sinkhole, (int)sizeof(g_dec_sinkhole),
                     g_dec_sinkhole_active != 0))
        arbiter_set_sinkhole_ip(g_dec_sinkhole);
    }
    cur_y += 30;
  }

  if (job_on) {
    int jy = cur_y;
    int processed = g_dec_job.processed;
    int total     = g_dec_job.total;
    float pct     = total > 0 ? (float)processed / (float)total : 0.0f;
    char cur[sizeof(g_dec_job.current)];
    platform_mutex_lock(&g_dec_job.lock);
    snprintf(cur, sizeof(cur), "%s", g_dec_job.current);
    platform_mutex_unlock(&g_dec_job.lock);

    char pb[280];
    snprintf(pb, sizeof(pb), "%d / %d  ·  %s", processed, total, cur);
    int cbtn_w = ui_text_w("Cancel", 7) + 16;
    ui_clip_text(cx, jy, 7, COLOR_TEXT_SEC, cw - cbtn_w - 10, pb);
    if (ui_btn_danger((Rectangle){(float)(cx + cw - cbtn_w), (float)(jy - 2),
                                  (float)cbtn_w, 20.0f},
                      "Cancel", 1, 7))
      g_dec_job.cancel = 1;
    dui_progress_bar((Rectangle){(float)cx, (float)(jy + 16),
                                 (float)(cw - cbtn_w - 10), 4.0f},
                     pct, COLOR_RED);
  }

  int ly = y + top_h + UI_SPACE_3;
  int lh = h - top_h - UI_SPACE_3;
  if (lh < 120) lh = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)ly, (float)w, (float)lh},
                   COLOR_SURFACE, COLOR_BORDER_SUBTLE);

  {
    int clr_w = ui_text_w("Clear All", 7) + 18;
    Rectangle clr_btn = {(float)(x + w - UI_SPACE_4 - clr_w), (float)(ly + 8),
                         (float)clr_w, 22.0f};
    if (ui_btn_danger(clr_btn, "Clear All",
                      !job_on && g_dec_snap_n > 0, 7)) {
      arbiter_clear_rules();
      g_blk_exp_n = 0;
      g_dec_open_dom[0] = '\0';
      g_dec_unb_count = 0;
      dui_status_set("Cleared all blocklist rules.");
    }

    int iw = ui_text_w("By Device", 7) + 16;
    int sw = ui_text_w("By Website", 7) + 16;
    Rectangle ib = {clr_btn.x - 8.0f - (float)iw, (float)(ly + 8), (float)iw, 22.0f};
    Rectangle sb = {ib.x - 4.0f - (float)sw, (float)(ly + 8), (float)sw, 22.0f};
    if (ui_toggle_chip(sb, "By Website", g_dec_blk_view == 0, COLOR_ACCENT2, 1, 7)) {
      g_dec_blk_view = 0;
      g_dec_scroll_doms = 0;
    }
    if (ui_toggle_chip(ib, "By Device", g_dec_blk_view == 1, COLOR_ACCENT2, 1, 7)) {
      g_dec_blk_view = 1;
      g_dec_scroll_doms = 0;
    }

    DrawTextBold("Blocked Websites & Rules", cx, ly + 11, 10, 0.3f, COLOR_TEXT);
    int bx = cx + ui_bold_w_sp("Blocked Websites & Rules", 10, 0.3f) + 8;
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", g_dec_snap_n);
    if (bx + ui_text_w(cnt, 7) + 14 < (int)sb.x)
      ui_pill_badge(bx, ly + 9, cnt, 7,
                    g_dec_snap_n > 0 ? COLOR_RED : COLOR_TEXT_DIM);
  }

  DrawRectangle(x + 6, ly + 31, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int sy = ly + 37;
  {
    int has_f = (g_dec_dom_filter[0] != '\0');
    Rectangle cl = {(float)(cx + cw - 22), (float)sy, 22.0f, 23.0f};
    Rectangle sr = {(float)cx, (float)sy, (float)(has_f ? cw - 26 : cw), 23.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), sr)) {
        dui_unfocus_all();
        g_dec_dom_filter_active = 1;
      } else {
        g_dec_dom_filter_active = 0;
      }
    }
    GuiTextBox(sr, g_dec_dom_filter, (int)sizeof(g_dec_dom_filter),
               g_dec_dom_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dec_dom_filter_active = 0;
    ui_placeholder(sr, g_dec_dom_filter, g_dec_dom_filter_active != 0,
                   g_dec_blk_view == 0 ? "Search blocked domains..." : "Search blocked IPs...", 0);
    if (has_f && ui_action_btn(cl, "X", COLOR_RED, 1, 8)) {
      g_dec_dom_filter[0] = '\0';
      g_dec_dom_filter_active = 0;
      g_dec_scroll_doms = 0;
    }
  }

  int list_top = sy + 28;
  int list_h   = (ly + lh - 10) - list_top;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)cx, (float)list_top, (float)cw, (float)list_h};
  DrawRectangleRounded(area, 0.02f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(area, 0.02f, 4, 1.0f, ui_alpha(COLOR_BORDER, 100));

  if (g_dec_blk_view == 0) {
    /* ---- SİTELER görünümü (domain bazlı gruplama) ---- */
    int ndom = dui_dom_list_build();
    int content_h = 6;
    for (int i = 0; i < ndom; i++) {
      const char *d = g_dec_dom_list[i];
      if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
      content_h += 30;
      if (dui_blk_dom_open(d)) {
        int c = dui_dom_ip_count(d);
        content_h += (c > 0 ? c : 1) * 26 + 32;
      }
    }
    float max_sc = (float)content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_dec_scroll_doms -= GetMouseWheelMove() * 28.0f;
      if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
      if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    }

    BeginScissorModeScaled(cx + 1, list_top + 1,
                           max_sc > 0 ? (cw - 8) : (cw - 2), list_h - 2);
    int yy = list_top + 3 - (int)g_dec_scroll_doms;
    if (ndom == 0) {
      ui_clip_text(cx + 10, list_top + 12, 8, COLOR_TEXT_DIM, cw - 20,
                   "No rules yet. Select hosts on the left, enter a domain above, and click BLOCK.");
    }

    int row_w = cw - (max_sc > 0 ? 12 : 6);
    for (int i = 0; i < ndom; i++) {
      const char *d = g_dec_dom_list[i];
      if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
      int open = dui_blk_dom_open(d);

      Rectangle row = {(float)(cx + 3), (float)yy, (float)row_w, 27.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      if (open) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_RED, 22));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f, ui_alpha(COLOR_RED, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      dui_chevron(row.x + 8.0f, (float)(yy + 10), open,
                  open ? COLOR_RED : COLOR_TEXT_DIM);

      int ipcnt = dui_dom_ip_count(d);
      unsigned long hsum = dui_dom_hit_sum(d);
      int rlim = (int)(row.x + row.width) - 8;

      char b[48];
      snprintf(b, sizeof(b), "%d IP", ipcnt);
      int ipw = ui_text_w(b, 7) + 10;
      rlim -= ipw;
      ui_pill_badge(rlim, yy + 7, b, 7, COLOR_TEXT_SEC);
      rlim -= 6;

      if (hsum > 0) {
        snprintf(b, sizeof(b), "%lu hits", hsum);
        int hw = ui_text_w(b, 7) + 10;
        rlim -= hw;
        ui_pill_badge(rlim, yy + 7, b, 7, COLOR_ACCENT2);
        rlim -= 6;
      }

      ui_clip_text((int)row.x + 22, yy + 8, 9, open ? COLOR_RED : COLOR_TEXT,
                   rlim - ((int)row.x + 22), d);

      if (hov && mclick) {
        dui_blk_dom_toggle(d);
        if (open) {
          if (strcmp(g_dec_open_dom, d) == 0) {
            g_dec_open_dom[0] = '\0';
            g_dec_unb_count = 0;
          }
        } else {
          snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%.159s", d);
          g_dec_unb_count = 0;
        }
      }
      yy += 30;
      if (!open) continue;

      /* Alt IP satirlari */
      int has_joker = 0;
      for (int k = 0; k < g_dec_snap_n; k++) {
        ArbiterRule r = g_dec_rules_snap[k];
        if (strcmp(r.domain, d) != 0) continue;
        if (strcmp(r.ip, "*") == 0) { has_joker = 1; continue; }

        Rectangle sr2 = {(float)(cx + 16), (float)yy, (float)(row_w - 16), 23.0f};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.14f, 4, (Color){255, 255, 255, 8});
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 17, ui_alpha(COLOR_RED, 140));

        Rectangle cb = {sr2.x + 8, sr2.y + 5, 13.0f, 13.0f};
        int on = (strcmp(g_dec_open_dom, d) == 0) && dui_unb_has(r.ip);
        int hit_cb = dui_check(cb, on, COLOR_ACCENT2);

        Rectangle kbtn = {sr2.x + sr2.width - 64, sr2.y + 3, 60.0f, 18.0f};
        int over_k = CheckCollisionPointRec(GetMousePosition(), kbtn);
        if (ui_action_btn(kbtn, "REMOVE", COLOR_RED, !job_on, 7)) {
          dui_remove_one(r.ip, r.domain);
          break;
        }

        int sub_lim = (int)kbtn.x - 6;
        const char *ml = dui_mode_label(r.mode);
        int mlw = ui_text_w(ml, 7) + 10;
        sub_lim -= mlw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, ml, 7, dui_mode_color(r.mode));
        sub_lim -= 6;

        snprintf(b, sizeof(b), "x%lu", r.hits);
        int htw = ui_text_w(b, 7) + 10;
        sub_lim -= htw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, b, 7,
                      r.hits > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
        sub_lim -= 8;

        if (dui_in_monitor(r.ip) && sub_lim - ((int)sr2.x + 28) > 130) {
          int mw = ui_text_w("watched", 7);
          sub_lim -= mw + 6;
          DrawTextC("watched", sub_lim, (int)sr2.y + 7, 7,
                    ui_alpha(COLOR_GREEN, 170));
        }

        ui_clip_text((int)sr2.x + 28, (int)sr2.y + 6, 9, COLOR_TEXT,
                     sub_lim - ((int)sr2.x + 28), r.ip);

        int hit_row = h2 && mclick && !over_k &&
                      !CheckCollisionPointRec(GetMousePosition(), cb);
        if (hit_cb || hit_row) {
          if (strcmp(g_dec_open_dom, d) != 0) {
            snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%.159s", d);
            g_dec_unb_count = 0;
          }
          dui_unb_toggle(r.ip);
        }
        yy += 26;
      }
      if (has_joker) {
        ui_clip_text(cx + 22, yy + 5, 8, COLOR_TEXT_DIM, row_w - 28,
                     "LAN-wide (*) rule active.");
        yy += 26;
      }

      int dom_active = (strcmp(g_dec_open_dom, d) == 0);
      int usel = dom_active ? g_dec_unb_count : 0;
      char ulbl[80];
      snprintf(ulbl, sizeof(ulbl), "UNBLOCK %d SELECTED HOSTS", usel);
      int uw = ui_text_w(ulbl, 7) + 24;
      if (uw > row_w - 20) uw = row_w - 20;
      if (ui_action_btn((Rectangle){(float)(cx + 16), (float)(yy + 3),
                                    (float)uw, 21.0f},
                        ulbl, COLOR_ACCENT2, !job_on && usel > 0, 7))
        dui_do_unban();
      yy += 32;
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + cw - 5), (float)list_top, 5.0f,
                            (float)list_h, (float)content_h, &g_dec_scroll_doms);
  } else {
    /* ---- IP'LER görünümü (IP bazlı gruplama) ---- */
    int nrip = dui_rule_ip_list_build();
    int content_h = 6;
    for (int i = 0; i < nrip; i++) {
      const char *ip = g_dec_rule_ips[i];
      if (!dui_ci_contains(ip, g_dec_dom_filter)) continue;
      content_h += 30;
      if (dui_blk_ip_open(ip)) {
        int c = dui_ip_site_count(ip);
        content_h += (c > 0 ? c : 1) * 26 + 6;
      }
    }
    float max_sc = (float)content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_dec_scroll_doms -= GetMouseWheelMove() * 28.0f;
      if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
      if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    }

    BeginScissorModeScaled(cx + 1, list_top + 1,
                           max_sc > 0 ? (cw - 8) : (cw - 2), list_h - 2);
    int yy = list_top + 3 - (int)g_dec_scroll_doms;
    if (nrip == 0) {
      ui_clip_text(cx + 10, list_top + 12, 8, COLOR_TEXT_DIM, cw - 20,
                   "No active rules on any host.");
    }

    int row_w = cw - (max_sc > 0 ? 12 : 6);
    for (int i = 0; i < nrip; i++) {
      const char *ip = g_dec_rule_ips[i];
      if (!dui_ci_contains(ip, g_dec_dom_filter)) continue;
      int open = dui_blk_ip_open(ip);

      Rectangle row = {(float)(cx + 3), (float)yy, (float)row_w, 27.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      if (open) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 22));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT2, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      dui_chevron(row.x + 8.0f, (float)(yy + 10), open,
                  open ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

      int scnt = dui_ip_site_count(ip);
      unsigned long hsum = dui_ip_hit_sum(ip);
      int rlim = (int)(row.x + row.width) - 8;

      char b[48];
      snprintf(b, sizeof(b), "%d domains", scnt);
      int sw = ui_text_w(b, 7) + 10;
      rlim -= sw;
      ui_pill_badge(rlim, yy + 7, b, 7, COLOR_RED);
      rlim -= 6;

      if (hsum > 0) {
        snprintf(b, sizeof(b), "%lu hits", hsum);
        int hw = ui_text_w(b, 7) + 10;
        rlim -= hw;
        ui_pill_badge(rlim, yy + 7, b, 7, COLOR_ACCENT2);
        rlim -= 6;
      }

      ui_clip_text((int)row.x + 22, yy + 8, 9, open ? COLOR_ACCENT2 : COLOR_TEXT,
                   rlim - ((int)row.x + 22), ip);

      if (hov && mclick) dui_blk_ip_toggle(ip);
      yy += 30;
      if (!open) continue;

      for (int k = 0; k < g_dec_snap_n; k++) {
        ArbiterRule r = g_dec_rules_snap[k];
        if (strcmp(r.ip, ip) != 0) continue;
        Rectangle sr2 = {(float)(cx + 16), (float)yy, (float)(row_w - 16), 23.0f};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.14f, 4, (Color){255, 255, 255, 8});
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 17, ui_alpha(COLOR_RED, 140));

        Rectangle kbtn = {sr2.x + sr2.width - 64, sr2.y + 3, 60.0f, 18.0f};
        if (ui_action_btn(kbtn, "REMOVE", COLOR_RED, !job_on, 7)) {
          dui_remove_one(r.ip, r.domain);
          break;
        }

        int sub_lim = (int)kbtn.x - 6;
        const char *ml = dui_mode_label(r.mode);
        int mlw = ui_text_w(ml, 7) + 10;
        sub_lim -= mlw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, ml, 7, dui_mode_color(r.mode));
        sub_lim -= 6;

        snprintf(b, sizeof(b), "x%lu", r.hits);
        int htw = ui_text_w(b, 7) + 10;
        sub_lim -= htw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, b, 7,
                      r.hits > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
        sub_lim -= 8;

        ui_clip_text((int)sr2.x + 10, (int)sr2.y + 6, 9, COLOR_TEXT,
                     sub_lim - ((int)sr2.x + 10), r.domain);
        yy += 26;
      }
      yy += 6;
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + cw - 5), (float)list_top, 5.0f,
                            (float)list_h, (float)content_h, &g_dec_scroll_doms);
  }
}

/* ==================================================================
 *  ALT SEKME 1: RATE LIMITER (Hiz On-Ayarlari + tc/HTB Tablosu)
 * ================================================================== */
static void dui_draw_ratelimit_right(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  char b[128], r1[32], r2[32];

  int nsel = dui_sel_count_cur();
  int nlim = dui_rl_sel_limited();
  int dk   = dui_rl_input_kbps(g_dec_rl_down);
  int uk   = dui_rl_input_kbps(g_dec_rl_up);

  int top_h = 118;
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)top_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  snprintf(b, sizeof(b), "%d selected · %d active limits", nsel, g_dec_rl_total);
  ui_section_header(cx, y + 10, cw, "BANDWIDTH LIMITER", COLOR_ACCENT2,
                    b, nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

  int r1y = y + 31;
  DrawTextC("Down:", cx, r1y + 6, 8, COLOR_TEXT_SEC);
  Rectangle din = {(float)(cx + 46), (float)r1y, 58.0f, 23.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), din)) {
      dui_unfocus_all();
      g_dec_rl_down_active = 1;
    } else {
      g_dec_rl_down_active = 0;
    }
  }
  GuiTextBox(din, g_dec_rl_down, (int)sizeof(g_dec_rl_down),
             g_dec_rl_down_active != 0);
  DrawTextC("Mbps", (int)(din.x + din.width) + 4, r1y + 7, 7, COLOR_TEXT_DIM);

  int ux = (int)(din.x + din.width) + 42;
  DrawTextC("Up:", ux, r1y + 6, 8, COLOR_TEXT_SEC);
  Rectangle uin = {(float)(ux + 28), (float)r1y, 58.0f, 23.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), uin)) {
      dui_unfocus_all();
      g_dec_rl_up_active = 1;
    } else {
      g_dec_rl_up_active = 0;
    }
  }
  GuiTextBox(uin, g_dec_rl_up, (int)sizeof(g_dec_rl_up),
             g_dec_rl_up_active != 0);
  DrawTextC("Mbps", (int)(uin.x + uin.width) + 4, r1y + 7, 7, COLOR_TEXT_DIM);

  int ax = (int)(uin.x + uin.width) + 44;
  char ulbl[32], klbl[32];
  snprintf(ulbl, sizeof(ulbl), "APPLY (%d)", nsel);
  snprintf(klbl, sizeof(klbl), "REMOVE (%d)", nlim);
  int uw = ui_text_w(ulbl, 8) + 20;
  int kw = ui_text_w(klbl, 8) + 20;
  int sw = ui_text_w("RESET ALL", 7) + 18;

  if (ui_action_btn((Rectangle){(float)ax, (float)r1y, (float)uw, 23.0f},
                    ulbl, COLOR_GREEN, nsel > 0 && (dk > 0 || uk > 0), 8))
    dui_rl_apply_selected();
  if (ui_action_btn((Rectangle){(float)(ax + uw + 6), (float)r1y, (float)kw, 23.0f},
                    klbl, COLOR_ACCENT2, nlim > 0, 8))
    dui_rl_remove_selected();
  if (ax + uw + 6 + kw + 8 + sw <= x + w - 12) {
    if (ui_action_btn((Rectangle){(float)(x + w - 12 - sw), (float)r1y,
                                  (float)sw, 23.0f},
                      "RESET ALL", COLOR_RED, g_dec_rl_total > 0, 7)) {
      arbiter_ratelimit_clear_all();
      dui_status_set("Cleared all bandwidth limits.");
    }
  }

  int r2y = r1y + 32;
  const char *plbl = "Presets (DN/UP):";
  DrawTextC(plbl, cx, r2y + 5, 7, COLOR_TEXT_DIM);
  static const struct { const char *lbl; const char *dn; const char *up; } presets[] = {
    { "1 / 0.5",   "1",   "0.5" },
    { "5 / 2",     "5",   "2"   },
    { "10 / 5",    "10",  "5"   },
    { "25 / 10",   "25",  "10"  },
    { "50 / 20",   "50",  "20"  },
    { "100 / 50",  "100", "50"  },
    { "200 / 100", "200", "100" },
  };
  int px = cx + ui_text_w(plbl, 7) + 8;
  int plim = x + w - 12;
  for (unsigned i = 0; i < sizeof(presets) / sizeof(presets[0]); i++) {
    int pw = ui_text_w(presets[i].lbl, 7) + 14;
    if (px + pw > plim) break;
    int act = (strcmp(g_dec_rl_down, presets[i].dn) == 0 &&
               strcmp(g_dec_rl_up, presets[i].up) == 0);
    if (ui_toggle_chip((Rectangle){(float)px, (float)r2y, (float)pw, 20.0f},
                       presets[i].lbl, act, COLOR_ACCENT2, 1, 7)) {
      snprintf(g_dec_rl_down, sizeof(g_dec_rl_down), "%s", presets[i].dn);
      snprintf(g_dec_rl_up, sizeof(g_dec_rl_up), "%s", presets[i].up);
    }
    px += pw + 4;
  }
  if (px + ui_text_w("Mbps", 7) + 4 <= plim)
    DrawTextC("Mbps", px + 2, r2y + 5, 7, COLOR_TEXT_DIM);

  ui_clip_text(cx, y + top_h - 18, 7, COLOR_TEXT_DIM, cw,
               "Down: gateway -> host (tc/HTB egress) · Up: host -> gateway (ifb0 ingress) · 0 = unlimited");

  int ly = y + top_h + 10;
  int lh = h - top_h - 10;
  if (lh < 120) lh = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)ly, (float)w, (float)lh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  {
    DrawRectangle(cx, ly + 11, 3, 10, COLOR_GREEN);
    DrawTextC("HOST RATE LIMITS", cx + 9, ly + 10, 9, COLOR_TEXT);
    int bx = cx + 9 + ui_text_w("HOST RATE LIMITS", 9) + 6;
    snprintf(b, sizeof(b), "%d active", g_dec_rl_total);
    ui_pill_badge(bx, ly + 8, b, 7,
                  g_dec_rl_total > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  }
  DrawRectangle(x + 6, ly + 31, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int hy = ly + 36;
  int c_ip  = cx + 6;
  int c_dn  = cx + 152;
  int c_up  = cx + 258;
  int c_st  = cx + 364;
  int c_act = x + w - 78;

  DrawTextC("TARGET IP", c_ip, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("DOWNLOAD", c_dn, hy, 7, COLOR_ACCENT2);
  DrawTextC("UPLOAD", c_up, hy, 7, COLOR_SOFT_ORANGE);
  if (c_st + 60 < c_act) DrawTextC("KERNEL STATUS", c_st, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("ACTION", c_act, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(x + 6, hy + 13, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int list_top = hy + 17;
  int list_h   = (ly + lh - 8) - list_top;
  if (list_h < 32) list_h = 32;

  int row_h = 30;
  float content_h = (float)(g_mon_count * row_h + 4);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_rl_scroll > max_sc) g_dec_rl_scroll = max_sc;
  if (g_dec_rl_scroll < 0) g_dec_rl_scroll = 0;

  Rectangle area = {(float)x, (float)list_top, (float)w, (float)list_h};
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_rl_scroll -= GetMouseWheelMove() * 30.0f;
    if (g_dec_rl_scroll < 0) g_dec_rl_scroll = 0;
    if (g_dec_rl_scroll > max_sc) g_dec_rl_scroll = max_sc;
  }

  BeginScissorModeScaled(x + 4, list_top, max_sc > 0 ? (w - 12) : (w - 8), list_h);
  if (g_mon_count == 0) {
    ui_clip_text(cx + 6, list_top + 10, 8, COLOR_TEXT_DIM, cw - 12,
                 "Watchlist is empty — add hosts in Dashboard and select IPs on the left.");
  }

  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    int ry = list_top + 2 + i * row_h - (int)g_dec_rl_scroll;
    if (ry + row_h < list_top || ry > list_top + list_h) continue;

    int row_w = w - (max_sc > 0 ? 18 : 12);
    Rectangle row = {(float)(x + 6), (float)ry, (float)row_w, (float)(row_h - 2)};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = dui_sel_has(ip);

    if (sel) {
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 24));
      DrawRectangle((int)row.x + 1, ry + 4, 2, row_h - 10, COLOR_ACCENT2);
    } else if (hov) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    } else if (i & 1) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
    }

    ArbiterRateLimitRule rl;
    int has = dui_rl_find(ip, &rl);
    int has_lim = has && (rl.down_kbps > 0 || rl.up_kbps > 0 || rl.error != 0);

    ui_clip_text(c_ip, ry + 8, 9, sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                 c_dn - c_ip - 8, ip);

    if (has_lim) {
      dui_rl_fmt(r1, sizeof(r1), rl.down_kbps);
      dui_rl_fmt(r2, sizeof(r2), rl.up_kbps);
      ui_clip_text(c_dn, ry + 8, 8,
                   rl.down_kbps > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM,
                   c_up - c_dn - 8, r1);
      ui_clip_text(c_up, ry + 8, 8,
                   rl.up_kbps > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM,
                   (c_st > c_up ? c_st - c_up - 8 : 80), r2);
    } else {
      DrawTextC("Unlimited", c_dn, ry + 8, 8, COLOR_TEXT_DIM);
      DrawTextC("Unlimited", c_up, ry + 8, 8, COLOR_TEXT_DIM);
    }

    if (c_st + 60 < c_act) {
      if (has && rl.error != 0)
        ui_pill_badge(c_st, ry + 7, dui_rl_err_short(rl.error), 7, COLOR_RED);
      else if (has && rl.applied)
        ui_pill_badge(c_st, ry + 7, "ACTIVE (tc/HTB)", 7, COLOR_GREEN);
      else if (has_lim)
        ui_pill_badge(c_st, ry + 7, "PENDING", 7, COLOR_ACCENT2);
      else
        DrawTextC("No limit", c_st, ry + 9, 7, COLOR_TEXT_DIM);
    }

    Rectangle kbtn = {(float)c_act, (float)(ry + 5), 62.0f, 19.0f};
    int over_k = CheckCollisionPointRec(GetMousePosition(), kbtn);
    if (ui_action_btn(kbtn, "REMOVE", COLOR_RED, has_lim, 7)) {
      arbiter_ratelimit_remove(ip);
      dui_statusf("Removed rate limit for %s.", ip);
    } else if (hov && !over_k && mclick) {
      if (sel) dui_sel_del(ip);
      else     dui_sel_add(ip);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(x + w - 7), (float)list_top, 5.0f,
                          (float)list_h, content_h, &g_dec_rl_scroll);
}

/* ==================================================================
 *  ALT SEKME 2: HISTORY (Canli Ziyaret Gozlemleri & Olay Gecmisi)
 * ================================================================== */
static void dui_exp_draw(int x, int w, int row_y, const char *ip,
                         const char *domain) {
  int dy = row_y + 24;
  int shown = dui_exp_shown(ip, domain);
  int lim = shown < ARBITER_OBS_EVENT_CAP ? shown : ARBITER_OBS_EVENT_CAP;
  if (lim <= 0) lim = DUI_EXP_STEP;

  ArbiterObsEvent ev[ARBITER_OBS_EVENT_CAP];
  int stored = 0, hits = 0;
  arbiter_obs_events(ip, domain, ev, lim, &stored, &hits);
  int rows = dui_exp_rows(shown, stored);
  int dh = dui_exp_detail_h(stored, shown, hits);

  DrawRectangleRounded((Rectangle){(float)(x + 8), (float)dy, (float)(w - 16),
                                   (float)dh},
                       0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangle(x + 10, dy + 4, 2, dh - 8, ui_alpha(COLOR_GREEN, 130));

  int cx = x + 10 + DUI_EXP_INDENT;
  int hy = dy + DUI_EXP_PAD;
  DrawTextC("TIME", cx, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("TARGET IP", cx + 82, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("METHOD", cx + 220, hy, 7, COLOR_TEXT_DIM);

  char tb[24];
  int ey = hy + DUI_EXP_HEAD_H;
  if (rows == 0)
    DrawTextC("No recorded events.", cx, ey + 1, 8, COLOR_TEXT_DIM);

  for (int k = 0; k < rows; k++) {
    int ly = ey + k * DUI_EXP_LINE_H + 2;
    dui_obs_time(tb, sizeof(tb), ev[k].ts);
    DrawTextC(tb, cx, ly, 8, COLOR_TEXT_SEC);
    ui_clip_text(cx + 82, ly, 8, COLOR_TEXT, 130,
                 ev[k].resolved_ip[0] ? ev[k].resolved_ip : "-");
    DrawTextC(dui_obs_method_label(ev[k].method), cx + 220, ly, 8,
              dui_obs_method_color(ev[k].method));
  }

  int by = ey + rows * DUI_EXP_LINE_H;
  if (shown < stored) {
    char lb[48];
    snprintf(lb, sizeof(lb), "Load more (%d)", stored - rows);
    ui_action_btn(dui_exp_more_rect(x, row_y, stored, shown), lb, COLOR_GREEN,
                  1, 7);
    by += 22;
  }
  if (hits > stored) {
    char nb[192];
    snprintf(nb, sizeof(nb),
             "Showing latest %d events out of %d total matches.",
             stored, hits);
    ui_clip_text(cx, by + 2, 7, COLOR_ACCENT2, (x + w - 16) - cx, nb);
  }
}

static int dui_obs_matches(const ArbiterObs *o) {
  if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count) {
    if (strcmp(o->ip, g_mon_ips[g_dec_hist_sel - 1]) != 0) return 0;
  }
  if (g_dec_hist_method == 1 && o->kind != DOMAIN_KIND_DNS) return 0;
  if (g_dec_hist_method == 2 &&
      o->kind != DOMAIN_KIND_SNI && o->kind != DOMAIN_KIND_HTTP) return 0;
  if (g_dec_hist_method == 3 && o->kind != DOMAIN_KIND_QUIC) return 0;
  if (g_dec_hist_method == 4 && !o->blocked) return 0;
  if (g_dec_vis_filter[0] &&
      !dui_ci_contains(o->domain, g_dec_vis_filter) &&
      !dui_ci_contains(o->ip, g_dec_vis_filter))
    return 0;
  return 1;
}

static void dui_draw_history_right(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  if (g_dec_hist_sel > g_mon_count) g_dec_hist_sel = 0;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int cx = x + 12;
  int cw = w - 24;

  /* Filtre degisince eski genislemeleri kapat */
  {
    static char exp_prev_f[64] = {0};
    static int  exp_prev_s = -1;
    static int  exp_prev_m = -1;
    if (exp_prev_s != g_dec_hist_sel || exp_prev_m != g_dec_hist_method ||
        strcmp(exp_prev_f, g_dec_vis_filter) != 0) {
      dui_exp_clear();
      snprintf(exp_prev_f, sizeof(exp_prev_f), "%s", g_dec_vis_filter);
      exp_prev_s = g_dec_hist_sel;
      exp_prev_m = g_dec_hist_method;
    }
  }

  static ArbiterObs obs[ARB_OBS_MAX];
  int n = arbiter_observations(obs, ARB_OBS_MAX);

  /* Gecis 1: eslesen sayisi ve toplam yukseklik */
  int vis = 0;
  float content_h = 0.0f;
  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    vis++;
    int rh = 24;
    if (dui_exp_has(obs[i].ip, obs[i].domain)) {
      int stored = 0, hits = 0;
      arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
      rh += dui_exp_detail_h(stored, dui_exp_shown(obs[i].ip, obs[i].domain), hits);
    }
    content_h += (float)rh;
  }

  {
    int clrw = ui_text_w("CLEAR HISTORY", 7) + 18;
    Rectangle cbtn = {(float)(x + w - 12 - clrw), (float)(y + 6),
                      (float)clrw, 20.0f};
    if (ui_action_btn(cbtn, "CLEAR HISTORY", COLOR_RED, n > 0, 7)) {
      arbiter_clear_observations();
      dui_exp_clear();
      dui_status_set("Cleared domain observation history.");
    }

    DrawRectangle(cx, y + 11, 3, 10, COLOR_GREEN);
    DrawTextC("DOMAIN OBSERVATIONS", cx + 9, y + 10, 9, COLOR_TEXT);
    int bx = cx + 9 + ui_text_w("DOMAIN OBSERVATIONS", 9) + 6;
    char cnt[32];
    snprintf(cnt, sizeof(cnt), "%d items", vis);
    if (bx + ui_text_w(cnt, 7) + 14 < (int)cbtn.x)
      bx += ui_pill_badge(bx, y + 8, cnt, 7,
                          vis > 0 ? COLOR_GREEN : COLOR_TEXT_DIM) + 6;

    if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count) {
      char ib[64];
      snprintf(ib, sizeof(ib), "IP: %s  x", g_mon_ips[g_dec_hist_sel - 1]);
      int iw = ui_text_w(ib, 7) + 14;
      if (bx + iw < (int)cbtn.x - 6) {
        if (ui_action_btn((Rectangle){(float)bx, (float)(y + 6), (float)iw, 20.0f},
                          ib, COLOR_ACCENT2, 1, 7)) {
          g_dec_hist_sel = 0;
          g_dec_hist_scroll = 0;
        }
      }
    }
  }
  DrawRectangle(x + 6, y + 31, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int fy = y + 37;
  {
    static const struct { const char *lbl; Color col; } mchips[5] = {
      { "ALL",     COLOR_ACCENT2 },
      { "DNS",     COLOR_SOFT_ORANGE },
      { "TLS SNI", COLOR_GREEN },
      { "QUIC",    COLOR_ACCENT2 },
      { "BLOCKED", COLOR_RED },
    };
    int qx = cx;
    for (int i = 0; i < 5; i++) {
      int qw = ui_text_w(mchips[i].lbl, 7) + 16;
      if (ui_toggle_chip((Rectangle){(float)qx, (float)(fy + 1), (float)qw, 20.0f},
                         mchips[i].lbl, g_dec_hist_method == i, mchips[i].col,
                         1, 7)) {
        g_dec_hist_method = i;
        g_dec_hist_scroll = 0;
      }
      qx += qw + 4;
    }

    int has_f = (g_dec_vis_filter[0] != '\0');
    int sx = qx + 8;
    int sw = (cx + cw) - sx - (has_f ? 26 : 0);
    if (sw > 100) {
      Rectangle sr = {(float)sx, (float)fy, (float)sw, 22.0f};
      if (mclick) {
        if (CheckCollisionPointRec(GetMousePosition(), sr)) {
          dui_unfocus_all();
          g_dec_vis_filter_active = 1;
        } else {
          g_dec_vis_filter_active = 0;
        }
      }
      GuiTextBox(sr, g_dec_vis_filter, (int)sizeof(g_dec_vis_filter),
                 g_dec_vis_filter_active != 0);
      if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
        g_dec_vis_filter_active = 0;
      ui_placeholder(sr, g_dec_vis_filter, g_dec_vis_filter_active != 0, "Search domain or IP...", 0);
      if (has_f && ui_action_btn((Rectangle){(float)(cx + cw - 22), (float)fy,
                                             22.0f, 22.0f},
                                 "X", COLOR_RED, 1, 8)) {
        g_dec_vis_filter[0] = '\0';
        g_dec_vis_filter_active = 0;
        g_dec_hist_scroll = 0;
      }
    }
  }

  int hy = fy + 29;
  int c_ip  = cx + 18;
  int c_dom = cx + 136;
  int c_btn = x + w - 104;
  int c_cnt = c_btn - 54;
  int c_mth = c_cnt - 68;
  int dom_w = c_mth - c_dom - 8;
  if (dom_w < 60) dom_w = 60;

  DrawTextC("HOST IP", c_ip, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("DOMAIN", c_dom, hy, 7, COLOR_ACCENT2);
  DrawTextC("METHOD", c_mth, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("HITS", c_cnt, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("ACTION", c_btn, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(x + 6, hy + 13, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int list_top = hy + 16;
  int list_h   = (y + h - 8) - list_top;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)x, (float)list_top, (float)w, (float)list_h};

  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_hist_scroll > max_sc) g_dec_hist_scroll = max_sc;
  if (g_dec_hist_scroll < 0) g_dec_hist_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_hist_scroll -= GetMouseWheelMove() * 24.0f;
    if (g_dec_hist_scroll < 0) g_dec_hist_scroll = 0;
    if (g_dec_hist_scroll > max_sc) g_dec_hist_scroll = max_sc;
  }

  BeginScissorModeScaled(x + 4, list_top, max_sc > 0 ? (w - 12) : (w - 8), list_h);
  if (vis == 0) {
    ui_clip_text(cx + 4, list_top + 12, 8, COLOR_TEXT_DIM, cw - 8,
                 n == 0
                     ? "No domain observations yet — click START in the top bar to monitor."
                     : "No observations match the current filter.");
  }

  /* Gecis 2: yerlesim + tiklama */
  Vector2 mp = GetMousePosition();
  int in_list = CheckCollisionPointRec(mp, area);
  int yy = list_top - (int)g_dec_hist_scroll;
  float content_h2 = 0.0f;

  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    int ry = yy;
    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    int stored = 0, hits = 0;
    if (open) arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
    int rh = 24 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);

    if (mclick && in_list) {
      Rectangle head = {(float)(x + 8), (float)ry, (float)(w - 20), 24.0f};
      Rectangle bbtn = {(float)c_btn, (float)(ry + 3), 82.0f, 18.0f};
      if (CheckCollisionPointRec(mp, head) && !CheckCollisionPointRec(mp, bbtn)) {
        dui_exp_toggle(obs[i].ip, obs[i].domain);
        open = dui_exp_has(obs[i].ip, obs[i].domain);
        if (open)
          arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
        rh = 24 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);
      } else if (open && dui_exp_shown(obs[i].ip, obs[i].domain) < stored) {
        Rectangle mr = dui_exp_more_rect(x, ry, stored,
                                         dui_exp_shown(obs[i].ip, obs[i].domain));
        if (CheckCollisionPointRec(mp, mr)) {
          dui_exp_more(obs[i].ip, obs[i].domain);
          rh = 24 + dui_exp_detail_h(stored,
                                     dui_exp_shown(obs[i].ip, obs[i].domain),
                                     hits);
        }
      }
    }
    g_dec_hrow[i] = ry;
    g_dec_hrow_rh[i] = rh;
    content_h2 += (float)rh;
    yy += rh;
  }

  /* Gecis 3: cizim */
  char b[32];
  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    int ry = g_dec_hrow[i];
    int rh = g_dec_hrow_rh[i];
    if (ry + rh < list_top || ry > list_top + list_h) continue;

    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    int row_w = w - (max_sc > 0 ? 18 : 12);
    Rectangle row = {(float)(x + 6), (float)ry, (float)row_w, 23.0f};
    int hov = CheckCollisionPointRec(mp, row);
    if (open)
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_GREEN, 20));
    else if (hov)
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    else if (i & 1)
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});

    dui_chevron((float)(x + 12), (float)(ry + 8), open,
                open ? COLOR_GREEN : COLOR_TEXT_DIM);

    ui_clip_text(c_ip, ry + 7, 8, COLOR_TEXT_SEC, c_dom - c_ip - 8, obs[i].ip);
    ui_clip_text(c_dom, ry + 7, 9, obs[i].blocked ? COLOR_RED : COLOR_TEXT,
                 dom_w, obs[i].domain);

    ui_pill_badge(c_mth, ry + 5, dui_obs_kind_label(obs[i].kind), 7,
                  dui_obs_kind_color(obs[i].kind));

    snprintf(b, sizeof(b), "x%lu", obs[i].count);
    ui_clip_text(c_cnt, ry + 7, 8, COLOR_TEXT_SEC, 46, b);

    Rectangle bb = {(float)c_btn, (float)(ry + 3), 86.0f, 18.0f};
    int blocked = obs[i].blocked;
    if (ui_action_btn(bb, blocked ? "UNBLOCK" : "BLOCK",
                      blocked ? COLOR_ACCENT2 : COLOR_RED,
                      !g_dec_job.thread_live, 7)) {
      if (blocked) {
        arbiter_unblock_observed(obs[i].ip, obs[i].domain);
        dui_statusf("Unblocked %s -> %s.", obs[i].domain, obs[i].ip);
      } else {
        arbiter_block_observed(obs[i].ip, obs[i].domain, g_dec_mode);
        dui_statusf("Blocked %s -> %s.", obs[i].domain, obs[i].ip);
      }
    }

    if (open) dui_exp_draw(x, row_w + 10, ry, obs[i].ip, obs[i].domain);
  }
  EndScissorMode();

  if (content_h2 > (float)list_h)
    draw_custom_scrollbar((float)(x + w - 7), (float)list_top, 5.0f,
                          (float)list_h, content_h2, &g_dec_hist_scroll);
}

/* ==================================================================
 *  ALT SEKME 3: GATEWAY & DoH (nftables + DoH/DoT + Router API)
 * ================================================================== */
static void dui_draw_gateway_right(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 14;
  int cw = w - 34;
  if (cw < 240) cw = 240;

  float content_h = 420.0f;
  float max_sc = content_h - (float)(h - 12);
  if (max_sc < 0.0f) max_sc = 0.0f;
  if (g_dec_gw_scroll > max_sc) g_dec_gw_scroll = max_sc;
  if (g_dec_gw_scroll < 0.0f) g_dec_gw_scroll = 0.0f;
  Rectangle area = {(float)x, (float)y, (float)w, (float)h};
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0.0f) {
    g_dec_gw_scroll -= GetMouseWheelMove() * 32.0f;
    if (g_dec_gw_scroll < 0.0f) g_dec_gw_scroll = 0.0f;
    if (g_dec_gw_scroll > max_sc) g_dec_gw_scroll = max_sc;
  }

  BeginScissorModeScaled(x + 2, y + 2, w - 12, h - 4);
  int cy = y + 12 - (int)g_dec_gw_scroll;

  /* 1) Kernel & DoH/DoT Katmani */
  int nft_ok = arbiter_nft_available();
  int doh_on = arbiter_doh_block_get();
  int rem_on = arbiter_backend_active();
  const char *rname = arbiter_backend_type_name(arbiter_backend_active_type());

  ui_section_header(cx, cy, cw, "KERNEL & ENCRYPTED DNS (DoH / DoT)", COLOR_ACCENT,
                    nft_ok ? "nftables ready" : "iptables only",
                    nft_ok ? COLOR_GREEN : COLOR_ACCENT2);
  cy += 20;

  int px = cx;
  int plim = cx + cw;
  if (px + 100 < plim)
    px += ui_pill_badge(px, cy, g_arb_stats.fw_ready ? "IPTABLES: ON" : "IPTABLES: OFF",
                        7, g_arb_stats.fw_ready ? COLOR_GREEN : COLOR_RED) + 6;
  if (px + 100 < plim)
    px += ui_pill_badge(px, cy, nft_ok ? "NFTABLES: READY" : "NFTABLES: N/A",
                        7, nft_ok ? COLOR_GREEN : COLOR_TEXT_DIM) + 6;
  {
    char rb[64];
    snprintf(rb, sizeof(rb), "BACKEND: %s", rem_on ? rname : "LOCAL");
    if (px + ui_text_w(rb, 7) + 14 < plim)
      ui_pill_badge(px, cy, rb, 7, rem_on ? COLOR_ACCENT2 : COLOR_TEXT_SEC);
  }
  cy += 26;

  /* DoH/DoT Engelleme Butonu */
  {
    const char *dlbl = doh_on ? "DoH / DoT BLOCK: ON" : "DoH / DoT BLOCK: OFF";
    int dw = ui_text_w(dlbl, 8) + 24;
    Rectangle dbtn = {(float)cx, (float)cy, (float)dw, 24.0f};
    if (ui_toggle_chip(dbtn, dlbl, doh_on, doh_on ? COLOR_RED : COLOR_ACCENT2, 1, 8)) {
      int next = !doh_on;
      arbiter_doh_block_set(next);
      int rc = arbiter_doh_block_apply(next);
      if (next)
        dui_status_set(rc == 0 ? "DoH/DoT blocking enabled via nftables."
                               : "DoH/DoT flag enabled (requires root + nftables to enforce).");
      else
        dui_status_set("DoH/DoT blocking disabled.");
    }
    int hx = cx + dw + 12;
    if (cx + cw - hx > 80)
      ui_clip_text(hx, cy + 7, 7, COLOR_TEXT_DIM, cx + cw - hx,
                   "Drops known DoH resolvers & TCP/853 DoT so browsers fall back to local DNS.");
  }
  cy += 38;

  DrawRectangle(cx, cy, cw, 1, ui_alpha(COLOR_BORDER, 90));
  cy += 14;

  /* 2) Router / Firewall API Backend */
  ui_section_header(cx, cy, cw, "ROUTER / FIREWALL API BACKEND", COLOR_ACCENT2,
                    rem_on ? rname : "not configured",
                    rem_on ? COLOR_GREEN : COLOR_TEXT_DIM);
  cy += 20;

  static const struct { ArbiterBackendType t; const char *lbl; } btypes[] = {
    { ARB_BACKEND_AUTO,     "AUTO" },
    { ARB_BACKEND_IPTABLES, "IPTABLES" },
    { ARB_BACKEND_NFTABLES, "NFTABLES" },
    { ARB_BACKEND_MIKROTIK, "MIKROTIK" },
    { ARB_BACKEND_OPNSENSE, "OPNSENSE" },
    { ARB_BACKEND_PFSENSE,  "PFSENSE" },
    { ARB_BACKEND_OPENWRT,  "OPENWRT" },
    { ARB_BACKEND_UNIFI,    "UNIFI" },
  };
  int bx = cx;
  for (unsigned i = 0; i < sizeof(btypes) / sizeof(btypes[0]); i++) {
    int bw = ui_text_w(btypes[i].lbl, 7) + 16;
    if (bx + bw > cx + cw) {
      bx = cx;
      cy += 24;
    }
    if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)bw, 20.0f},
                       btypes[i].lbl, g_dec_gw_type == (int)btypes[i].t,
                       COLOR_ACCENT2, 1, 7)) {
      g_dec_gw_type = (int)btypes[i].t;
    }
    bx += bw + 6;
  }
  cy += 32;

  /* Form alanlari (2 sutunlu temiz grid, sifir tasma) */
  int colw = (cw - 14) / 2;
  int c1 = cx, c2 = cx + colw + 14;

  DrawTextC("ENDPOINT URL (e.g. https://192.168.88.1)", c1, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("API TOKEN / BEARER (optional)", c2, cy, 7, COLOR_TEXT_DIM);
  cy += 14;
  Rectangle r_ep  = {(float)c1, (float)cy, (float)colw, 24.0f};
  Rectangle r_tok = {(float)c2, (float)cy, (float)colw, 24.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), r_ep))       { dui_unfocus_all(); g_dec_gw_edit = 1; }
    else if (CheckCollisionPointRec(GetMousePosition(), r_tok)) { dui_unfocus_all(); g_dec_gw_edit = 4; }
  }
  GuiTextBox(r_ep,  g_dec_gw_ep,  (int)sizeof(g_dec_gw_ep),  g_dec_gw_edit == 1);
  GuiTextBox(r_tok, g_dec_gw_tok, (int)sizeof(g_dec_gw_tok), g_dec_gw_edit == 4);
  ui_placeholder(r_ep,  g_dec_gw_ep,  g_dec_gw_edit == 1, "https://router-ip", 0);
  ui_placeholder(r_tok, g_dec_gw_tok, g_dec_gw_edit == 4, "API key or token", 0);
  cy += 34;

  DrawTextC("USERNAME", c1, cy, 7, COLOR_TEXT_DIM);
  DrawTextC("PASSWORD / SECRET", c2, cy, 7, COLOR_TEXT_DIM);
  cy += 14;
  Rectangle r_usr = {(float)c1, (float)cy, (float)colw, 24.0f};
  Rectangle r_pwd = {(float)c2, (float)cy, (float)colw, 24.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), r_usr))      { dui_unfocus_all(); g_dec_gw_edit = 2; }
    else if (CheckCollisionPointRec(GetMousePosition(), r_pwd)) { dui_unfocus_all(); g_dec_gw_edit = 3; }
  }
  GuiTextBox(r_usr, g_dec_gw_user, (int)sizeof(g_dec_gw_user), g_dec_gw_edit == 2);
  GuiTextBox(r_pwd, g_dec_gw_pass, (int)sizeof(g_dec_gw_pass), g_dec_gw_edit == 3);
  if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE)) g_dec_gw_edit = 0;
  cy += 34;

  /* Verify TLS + Apply / Disable butonlari */
  int tlw = ui_text_w("VERIFY TLS", 7) + 18;
  if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)tlw, 24.0f},
                     "VERIFY TLS", g_dec_gw_tls_ver, COLOR_GREEN, 1, 7))
    g_dec_gw_tls_ver = !g_dec_gw_tls_ver;

  int apw = ui_text_w("APPLY BACKEND", 8) + 22;
  if (ui_action_btn((Rectangle){(float)(cx + tlw + 10), (float)cy, (float)apw, 24.0f},
                    "APPLY BACKEND", COLOR_GREEN, 1, 8)) {
    ArbiterBackendConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = (ArbiterBackendType)g_dec_gw_type;
    snprintf(cfg.endpoint, sizeof(cfg.endpoint), "%s", g_dec_gw_ep);
    snprintf(cfg.username, sizeof(cfg.username), "%s", g_dec_gw_user);
    snprintf(cfg.password, sizeof(cfg.password), "%s", g_dec_gw_pass);
    snprintf(cfg.token, sizeof(cfg.token), "%s", g_dec_gw_tok);
    cfg.tls_verify = g_dec_gw_tls_ver;
    cfg.timeout_ms = 2500;
    int rc = arbiter_backend_configure(&cfg);
    if (rc == 0)
      dui_statusf("Backend configured: %s", arbiter_backend_type_name(cfg.type));
    else
      dui_status_set("Backend config failed (check endpoint URL & credentials).");
  }

  int dsw = ui_text_w("DISABLE REMOTE", 8) + 20;
  if (cx + tlw + 10 + apw + 8 + dsw <= cx + cw) {
    if (ui_action_btn((Rectangle){(float)(cx + tlw + 10 + apw + 8), (float)cy, (float)dsw, 24.0f},
                      "DISABLE REMOTE", COLOR_RED, rem_on, 8)) {
      arbiter_backend_cleanup();
      g_dec_gw_type = ARB_BACKEND_AUTO;
      dui_status_set("Remote router backend disabled (local enforcement active).");
    }
  }
  cy += 36;
  ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw,
               "Note: Local iptables/nftables enforcement stays active as fallback alongside any remote router API.");

  EndScissorMode();
  if (max_sc > 0.0f)
    draw_custom_scrollbar((float)(x + w - 7), (float)(y + 4), 5.0f,
                          (float)(h - 8), content_h, &g_dec_gw_scroll);
}

/* ==================================================================
 *  ANA ARBITER PANELI
 * ================================================================== */
void draw_panel_arbiter(int W, int H) {
  dui_job_reap();
  dui_prune_sel();
  dui_snap_rules();

  /* Rate limit ve motor istatistiklerini guncelle */
  g_dec_rl_n = arbiter_ratelimit_list(g_dec_rl_snap, ARB_RL_MAX, &g_dec_rl_total);
  if (GetTime() - g_arb_stats_ts >= 0.5) {
    g_arb_stats_ts = GetTime();
    arbiter_get_stats(&g_arb_stats);
  }

  int y0 = GUI_HEADER_H;
  const char *labels[4] = { "Block Websites", "Speed Limits", "Visited Sites", "Router & DNS" };
  Color cols[4]         = { COLOR_RED, COLOR_ACCENT2, COLOR_OK, COLOR_SOFT_ORANGE };
  int hit = subtab_bar(W, 16, y0, labels, cols, 4, g_dec_subtab);
  if (hit >= 0) {
    g_dec_subtab = hit;
    dui_unfocus_all();
  }

  int py  = y0 + GUI_SUBBAR_H + UI_SPACE_3;
  int pad = UI_SPACE_4;
  int gap = UI_SPACE_3;
  int ph  = H - py - pad;
  if (ph < 220) ph = 220;

  /* Left backbone: ARBITER controls + device selection */
  int left_w = (W < 1020) ? 304 : 344;
  dui_draw_left_backbone(pad, py, left_w, ph);

  /* Sag calisma alani: aktif alt sekme */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 320) rw = 320;

  if (g_dec_subtab == 0)      dui_draw_blocklist_right(rx, py, rw, ph);
  else if (g_dec_subtab == 1) dui_draw_ratelimit_right(rx, py, rw, ph);
  else if (g_dec_subtab == 2) dui_draw_history_right(rx, py, rw, ph);
  else                        dui_draw_gateway_right(rx, py, rw, ph);
}
