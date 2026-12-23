/*
 * gui_sonar.c — SONAR port/servis tarayıcı paneli
 *
 * Yeni backend (çoklu hedef, T0-T5, gerçek pacing, decoy/MAC spoof,
 * fragmentasyon, IP proto) için yeniden tasarlandı.
 *
 * Tasarım:
 *   Sol  : hedef seçimi (keşfedilen cihazlar + serbest metin/CIDR),
 *          tarama tipi, port modu, timing/rate, başlat/durdur.
 *   Sağ  : hedef listesi (her biri kendi ilerlemesi ve rozetleriyle)
 *          + seçili hedefin port tablosu.
 *
 * Başarım: tam sonuç yapısı her karede kopyalanmaz; yalnız generation
 * değiştiğinde portscan_get_results_if_changed() ile bir kez kopyalanır.
 */
#include "gui_internal.h"
#include "cve_nvd.h"
#include "cve_update.h"
#include "audit_probe.h"
#include "sonar_import.h"
#include "sonar_yaml.h"
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>

/* ================= Durum ================= */
#define PS_UI_ROW_H        22
#define PS_UI_TARGET_H     46

static int  g_ps_init_done = 0;

/* --- Sprint 4 GUI: Active Audit, Audit Findings Modal, NVD/KEV Updater --- */
static int            g_ps_audit_on = 0;
static int            g_ps_audit_modal = 0;
static int            g_ps_audit_just_opened = 0;
static float          g_ps_audit_scroll = 0;
static CveNvdInfo     g_ps_nvd_info;
static volatile int   g_ps_upd_busy = 0;
static volatile int   g_ps_upd_done = 0;
static char           g_ps_upd_msg[160] = "";

/* --- Faz 4: Nmap/Masscan/Nessus Import Modal & YAML Custom Probes Modal --- */
static int            g_ps_imp_modal = 0;
static int            g_ps_imp_just_opened = 0;
static char           g_ps_imp_path[256] = "";
static int            g_ps_imp_edit = 0;
static char           g_ps_imp_status[192] = "";
static int            g_ps_imp_err = 0;
static volatile int   g_ps_imp_browse_busy = 0;
static volatile int   g_ps_imp_browse_ready = 0;
static char           g_ps_imp_browse_res[256] = "";

static int            g_ps_yaml_modal = 0;
static int            g_ps_yaml_just_opened = 0;
static float          g_ps_yaml_scroll = 0.0f;
static volatile int   g_ps_yaml_running = 0;
static volatile int   g_ps_yaml_done = 0;
static char           g_ps_yaml_status[160] = "";

static void *ps_imp_browse_thread(void *arg) {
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
                "zenity", "--file-selection", "--title=Import Nmap / Masscan / Nessus",
                "--file-filter=Scan Reports (*.xml *.json *.nessus) | *.xml *.json *.nessus",
                "--file-filter=All files | *", NULL
            };
            execvp("zenity", zargv);
            char *kargv[] = { "kdialog", "--getopenfilename", ".", "*.xml *.json *.nessus", NULL };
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
                snprintf(g_ps_imp_browse_res, sizeof(g_ps_imp_browse_res), "%s", out);
                g_ps_imp_browse_ready = 1;
            }
        }
    }
    g_ps_imp_browse_busy = 0;
    return NULL;
}

static void *ps_yaml_run_thread(void *arg) {
    (void)arg;
    int nf = sonar_yaml_run_all_targets(1200);
    snprintf(g_ps_yaml_status, sizeof(g_ps_yaml_status),
             nf > 0 ? "YAML probes complete: %d finding(s) added to Audit Findings"
                    : "YAML probes complete: no issues matched open ports", nf);
    g_ps_yaml_done = 1;
    g_ps_yaml_running = 0;
    return NULL;
}

static void ps_draw_import_modal(int W, int H);
static void ps_draw_yaml_modal(int W, int H);

static void ps_msg(const char *s);

static void *ps_nvd_update_thread(void *arg) {
    (void)arg;
    char out_path[256] = "";
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char d1[220], d2[240];
        snprintf(d1, sizeof(d1), "%.200s/.config", home);
        snprintf(d2, sizeof(d2), "%.200s/.config/ashwire", home);
        mkdir(d1, 0755);
        mkdir(d2, 0755);
        snprintf(out_path, sizeof(out_path), "%.200s/.config/ashwire/cve_nvd.tsv", home);
    } else {
        snprintf(out_path, sizeof(out_path), "/tmp/ashwire_cve_nvd.tsv");
    }
    CveUpdateStats st;
    char err[160] = "";
    /* Recent 120-day NVD (up to 3 pages / 6000 CVEs) + full CISA KEV + FIRST.org EPSS */
    int rc = cve_update_run(CVE_NVD_DEFAULT_URL, CVE_KEV_DEFAULT_URL, CVE_EPSS_DEFAULT_URL,
                            out_path, 3, 0, &st, err, sizeof(err));
    if (rc == 0) {
        cve_db_reload();
        snprintf(g_ps_upd_msg, sizeof(g_ps_upd_msg),
                 "NVD/KEV/EPSS reloaded: %d rules (%d KEV, %d EPSS)",
                 st.rules, st.kev_rules, st.epss_entries);
    } else {
        snprintf(g_ps_upd_msg, sizeof(g_ps_upd_msg),
                 "NVD/KEV update failed: %.90s", err[0] ? err : "network/TLS error");
    }
    g_ps_upd_done = 1;
    g_ps_upd_busy = 0;
    return NULL;
}

static void ps_start_nvd_update(void) {
    if (g_ps_upd_busy) return;
    g_ps_upd_busy = 1;
    g_ps_upd_done = 0;
    ps_msg("Updating NVD + CISA KEV database in background...");
    platform_thread_t t;
    if (platform_thread_create(&t, ps_nvd_update_thread, NULL) == 0)
        platform_thread_detach(t);
    else
        g_ps_upd_busy = 0;
}

static void ps_draw_audit_modal(int W, int H);

/* Hedef seçimi */
static char g_ps_sel_ip[PS_MAX_TARGETS][MAX_IP_LEN];
static int  g_ps_sel_n = 0;
static float g_ps_dev_scroll = 0;
static char g_ps_extra[256] = "";
static char g_ps_extra_ips[PS_MAX_TARGETS][MAX_IP_LEN];
static int  g_ps_extra_n = 0;
static char g_ps_extra_err[128] = "";
static char g_ps_extra_prev[256] = "";

/* Tarama tipi */
static int  g_ps_type_sel = 1;          /* varsayılan: TCP SYN */

/* Port modu */
enum { PS_UI_TOP = 0, PS_UI_RANGE, PS_UI_LIST };
static int  g_ps_port_mode = PS_UI_TOP;
static int  g_ps_preset = 0;            /* 0 yok, 1 1-1024, 3 tümü (2 kaldırıldı) */
static char g_ps_range_a[8] = "1";
static char g_ps_range_b[8] = "1024";
static char g_ps_list[256] = "";   /* kullanıcı yazana kadar boş */
static char g_ps_list_err[128] = "";
static int  g_ps_list_count = 0;
static char g_ps_list_last[256] = "";
static int  g_ps_list_last_type = -1;
static PortSpec g_ps_list_spec;
static int  g_ps_list_spec_valid = 0;
static char g_ps_list_parse_err[128] = "";
static PortSpec g_ps_spec;
static int  g_ps_spec_valid = 0;

/* Timing / stealth */
static int  g_ps_timing = 3;
static int  g_ps_adv_open = 0;
static char g_ps_min_rate[8] = "0";
static char g_ps_max_rate[8] = "0";
static char g_ps_jitter[8] = "0";
static char g_ps_ttl_min[8] = "56";
static char g_ps_ttl_max[8] = "128";
static char g_ps_decoys[8] = "0";
static char g_ps_retrans[8] = "1";
static int  g_ps_mac_spoof = 0;
static int  g_ps_frag = 0;
static int  g_ps_adaptive = 1;

/* Mod + metin kutuları */
static int  g_ps_mode = PS_MODE_PARALLEL;
static int  g_ps_edit_field = 0;        /* aynı anda tek GuiTextBox düzenlenir */
static int  g_ps_combo_open = 0;
static int  g_ps_combo_just_opened = 0;  /* açılış karesinde kapanmayı engeller */
static int  g_ps_input_locked = 0;   /* açılır liste açıkken alt kontroller etkileşimsiz */
static Rectangle g_ps_combo_rect;
static const char *const *g_ps_combo_items = NULL;
static int  g_ps_combo_n = 0;
static int *g_ps_combo_sel = NULL;
static int  g_ps_combo_changed = 0;
static int  g_ps_version = 1;         /* servis/sürüm tespiti */
static int  g_ps_sel_port = 0;
static int  g_ps_cve_only = 0;        /* yalnız CVE eşleşen portları göster */
static float g_ps_cve_scroll = 0.0f;  /* seçili port CVE listesi kaydırma */
static CveDbInfo g_ps_cve_info;       /* yüklü offline CVE veritabanı özeti */
static int  g_ps_cve_info_ready = 0;
static char g_ps_msg[160] = "";
static double g_ps_msg_ts = 0;

/* Sonuçlar */
static PortScanTargetSummary g_ps_sums[PS_MAX_TARGETS];
static int      g_ps_sums_n = 0;
static int      g_ps_sel_target = 0;
static float    g_ps_sum_scroll = 0;
static float    g_ps_port_scroll = 0;

/* Yalnız generation değiştiğinde kopyalanan ağır anlık görüntü */
static PortScanResults g_ps_view;
static uint64_t        g_ps_view_gen = 0;
static char            g_ps_view_ip[MAX_IP_LEN] = "";
static double          g_ps_last_copy = 0;

/* Panel kapanışında ağır anlık görüntüyü serbest bırakır. */
void gui_sonar_cleanup(void) {
    portscan_free_results(&g_ps_view);
    g_ps_view_gen = 0;
    g_ps_view_ip[0] = '\0';
}

/* ================= Yardımcılar ================= */
static void ps_msg(const char *m) {
    snprintf(g_ps_msg, sizeof(g_ps_msg), "%s", m ? m : "");
    g_ps_msg_ts = GetTime();
}

/* Metni verilen piksel genişliğine sığdırır; taşma/üst üste binme olmaz. */
static void ps_text_clip(int x, int y, int size, Color col, int maxw,
                         const char *s) {
    if (!s || !*s || maxw <= 0) return;
    char buf[288];
    size_t n = strlen(s);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';

    if (ui_text_w(buf, size) <= maxw) {
        DrawTextC(buf, x, y, size, col);
        return;
    }
    int dots = ui_text_w("...", size);
    while (n > 0 && ui_text_w(buf, size) > maxw - dots) {
        n--;
        buf[n] = '\0';
    }
    if (n > 0) snprintf(buf + n, sizeof(buf) - n, "...");
    else       snprintf(buf, sizeof(buf), "...");
    DrawTextC(buf, x, y, size, col);
}

static int ps_selected(const char *ip) {
    for (int i = 0; i < g_ps_sel_n; i++)
        if (strcmp(g_ps_sel_ip[i], ip) == 0) return 1;
    return 0;
}

static void ps_toggle_target(const char *ip) {
    for (int i = 0; i < g_ps_sel_n; i++) {
        if (strcmp(g_ps_sel_ip[i], ip) == 0) {
            for (int j = i; j < g_ps_sel_n - 1; j++)
                memcpy(g_ps_sel_ip[j], g_ps_sel_ip[j + 1], MAX_IP_LEN);
            g_ps_sel_n--;
            return;
        }
    }
    if (g_ps_sel_n >= PS_MAX_TARGETS) {
        ps_msg("Target limit reached");
        return;
    }
    strncpy(g_ps_sel_ip[g_ps_sel_n], ip, MAX_IP_LEN - 1);
    g_ps_sel_ip[g_ps_sel_n][MAX_IP_LEN - 1] = '\0';
    g_ps_sel_n++;
}

void gui_sonar_focus_ip(const char *ip) {
    if (!ip || !ip[0]) return;
    g_ps_sel_n = 1;
    snprintf(g_ps_sel_ip[0], MAX_IP_LEN, "%.45s", ip);
    snprintf(g_ps_view_ip, MAX_IP_LEN, "%.45s", ip);
    g_active_tab = TAB_SONAR;
}

/* Küçük buton; tıklanırsa 1 — tek ana vurgu (Ember Kirmizi) + notr yuzey */
static int ps_chip(Rectangle r, const char *label, int active, Color col,
                   int enabled) {
    (void)col;
    if (g_ps_input_locked) enabled = 0;
    return ui_toggle_chip(r, label, active, COLOR_ACCENT, enabled, 8);
}

/* Clean Ember Gold switch (respects g_ps_input_locked) */
static int ps_switch(Rectangle r, int on, const char *label) {
    ui_textsel_register_btn(r);
    int hov = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), r);
    ui_textsel_push_suppress();
    DrawTextC(label, (int)(r.x - ui_text_w(label, 8) - 8),
              (int)(r.y + (r.height - 10) / 2), 8, on ? COLOR_TEXT : COLOR_TEXT_SEC);
    ui_textsel_pop_suppress();
    DrawRectangleRounded(r, 1.0f, 8, on ? ui_alpha(COLOR_ACCENT2, 60) : COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx(r, 1.0f, 8, 1.0f,
                                on ? ui_alpha(COLOR_ACCENT2, 165) : ui_alpha(COLOR_BORDER, 105));
    float kx = on ? r.x + r.width - r.height + 2 : r.x + 2;
    DrawCircle((int)(kx + (r.height - 4) / 2), (int)(r.y + r.height / 2),
               r.height / 2 - 3, on ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return !on;
    return on;
}

/* Bold clean section header */
static void ps_section(int x, int y, int w, const char *title, const char *hint) {
    DrawTextBold(title, x, y, 9, 0.3f, COLOR_TEXT);
    if (hint && hint[0])
        DrawTextC(hint, x + w - ui_text_w(hint, 7), y + 1, 7, COLOR_TEXT_MUTED);
}

/* Aynı anda tek alan düzenlenebilen metin kutusu */
static int ps_textbox(int id, Rectangle r, char *buf, int sz) {
    if (g_ps_input_locked) {
        /* Liste açıkken alan yalnız çizilir, tıklama yutulmaz. */
        DrawRectangleRounded(r, 0.12f, 4, COLOR_SURFACE2);
        DrawRectangleRoundedLinesEx(r, 0.12f, 4, 1.0f,
                                    ui_alpha(COLOR_BORDER, 140));
        DrawTextC(buf, (int)(r.x + 6), (int)(r.y + (r.height - 8) / 2), 8,
                  COLOR_TEXT_SEC);
        return 0;
    }
    int edit = (g_ps_edit_field == id);
    if (GuiTextBox(r, buf, sz, edit)) {
        g_ps_edit_field = edit ? 0 : id;
        return 1;
    }
    return 0;
}

/*
 * Açılır liste: kapalı kutu burada çizilir. Liste, TÜM paneller çizildikten
 * sonra ps_combo_overlay() ile en üstte ve tamamen opak olarak çizilir;
 * böylece alttaki seçeneklerle karışmaz ve onların tıklamalarını yutmaz.
 */
static int ps_combo(Rectangle r, const char *const *items, int n, int *sel) {
    ui_textsel_register_btn(r);
    int hov = !g_ps_combo_open && CheckCollisionPointRec(GetMousePosition(), r);

    DrawRectangleRounded(r, ui_roundness(r, 4.0f), 4,
                         hov || g_ps_combo_open ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx(r, ui_roundness(r, 4.0f), 4, 1.0f,
                                g_ps_combo_open ? ui_alpha(COLOR_ACCENT, 180)
                                                : ui_alpha(COLOR_BORDER, 95));
    ui_textsel_push_suppress();
    DrawTextC(items[*sel], (int)(r.x + 8), (int)(r.y + (r.height - 9) / 2),
              9, COLOR_TEXT);
    ui_textsel_pop_suppress();
    ui_draw_chevron_down(r.x + r.width - 11.0f, r.y + r.height * 0.5f, 8.0f, COLOR_TEXT_DIM);

    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_ps_combo_open = 1;
        /* Aynı karedeki basış overlay tarafından "dışarı tıklama" olarak
         * yorumlanıp listeyi kapatmamalı. */
        g_ps_combo_just_opened = 1;
        g_ps_combo_rect = r;
        g_ps_combo_items = items;
        g_ps_combo_n = n;
        g_ps_combo_sel = sel;
    }
    return 0;
}

/* Tüm panellerden sonra: opak liste + tek noktadan girdi yönetimi. */
static void ps_combo_overlay(void) {
    if (!g_ps_combo_open || !g_ps_combo_items || !g_ps_combo_sel) return;

    Rectangle r = g_ps_combo_rect;
    int n = g_ps_combo_n;
    float row = 20.0f;
    float lh = row * n + 6.0f;
    float ly = r.y - lh - 3.0f;
    if (ly < 80.0f) ly = r.y + r.height + 3.0f;   /* yer yoksa aşağı aç */

    Rectangle area = {r.x, ly, r.width, lh};
    ui_textsel_register_btn(area);
    Vector2 m = GetMousePosition();
    int pressed = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
    int handled = 0;

    if (g_ps_combo_just_opened) {
        g_ps_combo_just_opened = 0;
        pressed = 0;   /* açan tıklama bu karede yok sayılır */
    }

    /* gölge + tamamen opak gövde (alpha 255): alttaki widget'lar görünmez */
    DrawRectangleRounded((Rectangle){area.x + 2, area.y + 4,
                                     area.width, area.height},
                         ui_roundness(area, 4.0f), 6, (Color){0, 0, 0, 120});
    DrawRectangleRounded(area, ui_roundness(area, 4.0f), 6, COLOR_PANEL);
    DrawRectangleRoundedLinesEx(area, ui_roundness(area, 4.0f), 6, 1.0f, COLOR_BORDER);

    for (int i = 0; i < n; i++) {
        Rectangle ir = {r.x + 3, ly + 3 + i * row, r.width - 6, row};
        int ih = CheckCollisionPointRec(m, ir);
        if (i == *g_ps_combo_sel || ih)
            DrawRectangleRounded(ir, 0.25f, 4,
                                 i == *g_ps_combo_sel ? ui_alpha(COLOR_ACCENT, 55)
                                                      : (Color){255, 255, 255, 14});
        ui_textsel_push_suppress();
        DrawTextC(g_ps_combo_items[i], (int)(ir.x + 8), (int)(ir.y + 4), 8,
                  i == *g_ps_combo_sel ? COLOR_TEXT : COLOR_TEXT_SEC);
        ui_textsel_pop_suppress();
        if (ih && pressed) {
            *g_ps_combo_sel = i;
            g_ps_combo_changed = 1;
            g_ps_combo_open = 0;
            handled = 1;
        }
    }

    /* Listeye değil de kutuya/dışarıya tıklama yalnızca listeyi kapatır; */
    /* alttaki kontrol bu karede tetiklenmez.                                */
    if (!handled && pressed) g_ps_combo_open = 0;
}

/* ================= PortSpec çözümü ================= */
static int ps_ports_are_protocols(void) {
    return g_ps_type_sel == 10;   /* IP Protokol */
}

static void ps_resolve_spec(void) {
    char err[128] = {0};
    int maxp = ps_ports_are_protocols() ? 255 : 65535;
    g_ps_spec_valid = 0;

    if (g_ps_port_mode == PS_UI_TOP) {
        portscan_spec_top(&g_ps_spec, PS_TOP_PORTS_COUNT);
        g_ps_spec_valid = 1;
    } else if (g_ps_port_mode == PS_UI_RANGE) {
        int a = atoi(g_ps_range_a);
        int b = atoi(g_ps_range_b);
        if (a < 1 || a > maxp || b < 1 || b > maxp || b < a) {
            snprintf(err, sizeof(err), "Invalid range (1-%d)", maxp);
        } else {
            portscan_spec_range(&g_ps_spec, a, b);
            g_ps_spec_valid = 1;   /* backend 1-65535 aralığını destekler */
        }
    } else {
        /* Metin ve tip değişmedikçe yeniden ayrıştırma (her karede 64KB
         * ayırma yapılmasın). Sonuç ayrı bir yapıda tutulur; böylece
         * range/top modundan dönüldüğünde bayat spec kullanılmaz. */
        if (strcmp(g_ps_list_last, g_ps_list) != 0 ||
            g_ps_list_last_type != g_ps_type_sel) {
            strncpy(g_ps_list_last, g_ps_list, sizeof(g_ps_list_last) - 1);
            g_ps_list_last[sizeof(g_ps_list_last) - 1] = '\0';
            g_ps_list_last_type = g_ps_type_sel;

            g_ps_list_spec_valid = 0;
            g_ps_list_parse_err[0] = '\0';
            char perr[128] = {0};
            if (!portscan_parse_ports(g_ps_list, &g_ps_list_spec, perr,
                                      sizeof(perr))) {
                snprintf(g_ps_list_parse_err, sizeof(g_ps_list_parse_err),
                         "%s", perr);
            } else if (ps_ports_are_protocols()) {
                int bad = 0;
                for (int i = 0; i < g_ps_list_spec.count; i++)
                    if (g_ps_list_spec.ports[i] > 255) bad++;
                if (bad)
                    snprintf(g_ps_list_parse_err, sizeof(g_ps_list_parse_err),
                             "%d value(s) above 255", bad);
                else
                    g_ps_list_spec_valid = 1;
            } else {
                g_ps_list_spec_valid = 1;
            }
        }

        if (g_ps_list_spec_valid) {
            g_ps_spec = g_ps_list_spec;   /* kopya: mod değişiminde güvenli */
            g_ps_spec_valid = 1;
            g_ps_list_count = g_ps_spec.count;
        } else {
            g_ps_list_count = 0;
            snprintf(err, sizeof(err), "%s", g_ps_list_parse_err);
        }
    }

    if (!g_ps_spec_valid) snprintf(g_ps_list_err, sizeof(g_ps_list_err), "%s", err);
    else g_ps_list_err[0] = '\0';
}

/* ================= Başlat ================= */
static void ps_start(void) {
    if (portscan_is_running()) {
        ps_msg("Scan already running");
        return;
    }

    /* 1) Hedefleri birleştir: seçili cihazlar + serbest metin */
    char (*targets)[MAX_IP_LEN] = NULL;
    const char **list = NULL;
    int n = 0;

    targets = calloc(PS_MAX_TARGETS, MAX_IP_LEN);
    list = calloc(PS_MAX_TARGETS, sizeof(char *));
    if (!targets || !list) {
        free(targets); free(list);
        ps_msg("Out of memory");
        return;
    }

    for (int i = 0; i < g_ps_sel_n && n < PS_MAX_TARGETS; i++) {
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(targets[j], g_ps_sel_ip[i]) == 0) dup = 1;
        if (!dup) {
            strncpy(targets[n], g_ps_sel_ip[i], MAX_IP_LEN - 1);
            n++;
        }
    }
    for (int i = 0; i < g_ps_extra_n && n < PS_MAX_TARGETS; i++) {
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(targets[j], g_ps_extra_ips[i]) == 0) dup = 1;
        if (!dup) {
            strncpy(targets[n], g_ps_extra_ips[i], MAX_IP_LEN - 1);
            n++;
        }
    }

    if (n == 0) {
        free(targets); free(list);
        ps_msg("No target selected (check a host or enter IP/CIDR)");
        return;
    }

    /* 2) PortSpec */
    ps_resolve_spec();
    if (!g_ps_spec_valid) {
        free(targets); free(list);
        ps_msg(g_ps_list_err[0] ? g_ps_list_err : "Invalid port selection");
        return;
    }

    /* 3) Stealth */
    StealthConfig cfg = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    cfg.timing_template = g_ps_timing;
    cfg.fragment_ip     = g_ps_frag || (g_ps_type_sel == 2);
    cfg.spoof_mac_enabled = g_ps_mac_spoof;
    cfg.adaptive_timeout  = g_ps_adaptive;
    cfg.service_detect    = g_ps_version;
    if (g_ps_adv_open) {
        cfg.min_rate        = atoi(g_ps_min_rate);
        cfg.max_rate        = atoi(g_ps_max_rate);
        cfg.jitter_percent  = atoi(g_ps_jitter);
        cfg.ttl_min         = atoi(g_ps_ttl_min);
        cfg.ttl_max         = atoi(g_ps_ttl_max);
        cfg.decoy_count     = atoi(g_ps_decoys);
        cfg.max_retransmits = atoi(g_ps_retrans);
        if (cfg.min_rate < 0) cfg.min_rate = 0;
        if (cfg.max_rate < 0) cfg.max_rate = 0;
    }
    portscan_set_stealth(cfg);

    /* 4) Tip eşlemesi (SYN+Frag ayrı bir backend tipi değildir) */
    static const PortScanType map[] = {
        PS_SCAN_CONNECT, PS_SCAN_SYN, PS_SCAN_SYN, PS_SCAN_FIN, PS_SCAN_NULL,
        PS_SCAN_XMAS, PS_SCAN_ACK, PS_SCAN_WINDOW, PS_SCAN_MAIMON,
        PS_SCAN_UDP, PS_SCAN_IP_PROTO
    };
    PortScanType type = map[g_ps_type_sel];

    for (int i = 0; i < n; i++) list[i] = targets[i];

    if (!portscan_start_multi(list, n, type, &g_ps_spec, (ScanConcurrencyMode)g_ps_mode)) {
        ps_msg("Failed to start scan (check targets/ports)");
    } else {
        char m[160];
        snprintf(m, sizeof(m), "Started %d target(s), %s (%s)",
                 n, portscan_type_name(type),
                 g_ps_mode == PS_MODE_PARALLEL ? "parallel" : "sequential");
        ps_msg(m);
        g_ps_sel_target = 0;
        g_ps_view_gen = 0;
        g_ps_view_ip[0] = '\0';
    }

    free(targets);
    free(list);
}

/* ================= Sonuç önbelleği ================= */
static void ps_sync_results(void) {
    g_ps_sums_n = portscan_get_all_results(g_ps_sums, PS_MAX_TARGETS);
    if (g_ps_sums_n <= 0) {
        g_ps_sel_target = 0;
        return;
    }
    if (g_ps_sel_target >= g_ps_sums_n) g_ps_sel_target = g_ps_sums_n - 1;

    const char *ip = g_ps_sums[g_ps_sel_target].target_ip;
    if (strcmp(ip, g_ps_view_ip) != 0) {
        portscan_free_results(&g_ps_view);
        g_ps_view_gen = 0;
        g_ps_sel_port = 0;
        g_ps_port_scroll = 0;
        g_ps_cve_scroll = 0;
        strncpy(g_ps_view_ip, ip, MAX_IP_LEN - 1);
        g_ps_view_ip[MAX_IP_LEN - 1] = '\0';
    }
    /* Yalnız değiştiyse ve en fazla 4 kez/sn kopyala: ağır struct
     * her karede taşınmaz, tarama yokken hiç taşınmaz. */
    double now = GetTime();
    if (now - g_ps_last_copy >= 0.25) {
        g_ps_last_copy = now;
        portscan_get_results_if_changed(ip, &g_ps_view_gen, &g_ps_view);
    }
}

/* ================= Sol panel ================= */
static void ps_draw_left(int x, int y, int w, int h) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, COLOR_BORDER_SUBTLE);

    int cx = x + UI_SPACE_4;
    int cw = w - UI_SPACE_4 * 2;
    int cy = y + UI_SPACE_3;

    /* --- Title --- */
    DrawTextBold("SONAR", cx, cy, 12, 0.4f, COLOR_TEXT);
    int run = portscan_is_running();
    {
        const char *st = run ? "Scanning" : "Ready";
        int stw = ui_text_w(st, 7);
        int stx = x + w - UI_SPACE_4 - stw;
        if (run) draw_ember_dot((float)(stx - 9), (float)(cy + 7), 2.8f);
        else     DrawCircle(stx - 9, cy + 7, 2.5f, COLOR_OK);
        DrawTextC(st, stx, cy + 2, 7, run ? COLOR_ACCENT2 : COLOR_OK);
    }
    cy += 18;
    ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw, "Port & Vulnerability Scanner");
    cy += 20;

    /* --- 1. Select Targets --- */
    char hint[48];
    snprintf(hint, sizeof(hint), "%d selected", g_ps_sel_n);
    ps_section(cx, cy, cw, "Devices to Scan", hint);
    cy += 18;

    int list_h = g_ps_adv_open ? 96 : 148;
    Rectangle lb = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawCardPanel(lb, COLOR_TERMINAL_BG, COLOR_BORDER_SUBTLE);

    int dev_n = g_scan.device_count;
    int rows_visible = list_h / PS_UI_ROW_H;
    float content_h = (float)dev_n * PS_UI_ROW_H;
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_dev_scroll > max_sc) g_ps_dev_scroll = max_sc;

    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), lb) &&
        max_sc > 0) {
        g_ps_dev_scroll -= GetMouseWheelMove() * 24;
        if (g_ps_dev_scroll < 0) g_ps_dev_scroll = 0;
        if (g_ps_dev_scroll > max_sc) g_ps_dev_scroll = max_sc;
    }

    BeginScissorModeScaled(cx + 1, cy + 1, cw - 8, list_h - 2);
    if (dev_n == 0) {
        DrawTextC("No discovered hosts — enter IP/CIDR below",
                  cx + 8, cy + 8, 8, COLOR_TEXT_DIM);
    }
    int first = (int)(g_ps_dev_scroll / PS_UI_ROW_H);
    for (int i = first; i < dev_n && i < first + rows_visible + 1; i++) {
        const char *ip = g_scan.devices[i].ip;
        int ry = cy + 2 + (int)(i * PS_UI_ROW_H - g_ps_dev_scroll);
        Rectangle row = {(float)(cx + 2), (float)ry, (float)(cw - 12), PS_UI_ROW_H - 2};
        int hov = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), row);
        int sel = ps_selected(ip);

        if (hov) DrawRectangleRounded(row, 0.2f, 4, (Color){255, 255, 255, 8});

        Rectangle cb = {(float)(row.x + 6), (float)(row.y + 4), 11, 11};
        DrawRectangleRounded(cb, 0.25f, 3,
                             sel ? ui_alpha(COLOR_ACCENT, 90) : (Color){255, 255, 255, 10});
        DrawRectangleRoundedLinesEx(cb, 0.25f, 3, 1.0f,
                                    sel ? COLOR_ACCENT : ui_alpha(COLOR_BORDER, 200));
        if (sel) {
            DrawLineEx((Vector2){cb.x + 2.5f, cb.y + 5.5f},
                       (Vector2){cb.x + 4.5f, cb.y + 7.5f}, 1.6f, COLOR_TEXT);
            DrawLineEx((Vector2){cb.x + 4.5f, cb.y + 7.5f},
                       (Vector2){cb.x + 8.5f, cb.y + 2.5f}, 1.6f, COLOR_TEXT);
        }
        DrawTextC(ip, (int)row.x + 24, (int)row.y + 3, 8, COLOR_TEXT);
        const char *nm = g_scan.devices[i].hostname[0]
                             ? g_scan.devices[i].hostname
                             : g_scan.devices[i].vendor;
        if (nm && nm[0]) {
            int nw = cw - 30 - ui_text_w(ip, 8) - 10;
            if (nw > 60) {
                char cut[48];
                snprintf(cut, sizeof(cut), "%.24s", nm);
                DrawTextC(cut, (int)row.x + cw - ui_text_w(cut, 7) - 14,
                          (int)row.y + 4, 7, COLOR_TEXT_DIM);
            }
        }
        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) ps_toggle_target(ip);
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5, (float)list_h,
                              content_h, &g_ps_dev_scroll);
    cy += list_h + 5;

    /* Serbest metin hedef */
    Rectangle tb = {(float)cx, (float)cy, (float)cw, 22};
    ps_textbox(1, tb, g_ps_extra, (int)sizeof(g_ps_extra));
    ui_placeholder(tb, g_ps_extra, g_ps_edit_field == 1,
                   "Extra targets: 10.0.0.5, 10.0.0.0/24, 10.0.0.10-20", 0);

    if (strcmp(g_ps_extra_prev, g_ps_extra) != 0) {
        strncpy(g_ps_extra_prev, g_ps_extra, sizeof(g_ps_extra_prev) - 1);
        g_ps_extra_prev[sizeof(g_ps_extra_prev) - 1] = '\0';
        if (g_ps_extra[0]) {
            g_ps_extra_n = portscan_expand_targets(g_ps_extra, g_ps_extra_ips,
                                                   PS_MAX_TARGETS,
                                                   g_ps_extra_err,
                                                   sizeof(g_ps_extra_err));
            if (g_ps_extra_n < 0) g_ps_extra_n = 0;
        } else {
            g_ps_extra_n = 0;
            g_ps_extra_err[0] = '\0';
        }
    }
    cy += 24;
    if (g_ps_extra[0] && g_ps_extra_n > 0) {
        char b[64];
        snprintf(b, sizeof(b), "+%d valid target(s)", g_ps_extra_n);
        DrawTextC(b, cx + 1, cy, 7, COLOR_GREEN);
    } else if (g_ps_extra[0]) {
        DrawTextC(g_ps_extra_err, cx + 1, cy, 7, COLOR_RED);
    }
    cy += 14;

    /* --- 2. Ports to Check (Always visible — primary choice for junior users) --- */
    char phint[48];
    if (g_ps_port_mode == PS_UI_LIST) {
        if (g_ps_spec_valid) snprintf(phint, sizeof(phint), "%d ports", g_ps_list_count);
        else                 snprintf(phint, sizeof(phint), "custom");
    } else if (g_ps_port_mode == PS_UI_TOP) {
        snprintf(phint, sizeof(phint), ps_ports_are_protocols() ? "top proto" : "fast · top 100");
    } else {
        snprintf(phint, sizeof(phint), "range");
    }
    ps_section(cx, cy, cw, "Ports to Check", phint);
    cy += 18;

    int prot = ps_ports_are_protocols();
    const char *p1 = prot ? "Top Proto" : "Top 100";
    const char *p2 = prot ? "1-255" : "Common";
    const char *p3 = "Custom";
    const char *p4 = "All";
    int w1 = ui_text_w(p1, 8) + 14;
    int w2 = ui_text_w(p2, 8) + 14;
    int w3 = ui_text_w(p3, 8) + 14;
    int w4 = ui_text_w(p4, 8) + 14;
    int prem = cw - (w1 + w2 + w3 + w4 + 15);
    if (prem > 0) {
        int ex = prem / 4;
        w1 += ex; w2 += ex; w3 += ex; w4 += prem - ex * 3;
    }
    int px = cx;

    if (ps_chip((Rectangle){(float)px, (float)cy, (float)w1, 22}, p1,
                g_ps_port_mode == PS_UI_TOP, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_TOP;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        ps_resolve_spec();
    }
    px += w1 + 5;
    if (ps_chip((Rectangle){(float)px, (float)cy, (float)w2, 22}, p2,
                g_ps_port_mode == PS_UI_RANGE && g_ps_preset == 1, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_RANGE; g_ps_preset = 1;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        snprintf(g_ps_range_a, sizeof(g_ps_range_a), "1");
        snprintf(g_ps_range_b, sizeof(g_ps_range_b), prot ? "255" : "1024");
        ps_resolve_spec();
    }
    px += w2 + 5;
    if (ps_chip((Rectangle){(float)px, (float)cy, (float)w3, 22}, p3,
                g_ps_port_mode == PS_UI_LIST, COLOR_ACCENT2, 1)) {
        if (g_ps_port_mode != PS_UI_LIST) {
            g_ps_port_mode = PS_UI_LIST;
            g_ps_edit_field = 4;
        }
        ps_resolve_spec();
    }
    px += w3 + 5;
    if (ps_chip((Rectangle){(float)px, (float)cy, (float)w4, 22}, p4,
                g_ps_port_mode == PS_UI_RANGE && g_ps_preset == 3, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_RANGE; g_ps_preset = 3;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        snprintf(g_ps_range_a, sizeof(g_ps_range_a), "1");
        snprintf(g_ps_range_b, sizeof(g_ps_range_b), prot ? "255" : "65535");
        ps_resolve_spec();
    }
    cy += 28;

    if (g_ps_port_mode == PS_UI_RANGE) {
        int iw = (cw - 34) / 2;
        ps_textbox(2, (Rectangle){(float)cx, (float)cy, (float)iw, 22},
                   g_ps_range_a, (int)sizeof(g_ps_range_a));
        DrawTextC("-", cx + iw + 6, cy + 5, 9, COLOR_TEXT_DIM);
        ps_textbox(3, (Rectangle){(float)(cx + iw + 16), (float)cy,
                                  (float)iw, 22},
                   g_ps_range_b, (int)sizeof(g_ps_range_b));
        int a = atoi(g_ps_range_a), b = atoi(g_ps_range_b);
        int maxp = prot ? 255 : 65535;
        if (a >= 1 && b >= a && b <= maxp) {
            portscan_spec_range(&g_ps_spec, a, b);
            g_ps_spec_valid = 1;
            g_ps_list_err[0] = 0;
        } else {
            g_ps_spec_valid = 0;
            snprintf(g_ps_list_err, sizeof(g_ps_list_err),
                     "Invalid range (1-%d)", maxp);
        }
        cy += 26;
    }

    if (g_ps_port_mode == PS_UI_LIST) {
        Rectangle orow = {(float)cx, (float)cy, (float)cw, 22};
        ps_textbox(4, orow, g_ps_list, (int)sizeof(g_ps_list));
        ui_placeholder(orow, g_ps_list, g_ps_edit_field == 4, "e.g. 22, 80, 443, 3389", 0);
        cy += 26;

        ps_resolve_spec();
        if (g_ps_list_err[0]) {
            ps_text_clip(cx + 1, cy, 7, COLOR_RED, cw, g_ps_list_err);
        } else {
            char b[96];
            snprintf(b, sizeof(b), "Scanning only these %d port(s)", g_ps_list_count);
            DrawTextC(b, cx + 1, cy, 7, COLOR_OK);
        }
        cy += 14;
    } else if (g_ps_port_mode == PS_UI_RANGE && g_ps_list_err[0]) {
        ps_text_clip(cx + 1, cy, 7, COLOR_RED, cw, g_ps_list_err);
        cy += 14;
    }

    int aud = ui_switch(cx, (Rectangle){(float)(cx + cw - 32), (float)cy, 32, 16},
                        g_ps_audit_on, "Check misconfigurations (SMB/TLS/Redis)");
    if (aud != g_ps_audit_on) {
        g_ps_audit_on = aud;
        portscan_set_active_audit(g_ps_audit_on);
    }
    cy += 24;

    /* --- 3. Progressive Disclosure: Advanced Scan Options (Scan Type, T0-T5, Stealth/Rate) --- */
    static const char *const types[] = {
        "TCP Connect", "TCP SYN", "TCP SYN + Frag", "TCP FIN", "TCP NULL",
        "TCP XMAS", "TCP ACK", "TCP Window", "TCP Maimon", "UDP",
        "IP Protocol (nmap -sO)"
    };
    {
        char adv_sub[64];
        snprintf(adv_sub, sizeof(adv_sub), "%s · T%d", types[g_ps_type_sel], g_ps_timing);
        Rectangle adv_r = {(float)cx, (float)cy, (float)cw, 24.0f};
        ui_collapsible_header(adv_r, "Advanced Scan Options", adv_sub, &g_ps_adv_open);
        ui_tooltip(adv_r, "Configure probe method (SYN/UDP/FIN), speed template (T0-T5), rate limits, and stealth");
        cy += 30;
    }

    if (g_ps_adv_open) {
        ps_section(cx, cy, cw, "Scan Method", "probe type");
        cy += 16;
        Rectangle tr = {(float)cx, (float)cy, (float)cw, 24};
        ps_combo(tr, types, 11, &g_ps_type_sel);
        if (g_ps_combo_changed) {
            g_ps_combo_changed = 0;
            if (g_ps_type_sel == 2) g_ps_frag = 1;
            ps_resolve_spec();
        }
        cy += 30;

        ps_section(cx, cy, cw, "Scan Speed", portscan_timing_name(g_ps_timing));
        cy += 16;
        int tw = (cw - 5 * 4) / 6;
        if (tw < 34) tw = 34;
        for (int i = 0; i < 6; i++) {
            char lbl[4] = { 'T', (char)('0' + i), 0, 0 };
            if (ps_chip((Rectangle){(float)(cx + i * (tw + 4)), (float)cy,
                                    (float)tw, 20}, lbl, g_ps_timing == i,
                        COLOR_ACCENT2, 1))
                g_ps_timing = i;
        }
        cy += 26;

        int mpw = (cw - 6) / 2;
        int mqw = cw - 6 - mpw;
        if (ps_chip((Rectangle){(float)cx, (float)cy, (float)mpw, 20},
                    "Parallel", g_ps_mode == PS_MODE_PARALLEL, COLOR_ACCENT2, 1))
            g_ps_mode = PS_MODE_PARALLEL;
        if (ps_chip((Rectangle){(float)(cx + mpw + 6), (float)cy, (float)mqw, 20},
                    "Sequential", g_ps_mode == PS_MODE_SEQUENTIAL, COLOR_ACCENT2, 1))
            g_ps_mode = PS_MODE_SEQUENTIAL;
        cy += 26;

        int colw = (cw - 10) / 2;
        struct {
            const char *lbl;
            char *buf;
            int   sz;
            int   id;
        } fields[7] = {
            { "min-rate", g_ps_min_rate, (int)sizeof(g_ps_min_rate), 10 },
            { "max-rate", g_ps_max_rate, (int)sizeof(g_ps_max_rate), 11 },
            { "jitter %", g_ps_jitter,   (int)sizeof(g_ps_jitter),   12 },
            { "retries",  g_ps_retrans,  (int)sizeof(g_ps_retrans),  13 },
            { "TTL min",  g_ps_ttl_min,  (int)sizeof(g_ps_ttl_min),  14 },
            { "TTL max",  g_ps_ttl_max,  (int)sizeof(g_ps_ttl_max),  15 },
            { "decoys",   g_ps_decoys,   (int)sizeof(g_ps_decoys),   16 },
        };
        for (int i = 0; i < 7; i++) {
            int c = i % 2;
            int r = i / 2;
            int fx = cx + c * (colw + 10);
            int fy = cy + r * 22;
            if (fy + 20 > y + h - 92) break;
            DrawTextC(fields[i].lbl, fx, fy + 5, 7, COLOR_TEXT_DIM);
            ps_textbox(fields[i].id,
                       (Rectangle){(float)(fx + 54), (float)fy,
                                   (float)(colw - 54), 19},
                       fields[i].buf, fields[i].sz);
        }
        int fy = cy + 4 * 22;
        if (fy + 40 <= y + h - 48) {
            g_ps_mac_spoof = ps_switch((Rectangle){(float)(cx + colw - 30),
                                                   (float)(fy + 2), 30, 14},
                                       g_ps_mac_spoof, "MAC spoof");
            g_ps_adaptive = ps_switch((Rectangle){(float)(cx + cw - 30),
                                                  (float)(fy + 2), 30, 14},
                                      g_ps_adaptive, "Adaptive RTT");
            fy += 20;
            int frag_eff = (g_ps_frag || g_ps_type_sel == 2);
            int frag_new = ps_switch((Rectangle){(float)(cx + colw - 30),
                                                 (float)(fy + 2), 30, 14},
                                     frag_eff, "Fragment");
            if (frag_new != frag_eff) {
                if (!frag_new && g_ps_type_sel == 2) g_ps_type_sel = 1;
                g_ps_frag = frag_new;
            }
            g_ps_version = ps_switch((Rectangle){(float)(cx + cw - 30),
                                                 (float)(fy + 2), 30, 14},
                                     g_ps_version, "Service Ver");
        }
    }

    /* --- Bottom: Start / Stop primary CTA --- */
    int by = y + h - 42;
    int div_y = by - 10;
    DrawRectangle((float)cx, (float)div_y, (float)cw, 1, COLOR_BORDER_SUBTLE);

    run = portscan_is_running();
    const char *sl = run ? "Scanning..." : "Start Scan";
    int stopw = 78;
    int startw = cw - stopw - 8;
    if (startw < 110) startw = 110;
    Rectangle startb = {(float)cx, (float)by, (float)startw, 28};
    Rectangle stopb = {(float)(cx + startw + 8), (float)by, (float)stopw, 28};
    if (ui_btn_primary(startb, sl, !run && !g_ps_input_locked, 9)) {
        ps_start();
    }
    if (ui_btn_danger(stopb, "Stop", run && !g_ps_input_locked, 8)) {
        portscan_stop();
        ps_msg("Stop requested");
    }
}

/* ================= Sağ panel ================= */
static Color ps_status_color(PortStatus s) {
    switch (s) {
    case PORT_OPEN:          return COLOR_GREEN;
    case PORT_CLOSED:        return COLOR_TEXT_DIM;
    case PORT_FILTERED:      return COLOR_AMBER;
    case PORT_OPEN_FILTERED: return COLOR_SOFT_ORANGE;
    case PORT_UNFILTERED:    return COLOR_ACCENT2;
    default:                 return COLOR_TEXT_DIM;
    }
}

static const char *ps_cve_sev_lbl(const char *sev) {
    if (!sev) return "LOW";
    if (strcmp(sev, "CRITICAL") == 0) return "CRITICAL";
    if (strcmp(sev, "HIGH") == 0)     return "HIGH";
    if (strcmp(sev, "MEDIUM") == 0)   return "MEDIUM";
    return "LOW";
}

static Color ps_cvss_color(float cvss) {
    if (cvss >= 9.0f) return COLOR_RED;
    if (cvss >= 7.0f) return COLOR_ORANGE;
    if (cvss >= 4.0f) return COLOR_YELLOW;
    return COLOR_GREEN;
}

static void ps_badge(int *bx, int y, const char *text, Color c) {
    int w = ui_pill_badge(*bx, y, text, 7, c);
    *bx += w + 5;
}

static void ps_reload_cve_db(void) {
    int rc = cve_db_reload();
    cve_db_get_info(&g_ps_cve_info);
    g_ps_cve_info_ready = 1;
    int hits = portscan_recheck_vulns();
    g_ps_view_gen = 0;   /* anlık görüntüyü hemen yenile */
    g_ps_last_copy = 0;
    char msg[160];
    if (rc >= 0 && g_ps_cve_info.loaded) {
        snprintf(msg, sizeof(msg),
                 "CVE DB reloaded: %d rules (v%s) · %d matches",
                 g_ps_cve_info.rule_count,
                 g_ps_cve_info.version[0] ? g_ps_cve_info.version : "-",
                 hits);
    } else {
        snprintf(msg, sizeof(msg),
                 "CVE DB not found (check assets/cve_db.tsv)");
    }
    ps_msg(msg);
}

static void ps_draw_target_list(int x, int y, int w, int h) {
    if (!g_ps_cve_info_ready) {
        cve_db_get_info(&g_ps_cve_info);
        cve_nvd_get_info(&g_ps_nvd_info);
        g_ps_cve_info_ready = 1;
    }

    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, COLOR_BORDER_SUBTLE);
    DrawTextBold("Scan Results", x + 12, y + 8, 10, 0.3f, COLOR_TEXT);

    /* Top-right controls: Import + Custom Checks + Update CVE DB + Reload */
    int rw = ui_text_w("Reload DB", 8) + 18;
    Rectangle rbtn = {(float)(x + w - rw - 10), (float)(y + 5), (float)rw, 21};
    if (ps_chip(rbtn, "Reload DB", 0, COLOR_ACCENT2, 1)) {
        ps_reload_cve_db();
        cve_nvd_get_info(&g_ps_nvd_info);
    }
    ui_tooltip(rbtn, "Reload local vulnerability (CVE) database from disk");

    const char *ulbl = g_ps_upd_busy ? "Updating..." : "Update CVEs";
    int uw = ui_text_w(ulbl, 8) + 18;
    Rectangle ubtn = {rbtn.x - 6.0f - (float)uw, (float)(y + 5), (float)uw, 21};
    if (ps_chip(ubtn, ulbl, g_ps_upd_busy, COLOR_OK, !g_ps_upd_busy))
        ps_start_nvd_update();
    ui_tooltip(ubtn, "Download latest known vulnerability feeds (NVD / CISA KEV)");

    char ylbl[32];
    snprintf(ylbl, sizeof(ylbl), "Custom Checks (%d)", sonar_yaml_count());
    int yw = ui_text_w(ylbl, 8) + 18;
    Rectangle ybtn = {ubtn.x - 6.0f - (float)yw, (float)(y + 5), (float)yw, 21};
    if (ps_chip(ybtn, ylbl, g_ps_yaml_modal, COLOR_SOFT_ORANGE, 1)) {
        sonar_yaml_reload();
        g_ps_yaml_scroll = 0.0f;
        g_ps_yaml_modal = 1;
        g_ps_yaml_just_opened = 1;
    }
    ui_tooltip(ybtn, "Run custom YAML security probes against discovered open ports");

    int iw = ui_text_w("Import", 8) + 18;
    Rectangle ibtn = {ybtn.x - 6.0f - (float)iw, (float)(y + 5), (float)iw, 21};
    if (ps_chip(ibtn, "Import", g_ps_imp_modal, COLOR_OK, 1)) {
        g_ps_imp_modal = 1;
        g_ps_imp_just_opened = 1;
        g_ps_imp_err = 0;
    }
    ui_tooltip(ibtn, "Import scan results from Nmap, Masscan, or Nessus files");

    int title_end = x + 12 + ui_bold_w_sp("Scan Results", 10, 0.3f) + 10;

    char dbtxt[128];
    if (g_ps_cve_info.loaded) {
        if (g_ps_nvd_info.loaded && g_ps_nvd_info.rule_count > 0)
            snprintf(dbtxt, sizeof(dbtxt), "CVE DB: %d + %d NVD (%d KEV)",
                     g_ps_cve_info.rule_count, g_ps_nvd_info.rule_count,
                     g_ps_nvd_info.kev_count);
        else
            snprintf(dbtxt, sizeof(dbtxt), "CVE DB: %d rules · %s",
                     g_ps_cve_info.rule_count, g_ps_cve_info.version);
    } else {
        snprintf(dbtxt, sizeof(dbtxt), "CVE DB: not loaded");
    }
    int db_lim = (int)ibtn.x - 10;
    int db_min_x = title_end + 86;
    if (db_lim - db_min_x > 80) {
        int dbw = ui_text_w(dbtxt, 7);
        int dbx = db_lim - dbw;
        if (dbx < db_min_x) dbx = db_min_x;
        ps_text_clip(dbx, y + 9, 7,
                     g_ps_cve_info.loaded ? COLOR_TEXT_DIM : COLOR_AMBER,
                     db_lim - dbx, dbtxt);
    }

    if (g_ps_sums_n == 0) {
        DrawTextC("No scans yet", title_end, y + 9, 7, COLOR_TEXT_DIM);
        return;
    }
    char b[64];
    snprintf(b, sizeof(b), "%d target%s", g_ps_sums_n, g_ps_sums_n == 1 ? "" : "s");
    DrawTextC(b, title_end, y + 9, 7, COLOR_TEXT_DIM);
    DrawRectangle(x + 6, y + 25, w - 12, 1, ui_alpha(COLOR_BORDER, 100));

    int top = y + 29;
    int rows = h - 33;
    float content = (float)g_ps_sums_n * PS_UI_TARGET_H;
    float max_sc = content - (float)rows;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_sum_scroll > max_sc) g_ps_sum_scroll = max_sc;

    Rectangle area = {(float)x, (float)top, (float)w, (float)rows};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), area) &&
        max_sc > 0) {
        g_ps_sum_scroll -= GetMouseWheelMove() * 30;
        if (g_ps_sum_scroll < 0) g_ps_sum_scroll = 0;
        if (g_ps_sum_scroll > max_sc) g_ps_sum_scroll = max_sc;
    }

    BeginScissorModeScaled(x + 1, top, w - 2, rows);
    for (int i = 0; i < g_ps_sums_n; i++) {
        int ry = top + (int)(i * PS_UI_TARGET_H - g_ps_sum_scroll);
        if (ry > top + rows || ry + PS_UI_TARGET_H < top) continue;

        Rectangle row = {(float)(x + 5), (float)ry, (float)(w - 10),
                         PS_UI_TARGET_H - 4};
        int sel = (i == g_ps_sel_target);
        int hov = CheckCollisionPointRec(GetMousePosition(), row);
        DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4,
                             sel ? ui_alpha(COLOR_ACCENT, 26)
                                 : (hov ? (Color){255, 255, 255, 9}
                                        : (Color){255, 255, 255, 3}));
        if (sel)
            DrawRectangle((int)row.x + 1, (int)row.y + 6, 2, (int)row.height - 12,
                          COLOR_ACCENT);

        DrawTextC(g_ps_sums[i].target_ip, (int)row.x + 8, (int)row.y + 5, 9,
                  COLOR_TEXT);
        const char *st = g_ps_sums[i].versioning
                             ? "versioning"
                             : (g_ps_sums[i].is_scanning
                                    ? "scanning"
                                    : (g_ps_sums[i].cancelled ? "cancelled"
                                                              : "completed"));
        Color stc = (g_ps_sums[i].versioning || g_ps_sums[i].is_scanning)
                        ? COLOR_ACCENT2
                        : (g_ps_sums[i].cancelled ? COLOR_RED : COLOR_GREEN);
        draw_led((float)(row.x + 10), (float)(row.y + 24), 2.5f, stc,
                 g_ps_sums[i].is_scanning);
        DrawTextC(st, (int)row.x + 18, (int)row.y + 19, 7, stc);

        /* açık port vurgusu */
        char oc[32];
        snprintf(oc, sizeof(oc), "%d open", g_ps_sums[i].open_count);
        DrawTextC(oc, (int)(row.x + 114), (int)row.y + 5, 8,
                  g_ps_sums[i].open_count ? COLOR_GREEN : COLOR_TEXT_DIM);

        int bx = (int)(row.x + 174);
        if (g_ps_sums[i].total_vulns_found > 0) {
            char vb[48];
            snprintf(vb, sizeof(vb), "%d CVE · CVSS %.1f",
                     g_ps_sums[i].total_vulns_found, g_ps_sums[i].max_cvss);
            ps_badge(&bx, (int)row.y + 4, vb,
                     ps_cvss_color(g_ps_sums[i].max_cvss));
            if (g_ps_sums[i].crit_vuln_count > 0) {
                char cb[24];
                snprintf(cb, sizeof(cb), "%d CRIT",
                         g_ps_sums[i].crit_vuln_count);
                ps_badge(&bx, (int)row.y + 4, cb, COLOR_RED);
            }
        }
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_CONNECT)
            ps_badge(&bx, (int)row.y + 4, "CONNECT FALLBACK", COLOR_RED);
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_MAC)
            ps_badge(&bx, (int)row.y + 4, "NO MAC SPOOF", COLOR_AMBER);
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_RAW)
            ps_badge(&bx, (int)row.y + 4, "RAW LIMITED", COLOR_AMBER);
        if (g_ps_sums[i].results_overflow) {
            char ob[64];
            snprintf(ob, sizeof(ob), "+%d truncated",
                     g_ps_sums[i].results_overflow);
            ps_badge(&bx, (int)row.y + 4, ob, COLOR_ORANGE);
        }

        /* ilerleme çubuğu */
        float pw = row.width - 16;
        float frac = 0.0f;
        if (g_ps_sums[i].total_target_ports > 0)
            frac = (float)g_ps_sums[i].total_scanned /
                   (float)g_ps_sums[i].total_target_ports;
        if (frac > 1.0f) frac = 1.0f;
        Rectangle pbg = {row.x + 8, row.y + 34, pw, 3};
        DrawRectangleRounded(pbg, 0.6f, 4, (Color){255, 255, 255, 14});
        if (frac > 0.0f)
            DrawRectangleRounded((Rectangle){pbg.x, pbg.y, pw * frac, 3},
                                 0.6f, 4,
                                 g_ps_sums[i].is_scanning ? COLOR_ACCENT2
                                                          : COLOR_GREEN);

        if (hov && !g_ps_input_locked &&
            IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_ps_sel_target = i;
            g_ps_sel_port = 0;
            g_ps_port_scroll = 0;
            g_ps_cve_scroll = 0;
        }
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(x + w - 6), (float)top, 5, (float)rows,
                              content, &g_ps_sum_scroll);
}

static void ps_draw_detail(int x, int y, int w, int h) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 120));

    if (g_ps_sums_n == 0) {
        DrawTextC("Select targets and start a scan", x + 12, y + 12, 9,
                  COLOR_TEXT_DIM);
        DrawTextC("Check discovered hosts on the left or enter custom",
                  x + 12, y + 30, 7, ui_alpha(COLOR_TEXT_DIM, 160));
        DrawTextC("IP / CIDR / range targets.", x + 12, y + 44, 7,
                  ui_alpha(COLOR_TEXT_DIM, 160));
        return;
    }

    PortScanTargetSummary *s = &g_ps_sums[g_ps_sel_target];

    DrawTextC(s->target_ip, x + 10, y + 8, 11, COLOR_TEXT);
    DrawTextC(portscan_type_name(s->scan_type),
              x + 10 + ui_text_w(s->target_ip, 11) + 12, y + 10, 8,
              COLOR_TEXT_DIM);

    /* Top-right filter buttons: Findings (N) + Vulnerable Only (N) */
    char flbl[48];
    snprintf(flbl, sizeof(flbl), "Vulnerable Only (%d)",
             g_ps_view.vuln_ports_count);
    int fw = ui_text_w(flbl, 8) + 16;
    Rectangle fbtn = {(float)(x + w - fw - 10), (float)(y + 6), (float)fw, 20};
    if (ps_chip(fbtn, flbl, g_ps_cve_only,
                g_ps_view.total_vulns_found > 0 ? COLOR_RED : COLOR_ACCENT2, 1)) {
        g_ps_cve_only = !g_ps_cve_only;
        g_ps_port_scroll = 0;
        g_ps_cve_scroll = 0;
    }

    int aud_n = portscan_audit_count();
    char albl[36];
    snprintf(albl, sizeof(albl), "Findings (%d)", aud_n);
    int aw = ui_text_w(albl, 7) + 14;
    Rectangle abtn = {fbtn.x - 6.0f - (float)aw, (float)(y + 6), (float)aw, 20};
    if (ps_chip(abtn, albl, g_ps_audit_modal,
                aud_n > 0 ? COLOR_ORANGE : COLOR_TEXT_SEC, 1)) {
        g_ps_audit_scroll = 0;
        g_ps_audit_modal = 1;
        g_ps_audit_just_opened = 1;
    }

    int bx = x + 10 + ui_text_w(s->target_ip, 11) +
             ui_text_w(portscan_type_name(s->scan_type), 8) + 22;
    int bx_lim = (int)abtn.x - 8;

    if (g_ps_view.os_guess[0] && strcmp(g_ps_view.os_guess, "Unknown") != 0) {
        char osb[96];
        if (g_ps_view.os_confidence > 0)
            snprintf(osb, sizeof(osb), "OS: %.40s (%d%%)", g_ps_view.os_guess, g_ps_view.os_confidence);
        else
            snprintf(osb, sizeof(osb), "OS: %.48s", g_ps_view.os_guess);
        if (bx + ui_text_w(osb, 7) + 12 <= bx_lim)
            ps_badge(&bx, y + 7, osb, COLOR_GREEN);
    }

    if (g_ps_view.total_vulns_found > 0) {
        char vsum[56];
        snprintf(vsum, sizeof(vsum), "%d CVE · max %.1f",
                 g_ps_view.total_vulns_found, g_ps_view.max_cvss);
        if (bx + ui_text_w(vsum, 7) + 12 <= bx_lim)
            ps_badge(&bx, y + 7, vsum, ps_cvss_color(g_ps_view.max_cvss));
        if (g_ps_view.crit_vuln_count > 0) {
            char cb[24];
            snprintf(cb, sizeof(cb), "%d CRIT", g_ps_view.crit_vuln_count);
            if (bx + ui_text_w(cb, 7) + 12 <= bx_lim)
                ps_badge(&bx, y + 7, cb, COLOR_RED);
        }
        if (g_ps_view.high_vuln_count > 0) {
            char hb[24];
            snprintf(hb, sizeof(hb), "%d HIGH", g_ps_view.high_vuln_count);
            if (bx + ui_text_w(hb, 7) + 12 <= bx_lim)
                ps_badge(&bx, y + 7, hb, COLOR_ORANGE);
        }
    }
    if ((s->degraded_mask & PS_DEGRADE_CONNECT) &&
        bx + ui_text_w("NO RAW: CONNECT FALLBACK", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 7, "NO RAW: CONNECT FALLBACK", COLOR_RED);
    if ((s->degraded_mask & PS_DEGRADE_MAC) &&
        bx + ui_text_w("MAC SPOOF UNAVAILABLE", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 7, "MAC SPOOF UNAVAILABLE", COLOR_AMBER);
    if ((s->degraded_mask & PS_DEGRADE_RAW) &&
        bx + ui_text_w("RAW/ICMP LIMITED", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 7, "RAW/ICMP LIMITED", COLOR_AMBER);
    if (s->results_overflow) {
        char ob[96];
        snprintf(ob, sizeof(ob), "%d more ports hidden",
                 s->results_overflow);
        if (bx + ui_text_w(ob, 7) + 12 <= bx_lim)
            ps_badge(&bx, y + 7, ob, COLOR_ORANGE);
    }

    /* istatistik satırı */
    char line[300];
    snprintf(line, sizeof(line),
             "open %d   closed %d   filtered %d   open|filtered %d   vuln ports %d (%d CVE)   scanned %d/%d   %.1fs   %.0f pps",
             s->open_count, s->closed_count, s->filtered_count,
             s->open_filtered_count, g_ps_view.vuln_ports_count,
             g_ps_view.total_vulns_found, s->total_scanned,
             s->total_target_ports, s->scan_time_sec, g_ps_view.actual_pps);
    ps_text_clip(x + 10, y + 27, 7, COLOR_TEXT_SEC, w - 20, line);

    DrawRectangle(x + 6, y + 42, w - 12, 1, ui_alpha(COLOR_BORDER, 100));

    /* başlıklar: VERSION ve ayrı CVE / CVSS sütunu */
    int hy = y + 48;
    int prot = (s->scan_type == PS_SCAN_IP_PROTO);
    DrawTextC(prot ? "PROTO" : "PORT", x + 12, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("SERVICE", x + 56, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("VERSION", x + 122, hy, 7, COLOR_ACCENT2);
    DrawTextC("CVE / CVSS", x + 282, hy, 7, COLOR_RED);
    DrawTextC("STATE", x + 436, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("METHOD", x + 510, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("RTT", x + 584, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("TTL", x + 626, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("BANNER / INFO", x + 662, hy, 7, COLOR_TEXT_DIM);
    DrawRectangle(x + 6, hy + 13, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

    int top = hy + 17;

    /* Görünür satır indekslerini hazırla (Yalnız CVE'li filtresi dahil) */
    int vis_idx[PS_MAX_RESULTS];
    int vis_n = 0;
    for (int i = 0; i < g_ps_view.ports_count && vis_n < PS_MAX_RESULTS; i++) {
        if (g_ps_cve_only && g_ps_view.ports[i].vuln_count <= 0) continue;
        vis_idx[vis_n++] = i;
    }

    if (g_ps_view.ports_count == 0) {
        if (s->versioning)
            DrawTextC("Probing service versions and matching CVEs...",
                      x + 12, top + 4, 8, COLOR_ACCENT2);
        else if (s->is_scanning)
            DrawTextC("Scanning...", x + 12, top + 4, 8, COLOR_TEXT_DIM);
        else
            DrawTextC("No interesting ports found (open / open|filtered / unfiltered)",
                      x + 12, top + 4, 8, COLOR_TEXT_DIM);
        return;
    }

    if (vis_n == 0) {
        DrawTextC("No ports with offline CVE matches on this host (disable filter to show all).",
                  x + 12, top + 6, 8, COLOR_TEXT_DIM);
        return;
    }

    /* Seçili portun görünür listede geçerli olduğundan emin ol */
    int sel_valid = 0;
    for (int vi = 0; vi < vis_n; vi++) {
        if (vis_idx[vi] == g_ps_sel_port) { sel_valid = 1; break; }
    }
    if (!sel_valid) {
        g_ps_sel_port = vis_idx[0];
        g_ps_cve_scroll = 0;
    }

    PortResult *selp = &g_ps_view.ports[g_ps_sel_port];
    int card_h = (selp->vuln_count > 0) ? 156 : 66;
    if (card_h > h - (top - y) - 70) {
        card_h = h - (top - y) - 70;
        if (card_h < 62) card_h = 62;
    }
    int rows_h = h - (top - y) - card_h - 8;
    if (rows_h < PS_UI_ROW_H) rows_h = PS_UI_ROW_H;

    float content = (float)vis_n * PS_UI_ROW_H;
    float max_sc = content - (float)rows_h;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_port_scroll > max_sc) g_ps_port_scroll = max_sc;

    Rectangle area = {(float)x, (float)top, (float)w, (float)rows_h};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), area) &&
        max_sc > 0) {
        g_ps_port_scroll -= GetMouseWheelMove() * 30;
        if (g_ps_port_scroll < 0) g_ps_port_scroll = 0;
        if (g_ps_port_scroll > max_sc) g_ps_port_scroll = max_sc;
    }

    BeginScissorModeScaled(x + 2, top, w - 6, rows_h);
    for (int vi = 0; vi < vis_n; vi++) {
        int idx = vis_idx[vi];
        PortResult *p = &g_ps_view.ports[idx];
        int ry = top + (int)(vi * PS_UI_ROW_H - g_ps_port_scroll);
        if (ry > top + rows_h || ry + PS_UI_ROW_H < top) continue;

        int row_hov = !g_ps_input_locked &&
                      CheckCollisionPointRec(GetMousePosition(),
                                             (Rectangle){(float)(x + 4), (float)ry,
                                                         (float)(w - 10), PS_UI_ROW_H});
        if (vi & 1)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          (Color){255, 255, 255, 4});
        if (p->vuln_count > 0 && idx != g_ps_sel_port)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          ui_alpha(cve_severity_color(p->vulns[0].severity), 12));
        if (idx == g_ps_sel_port)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          ui_alpha(COLOR_ACCENT, 26));
        else if (row_hov)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          (Color){255, 255, 255, 8});

        if (p->vuln_count > 0)
            DrawRectangle(x + 4, ry + 1, 3, PS_UI_ROW_H - 2,
                          cve_severity_color(p->vulns[0].severity));

        if (row_hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            if (g_ps_sel_port != idx) {
                g_ps_sel_port = idx;
                g_ps_cve_scroll = 0;
            }
        }

        char num[16];
        snprintf(num, sizeof(num), "%d", p->port);
        DrawTextC(num, x + 12, ry + 5, 8, COLOR_TEXT);

        ps_text_clip(x + 56, ry + 5, 8, COLOR_TEXT_SEC, 60, p->service);

        /* VERSION: ürün + sürüm, güven oranına göre renkli */
        char ver[128];
        if (p->product[0] && p->version[0])
            snprintf(ver, sizeof(ver), "%s %s", p->product, p->version);
        else if (p->product[0])
            snprintf(ver, sizeof(ver), "%s", p->product);
        else if (p->version[0])
            snprintf(ver, sizeof(ver), "%s", p->version);
        else
            snprintf(ver, sizeof(ver), "-");
        Color vc = COLOR_TEXT_DIM;
        if (p->version_confidence >= 90)      vc = COLOR_GREEN;
        else if (p->version_confidence >= 70) vc = COLOR_TEXT_SEC;
        else if (p->version_confidence > 0)   vc = COLOR_AMBER;
        if (p->is_ssl)
            DrawCircle(x + 115, ry + 10, 3, COLOR_SOFT_ORANGE);
        ps_text_clip(x + 122, ry + 5, 7, vc, 154, ver);

        /* CVE / CVSS ayrı sütunu — cercevesiz yumusak skor etiketi */
        if (p->vuln_count > 0) {
            Color vcve = cve_severity_color(p->vulns[0].severity);
            char score[12];
            snprintf(score, sizeof(score), "%.1f", p->vulns[0].cvss);
            int sw = ui_pill_badge(x + 282, ry + 3, score, 7, vcve);

            char cid[48];
            if (p->vuln_count > 1)
                snprintf(cid, sizeof(cid), "%s +%d",
                         p->vulns[0].cve_id, p->vuln_count - 1);
            else
                snprintf(cid, sizeof(cid), "%s", p->vulns[0].cve_id);
            ps_text_clip(x + 282 + sw + 5, ry + 5, 7, vcve, 148 - sw - 6, cid);
        } else if (p->version[0]) {
            DrawTextC("clean", x + 282, ry + 5, 7, ui_alpha(COLOR_GREEN, 160));
        } else {
            DrawTextC("-", x + 282, ry + 5, 7, COLOR_TEXT_DIM);
        }

        Color sc = ps_status_color(p->status);
        DrawTextC(portscan_status_name(p->status), x + 436, ry + 5, 7, sc);

        const char *mth = portscan_method_name(p->actual_method);
        Color mc = (p->actual_method == PS_METHOD_CONNECT &&
                    (s->degraded_mask & PS_DEGRADE_CONNECT))
                       ? COLOR_RED
                       : COLOR_TEXT_DIM;
        DrawTextC(mth, x + 510, ry + 5, 7, mc);

        char rtt[24];
        if (p->rtt_ms > 0.0) snprintf(rtt, sizeof(rtt), "%.1f", p->rtt_ms);
        else                 snprintf(rtt, sizeof(rtt), "-");
        DrawTextC(rtt, x + 584, ry + 5, 7, COLOR_TEXT_SEC);

        char ttl[12];
        if (p->ttl > 0) snprintf(ttl, sizeof(ttl), "%d", p->ttl);
        else            snprintf(ttl, sizeof(ttl), "-");
        DrawTextC(ttl, x + 626, ry + 5, 7, COLOR_TEXT_SEC);

        /* BANNER / INFO: CVE tarafından ezilmez */
        int bmaxw = w - 676;
        const char *txt = p->info[0] ? p->info : p->banner;
        ps_text_clip(x + 662, ry + 5, 7,
                     txt[0] ? COLOR_TEXT_SEC : COLOR_TEXT_DIM, bmaxw,
                     txt[0] ? txt : "-");
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(x + w - 6), (float)top, 5, (float)rows_h,
                              content, &g_ps_port_scroll);

    /* --- Seçili port zafiyet & detay kartı --- */
    selp = &g_ps_view.ports[g_ps_sel_port];
    Rectangle card = {(float)(x + 8), (float)(y + h - card_h),
                      (float)(w - 16), (float)(card_h - 6)};
    DrawRectangleRounded(card, ui_roundness(card, 4.0f), 6, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(card, ui_roundness(card, 4.0f), 6, 1.0f,
                                ui_alpha(COLOR_BORDER, 90));

    char l1[192];
    snprintf(l1, sizeof(l1), "%d/%s  ·  %.20s  ·  %.20s", selp->port,
             prot ? "proto" : "tcp", selp->service,
             portscan_status_name(selp->status));
    ps_text_clip((int)card.x + 8, (int)card.y + 6, 8, COLOR_TEXT,
                 (int)card.width - 16, l1);

    int cbx = (int)card.x + 8 + ui_text_w(l1, 8) + 10;
    int cb_lim = (int)(card.x + card.width) - 8;
    if (selp->is_ssl && cbx + ui_text_w("TLS", 7) + 12 <= cb_lim)
        ps_badge(&cbx, (int)card.y + 4, "TLS", COLOR_SOFT_ORANGE);
    if (selp->is_auth_required && cbx + ui_text_w("AUTH", 7) + 12 <= cb_lim)
        ps_badge(&cbx, (int)card.y + 4, "AUTH", COLOR_AMBER);
    if (selp->version_confidence > 0) {
        char vb[32];
        snprintf(vb, sizeof(vb), "conf %d%%", selp->version_confidence);
        if (cbx + ui_text_w(vb, 7) + 12 <= cb_lim)
            ps_badge(&cbx, (int)card.y + 4, vb,
                     selp->version_confidence >= 90 ? COLOR_GREEN : COLOR_AMBER);
    }
    if (selp->vuln_count > 0) {
        char vc[48];
        snprintf(vc, sizeof(vc), "%d CVE · max CVSS %.1f",
                 selp->vuln_count, selp->vulns[0].cvss);
        if (cbx + ui_text_w(vc, 7) + 12 <= cb_lim)
            ps_badge(&cbx, (int)card.y + 4, vc,
                     cve_severity_color(selp->vulns[0].severity));
    }

    /* 2. satır: ürün/sürüm + banner/bilgi (CVE varken de görünür) */
    char l2[320];
    const char *bn = selp->info[0] ? selp->info
                                   : (selp->banner[0] ? selp->banner : "");
    if (selp->product[0] || selp->version[0]) {
        if (bn[0])
            snprintf(l2, sizeof(l2), "%.55s %.30s  ·  %.180s",
                     selp->product, selp->version, bn);
        else
            snprintf(l2, sizeof(l2), "%.55s %.30s",
                     selp->product, selp->version);
    } else if (bn[0]) {
        snprintf(l2, sizeof(l2), "%.220s", bn);
    } else {
        snprintf(l2, sizeof(l2), "no version detected");
    }
    ps_text_clip((int)card.x + 8, (int)card.y + 23, 7,
                 (selp->product[0] || selp->version[0]) ? COLOR_TEXT_SEC
                                                        : COLOR_TEXT_DIM,
                 (int)card.width - 16, l2);

    if (selp->vuln_count <= 0) {
        const char *note = selp->version[0]
            ? "No known offline CVE matches (verified version checked)"
            : "CVE matching skipped (service version not identified)";
        ps_text_clip((int)card.x + 8, (int)card.y + 39, 7,
                     selp->version[0] ? ui_alpha(COLOR_GREEN, 180)
                                      : COLOR_TEXT_DIM,
                     (int)card.width - 16, note);
        return;
    }

    /* 3. bölüm: tüm eşleşen CVE'lerin kaydırılabilir listesi */
    int ctop = (int)card.y + 38;
    DrawRectangle((int)card.x + 6, ctop - 3, (int)card.width - 12, 1,
                  ui_alpha(COLOR_BORDER, 70));
    int ch = (int)(card.y + card.height) - ctop - 4;
    if (ch < 24) return;

    const int item_h = 38;
    float ccontent = (float)selp->vuln_count * item_h;
    float cmax = ccontent - (float)ch;
    if (cmax < 0) cmax = 0;
    if (g_ps_cve_scroll > cmax) g_ps_cve_scroll = cmax;

    Rectangle carea = {card.x + 4, (float)ctop, card.width - 8, (float)ch};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), carea) &&
        cmax > 0) {
        g_ps_cve_scroll -= GetMouseWheelMove() * 26;
        if (g_ps_cve_scroll < 0) g_ps_cve_scroll = 0;
        if (g_ps_cve_scroll > cmax) g_ps_cve_scroll = cmax;
    }

    BeginScissorModeScaled((int)card.x + 4, ctop, (int)card.width - 14, ch);
    for (int k = 0; k < selp->vuln_count; k++) {
        const VulnerabilityNote *vn = &selp->vulns[k];
        int iy = ctop + (int)(k * item_h - g_ps_cve_scroll);
        if (iy > ctop + ch || iy + item_h < ctop) continue;

        Color sc = cve_severity_color(vn->severity);
        if (k > 0)
            DrawRectangle((int)card.x + 8, iy, (int)card.width - 24, 1,
                          ui_alpha(COLOR_BORDER, 40));

        int ix = (int)card.x + 8;
        int ixlim = (int)(card.x + card.width) - 16;

        /* Şiddet rozeti + CVSS + KEV + EPSS + Backport + CVE kimliği */
        ps_badge(&ix, iy + 3, ps_cve_sev_lbl(vn->severity), sc);

        char cvss_s[20];
        snprintf(cvss_s, sizeof(cvss_s), "CVSS %.1f", vn->cvss);
        ps_badge(&ix, iy + 3, cvss_s, sc);

        if (vn->kev && ix + ui_text_w("KEV", 7) + 14 < ixlim)
            ps_badge(&ix, iy + 3, "KEV", COLOR_RED);
        if (vn->epss > 0.001f) {
            char eb[24];
            snprintf(eb, sizeof(eb), "EPSS %.0f%%", vn->epss * 100.0f);
            if (ix + ui_text_w(eb, 7) + 14 < ixlim)
                ps_badge(&ix, iy + 3, eb, COLOR_ORANGE);
        }
        if (vn->match_confidence > 0 && vn->match_confidence < 70 &&
            ix + ui_text_w("BACKPORT?", 7) + 14 < ixlim)
            ps_badge(&ix, iy + 3, "BACKPORT?", COLOR_AMBER);

        DrawTextC(vn->cve_id, ix, iy + 5, 8, COLOR_TEXT);
        ix += ui_text_w(vn->cve_id, 8) + 8;

        if (vn->affected_range[0] && ix + 60 < ixlim) {
            char rb[80];
            snprintf(rb, sizeof(rb), "[%s]", vn->affected_range);
            int rw = ui_text_w(rb, 7);
            if (rw > 180) rw = 180;
            ps_text_clip(ix, iy + 6, 7, COLOR_TEXT_DIM, rw, rb);
            ix += rw + 8;
        }

        if (ix + 40 < ixlim)
            ps_text_clip(ix, iy + 6, 7, COLOR_TEXT_SEC, ixlim - ix,
                         vn->description);

        /* 2. satır: düzeltme önerisi */
        char rec[300];
        snprintf(rec, sizeof(rec), "Fix: %s",
                 vn->recommendation[0] ? vn->recommendation : "-");
        ps_text_clip((int)card.x + 12, iy + 22, 7, ui_alpha(COLOR_ACCENT2, 220),
                     (int)card.width - 28, rec);
    }
    EndScissorMode();
    if (cmax > 0)
        draw_custom_scrollbar(card.x + card.width - 8, (float)ctop, 5,
                              (float)ch, ccontent, &g_ps_cve_scroll);
}

/* ================= Ana giriş ================= */
int gui_sonar_modal_open(void) {
    return (g_ps_combo_open || g_ps_audit_modal || g_ps_imp_modal || g_ps_yaml_modal);
}

void draw_panel_sonar(int W, int H) {
    if (!g_ps_init_done) {
        g_ps_init_done = 1;
        memset(&g_ps_view, 0, sizeof(g_ps_view));
        sonar_yaml_init();
        ps_resolve_spec();
    }

    int y = GUI_CONTENT_Y;
    int pad = UI_SPACE_4;
    int h = H - y - pad;
    int left_w = 324;
    int gap = UI_SPACE_3;

    /* Açılır liste veya modal açıkken alttaki kontroller etkileşimsiz kalır. */
    int any_modal = g_ps_audit_modal || g_ps_imp_modal || g_ps_yaml_modal;
    g_ps_input_locked = g_ps_combo_open || any_modal;
    int sonar_lock = g_ps_input_locked;
    if (sonar_lock) ui_set_input_locked(1);

    if (g_ps_upd_done) {
        g_ps_upd_done = 0;
        cve_db_get_info(&g_ps_cve_info);
        cve_nvd_get_info(&g_ps_nvd_info);
        ps_msg(g_ps_upd_msg);
    }
    if (g_ps_yaml_done) {
        g_ps_yaml_done = 0;
        ps_msg(g_ps_yaml_status);
    }
    if (g_ps_imp_browse_ready) {
        g_ps_imp_browse_ready = 0;
        snprintf(g_ps_imp_path, sizeof(g_ps_imp_path), "%s", g_ps_imp_browse_res);
    }

    ps_sync_results();
    ps_draw_left(pad, y, left_w, h);
    ps_draw_target_list(pad + left_w + gap, y, W - left_w - gap - pad * 2, 184);

    int dy = y + 184 + gap;
    ps_draw_detail(pad + left_w + gap, dy, W - left_w - gap - pad * 2, h - 184 - gap);

    if (sonar_lock) ui_set_input_locked(0);

    /* En üst katman: opak açılır liste + modallar. */
    if (any_modal) ui_set_input_locked(1);
    ps_combo_overlay();
    if (any_modal) ui_set_input_locked(0);
    if (g_ps_audit_modal) ps_draw_audit_modal(W, H);
    if (g_ps_imp_modal)   ps_draw_import_modal(W, H);
    if (g_ps_yaml_modal)  ps_draw_yaml_modal(W, H);

    /* Durum mesajı (6 sn) */
    if (g_ps_msg[0] && GetTime() - g_ps_msg_ts < 6.0) {
        int mw = ui_text_w(g_ps_msg, 8) + 20;
        int mx = 12 + left_w + gap;
        int my = H - 12 - 24;
        Color mc = (strstr(g_ps_msg, "Started") || strstr(g_ps_msg, "Stop") ||
                    strstr(g_ps_msg, "reloaded"))
                       ? COLOR_GREEN : COLOR_ACCENT2;
        if (strstr(g_ps_msg, "Invalid") || strstr(g_ps_msg, "No target") ||
            strstr(g_ps_msg, "Failed") || strstr(g_ps_msg, "limit") ||
            strstr(g_ps_msg, "not found") || strstr(g_ps_msg, "Out of"))
            mc = COLOR_RED;
        DrawRectangleRounded((Rectangle){(float)mx, (float)my, (float)mw, 22},
                             0.5f, 6, (Color){20, 20, 22, 240});
        DrawRectangleRoundedLinesEx((Rectangle){(float)mx, (float)my,
                                               (float)mw, 22},
                                    0.5f, 6, 1.0f, ui_alpha(mc, 150));
        DrawTextC(g_ps_msg, mx + 10, my + 6, 8, mc);
    }

}

/* ========== Modal: Active Audit Findings (SMB/Redis/TLS/FTP/Docker/SNMP) ========== */
static void ps_draw_audit_modal(int W, int H) {
    DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
    int mw = W - 120;
    if (mw > 820) mw = 820;
    if (mw < 420) mw = W - 36;
    int mh = H - 110;
    if (mh > 520) mh = 520;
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

    DrawTextC("SONAR ACTIVE AUDIT FINDINGS", cx, cy, 10, COLOR_TEXT);
    Rectangle xbtn = {(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f};
    if (ui_btn_ghost(xbtn, "x", 1, 1, 8) || IsKeyPressed(KEY_ESCAPE)) {
        g_ps_audit_modal = 0;
        return;
    }
    cy += 24;
    DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
    cy += 8;

    static PortAuditReport reps[64];
    int rn = portscan_get_audit_reports(reps, 64);
    int total_f = 0;
    for (int i = 0; i < rn; i++) total_f += reps[i].finding_count;

    char sum[128];
    snprintf(sum, sizeof(sum), "%d finding(s) across %d port(s) · Active Audit is %s",
             total_f, rn, g_ps_audit_on ? "ENABLED" : "DISABLED");
    ui_clip_text(cx, cy, 7, COLOR_TEXT_SEC, cw, sum);
    cy += 16;

    int body_h = (my + mh - 42) - cy;
    if (body_h < 80) body_h = 80;
    Rectangle br = {(float)cx, (float)cy, (float)cw, (float)body_h};
    DrawRectangleRounded(br, 0.02f, 4, (Color){14, 14, 16, 255});
    DrawRectangleRoundedLinesEx(br, 0.02f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

    if (total_f == 0) {
        ui_clip_text(cx + 12, cy + 14, 8, COLOR_TEXT_DIM, cw - 24,
                     g_ps_audit_on
                         ? "No misconfiguration findings recorded yet. Run a scan to probe open services."
                         : "Enable 'Active Audit' in the left panel, then run a scan to check SMB signing, Redis NOAUTH, FTP, Docker, TLS, SNMP & Web hygiene.");
    } else {
        int card_h = 56;
        float content_h = (float)(total_f * card_h + 8);
        float max_sc = content_h - (float)body_h;
        if (max_sc < 0) max_sc = 0;
        if (g_ps_audit_scroll > max_sc) g_ps_audit_scroll = max_sc;
        if (CheckCollisionPointRec(GetMousePosition(), br) && max_sc > 0) {
            g_ps_audit_scroll -= GetMouseWheelMove() * 34.0f;
            if (g_ps_audit_scroll < 0) g_ps_audit_scroll = 0;
            if (g_ps_audit_scroll > max_sc) g_ps_audit_scroll = max_sc;
        }
        BeginScissorModeScaled((int)br.x + 2, (int)br.y + 2, (int)br.width - 10, (int)br.height - 4);
        int fi_idx = 0;
        for (int r = 0; r < rn; r++) {
            for (int f = 0; f < reps[r].finding_count; f++) {
                const AuditFinding *af = &reps[r].findings[f];
                int ry = (int)br.y + 6 + fi_idx * card_h - (int)g_ps_audit_scroll;
                fi_idx++;
                if (ry + card_h < (int)br.y || ry > (int)(br.y + br.height)) continue;
                Color sc = cve_severity_color(af->severity);
                if (fi_idx > 1)
                    DrawRectangle((int)br.x + 8, ry - 2, (int)br.width - 22, 1,
                                  ui_alpha(COLOR_BORDER, 50));
                int ix = (int)br.x + 10;
                int ixlim = (int)(br.x + br.width) - 16;
                ps_badge(&ix, ry + 2, af->severity, sc);
                char hp[48];
                snprintf(hp, sizeof(hp), "%.36s:%d", reps[r].target_ip, reps[r].port);
                ps_badge(&ix, ry + 2, hp, COLOR_ACCENT2);
                if (ix + 30 < ixlim)
                    ps_text_clip(ix, ry + 4, 8, COLOR_TEXT, ixlim - ix, af->title);
                if (af->evidence[0]) {
                    char eb[180];
                    snprintf(eb, sizeof(eb), "Evidence: %s", af->evidence);
                    ps_text_clip((int)br.x + 14, ry + 21, 7, COLOR_TEXT_SEC,
                                 (int)br.width - 30, eb);
                }
                if (af->recommendation[0]) {
                    char rb[180];
                    snprintf(rb, sizeof(rb), "Fix: %s", af->recommendation);
                    ps_text_clip((int)br.x + 14, ry + 36, 7, COLOR_GREEN,
                                 (int)br.width - 30, rb);
                }
            }
        }
        EndScissorMode();
        if (max_sc > 0)
            draw_custom_scrollbar(br.x + br.width - 6, br.y + 2, 5.0f, br.height - 4,
                                  content_h, &g_ps_audit_scroll);
    }

    int clw = ui_text_w("CLOSE", 8) + 20;
    if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)(my + mh - 32),
                                  (float)clw, 22.0f}, "CLOSE", COLOR_TEXT_SEC, 1, 8))
        g_ps_audit_modal = 0;
    if (g_ps_audit_just_opened) {
        g_ps_audit_just_opened = 0;
    } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
               !CheckCollisionPointRec(GetMousePosition(), mr)) {
        g_ps_audit_modal = 0;
    }
}

/* ========== Modal: Import Nmap XML / Masscan / Nessus ========== */
static void ps_draw_import_modal(int W, int H) {
    DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
    int mw = 540, mh = 220;
    if (mw > W - 40) mw = W - 40;
    int mx = (W - mw) / 2, my = (H - mh) / 2;
    Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
    DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

    int cx = mx + 14, cw = mw - 28, cy = my + 12;
    DrawTextC("IMPORT EXTERNAL SCAN REPORT", cx, cy, 10, COLOR_TEXT);
    if (ui_btn_ghost((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f}, "x", 1, 1, 8) ||
        IsKeyPressed(KEY_ESCAPE)) {
        g_ps_imp_modal = 0;
        g_ps_imp_edit = 0;
        return;
    }
    cy += 24;
    DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
    cy += 12;

    DrawTextC("Supports Nmap XML (.xml), Masscan (.json / .xml), and Nessus (.nessus)", cx, cy, 8, COLOR_TEXT_SEC);
    cy += 20;

    int brw = ui_text_w("BROWSE", 8) + 18;
    int inw = cw - brw - 8;
    Rectangle pbox = {(float)cx, (float)cy, (float)inw, 24.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
        g_ps_imp_edit = CheckCollisionPointRec(GetMousePosition(), pbox) ? 1 : 0;
    int ent = ui_textbox(pbox, g_ps_imp_path, (int)sizeof(g_ps_imp_path), g_ps_imp_edit != 0);
    ui_placeholder(pbox, g_ps_imp_path, g_ps_imp_edit != 0,
                   "/path/to/nmap.xml, masscan.json, or scan.nessus", 0);

    if (ui_action_btn((Rectangle){(float)(cx + inw + 8), (float)cy, (float)brw, 24.0f},
                      "BROWSE", COLOR_ACCENT2, !g_ps_imp_browse_busy, 8)) {
        g_ps_imp_browse_busy = 1;
        platform_thread_t t;
        if (platform_thread_create(&t, ps_imp_browse_thread, NULL) == 0) platform_thread_detach(t);
        else g_ps_imp_browse_busy = 0;
    }
    cy += 34;

    if (g_ps_imp_status[0]) {
        ui_clip_text(cx, cy, 8, g_ps_imp_err ? COLOR_RED : COLOR_GREEN, cw, g_ps_imp_status);
        cy += 18;
    }

    int by = my + mh - 36;
    int imw = ui_text_w("IMPORT REPORT", 8) + 22;
    if ((ui_btn_primary((Rectangle){(float)cx, (float)by, (float)imw, 24.0f},
                        "IMPORT REPORT", g_ps_imp_path[0] != '\0', 8) ||
         (ent && g_ps_imp_path[0]))) {
        SonarImportStats st;
        if (sonar_import_file(g_ps_imp_path, &st) == 0) {
            g_ps_imp_err = 0;
            snprintf(g_ps_imp_status, sizeof(g_ps_imp_status),
                     "Imported %s: %d host(s) · %d open ports · %d CVEs · %d audit findings",
                     sonar_import_format_name(st.format),
                     st.hosts_imported, st.ports_imported, st.vulns_imported, st.findings_imported);
            g_ps_view_gen = 0;
            g_ps_last_copy = 0;
            ps_msg(g_ps_imp_status);
        } else {
            g_ps_imp_err = 1;
            snprintf(g_ps_imp_status, sizeof(g_ps_imp_status), "%s",
                     st.err[0] ? st.err : "Import failed");
        }
    }

    int clw = ui_text_w("CLOSE", 8) + 20;
    if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 24.0f},
                      "CLOSE", COLOR_TEXT_SEC, 1, 8)) {
        g_ps_imp_modal = 0;
        g_ps_imp_edit = 0;
    }

    if (g_ps_imp_just_opened) g_ps_imp_just_opened = 0;
    else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && !CheckCollisionPointRec(GetMousePosition(), mr)) {
        g_ps_imp_modal = 0;
        g_ps_imp_edit = 0;
    }
}

/* ========== Modal: SONAR Custom YAML Probes ========== */
static void ps_draw_yaml_modal(int W, int H) {
    DrawRectangle(0, 0, W, H, (Color){0, 0, 0, 160});
    int mw = 620, mh = 400;
    if (mw > W - 40) mw = W - 40;
    if (mh > H - 60) mh = H - 60;
    int mx = (W - mw) / 2, my = (H - mh) / 2;
    Rectangle mr = {(float)mx, (float)my, (float)mw, (float)mh};
    DrawRoundedPanel(mr, COLOR_PANEL, COLOR_BORDER);

    int cx = mx + 14, cw = mw - 28, cy = my + 12;
    DrawTextC("CUSTOM YAML PROBES", cx, cy, 10, COLOR_TEXT);
    if (ui_btn_ghost((Rectangle){(float)(mx + mw - 30), (float)(my + 8), 20.0f, 20.0f}, "x", 1, 1, 8) ||
        IsKeyPressed(KEY_ESCAPE)) {
        g_ps_yaml_modal = 0;
        return;
    }
    cy += 24;
    DrawRectangle(mx + 6, cy, mw - 12, 1, ui_alpha(COLOR_BORDER, 90));
    cy += 10;

    ui_clip_text(cx, cy, 7, COLOR_TEXT_DIM, cw,
                 "Templates loaded from assets/probes/ and ~/.config/ashwire/probes/*.yaml (also run with Active Audit)");
    cy += 18;

    SonarYamlProbe list[SONAR_YAML_MAX_PROBES];
    int pn = sonar_yaml_list(list, SONAR_YAML_MAX_PROBES);
    int lh = (my + mh - 48) - cy;
    if (lh < 80) lh = 80;
    Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)lh};
    DrawRectangleRounded(lr, 0.03f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

    if (pn == 0) {
        DrawTextC("No YAML probe templates loaded.", cx + 12, cy + 14, 8, COLOR_TEXT_DIM);
    } else {
        const int row_h = 44;
        float ch = (float)(pn * row_h + 6);
        float max_sc = ch - (float)lh;
        if (max_sc < 0.0f) max_sc = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0.0f) {
            g_ps_yaml_scroll -= GetMouseWheelMove() * 32.0f;
            if (g_ps_yaml_scroll < 0.0f) g_ps_yaml_scroll = 0.0f;
            if (g_ps_yaml_scroll > max_sc) g_ps_yaml_scroll = max_sc;
        }
        BeginScissorModeScaled(cx + 2, cy + 2, cw - 10, lh - 4);
        for (int i = 0; i < pn; i++) {
            int ry0 = cy + 4 + i * row_h - (int)g_ps_yaml_scroll;
            if (ry0 + row_h < cy || ry0 > cy + lh) continue;
            const SonarYamlProbe *p = &list[i];
            Rectangle rr = {(float)(cx + 4), (float)ry0, (float)(cw - 14), (float)(row_h - 4)};
            DrawRectangleRounded(rr, 0.08f, 4, (i & 1) ? COLOR_SURFACE2 : COLOR_SURFACE);
            int bx = cx + 10;
            bx += ui_pill_badge(bx, ry0 + 4, p->severity, 7, severity_color(p->severity)) + 6;
            bx += ui_pill_badge(bx, ry0 + 4, p->protocol, 7, COLOR_ACCENT2) + 6;
            ui_clip_text(bx, ry0 + 6, 8, COLOR_TEXT, (cx + cw - 18) - bx, p->name);

            char sub[192];
            if (strcmp(p->protocol, "tcp") == 0)
                snprintf(sub, sizeof(sub), "id: %s  ·  ports: %d  ·  file: %s",
                         p->id, p->port_count > 0 ? p->ports[0] : 0, p->source_file);
            else
                snprintf(sub, sizeof(sub), "id: %s  ·  %s %s  ·  file: %s",
                         p->id, p->method, p->path, p->source_file);
            ui_clip_text(cx + 10, ry0 + 23, 7, COLOR_TEXT_DIM, cw - 28, sub);
        }
        EndScissorMode();
        if (max_sc > 0.0f)
            draw_custom_scrollbar((float)(cx + cw - 7), (float)cy, 5.0f, (float)lh, ch, &g_ps_yaml_scroll);
    }

    int by = my + mh - 36;
    const char *rlbl = g_ps_yaml_running ? "RUNNING..." : "RUN ON TARGETS";
    int runw = ui_text_w(rlbl, 8) + 20;
    if (ui_btn_primary((Rectangle){(float)cx, (float)by, (float)runw, 24.0f},
                       rlbl, !g_ps_yaml_running && g_ps_sums_n > 0 && pn > 0, 8)) {
        g_ps_yaml_running = 1;
        g_ps_yaml_done = 0;
        platform_thread_t t;
        if (platform_thread_create(&t, ps_yaml_run_thread, NULL) == 0) platform_thread_detach(t);
        else g_ps_yaml_running = 0;
    }
    int relw = ui_text_w("RELOAD", 8) + 18;
    if (ui_action_btn((Rectangle){(float)(cx + runw + 8), (float)by, (float)relw, 24.0f},
                      "RELOAD", COLOR_ACCENT2, !g_ps_yaml_running, 8)) {
        int n = sonar_yaml_reload();
        snprintf(g_ps_yaml_status, sizeof(g_ps_yaml_status), "Reloaded %d YAML probe(s)", n);
        ps_msg(g_ps_yaml_status);
    }
    int clw = ui_text_w("CLOSE", 8) + 20;
    if (ui_action_btn((Rectangle){(float)(mx + mw - 14 - clw), (float)by, (float)clw, 24.0f},
                      "CLOSE", COLOR_TEXT_SEC, 1, 8)) {
        g_ps_yaml_modal = 0;
    }

    if (g_ps_yaml_just_opened) g_ps_yaml_just_opened = 0;
    else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && !CheckCollisionPointRec(GetMousePosition(), mr))
        g_ps_yaml_modal = 0;
}
