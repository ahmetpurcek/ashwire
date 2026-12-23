#define RAYGUI_IMPLEMENTATION
#define GUI_WIDGETS_IMPL
/*
 * gui_widgets.c — ortak cizim yardimcilari (scissor, metin, panel, LED, rozet, scrollbar,
 *                  global fare metin secimi, sag-tik kopyalama menusu, gelismis GuiTextBox)
 *
 * Ashwire arayuz modulu.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
Font g_custom_font = {0};
Font g_font_sm = {0};
Font g_font_md = {0};
Font g_bold_font_sm = {0};
Font g_bold_font_md = {0};
Font g_bold_font_lg = {0};
Font g_mono_font_sm = {0};
Font g_mono_font_md = {0};
float g_ui_scale = 1.0f;
float g_phys_scale = 1.0f;

/* ===== Global metin secimi, pano & sag-tik menusu durumu ===== */
#define UI_TSPAN_MAX      2048
#define UI_TSPAN_TEXT_MAX 256
#define UI_TBOX_MAX       48
#define UI_SCISSOR_MAX    64
#define UI_PANEL_MAX      64
#define UI_BTN_MAX        512
#define UI_TSEL_BUF_MAX   8192

typedef struct {
  int       x, y;
  int       size;
  float     spacing;
  int       scissor_id;
  Rectangle full_box;
  Rectangle vis_box;
  char      text[UI_TSPAN_TEXT_MAX];
  char      full[UI_TSPAN_TEXT_MAX];
} UiTextSpan;

typedef struct {
  Rectangle bounds;
  char     *text;
  int       text_size;
  int       edit_mode;
} UiTextBoxRec;

typedef enum {
  TSEL_NONE = 0,
  TSEL_DRAG,
  TSEL_SPAN
} TselMode;

typedef enum {
  CMENU_NONE = 0,
  CMENU_TEXT,
  CMENU_TEXTBOX
} CmenuKind;

typedef enum {
  CMACT_NONE = 0,
  CMACT_COPY_SEL,
  CMACT_CLEAR_SEL,
  CMACT_TB_COPY,
  CMACT_TB_PASTE,
  CMACT_TB_CUT,
  CMACT_TB_CLEAR
} CmenuAct;

typedef struct {
  CmenuAct    act;
  const char *label;
  const char *hint;
  int         enabled;
} CmenuItem;

typedef struct {
  int        open;
  CmenuKind  kind;
  Rectangle  rect;
  char       header[72];
  CmenuItem  items[6];
  int        item_count;
  /* Cached target for CMENU_TEXTBOX */
  char      *tb_buf;
  int        tb_size;
  int        tb_was_edit;
} UiContextMenu;

static UiTextSpan   g_tspans[UI_TSPAN_MAX];
static int          g_tspan_count = 0;
static UiTextBoxRec g_tboxes[UI_TBOX_MAX];
static int          g_tbox_count = 0;

static int       g_scissor_active = 0;
static Rectangle g_scissor_rect = {0, 0, 0, 0};
static int       g_scissor_id = 0;
static int       g_scissor_seq = 0;
static Rectangle g_scissors[UI_SCISSOR_MAX];
static Rectangle g_panels[UI_PANEL_MAX];
static int       g_panel_count = 0;
static Rectangle g_btn_rects[UI_BTN_MAX];
static int       g_btn_rect_count = 0;

static int         g_textsel_suppress = 0;
static const char *g_clip_orig_text = NULL;
static int         g_scrollbar_dragging = 0;
static int         g_any_tb_editing = 0;
static char       *g_tb_all_sel = NULL;

static GuiTab  g_tsel_last_tab = (GuiTab)-1;
static Vector2 g_real_mouse = {0, 0};
static int     g_cmenu_mouse_blocked = 0;
static int     g_cur_mouse_cursor = MOUSE_CURSOR_DEFAULT;

/* Okunabilir metin secimi durumu */
static int      g_tsel_down = 0;
static int      g_tsel_dragging = 0;
static int      g_mouse_on_tb_down = 0;
static int      g_tsel_active = 0;
static TselMode g_tsel_mode = TSEL_NONE;
static Vector2  g_tsel_anchor = {0, 0};
static Vector2  g_tsel_cur = {0, 0};
static int      g_tsel_span_x = 0;
static int      g_tsel_span_y = 0;
static int      g_tsel_b0 = 0;
static int      g_tsel_b1 = 0;
static int      g_tsel_use_full = 0;
static char     g_tsel_buf[UI_TSEL_BUF_MAX];
static Rectangle g_tsel_rects[512];
static int       g_tsel_rect_count = 0;

/* Cift / uclu tik algilama */
static double  g_lclick_ts = -10.0;
static Vector2 g_lclick_pos = {0, 0};
static int     g_lclick_cnt = 0;

/* Sag-tik baglam menusu + kopyalama bildirimi */
static UiContextMenu g_cmenu = {0};
static char          g_copy_toast[160] = "";
static double        g_copy_toast_ts = -10.0;

static void ts_record_span(const char *text, int x, int y, int size,
                           float spacing);

/* ========== Temel cizim yardimcilari ========== */
void BeginScissorModeScaled(int x, int y, int width, int height) {
  g_scissor_active = 1;
  g_scissor_rect = (Rectangle){(float)x, (float)y, (float)width, (float)height};
  g_scissor_id = ++g_scissor_seq;
  if (g_scissor_id > 0 && g_scissor_id < UI_SCISSOR_MAX) {
    g_scissors[g_scissor_id] = g_scissor_rect;
  }
  BeginScissorMode((int)(x * g_ui_scale), (int)(y * g_ui_scale),
                   (int)(width * g_ui_scale), (int)(height * g_ui_scale));
}

void ui_end_scissor(void) {
  g_scissor_active = 0;
  g_scissor_id = 0;
  EndScissorMode();
}

/* Global +2pt okunabilirlik olcegi (min 9pt etiket, 10pt govde/buton, 11pt baslik).
 * 11pt ve uzeri boyutlar (ust header, buyuk sayaclar) aynen korunur. */
static inline int ui_eff_sz(int size) {
  if (size <= 0) return 9;
  if (size <= 7) return 9;
  if (size == 8) return 10;
  if (size == 9) return 11;
  if (size == 10) return 11;
  return size;
}

static inline float ui_snap_px(float v) {
  float sc = g_phys_scale > 0.5f ? g_phys_scale : g_ui_scale;
  return roundf(v * sc) / sc;
}

Font ui_pick_font(int eff_sz) {
  float px = (float)eff_sz * (g_phys_scale > 0.5f ? g_phys_scale : g_ui_scale);
  if (px <= 28.0f && g_font_sm.texture.id > 0) return g_font_sm;
  if (px <= 44.0f && g_font_md.texture.id > 0) return g_font_md;
  if (g_custom_font.texture.id > 0) return g_custom_font;
  if (g_font_md.texture.id > 0) return g_font_md;
  if (g_font_sm.texture.id > 0) return g_font_sm;
  return GetFontDefault();
}

static Font ui_pick_bold(int eff_sz) {
  float px = (float)eff_sz * (g_phys_scale > 0.5f ? g_phys_scale : g_ui_scale);
  if (px <= 28.0f && g_bold_font_sm.texture.id > 0) return g_bold_font_sm;
  if (px <= 44.0f && g_bold_font_md.texture.id > 0) return g_bold_font_md;
  if (g_bold_font_lg.texture.id > 0) return g_bold_font_lg;
  if (g_bold_font_md.texture.id > 0) return g_bold_font_md;
  if (g_bold_font_sm.texture.id > 0) return g_bold_font_sm;
  return (Font){0};
}

static Font ui_pick_mono(int eff_sz) {
  float px = (float)eff_sz * (g_phys_scale > 0.5f ? g_phys_scale : g_ui_scale);
  if (px <= 28.0f && g_mono_font_sm.texture.id > 0) return g_mono_font_sm;
  if (g_mono_font_md.texture.id > 0) return g_mono_font_md;
  if (g_mono_font_sm.texture.id > 0) return g_mono_font_sm;
  return ui_pick_font(eff_sz);
}

void DrawTextC(const char *text, int x, int y, int size, Color color) {
  if (!text) return;
  int es = ui_eff_sz(size);
  Font f = ui_pick_font(es);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    DrawTextEx(f, text, (Vector2){ui_snap_px((float)x), ui_snap_px((float)y)},
               (float)es, 1.0f, color);
  } else {
    DrawText(text, x, y, es, color);
  }
  ts_record_span(text, x, y, es, 1.0f);
}

void DrawTextBold(const char *text, int x, int y, int size, float spacing,
                  Color color) {
  if (!text) return;
  int es = ui_eff_sz(size);
  Font bf = ui_pick_bold(es);
  if (bf.texture.id > 0) {
    DrawTextEx(bf, text, (Vector2){ui_snap_px((float)x), ui_snap_px((float)y)},
               (float)es, spacing, color);
  } else {
    Font f = ui_pick_font(es);
    if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
      float sx = ui_snap_px((float)x), sy = ui_snap_px((float)y);
      DrawTextEx(f, text, (Vector2){sx, sy}, (float)es, spacing, color);
      DrawTextEx(f, text, (Vector2){sx + 0.5f, sy}, (float)es, spacing, color);
    } else {
      DrawText(text, x, y, es, color);
      DrawText(text, x + 1, y, es, color);
    }
  }
  ts_record_span(text, x, y, es, spacing);
}

void DrawTextMono(const char *text, int x, int y, int size, Color color) {
  if (!text) return;
  int es = ui_eff_sz(size);
  Font f = ui_pick_mono(es);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    DrawTextEx(f, text, (Vector2){ui_snap_px((float)x), ui_snap_px((float)y)},
               (float)es, 0.5f, color);
  } else {
    DrawText(text, x, y, es, color);
  }
  ts_record_span(text, x, y, es, 0.5f);
}

int ui_text_w(const char *text, int size) {
  if (!text) return 0;
  int es = ui_eff_sz(size);
  Font f = ui_pick_font(es);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    Vector2 m = MeasureTextEx(f, text, (float)es, 1.0f);
    return (int)m.x;
  }
  return MeasureText(text, es);
}

int ui_text_w_sp(const char *text, int size, float spacing) {
  if (!text) return 0;
  int es = ui_eff_sz(size);
  Font f = ui_pick_font(es);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    Vector2 m = MeasureTextEx(f, text, (float)es, spacing);
    return (int)roundf(m.x);
  }
  return MeasureText(text, es);
}

int ui_bold_w_sp(const char *text, int size, float spacing) {
  if (!text) return 0;
  int es = ui_eff_sz(size);
  Font bf = ui_pick_bold(es);
  if (bf.texture.id > 0) {
    Vector2 m = MeasureTextEx(bf, text, (float)es, spacing);
    return (int)roundf(m.x);
  }
  return ui_text_w_sp(text, size, spacing);
}

int ui_mono_w(const char *text, int size) {
  if (!text) return 0;
  int es = ui_eff_sz(size);
  Font f = ui_pick_mono(es);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    Vector2 m = MeasureTextEx(f, text, (float)es, 0.5f);
    return (int)m.x;
  }
  return MeasureText(text, es);
}

void ui_draw_chevron_down(float cx, float cy, float size, Color color) {
  float hw = size * 0.52f;
  float hh = size * 0.34f;
  DrawTriangle((Vector2){cx - hw, cy - hh},
               (Vector2){cx, cy + hh},
               (Vector2){cx + hw, cy - hh}, color);
}

void ui_draw_arrow_right(float x, float y, float len, Color color) {
  float head = len * 0.35f;
  if (head < 3.0f) head = 3.0f;
  if (head > 5.0f) head = 5.0f;
  DrawLineEx((Vector2){x, y}, (Vector2){x + len - head * 0.6f, y}, 1.3f, color);
  DrawTriangle((Vector2){x + len - head, y - head * 0.65f},
               (Vector2){x + len - head, y + head * 0.65f},
               (Vector2){x + len, y}, color);
}

float ui_roundness(Rectangle r, float radius_px) {
  float m = r.width < r.height ? r.width : r.height;
  if (m <= 1.0f) return 0.0f;
  float rn = (radius_px * 2.0f) / m;
  if (rn > 1.0f) rn = 1.0f;
  if (rn < 0.0f) rn = 0.0f;
  return rn;
}

void DrawRoundedPanel(Rectangle r, Color bg, Color border) {
  if (!g_textsel_suppress && g_panel_count < UI_PANEL_MAX) {
    g_panels[g_panel_count++] = r;
  }
  float rn = ui_roundness(r, UI_RADIUS_PANEL);
  DrawRectangleRounded(r, rn, 8, bg);
  if (border.a > 0) {
    DrawRectangleRoundedLinesEx(r, rn, 8, 1.0f, border);
  }
}

void DrawCardPanel(Rectangle r, Color bg, Color border) {
  if (!g_textsel_suppress && g_panel_count < UI_PANEL_MAX) {
    g_panels[g_panel_count++] = r;
  }
  float rn = ui_roundness(r, UI_RADIUS_CARD);
  DrawRectangleRounded(r, rn, 6, bg);
  if (border.a > 0) {
    DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, border);
  }
}

/* Signature 2px horizontal Ashwire brand gradient hairline (#ECE8E2 -> #F0343A -> #F5722F -> #FAB024) */
void ui_draw_brand_strip(int x, int y, int w, int h) {
  if (w <= 0 || h <= 0) return;
  const int segs = 36;
  float sw = (float)w / (float)segs;
  for (int i = 0; i < segs; i++) {
    float t = ((float)i + 0.5f) / (float)segs;
    Color c;
    if (t < 0.28f)      c = ui_mix(COLOR_TEXT, COLOR_ACCENT, t / 0.28f);
    else if (t < 0.64f) c = ui_mix(COLOR_ACCENT, COLOR_ORANGE, (t - 0.28f) / 0.36f);
    else                c = ui_mix(COLOR_ORANGE, COLOR_ACCENT2, (t - 0.64f) / 0.36f);
    int x0 = x + (int)floorf((float)i * sw);
    int x1 = x + (int)ceilf((float)(i + 1) * sw);
    if (x1 > x + w) x1 = x + w;
    DrawRectangle(x0, y, x1 - x0, h, c);
  }
}

/* Signature red-ringed gold "ember alert dot" from the official AW mark */
void draw_ember_dot(float x, float y, float r) {
  DrawCircleV((Vector2){x, y}, r * 1.45f, ui_alpha(COLOR_ACCENT, 45));
  DrawCircleV((Vector2){x, y}, r, COLOR_ACCENT);
  DrawCircleV((Vector2){x, y}, r * 0.48f, COLOR_ACCENT2);
}

/* Uniform 1.5px stroke geometric UI icons (tinted to caller text role) */
void ui_icon_search(float cx, float cy, float s, Color c) {
  float r = s * 0.32f;
  Vector2 o = {cx - s * 0.10f, cy - s * 0.10f};
  DrawRing(o, r - 1.3f, r, 0, 360, 18, c);
  DrawLineEx((Vector2){o.x + r * 0.72f, o.y + r * 0.72f},
             (Vector2){cx + s * 0.42f, cy + s * 0.42f}, 1.5f, c);
}

void ui_icon_gear(float cx, float cy, float s, Color c) {
  float r_out = s * 0.34f;
  float r_in  = s * 0.16f;
  DrawRing((Vector2){cx, cy}, r_in, r_in + 1.3f, 0, 360, 16, c);
  DrawRing((Vector2){cx, cy}, r_out - 1.3f, r_out, 0, 360, 16, c);
  for (int i = 0; i < 6; i++) {
    float a = (float)i * (3.1415926f / 3.0f);
    Vector2 p0 = {cx + cosf(a) * (r_out - 0.5f), cy + sinf(a) * (r_out - 0.5f)};
    Vector2 p1 = {cx + cosf(a) * (r_out + s * 0.14f), cy + sinf(a) * (r_out + s * 0.14f)};
    DrawLineEx(p0, p1, 1.6f, c);
  }
}

void ui_icon_spark(float cx, float cy, float s, Color c) {
  float h = s * 0.44f;
  float m = s * 0.13f;
  DrawLineEx((Vector2){cx, cy - h}, (Vector2){cx + m, cy - m}, 1.4f, c);
  DrawLineEx((Vector2){cx + m, cy - m}, (Vector2){cx + h, cy}, 1.4f, c);
  DrawLineEx((Vector2){cx + h, cy}, (Vector2){cx + m, cy + m}, 1.4f, c);
  DrawLineEx((Vector2){cx + m, cy + m}, (Vector2){cx, cy + h}, 1.4f, c);
  DrawLineEx((Vector2){cx, cy + h}, (Vector2){cx - m, cy + m}, 1.4f, c);
  DrawLineEx((Vector2){cx - m, cy + m}, (Vector2){cx - h, cy}, 1.4f, c);
  DrawLineEx((Vector2){cx - h, cy}, (Vector2){cx - m, cy - m}, 1.4f, c);
  DrawLineEx((Vector2){cx - m, cy - m}, (Vector2){cx, cy - h}, 1.4f, c);
}

void ui_icon_chevron_right(float cx, float cy, float s, Color c) {
  float d = s * 0.28f;
  DrawLineEx((Vector2){cx - d * 0.5f, cy - d}, (Vector2){cx + d * 0.6f, cy}, 1.5f, c);
  DrawLineEx((Vector2){cx + d * 0.6f, cy}, (Vector2){cx - d * 0.5f, cy + d}, 1.5f, c);
}

void ui_icon_info(float cx, float cy, float s, Color c) {
  float r = s * 0.44f;
  DrawRing((Vector2){cx, cy}, r - 1.2f, r, 0, 360, 18, c);
  DrawCircleV((Vector2){cx, cy - r * 0.38f}, 1.0f, c);
  DrawLineEx((Vector2){cx, cy - r * 0.08f}, (Vector2){cx, cy + r * 0.45f}, 1.4f, c);
}

/* Deferred tooltip system — shows plain-English guidance on hover without screen clutter */
static char      g_tip_text[320] = "";
static Rectangle g_tip_anchor = {0, 0, 0, 0};
static int       g_tip_active = 0;

void ui_tooltip(Rectangle trigger, const char *text) {
  if (!text || !text[0] || ui_input_locked()) return;
  if (CheckCollisionPointRec(GetMousePosition(), trigger)) {
    snprintf(g_tip_text, sizeof(g_tip_text), "%s", text);
    g_tip_anchor = trigger;
    g_tip_active = 1;
  }
}

void ui_info_hint(int x, int y, const char *tooltip) {
  Rectangle hit = {(float)x, (float)y, 14.0f, 14.0f};
  int hov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), hit);
  Color c = hov ? COLOR_ACCENT2 : COLOR_TEXT_MUTED;
  ui_icon_info((float)x + 7.0f, (float)y + 7.0f, 12.0f, c);
  if (hov && tooltip && tooltip[0]) {
    ui_tooltip(hit, tooltip);
  }
}

void ui_draw_tooltip_overlay(int W, int H) {
  if (!g_tip_active || !g_tip_text[0]) return;
  g_tip_active = 0;

  /* Word-wrap into up to 4 lines at max 280px width */
  const int fsz = 8;
  const int max_line_w = 276;
  char lines[5][128];
  int nlines = 0;
  const char *p = g_tip_text;
  while (*p && nlines < 5) {
    while (*p == ' ') p++;
    if (!*p) break;
    char cur[128] = "";
    int cur_len = 0;
    while (*p) {
      const char *wstart = p;
      while (*p && *p != ' ' && *p != '\n') p++;
      int wlen = (int)(p - wstart);
      char trial[128];
      if (cur_len == 0) {
        int cp = wlen < 126 ? wlen : 126;
        memcpy(trial, wstart, (size_t)cp);
        trial[cp] = '\0';
      } else {
        snprintf(trial, sizeof(trial), "%s %.*s", cur, wlen, wstart);
      }
      if (cur_len > 0 && ui_text_w(trial, fsz) > max_line_w) {
        p = wstart;
        break;
      }
      snprintf(cur, sizeof(cur), "%s", trial);
      cur_len = (int)strlen(cur);
      if (*p == '\n') { p++; break; }
      if (*p == ' ') p++;
    }
    snprintf(lines[nlines++], sizeof(lines[0]), "%s", cur);
  }
  if (nlines <= 0) return;

  int maxw = 0;
  for (int i = 0; i < nlines; i++) {
    int lw = ui_text_w(lines[i], fsz);
    if (lw > maxw) maxw = lw;
  }
  int line_h = 14;
  float bw = (float)(maxw + 20);
  float bh = (float)(nlines * line_h + 14);
  float bx = g_tip_anchor.x;
  float by = g_tip_anchor.y + g_tip_anchor.height + 6.0f;
  if (by + bh > (float)H - 8.0f) by = g_tip_anchor.y - bh - 6.0f;
  if (bx + bw > (float)W - 8.0f) bx = (float)W - bw - 8.0f;
  if (bx < 8.0f) bx = 8.0f;
  if (by < 8.0f) by = 8.0f;

  Rectangle tr = {bx, by, bw, bh};
  float rn = ui_roundness(tr, UI_RADIUS_CARD);
  g_textsel_suppress++;
  DrawRectangleRounded((Rectangle){bx + 2, by + 3, bw, bh}, rn, 6, (Color){0, 0, 0, 165});
  DrawRectangleRounded(tr, rn, 6, COLOR_PANEL);
  DrawRectangleRoundedLinesEx(tr, rn, 6, 1.0f, ui_alpha(COLOR_ACCENT2, 140));
  for (int i = 0; i < nlines; i++) {
    DrawTextC(lines[i], (int)bx + 10, (int)by + 7 + i * line_h, fsz, COLOR_TEXT);
  }
  g_textsel_suppress--;
}

/* Clean shared toggle switch (Ember Gold active, Warm Graphite inactive) */
int ui_switch(int label_x, Rectangle r, int on, const char *label) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), r);
  int lmax = (int)r.x - label_x - 8;
  if (label && label[0] && lmax > 10) {
    ui_textsel_push_suppress();
    ui_clip_text(label_x, (int)(r.y + (r.height - 10) * 0.5f), 8,
                 on ? COLOR_TEXT : COLOR_TEXT_SEC, lmax, label);
    ui_textsel_pop_suppress();
  }
  Color track_bg = on ? ui_alpha(COLOR_ACCENT2, hov ? 78 : 56)
                      : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
  Color track_bd = on ? ui_alpha(COLOR_ACCENT2, 165)
                      : ui_alpha(COLOR_BORDER, hov ? 160 : 105);
  DrawRectangleRounded(r, 1.0f, 8, track_bg);
  DrawRectangleRoundedLinesEx(r, 1.0f, 8, 1.0f, track_bd);
  float kx = on ? r.x + r.width - r.height + 2.0f : r.x + 2.0f;
  DrawCircle((int)(kx + (r.height - 4.0f) * 0.5f),
             (int)(r.y + r.height * 0.5f), r.height * 0.5f - 3.0f,
             on ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
  if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return !on;
  return on;
}

/* Progressive disclosure accordion header */
int ui_collapsible_header(Rectangle r, const char *title, const char *subtitle, int *expanded) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), r);
  int open = expanded ? *expanded : 0;
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = open ? COLOR_SURFACE2 : (hov ? COLOR_PANEL_HOVER : COLOR_PANEL);
  Color bd = open ? ui_alpha(COLOR_ACCENT2, 110) : ui_alpha(COLOR_BORDER, hov ? 150 : 85);
  DrawRectangleRounded(r, rn, 6, bg);
  DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, bd);

  float cy = r.y + r.height * 0.5f;
  Color chev_col = open ? COLOR_ACCENT2 : (hov ? COLOR_TEXT : COLOR_TEXT_DIM);
  if (open) {
    ui_draw_chevron_down(r.x + 12.0f, cy, 7.0f, chev_col);
  } else {
    ui_icon_chevron_right(r.x + 12.0f, cy, 9.0f, chev_col);
  }
  g_textsel_suppress++;
  DrawTextBold(title ? title : "Advanced", (int)r.x + 24, (int)(cy - 5.5f), 8, 0.3f,
               (open || hov) ? COLOR_TEXT : COLOR_TEXT_SEC);
  if (subtitle && subtitle[0]) {
    int tw = ui_bold_w_sp(title ? title : "Advanced", 8, 0.3f);
    int sx = (int)r.x + 32 + tw;
    int avail = (int)(r.x + r.width) - sx - 10;
    if (avail > 28) {
      int sw = ui_text_w(subtitle, 7);
      int rx = (int)(r.x + r.width) - 10 - (sw < avail ? sw : avail);
      if (rx < sx) rx = sx;
      ui_clip_text(rx, (int)(cy - 4.5f), 7, COLOR_TEXT_DIM, (int)(r.x + r.width) - 10 - rx, subtitle);
    }
  }
  g_textsel_suppress--;
  if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    if (expanded) *expanded = !open;
    return 1;
  }
  return 0;
}

/* Screen context banner: keeps codename intact + explains its purpose in plain English */
void ui_view_banner(int x, int y, int w, const char *title, const char *subtitle,
                    const char *right_meta, Color meta_col) {
  DrawTextBold(title ? title : "", x, y, 13, 0.4f, COLOR_TEXT);
  int tw = ui_bold_w_sp(title ? title : "", 13, 0.4f);
  if (subtitle && subtitle[0]) {
    int sx = x + tw + 12;
    int mw = (right_meta && right_meta[0]) ? ui_text_w(right_meta, 8) + 20 : 0;
    int avail = (x + w - mw) - sx;
    if (avail > 40) {
      DrawRectangle(sx - 6, y + 2, 1, 11, ui_alpha(COLOR_BORDER, 110));
      ui_clip_text(sx + 4, y + 2, 8, COLOR_TEXT_DIM, avail, subtitle);
    }
  }
  if (right_meta && right_meta[0]) {
    int rw = ui_text_w(right_meta, 8);
    DrawTextC(right_meta, x + w - rw, y + 2, 8, meta_col);
  }
}

/* Renk alpha'sini degistir */
Color ui_alpha(Color c, int a) {
  return (Color){c.r, c.g, c.b, (unsigned char)a};
}

/* Renkleri birlestir (vurgu icin) */
Color ui_mix(Color a, Color b, float t) {
  if (t < 0) t = 0;
  if (t > 1) t = 1;
  return (Color){(unsigned char)(a.r * (1 - t) + b.r * t),
                 (unsigned char)(a.g * (1 - t) + b.g * t),
                 (unsigned char)(a.b * (1 - t) + b.b * t), 255};
}

/* Ashwire Kor Dugum (AW) vektor logosu — 108x80 koordinat uzayi.
 * SVG linearGradient (14,66)->(91,14) ekseniyle birebir ayni renk gecisi. */
static Color aw_grad_color(float gx, float gy) {
  const float dx = 91.0f - 14.0f;
  const float dy = 14.0f - 66.0f;
  const float len2 = dx * dx + dy * dy;
  float t = ((gx - 14.0f) * dx + (gy - 66.0f) * dy) / len2;
  if (t < 0.0f) t = 0.0f;
  if (t > 1.0f) t = 1.0f;
  if (t < 0.48f) return ui_mix(COLOR_TEXT, COLOR_ACCENT, t / 0.48f);
  return ui_mix(COLOR_ACCENT, COLOR_ACCENT2, (t - 0.48f) / 0.52f);
}

void draw_ashwire_logo(float x, float y, float w, float h) {
  static const Vector2 pts[6] = {
      {14.0f, 66.0f}, /* P0: A sol taban */
      {31.0f, 14.0f}, /* P1: A tepe */
      {48.0f, 66.0f}, /* P2: A->W ortak vadi */
      {61.0f, 28.0f}, /* P3: W orta tepe */
      {74.0f, 66.0f}, /* P4: W sag vadi */
      {91.0f, 14.0f}, /* P5: W sag uc */
  };
  float sx = w / 108.0f;
  float sy = h / 80.0f;
  float sc = sx < sy ? sx : sy;
  float ox = x + (w - 108.0f * sc) * 0.5f;
  float oy = y + (h - 80.0f * sc) * 0.5f;
  float thick = 7.5f * sc;
  if (thick < 1.8f) thick = 1.8f;

  Vector2 p[6];
  for (int i = 0; i < 6; i++) {
    p[i].x = ox + pts[i].x * sc;
    p[i].y = oy + pts[i].y * sc;
  }

  const int steps = 10;
  for (int seg = 0; seg < 5; seg++) {
    for (int k = 0; k < steps; k++) {
      float f0 = (float)k / (float)steps;
      float f1 = (float)(k + 1) / (float)steps;
      float g0x = pts[seg].x + (pts[seg + 1].x - pts[seg].x) * f0;
      float g0y = pts[seg].y + (pts[seg + 1].y - pts[seg].y) * f0;
      float g1x = pts[seg].x + (pts[seg + 1].x - pts[seg].x) * f1;
      float g1y = pts[seg].y + (pts[seg + 1].y - pts[seg].y) * f1;
      Vector2 a = {ox + g0x * sc, oy + g0y * sc};
      Vector2 b = {ox + g1x * sc, oy + g1y * sc};
      Color col = aw_grad_color((g0x + g1x) * 0.5f, (g0y + g1y) * 0.5f);
      DrawLineEx(a, b, thick, col);
    }
  }

  /* Yuvarlatilmis kose birlesimleri */
  float jr = thick * 0.5f;
  for (int i = 0; i < 6; i++) {
    DrawCircleV(p[i], jr, aw_grad_color(pts[i].x, pts[i].y));
  }

  /* A icinde parlayan kor dugumu (31, 51) */
  Vector2 ember = {ox + 31.0f * sc, oy + 51.0f * sc};
  DrawCircleV(ember, 6.2f * sc, ui_alpha(COLOR_ACCENT, 42));
  DrawCircleV(ember, 4.6f * sc, COLOR_ACCENT);
  DrawCircleV(ember, 2.1f * sc, COLOR_ACCENT2);

  /* Baslangic ve bitis sinyal dugumleri */
  DrawCircleV(p[0], 3.2f * sc, COLOR_TEXT);
  DrawCircleV(p[5], 3.5f * sc, COLOR_ACCENT2);
}

/* Kalkan ikonu — bos-durum gorselleri icin */
void draw_shield_icon(float cx, float cy, float s, Color fill,
                             Color outline) {
  Vector2 v[6] = {
      {cx, cy - 0.52f * s},
      {cx - 0.56f * s, cy - 0.30f * s},
      {cx - 0.38f * s, cy + 0.26f * s},
      {cx, cy + 0.55f * s},
      {cx + 0.38f * s, cy + 0.26f * s},
      {cx + 0.56f * s, cy - 0.30f * s},
  };
  DrawTriangleFan(v, 6, fill);
  DrawLineStrip(v, 6, outline);
  DrawLineV(v[5], v[0], outline);
}

/* Nabizli LED: pulse=1 ise dis halka nefes alir */
void draw_led(float x, float y, float r, Color c, int pulse) {
  if (pulse) {
    float t = (float)(GetTime() * 2.0);
    float ring = 0.5f + 0.5f * sinf(t);
    DrawCircleLines((int)x, (int)y, r + 2 + ring * 4.0f, ui_alpha(c, 60));
  }
  DrawCircle((int)x, (int)y, r, c);
}

/* Renkli nokta + yaninda kisa etiket */
void draw_dot_label(int x, int y, Color dot, const char *label,
                           int size, Color text) {
  DrawCircle(x + 3, y + size / 2, 3, dot);
  DrawTextC(label, x + 12, y, size, text);
}

/* IDS backend severity token -> localized display label (EN/TR) */
const char *sev_tr(const char *sev) {
  if (!sev || !sev[0]) return "";
  AshSeverity s = ash_sev_parse(sev);
  if (s == ASH_SEV_INFO) return sev;
  return ash_sev_label(s);
}

/* Severity -> color (strictly Red -> Orange -> Gold brand ramp) */
Color severity_color(const char *sev) {
  switch (ash_sev_parse(sev)) {
  case ASH_SEV_CRITICAL: return COLOR_RED;
  case ASH_SEV_HIGH:     return COLOR_ORANGE;
  case ASH_SEV_MEDIUM:   return COLOR_ACCENT2;
  default:               return COLOR_YELLOW;
  }
}

/* CVE severity -> color (strictly Red -> Orange -> Gold brand ramp) */
Color cve_severity_color(const char *sev) {
  if (sev && strcmp(sev, "CRITICAL") == 0) return COLOR_RED;
  if (sev && strcmp(sev, "HIGH") == 0) return COLOR_ORANGE;
  if (sev && strcmp(sev, "MEDIUM") == 0) return COLOR_ACCENT2;
  return COLOR_YELLOW;
}

/* Protocol -> row color (strictly Ashwire Red->Orange->Gold->Warm-Ash palette) */
Color proto_color(const char *proto) {
  if (!proto) return COLOR_TEXT;
  if (strcmp(proto, "TCP") == 0) return COLOR_SOFT_ORANGE;
  if (strcmp(proto, "UDP") == 0) return COLOR_ACCENT2;
  if (strcmp(proto, "DNS") == 0 || strcmp(proto, "HTTP") == 0 ||
      strcmp(proto, "TLS") == 0 || strcmp(proto, "DHCP") == 0 ||
      strcmp(proto, "QUIC") == 0)
    return COLOR_YELLOW;
  if (strcmp(proto, "ARP") == 0) return COLOR_ACCENT2;
  if (strcmp(proto, "ICMP") == 0) return COLOR_RED;
  if (strcmp(proto, "SMB2") == 0 || strcmp(proto, "KERBEROS") == 0) return COLOR_ORANGE;
  if (strcmp(proto, "MQTT") == 0 || strcmp(proto, "MODBUS") == 0) return COLOR_SOFT_ORANGE;
  return COLOR_TEXT_SEC;
}

static int g_ui_lock_depth = 0;

static void ui_sync_lock_state(void) {
  int blocked = (g_ui_lock_depth > 0 || g_cmenu_mouse_blocked);
  if (blocked) {
    SetMouseOffset(-100000, -100000);
    GuiLock();
  } else {
    SetMouseOffset(0, 0);
    GuiUnlock();
  }
}

void ui_set_input_locked(int locked) {
  if (locked) {
    if (g_ui_lock_depth == 0) {
      g_textsel_suppress++;
    }
    g_ui_lock_depth++;
    ui_sync_lock_state();
  } else {
    if (g_ui_lock_depth > 0) {
      g_ui_lock_depth--;
      if (g_ui_lock_depth == 0 && g_textsel_suppress > 0) {
        g_textsel_suppress--;
      }
    }
    ui_sync_lock_state();
  }
}

int ui_input_locked(void) { return (g_ui_lock_depth > 0 || g_cmenu_mouse_blocked); }

void draw_custom_scrollbar(float x, float y, float w, float view_h,
                                  float content_h, float *scroll) {
  if (content_h <= view_h)
    return;
  float max_scroll = content_h - view_h;
  float thumb = view_h * (view_h / content_h);
  if (thumb < 20)
    thumb = 20;

  Rectangle track = {x, y, w, view_h};
  if (!ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), track)) {
    if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
      g_scrollbar_dragging = 1;
      g_tsel_down = 0;
      g_tsel_dragging = 0;
      g_tsel_active = 0;
      float my = GetMousePosition().y - y;
      float percent = (my - thumb / 2) / (view_h - thumb);
      if (percent < 0)
        percent = 0;
      if (percent > 1.0f)
        percent = 1.0f;
      *scroll = percent * max_scroll;
    }
  }

  float thumb_y = y + (*scroll / max_scroll) * (view_h - thumb);
  DrawRectangleRounded(track, 0.5f, 4, (Color){16, 16, 18, 90});
  DrawRectangleRounded((Rectangle){x, thumb_y, w, thumb}, 0.5f, 4,
                       COLOR_SCROLLBAR);
}

/* Panel title: crisp bold hierarchy */
void draw_panel_title(int x, int y, const char *title, int size,
                             Color color) {
  (void)color;
  DrawTextBold(title, x, y, size, 0.3f, COLOR_TEXT);
}

/* Soft tinted pill badge (no noisy box borders) */
void draw_badge(int x, int y, const char *text, int size, Color color) {
  int es = ui_eff_sz(size);
  int w = ui_text_w(text, size) + 12;
  int h = es + 6;
  Rectangle br = {(float)x, (float)y, (float)w, (float)h};
  DrawRectangleRounded(br, ui_roundness(br, UI_RADIUS_BADGE), 4, ui_alpha(color, 30));
  DrawTextC(text, x + 6, y + (h - es) / 2, size, color);
}

/* UTF-8 guvenli piksel genisligine gore kirpma ("..." ile) */
void ui_clip_text(int x, int y, int size, Color col, int maxw, const char *s) {
  if (!s || !*s || maxw <= 0) return;
  char buf[320];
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
    while (n > 0 && (((unsigned char)buf[n]) & 0xC0) == 0x80) n--;
    buf[n] = '\0';
  }
  if (n > 0) snprintf(buf + n, sizeof(buf) - n, "...");
  else       snprintf(buf, sizeof(buf), "...");
  g_clip_orig_text = s;
  DrawTextC(buf, x, y, size, col);
  g_clip_orig_text = NULL;
}

/* Clean section header: bold warm title + subtle right hint */
void ui_section_header(int x, int y, int w, const char *title, Color bar_col,
                       const char *hint, Color hint_col) {
  (void)bar_col;
  DrawTextBold(title, x, y, 9, 0.3f, COLOR_TEXT);
  if (hint && hint[0]) {
    int hw = ui_text_w(hint, 7);
    int max_x = x + ui_bold_w_sp(title, 9, 0.3f) + 10;
    int hx = x + w - hw;
    if (hx >= max_x) {
      DrawTextC(hint, hx, y + 1, 7, hint_col);
    } else if (x + w - max_x > 24) {
      ui_clip_text(max_x, y + 1, 7, hint_col, (x + w) - max_x, hint);
    }
  }
}

static void ui_draw_btn_label_bold(Rectangle r, const char *label, int font_sz, Color tc) {
  int es = ui_eff_sz(font_sz);
  int maxw = (int)r.width - 10;
  int tw = ui_bold_w_sp(label, font_sz, 0.25f);
  int ty = (int)roundf(r.y + (r.height - (float)es) * 0.5f);
  g_textsel_suppress++;
  if (maxw > 0 && tw > maxw) {
    ui_clip_text((int)r.x + 5, ty, font_sz, tc, maxw, label);
  } else {
    DrawTextBold(label, (int)roundf(r.x + (r.width - (float)tw) * 0.5f), ty, font_sz, 0.25f, tc);
  }
  g_textsel_suppress--;
}

static void ui_draw_btn_label(Rectangle r, const char *label, int font_sz, Color tc) {
  int es = ui_eff_sz(font_sz);
  int maxw = (int)r.width - 10;
  int tw = ui_text_w(label, font_sz);
  int ty = (int)roundf(r.y + (r.height - (float)es) * 0.5f);
  g_textsel_suppress++;
  if (maxw > 0 && tw > maxw) {
    ui_clip_text((int)r.x + 5, ty, font_sz, tc, maxw, label);
  } else {
    DrawTextC(label, (int)roundf(r.x + (r.width - (float)tw) * 0.5f), ty, font_sz, tc);
  }
  g_textsel_suppress--;
}

/* Primary CTA button — crisp Ash White (#ECE8E2) with Obsidian ink (#0A0A0C) */
int ui_btn_primary(Rectangle r, const char *label, int enabled, int font_sz) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = enabled ? (hov ? COLOR_CTA_HOVER : COLOR_CTA)
                     : COLOR_SURFACE2;
  Color tc = enabled ? COLOR_CTA_TEXT
                     : ui_alpha(COLOR_TEXT_DIM, 130);
  DrawRectangleRounded(r, rn, 6, bg);
  if (!enabled) {
    DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, ui_alpha(COLOR_BORDER, 55));
  }
  ui_draw_btn_label_bold(r, label, font_sz, tc);
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Secondary neutral surface button */
int ui_btn_neutral(Rectangle r, const char *label, int enabled, int font_sz) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = enabled ? (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2)
                     : (Color){20, 19, 22, 190};
  Color bd = enabled ? ui_alpha(COLOR_BORDER, hov ? 175 : 95)
                     : ui_alpha(COLOR_BORDER, 45);
  Color tc = enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                     : ui_alpha(COLOR_TEXT_DIM, 115);
  DrawRectangleRounded(r, rn, 6, bg);
  DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, bd);
  ui_draw_btn_label(r, label, font_sz, tc);
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Destructive / stop button: calm neutral by default, Signal Red emphasis on hover */
int ui_btn_danger(Rectangle r, const char *label, int enabled, int font_sz) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = enabled ? (hov ? ui_alpha(COLOR_ACCENT, 48) : COLOR_SURFACE2)
                     : (Color){20, 19, 22, 190};
  Color bd = enabled ? (hov ? ui_alpha(COLOR_ACCENT, 170) : ui_alpha(COLOR_BORDER, 90))
                     : ui_alpha(COLOR_BORDER, 40);
  Color tc = enabled ? (hov ? COLOR_RED : COLOR_TEXT_SEC)
                     : ui_alpha(COLOR_TEXT_DIM, 110);
  DrawRectangleRounded(r, rn, 6, bg);
  DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, bd);
  ui_draw_btn_label(r, label, font_sz, tc);
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Borderless ghost button for table rows and compact actions */
int ui_btn_ghost(Rectangle r, const char *label, int danger, int enabled, int font_sz) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  if (enabled && hov) {
    DrawRectangleRounded(r, rn, 6,
                         danger ? ui_alpha(COLOR_ACCENT, 40) : COLOR_PANEL_HOVER);
  }
  Color tc = enabled ? (hov ? (danger ? COLOR_RED : COLOR_TEXT) : COLOR_TEXT_DIM)
                     : ui_alpha(COLOR_TEXT_DIM, 95);
  ui_draw_btn_label(r, label, font_sz, tc);
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Toggle button with crisp brand status dot */
int ui_toggle_dot(Rectangle r, const char *label, int active, Color dot_col,
                  int enabled, int font_sz) {
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = !enabled ? (Color){20, 19, 22, 190}
           : active   ? (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2)
                      : (hov ? COLOR_SURFACE2 : COLOR_SURFACE);
  Color bd = !enabled ? ui_alpha(COLOR_BORDER, 40)
                      : active ? ui_alpha(dot_col, hov ? 165 : 105)
                               : ui_alpha(COLOR_BORDER, hov ? 150 : 75);
  Color tc = !enabled ? ui_alpha(COLOR_TEXT_DIM, 110)
           : active   ? COLOR_TEXT
                      : (hov ? COLOR_TEXT : COLOR_TEXT_DIM);
  DrawRectangleRounded(r, rn, 6, bg);
  DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, bd);

  int es = ui_eff_sz(font_sz);
  int tw = ui_text_w(label, font_sz);
  int dot_w = active ? 9 : 0;
  int total_w = dot_w + tw;
  int maxw = (int)r.width - 10;
  int ty = (int)roundf(r.y + (r.height - (float)es) * 0.5f);

  g_textsel_suppress++;
  if (total_w <= maxw) {
    int sx = (int)roundf(r.x + (r.width - (float)total_w) * 0.5f);
    if (active) {
      DrawCircle(sx + 2, (int)roundf(r.y + r.height * 0.5f), 2.6f, dot_col);
      sx += dot_w;
    }
    DrawTextC(label, sx, ty, font_sz, tc);
  } else {
    int sx = (int)r.x + 5;
    if (active && maxw > 14) {
      DrawCircle(sx + 2, (int)roundf(r.y + r.height * 0.5f), 2.4f, dot_col);
      sx += dot_w;
      maxw -= dot_w;
    }
    ui_clip_text(sx, ty, font_sz, tc, maxw, label);
  }
  g_textsel_suppress--;
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Unified action button */
int ui_action_btn(Rectangle r, const char *label, Color accent, int enabled,
                  int font_sz) {
  if (accent.r == COLOR_ACCENT.r && accent.g == COLOR_ACCENT.g &&
      accent.b == COLOR_ACCENT.b) {
    return ui_btn_primary(r, label, enabled, font_sz);
  }
  if (accent.r == COLOR_RED.r && accent.g == COLOR_RED.g &&
      accent.b == COLOR_RED.b) {
    return ui_btn_danger(r, label, enabled, font_sz);
  }
  return ui_btn_neutral(r, label, enabled, font_sz);
}

/* Filter / option selection chip: subtle warm Ember Gold tint when active */
int ui_toggle_chip(Rectangle r, const char *label, int active, Color col,
                   int enabled, int font_sz) {
  (void)col;
  ui_textsel_register_btn(r);
  int hov = !ui_input_locked() && enabled && CheckCollisionPointRec(GetMousePosition(), r);
  float rn = ui_roundness(r, UI_RADIUS_CTRL);
  Color bg = !enabled ? (Color){20, 19, 22, 190}
           : active   ? ui_alpha(COLOR_ACCENT2, hov ? 54 : 38)
                      : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
  Color bd = !enabled ? ui_alpha(COLOR_BORDER, 40)
           : active   ? ui_alpha(COLOR_ACCENT2, hov ? 200 : 145)
                      : ui_alpha(COLOR_BORDER, hov ? 150 : 80);
  Color tx = !enabled ? ui_alpha(COLOR_TEXT_DIM, 110)
           : active   ? (hov ? COLOR_TEXT : COLOR_ACCENT2)
                      : (hov ? COLOR_TEXT : COLOR_TEXT_SEC);
  DrawRectangleRounded(r, rn, 6, bg);
  DrawRectangleRoundedLinesEx(r, rn, 6, 1.0f, bd);
  ui_draw_btn_label(r, label, font_sz, tx);
  return !ui_input_locked() && enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Soft tinted pill badge (returns rendered width) */
int ui_pill_badge(int x, int y, const char *text, int size, Color c) {
  int es = ui_eff_sz(size);
  int w = ui_text_w(text, size) + 12;
  int h = es + 6;
  Rectangle br = {(float)x, (float)y, (float)w, (float)h};
  DrawRectangleRounded(br, ui_roundness(br, UI_RADIUS_BADGE), 4, ui_alpha(c, 30));
  DrawTextC(text, x + 6, y + (h - es) / 2, size, c);
  return w;
}

/* Shared sub-tab strip (36px height, clean warm obsidian chrome + Signal Red underline) */
int subtab_bar(int W, int x, int y, const char *const *labels,
               const Color *colors, int count, int active) {
  (void)colors;
  const int H = GUI_SUBBAR_H;
  DrawRectangle(0, y, W, H, COLOR_HEADER_BG);
  DrawRectangle(0, y + H - 1, W, 1, COLOR_BORDER_SUBTLE);

  const int font_sz = 11;
  const float sp = 0.5f;
  const int hpad = 10;
  const int gap = 4;
  int bold_w[8], reg_w[8], slot_w[8];
  int n = count > 8 ? 8 : count;
  for (int i = 0; i < n; i++) {
    bold_w[i] = ui_bold_w_sp(labels[i], font_sz, sp);
    reg_w[i]  = ui_text_w_sp(labels[i], font_sz, sp);
    slot_w[i] = bold_w[i] + hpad * 2;
  }

  int slot_x = x - hpad;
  int ty = y + (H - font_sz) / 2;

  for (int i = 0; i < n; i++) {
    Rectangle hit = {(float)slot_x, (float)(y + 4), (float)slot_w[i],
                     (float)(H - 8)};
    ui_textsel_register_btn(hit);
    int hov = !ui_input_locked() && CheckCollisionPointRec(GetMousePosition(), hit);
    int is_act = (i == active);
    if (hov && !is_act) {
      DrawRectangleRounded(hit, ui_roundness(hit, UI_RADIUS_CTRL), 6, ui_alpha(COLOR_PANEL_HOVER, 140));
    }
    Color tc = is_act ? COLOR_TEXT : (hov ? COLOR_TEXT : COLOR_TEXT_DIM);

    int cur_tw = is_act ? bold_w[i] : reg_w[i];
    int content_x = slot_x + (slot_w[i] - cur_tw) / 2;

    if (is_act) {
      DrawTextBold(labels[i], content_x, ty, font_sz, sp, tc);
      DrawRectangle(content_x - 2, y + H - 2, cur_tw + 4, 2, COLOR_ACCENT);
    } else {
      Font tf = ui_pick_font(font_sz);
      if (tf.texture.id > 0 && tf.texture.id != GetFontDefault().texture.id) {
        DrawTextEx(tf, labels[i],
                   (Vector2){ui_snap_px((float)content_x), ui_snap_px((float)ty)},
                   (float)font_sz, sp, tc);
      } else {
        DrawText(labels[i], content_x, ty, font_sz, tc);
      }
    }

    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return i;
    slot_x += slot_w[i] + gap;
  }
  return -1;
}

/* ============================================================================
 * Global Fare Metin Secimi, Pano (Ctrl+C/A/X/V) & Sag-Tik Baglam Menusu
 * ============================================================================ */

static int ts_utf8_next(const char *s, int pos, int len) {
  if (pos >= len) return len;
  unsigned char c = (unsigned char)s[pos];
  int step = 1;
  if ((c & 0xE0) == 0xC0)      step = 2;
  else if ((c & 0xF0) == 0xE0) step = 3;
  else if ((c & 0xF8) == 0xF0) step = 4;
  if (pos + step > len) step = len - pos;
  return pos + step;
}

static int ts_utf8_prev(const char *s, int pos) {
  if (pos <= 0) return 0;
  pos--;
  while (pos > 0 && (((unsigned char)s[pos]) & 0xC0) == 0x80) pos--;
  return pos;
}

static float ts_measure_prefix(const char *s, int byte_len, int size,
                               float spacing) {
  if (!s || byte_len <= 0) return 0.0f;
  char tmp[UI_TSPAN_TEXT_MAX];
  if (byte_len >= (int)sizeof(tmp)) byte_len = (int)sizeof(tmp) - 1;
  memcpy(tmp, s, (size_t)byte_len);
  tmp[byte_len] = '\0';
  Font f = ui_pick_font(size);
  if (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id) {
    return MeasureTextEx(f, tmp, (float)size, spacing).x;
  }
  return (float)MeasureText(tmp, size);
}

static Rectangle ts_rect_intersect(Rectangle a, Rectangle b) {
  float x0 = a.x > b.x ? a.x : b.x;
  float y0 = a.y > b.y ? a.y : b.y;
  float x1 = (a.x + a.width) < (b.x + b.width) ? (a.x + a.width) : (b.x + b.width);
  float y1 = (a.y + a.height) < (b.y + b.height) ? (a.y + a.height) : (b.y + b.height);
  if (x1 <= x0 || y1 <= y0) return (Rectangle){0, 0, 0, 0};
  return (Rectangle){x0, y0, x1 - x0, y1 - y0};
}

static void ts_record_span(const char *text, int x, int y, int size,
                           float spacing) {
  if (g_textsel_suppress || !text || !text[0]) return;
  if (y < GUI_HEADER_H) return;
  if (g_tspan_count >= UI_TSPAN_MAX) return;
  if (size <= 0) return;

  size_t len = strlen(text);
  if (len == 0) return;

  Font f = ui_pick_font(size);
  float tw = (f.texture.id > 0 && f.texture.id != GetFontDefault().texture.id)
                 ? MeasureTextEx(f, text, (float)size, spacing).x
                 : (float)MeasureText(text, size);
  if (tw <= 0.5f) return;

  Rectangle full_box = {(float)x, (float)y - 1.0f, tw, (float)size + 2.0f};
  Rectangle vis_box = full_box;
  if (g_scissor_active) {
    vis_box = ts_rect_intersect(full_box, g_scissor_rect);
    if (vis_box.width <= 1.0f || vis_box.height <= 1.0f) return;
  }

  UiTextSpan *sp = &g_tspans[g_tspan_count++];
  sp->x = x;
  sp->y = y;
  sp->size = size;
  sp->spacing = spacing;
  sp->scissor_id = g_scissor_active ? g_scissor_id : 0;
  sp->full_box = full_box;
  sp->vis_box = vis_box;

  size_t copy_n = len < (UI_TSPAN_TEXT_MAX - 1) ? len : (UI_TSPAN_TEXT_MAX - 1);
  memcpy(sp->text, text, copy_n);
  sp->text[copy_n] = '\0';

  if (g_clip_orig_text && g_clip_orig_text[0]) {
    size_t flen = strlen(g_clip_orig_text);
    size_t fc = flen < (UI_TSPAN_TEXT_MAX - 1) ? flen : (UI_TSPAN_TEXT_MAX - 1);
    memcpy(sp->full, g_clip_orig_text, fc);
    sp->full[fc] = '\0';
  } else {
    sp->full[0] = '\0';
  }
}

static int ts_x_to_byte(const UiTextSpan *sp, float mx) {
  int len = (int)strlen(sp->text);
  if (len <= 0 || mx <= (float)sp->x) return 0;

  float rel = mx - (float)sp->x;
  float prev_w = 0.0f;
  int pos = 0;
  while (pos < len) {
    int nxt = ts_utf8_next(sp->text, pos, len);
    float w = ts_measure_prefix(sp->text, nxt, sp->size, sp->spacing);
    if (rel < (prev_w + w) * 0.5f) return pos;
    prev_w = w;
    pos = nxt;
  }
  return len;
}

static int ts_is_token_byte(unsigned char c) {
  if (c >= 0x80) return 1; /* UTF-8 cok baytli karakterler (Turkce harfler vb.) */
  if (isalnum(c)) return 1;
  switch (c) {
  case '.': case ':': case '-': case '_': case '/':
  case '@': case '#': case '?': case '=': case '&':
  case '%': case '+': case '~':
    return 1;
  default:
    return 0;
  }
}

static void ts_find_token_bounds(const char *s, int click_b, int *out_b0,
                                 int *out_b1) {
  int len = (int)strlen(s);
  if (len <= 0) {
    *out_b0 = 0;
    *out_b1 = 0;
    return;
  }
  if (click_b >= len) click_b = ts_utf8_prev(s, len);
  if (click_b < 0) click_b = 0;

  /* Bosluk/ayiriciya tiklandiysa hemen soldaki tokene kaydir */
  if (!ts_is_token_byte((unsigned char)s[click_b]) && click_b > 0) {
    int p = ts_utf8_prev(s, click_b);
    if (ts_is_token_byte((unsigned char)s[p])) click_b = p;
  }

  int want_tok = ts_is_token_byte((unsigned char)s[click_b]);
  int b0 = click_b;
  while (b0 > 0) {
    int p = ts_utf8_prev(s, b0);
    if (ts_is_token_byte((unsigned char)s[p]) != want_tok) break;
    b0 = p;
  }
  int b1 = ts_utf8_next(s, click_b, len);
  while (b1 < len) {
    if (ts_is_token_byte((unsigned char)s[b1]) != want_tok) break;
    b1 = ts_utf8_next(s, b1, len);
  }
  *out_b0 = b0;
  *out_b1 = b1;
}

static void ts_buf_append(char *dst, size_t dst_sz, size_t *pos,
                          const char *src, size_t src_len) {
  if (!dst || !pos || dst_sz == 0 || *pos + 1 >= dst_sz) return;
  size_t avail = dst_sz - 1 - *pos;
  if (src_len > avail) src_len = avail;
  if (src_len > 0) {
    memcpy(dst + *pos, src, src_len);
    *pos += src_len;
  }
  dst[*pos] = '\0';
}

static void ts_copy_to_clipboard(const char *text) {
  if (!text || !text[0]) return;
  SetClipboardText(text);

  /* Bildirim icin tek satirlik temiz onizleme */
  char prev[120];
  size_t j = 0;
  for (size_t i = 0; text[i] && j + 1 < sizeof(prev); i++) {
    unsigned char c = (unsigned char)text[i];
    if (c == '\r' || c == '\n' || c == '\t') {
      if (j > 0 && prev[j - 1] != ' ') prev[j++] = ' ';
    } else if (c >= 32) {
      prev[j++] = (char)c;
    }
  }
  while (j > 0 && prev[j - 1] == ' ') j--;
  prev[j] = '\0';

  if (prev[0]) {
    snprintf(g_copy_toast, sizeof(g_copy_toast), "Copied: %.100s", prev);
  } else {
    snprintf(g_copy_toast, sizeof(g_copy_toast), "Copied to clipboard");
  }
  g_copy_toast_ts = GetTime();
}

static void ts_paste_into_buf(char *dst, int dst_sz, int replace_all) {
  if (!dst || dst_sz <= 1) return;
  const char *clip = GetClipboardText();
  if (!clip || !clip[0]) return;

  int cur_len = replace_all ? 0 : (int)strlen(dst);
  if (cur_len < 0) cur_len = 0;
  if (cur_len >= dst_sz - 1) return;

  int i = 0;
  while (clip[i] && cur_len < dst_sz - 1) {
    int cp_sz = 0;
    int cp = GetCodepointNext(clip + i, &cp_sz);
    if (cp_sz <= 0) break;
    if (cp == '\r' || cp == '\n') {
      i += cp_sz;
      continue;
    }
    if (cp >= 32) {
      if (cur_len + cp_sz >= dst_sz) break;
      memcpy(dst + cur_len, clip + i, (size_t)cp_sz);
      cur_len += cp_sz;
    }
    i += cp_sz;
  }
  dst[cur_len] = '\0';
}

static int ts_find_top_span(Vector2 mp) {
  for (int i = g_tspan_count - 1; i >= 0; i--) {
    Rectangle r = g_tspans[i].vis_box;
    r.x -= 2.0f;
    r.width += 4.0f;
    r.y -= 1.0f;
    r.height += 2.0f;
    if (CheckCollisionPointRec(mp, r)) return i;
  }
  return -1;
}

static int ts_find_textbox(Vector2 mp) {
  for (int i = g_tbox_count - 1; i >= 0; i--) {
    if (CheckCollisionPointRec(mp, g_tboxes[i].bounds)) return i;
  }
  return -1;
}

static int ts_cmp_span_x(const void *a, const void *b) {
  int ia = *(const int *)a;
  int ib = *(const int *)b;
  if (g_tspans[ia].x != g_tspans[ib].x) return g_tspans[ia].x - g_tspans[ib].x;
  return g_tspans[ia].y - g_tspans[ib].y;
}

static int ts_cmp_span_y_x(const void *a, const void *b) {
  int ia = *(const int *)a;
  int ib = *(const int *)b;
  if (g_tspans[ia].y != g_tspans[ib].y) return g_tspans[ia].y - g_tspans[ib].y;
  return g_tspans[ia].x - g_tspans[ib].x;
}

static int ts_point_in_selection(Vector2 mp) {
  for (int i = 0; i < g_tsel_rect_count; i++) {
    Rectangle r = g_tsel_rects[i];
    r.x -= 2.0f;
    r.y -= 2.0f;
    r.width += 4.0f;
    r.height += 4.0f;
    if (CheckCollisionPointRec(mp, r)) return 1;
  }
  return 0;
}

static void ts_cmenu_layout(int W, int H, Vector2 anchor) {
  const float mw = 198.0f;
  const float hdr_h = g_cmenu.header[0] ? 22.0f : 0.0f;
  const float row_h = 24.0f;
  const float mh = 8.0f + hdr_h + (float)g_cmenu.item_count * row_h;

  float mx = anchor.x + 2.0f;
  float my = anchor.y + 2.0f;
  if (mx + mw > (float)W - 6.0f) mx = (float)W - 6.0f - mw;
  if (my + mh > (float)H - 6.0f) my = (float)H - 6.0f - mh;
  if (mx < 6.0f) mx = 6.0f;
  if (my < 6.0f) my = 6.0f;
  g_cmenu.rect = (Rectangle){mx, my, mw, mh};
}

static void ts_cmenu_add(CmenuAct act, const char *label, const char *hint,
                         int enabled) {
  if (g_cmenu.item_count >= 6) return;
  CmenuItem *it = &g_cmenu.items[g_cmenu.item_count++];
  it->act = act;
  it->label = label;
  it->hint = hint;
  it->enabled = enabled;
}

static void ts_open_cmenu_tb(int tb_idx, Vector2 mp, int W, int H) {
  const UiTextBoxRec *tb = &g_tboxes[tb_idx];
  memset(&g_cmenu, 0, sizeof(g_cmenu));
  g_cmenu.open = 1;
  g_cmenu.kind = CMENU_TEXTBOX;
  g_cmenu.tb_buf = tb->text;
  g_cmenu.tb_size = tb->text_size;
  g_cmenu.tb_was_edit = tb->edit_mode;
  snprintf(g_cmenu.header, sizeof(g_cmenu.header), "Text Input");

  int has_txt = (tb->text && tb->text[0] != '\0');
  const char *clip = GetClipboardText();
  int has_clip = (clip && clip[0] != '\0');

  ts_cmenu_add(CMACT_TB_COPY,  "Copy",  "Ctrl+C", has_txt);
  ts_cmenu_add(CMACT_TB_PASTE, "Paste", "Ctrl+V", has_clip);
  ts_cmenu_add(CMACT_TB_CUT,   "Cut",   "Ctrl+X", has_txt);
  ts_cmenu_add(CMACT_TB_CLEAR, "Clear", "",       has_txt);
  ts_cmenu_layout(W, H, mp);
}

static void ts_open_cmenu_sel(Vector2 mp, int W, int H) {
  if (!g_tsel_active || !g_tsel_buf[0]) return;

  memset(&g_cmenu, 0, sizeof(g_cmenu));
  g_cmenu.open = 1;
  g_cmenu.kind = CMENU_TEXT;

  ts_cmenu_add(CMACT_COPY_SEL,  "Copy Selection",  "Ctrl+C", 1);
  ts_cmenu_add(CMACT_CLEAR_SEL, "Clear Selection", "Esc",    1);
  ts_cmenu_layout(W, H, mp);
}

static void ts_cmenu_exec(CmenuAct act) {
  switch (act) {
  case CMACT_COPY_SEL:
    if (g_tsel_buf[0]) ts_copy_to_clipboard(g_tsel_buf);
    break;
  case CMACT_CLEAR_SEL:
    g_tsel_active = 0;
    g_tsel_buf[0] = '\0';
    g_tsel_rect_count = 0;
    break;
  case CMACT_TB_COPY:
    if (g_cmenu.tb_buf && g_cmenu.tb_buf[0]) {
      ts_copy_to_clipboard(g_cmenu.tb_buf);
    }
    break;
  case CMACT_TB_PASTE:
    if (g_cmenu.tb_buf && g_cmenu.tb_size > 1) {
      int repl = (!g_cmenu.tb_was_edit || g_tb_all_sel == g_cmenu.tb_buf);
      ts_paste_into_buf(g_cmenu.tb_buf, g_cmenu.tb_size, repl);
      if (g_tb_all_sel == g_cmenu.tb_buf) g_tb_all_sel = NULL;
    }
    break;
  case CMACT_TB_CUT:
    if (g_cmenu.tb_buf && g_cmenu.tb_buf[0]) {
      ts_copy_to_clipboard(g_cmenu.tb_buf);
      g_cmenu.tb_buf[0] = '\0';
      if (g_tb_all_sel == g_cmenu.tb_buf) g_tb_all_sel = NULL;
    }
    break;
  case CMACT_TB_CLEAR:
    if (g_cmenu.tb_buf) {
      g_cmenu.tb_buf[0] = '\0';
      if (g_tb_all_sel == g_cmenu.tb_buf) g_tb_all_sel = NULL;
    }
    break;
  default:
    break;
  }
}

/* Gelismis GuiTextBox sarmalayicisi: Ctrl+A/C/X/V + sag-tik kaydi + secim vurgusu */
int ui_textbox(Rectangle bounds, char *text, int textSize, bool editMode) {
  if (ui_input_locked()) {
    return GuiTextBox(bounds, text, textSize, false);
  }
  if (g_tbox_count < UI_TBOX_MAX) {
    UiTextBoxRec *rec = &g_tboxes[g_tbox_count++];
    rec->bounds = bounds;
    rec->text = text;
    rec->text_size = textSize;
    rec->edit_mode = editMode ? 1 : 0;
  }
  if (editMode) g_any_tb_editing = 1;
  else if (g_tb_all_sel == text) g_tb_all_sel = NULL;

  if (editMode && text && textSize > 1 && !g_cmenu_mouse_blocked) {
    int ctrl = IsKeyDown(KEY_LEFT_CONTROL) || IsKeyDown(KEY_RIGHT_CONTROL);
    int alt  = IsKeyDown(KEY_LEFT_ALT) || IsKeyDown(KEY_RIGHT_ALT);

    if (ctrl && IsKeyPressed(KEY_A)) {
      if (text[0]) g_tb_all_sel = text;
    } else if (ctrl && IsKeyPressed(KEY_C)) {
      if (text[0]) ts_copy_to_clipboard(text);
    } else if (ctrl && IsKeyPressed(KEY_X)) {
      if (text[0]) {
        ts_copy_to_clipboard(text);
        text[0] = '\0';
      }
      g_tb_all_sel = NULL;
    } else if (g_tb_all_sel == text) {
      if (IsKeyPressed(KEY_BACKSPACE) || IsKeyPressed(KEY_DELETE)) {
        text[0] = '\0';
        g_tb_all_sel = NULL;
      } else if (ctrl && IsKeyPressed(KEY_V)) {
        text[0] = '\0';
        g_tb_all_sel = NULL;
      } else if (IsKeyPressed(KEY_LEFT) || IsKeyPressed(KEY_RIGHT) ||
                 IsKeyPressed(KEY_HOME) || IsKeyPressed(KEY_END) ||
                 IsKeyPressed(KEY_ESCAPE) || IsKeyPressed(KEY_ENTER) ||
                 IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_tb_all_sel = NULL;
      } else if (!ctrl && !alt) {
        int ch = GetCharPressed();
        if (ch >= 32) {
          int csz = 0;
          const char *enc = CodepointToUTF8(ch, &csz);
          if (enc && csz > 0 && csz < textSize) {
            memcpy(text, enc, (size_t)csz);
            text[csz] = '\0';
          }
          g_tb_all_sel = NULL;
        }
      }
    }
  }

  int saved_bp = GuiGetStyle(TEXTBOX, BORDER_COLOR_PRESSED);
  if (editMode) {
    /* Suppress raygui's bright border flash & static 2px block cursor; we draw a
     * calm border and a crisp blinking '|' caret below. */
    GuiSetStyle(TEXTBOX, BORDER_COLOR_PRESSED, 0);
  }
  int ret = GuiTextBox(bounds, text, textSize, editMode);
  if (editMode) {
    GuiSetStyle(TEXTBOX, BORDER_COLOR_PRESSED, saved_bp);
    /* Calm 1px border (no loud color change on focus) */
    DrawRectangleLinesEx(bounds, 1.0f, GetColor(saved_bp));

    /* Crisp blinking '|' caret inside the darkened input box */
    int tlen = text ? (int)strlen(text) : 0;
    int cidx = textBoxCursorIndex;
    if (cidx < 0) cidx = 0;
    if (cidx > tlen) cidx = tlen;
    int tw_before = 0;
    if (text && cidx > 0) {
      char sv = text[cidx];
      text[cidx] = '\0';
      tw_before = GuiGetTextWidth(text);
      text[cidx] = sv;
    }
    float pad = (float)GuiGetStyle(TEXTBOX, TEXT_PADDING);
    if (pad < 4.0f) pad = 5.0f;
    float cx = bounds.x + pad + (float)tw_before + (tw_before > 0 ? 1.0f : 0.0f);
    if (cx > bounds.x + bounds.width - 5.0f) cx = bounds.x + bounds.width - 5.0f;
    if (fmod(GetTime(), 1.06) < 0.58) {
      float ch = bounds.height - 8.0f;
      if (ch < 8.0f) ch = bounds.height - 4.0f;
      DrawRectangleRec((Rectangle){cx, bounds.y + (bounds.height - ch) * 0.5f, 1.5f, ch},
                       ui_alpha(COLOR_TEXT, 230));
    }
  }

  /* Tumunu seciliyse (Ctrl+A / cift tik) amber vurgusu goster */
  if (editMode && g_tb_all_sel == text && text && text[0]) {
    int fsz = GuiGetStyle(DEFAULT, TEXT_SIZE);
    float sp = (float)GuiGetStyle(DEFAULT, TEXT_SPACING);
    float tw = ts_measure_prefix(text, (int)strlen(text), fsz, sp);
    float maxw = bounds.width - 8.0f;
    if (tw > maxw) tw = maxw;
    if (tw < 4.0f) tw = 4.0f;
    DrawRectangleRec((Rectangle){bounds.x + 4.0f, bounds.y + 3.0f,
                                 tw + 2.0f, bounds.height - 6.0f},
                     ui_alpha(COLOR_ACCENT2, 68));
  }
  return ret;
}

/* Subtle translucent placeholder: stays visible on click until typing begins */
void ui_placeholder(Rectangle bounds, const char *buf, int editing,
                    const char *placeholder, int left_pad) {
  if (!placeholder || !placeholder[0]) return;
  if (buf && buf[0] != '\0') return;
  if (left_pad < 9) left_pad = editing ? 10 : 7;
  int maxw = (int)bounds.width - left_pad - 6;
  if (maxw < 12) return;
  int ty = (int)(bounds.y + (bounds.height - 9.0f) * 0.5f);
  Color col = ui_alpha(COLOR_TEXT_DIM, editing ? 110 : 165);
  ui_textsel_push_suppress();
  ui_clip_text((int)bounds.x + left_pad, ty, 7, col, maxw, placeholder);
  ui_textsel_pop_suppress();
}

void ui_textsel_cancel_drag(void) {
  g_tsel_down = 0;
  g_tsel_dragging = 0;
}

void ui_textsel_push_suppress(void) {
  g_textsel_suppress++;
}

void ui_textsel_pop_suppress(void) {
  if (g_textsel_suppress > 0) g_textsel_suppress--;
}

void ui_textsel_register_btn(Rectangle r) {
  if (ui_input_locked()) return;
  if (g_btn_rect_count >= UI_BTN_MAX) return;
  Rectangle vis = g_scissor_active ? ts_rect_intersect(r, g_scissor_rect) : r;
  if (vis.width <= 1.0f || vis.height <= 1.0f) return;
  g_btn_rects[g_btn_rect_count++] = vis;
}

static int ts_point_in_btn(Vector2 mp) {
  for (int i = g_btn_rect_count - 1; i >= 0; i--) {
    if (CheckCollisionPointRec(mp, g_btn_rects[i])) return 1;
  }
  return 0;
}

void ui_textsel_begin_frame(int W, int H) {
  (void)W;
  (void)H;
  if (g_active_tab != g_tsel_last_tab) {
    g_tsel_last_tab = g_active_tab;
    g_tsel_active = 0;
    g_tsel_down = 0;
    g_tsel_dragging = 0;
    g_tsel_buf[0] = '\0';
    g_tsel_rect_count = 0;
    g_cmenu.open = 0;
    g_tb_all_sel = NULL;
  }

  g_real_mouse = GetMousePosition();
  g_tspan_count = 0;
  g_tbox_count = 0;
  g_panel_count = 0;
  g_btn_rect_count = 0;
  g_any_tb_editing = 0;
  g_scrollbar_dragging = 0;
  g_scissor_active = 0;
  g_scissor_id = 0;
  g_scissor_seq = 0;
  g_cmenu_mouse_blocked = 0;
  g_ui_lock_depth = 0;
  g_textsel_suppress = 0;
  ui_sync_lock_state();

  /* Acik baglam menusu: alttaki buton/satirlarin tiklanmasini engelle */
  if (g_cmenu.open) {
    if (IsKeyPressed(KEY_ESCAPE) || fabsf(GetMouseWheelMove()) > 0.01f) {
      g_cmenu.open = 0;
    } else if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(g_real_mouse, g_cmenu.rect)) {
        float hdr_h = g_cmenu.header[0] ? 20.0f : 0.0f;
        float ry0 = g_cmenu.rect.y + 4.0f + hdr_h;
        if (g_real_mouse.y >= ry0) {
          int idx = (int)((g_real_mouse.y - ry0) / 22.0f);
          if (idx >= 0 && idx < g_cmenu.item_count &&
              g_cmenu.items[idx].enabled) {
            ts_cmenu_exec(g_cmenu.items[idx].act);
          }
        }
      }
      g_cmenu.open = 0;
      g_cmenu_mouse_blocked = 1;
      ui_sync_lock_state();
    } else if (IsMouseButtonPressed(MOUSE_BUTTON_RIGHT)) {
      /* Yeni sag tik pozisyonunda tekrar acilabilsin */
      g_cmenu.open = 0;
    } else {
      /* Menu acikken alttaki ogelerde hover vurgusu olusmasin */
      g_cmenu_mouse_blocked = 1;
      ui_sync_lock_state();
    }
  }
}

static void ts_draw_span_highlight(const UiTextSpan *sp, int b0, int b1) {
  if (b1 <= b0) return;
  float x0 = (float)sp->x + ts_measure_prefix(sp->text, b0, sp->size, sp->spacing);
  float x1 = (float)sp->x + ts_measure_prefix(sp->text, b1, sp->size, sp->spacing);
  float vx0 = sp->vis_box.x;
  float vx1 = sp->vis_box.x + sp->vis_box.width;
  if (x0 < vx0) x0 = vx0;
  if (x1 > vx1) x1 = vx1;
  if (x1 - x0 <= 1.0f) return;

  Rectangle hl = {x0, sp->vis_box.y, x1 - x0, sp->vis_box.height};
  DrawRectangleRec(hl, ui_alpha(COLOR_ACCENT2, 76));
  if (g_tsel_rect_count < 512) {
    g_tsel_rects[g_tsel_rect_count++] = hl;
  }
}

typedef struct {
  int   start;
  int   count;
  float y_top;
  float y_bot;
  float y_mid;
} TsRow;

static void ts_point_to_row_x(const TsRow *rows, int nr, Vector2 p,
                              int *out_r, float *out_x) {
  if (p.y < rows[0].y_top) {
    *out_r = 0;
    *out_x = -1e9f;
    return;
  }
  if (p.y > rows[nr - 1].y_bot) {
    *out_r = nr - 1;
    *out_x = 1e9f;
    return;
  }
  int best = 0;
  float best_d = 1e9f;
  for (int i = 0; i < nr; i++) {
    if (p.y >= rows[i].y_top && p.y <= rows[i].y_bot) {
      *out_r = i;
      *out_x = p.x;
      return;
    }
    float d = fabsf(p.y - rows[i].y_mid);
    if (d < best_d) {
      best_d = d;
      best = i;
    }
  }
  *out_r = best;
  *out_x = p.x;
}

void ui_textsel_end_frame(int W, int H) {
  int was_cmenu_blocked = g_cmenu_mouse_blocked;
  g_cmenu_mouse_blocked = 0;
  g_ui_lock_depth = 0;
  ui_sync_lock_state();
  Vector2 mp = g_real_mouse;

  /* 1. Girdi islemleri (baglam menusu az once tiklandiysa pas gec) */
  if (!was_cmenu_blocked) {
    if (fabsf(GetMouseWheelMove()) > 0.01f || g_scrollbar_dragging) {
      g_tsel_active = 0;
      g_tsel_down = 0;
      g_tsel_dragging = 0;
      g_tsel_buf[0] = '\0';
    }

    /* Sag tik -> yalnizca metin kutusu veya secili metin uzerindeyse menu ac */
    if (IsMouseButtonPressed(MOUSE_BUTTON_RIGHT)) {
      g_tsel_down = 0;
      g_tsel_dragging = 0;
      if (!ts_point_in_btn(mp)) {
        int tb_i = ts_find_textbox(mp);
        if (tb_i >= 0) {
          ts_open_cmenu_tb(tb_i, mp, W, H);
        } else if (g_tsel_active && g_tsel_buf[0] && ts_point_in_selection(mp)) {
          ts_open_cmenu_sel(mp, W, H);
        }
      }
    }

    /* Sol tik -> cift/uclu tik secimi veya surukleyerek secim */
    if (!g_cmenu.open) {
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        double now = GetTime();
        float dist = hypotf(mp.x - g_lclick_pos.x, mp.y - g_lclick_pos.y);
        if ((now - g_lclick_ts) < 0.36 && dist < 6.0f) {
          g_lclick_cnt++;
          if (g_lclick_cnt > 3) g_lclick_cnt = 1;
        } else {
          g_lclick_cnt = 1;
        }
        g_lclick_ts = now;
        g_lclick_pos = mp;

        int tb_i = ts_find_textbox(mp);
        if (tb_i >= 0) {
          g_mouse_on_tb_down = 1;
          g_tsel_down = 0;
          g_tsel_dragging = 0;
          g_tsel_active = 0;
          g_tsel_buf[0] = '\0';
          if (g_lclick_cnt >= 2 && g_tboxes[tb_i].text &&
              g_tboxes[tb_i].text[0]) {
            g_tb_all_sel = g_tboxes[tb_i].text;
          }
        } else if (ts_point_in_btn(mp)) {
          g_mouse_on_tb_down = 0;
          g_tsel_down = 0;
          g_tsel_dragging = 0;
          g_tsel_active = 0;
          g_tsel_buf[0] = '\0';
        } else {
          g_mouse_on_tb_down = 0;
          g_tsel_down = 1;
          g_tsel_anchor = mp;
          g_tsel_cur = mp;
          g_tsel_dragging = 0;

          if (g_lclick_cnt == 2 || g_lclick_cnt == 3) {
            int sp_i = ts_find_top_span(mp);
            if (sp_i >= 0) {
              const UiTextSpan *sp = &g_tspans[sp_i];
              int slen = (int)strlen(sp->text);
              int b0 = 0, b1 = slen;
              if (g_lclick_cnt == 2) {
                int cb = ts_x_to_byte(sp, mp.x);
                ts_find_token_bounds(sp->text, cb, &b0, &b1);
                g_tsel_use_full = 0;
              } else {
                g_tsel_use_full = 1;
              }
              if (b1 > b0) {
                g_tsel_active = 1;
                g_tsel_mode = TSEL_SPAN;
                g_tsel_span_x = sp->x;
                g_tsel_span_y = sp->y;
                g_tsel_b0 = b0;
                g_tsel_b1 = b1;
                g_tsel_down = 0;
              }
            }
          } else {
            g_tsel_active = 0;
            g_tsel_buf[0] = '\0';
          }
        }
      }

      if (g_tsel_down && IsMouseButtonDown(MOUSE_BUTTON_LEFT) &&
          !g_mouse_on_tb_down && !g_scrollbar_dragging) {
        float dd = hypotf(mp.x - g_tsel_anchor.x, mp.y - g_tsel_anchor.y);
        if (!g_tsel_dragging && dd >= 5.0f) {
          g_tsel_dragging = 1;
          g_tsel_mode = TSEL_DRAG;
          g_tsel_active = 1;
        }
        if (g_tsel_dragging) {
          g_tsel_cur = mp;
        }
      }

      if (!IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
        g_tsel_down = 0;
        g_tsel_dragging = 0;
        g_mouse_on_tb_down = 0;
      }
    }

    /* Klavye: Ctrl+C secimi kopyala, Esc secimi temizle */
    if (g_tsel_active && !g_any_tb_editing) {
      int ctrl = IsKeyDown(KEY_LEFT_CONTROL) || IsKeyDown(KEY_RIGHT_CONTROL);
      if (ctrl && IsKeyPressed(KEY_C) && g_tsel_buf[0]) {
        ts_copy_to_clipboard(g_tsel_buf);
      } else if (IsKeyPressed(KEY_ESCAPE)) {
        g_tsel_active = 0;
        g_tsel_buf[0] = '\0';
      }
    }
  }

  /* 2. Aktif metin secimini hesapla + amber vurgusu ciz */
  g_tsel_rect_count = 0;
  if (g_tsel_active) {
    g_tsel_buf[0] = '\0';
    size_t bpos = 0;

    if (g_tsel_mode == TSEL_SPAN) {
      int found = -1;
      for (int i = g_tspan_count - 1; i >= 0; i--) {
        if (g_tspans[i].x == g_tsel_span_x && g_tspans[i].y == g_tsel_span_y) {
          found = i;
          break;
        }
      }
      if (found >= 0) {
        const UiTextSpan *sp = &g_tspans[found];
        int slen = (int)strlen(sp->text);
        int b0 = g_tsel_b0 < 0 ? 0 : (g_tsel_b0 > slen ? slen : g_tsel_b0);
        int b1 = g_tsel_b1 < b0 ? b0 : (g_tsel_b1 > slen ? slen : g_tsel_b1);
        while (b0 < slen && (((unsigned char)sp->text[b0]) & 0xC0) == 0x80) b0++;
        while (b1 < slen && (((unsigned char)sp->text[b1]) & 0xC0) == 0x80) b1++;
        ts_draw_span_highlight(sp, b0, b1);
        if (g_tsel_use_full && sp->full[0]) {
          ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos, sp->full,
                        strlen(sp->full));
        } else if (b1 > b0) {
          ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos, sp->text + b0,
                        (size_t)(b1 - b0));
        }
      } else {
        g_tsel_active = 0;
      }
    } else if (g_tsel_mode == TSEL_DRAG) {
      /* 1) Baslangic noktasinin bulundugu paneli/bolgeyi belirle (yan panele tasma yok) */
      int scope_sid = 0;
      int max_sid = g_scissor_seq < UI_SCISSOR_MAX ? g_scissor_seq : (UI_SCISSOR_MAX - 1);
      for (int sid = max_sid; sid >= 1; sid--) {
        if (CheckCollisionPointRec(g_tsel_anchor, g_scissors[sid])) {
          scope_sid = sid;
          break;
        }
      }

      int has_scope_panel = 0;
      Rectangle scope_panel = {0, 0, 0, 0};
      if (scope_sid == 0) {
        float best_area = 1e30f;
        for (int p = 0; p < g_panel_count; p++) {
          if (CheckCollisionPointRec(g_tsel_anchor, g_panels[p])) {
            float area = g_panels[p].width * g_panels[p].height;
            if (area < best_area) {
              best_area = area;
              scope_panel = g_panels[p];
              has_scope_panel = 1;
            }
          }
        }
      }

      int scoped[UI_TSPAN_MAX];
      int ns = 0;
      for (int i = 0; i < g_tspan_count && ns < UI_TSPAN_MAX; i++) {
        const UiTextSpan *sp = &g_tspans[i];
        if (scope_sid > 0) {
          if (sp->scissor_id != scope_sid) continue;
        } else if (has_scope_panel) {
          if (sp->scissor_id != 0) continue;
          if (!CheckCollisionRecs(sp->vis_box, scope_panel)) continue;
        } else {
          if (sp->scissor_id != 0) continue;
        }
        scoped[ns++] = i;
      }

      if (ns > 0) {
        if (ns > 1) qsort(scoped, (size_t)ns, sizeof(int), ts_cmp_span_y_x);

        /* 2) Gorunur satirlara (|dy| <= 4) bol ve her satiri soldan saga sirala */
        TsRow rows[512];
        int nr = 0;
        int idx = 0;
        while (idx < ns && nr < 512) {
          int base_y = g_tspans[scoped[idx]].y;
          int end_i = idx + 1;
          while (end_i < ns && abs(g_tspans[scoped[end_i]].y - base_y) <= 4) {
            end_i++;
          }
          int cnt = end_i - idx;
          if (cnt > 1) {
            qsort(scoped + idx, (size_t)cnt, sizeof(int), ts_cmp_span_x);
          }
          float yt = 1e9f, yb = -1e9f;
          for (int k = idx; k < end_i; k++) {
            const Rectangle *vb = &g_tspans[scoped[k]].vis_box;
            if (vb->y < yt) yt = vb->y;
            if (vb->y + vb->height > yb) yb = vb->y + vb->height;
          }
          rows[nr].start = idx;
          rows[nr].count = cnt;
          rows[nr].y_top = yt;
          rows[nr].y_bot = yb;
          rows[nr].y_mid = (yt + yb) * 0.5f;
          nr++;
          idx = end_i;
        }

        /* 3) Standart web/akis secimi: baslangic -> bitis (okuma sirasinda) */
        int r0 = 0, r1 = 0;
        float x0 = 0.0f, x1 = 0.0f;
        ts_point_to_row_x(rows, nr, g_tsel_anchor, &r0, &x0);
        ts_point_to_row_x(rows, nr, g_tsel_cur, &r1, &x1);
        if (r1 < r0 || (r1 == r0 && x1 < x0)) {
          int tr = r0; r0 = r1; r1 = tr;
          float tx = x0; x0 = x1; x1 = tx;
        }

        for (int r = r0; r <= r1; r++) {
          int row_emitted = 0;
          for (int k = 0; k < rows[r].count; k++) {
            const UiTextSpan *sp = &g_tspans[scoped[rows[r].start + k]];
            int slen = (int)strlen(sp->text);
            if (slen <= 0) continue;

            float vx0 = sp->vis_box.x;
            float vx1 = sp->vis_box.x + sp->vis_box.width;
            int b0 = 0, b1 = slen;

            if (r0 == r1) {
              if (x1 <= vx0 || x0 >= vx1) continue;
              b0 = (x0 <= vx0) ? 0 : ts_x_to_byte(sp, x0);
              b1 = (x1 >= vx1) ? slen : ts_x_to_byte(sp, x1);
            } else if (r == r0) {
              if (x0 >= vx1) continue;
              b0 = (x0 <= vx0) ? 0 : ts_x_to_byte(sp, x0);
              b1 = slen;
            } else if (r == r1) {
              if (x1 <= vx0) continue;
              b0 = 0;
              b1 = (x1 >= vx1) ? slen : ts_x_to_byte(sp, x1);
            } else {
              b0 = 0;
              b1 = slen;
            }
            if (b1 <= b0) continue;

            ts_draw_span_highlight(sp, b0, b1);

            if (bpos > 0) {
              if (!row_emitted) {
                ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos, "\n", 1);
              } else {
                ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos, "  ", 2);
              }
            }
            if (b0 == 0 && b1 == slen && sp->full[0]) {
              ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos, sp->full,
                            strlen(sp->full));
            } else {
              ts_buf_append(g_tsel_buf, sizeof(g_tsel_buf), &bpos,
                            sp->text + b0, (size_t)(b1 - b0));
            }
            row_emitted = 1;
          }
        }
      }

      if (!g_tsel_dragging && g_tsel_buf[0] == '\0') {
        g_tsel_active = 0;
      }
    }
  }

  /* 3. Sag-tik baglam menusu (en ust katman, span kaydi kapali) */
  g_textsel_suppress++;
  if (g_cmenu.open) {
    Rectangle r = g_cmenu.rect;
    DrawRectangleRounded((Rectangle){r.x + 2.0f, r.y + 3.0f, r.width, r.height},
                         ui_roundness(r, 5.0f), 6, (Color){0, 0, 0, 130});
    DrawRectangleRounded(r, ui_roundness(r, 5.0f), 6, COLOR_PANEL);
    DrawRectangleRoundedLinesEx(r, ui_roundness(r, 5.0f), 6, 1.0f, COLOR_BORDER);

    float y = r.y + 4.0f;
    if (g_cmenu.header[0]) {
      ui_clip_text((int)r.x + 9, (int)y + 4, 7, COLOR_TEXT_DIM,
                   (int)r.width - 18, g_cmenu.header);
      y += 19.0f;
      DrawRectangle((int)r.x + 6, (int)y, (int)r.width - 12, 1,
                    ui_alpha(COLOR_BORDER, 120));
      y += 3.0f;
    }

    for (int i = 0; i < g_cmenu.item_count; i++) {
      const CmenuItem *it = &g_cmenu.items[i];
      Rectangle rr = {r.x + 4.0f, y, r.width - 8.0f, 22.0f};
      int hov = it->enabled && CheckCollisionPointRec(mp, rr);
      if (hov) {
        DrawRectangleRounded(rr, ui_roundness(rr, 3.0f), 4, COLOR_PANEL_HOVER);
      }
      Color lc = it->enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                             : ui_alpha(COLOR_TEXT_DIM, 110);
      int hint_w = (it->hint && it->hint[0]) ? ui_text_w(it->hint, 7) + 8 : 0;
      ui_clip_text((int)rr.x + 6, (int)rr.y + 6, 8, lc,
                   (int)rr.width - 12 - hint_w, it->label);
      if (it->hint && it->hint[0]) {
        int hw = ui_text_w(it->hint, 7);
        DrawTextC(it->hint, (int)(rr.x + rr.width) - hw - 6, (int)rr.y + 6, 7,
                  it->enabled ? COLOR_TEXT_DIM : ui_alpha(COLOR_TEXT_DIM, 90));
      }
      y += 24.0f;
    }
  }

  /* 4. Kopyalama bildirimi (sag alt, yumusak sonum) */
  double age = GetTime() - g_copy_toast_ts;
  if (g_copy_toast[0] && age >= 0.0 && age < 2.2) {
    float alpha_f = (age > 1.7) ? (float)((2.2 - age) / 0.5) : 1.0f;
    if (alpha_f < 0.0f) alpha_f = 0.0f;
    int a_bg = (int)(238.0f * alpha_f);
    int a_bd = (int)(185.0f * alpha_f);
    int a_tx = (int)(255.0f * alpha_f);

    int max_tw = 290;
    int tw = ui_text_w(g_copy_toast, 8);
    if (tw > max_tw) tw = max_tw;
    float bw = (float)(tw + 26);
    float bh = 24.0f;
    Rectangle tr = {(float)W - bw - 14.0f, (float)H - bh - 12.0f, bw, bh};

    DrawRectangleRounded(tr, ui_roundness(tr, 4.0f), 5, ui_alpha(COLOR_PANEL, a_bg));
    DrawRectangleRoundedLinesEx(tr, ui_roundness(tr, 4.0f), 5, 1.0f, ui_alpha(COLOR_BORDER, a_bd));
    DrawCircle((int)tr.x + 10, (int)(tr.y + bh * 0.5f), 3.0f,
               ui_alpha(COLOR_GREEN, a_tx));
    ui_clip_text((int)tr.x + 18, (int)tr.y + 7, 8, ui_alpha(COLOR_TEXT, a_tx),
                 max_tw, g_copy_toast);
  }
  g_textsel_suppress--;

  /* 5. Fare imleci: metin kutusu veya secilebilir metin uzerinde I-beam (butonlarda degil) */
  int want_cursor = MOUSE_CURSOR_DEFAULT;
  if (!g_cmenu.open) {
    if (g_tsel_dragging ||
        (!ts_point_in_btn(mp) &&
         (ts_find_textbox(mp) >= 0 || ts_find_top_span(mp) >= 0))) {
      want_cursor = MOUSE_CURSOR_IBEAM;
    }
  }
  if (want_cursor != g_cur_mouse_cursor) {
    SetMouseCursor(want_cursor);
    g_cur_mouse_cursor = want_cursor;
  }
}
