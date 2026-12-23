/*
 * gui.h — raylib GUI Modülü (Ashwire)
 *
 * Ashwire arayuzu:
 *  - Koyu gri zemin, siyah paneller, kirmizi ve koyu sari aksan
 *  - Sekmeler: DASHBOARD / ATLAS / WARDEN / SIPHON / SONAR / ARBITER / AEGIS
 *  - Tum backend yuzeyi cizilir: ag taramasi, WARDEN IDS alarmlari,
 *    SIPHON paket yakalama (Wireshark-tarzi PDU + hex), SONAR port taramasi + CVE.
 */
#ifndef GUI_H
#define GUI_H
#include "raylib.h"

/* ============================================================
 * Ashwire Brand Design System — Strictly Sampled from brand/svg & brand/png
 *
 * Sampled Brand Anchors:
 *   Obsidian Base      #0A0A0C  (lockup & icon dark background)
 *   Obsidian Lift      #141418  (icon dark gradient top-left)
 *   Warm Graphite      #524C48  (icon SVG mid border stop)
 *   Ash Subtitle       #8A847E  (lockup secondary/subtitle gray)
 *   Ash White          #ECE8E2  (lockup wordmark & mark left tip)
 *   Signal Red         #F0343A  (mark mid stop & alert dot outer ring)
 *   Ember Orange       #F5722F  (mark red->gold gradient midpoint)
 *   Ember Gold         #FAB024  (mark right tip & alert dot inner core)
 *
 * Every surface, border, text, chart, and status color is strictly derived
 * from these anchors (no green, no blue, no purple). All text pairs pass
 * WCAG AA (>= 4.5:1) on their target surfaces.
 * ============================================================ */

/* Spacing scale (strict 4px grid) */
#define UI_SPACE_1          4
#define UI_SPACE_2          8
#define UI_SPACE_3          12
#define UI_SPACE_4          16
#define UI_SPACE_5          20
#define UI_SPACE_6          24

/* Consistent nested corner radius scale */
#define UI_RADIUS_PANEL     8.0f   /* main containers & modals */
#define UI_RADIUS_CARD      6.0f   /* inner cards, stat cards, accordions */
#define UI_RADIUS_CTRL      5.0f   /* buttons, text inputs, filter chips */
#define UI_RADIUS_BADGE     4.0f   /* status pills & severity badges */

/* Elevation & surface hierarchy — warm obsidian charcoal ramp */
#define COLOR_BG            (Color){  10,  10,  12, 255 }  /* #0A0A0C Obsidian Base */
#define COLOR_TERMINAL_BG   (Color){   8,   8,  10, 255 }  /* #08080A Deep inset (logs/hex) */
#define COLOR_HEADER_BG     (Color){  13,  13,  16, 255 }  /* #0D0D10 Top chrome bar */
#define COLOR_SURFACE       (Color){  18,  18,  21, 255 }  /* #121215 Primary recessed panel */
#define COLOR_PANEL         (Color){  24,  23,  26, 255 }  /* #18171A Elevated card / modal */
#define COLOR_SURFACE2      (Color){  32,  31,  34, 255 }  /* #201F22 Interactive control */
#define COLOR_PANEL_HOVER   (Color){  42,  40,  44, 255 }  /* #2A282C Warm graphite hover */
#define COLOR_BORDER        (Color){  82,  76,  72, 255 }  /* #524C48 Sampled Warm Graphite border */
#define COLOR_BORDER_SUBTLE (Color){  46,  43,  41, 255 }  /* #2E2B29 Quiet 1px divider */

/* Brand Red -> Orange -> Gold accent & semantic status ramp */
#define COLOR_ACCENT        (Color){ 240,  52,  58, 255 }  /* #F0343A Signal Red (brand primary) */
#define COLOR_RED           (Color){ 245, 101, 106, 255 }  /* #F5656A Readable Signal Red (Critical, >=5.9:1) */
#define COLOR_ORANGE        (Color){ 245, 114,  47, 255 }  /* #F5722F Ember Orange (High / Warning, >=6.2:1) */
#define COLOR_SOFT_ORANGE   (Color){ 247, 148,  89, 255 }  /* #F79459 Soft Ember (Review / Med-High, >=7.9:1) */
#define COLOR_ACCENT2       (Color){ 250, 176,  36, 255 }  /* #FAB024 Ember Gold (Normal/Active/Info, >=9.6:1) */
#define COLOR_AMBER         (Color){ 250, 176,  36, 255 }  /* #FAB024 Alias for Ember Gold */
#define COLOR_YELLOW        (Color){ 245, 199, 107, 255 }  /* #F5C76B Warm Pale Gold (Healthy/Info/Low, >=11.2:1) */
#define COLOR_OK            (Color){ 245, 199, 107, 255 }  /* #F5C76B Brand-pure Healthy/Active/Online */
#define COLOR_GREEN         COLOR_OK                       /* Strict palette alias: zero stray green hues */

/* Typography hierarchy — WCAG AA/AAA verified on all surfaces */
#define COLOR_TEXT          (Color){ 236, 232, 226, 255 }  /* #ECE8E2 Ash White (14.6:1 AAA) */
#define COLOR_TEXT_SEC      (Color){ 184, 177, 169, 255 }  /* #B8B1A9 Warm Ash Secondary (8.4:1 AAA) */
#define COLOR_TEXT_DIM      (Color){ 150, 143, 136, 255 }  /* #968F88 Warm Muted Body (5.6:1 AA) */
#define COLOR_TEXT_MUTED    (Color){ 138, 132, 126, 255 }  /* #8A847E Sampled Lockup Subtitle */

/* Interaction, selection & primary CTA tokens (strictly warm palette) */
#define COLOR_SELECTED      (Color){ 236, 232, 226,  20 }  /* Subtle warm ash row selection */
#define COLOR_SELECTED_BAR  (Color){ 250, 176,  36, 235 }  /* Ember Gold active selection bar */
#define COLOR_CTA           (Color){ 236, 232, 226, 255 }  /* #ECE8E2 Ash White crisp primary CTA */
#define COLOR_CTA_HOVER     (Color){ 252, 249, 244, 255 }  /* #FCF9F4 Bright Ash hover */
#define COLOR_CTA_BORDER    (Color){ 236, 232, 226, 255 }  /* Crisp primary border */
#define COLOR_CTA_TEXT      (Color){  10,  10,  12, 255 }  /* #0A0A0C Obsidian dark ink on CTA (16.2:1) */
#define COLOR_SCROLLBAR     (Color){  94,  88,  84, 185 }  /* Warm graphite scrollbar thumb */

/* ========== Tabs ========== */
typedef enum {
    TAB_DASHBOARD = 0, /* DASHBOARD — Network & Devices */
    TAB_ATLAS,         /* ATLAS — Live 3D Topology */
    TAB_WARDEN,        /* WARDEN — Threat Alerts & Traffic Log */
    TAB_SENSORS,       /* SENSORS — Agents, Router Flows & Remote Probes */
    TAB_SIPHON,        /* SIPHON — Packet Inspector */
    TAB_SONAR,         /* SONAR — Port & Vulnerability Scanner */
    TAB_ARBITER,       /* ARBITER — Bandwidth & Access Control */
    TAB_AEGIS,         /* AEGIS — Auto-Response Rules */
    TAB_DOSSIER,       /* DOSSIER — Reports & Security Checks */
    TAB_COUNT
} GuiTab;

/* ========== Paylasilan cizim baglami (alt GUI modulleri icin) ========== */
Font  gui_font(void);   /* aktif TTF (yoksa texture.id==0) */
float gui_scale(void);  /* mantiksal->fiziksel olcek (Camera2D zoom) */

/* ========== Genel API (degismedi) ========== */
void gui_init(int width, int height);
void gui_cleanup(void);
void gui_draw(void);
int  gui_should_close(void);
void gui_select_device(const char *ip);
void gui_set_screenshot_dir(const char *dir);

#endif /* GUI_H */

