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
 * Ashwire Paleti — Sade, Burp-tarzi koyu notr yuzeyler + tek ana vurgu
 * Yuzey hiyerarsisi: derin komur -> panel -> notr kontrol
 * Tek ana vurgu: Ember Kirmizi (#F0343A)
 * Semantik tonlar (amber/yesil/turuncu) yalnizca veri ve kucuk durum gostergelerinde.
 * ============================================================ */

/* Zeminler — goz yormayan notr koyu komur katmanlari */
#define COLOR_BG            (Color){ 24,  24,  27, 255 }  /* ana pencere zemini (#18181B) */
#define COLOR_PANEL         (Color){ 32,  32,  36, 255 }  /* ana paneller (#202024) */
#define COLOR_PANEL_HOVER   (Color){ 52,  52,  58, 255 }  /* sakin notr hover (#34343A) */
#define COLOR_SURFACE       (Color){ 22,  22,  25, 255 }  /* ic yuzey / liste zemini (#161619) */
#define COLOR_SURFACE2      (Color){ 42,  42,  47, 255 }  /* notr buton / input (#2A2A2F) */
#define COLOR_BORDER        (Color){ 58,  58,  65, 255 }  /* ince 1px notr ayirici (#3A3A41) */
#define COLOR_HEADER_BG     (Color){ 16,  16,  19, 255 }  /* ust krom (#101013) */
#define COLOR_TERMINAL_BG   (Color){ 13,  13,  16, 255 }  /* log / hex zemini (#0D0D10) */

/* Tek ana marka aksani + yumusatilmis semantik veri renkleri */
#define COLOR_ACCENT        (Color){ 240,  52,  58, 255 }  /* Ember Crimson (#F0343A) */
#define COLOR_ACCENT2       (Color){ 232, 168,  56, 255 }  /* Ember Amber (veri/uyari) */
#define COLOR_GREEN         (Color){  56, 198, 126, 255 }  /* Signal Green (durum/veri) */
#define COLOR_AMBER         (Color){ 232, 166,  54, 255 }
#define COLOR_RED           (Color){ 232,  76,  76, 255 }

/* Onem derecesi (cercevesiz yumusak rozetler ve veri metni icin) */
#define COLOR_ORANGE        (Color){ 234, 134,  62, 255 }
#define COLOR_SOFT_ORANGE   (Color){ 224, 148,  88, 255 }
#define COLOR_YELLOW        (Color){ 228, 194,  74, 255 }

/* Metin — temiz notr kontrast */
#define COLOR_TEXT          (Color){ 234, 234, 238, 255 }
#define COLOR_TEXT_SEC      (Color){ 170, 172, 180, 255 }
#define COLOR_TEXT_DIM      (Color){ 116, 118, 126, 255 }

/* Etkilesim */
#define COLOR_SELECTED      (Color){ 148, 168, 204,  34 }  /* sakin serin-gri secim (CUT kirmizisiyla karismaz) */
#define COLOR_SELECTED_BAR  (Color){ 164, 184, 218, 225 }  /* secili satir sol cizgisi */
#define COLOR_CTA           (Color){  70,  55,  33, 255 }  /* logo amberinden sakin sicak bronz CTA */
#define COLOR_CTA_HOVER     (Color){  88,  69,  41, 255 }
#define COLOR_CTA_BORDER    (Color){ 176, 132,  58, 145 }
#define COLOR_CTA_TEXT      (Color){ 242, 212, 148, 255 }
#define COLOR_SCROLLBAR     (Color){  82,  82,  92, 175 }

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

