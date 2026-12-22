/*
 * agent_ui_linux.c — Native Linux System Tray (D-Bus StatusNotifierItem) + X11 Dark Popup
 *
 * Lightweight zero-GTK/Qt desktop client:
 *   - Registers a real org.kde.StatusNotifierItem tray icon over D-Bus (KDE Plasma,
 *     XFCE, GNOME AppIndicator, Waybar, Cinnamon) with embedded ARGB32 Ashwire icon.
 *   - Compact GlobalProtect-style X11 dark window: shows Hostname/IP/MAC, Server IP:Port,
 *     Secret Token (masked), Auto-start at boot checkbox, Connect/Disconnect, Hide to Tray.
 *   - Automatically returns -1 when DISPLAY is unavailable (headless Linux servers),
 *     letting main.c seamlessly switch to headless CLI mode.
 */
#include "agent_core.h"
#include "agent_ui.h"

#include <ctype.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <X11/keysym.h>

#ifdef HAVE_DBUS
#include <dbus/dbus.h>
#endif

#define WIN_W 396
#define WIN_H 434

static Display  *g_dpy = NULL;
static Window    g_win = 0;
static GC        g_gc  = NULL;
static XFontStruct *g_font = NULL;
static Atom      g_wm_delete = 0;
static int       g_visible = 0;
static int       g_quit = 0;
static int       g_tray_active = 0;

static AgentConfig g_cfg;
static int       g_focus = 0; /* 0=server, 1=token */
static int       g_show_tok = 0;
static int       g_autostart = 0;
static int       g_auto_hide_ticks = 0;
static AgentConnState g_last_st = AGENT_STATE_DISCONNECTED;

typedef struct { int x, y, w, h; } UiRect;

static const UiRect R_SRV   = {18, 186, 360, 28};
static const UiRect R_TOK   = {18, 244, 298, 28};
static const UiRect R_SHOW  = {322, 244, 56, 28};
static const UiRect R_AUTO  = {18, 284, 300, 22};
static const UiRect R_CONN  = {18, 316, 174, 34};
static const UiRect R_HIDE  = {200, 316, 102, 34};
static const UiRect R_QUIT  = {310, 316, 68, 34};

static int pt_in(UiRect r, int x, int y) {
    return x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h;
}

static unsigned long rgb_px(unsigned int r, unsigned int g, unsigned int b) {
    return ((r & 0xFFu) << 16) | ((g & 0xFFu) << 8) | (b & 0xFFu);
}

static void show_window(void) {
    if (!g_dpy || !g_win) return;
    XMapRaised(g_dpy, g_win);
    XFlush(g_dpy);
    g_visible = 1;
}

static void hide_window(void) {
    if (!g_dpy || !g_win) return;
    XUnmapWindow(g_dpy, g_win);
    XFlush(g_dpy);
    g_visible = 0;
}

static void do_connect_toggle(void) {
    if (agent_core_is_running()) {
        agent_core_stop();
        g_cfg.auto_connect = 0;
        agent_config_save(&g_cfg);
        g_auto_hide_ticks = 0;
        return;
    }
    if (!g_cfg.server[0] || !g_cfg.token[0]) return;
    g_cfg.auto_connect = 1;
    agent_config_refresh_identity(&g_cfg);
    agent_config_save(&g_cfg);
    agent_core_start(&g_cfg);
}

static void fill_rect(int x, int y, int w, int h, unsigned long col) {
    XSetForeground(g_dpy, g_gc, col);
    XFillRectangle(g_dpy, g_win, g_gc, x, y, (unsigned int)w, (unsigned int)h);
}

static void stroke_rect(int x, int y, int w, int h, unsigned long col) {
    XSetForeground(g_dpy, g_gc, col);
    XDrawRectangle(g_dpy, g_win, g_gc, x, y, (unsigned int)w, (unsigned int)h);
}

static void draw_str(int x, int y, const char *s, unsigned long col) {
    if (!s || !s[0]) return;
    XSetForeground(g_dpy, g_gc, col);
    XDrawString(g_dpy, g_win, g_gc, x, y, s, (int)strlen(s));
}

static void draw_btn(UiRect r, const char *label, unsigned long bg, unsigned long fg, unsigned long border) {
    fill_rect(r.x, r.y, r.w, r.h, bg);
    stroke_rect(r.x, r.y, r.w - 1, r.h - 1, border);
    int tw = g_font ? XTextWidth(g_font, label, (int)strlen(label)) : (int)strlen(label) * 6;
    draw_str(r.x + (r.w - tw) / 2, r.y + r.h / 2 + 5, label, fg);
}

static void redraw_window(void) {
    if (!g_dpy || !g_win || !g_visible) return;
    unsigned long c_bg     = rgb_px(16, 18, 24);
    unsigned long c_card   = rgb_px(24, 27, 35);
    unsigned long c_in     = rgb_px(13, 15, 20);
    unsigned long c_border = rgb_px(48, 54, 68);
    unsigned long c_focus  = rgb_px(220, 56, 68);
    unsigned long c_text   = rgb_px(232, 236, 244);
    unsigned long c_muted  = rgb_px(142, 150, 168);
    unsigned long c_green  = rgb_px(34, 197, 94);
    unsigned long c_amber  = rgb_px(245, 158, 11);
    unsigned long c_red    = rgb_px(239, 68, 68);
    unsigned long c_btn    = rgb_px(36, 40, 52);

    AgentStatus st;
    agent_core_get_status(&st);
    int running = (st.state == AGENT_STATE_CONNECTING || st.state == AGENT_STATE_CONNECTED);

    unsigned long scol = c_muted;
    const char *badge = "DISCONNECTED";
    if (st.state == AGENT_STATE_CONNECTED)       { scol = c_green; badge = "CONNECTED"; }
    else if (st.state == AGENT_STATE_CONNECTING) { scol = c_amber; badge = "CONNECTING"; }
    else if (st.state == AGENT_STATE_AUTH_ERROR) { scol = c_red;   badge = "TOKEN ERROR"; }
    else if (st.state == AGENT_STATE_CONN_ERROR) { scol = c_red;   badge = "OFFLINE"; }

    /* Background */
    fill_rect(0, 0, WIN_W, WIN_H, c_bg);

    /* Top header */
    fill_rect(0, 0, WIN_W, 56, c_card);
    fill_rect(0, 56, WIN_W, 1, c_border);

    /* Mini Ashwire emblem */
    fill_rect(16, 14, 26, 26, c_focus);
    draw_str(22, 32, "AW", c_text);

    draw_str(52, 26, "ASHWIRE AGENT", c_text);
    draw_str(52, 44, "Endpoint Telemetry Sensor", c_muted);

    /* Status pill */
    XSetForeground(g_dpy, g_gc, scol);
    XFillArc(g_dpy, g_win, g_gc, WIN_W - 118, 22, 10, 10, 0, 360 * 64);
    draw_str(WIN_W - 102, 31, badge, scol);

    /* Device identity card */
    fill_rect(18, 70, WIN_W - 36, 82, c_card);
    stroke_rect(18, 70, WIN_W - 37, 81, c_border);
    draw_str(30, 90, "THIS DEVICE", c_muted);

    char d1[128], d2[128];
    snprintf(d1, sizeof(d1), "Host : %.34s (Linux)", st.hostname[0] ? st.hostname : "linux-host");
    snprintf(d2, sizeof(d2), "IP   : %.15s   MAC : %.17s",
             st.ip[0] ? st.ip : "127.0.0.1", st.mac[0] ? st.mac : "n/a");
    draw_str(30, 114, d1, c_text);
    draw_str(30, 136, d2, c_muted);

    /* Server input */
    draw_str(18, 178, "ASHWIRE SERVER (IP:PORT)", c_muted);
    fill_rect(R_SRV.x, R_SRV.y, R_SRV.w, R_SRV.h, c_in);
    stroke_rect(R_SRV.x, R_SRV.y, R_SRV.w - 1, R_SRV.h - 1,
                (!running && g_focus == 0) ? c_focus : c_border);
    char sdisp[64];
    snprintf(sdisp, sizeof(sdisp), "%.44s%s", g_cfg.server,
             (!running && g_focus == 0) ? "_" : "");
    draw_str(R_SRV.x + 8, R_SRV.y + 19, g_cfg.server[0] ? sdisp : (!running && g_focus == 0 ? "_" : "192.168.1.10:9444"),
             g_cfg.server[0] ? c_text : c_muted);

    /* Token input */
    draw_str(18, 236, "SECRET TOKEN", c_muted);
    fill_rect(R_TOK.x, R_TOK.y, R_TOK.w, R_TOK.h, c_in);
    stroke_rect(R_TOK.x, R_TOK.y, R_TOK.w - 1, R_TOK.h - 1,
                (!running && g_focus == 1) ? c_focus : c_border);
    char tdisp[64] = {0};
    if (g_show_tok) {
        snprintf(tdisp, sizeof(tdisp), "%.36s%s", g_cfg.token, (!running && g_focus == 1) ? "_" : "");
    } else {
        size_t tl = strlen(g_cfg.token);
        if (tl > 36) tl = 36;
        for (size_t i = 0; i < tl; i++) tdisp[i] = '*';
        if (!running && g_focus == 1) { tdisp[tl++] = '_'; }
        tdisp[tl] = '\0';
    }
    draw_str(R_TOK.x + 8, R_TOK.y + 19, tdisp[0] ? tdisp : "Paste token from Ashwire SENSORS",
             g_cfg.token[0] ? c_text : c_muted);

    draw_btn(R_SHOW, g_show_tok ? "Hide" : "Show", c_btn, c_text, c_border);

    /* Auto-start checkbox */
    fill_rect(R_AUTO.x, R_AUTO.y + 2, 16, 16, c_in);
    stroke_rect(R_AUTO.x, R_AUTO.y + 2, 15, 15, g_autostart ? c_green : c_border);
    if (g_autostart) fill_rect(R_AUTO.x + 4, R_AUTO.y + 6, 8, 8, c_green);
    draw_str(R_AUTO.x + 24, R_AUTO.y + 15, "Start automatically at system boot", c_text);

    /* Action buttons */
    draw_btn(R_CONN, running ? "Disconnect" : "Connect",
             running ? c_focus : c_green,
             running ? c_text : rgb_px(10, 14, 18),
             running ? c_focus : c_green);
    draw_btn(R_HIDE, "Hide to Tray", c_btn, c_text, c_border);
    draw_btn(R_QUIT, "Quit", c_btn, c_muted, c_border);

    /* Footer */
    fill_rect(18, 362, WIN_W - 36, 1, c_border);
    draw_str(18, 384, st.message[0] ? st.message : "Ready",
             (st.state == AGENT_STATE_AUTH_ERROR || st.state == AGENT_STATE_CONN_ERROR) ? c_red : c_text);

    char foot[128];
    if (st.state == AGENT_STATE_CONNECTED)
        snprintf(foot, sizeof(foot), "%d active conns | %d listeners | %llu events",
                 st.live_conns, st.listen_ports, (unsigned long long)st.events_sent);
    else if (g_tray_active)
        snprintf(foot, sizeof(foot), "System tray active - closing hides to tray.");
    else
        snprintf(foot, sizeof(foot), "Connected telemetry streams in background.");
    draw_str(18, 406, foot, c_muted);

    XFlush(g_dpy);
}

#ifdef HAVE_DBUS
static DBusConnection *g_dbus = NULL;

/* Build a crisp 22x22 ARGB32 network-endian Ashwire badge for StatusNotifierItem IconPixmap */
static void build_sni_icon(unsigned char out[22 * 22 * 4], AgentConnState st) {
    unsigned char r = 220, g = 56, b = 68;
    if (st == AGENT_STATE_CONNECTED)       { r = 34;  g = 197; b = 94; }
    else if (st == AGENT_STATE_CONNECTING) { r = 245; g = 158; b = 11; }
    for (int y = 0; y < 22; y++) {
        for (int x = 0; x < 22; x++) {
            int dx = x - 11, dy = y - 11;
            int d2 = dx * dx + dy * dy;
            unsigned char *p = out + (y * 22 + x) * 4;
            if (d2 <= 81) {
                if (d2 >= 49) { p[0] = 255; p[1] = r; p[2] = g; p[3] = b; }
                else if (d2 <= 16) { p[0] = 255; p[1] = r; p[2] = g; p[3] = b; }
                else { p[0] = 255; p[1] = 18; p[2] = 20; p[3] = 28; }
            } else {
                p[0] = p[1] = p[2] = p[3] = 0;
            }
        }
    }
}

static void append_sni_prop(DBusMessageIter *iter, const char *prop) {
    AgentStatus st;
    agent_core_get_status(&st);
    DBusMessageIter v;
    if (strcmp(prop, "Category") == 0) {
        const char *s = "SystemServices";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "Id") == 0) {
        const char *s = "ashwire-agent";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "Title") == 0) {
        const char *s = "Ashwire Agent";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "Status") == 0) {
        const char *s = "Active";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "IconName") == 0) {
        const char *s = "";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "IconPixmap") == 0) {
        unsigned char px[22 * 22 * 4];
        build_sni_icon(px, st.state);
        DBusMessageIter arr, st_it, bytes;
        dbus_int32_t w = 22, h = 22;
        const unsigned char *ptr = px;
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "a(iiay)", &v);
        dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "(iiay)", &arr);
        dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st_it);
        dbus_message_iter_append_basic(&st_it, DBUS_TYPE_INT32, &w);
        dbus_message_iter_append_basic(&st_it, DBUS_TYPE_INT32, &h);
        dbus_message_iter_open_container(&st_it, DBUS_TYPE_ARRAY, "y", &bytes);
        dbus_message_iter_append_fixed_array(&bytes, DBUS_TYPE_BYTE, &ptr, (int)sizeof(px));
        dbus_message_iter_close_container(&st_it, &bytes);
        dbus_message_iter_close_container(&arr, &st_it);
        dbus_message_iter_close_container(&v, &arr);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "ToolTip") == 0) {
        const char *empty = "";
        const char *title = "Ashwire Agent";
        const char *sub = st.message[0] ? st.message : "Endpoint Telemetry";
        DBusMessageIter st_it, arr;
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "(sa(iiay)ss)", &v);
        dbus_message_iter_open_container(&v, DBUS_TYPE_STRUCT, NULL, &st_it);
        dbus_message_iter_append_basic(&st_it, DBUS_TYPE_STRING, &empty);
        dbus_message_iter_open_container(&st_it, DBUS_TYPE_ARRAY, "(iiay)", &arr);
        dbus_message_iter_close_container(&st_it, &arr);
        dbus_message_iter_append_basic(&st_it, DBUS_TYPE_STRING, &title);
        dbus_message_iter_append_basic(&st_it, DBUS_TYPE_STRING, &sub);
        dbus_message_iter_close_container(&v, &st_it);
        dbus_message_iter_close_container(iter, &v);
    } else if (strcmp(prop, "ItemIsMenu") == 0) {
        dbus_bool_t b = FALSE;
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "b", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_BOOLEAN, &b);
        dbus_message_iter_close_container(iter, &v);
    } else {
        const char *s = "";
        dbus_message_iter_open_container(iter, DBUS_TYPE_VARIANT, "s", &v);
        dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &s);
        dbus_message_iter_close_container(iter, &v);
    }
}

static DBusHandlerResult sni_msg_handler(DBusConnection *conn, DBusMessage *msg, void *ud) {
    (void)ud;
    if (dbus_message_is_method_call(msg, "org.freedesktop.DBus.Properties", "Get")) {
        const char *iface = NULL, *prop = NULL;
        if (dbus_message_get_args(msg, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_STRING, &prop, DBUS_TYPE_INVALID)) {
            DBusMessage *rep = dbus_message_new_method_return(msg);
            DBusMessageIter it;
            dbus_message_iter_init_append(rep, &it);
            append_sni_prop(&it, prop);
            dbus_connection_send(conn, rep, NULL);
            dbus_message_unref(rep);
            return DBUS_HANDLER_RESULT_HANDLED;
        }
    } else if (dbus_message_is_method_call(msg, "org.freedesktop.DBus.Properties", "GetAll")) {
        static const char *props[] = {"Category", "Id", "Title", "Status", "IconName", "IconPixmap", "ToolTip", "ItemIsMenu"};
        DBusMessage *rep = dbus_message_new_method_return(msg);
        DBusMessageIter it, dict, ent;
        dbus_message_iter_init_append(rep, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
        for (unsigned i = 0; i < sizeof(props) / sizeof(props[0]); i++) {
            dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
            dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &props[i]);
            append_sni_prop(&ent, props[i]);
            dbus_message_iter_close_container(&dict, &ent);
        }
        dbus_message_iter_close_container(&it, &dict);
        dbus_connection_send(conn, rep, NULL);
        dbus_message_unref(rep);
        return DBUS_HANDLER_RESULT_HANDLED;
    } else if (dbus_message_is_method_call(msg, "org.kde.StatusNotifierItem", "Activate") ||
               dbus_message_is_method_call(msg, "org.kde.StatusNotifierItem", "ContextMenu")) {
        if (g_visible) hide_window();
        else { show_window(); redraw_window(); }
        DBusMessage *rep = dbus_message_new_method_return(msg);
        dbus_connection_send(conn, rep, NULL);
        dbus_message_unref(rep);
        return DBUS_HANDLER_RESULT_HANDLED;
    } else if (dbus_message_is_method_call(msg, "org.kde.StatusNotifierItem", "SecondaryActivate")) {
        do_connect_toggle();
        DBusMessage *rep = dbus_message_new_method_return(msg);
        dbus_connection_send(conn, rep, NULL);
        dbus_message_unref(rep);
        return DBUS_HANDLER_RESULT_HANDLED;
    }
    return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
}

static void sni_emit_icon_changed(void) {
    if (!g_dbus || !g_tray_active) return;
    DBusMessage *s1 = dbus_message_new_signal("/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewIcon");
    if (s1) { dbus_connection_send(g_dbus, s1, NULL); dbus_message_unref(s1); }
    DBusMessage *s2 = dbus_message_new_signal("/StatusNotifierItem", "org.kde.StatusNotifierItem", "NewToolTip");
    if (s2) { dbus_connection_send(g_dbus, s2, NULL); dbus_message_unref(s2); }
    dbus_connection_flush(g_dbus);
}

static void sni_init(void) {
    DBusError err;
    dbus_error_init(&err);
    g_dbus = dbus_bus_get(DBUS_BUS_SESSION, &err);
    if (!g_dbus || dbus_error_is_set(&err)) {
        dbus_error_free(&err);
        g_dbus = NULL;
        return;
    }
    char bus_name[96];
    snprintf(bus_name, sizeof(bus_name), "org.kde.StatusNotifierItem-%d-1", (int)getpid());
    dbus_bus_request_name(g_dbus, bus_name, DBUS_NAME_FLAG_REPLACE_EXISTING, &err);
    dbus_error_free(&err);

    static const DBusObjectPathVTable vt = { NULL, sni_msg_handler, NULL, NULL, NULL, NULL };
    dbus_connection_register_object_path(g_dbus, "/StatusNotifierItem", &vt, NULL);

    DBusMessage *call = dbus_message_new_method_call("org.kde.StatusNotifierWatcher",
                                                     "/StatusNotifierWatcher",
                                                     "org.kde.StatusNotifierWatcher",
                                                     "RegisterStatusNotifierItem");
    if (call) {
        const char *bn = bus_name;
        dbus_message_append_args(call, DBUS_TYPE_STRING, &bn, DBUS_TYPE_INVALID);
        DBusMessage *rep = dbus_connection_send_with_reply_and_block(g_dbus, call, 600, &err);
        if (rep) {
            g_tray_active = 1;
            dbus_message_unref(rep);
        }
        dbus_error_free(&err);
        dbus_message_unref(call);
    }
}
#endif

static void handle_key(XKeyEvent *kev) {
    if (agent_core_is_running()) return;
    char buf[16] = {0};
    KeySym ks = 0;
    int n = XLookupString(kev, buf, (int)sizeof(buf) - 1, &ks, NULL);
    if (ks == XK_Tab) { g_focus = (g_focus == 0) ? 1 : 0; redraw_window(); return; }
    if (ks == XK_Return || ks == XK_KP_Enter) { do_connect_toggle(); redraw_window(); return; }
    if (ks == XK_Escape && g_tray_active) { hide_window(); return; }

    char *dst = (g_focus == 0) ? g_cfg.server : g_cfg.token;
    size_t maxsz = (g_focus == 0) ? sizeof(g_cfg.server) : sizeof(g_cfg.token);
    size_t len = strlen(dst);
    if (ks == XK_BackSpace) {
        if (len > 0) dst[len - 1] = '\0';
        redraw_window();
    } else if (n == 1 && isprint((unsigned char)buf[0]) && len + 1 < maxsz) {
        dst[len] = buf[0];
        dst[len + 1] = '\0';
        redraw_window();
    }
}

int agent_ui_run(int start_minimized) {
    g_dpy = XOpenDisplay(NULL);
    if (!g_dpy) return -1; /* Headless server: caller falls back to CLI mode */

    agent_core_init();
    int has_saved = (agent_config_load(&g_cfg) == 0);
    g_autostart = agent_autostart_get();

    int scr = DefaultScreen(g_dpy);
    g_win = XCreateSimpleWindow(g_dpy, RootWindow(g_dpy, scr), 120, 120,
                                WIN_W, WIN_H, 0, rgb_px(48, 54, 68), rgb_px(16, 18, 24));
    XStoreName(g_dpy, g_win, "Ashwire Agent");

    XSizeHints *sh = XAllocSizeHints();
    if (sh) {
        sh->flags = PMinSize | PMaxSize;
        sh->min_width = sh->max_width = WIN_W;
        sh->min_height = sh->max_height = WIN_H;
        XSetWMNormalHints(g_dpy, g_win, sh);
        XFree(sh);
    }

    g_wm_delete = XInternAtom(g_dpy, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(g_dpy, g_win, &g_wm_delete, 1);
    XSelectInput(g_dpy, g_win, ExposureMask | ButtonPressMask | KeyPressMask | StructureNotifyMask);

    g_gc = XCreateGC(g_dpy, g_win, 0, NULL);
    g_font = XLoadQueryFont(g_dpy, "fixed");
    if (g_font) XSetFont(g_dpy, g_gc, g_font->fid);

#ifdef HAVE_DBUS
    sni_init();
#endif

    if (has_saved && g_cfg.auto_connect)
        agent_core_start(&g_cfg);

    if (start_minimized && has_saved && g_tray_active) {
        g_visible = 0;
    } else {
        show_window();
        redraw_window();
    }

    int xfd = ConnectionNumber(g_dpy);
    int tick_acc = 0;
    while (!g_quit) {
        struct pollfd pfd = { .fd = xfd, .events = POLLIN };
        poll(&pfd, 1, 100);

        while (XPending(g_dpy) > 0) {
            XEvent ev;
            XNextEvent(g_dpy, &ev);
            if (ev.type == Expose) {
                redraw_window();
            } else if (ev.type == ClientMessage && (Atom)ev.xclient.data.l[0] == g_wm_delete) {
                if (g_tray_active) hide_window();
                else g_quit = 1;
            } else if (ev.type == KeyPress) {
                handle_key(&ev.xkey);
            } else if (ev.type == ButtonPress && ev.xbutton.button == Button1) {
                int mx = ev.xbutton.x, my = ev.xbutton.y;
                if (pt_in(R_SRV, mx, my))       { g_focus = 0; redraw_window(); }
                else if (pt_in(R_TOK, mx, my))  { g_focus = 1; redraw_window(); }
                else if (pt_in(R_SHOW, mx, my)) { g_show_tok = !g_show_tok; redraw_window(); }
                else if (pt_in(R_AUTO, mx, my)) {
                    g_autostart = !g_autostart;
                    agent_autostart_set(g_autostart);
                    redraw_window();
                } else if (pt_in(R_CONN, mx, my)) {
                    do_connect_toggle();
                    redraw_window();
                } else if (pt_in(R_HIDE, mx, my)) {
                    if (g_tray_active) hide_window();
                    else XIconifyWindow(g_dpy, g_win, scr);
                } else if (pt_in(R_QUIT, mx, my)) {
                    g_quit = 1;
                }
            }
        }

#ifdef HAVE_DBUS
        if (g_dbus) {
            dbus_connection_read_write_dispatch(g_dbus, 0);
        }
#endif

        if (++tick_acc >= 5) { /* ~500ms */
            tick_acc = 0;
            AgentStatus st;
            agent_core_get_status(&st);
            if (st.state != g_last_st) {
                if (st.state == AGENT_STATE_CONNECTED && g_visible && g_tray_active)
                    g_auto_hide_ticks = 3;
                g_last_st = st.state;
#ifdef HAVE_DBUS
                sni_emit_icon_changed();
#endif
                redraw_window();
            } else if (g_visible) {
                redraw_window();
            }
            if (g_auto_hide_ticks > 0 && --g_auto_hide_ticks == 0 &&
                st.state == AGENT_STATE_CONNECTED && g_tray_active)
                hide_window();
        }
    }

    agent_core_cleanup();
#ifdef HAVE_DBUS
    if (g_dbus) { dbus_connection_unref(g_dbus); g_dbus = NULL; }
#endif
    if (g_font) XFreeFont(g_dpy, g_font);
    XFreeGC(g_dpy, g_gc);
    XDestroyWindow(g_dpy, g_win);
    XCloseDisplay(g_dpy);
    return 0;
}
