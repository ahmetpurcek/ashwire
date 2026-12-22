/*
 * agent_ui_win32.c — Native Windows System Tray + Dark Mini-Window UI (GlobalProtect-style)
 *
 * Zero external DLLs (pure Win32 user32/gdi32/shell32). No user accounts or login flow:
 * user enters Ashwire Server IP:Port + Secret Token once, clicks Connect, and the app
 * minimizes cleanly to the Windows System Tray while streaming Hostname/IP/MAC + process
 * telemetry silently in the background.
 */
#define _WIN32_WINNT 0x0601
#include "agent_core.h"
#include "agent_ui.h"

#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IDI_ASHWIRE_AGENT     101
#define WM_TRAY_ICON          (WM_APP + 10)
#define WM_SHOW_EXISTING      (WM_APP + 11)
#define IDT_STATUS_TIMER      1

#define IDC_EDIT_SERVER       1001
#define IDC_EDIT_TOKEN        1002
#define IDC_BTN_SHOW_TOK      1003
#define IDC_CHK_AUTOSTART     1004
#define IDC_BTN_CONNECT       1005
#define IDC_BTN_HIDE          1006

#define IDM_TRAY_OPEN         2001
#define IDM_TRAY_TOGGLE       2002
#define IDM_TRAY_AUTOSTART    2003
#define IDM_TRAY_QUIT         2004

#define WIN_W 396
#define WIN_H 438

/* Ashwire Dark Palette */
#define COL_BG        RGB(16, 18, 24)
#define COL_CARD      RGB(24, 27, 35)
#define COL_INPUT     RGB(13, 15, 20)
#define COL_BORDER    RGB(46, 52, 66)
#define COL_TEXT      RGB(232, 236, 244)
#define COL_MUTED     RGB(142, 150, 168)
#define COL_ACCENT    RGB(220, 56, 68)
#define COL_GREEN     RGB(34, 197, 94)
#define COL_AMBER     RGB(245, 158, 11)
#define COL_RED       RGB(239, 68, 68)
#define COL_BTN_SEC   RGB(36, 40, 52)

static HWND             g_hwnd = NULL;
static HWND             g_ed_server = NULL;
static HWND             g_ed_token = NULL;
static HWND             g_btn_show = NULL;
static HWND             g_chk_auto = NULL;
static HWND             g_btn_conn = NULL;
static HWND             g_btn_hide = NULL;
static HFONT            g_f_title = NULL;
static HFONT            g_f_bold  = NULL;
static HFONT            g_f_ui    = NULL;
static HFONT            g_f_mono  = NULL;
static HBRUSH           g_br_bg   = NULL;
static HBRUSH           g_br_card = NULL;
static HBRUSH           g_br_in   = NULL;
static HICON            g_icon    = NULL;
static NOTIFYICONDATAW  g_nid;
static int              g_tray_added = 0;
static int              g_show_token = 0;
static int              g_autostart  = 0;
static int              g_auto_hide_ticks = 0;
static AgentConnState   g_last_state = AGENT_STATE_DISCONNECTED;
static AgentConfig      g_cfg;

static void enable_dark_titlebar(HWND hwnd) {
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (!dwm) return;
    typedef HRESULT (WINAPI *DwmSetAttrFn)(HWND, DWORD, LPCVOID, DWORD);
    DwmSetAttrFn fn = (DwmSetAttrFn)GetProcAddress(dwm, "DwmSetWindowAttribute");
    if (fn) {
        BOOL dark = TRUE;
        if (FAILED(fn(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark))))
            fn(hwnd, 19, &dark, sizeof(dark));
    }
    FreeLibrary(dwm);
}

static void position_near_tray(HWND hwnd) {
    RECT wa;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int x = wa.right - WIN_W - 14;
    int y = wa.bottom - WIN_H - 14;
    if (x < wa.left) x = wa.left + 14;
    if (y < wa.top)  y = wa.top + 14;
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, WIN_W, WIN_H, SWP_NOACTIVATE);
    SetWindowPos(hwnd, HWND_NOTOPMOST, x, y, WIN_W, WIN_H, SWP_NOACTIVATE);
}

static void show_main_window(void) {
    if (!g_hwnd) return;
    position_near_tray(g_hwnd);
    ShowWindow(g_hwnd, SW_SHOW);
    SetForegroundWindow(g_hwnd);
    InvalidateRect(g_hwnd, NULL, TRUE);
}

static void hide_to_tray(void) {
    if (g_hwnd) ShowWindow(g_hwnd, SW_HIDE);
}

static void tray_update_tooltip(const AgentStatus *st) {
    if (!g_tray_added) return;
    char tip[128];
    if (st->state == AGENT_STATE_CONNECTED)
        snprintf(tip, sizeof(tip), "Ashwire Agent - Connected (%.80s)", st->server);
    else if (st->state == AGENT_STATE_CONNECTING)
        snprintf(tip, sizeof(tip), "Ashwire Agent - Connecting...");
    else if (st->state == AGENT_STATE_AUTH_ERROR)
        snprintf(tip, sizeof(tip), "Ashwire Agent - Invalid Secret Token");
    else
        snprintf(tip, sizeof(tip), "Ashwire Agent - Disconnected");
    MultiByteToWideChar(CP_UTF8, 0, tip, -1, g_nid.szTip, 128);
    g_nid.uFlags = NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void tray_balloon(const wchar_t *title, const wchar_t *body) {
    if (!g_tray_added) return;
    g_nid.uFlags = NIF_INFO;
    wcsncpy(g_nid.szInfoTitle, title, 63);
    g_nid.szInfoTitle[63] = 0;
    wcsncpy(g_nid.szInfo, body, 255);
    g_nid.szInfo[255] = 0;
    g_nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void sync_controls_from_state(void) {
    AgentStatus st;
    agent_core_get_status(&st);
    int running = (st.state == AGENT_STATE_CONNECTING || st.state == AGENT_STATE_CONNECTED);
    SetWindowTextA(g_btn_conn, running ? "Disconnect" : "Connect");
    EnableWindow(g_ed_server, !running);
    EnableWindow(g_ed_token, !running);
    SendMessageA(g_chk_auto, BM_SETCHECK, g_autostart ? BST_CHECKED : BST_UNCHECKED, 0);
    tray_update_tooltip(&st);
    InvalidateRect(g_hwnd, NULL, FALSE);
}

static void do_connect_toggle(void) {
    if (agent_core_is_running()) {
        agent_core_stop();
        g_cfg.auto_connect = 0;
        agent_config_save(&g_cfg);
        g_auto_hide_ticks = 0;
        sync_controls_from_state();
        return;
    }

    char srv[192] = {0}, tok[128] = {0};
    GetWindowTextA(g_ed_server, srv, sizeof(srv));
    GetWindowTextA(g_ed_token, tok, sizeof(tok));
    if (!srv[0] || !tok[0]) {
        MessageBoxW(g_hwnd,
                    L"Please enter the Ashwire Server address (e.g. 192.168.1.10:9444) and Secret Token.",
                    L"Ashwire Agent", MB_OK | MB_ICONWARNING);
        return;
    }

    snprintf(g_cfg.server, sizeof(g_cfg.server), "%.191s", srv);
    snprintf(g_cfg.token, sizeof(g_cfg.token), "%.127s", tok);
    g_cfg.auto_connect = 1;
    agent_config_refresh_identity(&g_cfg);
    agent_config_save(&g_cfg);
    agent_core_start(&g_cfg);
    sync_controls_from_state();
}

static void show_tray_menu(HWND hwnd) {
    AgentStatus st;
    agent_core_get_status(&st);
    int running = (st.state == AGENT_STATE_CONNECTING || st.state == AGENT_STATE_CONNECTED);

    HMENU menu = CreatePopupMenu();
    char hdr[96];
    if (st.state == AGENT_STATE_CONNECTED)
        snprintf(hdr, sizeof(hdr), "Connected  (%d conns)", st.live_conns);
    else if (st.state == AGENT_STATE_CONNECTING)
        snprintf(hdr, sizeof(hdr), "Connecting...");
    else if (st.state == AGENT_STATE_AUTH_ERROR)
        snprintf(hdr, sizeof(hdr), "Token Rejected");
    else
        snprintf(hdr, sizeof(hdr), "Disconnected");

    AppendMenuA(menu, MF_STRING | MF_DISABLED | MF_GRAYED, 0, hdr);
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_OPEN, "Open Ashwire Agent");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_TOGGLE, running ? "Disconnect" : "Connect");
    AppendMenuA(menu, MF_STRING | (g_autostart ? MF_CHECKED : 0),
                IDM_TRAY_AUTOSTART, "Start automatically with Windows");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_QUIT, "Quit");

    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                   pt.x, pt.y, 0, hwnd, NULL);
    PostMessage(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

static void draw_owner_button(const DRAWITEMSTRUCT *dis) {
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    int is_primary = (dis->CtlID == IDC_BTN_CONNECT);
    int pressed = (dis->itemState & ODS_SELECTED) != 0;

    AgentStatus st;
    agent_core_get_status(&st);
    int running = (st.state == AGENT_STATE_CONNECTING || st.state == AGENT_STATE_CONNECTED);

    COLORREF bg = COL_BTN_SEC;
    if (is_primary) {
        if (running) bg = pressed ? RGB(170, 38, 48) : COL_ACCENT;
        else         bg = pressed ? RGB(24, 155, 74) : COL_GREEN;
    } else if (pressed) {
        bg = RGB(52, 58, 74);
    }

    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, is_primary ? bg : COL_BORDER);
    HGDIOBJ oldb = SelectObject(hdc, br);
    HGDIOBJ oldp = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 6, 6);
    SelectObject(hdc, oldb);
    SelectObject(hdc, oldp);
    DeleteObject(br);
    DeleteObject(pen);

    char txt[64] = {0};
    GetWindowTextA(dis->hwndItem, txt, sizeof(txt));
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, is_primary ? (running ? RGB(255, 255, 255) : RGB(10, 14, 18)) : COL_TEXT);
    HGDIOBJ oldf = SelectObject(hdc, is_primary ? g_f_bold : g_f_ui);
    DrawTextA(hdc, txt, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, oldf);
}

static void paint_window(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT cr;
    GetClientRect(hwnd, &cr);
    FillRect(hdc, &cr, g_br_bg);

    AgentStatus st;
    agent_core_get_status(&st);

    COLORREF dot_col = COL_MUTED;
    const char *badge = "DISCONNECTED";
    if (st.state == AGENT_STATE_CONNECTED)       { dot_col = COL_GREEN; badge = "CONNECTED"; }
    else if (st.state == AGENT_STATE_CONNECTING) { dot_col = COL_AMBER; badge = "CONNECTING"; }
    else if (st.state == AGENT_STATE_AUTH_ERROR) { dot_col = COL_RED;   badge = "TOKEN ERROR"; }
    else if (st.state == AGENT_STATE_CONN_ERROR) { dot_col = COL_RED;   badge = "OFFLINE"; }

    /* Top header strip */
    RECT hdr = {0, 0, cr.right, 56};
    FillRect(hdc, &hdr, g_br_card);
    HPEN bpen = CreatePen(PS_SOLID, 1, COL_BORDER);
    HGDIOBJ op = SelectObject(hdc, bpen);
    MoveToEx(hdc, 0, 56, NULL);
    LineTo(hdc, cr.right, 56);

    if (g_icon) DrawIconEx(hdc, 16, 14, g_icon, 28, 28, 0, NULL, DI_NORMAL);

    SetBkMode(hdc, TRANSPARENT);
    HGDIOBJ of = SelectObject(hdc, g_f_title);
    SetTextColor(hdc, COL_TEXT);
    RECT tr = {52, 10, 240, 32};
    DrawTextA(hdc, "ASHWIRE AGENT", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, g_f_ui);
    SetTextColor(hdc, COL_MUTED);
    RECT sr = {52, 31, 250, 48};
    DrawTextA(hdc, "Endpoint Telemetry Sensor", -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Status pill on top right */
    HBRUSH dbr = CreateSolidBrush(dot_col);
    HPEN dpen = CreatePen(PS_SOLID, 1, dot_col);
    HGDIOBJ ob = SelectObject(hdc, dbr);
    SelectObject(hdc, dpen);
    Ellipse(hdc, cr.right - 122, 23, cr.right - 112, 33);
    SelectObject(hdc, ob);
    DeleteObject(dbr);
    DeleteObject(dpen);

    SelectObject(hdc, g_f_bold);
    SetTextColor(hdc, dot_col);
    RECT br = {cr.right - 106, 18, cr.right - 12, 38};
    DrawTextA(hdc, badge, -1, &br, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Device identity card (Hostname + IP + MAC) */
    HBRUSH cbr = CreateSolidBrush(COL_CARD);
    SelectObject(hdc, cbr);
    SelectObject(hdc, bpen);
    RoundRect(hdc, 18, 70, cr.right - 18, 152, 8, 8);
    DeleteObject(cbr);

    SelectObject(hdc, g_f_bold);
    SetTextColor(hdc, COL_MUTED);
    RECT ldev = {30, 78, cr.right - 30, 94};
    DrawTextA(hdc, "THIS DEVICE", -1, &ldev, DT_LEFT | DT_SINGLELINE);

    SelectObject(hdc, g_f_mono);
    SetTextColor(hdc, COL_TEXT);
    char line1[128], line2[128];
    snprintf(line1, sizeof(line1), "Host : %s  (Windows)", st.hostname[0] ? st.hostname : "windows-host");
    snprintf(line2, sizeof(line2), "IP   : %s   MAC : %s",
             st.ip[0] ? st.ip : "127.0.0.1",
             st.mac[0] ? st.mac : "—");
    RECT r1 = {30, 100, cr.right - 26, 120};
    RECT r2 = {30, 122, cr.right - 26, 144};
    DrawTextA(hdc, line1, -1, &r1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    SetTextColor(hdc, COL_MUTED);
    DrawTextA(hdc, line2, -1, &r2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    /* Form labels */
    SelectObject(hdc, g_f_bold);
    SetTextColor(hdc, COL_MUTED);
    RECT lsrv = {18, 166, cr.right - 18, 184};
    DrawTextA(hdc, "ASHWIRE SERVER (IP:PORT)", -1, &lsrv, DT_LEFT | DT_SINGLELINE);

    RECT ltok = {18, 224, cr.right - 18, 242};
    DrawTextA(hdc, "SECRET TOKEN", -1, &ltok, DT_LEFT | DT_SINGLELINE);

    /* Status footer */
    MoveToEx(hdc, 18, 358, NULL);
    LineTo(hdc, cr.right - 18, 358);

    SelectObject(hdc, g_f_ui);
    SetTextColor(hdc, (st.state == AGENT_STATE_AUTH_ERROR || st.state == AGENT_STATE_CONN_ERROR)
                      ? COL_RED : COL_TEXT);
    RECT mrc = {18, 366, cr.right - 18, 384};
    DrawTextA(hdc, st.message[0] ? st.message : "Ready", -1, &mrc, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(hdc, g_f_mono);
    SetTextColor(hdc, COL_MUTED);
    char foot[128];
    if (st.state == AGENT_STATE_CONNECTED)
        snprintf(foot, sizeof(foot), "%d active conns  |  %d listeners  |  %llu events",
                 st.live_conns, st.listen_ports, (unsigned long long)st.events_sent);
    else
        snprintf(foot, sizeof(foot), "Closing this window keeps Ashwire Agent in the system tray.");
    RECT frc = {18, 386, cr.right - 18, 404};
    DrawTextA(hdc, foot, -1, &frc, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(hdc, op);
    SelectObject(hdc, of);
    DeleteObject(bpen);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK agent_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            g_ed_server = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", g_cfg.server,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                18, 186, WIN_W - 44, 26, hwnd, (HMENU)IDC_EDIT_SERVER, NULL, NULL);
            g_ed_token = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", g_cfg.token,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
                18, 244, WIN_W - 102, 26, hwnd, (HMENU)IDC_EDIT_TOKEN, NULL, NULL);
            g_btn_show = CreateWindowA("BUTTON", "Show",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                WIN_W - 78, 244, 52, 26, hwnd, (HMENU)IDC_BTN_SHOW_TOK, NULL, NULL);
            g_chk_auto = CreateWindowA("BUTTON", "Start automatically with Windows",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                18, 280, WIN_W - 44, 22, hwnd, (HMENU)IDC_CHK_AUTOSTART, NULL, NULL);
            g_btn_conn = CreateWindowA("BUTTON", "Connect",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                18, 312, 210, 34, hwnd, (HMENU)IDC_BTN_CONNECT, NULL, NULL);
            g_btn_hide = CreateWindowA("BUTTON", "Hide to Tray",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                238, 312, WIN_W - 264, 34, hwnd, (HMENU)IDC_BTN_HIDE, NULL, NULL);

            SendMessage(g_ed_server, WM_SETFONT, (WPARAM)g_f_mono, TRUE);
            SendMessage(g_ed_token,  WM_SETFONT, (WPARAM)g_f_mono, TRUE);
            SendMessage(g_chk_auto,  WM_SETFONT, (WPARAM)g_f_ui, TRUE);
            SendMessage(g_chk_auto,  BM_SETCHECK, g_autostart ? BST_CHECKED : BST_UNCHECKED, 0);
            SetTimer(hwnd, IDT_STATUS_TIMER, 500, NULL);
            return 0;
        }
        case WM_CTLCOLOREDIT: {
            HDC hdc = (HDC)wp;
            SetTextColor(hdc, COL_TEXT);
            SetBkColor(hdc, COL_INPUT);
            return (LRESULT)g_br_in;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = (HDC)wp;
            SetTextColor(hdc, COL_TEXT);
            SetBkColor(hdc, COL_BG);
            return (LRESULT)g_br_bg;
        }
        case WM_DRAWITEM:
            draw_owner_button((const DRAWITEMSTRUCT *)lp);
            return TRUE;
        case WM_PAINT:
            paint_window(hwnd);
            return 0;
        case WM_TIMER: {
            AgentStatus st;
            agent_core_get_status(&st);
            if (st.state != g_last_state) {
                if (st.state == AGENT_STATE_CONNECTED && IsWindowVisible(hwnd)) {
                    g_auto_hide_ticks = 3; /* minimize cleanly to tray ~1.5s after connecting */
                    tray_balloon(L"Ashwire Agent Connected",
                                 L"Streaming endpoint telemetry in the background.");
                }
                g_last_state = st.state;
                sync_controls_from_state();
            } else {
                tray_update_tooltip(&st);
                if (IsWindowVisible(hwnd)) InvalidateRect(hwnd, NULL, FALSE);
            }
            if (g_auto_hide_ticks > 0) {
                if (--g_auto_hide_ticks == 0 && st.state == AGENT_STATE_CONNECTED)
                    hide_to_tray();
            }
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == IDC_BTN_CONNECT || id == IDM_TRAY_TOGGLE) {
                do_connect_toggle();
            } else if (id == IDC_BTN_HIDE) {
                hide_to_tray();
            } else if (id == IDC_BTN_SHOW_TOK) {
                g_show_token = !g_show_token;
                SendMessageA(g_ed_token, EM_SETPASSWORDCHAR, g_show_token ? 0 : '*', 0);
                SetWindowTextA(g_btn_show, g_show_token ? "Hide" : "Show");
                InvalidateRect(g_ed_token, NULL, TRUE);
                InvalidateRect(g_btn_show, NULL, TRUE);
            } else if (id == IDC_CHK_AUTOSTART) {
                g_autostart = (SendMessageA(g_chk_auto, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
                agent_autostart_set(g_autostart);
            } else if (id == IDM_TRAY_AUTOSTART) {
                g_autostart = !g_autostart;
                agent_autostart_set(g_autostart);
                SendMessageA(g_chk_auto, BM_SETCHECK, g_autostart ? BST_CHECKED : BST_UNCHECKED, 0);
            } else if (id == IDM_TRAY_OPEN) {
                show_main_window();
            } else if (id == IDM_TRAY_QUIT) {
                agent_core_stop();
                DestroyWindow(hwnd);
            }
            return 0;
        }
        case WM_TRAY_ICON:
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                if (IsWindowVisible(hwnd)) hide_to_tray();
                else show_main_window();
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                show_tray_menu(hwnd);
            }
            return 0;
        case WM_SHOW_EXISTING:
            show_main_window();
            return 0;
        case WM_SIZE:
            if (wp == SIZE_MINIMIZED) { hide_to_tray(); return 0; }
            break;
        case WM_CLOSE:
            /* GlobalProtect behavior: X minimizes quietly to System Tray */
            hide_to_tray();
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, IDT_STATUS_TIMER);
            if (g_tray_added) {
                Shell_NotifyIconW(NIM_DELETE, &g_nid);
                g_tray_added = 0;
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int agent_ui_run(int start_minimized) {
    /* Single instance: bring existing tray window to front if already running */
    HANDLE hMutex = CreateMutexW(NULL, TRUE, L"Local\\AshwireEndpointAgentSingleton");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"AshwireAgentTrayWnd", NULL);
        if (existing) PostMessageW(existing, WM_SHOW_EXISTING, 0, 0);
        CloseHandle(hMutex);
        return 0;
    }

    agent_core_init();
    int has_saved = (agent_config_load(&g_cfg) == 0);
    g_autostart = agent_autostart_get();

    HINSTANCE hInst = GetModuleHandleW(NULL);
    g_icon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_ASHWIRE_AGENT));
    if (!g_icon) g_icon = LoadIconA(NULL, IDI_SHIELD);

    g_f_title = CreateFontA(17, 0, 0, 0, FW_BOLD,   0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Segoe UI");
    g_f_bold  = CreateFontA(13, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Segoe UI");
    g_f_ui    = CreateFontA(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Segoe UI");
    g_f_mono  = CreateFontA(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Consolas");
    g_br_bg   = CreateSolidBrush(COL_BG);
    g_br_card = CreateSolidBrush(COL_CARD);
    g_br_in   = CreateSolidBrush(COL_INPUT);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = agent_wnd_proc;
    wc.hInstance = hInst;
    wc.hIcon = g_icon;
    wc.hIconSm = g_icon;
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = g_br_bg;
    wc.lpszClassName = L"AshwireAgentTrayWnd";
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    g_hwnd = CreateWindowExW(0, L"AshwireAgentTrayWnd", L"Ashwire Agent", style,
                             CW_USEDEFAULT, CW_USEDEFAULT, WIN_W, WIN_H,
                             NULL, NULL, hInst, NULL);
    enable_dark_titlebar(g_hwnd);

    /* Add System Tray Icon */
    memset(&g_nid, 0, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAY_ICON;
    g_nid.hIcon = g_icon;
    wcsncpy(g_nid.szTip, L"Ashwire Agent", 127);
    if (Shell_NotifyIconW(NIM_ADD, &g_nid)) g_tray_added = 1;

    if (has_saved && g_cfg.auto_connect) {
        agent_core_start(&g_cfg);
        sync_controls_from_state();
    }

    if (start_minimized && has_saved) {
        hide_to_tray();
    } else {
        show_main_window();
    }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(g_hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    agent_core_cleanup();
    DeleteObject(g_f_title); DeleteObject(g_f_bold); DeleteObject(g_f_ui); DeleteObject(g_f_mono);
    DeleteObject(g_br_bg);   DeleteObject(g_br_card); DeleteObject(g_br_in);
    if (hMutex) CloseHandle(hMutex);
    return 0;
}
