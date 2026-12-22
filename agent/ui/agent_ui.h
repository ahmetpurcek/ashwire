/*
 * agent_ui.h — Native OS Tray / Menu Bar UI Entry Point
 *
 * Implemented natively per OS:
 *   Windows: agent/ui/agent_ui_win32.c  (Win32 Dark Window + System Tray)
 *   Linux:   agent/ui/agent_ui_linux.c  (D-Bus StatusNotifierItem Tray + X11 Dark Window)
 *   macOS:   agent/ui/agent_ui_macos.m  (Cocoa NSStatusItem Menu Bar + Dark NSPanel)
 */
#ifndef ASHWIRE_AGENT_UI_H
#define ASHWIRE_AGENT_UI_H

/* Launches the native tray/menu-bar application.
 * If start_minimized is non-zero and valid saved config exists, starts directly in the
 * tray/menu-bar and connects silently without showing the popup window.
 * Returns 0 on normal exit, or -1 if GUI is unavailable (e.g. headless Linux server). */
int agent_ui_run(int start_minimized);

#endif /* ASHWIRE_AGENT_UI_H */
