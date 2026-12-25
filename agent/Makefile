# Standalone Makefile for Ashwire Endpoint Agent (zero dependency on root project or CMake)
VERSION ?= 2.0.0
OUT_DIR ?= build
CC      ?= gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS := -Wl,-z,relro,-z,now
INC     := -Icore -Iui
COMMON  := main.c core/agent_core.c

MINGW_CC      ?= x86_64-w64-mingw32-gcc
MINGW_WINDRES ?= x86_64-w64-mingw32-windres
MAKENSIS      ?= makensis

.PHONY: all linux headless windows windows-installer macos clean

all: linux

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# Linux Desktop Agent (System Tray + X11 popup + CLI)
linux: $(OUT_DIR)
	@DBUS_CFLAGS=$$(pkg-config --cflags dbus-1 2>/dev/null || true); \
	DBUS_LIBS=$$(pkg-config --libs dbus-1 2>/dev/null || true); \
	X11_CFLAGS=$$(pkg-config --cflags x11 2>/dev/null || true); \
	X11_LIBS=$$(pkg-config --libs x11 2>/dev/null || echo "-lX11"); \
	DBUS_DEF=""; [ -n "$$DBUS_LIBS" ] && DBUS_DEF="-DHAVE_DBUS"; \
	$(CC) $(CFLAGS) $$DBUS_DEF $(INC) $$X11_CFLAGS $$DBUS_CFLAGS \
		$(COMMON) platform/agent_linux.c ui/agent_ui_linux.c \
		-o $(OUT_DIR)/ashwire-agent \
		$(LDFLAGS) $$X11_LIBS $$DBUS_LIBS -lssl -lcrypto -lpthread

# Linux Headless Server Agent (zero X11, zero D-Bus — POSIX + OpenSSL only)
headless: $(OUT_DIR)
	$(CC) $(CFLAGS) $(INC) \
		$(COMMON) platform/agent_linux.c ui/agent_ui_headless.c \
		-o $(OUT_DIR)/ashwire-agent-headless \
		$(LDFLAGS) -lssl -lcrypto -lpthread

# Windows x64 Portable System Tray .exe (zero external DLLs)
windows: $(OUT_DIR)
	$(MINGW_WINDRES) -I ui ui/ashwire_agent.rc -O coff -o $(OUT_DIR)/ashwire_agent_res.o
	$(MINGW_CC) -std=c11 -O2 -mwindows -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter -static-libgcc \
		$(INC) $(COMMON) platform/agent_windows.c ui/agent_ui_win32.c $(OUT_DIR)/ashwire_agent_res.o \
		-o $(OUT_DIR)/ashwire-agent.exe \
		-lws2_32 -liphlpapi -lsecur32 -lcrypt32 -lbcrypt -ladvapi32 -lshell32 -lgdi32 -luser32

# Windows x64 1-Click NSIS Setup.exe
windows-installer: windows
	LC_ALL=C $(MAKENSIS) -V2 \
		-DOUTFILE="$(abspath $(OUT_DIR))/AshwireAgentSetup-$(VERSION)-win64.exe" \
		-DAGENT_EXE="$(abspath $(OUT_DIR))/ashwire-agent.exe" \
		-DAGENT_ICO="$(CURDIR)/ui/ashwire_agent.ico" \
		packaging/windows/ashwire-agent.nsi

# macOS native Cocoa Menu Bar binary
macos: $(OUT_DIR)
	OPENSSL_PREFIX=$$(brew --prefix openssl@3); \
	clang -O2 -Wall -Wextra -Wno-unused-parameter -fobjc-arc $(INC) -I"$$OPENSSL_PREFIX/include" \
		$(COMMON) platform/agent_macos.c ui/agent_ui_macos.m \
		"$$OPENSSL_PREFIX/lib/libssl.a" "$$OPENSSL_PREFIX/lib/libcrypto.a" \
		-framework Cocoa -lpthread \
		-o $(OUT_DIR)/ashwire-agent-macos

clean:
	rm -rf $(OUT_DIR)
