/*
 * agent_ui_macos.m — Native macOS Menu Bar App (NSStatusItem + Dark NSPanel)
 *
 * Lives quietly in the top-right macOS Menu Bar (LSUIElement=true, no Dock icon),
 * identical to GlobalProtect / Tailscale. No user login or accounts: enter Ashwire
 * Server IP:Port + Secret Token once, click Connect, and telemetry streams silently.
 */
#import <Cocoa/Cocoa.h>
#include "agent_core.h"
#include "agent_ui.h"

@interface AshwireAgentController : NSObject <NSApplicationDelegate, NSWindowDelegate>
@property (strong) NSStatusItem *statusItem;
@property (strong) NSPanel *panel;
@property (strong) NSTextField *statusBadge;
@property (strong) NSTextField *deviceInfo;
@property (strong) NSTextField *serverField;
@property (strong) NSSecureTextField *tokenField;
@property (strong) NSButton *autostartCheck;
@property (strong) NSButton *connectBtn;
@property (strong) NSTextField *footerLabel;
@property (strong) NSTimer *pollTimer;
@property (assign) BOOL startMinimized;
@property (assign) AgentConnState lastState;
@end

static AgentConfig g_mac_cfg;

@implementation AshwireAgentController

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    agent_core_init();
    agent_config_defaults(&g_mac_cfg);
    int hasSaved = (agent_config_load(&g_mac_cfg) == 0);

    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    if (self.statusItem.button) {
        self.statusItem.button.title = @"AW";
        self.statusItem.button.toolTip = @"Ashwire Endpoint Agent";
        self.statusItem.button.target = self;
        self.statusItem.button.action = @selector(togglePanel:);
    }

    [self buildPanel];

    if (hasSaved && g_mac_cfg.auto_connect) {
        agent_core_start(&g_mac_cfg);
    }
    [self refreshStatus];

    if (!(self.startMinimized && hasSaved)) {
        [self showPanel];
    }

    self.pollTimer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                      target:self
                                                    selector:@selector(refreshStatus)
                                                    userInfo:nil
                                                     repeats:YES];
}

- (void)buildPanel {
    NSRect frame = NSMakeRect(0, 0, 368, 396);
    self.panel = [[NSPanel alloc] initWithContentRect:frame
                                            styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                              backing:NSBackingStoreBuffered
                                                defer:NO];
    self.panel.title = @"Ashwire Agent";
    self.panel.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    self.panel.level = NSFloatingWindowLevel;
    self.panel.hidesOnDeactivate = YES;
    self.panel.delegate = self;

    NSView *cv = self.panel.contentView;
    cv.wantsLayer = YES;
    cv.layer.backgroundColor = [NSColor colorWithRed:0.063 green:0.071 blue:0.094 alpha:1.0].CGColor;

    NSTextField *hdr = [NSTextField labelWithString:@"ASHWIRE AGENT"];
    hdr.frame = NSMakeRect(18, 354, 180, 22);
    hdr.font = [NSFont boldSystemFontOfSize:14];
    hdr.textColor = [NSColor whiteColor];
    [cv addSubview:hdr];

    self.statusBadge = [NSTextField labelWithString:@"DISCONNECTED"];
    self.statusBadge.frame = NSMakeRect(205, 355, 145, 20);
    self.statusBadge.alignment = NSTextAlignmentRight;
    self.statusBadge.font = [NSFont boldSystemFontOfSize:11];
    self.statusBadge.textColor = [NSColor secondaryLabelColor];
    [cv addSubview:self.statusBadge];

    NSBox *devBox = [[NSBox alloc] initWithFrame:NSMakeRect(18, 268, 332, 74)];
    devBox.boxType = NSBoxCustom;
    devBox.cornerRadius = 6.0;
    devBox.borderColor = [NSColor colorWithWhite:0.22 alpha:1.0];
    devBox.fillColor = [NSColor colorWithRed:0.094 green:0.106 blue:0.137 alpha:1.0];
    self.deviceInfo = [NSTextField labelWithString:@""];
    self.deviceInfo.frame = NSMakeRect(10, 8, 310, 54);
    self.deviceInfo.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    self.deviceInfo.textColor = [NSColor colorWithWhite:0.86 alpha:1.0];
    self.deviceInfo.maximumNumberOfLines = 3;
    [devBox addSubview:self.deviceInfo];
    [cv addSubview:devBox];

    NSTextField *srvLbl = [NSTextField labelWithString:@"ASHWIRE SERVER (IP:PORT)"];
    srvLbl.frame = NSMakeRect(18, 240, 260, 16);
    srvLbl.font = [NSFont boldSystemFontOfSize:10];
    srvLbl.textColor = [NSColor secondaryLabelColor];
    [cv addSubview:srvLbl];

    self.serverField = [[NSTextField alloc] initWithFrame:NSMakeRect(18, 210, 332, 26)];
    self.serverField.placeholderString = @"192.168.1.10:9444";
    self.serverField.stringValue = [NSString stringWithUTF8String:g_mac_cfg.server];
    self.serverField.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    [cv addSubview:self.serverField];

    NSTextField *tokLbl = [NSTextField labelWithString:@"SECRET TOKEN"];
    tokLbl.frame = NSMakeRect(18, 182, 260, 16);
    tokLbl.font = [NSFont boldSystemFontOfSize:10];
    tokLbl.textColor = [NSColor secondaryLabelColor];
    [cv addSubview:tokLbl];

    self.tokenField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(18, 152, 332, 26)];
    self.tokenField.placeholderString = @"Paste Secret Token from Ashwire SENSORS";
    self.tokenField.stringValue = [NSString stringWithUTF8String:g_mac_cfg.token];
    [cv addSubview:self.tokenField];

    self.autostartCheck = [NSButton checkboxWithTitle:@"Start automatically at system startup"
                                               target:self
                                               action:@selector(onAutostartToggle:)];
    self.autostartCheck.frame = NSMakeRect(18, 118, 320, 22);
    self.autostartCheck.state = agent_autostart_get() ? NSControlStateValueOn : NSControlStateValueOff;
    [cv addSubview:self.autostartCheck];

    self.connectBtn = [NSButton buttonWithTitle:@"Connect" target:self action:@selector(onConnectToggle:)];
    self.connectBtn.frame = NSMakeRect(18, 72, 216, 34);
    self.connectBtn.bezelStyle = NSBezelStyleRounded;
    [cv addSubview:self.connectBtn];

    NSButton *quitBtn = [NSButton buttonWithTitle:@"Quit" target:self action:@selector(onQuit:)];
    quitBtn.frame = NSMakeRect(244, 72, 106, 34);
    quitBtn.bezelStyle = NSBezelStyleRounded;
    [cv addSubview:quitBtn];

    self.footerLabel = [NSTextField labelWithString:@"Ready"];
    self.footerLabel.frame = NSMakeRect(18, 18, 332, 40);
    self.footerLabel.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    self.footerLabel.textColor = [NSColor secondaryLabelColor];
    self.footerLabel.maximumNumberOfLines = 2;
    [cv addSubview:self.footerLabel];
}

- (void)showPanel {
    if (self.statusItem.button && self.statusItem.button.window) {
        NSRect btnRect = self.statusItem.button.window.frame;
        CGFloat w = self.panel.frame.size.width;
        CGFloat h = self.panel.frame.size.height;
        CGFloat x = NSMidX(btnRect) - w / 2.0;
        CGFloat y = NSMinY(btnRect) - h - 6.0;
        NSScreen *scr = self.statusItem.button.window.screen ?: [NSScreen mainScreen];
        if (scr) {
            NSRect vf = scr.visibleFrame;
            if (x + w > NSMaxX(vf) - 8.0) x = NSMaxX(vf) - w - 8.0;
            if (x < NSMinX(vf) + 8.0) x = NSMinX(vf) + 8.0;
            if (y < NSMinY(vf) + 8.0) y = NSMinY(vf) + 8.0;
        }
        [self.panel setFrameOrigin:NSMakePoint(x, y)];
    } else {
        [self.panel center];
    }
    [self.panel makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)togglePanel:(id)sender {
    (void)sender;
    if (self.panel.isVisible) [self.panel orderOut:nil];
    else [self showPanel];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    [sender orderOut:nil];
    return NO;
}

- (void)onAutostartToggle:(id)sender {
    (void)sender;
    agent_autostart_set(self.autostartCheck.state == NSControlStateValueOn ? 1 : 0);
}

- (void)onConnectToggle:(id)sender {
    (void)sender;
    if (agent_core_is_running()) {
        agent_core_stop();
        g_mac_cfg.auto_connect = 0;
        agent_config_save(&g_mac_cfg);
        [self refreshStatus];
        return;
    }
    const char *srv = [self.serverField.stringValue UTF8String];
    const char *tok = [self.tokenField.stringValue UTF8String];
    if (!srv || !srv[0] || !tok || !tok[0]) {
        self.footerLabel.stringValue = @"Enter Server address and Secret Token.";
        return;
    }
    snprintf(g_mac_cfg.server, sizeof(g_mac_cfg.server), "%.191s", srv);
    snprintf(g_mac_cfg.token, sizeof(g_mac_cfg.token), "%.127s", tok);
    g_mac_cfg.auto_connect = 1;
    agent_config_refresh_identity(&g_mac_cfg);
    agent_config_save(&g_mac_cfg);
    agent_core_start(&g_mac_cfg);
    [self refreshStatus];
}

- (void)onQuit:(id)sender {
    (void)sender;
    agent_core_cleanup();
    [NSApp terminate:nil];
}

- (void)refreshStatus {
    AgentStatus st;
    agent_core_get_status(&st);
    BOOL running = (st.state == AGENT_STATE_CONNECTING || st.state == AGENT_STATE_CONNECTED);

    self.serverField.enabled = !running;
    self.tokenField.enabled  = !running;
    self.connectBtn.title    = running ? @"Disconnect" : @"Connect";

    NSString *devTxt = [NSString stringWithFormat:@"THIS DEVICE (macOS)\nHost : %s\nIP   : %s  MAC: %s",
                        st.hostname[0] ? st.hostname : "macos-host",
                        st.ip[0] ? st.ip : "127.0.0.1",
                        st.mac[0] ? st.mac : "—"];
    self.deviceInfo.stringValue = devTxt;

    if (st.state == AGENT_STATE_CONNECTED) {
        self.statusBadge.stringValue = @"● CONNECTED";
        self.statusBadge.textColor = [NSColor systemGreenColor];
        if (self.statusItem.button) self.statusItem.button.title = @"● AW";
        self.footerLabel.stringValue = [NSString stringWithFormat:@"%s\n%d conns · %d listeners · %llu events",
                                        st.message, st.live_conns, st.listen_ports, (unsigned long long)st.events_sent];
        if (self.lastState != AGENT_STATE_CONNECTED && self.panel.isVisible) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                if (agent_core_is_running()) [self.panel orderOut:nil];
            });
        }
    } else if (st.state == AGENT_STATE_CONNECTING) {
        self.statusBadge.stringValue = @"● CONNECTING";
        self.statusBadge.textColor = [NSColor systemOrangeColor];
        if (self.statusItem.button) self.statusItem.button.title = @"○ AW";
        self.footerLabel.stringValue = [NSString stringWithUTF8String:st.message];
    } else if (st.state == AGENT_STATE_AUTH_ERROR) {
        self.statusBadge.stringValue = @"● TOKEN ERROR";
        self.statusBadge.textColor = [NSColor systemRedColor];
        if (self.statusItem.button) self.statusItem.button.title = @"! AW";
        self.footerLabel.stringValue = [NSString stringWithUTF8String:st.message];
    } else if (st.state == AGENT_STATE_CONN_ERROR) {
        self.statusBadge.stringValue = @"● RETRYING";
        self.statusBadge.textColor = [NSColor systemOrangeColor];
        if (self.statusItem.button) self.statusItem.button.title = @"! AW";
        self.footerLabel.stringValue = [NSString stringWithUTF8String:st.message[0] ? st.message : "Connection failed"];
    } else {
        self.statusBadge.stringValue = @"DISCONNECTED";
        self.statusBadge.textColor = [NSColor secondaryLabelColor];
        if (self.statusItem.button) self.statusItem.button.title = @"AW";
        self.footerLabel.stringValue = [NSString stringWithUTF8String:st.message[0] ? st.message : "Ready"];
    }
    self.lastState = st.state;
}

@end

int agent_ui_run(int start_minimized) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        AshwireAgentController *ctrl = [[AshwireAgentController alloc] init];
        ctrl.startMinimized = start_minimized ? YES : NO;
        app.delegate = ctrl;
        [app run];
    }
    return 0;
}
