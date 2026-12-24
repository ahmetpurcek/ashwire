/*
 * web_assets_default.c — Lightweight fallback stub when web/dist is not yet embedded
 */
#include "web_assets.h"
#include <string.h>

static const unsigned char g_stub_html[] =
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Ashwire Engine v2</title></head>"
    "<body style=\"background:#0A0A0C;color:#ECE8E2;font-family:monospace;padding:32px\">"
    "<h1>Ashwire Engine v2 API Ready</h1>"
    "<p>Core HTTPS/WebSocket control plane is running. Build and embed <code>web/dist</code> to serve the UI.</p>"
    "<p>Health check: <a style=\"color:#FAB024\" href=\"/api/system/status\">/api/system/status</a></p>"
    "</body></html>";

static const WebEmbeddedAsset g_stub_assets[] = {
    { "/index.html", "text/html; charset=utf-8", g_stub_html, sizeof(g_stub_html) - 1, 0 }
};

const WebEmbeddedAsset *web_assets_find(const char *path) {
    if (!path || !path[0] || strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)
        return &g_stub_assets[0];
    return NULL;
}

int web_assets_has_bundle(void) {
    return 0;
}
