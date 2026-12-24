/*
 * web_assets.h — Embedded Gzipped Static Frontend Asset Lookup
 */
#ifndef ASHWIRE_WEB_ASSETS_H
#define ASHWIRE_WEB_ASSETS_H

#include <stddef.h>

typedef struct {
    const char          *path;         /* e.g. "/index.html", "/assets/app.js" */
    const char          *content_type;
    const unsigned char *data;
    size_t               size;
    int                  is_gzip;      /* 1 = Content-Encoding: gzip */
} WebEmbeddedAsset;

const WebEmbeddedAsset *web_assets_find(const char *path);
int                     web_assets_has_bundle(void);

#endif /* ASHWIRE_WEB_ASSETS_H */
