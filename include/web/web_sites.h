/*
 * web_sites.h — several sites, each with its own Ashwire, on one page.
 *
 * Every site detects and answers on its own; address ranges may repeat between
 * sites. A site reports a summary to the central Ashwire every 30 seconds. Only
 * the site opens a connection, so it can sit behind a router, and the centre
 * cannot command it.
 */
#ifndef ASHWIRE_WEB_SITES_H
#define ASHWIRE_WEB_SITES_H

struct mg_connection;

#define SITES_MAX        64
#define SITE_REPORT_SEC  30
#define SITE_SILENT_SEC  180

void web_sites_start(void);
void web_sites_stop(void);
/* Sites that are silent or have open critical or high alerts */
int  web_sites_attention(void);

#endif
