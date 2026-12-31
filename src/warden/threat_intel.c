/*
 * threat_intel.c — Live Threat Intelligence Feed Sync & O(1) In-Memory Matcher
 */
#include "device_addr.h"
#include "threat_intel.h"
#include "app_config.h"
#include "platform.h"

#include <stdatomic.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

/* Open-addressing power-of-2 hash table capacities (heap-allocated) */
#define TI_IP_CAP      131072u
#define TI_DOM_CAP     131072u
#define TI_JA3_CAP      16384u
#define TI_JA3S_CAP      8192u
#define TI_CIDR_MAX      8192
#define TI_NET6_MAX      4096
#define TI_MAX_DOWNLOAD (64u * 1024u * 1024u)   /* the ET rule file alone is 18 MB */
#define TI_FLOOR_SEC     3600                    /* Spamhaus: never more often than once an hour */
#define TI_KEEP_SEC      (30 * 86400)            /* addresses change hands: older entries accuse the wrong one */

typedef struct {
    uint32_t ip_be;      /* 0 = empty */
    uint8_t  source;     /* TiFeedKind or 255=builtin */
    char     label[47];
} TiIpEntry;

typedef struct {
    uint32_t net_be;
    uint32_t mask_be;
    uint8_t  bits;
    uint8_t  source;
    char     label[38];
} TiCidrEntry;

typedef struct {
    DevAddrNet net;
    uint8_t    source;
    char       label[47];
} TiNet6Entry;

typedef struct {
    uint64_t hash;       /* 0 = empty */
    uint8_t  source;
    char     domain[119];
    char     label[40];
} TiDomEntry;

typedef struct {
    char     md5[33];    /* "" = empty */
    uint8_t  source;
    char     label[46];
} TiJa3Entry;

typedef struct {
    TiIpEntry   *ips;
    TiDomEntry  *doms;
    TiJa3Entry  *ja3s;
    TiJa3Entry  *ja3s_srv;
    TiCidrEntry *cidrs;
    TiNet6Entry *nets6;
    int          net6_count;
    int          ip_count;
    int          dom_count;
    int          ja3_count;
    int          ja3s_count;
    int          cidr_count;
} TiStore;

static TiStore          g_ti;
static platform_mutex_t g_ti_lock;
static int              g_ti_lock_init = 0;
static atomic_int       g_ti_inited = 0;   /* read on the packet path without the lock */
static int              g_ti_syncing = 0;
static int              g_ti_feeds_ok = 0;
static int              g_ti_feeds_fail = 0;
static int              g_ti_et_dl = 0;
static atomic_int       g_ti_stop = 0;          /* engine is shutting down: a running sync must not publish */
static int              g_ti_in_cb = 0;
static platform_thread_t g_ti_thr;
static int              g_ti_thr_live = 0;
static ThreatIntelFeed  g_ti_feeds[TI_FEED_COUNT];
static char             g_ti_status[160] = "Built-in baseline loaded";
static ti_rules_updated_cb_t g_ti_rules_cb = NULL;

static const char *k_feed_names[TI_FEED_COUNT] = {
    "Abuse.ch SSLBL JA3",
    "Abuse.ch SSLBL IP",
    "Abuse.ch Feodo",
    "Abuse.ch ThreatFox",
    "Abuse.ch URLhaus",
    "Spamhaus DROP",
    "Tor Exit Node",
    "ET Open Rules",
    "Spamhaus DROP IPv6"
};

static const char *k_feed_files[TI_FEED_COUNT] = {
    "sslbl_ja3.csv",
    "sslbl_ip.txt",
    "feodo_ip.txt",
    "threatfox.csv",
    "urlhaus.csv",
    "spamhaus_drop.txt",
    "tor_exits.txt",
    "emerging-malware.rules",
    "spamhaus_dropv6.txt"
};

static const char *k_feed_env[TI_FEED_COUNT] = {
    "ASHWIRE_TI_SSLBL_JA3_URL",
    "ASHWIRE_TI_SSLBL_IP_URL",
    "ASHWIRE_TI_FEODO_URL",
    "ASHWIRE_TI_THREATFOX_URL",
    "ASHWIRE_TI_URLHAUS_URL",
    "ASHWIRE_TI_SPAMHAUS_URL",
    "ASHWIRE_TI_TOR_URL",
    "ASHWIRE_TI_ET_RULES_URL",
    "ASHWIRE_TI_SPAMHAUS6_URL"
};

static const char *k_feed_urls[TI_FEED_COUNT] = {
    "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
    "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    /* abuse.ch exports need the free Auth-Key in the address since 2026-10-21: see ti_feed_url */
    NULL,
    NULL,
    "https://www.spamhaus.org/drop/drop.txt",
    "https://check.torproject.org/torbulkexitlist",
    "https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules",
    "https://www.spamhaus.org/drop/dropv6.txt"
};

/* Curated baseline of well-known C2 / malware JA3 & JA3S fingerprints */
static const struct { const char *hash; const char *label; } k_builtin_ja3[] = {
    { "72a589da586844d7f0818ce684948eea", "Cobalt Strike" },
    { "a0e9f5d64349fb13191bc781f81f42e1", "Metasploit / Meterpreter" },
    { "6734f37431670b3ab4292b8f60f29984", "TrickBot" },
    { "4d7a28d6f2263ed61de88ca66eb011e3", "AsyncRAT" },
    { "51c64c77e60f3980eea90869b68c58a8", "Cobalt Strike (WinINet)" },
    { "e7d705a3286e19ea42f587b344ee6865", "Tor Browser / Tor Client" },
    { "652358a663590cfc624787f06b82d9ae", "Emotet" },
    { "e35df3e00ca4ef31d42b34bebaa2f86e", "QakBot / QBot" },
    { "b386946a5a44d1ddcc843bc75336dfce", "Dridex" },
    { "473cd7cb9faa642487833865d516e578", "Gozi / ISFB" },
    { "19e29534fd49dd27d09234e639c4057e", "IcedID / BokBot" },
    { "3b5074b1b5d032e5620f69f9f700ff0e", "BazarLoader" },
    { "c12f54a3f91dc7bafd92cb59fe009a35", "Sliver C2" },
    { "9e10692f1b7f78228b2d4e424db3a98c", "Havoc / Go C2" },
    { "8f52d1ce303fb4a6515836aec3cc16b1", "RedLine Stealer" },
    { "f5253871092a32200a587c24c283295b", "Remcos RAT" },
    { "d53b0186f092c1794c48148d7a474518", "AgentTesla" },
    { "28a2c9bd18a11de089ef85a160da29e4", "Mythic C2" },
};

/* Distinctive C2-only JA3S fingerprints (excludes universal TLS 1.3 / standard
 * OpenSSL/Nginx TLS 1.2 ServerHello hashes such as 771,4865,43-51 / 51-43 /
 * 771,4866,43-51 / 771,49200,65281-11-35 which collide with Google/MS/CDN). */
static const struct { const char *hash; const char *label; } k_builtin_ja3s[] = {
    { "ae4edc6faf64d08308082ad26be60767", "Cobalt Strike TeamServer" },
    { "b742b407517bac9536a77a7b0fee28e9", "Cobalt Strike (Java TLS)" },
    { "fd4bc6cea4877646ccd62f0792ec0b62", "Metasploit Handler" },
    { "475c9302dc42b24e1db13b5ff7509d49", "TrickBot C2 Server" },
};

static const char *ti_source_name(uint8_t s) {
    if (s < TI_FEED_COUNT) return k_feed_names[s];
    return "Ashwire Built-in TI";
}

static void ti_lock_ensure(void) {
    if (!g_ti_lock_init) {
        platform_mutex_init(&g_ti_lock);
        g_ti_lock_init = 1;
    }
}

static uint64_t ti_fnv1a(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(unsigned char)tolower(*p);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static uint32_t ti_hash_u32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static void ti_store_init(TiStore *st) {
    memset(st, 0, sizeof(*st));
    st->ips      = (TiIpEntry *)calloc(TI_IP_CAP, sizeof(TiIpEntry));
    st->doms     = (TiDomEntry *)calloc(TI_DOM_CAP, sizeof(TiDomEntry));
    st->ja3s     = (TiJa3Entry *)calloc(TI_JA3_CAP, sizeof(TiJa3Entry));
    st->ja3s_srv = (TiJa3Entry *)calloc(TI_JA3S_CAP, sizeof(TiJa3Entry));
    st->cidrs    = (TiCidrEntry *)calloc(TI_CIDR_MAX, sizeof(TiCidrEntry));
    st->nets6    = (TiNet6Entry *)calloc(TI_NET6_MAX, sizeof(TiNet6Entry));
}

static void ti_store_free(TiStore *st) {
    free(st->ips);
    free(st->doms);
    free(st->ja3s);
    free(st->ja3s_srv);
    free(st->cidrs);
    free(st->nets6);
    memset(st, 0, sizeof(*st));
}

static int ti_is_hex32(const char *s) {
    if (!s) return 0;
    for (int i = 0; i < 32; i++)
        if (!isxdigit((unsigned char)s[i])) return 0;
    return s[32] == '\0';
}

static void ti_store_add_ip(TiStore *st, uint32_t ip_be, uint8_t src, const char *label) {
    if (!st->ips || !ip_be) return;
    if ((unsigned)st->ip_count >= (TI_IP_CAP * 7u) / 10u) return;
    uint32_t idx = ti_hash_u32(ip_be) & (TI_IP_CAP - 1u);
    for (uint32_t probe = 0; probe < 128; probe++) {
        TiIpEntry *e = &st->ips[idx];
        if (e->ip_be == 0) {
            e->ip_be = ip_be;
            e->source = src;
            snprintf(e->label, sizeof(e->label), "%s", (label && label[0]) ? label : ti_source_name(src));
            st->ip_count++;
            return;
        }
        if (e->ip_be == ip_be) return;
        idx = (idx + 1u) & (TI_IP_CAP - 1u);
    }
}

static int ti_store_add_net6(TiStore *st, const char *text, uint8_t src, const char *label) {
    TiNet6Entry e = {.source = src};
    if (!st->nets6 || st->net6_count >= TI_NET6_MAX || !devaddr_net_parse(text, &e.net)) return 0;
    for (int i = 0; i < st->net6_count; i++)
        if (st->nets6[i].net.bits == e.net.bits && memcmp(st->nets6[i].net.net, e.net.net, 16) == 0) return 0;
    snprintf(e.label, sizeof(e.label), "%s", (label && label[0]) ? label : ti_source_name(src));
    st->nets6[st->net6_count++] = e;
    return 1;
}

static void ti_store_add_cidr(TiStore *st, uint32_t net_be, uint32_t mask_be,
                              int bits, uint8_t src, const char *label) {
    if (!st->cidrs || st->cidr_count >= TI_CIDR_MAX) return;
    if (bits < 1 || bits > 32) return;
    net_be &= mask_be;
    for (int i = 0; i < st->cidr_count; i++) {
        if (st->cidrs[i].net_be == net_be && st->cidrs[i].bits == (uint8_t)bits)
            return;
    }
    TiCidrEntry *e = &st->cidrs[st->cidr_count++];
    e->net_be = net_be;
    e->mask_be = mask_be;
    e->bits = (uint8_t)bits;
    e->source = src;
    snprintf(e->label, sizeof(e->label), "%s", (label && label[0]) ? label : ti_source_name(src));
}

static void ti_store_add_domain(TiStore *st, const char *dom, uint8_t src, const char *label) {
    if (!st->doms || !dom || !dom[0]) return;
    if ((unsigned)st->dom_count >= (TI_DOM_CAP * 7u) / 10u) return;
    char norm[119];
    size_t n = 0;
    while (*dom == ' ' || *dom == '\t' || *dom == '.') dom++;
    while (*dom && n + 1 < sizeof(norm)) {
        unsigned char c = (unsigned char)*dom++;
        if (c == '/' || c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n') break;
        norm[n++] = (char)tolower(c);
    }
    while (n > 0 && norm[n - 1] == '.') n--;
    norm[n] = '\0';
    if (n < 4 || !strchr(norm, '.')) return;
    if (strcmp(norm, "localhost") == 0 || strcmp(norm, "localhost.localdomain") == 0) return;

    uint64_t h = ti_fnv1a(norm);
    uint32_t idx = (uint32_t)(h & (TI_DOM_CAP - 1u));
    for (uint32_t probe = 0; probe < 128; probe++) {
        TiDomEntry *e = &st->doms[idx];
        if (e->hash == 0) {
            e->hash = h;
            e->source = src;
            snprintf(e->domain, sizeof(e->domain), "%s", norm);
            snprintf(e->label, sizeof(e->label), "%s", (label && label[0]) ? label : ti_source_name(src));
            st->dom_count++;
            return;
        }
        if (e->hash == h && strcmp(e->domain, norm) == 0) return;
        idx = (idx + 1u) & (TI_DOM_CAP - 1u);
    }
}

static void ti_store_add_ja3_tbl(TiJa3Entry *tbl, uint32_t cap, int *cnt,
                                 const char *hash, uint8_t src, const char *label) {
    if (!tbl || !hash) return;
    char low[33];
    size_t i = 0;
    for (; hash[i] && i < 32; i++) low[i] = (char)tolower((unsigned char)hash[i]);
    low[i] = '\0';
    if (!ti_is_hex32(low)) return;
    if ((unsigned)(*cnt) >= (cap * 7u) / 10u) return;

    uint32_t idx = (uint32_t)(ti_fnv1a(low) & (cap - 1u));
    for (uint32_t probe = 0; probe < 128; probe++) {
        TiJa3Entry *e = &tbl[idx];
        if (e->md5[0] == '\0') {
            memcpy(e->md5, low, 33);
            e->source = src;
            snprintf(e->label, sizeof(e->label), "%s", (label && label[0]) ? label : ti_source_name(src));
            (*cnt)++;
            return;
        }
        if (strcmp(e->md5, low) == 0) return;
        idx = (idx + 1u) & (cap - 1u);
    }
}

static void ti_seed_builtins(TiStore *st) {
    for (size_t i = 0; i < sizeof(k_builtin_ja3) / sizeof(k_builtin_ja3[0]); i++) {
        ti_store_add_ja3_tbl(st->ja3s, TI_JA3_CAP, &st->ja3_count,
                             k_builtin_ja3[i].hash, 255, k_builtin_ja3[i].label);
    }
    for (size_t i = 0; i < sizeof(k_builtin_ja3s) / sizeof(k_builtin_ja3s[0]); i++) {
        ti_store_add_ja3_tbl(st->ja3s_srv, TI_JA3S_CAP, &st->ja3s_count,
                             k_builtin_ja3s[i].hash, 255, k_builtin_ja3s[i].label);
    }
}

/* Strip quotes/spaces from CSV field */
static char *ti_clean_csv_field(char *s) {
    if (!s) return "";
    while (*s == ' ' || *s == '\t' || *s == '"') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '"' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

static int ti_csv_split(char *cur, char **cols, int max) {
    int nc = 0;
    while (nc < max && cur && *cur) {
        cols[nc++] = cur;
        int inq = 0;
        while (*cur) {
            if (*cur == '"') inq = !inq;
            else if (*cur == ',' && !inq) { *cur++ = '\0'; break; }
            cur++;
        }
    }
    for (int i = 0; i < nc; i++) cols[i] = ti_clean_csv_field(cols[i]);
    return nc;
}

/* A malicious file on one of these says nothing about everybody else who
 * visits the site, so the site itself must never become an indicator. */
static int ti_shared_host(const char *h) {
    static const char *const k[] = {
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org", "codeberg.org",
        "google.com", "googleapis.com", "googleusercontent.com", "goo.gl", "blogspot.com", "firebasestorage.app", "web.app",
        "firebaseapp.com", "microsoft.com", "windows.net", "azurewebsites.net", "azureedge.net", "sharepoint.com", "live.com",
        "office.com", "1drv.ms", "amazonaws.com", "cloudfront.net", "dropbox.com", "dropboxusercontent.com", "discord.com",
        "discordapp.com", "discordapp.net", "telegram.org", "telegram.me", "t.me", "steamcommunity.com", "pastebin.com",
        "paste.ee", "rentry.co", "mediafire.com", "mega.nz", "mega.co.nz", "box.com", "icloud.com", "apple.com", "yandex.ru",
        "yandex.net", "yandex.com", "vk.com", "facebook.com", "fbcdn.net", "instagram.com", "youtube.com", "twitter.com", "x.com",
        "linkedin.com", "reddit.com", "medium.com", "wordpress.com", "weebly.com", "wixsite.com", "notion.site", "netlify.app",
        "vercel.app", "herokuapp.com", "pages.dev", "workers.dev", "r2.dev", "cloudflare.com", "trycloudflare.com", "archive.org",
        "sourceforge.net", "jsdelivr.net", "unpkg.com", "npmjs.org", "npmjs.com", "pypi.org", "docker.com", "docker.io",
        "huggingface.co", "supabase.co", "backblazeb2.com", "digitaloceanspaces.com", "wetransfer.com", "catbox.moe", "bit.ly",
        "tinyurl.com", "transfer.sh", "file.io", "gofile.io", "adobe.com", "zoom.us", "slack.com", "atlassian.net", "ngrok.io",
        "ngrok-free.app", "wikipedia.org", "myqcloud.com", "aliyuncs.com"
    };
    size_t hl = strlen(h);
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        size_t kl = strlen(k[i]);
        if (hl >= kl && strcasecmp(h + hl - kl, k[i]) == 0 && (hl == kl || h[hl - kl - 1] == '.')) return 1;
    }
    return 0;
}

/* Address or name of a listed URL. A name that hosts other people's files is skipped. */
static int ti_store_add_url(TiStore *st, char *url, uint8_t src, const char *label) {
    char *h = strstr(url, "://");
    h = h ? h + 3 : url;
    h[strcspn(h, "/?#")] = '\0';
    char *at = strrchr(h, '@');
    if (at) h = at + 1;
    if (*h == '[') {
        h[strcspn(h, "]")] = '\0';
        return ti_store_add_net6(st, h + 1, src, label);
    }
    h[strcspn(h, ":")] = '\0';
    struct in_addr a;
    int before = st->ip_count + st->dom_count;
    if (inet_pton(AF_INET, h, &a) == 1) ti_store_add_ip(st, a.s_addr, src, label);
    else if (!ti_shared_host(h)) ti_store_add_domain(st, h, src, label);
    return st->ip_count + st->dom_count > before;
}

static int ti_parse_into_store(TiStore *st, TiFeedKind kind, const char *buf, size_t len) {
    if (!st || !buf || len == 0) return 0;
    int added = 0;
    const char *p = buf;
    const char *end = buf + len;

    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (llen > 1023) llen = 1023;
        char line[1024];
        memcpy(line, p, llen);
        line[llen] = '\0';
        p = nl ? (nl + 1) : end;

        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#' || *s == ';') continue;

        if (kind == TI_FEED_SSLBL_JA3) {
            /* Format: ja3_md5,first_seen,last_seen,listing_reason  (or ja3s,...) */
            char *c1 = strchr(s, ',');
            if (!c1) continue;
            *c1 = '\0';
            char *hash = ti_clean_csv_field(s);
            if (!ti_is_hex32(hash)) continue;
            /* Last column is listing reason */
            char *last_c = strrchr(c1 + 1, ',');
            char *reason = last_c ? ti_clean_csv_field(last_c + 1) : "SSLBL Malicious TLS";
            if (strstr(reason, "JA3S") || strstr(reason, "ja3s")) {
                int before = st->ja3s_count;
                ti_store_add_ja3_tbl(st->ja3s_srv, TI_JA3S_CAP, &st->ja3s_count, hash, (uint8_t)kind, reason);
                if (st->ja3s_count > before) added++;
            } else {
                int before = st->ja3_count;
                ti_store_add_ja3_tbl(st->ja3s, TI_JA3_CAP, &st->ja3_count, hash, (uint8_t)kind, reason);
                if (st->ja3_count > before) added++;
            }
        } else if (kind == TI_FEED_SSLBL_IP || kind == TI_FEED_FEODO || kind == TI_FEED_TOR_EXIT) {
            char *sp = s;
            while (*sp && !isspace((unsigned char)*sp) && *sp != ',' && *sp != '#') sp++;
            *sp = '\0';
            struct in_addr a;
            if (inet_pton(AF_INET, s, &a) == 1) {
                int before = st->ip_count;
                ti_store_add_ip(st, a.s_addr, (uint8_t)kind, k_feed_names[kind]);
                if (st->ip_count > before) added++;
            } else {
                added += ti_store_add_net6(st, s, (uint8_t)kind, k_feed_names[kind]);
            }
        } else if (kind == TI_FEED_SPAMHAUS || kind == TI_FEED_SPAMHAUS6) {
            /* Format: 1.2.3.0/24 ; SBL123456 */
            char *semi = strchr(s, ';');
            char *label = "Spamhaus DROP";
            if (semi) { *semi = '\0'; label = ti_clean_csv_field(semi + 1); }
            char *tok = ti_clean_csv_field(s);
            char *slash = strchr(tok, '/');
            if (!slash) continue;
            if (strchr(tok, ':')) {
                added += ti_store_add_net6(st, tok, (uint8_t)kind, label);
                continue;
            }
            *slash = '\0';
            int bits = atoi(slash + 1);
            struct in_addr a;
            if (bits >= 1 && bits <= 32 && inet_pton(AF_INET, tok, &a) == 1) {
                uint32_t mask_be = htonl(bits == 32 ? 0xFFFFFFFFu : (~0u << (32 - bits)));
                int before = st->cidr_count;
                ti_store_add_cidr(st, a.s_addr, mask_be, bits, (uint8_t)kind, label);
                if (st->cidr_count > before) added++;
            }
        } else if (kind == TI_FEED_URLHAUS) {
            if (*s == '"') {
                /* CSV: id,dateadded,url,url_status,last_online,threat,... Taken-down ones are no threat any more. */
                char *cols[6];
                if (ti_csv_split(s, cols, 6) >= 4 && strcmp(cols[3], "online") == 0)
                    added += ti_store_add_url(st, cols[2], (uint8_t)kind, "URLhaus Malware Host");
                continue;
            }
            /* Hostfile format: 127.0.0.1 evil.example.com  OR plain domain */
            char *tok1 = s;
            while (*s && !isspace((unsigned char)*s)) s++;
            if (*s) {
                *s++ = '\0';
                while (*s && isspace((unsigned char)*s)) s++;
            }
            const char *dom = (*s && (strcmp(tok1, "127.0.0.1") == 0 || strcmp(tok1, "0.0.0.0") == 0))
                                  ? s : tok1;
            int before = st->dom_count;
            ti_store_add_domain(st, dom, (uint8_t)kind, "URLhaus Malware Host");
            if (st->dom_count > before) added++;
        } else if (kind == TI_FEED_THREATFOX) {
            /* CSV: first_seen,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_alias,malware_printable,... */
            char *cols[10];
            int nc = ti_csv_split(s, cols, 10);
            if (nc < 4) continue;
            if (nc >= 10 && isdigit((unsigned char)cols[9][0]) && atoi(cols[9]) < 50) continue;   /* the list itself is unsure */
            char *val = cols[2];
            char *typ = cols[3];
            char *mal = (nc >= 8) ? cols[7] : ((nc >= 6) ? cols[5] : "ThreatFox IOC");
            if (strstr(typ, "ip:port") || strcmp(typ, "ip") == 0) {
                if (*val == '[') {
                    val[strcspn(val, "]")] = '\0';
                    added += ti_store_add_net6(st, val + 1, (uint8_t)kind, mal);
                    continue;
                }
                char *col = strchr(val, ':');
                if (col) *col = '\0';
                struct in_addr a;
                if (inet_pton(AF_INET, val, &a) == 1) {
                    int before = st->ip_count;
                    ti_store_add_ip(st, a.s_addr, (uint8_t)kind, mal);
                    if (st->ip_count > before) added++;
                }
            } else if (strcmp(typ, "url") == 0) {
                added += ti_store_add_url(st, val, (uint8_t)kind, mal);
            } else if (strcmp(typ, "domain") == 0 && !ti_shared_host(val)) {
                int before = st->dom_count;
                ti_store_add_domain(st, val, (uint8_t)kind, mal);
                if (st->dom_count > before) added++;
            }
        }
    }
    return added;
}

static void ti_mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void ti_cache_dir(char *out, size_t outsz) {
    const char *env = getenv("ASHWIRE_TI_DIR");
    if (env && env[0]) {
        snprintf(out, outsz, "%s", env);
        return;
    }
    if (ash_data_path("ti", out, outsz) != 0)
        snprintf(out, outsz, "/tmp/ashwire/ti");
}

static void ti_rules_dir(char *out, size_t outsz) {
    const char *env = getenv("ASHWIRE_RULES_DIR");
    if (env && env[0]) {
        snprintf(out, outsz, "%s", env);
        return;
    }
    if (ash_config_path("rules", out, outsz) != 0)
        snprintf(out, outsz, "/tmp/ashwire/rules");
}

/* Minimal HTTP/HTTPS GET with redirect support (up to 4 redirects).
 * *http_status is the last answer's code, 0 when there was no usable answer. */
static int ti_http_get(const char *url, char **out_buf, size_t *out_len, int *http_status) {
    *http_status = 0;
    if (!url || !url[0] || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0;

    char cur[512];
    snprintf(cur, sizeof(cur), "%s", url);

    for (int redir = 0; redir < 4; redir++) {
        int is_https = 0;
        const char *rest = NULL;
        if (strncmp(cur, "https://", 8) == 0) {
            is_https = 1;
            rest = cur + 8;
        } else if (strncmp(cur, "http://", 7) == 0) {
            is_https = 0;
            rest = cur + 7;
        } else {
            return -1;
        }
#ifndef HAVE_OPENSSL
        if (is_https) return -1;
#endif
        char host[256] = {0}, port[16], path[384] = "/";
        snprintf(port, sizeof(port), "%s", is_https ? "443" : "80");
        const char *sl = strchr(rest, '/');
        size_t hlen = sl ? (size_t)(sl - rest) : strlen(rest);
        if (hlen == 0 || hlen >= sizeof(host)) return -1;
        memcpy(host, rest, hlen);
        host[hlen] = '\0';
        if (sl) snprintf(path, sizeof(path), "%s", sl);
        char *col = strrchr(host, ':');
        if (col && !strchr(col, ']')) {
            *col = '\0';
            snprintf(port, sizeof(port), "%s", col + 1);
        }

        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

        int fd = -1;
        for (struct addrinfo *ai = res; ai && !atomic_load(&g_ti_stop); ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            struct timeval tv = {1, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0 || atomic_load(&g_ti_stop)) { if (fd >= 0) close(fd); return -1; }

        char req[1024];
        int rlen = snprintf(req, sizeof(req),
                            "GET %s HTTP/1.1\r\n"
                            "Host: %s\r\n"
                            "User-Agent: Ashwire-WARDEN-TI/1.0\r\n"
                            "Accept: */*\r\n"
                            "Connection: close\r\n\r\n",
                            path, host);

        size_t cap = 65536, used = 0;
        char *raw = (char *)malloc(cap);
        if (!raw) { close(fd); return -1; }
        int ok = 1;
        time_t deadline = time(NULL) + 30;

#ifdef HAVE_OPENSSL
        SSL_CTX *ctx = NULL;
        SSL *ssl = NULL;
        if (is_https) {
            ctx = SSL_CTX_new(TLS_client_method());
            if (!ctx) { free(raw); close(fd); return -1; }
            SSL_CTX_set_default_verify_paths(ctx);
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            ssl = SSL_new(ctx);
            if (!ssl) { SSL_CTX_free(ctx); free(raw); close(fd); return -1; }
            SSL_set_tlsext_host_name(ssl, host);
            struct in_addr ip4_chk;
            struct in6_addr ip6_chk;
            if (inet_pton(AF_INET, host, &ip4_chk) == 1 || inet_pton(AF_INET6, host, &ip6_chk) == 1) {
                if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) != 1) {
                    SSL_free(ssl); SSL_CTX_free(ctx); free(raw); close(fd); return -1;
                }
            } else {
                SSL_set1_host(ssl, host);
            }
            SSL_set_fd(ssl, fd);
            if (SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK) {
                SSL_free(ssl); SSL_CTX_free(ctx); free(raw); close(fd); return -1;
            }
            if (SSL_write(ssl, req, rlen) <= 0) ok = 0;
            while (ok && !atomic_load(&g_ti_stop)) {
                if (time(NULL) >= deadline) { ok = 0; break; }
                if (used + 8192 > cap) {
                    if (cap >= TI_MAX_DOWNLOAD) { ok = 0; break; }
                    size_t nc = cap * 2;
                    if (nc > TI_MAX_DOWNLOAD) nc = TI_MAX_DOWNLOAD;
                    char *nr = (char *)realloc(raw, nc);
                    if (!nr) { ok = 0; break; }
                    raw = nr; cap = nc;
                }
                int n = SSL_read(ssl, raw + used, (int)(cap - used - 1));
                if (n <= 0) {
                    if (SSL_get_error(ssl, n) == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        if (!atomic_load(&g_ti_stop) && time(NULL) < deadline) continue;
                        ok = 0;
                    }
                    break;
                }
                used += (size_t)n;
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
        } else
#endif
        {
            if (send(fd, req, (size_t)rlen, MSG_NOSIGNAL) <= 0) ok = 0;
            while (ok && !atomic_load(&g_ti_stop)) {
                if (time(NULL) >= deadline) { ok = 0; break; }
                if (used + 8192 > cap) {
                    if (cap >= TI_MAX_DOWNLOAD) { ok = 0; break; }
                    size_t nc = cap * 2;
                    if (nc > TI_MAX_DOWNLOAD) nc = TI_MAX_DOWNLOAD;
                    char *nr = (char *)realloc(raw, nc);
                    if (!nr) { ok = 0; break; }
                    raw = nr; cap = nc;
                }
                ssize_t n = recv(fd, raw + used, cap - used - 1, 0);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    if (time(NULL) < deadline) continue;
                    ok = 0;
                    break;
                }
                if (n <= 0) break;
                used += (size_t)n;
            }
        }
        close(fd);
        if (atomic_load(&g_ti_stop)) { free(raw); return -1; }
        if (!ok || used < 12) { free(raw); return -1; }
        raw[used] = '\0';

        char *hdr_end = strstr(raw, "\r\n\r\n");
        if (!hdr_end) { free(raw); return -1; }
        int status = 0;
        sscanf(raw, "HTTP/%*d.%*d %d", &status);
        *http_status = status;
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            *hdr_end = '\0';
            char *loc = NULL;
            for (char *p = raw; p && *p; ) {
                char *nl = strstr(p, "\r\n");
                if (nl) *nl = '\0';
                if (strncasecmp(p, "Location:", 9) == 0) {
                    loc = p + 9;
                    while (*loc == ' ' || *loc == '\t') loc++;
                    break;
                }
                p = nl ? (nl + 2) : NULL;
            }
            if (!loc || !*loc) { free(raw); return -1; }
            if (is_https && strncmp(loc, "http://", 7) == 0) { free(raw); return -1; }   /* never step down from TLS */
            if (strncmp(loc, "http://", 7) == 0 || strncmp(loc, "https://", 8) == 0)
                snprintf(cur, sizeof(cur), "%s", loc);
            else if (loc[0] == '/')
                snprintf(cur, sizeof(cur), "%s://%s%s", is_https ? "https" : "http", host, loc);
            else { free(raw); return -1; }
            free(raw);
            continue;
        }
        if (status < 200 || status >= 300) { free(raw); return -1; }

        char *body = hdr_end + 4;
        size_t blen = used - (size_t)(body - raw);
        /* De-chunk if Transfer-Encoding: chunked */
        *hdr_end = '\0';
        int chunked = (strcasestr(raw, "Transfer-Encoding: chunked") != NULL);
        const char *cl = strcasestr(raw, "\r\nContent-Length:");
        if (!chunked && cl && strtoull(cl + 17, NULL, 10) != blen) { *http_status = 0; free(raw); return -1; }   /* cut off */
        char *out = (char *)malloc(blen + 1);
        if (!out) { free(raw); return -1; }
        if (!chunked) {
            memcpy(out, body, blen);
            out[blen] = '\0';
            *out_buf = out;
            *out_len = blen;
        } else {
            size_t o = 0;
            int whole = 0;
            char *cp = body;
            char *bend = body + blen;
            while (cp < bend) {
                unsigned long csz = strtoul(cp, &cp, 16);
                while (cp < bend && *cp != '\n') cp++;
                if (cp < bend && *cp == '\n') cp++;
                if (csz == 0) { whole = 1; break; }
                if (csz > (size_t)(bend - cp)) break;
                memcpy(out + o, cp, csz);
                o += csz;
                cp += csz;
                if (cp < bend && *cp == '\r') cp++;
                if (cp < bend && *cp == '\n') cp++;
            }
            if (!whole) { *http_status = 0; free(out); free(raw); return -1; }
            out[o] = '\0';
            *out_buf = out;
            *out_len = o;
        }
        free(raw);
        return 0;
    }
    return -1;
}

static char *ti_read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > TI_MAX_DOWNLOAD) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t r = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[r] = '\0';
    if (out_len) *out_len = r;
    return buf;
}

/* The old file stays until the new one is complete on disk. */
static int ti_write_file(const char *path, const char *buf, size_t len) {
    char tmp[540];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    int bad = fwrite(buf, 1, len, f) != len;
    bad |= fclose(f) != 0;
    if (bad || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

static time_t ti_file_time(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0 ? st.st_mtime : 0;
}

static void ti_feed_path(int feed, char *out, size_t outsz) {
    char dir[400];
    if (feed == TI_FEED_ET_RULES) ti_rules_dir(dir, sizeof(dir));
    else ti_cache_dir(dir, sizeof(dir));
    snprintf(out, outsz, "%s/%s", dir, k_feed_files[feed]);
}

static int ti_expires(int feed) {
    return feed == TI_FEED_SSLBL_IP || feed == TI_FEED_FEODO || feed == TI_FEED_THREATFOX ||
           feed == TI_FEED_URLHAUS || feed == TI_FEED_TOR_EXIT;
}

/* Fills one feed from its file. Returns 1 when the file is there and still fit for use. */
static int ti_load_feed(TiStore *st, int feed, ThreatIntelFeed *info) {
    char path[512];
    ti_feed_path(feed, path, sizeof(path));
    info->updated = ti_file_time(path);
    info->entries = 0;
    if (!info->updated) return 0;
    if (feed == TI_FEED_ET_RULES) return 1;
    if (ti_expires(feed) && time(NULL) - info->updated > TI_KEEP_SEC) {
        snprintf(info->error, sizeof(info->error), "Not used: the list is more than 30 days old");
        return 0;
    }
    size_t len = 0;
    char *buf = ti_read_file(path, &len);
    if (!buf) return 0;
    info->entries = ti_parse_into_store(st, (TiFeedKind)feed, buf, len);
    free(buf);
    return 1;
}

int threat_intel_key_valid(const char *key) {
    size_t n = key ? strlen(key) : 0;
    if (n < 16 || n > 128) return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)key[i]) && key[i] != '-' && key[i] != '_') return 0;
    return 1;
}

/* Where to get a feed. 1 = our own mirror from the environment, 0 = its public
 * address, -1 = turned off, -2 = the free abuse.ch key is missing. */
static int ti_feed_url(int feed, char *out, size_t outsz) {
    const char *env = getenv(k_feed_env[feed]);
    if (env && strcmp(env, "disabled") == 0) return -1;
    if (env && env[0]) { snprintf(out, outsz, "%s", env); return 1; }
    if (feed == TI_FEED_THREATFOX || feed == TI_FEED_URLHAUS) {
        char key[160] = "";
        ash_settings_get(TI_KEY_SETTING, key, sizeof(key));
        if (!threat_intel_key_valid(key)) return -2;
        snprintf(out, outsz, feed == TI_FEED_THREATFOX
                 ? "https://threatfox-api.abuse.ch/v2/files/exports/%s/recent.csv"
                 : "https://urlhaus-api.abuse.ch/v2/files/exports/%s/recent.csv", key);
        return 0;
    }
    snprintf(out, outsz, "%s", k_feed_urls[feed]);
    return 0;
}

/* An error page or half a file must not replace a list that works. A list with
 * nothing but its header is fine: Feodo Tracker really is empty at times. */
static int ti_body_ok(int feed, const char *buf, size_t len) {
    if (feed == TI_FEED_ET_RULES) return strstr(buf, "\nalert ") != NULL;
    TiStore probe;
    ti_store_init(&probe);
    int n = ti_parse_into_store(&probe, (TiFeedKind)feed, buf, len);
    ti_store_free(&probe);
    return n > 0 || buf[0] == '#' || buf[0] == ';';
}

static int ti_long_cmp(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

/* ThreatFox "recent" covers two days only. Lines we already have are kept for
 * 30 days, so that an address does not stop being known the day after. */
static char *ti_threatfox_merge(const char *path, const char *buf, size_t *len) {
    size_t olen = 0;
    char *old = ti_read_file(path, &olen);
    char *out = old ? (char *)malloc(*len + olen + 2) : NULL;
    if (!out) { free(old); return NULL; }
    memcpy(out, buf, *len);
    size_t n = *len;
    if (n && out[n - 1] != '\n') out[n++] = '\n';
    char limit[16];
    time_t t = time(NULL) - TI_KEEP_SEC;
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(limit, sizeof(limit), "%Y-%m-%d", &tmv);

    /* ids of the new lines, sorted */
    size_t cap = 0, cnt = 0;
    long *ids = NULL;
    for (const char *p = buf; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL) {
        if (*p != '"') continue;
        const char *c = strchr(p, ',');
        if (!c) continue;
        if (cnt == cap) {
            size_t nc = cap ? cap * 2 : 4096;
            long *ni = (long *)realloc(ids, nc * sizeof(*ni));
            if (!ni) break;
            ids = ni; cap = nc;
        }
        ids[cnt++] = strtol(c + 1 + strspn(c + 1, " \""), NULL, 10);
    }
    if (cnt) qsort(ids, cnt, sizeof(*ids), ti_long_cmp);
    for (char *p = old, *nl; p && *p; p = nl ? nl + 1 : NULL) {
        nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) + 1 : strlen(p);
        const char *c = memchr(p, ',', l);
        if (*p != '"' || !c || l < 12 || strncmp(p + 1, limit, 10) < 0) continue;
        long id = strtol(c + 1 + strspn(c + 1, " \""), NULL, 10);
        if (cnt && bsearch(&id, ids, cnt, sizeof(*ids), ti_long_cmp)) continue;
        memcpy(out + n, p, l);
        n += l;
    }
    free(ids);
    free(old);
    out[n] = '\0';
    *len = n;
    return out;
}

void threat_intel_init(void) {
    ti_lock_ensure();
    platform_mutex_lock(&g_ti_lock);
    g_ti_stop = 0;
    if (!g_ti_inited) {
        ti_store_init(&g_ti);
        ti_seed_builtins(&g_ti);
        g_ti_inited = 1;
        snprintf(g_ti_status, sizeof(g_ti_status),
                 "Baseline ready (%d JA3, %d JA3S)", g_ti.ja3_count, g_ti.ja3s_count);
    }
    platform_mutex_unlock(&g_ti_lock);
    threat_intel_load_cache();
}

void threat_intel_cleanup(void) {
    if (!g_ti_lock_init) return;
    atomic_store(&g_ti_stop, 1);
    platform_mutex_lock(&g_ti_lock);
    int join_thr = g_ti_thr_live;
    platform_thread_t th = g_ti_thr;
    g_ti_thr_live = 0;
    platform_mutex_unlock(&g_ti_lock);

    if (join_thr) platform_thread_join(th);

    platform_mutex_lock(&g_ti_lock);
    while (g_ti_in_cb) {
        platform_mutex_unlock(&g_ti_lock);
        platform_sleep_ms(10);
        platform_mutex_lock(&g_ti_lock);
    }
    ti_store_free(&g_ti);
    g_ti_inited = 0;
    platform_mutex_unlock(&g_ti_lock);
}

int threat_intel_load_cache(void) {
    ti_lock_ensure();
    TiStore fresh;
    ti_store_init(&fresh);
    ti_seed_builtins(&fresh);

    ThreatIntelFeed info[TI_FEED_COUNT];
    memset(info, 0, sizeof(info));
    int loaded_files = 0;
    for (int i = 0; i < TI_FEED_COUNT; i++)
        loaded_files += ti_load_feed(&fresh, i, &info[i]) && i != TI_FEED_ET_RULES;

    platform_mutex_lock(&g_ti_lock);
    ti_store_free(&g_ti);
    g_ti = fresh;
    g_ti_inited = 1;
    memcpy(g_ti_feeds, info, sizeof(info));
    if (loaded_files > 0) {
        snprintf(g_ti_status, sizeof(g_ti_status),
                 "Cache loaded (%d feeds · %d IP · %d CIDR · %d DOM · %d JA3)",
                 loaded_files, g_ti.ip_count, g_ti.cidr_count,
                 g_ti.dom_count, g_ti.ja3_count + g_ti.ja3s_count);
    }
    platform_mutex_unlock(&g_ti_lock);
    return loaded_files;
}

int threat_intel_parse_buffer(TiFeedKind kind, const char *buf, size_t len) {
    ti_lock_ensure();
    platform_mutex_lock(&g_ti_lock);
    if (!g_ti_inited) {
        ti_store_init(&g_ti);
        ti_seed_builtins(&g_ti);
        g_ti_inited = 1;
    }
    int added = ti_parse_into_store(&g_ti, kind, buf, len);
    platform_mutex_unlock(&g_ti_lock);
    return added;
}

static int ti_begin(void) {
    ti_lock_ensure();
    platform_mutex_lock(&g_ti_lock);
    int busy = g_ti_syncing || g_ti_stop;
    if (!busy) {
        g_ti_syncing = 1;
        snprintf(g_ti_status, sizeof(g_ti_status), "Syncing Threat Intel feeds...");
    }
    platform_mutex_unlock(&g_ti_lock);
    return !busy;
}

/* Files younger than min_age are not fetched again. */
static int ti_sync(int min_age) {
    ThreatIntelFeed info[TI_FEED_COUNT];
    memset(info, 0, sizeof(info));
    TiStore fresh;
    ti_store_init(&fresh);
    ti_seed_builtins(&fresh);
    char dir[400];
    ti_cache_dir(dir, sizeof(dir));
    ti_mkdir_p(dir);
    ti_rules_dir(dir, sizeof(dir));
    ti_mkdir_p(dir);

    int ok_cnt = 0, fail_cnt = 0, wanted = 0, et_new = 0;
    for (int i = 0; i < TI_FEED_COUNT; i++) {
        char url[512], path[512];
        int from = ti_feed_url(i, url, sizeof(url));
        ti_feed_path(i, path, sizeof(path));
        if (from == -1) { info[i].state = TI_STATE_OFF; continue; }
        if (from == -2) {
            info[i].state = TI_STATE_NEEDS_KEY;
            ti_load_feed(&fresh, i, &info[i]);
            continue;
        }
        wanted++;
        platform_mutex_lock(&g_ti_lock);
        int stop = g_ti_stop;
        snprintf(g_ti_status, sizeof(g_ti_status), "Fetching %s (%d/%d)...", k_feed_names[i], i + 1, TI_FEED_COUNT);
        platform_mutex_unlock(&g_ti_lock);
        if (stop) break;

        time_t age = time(NULL) - ti_file_time(path);
        int got = from == 0 && age >= 0 && age < min_age;
        if (!got) {
            char *buf = NULL;
            size_t blen = 0;
            int http = 0;
            if (ti_http_get(url, &buf, &blen, &http) != 0 || !buf) {
                if (http == 401 || http == 403)
                    snprintf(info[i].error, sizeof(info[i].error), "Refused by the server (HTTP %d)%s", http,
                             i == TI_FEED_THREATFOX || i == TI_FEED_URLHAUS ? ": check the abuse.ch key" : "");
                else if (http >= 300)
                    snprintf(info[i].error, sizeof(info[i].error), "The server answered HTTP %d", http);
                else
                    snprintf(info[i].error, sizeof(info[i].error), "No connection, or the download was cut off");
            } else if (!ti_body_ok(i, buf, blen)) {
                snprintf(info[i].error, sizeof(info[i].error), "The answer is not a list; the previous one stays in use");
            } else {
                if (i == TI_FEED_THREATFOX) {
                    char *all = ti_threatfox_merge(path, buf, &blen);
                    if (all) { free(buf); buf = all; }
                }
                size_t olen = 0;
                char *old = i == TI_FEED_ET_RULES ? ti_read_file(path, &olen) : NULL;
                int same = old && olen == blen && memcmp(old, buf, blen) == 0;
                free(old);
                got = ti_write_file(path, buf, blen) == 0;
                if (!got) snprintf(info[i].error, sizeof(info[i].error), "The list could not be saved on this machine");
                if (got && i == TI_FEED_ET_RULES) et_new = !same;
            }
            free(buf);
        }
        info[i].state = got ? TI_STATE_OK : TI_STATE_FAILED;
        if (got) ok_cnt++; else fail_cnt++;
        ti_load_feed(&fresh, i, &info[i]);
    }

    platform_mutex_lock(&g_ti_lock);
    g_ti_syncing = 0;
    if (g_ti_stop) {
        platform_mutex_unlock(&g_ti_lock);
        ti_store_free(&fresh);
        return ok_cnt;
    }
    ti_store_free(&g_ti);
    g_ti = fresh;
    g_ti_inited = 1;
    memcpy(g_ti_feeds, info, sizeof(info));
    g_ti_feeds_ok = ok_cnt;
    g_ti_feeds_fail = fail_cnt;
    g_ti_et_dl = info[TI_FEED_ET_RULES].state == TI_STATE_OK;
    snprintf(g_ti_status, sizeof(g_ti_status),
             "%d of %d lists up to date · %d IP · %d CIDR · %d DOM · %d JA3",
             ok_cnt, wanted, g_ti.ip_count, g_ti.cidr_count,
             g_ti.dom_count, g_ti.ja3_count + g_ti.ja3s_count);
    ti_rules_updated_cb_t cb = et_new ? g_ti_rules_cb : NULL;
    g_ti_in_cb = cb != NULL;
    platform_mutex_unlock(&g_ti_lock);

    if (cb) {
        cb();
        platform_mutex_lock(&g_ti_lock);
        g_ti_in_cb = 0;
        platform_mutex_unlock(&g_ti_lock);
    }
    return ok_cnt;
}

int threat_intel_sync_now(void) {
    return ti_begin() ? ti_sync(TI_FLOOR_SEC) : 0;
}

static void *ti_sync_thread(void *arg) {
    ti_sync((int)(intptr_t)arg);
    return NULL;
}

int threat_intel_sync_async(int min_age_sec) {
    if (!ti_begin()) return 1;
    if (min_age_sec < TI_FLOOR_SEC) min_age_sec = TI_FLOOR_SEC;
    platform_mutex_lock(&g_ti_lock);
    int had_old = g_ti_thr_live;
    platform_thread_t old_th = g_ti_thr;
    g_ti_thr_live = 0;
    platform_mutex_unlock(&g_ti_lock);
    if (had_old) platform_thread_join(old_th);

    platform_thread_t th;
    if (platform_thread_create(&th, ti_sync_thread, (void *)(intptr_t)min_age_sec) == 0) {
        platform_mutex_lock(&g_ti_lock);
        g_ti_thr = th;
        g_ti_thr_live = 1;
        platform_mutex_unlock(&g_ti_lock);
        return 0;
    }
    platform_mutex_lock(&g_ti_lock);
    g_ti_syncing = 0;
    platform_mutex_unlock(&g_ti_lock);
    return -1;
}

int threat_intel_due(int max_age_sec) {
    char url[512], path[512];
    for (int i = 0; i < TI_FEED_COUNT; i++) {
        if (ti_feed_url(i, url, sizeof(url)) < 0) continue;
        ti_feed_path(i, path, sizeof(path));
        time_t age = time(NULL) - ti_file_time(path);
        if (age < 0 || age >= max_age_sec) return 1;
    }
    return 0;
}

int threat_intel_check_ip(uint32_t ip_be, char *source_out, size_t ssz,
                          char *label_out, size_t lsz) {
    if (!ip_be || !g_ti_inited) return 0;
    int hit = 0;
    uint32_t id = ntohl(ip_be);
    if (devaddr_is_id(id)) {
        uint8_t a[16];
        if (!devaddr_ip6(id, a)) return 0;
        /* Only skip inherent local scopes (multicast, ULA, link-local, loopback);
         * NEVER skip global unicast addresses because a spoofed NDP NA could mark
         * an external C2 /56 as inside! */
        static const uint8_t loop6[16] = {[15] = 1};
        if (a[0] == 0xFF || (a[0] & 0xFE) == 0xFC ||
            (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) ||
            memcmp(a, loop6, 16) == 0)
            return 0;
        platform_mutex_lock(&g_ti_lock);
        for (int i = 0; i < g_ti.net6_count && !hit; i++) {
            const TiNet6Entry *e = &g_ti.nets6[i];
            if (!devaddr_net_has(&e->net, a)) continue;
            if (source_out && ssz) snprintf(source_out, ssz, "%s", ti_source_name(e->source));
            if (label_out && lsz) snprintf(label_out, lsz, "%s", e->label);
            hit = 1;
        }
        platform_mutex_unlock(&g_ti_lock);
        return hit;
    }
    platform_mutex_lock(&g_ti_lock);
    if (g_ti.ips) {
        uint32_t idx = ti_hash_u32(ip_be) & (TI_IP_CAP - 1u);
        for (uint32_t probe = 0; probe < 128; probe++) {
            const TiIpEntry *e = &g_ti.ips[idx];
            if (e->ip_be == 0) break;
            if (e->ip_be == ip_be) {
                if (source_out && ssz) snprintf(source_out, ssz, "%s", ti_source_name(e->source));
                if (label_out && lsz) snprintf(label_out, lsz, "%s", e->label);
                hit = 1;
                break;
            }
            idx = (idx + 1u) & (TI_IP_CAP - 1u);
        }
    }
    if (!hit && g_ti.cidrs) {
        for (int i = 0; i < g_ti.cidr_count; i++) {
            if ((ip_be & g_ti.cidrs[i].mask_be) == g_ti.cidrs[i].net_be) {
                if (source_out && ssz) snprintf(source_out, ssz, "%s", ti_source_name(g_ti.cidrs[i].source));
                if (label_out && lsz) snprintf(label_out, lsz, "%s", g_ti.cidrs[i].label);
                hit = 1;
                break;
            }
        }
    }
    platform_mutex_unlock(&g_ti_lock);
    return hit;
}

int threat_intel_check_domain(const char *domain, char *source_out, size_t ssz,
                              char *label_out, size_t lsz) {
    if (!domain || !domain[0] || !g_ti_inited) return 0;
    char norm[119];
    size_t n = 0;
    for (; domain[n] && n + 1 < sizeof(norm); n++)
        norm[n] = (char)tolower((unsigned char)domain[n]);
    while (n > 0 && norm[n - 1] == '.') n--;
    norm[n] = '\0';
    if (n < 4) return 0;

    int hit = 0;
    platform_mutex_lock(&g_ti_lock);
    if (g_ti.doms) {
        /* Check full domain and parent suffixes (e.g. a.b.evil.com -> b.evil.com -> evil.com) */
        const char *cand = norm;
        while (cand && strchr(cand, '.')) {
            uint64_t h = ti_fnv1a(cand);
            uint32_t idx = (uint32_t)(h & (TI_DOM_CAP - 1u));
            for (uint32_t probe = 0; probe < 128; probe++) {
                const TiDomEntry *e = &g_ti.doms[idx];
                if (e->hash == 0) break;
                if (e->hash == h && strcmp(e->domain, cand) == 0) {
                    if (source_out && ssz) snprintf(source_out, ssz, "%s", ti_source_name(e->source));
                    if (label_out && lsz) snprintf(label_out, lsz, "%s", e->label);
                    hit = 1;
                    break;
                }
                idx = (idx + 1u) & (TI_DOM_CAP - 1u);
            }
            if (hit) break;
            const char *dot = strchr(cand, '.');
            cand = dot ? (dot + 1) : NULL;
        }
    }
    platform_mutex_unlock(&g_ti_lock);
    return hit;
}

static int ti_check_ja3_impl(int is_server, const char *hash,
                             char *source_out, size_t ssz,
                             char *label_out, size_t lsz) {
    if (!hash || !hash[0]) return 0;
    if (!g_ti_inited) threat_intel_init();
    char low[33];
    size_t i = 0;
    for (; hash[i] && i < 32; i++) low[i] = (char)tolower((unsigned char)hash[i]);
    low[i] = '\0';
    if (!ti_is_hex32(low)) return 0;

    int hit = 0;
    platform_mutex_lock(&g_ti_lock);
    TiJa3Entry *tbl = is_server ? g_ti.ja3s_srv : g_ti.ja3s;
    uint32_t cap = is_server ? TI_JA3S_CAP : TI_JA3_CAP;
    if (tbl) {
        uint32_t idx = (uint32_t)(ti_fnv1a(low) & (cap - 1u));
        for (uint32_t probe = 0; probe < 128; probe++) {
            const TiJa3Entry *e = &tbl[idx];
            if (e->md5[0] == '\0') break;
            if (strcmp(e->md5, low) == 0) {
                if (source_out && ssz) snprintf(source_out, ssz, "%s", ti_source_name(e->source));
                if (label_out && lsz) snprintf(label_out, lsz, "%s", e->label);
                hit = 1;
                break;
            }
            idx = (idx + 1u) & (cap - 1u);
        }
    }
    platform_mutex_unlock(&g_ti_lock);
    return hit;
}

int threat_intel_check_ja3(const char *ja3, char *source_out, size_t ssz,
                           char *label_out, size_t lsz) {
    return ti_check_ja3_impl(0, ja3, source_out, ssz, label_out, lsz);
}

int threat_intel_check_ja3s(const char *ja3s, char *source_out, size_t ssz,
                            char *label_out, size_t lsz) {
    return ti_check_ja3_impl(1, ja3s, source_out, ssz, label_out, lsz);
}

void threat_intel_get_stats(ThreatIntelStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    ti_lock_ensure();
    platform_mutex_lock(&g_ti_lock);
    out->ready = g_ti_inited;
    out->syncing = g_ti_syncing ? 1 : 0;
    out->ip_count = g_ti.ip_count;
    out->cidr_count = g_ti.cidr_count + g_ti.net6_count;
    out->domain_count = g_ti.dom_count;
    out->ja3_count = g_ti.ja3_count;
    out->ja3s_count = g_ti.ja3s_count;
    out->feeds_ok = g_ti_feeds_ok;
    out->feeds_failed = g_ti_feeds_fail;
    out->et_rules_downloaded = g_ti_et_dl;
    memcpy(out->feeds, g_ti_feeds, sizeof(out->feeds));
    char url[512];
    for (int i = 0; i < TI_FEED_COUNT; i++) {
        out->feeds[i].name = k_feed_names[i];
        int from = ti_feed_url(i, url, sizeof(url));      /* the key may have been entered since */
        if (from == -1) out->feeds[i].state = TI_STATE_OFF;
        else if (from == -2) out->feeds[i].state = TI_STATE_NEEDS_KEY;
        else if (out->feeds[i].state == TI_STATE_NEEDS_KEY || out->feeds[i].state == TI_STATE_OFF)
            out->feeds[i].state = TI_STATE_WAITING;
        else if (out->feeds[i].state == TI_STATE_WAITING && out->feeds[i].updated)
            out->feeds[i].state = TI_STATE_OK;
        if (out->feeds[i].updated > out->last_sync) out->last_sync = out->feeds[i].updated;
    }
    snprintf(out->status, sizeof(out->status), "%s", g_ti_status);
    platform_mutex_unlock(&g_ti_lock);
}

void threat_intel_set_rules_cb(ti_rules_updated_cb_t cb) {
    g_ti_rules_cb = cb;
}
