/*
 * warden_web.c — see warden_web.h
 */
#include "warden_web.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_REQUEST 16384

typedef struct { WebAttack *out; int n, max; } Found;

static void report(Found *f, const char *sig, const char *sev, int at_once, const char *where) {
    for (int i = 0; i < f->n; i++)
        if (f->out[i].sig == sig || !strcmp(f->out[i].sig, sig)) return;
    if (f->n >= f->max) return;
    WebAttack *a = &f->out[f->n++];
    a->sig = sig;
    a->severity = sev;
    a->at_once = at_once;
    int w = 0;
    for (; where[w] && w < (int)sizeof(a->excerpt) - 1; w++) a->excerpt[w] = (char)(isprint((unsigned char)where[w]) ? where[w] : '.');
    a->excerpt[w] = 0;
}

/* -------------------------------------------------------------- taking off the disguise */

static int hex(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

/* %27, %2527, %u0027, + and capital letters. In place. */
static int decode(char *s, int n, int plus) {
    for (int pass = 0; pass < 3; pass++) {
        int w = 0, changed = 0;
        for (int i = 0; i < n; i++) {
            int c = (unsigned char)s[i];
            if (c == '%' && i + 2 < n && hex(s[i + 1]) >= 0 && hex(s[i + 2]) >= 0) {
                c = hex(s[i + 1]) << 4 | hex(s[i + 2]);
                i += 2;
                changed = 1;
            } else if (c == '%' && i + 5 < n && (s[i + 1] | 32) == 'u' && hex(s[i + 2]) == 0 && hex(s[i + 3]) == 0 && hex(s[i + 4]) >= 0 && hex(s[i + 5]) >= 0) {
                c = hex(s[i + 4]) << 4 | hex(s[i + 5]);
                i += 5;
                changed = 1;
            } else if (c == '+' && plus && !pass) c = ' ';
            s[w++] = (char)(c ? tolower(c) : ' ');
        }
        n = w;
        if (!changed) break;
    }
    s[n] = 0;
    return n;
}

/* SQL takes a comment for a blank: "union", a comment and "select" are still a union select. */
static void squeeze(char *s) {
    char *w = s;
    for (char *p = s; *p; p++) {
        if (p[0] == '/' && p[1] == '*') {
            char *e = strstr(p + 2, "*/");
            if (e) { p = e + 1; *p = ' '; }
        }
        if (isspace((unsigned char)*p) && w > s && w[-1] == ' ') continue;
        *w++ = isspace((unsigned char)*p) ? ' ' : *p;
    }
    *w = 0;
}

/* ---------------------------------------------------------------------- languages */

static int word_at(const char *p, const char *begin, const char *w) {
    const size_t n = strlen(w);
    return !strncmp(p, w, n) && !isalnum((unsigned char)p[n]) && p[n] != '_' &&
           (p == begin || (!isalnum((unsigned char)p[-1]) && p[-1] != '_'));
}

static const char *skip(const char *p) { while (*p == ' ') p++; return p; }

/* One value of a comparison: 1, 'a', "a", abc */
static const char *value(const char *p, char *out, int cap) {
    int w = 0, quote = *p == '\'' || *p == '"' || *p == '`' ? *p++ : 0;
    while (*p && w < cap - 1 && (quote ? *p != quote : isalnum((unsigned char)*p) || *p == '.')) out[w++] = *p++;
    out[w] = 0;
    return quote && *p == quote ? p + 1 : p;
}

static void sql(const char *s, Found *f) {
    for (const char *p = s; *p; p++) {
        if (*p == 'u' && word_at(p, s, "union")) {
            const char *q = skip(p + 5);
            while (*q == '(' || *q == ' ') q++;
            if (word_at(q, s, "all")) q = skip(q + 3); else if (word_at(q, s, "distinct")) q = skip(q + 8);
            while (*q == '(') q = skip(q + 1);
            if (word_at(q, s, "select")) {
                q = skip(q + 6);
                const char *from = strstr(q, "from"), *comma = strchr(q, ',');
                if (isdigit((unsigned char)*q) || strchr("'\"@*(", *q) || word_at(q, s, "null") || (from && from - q < 200) || (comma && comma - q < 40))
                    report(f, "SQL Injection (UNION SELECT)", "HIGH", 0, p);
            }
        } else if ((*p == 'o' && word_at(p, s, "or")) || (*p == 'a' && word_at(p, s, "and")) || !strncmp(p, "||", 2)) {
            /* ' or 1=1, ') or 'a'='a. Something has to be closed before it. */
            const char *b = p;
            while (b > s && b[-1] == ' ') b--;
            if (b == s || !strchr("'\"`)0123456789", b[-1])) continue;
            char x[40], y[40];
            const char *q = skip(p + (*p == 'a' ? 3 : 2));
            while (*q == '(') q = skip(q + 1);
            q = skip(value(q, x, sizeof(x)));
            if (!strncmp(q, "like ", 5)) q += 5; else if (*q == '=') q++; else continue;
            value(skip(q), y, sizeof(y));
            if (x[0] && !strcmp(x, y)) report(f, "SQL Injection (OR 1=1)", "HIGH", 0, b - 1);
        } else if (*p == ';') {
            static const char *const then[] = {"drop table", "drop database", "insert into", "delete from", "update ", "exec ", "exec(", "declare @", "shutdown", "truncate table"};
            const char *q = skip(p + 1);
            for (unsigned i = 0; i < sizeof(then) / sizeof(*then); i++)
                if (!strncmp(q, then[i], strlen(then[i])) && (i != 4 || strstr(q, " set "))) report(f, "SQL Injection", "HIGH", 0, p);
        }
    }
    static const char *const sure[] = {"xp_cmdshell", "waitfor delay", "benchmark(", "extractvalue(", "updatexml(", "pg_sleep(", "load_file(", "into outfile", "into dumpfile", "information_schema."};
    for (unsigned i = 0; i < sizeof(sure) / sizeof(*sure); i++) {
        const char *p = strstr(s, sure[i]);
        if (p) report(f, "SQL Injection", "HIGH", 0, p);
    }
    for (const char *p = s; (p = strstr(p, "sleep(")); p += 6)
        if (isdigit((unsigned char)p[6]) && p > s && !isalnum((unsigned char)p[-1])) report(f, "SQL Injection", "HIGH", 0, p);
}

static void script(const char *s, Found *f) {
    for (const char *p = s; (p = strchr(p, '<')); p++) {
        const char *q = p + 1;
        if (!strncmp(q, "script", 6) && (q[6] == '>' || q[6] == ' ' || q[6] == '/')) { report(f, "XSS (script tag)", "MEDIUM", 0, p); continue; }
        if (!isalpha((unsigned char)*q)) continue;
        for (const char *e = q; *e && *e != '>' && e - q < 300; e++)
            if (strchr(" /'\"", *e) && e[1] == 'o' && e[2] == 'n' && isalpha((unsigned char)e[3])) {
                const char *k = e + 3;
                while (isalpha((unsigned char)*k)) k++;
                if (*skip(k) == '=') { report(f, "XSS (event handler)", "MEDIUM", 0, p); break; }
            }
    }
}

static int shell_word(const char *p) {
    static const char *const w[] = {"wget", "curl", "nc", "ncat", "netcat", "bash", "sh", "zsh", "cat", "ping", "python", "python3", "perl", "php", "ruby", "powershell",
                                    "pwsh", "cmd", "cmd.exe", "certutil", "nslookup", "dig", "busybox", "chmod", "rm", "tftp", "ftpget", "ls", "echo", "touch", "sleep", "telnet"};
    for (unsigned i = 0; i < sizeof(w) / sizeof(*w); i++) {
        const size_t n = strlen(w[i]);
        if (!strncmp(p, w[i], n) && !isalnum((unsigned char)p[n]) && p[n] != '_' && p[n] != '-') return (int)n;
    }
    return 0;
}

/* `short_value`: from the address line. In a long text, a semicolon and a word are just a text. */
static void command(const char *s, int short_value, Found *f) {
    for (const char *p = s; *p; p++) {
        const int inside = (*p == '$' && p[1] == '(') || *p == '`';
        if (*p != ';' && *p != '|' && *p != '\n' && !inside && !(*p == '&' && p[1] == '&')) continue;
        const char *q = p + 1;
        while (*q == ' ' || *q == '|' || *q == '&' || *q == '(') q++;
        static const char *const dirs[] = {"/bin/", "/usr/bin/", "/sbin/", "/usr/local/bin/"};
        for (unsigned i = 0; i < 4; i++) if (!strncmp(q, dirs[i], strlen(dirs[i]))) q += strlen(dirs[i]);
        if (short_value && (word_at(q, s, "id") || word_at(q, s, "whoami") || word_at(q, s, "uname") || word_at(q, s, "ifconfig")) &&
            (strchr(";|&)`", *skip(q + (*q == 'i' && q[1] == 'd' ? 2 : *q == 'w' ? 6 : *q == 'u' ? 5 : 8))) || inside)) { report(f, "Command Injection", "HIGH", 0, p); return; }
        const int n = shell_word(q);
        if (!n) continue;
        const char *a = skip(q + n);
        if (a > q + n ? strchr("/-$.0123456789'\"<>", *a) && *a : short_value && strchr(";|)`", q[n])) { report(f, "Command Injection", "HIGH", 0, p); return; }
        if (!strncmp(a, "http", 4) || !strncmp(a, "ftp:", 4) || (short_value && !*a && p > s && strchr("|", *p))) { report(f, "Command Injection", "HIGH", 0, p); return; }
    }
    const char *ps = strstr(s, "powershell");
    if (ps && (strstr(ps, " -enc ") || strstr(ps, " -e ") || strstr(ps, " -encodedcommand") || strstr(ps, "downloadstring") || strstr(ps, "iex(") || strstr(ps, "iex (")))
        report(f, "Command Injection", "HIGH", 0, ps);
}

static void files(const char *s, Found *f) {
    int up = 0;
    const char *first = NULL;
    for (const char *p = s; *p; p++)
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\\')) { if (!first) first = p; up++; }
    static const struct { const char *name, *sig, *sev; } want[] = {
        {"/etc/shadow", "File Access (/etc/shadow)", "CRITICAL"}, {"/etc/passwd", "File Access (/etc/passwd)", "HIGH"},
        {"/proc/self/", "File Access (/proc/self)", "HIGH"}, {"win.ini", "File Access (win.ini)", "HIGH"},
        {"/.ssh/", "File Access (SSH keys)", "HIGH"}, {"boot.ini", "File Access (boot.ini)", "HIGH"}};
    for (unsigned i = 0; i < sizeof(want) / sizeof(*want); i++) {
        const char *p = strstr(s, want[i].name);
        /* Asked for, not talked about: behind "=", "file://" or a climb, or the address itself. */
        if (p && (up || p == s || strchr("=/:\\", p[-1]))) report(f, want[i].sig, want[i].sev, 0, p);
    }
    if (up >= 3) report(f, "Path Traversal", "HIGH", 0, first);
}

static void php(const char *s, Found *f) {
    static const char *const w[] = {"<?php", "php://input", "php://filter", "data://text/plain", "expect://"};
    for (unsigned i = 0; i < sizeof(w) / sizeof(*w); i++) {
        const char *p = strstr(s, w[i]);
        if (p) report(f, "PHP Code Injection", "HIGH", 0, p);
    }
}

/* Log4j resolves ${lower:j}, ${::-j} and ${env:X:-j} before it looks. So does this. */
static void log4j(char *s, Found *f) {
    char *start = strstr(s, "${");
    for (int round = 0; start && round < 64; round++) {
        char *open = NULL, *close = NULL;
        for (char *p = start; *p; p++) {
            if (p[0] == '$' && p[1] == '{') open = p;
            else if (*p == '}' && open) { close = p; break; }
        }
        const char *inner = open ? open + 2 : "";
        if (!strncmp(inner, "jndi:", 5)) { report(f, "Log4Shell (JNDI)", "CRITICAL", 1, open); return; }
        if (!open || !close) return;
        *close = 0;
        char *dflt = strstr(open + 2, ":-");
        const char *is = !strncmp(inner, "lower:", 6) || !strncmp(inner, "upper:", 6) ? inner + 6 : dflt ? dflt + 2 : "";
        const size_t n = strlen(is);
        memmove(open, is, n);
        memmove(open + n, close + 1, strlen(close + 1) + 1);
        start = strstr(s, "${");
    }
}

/* ------------------------------------------------------------------------ requests */

int web_is_request(const uint8_t *p, int n) {
    static const char *const m[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "PROPFIND "};
    for (unsigned i = 0; i < sizeof(m) / sizeof(*m); i++) {
        const int l = (int)strlen(m[i]);
        if (n > l && !memcmp(p, m[i], (size_t)l)) return l;
    }
    return 0;
}

static const char *header(const char *head, const char *name) {
    const size_t n = strlen(name);
    for (const char *p = head; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL)
        if (!strncasecmp(p, name, n) && p[n] == ':') return skip(p + n + 1);
    return NULL;
}

static void one_request(const uint8_t *data, int len, int verb, Found *f) {
    if (len > MAX_REQUEST) len = MAX_REQUEST;
    char *raw = malloc((size_t)len * 2 + 2), *part = raw ? raw + len + 1 : NULL;
    if (!raw) return;
    for (int i = 0; i < len; i++) raw[i] = data[i] ? (char)data[i] : ' ';
    raw[len] = 0;
    char *line_end = strpbrk(raw, "\r\n"), *head = line_end, *body = NULL;
    if (line_end) {
        char *gap = strstr(line_end, "\r\n\r\n");
        if (gap) { body = gap + 4; gap[2] = 0; }
    }
    /* the whole of it, for what hides anywhere */
    int n = len;
    memcpy(part, raw, (size_t)len + 1);
    for (int i = 0; i < n; i++) if (!part[i]) part[i] = ' ';
    decode(part, n, 0);
    log4j(part, f);

    /* the address */
    char *target = raw + verb, *t_end = target;
    while (*t_end && *t_end != '\r' && *t_end != '\n') t_end++;
    /* Careless tools send blanks as they are. The address ends before the version. */
    for (char *v = t_end - 1; v > target; v--)
        if (*v == ' ' && !strncasecmp(v + 1, "HTTP/", 5)) { t_end = v; break; }
    const int target_len = (int)(t_end - target);
    char *query = memchr(target, '?', (size_t)target_len);
    memcpy(part, target, (size_t)target_len);
    decode(part, target_len, 1);
    files(part, f);
    script(part, f);
    squeeze(part);
    sql(part, f);      /* /item/1 union select ... */
    if (query) {
        query++;
        while (query < t_end) {      /* value by value: an & between them is no command */
            char *amp = memchr(query, '&', (size_t)(t_end - query)), *stop = amp ? amp : t_end;
            char *eq = memchr(query, '=', (size_t)(stop - query)), *from = eq ? eq + 1 : query;
            memcpy(part, from, (size_t)(stop - from));
            decode(part, (int)(stop - from), 1);
            command(part, 1, f);
            squeeze(part);
            sql(part, f);
            php(part, f);
            query = stop + 1;
        }
    }

    /* the body: forms and JSON carry values, a text is a text */
    const char *type = head ? header(head + strspn(head, "\r\n"), "Content-Type") : NULL;
    if (body && *body) {
        /* Without a type: a name and "=" at the beginning make it a form. */
        const size_t name = strspn(body, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.[]%-");
        if (!type) type = name && name < 64 && body[name] == '=' ? "application/x-www-form-urlencoded" : "";
        const int form = !strncasecmp(type, "application/x-www-form-urlencoded", 33), json = !strncasecmp(type, "application/json", 16);
        for (char *p = body; (form || json) && p && *p;) {
            char *stop = form ? strchr(p, '&') : NULL;
            const int l = stop ? (int)(stop - p) : (int)strlen(p);
            char *eq = form ? memchr(p, '=', (size_t)l) : NULL;
            const int skip_name = eq ? (int)(eq + 1 - p) : 0;
            memcpy(part, p + skip_name, (size_t)(l - skip_name));
            const int m = decode(part, l - skip_name, form);
            command(part, 0, f);
            squeeze(part);
            sql(part, f);
            if (m < 400) { files(part, f); script(part, f); }      /* whoever writes a page may write tags */
            p = stop ? stop + 1 : NULL;
        }
        if (!strncasecmp(type, "multipart/form-data", 19) && strstr(body, "<?php") && strcasestr(body, ".php\""))
            report(f, "PHP File Upload", "MEDIUM", 0, strcasestr(body, ".php\"") - 8 > body ? strcasestr(body, ".php\"") - 8 : body);
    }

    /* who is asking */
    if (head) {
        head += strspn(head, "\r\n");
        if (strstr(head, "() {") && strstr(head, "};")) report(f, "Shellshock", "CRITICAL", 1, strstr(head, "() {"));
        const char *ua = header(head, "User-Agent");
        static const struct { const char *in, *sig, *sev; } tool[] = {
            {"sqlmap", "SQLMap (SQLi Scanner)", "HIGH"}, {"nikto", "Web Scanner (Nikto)", "MEDIUM"}, {"nuclei", "Web Scanner (Nuclei)", "MEDIUM"},
            {"nmap scripting engine", "Web Scanner (Nmap)", "MEDIUM"}, {"wpscan", "Web Scanner (WPScan)", "MEDIUM"}, {"gobuster", "Web Scanner (Gobuster)", "MEDIUM"},
            {"dirbuster", "Web Scanner (DirBuster)", "MEDIUM"}, {"feroxbuster", "Web Scanner (Feroxbuster)", "MEDIUM"}, {"acunetix", "Web Scanner (Acunetix)", "MEDIUM"}};
        if (ua) {
            int w = 0;
            for (; ua[w] && ua[w] != '\r' && ua[w] != '\n' && w < 400; w++) part[w] = (char)tolower((unsigned char)ua[w]);
            part[w] = 0;
            for (unsigned i = 0; i < sizeof(tool) / sizeof(*tool); i++)
                if (strstr(part, tool[i].in)) report(f, tool[i].sig, tool[i].sev, 1, part);
        }
    }
    free(raw);
}

int web_attacks(const uint8_t *data, int len, WebAttack *out, int max) {
    Found f = {out, 0, max};
    int start = -1, verb = 0;
    for (int i = 0; i < len;) {
        const int v = web_is_request(data + i, len - i);
        if (v && (data[i + v] == '/' || !memcmp(data + i + v, "http", len - i - v < 4 ? (size_t)(len - i - v) : 4) || data[i + v] == '*')) {
            if (start >= 0) one_request(data + start, i - start, verb, &f);
            start = i;
            verb = v;
        }
        const uint8_t *nl = memchr(data + i, '\n', (size_t)(len - i));
        if (!nl) break;
        i = (int)(nl - data) + 1;
    }
    if (start >= 0) one_request(data + start, len - start, verb, &f);
    return f.n;
}
