/*
 * sonar_import.c — Nmap XML, Masscan JSON/XML, and Nessus (.nessus) Importer
 */
#include "sonar_import.h"
#include "sonar.h"
#include "audit_probe.h"
#include "storage.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void si_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, sz, "%s", src);
}

static void xml_unescape(char *s) {
    if (!s) return;
    char *r = s, *w = s;
    while (*r) {
        if (*r == '&') {
            if (strncmp(r, "&amp;", 5) == 0)       { *w++ = '&';  r += 5; continue; }
            if (strncmp(r, "&lt;", 4) == 0)        { *w++ = '<';  r += 4; continue; }
            if (strncmp(r, "&gt;", 4) == 0)        { *w++ = '>';  r += 4; continue; }
            if (strncmp(r, "&quot;", 6) == 0)      { *w++ = '"';  r += 6; continue; }
            if (strncmp(r, "&apos;", 6) == 0)      { *w++ = '\''; r += 6; continue; }
            if (strncmp(r, "&#xa;", 5) == 0 || strncmp(r, "&#10;", 5) == 0) {
                *w++ = ' '; r += 5; continue;
            }
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* Extract XML attribute value within [tag_start, tag_end) */
static int xml_get_attr(const char *tag_start, const char *tag_end,
                        const char *attr, char *out, size_t out_sz) {
    if (!tag_start || !tag_end || !attr || !out || out_sz == 0) return 0;
    out[0] = '\0';
    size_t alen = strlen(attr);
    const char *p = tag_start;
    while (p < tag_end) {
        const char *hit = strstr(p, attr);
        if (!hit || hit >= tag_end) return 0;
        /* Ensure word boundary before attr */
        if (hit > tag_start && (isalnum((unsigned char)hit[-1]) || hit[-1] == '_' || hit[-1] == '-')) {
            p = hit + 1;
            continue;
        }
        const char *q = hit + alen;
        while (q < tag_end && isspace((unsigned char)*q)) q++;
        if (q >= tag_end || *q != '=') { p = hit + 1; continue; }
        q++;
        while (q < tag_end && isspace((unsigned char)*q)) q++;
        if (q >= tag_end || (*q != '"' && *q != '\'')) { p = hit + 1; continue; }
        char quote = *q++;
        const char *val_start = q;
        while (q < tag_end && *q != quote) q++;
        size_t vlen = (size_t)(q - val_start);
        if (vlen >= out_sz) vlen = out_sz - 1;
        memcpy(out, val_start, vlen);
        out[vlen] = '\0';
        xml_unescape(out);
        return 1;
    }
    return 0;
}

/* Extract inner text of <tag>...</tag> within [start, end) */
static int xml_get_tag_text(const char *start, const char *end,
                            const char *tag, char *out, size_t out_sz) {
    if (!start || !end || !tag || !out || out_sz == 0) return 0;
    out[0] = '\0';
    char open_pat[64], close_pat[64];
    snprintf(open_pat, sizeof(open_pat), "<%s", tag);
    snprintf(close_pat, sizeof(close_pat), "</%s>", tag);
    const char *p = strstr(start, open_pat);
    while (p && p < end) {
        char next = p[strlen(open_pat)];
        if (next == '>' || isspace((unsigned char)next)) break;
        p = strstr(p + 1, open_pat);
    }
    if (!p || p >= end) return 0;
    const char *gt = strchr(p, '>');
    if (!gt || gt >= end) return 0;
    if (gt > p && gt[-1] == '/') return 0; /* self-closing */
    const char *cl = strstr(gt + 1, close_pat);
    if (!cl || cl > end) return 0;
    size_t len = (size_t)(cl - (gt + 1));
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, gt + 1, len);
    out[len] = '\0';
    xml_unescape(out);
    /* Collapse newlines into spaces for clean UI display */
    for (char *c = out; *c; c++) {
        if (*c == '\n' || *c == '\r' || *c == '\t') *c = ' ';
    }
    return 1;
}

static void si_finalize_and_add_target(PortScanResults *res, SonarImportStats *st) {
    if (!res || !res->target_ip[0]) return;
    res->open_count = 0;
    res->closed_count = 0;
    res->filtered_count = 0;
    res->total_vulns_found = 0;
    res->vuln_ports_count = 0;
    res->crit_vuln_count = 0;
    res->high_vuln_count = 0;
    res->med_vuln_count = 0;
    res->low_vuln_count = 0;
    res->max_cvss = 0.0f;
    res->scan_complete = 1;
    res->finished_at = time(NULL);
    res->is_scanning = 0;
    res->total_scanned = res->ports_count;
    res->total_target_ports = res->ports_count;

    for (int i = 0; i < res->ports_count; i++) {
        PortResult *pr = &res->ports[i];
        if (pr->status == PORT_OPEN) res->open_count++;
        else if (pr->status == PORT_FILTERED || pr->status == PORT_OPEN_FILTERED) res->filtered_count++;
        else res->closed_count++;

        /* Enrich with Ashwire CVE DB if product/version or service is known */
        if (pr->status == PORT_OPEN && pr->vuln_count < PS_MAX_PORT_VULNS &&
            (pr->product[0] || pr->version[0])) {
            VulnerabilityNote tmp[PS_MAX_PORT_VULNS];
            int n = portscan_lookup_vulns_ex(pr->product, pr->service, pr->version,
                                             pr->info, tmp, PS_MAX_PORT_VULNS);
            for (int k = 0; k < n && pr->vuln_count < PS_MAX_PORT_VULNS; k++) {
                int dup = 0;
                for (int e = 0; e < pr->vuln_count; e++) {
                    if (strcasecmp(pr->vulns[e].cve_id, tmp[k].cve_id) == 0) { dup = 1; break; }
                }
                if (!dup) pr->vulns[pr->vuln_count++] = tmp[k];
            }
        }

        if (pr->vuln_count > 0) res->vuln_ports_count++;
        for (int v = 0; v < pr->vuln_count; v++) {
            res->total_vulns_found++;
            if (pr->vulns[v].cvss > res->max_cvss) res->max_cvss = pr->vulns[v].cvss;
            if (strcasecmp(pr->vulns[v].severity, "CRITICAL") == 0) res->crit_vuln_count++;
            else if (strcasecmp(pr->vulns[v].severity, "HIGH") == 0) res->high_vuln_count++;
            else if (strcasecmp(pr->vulns[v].severity, "MEDIUM") == 0) res->med_vuln_count++;
            else res->low_vuln_count++;
        }
    }

    portscan_import_add_target(res);

    /* Persist to SQLite if storage is ready */
    if (storage_is_ready() && res->ports_count > 0) {
        StoragePortEntry *spts = (StoragePortEntry *)calloc((size_t)res->ports_count, sizeof(StoragePortEntry));
        if (spts) {
            int sn = 0;
            for (int i = 0; i < res->ports_count; i++) {
                if (res->ports[i].status != PORT_OPEN) continue;
                spts[sn].port = res->ports[i].port;
                si_copy(spts[sn].proto, sizeof(spts[sn].proto),
                        res->ports[i].actual_method == PS_METHOD_UDP ? "udp" : "tcp");
                si_copy(spts[sn].service, sizeof(spts[sn].service), res->ports[i].service);
                si_copy(spts[sn].product, sizeof(spts[sn].product), res->ports[i].product);
                si_copy(spts[sn].version, sizeof(spts[sn].version), res->ports[i].version);
                spts[sn].cve_count = res->ports[i].vuln_count;
                sn++;
            }
            if (sn > 0)
                storage_save_sonar_scan(res->target_ip, res->os_guess, spts, sn,
                                        res->total_vulns_found, NULL);
            free(spts);
        }
    }

    if (st) {
        st->hosts_imported++;
        st->ports_imported += res->open_count;
        st->vulns_imported += res->total_vulns_found;
    }
}

static PortResult *si_find_or_add_port(PortScanResults *res, int port, int *cap) {
    for (int i = 0; i < res->ports_count; i++) {
        if (res->ports[i].port == port) return &res->ports[i];
    }
    if (res->ports_count >= PS_MAX_RESULTS) return NULL;
    if (res->ports_count >= *cap) {
        int nc = (*cap == 0) ? 32 : (*cap * 2);
        if (nc > PS_MAX_RESULTS) nc = PS_MAX_RESULTS;
        PortResult *nb = (PortResult *)realloc(res->ports, (size_t)nc * sizeof(PortResult));
        if (!nb) return NULL;
        res->ports = nb;
        *cap = nc;
    }
    PortResult *pr = &res->ports[res->ports_count++];
    memset(pr, 0, sizeof(*pr));
    pr->port = port;
    pr->status = PORT_OPEN;
    si_copy(pr->service, sizeof(pr->service), portscan_service_name(port));
    pr->actual_method = PS_METHOD_CONNECT;
    return pr;
}

static void si_extract_cves_from_text(const char *txt, PortResult *pr) {
    if (!txt || !pr) return;
    const char *p = txt;
    while ((p = strstr(p, "CVE-")) != NULL && pr->vuln_count < PS_MAX_PORT_VULNS) {
        if (isdigit((unsigned char)p[4]) && isdigit((unsigned char)p[5]) &&
            isdigit((unsigned char)p[6]) && isdigit((unsigned char)p[7]) &&
            p[8] == '-' && isdigit((unsigned char)p[9])) {
            const char *e = p + 9;
            while (isdigit((unsigned char)*e)) e++;
            char cid[24];
            size_t cl = (size_t)(e - p);
            if (cl >= sizeof(cid)) cl = sizeof(cid) - 1;
            memcpy(cid, p, cl);
            cid[cl] = '\0';
            int dup = 0;
            for (int k = 0; k < pr->vuln_count; k++) {
                if (strcasecmp(pr->vulns[k].cve_id, cid) == 0) { dup = 1; break; }
            }
            if (!dup) {
                VulnerabilityNote *vn = &pr->vulns[pr->vuln_count++];
                memset(vn, 0, sizeof(*vn));
                si_copy(vn->cve_id, sizeof(vn->cve_id), cid);
                si_copy(vn->severity, sizeof(vn->severity), "HIGH");
                vn->cvss = 7.5f;
                vn->match_confidence = 85;
                si_copy(vn->description, sizeof(vn->description),
                        "Imported CVE finding from external scan script output");
                si_copy(vn->recommendation, sizeof(vn->recommendation),
                        "Verify vulnerable service version and apply vendor patch");
            }
            p = e;
        } else {
            p += 4;
        }
    }
}

/* ===== 1. Nmap XML & Masscan XML Parser ===== */
static int si_parse_nmap_xml(const char *buf, SonarImportStats *st) {
    const char *p = buf;
    while ((p = strstr(p, "<host")) != NULL) {
        char nc = p[5];
        if (nc != '>' && !isspace((unsigned char)nc)) { p += 5; continue; }
        const char *he = strstr(p, "</host>");
        if (!he) break;

        PortScanResults res;
        memset(&res, 0, sizeof(res));
        res.scan_type = PS_SCAN_SYN;
        int cap = 0;

        /* <address addr="..." addrtype="ipv4"/> */
        const char *ap = p;
        while ((ap = strstr(ap, "<address")) != NULL && ap < he) {
            const char *gt = strchr(ap, '>');
            if (!gt || gt >= he) break;
            char addr[MAX_IP_LEN] = "", atype[32] = "";
            xml_get_attr(ap, gt, "addr", addr, sizeof(addr));
            xml_get_attr(ap, gt, "addrtype", atype, sizeof(atype));
            if (addr[0] && (!atype[0] || strcasecmp(atype, "ipv4") == 0)) {
                si_copy(res.target_ip, sizeof(res.target_ip), addr);
                break;
            }
            ap = gt + 1;
        }

        /* <osmatch name="..." accuracy="..."/> */
        const char *op = strstr(p, "<osmatch");
        if (op && op < he) {
            const char *gt = strchr(op, '>');
            if (gt && gt < he) {
                char osn[64] = "", acc[16] = "";
                if (xml_get_attr(op, gt, "name", osn, sizeof(osn))) {
                    si_copy(res.os_guess, sizeof(res.os_guess), osn);
                    if (xml_get_attr(op, gt, "accuracy", acc, sizeof(acc)))
                        res.os_confidence = atoi(acc);
                    else
                        res.os_confidence = 80;
                }
            }
        }

        /* <port protocol="tcp" portid="22">...</port> */
        const char *pp = p;
        while ((pp = strstr(pp, "<port")) != NULL && pp < he) {
            if (pp[5] != ' ' && pp[5] != '\t' && pp[5] != '>') { pp += 5; continue; }
            const char *pgt = strchr(pp, '>');
            if (!pgt || pgt >= he) break;
            const char *pe = strstr(pgt, "</port>");
            if (!pe || pe > he) pe = he;

            char pid_s[16] = "", proto_s[16] = "";
            xml_get_attr(pp, pgt, "portid", pid_s, sizeof(pid_s));
            xml_get_attr(pp, pgt, "protocol", proto_s, sizeof(proto_s));
            int port = atoi(pid_s);
            if (port > 0 && port <= 65535) {
                /* Check <state state="..."/> */
                PortStatus pst = PORT_OPEN;
                const char *stp = strstr(pgt, "<state");
                if (stp && stp < pe) {
                    const char *sgt = strchr(stp, '>');
                    char stval[32] = "";
                    if (sgt && sgt < pe && xml_get_attr(stp, sgt, "state", stval, sizeof(stval))) {
                        if (strcasecmp(stval, "open") == 0) pst = PORT_OPEN;
                        else if (strcasecmp(stval, "filtered") == 0) pst = PORT_FILTERED;
                        else if (strcasecmp(stval, "open|filtered") == 0) pst = PORT_OPEN_FILTERED;
                        else pst = PORT_CLOSED;
                    }
                }
                if (pst == PORT_OPEN || pst == PORT_FILTERED || pst == PORT_OPEN_FILTERED) {
                    PortResult *pr = si_find_or_add_port(&res, port, &cap);
                    if (pr) {
                        pr->status = pst;
                        if (strcasecmp(proto_s, "udp") == 0)
                            pr->actual_method = PS_METHOD_UDP;
                        /* <service name="..." product="..." version="..." extrainfo="..." tunnel="ssl"/> */
                        const char *svp = strstr(pgt, "<service");
                        if (svp && svp < pe) {
                            const char *sv_gt = strchr(svp, '>');
                            if (sv_gt && sv_gt < pe) {
                                char sn[32] = "", prod[64] = "", ver[48] = "", info[160] = "", tun[16] = "";
                                if (xml_get_attr(svp, sv_gt, "name", sn, sizeof(sn)) && sn[0])
                                    si_copy(pr->service, sizeof(pr->service), sn);
                                if (xml_get_attr(svp, sv_gt, "product", prod, sizeof(prod)) && prod[0])
                                    si_copy(pr->product, sizeof(pr->product), prod);
                                if (xml_get_attr(svp, sv_gt, "version", ver, sizeof(ver)) && ver[0]) {
                                    si_copy(pr->version, sizeof(pr->version), ver);
                                    pr->version_confidence = 90;
                                    res.version_detected++;
                                }
                                if (xml_get_attr(svp, sv_gt, "extrainfo", info, sizeof(info)) && info[0])
                                    si_copy(pr->info, sizeof(pr->info), info);
                                if (xml_get_attr(svp, sv_gt, "tunnel", tun, sizeof(tun)) &&
                                    strcasecmp(tun, "ssl") == 0)
                                    pr->is_ssl = 1;
                                (void)xml_get_attr(svp, sv_gt, "ostype", pr->os_hint, sizeof(pr->os_hint));
                            }
                        }
                        /* <script id="..." output="..."/> */
                        const char *scp = pgt;
                        while ((scp = strstr(scp, "<script")) != NULL && scp < pe) {
                            const char *sc_gt = strchr(scp, '>');
                            if (!sc_gt || sc_gt >= pe) break;
                            char out_s[512] = "";
                            if (xml_get_attr(scp, sc_gt, "output", out_s, sizeof(out_s))) {
                                si_extract_cves_from_text(out_s, pr);
                                if (!pr->banner[0] && out_s[0])
                                    si_copy(pr->banner, sizeof(pr->banner), out_s);
                            }
                            scp = sc_gt + 1;
                        }
                    }
                }
            }
            pp = pe + 1;
        }

        if (res.target_ip[0] && res.ports_count > 0) {
            si_finalize_and_add_target(&res, st);
        }
        free(res.ports);
        p = he + 7;
    }
    return st->hosts_imported > 0 ? 0 : -1;
}

/* ===== 2. Masscan JSON Parser ===== */
static int json_get_str(const char *start, const char *end, const char *key,
                        char *out, size_t out_sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(start, pat);
    if (!p || p >= end) return 0;
    p += strlen(pat);
    while (p < end && (isspace((unsigned char)*p) || *p == ':')) p++;
    if (p >= end || *p != '"') return 0;
    p++;
    size_t i = 0;
    while (p < end && *p != '"' && i + 1 < out_sz) {
        if (*p == '\\' && p + 1 < end) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

static int json_get_int(const char *start, const char *end, const char *key, int *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(start, pat);
    if (!p || p >= end) return 0;
    p += strlen(pat);
    while (p < end && (isspace((unsigned char)*p) || *p == ':')) p++;
    if (p >= end || (!isdigit((unsigned char)*p) && *p != '-')) return 0;
    *out = atoi(p);
    return 1;
}

static int si_parse_masscan_json(const char *buf, SonarImportStats *st) {
    typedef struct {
        PortScanResults res;
        int cap;
    } McHost;
    McHost *hosts = (McHost *)calloc(PS_MAX_TARGETS, sizeof(McHost));
    if (!hosts) return -1;
    int hcount = 0;

    const char *p = buf;
    while ((p = strstr(p, "\"ip\"")) != NULL) {
        /* Find enclosing object boundaries around "ip" */
        const char *obj_s = p;
        while (obj_s > buf && *obj_s != '{') obj_s--;
        /* Find matching closing brace for this record (depth-aware) */
        int depth = 0;
        const char *obj_e = obj_s;
        int in_str = 0;
        while (*obj_e) {
            if (*obj_e == '"' && (obj_e == obj_s || obj_e[-1] != '\\')) in_str = !in_str;
            else if (!in_str) {
                if (*obj_e == '{') depth++;
                else if (*obj_e == '}') {
                    depth--;
                    if (depth == 0) { obj_e++; break; }
                }
            }
            obj_e++;
        }
        if (depth != 0 || obj_e <= obj_s) { p += 4; continue; }

        char ip[MAX_IP_LEN] = "";
        if (json_get_str(obj_s, obj_e, "ip", ip, sizeof(ip)) && ip[0]) {
            /* Find or create host bucket */
            int hi = -1;
            for (int i = 0; i < hcount; i++) {
                if (strcmp(hosts[i].res.target_ip, ip) == 0) { hi = i; break; }
            }
            if (hi < 0 && hcount < PS_MAX_TARGETS) {
                hi = hcount++;
                si_copy(hosts[hi].res.target_ip, sizeof(hosts[hi].res.target_ip), ip);
                hosts[hi].res.scan_type = PS_SCAN_SYN;
            }
            if (hi >= 0) {
                const char *ports_arr = strstr(obj_s, "\"ports\"");
                if (ports_arr && ports_arr < obj_e) {
                    const char *q = strchr(ports_arr, '[');
                    const char *qe = q ? strchr(q, ']') : NULL;
                    if (q && qe && qe < obj_e) {
                        while ((q = strchr(q, '{')) != NULL && q < qe) {
                            const char *pe = strchr(q, '}');
                            /* Handle nested "service": { ... } */
                            const char *nb = strchr(q + 1, '{');
                            if (nb && pe && nb < pe) {
                                const char *pe2 = strchr(pe + 1, '}');
                                if (pe2 && pe2 < qe) pe = pe2;
                            }
                            if (!pe || pe >= qe) break;
                            int port = 0;
                            char proto[16] = "tcp", status[24] = "open", sname[32] = "", banner[256] = "";
                            if (json_get_int(q, pe, "port", &port) && port > 0 && port <= 65535) {
                                json_get_str(q, pe, "proto", proto, sizeof(proto));
                                json_get_str(q, pe, "status", status, sizeof(status));
                                if (!status[0] || strcasecmp(status, "open") == 0) {
                                    PortResult *pr = si_find_or_add_port(&hosts[hi].res, port, &hosts[hi].cap);
                                    if (pr) {
                                        if (strcasecmp(proto, "udp") == 0)
                                            pr->actual_method = PS_METHOD_UDP;
                                        if (json_get_str(q, pe, "name", sname, sizeof(sname)) && sname[0])
                                            si_copy(pr->service, sizeof(pr->service), sname);
                                        if (json_get_str(q, pe, "banner", banner, sizeof(banner)) && banner[0])
                                            si_copy(pr->banner, sizeof(pr->banner), banner);
                                    }
                                }
                            }
                            q = pe + 1;
                        }
                    }
                }
            }
        }
        p = obj_e;
    }

    for (int i = 0; i < hcount; i++) {
        if (hosts[i].res.ports_count > 0)
            si_finalize_and_add_target(&hosts[i].res, st);
        free(hosts[i].res.ports);
    }
    free(hosts);
    return st->hosts_imported > 0 ? 0 : -1;
}

/* ===== 3. Nessus (.nessus XML) Parser ===== */
static const char *nessus_sev_name(int sev) {
    if (sev >= 4) return "CRITICAL";
    if (sev == 3) return "HIGH";
    if (sev == 2) return "MEDIUM";
    if (sev == 1) return "LOW";
    return "INFO";
}

static int si_parse_nessus_xml(const char *buf, SonarImportStats *st) {
    const char *p = buf;
    while ((p = strstr(p, "<ReportHost")) != NULL) {
        const char *hgt = strchr(p, '>');
        if (!hgt) break;
        const char *he = strstr(hgt, "</ReportHost>");
        if (!he) break;

        PortScanResults res;
        memset(&res, 0, sizeof(res));
        res.scan_type = PS_SCAN_CONNECT;
        int cap = 0;

        char hname[MAX_IP_LEN] = "";
        xml_get_attr(p, hgt, "name", hname, sizeof(hname));
        si_copy(res.target_ip, sizeof(res.target_ip), hname);

        /* Parse <HostProperties><tag name="host-ip">...</tag>... */
        const char *hp_s = strstr(hgt, "<HostProperties>");
        const char *hp_e = hp_s ? strstr(hp_s, "</HostProperties>") : NULL;
        if (hp_s && hp_e && hp_e < he) {
            const char *tp = hp_s;
            while ((tp = strstr(tp, "<tag")) != NULL && tp < hp_e) {
                const char *tgt = strchr(tp, '>');
                const char *te  = tgt ? strstr(tgt, "</tag>") : NULL;
                if (!tgt || !te || te > hp_e) break;
                char tname[48] = "";
                if (xml_get_attr(tp, tgt, "name", tname, sizeof(tname))) {
                    char val[128] = "";
                    size_t vl = (size_t)(te - (tgt + 1));
                    if (vl >= sizeof(val)) vl = sizeof(val) - 1;
                    memcpy(val, tgt + 1, vl);
                    val[vl] = '\0';
                    xml_unescape(val);
                    if (strcmp(tname, "host-ip") == 0 && val[0])
                        si_copy(res.target_ip, sizeof(res.target_ip), val);
                    else if (strcmp(tname, "operating-system") == 0 && val[0]) {
                        si_copy(res.os_guess, sizeof(res.os_guess), val);
                        res.os_confidence = 90;
                    }
                }
                tp = te + 6;
            }
        }

        /* Parse <ReportItem port="..." protocol="..." svc_name="..." severity="..." pluginID="..." pluginName="..."> */
        const char *ip_s = hgt;
        while ((ip_s = strstr(ip_s, "<ReportItem")) != NULL && ip_s < he) {
            const char *igt = strchr(ip_s, '>');
            if (!igt || igt >= he) break;
            const char *ie = strstr(igt, "</ReportItem>");
            if (!ie || ie > he) ie = he;

            char port_s[16] = "", proto_s[16] = "", svc_s[32] = "", sev_s[8] = "";
            char pid_s[24] = "", pname_s[96] = "";
            xml_get_attr(ip_s, igt, "port", port_s, sizeof(port_s));
            xml_get_attr(ip_s, igt, "protocol", proto_s, sizeof(proto_s));
            xml_get_attr(ip_s, igt, "svc_name", svc_s, sizeof(svc_s));
            xml_get_attr(ip_s, igt, "severity", sev_s, sizeof(sev_s));
            xml_get_attr(ip_s, igt, "pluginID", pid_s, sizeof(pid_s));
            xml_get_attr(ip_s, igt, "pluginName", pname_s, sizeof(pname_s));

            int port = atoi(port_s);
            int sev  = atoi(sev_s);
            char desc[256] = "", sol[256] = "", cvss_s[16] = "", pout[160] = "";
            xml_get_tag_text(igt, ie, "synopsis", desc, sizeof(desc));
            if (!desc[0]) xml_get_tag_text(igt, ie, "description", desc, sizeof(desc));
            xml_get_tag_text(igt, ie, "solution", sol, sizeof(sol));
            if (!xml_get_tag_text(igt, ie, "cvss3_base_score", cvss_s, sizeof(cvss_s)))
                xml_get_tag_text(igt, ie, "cvss_base_score", cvss_s, sizeof(cvss_s));
            xml_get_tag_text(igt, ie, "plugin_output", pout, sizeof(pout));

            float cvss = cvss_s[0] ? (float)atof(cvss_s)
                       : (sev >= 4 ? 9.5f : (sev == 3 ? 7.8f : (sev == 2 ? 5.3f : (sev == 1 ? 3.1f : 0.0f))));

            PortResult *pr = NULL;
            if (port > 0 && port <= 65535) {
                pr = si_find_or_add_port(&res, port, &cap);
                if (pr) {
                    if (svc_s[0] && strcasecmp(svc_s, "general") != 0 && strcasecmp(svc_s, "www") != 0)
                        si_copy(pr->service, sizeof(pr->service), svc_s);
                    else if (strcasecmp(svc_s, "www") == 0)
                        si_copy(pr->service, sizeof(pr->service), (port == 443 || port == 8443) ? "https" : "http");
                    if (strcasecmp(proto_s, "udp") == 0) pr->actual_method = PS_METHOD_UDP;
                    if (!pr->info[0] && pname_s[0]) si_copy(pr->info, sizeof(pr->info), pname_s);
                }
            }

            /* Extract all <cve>CVE-...</cve> tags */
            int added_cve = 0;
            const char *cp = igt;
            while (pr && (cp = strstr(cp, "<cve>")) != NULL && cp < ie && pr->vuln_count < PS_MAX_PORT_VULNS) {
                const char *ce = strstr(cp + 5, "</cve>");
                if (!ce || ce > ie) break;
                char cid[24] = "";
                size_t cl = (size_t)(ce - (cp + 5));
                if (cl >= sizeof(cid)) cl = sizeof(cid) - 1;
                memcpy(cid, cp + 5, cl);
                cid[cl] = '\0';
                int dup = 0;
                for (int k = 0; k < pr->vuln_count; k++) {
                    if (strcasecmp(pr->vulns[k].cve_id, cid) == 0) { dup = 1; break; }
                }
                if (!dup && cid[0]) {
                    VulnerabilityNote *vn = &pr->vulns[pr->vuln_count++];
                    memset(vn, 0, sizeof(*vn));
                    si_copy(vn->cve_id, sizeof(vn->cve_id), cid);
                    si_copy(vn->severity, sizeof(vn->severity), nessus_sev_name(sev));
                    vn->cvss = cvss;
                    vn->match_confidence = 95;
                    si_copy(vn->description, sizeof(vn->description), desc[0] ? desc : pname_s);
                    si_copy(vn->recommendation, sizeof(vn->recommendation),
                            sol[0] ? sol : "Follow vendor remediation guidance");
                    added_cve = 1;
                }
                cp = ce + 6;
            }

            /* Non-CVE Nessus findings (severity >= 1) -> Active Audit Store (feeds DOSSIER/Compliance) */
            if (sev >= 1 && !added_cve && res.target_ip[0] && pname_s[0]) {
                PortAuditReport rep;
                memset(&rep, 0, sizeof(rep));
                si_copy(rep.target_ip, sizeof(rep.target_ip), res.target_ip);
                rep.port = port;
                rep.finding_count = 1;
                snprintf(rep.findings[0].id, sizeof(rep.findings[0].id), "nessus_%s", pid_s[0] ? pid_s : "0");
                si_copy(rep.findings[0].severity, sizeof(rep.findings[0].severity), nessus_sev_name(sev));
                si_copy(rep.findings[0].title, sizeof(rep.findings[0].title), pname_s);
                si_copy(rep.findings[0].evidence, sizeof(rep.findings[0].evidence),
                        pout[0] ? pout : (desc[0] ? desc : "Imported from Nessus report"));
                si_copy(rep.findings[0].recommendation, sizeof(rep.findings[0].recommendation),
                        sol[0] ? sol : "Review Nessus remediation advice");
                audit_store_add(&rep);
                res.audit_findings++;
                if (st) st->findings_imported++;
            }

            ip_s = ie + 1;
        }

        if (res.target_ip[0] && (res.ports_count > 0 || res.audit_findings > 0)) {
            si_finalize_and_add_target(&res, st);
        }
        free(res.ports);
        p = he + 13;
    }
    return (st->hosts_imported > 0) ? 0 : -1;
}

SonarImportFormat sonar_import_detect(const char *buf, size_t len) {
    if (!buf || len < 8) return SONAR_FMT_UNKNOWN;
    if (strstr(buf, "<NessusClientData") || strstr(buf, "<ReportHost"))
        return SONAR_FMT_NESSUS;
    if (strstr(buf, "<nmaprun")) {
        if (strstr(buf, "scanner=\"masscan\"") || strstr(buf, "scanner='masscan'"))
            return SONAR_FMT_MASSCAN_XML;
        return SONAR_FMT_NMAP_XML;
    }
    /* Skip leading whitespace for JSON check */
    const char *p = buf;
    while (*p && isspace((unsigned char)*p)) p++;
    if ((*p == '[' || *p == '{') && strstr(buf, "\"ip\"") && strstr(buf, "\"ports\""))
        return SONAR_FMT_MASSCAN_JSON;
    return SONAR_FMT_UNKNOWN;
}

const char *sonar_import_format_name(SonarImportFormat fmt) {
    switch (fmt) {
    case SONAR_FMT_NMAP_XML:     return "Nmap XML";
    case SONAR_FMT_MASSCAN_JSON: return "Masscan JSON";
    case SONAR_FMT_MASSCAN_XML:  return "Masscan XML";
    case SONAR_FMT_NESSUS:       return "Nessus (.nessus)";
    default:                     return "Unknown";
    }
}

int sonar_import_buffer(const char *buf, size_t len, SonarImportStats *st) {
    SonarImportStats local;
    if (!st) st = &local;
    memset(st, 0, sizeof(*st));
    if (!buf || len == 0) {
        si_copy(st->err, sizeof(st->err), "Input buffer is empty");
        return -1;
    }
    /* Ensure a bounded NUL-terminated copy so string scanners never read past len */
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        si_copy(st->err, sizeof(st->err), "Out of memory");
        return -1;
    }
    memcpy(copy, buf, len);
    copy[len] = '\0';

    st->format = sonar_import_detect(copy, len);
    int rc = -1;
    switch (st->format) {
    case SONAR_FMT_NMAP_XML:
    case SONAR_FMT_MASSCAN_XML:
        rc = si_parse_nmap_xml(copy, st);
        break;
    case SONAR_FMT_MASSCAN_JSON:
        rc = si_parse_masscan_json(copy, st);
        break;
    case SONAR_FMT_NESSUS:
        rc = si_parse_nessus_xml(copy, st);
        break;
    default:
        free(copy);
        si_copy(st->err, sizeof(st->err), "Unsupported scan format (expected Nmap XML, Masscan JSON/XML, or .nessus)");
        return -1;
    }
    free(copy);
    if (rc != 0 && !st->err[0])
        si_copy(st->err, sizeof(st->err), "No hosts/open ports found in scan file");
    return rc;
}

int sonar_import_file(const char *path, SonarImportStats *st) {
    SonarImportStats local;
    if (!st) st = &local;
    memset(st, 0, sizeof(*st));
    if (!path || !path[0]) {
        si_copy(st->err, sizeof(st->err), "File path is empty");
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(st->err, sizeof(st->err), "Cannot open file: %.120s", path);
        return -1;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > 32 * 1024 * 1024) {
        fclose(fp);
        si_copy(st->err, sizeof(st->err), "File is empty or exceeds 32 MB limit");
        return -1;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        si_copy(st->err, sizeof(st->err), "Out of memory reading scan file");
        return -1;
    }
    size_t nr = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[nr] = '\0';
    int rc = sonar_import_buffer(buf, nr, st);
    free(buf);
    return rc;
}
