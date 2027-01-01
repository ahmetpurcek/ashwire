/*
 * iot_names.c — see iot_names.h
 */
#include "iot_names.h"
#include "slot_index.h"

#include <string.h>
#include <strings.h>

/* Long enough for a phone in a pocket to have asked for its mail, its news and its maps. */
#define WATCH_SEC  (6 * 3600)
#define HITS       4
#define FEW        8

static const struct { const char *site, *kind, *maker; } k_sites[] = {
    {"tuyaeu.com", "IoT", "Tuya"},
    {"tuyaus.com", "IoT", "Tuya"},
    {"tuyacn.com", "IoT", "Tuya"},
    {"tuyain.com", "IoT", "Tuya"},
    {"ewelink.cc", "IoT", "Sonoff"},
    {"coolkit.cc", "IoT", "Sonoff"},
    {"shelly.cloud", "IoT", "Shelly"},
    {"meethue.com", "IoT", "Philips Hue"},
    {"lifx.co", "IoT", "LIFX"},
    {"tplinkcloud.com", "IoT", "TP-Link"},
    {"tplinknbu.com", "IoT", "TP-Link"},
    {"nanoleaf.me", "IoT", "Nanoleaf"},
    {"ecobee.com", "IoT", "ecobee"},
    {"switch-bot.com", "IoT", "SwitchBot"},
    {"netatmo.net", "IoT", "Netatmo"},
    {"tado.com", "IoT", "tado"},
    {"aqara.com", "IoT", "Aqara"},
    {"lumiunited.com", "IoT", "Aqara"},
    {"govee.com", "IoT", "Govee"},
    {"meross.com", "IoT", "Meross"},
    {"nuki.io", "IoT", "Nuki"},
    {"io.mi.com", "IoT", "Xiaomi"},
    {"irobotapi.com", "IoT", "iRobot"},
    {"roborock.com", "IoT", "Roborock"},
    {"ecouser.net", "IoT", "Ecovacs"},
    {"ecovacs.com", "IoT", "Ecovacs"},
    {"dreame.tech", "IoT", "Dreame"},
    {"ring.com", "IP Camera", "Ring"},
    {"wyzecam.com", "IP Camera", "Wyze"},
    {"arloxcld.com", "IP Camera", "Arlo"},
    {"arlo.com", "IP Camera", "Arlo"},
    {"reolink.com", "IP Camera", "Reolink"},
    {"ezvizlife.com", "IP Camera", "EZVIZ"},
    {"ezviz7.com", "IP Camera", "EZVIZ"},
    {"hik-connect.com", "IP Camera", "Hikvision"},
    {"dahuaddns.com", "IP Camera", "Dahua"},
    {"easy4ipcloud.com", "IP Camera", "Dahua"},
    {"imoulife.com", "IP Camera", "Imou"},
    {"eufylife.com", "IP Camera", "eufy"},
    {"xmeye.net", "IP Camera", "XMEye"},
    {"xiaoyi.com", "IP Camera", "YI"},
    {"dropcam.com", "IP Camera", "Google Nest"},
    {"sonos.com", "Media", "Sonos"},
    {"roku.com", "Media", "Roku"},
    {"samsungcloudsolution.com", "Media", "Samsung TV"},
    {"samsungotn.net", "Media", "Samsung TV"},
    {"lgtvsdp.com", "Media", "LG TV"},
    {"lgtvcommon.com", "Media", "LG TV"},
    {"vizio.com", "Media", "Vizio"},
    {"tvinteractive.tv", "Media", "Vizio"},
    {"hpeprint.com", "Printer", "HP"},
    {"epsonconnect.com", "Printer", "Epson"},
};
#define SITES ((int)(sizeof(k_sites) / sizeof(k_sites[0])))

/* The time, the clouds that everybody rents, and names of the own network say nothing. */
static const char *const k_common[] = {"ntp.org", "time.google.com", "time.windows.com", "time.apple.com", "time.nist.gov", "amazonaws.com", "cloudfront.net", "windows.net",
                                       "azure-devices.net", "azure-devices-provisioning.net", "akamaiedge.net", "aliyuncs.com", "arpa", "local", "lan", "home", "internal"};

static int below(const char *name, const char *site) {
    const size_t n = strlen(name), s = strlen(site);
    return n >= s && !strcasecmp(name + n - s, site) && (n == s || name[n - s - 1] == '.');
}

void iot_names_note(IotNames *n, const char *name, double ts) {
    if (!name || !strchr(name, '.') || n->full) return;
    if (!n->first || ts < n->first) n->first = ts;
    for (int i = 0; i < SITES; i++) {
        if (!below(name, k_sites[i].site)) continue;
        if (n->maker && strcmp(k_sites[n->maker - 1].maker, k_sites[i].maker)) n->mixed = 1;      /* a phone with the apps of two */
        n->maker = (uint8_t)(i + 1);
        if (n->hits < 65535) n->hits++;
        return;
    }
    for (unsigned i = 0; i < sizeof(k_common) / sizeof(*k_common); i++) if (below(name, k_common[i])) return;
    /* site.com, site.com.tr */
    const char *dot[3] = {NULL, NULL, NULL};
    for (const char *c = name; *c; c++) if (*c == '.') { dot[2] = dot[1]; dot[1] = dot[0]; dot[0] = c; }
    const char *site = dot[1] ? dot[1] + 1 : name;
    if (dot[1] && strlen(dot[0]) == 3 && dot[0] - dot[1] <= 4) site = dot[2] ? dot[2] + 1 : name;
    const uint32_t h = slotidx_hash_str(site);
    for (int i = 0; i < n->others; i++) if (n->other[i] == h) return;
    if (n->others >= IOT_OTHERS) { n->full = 1; return; }
    n->other[n->others++] = h;
}

int iot_names_verdict(const IotNames *n, double ts, const char **kind, const char **maker) {
    if (!n->maker || n->mixed || n->full || n->others > FEW || n->hits < HITS || ts - n->first < WATCH_SEC) return 0;
    *kind = k_sites[n->maker - 1].kind;
    *maker = k_sites[n->maker - 1].maker;
    return 1;
}
