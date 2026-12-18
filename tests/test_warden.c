#include "warden.h"
#include "app_config.h"
#include "platform.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int build_tcp_ipv4_frame(unsigned char *buf, const char *sip, const char *dip,
                                uint16_t sp, uint16_t dp, uint8_t flags,
                                const char *payload) {
    memset(buf, 0, 512);
    buf[12] = 0x08; buf[13] = 0x00; /* IPv4 */
    size_t plen = payload ? strlen(payload) : 0;
    size_t iplen = 20 + 20 + plen;
    buf[14] = 0x45;
    buf[16] = (unsigned char)(iplen >> 8);
    buf[17] = (unsigned char)(iplen & 0xFF);
    buf[22] = 64;
    buf[23] = 6; /* TCP */
    inet_pton(AF_INET, sip, buf + 26);
    inet_pton(AF_INET, dip, buf + 30);
    buf[34] = (unsigned char)(sp >> 8); buf[35] = (unsigned char)(sp & 0xFF);
    buf[36] = (unsigned char)(dp >> 8); buf[37] = (unsigned char)(dp & 0xFF);
    buf[46] = 0x50; /* data offset 20 */
    buf[47] = flags;
    if (plen > 0) memcpy(buf + 54, payload, plen);
    return (int)(54 + plen);
}

int main(void) {
    platform_init();
    ash_config_init();
    ids_init();
    ids_set_network_range("10.42.0.0/24");
    const char *scope_ips[3] = { "10.42.0.10", "10.42.0.199", "10.42.0.200" };
    ids_scope_set(scope_ips, 3);

    /* Feed synthetic HTTP SQLi payload into WARDEN */
    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    unsigned char frame[512];
    int len = build_tcp_ipv4_frame(frame, "10.42.0.199", "10.42.0.10",
                                   49152, 80, 0x18,
                                   "GET /login?u=admin' UNION SELECT 1,2,3-- HTTP/1.1\r\nHost: web\r\n\r\n");
    assert(full_monitor_dissect_frame(1, frame, len, &pkt) == 1);
    ids_process_packet_raw(&pkt, frame, len);

    /* Feed synthetic rapid SYN port scan (35 distinct ports) */
    for (int p = 1000; p < 1035; p++) {
        int slen = build_tcp_ipv4_frame(frame, "10.42.0.200", "10.42.0.10",
                                        50000 + p, (uint16_t)p, 0x02, NULL);
        assert(full_monitor_dissect_frame(p, frame, slen, &pkt) == 1);
        ids_process_packet_raw(&pkt, frame, slen);
    }

    IdsGuiAlert alerts[64];
    int n = ids_get_alerts_snapshot(alerts, 64);
    assert(n >= 1);
    for (int i = 0; i < n; i++) {
        /* Canonical English severities only */
        AshSeverity sv = ash_sev_parse(alerts[i].severity);
        assert(sv >= ASH_SEV_LOW && sv <= ASH_SEV_CRITICAL);
        assert(strcmp(alerts[i].severity, ash_sev_canonical(sv)) == 0);
    }

    ids_cleanup();
    platform_cleanup();
    printf("[PASS] test_warden (%d alerts verified)\n", n);
    return 0;
}
