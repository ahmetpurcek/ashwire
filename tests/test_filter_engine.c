#include "filter_engine.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    PacketRecord p;
    memset(&p, 0, sizeof(p));
    snprintf(p.src_ip, sizeof(p.src_ip), "10.42.0.199");
    snprintf(p.dst_ip, sizeof(p.dst_ip), "10.42.0.10");
    snprintf(p.src_mac, sizeof(p.src_mac), "02:DE:AD:99:19:90");
    snprintf(p.dst_mac, sizeof(p.dst_mac), "00:1B:21:10:42:10");
    snprintf(p.protocol, sizeof(p.protocol), "HTTP");
    snprintf(p.info, sizeof(p.info), "GET /admin?id=1 UNION SELECT 1 HTTP/1.1");
    snprintf(p.app_domain, sizeof(p.app_domain), "api.internal.local");
    snprintf(p.flags, sizeof(p.flags), "PSH,ACK");
    snprintf(p.src_port, sizeof(p.src_port), "51492");
    snprintf(p.dst_port, sizeof(p.dst_port), "80");
    p.length = 412;
    p.tcp_flags = 0x18;
    p.layers[0].type = LAYER_TCP;
    p.layer_count = 1;

    assert(filter_engine_expr_valid("") == 1);
    assert(filter_engine_expr_valid("ip.addr == 10.42.0.199") == 1);
    assert(filter_engine_expr_valid("ip.src == 10.42.0.199 and tcp.port == 80") == 1);
    assert(filter_engine_expr_valid("nonexistent.field == 42") == 0);

    assert(filter_engine_packet_matches(&p, "") == 1);
    assert(filter_engine_packet_matches(&p, "ip.addr == 10.42.0.199") == 1);
    assert(filter_engine_packet_matches(&p, "ip.addr == 10.42.0.55") == 0);
    assert(filter_engine_packet_matches(&p, "ip.src == 10.42.0.199 and tcp.dstport == 80") == 1);
    assert(filter_engine_packet_matches(&p, "udp.port == 53 or proto == http") == 1);
    assert(filter_engine_packet_matches(&p, "not proto == dns") == 1);
    assert(filter_engine_packet_matches(&p, "frame.len > 400 and frame.len <= 500") == 1);
    assert(filter_engine_packet_matches(&p, "info contains \"UNION SELECT\"") == 1);
    assert(filter_engine_packet_matches(&p, "domain contains internal.local") == 1);
    assert(filter_engine_packet_matches(&p, "tcp.flags.psh == 1 and tcp.flags.syn == 0") == 1);

    printf("[PASS] test_filter_engine\n");
    return 0;
}
