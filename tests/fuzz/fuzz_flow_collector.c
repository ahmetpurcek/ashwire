/*
 * fuzz_flow_collector.c — libFuzzer target for NetFlow v5, NetFlow v9,
 * IPFIX (RFC 7011) template/data decoder, and sFlow v5 IPv4/IPv6 sample parser.
 */
#include "behavior.h"
#include "demo.h"
#include "flow_collector.h"
#include "platform.h"
#include "telemetry_log.h"
#include "warden.h"
#include <stddef.h>
#include <stdint.h>

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 2 || size > 4096) return 0;

    if (!g_inited) {
        demo_set_active(0);
        platform_init();
        ids_init();
        behavior_init();
        telemetry_init();
        telemetry_set_sandbox_mute(1);
        flow_collector_init();
        g_inited = 1;
    }

    int is_sflow = (data[0] & 1u) ? 1 : 0;
    const char *exporter = (data[0] & 2u) ? "fd00:10::1" : "10.0.0.1";
    (void)flow_collector_ingest_datagram(is_sflow, exporter, data + 1, size - 1);
    return 0;
}
