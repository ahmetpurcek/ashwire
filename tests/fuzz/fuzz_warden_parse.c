/*
 * fuzz_warden_parse.c — libFuzzer target for WARDEN packet parser, IP defragmenter,
 * stateful TCP stream reassembly, JA3/JA4/JA4H/JA4S/HASSH extractors, and IDS rules.
 * Runs inside isolated sandbox mode so zero disk/SQLite side effects occur.
 */
#include "demo.h"
#include "platform.h"
#include "siphon.h"
#include "warden.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 2 || size > 4096) return 0;

    if (!g_inited) {
        demo_set_active(0);
        platform_init();
        ids_init();
        ids_scope_set_allow_all(1);
        g_inited = 1;
    }

    static const int k_dlts[] = { 1 /* EN10MB */, 113 /* LINUX_SLL */, 276 /* LINUX_SLL2 */, 101 /* RAW */ };
    int dlt = k_dlts[data[0] & 3u];
    const uint8_t *frame = data + 1;
    int flen = (int)(size - 1);

    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    (void)full_monitor_dissect_frame(dlt, frame, flen, &pkt);

    IdsGuiAlert sink[8];
    int scnt = 0;
    ids_sandbox_begin(sink, 8, &scnt);
    ids_set_virtual_clock(1700000000.0 + (double)(data[0] * 10));
    ids_process_packet_dlt(dlt, &pkt, frame, flen);
    ids_sandbox_end();
    return 0;
}
