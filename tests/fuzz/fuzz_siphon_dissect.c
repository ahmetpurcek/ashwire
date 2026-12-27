/*
 * fuzz_siphon_dissect.c — libFuzzer target for SIPHON stateless frame dissector.
 * Exercises Ethernet, Linux SLL/SLL2, Raw IP, VLAN, ARP, IPv4, IPv6, TCP, UDP,
 * ICMP, DNS, HTTP, TLS, DHCP, SMB2, Kerberos, MQTT, Modbus, SSH, FTP, SMTP, etc.
 */
#include "siphon.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 2 || size > 4096) return 0;

    static const int k_dlts[] = { 1 /* EN10MB */, 113 /* LINUX_SLL */, 276 /* LINUX_SLL2 */, 101 /* RAW */ };
    int dlt = k_dlts[data[0] & 3u];
    const uint8_t *frame = data + 1;
    int flen = (int)(size - 1);

    PacketRecord pkt;
    memset(&pkt, 0, sizeof(pkt));
    (void)full_monitor_dissect_frame(dlt, frame, flen, &pkt);
    return 0;
}
