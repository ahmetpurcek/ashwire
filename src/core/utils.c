/*
 * utils.c — Core time & IPv4 formatting helpers
 */
#include "utils.h"
#include <stdio.h>
#include <time.h>

void time_now_hms(char *buf, int len) {
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    strftime(buf, len, "%H:%M:%S", tm);
}

int ip_to_int(const char *ip) {
    int a, b, c, d;
    if (sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d) == 4) {
        return (a << 24) | (b << 16) | (c << 8) | d;
    }
    return 0;
}
