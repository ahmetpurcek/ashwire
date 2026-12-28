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
    unsigned int a, b, c, d;
    if (ip && sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
        return (int)(((a & 0xFFu) << 24) | ((b & 0xFFu) << 16) |
                     ((c & 0xFFu) << 8)  |  (d & 0xFFu));
    }
    return 0;
}
