/*
 * utils.h — Core time & IPv4 formatting helpers
 */
#ifndef UTILS_H
#define UTILS_H

void time_now_hms(char *buf, int len);
int  ip_to_int(const char *ip);

#endif /* UTILS_H */
