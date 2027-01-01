/*
 * snmp.h — a small SNMP client for switches: version 2c, and version 3 with a password (SHA-1 or
 * SHA-256) and encryption (AES-128). Reads values and tables, writes one number.
 */
#ifndef ASHWIRE_SNMP_H
#define ASHWIRE_SNMP_H

#include <stddef.h>
#include <stdint.h>

#define SNMP_OID_MAX 48

typedef struct {
    char host[64];
    int  port;                 /* 0 = 161 */
    int  version;              /* 2 or 3 */
    char community[64];        /* version 2c */
    char user[64];             /* version 3 */
    int  sha256;               /* 0 = SHA-1, 1 = SHA-256 */
    char auth_pass[64];        /* 8 characters or more */
    char priv_pass[64];        /* "" = not encrypted */
    char context[40];          /* version 3, "vlan-20" on Cisco switches */
    int  timeout_ms;           /* for each of three tries; 0 = 1500 */
} SnmpTarget;

typedef struct { uint32_t id[SNMP_OID_MAX]; int n; } SnmpOid;

enum { SNMP_NUMBER = 2, SNMP_TEXT = 4, SNMP_IS_OID = 6, SNMP_IP = 0x40, SNMP_COUNTER = 0x41, SNMP_GAUGE = 0x42,
       SNMP_TICKS = 0x43, SNMP_COUNTER64 = 0x46, SNMP_NOTHING = 0x80 };
typedef struct {
    SnmpOid  oid;
    int      type;
    long long num;
    SnmpOid  ref;              /* SNMP_IS_OID */
    uint8_t  text[256];        /* NUL behind it */
    int      len;
} SnmpVar;

typedef struct SnmpSession SnmpSession;

SnmpSession *snmp_open(const SnmpTarget *t, char *err, size_t err_len);
void         snmp_close(SnmpSession *s);
const char  *snmp_error(const SnmpSession *s);
int          snmp_refused(const SnmpSession *s);     /* the last order was answered with a no: nothing has changed */

/* All return 0, or -1 with snmp_error(). A value that does not exist has the type SNMP_NOTHING. */
int snmp_get(SnmpSession *s, const char *oid, SnmpVar *out);
int snmp_set_number(SnmpSession *s, const char *oid, int type, long long value);
/* Every value below `root`, until `each` returns 0 or `max` are read. Returns how many, or -1. */
int snmp_walk(SnmpSession *s, const char *root, int max, int (*each)(const SnmpVar *v, void *arg), void *arg);

int snmp_oid_parse(const char *text, SnmpOid *out);      /* "1.3.6.1.2.1.1.1.0" */

#endif
