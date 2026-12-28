/*
 * lab_client.h — Loopback clients: HTTPS control-plane client and mock endpoint agent
 */
#ifndef ASHWIRE_LAB_CLIENT_H
#define ASHWIRE_LAB_CLIENT_H

#include <stddef.h>

typedef struct {
    int  port;
    char sid[160], csrf[96];
    int  status;              /* HTTP status of the last call   */
    char body[262144];        /* response body of the last call */
} LabApi;

/* Returns HTTP status, or -1 when the server cannot be reached. */
int lab_api(LabApi *a, const char *method, const char *path, const char *json);
/* First-run setup, or login when the admin already exists. 0 on success. */
int lab_api_signin(LabApi *a);

typedef struct LabAgent LabAgent;
typedef struct {
    const char *host, *os, *ip, *mac;
    const char *id, *key;     /* NULL: a stable identity derived from the MAC. "" = send none */
    const char *from;         /* source address of the connection, NULL = 127.0.0.1 */
} LabAgentId;
/* TLS + HMAC handshake exactly as agent/ does it. NULL if refused. */
LabAgent *lab_agent_connect(int port, const char *token, const LabAgentId *id);
/* Reason of the last refusal, "" if there was none. */
const char *lab_agent_refusal(void);
int  lab_agent_send(LabAgent *a, const char *json_line);
void lab_agent_close(LabAgent *a);

#endif
