/*
 * object_export.h — HTTP & SMB2 File Carving (Export Objects) for SIPHON
 */
#ifndef ASHWIRE_OBJECT_EXPORT_H
#define ASHWIRE_OBJECT_EXPORT_H

#include "siphon.h"
#include <stddef.h>

#define OBJ_EXPORT_MAX_OBJECTS 256
#define OBJ_EXPORT_MAX_BYTES   (4u * 1024u * 1024u)

typedef struct {
    int            packet_no;
    char           protocol[16];     /* "HTTP" or "SMB2" */
    char           src_ip[MAX_IP_LEN];
    char           dst_ip[MAX_IP_LEN];
    char           filename[128];
    char           content_type[64];
    unsigned char *data;
    size_t         size;
} CarvedObject;

typedef struct {
    CarvedObject *items;
    int           count;
    int           cap;
} CarvedObjectList;

int  object_export_scan_packets(const PacketRecord *pkts, int count,
                                CarvedObjectList *out);
int  object_export_save_one(const CarvedObject *obj, const char *dest_dir,
                            char *saved_path, size_t path_sz);
int  object_export_save_all(const CarvedObjectList *list, const char *dest_dir,
                            int *saved_count);
void object_export_free(CarvedObjectList *list);

#endif /* ASHWIRE_OBJECT_EXPORT_H */
