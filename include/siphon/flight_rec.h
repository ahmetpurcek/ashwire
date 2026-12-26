/*
 * flight_rec.h — SIPHON Rolling PCAP Flight Recorder (Sprint 3)
 *
 * Bellekte son N saniyelik (varsayilan 60 sn / 64 MB) dairesel ham paket
 * tamponu tutar. WARDEN KRITIK veya YUKSEK alarm urettiginde alarmdan
 * 30 sn oncesi ve 60 sn sonrasini kapsayan kareleri (saldirgan + kurban
 * IP ciftine ait) ~/.local/share/ashwire/evidence/alert_<seq>.pcap
 * dosyasina muhurler.
 */
#ifndef FLIGHT_REC_H
#define FLIGHT_REC_H

#include "platform.h"
#include "warden.h"
#include <stdint.h>

#define FLIGHT_REC_DEFAULT_SECS   60
#define FLIGHT_REC_DEFAULT_BYTES  (64u * 1024u * 1024u)
#define FLIGHT_REC_PRE_SECS       30
#define FLIGHT_REC_POST_SECS      60

/* Kanit PCAP dosyasi yazildiginda cagrilir (kilit DISINDA). */
typedef void (*flight_evidence_cb_t)(uint64_t alert_seq, const char *path,
                                     void *user);

void flight_rec_init(void);
void flight_rec_cleanup(void);
int  flight_rec_active(void);

/* Canli yakalama thread'inden her kare icin cagrilir. */
void flight_rec_push(const unsigned char *frame, int caplen, int orig_len,
                     double ts, int dlt);

/* ids_add_alert_listener() ile kayit edilen alarm dinleyicisi. */
void flight_rec_on_alert(const IdsGuiAlert *alert, uint64_t seq, void *user);

/* Pencere ayarlari (varsayilan 30/60; testler icin kisaltilabilir). */
void flight_rec_set_window_sec(int pre_sec, int post_sec);
void flight_rec_get_window_sec(int *pre_sec, int *post_sec);
void flight_rec_set_evidence_cb(flight_evidence_cb_t cb, void *user);

const char *flight_rec_last_evidence_path(void);
int  flight_rec_evidence_count(void);
int  flight_rec_pending_count(void);
int  flight_rec_flush_pending(void);

/* Faz 3: On-demand PCAP snapshot from rolling Flight Recorder ring (filter_ip NULL/"" = all traffic).
 * Returns 0 on success and writes packet count to *pkts_out; returns -1 if empty or write error. */
int  flight_rec_dump_ondemand(const char *filter_ip, int window_sec,
                              const char *out_path, uint32_t *pkts_out);

#endif /* FLIGHT_REC_H */
