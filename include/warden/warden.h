/*
 * warden.h — WARDEN Kural Tabanlı Ağ Saldırı Tespit Sistemi (IDS)
 * Port taraması, brute force, flood, ARP zehirlenmesi, kötü amaçlı port
 * ve DNS/broadcast anomalilerini hafif eşik analiziyle tespit eder (Snort
 * mantığı, C ile). v2 (LAN katmanı): akış tablosundan her cihaz için
 * saldırı/kurban skoru ve tehdit durumu üretir (Tehdit Haritası).
 * v3: duz metin kimlik bilgisi (HTTP Basic/FTP/POP3/IMAP/SMTP/Telnet) ve
 * DHCP tabanli rogue DHCP / evil twin tespiti.
 */
#ifndef WARDEN_H
#define WARDEN_H

#include "platform.h"
#include "siphon.h"
#include <stdint.h>
#include <time.h>

/* ========== Sabitler ========== */
#define IDS_MAX_ALERTS         2048    /* dahili alert ring buffer */
#define IDS_MAX_GUI_ALERTS     2048    /* GUI snapshot limiti (aligned with ring) */
#define IDS_MAX_TRACKERS       16384   /* akış/izleme kaydı */
#define IDS_WINDOW_SEC         10      /* eşik penceresi (saniye) */
#define IDS_ALERT_COOLDOWN     60      /* aynı uyarının tekrarı arası (sn) */

/* ===== YAVAŞ (HIZ SINIRLAMALI) TARAMA — UZUN UFUK ======
 * Sorun: 10 sn'lik tumbling pencere yalnız PATLAMA taramayı görür; hız
 * sınırlı tarama (nmap --scan-delay 2s) pencereye 5-6 farklı port bırakıp
 * hiçbir eşiği dolduramaz. Çözüm: kısa pencere korunur, yanına aktivite
 * boşluğu ile kapanan bağımsız UZUN UFUK eklenir (Zeek flow timeout / Snort
 * sfPortscan / Suricata threshold+timeout yaklaşımı).
 * Çift raporlama yok: kısa pencere aynı ufukta tetiklendiyse uzun ufuk susar;
 * gözlem süresi IDS_SCAN_MIN_SPAN_SEC'i geçmelidir. Eşik LONG_UNIQUE=24
 * (8 port/10 sn'lik hızın 300 sn'ye yayılmış karşılığı). */
#define IDS_SCAN_IDLE_GAP_SEC    30    /* son paketten sonra ufuk kapanışı (sn) */
#define IDS_SCAN_LONG_WINDOW_SEC 300   /* uzun ufuk azami ömrü (sn) */
#define IDS_SCAN_MIN_SPAN_SEC    15    /* "yavaş" sayılmak için min gözlem (sn) */
#define IDS_SCAN_LONG_UNIQUE     24    /* uzun ufukta farklı değer eşiği */

/* ========== LAN katmanı sabitleri ========== */
#define IDS_MAX_HOSTS          4096    /* same as MAX_DEVICES */
#define IDS_MAX_INCIDENTS     256
#define IDS_MAX_FLOWS          65536   /* akış tablosu kapasitesi */
#define IDS_FLOW_TIMEOUT       120     /* akış pasif kalınca düşme süresi (sn) */
#define IDS_HOST_TIMEOUT       600     /* host son görülmeden düşme süresi (sn) */

/* Host tehdit bayrakları (IDS_F_*) */
#define IDS_F_SCAN       (1u << 0)     /* port taraması */
#define IDS_F_SWEEP      (1u << 1)     /* ağ taraması / ping sweep */
#define IDS_F_BRUTEFORCE (1u << 2)     /* brute force */
#define IDS_F_FLOOD      (1u << 3)     /* flood / DDoS */
#define IDS_F_MALWARE    (1u << 4)     /* kötü amaçlı yazılım / exploit */
#define IDS_F_ARPSPOOF   (1u << 5)     /* ARP zehirlenmesi / spoof */
#define IDS_F_DNS        (1u << 6)     /* DNS anomalisi */
#define IDS_F_TUNNEL     (1u << 7)     /* DNS tunel / DGA (C2) */
#define IDS_F_CRED       (1u << 8)     /* duz metin kimlik bilgisi sizintisi */
#define IDS_F_DHCP       (1u << 9)     /* rogue DHCP / evil twin / MITM */

/* ========== Trafik Yonu (North-South vs East-West) ========== */
#define IDS_DIR_UNKNOWN  0
#define IDS_DIR_INBOUND  1     /* External -> Internal */
#define IDS_DIR_OUTBOUND 2     /* Internal -> External */
#define IDS_DIR_LATERAL  3     /* Internal -> Internal (East-West) */

/* ========== GUI için düz alert yapısı ========== */
typedef struct {
    char        sig_name[64];
    char        src_ip[46];
    char        dst_ip[46];
    uint16_t    src_port;
    uint16_t    dst_port;
    char        timestamp[32];
    double      score;
    char        severity[16];   /* CRITICAL, HIGH, MEDIUM, LOW */
    char        description[128];
    int         status;         /* IDS_ALERT_STATUS_* (SOC v3 triyaj) */
    char        note[256];      /* analist notu (SOC v3 triyaj) */
    int         port_owner_attacker; /* port sahibi saldirgandir (Meterpreter vb.) */
    /* ---  Risk skoru sistemi --- */
    uint8_t     confidence;     /* 0-100: çok düşük kanıt (0) -> kesinleşmiş tehdit (100) */
    uint8_t     evidence_bits;  /* IDS_EV_* bitleri: hangi kanıtlar birikti */
    char        fp_reason[64];  /* muhtemel false positive ise nedeni */
    /* --- NDR Faz 1: Yon, MITRE ATT&CK, Sensor, Process, Kanit PCAP --- */
    uint64_t    alert_seq;      /* monotonic alert sequence ID (Flight Recorder link) */
    uint8_t     direction;      /* IDS_DIR_* */
    char        mitre_tactic[32];
    char        mitre_id[16];
    char        sensor_id[32];  /* "local", "probe:<name>", "netflow:<r>", "agent:<h>" */
    char        process_name[64];
    uint32_t    process_pid;
    char        username[32];
    char        evidence_pcap[128];
    uint8_t     text_changed;  /* description is newer than the stored record */
    long long   db_id;         /* SQLite warden_alerts.id primary key (0 if unpersisted) */
    unsigned    repeats;       /* the same again, while this alert was open */
    time_t      last_at;       /* when it was seen last */
} IdsGuiAlert;

/* ---  Kanıt bitleri (IDS_EV_*) --- */
#define IDS_EV_THRESHOLD_MET   (1u << 0)  /* eşik aşıldı */
#define IDS_EV_HANDSHAKE_SEEN  (1u << 1)  /* TCP handshake tamamlandı */
#define IDS_EV_REPEATED        (1u << 2)  /* birden fazla kez görüldü */
#define IDS_EV_MULTI_PORT      (1u << 3)  /* çok porta yayıldı */
#define IDS_EV_PAYLOAD_MATCH   (1u << 4)  /* payload imzası eşleşti */
#define IDS_EV_EXTERNAL_SRC    (1u << 5)  /* kaynak internet'ten (daha ciddi) */
#define IDS_EV_CONCLUSIVE      (1u << 7)  /* no ordinary explanation: on a list of known attackers, or it contradicts what is certain */
#define IDS_EV_KNOWN_BAD_PORT  (1u << 6)  /* bilinen kötü amaçlı port */

/* SOC v3 triyaj durumlari */
#define IDS_ALERT_STATUS_NEW       0   /* yeni, incelenmedi */
#define IDS_ALERT_STATUS_REVIEWING 1   /* analist incelemesinde */
#define IDS_ALERT_STATUS_ACK       2   /* kabul edildi / onaylandi */
#define IDS_ALERT_STATUS_FALSEPOS  3   /* yanlis pozitif */
#define IDS_ALERT_STATUS_RESOLVED  4   /* cozuldu / kapatildi (acik sayactan duser) */

/* ========== LAN katmanı: host tehdit kaydı ========== */
typedef struct {
    char        ip[46];             /* okunabilir IP */
    char        hostname[64];       /* DHCP/mDNS/NetBIOS'tan ogrenilen ad */
    uint32_t    ip_raw;             /* ham IP (karşılaştırma için) */
    int         is_gateway;         /* ağ geçidi mi */
    int         is_local;           /* bu makine mi */
    uint32_t    attack_score;       /* 0-100 saldırı skoru */
    uint32_t    victim_score;       /* 0-100 kurban skoru */
    uint64_t    total_sent;         /* gönderilen paket */
    uint64_t    total_recv;         /* alınan paket */
    uint32_t    flows_as_src;       /* kaynak olduğu akış sayısı */
    uint32_t    flows_as_dst;       /* hedef olduğu akış sayısı */
    uint32_t    unique_target_ips;  /* dokunduğu farklı hedef IP */
    uint32_t    unique_target_ports;/* dokunduğu farklı hedef port */
    uint32_t    flags;              /* IDS_F_* bitleri */
    char        top_victim_ip[46];  /* en çok paket gönderdiği hedef */
    char        top_attacker_ip[46];/* en çok paket aldığı kaynak */
    time_t      last_seen;
    char        status[24];         /* TEMIZ / SUPHELI / SALDIRGAN / KRITIK SALDIRGAN */
} IdsHostThreat;

/* GUI için host tehdit anlık görüntüsü (skora göre sıralı) */
typedef struct {
    int         count;              /* entries in hosts[], highest scores first */
    int         active_hosts;       /* devices seen, may be more than count */
    int         total_flows;        /* aktif akış sayısı */
    time_t      window_start;
    IdsHostThreat hosts[IDS_MAX_HOSTS];
} IdsHostThreatSnapshot;

/* ========== IDS durumu (GUI erişimi için global) ========== */
typedef struct {
    int         running;
    int         rule_count;         /* aktif kural sayısı */
    uint64_t    total_pkts_processed;
    uint64_t    total_alerts;
    int         active_trackers;    /* anlık takip edilen akış sayısı */
    uint32_t    active_flows;       /* LAN katmanı: aktif akış sayısı */
    uint32_t    host_count;         /* LAN katmanı: izlenen host sayısı */
    uint32_t    incident_count;     /* SOC v3: korelasyonlu olay sayısı */
    /* ---  Adaptif cooldown & dedup --- */
    uint64_t    suppressed_fps;     /* bastırılan false positive uyarı sayısı */
} IdsAgent;

extern IdsAgent g_ids;      /* belongs to WARDEN's lock; elsewhere take a copy: */
void ids_get_state(IdsAgent *out);
void ids_demo_count_packet(void);

/* ========== API ========== */
void ids_init(void);
void ids_cleanup(void);

/* Sprint 2: canli uyari akisi (headless streaming / SIEM). Callback
 * ids_raise_alert_ev() tarafindan kilit BIRAKILDIKTAN sonra cagrilir;
 * seq monoton artan (1,2,3...) uyari numarasidir. NULL = kapatir. */
typedef void (*ids_alert_cb_t)(const IdsGuiAlert *alert, uint64_t seq,
                               void *user);
void     ids_register_alert_cb(ids_alert_cb_t cb, void *user);
/* Sprint 3: ek uyari dinleyicisi (fligt recorder / kanit PCAP). Mevcut
 * tekli callback'i ezmez; en fazla 4 ek listener. 0 = eklendi, -1 = dolu. */
int      ids_add_alert_listener(ids_alert_cb_t cb, void *user);
void     ids_remove_alert_listener(ids_alert_cb_t cb, void *user);
uint64_t ids_alert_seq(void);
uint64_t ids_alert_revision(void);
uint64_t ids_restored_max_seq(void);
/* Harici kural + IOC dosyalarini yeniden yukler; guncel kural sayisini doner */
int      ids_rules_reload(void);

/* Yakalanan her paket için çağrılır (full_monitor callback'inden).
 * pkt->raw_data/raw_len (MAX_RAW_SIZE=512) sinirli oldugu icin
 * siphon.c pcap_cb bunun yerine tam kare ile ids_process_packet_raw
 * cagirir; bu fonksiyon geriye uyumlu sarmalayicidir. */
void ids_process_packet(const PacketRecord *pkt);

/* Sprint 2.1: tam kare (caplen) ile besleme — 512 B kirpmasi yok.
 * raw: Ethernet cercevesi (VLAN etiketli olabilir), raw_len: caplen. */
/* The inspection of a packet in three steps, for several threads (siphon/capture_lanes.h). Together
 * they do exactly what ids_process_packet_dlt() does.
 *   ids_intake             one thread, in order: reads the packet, puts fragments and segments together
 *   ids_prepare            any thread, any order: searches it for the texts of all rules, most of the work
 *   ids_process_prepared   one thread, in order: decides
 * `raw` has to stay where it is until the last step. */
typedef struct IdsPrepared IdsPrepared;
IdsPrepared *ids_prepared_new(void);
void ids_prepared_free(IdsPrepared *q);
void ids_intake(IdsPrepared *q, int dlt, const PacketRecord *pkt, const uint8_t *raw, int raw_len, int forged);
void ids_prepare(IdsPrepared *q);
void ids_process_prepared(const IdsPrepared *q, const PacketRecord *pkt, int forged);

void ids_process_packet_raw(const PacketRecord *pkt, const uint8_t *raw, int raw_len);
/* Faz 1: Datalink-bilincli besleme (DLT_EN10MB=1, DLT_LINUX_SLL=113, DLT_LINUX_SLL2=276) */
void ids_process_packet_dlt(int dlt, const PacketRecord *pkt, const uint8_t *raw, int raw_len);
/* The same for a frame that came in from the network with the MAC address of this sensor. */
/* Stores alerts on a thread of its own from now on, until ids_cleanup(). */
int  ids_writer_start(void);
void ids_writer_flush(void);

int  ids_address_shared(const char *ip, const char *site);

/* Servers that other devices depend on, learned from the traffic. */
typedef struct { char ip[46], role[40]; } IdsInfraInfo;
int ids_infra_list(IdsInfraInfo *out, int max);
int ids_infra_role(const char *ip, char *role, size_t sz);      /* 1 = it is one */

/* After the last packet of a file. */
void ids_settle(double last_ts);
void ids_process_forged_dlt(int dlt, const PacketRecord *pkt, const uint8_t *raw, int raw_len);
/* Faz 1: Cozulmus TLS 1.3/1.2 uygulama verisini WARDEN imza/L7 motoruna besle */
void ids_process_decrypted_payload(const char *src_ip, const char *dst_ip,
                                   uint16_t src_port, uint16_t dst_port,
                                   int is_client_to_server,
                                   const uint8_t *payload, int payload_len);

/* GUI snapshot: son IDS_MAX_GUI_ALERTS uyarıyı düz diziye kopyalar */
int  ids_get_alerts_snapshot(IdsGuiAlert *out, int max_count);
/* Alerts nobody marked as a false alarm. Every screen shows this number. */
typedef struct { int critical, high, medium, low, total, hidden; } IdsOpenAlerts;   /* hidden: doubtful ones, not in the total */
void ids_get_open_alerts(IdsOpenAlerts *out);
/* More speaks against it than for it. */
int  ids_alert_doubtful(const IdsGuiAlert *a);
/* Doubtful alerts are neither listed nor counted, until somebody switches this off. Kept. */
#define IDS_HIDE_DOUBTFUL "warden_hide_doubtful"
int  ids_hides_doubtful(void);
void ids_hide_doubtful(int on);
void ids_clear_alerts(void);
void ids_purge_alerts(void);

/* Tek bir uyariyi dizinden veya seq ile sil (1=basarili) */
int  ids_remove_alert(int index);
int  ids_remove_alert_by_seq(uint64_t seq);

/* MAC/IP bağlamı: ARP zehirlenmesi tespiti ve self-origin uyari
 * bastirmasi icin gateway/kendi MAC ve yerel IP bilgisi */
/* The MAC address of the router. The first one is learned; a later change is reported and is not
 * believed until an administrator says so. */
enum {
    IDS_GW_OK = 0,
    IDS_GW_CHANGED = 1,     /* changed while we watched: the old one stays in force */
    IDS_GW_ADOPTED = 2      /* was another one at the last start: in force, but not confirmed */
};
typedef struct {
    int    state;
    time_t since;
    char   ip[46];
    char   mac[18];          /* in force */
    char   trusted_mac[18];  /* confirmed */
    char   new_mac[18];      /* the one in question; empty when state is IDS_GW_OK */
} IdsGatewayState;
void ids_get_gateway_state(IdsGatewayState *out);
/* The answer for new_mac. 0, or -1 when nobody asked about it. */
int  ids_gateway_decide(const char *mac, int is_router);

void ids_set_mac_context(const char *local_mac, const char *gateway_mac,
                         const char *gateway_ip, const char *local_ip);

/* ========== LAN katmanı API ========== */
/* Tehdit Haritası: aktif hostları saldırı skoruna göre sıralı kopyalar */
int  ids_get_host_threat_snapshot(IdsHostThreatSnapshot *out);

/* Faz 3: Gercek 5-tuple aktif akis anlik goruntusu (ashwire-probe delta ihraci icin) */
typedef struct {
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint64_t pkt_count;
    uint64_t byte_count;
    time_t   last_seen;
} IdsFlowSnapshot;

int  ids_get_flows_snapshot(IdsFlowSnapshot *out, int max_count);
/* 1 = the device's own traffic was analysed in the last 24 h. Broadcasts and
 * traffic with this machine do not count: those are seen from every device,
 * also when the switch hides everything else. */
int  ids_host_traffic_seen(const char *ip);
/* Frames the device sent by itself (IP, ARP requests; not ARP replies). Grows
 * while the device is awake. Captured traffic only, not what agents report. */
uint32_t ids_host_sent_count(const char *ip);
/* Akış tablosu + host skorlarını sıfırlar */
void ids_clear_host_data(void);
/* Kapsam CIDR'i: "192.168.1.0/24" — verilmezse özel ağ aralıkları kullanılır */
void ids_set_network_range(const char *cidr);
/* More networks of the site, in host byte order (networks.h). Replaces those of the last call. */
#define IDS_MORE_NETS 64
void ids_set_more_networks(const uint32_t *base, const uint32_t *mask, int n);
int  ids_ip_in_more_networks(uint32_t ip_host);

/* ========== İzleme kapsamı API ==========
 * GUI'deki izleme listesinin motor kopyası. Boş = hiçbir paket işlenmez;
 * dolu = yalnız listedeki IP'lere ait paketler işlenir. */
#define IDS_SCOPE_MAX 8192
void ids_scope_set(const char *ips[], int n);
void ids_scope_clear(void);
/* Sprint 3: kapsam listesinden bagimsiz TUM IPv4/ARP paketlerini isle
 * (offline PCAP replay icin). 1 = acik, 0 = normal liste kurali. */
void ids_scope_set_allow_all(int enable);

/* ===== Uzun ufuk (yavaş tarama) kalibrasyon kancası ======
 * Yalnızca testlerin boşluk-sıfırlama ve min gözlem süresini gerçek zamanda
 * beklemeden kanıtlaması içindir; üretimde header sabitleri kullanılır.
 * 0/negatif verilen alan DEĞİŞTİRİLMEZ (kısmi güncelleme güvenli). */
void ids_set_scan_window_params(int idle_gap_sec, int max_window_sec,
                                int min_span_sec, int long_unique_thr);
void ids_get_scan_window_params(int *idle_gap_sec, int *max_window_sec,
                                int *min_span_sec, int *long_unique_thr);

/* ========== SOC v3: korelasyonlu olay + triyaj API ========== */
typedef struct {
    char        attacker_ip[46];
    char        victim_ip[46];
    uint32_t    alert_count;        /* çiftteki toplam uyarı */
    uint32_t    flags;              /* IDS_F_* birleşimi */
    int         killchain;          /* 1=keşif 2=sızma 3=C2/etki */
    char        worst_severity[16];
    double      max_score;
    char        last_sig[64];
    time_t      first_seen;
    time_t      last_seen;
    uint64_t    order;              /* grows with every update: tells apart what one second brought */
} IdsIncident;

int  ids_get_incidents_snapshot(IdsIncident *out, int max_count);

/* ========== Faz 2: Graph-Based Attack Storylines & MITRE ATT&CK 14-Tactic Heatmap ========== */
#define IDS_MAX_STORYLINES     64
#define IDS_STORY_MAX_HOSTS    64      /* one attacker can reach a whole floor */
#define IDS_STORY_MAX_HOPS     32
#define IDS_MITRE_TACTIC_COUNT 15
const char *ids_mitre_tactic_name(int i);

typedef struct {
    char     src_ip[46];
    char     dst_ip[46];
    char     sig[64];
    char     tactic[32];
    char     mitre_id[16];
    char     severity[16];
    time_t   first_ts;
    time_t   ts;                    /* last time this step was seen */
} IdsStoryHop;

typedef struct {
    uint32_t    story_id;
    char        root_attacker[46];
    char        hosts[IDS_STORY_MAX_HOSTS][46];
    int         host_count;
    int         hosts_more;         /* 1 = further devices did not fit */
    IdsStoryHop hops[IDS_STORY_MAX_HOPS];
    int         hops_dropped;       /* 1 = older steps made room for newer ones */
    int         hop_count;
    uint32_t    tactic_mask;
    int         tactic_count;
    int         killchain;          /* 1=Recon/Discovery, 2=Exploit/Lateral, 3=C2/Exfil/Impact */
    uint32_t    alert_count;
    char        worst_severity[16];
    double      max_score;
    time_t      first_seen;
    time_t      last_seen;
    char        narrative[256];
} IdsStoryline;

typedef struct {
    char     id[12];                /* TA0043 .. TA0040 */
    char     name[32];              /* Official ATT&CK tactic name */
    int      builtin_rules;         /* WARDEN built-in detectors mapped to this tactic */
    int      ext_rules;             /* Live enabled Suricata rules mapped to this tactic */
    int      alert_count;           /* Live alerts in buffer for this tactic */
    int      crit_count;            /* Live CRITICAL/HIGH alerts for this tactic */
    char     coverage[16];          /* "STRONG" | "PARTIAL" | "BLIND_SPOT" */
} IdsMitreTacticCell;

int  ids_get_storylines_snapshot(IdsStoryline *out, int max_count);
int  ids_get_mitre_heatmap(IdsMitreTacticCell *out, int max_count);

int  ids_set_alert_status(int index, int status);
int  ids_set_alert_note(int index, const char *note);
int  ids_set_alert_status_by_seq(uint64_t seq, int status);
int  ids_set_alert_note_by_seq(uint64_t seq, const char *note);
/* Restore persisted recent alerts from SQLite on startup without duplicating rows */
int  ids_restore_from_storage(int days_back);

/* NDR Faz 1: Direction, MITRE ATT&CK, Evidence PCAP backfill & Remote Sensor Ingestion */
const char *ids_direction_name(uint8_t dir);
uint8_t     ids_classify_direction_str(const char *src_ip, const char *dst_ip);
void        ids_lookup_mitre(const char *sig_name, char *tactic_out, size_t tsz,
                             char *id_out, size_t isz);
int         ids_attach_evidence(uint64_t alert_seq, const char *pcap_path);
int         ids_ingest_remote_alert(const IdsGuiAlert *remote);

/* Periodic outbound connections. Regular timing alone is what every update
 * checker does, so it is only LOW; independent evidence raises the level. */
#define IDS_BEACON_TIMING     1   /* LOW:    regular timing, nothing else */
#define IDS_BEACON_SUSPICIOUS 2   /* MEDIUM: TLS without a server name, or a Tor exit */
#define IDS_BEACON_C2         3   /* HIGH:   threat list match, or the device has another serious alert */
/* Feed one connection. Keeps a single alert row per connection and level.
 * domain: NULL = not known, "" = a complete TLS handshake without a name. */
void        ids_observe_beacon(const char *src_ip, const char *dst_ip,
                               uint16_t src_port, uint16_t dst_port, double ts,
                               uint32_t bytes, const char *domain);
/* Upload volume reported by an agent ("agent:...") or a router (any other id).
 * Judged against the device's own busiest day once a destination received a
 * large amount today. 1 = new alert. */
int         ids_observe_upload(const char *sensor_id, const char *src_ip,
                               const char *dst_ip, uint16_t src_port,
                               uint16_t dst_port, uint64_t bytes);

/* One finished flow as a router describes it. Feeds the upload volume and, unless
 * the router looks at some packets only and so misses most connections, the
 * periodic connection and slow scan rules. 1 = new upload alert. */
typedef struct {
    const char *src_ip, *dst_ip;
    uint16_t    src_port, dst_port;
    uint8_t     proto;
    int         tcp_flags;     /* all flags of the flow together, -1 = not reported */
    int         sampled;
    double      start, end;    /* Unix time */
    uint64_t    bytes;         /* sent by src */
} IdsFlowRecord;
int         ids_observe_flow_record(const char *sensor_id, const IdsFlowRecord *f);
/* Write updated descriptions to the stored records. */
void        ids_save_changed_rows(void);
void        ids_ingest_remote_flow(const char *sensor_id, const char *src_ip,
                                   const char *dst_ip, uint16_t src_port,
                                   uint16_t dst_port, uint8_t proto,
                                   uint64_t pkt_count, uint64_t byte_count);

/* NDR Faz 3: Persistent False-Positive Suppression / Whitelist (exact IP or CIDR + optional TTL) */
typedef struct {
    long long id;
    char      sig_pattern[64];
    char      host_ip[46];
    char      extra[64];
    char      reason[96];
    time_t    created_at;
    time_t    expires_at; /* 0 = permanent */
} IdsSuppressRule;

long long ids_suppress_add(const char *sig_pattern, const char *host_ip,
                           const char *extra, const char *reason);
long long ids_suppress_add_ttl(const char *sig_pattern, const char *host_ip,
                               const char *extra, const char *reason,
                               int ttl_sec);
int       ids_suppress_remove(long long id);
int       ids_suppress_list(IdsSuppressRule *out, int max);
int       ids_suppress_count(void);
void      ids_suppress_reload(void);
int       ids_is_suppressed(const char *sig_name, const char *src_ip,
                            const char *dst_ip, const char *desc);

/* Demo modu tohumlama API */
void ids_demo_seed_alert(const IdsGuiAlert *a);
void ids_demo_seed_host(const char *ip, const char *hostname,
                        uint32_t attack_score, uint32_t victim_score,
                        uint64_t sent_pkts, uint64_t recv_pkts,
                        uint32_t flows_as_src, uint32_t flows_as_dst,
                        uint32_t unique_target_ips, uint32_t unique_target_ports,
                        uint32_t flags);
void ids_demo_seed_flow(const char *src_ip, const char *dst_ip,
                        uint16_t src_port, uint16_t dst_port,
                        uint8_t proto, uint64_t pkt_count, uint64_t byte_count);
void ids_demo_seed_incident(const char *attacker_ip, const char *victim_ip,
                            uint32_t alert_count, uint32_t flags, int killchain,
                            const char *worst_severity, double max_score,
                            const char *last_sig, time_t first_seen, time_t last_seen);
void ids_demo_set_stats(uint64_t pkts, uint64_t alerts, int trackers,
                        uint32_t active_flows, uint32_t host_count,
                        uint64_t suppressed_fps);

/* Faz 4: Virtual clock (for offline PCAP replay) & isolated sandbox mode */
void ids_set_virtual_clock(double ts_sec);
/* begin/yield/end run on one thread, one sandbox at a time. Live detection
 * waits while the sandbox works, so call yield every few milliseconds
 * (it costs nothing when no live thread is waiting).
 * begin returns -1 if memory ran out. */
int  ids_sandbox_begin(IdsGuiAlert *sink, int sink_cap, int *sink_count);
void ids_sandbox_yield(void);
void ids_sandbox_end(void);

#endif /* WARDEN_H */






