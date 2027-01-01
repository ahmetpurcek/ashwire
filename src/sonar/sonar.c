/*
 * sonar.c — SONAR Stealth Advanced Port Scanner
 * IDS/IPS Evasion, Akıllı Gürültü Yönetimi, Servis / Zafiyet Tespiti
 * 
 * Özellikler:
 *  - Rastgele gecikme + jitter ile IDS atlatma
 *  - Source port randomization (her paket farklı port)
 *  - IP TTL randomization (pattern oluşmasını engelle)
 *  - Fragmentasyon desteği (IP fragment)
 *  - Decoy scan (sahte kaynak IP'ler)
 *  - AF_PACKET L2 gönderim + MAC spoofing
 *  - Genel IP fragmentasyonu (tüm raw scan type'ları)
 *  - ACK scan ile firewall rule mapping / Window scan
 *  - UDP ve IP protocol scan (ICMP dinleme ile)
 *  - Banner grab + servis fingerprint
 *  - SSL/TLS algılama
 *  - Zafiyet veritabanı (built-in CVE lookup)
 *  - T0-T5 timing template + token-bucket pacing + adaptif RTT timeout
 */
#include "sonar.h"
#include "hands_off.h"
#include "demo.h"
#include "service_probe.h"
#include "cve_db.h"
#include "audit_probe.h"
#include "slot_index.h"
#include "storage.h"
#include "notifier.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <math.h>
#include <stdint.h>
#include <stdatomic.h>
#include <ctype.h>
#include <limits.h>

#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#define SOCKET int
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define closesocket close


/* ========== TCP Flag Sabitleri ========== */
#define TF_FIN 0x01
#define TF_SYN 0x02
#define TF_RST 0x04
#define TF_PSH 0x08
#define TF_ACK 0x10
#define TF_URG 0x20
#define TF_ECE 0x40
#define TF_CWR 0x80

/* ========== Servis Veritabanı (genişletilmiş) ========== */
typedef struct {
    int port;
    const char *name;
    const char *default_product;
    int is_ssl_default;    /* varsayılan olarak SSL/TLS mi */
} SvcEntry;

static const SvcEntry g_services[] = {
    /* Well-known IANA ports (1-1023) */
    {7,"echo",NULL,0},{9,"discard",NULL,0},{13,"daytime",NULL,0},
    {17,"qotd",NULL,0},{19,"chargen",NULL,0},{20,"ftp-data",NULL,0},
    {21,"ftp","vsftpd",0},{22,"ssh","OpenSSH",0},{23,"telnet","Telnet",0},
    {25,"smtp","Postfix",0},{37,"time",NULL,0},{42,"nameserver",NULL,0},
    {43,"whois",NULL,0},{49,"tacacs",NULL,0},{53,"dns","BIND",0},
    {67,"dhcp-server",NULL,0},{68,"dhcp-client",NULL,0},{69,"tftp",NULL,0},
    {70,"gopher",NULL,0},{79,"finger",NULL,0},{80,"http","Apache httpd",0},
    {81,"http-alt",NULL,0},{88,"kerberos",NULL,0},{102,"iso-tsap",NULL,0},
    {110,"pop3","Dovecot",0},{111,"rpcbind",NULL,0},{113,"ident",NULL,0},
    {119,"nntp",NULL,0},{123,"ntp","ntpd",0},{135,"msrpc","Microsoft RPC",0},
    {137,"netbios-ns",NULL,0},{138,"netbios-dgm",NULL,0},
    {139,"netbios-ssn","Samba",0},{143,"imap","Dovecot",0},
    {161,"snmp","net-snmp",0},{162,"snmp-trap",NULL,0},{177,"xdmcp",NULL,0},
    {179,"bgp",NULL,0},{194,"irc",NULL,0},{199,"smux",NULL,0},
    {264,"bgmp",NULL,0},{389,"ldap","OpenLDAP",0},{427,"svrloc",NULL,0},
    {443,"https","Apache httpd",1},{445,"microsoft-ds","Samba",0},
    {464,"kpasswd",NULL,0},{465,"smtps","Postfix",1},{500,"isakmp",NULL,0},
    {502,"modbus","Modbus",0},{512,"exec",NULL,0},{513,"login",NULL,0},
    {514,"syslog","rsyslog",0},{515,"printer","CUPS",0},{520,"rip",NULL,0},
    {546,"dhcpv6-client",NULL,0},{547,"dhcpv6-server",NULL,0},
    {548,"afp","Apple File Sharing",0},{554,"rtsp",NULL,0},
    {563,"nntps",NULL,1},{587,"submission","Postfix",0},
    {593,"http-rpc-epmap",NULL,0},{623,"ipmi","ASF/RMCP",0},
    {631,"ipp","CUPS",0},{636,"ldaps","OpenLDAP",1},{646,"ldp",NULL,0},
    {830,"netconf-ssh",NULL,0},{853,"domain-s",NULL,1},{860,"iscsi",NULL,0},
    {873,"rsync","rsyncd",0},{901,"samba-swat","Samba SWAT",0},
    {902,"vmware-auth","VMware",0},{989,"ftps-data",NULL,1},
    {990,"ftps",NULL,1},{992,"telnets",NULL,1},{993,"imaps","Dovecot",1},
    {995,"pop3s","Dovecot",1},
    /* Registered & critical enterprise / database / cloud / ICS ports */
    {1080,"socks","SOCKS",0},{1099,"rmiregistry",NULL,0},
    {1194,"openvpn","OpenVPN",0},{1433,"ms-sql-s","Microsoft SQL Server",0},
    {1434,"ms-sql-m",NULL,0},{1521,"oracle","Oracle DB",0},
    {1645,"radius",NULL,0},{1701,"l2tp",NULL,0},{1723,"pptp",NULL,0},
    {1812,"radius",NULL,0},{1813,"radius-acct",NULL,0},
    {1883,"mqtt","Mosquitto",0},{1900,"upnp",NULL,0},
    {2000,"cisco-sccp",NULL,0},{2049,"nfs","NFS",0},
    {2181,"zookeeper","ZooKeeper",0},{2222,"ssh-alt","OpenSSH",0},
    {2375,"docker","Docker",0},{2376,"docker-s","Docker",1},
    {2379,"etcd-client","etcd",0},{2380,"etcd-server","etcd",0},
    {2404,"iec-104",NULL,0},{3000,"http-alt","Grafana/Node",0},
    {3128,"squid-http","Squid",0},{3260,"iscsi-target",NULL,0},
    {3268,"globalcatLDAP",NULL,0},{3269,"globalcatLDAPssl",NULL,1},
    {3306,"mysql","MySQL",0},{3389,"ms-wbt-server","RDP",0},
    {3690,"svn","Subversion",0},{4000,"http-alt",NULL,0},
    {4222,"nats","NATS",0},{4369,"epmd",NULL,0},{4444,"krb524",NULL,0},
    {4500,"nat-t-ike",NULL,0},{4786,"cisco-smart-install",NULL,0},
    {4840,"opcua",NULL,0},{5000,"http-alt","UPnP/Registry",0},
    {5060,"sip",NULL,0},{5061,"sips",NULL,1},{5353,"mdns",NULL,0},
    {5355,"llmnr",NULL,0},{5432,"postgresql","PostgreSQL",0},
    {5601,"kibana","Kibana",0},{5671,"amqps","RabbitMQ",1},
    {5672,"amqp","RabbitMQ",0},{5900,"vnc","VNC",0},
    {5901,"vnc-1","VNC",0},{5984,"couchdb","CouchDB",0},
    {5985,"wsman","WinRM",0},{5986,"wsmans","WinRM",1},
    {6000,"x11","X11",0},{6379,"redis","Redis",0},
    {6443,"kubernetes-api","Kubernetes",1},{6667,"irc",NULL,0},
    {7001,"weblogic","WebLogic",0},{7077,"spark",NULL,0},
    {7474,"neo4j","Neo4j",0},{7687,"bolt","Neo4j",0},
    {8000,"http-alt",NULL,0},{8008,"http-alt",NULL,0},
    {8009,"ajp13","Apache Tomcat",0},{8080,"http-proxy",NULL,0},
    {8081,"http-alt",NULL,0},{8086,"influxdb","InfluxDB",0},
    {8088,"radan-http",NULL,0},{8161,"activemq","ActiveMQ",0},
    {8200,"vault","HashiCorp Vault",0},{8443,"https-alt",NULL,1},
    {8500,"consul","Consul",0},{8834,"nessus","Nessus",1},
    {8883,"secure-mqtt","Mosquitto",1},{8888,"http-alt",NULL,0},
    {9000,"cslistener","SonarQube/PHP-FPM",0},{9001,"tor-orport",NULL,0},
    {9042,"cassandra","Cassandra",0},{9090,"prometheus","Prometheus",0},
    {9092,"kafka","Kafka",0},{9100,"jetdirect",NULL,0},
    {9200,"elasticsearch","Elasticsearch",0},{9300,"elasticsearch-node",NULL,0},
    {9418,"git","Git",0},{9443,"https-alt",NULL,1},
    {10000,"snet-sensor-mgmt","Webmin",0},{10250,"kubelet","Kubernetes",1},
    {11211,"memcache","Memcached",0},{15672,"rabbitmq-mgmt","RabbitMQ",0},
    {20000,"dnp","DNP3",0},{27017,"mongodb","MongoDB",0},
    {27018,"mongodb-shard","MongoDB",0},{28017,"mongodb-http",NULL,0},
    {33060,"mysqlx","MySQL",0},{47808,"bacnet","BACnet",0},
    {50000,"ibm-db2","SAP/DB2",0},{51820,"wireguard","WireGuard",0},
    {0, NULL, NULL, 0}
};

/* Offline CVE veritabanı artık src/sonar/cve_db.c + assets/cve_db.tsv modülündedir. */

/* ============================================================
 *  YENİ TARAMA MOTORU
 *  Tek global sonuç yerine hedef başına kayıt; her kayıt kendi
 *  mutex'ine sahiptir. PortScanResults artık kopyalanabilir bir
 *  anlık görüntüdür (içinde mutex yoktur).
 * ============================================================ */

#define PS_ERR(fmt, ...) \
    do { if (err && err_sz) snprintf(err, err_sz, fmt, ##__VA_ARGS__); } while (0)

/* ---------- Çözülmüş timing parametreleri ---------- */
typedef struct {
    int    threads;            /* hedef başına worker sayısı */
    int    min_delay_ms;
    int    max_delay_ms;
    int    jitter_percent;
    int    max_retransmits;
    double timeout_mult;       /* PS_TIMEOUT_BASE çarpanı */
    int    min_timeout_ms;
    int    min_rate;           /* paket/sn alt sınır (0 = yok) */
    int    max_rate;           /* paket/sn üst sınır (0 = sınırsız) */
    const char *name;
} PsTiming;

/* ---------- Hedef başına sonuç kaydı ---------- */
typedef struct PsTargetRecord {
    char              target_ip[MAX_IP_LEN];
    int               is_ipv6;
    uint32_t          ip_addr;          /* ağ byte sırası (IPv4) */
    struct in6_addr   ip6_addr;         /* ağ byte sırası (IPv6) */
    platform_mutex_t  lock;             /* yalnız data alanını korur */
    platform_mutex_t  rtt_lock;         /* SRTT/RTTVAR istatistiği */
    PortScanResults   data;
    double            srtt_ms;
    double            rttvar_ms;
    int               rtt_samples;
    _Atomic int       cancel;
    _Atomic long long packets_sent;
    _Atomic int       decoys_sent;
    struct PsTargetRecord *next, *hash_next;
} PsTargetRecord;

/* ---------- Oturum (değişmez tarama parametreleri) ---------- */
typedef struct {
    char (*ips)[MAX_IP_LEN];   /* hedef IP kopyaları */
    PsTargetRecord **recs;     /* yalnız bu oturuma ait hedefler (upsert mevcutları korur) */
    int             target_count;
    PortScanType    type;
    int            *ports;
    int             port_count;
    ScanConcurrencyMode mode;
    StealthConfig   stealth;
} SessionData;

typedef enum {
    PS_TCP_SYN = 0,
    PS_TCP_FIN,
    PS_TCP_NULL,
    PS_TCP_XMAS,
    PS_TCP_MAIMON,
    PS_TCP_ACK,
    PS_TCP_WINDOW
} PsTcpMode;

/* ---------- Worker ---------- */
typedef struct {
    PsTargetRecord     *rec;
    const SessionData  *sd;
    PsTiming            tm;
    const int          *ports;      /* paylaşılan, salt okunur */
    int                 start;
    int                 count;
    int                 nthreads;
    uint32_t            seed;       /* worker'a özel PRNG */
    int                 raw_send;   /* IPPROTO_RAW */
    int                 raw_tcp;    /* IPPROTO_TCP dinleme */
    int                 icmp;       /* IPPROTO_ICMP dinleme */
    int                 l2;         /* AF_PACKET */
    int                 l2_ready;
    struct sockaddr_ll l2_addr;
    uint32_t            src_ip;
    uint8_t             src_mac[6];
    uint8_t             spoof_mac[6];
    uint8_t             dst_mac[6];
    int                 degraded;   /* PS_DEGRADE_* (worker yerel) */
} PsWorker;

/* Decoy + gerçek paket gönderim işi */
typedef struct {
    uint32_t src;
    uint16_t sport;
    int      real;
} PsJob;

/* ---------- Token bucket pacer ---------- */
typedef struct {
    platform_mutex_t lock;
    double  rate;          /* paket/sn; 0 = sınırsız */
    double  tokens;
    double  burst;
    double  last_ms;
    long long sent;
    double  win_start_ms;
    double  measured_pps;
} PsRateLimiter;

/* ---------- Global durum ---------- */
static StealthConfig    g_stealth = STEALTH_CONFIG_DEFAULT;
static platform_mutex_t g_cfg_lock;
static int              g_initialized = 0;

static PsTargetRecord  *g_targets = NULL;
static PsTargetRecord  *g_targets_tail = NULL;
#define PS_TARGET_BUCKETS 4096
static PsTargetRecord  *g_target_hash[PS_TARGET_BUCKETS];
static int              g_target_count = 0;
static platform_mutex_t g_targets_lock;

static _Atomic int       g_session_running = 0;
static _Atomic int       g_session_cancel = 0;
static platform_thread_t g_session_thread;
static int               g_session_thread_valid = 0;

static PsRateLimiter     g_pacer;

/* Sprint 4: opsiyonel aktif yapilandirma denetimi (varsayilan KAPALI) */
static _Atomic int       g_active_audit = 0;

/* ---------- Zaman / PRNG / matematik ---------- */
static double _get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* rand() thread-safe değildir; her worker kendi xorshift durumunu taşır. */
static uint32_t _rng_next(uint32_t *state) {
    uint32_t x = *state ? *state : 0x9e3779b9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int _rng_range(uint32_t *state, int lo, int hi) {
    if (hi <= lo) return lo;
    return lo + (int)(_rng_next(state) % (uint32_t)(hi - lo + 1));
}

static int _clamp_int(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void _shuffle_ports(int *a, int n, uint32_t *seed) {
    if (n < 2) return;
    for (int i = n - 1; i > 0; i--) {
        int j = (int)(_rng_next(seed) % (uint32_t)(i + 1));
        int t = a[i]; a[i] = a[j]; a[j] = t;
    }
}

static int _cancelled(PsWorker *w) {
    return atomic_load_explicit(&w->rec->cancel, memory_order_relaxed) ||
           atomic_load_explicit(&g_session_cancel, memory_order_relaxed);
}

/* ---------- Timing template tablosu ---------- */
/*
 * Nmap T0-T5 yaklaşımı. threads hedef başına worker sayısıdır; toplam
 * thread PS_THREAD_BUDGET ile sınırlanır. min/max_rate gerçek paket/sn
 * sınırlarıdır (0 = sınırsız). T0/T1'deki gecikmeler bilinçli olarak çok
 * yüksektir; nmap'in paranoid/sneaky davranışına karşılık gelir.
 */
static const PsTiming g_timing[PS_TIMING_LEVELS] = {
    /* threads, min_d,  max_d,  jitter, retry, mult, min_to, min_r, max_r, name */
    {  1, 300000, 300000,  0, 5, 6.00, 1500, 0,    1, "T0 Paranoid"   },
    {  1,  15000,  15000,  0, 3, 4.00, 1000, 0,    2, "T1 Sneaky"     },
    {  2,    400,    400, 10, 2, 2.00,  600, 0,   20, "T2 Polite"     },
    {  4,      0,      0,  0, 1, 1.00,  300, 0,    0, "T3 Normal"     },
    {  8,      0,      0,  0, 1, 0.50,  150, 0, 1000, "T4 Aggressive" },
    { 16,      0,      0,  0, 0, 0.25,   80, 0, 5000, "T5 Insane"     }
};

static void _resolve_timing(const StealthConfig *cfg, PsTiming *out) {
    int lvl = _clamp_int(cfg->timing_template, 0, PS_TIMING_LEVELS - 1);
    *out = g_timing[lvl];

    /* -1 = template değerini kullan, >=0 = kullanıcı override */
    if (cfg->min_delay_ms    >= 0) out->min_delay_ms    = cfg->min_delay_ms;
    if (cfg->max_delay_ms    >= 0) out->max_delay_ms    = cfg->max_delay_ms;
    if (cfg->jitter_percent  >= 0) out->jitter_percent  = cfg->jitter_percent;
    if (cfg->max_retransmits >= 0) out->max_retransmits = cfg->max_retransmits;
    if (cfg->min_rate        >= 0) out->min_rate        = cfg->min_rate;
    if (cfg->max_rate        >= 0) out->max_rate        = cfg->max_rate;

    out->min_delay_ms    = _clamp_int(out->min_delay_ms, 0, 600000);
    out->max_delay_ms    = _clamp_int(out->max_delay_ms, 0, 600000);
    if (out->max_delay_ms < out->min_delay_ms)
        out->max_delay_ms = out->min_delay_ms;
    out->jitter_percent  = _clamp_int(out->jitter_percent, 0, 100);
    out->max_retransmits = _clamp_int(out->max_retransmits, 0, 10);
    out->min_rate        = _clamp_int(out->min_rate, 0, 1000000);
    out->max_rate        = _clamp_int(out->max_rate, 0, 1000000);
}

const char *portscan_timing_name(int level) {
    level = _clamp_int(level, 0, PS_TIMING_LEVELS - 1);
    return g_timing[level].name;
}

void portscan_timing_preview(int level, StealthConfig *out) {
    if (!out) return;
    level = _clamp_int(level, 0, PS_TIMING_LEVELS - 1);
    *out = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    out->timing_template     = level;
    out->min_delay_ms        = g_timing[level].min_delay_ms;
    out->max_delay_ms        = g_timing[level].max_delay_ms;
    out->jitter_percent      = g_timing[level].jitter_percent;
    out->max_retransmits     = g_timing[level].max_retransmits;
    out->min_rate            = g_timing[level].min_rate;
    out->max_rate            = g_timing[level].max_rate;
}

/* ---------- Sabit tablolar ---------- */
static const int g_top_ports[PS_TOP_PORTS_COUNT] = {
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
    5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000,
    32768, 49152, 49153, 49154, 49155, 49156, 49157
};

static const int g_top_protocols[] = {
    1, 2, 6, 17, 41, 47, 50, 51, 58, 89, 103, 113, 132
};
#define PS_TOP_PROTOCOL_COUNT ((int)(sizeof(g_top_protocols) / sizeof(g_top_protocols[0])))

/* ---------- Public görüntüleme yardımcıları ---------- */
const char *portscan_service_name(int port) {
    for (int i = 0; g_services[i].name; i++)
        if (g_services[i].port == port) return g_services[i].name;
    return "unknown";
}

const char *portscan_guess_os(int ttl) {
    if (ttl <= 0)                return "Unknown";
    if (ttl <= 32)               return "OpenBSD/Solaris";
    if (ttl <= 64)               return "Linux/Unix";
    if (ttl <= 128)              return "Windows";
    if (ttl <= 255)              return "Network/Cisco";
    return "Unknown";
}

/*
 * Sprint 4: TCP/IP yigin parmak izi. SYN-ACK / connect yanitindan gelen
 * TTL, pencere, MSS, window scale, secenek sirasi (M/S/T/W) ve DF bayragini
 * nmap/p0f benzeri agirlikli bir tabloyla degerlendirir. Donus 0-100 guven;
 * 0 = yeterli veri yok. os_out'a aile adi yazilir.
 */
static void _fp_add(int *score, int pts) {
    if (pts > 0) *score += pts;
}

static int _fp_window_hit(int window, const int *table, int n) {
    for (int i = 0; i < n; i++) {
        if (table[i] > 0 && window == table[i]) return 1;
    }
    return 0;
}

int portscan_os_fingerprint(int ttl, int window, int mss, int wscale,
                            const char *opt_order, int df,
                            char *os_out, size_t os_out_sz) {
    if (!os_out || os_out_sz == 0) return 0;
    os_out[0] = '\0';
    if (ttl <= 0 && window <= 0 && mss <= 0) return 0;

    const char *opt = opt_order ? opt_order : "";
    int have_stack = (window > 0 || mss > 0 || wscale > 0 || opt[0] || df);

    /* Aile puanlari: Linux, Windows, BSD/macOS, Cisco/Network */
    int linux_s = 0, win_s = 0, bsd_s = 0, cisco_s = 0;

    /* 1) TTL (baslangic TTL'i, yolda dusmus olabilir) */
    if (ttl > 0) {
        if (ttl <= 32) {
            _fp_add(&bsd_s, 10);
        } else if (ttl <= 64) {
            _fp_add(&linux_s, 40);
            _fp_add(&bsd_s, 34);
        } else if (ttl <= 128) {
            _fp_add(&win_s, 45);
            _fp_add(&linux_s, 12);
        } else {
            _fp_add(&cisco_s, 45);
            _fp_add(&bsd_s, 8);
        }
    }

    /* 2) SYN-ACK pencere boyutu */
    static const int win_common[] = { 64240, 65535 };
    static const int linux_wins[] = { 29200, 5840, 14600, 28960, 32120,
                                      57920, 64860, 65160, 65495, 64240 };
    static const int bsd_wins[]   = { 65535, 16384, 32768, 49152 };
    static const int cisco_wins[] = { 4128, 4096, 8192 };
    if (window > 0) {
        if (_fp_window_hit(window, linux_wins, (int)(sizeof(linux_wins)/sizeof(int))))
            _fp_add(&linux_s, 22);
        if (window == 64240 || window == 65535)
            _fp_add(&win_s, 18);
        if (_fp_window_hit(window, win_common, 2))
            _fp_add(&bsd_s, 10);
        if (_fp_window_hit(window, bsd_wins, (int)(sizeof(bsd_wins)/sizeof(int))))
            _fp_add(&bsd_s, 18);
        if (_fp_window_hit(window, cisco_wins, (int)(sizeof(cisco_wins)/sizeof(int))))
            _fp_add(&cisco_s, 24);
        if (window == 8192)
            _fp_add(&win_s, 14);
        if (window == 16384)
            _fp_add(&win_s, 6);
    }

    /* 3) MSS */
    if (mss > 0) {
        if (mss == 1460) {
            _fp_add(&linux_s, 10);
            _fp_add(&win_s, 8);
            _fp_add(&bsd_s, 8);
        } else if (mss == 1440 || mss == 1452) {
            _fp_add(&linux_s, 12);
        } else if (mss == 536 || mss == 1300) {
            _fp_add(&cisco_s, 14);
            _fp_add(&bsd_s, 4);
        } else if (mss >= 1200 && mss <= 1460) {
            _fp_add(&bsd_s, 5);
        }
    }

    /* 4) Window scale */
    if (wscale > 0) {
        if (wscale == 7) {
            _fp_add(&linux_s, 18);
            _fp_add(&win_s, 8);
        } else if (wscale == 6) {
            _fp_add(&linux_s, 12);
            _fp_add(&bsd_s, 14);
        } else if (wscale == 8) {
            _fp_add(&win_s, 16);
            _fp_add(&linux_s, 8);
        } else if (wscale == 2) {
            _fp_add(&win_s, 8);
            _fp_add(&bsd_s, 6);
        } else if (wscale == 1 || wscale == 3) {
            _fp_add(&bsd_s, 8);
            _fp_add(&cisco_s, 4);
        } else if (wscale > 8) {
            _fp_add(&bsd_s, 6);
        }
    }
    if (have_stack && wscale == 0 && strchr(opt, 'W') == NULL)
        _fp_add(&cisco_s, 10);

    /* 5) Secenek sirasi (M=MSS, S=SACK, T=Timestamp, W=WScale) */
    if (opt[0]) {
        if (strcmp(opt, "MSTW") == 0) {
            _fp_add(&linux_s, 32);
            _fp_add(&bsd_s, 16);
            _fp_add(&win_s, 8);
        } else if (strcmp(opt, "MWST") == 0) {
            _fp_add(&win_s, 30);
            _fp_add(&linux_s, 8);
            _fp_add(&bsd_s, 12);
        } else if (strcmp(opt, "MWS") == 0) {
            _fp_add(&win_s, 26);
        } else if (strcmp(opt, "MWT") == 0 || strcmp(opt, "MST") == 0) {
            _fp_add(&bsd_s, 24);
        } else if (strcmp(opt, "M") == 0 || strcmp(opt, "MS") == 0) {
            _fp_add(&cisco_s, 26);
        }
        if (strchr(opt, 'T')) {
            _fp_add(&linux_s, 4);
            _fp_add(&win_s, 4);
        }
        if (strchr(opt, 'S')) _fp_add(&bsd_s, 3);
    } else if (have_stack) {
        /* Secenek yok: tipik ag cihazi */
        _fp_add(&cisco_s, 28);
    }

    /* 6) DF bayragi */
    if (have_stack) {
        if (df) {
            _fp_add(&linux_s, 8);
            _fp_add(&win_s, 8);
            _fp_add(&bsd_s, 8);
        } else {
            _fp_add(&cisco_s, 10);
        }
    }

    int scores[4] = { linux_s, win_s, bsd_s, cisco_s };
    static const char *const names[4] = {
        "Linux/Unix", "Windows", "BSD/macOS", "Network/Cisco"
    };
    int best_idx = 0;
    for (int i = 1; i < 4; i++)
        if (scores[i] > scores[best_idx]) best_idx = i;
    int best = scores[best_idx];
    if (best <= 0) return 0;
    const char *name = names[best_idx];

    int second = 0;
    for (int i = 0; i < 4; i++)
        if (i != best_idx && scores[i] > second) second = scores[i];

    int conf = best;
    if (!have_stack) conf = 35;
    else if (conf < 25) conf = 25;
    if (conf > 95) conf = 95;
    if (have_stack && best - second < 12) conf -= 12;
    if (conf < 0) conf = 0;

    snprintf(os_out, os_out_sz, "%s", name);
    return conf;
}

/* Banner/ipucu tabanli OS ailesi (ornek: Server: Apache/... (Ubuntu)) */
static const char *_os_family_from_hint(const char *hint) {
    if (!hint || !hint[0]) return NULL;
    static const char *const linux_kw[] = {
        "ubuntu", "debian", "linux", "kali", "fedora", "centos",
        "red hat", "redhat", "alpine", "arch", "suse", "rocky"
    };
    for (int i = 0; i < (int)(sizeof(linux_kw) / sizeof(linux_kw[0])); i++)
        if (strcasestr(hint, linux_kw[i])) return "Linux/Unix";
    if (strcasestr(hint, "windows") || strcasestr(hint, "win32"))
        return "Windows";
    static const char *const bsd_kw[] = {
        "bsd", "macos", "mac os", "darwin", "freebsd", "openbsd"
    };
    for (int i = 0; i < (int)(sizeof(bsd_kw) / sizeof(bsd_kw[0])); i++)
        if (strcasestr(hint, bsd_kw[i])) return "BSD/macOS";
    if (strcasestr(hint, "cisco") || strcasestr(hint, "ios"))
        return "Network/Cisco";
    return NULL;
}

static void _apply_os_hint(PortScanResults *d, const char *hint) {
    const char *fam = _os_family_from_hint(hint);
    if (!fam) return;
    int same = 0;
    if (strstr(d->os_guess, fam)) same = 1;
    if (strcmp(fam, "Linux/Unix") == 0 && strstr(d->os_guess, "Linux")) same = 1;
    if (strcmp(fam, "Windows") == 0 && strstr(d->os_guess, "Windows")) same = 1;
    if (strcmp(fam, "BSD/macOS") == 0 && strstr(d->os_guess, "BSD")) same = 1;
    if (strcmp(fam, "Network/Cisco") == 0 &&
        (strstr(d->os_guess, "Cisco") || strstr(d->os_guess, "Network"))) same = 1;
    if (d->os_guess[0] == '\0' || strcmp(d->os_guess, "Unknown") == 0) {
        snprintf(d->os_guess, sizeof(d->os_guess), "%s", fam);
        if (d->os_confidence < 70) d->os_confidence = 70;
    } else if (same) {
        int nc = d->os_confidence + 12;
        if (nc > 95) nc = 95;
        d->os_confidence = nc;
    } else if (d->os_confidence < 70) {
        snprintf(d->os_guess, sizeof(d->os_guess), "%s", fam);
        d->os_confidence = 70;
    }
}

int portscan_lookup_vulns_ex(const char *product, const char *service,
                             const char *version, const char *extra_info,
                             VulnerabilityNote *out, int max_vulns) {
    return cve_db_match(product, service, version, extra_info, out, max_vulns);
}

int portscan_lookup_vulns(const char *service, const char *version,
                          VulnerabilityNote *out, int max_vulns) {
    return cve_db_match(service, service, version, NULL, out, max_vulns);
}

/* ========== Sprint 4: aktif denetim ozeti (opsiyonel, varsayilan kapali) ========== */
void portscan_set_active_audit(int enabled) {
    atomic_store(&g_active_audit, enabled ? 1 : 0);
}

int portscan_get_active_audit(void) {
    return atomic_load(&g_active_audit) ? 1 : 0;
}

int portscan_audit_count(void) {
    return audit_store_count();
}

int portscan_get_audit_reports(PortAuditReport *out, int max) {
    return audit_store_get(out, max);
}

/* Services that should not be reachable by everybody. 0 = none of them, else severity 2-3. */
int portscan_risky_port(int port, const char **why_out, const char **fix_out) {
    switch (port) {
    case 23:
        if (why_out) *why_out = "Telnet (23) unencrypted remote access exposed";
        if (fix_out) *fix_out = "Disable Telnet and enforce key-based SSH (22) only.";
        return 3;
    case 21:
        if (why_out) *why_out = "FTP (21) cleartext credential exposure risk";
        if (fix_out) *fix_out = "Replace plain FTP with SFTP/FTPS or disable the service if unused.";
        return 2;
    case 445:
        if (why_out) *why_out = "SMB (445) lateral movement / ransomware surface";
        if (fix_out) *fix_out = "Disable SMBv1, enforce SMB signing, and restrict port 445 to trusted VLANs.";
        return 3;
    case 3389:
        if (why_out) *why_out = "RDP (3389) brute-force and exploit target";
        if (fix_out) *fix_out = "Enable NLA, place RDP behind a VPN, and enforce account lockout policies.";
        return 3;
    case 5900:
        if (why_out) *why_out = "VNC (5900) weak authentication exposure";
        if (fix_out) *fix_out = "Restrict VNC to SSH tunnels only and require strong authentication.";
        return 2;
    case 6379:
        if (why_out) *why_out = "Redis (6379) in-memory database exposed to LAN";
        if (fix_out) *fix_out = "Bind Redis to 127.0.0.1 and enable ACL/requirepass with protected-mode.";
        return 3;
    case 3306:
    case 5432:
    case 27017:
        if (why_out) *why_out = "Database port directly reachable on LAN";
        if (fix_out) *fix_out = "Firewall the database listener to allow only authorized application server IPs.";
        return 2;
    default:
        return 0;
    }
}

int portscan_port_points(const PortScanResults *d) {
    int pts = 0;
    for (int i = 0; i < d->ports_count; i++) {
        if (d->ports[i].status != PORT_OPEN && d->ports[i].status != PORT_OPEN_FILTERED) continue;
        int lvl = portscan_risky_port(d->ports[i].port, NULL, NULL);
        pts += lvl >= 3 ? 6 : lvl > 0 ? 3 : 0;
    }
    return pts;
}

static void _recalc_vuln_stats_locked(PortScanResults *d) {
    d->total_vulns_found = 0;
    d->vuln_ports_count  = 0;
    d->crit_vuln_count   = 0;
    d->high_vuln_count   = 0;
    d->med_vuln_count    = 0;
    d->low_vuln_count    = 0;
    d->max_cvss          = 0.0f;

    for (int i = 0; i < d->ports_count; i++) {
        const PortResult *p = &d->ports[i];
        if (p->vuln_count <= 0) continue;
        d->vuln_ports_count++;
        d->total_vulns_found += p->vuln_count;
        for (int j = 0; j < p->vuln_count; j++) {
            const VulnerabilityNote *v = &p->vulns[j];
            if (v->cvss > d->max_cvss) d->max_cvss = v->cvss;
            if (strcmp(v->severity, "CRITICAL") == 0)      d->crit_vuln_count++;
            else if (strcmp(v->severity, "HIGH") == 0)     d->high_vuln_count++;
            else if (strcmp(v->severity, "MEDIUM") == 0)   d->med_vuln_count++;
            else                                           d->low_vuln_count++;
        }
    }
}

const char *portscan_type_name(PortScanType type) {
    switch (type) {
    case PS_SCAN_CONNECT:   return "TCP Connect";
    case PS_SCAN_SYN:       return "TCP SYN";
    case PS_SCAN_FIN:       return "TCP FIN";
    case PS_SCAN_NULL:      return "TCP NULL";
    case PS_SCAN_XMAS:      return "TCP XMAS";
    case PS_SCAN_ACK:       return "TCP ACK";
    case PS_SCAN_WINDOW:    return "TCP Window";
    case PS_SCAN_MAIMON:    return "TCP Maimon";
    case PS_SCAN_UDP:       return "UDP";
    case PS_SCAN_IP_PROTO:  return "IP Protocol";
    default:                return "Unknown";
    }
}

const char *portscan_status_name(PortStatus status) {
    switch (status) {
    case PORT_OPEN:          return "open";
    case PORT_CLOSED:        return "closed";
    case PORT_FILTERED:      return "filtered";
    case PORT_OPEN_FILTERED: return "open|filtered";
    case PORT_UNFILTERED:    return "unfiltered";
    default:                 return "?";
    }
}

const char *portscan_method_name(PsScanMethod method) {
    switch (method) {
    case PS_METHOD_CONNECT:  return "connect";
    case PS_METHOD_RAW_IP:   return "raw-ip";
    case PS_METHOD_RAW_L2:   return "raw-l2";
    case PS_METHOD_UDP:      return "udp-raw";
    case PS_METHOD_IP_PROTO: return "ip-proto";
    default:                 return "none";
    }
}

/* ---------- PortSpec yardımcıları ---------- */
void portscan_spec_range(PortSpec *spec, int start_port, int end_port) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind       = PS_SPEC_RANGE;
    spec->start_port = start_port;
    spec->end_port   = end_port;
}

void portscan_spec_top(PortSpec *spec, int top_count) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind      = PS_SPEC_TOP;
    spec->top_count = top_count;
}

void portscan_spec_list(PortSpec *spec, const int *ports, int count) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind = PS_SPEC_LIST;
    if (!ports || count <= 0) return;
    if (count > PS_MAX_PORTS) count = PS_MAX_PORTS;
    memcpy(spec->ports, ports, (size_t)count * sizeof(int));
    spec->count = count;
}

/* "80,443,1000-2000,5876" -> sıralı/tekrarsız port listesi */
int portscan_parse_ports(const char *text, PortSpec *out,
                         char *err, size_t err_sz) {
    if (!text || !out) {
        PS_ERR("Port list is empty");
        return 0;
    }
    while (*text && isspace((unsigned char)*text)) text++;
    if (!*text) {
        PS_ERR("Port list is empty");
        return 0;
    }

    /* Fast-path: single continuous range like "1-65535" or "1000-20000" -> PS_SPEC_RANGE */
    {
        char *e1 = NULL, *e2 = NULL;
        errno = 0;
        long ra = strtol(text, &e1, 10);
        if (e1 != text && errno != ERANGE && ra >= 1 && ra <= 65535) {
            const char *q = e1;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '-') {
                q++;
                while (*q == ' ' || *q == '\t') q++;
                errno = 0;
                long rb = strtol(q, &e2, 10);
                if (e2 != q && errno != ERANGE && rb >= ra && rb <= 65535) {
                    const char *t = e2;
                    while (*t && isspace((unsigned char)*t)) t++;
                    if (*t == '\0') {
                        portscan_spec_range(out, (int)ra, (int)rb);
                        return 1;
                    }
                }
            }
        }
    }

    unsigned char *seen = (unsigned char *)calloc(65536, 1);
    if (!seen) {
        PS_ERR("Out of memory");
        return 0;
    }

    const char *p = text;
    int count = 0;
    int ok = 1;

    while (*p && ok) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;

        char *end = NULL;
        errno = 0;
        long a = strtol(p, &end, 10);
        if (end == p || errno == ERANGE) {
            PS_ERR("Invalid value: '%.24s'", p);
            ok = 0;
            break;
        }
        if (a < 1 || a > 65535) {
            PS_ERR("Port out of range (1-65535): %ld", a);
            ok = 0;
            break;
        }
        p = end;
        while (*p == ' ' || *p == '\t') p++;

        long b = a;
        if (*p == '-') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            errno = 0;
            b = strtol(p, &end, 10);
            if (end == p || errno == ERANGE) {
                PS_ERR("Invalid range end: '%.24s'", p);
                ok = 0;
                break;
            }
            if (b < 1 || b > 65535) {
                PS_ERR("Port out of range (1-65535): %ld", b);
                ok = 0;
                break;
            }
            if (b < a) {
                PS_ERR("Reversed range: %ld-%ld", a, b);
                ok = 0;
                break;
            }
            p = end;
        }

        for (long q = a; q <= b; q++) {
            if (!seen[q]) {
                seen[q] = 1;
                count++;
                if (count > PS_MAX_PORTS) {
                    PS_ERR("Maximum %d ports supported", PS_MAX_PORTS);
                    ok = 0;
                    break;
                }
            }
        }
        if (!ok) break;

        /* Comma or space delimiter accepted: "80 445 5984". */
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != ',' && !isdigit((unsigned char)*p)) {
            PS_ERR("Unexpected character: '%c'", *p);
            ok = 0;
            break;
        }
    }

    if (ok && count == 0) {
        PS_ERR("Port list is empty");
        ok = 0;
    }

    if (ok) {
        memset(out, 0, sizeof(*out));
        out->kind = PS_SPEC_LIST;
        for (int q = 1; q <= 65535; q++)
            if (seen[q]) out->ports[out->count++] = q;
    }
    free(seen);
    return ok;
}

/* ---------- Hedef genişletme (IP / CIDR / aralık) ---------- */
static int _parse_ipv4_host(const char *s, uint32_t *out_host) {
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1) return 0;
    *out_host = ntohl(a.s_addr);
    return 1;
}

static int _add_target_ip(char out[][MAX_IP_LEN], int max, int *n, uint32_t host_ip) {
    struct in_addr a;
    a.s_addr = htonl(host_ip);
    char buf[MAX_IP_LEN];
    if (!inet_ntop(AF_INET, &a, buf, sizeof(buf))) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp(out[i], buf) == 0) return 1;   /* tekrarı yoksay */
    if (*n >= max) return 0;
    strncpy(out[*n], buf, MAX_IP_LEN - 1);
    out[*n][MAX_IP_LEN - 1] = '\0';
    (*n)++;
    return 1;
}

int portscan_expand_targets(const char *text, char out[][MAX_IP_LEN], int max,
                            char *err, size_t err_sz) {
    if (!text || !out || max <= 0) {
        PS_ERR("Target list is empty");
        return -1;
    }
    int n = 0;
    const char *p = text;

    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;

        char tok[128];
        int ti = 0;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) {
            if (ti < (int)sizeof(tok) - 1) tok[ti++] = *p;
            p++;
        }
        tok[ti] = '\0';
        if (!tok[0]) continue;

        char *slash = strchr(tok, '/');
        char *dash  = strchr(tok, '-');

        if (slash) {
            *slash = '\0';
            int prefix = atoi(slash + 1);
            if (prefix < 0 || prefix > 32) {
                PS_ERR("Invalid CIDR prefix: /%d", prefix);
                return -1;
            }
            uint32_t base;
            if (!_parse_ipv4_host(tok, &base)) {
                PS_ERR("Invalid IP: '%s'", tok);
                return -1;
            }
            uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
            uint32_t start = base & mask;
            uint32_t end   = start | ~mask;
            uint64_t total = (uint64_t)end - start + 1u;
            if (total > (uint64_t)max || (uint64_t)n + total > (uint64_t)max) {
                PS_ERR("CIDR too large (max %d targets)", max);
                return -1;
            }
            for (uint32_t ip = start; ; ip++) {
                if (!_add_target_ip(out, max, &n, ip)) {
                    PS_ERR("Target limit exceeded (max %d)", max);
                    return -1;
                }
                if (ip == end) break;
            }
        } else if (dash) {
            *dash = '\0';
            uint32_t a, b;
            if (!_parse_ipv4_host(tok, &a) || !_parse_ipv4_host(dash + 1, &b)) {
                PS_ERR("Invalid IP range: '%s-%s'", tok, dash + 1);
                return -1;
            }
            if (b < a) {
                PS_ERR("Reversed IP range");
                return -1;
            }
            uint64_t total = (uint64_t)b - a + 1u;
            if (total > (uint64_t)max || (uint64_t)n + total > (uint64_t)max) {
                PS_ERR("IP range too large (max %d targets)", max);
                return -1;
            }
            for (uint32_t ip = a; ; ip++) {
                if (!_add_target_ip(out, max, &n, ip)) {
                    PS_ERR("Target limit exceeded (max %d)", max);
                    return -1;
                }
                if (ip == b) break;
            }
        } else {
            uint32_t base;
            struct in6_addr a6;
            if (_parse_ipv4_host(tok, &base)) {
                if (!_add_target_ip(out, max, &n, base)) {
                    PS_ERR("Target limit exceeded (max %d)", max);
                    return -1;
                }
            } else if (strchr(tok, ':') && inet_pton(AF_INET6, tok, &a6) == 1) {
                char canon6[MAX_IP_LEN];
                if (!inet_ntop(AF_INET6, &a6, canon6, sizeof(canon6))) {
                    PS_ERR("Invalid IPv6: '%s'", tok);
                    return -1;
                }
                int dup = 0;
                for (int i = 0; i < n; i++)
                    if (strcmp(out[i], canon6) == 0) { dup = 1; break; }
                if (!dup) {
                    if (n >= max) {
                        PS_ERR("Target limit exceeded (max %d)", max);
                        return -1;
                    }
                    snprintf(out[n++], MAX_IP_LEN, "%s", canon6);
                }
            } else {
                PS_ERR("Invalid IP: '%s'", tok);
                return -1;
            }
        }
    }

    if (n == 0) {
        PS_ERR("Target list is empty");
        return -1;
    }
    return n;
}

/* ---------- Token bucket pacer ---------- */
static void _pacer_init(int max_rate, int min_rate) {
    memset(&g_pacer, 0, sizeof(g_pacer));
    platform_mutex_init(&g_pacer.lock);
    g_pacer.rate = (max_rate > 0) ? (double)max_rate : 0.0;
    /*
     * min_rate tek başına bir tavan değildir; nmap'te olduğu gibi alt sınır
     * davranışı _probe_delay() içinde gecikmeyi sınırlayarak uygulanır.
     * Burada burst, max_rate'in ~100 ms'lik dilimine eşitlenir.
     */
    g_pacer.burst = (g_pacer.rate > 0.0) ? (g_pacer.rate * 0.1) : 0.0;
    if (g_pacer.burst < 1.0) g_pacer.burst = 1.0;
    g_pacer.tokens      = g_pacer.burst;
    g_pacer.last_ms     = _get_time_ms();
    g_pacer.win_start_ms= g_pacer.last_ms;
    (void)min_rate;
}

static void _pacer_destroy(void) {
    platform_mutex_destroy(&g_pacer.lock);
}

/*
 * Saniyede gönderilecek paket sayısını max_rate ile sınırlayan gerçek
 * token-bucket. Tüm hedef ve worker'lar aynı buck'ı paylaşır. Kilit yalnız
 * token hesabı için kısa süre tutulur; bekleme kilit dışında yapılır.
 */
static void _pacer_take(PsWorker *w) {
    if (g_pacer.rate <= 0.0) return;
    for (;;) {
        if (_cancelled(w)) return;
        double wait_ms = 0.0;
        platform_mutex_lock(&g_pacer.lock);
        double now = _get_time_ms();
        double elapsed = now - g_pacer.last_ms;
        if (elapsed > 0.0) {
            g_pacer.tokens += elapsed * g_pacer.rate / 1000.0;
            if (g_pacer.tokens > g_pacer.burst) g_pacer.tokens = g_pacer.burst;
            g_pacer.last_ms = now;
        }
        if (g_pacer.tokens >= 1.0) {
            g_pacer.tokens -= 1.0;
            g_pacer.sent++;
            if (now - g_pacer.win_start_ms >= 1000.0) {
                g_pacer.measured_pps =
                    (double)g_pacer.sent * 1000.0 / (now - g_pacer.win_start_ms);
                g_pacer.sent = 0;
                g_pacer.win_start_ms = now;
            }
            platform_mutex_unlock(&g_pacer.lock);
            return;
        }
        wait_ms = (1.0 - g_pacer.tokens) * 1000.0 / g_pacer.rate;
        platform_mutex_unlock(&g_pacer.lock);

        if (wait_ms < 1.0) wait_ms = 1.0;
        if (wait_ms > 50.0) wait_ms = 50.0;
        platform_sleep_ms((unsigned int)wait_ms);
    }
}

/* ---------- Sonuç kaydı yönetimi ---------- */
static void _free_results_ports(PortScanResults *r) {
    if (!r) return;
    free(r->ports);
    r->ports = NULL;
    r->ports_count = 0;
    r->ports_capacity = 0;
}

static PsTargetRecord **_target_bucket(const char *ip) {
    return &g_target_hash[slotidx_mix(slotidx_hash_str(ip)) % PS_TARGET_BUCKETS];
}

static void _append_target_locked(PsTargetRecord *r) {
    PsTargetRecord **b = _target_bucket(r->target_ip);
    r->hash_next = *b;
    *b = r;
    if (g_targets_tail) g_targets_tail->next = r;
    else g_targets = r;
    g_targets_tail = r;
    g_target_count++;
}

static void _free_targets_locked(void) {
    PsTargetRecord *t = g_targets;
    while (t) {
        PsTargetRecord *next = t->next;
        _free_results_ports(&t->data);
        platform_mutex_destroy(&t->lock);
        platform_mutex_destroy(&t->rtt_lock);
        free(t);
        t = next;
    }
    g_targets = g_targets_tail = NULL;
    memset(g_target_hash, 0, sizeof(g_target_hash));
    g_target_count = 0;
}

/* Çağıran, kayıt kilidini tutmalıdır. */
static int _ensure_capacity(PortScanResults *d, int need) {
    if (need <= d->ports_capacity) return 1;
    if (need > PS_MAX_RESULTS) return 0;
    int cap = d->ports_capacity > 0 ? d->ports_capacity : 32;
    while (cap < need) cap *= 2;
    if (cap > PS_MAX_RESULTS) cap = PS_MAX_RESULTS;
    if (cap < need) return 0;
    PortResult *np = (PortResult *)realloc(d->ports,
                                           (size_t)cap * sizeof(PortResult));
    if (!np) return 0;
    d->ports = np;
    d->ports_capacity = cap;
    return 1;
}

/* PortResult hazırlandıktan SONRA çağrılır; kilit yalnız veri içindir. */
static void _record_probe(PsWorker *w, int port, const PortResult *pr, int status) {
    PsTargetRecord *rec = w->rec;
    int interesting = (status == PORT_OPEN || status == PORT_OPEN_FILTERED ||
                       status == PORT_UNFILTERED);

    platform_mutex_lock(&rec->lock);
    PortScanResults *d = &rec->data;
    d->total_scanned++;

    switch (status) {
    case PORT_OPEN:          d->open_count++;          break;
    case PORT_CLOSED:        d->closed_count++;        break;
    case PORT_FILTERED:      d->filtered_count++;      break;
    case PORT_OPEN_FILTERED:d->open_filtered_count++;  break;
    case PORT_UNFILTERED:    d->unfiltered_count++;    break;
    default: break;
    }

    if (interesting) {
        if (_ensure_capacity(d, d->ports_count + 1)) {
            d->ports[d->ports_count] = *pr;
            d->ports[d->ports_count].port = port;
            d->ports[d->ports_count].status = (PortStatus)status;
            d->ports_count++;
            if (pr->vuln_count > 0) _recalc_vuln_stats_locked(d);
        } else {
            d->results_overflow++;
        }
    }

    if (pr->ttl > 0 && d->os_guess[0] == '\0') {
        strncpy(d->os_guess, portscan_guess_os(pr->ttl), sizeof(d->os_guess) - 1);
        d->os_confidence = 60;
    }
    /* Sprint 4: tam TCP/IP yigin parmak izi TTL-tahminini gunceller. */
    if (pr->ttl > 0 && (pr->tcp_window > 0 || pr->tcp_mss > 0 ||
                        pr->tcp_wscale > 0 || pr->tcp_opt_order[0] || pr->ip_df)) {
        char fp_os[48] = {0};
        int fp_conf = portscan_os_fingerprint(pr->ttl, pr->tcp_window,
                                              pr->tcp_mss, pr->tcp_wscale,
                                              pr->tcp_opt_order, pr->ip_df,
                                              fp_os, sizeof(fp_os));
        if (fp_conf > d->os_confidence) {
            snprintf(d->os_guess, sizeof(d->os_guess), "%s", fp_os);
            d->os_confidence = fp_conf;
        }
    }
    if (w->degraded)
        d->degraded_mask |= w->degraded;
    if (w->sd->stealth.spoof_mac_enabled && w->l2_ready)
        d->mac_spoof_used = 1;
    if (w->sd->stealth.fragment_ip) d->fragmented = 1;

    d->generation++;
    platform_mutex_unlock(&rec->lock);
}

/* ---------- Adaptif RTT (Jacobson/Karels) ---------- */
static void _note_rtt(PsTargetRecord *rec, double rtt_ms) {
    if (rtt_ms <= 0.0 || rtt_ms > 60000.0) return;
    platform_mutex_lock(&rec->rtt_lock);
    if (rec->rtt_samples == 0) {
        rec->srtt_ms   = rtt_ms;
        rec->rttvar_ms = rtt_ms / 2.0;
    } else {
        double diff = fabs(rec->srtt_ms - rtt_ms);
        rec->rttvar_ms = 0.75 * rec->rttvar_ms + 0.25 * diff;
        rec->srtt_ms   = 0.875 * rec->srtt_ms + 0.125 * rtt_ms;
    }
    if (rec->rtt_samples < 1000000) rec->rtt_samples++;
    platform_mutex_unlock(&rec->rtt_lock);
}

static int _timeout_ms(PsWorker *w) {
    int base = (int)(PS_TIMEOUT_BASE * w->tm.timeout_mult);
    if (base < 50) base = 50;

    if (!w->sd->stealth.adaptive_timeout) return base;

    platform_mutex_lock(&w->rec->rtt_lock);
    int samples = w->rec->rtt_samples;
    double srtt = w->rec->srtt_ms;
    double var  = w->rec->rttvar_ms;
    platform_mutex_unlock(&w->rec->rtt_lock);

    if (samples < 2) return base;
    double t = srtt + 4.0 * var + 10.0;
    if (t < (double)w->tm.min_timeout_ms) t = w->tm.min_timeout_ms;
    if (t > (double)base * 2.0) t = (double)base * 2.0;
    return (int)t;
}

/* ---------- Gecikme / iptal edilebilir bekleme ---------- */
static int _sleep_cancel(int ms, PsWorker *w) {
    while (ms > 0) {
        if (_cancelled(w)) return 0;
        int chunk = ms > 100 ? 100 : ms;
        platform_sleep_ms((unsigned int)chunk);
        ms -= chunk;
    }
    return 1;
}

/*
 * Template gecikmesi + jitter. min_rate verilmişse gecikme, worker sayısı
 * dikkate alınarak toplam hızın alt sınırın altına düşmeyeceği şekilde
 * sınırlandırılır: nthreads * 1000 / delay >= min_rate.
 */
static void _probe_delay(PsWorker *w) {
    int d = w->tm.min_delay_ms;
    if (w->tm.max_delay_ms > w->tm.min_delay_ms) {
        int span = w->tm.max_delay_ms - w->tm.min_delay_ms;
        d += _rng_range(&w->seed, 0, span);
    }
    if (w->tm.jitter_percent > 0 && d > 0) {
        int jmax = (int)((int64_t)d * w->tm.jitter_percent / 100);
        if (jmax > 0) d += _rng_range(&w->seed, 0, jmax);
    }
    if (w->tm.min_rate > 0 && w->nthreads > 0 && d > 0) {
        int cap = (int)((int64_t)w->nthreads * 1000 / w->tm.min_rate);
        if (cap < 0) cap = 0;
        if (d > cap) d = cap;
    }
    if (d > 0) _sleep_cancel(d, w);
}

/* ---------- Checksum ---------- */
static uint16_t _cksum(const void *buf, int len) {
    uint32_t s = 0;
    const uint16_t *p = (const uint16_t *)buf;
    while (len > 1) { s += *p++; len -= 2; }
    if (len) s += *(const uint8_t *)p;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

/* ---------- Paket inşası ---------- */
static int _build_tcp4(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                       uint8_t flags, uint32_t seq, uint8_t ttl, uint16_t ipid,
                       unsigned char *out, int out_sz) {
    if (out_sz < 40) return 0;
    memset(out, 0, 40);
    struct iphdr  *ip  = (struct iphdr *)out;
    struct tcphdr *tcp = (struct tcphdr *)(out + 20);

    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons(40);
    ip->id       = htons(ipid);
    ip->ttl      = ttl;
    ip->protocol = IPPROTO_TCP;
    ip->saddr    = src;
    ip->daddr    = dst;

    tcp->source = htons(sport);
    tcp->dest   = htons(dport);
    tcp->seq    = htonl(seq);
    tcp->doff   = 5;
    tcp->window = htons(65535);
    if (flags & TF_SYN) tcp->syn = 1;
    if (flags & TF_FIN) tcp->fin = 1;
    if (flags & TF_RST) tcp->rst = 1;
    if (flags & TF_ACK) tcp->ack = 1;
    if (flags & TF_PSH) tcp->psh = 1;
    if (flags & TF_URG) tcp->urg = 1;

    struct {
        uint32_t s, d;
        uint8_t  z, p;
        uint16_t l;
    } __attribute__((packed)) ph;
    ph.s = src; ph.d = dst; ph.z = 0; ph.p = IPPROTO_TCP; ph.l = htons(20);

    unsigned char cb[32];
    memcpy(cb, &ph, 12);
    memcpy(cb + 12, tcp, 20);
    tcp->check = _cksum(cb, 32);
    return 40;
}

static int _build_udp4(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                       const unsigned char *payload, int payload_len,
                       uint8_t ttl, unsigned char *out, int out_sz) {
    int udp_len = 8 + payload_len;
    int total   = 20 + udp_len;
    if (out_sz < total || udp_len > 65507) return 0;
    memset(out, 0, (size_t)total);

    struct iphdr  *ip  = (struct iphdr *)out;
    struct udphdr *udp = (struct udphdr *)(out + 20);

    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons((uint16_t)total);
    {
        uint32_t rid_seed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)out;
        ip->id = htons((uint16_t)_rng_next(&rid_seed));
    }
    ip->ttl      = ttl;
    ip->protocol = IPPROTO_UDP;
    ip->saddr    = src;
    ip->daddr    = dst;

    udp->source = htons(sport);
    udp->dest   = htons(dport);
    udp->len    = htons((uint16_t)udp_len);
    if (payload_len > 0 && payload)
        memcpy(out + 28, payload, (size_t)payload_len);

    struct {
        uint32_t s, d;
        uint8_t  z, p;
        uint16_t l;
    } __attribute__((packed)) ph;
    ph.s = src; ph.d = dst; ph.z = 0; ph.p = IPPROTO_UDP;
    ph.l = htons((uint16_t)udp_len);

    unsigned char cb[12 + 8 + 64];
    if (udp_len > (int)sizeof(cb) - 12) return 0;
    memcpy(cb, &ph, 12);
    memcpy(cb + 12, udp, (size_t)udp_len);
    uint16_t c = _cksum(cb, 12 + udp_len);
    udp->check = (c == 0) ? 0xFFFF : c;
    return total;
}

static int _build_ip4(uint32_t src, uint32_t dst, uint8_t proto, const unsigned char *payload,
                      int payload_len, uint8_t ttl, unsigned char *out, int out_sz) {
    int total = 20 + payload_len;
    if (out_sz < total) return 0;
    memset(out, 0, (size_t)total);
    struct iphdr *ip = (struct iphdr *)out;
    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons((uint16_t)total);
    {
        uint32_t rid_seed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)out;
        ip->id = htons((uint16_t)_rng_next(&rid_seed));
    }
    ip->ttl      = ttl;
    ip->protocol = proto;
    ip->saddr    = src;
    ip->daddr    = dst;
    if (payload_len > 0 && payload)
        memcpy(out + 20, payload, (size_t)payload_len);
    return total;
}

/* ---------- Yerel arayüz / MAC yardımcıları ---------- */
static uint32_t _local_ip_for(uint32_t dst_ip) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct sockaddr_in d;
    memset(&d, 0, sizeof(d));
    d.sin_family = AF_INET;
    d.sin_port = htons(80);
    if (dst_ip != 0)
        d.sin_addr.s_addr = dst_ip;
    else
        inet_pton(AF_INET, "8.8.8.8", &d.sin_addr);
    uint32_t ip = 0;
    if (connect(s, (struct sockaddr *)&d, sizeof(d)) == 0) {
        struct sockaddr_in l;
        socklen_t ln = sizeof(l);
        if (getsockname(s, (struct sockaddr *)&l, &ln) == 0)
            ip = l.sin_addr.s_addr;
    }
    close(s);
    return ip;
}

static uint32_t _local_ip(void) {
    /* Try RFC1918 route fallback if 8.8.8.8 has no default route (air-gapped LAN) */
    uint32_t ip = _local_ip_for(0);
    if (ip != 0) return ip;
    struct in_addr a;
    if (inet_pton(AF_INET, "192.168.0.1", &a) == 1) ip = _local_ip_for(a.s_addr);
    if (ip != 0) return ip;
    if (inet_pton(AF_INET, "10.0.0.1", &a) == 1) ip = _local_ip_for(a.s_addr);
    if (ip != 0) return ip;
    if (inet_pton(AF_INET, "172.16.0.1", &a) == 1) ip = _local_ip_for(a.s_addr);
    return ip;
}

static int _mac_from_iface(const char *ifname, uint8_t mac[6]) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    int ok = 0;
    if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0) {
        memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
        ok = 1;
    }
    close(s);
    return ok;
}

static int _local_ip_iface(uint32_t *ip_out, char *ifname, size_t ifname_sz,
                           uint8_t mac[6]) {
    uint32_t want = _local_ip();
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return 0;

    int found = 0;
    const char *fallback = NULL;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
        if (want != 0 && sin->sin_addr.s_addr == want) {
            strncpy(ifname, p->ifa_name, ifname_sz - 1);
            ifname[ifname_sz - 1] = '\0';
            *ip_out = sin->sin_addr.s_addr;
            found = 1;
            break;
        }
        if (!fallback && sin->sin_addr.s_addr != htonl(INADDR_LOOPBACK) &&
            (p->ifa_flags & IFF_UP))
            fallback = p->ifa_name;
    }
    if (!found && fallback) {
        strncpy(ifname, fallback, ifname_sz - 1);
        ifname[ifname_sz - 1] = '\0';
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (strcmp(p->ifa_name, ifname) == 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
                *ip_out = sin->sin_addr.s_addr;
                found = 1;
                break;
            }
        }
    }
    freeifaddrs(ifa);
    if (!found) return 0;
    if (!_mac_from_iface(ifname, mac)) return 0;
    return 1;
}

static int _parse_mac(const char *s, uint8_t mac[6]) {
    unsigned int v[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
                     &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return 0;
    for (int i = 0; i < 6; i++) {
        if (v[i] > 255) return 0;
        mac[i] = (uint8_t)v[i];
    }
    return 1;
}

static int _mac_for_ip(const char *ip, uint8_t mac[6]) {
    char macstr[32] = {0};
    if (platform_get_mac_for_ip(ip, NULL, macstr, sizeof(macstr)) != 0)
        return 0;
    return _parse_mac(macstr, mac);
}

static int _default_gateway_ip(char *out, size_t out_sz) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return 0;
    char line[256];
    int ok = 0;
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    while (fgets(line, sizeof(line), f)) {
        char iface[32];
        unsigned long dest = 0, gw = 0, flags = 0;
        if (sscanf(line, "%31s %lx %lx %lx", iface, &dest, &gw, &flags) == 4) {
            if (dest == 0 && (flags & 0x2)) {
                struct in_addr a;
                a.s_addr = (uint32_t)gw;
                if (inet_ntop(AF_INET, &a, out, out_sz)) { ok = 1; break; }
            }
        }
    }
    fclose(f);
    return ok;
}

/* ---------- L2 (AF_PACKET) gönderim ---------- */
typedef struct {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t proto;
} __attribute__((packed)) PsEthHdr;

static int _l2_open(PsWorker *w) {
    uint8_t mac[6];
    char ifname[IFNAMSIZ] = {0};
    if (!_local_ip_iface(&w->src_ip, ifname, sizeof(ifname), mac)) return 0;
    memcpy(w->src_mac, mac, 6);

    if (!_mac_for_ip(w->rec->target_ip, w->dst_mac)) {
        char gw[MAX_IP_LEN];
        if (_default_gateway_ip(gw, sizeof(gw)) && _mac_for_ip(gw, w->dst_mac)) {
            /* hedef uzak ağda: gateway MAC'i kullan */
        } else {
            memset(w->dst_mac, 0xFF, 6);
            w->degraded |= PS_DEGRADE_MAC;
        }
    }

    w->spoof_mac[0] = (uint8_t)((_rng_next(&w->seed) & 0xFC) | 0x02);
    for (int i = 1; i < 6; i++)
        w->spoof_mac[i] = (uint8_t)_rng_next(&w->seed);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (fd < 0) return 0;

    memset(&w->l2_addr, 0, sizeof(w->l2_addr));
    w->l2_addr.sll_family   = AF_PACKET;
    w->l2_addr.sll_protocol = htons(ETH_P_IP);
    w->l2_addr.sll_ifindex  = (int)if_nametoindex(ifname);
    if (w->l2_addr.sll_ifindex == 0 ||
        bind(fd, (struct sockaddr *)&w->l2_addr, sizeof(w->l2_addr)) < 0) {
        close(fd);
        return 0;
    }
    w->l2 = fd;
    return 1;
}

static int _l2_send_one(PsWorker *w, const unsigned char *pkt, int len,
                        const uint8_t src_mac[6]) {
    unsigned char frame[14 + 1600];
    if (len <= 0 || len > 1600) return -1;

    ((struct iphdr *)pkt)->check = 0;
    ((struct iphdr *)pkt)->check = _cksum(pkt, 20);

    PsEthHdr *eth = (PsEthHdr *)frame;
    memcpy(eth->dst, w->dst_mac, 6);
    memcpy(eth->src, src_mac, 6);
    eth->proto = htons(ETH_P_IP);
    memcpy(frame + 14, pkt, (size_t)len);

    ssize_t n = sendto(w->l2, frame, (size_t)(14 + len), 0,
                       (struct sockaddr *)&w->l2_addr, sizeof(w->l2_addr));
    if (n < 0) return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

static int _l2_send(PsWorker *w, unsigned char *pkt, int len, int frag) {
    if (!w->l2_ready || w->l2 < 0) return -1;
    const uint8_t *sm = w->sd->stealth.spoof_mac_enabled ? w->spoof_mac : w->src_mac;

    if (!frag || len <= 28)
        return _l2_send_one(w, pkt, len, sm);

    /* İki parça: ilk 8 bayt (offset 0, MF), kalan (offset 1) */
    unsigned char f1[28];
    memcpy(f1, pkt, 28);
    struct iphdr *i1 = (struct iphdr *)f1;
    i1->tot_len  = htons(28);
    i1->frag_off = htons(0x2000);
    i1->check    = 0;

    unsigned char f2[1600];
    int rest = len - 28;
    memcpy(f2, pkt, 20);
    memcpy(f2 + 20, pkt + 28, (size_t)rest);
    struct iphdr *i2 = (struct iphdr *)f2;
    i2->tot_len  = htons((uint16_t)(20 + rest));
    i2->frag_off = htons(1);
    i2->check    = 0;

    if (_l2_send_one(w, f1, 28, sm) < 0) return -1;
    platform_sleep_ms(1);
    return _l2_send_one(w, f2, 20 + rest, sm);
}

/* ---------- Raw IP gönderim (fragmentasyon dahil) ---------- */
static int _send_frags_raw(PsWorker *w, const unsigned char *pkt, int len) {
    struct iphdr *o = (struct iphdr *)pkt;
    uint32_t dst = o->daddr;

    unsigned char f1[28];
    memcpy(f1, pkt, 28);
    struct iphdr *i1 = (struct iphdr *)f1;
    i1->tot_len  = htons(28);
    i1->frag_off = htons(0x2000);
    i1->check    = 0;
    i1->check    = _cksum(f1, 20);

    unsigned char f2[1600];
    int rest = len - 28;
    memcpy(f2, pkt, 20);
    memcpy(f2 + 20, pkt + 28, (size_t)rest);
    struct iphdr *i2 = (struct iphdr *)f2;
    i2->tot_len  = htons((uint16_t)(20 + rest));
    i2->frag_off = htons(1);
    i2->check    = 0;
    i2->check    = _cksum(f2, 20);

    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = dst;

    if (sendto(w->raw_send, f1, 28, 0, (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    platform_sleep_ms(1);
    if (sendto(w->raw_send, f2, 20 + rest, 0,
               (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

/*
 * IP paketini seçilen yöntemle gönderir.
 * use_l2: AF_PACKET + (isteğe bağlı) sahte kaynak MAC
 * frag  : IP fragmentasyonu (2 parça)
 */
static int _send_packet(PsWorker *w, unsigned char *pkt, int len,
                        int frag, int use_l2) {
    if (use_l2 && w->l2_ready)
        return _l2_send(w, pkt, len, frag);

    if (w->raw_send < 0) return -1;

    if (frag && len > 28)
        return _send_frags_raw(w, pkt, len);

    struct iphdr *ip = (struct iphdr *)pkt;
    ip->check = 0;
    ip->check = _cksum(pkt, 20);

    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = ip->daddr;

    if (sendto(w->raw_send, pkt, (size_t)len, 0,
               (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

/* TCP yanıtı: kind 1=SYN/ACK, 2=RST, 3=diğer */
static int _wait_tcp_reply(PsWorker *w, uint32_t target_ip, int tport, int sport,
                           double t0, int timeout_ms,
                           int *kind, int *rst_window, int *ttl, double *rtt,
                           int *out_mss, int *out_wscale, int *out_df,
                           char *out_opt, size_t out_opt_sz) {
    if (out_mss) *out_mss = 0;
    if (out_wscale) *out_wscale = 0;
    if (out_df) *out_df = 0;
    if (out_opt && out_opt_sz > 0) out_opt[0] = '\0';
    double end = t0 + (double)timeout_ms;
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;

        struct pollfd pfd;
        pfd.fd = w->raw_tcp;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc == 0) continue;
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        unsigned char buf[1500];
        int n = (int)recv(w->raw_tcp, buf, sizeof(buf), 0);
        if (n <= 0) continue;
        if (n < 40) continue;

        struct iphdr *ip = (struct iphdr *)buf;
        int ihl = ip->ihl * 4;
        if (ihl < 20 || n < ihl + 20) continue;
        if (ip->saddr != target_ip) continue;

        struct tcphdr *tcp = (struct tcphdr *)(buf + ihl);
        if (ntohs(tcp->source) != (uint16_t)tport) continue;
        if (ntohs(tcp->dest)   != (uint16_t)sport) continue;

        *rtt        = _get_time_ms() - t0;
        *ttl        = ip->ttl;
        *rst_window = ntohs(tcp->window);
        if (tcp->syn && tcp->ack)      *kind = 1;
        else if (tcp->rst)             *kind = 2;
        else                           *kind = 3;

        /* Sprint 4: IP DF + TCP secenekleri (MSS/WScale/SACK/TS sirasi) */
        if (out_df)
            *out_df = (ntohs(ip->frag_off) & 0x4000) ? 1 : 0;
        int thlen = tcp->doff * 4;
        if (thlen > 20 && ihl + thlen <= n && out_opt && out_opt_sz > 1) {
            const unsigned char *o = buf + ihl + 20;
            int olen = thlen - 20;
            int oi = 0, mss = 0, ws = 0;
            for (int i = 0; i < olen; ) {
                int k = o[i];
                if (k == 0) break;
                if (k == 1) { i++; continue; }
                if (i + 1 >= olen) break;
                int ol = o[i + 1];
                if (ol < 2 || i + ol > olen) break;
                if (k == 2 && ol >= 4) {
                    mss = (o[i + 2] << 8) | o[i + 3];
                    if (oi < 15) out_opt[oi++] = 'M';
                } else if (k == 3 && ol >= 3) {
                    ws = o[i + 2];
                    if (oi < 15) out_opt[oi++] = 'W';
                } else if (k == 4) {
                    if (oi < 15) out_opt[oi++] = 'S';
                } else if (k == 8 && ol >= 10) {
                    if (oi < 15) out_opt[oi++] = 'T';
                }
                i += ol;
            }
            out_opt[oi] = '\0';
            if (out_mss) *out_mss = mss;
            if (out_wscale) *out_wscale = ws;
        }
        return 1;
    }
}

/* ---------- Banner / ürün çıkarma ---------- */
/*
 * Banner tek satıra indirilir: CR/LF ve kontrol karakterleri boşluğa
 * çevrilir, ardışık boşluklar sadeleştirilir, sonda boşluk bırakılmaz.
 */
static void _sanitize_banner(char *s) {
    int w = 0;
    int last_space = 0;
    for (int i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127) c = ' ';
        if (c == ' ') {
            if (w == 0 || last_space) continue;
            last_space = 1;
        } else {
            last_space = 0;
        }
        s[w++] = (char)c;
    }
    while (w > 0 && s[w - 1] == ' ') w--;
    s[w] = '\0';
}

static void _extract_product(const char *banner, PortResult *pr) {
    const char *p;
    if ((p = strstr(banner, "SSH-")) != NULL) {
        /* "SSH-2.0-OpenSSH_8.9p1 Ubuntu-..." -> product="OpenSSH", version="8.9p1" */
        const char *d1 = strchr(p, '-');
        const char *d2 = d1 ? strchr(d1 + 1, '-') : NULL;
        if (d2 && d2[1]) {
            const char *soft = d2 + 1;
            const char *sep = strchr(soft, ' ');
            size_t n = sep ? (size_t)(sep - soft) : strlen(soft);
            char sw[96];
            if (n >= sizeof(sw)) n = sizeof(sw) - 1;
            memcpy(sw, soft, n);
            sw[n] = '\0';
            char *us = strrchr(sw, '_');
            if (us && us > sw && isdigit((unsigned char)us[1])) {
                *us = '\0';
                snprintf(pr->product, sizeof(pr->product), "%.63s", sw);
                snprintf(pr->version, sizeof(pr->version), "%.47s", us + 1);
            } else {
                snprintf(pr->product, sizeof(pr->product), "%.63s", sw);
            }
        } else {
            snprintf(pr->product, sizeof(pr->product), "%.60s", p);
        }
    } else if ((p = strcasestr(banner, "Server:")) != NULL) {
        const char *v = p + 7;
        while (*v == ' ' || *v == '\t') v++;
        const char *e = v;
        while (*e && *e != ' ' && *e != '\t' && *e != '(' && *e != ';') e++;
        char tok[96];
        size_t n = (size_t)(e - v);
        if (n >= sizeof(tok)) n = sizeof(tok) - 1;
        memcpy(tok, v, n);
        tok[n] = '\0';
        char *slash = strchr(tok, '/');
        if (slash && slash > tok && isdigit((unsigned char)slash[1])) {
            *slash = '\0';
            snprintf(pr->product, sizeof(pr->product), "%.63s", tok);
            snprintf(pr->version, sizeof(pr->version), "%.47s", slash + 1);
        } else {
            snprintf(pr->product, sizeof(pr->product), "%.63s", tok);
        }
    } else if ((p = strstr(banner, "220 ")) != NULL ||
               (p = strstr(banner, "220-")) != NULL) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", p + 4);
    } else if (banner[0]) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", banner);
    }
}

static void _grab_banner(int s, PortResult *pr) {
    struct timeval rtv;
    rtv.tv_sec = 0;
    rtv.tv_usec = 400000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    char buf[PS_MAX_BANNER];
    memset(buf, 0, sizeof(buf));
    char cbuf[256];
    memset(cbuf, 0, sizeof(cbuf));

    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len  = sizeof(buf) - 1;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    int n = (int)recvmsg(s, &msg, 0);
    if (n > 0) {
        buf[n] = '\0';
        _sanitize_banner(buf);
        strncpy(pr->banner, buf, sizeof(pr->banner) - 1);
        _extract_product(pr->banner, pr);
        if (pr->port == 443 || pr->port == 8443 || pr->port == 993 ||
            pr->port == 995 || pr->port == 465 || pr->port == 636)
            pr->is_ssl = 1;
        else if (strstr(pr->banner, "SSL") || strstr(pr->banner, "TLS"))
            pr->is_ssl = 1;
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int ttl = 0;
            memcpy(&ttl, CMSG_DATA(cm), sizeof(int));
            if (ttl > 0) pr->ttl = ttl;
        }
    }
}

static int _poll_writable(int fd, int timeout_ms, PsWorker *w) {
    double end = _get_time_ms() + (double)timeout_ms;
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc > 0) return 1;
        if (rc < 0 && errno != EINTR) return -1;
    }
}

/* ---------- TCP connect probe ---------- */
static void _grab_tcp_stack_info(int s, PortResult *pr) {
#ifdef TCP_INFO
    struct tcp_info ti;
    socklen_t tl = sizeof(ti);
    memset(&ti, 0, sizeof(ti));
    if (getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &tl) == 0) {
        if (ti.tcpi_snd_mss > 0) pr->tcp_mss = (int)ti.tcpi_snd_mss;
        pr->tcp_wscale = (int)ti.tcpi_snd_wscale;
    }
#endif
#ifdef IP_MTU_DISCOVER
    int md = 0;
    socklen_t ml = sizeof(md);
    if (getsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &md, &ml) == 0)
        pr->ip_df = (md != IP_PMTUDISC_DONT) ? 1 : 0;
#endif
}

static int _probe_connect(PsWorker *w, int port, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    pr->actual_method = PS_METHOD_CONNECT;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        SOCKET s = socket(w->rec->is_ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return PORT_FILTERED;

        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
        int on = 1;
        if (!w->rec->is_ipv6)
            setsockopt(s, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));

        struct sockaddr_storage ss;
        socklen_t sslen = 0;
        memset(&ss, 0, sizeof(ss));
        if (w->rec->is_ipv6) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
            a6->sin6_family = AF_INET6;
            a6->sin6_port   = htons((uint16_t)port);
            a6->sin6_addr   = w->rec->ip6_addr;
            sslen = sizeof(*a6);
        } else {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
            a4->sin_family      = AF_INET;
            a4->sin_port        = htons((uint16_t)port);
            a4->sin_addr.s_addr = w->rec->ip_addr;
            sslen = sizeof(*a4);
        }

        double t0 = _get_time_ms();
        int rc = connect(s, (struct sockaddr *)&ss, sslen);
        if (rc != 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
            int e = errno;
            close(s);
            if (e == ECONNREFUSED) return PORT_CLOSED;
            if (e == EHOSTUNREACH || e == ENETUNREACH) return PORT_FILTERED;
            continue;
        }

        int prc = _poll_writable(s, _timeout_ms(w), w);
        if (prc < 0) { close(s); return -1; }
        if (prc == 0) { close(s); pr->retransmits = attempt; continue; }

        int err = 0;
        socklen_t el = sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
        if (err) {
            close(s);
            pr->retransmits = attempt;
            if (err == ECONNREFUSED) return PORT_CLOSED;
            if (err == EHOSTUNREACH || err == ENETUNREACH) return PORT_FILTERED;
            continue;
        }

        pr->rtt_ms = _get_time_ms() - t0;
        pr->actual_method = PS_METHOD_CONNECT;
        pr->retransmits = attempt;
        _note_rtt(w->rec, pr->rtt_ms);

        if (fl >= 0) fcntl(s, F_SETFL, fl);
        _grab_tcp_stack_info(s, pr);
        _grab_banner(s, pr);
        close(s);
        return PORT_OPEN;
    }
    return PORT_FILTERED;
}

/* ---------- Decoy kaynak IP üretimi ---------- */
static int _random_decoy_ip(uint32_t *seed, uint32_t *out) {
    for (int i = 0; i < 24; i++) {
        uint32_t h = _rng_next(seed);
        uint8_t a = (uint8_t)(h >> 24);
        uint8_t b = (uint8_t)(h >> 16);
        if (a == 0 || a == 10 || a == 127 || a >= 224) continue;
        if (a == 172 && b >= 16 && b <= 31) continue;
        if (a == 192 && b == 168) continue;
        if (a == 169 && b == 254) continue;
        if (a == 100 && b >= 64 && b <= 127) continue;   /* CGNAT */
        *out = htonl(((uint32_t)a << 24) | ((uint32_t)b << 16) | (h & 0xFFFFu));
        return 1;
    }
    return 0;
}

/* ---------- Raw TCP probe (SYN/FIN/NULL/XMAS/Maimon/ACK/Window) ---------- */
/*
 * ACK ve Window aynı paketi (ACK) gönderir ama yorumlama yolları KASITLI
 * olarak ayrıdır:
 *   - ACK: RST -> unfiltered, yanıt yok -> filtered. Asla open/closed demez.
 *   - Window: RST'teki pencere alanı > 0 -> open, aksi halde closed.
 *     Modern stack'ler RST üzerinde pencereyi çoğunlukla 0 gönderdiği için
 *     bu çıkarım güvenilir değildir (nmap belgeleri de bunu belirtir).
 */
static int _probe_tcp_mode(PsWorker *w, int port, PsTcpMode mode, PortResult *pr) {
    int flags = 0;
    switch (mode) {
    case PS_TCP_SYN:    flags = TF_SYN; break;
    case PS_TCP_FIN:    flags = TF_FIN; break;
    case PS_TCP_NULL:   flags = 0; break;
    case PS_TCP_XMAS:   flags = TF_FIN | TF_PSH | TF_URG; break;
    case PS_TCP_MAIMON: flags = TF_FIN | TF_ACK; break;
    case PS_TCP_ACK:
    case PS_TCP_WINDOW: flags = TF_ACK; break;
    }

    /* Raw TCP dinleme yoksa (root yok): connect taramasına AÇIKÇA düş. */
    if (w->raw_tcp < 0) {
        w->degraded |= PS_DEGRADE_CONNECT;
        if (w->sd->stealth.spoof_mac_enabled) w->degraded |= PS_DEGRADE_MAC;
        pr->actual_method = PS_METHOD_CONNECT;
        return _probe_connect(w, port, pr);
    }

    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready &&
                  w->raw_tcp >= 0);
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        uint16_t sport  = (uint16_t)_rng_range(&w->seed, 1024, 65535);
        uint16_t ipid   = (uint16_t)_rng_next(&w->seed);
        uint32_t seq    = _rng_next(&w->seed);
        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);

        int ndeco = w->sd->stealth.decoy_count;
        ndeco = _clamp_int(ndeco, 0, PS_MAX_DECOYS);
        PsJob jobs[PS_MAX_DECOYS + 1];
        int nj = 0;
        jobs[nj].src = w->src_ip;
        jobs[nj].sport = sport;
        jobs[nj].real = 1;
        nj++;

        for (int i = 0; i < ndeco; i++) {
            uint32_t dip = 0;
            if (w->sd->stealth.decoy_ips[i][0]) {
                dip = inet_addr(w->sd->stealth.decoy_ips[i]);
                if (dip == INADDR_NONE) continue;
            } else if (!_random_decoy_ip(&w->seed, &dip)) {
                w->degraded |= PS_DEGRADE_DECOY;
                continue;
            }
            if (dip == w->rec->ip_addr) continue;
            jobs[nj].src = dip;
            jobs[nj].sport = (uint16_t)_rng_range(&w->seed, 1024, 65535);
            jobs[nj].real = 0;
            nj++;
        }

        for (int i = nj - 1; i > 0; i--) {
            int j = (int)(_rng_next(&w->seed) % (uint32_t)(i + 1));
            PsJob t = jobs[i]; jobs[i] = jobs[j]; jobs[j] = t;
        }

        double t0 = 0.0;
        uint16_t real_sport = 0;
        int real_sent = 0;

        for (int i = 0; i < nj; i++) {
            unsigned char pkt[64];
            int len = _build_tcp4(jobs[i].src, w->rec->ip_addr, jobs[i].sport,
                                  (uint16_t)port, (uint8_t)flags,
                                  seq ^ (uint32_t)i, (uint8_t)ttl,
                                  (uint16_t)(ipid + i), pkt, sizeof(pkt));
            if (len <= 0) continue;
            int snd = _send_packet(w, pkt, len, frag, use_l2);
            if (snd < 0 && use_l2) {
                /* L2 başarısız: aynı probe'u IP katmanından tekrar dene */
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
                snd = _send_packet(w, pkt, len, frag, 0);
            }
            if (snd < 0) continue;
            if (jobs[i].real) {
                t0 = _get_time_ms();
                real_sport = jobs[i].sport;
                real_sent = 1;
            } else {
                atomic_fetch_add(&w->rec->decoys_sent, 1);
            }
        }

        if (!real_sent) {
            if (use_l2) {
                /* L2 gönderim başarısız: IP katmanına düş, MAC spoof raporla */
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
                continue;
            }
            /* Raw socket yok: connect scan'e düş ve bunu açıkça raporla */
            w->degraded |= PS_DEGRADE_CONNECT;
            int st = _probe_connect(w, port, pr);
            pr->actual_method = PS_METHOD_CONNECT;
            return st;
        }

        int kind = 0, win = 0, rttl = 0;
        double rtt = 0.0;
        int omss = 0, ows = 0, odf = 0;
        char oopt[16] = {0};
        int wr = _wait_tcp_reply(w, w->rec->ip_addr, port, real_sport,
                                 t0, _timeout_ms(w), &kind, &win, &rttl, &rtt,
                                 &omss, &ows, &odf, oopt, sizeof(oopt));
        if (wr < 0) return -1;
        if (wr == 0) { pr->retransmits = attempt; continue; }

        pr->rtt_ms = rtt;
        pr->ttl = rttl;
        pr->tcp_window = win;
        pr->tcp_mss = omss;
        pr->tcp_wscale = ows;
        pr->ip_df = odf;
        strncpy(pr->tcp_opt_order, oopt, sizeof(pr->tcp_opt_order) - 1);
        pr->retransmits = attempt;
        pr->actual_method = use_l2 ? PS_METHOD_RAW_L2 : PS_METHOD_RAW_IP;
        _note_rtt(w->rec, rtt);

        if (mode == PS_TCP_ACK) {
            /* ACK scan yalnız firewall durumunu söyler. */
            if (kind == 2) return PORT_UNFILTERED;
            return PORT_FILTERED;
        }
        if (mode == PS_TCP_WINDOW) {
            /*
             * RST penceresi > 0 ise açık kabul edilir; modern stack'lerde
             * RST window çoğunlukla 0 olduğundan sonuç güvenilmez olabilir.
             */
            if (kind == 2) return (win > 0) ? PORT_OPEN : PORT_CLOSED;
            return PORT_FILTERED;
        }
        if (mode == PS_TCP_SYN) {
            if (kind == 1) return PORT_OPEN;
            if (kind == 2) return PORT_CLOSED;
            return PORT_FILTERED;
        }
        /* FIN / NULL / XMAS / Maimon */
        if (kind == 2) return PORT_CLOSED;
        if (kind == 1) return PORT_OPEN;      /* bozuk stack: SYN/ACK */
        return PORT_OPEN_FILTERED;
    }

    pr->retransmits = retries;
    if (mode == PS_TCP_SYN || mode == PS_TCP_ACK || mode == PS_TCP_WINDOW)
        return PORT_FILTERED;
    return PORT_OPEN_FILTERED;
}

/* ---------- ICMP dinleme (UDP ve IP proto için ortak) ---------- */
/*
 * Gelen ICMP paketini, gönderdiğimiz orijinal paketin gömülü başlığıyla
 * eşleştirir. type/code döner; 1 = eşleşti.
 */
static int _icmp_match(PsWorker *w, const unsigned char *buf, int n,
                       int proto, int dport, int sport, uint32_t echo_id,
                       int *out_type, int *out_code) {
    if (n < 28) return 0;
    const struct iphdr *oip = (const struct iphdr *)buf;
    int ihl = oip->ihl * 4;
    if (ihl < 20 || n < ihl + 8) return 0;

    const struct icmphdr *ic = (const struct icmphdr *)(buf + ihl);
    int type = ic->type;
    int code = ic->code;

    if (proto == IPPROTO_ICMP && type == ICMP_ECHOREPLY) {
        if (ntohs(ic->un.echo.id) == (uint16_t)echo_id) {
            *out_type = type;
            *out_code = code;
            return 1;
        }
        return 0;
    }

    if (type != ICMP_DEST_UNREACH) return 0;

    int off = ihl + 8;
    if (n < off + 20) return 0;
    const struct iphdr *in = (const struct iphdr *)(buf + off);
    int ihl2 = in->ihl * 4;
    if (ihl2 < 20 || n < off + ihl2) return 0;

    if (in->daddr != w->rec->ip_addr) return 0;   /* hedefe giden paketimiz */
    if (in->saddr != w->src_ip) return 0;         /* bizim kaynak IP'miz */
    if (proto > 0 && in->protocol != (uint8_t)proto) return 0;

    if (proto == IPPROTO_UDP && dport > 0 && sport > 0) {
        if (n < off + ihl2 + 8) return 0;
        const struct udphdr *u = (const struct udphdr *)(buf + off + ihl2);
        if (ntohs(u->source) != (uint16_t)sport) return 0;
        if (ntohs(u->dest)   != (uint16_t)dport) return 0;
    }

    *out_type = type;
    *out_code = code;
    return 1;
}

/* 1 = eşleşen ICMP, 0 = timeout, -1 = iptal */
static int _icmp_wait(PsWorker *w, double end_ms, int proto, int dport, int sport,
                      uint32_t echo_id, int *type, int *code) {
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end_ms - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;

        struct pollfd pfd;
        pfd.fd = w->icmp;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc == 0) continue;
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        unsigned char buf[1500];
        int n = (int)recv(w->icmp, buf, sizeof(buf), 0);
        if (n <= 0) continue;
        if (_icmp_match(w, buf, n, proto, dport, sport, echo_id, type, code))
            return 1;
    }
}

/* ---------- UDP scan ---------- */
/*
 * UDP'de yanıtsızlık "kapalı" DEĞİLDİR. Doğru semantik:
 *   - gerçek UDP yanıtı          -> open
 *   - ICMP type 3 code 3 (port)  -> closed
 *   - diğer ICMP unreachable     -> filtered
 *   - timeout                    -> open|filtered
 */
static int _probe_udp(PsWorker *w, int port, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready);
    int can_raw = (w->raw_send >= 0);
    int can_icmp = (w->icmp >= 0);

    pr->actual_method = PS_METHOD_UDP;
    if (!can_raw || !can_icmp) w->degraded |= PS_DEGRADE_RAW;
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    /* Protocol-specific UDP probe payloads so DNS/NTP/SNMP/NBNS/SSDP actually respond */
    unsigned char payload[64];
    int payload_len = 8;
    memset(payload, 0, sizeof(payload));
    if (port == 53 || port == 5353) {
        /* Standard DNS query for version.bind CHAOS TXT */
        static const unsigned char dns_q[] = {
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'v','e','r','s','i','o','n', 0x04, 'b','i','n','d', 0x00,
            0x00, 0x10, 0x00, 0x03
        };
        memcpy(payload, dns_q, sizeof(dns_q));
        payload_len = (int)sizeof(dns_q);
    } else if (port == 123) {
        /* NTP v3 client request (48 bytes) */
        payload[0] = 0x1b;
        payload_len = 48;
    } else if (port == 161) {
        /* SNMPv1 GetRequest community="public" OID 1.3.6.1.2.1.1.1.0 (sysDescr) */
        static const unsigned char snmp_q[] = {
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 'p','u','b','l','i','c',
            0xa0, 0x19, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04, 0x02, 0x01, 0x00,
            0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06,
            0x01, 0x02, 0x01, 0x05, 0x00
        };
        memcpy(payload, snmp_q, sizeof(snmp_q));
        payload_len = (int)sizeof(snmp_q);
    } else if (port == 137) {
        /* NetBIOS NBSTAT wildcard query */
        static const unsigned char nb_q[] = {
            0x80, 0xf0, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
            0x00, 0x01
        };
        memcpy(payload, nb_q, sizeof(nb_q));
        payload_len = (int)sizeof(nb_q);
    }

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (us == INVALID_SOCKET) return PORT_FILTERED;

        struct sockaddr_in ba;
        memset(&ba, 0, sizeof(ba));
        ba.sin_family      = AF_INET;
        ba.sin_addr.s_addr = htonl(INADDR_ANY);
        ba.sin_port        = 0;
        if (bind(us, (struct sockaddr *)&ba, sizeof(ba)) < 0) {
            close(us);
            return PORT_FILTERED;
        }
        struct sockaddr_in la;
        socklen_t ll = sizeof(la);
        if (getsockname(us, (struct sockaddr *)&la, &ll) < 0) {
            close(us);
            return PORT_FILTERED;
        }
        uint16_t sport = ntohs(la.sin_port);

        struct sockaddr_in da;
        memset(&da, 0, sizeof(da));
        da.sin_family      = AF_INET;
        da.sin_port        = htons((uint16_t)port);
        da.sin_addr.s_addr = w->rec->ip_addr;

        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);
        int sent = 0;
        if (can_raw) {
            unsigned char pkt[128];
            int len = _build_udp4(w->src_ip, w->rec->ip_addr, sport,
                                  (uint16_t)port, payload, payload_len,
                                  (uint8_t)ttl, pkt, sizeof(pkt));
            if (len > 0) {
                int snd = _send_packet(w, pkt, len, frag, use_l2);
                if (snd < 0 && use_l2) {
                    w->degraded |= PS_DEGRADE_MAC;
                    use_l2 = 0;
                    snd = _send_packet(w, pkt, len, frag, 0);
                }
                if (snd == 0) sent = 1;
            }
        }
        if (!sent) {
            if (use_l2 && can_raw) {
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
            }
            if (sendto(us, payload, sizeof(payload), 0,
                       (struct sockaddr *)&da, sizeof(da)) < 0) {
                close(us);
                continue;
            }
            atomic_fetch_add(&w->rec->packets_sent, 1);
            if (!can_raw || !can_icmp) w->degraded |= PS_DEGRADE_RAW;
        }

        double t0 = _get_time_ms();
        double end = t0 + (double)_timeout_ms(w);
        int result = -2;

        while (result == -2) {
            if (_cancelled(w)) { close(us); return -1; }
            double now = _get_time_ms();
            int rem = (int)(end - now);
            if (rem <= 0) break;
            if (rem > 100) rem = 100;

            struct pollfd pfds[2];
            int nf = 0;
            pfds[nf].fd = us; pfds[nf].events = POLLIN; pfds[nf].revents = 0; nf++;
            if (can_icmp) {
                pfds[nf].fd = w->icmp;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                nf++;
            }
            int rc = poll(pfds, (nfds_t)nf, rem);
            if (rc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (rc == 0) continue;

            if (pfds[0].revents & POLLIN) {
                unsigned char rbuf[512];
                struct sockaddr_in fr;
                socklen_t fl = sizeof(fr);
                int n = (int)recvfrom(us, rbuf, sizeof(rbuf), 0,
                                      (struct sockaddr *)&fr, &fl);
                if (n >= 0 && fr.sin_addr.s_addr == w->rec->ip_addr &&
                    ntohs(fr.sin_port) == (uint16_t)port) {
                    pr->rtt_ms = _get_time_ms() - t0;
                    pr->actual_method = PS_METHOD_UDP;
                    _note_rtt(w->rec, pr->rtt_ms);
                    result = PORT_OPEN;
                    break;
                }
            }
            if (can_icmp && (pfds[nf - 1].revents & POLLIN)) {
                unsigned char ibuf[1500];
                int n = (int)recv(w->icmp, ibuf, sizeof(ibuf), 0);
                int type = 0, code = 0;
                if (n > 0 && _icmp_match(w, ibuf, n, IPPROTO_UDP, port, sport,
                                         0, &type, &code)) {
                    pr->rtt_ms = _get_time_ms() - t0;
                    _note_rtt(w->rec, pr->rtt_ms);
                    if (type == ICMP_DEST_UNREACH && code == ICMP_PORT_UNREACH)
                        result = PORT_CLOSED;
                    else
                        result = PORT_FILTERED;
                    break;
                }
            }
        }

        close(us);
        pr->retransmits = attempt;
        if (result == PORT_OPEN || result == PORT_CLOSED || result == PORT_FILTERED)
            return result;
    }
    return PORT_OPEN_FILTERED;
}

/* ---------- IP protocol scan (nmap -sO) ---------- */
static int _probe_ip_proto(PsWorker *w, int proto, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready);

    pr->actual_method = PS_METHOD_IP_PROTO;
    if (w->raw_send < 0 || w->icmp < 0) {
        w->degraded |= PS_DEGRADE_RAW;
        return PORT_FILTERED;
    }
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        unsigned char icmp_payload[8];
        int payload_len = 0;
        uint32_t echo_id = _rng_next(&w->seed) & 0xFFFF;
        if (proto == IPPROTO_ICMP) {
            memset(icmp_payload, 0, sizeof(icmp_payload));
            struct icmphdr *ih = (struct icmphdr *)icmp_payload;
            ih->type = ICMP_ECHO;
            ih->code = 0;
            ih->un.echo.id = htons((uint16_t)echo_id);
            ih->un.echo.sequence = htons(1);
            ih->checksum = _cksum(icmp_payload, 8);
            payload_len = 8;
        }

        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);
        unsigned char pkt[64];
        int len = _build_ip4(w->src_ip, w->rec->ip_addr, (uint8_t)proto,
                             icmp_payload, payload_len, (uint8_t)ttl,
                             pkt, sizeof(pkt));
        if (len <= 0) continue;
        int snd = _send_packet(w, pkt, len, (frag && payload_len > 8), use_l2);
        if (snd < 0 && use_l2) {
            w->degraded |= PS_DEGRADE_MAC;
            use_l2 = 0;
            snd = _send_packet(w, pkt, len, (frag && payload_len > 8), 0);
        }
        if (snd < 0) {
            w->degraded |= PS_DEGRADE_RAW;
            return PORT_FILTERED;
        }

        double t0 = _get_time_ms();
        int type = 0, code = 0;
        int wr = _icmp_wait(w, t0 + (double)_timeout_ms(w), proto, -1, -1,
                            echo_id, &type, &code);
        if (wr < 0) return -1;
        if (wr == 0) { pr->retransmits = attempt; continue; }

        pr->rtt_ms = _get_time_ms() - t0;
        pr->retransmits = attempt;
        _note_rtt(w->rec, pr->rtt_ms);

        if (type == ICMP_DEST_UNREACH && code == ICMP_PROT_UNREACH)
            return PORT_CLOSED;
        if (proto == IPPROTO_ICMP && type == ICMP_ECHOREPLY)
            return PORT_OPEN;
        return PORT_FILTERED;
    }
    return PORT_OPEN_FILTERED;
}

/* ---------- Probe dağıtıcısı ---------- */
static int _probe_port(PsWorker *w, int port, PortResult *pr) {
    if (w->rec->is_ipv6) return _probe_connect(w, port, pr);
    switch (w->sd->type) {
    case PS_SCAN_CONNECT:
        return _probe_connect(w, port, pr);
    case PS_SCAN_SYN:
        return _probe_tcp_mode(w, port, PS_TCP_SYN, pr);
    case PS_SCAN_FIN:
        return _probe_tcp_mode(w, port, PS_TCP_FIN, pr);
    case PS_SCAN_NULL:
        return _probe_tcp_mode(w, port, PS_TCP_NULL, pr);
    case PS_SCAN_XMAS:
        return _probe_tcp_mode(w, port, PS_TCP_XMAS, pr);
    case PS_SCAN_MAIMON:
        return _probe_tcp_mode(w, port, PS_TCP_MAIMON, pr);
    case PS_SCAN_ACK:
        return _probe_tcp_mode(w, port, PS_TCP_ACK, pr);
    case PS_SCAN_WINDOW:
        return _probe_tcp_mode(w, port, PS_TCP_WINDOW, pr);
    case PS_SCAN_UDP:
        return _probe_udp(w, port, pr);
    case PS_SCAN_IP_PROTO:
        return _probe_ip_proto(w, port, pr);
    default:
        return -1;
    }
}

/* ---------- Worker soketleri ---------- */
static void _worker_close(PsWorker *w) {
    if (w->raw_send >= 0) close(w->raw_send);
    if (w->raw_tcp  >= 0) close(w->raw_tcp);
    if (w->icmp     >= 0) close(w->icmp);
    if (w->l2       >= 0) close(w->l2);
    w->raw_send = w->raw_tcp = w->icmp = w->l2 = -1;
    w->l2_ready = 0;
}

static void _worker_open(PsWorker *w) {
    w->raw_send = w->raw_tcp = w->icmp = w->l2 = -1;
    w->l2_ready = 0;
    w->degraded = 0;
    w->src_ip = _local_ip();

    PortScanType t = w->sd->type;

    if (t == PS_SCAN_CONNECT) {
        /* Connect scan kernel TCP kullanır; MAC spoof/L2 uygulanamaz. */
        if (w->sd->stealth.spoof_mac_enabled)
            w->degraded |= PS_DEGRADE_MAC;
        return;
    }

    w->raw_send = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (w->raw_send >= 0) {
        int on = 1;
        setsockopt(w->raw_send, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));
    }

    if (t == PS_SCAN_UDP || t == PS_SCAN_IP_PROTO) {
        w->icmp = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (w->raw_send < 0 || w->icmp < 0)
            w->degraded |= PS_DEGRADE_RAW;
    } else {
        w->raw_tcp = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
        if (w->raw_send < 0 || w->raw_tcp < 0)
            w->degraded |= PS_DEGRADE_CONNECT;   /* connect'e düşülecek */
    }

    if (w->sd->stealth.spoof_mac_enabled) {
        if (!_l2_open(w)) {
            w->degraded |= PS_DEGRADE_MAC;
            if (w->l2 >= 0) { close(w->l2); w->l2 = -1; }
            w->l2_ready = 0;
        } else {
            w->l2_ready = 1;
        }
    }
}

/* ---------- Worker thread ---------- */
static void *_worker(void *arg) {
    PsWorker *w = (PsWorker *)arg;

    for (int i = 0; i < w->count; i++) {
        if (_cancelled(w)) break;
        int port = w->ports[w->start + i];

        PortResult pr;
        memset(&pr, 0, sizeof(pr));
        pr.port = port;
        strncpy(pr.service, portscan_service_name(port),
                sizeof(pr.service) - 1);

        int st = _probe_port(w, port, &pr);
        if (st < 0) break;   /* iptal */

        if (st == PORT_OPEN)
            pr.vuln_count = portscan_lookup_vulns_ex(pr.product, pr.service,
                                                     pr.version, pr.info,
                                                     pr.vulns, PS_MAX_PORT_VULNS);

        _record_probe(w, port, &pr, st);
    }
    return NULL;
}

/* ---------- Hedef kaydı yardımcıları ---------- */
static int _session_cancelled(PsTargetRecord *r) {
    return atomic_load(&g_session_cancel) || atomic_load(&r->cancel);
}

static void _mark_cancelled(PsTargetRecord *r) {
    platform_mutex_lock(&r->lock);
    r->data.is_scanning = 0;
    r->data.scan_complete = 1;
    r->data.cancelled = 1;
    r->data.generation++;
    platform_mutex_unlock(&r->lock);
}

static void _reset_record(PsTargetRecord *r, const SessionData *sd) {
    platform_mutex_lock(&r->lock);
    _free_results_ports(&r->data);
    memset(&r->data, 0, sizeof(r->data));
    strncpy(r->data.target_ip, r->target_ip, MAX_IP_LEN - 1);
    r->data.scan_type         = sd->type;
    r->data.stealth           = sd->stealth;
    r->data.total_target_ports= sd->port_count;
    r->data.generation        = 1;
    platform_mutex_unlock(&r->lock);

    platform_mutex_lock(&r->rtt_lock);
    r->srtt_ms = 0.0;
    r->rttvar_ms = 0.0;
    r->rtt_samples = 0;
    platform_mutex_unlock(&r->rtt_lock);

    atomic_store(&r->cancel, 0);
    atomic_store(&r->packets_sent, 0);
    atomic_store(&r->decoys_sent, 0);
}

/* ---------- Bir hedefin tüm portlarını tara ---------- */
/* ---------- Sürüm tespiti aşaması ---------- */
typedef struct {
    PsTargetRecord *rec;
    int            *slots;      /* ports[] içindeki indeksler */
    int             n;
    _Atomic int     next;
    int             timeout_ms;
} PsVersionCtx;

static void *_version_worker(void *arg) {
    PsVersionCtx *c = (PsVersionCtx *)arg;
    char ip[MAX_IP_LEN];
    strncpy(ip, c->rec->target_ip, MAX_IP_LEN - 1);
    ip[MAX_IP_LEN - 1] = '\0';

    for (;;) {
        if (atomic_load(&c->rec->cancel) || atomic_load(&g_session_cancel)) break;
        int i = atomic_fetch_add(&c->next, 1);
        if (i >= c->n) break;
        int idx = c->slots[i];

        int port = 0;
        char svc[32] = {0};
        platform_mutex_lock(&c->rec->lock);
        if (idx < c->rec->data.ports_count) {
            port = c->rec->data.ports[idx].port;
            strncpy(svc, c->rec->data.ports[idx].service, sizeof(svc) - 1);
        }
        platform_mutex_unlock(&c->rec->lock);
        if (port <= 0) continue;
        if (strcmp(svc, "unknown") == 0) svc[0] = '\0';

        ServiceProbeResult sp;
        int got = service_probe_tcp(ip, port, svc, c->timeout_ms, &sp);
        if (!got || !sp.service[0]) continue;

        platform_mutex_lock(&c->rec->lock);
        PortScanResults *d = &c->rec->data;
        if (idx < d->ports_count && d->ports[idx].port == port) {
            PortResult *p = &d->ports[idx];
            if (sp.service[0]) snprintf(p->service, sizeof(p->service), "%s", sp.service);
            if (sp.product[0]) snprintf(p->product, sizeof(p->product), "%s", sp.product);
            if (sp.version[0]) snprintf(p->version, sizeof(p->version), "%s", sp.version);
            if (sp.info[0])    snprintf(p->info, sizeof(p->info), "%s", sp.info);
            if (sp.banner[0])  snprintf(p->banner, sizeof(p->banner), "%s", sp.banner);
            if (sp.os_hint[0]) snprintf(p->os_hint, sizeof(p->os_hint), "%s", sp.os_hint);
            p->is_ssl = sp.is_ssl ? 1 : 0;
            if (sp.is_auth_required) p->is_auth_required = 1;
            p->version_confidence = sp.confidence;
            p->vuln_count = portscan_lookup_vulns_ex(p->product, p->service,
                                                     p->version, p->info,
                                                     p->vulns, PS_MAX_PORT_VULNS);
            if (sp.os_hint[0]) _apply_os_hint(d, sp.os_hint);
            if (sp.version[0]) d->version_detected++;
            _recalc_vuln_stats_locked(d);
            d->generation++;
        }
        platform_mutex_unlock(&c->rec->lock);
    }
    return NULL;
}

/* Açık portlarda servis/sürüm tespiti; tarama bittikten sonra çalışır. */
static void _run_version_phase(PsTargetRecord *r, int timeout_ms, int nthreads) {
    int *slots = NULL;
    int n = 0;

    platform_mutex_lock(&r->lock);
    PortScanResults *d = &r->data;
    d->versioning = 1;
    d->version_detected = 0;
    d->generation++;
    for (int i = 0; i < d->ports_count; i++)
        if (d->ports[i].status == PORT_OPEN) n++;
    if (n > 0) {
        slots = (int *)malloc((size_t)n * sizeof(int));
        if (slots) {
            int k = 0;
            for (int i = 0; i < d->ports_count; i++)
                if (d->ports[i].status == PORT_OPEN) slots[k++] = i;
        } else {
            n = 0;
        }
    }
    platform_mutex_unlock(&r->lock);

    if (n > 0 && slots) {
        PsVersionCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.rec = r;
        ctx.slots = slots;
        ctx.n = n;
        ctx.timeout_ms = timeout_ms;
        atomic_store(&ctx.next, 0);

        int nv = nthreads;
        if (nv > n) nv = n;
        if (nv > 8) nv = 8;
        if (nv < 1) nv = 1;

        platform_thread_t th[8];
        int created[8] = {0};
        int started = 0;
        for (int i = 0; i < nv; i++) {
            if (platform_thread_create(&th[i], _version_worker, &ctx) == 0) {
                created[i] = 1;
                started++;
            }
        }
        if (started == 0) {
            _version_worker(&ctx);   /* thread yok: sıralı çalıştır */
        } else {
            for (int i = 0; i < nv; i++)
                if (created[i]) pthread_join(th[i], NULL);
        }
    }

    free(slots);

    platform_mutex_lock(&r->lock);
    d->versioning = 0;
    _recalc_vuln_stats_locked(d);
    d->generation++;
    platform_mutex_unlock(&r->lock);
}

/* Sprint 4: acik portlarda opsiyonel aktif yapilandirma denetimi. */
typedef struct {
    int  port;
    char service[32];
    int  is_ssl;
} PsAuditJob;

static void _run_audit_phase(PsTargetRecord *r, int timeout_ms) {
    char ip[MAX_IP_LEN];
    strncpy(ip, r->target_ip, sizeof(ip) - 1);
    ip[sizeof(ip) - 1] = '\0';

    int n = 0;
    PsAuditJob *jobs = NULL;
    platform_mutex_lock(&r->lock);
    PortScanResults *d = &r->data;
    if (d->ports_count > 0) {
        jobs = (PsAuditJob *)calloc((size_t)d->ports_count, sizeof(*jobs));
        if (jobs) {
            for (int i = 0; i < d->ports_count; i++) {
                if (d->ports[i].status != PORT_OPEN) continue;
                jobs[n].port = d->ports[i].port;
                if (strcmp(d->ports[i].service, "unknown") != 0)
                    snprintf(jobs[n].service, sizeof(jobs[n].service), "%s",
                             d->ports[i].service);
                jobs[n].is_ssl = d->ports[i].is_ssl;
                n++;
            }
        }
    }
    platform_mutex_unlock(&r->lock);
    if (!jobs || n <= 0) { free(jobs); return; }

    for (int i = 0; i < n; i++) {
        if (atomic_load(&r->cancel) || atomic_load(&g_session_cancel)) break;
        PortAuditReport rep;
        int nf = audit_probe_port(ip, jobs[i].port, jobs[i].service,
                                  jobs[i].is_ssl, timeout_ms, &rep);
        if (nf > 0) {
            audit_store_add(&rep);
            platform_mutex_lock(&r->lock);
            r->data.audit_findings += nf;
            r->data.generation++;
            platform_mutex_unlock(&r->lock);
        }
    }
    free(jobs);
}

static void _run_target(PsTargetRecord *r, const SessionData *sd,
                        const PsTiming *tm, int nthreads, int vthreads) {
    if (_session_cancelled(r)) {
        _mark_cancelled(r);
        return;
    }

    platform_mutex_lock(&r->lock);
    r->data.is_scanning   = 1;
    r->data.scan_complete = 0;
    r->data.cancelled     = 0;
    r->data.generation++;
    platform_mutex_unlock(&r->lock);

    double t0 = _get_time_ms();
    int total = sd->port_count;
    if (total <= 0) {
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }
    int *ports = (int *)malloc((size_t)total * sizeof(int));
    if (!ports) {
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }
    memcpy(ports, sd->ports, (size_t)total * sizeof(int));

    uint32_t shseed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)r;
    if (sd->stealth.randomize_port_order)
        _shuffle_ports(ports, total, &shseed);

    int nt = _clamp_int(nthreads, 1, total);
    PsWorker *ws = (PsWorker *)calloc((size_t)nt, sizeof(PsWorker));
    platform_thread_t *ths = (platform_thread_t *)calloc((size_t)nt,
                                                         sizeof(platform_thread_t));
    unsigned char *created = (unsigned char *)calloc((size_t)nt, 1);

    if (!ws || !ths || !created) {
        free(ws); free(ths); free(created); free(ports);
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }

    int pt = total / nt;
    int rm = total % nt;
    int idx = 0;

    for (int i = 0; i < nt; i++) {
        int cnt = pt + (i < rm ? 1 : 0);
        if (cnt <= 0) continue;

        PsWorker *w = &ws[i];
        w->rec      = r;
        w->sd       = sd;
        w->tm       = *tm;
        w->ports    = ports;
        w->start    = idx;
        w->count    = cnt;
        w->nthreads = nt;
        w->seed     = (uint32_t)_get_time_ms()
                      ^ (uint32_t)(i * 2654435761u)
                      ^ (uint32_t)(uintptr_t)w;

        /* Soketler ana thread'de açılır; worker yalnız kullanır. */
        _worker_open(w);

        if (platform_thread_create(&ths[i], _worker, w) == 0) {
            created[i] = 1;
        } else {
            /* Thread açılamazsa bu dilimi sırayla çalıştır. */
            _worker(w);
        }
        idx += cnt;
    }

    for (int i = 0; i < nt; i++) {
        if (created[i]) pthread_join(ths[i], NULL);
        _worker_close(&ws[i]);
    }

    free(ws);
    free(ths);
    free(created);
    free(ports);

    /* Sürüm tespiti: yalnız TCP tabanlı taramalarda ve açık port varsa. */
    if (sd->stealth.service_detect && sd->type != PS_SCAN_UDP &&
        sd->type != PS_SCAN_IP_PROTO) {
        int vtmo = (int)(1200.0 * tm->timeout_mult);
        if (vtmo < 400) vtmo = 400;
        if (vtmo > 4000) vtmo = 4000;
        _run_version_phase(r, vtmo, vthreads);
    }

    /* Sprint 4: opsiyonel aktif yapilandirma denetimi (varsayilan kapali). */
    if (atomic_load(&g_active_audit)) {
        int atmo = (int)(800.0 * tm->timeout_mult);
        if (atmo < 400) atmo = 400;
        if (atmo > 1500) atmo = 1500;
        _run_audit_phase(r, atmo);
    }

    long long sent = atomic_load(&r->packets_sent);
    double elapsed = (_get_time_ms() - t0) / 1000.0;

    platform_mutex_lock(&r->lock);
    PortScanResults *d = &r->data;
    d->scan_time_sec = elapsed;
    d->finished_at   = time(NULL);
    d->actual_pps    = elapsed > 0.0 ? (double)sent / elapsed : 0.0;
    d->packets_sent  = (int)sent;
    d->decoys_sent   = atomic_load(&r->decoys_sent);
    d->is_scanning   = 0;
    d->scan_complete = 1;
    d->cancelled     = (atomic_load(&r->cancel) ||
                        atomic_load(&g_session_cancel)) ? 1 : 0;
    _recalc_vuln_stats_locked(d);
    d->generation++;

    /* Snapshot open ports for SQLite3 scan history & diff */
    char sip[MAX_IP_LEN] = "", sos[64] = "";
    int svulns = d->total_vulns_found;
    int scrit = d->crit_vuln_count;
    int scancelled = d->cancelled;
    StoragePortEntry *sp_arr = NULL;
    int sp_n = 0;
    if (storage_is_ready() && !scancelled && d->ports_count > 0) {
        snprintf(sip, sizeof(sip), "%s", d->target_ip);
        snprintf(sos, sizeof(sos), "%s", d->os_guess);
        int cap = d->ports_count < 256 ? d->ports_count : 256;
        sp_arr = (StoragePortEntry *)calloc((size_t)cap, sizeof(StoragePortEntry));
        if (sp_arr) {
            for (int i = 0; i < d->ports_count && sp_n < cap; i++) {
                if (d->ports[i].status != PORT_OPEN &&
                    d->ports[i].status != PORT_OPEN_FILTERED) continue;
                sp_arr[sp_n].port = d->ports[i].port;
                snprintf(sp_arr[sp_n].proto, sizeof(sp_arr[sp_n].proto), "%s",
                         d->scan_type == PS_SCAN_UDP ? "udp" : "tcp");
                snprintf(sp_arr[sp_n].service, sizeof(sp_arr[sp_n].service), "%s",
                         d->ports[i].service);
                snprintf(sp_arr[sp_n].product, sizeof(sp_arr[sp_n].product), "%s",
                         d->ports[i].product);
                snprintf(sp_arr[sp_n].version, sizeof(sp_arr[sp_n].version), "%s",
                         d->ports[i].version);
                sp_arr[sp_n].cve_count = d->ports[i].vuln_count;
                sp_n++;
            }
        }
    }
    platform_mutex_unlock(&r->lock);

    if (sp_arr) {
        StorageSonarDiff diff;
        if (storage_save_sonar_scan(sip, sos, sp_arr, sp_n, svulns, &diff) == 0 &&
            diff.prev_scan_exists && (diff.new_open_ports > 0 || diff.new_cves > 0)) {
            fprintf(stderr, "[SONAR] Diff for %s: +%d new open ports, %+d CVEs vs previous scan\n",
                    sip, diff.new_open_ports, diff.new_cves);
        }
        free(sp_arr);
        if (scrit > 0) {
            char cdet[160];
            snprintf(cdet, sizeof(cdet), "SONAR found %d CRITICAL CVEs (%d total) on %s",
                     scrit, svulns, sip);
            notifier_emit(NOTIF_EVT_CRIT_CVE, "CRITICAL",
                          "Critical CVE Discovered", sip, "", cdet);
        }
    }
}

/* ---------- Oturum yöneticisi ---------- */
typedef struct {
    platform_mutex_t    lock;
    PsTargetRecord    **recs;
    int                 count;
    int                 cursor;
    const SessionData  *sd;
    PsTiming            tm;
    int                 nthreads;
    int                 vthreads;
} TargetPool;

/* A slow target holds up its own runner only. */
static void *_target_runner(void *arg) {
    TargetPool *p = (TargetPool *)arg;
    while (!atomic_load(&g_session_cancel)) {
        platform_mutex_lock(&p->lock);
        PsTargetRecord *r = (p->cursor < p->count) ? p->recs[p->cursor++] : NULL;
        platform_mutex_unlock(&p->lock);
        if (!r) break;
        _run_target(r, p->sd, &p->tm, p->nthreads, p->vthreads);
    }
    return NULL;
}

static void *_session_manager(void *arg) {
    SessionData *sd = (SessionData *)arg;
    PsTiming tm;
    _resolve_timing(&sd->stealth, &tm);
    _pacer_init(tm.max_rate, tm.min_rate);

    int n = sd->target_count;

    if (sd->mode == PS_MODE_PARALLEL) {
        int width = _clamp_int(n, 1, PS_THREAD_BUDGET), started = 0;
        TargetPool pool = {.recs = sd->recs, .count = n, .cursor = 0, .sd = sd, .tm = tm,
                           .nthreads = _clamp_int(PS_THREAD_BUDGET / width, 1, tm.threads),
                           .vthreads = _clamp_int(8 / width, 1, 6)};
        platform_thread_t ths[PS_THREAD_BUDGET];
        platform_mutex_init(&pool.lock);
        while (started < width && platform_thread_create(&ths[started], _target_runner, &pool) == 0) started++;
        if (!started) _target_runner(&pool);
        for (int i = 0; i < started; i++) pthread_join(ths[i], NULL);
        platform_mutex_destroy(&pool.lock);
    } else {
        for (int i = 0; i < n; i++) {
            if (atomic_load(&g_session_cancel)) break;
            _run_target(sd->recs[i], sd, &tm, tm.threads, 6);
        }
    }

    if (atomic_load(&g_session_cancel)) {
        for (int i = 0; i < n; i++) {
            PsTargetRecord *r = sd->recs[i];
            int complete;
            platform_mutex_lock(&r->lock);
            complete = r->data.scan_complete;
            platform_mutex_unlock(&r->lock);
            if (!complete) _mark_cancelled(r);
        }
    }

    _pacer_destroy();

    atomic_store(&g_session_running, 0);
    free(sd->recs);
    free(sd->ports);
    free(sd->ips);
    free(sd);
    return NULL;
}

/* ---------- Port listesi çözümleme ---------- */
static int _resolve_ports(const PortSpec *spec, PortScanType type,
                          int **out_ports, int *out_count,
                          char *err, size_t err_sz) {
    int maxp = (type == PS_SCAN_IP_PROTO) ? 255 : 65535;

    unsigned char *seen = (unsigned char *)calloc(65536, 1);
    if (!seen) {
        PS_ERR("Bellek yetersiz");
        return 0;
    }
    int n = 0;

    if (spec->kind == PS_SPEC_TOP) {
        if (type == PS_SCAN_IP_PROTO) {
            for (int i = 0; i < PS_TOP_PROTOCOL_COUNT; i++) {
                int v = g_top_protocols[i];
                if (v >= 1 && v <= maxp && !seen[v]) { seen[v] = 1; n++; }
            }
        } else {
            int c = spec->top_count;
            if (c <= 0 || c > PS_TOP_PORTS_COUNT) c = PS_TOP_PORTS_COUNT;
            for (int i = 0; i < c; i++) {
                int v = g_top_ports[i];
                if (v >= 1 && v <= maxp && !seen[v]) { seen[v] = 1; n++; }
            }
        }
    } else if (spec->kind == PS_SPEC_RANGE) {
        int a = spec->start_port;
        int b = spec->end_port;
        if (a < 1 || a > maxp || b < 1 || b > maxp || b < a) {
            PS_ERR("Invalid port range (%d-%d)", a, b);
            free(seen);
            return 0;
        }
        for (int v = a; v <= b; v++) {
            if (!seen[v]) {
                seen[v] = 1;
                n++;
                if (n > PS_MAX_SCAN_PORTS) {
                    PS_ERR("At most %d ports are supported", PS_MAX_SCAN_PORTS);
                    free(seen);
                    return 0;
                }
            }
        }
    } else {
        for (int i = 0; i < spec->count; i++) {
            int v = spec->ports[i];
            if (v < 1 || v > maxp) continue;
            if (!seen[v]) {
                seen[v] = 1;
                n++;
                if (n > PS_MAX_PORTS) {
                    PS_ERR("At most %d ports are supported", PS_MAX_PORTS);
                    free(seen);
                    return 0;
                }
            }
        }
    }

    if (n <= 0) {
        PS_ERR("The list of ports is empty");
        free(seen);
        return 0;
    }

    int *arr = (int *)malloc((size_t)n * sizeof(int));
    if (!arr) {
        PS_ERR("Bellek yetersiz");
        free(seen);
        return 0;
    }
    int k = 0;
    for (int v = 1; v <= maxp; v++)
        if (seen[v]) arr[k++] = v;
    free(seen);

    *out_ports = arr;
    *out_count = k;
    return 1;
}

/* ---------- Public: yaşam döngüsü ---------- */
void portscan_init(void) {
    if (g_initialized) return;
    platform_mutex_init(&g_cfg_lock);
    platform_mutex_init(&g_targets_lock);
    cve_db_init();
    audit_store_clear();
    g_stealth = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    g_targets = NULL;
    g_target_count = 0;
    g_session_thread_valid = 0;
    atomic_store(&g_session_running, 0);
    atomic_store(&g_session_cancel, 0);
    g_initialized = 1;
}

void portscan_cleanup(void) {
    if (!g_initialized) return;

    portscan_stop();

    platform_mutex_lock(&g_targets_lock);
    int has_thread = g_session_thread_valid;
    platform_thread_t th = g_session_thread;
    g_session_thread_valid = 0;
    platform_mutex_unlock(&g_targets_lock);

    if (has_thread) pthread_join(th, NULL);

    platform_mutex_lock(&g_targets_lock);
    _free_targets_locked();
    platform_mutex_unlock(&g_targets_lock);

    cve_db_cleanup();
    platform_mutex_destroy(&g_targets_lock);
    platform_mutex_destroy(&g_cfg_lock);
    g_initialized = 0;
}

int portscan_recheck_vulns(void) {
    if (!g_initialized) return 0;
    int total = 0;
    platform_mutex_lock(&g_targets_lock);
    for (PsTargetRecord *r = g_targets; r; r = r->next) {
        platform_mutex_lock(&r->lock);
        PortScanResults *d = &r->data;
        for (int i = 0; i < d->ports_count; i++) {
            PortResult *p = &d->ports[i];
            if (p->status == PORT_OPEN) {
                p->vuln_count = portscan_lookup_vulns_ex(
                    p->product, p->service, p->version, p->info,
                    p->vulns, PS_MAX_PORT_VULNS);
            } else {
                p->vuln_count = 0;
            }
        }
        _recalc_vuln_stats_locked(d);
        total += d->total_vulns_found;
        d->generation++;
        platform_mutex_unlock(&r->lock);
    }
    platform_mutex_unlock(&g_targets_lock);
    return total;
}

void portscan_set_stealth(StealthConfig cfg) {
    cfg.timing_template = _clamp_int(cfg.timing_template, 0, PS_TIMING_LEVELS - 1);
    cfg.decoy_count     = _clamp_int(cfg.decoy_count, 0, PS_MAX_DECOYS);
    cfg.ttl_min         = _clamp_int(cfg.ttl_min, 1, 255);
    cfg.ttl_max         = _clamp_int(cfg.ttl_max, 1, 255);
    if (cfg.ttl_max < cfg.ttl_min) cfg.ttl_max = cfg.ttl_min;
    cfg.min_delay_ms    = (cfg.min_delay_ms < 0)    ? -1 : _clamp_int(cfg.min_delay_ms, 0, 600000);
    cfg.max_delay_ms    = (cfg.max_delay_ms < 0)    ? -1 : _clamp_int(cfg.max_delay_ms, 0, 600000);
    cfg.jitter_percent  = (cfg.jitter_percent < 0)  ? -1 : _clamp_int(cfg.jitter_percent, 0, 100);
    cfg.max_retransmits = (cfg.max_retransmits < 0) ? -1 : _clamp_int(cfg.max_retransmits, 0, 10);
    cfg.min_rate        = (cfg.min_rate < 0)        ? -1 : _clamp_int(cfg.min_rate, 0, 1000000);
    cfg.max_rate        = (cfg.max_rate < 0)        ? -1 : _clamp_int(cfg.max_rate, 0, 1000000);

    for (int i = 0; i < PS_MAX_DECOYS; i++) {
        struct in_addr a;
        if (cfg.decoy_ips[i][0] &&
            inet_pton(AF_INET, cfg.decoy_ips[i], &a) != 1)
            cfg.decoy_ips[i][0] = '\0';
    }

    platform_mutex_lock(&g_cfg_lock);
    g_stealth = cfg;
    platform_mutex_unlock(&g_cfg_lock);
}

int portscan_get_stealth(StealthConfig *out) {
    if (!out || !g_initialized) return 0;
    platform_mutex_lock(&g_cfg_lock);
    *out = g_stealth;
    platform_mutex_unlock(&g_cfg_lock);
    return 1;
}

/* ---------- Public: çoklu hedef başlatma ---------- */
int portscan_start_multi(const char **targets, int target_count,
                         PortScanType type, const PortSpec *port_spec,
                         ScanConcurrencyMode mode) {
    if (demo_is_active()) return 0;
    for (int i = 0; targets && i < target_count; i++) if (hands_off(targets[i], NULL)) return 0;      /* the callers leave them out and say so */
    if (!g_initialized || !targets || target_count <= 0 ||
        target_count > PS_MAX_TARGETS || !port_spec ||
        type < 0 || type >= PS_SCAN_TYPE_COUNT)
        return 0;

    for (int i = 0; i < target_count; i++) {
        struct in_addr a4;
        struct in6_addr a6;
        if (!targets[i] ||
            (inet_pton(AF_INET, targets[i], &a4) != 1 &&
             !(strchr(targets[i], ':') && inet_pton(AF_INET6, targets[i], &a6) == 1)))
            return 0;
    }

    int *ports = NULL;
    int port_count = 0;
    char err[128] = {0};
    if (!_resolve_ports(port_spec, type, &ports, &port_count, err, sizeof(err)))
        return 0;

    char (*ips)[MAX_IP_LEN] = (char (*)[MAX_IP_LEN])
        calloc((size_t)target_count, MAX_IP_LEN);
    if (!ips) { free(ports); return 0; }
    for (int i = 0; i < target_count; i++) {
        strncpy(ips[i], targets[i], MAX_IP_LEN - 1);
        ips[i][MAX_IP_LEN - 1] = '\0';
    }

    StealthConfig cfg;
    platform_mutex_lock(&g_cfg_lock);
    cfg = g_stealth;
    platform_mutex_unlock(&g_cfg_lock);

    platform_mutex_lock(&g_targets_lock);
    if (atomic_load(&g_session_running)) {
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;   /* lock altında state kontrolü: oturum zaten çalışıyor */
    }
    int has_old = g_session_thread_valid;
    platform_thread_t old_thread = g_session_thread;
    g_session_thread_valid = 0;
    platform_mutex_unlock(&g_targets_lock);

    /* Önceki (bitmiş) yönetici thread'inin kaynaklarını topla. */
    if (has_old) pthread_join(old_thread, NULL);

    platform_mutex_lock(&g_targets_lock);
    if (atomic_load(&g_session_running)) {
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;
    }

    /* Upsert targets: preserve prior completed hosts' CVE/DOSSIER findings while refreshing requested targets */
    PsTargetRecord **srecs = (PsTargetRecord **)calloc((size_t)target_count, sizeof(*srecs));
    if (!srecs) {
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;
    }

    int srec_n = 0;
    for (int i = 0; i < target_count; i++) {
        audit_store_clear_ip(ips[i]);
        PsTargetRecord *r = *_target_bucket(ips[i]);
        while (r && strcmp(r->target_ip, ips[i]) != 0) r = r->hash_next;
        if (!r) {
            if (g_target_count >= PS_MAX_TARGETS) break;
            r = (PsTargetRecord *)calloc(1, sizeof(*r));
            if (!r) break;
            snprintf(r->target_ip, sizeof(r->target_ip), "%s", ips[i]);
            if (strchr(ips[i], ':') && inet_pton(AF_INET6, ips[i], &r->ip6_addr) == 1) {
                r->is_ipv6 = 1;
            } else {
                r->is_ipv6 = 0;
                r->ip_addr = inet_addr(r->target_ip);
            }
            platform_mutex_init(&r->lock);
            platform_mutex_init(&r->rtt_lock);
            atomic_store(&r->cancel, 0);
            atomic_store(&r->packets_sent, 0);
            atomic_store(&r->decoys_sent, 0);
            r->data.ports = NULL;
            r->data.ports_capacity = 0;
            _append_target_locked(r);
        } else {
            atomic_store(&r->cancel, 0);
            atomic_store(&r->packets_sent, 0);
            atomic_store(&r->decoys_sent, 0);
        }
        srecs[srec_n++] = r;
    }

    SessionData *sd = (SessionData *)calloc(1, sizeof(*sd));
    if (!sd || srec_n == 0) {
        free(sd);
        free(srecs);
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;
    }
    sd->ips          = ips;
    sd->recs         = srecs;
    sd->target_count = srec_n;
    sd->type         = type;
    sd->ports        = ports;
    sd->port_count   = port_count;
    sd->mode         = mode;
    sd->stealth      = cfg;

    for (int i = 0; i < srec_n; i++)
        _reset_record(srecs[i], sd);

    atomic_store(&g_session_cancel, 0);
    atomic_store(&g_session_running, 1);

    if (platform_thread_create(&g_session_thread, _session_manager, sd) != 0) {
        atomic_store(&g_session_running, 0);
        platform_mutex_unlock(&g_targets_lock);
        free(srecs);
        free(sd);
        free(ips);
        free(ports);
        return 0;
    }
    g_session_thread_valid = 1;

    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

void portscan_stop(void) {
    if (!g_initialized) return;
    atomic_store(&g_session_cancel, 1);
    platform_mutex_lock(&g_targets_lock);
    for (PsTargetRecord *r = g_targets; r; r = r->next)
        atomic_store(&r->cancel, 1);
    platform_mutex_unlock(&g_targets_lock);
}

int portscan_is_running(void) {
    return atomic_load(&g_session_running) ? 1 : 0;
}

int portscan_session_target_count(void) {
    if (!g_initialized) return 0;
    platform_mutex_lock(&g_targets_lock);
    int n = g_target_count;
    platform_mutex_unlock(&g_targets_lock);
    return n;
}

/* ---------- Public: sonuç okuma ---------- */
static PsTargetRecord *_find_target_locked(const char *ip) {
    PsTargetRecord *r = *_target_bucket(ip);
    while (r && strcmp(r->target_ip, ip) != 0) r = r->hash_next;
    return r;
}

static void _snapshot_copy(const PortScanResults *src, PortScanResults *dst) {
    _free_results_ports(dst);
    *dst = *src;
    dst->ports = NULL;
    dst->ports_count = 0;
    dst->ports_capacity = 0;
    if (src->ports_count > 0 && src->ports) {
        size_t bytes = (size_t)src->ports_count * sizeof(PortResult);
        dst->ports = (PortResult *)malloc(bytes);
        if (dst->ports) {
            memcpy(dst->ports, src->ports, bytes);
            dst->ports_count = src->ports_count;
            dst->ports_capacity = src->ports_count;
        }
    }
}

int portscan_get_results(const char *target_ip, PortScanResults *out) {
    if (!g_initialized || !target_ip || !out) return 0;
    platform_mutex_lock(&g_targets_lock);
    PsTargetRecord *r = _find_target_locked(target_ip);
    if (!r) {
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    platform_mutex_lock(&r->lock);
    _snapshot_copy(&r->data, out);
    platform_mutex_unlock(&r->lock);
    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

int portscan_get_results_if_changed(const char *target_ip,
                                    uint64_t *generation,
                                    PortScanResults *out) {
    if (!g_initialized || !target_ip || !generation || !out) return 0;
    platform_mutex_lock(&g_targets_lock);
    PsTargetRecord *r = _find_target_locked(target_ip);
    if (!r) {
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    platform_mutex_lock(&r->lock);
    if (r->data.generation == *generation) {
        platform_mutex_unlock(&r->lock);
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    _snapshot_copy(&r->data, out);
    *generation = r->data.generation;
    platform_mutex_unlock(&r->lock);
    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

int portscan_get_all_results(PortScanTargetSummary *out, int max) {
    if (!g_initialized || !out || max <= 0) return 0;
    platform_mutex_lock(&g_targets_lock);
    int n = 0;
    for (PsTargetRecord *r = g_targets; r && n < max; r = r->next) {
        platform_mutex_lock(&r->lock);
        PortScanTargetSummary *s = &out[n];
        memset(s, 0, sizeof(*s));
        strncpy(s->target_ip, r->target_ip, MAX_IP_LEN - 1);
        s->scan_type          = r->data.scan_type;
        s->is_scanning        = r->data.is_scanning;
        s->versioning         = r->data.versioning;
        s->scan_complete      = r->data.scan_complete;
        s->cancelled          = r->data.cancelled;
        s->open_count         = r->data.open_count;
        s->closed_count       = r->data.closed_count;
        s->filtered_count     = r->data.filtered_count;
        s->open_filtered_count= r->data.open_filtered_count;
        s->unfiltered_count   = r->data.unfiltered_count;
        s->total_scanned      = r->data.total_scanned;
        s->total_target_ports = r->data.total_target_ports;
        s->results_overflow   = r->data.results_overflow;
        s->degraded_mask      = r->data.degraded_mask;
        s->scan_time_sec      = r->data.scan_time_sec;
        s->total_vulns_found  = r->data.total_vulns_found;
        s->vuln_ports_count   = r->data.vuln_ports_count;
        s->crit_vuln_count    = r->data.crit_vuln_count;
        s->high_vuln_count    = r->data.high_vuln_count;
        s->med_vuln_count     = r->data.med_vuln_count;
        s->low_vuln_count     = r->data.low_vuln_count;
        s->port_points        = portscan_port_points(&r->data);
        s->max_cvss           = r->data.max_cvss;
        s->generation         = r->data.generation;
        platform_mutex_unlock(&r->lock);
        n++;
    }
    platform_mutex_unlock(&g_targets_lock);
    return n;
}

void portscan_get_progress(PortScanProgress *out) {
    memset(out, 0, sizeof(*out));
    if (!g_initialized) return;
    platform_mutex_lock(&g_targets_lock);
    for (PsTargetRecord *r = g_targets; r; r = r->next) {
        platform_mutex_lock(&r->lock);
        out->targets++;
        out->finished      += r->data.scan_complete;
        out->ports_scanned += r->data.total_scanned;
        out->ports_total   += r->data.total_target_ports;
        out->open          += r->data.open_count;
        platform_mutex_unlock(&r->lock);
    }
    platform_mutex_unlock(&g_targets_lock);
}

void portscan_free_results(PortScanResults *out) {
    if (!out) return;
    _free_results_ports(out);
    memset(out, 0, sizeof(*out));
}

/* ---------- Geriye dönük uyumlu sarmalayıcılar ---------- */
void portscan_start(const char *target_ip, PortScanType type,
                    int start_port, int end_port) {
    if (!target_ip) return;
    PortSpec spec;
    portscan_spec_range(&spec, start_port, end_port);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}

void portscan_start_top(const char *target_ip, PortScanType type) {
    if (!target_ip) return;
    PortSpec spec;
    portscan_spec_top(&spec, PS_TOP_PORTS_COUNT);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}

void portscan_start_list(const char *target_ip, PortScanType type,
                         const int *ports, int port_count) {
    if (!target_ip || !ports || port_count <= 0) return;
    PortSpec spec;
    portscan_spec_list(&spec, ports, port_count);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}

/* ---------- Demo modu: hedef sonucu ekle ---------- */
void portscan_demo_add_target(const PortScanResults *res) {
    portscan_import_add_target(res);
}

void portscan_import_add_target(const PortScanResults *res) {
    if (!g_initialized) portscan_init();
    if (!res || !res->target_ip[0]) return;

    platform_mutex_lock(&g_targets_lock);
    PsTargetRecord *rec = _find_target_locked(res->target_ip);
    if (!rec) {
        rec = calloc(1, sizeof(PsTargetRecord));
        if (!rec) { platform_mutex_unlock(&g_targets_lock); return; }
        strncpy(rec->target_ip, res->target_ip, MAX_IP_LEN - 1);
        struct in_addr a;
        if (inet_pton(AF_INET, res->target_ip, &a) == 1) rec->ip_addr = a.s_addr;
        platform_mutex_init(&rec->lock);
        platform_mutex_init(&rec->rtt_lock);
        _append_target_locked(rec);
    }
    platform_mutex_lock(&rec->lock);
    uint64_t next_gen = rec->data.generation + 1;
    free(rec->data.ports);
    rec->data = *res;
    rec->data.ports = NULL;
    rec->data.ports_capacity = 0;
    if (res->ports && res->ports_count > 0) {
        rec->data.ports = malloc((size_t)res->ports_count * sizeof(PortResult));
        if (rec->data.ports) {
            memcpy(rec->data.ports, res->ports,
                   (size_t)res->ports_count * sizeof(PortResult));
            rec->data.ports_capacity = res->ports_count;
            rec->data.ports_count = res->ports_count;
        } else {
            rec->data.ports_count = 0;
        }
    }
    rec->data.generation = next_gen;
    platform_mutex_unlock(&rec->lock);
    platform_mutex_unlock(&g_targets_lock);
}
