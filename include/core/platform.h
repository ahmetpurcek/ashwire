/*
 * platform.h — Platform Soyutlama Katmanı (Linux)
 */
#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ========== Platform Tanımlayıcıları ========== */
#define PLATFORM_LINUX 1
#define PLATFORM_NAME "Linux"
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netdb.h>
#include <pthread.h>
typedef pthread_t platform_thread_t;
typedef pthread_mutex_t platform_mutex_t;

/* ========== Sabitler ========== */
#define MAX_IP_LEN 46
#define MAX_MAC_LEN 18
#define MAX_IFACE_LEN 32
#define MAX_HOSTNAME_LEN 256
#define MAX_PATH_LEN 512
#define MAX_CMD_OUTPUT 8192
#define MAX_VENDOR_LEN 128

/* ========== Yapılar ========== */
typedef struct {
    char ip[MAX_IP_LEN];
    char mac[MAX_MAC_LEN];
    char iface[MAX_IFACE_LEN];
} NetworkInfo;

/* Arayuz listesi (getifaddrs + /sys) — CLI ve yakalama motoru ortak kullanir */
typedef struct {
    char name[MAX_IFACE_LEN];
    char mac[MAX_MAC_LEN];          /* bos olabilir (tun vb.) */
    char ip[MAX_IP_LEN];            /* birincil IPv4, yoksa bos */
    char netmask[MAX_IP_LEN];
    char cidr[MAX_IP_LEN + 8];      /* 192.168.0.19/24 */
    char network[MAX_IP_LEN + 8];   /* 192.168.0.0/24 */
    char kind[16];                  /* wired / wireless / loopback / virtual */
    char operstate[16];             /* up / down / unknown / dormant ... */
    unsigned int speed_mbps;        /* 0 = bilinmiyor */
    unsigned int mtu;
    unsigned int flags;
    int is_up;
    int is_running;
    int is_loopback;
    int is_wireless;
    int is_default;
    int has_ipv4;
} PlatformIface;

/* Cekirdek komsu tablosu (Netlink RTM_GETNEIGH / /proc/net/arp) kaydi */
typedef struct {
    char ip[MAX_IP_LEN];
    char mac[MAX_MAC_LEN];
    char iface[MAX_IFACE_LEN];
    int  reachable;                 /* 1: REACHABLE/DELAY/PROBE/PERMANENT, 0: STALE */
} PlatformNeighbor;

/* ========== Platform Fonksiyonları ========== */
/* Başlatma ve temizlik */
int  platform_init(void);
void platform_cleanup(void);

/* Ağ bilgisi */
int  platform_get_default_interface(char *iface, int len);
/* Arayuz adi guvenli mi: [A-Za-z0-9._-], '-' ile baslamaz, if_nametoindex>0 */
int  platform_iface_is_valid(const char *iface);
/* Tum arayuzleri ozellikleriyle listeler; siralanmis kayit sayisini dondurur */
int  platform_list_interfaces(PlatformIface *out, int max);
/* Bir arayuzdeki kullanilabilir IPv4 subnet'lerini listeler (max adet) */
int  platform_get_iface_subnets(const char *iface, char out[][MAX_IP_LEN + 8], int max);
/* Cekirdek IPv4 komsu tablosunu (Netlink RTM_GETNEIGH, yedek /proc/net/arp) okur.
 * iface NULL veya "" ise tum arayuzlerden doner. */
int  platform_get_neighbors(const char *iface, PlatformNeighbor *out, int max);
int  platform_get_local_ip(const char *iface, char *ip, int len);
int  platform_get_local_mac(const char *iface, char *mac, int len);
int  platform_get_gateway(char *ip, int len, char *mac, int mac_len);
/* Cekirdek komsu tablosundan (SIOCGARP, /proc YOK, paket gondermez) MAC bulur.
 * Donus 0 = bulundu, -1 = yok. */
int  platform_get_mac_for_ip(const char *ip, const char *iface, char *mac, int mac_len);
int  platform_get_network_range(const char *iface, const char *local_ip, char *range, int len);
int  platform_get_hostname(const char *ip, char *hostname, int len);

/* Thread */
int  platform_thread_create(platform_thread_t *thread, void *(*func)(void*), void *arg);
void platform_thread_detach(platform_thread_t thread);
int  platform_thread_join(platform_thread_t thread);   /* 0 = birlesti */

/* Mutex */
int  platform_mutex_init(platform_mutex_t *mutex);
void platform_mutex_lock(platform_mutex_t *mutex);
void platform_mutex_unlock(platform_mutex_t *mutex);
void platform_mutex_destroy(platform_mutex_t *mutex);

/* Zamanlama */
void platform_sleep_ms(unsigned int ms);

/* Dosya yolu */
const char *platform_path_separator(void);

#endif /* PLATFORM_H */
