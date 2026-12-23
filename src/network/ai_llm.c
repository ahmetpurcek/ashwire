/*
 * ai_llm.c — On-Demand Built-In Local LLM Sidecar Manager (0 MB Idle RAM)
 */
#include "ai_llm.h"
#include "ai_analyst.h"
#include "demo.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

static platform_mutex_t g_llm_lock;
static int              g_llm_lock_init = 0;

static AiLlmState       g_state = AI_LLM_STATE_UNINSTALLED;
static int              g_ram_mb = 8192;
static int              g_has_gpu = 0;
static char             g_profile_name[64] = "";
static char             g_model_file[128] = "";
static char             g_model_url[512] = "";
static char             g_model_path[512] = "";
static uint64_t         g_model_est_mb = 1120;

static char             g_bin_path[512] = "";
static pid_t            g_child_pid = -1;
static int              g_port = 0;
static char             g_session_token[64] = "";
static uint64_t         g_unload_deadline_ms = 0;
static char             g_status_msg[256] = "";

static volatile int     g_dl_cancel = 0;
static uint64_t         g_dl_bytes = 0;
static uint64_t         g_dl_total = 0;

static void llm_lock_ensure(void) {
    if (!g_llm_lock_init) {
        platform_mutex_init(&g_llm_lock);
        g_llm_lock_init = 1;
    }
}

static uint64_t llm_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int detect_ram_mb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 8192;
    char line[256];
    int mb = 8192;
    while (fgets(line, sizeof(line), f)) {
        unsigned long kb = 0;
        if (sscanf(line, "MemTotal: %lu kB", &kb) == 1 && kb > 0) {
            mb = (int)(kb / 1024UL);
            break;
        }
    }
    fclose(f);
    return mb;
}

static int detect_gpu(void) {
    if (access("/dev/nvidia0", F_OK) == 0) return 1;
    if (access("/dev/dri/renderD128", F_OK) == 0) return 1;
    return 0;
}

void ai_llm_select_profile_for_ram(int ram_mb,
                                   char *name_out, size_t name_sz,
                                   char *file_out, size_t file_sz,
                                   char *url_out, size_t url_sz,
                                   uint64_t *est_mb_out) {
    if (ram_mb <= 8192) {
        if (name_out && name_sz)
            snprintf(name_out, name_sz, "Compact AI (1.5B)");
        if (file_out && file_sz)
            snprintf(file_out, file_sz, "qwen2.5-1.5b-instruct-q4_k_m.gguf");
        if (url_out && url_sz)
            snprintf(url_out, url_sz,
                "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf");
        if (est_mb_out) *est_mb_out = 1120;
    } else {
        if (name_out && name_sz)
            snprintf(name_out, name_sz, "Standard AI (3B)");
        if (file_out && file_sz)
            snprintf(file_out, file_sz, "qwen2.5-3b-instruct-q4_k_m.gguf");
        if (url_out && url_sz)
            snprintf(url_out, url_sz,
                "https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf");
        if (est_mb_out) *est_mb_out = 2100;
    }
}

static int find_llm_binary(char *out, size_t sz) {
    out[0] = '\0';
    const char *env_bin = getenv("ASHWIRE_LLM_BIN");
    if (env_bin && env_bin[0] && access(env_bin, X_OK) == 0) {
        snprintf(out, sz, "%s", env_bin);
        return 1;
    }

    /* Check beside ashwire executable */
    char exe[512];
    ssize_t el = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (el > 0) {
        exe[el] = '\0';
        char *sl = strrchr(exe, '/');
        if (sl) {
            *sl = '\0';
            const char *sibs[] = { "ashwire-llm", "llama-server" };
            for (unsigned i = 0; i < 2; i++) {
                char cand[640];
                snprintf(cand, sizeof(cand), "%s/%s", exe, sibs[i]);
                if (access(cand, X_OK) == 0) {
                    snprintf(out, sz, "%.511s", cand);
                    return 1;
                }
            }
        }
    }

    const char *home = getenv("HOME");
    if (home && home[0]) {
        const char *ucands[] = {
            "%s/.local/bin/ashwire-llm",
            "%s/.local/bin/llama-server",
            "%s/.local/share/ashwire/bin/ashwire-llm"
        };
        for (unsigned i = 0; i < 3; i++) {
            char cand[640];
            snprintf(cand, sizeof(cand), ucands[i], home);
            if (access(cand, X_OK) == 0) {
                snprintf(out, sz, "%.511s", cand);
                return 1;
            }
        }
    }

    const char *sys_cands[] = {
        "/usr/bin/ashwire-llm",
        "/usr/local/bin/ashwire-llm",
        "/usr/lib/ashwire/ashwire-llm",
        "/usr/bin/llama-server",
        "/usr/local/bin/llama-server"
    };
    for (unsigned i = 0; i < sizeof(sys_cands) / sizeof(sys_cands[0]); i++) {
        if (access(sys_cands[i], X_OK) == 0) {
            snprintf(out, sz, "%s", sys_cands[i]);
            return 1;
        }
    }
    return 0;
}

static int model_file_exists_valid(const char *path) {
    struct stat st;
    if (!path || !path[0]) return 0;
    if (stat(path, &st) != 0) return 0;
    /* Any real GGUF model is at least 10 MB */
    return S_ISREG(st.st_mode) && st.st_size >= (10LL * 1024 * 1024);
}

static int pick_free_loopback_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }
    socklen_t len = sizeof(addr);
    int port = 0;
    if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0) {
        port = ntohs(addr.sin_port);
    }
    close(fd);
    return port;
}

static void generate_session_token(char *out, size_t sz) {
    unsigned char raw[16];
    int ok = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        if (read(fd, raw, sizeof(raw)) == (ssize_t)sizeof(raw)) ok = 1;
        close(fd);
    }
    if (!ok) {
        uint64_t t = llm_now_ms() ^ (uint64_t)getpid();
        for (int i = 0; i < 16; i++) {
            t = t * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] = (unsigned char)(t >> 24);
        }
    }
    static const char hex[] = "0123456789abcdef";
    size_t j = 0;
    for (int i = 0; i < 16 && j + 2 < sz; i++) {
        out[j++] = hex[raw[i] >> 4];
        out[j++] = hex[raw[i] & 0xF];
    }
    out[j] = '\0';
}

static int check_loopback_health(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    struct timeval tv = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }
    const char *req = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    (void)send(fd, req, strlen(req), 0);
    char buf[512];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    int code = 0;
    if (sscanf(buf, "HTTP/%*d.%*d %d", &code) == 1 && code == 200) return 1;
    return 0;
}

static void stop_child_locked(void) {
    if (g_child_pid > 0) {
        pid_t pid = g_child_pid;
        g_child_pid = -1;
        g_port = 0;
        g_session_token[0] = '\0';
        g_unload_deadline_ms = 0;
        kill(pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 20; i++) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid || r < 0) {
                pid = -1;
                break;
            }
            platform_sleep_ms(50);
        }
        if (pid > 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
        }
    }
    if (g_state == AI_LLM_STATE_READY || g_state == AI_LLM_STATE_STARTING) {
        g_state = model_file_exists_valid(g_model_path)
                      ? AI_LLM_STATE_IDLE
                      : AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 g_state == AI_LLM_STATE_IDLE ? "Idle (0 MB RAM)" : "Model not installed");
    }
}

/* Background thread: spawns ashwire-llm and waits until /health returns 200 */
static void *llm_start_thread(void *arg) {
    (void)arg;
    char bin[512], mpath[512], tok[64];
    int port = 0;

    platform_mutex_lock(&g_llm_lock);
    if (g_state != AI_LLM_STATE_STARTING) {
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (!find_llm_binary(g_bin_path, sizeof(g_bin_path))) {
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 "ashwire-llm engine binary not found. Run scripts/build_llm_sidecar.sh or enter a Cloud API Key in Settings -> AI.");
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (!model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Built-in model not downloaded yet.");
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    port = pick_free_loopback_port();
    if (port <= 0) {
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "Could not allocate local port");
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    generate_session_token(g_session_token, sizeof(g_session_token));
    g_port = port;
    snprintf(bin, sizeof(bin), "%s", g_bin_path);
    snprintf(mpath, sizeof(mpath), "%s", g_model_path);
    snprintf(tok, sizeof(tok), "%s", g_session_token);
    platform_mutex_unlock(&g_llm_lock);

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int threads = (ncpu > 2) ? (int)(ncpu - 1) : 2;
    if (threads > 8) threads = 8;
    char port_s[16], thr_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    snprintf(thr_s, sizeof(thr_s), "%d", threads);

    pid_t pid = fork();
    if (pid < 0) {
        platform_mutex_lock(&g_llm_lock);
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "fork() failed for ashwire-llm");
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (pid == 0) {
        /* Child process: tie lifetime to parent ashwire process */
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        char *argv[] = {
            bin,
            "--host", "127.0.0.1",
            "--port", port_s,
            "--model", mpath,
            "--api-key", tok,
            "--ctx-size", "4096",
            "--threads", thr_s,
            "--jinja",
            NULL
        };
        execv(bin, argv);
        _exit(127);
    }

    platform_mutex_lock(&g_llm_lock);
    g_child_pid = pid;
    snprintf(g_status_msg, sizeof(g_status_msg), "Loading %s into memory...", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    /* Wait up to 25 seconds for /health == 200 */
    uint64_t deadline = llm_now_ms() + 25000ULL;
    int healthy = 0;
    while (llm_now_ms() < deadline) {
        platform_mutex_lock(&g_llm_lock);
        int aborted = (g_state != AI_LLM_STATE_STARTING || g_child_pid != pid);
        platform_mutex_unlock(&g_llm_lock);
        if (aborted) return NULL;

        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            platform_mutex_lock(&g_llm_lock);
            g_child_pid = -1;
            g_state = AI_LLM_STATE_ERROR;
            snprintf(g_status_msg, sizeof(g_status_msg),
                     "Built-in AI engine exited during startup (check RAM/GPU or enter a Cloud API Key).");
            platform_mutex_unlock(&g_llm_lock);
            return NULL;
        }
        if (check_loopback_health(port)) {
            healthy = 1;
            break;
        }
        platform_sleep_ms(150);
    }

    platform_mutex_lock(&g_llm_lock);
    if (g_child_pid == pid && g_state == AI_LLM_STATE_STARTING) {
        if (healthy) {
            g_state = AI_LLM_STATE_READY;
            snprintf(g_status_msg, sizeof(g_status_msg), "Ready (%s)", g_profile_name);
        } else {
            stop_child_locked();
            g_state = AI_LLM_STATE_ERROR;
            snprintf(g_status_msg, sizeof(g_status_msg),
                     "Timed out loading local AI model.");
        }
    }
    platform_mutex_unlock(&g_llm_lock);
    return NULL;
}

/* Hook called by ai_analyst.c when provider == AI_PROVIDER_BUILTIN */
static int llm_resolve_endpoint(char *ep_out, size_t ep_sz,
                                char *model_out, size_t model_sz,
                                char *tok_out, size_t tok_sz,
                                char *err_out, size_t err_sz) {
    ai_llm_ensure_started();

    /* Wait up to 28 seconds if STARTING */
    uint64_t deadline = llm_now_ms() + 28000ULL;
    for (;;) {
        platform_mutex_lock(&g_llm_lock);
        AiLlmState st = g_state;
        if (st == AI_LLM_STATE_READY && g_port > 0) {
            snprintf(ep_out, ep_sz, "http://127.0.0.1:%d/v1/chat/completions", g_port);
            snprintf(model_out, model_sz, "%s", g_model_file[0] ? g_model_file : "local");
            snprintf(tok_out, tok_sz, "%s", g_session_token);
            g_unload_deadline_ms = 0;
            platform_mutex_unlock(&g_llm_lock);
            return 0;
        }
        if (st != AI_LLM_STATE_STARTING || llm_now_ms() >= deadline) {
            if (err_out && err_sz) {
                if (st == AI_LLM_STATE_UNINSTALLED)
                    snprintf(err_out, err_sz,
                             "Built-in AI model is not downloaded yet. Click 'Enable Built-in AI' or add a Cloud API Key in Settings -> AI.");
                else if (st == AI_LLM_STATE_DOWNLOADING)
                    snprintf(err_out, err_sz, "Built-in AI model is still downloading...");
                else
                    snprintf(err_out, err_sz, "%s",
                             g_status_msg[0] ? g_status_msg : "Built-in AI engine unavailable.");
            }
            platform_mutex_unlock(&g_llm_lock);
            return -1;
        }
        platform_mutex_unlock(&g_llm_lock);
        platform_sleep_ms(120);
    }
}

/* ======================== Verified HTTPS Model Downloader ======================== */

static int dl_parse_https(const char *url, char *host, size_t hsz,
                          int *port_out, char *path, size_t psz) {
    if (strncasecmp(url, "https://", 8) != 0) return -1;
    const char *p = url + 8;
    const char *sl = strchr(p, '/');
    size_t hlen = sl ? (size_t)(sl - p) : strlen(p);
    if (hlen == 0 || hlen >= hsz) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port_out = 443;
    char *col = strchr(host, ':');
    if (col) {
        *col = '\0';
        *port_out = atoi(col + 1);
    }
    snprintf(path, psz, "%s", sl ? sl : "/");
    return 0;
}

static void *llm_download_thread(void *arg) {
    (void)arg;
#ifndef HAVE_OPENSSL
    platform_mutex_lock(&g_llm_lock);
    g_state = AI_LLM_STATE_ERROR;
    snprintf(g_status_msg, sizeof(g_status_msg), "HTTPS download requires OpenSSL");
    platform_mutex_unlock(&g_llm_lock);
    return NULL;
#else
    char url[1024], final_path[512], part_path[544];
    platform_mutex_lock(&g_llm_lock);
    snprintf(url, sizeof(url), "%s", g_model_url);
    snprintf(final_path, sizeof(final_path), "%s", g_model_path);
    snprintf(part_path, sizeof(part_path), "%s.part", g_model_path);
    g_dl_bytes = 0;
    g_dl_total = 0;
    g_dl_cancel = 0;
    platform_mutex_unlock(&g_llm_lock);

    /* Ensure ~/.local/share/ashwire/models directory exists */
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char d[512];
        snprintf(d, sizeof(d), "%s/.local", home); mkdir(d, 0700);
        snprintf(d, sizeof(d), "%s/.local/share", home); mkdir(d, 0700);
        snprintf(d, sizeof(d), "%s/.local/share/ashwire", home); mkdir(d, 0700);
        snprintf(d, sizeof(d), "%s/.local/share/ashwire/models", home); mkdir(d, 0700);
    }

    int ok = 0;
    char err[256] = "";

    for (int hop = 0; hop < 6 && !g_dl_cancel; hop++) {
        char host[256], path[768];
        int port = 443;
        if (dl_parse_https(url, host, sizeof(host), &port, path, sizeof(path)) != 0) {
            snprintf(err, sizeof(err), "Invalid HTTPS download URL");
            break;
        }
        char pstr[16];
        snprintf(pstr, sizeof(pstr), "%d", port);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
            snprintf(err, sizeof(err), "DNS lookup failed for %.100s", host);
            break;
        }
        int fd = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            struct timeval tv = { 15, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) {
            snprintf(err, sizeof(err), "Failed to connect to %.100s", host);
            break;
        }

        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); snprintf(err, sizeof(err), "SSL_CTX_new failed"); break; }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

        SSL *ssl = SSL_new(ctx);
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        SSL_set1_host(ssl, host);
        SSL_set_fd(ssl, fd);

        if (SSL_connect(ssl) != 1) {
            snprintf(err, sizeof(err), "TLS verification failed for %.100s", host);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        char req[1400];
        int rlen = snprintf(req, sizeof(req),
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Ashwire/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path, host);
        if (SSL_write(ssl, req, rlen) != rlen) {
            snprintf(err, sizeof(err), "Failed sending download request");
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        /* Read response headers */
        char hdr[8192];
        size_t hlen = 0;
        char *hend = NULL;
        while (hlen + 1 < sizeof(hdr) && !g_dl_cancel) {
            int n = SSL_read(ssl, hdr + hlen, (int)(sizeof(hdr) - 1 - hlen));
            if (n <= 0) break;
            hlen += (size_t)n;
            hdr[hlen] = '\0';
            hend = strstr(hdr, "\r\n\r\n");
            if (hend) break;
        }
        if (!hend) {
            snprintf(err, sizeof(err), g_dl_cancel ? "Download cancelled" : "Invalid HTTP headers");
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }
        *hend = '\0';
        int code = 0;
        sscanf(hdr, "HTTP/%*d.%*d %d", &code);

        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
            char *loc = strcasestr(hdr, "\r\nLocation:");
            if (loc) {
                loc += 11;
                while (*loc == ' ' || *loc == '\t') loc++;
                char *eol = strpbrk(loc, "\r\n");
                if (eol) *eol = '\0';
                if (strncasecmp(loc, "https://", 8) == 0) {
                    snprintf(url, sizeof(url), "%s", loc);
                } else if (loc[0] == '/') {
                    snprintf(url, sizeof(url), "https://%s%s", host, loc);
                } else {
                    snprintf(err, sizeof(err), "Unsupported redirect URL");
                    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                    break;
                }
                SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                continue;
            }
            snprintf(err, sizeof(err), "HTTP %d redirect missing Location", code);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        if (code != 200) {
            snprintf(err, sizeof(err), "Download failed: HTTP %d", code);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        uint64_t clen = 0;
        char *cl = strcasestr(hdr, "\r\nContent-Length:");
        if (cl) clen = strtoull(cl + 17, NULL, 10);

        platform_mutex_lock(&g_llm_lock);
        g_dl_total = clen;
        g_dl_bytes = 0;
        platform_mutex_unlock(&g_llm_lock);

        FILE *outf = fopen(part_path, "wb");
        if (!outf) {
            snprintf(err, sizeof(err), "Cannot create model file on disk");
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        size_t body_off = (size_t)(hend - hdr) + 4;
        uint64_t written = 0;
        if (hlen > body_off) {
            size_t rem = hlen - body_off;
            if (fwrite(hend + 4, 1, rem, outf) != rem) {
                snprintf(err, sizeof(err), "Disk write error");
                fclose(outf); unlink(part_path);
                SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                break;
            }
            written += rem;
        }

        char buf[32768];
        int write_err = 0;
        while (!g_dl_cancel) {
            int n = SSL_read(ssl, buf, (int)sizeof(buf));
            if (n <= 0) break;
            if (fwrite(buf, 1, (size_t)n, outf) != (size_t)n) {
                write_err = 1;
                snprintf(err, sizeof(err), "Disk full / write failed");
                break;
            }
            written += (uint64_t)n;
            platform_mutex_lock(&g_llm_lock);
            g_dl_bytes = written;
            platform_mutex_unlock(&g_llm_lock);
        }
        fclose(outf);
        SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);

        if (g_dl_cancel) {
            unlink(part_path);
            snprintf(err, sizeof(err), "Download cancelled");
            break;
        }
        if (write_err || (clen > 0 && written < clen) || written < 10ULL * 1024 * 1024) {
            unlink(part_path);
            if (!err[0]) snprintf(err, sizeof(err), "Incomplete model download");
            break;
        }
        if (rename(part_path, final_path) != 0) {
            unlink(part_path);
            snprintf(err, sizeof(err), "Failed finalizing model file");
            break;
        }
        ok = 1;
        break;
    }

    platform_mutex_lock(&g_llm_lock);
    if (ok) {
        g_state = AI_LLM_STATE_IDLE;
        snprintf(g_status_msg, sizeof(g_status_msg), "Model ready on disk (0 MB RAM until opened)");
    } else if (g_dl_cancel) {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Download cancelled");
    } else {
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "%s", err[0] ? err : "Download failed");
    }
    platform_mutex_unlock(&g_llm_lock);
    return NULL;
#endif
}

/* ======================== Public Lifecycle API ======================== */

void ai_llm_init(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    g_ram_mb = detect_ram_mb();
    g_has_gpu = detect_gpu();
    ai_llm_select_profile_for_ram(g_ram_mb,
                                  g_profile_name, sizeof(g_profile_name),
                                  g_model_file, sizeof(g_model_file),
                                  g_model_url, sizeof(g_model_url),
                                  &g_model_est_mb);

    const char *env_model = getenv("ASHWIRE_LLM_MODEL");
    if (env_model && env_model[0]) {
        snprintf(g_model_path, sizeof(g_model_path), "%s", env_model);
    } else {
        const char *home = getenv("HOME");
        if (home && home[0])
            snprintf(g_model_path, sizeof(g_model_path),
                     "%s/.local/share/ashwire/models/%s", home, g_model_file);
        else
            snprintf(g_model_path, sizeof(g_model_path), "/tmp/%s", g_model_file);
    }

    find_llm_binary(g_bin_path, sizeof(g_bin_path));
    if (model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_IDLE;
        snprintf(g_status_msg, sizeof(g_status_msg), "Idle (0 MB RAM)");
    } else {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Model not downloaded yet");
    }
    g_child_pid = -1;
    g_port = 0;
    g_unload_deadline_ms = 0;
    platform_mutex_unlock(&g_llm_lock);

    ai_analyst_register_local_backend(llm_resolve_endpoint);
}

void ai_llm_cleanup(void) {
    llm_lock_ensure();
    g_dl_cancel = 1;
    platform_mutex_lock(&g_llm_lock);
    stop_child_locked();
    platform_mutex_unlock(&g_llm_lock);
}

void ai_llm_get_status(AiLlmStatus *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    out->state = g_state;
    out->engine_found = (g_bin_path[0] != '\0');
    out->model_present = model_file_exists_valid(g_model_path);
    out->ram_mb = g_ram_mb;
    out->has_gpu = g_has_gpu;
    snprintf(out->profile_name, sizeof(out->profile_name), "%s", g_profile_name);
    snprintf(out->model_file, sizeof(out->model_file), "%s", g_model_file);
    out->model_est_mb = g_model_est_mb;
    out->dl_bytes = g_dl_bytes;
    out->dl_total = g_dl_total;
    out->port = g_port;
    if (g_unload_deadline_ms > 0) {
        uint64_t now = llm_now_ms();
        out->unload_in_sec = (g_unload_deadline_ms > now)
                                 ? (int)((g_unload_deadline_ms - now + 999) / 1000)
                                 : 0;
    }
    snprintf(out->status_msg, sizeof(out->status_msg), "%s", g_status_msg);
    platform_mutex_unlock(&g_llm_lock);
}

void ai_llm_tick(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    /* Reap unexpected child exit */
    if (g_child_pid > 0 && g_state == AI_LLM_STATE_READY) {
        int st = 0;
        if (waitpid(g_child_pid, &st, WNOHANG) == g_child_pid) {
            g_child_pid = -1;
            g_port = 0;
            g_state = model_file_exists_valid(g_model_path)
                          ? AI_LLM_STATE_IDLE
                          : AI_LLM_STATE_UNINSTALLED;
            snprintf(g_status_msg, sizeof(g_status_msg), "Engine stopped (0 MB RAM)");
        }
    }
    /* Auto-unload when grace timer expires */
    if (g_unload_deadline_ms > 0 && g_child_pid > 0 && llm_now_ms() >= g_unload_deadline_ms) {
        stop_child_locked();
    }
    platform_mutex_unlock(&g_llm_lock);
}

int ai_llm_ensure_started(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    g_unload_deadline_ms = 0;
    if (g_state == AI_LLM_STATE_READY || g_state == AI_LLM_STATE_STARTING ||
        g_state == AI_LLM_STATE_DOWNLOADING) {
        platform_mutex_unlock(&g_llm_lock);
        return 0;
    }
    if (!model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Built-in model not downloaded yet");
        platform_mutex_unlock(&g_llm_lock);
        return -1;
    }
    g_state = AI_LLM_STATE_STARTING;
    snprintf(g_status_msg, sizeof(g_status_msg), "Starting %s...", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    platform_thread_t th;
    if (platform_thread_create(&th, llm_start_thread, NULL) == 0) {
        platform_thread_detach(th);
        return 0;
    }
    platform_mutex_lock(&g_llm_lock);
    g_state = AI_LLM_STATE_ERROR;
    snprintf(g_status_msg, sizeof(g_status_msg), "Failed creating startup thread");
    platform_mutex_unlock(&g_llm_lock);
    return -1;
}

void ai_llm_touch(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    g_unload_deadline_ms = 0;
    platform_mutex_unlock(&g_llm_lock);
}

void ai_llm_schedule_unload(int grace_sec) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    if (g_child_pid > 0) {
        if (grace_sec <= 0) {
            stop_child_locked();
        } else {
            g_unload_deadline_ms = llm_now_ms() + (uint64_t)grace_sec * 1000ULL;
        }
    }
    platform_mutex_unlock(&g_llm_lock);
}

void ai_llm_stop_now(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    stop_child_locked();
    platform_mutex_unlock(&g_llm_lock);
}

int ai_llm_start_download(void) {
    if (demo_is_active()) return -1;
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    if (g_state == AI_LLM_STATE_DOWNLOADING) {
        platform_mutex_unlock(&g_llm_lock);
        return 0;
    }
    if (model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_IDLE;
        platform_mutex_unlock(&g_llm_lock);
        return 0;
    }
    g_state = AI_LLM_STATE_DOWNLOADING;
    g_dl_cancel = 0;
    g_dl_bytes = 0;
    g_dl_total = 0;
    snprintf(g_status_msg, sizeof(g_status_msg), "Downloading %s...", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    platform_thread_t th;
    if (platform_thread_create(&th, llm_download_thread, NULL) == 0) {
        platform_thread_detach(th);
        return 0;
    }
    platform_mutex_lock(&g_llm_lock);
    g_state = AI_LLM_STATE_ERROR;
    snprintf(g_status_msg, sizeof(g_status_msg), "Failed starting download thread");
    platform_mutex_unlock(&g_llm_lock);
    return -1;
}

void ai_llm_cancel_download(void) {
    g_dl_cancel = 1;
}

int ai_llm_remove_model(void) {
    llm_lock_ensure();
    g_dl_cancel = 1;
    platform_mutex_lock(&g_llm_lock);
    stop_child_locked();
    if (g_model_path[0]) {
        unlink(g_model_path);
        char part[544];
        snprintf(part, sizeof(part), "%s.part", g_model_path);
        unlink(part);
    }
    g_state = AI_LLM_STATE_UNINSTALLED;
    snprintf(g_status_msg, sizeof(g_status_msg), "Model removed from disk");
    platform_mutex_unlock(&g_llm_lock);
    return 0;
}
