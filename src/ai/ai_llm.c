/*
 * ai_llm.c — On-Demand Built-In Local LLM Sidecar Manager (0 MB Idle RAM)
 *
 * - Zero manual setup: 1-click download installs BOTH the official prebuilt
 *   llama-server engine (~25 MB, if not already on the system) AND the
 *   hardware-matched GGUF model (~1.1 GB for <=8GB RAM, ~2.1 GB for >8GB RAM).
 * - Handles long signed HTTPS redirect URLs (CloudFront / HuggingFace Xet /
 *   GitHub Releases up to 4 KB) with full OpenSSL TLS certificate & hostname
 *   verification.
 * - Lazy-loads on chat open; auto-unloads (kills & reaps process, returning
 *   100% RAM/VRAM to the OS) 30 seconds after chat closes.
 */
#include "ai_llm.h"
#include "app_config.h"
#include "ai_analyst.h"
#include "platform.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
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
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

/* Official prebuilt Linux llama.cpp server releases */
#define AI_LLM_ENGINE_URL_X64 \
    "https://github.com/ggml-org/llama.cpp/releases/download/b13665/llama-b13665-bin-ubuntu-x64.tar.gz"
#define AI_LLM_ENGINE_URL_ARM64 \
    "https://github.com/ggml-org/llama.cpp/releases/download/b13665/llama-b13665-bin-ubuntu-arm64.tar.gz"

/* The model runs without root and has to reach its files. The data directory of the service is
 * closed to everybody, so the service keeps them in a directory of their own. */
static int llm_path(const char *rel, char *out, size_t sz) {
    const char *own = getenv("ASHWIRE_AI_DIR");
    if (!own || own[0] != '/') return ash_data_path(rel, out, sz);
    snprintf(out, sz, "%s/%s", own, rel);
    return 0;
}

static void llm_make_dir(const char *dir) {
    const char *own = getenv("ASHWIRE_AI_DIR");
    int open_dir = own && own[0] == '/';
    ash_ensure_dir(dir, open_dir ? 0755 : 0700);
    if (open_dir && (chmod(own, 0755) != 0 || chmod(dir, 0755) != 0)) { /* the start of the model tells */ }
}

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
static char             g_log_path[560] = "";
static pid_t            g_child_pid = -1;
static int              g_port = 0;
static char             g_session_token[64] = "";
static uint64_t         g_unload_deadline_ms = 0;
static char             g_status_msg[256] = "";

static _Atomic int      g_dl_cancel = 0;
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

/* Recursively find llama-server / ashwire-llm inside dir (max depth 3) */
static int find_bin_in_dir(const char *dir, int depth, char *out, size_t sz) {
    if (depth > 3 || !dir || !dir[0]) return 0;
    const char *names[] = { "ashwire-llm", "llama-server" };
    for (unsigned i = 0; i < 2; i++) {
        char cand[640];
        snprintf(cand, sizeof(cand), "%s/%s", dir, names[i]);
        if (access(cand, X_OK) == 0) {
            snprintf(out, sz, "%.511s", cand);
            return 1;
        }
    }
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char sub[640];
        snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
        struct stat st;
        if (stat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (find_bin_in_dir(sub, depth + 1, out, sz)) {
                closedir(dp);
                return 1;
            }
        }
    }
    closedir(dp);
    return 0;
}

static int find_llm_binary(char *out, size_t sz) {
    out[0] = '\0';
    const char *env_bin = getenv("ASHWIRE_LLM_BIN");
    if (env_bin && env_bin[0] && access(env_bin, X_OK) == 0) {
        snprintf(out, sz, "%.511s", env_bin);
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

    char data_llm[512];
    if (llm_path("llm", data_llm, sizeof(data_llm)) == 0) {
        if (find_bin_in_dir(data_llm, 0, out, sz)) return 1;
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
        "/usr/libexec/ashwire/ashwire-llm",
        "/usr/lib/ashwire/ashwire-llm",
        "/usr/bin/ashwire-llm",
        "/usr/local/bin/ashwire-llm",
        "/usr/bin/llama-server",
        "/usr/local/bin/llama-server"
    };
    for (unsigned i = 0; i < sizeof(sys_cands) / sizeof(sys_cands[0]); i++) {
        if (access(sys_cands[i], X_OK) == 0) {
            snprintf(out, sz, "%.511s", sys_cands[i]);
            return 1;
        }
    }
    return 0;
}

static int model_file_exists_valid(const char *path) {
    struct stat st;
    if (!path || !path[0]) return 0;
    if (stat(path, &st) != 0) return 0;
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

static int check_loopback_health(int port, const char *tok) {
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
    char req[256];
    if (tok && tok[0]) {
        snprintf(req, sizeof(req),
                 "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
                 tok);
    } else {
        snprintf(req, sizeof(req),
                 "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    }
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

static void read_last_log_line(const char *path, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p) snprintf(out, out_sz, "%.159s", p);
    }
    fclose(f);
}

static pid_t detach_child_locked(void) {
    pid_t pid = g_child_pid;
    g_child_pid = -1;
    g_port = 0;
    g_session_token[0] = '\0';
    g_unload_deadline_ms = 0;
    if (g_state == AI_LLM_STATE_READY || g_state == AI_LLM_STATE_STARTING) {
        int ready_disk = model_file_exists_valid(g_model_path) && (g_bin_path[0] != '\0');
        g_state = ready_disk ? AI_LLM_STATE_IDLE : AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 ready_disk ? "Idle (0 MB RAM)" : "Not installed yet");
    }
    return pid;
}

static void reap_child_unlocked(pid_t pid) {
    if (pid <= 0) return;
    kill(pid, SIGTERM);
    int status = 0;
    for (int i = 0; i < 20; i++) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid || r < 0) return;
        platform_sleep_ms(50);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
}

/* Dedicated supervisor thread: forks ashwire-llm/llama-server and STAYS ALIVE for the
 * entire lifetime of the child process.
 * CRITICAL Linux rule: prctl(PR_SET_PDEATHSIG) fires when the *forking thread* exits,
 * not only when the process exits! Keeping this lightweight supervisor thread alive
 * guarantees llama-server stays up while chat is open AND is immediately reaped if the
 * Ashwire process crashes. */
static void *llm_supervisor_thread(void *arg) {
    (void)arg;
    char bin[512], mpath[512], tok[64], logp[560];
    int port = 0, ram_mb = 8192;

    platform_mutex_lock(&g_llm_lock);
    if (g_state != AI_LLM_STATE_STARTING) {
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (!find_llm_binary(g_bin_path, sizeof(g_bin_path)) ||
        !model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 "Click ENABLE BUILT-IN AI to complete one-time setup.");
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
    ram_mb = g_ram_mb;
    snprintf(bin, sizeof(bin), "%s", g_bin_path);
    snprintf(mpath, sizeof(mpath), "%s", g_model_path);
    snprintf(tok, sizeof(tok), "%s", g_session_token);
    snprintf(logp, sizeof(logp), "%s", g_log_path);
    platform_mutex_unlock(&g_llm_lock);

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int threads = (ncpu > 2) ? (int)(ncpu - 1) : 2;
    if (threads > 8) threads = 8;
    char port_s[16], thr_s[16], ctx_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    snprintf(thr_s, sizeof(thr_s), "%d", threads);
    snprintf(ctx_s, sizeof(ctx_s), "%d", (ram_mb > 8192) ? 8192 : 4096);

    /* Prepare child environment & privilege-drop IDs BEFORE fork() (async-signal-safe) */
    char env_ld[1088] = "";
    char env_key[128] = "";
    snprintf(env_key, sizeof(env_key), "LLAMA_API_KEY=%s", tok);
    {
        char bindir[512];
        snprintf(bindir, sizeof(bindir), "%s", bin);
        char *sl = strrchr(bindir, '/');
        if (sl) {
            *sl = '\0';
            const char *old_ld = getenv("LD_LIBRARY_PATH");
            if (old_ld && old_ld[0])
                snprintf(env_ld, sizeof(env_ld), "LD_LIBRARY_PATH=%s:%s", bindir, old_ld);
            else
                snprintf(env_ld, sizeof(env_ld), "LD_LIBRARY_PATH=%s", bindir);
        }
    }
    uid_t drop_u = 0;
    gid_t drop_g = 0;
    int need_drop = (geteuid() == 0);
    if (need_drop) {
        const char *su = getenv("SUDO_UID");
        const char *sg = getenv("SUDO_GID");
        if (su && sg && su[0] && sg[0]) {
            unsigned long u = strtoul(su, NULL, 10);
            unsigned long g = strtoul(sg, NULL, 10);
            if (u > 0) { drop_u = (uid_t)u; drop_g = (gid_t)g; }
        }
        if (drop_u == 0) {
            struct stat bst;
            if (stat(bin, &bst) == 0 && bst.st_uid > 0) {
                drop_u = bst.st_uid;
                drop_g = bst.st_gid;
            }
        }
        if (drop_u == 0) {
            drop_u = 65534; /* nobody */
            drop_g = 65534; /* nogroup */
        }
    }
    char *child_env[8];
    int env_n = 0;
    const char *env_path = getenv("PATH");
    char env_path_buf[512];
    snprintf(env_path_buf, sizeof(env_path_buf), "PATH=%s",
             (env_path && env_path[0]) ? env_path : "/usr/local/bin:/usr/bin:/bin");
    child_env[env_n++] = env_path_buf;
    if (env_ld[0]) child_env[env_n++] = env_ld;
    child_env[env_n++] = env_key;
    child_env[env_n] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        platform_mutex_lock(&g_llm_lock);
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "fork() failed for ashwire-llm");
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (pid == 0) {
        /* Tie child lifetime to supervisor thread / Ashwire process so no orphan leaks */
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() == 1) _exit(0);

        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        int logfd = logp[0] ? open(logp, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
        if (logfd < 0) logfd = open("/dev/null", O_WRONLY);
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            if (logfd > 2) close(logfd);
        }

        /* Close all inherited FDs > 2 (sockets, SQLite DBs, pipes) before exec */
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);

        if (need_drop) {
            if (logp[0]) {
                if (chown(logp, drop_u, drop_g) != 0) { /* best effort */ }
            }
            if (setgroups(0, NULL) != 0 || setgid(drop_g) != 0 || setuid(drop_u) != 0)
                _exit(126);
            prctl(PR_SET_PDEATHSIG, SIGTERM);      /* a change of user clears it */
        }

        char *argv[] = {
            bin,
            "--host", "127.0.0.1",
            "--port", port_s,
            "--model", mpath,
            "--ctx-size", ctx_s,
            "--threads", thr_s,
            "--jinja",
            NULL
        };
        execve(bin, argv, child_env);
        _exit(127);
    }

    platform_mutex_lock(&g_llm_lock);
    g_child_pid = pid;
    snprintf(g_status_msg, sizeof(g_status_msg), "Loading %s into memory...", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    /* Phase 1: Wait up to 60 seconds for /health == 200 */
    uint64_t deadline = llm_now_ms() + 60000ULL;
    int healthy = 0;
    while (llm_now_ms() < deadline) {
        platform_mutex_lock(&g_llm_lock);
        int aborted = (g_state != AI_LLM_STATE_STARTING || g_child_pid != pid);
        platform_mutex_unlock(&g_llm_lock);
        if (aborted) return NULL;

        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            char last_err[160] = "";
            read_last_log_line(logp, last_err, sizeof(last_err));
            platform_mutex_lock(&g_llm_lock);
            if (g_child_pid == pid) {
                g_child_pid = -1;
                g_port = 0;
                g_state = AI_LLM_STATE_ERROR;
                if (last_err[0]) {
                    snprintf(g_status_msg, sizeof(g_status_msg), "AI engine error: %.180s", last_err);
                } else {
                    snprintf(g_status_msg, sizeof(g_status_msg),
                             "Built-in AI engine exited during startup (code %d).",
                             WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                }
            }
            platform_mutex_unlock(&g_llm_lock);
            return NULL;
        }
        if (check_loopback_health(port, tok)) {
            healthy = 1;
            break;
        }
        platform_sleep_ms(150);
    }

    platform_mutex_lock(&g_llm_lock);
    if (g_child_pid != pid || g_state != AI_LLM_STATE_STARTING) {
        platform_mutex_unlock(&g_llm_lock);
        return NULL;
    }
    if (!healthy) {
        pid_t to_reap = detach_child_locked();
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "Timed out loading local AI model.");
        platform_mutex_unlock(&g_llm_lock);
        reap_child_unlocked(to_reap);
        return NULL;
    }
    g_state = AI_LLM_STATE_READY;
    /* Safety auto-unload after 5 minutes of complete inactivity even if UI drops */
    if (g_unload_deadline_ms == 0) g_unload_deadline_ms = llm_now_ms() + 300000ULL;
    snprintf(g_status_msg, sizeof(g_status_msg), "Ready (%s)", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    /* Phase 2: Keep supervisor alive while llama-server runs so PR_SET_PDEATHSIG
     * stays armed for real Ashwire crashes and never kills a healthy child! */
    for (;;) {
        platform_sleep_ms(200);
        platform_mutex_lock(&g_llm_lock);
        if (g_child_pid != pid) {
            platform_mutex_unlock(&g_llm_lock);
            return NULL;
        }
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            char last_err[160] = "";
            read_last_log_line(logp, last_err, sizeof(last_err));
            g_child_pid = -1;
            g_port = 0;
            g_session_token[0] = '\0';
            g_unload_deadline_ms = 0;
            g_state = AI_LLM_STATE_ERROR;
            if (last_err[0]) {
                snprintf(g_status_msg, sizeof(g_status_msg), "Engine stopped: %.180s", last_err);
            } else {
                snprintf(g_status_msg, sizeof(g_status_msg),
                         "Engine exited unexpectedly (status %d)",
                         WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? -WTERMSIG(st) : -1));
            }
            platform_mutex_unlock(&g_llm_lock);
            return NULL;
        }
        if (g_unload_deadline_ms > 0 && llm_now_ms() >= g_unload_deadline_ms) {
            pid_t to_reap = detach_child_locked();
            platform_mutex_unlock(&g_llm_lock);
            reap_child_unlocked(to_reap);
            return NULL;
        }
        platform_mutex_unlock(&g_llm_lock);
    }
}

/* Hook called by ai_analyst.c when provider == AI_PROVIDER_BUILTIN */
static int llm_resolve_endpoint(char *ep_out, size_t ep_sz,
                                char *model_out, size_t model_sz,
                                char *tok_out, size_t tok_sz,
                                char *err_out, size_t err_sz) {
    ai_llm_ensure_started();

    uint64_t deadline = llm_now_ms() + 65000ULL;
    for (;;) {
        platform_mutex_lock(&g_llm_lock);
        AiLlmState st = g_state;
        if (st == AI_LLM_STATE_READY && g_port > 0 && g_child_pid > 0) {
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
                             "Built-in AI is not installed yet. Click 'ENABLE BUILT-IN AI' or add a Cloud API Key in Settings -> AI.");
                else if (st == AI_LLM_STATE_DOWNLOADING)
                    snprintf(err_out, err_sz, "Built-in AI is still downloading...");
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

/* ======================== Verified HTTPS Downloader (Supports Long Signed URLs) ======================== */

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
    const char *src_path = sl ? sl : "/";
    if (strlen(src_path) >= psz) return -1; /* never silently truncate signed query strings! */
    snprintf(path, psz, "%s", src_path);
    return 0;
}

/* Downloads a single HTTPS URL (following up to 8 redirects with full TLS verification)
 * atomically via <dest_path>.part -> rename(). */
static int https_download_file(const char *start_url, const char *dest_path,
                               uint64_t min_bytes, char *err, size_t err_sz) {
#ifndef HAVE_OPENSSL
    (void)start_url; (void)dest_path; (void)min_bytes;
    snprintf(err, err_sz, "HTTPS download requires OpenSSL");
    return -1;
#else
    char *url  = (char *)calloc(1, 4096);
    char *path = (char *)calloc(1, 3840);
    char *req  = (char *)calloc(1, 4608);
    char *hdr  = (char *)calloc(1, 16384);
    if (!url || !path || !req || !hdr) {
        free(url); free(path); free(req); free(hdr);
        snprintf(err, err_sz, "Out of memory");
        return -1;
    }

    snprintf(url, 4096, "%s", start_url);
    char part_path[544];
    snprintf(part_path, sizeof(part_path), "%s.part", dest_path);

    int ok = 0;
    for (int hop = 0; hop < 8 && !g_dl_cancel; hop++) {
        char host[256];
        int port = 443;
        if (dl_parse_https(url, host, sizeof(host), &port, path, 3840) != 0) {
            snprintf(err, err_sz, "Invalid or oversized HTTPS URL");
            break;
        }
        char pstr[16];
        snprintf(pstr, sizeof(pstr), "%d", port);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
            snprintf(err, err_sz, "DNS lookup failed for %.100s", host);
            break;
        }
        int fd = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            struct timeval tv = { 10, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) {
            snprintf(err, err_sz, "Failed to connect to %.100s", host);
            break;
        }

        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); snprintf(err, err_sz, "SSL_CTX_new failed"); break; }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

        SSL *ssl = SSL_new(ctx);
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        SSL_set1_host(ssl, host);
        SSL_set_fd(ssl, fd);

        if (SSL_connect(ssl) != 1) {
            snprintf(err, err_sz, "TLS verification failed for %.100s", host);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        int rlen = snprintf(req, 4608,
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: Ashwire/1.0\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n",
            path, host);
        if (rlen <= 0 || rlen >= 4608 || SSL_write(ssl, req, rlen) != rlen) {
            snprintf(err, err_sz, "Failed sending HTTPS request");
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        /* Read full HTTP response headers (up to 16 KB for long CloudFront/S3 headers) */
        size_t hlen = 0;
        char *hend = NULL;
        while (hlen + 1 < 16384 && !g_dl_cancel) {
            int n = SSL_read(ssl, hdr + hlen, (int)(16383 - hlen));
            if (n <= 0) break;
            hlen += (size_t)n;
            hdr[hlen] = '\0';
            hend = strstr(hdr, "\r\n\r\n");
            if (hend) break;
        }
        if (!hend) {
            snprintf(err, err_sz, g_dl_cancel ? "Download cancelled" : "Incomplete HTTP headers");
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
                    if (strlen(loc) >= 4096) {
                        snprintf(err, err_sz, "Redirect URL exceeds 4096 bytes");
                        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                        break;
                    }
                    snprintf(url, 4096, "%s", loc);
                } else if (loc[0] == '/') {
                    snprintf(url, 4096, "https://%s%s", host, loc);
                } else {
                    snprintf(err, err_sz, "Unsupported redirect scheme");
                    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                    break;
                }
                SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                continue;
            }
            snprintf(err, err_sz, "HTTP %d redirect missing Location", code);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        if (code != 200) {
            snprintf(err, err_sz, "Download failed: HTTP %d from %.80s", code, host);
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
            snprintf(err, err_sz, "Cannot create file on disk");
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            break;
        }

        /* Short recv timeout so CANCEL responds within ~2 seconds */
        struct timeval rtv = { 2, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

        size_t body_off = (size_t)(hend - hdr) + 4;
        uint64_t written = 0;
        if (hlen > body_off) {
            size_t rem = hlen - body_off;
            if (fwrite(hend + 4, 1, rem, outf) != rem) {
                snprintf(err, err_sz, "Disk write error");
                fclose(outf); unlink(part_path);
                SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
                break;
            }
            written += rem;
            platform_mutex_lock(&g_llm_lock);
            g_dl_bytes = written;
            platform_mutex_unlock(&g_llm_lock);
        }

        char buf[32768];
        int write_err = 0;
        int idle_timeouts = 0;
        while (!g_dl_cancel) {
            int n = SSL_read(ssl, buf, (int)sizeof(buf));
            if (n > 0) {
                idle_timeouts = 0;
                if (fwrite(buf, 1, (size_t)n, outf) != (size_t)n) {
                    write_err = 1;
                    snprintf(err, err_sz, "Disk full / write failed");
                    break;
                }
                written += (uint64_t)n;
                platform_mutex_lock(&g_llm_lock);
                g_dl_bytes = written;
                platform_mutex_unlock(&g_llm_lock);
            } else {
                int serr = SSL_get_error(ssl, n);
                if (serr == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    if (++idle_timeouts >= 15) { /* 30s stalled */
                        write_err = 1;
                        snprintf(err, err_sz, "Download stalled / timed out");
                        break;
                    }
                    continue;
                }
                break;
            }
        }
        fclose(outf);
        SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ctx); close(fd);

        if (g_dl_cancel) {
            unlink(part_path);
            snprintf(err, err_sz, "Download cancelled");
            break;
        }
        if (write_err || (clen > 0 && written < clen) || written < min_bytes) {
            unlink(part_path);
            if (!err[0]) snprintf(err, err_sz, "Incomplete download (%llu bytes)", (unsigned long long)written);
            break;
        }
        if (rename(part_path, dest_path) != 0) {
            unlink(part_path);
            snprintf(err, err_sz, "Failed finalizing downloaded file");
            break;
        }
        ok = 1;
        break;
    }

    free(url);
    free(path);
    free(req);
    free(hdr);
    return ok ? 0 : -1;
#endif
}

static int tar_entry_is_safe(const char *line) {
    if (!line || !line[0]) return 1;
    if (line[0] == '/') return 0; /* reject absolute paths */
    const char *p = line;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0'))
            return 0; /* reject path traversal component */
        const char *sl = strchr(p, '/');
        if (!sl) break;
        p = sl + 1;
    }
    return 1;
}

static int validate_tar_gz_entries(const char *tar_path) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        char *argv[] = { "tar", "-tzf", (char *)tar_path, NULL };
        execvp("tar", argv);
        _exit(127);
    }
    close(pfd[1]);
    FILE *fp = fdopen(pfd[0], "r");
    int safe = 1;
    if (fp) {
        char line[1024];
        while (fgets(line, sizeof(line), fp)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (!tar_entry_is_safe(line)) { safe = 0; break; }
        }
        fclose(fp);
    } else {
        close(pfd[0]);
        safe = 0;
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -1;
    if (!safe || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -1;
    return 0;
}

static int verify_file_sha256(const char *path, const char *expected_hex) {
    /* Refuse to execute unverified remote archives when no valid 64-hex SHA-256 pin is configured */
    if (!expected_hex || strlen(expected_hex) != 64) return -1;
    for (size_t i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)expected_hex[i])) return -1;
    }
#ifdef HAVE_OPENSSL
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) { fclose(f); return -1; }
    int ok = (EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1);
    unsigned char buf[16384];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (EVP_DigestUpdate(md, buf, n) != 1) ok = 0;
    }
    fclose(f);
    unsigned char digest[32];
    unsigned int dlen = 0;
    if (ok && EVP_DigestFinal_ex(md, digest, &dlen) == 1 && dlen == 32) {
        static const char hx[] = "0123456789abcdef";
        char got[65];
        for (int i = 0; i < 32; i++) {
            got[i * 2] = hx[digest[i] >> 4];
            got[i * 2 + 1] = hx[digest[i] & 0x0F];
        }
        got[64] = '\0';
        ok = (strcasecmp(got, expected_hex) == 0);
    } else {
        ok = 0;
    }
    EVP_MD_CTX_free(md);
    return ok ? 0 : -1;
#else
    (void)path;
    return -1;
#endif
}

static int file_has_elf_magic(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    unsigned char m[4] = {0};
    size_t n = fread(m, 1, 4, f);
    fclose(f);
    return (n == 4 && m[0] == 0x7F && m[1] == 'E' && m[2] == 'L' && m[3] == 'F');
}

static int extract_tar_gz(const char *tar_path, const char *dest_dir) {
    if (validate_tar_gz_entries(tar_path) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd <= 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        char *argv[] = {
            "tar", "-xzf", (char *)tar_path, "-C", (char *)dest_dir,
            "--no-same-owner", "--no-same-permissions", NULL
        };
        execvp("tar", argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static void *llm_download_thread(void *arg) {
    (void)arg;
    char llm_dir[512] = "/tmp/ashwire_llm";
    char models_dir[512];
    if (llm_path("models", models_dir, sizeof(models_dir)) == 0)
        llm_make_dir(models_dir);
    if (llm_path("llm", llm_dir, sizeof(llm_dir)) == 0)
        llm_make_dir(llm_dir);

    char murl[512], mpath[512], pname[64];
    int need_engine = 0, need_model = 0;
    platform_mutex_lock(&g_llm_lock);
    snprintf(murl, sizeof(murl), "%s", g_model_url);
    snprintf(mpath, sizeof(mpath), "%s", g_model_path);
    snprintf(pname, sizeof(pname), "%s", g_profile_name);
    need_engine = !find_llm_binary(g_bin_path, sizeof(g_bin_path));
    need_model  = !model_file_exists_valid(g_model_path);
    g_dl_cancel = 0;
    platform_mutex_unlock(&g_llm_lock);

    char err[256] = "";
    int ok = 1;

    /* Step 1: Download & extract official prebuilt llama-server engine (~25 MB) if missing */
    if (need_engine && !g_dl_cancel) {
        struct utsname ut;
        const char *eng_url = NULL;
        const char *eng_pin = getenv("ASHWIRE_LLM_ENGINE_SHA256");
        if (uname(&ut) == 0) {
            if (strcmp(ut.machine, "x86_64") == 0 || strcmp(ut.machine, "amd64") == 0) {
                eng_url = AI_LLM_ENGINE_URL_X64;
            } else if (strcmp(ut.machine, "aarch64") == 0 || strcmp(ut.machine, "arm64") == 0) {
                eng_url = AI_LLM_ENGINE_URL_ARM64;
            }
        }
        if (!eng_url) {
            snprintf(err, sizeof(err),
                     "Unsupported CPU architecture for prebuilt AI engine; install system llama-server");
            ok = 0;
        } else if (!eng_pin || strlen(eng_pin) != 64) {
            snprintf(err, sizeof(err),
                     "Refused unverified AI engine download: install system llama-server or set ASHWIRE_LLM_ENGINE_SHA256");
            ok = 0;
        } else {
            platform_mutex_lock(&g_llm_lock);
            g_dl_bytes = 0;
            g_dl_total = 0;
            snprintf(g_status_msg, sizeof(g_status_msg),
                     need_model ? "Step 1/2: Downloading AI engine (~25 MB)..."
                                : "Downloading AI engine (~25 MB)...");
            platform_mutex_unlock(&g_llm_lock);

            char tgz[560];
            snprintf(tgz, sizeof(tgz), "%s/llama-engine.tar.gz", llm_dir);
            if (https_download_file(eng_url, tgz, 1024ULL * 1024, err, sizeof(err)) != 0) {
                ok = 0;
            } else if (verify_file_sha256(tgz, eng_pin) != 0) {
                unlink(tgz);
                snprintf(err, sizeof(err), "AI engine SHA-256 verification failed");
                ok = 0;
            } else {
                platform_mutex_lock(&g_llm_lock);
                snprintf(g_status_msg, sizeof(g_status_msg), "Extracting AI engine...");
                platform_mutex_unlock(&g_llm_lock);
                int ex_rc = extract_tar_gz(tgz, llm_dir);
                unlink(tgz);
                if (ex_rc != 0) {
                    snprintf(err, sizeof(err), "Failed extracting AI engine archive (tar)");
                    ok = 0;
                } else {
                    char bin_chk[512] = "";
                    platform_mutex_lock(&g_llm_lock);
                    int found = find_llm_binary(g_bin_path, sizeof(g_bin_path));
                    if (found) snprintf(bin_chk, sizeof(bin_chk), "%s", g_bin_path);
                    platform_mutex_unlock(&g_llm_lock);
                    if (!found || !file_has_elf_magic(bin_chk)) {
                        snprintf(err, sizeof(err), "Valid llama-server ELF binary not found after extraction");
                        ok = 0;
                    }
                }
            }
        }
    }

    /* Step 2: Download hardware-matched GGUF model if missing */
    if (ok && need_model && !g_dl_cancel) {
        platform_mutex_lock(&g_llm_lock);
        g_dl_bytes = 0;
        g_dl_total = 0;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 need_engine ? "Step 2/2: Downloading %s..." : "Downloading %s...", pname);
        platform_mutex_unlock(&g_llm_lock);

        if (https_download_file(murl, mpath, 10ULL * 1024 * 1024, err, sizeof(err)) != 0) {
            ok = 0;
        }
    }

    platform_mutex_lock(&g_llm_lock);
    find_llm_binary(g_bin_path, sizeof(g_bin_path));
    int installed = model_file_exists_valid(g_model_path) && (g_bin_path[0] != '\0');
    if (ok && installed) {
        g_state = AI_LLM_STATE_IDLE;
        snprintf(g_status_msg, sizeof(g_status_msg), "Ready on disk (0 MB RAM until opened)");
    } else if (g_dl_cancel) {
        g_state = installed ? AI_LLM_STATE_IDLE : AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Download cancelled");
    } else {
        g_state = AI_LLM_STATE_ERROR;
        snprintf(g_status_msg, sizeof(g_status_msg), "%s", err[0] ? err : "Download failed");
    }
    platform_mutex_unlock(&g_llm_lock);
    return NULL;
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
        char mdir[448];
        if (llm_path("models", mdir, sizeof(mdir)) == 0)
            snprintf(g_model_path, sizeof(g_model_path), "%s/%s", mdir, g_model_file);
        else
            snprintf(g_model_path, sizeof(g_model_path), "/tmp/%s", g_model_file);
    }

    /* The service manager closes the directory again at every start. */
    char own_dir[512];
    if (getenv("ASHWIRE_AI_DIR")) {
        if (llm_path("llm", own_dir, sizeof(own_dir)) == 0) llm_make_dir(own_dir);
        if (llm_path("models", own_dir, sizeof(own_dir)) == 0) llm_make_dir(own_dir);
    }

    if (llm_path("llm/server.log", g_log_path, sizeof(g_log_path)) != 0) {
        snprintf(g_log_path, sizeof(g_log_path), "/tmp/ashwire_llm_server.log");
    }

    int has_bin = find_llm_binary(g_bin_path, sizeof(g_bin_path));
    int has_mdl = model_file_exists_valid(g_model_path);
    if (has_bin && has_mdl) {
        g_state = AI_LLM_STATE_IDLE;
        snprintf(g_status_msg, sizeof(g_status_msg), "Idle (0 MB RAM)");
    } else {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg),
                 has_mdl ? "AI engine needs one-time install (~25 MB)"
                         : "Not downloaded yet");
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
    pid_t pid = detach_child_locked();
    platform_mutex_unlock(&g_llm_lock);
    reap_child_unlocked(pid);
}

void ai_llm_get_status(AiLlmStatus *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    out->state = g_state;
    if (!g_bin_path[0]) find_llm_binary(g_bin_path, sizeof(g_bin_path));   /* installed in the meantime? */
    out->engine_found = (g_bin_path[0] != '\0');
    const char *pin = getenv("ASHWIRE_LLM_ENGINE_SHA256");
    out->engine_fetchable = pin && strlen(pin) == 64;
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
    pid_t pid = -1;
    platform_mutex_lock(&g_llm_lock);
    if (g_unload_deadline_ms > 0 && g_child_pid > 0 && llm_now_ms() >= g_unload_deadline_ms) {
        pid = detach_child_locked();
    }
    platform_mutex_unlock(&g_llm_lock);
    reap_child_unlocked(pid);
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
    if (!find_llm_binary(g_bin_path, sizeof(g_bin_path)) ||
        !model_file_exists_valid(g_model_path)) {
        g_state = AI_LLM_STATE_UNINSTALLED;
        snprintf(g_status_msg, sizeof(g_status_msg), "Click ENABLE BUILT-IN AI to install");
        platform_mutex_unlock(&g_llm_lock);
        return -1;
    }
    g_state = AI_LLM_STATE_STARTING;
    snprintf(g_status_msg, sizeof(g_status_msg), "Starting %s...", g_profile_name);
    platform_mutex_unlock(&g_llm_lock);

    platform_thread_t th;
    if (platform_thread_create(&th, llm_supervisor_thread, NULL) == 0) {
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
    g_unload_deadline_ms = (g_child_pid > 0) ? (llm_now_ms() + 300000ULL) : 0;
    platform_mutex_unlock(&g_llm_lock);
}

void ai_llm_schedule_unload(int grace_sec) {
    llm_lock_ensure();
    pid_t pid = -1;
    platform_mutex_lock(&g_llm_lock);
    if (g_child_pid > 0) {
        if (grace_sec <= 0) {
            pid = detach_child_locked();
        } else {
            g_unload_deadline_ms = llm_now_ms() + (uint64_t)grace_sec * 1000ULL;
        }
    }
    platform_mutex_unlock(&g_llm_lock);
    reap_child_unlocked(pid);
}

void ai_llm_stop_now(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    pid_t pid = detach_child_locked();
    platform_mutex_unlock(&g_llm_lock);
    reap_child_unlocked(pid);
}

int ai_llm_start_download(void) {
    llm_lock_ensure();
    platform_mutex_lock(&g_llm_lock);
    if (g_state == AI_LLM_STATE_DOWNLOADING) {
        platform_mutex_unlock(&g_llm_lock);
        return 0;
    }
    int has_bin = find_llm_binary(g_bin_path, sizeof(g_bin_path));
    int has_mdl = model_file_exists_valid(g_model_path);
    if (has_bin && has_mdl) {
        g_state = AI_LLM_STATE_IDLE;
        platform_mutex_unlock(&g_llm_lock);
        return 0;
    }
    g_state = AI_LLM_STATE_DOWNLOADING;
    g_dl_cancel = 0;
    g_dl_bytes = 0;
    g_dl_total = 0;
    snprintf(g_status_msg, sizeof(g_status_msg), "Starting Built-in AI setup...");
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
    pid_t pid = detach_child_locked();
    platform_mutex_unlock(&g_llm_lock);
    reap_child_unlocked(pid);
    platform_mutex_lock(&g_llm_lock);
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
