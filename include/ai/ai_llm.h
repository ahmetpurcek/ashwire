/*
 * ai_llm.h — On-Demand Built-In Local LLM Sidecar Manager (0 MB Idle RAM)
 *
 * Manages an isolated child process (ashwire-llm / llama-server) so that:
 *   - 0 MB RAM / 0% CPU when AI chat window is closed
 *   - Lazy-loads GGUF model only when the user opens AI chat (without BYOK key)
 *   - Auto-unloads (kills & reaps process, returning 100% RAM/VRAM to OS)
 *     after a short grace period when chat is closed
 *   - Hardware-adaptive automatic small model selection (no manual model picker)
 *   - Verified HTTPS model downloader with redirect following, progress, and cancel
 */
#ifndef ASHWIRE_AI_LLM_H
#define ASHWIRE_AI_LLM_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    AI_LLM_STATE_UNINSTALLED = 0, /* GGUF model not downloaded yet (0 MB RAM) */
    AI_LLM_STATE_DOWNLOADING = 1, /* Downloading GGUF model with live progress */
    AI_LLM_STATE_IDLE        = 2, /* Model on disk, process stopped (0 MB RAM) */
    AI_LLM_STATE_STARTING    = 3, /* Sidecar spawning & loading model into RAM */
    AI_LLM_STATE_READY       = 4, /* Sidecar running on 127.0.0.1, ready for chat */
    AI_LLM_STATE_ERROR       = 5  /* Error state (see status_msg) */
} AiLlmState;

typedef struct {
    AiLlmState state;
    int        engine_found;       /* 1 if ashwire-llm / llama-server binary found */
    int        engine_fetchable;   /* 1 if its checksum is known (ASHWIRE_LLM_ENGINE_SHA256), else a person installs it */
    int        model_present;      /* 1 if GGUF model exists on disk */
    int        ram_mb;             /* detected system RAM in MB */
    int        has_gpu;            /* 1 if /dev/dri/renderD* or /dev/nvidia0 present */
    char       profile_name[64];   /* e.g. "Qwen 2.5 3B (Standard)" */
    char       model_file[128];    /* filename on disk */
    uint64_t   model_est_mb;       /* estimated download size in MB */
    uint64_t   dl_bytes;           /* downloaded bytes so far */
    uint64_t   dl_total;           /* total Content-Length bytes (0 if unknown) */
    int        port;               /* active loopback port when READY */
    int        unload_in_sec;      /* countdown to auto-unload (>0 during grace wait) */
    char       status_msg[256];    /* human-readable status / error */
} AiLlmStatus;

void ai_llm_init(void);
void ai_llm_cleanup(void);

/* Non-blocking status snapshot (safe to call at 60 FPS from GUI) */
void ai_llm_get_status(AiLlmStatus *out);

/* Called periodically from GUI loop to enforce idle auto-unload without extra threads */
void ai_llm_tick(void);

/* On-demand lifecycle controls */
int  ai_llm_ensure_started(void);          /* Non-blocking start when chat opens */
void ai_llm_touch(void);                   /* Reset idle timer during active chat */
void ai_llm_schedule_unload(int grace_sec);/* Schedule process termination when closed */
void ai_llm_stop_now(void);                /* Immediate stop (e.g. BYOK key added / exit) */

/* One-click model download / removal */
int  ai_llm_start_download(void);
void ai_llm_cancel_download(void);
int  ai_llm_remove_model(void);

/* Exposed for unit tests */
void ai_llm_select_profile_for_ram(int ram_mb,
                                   char *name_out, size_t name_sz,
                                   char *file_out, size_t file_sz,
                                   char *url_out, size_t url_sz,
                                   uint64_t *est_mb_out);

#endif /* ASHWIRE_AI_LLM_H */
