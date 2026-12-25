/*
 * ai_analyst.h — Ashwire AI Backend (Zero-Config BYOK + Built-In Local LLM + SSE Streaming)
 *
 * Features:
 *   - Ready out-of-the-box via Built-in On-Demand Local AI (ashwire-llm) when no API key is set
 *   - Single optional BYOK API Key with automatic provider & model detection by prefix:
 *       sk-ant-...  -> Anthropic Claude
 *       AIza...     -> Google Gemini
 *       sk-or-...   -> OpenRouter
 *       gsk_...     -> Groq
 *       xai-...     -> xAI Grok
 *       sk-...      -> OpenAI
 *   - Verified TLS 1.3 (SSL_VERIFY_PEER + hostname verification), incremental chunked SSE streaming,
 *     multi-turn history, tool-calling loop, request cancellation, and mutex-protected state.
 */
#ifndef ASHWIRE_AI_ANALYST_H
#define ASHWIRE_AI_ANALYST_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    AI_PROVIDER_BUILTIN    = 0, /* Built-in on-demand local ashwire-llm (default) */
    AI_PROVIDER_OPENAI     = 1, /* OpenAI (sk-... / sk-proj-...) */
    AI_PROVIDER_GEMINI     = 2, /* Google Gemini (AIza...) */
    AI_PROVIDER_ANTHROPIC  = 3, /* Anthropic Claude (sk-ant-...) */
    AI_PROVIDER_OPENROUTER = 4, /* OpenRouter (sk-or-...) */
    AI_PROVIDER_GROQ       = 5, /* Groq (gsk_...) */
    AI_PROVIDER_XAI        = 6, /* xAI Grok (xai-...) */
    AI_PROVIDER_UNKNOWN    = 7  /* Unrecognized non-empty key prefix */
} AiProvider;

/* Legacy alias kept during transition */
#define AI_PROVIDER_OLLAMA AI_PROVIDER_BUILTIN

typedef struct {
    int        enabled;        /* default 1 (ready out-of-the-box) */
    AiProvider provider;       /* auto-detected from api_key */
    char       endpoint[256];  /* auto-configured internally */
    char       model[96];      /* auto-configured internally */
    char       api_key[256];   /* optional BYOK key; empty => Built-in Local AI */
} AiConfig;

typedef struct {
    char  role[16];            /* "user", "assistant", "system" */
    char *content;             /* UTF-8 text */
} AiChatMsg;

typedef struct {
    void (*on_delta)(const char *text, void *ud);
    void (*on_tool_status)(const char *status_text, void *ud);
    void (*on_action)(const char *action_json, void *ud);
    void (*on_done)(int ok, const char *err_msg, void *ud);
    void *ud;
} AiStreamCallbacks;

/* Tool executor hook registered by ai_tools.c (Phase 4) */
typedef int (*AiToolExecutorFn)(const char *tool_name, const char *args_json,
                                char *result_out, size_t result_sz,
                                char *action_json_out, size_t action_sz,
                                char *status_out, size_t status_sz);

/* Local built-in LLM endpoint resolver hook registered by ai_llm.c (Phase 2) */
typedef int (*AiLocalEndpointFn)(char *endpoint_out, size_t ep_sz,
                                 char *model_out, size_t model_sz,
                                 char *token_out, size_t tok_sz,
                                 char *err_out, size_t err_sz);

/* Lifecycle */
void ai_analyst_init(void);
void ai_analyst_cleanup(void);

/* Config & Zero-Config Prefix Auto-Detection */
void       ai_analyst_get_config(AiConfig *out);
int        ai_analyst_set_config(const AiConfig *cfg);
int        ai_analyst_set_api_key(const char *api_key);
AiProvider ai_detect_provider_from_key(const char *api_key,
                                       char *endpoint_out, size_t ep_sz,
                                       char *model_out, size_t model_sz,
                                       const char **display_name_out);
const char *ai_provider_display_name(AiProvider prov);

/* Registration hooks for modular subsystems */
void ai_analyst_register_local_backend(AiLocalEndpointFn fn);
void ai_analyst_register_tool_executor(AiToolExecutorFn fn,
                                       const char *tools_schema_openai,
                                       const char *tools_schema_anthropic);

/* Request tracking & cooperative cancellation */
uint64_t ai_analyst_next_req_id(void);
void     ai_analyst_cancel(uint64_t req_id);
int      ai_analyst_is_cancelled(uint64_t req_id);

/* Connectivity & credential test; writes human-readable status + latency to out */
int ai_analyst_test(const AiConfig *cfg, char *out, size_t out_sz);

/* Multi-turn streaming chat with automatic tool-calling loop (up to 4 rounds).
 * Writes full final assistant reply into reply_out if non-NULL. */
int ai_analyst_chat_stream(uint64_t req_id,
                           const char *system_prompt,
                           const AiChatMsg *history, int history_count,
                           const AiStreamCallbacks *cb,
                           char *reply_out, size_t reply_sz);

/* Single-shot analysis helper (compat wrapper over streaming engine) */
int ai_analyst_analyze(const char *context_text, char *out, size_t out_sz);

/* Natural language -> valid SIPHON display filter expression.
 * Uses active LLM if available (validated via filter_engine_expr_valid),
 * otherwise falls back to deterministic local parser. */
int ai_analyst_nl_to_filter(const char *query, char *filter_out, size_t out_sz);
int ai_analyst_nl_to_filter_offline(const char *query, char *filter_out, size_t out_sz);

/* Parse SSE chunk line helper (exposed for unit tests) */
int ai_sse_parse_openai_line(const char *json_payload, char *delta_out, size_t delta_sz);
int ai_sse_parse_anthropic_line(const char *json_payload, char *delta_out, size_t delta_sz);

#endif /* ASHWIRE_AI_ANALYST_H */
