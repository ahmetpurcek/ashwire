/*
 * ai_analyst.h — Optional Opt-In AI Security Analyst
 *
 * Disabled by default for zero telemetry.
 * Supports:
 *   - Local Ollama (http://localhost:11434/api/generate or /api/chat)
 *   - OpenAI GPT & OpenAI-compatible APIs (Gemini OpenAI compat, Groq, OpenRouter, LM Studio, vLLM)
 *   - Anthropic Claude (/v1/messages)
 */
#ifndef ASHWIRE_AI_ANALYST_H
#define ASHWIRE_AI_ANALYST_H

#include <stddef.h>

typedef enum {
    AI_PROVIDER_OLLAMA    = 0,
    AI_PROVIDER_OPENAI    = 1, /* OpenAI GPT / Gemini compat / Groq / OpenRouter / Custom */
    AI_PROVIDER_ANTHROPIC = 2  /* Anthropic Claude (/v1/messages) */
} AiProvider;

typedef struct {
    int        enabled;        /* default 0 (strictly opt-in) */
    AiProvider provider;
    char       endpoint[256];  /* e.g. https://api.openai.com/v1/chat/completions */
    char       model[96];      /* e.g. gpt-4o-mini, llama3.2, gemini-2.5-flash */
    char       api_key[256];   /* BYOK key (optional for local Ollama) */
} AiConfig;

void ai_analyst_init(void);
void ai_analyst_get_config(AiConfig *out);
int  ai_analyst_set_config(const AiConfig *cfg);

/* Test connectivity & credentials for a given config; writes human-readable status to out. */
int  ai_analyst_test(const AiConfig *cfg, char *out, size_t out_sz);

/* Analyze host/alert summary -> 3-bullet risk summary + MITRE ATT&CK + remediation */
int  ai_analyst_analyze(const char *context_text, char *out, size_t out_sz);

/* Convert natural language query -> SIPHON display filter expression.
 * Falls back to deterministic local NL parser if AI is disabled/unreachable. */
int  ai_analyst_nl_to_filter(const char *query, char *filter_out, size_t out_sz);

#endif /* ASHWIRE_AI_ANALYST_H */
