/*
 * ai_analyst.h — Optional Opt-In AI Security Analyst (Local Ollama / BYOK)
 *
 * Disabled by default for zero telemetry. Supports local Ollama
 * (http://localhost:11434) or OpenAI-compatible BYOK endpoints over OpenSSL TLS.
 */
#ifndef ASHWIRE_AI_ANALYST_H
#define ASHWIRE_AI_ANALYST_H

#include <stddef.h>

typedef enum {
    AI_PROVIDER_OLLAMA = 0,
    AI_PROVIDER_OPENAI = 1
} AiProvider;

typedef struct {
    int        enabled;        /* default 0 (strictly opt-in) */
    AiProvider provider;
    char       endpoint[256];  /* e.g. http://localhost:11434/api/generate */
    char       model[96];      /* e.g. llama3.2 or gpt-4o-mini */
    char       api_key[192];   /* optional BYOK key (unused for local Ollama) */
} AiConfig;

void ai_analyst_init(void);
void ai_analyst_get_config(AiConfig *out);
int  ai_analyst_set_config(const AiConfig *cfg);

/* Analyze host/alert summary -> 3-bullet risk summary + MITRE ATT&CK + remediation */
int  ai_analyst_analyze(const char *context_text, char *out, size_t out_sz);

/* Convert natural language query -> SIPHON display filter expression.
 * Falls back to deterministic local NL parser if AI is disabled/unreachable. */
int  ai_analyst_nl_to_filter(const char *query, char *filter_out, size_t out_sz);

#endif /* ASHWIRE_AI_ANALYST_H */
