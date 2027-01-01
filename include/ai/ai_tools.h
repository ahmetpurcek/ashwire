/*
 * ai_tools.h — Live + Historical SQLite Data Tools & Human-in-the-Loop Action Cards
 *
 * Gives Ashwire AI full read-only visibility into both live memory engines and
 * historical SQLite tables during active chat, plus safe single-click approved
 * action cards (never auto-executed without user confirmation).
 */
#ifndef ASHWIRE_AI_TOOLS_H
#define ASHWIRE_AI_TOOLS_H

#include <stddef.h>
#include <stdint.h>

/* UI callbacks invoked only when the user clicks [APPLY] on an action card */
typedef struct {
    void (*on_siphon_filter)(const char *expr);
    void (*on_focus_host)(const char *tab_name, const char *ip);
    void (*on_notice)(const char *msg);
} AiActionUiHooks;

/* Initialize and register tools with ai_analyst */
void ai_tools_init(void);
int  ai_tools_schemas_valid(void);

/* Build the canonical system prompt for Ashwire AI (includes live tab/host context) */
void ai_tools_build_system_prompt(const char *active_tab,
                                  const char *selected_ip,
                                  const char *extra_context,
                                  char *out, size_t out_sz);

/* Direct tool invocation (also used by unit tests) */
int ai_tools_exec(const char *tool_name, const char *args_json,
                  char *result_out, size_t result_sz,
                  char *action_json_out, size_t action_sz,
                  char *status_out, size_t status_sz);

/* Execute a user-approved action card JSON safely with strict validation.
 * If proposal_id is present it is cryptographically verified & consumed (single-use).
 * Returns 0 on success, -1 on validation error or safety block. */
int ai_tools_execute_action(const char *action_json,
                            const AiActionUiHooks *hooks,
                            char *msg_out, size_t msg_sz);

/* Faz 4: Server-signed single-use proposal registry (anti-forgery / anti-replay / user-bound) */
void ai_tools_set_proposal_owner(const char *username);
int ai_tools_register_proposal(const char *action_type, const char *target_ip,
                               const char *value, const char *extra,
                               char *proposal_id_out, size_t id_sz);
int ai_tools_execute_signed_action(const char *action_json,
                                   const AiActionUiHooks *hooks,
                                   char *msg_out, size_t msg_sz);

/* Faz 4: 1-Click Suricata Rule + FP Suppression + KQL Telemetry Hunt generator for any alert.
 * Writes JSON array of 3 signed proposals into json_out. Returns count (>=0) or -1. */
int ai_tools_generate_alert_proposals(uint64_t alert_seq,
                                      const char *sig_name, const char *src_ip,
                                      const char *dst_ip, uint16_t dst_port,
                                      const char *description,
                                      char *json_out, size_t out_sz);

/* Faz 4: Alert Story Summarizer & SOC Triage Brief (Turkish "tr" or English "en").
 * Condenses up to 50 raw WARDEN alerts + storylines + SONAR KEV into a structured case brief. */
int ai_tools_summarize_story(const char *host_ip, const char *lang,
                             int max_alerts, char *brief_out, size_t out_sz);

#endif /* ASHWIRE_AI_TOOLS_H */
