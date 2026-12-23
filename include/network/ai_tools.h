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
 * Returns 0 on success, -1 on validation error or safety block. */
int ai_tools_execute_action(const char *action_json,
                            const AiActionUiHooks *hooks,
                            char *msg_out, size_t msg_sz);

#endif /* ASHWIRE_AI_TOOLS_H */
