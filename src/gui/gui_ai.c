/*
 * gui_ai.c — Floating Magnetic Edge-Snap AI Pill & Non-Blocking Chatbot Window
 *
 * Design:
 *   - Draggable semi-circular AI pill docked flush to left or right window edge
 *     (magnetic edge-snap + persisted dock side/Y in settings.conf)
 *   - Compact (372x490) / Expandable (540x630) modeless rectangle chat window
 *     that NEVER darkens or blocks background tabs
 *   - Live active-tab & selected-host context tracking (auto-updates Context pill)
 *   - Mutex-safe SSE streaming, STOP cancellation, live tool-activity indicator,
 *     UTF-8 safe Markdown + code blocks (with 1-click COPY), and 1-click
 *     approved Action Cards (Human-in-the-Loop)
 *   - SQLite persistent chat sessions drawer (New Chat / Load / Delete)
 *   - On-demand local LLM RAM lifecycle: 0 MB RAM while closed, lazy-loads on
 *     open, auto-unloads 30s after closing
 */
#include "gui_internal.h"
#include "ai_analyst.h"
#include "ai_json.h"
#include "ai_llm.h"
#include "ai_tools.h"
#include "storage.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AI_UI_MAX_MSGS      64
#define AI_UI_MAX_SESSIONS  32
#define AI_UI_MSG_CAP       4096
#define AI_UI_UNLOAD_GRACE  30 /* seconds after minimize/close before freeing local LLM RAM */

typedef struct {
    long long db_id;
    char      role[16];          /* "user", "assistant", "action" */
    char      content[AI_UI_MSG_CAP];
    char      action_json[1024];
    int       action_state;      /* 0=pending, 1=applied, 2=dismissed */
} AiUiMsg;

typedef struct {
    platform_mutex_t lock;
    int              lock_init;
    int              prefs_loaded;

    /* Window & dock state */
    int              open;
    int              expanded;
    int              hist_open;
    int              dock_side;      /* 0 = left, 1 = right (default 1) */
    float            dock_y_pct;     /* 0.0 .. 1.0 vertical anchor */
    int              dragging;
    int              drag_moved;
    Vector2          drag_start;
    float            drag_cur_y;
    int              drag_preview_side;
    int              unread_reply;

    /* Context pinning */
    char             pin_tab[32];
    char             pin_ip[MAX_IP_LEN];
    char             pin_extra[1024];
    int              ctx_pinned;

    /* Active SQLite session & messages */
    long long        session_id;
    AiUiMsg          msgs[AI_UI_MAX_MSGS];
    int              msg_count;
    StorageAiSession sessions[AI_UI_MAX_SESSIONS];
    int              session_count;

    /* Live streaming state (protected by lock) */
    int              streaming;
    uint64_t         active_req_id;
    int              stream_msg_idx;
    char             tool_status[160];
    char             stream_err[256];

    /* Input & scroll */
    char             input[512];
    int              input_edit;
    float            scroll_y;
    int              autoscroll;
    float            hist_scroll;
    AiLlmState       prev_llm_state;
} AiChatUi;

static AiChatUi g_aiw;

static void aiw_lock_ensure(void) {
    if (!g_aiw.lock_init) {
        platform_mutex_init(&g_aiw.lock);
        g_aiw.lock_init = 1;
        g_aiw.dock_side = 1;
        g_aiw.dock_y_pct = 0.52f;
        g_aiw.autoscroll = 1;
        g_aiw.stream_msg_idx = -1;
    }
    if (!g_aiw.prefs_loaded) {
        g_aiw.prefs_loaded = 1;
        int side = ash_settings_get_int("ai_dock_side", 1);
        int ypct = ash_settings_get_int("ai_dock_y_pct", 52);
        g_aiw.dock_side = (side == 0) ? 0 : 1;
        if (ypct < 10) ypct = 10;
        if (ypct > 92) ypct = 92;
        g_aiw.dock_y_pct = (float)ypct / 100.0f;
    }
}

static const char *tab_short_name(GuiTab t) {
    switch (t) {
        case TAB_DASHBOARD: return "DASHBOARD";
        case TAB_ATLAS:     return "ATLAS";
        case TAB_WARDEN:    return "WARDEN";
        case TAB_SENSORS:   return "SENSORS";
        case TAB_SIPHON:    return "SIPHON";
        case TAB_SONAR:     return "SONAR";
        case TAB_ARBITER:   return "ARBITER";
        case TAB_AEGIS:     return "AEGIS";
        case TAB_DOSSIER:   return "DOSSIER";
        default:            return "DASHBOARD";
    }
}

static void aiw_action_siphon_cb(const char *expr) {
    gui_siphon_set_filter(expr);
}

static void aiw_action_focus_cb(const char *tab, const char *ip) {
    if (!tab || !tab[0]) return;
    if (strcasecmp(tab, "SIPHON") == 0) {
        if (ip && ip[0]) gui_siphon_filter_ip(ip);
        else g_active_tab = TAB_SIPHON;
    } else if (strcasecmp(tab, "SONAR") == 0) {
        if (ip && ip[0]) gui_sonar_focus_ip(ip);
        else g_active_tab = TAB_SONAR;
    } else if (strcasecmp(tab, "DOSSIER") == 0) {
        if (ip && ip[0]) gui_dossier_focus_ip(ip);
        else g_active_tab = TAB_DOSSIER;
    } else if (strcasecmp(tab, "ARBITER") == 0) {
        if (ip && ip[0]) gui_arbiter_focus_ip(ip);
        else g_active_tab = TAB_ARBITER;
    } else if (strcasecmp(tab, "WARDEN") == 0) {
        g_active_tab = TAB_WARDEN;
    } else if (strcasecmp(tab, "ATLAS") == 0) {
        g_active_tab = TAB_ATLAS;
    } else if (strcasecmp(tab, "AEGIS") == 0) {
        g_active_tab = TAB_AEGIS;
    } else if (strcasecmp(tab, "SENSORS") == 0) {
        g_active_tab = TAB_SENSORS;
    } else {
        g_active_tab = TAB_DASHBOARD;
    }
    if (ip && ip[0]) gui_select_device(ip);
}

static void aiw_action_notice_cb(const char *msg) {
    mon_notice_set(msg);
}

/* ======================== Session & Streaming Worker ======================== */

static void aiw_refresh_sessions(void) {
    g_aiw.session_count = storage_ai_list_sessions(g_aiw.sessions, AI_UI_MAX_SESSIONS);
}

static void aiw_load_session(long long sid) {
    if (sid <= 0) return;
    if (g_aiw.streaming) {
        ai_analyst_cancel(g_aiw.active_req_id);
    }
    StorageAiMessage *tmp = (StorageAiMessage *)calloc(AI_UI_MAX_MSGS, sizeof(StorageAiMessage));
    if (!tmp) return;
    int n = storage_ai_load_messages(sid, tmp, AI_UI_MAX_MSGS);
    platform_mutex_lock(&g_aiw.lock);
    g_aiw.session_id = sid;
    g_aiw.msg_count = 0;
    for (int i = 0; i < n && i < AI_UI_MAX_MSGS; i++) {
        AiUiMsg *m = &g_aiw.msgs[g_aiw.msg_count++];
        memset(m, 0, sizeof(*m));
        m->db_id = tmp[i].id;
        snprintf(m->role, sizeof(m->role), "%s", tmp[i].role);
        snprintf(m->content, sizeof(m->content), "%s", tmp[i].content);
        snprintf(m->action_json, sizeof(m->action_json), "%s", tmp[i].action_json);
        m->action_state = tmp[i].action_state;
    }
    g_aiw.stream_err[0] = '\0';
    g_aiw.tool_status[0] = '\0';
    g_aiw.autoscroll = 1;
    platform_mutex_unlock(&g_aiw.lock);
    free(tmp);
}

static void aiw_new_chat(void) {
    if (g_aiw.streaming) {
        ai_analyst_cancel(g_aiw.active_req_id);
    }
    platform_mutex_lock(&g_aiw.lock);
    g_aiw.session_id = 0;
    g_aiw.msg_count = 0;
    g_aiw.stream_err[0] = '\0';
    g_aiw.tool_status[0] = '\0';
    g_aiw.stream_msg_idx = -1;
    g_aiw.scroll_y = 0.0f;
    g_aiw.autoscroll = 1;
    g_aiw.hist_open = 0;
    platform_mutex_unlock(&g_aiw.lock);
}

typedef struct {
    uint64_t  req_id;
    long long session_id;
    char      sys_prompt[2048];
    AiChatMsg history[28];
    int       history_count;
} AiWorkerJob;

static void on_stream_delta(const char *text, void *ud) {
    AiWorkerJob *job = (AiWorkerJob *)ud;
    if (!text || !text[0]) return;
    ai_llm_touch();
    platform_mutex_lock(&g_aiw.lock);
    if (g_aiw.active_req_id == job->req_id &&
        g_aiw.stream_msg_idx >= 0 && g_aiw.stream_msg_idx < g_aiw.msg_count) {
        AiUiMsg *m = &g_aiw.msgs[g_aiw.stream_msg_idx];
        size_t cur = strlen(m->content);
        size_t add = strlen(text);
        if (cur + add + 1 < sizeof(m->content)) {
            memcpy(m->content + cur, text, add + 1);
        } else if (cur + 1 < sizeof(m->content)) {
            size_t avail = sizeof(m->content) - 1 - cur;
            memcpy(m->content + cur, text, avail);
            m->content[sizeof(m->content) - 1] = '\0';
        }
        g_aiw.tool_status[0] = '\0';
        g_aiw.autoscroll = 1;
    }
    platform_mutex_unlock(&g_aiw.lock);
}

static void on_stream_tool_status(const char *st, void *ud) {
    AiWorkerJob *job = (AiWorkerJob *)ud;
    if (!st) return;
    ai_llm_touch();
    platform_mutex_lock(&g_aiw.lock);
    if (g_aiw.active_req_id == job->req_id) {
        snprintf(g_aiw.tool_status, sizeof(g_aiw.tool_status), "%s", st);
        g_aiw.autoscroll = 1;
    }
    platform_mutex_unlock(&g_aiw.lock);
}

static void on_stream_action(const char *action_json, void *ud) {
    AiWorkerJob *job = (AiWorkerJob *)ud;
    if (!action_json || !action_json[0]) return;
    long long mid = storage_ai_append_message(job->session_id, "action", "", action_json, 0);
    platform_mutex_lock(&g_aiw.lock);
    if (g_aiw.active_req_id == job->req_id && g_aiw.msg_count < AI_UI_MAX_MSGS) {
        AiUiMsg *m = &g_aiw.msgs[g_aiw.msg_count++];
        memset(m, 0, sizeof(*m));
        m->db_id = mid;
        snprintf(m->role, sizeof(m->role), "action");
        snprintf(m->action_json, sizeof(m->action_json), "%s", action_json);
        m->action_state = 0;
        g_aiw.autoscroll = 1;
    }
    platform_mutex_unlock(&g_aiw.lock);
}

static void on_stream_done(int ok, const char *err_msg, void *ud) {
    AiWorkerJob *job = (AiWorkerJob *)ud;
    char final_txt[AI_UI_MSG_CAP] = "";
    int save_assistant = 0;

    platform_mutex_lock(&g_aiw.lock);
    if (g_aiw.active_req_id == job->req_id) {
        g_aiw.streaming = 0;
        g_aiw.tool_status[0] = '\0';
        if (g_aiw.stream_msg_idx >= 0 && g_aiw.stream_msg_idx < g_aiw.msg_count) {
            AiUiMsg *m = &g_aiw.msgs[g_aiw.stream_msg_idx];
            if (!ok && !m->content[0]) {
                snprintf(m->content, sizeof(m->content), "%s",
                         (err_msg && err_msg[0]) ? err_msg : "Request failed.");
            }
            if (m->content[0]) {
                snprintf(final_txt, sizeof(final_txt), "%s", m->content);
                save_assistant = 1;
            }
        }
        if (!ok && err_msg && err_msg[0]) {
            snprintf(g_aiw.stream_err, sizeof(g_aiw.stream_err), "%s", err_msg);
        }
        if (!g_aiw.open) {
            g_aiw.unread_reply = 1;
            ai_llm_schedule_unload(AI_UI_UNLOAD_GRACE);
        }
        g_aiw.stream_msg_idx = -1;
        g_aiw.autoscroll = 1;
    }
    platform_mutex_unlock(&g_aiw.lock);

    if (save_assistant && job->session_id > 0) {
        storage_ai_append_message(job->session_id, "assistant", final_txt, "", 0);
    }
}

static void *aiw_chat_worker(void *arg) {
    AiWorkerJob *job = (AiWorkerJob *)arg;
    AiStreamCallbacks cbs = {
        .on_delta       = on_stream_delta,
        .on_tool_status = on_stream_tool_status,
        .on_action      = on_stream_action,
        .on_done        = on_stream_done,
        .ud             = job
    };
    ai_analyst_chat_stream(job->req_id, job->sys_prompt,
                           job->history, job->history_count,
                           &cbs, NULL, 0);

    for (int i = 0; i < job->history_count; i++)
        free(job->history[i].content);
    free(job);
    return NULL;
}

static void aiw_send_prompt(const char *prompt_text) {
    if (!prompt_text || !prompt_text[0]) return;
    aiw_lock_ensure();

    /* Determine active context */
    const char *ctx_tab = g_aiw.ctx_pinned ? g_aiw.pin_tab : tab_short_name(g_active_tab);
    const char *ctx_ip  = g_aiw.ctx_pinned ? g_aiw.pin_ip  : g_selected_device_ip;
    const char *ctx_ext = g_aiw.ctx_pinned ? g_aiw.pin_extra : "";

    if (g_aiw.streaming) {
        ai_analyst_cancel(g_aiw.active_req_id);
    }

    /* Ensure SQLite session exists */
    long long sid = g_aiw.session_id;
    if (sid <= 0) {
        char title[96];
        snprintf(title, sizeof(title), "%.72s", prompt_text);
        for (char *q = title; *q; q++) if (*q == '\n' || *q == '\r') *q = ' ';
        sid = storage_ai_create_session(title, ctx_tab, ctx_ip);
        g_aiw.session_id = sid;
    }
    long long user_mid = (sid > 0) ? storage_ai_append_message(sid, "user", prompt_text, "", 0) : 0;

    AiWorkerJob *job = (AiWorkerJob *)calloc(1, sizeof(AiWorkerJob));
    if (!job) return;
    uint64_t rid = ai_analyst_next_req_id();
    job->req_id = rid;
    job->session_id = sid;
    ai_tools_build_system_prompt(ctx_tab, ctx_ip, ctx_ext, job->sys_prompt, sizeof(job->sys_prompt));

    platform_mutex_lock(&g_aiw.lock);
    /* Shift if full */
    if (g_aiw.msg_count >= AI_UI_MAX_MSGS - 2) {
        memmove(&g_aiw.msgs[0], &g_aiw.msgs[4], (AI_UI_MAX_MSGS - 4) * sizeof(AiUiMsg));
        g_aiw.msg_count -= 4;
    }
    AiUiMsg *um = &g_aiw.msgs[g_aiw.msg_count++];
    memset(um, 0, sizeof(*um));
    um->db_id = user_mid;
    snprintf(um->role, sizeof(um->role), "user");
    snprintf(um->content, sizeof(um->content), "%s", prompt_text);

    /* Copy conversation history for multi-turn context */
    int hcnt = 0;
    int start = g_aiw.msg_count > 24 ? (g_aiw.msg_count - 24) : 0;
    for (int i = start; i < g_aiw.msg_count && hcnt < 28; i++) {
        if (strcmp(g_aiw.msgs[i].role, "user") != 0 &&
            strcmp(g_aiw.msgs[i].role, "assistant") != 0)
            continue;
        if (!g_aiw.msgs[i].content[0]) continue;
        snprintf(job->history[hcnt].role, sizeof(job->history[hcnt].role), "%s", g_aiw.msgs[i].role);
        job->history[hcnt].content = strdup(g_aiw.msgs[i].content);
        if (job->history[hcnt].content) hcnt++;
    }
    job->history_count = hcnt;

    /* Reserve streaming assistant message slot */
    int aidx = g_aiw.msg_count++;
    memset(&g_aiw.msgs[aidx], 0, sizeof(AiUiMsg));
    snprintf(g_aiw.msgs[aidx].role, sizeof(g_aiw.msgs[aidx].role), "assistant");
    g_aiw.stream_msg_idx = aidx;
    g_aiw.active_req_id = rid;
    g_aiw.streaming = 1;
    g_aiw.stream_err[0] = '\0';
    snprintf(g_aiw.tool_status, sizeof(g_aiw.tool_status), "Thinking...");
    g_aiw.autoscroll = 1;
    platform_mutex_unlock(&g_aiw.lock);

    ai_llm_touch();
    platform_thread_t th;
    if (platform_thread_create(&th, aiw_chat_worker, job) == 0) {
        platform_thread_detach(th);
    } else {
        on_stream_done(0, "Failed creating AI worker thread", job);
        for (int i = 0; i < job->history_count; i++) free(job->history[i].content);
        free(job);
    }
}

/* ======================== Public Entry Points ======================== */

static void aiw_open_window(void) {
    aiw_lock_ensure();
    g_aiw.open = 1;
    g_aiw.unread_reply = 0;
    g_aiw.autoscroll = 1;
    /* Lazy-load built-in local LLM only if no BYOK API key is configured */
    AiConfig cfg;
    ai_analyst_get_config(&cfg);
    if (cfg.provider == AI_PROVIDER_BUILTIN) {
        ai_llm_ensure_started();
    }
}

static void aiw_close_window(void) {
    aiw_lock_ensure();
    g_aiw.open = 0;
    g_aiw.hist_open = 0;
    g_aiw.input_edit = 0;
    if (!g_aiw.streaming) {
        ai_llm_schedule_unload(AI_UI_UNLOAD_GRACE);
    }
}

void gui_ai_toggle(void) {
    aiw_lock_ensure();
    if (g_aiw.open) aiw_close_window();
    else aiw_open_window();
}

void gui_ai_open_analysis(const char *ip, const char *context_text) {
    aiw_lock_ensure();
    aiw_new_chat();
    g_aiw.ctx_pinned = 1;
    snprintf(g_aiw.pin_tab, sizeof(g_aiw.pin_tab), "%s", tab_short_name(g_active_tab));
    snprintf(g_aiw.pin_ip, sizeof(g_aiw.pin_ip), "%s", ip ? ip : "");
    snprintf(g_aiw.pin_extra, sizeof(g_aiw.pin_extra), "%s", context_text ? context_text : "");
    aiw_open_window();

    char q[256];
    if (ip && ip[0]) {
        snprintf(q, sizeof(q), "Analyze %s using live & historical data, explain risks, and propose concrete actions.", ip);
    } else {
        snprintf(q, sizeof(q), "Analyze the current LAN security posture and prioritize the top risks.");
    }
    aiw_send_prompt(q);
}

void gui_ai_open_network_overview(void) {
    aiw_lock_ensure();
    g_aiw.ctx_pinned = 0;
    aiw_open_window();
    if (g_aiw.msg_count == 0) {
        aiw_send_prompt("Give me a concise security overview of my network and highlight any active threats or high-risk hosts.");
    }
}

int gui_ai_modal_is_open(void) {
    /* Non-blocking modeless widget: never locks background tabs globally! */
    return 0;
}

int gui_ai_text_editing(void) {
    aiw_lock_ensure();
    return g_aiw.open && g_aiw.input_edit;
}

/* ======================== Geometry Helpers ======================== */

static Rectangle aiw_pill_rect(int W, int H) {
    float pw = 28.0f, ph = 64.0f;
    float min_y = (float)GUI_HEADER_H + 14.0f;
    float max_y = (float)H - ph - 14.0f;
    if (max_y < min_y) max_y = min_y;
    float y = g_aiw.dragging
                  ? g_aiw.drag_cur_y
                  : (min_y + g_aiw.dock_y_pct * (max_y - min_y));
    if (y < min_y) y = min_y;
    if (y > max_y) y = max_y;
    int side = g_aiw.dragging ? g_aiw.drag_preview_side : g_aiw.dock_side;
    float x = side ? ((float)W - pw) : 0.0f;
    return (Rectangle){ x, y, pw, ph };
}

static Rectangle aiw_win_rect(int W, int H) {
    float ww = g_aiw.expanded ? 540.0f : 374.0f;
    float wh = g_aiw.expanded ? 630.0f : 492.0f;
    if (ww > (float)W - 28.0f) ww = (float)W - 28.0f;
    if (wh > (float)H - (float)GUI_HEADER_H - 24.0f) wh = (float)H - (float)GUI_HEADER_H - 24.0f;
    if (ww < 300.0f) ww = 300.0f;
    if (wh < 320.0f) wh = 320.0f;

    float min_y = (float)GUI_HEADER_H + 10.0f;
    float max_y = (float)H - wh - 10.0f;
    if (max_y < min_y) max_y = min_y;
    float anchor_y = min_y + g_aiw.dock_y_pct * ((float)H - min_y - 80.0f);
    float wy = anchor_y - wh * 0.5f;
    if (wy < min_y) wy = min_y;
    if (wy > max_y) wy = max_y;

    float wx = g_aiw.dock_side ? ((float)W - ww - 12.0f) : 12.0f;
    return (Rectangle){ wx, wy, ww, wh };
}

int gui_ai_captures_mouse(int W, int H) {
    aiw_lock_ensure();
    if (g_aiw.dragging) return 1;
    Vector2 mp = GetMousePosition();
    if (g_aiw.open) {
        return CheckCollisionPointRec(mp, aiw_win_rect(W, H)) ? 1 : 0;
    }
    return CheckCollisionPointRec(mp, aiw_pill_rect(W, H)) ? 1 : 0;
}

/* ======================== UTF-8 Safe Word-Wrap & Markdown Renderer ======================== */

/* Advance pointer by one full UTF-8 codepoint */
static int utf8_char_len(const char *s) {
    unsigned char c = (unsigned char)s[0];
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0 && (s[1] & 0xC0) == 0x80) return 2;
    if ((c & 0xF0) == 0xE0 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80) return 3;
    if ((c & 0xF8) == 0xF0 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 && (s[3] & 0xC0) == 0x80) return 4;
    return 1;
}

/* Strip simple inline **bold** markers cleanly for crisp rendering */
static void strip_md_bold(const char *in, char *out, size_t sz, int *had_bold) {
    size_t j = 0;
    int hb = 0;
    for (size_t i = 0; in[i] && j + 1 < sz; ) {
        if (in[i] == '*' && in[i + 1] == '*') {
            hb = 1;
            i += 2;
            continue;
        }
        out[j++] = in[i++];
    }
    out[j] = '\0';
    if (had_bold) *had_bold = hb;
}

/* Measure & optionally draw UTF-8 wrapped text block; returns total height in px */
static int aiw_render_wrapped(const char *text, int x, int y, int max_w,
                              int font_sz, int mono, Color col, int draw,
                              int clip_top, int clip_bot) {
    if (!text || !text[0]) return 0;
    int lh = font_sz + 7;
    int cur_y = y;
    const char *p = text;

    while (*p) {
        if (*p == '\n') {
            cur_y += lh / 2 + 3;
            p++;
            continue;
        }
        char line[256];
        int j = 0, last_sp_j = -1;
        const char *last_sp_p = NULL;
        while (*p && *p != '\n') {
            int clen = utf8_char_len(p);
            if (j + clen >= (int)sizeof(line) - 1) break;
            if (*p == ' ') {
                last_sp_j = j;
                last_sp_p = p + 1;
            }
            memcpy(line + j, p, (size_t)clen);
            j += clen;
            line[j] = '\0';
            p += clen;

            int tw = mono ? ui_mono_w(line, font_sz) : ui_text_w(line, font_sz);
            if (tw > max_w && j > clen) {
                if (last_sp_j > 0) {
                    j = last_sp_j;
                    p = last_sp_p;
                } else {
                    j -= clen;
                    p -= clen;
                }
                line[j] = '\0';
                break;
            }
        }
        if (*p == '\n') p++;

        if (draw && cur_y + lh >= clip_top && cur_y <= clip_bot) {
            if (mono) DrawTextMono(line, x, cur_y, font_sz, col);
            else DrawTextC(line, x, cur_y, font_sz, col);
        }
        cur_y += lh;
    }
    return cur_y - y;
}

/* Render assistant markdown (headings, bullets, fenced code blocks with COPY button) */
static int aiw_render_markdown(const char *md, int x, int y, int max_w,
                               int draw, int clip_top, int clip_bot) {
    if (!md || !md[0]) return 0;
    int cur_y = y;
    const char *p = md;

    while (*p) {
        /* Fenced code block ``` */
        if (p[0] == '`' && p[1] == '`' && p[2] == '`') {
            p += 3;
            while (*p && *p != '\n') p++;
            if (*p == '\n') p++;
            const char *cstart = p;
            const char *cend = strstr(p, "```");
            size_t clen = cend ? (size_t)(cend - cstart) : strlen(cstart);
            char code[1024];
            if (clen >= sizeof(code)) clen = sizeof(code) - 1;
            memcpy(code, cstart, clen);
            code[clen] = '\0';
            while (clen > 0 && (code[clen - 1] == '\n' || code[clen - 1] == '\r'))
                code[--clen] = '\0';

            int inner_h = aiw_render_wrapped(code, x + 8, cur_y + 22, max_w - 16,
                                             7, 1, COLOR_GREEN, 0, clip_top, clip_bot);
            if (inner_h < 14) inner_h = 14;
            int box_h = inner_h + 26;
            if (draw && cur_y + box_h >= clip_top && cur_y <= clip_bot) {
                Rectangle cb = { (float)x, (float)cur_y, (float)max_w, (float)box_h };
                DrawRectangleRounded(cb, ui_roundness(cb, 4.0f), 4, COLOR_TERMINAL_BG);
                DrawRectangleRoundedLinesEx(cb, ui_roundness(cb, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 120));
                DrawTextC("CODE", x + 8, cur_y + 5, 6, COLOR_TEXT_DIM);
                Rectangle cpbtn = { (float)(x + max_w - 46), (float)(cur_y + 3), 40.0f, 15.0f };
                if (ui_action_btn(cpbtn, "COPY", COLOR_TEXT_SEC, 1, 6)) {
                    SetClipboardText(code);
                    mon_notice_set("Code copied to clipboard");
                }
                aiw_render_wrapped(code, x + 8, cur_y + 21, max_w - 16,
                                   7, 1, COLOR_GREEN, 1, clip_top, clip_bot);
            }
            cur_y += box_h + 6;
            if (cend) {
                p = cend + 3;
                while (*p == '\r' || *p == '\n') p++;
            } else {
                break;
            }
            continue;
        }

        /* Single line */
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        char raw[512];
        if (llen >= sizeof(raw)) llen = sizeof(raw) - 1;
        memcpy(raw, p, llen);
        raw[llen] = '\0';
        p = eol ? (eol + 1) : (p + strlen(p));

        /* Trim trailing CR */
        if (llen > 0 && raw[llen - 1] == '\r') raw[--llen] = '\0';
        if (llen == 0) {
            cur_y += 6;
            continue;
        }

        if (raw[0] == '#') {
            const char *ht = raw;
            while (*ht == '#' || *ht == ' ') ht++;
            char clean[512];
            strip_md_bold(ht, clean, sizeof(clean), NULL);
            cur_y += 3;
            int h = aiw_render_wrapped(clean, x, cur_y, max_w, 8, 0, COLOR_TEXT,
                                       draw, clip_top, clip_bot);
            cur_y += h + 2;
        } else if ((raw[0] == '-' || raw[0] == '*') && raw[1] == ' ') {
            char clean[512];
            strip_md_bold(raw + 2, clean, sizeof(clean), NULL);
            if (draw && cur_y + 14 >= clip_top && cur_y <= clip_bot) {
                DrawCircle(x + 4, cur_y + 5, 1.8f, COLOR_ACCENT2);
            }
            int h = aiw_render_wrapped(clean, x + 11, cur_y, max_w - 11, 8, 0,
                                       COLOR_TEXT_SEC, draw, clip_top, clip_bot);
            cur_y += h + 2;
        } else {
            char clean[512];
            int had_b = 0;
            strip_md_bold(raw, clean, sizeof(clean), &had_b);
            Color c = (had_b && raw[0] == '*' && raw[1] == '*') ? COLOR_TEXT : COLOR_TEXT_SEC;
            int h = aiw_render_wrapped(clean, x, cur_y, max_w, 8, 0, c,
                                       draw, clip_top, clip_bot);
            cur_y += h + 2;
        }
    }
    return cur_y - y;
}

/* Render clickable Human-in-the-Loop Action Card; returns card height */
static int aiw_render_action_card(AiUiMsg *m, int x, int y, int max_w,
                                  int draw, int clip_top, int clip_bot) {
    AiJsonVal *root = ai_json_parse(m->action_json);
    const char *title = root ? ai_json_obj_str(root, "title") : "Proposed Action";
    const char *summ  = root ? ai_json_obj_str(root, "summary") : "";
    const char *val   = root ? ai_json_obj_str(root, "value") : "";
    const char *tip   = root ? ai_json_obj_str(root, "target_ip") : "";
    if (!title || !title[0]) title = "Proposed Action";

    char preview[220];
    if (tip && tip[0] && val && val[0])
        snprintf(preview, sizeof(preview), "%s  ->  %s", tip, val);
    else
        snprintf(preview, sizeof(preview), "%s", (val && val[0]) ? val : (tip ? tip : ""));

    int card_h = (summ && summ[0]) ? 82 : 66;
    if (draw && y + card_h >= clip_top && y <= clip_bot) {
        Rectangle r = { (float)x, (float)y, (float)max_w, (float)card_h };
        DrawRectangleRounded(r, ui_roundness(r, 5.0f), 6, COLOR_TERMINAL_BG);
        Color stripe = (m->action_state == 1) ? COLOR_GREEN
                     : (m->action_state == 2) ? COLOR_TEXT_DIM
                     : COLOR_ACCENT2;
        DrawRectangleRoundedLinesEx(r, ui_roundness(r, 5.0f), 6, 1.0f, ui_alpha(stripe, 130));
        DrawRectangle(x + 1, y + 6, 3, card_h - 12, stripe);

        ui_clip_text(x + 10, y + 7, 8, COLOR_TEXT, max_w - 20, title);
        int py = y + 23;
        if (summ && summ[0]) {
            ui_clip_text(x + 10, py, 7, COLOR_TEXT_DIM, max_w - 20, summ);
            py += 15;
        }
        if (preview[0]) {
            ui_clip_text(x + 10, py, 7, COLOR_GREEN, max_w - 20, preview);
        }

        int by = y + card_h - 24;
        if (m->action_state == 0) {
            Rectangle ab = { (float)(x + max_w - 134), (float)by, 62.0f, 18.0f };
            Rectangle db = { (float)(x + max_w - 68),  (float)by, 60.0f, 18.0f };
            if (ui_action_btn(ab, "Apply", COLOR_ACCENT2, 1, 7)) {
                AiActionUiHooks hooks = {
                    .on_siphon_filter = aiw_action_siphon_cb,
                    .on_focus_host    = aiw_action_focus_cb,
                    .on_notice        = aiw_action_notice_cb
                };
                char res_msg[192] = "";
                if (ai_tools_execute_action(m->action_json, &hooks, res_msg, sizeof(res_msg)) == 0) {
                    m->action_state = 1;
                    if (m->db_id > 0) storage_ai_update_action_state(m->db_id, 1);
                } else if (res_msg[0]) {
                    mon_notice_set(res_msg);
                }
            }
            if (ui_action_btn(db, "Dismiss", COLOR_TEXT_DIM, 1, 7)) {
                m->action_state = 2;
                if (m->db_id > 0) storage_ai_update_action_state(m->db_id, 2);
            }
        } else if (m->action_state == 1) {
            ui_pill_badge(x + max_w - 62, by, "Applied", 6, COLOR_OK);
        } else {
            ui_pill_badge(x + max_w - 72, by, "Dismissed", 6, COLOR_TEXT_DIM);
        }
    }

    ai_json_free(root);
    return card_h;
}

/* ======================== Floating Edge Pill Drawing ======================== */

static void aiw_draw_pill(int W, int H) {
    Rectangle pr = aiw_pill_rect(W, H);
    Vector2 mp = GetMousePosition();
    int hov = !ui_input_locked() && CheckCollisionPointRec(mp, pr);

    /* Handle drag & magnetic edge-snap */
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_aiw.dragging = 1;
        g_aiw.drag_moved = 0;
        g_aiw.drag_start = mp;
        g_aiw.drag_cur_y = pr.y;
        g_aiw.drag_preview_side = g_aiw.dock_side;
    }
    if (g_aiw.dragging) {
        if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
            float dx = mp.x - g_aiw.drag_start.x;
            float dy = mp.y - g_aiw.drag_start.y;
            if (sqrtf(dx * dx + dy * dy) > 5.0f) {
                g_aiw.drag_moved = 1;
            }
            if (g_aiw.drag_moved) {
                g_aiw.drag_cur_y = mp.y - pr.height * 0.5f;
                g_aiw.drag_preview_side = (mp.x < (float)W * 0.5f) ? 0 : 1;
                pr = aiw_pill_rect(W, H);
            }
        } else {
            int was_drag = g_aiw.drag_moved;
            g_aiw.dragging = 0;
            g_aiw.drag_moved = 0;
            if (was_drag) {
                float min_y = (float)GUI_HEADER_H + 14.0f;
                float max_y = (float)H - pr.height - 14.0f;
                float span = (max_y > min_y) ? (max_y - min_y) : 1.0f;
                g_aiw.dock_side = g_aiw.drag_preview_side;
                g_aiw.dock_y_pct = (pr.y - min_y) / span;
                if (g_aiw.dock_y_pct < 0.0f) g_aiw.dock_y_pct = 0.0f;
                if (g_aiw.dock_y_pct > 1.0f) g_aiw.dock_y_pct = 1.0f;
                ash_settings_set_int("ai_dock_side", g_aiw.dock_side);
                ash_settings_set_int("ai_dock_y_pct", (int)roundf(g_aiw.dock_y_pct * 100.0f));
            } else {
                aiw_open_window();
                return;
            }
        }
    }

    int side = g_aiw.dragging ? g_aiw.drag_preview_side : g_aiw.dock_side;

    /* Draw semi-circular / D-shaped edge pill flush with screen edge */
    Rectangle draw_r = side
        ? (Rectangle){ pr.x, pr.y, pr.width + 12.0f, pr.height }
        : (Rectangle){ pr.x - 12.0f, pr.y, pr.width + 12.0f, pr.height };

    ui_textsel_register_btn(pr);
    ui_textsel_push_suppress();
    BeginScissorModeScaled(0, GUI_HEADER_H, W, H - GUI_HEADER_H);
    DrawRectangleRounded((Rectangle){ draw_r.x + (side ? -2.0f : 2.0f), draw_r.y + 2.0f,
                                      draw_r.width, draw_r.height },
                         0.48f, 10, (Color){ 0, 0, 0, 110 });
    DrawRectangleRounded(draw_r, 0.48f, 10,
                         hov || g_aiw.dragging ? COLOR_PANEL_HOVER : COLOR_PANEL);
    DrawRectangleRoundedLinesEx(draw_r, 0.48f, 10, 1.0f,
                                hov || g_aiw.dragging
                                    ? ui_alpha(COLOR_ACCENT2, 185)
                                    : COLOR_BORDER);

    /* Status LED dot */
    AiLlmStatus lst;
    ai_llm_get_status(&lst);
    Color dot_c = COLOR_TEXT_DIM;
    int pulse = 0;
    if (g_aiw.streaming || lst.state == AI_LLM_STATE_STARTING || lst.state == AI_LLM_STATE_DOWNLOADING) {
        dot_c = COLOR_ACCENT2;
        pulse = 1;
    } else if (g_aiw.unread_reply) {
        dot_c = COLOR_GREEN;
        pulse = 1;
    } else {
        AiConfig cfg;
        ai_analyst_get_config(&cfg);
        if (cfg.api_key[0] && cfg.provider != AI_PROVIDER_UNKNOWN) dot_c = COLOR_GREEN;
        else if (lst.state == AI_LLM_STATE_READY) dot_c = COLOR_GREEN;
    }

    float cx = pr.x + pr.width * 0.5f + (side ? 1.0f : -1.0f);
    if (g_aiw.unread_reply) {
        draw_ember_dot(cx, pr.y + 18.0f, 3.5f);
    } else {
        draw_led(cx, pr.y + 18.0f, 3.0f, dot_c, pulse);
    }

    int lw = ui_text_w("AI", 8);
    DrawTextBold("AI", (int)roundf(cx - (float)lw * 0.5f), (int)(pr.y + 28.0f),
                 8, 0.6f, hov ? COLOR_TEXT : COLOR_TEXT_SEC);

    /* Subtle grip dots at bottom */
    for (int g = -1; g <= 1; g++) {
        DrawCircle((int)roundf(cx + (float)g * 4.0f), (int)(pr.y + 50.0f),
                   1.0f, ui_alpha(COLOR_TEXT_DIM, hov ? 180 : 95));
    }
    EndScissorMode();
    ui_textsel_pop_suppress();
    if (!g_aiw.dragging) ui_tooltip(pr, "Open Ashwire AI Assistant (Ctrl+Shift+A) · Drag to move");
}

/* ======================== Main Non-Blocking Chatbot Window ======================== */

void gui_ai_draw_modal(int W, int H) {
    aiw_lock_ensure();
    /* Keep local LLM idle auto-unload ticking with zero background threads */
    ai_llm_tick();

    if (!g_aiw.open) {
        aiw_draw_pill(W, H);
        return;
    }

    Rectangle wr = aiw_win_rect(W, H);
    int wx = (int)wr.x, wy = (int)wr.y, ww = (int)wr.width, wh = (int)wr.height;

    /* Subtle drop shadow + clean Ashwire panel */
    DrawRectangleRounded((Rectangle){ wr.x + 2.0f, wr.y + 4.0f, wr.width, wr.height },
                         ui_roundness(wr, UI_RADIUS_PANEL), 8, (Color){ 0, 0, 0, 130 });
    DrawRoundedPanel(wr, COLOR_PANEL, COLOR_BORDER);
    ui_draw_brand_strip(wx + 2, wy + 1, ww - 4, 2);

    AiConfig cfg;
    ai_analyst_get_config(&cfg);
    AiLlmStatus lst;
    ai_llm_get_status(&lst);

    /* Auto-start built-in local AI immediately after 1-click download finishes while open */
    if (g_aiw.prev_llm_state == AI_LLM_STATE_DOWNLOADING &&
        lst.state == AI_LLM_STATE_IDLE &&
        cfg.provider == AI_PROVIDER_BUILTIN) {
        ai_llm_ensure_started();
        ai_llm_get_status(&lst);
    }
    g_aiw.prev_llm_state = lst.state;

    /* ---- 1. Header Bar (34 px) ---- */
    int hy = wy + 8;
    Color led_c = COLOR_TEXT_DIM;
    int pulse = 0;
    if (g_aiw.streaming || lst.state == AI_LLM_STATE_STARTING || lst.state == AI_LLM_STATE_DOWNLOADING) {
        led_c = COLOR_ACCENT2;
        pulse = 1;
    } else if ((cfg.api_key[0] && cfg.provider != AI_PROVIDER_UNKNOWN) || lst.state == AI_LLM_STATE_READY) {
        led_c = COLOR_GREEN;
    }
    draw_led((float)(wx + 15), (float)(wy + 17), 3.0f, led_c, pulse);
    DrawTextBold("ASHWIRE AI", wx + 24, wy + 12, 9, 0.6f, COLOR_TEXT);

    const char *pbadge = (cfg.provider == AI_PROVIDER_BUILTIN) ? "LOCAL"
                       : (cfg.provider == AI_PROVIDER_GEMINI) ? "GEMINI"
                       : (cfg.provider == AI_PROVIDER_ANTHROPIC) ? "CLAUDE"
                       : (cfg.provider == AI_PROVIDER_OPENAI) ? "OPENAI"
                       : (cfg.provider == AI_PROVIDER_GROQ) ? "GROQ"
                       : (cfg.provider == AI_PROVIDER_OPENROUTER) ? "OR"
                       : (cfg.provider == AI_PROVIDER_XAI) ? "XAI" : "KEY?";
    ui_pill_badge(wx + 24 + ui_bold_w_sp("ASHWIRE AI", 9, 0.6f) + 8, wy + 10,
                  pbadge, 6, (cfg.provider == AI_PROVIDER_UNKNOWN) ? COLOR_RED : COLOR_TEXT_SEC);

    /* Header right buttons: [H] [+] [⤢] [_] */
    int rx = wx + ww - 8;
    rx -= 22;
    Rectangle rb_min = { (float)rx, (float)hy, 22.0f, 19.0f };
    if (ui_btn_ghost(rb_min, "_", 0, 1, 8)) {
        aiw_close_window();
        return;
    }
    ui_tooltip(rb_min, "Minimize AI panel");
    rx -= 24;
    Rectangle rb_exp = { (float)rx, (float)hy, 22.0f, 19.0f };
    if (ui_btn_ghost(rb_exp, g_aiw.expanded ? "<>" : "[]", 0, 1, 7)) {
        g_aiw.expanded = !g_aiw.expanded;
    }
    ui_tooltip(rb_exp, g_aiw.expanded ? "Compact size" : "Expand chat window");
    rx -= 24;
    Rectangle rb_new = { (float)rx, (float)hy, 22.0f, 19.0f };
    if (ui_btn_ghost(rb_new, "+", 0, 1, 9)) {
        aiw_new_chat();
    }
    ui_tooltip(rb_new, "Start a new chat");
    rx -= 26;
    Rectangle rb_his = { (float)rx, (float)hy, 24.0f, 19.0f };
    if (ui_toggle_chip(rb_his, "H", g_aiw.hist_open, COLOR_ACCENT2, 1, 7)) {
        g_aiw.hist_open = !g_aiw.hist_open;
        if (g_aiw.hist_open) aiw_refresh_sessions();
    }
    ui_tooltip(rb_his, "Saved chat history");

    DrawRectangle(wx + 1, wy + 34, ww - 2, 1, COLOR_BORDER_SUBTLE);

    /* ---- 2. Live Context Bar (24 px) ---- */
    int cy = wy + 35;
    DrawRectangle(wx + 1, cy, ww - 2, 23, COLOR_SURFACE);
    const char *ctab = g_aiw.ctx_pinned ? g_aiw.pin_tab : tab_short_name(g_active_tab);
    const char *cip  = g_aiw.ctx_pinned ? g_aiw.pin_ip  : g_selected_device_ip;
    char ctx_lbl[120];
    if (cip && cip[0])
        snprintf(ctx_lbl, sizeof(ctx_lbl), "Context: %s · %s", ctab, cip);
    else
        snprintf(ctx_lbl, sizeof(ctx_lbl), "Context: %s · LAN Overview", ctab);
    ui_clip_text(wx + 10, cy + 6, 7, COLOR_TEXT_DIM, ww - 76, ctx_lbl);

    if (g_aiw.ctx_pinned) {
        if (ui_btn_ghost((Rectangle){ (float)(wx + ww - 24), (float)(cy + 3), 18.0f, 17.0f },
                         "x", 0, 1, 7)) {
            g_aiw.ctx_pinned = 0;
        }
    } else {
        if (ui_btn_ghost((Rectangle){ (float)(wx + ww - 54), (float)(cy + 3), 46.0f, 17.0f },
                         "KEY", 0, 1, 6)) {
            gui_settings_open(2);
        }
    }
    DrawRectangle(wx + 1, cy + 23, ww - 2, 1, ui_alpha(COLOR_BORDER, 90));

    /* ---- 3. Body Area (Chat Viewport or History Drawer) ---- */
    int by = cy + 24;
    int bh = (wy + wh - 44) - by;
    if (bh < 80) bh = 80;
    Rectangle vrect = { (float)(wx + 1), (float)by, (float)(ww - 2), (float)bh };
    DrawRectangleRec(vrect, COLOR_SURFACE);

    if (g_aiw.hist_open) {
        /* Session History Drawer */
        DrawTextBold("CHAT HISTORY", wx + 12, by + 10, 8, 0.5f, COLOR_TEXT_SEC);
        if (ui_action_btn((Rectangle){ (float)(wx + ww - 86), (float)(by + 6), 76.0f, 20.0f },
                          "+ NEW CHAT", COLOR_ACCENT2, 1, 7)) {
            aiw_new_chat();
        }
        int ly = by + 32;
        if (g_aiw.session_count == 0) {
            ui_clip_text(wx + 12, ly + 12, 7, COLOR_TEXT_DIM, ww - 24,
                         "No saved conversations yet. Start chatting below.");
        } else {
            Rectangle lclip = { (float)(wx + 6), (float)ly, (float)(ww - 12), (float)(bh - 36) };
            if (CheckCollisionPointRec(GetMousePosition(), lclip)) {
                g_aiw.hist_scroll -= GetMouseWheelMove() * 24.0f;
            }
            float content_h = (float)(g_aiw.session_count * 34 + 8);
            float max_sc = content_h > lclip.height ? (content_h - lclip.height) : 0.0f;
            if (g_aiw.hist_scroll < 0.0f) g_aiw.hist_scroll = 0.0f;
            if (g_aiw.hist_scroll > max_sc) g_aiw.hist_scroll = max_sc;

            BeginScissorModeScaled((int)lclip.x, (int)lclip.y, (int)lclip.width, (int)lclip.height);
            for (int i = 0; i < g_aiw.session_count; i++) {
                int ry = (int)(lclip.y + 2 + i * 34 - g_aiw.hist_scroll);
                if (ry + 32 < (int)lclip.y || ry > (int)(lclip.y + lclip.height)) continue;
                Rectangle row = { lclip.x + 2.0f, (float)ry, lclip.width - 10.0f, 30.0f };
                int sel = (g_aiw.sessions[i].id == g_aiw.session_id);
                int rhov = CheckCollisionPointRec(GetMousePosition(), row);
                DrawRectangleRounded(row, ui_roundness(row, 4.0f), 4,
                                     sel ? COLOR_SELECTED : (rhov ? COLOR_PANEL_HOVER : COLOR_PANEL));
                ui_clip_text((int)row.x + 8, ry + 5, 7, COLOR_TEXT, (int)row.width - 42,
                             g_aiw.sessions[i].title);
                char meta[64];
                snprintf(meta, sizeof(meta), "%s · %d msgs",
                         g_aiw.sessions[i].context_ip[0] ? g_aiw.sessions[i].context_ip : g_aiw.sessions[i].context_tab,
                         g_aiw.sessions[i].message_count);
                ui_clip_text((int)row.x + 8, ry + 17, 6, COLOR_TEXT_DIM, (int)row.width - 42, meta);

                Rectangle delb = { row.x + row.width - 22.0f, (float)(ry + 6), 18.0f, 18.0f };
                if (ui_btn_ghost(delb, "x", 1, 1, 7)) {
                    long long did = g_aiw.sessions[i].id;
                    storage_ai_delete_session(did);
                    if (g_aiw.session_id == did) aiw_new_chat();
                    aiw_refresh_sessions();
                    break;
                } else if (rhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
                           !CheckCollisionPointRec(GetMousePosition(), delb)) {
                    aiw_load_session(g_aiw.sessions[i].id);
                    g_aiw.hist_open = 0;
                    break;
                }
            }
            EndScissorMode();
        }
    } else {
        /* Scrollable Chat Stream */
        int pad_x = 12;
        int inner_w = ww - pad_x * 2 - 8;

        /* Take mutex-safe snapshot of message count & live status */
        platform_mutex_lock(&g_aiw.lock);
        int mcnt = g_aiw.msg_count;
        int is_str = g_aiw.streaming;
        char tstatus[160];
        snprintf(tstatus, sizeof(tstatus), "%s", g_aiw.tool_status);
        platform_mutex_unlock(&g_aiw.lock);

        int show_setup_card = (cfg.provider == AI_PROVIDER_BUILTIN &&
                               (lst.state == AI_LLM_STATE_UNINSTALLED ||
                                lst.state == AI_LLM_STATE_DOWNLOADING ||
                                lst.state == AI_LLM_STATE_ERROR));

        /* Measure pass */
        int total_h = 10;
        if (show_setup_card) total_h += 126;
        if (mcnt == 0 && !show_setup_card) total_h += 94;

        for (int i = 0; i < mcnt; i++) {
            platform_mutex_lock(&g_aiw.lock);
            AiUiMsg snap = g_aiw.msgs[i];
            platform_mutex_unlock(&g_aiw.lock);

            if (strcmp(snap.role, "user") == 0) {
                int bw = (inner_w * 82) / 100;
                int th = aiw_render_wrapped(snap.content, 0, 0, bw - 16, 8, 0, COLOR_TEXT, 0, 0, 0);
                total_h += th + 18;
            } else if (strcmp(snap.role, "action") == 0) {
                total_h += aiw_render_action_card(&snap, 0, 0, inner_w, 0, 0, 0) + 10;
            } else {
                int th = aiw_render_markdown(snap.content, 0, 0, inner_w, 0, 0, 0);
                if (th < 14 && is_str && i == mcnt - 1) th = 16;
                total_h += th + 12;
            }
        }
        if (is_str && tstatus[0]) total_h += 22;
        if (cfg.provider == AI_PROVIDER_BUILTIN && lst.state == AI_LLM_STATE_STARTING) total_h += 22;
        total_h += 12;

        if (CheckCollisionPointRec(GetMousePosition(), vrect)) {
            float mw = GetMouseWheelMove();
            if (fabsf(mw) > 0.01f) {
                g_aiw.scroll_y -= mw * 30.0f;
                g_aiw.autoscroll = 0;
            }
        }

        float max_sc = ((float)total_h > vrect.height) ? ((float)total_h - vrect.height) : 0.0f;
        if (g_aiw.autoscroll) g_aiw.scroll_y = max_sc;
        if (g_aiw.scroll_y < 0.0f) g_aiw.scroll_y = 0.0f;
        if (g_aiw.scroll_y > max_sc) {
            g_aiw.scroll_y = max_sc;
            g_aiw.autoscroll = 1;
        }

        int clip_top = by;
        int clip_bot = by + bh;
        BeginScissorModeScaled((int)vrect.x + 2, by + 1, (int)vrect.width - 10, bh - 2);
        int cur_y = (int)(by + 10 - g_aiw.scroll_y);

        /* Built-in Local AI first-run setup card (only if no BYOK key & model not installed) */
        if (show_setup_card) {
            Rectangle sc = { (float)(wx + pad_x), (float)cur_y, (float)inner_w, 114.0f };
            DrawRectangleRounded(sc, ui_roundness(sc, 5.0f), 6, COLOR_PANEL);
            DrawRectangleRoundedLinesEx(sc, ui_roundness(sc, 5.0f), 6, 1.0f, COLOR_BORDER);
            DrawTextBold("BUILT-IN LOCAL AI (ZERO RATE LIMIT)", wx + pad_x + 10, cur_y + 9, 8, 0.4f, COLOR_TEXT);
            char pinfo[128];
            snprintf(pinfo, sizeof(pinfo), "%s · ~%llu MB · 0 MB RAM when closed",
                     lst.profile_name, (unsigned long long)lst.model_est_mb);
            ui_clip_text(wx + pad_x + 10, cur_y + 24, 7, COLOR_TEXT_DIM, inner_w - 20, pinfo);

            if (lst.state == AI_LLM_STATE_DOWNLOADING) {
                float pct = (lst.dl_total > 0) ? ((float)lst.dl_bytes / (float)lst.dl_total) : 0.0f;
                if (pct > 1.0f) pct = 1.0f;
                Rectangle pb = { (float)(wx + pad_x + 10), (float)(cur_y + 46), (float)(inner_w - 20), 10.0f };
                DrawRectangleRounded(pb, 0.5f, 4, COLOR_TERMINAL_BG);
                if (pct > 0.01f) {
                    DrawRectangleRounded((Rectangle){ pb.x, pb.y, pb.width * pct, pb.height },
                                         0.5f, 4, COLOR_ACCENT2);
                }
                char dls[128];
                if (lst.dl_total > 0) {
                    snprintf(dls, sizeof(dls), "%.48s (%.0f / %.0f MB · %.0f%%)",
                             lst.status_msg[0] ? lst.status_msg : "Downloading",
                             (double)lst.dl_bytes / (1024.0 * 1024.0),
                             (double)lst.dl_total / (1024.0 * 1024.0),
                             pct * 100.0f);
                } else {
                    snprintf(dls, sizeof(dls), "%.96s",
                             lst.status_msg[0] ? lst.status_msg : "Downloading...");
                }
                ui_clip_text(wx + pad_x + 10, cur_y + 62, 7, COLOR_ACCENT2, inner_w - 20, dls);
                if (ui_action_btn((Rectangle){ (float)(wx + pad_x + 10), (float)(cur_y + 82), 84.0f, 22.0f },
                                  "CANCEL", COLOR_RED, 1, 7)) {
                    ai_llm_cancel_download();
                }
            } else {
                ui_clip_text(wx + pad_x + 10, cur_y + 42, 7,
                             lst.state == AI_LLM_STATE_ERROR ? COLOR_RED : COLOR_TEXT_SEC,
                             inner_w - 20,
                             lst.state == AI_LLM_STATE_ERROR
                                 ? lst.status_msg
                                 : "One-time setup or paste your own Cloud API Key in Settings.");
                int ready_on_disk = lst.engine_found && lst.model_present;
                if (ui_btn_primary((Rectangle){ (float)(wx + pad_x + 10), (float)(cur_y + 74), 146.0f, 24.0f },
                                   ready_on_disk ? "START LOCAL AI" : "ENABLE BUILT-IN AI", 1, 7)) {
                    if (ready_on_disk) ai_llm_ensure_started();
                    else ai_llm_start_download();
                }
                if (ui_action_btn((Rectangle){ (float)(wx + pad_x + 162), (float)(cur_y + 74), 116.0f, 24.0f },
                                  "ENTER API KEY", COLOR_ACCENT2, 1, 7)) {
                    gui_settings_open(2);
                }
            }
            cur_y += 124;
        } else if (mcnt == 0) {
            /* Clean empty-state welcome + 2 quick prompt chips */
            DrawTextC("Ask anything about your live network, alerts, CVEs,",
                      wx + pad_x, cur_y + 6, 8, COLOR_TEXT_SEC);
            DrawTextC("packets, or historical SQLite telemetry.",
                      wx + pad_x, cur_y + 21, 8, COLOR_TEXT_DIM);

            if (ui_action_btn((Rectangle){ (float)(wx + pad_x), (float)(cur_y + 44), (float)inner_w, 22.0f },
                              "Summarize top security risks on my LAN", COLOR_ACCENT2, 1, 7)) {
                aiw_send_prompt("Summarize the top security risks on my LAN using live and historical data.");
            }
            if (ui_action_btn((Rectangle){ (float)(wx + pad_x), (float)(cur_y + 70), (float)inner_w, 22.0f },
                              "List recent WARDEN alerts & recommend actions", COLOR_TEXT_SEC, 1, 7)) {
                aiw_send_prompt("List the most important recent WARDEN alerts and propose concrete actions.");
            }
            cur_y += 100;
        }

        /* Render conversation messages */
        for (int i = 0; i < mcnt; i++) {
            platform_mutex_lock(&g_aiw.lock);
            AiUiMsg snap = g_aiw.msgs[i];
            platform_mutex_unlock(&g_aiw.lock);

            if (strcmp(snap.role, "user") == 0) {
                int bw = (inner_w * 82) / 100;
                int th = aiw_render_wrapped(snap.content, 0, 0, bw - 16, 8, 0, COLOR_TEXT, 0, 0, 0);
                int bh_msg = th + 12;
                int bx = wx + pad_x + (inner_w - bw);
                if (cur_y + bh_msg >= clip_top && cur_y <= clip_bot) {
                    Rectangle br = { (float)bx, (float)cur_y, (float)bw, (float)bh_msg };
                    DrawRectangleRounded(br, ui_roundness(br, 6.0f), 6, COLOR_SURFACE2);
                    DrawRectangleRoundedLinesEx(br, ui_roundness(br, 6.0f), 6, 1.0f, ui_alpha(COLOR_BORDER, 90));
                    aiw_render_wrapped(snap.content, bx + 8, cur_y + 6, bw - 16, 8, 0,
                                       COLOR_TEXT, 1, clip_top, clip_bot);
                }
                cur_y += bh_msg + 8;
            } else if (strcmp(snap.role, "action") == 0) {
                int ch_card = aiw_render_action_card(&snap, wx + pad_x, cur_y, inner_w,
                                                     1, clip_top, clip_bot);
                /* Sync action_state change back under lock */
                platform_mutex_lock(&g_aiw.lock);
                if (i < g_aiw.msg_count && g_aiw.msgs[i].db_id == snap.db_id) {
                    g_aiw.msgs[i].action_state = snap.action_state;
                }
                platform_mutex_unlock(&g_aiw.lock);
                cur_y += ch_card + 10;
            } else {
                int th = aiw_render_markdown(snap.content, wx + pad_x, cur_y, inner_w,
                                             1, clip_top, clip_bot);
                cur_y += th + 10;
            }
        }

        if (cfg.provider == AI_PROVIDER_BUILTIN && lst.state == AI_LLM_STATE_STARTING) {
            draw_led((float)(wx + pad_x + 5), (float)(cur_y + 6), 2.5f, COLOR_ACCENT2, 1);
            ui_clip_text(wx + pad_x + 14, cur_y + 1, 7, COLOR_ACCENT2, inner_w - 16,
                         lst.status_msg[0] ? lst.status_msg : "Loading local AI into memory...");
            cur_y += 20;
        } else if (is_str && tstatus[0]) {
            draw_led((float)(wx + pad_x + 5), (float)(cur_y + 6), 2.5f, COLOR_ACCENT2, 1);
            ui_clip_text(wx + pad_x + 14, cur_y + 1, 7, COLOR_TEXT_DIM, inner_w - 16, tstatus);
            cur_y += 20;
        }
        EndScissorMode();

        if (max_sc > 0.0f) {
            draw_custom_scrollbar(vrect.x + vrect.width - 6.0f, vrect.y + 4.0f,
                                  4.0f, vrect.height - 8.0f, (float)total_h, &g_aiw.scroll_y);
        }
    }

    /* ---- 4. Bottom Input Bar (44 px) ---- */
    int iy = wy + wh - 44;
    DrawRectangle(wx + 1, iy, ww - 2, 1, ui_alpha(COLOR_BORDER, 110));
    int btn_w = 56;
    Rectangle ibox = { (float)(wx + 10), (float)(iy + 10), (float)(ww - 20 - btn_w - 6), 24.0f };
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_aiw.input_edit = CheckCollisionPointRec(GetMousePosition(), ibox) ? 1 : 0;
    }
    int tb_enter = ui_textbox(ibox, g_aiw.input, (int)sizeof(g_aiw.input), g_aiw.input_edit != 0);
    ui_placeholder(ibox, g_aiw.input, g_aiw.input_edit != 0,
                   "Ask about hosts, alerts, CVEs or filters...", 0);

    Rectangle sbtn = { ibox.x + ibox.width + 6.0f, (float)(iy + 10), (float)btn_w, 24.0f };
    if (g_aiw.streaming) {
        if (ui_action_btn(sbtn, "Stop", COLOR_RED, 1, 7)) {
            ai_analyst_cancel(g_aiw.active_req_id);
        }
    } else {
        int send_click = ui_btn_primary(sbtn, "Send", g_aiw.input[0] != '\0', 7);
        int enter_hit  = (tb_enter || (g_aiw.input_edit && (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_KP_ENTER)))) &&
                         g_aiw.input[0] != '\0';
        if (send_click || enter_hit) {
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "%s", g_aiw.input);
            g_aiw.input[0] = '\0';
            g_aiw.hist_open = 0;
            aiw_send_prompt(tmp);
        }
    }
}
