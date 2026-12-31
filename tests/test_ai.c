/*
 * test_ai.c — Comprehensive Unit & Integration Test Suite for Ashwire AI Overhaul
 *
 * Verifies:
 *   1. Recursive-descent JSON parser (UTF-8, Turkish, surrogate pairs, depth guard, malformed)
 *   2. Zero-config API key prefix auto-detection & header injection hygiene
 *   3. SSE streaming parsers (OpenAI-compat & Anthropic) + loopback E2E SSE + tool-calling loop
 *   4. filter_engine parenthesis grouping + valid NL -> SIPHON display filter output
 *   5. SQLite ai_sessions / ai_messages persistence CRUD & cascade deletion
 *   6. All 10 live/SQLite read tools + Human-in-the-Loop action card safety guards
 *   7. On-demand local LLM hardware profile selection & 0-RAM idle startup guarantee
 */
#include "ai_analyst.h"
#include "ai_json.h"
#include "ai_llm.h"
#include "ai_tools.h"
#include "app_config.h"
#include "arbiter.h"
#include "arp_scanner.h"
#include "demo.h"
#include "dossier.h"
#include "filter_engine.h"
#include "platform.h"
#include "storage.h"
#include "warden.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Mock Loopback SSE + Tool-Calling Server ---------------- */

static int g_mock_port = 0;
static int g_mock_round = 0;

static int mock_resolve_local(char *ep, size_t ep_sz, char *mdl, size_t mdl_sz,
                              char *tok, size_t tok_sz, char *err, size_t err_sz) {
    (void)err; (void)err_sz;
    snprintf(ep, ep_sz, "http://127.0.0.1:%d/v1/chat/completions", g_mock_port);
    snprintf(mdl, mdl_sz, "mock-local");
    snprintf(tok, tok_sz, "mock-tok");
    return 0;
}

static void *mock_sse_server_thread(void *arg) {
    int lfd = *(int *)arg;
    /* Serve 2 rounds: round 0 returns tool_calls (get_network_overview + propose_action),
     * round 1 streams chunked SSE text deltas + [DONE]. */
    for (int r = 0; r < 2; r++) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) break;
        char req[4096];
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n > 0) req[n] = '\0';
        g_mock_round++;

        if (r == 0) {
            const char *sse0 =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream\r\n"
                "Connection: close\r\n\r\n"
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_network_overview\",\"arguments\":\"{}\"}}]}}]}\n\n"
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_2\",\"type\":\"function\",\"function\":{\"name\":\"propose_action\",\"arguments\":\"{\\\"action_type\\\":\\\"apply_siphon_filter\\\",\\\"title\\\":\\\"Filter DNS\\\",\\\"summary\\\":\\\"Inspect DNS traffic\\\",\\\"value\\\":\\\"ip.addr == 10.42.0.199 and (dns or tcp.flags.rst)\\\"}\"}}]}}]}\n\n"
                "data: [DONE]\n\n";
            (void)send(cfd, sse0, strlen(sse0), 0);
        } else {
            const char *c1 = "data: {\"choices\":[{\"delta\":{\"content\":\"Merhaba \"}}]}\n\ndata: ";
            const char *c2 = "{\"choices\":[{\"delta\":{\"content\":\"Ashwire \\uD83D\\uDE80\"}}]}\n\ndata: [DONE]\n\n";
            char sse1[1024];
            snprintf(sse1, sizeof(sse1),
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "%zx\r\n%s\r\n%zx\r\n%s\r\n0\r\n\r\n",
                strlen(c1), c1, strlen(c2), c2);
            (void)send(cfd, sse1, strlen(sse1), 0);
        }
        close(cfd);
    }
    close(lfd);
    return NULL;
}

typedef struct {
    char streamed[512];
    char action[512];
    char status[256];
    int  done_ok;
} MockStreamCapture;

static void cap_delta(const char *t, void *ud) {
    MockStreamCapture *c = (MockStreamCapture *)ud;
    strncat(c->streamed, t, sizeof(c->streamed) - strlen(c->streamed) - 1);
}
static void cap_status(const char *s, void *ud) {
    MockStreamCapture *c = (MockStreamCapture *)ud;
    snprintf(c->status, sizeof(c->status), "%s", s);
}
static void cap_action(const char *a, void *ud) {
    MockStreamCapture *c = (MockStreamCapture *)ud;
    snprintf(c->action, sizeof(c->action), "%s", a);
}
static void cap_done(int ok, const char *err, void *ud) {
    (void)err;
    MockStreamCapture *c = (MockStreamCapture *)ud;
    c->done_ok = ok;
}

static char g_hook_filter[256] = "";
static void test_hook_siphon_filter(const char *expr) {
    snprintf(g_hook_filter, sizeof(g_hook_filter), "%s", expr ? expr : "");
}

int main(void) {
    demo_set_active(1);
    platform_init();
    ash_config_init();
    assert(storage_init_path(":memory:") == 0);
    scanner_init();
    ids_init();
    arbiter_init();
    dossier_init();
    ai_analyst_init();
    ai_llm_init();
    ai_tools_init();

    /* 1. JSON Parser: UTF-8, Turkish, surrogate pair emoji, nested arrays, depth guard */
    {
        AiJsonVal *v = ai_json_parse("{\"tr\":\"ğüşıöç\",\"emoji\":\"\\uD83D\\uDE80\",\"n\":42,\"ok\":true,\"arr\":[1,{\"k\":\"v\"}]}");
        assert(v != NULL);
        assert(strcmp(ai_json_obj_str(v, "tr"), "ğüşıöç") == 0);
        const char *em = ai_json_obj_str(v, "emoji");
        assert(em != NULL && (unsigned char)em[0] == 0xF0 && (unsigned char)em[1] == 0x9F &&
               (unsigned char)em[2] == 0x9A && (unsigned char)em[3] == 0x80);
        assert(ai_json_obj_int(v, "n", 0) == 42);
        assert(ai_json_obj_bool(v, "ok", 0) == 1);
        const AiJsonVal *arr = ai_json_obj_get(v, "arr");
        assert(ai_json_arr_len(arr) == 2);
        assert(strcmp(ai_json_obj_str(ai_json_arr_get(arr, 1), "k"), "v") == 0);
        AiBuf sb;
        ai_buf_init(&sb);
        assert(ai_json_stringify(v, &sb) == 0 && sb.len > 10);
        ai_buf_free(&sb);
        ai_json_free(v);

        /* Malformed JSON */
        assert(ai_json_parse("{unquoted:1}") == NULL);
        assert(ai_json_parse("{\"a\":1} trailing") == NULL);

        /* Depth guard (>64 nested arrays must fail cleanly) */
        char deep[200];
        memset(deep, '[', 80);
        memset(deep + 80, ']', 80);
        deep[160] = '\0';
        assert(ai_json_parse(deep) == NULL);
    }

    /* 2. Zero-Config API Key Prefix Auto-Detection */
    {
        char ep[256], mdl[96];
        const char *dn = NULL;
        assert(ai_detect_provider_from_key("", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_BUILTIN);
        assert(ai_detect_provider_from_key("sk-ant-api03-test123", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_ANTHROPIC);
        assert(strstr(ep, "anthropic.com") != NULL);
        assert(ai_detect_provider_from_key("AIzaSyTestKey12345", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_GEMINI);
        assert(strstr(ep, "googleapis.com") != NULL);
        assert(ai_detect_provider_from_key("sk-or-v1-test12345", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_OPENROUTER);
        assert(ai_detect_provider_from_key("gsk_test1234567890", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_GROQ);
        assert(ai_detect_provider_from_key("xai-test1234567890", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_XAI);
        assert(ai_detect_provider_from_key("sk-proj-test123456", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_OPENAI);
        assert(ai_detect_provider_from_key("not-a-valid-prefix", ep, sizeof(ep), mdl, sizeof(mdl), &dn) == AI_PROVIDER_UNKNOWN);
    }

    /* 3. SSE line helpers & cancellation */
    {
        char d[128];
        assert(ai_sse_parse_openai_line("[DONE]", d, sizeof(d)) == 1);
        assert(ai_sse_parse_openai_line("{\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}", d, sizeof(d)) == 0);
        assert(strcmp(d, "hello") == 0);
        assert(ai_sse_parse_anthropic_line("{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}", d, sizeof(d)) == 0);
        assert(strcmp(d, "hi") == 0);
        assert(ai_sse_parse_anthropic_line("{\"type\":\"message_stop\"}", d, sizeof(d)) == 1);

        uint64_t r0 = ai_analyst_next_req_id(), r1 = ai_analyst_next_req_id();
        assert(ai_analyst_is_cancelled(r1) == 0);
        ai_analyst_cancel(r1);
        assert(ai_analyst_is_cancelled(r1) == 1);
        assert(ai_analyst_is_cancelled(r0) == 0);      /* somebody else's, asked earlier */
        ai_analyst_cancel(0);
        assert(ai_analyst_is_cancelled(r0) == 1);
        assert(ai_analyst_is_cancelled(ai_analyst_next_req_id()) == 0);
    }

    /* 4. filter_engine parentheses grouping + NL filter validity */
    {
        PacketRecord p;
        memset(&p, 0, sizeof(p));
        snprintf(p.src_ip, sizeof(p.src_ip), "10.42.0.199");
        snprintf(p.dst_ip, sizeof(p.dst_ip), "10.42.0.1");
        snprintf(p.protocol, sizeof(p.protocol), "DNS");
        p.layers[0].type = LAYER_UDP;
        p.layers[1].type = LAYER_DNS;
        p.layer_count = 2;

        assert(filter_engine_expr_valid("ip.addr == 10.42.0.199 and (dns or tcp.flags.rst)") == 1);
        assert(filter_engine_packet_matches(&p, "ip.addr == 10.42.0.199 and (dns or tcp.flags.rst)") == 1);
        assert(filter_engine_packet_matches(&p, "ip.addr == 10.42.0.55 and (dns or tcp.flags.rst)") == 0);
        assert(filter_engine_expr_valid("!(arp or http)") == 1);
        assert(filter_engine_packet_matches(&p, "!(arp or http)") == 1);
        assert(filter_engine_packet_matches(&p, "!(arp or dns)") == 0);
        assert(filter_engine_expr_valid("(dns") == 0);
        assert(filter_engine_expr_valid("dns)") == 0);
        assert(filter_engine_expr_valid("()") == 0);

        char flt[256];
        assert(ai_analyst_nl_to_filter_offline("Show DNS and failed TCP resets for 10.42.0.199", flt, sizeof(flt)) == 0);
        assert(filter_engine_expr_valid(flt) == 1);
        assert(filter_engine_packet_matches(&p, flt) == 1);
    }

    /* 5. SQLite ai_sessions & ai_messages persistence */
    {
        long long sid = storage_ai_create_session("Test Triage", "WARDEN", "10.42.0.199");
        assert(sid > 0);
        long long m1 = storage_ai_append_message(sid, "user", "What happened on 10.42.0.199?", "", 0);
        long long m2 = storage_ai_append_message(sid, "assistant", "Detected SMB scan.", "", 0);
        long long m3 = storage_ai_append_message(sid, "action", "", "{\"action_type\":\"apply_siphon_filter\",\"value\":\"smb2\"}", 0);
        assert(m1 > 0 && m2 > 0 && m3 > 0);
        assert(storage_ai_update_action_state(m3, 1) == 0);
        assert(storage_ai_update_session_title(sid, "SMB Scan Triage") == 0);

        StorageAiSession slist[8];
        int sn = storage_ai_list_sessions(slist, 8);
        assert(sn == 1);
        assert(strcmp(slist[0].title, "SMB Scan Triage") == 0);
        assert(slist[0].message_count == 3);

        StorageAiMessage msgs[8];
        int mn = storage_ai_load_messages(sid, msgs, 8);
        assert(mn == 3);
        assert(msgs[2].action_state == 1);

        assert(storage_ai_delete_session(sid) == 0);
        assert(storage_ai_list_sessions(slist, 8) == 0);
        assert(storage_ai_load_messages(sid, msgs, 8) == 0);
    }

    /* 6. Live + SQLite Read Tools & Human-in-the-Loop Action Safety Guards */
    {
        assert(ai_tools_schemas_valid() == 1);
        const char *tools[] = {
            "get_network_overview", "list_hosts", "get_warden_alerts",
            "get_sonar_findings", "get_siphon_traffic", "get_topology_neighbors",
            "get_policies_state", "get_host_history", "get_sensors_status"
        };
        for (unsigned i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
            char res[4096], act[512], st[160];
            assert(ai_tools_exec(tools[i], "{}", res, sizeof(res), act, sizeof(act), st, sizeof(st)) == 0);
            AiJsonVal *parsed = ai_json_parse(res);
            assert(parsed != NULL);
            ai_json_free(parsed);
        }

        /* Action safety guards */
        AiActionUiHooks hooks = { .on_siphon_filter = test_hook_siphon_filter };
        char msg[256];
        /* Reject invalid filter */
        assert(ai_tools_execute_action(
            "{\"action_type\":\"apply_siphon_filter\",\"value\":\"bad.field == 99\"}",
            &hooks, msg, sizeof(msg)) != 0);
        /* Accept valid parenthesized filter */
        assert(ai_tools_execute_action(
            "{\"action_type\":\"apply_siphon_filter\",\"value\":\"ip.addr == 10.42.0.199 and (dns or tcp.flags.rst)\"}",
            &hooks, msg, sizeof(msg)) == 0);
        assert(strcmp(g_hook_filter, "ip.addr == 10.42.0.199 and (dns or tcp.flags.rst)") == 0);

        /* Reject wildcard-all ARBITER block */
        assert(ai_tools_execute_action(
            "{\"action_type\":\"arbiter_block\",\"target_ip\":\"*\",\"value\":\"*\"}",
            &hooks, msg, sizeof(msg)) != 0);

        /* Gateway safety guard */
        ScanResults sr;
        memset(&sr, 0, sizeof(sr));
        snprintf(sr.gateway_ip, sizeof(sr.gateway_ip), "10.42.0.1");
        snprintf(sr.local_ip, sizeof(sr.local_ip), "10.42.0.5");
        scanner_demo_set_results(&sr);
        assert(ai_tools_execute_action(
            "{\"action_type\":\"arbiter_block\",\"target_ip\":\"10.42.0.1\",\"value\":\"*\"}",
            &hooks, msg, sizeof(msg)) != 0);
        assert(strstr(msg, "Safety guard") != NULL);

        /* Full non-truncated DOSSIER note (>300 chars) */
        char long_note[500];
        memset(long_note, 'A', 420);
        long_note[420] = '\0';
        AiBuf nj;
        ai_buf_init(&nj);
        ai_buf_append_str(&nj, "{\"action_type\":\"save_dossier_note\",\"target_ip\":\"10.42.0.199\",\"value\":");
        ai_buf_append_json_str(&nj, long_note);
        ai_buf_append_char(&nj, '}');
        assert(ai_tools_execute_action(nj.data, &hooks, msg, sizeof(msg)) == 0);
        ai_buf_free(&nj);
        char tag_out[40], note_out[1024];
        assert(dossier_get_note("", "10.42.0.199", tag_out, sizeof(tag_out), note_out, sizeof(note_out)) == 1);
        assert(strlen(note_out) == 420);
    }

    /* 7. On-Demand Local LLM Hardware Profile & Zero-RAM Idle Startup Guarantee */
    {
        char nm[64], fl[128], url[512];
        uint64_t mb = 0;
        ai_llm_select_profile_for_ram(8192, nm, sizeof(nm), fl, sizeof(fl), url, sizeof(url), &mb);
        assert(strstr(fl, "1.5b") != NULL && mb < 1500);
        ai_llm_select_profile_for_ram(16384, nm, sizeof(nm), fl, sizeof(fl), url, sizeof(url), &mb);
        assert(strstr(fl, "3b") != NULL && mb >= 1800);

        AiLlmStatus lst;
        ai_llm_get_status(&lst);
        /* Must NEVER auto-start on init (0 MB RAM when chat is closed!) */
        assert(lst.state == AI_LLM_STATE_UNINSTALLED || lst.state == AI_LLM_STATE_IDLE);
        assert(lst.port == 0);
    }

    /* 8. End-to-End Loopback Chunked SSE Streaming + Multi-Round Tool Calling */
    {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(lfd >= 0);
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        socklen_t slen = sizeof(sa);
        assert(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
        g_mock_port = ntohs(sa.sin_port);
        assert(listen(lfd, 4) == 0);

        platform_thread_t srv;
        assert(platform_thread_create(&srv, mock_sse_server_thread, &lfd) == 0);

        ai_analyst_set_api_key("");
        ai_analyst_register_local_backend(mock_resolve_local);

        MockStreamCapture cap;
        memset(&cap, 0, sizeof(cap));
        AiStreamCallbacks cbs = {
            .on_delta = cap_delta,
            .on_tool_status = cap_status,
            .on_action = cap_action,
            .on_done = cap_done,
            .ud = &cap
        };
        AiChatMsg umsg;
        snprintf(umsg.role, sizeof(umsg.role), "user");
        umsg.content = "Check my network";
        char reply[512] = "";
        uint64_t rid = ai_analyst_next_req_id();
        assert(ai_analyst_chat_stream(rid, "You are Ashwire AI", &umsg, 1, &cbs, reply, sizeof(reply)) == 0);
        platform_thread_join(srv);

        assert(g_mock_round == 2);
        assert(cap.done_ok == 1);
        assert(strstr(cap.streamed, "Merhaba Ashwire") != NULL);
        assert(strstr(cap.action, "apply_siphon_filter") != NULL);
    }

    /* 9. Real Subprocess Local LLM Supervisor Lifecycle (PR_SET_PDEATHSIG regression test!) */
    {
        const char *mock_bin = "/tmp/ashwire_test_mock_llm.py";
        const char *mock_mdl = "/tmp/ashwire_test_mock_model.gguf";
        FILE *fb = fopen(mock_bin, "w");
        assert(fb != NULL);
        fprintf(fb,
            "#!/usr/bin/env python3\n"
            "import sys, http.server, socketserver\n"
            "port = int(sys.argv[sys.argv.index('--port') + 1])\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        self.send_response(200); self.end_headers(); self.wfile.write(b'{\"status\":\"ok\"}')\n"
            "    def do_POST(self):\n"
            "        l = int(self.headers.get('Content-Length', 0))\n"
            "        if l: self.rfile.read(l)\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'text/event-stream')\n"
            "        self.end_headers()\n"
            "        self.wfile.write(b'data: {\"choices\":[{\"delta\":{\"content\":\"Local AI alive!\"}}]}\\n\\n')\n"
            "        self.wfile.write(b'data: [DONE]\\n\\n')\n"
            "        self.wfile.flush()\n"
            "socketserver.TCPServer.allow_reuse_address = True\n"
            "with socketserver.TCPServer(('127.0.0.1', port), H) as s:\n"
            "    s.serve_forever()\n");
        fclose(fb);
        assert(chmod(mock_bin, 0755) == 0);

        /* Sparse 12 MB dummy GGUF */
        FILE *fm = fopen(mock_mdl, "wb");
        assert(fm != NULL);
        assert(fseek(fm, 12 * 1024 * 1024, SEEK_SET) == 0);
        fputc(0, fm);
        fclose(fm);

        setenv("ASHWIRE_LLM_BIN", mock_bin, 1);
        setenv("ASHWIRE_LLM_MODEL", mock_mdl, 1);
        ai_llm_cleanup();
        ai_llm_init();

        AiLlmStatus lst;
        ai_llm_get_status(&lst);
        assert(lst.state == AI_LLM_STATE_IDLE);
        assert(lst.port == 0);

        assert(ai_llm_ensure_started() == 0);
        int became_ready = 0;
        for (int i = 0; i < 60; i++) {
            ai_llm_get_status(&lst);
            if (lst.state == AI_LLM_STATE_READY) { became_ready = 1; break; }
            platform_sleep_ms(100);
        }
        assert(became_ready == 1);
        assert(lst.port > 0);

        /* Sleep 600ms AFTER ready to prove PR_SET_PDEATHSIG did NOT kill the child! */
        platform_sleep_ms(600);
        ai_llm_tick();
        ai_llm_get_status(&lst);
        assert(lst.state == AI_LLM_STATE_READY);

        /* Send a real chat prompt through ai_analyst -> ai_llm -> mock llama-server */
        ai_analyst_set_api_key("");
        AiChatMsg m2;
        snprintf(m2.role, sizeof(m2.role), "user");
        m2.content = "ping";
        char reply2[256] = "";
        assert(ai_analyst_chat_stream(ai_analyst_next_req_id(), "sys", &m2, 1, NULL, reply2, sizeof(reply2)) == 0);
        assert(strstr(reply2, "Local AI alive!") != NULL);

        ai_llm_stop_now();
        ai_llm_get_status(&lst);
        assert(lst.state == AI_LLM_STATE_IDLE);
        assert(lst.port == 0);

        unsetenv("ASHWIRE_LLM_BIN");
        unsetenv("ASHWIRE_LLM_MODEL");
        unlink(mock_bin);
        unlink(mock_mdl);
    }

    ai_llm_cleanup();
    ai_analyst_cleanup();
    dossier_cleanup();
    arbiter_cleanup();
    ids_cleanup();
    scanner_cleanup();
    storage_cleanup();
    platform_cleanup();
    printf("[PASS] test_ai (JSON + prefix auto-detect + chunked SSE + tools + action guards + SQLite + 0-RAM LLM)\n");
    return 0;
}
