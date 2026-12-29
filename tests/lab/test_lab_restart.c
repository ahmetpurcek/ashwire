/*
 * What does the shipped `ashwire` binary remember after a restart?
 * Configures it through the HTTPS API like the web UI, stops it, starts it with
 * the same --config-dir/--data-dir and compares. Runs in the private network
 * namespace created by lab_isolate(), so the binary sees no interface but `lo`.
 */
#include "lab.h"
#include "lab_client.h"
#include "platform.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ASHWIRE_BIN
#error "ASHWIRE_BIN must point to the ashwire executable"
#endif
#define AGENT_PORT 19462

static LabApi g_api = {.port = 18462};
static pid_t  g_pid;

static int start(void) {
    char cfg[320], data[320], log[320], port[16];
    lab_path(cfg, sizeof(cfg), "config");
    lab_path(data, sizeof(data), "data");
    lab_path(log, sizeof(log), "engine.log");
    snprintf(port, sizeof(port), "%d", g_api.port);
    fflush(stdout);
    g_pid = fork();
    if (g_pid == 0) {
        int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600);
        dup2(fd, 1); dup2(fd, 2);
        execl(ASHWIRE_BIN, "ashwire", "--config-dir", cfg, "--data-dir", data,
              "--bind", "127.0.0.1", "--port", port, (char *)NULL);
        _exit(127);
    }
    LAB_WAIT(lab_api(&g_api, "GET", "/api/setup/status", NULL) == 200, 30000);
    return LAB_CHECK(g_api.status == 200, "engine (pid %d) answers on loopback", (int)g_pid) &&
           LAB_CHECK(lab_api_signin(&g_api) == 0, "admin signed in");
}

static int stop(int sig) {
    int st = 0, waited = 0;
    kill(g_pid, sig);
    while (waitpid(g_pid, &st, WNOHANG) == 0 && waited < 20000) { platform_sleep_ms(20); waited += 20; }
    if (waited >= 20000) { kill(g_pid, SIGKILL); waitpid(g_pid, &st, 0); }
    g_pid = 0;
    return sig == SIGKILL || (WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static int has(const char *path, const char *needle) {
    return lab_api(&g_api, "GET", path, NULL) == 200 && strstr(g_api.body, needle) != NULL;
}
static int post(const char *method, const char *path, const char *json) {
    int rc = lab_api(&g_api, method, path, json);
    if (rc != 200) lab_note("%s %s -> %d %.120s", method, path, rc, g_api.body);
    return rc == 200;
}
static int count(const char *path, const char *needle) {
    int n = 0;
    if (lab_api(&g_api, "GET", path, NULL) != 200) return -1;
    for (const char *p = g_api.body; (p = strstr(p, needle)); p += strlen(needle)) n++;
    return n;
}

int main(void) {
    lab_isolate("lab_restart");

    lab_section("configure a fresh installation");
    if (!start()) return lab_finish();
    LAB_CHECK(post("POST", "/api/scope/watchlist", "{\"ip\":\"192.168.50.41\"}") &&
              post("POST", "/api/scope/watchlist", "{\"ip\":\"192.168.50.61\"}") &&
              count("/api/scope/watchlist", "192.168.50.") == 2, "two devices on the watchlist");
    LAB_CHECK(post("POST", "/api/arbiter/rules", "{\"ip\":\"*\",\"domain\":\"malware.example\",\"mode\":3}") &&
              has("/api/arbiter/rules", "malware.example"), "blocking rule active");
    char body[128];
    snprintf(body, sizeof(body), "{\"start\":true,\"port\":%d,\"token\":\"lab-only-shared-token\"}", AGENT_PORT);
    LAB_CHECK(post("POST", "/api/sensors/agent-server", body) &&
              has("/api/sensors/agent-server", "\"running\":true"), "agent listener running");
    LAB_CHECK(post("POST", "/api/sensors/flows", "{\"start\":true,\"netflow_port\":19463,\"sflow_port\":19464}"),
              "flow collector running");
    LAB_CHECK(post("POST", "/api/sensors/probes", "{\"name\":\"branch\",\"endpoint\":\"127.0.0.1:19465\",\"token\":\"t\"}"),
              "remote probe added");
    LAB_CHECK(post("POST", "/api/siphon/start", "{\"iface\":\"lo\",\"passive\":true}") &&
              !has("/api/system/status", "\"capture_mode\":0"), "monitoring running");
    LAB_CHECK(post("PUT", "/api/aegis/mode", "{\"mode\":2}") && has("/api/aegis/mode", "\"mode\":2"),
              "AEGIS set to approval mode");
    LAB_CHECK(post("PUT", "/api/settings", "{\"retention_days\":45}"), "retention set to 45 days");

    const LabAgentId id = {"laptop-ayse", "macos", "192.168.50.41", "A4:83:E7:10:00:41"};
    LabAgent *ag = lab_agent_connect(AGENT_PORT, "lab-only-shared-token", &id);
    if (LAB_CHECK(ag != NULL, "agent connected"))
        lab_agent_send(ag, "{\"type\":\"exec\",\"pid\":77,\"ppid\":70,\"proc\":\"bash\",\"pproc\":\"nginx\",\"user\":\"www\","
                           "\"exe\":\"/bin/bash\",\"cmdline\":\"bash -i\"}");
    LAB_WAIT(has("/api/warden/alerts", "Suspicious Process Tree"), 5000);
    const char *q = strstr(g_api.body, "\"seq\":");
    unsigned long long seq = q ? strtoull(q + 6, NULL, 10) : 0;
    LAB_CHECK(seq > 0, "agent event became alert %llu", seq);
    snprintf(body, sizeof(body), "/api/warden/alerts/%llu?by=seq", seq);
    LAB_CHECK(post("PATCH", body, "{\"status\":2,\"note\":\"looked at it\"}"), "alert triaged with a note");
    lab_agent_close(ag);

    platform_sleep_ms(5000);   /* the capture state is noted every 2 s */
    lab_section("clean restart (SIGTERM)");
    LAB_CHECK(stop(SIGTERM), "engine shut down cleanly with exit code 0");
    if (!start()) return lab_finish();
    LAB_CHECK(has("/api/settings", "\"retention_days\":45"), "settings survived");
    LAB_CHECK(has("/api/aegis/mode", "\"mode\":2"), "AEGIS mode survived");
    LAB_CHECK(has("/api/warden/alerts", "looked at it"), "alert and analyst note survived");
    LAB_CHECK(count("/api/scope/watchlist", "192.168.50.") == 2,
                     "watchlist: 2 devices before, %d after", count("/api/scope/watchlist", "192.168.50."));
    LAB_CHECK(has("/api/sensors/agent-server", "\"running\":true"),
                     "agent listener is on after the restart");
    ag = lab_agent_connect(AGENT_PORT, "lab-only-shared-token", &id);
    LAB_CHECK(ag != NULL, "a deployed agent connects again with its old token");
    lab_agent_close(ag);
    LAB_CHECK(has("/api/arbiter/rules", "malware.example"),
                     "blocking rule is back after the restart (default settings)");
    LAB_CHECK(has("/api/sensors/flows", "\"running\":true"), "flow collector is on again");
    LAB_CHECK(has("/api/sensors/probes", "\"name\":\"branch\""), "the remote probe is known again");
    LAB_WAIT(!has("/api/system/status", "\"capture_mode\":0"), 15000);
    LAB_CHECK(strstr(g_api.body, "\"capture_mode\":0") == NULL, "monitoring is on again");
    LAB_CHECK(has("/api/system/status", "\"clean_stop\":true"), "status tells how the engine stopped");
    const char *rep = strstr(g_api.body, "\"restore\"");
    lab_note("report for the user: %.700s", rep ? rep : "-");

    lab_section("70 more rules, some things switched off, then a crash (SIGKILL)");
    int ok = 1;
    for (int i = 0; i < 70; i++) {
        snprintf(body, sizeof(body), "{\"ip\":\"*\",\"domain\":\"block%02d.example\",\"mode\":3}", i);
        ok &= post("POST", "/api/arbiter/rules", body);
    }
    /* After the rules: adding one switches monitoring on. */
    LAB_CHECK(post("POST", "/api/siphon/stop", "{}") && post("POST", "/api/sensors/flows", "{\"start\":false}") &&
              post("DELETE", "/api/scope/watchlist/192.168.50.61", ""), "capture and flow collector stopped, one device unwatched");
    platform_sleep_ms(4500);
    int before = count("/api/arbiter/rules", "\"domain\":\"");
    LAB_CHECK(ok && before == 71, "%d rules active", before);
    stop(SIGKILL);
    if (!start()) return lab_finish();
    int after = count("/api/arbiter/rules", "\"domain\":\"");
    LAB_CHECK(after == before, "%d of %d rules are back", after, before);
    LAB_CHECK(has("/api/system/status", "\"clean_stop\":false"), "status says that the engine did not stop normally");
    platform_sleep_ms(6000);
    LAB_CHECK(has("/api/system/status", "\"capture_mode\":0"), "monitoring that was stopped stays off");
    LAB_CHECK(has("/api/sensors/flows", "\"running\":false"), "so does the flow collector");
    LAB_CHECK(count("/api/scope/watchlist", "192.168.50.61") == 0, "and the unwatched device");
    LAB_CHECK(has("/api/warden/alerts", "looked at it"), "alerts survive a crash");
    LAB_CHECK(stop(SIGTERM), "engine shut down cleanly");
    return lab_finish();
}
