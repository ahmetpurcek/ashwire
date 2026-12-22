/*
 * gui_atlas.c — ATLAS Canli 3D Ag Topolojisi, Istihbarat & Trafik Haritasi
 *
 * Ozellikler:
 *  - Ozel GLSL 330 metalik/rim/fog isiklandirma shader'i
 *  - Cok parcali prosedurel 3D cihaz modelleri (Router/Gateway, Ashwire Komuta,
 *    PC/Workstation, Sunucu Rack, Mobil, IoT Hub, WAN Jeodezik Kure, Dis Uydu)
 *  - Canli 3D Bezier trafik yaylari + akan paket nabizlari + MITM rota gorsellestirme
 *  - Akilli 3D etiketler (DNS/SNI/rDNS/organizasyon + servis/durum rozetleri)
 *  - Canli 3D Hover HUD karti (tiklamadan anlik kimlik, trafik, risk ve durum)
 *  - Sagda arama + kategori filtreli Ag Ozeti ve 3 ozel kaydirilabilir Denetci:
 *      1. Dis Hedef Denetcisi (Domain/Org/PTR/Port, istege bagli GeoIP/ASN, LAN esleri, Arbiter)
 *      2. WAN Denetcisi (Dis hedefler + en aktif LAN cikislari)
 *      3. LAN Dugum Denetcisi (Kimlik, Trafik, AEGIS, WARDEN, SONAR, ARBITER, Bagli Esler)
 */
#include "gui_internal.h"
#include "raymath.h"
#include "rlgl.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static volatile int g_at_dbip_busy = 0;
static volatile int g_at_dbip_done = 0;
static char         g_at_dbip_msg[140] = "";

static void *at_dbip_download_worker(void *arg) {
    (void)arg;
    atlas_download_dbip_lite(g_at_dbip_msg, sizeof(g_at_dbip_msg));
    g_at_dbip_done = 1;
    g_at_dbip_busy = 0;
    return NULL;
}

/* ===== Ozel GLSL 330 Taktik Metalik + Fresnel Rim + Fog Shader ===== */
static const char *ATLAS_VS_330 =
    "#version 330\n"
    "in vec3 vertexPosition;\n"
    "in vec2 vertexTexCoord;\n"
    "in vec3 vertexNormal;\n"
    "in vec4 vertexColor;\n"
    "uniform mat4 mvp;\n"
    "uniform mat4 matModel;\n"
    "uniform mat4 matNormal;\n"
    "out vec3 fragPos;\n"
    "out vec3 fragNormal;\n"
    "out vec4 fragColor;\n"
    "void main() {\n"
    "    vec4 wp = matModel * vec4(vertexPosition, 1.0);\n"
    "    fragPos = wp.xyz;\n"
    "    fragNormal = normalize(vec3(matNormal * vec4(vertexNormal, 0.0)));\n"
    "    fragColor = vertexColor;\n"
    "    gl_Position = mvp * vec4(vertexPosition, 1.0);\n"
    "}\n";

static const char *ATLAS_FS_330 =
    "#version 330\n"
    "in vec3 fragPos;\n"
    "in vec3 fragNormal;\n"
    "in vec4 fragColor;\n"
    "uniform vec4 colDiffuse;\n"
    "uniform vec3 uViewPos;\n"
    "uniform vec3 uAccent;\n"
    "uniform float uEmissive;\n"
    "out vec4 finalColor;\n"
    "void main() {\n"
    "    vec3 base = colDiffuse.rgb * fragColor.rgb;\n"
    "    float alpha = colDiffuse.a * fragColor.a;\n"
    "    vec3 N = normalize(fragNormal);\n"
    "    vec3 V = normalize(uViewPos - fragPos);\n"
    "    vec3 L1 = normalize(vec3(0.55, 0.88, 0.42));\n"
    "    vec3 L2 = normalize(vec3(-0.68, 0.36, -0.58));\n"
    "    float d1 = max(dot(N, L1), 0.0);\n"
    "    float d2 = max(dot(N, L2), 0.0);\n"
    "    vec3 H1 = normalize(L1 + V);\n"
    "    float spec = pow(max(dot(N, H1), 0.0), 38.0);\n"
    "    float fres = pow(1.0 - max(dot(N, V), 0.0), 3.0);\n"
    "    float ao = mix(0.76, 1.08, clamp(fragPos.y * 0.32 + 0.32, 0.0, 1.0));\n"
    "    vec3 lit = base * (0.28 + 0.68 * d1 + 0.24 * d2) * ao\n"
    "             + vec3(0.95, 0.92, 0.88) * spec * 0.42\n"
    "             + mix(vec3(0.32, 0.36, 0.42), uAccent, 0.55) * fres * 0.42;\n"
    "    vec3 col = mix(lit, base * 1.18 + uAccent * 0.16, clamp(uEmissive, 0.0, 1.0));\n"
    "    float dist = length(uViewPos - fragPos);\n"
    "    float fog = clamp((dist - 24.0) / 42.0, 0.0, 0.82);\n"
    "    vec3 fogCol = vec3(0.039, 0.043, 0.055);\n"
    "    col = mix(col, fogCol, fog);\n"
    "    finalColor = vec4(col, alpha);\n"
    "}\n";

/* ===== GPU kaynaklari (tek sefer olusturulur) ===== */
typedef struct {
    int             ready;
    Shader          sh;
    int             sh_ok;
    int             loc_view;
    int             loc_accent;
    int             loc_emissive;

    Model           m_box;
    Model           m_cyl;
    Model           m_cyl8;
    Model           m_sphere;
    Model           m_sphere_lo;
    Model           m_hemi;
    Model           m_torus;
    Model           m_cone;

    RenderTexture2D rt;
    int             rt_w;
    int             rt_h;
} AtlasGpu;

static AtlasGpu g_gpu = {0};

/* ===== Etkilesim & Kamera durumu ===== */
static AtlasGraph      g_at_graph;
static AtlasLayoutMode g_at_layout       = ATLAS_LAYOUT_ORBIT;
static int             g_at_show_ext     = 0;     /* varsayilan: tek WAN kuresi */
static int             g_at_show_labels  = 1;     /* 0=kapali, 1=tumu, 2=sadece onemli */
static int             g_at_show_flows   = 1;
static int             g_at_auto_orbit   = 0;
static int             g_at_top_down     = 0;     /* 0=3D Serbest, 1=2D Ustten */

/* Yumusak sonumlu yorunge kamerasi */
static float   g_cam_yaw        = 0.52f;
static float   g_cam_pitch      = 0.58f;          /* ~33 deg izometrik */
static float   g_cam_dist       = 17.5f;
static Vector3 g_cam_target     = {0.0f, 0.7f, 0.0f};

static float   g_t_yaw          = 0.52f;
static float   g_t_pitch        = 0.58f;
static float   g_t_dist         = 17.5f;
static Vector3 g_t_target       = {0.0f, 0.7f, 0.0f};
static float   g_saved_3d_pitch = 0.58f;
static float   g_saved_3d_dist  = 17.5f;

static int     g_vp_drag_mode   = 0;              /* 0=yok, 1=orbit, 2=pan */
static Vector2 g_vp_down_pos    = {0, 0};
static int     g_vp_dragged     = 0;
static double  g_vp_last_click  = -10.0;
static int     g_vp_last_idx    = -1;

static char    g_sel_key[128]   = "";
static int     g_hover_idx      = -1;
static float   g_ov_scroll      = 0.0f;           /* Ag Ozeti liste kaydirma */
static float   g_insp_scroll    = 0.0f;           /* Dugum Denetcisi kaydirma */
static float   g_insp_content_h = 0.0f;           /* Son olculen denetci yuksekligi */
static double  g_last_frame_ts  = 0.0;

/* Ag Ozeti arama & kategori filtresi */
static char    g_ov_search[64]  = "";
static bool    g_ov_search_edit = false;
static int     g_ov_cat         = 0;              /* 0=TUMU, 1=TEHDIT, 2=MITM, 3=ENGELLI, 4=DIS */

/* ===== Yardimci formatlayicilar & metin eslestirme ===== */
static void at_fmt_rate(float bps, char *out, size_t sz) {
    if (bps < 1.0f)                         snprintf(out, sz, "0 B/s");
    else if (bps < 1024.0f)                 snprintf(out, sz, "%.0f B/s", bps);
    else if (bps < 1024.0f * 1024.0f)       snprintf(out, sz, "%.1f KB/s", bps / 1024.0f);
    else                                    snprintf(out, sz, "%.2f MB/s", bps / (1024.0f * 1024.0f));
}

static void at_fmt_bytes(uint64_t b, char *out, size_t sz) {
    if (b < 1024ULL)                              snprintf(out, sz, "%llu B", (unsigned long long)b);
    else if (b < 1024ULL * 1024ULL)               snprintf(out, sz, "%.1f KB", (double)b / 1024.0);
    else if (b < 1024ULL * 1024ULL * 1024ULL)     snprintf(out, sz, "%.2f MB", (double)b / (1024.0 * 1024.0));
    else                                          snprintf(out, sz, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
}

static void at_fmt_hms(time_t ts, char *out, size_t sz) {
    if (ts <= 0) {
        snprintf(out, sz, "-");
        return;
    }
    struct tm tmv;
    if (localtime_r(&ts, &tmv)) {
        snprintf(out, sz, "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    } else {
        snprintf(out, sz, "-");
    }
}

static void at_fmt_ttl(int sec, char *out, size_t sz) {
    if (sec <= 0) {
        snprintf(out, sz, "permanent");
        return;
    }
    int m = sec / 60;
    int s = sec % 60;
    if (m >= 60) {
        snprintf(out, sz, "%dh %02dm", m / 60, m % 60);
    } else {
        snprintf(out, sz, "%02d:%02d", m, s);
    }
}

static void at_fmt_ids_flags(uint32_t f, char *out, size_t sz) {
    out[0] = '\0';
    if (f == 0) return;
    static const struct { uint32_t bit; const char *name; } map[] = {
        { IDS_F_SCAN,       "SCAN" },
        { IDS_F_SWEEP,      "SWEEP" },
        { IDS_F_BRUTEFORCE, "BRUTE" },
        { IDS_F_FLOOD,      "FLOOD" },
        { IDS_F_MALWARE,    "MALWARE" },
        { IDS_F_ARPSPOOF,   "ARP-SPOOF" },
        { IDS_F_DNS,        "DNS-ANOM" },
        { IDS_F_TUNNEL,     "TUNNEL" },
        { IDS_F_CRED,       "CRED" },
        { IDS_F_DHCP,       "DHCP" },
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (f & map[i].bit) {
            int n = snprintf(out + pos, sz - pos, "%s%s", pos ? " · " : "", map[i].name);
            if (n < 0 || pos + (size_t)n >= sz) break;
            pos += (size_t)n;
        }
    }
}

static int at_str_contains_ci(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    if (!hay || !hay[0]) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k] &&
               tolower((unsigned char)p[k]) == tolower((unsigned char)needle[k])) {
            k++;
        }
        if (k == nl) return 1;
    }
    return 0;
}

static int at_is_ipv4_str(const char *s) {
    if (!s || !s[0]) return 0;
    struct in_addr a;
    return inet_pton(AF_INET, s, &a) == 1;
}

static Color at_node_accent(const AtlasNode *nd) {
    if (nd->kind == ATLAS_NODE_WAN)      return COLOR_GREEN;
    if (nd->kind == ATLAS_NODE_EXTERNAL) return nd->is_blocked ? COLOR_RED : COLOR_SOFT_ORANGE;
    if (nd->is_blocked)                  return COLOR_RED;
    if (nd->max_sev >= 4 || nd->attack_score >= 65) return COLOR_RED;
    if (nd->max_sev == 3 || nd->attack_score >= 35 || nd->crit_vulns > 0) return COLOR_ORANGE;
    if (nd->is_local)                    return COLOR_ACCENT;
    if (nd->is_gateway)                  return COLOR_ACCENT2;
    if (nd->aegis_active_count > 0)      return COLOR_ORANGE;
    if (nd->is_mitm_target)              return COLOR_ACCENT2;
    if (nd->is_monitored)                return COLOR_GREEN;
    return (Color){142, 148, 158, 255};
}

static const char *at_node_display_name(const AtlasNode *nd) {
    if (nd->kind == ATLAS_NODE_WAN) return "INTERNET / WAN";
    if (nd->kind == ATLAS_NODE_EXTERNAL) {
        if (nd->resolved_domain[0]) return nd->resolved_domain;
        if (nd->label[0]) return nd->label;
        return nd->ip[0] ? nd->ip : "External Host";
    }
    return nd->ip[0] ? nd->ip : nd->label;
}

/* ===== GPU baslatma / temizlik ===== */
static void at_apply_shader(Model *m) {
    if (g_gpu.sh_ok && m && m->materialCount > 0) {
        m->materials[0].shader = g_gpu.sh;
    }
}

static void at_gpu_init(void) {
    if (g_gpu.ready) return;

    g_gpu.sh = LoadShaderFromMemory(ATLAS_VS_330, ATLAS_FS_330);
    g_gpu.sh_ok = IsShaderValid(g_gpu.sh) ? 1 : 0;
    if (g_gpu.sh_ok) {
        g_gpu.loc_view     = GetShaderLocation(g_gpu.sh, "uViewPos");
        g_gpu.loc_accent   = GetShaderLocation(g_gpu.sh, "uAccent");
        g_gpu.loc_emissive = GetShaderLocation(g_gpu.sh, "uEmissive");
    }

    g_gpu.m_box       = LoadModelFromMesh(GenMeshCube(1.0f, 1.0f, 1.0f));
    g_gpu.m_cyl       = LoadModelFromMesh(GenMeshCylinder(0.5f, 1.0f, 36));
    g_gpu.m_cyl8      = LoadModelFromMesh(GenMeshCylinder(0.5f, 1.0f, 12));
    g_gpu.m_sphere    = LoadModelFromMesh(GenMeshSphere(0.5f, 24, 32));
    g_gpu.m_sphere_lo = LoadModelFromMesh(GenMeshSphere(0.5f, 12, 16));
    g_gpu.m_hemi      = LoadModelFromMesh(GenMeshHemiSphere(0.5f, 16, 28));
    g_gpu.m_torus     = LoadModelFromMesh(GenMeshTorus(0.055f, 2.0f, 16, 64));
    g_gpu.m_cone      = LoadModelFromMesh(GenMeshCone(0.5f, 1.0f, 10));

    at_apply_shader(&g_gpu.m_box);
    at_apply_shader(&g_gpu.m_cyl);
    at_apply_shader(&g_gpu.m_cyl8);
    at_apply_shader(&g_gpu.m_sphere);
    at_apply_shader(&g_gpu.m_sphere_lo);
    at_apply_shader(&g_gpu.m_hemi);
    at_apply_shader(&g_gpu.m_torus);
    at_apply_shader(&g_gpu.m_cone);

    g_gpu.ready = 1;
}

static void at_ensure_rt(int pw, int ph) {
    if (pw < 64) pw = 64;
    if (ph < 64) ph = 64;
    if (g_gpu.rt.id > 0 && g_gpu.rt_w == pw && g_gpu.rt_h == ph) return;
    if (g_gpu.rt.id > 0) UnloadRenderTexture(g_gpu.rt);
    g_gpu.rt = LoadRenderTexture(pw, ph);
    if (g_gpu.rt.id > 0) {
        SetTextureFilter(g_gpu.rt.texture, TEXTURE_FILTER_BILINEAR);
    }
    g_gpu.rt_w = pw;
    g_gpu.rt_h = ph;
}

void gui_atlas_cleanup(void) {
    if (!g_gpu.ready) return;
    if (g_gpu.rt.id > 0) UnloadRenderTexture(g_gpu.rt);
    UnloadModel(g_gpu.m_box);
    UnloadModel(g_gpu.m_cyl);
    UnloadModel(g_gpu.m_cyl8);
    UnloadModel(g_gpu.m_sphere);
    UnloadModel(g_gpu.m_sphere_lo);
    UnloadModel(g_gpu.m_hemi);
    UnloadModel(g_gpu.m_torus);
    UnloadModel(g_gpu.m_cone);
    if (g_gpu.sh_ok) UnloadShader(g_gpu.sh);
    memset(&g_gpu, 0, sizeof(g_gpu));
}

/* ===== Shader uniform yardimcisi ===== */
static void at_set_mat(Color accent, float emissive) {
    if (!g_gpu.sh_ok) return;
    float ac[3] = { accent.r / 255.0f, accent.g / 255.0f, accent.b / 255.0f };
    SetShaderValue(g_gpu.sh, g_gpu.loc_accent, ac, SHADER_UNIFORM_VEC3);
    SetShaderValue(g_gpu.sh, g_gpu.loc_emissive, &emissive, SHADER_UNIFORM_FLOAT);
}

static void at_draw_part(Model *m, Matrix xf, Vector3 pos, Color tint,
                         Color accent, float emissive) {
    at_set_mat(accent, emissive);
    m->transform = xf;
    DrawModel(*m, pos, 1.0f, tint);
    m->transform = MatrixIdentity();
}

static void at_draw_3d_ring(Vector3 center, float r, Matrix rot, Color col, int segs) {
    Vector3 prev = {0};
    for (int i = 0; i <= segs; i++) {
        float a = (float)i * (2.0f * PI / (float)segs);
        Vector3 lp = { r * cosf(a), 0.0f, r * sinf(a) };
        Vector3 wp = Vector3Add(center, Vector3Transform(lp, rot));
        if (i > 0) DrawLine3D(prev, wp, col);
        prev = wp;
    }
}

static void at_draw_wan_globe(Vector3 wp, float t, Color acc, int selected) {
    Color wire_col = selected ? COLOR_ACCENT2 : ui_alpha(COLOR_GREEN, 175);
    Color dim_wire = selected ? ui_alpha(COLOR_ACCENT2, 95) : ui_alpha(COLOR_GREEN, 85);
    Color orb_col  = selected ? COLOR_ACCENT2 : ui_alpha(COLOR_GREEN, 225);

    /* 1. Opaque dark obsidian sphere core (writes depth so back arcs & satellites occlude cleanly!) */
    at_draw_part(&g_gpu.m_sphere, MatrixScale(1.56f, 1.56f, 1.56f),
                 wp, (Color){18, 25, 29, 255}, acc, 0.10f);

    /* 2. Precision globe latitude parallels & rotating longitude meridians (no ugly diagonal triangles) */
    float rg = 0.80f;
    Matrix spin = MatrixRotateY(t * 0.28f);
    static const float lats[3] = { -35.0f, 0.0f, 35.0f };
    for (int li = 0; li < 3; li++) {
        float rad = lats[li] * DEG2RAD;
        float lr  = rg * cosf(rad);
        float ly  = rg * sinf(rad);
        at_draw_3d_ring((Vector3){wp.x, wp.y + ly, wp.z}, lr, MatrixIdentity(),
                        li == 1 ? wire_col : dim_wire, 48);
    }
    for (int mi = 0; mi < 6; mi++) {
        float ma = (float)mi * (PI / 6.0f);
        Matrix mr = MatrixMultiply(MatrixRotateZ(90.0f * DEG2RAD),
                                   MatrixMultiply(MatrixRotateY(ma), spin));
        at_draw_3d_ring(wp, rg, mr, (mi % 2 == 0) ? wire_col : dim_wire, 44);
    }

    /* 3. Subtle polar axis caps */
    at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.11f, 0.11f, 0.11f),
                 (Vector3){wp.x, wp.y + rg + 0.02f, wp.z}, orb_col, orb_col, 0.85f);
    at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.11f, 0.11f, 0.11f),
                 (Vector3){wp.x, wp.y - rg - 0.02f, wp.z}, orb_col, orb_col, 0.85f);

    /* 4. Primary wide-clearance tilted orbital ring (1.22 radius -> crisp gap around 0.80 globe) */
    Matrix orb1 = MatrixMultiply(MatrixRotateX(18.0f * DEG2RAD), MatrixRotateZ(-12.0f * DEG2RAD));
    at_draw_3d_ring(wp, 1.22f, orb1, orb_col, 72);
    at_draw_3d_ring(wp, 1.245f, orb1, ui_alpha(orb_col, 95), 72);

    /* Two glowing micro-satellites orbiting smoothly along Ring 1 */
    for (int si = 0; si < 2; si++) {
        float sa = t * 0.95f + (float)si * PI;
        Vector3 sp = Vector3Add(wp, Vector3Transform((Vector3){1.22f * cosf(sa), 0.0f, 1.22f * sinf(sa)}, orb1));
        at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.14f, 0.14f, 0.14f),
                     sp, si == 0 ? COLOR_GREEN : COLOR_ACCENT2,
                     si == 0 ? COLOR_GREEN : COLOR_ACCENT2, 0.95f);
    }

    /* 5. Secondary counter-tilted hairline orbit ring (1.38 radius) + 1 counter-orbiting node */
    Matrix orb2 = MatrixMultiply(MatrixRotateX(-26.0f * DEG2RAD), MatrixRotateZ(22.0f * DEG2RAD));
    at_draw_3d_ring(wp, 1.38f, orb2, ui_alpha(COLOR_GREEN, 105), 72);
    {
        float sa2 = -t * 0.65f + 1.1f;
        Vector3 sp2 = Vector3Add(wp, Vector3Transform((Vector3){1.38f * cosf(sa2), 0.0f, 1.38f * sinf(sa2)}, orb2));
        at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.11f, 0.11f, 0.11f),
                     sp2, COLOR_TEXT, COLOR_GREEN, 0.90f);
    }
}

static void at_draw_flat_ring(Vector3 center, float radius, float thickness,
                              Color col, float emissive) {
    Matrix xf = MatrixMultiply(
        MatrixScale(radius, radius, radius * thickness),
        MatrixRotateX(90.0f * DEG2RAD));
    at_draw_part(&g_gpu.m_torus, xf, center, col, col, emissive);
}

/* ===== 3D Zemin Radari & Taktik Izgara ===== */
static void at_draw_floor(float t, int active_pulse) {
    at_set_mat((Color){60, 64, 74, 255}, 0.0f);
    g_gpu.m_cyl.transform = MatrixScale(36.0f, 0.04f, 36.0f);
    DrawModel(g_gpu.m_cyl, (Vector3){0.0f, -0.05f, 0.0f}, 1.0f, (Color){16, 17, 21, 255});
    g_gpu.m_cyl.transform = MatrixIdentity();

    static const float rings[5] = { 3.2f, 6.4f, 9.8f, 13.5f, 17.5f };
    const int segs = 72;
    rlBegin(RL_LINES);
    for (int ri = 0; ri < 5; ri++) {
        float r = rings[ri];
        unsigned char a = (ri == 0) ? 55 : (ri == 1 ? 42 : (ri == 2 ? 32 : 20));
        rlColor4ub(98, 92, 86, a);
        for (int s = 0; s < segs; s++) {
            float a0 = (float)s * (2.0f * (float)M_PI / (float)segs);
            float a1 = (float)(s + 1) * (2.0f * (float)M_PI / (float)segs);
            rlVertex3f(cosf(a0) * r, 0.01f, sinf(a0) * r);
            rlVertex3f(cosf(a1) * r, 0.01f, sinf(a1) * r);
        }
    }

    for (int k = 0; k < 8; k++) {
        float ang = (float)k * ((float)M_PI / 4.0f);
        float c = cosf(ang), s = sinf(ang);
        rlColor4ub(88, 82, 78, (k % 2 == 0) ? 32 : 18);
        rlVertex3f(c * 1.4f, 0.01f, s * 1.4f);
        rlColor4ub(88, 82, 78, 0);
        rlVertex3f(c * 18.0f, 0.01f, s * 18.0f);
    }

    for (int g = -12; g <= 12; g += 3) {
        if (g == 0) continue;
        float fg = (float)g;
        float fade = 1.0f - fabsf(fg) / 15.0f;
        unsigned char a = (unsigned char)(14.0f * fade);
        rlColor4ub(75, 72, 70, a);
        rlVertex3f(fg, 0.008f, -12.0f);
        rlVertex3f(fg, 0.008f,  12.0f);
        rlVertex3f(-12.0f, 0.008f, fg);
        rlVertex3f( 12.0f, 0.008f, fg);
    }
    rlEnd();

    float sweep = fmodf(t * (active_pulse ? 0.85f : 0.35f), 2.0f * (float)M_PI);
    Color sc = active_pulse ? COLOR_ACCENT2 : (Color){120, 114, 108, 255};
    rlBegin(RL_TRIANGLES);
    for (int k = 0; k < 14; k++) {
        float f0 = (float)k / 14.0f;
        float f1 = (float)(k + 1) / 14.0f;
        float a0 = sweep - f0 * 0.55f;
        float a1 = sweep - f1 * 0.55f;
        unsigned char al = (unsigned char)((active_pulse ? 26.0f : 11.0f) * (1.0f - f0));
        rlColor4ub(sc.r, sc.g, sc.b, 0);
        rlVertex3f(0.0f, 0.014f, 0.0f);
        rlColor4ub(sc.r, sc.g, sc.b, al);
        rlVertex3f(cosf(a0) * 13.5f, 0.014f, sinf(a0) * 13.5f);
        rlColor4ub(sc.r, sc.g, sc.b, (unsigned char)(al * 0.85f));
        rlVertex3f(cosf(a1) * 13.5f, 0.014f, sinf(a1) * 13.5f);
    }
    rlEnd();
}

/* ===== 3D Prosedurel Donanim Modelleri ===== */
static void at_draw_node_3d(const AtlasNode *nd, int selected, int hovered, float t) {
    Color acc = at_node_accent(nd);
    Color body_dark  = (Color){38, 40, 46, 255};
    Color body_mid   = (Color){56, 59, 68, 255};
    Color body_steel = (Color){82, 86, 98, 255};
    Vector3 p = {nd->x, nd->y, nd->z};

    /* 1. Zemin golge diski + durum halkasi */
    if (nd->kind != ATLAS_NODE_WAN && nd->kind != ATLAS_NODE_EXTERNAL) {
        Vector3 gp = {nd->x, 0.015f, nd->z};
        at_set_mat((Color){0, 0, 0, 255}, 0.0f);
        g_gpu.m_cyl.transform = MatrixScale(nd->radius * 2.15f, 0.01f, nd->radius * 2.15f);
        DrawModel(g_gpu.m_cyl, gp, 1.0f, (Color){4, 4, 6, 175});
        g_gpu.m_cyl.transform = MatrixIdentity();

        float pulse = 0.5f + 0.5f * sinf(t * 4.0f + nd->x);
        float ring_r = nd->radius * 1.18f;
        if (selected || hovered) {
            at_draw_flat_ring((Vector3){nd->x, 0.03f, nd->z},
                              ring_r * (selected ? 1.18f : 1.08f),
                              0.65f, selected ? COLOR_ACCENT2 : COLOR_TEXT, 0.9f);
        }
        if (nd->max_sev >= 3 || nd->attack_score >= 45 || nd->is_blocked) {
            Color hc = nd->is_blocked ? COLOR_RED : (nd->max_sev >= 4 ? COLOR_RED : COLOR_ORANGE);
            at_draw_flat_ring((Vector3){nd->x, 0.028f, nd->z},
                              ring_r * (1.0f + 0.14f * pulse), 0.7f, hc, 0.95f);
        } else if (nd->is_mitm_target || nd->is_monitored || nd->is_local ||
                   nd->is_gateway || nd->aegis_active_count > 0) {
            at_draw_flat_ring((Vector3){nd->x, 0.026f, nd->z},
                              ring_r, 0.55f, ui_alpha(acc, 210), 0.72f);
        }
    }

    /* 2. Cihaz turune ozel cok parcali 3D model */
    switch (nd->kind) {
    case ATLAS_NODE_WAN: {
        float bob = 0.12f * sinf(t * 1.4f);
        Vector3 wp = {p.x, p.y + bob, p.z};
        at_draw_wan_globe(wp, t, acc, selected);
        break;
    }

    case ATLAS_NODE_GATEWAY: {
        at_draw_part(&g_gpu.m_cyl, MatrixScale(2.15f, 0.16f, 2.15f),
                     (Vector3){p.x, p.y - 0.12f, p.z}, (Color){28, 30, 35, 255}, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(1.52f, 0.28f, 0.94f),
                     (Vector3){p.x, p.y + 0.18f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(1.34f, 0.05f, 0.78f),
                     (Vector3){p.x, p.y + 0.34f, p.z}, body_mid, acc, 0.0f);
        static const float ax[4] = { -0.58f, -0.22f, 0.22f, 0.58f };
        static const float atilt[4] = { 16.0f, 7.0f, -7.0f, -16.0f };
        for (int a = 0; a < 4; a++) {
            Matrix am = MatrixMultiply(
                MatrixScale(0.065f, 0.78f, 0.065f),
                MatrixRotateZ(atilt[a] * DEG2RAD));
            at_draw_part(&g_gpu.m_cyl, am,
                         (Vector3){p.x + ax[a], p.y + 0.28f, p.z - 0.38f},
                         body_steel, acc, 0.0f);
            float tx = p.x + ax[a] - sinf(atilt[a] * DEG2RAD) * 0.76f;
            float ty = p.y + 0.28f + cosf(atilt[a] * DEG2RAD) * 0.76f;
            at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.085f, 0.085f, 0.085f),
                         (Vector3){tx, ty, p.z - 0.38f}, COLOR_ACCENT2, COLOR_ACCENT2, 0.9f);
        }
        for (int l = 0; l < 5; l++) {
            Color lc = (l == 0) ? COLOR_GREEN
                                : ((l % 2 == 0) ? COLOR_ACCENT2 : COLOR_SOFT_ORANGE);
            float blink = (l == 0) ? 0.95f : (0.55f + 0.45f * sinf(t * 6.0f + (float)l * 1.7f));
            at_draw_part(&g_gpu.m_box, MatrixScale(0.11f, 0.045f, 0.04f),
                         (Vector3){p.x - 0.44f + (float)l * 0.22f, p.y + 0.18f, p.z + 0.47f},
                         lc, lc, blink);
        }
        Matrix rh = MatrixMultiply(
            MatrixScale(1.28f, 1.28f, 0.55f),
            MatrixMultiply(MatrixRotateX(90.0f * DEG2RAD), MatrixRotateZ(t * 0.4f)));
        at_draw_part(&g_gpu.m_torus, rh, (Vector3){p.x, p.y + 0.04f, p.z},
                     acc, acc, 0.75f);
        break;
    }

    case ATLAS_NODE_LOCAL: {
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(1.65f, 0.10f, 1.65f),
                     (Vector3){p.x, p.y + 0.01f, p.z}, (Color){30, 28, 32, 255}, acc, 0.0f);
        Matrix mon_rot = MatrixRotateX(-10.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(1.16f, 0.64f, 0.07f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.62f, p.z - 0.10f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(1.04f, 0.52f, 0.02f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.62f, p.z - 0.055f},
                     (Color){52, 22, 26, 255}, COLOR_ACCENT, 0.62f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.98f, 0.055f, 0.025f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.84f, p.z - 0.02f},
                     COLOR_ACCENT, COLOR_ACCENT, 0.95f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.14f, 0.34f, 0.12f),
                     (Vector3){p.x - 0.08f, p.y + 0.24f, p.z - 0.16f}, body_steel, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.92f, 0.05f, 0.34f), MatrixRotateX(8.0f * DEG2RAD)),
                     (Vector3){p.x - 0.08f, p.y + 0.14f, p.z + 0.26f}, body_mid, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.28f, 0.66f, 0.54f),
                     (Vector3){p.x + 0.66f, p.y + 0.42f, p.z - 0.06f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.04f, 0.48f, 0.03f),
                     (Vector3){p.x + 0.66f, p.y + 0.42f, p.z + 0.22f}, COLOR_ACCENT, COLOR_ACCENT, 0.95f);
        break;
    }

    case ATLAS_NODE_PC: {
        at_draw_part(&g_gpu.m_cyl, MatrixScale(1.38f, 0.06f, 1.38f),
                     (Vector3){p.x, p.y + 0.01f, p.z}, (Color){26, 28, 32, 255}, acc, 0.0f);
        Matrix mr = MatrixRotateX(-8.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.96f, 0.56f, 0.06f), mr),
                     (Vector3){p.x - 0.10f, p.y + 0.54f, p.z - 0.04f}, body_dark, acc, 0.0f);
        Color scr = ui_mix((Color){22, 26, 32, 255}, acc, 0.34f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.86f, 0.46f, 0.02f), mr),
                     (Vector3){p.x - 0.10f, p.y + 0.54f, p.z}, scr, acc, 0.55f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.11f, 0.28f, 0.10f),
                     (Vector3){p.x - 0.10f, p.y + 0.20f, p.z - 0.08f}, body_steel, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.42f, 0.04f, 0.28f),
                     (Vector3){p.x - 0.10f, p.y + 0.09f, p.z - 0.02f}, body_mid, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.24f, 0.58f, 0.46f),
                     (Vector3){p.x + 0.54f, p.y + 0.35f, p.z - 0.04f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.035f, 0.32f, 0.025f),
                     (Vector3){p.x + 0.54f, p.y + 0.36f, p.z + 0.20f}, acc, acc, 0.85f);
        break;
    }

    case ATLAS_NODE_SERVER: {
        /* 3D Dikey Sunucu Rack Kabini (kaide + govde + 3 blade + yan LED) */
        at_draw_part(&g_gpu.m_box, MatrixScale(0.84f, 0.08f, 0.72f),
                     (Vector3){p.x, p.y + 0.04f, p.z}, (Color){26, 28, 33, 255}, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.70f, 0.96f, 0.58f),
                     (Vector3){p.x, p.y + 0.54f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.62f, 0.05f, 0.50f),
                     (Vector3){p.x, p.y + 1.04f, p.z}, body_mid, acc, 0.0f);
        for (int b = 0; b < 3; b++) {
            float by = p.y + 0.28f + (float)b * 0.26f;
            at_draw_part(&g_gpu.m_box, MatrixScale(0.58f, 0.16f, 0.04f),
                         (Vector3){p.x, by, p.z + 0.295f}, body_mid, acc, 0.0f);
            float blink = 0.55f + 0.45f * sinf(t * 5.2f + (float)b * 1.9f + nd->x);
            Color lc = (b == 2) ? acc : ((b == 1) ? COLOR_GREEN : COLOR_ACCENT2);
            at_draw_part(&g_gpu.m_box, MatrixScale(0.32f, 0.032f, 0.025f),
                         (Vector3){p.x - 0.07f, by, p.z + 0.32f}, lc, lc, blink);
            at_draw_part(&g_gpu.m_box, MatrixScale(0.055f, 0.055f, 0.025f),
                         (Vector3){p.x + 0.20f, by, p.z + 0.32f}, acc, acc, 0.9f);
        }
        break;
    }

    case ATLAS_NODE_MOBILE: {
        float hover = 0.06f * sinf(t * 2.2f + nd->z);
        Matrix pr = MatrixRotateX(-14.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.42f, 0.78f, 0.07f), pr),
                     (Vector3){p.x, p.y + 0.52f + hover, p.z}, body_dark, acc, 0.0f);
        Color scr = ui_mix((Color){24, 26, 32, 255}, acc, 0.38f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.35f, 0.66f, 0.02f), pr),
                     (Vector3){p.x, p.y + 0.52f + hover, p.z + 0.035f}, scr, acc, 0.62f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.14f, 0.03f, 0.025f), pr),
                     (Vector3){p.x, p.y + 0.84f + hover, p.z - 0.03f}, acc, acc, 0.9f);
        break;
    }

    case ATLAS_NODE_IOT: {
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(0.92f, 0.44f, 0.92f),
                     (Vector3){p.x, p.y + 0.05f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(0.68f, 0.08f, 0.68f),
                     (Vector3){p.x, p.y + 0.49f, p.z}, body_mid, acc, 0.0f);
        at_draw_flat_ring((Vector3){p.x, p.y + 0.28f, p.z}, 0.48f, 0.85f, acc, 0.88f);
        at_draw_part(&g_gpu.m_cyl, MatrixScale(0.055f, 0.34f, 0.055f),
                     (Vector3){p.x + 0.16f, p.y + 0.52f, p.z - 0.12f}, body_steel, acc, 0.0f);
        break;
    }

    case ATLAS_NODE_EXTERNAL: {
        float spin = t * 0.9f + nd->x;
        float bob  = 0.09f * sinf(t * 2.0f + nd->z);
        Vector3 ep = {p.x, p.y + bob, p.z};
        Matrix top_m = MatrixMultiply(MatrixScale(0.56f, 0.48f, 0.56f), MatrixRotateY(spin));
        Matrix bot_m = MatrixMultiply(MatrixScale(0.56f, 0.48f, 0.56f),
                                      MatrixMultiply(MatrixRotateX(180.0f * DEG2RAD), MatrixRotateY(spin)));
        at_draw_part(&g_gpu.m_cone, top_m, ep, body_mid, acc, 0.35f);
        at_draw_part(&g_gpu.m_cone, bot_m, ep, body_dark, acc, 0.25f);
        at_draw_flat_ring(ep, selected ? 0.52f : 0.42f, 0.7f,
                          selected ? COLOR_ACCENT2 : acc, 0.95f);
        break;
    }
    }
}

/* ===== 3D Bezier Trafik Yaylari & Canli Paket Nabizlari ===== */
static Vector3 at_arc_point(Vector3 a, Vector3 b, float t, float lift) {
    Vector3 mid = {
        (a.x + b.x) * 0.5f,
        fmaxf(a.y, b.y) + lift,
        (a.z + b.z) * 0.5f
    };
    float u = 1.0f - t;
    Vector3 r;
    r.x = u * u * a.x + 2.0f * u * t * mid.x + t * t * b.x;
    r.y = u * u * a.y + 2.0f * u * t * mid.y + t * t * b.y;
    r.z = u * u * a.z + 2.0f * u * t * mid.z + t * t * b.z;
    return r;
}

static Vector3 at_node_anchor(const AtlasNode *nd) {
    float oy = 0.25f;
    if (nd->kind == ATLAS_NODE_WAN)           oy = 0.0f;
    else if (nd->kind == ATLAS_NODE_GATEWAY)  oy = 0.26f;
    else if (nd->kind == ATLAS_NODE_SERVER)   oy = 0.42f;
    else if (nd->kind == ATLAS_NODE_EXTERNAL) oy = 0.0f;
    return (Vector3){nd->x, nd->y + oy, nd->z};
}

static float at_edge_lift(const AtlasNode *na, const AtlasNode *nb, int is_attack) {
    if (na->kind == ATLAS_NODE_WAN || nb->kind == ATLAS_NODE_WAN) return 0.35f;
    float dx = nb->x - na->x, dz = nb->z - na->z;
    float dist = sqrtf(dx * dx + dz * dz);
    float lift = 0.35f + dist * 0.14f;
    if (is_attack) lift += 0.65f;
    if (lift > 3.2f) lift = 3.2f;
    return lift;
}

static void at_draw_edges_and_pulses(const AtlasGraph *g, int sel_idx, float t) {
    rlBegin(RL_LINES);
    for (int i = 0; i < g->edge_count; i++) {
        const AtlasEdge *e = &g->edges[i];
        if (e->src < 0 || e->dst < 0 || e->src >= g->node_count || e->dst >= g->node_count)
            continue;
        if (!g_at_show_flows && !e->is_structural && !e->is_attack && !e->is_mitm)
            continue;

        const AtlasNode *na = &g->nodes[e->src];
        const AtlasNode *nb = &g->nodes[e->dst];
        Vector3 pa = at_node_anchor(na);
        Vector3 pb = at_node_anchor(nb);
        float lift = at_edge_lift(na, nb, e->is_attack);

        int touch_sel = (sel_idx >= 0 && (e->src == sel_idx || e->dst == sel_idx));
        Color c;
        if (e->is_attack)      c = COLOR_RED;
        else if (e->is_blocked) c = ui_alpha(COLOR_RED, 130);
        else if (e->is_mitm)   c = COLOR_ACCENT2;
        else if (e->activity > 0.28f || !e->is_structural) c = proto_color(e->dominant_proto);
        else                   c = (Color){108, 104, 98, 255};

        float base_a = e->is_structural ? (72.0f + e->activity * 135.0f)
                                        : (110.0f + e->activity * 135.0f);
        if (e->is_attack) base_a = 185.0f + 65.0f * sinf(t * 7.0f);
        if (e->is_mitm)   base_a = 175.0f + 50.0f * sinf(t * 4.5f);
        if (touch_sel)    base_a = 245.0f;
        else if (sel_idx >= 0 && !e->is_attack) base_a *= 0.42f;
        if (base_a > 255.0f) base_a = 255.0f;
        if (base_a < 22.0f)  base_a = 22.0f;

        const int segs = 18;
        Vector3 prev = pa;
        for (int s = 1; s <= segs; s++) {
            float ft = (float)s / (float)segs;
            Vector3 cur = at_arc_point(pa, pb, ft, lift);
            if (!e->is_blocked || (s % 2 == 1)) {
                rlColor4ub(c.r, c.g, c.b, (unsigned char)base_a);
                rlVertex3f(prev.x, prev.y, prev.z);
                rlVertex3f(cur.x, cur.y, cur.z);
            }
            prev = cur;
        }
    }
    rlEnd();

    if (!g_at_show_flows) return;
    for (int i = 0; i < g->pulse_count; i++) {
        const AtlasPulse *pl = &g->pulses[i];
        if (!pl->active || pl->src < 0 || pl->dst < 0 ||
            pl->src >= g->node_count || pl->dst >= g->node_count)
            continue;
        const AtlasNode *na = &g->nodes[pl->src];
        const AtlasNode *nb = &g->nodes[pl->dst];
        Vector3 pa = at_node_anchor(na);
        Vector3 pb = at_node_anchor(nb);
        float lift = at_edge_lift(na, nb, pl->is_threat);

        Color pc = pl->is_threat ? COLOR_RED : proto_color(pl->proto);
        Vector3 pos = at_arc_point(pa, pb, pl->t, lift);
        float r = 0.11f + pl->size * 0.08f;
        at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(r * 2.0f, r * 2.0f, r * 2.0f),
                     pos, pc, pc, 1.0f);

        rlBegin(RL_LINES);
        float t_back = pl->t - 0.08f;
        if (t_back < 0.0f) t_back = 0.0f;
        Vector3 p_back = at_arc_point(pa, pb, t_back, lift);
        rlColor4ub(pc.r, pc.g, pc.b, 235);
        rlVertex3f(pos.x, pos.y, pos.z);
        rlColor4ub(pc.r, pc.g, pc.b, 0);
        rlVertex3f(p_back.x, p_back.y, p_back.z);
        rlEnd();
    }

    /* Phase 3: Correlated Multi-Hop Attack Path 3D Arc Overlay */
    {
        AtlasAttackPath paths[4];
        int pn = atlas_get_attack_paths(paths, 4);
        for (int pi = 0; pi < pn; pi++) {
            for (int hi = 0; hi + 1 < paths[pi].hop_count; hi++) {
                const AtlasNode *na = NULL, *nb = NULL;
                for (int ni = 0; ni < g->node_count; ni++) {
                    if (!na && strcmp(g->nodes[ni].ip, paths[pi].hops[hi]) == 0) na = &g->nodes[ni];
                    if (!nb && strcmp(g->nodes[ni].ip, paths[pi].hops[hi + 1]) == 0) nb = &g->nodes[ni];
                }
                if (!na || !nb) continue;
                Vector3 pa = at_node_anchor(na);
                Vector3 pb = at_node_anchor(nb);
                float lift = at_edge_lift(na, nb, 1) + 0.55f;
                rlBegin(RL_LINES);
                Vector3 prev = pa;
                for (int s = 1; s <= 20; s++) {
                    Vector3 cur = at_arc_point(pa, pb, (float)s / 20.0f, lift);
                    rlColor4ub(245, 72, 68, 245);
                    rlVertex3f(prev.x, prev.y, prev.z);
                    rlVertex3f(cur.x, cur.y, cur.z);
                    prev = cur;
                }
                rlEnd();
                float pt = fmodf(t * 0.65f + (float)hi * 0.27f, 1.0f);
                Vector3 ppos = at_arc_point(pa, pb, pt, lift);
                at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.32f, 0.32f, 0.32f),
                             ppos, COLOR_RED, COLOR_ORANGE, 1.0f);
            }
        }
    }
}

/* ===== Kamera yardimcilari ===== */
static Camera3D at_build_camera(void) {
    Camera3D cam = {0};
    float cp = cosf(g_cam_pitch);
    cam.position = (Vector3){
        g_cam_target.x + sinf(g_cam_yaw) * cp * g_cam_dist,
        g_cam_target.y + sinf(g_cam_pitch) * g_cam_dist,
        g_cam_target.z + cosf(g_cam_yaw) * cp * g_cam_dist
    };
    cam.target = g_cam_target;
    cam.up = (Vector3){0.0f, 1.0f, 0.0f};
    cam.fovy = g_at_top_down ? 34.0f : 42.0f;
    cam.projection = CAMERA_PERSPECTIVE;
    return cam;
}

static void at_reset_camera(void) {
    g_t_target = (Vector3){0.0f, 0.7f, 0.0f};
    if (g_at_top_down) {
        g_t_pitch = 1.50f;
        g_t_dist  = 23.5f;
        g_t_yaw   = 0.0f;
    } else {
        g_t_yaw   = 0.52f;
        g_t_pitch = 0.58f;
        g_t_dist  = 17.5f;
    }
}

static void at_focus_node(const AtlasNode *nd) {
    if (!nd) return;
    g_t_target = (Vector3){nd->x, nd->y + 0.45f, nd->z};
    if (!g_at_top_down && g_t_dist > 11.5f) g_t_dist = 11.5f;
}

static void at_select_and_focus(const AtlasNode *nd) {
    if (!nd) return;
    snprintf(g_sel_key, sizeof(g_sel_key), "%s", nd->key);
    g_insp_scroll = 0.0f;
    g_insp_content_h = 0.0f;
    at_focus_node(nd);
}

static const AtlasNode *at_find_by_ip(const AtlasGraph *g, const char *ip) {
    if (!g || !ip || !ip[0]) return NULL;
    for (int i = 0; i < g->node_count; i++) {
        if (g->nodes[i].kind != ATLAS_NODE_EXTERNAL &&
            g->nodes[i].kind != ATLAS_NODE_WAN &&
            strcmp(g->nodes[i].ip, ip) == 0) {
            return &g->nodes[i];
        }
    }
    return NULL;
}

static int at_pick_node(const AtlasGraph *g, Camera3D cam, Vector2 local_mp,
                        int vp_w, int vp_h) {
    Ray ray = GetScreenToWorldRayEx(local_mp, cam, vp_w, vp_h);
    int best = -1;
    float best_d = 1e30f;
    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *nd = &g->nodes[i];
        Vector3 c = {nd->x, nd->y + 0.35f, nd->z};
        if (nd->kind == ATLAS_NODE_WAN || nd->kind == ATLAS_NODE_EXTERNAL) c.y = nd->y;
        RayCollision hit = GetRayCollisionSphere(ray, c, nd->radius * 1.15f);
        if (hit.hit && hit.distance < best_d) {
            best_d = hit.distance;
            best = i;
        }
    }
    return best;
}

/* ===== 2D Projekte Akilli Dugum Etiketleri ===== */
typedef struct {
    int   idx;
    float dist2;
    float sx;
    float sy;
} AtLabelSort;

static int at_lbl_cmp_far_first(const void *a, const void *b) {
    float da = ((const AtLabelSort *)a)->dist2;
    float db = ((const AtLabelSort *)b)->dist2;
    if (db > da) return 1;
    if (db < da) return -1;
    return 0;
}

static void at_draw_projected_labels(const AtlasGraph *g, Camera3D cam,
                                     Rectangle vp, int sel_idx) {
    if (g_at_show_labels == 0) return;

    AtLabelSort list[ATLAS_MAX_NODES];
    int n = 0;
    Vector3 fwd = Vector3Normalize(Vector3Subtract(cam.target, cam.position));

    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *nd = &g->nodes[i];
        int is_imp = (i == sel_idx || i == g_hover_idx ||
                      nd->is_gateway || nd->is_local ||
                      nd->kind == ATLAS_NODE_WAN ||
                      nd->max_sev >= 3 || nd->is_blocked ||
                      nd->aegis_active_count > 0);
        if (g_at_show_labels == 2 && !is_imp) continue;

        float y_off = 1.05f;
        if (nd->kind == ATLAS_NODE_WAN)           y_off = 1.18f;
        else if (nd->kind == ATLAS_NODE_GATEWAY)  y_off = 1.15f;
        else if (nd->kind == ATLAS_NODE_SERVER)   y_off = 1.22f;
        else if (nd->kind == ATLAS_NODE_EXTERNAL) y_off = 0.64f;
        else if (nd->kind == ATLAS_NODE_IOT)      y_off = 0.88f;

        Vector3 wp = {nd->x, nd->y + y_off, nd->z};
        Vector3 to_p = Vector3Subtract(wp, cam.position);
        if (Vector3DotProduct(to_p, fwd) <= 0.1f) continue;

        Vector2 sc = GetWorldToScreenEx(wp, cam, (int)vp.width, (int)vp.height);
        if (sc.x < 18.0f || sc.x > vp.width - 18.0f ||
            sc.y < 14.0f || sc.y > vp.height - 26.0f) continue;

        list[n].idx   = i;
        list[n].dist2 = Vector3LengthSqr(to_p);
        list[n].sx    = vp.x + sc.x;
        list[n].sy    = vp.y + sc.y;
        n++;
    }
    if (n > 1) qsort(list, (size_t)n, sizeof(AtLabelSort), at_lbl_cmp_far_first);

    BeginScissorModeScaled((int)vp.x + 2, (int)vp.y + 2,
                           (int)vp.width - 4, (int)vp.height - 4);
    for (int k = 0; k < n; k++) {
        int i = list[k].idx;
        const AtlasNode *nd = &g->nodes[i];
        Color acc = at_node_accent(nd);
        int is_sel = (i == sel_idx);
        int is_hov = (i == g_hover_idx);

        char tag[96];
        if (nd->kind == ATLAS_NODE_WAN) {
            snprintf(tag, sizeof(tag), "INTERNET / WAN");
        } else if (nd->kind == ATLAS_NODE_EXTERNAL) {
            snprintf(tag, sizeof(tag), "%.32s", nd->label[0] ? nd->label : nd->ip);
        } else if (nd->is_gateway) {
            snprintf(tag, sizeof(tag), "GW · %.40s", nd->ip);
        } else if (nd->is_local) {
            snprintf(tag, sizeof(tag), "THIS HOST · %.40s", nd->ip);
        } else if (nd->kind == ATLAS_NODE_SERVER) {
            snprintf(tag, sizeof(tag), "SRV · %.40s", nd->ip);
        } else {
            snprintf(tag, sizeof(tag), "%.40s", nd->ip);
        }

        int tw = ui_text_w(tag, 8);
        char extra[24] = "";
        Color ec = COLOR_SOFT_ORANGE;
        if (nd->kind == ATLAS_NODE_EXTERNAL) {
            if (nd->is_blocked) {
                snprintf(extra, sizeof(extra), "BLOCK");
                ec = COLOR_RED;
            } else if (nd->service_hint[0]) {
                snprintf(extra, sizeof(extra), "%.12s", nd->service_hint);
                ec = COLOR_GREEN;
            }
        } else {
            if (nd->is_blocked) {
                snprintf(extra, sizeof(extra), "CUT");
                ec = COLOR_RED;
            } else if (nd->alert_count > 0) {
                snprintf(extra, sizeof(extra), "!%d", nd->alert_count);
                ec = COLOR_RED;
            } else if (nd->aegis_active_count > 0) {
                snprintf(extra, sizeof(extra), "AEGIS");
                ec = COLOR_ORANGE;
            } else if (nd->is_mitm_target) {
                snprintf(extra, sizeof(extra), "MITM");
                ec = COLOR_ACCENT2;
            } else if (nd->is_rate_limited) {
                snprintf(extra, sizeof(extra), "RL");
                ec = COLOR_SOFT_ORANGE;
            } else if (nd->open_ports > 0) {
                snprintf(extra, sizeof(extra), "P:%d", nd->open_ports);
                ec = COLOR_SOFT_ORANGE;
            }
        }
        int ew = extra[0] ? (ui_text_w(extra, 7) + 8) : 0;

        int pw = tw + 18 + ew;
        int ph = 18;
        float bx = list[k].sx - (float)pw * 0.5f;
        float by = list[k].sy - (float)ph;

        Rectangle pill = {bx, by, (float)pw, (float)ph};
        Color bg = is_sel ? (Color){28, 24, 22, 238}
                          : (is_hov ? (Color){26, 26, 30, 234}
                                    : (Color){14, 15, 19, 208});
        Color bd = is_sel ? COLOR_ACCENT2
                          : (is_hov ? ui_alpha(acc, 225) : ui_alpha(acc, 118));

        DrawRectangleRounded(pill, 0.35f, 4, bg);
        DrawRectangleRoundedLinesEx(pill, 0.35f, 4, 1.0f, bd);
        DrawCircle((int)bx + 7, (int)by + ph / 2, 2.5f, acc);
        DrawTextC(tag, (int)bx + 13, (int)by + 4, 8,
                  (is_sel || is_hov) ? COLOR_TEXT : COLOR_TEXT_SEC);

        if (extra[0]) {
            DrawTextC(extra, (int)bx + 13 + tw + 5, (int)by + 4, 7, ec);
        }
    }
    EndScissorMode();
}

/* ===== Canli 3D Hover HUD Karti (sol-ust viewport) ===== */
static void at_draw_hover_hud(Rectangle vp, const AtlasGraph *g, int hover_idx) {
    if (hover_idx < 0 || hover_idx >= g->node_count || g_vp_drag_mode != 0) return;
    const AtlasNode *nd = &g->nodes[hover_idx];
    Color acc = at_node_accent(nd);

    int cw = 272;
    if ((int)vp.width < 310) cw = (int)vp.width - 20;
    int cx = (int)vp.x + 10;
    int cy = (int)vp.y + 10;

    int has_badges = (nd->is_blocked || nd->is_mitm_target || nd->aegis_protected ||
                      nd->aegis_active_count > 0 || nd->alert_count > 0 ||
                      nd->open_ports > 0 || nd->is_rate_limited ||
                      nd->geo_state == 2 || nd->service_hint[0]);
    int ch = has_badges ? 88 : 68;

    Rectangle card = {(float)cx, (float)cy, (float)cw, (float)ch};
    DrawRectangleRounded(card, 0.08f, 6, (Color){12, 13, 17, 234});
    DrawRectangleRoundedLinesEx(card, 0.08f, 6, 1.0f, ui_alpha(acc, 185));

    char rbadge[24];
    Color rcol = COLOR_GREEN;
    if (nd->kind == ATLAS_NODE_EXTERNAL) {
        if (nd->is_blocked) { snprintf(rbadge, sizeof(rbadge), "BLOCKED"); rcol = COLOR_RED; }
        else if (nd->org_name[0]) { snprintf(rbadge, sizeof(rbadge), "EXT"); rcol = COLOR_SOFT_ORANGE; }
        else { snprintf(rbadge, sizeof(rbadge), "EXT IP"); rcol = COLOR_TEXT_DIM; }
    } else if (nd->kind == ATLAS_NODE_WAN) {
        snprintf(rbadge, sizeof(rbadge), "%d EXT", g->ext_count);
        rcol = COLOR_GREEN;
    } else if (nd->risk_score > 0) {
        snprintf(rbadge, sizeof(rbadge), "RISK %d", nd->risk_score);
        rcol = nd->risk_score >= 65 ? COLOR_RED : (nd->risk_score >= 35 ? COLOR_ORANGE : COLOR_ACCENT2);
    } else {
        snprintf(rbadge, sizeof(rbadge), "CLEAN");
        rcol = COLOR_GREEN;
    }
    int rbw = ui_text_w(rbadge, 7) + 12;

    DrawCircle(cx + 10, cy + 13, 3.2f, acc);
    ui_clip_text(cx + 18, cy + 7, 9, COLOR_TEXT, cw - 26 - rbw, at_node_display_name(nd));
    DrawTextC(rbadge, cx + cw - rbw + 2, cy + 8, 7, rcol);

    char sub[128];
    if (nd->kind == ATLAS_NODE_EXTERNAL) {
        if (nd->org_name[0] && nd->ip[0])
            snprintf(sub, sizeof(sub), "%.36s · %.40s", nd->org_name, nd->ip);
        else if (nd->ptr_host[0])
            snprintf(sub, sizeof(sub), "PTR: %.64s", nd->ptr_host);
        else
            snprintf(sub, sizeof(sub), "%.48s", nd->ip[0] ? nd->ip : nd->device_type);
    } else if (nd->kind == ATLAS_NODE_WAN) {
        snprintf(sub, sizeof(sub), "External uplink · %lu Arbiter blocks", g->arb_total_hits);
    } else {
        const char *extra_id = nd->hostname[0] ? nd->hostname
                               : (nd->vendor[0] ? nd->vendor : nd->mac);
        if (extra_id && extra_id[0])
            snprintf(sub, sizeof(sub), "%.28s · %.56s", nd->device_type, extra_id);
        else
            snprintf(sub, sizeof(sub), "%.60s", nd->device_type);
    }
    ui_clip_text(cx + 10, cy + 26, 7, COLOR_TEXT_SEC, cw - 20, sub);

    char rin[20], rout[20], rline[72];
    at_fmt_rate(nd->bps_in, rin, sizeof(rin));
    at_fmt_rate(nd->bps_out, rout, sizeof(rout));
    if (nd->kind == ATLAS_NODE_EXTERNAL || nd->kind == ATLAS_NODE_WAN) {
        char btot[20];
        at_fmt_bytes(nd->rx_bytes + nd->tx_bytes, btot, sizeof(btot));
        snprintf(rline, sizeof(rline), "Rate: %s · Total: %s", rin, btot);
    } else {
        snprintf(rline, sizeof(rline), "RX %s · TX %s", rin, rout);
    }
    int pw = nd->dominant_proto[0] ? (ui_text_w(nd->dominant_proto, 7) + 8) : 0;
    ui_clip_text(cx + 10, cy + 44, 7, COLOR_TEXT_DIM, cw - 20 - pw, rline);
    if (nd->dominant_proto[0]) {
        DrawTextC(nd->dominant_proto, cx + cw - pw, cy + 44, 7, proto_color(nd->dominant_proto));
    }

    if (has_badges) {
        int px = cx + 10;
        int py = cy + 62;
        int lim = cx + cw - 8;
        if (nd->is_blocked && px + 54 < lim)
            px += ui_pill_badge(px, py, nd->kind == ATLAS_NODE_EXTERNAL ? "BLOCKED" : "ARP CUT", 7, COLOR_RED) + 4;
        if (nd->aegis_active_count > 0 && px + 68 < lim)
            px += ui_pill_badge(px, py, "AEGIS ACTIVE", 7, COLOR_ORANGE) + 4;
        else if (nd->aegis_protected && px + 64 < lim)
            px += ui_pill_badge(px, py, "PROTECTED", 7, COLOR_GREEN) + 4;
        if (nd->is_mitm_target && px + 42 < lim)
            px += ui_pill_badge(px, py, "MITM", 7, COLOR_ACCENT2) + 4;
        if (nd->alert_count > 0 && px + 56 < lim) {
            char ab[20];
            snprintf(ab, sizeof(ab), "!%d ALERTS", nd->alert_count);
            px += ui_pill_badge(px, py, ab, 7, COLOR_RED) + 4;
        }
        if (nd->open_ports > 0 && px + 52 < lim) {
            char pb[20];
            snprintf(pb, sizeof(pb), "%d PORTS", nd->open_ports);
            px += ui_pill_badge(px, py, pb, 7, COLOR_SOFT_ORANGE) + 4;
        }
        if (nd->service_hint[0] && px + 48 < lim)
            px += ui_pill_badge(px, py, nd->service_hint, 7, COLOR_GREEN) + 4;
        if (nd->geo_state == 2 && nd->geo_country[0] && px + 54 < lim) {
            char gb[40];
            snprintf(gb, sizeof(gb), "%.18s", nd->geo_country);
            ui_pill_badge(px, py, gb, 7, COLOR_ACCENT2);
        }
    }
}

/* ===== Sag Panel: Arama & Kategori Filtreli Ag Ozeti ===== */
static int at_ov_matches(const AtlasNode *nd) {
    /* Kategori filtresi */
    switch (g_ov_cat) {
    case 1: /* TEHDIT */
        if (nd->risk_score < 20 && nd->alert_count == 0 && nd->vuln_count == 0 &&
            nd->attack_score == 0 && nd->aegis_active_count == 0) return 0;
        break;
    case 2: /* MITM */
        if (!nd->is_mitm_target && !nd->is_monitored) return 0;
        break;
    case 3: /* ENGELLI */
        if (!nd->is_blocked && !nd->is_rate_limited && nd->arb_rule_count == 0) return 0;
        break;
    case 4: /* DIS */
        if (nd->kind != ATLAS_NODE_EXTERNAL && nd->kind != ATLAS_NODE_WAN) return 0;
        break;
    default:
        break;
    }

    /* Metin aramasi */
    if (g_ov_search[0]) {
        if (at_str_contains_ci(nd->ip, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->label, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->hostname, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->vendor, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->device_type, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->resolved_domain, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->org_name, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->ptr_host, g_ov_search)) return 1;
        if (at_str_contains_ci(nd->service_hint, g_ov_search)) return 1;
        return 0;
    }
    return 1;
}

static void at_draw_inspector_overview(int rx, int ry, int rw, int rh,
                                       const AtlasGraph *g) {
    int cx = rx + 10, cy = ry + 10, cw = rw - 20;
    ui_section_header(cx, cy, cw, "ATLAS · OVERVIEW", COLOR_ACCENT,
                      g->mitm_active ? "MITM ACTIVE" : "IDLE",
                      g->mitm_active ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    cy += 20;

    int kw = (cw - 8) / 2;
    const int kh = 56;
    char v1[24], v2[24], v3[24], v4[24];
    snprintf(v1, sizeof(v1), "%d", g->lan_count);
    snprintf(v2, sizeof(v2), "%d", g->threat_nodes);
    snprintf(v3, sizeof(v3), "%d", g->blocked_nodes);
    at_fmt_rate(g->total_bps, v4, sizeof(v4));

    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)kw, (float)kh},
                   "LAN HOSTS", v1, COLOR_TEXT, g_scan.network_range);
    draw_stat_card((Rectangle){(float)(cx + kw + 8), (float)cy, (float)kw, (float)kh},
                   "THREATS", v2, g->threat_nodes > 0 ? COLOR_RED : COLOR_GREEN,
                   g->threat_nodes > 0 ? "alerts / CVEs" : "clean");
    cy += kh + 8;
    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)kw, (float)kh},
                   "BLOCKED", v3, g->blocked_nodes > 0 ? COLOR_RED : COLOR_TEXT_SEC,
                   "ARP / ARBITER");
    draw_stat_card((Rectangle){(float)(cx + kw + 8), (float)cy, (float)kw, (float)kh},
                   "LIVE TRAFFIC", v4, COLOR_ACCENT2,
                   g_capture_all ? "full scope" : (g_capture_active_ip[0] ? g_capture_active_ip : "idle"));
    cy += kh + 14;

    ui_section_header(cx, cy, cw, "BACKBONE", COLOR_ACCENT2, g_scan.local_iface, COLOR_TEXT_DIM);
    cy += 18;
    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 60},
                         0.10f, 4, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 60},
                                0.10f, 4, 1.0f, ui_alpha(COLOR_BORDER, 130));
    DrawTextC("Gateway:", cx + 8, cy + 8, 8, COLOR_TEXT_DIM);
    ui_clip_text(cx + 76, cy + 8, 8, COLOR_ACCENT2, cw - 84,
                 g_scan.gateway_ip[0] ? g_scan.gateway_ip : "-");
    DrawTextC("This Host:", cx + 8, cy + 25, 8, COLOR_TEXT_DIM);
    ui_clip_text(cx + 76, cy + 25, 8, COLOR_GREEN, cw - 84,
                 g_scan.local_ip[0] ? g_scan.local_ip : "-");
    DrawTextC("Scope:", cx + 8, cy + 42, 8, COLOR_TEXT_DIM);
    char mtxt[64];
    snprintf(mtxt, sizeof(mtxt), "%d watched · %d flows · %d ext",
             g_mon_count, g->active_flows, g->ext_count);
    ui_clip_text(cx + 76, cy + 42, 8, COLOR_TEXT_SEC, cw - 84, mtxt);
    cy += 70;

    /* Correlated Multi-Hop Attack Paths (Phase 3 WARDEN -> ATLAS) */
    {
        AtlasAttackPath paths[4];
        int pn = atlas_get_attack_paths(paths, 4);
        if (pn > 0) {
            int max_show = pn > 2 ? 2 : pn;
            int ph = 18 + max_show * 30 + 6;
            char phdr[32];
            snprintf(phdr, sizeof(phdr), "%d active chain%s", pn, pn > 1 ? "s" : "");
            ui_section_header(cx, cy, cw, "ATTACK PATHS", COLOR_RED, phdr, COLOR_RED);
            cy += 18;
            Rectangle pr = {(float)cx, (float)cy, (float)cw, (float)(ph - 18)};
            DrawRectangleRounded(pr, 0.08f, 4, (Color){28, 14, 16, 235});
            DrawRectangleRoundedLinesEx(pr, 0.08f, 4, 1.0f, ui_alpha(COLOR_RED, 165));
            int py = cy + 5;
            for (int pi = 0; pi < max_show; pi++) {
                char chain[192] = "";
                size_t off = 0;
                for (int hi = 0; hi < paths[pi].hop_count && off + 20 < sizeof(chain); hi++) {
                    off += (size_t)snprintf(chain + off, sizeof(chain) - off, "%s%s",
                                            hi > 0 ? " -> " : "", paths[pi].hops[hi]);
                }
                ui_clip_text(cx + 8, py, 7, COLOR_TEXT, cw - 16, chain);
                const char *kcl = (paths[pi].killchain >= 3) ? "C2/EXFIL"
                                : (paths[pi].killchain == 2 ? "LATERAL" : "RECON");
                char subp[144];
                snprintf(subp, sizeof(subp), "%s · %.1f · %.96s",
                         kcl, paths[pi].max_score, paths[pi].summary);
                ui_clip_text(cx + 8, py + 13, 7, COLOR_RED, cw - 16, subp);
                py += 30;
            }
            cy += (ph - 18) + 8;
        }
    }

    int idxs[ATLAS_MAX_NODES];
    int match_n = 0;
    for (int i = 0; i < g->node_count; i++) {
        if (at_ov_matches(&g->nodes[i])) idxs[match_n++] = i;
    }

    char dhdr[36];
    snprintf(dhdr, sizeof(dhdr), "%d/%d · click to focus", match_n, g->node_count);
    ui_section_header(cx, cy, cw, "NODES", COLOR_SOFT_ORANGE, dhdr, COLOR_TEXT_DIM);
    cy += 18;

    int has_q = (g_ov_search[0] != '\0');
    int clr_w = has_q ? 22 : 0;
    Rectangle sbox = {(float)cx, (float)cy, (float)(cw - (has_q ? clr_w + 4 : 0)), 22};
    if (GuiTextBox(sbox, g_ov_search, (int)sizeof(g_ov_search), g_ov_search_edit)) {
        g_ov_search_edit = !g_ov_search_edit;
    }
    if (!g_ov_search_edit && !g_ov_search[0]) {
        DrawTextC("Filter IP, domain, org...", cx + 6, cy + 6, 7, COLOR_TEXT_DIM);
    }
    if (has_q) {
        if (ui_action_btn((Rectangle){(float)(cx + cw - clr_w), (float)cy, (float)clr_w, 22},
                          "x", COLOR_TEXT_DIM, 1, 9)) {
            g_ov_search[0] = '\0';
            g_ov_scroll = 0.0f;
        }
    }
    cy += 27;

    static const char *cat_lbls[5] = { "ALL", "THREAT", "MITM", "BLOCK", "EXT" };
    Color cat_cols[5] = { COLOR_TEXT_SEC, COLOR_RED, COLOR_ACCENT2, COLOR_ORANGE, COLOR_SOFT_ORANGE };
    {
        int fx = cx;
        for (int c = 0; c < 5; c++) {
            int w0 = ui_text_w(cat_lbls[c], 7) + 12;
            if (fx + w0 > cx + cw) w0 = (cx + cw) - fx;
            if (w0 < 24) break;
            if (ui_toggle_chip((Rectangle){(float)fx, (float)cy, (float)w0, 20},
                               cat_lbls[c], g_ov_cat == c, cat_cols[c], 1, 7)) {
                g_ov_cat = c;
                g_ov_scroll = 0.0f;
                if (c == 4 && !g_at_show_ext) g_at_show_ext = 1;
            }
            fx += w0 + 4;
        }
    }
    cy += 26;

    int list_h = (ry + rh - 10) - cy;
    if (list_h < 42) return;
    Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(lr, 0.04f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, 0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    const int row_h = 28;
    float content_h = (float)(match_n * row_h + 6);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_ov_scroll -= w * 30.0f;
    }
    if (g_ov_scroll < 0.0f) g_ov_scroll = 0.0f;
    if (g_ov_scroll > max_sc) g_ov_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 8) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    if (match_n == 0) {
        DrawTextC("No nodes match the filter.", cx + 10, cy + 12, 8, COLOR_TEXT_DIM);
    }
    for (int k = 0; k < match_n; k++) {
        const AtlasNode *nd = &g->nodes[idxs[k]];
        int y = cy + 3 + k * row_h - (int)g_ov_scroll;
        if (y + row_h < cy || y > cy + list_h) continue;
        Rectangle rr = {(float)(cx + 3), (float)y, (float)(sc_w - 4), (float)(row_h - 2)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), lr);
        if (hov) DrawRectangleRounded(rr, 0.18f, 4, COLOR_PANEL_HOVER);

        Color acc = at_node_accent(nd);
        DrawCircle(cx + 11, y + row_h / 2 - 1, 3.0f, acc);

        char rinfo[24];
        Color rc = COLOR_TEXT_DIM;
        if (nd->is_blocked) {
            snprintf(rinfo, sizeof(rinfo), nd->kind == ATLAS_NODE_EXTERNAL ? "BLOCK" : "CUT");
            rc = COLOR_RED;
        } else if (nd->risk_score > 0) {
            snprintf(rinfo, sizeof(rinfo), "R:%d", nd->risk_score);
            rc = (nd->risk_score >= 60) ? COLOR_RED : (nd->risk_score >= 30 ? COLOR_ORANGE : COLOR_ACCENT2);
        } else if (nd->bps_in + nd->bps_out > 10.0f) {
            at_fmt_rate(nd->bps_in + nd->bps_out, rinfo, sizeof(rinfo));
        } else if (nd->kind == ATLAS_NODE_EXTERNAL && nd->service_hint[0]) {
            snprintf(rinfo, sizeof(rinfo), "%.10s", nd->service_hint);
            rc = COLOR_GREEN;
        } else {
            snprintf(rinfo, sizeof(rinfo), "%s",
                     nd->is_gateway ? "GW" : (nd->is_local ? "LOCAL" : (nd->kind == ATLAS_NODE_SERVER ? "SRV" : "")));
        }
        int rw_txt = rinfo[0] ? (ui_text_w(rinfo, 7) + 8) : 0;

        char lbl[96];
        if (nd->kind == ATLAS_NODE_WAN) {
            snprintf(lbl, sizeof(lbl), "INTERNET / WAN");
        } else if (nd->kind == ATLAS_NODE_EXTERNAL) {
            snprintf(lbl, sizeof(lbl), "%.60s", nd->label[0] ? nd->label : nd->ip);
        } else if (nd->hostname[0]) {
            snprintf(lbl, sizeof(lbl), "%.32s · %.36s", nd->ip, nd->hostname);
        } else {
            snprintf(lbl, sizeof(lbl), "%.44s", nd->ip);
        }

        ui_clip_text(cx + 20, y + 7, 8, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                     sc_w - 28 - rw_txt, lbl);
        if (rinfo[0]) {
            DrawTextC(rinfo, cx + sc_w - rw_txt + 2, y + 8, 7, rc);
        }

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            at_select_and_focus(nd);
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 6), (float)(cy + 2), 5.0f,
                              (float)(list_h - 4), content_h, &g_ov_scroll);
    }
}

/* ===== Kaydirilabilir Denetci Yardimcilari ===== */
static int at_btn_in_scroll(Rectangle r, Rectangle clip_body, const char *label,
                            Color accent, int enabled, int font_sz) {
    int in_clip = CheckCollisionPointRec(GetMousePosition(), clip_body);
    /* Buton gorunur alan disindaysa etkilesime girme */
    int visible = (r.y + r.height > clip_body.y && r.y < clip_body.y + clip_body.height);
    if (!visible) return 0;
    int clicked = ui_action_btn(r, label, accent, enabled, font_sz);
    return (clicked && in_clip);
}

static void at_kv_row(int x, int y, int w, int kw, const char *k,
                      const char *v, Color vc) {
    DrawTextC(k, x, y, 7, COLOR_TEXT_DIM);
    ui_clip_text(x + kw, y, 7, vc, w - kw, (v && v[0]) ? v : "-");
}

/* ===== View A: Dis Hedef Denetcisi (ATLAS_NODE_EXTERNAL) ===== */
static int at_draw_ext_inspector_body(int cx, int y, int cw, Rectangle clip_body,
                                      const AtlasGraph *g, const AtlasNode *nd) {
    Color acc = at_node_accent(nd);

    int id_h = 104;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)id_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)id_h},
                                0.06f, 5, 1.0f, ui_alpha(acc, 160));
    DrawCircle(cx + 11, y + 14, 3.5f, acc);
    int b_off = 0;
    if (nd->is_blocked) {
        int bw = ui_text_w("BLOCKED", 7) + 12;
        ui_pill_badge(cx + cw - bw - 6, y + 6, "BLOCKED", 7, COLOR_RED);
        b_off = bw + 8;
    }
    ui_clip_text(cx + 20, y + 8, 10, COLOR_TEXT, cw - 28 - b_off,
                 nd->resolved_domain[0] ? nd->resolved_domain : (nd->label[0] ? nd->label : nd->ip));

    at_kv_row(cx + 10, y + 28, cw - 20, 56, "IP:",
              nd->ip[0] ? nd->ip : "Unresolved", COLOR_TEXT_SEC);
    at_kv_row(cx + 10, y + 45, cw - 20, 56, "Org:",
              nd->org_name[0] ? nd->org_name : "Unknown",
              nd->org_name[0] ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    at_kv_row(cx + 10, y + 62, cw - 20, 56, "rDNS:",
              nd->ptr_host[0] ? nd->ptr_host : "No PTR record",
              nd->ptr_host[0] ? COLOR_GREEN : COLOR_TEXT_DIM);

    char pstr[64] = "";
    if (nd->service_hint[0]) snprintf(pstr, sizeof(pstr), "%.24s", nd->service_hint);
    for (int i = 0; i < nd->dst_port_count; i++) {
        size_t len = strlen(pstr);
        snprintf(pstr + len, sizeof(pstr) - len, "%s%d", len ? ", " : "", nd->dst_ports[i]);
    }
    at_kv_row(cx + 10, y + 79, cw - 20, 56, "Service:",
              pstr[0] ? pstr : "-", COLOR_SOFT_ORANGE);
    y += id_h + 12;

    const char *geo_hint = (nd->geo_state == 2) ? "READY"
                           : (nd->geo_state == 1 ? "QUERYING"
                              : (nd->geo_state == -1 ? "ERROR" : "ON DEMAND"));
    Color geo_hc = (nd->geo_state == 2) ? COLOR_GREEN
                   : (nd->geo_state == 1 ? COLOR_ACCENT2
                      : (nd->geo_state == -1 ? COLOR_RED : COLOR_TEXT_DIM));
    ui_section_header(cx, y, cw, "GEOIP / ASN", COLOR_ACCENT2, geo_hint, geo_hc);
    y += 17;

    int geo_h = (nd->geo_state == 2) ? 90 : 58;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)geo_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)geo_h},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    if (nd->geo_state == 2) {
        char loc[96];
        snprintf(loc, sizeof(loc), "%.38s%s%.38s",
                 nd->geo_country[0] ? nd->geo_country : "-",
                 nd->geo_city[0] ? " · " : "", nd->geo_city);
        at_kv_row(cx + 8, y + 8, cw - 16, 48, "Loc:", loc, COLOR_TEXT);
        at_kv_row(cx + 8, y + 25, cw - 16, 48, "ISP:", nd->geo_isp, COLOR_TEXT_SEC);
        at_kv_row(cx + 8, y + 42, cw - 16, 48, "ASN:", nd->geo_asn, COLOR_ACCENT2);
    } else if (nd->geo_state == 1) {
        DrawTextC("Querying external GeoIP/ASN...", cx + 8, y + 9, 7, COLOR_ACCENT2);
    } else if (nd->geo_state == -1) {
        DrawTextC("Lookup failed or timed out.", cx + 8, y + 9, 7, COLOR_RED);
    } else {
        DrawTextC("Runs external ip-api.com lookup on click.", cx + 8, y + 9, 7, COLOR_TEXT_DIM);
    }
    int can_geo = (at_is_ipv4_str(nd->ip) && nd->geo_state != 1);
    const char *geo_btn = (nd->geo_state == 2) ? "REFRESH GEOIP"
                          : (nd->geo_state == 1 ? "QUERYING..." : "LOOKUP GEOIP / ASN");
    int gbw = ui_text_w(geo_btn, 7) + 20;
    if (gbw > cw - 16) gbw = cw - 16;
    if (at_btn_in_scroll((Rectangle){(float)(cx + 8), (float)(y + geo_h - 28), (float)gbw, 22},
                         clip_body, geo_btn, COLOR_ACCENT2, can_geo, 7)) {
        atlas_request_geoip(nd->ip);
    }
    y += geo_h + 12;

    ui_section_header(cx, y, cw, "LIVE TRAFFIC", COLOR_SOFT_ORANGE,
                      nd->dominant_proto[0] ? nd->dominant_proto : "-",
                      proto_color(nd->dominant_proto));
    y += 17;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, 50},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, 50},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    char r_in[24], b_tot[24], t_last[16];
    at_fmt_rate(nd->bps_in, r_in, sizeof(r_in));
    at_fmt_bytes(nd->rx_bytes + nd->tx_bytes, b_tot, sizeof(b_tot));
    at_fmt_hms(nd->last_seen, t_last, sizeof(t_last));
    DrawTextC("Rate:", cx + 8, y + 8, 7, COLOR_TEXT_DIM);
    DrawTextC(r_in, cx + 44, y + 8, 8, COLOR_GREEN);
    DrawTextC("Total:", cx + cw / 2, y + 8, 7, COLOR_TEXT_DIM);
    DrawTextC(b_tot, cx + cw / 2 + 42, y + 8, 8, COLOR_TEXT);
    char pinfo[80];
    snprintf(pinfo, sizeof(pinfo), "%llu pkt · %.1f pkt/s · Last: %s",
             (unsigned long long)(nd->rx_pkts + nd->tx_pkts), nd->pps, t_last);
    ui_clip_text(cx + 8, y + 29, 7, COLOR_TEXT_SEC, cw - 16, pinfo);
    y += 60;

    char pcnt[24];
    snprintf(pcnt, sizeof(pcnt), "%d hosts", nd->ext_lan_peer_count);
    ui_section_header(cx, y, cw, "CONNECTED LAN HOSTS", COLOR_GREEN, pcnt, COLOR_TEXT_DIM);
    y += 17;
    int peers_h = (nd->ext_lan_peer_count > 0) ? (8 + nd->ext_lan_peer_count * 24) : 32;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)peers_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)peers_h},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    if (nd->ext_lan_peer_count == 0) {
        DrawTextC("No LAN clients recorded yet.", cx + 8, y + 10, 7, COLOR_TEXT_DIM);
    } else {
        for (int i = 0; i < nd->ext_lan_peer_count; i++) {
            const char *lip = nd->ext_lan_peers[i];
            const AtlasNode *lnd = at_find_by_ip(g, lip);
            int ry0 = y + 4 + i * 24;
            Rectangle pr = {(float)(cx + 4), (float)ry0, (float)(cw - 8), 22};
            int hov = CheckCollisionPointRec(GetMousePosition(), pr) &&
                      CheckCollisionPointRec(GetMousePosition(), clip_body);
            if (hov) DrawRectangleRounded(pr, 0.2f, 4, COLOR_PANEL_HOVER);
            Color dc = lnd ? at_node_accent(lnd) : COLOR_TEXT_DIM;
            DrawCircle(cx + 12, ry0 + 11, 2.8f, dc);
            char plbl[96];
            if (lnd && lnd->hostname[0])
                snprintf(plbl, sizeof(plbl), "%.28s · %.36s", lip, lnd->hostname);
            else if (lnd && lnd->device_type[0])
                snprintf(plbl, sizeof(plbl), "%.28s · %.32s", lip, lnd->device_type);
            else
                snprintf(plbl, sizeof(plbl), "%.40s", lip);
            ui_clip_text(cx + 20, ry0 + 6, 7, hov ? COLOR_TEXT : COLOR_TEXT_SEC, cw - 40, plbl);
            if (lnd) DrawTextC("->", cx + cw - 20, ry0 + 6, 7, hov ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
            if (hov && lnd && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                at_select_and_focus(lnd);
            }
        }
    }
    y += peers_h + 12;

    ui_section_header(cx, y, cw, "QUICK ACTIONS", COLOR_ACCENT, "", COLOR_TEXT_DIM);
    y += 17;
    const char *blk_target = nd->resolved_domain[0] ? nd->resolved_domain : nd->ip;
    int can_blk = (blk_target && blk_target[0] != '\0');
    const char *blbl = nd->is_blocked ? "UNBLOCK IN ARBITER" : "BLOCK IN ARBITER (ALL LAN)";
    int blw = ui_text_w(blbl, 7) + 20;
    if (blw > cw) blw = cw;
    if (at_btn_in_scroll((Rectangle){(float)cx, (float)y, (float)blw, 24}, clip_body,
                         blbl, nd->is_blocked ? COLOR_GREEN : COLOR_RED, can_blk, 7)) {
        if (nd->is_blocked) {
            arbiter_unblock_observed("*", blk_target);
            int idx = arbiter_find_rule("*", blk_target);
            if (idx >= 0) arbiter_remove_rule(idx);
            arbiter_fw_unblock_domain("*", blk_target);
            if (nd->ip[0] && strcmp(nd->ip, blk_target) != 0) {
                arbiter_unblock_observed("*", nd->ip);
                int idx2 = arbiter_find_rule("*", nd->ip);
                if (idx2 >= 0) arbiter_remove_rule(idx2);
                arbiter_fw_unblock_domain("*", nd->ip);
            }
            mon_notice_set("Removed ARBITER block for external host.");
        } else {
            arbiter_set_enabled(1);
            arbiter_add_rule("*", blk_target, ARB_MODE_BOTH);
            arbiter_fw_prime("*", blk_target);
            if (nd->ip[0] && at_is_ipv4_str(nd->ip)) {
                arbiter_fw_block_ip("*", nd->ip, "*", blk_target);
            }
            mon_notice_set("Applied ARBITER LAN-wide block.");
        }
    }
    y += 29;

    int sf_w = ui_text_w("FILTER IN SIPHON", 7) + 18;
    int fo_w = ui_text_w("FOCUS 3D", 7) + 18;
    if (at_btn_in_scroll((Rectangle){(float)cx, (float)y, (float)sf_w, 24}, clip_body,
                         "FILTER IN SIPHON", COLOR_SOFT_ORANGE, can_blk, 7)) {
        gui_siphon_filter_ip(nd->ip[0] ? nd->ip : blk_target);
    }
    if (at_btn_in_scroll((Rectangle){(float)(cx + sf_w + 6), (float)y, (float)fo_w, 24}, clip_body,
                         "FOCUS 3D", COLOR_TEXT_SEC, 1, 7)) {
        at_focus_node(nd);
    }
    y += 28;
    return y;
}

/* ===== View B: WAN Denetcisi (ATLAS_NODE_WAN) ===== */
static int at_draw_wan_inspector_body(int cx, int y, int cw, Rectangle clip_body,
                                      const AtlasGraph *g, const AtlasNode *nd) {
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, 74},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, 74},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_GREEN, 160));
    DrawCircle(cx + 11, y + 14, 3.5f, COLOR_GREEN);
    DrawTextC("INTERNET / WAN", cx + 20, y + 8, 10, COLOR_TEXT);
    char rin[24], btot[24], arbs[32];
    at_fmt_rate(nd->bps_in, rin, sizeof(rin));
    at_fmt_bytes(nd->rx_bytes + nd->tx_bytes, btot, sizeof(btot));
    snprintf(arbs, sizeof(arbs), "%lu blocks", g->arb_total_hits);
    at_kv_row(cx + 10, y + 27, cw - 20, 68, "Live Rate:", rin, COLOR_GREEN);
    at_kv_row(cx + 10, y + 42, cw - 20, 68, "Total:", btot, COLOR_TEXT_SEC);
    at_kv_row(cx + 10, y + 57, cw - 20, 68, "ARBITER:", arbs,
              g->arb_total_hits > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    y += 84;

    char ehdr[24];
    snprintf(ehdr, sizeof(ehdr), "%d targets", g->ext_count);
    ui_section_header(cx, y, cw, "TOP EXTERNAL DESTINATIONS", COLOR_SOFT_ORANGE, ehdr, COLOR_TEXT_DIM);
    y += 17;
    if (!g_at_show_ext) {
        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, 54},
                             0.06f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, 54},
                                    0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
        DrawTextC("External hosts are hidden in 3D view.", cx + 8, y + 8, 7, COLOR_TEXT_DIM);
        int ew = ui_text_w("SHOW EXTERNAL", 7) + 20;
        if (ew > cw - 16) ew = cw - 16;
        if (at_btn_in_scroll((Rectangle){(float)(cx + 8), (float)(y + 26), (float)ew, 22},
                             clip_body, "SHOW EXTERNAL", COLOR_SOFT_ORANGE, 1, 7)) {
            g_at_show_ext = 1;
        }
        y += 64;
    } else {
        int ext_idxs[ATLAS_MAX_EXT];
        int en = 0;
        for (int i = 0; i < g->node_count && en < ATLAS_MAX_EXT; i++) {
            if (g->nodes[i].kind == ATLAS_NODE_EXTERNAL) ext_idxs[en++] = i;
        }
        int eh = (en > 0) ? (8 + en * 24) : 32;
        DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)eh},
                             0.06f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)eh},
                                    0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
        if (en == 0) {
            DrawTextC("No external traffic captured yet.", cx + 8, y + 10, 7, COLOR_TEXT_DIM);
        } else {
            for (int k = 0; k < en; k++) {
                const AtlasNode *enode = &g->nodes[ext_idxs[k]];
                int ry0 = y + 4 + k * 24;
                Rectangle pr = {(float)(cx + 4), (float)ry0, (float)(cw - 8), 22};
                int hov = CheckCollisionPointRec(GetMousePosition(), pr) &&
                          CheckCollisionPointRec(GetMousePosition(), clip_body);
                if (hov) DrawRectangleRounded(pr, 0.2f, 4, COLOR_PANEL_HOVER);
                DrawCircle(cx + 12, ry0 + 11, 2.8f, at_node_accent(enode));
                char rt[20];
                if (enode->is_blocked) snprintf(rt, sizeof(rt), "BLOCK");
                else if (enode->bps_in > 5.0f) at_fmt_rate(enode->bps_in, rt, sizeof(rt));
                else at_fmt_bytes(enode->rx_bytes + enode->tx_bytes, rt, sizeof(rt));
                int rtw = ui_text_w(rt, 7) + 8;
                ui_clip_text(cx + 20, ry0 + 6, 7, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                             cw - 28 - rtw, enode->label[0] ? enode->label : enode->ip);
                DrawTextC(rt, cx + cw - rtw, ry0 + 6, 7,
                          enode->is_blocked ? COLOR_RED : COLOR_TEXT_DIM);
                if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                    at_select_and_focus(enode);
                }
            }
        }
        y += eh + 12;
    }

    ui_section_header(cx, y, cw, "TOP LAN TALKERS", COLOR_ACCENT2, "Top 5", COLOR_TEXT_DIM);
    y += 17;
    int top_lan[5];
    int tn = 0;
    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *c = &g->nodes[i];
        if (c->kind == ATLAS_NODE_WAN || c->kind == ATLAS_NODE_EXTERNAL || c->is_gateway) continue;
        if (c->rx_bytes + c->tx_bytes == 0 && c->bps_in + c->bps_out < 1.0f) continue;
        int pos = tn;
        double score = (double)(c->bps_in + c->bps_out) * 100.0 + (double)(c->rx_bytes + c->tx_bytes);
        while (pos > 0) {
            const AtlasNode *p = &g->nodes[top_lan[pos - 1]];
            double pscore = (double)(p->bps_in + p->bps_out) * 100.0 + (double)(p->rx_bytes + p->tx_bytes);
            if (pscore >= score) break;
            if (pos < 5) top_lan[pos] = top_lan[pos - 1];
            pos--;
        }
        if (pos < 5) {
            top_lan[pos] = i;
            if (tn < 5) tn++;
        }
    }
    int lh = (tn > 0) ? (8 + tn * 24) : 32;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)lh},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)lh},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    if (tn == 0) {
        DrawTextC("No active LAN traffic yet.", cx + 8, y + 10, 7, COLOR_TEXT_DIM);
    } else {
        for (int k = 0; k < tn; k++) {
            const AtlasNode *ln = &g->nodes[top_lan[k]];
            int ry0 = y + 4 + k * 24;
            Rectangle pr = {(float)(cx + 4), (float)ry0, (float)(cw - 8), 22};
            int hov = CheckCollisionPointRec(GetMousePosition(), pr) &&
                      CheckCollisionPointRec(GetMousePosition(), clip_body);
            if (hov) DrawRectangleRounded(pr, 0.2f, 4, COLOR_PANEL_HOVER);
            DrawCircle(cx + 12, ry0 + 11, 2.8f, at_node_accent(ln));
            char rt[20];
            if (ln->bps_in + ln->bps_out > 5.0f) at_fmt_rate(ln->bps_in + ln->bps_out, rt, sizeof(rt));
            else at_fmt_bytes(ln->rx_bytes + ln->tx_bytes, rt, sizeof(rt));
            int rtw = ui_text_w(rt, 7) + 8;
            ui_clip_text(cx + 20, ry0 + 6, 7, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                         cw - 28 - rtw, ln->ip);
            DrawTextC(rt, cx + cw - rtw, ry0 + 6, 7, COLOR_TEXT_DIM);
            if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                at_select_and_focus(ln);
            }
        }
    }
    y += lh + 12;

    {
        int fw = ui_text_w("FOCUS 3D NODE", 7) + 20;
        if (fw > cw) fw = cw;
        if (at_btn_in_scroll((Rectangle){(float)cx, (float)y, (float)fw, 24}, clip_body,
                             "FOCUS 3D NODE", COLOR_TEXT_SEC, 1, 7)) {
            at_focus_node(nd);
        }
    }
    y += 28;
    return y;
}

/* ===== View C: Derin LAN Dugum Denetcisi ===== */
typedef struct {
    int   peer_idx;
    float bps;
    uint64_t bytes;
    char  proto[16];
    int   is_attack;
    int   is_blocked;
} AtPeerRow;

static int at_draw_lan_inspector_body(int cx, int y, int cw, Rectangle clip_body,
                                      const AtlasGraph *g, int sel_idx, const AtlasNode *nd) {
    Color acc = at_node_accent(nd);

    int has_host = (nd->hostname[0] != '\0');
    int id_h = has_host ? 108 : 92;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)id_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)id_h},
                                0.06f, 5, 1.0f, ui_alpha(acc, 155));
    DrawCircle(cx + 11, y + 14, 3.5f, acc);
    ui_clip_text(cx + 20, y + 8, 10, COLOR_TEXT, cw - 28, nd->ip);
    ui_clip_text(cx + 10, y + 26, 8, COLOR_TEXT_SEC, cw - 20, nd->device_type);

    int ty = y + 41;
    if (nd->mac[0]) {
        char mv[160];
        snprintf(mv, sizeof(mv), "%.24s%s%.96s", nd->mac,
                 nd->vendor[0] ? " · " : "", nd->vendor);
        ui_clip_text(cx + 10, ty, 7, COLOR_TEXT_DIM, cw - 20, mv);
        ty += 15;
    }
    if (has_host) {
        char hn[112];
        snprintf(hn, sizeof(hn), "Host: %.80s", nd->hostname);
        ui_clip_text(cx + 10, ty, 7, COLOR_ACCENT2, cw - 20, hn);
        ty += 15;
    }
    char t1[16], t2[16], tline[64];
    at_fmt_hms(nd->discovered_at, t1, sizeof(t1));
    at_fmt_hms(nd->last_seen, t2, sizeof(t2));
    snprintf(tline, sizeof(tline), "First: %s · Last: %s", t1, t2);
    ui_clip_text(cx + 10, ty, 7, COLOR_TEXT_DIM, cw - 20, tline);

    int ry_bar = y + id_h - 17;
    Color rc = nd->risk_score >= 70 ? COLOR_RED
               : (nd->risk_score >= 35 ? COLOR_ORANGE : COLOR_GREEN);
    char rlbl[24];
    snprintf(rlbl, sizeof(rlbl), "RISK %d/100", nd->risk_score);
    DrawTextC(rlbl, cx + 10, ry_bar, 7, rc);
    float bar_x = (float)(cx + 76);
    float bar_w = (float)(cw - 86);
    DrawRectangleRounded((Rectangle){bar_x, (float)(ry_bar + 3), bar_w, 5}, 0.5f, 4,
                         (Color){16, 16, 18, 220});
    if (nd->risk_score > 0) {
        float fw = bar_w * ((float)nd->risk_score / 100.0f);
        if (fw < 4.0f) fw = 4.0f;
        DrawRectangleRounded((Rectangle){bar_x, (float)(ry_bar + 3), fw, 5}, 0.5f, 4, rc);
    }
    y += id_h + 12;

    ui_section_header(cx, y, cw, "LIVE TRAFFIC", COLOR_ACCENT2,
                      nd->dominant_proto[0] ? nd->dominant_proto : "-",
                      proto_color(nd->dominant_proto));
    y += 17;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, 48},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, 48},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    char r_in[24], r_out[24], b_tot[24];
    at_fmt_rate(nd->bps_in, r_in, sizeof(r_in));
    at_fmt_rate(nd->bps_out, r_out, sizeof(r_out));
    at_fmt_bytes(nd->rx_bytes + nd->tx_bytes, b_tot, sizeof(b_tot));
    DrawTextC("RX:", cx + 8, y + 8, 7, COLOR_TEXT_DIM);
    DrawTextC(r_in, cx + 30, y + 8, 8, COLOR_GREEN);
    DrawTextC("TX:", cx + cw / 2, y + 8, 7, COLOR_TEXT_DIM);
    DrawTextC(r_out, cx + cw / 2 + 22, y + 8, 8, COLOR_SOFT_ORANGE);
    char pinfo[80];
    snprintf(pinfo, sizeof(pinfo), "Total: %s · %.1f pkt/s · %d peers",
             b_tot, nd->pps, nd->peer_count);
    ui_clip_text(cx + 8, y + 28, 7, COLOR_TEXT_SEC, cw - 16, pinfo);
    y += 58;

    const char *aeg_hint = nd->aegis_active_count > 0 ? "RESPONSE ACTIVE"
                           : (nd->aegis_protected ? "PROTECTED" : "MONITORED");
    Color aeg_hc = nd->aegis_active_count > 0 ? COLOR_ORANGE
                   : (nd->aegis_protected ? COLOR_GREEN : COLOR_TEXT_DIM);
    ui_section_header(cx, y, cw, "AEGIS · DEFENSE", COLOR_ACCENT, aeg_hint, aeg_hc);
    y += 17;
    int aeg_rows = 1 + (nd->aegis_active_count > 0 ? 1 : 0) + (nd->aegis_pending_count > 0 ? 1 : 0);
    int aeg_h = 16 + aeg_rows * 17;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)aeg_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)aeg_h},
                                0.06f, 5, 1.0f,
                                ui_alpha(nd->aegis_active_count > 0 ? COLOR_ORANGE : COLOR_BORDER, 145));
    int ay = y + 8;
    if (nd->aegis_protected) {
        ui_clip_text(cx + 8, ay, 7, COLOR_GREEN, cw - 16,
                     "Safelist / System protected (exempt from auto-block)");
    } else {
        char st[72];
        snprintf(st, sizeof(st), "State: %s",
                 nd->is_blocked ? "ARP CUT"
                 : (nd->is_mitm_target ? "MITM MONITORED"
                    : (nd->is_monitored ? "ON WATCHLIST" : "NORMAL")));
        ui_clip_text(cx + 8, ay, 7, acc, cw - 16, st);
    }
    ay += 17;
    if (nd->aegis_active_count > 0) {
        char ttl_s[20], aln[72];
        at_fmt_ttl(nd->aegis_ttl_rem_sec, ttl_s, sizeof(ttl_s));
        snprintf(aln, sizeof(aln), "Active actions: %d · TTL left: %s",
                 nd->aegis_active_count, ttl_s);
        ui_clip_text(cx + 8, ay, 7, COLOR_ORANGE, cw - 16, aln);
        ay += 17;
    }
    if (nd->aegis_pending_count > 0) {
        char pln[64];
        snprintf(pln, sizeof(pln), "Pending approvals: %d", nd->aegis_pending_count);
        ui_clip_text(cx + 8, ay, 7, COLOR_ACCENT2, cw - 16, pln);
    }
    y += aeg_h + 12;

    ui_section_header(cx, y, cw, "WARDEN · IDS", COLOR_RED,
                      nd->alert_count > 0 ? "ALERTS" : "CLEAN",
                      nd->alert_count > 0 ? COLOR_RED : COLOR_GREEN);
    y += 17;
    char flg[96];
    at_fmt_ids_flags(nd->ids_flags, flg, sizeof(flg));
    int w_h = 30 + (flg[0] ? 16 : 0) + (nd->top_alert_count > 0 ? (16 + nd->top_alert_count * 16) : 0);
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)w_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)w_h},
                                0.06f, 5, 1.0f,
                                ui_alpha(nd->alert_count > 0 ? COLOR_RED : COLOR_BORDER, 140));
    int wy = y + 8;
    char wline[96];
    snprintf(wline, sizeof(wline), "Attack: %u · Victim: %u · %d alerts",
             nd->attack_score, nd->victim_score, nd->alert_count);
    ui_clip_text(cx + 8, wy, 7, nd->alert_count > 0 ? COLOR_TEXT : COLOR_TEXT_SEC, cw - 16, wline);
    wy += 16;
    if (flg[0]) {
        ui_clip_text(cx + 8, wy, 7, COLOR_ORANGE, cw - 16, flg);
        wy += 16;
    }
    if (nd->top_alert_count > 0) {
        DrawTextC("RECENT SIGNATURES:", cx + 8, wy, 7, COLOR_TEXT_DIM);
        wy += 15;
        for (int a = 0; a < nd->top_alert_count; a++) {
            ui_clip_text(cx + 12, wy, 7, COLOR_RED, cw - 20, nd->top_alerts[a]);
            wy += 16;
        }
    }
    y += w_h + 12;

    char shint[28];
    if (nd->sonar_scanning) snprintf(shint, sizeof(shint), "SCANNING");
    else if (nd->vuln_count > 0) snprintf(shint, sizeof(shint), "%d CVE · %.1f", nd->vuln_count, nd->max_cvss);
    else if (nd->open_ports > 0) snprintf(shint, sizeof(shint), "%d OPEN PORTS", nd->open_ports);
    else snprintf(shint, sizeof(shint), "UNSCANNED");
    ui_section_header(cx, y, cw, "SONAR · SERVICES & CVES", COLOR_ACCENT2, shint,
                      nd->vuln_count > 0 ? COLOR_ORANGE : (nd->open_ports > 0 ? COLOR_GREEN : COLOR_TEXT_DIM));
    y += 17;

    int port_lines = 0;
    if (nd->open_port_list_n > 0) {
        port_lines = 1;
        int px = 0;
        for (int i = 0; i < nd->open_port_list_n; i++) {
            int pw = ui_text_w(nd->open_port_list[i], 7) + 14;
            if (px > 0 && px + pw > cw - 16) { port_lines++; px = 0; }
            px += pw + 4;
        }
    }
    int s_h = 30 + (nd->os_guess[0] ? 16 : 0) + (port_lines > 0 ? (8 + port_lines * 20) : 0);
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)s_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)s_h},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int sy = y + 8;
    char sline[96];
    if (nd->sonar_scanning)
        snprintf(sline, sizeof(sline), "Active scan running (%d open ports)", nd->open_ports);
    else if (nd->open_ports > 0 || nd->vuln_count > 0)
        snprintf(sline, sizeof(sline), "%d open ports · %d CVEs (%d critical)",
                 nd->open_ports, nd->vuln_count, nd->crit_vulns);
    else
        snprintf(sline, sizeof(sline), "No SONAR scan recorded yet.");
    ui_clip_text(cx + 8, sy, 7, COLOR_TEXT_SEC, cw - 16, sline);
    sy += 16;
    if (nd->os_guess[0]) {
        at_kv_row(cx + 8, sy, cw - 16, 30, "OS:", nd->os_guess, COLOR_TEXT);
        sy += 16;
    }
    if (nd->open_port_list_n > 0) {
        sy += 3;
        int px = cx + 8;
        for (int i = 0; i < nd->open_port_list_n; i++) {
            int pw = ui_text_w(nd->open_port_list[i], 7) + 12;
            if (px > cx + 8 && px + pw > cx + cw - 8) {
                px = cx + 8;
                sy += 20;
            }
            px += ui_pill_badge(px, sy, nd->open_port_list[i], 7, COLOR_SOFT_ORANGE) + 4;
        }
    }
    y += s_h + 12;

    char ahint[28];
    if (nd->is_rate_limited) snprintf(ahint, sizeof(ahint), "%d/%d kbps", nd->rl_down_kbps, nd->rl_up_kbps);
    else if (nd->arb_rule_count > 0) snprintf(ahint, sizeof(ahint), "%d RULES", nd->arb_rule_count);
    else snprintf(ahint, sizeof(ahint), "OPEN");
    ui_section_header(cx, y, cw, "ARBITER · POLICY", COLOR_SOFT_ORANGE, ahint,
                      (nd->is_rate_limited || nd->arb_rule_count > 0) ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    y += 17;
    int arb_h = 30 + (nd->top_domain_count > 0 ? (16 + nd->top_domain_count * 16) : 0);
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)arb_h},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)arb_h},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int by = y + 8;
    char aline[96];
    if (nd->is_rate_limited)
        snprintf(aline, sizeof(aline), "%d rules · %lu blocks · Limit: %d/%d kbps",
                 nd->arb_rule_count, nd->arb_hits, nd->rl_down_kbps, nd->rl_up_kbps);
    else
        snprintf(aline, sizeof(aline), "%d rules · %lu blocks",
                 nd->arb_rule_count, nd->arb_hits);
    ui_clip_text(cx + 8, by, 7, COLOR_TEXT_SEC, cw - 16, aline);
    by += 16;
    if (nd->top_domain_count > 0) {
        DrawTextC("RECENT DOMAINS:", cx + 8, by, 7, COLOR_TEXT_DIM);
        by += 15;
        for (int d = 0; d < nd->top_domain_count; d++) {
            ui_clip_text(cx + 12, by, 7, COLOR_GREEN, cw - 20, nd->top_domains[d]);
            by += 16;
        }
    }
    y += arb_h + 12;

    /* 7. Aktif Baglantilar (Peers - tiklanabilir) */
    AtPeerRow peers[8];
    int pn = 0;
    for (int i = 0; i < g->edge_count; i++) {
        const AtlasEdge *e = &g->edges[i];
        int other = -1;
        if (e->src == sel_idx) other = e->dst;
        else if (e->dst == sel_idx) other = e->src;
        else continue;
        if (other < 0 || other >= g->node_count || other == sel_idx) continue;

        /* Tekrar ekleme */
        int dup = 0;
        for (int k = 0; k < pn; k++) {
            if (peers[k].peer_idx == other) {
                peers[k].bps += e->bps;
                peers[k].bytes += e->bytes_total;
                if (e->is_attack) peers[k].is_attack = 1;
                dup = 1;
                break;
            }
        }
        if (dup) continue;

        double score = (double)e->bps * 100.0 + (double)e->bytes_total + (e->is_attack ? 1e12 : 0.0);
        int pos = pn;
        while (pos > 0) {
            double ps = (double)peers[pos - 1].bps * 100.0 + (double)peers[pos - 1].bytes +
                        (peers[pos - 1].is_attack ? 1e12 : 0.0);
            if (ps >= score) break;
            if (pos < 8) peers[pos] = peers[pos - 1];
            pos--;
        }
        if (pos < 8) {
            peers[pos].peer_idx   = other;
            peers[pos].bps        = e->bps;
            peers[pos].bytes      = e->bytes_total;
            snprintf(peers[pos].proto, sizeof(peers[pos].proto), "%.15s", e->dominant_proto);
            peers[pos].is_attack  = e->is_attack;
            peers[pos].is_blocked = e->is_blocked;
            if (pn < 8) pn++;
        }
    }

    char phdr[24];
    snprintf(phdr, sizeof(phdr), "%d links", pn);
    ui_section_header(cx, y, cw, "ACTIVE CONNECTIONS", COLOR_GREEN, phdr, COLOR_TEXT_DIM);
    y += 17;
    int ph = (pn > 0) ? (8 + pn * 24) : 32;
    DrawRectangleRounded((Rectangle){(float)cx, (float)y, (float)cw, (float)ph},
                         0.06f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)y, (float)cw, (float)ph},
                                0.06f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    if (pn == 0) {
        DrawTextC("No active connections recorded.", cx + 8, y + 10, 7, COLOR_TEXT_DIM);
    } else {
        for (int k = 0; k < pn; k++) {
            const AtlasNode *pnd = &g->nodes[peers[k].peer_idx];
            int ry0 = y + 4 + k * 24;
            Rectangle pr = {(float)(cx + 4), (float)ry0, (float)(cw - 8), 22};
            int hov = CheckCollisionPointRec(GetMousePosition(), pr) &&
                      CheckCollisionPointRec(GetMousePosition(), clip_body);
            if (hov) DrawRectangleRounded(pr, 0.2f, 4, COLOR_PANEL_HOVER);
            DrawCircle(cx + 12, ry0 + 11, 2.8f, peers[k].is_attack ? COLOR_RED : at_node_accent(pnd));

            char rt[24];
            if (peers[k].bps > 5.0f) at_fmt_rate(peers[k].bps, rt, sizeof(rt));
            else if (peers[k].bytes > 0) at_fmt_bytes(peers[k].bytes, rt, sizeof(rt));
            else snprintf(rt, sizeof(rt), "%.10s", peers[k].proto[0] ? peers[k].proto : "LAN");
            int rtw = ui_text_w(rt, 7) + 8;

            ui_clip_text(cx + 20, ry0 + 6, 7, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                         cw - 28 - rtw, at_node_display_name(pnd));
            DrawTextC(rt, cx + cw - rtw, ry0 + 6, 7,
                      peers[k].is_attack ? COLOR_RED : COLOR_TEXT_DIM);
            if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
                at_select_and_focus(pnd);
            }
        }
    }
    y += ph + 12;

    ui_section_header(cx, y, cw, "QUICK ACTIONS", COLOR_ACCENT, "", COLOR_TEXT_DIM);
    y += 17;
    const int bh = 24;
    struct {
        const char *lbl;
        Color       col;
        int         en;
        int         fsz;
    } acts[8] = {
        { nd->is_monitored ? "UNWATCH" : "+ WATCHLIST", COLOR_ACCENT2, !nd->is_local, 7 },
        { nd->is_blocked ? "RESTORE ARP" : "ARP CUT", nd->is_blocked ? COLOR_GREEN : COLOR_RED, !nd->is_gateway && !nd->is_local, 8 },
        { "SIPHON",        COLOR_SOFT_ORANGE, 1, 7 },
        { "SONAR SCAN",    COLOR_ACCENT2,     1, 7 },
        { "ARBITER",       COLOR_ACCENT,      !nd->is_gateway, 7 },
        { "AEGIS",         COLOR_ORANGE,      1, 7 },
        { "DOSSIER 360°",  COLOR_GREEN,       1, 7 },
        { "FOCUS 3D",      COLOR_TEXT_SEC,    1, 7 },
    };
    int act_x = cx, act_y = y;
    for (int i = 0; i < 8; i++) {
        int aw = ui_text_w(acts[i].lbl, acts[i].fsz) + 18;
        if (aw > cw) aw = cw;
        if (act_x > cx && act_x + aw > cx + cw) {
            act_x = cx;
            act_y += bh + 5;
        }
        if (at_btn_in_scroll((Rectangle){(float)act_x, (float)act_y, (float)aw, (float)bh}, clip_body,
                             acts[i].lbl, acts[i].col, acts[i].en, acts[i].fsz)) {
            switch (i) {
            case 0: mon_list_toggle(nd->ip); break;
            case 1: arp_block_set(nd->ip, nd->mac, nd->is_blocked ? 0 : 1); blocklist_refresh(); break;
            case 2: gui_siphon_filter_ip(nd->ip); break;
            case 3: gui_sonar_focus_ip(nd->ip); break;
            case 4: gui_arbiter_focus_ip(nd->ip); break;
            case 5: g_active_tab = TAB_AEGIS; break;
            case 6: gui_dossier_focus_ip(nd->ip); break;
            case 7: at_focus_node(nd); break;
            }
        }
        act_x += aw + 5;
    }
    y = act_y + bh + 6;
    return y;
}

/* ===== Tek Akisli Kaydirilabilir Denetci Cercevesi ===== */
static int at_draw_inspector_node(int rx, int ry, int rw, int rh,
                                  const AtlasGraph *g, int sel_idx) {
    const AtlasNode *nd = &g->nodes[sel_idx];
    int cx = rx + 10, cy = ry + 10, cw = rw - 20;
    Color acc = at_node_accent(nd);

    const char *hdr = (nd->kind == ATLAS_NODE_EXTERNAL) ? "EXTERNAL INSPECTOR"
                      : (nd->kind == ATLAS_NODE_WAN ? "WAN INSPECTOR" : "HOST INSPECTOR");

    int close_w = 24;
    ui_section_header(cx, cy + 3, cw - close_w - 6, hdr, acc, "", COLOR_TEXT_DIM);
    if (ui_action_btn((Rectangle){(float)(cx + cw - close_w), (float)(cy - 2),
                                  (float)close_w, 22},
                      "x", COLOR_ACCENT, 1, 11)) {
        g_sel_key[0] = '\0';
        g_insp_scroll = 0.0f;
        g_insp_content_h = 0.0f;
        return 1;
    }
    cy += 24;

    int body_h = (ry + rh - 10) - cy;
    if (body_h < 40) return 0;
    Rectangle clip_body = {(float)cx, (float)cy, (float)cw, (float)body_h};

    float max_sc = g_insp_content_h - (float)body_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), clip_body)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_insp_scroll -= w * 32.0f;
    }
    if (g_insp_scroll < 0.0f) g_insp_scroll = 0.0f;
    if (g_insp_scroll > max_sc) g_insp_scroll = max_sc;

    int need_sb = (max_sc > 0.0f);
    int inner_w = need_sb ? (cw - 8) : cw;

    BeginScissorModeScaled(cx, cy, inner_w + 1, body_h);
    int y0 = cy - (int)g_insp_scroll;
    int y_end = y0;
    if (nd->kind == ATLAS_NODE_EXTERNAL) {
        y_end = at_draw_ext_inspector_body(cx, y0, inner_w, clip_body, g, nd);
    } else if (nd->kind == ATLAS_NODE_WAN) {
        y_end = at_draw_wan_inspector_body(cx, y0, inner_w, clip_body, g, nd);
    } else {
        y_end = at_draw_lan_inspector_body(cx, y0, inner_w, clip_body, g, sel_idx, nd);
    }
    EndScissorMode();

    g_insp_content_h = (float)(y_end - y0 + 6);
    if (g_insp_content_h > (float)body_h) {
        draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f,
                              (float)body_h, g_insp_content_h, &g_insp_scroll);
    }
    return 0;
}

/* ===== Ana ATLAS sekme cizimi ===== */
void draw_panel_atlas(int W, int H) {
    at_gpu_init();

    double now = GetTime();
    float dt = (g_last_frame_ts > 0.0) ? (float)(now - g_last_frame_ts) : 0.016f;
    g_last_frame_ts = now;
    if (dt < 0.001f) dt = 0.016f;
    if (dt > 0.1f)   dt = 0.1f;

    /* 1. Topoloji grafini tum motorlardan guncelle */
    atlas_update(&g_scan, g_mon_ips, g_mon_count,
                 g_capture_all, g_capture_active_ip,
                 g_at_show_ext, g_at_layout, dt, &g_at_graph);

    int sel_idx = -1;
    if (g_sel_key[0]) {
        for (int i = 0; i < g_at_graph.node_count; i++) {
            if (strcmp(g_at_graph.nodes[i].key, g_sel_key) == 0) {
                sel_idx = i;
                break;
            }
        }
    }

    const int pad = 10;
    const int bar_h = 34;
    int py = GUI_CONTENT_Y;

    Rectangle tbar = {(float)pad, (float)py, (float)(W - pad * 2), (float)bar_h};
    DrawRoundedPanel(tbar, COLOR_PANEL, COLOR_BORDER);

    int bx = pad + 8;
    int by = py + 6;
    const int ch = 22;
    int w_c;

    w_c = ui_text_w("3D FREE", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                       "3D FREE", !g_at_top_down, COLOR_ACCENT, 1, 7)) {
        if (g_at_top_down) {
            g_at_top_down = 0;
            g_t_pitch = g_saved_3d_pitch;
            g_t_dist  = g_saved_3d_dist;
        }
    }
    bx += w_c + 4;
    w_c = ui_text_w("2D TOP", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                       "2D TOP", g_at_top_down, COLOR_ACCENT, 1, 7)) {
        if (!g_at_top_down) {
            g_saved_3d_pitch = g_t_pitch;
            g_saved_3d_dist  = g_t_dist;
            g_at_top_down = 1;
            g_t_pitch = 1.50f;
            g_t_dist  = 23.5f;
        }
    }
    bx += w_c + 8;

    DrawRectangle(bx, by + 2, 1, ch - 4, ui_alpha(COLOR_BORDER, 150));
    bx += 8;

    w_c = ui_text_w("ORBIT", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                       "ORBIT", g_at_layout == ATLAS_LAYOUT_ORBIT, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_ORBIT;
    bx += w_c + 4;
    w_c = ui_text_w("TIERS", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                       "TIERS", g_at_layout == ATLAS_LAYOUT_TIERS, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_TIERS;
    bx += w_c + 4;
    w_c = ui_text_w("FORCE", 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                       "FORCE", g_at_layout == ATLAS_LAYOUT_FORCE, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_FORCE;
    bx += w_c + 8;

    DrawRectangle(bx, by + 2, 1, ch - 4, ui_alpha(COLOR_BORDER, 150));
    bx += 8;

    w_c = ui_text_w("EXTERNAL", 7) + (g_at_show_ext ? 24 : 16);
    if (ui_toggle_dot((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                      "EXTERNAL", g_at_show_ext, COLOR_SOFT_ORANGE, 1, 7))
        g_at_show_ext = !g_at_show_ext;
    bx += w_c + 4;

    const char *lbl_txt = (g_at_show_labels == 1) ? "LABELS: ALL"
                          : (g_at_show_labels == 2 ? "LABELS: KEY" : "LABELS: OFF");
    w_c = ui_text_w(lbl_txt, 7) + (g_at_show_labels > 0 ? 24 : 16);
    if (ui_toggle_dot((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                      lbl_txt, g_at_show_labels > 0, COLOR_GREEN, 1, 7))
        g_at_show_labels = (g_at_show_labels + 1) % 3;
    bx += w_c + 4;

    w_c = ui_text_w("FLOWS", 7) + (g_at_show_flows ? 24 : 16);
    if (ui_toggle_dot((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                      "FLOWS", g_at_show_flows, COLOR_GREEN, 1, 7))
        g_at_show_flows = !g_at_show_flows;
    bx += w_c + 4;

    w_c = ui_text_w("AUTO-SPIN", 7) + (g_at_auto_orbit ? 24 : 16);
    if (ui_toggle_dot((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                      "AUTO-SPIN", g_at_auto_orbit, COLOR_ACCENT2, !g_at_top_down, 7))
        g_at_auto_orbit = !g_at_auto_orbit;
    bx += w_c + 4;

    w_c = ui_text_w("CENTER", 7) + 16;
    if (ui_action_btn((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                      "CENTER", COLOR_TEXT_SEC, 1, 7)) {
        at_reset_camera();
    }
    bx += w_c + 8;

    /* Offline Built-in / MMDB / Online GeoIP control + 1-click DB-IP Lite download */
    static int s_at_geo_online = 0;
    if (g_at_dbip_done) {
        g_at_dbip_done = 0;
        if (g_at_dbip_msg[0]) mon_notice_set(g_at_dbip_msg);
    }
    const char *glbl = s_at_geo_online ? "GEOIP: AUTO"
                      : (atlas_geoip_mmdb_loaded() ? "GEOIP: MMDB" : "GEOIP: OFFLINE");
    w_c = ui_text_w(glbl, 7) + 16;
    if (bx + w_c < W - pad - 180) {
        if (ui_toggle_chip((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                           glbl, !s_at_geo_online,
                           s_at_geo_online ? COLOR_TEXT_SEC : COLOR_GREEN, 1, 7)) {
            s_at_geo_online = !s_at_geo_online;
            atlas_set_geoip_online(s_at_geo_online);
            mon_notice_set(s_at_geo_online
                               ? "ATLAS GeoIP: Offline MMDB + Built-in + HTTP fallback"
                               : "ATLAS GeoIP: 100% Offline (MMDB + Built-in ASN/RIR)");
        }
        bx += w_c + 4;
    }
    if (!atlas_geoip_mmdb_loaded()) {
        const char *dlbl = g_at_dbip_busy ? "FETCHING..." : "GET DB-IP";
        w_c = ui_text_w(dlbl, 7) + 14;
        if (bx + w_c < W - pad - 150) {
            if (ui_action_btn((Rectangle){(float)bx, (float)by, (float)w_c, (float)ch},
                              dlbl, COLOR_ACCENT2, !g_at_dbip_busy, 7)) {
                g_at_dbip_busy = 1;
                g_at_dbip_done = 0;
                mon_notice_set("Downloading free DB-IP Country Lite MMDB (CC BY 4.0)...");
                platform_thread_t th;
                if (platform_thread_create(&th, at_dbip_download_worker, NULL) == 0)
                    platform_thread_detach(th);
                else
                    g_at_dbip_busy = 0;
            }
            bx += w_c;
        }
    }

    {
        char rsum[96];
        char rbps[24];
        at_fmt_rate(g_at_graph.total_bps, rbps, sizeof(rbps));
        snprintf(rsum, sizeof(rsum), "%d hosts · %d ext · %s",
                 g_at_graph.lan_count, g_at_graph.ext_count, rbps);
        int sw = ui_text_w(rsum, 8);
        int sx = W - pad - sw - 10;
        if (sx > bx + 16) {
            DrawTextC(rsum, sx, py + 12, 8, COLOR_TEXT_SEC);
        }
    }

    int body_y = py + bar_h + 8;
    int body_h = H - body_y - pad;
    if (body_h < 120) body_h = 120;

    int insp_w = (W < 980) ? 268 : 304;
    int vp_w = W - pad * 2 - insp_w - 8;
    if (vp_w < 320) vp_w = 320;

    Rectangle vp = {(float)pad, (float)body_y, (float)vp_w, (float)body_h};
    Rectangle insp = {(float)(pad + vp_w + 8), (float)body_y, (float)insp_w, (float)body_h};

    /* 4. 3D Kamera & Fare etkilesimi */
    if (ui_input_locked()) g_vp_drag_mode = 0;
    Vector2 mp = GetMousePosition();
    int in_vp = !ui_input_locked() && CheckCollisionPointRec(mp, vp);

    if (in_vp && !g_ov_search_edit) {
        if (IsKeyPressed(KEY_R)) at_reset_camera();
        float pan_spd = g_t_dist * 0.55f * dt;
        float sy = sinf(g_cam_yaw), cy = cosf(g_cam_yaw);
        if (IsKeyDown(KEY_W) || IsKeyDown(KEY_UP)) {
            g_t_target.x -= sy * pan_spd;
            g_t_target.z -= cy * pan_spd;
        }
        if (IsKeyDown(KEY_S) || IsKeyDown(KEY_DOWN)) {
            g_t_target.x += sy * pan_spd;
            g_t_target.z += cy * pan_spd;
        }
        if (IsKeyDown(KEY_A) || IsKeyDown(KEY_LEFT)) {
            g_t_target.x -= cy * pan_spd;
            g_t_target.z += sy * pan_spd;
        }
        if (IsKeyDown(KEY_D) || IsKeyDown(KEY_RIGHT)) {
            g_t_target.x += cy * pan_spd;
            g_t_target.z -= sy * pan_spd;
        }
    }

    if (in_vp) {
        float wheel = GetMouseWheelMove();
        if (wheel != 0.0f) {
            g_t_dist *= (wheel > 0.0f) ? 0.88f : 1.13f;
            if (g_t_dist < 5.5f)  g_t_dist = 5.5f;
            if (g_t_dist > 38.0f) g_t_dist = 38.0f;
        }

        if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_ov_search_edit = false;
            g_vp_drag_mode = g_at_top_down ? 2 : 1;
            g_vp_down_pos = mp;
            g_vp_dragged = 0;
            ui_textsel_cancel_drag();
        } else if (IsMouseButtonPressed(MOUSE_BUTTON_RIGHT) ||
                   IsMouseButtonPressed(MOUSE_BUTTON_MIDDLE)) {
            g_ov_search_edit = false;
            g_vp_drag_mode = 2;
            g_vp_down_pos = mp;
            g_vp_dragged = 0;
        }
    }

    if (g_vp_drag_mode == 1) {
        if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
            ui_textsel_cancel_drag();
            Vector2 delta = GetMouseDelta();
            if (hypotf(mp.x - g_vp_down_pos.x, mp.y - g_vp_down_pos.y) >= 4.0f) {
                g_vp_dragged = 1;
                g_at_auto_orbit = 0;
            }
            if (g_vp_dragged) {
                g_t_yaw   -= delta.x * 0.0085f;
                g_t_pitch += delta.y * 0.0068f;
                if (g_t_pitch < 0.14f) g_t_pitch = 0.14f;
                if (g_t_pitch > 1.48f) g_t_pitch = 1.48f;
            }
        } else {
            g_vp_drag_mode = 0;
        }
    } else if (g_vp_drag_mode == 2) {
        int down = IsMouseButtonDown(MOUSE_BUTTON_RIGHT) ||
                   IsMouseButtonDown(MOUSE_BUTTON_MIDDLE) ||
                   (g_at_top_down && IsMouseButtonDown(MOUSE_BUTTON_LEFT));
        if (down) {
            ui_textsel_cancel_drag();
            Vector2 delta = GetMouseDelta();
            if (hypotf(mp.x - g_vp_down_pos.x, mp.y - g_vp_down_pos.y) >= 4.0f) {
                g_vp_dragged = 1;
            }
            if (g_vp_dragged) {
                float k = g_cam_dist * 0.0018f;
                float sy = sinf(g_cam_yaw), cy = cosf(g_cam_yaw);
                g_t_target.x -= (cy * delta.x + sy * delta.y) * k;
                g_t_target.z += (sy * delta.x - cy * delta.y) * k;
                if (g_t_target.x < -16.0f) g_t_target.x = -16.0f;
                if (g_t_target.x >  16.0f) g_t_target.x =  16.0f;
                if (g_t_target.z < -16.0f) g_t_target.z = -16.0f;
                if (g_t_target.z >  16.0f) g_t_target.z =  16.0f;
            }
        } else {
            g_vp_drag_mode = 0;
        }
    }

    if (g_at_auto_orbit && !g_at_top_down) {
        g_t_yaw += dt * 0.22f;
    }

    float damp = fminf(1.0f, dt * 10.0f);
    g_cam_yaw      += (g_t_yaw   - g_cam_yaw)   * damp;
    g_cam_pitch    += (g_t_pitch - g_cam_pitch) * damp;
    g_cam_dist     += (g_t_dist  - g_cam_dist)  * damp;
    g_cam_target.x += (g_t_target.x - g_cam_target.x) * damp;
    g_cam_target.y += (g_t_target.y - g_cam_target.y) * damp;
    g_cam_target.z += (g_t_target.z - g_cam_target.z) * damp;

    Camera3D cam = at_build_camera();

    /* 3D Ray Picking */
    g_hover_idx = -1;
    if (in_vp && g_vp_drag_mode == 0) {
        Vector2 local_mp = {mp.x - vp.x, mp.y - vp.y};
        g_hover_idx = at_pick_node(&g_at_graph, cam, local_mp, (int)vp.width, (int)vp.height);
    }
    if (in_vp && IsMouseButtonReleased(MOUSE_BUTTON_LEFT) && !g_vp_dragged) {
        Vector2 local_mp = {mp.x - vp.x, mp.y - vp.y};
        int hit = at_pick_node(&g_at_graph, cam, local_mp, (int)vp.width, (int)vp.height);
        if (hit >= 0) {
            snprintf(g_sel_key, sizeof(g_sel_key), "%s", g_at_graph.nodes[hit].key);
            sel_idx = hit;
            g_insp_scroll = 0.0f;
            g_insp_content_h = 0.0f;
            if (hit == g_vp_last_idx && (now - g_vp_last_click) < 0.36) {
                at_focus_node(&g_at_graph.nodes[hit]);
            }
            g_vp_last_idx = hit;
            g_vp_last_click = now;
        } else if (sel_idx >= 0) {
            g_sel_key[0] = '\0';
            sel_idx = -1;
            g_insp_scroll = 0.0f;
            g_insp_content_h = 0.0f;
        }
    }

    /* 5. 3D Sahneyi 2x SSAA (4x supersampled anti-aliasing) RenderTexture'a ciz */
    float fw = vp.width * g_ui_scale * 2.0f;
    float fh = vp.height * g_ui_scale * 2.0f;
    if (fw > 3840.0f) { float k = 3840.0f / fw; fw *= k; fh *= k; }
    if (fh > 2160.0f) { float k = 2160.0f / fh; fw *= k; fh *= k; }
    int rt_pw = (int)(fw + 0.5f);
    int rt_ph = (int)(fh + 0.5f);
    at_ensure_rt(rt_pw, rt_ph);

    if (g_gpu.rt.id > 0) {
        if (g_gpu.sh_ok) {
            float vpos[3] = { cam.position.x, cam.position.y, cam.position.z };
            SetShaderValue(g_gpu.sh, g_gpu.loc_view, vpos, SHADER_UNIFORM_VEC3);
        }

        EndMode2D();
        BeginTextureMode(g_gpu.rt);
        ClearBackground((Color){10, 11, 14, 255});
        BeginMode3D(cam);

        int live_active = (g_capture_all || g_capture_active_ip[0] || g_scan.is_scanning);
        at_draw_floor((float)now, live_active);
        at_draw_edges_and_pulses(&g_at_graph, sel_idx, (float)now);
        for (int i = 0; i < g_at_graph.node_count; i++) {
            at_draw_node_3d(&g_at_graph.nodes[i], i == sel_idx, i == g_hover_idx, (float)now);
        }

        EndMode3D();
        EndTextureMode();

        Camera2D restore_cam = {0};
        restore_cam.zoom = g_ui_scale;
        BeginMode2D(restore_cam);

        Rectangle src_r = {0.0f, 0.0f, (float)g_gpu.rt.texture.width,
                           -(float)g_gpu.rt.texture.height};
        DrawTexturePro(g_gpu.rt.texture, src_r, vp, (Vector2){0, 0}, 0.0f, WHITE);
    } else {
        DrawRectangleRec(vp, (Color){10, 11, 14, 255});
    }
    DrawRectangleRoundedLinesEx(vp, 0.015f, 6, 1.0f, COLOR_BORDER);

    /* 6. 2D Projekte dugum etiketleri + Canli Hover HUD karti */
    at_draw_projected_labels(&g_at_graph, cam, vp, sel_idx);
    at_draw_hover_hud(vp, &g_at_graph, g_hover_idx);

    /* 7. Viewport ici sol-alt protokol lejanti + sag-alt okunakli ipucu seridi */
    {
        int lx = (int)vp.x + 10;
        int ly = (int)(vp.y + vp.height) - 26;
        Rectangle leg_r = {(float)lx - 4, (float)ly - 3, 344, 21};
        DrawRectangleRounded(leg_r, ui_roundness(leg_r, 4.0f), 4, (Color){14, 14, 18, 215});
        DrawRectangleRoundedLinesEx(leg_r, ui_roundness(leg_r, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 95));
        draw_dot_label(lx + 2,   ly + 2, COLOR_SOFT_ORANGE, "TCP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 50,  ly + 2, COLOR_ACCENT2,     "UDP/MITM", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 128, ly + 2, COLOR_GREEN,       "DNS/TLS/HTTP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 228, ly + 2, COLOR_YELLOW,      "ARP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 276, ly + 2, COLOR_RED,         "THREAT", 7, COLOR_TEXT_SEC);

        const char *hint = g_at_top_down
            ? "Left: Pan · Wheel: Zoom · Click: Inspect · R: Center"
            : "Left: Orbit · Right: Pan · Wheel: Zoom · Click: Inspect · Dbl-Click: Focus";
        int hw = ui_text_w(hint, 7);
        int hpad_w = hw + 14;
        if (vp.width > 372 + hpad_w) {
            int hx = (int)(vp.x + vp.width) - hpad_w - 6;
            Rectangle hr = {(float)hx, (float)ly - 3, (float)hpad_w, 21};
            DrawRectangleRounded(hr, ui_roundness(hr, 4.0f), 4, (Color){14, 14, 18, 215});
            DrawRectangleRoundedLinesEx(hr, ui_roundness(hr, 4.0f), 4, 1.0f, ui_alpha(COLOR_BORDER, 95));
            DrawTextC(hint, hx + 7, ly + 2, 7, COLOR_TEXT_SEC);
        }
    }

    /* 8. Sag 360 Derece Dugum Denetcisi Paneli */
    DrawRoundedPanel(insp, COLOR_PANEL, COLOR_BORDER);
    if (sel_idx >= 0) {
        if (at_draw_inspector_node((int)insp.x, (int)insp.y, (int)insp.width,
                                   (int)insp.height, &g_at_graph, sel_idx)) {
            DrawRoundedPanel(insp, COLOR_PANEL, COLOR_BORDER);
            at_draw_inspector_overview((int)insp.x, (int)insp.y, (int)insp.width,
                                       (int)insp.height, &g_at_graph);
        }
    } else {
        at_draw_inspector_overview((int)insp.x, (int)insp.y, (int)insp.width,
                                   (int)insp.height, &g_at_graph);
    }
}
