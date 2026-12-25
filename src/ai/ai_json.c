/*
 * ai_json.c — Lightweight Zero-Dependency JSON Parser & Dynamic Buffer
 */
#include "ai_json.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AI_JSON_MAX_DEPTH 64

/* ======================== Dynamic Buffer (AiBuf) ======================== */

void ai_buf_init(AiBuf *b) {
    if (!b) return;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ai_buf_free(AiBuf *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ai_buf_clear(AiBuf *b) {
    if (!b) return;
    b->len = 0;
    if (b->data) b->data[0] = '\0';
}

int ai_buf_reserve(AiBuf *b, size_t extra) {
    if (!b) return -1;
    if (extra > SIZE_MAX - b->len - 1) return -1;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *p = (char *)realloc(b->data, ncap);
    if (!p) return -1;
    b->data = p;
    b->cap = ncap;
    return 0;
}

int ai_buf_append(AiBuf *b, const void *src, size_t n) {
    if (!b || (!src && n > 0)) return -1;
    if (ai_buf_reserve(b, n) != 0) return -1;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

int ai_buf_append_str(AiBuf *b, const char *s) {
    if (!s) return 0;
    return ai_buf_append(b, s, strlen(s));
}

int ai_buf_append_char(AiBuf *b, char c) {
    return ai_buf_append(b, &c, 1);
}

int ai_buf_appendf(AiBuf *b, const char *fmt, ...) {
    if (!b || !fmt) return -1;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    if (ai_buf_reserve(b, (size_t)n) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return 0;
}

int ai_buf_append_json_str(AiBuf *b, const char *s) {
    if (!b) return -1;
    if (ai_buf_append_char(b, '"') != 0) return -1;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"') {
                if (ai_buf_append(b, "\\\"", 2) != 0) return -1;
            } else if (c == '\\') {
                if (ai_buf_append(b, "\\\\", 2) != 0) return -1;
            } else if (c == '\n') {
                if (ai_buf_append(b, "\\n", 2) != 0) return -1;
            } else if (c == '\r') {
                if (ai_buf_append(b, "\\r", 2) != 0) return -1;
            } else if (c == '\t') {
                if (ai_buf_append(b, "\\t", 2) != 0) return -1;
            } else if (c == '\b') {
                if (ai_buf_append(b, "\\b", 2) != 0) return -1;
            } else if (c == '\f') {
                if (ai_buf_append(b, "\\f", 2) != 0) return -1;
            } else if (c < 0x20) {
                if (ai_buf_appendf(b, "\\u%04x", (unsigned)c) != 0) return -1;
            } else {
                if (ai_buf_append_char(b, (char)c) != 0) return -1;
            }
        }
    }
    return ai_buf_append_char(b, '"');
}

/* ======================== JSON Parser ======================== */

typedef struct {
    const char *p;
    int         depth;
} JCursor;

static void j_skip_ws(JCursor *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n')
        c->p++;
}

static int j_hex4(const char *s, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char ch = (unsigned char)s[i];
        v <<= 4;
        if (ch >= '0' && ch <= '9') v |= (uint32_t)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v |= (uint32_t)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') v |= (uint32_t)(ch - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

static int j_append_utf8(AiBuf *b, uint32_t cp) {
    char tmp[4];
    if (cp <= 0x7F) {
        tmp[0] = (char)cp;
        return ai_buf_append(b, tmp, 1);
    } else if (cp <= 0x7FF) {
        tmp[0] = (char)(0xC0 | (cp >> 6));
        tmp[1] = (char)(0x80 | (cp & 0x3F));
        return ai_buf_append(b, tmp, 2);
    } else if (cp <= 0xFFFF) {
        tmp[0] = (char)(0xE0 | (cp >> 12));
        tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[2] = (char)(0x80 | (cp & 0x3F));
        return ai_buf_append(b, tmp, 3);
    } else if (cp <= 0x10FFFF) {
        tmp[0] = (char)(0xF0 | (cp >> 18));
        tmp[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        tmp[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[3] = (char)(0x80 | (cp & 0x3F));
        return ai_buf_append(b, tmp, 4);
    }
    /* Invalid codepoint -> U+FFFD replacement character */
    tmp[0] = (char)0xEF;
    tmp[1] = (char)0xBF;
    tmp[2] = (char)0xBD;
    return ai_buf_append(b, tmp, 3);
}

static int j_parse_raw_string(JCursor *c, char **out_s, size_t *out_len) {
    if (*c->p != '"') return -1;
    c->p++;
    AiBuf buf;
    ai_buf_init(&buf);
    if (ai_buf_reserve(&buf, 32) != 0) return -1;
    buf.data[0] = '\0';

    while (*c->p && *c->p != '"') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch < 0x20) {
            ai_buf_free(&buf);
            return -1;
        }
        if (ch == '\\') {
            c->p++;
            char esc = *c->p;
            if (!esc) {
                ai_buf_free(&buf);
                return -1;
            }
            switch (esc) {
                case '"':  if (ai_buf_append_char(&buf, '"') != 0) goto fail; c->p++; break;
                case '\\': if (ai_buf_append_char(&buf, '\\') != 0) goto fail; c->p++; break;
                case '/':  if (ai_buf_append_char(&buf, '/') != 0) goto fail; c->p++; break;
                case 'b':  if (ai_buf_append_char(&buf, '\b') != 0) goto fail; c->p++; break;
                case 'f':  if (ai_buf_append_char(&buf, '\f') != 0) goto fail; c->p++; break;
                case 'n':  if (ai_buf_append_char(&buf, '\n') != 0) goto fail; c->p++; break;
                case 'r':  if (ai_buf_append_char(&buf, '\r') != 0) goto fail; c->p++; break;
                case 't':  if (ai_buf_append_char(&buf, '\t') != 0) goto fail; c->p++; break;
                case 'u': {
                    uint32_t hi = 0;
                    if (j_hex4(c->p + 1, &hi) != 0) goto fail;
                    c->p += 5;
                    if (hi >= 0xD800 && hi <= 0xDBFF) {
                        /* High surrogate: look for matching \uXXXX low surrogate */
                        if (c->p[0] == '\\' && c->p[1] == 'u') {
                            uint32_t lo = 0;
                            if (j_hex4(c->p + 2, &lo) == 0 && lo >= 0xDC00 && lo <= 0xDFFF) {
                                c->p += 6;
                                uint32_t cp = 0x10000 + (((hi - 0xD800) << 10) | (lo - 0xDC00));
                                if (j_append_utf8(&buf, cp) != 0) goto fail;
                                break;
                            }
                        }
                        if (j_append_utf8(&buf, 0xFFFD) != 0) goto fail;
                    } else if (hi >= 0xDC00 && hi <= 0xDFFF) {
                        if (j_append_utf8(&buf, 0xFFFD) != 0) goto fail;
                    } else {
                        if (j_append_utf8(&buf, hi) != 0) goto fail;
                    }
                    break;
                }
                default:
                    goto fail;
            }
        } else {
            if (ai_buf_append_char(&buf, (char)ch) != 0) goto fail;
            c->p++;
        }
    }
    if (*c->p != '"') goto fail;
    c->p++;
    *out_s = buf.data;
    if (out_len) *out_len = buf.len;
    return 0;

fail:
    ai_buf_free(&buf);
    return -1;
}

static AiJsonVal *j_alloc(AiJsonType t) {
    AiJsonVal *v = (AiJsonVal *)calloc(1, sizeof(AiJsonVal));
    if (v) v->type = t;
    return v;
}

static AiJsonVal *j_parse_value(JCursor *c);

static AiJsonVal *j_parse_array(JCursor *c) {
    if (c->depth >= AI_JSON_MAX_DEPTH) return NULL;
    c->depth++;
    c->p++; /* skip '[' */
    AiJsonVal *arr = j_alloc(AI_JSON_ARRAY);
    if (!arr) { c->depth--; return NULL; }

    j_skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        c->depth--;
        return arr;
    }

    for (;;) {
        j_skip_ws(c);
        AiJsonVal *item = j_parse_value(c);
        if (!item) { ai_json_free(arr); c->depth--; return NULL; }
        if (arr->u.arr.count == arr->u.arr.cap) {
            size_t ncap = arr->u.arr.cap ? arr->u.arr.cap * 2 : 8;
            AiJsonVal **ni = (AiJsonVal **)realloc(arr->u.arr.items, ncap * sizeof(AiJsonVal *));
            if (!ni) { ai_json_free(item); ai_json_free(arr); c->depth--; return NULL; }
            arr->u.arr.items = ni;
            arr->u.arr.cap = ncap;
        }
        arr->u.arr.items[arr->u.arr.count++] = item;
        j_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            c->depth--;
            return arr;
        }
        ai_json_free(arr);
        c->depth--;
        return NULL;
    }
}

static AiJsonVal *j_parse_object(JCursor *c) {
    if (c->depth >= AI_JSON_MAX_DEPTH) return NULL;
    c->depth++;
    c->p++; /* skip '{' */
    AiJsonVal *obj = j_alloc(AI_JSON_OBJECT);
    if (!obj) { c->depth--; return NULL; }

    j_skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        c->depth--;
        return obj;
    }

    for (;;) {
        j_skip_ws(c);
        char *key = NULL;
        if (j_parse_raw_string(c, &key, NULL) != 0) {
            ai_json_free(obj);
            c->depth--;
            return NULL;
        }
        j_skip_ws(c);
        if (*c->p != ':') {
            free(key);
            ai_json_free(obj);
            c->depth--;
            return NULL;
        }
        c->p++;
        j_skip_ws(c);
        AiJsonVal *val = j_parse_value(c);
        if (!val) {
            free(key);
            ai_json_free(obj);
            c->depth--;
            return NULL;
        }
        if (obj->u.obj.count == obj->u.obj.cap) {
            size_t ncap = obj->u.obj.cap ? obj->u.obj.cap * 2 : 8;
            AiJsonMember *nm = (AiJsonMember *)realloc(obj->u.obj.members, ncap * sizeof(AiJsonMember));
            if (!nm) {
                free(key);
                ai_json_free(val);
                ai_json_free(obj);
                c->depth--;
                return NULL;
            }
            obj->u.obj.members = nm;
            obj->u.obj.cap = ncap;
        }
        obj->u.obj.members[obj->u.obj.count].key = key;
        obj->u.obj.members[obj->u.obj.count].val = val;
        obj->u.obj.count++;

        j_skip_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            c->depth--;
            return obj;
        }
        ai_json_free(obj);
        c->depth--;
        return NULL;
    }
}

static AiJsonVal *j_parse_number(JCursor *c) {
    const char *start = c->p;
    if (*c->p == '-') c->p++;
    if (*c->p == '0') {
        c->p++;
    } else if (isdigit((unsigned char)*c->p)) {
        while (isdigit((unsigned char)*c->p)) c->p++;
    } else {
        return NULL;
    }
    if (*c->p == '.') {
        c->p++;
        if (!isdigit((unsigned char)*c->p)) return NULL;
        while (isdigit((unsigned char)*c->p)) c->p++;
    }
    if (*c->p == 'e' || *c->p == 'E') {
        c->p++;
        if (*c->p == '+' || *c->p == '-') c->p++;
        if (!isdigit((unsigned char)*c->p)) return NULL;
        while (isdigit((unsigned char)*c->p)) c->p++;
    }
    char *endp = NULL;
    double num = strtod(start, &endp);
    if (endp != c->p) return NULL;
    AiJsonVal *v = j_alloc(AI_JSON_NUMBER);
    if (v) v->u.num = num;
    return v;
}

static AiJsonVal *j_parse_value(JCursor *c) {
    j_skip_ws(c);
    char ch = *c->p;
    if (ch == '"') {
        char *s = NULL;
        size_t len = 0;
        if (j_parse_raw_string(c, &s, &len) != 0) return NULL;
        AiJsonVal *v = j_alloc(AI_JSON_STRING);
        if (!v) { free(s); return NULL; }
        v->u.str.s = s;
        v->u.str.len = len;
        return v;
    }
    if (ch == '{') return j_parse_object(c);
    if (ch == '[') return j_parse_array(c);
    if (ch == '-' || isdigit((unsigned char)ch)) return j_parse_number(c);
    if (strncmp(c->p, "true", 4) == 0) {
        c->p += 4;
        AiJsonVal *v = j_alloc(AI_JSON_BOOL);
        if (v) v->u.b = 1;
        return v;
    }
    if (strncmp(c->p, "false", 5) == 0) {
        c->p += 5;
        AiJsonVal *v = j_alloc(AI_JSON_BOOL);
        if (v) v->u.b = 0;
        return v;
    }
    if (strncmp(c->p, "null", 4) == 0) {
        c->p += 4;
        return j_alloc(AI_JSON_NULL);
    }
    return NULL;
}

AiJsonVal *ai_json_parse(const char *src) {
    if (!src) return NULL;
    JCursor c = { src, 0 };
    AiJsonVal *root = j_parse_value(&c);
    if (!root) return NULL;
    j_skip_ws(&c);
    if (*c.p != '\0') {
        ai_json_free(root);
        return NULL;
    }
    return root;
}

void ai_json_free(AiJsonVal *v) {
    if (!v) return;
    if (v->type == AI_JSON_STRING) {
        free(v->u.str.s);
    } else if (v->type == AI_JSON_ARRAY) {
        for (size_t i = 0; i < v->u.arr.count; i++)
            ai_json_free(v->u.arr.items[i]);
        free(v->u.arr.items);
    } else if (v->type == AI_JSON_OBJECT) {
        for (size_t i = 0; i < v->u.obj.count; i++) {
            free(v->u.obj.members[i].key);
            ai_json_free(v->u.obj.members[i].val);
        }
        free(v->u.obj.members);
    }
    free(v);
}

/* ======================== Safe Accessors ======================== */

const AiJsonVal *ai_json_obj_get(const AiJsonVal *obj, const char *key) {
    if (!obj || obj->type != AI_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.members[i].key, key) == 0)
            return obj->u.obj.members[i].val;
    }
    return NULL;
}

const char *ai_json_as_str(const AiJsonVal *v) {
    if (!v || v->type != AI_JSON_STRING) return NULL;
    return v->u.str.s;
}

const char *ai_json_obj_str(const AiJsonVal *obj, const char *key) {
    return ai_json_as_str(ai_json_obj_get(obj, key));
}

int ai_json_obj_int(const AiJsonVal *obj, const char *key, int def_val) {
    const AiJsonVal *v = ai_json_obj_get(obj, key);
    if (!v || v->type != AI_JSON_NUMBER) return def_val;
    return (int)v->u.num;
}

int ai_json_obj_bool(const AiJsonVal *obj, const char *key, int def_val) {
    const AiJsonVal *v = ai_json_obj_get(obj, key);
    if (!v || v->type != AI_JSON_BOOL) return def_val;
    return v->u.b;
}

size_t ai_json_arr_len(const AiJsonVal *arr) {
    if (!arr || arr->type != AI_JSON_ARRAY) return 0;
    return arr->u.arr.count;
}

const AiJsonVal *ai_json_arr_get(const AiJsonVal *arr, size_t idx) {
    if (!arr || arr->type != AI_JSON_ARRAY || idx >= arr->u.arr.count) return NULL;
    return arr->u.arr.items[idx];
}

int ai_json_stringify(const AiJsonVal *v, AiBuf *out) {
    if (!out) return -1;
    if (!v || v->type == AI_JSON_NULL) return ai_buf_append_str(out, "null");
    switch (v->type) {
        case AI_JSON_BOOL:
            return ai_buf_append_str(out, v->u.b ? "true" : "false");
        case AI_JSON_NUMBER:
            return ai_buf_appendf(out, "%.15g", v->u.num);
        case AI_JSON_STRING:
            return ai_buf_append_json_str(out, v->u.str.s);
        case AI_JSON_ARRAY:
            if (ai_buf_append_char(out, '[') != 0) return -1;
            for (size_t i = 0; i < v->u.arr.count; i++) {
                if (i > 0 && ai_buf_append_char(out, ',') != 0) return -1;
                if (ai_json_stringify(v->u.arr.items[i], out) != 0) return -1;
            }
            return ai_buf_append_char(out, ']');
        case AI_JSON_OBJECT:
            if (ai_buf_append_char(out, '{') != 0) return -1;
            for (size_t i = 0; i < v->u.obj.count; i++) {
                if (i > 0 && ai_buf_append_char(out, ',') != 0) return -1;
                if (ai_buf_append_json_str(out, v->u.obj.members[i].key) != 0) return -1;
                if (ai_buf_append_char(out, ':') != 0) return -1;
                if (ai_json_stringify(v->u.obj.members[i].val, out) != 0) return -1;
            }
            return ai_buf_append_char(out, '}');
        default:
            return ai_buf_append_str(out, "null");
    }
}
