/*
 * ai_json.h — Lightweight Zero-Dependency JSON Parser & Dynamic Buffer
 *
 * Designed for Ashwire AI backend (SSE streaming, OpenAI/Anthropic responses,
 * tool_calls / tool_use payloads, and action cards).
 * Supports full UTF-8 decoding including UTF-16 surrogate pairs and depth guard.
 */
#ifndef ASHWIRE_AI_JSON_H
#define ASHWIRE_AI_JSON_H

#include <stddef.h>
#include <stdint.h>

/* ---- Dynamic growable byte/string buffer ---- */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} AiBuf;

void ai_buf_init(AiBuf *b);
void ai_buf_free(AiBuf *b);
void ai_buf_clear(AiBuf *b);
int  ai_buf_reserve(AiBuf *b, size_t extra);
int  ai_buf_append(AiBuf *b, const void *src, size_t n);
int  ai_buf_append_str(AiBuf *b, const char *s);
int  ai_buf_append_char(AiBuf *b, char c);
int  ai_buf_appendf(AiBuf *b, const char *fmt, ...);
/* Appends a quoted & properly JSON-escaped string: "hello\nworld" */
int  ai_buf_append_json_str(AiBuf *b, const char *s);

/* ---- Recursive-descent JSON DOM ---- */
typedef enum {
    AI_JSON_NULL = 0,
    AI_JSON_BOOL,
    AI_JSON_NUMBER,
    AI_JSON_STRING,
    AI_JSON_ARRAY,
    AI_JSON_OBJECT
} AiJsonType;

typedef struct AiJsonVal AiJsonVal;

typedef struct {
    char      *key;
    AiJsonVal *val;
} AiJsonMember;

struct AiJsonVal {
    AiJsonType type;
    union {
        int    b;
        double num;
        struct {
            char  *s;
            size_t len;
        } str;
        struct {
            AiJsonVal **items;
            size_t      count;
            size_t      cap;
        } arr;
        struct {
            AiJsonMember *members;
            size_t        count;
            size_t        cap;
        } obj;
    } u;
};

/* Parse UTF-8 JSON text; returns NULL on syntax error or excessive nesting. */
AiJsonVal *ai_json_parse(const char *src);
void       ai_json_free(AiJsonVal *v);

/* Safe accessors (NULL-tolerant) */
const AiJsonVal *ai_json_obj_get(const AiJsonVal *obj, const char *key);
const char      *ai_json_as_str(const AiJsonVal *v);
const char      *ai_json_obj_str(const AiJsonVal *obj, const char *key);
int              ai_json_obj_int(const AiJsonVal *obj, const char *key, int def_val);
int              ai_json_obj_bool(const AiJsonVal *obj, const char *key, int def_val);
size_t           ai_json_arr_len(const AiJsonVal *arr);
const AiJsonVal *ai_json_arr_get(const AiJsonVal *arr, size_t idx);

/* Serialize a JSON value back to compact JSON (useful for tool_use input objects) */
int ai_json_stringify(const AiJsonVal *v, AiBuf *out);

#endif /* ASHWIRE_AI_JSON_H */
