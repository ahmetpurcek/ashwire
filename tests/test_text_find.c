/* The search for many texts at once finds exactly what a plain search for each one finds. */
#include "text_find.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; printf("FAIL  " __VA_ARGS__); putchar('\n'); } } while (0)

static int by_tag(const void *a, const void *b) { return ((const WardensigMatch *)a)->tag - ((const WardensigMatch *)b)->tag; }

typedef struct { uint8_t s[40]; int len; } T;

/* `letters`: from how many different bytes the data is made. Few of them: many near misses. */
static void compare(unsigned seed, int texts, int letters, int size) {
    srand(seed);
    T *t = calloc((size_t)texts, sizeof(*t));
    TextFind *f = NULL;
    uint8_t *data = malloc((size_t)size);
    for (int i = 0; i < size; i++) data[i] = (uint8_t)(letters < 256 ? "AbCdEf%/x\0\xff"[rand() % letters] : rand());
    for (int i = 0; i < texts; i++) {
        t[i].len = 1 + rand() % (i % 3 ? 6 : 39);
        const int from = rand() % size;
        const int cut = i % 2 && from + t[i].len <= size;              /* half of them are in the data */
        for (int k = 0; k < t[i].len; k++) t[i].s[k] = cut ? (uint8_t)(rand() & 1 ? tolower(data[from + k]) : data[from + k]) : (uint8_t)(letters < 256 ? "aBcDeF%/X\0\xff"[rand() % letters] : rand());
        text_find_add(&f, t[i].s, t[i].len, i);
    }
    CHECK(!text_find_ready(f) && text_find_build(f) == 0 && text_find_ready(f), "the index is built");
    WardensigMatch *out = malloc((size_t)(texts + 1) * sizeof(*out));
    const int n = text_find_run(f, data, size, out, 0, texts + 1);
    qsort(out, (size_t)n, sizeof(*out), by_tag);
    int at = 0;
    for (int i = 0; i < texts; i++) {
        int pos = -1;
        for (int p = 0; p + t[i].len <= size && pos < 0; p++) {
            int k = 0;
            while (k < t[i].len && tolower(data[p + k]) == tolower(t[i].s[k])) k++;
            if (k == t[i].len) pos = p;
        }
        const int got = at < n && out[at].tag == i ? out[at].pos : -1;
        CHECK(got == pos, "seed %u, text %d of %d bytes: found at %d, is at %d", seed, i, t[i].len, got, pos);
        if (got >= 0) { CHECK(out[at].len == t[i].len, "length of text %d", i); at++; }
    }
    CHECK(at == n, "seed %u: %d results too many", seed, n - at);
    free(out); free(data); free(t);
    text_find_free(&f);
}

static TextFind *g_shared;
static void *searcher(void *arg) {
    uint8_t data[3000];
    WardensigMatch m[8];
    long ok = 0;
    (void)arg;
    memset(data, 'z', sizeof(data));
    memcpy(data + 1234, "NeedLe-7", 8);
    for (int i = 0; i < 3000; i++) ok += text_find_run(g_shared, data, sizeof(data), m, 0, 8) == 1 && m[0].tag == 7 && m[0].pos == 1234;
    return (void *)ok;
}

int main(void) {
    for (unsigned s = 1; s <= 300; s++) compare(s, 1 + (int)(s % 90) * 4, 3 + (int)(s % 9), 1 + (int)(s * 37 % 1500));
    for (unsigned s = 1; s <= 60; s++) compare(1000 + s, 400, 256, 4000);

    TextFind *f = NULL;
    WardensigMatch m[600];
    CHECK(text_find_run(f, (const uint8_t *)"abc", 3, m, 0, 600) == 0 && text_find_build(f) == 0 && text_find_count(f) == 0, "nothing to look for");
    /* many rules want the same header */
    for (int i = 0; i < 500; i++) text_find_add(&f, (const uint8_t *)"Connection: Keep-Alive", 22, -(i + 1));
    text_find_build(f);
    CHECK(text_find_run(f, (const uint8_t *)"connection: keep-alive\r\n", 24, m, 0, 600) == 500, "every rule with the same text is reported");
    CHECK(text_find_run(f, (const uint8_t *)"connection: keep-alive\r\n", 24, m, 0, 100) == 100, "and not more than there is room for");
    m[0].tag = -3;
    CHECK(text_find_run(f, (const uint8_t *)"connection: keep-alive\r\n", 24, m, 1, 600) == 500, "a tag that is in the list already is not added");
    text_find_free(&f);
    CHECK(!f, "freed");

    for (int i = 0; i < 9; i++) { char s[16]; snprintf(s, sizeof(s), "needle-%d", i); text_find_add(&g_shared, (const uint8_t *)s, 8, i); }
    text_find_build(g_shared);
    pthread_t th[6];
    for (int i = 0; i < 6; i++) pthread_create(&th[i], NULL, searcher, NULL);
    for (int i = 0; i < 6; i++) { void *r; pthread_join(th[i], &r); CHECK((long)r == 3000, "thread %d: %ld of 3000", i, (long)r); }
    text_find_free(&g_shared);
    puts(g_bad ? "failed" : "text_find: all passed");
    return g_bad ? 1 : 0;
}
