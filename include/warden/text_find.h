/*
 * text_find.h — looks for many texts in one piece of data at once, upper and lower case alike.
 *
 * Every text is known by four of its bytes, the four that the fewest other texts have. The search
 * runs over the data once, asks a small table whether the four bytes at hand belong to any text,
 * and compares only then. Texts shorter than four bytes are known by their first two.
 */
#ifndef TEXT_FIND_H
#define TEXT_FIND_H

#include "warden_sig.h"

typedef struct TextFind TextFind;

/* `tag` comes back in the result. Several texts may have the same tag. */
int  text_find_add(TextFind **f, const uint8_t *text, int len, int tag);   /* -1 = full or no memory */
int  text_find_count(const TextFind *f);
int  text_find_build(TextFind *f);         /* after the last add; 0 or -1 */
int  text_find_ready(const TextFind *f);
void text_find_free(TextFind **f);

/* Appends to the `cnt` results already in `out`, without their tags; returns the new number. Each
 * text is reported once, at its first place. Any number of threads may
 * search at the same time, none while somebody adds or builds. */
int  text_find_run(const TextFind *f, const uint8_t *p, int n, WardensigMatch *out, int cnt, int max_out);

#endif
