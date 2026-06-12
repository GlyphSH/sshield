#ifndef SSHIELD_TEST_COMMON_H
#define SSHIELD_TEST_COMMON_H

#include <stdio.h>
#include <string.h>

#include "findings.h"

static int test_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            test_failures++;                                                     \
        }                                                                        \
    } while (0)

static inline int has_finding(const findings_t *f, severity_t severity, const char *substr)
{
    for (size_t i = 0; i < f->count; i++) {
        if (f->items[i].severity == severity && strstr(f->items[i].message, substr) != NULL)
            return 1;
    }
    return 0;
}

static inline int has_any_finding(const findings_t *f, const char *substr)
{
    for (size_t i = 0; i < f->count; i++) {
        if (strstr(f->items[i].message, substr) != NULL)
            return 1;
    }
    return 0;
}

static inline FILE *tmp_from(const char *content)
{
    FILE *const fp = tmpfile();
    if (fp == NULL)
        return NULL;
    fputs(content, fp);
    rewind(fp);
    return fp;
}

#endif
