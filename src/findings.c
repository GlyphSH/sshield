#include "findings.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void findings_init(findings_t *f)
{
    f->items = NULL;
    f->count = 0;
    f->cap = 0;
}

void findings_free(findings_t *f)
{
    free(f->items);
    findings_init(f);
}

void findings_add(findings_t *f, severity_t severity, int line, const char *fmt, ...)
{
    if (f->count == f->cap) {
        const size_t cap = (f->cap != 0) ? f->cap * 2 : 16;
        finding_t *const items = realloc(f->items, cap * sizeof *items);
        if (items == NULL)
            return;
        f->items = items;
        f->cap = cap;
    }
    finding_t *const fd = &f->items[f->count++];
    fd->severity = severity;
    fd->line = line;

    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(fd->message, sizeof fd->message, fmt, ap);
    va_end(ap);
}

severity_t findings_worst(const findings_t *f)
{
    severity_t worst = SEV_INFO;
    for (size_t i = 0; i < f->count; i++) {
        if (f->items[i].severity > worst)
            worst = f->items[i].severity;
    }
    return worst;
}

size_t findings_count_severity(const findings_t *f, severity_t severity)
{
    size_t n = 0;
    for (size_t i = 0; i < f->count; i++) {
        if (f->items[i].severity == severity)
            n++;
    }
    return n;
}
