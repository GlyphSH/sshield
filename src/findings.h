#ifndef SSHIELD_FINDINGS_H
#define SSHIELD_FINDINGS_H

#include <stddef.h>

typedef enum {
    SEV_INFO = 0,
    SEV_WARN = 1,
    SEV_CRIT = 2,
} severity_t;

typedef struct {
    severity_t severity;
    int line; /* 0 = applies to the whole file */
    char message[256];
} finding_t;

typedef struct {
    finding_t *items;
    size_t count;
    size_t cap;
} findings_t;

#if defined(__GNUC__)
#define SSHIELD_PRINTF(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define SSHIELD_PRINTF(fmt_idx, arg_idx)
#endif

void findings_init(findings_t *f);
void findings_free(findings_t *f);
void findings_add(findings_t *f, severity_t severity, int line, const char *fmt, ...)
    SSHIELD_PRINTF(4, 5);
severity_t findings_worst(const findings_t *f);
size_t findings_count_severity(const findings_t *f, severity_t severity);

#endif
