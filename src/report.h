#ifndef SSHIELD_REPORT_H
#define SSHIELD_REPORT_H

#include <stdio.h>

#include "findings.h"

typedef enum {
    FILE_KIND_SSHD = 0,
    FILE_KIND_AUTHKEYS = 1,
} file_kind_t;

typedef struct {
    const char *path;
    file_kind_t kind;
    findings_t findings;
} file_report_t;

/* A = clean, B = info only, C = warnings, F = critical findings. */
char report_grade(const findings_t *f);
void report_human(FILE *out, const file_report_t *reports, size_t count);
void report_json(FILE *out, const file_report_t *reports, size_t count);
/* 0 = clean or info, 1 = warnings, 2 = critical. */
int report_exit_code(const file_report_t *reports, size_t count);

#endif
