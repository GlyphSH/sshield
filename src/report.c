#include "report.h"

char report_grade(const findings_t *f)
{
    if (f->count == 0)
        return 'A';
    switch (findings_worst(f)) {
    case SEV_CRIT:
        return 'F';
    case SEV_WARN:
        return 'C';
    default:
        return 'B';
    }
}

static const char *kind_label(file_kind_t kind)
{
    return (kind == FILE_KIND_SSHD) ? "sshd_config" : "authorized_keys";
}

static const char *severity_label(severity_t severity)
{
    switch (severity) {
    case SEV_CRIT:
        return "CRIT";
    case SEV_WARN:
        return "WARN";
    default:
        return "INFO";
    }
}

static void human_one(FILE *out, const file_report_t *r)
{
    fprintf(out, "%s  %s  GRADE %c\n", kind_label(r->kind), r->path, report_grade(&r->findings));
    if (r->findings.count == 0) {
        fprintf(out, "  ok - no findings\n");
        return;
    }
    for (size_t i = 0; i < r->findings.count; i++) {
        const finding_t *const fd = &r->findings.items[i];
        if (fd->line > 0)
            fprintf(out, "  %-4s  line %d: %s\n", severity_label(fd->severity), fd->line, fd->message);
        else
            fprintf(out, "  %-4s  %s\n", severity_label(fd->severity), fd->message);
    }
}

void report_human(FILE *out, const file_report_t *reports, size_t count)
{
    size_t crit = 0;
    size_t warn = 0;
    size_t info = 0;
    for (size_t i = 0; i < count; i++) {
        if (i > 0)
            fputc('\n', out);
        human_one(out, &reports[i]);
        crit += findings_count_severity(&reports[i].findings, SEV_CRIT);
        warn += findings_count_severity(&reports[i].findings, SEV_WARN);
        info += findings_count_severity(&reports[i].findings, SEV_INFO);
    }
    fprintf(out, "\n%zu critical, %zu warning(s), %zu info\n", crit, warn, info);
}

static void json_escape(FILE *out, const char *s)
{
    for (; *s != '\0'; s++) {
        if (*s == '"' || *s == '\\')
            fputc('\\', out);
        fputc(*s, out);
    }
}

static void json_one(FILE *out, const file_report_t *r)
{
    fprintf(out, "    {\n      \"path\": \"");
    json_escape(out, r->path);
    fprintf(out, "\",\n      \"kind\": \"%s\",\n      \"grade\": \"%c\",\n      \"findings\": [",
            kind_label(r->kind), report_grade(&r->findings));
    for (size_t i = 0; i < r->findings.count; i++) {
        const finding_t *const fd = &r->findings.items[i];
        fprintf(out, "%s\n        {\"severity\": \"%s\", \"line\": %d, \"message\": \"",
                (i > 0) ? "," : "", severity_label(fd->severity), fd->line);
        json_escape(out, fd->message);
        fprintf(out, "\"}");
    }
    fprintf(out, "%s]\n    }", (r->findings.count > 0) ? "\n      " : "");
}

void report_json(FILE *out, const file_report_t *reports, size_t count)
{
    fprintf(out, "{\n  \"files\": [\n");
    for (size_t i = 0; i < count; i++) {
        json_one(out, &reports[i]);
        fprintf(out, "%s\n", (i + 1 < count) ? "," : "");
    }
    fprintf(out, "  ],\n  \"exit_code\": %d\n}\n", report_exit_code(reports, count));
}

int report_exit_code(const file_report_t *reports, size_t count)
{
    int worst = 0;
    for (size_t i = 0; i < count; i++) {
        if (reports[i].findings.count == 0)
            continue;
        const severity_t sev = findings_worst(&reports[i].findings);
        const int code = (sev == SEV_CRIT) ? 2 : (sev == SEV_WARN) ? 1 : 0;
        if (code > worst)
            worst = code;
    }
    return worst;
}
