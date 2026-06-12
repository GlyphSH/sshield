#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "authkeys.h"
#include "report.h"
#include "sshd_config.h"

#define SSHIELD_VERSION "1.0.0"

static void usage(FILE *out)
{
    fprintf(out, "usage: sshield [--json] <sshd_config | authorized_keys> ...\n");
}

/* Decides what kind of file this is from its first contentful line:
 * authorized_keys entries carry a key type token and a base64 blob. */
static file_kind_t sniff_kind(FILE *fp)
{
    char line[8192];
    file_kind_t kind = FILE_KIND_SSHD;
    while (fgets(line, sizeof line, fp) != NULL) {
        const char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#')
            continue;
        if (strncmp(p, "ssh-", 4) == 0 || strncmp(p, "ecdsa-", 6) == 0 ||
            strncmp(p, "sk-", 3) == 0 || strstr(p, " AAAA") != NULL)
            kind = FILE_KIND_AUTHKEYS;
        break;
    }
    rewind(fp);
    return kind;
}

static void check_permissions(const char *path, findings_t *out)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
        findings_add(out, SEV_CRIT, 0, "file is group/world-writable (mode %03o) - anyone can edit it",
                     (unsigned)(st.st_mode & 0777u));
}

static int audit_file(const char *path, file_report_t *report)
{
    FILE *const fp = fopen(path, "r");
    if (fp == NULL) {
        fprintf(stderr, "sshield: %s: cannot open\n", path);
        return -1;
    }
    report->path = path;
    findings_init(&report->findings);
    report->kind = sniff_kind(fp);
    if (report->kind == FILE_KIND_SSHD)
        sshd_config_audit(fp, &report->findings);
    else
        authkeys_audit(fp, &report->findings);
    fclose(fp);
    check_permissions(path, &report->findings);
    return 0;
}

int main(int argc, char **argv)
{
    bool json = false;
    int first = 1;

    for (; first < argc && argv[first][0] == '-'; first++) {
        if (strcmp(argv[first], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[first], "--version") == 0) {
            printf("sshield %s\n", SSHIELD_VERSION);
            return 0;
        } else {
            usage(stderr);
            return 2;
        }
    }
    const int nfiles = argc - first;
    if (nfiles <= 0) {
        usage(stderr);
        return 2;
    }

    file_report_t *const reports = calloc((size_t)nfiles, sizeof *reports);
    if (reports == NULL)
        return 2;

    int rc = 0;
    for (int i = 0; i < nfiles && rc == 0; i++)
        rc = audit_file(argv[first + i], &reports[i]);

    if (rc == 0) {
        if (json)
            report_json(stdout, reports, (size_t)nfiles);
        else
            report_human(stdout, reports, (size_t)nfiles);
        rc = report_exit_code(reports, (size_t)nfiles);
    } else {
        rc = 2;
    }

    for (int i = 0; i < nfiles; i++)
        findings_free(&reports[i].findings);
    free(reports);
    return rc;
}
