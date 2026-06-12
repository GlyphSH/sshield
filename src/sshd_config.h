#ifndef SSHIELD_SSHD_CONFIG_H
#define SSHIELD_SSHD_CONFIG_H

#include <stdio.h>

#include "findings.h"

/* Audits an sshd_config stream. Only global settings are evaluated;
 * directives inside Match blocks are skipped. */
void sshd_config_audit(FILE *fp, findings_t *out);

#endif
