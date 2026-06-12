#ifndef SSHIELD_AUTHKEYS_H
#define SSHIELD_AUTHKEYS_H

#include <stdio.h>

#include "findings.h"

/* Audits an authorized_keys stream: weak key types and sizes, missing
 * restriction options, duplicates, unparseable entries. */
void authkeys_audit(FILE *fp, findings_t *out);

#endif
