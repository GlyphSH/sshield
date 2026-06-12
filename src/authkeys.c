#include "authkeys.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "sshkey.h"

typedef struct {
    char *b64;
    int line;
} seen_key_t;

typedef struct {
    seen_key_t *items;
    size_t count;
    size_t cap;
} seen_keys_t;

static char *xstrdup(const char *s)
{
    const size_t n = strlen(s) + 1;
    char *const copy = malloc(n);
    if (copy != NULL)
        memcpy(copy, s, n);
    return copy;
}

/* Returns the next whitespace-separated field, honoring double quotes so
 * options like from="10.0.0.0/8,!10.0.5.1" stay one field. */
static char *next_field(char **cursor)
{
    char *p = *cursor;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0')
        return NULL;
    char *const start = p;
    bool quoted = false;
    while (*p != '\0' && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"')
            quoted = !quoted;
        p++;
    }
    if (*p != '\0')
        *p++ = '\0';
    *cursor = p;
    return start;
}

static bool is_key_type(const char *tok)
{
    return strncmp(tok, "ssh-", 4) == 0 || strncmp(tok, "ecdsa-", 6) == 0 ||
           strncmp(tok, "sk-", 3) == 0;
}

static bool has_restriction(const char *options)
{
    return strstr(options, "from=") != NULL || strstr(options, "command=") != NULL ||
           strstr(options, "restrict") != NULL;
}

static void check_key(const pubkey_info_t *info, int line, findings_t *out)
{
    switch (info->type) {
    case KEY_DSA:
        findings_add(out, SEV_CRIT, line,
                     "ssh-dss (DSA) key - rejected by modern OpenSSH; replace with ed25519");
        break;
    case KEY_RSA:
        if (info->bits < 2048)
            findings_add(out, SEV_CRIT, line,
                         "%d-bit RSA key - too small to be safe; replace with ed25519", info->bits);
        else if (info->bits < 3072)
            findings_add(out, SEV_WARN, line,
                         "%d-bit RSA key - below current 3072-bit guidance; rotate to ed25519",
                         info->bits);
        break;
    case KEY_ECDSA:
        findings_add(out, SEV_INFO, line,
                     "ECDSA (NIST P-%d) key - fine today, but ed25519 is preferred", info->bits);
        break;
    default:
        break;
    }
}

static void check_duplicate(const char *b64, int line, findings_t *out, seen_keys_t *seen)
{
    for (size_t i = 0; i < seen->count; i++) {
        if (strcmp(seen->items[i].b64, b64) == 0) {
            findings_add(out, SEV_WARN, line, "duplicate of the key on line %d",
                         seen->items[i].line);
            return;
        }
    }
    if (seen->count == seen->cap) {
        const size_t cap = (seen->cap != 0) ? seen->cap * 2 : 8;
        seen_key_t *const grown = realloc(seen->items, cap * sizeof *grown);
        if (grown == NULL)
            return;
        seen->items = grown;
        seen->cap = cap;
    }
    char *const copy = xstrdup(b64);
    if (copy == NULL)
        return;
    seen->items[seen->count].b64 = copy;
    seen->items[seen->count].line = line;
    seen->count++;
}

static void audit_line(char *line, int lineno, findings_t *out, seen_keys_t *seen)
{
    line[strcspn(line, "\r\n")] = '\0';
    char *cursor = line;
    char *const first = next_field(&cursor);
    if (first == NULL || first[0] == '#')
        return;

    const char *options = NULL;
    char *keytype = first;
    if (!is_key_type(first)) {
        options = first;
        keytype = next_field(&cursor);
    }
    char *const b64 = (keytype != NULL) ? next_field(&cursor) : NULL;

    pubkey_info_t info;
    if (b64 == NULL || sshkey_parse_blob(b64, &info) != 0 || info.type == KEY_UNKNOWN) {
        findings_add(out, SEV_WARN, lineno, "unparseable entry - sshd silently ignores it");
        return;
    }
    check_key(&info, lineno, out);
    if (options == NULL || !has_restriction(options))
        findings_add(out, SEV_INFO, lineno,
                     "%s key without from=/command=/restrict options - usable from anywhere",
                     info.algo);
    check_duplicate(b64, lineno, out, seen);
}

void authkeys_audit(FILE *fp, findings_t *out)
{
    char line[8192];
    int lineno = 0;
    seen_keys_t seen = { NULL, 0, 0 };

    while (fgets(line, sizeof line, fp) != NULL) {
        lineno++;
        audit_line(line, lineno, out, &seen);
    }
    for (size_t i = 0; i < seen.count; i++)
        free(seen.items[i].b64);
    free(seen.items);
}
