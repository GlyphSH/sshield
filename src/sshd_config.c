#include "sshd_config.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    bool password_auth;
    bool password_auth_off;
    bool permit_root;
    bool kbd_interactive;
    bool client_alive;
} seen_t;

/* Directives whose exact (lowercased) value is a finding. */
static const struct {
    const char *key;
    const char *value;
    severity_t severity;
    const char *message;
} k_value_checks[] = {
    { "permitrootlogin", "yes", SEV_CRIT,
      "PermitRootLogin yes - root can log in directly; set it to 'no'" },
    { "permitrootlogin", "prohibit-password", SEV_WARN,
      "PermitRootLogin prohibit-password - prefer 'no' unless root keys are required" },
    { "passwordauthentication", "yes", SEV_CRIT,
      "PasswordAuthentication yes - passwords can be brute-forced; use keys only" },
    { "permitemptypasswords", "yes", SEV_CRIT,
      "PermitEmptyPasswords yes - accounts with empty passwords can log in" },
    { "x11forwarding", "yes", SEV_WARN,
      "X11Forwarding yes - exposes the client X server; disable unless required" },
    { "permituserenvironment", "yes", SEV_WARN,
      "PermitUserEnvironment yes - users can inject environment such as LD_PRELOAD" },
    { "kbdinteractiveauthentication", "yes", SEV_WARN,
      "KbdInteractiveAuthentication yes - PAM can still accept passwords" },
    { "challengeresponseauthentication", "yes", SEV_WARN,
      "ChallengeResponseAuthentication yes - PAM can still accept passwords" },
};

/* Algorithm lists that contain a weak entry (substring match on the value). */
static const struct {
    const char *key;
    const char *needle;
    severity_t severity;
    const char *message;
} k_weak_crypto[] = {
    { "ciphers", "cbc", SEV_CRIT, "Ciphers include a CBC-mode cipher - plaintext-recovery attacks" },
    { "ciphers", "arcfour", SEV_CRIT, "Ciphers include arcfour (RC4) - broken stream cipher" },
    { "ciphers", "3des", SEV_CRIT, "Ciphers include 3DES - 64-bit blocks (Sweet32)" },
    { "macs", "md5", SEV_CRIT, "MACs include MD5 - broken hash" },
    { "macs", "sha1", SEV_WARN, "MACs include SHA-1 - deprecated hash" },
    { "kexalgorithms", "group1-sha1", SEV_CRIT,
      "KexAlgorithms include diffie-hellman-group1-sha1 - Logjam-class weakness" },
    { "kexalgorithms", "group14-sha1", SEV_WARN,
      "KexAlgorithms include diffie-hellman-group14-sha1 - deprecated" },
    { "kexalgorithms", "group-exchange-sha1", SEV_WARN,
      "KexAlgorithms include group-exchange-sha1 - deprecated" },
};

static void lowercase(char *s)
{
    for (; *s != '\0'; s++)
        *s = (char)tolower((unsigned char)*s);
}

/* Splits "Key value" / "Key=value" in place; returns false for blanks and
 * comments. Key and value come back lowercased. */
static bool split_directive(char *line, char **key, char **value)
{
    char *p = line;
    while (isspace((unsigned char)*p))
        p++;
    if (*p == '\0' || *p == '#')
        return false;
    *key = p;
    while (*p != '\0' && !isspace((unsigned char)*p) && *p != '=')
        p++;
    if (*p != '\0')
        *p++ = '\0';
    while (isspace((unsigned char)*p) || *p == '=')
        p++;
    *value = p;
    char *end = p + strlen(p);
    while (end > p && isspace((unsigned char)end[-1]))
        end--;
    *end = '\0';
    lowercase(*key);
    lowercase(*value);
    return true;
}

static void check_values(const char *key, const char *value, int line, findings_t *out)
{
    for (size_t i = 0; i < sizeof k_value_checks / sizeof k_value_checks[0]; i++) {
        if (strcmp(key, k_value_checks[i].key) == 0 && strcmp(value, k_value_checks[i].value) == 0)
            findings_add(out, k_value_checks[i].severity, line, "%s", k_value_checks[i].message);
    }
}

static void check_crypto(const char *key, const char *value, int line, findings_t *out)
{
    for (size_t i = 0; i < sizeof k_weak_crypto / sizeof k_weak_crypto[0]; i++) {
        if (strcmp(key, k_weak_crypto[i].key) == 0 && strstr(value, k_weak_crypto[i].needle) != NULL)
            findings_add(out, k_weak_crypto[i].severity, line, "%s", k_weak_crypto[i].message);
    }
}

static void check_numeric(const char *key, const char *value, int line, findings_t *out)
{
    if (strcmp(key, "maxauthtries") == 0 && atoi(value) > 4) {
        findings_add(out, SEV_WARN, line,
                     "MaxAuthTries %d - allows many guesses per connection; 3-4 is plenty", atoi(value));
    } else if (strcmp(key, "logingracetime") == 0 && atoi(value) > 60) {
        findings_add(out, SEV_INFO, line,
                     "LoginGraceTime %s - long window for unauthenticated connections", value);
    } else if (strcmp(key, "protocol") == 0 && strchr(value, '1') != NULL) {
        findings_add(out, SEV_CRIT, line, "Protocol %s - SSH protocol 1 is fundamentally broken", value);
    } else if (strcmp(key, "clientaliveinterval") == 0 && atoi(value) == 0) {
        findings_add(out, SEV_INFO, line, "ClientAliveInterval 0 - idle sessions never time out");
    }
}

static void update_seen(const char *key, const char *value, seen_t *seen)
{
    if (strcmp(key, "passwordauthentication") == 0) {
        seen->password_auth = true;
        if (strcmp(value, "no") == 0)
            seen->password_auth_off = true;
    } else if (strcmp(key, "permitrootlogin") == 0) {
        seen->permit_root = true;
    } else if (strcmp(key, "kbdinteractiveauthentication") == 0 ||
               strcmp(key, "challengeresponseauthentication") == 0) {
        seen->kbd_interactive = true;
    } else if (strcmp(key, "clientaliveinterval") == 0) {
        seen->client_alive = true;
    }
}

/* OpenSSH defaults matter as much as what the file says. */
static void check_absent(const seen_t *seen, findings_t *out)
{
    if (!seen->password_auth)
        findings_add(out, SEV_WARN, 0,
                     "PasswordAuthentication not set - OpenSSH defaults to yes (password logins allowed)");
    if (seen->password_auth_off && !seen->kbd_interactive)
        findings_add(out, SEV_WARN, 0,
                     "KbdInteractiveAuthentication not set - PAM may still accept password-style logins");
    if (!seen->permit_root)
        findings_add(out, SEV_INFO, 0, "PermitRootLogin not set - defaults to prohibit-password");
    if (!seen->client_alive)
        findings_add(out, SEV_INFO, 0, "ClientAliveInterval not set - idle sessions never time out");
}

void sshd_config_audit(FILE *fp, findings_t *out)
{
    char line[1024];
    int lineno = 0;
    bool in_match = false;
    seen_t seen = { false, false, false, false, false };

    while (fgets(line, sizeof line, fp) != NULL) {
        lineno++;
        char *key = NULL;
        char *value = NULL;
        if (!split_directive(line, &key, &value))
            continue;
        if (strcmp(key, "match") == 0) {
            in_match = true;
            continue;
        }
        if (in_match)
            continue;
        check_values(key, value, lineno, out);
        check_crypto(key, value, lineno, out);
        check_numeric(key, value, lineno, out);
        update_seen(key, value, &seen);
    }
    check_absent(&seen, out);
}
