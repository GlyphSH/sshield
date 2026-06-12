#include "test_common.h"

#include "sshd_config.h"

static void test_bad_config(void)
{
    FILE *const fp = tmp_from(
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "X11Forwarding yes\n"
        "MaxAuthTries 10\n"
        "Protocol 2,1\n"
        "Ciphers aes128-cbc,aes256-ctr\n"
        "MACs hmac-md5,hmac-sha2-256\n"
        "KexAlgorithms diffie-hellman-group1-sha1\n"
        "Match User backup\n"
        "PermitEmptyPasswords yes\n");
    CHECK(fp != NULL);

    findings_t f;
    findings_init(&f);
    sshd_config_audit(fp, &f);
    fclose(fp);

    CHECK(has_finding(&f, SEV_CRIT, "PermitRootLogin yes"));
    CHECK(has_finding(&f, SEV_CRIT, "PasswordAuthentication yes"));
    CHECK(has_finding(&f, SEV_WARN, "X11Forwarding yes"));
    CHECK(has_finding(&f, SEV_WARN, "MaxAuthTries 10"));
    CHECK(has_finding(&f, SEV_CRIT, "SSH protocol 1"));
    CHECK(has_finding(&f, SEV_CRIT, "CBC-mode cipher"));
    CHECK(has_finding(&f, SEV_CRIT, "MD5"));
    CHECK(has_finding(&f, SEV_CRIT, "group1-sha1"));
    /* Inside a Match block: must not be reported as a global setting. */
    CHECK(!has_any_finding(&f, "PermitEmptyPasswords"));
    /* PasswordAuthentication was set, so no defaults warning for it. */
    CHECK(!has_any_finding(&f, "PasswordAuthentication not set"));

    findings_free(&f);
}

static void test_good_config(void)
{
    FILE *const fp = tmp_from(
        "# hardened config\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PermitEmptyPasswords no\n"
        "X11Forwarding no\n"
        "MaxAuthTries 3\n"
        "ClientAliveInterval 300\n"
        "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n");
    CHECK(fp != NULL);

    findings_t f;
    findings_init(&f);
    sshd_config_audit(fp, &f);
    fclose(fp);

    CHECK(f.count == 0);
    findings_free(&f);
}

static void test_defaults(void)
{
    FILE *const fp = tmp_from("Port 22\n");
    CHECK(fp != NULL);

    findings_t f;
    findings_init(&f);
    sshd_config_audit(fp, &f);
    fclose(fp);

    CHECK(has_finding(&f, SEV_WARN, "PasswordAuthentication not set"));
    CHECK(has_finding(&f, SEV_INFO, "PermitRootLogin not set"));
    CHECK(has_finding(&f, SEV_INFO, "ClientAliveInterval not set"));
    findings_free(&f);
}

static void test_pam_gap(void)
{
    /* Passwords off but PAM keyboard-interactive left at its default. */
    FILE *const fp = tmp_from(
        "PasswordAuthentication no\n"
        "PermitRootLogin no\n"
        "ClientAliveInterval 300\n");
    CHECK(fp != NULL);

    findings_t f;
    findings_init(&f);
    sshd_config_audit(fp, &f);
    fclose(fp);

    CHECK(has_finding(&f, SEV_WARN, "KbdInteractiveAuthentication not set"));
    findings_free(&f);
}

static void test_equals_syntax(void)
{
    FILE *const fp = tmp_from("PermitRootLogin=yes\n");
    CHECK(fp != NULL);

    findings_t f;
    findings_init(&f);
    sshd_config_audit(fp, &f);
    fclose(fp);

    CHECK(has_finding(&f, SEV_CRIT, "PermitRootLogin yes"));
    findings_free(&f);
}

int main(void)
{
    test_bad_config();
    test_good_config();
    test_defaults();
    test_pam_gap();
    test_equals_syntax();
    return (test_failures != 0) ? 1 : 0;
}
