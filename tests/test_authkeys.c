#include "test_common.h"

#include "authkeys.h"

#define ED25519_A "AAAAC3NzaC1lZDI1NTE5AAAAIAvktmK8Mrffnh1c6q6DbNe1pd/dMTPqTUHco9aH1TP2"
#define ED25519_B "AAAAC3NzaC1lZDI1NTE5AAAAIGAecEGoY9vefaJFUZ3NtqJs3IdlK7XoOYquIINMbN+4"
#define RSA2048                                                                                  \
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDUdzJUDbDp39ckOYd/iduNJGwQqoupWZY+0AGAwj8YyFV9/u1COR/Pr1+P"  \
    "HmG2FZoEI8NwoE5/gbKxtGqXgxeNWEUKI6k/pJBn5ywJBs57F9bw8aSMVgQJiRZFlvTlDexrKNSgdiHaJ5ArpYlc"  \
    "B/KIjcIs02JNd67zgQBq9bu0zf0YgOs35wrJFOl9CbnmAoIGp752ZWdUfTMq+raMVQYiapp5U7UR77Pjok0GQb5q"  \
    "o2IYBXzWNcqAs1tm2ePwdQ/t2/DXlNP6MmJOMXgn4MJbArSs7/rd+IDB+GWrg6IusqAnLULGYqq+n15TReUJIpey"  \
    "QIXF1cbbgnn7ObF6daCh"
#define RSA1024                                                                                  \
    "AAAAB3NzaC1yc2EAAAADAQABAAAAgQC9nzQrZgzzrlT2hzasnfVtjxYf8R4VdoA7JxWe75PVEhFb12XMTlIeYExa"  \
    "Z0AOhXQRw1+b3lgJfNP5iS8n0jK+Bqmr+PGBsN/O8jq6uBSW67d+0dMuyNYM0vhqgJ+l88x3AzRJtrjOTJok2CL5"  \
    "VKwfDydU9+psPW32QsOS+FxFrQ=="

static findings_t audit(const char *content)
{
    findings_t f;
    findings_init(&f);
    FILE *const fp = tmp_from(content);
    if (fp != NULL) {
        authkeys_audit(fp, &f);
        fclose(fp);
    }
    return f;
}

static void test_mixed_file(void)
{
    findings_t f = audit(
        "# keys\n"
        "\n"
        "ssh-ed25519 " ED25519_A " laptop\n"                                  /* line 3 */
        "restrict,from=\"10.0.0.0/24\" ssh-ed25519 " ED25519_B " deploy\n"    /* line 4 */
        "ssh-rsa " RSA2048 " old-laptop\n"                                    /* line 5 */
        "ssh-rsa " RSA1024 " ancient-backup\n"                                /* line 6 */
        "ssh-ed25519 " ED25519_A " duplicate\n"                               /* line 7 */
        "this is not a key at all\n");                                        /* line 8 */

    CHECK(has_finding(&f, SEV_INFO, "ssh-ed25519 key without from="));
    CHECK(has_finding(&f, SEV_WARN, "2048-bit RSA key"));
    CHECK(has_finding(&f, SEV_CRIT, "1024-bit RSA key"));
    CHECK(has_finding(&f, SEV_WARN, "duplicate of the key on line 3"));
    CHECK(has_finding(&f, SEV_WARN, "unparseable entry"));

    /* The restricted deploy key on line 4 must produce no findings. */
    for (size_t i = 0; i < f.count; i++)
        CHECK(f.items[i].line != 4);

    findings_free(&f);
}

static void test_clean_file(void)
{
    findings_t f = audit("restrict,from=\"192.0.2.0/24\" ssh-ed25519 " ED25519_A " ci\n");
    CHECK(f.count == 0);
    findings_free(&f);
}

static void test_comments_and_blanks_ignored(void)
{
    findings_t f = audit("# nothing here\n\n   \n");
    CHECK(f.count == 0);
    findings_free(&f);
}

int main(void)
{
    test_mixed_file();
    test_clean_file();
    test_comments_and_blanks_ignored();
    return (test_failures != 0) ? 1 : 0;
}
