#include "test_common.h"

#include "sshkey.h"

/* Real keys generated with ssh-keygen; only the base64 blob matters here. */
static const char k_ed25519[] =
    "AAAAC3NzaC1lZDI1NTE5AAAAIAvktmK8Mrffnh1c6q6DbNe1pd/dMTPqTUHco9aH1TP2";
static const char k_rsa2048[] =
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDUdzJUDbDp39ckOYd/iduNJGwQqoupWZY+0AGAwj8YyFV9/u1COR/Pr1+P"
    "HmG2FZoEI8NwoE5/gbKxtGqXgxeNWEUKI6k/pJBn5ywJBs57F9bw8aSMVgQJiRZFlvTlDexrKNSgdiHaJ5ArpYlc"
    "B/KIjcIs02JNd67zgQBq9bu0zf0YgOs35wrJFOl9CbnmAoIGp752ZWdUfTMq+raMVQYiapp5U7UR77Pjok0GQb5q"
    "o2IYBXzWNcqAs1tm2ePwdQ/t2/DXlNP6MmJOMXgn4MJbArSs7/rd+IDB+GWrg6IusqAnLULGYqq+n15TReUJIpey"
    "QIXF1cbbgnn7ObF6daCh";
static const char k_rsa1024[] =
    "AAAAB3NzaC1yc2EAAAADAQABAAAAgQC9nzQrZgzzrlT2hzasnfVtjxYf8R4VdoA7JxWe75PVEhFb12XMTlIeYExa"
    "Z0AOhXQRw1+b3lgJfNP5iS8n0jK+Bqmr+PGBsN/O8jq6uBSW67d+0dMuyNYM0vhqgJ+l88x3AzRJtrjOTJok2CL5"
    "VKwfDydU9+psPW32QsOS+FxFrQ==";
static const char k_ecdsa[] =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBIvHM+0mT8ByAr1NlqiriGHG2odrPIlhUdxq"
    "ySPI2068/neYDu0nN2PviS+Hz6MzXlnvebd3LgxjZfBZRppwiyI=";
/* Hand-built blob: just the wire string "ssh-dss" (type detection only). */
static const char k_dss[] = "AAAAB3NzaC1kc3M=";

int main(void)
{
    pubkey_info_t info;

    CHECK(sshkey_parse_blob(k_ed25519, &info) == 0);
    CHECK(info.type == KEY_ED25519);
    CHECK(info.bits == 256);
    CHECK(strcmp(info.algo, "ssh-ed25519") == 0);

    CHECK(sshkey_parse_blob(k_rsa2048, &info) == 0);
    CHECK(info.type == KEY_RSA);
    CHECK(info.bits == 2048);

    CHECK(sshkey_parse_blob(k_rsa1024, &info) == 0);
    CHECK(info.type == KEY_RSA);
    CHECK(info.bits == 1024);

    CHECK(sshkey_parse_blob(k_ecdsa, &info) == 0);
    CHECK(info.type == KEY_ECDSA);
    CHECK(info.bits == 256);

    CHECK(sshkey_parse_blob(k_dss, &info) == 0);
    CHECK(info.type == KEY_DSA);

    CHECK(sshkey_parse_blob("!!!not-base64!!!", &info) == -1);
    CHECK(sshkey_parse_blob("AAAA", &info) == -1); /* too short for a wire string */
    CHECK(sshkey_parse_blob("", &info) == -1);
    CHECK(sshkey_parse_blob(NULL, &info) == -1);

    return (test_failures != 0) ? 1 : 0;
}
