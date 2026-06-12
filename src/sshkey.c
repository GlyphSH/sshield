#include "sshkey.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int b64_value(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static int base64_decode(const char *in, unsigned char *out, size_t cap, size_t *outlen)
{
    size_t n = 0;
    unsigned acc = 0;
    int nbits = 0;
    for (const char *p = in; *p != '\0' && *p != '='; p++) {
        const int v = b64_value((unsigned char)*p);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (unsigned)v;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (n >= cap)
                return -1;
            out[n++] = (unsigned char)((acc >> nbits) & 0xffu);
        }
    }
    *outlen = n;
    return 0;
}

typedef struct {
    const unsigned char *p;
    size_t len;
    size_t off;
} wire_t;

static int wire_string(wire_t *w, const unsigned char **data, size_t *len)
{
    if (w->len - w->off < 4)
        return -1;
    const uint32_t n = ((uint32_t)w->p[w->off] << 24) | ((uint32_t)w->p[w->off + 1] << 16) |
                       ((uint32_t)w->p[w->off + 2] << 8) | (uint32_t)w->p[w->off + 3];
    w->off += 4;
    if (n > w->len - w->off)
        return -1;
    *data = w->p + w->off;
    *len = n;
    w->off += n;
    return 0;
}

/* Significant bits of a wire-format mpint (big-endian, may carry a leading
 * zero byte to keep the sign positive). */
static int mpint_bits(const unsigned char *d, size_t len)
{
    size_t i = 0;
    while (i < len && d[i] == 0)
        i++;
    if (i == len)
        return 0;
    int top = 0;
    for (unsigned char b = d[i]; b != 0; b >>= 1)
        top++;
    return (int)((len - i - 1) * 8) + top;
}

static int next_mpint_bits(wire_t *w)
{
    const unsigned char *d = NULL;
    size_t len = 0;
    if (wire_string(w, &d, &len) != 0)
        return 0;
    return mpint_bits(d, len);
}

static int rsa_modulus_bits(wire_t *w)
{
    const unsigned char *d = NULL;
    size_t len = 0;
    if (wire_string(w, &d, &len) != 0) /* public exponent e */
        return 0;
    return next_mpint_bits(w); /* modulus n */
}

static void classify(pubkey_info_t *info, wire_t *w)
{
    if (strcmp(info->algo, "ssh-ed25519") == 0) {
        info->type = KEY_ED25519;
        info->bits = 256;
    } else if (strncmp(info->algo, "sk-", 3) == 0) {
        info->type = KEY_SK;
        info->bits = 256;
    } else if (strcmp(info->algo, "ssh-rsa") == 0) {
        info->type = KEY_RSA;
        info->bits = rsa_modulus_bits(w);
    } else if (strcmp(info->algo, "ssh-dss") == 0) {
        info->type = KEY_DSA;
        info->bits = next_mpint_bits(w); /* prime p */
    } else if (strncmp(info->algo, "ecdsa-sha2-nistp", 16) == 0) {
        info->type = KEY_ECDSA;
        info->bits = atoi(info->algo + 16);
    } else {
        info->type = KEY_UNKNOWN;
    }
}

int sshkey_parse_blob(const char *b64, pubkey_info_t *info)
{
    unsigned char buf[8192];
    size_t len = 0;

    memset(info, 0, sizeof *info);
    if (b64 == NULL || base64_decode(b64, buf, sizeof buf, &len) != 0)
        return -1;

    wire_t w = { buf, len, 0 };
    const unsigned char *algo = NULL;
    size_t algo_len = 0;
    if (wire_string(&w, &algo, &algo_len) != 0 || algo_len == 0 || algo_len >= sizeof info->algo)
        return -1;
    memcpy(info->algo, algo, algo_len);
    info->algo[algo_len] = '\0';

    classify(info, &w);
    return 0;
}
