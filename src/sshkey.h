#ifndef SSHIELD_SSHKEY_H
#define SSHIELD_SSHKEY_H

typedef enum {
    KEY_UNKNOWN = 0,
    KEY_RSA,
    KEY_DSA,
    KEY_ECDSA,
    KEY_ED25519,
    KEY_SK, /* FIDO/U2F security key */
} key_type_t;

typedef struct {
    key_type_t type;
    int bits;
    char algo[64];
} pubkey_info_t;

/* Decodes the base64 blob of a public key entry and identifies the algorithm
 * and key size from the SSH wire format (RFC 4253 section 6.6).
 * Returns 0 on success, -1 if the blob is not a valid key. */
int sshkey_parse_blob(const char *b64, pubkey_info_t *info);

#endif
