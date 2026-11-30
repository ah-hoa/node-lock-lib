/*
 * NodeLock - Monocypher crypto backend (bundled, default).
 *
 * Monocypher is dual-licensed BSD-2-Clause / CC0.
 *
 * SPDX-License-Identifier: MIT
 */
#include "crypto.h"
#include "platform/platform.h"

#include "monocypher.h"

#include <stdlib.h>
#include <string.h>

int nl_crypto_init(void) { return 0; }

int nl_crypto_random(void *buf, size_t len) {
    return nl_platform_random(buf, len);
}

void nl_crypto_hash(uint8_t out[NL_CRYPTO_HASH_BYTES],
                    const void *data, size_t len) {
    crypto_blake2b(out, NL_CRYPTO_HASH_BYTES, (const uint8_t *)data, len);
}

void nl_crypto_hash_keyed(uint8_t out[NL_CRYPTO_HASH_BYTES],
                          const void *key, size_t key_len,
                          const void *data, size_t len) {
    crypto_blake2b_keyed(out, NL_CRYPTO_HASH_BYTES,
                         (const uint8_t *)key, key_len,
                         (const uint8_t *)data, len);
}

int nl_crypto_sign_keypair(uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES],
                           uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES],
                           const uint8_t seed[NL_CRYPTO_SEED_BYTES]) {
    uint8_t copy[NL_CRYPTO_SEED_BYTES];
    memcpy(copy, seed, sizeof(copy));
    crypto_eddsa_key_pair(secret_key, public_key, copy);
    nl_crypto_zero(copy, sizeof(copy));
    return 0;
}

int nl_crypto_sign(uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                   const void *message, size_t message_len,
                   const uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES]) {
    crypto_eddsa_sign(signature, secret_key,
                      (const uint8_t *)message, message_len);
    return 0;
}

/* The eight points of the Ed25519 torsion subgroup, in canonical encoding.
 * An Ed25519 public key that is one of these has a small order, which lets
 * anyone produce a signature that verifies for it (the identity point turns
 * every message into a valid signature).  Monocypher accepts non-canonical
 * encodings for performance, so the canonical check below is required as
 * well: y >= p can alias these points. */
static const uint8_t nl_small_order_keys[8][NL_CRYPTO_PUBLIC_KEY_BYTES] = {
    {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
    {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
     0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
     0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
    {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
     0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
     0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
    {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
     0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
     0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
    {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
     0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
     0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa}};

int nl_crypto_public_key_ok(
    const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]) {
    uint8_t y[NL_CRYPTO_PUBLIC_KEY_BYTES];
    int noncanonical = 1;
    int i;
    int j;

    if (public_key == NULL) {
        return -1;
    }
    memcpy(y, public_key, sizeof(y));
    /* The top bit is the x sign, not part of y. */
    y[31] &= 0x7fu;
    /* Canonical means y < p, with p = 2^255 - 19. */
    for (i = (int)sizeof(y) - 1; i >= 0; --i) {
        uint8_t p = 0xffu;
        if (i == (int)sizeof(y) - 1) {
            p = 0x7fu;
        } else if (i == 0) {
            p = 0xedu;
        }
        if (y[i] < p) {
            noncanonical = 0;
            break;
        }
        if (y[i] > p) {
            break;
        }
    }
    if (noncanonical) {
        return -1;
    }
    for (i = 0; i < 8; ++i) {
        int equal = 1;
        for (j = 0; j < (int)sizeof(y); ++j) {
            if (public_key[j] != nl_small_order_keys[i][j]) {
                equal = 0;
                break;
            }
        }
        if (equal) {
            return -1;
        }
    }
    return 0;
}

int nl_crypto_verify(const uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                     const void *message, size_t message_len,
                     const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]) {
    if (nl_crypto_public_key_ok(public_key) != 0) {
        return -1;
    }
    return crypto_eddsa_check(signature, public_key,
                              (const uint8_t *)message, message_len) == 0
               ? 0
               : -1;
}

int nl_crypto_equal(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    volatile uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

void nl_crypto_zero(void *p, size_t len) {
    if (p != NULL && len != 0) {
        crypto_wipe(p, len);
    }
}

int nl_crypto_kdf(uint8_t out[32], const char *password,
                  const uint8_t salt[16], uint32_t memory_kib,
                  uint32_t passes) {
    crypto_argon2_config config;
    crypto_argon2_inputs inputs;
    void *work;
    size_t work_size;
    size_t password_len;

    if (out == NULL || password == NULL || salt == NULL) {
        return -1;
    }
    if (memory_kib < 8u) {
        memory_kib = 8u;
    }
    if (passes < 1u) {
        passes = 1u;
    }
    work_size = (size_t)memory_kib * 1024u;
    work = malloc(work_size);
    if (work == NULL) {
        return -1;
    }
    password_len = strlen(password);

    config.algorithm = CRYPTO_ARGON2_ID;
    config.nb_blocks = memory_kib;
    config.nb_passes = passes;
    config.nb_lanes = 1;

    inputs.pass = (const uint8_t *)password;
    inputs.salt = salt;
    inputs.pass_size = (uint32_t)password_len;
    inputs.salt_size = 16;

    crypto_argon2(out, 32, work, config, inputs, crypto_argon2_no_extras);
    nl_crypto_zero(work, work_size);
    free(work);
    return 0;
}

int nl_crypto_aead_encrypt(uint8_t *out,
                           uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *plain, size_t len) {
    crypto_aead_lock(out, mac, key, nonce,
                     (const uint8_t *)ad, ad_len,
                     (const uint8_t *)plain, len);
    return 0;
}

int nl_crypto_aead_decrypt(uint8_t *out,
                           const uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *cipher, size_t len) {
    return crypto_aead_unlock(out, mac, key, nonce,
                              (const uint8_t *)ad, ad_len,
                              (const uint8_t *)cipher, len) == 0
               ? 0
               : -1;
}
