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

int nl_crypto_verify(const uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                     const void *message, size_t message_len,
                     const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]) {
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
