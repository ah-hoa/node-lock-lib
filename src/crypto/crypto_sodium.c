/*
 * NodeLock - libsodium crypto backend (optional).
 *
 * Build with -DNODELOCK_CRYPTO=sodium and have libsodium available.
 *
 * SPDX-License-Identifier: MIT
 */
#include "crypto.h"

#include <sodium.h>

#include <string.h>

#ifdef NODELOCK_FAULT_INJECTION
#include "platform/fault_inject.h"
#endif

int nl_crypto_init(void) { return sodium_init() < 0 ? -1 : 0; }

int nl_crypto_random(void *buf, size_t len) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_RANDOM, NULL)) {
        return -1;
    }
#endif
    randombytes_buf(buf, len);
    return 0;
}

void nl_crypto_hash(uint8_t out[NL_CRYPTO_HASH_BYTES],
                    const void *data, size_t len) {
    crypto_generichash(out, NL_CRYPTO_HASH_BYTES,
                       (const unsigned char *)data, len, NULL, 0);
}

void nl_crypto_hash_keyed(uint8_t out[NL_CRYPTO_HASH_BYTES],
                          const void *key, size_t key_len,
                          const void *data, size_t len) {
    crypto_generichash(out, NL_CRYPTO_HASH_BYTES,
                       (const unsigned char *)data, len,
                       (const unsigned char *)key, key_len);
}

int nl_crypto_sign_keypair(uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES],
                           uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES],
                           const uint8_t seed[NL_CRYPTO_SEED_BYTES]) {
    return crypto_sign_seed_keypair(public_key, secret_key, seed) == 0 ? 0 : -1;
}

int nl_crypto_sign(uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                   const void *message, size_t message_len,
                   const uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES]) {
    unsigned long long sig_len = 0;
    return crypto_sign_detached(signature, &sig_len,
                                (const unsigned char *)message, message_len,
                                secret_key) == 0
               ? 0
               : -1;
}

int nl_crypto_public_key_ok(
    const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]) {
    if (public_key == NULL) {
        return -1;
    }
    /* libsodium rejects non-canonical and small-order points here. */
    return crypto_core_ed25519_is_valid_point(public_key) == 1 ? 0 : -1;
}

int nl_crypto_verify(const uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                     const void *message, size_t message_len,
                     const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]) {
    if (nl_crypto_public_key_ok(public_key) != 0) {
        return -1;
    }
    return crypto_sign_verify_detached(signature,
                                       (const unsigned char *)message,
                                       message_len,
                                       public_key) == 0
               ? 0
               : -1;
}

int nl_crypto_equal(const void *a, const void *b, size_t len) {
    return sodium_memcmp(a, b, len) == 0;
}

void nl_crypto_zero(void *p, size_t len) {
    if (p != NULL && len != 0) {
        sodium_memzero(p, len);
    }
}

int nl_crypto_kdf(uint8_t out[32], const char *password,
                  const uint8_t salt[16], uint32_t memory_kib,
                  uint32_t passes) {
    if (out == NULL || password == NULL || salt == NULL) {
        return -1;
    }
    return crypto_pwhash(out, 32, password, strlen(password), salt,
                         (unsigned long long)passes,
                         (size_t)memory_kib * 1024u,
                         crypto_pwhash_ALG_ARGON2ID13) == 0
               ? 0
               : -1;
}

int nl_crypto_aead_encrypt(uint8_t *out,
                           uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *plain, size_t len) {
    unsigned long long mac_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt_detached(
            out, mac, &mac_len, (const unsigned char *)plain, len,
            (const unsigned char *)ad, ad_len, NULL, nonce, key) != 0) {
        return -1;
    }
    return mac_len == NL_CRYPTO_AEAD_MAC_BYTES ? 0 : -1;
}

int nl_crypto_aead_decrypt(uint8_t *out,
                           const uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *cipher, size_t len) {
    return crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
               out, NULL, (const unsigned char *)cipher, len, mac,
               (const unsigned char *)ad, ad_len, nonce, key) == 0
               ? 0
               : -1;
}
