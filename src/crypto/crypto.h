/*
 * NodeLock - internal crypto backend interface.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_CRYPTO_H
#define NODELOCK_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NL_CRYPTO_HASH_BYTES 32
#define NL_CRYPTO_PUBLIC_KEY_BYTES 32
#define NL_CRYPTO_SECRET_KEY_BYTES 64
#define NL_CRYPTO_SEED_BYTES 32
#define NL_CRYPTO_SIGNATURE_BYTES 64
#define NL_CRYPTO_AEAD_KEY_BYTES 32
#define NL_CRYPTO_AEAD_NONCE_BYTES 24
#define NL_CRYPTO_AEAD_MAC_BYTES 16

int nl_crypto_init(void);

int nl_crypto_random(void *buf, size_t len);
void nl_crypto_hash(uint8_t out[NL_CRYPTO_HASH_BYTES],
                    const void *data, size_t len);
void nl_crypto_hash_keyed(uint8_t out[NL_CRYPTO_HASH_BYTES],
                          const void *key, size_t key_len,
                          const void *data, size_t len);
int nl_crypto_sign_keypair(uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES],
                           uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES],
                           const uint8_t seed[NL_CRYPTO_SEED_BYTES]);
int nl_crypto_sign(uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                   const void *message, size_t message_len,
                   const uint8_t secret_key[NL_CRYPTO_SECRET_KEY_BYTES]);
int nl_crypto_verify(const uint8_t signature[NL_CRYPTO_SIGNATURE_BYTES],
                     const void *message, size_t message_len,
                     const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]);
/* Validate an Ed25519 public key before it is trusted.  Rejects NULL,
 * non-canonical encodings, and the eight small-order points (including the
 * identity).  A small-order key makes signatures forgeable without the
 * private key, so key parsing and verification both call this.
 * Returns 0 for a usable key, -1 otherwise. */
int nl_crypto_public_key_ok(
    const uint8_t public_key[NL_CRYPTO_PUBLIC_KEY_BYTES]);
int nl_crypto_equal(const void *a, const void *b, size_t len);
void nl_crypto_zero(void *p, size_t len);

/* Argon2id password hashing.  memory_kib is the number of 1 KiB blocks. */
int nl_crypto_kdf(uint8_t out[32], const char *password,
                  const uint8_t salt[16], uint32_t memory_kib,
                  uint32_t passes);

/* XChaCha20-Poly1305.  out must hold len bytes. */
int nl_crypto_aead_encrypt(uint8_t *out,
                           uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *plain, size_t len);
int nl_crypto_aead_decrypt(uint8_t *out,
                           const uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES],
                           const uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES],
                           const uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES],
                           const void *ad, size_t ad_len,
                           const void *cipher, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_CRYPTO_H */
