/**
 * @file nodelock_sign.h
 * @brief Vendor-side signing API: keypairs, license issuance, and CRLs.
 *
 * This header must never be shipped to customers. It exposes private-key
 * operations and should only be linked into vendor-side tools via the
 * `nodelock_sign` library.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_NODELOCK_SIGN_H
#define NODELOCK_NODELOCK_SIGN_H

#include "nodelock.h"
#include "nodelock_node.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief An Ed25519 keypair. Treat @c secret_key as highly sensitive. */
typedef struct nl_keypair {
    uint16_t kid;                            /**< Key id recorded in licenses. */
    uint8_t public_key[NL_PUBLIC_KEY_BYTES]; /**< Public key. */
    uint8_t secret_key[NL_SECRET_KEY_BYTES]; /**< Private key; vendor only. */
} nl_keypair;

/** @brief Generate a new Ed25519 keypair with the given key id.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, or NL_E_CRYPTO. */
nl_status nl_keypair_generate(nl_keypair *out, uint16_t kid);

/** @brief Save a keypair as @c NLKEY1.... text.
 *
 * @param keypair Keypair to save.
 * @param path Output path.
 * @param password Password used to encrypt the secret key with Argon2id and
 *                 XChaCha20-Poly1305. NULL or empty writes an unprotected
 *                 key file.
 * @return NL_OK or another nl_status value. */
nl_status nl_keypair_save(const nl_keypair *keypair, const char *path,
                          const char *password);

/** @brief Load and validate a keypair file.
 *
 * @param keypair Receives the keypair.
 * @param path Input path.
 * @param password Password for an encrypted key file; NULL or empty for an
 *                 unprotected file.
 * @return NL_OK, NL_E_TAMPERED when the password is wrong or the record was
 *         modified, or another nl_status value. */
nl_status nl_keypair_load(nl_keypair *keypair, const char *path,
                          const char *password);

/** @brief Extract the public key from a keypair. */
nl_status nl_keypair_public(const nl_keypair *keypair, nl_key *out);

/** @brief Wipe a keypair. Safe on NULL. */
void nl_keypair_free(nl_keypair *keypair);

/** @brief Terms for a license issued with nl_issue() or nl_issue_to_text(). */
typedef struct nl_issue_terms {
    const char *license_id;  /**< NULL or empty: generated 32-hex id. */
    const char *product_id;  /**< Required; normally from the node request. */
    int64_t issued_at;       /**< 0: current time. */
    int64_t not_before;      /**< 0: @c issued_at. */
    int64_t expires_at;      /**< 0: perpetual. */
    uint32_t grace_days;     /**< Grace period after expiry. */
    uint32_t max_version;    /**< 0: unlimited. */
    uint32_t serial;         /**< Customer serial number. */
    const char *const *features; /**< Array of feature names. */
    size_t feature_count;    /**< Number of entries in @c features. */
    nl_fp_policy policy;     /**< NL_FP_POLICY_N_OF_M is recommended. */
    uint32_t required_parts; /**< 0: 2 for N_OF_M, ignored otherwise. */
    int strong_required;     /**< Non-zero: verification additionally requires
                                  one strong component to match. The node
                                  request must then contain at least one
                                  strong component. */
} nl_issue_terms;

/** @brief Issue a binary @c NLLIC license.
 * @param keypair Signing keypair.
 * @param request Validated node request.
 * @param terms License terms.
 * @param license_data Receives a malloc'd binary blob; free with nl_free().
 * @param license_len Receives the blob length.
 * @return NL_OK or another nl_status value. */
nl_status nl_issue(const nl_keypair *keypair,
                   const nl_node_request *request,
                   const nl_issue_terms *terms,
                   uint8_t **license_data, size_t *license_len);

/** @brief Issue a text @c NLL1.... license.
 * @param keypair Signing keypair.
 * @param request Validated node request.
 * @param terms License terms.
 * @param out Output buffer.
 * @param out_cap Capacity of @c out in bytes.
 * @param out_len Receives the text length, excluding the NUL terminator.
 * @return NL_OK or another nl_status value. */
nl_status nl_issue_to_text(const nl_keypair *keypair,
                           const nl_node_request *request,
                           const nl_issue_terms *terms,
                           char *out, size_t out_cap, size_t *out_len);

/** @brief Issue a signed offline revocation list as @c NLCRL1.... text.
 *
 * @param keypair Signing keypair.
 * @param license_ids Array of license ids to revoke.
 * @param license_id_count Number of ids (at least one).
 * @param issued_at Issue time in Unix seconds.
 * @param expires_at CRL expiry in Unix seconds; 0 means no expiry.
 * @param out Output buffer.
 * @param out_cap Capacity of @c out in bytes.
 * @param out_len Receives the text length, excluding the NUL terminator.
 * @return NL_OK or another nl_status value. */
nl_status nl_crl_issue(const nl_keypair *keypair,
                       const char *const *license_ids, size_t license_id_count,
                       int64_t issued_at, int64_t expires_at,
                       char *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_NODELOCK_SIGN_H */
