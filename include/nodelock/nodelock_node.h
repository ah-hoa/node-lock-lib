/**
 * @file nodelock_node.h
 * @brief Node request creation and parsing.
 *
 * A node request is produced on the customer machine and sent to the vendor.
 * It is NOT trusted by the vendor; the issuer validates it for internal
 * consistency and then signs the fingerprint into a license.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_NODELOCK_NODE_H
#define NODELOCK_NODELOCK_NODE_H

#include "nodelock.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Text prefix of a node request. */
#define NL_NODE_TEXT_PREFIX "NLR1"

/** @brief One hardware component recorded in a node request. */
typedef struct nl_node_part {
    char name[NL_MAX_NAME];      /**< Component name. */
    uint8_t hash[NL_HASH_BYTES]; /**< Salted hash of the component value. */
    int strong;                  /**< Non-zero for a strong component. */
} nl_node_part;

/** @brief An unsigned machine claim sent from the customer to the vendor. */
typedef struct nl_node_request {
    uint8_t format_version;                    /**< Request format version (1). */
    char request_id[NL_MAX_ID];                /**< Random request id. */
    char product_id[NL_MAX_PRODUCT];           /**< Optional product id. */
    uint8_t salt[NL_SALT_BYTES];               /**< Fingerprint salt. */
    uint8_t fingerprint[NL_HASH_BYTES];        /**< Composite fingerprint. */
    nl_fp_policy policy;                       /**< Fingerprint policy. */
    uint32_t required_parts;                   /**< Parts required by n-of-m. */
    int is_virtual_machine;                    /**< Non-zero when a VM was detected. */
    nl_node_part parts[NL_MAX_MACHINE_PARTS];  /**< Per-component hashes. */
    size_t part_count;                         /**< Number of valid parts. */
} nl_node_request;

/** @brief Create a request from a collected machine.
 *
 * Uses every present, non-empty component, computes salted hashes, sets the
 * policy to NL_FP_POLICY_N_OF_M, and sets @c required_parts to 2 when at least
 * two components exist (otherwise 1).
 *
 * @param machine Collected machine.
 * @param salt 16-byte salt, or NULL to generate a random salt.
 * @param product_id Product id to embed; may be NULL or empty.
 * @param out Receives the request.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, NL_E_NODE_MISMATCH when no usable
 *         component exists, or another nl_status value. */
nl_status nl_node_request_create(const nl_machine *machine,
                                 const uint8_t *salt,
                                 const char *product_id,
                                 nl_node_request *out);

/** @brief Validate a request's internal consistency.
 *
 * Recomputes the composite fingerprint from the request parts and salt and
 * compares it with @c req->fingerprint. Also validates counts, policy, and
 * unique part names. This does not authenticate the request.
 * @return NL_OK or NL_E_MALFORMED / NL_E_INVALID_ARGUMENT. */
nl_status nl_node_request_validate(const nl_node_request *req);

/** @brief Encode a request as @c NLR1.... text.
 * @param req Request to encode.
 * @param out Output buffer.
 * @param out_cap Capacity of @c out in bytes.
 * @param out_len Receives the text length, excluding the NUL terminator.
 * @return NL_OK or another nl_status value. */
nl_status nl_node_request_to_text(const nl_node_request *req,
                                  char *out, size_t out_cap, size_t *out_len);

/** @brief Parse @c NLR1.... request text. */
nl_status nl_node_request_from_text(const char *text, nl_node_request *out);

/** @brief Read and parse a request file (trailing whitespace is trimmed). */
nl_status nl_node_request_from_file(const char *path, nl_node_request *out);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_NODELOCK_NODE_H */
