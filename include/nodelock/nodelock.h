/**
 * @file nodelock.h
 * @brief Public client API for NodeLock offline node-locked licensing.
 *
 * This header contains no private-key operations. Link the `nodelock`
 * library and ship this header (and `nodelock.hpp` if desired) with client
 * applications. Never ship `nodelock_sign.h` or the `nodelock_sign` library.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_NODELOCK_H
#define NODELOCK_NODELOCK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @name Library version */
/** @{ */
#define NL_VERSION_MAJOR 1
#define NL_VERSION_MINOR 1
#define NL_VERSION_PATCH 0
#define NL_VERSION_STRING "1.1.0"
/** @} */

/** @name Fixed sizes */
/** @{ */
#define NL_HASH_BYTES 32       /**< BLAKE2b-256 digest length. */
#define NL_PUBLIC_KEY_BYTES 32 /**< Ed25519 public key length. */
#define NL_SECRET_KEY_BYTES 64 /**< Ed25519 secret key length. */
#define NL_SIGNATURE_BYTES 64  /**< Ed25519 signature length. */
#define NL_SALT_BYTES 16       /**< Fingerprint salt length. */
/** @} */

/** @name Capacity limits */
/** @{ */
#define NL_MAX_MACHINE_PARTS 8  /**< Maximum fingerprint components. */
#define NL_MAX_FEATURES 64      /**< Maximum features in a license. */
#define NL_MAX_NAME 32          /**< Maximum component name length. */
#define NL_MAX_ID 40            /**< Maximum license/request id length. */
#define NL_MAX_PRODUCT 64       /**< Maximum product id length. */
#define NL_MAX_FEATURE 64       /**< Maximum feature name length. */
#define NL_MAX_PART_VALUE 256   /**< Maximum raw component value length. */
/** @} */

/**
 * @brief Hard upper bound on a decoded license payload.
 *
 * Parsers reject anything larger, which keeps malformed input from
 * triggering huge allocations.
 */
#define NL_MAX_LICENSE_BYTES (64u * 1024u)
/** @brief Hard upper bound on a text-encoded license. */
#define NL_MAX_TEXT_BYTES (128u * 1024u)

/**
 * @brief Status code returned by every fallible NodeLock function.
 *
 * NL_OK is zero, but always compare against NL_OK rather than testing
 * truthiness. Use nl_status_string() for a human-readable description; the
 * numeric values are stable and suitable for logging.
 */
typedef enum nl_status {
    NL_OK = 0,                    /**< Success. */
    NL_E_INVALID_ARGUMENT = 1,    /**< A required pointer or value was invalid. */
    NL_E_BUFFER_TOO_SMALL = 2,    /**< Output buffer is too small. */
    NL_E_MALFORMED = 3,           /**< Input is not a valid NodeLock container. */
    NL_E_BAD_SIGNATURE = 4,       /**< Signature verification failed. */
    NL_E_UNKNOWN_KID = 5,         /**< No supplied key matches the license key id. */
    NL_E_NODE_MISMATCH = 6,       /**< Fingerprint or VM policy failed. */
    NL_E_NOT_YET_VALID = 7,       /**< Current time is before @c not_before. */
    NL_E_EXPIRED = 8,             /**< Current time is after expiry plus grace. */
    NL_E_CLOCK_ROLLBACK = 9,      /**< Strict clock mode detected a rollback. */
    NL_E_REVOKED = 10,            /**< License id is in an unexpired CRL. */
    NL_E_NOT_FOUND = 11,          /**< A requested file or record does not exist. */
    NL_E_IO = 12,                 /**< File or platform I/O failed. */
    NL_E_CRYPTO = 13,             /**< A cryptographic primitive failed. */
    NL_E_UNSUPPORTED = 14,        /**< Operation unsupported on this platform. */
    NL_E_TAMPERED = 15,           /**< A protected record failed authentication. */
    NL_E_NO_MEMORY = 16,          /**< Allocation failed. */
    NL_E_FEATURE_DISABLED = 17,   /**< Reserved for application-level denial. */
    NL_E_VERSION_NOT_ALLOWED = 18,/**< Reserved for application-level denial. */
    NL_E_TPM = 19,                /**< TPM operation failed or a required TPM is unavailable. */
    NL_E_PRODUCT_MISMATCH = 20,   /**< License product id differs from @c expected_product_id. */
    NL_E_KEY_MISMATCH = 21,       /**< Signing key differs from the pinned key hash. */
    NL_E_CRL_ROLLBACK = 22,       /**< CRL is older than a previously seen CRL. */
    NL_E_CRL_REQUIRED = 23,       /**< A CRL was accepted before, but none was supplied now. */
    NL_E_CRL_EXPIRED = 24         /**< The supplied CRL has expired and cannot be trusted. */
} nl_status;

/**
 * @brief Hardware fingerprint matching policy.
 *
 * The default used by nl_node_request_create() is NL_FP_POLICY_N_OF_M with
 * two required components when at least two components are present.
 */
typedef enum nl_fp_policy {
    NL_FP_POLICY_STRICT = 0, /**< Every component recorded in the license must match. */
    NL_FP_POLICY_ANY = 1,    /**< At least one component must match. */
    NL_FP_POLICY_N_OF_M = 2  /**< At least @c required_parts components must match. */
} nl_fp_policy;

/** @brief A vendor public key and its key id. */
typedef struct nl_key {
    uint16_t kid;                              /**< Key id recorded in licenses. */
    uint8_t public_key[NL_PUBLIC_KEY_BYTES];   /**< Ed25519 public key. */
} nl_key;

/** @brief One collected hardware component. */
typedef struct nl_machine_part {
    char name[NL_MAX_NAME];        /**< Component name, for example @c machine_id. */
    /* Normalized value.  Treat as sensitive: it can contain a disk serial. */
    char value[NL_MAX_PART_VALUE]; /**< Raw normalized value; treat as sensitive. */
    uint8_t hash[NL_HASH_BYTES];   /**< Salted hash of the value. */
    int present;                   /**< Non-zero when the component was found. */
    int strong;                    /**< Non-zero for a strong component. */
} nl_machine_part;

/** @brief A collected machine fingerprint. */
typedef struct nl_machine {
    nl_machine_part parts[NL_MAX_MACHINE_PARTS]; /**< Collected components. */
    size_t part_count;                           /**< Number of valid entries. */
    int is_virtual_machine;                      /**< Non-zero when a VM was detected. */
    int tpm_available;                           /**< Non-zero when a TPM was found. */
    char tpm_kind[16];                           /**< Short TPM description. */
} nl_machine;

/** @brief Do not add the TPM endorsement key to the fingerprint. */
#define NL_MACHINE_FLAG_SKIP_TPM 0x0001u
/** @brief Omit weak components such as @c cpu_id. */
#define NL_MACHINE_FLAG_SKIP_WEAK 0x0002u

/**
 * @brief Decoded license terms and verification results.
 *
 * nl_check() and nl_license_check() fill this structure. String fields are
 * NUL-terminated. When @c expected_product_id is set in the verify options,
 * the library also enforces the product id itself.
 */
typedef struct nl_license_info {
    uint8_t format_version;                    /**< License format version (1). */
    uint16_t key_id;                           /**< Key id that signed the license. */
    char license_id[NL_MAX_ID];                /**< Unique license id. */
    char product_id[NL_MAX_PRODUCT];           /**< Product id. */
    int64_t issued_at;                         /**< Issue time, Unix seconds. */
    int64_t not_before;                        /**< Start time, Unix seconds. */
    int64_t expires_at;                        /**< Expiry time; 0 == perpetual. */
    uint32_t grace_days;                       /**< Grace days after expiry. */
    uint32_t max_version;                      /**< Highest version; 0 == unlimited. */
    uint32_t serial;                           /**< Customer serial number. */
    uint32_t feature_count;                    /**< Number of licensed features. */
    char features[NL_MAX_FEATURES][NL_MAX_FEATURE]; /**< Feature names. */
    uint32_t matched_parts;                    /**< Components matched by the last check. */
    uint32_t required_parts;                   /**< Components required by the policy. */
    nl_fp_policy fingerprint_policy;           /**< Fingerprint policy. */
    uint8_t fingerprint[NL_HASH_BYTES];        /**< Composite fingerprint. */
    int perpetual;                             /**< Non-zero when @c expires_at == 0. */
    int node_matched;                          /**< Non-zero after a successful machine check. */
    int signature_verified;                    /**< Non-zero when the signature was valid. */
    int clock_rollback_detected;               /**< Non-zero when a rollback was detected. */
    int store_available;                       /**< Non-zero when the local store was used. */
    int strong_required;                       /**< Non-zero when the license demands a strong component (vendor-set). */
    uint32_t matched_strong;                   /**< Strong components matched by the last check. */
} nl_license_info;

/** @brief Parse and verify without checking the signature. Debug only. */
#define NL_VERIFY_FLAG_NO_SIGNATURE 0x0001u
/** @brief Report but do not fail on a clock rollback or anchor tamper.
 *  Debug/compatibility only. Strict checking is the default. */
#define NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK 0x0002u
/** @brief Accept a machine that moved into or out of a VM since issuance. */
#define NL_VERIFY_FLAG_ALLOW_VM_CHANGE 0x0004u
/** @brief Deprecated. Strict clock handling is now the default and this
 *  flag is accepted (and ignored) for source compatibility. */
#define NL_VERIFY_FLAG_STRICT_CLOCK 0x0008u
/** @brief Refuse verification unless @c expected_key_hash pins the key.
 *  Set this in production so replacing the configured public key file with
 *  an attacker key fails with NL_E_KEY_MISMATCH instead of being trusted. */
#define NL_VERIFY_FLAG_REQUIRE_KEY_PIN 0x0010u

/**
 * @brief Options shared by license and CRL verification.
 *
 * Zero-initialize the structure and set @c struct_size to
 * @c sizeof(nl_verify_options) before passing it to the library. A
 * @c struct_size other than @c sizeof(nl_verify_options), negative tolerance
 * values, or unknown NL_VERIFY_FLAG_* bits are rejected with
 * NL_E_INVALID_ARGUMENT. @c keys must point to @c key_count entries; a NULL
 * @c keys is accepted only when @c key_count is zero. @c crl_data is optional
 * on the first check; once a CRL has been accepted, nl_check() requires one
 * and returns NL_E_CRL_REQUIRED when it is omitted.
 *
 * @c expected_product_id (optional) makes the library reject a license for a
 * different product instead of leaving the comparison to the application.
 * @c expected_key_hash (optional) pins the vendor public key: it must be the
 * 32-byte nl_key_fingerprint() of the trusted public key; a license signed by
 * any other key is rejected with NL_E_KEY_MISMATCH.
 */
typedef struct nl_verify_options {
    uint32_t struct_size;              /**< Set to sizeof(nl_verify_options). */
    const nl_key *keys;                /**< Array of trusted public keys. */
    size_t key_count;                  /**< Number of entries in @c keys. */
    int64_t clock_skew_seconds;        /**< Positive clock tolerance in seconds. */
    int64_t clock_rollback_tolerance;  /**< Allowed backwards clock movement. */
    const uint8_t *crl_data;           /**< Optional CRL text or binary data. */
    size_t crl_len;                    /**< Length of @c crl_data. */
    uint32_t flags;                    /**< NL_VERIFY_FLAG_* bits. */
    void *user;                        /**< Reserved for the application. */
    const char *expected_product_id;   /**< Optional: required product id. */
    const uint8_t *expected_key_hash;  /**< Optional: pinned key fingerprint. */
} nl_verify_options;

/** @brief Initialize crypto and platform services.
 *
 * Call once during single-threaded startup, or let other functions initialize
 * lazily. The function is idempotent.
 * @return NL_OK on success, NL_E_TPM when the build requires a TPM
 *         (@c NODELOCK_TPM) and none is available, or another nl_status
 *         value. */
nl_status nl_init(void);

/** @brief Return a human-readable description of a status code. */
const char *nl_status_string(nl_status status);
/** @brief Return the library version string. */
const char *nl_version_string(void);

/* ------------------------------------------------------------------ */
/* Keys                                                               */
/* ------------------------------------------------------------------ */

/** @brief Parse a public key from @c NLPUB1.... text or 64 hex characters.
 * @param out Receives the key.
 * @param text NUL-terminated key text.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, or NL_E_MALFORMED. */
nl_status nl_key_from_text(nl_key *out, const char *text);

/** @brief Encode a public key as @c NLPUB1.... text.
 * @param key Key to encode.
 * @param out Output buffer.
 * @param out_cap Capacity of @c out in bytes.
 * @param out_len Receives the text length, excluding the NUL terminator.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, or NL_E_BUFFER_TOO_SMALL. */
nl_status nl_key_to_text(const nl_key *key, char *out, size_t out_cap, size_t *out_len);

/** @brief Write a public key file (no trailing newline).
 *
 * Public key files contain only the vendor public key and are safe to ship
 * to (or generate on) client machines.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, or an I/O status. */
nl_status nl_public_key_save(const nl_key *key, const char *path);

/**
 * @brief Compute a stable fingerprint of a vendor public key.
 *
 * The result is a BLAKE2b-256 digest over a domain-separated @c public_key.
 * It can be embedded in an application (or distributed through a second
 * channel) and later passed to nl_public_key_load_pinned() or to
 * @c nl_verify_options::expected_key_hash, so a swapped key file is detected
 * even when its signature would otherwise verify.
 *
 * @param public_key 32-byte Ed25519 public key.
 * @param out Receives the 32-byte fingerprint.
 * @return NL_OK, NL_E_INVALID_ARGUMENT, or NL_E_CRYPTO. */
nl_status nl_key_fingerprint(const uint8_t public_key[NL_PUBLIC_KEY_BYTES],
                             uint8_t out[NL_HASH_BYTES]);

/** @brief Load a public key from a file saved with nl_public_key_save(). */
nl_status nl_public_key_load(nl_key *key, const char *path);

/** @brief Load a public key file and verify it against a pinned fingerprint.
 *
 * @param key Receives the loaded key.
 * @param path Path of a file written by nl_public_key_save().
 * @param expected_hash Fingerprint previously computed with
 *                      nl_key_fingerprint(). NULL disables the check.
 * @return NL_OK, NL_E_KEY_MISMATCH when the key differs from the pinned
 *         hash, or the statuses of nl_public_key_load(). */
nl_status nl_public_key_load_pinned(nl_key *key, const char *path,
                                    const uint8_t expected_hash[NL_HASH_BYTES]);

/* ------------------------------------------------------------------ */
/* Machine fingerprint                                                */
/* ------------------------------------------------------------------ */

/** @brief Collect this machine's fingerprint components.
 *
 * @param out Receives the components. Release with nl_machine_release().
 * @param flags Zero, or NL_MACHINE_FLAG_SKIP_TPM / NL_MACHINE_FLAG_SKIP_WEAK.
 *        Unless NL_MACHINE_FLAG_SKIP_TPM is set, a @c NODELOCK_TPM build
 *        returns NL_E_TPM when no TPM is available.
 * @return NL_OK or another nl_status value.
 * @note The raw values can contain sensitive hardware identifiers. */
nl_status nl_machine_collect(nl_machine *out, uint32_t flags);

/** @brief Compute the composite salted fingerprint.
 * @param machine Collected machine.
 * @param salt 16-byte salt.
 * @param out Receives the 32-byte composite hash.
 * @return NL_OK or another nl_status value. */
nl_status nl_machine_fingerprint(const nl_machine *machine,
                                 const uint8_t salt[NL_SALT_BYTES],
                                 uint8_t out[NL_HASH_BYTES]);

/** @brief Hash one collected component with the license salt.
 * @param machine Collected machine.
 * @param part_index Index into @c machine->parts.
 * @param salt 16-byte salt.
 * @param out Receives the 32-byte salted hash.
 * @return NL_OK or another nl_status value. */
nl_status nl_machine_part_hash(const nl_machine *machine, size_t part_index,
                               const uint8_t salt[NL_SALT_BYTES],
                               uint8_t out[NL_HASH_BYTES]);

/** @brief Wipe a collected machine structure. Safe on NULL. */
void nl_machine_release(nl_machine *machine);

/* ------------------------------------------------------------------ */
/* License verification (client side)                                 */
/* ------------------------------------------------------------------ */

/** @brief Opaque parsed license. Free with nl_license_free(). */
typedef struct nl_license nl_license;

/** @brief Parse a license from text (@c NLL1....) or binary (@c NLLIC) data.
 *
 * When NL_VERIFY_FLAG_NO_SIGNATURE is not set, @c opts->keys is required and
 * the Ed25519 signature is verified before any field is trusted.
 * @param data License text or binary blob.
 * @param len Length of @c data.
 * @param opts Verification options.
 * @param out Receives the parsed license.
 * @return NL_OK or another nl_status value. */
nl_status nl_license_parse(const void *data, size_t len,
                           const nl_verify_options *opts,
                           nl_license **out);

/** @brief Load and parse a license file.
 *
 * Text keys may carry trailing whitespace. Binary files are length-exact.
 * @return NL_OK or another nl_status value. */
nl_status nl_license_load_file(const char *path,
                               const nl_verify_options *opts,
                               nl_license **out);

/** @brief Copy the decoded fields out of a parsed license. */
nl_status nl_license_info_copy(const nl_license *license, nl_license_info *out);

/** @brief Check a parsed, signature-verified license against this machine.
 *
 * Evaluates @c not_before, expiry plus grace, the optional CRL, the
 * fingerprint policy, and the VM direction. It does not enforce feature names
 * or version numbers; use nl_feature_enabled() and nl_version_allowed().
 *
 * @param license Parsed license.
 * @param machine Collected machine.
 * @param now_unix Evaluation time in Unix seconds. Unlike nl_check(), a value
 *                 of 0 is used as-is and is not replaced with the current time.
 * @param opts Optional verification options; may be NULL.
 * @param out_info Optional result. May be NULL.
 * @return NL_OK or another nl_status value. */
nl_status nl_license_check(const nl_license *license,
                           const nl_machine *machine,
                           int64_t now_unix,
                           const nl_verify_options *opts,
                           nl_license_info *out_info);

/** @brief Parse license text and check it in one call. */
nl_status nl_license_check_text(const char *text,
                                const nl_machine *machine,
                                int64_t now_unix,
                                const nl_verify_options *opts,
                                nl_license_info *out_info);

/** @brief Free a parsed license. Safe on NULL. */
void nl_license_free(nl_license *license);

/** @brief Load, verify, check, and update the rollback store.
 *
 * This is the entry point most applications should use. It accepts either
 * @c NLL1.... text or a file path, verifies the signature (optionally against
 * @c expected_key_hash), collects the local machine, opens the store keyed by
 * @c expected_product_id when set (otherwise the license's product id),
 * enforces the product id, applies strict clock-rollback protection backed by
 * a second "anchor" record, checks time/CRL (with CRL freshness anchoring)/
 * fingerprint/VM direction, and writes the new high-water mark on success.
 * A failing high-water-mark write or an unavailable rollback store is an
 * error (fail closed), because the check must not silently lose clock or
 * revocation protection. When a CRL was previously accepted, omitting it now
 * returns NL_E_CRL_REQUIRED.
 *
 * @param license_input License text or file path.
 * @param opts Verification options.
 * @param now_unix Evaluation time. Pass 0 to use the platform clock. A
 *        non-zero value is accepted only when it is within 300 seconds of
 *        the platform clock; the check then uses platform time. This stops
 *        callers from bypassing expiry with an old timestamp.
 * @param out_info Receives the decoded terms and check results.
 * @return NL_OK or another nl_status value. */
nl_status nl_check(const char *license_input,
                   const nl_verify_options *opts,
                   int64_t now_unix,
                   nl_license_info *out_info);

/** @brief Encode a binary license blob as @c NLL1.... text.
 *
 * Also accepts text and copies it through when the output buffer has room.
 * @return NL_OK or another nl_status value. */
nl_status nl_license_encode_text(const uint8_t *data, size_t len,
                                 char *out, size_t out_cap, size_t *out_len);

/** @brief Decode @c NLL1.... text into the binary @c NLLIC form. */
nl_status nl_license_decode_text(const char *text,
                                 uint8_t *out, size_t out_cap, size_t *out_len);

/** @brief Return 1 when @p feature is licensed, otherwise 0.
 *
 * Matching is exact and case-sensitive. Returns 0 for NULL arguments. */
int nl_feature_enabled(const nl_license_info *info, const char *feature);

/** @brief Return 1 when @p version is allowed, otherwise 0.
 *
 * Returns 1 when @c max_version is 0 (unlimited), and otherwise
 * @c version <= max_version. Returns 0 for NULL @p info. */
int nl_version_allowed(const nl_license_info *info, uint32_t version);

/* ------------------------------------------------------------------ */
/* CRL (offline revocation list)                                      */
/* ------------------------------------------------------------------ */

/** @brief Opaque parsed revocation list. Free with nl_crl_free(). */
typedef struct nl_crl nl_crl;

/** @brief Parse and verify an @c NLCRL1.... revocation list.
 * @param data CRL text or binary data.
 * @param len Length of @c data.
 * @param opts Verification options; @c keys is required unless
 *             NL_VERIFY_FLAG_NO_SIGNATURE is set.
 * @param out Receives the parsed CRL.
 * @return NL_OK or another nl_status value. */
nl_status nl_crl_parse(const void *data, size_t len,
                       const nl_verify_options *opts,
                       nl_crl **out);

/** @brief Test whether a license id is revoked at @p now_unix.
 *
 * An expired CRL is ignored and reports "not revoked".
 * @param crl Parsed CRL.
 * @param license_id License id to look up.
 * @param now_unix Evaluation time in Unix seconds.
 * @param revoked Receives 1 when revoked, otherwise 0.
 * @return NL_OK or another nl_status value. */
nl_status nl_crl_is_revoked(const nl_crl *crl, const char *license_id,
                            int64_t now_unix, int *revoked);

/** @brief Free a parsed CRL. Safe on NULL. */
void nl_crl_free(nl_crl *crl);

/* ------------------------------------------------------------------ */
/* Local store (license file + clock record)                          */
/* ------------------------------------------------------------------ */

/** @brief Opaque local store handle. Close with nl_store_close(). */
typedef struct nl_store nl_store;

/** @brief Open or create the store directory for @p app_name.
 *
 * @p app_name must be 1-63 characters from @c A-Z @c a-z @c 0-9 @c . @c _ @c -.
 * @return NL_OK or another nl_status value. */
nl_status nl_store_open(nl_store **out, const char *app_name);

/** @brief Close a store handle. Safe on NULL. */
void nl_store_close(nl_store *store);

/** @brief Return the path of the stored @c license.bin file. */
const char *nl_store_path(const nl_store *store);

/** @brief Read the stored license blob. Free @p data with nl_free(). */
nl_status nl_store_license_read(nl_store *store, uint8_t **data, size_t *len);
/** @brief Write the stored license blob. */
nl_status nl_store_license_write(nl_store *store, const uint8_t *data, size_t len);
/** @brief Remove the stored license blob. */
nl_status nl_store_license_clear(nl_store *store);

/** @brief Read the clock high-water mark for a license id.
 *
 * Returns NL_E_NOT_FOUND when the record is absent or belongs to another
 * license id. */
nl_status nl_store_clock_read(nl_store *store, const char *license_id,
                              int64_t *last_seen);
/** @brief Read the clock high-water mark with tamper reporting.
 *
 * Reconciles the protected primary record with the plaintext-but-monotonic
 * anchor record kept outside the store directory (registry on Windows,
 * @c $XDG_CONFIG_HOME/nodelock/<app>/anchor on Linux). The effective value is
 * the highest of whatever sources are readable, so an attacker cannot benefit
 * from deleting or rewriting the primary record.
 *
 * @param tampered Receives non-zero when the two records are inconsistent
 *                 with a benign update sequence (for example, the primary
 *                 record is lower than the anchor, or the primary record
 *                 failed authentication while the anchor exists). May be NULL.
 * @return NL_OK, NL_E_NOT_FOUND when neither source holds a value, or
 *         NL_E_TAMPERED when the primary record failed authentication and no
 *         anchor value is available. */
nl_status nl_store_clock_read_ex(nl_store *store, const char *license_id,
                                 int64_t *last_seen, int *tampered);
/** @brief Write the clock high-water mark for a license id. */
nl_status nl_store_clock_write(nl_store *store, const char *license_id,
                               int64_t last_seen);
/** @brief Remove the clock record. */
nl_status nl_store_clock_clear(nl_store *store);

/* ------------------------------------------------------------------ */
/* Utilities                                                          */
/* ------------------------------------------------------------------ */

/** @brief Free memory returned by the library. Safe on NULL. */
void nl_free(void *p);
/** @brief Wipe @p n bytes at @p p in a way the compiler will not elide. */
void nl_secure_zero(void *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_NODELOCK_H */
