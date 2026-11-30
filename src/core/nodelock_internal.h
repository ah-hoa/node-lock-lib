/*
 * NodeLock - internal shared definitions.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_INTERNAL_H
#define NODELOCK_INTERNAL_H

#include "nodelock/nodelock.h"
#include "nodelock/nodelock_node.h"
#include "crypto/crypto.h"
#include "platform/platform.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Text prefixes                                                      */
/* ------------------------------------------------------------------ */
#define NL_PREFIX_LICENSE "NLL1"
#define NL_PREFIX_NODE "NLR1"
#define NL_PREFIX_KEYPAIR "NLKEY1"
#define NL_PREFIX_PUBLIC "NLPUB1"
#define NL_PREFIX_CRL "NLCRL1"

/* Domain separation strings.  The NUL terminator is part of the signed data. */
#define NL_DOMAIN_LICENSE "NLLIC-v1"
#define NL_DOMAIN_CRL "NLCRL-v1"
#define NL_DOMAIN_KEY "NLKEY-v1"

/* Domain separation for the pinned-key fingerprint.  One byte longer than
 * the license/CRL domains; keep it distinct from the signing domains. */
#define NL_DOMAIN_KEY_PIN "NLKEYPIN-v1"

/* ------------------------------------------------------------------ */
/* TLV tags                                                           */
/* ------------------------------------------------------------------ */
#define NL_TAG_LICENSE_VERSION 0x0001u
#define NL_TAG_LICENSE_KID 0x0002u
#define NL_TAG_LICENSE_ID 0x0003u
#define NL_TAG_LICENSE_PRODUCT 0x0004u
#define NL_TAG_LICENSE_ISSUED_AT 0x0005u
#define NL_TAG_LICENSE_NOT_BEFORE 0x0006u
#define NL_TAG_LICENSE_EXPIRES_AT 0x0007u
#define NL_TAG_LICENSE_GRACE_DAYS 0x0008u
#define NL_TAG_LICENSE_NODE 0x0009u
#define NL_TAG_LICENSE_FEATURE 0x000Au
#define NL_TAG_LICENSE_MAX_VERSION 0x000Bu
#define NL_TAG_LICENSE_SERIAL 0x000Cu
#define NL_TAG_LICENSE_ISSUER 0x000Du

#define NL_TAG_NODE_SALT 0x0101u
#define NL_TAG_NODE_FP 0x0102u
#define NL_TAG_NODE_POLICY 0x0103u
#define NL_TAG_NODE_REQUIRED 0x0104u
#define NL_TAG_NODE_PART 0x0105u
#define NL_TAG_NODE_IS_VM 0x0106u
#define NL_TAG_NODE_STRONG_REQ 0x0107u

#define NL_TAG_PART_NAME 0x0201u
#define NL_TAG_PART_HASH 0x0202u
#define NL_TAG_PART_STRONG 0x0203u

#define NL_TAG_NODE_REQ_VERSION 0x0301u
#define NL_TAG_NODE_REQ_ID 0x0302u
#define NL_TAG_NODE_REQ_PRODUCT 0x0303u
#define NL_TAG_NODE_REQ_NODE 0x0304u

#define NL_TAG_CRL_VERSION 0x0401u
#define NL_TAG_CRL_KID 0x0402u
#define NL_TAG_CRL_ISSUED_AT 0x0403u
#define NL_TAG_CRL_EXPIRES_AT 0x0404u
#define NL_TAG_CRL_ENTRY 0x0405u

#define NL_TAG_KEY_VERSION 0x0501u
#define NL_TAG_KEY_KID 0x0502u
#define NL_TAG_KEY_PUBLIC 0x0503u
#define NL_TAG_KEY_SECRET 0x0504u
#define NL_TAG_KEY_ENCRYPTED 0x0505u
#define NL_TAG_KEY_SALT 0x0506u
#define NL_TAG_KEY_NONCE 0x0507u
#define NL_TAG_KEY_MAC 0x0508u
#define NL_TAG_KEY_CIPHER 0x0509u

/* ------------------------------------------------------------------ */
/* TLV writer / reader                                                */
/* ------------------------------------------------------------------ */
typedef struct nl_tlv_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int err;
} nl_tlv_writer;

void nl_tlv_writer_init(nl_tlv_writer *w, uint8_t *buf, size_t cap);
void nl_tlv_writer_u8(nl_tlv_writer *w, uint16_t tag, uint8_t value);
void nl_tlv_writer_u16(nl_tlv_writer *w, uint16_t tag, uint16_t value);
void nl_tlv_writer_u32(nl_tlv_writer *w, uint16_t tag, uint32_t value);
void nl_tlv_writer_i64(nl_tlv_writer *w, uint16_t tag, int64_t value);
void nl_tlv_writer_bytes(nl_tlv_writer *w, uint16_t tag,
                         const void *data, size_t len);
void nl_tlv_writer_str(nl_tlv_writer *w, uint16_t tag, const char *value);

typedef struct nl_tlv_reader {
    const uint8_t *buf;
    size_t len;
    size_t off;
    uint16_t last_tag;
    int have_last;
    int err;
} nl_tlv_reader;

void nl_tlv_reader_init(nl_tlv_reader *r, const uint8_t *buf, size_t len);
/* Returns 1 on a field, 0 at end, -1 on error. */
int nl_tlv_reader_next(nl_tlv_reader *r, uint16_t *tag,
                       const uint8_t **value, size_t *value_len);

/* ------------------------------------------------------------------ */
/* Byte helpers                                                       */
/* ------------------------------------------------------------------ */
uint16_t nl_read_u16le(const uint8_t *p);
uint32_t nl_read_u32le(const uint8_t *p);
int64_t nl_read_i64le(const uint8_t *p);
void nl_write_u16le(uint8_t *p, uint16_t v);
void nl_write_u32le(uint8_t *p, uint32_t v);
void nl_write_i64le(uint8_t *p, int64_t v);

/* ------------------------------------------------------------------ */
/* Base64url                                                          */
/* ------------------------------------------------------------------ */
nl_status nl_b64url_encode(const uint8_t *data, size_t len,
                           char *out, size_t out_cap, size_t *out_len);
nl_status nl_b64url_decode(const char *text, size_t text_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* ------------------------------------------------------------------ */
/* Parsed license                                                     */
/* ------------------------------------------------------------------ */
typedef struct nl_license_part {
    char name[NL_MAX_NAME];
    uint8_t hash[NL_HASH_BYTES];
    int strong;
} nl_license_part;

typedef struct nl_node_binding {
    uint8_t salt[NL_SALT_BYTES];
    uint8_t fingerprint[NL_HASH_BYTES];
    nl_fp_policy policy;
    uint32_t required_parts;
    int is_virtual_machine;
    int strong_required;
    nl_license_part parts[NL_MAX_MACHINE_PARTS];
    size_t part_count;
} nl_node_binding;

struct nl_license {
    uint8_t *payload;
    size_t payload_len;
    uint8_t signature[NL_SIGNATURE_BYTES];
    nl_license_info info;
    nl_node_binding node;
};

struct nl_crl {
    uint8_t *payload;
    size_t payload_len;
    uint16_t kid;
    int64_t issued_at;
    int64_t expires_at;
    char **license_ids;
    size_t license_id_count;
};

/* ------------------------------------------------------------------ */
/* Internal helpers                                                   */
/* ------------------------------------------------------------------ */
nl_status nl_str_copy(char *dst, size_t cap, const char *src);
nl_status nl_tlv_copy_str(char *dst, size_t cap,
                          const uint8_t *src, size_t len);
int nl_is_valid_app_name(const char *name);
/* Map a product id to a safe store-directory key.  A valid app name is used
 * verbatim; anything else becomes "p-" followed by the base64url encoding of
 * its BLAKE2b-256 hash, so arbitrary product ids cannot traverse the
 * filesystem or silently disable the store. */
nl_status nl_store_key(const char *product_id, char *out, size_t cap);
nl_status nl_generate_id(char *out, size_t cap);
nl_status nl_parse_i64(const char *s, int64_t *out);
nl_status nl_parse_u32(const char *s, uint32_t *out);
nl_status nl_parse_date_utc(const char *s, int64_t *out);
nl_status nl_format_date_utc(int64_t unix_time, char *out, size_t cap);
nl_status nl_hex_encode(const uint8_t *data, size_t len,
                        char *out, size_t cap, size_t *out_len);
nl_status nl_hex_decode(const char *hex, uint8_t *out, size_t cap,
                        size_t *out_len);

nl_status nl_find_key(const nl_verify_options *opts, uint16_t kid,
                      const nl_key **out);
/* Validates struct_size, tolerance signs, and the known-flag mask.
 * Returns NL_OK or NL_E_INVALID_ARGUMENT. */
/* Every NL_VERIFY_FLAG_* bit the current API version knows about. Bits
 * outside this mask are rejected by nl_opts_check(). */
#define NL_VERIFY_FLAGS_KNOWN                                                \
    (NL_VERIFY_FLAG_NO_SIGNATURE | NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK |    \
     NL_VERIFY_FLAG_ALLOW_VM_CHANGE | NL_VERIFY_FLAG_STRICT_CLOCK |          \
     NL_VERIFY_FLAG_REQUIRE_KEY_PIN)

nl_status nl_opts_check(const nl_verify_options *opts);
/* When opts->expected_key_hash is set, requires @p key to match it. */
nl_status nl_key_check_pinned(const nl_verify_options *opts, const nl_key *key);
nl_status nl_license_parse_payload(nl_license *license,
                                   const uint8_t *payload, size_t len);
nl_status nl_license_check_fields(const nl_license *license);
nl_status nl_license_fill_info(nl_license *license);
void nl_license_wipe(nl_license *license);
nl_status nl_license_parse_blob(const void *data, size_t len,
                                const nl_verify_options *opts,
                                nl_license **out);

int nl_fp_match(const nl_license *license, const nl_machine *machine,
                uint32_t *matched_out, int *composite_out,
                uint32_t *matched_strong_out);

/* Compose a fingerprint from already-computed part hashes. */
nl_status nl_fingerprint_from_hashes(const uint8_t salt[NL_SALT_BYTES],
                                     const char *const *names,
                                     const uint8_t *const *hashes,
                                     size_t count,
                                     uint8_t out[NL_HASH_BYTES]);

typedef struct nl_clock_result {
    int64_t effective_now;
    int rolled_back;
} nl_clock_result;
void nl_clock_apply(int64_t now, int64_t last_seen, int64_t tolerance,
                    nl_clock_result *out);

/* CRL freshness anchoring (used by nl_check).  The newest issued_at value
 * observed is kept in the protected store and mirrored in the platform
 * anchor; a CRL older than that is rejected with NL_E_CRL_ROLLBACK. */
nl_status nl_store_crl_pin_read(nl_store *store, int64_t *issued_at,
                                int *found);
nl_status nl_store_crl_pin_write(nl_store *store, int64_t issued_at);

/* Deterministic variant of nl_check() that trusts @p now_unix.  Public callers
 * must use nl_check(), which validates the supplied time against the platform
 * clock; this entry point exists for tests. */
nl_status nl_check_at(const char *license_input,
                      const nl_verify_options *opts,
                      int64_t now_unix,
                      nl_license_info *out_info);

nl_status nl_node_request_parse_payload(nl_node_request *req,
                                        const uint8_t *payload, size_t len);
nl_status nl_node_request_encode(const nl_node_request *req,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len);
nl_status nl_node_binding_encode(const nl_node_binding *binding,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len);
nl_status nl_node_binding_decode(nl_node_binding *binding,
                                 const uint8_t *data, size_t len);

nl_status nl_crl_parse_payload(nl_crl *crl, const uint8_t *payload, size_t len);
nl_status nl_crl_verify(nl_crl *crl, const nl_verify_options *opts);

nl_status nl_read_all_file(const char *path, uint8_t **data, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_INTERNAL_H */
