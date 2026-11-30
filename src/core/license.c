/*
 * NodeLock - license parsing, signature verification, and checking.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"
#include "platform/fault_inject.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t nl_license_magic[8] = {'N', 'L', 'L', 'I', 'C',
                                            0,   0,   1};

/* ------------------------------------------------------------------ */
/* Verification option validation                                     */
/* ------------------------------------------------------------------ */

nl_status nl_opts_check(const nl_verify_options *opts) {
    if (opts == NULL) {
        return NL_OK;
    }
    /* Every entry point validates the size so callers cannot silently pass
     * a struct from a different library version (ABI drift guard). */
    if (opts->struct_size != (uint32_t)sizeof(nl_verify_options)) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (opts->clock_skew_seconds < 0 || opts->clock_rollback_tolerance < 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    /* A non-zero count with no array would dereference NULL in nl_find_key. */
    if (opts->keys == NULL && opts->key_count != 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if ((opts->flags & ~NL_VERIFY_FLAGS_KNOWN) != 0u) {
        return NL_E_INVALID_ARGUMENT;
    }
    /* Requiring a pinned key while skipping signature verification would
     * bypass the pin check entirely. */
    if ((opts->flags & NL_VERIFY_FLAG_REQUIRE_KEY_PIN) != 0u &&
        (opts->flags & NL_VERIFY_FLAG_NO_SIGNATURE) != 0u) {
        return NL_E_INVALID_ARGUMENT;
    }
    if ((opts->crl_data == NULL) != (opts->crl_len == 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    return NL_OK;
}

static nl_status nl_binary_split(const uint8_t *data, size_t len,
                                 const uint8_t **payload,
                                 size_t *payload_len,
                                 const uint8_t **signature) {
    size_t plen;
    if (data == NULL || payload == NULL || payload_len == NULL ||
        signature == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len < 12u + NL_SIGNATURE_BYTES) {
        return NL_E_MALFORMED;
    }
    if (memcmp(data, nl_license_magic, sizeof(nl_license_magic)) != 0) {
        return NL_E_MALFORMED;
    }
    plen = nl_read_u32le(data + 8u);
    if (plen > NL_MAX_LICENSE_BYTES) {
        return NL_E_MALFORMED;
    }
    if (len != 12u + plen + NL_SIGNATURE_BYTES) {
        return NL_E_MALFORMED;
    }
    *payload = data + 12u;
    *payload_len = plen;
    *signature = data + 12u + plen;
    return NL_OK;
}

static nl_status nl_text_split(const uint8_t *data, size_t len,
                               uint8_t **payload, size_t *payload_len,
                               uint8_t signature[NL_SIGNATURE_BYTES]) {
    const char *s = (const char *)data;
    const char *dot;
    const char *sig_start;
    const char *end;
    size_t prefix_len = strlen(NL_PREFIX_LICENSE) + 1u;
    size_t sig_len = 0;
    nl_status st;

    if (data == NULL || payload == NULL || payload_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len < prefix_len + 1u || len > NL_MAX_TEXT_BYTES) {
        return NL_E_MALFORMED;
    }
    if (memcmp(s, NL_PREFIX_LICENSE ".", prefix_len) != 0) {
        return NL_E_MALFORMED;
    }
    dot = (const char *)memchr(s + prefix_len, '.', len - prefix_len);
    if (dot == NULL) {
        return NL_E_MALFORMED;
    }
    sig_start = dot + 1;
    end = s + len;
    if (memchr(sig_start, '.', (size_t)(end - sig_start)) != NULL) {
        return NL_E_MALFORMED;
    }
    {
        uint8_t *buf = (uint8_t *)malloc(NL_MAX_LICENSE_BYTES);
        if (buf == NULL) {
            return NL_E_NO_MEMORY;
        }
        st = nl_b64url_decode(s + prefix_len, (size_t)(dot - (s + prefix_len)),
                              buf, NL_MAX_LICENSE_BYTES, payload_len);
        if (st != NL_OK) {
            free(buf);
            return st;
        }
        if (*payload_len > NL_MAX_LICENSE_BYTES) {
            free(buf);
            return NL_E_MALFORMED;
        }
        *payload = buf;
    }
    st = nl_b64url_decode(sig_start, (size_t)(end - sig_start), signature,
                          NL_SIGNATURE_BYTES, &sig_len);
    if (st != NL_OK) {
        free(*payload);
        *payload = NULL;
        return st;
    }
    if (sig_len != NL_SIGNATURE_BYTES) {
        free(*payload);
        *payload = NULL;
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_license_parse_payload(nl_license *license,
                                   const uint8_t *payload, size_t len) {
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    uint64_t seen = 0;
    const uint8_t *node_data = NULL;
    size_t node_len = 0;
    int have_node = 0;
    nl_status st;

    if (license == NULL || (payload == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(&license->info, 0, sizeof(license->info));
    memset(&license->node, 0, sizeof(license->node));

    nl_tlv_reader_init(&r, payload, len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        if (tag == NL_TAG_LICENSE_FEATURE) {
            if (license->info.feature_count >= NL_MAX_FEATURES) {
                return NL_E_MALFORMED;
            }
            if (vlen == 0 || vlen >= NL_MAX_FEATURE) {
                return NL_E_MALFORMED;
            }
            if (nl_tlv_copy_str(
                    license->info.features[license->info.feature_count],
                    NL_MAX_FEATURE, val, vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            license->info.feature_count++;
            continue;
        }
        if (tag < 1u || tag > 64u) {
            continue;
        }
        if ((seen & (UINT64_C(1) << (tag - 1u))) != 0u) {
            return NL_E_MALFORMED;
        }
        seen |= UINT64_C(1) << (tag - 1u);
        switch (tag) {
        case NL_TAG_LICENSE_VERSION:
            if (vlen != 1u || val[0] != 1u) {
                return NL_E_MALFORMED;
            }
            license->info.format_version = val[0];
            break;
        case NL_TAG_LICENSE_KID:
            if (vlen != 2u) {
                return NL_E_MALFORMED;
            }
            license->info.key_id = nl_read_u16le(val);
            break;
        case NL_TAG_LICENSE_ID:
            if (nl_tlv_copy_str(license->info.license_id,
                                sizeof(license->info.license_id), val,
                                vlen) != NL_OK ||
                license->info.license_id[0] == '\0') {
                return NL_E_MALFORMED;
            }
            break;
        case NL_TAG_LICENSE_PRODUCT:
            if (nl_tlv_copy_str(license->info.product_id,
                                sizeof(license->info.product_id), val,
                                vlen) != NL_OK ||
                license->info.product_id[0] == '\0') {
                return NL_E_MALFORMED;
            }
            break;
        case NL_TAG_LICENSE_ISSUED_AT:
            if (vlen != 8u) {
                return NL_E_MALFORMED;
            }
            license->info.issued_at = nl_read_i64le(val);
            break;
        case NL_TAG_LICENSE_NOT_BEFORE:
            if (vlen != 8u) {
                return NL_E_MALFORMED;
            }
            license->info.not_before = nl_read_i64le(val);
            break;
        case NL_TAG_LICENSE_EXPIRES_AT:
            if (vlen != 8u) {
                return NL_E_MALFORMED;
            }
            license->info.expires_at = nl_read_i64le(val);
            break;
        case NL_TAG_LICENSE_GRACE_DAYS:
            if (vlen != 4u) {
                return NL_E_MALFORMED;
            }
            license->info.grace_days = nl_read_u32le(val);
            break;
        case NL_TAG_LICENSE_NODE:
            node_data = val;
            node_len = vlen;
            have_node = 1;
            break;
        case NL_TAG_LICENSE_MAX_VERSION:
            if (vlen != 4u) {
                return NL_E_MALFORMED;
            }
            license->info.max_version = nl_read_u32le(val);
            break;
        case NL_TAG_LICENSE_SERIAL:
            if (vlen != 4u) {
                return NL_E_MALFORMED;
            }
            license->info.serial = nl_read_u32le(val);
            break;
        case NL_TAG_LICENSE_ISSUER:
            break;
        default:
            break;
        }
    }
    if (r.err || !have_node) {
        return NL_E_MALFORMED;
    }
    if ((seen & (UINT64_C(1) << (NL_TAG_LICENSE_VERSION - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_KID - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_ID - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_PRODUCT - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_ISSUED_AT - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_NOT_BEFORE - 1u))) == 0u ||
        (seen & (UINT64_C(1) << (NL_TAG_LICENSE_EXPIRES_AT - 1u))) == 0u) {
        return NL_E_MALFORMED;
    }
    st = nl_node_binding_decode(&license->node, node_data, node_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_license_check_fields(license);
    if (st != NL_OK) {
        return st;
    }
    nl_license_fill_info(license);
    return NL_OK;
}

nl_status nl_license_check_fields(const nl_license *license) {
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    uint8_t fp[NL_HASH_BYTES];
    size_t i;

    if (license == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (license->info.format_version != 1u) {
        return NL_E_MALFORMED;
    }
    if (license->info.license_id[0] == '\0' ||
        license->info.product_id[0] == '\0') {
        return NL_E_MALFORMED;
    }
    if (license->info.issued_at < 0 || license->info.not_before < 0 ||
        license->info.expires_at < 0) {
        return NL_E_MALFORMED;
    }
    if (license->info.expires_at != 0 &&
        license->info.expires_at < license->info.not_before) {
        return NL_E_MALFORMED;
    }
    if (license->node.part_count == 0 ||
        license->node.part_count > NL_MAX_MACHINE_PARTS) {
        return NL_E_MALFORMED;
    }
    if (license->node.policy != NL_FP_POLICY_STRICT &&
        license->node.policy != NL_FP_POLICY_ANY &&
        license->node.policy != NL_FP_POLICY_N_OF_M) {
        return NL_E_MALFORMED;
    }
    if (license->node.policy == NL_FP_POLICY_N_OF_M &&
        (license->node.required_parts == 0 ||
         license->node.required_parts > license->node.part_count)) {
        return NL_E_MALFORMED;
    }
    for (i = 0; i < license->node.part_count; ++i) {
        if (license->node.parts[i].name[0] == '\0') {
            return NL_E_MALFORMED;
        }
        names[i] = license->node.parts[i].name;
        hashes[i] = license->node.parts[i].hash;
    }
    if (nl_fingerprint_from_hashes(license->node.salt, names, hashes,
                                   license->node.part_count, fp) != NL_OK) {
        return NL_E_MALFORMED;
    }
    if (!nl_crypto_equal(fp, license->node.fingerprint, NL_HASH_BYTES)) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_license_fill_info(nl_license *license) {
    if (license == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    license->info.perpetual = license->info.expires_at == 0;
    license->info.fingerprint_policy = license->node.policy;
    license->info.required_parts =
        license->node.policy == NL_FP_POLICY_STRICT
            ? (uint32_t)license->node.part_count
            : license->node.required_parts;
    license->info.strong_required = license->node.strong_required != 0;
    license->info.matched_strong = 0;
    memcpy(license->info.fingerprint, license->node.fingerprint,
           NL_HASH_BYTES);
    return NL_OK;
}

void nl_license_wipe(nl_license *license) {
    if (license == NULL) {
        return;
    }
    if (license->payload != NULL) {
        nl_crypto_zero(license->payload, license->payload_len);
        free(license->payload);
    }
    nl_crypto_zero(license, sizeof(*license));
}

nl_status nl_license_parse_blob(const void *data, size_t len,
                                const nl_verify_options *opts,
                                nl_license **out) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t signature[NL_SIGNATURE_BYTES];
    nl_license *license;
    nl_status st;
    int is_text;

    if (data == NULL || out == NULL || len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_opts_check(opts);
    if (st != NL_OK) {
        return st;
    }
    *out = NULL;
    is_text = len >= strlen(NL_PREFIX_LICENSE) + 1u &&
              memcmp(bytes, NL_PREFIX_LICENSE ".", 
                     strlen(NL_PREFIX_LICENSE) + 1u) == 0;
    if (is_text) {
        st = nl_text_split(bytes, len, &payload, &payload_len, signature);
        if (st != NL_OK) {
            return st;
        }
    } else {
        const uint8_t *p = NULL;
        const uint8_t *s = NULL;
        size_t plen = 0;
        st = nl_binary_split(bytes, len, &p, &plen, &s);
        if (st != NL_OK) {
            return st;
        }
        payload = (uint8_t *)malloc(plen == 0 ? 1u : plen);
        if (payload == NULL) {
            return NL_E_NO_MEMORY;
        }
        memcpy(payload, p, plen);
        payload_len = plen;
        memcpy(signature, s, NL_SIGNATURE_BYTES);
    }

    license = (nl_license *)calloc(1u, sizeof(*license));
    if (license == NULL) {
        nl_crypto_zero(payload, payload_len);
        free(payload);
        return NL_E_NO_MEMORY;
    }
    license->payload = payload;
    license->payload_len = payload_len;
    memcpy(license->signature, signature, NL_SIGNATURE_BYTES);

    st = nl_license_parse_payload(license, payload, payload_len);
    if (st != NL_OK) {
        nl_license_wipe(license);
        return st;
    }

    if (opts != NULL && (opts->flags & NL_VERIFY_FLAG_NO_SIGNATURE) != 0u) {
        license->info.signature_verified = 0;
    } else {
        const nl_key *key = NULL;
        uint8_t *msg;
        size_t domain_len = sizeof(NL_DOMAIN_LICENSE);
        if (opts == NULL) {
            nl_license_wipe(license);
            return NL_E_INVALID_ARGUMENT;
        }
        st = nl_find_key(opts, license->info.key_id, &key);
        if (st != NL_OK) {
            nl_license_wipe(license);
            return st;
        }
        /* Reject a swapped/rogue key even when it is internally consistent. */
        st = nl_key_check_pinned(opts, key);
        if (st != NL_OK) {
            nl_license_wipe(license);
            return st;
        }
        msg = (uint8_t *)malloc(domain_len + payload_len);
        if (msg == NULL) {
            nl_license_wipe(license);
            return NL_E_NO_MEMORY;
        }
        memcpy(msg, NL_DOMAIN_LICENSE, domain_len);
        memcpy(msg + domain_len, payload, payload_len);
        st = nl_crypto_verify(signature, msg, domain_len + payload_len,
                              key->public_key) == 0
                 ? NL_OK
                 : NL_E_BAD_SIGNATURE;
        nl_crypto_zero(msg, domain_len + payload_len);
        free(msg);
        if (st != NL_OK) {
            nl_license_wipe(license);
            return st;
        }
        license->info.signature_verified = 1;
    }
    *out = license;
    return NL_OK;
}

nl_status nl_license_parse(const void *data, size_t len,
                           const nl_verify_options *opts,
                           nl_license **out) {
    return nl_license_parse_blob(data, len, opts, out);
}

nl_status nl_license_load_file(const char *path,
                               const nl_verify_options *opts,
                               nl_license **out) {
    uint8_t *data = NULL;
    size_t len = 0;
    nl_status st;
    if (path == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_platform_read_file(path, &data, &len);
    if (st != NL_OK) {
        return st;
    }
    /* Only text keys may carry trailing whitespace.  A binary NLLIC file is
     * length-exact, and its signature may legitimately end in 0x20 or 0x0A. */
    if (len >= strlen(NL_PREFIX_LICENSE) + 1u &&
        memcmp(data, NL_PREFIX_LICENSE ".", strlen(NL_PREFIX_LICENSE) + 1u) ==
            0) {
        while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r' ||
                           data[len - 1] == ' ' || data[len - 1] == '\t')) {
            len--;
        }
    }
    st = nl_license_parse_blob(data, len, opts, out);
    nl_free(data);
    return st;
}

nl_status nl_license_info_copy(const nl_license *license,
                               nl_license_info *out) {
    if (license == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memcpy(out, &license->info, sizeof(*out));
    return NL_OK;
}

nl_status nl_license_check(const nl_license *license,
                           const nl_machine *machine,
                           int64_t now_unix,
                           const nl_verify_options *opts,
                           nl_license_info *out_info) {
    int64_t skew = 0;
    int64_t grace;
    uint32_t matched = 0;
    uint32_t matched_strong = 0;
    int composite = 0;
    nl_license_info local;

    if (license == NULL || machine == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (now_unix < 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    {
        nl_status vst = nl_opts_check(opts);
        if (vst != NL_OK) {
            return vst;
        }
    }
    if (opts != NULL && opts->clock_skew_seconds > 0) {
        skew = opts->clock_skew_seconds;
    }
    if (opts != NULL && opts->expected_product_id != NULL &&
        strcmp(license->info.product_id, opts->expected_product_id) != 0) {
        return NL_E_PRODUCT_MISMATCH;
    }
    if (license->info.not_before > 0 &&
        now_unix + skew < license->info.not_before) {
        return NL_E_NOT_YET_VALID;
    }
    if (license->info.expires_at != 0) {
        grace = (int64_t)license->info.grace_days * 86400;
        if (license->info.expires_at > INT64_MAX - grace) {
            return NL_E_EXPIRED;
        }
        if (now_unix > license->info.expires_at + grace + skew) {
            return NL_E_EXPIRED;
        }
    }

    if (opts != NULL && opts->crl_data != NULL && opts->crl_len != 0) {
        nl_crl *crl = NULL;
        int revoked = 0;
        nl_status st = nl_crl_parse(opts->crl_data, opts->crl_len, opts,
                                    &crl);
        if (st != NL_OK) {
            return st;
        }
        st = nl_crl_is_revoked(crl, license->info.license_id, now_unix,
                               &revoked);
        nl_crl_free(crl);
        if (st != NL_OK) {
            return st;
        }
        if (revoked) {
            return NL_E_REVOKED;
        }
    }

    if (!nl_fp_match(license, machine, &matched, &composite,
                     &matched_strong)) {
        return NL_E_NODE_MISMATCH;
    }
    if (opts != NULL &&
        (opts->flags & NL_VERIFY_FLAG_ALLOW_VM_CHANGE) == 0u) {
        /* Exact VM direction: the machine must stay in the same state the
         * vendor observed at issuance. Moving in either direction requires
         * an explicit opt-in. */
        if (license->node.is_virtual_machine !=
            (machine->is_virtual_machine != 0)) {
            return NL_E_NODE_MISMATCH;
        }
    }

    memcpy(&local, &license->info, sizeof(local));
    local.node_matched = 1;
    local.matched_parts = matched;
    local.matched_strong = matched_strong;
    local.signature_verified = license->info.signature_verified;
    if (out_info != NULL) {
        *out_info = local;
    }
    return NL_OK;
}

nl_status nl_license_check_text(const char *text,
                                const nl_machine *machine,
                                int64_t now_unix,
                                const nl_verify_options *opts,
                                nl_license_info *out_info) {
    nl_license *license = NULL;
    nl_status st;
    if (text == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_license_parse(text, strlen(text), opts, &license);
    if (st != NL_OK) {
        return st;
    }
    st = nl_license_check(license, machine, now_unix, opts, out_info);
    nl_license_free(license);
    return st;
}

/* Public callers may pass 0 ("use platform time") or a value that closely
 * matches the platform clock.  Anything else is a caller-controlled expiry
 * bypass, so it is rejected; the validated call then uses platform time. */
#define NL_CHECK_TIME_TOLERANCE 300

nl_status nl_check(const char *license_input,
                   const nl_verify_options *opts,
                   int64_t now_unix,
                   nl_license_info *out_info) {
    if (now_unix < 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (now_unix != 0) {
        int64_t platform_now = nl_platform_time_unix();
        if (platform_now <= 0 ||
            now_unix < platform_now - NL_CHECK_TIME_TOLERANCE ||
            now_unix > platform_now + NL_CHECK_TIME_TOLERANCE) {
            return NL_E_INVALID_ARGUMENT;
        }
    }
    return nl_check_at(license_input, opts, 0, out_info);
}

nl_status nl_check_at(const char *license_input,
                      const nl_verify_options *opts,
                      int64_t now_unix,
                      nl_license_info *out_info) {
    nl_license *license = NULL;
    nl_machine machine;
    nl_store *store = NULL;
    nl_license_info info;
    nl_clock_result clock;
    int64_t effective_now;
    int clock_rollback = 0;
    int clock_tampered = 0;
    nl_status st;
    const char *store_app;
    char store_key[64];

    if (license_input == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_opts_check(opts);
    if (st != NL_OK) {
        return st;
    }
    if (strncmp(license_input, NL_PREFIX_LICENSE ".",
                strlen(NL_PREFIX_LICENSE) + 1u) == 0) {
        st = nl_license_parse(license_input, strlen(license_input), opts,
                              &license);
    } else {
        st = nl_license_load_file(license_input, opts, &license);
    }
    if (st != NL_OK) {
        return st;
    }
    st = nl_license_info_copy(license, &info);
    if (st != NL_OK) {
        nl_license_free(license);
        return st;
    }
    st = nl_machine_collect(&machine, 0);
    if (st != NL_OK) {
        nl_license_free(license);
        return st;
    }
    if (now_unix == 0) {
        now_unix = nl_platform_time_unix();
    }
    if (now_unix <= 0) {
        nl_machine_release(&machine);
        nl_license_free(license);
        return NL_E_INVALID_ARGUMENT;
    }
    effective_now = now_unix;
    info.clock_rollback_detected = 0;
    info.store_available = 0;
    /* Key the store by the expected product when the caller pinned one; a
     * rogue license must not redirect reads/writes into another product's
     * rollback store. */
    store_app = info.product_id;
    if (opts != NULL && opts->expected_product_id != NULL) {
        if (strcmp(info.product_id, opts->expected_product_id) != 0) {
            nl_machine_release(&machine);
            nl_license_free(license);
            return NL_E_PRODUCT_MISMATCH;
        }
        store_app = opts->expected_product_id;
    }
    st = nl_store_key(store_app, store_key, sizeof(store_key));
    if (st != NL_OK) {
        nl_machine_release(&machine);
        nl_license_free(license);
        return st;
    }
    st = nl_store_open(&store, store_key);
    if (st != NL_OK) {
        /* Fail closed: without the rollback store the clock and CRL
         * protections cannot run, so a check must not silently pass. */
        nl_machine_release(&machine);
        nl_license_free(license);
        return st;
    }
    info.store_available = 1;
    {
        int64_t last_seen = 0;
        st = nl_store_clock_read_ex(store, info.license_id, &last_seen,
                                    &clock_tampered);
        if (st == NL_OK) {
            nl_clock_apply(now_unix, last_seen,
                           opts != NULL ? opts->clock_rollback_tolerance : 0,
                           &clock);
            effective_now = clock.effective_now;
            info.clock_rollback_detected = clock.rolled_back;
            clock_rollback = clock.rolled_back;
            if ((clock.rolled_back || clock_tampered) &&
                (opts == NULL ||
                 (opts->flags & NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK) == 0u)) {
                nl_status fail = clock_tampered ? NL_E_TAMPERED
                                                : NL_E_CLOCK_ROLLBACK;
                nl_store_close(store);
                nl_machine_release(&machine);
                nl_license_free(license);
                return fail;
            }
        } else if (st != NL_E_NOT_FOUND) {
            /* A record we cannot read is either damaged or from another
             * license; only a clean "no record yet" is acceptable. */
            nl_store_close(store);
            nl_machine_release(&machine);
            nl_license_free(license);
            return st == NL_E_MALFORMED ? NL_E_TAMPERED : st;
        }
    }

    /* CRL freshness: pin the newest issued_at we have accepted so a rolled
     * back (older, previously valid) or replayed CRL is rejected.  Once a CRL
     * has been accepted, omitting it must not silently disable revocation. */
    {
        int64_t pin = 0;
        int have_pin = 0;
        /* nl_opts_check() guarantees that a non-NULL CRL pointer has a
         * non-zero length. */
        int have_crl = opts != NULL && opts->crl_data != NULL;
        st = nl_store_crl_pin_read(store, &pin, &have_pin);
        if (st != NL_OK && st != NL_E_NOT_FOUND) {
            nl_store_close(store);
            nl_machine_release(&machine);
            nl_license_free(license);
            return st == NL_E_MALFORMED ? NL_E_TAMPERED : st;
        }
        if (!have_crl) {
            if (have_pin) {
                nl_store_close(store);
                nl_machine_release(&machine);
                nl_license_free(license);
                return NL_E_CRL_REQUIRED;
            }
        } else {
            nl_crl *crl = NULL;
            st = nl_crl_parse(opts->crl_data, opts->crl_len, opts, &crl);
            if (st != NL_OK) {
                nl_store_close(store);
                nl_machine_release(&machine);
                nl_license_free(license);
                return st;
            }
            if (have_pin && crl->issued_at < pin) {
                nl_crl_free(crl);
                nl_store_close(store);
                nl_machine_release(&machine);
                nl_license_free(license);
                return NL_E_CRL_ROLLBACK;
            }
            if (!have_pin || crl->issued_at > pin) {
                st = nl_store_crl_pin_write(store, crl->issued_at);
                if (st != NL_OK) {
                    nl_crl_free(crl);
                    nl_store_close(store);
                    nl_machine_release(&machine);
                    nl_license_free(license);
                    return st;
                }
            }
            nl_crl_free(crl);
        }
    }

    st = nl_license_check(license, &machine, effective_now, opts, &info);
    /* nl_license_check rewrites out_info from the parsed license, so restore
     * the store/clock status gathered above. */
    if (st == NL_OK) {
        info.store_available = 1;
        info.clock_rollback_detected = clock_rollback;
    }
    if (st == NL_OK) {
        /* Fail closed: a high-water mark we cannot persist lets a later
         * rollback go unnoticed. */
        st = nl_store_clock_write(store, info.license_id, effective_now);
        if (st != NL_OK) {
            st = NL_E_IO;
        }
    }
    if (out_info != NULL) {
        *out_info = info;
    }
    nl_store_close(store);
    nl_machine_release(&machine);
    nl_license_free(license);
    return st;
}

nl_status nl_license_encode_text(const uint8_t *data, size_t len,
                                 char *out, size_t out_cap, size_t *out_len) {
    const uint8_t *payload = NULL;
    const uint8_t *signature = NULL;
    size_t payload_len = 0;
    char b64_payload[NL_MAX_TEXT_BYTES];
    char b64_sig[256];
    size_t b64_payload_len = 0;
    size_t b64_sig_len = 0;
    size_t text_len;
    int written;
    nl_status st;

    if (data == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len >= strlen(NL_PREFIX_LICENSE) + 1u &&
        memcmp(data, NL_PREFIX_LICENSE ".",
               strlen(NL_PREFIX_LICENSE) + 1u) == 0) {
        if (out_cap <= len) {
            return NL_E_BUFFER_TOO_SMALL;
        }
        memcpy(out, data, len);
        out[len] = '\0';
        if (out_len != NULL) {
            *out_len = len;
        }
        return NL_OK;
    }
    st = nl_binary_split(data, len, &payload, &payload_len, &signature);
    if (st != NL_OK) {
        return st;
    }
    st = nl_b64url_encode(payload, payload_len, b64_payload,
                          sizeof(b64_payload), &b64_payload_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_b64url_encode(signature, NL_SIGNATURE_BYTES, b64_sig,
                          sizeof(b64_sig), &b64_sig_len);
    if (st != NL_OK) {
        return st;
    }
    text_len = strlen(NL_PREFIX_LICENSE) + 1u + b64_payload_len + 1u +
               b64_sig_len;
    if (out_cap <= text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    written = NL_SNPRINTF(out, out_cap, "%s.%s.%s", NL_PREFIX_LICENSE,
                       b64_payload, b64_sig);
    if (written < 0 || (size_t)written != text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (out_len != NULL) {
        *out_len = text_len;
    }
    return NL_OK;
}

nl_status nl_license_decode_text(const char *text,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len) {
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t signature[NL_SIGNATURE_BYTES];
    size_t need;
    nl_status st;

    if (text == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_text_split((const uint8_t *)text, strlen(text), &payload,
                       &payload_len, signature);
    if (st != NL_OK) {
        return st;
    }
    need = 12u + payload_len + NL_SIGNATURE_BYTES;
    if (out_cap < need) {
        nl_free(payload);
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(out, nl_license_magic, sizeof(nl_license_magic));
    nl_write_u32le(out + 8u, (uint32_t)payload_len);
    memcpy(out + 12u, payload, payload_len);
    memcpy(out + 12u + payload_len, signature, NL_SIGNATURE_BYTES);
    nl_free(payload);
    *out_len = need;
    return NL_OK;
}

int nl_feature_enabled(const nl_license_info *info, const char *feature) {
    uint32_t i;
    if (info == NULL || feature == NULL) {
        return 0;
    }
    for (i = 0; i < info->feature_count; ++i) {
        if (strcmp(info->features[i], feature) == 0) {
            return 1;
        }
    }
    return 0;
}

int nl_version_allowed(const nl_license_info *info, uint32_t version) {
    if (info == NULL) {
        return 0;
    }
    if (info->max_version == 0u) {
        return 1;
    }
    return version <= info->max_version;
}

void nl_license_free(nl_license *license) {
    if (license == NULL) {
        return;
    }
    nl_license_wipe(license);
    free(license);
}
