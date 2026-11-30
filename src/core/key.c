/*
 * NodeLock - public key text format.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"
#include "platform/fault_inject.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

nl_status nl_key_to_text(const nl_key *key, char *out, size_t out_cap,
                         size_t *out_len) {
    uint8_t tlv[128];
    nl_tlv_writer w;
    char b64[256];
    size_t b64_len = 0;
    size_t text_len;
    int written;

    if (key == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, key->kid);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, key->public_key,
                        NL_PUBLIC_KEY_BYTES);
    if (w.err) {
        return NL_E_MALFORMED;
    }
    if (nl_b64url_encode(tlv, w.len, b64, sizeof(b64), &b64_len) != NL_OK) {
        return NL_E_MALFORMED;
    }
    text_len = strlen(NL_PREFIX_PUBLIC) + 1u + b64_len;
    if (out_cap <= text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    written = NL_SNPRINTF(out, out_cap, "%s.%s", NL_PREFIX_PUBLIC, b64);
    if (written < 0 || (size_t)written >= out_cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (out_len != NULL) {
        *out_len = (size_t)written;
    }
    return NL_OK;
}

nl_status nl_key_from_text(nl_key *out, const char *text) {
    const char *dot;
    uint8_t tlv[256];
    size_t tlv_len = 0;
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t len;
    int have_version = 0;
    int have_kid = 0;
    int have_public = 0;

    if (out == NULL || text == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));

    /* Convenience: raw 64-character hex public key. */
    if (strlen(text) == 64u) {
        size_t n = 0;
        if (nl_hex_decode(text, out->public_key, sizeof(out->public_key),
                          &n) == NL_OK &&
            n == NL_PUBLIC_KEY_BYTES) {
            out->kid = 0;
            return nl_crypto_public_key_ok(out->public_key) == 0
                       ? NL_OK
                       : NL_E_MALFORMED;
        }
    }

    if (strncmp(text, NL_PREFIX_PUBLIC ".", strlen(NL_PREFIX_PUBLIC) + 1u) != 0) {
        return NL_E_MALFORMED;
    }
    dot = strchr(text, '.');
    if (dot == NULL) {
        return NL_E_MALFORMED;
    }
    if (nl_b64url_decode(dot + 1, strlen(dot + 1), tlv, sizeof(tlv),
                         &tlv_len) != NL_OK) {
        return NL_E_MALFORMED;
    }
    nl_tlv_reader_init(&r, tlv, tlv_len);
    while (nl_tlv_reader_next(&r, &tag, &val, &len) == 1) {
        switch (tag) {
        case NL_TAG_KEY_VERSION:
            if (len != 1u || val[0] != 1u) {
                return NL_E_MALFORMED;
            }
            have_version = 1;
            break;
        case NL_TAG_KEY_KID:
            if (len != 2u) {
                return NL_E_MALFORMED;
            }
            out->kid = nl_read_u16le(val);
            have_kid = 1;
            break;
        case NL_TAG_KEY_PUBLIC:
            if (len != NL_PUBLIC_KEY_BYTES) {
                return NL_E_MALFORMED;
            }
            memcpy(out->public_key, val, NL_PUBLIC_KEY_BYTES);
            have_public = 1;
            break;
        default:
            break;
        }
    }
    if (r.err || !have_version || !have_kid || !have_public) {
        return NL_E_MALFORMED;
    }
    /* A degenerate key (identity or another small-order point) verifies
     * signatures that anyone can create, so refuse it at the boundary. */
    if (nl_crypto_public_key_ok(out->public_key) != 0) {
        nl_crypto_zero(out->public_key, sizeof(out->public_key));
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_key_fingerprint(const uint8_t public_key[NL_PUBLIC_KEY_BYTES],
                             uint8_t out[NL_HASH_BYTES]) {
    size_t domain_len = sizeof(NL_DOMAIN_KEY_PIN);
    uint8_t buf[sizeof(NL_DOMAIN_KEY_PIN) + NL_PUBLIC_KEY_BYTES];

    if (public_key == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memcpy(buf, NL_DOMAIN_KEY_PIN, domain_len);
    memcpy(buf + domain_len, public_key, NL_PUBLIC_KEY_BYTES);
    nl_crypto_hash(out, buf, sizeof(buf));
    return NL_OK;
}

nl_status nl_key_check_pinned(const nl_verify_options *opts,
                              const nl_key *key) {
    uint8_t fp[NL_HASH_BYTES];
    nl_status st;

    if (opts == NULL) {
        return NL_OK;
    }
    if (opts->expected_key_hash == NULL) {
        /* Opt-in fail-closed mode: without a pinned fingerprint the caller
         * cannot tell the vendor key from a substituted one. */
        if ((opts->flags & NL_VERIFY_FLAG_REQUIRE_KEY_PIN) != 0u) {
            return NL_E_KEY_MISMATCH;
        }
        return NL_OK;
    }
    if (key == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_key_fingerprint(key->public_key, fp);
    if (st != NL_OK) {
        return st;
    }
    if (!nl_crypto_equal(fp, opts->expected_key_hash, NL_HASH_BYTES)) {
        return NL_E_KEY_MISMATCH;
    }
    return NL_OK;
}

nl_status nl_public_key_load_pinned(nl_key *key, const char *path,
                                    const uint8_t expected_hash[NL_HASH_BYTES]) {
    uint8_t fp[NL_HASH_BYTES];
    nl_status st;

    if (key == NULL || path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_public_key_load(key, path);
    if (st != NL_OK) {
        return st;
    }
    if (expected_hash == NULL) {
        return NL_OK;
    }
    st = nl_key_fingerprint(key->public_key, fp);
    if (st != NL_OK) {
        nl_secure_zero(key, sizeof(*key));
        return st;
    }
    if (!nl_crypto_equal(fp, expected_hash, NL_HASH_BYTES)) {
        /* Overwrite whatever was loaded before the caller can use it. */
        nl_secure_zero(key, sizeof(*key));
        return NL_E_KEY_MISMATCH;
    }
    return NL_OK;
}

nl_status nl_public_key_save(const nl_key *key, const char *path) {
    char text[NL_MAX_TEXT_BYTES];
    size_t len = 0;
    nl_status st;
    if (key == NULL || path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_key_to_text(key, text, sizeof(text), &len);
    if (st != NL_OK) {
        return st;
    }
    return nl_platform_write_file(path, (const uint8_t *)text, len);
}

nl_status nl_public_key_load(nl_key *key, const char *path) {
    uint8_t *data = NULL;
    size_t len = 0;
    nl_status st;
    if (key == NULL || path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_platform_read_file(path, &data, &len);
    if (st != NL_OK) {
        return st;
    }
    if (len >= NL_MAX_TEXT_BYTES) {
        nl_free(data);
        return NL_E_MALFORMED;
    }
    /* Make sure the buffer is NUL-terminated without modifying file content. */
    {
        char *text = (char *)malloc(len + 1u);
        if (text == NULL) {
            nl_free(data);
            return NL_E_NO_MEMORY;
        }
        memcpy(text, data, len);
        text[len] = '\0';
        st = nl_key_from_text(key, text);
        nl_free(text);
    }
    nl_free(data);
    return st;
}
