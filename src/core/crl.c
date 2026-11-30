/*
 * NodeLock - signed offline certificate revocation list.
 *
 * Text format: NLCRL1.<base64url(payload)>.<base64url(signature)>
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

nl_status nl_crl_parse_payload(nl_crl *crl, const uint8_t *payload,
                               size_t len) {
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    int have_version = 0;
    int have_kid = 0;
    int have_issued = 0;
    int have_expires = 0;
    size_t cap = 8;
    size_t count = 0;

    if (crl == NULL || (payload == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(crl, 0, sizeof(*crl));
    crl->license_ids = (char **)calloc(cap, sizeof(char *));
    if (crl->license_ids == NULL) {
        return NL_E_NO_MEMORY;
    }

    nl_tlv_reader_init(&r, payload, len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        switch (tag) {
        case NL_TAG_CRL_VERSION:
            if (vlen != 1u || val[0] != 1u) {
                return NL_E_MALFORMED;
            }
            have_version = 1;
            break;
        case NL_TAG_CRL_KID:
            if (vlen != 2u) {
                return NL_E_MALFORMED;
            }
            crl->kid = nl_read_u16le(val);
            have_kid = 1;
            break;
        case NL_TAG_CRL_ISSUED_AT:
            if (vlen != 8u) {
                return NL_E_MALFORMED;
            }
            crl->issued_at = nl_read_i64le(val);
            have_issued = 1;
            break;
        case NL_TAG_CRL_EXPIRES_AT:
            if (vlen != 8u) {
                return NL_E_MALFORMED;
            }
            crl->expires_at = nl_read_i64le(val);
            have_expires = 1;
            break;
        case NL_TAG_CRL_ENTRY: {
            char *id;
            if (vlen == 0 || vlen >= NL_MAX_ID) {
                return NL_E_MALFORMED;
            }
            if (count == cap) {
                char **grown;
                size_t next_cap = cap * 2u;
                grown = (char **)realloc(crl->license_ids,
                                         next_cap * sizeof(char *));
                if (grown == NULL) {
                    return NL_E_NO_MEMORY;
                }
                crl->license_ids = grown;
                cap = next_cap;
            }
            id = (char *)malloc(vlen + 1u);
            if (id == NULL) {
                return NL_E_NO_MEMORY;
            }
            memcpy(id, val, vlen);
            id[vlen] = '\0';
            crl->license_ids[count++] = id;
            break;
        }
        default:
            break;
        }
    }
    if (r.err || !have_version || !have_kid || !have_issued ||
        !have_expires) {
        return NL_E_MALFORMED;
    }
    crl->license_id_count = count;
    if (crl->issued_at < 0 || crl->expires_at < 0) {
        return NL_E_MALFORMED;
    }
    if (crl->expires_at != 0 && crl->expires_at < crl->issued_at) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_crl_verify(nl_crl *crl, const nl_verify_options *opts) {
    const nl_key *key = NULL;
    uint8_t *msg;
    size_t domain_len = sizeof(NL_DOMAIN_CRL);
    nl_status st;

    if (crl == NULL || opts == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_find_key(opts, crl->kid, &key);
    if (st != NL_OK) {
        return st;
    }
    msg = (uint8_t *)malloc(domain_len + crl->payload_len);
    if (msg == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(msg, NL_DOMAIN_CRL, domain_len);
    memcpy(msg + domain_len, crl->payload, crl->payload_len);
    {
        /* Signature is stored in the byte immediately following the payload
         * in the caller's text buffer; see nl_crl_parse. */
        const uint8_t *sig = crl->payload + crl->payload_len;
        st = nl_crypto_verify(sig, msg, domain_len + crl->payload_len,
                              key->public_key) == 0
                 ? NL_OK
                 : NL_E_BAD_SIGNATURE;
    }
    nl_crypto_zero(msg, domain_len + crl->payload_len);
    free(msg);
    return st;
}

static nl_status nl_crl_text_split(const uint8_t *data, size_t len,
                                   uint8_t **payload, size_t *payload_len,
                                   uint8_t signature[NL_SIGNATURE_BYTES]) {
    const char *text = (const char *)data;
    const char *dot;
    const char *sig_start;
    size_t prefix_len = strlen(NL_PREFIX_CRL) + 1u;
    size_t payload_text_len;
    size_t sig_text_len;
    size_t sig_len = 0;
    uint8_t *buf;
    nl_status st;

    if (data == NULL || payload == NULL || payload_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len < prefix_len + 1u || len > NL_MAX_TEXT_BYTES) {
        return NL_E_MALFORMED;
    }
    if (memcmp(text, NL_PREFIX_CRL ".", prefix_len) != 0) {
        return NL_E_MALFORMED;
    }
    dot = (const char *)memchr(text + prefix_len, '.', len - prefix_len);
    if (dot == NULL) {
        return NL_E_MALFORMED;
    }
    sig_start = dot + 1;
    sig_text_len = len - (size_t)(sig_start - text);
    if (memchr(sig_start, '.', sig_text_len) != NULL) {
        return NL_E_MALFORMED;
    }
    payload_text_len = (size_t)(dot - (text + prefix_len));
    buf = (uint8_t *)malloc(NL_MAX_LICENSE_BYTES);
    if (buf == NULL) {
        return NL_E_NO_MEMORY;
    }
    st = nl_b64url_decode(text + prefix_len, payload_text_len, buf,
                          NL_MAX_LICENSE_BYTES, payload_len);
    if (st != NL_OK) {
        free(buf);
        return st;
    }
    st = nl_b64url_decode(sig_start, sig_text_len, signature,
                          NL_SIGNATURE_BYTES, &sig_len);
    if (st != NL_OK || sig_len != NL_SIGNATURE_BYTES) {
        free(buf);
        return st != NL_OK ? st : NL_E_MALFORMED;
    }
    *payload = buf;
    return NL_OK;
}

nl_status nl_crl_parse(const void *data, size_t len,
                       const nl_verify_options *opts, nl_crl **out) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t signature[NL_SIGNATURE_BYTES];
    uint8_t *storage;
    nl_crl *crl;
    nl_status st;

    if (data == NULL || out == NULL || len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    /* CRLs are always text; tolerate the trailing newline that editors and
     * shell redirection add.  The payload/signature bytes themselves are
     * base64url and never contain whitespace. */
    while (len > 0 && (bytes[len - 1u] == '\n' || bytes[len - 1u] == '\r' ||
                       bytes[len - 1u] == ' ' || bytes[len - 1u] == '\t')) {
        len--;
    }
    if (len == 0) {
        return NL_E_MALFORMED;
    }
    st = nl_crl_text_split(bytes, len, &payload, &payload_len, signature);
    if (st != NL_OK) {
        return st;
    }

    /* Build one allocation so the signature can live directly after the
     * payload and nl_crl_verify does not need a separate field. */
    storage = (uint8_t *)malloc(payload_len + NL_SIGNATURE_BYTES);
    if (storage == NULL) {
        free(payload);
        return NL_E_NO_MEMORY;
    }
    memcpy(storage, payload, payload_len);
    memcpy(storage + payload_len, signature, NL_SIGNATURE_BYTES);
    free(payload);

    crl = (nl_crl *)calloc(1u, sizeof(*crl));
    if (crl == NULL) {
        free(storage);
        return NL_E_NO_MEMORY;
    }
    st = nl_crl_parse_payload(crl, storage, payload_len);
    if (st != NL_OK) {
        free(storage);
        nl_crl_free(crl);
        return st;
    }
    crl->payload = storage;
    crl->payload_len = payload_len;
    if (opts != NULL && (opts->flags & NL_VERIFY_FLAG_NO_SIGNATURE) != 0u) {
        /* No CRL-specific no-signature flag; fall through unless the caller
         * explicitly asked to skip signatures. */
    } else {
        const nl_key *key = NULL;
        if (opts == NULL) {
            nl_crl_free(crl);
            return NL_E_INVALID_ARGUMENT;
        }
        st = nl_crl_verify(crl, opts);
        if (st != NL_OK) {
            nl_crl_free(crl);
            return st;
        }
        /* Reject a swapped/rogue key even when the signature verifies. */
        if (nl_find_key(opts, crl->kid, &key) == NL_OK) {
            st = nl_key_check_pinned(opts, key);
            if (st != NL_OK) {
                nl_crl_free(crl);
                return st;
            }
        }
    }
    *out = crl;
    return NL_OK;
}

nl_status nl_crl_is_revoked(const nl_crl *crl, const char *license_id,
                            int64_t now_unix, int *revoked) {
    size_t i;
    if (crl == NULL || license_id == NULL || revoked == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *revoked = 0;
    /* An expired CRL cannot be trusted to reflect current revocations.
     * Failing open here would let a revoked license keep working simply by
     * waiting for the list to expire, so report it and let the caller decide
     * (nl_check() treats it as a hard failure). */
    if (crl->expires_at != 0 && now_unix > crl->expires_at) {
        return NL_E_CRL_EXPIRED;
    }
    for (i = 0; i < crl->license_id_count; ++i) {
        if (strcmp(crl->license_ids[i], license_id) == 0) {
            *revoked = 1;
            return NL_OK;
        }
    }
    return NL_OK;
}

void nl_crl_free(nl_crl *crl) {
    size_t i;
    if (crl == NULL) {
        return;
    }
    if (crl->license_ids != NULL) {
        for (i = 0; i < crl->license_id_count; ++i) {
            if (crl->license_ids[i] != NULL) {
                nl_crypto_zero(crl->license_ids[i],
                               strlen(crl->license_ids[i]));
                free(crl->license_ids[i]);
            }
        }
        free(crl->license_ids);
    }
    if (crl->payload != NULL) {
        nl_crypto_zero(crl->payload,
                       crl->payload_len + NL_SIGNATURE_BYTES);
        free(crl->payload);
    }
    free(crl);
}
