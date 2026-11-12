/*
 * NodeLock - vendor-side signing: keypairs, license issuance, CRLs.
 *
 * Link this file only into vendor tools; it contains private-key operations.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"
#include "nodelock/nodelock_sign.h"
#include "platform/fault_inject.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NL_KEY_FILE_VERSION 1u
#define NL_KDF_MEMORY_KIB 65536u
#define NL_KDF_PASSES 3u

static const uint8_t nl_license_magic[8] = {'N', 'L', 'L', 'I', 'C',
                                            0,   0,   1};

nl_status nl_keypair_generate(nl_keypair *out, uint16_t kid) {
    uint8_t seed[NL_CRYPTO_SEED_BYTES];
    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (nl_crypto_random(seed, sizeof(seed)) != 0) {
        return NL_E_CRYPTO;
    }
    if (nl_crypto_sign_keypair(out->public_key, out->secret_key, seed) != 0) {
        nl_crypto_zero(seed, sizeof(seed));
        return NL_E_CRYPTO;
    }
    nl_crypto_zero(seed, sizeof(seed));
    out->kid = kid;
    return NL_OK;
}

static nl_status nl_keypair_validate_pair(const nl_keypair *keypair) {
    static const char probe[] = "nodelock-key-pair-probe";
    uint8_t sig[NL_SIGNATURE_BYTES];
    if (nl_crypto_sign(sig, probe, sizeof(probe), keypair->secret_key) != 0) {
        return NL_E_CRYPTO;
    }
    if (nl_crypto_verify(sig, probe, sizeof(probe), keypair->public_key) != 0) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_keypair_save(const nl_keypair *keypair, const char *path,
                          const char *password) {
    uint8_t tlv[1024];
    nl_tlv_writer w;
    char b64[2048];
    size_t b64_len = 0;
    char *text = NULL;
    size_t text_cap;
    nl_status st;
    int have_password = password != NULL && password[0] != '\0';

    if (keypair == NULL || path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_keypair_validate_pair(keypair);
    if (st != NL_OK) {
        return st;
    }
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, (uint8_t)NL_KEY_FILE_VERSION);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, keypair->kid);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair->public_key,
                        NL_PUBLIC_KEY_BYTES);

    if (!have_password) {
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, keypair->secret_key,
                            NL_SECRET_KEY_BYTES);
    } else {
        uint8_t salt[16];
        uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES];
        uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES];
        uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES];
        uint8_t cipher[NL_SECRET_KEY_BYTES];
        static const char ad[] = "NLKEY-v1";

        if (nl_crypto_random(salt, sizeof(salt)) != 0 ||
            nl_crypto_random(nonce, sizeof(nonce)) != 0) {
            return NL_E_CRYPTO;
        }
        if (nl_crypto_kdf(key, password, salt, NL_KDF_MEMORY_KIB,
                          NL_KDF_PASSES) != 0) {
            return NL_E_CRYPTO;
        }
        if (nl_crypto_aead_encrypt(cipher, mac, key, nonce, ad,
                                   sizeof(ad), keypair->secret_key,
                                   NL_SECRET_KEY_BYTES) != 0) {
            nl_crypto_zero(key, sizeof(key));
            return NL_E_CRYPTO;
        }
        nl_crypto_zero(key, sizeof(key));

        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, salt, sizeof(salt));
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, nonce, sizeof(nonce));
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_MAC, mac, sizeof(mac));
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_CIPHER, cipher, sizeof(cipher));
        nl_crypto_zero(cipher, sizeof(cipher));
        nl_crypto_zero(key, sizeof(key));
    }
    if (w.err) {
        nl_crypto_zero(tlv, sizeof(tlv));
        return NL_E_MALFORMED;
    }
    st = nl_b64url_encode(tlv, w.len, b64, sizeof(b64), &b64_len);
    nl_crypto_zero(tlv, sizeof(tlv));
    if (st != NL_OK) {
        return st;
    }
    text_cap = strlen(NL_PREFIX_KEYPAIR) + 1u + b64_len + 2u;
    text = (char *)malloc(text_cap);
    if (text == NULL) {
        return NL_E_NO_MEMORY;
    }
    snprintf(text, text_cap, "%s.%s", NL_PREFIX_KEYPAIR, b64);
    st = nl_platform_write_file(path, (const uint8_t *)text, strlen(text));
    nl_secure_zero(text, strlen(text));
    free(text);
    return st;
}

nl_status nl_keypair_load(nl_keypair *keypair, const char *path,
                          const char *password) {
    uint8_t *data = NULL;
    size_t len = 0;
    char *text = NULL;
    const char *dot;
    uint8_t tlv[2048];
    size_t tlv_len = 0;
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    int have_version = 0;
    int have_kid = 0;
    int have_public = 0;
    int have_secret = 0;
    int encrypted = 0;
    uint8_t salt[16];
    uint8_t nonce[NL_CRYPTO_AEAD_NONCE_BYTES];
    uint8_t mac[NL_CRYPTO_AEAD_MAC_BYTES];
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0;
    int have_salt = 0;
    int have_nonce = 0;
    int have_mac = 0;
    nl_status st;

    if (keypair == NULL || path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(keypair, 0, sizeof(*keypair));
    st = nl_platform_read_file(path, &data, &len);
    if (st != NL_OK) {
        return st;
    }
    if (len >= NL_MAX_TEXT_BYTES) {
        nl_free(data);
        return NL_E_MALFORMED;
    }
    text = (char *)malloc(len + 1u);
    if (text == NULL) {
        nl_free(data);
        return NL_E_NO_MEMORY;
    }
    memcpy(text, data, len);
    text[len] = '\0';
    nl_secure_zero(data, len);
    nl_free(data);
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == ' ' || text[len - 1] == '\t')) {
        text[--len] = '\0';
    }

    if (strncmp(text, NL_PREFIX_KEYPAIR ".",
                strlen(NL_PREFIX_KEYPAIR) + 1u) != 0) {
        nl_secure_zero(text, len);
        free(text);
        return NL_E_MALFORMED;
    }
    dot = strchr(text, '.');
    st = nl_b64url_decode(dot + 1, strlen(dot + 1), tlv, sizeof(tlv),
                          &tlv_len);
    if (st != NL_OK) {
        nl_secure_zero(text, len);
        free(text);
        return st;
    }
    nl_secure_zero(text, len);
    free(text);

    nl_tlv_reader_init(&r, tlv, tlv_len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        switch (tag) {
        case NL_TAG_KEY_VERSION:
            if (vlen != 1u || val[0] != NL_KEY_FILE_VERSION) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            have_version = 1;
            break;
        case NL_TAG_KEY_KID:
            if (vlen != 2u) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            keypair->kid = nl_read_u16le(val);
            have_kid = 1;
            break;
        case NL_TAG_KEY_PUBLIC:
            if (vlen != NL_PUBLIC_KEY_BYTES) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            memcpy(keypair->public_key, val, NL_PUBLIC_KEY_BYTES);
            have_public = 1;
            break;
        case NL_TAG_KEY_SECRET:
            if (vlen != NL_SECRET_KEY_BYTES) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            memcpy(keypair->secret_key, val, NL_SECRET_KEY_BYTES);
            have_secret = 1;
            break;
        case NL_TAG_KEY_ENCRYPTED:
            if (vlen != 1u) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            encrypted = val[0] != 0;
            break;
        case NL_TAG_KEY_SALT:
            if (vlen != 16u) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            memcpy(salt, val, 16u);
            have_salt = 1;
            break;
        case NL_TAG_KEY_NONCE:
            if (vlen != NL_CRYPTO_AEAD_NONCE_BYTES) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            memcpy(nonce, val, NL_CRYPTO_AEAD_NONCE_BYTES);
            have_nonce = 1;
            break;
        case NL_TAG_KEY_MAC:
            if (vlen != NL_CRYPTO_AEAD_MAC_BYTES) {
                nl_crypto_zero(tlv, sizeof(tlv));
                return NL_E_MALFORMED;
            }
            memcpy(mac, val, NL_CRYPTO_AEAD_MAC_BYTES);
            have_mac = 1;
            break;
        case NL_TAG_KEY_CIPHER:
            cipher = val;
            cipher_len = vlen;
            break;
        default:
            break;
        }
    }
    if (r.err || !have_version || !have_kid || !have_public) {
        nl_crypto_zero(tlv, sizeof(tlv));
        return NL_E_MALFORMED;
    }

    if (encrypted) {
        uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES];
        static const char ad[] = "NLKEY-v1";
        if (password == NULL || password[0] == '\0') {
            nl_crypto_zero(tlv, sizeof(tlv));
            return NL_E_INVALID_ARGUMENT;
        }
        if (!have_salt || !have_nonce || !have_mac || cipher == NULL ||
            cipher_len != NL_SECRET_KEY_BYTES) {
            nl_crypto_zero(tlv, sizeof(tlv));
            return NL_E_MALFORMED;
        }
        if (nl_crypto_kdf(key, password, salt, NL_KDF_MEMORY_KIB,
                          NL_KDF_PASSES) != 0) {
            nl_crypto_zero(tlv, sizeof(tlv));
            return NL_E_CRYPTO;
        }
        st = nl_crypto_aead_decrypt(keypair->secret_key, mac, key, nonce, ad,
                                    sizeof(ad), cipher,
                                    cipher_len) == 0
                 ? NL_OK
                 : NL_E_TAMPERED;
        nl_crypto_zero(key, sizeof(key));
        if (st != NL_OK) {
            nl_crypto_zero(tlv, sizeof(tlv));
            return st;
        }
        have_secret = 1;
    }
    nl_crypto_zero(tlv, sizeof(tlv));
    if (!have_secret) {
        return NL_E_MALFORMED;
    }
    st = nl_keypair_validate_pair(keypair);
    if (st != NL_OK) {
        nl_keypair_free(keypair);
        return st;
    }
    return NL_OK;
}

nl_status nl_keypair_public(const nl_keypair *keypair, nl_key *out) {
    if (keypair == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->kid = keypair->kid;
    memcpy(out->public_key, keypair->public_key, NL_PUBLIC_KEY_BYTES);
    return NL_OK;
}

void nl_keypair_free(nl_keypair *keypair) {
    if (keypair != NULL) {
        nl_crypto_zero(keypair, sizeof(*keypair));
    }
}

static nl_status nl_validate_terms(const nl_issue_terms *terms,
                                   const nl_node_request *request) {
    size_t i;
    if (terms == NULL || request == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (terms->product_id == NULL || terms->product_id[0] == '\0' ||
        strlen(terms->product_id) >= NL_MAX_PRODUCT) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (terms->feature_count > NL_MAX_FEATURES) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (terms->feature_count != 0 && terms->features == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < terms->feature_count; ++i) {
        if (terms->features[i] == NULL || terms->features[i][0] == '\0' ||
            strlen(terms->features[i]) >= NL_MAX_FEATURE) {
            return NL_E_INVALID_ARGUMENT;
        }
    }
    if (terms->policy != NL_FP_POLICY_STRICT &&
        terms->policy != NL_FP_POLICY_ANY &&
        terms->policy != NL_FP_POLICY_N_OF_M) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (terms->policy == NL_FP_POLICY_N_OF_M &&
        terms->required_parts > request->part_count) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (terms->strong_required) {
        /* The vendor demands a strong component; the node request must
         * actually contain one, otherwise the license can never verify. */
        {
            size_t j;
            int have_strong = 0;
            for (j = 0; j < request->part_count; ++j) {
                if (request->parts[j].strong) {
                    have_strong = 1;
                    break;
                }
            }
            if (!have_strong) {
                return NL_E_INVALID_ARGUMENT;
            }
        }
    }
    if (terms->issued_at < 0 || terms->not_before < 0 ||
        terms->expires_at < 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    return NL_OK;
}

static nl_status nl_build_license_payload(const nl_keypair *keypair,
                                          const nl_node_request *request,
                                          const nl_issue_terms *terms,
                                          uint8_t **out, size_t *out_len) {
    uint8_t node_buf[1024];
    size_t node_len = 0;
    uint8_t buffer[NL_MAX_LICENSE_BYTES];
    nl_tlv_writer w;
    nl_node_binding binding;
    nl_status st;
    int64_t issued_at = terms->issued_at;
    int64_t not_before = terms->not_before;
    char license_id[NL_MAX_ID];
    uint32_t required;
    size_t i;

    if (issued_at == 0) {
        issued_at = nl_platform_time_unix();
        if (issued_at <= 0) {
            return NL_E_IO;
        }
    }
    if (not_before == 0) {
        not_before = issued_at;
    }
    if (terms->license_id != NULL && terms->license_id[0] != '\0') {
        st = nl_str_copy(license_id, sizeof(license_id), terms->license_id);
        if (st != NL_OK) {
            return NL_E_INVALID_ARGUMENT;
        }
    } else {
        st = nl_generate_id(license_id, sizeof(license_id));
        if (st != NL_OK) {
            return st;
        }
    }

    memset(&binding, 0, sizeof(binding));
    memcpy(binding.salt, request->salt, NL_SALT_BYTES);
    memcpy(binding.fingerprint, request->fingerprint, NL_HASH_BYTES);
    binding.policy = terms->policy;
    binding.is_virtual_machine = request->is_virtual_machine;
    binding.part_count = request->part_count;
    memcpy(binding.parts, request->parts,
           request->part_count * sizeof(request->parts[0]));
    if (terms->policy == NL_FP_POLICY_N_OF_M) {
        required = terms->required_parts;
        if (required == 0u) {
            required = request->part_count >= 2u ? 2u : 1u;
        }
    } else {
        required = (uint32_t)request->part_count;
    }
    binding.required_parts = required;
    binding.strong_required = terms->strong_required != 0;

    st = nl_node_binding_encode(&binding, node_buf, sizeof(node_buf),
                                &node_len);
    if (st != NL_OK) {
        return st;
    }

    nl_tlv_writer_init(&w, buffer, sizeof(buffer));
    nl_tlv_writer_u8(&w, NL_TAG_LICENSE_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_LICENSE_KID, keypair->kid);
    nl_tlv_writer_str(&w, NL_TAG_LICENSE_ID, license_id);
    nl_tlv_writer_str(&w, NL_TAG_LICENSE_PRODUCT, terms->product_id);
    nl_tlv_writer_i64(&w, NL_TAG_LICENSE_ISSUED_AT, issued_at);
    nl_tlv_writer_i64(&w, NL_TAG_LICENSE_NOT_BEFORE, not_before);
    nl_tlv_writer_i64(&w, NL_TAG_LICENSE_EXPIRES_AT, terms->expires_at);
    nl_tlv_writer_u32(&w, NL_TAG_LICENSE_GRACE_DAYS, terms->grace_days);
    nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_NODE, node_buf, node_len);
    for (i = 0; i < terms->feature_count; ++i) {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_FEATURE, terms->features[i]);
    }
    nl_tlv_writer_u32(&w, NL_TAG_LICENSE_MAX_VERSION, terms->max_version);
    nl_tlv_writer_u32(&w, NL_TAG_LICENSE_SERIAL, terms->serial);
    if (w.err) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    *out = (uint8_t *)malloc(w.len);
    if (*out == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(*out, buffer, w.len);
    *out_len = w.len;
    return NL_OK;
}

nl_status nl_issue(const nl_keypair *keypair,
                   const nl_node_request *request,
                   const nl_issue_terms *terms,
                   uint8_t **license_data, size_t *license_len) {
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t *msg = NULL;
    size_t domain_len = sizeof(NL_DOMAIN_LICENSE);
    uint8_t *blob = NULL;
    size_t blob_len;
    nl_status st;

    if (keypair == NULL || request == NULL || terms == NULL ||
        license_data == NULL || license_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *license_data = NULL;
    *license_len = 0;
    st = nl_node_request_validate(request);
    if (st != NL_OK) {
        return st;
    }
    st = nl_validate_terms(terms, request);
    if (st != NL_OK) {
        return st;
    }
    st = nl_keypair_validate_pair(keypair);
    if (st != NL_OK) {
        return st;
    }
    st = nl_build_license_payload(keypair, request, terms, &payload,
                                  &payload_len);
    if (st != NL_OK) {
        return st;
    }
    msg = (uint8_t *)malloc(domain_len + payload_len);
    if (msg == NULL) {
        nl_secure_zero(payload, payload_len);
        free(payload);
        return NL_E_NO_MEMORY;
    }
    memcpy(msg, NL_DOMAIN_LICENSE, domain_len);
    memcpy(msg + domain_len, payload, payload_len);
    blob_len = 12u + payload_len + NL_SIGNATURE_BYTES;
    blob = (uint8_t *)calloc(1u, blob_len);
    if (blob == NULL) {
        nl_secure_zero(msg, domain_len + payload_len);
        free(msg);
        nl_secure_zero(payload, payload_len);
        free(payload);
        return NL_E_NO_MEMORY;
    }
    memcpy(blob, nl_license_magic, sizeof(nl_license_magic));
    nl_write_u32le(blob + 8u, (uint32_t)payload_len);
    memcpy(blob + 12u, payload, payload_len);
    st = nl_crypto_sign(blob + 12u + payload_len, msg,
                        domain_len + payload_len, keypair->secret_key) == 0
             ? NL_OK
             : NL_E_CRYPTO;
    nl_crypto_zero(msg, domain_len + payload_len);
    free(msg);
    nl_secure_zero(payload, payload_len);
    free(payload);
    if (st != NL_OK) {
        nl_secure_zero(blob, blob_len);
        free(blob);
        return st;
    }
    *license_data = blob;
    *license_len = blob_len;
    return NL_OK;
}

nl_status nl_issue_to_text(const nl_keypair *keypair,
                           const nl_node_request *request,
                           const nl_issue_terms *terms,
                           char *out, size_t out_cap, size_t *out_len) {
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    nl_status st;

    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_issue(keypair, request, terms, &blob, &blob_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_license_encode_text(blob, blob_len, out, out_cap, out_len);
    nl_secure_zero(blob, blob_len);
    free(blob);
    return st;
}

nl_status nl_crl_issue(const nl_keypair *keypair,
                       const char *const *license_ids, size_t license_id_count,
                       int64_t issued_at, int64_t expires_at, char *out,
                       size_t out_cap, size_t *out_len) {
    uint8_t payload[NL_MAX_LICENSE_BYTES];
    uint8_t signature[NL_SIGNATURE_BYTES];
    uint8_t *msg = NULL;
    size_t domain_len = sizeof(NL_DOMAIN_CRL);
    char b64_payload[NL_MAX_TEXT_BYTES];
    char b64_sig[256];
    size_t b64_payload_len = 0;
    size_t b64_sig_len = 0;
    nl_tlv_writer w;
    size_t i;
    size_t text_len;
    int written;
    nl_status st;

    if (keypair == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (license_id_count != 0 && license_ids == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (issued_at == 0) {
        issued_at = nl_platform_time_unix();
        if (issued_at <= 0) {
            return NL_E_IO;
        }
    }
    if (issued_at < 0 || expires_at < 0 ||
        (expires_at != 0 && expires_at < issued_at)) {
        return NL_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < license_id_count; ++i) {
        if (license_ids[i] == NULL || license_ids[i][0] == '\0' ||
            strlen(license_ids[i]) >= NL_MAX_ID) {
            return NL_E_INVALID_ARGUMENT;
        }
    }
    st = nl_keypair_validate_pair(keypair);
    if (st != NL_OK) {
        return st;
    }

    nl_tlv_writer_init(&w, payload, sizeof(payload));
    nl_tlv_writer_u8(&w, NL_TAG_CRL_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_CRL_KID, keypair->kid);
    nl_tlv_writer_i64(&w, NL_TAG_CRL_ISSUED_AT, issued_at);
    nl_tlv_writer_i64(&w, NL_TAG_CRL_EXPIRES_AT, expires_at);
    for (i = 0; i < license_id_count; ++i) {
        nl_tlv_writer_str(&w, NL_TAG_CRL_ENTRY, license_ids[i]);
    }
    if (w.err) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    msg = (uint8_t *)malloc(domain_len + w.len);
    if (msg == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(msg, NL_DOMAIN_CRL, domain_len);
    memcpy(msg + domain_len, payload, w.len);
    if (nl_crypto_sign(signature, msg, domain_len + w.len,
                       keypair->secret_key) != 0) {
        nl_crypto_zero(msg, domain_len + w.len);
        free(msg);
        return NL_E_CRYPTO;
    }
    nl_crypto_zero(msg, domain_len + w.len);
    free(msg);

    st = nl_b64url_encode(payload, w.len, b64_payload, sizeof(b64_payload),
                          &b64_payload_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_b64url_encode(signature, NL_SIGNATURE_BYTES, b64_sig,
                          sizeof(b64_sig), &b64_sig_len);
    if (st != NL_OK) {
        return st;
    }
    text_len = strlen(NL_PREFIX_CRL) + 1u + b64_payload_len + 1u + b64_sig_len;
    if (out_cap <= text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    written = NL_SNPRINTF(out, out_cap, "%s.%s.%s", NL_PREFIX_CRL, b64_payload,
                       b64_sig);
    if (written < 0 || (size_t)written != text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (out_len != NULL) {
        *out_len = text_len;
    }
    return NL_OK;
}
