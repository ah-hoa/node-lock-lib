/*
 * NodeLock - keypair, key file and issuance tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

static nl_status write_key_text(const char *path, const uint8_t *tlv,
                                size_t tlv_len) {
    char b64[2048];
    char text[2200];
    size_t b64_len = 0;
    nl_status st =
        nl_b64url_encode(tlv, tlv_len, b64, sizeof(b64), &b64_len);
    if (st != NL_OK) {
        return st;
    }
    snprintf(text, sizeof(text), "NLKEY1.%s", b64);
    return nl_platform_write_file(path, (const uint8_t *)text, strlen(text));
}

void test_keypair_roundtrip(void) {
    nl_keypair keypair;
    nl_keypair loaded;
    nl_keypair for_save;
    nl_key public_key;
    nl_key loaded_public;
    char *path = nl_test_temp_path("keypair.txt");
    char *public_path = nl_test_temp_path("public.txt");

    memset(&keypair, 0, sizeof(keypair));
    memset(&loaded, 0, sizeof(loaded));

    CHECK_STATUS(nl_keypair_generate(&keypair, 1234), NL_OK);
    CHECK_INT(keypair.kid, 1234);

    CHECK_STATUS(nl_keypair_public(&keypair, &public_key), NL_OK);
    CHECK_INT(public_key.kid, 1234);
    CHECK(memcmp(public_key.public_key, keypair.public_key,
                 NL_PUBLIC_KEY_BYTES) == 0);

    /* Unprotected key file. */
    nl_test_remove(path);
    CHECK_STATUS(nl_keypair_save(&keypair, path, NULL), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_OK);
    CHECK_INT(loaded.kid, keypair.kid);
    CHECK(memcmp(loaded.public_key, keypair.public_key, NL_PUBLIC_KEY_BYTES) == 0);
    CHECK(memcmp(loaded.secret_key, keypair.secret_key, NL_SECRET_KEY_BYTES) == 0);

    /* The loader accepts trailing whitespace, as text editors tend to add. */
    {
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        CHECK_STATUS(nl_platform_read_file(path, &raw, &raw_len), NL_OK);
        CHECK(raw != NULL);
        if (raw != NULL) {
            uint8_t *padded = (uint8_t *)malloc(raw_len + 4u);
            CHECK(padded != NULL);
            if (padded != NULL) {
                memcpy(padded, raw, raw_len);
                memcpy(padded + raw_len, "\r\n \t", 4u);
                CHECK_STATUS(nl_platform_write_file(path, padded, raw_len + 4u),
                             NL_OK);
                CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_OK);
                free(padded);
            }
            nl_free(raw);
        }
    }

    /* Empty password is treated exactly like no password. */
    nl_test_remove(path);
    CHECK_STATUS(nl_keypair_save(&keypair, path, ""), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, ""), NL_OK);
    CHECK(memcmp(loaded.secret_key, keypair.secret_key, NL_SECRET_KEY_BYTES) == 0);

    /* Key file for a key whose public and secret halves do not match. */
    for_save = keypair;
    for_save.secret_key[0] ^= 0xFFu;
    CHECK_STATUS(nl_keypair_save(&for_save, path, NULL), NL_E_MALFORMED);

    /* Public key text round-trip through a file. */
    nl_test_remove(public_path);
    CHECK_STATUS(nl_public_key_save(&public_key, public_path), NL_OK);
    CHECK_STATUS(nl_public_key_load(&loaded_public, public_path), NL_OK);
    CHECK_INT(loaded_public.kid, 1234);
    CHECK(memcmp(loaded_public.public_key, public_key.public_key,
                 NL_PUBLIC_KEY_BYTES) == 0);

    nl_test_remove(public_path);
    nl_test_remove(path);
    nl_keypair_free(&loaded);
    nl_keypair_free(&keypair);
}

void test_keypair_encrypted(void) {
    nl_keypair keypair;
    nl_keypair loaded;
    char *path = nl_test_temp_path("keypair-enc.txt");

    memset(&keypair, 0, sizeof(keypair));
    memset(&loaded, 0, sizeof(loaded));
    CHECK_STATUS(nl_keypair_generate(&keypair, 77), NL_OK);

    nl_test_remove(path);
    CHECK_STATUS(nl_keypair_save(&keypair, path, "correct horse"), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, "correct horse"), NL_OK);
    CHECK_INT(loaded.kid, 77);
    CHECK(memcmp(loaded.secret_key, keypair.secret_key, NL_SECRET_KEY_BYTES) == 0);

    CHECK_STATUS(nl_keypair_load(&loaded, path, "wrong password"),
                 NL_E_TAMPERED);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_load(&loaded, path, ""), NL_E_INVALID_ARGUMENT);

    /* Flipping a ciphertext byte must be detected by the AEAD. */
    {
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        CHECK_STATUS(nl_platform_read_file(path, &raw, &raw_len), NL_OK);
        CHECK(raw != NULL);
        if (raw != NULL && raw_len > 2u) {
            raw[raw_len / 2u] ^= 0x01u;
            CHECK_STATUS(nl_platform_write_file(path, raw, raw_len), NL_OK);
            CHECK(nl_keypair_load(&loaded, path, "correct horse") != NL_OK);
            nl_free(raw);
        }
    }

    nl_test_remove(path);
    nl_keypair_free(&loaded);
    nl_keypair_free(&keypair);
}

void test_keypair_errors(void) {
    nl_keypair keypair;
    nl_keypair loaded;
    nl_key key;
    uint8_t tlv[2048];
    nl_tlv_writer w;
    char *path = nl_test_temp_path("keypair-err.txt");

    memset(&keypair, 0, sizeof(keypair));
    memset(&loaded, 0, sizeof(loaded));
    CHECK_STATUS(nl_keypair_generate(&keypair, 9), NL_OK);

    CHECK_STATUS(nl_keypair_generate(NULL, 1), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_save(NULL, path, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_save(&keypair, NULL, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_load(NULL, path, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_load(&loaded, NULL, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_public(NULL, &key), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_keypair_public(&keypair, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_public_key_save(NULL, path), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_public_key_save(&key, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_public_key_load(NULL, path), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_public_key_load(&key, NULL), NL_E_INVALID_ARGUMENT);
    nl_keypair_free(NULL);
    nl_keypair_free(&loaded);

    /* Missing file, wrong prefix and broken base64. */
    nl_test_remove(path);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"NLKEY2.AAAA", 11),
                 NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"NLKEY1.!!!!", 11),
                 NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* A well-formed TLV with the wrong version byte. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 2u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                        NL_PUBLIC_KEY_BYTES);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, keypair.secret_key,
                        NL_SECRET_KEY_BYTES);
    CHECK_INT(w.err, 0);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* Missing secret half. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                        NL_PUBLIC_KEY_BYTES);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* Truncated kid field. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u8(&w, NL_TAG_KEY_KID, 1u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                        NL_PUBLIC_KEY_BYTES);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, keypair.secret_key,
                        NL_SECRET_KEY_BYTES);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* Wrong public key length. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key, 31u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, keypair.secret_key,
                        NL_SECRET_KEY_BYTES);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* Wrong secret key length. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                        NL_PUBLIC_KEY_BYTES);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, keypair.secret_key, 63u);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

    /* Encrypted flag with no encryption metadata. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                        NL_PUBLIC_KEY_BYTES);
    nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
    CHECK_STATUS(write_key_text(path, tlv, w.len), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);

    /* Encrypted flag with a bad salt length. */
    {
        uint8_t raw[2048];
        /* Rebuild with a 15-byte salt. */
        nl_tlv_writer_init(&w, raw, sizeof(raw));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, raw, 15u);
        CHECK_STATUS(write_key_text(path, raw, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);
    }

    /* Encrypted flag with a bad nonce length. */
    {
        uint8_t raw[2048];
        uint8_t fake[32];
        memset(fake, 0, sizeof(fake));
        nl_tlv_writer_init(&w, raw, sizeof(raw));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, fake, 8u);
        CHECK_STATUS(write_key_text(path, raw, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);
    }

    /* Encrypted flag with a bad MAC length. */
    {
        uint8_t raw[2048];
        uint8_t fake[32];
        memset(fake, 0, sizeof(fake));
        nl_tlv_writer_init(&w, raw, sizeof(raw));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, fake,
                            NL_CRYPTO_AEAD_NONCE_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_MAC, fake, 15u);
        CHECK_STATUS(write_key_text(path, raw, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);
    }

    /* Encrypted flag with an encrypted-length byte that is not a byte. */
    {
        uint8_t raw[2048];
        nl_tlv_writer_init(&w, raw, sizeof(raw));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_ENCRYPTED, raw, 2u);
        CHECK_STATUS(write_key_text(path, raw, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);
    }

    /* Encrypted flag with a wrong ciphertext length. */
    {
        uint8_t raw[2048];
        uint8_t fake[32];
        memset(fake, 0, sizeof(fake));
        nl_tlv_writer_init(&w, raw, sizeof(raw));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, keypair.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, fake,
                            NL_CRYPTO_AEAD_NONCE_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_MAC, fake, NL_CRYPTO_AEAD_MAC_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_CIPHER, fake, 63u);
        CHECK_STATUS(write_key_text(path, raw, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);
    }

    /* A public-only file is a valid key file for nl_key_from_text consumers
     * but cannot be used as a signing keypair. */
    {
        char text[NL_MAX_TEXT_BYTES];
        size_t text_len = 0;
        nl_key pair_key;
        memset(&pair_key, 0, sizeof(pair_key));
        CHECK_STATUS(nl_keypair_public(&keypair, &pair_key), NL_OK);
        CHECK_STATUS(nl_key_to_text(&pair_key, text, sizeof(text), &text_len),
                     NL_OK);
        CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text,
                                            text_len),
                     NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);
    }

    /* Oversized input is rejected before parsing. */
    {
        size_t big = NL_MAX_TEXT_BYTES;
        uint8_t *buffer = (uint8_t *)malloc(big);
        nl_status st;
        CHECK(buffer != NULL);
        if (buffer != NULL) {
            memset(buffer, 'A', big);
            CHECK_STATUS(nl_platform_write_file(path, buffer, big), NL_OK);
            st = nl_keypair_load(&loaded, path, NULL);
            CHECK(st == NL_E_MALFORMED || st == NL_E_IO);
            free(buffer);
        }
    }

    /* Public key loader validation. */
    CHECK_STATUS(nl_key_from_text(NULL, "NLPUB1.AAAA"), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_from_text(&key, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_from_text(&key, "NLPUB1.!!!!"), NL_E_MALFORMED);
    CHECK_STATUS(nl_key_from_text(&key, "NOPE"), NL_E_MALFORMED);

    nl_test_remove(path);
    nl_keypair_free(&keypair);
}

void test_issue_terms_errors(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_node_request request;
    nl_issue_terms terms;
    nl_license *license = NULL;
    nl_license_info info;
    nl_verify_options opts;
    const char *features[2] = {"pro", "plus"};
    const char *bad_features[1] = {""};
    const char *many_features[NL_MAX_FEATURES + 1];
    char text[NL_MAX_TEXT_BYTES];
    char product[NL_MAX_PRODUCT + 1];
    char license_id[NL_MAX_ID + 1];
    char feature_long[NL_MAX_FEATURE + 1];
    const char *bad_feature_long[1];
    uint8_t *binary = NULL;
    size_t binary_len = 0;
    size_t text_len = 0;
    size_t i;

    memset(&keypair, 0, sizeof(keypair));
    memset(&terms, 0, sizeof(terms));
    CHECK_STATUS(nl_keypair_generate(&keypair, 42), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, "demo-product", features, 2u);

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.keys = &key;
    opts.key_count = 1;

    /* Argument validation. */
    CHECK_STATUS(nl_issue(NULL, &request, &terms, &binary, &binary_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue(&keypair, NULL, &terms, &binary, &binary_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue(&keypair, &request, NULL, &binary, &binary_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue(&keypair, &request, &terms, NULL, &binary_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue(&keypair, &request, &terms, &binary, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue_to_text(NULL, &request, &terms, text, sizeof(text),
                                  &text_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue_to_text(&keypair, NULL, &terms, text, sizeof(text),
                                  &text_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, NULL, text, sizeof(text),
                                  &text_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, NULL,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);

    /* Product id rules. */
    terms.product_id = NULL;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.product_id = "";
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    memset(product, 'p', sizeof(product) - 1u);
    product[sizeof(product) - 1u] = '\0';
    terms.product_id = product;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.product_id = "demo-product";

    /* Feature rules. */
    for (i = 0; i < NL_MAX_FEATURES + 1; ++i) {
        many_features[i] = "f";
    }
    terms.features = many_features;
    terms.feature_count = NL_MAX_FEATURES + 1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.feature_count = 2;
    terms.features = NULL;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.features = bad_features;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    memset(feature_long, 'f', sizeof(feature_long) - 1u);
    feature_long[sizeof(feature_long) - 1u] = '\0';
    bad_feature_long[0] = feature_long;
    terms.features = bad_feature_long;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.features = features;
    terms.feature_count = 2;

    /* Policy rules. */
    terms.policy = (nl_fp_policy)99;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.policy = NL_FP_POLICY_N_OF_M;
    terms.required_parts = (uint32_t)request.part_count + 1u;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.required_parts = 2;

    /* Time rules. */
    terms.issued_at = -1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.issued_at = 1700000000;
    terms.not_before = -1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.not_before = 1700000000;
    terms.expires_at = -1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.expires_at = 0;

    /* License id length. */
    memset(license_id, 'i', sizeof(license_id) - 1u);
    license_id[sizeof(license_id) - 1u] = '\0';
    terms.license_id = license_id;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    terms.license_id = NULL;

    /* Broken keypair. */
    {
        nl_keypair broken = keypair;
        broken.secret_key[0] ^= 0xFFu;
        CHECK_STATUS(nl_issue(&broken, &request, &terms, &binary, &binary_len),
                     NL_E_MALFORMED);
        nl_keypair_free(&broken);
    }

    /* Invalid request (tampered fingerprint). */
    {
        nl_node_request bad_request = request;
        bad_request.fingerprint[0] ^= 0xFFu;
        CHECK_STATUS(nl_issue_to_text(&keypair, &bad_request, &terms, text,
                                      sizeof(text), &text_len),
                     NL_E_MALFORMED);
    }

    /* Output buffer too small. */
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text, 8,
                                  &text_len),
                 NL_E_BUFFER_TOO_SMALL);

    /* A successful issue with a generated license id and the default
     * required-parts value. */
    terms.license_id = NULL;
    terms.required_parts = 0;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);
    CHECK(info.license_id[0] != '\0');
    CHECK_INT(info.required_parts, 2);
    nl_license_free(license);
    license = NULL;

    /* Expiry before not-before is caught by the parser even though the
     * issuer does not reject it. */
    terms.not_before = 1700000000;
    terms.expires_at = 1600000000;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license),
                 NL_E_MALFORMED);
    CHECK(license == NULL);
    terms.expires_at = 0;

    /* Binary output and a final successful text parse. */
    CHECK_STATUS(nl_issue(&keypair, &request, &terms, &binary, &binary_len),
                 NL_OK);
    CHECK(binary != NULL);
    CHECK(binary_len > 12u);
    CHECK_STATUS(nl_license_parse(binary, binary_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);
    CHECK(strcmp(info.product_id, "demo-product") == 0);
    nl_license_free(license);
    nl_free(binary);

    nl_keypair_free(&keypair);
}
