/*
 * NodeLock - key encoding tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

void test_key_text(void) {
    nl_keypair keypair;
    nl_key key;
    nl_key back;
    char text[NL_MAX_TEXT_BYTES];
    size_t len = 0;
    char hex[NL_PUBLIC_KEY_BYTES * 2 + 1];
    uint8_t degenerate[NL_PUBLIC_KEY_BYTES];
    uint8_t tlv[256];
    nl_tlv_writer w;

    CHECK_STATUS(nl_keypair_generate(&keypair, 4242), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_INT(key.kid, 4242);
    CHECK_STATUS(nl_key_to_text(&key, text, sizeof(text), &len), NL_OK);
    CHECK(strncmp(text, "NLPUB1.", 7) == 0);
    CHECK_INT(len, strlen(text));
    CHECK_STATUS(nl_key_from_text(&back, text), NL_OK);
    CHECK_INT(back.kid, 4242);
    CHECK(memcmp(back.public_key, key.public_key, NL_PUBLIC_KEY_BYTES) == 0);

    CHECK_STATUS(nl_hex_encode(key.public_key, NL_PUBLIC_KEY_BYTES, hex,
                               sizeof(hex), NULL),
                 NL_OK);
    {
        nl_key raw;
        CHECK_STATUS(nl_key_from_text(&raw, hex), NL_OK);
        CHECK_INT(raw.kid, 0);
        CHECK(memcmp(raw.public_key, key.public_key, NL_PUBLIC_KEY_BYTES) == 0);
    }
    CHECK_STATUS(nl_key_from_text(&back, "NLPUB1.bad"), NL_E_MALFORMED);
    CHECK_STATUS(nl_key_from_text(&back, "nope"), NL_E_MALFORMED);
    CHECK_STATUS(nl_key_from_text(NULL, text), NL_E_INVALID_ARGUMENT);

    /* A real key is accepted by the degenerate-key filter. */
    CHECK_INT(nl_crypto_public_key_ok(key.public_key), 0);
    CHECK_INT(nl_crypto_public_key_ok(NULL), -1);

    /* The identity point makes every signature verify, so it (and the other
     * small-order points) must never reach the verifier. */
    memset(degenerate, 0, sizeof(degenerate));
    degenerate[0] = 0x01u;
    CHECK_INT(nl_crypto_public_key_ok(degenerate), -1);
    CHECK_STATUS(nl_hex_encode(degenerate, NL_PUBLIC_KEY_BYTES, hex,
                               sizeof(hex), NULL),
                 NL_OK);
    CHECK_STATUS(nl_key_from_text(&back, hex), NL_E_MALFORMED);

    /* The all-zero encoding is an order-4 point, not a usable key. */
    memset(degenerate, 0, sizeof(degenerate));
    CHECK_INT(nl_crypto_public_key_ok(degenerate), -1);

    /* y = p-1 is the order-2 point. */
    memset(degenerate, 0xff, sizeof(degenerate));
    degenerate[0] = 0xecu;
    degenerate[NL_PUBLIC_KEY_BYTES - 1] = 0x7fu;
    CHECK_INT(nl_crypto_public_key_ok(degenerate), -1);

    /* y = p and y > p are non-canonical aliases: reject before reducing. */
    degenerate[0] = 0xedu;
    CHECK_INT(nl_crypto_public_key_ok(degenerate), -1);
    degenerate[0] = 0xeeu;
    CHECK_INT(nl_crypto_public_key_ok(degenerate), -1);

    /* The tagged-text path applies the same filter. */
    memset(degenerate, 0, sizeof(degenerate));
    degenerate[0] = 0x01u;
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 4242u);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, degenerate,
                        NL_PUBLIC_KEY_BYTES);
    CHECK(!w.err);
    CHECK(nl_b64url_encode(tlv, w.len, text, sizeof(text), &len) == NL_OK);
    memmove(text + 7, text, len + 1u);
    memcpy(text, "NLPUB1.", 7u);
    CHECK_STATUS(nl_key_from_text(&back, text), NL_E_MALFORMED);
    CHECK_INT(back.public_key[0], 0);

    CHECK_STATUS(nl_key_to_text(NULL, text, sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_to_text(&key, text, 8, &len), NL_E_BUFFER_TOO_SMALL);
    nl_keypair_free(&keypair);
}

void test_public_key_file(void) {
    nl_keypair keypair;
    nl_key key;
    nl_key loaded;
    char *path = nl_test_temp_path("public.txt");
    char text[NL_MAX_TEXT_BYTES];
    size_t len = 0;
    uint8_t good_hash[NL_HASH_BYTES];
    uint8_t same_hash[NL_HASH_BYTES];
    uint8_t wrong_hash[NL_HASH_BYTES];

    nl_test_remove(path);
    CHECK_STATUS(nl_keypair_generate(&keypair, 1), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_key_to_text(&key, text, sizeof(text), &len), NL_OK);
    CHECK_STATUS(nl_public_key_save(&key, path), NL_OK);
    CHECK_STATUS(nl_public_key_load(&loaded, path), NL_OK);
    CHECK_INT(loaded.kid, 1);
    CHECK(memcmp(loaded.public_key, key.public_key, NL_PUBLIC_KEY_BYTES) == 0);
    nl_test_remove(path);
    CHECK_STATUS(nl_public_key_load(&loaded, path), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_public_key_save(NULL, path), NL_E_INVALID_ARGUMENT);

    /* Pinned loading: matching fingerprints pass, mismatches fail and wipe. */
    CHECK_STATUS(nl_public_key_save(&key, path), NL_OK);
    CHECK_STATUS(nl_key_fingerprint(key.public_key, good_hash), NL_OK);
    CHECK_STATUS(nl_key_fingerprint(keypair.public_key, same_hash), NL_OK);
    CHECK(memcmp(good_hash, same_hash, NL_HASH_BYTES) == 0);
    CHECK_STATUS(nl_public_key_load_pinned(&loaded, path, good_hash), NL_OK);
    CHECK(memcmp(loaded.public_key, key.public_key, NL_PUBLIC_KEY_BYTES) == 0);
    memset(wrong_hash, 0, sizeof(wrong_hash));
    CHECK_STATUS(nl_public_key_load_pinned(&loaded, path, wrong_hash),
                 NL_E_KEY_MISMATCH);
    CHECK_INT(loaded.kid, 0);
    CHECK(loaded.public_key[0] == 0 && loaded.public_key[31] == 0);
    CHECK_STATUS(nl_public_key_load_pinned(&loaded, path, NULL), NL_OK);
    CHECK(memcmp(loaded.public_key, key.public_key, NL_PUBLIC_KEY_BYTES) == 0);
    CHECK_STATUS(nl_public_key_load_pinned(NULL, path, good_hash),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_public_key_load_pinned(&loaded, NULL, good_hash),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_fingerprint(NULL, good_hash), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_fingerprint(key.public_key, NULL),
                 NL_E_INVALID_ARGUMENT);
    nl_test_remove(path);
    nl_keypair_free(&keypair);
}

void test_key_pin(void) {
    nl_keypair keypair_a;
    nl_keypair keypair_b;
    nl_key a;
    nl_key b;
    uint8_t hash_a[NL_HASH_BYTES];
    uint8_t hash_b[NL_HASH_BYTES];
    uint8_t buf[NL_HASH_BYTES];
    nl_verify_options opts;

    CHECK_STATUS(nl_keypair_generate(&keypair_a, 101), NL_OK);
    CHECK_STATUS(nl_keypair_generate(&keypair_b, 202), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair_a, &a), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair_b, &b), NL_OK);

    /* The fingerprint is deterministic, key-dependent, and fits the
     * nl_verify_options pinning path. */
    CHECK_STATUS(nl_key_fingerprint(a.public_key, hash_a), NL_OK);
    CHECK_STATUS(nl_key_fingerprint(a.public_key, buf), NL_OK);
    CHECK(memcmp(hash_a, buf, NL_HASH_BYTES) == 0);
    CHECK_STATUS(nl_key_fingerprint(b.public_key, hash_b), NL_OK);
    CHECK(memcmp(hash_a, hash_b, NL_HASH_BYTES) != 0);

    /* opts pinning accepts the matching key and rejects the other one. */
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.expected_key_hash = hash_a;
    CHECK_STATUS(nl_key_check_pinned(&opts, &a), NL_OK);
    CHECK_STATUS(nl_key_check_pinned(&opts, &b), NL_E_KEY_MISMATCH);
    CHECK_STATUS(nl_key_check_pinned(&opts, NULL), NL_E_INVALID_ARGUMENT);
    opts.expected_key_hash = NULL;
    CHECK_STATUS(nl_key_check_pinned(&opts, NULL), NL_OK);
    CHECK_STATUS(nl_key_check_pinned(NULL, &a), NL_OK);

    /* NL_VERIFY_FLAG_REQUIRE_KEY_PIN makes an unpinned setup fail closed. */
    opts.flags = NL_VERIFY_FLAG_REQUIRE_KEY_PIN;
    CHECK_STATUS(nl_key_check_pinned(&opts, &a), NL_E_KEY_MISMATCH);
    CHECK_STATUS(nl_key_check_pinned(&opts, NULL), NL_E_KEY_MISMATCH);
    opts.expected_key_hash = hash_a;
    CHECK_STATUS(nl_key_check_pinned(&opts, &a), NL_OK);
    CHECK_STATUS(nl_key_check_pinned(&opts, &b), NL_E_KEY_MISMATCH);

    /* The flag is recognised by the option validator, but combining it with
     * the signature-skipping debug flag is contradictory. */
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = NL_VERIFY_FLAG_REQUIRE_KEY_PIN;
    CHECK_STATUS(nl_opts_check(&opts), NL_OK);
    opts.flags |= NL_VERIFY_FLAG_NO_SIGNATURE;
    CHECK_STATUS(nl_opts_check(&opts), NL_E_INVALID_ARGUMENT);

    nl_keypair_free(&keypair_a);
    nl_keypair_free(&keypair_b);
}
