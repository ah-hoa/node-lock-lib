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

    nl_keypair_free(&keypair_a);
    nl_keypair_free(&keypair_b);
}
