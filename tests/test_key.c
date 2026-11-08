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
    nl_keypair_free(&keypair);
}
