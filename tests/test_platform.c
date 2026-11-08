/*
 * NodeLock - platform layer tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

void test_platform_machine(void) {
    nl_machine machine;
    nl_machine strong_only;
    nl_machine sparse;
    nl_machine empty;
    uint8_t salt_a[NL_SALT_BYTES];
    uint8_t salt_b[NL_SALT_BYTES];
    uint8_t fp_a[NL_HASH_BYTES];
    uint8_t fp_b[NL_HASH_BYTES];
    uint8_t fp_again[NL_HASH_BYTES];
    uint8_t part_hash[NL_HASH_BYTES];
    const char *names[2];
    const uint8_t *hashes[2];
    uint8_t stored[2][NL_HASH_BYTES];
    uint8_t combined_a[NL_HASH_BYTES];
    uint8_t combined_b[NL_HASH_BYTES];
    size_t i;

    memset(&machine, 0, sizeof(machine));
    for (i = 0; i < sizeof(salt_a); ++i) {
        salt_a[i] = (uint8_t)i;
        salt_b[i] = (uint8_t)(0xA0u + i);
    }

    CHECK_STATUS(nl_machine_collect(NULL, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(machine.part_count > 0u);
    for (i = 0; i < machine.part_count; ++i) {
        CHECK_INT(machine.parts[i].present, 1);
        CHECK(machine.parts[i].name[0] != '\0');
        CHECK(machine.parts[i].value[0] != '\0');
    }
    CHECK_INT(machine.tpm_available, 0);

    /* SKIP_WEAK drops every weak component and keeps only strong ones. */
    CHECK_STATUS(nl_machine_collect(&strong_only,
                                    NL_MACHINE_FLAG_SKIP_TPM |
                                        NL_MACHINE_FLAG_SKIP_WEAK),
                 NL_OK);
    CHECK(strong_only.part_count <= machine.part_count);
    for (i = 0; i < strong_only.part_count; ++i) {
        CHECK_INT(strong_only.parts[i].strong, 1);
    }

    CHECK_STATUS(nl_machine_fingerprint(&machine, salt_a, fp_a), NL_OK);
    CHECK_STATUS(nl_machine_fingerprint(&machine, salt_a, fp_again), NL_OK);
    CHECK(memcmp(fp_a, fp_again, NL_HASH_BYTES) == 0);
    CHECK_STATUS(nl_machine_fingerprint(&machine, salt_b, fp_b), NL_OK);
    CHECK(memcmp(fp_a, fp_b, NL_HASH_BYTES) != 0);

    CHECK_STATUS(nl_machine_part_hash(&machine, 0, salt_a, part_hash), NL_OK);
    CHECK_STATUS(nl_machine_part_hash(&machine, machine.part_count, salt_a,
                                      part_hash),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(NULL, 0, salt_a, part_hash),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(&machine, 0, NULL, part_hash),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(&machine, 0, salt_a, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_fingerprint(NULL, salt_a, fp_a),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_fingerprint(&machine, NULL, fp_a),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_fingerprint(&machine, salt_a, NULL),
                 NL_E_INVALID_ARGUMENT);

    /* A machine with a part that is not present contributes nothing. */
    memset(&sparse, 0, sizeof(sparse));
    sparse.part_count = 1;
    sparse.parts[0].present = 0;
    snprintf(sparse.parts[0].name, sizeof(sparse.parts[0].name), "machine_id");
    snprintf(sparse.parts[0].value, sizeof(sparse.parts[0].value), "abc");
    CHECK_STATUS(nl_machine_fingerprint(&sparse, salt_a, fp_a),
                 NL_E_NODE_MISMATCH);
    CHECK_STATUS(nl_machine_part_hash(&sparse, 0, salt_a, part_hash),
                 NL_E_NOT_FOUND);

    memset(&empty, 0, sizeof(empty));
    CHECK_STATUS(nl_machine_fingerprint(&empty, salt_a, fp_a),
                 NL_E_NODE_MISMATCH);

    /* The composite fingerprint is order independent. */
    CHECK_STATUS(nl_machine_part_hash(&machine, 0, salt_a, stored[0]), NL_OK);
    if (machine.part_count > 1u) {
        CHECK_STATUS(nl_machine_part_hash(&machine, 1, salt_a, stored[1]),
                     NL_OK);
        names[0] = "zeta";
        names[1] = "alpha";
        hashes[0] = stored[0];
        hashes[1] = stored[1];
        CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, names, hashes, 2,
                                                combined_a),
                     NL_OK);
        names[0] = "alpha";
        names[1] = "zeta";
        hashes[0] = stored[1];
        hashes[1] = stored[0];
        CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, names, hashes, 2,
                                                combined_b),
                     NL_OK);
        CHECK(memcmp(combined_a, combined_b, NL_HASH_BYTES) == 0);
    }

    CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, names, hashes, 0,
                                            combined_a),
                 NL_E_NODE_MISMATCH);
    CHECK_STATUS(nl_fingerprint_from_hashes(NULL, names, hashes, 1,
                                            combined_a),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, NULL, hashes, 1,
                                            combined_a),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, names, NULL, 1,
                                            combined_a),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(salt_a, names, hashes,
                                            NL_MAX_MACHINE_PARTS + 1u,
                                            combined_a),
                 NL_E_INVALID_ARGUMENT);

    nl_machine_release(&machine);
    nl_machine_release(&sparse);
    nl_machine_release(&empty);
    nl_machine_release(NULL);
}

void test_platform_files(void) {
    char *path = nl_test_temp_path("platform-file.bin");
    char app_dir[1024];
    uint8_t payload[7] = {0x00, 0xFF, 0x0A, 0x20, 0x41, 0x00, 0x7F};
    uint8_t *data = NULL;
    size_t len = 0;

    CHECK_STATUS(nl_platform_init(), NL_OK);
    CHECK(nl_platform_time_unix() > 0);

    CHECK_STATUS(nl_platform_read_file(NULL, &data, &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_read_file(path, NULL, &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_read_file(path, &data, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_write_file(NULL, payload, sizeof(payload)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_write_file(path, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_delete_file(NULL), NL_E_INVALID_ARGUMENT);

    nl_test_remove(path);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);

    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)), NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(payload));
    CHECK(data != NULL && memcmp(data, payload, sizeof(payload)) == 0);
    nl_free(data);
    data = NULL;

    /* Overwrite with zero bytes. */
    CHECK_STATUS(nl_platform_write_file(path, NULL, 0), NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, 0);
    nl_free(data);
    data = NULL;

    CHECK_STATUS(nl_platform_delete_file(path), NL_OK);
    CHECK_STATUS(nl_platform_delete_file(path), NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);

    /* Reading a directory is not a valid file read. */
    CHECK_STATUS(nl_platform_app_dir("nl-platform-files-test", app_dir,
                                     sizeof(app_dir)),
                 NL_OK);
    CHECK(nl_platform_read_file(app_dir, &data, &len) != NL_OK);
    if (data != NULL) {
        nl_free(data);
        data = NULL;
    }

    /* App directory validation. */
    CHECK_STATUS(nl_platform_app_dir(NULL, app_dir, sizeof(app_dir)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_app_dir("app", NULL, sizeof(app_dir)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_app_dir("nl-platform-files-test", app_dir, 2),
                 NL_E_BUFFER_TOO_SMALL);

    nl_test_remove(path);
}

void test_platform_protect(void) {
    uint8_t plain[5] = {1, 2, 3, 4, 5};
    uint8_t *protected_data = NULL;
    size_t protected_len = 0;
    uint8_t *back = NULL;
    size_t back_len = 0;
    uint8_t random_a[16];
    uint8_t random_b[16];

    CHECK_STATUS(nl_platform_random(NULL, 0), NL_OK);
    CHECK_STATUS(nl_platform_random(random_a, 0), NL_OK);
    CHECK_STATUS(nl_platform_random(NULL, 1), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_random(random_a, sizeof(random_a)), NL_OK);
    CHECK_STATUS(nl_platform_random(random_b, sizeof(random_b)), NL_OK);
    CHECK(memcmp(random_a, random_b, sizeof(random_a)) != 0);

    CHECK_STATUS(nl_platform_protect(NULL, plain, sizeof(plain),
                                     &protected_data, &protected_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_protect("app", NULL, sizeof(plain),
                                     &protected_data, &protected_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_protect("app", plain, sizeof(plain), NULL,
                                     &protected_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_protect("app", plain, sizeof(plain),
                                     &protected_data, NULL),
                 NL_E_INVALID_ARGUMENT);

    CHECK_STATUS(nl_platform_protect("app", plain, sizeof(plain),
                                     &protected_data, &protected_len),
                 NL_OK);
    CHECK(protected_data != NULL);
    CHECK(protected_len > 1u);

    CHECK_STATUS(nl_platform_unprotect("app", protected_data, protected_len,
                                       &back, &back_len),
                 NL_OK);
    CHECK_INT(back_len, sizeof(plain));
    CHECK(back != NULL && memcmp(back, plain, sizeof(plain)) == 0);
    nl_free(back);
    back = NULL;

    CHECK_STATUS(nl_platform_unprotect(NULL, protected_data, protected_len,
                                       &back, &back_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_unprotect("app", NULL, protected_len, &back,
                                       &back_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_unprotect("app", protected_data, protected_len,
                                       NULL, &back_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_unprotect("app", protected_data, 0, &back,
                                       &back_len),
                 NL_E_INVALID_ARGUMENT);

    /* An unknown protection method is rejected on every platform. */
    protected_data[0] = 0x7Fu;
    CHECK_STATUS(nl_platform_unprotect("app", protected_data, protected_len,
                                       &back, &back_len),
                 NL_E_MALFORMED);

#if defined(_WIN32)
    /* DPAPI detects tampering with the ciphertext. */
    {
        uint8_t *again = NULL;
        size_t again_len = 0;
        CHECK_STATUS(nl_platform_protect("app", plain, sizeof(plain), &again,
                                         &again_len),
                     NL_OK);
        again[again_len / 2u] ^= 0x01u;
        CHECK(nl_platform_unprotect("app", again, again_len, &back,
                                    &back_len) != NL_OK);
        nl_free(again);
    }
#endif

    nl_free(protected_data);

#if !defined(_WIN32)
    /* On Linux without a TPM the fallback is a plain copies with no
     * integrity protection; the method byte is still checked. */
    CHECK_STATUS(nl_platform_protect("app", plain, 0u, &protected_data,
                                     &protected_len),
                 NL_OK);
    CHECK_INT(protected_len, 1u);
    CHECK_STATUS(nl_platform_unprotect("app", protected_data, protected_len,
                                       &back, &back_len),
                 NL_OK);
    CHECK_INT(back_len, 0u);
    nl_free(back);
    back = NULL;
    nl_free(protected_data);
#endif
}
