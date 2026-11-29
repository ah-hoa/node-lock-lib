/*
 * NodeLock - platform layer tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#if defined(NODELOCK_FAULT_INJECTION)
#include <errno.h>
#include "platform/fault_inject.h"
#endif

#if defined(_WIN32)
#include <windows.h>
#endif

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
    CHECK_STATUS(nl_platform_unprotect("app", protected_data, protected_len,
                                       &back, NULL),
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

#if !defined(_WIN32) && !defined(NODELOCK_TPM)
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

void test_platform_tpm_required(void) {
#if defined(NODELOCK_TPM) && defined(NODELOCK_FAULT_INJECTION)
    nl_machine machine;
    uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t plain_record[1] = {0};
    uint8_t *prot = NULL;
    uint8_t *back = NULL;
    size_t prot_len = 0;
    size_t back_len = 0;

    /* With NODELOCK_TPM the library must fail closed, not fall back. */
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_platform_init(), NL_E_TPM);
    CHECK_STATUS(nl_init(), NL_E_TPM);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_E_TPM);
    /* An explicit opt-out from the TPM fingerprint part is still allowed. */
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM),
                 NL_OK);
    CHECK_STATUS(nl_platform_protect("app", payload, sizeof(payload), &prot,
                                     &prot_len),
                 NL_E_TPM);
    CHECK(prot == NULL);
    CHECK_STATUS(nl_platform_unprotect("app", plain_record,
                                       sizeof(plain_record), &back,
                                       &back_len),
                 NL_E_TPM);
    CHECK(back == NULL);

    /* The same operations succeed once a TPM is available. */
    nl_fi_set_tpm_available(1);
    CHECK_STATUS(nl_platform_init(), NL_OK);
    CHECK_STATUS(nl_init(), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.tpm_available, 1);
    CHECK_STATUS(nl_platform_protect("app", payload, sizeof(payload), &prot,
                                     &prot_len),
                 NL_OK);
    CHECK(prot != NULL && prot_len > 1u && prot[0] == 1u);
    CHECK_STATUS(nl_platform_unprotect("app", prot, prot_len, &back,
                                       &back_len),
                 NL_OK);
    CHECK_INT(back_len, sizeof(payload));
    CHECK(back != NULL && memcmp(back, payload, sizeof(payload)) == 0);
    nl_free(prot);
    nl_free(back);
    nl_fi_set_tpm_available(-1);
#endif
}

void test_platform_anchor(void) {
    int64_t value = 0;
    int found = -1;
    const char *app = "nl-p-anchor-t";

    /* Argument guards are identical on every platform. */
    CHECK_STATUS(nl_platform_anchor_write(NULL, "rec", 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_anchor_write(app, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_anchor_read(NULL, "rec", &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_anchor_read(app, NULL, &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", NULL, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, NULL),
                 NL_E_INVALID_ARGUMENT);

    nl_test_anchor_clear(app);

    /* A record that does not exist reads back as missing, not as an error. */
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found), NL_OK);
    CHECK_INT(found, 0);
    CHECK_INT(value, 0);

    /* Round trip: write, read, update up. */
    CHECK_STATUS(nl_platform_anchor_write(app, "rec-a", 1234567), NL_OK);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1234567);
    CHECK_STATUS(nl_platform_anchor_write(app, "rec-a", 1234568), NL_OK);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1234568);

    /* Different records coexist. */
    CHECK_STATUS(nl_platform_anchor_write(app, "rec-b", 99), NL_OK);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1234568);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-b", &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 99);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-c", &value, &found), NL_OK);
    CHECK_INT(found, 0);

    /* A negative value is malformed, not a usable high-water mark. */
    CHECK_STATUS(nl_platform_anchor_write(app, "rec-neg", -1), NL_OK);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-neg", &value, &found),
                 NL_E_MALFORMED);
    CHECK_INT(found, 0);

    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found), NL_OK);
    CHECK_INT(found, 0);

#if !defined(_WIN32)
    /* A corrupt value for the requested record is an error, not a clean
     * first-run state that could bypass the high-water mark. */
    {
        char path[1100];
        const char *base = getenv("XDG_CONFIG_HOME");
        CHECK(base != NULL && base[0] != '\0');
        snprintf(path, sizeof(path), "%s/nodelock/%s/anchor", base, app);
        CHECK_STATUS(nl_platform_anchor_write(app, "rec-a", 5), NL_OK);
        CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"rec-a not-a-number\n",
                                            strlen("rec-a not-a-number\n")),
                     NL_OK);
        CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found),
                     NL_E_MALFORMED);
        CHECK_INT(found, 0);
        nl_test_anchor_clear(app);
    }

    /* Anchor file parsing legs: lines without spaces, lines for other
     * records, invalid values, and a final line with no newline. */
    {
        char path[1100];
        const char *base = getenv("XDG_CONFIG_HOME");
        const char *text =
            "no-space-anywhere-here\n"
            "alpha not-an-int\n"
            "beta 7\n"
            "gamma 8";
        CHECK(base != NULL && base[0] != '\0');
        snprintf(path, sizeof(path), "%s/nodelock/%s/anchor", base, app);
        CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text,
                                            strlen(text)),
                     NL_OK);
        /* The no-space line never matches. */
        CHECK_STATUS(nl_platform_anchor_read(app, "no-space-anywhere-here",
                                             &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);
        /* A line for the record but with an unparsable value. */
        CHECK_STATUS(nl_platform_anchor_read(app, "alpha", &value, &found),
                     NL_E_MALFORMED);
        CHECK_INT(found, 0);
        /* A valid line inside the file (followed by another line). */
        CHECK_STATUS(nl_platform_anchor_read(app, "beta", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 7);
        /* A valid final line without a trailing newline. */
        CHECK_STATUS(nl_platform_anchor_read(app, "gamma", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 8);
        /* A completely absent record. */
        CHECK_STATUS(nl_platform_anchor_read(app, "zeta", &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);
        nl_test_anchor_clear(app);
    }

    /* The write path replaces matching lines and preserves the others. */
    {
        char path[1100];
        const char *base = getenv("XDG_CONFIG_HOME");
        const char *text = "keep 1\nother 2\n";
        CHECK(base != NULL && base[0] != '\0');
        snprintf(path, sizeof(path), "%s/nodelock/%s/anchor", base, app);
        CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text,
                                            strlen(text)),
                     NL_OK);
        CHECK_STATUS(nl_platform_anchor_write(app, "other", 3), NL_OK);
        CHECK_STATUS(nl_platform_anchor_read(app, "keep", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 1);
        CHECK_STATUS(nl_platform_anchor_read(app, "other", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 3);
        /* Appending a brand-new record keeps both old entries. */
        CHECK_STATUS(nl_platform_anchor_write(app, "third", 4), NL_OK);
        CHECK_STATUS(nl_platform_anchor_read(app, "keep", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 1);
        CHECK_STATUS(nl_platform_anchor_read(app, "third", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 4);
        nl_test_anchor_clear(app);
    }

#if !defined(_WIN32)
    /* Base-directory selection legs driven by the environment.  Both the
     * anchor path helper and the app-dir helper consult XDG_*_HOME and
     * HOME; the original values are saved and restored so later tests keep
     * using the base configured by the test runner. */
    {
        char xdg_save[1100];
        char home_save[1100];
        char data_save[1100];
        const char *saved;
        int have_xdg = 0;
        int have_home = 0;
        int have_data = 0;
        const char *env_app = "nl-p-anchor-env";
        char fresh_base[128];
        char big_base[1100];
        char long_app[64];

        saved = getenv("XDG_CONFIG_HOME");
        if (saved != NULL) {
            have_xdg = 1;
            snprintf(xdg_save, sizeof(xdg_save), "%s", saved);
        }
        saved = getenv("HOME");
        if (saved != NULL) {
            have_home = 1;
            snprintf(home_save, sizeof(home_save), "%s", saved);
        }
        saved = getenv("XDG_DATA_HOME");
        if (saved != NULL) {
            have_data = 1;
            snprintf(data_save, sizeof(data_save), "%s", saved);
        }

        /* XDG_CONFIG_HOME unset: the base falls back to $HOME/.config. */
        unsetenv("XDG_CONFIG_HOME");
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);

        /* XDG_CONFIG_HOME empty: same fallback. */
        setenv("XDG_CONFIG_HOME", "", 1);
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);

        /* HOME empty or unset: there is no base, so the read fails closed
         * instead of pretending the anchor is missing. */
        setenv("HOME", "", 1);
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_E_BUFFER_TOO_SMALL);
        CHECK_INT(found, 0);
        unsetenv("HOME");
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_E_BUFFER_TOO_SMALL);
        CHECK_INT(found, 0);

        /* A base longer than the root buffer makes the path helper fail. */
        memset(big_base, 'x', sizeof(big_base) - 1u);
        big_base[sizeof(big_base) - 1u] = '\0';
        setenv("HOME", "/tmp", 1);
        setenv("XDG_CONFIG_HOME", big_base, 1);
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_E_BUFFER_TOO_SMALL);
        CHECK_INT(found, 0);
        CHECK_STATUS(nl_platform_anchor_write(env_app, "rec", 1),
                     NL_E_BUFFER_TOO_SMALL);

        /* 1023 chars of base plus a 40-char app name produce an app
         * directory longer than mkdir_p's path buffer while the anchor
         * path itself still fits. */
        memset(big_base, 'y', 1023u);
        big_base[1023] = '\0';
        setenv("XDG_CONFIG_HOME", big_base, 1);
        memset(long_app, 'a', 40u);
        long_app[40] = '\0';
        CHECK_STATUS(nl_platform_anchor_write(long_app, "rec", 1), NL_E_IO);

        /* A base directory that does not exist yet is created on demand. */
        snprintf(fresh_base, sizeof(fresh_base),
                 "/tmp/nodelock-anchor-fresh-%ld", (long)getpid());
        setenv("XDG_CONFIG_HOME", fresh_base, 1);
        CHECK_STATUS(nl_platform_anchor_write(env_app, "rec", 1), NL_OK);
        CHECK_STATUS(nl_platform_anchor_read(env_app, "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 1);

#ifdef NODELOCK_FAULT_INJECTION
        /* An intermediate mkdir failing other than with EEXIST surfaces as
         * an I/O error. */
        nl_fi_reset();
        nl_fi_path_filter(fresh_base);
        nl_fi_fail(NL_FI_MKDIR, EIO, -1);
        CHECK_STATUS(nl_platform_anchor_write(env_app, "rec2", 2), NL_E_IO);
        nl_fi_reset();

        /* The final full-path mkdir failing surfaces the same way. */
        nl_fi_reset();
        nl_fi_path_filter(env_app);
        nl_fi_fail(NL_FI_MKDIR, EACCES, 1);
        CHECK_STATUS(nl_platform_anchor_write(env_app, "rec3", 3), NL_E_IO);
        nl_fi_reset();
#endif

        nl_test_anchor_clear(env_app);

        /* nl_platform_app_dir honors XDG_DATA_HOME and HOME the same way. */
        unsetenv("XDG_DATA_HOME");
        setenv("HOME", "/tmp", 1);
        {
            char out[512];
            CHECK_STATUS(nl_platform_app_dir(env_app, out, sizeof(out)),
                         NL_OK);
            CHECK(strcmp(out, "/tmp/.local/share/nodelock/nl-p-anchor-env") ==
                  0);

            setenv("XDG_DATA_HOME", "", 1);
            CHECK_STATUS(nl_platform_app_dir(env_app, out, sizeof(out)),
                         NL_OK);
            CHECK(strcmp(out, "/tmp/.local/share/nodelock/nl-p-anchor-env") ==
                  0);

            unsetenv("XDG_DATA_HOME");
            unsetenv("HOME");
            CHECK_STATUS(nl_platform_app_dir(env_app, out, sizeof(out)),
                         NL_E_NOT_FOUND);
            setenv("HOME", "", 1);
            CHECK_STATUS(nl_platform_app_dir(env_app, out, sizeof(out)),
                         NL_E_NOT_FOUND);

            /* A base longer than the root buffer is rejected. */
            memset(big_base, 'z', 1030u);
            big_base[1030] = '\0';
            setenv("XDG_DATA_HOME", big_base, 1);
            CHECK_STATUS(nl_platform_app_dir(env_app, out, sizeof(out)),
                         NL_E_BUFFER_TOO_SMALL);
        }

        /* Restore the environment for the rest of the test binary. */
        if (have_xdg) {
            setenv("XDG_CONFIG_HOME", xdg_save, 1);
        } else {
            unsetenv("XDG_CONFIG_HOME");
        }
        if (have_home) {
            setenv("HOME", home_save, 1);
        } else {
            unsetenv("HOME");
        }
        if (have_data) {
            setenv("XDG_DATA_HOME", data_save, 1);
        } else {
            unsetenv("XDG_DATA_HOME");
        }
    }
#endif
#endif

#if defined(_WIN32)
    /* A registry value of the wrong size is malformed, not a missing anchor. */
    {
        HKEY key;
        const DWORD junk = 0xDEADBEEFu;
        char subkey[256];
        snprintf(subkey, sizeof(subkey), "Software\\NodeLock\\Anchor\\%s", app);
        CHECK_STATUS(nl_platform_anchor_write(app, "rec-a", 42), NL_OK);
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, subkey, 0, KEY_SET_VALUE,
                            &key) == ERROR_SUCCESS);
        CHECK(RegSetValueExA(key, "rec-a", 0, REG_BINARY,
                             (const BYTE *)&junk, sizeof(junk)) ==
              ERROR_SUCCESS);
        RegCloseKey(key);
        CHECK_STATUS(nl_platform_anchor_read(app, "rec-a", &value, &found),
                     NL_E_MALFORMED);
        CHECK_INT(found, 0);
        nl_test_anchor_clear(app);
    }
#endif
}
