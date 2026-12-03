/*
 * NodeLock - real TPM tests.
 *
 * These tests exercise the hardware TPM directly: the Windows platform
 * crypto provider, or tpm2-tss on Linux.  Fault injection is explicitly
 * disabled for the duration of the test, so even an FI-enabled build talks
 * to the real device.  A Linux build configured with NODELOCK_TPM_TCTI can
 * point tpm2-tss at a software TPM (CI uses swtpm).  When no TPM is present
 * the positive assertions are skipped; the argument-validation and
 * malformed-blob negatives still run.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"
#include "platform/platform.h"

#ifdef NODELOCK_FAULT_INJECTION
#include "platform/fault_inject.h"
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(NODELOCK_TPM) && \
    (defined(_WIN32) || (defined(__linux__) && defined(NODELOCK_HAVE_TSS2)))

static const char tpm_app[] = "nodelock-tpm-test";
#if defined(_WIN32)
static const char tpm_other_app[] = "nodelock-tpm-other";
#endif
static const uint8_t tpm_msg[] = "nodelock real tpm payload";

static void tpm_use_real_device(void) {
#ifdef NODELOCK_FAULT_INJECTION
    /* -1 = no override: fall through to the hardware provider. */
    nl_fi_set_tpm_available(-1);
#endif
}

/* Negative: corrupt a sealed/protected blob so decryption must fail. */
static void tpm_check_corrupt_blob(void) {
    uint8_t *sealed = NULL;
    uint8_t *plain = NULL;
    uint8_t *bad = NULL;
    size_t sealed_len = 0;
    size_t plain_len = 0;
    size_t i;
    nl_status st;

    st = nl_platform_tpm_seal(tpm_app, tpm_msg, sizeof(tpm_msg), &sealed,
                              &sealed_len);
    CHECK_STATUS(st, NL_OK);
    if (st != NL_OK || sealed == NULL || sealed_len < 2u) {
        free(sealed);
        return;
    }

    bad = (uint8_t *)malloc(sealed_len);
    CHECK(bad != NULL);
    if (bad == NULL) {
        free(sealed);
        return;
    }
    memcpy(bad, sealed, sealed_len);
    for (i = sealed_len / 4u; i < sealed_len / 4u + 8u && i < sealed_len;
         ++i) {
        bad[i] ^= 0x5Au;
    }
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, bad, sealed_len, &plain,
                                        &plain_len),
                 NL_E_TPM);
    CHECK(plain == NULL);
    free(plain);
    free(bad);

    /* Negative: a truncated blob cannot be decrypted either. */
    plain = NULL;
    plain_len = 0;
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, sealed, 1u, &plain,
                                        &plain_len),
                 NL_E_TPM);
    free(plain);

#if defined(_WIN32)
    /* Negative: a different app name selects a different persisted key, so
     * the blob must not unseal.  This is the Windows app-binding check; the
     * Linux backend binds to the TPM owner hierarchy instead. */
    plain = NULL;
    plain_len = 0;
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_other_app, sealed, sealed_len,
                                        &plain, &plain_len),
                 NL_E_TPM);
    free(plain);
#endif

    free(sealed);
}

/* Negative: a protected record with an unknown method byte is malformed. */
static void tpm_check_bad_method(void) {
    uint8_t bad[4] = {0x7Fu, 0x00u, 0x01u, 0x02u};
    uint8_t *plain = NULL;
    size_t plain_len = 0;

    CHECK_STATUS(nl_platform_unprotect(tpm_app, bad, sizeof(bad), &plain,
                                       &plain_len),
                 NL_E_MALFORMED);
    CHECK(plain == NULL);
    free(plain);
}

/* Exercise the raw NV blob entry points.  Machines where the NV index cannot
 * be created (no owner authorization, blocked by policy) skip the positive
 * roundtrip after the argument-validation checks. */
static void tpm_check_nv_blob(void) {
    uint8_t a[NL_PLATFORM_NV_BLOB_SIZE];
    uint8_t b[NL_PLATFORM_NV_BLOB_SIZE];
    uint8_t out[NL_PLATFORM_NV_BLOB_SIZE];
    const char *app = "nodelock-tpm-nv";
    size_t len = 0;
    int found = 0;
    size_t i;
    nl_status st;

    for (i = 0; i < sizeof(a); ++i) {
        a[i] = (uint8_t)(i * 7u + 1u);
        b[i] = (uint8_t)(i * 13u + 5u);
    }

    CHECK_STATUS(nl_platform_nv_blob_read(NULL, out, sizeof(out), &len,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, NULL, sizeof(out), &len,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out) - 1u, &len,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), NULL, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(NULL, a, sizeof(a)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(app, NULL, sizeof(a)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(app, a, sizeof(a) - 1u),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_reset(NULL), NL_E_INVALID_ARGUMENT);

    st = nl_platform_nv_blob_write(app, a, sizeof(a));
    if (st != NL_OK) {
        printf("      (NV index unavailable on this host; skipping NV checks)\n");
        return;
    }

    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(len, sizeof(a));
    CHECK(memcmp(out, a, sizeof(a)) == 0);

    CHECK_STATUS(nl_platform_nv_blob_write(app, b, sizeof(b)), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 1);
    CHECK(memcmp(out, b, sizeof(b)) == 0);

    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 0);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_OK);

#if defined(NODELOCK_FAULT_INJECTION) && defined(__linux__)
    /* An existing index with the wrong data size must fail closed on read,
     * write and reset instead of being treated as a missing anchor. */
    {
        const char *bad_app = "nodelock-tpm-nv-wrong";
        CHECK_INT(nl_fi_tpm_nv_seed_wrong_size(bad_app), 0);
        /* CI runs tpm_real twice against the same TPM; seeding must be
         * idempotent rather than failing with NV_DEFINED. */
        CHECK_INT(nl_fi_tpm_nv_seed_wrong_size(bad_app), 0);
        CHECK_STATUS(nl_platform_nv_blob_read(bad_app, out, sizeof(out), &len,
                                              &found),
                     NL_E_TPM);
        CHECK_STATUS(nl_platform_nv_blob_write(bad_app, a, sizeof(a)),
                     NL_E_TPM);
        CHECK_STATUS(nl_platform_nv_blob_reset(bad_app), NL_E_TPM);
    }
#endif
}

void test_tpm_real(void) {
    char kind[16];
    uint8_t ek_a[NL_HASH_BYTES];
    uint8_t ek_b[NL_HASH_BYTES];
    uint8_t *sealed = NULL;
    uint8_t *plain = NULL;
    uint8_t *prot = NULL;
    uint8_t *unprot = NULL;
    size_t sealed_len = 0;
    size_t plain_len = 0;
    size_t prot_len = 0;
    size_t unprot_len = 0;
    nl_machine machine;
    nl_status st;
    int available;
    int found = 0;
    size_t i;

    tpm_use_real_device();

    /* ---- Negative: argument validation (no hardware needed). ---- */
    CHECK_STATUS(nl_platform_tpm_kind(NULL, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_kind(kind, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_ek_hash(NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal(tpm_app, NULL, 1u, &sealed,
                                      &sealed_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal(tpm_app, tpm_msg, sizeof(tpm_msg),
                                      NULL, &sealed_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal(tpm_app, tpm_msg, sizeof(tpm_msg),
                                      &sealed, NULL),
                 NL_E_INVALID_ARGUMENT);
#if defined(__linux__) && defined(NODELOCK_HAVE_TSS2)
    /* A payload larger than the TPM2B_SENSITIVE_DATA capacity is rejected
     * before any device call. */
    {
        uint8_t tiny[1] = {0};
        CHECK_STATUS(nl_platform_tpm_seal(tpm_app, tiny, (size_t)1u << 20,
                                          &sealed, &sealed_len),
                     NL_E_INVALID_ARGUMENT);
    }
#endif
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, NULL, 1u, &plain,
                                        &plain_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, tpm_msg, 0u, &plain,
                                        &plain_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, tpm_msg, sizeof(tpm_msg),
                                        NULL, &plain_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal(tpm_app, tpm_msg, sizeof(tpm_msg),
                                        &plain, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_unprotect(tpm_app, NULL, 1u, &plain, &plain_len),
                 NL_E_INVALID_ARGUMENT);

    available = nl_platform_tpm_available();
    if (!available) {
        printf("      (no real TPM on this host; skipping positive checks)\n");
        return;
    }

    /* This needs a TPM in mandatory builds: unprotect rejects the missing
     * device before it can inspect the method byte. */
    tpm_check_bad_method();
    tpm_check_nv_blob();

    /* ---- Positive: detection and identity. ---- */
    memset(kind, 0, sizeof(kind));
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_OK);
    CHECK(kind[0] != '\0');
    CHECK(strcmp(kind, "tpm2.0") == 0 || strcmp(kind, "tpm1.2") == 0 ||
          strcmp(kind, "tpm") == 0);
    CHECK_STATUS(nl_platform_tpm_kind(kind, 1u), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_platform_tpm_ek_hash(ek_a), NL_OK);
    CHECK_STATUS(nl_platform_tpm_ek_hash(ek_b), NL_OK);
    CHECK(memcmp(ek_a, ek_b, NL_HASH_BYTES) == 0);

    /* ---- Positive: seal/unseal roundtrip. ---- */
    st = nl_platform_tpm_seal(tpm_app, tpm_msg, sizeof(tpm_msg), &sealed,
                              &sealed_len);
    CHECK_STATUS(st, NL_OK);
    CHECK(sealed != NULL);
    CHECK(sealed_len > 0);
    if (st == NL_OK && sealed != NULL) {
        st = nl_platform_tpm_unseal(tpm_app, sealed, sealed_len, &plain,
                                    &plain_len);
        CHECK_STATUS(st, NL_OK);
        CHECK(plain_len == sizeof(tpm_msg));
        CHECK(plain != NULL &&
              memcmp(plain, tpm_msg, sizeof(tpm_msg)) == 0);
    }

    /* ---- Positive: protect/unprotect selects TPM and roundtrips. ---- */
    st = nl_platform_protect(tpm_app, tpm_msg, sizeof(tpm_msg), &prot,
                             &prot_len);
    CHECK_STATUS(st, NL_OK);
    CHECK(prot != NULL);
    if (st == NL_OK && prot != NULL) {
        CHECK_INT(prot[0], 1); /* method 1 = TPM */
        st = nl_platform_unprotect(tpm_app, prot, prot_len, &unprot,
                                   &unprot_len);
        CHECK_STATUS(st, NL_OK);
        CHECK(unprot_len == sizeof(tpm_msg));
        CHECK(unprot != NULL &&
              memcmp(unprot, tpm_msg, sizeof(tpm_msg)) == 0);
    }

    /* ---- Positive: machine collection carries the EK component. ---- */
    memset(&machine, 0, sizeof(machine));
    st = nl_machine_collect(&machine, 0);
    CHECK_STATUS(st, NL_OK);
    if (st == NL_OK) {
        CHECK_INT(machine.tpm_available, 1);
        CHECK(machine.tpm_kind[0] != '\0');
        for (i = 0; i < machine.part_count; ++i) {
            if (strcmp(machine.parts[i].name, "tpm_ek") == 0) {
                found = 1;
                CHECK_INT(machine.parts[i].strong, 1);
            }
        }
        CHECK(found);
        nl_machine_release(&machine);
    }

    /* ---- Negative: hardware-backed failure modes. ---- */
    tpm_check_corrupt_blob();

    free(sealed);
    free(plain);
    free(prot);
    free(unprot);
}

#else /* no TPM backend compiled in */

void test_tpm_real(void) {
    /* Windows always has the platform crypto provider; Linux only when
     * tpm2-tss was found at configure time. */
}

#endif
