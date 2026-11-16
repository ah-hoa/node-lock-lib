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

#if defined(_WIN32) || (defined(__linux__) && defined(NODELOCK_HAVE_TSS2))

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
