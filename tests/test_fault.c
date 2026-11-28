/*
 * NodeLock - fault injection tests.
 *
 * These tests only do anything when the library is built with
 * -DNODELOCK_FAULT_INJECTION=ON.  Without that option every test body is a
 * no-op so the normal test binary still builds and runs.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include "platform/fault_inject.h"
#include "platform/platform.h"

#include <stdlib.h>
#include <string.h>

#if defined(NODELOCK_FAULT_INJECTION)

#if defined(_WIN32)
static void fi_env_begin(void) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    _putenv_s("ProgramData", base);
}
#else
static void fi_env_begin(void) {
    const char *base = getenv("TMPDIR");
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    setenv("XDG_DATA_HOME", base, 1);
}
#endif

static void fi_write_u32le(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value & 0xFFu);
    out[1] = (uint8_t)((value >> 8) & 0xFFu);
    out[2] = (uint8_t)((value >> 16) & 0xFFu);
    out[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static void fi_write_i64le(uint8_t *out, int64_t value) {
    uint64_t u = (uint64_t)value;
    size_t i;
    for (i = 0; i < 8u; ++i) {
        out[i] = (uint8_t)((u >> (8u * i)) & 0xFFu);
    }
}

/* Derive <dir>/clock.bin from <dir>/license.bin. */
static void fi_clock_path(const char *license_path, char *out, size_t out_cap) {
    const char *slash_fwd = strrchr(license_path, '/');
    const char *slash_back = strrchr(license_path, '\\');
    const char *slash = slash_fwd;
    size_t prefix;

    if (slash_back != NULL && (slash == NULL || slash_back > slash)) {
        slash = slash_back;
    }
    prefix = slash == NULL ? 0u : (size_t)(slash - license_path) + 1u;
    if (prefix + strlen("clock.bin") + 1u > out_cap) {
        out[0] = '\0';
        return;
    }
    memcpy(out, license_path, prefix);
    memcpy(out + prefix, "clock.bin", strlen("clock.bin") + 1u);
}

/* Build a complete TPM-sealed clock file:
 * NLP1 + u32 + method 1 + NLS1 + u32 + record.  This works with the fake
 * TPM backend on every platform. */
static size_t fi_build_clock_file(uint8_t *out, const char *license_id,
                                  int64_t last_seen) {
    size_t id_len = strlen(license_id);
    size_t record_len = 4u + 1u + 4u + id_len + 8u;
    size_t sealed_len = 8u + record_len;
    size_t p = 0;

    memcpy(out, "NLP1", 4u);
    p = 4u;
    fi_write_u32le(out + p, (uint32_t)(1u + sealed_len));
    p += 4u;
    out[p++] = 1u; /* TPM protection method */
    memcpy(out + p, "NLS1", 4u);
    p += 4u;
    fi_write_u32le(out + p, (uint32_t)record_len);
    p += 4u;
    memcpy(out + p, "NLCK", 4u);
    p += 4u;
    out[p++] = 1u;
    fi_write_u32le(out + p, (uint32_t)id_len);
    p += 4u;
    memcpy(out + p, license_id, id_len);
    p += id_len;
    fi_write_i64le(out + p, last_seen);
    p += 8u;
    return p;
}

#endif /* NODELOCK_FAULT_INJECTION */

void test_fault_api(void) {
#ifdef NODELOCK_FAULT_INJECTION
    const uint8_t *data = NULL;
    size_t len = 0;
    int status = 0;
    char long_path[320];

    nl_fi_reset();

    /* Invalid operations and counts are ignored. */
    nl_fi_fail((nl_fi_op)-1, 0, 1);
    nl_fi_fail(NL_FI_OP_COUNT, 0, 1);
    nl_fi_fail(NL_FI_READ, 0, 0);
    nl_fi_eintr((nl_fi_op)-1, 1);
    nl_fi_eintr(NL_FI_READ, 0);
    CHECK_INT(nl_fi_should_fail((nl_fi_op)-1, NULL), 0);
    CHECK_INT(nl_fi_should_fail(NL_FI_OP_COUNT, NULL), 0);
    CHECK_INT(nl_fi_should_eintr((nl_fi_op)-1), 0);
    CHECK_INT(nl_fi_should_eintr(NL_FI_OP_COUNT), 0);
    CHECK_INT(nl_fi_errno_value((nl_fi_op)-1, 5), 5);
    CHECK_INT(nl_fi_errno_value(NL_FI_READ, 5), 5);

    /* Finite failure rules are consumed; the errno is remembered. */
    nl_fi_fail(NL_FI_READ, 7, 2);
    CHECK_INT(nl_fi_should_fail(NL_FI_READ, NULL), 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_READ, NULL), 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_READ, NULL), 0);
    CHECK_INT(nl_fi_errno_value(NL_FI_READ, 9), 7);

    /* count < 0 means every call. */
    nl_fi_fail(NL_FI_WRITE, 0, -1);
    CHECK_INT(nl_fi_should_fail(NL_FI_WRITE, NULL), 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_WRITE, NULL), 1);

    /* Path filters only apply to matching non-NULL paths. */
    nl_fi_path_filter("needle");
    nl_fi_fail(NL_FI_UNLINK, 0, 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_UNLINK, "other"), 0);
    CHECK_INT(nl_fi_should_fail(NL_FI_UNLINK, "has-needle"), 1);
    nl_fi_path_filter(NULL);
    CHECK_INT(nl_fi_should_fail(NL_FI_UNLINK, "other"), 0);

    nl_fi_eintr(NL_FI_READ, 2);
    CHECK_INT(nl_fi_should_eintr(NL_FI_READ), 1);
    CHECK_INT(nl_fi_should_eintr(NL_FI_READ), 1);
    CHECK_INT(nl_fi_should_eintr(NL_FI_READ), 0);

    CHECK_INT(nl_fi_time_is_set(), 0);
    nl_fi_set_time(-5);
    CHECK_INT(nl_fi_time_is_set(), 1);
    CHECK_INT(nl_fi_time_value(), -5);
    nl_fi_clear_time();
    CHECK_INT(nl_fi_time_is_set(), 0);

    nl_fi_set_tpm_available(-1);
    CHECK_INT(nl_fi_tpm_override(), -1);
    nl_fi_set_tpm_available(-3);
    CHECK_INT(nl_fi_tpm_override(), -1);
    nl_fi_set_tpm_available(5);
    CHECK_INT(nl_fi_tpm_override(), 1);
    nl_fi_set_tpm_available(0);
    CHECK_INT(nl_fi_tpm_override(), 0);

    /* Virtual file table guards. */
    memset(long_path, 'a', sizeof(long_path) - 1u);
    long_path[sizeof(long_path) - 1u] = '\0';
    CHECK_INT(nl_fi_add_file(NULL, "x", 1), -1);
    CHECK_INT(nl_fi_add_file(long_path, "x", 1), -1);
    CHECK_INT(nl_fi_add_file("fi-api-file", NULL, 1), -1);
    CHECK_INT(nl_fi_add_file("fi-api-file", NULL, 0), 0);
    CHECK_INT(nl_fi_file_lookup(NULL, &data, &len, &status), 0);
    CHECK_INT(nl_fi_file_lookup("fi-api-missing", &data, &len, &status), 0);
    nl_fi_clear_files();
    CHECK_INT(nl_fi_file_lookup("fi-api-file", &data, &len, &status), 0);

    nl_fi_reset();
    nl_fi_set_tpm_available(-1);
    CHECK_INT(nl_fi_tpm_override(), -1);
#endif
}

void test_fault_random(void) {
#ifdef NODELOCK_FAULT_INJECTION
    uint8_t buf[16];
    nl_keypair keypair;
    nl_status st;

    nl_fi_reset();
    memset(buf, 0, sizeof(buf));
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_OK);

    nl_fi_fail_once(NL_FI_RANDOM, 0);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_E_CRYPTO);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_OK);

    nl_fi_fail(NL_FI_RANDOM, 0, -1);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_E_CRYPTO);
    nl_fi_reset();

    CHECK_STATUS(nl_platform_random(NULL, 0), NL_OK);
    CHECK_STATUS(nl_platform_random(NULL, 1), NL_E_INVALID_ARGUMENT);

    nl_fi_set_time(1700000000);
    CHECK_INT(nl_platform_time_unix(), 1700000000);
    nl_fi_clear_time();
    CHECK(nl_platform_time_unix() != 1700000000);

    /* The Monocypher backend draws key seeds from nl_platform_random(); the
     * libsodium backend uses its own generator, so accept either result. */
    memset(&keypair, 0, sizeof(keypair));
    nl_fi_fail_once(NL_FI_RANDOM, 0);
    st = nl_keypair_generate(&keypair, 1);
    CHECK(st == NL_OK || st == NL_E_CRYPTO);
    if (st == NL_OK) {
        nl_keypair_free(&keypair);
    }
    nl_fi_reset();
#endif
}

void test_fault_files(void) {
#ifdef NODELOCK_FAULT_INJECTION
    char path[600];
    char second[600];
    char dir[600];
    uint8_t *data = NULL;
    size_t len = 0;

    fi_env_begin();
    nl_fi_reset();
    snprintf(path, sizeof(path), "%s", nl_test_temp_path("fi-file.bin"));
    snprintf(second, sizeof(second), "%s", nl_test_temp_path("fi-file2.bin"));
    nl_test_remove(path);
    nl_test_remove(second);

    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"abc", 3), NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, 3);
    CHECK(data != NULL && memcmp(data, "abc", 3) == 0);
    nl_free(data);
    data = NULL;

    /* Read-side faults: missing file, generic open error, stat error, read
     * error.  EINTR is retried by the POSIX layer. */
    nl_fi_path_filter(path);
    nl_fi_fail_once(NL_FI_OPEN, 2); /* ENOENT */
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);
    CHECK(data == NULL);
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
    nl_fi_fail_once(NL_FI_FSTAT, 0);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
#ifndef _WIN32
    nl_fi_eintr(NL_FI_READ, 2);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, 3);
    nl_free(data);
    data = NULL;
#endif
    nl_fi_fail_once(NL_FI_READ, 0);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);

    /* Write-side faults.  The original file must survive every failure. */
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"xyz", 3),
                 NL_E_IO);
    nl_fi_fail_once(NL_FI_WRITE, 0);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"xyz", 3),
                 NL_E_IO);
    nl_fi_fail_once(NL_FI_FSYNC, 0);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"nope", 4),
                 NL_E_IO);
#ifndef _WIN32
    nl_fi_fail_once(NL_FI_CLOSE, 0);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"nope", 4),
                 NL_E_IO);
#endif
    nl_fi_fail_once(NL_FI_RENAME, 0);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"nope", 4),
                 NL_E_IO);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, 3);
    CHECK(data != NULL && memcmp(data, "abc", 3) == 0);
    nl_free(data);
    data = NULL;

#ifndef _WIN32
    /* EINTR on write is retried and eventually succeeds. */
    nl_fi_eintr(NL_FI_WRITE, 2);
    CHECK_STATUS(nl_platform_write_file(second, (const uint8_t *)"eintr", 5),
                 NL_OK);
    CHECK_STATUS(nl_platform_read_file(second, &data, &len), NL_OK);
    CHECK_INT(len, 5);
    CHECK(data != NULL && memcmp(data, "eintr", 5) == 0);
    nl_free(data);
    data = NULL;
#endif

    /* Delete faults. */
    nl_fi_fail_once(NL_FI_UNLINK, 0);
    CHECK_STATUS(nl_platform_delete_file(path), NL_E_IO);
    nl_fi_reset();
    CHECK_STATUS(nl_platform_delete_file(path), NL_OK);
    CHECK_STATUS(nl_platform_delete_file(path), NL_OK);

    /* Directory creation faults surface as NL_E_IO from nl_platform_app_dir. */
    nl_fi_path_filter("nl-fi-appdir-test");
    nl_fi_fail(NL_FI_MKDIR, 0, -1);
    CHECK_STATUS(nl_platform_app_dir("nl-fi-appdir-test", dir, sizeof(dir)),
                 NL_E_IO);
    nl_fi_reset();
    CHECK_STATUS(nl_platform_app_dir("nl-fi-appdir-test", dir, sizeof(dir)),
                 NL_OK);

    nl_fi_reset();
    nl_test_remove(path);
    nl_test_remove(second);
#endif
}

void test_fault_vfs(void) {
#ifdef NODELOCK_FAULT_INJECTION
    char real_path[600];
    char missing[600];
    const uint8_t *vdata = NULL;
    size_t vlen = 0;
    int vstatus = 0;
    uint8_t *data = NULL;
    size_t len = 0;

    nl_fi_reset();
    snprintf(real_path, sizeof(real_path), "%s",
             nl_test_temp_path("fi-vfs-real.bin"));
    snprintf(missing, sizeof(missing), "%s",
             nl_test_temp_path("fi-vfs-missing.bin"));
    nl_test_remove(real_path);
    nl_test_remove(missing);
    CHECK_STATUS(nl_platform_write_file(real_path, (const uint8_t *)"real", 4),
                 NL_OK);

    CHECK_INT(nl_fi_add_file("/virtual/file", "hello", 5), 0);
    CHECK_INT(nl_fi_file_lookup("/virtual/file", &vdata, &vlen, &vstatus), 1);
    CHECK_INT(vstatus, 0);
    CHECK_INT(vlen, 5);
    CHECK(vdata != NULL && memcmp(vdata, "hello", 5) == 0);
    CHECK_STATUS(nl_platform_read_file("/virtual/file", &data, &len), NL_OK);
    CHECK_INT(len, 5);
    CHECK(data != NULL && memcmp(data, "hello", 5) == 0);
    nl_free(data);
    data = NULL;

    CHECK_INT(nl_fi_add_file("/virtual/empty", "", 0), 0);
    CHECK_STATUS(nl_platform_read_file("/virtual/empty", &data, &len), NL_OK);
    CHECK_INT(len, 0);
    nl_free(data);
    data = NULL;

    CHECK_INT(nl_fi_add_file_error("/virtual/broken", NL_E_MALFORMED), 0);
    CHECK_STATUS(nl_platform_read_file("/virtual/broken", &data, &len),
                 NL_E_MALFORMED);

    /* A path filter that does not match leaves real I/O untouched. */
    nl_fi_path_filter("does-not-match");
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_platform_read_file(real_path, &data, &len), NL_OK);
    CHECK_INT(len, 4);
    nl_free(data);
    data = NULL;
    nl_fi_reset();

    /* Missing virtual paths fall through to the real file system. */
    CHECK_STATUS(nl_platform_read_file(missing, &data, &len), NL_E_NOT_FOUND);

    nl_fi_clear_files();
    CHECK_INT(nl_fi_file_lookup("/virtual/file", &vdata, &vlen, &vstatus), 0);
    nl_test_remove(real_path);
    nl_test_remove(missing);
#endif
}

void test_fault_tpm(void) {
#ifdef NODELOCK_FAULT_INJECTION
    char kind[32];
    uint8_t ek_a[NL_HASH_BYTES];
    uint8_t ek_b[NL_HASH_BYTES];
    uint8_t bad[16];
    uint8_t *sealed = NULL;
    uint8_t *plain = NULL;
    size_t sealed_len = 0;
    size_t plain_len = 0;
    const uint8_t message[] = "clock-data";
    nl_status st;

    nl_fi_reset();

    /* Direct fake-backend argument and format checks. */
    CHECK_STATUS(nl_fi_tpm_kind_fake(NULL, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_kind_fake(kind, 1), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_fi_tpm_ek_hash_fake(NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(NULL, 0, &sealed, &sealed_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(message, 1, NULL, &sealed_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(message, 1, &sealed, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(NULL, 0, &plain, &plain_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(message, 1, NULL, &plain_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(message, 1, &plain, NULL),
                 NL_E_INVALID_ARGUMENT);
    memcpy(bad, "NLS1", 4u);
    fi_write_u32le(bad + 4u, 9u); /* length does not match input */
    CHECK_STATUS(nl_fi_tpm_unseal_fake(bad, 8u, &plain, &plain_len),
                 NL_E_TPM);
    memset(bad, 'X', sizeof(bad));
    CHECK_STATUS(nl_fi_tpm_unseal_fake(bad, sizeof(bad), &plain, &plain_len),
                 NL_E_TPM);

    /* Forced-available TPM uses the fake backend. */
    nl_fi_set_tpm_available(1);
    CHECK_INT(nl_platform_tpm_available(), 1);
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_OK);
    CHECK(strcmp(kind, "fi-tpm") == 0);
    CHECK_STATUS(nl_platform_tpm_kind(kind, 1), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_platform_tpm_kind(NULL, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_ek_hash(ek_a), NL_OK);
    CHECK_STATUS(nl_platform_tpm_ek_hash(ek_b), NL_OK);
    CHECK(memcmp(ek_a, ek_b, sizeof(ek_a)) == 0);
    CHECK_STATUS(nl_platform_tpm_ek_hash(NULL), NL_E_INVALID_ARGUMENT);
    nl_fi_fail_once(NL_FI_TPM_EK, 0);
    CHECK_STATUS(nl_platform_tpm_ek_hash(ek_a), NL_E_TPM);

    CHECK_STATUS(nl_platform_tpm_seal("fi-app", message, sizeof(message),
                                      &sealed, &sealed_len),
                 NL_OK);
    CHECK_INT(sealed_len, 8u + sizeof(message));
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", sealed, sealed_len, &plain,
                                        &plain_len),
                 NL_OK);
    CHECK_INT(plain_len, sizeof(message));
    CHECK(plain != NULL && memcmp(plain, message, sizeof(message)) == 0);
    nl_free(sealed);
    sealed = NULL;
    nl_free(plain);
    plain = NULL;

    nl_fi_fail_once(NL_FI_TPM_SEAL, 0);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", message, sizeof(message),
                                      &sealed, &sealed_len),
                 NL_E_TPM);
    nl_fi_fail_once(NL_FI_TPM_UNSEAL, 0);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", bad, sizeof(bad), &plain,
                                        &plain_len),
                 NL_E_TPM);

    CHECK_STATUS(nl_platform_tpm_seal("fi-app", NULL, 1, &sealed, &sealed_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", NULL, 1, &plain, &plain_len),
                 NL_E_INVALID_ARGUMENT);

    /* Forced-unavailable TPM: real implementations report NL_E_TPM, the
     * tpm2-tss-less Linux stub reports NL_E_UNSUPPORTED. */
    nl_fi_set_tpm_available(0);
    CHECK_INT(nl_platform_tpm_available(), 0);
    st = nl_platform_tpm_kind(kind, sizeof(kind));
    CHECK(st == NL_E_TPM || st == NL_E_UNSUPPORTED);
    st = nl_platform_tpm_ek_hash(ek_a);
    CHECK(st == NL_E_TPM || st == NL_E_UNSUPPORTED);
    st = nl_platform_tpm_seal("fi-app", message, sizeof(message), &sealed,
                              &sealed_len);
    CHECK(st == NL_E_TPM || st == NL_E_UNSUPPORTED);
    st = nl_platform_tpm_unseal("fi-app", bad, sizeof(bad), &plain, &plain_len);
    CHECK(st == NL_E_TPM || st == NL_E_UNSUPPORTED);

    nl_fi_reset();
    (void)nl_platform_tpm_available();
#endif
}

void test_fault_store(void) {
#ifdef NODELOCK_FAULT_INJECTION
    nl_store *store = NULL;
    uint8_t *data = NULL;
    size_t len = 0;
    int64_t seen = 0;
    char clock[1200];
    uint8_t clock_file[128];
    size_t clock_len;
    uint8_t *file = NULL;
    size_t file_len = 0;

    fi_env_begin();
    nl_fi_reset();
    nl_test_anchor_clear("nl-fi-store-test");
    CHECK_STATUS(nl_store_open(&store, "nl-fi-store-test"), NL_OK);
    CHECK(store != NULL);
    fi_clock_path(nl_store_path(store), clock, sizeof(clock));

    /* TPM-backed clock writes round-trip through the fake backend. */
    nl_fi_set_tpm_available(1);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 123), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_OK);
    CHECK_INT(seen, 123);
    CHECK_STATUS(nl_platform_read_file(clock, &file, &file_len), NL_OK);
    CHECK(file_len > 8u);
    CHECK(file != NULL && file[0] == 'N' && file[8] == 1u);
    nl_free(file);
    file = NULL;

#if !defined(_WIN32)
    /* A valid primary clock record must not hide an unreadable anchor. */
    nl_fi_path_filter("nodelock/nl-fi-store-test/anchor");
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-a", &seen, NULL),
                 NL_E_IO);
    nl_fi_path_filter(NULL);
#endif

    /* Unseal failure is reported.  Seal failure fails closed in a
     * mandatory-TPM build and otherwise falls back to the platform
     * protection method and keeps working.  The anchor record from the
     * write above is removed first so the failure is not papered over. */
    nl_test_anchor_clear("nl-fi-store-test");
    nl_fi_fail_once(NL_FI_TPM_UNSEAL, 0);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_TPM);
#if defined(NODELOCK_TPM)
    /* Mandatory TPM builds fail closed on seal failure and absence. */
    nl_fi_fail_once(NL_FI_TPM_SEAL, 0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 456), NL_E_TPM);
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 789), NL_E_TPM);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_TPM);
#else
    nl_fi_fail_once(NL_FI_TPM_SEAL, 0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 456), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_OK);
    CHECK_INT(seen, 456);
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 789), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_OK);
    CHECK_INT(seen, 789);
#endif
    /* The I/O-fault checks below need protection to succeed first. */
    nl_fi_set_tpm_available(1);

    /* Clock file I/O faults.  The anchor is removed so a damaged primary
     * record is reported instead of silently overridden. */
    nl_test_anchor_clear("nl-fi-store-test");
    nl_fi_path_filter(clock);
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_IO);
    nl_fi_fail_once(NL_FI_FSTAT, 0);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_IO);
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 999), NL_E_IO);
    nl_fi_fail_once(NL_FI_WRITE, 0);
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 999), NL_E_IO);

    /* License file I/O faults. */
    nl_fi_path_filter(nl_store_path(store));
    nl_fi_fail_once(NL_FI_OPEN, 2);
    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_E_NOT_FOUND);
    nl_fi_fail_once(NL_FI_OPEN, 0);
    CHECK_STATUS(nl_store_license_write(store, (const uint8_t *)"lic", 3),
                 NL_E_IO);
    nl_fi_fail_once(NL_FI_UNLINK, 0);
    CHECK_STATUS(nl_store_license_clear(store), NL_E_IO);
    nl_fi_reset();

    /* Virtual clock files exercise the decode paths without touching disk. */
    nl_fi_set_tpm_available(1);
    clock_len = fi_build_clock_file(clock_file, "lic-vfs", 4242);
    CHECK_INT(nl_fi_add_file(clock, clock_file, clock_len), 0);
    CHECK_STATUS(nl_store_clock_read(store, "lic-vfs", &seen), NL_OK);
    CHECK_INT(seen, 4242);
    CHECK_STATUS(nl_store_clock_read(store, "other", &seen), NL_E_NOT_FOUND);
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file_error(clock, NL_E_IO), 0);
    CHECK_STATUS(nl_store_clock_read(store, "lic-vfs", &seen), NL_E_IO);
    nl_fi_clear_files();

    CHECK_STATUS(nl_store_license_clear(store), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;

    /* A failing directory creation makes nl_store_open fail. */
    nl_fi_path_filter("nl-fi-store-mkdir");
    nl_fi_fail(NL_FI_MKDIR, 0, -1);
    CHECK_STATUS(nl_store_open(&store, "nl-fi-store-mkdir"), NL_E_IO);
    CHECK(store == NULL);
    nl_fi_reset();
    CHECK_STATUS(nl_store_open(&store, "nl-fi-store-mkdir"), NL_OK);
    nl_store_close(store);
    store = NULL;

    /* Sanity: a non-matching filter leaves deletes alone. */
    nl_fi_reset();
    CHECK_STATUS(nl_store_open(&store, "nl-fi-store-test"), NL_OK);
    nl_fi_path_filter("no-such-path");
    nl_fi_fail_once(NL_FI_UNLINK, 0);
    CHECK_STATUS(nl_store_license_clear(store), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_fi_reset();
#endif
}

void test_fault_machine(void) {
#ifdef NODELOCK_FAULT_INJECTION
#ifndef _WIN32
    nl_machine machine;
    char big[400];
    char cpu_big[512];
    char cpu_fill[420];

    nl_fi_reset();
    nl_fi_set_tpm_available(0);
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n",
                             strlen("machine-abc \n")),
              0);
    CHECK_INT(nl_fi_add_file("/sys/class/dmi/id/product_uuid", "uuid-123",
                             strlen("uuid-123")),
              0);
    CHECK_INT(nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "qemu",
                             strlen("qemu")),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo",
                             "processor\t: 0\nmodel name\t: Fault  CPU  X\n",
                             strlen("processor\t: 0\nmodel name\t: Fault  CPU  X\n")),
              0);

    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(machine.is_virtual_machine, 1);
    CHECK_INT(machine.part_count, 3);
    CHECK(strcmp(machine.parts[0].name, "machine_id") == 0);
    CHECK(strcmp(machine.parts[0].value, "machine-abc") == 0);
    CHECK(strcmp(machine.parts[1].name, "system_uuid") == 0);
    CHECK(strcmp(machine.parts[1].value, "uuid-123") == 0);
    CHECK(strcmp(machine.parts[2].name, "cpu_id") == 0);
    CHECK(strcmp(machine.parts[2].value, "Fault CPU X") == 0);

    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM |
                                                   NL_MACHINE_FLAG_SKIP_WEAK),
                 NL_OK);
    CHECK_INT(machine.part_count, 2);

    /* The fake TPM contributes an extra strong part and kind string. */
    nl_fi_set_tpm_available(1);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.tpm_available, 1);
    CHECK(strcmp(machine.tpm_kind, "fi-tpm") == 0);
    CHECK_INT(machine.part_count, 4);
    CHECK(strcmp(machine.parts[3].name, "tpm_ek") == 0);
    nl_fi_fail_once(NL_FI_TPM_EK, 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.tpm_available, 1);

    /* Values longer than the part buffer are truncated by the reader. */
    nl_fi_clear_files();
    memset(big, 'a', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';
    CHECK_INT(nl_fi_add_file("/etc/machine-id", big, strlen(big)), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file_error("/proc/cpuinfo", NL_E_IO), 0);
    nl_fi_set_tpm_available(0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(machine.part_count, 1);
    CHECK_INT(strlen(machine.parts[0].value), NL_MAX_PART_VALUE - 1);

    /* Small-file reader trim legs: CR, tab, and empty-file tails. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-cr\r\n",
                             strlen("machine-cr\r\n")),
              0);
    CHECK_INT(nl_fi_add_file("/sys/class/dmi/id/product_uuid", "\t", 1), 0);
    CHECK_INT(nl_fi_add_file_error("/proc/cpuinfo", NL_E_IO), 0);
    nl_fi_set_tpm_available(0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(machine.part_count, 1);
    CHECK(strcmp(machine.parts[0].name, "machine_id") == 0);
    CHECK(strcmp(machine.parts[0].value, "machine-cr") == 0);

    /* An empty machine-id file contributes nothing. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "", 0), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file_error("/proc/cpuinfo", NL_E_IO), 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM),
                 NL_E_NOT_FOUND);
    CHECK_INT(machine.part_count, 0);

    /* cpuinfo legs: a tab directly after the colon is skipped. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo",
                             "processor\t: 0\nmodel name\t:\tTabbed Cpu\n",
                             strlen("processor\t: 0\nmodel name\t:\tTabbed Cpu\n")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(strcmp(machine.parts[1].name, "cpu_id") == 0);
    CHECK(strcmp(machine.parts[1].value, "Tabbed Cpu") == 0);

    /* A carriage return ends the model name mid-value. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", "model name: A\rB\n",
                             strlen("model name: A\rB\n")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(strcmp(machine.parts[1].value, "A") == 0);

    /* A value ending without a newline is taken up to end of string. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", "model name: Ends Here",
                             strlen("model name: Ends Here")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(strcmp(machine.parts[1].value, "Ends Here") == 0);

    /* A value longer than the output buffer is clipped with no clipping
     * artifacts. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    cpu_big[0] = '\0';
    strncat(cpu_big, "model name: ", sizeof(cpu_big) - 1u);
    memset(cpu_fill, 'a', sizeof(cpu_fill) - 1u);
    cpu_fill[sizeof(cpu_fill) - 1u] = '\0';
    strncat(cpu_big, cpu_fill, sizeof(cpu_big) - strlen(cpu_big) - 1u);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", cpu_big, strlen(cpu_big)), 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(strlen(machine.parts[1].value), NL_MAX_PART_VALUE - 1);

    /* Runs of whitespace inside the name collapse to one space, including
     * tab-separated words. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", "model name: A \t B\n",
                             strlen("model name: A \t B\n")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(strcmp(machine.parts[1].value, "A B") == 0);

    /* A trailing space is dropped from the extracted name. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", "model name: A \n",
                             strlen("model name: A \n")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK(strcmp(machine.parts[1].value, "A") == 0);

    /* A model name made only of whitespace yields no cpu part. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file("/proc/cpuinfo", "model name: \n",
                             strlen("model name: \n")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(machine.part_count, 1);
    CHECK(strcmp(machine.parts[0].name, "machine_id") == 0);

    /* Virtual-machine detection also matches on the product name alone,
     * with a clean sys_vendor. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file("/etc/machine-id", "machine-abc \n", 13), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file_error("/proc/cpuinfo", NL_E_IO), 0);
    CHECK_INT(nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "Acme",
                             strlen("Acme")),
              0);
    CHECK_INT(nl_fi_add_file("/sys/class/dmi/id/product_name",
                             "kvm platform",
                             strlen("kvm platform")),
              0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    CHECK_INT(machine.is_virtual_machine, 1);

    /* All machine sources failing yields NL_E_NOT_FOUND. */
    nl_fi_clear_files();
    CHECK_INT(nl_fi_add_file_error("/etc/machine-id", NL_E_IO), 0);
    CHECK_INT(nl_fi_add_file_error("/sys/class/dmi/id/product_uuid", NL_E_IO),
              0);
    CHECK_INT(nl_fi_add_file_error("/proc/cpuinfo", NL_E_IO), 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM),
                 NL_E_NOT_FOUND);

    /* Syscall faults on the real sources are tolerated. */
    nl_fi_clear_files();
    nl_fi_reset();
    nl_fi_path_filter("/etc/machine-id");
    nl_fi_fail_once(NL_FI_OPEN, 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    nl_fi_fail_once(NL_FI_READ, 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);
    nl_fi_path_filter("/proc/cpuinfo");
    nl_fi_fail_once(NL_FI_FOPEN, 0);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, NL_MACHINE_FLAG_SKIP_TPM), NL_OK);

    nl_fi_reset();
#endif
#endif
}

void test_fault_check(void) {
#ifdef NODELOCK_FAULT_INJECTION
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_node_request request;
    nl_issue_terms terms;
    nl_verify_options opts;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    char clock_path[1200];
    const char *app = "nl-fi-check-test";

    fi_env_begin();
    nl_fi_reset();
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_keypair_generate(&keypair, 225), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, app, NULL, 0);
    terms.license_id = "FI-CHECK-1";
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.keys = &key;
    opts.key_count = 1;
    opts.clock_skew_seconds = 0;
    opts.clock_rollback_tolerance = 0;

    /* Baseline: the check succeeds and writes a high-water mark. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    CHECK_INT(info.store_available, 1);

    /* Failing the high-water-mark write fails the whole check: the clock
     * protection must not silently degrade. */
    nl_test_store_file_path(app, "clock.bin", clock_path, sizeof(clock_path));
    nl_fi_path_filter(clock_path);
    nl_fi_fail_once(NL_FI_WRITE, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000015, &info), NL_E_IO);

    nl_fi_reset();
    nl_test_anchor_clear(app);
    {
        nl_store *store = NULL;
        CHECK_STATUS(nl_store_open(&store, app), NL_OK);
        CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
        nl_store_close(store);
    }

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
    nl_fi_reset();
#endif
}
