/*
 * NodeLock - test-only fault injection and virtual file system.
 *
 * These hooks exist only when NODELOCK_FAULT_INJECTION is defined (CMake
 * option NODELOCK_FAULT_INJECTION, default OFF).  Production builds contain
 * no fault-injection code.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_FAULT_INJECT_H
#define NODELOCK_FAULT_INJECT_H

#include <stddef.h>
#include <stdint.h>

#ifdef NODELOCK_FAULT_INJECTION

#ifdef __cplusplus
extern "C" {
#endif

typedef enum nl_fi_op {
    NL_FI_OPEN = 0,
    NL_FI_READ,
    NL_FI_WRITE,
    NL_FI_FSTAT,
    NL_FI_FSYNC,
    NL_FI_CLOSE,
    NL_FI_RENAME,
    NL_FI_UNLINK,
    NL_FI_MKDIR,
    NL_FI_FOPEN,
    NL_FI_RANDOM,
    NL_FI_GETRANDOM,
    NL_FI_TPM_EK,
    NL_FI_TPM_SEAL,
    NL_FI_TPM_UNSEAL,
    NL_FI_TPM_NV_READ,
    NL_FI_TPM_NV_WRITE,
    NL_FI_SNPRINTF,
    NL_FI_SNPRINTF_TRUNC,
    NL_FI_READ_ZERO,
    NL_FI_WRITE_ZERO,
    /* Windows platform and CNG/TPM seams.  These are separate from the
     * POSIX file operations above so tests can target the exact API call
     * without disturbing the surrounding file path. */
    NL_FI_WIN_REG,
    NL_FI_WIN_FIRMWARE,
    NL_FI_WIN_READFILE,
    NL_FI_WIN_READFILE_SHORT,
    NL_FI_WIN_WRITEFILE,
    NL_FI_WIN_WRITEFILE_SHORT,
    NL_FI_WIN_FLUSH,
    NL_FI_WIN_NCRYPT_OPEN,
    NL_FI_WIN_NCRYPT_PROPERTY,
    NL_FI_WIN_NCRYPT_KEY,
    NL_FI_WIN_NCRYPT_ENCRYPT,
    NL_FI_WIN_NCRYPT_DECRYPT,
    NL_FI_OP_COUNT
} nl_fi_op;

/* snprintf wrapper used by the NL_SNPRINTF macro below: it lets tests
 * force the "encoding error" result (-1) or a truncation report (a
 * would-be length larger than the destination), neither of which the C
 * library produces for the format strings the library uses. */
int nl_fi_snprintf_result(int n);

/* Clear all rules, the path filter, the time override and the virtual files. */
void nl_fi_reset(void);

/* Make the next `count` calls to op fail.  count < 0 means every call.
 * errno_value is used by the POSIX layer; pass 0 for the default (EIO). */
void nl_fi_fail(nl_fi_op op, int errno_value, int count);
void nl_fi_fail_once(nl_fi_op op, int errno_value);

/* Fail only the `occurrence`-th call to op (1-based) counted from the
 * moment the rule is set, regardless of what the ordinary fail rules do.
 * Useful for covering a specific short-circuit leg (e.g. the second random
 * draw in a chain).  occurrence <= 0 is ignored.  The rule fires at most
 * once; nl_fi_reset() clears it. */
void nl_fi_fail_at(nl_fi_op op, int errno_value, int occurrence);

/* Return EINTR from the next `count` calls before normal behaviour resumes. */
void nl_fi_eintr(nl_fi_op op, int count);

/* Restrict file-operation faults to paths containing `substring`.
 * NULL or "" removes the filter. */
void nl_fi_path_filter(const char *substring);

/* Force nl_platform_time_unix() to return a fixed value. */
void nl_fi_set_time(int64_t unix_seconds);
void nl_fi_clear_time(void);

/* Force nl_platform_tpm_available(): -1 restores the real probe. */
void nl_fi_set_tpm_available(int available);

/* Force nl_platform_cpu_hypervisor() on Linux x86: -1 restores the real
 * CPUID probe, 0 forces "no hypervisor", 1 forces "hypervisor present". */
void nl_fi_set_cpu_hypervisor(int value);

/* Virtual files override nl_platform_read_file(), the Linux small-file reader,
 * and fopen() in the Linux machine collector.  add_file copies the data. */
int nl_fi_add_file(const char *path, const void *data, size_t len);
/* Make a virtual path fail with the given nl_status (e.g. NL_E_IO). */
int nl_fi_add_file_error(const char *path, int status);
void nl_fi_clear_files(void);

/* --- platform-layer helpers ------------------------------------------ */

/* 1 when a call to op (optionally for path) should fail.  Consumes one
 * occurrence for finite rules. */
int nl_fi_should_fail(nl_fi_op op, const char *path);
int nl_fi_should_eintr(nl_fi_op op);
int nl_fi_errno_value(nl_fi_op op, int fallback);

int nl_fi_time_is_set(void);
int64_t nl_fi_time_value(void);
int nl_fi_tpm_override(void); /* -1 real probe, otherwise forced value */
int nl_fi_cpu_override(void); /* -1 real probe, otherwise forced value */

/* 1 when the path is overridden.  *status is 0 for a successful virtual file
 * or the nl_status the caller should return. */
int nl_fi_file_lookup(const char *path, const uint8_t **data, size_t *len,
                      int *status);

/* Fake TPM backend used when the availability probe is forced to 1. */
int nl_fi_tpm_available_value(void);
int nl_fi_tpm_kind_fake(char *out, size_t out_cap);
int nl_fi_tpm_ek_hash_fake(uint8_t out[32]);
int nl_fi_tpm_seal_fake(const uint8_t *data, size_t len, uint8_t **out,
                        size_t *out_len);
int nl_fi_tpm_unseal_fake(const uint8_t *data, size_t len, uint8_t **out,
                          size_t *out_len);

/* In-memory TPM NV index used when the TPM probe is forced to 1.  The blob is
 * passed through unchanged: the shared table format lives in nv_anchor.c, so
 * tests exercise the same encode/decode path as a real TPM. */
int nl_fi_tpm_nv_read_fake(const char *app_name, uint8_t *out, size_t cap,
                           size_t *out_len, int *found);
int nl_fi_tpm_nv_write_fake(const char *app_name, const uint8_t *data,
                            size_t len);
int nl_fi_tpm_nv_reset_fake(const char *app_name);
/* Replace an app's raw NV blob without going through the write hook.  Used to
 * feed malformed tables to the decoder. */
int nl_fi_tpm_nv_set(const char *app_name, const void *data, size_t len);
/* Drop one app's fake NV state (or every app's) without touching fault rules.
 * Tests that simulate deletion of *local* state must not call this. */
void nl_fi_tpm_nv_clear_app(const char *app_name);
void nl_fi_tpm_nv_clear_all(void);

#if defined(__linux__)
/* Direct access to the Linux small-file reader's real-file trimming path. */
int nl_fi_linux_read_small(const char *path, char *out, size_t cap);

/* Classify a TPM NV response code with the Linux backend's auth-error helper. */
int nl_fi_tpm_nv_test_auth_error(uint32_t rc);

/* Define an NV index whose data size is not the anchor blob size. */
int nl_fi_tpm_nv_seed_wrong_size(const char *app_name);
#endif

#if defined(_WIN32)
/* --- Windows platform seams ------------------------------------------ */

/* Override a registry string read by value name.  value == NULL forces the
 * read to fail; any other string is returned verbatim. */
void nl_fi_win_reg_set(const char *value_name, const char *value);
void nl_fi_win_reg_clear(void);
/* 0 = no override, 1 = force failure, 2 = return *value. */
int nl_fi_win_reg_lookup(const char *value_name, const char **value);

/* Replace the SMBIOS firmware table seen by the machine collector. */
void nl_fi_win_firmware_set(const void *data, size_t len);
void nl_fi_win_firmware_clear(void);
int nl_fi_win_firmware_lookup(const uint8_t **data, size_t *len);

/* Drive the CNG platform provider without a real TPM.  When enabled the
 * TPM layer uses fake provider/key handles and answers property/decrypt
 * queries from the injected blobs below. */
void nl_fi_win_ncrypt_mock(int enabled);
int nl_fi_win_ncrypt_mock_enabled(void);

void nl_fi_win_ncrypt_property_set(const void *data, size_t len);
void nl_fi_win_ncrypt_property_clear(void);
int nl_fi_win_ncrypt_property_lookup(const uint8_t **data, size_t *len);

void nl_fi_win_ncrypt_encrypt_set(const void *data, size_t len);
void nl_fi_win_ncrypt_encrypt_clear(void);
int nl_fi_win_ncrypt_encrypt_lookup(const uint8_t **data, size_t *len);

void nl_fi_win_ncrypt_decrypt_set(const void *data, size_t len);
void nl_fi_win_ncrypt_decrypt_clear(void);
int nl_fi_win_ncrypt_decrypt_lookup(const uint8_t **data, size_t *len);

/* Direct access to the Windows TPM helpers' pure decision logic. */
int nl_fi_tpm_test_header_ok(const void *in, size_t len, size_t *payload_len);
void nl_fi_tpm_test_wide(const char *in, void *out, size_t out_cap);
int nl_fi_tpm_test_kind(const void *buf, size_t size, char *out, size_t out_cap);

/* --- Windows TBS raw-command seam ------------------------------------ */

/* Route the raw TPM 2.0 NV path through the in-memory TBS mock instead of
 * Tbsip_Submit_Command/Tbsi_Context_Create.  While enabled the TPM NV entry
 * points use the raw command layer even if the availability probe is forced
 * to the fake backend.  nl_fi_reset() disables the mock and drops its state. */
void nl_fi_tbs_mock(int enabled);
int nl_fi_tbs_mock_enabled(void);

/* Used by nl_tbs_call(): return 1 after writing a response (and updating
 * *resp_len), 0 to simulate a TBS transport failure. */
int nl_fi_tbs_submit(const void *cmd, size_t cmd_len, void *resp,
                     size_t *resp_len);

/* Make the next `count` submits fail at the TBS layer (count < 0: all). */
void nl_fi_tbs_fail(int count);
/* Script the next submits, in order: pass one through to the emulated NV
 * index, answer with a bare TPM response code, return raw bytes verbatim
 * (for malformed envelopes/public areas), or fail at the TBS layer. */
int nl_fi_tbs_schedule_pass(void);
int nl_fi_tbs_schedule_rc(uint32_t rc);
int nl_fi_tbs_schedule_raw(const void *data, size_t len);
int nl_fi_tbs_schedule_fail(void);
/* Owner authorization reported to the raw path; empty by default. */
int nl_fi_tbs_owner_auth_set(const void *data, size_t len);
uint16_t nl_fi_tbs_owner_auth(uint8_t *out, size_t cap);
/* Seed the emulated NV index for `app_name` without a define/write cycle. */
int nl_fi_tbs_nv_seed(const char *app_name, const void *data, size_t len);
#endif /* _WIN32 */

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_FAULT_INJECTION */

/* Wrap snprintf so tests can inject its failure modes (encoding error,
 * truncation report).  Production builds (NODELOCK_FAULT_INJECTION
 * undefined) expand to plain snprintf. */
#ifdef NODELOCK_FAULT_INJECTION
#define NL_SNPRINTF(...) nl_fi_snprintf_result(snprintf(__VA_ARGS__))
#else
#define NL_SNPRINTF(...) snprintf(__VA_ARGS__)
#endif

#endif /* NODELOCK_FAULT_INJECT_H */
