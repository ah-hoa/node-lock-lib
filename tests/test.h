/*
 * NodeLock - test harness and helpers.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_TEST_H
#define NODELOCK_TEST_H

#include "nodelock/nodelock.h"
#include "nodelock/nodelock_node.h"
#include "nodelock/nodelock_sign.h"
#include "core/nodelock_internal.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int nl_test_failures;
extern int nl_test_checks;
extern const char *nl_test_current;

void nl_test_fail(const char *file, int line, const char *fmt, ...);
void nl_test_begin(const char *name);

#define CHECK(cond)                                                            \
    do {                                                                       \
        nl_test_checks++;                                                      \
        if (!(cond)) {                                                         \
            nl_test_fail(__FILE__, __LINE__, "CHECK failed: %s", #cond);       \
        }                                                                      \
    } while (0)

#define CHECK_MSG(cond, ...)                                                   \
    do {                                                                       \
        nl_test_checks++;                                                      \
        if (!(cond)) {                                                         \
            nl_test_fail(__FILE__, __LINE__, __VA_ARGS__);                     \
        }                                                                      \
    } while (0)

#define CHECK_INT(actual, expected)                                            \
    do {                                                                       \
        long long a_ = (long long)(actual);                                    \
        long long e_ = (long long)(expected);                                  \
        nl_test_checks++;                                                      \
        if (a_ != e_) {                                                        \
            nl_test_fail(__FILE__, __LINE__,                                   \
                         "%s == %s failed: %lld != %lld", #actual, #expected,  \
                         a_, e_);                                              \
        }                                                                      \
    } while (0)

#define CHECK_STATUS(expr, expected)                                           \
    do {                                                                       \
        nl_status s_ = (expr);                                                 \
        nl_test_checks++;                                                      \
        if (s_ != (expected)) {                                                \
            nl_test_fail(__FILE__, __LINE__, "%s: got %s, want %s", #expr,     \
                         nl_status_string(s_),                                 \
                         nl_status_string((nl_status)(expected)));             \
        }                                                                      \
    } while (0)

/* ------------------------------------------------------------------ */
/* Shared fixtures                                                    */
/* ------------------------------------------------------------------ */

void nl_test_make_machine(nl_machine *machine);
void nl_test_make_machine_ex(nl_machine *machine, const char *a,
                             const char *b, const char *c);
void nl_test_make_request(const nl_machine *machine, nl_node_request *request);
void nl_test_default_terms(nl_issue_terms *terms, const char *product,
                           const char *const *features,
                           size_t feature_count);
nl_status nl_test_issue(const nl_keypair *keypair,
                        const nl_node_request *request,
                        const nl_issue_terms *terms, char *text,
                        size_t text_cap, size_t *text_len,
                        uint8_t **binary, size_t *binary_len);
char *nl_test_temp_path(const char *name);
void nl_test_remove(const char *path);

/* Fill @p out with the full path of @p name inside the store directory of
 * @p app (i.e. the file the library's internal APIs use). */
void nl_test_store_file_path(const char *app, const char *name, char *out,
                             size_t cap);

/* Remove the platform anchor record (registry/file) for an application so
 * anchoring tests start from a clean state.  Also drops the TPM NV index (or
 * its fault-injection mock), so use nl_test_anchor_clear_local() when a test
 * deliberately wants to model deletion of *local* state only.  Safe on any
 * app name. */
void nl_test_anchor_clear(const char *app_name);
/* Remove only the file/registry anchor, leaving the TPM NV anchor intact. */
void nl_test_anchor_clear_local(const char *app_name);

/* ------------------------------------------------------------------ */
/* Test registry                                                      */
/* ------------------------------------------------------------------ */

void test_tlv_roundtrip(void);
void test_tlv_rejects(void);
void test_base64_roundtrip(void);
void test_base64_rejects(void);
void test_hex_and_numbers(void);
void test_dates(void);
void test_app_name(void);
void test_clock_apply(void);
void test_license_encode_decode(void);

void test_key_text(void);
void test_public_key_file(void);
void test_key_pin(void);

void test_node_roundtrip(void);
void test_node_rejects(void);
void test_node_file(void);

void test_license_happy(void);
void test_license_signature_errors(void);
void test_license_time_errors(void);
void test_license_features_versions(void);
void test_license_policies(void);
void test_license_formats(void);
void test_license_vm(void);
void test_license_crl(void);
void test_license_check_store(void);
void test_license_product_pin(void);
void test_license_opts(void);
void test_license_strong(void);
void test_license_vm_direction(void);
void test_license_crl_rollback(void);
void test_license_tamper(void);

void test_security_store_fail_closed(void);
void test_security_path_traversal(void);
void test_security_null_keys(void);
void test_security_caller_time(void);
void test_security_crl_omission(void);
void test_security_unpinned_key(void);
void test_security_forged_key(void);
void test_security_debug_flags(void);
void test_security_clock_reset_limitation(void);

void test_crl_roundtrip(void);
void test_crl_growth(void);
void test_crl_errors(void);
void test_crl_payload_errors(void);

void test_keypair_roundtrip(void);
void test_keypair_encrypted(void);
void test_keypair_errors(void);
void test_issue_terms_errors(void);
void test_password_read_line(void);

void test_store_license(void);
void test_store_clock(void);
void test_store_errors(void);
void test_store_clock_malformed(void);
void test_store_anchor(void);
void test_store_crl_pin(void);
void test_store_nv_anchor(void);

void test_platform_machine(void);
void test_platform_files(void);
void test_platform_protect(void);
void test_platform_tpm_required(void);
void test_platform_anchor(void);
void test_windows_fi_platform(void);
void test_windows_fi_tpm(void);
void test_windows_fi_tbs_nv(void);

void test_mcdc_base64(void);
void test_mcdc_tlv(void);
void test_mcdc_policy(void);
void test_mcdc_clock(void);
void test_mcdc_time(void);
void test_mcdc_version(void);

void test_mcdc_util_more(void);
void test_mcdc_key_more(void);
void test_mcdc_fingerprint_more(void);
void test_mcdc_binding(void);
void test_mcdc_request(void);
void test_mcdc_crl_more(void);
void test_mcdc_license_parse(void);
void test_mcdc_round2(void);

void test_mcdc_r3_fault_api(void);
void test_mcdc_r3_random_chain(void);
void test_mcdc_r3_terms_guard(void);
void test_mcdc_r3_date_bounds(void);
void test_mcdc_r3_base64_guard(void);
void test_mcdc_r3_tpm_kind(void);
void test_mcdc_r3_urandom_fallback(void);
void test_mcdc_r3_io_faults(void);
void test_mcdc_r3_snprintf(void);
void test_mcdc_r3_long_paths(void);
void test_mcdc_r3_cpu_vm(void);
void test_mcdc_r3_cpuinfo(void);
void test_mcdc_r3_machine_id_nul(void);
void test_mcdc_r3_license_tags(void);
void test_mcdc_r3_store_records(void);
void test_mcdc_r3_license_opts(void);
void test_mcdc_r3_shared_fi(void);

void test_fault_api(void);
void test_fault_random(void);
void test_fault_files(void);
void test_fault_vfs(void);
void test_fault_tpm(void);
void test_fault_store(void);
void test_fault_nv(void);
void test_fault_tbs_mock(void);
void test_fault_machine(void);
void test_fault_check(void);

void test_tpm_real(void);

#endif /* NODELOCK_TEST_H */
