/*
 * NodeLock - test runner.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"
#include "platform/fault_inject.h"
#include "platform/platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#endif

static void nl_test_anchor_clear_os(const char *app_name) {
#if defined(_WIN32)
    char key[256];
    if (app_name == NULL) {
        return;
    }
    snprintf(key, sizeof(key), "Software\\NodeLock\\Anchor\\%s", app_name);
    RegDeleteTreeA(HKEY_CURRENT_USER, key);
#else
    const char *base = getenv("XDG_CONFIG_HOME");
    char path[1100];
    if (app_name == NULL) {
        return;
    }
    if (base == NULL || base[0] == '\0') {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] == '\0') {
            return;
        }
        snprintf(path, sizeof(path), "%s/.config/nodelock/%s/anchor", home,
                 app_name);
    } else {
        snprintf(path, sizeof(path), "%s/nodelock/%s/anchor", base, app_name);
    }
    remove(path);
#endif
}

void nl_test_anchor_clear_local(const char *app_name) {
    nl_test_anchor_clear_os(app_name);
}

void nl_test_anchor_clear(const char *app_name) {
    nl_test_anchor_clear_os(app_name);
#ifdef NODELOCK_FAULT_INJECTION
    /* Keep the mock in sync even when the TPM probe is currently forced off. */
    nl_fi_tpm_nv_clear_app(app_name);
#endif
    (void)nl_platform_nv_anchor_reset(app_name);
}

int nl_test_failures = 0;
int nl_test_checks = 0;
const char *nl_test_current = "";

void nl_test_fail(const char *file, int line, const char *fmt, ...) {
    va_list ap;
    nl_test_failures++;
    fprintf(stderr, "  FAIL %s:%d (%s): ", file, line, nl_test_current);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

void nl_test_begin(const char *name) { nl_test_current = name; }

typedef void (*test_fn)(void);

typedef struct test_case {
    const char *name;
    test_fn fn;
} test_case;

static const test_case tests[] = {
    {"tlv_roundtrip", test_tlv_roundtrip},
    {"tlv_rejects", test_tlv_rejects},
    {"base64_roundtrip", test_base64_roundtrip},
    {"base64_rejects", test_base64_rejects},
    {"hex_and_numbers", test_hex_and_numbers},
    {"dates", test_dates},
    {"app_name", test_app_name},
    {"clock_apply", test_clock_apply},
    {"license_encode_decode", test_license_encode_decode},
    {"key_text", test_key_text},
    {"public_key_file", test_public_key_file},
    {"key_pin", test_key_pin},
    {"node_roundtrip", test_node_roundtrip},
    {"node_rejects", test_node_rejects},
    {"node_file", test_node_file},
    {"license_happy", test_license_happy},
    {"license_signature_errors", test_license_signature_errors},
    {"license_time_errors", test_license_time_errors},
    {"license_features_versions", test_license_features_versions},
    {"license_policies", test_license_policies},
    {"license_formats", test_license_formats},
    {"license_vm", test_license_vm},
    {"license_crl", test_license_crl},
    {"license_check_store", test_license_check_store},
    {"license_product_pin", test_license_product_pin},
    {"license_opts", test_license_opts},
    {"license_strong", test_license_strong},
    {"license_vm_direction", test_license_vm_direction},
    {"license_crl_rollback", test_license_crl_rollback},
    {"license_tamper", test_license_tamper},
    {"security_store_fail_closed", test_security_store_fail_closed},
    {"security_path_traversal", test_security_path_traversal},
    {"security_null_keys", test_security_null_keys},
    {"security_caller_time", test_security_caller_time},
    {"security_crl_omission", test_security_crl_omission},
    {"security_unpinned_key", test_security_unpinned_key},
    {"security_forged_key", test_security_forged_key},
    {"security_debug_flags", test_security_debug_flags},
    {"security_clock_reset_limitation", test_security_clock_reset_limitation},
    {"crl_roundtrip", test_crl_roundtrip},
    {"crl_growth", test_crl_growth},
    {"crl_errors", test_crl_errors},
    {"crl_payload_errors", test_crl_payload_errors},
    {"keypair_roundtrip", test_keypair_roundtrip},
    {"keypair_encrypted", test_keypair_encrypted},
    {"keypair_errors", test_keypair_errors},
    {"issue_terms_errors", test_issue_terms_errors},
    {"password_read_line", test_password_read_line},
    {"store_license", test_store_license},
    {"store_clock", test_store_clock},
    {"store_errors", test_store_errors},
    {"store_clock_malformed", test_store_clock_malformed},
    {"store_anchor", test_store_anchor},
    {"store_crl_pin", test_store_crl_pin},
    {"store_nv_anchor", test_store_nv_anchor},
    {"platform_machine", test_platform_machine},
    {"platform_files", test_platform_files},
    {"platform_protect", test_platform_protect},
    {"platform_tpm_required", test_platform_tpm_required},
    {"platform_anchor", test_platform_anchor},
    {"windows_fi_platform", test_windows_fi_platform},
    {"windows_fi_tpm", test_windows_fi_tpm},
    {"windows_fi_tbs_nv", test_windows_fi_tbs_nv},
    {"mcdc_base64", test_mcdc_base64},
    {"mcdc_tlv", test_mcdc_tlv},
    {"mcdc_policy", test_mcdc_policy},
    {"mcdc_clock", test_mcdc_clock},
    {"mcdc_time", test_mcdc_time},
    {"mcdc_version", test_mcdc_version},
    {"mcdc_util_more", test_mcdc_util_more},
    {"mcdc_key_more", test_mcdc_key_more},
    {"mcdc_fingerprint_more", test_mcdc_fingerprint_more},
    {"mcdc_binding", test_mcdc_binding},
    {"mcdc_request", test_mcdc_request},
    {"mcdc_crl_more", test_mcdc_crl_more},
    {"mcdc_license_parse", test_mcdc_license_parse},
    {"mcdc_round2", test_mcdc_round2},
    {"mcdc_r3_fault_api", test_mcdc_r3_fault_api},
    {"mcdc_r3_random_chain", test_mcdc_r3_random_chain},
    {"mcdc_r3_terms_guard", test_mcdc_r3_terms_guard},
    {"mcdc_r3_date_bounds", test_mcdc_r3_date_bounds},
    {"mcdc_r3_base64_guard", test_mcdc_r3_base64_guard},
    {"mcdc_r3_tpm_kind", test_mcdc_r3_tpm_kind},
    {"mcdc_r3_urandom_fallback", test_mcdc_r3_urandom_fallback},
    {"mcdc_r3_io_faults", test_mcdc_r3_io_faults},
    {"mcdc_r3_snprintf", test_mcdc_r3_snprintf},
    {"mcdc_r3_long_paths", test_mcdc_r3_long_paths},
    {"mcdc_r3_cpu_vm", test_mcdc_r3_cpu_vm},
    {"mcdc_r3_cpuinfo", test_mcdc_r3_cpuinfo},
    {"mcdc_r3_machine_id_nul", test_mcdc_r3_machine_id_nul},
    {"mcdc_r3_license_tags", test_mcdc_r3_license_tags},
    {"mcdc_r3_store_records", test_mcdc_r3_store_records},
    {"mcdc_r3_license_opts", test_mcdc_r3_license_opts},
    {"mcdc_r3_shared_fi", test_mcdc_r3_shared_fi},
    {"fault_api", test_fault_api},
    {"fault_random", test_fault_random},
    {"fault_files", test_fault_files},
    {"fault_vfs", test_fault_vfs},
    {"fault_tpm", test_fault_tpm},
    {"fault_store", test_fault_store},
    {"fault_nv", test_fault_nv},
    {"fault_tbs_mock", test_fault_tbs_mock},
    {"fault_machine", test_fault_machine},
    {"fault_check", test_fault_check},
    {"tpm_real", test_tpm_real},
};

int main(int argc, char **argv) {
    size_t i;
    int ran = 0;
    const char *filter = argc > 1 ? argv[1] : NULL;

#if !defined(_WIN32)
    /* Keep test anchor records out of the developer's real config dir. */
    setenv("XDG_CONFIG_HOME", "/tmp/nodelock-test-config", 1);
#endif
    if (nl_init() != NL_OK) {
        fprintf(stderr, "nl_init failed\n");
        return 2;
    }
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
        int before;
        if (filter != NULL && strstr(tests[i].name, filter) == NULL) {
            continue;
        }
        before = nl_test_failures;
        printf("[ RUN  ] %s\n", tests[i].name);
        fflush(stdout);
        nl_test_begin(tests[i].name);
        tests[i].fn();
        if (nl_test_failures == before) {
            printf("[  OK  ] %s\n", tests[i].name);
        } else {
            printf("[ FAIL ] %s (%d failures)\n", tests[i].name,
                   nl_test_failures - before);
        }
        ran++;
    }
    printf("\n%d test(s), %d check(s), %d failure(s)\n", ran, nl_test_checks,
           nl_test_failures);
    return nl_test_failures == 0 ? 0 : 1;
}
