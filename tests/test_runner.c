/*
 * NodeLock - test runner.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    {"crl_roundtrip", test_crl_roundtrip},
    {"crl_growth", test_crl_growth},
    {"crl_errors", test_crl_errors},
    {"crl_payload_errors", test_crl_payload_errors},
    {"keypair_roundtrip", test_keypair_roundtrip},
    {"keypair_encrypted", test_keypair_encrypted},
    {"keypair_errors", test_keypair_errors},
    {"issue_terms_errors", test_issue_terms_errors},
    {"store_license", test_store_license},
    {"store_clock", test_store_clock},
    {"store_errors", test_store_errors},
    {"store_clock_malformed", test_store_clock_malformed},
    {"platform_machine", test_platform_machine},
    {"platform_files", test_platform_files},
    {"platform_protect", test_platform_protect},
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
    {"fault_api", test_fault_api},
    {"fault_random", test_fault_random},
    {"fault_files", test_fault_files},
    {"fault_vfs", test_fault_vfs},
    {"fault_tpm", test_fault_tpm},
    {"fault_store", test_fault_store},
    {"fault_machine", test_fault_machine},
};

int main(int argc, char **argv) {
    size_t i;
    int ran = 0;
    const char *filter = argc > 1 ? argv[1] : NULL;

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
