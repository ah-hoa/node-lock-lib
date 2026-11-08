/*
 * NodeLock - license parsing, verification and checking tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define FIXTURE_KID 55u

typedef struct license_fixture {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_node_request request;
    nl_issue_terms terms;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len;
    uint8_t *binary;
    size_t binary_len;
} license_fixture;

static const char *const fixture_features[] = {"pro", "plus"};

static void make_opts(nl_verify_options *opts, const nl_key *key,
                      uint32_t flags) {
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
    opts->keys = key;
    opts->key_count = key == NULL ? 0 : 1;
    opts->flags = flags;
    opts->clock_skew_seconds = 0;
    opts->clock_rollback_tolerance = 0;
}

static void fixture_init(license_fixture *f) {
    memset(f, 0, sizeof(*f));
    CHECK_STATUS(nl_keypair_generate(&f->keypair, FIXTURE_KID), NL_OK);
    CHECK_STATUS(nl_keypair_public(&f->keypair, &f->key), NL_OK);
    nl_test_make_machine(&f->machine);
    nl_test_make_request(&f->machine, &f->request);
    nl_test_default_terms(&f->terms, "demo-product", fixture_features, 2);
    f->terms.license_id = "LIC-FIXTURE-1";
    f->terms.max_version = 9;
    f->terms.serial = 1234;
    nl_free(f->binary);
    f->binary = NULL;
    f->binary_len = 0;
    CHECK_STATUS(nl_test_issue(&f->keypair, &f->request, &f->terms, f->text,
                               sizeof(f->text), &f->text_len, &f->binary,
                               &f->binary_len),
                 NL_OK);
}

static void fixture_free(license_fixture *f) {
    nl_free(f->binary);
    f->binary = NULL;
    nl_keypair_free(&f->keypair);
    nl_machine_release(&f->machine);
}

static nl_status issue_for(const nl_keypair *keypair, const nl_machine *machine,
                           const nl_issue_terms *terms, char *text,
                           size_t text_cap, size_t *text_len) {
    nl_node_request request;
    nl_test_make_request(machine, &request);
    return nl_issue_to_text(keypair, &request, terms, text, text_cap,
                            text_len);
}

void test_license_happy(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license *from_binary = NULL;
    nl_license *from_file = NULL;
    nl_license_info info;
    nl_license_info checked;
    char *path = nl_test_temp_path("license.bin");

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);

    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK(license != NULL);
    CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);
    CHECK_INT(info.format_version, 1);
    CHECK_INT(info.key_id, FIXTURE_KID);
    CHECK(strcmp(info.license_id, "LIC-FIXTURE-1") == 0);
    CHECK(strcmp(info.product_id, "demo-product") == 0);
    CHECK_INT(info.issued_at, 1700000000);
    CHECK_INT(info.not_before, 1700000000);
    CHECK_INT(info.expires_at, 0);
    CHECK_INT(info.perpetual, 1);
    CHECK_INT(info.grace_days, 0);
    CHECK_INT(info.max_version, 9);
    CHECK_INT(info.serial, 1234);
    CHECK_INT(info.feature_count, 2);
    CHECK(strcmp(info.features[0], "pro") == 0);
    CHECK(strcmp(info.features[1], "plus") == 0);
    CHECK_INT(info.signature_verified, 1);
    CHECK_INT(info.fingerprint_policy, NL_FP_POLICY_N_OF_M);
    CHECK_INT(info.required_parts, 2);

    memset(&checked, 0, sizeof(checked));
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700000001, &opts,
                                  &checked),
                 NL_OK);
    CHECK_INT(checked.node_matched, 1);
    CHECK_INT(checked.matched_parts, 3);
    CHECK_INT(checked.required_parts, 2);
    CHECK_INT(checked.signature_verified, 1);

    /* The same license must verify from the binary representation. */
    CHECK_STATUS(nl_license_parse(f.binary, f.binary_len, &opts, &from_binary),
                 NL_OK);
    {
        nl_license_info binfo;
        CHECK_STATUS(nl_license_info_copy(from_binary, &binfo), NL_OK);
        CHECK(strcmp(binfo.license_id, info.license_id) == 0);
        CHECK_INT(binfo.feature_count, 2);
    }

    /* ... and from a file, including a binary file whose last signature byte
     * might look like whitespace. */
    nl_test_remove(path);
    CHECK_STATUS(nl_platform_write_file(path, f.binary, f.binary_len), NL_OK);
    CHECK_STATUS(nl_license_load_file(path, &opts, &from_file), NL_OK);
    nl_test_remove(path);
    {
        nl_license_info finfo;
        CHECK_STATUS(nl_license_info_copy(from_file, &finfo), NL_OK);
        CHECK(strcmp(finfo.license_id, info.license_id) == 0);
    }

    /* Text check convenience path. */
    memset(&checked, 0, sizeof(checked));
    CHECK_STATUS(nl_license_check_text(f.text, &f.machine, 1700000001, &opts,
                                       &checked),
                 NL_OK);
    CHECK_INT(checked.matched_parts, 3);

    nl_license_free(from_file);
    nl_license_free(from_binary);
    nl_license_free(license);
    fixture_free(&f);
}

void test_license_signature_errors(void) {
    license_fixture f;
    nl_keypair other;
    nl_keypair other_kid;
    nl_key other_public;
    nl_key other_kid_public;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;
    char tampered[NL_MAX_TEXT_BYTES];
    const char *dot1;
    const char *dot2;
    size_t pos;
    uint8_t *blob;
    size_t blob_len;

    fixture_init(&f);
    memset(&other, 0, sizeof(other));
    memset(&other_kid, 0, sizeof(other_kid));

    /* Same key id, different key material. */
    CHECK_STATUS(nl_keypair_generate(&other, FIXTURE_KID), NL_OK);
    CHECK_STATUS(nl_keypair_public(&other, &other_public), NL_OK);
    make_opts(&opts, &other_public, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_BAD_SIGNATURE);
    CHECK(license == NULL);

    /* Unknown key id. */
    CHECK_STATUS(nl_keypair_generate(&other_kid, FIXTURE_KID + 1u), NL_OK);
    CHECK_STATUS(nl_keypair_public(&other_kid, &other_kid_public), NL_OK);
    make_opts(&opts, &other_kid_public, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_UNKNOWN_KID);

    /* Missing options entirely. */
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, NULL, &license),
                 NL_E_INVALID_ARGUMENT);

    /* Signature tampering.  Change a signature character inside a complete
     * base64 group so the text stays canonically decodable. */
    memcpy(tampered, f.text, f.text_len + 1u);
    dot1 = strchr(tampered, '.');
    CHECK(dot1 != NULL);
    dot2 = dot1 == NULL ? NULL : strchr(dot1 + 1, '.');
    CHECK(dot2 != NULL);
    pos = dot2 == NULL ? 0 : (size_t)(dot2 - tampered) + 1u;
    tampered[pos] = (tampered[pos] == 'A') ? 'B' : 'A';
    make_opts(&opts, &f.key, 0);
    CHECK_STATUS(nl_license_parse(tampered, f.text_len, &opts, &license),
                 NL_E_BAD_SIGNATURE);

    /* Signature tampering in the binary form. */
    blob = (uint8_t *)malloc(f.binary_len);
    CHECK(blob != NULL);
    if (blob != NULL) {
        memcpy(blob, f.binary, f.binary_len);
        blob_len = f.binary_len;
        blob[blob_len - 1u] ^= 0x01u;
        CHECK_STATUS(nl_license_parse(blob, blob_len, &opts, &license),
                     NL_E_BAD_SIGNATURE);
        free(blob);
    }

    /* No-signature mode still parses. */
    make_opts(&opts, NULL, NL_VERIFY_FLAG_NO_SIGNATURE);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);
    CHECK_INT(info.signature_verified, 0);
    nl_license_free(license);
    license = NULL;

    /* Prefix / length / binary structure errors. */
    CHECK_STATUS(nl_license_parse("NLL1.", 5, &opts, &license),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_parse("NOPE", 4, &opts, &license),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_parse("NLL1.abc", 8, &opts, &license),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_parse(f.binary, 8, &opts, &license),
                 NL_E_MALFORMED);
    blob = (uint8_t *)malloc(f.binary_len);
    CHECK(blob != NULL);
    if (blob != NULL) {
        memcpy(blob, f.binary, f.binary_len);
        blob[0] = 'X';
        CHECK_STATUS(nl_license_parse(blob, f.binary_len, &opts, &license),
                     NL_E_MALFORMED);
        memcpy(blob, f.binary, f.binary_len);
        nl_write_u32le(blob + 8u, 0xFFFFFFFFu);
        CHECK_STATUS(nl_license_parse(blob, f.binary_len, &opts, &license),
                     NL_E_MALFORMED);
        memcpy(blob, f.binary, f.binary_len);
        CHECK_STATUS(nl_license_parse(blob, f.binary_len - 1u, &opts, &license),
                     NL_E_MALFORMED);
        free(blob);
    }
    CHECK_STATUS(nl_license_parse(NULL, 10, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_parse(f.text, 0, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);

    nl_keypair_free(&other_kid);
    nl_keypair_free(&other);
    fixture_free(&f);
}

void test_license_time_errors(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);

    /* Perpetual licenses never expire. */
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, INT64_C(4102444800),
                                  &opts, &info),
                 NL_OK);
    nl_license_free(license);
    license = NULL;

    /* Finite validity plus grace. */
    f.terms.expires_at = 1700010000;
    f.terms.grace_days = 2;
    f.terms.max_version = 0;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &f.text_len, &f.binary,
                               &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1699999999, &opts,
                                  &info),
                 NL_E_NOT_YET_VALID);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700000000, &opts,
                                  &info),
                 NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700010000, &opts,
                                  &info),
                 NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine,
                                  1700010000 + 2 * 86400, &opts, &info),
                 NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine,
                                  1700010000 + 2 * 86400 + 1, &opts, &info),
                 NL_E_EXPIRED);
    CHECK_STATUS(nl_license_check(license, &f.machine, -1, &opts, &info),
                 NL_E_INVALID_ARGUMENT);
    nl_license_free(license);

    /* Clock skew lets a slightly early check pass. */
    opts.clock_skew_seconds = 30;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1699999970, &opts,
                                  &info),
                 NL_OK);
    nl_license_free(license);
    license = NULL;
    opts.clock_skew_seconds = 0;

    /* Expiry overflow must be reported as expired, never wrap around. */
    f.terms.expires_at = INT64_MAX;
    f.terms.grace_days = 1;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &f.text_len, &f.binary,
                               &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700000000, &opts,
                                  &info),
                 NL_E_EXPIRED);
    nl_license_free(license);

    CHECK_STATUS(nl_license_check(NULL, &f.machine, 1700000000, &opts, &info),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_check_text(NULL, &f.machine, 1700000000, &opts,
                                       &info),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_info_copy(NULL, &info), NL_E_INVALID_ARGUMENT);

    fixture_free(&f);
}

void test_license_features_versions(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);

    CHECK_INT(nl_feature_enabled(&info, "pro"), 1);
    CHECK_INT(nl_feature_enabled(&info, "plus"), 1);
    CHECK_INT(nl_feature_enabled(&info, "missing"), 0);
    CHECK_INT(nl_feature_enabled(&info, ""), 0);
    CHECK_INT(nl_feature_enabled(&info, NULL), 0);
    CHECK_INT(nl_feature_enabled(NULL, "pro"), 0);

    CHECK_INT(nl_version_allowed(&info, 1), 1);
    CHECK_INT(nl_version_allowed(&info, 9), 1);
    CHECK_INT(nl_version_allowed(&info, 10), 0);
    CHECK_INT(nl_version_allowed(&info, 0), 1);
    CHECK_INT(nl_version_allowed(NULL, 1), 0);

    info.max_version = 0;
    CHECK_INT(nl_version_allowed(&info, 0), 1);
    CHECK_INT(nl_version_allowed(&info, UINT32_MAX), 1);

    nl_license_free(license);
    fixture_free(&f);
}

void test_license_policies(void) {
    license_fixture f;
    nl_machine near;
    nl_machine far;
    nl_verify_options opts;
    nl_license *license = NULL;
    size_t len = 0;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);
    nl_test_make_machine_ex(&near, "machine-aaa", "uuid-bbb", "cpu-zzz");
    nl_test_make_machine_ex(&far, "machine-xxx", "uuid-yyy", "cpu-zzz");

    /* Strict needs every recorded part. */
    f.terms.policy = NL_FP_POLICY_STRICT;
    f.terms.required_parts = 0;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &len, &f.binary, &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700000001, &opts,
                                  NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_check(license, &near, 1700000001, &opts, NULL),
                 NL_E_NODE_MISMATCH);
    nl_license_free(license);
    license = NULL;

    /* Any accepts a single matching part. */
    f.terms.policy = NL_FP_POLICY_ANY;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &len, &f.binary, &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &near, 1700000001, &opts, NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_check(license, &far, 1700000001, &opts, NULL),
                 NL_E_NODE_MISMATCH);
    nl_license_free(license);
    license = NULL;

    /* n-of-m threshold. */
    f.terms.policy = NL_FP_POLICY_N_OF_M;
    f.terms.required_parts = 2;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &len, &f.binary, &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &near, 1700000001, &opts, NULL),
                 NL_OK);
    nl_license_free(license);
    license = NULL;

    f.terms.required_parts = 3;
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &len, &f.binary, &f.binary_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &near, 1700000001, &opts, NULL),
                 NL_E_NODE_MISMATCH);
    nl_license_free(license);

    fixture_free(&f);
}

void test_license_formats(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    char text[NL_MAX_TEXT_BYTES];
    uint8_t buf[512];
    size_t len = 0;
    char *path = nl_test_temp_path("license-text.txt");
    FILE *file;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);

    /* Text key written with CRLF and trailing spaces still loads. */
    nl_test_remove(path);
    file = fopen(path, "wb");
    CHECK(file != NULL);
    if (file != NULL) {
        fwrite(f.text, 1, f.text_len, file);
        fwrite("\r\n \t", 1, 4, file);
        fclose(file);
    }
    CHECK_STATUS(nl_license_load_file(path, &opts, &license), NL_OK);
    nl_license_free(license);
    license = NULL;
    nl_test_remove(path);

    /* Encoding is idempotent for text input. */
    CHECK_STATUS(nl_license_encode_text((const uint8_t *)f.text, f.text_len,
                                        text, sizeof(text), &len),
                 NL_OK);
    CHECK(strcmp(text, f.text) == 0);
    CHECK_INT(len, f.text_len);

    /* Decode then re-encode matches the original text. */
    CHECK_STATUS(nl_license_decode_text(f.text, buf, sizeof(buf), &len),
                 NL_OK);
    CHECK_INT(len, f.binary_len);
    CHECK(memcmp(buf, f.binary, f.binary_len) == 0);
    CHECK_STATUS(nl_license_encode_text(buf, len, text, sizeof(text), &len),
                 NL_OK);
    CHECK(strcmp(text, f.text) == 0);

    /* Buffer sizes and malformed text. */
    CHECK_STATUS(nl_license_encode_text((const uint8_t *)"x", 1, text,
                                        sizeof(text), &len),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_encode_text((const uint8_t *)f.text, f.text_len,
                                        text, 8, &len),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_license_decode_text(f.text, buf, 8, &len),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_license_decode_text("NLL1.bad", buf, sizeof(buf), &len),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_decode_text(NULL, buf, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_encode_text(NULL, 0, text, sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_encode_text((const uint8_t *)"x", 1, NULL,
                                        sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);

    /* Missing file. */
    CHECK_STATUS(nl_license_load_file(path, &opts, &license),
                 NL_E_NOT_FOUND);
    CHECK_STATUS(nl_license_load_file(NULL, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_load_file(path, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);

    fixture_free(&f);
}

void test_license_vm(void) {
    license_fixture f;
    nl_machine vm_machine;
    nl_machine plain_machine;
    nl_node_request vm_request;
    nl_verify_options opts;
    nl_license *license = NULL;
    size_t len = 0;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);

    plain_machine = f.machine;
    plain_machine.is_virtual_machine = 0;
    nl_test_make_machine(&vm_machine);
    vm_machine.is_virtual_machine = 1;
    CHECK_STATUS(nl_node_request_create(&vm_machine, f.request.salt,
                                        "demo-product", &vm_request),
                 NL_OK);
    CHECK_INT(vm_request.is_virtual_machine, 1);

    /* A license issued on a VM is usable on a VM. */
    CHECK_STATUS(nl_issue_to_text(&f.keypair, &vm_request, &f.terms, f.text,
                                  sizeof(f.text), &len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &vm_machine, 1700000001, &opts,
                                  NULL),
                 NL_OK);
    nl_license_free(license);
    license = NULL;

    /* A physical license seen from a VM is rejected unless explicitly allowed. */
    CHECK_STATUS(nl_issue_to_text(&f.keypair, &f.request, &f.terms, f.text,
                                  sizeof(f.text), &len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(f.text, len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &vm_machine, 1700000001, &opts,
                                  NULL),
                 NL_E_NODE_MISMATCH);
    opts.flags = NL_VERIFY_FLAG_ALLOW_VM_CHANGE;
    CHECK_STATUS(nl_license_check(license, &vm_machine, 1700000001, &opts,
                                  NULL),
                 NL_OK);
    nl_license_free(license);

    fixture_free(&f);
}

void test_license_crl(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_issue_terms terms;
    char license_text[NL_MAX_TEXT_BYTES];
    char crl_text[NL_MAX_TEXT_BYTES];
    const char *revoked_ids[2] = {"LIC-REVOKED", "LIC-OTHER"};
    size_t len = 0;
    nl_license_info info;

    fixture_init(&f);
    make_opts(&opts, &f.key, 0);

    nl_test_default_terms(&terms, "demo-product", fixture_features, 2);
    terms.license_id = "LIC-REVOKED";
    CHECK_STATUS(issue_for(&f.keypair, &f.machine, &terms, license_text,
                           sizeof(license_text), &len),
                 NL_OK);

    CHECK_STATUS(nl_crl_issue(&f.keypair, revoked_ids, 2, 1700000000, 0,
                              crl_text, sizeof(crl_text), &len),
                 NL_OK);
    opts.crl_data = (const uint8_t *)crl_text;
    opts.crl_len = strlen(crl_text);

    CHECK_STATUS(nl_license_check_text(license_text, &f.machine, 1700000001,
                                       &opts, &info),
                 NL_E_REVOKED);

    /* Move the license out of the revocation list. */
    terms.license_id = "LIC-FINE";
    CHECK_STATUS(issue_for(&f.keypair, &f.machine, &terms, license_text,
                           sizeof(license_text), &len),
                 NL_OK);
    CHECK_STATUS(nl_license_check_text(license_text, &f.machine, 1700000001,
                                       &opts, &info),
                 NL_OK);

    /* An expired CRL is treated as stale and ignored. */
    CHECK_STATUS(nl_crl_issue(&f.keypair, revoked_ids, 2, 1700000000,
                              1700003600, crl_text, sizeof(crl_text), &len),
                 NL_OK);
    opts.crl_data = (const uint8_t *)crl_text;
    opts.crl_len = strlen(crl_text);
    terms.license_id = "LIC-REVOKED";
    CHECK_STATUS(issue_for(&f.keypair, &f.machine, &terms, license_text,
                           sizeof(license_text), &len),
                 NL_OK);
    CHECK_STATUS(nl_license_check_text(license_text, &f.machine, 1700003601,
                                       &opts, &info),
                 NL_OK);

    /* A malformed CRL is surfaced as an error rather than ignored. */
    opts.crl_data = (const uint8_t *)"NLCRL1.bad";
    opts.crl_len = strlen("NLCRL1.bad");
    CHECK_STATUS(nl_license_check_text(license_text, &f.machine, 1700000001,
                                       &opts, &info),
                 NL_E_MALFORMED);

    /* A license with no CRL configured still checks. */
    opts.crl_data = NULL;
    opts.crl_len = 0;
    CHECK_STATUS(nl_license_check_text(license_text, &f.machine, 1700000001,
                                       &opts, &info),
                 NL_OK);

    fixture_free(&f);
}

void test_license_check_store(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_node_request request;
    nl_issue_terms terms;
    nl_verify_options opts;
    nl_license_info info;
    nl_store *store = NULL;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    char *path = nl_test_temp_path("mcdc-check-license.txt");

#if defined(_WIN32)
    {
        const char *base = getenv("TEMP");
        if (base == NULL || base[0] == '\0') {
            base = ".";
        }
        _putenv_s("ProgramData", base);
    }
#else
    {
        const char *base = getenv("TMPDIR");
        if (base == NULL || base[0] == '\0') {
            base = "/tmp";
        }
        setenv("XDG_DATA_HOME", base, 1);
    }
#endif

    /* Issue against the machine the checker will actually collect. */
    memset(&keypair, 0, sizeof(keypair));
    CHECK_STATUS(nl_keypair_generate(&keypair, 222), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, "nl-mcdc-check", NULL, 0);
    terms.license_id = "MCDC-CHECK-1";
    terms.serial = 11;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    make_opts(&opts, &key, 0);

    /* Start from a clean clock record for this product. */
    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;

    /* First check stores the high-water mark. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    CHECK_INT(info.store_available, 1);
    CHECK_INT(info.clock_rollback_detected, 0);

    /* A backwards jump is only reported when strict mode is off. */
    opts.flags = 0;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check(text, &opts, 1700000005, &info), NL_OK);
    CHECK_INT(info.clock_rollback_detected, 1);
    CHECK_INT(info.store_available, 1);

    /* A backwards jump is fatal in strict mode. */
    opts.flags = NL_VERIFY_FLAG_STRICT_CLOCK;
    CHECK_STATUS(nl_check(text, &opts, 1700000005, &info),
                 NL_E_CLOCK_ROLLBACK);

    /* Opting out of rollback enforcement lets the check proceed using the
     * stored high-water mark. */
    opts.flags =
        NL_VERIFY_FLAG_STRICT_CLOCK | NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK;
    CHECK_STATUS(nl_check(text, &opts, 1700000005, &info), NL_OK);

    /* A tolerance wide enough to cover the delta also suppresses rollback. */
    opts.flags = NL_VERIFY_FLAG_STRICT_CLOCK;
    opts.clock_rollback_tolerance = 100;
    CHECK_STATUS(nl_check(text, &opts, 1700000005, &info), NL_OK);
    opts.clock_rollback_tolerance = 0;

    /* The file-input path uses the same store logic. */
    opts.flags = 0;
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text,
                                        text_len),
                 NL_OK);
    CHECK_STATUS(nl_check(path, &opts, 1700000020, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    nl_test_remove(path);

    /* A product id that cannot name a store directory still verifies; the
     * clock record is simply unavailable. */
    {
        nl_issue_terms bad_terms;
        char bad_text[NL_MAX_TEXT_BYTES];
        size_t bad_len = 0;
        nl_test_default_terms(&bad_terms, "bad product", NULL, 0);
        bad_terms.license_id = "MCDC-BAD-STORE";
        CHECK_STATUS(nl_issue_to_text(&keypair, &request, &bad_terms, bad_text,
                                      sizeof(bad_text), &bad_len),
                     NL_OK);
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check(bad_text, &opts, 1700000030, &info), NL_OK);
        CHECK_INT(info.store_available, 0);
        CHECK_INT(info.clock_rollback_detected, 0);
    }

    /* A license that fails the time check still exercises the store-present
     * branch of the final status test. */
    {
        nl_issue_terms expired;
        char expired_text[NL_MAX_TEXT_BYTES];
        size_t expired_len = 0;
        nl_test_default_terms(&expired, "nl-mcdc-check", NULL, 0);
        expired.license_id = "MCDC-EXPIRED";
        expired.not_before = 1500000000;
        expired.expires_at = 1600000000;
        CHECK_STATUS(nl_issue_to_text(&keypair, &request, &expired,
                                      expired_text, sizeof(expired_text),
                                      &expired_len),
                     NL_OK);
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check(expired_text, &opts, 1700000030, &info),
                     NL_E_EXPIRED);
    }

    /* Guard and failure paths. */
    CHECK_STATUS(nl_check(NULL, &opts, 1700000020, &info),
                 NL_E_INVALID_ARGUMENT);
    CHECK(nl_check("mcdc-missing-license-file", &opts, 1700000020, &info) !=
          NL_OK);

    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
}
