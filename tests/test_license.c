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

    /* An expired CRL fails closed instead of silently disabling revocation. */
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
                 NL_E_CRL_EXPIRED);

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
    char crl_hint_path[1200];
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

    /* Start from a clean clock record, anchor, and CRL pin. */
    nl_test_anchor_clear(terms.product_id);
    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;
    nl_test_store_file_path(terms.product_id, "crl.bin", crl_hint_path,
                            sizeof(crl_hint_path));
    nl_test_remove(crl_hint_path);

    /* First check stores the high-water mark. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    CHECK_INT(info.store_available, 1);
    CHECK_INT(info.clock_rollback_detected, 0);

    /* A backwards jump fails by default: strict handling needs no flag. */
    opts.flags = 0;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000005, &info),
                 NL_E_CLOCK_ROLLBACK);

    /* Opting out of rollback enforcement lets the check proceed using the
     * stored high-water mark and reports what happened. */
    opts.flags = NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000005, &info), NL_OK);
    CHECK_INT(info.clock_rollback_detected, 1);
    CHECK_INT(info.store_available, 1);

    /* A tolerance wide enough to cover the delta also suppresses rollback. */
    opts.flags = 0;
    opts.clock_rollback_tolerance = 100;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000005, &info), NL_OK);
    CHECK_INT(info.clock_rollback_detected, 0);
    opts.clock_rollback_tolerance = 0;

    /* The deprecated strict flag stays accepted: on its own it changes
     * nothing because strict handling is already the default. */
    opts.flags = NL_VERIFY_FLAG_STRICT_CLOCK | NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000005, &info), NL_OK);
    opts.flags = 0;

    /* The file-input path uses the same store logic. */
    opts.flags = 0;
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text,
                                        text_len),
                 NL_OK);
    CHECK_STATUS(nl_check_at(path, &opts, 1700000020, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    nl_test_remove(path);

    /* A product id that cannot name a store directory is mapped to a stable
     * hashed key, so the clock record stays available. */
    {
        nl_issue_terms bad_terms;
        char bad_text[NL_MAX_TEXT_BYTES];
        size_t bad_len = 0;
        char bad_key[64];
        char bad_crl[1200];
        CHECK_STATUS(nl_store_key("bad product", bad_key, sizeof(bad_key)),
                     NL_OK);
        nl_test_anchor_clear(bad_key);
        CHECK_STATUS(nl_store_open(&store, bad_key), NL_OK);
        CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
        nl_store_close(store);
        store = NULL;
        nl_test_store_file_path(bad_key, "crl.bin", bad_crl, sizeof(bad_crl));
        nl_test_remove(bad_crl);
        nl_test_default_terms(&bad_terms, "bad product", NULL, 0);
        bad_terms.license_id = "MCDC-BAD-STORE";
        CHECK_STATUS(nl_issue_to_text(&keypair, &request, &bad_terms, bad_text,
                                      sizeof(bad_text), &bad_len),
                     NL_OK);
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check_at(bad_text, &opts, 1700000030, &info), NL_OK);
        CHECK_INT(info.store_available, 1);
        CHECK_INT(info.clock_rollback_detected, 0);
        nl_test_anchor_clear(bad_key);
        CHECK_STATUS(nl_store_open(&store, bad_key), NL_OK);
        CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
        nl_store_close(store);
        store = NULL;
        nl_test_remove(bad_crl);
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
        CHECK_STATUS(nl_check_at(expired_text, &opts, 1700000030, &info),
                     NL_E_EXPIRED);
    }

    /* Guard and failure paths. */
    CHECK_STATUS(nl_check_at(NULL, &opts, 1700000020, &info),
                 NL_E_INVALID_ARGUMENT);
    CHECK(nl_check_at("mcdc-missing-license-file", &opts, 1700000020, &info) !=
          NL_OK);

    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_test_anchor_clear(terms.product_id);
    nl_test_remove(crl_hint_path);

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
}

void test_license_tamper(void) {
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
    char clock_file[1200];
    const char *app = "nl-tamper-test";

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

    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_keypair_generate(&keypair, 224), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, app, NULL, 0);
    terms.license_id = "TAMPER-1";
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    make_opts(&opts, &key, 0);

    /* Establish a first (successful) high-water mark. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);

    /* Quietly moving the anchor above the store record is tampering: the
     * anchored read wins but reports the inconsistency, and strict clock
     * handling turns that into NL_E_TAMPERED. */
    CHECK_STATUS(nl_platform_anchor_write(app, "TAMPER-1", 1800000000), NL_OK);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_E_TAMPERED);

    /* Opting out reports instead of failing. */
    opts.flags = NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.clock_rollback_detected, 1);
    opts.flags = 0;

    /* A primary clock record that fails authentication (with no anchor
     * value) is a clean miss to a tampered record. */
    nl_test_anchor_clear(app);
    nl_test_store_file_path(app, "clock.bin", clock_file, sizeof(clock_file));
    CHECK_STATUS(nl_platform_write_file(clock_file, (const uint8_t *)"junk", 4),
                 NL_OK);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_E_TAMPERED);

    /* Restore a clean state for the remaining stores. */
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_test_anchor_clear(app);

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
}

static void make_opts_full(nl_verify_options *opts, const nl_key *key,
                           const char *product, const uint8_t *key_hash,
                           uint32_t flags) {
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
    opts->keys = key;
    opts->key_count = key == NULL ? 0 : 1;
    opts->flags = flags;
    opts->clock_skew_seconds = 0;
    opts->clock_rollback_tolerance = 0;
    opts->expected_product_id = product;
    opts->expected_key_hash = key_hash;
}

void test_license_product_pin(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;
    uint8_t hash[NL_HASH_BYTES];
    uint8_t wrong[NL_HASH_BYTES];

    fixture_init(&f);
    CHECK_STATUS(nl_key_fingerprint(f.key.public_key, hash), NL_OK);
    memset(wrong, 0, sizeof(wrong));

    /* Product pinning happens in the checker, not the parser. */
    make_opts_full(&opts, &f.key, "demo-product", NULL, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700003601, &opts,
                                  &info),
                 NL_OK);

    opts.expected_product_id = "other-product";
    CHECK_STATUS(nl_license_check(license, &f.machine, 1700003601, &opts,
                                  &info),
                 NL_E_PRODUCT_MISMATCH);
    nl_license_free(license);
    license = NULL;

    /* Key pinning happens at parse time. */
    make_opts_full(&opts, &f.key, NULL, hash, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    nl_license_free(license);
    license = NULL;

    make_opts_full(&opts, &f.key, NULL, wrong, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_KEY_MISMATCH);
    CHECK(license == NULL);

    /* A pinned hash also applies to the binary representation. */
    make_opts_full(&opts, &f.key, NULL, hash, 0);
    CHECK_STATUS(nl_license_parse(f.binary, f.binary_len, &opts, &license),
                 NL_OK);
    nl_license_free(license);
    license = NULL;

    make_opts_full(&opts, &f.key, NULL, wrong, 0);
    CHECK_STATUS(nl_license_parse(f.binary, f.binary_len, &opts, &license),
                 NL_E_KEY_MISMATCH);
    CHECK(license == NULL);
    fixture_free(&f);
}

void test_license_opts(void) {
    license_fixture f;
    nl_verify_options opts;
    nl_license *license = NULL;

    fixture_init(&f);

    /* Wrong struct size is rejected before anything else. */
    make_opts(&opts, &f.key, 0);
    opts.struct_size = (uint32_t)sizeof(nl_verify_options) - 1u;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK(license == NULL);

    /* Unknown flag bits are rejected. */
    make_opts(&opts, &f.key, 0x8000u);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);

    /* Negative tolerances are rejected. */
    make_opts(&opts, &f.key, 0);
    opts.clock_skew_seconds = -1;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    opts.clock_skew_seconds = 0;
    opts.clock_rollback_tolerance = -5;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);

    /* Every non-conflicting known flag is accepted, including the deprecated
     * one.  REQUIRE_KEY_PIN is covered separately: it needs a pin and cannot
     * be combined with NO_SIGNATURE. */
    make_opts(&opts, &f.key,
              NL_VERIFY_FLAGS_KNOWN &
                  ~(NL_VERIFY_FLAG_NO_SIGNATURE |
                    NL_VERIFY_FLAG_REQUIRE_KEY_PIN));
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    CHECK(license != NULL);
    nl_license_free(license);

    /* crl_data/crl_len must be paired. */
    make_opts(&opts, &f.key, 0);
    opts.crl_len = 4;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    opts.crl_data = (const uint8_t *)"x";
    opts.crl_len = 0;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    opts.crl_data = NULL;
    opts.crl_len = 0;
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);
    nl_license_free(license);

    fixture_free(&f);
}

void test_license_strong(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine full;
    nl_machine weak_only;
    nl_node_request request;
    nl_issue_terms terms;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;

    CHECK_STATUS(nl_keypair_generate(&keypair, 71), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    nl_test_make_machine_ex(&full, "machine-A", "uuid-B", "cpu-S");
    nl_test_make_machine_ex(&weak_only, NULL, NULL, "cpu-S");

    /* The issuer rejects a strong-required license bound to a request with
     * no strong component: it could never verify. */
    nl_test_make_request(&weak_only, &request);
    nl_test_default_terms(&terms, "demo-product", NULL, 0);
    terms.policy = NL_FP_POLICY_ANY;
    terms.strong_required = 1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);

    /* A weak-only license still verifies when strong parts are not
     * demanded (matched_strong reports zero). */
    terms.strong_required = 0;
    terms.license_id = "LIC-WEAK-ONLY";
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license), NL_OK);
    CHECK_STATUS(nl_license_check(license, &full, 1700000001, &opts, &info),
                 NL_OK);
    CHECK_INT(info.node_matched, 1);
    CHECK_INT(info.matched_strong, 0);
    CHECK_INT(info.strong_required, 0);
    nl_license_free(license);
    license = NULL;

    /* The same weak license plus a strong component demand cannot pass on
     * the weak machine: the vendor re-issues against a strong part. */
    nl_test_make_request(&full, &request);
    terms.license_id = "LIC-STRONG-1";
    terms.strong_required = 1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license), NL_OK);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &weak_only, 1700000001, &opts,
                                  &info),
                 NL_E_NODE_MISMATCH);
    CHECK_STATUS(nl_license_check(license, &full, 1700000001, &opts, &info),
                 NL_OK);
    CHECK_INT(info.strong_required, 1);
    CHECK_INT(info.matched_strong, 2);
    CHECK_INT(info.matched_parts, 3);
    nl_license_free(license);

    nl_keypair_free(&keypair);
    nl_machine_release(&full);
}

void test_license_vm_direction(void) {
    license_fixture f;
    nl_machine physical;
    nl_machine vm;
    nl_verify_options opts;
    nl_license *license = NULL;

    fixture_init(&f);
    nl_test_make_machine(&physical);
    nl_test_make_machine(&vm);
    physical.is_virtual_machine = 0;
    vm.is_virtual_machine = 1;

    /* The license was issued on a VM (the request recorded VM state). */
    nl_test_make_request(&vm, &f.request);
    CHECK_STATUS(nl_test_issue(&f.keypair, &f.request, &f.terms, f.text,
                               sizeof(f.text), &f.text_len, &f.binary,
                               &f.binary_len),
                 NL_OK);
    make_opts(&opts, &f.key, 0);
    CHECK_STATUS(nl_license_parse(f.text, f.text_len, &opts, &license), NL_OK);

    /* Same direction: fine either way. */
    CHECK_STATUS(nl_license_check(license, &vm, 1700000001, &opts, NULL),
                 NL_OK);

    /* VM -> physical now fails in both directions by default. */
    CHECK_STATUS(nl_license_check(license, &physical, 1700000001, &opts, NULL),
                 NL_E_NODE_MISMATCH);

    /* Opting in relaxes exactly that rule. */
    opts.flags = NL_VERIFY_FLAG_ALLOW_VM_CHANGE;
    CHECK_STATUS(nl_license_check(license, &physical, 1700000001, &opts, NULL),
                 NL_OK);

    nl_license_free(license);
    fixture_free(&f);
}

void test_license_crl_rollback(void) {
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
    char crl_old[1024];
    size_t crl_old_len = 0;
    char crl_new[1024];
    size_t crl_new_len = 0;
    char crl_newer[1024];
    size_t crl_newer_len = 0;
    const char *revoked_ids[1] = {"CRLOTHER-1"};
    char crl_path[1200];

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

    nl_test_anchor_clear("nl-crl-pin");
    CHECK_STATUS(nl_keypair_generate(&keypair, 223), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, "nl-crl-pin", NULL, 0);
    terms.license_id = "CRLPIN-1";
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    CHECK_STATUS(nl_crl_issue(&keypair, revoked_ids, 1, 1699000000,
                              1900000000, crl_old, sizeof(crl_old),
                              &crl_old_len),
                 NL_OK);
    CHECK_STATUS(nl_crl_issue(&keypair, revoked_ids, 1, 1700000000,
                              1900000000, crl_new, sizeof(crl_new),
                              &crl_new_len),
                 NL_OK);

    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;
    nl_test_store_file_path(terms.product_id, "crl.bin", crl_path,
                            sizeof(crl_path));
    nl_test_remove(crl_path);

    make_opts(&opts, &key, 0);
    opts.expected_product_id = terms.product_id;

    /* A pinned product mismatch dies before the store is even opened. */
    {
        nl_verify_options wrong = opts;
        wrong.expected_product_id = "nl-other-product";
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check_at(text, &wrong, 1700000010, &info),
                     NL_E_PRODUCT_MISMATCH);
        CHECK_INT(info.store_available, 0);
    }

    /* The newer CRL is accepted and becomes the freshness pin. */
    opts.crl_data = (const uint8_t *)crl_new;
    opts.crl_len = crl_new_len;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);
    CHECK_INT(info.store_available, 1);

    /* Rolling back to the older CRL is refused even though it is signed
     * correctly and unexpired. */
    opts.crl_data = (const uint8_t *)crl_old;
    opts.crl_len = crl_old_len;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_E_CRL_ROLLBACK);

    /* The pinned CRL keeps working. */
    opts.crl_data = (const uint8_t *)crl_new;
    opts.crl_len = crl_new_len;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);

    /* Bumping to an even newer CRL moves the pin forward. */
    CHECK_STATUS(nl_crl_issue(&keypair, revoked_ids, 1, 1700000100,
                              1900000000, crl_newer, sizeof(crl_newer),
                              &crl_newer_len),
                 NL_OK);
    opts.crl_data = (const uint8_t *)crl_newer;
    opts.crl_len = crl_newer_len;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000100, &info), NL_OK);

    /* Once a CRL has been accepted, omitting it would silently disable
     * revocation checks, so the check fails closed. */
    opts.crl_data = NULL;
    opts.crl_len = 0;
    opts.expected_product_id = NULL;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000100, &info),
                 NL_E_CRL_REQUIRED);

    CHECK_STATUS(nl_store_open(&store, terms.product_id), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_test_anchor_clear(terms.product_id);
    nl_test_remove(crl_path);

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
}
