/*
 * NodeLock - exploit regression tests.
 *
 * Each test pins down either a real bypass that has been fixed (fail-open
 * store, path traversal, NULL key array, caller-controlled time, CRL
 * omission) or an accepted limitation that must stay documented (unpinned
 * key substitution, debug flags, deleting both clock records).
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include "platform/fault_inject.h"
#include "platform/platform.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
static void sec_env(void) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    _putenv_s("ProgramData", base);
}
#else
static void sec_env(void) {
    const char *base = getenv("TMPDIR");
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    setenv("XDG_DATA_HOME", base, 1);
}
#endif

static void sec_make_opts(nl_verify_options *opts, const nl_key *key,
                          uint32_t flags) {
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
    opts->keys = key;
    opts->key_count = key == NULL ? 0 : 1;
    opts->flags = flags;
}

static nl_status sec_issue(nl_keypair *keypair, const nl_machine *machine,
                           const char *product, const char *license_id,
                           int64_t not_before, char *text, size_t cap,
                           size_t *text_len) {
    nl_node_request request;
    nl_issue_terms terms;
    nl_test_make_request(machine, &request);
    nl_test_default_terms(&terms, product, NULL, 0);
    terms.license_id = license_id;
    terms.not_before = not_before;
    terms.expires_at = 0;
    return nl_issue_to_text(keypair, &request, &terms, text, cap, text_len);
}

/* Clear the rollback state for a store key (the key is the app name, or the
 * hashed key returned by nl_store_key for an unusual product id). */
static void sec_reset_store(const char *store_key) {
    nl_store *store = NULL;
    char path[1200];

    nl_test_anchor_clear(store_key);
    if (nl_store_open(&store, store_key) == NL_OK) {
        (void)nl_store_clock_clear(store);
        nl_store_close(store);
    }
    nl_test_store_file_path(store_key, "crl.bin", path, sizeof(path));
    if (path[0] != '\0') {
        nl_test_remove(path);
    }
}

/* ------------------------------------------------------------------ */
/* Real issue: an unavailable store used to disable clock and CRL     */
/* protection silently (fail open).                                   */
/* ------------------------------------------------------------------ */
void test_security_store_fail_closed(void) {
#if defined(NODELOCK_FAULT_INJECTION)
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    const char *product = "nl-sec-failclosed";

    sec_env();
    sec_reset_store(product);
    CHECK_STATUS(nl_keypair_generate(&keypair, 301), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, product, "SEC-FC-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);
    sec_make_opts(&opts, &key, 0);

    /* Force directory creation to fail for every candidate base directory.
     * nl_platform_app_dir() falls back from ProgramData to LOCALAPPDATA on
     * Windows, so a single fault would still let the store open. */
    nl_fi_reset();
    nl_fi_fail(NL_FI_MKDIR, EACCES, -1);
    {
        nl_store *probe = NULL;
        CHECK_STATUS(nl_store_open(&probe, product), NL_E_IO);
        CHECK(probe == NULL);
    }
    nl_fi_reset();

    nl_fi_fail(NL_FI_MKDIR, EACCES, -1);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_E_IO);
    CHECK_INT(info.store_available, 0);
    nl_fi_reset();

    /* With the fault cleared the same check succeeds and uses the store. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.store_available, 1);

    sec_reset_store(product);
    nl_keypair_free(&keypair);
#endif
}

/* ------------------------------------------------------------------ */
/* Real issue: product ids such as "." and ".." selected store paths. */
/* ------------------------------------------------------------------ */
void test_security_path_traversal(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    nl_store *store = NULL;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    char key1[64];
    char key2[64];
    char key3[64];
    char key4[64];

    sec_env();

    /* Traversal segments are not valid app names. */
    CHECK_INT(nl_is_valid_app_name("."), 0);
    CHECK_INT(nl_is_valid_app_name(".."), 0);
    CHECK_STATUS(nl_store_open(&store, ".."), NL_E_INVALID_ARGUMENT);
    CHECK(store == NULL);

    /* Arbitrary product ids map to a stable, path-safe key. */
    CHECK_STATUS(nl_store_key("..", key1, sizeof(key1)), NL_OK);
    CHECK_STATUS(nl_store_key("../escape", key2, sizeof(key2)), NL_OK);
    CHECK_STATUS(nl_store_key(".", key3, sizeof(key3)), NL_OK);
    CHECK_STATUS(nl_store_key("bad product", key4, sizeof(key4)), NL_OK);
    CHECK(strncmp(key1, "p-", 2) == 0);
    CHECK(strncmp(key2, "p-", 2) == 0);
    CHECK(strncmp(key3, "p-", 2) == 0);
    CHECK(strncmp(key4, "p-", 2) == 0);
    CHECK(strstr(key1, "..") == NULL);
    CHECK(strstr(key2, "..") == NULL);

    /* The mapping is deterministic and collision-resistant enough to keep
     * distinct product ids in distinct stores. */
    {
        char again[64];
        char other[64];
        CHECK_STATUS(nl_store_key("..", again, sizeof(again)), NL_OK);
        CHECK_STATUS(nl_store_key("../escape", other, sizeof(other)), NL_OK);
        CHECK(strcmp(key1, again) == 0);
        CHECK(strcmp(key1, other) != 0);
    }

    /* Valid names are used verbatim so existing installs keep their data. */
    {
        char plain[64];
        CHECK_STATUS(nl_store_key("my-app.1", plain, sizeof(plain)), NL_OK);
        CHECK(strcmp(plain, "my-app.1") == 0);
    }

    /* Guard rails: missing arguments and a too-small destination.  Use a
     * separate buffer: a truncated write must not disturb @c key1, which the
     * end-to-end check below still needs. */
    {
        char small[4];
        CHECK_STATUS(nl_store_key(NULL, key1, sizeof(key1)),
                     NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_store_key("bad product", NULL, 8),
                     NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_store_key("bad product", small, sizeof(small)),
                     NL_E_BUFFER_TOO_SMALL);
        CHECK(small[0] == 'p');
    }

    /* End to end: a license for ".." still gets a working clock store, but
     * it is the hashed directory rather than the parent directory. */
    sec_reset_store(key1);
    CHECK_STATUS(nl_keypair_generate(&keypair, 302), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, "..", "SEC-TRAVERSAL-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);
    sec_make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.store_available, 1);

    CHECK_STATUS(nl_store_open(&store, key1), NL_OK);
    CHECK(store != NULL);
    CHECK(strstr(nl_store_path(store), "/../") == NULL);
    CHECK(strstr(nl_store_path(store), "\\..\\") == NULL);
    nl_store_close(store);

    sec_reset_store(key1);
    nl_keypair_free(&keypair);
}

/* ------------------------------------------------------------------ */
/* Real issue: keys == NULL with key_count != 0 dereferenced NULL.    */
/* ------------------------------------------------------------------ */
void test_security_null_keys(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;

    sec_env();
    CHECK_STATUS(nl_keypair_generate(&keypair, 303), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, "nl-sec-nullkeys",
                           "SEC-NULLKEY-1", 1700000000, text, sizeof(text),
                           &text_len),
                 NL_OK);

    sec_make_opts(&opts, &key, 0);
    opts.keys = NULL;
    opts.key_count = 1;

    CHECK_STATUS(nl_opts_check(&opts), NL_E_INVALID_ARGUMENT);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_check_text(text, &machine, 1700000010, &opts,
                                       &info),
                 NL_E_INVALID_ARGUMENT);

    /* A NULL array with a zero count remains valid. */
    opts.key_count = 0;
    CHECK_STATUS(nl_opts_check(&opts), NL_OK);

    nl_keypair_free(&keypair);
}

/* ------------------------------------------------------------------ */
/* Real issue: callers could pass an old now_unix to bypass expiry.   */
/* ------------------------------------------------------------------ */
void test_security_caller_time(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    int64_t platform_now;

    sec_env();
    sec_reset_store("nl-sec-time");
    CHECK_STATUS(nl_keypair_generate(&keypair, 304), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    /* Perpetual and valid from the epoch, so only the time validation can
     * make the check fail. */
    CHECK_STATUS(sec_issue(&keypair, &machine, "nl-sec-time", "SEC-TIME-1", 0,
                           text, sizeof(text), &text_len),
                 NL_OK);
    sec_make_opts(&opts, &key, 0);

    /* 0 means "use platform time" and is the supported production mode. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check(text, &opts, 0, &info), NL_OK);
    CHECK_INT(info.node_matched, 1);

    /* A caller timestamp close to the platform clock is accepted, but the
     * check still evaluates against platform time. */
    platform_now = nl_platform_time_unix();
    CHECK(platform_now > 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check(text, &opts, platform_now, &info), NL_OK);

    /* An old timestamp is rejected outright instead of shortening the
     * effective expiry window. */
    if (platform_now > 1000000) {
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check(text, &opts, platform_now - 1000000, &info),
                     NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_check(text, &opts, platform_now + 1000000, &info),
                     NL_E_INVALID_ARGUMENT);
    }
    CHECK_STATUS(nl_check(text, &opts, -1, &info), NL_E_INVALID_ARGUMENT);

    sec_reset_store("nl-sec-time");
    nl_keypair_free(&keypair);
}

/* ------------------------------------------------------------------ */
/* Real issue: omitting a previously accepted CRL disabled revocation. */
/* ------------------------------------------------------------------ */
void test_security_crl_omission(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    char fresh_text[NL_MAX_TEXT_BYTES];
    size_t fresh_len = 0;
    char crl_text[1024];
    size_t crl_len = 0;
    const char *revoked[] = {"SOME-OTHER-LICENSE"};

    sec_env();
    sec_reset_store("nl-sec-crl");
    sec_reset_store("nl-sec-crl-fresh");
    CHECK_STATUS(nl_keypair_generate(&keypair, 305), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, "nl-sec-crl", "SEC-CRL-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, "nl-sec-crl-fresh",
                           "SEC-CRL-2", 1700000000, fresh_text,
                           sizeof(fresh_text), &fresh_len),
                 NL_OK);
    CHECK_STATUS(nl_crl_issue(&keypair, revoked, 1, 1700000000, 0, crl_text,
                              sizeof(crl_text), &crl_len),
                 NL_OK);

    /* First CRL check succeeds and pins the CRL. */
    sec_make_opts(&opts, &key, 0);
    opts.crl_data = (const uint8_t *)crl_text;
    opts.crl_len = crl_len;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);

    /* Omitting the CRL must not silently disable revocation. */
    opts.crl_data = NULL;
    opts.crl_len = 0;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_CRL_REQUIRED);

    /* Supplying it again restores normal operation. */
    opts.crl_data = (const uint8_t *)crl_text;
    opts.crl_len = crl_len;
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);

    /* A product with no accepted CRL is not forced to supply one. */
    opts.crl_data = NULL;
    opts.crl_len = 0;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(fresh_text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.store_available, 1);

    sec_reset_store("nl-sec-crl");
    sec_reset_store("nl-sec-crl-fresh");
    nl_keypair_free(&keypair);
}

/* ------------------------------------------------------------------ */
/* Documented non-issue: pinning the signing key is optional by design. */
/* ------------------------------------------------------------------ */
void test_security_unpinned_key(void) {
    nl_keypair trusted;
    nl_keypair rogue;
    nl_key trusted_key;
    nl_key rogue_key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    uint8_t trusted_hash[NL_HASH_BYTES];
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;

    sec_env();
    sec_reset_store("nl-sec-key");
    CHECK_STATUS(nl_keypair_generate(&trusted, 306), NL_OK);
    CHECK_STATUS(nl_keypair_generate(&rogue, 306), NL_OK);
    CHECK_STATUS(nl_keypair_public(&trusted, &trusted_key), NL_OK);
    CHECK_STATUS(nl_keypair_public(&rogue, &rogue_key), NL_OK);
    CHECK_STATUS(nl_key_fingerprint(trusted_key.public_key, trusted_hash),
                 NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&rogue, &machine, "nl-sec-key", "SEC-KEY-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);

    /* The real trusted key rejects the rogue signature. */
    sec_make_opts(&opts, &trusted_key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_BAD_SIGNATURE);

    /* Without expected_key_hash, replacing the configured key with the rogue
     * key makes the license verify. This is the documented API trade-off:
     * callers that care must pin the fingerprint. */
    sec_make_opts(&opts, &rogue_key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.signature_verified, 1);

    /* The pinned fingerprint blocks exactly that substitution. */
    sec_make_opts(&opts, &rogue_key, 0);
    opts.expected_key_hash = trusted_hash;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_KEY_MISMATCH);

    /* Production mode: refuse to verify at all unless a pin is configured,
     * so forgetting expected_key_hash cannot silently trust a swapped key. */
    sec_make_opts(&opts, &rogue_key, NL_VERIFY_FLAG_REQUIRE_KEY_PIN);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_KEY_MISMATCH);
    opts.expected_key_hash = trusted_hash;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info),
                 NL_E_KEY_MISMATCH);

    sec_reset_store("nl-sec-key");
    nl_keypair_free(&trusted);
    nl_keypair_free(&rogue);
}

/* ------------------------------------------------------------------ */
/* Real issue: a small-order public key (the identity point) makes    */
/* signatures forgeable without the private key.  Monocypher accepted */
/* such keys; the parser and verifier now reject them.                */
/* ------------------------------------------------------------------ */
void test_security_forged_key(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license *license = NULL;
    char text[NL_MAX_TEXT_BYTES];
    char forged[NL_MAX_TEXT_BYTES];
    char sig_b64[256];
    size_t text_len = 0;
    size_t sig_b64_len = 0;
    const char *second_dot;
    uint8_t signature[NL_SIGNATURE_BYTES];
    size_t i;

    sec_env();
    sec_reset_store("nl-sec-forge");
    CHECK_STATUS(nl_keypair_generate(&keypair, 309), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, "nl-sec-forge", "SEC-FORGE-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);

    /* R = the Ed25519 base point, S = 1.  With A = identity every message
     * passes the verification equation [S]B = R + [h]A. */
    memset(signature, 0, sizeof(signature));
    signature[0] = 0x58u;
    for (i = 1; i < 32u; ++i) {
        signature[i] = 0x66u;
    }
    signature[32] = 0x01u;

    second_dot = strrchr(text, '.');
    CHECK(second_dot != NULL);
    CHECK_STATUS(nl_b64url_encode(signature, sizeof(signature), sig_b64,
                                  sizeof(sig_b64), &sig_b64_len),
                 NL_OK);
    memcpy(forged, text, (size_t)(second_dot - text));
    forged[second_dot - text] = '.';
    memcpy(forged + (second_dot - text) + 1, sig_b64, sig_b64_len);
    forged[(second_dot - text) + 1 + sig_b64_len] = '\0';

    /* The forged public key itself is rejected before any signature check. */
    {
        nl_key identity;
        memset(&identity, 0, sizeof(identity));
        identity.kid = key.kid;
        identity.public_key[0] = 0x01u;
        memset(&opts, 0, sizeof(opts));
        opts.struct_size = sizeof(opts);
        opts.keys = &identity;
        opts.key_count = 1;
        CHECK_STATUS(nl_license_parse(forged, strlen(forged), &opts,
                                      &license),
                     NL_E_BAD_SIGNATURE);
        CHECK(license == NULL);

        /* Defense in depth: even a caller that builds nl_key by hand cannot
         * make the verifier accept the identity key. */
        CHECK_INT(nl_crypto_verify(signature, "x", 1, identity.public_key),
                  -1);
    }

    sec_reset_store("nl-sec-forge");
    nl_keypair_free(&keypair);
}

/* ------------------------------------------------------------------ */
/* Documented non-issue: debug flags deliberately weaken checks.      */
/* ------------------------------------------------------------------ */
void test_security_debug_flags(void) {
    nl_keypair trusted;
    nl_keypair rogue;
    nl_key trusted_key;
    nl_key rogue_key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    nl_license *license = NULL;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;

    sec_env();
    sec_reset_store("nl-sec-ignore");
    CHECK_STATUS(nl_keypair_generate(&trusted, 307), NL_OK);
    CHECK_STATUS(nl_keypair_generate(&rogue, 307), NL_OK);
    CHECK_STATUS(nl_keypair_public(&trusted, &trusted_key), NL_OK);
    CHECK_STATUS(nl_keypair_public(&rogue, &rogue_key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&rogue, &machine, "nl-sec-nosig", "SEC-NOSIG-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);

    /* NL_VERIFY_FLAG_NO_SIGNATURE skips signature verification entirely. */
    sec_make_opts(&opts, &trusted_key, NL_VERIFY_FLAG_NO_SIGNATURE);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license), NL_OK);
    CHECK(license != NULL);
    {
        nl_license_info parsed;
        CHECK_STATUS(nl_license_info_copy(license, &parsed), NL_OK);
        CHECK_INT(parsed.signature_verified, 0);
    }
    nl_license_free(license);
    license = NULL;

    /* Without the debug flag the same license is rejected. */
    sec_make_opts(&opts, &trusted_key, 0);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license),
                 NL_E_BAD_SIGNATURE);

    /* NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK turns a rollback failure into a
     * reported result. */
    CHECK_STATUS(sec_issue(&trusted, &machine, "nl-sec-ignore",
                           "SEC-IGNORE-1", 1700000000, text, sizeof(text),
                           &text_len),
                 NL_OK);
    sec_make_opts(&opts, &trusted_key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000100, &info), NL_OK);

    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000000, &info),
                 NL_E_CLOCK_ROLLBACK);

    opts.flags = NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000000, &info), NL_OK);
    CHECK_INT(info.clock_rollback_detected, 1);

    sec_reset_store("nl-sec-ignore");
    nl_keypair_free(&trusted);
    nl_keypair_free(&rogue);
}

/* ------------------------------------------------------------------ */
/* Documented limitation: deleting both clock records resets the       */
/* first-run state. A hardware monotonic counter would be required.    */
/* ------------------------------------------------------------------ */
void test_security_clock_reset_limitation(void) {
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_verify_options opts;
    nl_license_info info;
    nl_store *store = NULL;
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    const char *product = "nl-sec-clock";

    sec_env();
    sec_reset_store(product);
    CHECK_STATUS(nl_keypair_generate(&keypair, 308), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_STATUS(sec_issue(&keypair, &machine, product, "SEC-CLOCK-1",
                           1700000000, text, sizeof(text), &text_len),
                 NL_OK);
    sec_make_opts(&opts, &key, 0);

    /* Establish a high-water mark. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000100, &info), NL_OK);
    CHECK_INT(info.store_available, 1);

    /* Removing only the clock file is still caught by the anchor. */
    CHECK_STATUS(nl_store_open(&store, product), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000000, &info),
                 NL_E_CLOCK_ROLLBACK);

    /* Removing the local anchor and clock file as well is the known offline
     * limitation *unless* a TPM NV anchor is available: then the NV table
     * still holds the high-water mark and the rollback is still caught. */
    nl_test_anchor_clear_local(product);
    CHECK_STATUS(nl_store_open(&store, product), NL_OK);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    store = NULL;
    {
        int64_t nv_value = 0;
        int have_nv = 0;
        nl_status nv_st = nl_platform_nv_anchor_read(product, "SEC-CLOCK-1",
                                                     &nv_value, &have_nv);
        int nv_backed = nv_st == NL_OK && have_nv && nv_value >= 1700000100;
        memset(&info, 0, sizeof(info));
        if (nv_backed) {
            CHECK_STATUS(nl_check_at(text, &opts, 1700000000, &info),
                         NL_E_CLOCK_ROLLBACK);
        } else {
            CHECK_STATUS(nl_check_at(text, &opts, 1700000000, &info), NL_OK);
        }
    }

    sec_reset_store(product);
    nl_keypair_free(&keypair);
}
