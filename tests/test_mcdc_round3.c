/*
 * NodeLock - MC/DC round-3 tests: fault-injection and option-matrix edges.
 *
 * These tests cover the remaining compound-condition legs that round 1 and
 * round 2 could not reach through ordinary inputs: fault-injection API
 * guards, random-draw chains, store record corruption, CRL pin corner
 * cases, platform long-path and I/O-error edges, and the license
 * required-tag matrix.  Everything here is behaviour preserving: production
 * code is only touched through the NODELOCK_FAULT_INJECTION test hooks.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include "platform/fault_inject.h"
#include "platform/platform.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

static const uint8_t r3_salt[NL_SALT_BYTES] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};

/* Environment helpers: setenv/unsetenv are POSIX; _putenv_s is the CRT
 * equivalent (setting a variable to the empty string clears it). */
#if defined(_WIN32)
#define r3_setenv(name, value) _putenv_s((name), (value))
#define r3_unsetenv(name) _putenv_s((name), "")
#else
#define r3_setenv(name, value) setenv((name), (value), 1)
#define r3_unsetenv(name) unsetenv(name)
#endif

static void r3_write_u32le(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value & 0xFFu);
    out[1] = (uint8_t)((value >> 8) & 0xFFu);
    out[2] = (uint8_t)((value >> 16) & 0xFFu);
    out[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static void r3_write_i64le(uint8_t *out, int64_t value) {
    uint64_t u = (uint64_t)value;
    size_t i;
    for (i = 0; i < 8u; ++i) {
        out[i] = (uint8_t)((u >> (8u * i)) & 0xFFu);
    }
}

/* Build a self-consistent node binding for the shared test machine. */
static size_t r3_make_binding(uint8_t *out, size_t cap) {
    nl_machine machine;
    nl_node_binding binding;
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    size_t len = 0;
    size_t i;

    nl_test_make_machine(&machine);
    memset(&binding, 0, sizeof(binding));
    memcpy(binding.salt, r3_salt, NL_SALT_BYTES);
    binding.policy = NL_FP_POLICY_N_OF_M;
    binding.required_parts = 2;
    binding.is_virtual_machine = 0;
    binding.part_count = machine.part_count;
    for (i = 0; i < machine.part_count; ++i) {
        (void)nl_str_copy(binding.parts[i].name,
                          sizeof(binding.parts[i].name),
                          machine.parts[i].name);
        (void)nl_machine_part_hash(&machine, i, r3_salt,
                                   binding.parts[i].hash);
        binding.parts[i].strong = machine.parts[i].strong;
        names[i] = binding.parts[i].name;
        hashes[i] = binding.parts[i].hash;
    }
    (void)nl_fingerprint_from_hashes(r3_salt, names, hashes,
                                     binding.part_count, binding.fingerprint);
    CHECK_STATUS(nl_node_binding_encode(&binding, out, cap, &len), NL_OK);
    nl_machine_release(&machine);
    return len;
}

/* Wrap a TLV payload into a binary NLLIC license blob (zero signature). */
static size_t r3_license_binary_from(const uint8_t *payload, size_t len,
                                     uint8_t *out, size_t out_cap) {
    static const uint8_t magic[8] = {'N', 'L', 'L', 'I', 'C', 0, 0, 1};
    size_t need = 12u + len + NL_SIGNATURE_BYTES;
    if (need > out_cap) {
        return 0;
    }
    memcpy(out, magic, sizeof(magic));
    r3_write_u32le(out + 8u, (uint32_t)len);
    memcpy(out + 12u, payload, len);
    memset(out + 12u + len, 0, NL_SIGNATURE_BYTES);
    return need;
}

/* Build the license payload with a set of required tags omitted. */
static size_t r3_license_payload_missing(uint8_t *out, size_t cap,
                                         unsigned missing_mask) {
    nl_tlv_writer w;
    uint8_t node[1200];
    size_t node_len;

    node_len = r3_make_binding(node, sizeof(node));
    nl_tlv_writer_init(&w, out, cap);
    if ((missing_mask & (1u << 0)) == 0u) {
        nl_tlv_writer_u8(&w, NL_TAG_LICENSE_VERSION, 1);
    }
    if ((missing_mask & (1u << 1)) == 0u) {
        nl_tlv_writer_u16(&w, NL_TAG_LICENSE_KID, 7);
    }
    if ((missing_mask & (1u << 2)) == 0u) {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_ID, "lic-r3");
    }
    if ((missing_mask & (1u << 3)) == 0u) {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_PRODUCT, "prod-r3");
    }
    if ((missing_mask & (1u << 4)) == 0u) {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_ISSUED_AT, 1700000000);
    }
    if ((missing_mask & (1u << 5)) == 0u) {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_NOT_BEFORE, 1700000000);
    }
    if ((missing_mask & (1u << 6)) == 0u) {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_EXPIRES_AT, 0);
    }
    nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_NODE, node, node_len);
    return w.len;
}

static void r3_make_opts(nl_verify_options *opts, const nl_key *key,
                         uint32_t flags) {
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
    opts->keys = key;
    opts->key_count = key == NULL ? 0 : 1;
    opts->flags = flags;
    opts->clock_skew_seconds = 0;
    opts->clock_rollback_tolerance = 0;
}

/* Full path of the platform anchor file for an app under the test
 * XDG_CONFIG_HOME (the runner points it at a scratch directory). */
static void r3_anchor_path(const char *app, char *out, size_t cap) {
    const char *base = getenv("XDG_CONFIG_HOME");
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    snprintf(out, cap, "%s/nodelock/%s/anchor", base, app);
}

/* Build an NLP1 store record around the platform-protected form of the
 * raw record.  This follows the configured TPM policy instead of assuming
 * the plaintext method, so it works with and without a required TPM. */
static size_t r3_protected_record(uint8_t *out, size_t cap,
                                  const uint8_t *record, size_t record_len) {
    uint8_t *protected_data = NULL;
    size_t protected_len = 0;
    size_t need;

    if (nl_platform_protect("nl-r3-store", record, record_len,
                            &protected_data, &protected_len) != NL_OK) {
        return 0;
    }
    need = 8u + protected_len;
    if (need > cap) {
        nl_free(protected_data);
        return 0;
    }
    memcpy(out, "NLP1", 4u);
    r3_write_u32le(out + 4u, (uint32_t)protected_len);
    memcpy(out + 8u, protected_data, protected_len);
    nl_free(protected_data);
    return need;
}

/* ------------------------------------------------------------------ */
/* Fault-injection API guard edges                                    */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_fault_api(void) {
#if defined(NODELOCK_FAULT_INJECTION)
    char kind[8];
    uint8_t data[4] = {1, 2, 3, 4};
    uint8_t *out = NULL;
    size_t out_len = 0;

    nl_fi_reset();

    /* nl_fi_fail: invalid op (both sides) and zero count. */
    nl_fi_fail(-1, 1, 1);
    nl_fi_fail(NL_FI_OP_COUNT, 1, 1);
    nl_fi_fail(NL_FI_OPEN, 1, 0);

    /* nl_fi_eintr: invalid op (both sides) and zero count. */
    nl_fi_eintr(-1, 1);
    nl_fi_eintr(NL_FI_OP_COUNT, 1);
    nl_fi_eintr(NL_FI_READ, 0);

    /* nl_fi_should_fail / should_eintr: invalid op (both sides). */
    CHECK_INT(nl_fi_should_fail(-1, NULL), 0);
    CHECK_INT(nl_fi_should_fail(NL_FI_OP_COUNT, NULL), 0);
    CHECK_INT(nl_fi_should_eintr(-1), 0);
    CHECK_INT(nl_fi_should_eintr(NL_FI_OP_COUNT), 0);

    /* nl_fi_errno_value: invalid op (both sides) and unset rule. */
    CHECK_INT(nl_fi_errno_value(-1, 42), 42);
    CHECK_INT(nl_fi_errno_value(NL_FI_OP_COUNT, 42), 42);
    CHECK_INT(nl_fi_errno_value(NL_FI_READ, 7), 7);

    /* nl_fi_fail_at: invalid op (both sides) and non-positive occurrence. */
    nl_fi_fail_at(-1, 1, 1);
    nl_fi_fail_at(NL_FI_OP_COUNT, 1, 1);
    nl_fi_fail_at(NL_FI_OPEN, 1, 0);
    nl_fi_fail_at(NL_FI_OPEN, 1, -2);

    /* After a fail_at rule has fired, later calls fall through to the
     * ordinary count-based rules (fail_at_done short-circuits). */
    nl_fi_fail_at(NL_FI_RANDOM, 0, 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_RANDOM, NULL), 1);
    CHECK_INT(nl_fi_should_fail(NL_FI_RANDOM, NULL), 0);
    CHECK_INT(nl_fi_should_fail(NL_FI_RANDOM, NULL), 0);
    nl_fi_reset();

    /* nl_fi_tpm_kind_fake: NULL out, zero cap, tight cap, success. */
    CHECK_STATUS(nl_fi_tpm_kind_fake(NULL, sizeof(kind)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_kind_fake(kind, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_kind_fake(kind, 5), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_fi_tpm_kind_fake(kind, sizeof(kind)), NL_OK);
    CHECK(strcmp(kind, "fi-tpm") == 0);

    /* nl_fi_tpm_seal_fake: NULL legs and an over-long length. */
    CHECK_STATUS(nl_fi_tpm_seal_fake(NULL, 1, &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(data, 1, NULL, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(data, 1, &out, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_seal_fake(data, 0x100000000ULL, &out, &out_len),
                 NL_E_TPM);
    CHECK_STATUS(nl_fi_tpm_seal_fake(data, sizeof(data), &out, &out_len),
                 NL_OK);
    nl_free(out);
    out = NULL;

    /* nl_fi_tpm_unseal_fake: a record shorter than the header. */
    CHECK_STATUS(nl_fi_tpm_unseal_fake(data, sizeof(data), &out, &out_len),
                 NL_E_TPM);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(NULL, 1, &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(data, sizeof(data), NULL, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tpm_unseal_fake(data, sizeof(data), &out, NULL),
                 NL_E_INVALID_ARGUMENT);

    /* nl_fi_add_file argument guards. */
    CHECK_INT(nl_fi_add_file(NULL, data, sizeof(data)), -1);
    CHECK_INT(nl_fi_add_file("r3-x", NULL, 3), -1);
    CHECK_INT(nl_fi_add_file("r3-x", data, sizeof(data)), 0);
    CHECK_INT(nl_fi_add_file_error(NULL, NL_E_IO), -1);
    CHECK_INT(nl_fi_add_file_error("r3-y", NL_E_IO), 0);

    /* nl_fi_set_cpu_hypervisor accepts -1, 0 and 1. */
    nl_fi_set_cpu_hypervisor(0);
    CHECK_INT(nl_fi_cpu_override(), 0);
    nl_fi_set_cpu_hypervisor(1);
    CHECK_INT(nl_fi_cpu_override(), 1);
    nl_fi_set_cpu_hypervisor(-1);
    CHECK_INT(nl_fi_cpu_override(), -1);

    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Random-draw chains (encrypted key file)                            */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_random_chain(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    nl_keypair keypair;
    nl_keypair loaded;
    char *path = nl_test_temp_path("r3-keypair.txt");

    nl_fi_reset();
    memset(&keypair, 0, sizeof(keypair));
    memset(&loaded, 0, sizeof(loaded));
    CHECK_STATUS(nl_keypair_generate(&keypair, 7), NL_OK);

    /* Probe the fail-at rule directly first. */
    {
        uint8_t probe[4];
        nl_fi_fail_at(NL_FI_RANDOM, 0, 1);
        CHECK_STATUS(nl_platform_random(probe, sizeof(probe)), NL_E_CRYPTO);
        nl_fi_reset();
    }

    /* The first random draw of the save (the KDF salt) fails. */
    nl_test_remove(path);
    nl_fi_fail_at(NL_FI_RANDOM, 0, 1);
    CHECK_STATUS(nl_keypair_save(&keypair, path, "pass-phrase"),
                 NL_E_CRYPTO);
    nl_fi_reset();

    /* The second draw (the AEAD nonce) fails after the salt succeeded. */
    nl_fi_fail_at(NL_FI_RANDOM, 0, 2);
    CHECK_STATUS(nl_keypair_save(&keypair, path, "pass-phrase"),
                 NL_E_CRYPTO);
    nl_fi_reset();

    /* With no rule the encrypted key file is written and loads back. */
    CHECK_STATUS(nl_keypair_save(&keypair, path, "pass-phrase"), NL_OK);
    CHECK_STATUS(nl_keypair_load(&loaded, path, "pass-phrase"), NL_OK);
    CHECK_INT(loaded.kid, 7);

    nl_test_remove(path);
    nl_keypair_free(&loaded);
    nl_keypair_free(&keypair);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Issue-term guards                                                  */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_terms_guard(void) {
    nl_keypair keypair;
    nl_machine machine;
    nl_node_request request;
    nl_issue_terms terms;
    char text[8192];
    size_t text_len = 0;
    const char *const features[] = {"pro"};

    CHECK_STATUS(nl_keypair_generate(&keypair, 7), NL_OK);
    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, "prod-r3", features, 1);
    terms.license_id = "lic-r3";
    terms.max_version = 9;
    terms.serial = 1;

    /* NULL terms leg. */
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, NULL, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    /* NULL request leg. */
    CHECK_STATUS(nl_issue_to_text(&keypair, NULL, &terms, text,
                                  sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    /* Both valid. */
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);
    CHECK(text_len > 0);

    /* Request creation skips a part that is present but has an empty
     * value; with no other parts the request is rejected. */
    {
        nl_machine empty_part_machine;
        nl_node_request empty_req;

        memset(&empty_part_machine, 0, sizeof(empty_part_machine));
        snprintf(empty_part_machine.parts[0].name,
                 sizeof(empty_part_machine.parts[0].name), "machine_id");
        empty_part_machine.parts[0].present = 1;
        empty_part_machine.parts[0].strong = 1;
        empty_part_machine.part_count = 1;
        CHECK_STATUS(nl_node_request_create(&empty_part_machine, r3_salt,
                                            "prod-r3", &empty_req),
                     NL_E_NODE_MISMATCH);
    }

    /* A machine whose part_count overstates the array: the loop stops at
     * the part cap, so the request carries exactly the maximum. */
    {
        nl_machine full_machine;
        nl_node_request full_req;
        size_t k;

        memset(&full_machine, 0, sizeof(full_machine));
        for (k = 0; k < NL_MAX_MACHINE_PARTS; ++k) {
            snprintf(full_machine.parts[k].name,
                     sizeof(full_machine.parts[k].name), "part%u",
                     (unsigned)k);
            CHECK_STATUS(nl_str_copy(full_machine.parts[k].value,
                                     sizeof(full_machine.parts[k].value),
                                     "v"),
                         NL_OK);
            full_machine.parts[k].present = 1;
            full_machine.parts[k].strong = 1;
        }
        full_machine.part_count = NL_MAX_MACHINE_PARTS + 1u;
        CHECK_STATUS(nl_node_request_create(&full_machine, r3_salt,
                                            "prod-r3", &full_req),
                     NL_OK);
        CHECK_INT(full_req.part_count, NL_MAX_MACHINE_PARTS);
    }

    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
}

/* ------------------------------------------------------------------ */
/* Date range legs only reachable with signed scan fields             */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_date_bounds(void) {
    int64_t t = 0;
    char buf[16];

    /* %2d accepts a sign: negative hour / minute / second reach the
     * corresponding legs of the range check. */
    CHECK_STATUS(nl_parse_date_utc("1970-01-01T-5:00:00Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("1970-01-01T00:-5:00Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("1970-01-01T00:00:-5Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("1970-01-01T23:59:59Z", &t), NL_OK);

    /* A far-past timestamp renders a negative year; "%04d" then needs 5
     * characters, so an 11-byte cap cannot hold "YYYY-MM-DD": the
     * written >= cap leg of the format guard. */
    CHECK_STATUS(nl_format_date_utc(-95000000000LL, buf, sizeof(buf)),
                 NL_OK);
    CHECK_STATUS(nl_format_date_utc(-95000000000LL, buf, 11),
                 NL_E_BUFFER_TOO_SMALL);
}

/* ------------------------------------------------------------------ */
/* Base64 decode output-capacity guard                                */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_base64_guard(void) {
    uint8_t dec[4];
    size_t n = 0;

    /* out == NULL with a non-zero cap: the last leg of the argument
     * guard. */
    CHECK_STATUS(nl_b64url_decode("AAAA", 4, NULL, 4, &n),
                 NL_E_INVALID_ARGUMENT);
    /* out == NULL with cap == 0 passes the guard and is caught by the
     * capacity check below (out_need > 0). */
    CHECK_STATUS(nl_b64url_decode("AAAA", 4, NULL, 0, &n),
                 NL_E_BUFFER_TOO_SMALL);
    /* A cap that cannot hold the decoded bytes is caught later. */
    CHECK_STATUS(nl_b64url_decode("AAAA", 4, dec, 2, &n),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_decode("AAAA", 4, dec, sizeof(dec), &n), NL_OK);
    CHECK_INT(n, 3);
}

/* ------------------------------------------------------------------ */
/* TPM kind guard                                                     */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_tpm_kind(void) {
    char kind[32];
    CHECK_STATUS(nl_platform_tpm_kind(NULL, sizeof(kind)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_kind(kind, 0), NL_E_INVALID_ARGUMENT);
}

/* ------------------------------------------------------------------ */
/* Secure-random fallback chain (/dev/urandom)                        */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_urandom_fallback(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    uint8_t buf[16];

    nl_fi_reset();
    /* getrandom fails once: the /dev/urandom fallback completes the fill. */
    nl_fi_fail_once(NL_FI_GETRANDOM, EIO);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_OK);
    nl_fi_reset();

    /* Same, plus an EINTR on the first urandom read (retried). */
    nl_fi_fail_once(NL_FI_GETRANDOM, EIO);
    nl_fi_eintr(NL_FI_READ, 1);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_OK);
    nl_fi_reset();

    /* Same, plus a hard I/O error on the first urandom read. */
    nl_fi_fail_once(NL_FI_GETRANDOM, EIO);
    nl_fi_fail_once(NL_FI_READ, EIO);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_E_CRYPTO);
    nl_fi_reset();

    /* Same, plus a urandom read that returns no bytes at all. */
    nl_fi_fail_once(NL_FI_GETRANDOM, EIO);
    nl_fi_fail_once(NL_FI_READ_ZERO, 0);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_E_CRYPTO);
    nl_fi_reset();

    /* The top-level RANDOM rule short-circuits before any syscall. */
    nl_fi_fail(NL_FI_RANDOM, 0, -1);
    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_E_CRYPTO);
    nl_fi_reset();

    CHECK_STATUS(nl_platform_random(buf, sizeof(buf)), NL_OK);
    CHECK_STATUS(nl_platform_random(NULL, 0), NL_OK);
    CHECK_STATUS(nl_platform_random(NULL, 1), NL_E_INVALID_ARGUMENT);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Read/write I/O error and EINTR edges                               */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_io_faults(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    uint8_t *data = NULL;
    size_t len = 0;
    char *path = nl_test_temp_path("r3io.bin");
    const uint8_t payload[8] = {0, 1, 2, 3, 4, 5, 6, 7};

    nl_fi_reset();

    /* read_file with a real file: EINTR once (retried), then success. */
    nl_fi_eintr(NL_FI_READ, 1);
    CHECK_STATUS(nl_platform_read_file("/etc/hosts", &data, &len), NL_OK);
    CHECK(data != NULL && len > 0);
    nl_free(data);
    nl_fi_reset();

    /* read_file with a hard read error. */
    nl_fi_fail_once(NL_FI_READ, EIO);
    CHECK_STATUS(nl_platform_read_file("/etc/hosts", &data, &len), NL_E_IO);
    nl_fi_reset();

    /* read_file whose first read returns 0 bytes (short read). */
    nl_fi_fail_once(NL_FI_READ_ZERO, 0);
    CHECK_STATUS(nl_platform_read_file("/etc/hosts", &data, &len), NL_E_IO);
    nl_fi_reset();

    /* write_file: EINTR once on the first write chunk (retried). */
    nl_fi_eintr(NL_FI_WRITE, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(payload));
    nl_free(data);
    nl_fi_reset();

    /* write_file: hard write error, temp file cleaned up. */
    nl_test_remove(path);
    nl_fi_fail_once(NL_FI_WRITE, EIO);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_IO);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);
    nl_fi_reset();

    /* write_file whose first write transfers no bytes. */
    nl_fi_fail_once(NL_FI_WRITE_ZERO, 0);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_IO);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);
    nl_fi_reset();

    nl_test_remove(path);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* snprintf failure hook and anchor parse edges                       */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_snprintf(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    const char *app = "r3snp";
    const char *app2 = "r3snp2";
    static const uint8_t garbage[] = "garbage\n";
    static const uint8_t rec7[] = "rec 7\n";
    static const uint8_t other7[] = "other 7\n";
    char apath[1200];
    char apath2[1200];
    char out[1100];
    char big[1500];
    char appbig[1160];
    char saved_data[1500];
    const char *old_data = getenv("XDG_DATA_HOME");
    const char *base = getenv("TMPDIR");
    const uint8_t payload[4] = {1, 2, 3, 4};
    uint8_t *data = NULL;
    size_t len = 0;
    size_t i;
    int64_t value = 0;
    int found = 0;
    char *tmp_path;

    nl_fi_reset();
    nl_test_anchor_clear(app);
    nl_test_anchor_clear(app2);

    /* app_dir and the anchor code read XDG_DATA_HOME; keep it inside the
     * scratch tree for the duration of the test. */
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    if (old_data != NULL) {
        strncpy(saved_data, old_data, sizeof(saved_data) - 1u);
        saved_data[sizeof(saved_data) - 1u] = '\0';
    }
    r3_setenv("XDG_DATA_HOME", base);

    r3_anchor_path(app, apath, sizeof(apath));
    r3_anchor_path(app2, apath2, sizeof(apath2));

    /* app_dir: the first snprintf (root from XDG_DATA_HOME) fails. */
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_platform_app_dir(app, out, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* app_dir: the second snprintf (the "<root>/nodelock/<app>" build)
     * fails. */
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 2);
    CHECK_STATUS(nl_platform_app_dir(app, out, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* app_dir: an oversized XDG_DATA_HOME overflows the root buffer. */
    memset(big, 'x', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';
    r3_setenv("XDG_DATA_HOME", big);
    CHECK_STATUS(nl_platform_app_dir(app, out, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);
    r3_setenv("XDG_DATA_HOME", base);

    /* app_dir: a base that still fits the root buffer but pushes the final
     * path past the mkdir helper's 1024-byte limit. */
    {
        char longbase[1024];
        memset(longbase, 'b', 1020u);
        longbase[1020] = '\0';
        r3_setenv("XDG_DATA_HOME", longbase);
        CHECK_STATUS(nl_platform_app_dir(app, out, sizeof(out)), NL_E_IO);
        r3_setenv("XDG_DATA_HOME", base);
    }

    /* app_dir: a long app name overflows the caller's buffer. */
    for (i = 0; i < sizeof(appbig) - 1u; ++i) {
        appbig[i] = 'm';
    }
    appbig[sizeof(appbig) - 1u] = '\0';
    CHECK_STATUS(nl_platform_app_dir(appbig, out, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);

    /* write_file: the temp-name snprintf fails. */
    tmp_path = nl_test_temp_path("r3snp.bin");
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_platform_write_file(tmp_path, payload, sizeof(payload)),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* A path construction failure must not be treated as a missing anchor. */
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, &found),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_INT(found, 0);
    nl_fi_reset();

    /* The same fail-closed result applies when formatting the final path. */
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 2);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, &found),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_INT(found, 0);
    nl_fi_reset();

    /* anchor_write: the anchor-path output snprintf fails. */
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 2);
    CHECK_STATUS(nl_platform_anchor_write(app, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* anchor_read: a long app name overflows the path buffer. */
    CHECK_STATUS(nl_platform_anchor_read(appbig, "rec", &value, &found),
                 NL_OK);
    CHECK_INT(found, 0);
    /* anchor_write reports the same overflow as an argument error. */
    CHECK_STATUS(nl_platform_anchor_write(appbig, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);

    /* anchor_read over a file whose first line has no "<name> <value>"
     * shape: the space probe fails and the record is not found. */
    nl_fi_add_file(apath, garbage, sizeof(garbage) - 1u);
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, &found), NL_OK);
    CHECK_INT(found, 0);

    /* anchor_write copies the unrecognized line and appends the record; a
     * real (non-virtual) read then finds it. */
    CHECK_STATUS(nl_platform_anchor_write(app, "rec", 5), NL_OK);
    nl_fi_clear_files();
    CHECK_STATUS(nl_platform_read_file(apath, &data, &len), NL_OK);
    CHECK_INT(len, sizeof("garbage\nrec 5\n") - 1u);
    CHECK(memcmp(data, "garbage\nrec 5\n", len) == 0);
    nl_free(data);
    data = NULL;
    CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 5);

    /* anchor_write: the replace-line snprintf fails.  The two anchor-path
     * snprintf calls fire first, so this is occurrence 3. */
    nl_fi_add_file(apath, rec7, sizeof(rec7) - 1u);
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 3);
    CHECK_STATUS(nl_platform_anchor_write(app, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();
    nl_fi_clear_files();

    /* anchor_write on a fresh app whose existing line does not match: the
     * copy snprintf is occurrence 3. */
    nl_fi_add_file(apath2, other7, sizeof(other7) - 1u);
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 3);
    CHECK_STATUS(nl_platform_anchor_write(app2, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* ... and the append snprintf is occurrence 4: the unmatched existing
     * line is copied first (occurrence 3), then the record is appended. */
    nl_fi_add_file(apath2, other7, sizeof(other7) - 1u);
    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 4);
    CHECK_STATUS(nl_platform_anchor_write(app2, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* Truncation: the hook reports a would-be length beyond the remaining
     * space, exercising the "(size_t)n >= out_cap - out_len" legs. */
    nl_fi_add_file(apath, rec7, sizeof(rec7) - 1u);
    nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 3);
    CHECK_STATUS(nl_platform_anchor_write(app, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();
    nl_fi_clear_files();

    nl_fi_add_file(apath2, other7, sizeof(other7) - 1u);
    nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 3);
    CHECK_STATUS(nl_platform_anchor_write(app2, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 4);
    CHECK_STATUS(nl_platform_anchor_write(app2, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();
    nl_fi_clear_files();

    /* A fresh app has no anchor file at all, so the append snprintf is the
     * first one after the two anchor-path builds (occurrence 3). */
    nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 3);
    CHECK_STATUS(nl_platform_anchor_write(app2, "rec", 5),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();
    nl_fi_clear_files();

    /* Text encoders: the shared hook covers the pre-sized snprintf guards
     * in the license, CRL, node-request and public-key encoders. */
    {
        uint8_t payload[1200];
        uint8_t blob[2400];
        size_t plen;
        size_t blen;
        size_t text_len2 = 0;
        nl_keypair kp;
        nl_key key;
        nl_machine enc_machine;
        nl_node_request enc_req;
        const char *const crl_ids[] = {"lic-r3"};

        plen = r3_license_payload_missing(payload, sizeof(payload), 0);
        blen = r3_license_binary_from(payload, plen, blob, sizeof(blob));
        CHECK(blen != 0);
        CHECK_STATUS(nl_keypair_generate(&kp, 7), NL_OK);
        CHECK_STATUS(nl_keypair_public(&kp, &key), NL_OK);
        nl_test_make_machine(&enc_machine);
        nl_test_make_request(&enc_machine, &enc_req);

        /* Encoding-error result (-1) hits the written < 0 leg. */
        nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_license_encode_text(blob, blen, out, sizeof(out),
                                            &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        /* Truncation report hits the length-mismatch leg. */
        nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 1);
        CHECK_STATUS(nl_license_encode_text(blob, blen, out, sizeof(out),
                                            &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_crl_issue(&kp, crl_ids, 1, 1700000000, 0, out,
                                  sizeof(out), &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 1);
        CHECK_STATUS(nl_crl_issue(&kp, crl_ids, 1, 1700000000, 0, out,
                                  sizeof(out), &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_node_request_to_text(&enc_req, out, sizeof(out),
                                             &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 1);
        CHECK_STATUS(nl_node_request_to_text(&enc_req, out, sizeof(out),
                                             &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_key_to_text(&key, out, sizeof(out), &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 1);
        CHECK_STATUS(nl_key_to_text(&key, out, sizeof(out), &text_len2),
                     NL_E_BUFFER_TOO_SMALL);
        nl_fi_reset();

        /* Sanity: without hooks the encoders succeed. */
        CHECK_STATUS(nl_key_to_text(&key, out, sizeof(out), &text_len2),
                     NL_OK);
        CHECK(text_len2 > 0);
        CHECK_STATUS(nl_license_encode_text(blob, blen, out, sizeof(out),
                                            &text_len2),
                     NL_OK);

        nl_keypair_free(&kp);
        nl_machine_release(&enc_machine);
    }

    nl_fi_clear_files();

    if (old_data != NULL) {
        r3_setenv("XDG_DATA_HOME", saved_data);
    } else {
        r3_unsetenv("XDG_DATA_HOME");
    }
    nl_test_anchor_clear(app);
    nl_test_anchor_clear(app2);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Long-path buffer guards                                            */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_long_paths(void) {
    char big[1400];
    char saved_config[1200];
    const char *old_config = getenv("XDG_CONFIG_HOME");
    char app60[64];
    size_t i;
    const uint8_t payload[4] = {1, 2, 3, 4};

    memset(big, 'a', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';

    /* A path longer than the temp-name buffer is rejected up front. */
    CHECK_STATUS(nl_platform_write_file(big, payload, sizeof(payload)),
                 NL_E_BUFFER_TOO_SMALL);

    /* An app name long enough to overflow the root buffer is rejected. */
    for (i = 0; i < sizeof(app60) - 1u; ++i) {
        app60[i] = 'm';
    }
    app60[sizeof(app60) - 1u] = '\0';

#if !defined(_WIN32)
    /* The XDG_CONFIG_HOME-driven anchor path and its buffer guards are
     * Linux-only; Windows anchors live in the registry. */
    if (old_config != NULL) {
        strncpy(saved_config, old_config, sizeof(saved_config) - 1u);
        saved_config[sizeof(saved_config) - 1u] = '\0';
    }
    r3_setenv("XDG_CONFIG_HOME", big);
    {
        int64_t value = 0;
        int found = 0;
        CHECK_STATUS(nl_platform_anchor_read(app60, "rec", &value, &found),
                     NL_E_BUFFER_TOO_SMALL);
        CHECK_INT(found, 0);
        CHECK_STATUS(nl_platform_anchor_write(app60, "rec", 1),
                     NL_E_BUFFER_TOO_SMALL);
    }
    if (old_config != NULL) {
        r3_setenv("XDG_CONFIG_HOME", saved_config);
    } else {
        r3_unsetenv("XDG_CONFIG_HOME");
    }
#else
    (void)app60;
#endif
}

/* ------------------------------------------------------------------ */
/* VM detection: DMI strings and the CPUID hypervisor bit             */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_cpu_vm(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    nl_machine machine;
    static const uint8_t mid[] = "0123456789abcdef0123456789abcdef\n";

    /* DMI says qemu, CPUID says no hypervisor: the DMI leg decides. */
    nl_fi_reset();
    nl_fi_set_cpu_hypervisor(0);
    nl_fi_add_file("/etc/machine-id", mid, sizeof(mid) - 1u);
    nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "qemu\n", 5);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.is_virtual_machine, 1);
    nl_machine_release(&machine);
    nl_fi_reset();

    /* No DMI evidence, CPUID says hypervisor: the CPUID leg decides. */
    nl_fi_set_cpu_hypervisor(1);
    nl_fi_add_file("/etc/machine-id", mid, sizeof(mid) - 1u);
    nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n", 9);
    nl_fi_add_file("/sys/class/dmi/id/product_name", "OptiPlex\n", 9);
    nl_fi_add_file("/proc/cpuinfo", "model name\t: Intel Core i7\n", 27);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.is_virtual_machine, 1);
    nl_machine_release(&machine);
    nl_fi_reset();

    /* Neither source reports virtualization: not a VM. */
    nl_fi_set_cpu_hypervisor(0);
    nl_fi_add_file("/etc/machine-id", mid, sizeof(mid) - 1u);
    nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n", 9);
    nl_fi_add_file("/sys/class/dmi/id/product_name", "OptiPlex\n", 9);
    nl_fi_add_file("/proc/cpuinfo", "model name\t: Intel Core i7\n", 27);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    CHECK_INT(machine.is_virtual_machine, 0);
    nl_machine_release(&machine);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* CPU model string extraction (virtual /proc/cpuinfo)                */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_cpuinfo(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    nl_machine machine;
    size_t i;
    int found = 0;
    /* 44 bytes: trailing whitespace after the colon and interior
     * whitespace inside the model string are both exercised. */
    static const char cpuinfo[] = "model name\t:  QEMU Virtual CPU "
                                  "version 2.12\n";

    nl_fi_reset();
    nl_fi_add_file("/proc/cpuinfo", cpuinfo, sizeof(cpuinfo) - 1u);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    for (i = 0; i < machine.part_count; ++i) {
        if (strcmp(machine.parts[i].name, "cpu_id") == 0) {
            found = 1;
            CHECK(strcmp(machine.parts[i].value,
                         "QEMU Virtual CPU version 2.12") == 0);
        }
    }
    CHECK_INT(found, 1);
    nl_machine_release(&machine);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Machine-id that trims to a leading NUL                             */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_machine_id_nul(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    nl_machine machine;
    size_t i;
    int have_machine_id = 0;
    /* Contents: NUL, 'x', newline.  After the trailing-newline trim the
     * value still starts with NUL, so add_part must reject it.  The
     * cpuinfo file keeps nl_machine_collect on its success path. */
    static const uint8_t mid[3] = {0x00, 'x', '\n'};
    static const char cpuinfo[] = "model name\t: Intel Core i7\n";

    nl_fi_reset();
    nl_fi_add_file("/etc/machine-id", mid, sizeof(mid));
    nl_fi_add_file("/proc/cpuinfo", cpuinfo, sizeof(cpuinfo) - 1u);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    for (i = 0; i < machine.part_count; ++i) {
        if (strcmp(machine.parts[i].name, "machine_id") == 0) {
            have_machine_id = 1;
        }
    }
    CHECK_INT(have_machine_id, 0);
    nl_machine_release(&machine);
    nl_fi_reset();

    /* Whitespace-only contents: the trailing-whitespace trim consumes
     * newline, space, tab and carriage-return characters and ends with an
     * empty value, which add_part must reject. */
    static const uint8_t blank[] = {'\r', '\t', ' ', '\n'};
    nl_fi_add_file("/etc/machine-id", blank, sizeof(blank));
    nl_fi_add_file("/proc/cpuinfo", cpuinfo, sizeof(cpuinfo) - 1u);
    memset(&machine, 0, sizeof(machine));
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    have_machine_id = 0;
    for (i = 0; i < machine.part_count; ++i) {
        if (strcmp(machine.parts[i].name, "machine_id") == 0) {
            have_machine_id = 1;
        }
    }
    CHECK_INT(have_machine_id, 0);
    nl_machine_release(&machine);
    nl_fi_reset();

    /* Each trailing-whitespace character is trimmed independently: carriage
     * return, space and tab, leaving the identifier itself intact. */
    {
        static const char *const tails[] = {"\r", " ", "\t"};
        size_t t;
        for (t = 0; t < 3u; ++t) {
            char mid[8];
            snprintf(mid, sizeof(mid), "mid%s", tails[t]);
            nl_fi_add_file("/etc/machine-id", (const uint8_t *)mid,
                           strlen(mid));
            nl_fi_add_file("/proc/cpuinfo", cpuinfo, sizeof(cpuinfo) - 1u);
            memset(&machine, 0, sizeof(machine));
            CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
            have_machine_id = 0;
            for (i = 0; i < machine.part_count; ++i) {
                if (strcmp(machine.parts[i].name, "machine_id") == 0) {
                    have_machine_id = 1;
                    CHECK(strcmp(machine.parts[i].value, "mid") == 0);
                }
            }
            CHECK_INT(have_machine_id, 1);
            nl_machine_release(&machine);
            nl_fi_reset();
        }
    }

    /* The real-file reader trims the same four characters.  Production
     * callers use fixed system paths, so drive the helper directly. */
    {
        static const char *const tails[] = {"\r", " ", "\t"};
        const char *rpath = nl_test_temp_path("r3-read-small.txt");
        char small[16];
        size_t t;

        /* Argument guard: each leg is independent. */
        CHECK_INT(nl_fi_linux_read_small(NULL, small, sizeof(small)), 0);
        CHECK_INT(nl_fi_linux_read_small(rpath, NULL, sizeof(small)), 0);
        CHECK_INT(nl_fi_linux_read_small(rpath, small, 0), 0);

        for (t = 0; t < 3u; ++t) {
            char mid[8];
            snprintf(mid, sizeof(mid), "mid%s", tails[t]);
            CHECK_STATUS(nl_platform_write_file(rpath, (const uint8_t *)mid,
                                                strlen(mid)),
                         NL_OK);
            memset(small, 0, sizeof(small));
            CHECK_INT(nl_fi_linux_read_small(rpath, small, sizeof(small)), 1);
            CHECK(strcmp(small, "mid") == 0);
        }
        nl_test_remove(rpath);
    }
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* License required-tag matrix (each tag missing exactly once)        */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_license_tags(void) {
    nl_verify_options opts;
    uint8_t payload[4096];
    uint8_t blob[8192];
    size_t plen;
    size_t blen;
    unsigned mask;
    nl_license *license = NULL;

    r3_make_opts(&opts, NULL, NL_VERIFY_FLAG_NO_SIGNATURE);

    for (mask = 0; mask < 128u; ++mask) {
        plen = r3_license_payload_missing(payload, sizeof(payload), mask);
        blen = r3_license_binary_from(payload, plen, blob, sizeof(blob));
        CHECK(blen != 0);
        if (mask == 0u) {
            CHECK_STATUS(nl_license_parse(blob, blen, &opts, &license),
                         NL_OK);
            CHECK(license != NULL);
            nl_license_free(license);
            license = NULL;
        } else {
            CHECK_STATUS(nl_license_parse(blob, blen, &opts, &license),
                         NL_E_MALFORMED);
            CHECK(license == NULL);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Store record corruption: clock.bin and crl.bin                     */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_store_records(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    const char *app = "r3-store";
    nl_store *store = NULL;
    char clock_path[1200];
    char crl_path[1200];
    char anchor[1200];
    uint8_t file[1024];
    size_t file_len;
    int64_t pin = 0;
    int found = 0;
    int64_t last_seen = 0;
    int tampered = 0;
    nl_status st;

    nl_fi_reset();
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    CHECK(store != NULL);

    nl_test_store_file_path(app, "clock.bin", clock_path,
                            sizeof(clock_path));
    nl_test_store_file_path(app, "crl.bin", crl_path, sizeof(crl_path));
    r3_anchor_path(app, anchor, sizeof(anchor));
    /* Drop records left over from previous runs of the suite. */
    nl_test_remove(clock_path);
    nl_test_remove(crl_path);

    /* --- anchor guard legs ----------------------------------------- */
    /* (1) The anchor read itself fails: the pin check fails closed. */
    CHECK_INT(nl_fi_add_file_error(anchor, NL_E_MALFORMED), 0);
    st = nl_store_crl_pin_read(store, &pin, &found);
    CHECK_STATUS(st, NL_E_MALFORMED);
    CHECK_INT(found, 0);
    nl_fi_clear_files();

    /* (2) A negative anchor value is malformed and fails closed. */
    CHECK_INT(nl_fi_add_file(anchor, "_crl -5\n", 8), 0);
    st = nl_store_crl_pin_read(store, &pin, &found);
    CHECK_STATUS(st, NL_E_MALFORMED);
    CHECK_INT(found, 0);
    nl_fi_clear_files();

    /* (3) A good anchor is accepted; persist it for the following legs. */
    CHECK_INT(nl_fi_add_file(anchor, "_crl 500\n", 9), 0);
    CHECK_STATUS(nl_store_crl_pin_read(store, &pin, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(pin, 500);
    nl_fi_clear_files();
    CHECK_STATUS(nl_platform_anchor_write(app, "_crl", 500), NL_OK);

    /* --- crl.bin guard legs ---------------------------------------- */
    /* (4) Eight bytes of junk: length ok, magic mismatch. */
    memcpy(file, "XXXXXXXX", 8u);
    CHECK_STATUS(nl_platform_write_file(crl_path, file, 8u), NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &pin, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(pin, 500); /* the anchor still provides the pin */

    /* (5) A protected record whose plaintext is not 8 bytes long: the
     * pin decode fails and the anchor wins. */
    {
        uint8_t record[7];
        memset(record, 0xAB, sizeof(record));
        file_len = r3_protected_record(file, sizeof(file), record,
                                       sizeof(record));
        CHECK(file_len != 0);
        CHECK_STATUS(nl_platform_write_file(crl_path, file, file_len),
                     NL_OK);
    }
    CHECK_STATUS(nl_store_crl_pin_read(store, &pin, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(pin, 500);

    /* (6) A valid protected record with an older pin: the anchor wins. */
    {
        uint8_t record[8];
        r3_write_i64le(record, 100);
        file_len = r3_protected_record(file, sizeof(file), record,
                                       sizeof(record));
        CHECK(file_len != 0);
        CHECK_STATUS(nl_platform_write_file(crl_path, file, file_len),
                     NL_OK);
    }
    CHECK_STATUS(nl_store_crl_pin_read(store, &pin, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(pin, 500);

    /* (7) A newer protected record now outranks the anchor. */
    {
        uint8_t record[8];
        r3_write_i64le(record, 900);
        file_len = r3_protected_record(file, sizeof(file), record,
                                       sizeof(record));
        CHECK(file_len != 0);
        CHECK_STATUS(nl_platform_write_file(crl_path, file, file_len),
                     NL_OK);
    }
    CHECK_STATUS(nl_store_crl_pin_read(store, &pin, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(pin, 900);

    /* --- clock.bin guard legs -------------------------------------- */
    /* (8) A protected clock record for a different license reads as
     * not-found (no anchor for this license id either). */
    {
        uint8_t record[32];
        size_t record_len;
        const char *other_id = "other-license";
        record_len = 9u + strlen(other_id) + 8u;
        memset(record, 0, sizeof(record));
        memcpy(record, "NLCK", 4u);
        record[4] = 1u; /* format version */
        r3_write_u32le(record + 5u, (uint32_t)strlen(other_id));
        memcpy(record + 9u, other_id, strlen(other_id));
        r3_write_i64le(record + 9u + strlen(other_id), 1700000000);
        file_len = r3_protected_record(file, sizeof(file), record,
                                       record_len);
        CHECK(file_len != 0);
        CHECK_STATUS(nl_platform_write_file(clock_path, file, file_len),
                     NL_OK);
    }
    st = nl_store_clock_read_ex(store, "lic-r3", &last_seen, &tampered);
    CHECK_STATUS(st, NL_E_NOT_FOUND);
    CHECK_INT(tampered, 0);
    CHECK_INT(last_seen, 0);

    /* (9) A damaged primary record with a usable anchor reports the
     * inconsistency and falls back to the anchor value. */
    CHECK_STATUS(nl_platform_anchor_write(app, "lic-r3", 1700000000),
                 NL_OK);
    {
        uint8_t record[4];
        memcpy(record, "junk", 4u);
        file_len = r3_protected_record(file, sizeof(file), record,
                                       sizeof(record));
        CHECK(file_len != 0);
        CHECK_STATUS(nl_platform_write_file(clock_path, file, file_len),
                     NL_OK);
    }
    st = nl_store_clock_read_ex(store, "lic-r3", &last_seen, &tampered);
    CHECK_STATUS(st, NL_OK);
    CHECK_INT(tampered, 1);
    CHECK_INT(last_seen, 1700000000);

    nl_store_close(store);
    store = NULL;
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* License check option matrix (clock flags, CRL pins, store state)   */
/* ------------------------------------------------------------------ */

void test_mcdc_r3_license_opts(void) {
#if defined(NODELOCK_FAULT_INJECTION) && !defined(_WIN32)
    nl_keypair keypair;
    nl_key key;
    nl_machine machine;
    nl_machine vm_machine;
    nl_node_request request;
    nl_issue_terms terms;
    nl_verify_options opts;
    nl_verify_options crl_opts;
    nl_license *license = NULL;
    nl_license_info info;
    const char *const features[] = {"pro"};
    const char *app = "r3-opts";
    char text[8192];
    char crl_text[2048];
    char old_crl_text[2048];
    char clock_path[1200];
    size_t text_len = 0;
    size_t crl_len = 0;
    size_t old_crl_len = 0;
    char crl2_text[2048];
    size_t crl2_len = 0;

    /* Keep the store inside the temp tree, as the other tests do. */
#if defined(_WIN32)
    {
        const char *base = getenv("TEMP");
        if (base == NULL || base[0] == '\0') {
            base = ".";
        }
        _putenv_s("XDG_DATA_HOME", base);
    }
#else
    {
        const char *base = getenv("TMPDIR");
        if (base == NULL || base[0] == '\0') {
            base = "/tmp";
        }
        r3_setenv("XDG_DATA_HOME", base);
    }
#endif

    nl_fi_reset();
    nl_test_anchor_clear(app);

    /* Pin the machine identity deterministically: this host may itself be
     * a VM, so feed neutral hardware files and force the CPUID probe to
     * "no hypervisor" while issuing and checking. */
    {
        static const uint8_t mid[] = "0123456789abcdef0123456789abcdef\n";
        nl_fi_set_cpu_hypervisor(0);
        nl_fi_add_file("/etc/machine-id", mid, sizeof(mid) - 1u);
        nl_fi_add_file("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n", 9);
        nl_fi_add_file("/sys/class/dmi/id/product_name", "OptiPlex\n", 9);
        nl_fi_add_file("/proc/cpuinfo", "model name\t: Intel Core i7\n", 27);
    }

    /* Issue against the machine the checker will actually collect. */
    CHECK_STATUS(nl_keypair_generate(&keypair, 7), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
    nl_test_make_request(&machine, &request);
    nl_test_default_terms(&terms, app, features, 1);
    terms.license_id = "lic-r3";
    terms.max_version = 9;
    terms.serial = 1;
    CHECK_STATUS(nl_issue_to_text(&keypair, &request, &terms, text,
                                  sizeof(text), &text_len),
                 NL_OK);

    /* A pair of signed CRLs: one current, one deliberately older. */
    {
        const char *const revoked_ids[] = {"some-other-license"};
        CHECK_STATUS(nl_crl_issue(&keypair, revoked_ids, 1, 1700000100, 0,
                                  crl_text, sizeof(crl_text), &crl_len),
                     NL_OK);
        CHECK_STATUS(nl_crl_issue(&keypair, revoked_ids, 1, 1700000050, 0,
                                  old_crl_text, sizeof(old_crl_text),
                                  &old_crl_len),
                     NL_OK);
    }

    /* Start from a clean clock record, anchor, and CRL pin. */
    {
        nl_store *store = NULL;
        CHECK_STATUS(nl_store_open(&store, app), NL_OK);
        CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
        nl_store_close(store);
        nl_test_store_file_path(app, "crl.bin", clock_path,
                                sizeof(clock_path));
        nl_test_remove(clock_path);
    }

    r3_make_opts(&opts, &key, 0);

    /* NULL license is rejected. */
    CHECK_STATUS(nl_license_check(NULL, &machine, 1700000000, &opts, &info),
                 NL_E_INVALID_ARGUMENT);

    /* nl_check with NULL options cannot verify the signature. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, NULL, 1700000010, &info),
                 NL_E_INVALID_ARGUMENT);

    /* First check stores the clock high-water mark (and its anchor). */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.store_available, 1);
    CHECK_INT(info.clock_rollback_detected, 0);

    /* A backwards jump fails by default. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000005, &info),
                 NL_E_CLOCK_ROLLBACK);

    /* A damaged clock record is reported as tampering (anchor still
     * readable, so the check knows the true high-water mark). */
    nl_test_store_file_path(app, "clock.bin", clock_path,
                            sizeof(clock_path));
    CHECK_STATUS(nl_platform_write_file(clock_path,
                                        (const uint8_t *)"junk", 4),
                 NL_OK);
    r3_make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_E_TAMPERED);

    /* Opting out of rollback enforcement lets the check proceed. */
    r3_make_opts(&opts, &key, NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &opts, 1700000010, &info), NL_OK);
    CHECK_INT(info.store_available, 1);

    /* --- CRL pin freshness ----------------------------------------- */
    /* A current CRL is accepted and its issued_at is pinned. */
    r3_make_opts(&crl_opts, &key, 0);
    crl_opts.crl_data = (const uint8_t *)crl_text;
    crl_opts.crl_len = crl_len;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &crl_opts, 1700000100, &info), NL_OK);

    /* An older CRL is rejected as a rollback attempt. */
    crl_opts.crl_data = (const uint8_t *)old_crl_text;
    crl_opts.crl_len = old_crl_len;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &crl_opts, 1700000100, &info),
                 NL_E_CRL_ROLLBACK);

    /* A CRL payload that cannot be parsed aborts the check. */
    crl_opts.crl_data = (const uint8_t *)"NLCRL1";
    crl_opts.crl_len = 6;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_check_at(text, &crl_opts, 1700000100, &info),
                 NL_E_MALFORMED);

    /* --- store-unavailable leg ------------------------------------- */
    /* A fresh product directory that cannot be created: the store is
     * unavailable, so the check fails closed instead of silently skipping
     * clock and CRL-pin protection. */
    {
        nl_keypair kp2;
        nl_key kp2_key;
        nl_machine m2;
        nl_node_request req2;
        nl_issue_terms t2;
        char text2[8192];
        size_t text2_len = 0;

        CHECK_STATUS(nl_keypair_generate(&kp2, 8), NL_OK);
        CHECK_STATUS(nl_keypair_public(&kp2, &kp2_key), NL_OK);
        CHECK_STATUS(nl_machine_collect(&m2, 0), NL_OK);
        nl_test_make_request(&m2, &req2);
        nl_test_default_terms(&t2, "r3-opts-nostore", features, 1);
        t2.license_id = "lic-r3-b";
        t2.serial = 2;
        CHECK_STATUS(nl_issue_to_text(&kp2, &req2, &t2, text2,
                                      sizeof(text2), &text2_len),
                     NL_OK);
        nl_test_anchor_clear(t2.product_id);

        /* nl_license_check parses the CRL with the caller's keys, so the
         * no-store leg needs a CRL signed by this keypair. */
        {
            const char *const revoked2[] = {"unrelated-license"};
            CHECK_STATUS(nl_crl_issue(&kp2, revoked2, 1, 1700000100, 0,
                                      crl2_text, sizeof(crl2_text),
                                      &crl2_len),
                         NL_OK);
        }

        r3_make_opts(&opts, &kp2_key, 0);
        opts.crl_data = (const uint8_t *)crl2_text;
        opts.crl_len = crl2_len;
        nl_fi_fail_once(NL_FI_MKDIR, EACCES);
        memset(&info, 0, sizeof(info));
        CHECK_STATUS(nl_check_at(text2, &opts, 1700000100, &info), NL_E_IO);
        CHECK_INT(info.store_available, 0);
        nl_fi_reset();

        nl_keypair_free(&kp2);
        nl_machine_release(&m2);
    }

    /* --- VM direction (direct nl_license_check) -------------------- */
    r3_make_opts(&opts, &key, 0);
    CHECK_STATUS(nl_license_parse(text, text_len, &opts, &license), NL_OK);
    CHECK(license != NULL);

    r3_make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &machine, 1700000100, &opts,
                                  &info),
                 NL_OK);

    /* NULL options skip the VM-direction gate entirely. */
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &machine, 1700000100, NULL,
                                  &info),
                 NL_OK);

    /* A machine that became virtual after issuance is rejected. */
    nl_fi_set_cpu_hypervisor(1);
    CHECK_STATUS(nl_machine_collect(&vm_machine, 0), NL_OK);
    nl_fi_set_cpu_hypervisor(-1);
    CHECK_INT(vm_machine.is_virtual_machine, 1);
    r3_make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &vm_machine, 1700000100, &opts,
                                  &info),
                 NL_E_NODE_MISMATCH);
    nl_machine_release(&vm_machine);

    /* Wrong product pin. */
    r3_make_opts(&opts, &key, 0);
    opts.expected_product_id = "other-product";
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &machine, 1700000100, &opts,
                                  &info),
                 NL_E_PRODUCT_MISMATCH);

    /* Matching product pin is accepted. */
    r3_make_opts(&opts, &key, 0);
    opts.expected_product_id = app;
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &machine, 1700000100, &opts,
                                  &info),
                 NL_OK);

    /* Not yet valid. */
    r3_make_opts(&opts, &key, 0);
    memset(&info, 0, sizeof(info));
    CHECK_STATUS(nl_license_check(license, &machine, 1700000000 - 1, &opts,
                                  &info),
                 NL_E_NOT_YET_VALID);

    nl_license_free(license);
    license = NULL;
    nl_keypair_free(&keypair);
    nl_machine_release(&machine);
    nl_fi_reset();
#else
    (void)0;
#endif
}

/* ------------------------------------------------------------------ */
/* Shared-core formatter and key-save edges (cross-platform)          */
/* ------------------------------------------------------------------ */

/* The text formatters and the password-protected key save are shared by
 * every platform, so these legs are exercised without the POSIX-only
 * environment assumptions used above. */
void test_mcdc_r3_shared_fi(void) {
#if defined(NODELOCK_FAULT_INJECTION)
    nl_keypair keypair;
    nl_key key;
    nl_node_request request;
    nl_machine machine;
    const char *ids[1];
    char text[8192];
    char *path;
    size_t len = 0;

    nl_fi_reset();
    memset(&keypair, 0, sizeof(keypair));
    CHECK_STATUS(nl_keypair_generate(&keypair, 11), NL_OK);

    /* key.c: the public-key formatter reports an encoding error. */
    memset(&key, 0, sizeof(key));
    key.kid = keypair.kid;
    memcpy(key.public_key, keypair.public_key, NL_PUBLIC_KEY_BYTES);
    nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_key_to_text(&key, text, sizeof(text), &len),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* node.c: the node-request formatter reports an encoding error. */
    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);
    nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_node_request_to_text(&request, text, sizeof(text), &len),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* sign.c: the CRL formatter reports an encoding error after the
     * signature and both base64 fields have been produced. */
    ids[0] = "lic-shared";
    nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1u, 1700000000, 1800000000, text,
                              sizeof(text), &len),
                 NL_E_BUFFER_TOO_SMALL);
    nl_fi_reset();

    /* sign.c: the password-protected save draws a KDF salt and then an AEAD
     * nonce; either random draw failing aborts the save. */
    path = nl_test_temp_path("r3-shared-key.txt");
    nl_test_remove(path);
    nl_fi_fail_at(NL_FI_RANDOM, 0, 1);
    CHECK_STATUS(nl_keypair_save(&keypair, path, "pass-phrase"),
                 NL_E_CRYPTO);
    nl_fi_reset();
    nl_fi_fail_at(NL_FI_RANDOM, 0, 2);
    CHECK_STATUS(nl_keypair_save(&keypair, path, "pass-phrase"),
                 NL_E_CRYPTO);
    nl_fi_reset();
    nl_test_remove(path);

    nl_machine_release(&machine);

    /* fingerprint.c: a TPM that is present but cannot produce an EK hash
     * contributes no tpm_ek component; a working EK hash adds one. */
    {
        size_t i;
        int have_ek;

        nl_fi_reset();
        nl_fi_set_tpm_available(1);
        nl_fi_fail(NL_FI_TPM_EK, 0, 1);
        memset(&machine, 0, sizeof(machine));
        CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
        CHECK_INT(machine.tpm_available, 1);
        for (i = 0; i < machine.part_count; ++i) {
            CHECK(strcmp(machine.parts[i].name, "tpm_ek") != 0);
        }
        nl_machine_release(&machine);

        nl_fi_reset();
        nl_fi_set_tpm_available(1);
        memset(&machine, 0, sizeof(machine));
        CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
        CHECK_INT(machine.tpm_available, 1);
        have_ek = 0;
        for (i = 0; i < machine.part_count; ++i) {
            if (strcmp(machine.parts[i].name, "tpm_ek") == 0) {
                have_ek = 1;
            }
        }
        CHECK_INT(have_ek, 1);
        nl_machine_release(&machine);
    }

    nl_keypair_free(&keypair);
    nl_fi_reset();
#else
    (void)0;
#endif
}
