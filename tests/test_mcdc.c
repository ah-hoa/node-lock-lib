/*
 * NodeLock - MC/DC-oriented boundary tests.
 *
 * These tests deliberately walk both sides of the compound conditions in the
 * parsers, policy matcher and clock logic so that Clang's -fcoverage-mcdc
 * (or gcov branch coverage) sees each condition independently.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Base64url                                                          */
/* ------------------------------------------------------------------ */

void test_mcdc_base64(void) {
    char enc[32];
    uint8_t dec[32];
    uint8_t raw[3] = {0x66, 0x6F, 0x6F};
    size_t n = 0;

    /* encode: each leg of the argument guard. */
    CHECK_STATUS(nl_b64url_encode(raw, sizeof(raw), enc, sizeof(enc), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_encode(NULL, 1, enc, sizeof(enc), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_encode(raw, sizeof(raw), NULL, sizeof(enc), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_encode(NULL, 0, enc, sizeof(enc), &n), NL_OK);
    CHECK_INT(n, 0);
    CHECK_STATUS(nl_b64url_encode(raw, 0, NULL, 0, &n),
                 NL_E_INVALID_ARGUMENT);

    /* Capacity boundaries for all three remainder classes. */
    CHECK_STATUS(nl_b64url_encode(raw, 0, enc, 0, &n), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_encode(raw, 1, enc, 2, &n), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_encode(raw, 1, enc, 3, &n), NL_OK);
    CHECK_INT(n, 2);
    CHECK_STATUS(nl_b64url_encode(raw, 2, enc, 3, &n), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_encode(raw, 2, enc, 4, &n), NL_OK);
    CHECK_INT(n, 3);
    CHECK_STATUS(nl_b64url_encode(raw, 3, enc, 4, &n), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_encode(raw, 3, enc, 5, &n), NL_OK);
    CHECK_INT(n, 4);

    /* decode: argument guard legs. */
    CHECK_STATUS(nl_b64url_decode(enc, 4, dec, sizeof(dec), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_decode(NULL, 1, dec, sizeof(dec), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_decode("AAAA", 4, NULL, 1, &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_decode(NULL, 0, NULL, 0, &n), NL_OK);
    CHECK_INT(n, 0);
    CHECK_STATUS(nl_b64url_decode("", 0, dec, 0, &n), NL_OK);
    CHECK_INT(n, 0);

    /* Length % 4 == 1 is always malformed. */
    CHECK_STATUS(nl_b64url_decode("A", 1, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("AAAAA", 5, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);

    /* Capacity boundaries for remainder classes 2 and 3. */
    CHECK_STATUS(nl_b64url_decode("Zg", 2, dec, 0, &n),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_decode("Zg", 2, dec, 1, &n), NL_OK);
    CHECK_INT(n, 1);
    CHECK_STATUS(nl_b64url_decode("Zm8", 3, dec, 1, &n),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_decode("Zm8", 3, dec, 2, &n), NL_OK);
    CHECK_INT(n, 2);

    /* Invalid characters in every position of a full group. */
    CHECK_STATUS(nl_b64url_decode("!AAA", 4, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("A!AA", 4, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("AA!A", 4, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("AAA!", 4, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);

    /* Invalid characters in the final partial group. */
    CHECK_STATUS(nl_b64url_decode("!A", 2, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("A!", 2, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("AA!", 3, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);

    /* Canonical trailing-bit checks. */
    CHECK_STATUS(nl_b64url_decode("Zg", 2, dec, sizeof(dec), &n), NL_OK);
    CHECK_INT(n, 1);
    CHECK_STATUS(nl_b64url_decode("Zh", 2, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("Zm8", 3, dec, sizeof(dec), &n), NL_OK);
    CHECK_INT(n, 2);
    CHECK_STATUS(nl_b64url_decode("Zm9", 3, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);

    /* Full groups followed by a partial group. */
    CHECK_STATUS(nl_b64url_decode("Zm9vYg", 6, dec, sizeof(dec), &n), NL_OK);
    CHECK_INT(n, 4);
    CHECK_STATUS(nl_b64url_decode("Zm9vYmE", 7, dec, sizeof(dec), &n), NL_OK);
    CHECK_INT(n, 5);
}

/* ------------------------------------------------------------------ */
/* TLV                                                                */
/* ------------------------------------------------------------------ */

void test_mcdc_tlv(void) {
    uint8_t buf[64];
    uint8_t tiny[8];
    nl_tlv_writer w;
    nl_tlv_reader r;
    uint16_t tag = 0;
    const uint8_t *val = NULL;
    size_t vlen = 0;

    /* Writer capacity branches. */
    nl_tlv_writer_init(&w, tiny, 3);
    nl_tlv_writer_u8(&w, 1, 1);
    CHECK_INT(w.err, 1);
    nl_tlv_writer_u8(&w, 2, 2); /* stays failed */
    CHECK_INT(w.err, 1);

    nl_tlv_writer_init(&w, tiny, 4);
    nl_tlv_writer_bytes(&w, 1, NULL, 0);
    CHECK_INT(w.err, 0);
    CHECK_INT(w.len, 4);
    nl_tlv_writer_u8(&w, 2, 2); /* cap - len == 0 < 4 */
    CHECK_INT(w.err, 1);

    nl_tlv_writer_init(&w, tiny, 5);
    nl_tlv_writer_bytes(&w, 1, "x", 2); /* payload does not fit */
    CHECK_INT(w.err, 1);

    /* A writer whose length already exceeds capacity. */
    nl_tlv_writer_init(&w, tiny, 8);
    w.len = 9;
    nl_tlv_writer_u8(&w, 1, 1);
    CHECK_INT(w.err, 1);

    /* All scalar writers and string NULL handling. */
    nl_tlv_writer_init(&w, buf, sizeof(buf));
    nl_tlv_writer_u8(&w, 1, 0xAA);
    nl_tlv_writer_u16(&w, 2, 0xBBCC);
    nl_tlv_writer_u32(&w, 3, 0xDDEEFF00u);
    nl_tlv_writer_i64(&w, 4, -1);
    nl_tlv_writer_bytes(&w, 5, NULL, 0);
    nl_tlv_writer_str(&w, 6, NULL);
    CHECK_INT(w.err, 0);

    nl_tlv_reader_init(&r, buf, w.len);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), 1);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, NULL, NULL), 1);
    CHECK_INT(tag, 2);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, &val, NULL), 1);
    CHECK(val != NULL);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, &vlen), 1);
    CHECK_INT(vlen, 8);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 1);
    CHECK_INT(tag, 5);
    CHECK_INT(vlen, 0);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 1);
    CHECK_INT(tag, 6);
    CHECK_INT(vlen, 0);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 0);

    /* Truncated headers at every length from 0 to 3 past the offset. */
    nl_tlv_reader_init(&r, buf, 2);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);
    nl_tlv_reader_init(&r, buf, 3);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);

    /* Payload length past the end. */
    nl_write_u16le(buf, 1);
    nl_write_u16le(buf + 2, 5);
    nl_tlv_reader_init(&r, buf, 8);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);

    /* Equal tags are allowed, decreasing tags are not. */
    nl_write_u16le(buf, 1);
    nl_write_u16le(buf + 2, 1);
    buf[4] = 'a';
    nl_write_u16le(buf + 5, 1);
    nl_write_u16le(buf + 7, 1);
    buf[9] = 'b';
    nl_tlv_reader_init(&r, buf, 10);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 1);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 1);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 0);
    nl_write_u16le(buf + 5, 0);
    nl_tlv_reader_init(&r, buf, 10);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), 1);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), -1);
    CHECK_INT(nl_tlv_reader_next(&r, &tag, &val, &vlen), -1);

    /* Empty input. */
    nl_tlv_reader_init(&r, NULL, 0);
    CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), 0);
}

/* ------------------------------------------------------------------ */
/* Fingerprint policy                                                 */
/* ------------------------------------------------------------------ */

static void build_bound_license(nl_license *lic, const nl_machine *machine,
                                const uint8_t salt[NL_SALT_BYTES]) {
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    size_t i;

    memset(lic, 0, sizeof(*lic));
    memcpy(lic->node.salt, salt, NL_SALT_BYTES);
    lic->node.policy = NL_FP_POLICY_ANY;
    lic->node.required_parts = 1;
    lic->node.part_count = machine->part_count;
    for (i = 0; i < machine->part_count; ++i) {
        snprintf(lic->node.parts[i].name, sizeof(lic->node.parts[i].name),
                 "%s", machine->parts[i].name);
        (void)nl_machine_part_hash(machine, i, salt, lic->node.parts[i].hash);
        names[i] = lic->node.parts[i].name;
        hashes[i] = lic->node.parts[i].hash;
    }
    (void)nl_fingerprint_from_hashes(salt, names, hashes, machine->part_count,
                                     lic->node.fingerprint);
    snprintf(lic->info.license_id, sizeof(lic->info.license_id), "mcdc-license");
    snprintf(lic->info.product_id, sizeof(lic->info.product_id),
             "mcdc-product");
    lic->info.format_version = 1;
    lic->info.expires_at = 0;
    lic->info.perpetual = 1;
}

void test_mcdc_policy(void) {
    nl_machine machine;
    nl_machine same;
    nl_machine one;
    nl_machine two;
    nl_machine none;
    nl_machine hidden;
    nl_license license;
    uint8_t salt[NL_SALT_BYTES];
    uint32_t matched = 99;
    int composite = 99;
    size_t i;

    for (i = 0; i < sizeof(salt); ++i) {
        salt[i] = (uint8_t)(i * 3u + 1u);
    }
    nl_test_make_machine(&machine);
    build_bound_license(&license, &machine, salt);

    same = machine;
    one = machine;
    two = machine;
    none = machine;
    hidden = machine;
    /* one: only part 0 still matches. */
    snprintf(one.parts[1].value, sizeof(one.parts[1].value), "changed-b");
    snprintf(one.parts[2].value, sizeof(one.parts[2].value), "changed-c");
    /* two: parts 0 and 1 match. */
    snprintf(two.parts[2].value, sizeof(two.parts[2].value), "changed-c");
    /* none: no part matches. */
    snprintf(none.parts[0].value, sizeof(none.parts[0].value), "changed-a");
    snprintf(none.parts[1].value, sizeof(none.parts[1].value), "changed-b");
    snprintf(none.parts[2].value, sizeof(none.parts[2].value), "changed-c");
    /* hidden: part 1 is no longer present. */
    hidden.parts[1].present = 0;

    /* Argument guard legs. */
    CHECK_INT(nl_fp_match(NULL, &machine, &matched, &composite, NULL), 0);
    CHECK_INT(matched, 0);
    CHECK_INT(composite, 0);
    CHECK_INT(nl_fp_match(&license, NULL, &matched, &composite, NULL), 0);
    CHECK_INT(nl_fp_match(&license, &machine, NULL, NULL, NULL), 1);
    license.node.part_count = 0;
    CHECK_INT(nl_fp_match(&license, &machine, &matched, &composite, NULL), 0);
    build_bound_license(&license, &machine, salt);
    machine.part_count = 0;
    CHECK_INT(nl_fp_match(&license, &machine, &matched, &composite, NULL), 0);
    machine = same;

    /* Composite match short-circuits the per-part loop. */
    license.node.policy = NL_FP_POLICY_STRICT;
    license.node.required_parts = 3;
    CHECK_INT(nl_fp_match(&license, &same, &matched, &composite, NULL), 1);
    CHECK_INT(matched, 3);
    CHECK_INT(composite, 1);

    /* STRICT requires all recorded parts. */
    CHECK_INT(nl_fp_match(&license, &two, &matched, &composite, NULL), 0);
    CHECK_INT(matched, 2);
    CHECK_INT(composite, 0);
    CHECK_INT(nl_fp_match(&license, &none, &matched, &composite, NULL), 0);
    CHECK_INT(matched, 0);

    /* ANY needs a single part. */
    license.node.policy = NL_FP_POLICY_ANY;
    CHECK_INT(nl_fp_match(&license, &one, &matched, &composite, NULL), 1);
    CHECK_INT(matched, 1);
    CHECK_INT(nl_fp_match(&license, &none, &matched, &composite, NULL), 0);

    /* N_OF_M thresholds, including the implicit required == 1 case. */
    license.node.policy = NL_FP_POLICY_N_OF_M;
    license.node.required_parts = 2;
    CHECK_INT(nl_fp_match(&license, &one, &matched, &composite, NULL), 0);
    CHECK_INT(nl_fp_match(&license, &two, &matched, &composite, NULL), 1);
    license.node.required_parts = 0;
    CHECK_INT(nl_fp_match(&license, &one, &matched, &composite, NULL), 1);
    CHECK_INT(nl_fp_match(&license, &none, &matched, &composite, NULL), 0);

    /* Missing parts do not count. */
    license.node.required_parts = 2;
    CHECK_INT(nl_fp_match(&license, &hidden, &matched, &composite, NULL), 1);
    CHECK_INT(matched, 2);

    /* Unknown policy value. */
    license.node.policy = (nl_fp_policy)99;
    CHECK_INT(nl_fp_match(&license, &same, &matched, &composite, NULL), 0);
}

/* ------------------------------------------------------------------ */
/* Clock                                                              */
/* ------------------------------------------------------------------ */

void test_mcdc_clock(void) {
    nl_clock_result r;

    nl_clock_apply(100, 100, 0, &r);
    CHECK_INT(r.effective_now, 100);
    CHECK_INT(r.rolled_back, 0);

    nl_clock_apply(100, 101, 0, &r);
    CHECK_INT(r.effective_now, 101);
    CHECK_INT(r.rolled_back, 1);

    nl_clock_apply(100, 101, 1, &r);
    CHECK_INT(r.effective_now, 101);
    CHECK_INT(r.rolled_back, 0);
    nl_clock_apply(100, 102, 1, &r);
    CHECK_INT(r.effective_now, 102);
    CHECK_INT(r.rolled_back, 1);

    /* A negative tolerance is clamped to zero. */
    nl_clock_apply(100, 100, -5, &r);
    CHECK_INT(r.effective_now, 100);
    CHECK_INT(r.rolled_back, 0);
    nl_clock_apply(100, 101, -5, &r);
    CHECK_INT(r.rolled_back, 1);

    /* No rollback when the stored value is not in the future. */
    nl_clock_apply(100, 99, 0, &r);
    CHECK_INT(r.effective_now, 100);
    CHECK_INT(r.rolled_back, 0);

    /* Negative wall clock still exercises the last_seen > now leg. */
    nl_clock_apply(-10, 0, 0, &r);
    CHECK_INT(r.effective_now, 0);
    CHECK_INT(r.rolled_back, 1);

    nl_clock_apply(0, INT64_MAX, 0, &r);
    CHECK_INT(r.effective_now, INT64_MAX);
    CHECK_INT(r.rolled_back, 1);

    nl_clock_apply(100, 101, 0, NULL);
}

/* ------------------------------------------------------------------ */
/* Time and dates                                                     */
/* ------------------------------------------------------------------ */

void test_mcdc_time(void) {
    nl_machine machine;
    nl_license license;
    nl_verify_options opts;
    uint8_t salt[NL_SALT_BYTES];
    int64_t t = 0;
    char out[32];
    size_t i;

    for (i = 0; i < sizeof(salt); ++i) {
        salt[i] = (uint8_t)(0xF0u - i);
    }
    nl_test_make_machine(&machine);
    build_bound_license(&license, &machine, salt);
    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);

    /* Date parser field boundaries. */
    CHECK_STATUS(nl_parse_date_utc(NULL, &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01", NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01T00:00:00Z", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01T23:59:59Z", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01T24:00:00Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01T00:60:00Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-01T00:00:60Z", &t),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-00-01", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-13-01", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-00", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-01-32", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-02-29", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2023-02-29", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2000-02-29", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("1900-02-29", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("1969-12-31", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("garbage", &t), NL_E_INVALID_ARGUMENT);

    /* Date formatter boundaries. */
    CHECK_STATUS(nl_format_date_utc(0, out, sizeof(out)), NL_OK);
    CHECK(strcmp(out, "1970-01-01") == 0);
    CHECK_STATUS(nl_format_date_utc(-1, out, sizeof(out)), NL_OK);
    CHECK(strcmp(out, "1969-12-31") == 0);
    CHECK_STATUS(nl_format_date_utc(INT64_MAX, out, sizeof(out)), NL_OK);
    CHECK_STATUS(nl_format_date_utc(0, out, 10), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_format_date_utc(0, NULL, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);

    /* License check time legs. */
    CHECK_STATUS(nl_license_check(NULL, &machine, 100, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_check(&license, NULL, 100, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_check(&license, &machine, -1, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);

    license.info.not_before = 0;
    license.info.expires_at = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 0, NULL, NULL), NL_OK);
    CHECK_STATUS(nl_license_check(&license, &machine, INT64_MAX, NULL, NULL),
                 NL_OK);

    license.info.not_before = 100;
    opts.clock_skew_seconds = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 90, &opts, NULL),
                 NL_E_NOT_YET_VALID);
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL),
                 NL_OK);
    opts.clock_skew_seconds = 10;
    CHECK_STATUS(nl_license_check(&license, &machine, 90, &opts, NULL), NL_OK);
    opts.clock_skew_seconds = -10; /* negative values are rejected */
    CHECK_STATUS(nl_license_check(&license, &machine, 90, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    opts.clock_skew_seconds = 0;

    license.info.not_before = 0;
    license.info.expires_at = 100;
    license.info.grace_days = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_check(&license, &machine, 101, &opts, NULL),
                 NL_E_EXPIRED);
    opts.clock_skew_seconds = 1;
    CHECK_STATUS(nl_license_check(&license, &machine, 101, &opts, NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_check(&license, &machine, 102, &opts, NULL),
                 NL_E_EXPIRED);
    opts.clock_skew_seconds = 0;

    license.info.grace_days = 2;
    CHECK_STATUS(nl_license_check(&license, &machine, 100 + 2 * 86400, &opts,
                                  NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_check(&license, &machine,
                                  100 + 2 * 86400 + 1, &opts, NULL),
                 NL_E_EXPIRED);

    license.info.expires_at = INT64_MAX;
    license.info.grace_days = 1;
    CHECK_STATUS(nl_license_check(&license, &machine, 0, &opts, NULL),
                 NL_E_EXPIRED);
    license.info.grace_days = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 0, &opts, NULL), NL_OK);

    /* CRL presence requires both pointer and length. */
    license.info.expires_at = 0;
    opts.crl_data = (const uint8_t *)"NLCRL1.bad";
    opts.crl_len = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    opts.crl_len = strlen("NLCRL1.bad");
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL),
                 NL_E_MALFORMED);
    opts.crl_data = NULL;
    opts.crl_len = 0;

    /* VM gate: physical licenses reject VM machines unless allowed. */
    machine.is_virtual_machine = 1;
    license.node.is_virtual_machine = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL),
                 NL_E_NODE_MISMATCH);
    opts.flags = NL_VERIFY_FLAG_ALLOW_VM_CHANGE;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL), NL_OK);
    opts.flags = 0;
    license.node.is_virtual_machine = 1;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL), NL_OK);

    /* The out_info pointer is optional. */
    machine.is_virtual_machine = 0;
    license.node.is_virtual_machine = 0;
    CHECK_STATUS(nl_license_check(&license, &machine, 100, &opts, NULL), NL_OK);
}

/* ------------------------------------------------------------------ */
/* Features, versions, names and strings                              */
/* ------------------------------------------------------------------ */

void test_mcdc_version(void) {
    nl_license_info info;
    static const char name1[] = "a";
    static const char name63[] =
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_";
    char name64[65];
    char small[4];
    char dst[8];
    int i;

    memset(&info, 0, sizeof(info));
    CHECK_INT(nl_feature_enabled(NULL, "x"), 0);
    CHECK_INT(nl_feature_enabled(&info, NULL), 0);
    CHECK_INT(nl_feature_enabled(&info, ""), 0);
    CHECK_INT(nl_feature_enabled(&info, "pro"), 0);
    info.feature_count = 3;
    snprintf(info.features[0], sizeof(info.features[0]), "alpha");
    snprintf(info.features[1], sizeof(info.features[1]), "beta");
    snprintf(info.features[2], sizeof(info.features[2]), "gamma");
    CHECK_INT(nl_feature_enabled(&info, "alpha"), 1);
    CHECK_INT(nl_feature_enabled(&info, "beta"), 1);
    CHECK_INT(nl_feature_enabled(&info, "gamma"), 1);
    CHECK_INT(nl_feature_enabled(&info, "Alpha"), 0);
    CHECK_INT(nl_feature_enabled(&info, "delta"), 0);

    CHECK_INT(nl_version_allowed(NULL, 0), 0);
    info.max_version = 0;
    CHECK_INT(nl_version_allowed(&info, 0), 1);
    CHECK_INT(nl_version_allowed(&info, UINT32_MAX), 1);
    info.max_version = 1;
    CHECK_INT(nl_version_allowed(&info, 0), 1);
    CHECK_INT(nl_version_allowed(&info, 1), 1);
    CHECK_INT(nl_version_allowed(&info, 2), 0);
    info.max_version = UINT32_MAX;
    CHECK_INT(nl_version_allowed(&info, UINT32_MAX), 1);

    /* App name length and character boundaries. */
    CHECK_INT(nl_is_valid_app_name(NULL), 0);
    CHECK_INT(nl_is_valid_app_name(""), 0);
    CHECK_INT(nl_is_valid_app_name(name1), 1);
    CHECK_INT(nl_is_valid_app_name(name63), 1);
    memset(name64, 'a', sizeof(name64) - 1u);
    name64[sizeof(name64) - 1u] = '\0';
    CHECK_INT(nl_is_valid_app_name(name64), 0);
    for (i = 0; i < 256; ++i) {
        char text[2];
        int expected;
        text[0] = (char)i;
        text[1] = '\0';
        expected = (i >= 'a' && i <= 'z') || (i >= 'A' && i <= 'Z') ||
                   (i >= '0' && i <= '9') || i == '.' || i == '_' ||
                   i == '-';
        /* "." alone is a traversal segment, not a usable app name. */
        if (i == '.') {
            expected = 0;
        }
        CHECK_INT(nl_is_valid_app_name(text), expected);
    }
    CHECK_INT(nl_is_valid_app_name(".."), 0);

    /* String copy guards. */
    CHECK_STATUS(nl_str_copy(NULL, sizeof(dst), "x"), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_str_copy(dst, 0, "x"), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_str_copy(dst, sizeof(dst), NULL), NL_OK);
    CHECK(dst[0] == '\0');
    CHECK_STATUS(nl_str_copy(dst, sizeof(dst), "abc"), NL_OK);
    CHECK(strcmp(dst, "abc") == 0);
    CHECK_STATUS(nl_str_copy(small, 3, "abc"), NL_E_BUFFER_TOO_SMALL);

    CHECK_STATUS(nl_tlv_copy_str(NULL, sizeof(dst), (const uint8_t *)"x", 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_tlv_copy_str(dst, 0, (const uint8_t *)"x", 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_tlv_copy_str(dst, sizeof(dst), NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_tlv_copy_str(dst, sizeof(dst), NULL, 0), NL_OK);
    CHECK(dst[0] == '\0');
    CHECK_STATUS(nl_tlv_copy_str(small, 3, (const uint8_t *)"abc", 3),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_tlv_copy_str(dst, sizeof(dst), (const uint8_t *)"abc", 3),
                 NL_OK);
    CHECK(strcmp(dst, "abc") == 0);

    /* Status strings cover every enumerator, including the default arm. */
    for (i = 0; i <= (int)NL_E_TPM + 1; ++i) {
        const char *text = nl_status_string((nl_status)i);
        CHECK(text != NULL);
        CHECK(text[0] != '\0');
    }
    CHECK(strcmp(nl_version_string(), NL_VERSION_STRING) == 0);
}
