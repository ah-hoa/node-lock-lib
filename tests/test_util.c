/*
 * NodeLock - utilities, encodings and fixture helpers.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void nl_test_make_machine_ex(nl_machine *machine, const char *a,
                             const char *b, const char *c) {
    const char *names[3] = {"machine_id", "system_uuid", "cpu_id"};
    const char *values[3] = {a, b, c};
    int strong[3] = {1, 1, 0};
    size_t i;

    memset(machine, 0, sizeof(*machine));
    for (i = 0; i < 3; ++i) {
        nl_machine_part *part;
        if (values[i] == NULL) {
            continue;
        }
        part = &machine->parts[machine->part_count];
        memset(part, 0, sizeof(*part));
        snprintf(part->name, sizeof(part->name), "%s", names[i]);
        snprintf(part->value, sizeof(part->value), "%s", values[i]);
        part->present = 1;
        part->strong = strong[i];
        machine->part_count++;
    }
    machine->is_virtual_machine = 0;
    machine->tpm_available = 0;
}

void nl_test_make_machine(nl_machine *machine) {
    nl_test_make_machine_ex(machine, "machine-aaa", "uuid-bbb", "cpu-ccc");
}

void nl_test_store_file_path(const char *app, const char *name, char *out,
                             size_t cap) {
    nl_store *store = NULL;
    const char *license_file;
    const char *slash;
    size_t prefix;
    size_t name_len;

    if (nl_store_open(&store, app) != NL_OK || store == NULL) {
        if (out != NULL && cap != 0) {
            out[0] = '\0';
        }
        return;
    }
    license_file = nl_store_path(store);
    slash = strrchr(license_file, '/');
    if (strrchr(license_file, '\\') > slash) {
        slash = strrchr(license_file, '\\');
    }
    prefix = slash == NULL ? 0u : (size_t)(slash - license_file) + 1u;
    name_len = strlen(name);
    if (prefix + name_len + 1u <= cap) {
        memcpy(out, license_file, prefix);
        memcpy(out + prefix, name, name_len + 1u);
    } else if (cap != 0) {
        out[0] = '\0';
    }
    nl_store_close(store);
}

void nl_test_make_request(const nl_machine *machine,
                          nl_node_request *request) {
    uint8_t salt[NL_SALT_BYTES];
    size_t i;
    for (i = 0; i < sizeof(salt); ++i) {
        salt[i] = (uint8_t)(i * 7u + 1u);
    }
    CHECK_STATUS(nl_node_request_create(machine, salt, "demo-product", request),
                 NL_OK);
}

void nl_test_default_terms(nl_issue_terms *terms, const char *product,
                           const char *const *features,
                           size_t feature_count) {
    memset(terms, 0, sizeof(*terms));
    terms->product_id = product;
    terms->issued_at = 1700000000;
    terms->not_before = 1700000000;
    terms->expires_at = 0;
    terms->grace_days = 0;
    terms->max_version = 0;
    terms->serial = 7;
    terms->features = features;
    terms->feature_count = feature_count;
    terms->policy = NL_FP_POLICY_N_OF_M;
    terms->required_parts = 2;
}

nl_status nl_test_issue(const nl_keypair *keypair,
                        const nl_node_request *request,
                        const nl_issue_terms *terms, char *text,
                        size_t text_cap, size_t *text_len, uint8_t **binary,
                        size_t *binary_len) {
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    nl_status st;

    if (binary != NULL) {
        *binary = NULL;
    }
    if (binary_len != NULL) {
        *binary_len = 0;
    }
    st = nl_issue_to_text(keypair, request, terms, text, text_cap, text_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_issue(keypair, request, terms, &blob, &blob_len);
    if (st != NL_OK) {
        return st;
    }
    if (binary != NULL) {
        *binary = blob;
        if (binary_len != NULL) {
            *binary_len = blob_len;
        }
    } else {
        nl_free(blob);
    }
    return NL_OK;
}

char *nl_test_temp_path(const char *name) {
    static char buffers[8][600];
    static int slot = 0;
    char *buf = buffers[slot++ & 7];
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMP");
    }
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    snprintf(buf, 600, "%s/nodelock-test-%s", base, name);
    return buf;
}

void nl_test_remove(const char *path) {
    if (path != NULL) {
        remove(path);
    }
}

/* ------------------------------------------------------------------ */

void test_tlv_roundtrip(void) {
    uint8_t buf[256];
    nl_tlv_writer w;
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t len;
    int seen = 0;

    nl_tlv_writer_init(&w, buf, sizeof(buf));
    nl_tlv_writer_u8(&w, 1, 0xAB);
    nl_tlv_writer_u16(&w, 2, 0xBEEF);
    nl_tlv_writer_u32(&w, 3, 0xDEADBEEFu);
    nl_tlv_writer_i64(&w, 4, -123456789);
    nl_tlv_writer_bytes(&w, 5, "xyz", 3);
    nl_tlv_writer_str(&w, 6, "hello");
    CHECK_INT(w.err, 0);

    nl_tlv_reader_init(&r, buf, w.len);
    while (nl_tlv_reader_next(&r, &tag, &val, &len) == 1) {
        switch (tag) {
        case 1:
            CHECK_INT(len, 1);
            CHECK_INT(val[0], 0xAB);
            seen |= 1;
            break;
        case 2:
            CHECK_INT(len, 2);
            CHECK_INT(nl_read_u16le(val), 0xBEEF);
            seen |= 2;
            break;
        case 3:
            CHECK_INT(len, 4);
            CHECK_INT(nl_read_u32le(val), 0xDEADBEEF);
            seen |= 4;
            break;
        case 4:
            CHECK_INT(len, 8);
            CHECK_INT(nl_read_i64le(val), -123456789);
            seen |= 8;
            break;
        case 5:
            CHECK_INT(len, 3);
            CHECK(memcmp(val, "xyz", 3) == 0);
            seen |= 16;
            break;
        case 6:
            CHECK_INT(len, 5);
            CHECK(memcmp(val, "hello", 5) == 0);
            seen |= 32;
            break;
        default:
            CHECK(!"unexpected tag");
            break;
        }
    }
    CHECK_INT(r.err, 0);
    CHECK_INT(seen, 63);
}

void test_tlv_rejects(void) {
    uint8_t buf[16];
    nl_tlv_writer w;

    /* Writer capacity exhaustion. */
    nl_tlv_writer_init(&w, buf, 3);
    nl_tlv_writer_u8(&w, 1, 1);
    CHECK_INT(w.err, 1);

    /* Out-of-order tags. */
    nl_write_u16le(buf, 2);
    nl_write_u16le(buf + 2, 1);
    buf[4] = 0;
    nl_write_u16le(buf + 5, 1);
    nl_write_u16le(buf + 7, 1);
    buf[9] = 0;
    {
        nl_tlv_reader r;
        uint16_t tag;
        nl_tlv_reader_init(&r, buf, 10);
        CHECK_INT(nl_tlv_reader_next(&r, &tag, NULL, NULL), 1);
        CHECK_INT(nl_tlv_reader_next(&r, &tag, NULL, NULL), -1);
        CHECK_INT(r.err, 1);
    }

    /* Truncated header. */
    {
        nl_tlv_reader r;
        nl_tlv_reader_init(&r, buf, 2);
        CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);
    }

    /* Payload length past the end. */
    nl_write_u16le(buf, 1);
    nl_write_u16le(buf + 2, 100);
    {
        nl_tlv_reader r;
        nl_tlv_reader_init(&r, buf, 4);
        CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), -1);
    }

    /* Empty input is a clean end of stream. */
    {
        nl_tlv_reader r;
        nl_tlv_reader_init(&r, NULL, 0);
        CHECK_INT(nl_tlv_reader_next(&r, NULL, NULL, NULL), 0);
    }
}

void test_base64_roundtrip(void) {
    static const char *samples[] = {"",     "f",     "fo",    "foo",
                                    "foob", "fooba", "foobar"};
    static const char *expected[] = {"",     "Zg",    "Zm8",   "Zm9v",
                                     "Zm9vYg", "Zm9vYmE", "Zm9vYmFy"};
    size_t i;
    for (i = 0; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        char enc[64];
        uint8_t dec[64];
        size_t enc_len = 0;
        size_t dec_len = 0;
        CHECK_STATUS(nl_b64url_encode((const uint8_t *)samples[i],
                                      strlen(samples[i]), enc, sizeof(enc),
                                      &enc_len),
                     NL_OK);
        CHECK(strcmp(enc, expected[i]) == 0);
        CHECK_INT(enc_len, strlen(expected[i]));
        CHECK_STATUS(nl_b64url_decode(enc, enc_len, dec, sizeof(dec),
                                      &dec_len),
                     NL_OK);
        CHECK_INT(dec_len, strlen(samples[i]));
        CHECK(memcmp(dec, samples[i], dec_len) == 0);
    }
    {
        uint8_t raw[4] = {0x00, 0xFF, 0x10, 0x80};
        char enc[16];
        uint8_t dec[4];
        size_t enc_len = 0;
        size_t dec_len = 0;
        CHECK_STATUS(nl_b64url_encode(raw, sizeof(raw), enc, sizeof(enc),
                                      &enc_len),
                     NL_OK);
        CHECK_STATUS(nl_b64url_decode(enc, enc_len, dec, sizeof(dec),
                                      &dec_len),
                     NL_OK);
        CHECK_INT(dec_len, 4);
        CHECK(memcmp(raw, dec, 4) == 0);
    }
}

void test_base64_rejects(void) {
    char enc[8];
    uint8_t dec[8];
    size_t n = 0;

    CHECK_STATUS(nl_b64url_encode((const uint8_t *)"a", 1, enc, 2, &n),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_encode(NULL, 1, enc, sizeof(enc), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_b64url_decode("Z", 1, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("!!!!", 4, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("Zh", 2, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("Zm9", 3, dec, sizeof(dec), &n),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_b64url_decode("Zm9v", 4, dec, 2, &n),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_b64url_decode(NULL, 2, dec, sizeof(dec), &n),
                 NL_E_INVALID_ARGUMENT);
}

void test_hex_and_numbers(void) {
    uint8_t raw[4] = {0x00, 0x01, 0xAB, 0xFF};
    char hex[16];
    uint8_t back[4];
    size_t hex_len = 0;
    size_t back_len = 0;
    int64_t i64 = 0;
    uint32_t u32 = 0;

    CHECK_STATUS(nl_hex_encode(raw, 4, hex, sizeof(hex), &hex_len), NL_OK);
    CHECK(strcmp(hex, "0001abff") == 0);
    CHECK_INT(hex_len, 8);
    CHECK_STATUS(nl_hex_decode(hex, back, sizeof(back), &back_len), NL_OK);
    CHECK_INT(back_len, 4);
    CHECK(memcmp(raw, back, 4) == 0);
    CHECK_STATUS(nl_hex_decode("ABC", back, sizeof(back), &back_len),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("zz", back, sizeof(back), &back_len),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_encode(raw, 4, hex, 4, &hex_len),
                 NL_E_BUFFER_TOO_SMALL);

    CHECK_STATUS(nl_parse_i64("123", &i64), NL_OK);
    CHECK_INT(i64, 123);
    CHECK_STATUS(nl_parse_i64("-5", &i64), NL_OK);
    CHECK_INT(i64, -5);
    CHECK_STATUS(nl_parse_i64("abc", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("42", &u32), NL_OK);
    CHECK_INT(u32, 42);
    CHECK_STATUS(nl_parse_u32("-1", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("4294967296", &u32), NL_E_INVALID_ARGUMENT);
}

void test_dates(void) {
    int64_t t = 0;
    char out[32];

    CHECK_STATUS(nl_parse_date_utc("1970-01-01", &t), NL_OK);
    CHECK_INT(t, 0);
    CHECK_STATUS(nl_parse_date_utc("2000-02-29", &t), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2001-02-29", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-12-31T23:59:59Z", &t), NL_OK);
    CHECK_INT(t, 1735689599);
    CHECK_STATUS(nl_parse_date_utc("not-a-date", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2024-13-01", &t), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("1969-12-31", &t), NL_E_INVALID_ARGUMENT);

    CHECK_STATUS(nl_format_date_utc(0, out, sizeof(out)), NL_OK);
    CHECK(strcmp(out, "1970-01-01") == 0);
    CHECK_STATUS(nl_format_date_utc(1735689599, out, sizeof(out)), NL_OK);
    CHECK(strcmp(out, "2024-12-31") == 0);
    CHECK_STATUS(nl_format_date_utc(0, out, 4), NL_E_BUFFER_TOO_SMALL);
}

void test_app_name(void) {
    CHECK_INT(nl_is_valid_app_name("myapp"), 1);
    CHECK_INT(nl_is_valid_app_name("My_App-1.2"), 1);
    CHECK_INT(nl_is_valid_app_name(""), 0);
    CHECK_INT(nl_is_valid_app_name("bad/name"), 0);
    CHECK_INT(nl_is_valid_app_name(NULL), 0);
    /* Directory traversal segments must never select a store. */
    CHECK_INT(nl_is_valid_app_name("."), 0);
    CHECK_INT(nl_is_valid_app_name(".."), 0);
    CHECK_INT(nl_is_valid_app_name("..."), 1);
}

void test_clock_apply(void) {
    nl_clock_result r;

    nl_clock_apply(100, 90, 10, &r);
    CHECK_INT(r.effective_now, 100);
    CHECK_INT(r.rolled_back, 0);

    nl_clock_apply(100, 100, 10, &r);
    CHECK_INT(r.effective_now, 100);
    CHECK_INT(r.rolled_back, 0);

    nl_clock_apply(100, 105, 10, &r);
    CHECK_INT(r.effective_now, 105);
    CHECK_INT(r.rolled_back, 0);

    nl_clock_apply(100, 111, 10, &r);
    CHECK_INT(r.effective_now, 111);
    CHECK_INT(r.rolled_back, 1);

    nl_clock_apply(100, 111, -5, &r);
    CHECK_INT(r.effective_now, 111);
    CHECK_INT(r.rolled_back, 1);

    nl_clock_apply(100, 90, 10, NULL);
}

void test_license_encode_decode(void) {
    uint8_t blob[12 + 8 + 64];
    uint8_t back[sizeof(blob)];
    char text[NL_MAX_TEXT_BYTES];
    size_t text_len = 0;
    size_t back_len = 0;
    size_t i;

    memcpy(blob, "NLLIC\0\0\1", 8);
    nl_write_u32le(blob + 8, 8);
    for (i = 0; i < 8; ++i) {
        blob[12 + i] = (uint8_t)i;
    }
    for (i = 0; i < 64; ++i) {
        blob[12 + 8 + i] = (uint8_t)(0x40 + i);
    }

    CHECK_STATUS(nl_license_encode_text(blob, sizeof(blob), text,
                                        sizeof(text), &text_len),
                 NL_OK);
    CHECK(strncmp(text, "NLL1.", 5) == 0);
    CHECK_STATUS(nl_license_decode_text(text, back, sizeof(back), &back_len),
                 NL_OK);
    CHECK_INT(back_len, sizeof(blob));
    CHECK(memcmp(blob, back, sizeof(blob)) == 0);

    /* Passing text through encode is idempotent. */
    {
        char same[1024];
        size_t same_len = 0;
        CHECK_STATUS(nl_license_encode_text((const uint8_t *)text, text_len,
                                            same, sizeof(same), &same_len),
                     NL_OK);
        CHECK(strcmp(text, same) == 0);
    }
    CHECK_STATUS(nl_license_decode_text("NLL1.bad", back, sizeof(back),
                                        &back_len),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_license_encode_text(blob, 20, text, sizeof(text),
                                        &text_len),
                 NL_E_MALFORMED);
}
