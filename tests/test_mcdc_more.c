/*
 * NodeLock - additional MC/DC-oriented tests.
 *
 * These tests drive the guard and error branches of the parsers that the
 * happy-path tests never touch.  Every malformed container is built from the
 * same canonical TLV primitives the library uses so the reason a case is
 * rejected is unambiguous.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Shared fixtures                                                    */
/* ------------------------------------------------------------------ */

static const uint8_t kSalt[NL_SALT_BYTES] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F};

static uint8_t kHash[NL_HASH_BYTES];

static void fill_hash(uint8_t *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        out[i] = (uint8_t)(i * 11u + 3u);
    }
}

/* Build a self-consistent node binding for the shared test machine. */
static size_t make_valid_binding(uint8_t *out, size_t cap) {
    nl_machine machine;
    nl_node_binding binding;
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    size_t len = 0;
    size_t i;

    nl_test_make_machine(&machine);
    memset(&binding, 0, sizeof(binding));
    memcpy(binding.salt, kSalt, NL_SALT_BYTES);
    binding.policy = NL_FP_POLICY_N_OF_M;
    binding.required_parts = 2;
    binding.is_virtual_machine = 0;
    binding.part_count = machine.part_count;
    for (i = 0; i < machine.part_count; ++i) {
        (void)nl_str_copy(binding.parts[i].name,
                          sizeof(binding.parts[i].name),
                          machine.parts[i].name);
        (void)nl_machine_part_hash(&machine, i, kSalt,
                                   binding.parts[i].hash);
        binding.parts[i].strong = machine.parts[i].strong;
        names[i] = binding.parts[i].name;
        hashes[i] = binding.parts[i].hash;
    }
    (void)nl_fingerprint_from_hashes(kSalt, names, hashes, binding.part_count,
                                     binding.fingerprint);
    CHECK_STATUS(nl_node_binding_encode(&binding, out, cap, &len), NL_OK);
    nl_machine_release(&machine);
    return len;
}

/* ------------------------------------------------------------------ */
/* util.c guard paths                                                 */
/* ------------------------------------------------------------------ */

void test_mcdc_util_more(void) {
    char id[40];
    char hex[16];
    uint8_t raw[4] = {0x00, 0xDE, 0xAD, 0xFF};
    uint8_t dec[4];
    size_t n = 0;
    int64_t i64 = 0;
    uint32_t u32 = 0;
    int marker = 0x1234;

    /* nl_secure_zero: each leg of (p != NULL && n != 0). */
    nl_secure_zero(NULL, 0);
    nl_secure_zero(NULL, 4);
    nl_secure_zero(&marker, 0);
    CHECK_INT(marker, 0x1234);
    nl_secure_zero(&marker, 1);

    /* nl_generate_id: output pointer and capacity guards. */
    CHECK_STATUS(nl_generate_id(NULL, sizeof(id)), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_generate_id(id, 32), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_generate_id(id, 33), NL_OK);
    CHECK_INT((int)strlen(id), 32);

    /* nl_parse_i64: every rejection leg plus a successful parse. */
    CHECK_STATUS(nl_parse_i64(NULL, &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("1", NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("x", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("12x", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("99999999999999999999999999", &i64),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_i64("-7", &i64), NL_OK);
    CHECK_INT(i64, -7);

    /* nl_parse_u32: sign, empty, overflow, trailing text and success. */
    CHECK_STATUS(nl_parse_u32(NULL, &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("1", NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("-1", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("x", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("12x", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("4294967296", &u32), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("99999999999999999999999999", &u32),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_u32("4294967295", &u32), NL_OK);
    CHECK_INT(u32, 4294967295u);

    /* Leap-year paths: 4-divisible, 100-divisible and 400-divisible. */
    CHECK_STATUS(nl_parse_date_utc("1996-02-29", &i64), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2000-02-29", &i64), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("1900-02-29", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2100-02-29", &i64), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_parse_date_utc("2400-02-29", &i64), NL_OK);
    CHECK_STATUS(nl_parse_date_utc("2023-02-29", &i64), NL_E_INVALID_ARGUMENT);

    /* nl_hex_encode: pointer, data, capacity and size-out legs. */
    CHECK_STATUS(nl_hex_encode(raw, sizeof(raw), NULL, sizeof(hex), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_hex_encode(NULL, sizeof(raw), hex, sizeof(hex), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_hex_encode(NULL, sizeof(raw), hex, 4, NULL),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_hex_encode(raw, sizeof(raw), hex, sizeof(raw) * 2u,
                               NULL),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_hex_encode(raw, sizeof(raw), hex, sizeof(hex), &n), NL_OK);
    CHECK_INT(n, sizeof(raw) * 2u);
    CHECK(strcmp(hex, "00deadff") == 0);
    CHECK_STATUS(nl_hex_encode(NULL, 0, hex, sizeof(hex), &n), NL_OK);
    CHECK_INT(n, 0);

    /* nl_hex_decode: lower, upper, digit, invalid high and invalid low. */
    CHECK_STATUS(nl_hex_decode(NULL, dec, sizeof(dec), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_hex_decode("00", NULL, sizeof(dec), &n),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_hex_decode("00", dec, sizeof(dec), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_hex_decode("0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("00ff", dec, 1, &n), NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_hex_decode("z0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("0z", dec, sizeof(dec), &n), NL_E_MALFORMED);
    /* Cover each nibble classifier leg: punctuation below every range, a
     * character between the digit and upper ranges, and one past 'f'. */
    CHECK_STATUS(nl_hex_decode(":0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("g0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("G0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("/0", dec, sizeof(dec), &n), NL_E_MALFORMED);
    CHECK_STATUS(nl_hex_decode("00aB9F", dec, 3, &n), NL_OK);
    CHECK_INT(n, 3);
    CHECK_INT(dec[0], 0x00);
    CHECK_INT(dec[1], 0xAB);
    CHECK_INT(dec[2], 0x9F);

    /* nl_find_key: argument guards and unknown key id. */
    {
        nl_key key;
        const nl_key *found = NULL;
        nl_verify_options opts;
        memset(&key, 0, sizeof(key));
        key.kid = 7;
        memset(&opts, 0, sizeof(opts));
        opts.keys = &key;
        opts.key_count = 1;
        CHECK_STATUS(nl_find_key(NULL, 7, &found), NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_find_key(&opts, 7, NULL), NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_find_key(&opts, 8, &found), NL_E_UNKNOWN_KID);
        CHECK_STATUS(nl_find_key(&opts, 7, &found), NL_OK);
        CHECK(found == &key);
    }
}

/* ------------------------------------------------------------------ */
/* key.c public-key text parser                                       */
/* ------------------------------------------------------------------ */

static int key_text_from_tlv(const uint8_t *tlv, size_t tlv_len, char *out,
                             size_t out_cap) {
    char b64[512];
    size_t b64_len = 0;
    int written;
    if (nl_b64url_encode(tlv, tlv_len, b64, sizeof(b64), &b64_len) != NL_OK) {
        return 0;
    }
    written = snprintf(out, out_cap, "NLPUB1.%s", b64);
    return written > 0 && (size_t)written < out_cap;
}

void test_mcdc_key_more(void) {
    nl_key key;
    char text[1024];
    char raw_hex[65];
    uint8_t tlv[256];
    nl_tlv_writer w;

    /* Materialize a real Ed25519 public key from a fixed seed.  A synthetic
     * byte pattern is not necessarily a curve point: libsodium rejects such
     * values outright, so the well-formed payload below would be reported as
     * malformed under the sodium backend. */
    {
        uint8_t seed[NL_CRYPTO_SEED_BYTES];
        uint8_t secret[NL_CRYPTO_SECRET_KEY_BYTES];
        fill_hash(seed, sizeof(seed));
        CHECK_INT(nl_crypto_sign_keypair(kHash, secret, seed), 0);
        nl_crypto_zero(secret, sizeof(secret));
    }
    memset(&key, 0, sizeof(key));
    key.kid = 5;
    memcpy(key.public_key, kHash, NL_PUBLIC_KEY_BYTES);

    /* Encoder argument legs. */
    CHECK_STATUS(nl_key_to_text(NULL, text, sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_to_text(&key, NULL, sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_key_to_text(&key, text, sizeof(text), NULL), NL_OK);

    /* A 64-character value that is not valid hex falls through to the
     * tagged-text prefix check and is rejected there. */
    memset(raw_hex, 'z', 64);
    raw_hex[64] = '\0';
    CHECK_STATUS(nl_key_from_text(&key, raw_hex), NL_E_MALFORMED);

    /* Version tag with the wrong length and with the wrong value. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_VERSION, "\x01\x00", 2);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 2);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    /* Missing each mandatory tag in turn. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    /* Wrong kid and public-key lengths. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1);
    nl_tlv_writer_u8(&w, NL_TAG_KEY_KID, 5);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash,
                        NL_PUBLIC_KEY_BYTES - 1u);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);

    /* A well-formed payload still parses, and unknown tags are ignored. */
    nl_tlv_writer_init(&w, tlv, sizeof(tlv));
    nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1);
    nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 9);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kHash, NL_PUBLIC_KEY_BYTES);
    nl_tlv_writer_bytes(&w, NL_TAG_KEY_ENCRYPTED, "", 0);
    CHECK(key_text_from_tlv(tlv, w.len, text, sizeof(text)));
    CHECK_STATUS(nl_key_from_text(&key, text), NL_OK);
    CHECK_INT(key.kid, 9);
    CHECK(memcmp(key.public_key, kHash, NL_PUBLIC_KEY_BYTES) == 0);
}

/* ------------------------------------------------------------------ */
/* fingerprint.c guard paths                                          */
/* ------------------------------------------------------------------ */

void test_mcdc_fingerprint_more(void) {
    nl_machine machine;
    nl_machine broken;
    nl_license license;
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    uint8_t out[NL_HASH_BYTES];
    uint8_t composite[NL_HASH_BYTES];
    uint32_t matched = 0;
    int is_composite = 0;
    size_t i;

    fill_hash(kHash, sizeof(kHash));
    nl_test_make_machine(&machine);

    /* nl_machine_part_hash argument and part-state guards. */
    (void)nl_machine_part_hash(&machine, 0, kSalt, out);
    CHECK_STATUS(nl_machine_part_hash(NULL, 0, kSalt, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(&machine, 0, NULL, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(&machine, 0, kSalt, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_part_hash(&machine, machine.part_count, kSalt, out),
                 NL_E_INVALID_ARGUMENT);

    broken = machine;
    broken.parts[0].present = 0;
    CHECK_STATUS(nl_machine_part_hash(&broken, 0, kSalt, out),
                 NL_E_NOT_FOUND);
    broken = machine;
    broken.parts[0].name[0] = '\0';
    CHECK_STATUS(nl_machine_part_hash(&broken, 0, kSalt, out),
                 NL_E_NOT_FOUND);
    broken = machine;
    broken.parts[0].value[0] = '\0';
    CHECK_STATUS(nl_machine_part_hash(&broken, 0, kSalt, out),
                 NL_E_NOT_FOUND);

    /* nl_fingerprint_from_hashes argument and count guards. */
    for (i = 0; i < machine.part_count; ++i) {
        names[i] = machine.parts[i].name;
        hashes[i] = kHash;
    }
    CHECK_STATUS(nl_fingerprint_from_hashes(NULL, names, hashes, 1, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, NULL, hashes, 1, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, names, NULL, 1, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, names, hashes, 1, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, names, hashes,
                                            NL_MAX_MACHINE_PARTS + 1u, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, names, hashes, 0, out),
                 NL_E_NODE_MISMATCH);

    /* nl_machine_fingerprint argument guards and skipped parts. */
    CHECK_STATUS(nl_machine_fingerprint(NULL, kSalt, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_fingerprint(&machine, NULL, out),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_machine_fingerprint(&machine, kSalt, NULL),
                 NL_E_INVALID_ARGUMENT);
    broken = machine;
    for (i = 0; i < broken.part_count; ++i) {
        broken.parts[i].present = 0;
    }
    CHECK_STATUS(nl_machine_fingerprint(&broken, kSalt, out),
                 NL_E_NODE_MISMATCH);
    broken = machine;
    for (i = 0; i < broken.part_count; ++i) {
        broken.parts[i].value[0] = '\0';
    }
    CHECK_STATUS(nl_machine_fingerprint(&broken, kSalt, out),
                 NL_E_NODE_MISMATCH);

    /* Composite fingerprint failure falls through to the per-part matcher. */
    memset(&license, 0, sizeof(license));
    memcpy(license.node.salt, kSalt, NL_SALT_BYTES);
    license.node.policy = NL_FP_POLICY_STRICT;
    license.node.part_count = machine.part_count;
    for (i = 0; i < machine.part_count; ++i) {
        (void)nl_str_copy(license.node.parts[i].name,
                          sizeof(license.node.parts[i].name),
                          machine.parts[i].name);
        (void)nl_machine_part_hash(&machine, i, kSalt,
                                   license.node.parts[i].hash);
    }
    (void)nl_fingerprint_from_hashes(kSalt, names, hashes, 0, composite);
    /* Build a valid composite fingerprint from the real part hashes. */
    {
        const uint8_t *real_hashes[NL_MAX_MACHINE_PARTS];
        uint8_t storage[NL_MAX_MACHINE_PARTS][NL_HASH_BYTES];
        for (i = 0; i < machine.part_count; ++i) {
            (void)nl_machine_part_hash(&machine, i, kSalt, storage[i]);
            names[i] = machine.parts[i].name;
            real_hashes[i] = storage[i];
        }
        CHECK_STATUS(nl_fingerprint_from_hashes(kSalt, names, real_hashes,
                                                machine.part_count,
                                                license.node.fingerprint),
                     NL_OK);
    }
    CHECK_INT(nl_fp_match(&license, &machine, &matched, &is_composite, NULL), 1);
    CHECK_INT(is_composite, 1);
    /* All parts hidden: composite computation fails and nothing matches. */
    CHECK_INT(nl_fp_match(&license, &broken, &matched, &is_composite, NULL), 0);
    CHECK_INT(matched, 0);
    CHECK_INT(is_composite, 0);
}

/* ------------------------------------------------------------------ */
/* node.c binding decoder                                             */
/* ------------------------------------------------------------------ */

enum {
    BF_SALT = 1,
    BF_FP = 2,
    BF_POLICY = 4,
    BF_REQUIRED = 8,
    BF_VM = 16
};

enum {
    BV_OK = 0,
    BV_SALT_LEN,
    BV_FP_LEN,
    BV_POLICY_LEN,
    BV_POLICY_VAL,
    BV_REQ_LEN,
    BV_VM_LEN,
    BV_NO_NAME,
    BV_NAME_EMPTY,
    BV_NAME_LONG,
    BV_NO_HASH,
    BV_HASH_SHORT,
    BV_NO_STRONG,
    BV_STRONG_LEN,
    BV_DUP,
    BV_UNKNOWN,
    BV_TRUNC
};

static size_t binding_build(uint8_t *out, size_t cap, unsigned include,
                            uint8_t policy, uint32_t required, int nparts,
                            int variant) {
    nl_tlv_writer w;
    int i;

    nl_tlv_writer_init(&w, out, cap);
    if ((include & BF_SALT) != 0u) {
        if (variant == BV_SALT_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_SALT, kSalt, NL_SALT_BYTES - 1u);
        } else {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_SALT, kSalt, NL_SALT_BYTES);
        }
    }
    if ((include & BF_FP) != 0u) {
        if (variant == BV_FP_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_FP, kHash, NL_HASH_BYTES - 1u);
        } else {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_FP, kHash, NL_HASH_BYTES);
        }
    }
    if ((include & BF_POLICY) != 0u) {
        if (variant == BV_POLICY_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_POLICY, "\x01\x00", 2);
        } else if (variant == BV_POLICY_VAL) {
            nl_tlv_writer_u8(&w, NL_TAG_NODE_POLICY, 99);
        } else {
            nl_tlv_writer_u8(&w, NL_TAG_NODE_POLICY, policy);
        }
    }
    if ((include & BF_REQUIRED) != 0u) {
        if (variant == BV_REQ_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQUIRED, "\x01\x00\x00", 3);
        } else {
            nl_tlv_writer_u32(&w, NL_TAG_NODE_REQUIRED, required);
        }
    }
    for (i = 0; i < nparts; ++i) {
        uint8_t sub[320];
        nl_tlv_writer sw;
        char name[NL_MAX_NAME + 1];
        nl_tlv_writer_init(&sw, sub, sizeof(sub));
        if (variant == BV_DUP) {
            snprintf(name, sizeof(name), "dup");
        } else {
            snprintf(name, sizeof(name), "p%d", i);
        }
        if (variant == BV_NAME_EMPTY) {
            name[0] = '\0';
        } else if (variant == BV_NAME_LONG) {
            memset(name, 'a', NL_MAX_NAME);
            name[NL_MAX_NAME] = '\0';
        }
        if (variant != BV_NO_NAME) {
            nl_tlv_writer_str(&sw, NL_TAG_PART_NAME, name);
        }
        if (variant != BV_NO_HASH) {
            if (variant == BV_HASH_SHORT) {
                nl_tlv_writer_bytes(&sw, NL_TAG_PART_HASH, kHash,
                                    NL_HASH_BYTES - 1u);
            } else {
                nl_tlv_writer_bytes(&sw, NL_TAG_PART_HASH, kHash,
                                    NL_HASH_BYTES);
            }
        }
        if (variant != BV_NO_STRONG) {
            if (variant == BV_STRONG_LEN) {
                nl_tlv_writer_bytes(&sw, NL_TAG_PART_STRONG, "\x00\x01", 2);
            } else {
                nl_tlv_writer_u8(&sw, NL_TAG_PART_STRONG, 1);
            }
        }
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_PART, sub, sw.len);
    }
    if ((include & BF_VM) != 0u) {
        if (variant == BV_VM_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_IS_VM, "\x00\x01", 2);
        } else {
            nl_tlv_writer_u8(&w, NL_TAG_NODE_IS_VM, 0);
        }
    }
    if (variant == BV_UNKNOWN) {
        nl_tlv_writer_u8(&w, 0x0200u, 1);
    }
    if (variant == BV_TRUNC) {
        out[w.len] = 0x03;
        out[w.len + 1u] = 0x00;
        return w.len + 2u;
    }
    return w.len;
}

void test_mcdc_binding(void) {
    uint8_t buf[2048];
    size_t len;
    nl_node_binding binding;
    nl_node_binding empty;
    nl_node_binding too_many;
    unsigned include_all = BF_SALT | BF_FP | BF_POLICY | BF_REQUIRED | BF_VM;
    static const int malformed[] = {
        BV_SALT_LEN, BV_FP_LEN,    BV_POLICY_LEN, BV_POLICY_VAL,
        BV_REQ_LEN,  BV_VM_LEN,    BV_NO_NAME,    BV_NAME_EMPTY,
        BV_NAME_LONG, BV_NO_HASH,  BV_HASH_SHORT, BV_NO_STRONG,
        BV_STRONG_LEN, BV_DUP,     BV_TRUNC};
    unsigned i;

    fill_hash(kHash, sizeof(kHash));

    /* A fully populated binding decodes and re-encodes. */
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 2,
                        2, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);
    CHECK_INT(binding.part_count, 2);
    CHECK_INT(binding.required_parts, 2);
    CHECK_INT(binding.policy, NL_FP_POLICY_N_OF_M);
    CHECK_STATUS(nl_node_binding_encode(&binding, buf, sizeof(buf), &len),
                 NL_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);

    /* Unknown trailing tags are ignored. */
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 2,
                        2, BV_UNKNOWN);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);

    /* Every local malformation is rejected. */
    for (i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
        len = binding_build(buf, sizeof(buf), include_all,
                            NL_FP_POLICY_N_OF_M, 2, 2, malformed[i]);
        CHECK_STATUS(nl_node_binding_decode(&binding, buf, len),
                     NL_E_MALFORMED);
    }

    /* Missing each required outer field, and the zero-part case. */
    {
        static const unsigned required_bits[] = {
            BF_FP | BF_POLICY | BF_REQUIRED | BF_VM,
            BF_SALT | BF_POLICY | BF_REQUIRED | BF_VM,
            BF_SALT | BF_FP | BF_REQUIRED | BF_VM,
            BF_SALT | BF_FP | BF_POLICY | BF_VM,
            BF_SALT | BF_FP | BF_POLICY | BF_REQUIRED};
        for (i = 0; i < sizeof(required_bits) / sizeof(required_bits[0]); ++i) {
            len = binding_build(buf, sizeof(buf), required_bits[i],
                                NL_FP_POLICY_N_OF_M, 1, 2, BV_OK);
            CHECK_STATUS(nl_node_binding_decode(&binding, buf, len),
                         NL_E_MALFORMED);
        }
    }
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 0,
                        0, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_E_MALFORMED);
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 1,
                        NL_MAX_MACHINE_PARTS + 1, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_E_MALFORMED);

    /* N_OF_M requires 1..part_count; other policies ignore the value. */
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 0,
                        2, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_E_MALFORMED);
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 3,
                        2, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_E_MALFORMED);
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_ANY, 0, 2,
                        BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_ANY, 99, 2,
                        BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);

    /* Decoder argument guards. */
    CHECK_STATUS(nl_node_binding_decode(NULL, buf, len), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_decode(&binding, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_decode(&binding, NULL, 0), NL_E_MALFORMED);

    /* Encoder argument and part-count guards. */
    len = binding_build(buf, sizeof(buf), include_all, NL_FP_POLICY_N_OF_M, 2,
                        2, BV_OK);
    CHECK_STATUS(nl_node_binding_decode(&empty, buf, len), NL_OK);
    too_many = empty;
    /* Re-decode into binding as well: the argument-guard calls above zeroed
     * it, and the short-buffer check needs a structurally valid binding. */
    CHECK_STATUS(nl_node_binding_decode(&binding, buf, len), NL_OK);
    empty.part_count = 0;
    too_many.part_count = NL_MAX_MACHINE_PARTS + 1u;
    CHECK_STATUS(nl_node_binding_encode(NULL, buf, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_encode(&empty, NULL, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_encode(&empty, buf, sizeof(buf), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_encode(&empty, buf, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_encode(&too_many, buf, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_binding_encode(&too_many, buf, 4, &len),
                 NL_E_INVALID_ARGUMENT);
    /* A short output buffer is reported instead of overflowing. */
    CHECK_STATUS(nl_node_binding_encode(&binding, buf, 8, &len),
                 NL_E_BUFFER_TOO_SMALL);
}

/* ------------------------------------------------------------------ */
/* node.c request parser                                              */
/* ------------------------------------------------------------------ */

enum {
    RF_VERSION = 1,
    RF_ID = 2,
    RF_PRODUCT = 4,
    RF_NODE = 8
};

static size_t request_build(uint8_t *out, size_t cap, unsigned include,
                            int version_mode, int id_mode, int product_mode,
                            int node_mode) {
    nl_tlv_writer w;
    uint8_t node[1024];
    size_t node_len;
    char id[NL_MAX_ID + 2];
    char product[NL_MAX_PRODUCT + 2];

    fill_hash(kHash, sizeof(kHash));
    if (node_mode == 0) {
        node_len = make_valid_binding(node, sizeof(node));
    } else if (node_mode == 1) {
        node_len = binding_build(node, sizeof(node),
                                 BF_SALT | BF_FP | BF_POLICY | BF_VM,
                                 NL_FP_POLICY_N_OF_M, 1, 2, BV_OK);
    } else {
        node_len = binding_build(node, sizeof(node),
                                 BF_SALT | BF_FP | BF_POLICY | BF_REQUIRED |
                                     BF_VM,
                                 NL_FP_POLICY_N_OF_M, 1, 2, BV_OK);
    }
    memset(id, 'i', sizeof(id));
    id[sizeof(id) - 1u] = '\0';
    memset(product, 'p', sizeof(product));
    product[sizeof(product) - 1u] = '\0';

    nl_tlv_writer_init(&w, out, cap);
    if ((include & RF_VERSION) != 0u) {
        if (version_mode == 1) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQ_VERSION, "\x01\x00", 2);
        } else if (version_mode == 2) {
            nl_tlv_writer_u8(&w, NL_TAG_NODE_REQ_VERSION, 2);
        } else {
            nl_tlv_writer_u8(&w, NL_TAG_NODE_REQ_VERSION, 1);
        }
    }
    if ((include & RF_ID) != 0u) {
        if (id_mode == 1) {
            nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_ID, "");
        } else if (id_mode == 2) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQ_ID, id, NL_MAX_ID);
        } else {
            nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_ID, "request-1");
        }
    }
    if ((include & RF_PRODUCT) != 0u) {
        if (product_mode == 1) {
            nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_PRODUCT, "");
        } else if (product_mode == 2) {
            nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQ_PRODUCT, product,
                                NL_MAX_PRODUCT + 1u);
        } else {
            nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_PRODUCT, "demo-product");
        }
    }
    if ((include & RF_NODE) != 0u) {
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQ_NODE, node, node_len);
    }
    return w.len;
}

void test_mcdc_request(void) {
    uint8_t buf[2048];
    size_t len = 0;
    char text[4096];
    size_t text_len = 0;
    nl_node_request request;
    nl_node_request valid;
    nl_machine machine;
    nl_machine unusable;
    char long_product[NL_MAX_PRODUCT + 2];
    char *path = nl_test_temp_path("node-request.txt");
    uint8_t *blob;
    FILE *fp;

    fill_hash(kHash, sizeof(kHash));
    nl_test_make_machine(&machine);

    /* Valid outer payload round trip. */
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_PRODUCT |
                                             RF_NODE,
                        0, 0, 0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len), NL_OK);
    CHECK_INT(request.part_count, machine.part_count);
    CHECK(strcmp(request.request_id, "request-1") == 0);
    valid = request;

    /* Version length/value, empty/oversized id, oversized product. */
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 1, 0,
                        0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 2, 0,
                        0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 0, 1,
                        0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 0, 2,
                        0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_PRODUCT |
                                             RF_NODE,
                        0, 0, 2, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    /* An empty product id is legal. */
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_PRODUCT |
                                             RF_NODE,
                        0, 0, 1, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len), NL_OK);

    /* Missing mandatory outer fields. */
    len = request_build(buf, sizeof(buf), RF_ID | RF_NODE, 0, 0, 0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_NODE, 0, 0, 0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID, 0, 0, 0, 0);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);

    /* Malformed embedded bindings and a fingerprint mismatch. */
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 0, 0,
                        0, 1);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 0, 0,
                        0, 2);
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len),
                 NL_E_MALFORMED);

    /* Reader error (truncated header) is reported as malformed. */
    len = request_build(buf, sizeof(buf), RF_VERSION | RF_ID | RF_NODE, 0, 0,
                        0, 0);
    buf[len] = 0x03;
    buf[len + 1u] = 0x00;
    CHECK_STATUS(nl_node_request_parse_payload(&request, buf, len + 2u),
                 NL_E_MALFORMED);

    /* Parser argument guards. */
    CHECK_STATUS(nl_node_request_parse_payload(NULL, buf, len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_parse_payload(&request, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_parse_payload(&request, NULL, 0),
                 NL_E_MALFORMED);

    /* Direct validate() mutations. */
    CHECK_STATUS(nl_node_request_validate(NULL), NL_E_INVALID_ARGUMENT);
    request = valid;
    request.format_version = 0;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.request_id[0] = '\0';
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.part_count = 0;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.part_count = NL_MAX_MACHINE_PARTS + 1u;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.policy = (nl_fp_policy)99;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.policy = NL_FP_POLICY_N_OF_M;
    request.required_parts = 0;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.required_parts = (uint32_t)request.part_count + 1u;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.policy = NL_FP_POLICY_STRICT;
    request.required_parts = 0;
    CHECK_STATUS(nl_node_request_validate(&request), NL_OK);
    request = valid;
    request.policy = NL_FP_POLICY_ANY;
    request.required_parts = 0;
    CHECK_STATUS(nl_node_request_validate(&request), NL_OK);
    request = valid;
    request.parts[0].name[0] = '\0';
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    (void)nl_str_copy(request.parts[1].name, sizeof(request.parts[1].name),
                      request.parts[0].name);
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);
    request = valid;
    request.fingerprint[0] ^= 0xFFu;
    CHECK_STATUS(nl_node_request_validate(&request), NL_E_MALFORMED);

    /* request_create guards. */
    CHECK_STATUS(nl_node_request_create(NULL, kSalt, "p", &request),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_create(&machine, kSalt, "p", NULL),
                 NL_E_INVALID_ARGUMENT);
    memset(&unusable, 0, sizeof(unusable));
    unusable.part_count = 2;
    CHECK_STATUS(nl_node_request_create(&unusable, kSalt, "p", &request),
                 NL_E_NODE_MISMATCH);
    /* A present part with an empty value is skipped just like an absent one. */
    memset(&unusable, 0, sizeof(unusable));
    unusable.part_count = 1;
    unusable.parts[0].present = 1;
    (void)nl_str_copy(unusable.parts[0].name, sizeof(unusable.parts[0].name),
                      "machine_id");
    unusable.parts[0].value[0] = '\0';
    CHECK_STATUS(nl_node_request_create(&unusable, kSalt, "p", &request),
                 NL_E_NODE_MISMATCH);
    memset(long_product, 'p', sizeof(long_product));
    long_product[sizeof(long_product) - 1u] = '\0';
    CHECK_STATUS(nl_node_request_create(&machine, kSalt, long_product,
                                        &request),
                 NL_E_BUFFER_TOO_SMALL);
    /* A NULL salt asks the library for a random one; a NULL product is "". */
    CHECK_STATUS(nl_node_request_create(&machine, NULL, NULL, &request), NL_OK);
    CHECK_INT(request.product_id[0], 0);

    /* Text encoder/parser guards and round trip. */
    CHECK_STATUS(nl_node_request_encode(NULL, buf, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_encode(&valid, NULL, sizeof(buf), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_encode(&valid, buf, sizeof(buf), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(NULL, text, sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(&valid, text, sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(&valid, NULL, sizeof(text), &text_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(&valid, text, 4, &text_len),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_node_request_to_text(&valid, text, sizeof(text),
                                         &text_len),
                 NL_OK);
    CHECK_STATUS(nl_node_request_from_text(NULL, &request),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_from_text(text, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_from_text("NLR1", &request), NL_E_MALFORMED);
    CHECK_STATUS(nl_node_request_from_text("NLR1.@@@@", &request),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_node_request_from_text(text, &request), NL_OK);

    /* Files: argument guards, trailing whitespace, and oversize input. */
    CHECK_STATUS(nl_node_request_from_file(NULL, &request),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_from_file(path, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)text, text_len),
                 NL_OK);
    CHECK_STATUS(nl_node_request_from_file(path, &request), NL_OK);
    nl_test_remove(path);

    fp = fopen(path, "wb");
    CHECK(fp != NULL);
    if (fp != NULL) {
        fwrite(text, 1, text_len, fp);
        fwrite("\r\n \t", 1, 4, fp);
        fclose(fp);
    }
    CHECK_STATUS(nl_node_request_from_file(path, &request), NL_OK);
    nl_test_remove(path);

    /* A file containing only whitespace trims down to an empty string. */
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)" \r\n\t", 4),
                 NL_OK);
    CHECK_STATUS(nl_node_request_from_file(path, &request), NL_E_MALFORMED);
    nl_test_remove(path);

    blob = (uint8_t *)malloc(NL_MAX_TEXT_BYTES + 1u);
    CHECK(blob != NULL);
    if (blob != NULL) {
        memset(blob, 'x', NL_MAX_TEXT_BYTES + 1u);
        CHECK_STATUS(nl_platform_write_file(path, blob,
                                            NL_MAX_TEXT_BYTES + 1u),
                     NL_OK);
        CHECK_STATUS(nl_node_request_from_file(path, &request),
                     NL_E_MALFORMED);
        nl_free(blob);
    }
    nl_test_remove(path);
}

/* ------------------------------------------------------------------ */
/* crl.c parser and text container                                    */
/* ------------------------------------------------------------------ */

enum {
    CV_OK = 0,
    CV_VER_LEN,
    CV_VER_VAL,
    CV_ENTRY_EMPTY,
    CV_ENTRY_MAX,
    CV_ISSUED_NEG,
    CV_EXPIRES_NEG,
    CV_NO_VERSION,
    CV_NO_KID,
    CV_NO_ISSUED,
    CV_NO_EXPIRES,
    CV_TRUNC
};

static size_t crl_payload_build(uint8_t *out, size_t cap, int variant) {
    nl_tlv_writer w;
    char entry[NL_MAX_ID];
    int64_t issued = 1700000000;
    int64_t expires = 1800000000;

    if (variant == CV_ISSUED_NEG) {
        issued = -1;
    }
    if (variant == CV_EXPIRES_NEG) {
        expires = -1;
    }
    memset(entry, 'e', sizeof(entry));

    nl_tlv_writer_init(&w, out, cap);
    if (variant != CV_NO_VERSION) {
        if (variant == CV_VER_LEN) {
            nl_tlv_writer_bytes(&w, NL_TAG_CRL_VERSION, "\x01\x00", 2);
        } else if (variant == CV_VER_VAL) {
            nl_tlv_writer_u8(&w, NL_TAG_CRL_VERSION, 2);
        } else {
            nl_tlv_writer_u8(&w, NL_TAG_CRL_VERSION, 1);
        }
    }
    if (variant != CV_NO_KID) {
        nl_tlv_writer_u16(&w, NL_TAG_CRL_KID, 7);
    }
    if (variant != CV_NO_ISSUED) {
        nl_tlv_writer_i64(&w, NL_TAG_CRL_ISSUED_AT, issued);
    }
    if (variant != CV_NO_EXPIRES) {
        nl_tlv_writer_i64(&w, NL_TAG_CRL_EXPIRES_AT, expires);
    }
    if (variant == CV_ENTRY_EMPTY) {
        nl_tlv_writer_bytes(&w, NL_TAG_CRL_ENTRY, NULL, 0);
    } else if (variant == CV_ENTRY_MAX) {
        nl_tlv_writer_bytes(&w, NL_TAG_CRL_ENTRY, entry, NL_MAX_ID);
    }
    if (variant == CV_TRUNC) {
        out[w.len] = 0x04;
        out[w.len + 1u] = 0x00;
        return w.len + 2u;
    }
    return w.len;
}

static int crl_text_from(const uint8_t *payload, size_t len, size_t sig_len,
                         char *out, size_t out_cap) {
    char pb[4096];
    char sb[256];
    uint8_t sig[NL_SIGNATURE_BYTES];
    size_t pl = 0;
    size_t sl = 0;
    int written;

    memset(sig, 0, sizeof(sig));
    if (sig_len > sizeof(sig)) {
        sig_len = sizeof(sig);
    }
    if (nl_b64url_encode(payload, len, pb, sizeof(pb), &pl) != NL_OK) {
        return 0;
    }
    if (nl_b64url_encode(sig, sig_len, sb, sizeof(sb), &sl) != NL_OK) {
        return 0;
    }
    written = snprintf(out, out_cap, "NLCRL1.%s.%s", pb, sb);
    return written > 0 && (size_t)written < out_cap;
}

static void crl_payload_release(nl_crl *crl) {
    size_t i;
    if (crl->license_ids != NULL) {
        for (i = 0; i < crl->license_id_count; ++i) {
            nl_free(crl->license_ids[i]);
        }
        nl_free(crl->license_ids);
        crl->license_ids = NULL;
    }
}

void test_mcdc_crl_more(void) {
    uint8_t payload[512];
    size_t plen;
    nl_crl crl;
    nl_crl *parsed = NULL;
    nl_verify_options opts;
    char text[4096];
    char b64[4096];
    size_t b64_len = 0;
    int revoked = 0;
    static const int malformed[] = {
        CV_VER_LEN,   CV_VER_VAL,   CV_ENTRY_EMPTY, CV_ENTRY_MAX,
        CV_ISSUED_NEG, CV_EXPIRES_NEG, CV_NO_VERSION, CV_NO_KID,
        CV_NO_ISSUED, CV_NO_EXPIRES, CV_TRUNC};

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = NL_VERIFY_FLAG_NO_SIGNATURE;
    memset(&crl, 0, sizeof(crl));

    /* Direct payload parser guards and every rejection leg. */
    CHECK_STATUS(nl_crl_parse_payload(NULL, payload, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse_payload(&crl, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    memset(&crl, 0, sizeof(crl));
    CHECK_STATUS(nl_crl_parse_payload(&crl, NULL, 0), NL_E_MALFORMED);
    crl_payload_release(&crl);
    plen = crl_payload_build(payload, sizeof(payload), CV_OK);
    CHECK_STATUS(nl_crl_parse_payload(&crl, payload, plen), NL_OK);
    crl.license_id_count = 0;
    crl_payload_release(&crl);
    {
        unsigned i;
        for (i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
            memset(&crl, 0, sizeof(crl));
            plen = crl_payload_build(payload, sizeof(payload), malformed[i]);
            CHECK_STATUS(nl_crl_parse_payload(&crl, payload, plen),
                         NL_E_MALFORMED);
            crl_payload_release(&crl);
        }
    }

    /* A valid entry parses and is visible to is_revoked. */
    {
        nl_tlv_writer w;
        nl_tlv_writer_init(&w, payload, sizeof(payload));
        nl_tlv_writer_u8(&w, NL_TAG_CRL_VERSION, 1);
        nl_tlv_writer_u16(&w, NL_TAG_CRL_KID, 7);
        nl_tlv_writer_i64(&w, NL_TAG_CRL_ISSUED_AT, 1700000000);
        nl_tlv_writer_i64(&w, NL_TAG_CRL_EXPIRES_AT, 1800000000);
        nl_tlv_writer_str(&w, NL_TAG_CRL_ENTRY, "revoked-1");
        CHECK(crl_text_from(payload, w.len, NL_SIGNATURE_BYTES, text,
                            sizeof(text)));
        CHECK_STATUS(nl_crl_parse(text, strlen(text), &opts, &parsed), NL_OK);
        CHECK(parsed != NULL);
        CHECK_STATUS(nl_crl_is_revoked(parsed, "revoked-1", 1700000001,
                                       &revoked),
                     NL_OK);
        CHECK_INT(revoked, 1);
        CHECK_STATUS(nl_crl_is_revoked(parsed, "other", 1700000001, &revoked),
                     NL_OK);
        CHECK_INT(revoked, 0);
        /* Past the CRL expiry the list cannot be trusted: fail closed. */
        CHECK_STATUS(nl_crl_is_revoked(parsed, "revoked-1", 1800000001,
                                       &revoked),
                     NL_E_CRL_EXPIRED);
        CHECK_INT(revoked, 0);
        nl_crl_free(parsed);
        parsed = NULL;
    }

    /* verify() and is_revoked() argument guards. */
    CHECK_STATUS(nl_crl_verify(NULL, &opts), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_verify(&crl, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_is_revoked(NULL, "x", 0, &revoked),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_is_revoked(&crl, NULL, 0, &revoked),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_is_revoked(&crl, "x", 0, NULL),
                 NL_E_INVALID_ARGUMENT);
    nl_crl_free(NULL);

    /* Text container guards. */
    CHECK_STATUS(nl_crl_parse(NULL, 1, &opts, &parsed),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse("NLCRL1.x", 8, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse("x", 1, &opts, &parsed), NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLC", 3, &opts, &parsed), NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.@@@@", strlen("NLCRL1.@@@@"), &opts,
                              &parsed),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA", strlen("NLCRL1.AAAA"), &opts,
                              &parsed),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA.@@@@", strlen("NLCRL1.AAAA.@@@@"),
                              &opts, &parsed),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA.AAAA.AAAA",
                              strlen("NLCRL1.AAAA.AAAA.AAAA"), &opts,
                              &parsed),
                 NL_E_MALFORMED);
    /* A payload that is not valid base64url. */
    CHECK_STATUS(nl_crl_parse("NLCRL1.%%%%.AAAA", strlen("NLCRL1.%%%%.AAAA"),
                              &opts, &parsed),
                 NL_E_MALFORMED);
    /* opts == NULL reaches the signature-required branch. */
    plen = crl_payload_build(payload, sizeof(payload), CV_OK);
    CHECK(crl_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                        sizeof(text)));
    CHECK_STATUS(nl_crl_parse(text, strlen(text), NULL, &parsed),
                 NL_E_INVALID_ARGUMENT);

    /* A wrong-length signature decodes but is rejected. */
    CHECK(crl_text_from(payload, plen, 1, text, sizeof(text)));
    CHECK_STATUS(nl_crl_parse(text, strlen(text), &opts, &parsed),
                 NL_E_MALFORMED);
    nl_crl_free(parsed);
    parsed = NULL;

    /* Oversize input is rejected before any allocation. */
    {
        uint8_t *big = (uint8_t *)malloc(NL_MAX_TEXT_BYTES + 1u);
        CHECK(big != NULL);
        if (big != NULL) {
            memset(big, 'A', NL_MAX_TEXT_BYTES + 1u);
            memcpy(big, "NLCRL1.", 7);
            CHECK_STATUS(nl_crl_parse(big, NL_MAX_TEXT_BYTES + 1u, &opts,
                                      &parsed),
                         NL_E_MALFORMED);
            nl_free(big);
        }
    }

    /* Trailing whitespace is trimmed from the text form. */
    if (nl_b64url_encode(payload, plen, b64, sizeof(b64), &b64_len) == NL_OK) {
        char sb[256];
        size_t sb_len = 0;
        uint8_t sig[NL_SIGNATURE_BYTES];
        int written;
        memset(sig, 0, sizeof(sig));
        CHECK_STATUS(nl_b64url_encode(sig, sizeof(sig), sb, sizeof(sb),
                                      &sb_len),
                     NL_OK);
        written = snprintf(text, sizeof(text), "NLCRL1.%s.%s\r\n \t\t", b64,
                           sb);
        CHECK(written > 0);
        CHECK_STATUS(nl_crl_parse(text, strlen(text), &opts, &parsed), NL_OK);
        nl_crl_free(parsed);
        parsed = NULL;
    }

    /* Input that is only whitespace trims down to nothing. */
    CHECK_STATUS(nl_crl_parse(" \t\r\n", 4, &opts, &parsed),
                 NL_E_MALFORMED);
}

/* ------------------------------------------------------------------ */
/* license.c payload, text and file containers                        */
/* ------------------------------------------------------------------ */

enum {
    LV_OK = 0,
    LV_VER_LEN,
    LV_VER_VAL,
    LV_ID_EMPTY,
    LV_ID_LONG,
    LV_PRODUCT_EMPTY,
    LV_PRODUCT_LONG,
    LV_ISSUED_LEN,
    LV_NOT_BEFORE_LEN,
    LV_EXPIRES_LEN,
    LV_ISSUED_NEG,
    LV_NOT_BEFORE_NEG,
    LV_EXPIRES_NEG,
    LV_EXPIRES_EARLY,
    LV_NO_NODE,
    LV_FEATURE_EMPTY,
    LV_FEATURE_LONG,
    LV_TAG_LOW,
    LV_TAG_HIGH,
    LV_DUP,
    LV_NODE_BAD,
    LV_TRUNC
};

static size_t license_payload_build(uint8_t *out, size_t cap, int variant) {
    nl_tlv_writer w;
    uint8_t node[1200];
    size_t node_len;
    char id[NL_MAX_ID + 2];
    char product[NL_MAX_PRODUCT + 2];
    char feature[NL_MAX_FEATURE + 2];
    int64_t issued = 1700000000;
    int64_t not_before = 1700000000;
    int64_t expires = 0;

    memset(id, 'i', sizeof(id));
    id[sizeof(id) - 1u] = '\0';
    id[NL_MAX_ID] = '\0';
    memset(product, 'p', sizeof(product));
    product[sizeof(product) - 1u] = '\0';
    product[NL_MAX_PRODUCT] = '\0';
    memset(feature, 'f', sizeof(feature));
    feature[sizeof(feature) - 1u] = '\0';
    feature[NL_MAX_FEATURE] = '\0';

    if (variant == LV_ISSUED_NEG) {
        issued = -1;
    } else if (variant == LV_NOT_BEFORE_NEG) {
        not_before = -1;
    } else if (variant == LV_EXPIRES_NEG) {
        expires = -1;
    } else if (variant == LV_EXPIRES_EARLY) {
        expires = 1600000000;
    }
    if (variant == LV_NODE_BAD) {
        node_len = binding_build(node, sizeof(node),
                                 BF_SALT | BF_FP | BF_POLICY | BF_VM,
                                 NL_FP_POLICY_N_OF_M, 1, 2, BV_OK);
    } else {
        node_len = make_valid_binding(node, sizeof(node));
    }

    nl_tlv_writer_init(&w, out, cap);
    if (variant == LV_TAG_LOW) {
        nl_tlv_writer_u8(&w, 0x0000u, 1);
    }
    if (variant == LV_VER_LEN) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_VERSION, "\x01\x00", 2);
    } else if (variant == LV_VER_VAL) {
        nl_tlv_writer_u8(&w, NL_TAG_LICENSE_VERSION, 2);
    } else {
        nl_tlv_writer_u8(&w, NL_TAG_LICENSE_VERSION, 1);
    }
    if (variant == LV_DUP) {
        nl_tlv_writer_u8(&w, NL_TAG_LICENSE_VERSION, 1);
    }
    nl_tlv_writer_u16(&w, NL_TAG_LICENSE_KID, 7);
    if (variant == LV_ID_EMPTY) {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_ID, "");
    } else if (variant == LV_ID_LONG) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_ID, id, NL_MAX_ID + 1u);
    } else {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_ID, "lic-1");
    }
    if (variant == LV_PRODUCT_EMPTY) {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_PRODUCT, "");
    } else if (variant == LV_PRODUCT_LONG) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_PRODUCT, product,
                            NL_MAX_PRODUCT + 1u);
    } else {
        nl_tlv_writer_str(&w, NL_TAG_LICENSE_PRODUCT, "prod-1");
    }
    if (variant == LV_ISSUED_LEN) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_ISSUED_AT, "\x01\x02\x03\x04"
                                                         "\x05\x06\x07",
                            7);
    } else {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_ISSUED_AT, issued);
    }
    if (variant == LV_NOT_BEFORE_LEN) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_NOT_BEFORE, "\x01\x02\x03\x04"
                                                            "\x05\x06\x07",
                            7);
    } else {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_NOT_BEFORE, not_before);
    }
    if (variant == LV_EXPIRES_LEN) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_EXPIRES_AT, "\x01\x02\x03\x04"
                                                            "\x05\x06\x07",
                            7);
    } else {
        nl_tlv_writer_i64(&w, NL_TAG_LICENSE_EXPIRES_AT, expires);
    }
    if (variant == LV_FEATURE_EMPTY) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_FEATURE, NULL, 0);
    } else if (variant == LV_FEATURE_LONG) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_FEATURE, feature,
                            NL_MAX_FEATURE);
    }
    if (variant != LV_NO_NODE) {
        nl_tlv_writer_bytes(&w, NL_TAG_LICENSE_NODE, node, node_len);
    }
    if (variant == LV_TAG_HIGH) {
        nl_tlv_writer_u8(&w, 0x0065u, 1);
    }
    if (variant == LV_TRUNC) {
        out[w.len] = 0x01;
        out[w.len + 1u] = 0x00;
        return w.len + 2u;
    }
    return w.len;
}

static int license_text_from(const uint8_t *payload, size_t len,
                             size_t sig_len, char *out, size_t out_cap) {
    char pb[8192];
    char sb[256];
    uint8_t sig[NL_SIGNATURE_BYTES];
    size_t pl = 0;
    size_t sl = 0;
    int written;

    memset(sig, 0, sizeof(sig));
    if (sig_len > sizeof(sig)) {
        sig_len = sizeof(sig);
    }
    if (nl_b64url_encode(payload, len, pb, sizeof(pb), &pl) != NL_OK) {
        return 0;
    }
    if (nl_b64url_encode(sig, sig_len, sb, sizeof(sb), &sl) != NL_OK) {
        return 0;
    }
    written = snprintf(out, out_cap, "NLL1.%s.%s", pb, sb);
    return written > 0 && (size_t)written < out_cap;
}

static size_t license_binary_from(const uint8_t *payload, size_t len,
                                  uint8_t *out, size_t out_cap) {
    static const uint8_t magic[8] = {'N', 'L', 'L', 'I', 'C', 0, 0, 1};
    size_t need = 12u + len + NL_SIGNATURE_BYTES;
    if (need > out_cap) {
        return 0;
    }
    memcpy(out, magic, sizeof(magic));
    nl_write_u32le(out + 8u, (uint32_t)len);
    memcpy(out + 12u, payload, len);
    memset(out + 12u + len, 0, NL_SIGNATURE_BYTES);
    return need;
}

void test_mcdc_license_parse(void) {
    uint8_t payload[4096];
    size_t plen;
    uint8_t binary[8192];
    size_t blen;
    nl_license *license = NULL;
    nl_license base;
    nl_license_info info;
    nl_verify_options opts;
    char text[NL_MAX_TEXT_BYTES];
    char *path = nl_test_temp_path("mcdc-license.txt");
    static const int malformed[] = {
        LV_VER_LEN,    LV_VER_VAL,      LV_ID_EMPTY,   LV_ID_LONG,
        LV_PRODUCT_EMPTY, LV_PRODUCT_LONG, LV_ISSUED_LEN, LV_NOT_BEFORE_LEN,
        LV_EXPIRES_LEN, LV_ISSUED_NEG,  LV_NOT_BEFORE_NEG, LV_EXPIRES_NEG,
        LV_EXPIRES_EARLY, LV_FEATURE_EMPTY, LV_FEATURE_LONG, LV_DUP,
        LV_NODE_BAD,   LV_TRUNC};

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.flags = NL_VERIFY_FLAG_NO_SIGNATURE;
    fill_hash(kHash, sizeof(kHash));

    /* A valid payload parses and yields consistent metadata. */
    plen = license_payload_build(payload, sizeof(payload), LV_OK);
    CHECK(license_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                            sizeof(text)));
    CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license), NL_OK);
    CHECK(license != NULL);
    if (license != NULL) {
        CHECK_STATUS(nl_license_info_copy(license, &info), NL_OK);
        CHECK_INT(info.format_version, 1);
        CHECK_INT(info.key_id, 7);
        base = *license;
        nl_license_free(license);
        license = NULL;
    } else {
        memset(&base, 0, sizeof(base));
    }

    /* Unknown low/high tags are skipped, not rejected. */
    {
        static const int skipped[] = {LV_TAG_LOW, LV_TAG_HIGH};
        unsigned i;
        for (i = 0; i < sizeof(skipped) / sizeof(skipped[0]); ++i) {
            plen = license_payload_build(payload, sizeof(payload), skipped[i]);
            CHECK(license_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                                    sizeof(text)));
            CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                         NL_OK);
            nl_license_free(license);
            license = NULL;
        }
    }

    /* Every malformed payload is rejected. */
    {
        unsigned i;
        for (i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
            plen = license_payload_build(payload, sizeof(payload),
                                         malformed[i]);
            CHECK(license_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                                    sizeof(text)));
            CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                         NL_E_MALFORMED);
            CHECK(license == NULL);
        }
    }

    /* Missing the node tag is rejected. */
    plen = license_payload_build(payload, sizeof(payload), LV_NO_NODE);
    CHECK(license_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                            sizeof(text)));
    CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                 NL_E_MALFORMED);

    /* Payload parser argument guards. Use a scratch struct: passing the empty
     * payload to parse_payload zeroes the output, which would invalidate the
     * `base` fixture used by the mutation checks below. */
    {
        nl_license scratch;
        memset(&scratch, 0, sizeof(scratch));
        CHECK_STATUS(nl_license_parse_payload(NULL, payload, 1),
                     NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_license_parse_payload(&scratch, NULL, 1),
                     NL_E_INVALID_ARGUMENT);
        CHECK_STATUS(nl_license_parse_payload(&scratch, NULL, 0),
                     NL_E_MALFORMED);
    }

    /* check_fields direct mutations. */
    CHECK_STATUS(nl_license_check_fields(NULL), NL_E_INVALID_ARGUMENT);
    {
        nl_license v = base;
        v.info.format_version = 0;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.license_id[0] = '\0';
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.product_id[0] = '\0';
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.issued_at = -1;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.not_before = -1;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.expires_at = -1;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.info.expires_at = 1600000000;
        v.info.not_before = 1700000000;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.part_count = 0;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.part_count = NL_MAX_MACHINE_PARTS + 1u;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.policy = (nl_fp_policy)99;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.policy = NL_FP_POLICY_N_OF_M;
        v.node.required_parts = 0;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.required_parts = (uint32_t)v.node.part_count + 1u;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.parts[0].name[0] = '\0';
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
        v = base;
        v.node.fingerprint[0] ^= 0xFFu;
        CHECK_STATUS(nl_license_check_fields(&v), NL_E_MALFORMED);
    }

    /* info_copy argument guards. */
    CHECK_STATUS(nl_license_info_copy(NULL, &info), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_info_copy(&base, NULL), NL_E_INVALID_ARGUMENT);

    /* Text container: wrong signature length, bad signature text, no dot. */
    plen = license_payload_build(payload, sizeof(payload), LV_OK);
    CHECK(license_text_from(payload, plen, 1, text, sizeof(text)));
    CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                 NL_E_MALFORMED);
    nl_license_free(license);
    license = NULL;
    {
        char pb[8192];
        size_t pb_len = 0;
        int written;
        CHECK_STATUS(nl_b64url_encode(payload, plen, pb, sizeof(pb), &pb_len),
                     NL_OK);
        written = snprintf(text, sizeof(text), "NLL1.%s.@@@", pb);
        CHECK(written > 0);
        CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                     NL_E_MALFORMED);
        written = snprintf(text, sizeof(text), "NLL1.%s.@@@.@@@", pb);
        CHECK(written > 0);
        CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                     NL_E_MALFORMED);
        written = snprintf(text, sizeof(text), "NLL1.%s", pb);
        CHECK(written > 0);
        CHECK_STATUS(nl_license_parse(text, strlen(text), &opts, &license),
                     NL_E_MALFORMED);
    }

    /* Oversize text is rejected by the length guard. */
    {
        uint8_t *big = (uint8_t *)malloc(NL_MAX_TEXT_BYTES + 1u);
        CHECK(big != NULL);
        if (big != NULL) {
            memset(big, 'A', NL_MAX_TEXT_BYTES + 1u);
            memcpy(big, "NLL1.", 5);
            CHECK_STATUS(nl_license_parse(big, NL_MAX_TEXT_BYTES + 1u, &opts,
                                          &license),
                         NL_E_MALFORMED);
            nl_free(big);
        }
    }

    /* Binary container malformations. */
    plen = license_payload_build(payload, sizeof(payload), LV_OK);
    blen = license_binary_from(payload, plen, binary, sizeof(binary));
    CHECK(blen > 0);
    CHECK_STATUS(nl_license_parse(binary, blen, &opts, &license), NL_OK);
    nl_license_free(license);
    license = NULL;
    CHECK_STATUS(nl_license_parse(binary, 10, &opts, &license),
                 NL_E_MALFORMED);
    binary[0] = 'X';
    CHECK_STATUS(nl_license_parse(binary, blen, &opts, &license),
                 NL_E_MALFORMED);
    binary[0] = 'N';
    nl_write_u32le(binary + 8u, (uint32_t)(NL_MAX_LICENSE_BYTES + 1u));
    CHECK_STATUS(nl_license_parse(binary, blen, &opts, &license),
                 NL_E_MALFORMED);
    nl_write_u32le(binary + 8u, (uint32_t)plen);
    CHECK_STATUS(nl_license_parse(binary, blen - 1u, &opts, &license),
                 NL_E_MALFORMED);

    /* Blob argument guards. */
    CHECK_STATUS(nl_license_parse(NULL, 1, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_parse(binary, 1, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_parse(binary, 0, &opts, &license),
                 NL_E_INVALID_ARGUMENT);

    /* Text/binary file loading, including whitespace trimming. */
    CHECK_STATUS(nl_license_load_file(NULL, &opts, &license),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_load_file(path, &opts, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK(license_text_from(payload, plen, NL_SIGNATURE_BYTES, text,
                            sizeof(text)));
    {
        size_t text_len = strlen(text);
        FILE *fp = fopen(path, "wb");
        CHECK(fp != NULL);
        if (fp != NULL) {
            fwrite(text, 1, text_len, fp);
            fwrite("\r\n \t", 1, 4, fp);
            fclose(fp);
        }
    }
    CHECK_STATUS(nl_license_load_file(path, &opts, &license), NL_OK);
    nl_license_free(license);
    license = NULL;
    nl_test_remove(path);
    CHECK_STATUS(nl_platform_write_file(path, binary, blen), NL_OK);
    CHECK_STATUS(nl_license_load_file(path, &opts, &license), NL_OK);
    nl_license_free(license);
    license = NULL;
    nl_test_remove(path);
    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"NLL", 3),
                 NL_OK);
    CHECK_STATUS(nl_license_load_file(path, &opts, &license), NL_E_MALFORMED);
    nl_test_remove(path);

    /* encode/decode text argument guards and a round trip. */
    CHECK_STATUS(nl_license_encode_text(NULL, 1, text, sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_encode_text(binary, blen, NULL, sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_encode_text(binary, blen, text, 4, NULL),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_license_encode_text(binary, blen, text, sizeof(text),
                                        NULL),
                 NL_OK);
    CHECK(strncmp(text, "NLL1.", 5) == 0);
    /* Passing text straight through is idempotent. */
    CHECK_STATUS(nl_license_encode_text((const uint8_t *)text, strlen(text),
                                        text, sizeof(text), NULL),
                 NL_OK);
    CHECK_STATUS(nl_license_decode_text(NULL, binary, sizeof(binary), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_decode_text(text, NULL, sizeof(binary), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_decode_text(text, binary, sizeof(binary), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_license_decode_text(text, binary, 8, &blen),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_license_decode_text(text, binary, sizeof(binary), &blen),
                 NL_OK);
    CHECK(blen >= 12u + NL_SIGNATURE_BYTES);
}

/* ------------------------------------------------------------------ */
/* Round 2: TLV writer overflow guards, keypair parser, issue terms    */
/* ------------------------------------------------------------------ */

static nl_status round2_write_key_text(const char *path, const uint8_t *tlv,
                                       size_t tlv_len) {
    char b64[2048];
    char text[2200];
    size_t b64_len = 0;
    nl_status st =
        nl_b64url_encode(tlv, tlv_len, b64, sizeof(b64), &b64_len);
    if (st != NL_OK) {
        return st;
    }
    snprintf(text, sizeof(text), "%s.%s", NL_PREFIX_KEYPAIR, b64);
    return nl_platform_write_file(path, (const uint8_t *)text, strlen(text));
}

void test_mcdc_round2(void) {
    fill_hash(kHash, sizeof(kHash));

    /* base64 decoder character classifier legs that the earlier tests miss. */
    {
        uint8_t dec[8];
        size_t n = 0;
        /* '{' is past 'z'; '[' is between 'Z' and 'a'. */
        CHECK_STATUS(nl_b64url_decode("AA{A", 4u, dec, sizeof(dec), &n),
                     NL_E_MALFORMED);
        CHECK_STATUS(nl_b64url_decode("AA[A", 4u, dec, sizeof(dec), &n),
                     NL_E_MALFORMED);
    }

    /* TLV writer header guard legs. */
    {
        uint8_t buf[64];
        uint8_t one = 1;
        nl_tlv_writer w;

        /* A value length above the u16 wire limit. */
        nl_tlv_writer_init(&w, buf, sizeof(buf));
        nl_tlv_writer_bytes(&w, 1u, &one, 0x10000u);
        CHECK_INT(w.err, 1);
        /* A writer already in error short-circuits later writes. */
        nl_tlv_writer_u8(&w, 2u, 1u);
        CHECK_INT(w.err, 1);
        CHECK_INT((int)w.len, 0);

        /* Not enough room for the 4-byte header. */
        nl_tlv_writer_init(&w, buf, 3u);
        nl_tlv_writer_u8(&w, 1u, 1u);
        CHECK_INT(w.err, 1);

        /* Cursor already past the end of the buffer. */
        nl_tlv_writer_init(&w, buf, 8u);
        w.len = 9u;
        nl_tlv_writer_u8(&w, 1u, 1u);
        CHECK_INT(w.err, 1);

        /* Header fits but the payload does not. */
        nl_tlv_writer_init(&w, buf, 8u);
        nl_tlv_writer_bytes(&w, 1u, buf, 5u);
        CHECK_INT(w.err, 1);

        /* An exact fit is accepted. */
        nl_tlv_writer_init(&w, buf, 8u);
        nl_tlv_writer_bytes(&w, 1u, buf, 4u);
        CHECK_INT(w.err, 0);
        CHECK_INT((int)w.len, 8);
    }

    /* A node part whose own sub-TLV has a truncated header sets the reader
     * error flag inside the part decoder. */
    {
        uint8_t buf[512];
        uint8_t sub[2];
        nl_tlv_writer w;
        nl_node_binding binding;

        sub[0] = 0x04;
        sub[1] = 0x00;
        nl_tlv_writer_init(&w, buf, sizeof(buf));
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_SALT, kSalt, NL_SALT_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_FP, kHash, NL_HASH_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_NODE_POLICY, NL_FP_POLICY_N_OF_M);
        nl_tlv_writer_u32(&w, NL_TAG_NODE_REQUIRED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_PART, sub, sizeof(sub));
        nl_tlv_writer_u8(&w, NL_TAG_NODE_IS_VM, 0u);
        CHECK_INT(w.err, 0);
        CHECK_STATUS(nl_node_binding_decode(&binding, buf, w.len),
                     NL_E_MALFORMED);
    }

    /* Public-key TLV whose trailing header is truncated sets the reader
     * error flag rather than the missing-tag flags. */
    {
        nl_key key;
        char text[1024];
        uint8_t tlv[256];
        nl_tlv_writer w;

        fill_hash(kHash, sizeof(kHash));
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 5u);
        tlv[w.len] = 0x04;
        tlv[w.len + 1u] = 0x00;
        CHECK(key_text_from_tlv(tlv, w.len + 2u, text, sizeof(text)));
        CHECK_STATUS(nl_key_from_text(&key, text), NL_E_MALFORMED);
    }

    /* Keypair file parser: each mandatory tag, a truncated reader, a
     * whitespace-only file and partial encryption metadata. */
    {
        nl_keypair kp;
        nl_keypair loaded;
        uint8_t tlv[1024];
        uint8_t fake[64];
        nl_tlv_writer w;
        char *path = nl_test_temp_path("mcdc-keypair-round2.txt");

        memset(&kp, 0, sizeof(kp));
        memset(&loaded, 0, sizeof(loaded));
        memset(fake, 0, sizeof(fake));
        CHECK_STATUS(nl_keypair_generate(&kp, 77u), NL_OK);

        /* Version tag with a two-byte value. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_VERSION, "\x01\x00", 2u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, kp.secret_key,
                            NL_SECRET_KEY_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* Missing version. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, kp.secret_key,
                            NL_SECRET_KEY_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* Missing key id. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, kp.secret_key,
                            NL_SECRET_KEY_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* Missing public key. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, kp.secret_key,
                            NL_SECRET_KEY_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* Truncated trailing header. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SECRET, kp.secret_key,
                            NL_SECRET_KEY_BYTES);
        tlv[w.len] = 0x04;
        tlv[w.len + 1u] = 0x00;
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len + 2u), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* A file that trims down to nothing. */
        CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)" \r\n\t ",
                                            5),
                     NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, NULL), NL_E_MALFORMED);

        /* Encrypted with salt but no nonce. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);

        /* Encrypted with salt and nonce but no MAC. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, fake,
                            NL_CRYPTO_AEAD_NONCE_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);

        /* Encrypted with salt, nonce and MAC but no ciphertext. */
        nl_tlv_writer_init(&w, tlv, sizeof(tlv));
        nl_tlv_writer_u8(&w, NL_TAG_KEY_VERSION, 1u);
        nl_tlv_writer_u16(&w, NL_TAG_KEY_KID, 77u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_PUBLIC, kp.public_key,
                            NL_PUBLIC_KEY_BYTES);
        nl_tlv_writer_u8(&w, NL_TAG_KEY_ENCRYPTED, 1u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_SALT, fake, 16u);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_NONCE, fake,
                            NL_CRYPTO_AEAD_NONCE_BYTES);
        nl_tlv_writer_bytes(&w, NL_TAG_KEY_MAC, fake,
                            NL_CRYPTO_AEAD_MAC_BYTES);
        CHECK_STATUS(round2_write_key_text(path, tlv, w.len), NL_OK);
        CHECK_STATUS(nl_keypair_load(&loaded, path, "pw"), NL_E_MALFORMED);

        nl_test_remove(path);
        nl_keypair_free(&kp);
    }

    /* Crypto backend guard legs that normal use never reaches. */
    {
        uint8_t key[NL_CRYPTO_AEAD_KEY_BYTES];
        uint8_t salt[16];
        memset(key, 0, sizeof(key));
        memset(salt, 0, sizeof(salt));
        nl_crypto_zero(NULL, 4u);
        nl_crypto_zero(key, 0u);
        nl_crypto_zero(key, sizeof(key));
        CHECK_INT(nl_crypto_kdf(NULL, "pw", salt, 8u, 1u), -1);
        CHECK_INT(nl_crypto_kdf(key, NULL, salt, 8u, 1u), -1);
        CHECK_INT(nl_crypto_kdf(key, "pw", NULL, 8u, 1u), -1);
    }

    /* Issue terms: a NULL feature entry is rejected, while an empty
     * license id asks the issuer to generate one. */
    {
        nl_keypair kp;
        nl_machine machine;
        nl_node_request request;
        nl_issue_terms terms;
        const char *null_feature[1] = {NULL};
        char text[NL_MAX_TEXT_BYTES];
        size_t text_len = 0;

        memset(&kp, 0, sizeof(kp));
        CHECK_STATUS(nl_keypair_generate(&kp, 33u), NL_OK);
        nl_test_make_machine(&machine);
        nl_test_make_request(&machine, &request);
        nl_test_default_terms(&terms, "round2-product", null_feature, 1u);
        CHECK_STATUS(nl_issue_to_text(&kp, &request, &terms, text,
                                      sizeof(text), &text_len),
                     NL_E_INVALID_ARGUMENT);

        terms.features = NULL;
        terms.feature_count = 0u;
        terms.license_id = "";
        CHECK_STATUS(nl_issue_to_text(&kp, &request, &terms, text,
                                      sizeof(text), &text_len),
                     NL_OK);
        CHECK(text_len > 0u);

        nl_keypair_free(&kp);
        nl_machine_release(&machine);
    }
}
