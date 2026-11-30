/*
 * NodeLock - CRL tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

static void make_opts(nl_verify_options *opts, const nl_key *key,
                      uint32_t flags) {
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
    opts->keys = key;
    opts->key_count = key == NULL ? 0 : 1;
    opts->flags = flags;
}

/* Wrap a raw TLV payload in a text CRL with a zeroed signature.  Parsing it
 * with NL_VERIFY_FLAG_NO_SIGNATURE exercises the payload parser alone. */
static int crl_text_from_payload(const uint8_t *payload, size_t len, char *out,
                                 size_t out_cap) {
    char b64[4096];
    char sig_b64[256];
    uint8_t zero_sig[NL_SIGNATURE_BYTES];
    size_t b64_len = 0;
    size_t sig_len = 0;
    int written;

    memset(zero_sig, 0, sizeof(zero_sig));
    if (nl_b64url_encode(payload, len, b64, sizeof(b64), &b64_len) != NL_OK) {
        return 0;
    }
    if (nl_b64url_encode(zero_sig, sizeof(zero_sig), sig_b64, sizeof(sig_b64),
                         &sig_len) != NL_OK) {
        return 0;
    }
    written = snprintf(out, out_cap, "NLCRL1.%s.%s", b64, sig_b64);
    return written > 0 && (size_t)written < out_cap;
}

static size_t build_payload(uint8_t *buf, size_t cap, int version, int kid,
                            int64_t issued, int64_t expires, const char *entry,
                            int with_unknown_tag) {
    nl_tlv_writer w;
    nl_tlv_writer_init(&w, buf, cap);
    if (version >= 0) {
        nl_tlv_writer_u8(&w, NL_TAG_CRL_VERSION, (uint8_t)version);
    }
    if (kid >= 0) {
        nl_tlv_writer_u16(&w, NL_TAG_CRL_KID, (uint16_t)kid);
    }
    if (issued >= 0) {
        nl_tlv_writer_i64(&w, NL_TAG_CRL_ISSUED_AT, issued);
    }
    if (expires >= 0) {
        nl_tlv_writer_i64(&w, NL_TAG_CRL_EXPIRES_AT, expires);
    }
    if (entry != NULL) {
        nl_tlv_writer_str(&w, NL_TAG_CRL_ENTRY, entry);
    }
    if (with_unknown_tag) {
        nl_tlv_writer_u8(&w, 0x0406u, 1u);
    }
    return w.err ? 0 : w.len;
}

static nl_status parse_payload_only(const uint8_t *payload, size_t len,
                                    nl_verify_options *opts, nl_crl **out) {
    char text[4096];
    if (!crl_text_from_payload(payload, len, text, sizeof(text))) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    opts->flags = NL_VERIFY_FLAG_NO_SIGNATURE;
    return nl_crl_parse(text, strlen(text), opts, out);
}

void test_crl_roundtrip(void) {
    nl_keypair keypair;
    nl_key key;
    nl_verify_options opts;
    nl_crl *crl = NULL;
    const char *ids[2] = {"lic-1", "lic-2"};
    char text[NL_MAX_TEXT_BYTES];
    size_t len = 0;
    int revoked = -1;

    memset(&keypair, 0, sizeof(keypair));
    CHECK_STATUS(nl_keypair_generate(&keypair, 21), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    make_opts(&opts, &key, 0);

    CHECK_STATUS(nl_crl_issue(&keypair, ids, 2, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_OK);
    CHECK(strncmp(text, "NLCRL1.", 7) == 0);
    CHECK_INT(len, strlen(text));

    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_OK);
    CHECK(crl != NULL);
    CHECK_INT(crl->kid, 21);
    CHECK_INT(crl->issued_at, 1700000000);
    CHECK_INT(crl->expires_at, 0);
    CHECK_INT(crl->license_id_count, 2);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-1", 1700000001, &revoked), NL_OK);
    CHECK_INT(revoked, 1);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-2", 1700000001, &revoked), NL_OK);
    CHECK_INT(revoked, 1);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-3", 1700000001, &revoked), NL_OK);
    CHECK_INT(revoked, 0);
    nl_crl_free(crl);
    crl = NULL;

    /* Expired lists are ignored. */
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 2, 1700000000, 1700003600, text,
                              sizeof(text), &len),
                 NL_OK);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_OK);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-1", 1700003600, &revoked), NL_OK);
    CHECK_INT(revoked, 1);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-1", 1700003601, &revoked),
                 NL_E_CRL_EXPIRED);
    CHECK_INT(revoked, 0);
    nl_crl_free(crl);
    crl = NULL;

    /* Empty revocation list is legal. */
    CHECK_STATUS(nl_crl_issue(&keypair, NULL, 0, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_OK);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_OK);
    CHECK_INT(crl->license_id_count, 0);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-1", 1700000001, &revoked), NL_OK);
    CHECK_INT(revoked, 0);
    nl_crl_free(crl);

    nl_keypair_free(&keypair);
}

void test_crl_growth(void) {
    nl_keypair keypair;
    nl_key key;
    nl_verify_options opts;
    nl_crl *crl = NULL;
    const char *ids[20];
    char storage[20][16];
    char text[NL_MAX_TEXT_BYTES];
    size_t len = 0;
    size_t i;
    int revoked = 0;

    memset(&keypair, 0, sizeof(keypair));
    for (i = 0; i < 20; ++i) {
        snprintf(storage[i], sizeof(storage[i]), "lic-%u", (unsigned)i);
        ids[i] = storage[i];
    }
    CHECK_STATUS(nl_keypair_generate(&keypair, 8), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);
    make_opts(&opts, &key, 0);

    /* More than the initial allocation of eight exercises the realloc path. */
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 20, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_OK);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_OK);
    CHECK_INT(crl->license_id_count, 20);
    CHECK_STATUS(nl_crl_is_revoked(crl, "lic-19", 1700000001, &revoked), NL_OK);
    CHECK_INT(revoked, 1);
    nl_crl_free(crl);
    nl_keypair_free(&keypair);
}

void test_crl_errors(void) {
    nl_keypair keypair;
    nl_keypair other;
    nl_key other_public;
    nl_key key;
    nl_verify_options opts;
    nl_crl *crl = NULL;
    const char *ids[1] = {"lic-1"};
    char text[NL_MAX_TEXT_BYTES];
    char small[8];
    size_t len = 0;
    int revoked = 0;

    memset(&keypair, 0, sizeof(keypair));
    memset(&other, 0, sizeof(other));
    CHECK_STATUS(nl_keypair_generate(&keypair, 4), NL_OK);
    CHECK_STATUS(nl_keypair_public(&keypair, &key), NL_OK);

    /* Issuer argument validation. */
    CHECK_STATUS(nl_crl_issue(NULL, ids, 1, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, 0, NULL,
                              sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, 0, text,
                              sizeof(text), NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, NULL, 1, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    {
        const char *bad[1] = {NULL};
        CHECK_STATUS(nl_crl_issue(&keypair, bad, 1, 1700000000, 0, text,
                                  sizeof(text), &len),
                     NL_E_INVALID_ARGUMENT);
    }
    {
        const char *bad[1] = {""};
        CHECK_STATUS(nl_crl_issue(&keypair, bad, 1, 1700000000, 0, text,
                                  sizeof(text), &len),
                     NL_E_INVALID_ARGUMENT);
    }
    {
        char too_long[NL_MAX_ID + 1];
        const char *bad[1];
        memset(too_long, 'a', sizeof(too_long) - 1u);
        too_long[sizeof(too_long) - 1u] = '\0';
        bad[0] = too_long;
        CHECK_STATUS(nl_crl_issue(&keypair, bad, 1, 1700000000, 0, text,
                                  sizeof(text), &len),
                     NL_E_INVALID_ARGUMENT);
    }
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, -1, 0, text, sizeof(text),
                              &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, 1600000000, text,
                              sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, -1, text,
                              sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, 0, small,
                              sizeof(small), &len),
                 NL_E_BUFFER_TOO_SMALL);
    {
        nl_keypair broken = keypair;
        broken.secret_key[0] ^= 0xFFu;
        CHECK_STATUS(nl_crl_issue(&broken, ids, 1, 1700000000, 0, text,
                                  sizeof(text), &len),
                     NL_E_MALFORMED);
        nl_keypair_free(&broken);
    }

    /* Parse errors. */
    CHECK_STATUS(nl_crl_issue(&keypair, ids, 1, 1700000000, 0, text,
                              sizeof(text), &len),
                 NL_OK);
    make_opts(&opts, &key, 0);
    CHECK_STATUS(nl_crl_parse(NULL, len, &opts, &crl), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse(text, 0, &opts, &crl), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_parse("NOPE", 4, &opts, &crl), NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA", strlen("NLCRL1.AAAA"), &opts,
                              &crl),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA.AAAA.AAAA",
                              strlen("NLCRL1.AAAA.AAAA.AAAA"), &opts, &crl),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.!!!!.AAAA", strlen("NLCRL1.!!!!.AAAA"),
                              &opts, &crl),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse("NLCRL1.AAAA.AA", strlen("NLCRL1.AAAA.AA"),
                              &opts, &crl),
                 NL_E_MALFORMED);
    CHECK_STATUS(nl_crl_parse(text, len, NULL, &crl),
                 NL_E_INVALID_ARGUMENT);

    CHECK_STATUS(nl_keypair_generate(&other, 4), NL_OK);
    CHECK_STATUS(nl_keypair_public(&other, &other_public), NL_OK);
    make_opts(&opts, &other_public, 0);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_E_BAD_SIGNATURE);

    CHECK_STATUS(nl_keypair_generate(&other, 5), NL_OK);
    CHECK_STATUS(nl_keypair_public(&other, &other_public), NL_OK);
    make_opts(&opts, &other_public, 0);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_E_UNKNOWN_KID);

    /* Tampered signature. */
    make_opts(&opts, &key, 0);
    {
        char tampered[NL_MAX_TEXT_BYTES];
        const char *dot1;
        const char *dot2;
        size_t pos;
        memcpy(tampered, text, len + 1u);
        dot1 = strchr(tampered, '.');
        dot2 = dot1 == NULL ? NULL : strchr(dot1 + 1, '.');
        CHECK(dot2 != NULL);
        pos = dot2 == NULL ? 0 : (size_t)(dot2 - tampered) + 1u;
        tampered[pos] = (tampered[pos] == 'A') ? 'B' : 'A';
        CHECK_STATUS(nl_crl_parse(tampered, len, &opts, &crl),
                     NL_E_BAD_SIGNATURE);
    }

    /* No-signature mode is useful for inspection. */
    make_opts(&opts, NULL, NL_VERIFY_FLAG_NO_SIGNATURE);
    CHECK_STATUS(nl_crl_parse(text, len, &opts, &crl), NL_OK);
    CHECK_INT(crl->license_id_count, 1);
    nl_crl_free(crl);
    crl = NULL;

    /* Accessor validation. */
    CHECK_STATUS(nl_crl_is_revoked(NULL, "lic-1", 0, &revoked),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_crl_is_revoked(NULL, NULL, 0, NULL),
                 NL_E_INVALID_ARGUMENT);
    nl_crl_free(NULL);

    nl_keypair_free(&other);
    nl_keypair_free(&keypair);
}

void test_crl_payload_errors(void) {
    nl_verify_options opts;
    nl_crl *crl = NULL;
    uint8_t payload[1024];
    size_t len;
    char long_entry[NL_MAX_ID];
    char text[4096];

    make_opts(&opts, NULL, NL_VERIFY_FLAG_NO_SIGNATURE);

    /* Baseline that must parse. */
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, 0, "lic-1",
                        0);
    CHECK(len > 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl), NL_OK);
    CHECK_INT(crl->license_id_count, 1);
    nl_crl_free(crl);
    crl = NULL;

    /* Unknown tags are skipped. */
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, 0, "lic-1",
                        1);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl), NL_OK);
    nl_crl_free(crl);
    crl = NULL;

    /* Version mismatches. */
    len = build_payload(payload, sizeof(payload), 2, 9, 1700000000, 0, "lic-1",
                        0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    len = build_payload(payload, sizeof(payload), -1, 9, 1700000000, 0, "lic-1",
                        0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);

    /* Missing mandatory fields. */
    len = build_payload(payload, sizeof(payload), 1, -1, 1700000000, 0,
                        "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    len = build_payload(payload, sizeof(payload), 1, 9, -1, 0, "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, -1,
                        "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);

    /* Time sanity. */
    len = build_payload(payload, sizeof(payload), 1, 9, -2, 0, "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, -2,
                        "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000,
                        1600000000, "lic-1", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);

    /* Entry validation. */
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, 0, "", 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl),
                 NL_E_MALFORMED);
    memset(long_entry, 'a', sizeof(long_entry) - 1u);
    long_entry[sizeof(long_entry) - 1u] = '\0';
    len = build_payload(payload, sizeof(payload), 1, 9, 1700000000, 0,
                        long_entry, 0);
    CHECK_STATUS(parse_payload_only(payload, len, &opts, &crl), NL_OK);
    nl_crl_free(crl);
    crl = NULL;

    /* Truncated TLV stream. */
    payload[0] = 0x01u;
    payload[1] = 0x04u;
    payload[2] = 0x10u;
    payload[3] = 0x00u;
    CHECK_STATUS(parse_payload_only(payload, 4, &opts, &crl),
                 NL_E_MALFORMED);
    CHECK_STATUS(parse_payload_only(payload, 2, &opts, &crl),
                 NL_E_MALFORMED);

    /* Empty payload. */
    CHECK_STATUS(parse_payload_only(payload, 0, &opts, &crl), NL_E_MALFORMED);

    /* A text payload that does not decode. */
    (void)crl_text_from_payload((const uint8_t *)"x", 1, text, sizeof(text));
    CHECK_STATUS(nl_crl_parse("NLCRL1.%%%%.AAAA", strlen("NLCRL1.%%%%.AAAA"),
                              &opts, &crl),
                 NL_E_MALFORMED);
}
