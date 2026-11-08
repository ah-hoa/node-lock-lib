/*
 * NodeLock - node request tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

void test_node_roundtrip(void) {
    nl_machine machine;
    nl_node_request request;
    nl_node_request back;
    char text[8192];
    size_t len = 0;
    uint8_t fp[NL_HASH_BYTES];

    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);
    CHECK_INT(request.format_version, 1);
    CHECK_INT(request.part_count, 3);
    CHECK_INT(request.required_parts, 2);
    CHECK_INT(request.policy, NL_FP_POLICY_N_OF_M);
    CHECK(request.request_id[0] != '\0');
    CHECK_STATUS(nl_node_request_validate(&request), NL_OK);
    CHECK_STATUS(nl_machine_fingerprint(&machine, request.salt, fp), NL_OK);
    CHECK(memcmp(fp, request.fingerprint, NL_HASH_BYTES) == 0);

    CHECK_STATUS(nl_node_request_to_text(&request, text, sizeof(text), &len),
                 NL_OK);
    CHECK(strncmp(text, "NLR1.", 5) == 0);
    CHECK_STATUS(nl_node_request_from_text(text, &back), NL_OK);
    CHECK_INT(back.part_count, request.part_count);
    CHECK_INT(back.required_parts, request.required_parts);
    CHECK(strcmp(back.request_id, request.request_id) == 0);
    CHECK(strcmp(back.product_id, request.product_id) == 0);
    CHECK(memcmp(back.fingerprint, request.fingerprint, NL_HASH_BYTES) == 0);
    CHECK(memcmp(back.salt, request.salt, NL_SALT_BYTES) == 0);

    /* A single component is enough and requires one match. */
    {
        nl_machine one;
        nl_node_request r1;
        nl_test_make_machine_ex(&one, "only-one", NULL, NULL);
        CHECK_STATUS(nl_node_request_create(&one, NULL, NULL, &r1), NL_OK);
        CHECK_INT(r1.part_count, 1);
        CHECK_INT(r1.required_parts, 1);
        CHECK(r1.product_id[0] == '\0');
    }
}

void test_node_rejects(void) {
    nl_machine machine;
    nl_node_request request;
    nl_node_request bad;
    char text[8192];
    size_t len = 0;

    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);

    CHECK_STATUS(nl_node_request_create(NULL, NULL, NULL, &request),
                 NL_E_INVALID_ARGUMENT);
    {
        nl_machine empty;
        nl_node_request r;
        memset(&empty, 0, sizeof(empty));
        CHECK_STATUS(nl_node_request_create(&empty, NULL, NULL, &r),
                     NL_E_NODE_MISMATCH);
    }

    bad = request;
    bad.fingerprint[0] ^= 0xFF;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.parts[0].hash[1] ^= 0xFF;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    memcpy(bad.parts[1].name, bad.parts[0].name, NL_MAX_NAME);
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.parts[0].name[0] = '\0';
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.policy = NL_FP_POLICY_N_OF_M;
    bad.required_parts = 0;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.required_parts = 99;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.policy = (nl_fp_policy)99;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.format_version = 2;
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    bad = request;
    bad.request_id[0] = '\0';
    CHECK_STATUS(nl_node_request_validate(&bad), NL_E_MALFORMED);

    CHECK_STATUS(nl_node_request_validate(NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(NULL, text, sizeof(text), &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_node_request_to_text(&request, text, 8, &len),
                 NL_E_BUFFER_TOO_SMALL);
    CHECK_STATUS(nl_node_request_from_text("NOPE", &bad), NL_E_MALFORMED);
    CHECK_STATUS(nl_node_request_from_text("NLR1.!!!!", &bad),
                 NL_E_MALFORMED);
}

void test_node_file(void) {
    nl_machine machine;
    nl_node_request request;
    nl_node_request back;
    char text[8192];
    size_t len = 0;
    char *path = nl_test_temp_path("node.txt");
    nl_status st;

    nl_test_make_machine(&machine);
    nl_test_make_request(&machine, &request);
    CHECK_STATUS(nl_node_request_to_text(&request, text, sizeof(text), &len),
                 NL_OK);
    {
        size_t total = len + 2;
        char *with_crlf = (char *)malloc(total);
        CHECK(with_crlf != NULL);
        if (with_crlf != NULL) {
            memcpy(with_crlf, text, len);
            with_crlf[len] = '\r';
            with_crlf[len + 1] = '\n';
            CHECK_STATUS(nl_platform_write_file(path,
                                                (const uint8_t *)with_crlf,
                                                total),
                         NL_OK);
            free(with_crlf);
        }
    }
    CHECK_STATUS(nl_node_request_from_file(path, &back), NL_OK);
    CHECK_INT(back.part_count, 3);
    nl_test_remove(path);

    st = nl_node_request_from_file(path, &back);
    CHECK_STATUS(st, NL_E_NOT_FOUND);
    CHECK_STATUS(nl_node_request_from_file(NULL, &back),
                 NL_E_INVALID_ARGUMENT);

    CHECK_STATUS(nl_platform_write_file(path, (const uint8_t *)"junk", 4),
                 NL_OK);
    CHECK_STATUS(nl_node_request_from_file(path, &back), NL_E_MALFORMED);
    nl_test_remove(path);
}
