/*
 * NodeLock - TPM NVRAM high-water anchor table.
 *
 * The platform TPM backends expose one fixed-size blob per application (an
 * NV index on Linux via tpm2-tss and on Windows via TBS).  This file owns the
 * format so both backends share exactly the same table, and so the rollback
 * logic can be exercised with the fault-injection mock.
 *
 * Layout (all integers little-endian):
 *
 *   offset 0   "NLNV"
 *   offset 4   format version (1)
 *   offset 5   3 reserved bytes (zero)
 *   offset 8   entry count (uint32)
 *   offset 12  entries: SHA-256(record name) (32 bytes) + int64 value
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"
#include "platform/platform.h"

#include <string.h>

#define NL_NV_MAGIC "NLNV"
#define NL_NV_VERSION 1u
#define NL_NV_HEADER 12u
#define NL_NV_ENTRY 40u
#define NL_NV_MAX_ENTRIES ((NL_PLATFORM_NV_BLOB_SIZE - NL_NV_HEADER) / NL_NV_ENTRY)

_Static_assert(NL_PLATFORM_NV_BLOB_SIZE >= NL_NV_HEADER + NL_NV_ENTRY,
               "NV blob must hold at least one record");

static int nl_nv_args_ok(const char *app_name, const char *record_name) {
    if (app_name == NULL || record_name == NULL || record_name[0] == '\0') {
        return 0;
    }
    return nl_is_valid_app_name(app_name);
}

static void nl_nv_encode_empty(uint8_t *blob) {
    memset(blob, 0, NL_PLATFORM_NV_BLOB_SIZE);
    memcpy(blob, NL_NV_MAGIC, 4u);
    blob[4] = (uint8_t)NL_NV_VERSION;
    nl_write_u32le(blob + 8u, 0u);
}

static nl_status nl_nv_lookup(const uint8_t *blob, size_t len,
                              const char *record_name, int64_t *value,
                              int *found) {
    uint8_t want[NL_CRYPTO_HASH_BYTES];
    uint32_t count;
    uint32_t i;

    if (len < NL_NV_HEADER || memcmp(blob, NL_NV_MAGIC, 4u) != 0 ||
        blob[4] != (uint8_t)NL_NV_VERSION) {
        return NL_E_MALFORMED;
    }
    count = nl_read_u32le(blob + 8u);
    if (count > (len - NL_NV_HEADER) / NL_NV_ENTRY) {
        return NL_E_MALFORMED;
    }
    nl_crypto_hash(want, record_name, strlen(record_name));
    for (i = 0; i < count; ++i) {
        const uint8_t *entry = blob + NL_NV_HEADER + (size_t)i * NL_NV_ENTRY;
        int64_t stored;
        if (memcmp(entry, want, sizeof(want)) != 0) {
            continue;
        }
        stored = nl_read_i64le(entry + NL_CRYPTO_HASH_BYTES);
        if (stored < 0) {
            return NL_E_MALFORMED;
        }
        *value = stored;
        *found = 1;
        return NL_OK;
    }
    return NL_OK;
}

/* Insert or raise a record.  Existing entries can only grow, so a caller (or
 * an attacker able to rewrite local state) cannot lower the watermark. */
static nl_status nl_nv_upsert(uint8_t *blob, const char *record_name,
                              int64_t value) {
    uint8_t want[NL_CRYPTO_HASH_BYTES];
    uint32_t count;
    uint32_t i;

    /* The blob comes from TPM NV and may have been written by an owner-auth
     * administrator (or be corrupt).  Validate it before indexing so a bogus
     * count cannot walk past the fixed-size buffer. */
    if (memcmp(blob, NL_NV_MAGIC, 4u) != 0 ||
        blob[4] != (uint8_t)NL_NV_VERSION) {
        return NL_E_MALFORMED;
    }
    count = nl_read_u32le(blob + 8u);
    if (count > NL_NV_MAX_ENTRIES) {
        return NL_E_MALFORMED;
    }

    nl_crypto_hash(want, record_name, strlen(record_name));
    for (i = 0; i < count; ++i) {
        uint8_t *entry = blob + NL_NV_HEADER + (size_t)i * NL_NV_ENTRY;
        if (memcmp(entry, want, sizeof(want)) == 0) {
            int64_t stored = nl_read_i64le(entry + NL_CRYPTO_HASH_BYTES);
            if (stored < 0) {
                return NL_E_MALFORMED;
            }
            if (value > stored) {
                nl_write_i64le(entry + NL_CRYPTO_HASH_BYTES, value);
            }
            return NL_OK;
        }
    }
    if (count >= NL_NV_MAX_ENTRIES) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    {
        uint8_t *entry =
            blob + NL_NV_HEADER + (size_t)count * NL_NV_ENTRY;
        memcpy(entry, want, sizeof(want));
        nl_write_i64le(entry + NL_CRYPTO_HASH_BYTES, value);
    }
    nl_write_u32le(blob + 8u, count + 1u);
    return NL_OK;
}

nl_status nl_platform_nv_anchor_read(const char *app_name,
                                     const char *record_name, int64_t *value,
                                     int *found) {
    uint8_t blob[NL_PLATFORM_NV_BLOB_SIZE];
    size_t blob_len = 0;
    int have_blob = 0;
    nl_status st;

    if (value == NULL || found == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *value = 0;
    *found = 0;
    if (!nl_nv_args_ok(app_name, record_name)) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_platform_nv_blob_read(app_name, blob, sizeof(blob), &blob_len,
                                  &have_blob);
    if (st != NL_OK) {
        return st;
    }
    if (!have_blob) {
        return NL_OK;
    }
    return nl_nv_lookup(blob, blob_len, record_name, value, found);
}

nl_status nl_platform_nv_anchor_write(const char *app_name,
                                      const char *record_name, int64_t value) {
    uint8_t blob[NL_PLATFORM_NV_BLOB_SIZE];
    size_t blob_len = 0;
    int have_blob = 0;
    nl_status st;

    if (value < 0 || !nl_nv_args_ok(app_name, record_name)) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_platform_nv_blob_read(app_name, blob, sizeof(blob), &blob_len,
                                  &have_blob);
    if (st != NL_OK) {
        return st;
    }
    if (!have_blob) {
        nl_nv_encode_empty(blob);
    } else if (blob_len != sizeof(blob)) {
        return NL_E_MALFORMED;
    }
    st = nl_nv_upsert(blob, record_name, value);
    if (st != NL_OK) {
        return st;
    }
    return nl_platform_nv_blob_write(app_name, blob, sizeof(blob));
}

nl_status nl_platform_nv_anchor_reset(const char *app_name) {
    if (app_name == NULL || !nl_is_valid_app_name(app_name)) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_nv_blob_reset(app_name);
}
