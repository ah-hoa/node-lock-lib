/*
 * NodeLock - local license file and tamper-resistant clock cache.
 *
 * The clock record is machine-bound via nl_platform_protect (TPM seal when
 * NODELOCK_TPM is enabled, otherwise DPAPI on Windows or a 0600 file on
 * Linux).  It only ever stores the highest wall-clock value observed for a
 * license id, which lets the checker notice a backwards clock jump even
 * though the license itself is offline.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NL_CLOCK_MAGIC "NLCK"
#define NL_CLOCK_FILE_FORMAT_VERSION 1u
#define NL_PROTECT_MAGIC "NLP1"

struct nl_store {
    char app_name[64];
    char dir[1024];
    char license_path[1100];
    char clock_path[1100];
    char crl_path[1100];
};

static nl_status nl_join_path(char *dst, size_t cap, const char *dir,
                              const char *name) {
    size_t dir_len;
    size_t name_len;
    if (dst == NULL || dir == NULL || name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    dir_len = strlen(dir);
    name_len = strlen(name);
    if (dir_len + 1u + name_len + 1u > cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(dst, dir, dir_len);
    if (dir_len != 0 && dir[dir_len - 1] != '/' && dir[dir_len - 1] != '\\') {
        dst[dir_len++] = '/';
    }
    memcpy(dst + dir_len, name, name_len + 1u);
    return NL_OK;
}

nl_status nl_store_key(const char *product_id, char *out, size_t cap) {
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    char encoded[48];
    size_t encoded_len = 0;
    int written;
    nl_status st;

    if (product_id == NULL || out == NULL || cap == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (nl_is_valid_app_name(product_id)) {
        return nl_str_copy(out, cap, product_id);
    }
    nl_crypto_hash(hash, product_id, strlen(product_id));
    st = nl_b64url_encode(hash, sizeof(hash), encoded, sizeof(encoded),
                          &encoded_len);
    if (st != NL_OK) {
        return st;
    }
    written = snprintf(out, cap, "p-%s", encoded);
    if (written < 0 || (size_t)written >= cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    return NL_OK;
}

nl_status nl_store_open(nl_store **out, const char *app_name) {
    nl_store *store;
    nl_status st;

    if (out == NULL || app_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!nl_is_valid_app_name(app_name)) {
        return NL_E_INVALID_ARGUMENT;
    }
    store = (nl_store *)calloc(1u, sizeof(*store));
    if (store == NULL) {
        return NL_E_NO_MEMORY;
    }
    st = nl_str_copy(store->app_name, sizeof(store->app_name), app_name);
    if (st != NL_OK) {
        free(store);
        return st;
    }
    st = nl_platform_app_dir(store->app_name, store->dir, sizeof(store->dir));
    if (st != NL_OK) {
        free(store);
        return st;
    }
    st = nl_join_path(store->license_path, sizeof(store->license_path),
                      store->dir, "license.bin");
    if (st != NL_OK) {
        free(store);
        return st;
    }
    st = nl_join_path(store->clock_path, sizeof(store->clock_path), store->dir,
                      "clock.bin");
    if (st != NL_OK) {
        free(store);
        return st;
    }
    st = nl_join_path(store->crl_path, sizeof(store->crl_path), store->dir,
                      "crl.bin");
    if (st != NL_OK) {
        free(store);
        return st;
    }
    *out = store;
    return NL_OK;
}

void nl_store_close(nl_store *store) { free(store); }

const char *nl_store_path(const nl_store *store) {
    if (store == NULL) {
        return NULL;
    }
    return store->license_path;
}

nl_status nl_store_license_read(nl_store *store, uint8_t **data, size_t *len) {
    if (store == NULL || data == NULL || len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_read_file(store->license_path, data, len);
}

nl_status nl_store_license_write(nl_store *store, const uint8_t *data,
                                 size_t len) {
    if (store == NULL || (data == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_write_file(store->license_path, data, len);
}

nl_status nl_store_license_clear(nl_store *store) {
    if (store == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_delete_file(store->license_path);
}

static nl_status nl_clock_encode(const char *license_id, int64_t last_seen,
                                 uint8_t **out, size_t *out_len) {
    size_t id_len;
    size_t need;
    uint8_t *buf;

    if (license_id == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    id_len = strlen(license_id);
    if (id_len == 0 || id_len >= NL_MAX_ID) {
        return NL_E_INVALID_ARGUMENT;
    }
    need = 4u + 1u + 4u + id_len + 8u;
    buf = (uint8_t *)calloc(1u, need);
    if (buf == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(buf, NL_CLOCK_MAGIC, 4u);
    buf[4] = (uint8_t)NL_CLOCK_FILE_FORMAT_VERSION;
    nl_write_u32le(buf + 5u, (uint32_t)id_len);
    memcpy(buf + 9u, license_id, id_len);
    nl_write_i64le(buf + 9u + id_len, last_seen);
    *out = buf;
    *out_len = need;
    return NL_OK;
}

static nl_status nl_clock_decode(const uint8_t *buf, size_t len,
                                 const char *expect_id, int64_t *last_seen) {
    uint32_t id_len;
    if (buf == NULL || last_seen == NULL || len < 5u) {
        return NL_E_MALFORMED;
    }
    if (memcmp(buf, NL_CLOCK_MAGIC, 4u) != 0 ||
        buf[4] != (uint8_t)NL_CLOCK_FILE_FORMAT_VERSION) {
        return NL_E_MALFORMED;
    }
    if (len < 9u) {
        return NL_E_MALFORMED;
    }
    id_len = nl_read_u32le(buf + 5u);
    if (id_len == 0 || id_len >= NL_MAX_ID || len != 9u + id_len + 8u) {
        return NL_E_MALFORMED;
    }
    if (expect_id != NULL &&
        (strlen(expect_id) != id_len ||
         memcmp(buf + 9u, expect_id, id_len) != 0)) {
        /* The store holds a record for a different license. */
        return NL_E_NOT_FOUND;
    }
    *last_seen = nl_read_i64le(buf + 9u + id_len);
    if (*last_seen < 0) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

static nl_status nl_clock_read_primary(nl_store *store, const char *license_id,
                                       int64_t *last_seen, int *have_primary) {
    uint8_t *file = NULL;
    size_t file_len = 0;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    nl_status st;
    size_t protected_len;

    *have_primary = 0;
    *last_seen = 0;
    st = nl_platform_read_file(store->clock_path, &file, &file_len);
    if (st != NL_OK) {
        /* Distinguish "no record yet" from I/O errors. */
        return st;
    }
    if (file_len < 8u || memcmp(file, NL_PROTECT_MAGIC, 4u) != 0) {
        nl_free(file);
        return NL_E_MALFORMED;
    }
    protected_len = nl_read_u32le(file + 4u);
    if (protected_len != file_len - 8u) {
        nl_free(file);
        return NL_E_MALFORMED;
    }
    st = nl_platform_unprotect(store->app_name, file + 8u, protected_len,
                               &plain, &plain_len);
    nl_free(file);
    if (st != NL_OK) {
        return st;
    }
    st = nl_clock_decode(plain, plain_len, license_id, last_seen);
    nl_secure_zero(plain, plain_len);
    nl_free(plain);
    if (st != NL_OK) {
        return st;
    }
    *have_primary = 1;
    return NL_OK;
}

static int64_t nl_max_i64(int64_t a, int64_t b) { return a > b ? a : b; }

/* Reads one NV anchor.  NL_E_UNSUPPORTED means "this build or machine has no
 * NV anchor", which is not an error; every other status must reach the caller
 * so it can fail closed. */
static nl_status nl_store_nv_read(const nl_store *store,
                                  const char *record_name, int64_t *value,
                                  int *have) {
    nl_status st;

    *value = 0;
    *have = 0;
    st = nl_platform_nv_anchor_read(store->app_name, record_name, value,
                                    have);
    /* A missing backend (no TPM / TPM support not compiled in) means "no NV
     * anchor"; any other error is a hard failure.  A confirmed miss is
     * reported as NL_OK with *have == 0 by the platform layer. */
    if (st == NL_E_UNSUPPORTED) {
        *value = 0;
        *have = 0;
        return NL_OK;
    }
    return st;
}

static nl_status nl_store_nv_write(const nl_store *store,
                                   const char *record_name, int64_t value) {
    nl_status st = nl_platform_nv_anchor_write(store->app_name, record_name,
                                               value);
    if (st == NL_E_UNSUPPORTED) {
        return NL_OK;
    }
    return st;
}

nl_status nl_store_clock_read_ex(nl_store *store, const char *license_id,
                                 int64_t *last_seen, int *tampered) {
    int64_t primary = 0;
    int64_t anchor = 0;
    int64_t nv = 0;
    int64_t highest = 0;
    int have_primary = 0;
    int have_anchor = 0;
    int have_nv = 0;
    int have_any = 0;
    nl_status st;
    nl_status anchor_st;
    nl_status nv_st;

    if (store == NULL || license_id == NULL || last_seen == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (tampered != NULL) {
        *tampered = 0;
    }
    *last_seen = 0;

    st = nl_clock_read_primary(store, license_id, &primary, &have_primary);
    anchor_st = nl_platform_anchor_read(store->app_name, license_id, &anchor,
                                        &have_anchor);
    nv_st = nl_store_nv_read(store, license_id, &nv, &have_nv);

    if (st != NL_OK && st != NL_E_NOT_FOUND) {
        /* The primary record exists but is damaged or fails
         * authentication: fall back to the surviving high-water source so a
         * rollback cannot benefit from the damage, and report it. */
        if (nv_st != NL_OK) {
            return nv_st;
        }
        if (have_anchor || have_nv) {
            highest = have_nv ? nv : anchor;
            if (have_nv && have_anchor) {
                highest = nl_max_i64(highest, anchor);
            }
            *last_seen = highest;
            if (tampered != NULL) {
                *tampered = 1;
            }
            return NL_OK;
        }
        return st;
    }

    /* A readable primary record cannot make an unreadable anchor or NV table
     * safe to ignore: either may hold a newer high-water mark.  Treat only a
     * confirmed missing source as an empty first-run state. */
    if (anchor_st != NL_OK && anchor_st != NL_E_NOT_FOUND) {
        return anchor_st;
    }
    if (nv_st != NL_OK) {
        return nv_st;
    }

    if (have_primary) {
        highest = primary;
        have_any = 1;
    }
    if (have_anchor && (!have_any || anchor > highest)) {
        highest = anchor;
        have_any = 1;
    }
    if (have_nv && (!have_any || nv > highest)) {
        highest = nv;
        have_any = 1;
    }
    if (!have_any) {
        return NL_E_NOT_FOUND;
    }
    *last_seen = highest;
    if (have_primary &&
        ((have_anchor && anchor > primary) || (have_nv && nv > primary))) {
        /* The primary record is lower than a surviving anchor: the store was
         * rolled back (writes go to the primary record first). */
        if (tampered != NULL) {
            *tampered = 1;
        }
    }
    return NL_OK;
}

nl_status nl_store_clock_read(nl_store *store, const char *license_id,
                              int64_t *last_seen) {
    return nl_store_clock_read_ex(store, license_id, last_seen, NULL);
}

nl_status nl_store_clock_write(nl_store *store, const char *license_id,
                               int64_t last_seen) {
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    uint8_t *protected = NULL;
    size_t protected_len = 0;
    uint8_t *file = NULL;
    size_t file_len;
    nl_status st;

    if (store == NULL || license_id == NULL || last_seen < 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    /* The anchor is written last: a benign crash can therefore only leave
     * the anchor stale (lower), never higher than the primary record. */
    st = nl_clock_encode(license_id, last_seen, &plain, &plain_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_platform_protect(store->app_name, plain, plain_len, &protected,
                             &protected_len);
    nl_secure_zero(plain, plain_len);
    nl_free(plain);
    if (st != NL_OK) {
        return st;
    }
    if (protected_len > 0xFFFFFFFFu) {
        nl_free(protected);
        return NL_E_UNSUPPORTED;
    }
    file_len = 8u + protected_len;
    file = (uint8_t *)malloc(file_len);
    if (file == NULL) {
        nl_free(protected);
        return NL_E_NO_MEMORY;
    }
    memcpy(file, NL_PROTECT_MAGIC, 4u);
    nl_write_u32le(file + 4u, (uint32_t)protected_len);
    memcpy(file + 8u, protected, protected_len);
    nl_free(protected);
    st = nl_platform_write_file(store->clock_path, file, file_len);
    nl_secure_zero(file, file_len);
    nl_free(file);
    if (st != NL_OK) {
        return st;
    }
    st = nl_platform_anchor_write(store->app_name, license_id, last_seen);
    if (st != NL_OK) {
        return NL_E_IO;
    }
    return nl_store_nv_write(store, license_id, last_seen);
}

nl_status nl_store_clock_clear(nl_store *store) {
    if (store == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_delete_file(store->clock_path);
}

/* ------------------------------------------------------------------ */
/* CRL freshness pin                                                  */
/* ------------------------------------------------------------------ */

/* Smallest protected record: an 8-byte little-endian timestamp. */
static nl_status nl_crl_pin_encode(int64_t issued_at, uint8_t **out,
                                   size_t *out_len) {
    uint8_t *buf;
    if (issued_at <= 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    buf = (uint8_t *)calloc(1u, 8u);
    if (buf == NULL) {
        return NL_E_NO_MEMORY;
    }
    nl_write_i64le(buf, issued_at);
    *out = buf;
    *out_len = 8u;
    return NL_OK;
}

static nl_status nl_crl_pin_decode(const uint8_t *buf, size_t len,
                                   int64_t *issued_at) {
    if (buf == NULL || len != 8u) {
        return NL_E_MALFORMED;
    }
    *issued_at = nl_read_i64le(buf);
    if (*issued_at <= 0) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_store_crl_pin_read(nl_store *store, int64_t *issued_at,
                                int *found) {
    uint8_t *file = NULL;
    size_t file_len = 0;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    int64_t primary = 0;
    int64_t anchor = 0;
    int64_t nv = 0;
    int have_primary = 0;
    int have_anchor = 0;
    int have_nv = 0;
    int have_any = 0;
    nl_status st;
    nl_status nv_st;
    size_t protected_len;

    if (store == NULL || issued_at == NULL || found == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *found = 0;
    *issued_at = 0;

    /* Primary: protected crl.bin record next to the clock cache. */
    st = nl_platform_read_file(store->crl_path, &file, &file_len);
    if (st == NL_OK) {
        if (file_len >= 8u && memcmp(file, NL_PROTECT_MAGIC, 4u) == 0) {
            protected_len = nl_read_u32le(file + 4u);
            if (protected_len == file_len - 8u) {
                if (nl_platform_unprotect(store->app_name, file + 8u,
                                          protected_len, &plain,
                                          &plain_len) == NL_OK) {
                    if (nl_crl_pin_decode(plain, plain_len, &primary) ==
                        NL_OK) {
                        have_primary = 1;
                    }
                    nl_secure_zero(plain, plain_len);
                    nl_free(plain);
                }
            }
        }
        nl_free(file);
    }

    /* Anchor: a lower bound survives even if the store directory is wiped.
     * A confirmed miss is fine, but an unreadable or malformed anchor must
     * fail closed: otherwise corrupting it could silently drop the CRL pin. */
    st = nl_platform_anchor_read(store->app_name, "_crl", &anchor,
                                 &have_anchor);
    if (st != NL_OK && st != NL_E_NOT_FOUND) {
        return st;
    }
    if (have_anchor && anchor <= 0) {
        have_anchor = 0;
    }

    /* The TPM NV anchor survives deletion of both local sources. */
    nv_st = nl_store_nv_read(store, "_crl", &nv, &have_nv);
    if (nv_st != NL_OK) {
        return nv_st;
    }
    if (have_nv && nv <= 0) {
        have_nv = 0;
    }

    if (have_primary) {
        *issued_at = primary;
        have_any = 1;
    }
    if (have_anchor && (!have_any || anchor > *issued_at)) {
        *issued_at = anchor;
        have_any = 1;
    }
    if (have_nv && (!have_any || nv > *issued_at)) {
        *issued_at = nv;
        have_any = 1;
    }
    if (!have_any) {
        return NL_E_NOT_FOUND;
    }
    /* Take the highest source: a rolled-back store never lowers the pin. */
    *found = 1;
    return NL_OK;
}

nl_status nl_store_crl_pin_write(nl_store *store, int64_t issued_at) {
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    uint8_t *protected = NULL;
    size_t protected_len = 0;
    uint8_t *file = NULL;
    size_t file_len;
    nl_status st;

    if (store == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_crl_pin_encode(issued_at, &plain, &plain_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_platform_protect(store->app_name, plain, plain_len, &protected,
                             &protected_len);
    nl_secure_zero(plain, plain_len);
    nl_free(plain);
    if (st != NL_OK) {
        return st;
    }
    if (protected_len > 0xFFFFFFFFu) {
        nl_free(protected);
        return NL_E_UNSUPPORTED;
    }
    file_len = 8u + protected_len;
    file = (uint8_t *)malloc(file_len);
    if (file == NULL) {
        nl_free(protected);
        return NL_E_NO_MEMORY;
    }
    memcpy(file, NL_PROTECT_MAGIC, 4u);
    nl_write_u32le(file + 4u, (uint32_t)protected_len);
    memcpy(file + 8u, protected, protected_len);
    nl_free(protected);
    st = nl_platform_write_file(store->crl_path, file, file_len);
    nl_secure_zero(file, file_len);
    nl_free(file);
    if (st != NL_OK) {
        return st;
    }
    if (nl_platform_anchor_write(store->app_name, "_crl", issued_at) !=
        NL_OK) {
        return NL_E_IO;
    }
    return nl_store_nv_write(store, "_crl", issued_at);
}
