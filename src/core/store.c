/*
 * NodeLock - local license file and tamper-resistant clock cache.
 *
 * The clock record is machine-bound via nl_platform_protect (DPAPI machine
 * scope on Windows, TPM or 0600 file on Linux).  It only ever stores the
 * highest wall-clock value observed for a license id, which lets the checker
 * notice a backwards clock jump even though the license itself is offline.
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

nl_status nl_store_clock_read(nl_store *store, const char *license_id,
                              int64_t *last_seen) {
    uint8_t *file = NULL;
    size_t file_len = 0;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    nl_status st;
    size_t protected_len;

    if (store == NULL || license_id == NULL || last_seen == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *last_seen = 0;
    st = nl_platform_read_file(store->clock_path, &file, &file_len);
    if (st != NL_OK) {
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
    return st;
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
    return st;
}

nl_status nl_store_clock_clear(nl_store *store) {
    if (store == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    return nl_platform_delete_file(store->clock_path);
}
