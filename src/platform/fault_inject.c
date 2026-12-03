/*
 * NodeLock - test-only fault injection and virtual file system.
 *
 * SPDX-License-Identifier: MIT
 */
#include "platform/fault_inject.h"

#ifdef NODELOCK_FAULT_INJECTION

#include "nodelock/nodelock.h"
#include "platform/platform.h"
#include "crypto/crypto.h"

#include <stdlib.h>
#include <string.h>

#define NL_FI_MAX_FILES 32
#define NL_FI_PATH_MAX 256
#define NL_FI_NV_MAX_APPS 8
#define NL_FI_NV_APP_MAX 64

typedef struct nl_fi_file {
    char path[NL_FI_PATH_MAX];
    uint8_t *data;
    size_t len;
    int error;
    int used;
} nl_fi_file;

typedef struct nl_fi_nv {
    char app[NL_FI_NV_APP_MAX];
    uint8_t blob[NL_PLATFORM_NV_BLOB_SIZE];
    size_t len;
    int used;
} nl_fi_nv;

#if defined(_WIN32)
#define NL_FI_WIN_REG_MAX 8
#define NL_FI_WIN_REG_VALUE_MAX 512

typedef struct nl_fi_win_reg {
    char name[64];
    char value[NL_FI_WIN_REG_VALUE_MAX];
    int fail;
    int used;
} nl_fi_win_reg;

typedef struct nl_fi_win_blob {
    uint8_t *data;
    size_t len;
    int set;
} nl_fi_win_blob;

static void fi_tbs_reset(void);
#endif

static struct {
    int tpm_available; /* -1: real probe */
    int cpu_override;  /* -1: real CPUID probe */
    int fail_left[NL_FI_OP_COUNT];
    int fail_errno[NL_FI_OP_COUNT];
    int eintr_left[NL_FI_OP_COUNT];
    int fail_at[NL_FI_OP_COUNT];   /* occurrence to fail (0: none) */
    int fail_at_errno[NL_FI_OP_COUNT];
    int fail_at_done[NL_FI_OP_COUNT];
    int op_hits[NL_FI_OP_COUNT];   /* total should_fail calls per op */
    char path_filter[NL_FI_PATH_MAX];
    int time_set;
    int64_t time_value;
    nl_fi_file files[NL_FI_MAX_FILES];
    nl_fi_nv nv[NL_FI_NV_MAX_APPS];
#if defined(_WIN32)
    nl_fi_win_reg reg[NL_FI_WIN_REG_MAX];
    nl_fi_win_blob firmware;
    nl_fi_win_blob ncrypt_property;
    nl_fi_win_blob ncrypt_encrypt;
    nl_fi_win_blob ncrypt_decrypt;
    int ncrypt_mock;
#endif
} g_fi =
#if defined(NODELOCK_TPM) && defined(_WIN32)
    /* Windows CI has no TPM; TPM-required test builds default to the fake
     * backend so the suite can run.  Tests that exercise absence set 0. */
    {1, -1};
#else
    {-1, -1};
#endif

static int fi_copy(char *dst, size_t cap, const char *src) {
    size_t len;
    /* Callers only pass fixed buffers and validated strings; the only
     * failure mode that matters is a value that does not fit. */
    len = strlen(src);
    if (len >= cap) {
        return -1;
    }
    memcpy(dst, src, len + 1u);
    return 0;
}

static void fi_write_u32le(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value & 0xFFu);
    out[1] = (uint8_t)((value >> 8) & 0xFFu);
    out[2] = (uint8_t)((value >> 16) & 0xFFu);
    out[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static uint32_t fi_read_u32le(const uint8_t *in) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

void nl_fi_clear_files(void) {
    size_t i;
    for (i = 0; i < NL_FI_MAX_FILES; ++i) {
        free(g_fi.files[i].data);
        memset(&g_fi.files[i], 0, sizeof(g_fi.files[i]));
    }
}

#if defined(_WIN32)
static void fi_win_blob_clear(nl_fi_win_blob *blob) {
    free(blob->data);
    blob->data = NULL;
    blob->len = 0;
    blob->set = 0;
}

static int fi_win_blob_set(nl_fi_win_blob *blob, const void *data, size_t len) {
    uint8_t *copy;
    fi_win_blob_clear(blob);
    if (data == NULL && len != 0) {
        return -1;
    }
    copy = (uint8_t *)malloc(len == 0 ? 1u : len);
    if (copy == NULL) {
        return -1;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    blob->data = copy;
    blob->len = len;
    blob->set = 1;
    return 0;
}

void nl_fi_win_reg_set(const char *value_name, const char *value) {
    size_t i;
    size_t slot = NL_FI_WIN_REG_MAX;
    size_t len;
    if (value_name == NULL) {
        return;
    }
    for (i = 0; i < NL_FI_WIN_REG_MAX; ++i) {
        if (g_fi.reg[i].used &&
            strcmp(g_fi.reg[i].name, value_name) == 0) {
            slot = i;
            break;
        }
        if (!g_fi.reg[i].used && slot == NL_FI_WIN_REG_MAX) {
            slot = i;
        }
    }
    if (slot == NL_FI_WIN_REG_MAX) {
        return;
    }
    memset(&g_fi.reg[slot], 0, sizeof(g_fi.reg[slot]));
    len = strlen(value_name);
    if (len >= sizeof(g_fi.reg[slot].name)) {
        len = sizeof(g_fi.reg[slot].name) - 1u;
    }
    memcpy(g_fi.reg[slot].name, value_name, len);
    g_fi.reg[slot].name[len] = '\0';
    g_fi.reg[slot].used = 1;
    if (value == NULL) {
        g_fi.reg[slot].fail = 1;
        return;
    }
    len = strlen(value);
    if (len >= sizeof(g_fi.reg[slot].value)) {
        len = sizeof(g_fi.reg[slot].value) - 1u;
    }
    memcpy(g_fi.reg[slot].value, value, len);
    g_fi.reg[slot].value[len] = '\0';
}

void nl_fi_win_reg_clear(void) {
    memset(g_fi.reg, 0, sizeof(g_fi.reg));
}

int nl_fi_win_reg_lookup(const char *value_name, const char **value) {
    size_t i;
    if (value_name == NULL) {
        return 0;
    }
    for (i = 0; i < NL_FI_WIN_REG_MAX; ++i) {
        if (g_fi.reg[i].used &&
            strcmp(g_fi.reg[i].name, value_name) == 0) {
            if (g_fi.reg[i].fail) {
                return 1;
            }
            if (value != NULL) {
                *value = g_fi.reg[i].value;
            }
            return 2;
        }
    }
    return 0;
}

void nl_fi_win_firmware_set(const void *data, size_t len) {
    (void)fi_win_blob_set(&g_fi.firmware, data, len);
}

void nl_fi_win_firmware_clear(void) { fi_win_blob_clear(&g_fi.firmware); }

int nl_fi_win_firmware_lookup(const uint8_t **data, size_t *len) {
    if (!g_fi.firmware.set) {
        return 0;
    }
    if (data != NULL) {
        *data = g_fi.firmware.data;
    }
    if (len != NULL) {
        *len = g_fi.firmware.len;
    }
    return 1;
}

void nl_fi_win_ncrypt_mock(int enabled) {
    g_fi.ncrypt_mock = enabled != 0;
}

int nl_fi_win_ncrypt_mock_enabled(void) { return g_fi.ncrypt_mock; }

void nl_fi_win_ncrypt_property_set(const void *data, size_t len) {
    (void)fi_win_blob_set(&g_fi.ncrypt_property, data, len);
}

void nl_fi_win_ncrypt_property_clear(void) {
    fi_win_blob_clear(&g_fi.ncrypt_property);
}

int nl_fi_win_ncrypt_property_lookup(const uint8_t **data, size_t *len) {
    if (!g_fi.ncrypt_property.set) {
        return 0;
    }
    if (data != NULL) {
        *data = g_fi.ncrypt_property.data;
    }
    if (len != NULL) {
        *len = g_fi.ncrypt_property.len;
    }
    return 1;
}

void nl_fi_win_ncrypt_encrypt_set(const void *data, size_t len) {
    (void)fi_win_blob_set(&g_fi.ncrypt_encrypt, data, len);
}

void nl_fi_win_ncrypt_encrypt_clear(void) {
    fi_win_blob_clear(&g_fi.ncrypt_encrypt);
}

int nl_fi_win_ncrypt_encrypt_lookup(const uint8_t **data, size_t *len) {
    if (!g_fi.ncrypt_encrypt.set) {
        return 0;
    }
    if (data != NULL) {
        *data = g_fi.ncrypt_encrypt.data;
    }
    if (len != NULL) {
        *len = g_fi.ncrypt_encrypt.len;
    }
    return 1;
}

void nl_fi_win_ncrypt_decrypt_set(const void *data, size_t len) {
    (void)fi_win_blob_set(&g_fi.ncrypt_decrypt, data, len);
}

void nl_fi_win_ncrypt_decrypt_clear(void) {
    fi_win_blob_clear(&g_fi.ncrypt_decrypt);
}

int nl_fi_win_ncrypt_decrypt_lookup(const uint8_t **data, size_t *len) {
    if (!g_fi.ncrypt_decrypt.set) {
        return 0;
    }
    if (data != NULL) {
        *data = g_fi.ncrypt_decrypt.data;
    }
    if (len != NULL) {
        *len = g_fi.ncrypt_decrypt.len;
    }
    return 1;
}
#endif /* _WIN32 */

void nl_fi_reset(void) {
    memset(g_fi.fail_left, 0, sizeof(g_fi.fail_left));
    memset(g_fi.fail_errno, 0, sizeof(g_fi.fail_errno));
    memset(g_fi.eintr_left, 0, sizeof(g_fi.eintr_left));
    memset(g_fi.fail_at, 0, sizeof(g_fi.fail_at));
    memset(g_fi.fail_at_errno, 0, sizeof(g_fi.fail_at_errno));
    memset(g_fi.fail_at_done, 0, sizeof(g_fi.fail_at_done));
    memset(g_fi.op_hits, 0, sizeof(g_fi.op_hits));
    g_fi.cpu_override = -1;
    g_fi.path_filter[0] = '\0';
    g_fi.time_set = 0;
    g_fi.time_value = 0;
#if defined(NODELOCK_TPM) && defined(_WIN32)
    g_fi.tpm_available = 1;
#else
    g_fi.tpm_available = -1;
#endif
    nl_fi_clear_files();
    nl_fi_tpm_nv_clear_all();
#if defined(_WIN32)
    nl_fi_win_reg_clear();
    nl_fi_win_firmware_clear();
    nl_fi_win_ncrypt_property_clear();
    nl_fi_win_ncrypt_encrypt_clear();
    nl_fi_win_ncrypt_decrypt_clear();
    g_fi.ncrypt_mock = 0;
    fi_tbs_reset();
#endif
}

void nl_fi_fail(nl_fi_op op, int errno_value, int count) {
    /* The enum's underlying signedness is implementation-defined: GCC and
     * Clang pick an unsigned type here while MSVC uses signed int, so guard
     * both bounds to keep a cast of -1 from indexing before the arrays. */
    if ((int)op < 0 || op >= NL_FI_OP_COUNT || count == 0) {
        return;
    }
    g_fi.fail_errno[op] = errno_value;
    g_fi.fail_left[op] = count;
}

void nl_fi_fail_at(nl_fi_op op, int errno_value, int occurrence) {
    if ((int)op < 0 || op >= NL_FI_OP_COUNT || occurrence <= 0) {
        return;
    }
    /* Occurrences are counted from the moment the rule is set, not from
     * process start, so tests stay deterministic regardless of how many
     * draws earlier library calls consumed. */
    g_fi.op_hits[op] = 0;
    g_fi.fail_at_errno[op] = errno_value;
    g_fi.fail_at[op] = occurrence;
    g_fi.fail_at_done[op] = 0;
}

void nl_fi_fail_once(nl_fi_op op, int errno_value) {
    nl_fi_fail(op, errno_value, 1);
}

void nl_fi_eintr(nl_fi_op op, int count) {
    if ((int)op < 0 || op >= NL_FI_OP_COUNT || count <= 0) {
        return;
    }
    g_fi.eintr_left[op] = count;
}

void nl_fi_path_filter(const char *substring) {
    if (substring == NULL) {
        g_fi.path_filter[0] = '\0';
        return;
    }
    (void)fi_copy(g_fi.path_filter, sizeof(g_fi.path_filter), substring);
}

void nl_fi_set_time(int64_t unix_seconds) {
    g_fi.time_set = 1;
    g_fi.time_value = unix_seconds;
}

void nl_fi_clear_time(void) { g_fi.time_set = 0; }

void nl_fi_set_tpm_available(int available) {
    g_fi.tpm_available = available < 0 ? -1 : (available != 0);
}

void nl_fi_set_cpu_hypervisor(int value) {
    g_fi.cpu_override = value < 0 ? -1 : (value != 0);
}

int nl_fi_should_fail(nl_fi_op op, const char *path) {
    int left;
    if ((int)op < 0 || op >= NL_FI_OP_COUNT) {
        return 0;
    }
    if (g_fi.path_filter[0] != '\0' && path != NULL &&
        strstr(path, g_fi.path_filter) == NULL) {
        return 0;
    }
    g_fi.op_hits[op]++;
    if (g_fi.fail_at[op] != 0 && g_fi.fail_at_done[op] == 0 &&
        g_fi.op_hits[op] == g_fi.fail_at[op]) {
        /* Route the errno through the ordinary path so hooks that read it
         * via nl_fi_errno_value() see the fail_at value too. */
        g_fi.fail_errno[op] = g_fi.fail_at_errno[op];
        g_fi.fail_at_done[op] = 1;
        return 1;
    }
    left = g_fi.fail_left[op];
    if (left == 0) {
        return 0;
    }
    if (left > 0) {
        g_fi.fail_left[op] = left - 1;
    }
    return 1;
}

int nl_fi_should_eintr(nl_fi_op op) {
    if ((int)op < 0 || op >= NL_FI_OP_COUNT || g_fi.eintr_left[op] <= 0) {
        return 0;
    }
    g_fi.eintr_left[op]--;
    return 1;
}

int nl_fi_errno_value(nl_fi_op op, int fallback) {
    if ((int)op < 0 || op >= NL_FI_OP_COUNT || g_fi.fail_errno[op] == 0) {
        return fallback;
    }
    return g_fi.fail_errno[op];
}

int nl_fi_snprintf_result(int n) {
    if (nl_fi_should_fail(NL_FI_SNPRINTF, NULL)) {
        /* The "encoding error" return the C library never produces here. */
        return -1;
    }
    if (nl_fi_should_fail(NL_FI_SNPRINTF_TRUNC, NULL)) {
        /* A would-be length far beyond any destination buffer, as snprintf
         * reports when the formatted text does not fit. */
        return 1 << 20;
    }
    return n;
}

int nl_fi_time_is_set(void) { return g_fi.time_set; }

int64_t nl_fi_time_value(void) { return g_fi.time_value; }

int nl_fi_tpm_override(void) { return g_fi.tpm_available; }

int nl_fi_cpu_override(void) { return g_fi.cpu_override; }

int nl_fi_add_file(const char *path, const void *data, size_t len) {
    size_t i;
    uint8_t *copy;
    if (path == NULL || (data == NULL && len != 0)) {
        return -1;
    }
    for (i = 0; i < NL_FI_MAX_FILES; ++i) {
        if (!g_fi.files[i].used) {
            if (fi_copy(g_fi.files[i].path, sizeof(g_fi.files[i].path),
                        path) != 0) {
                return -1;
            }
            copy = (uint8_t *)malloc(len == 0 ? 1u : len);
            if (copy == NULL) {
                return -1;
            }
            if (len != 0) {
                memcpy(copy, data, len);
            }
            g_fi.files[i].data = copy;
            g_fi.files[i].len = len;
            g_fi.files[i].error = 0;
            g_fi.files[i].used = 1;
            return 0;
        }
    }
    return -1;
}

int nl_fi_add_file_error(const char *path, int status) {
    size_t i;
    if (path == NULL) {
        return -1;
    }
    for (i = 0; i < NL_FI_MAX_FILES; ++i) {
        if (!g_fi.files[i].used) {
            if (fi_copy(g_fi.files[i].path, sizeof(g_fi.files[i].path),
                        path) != 0) {
                return -1;
            }
            g_fi.files[i].data = NULL;
            g_fi.files[i].len = 0;
            g_fi.files[i].error = status;
            g_fi.files[i].used = 1;
            return 0;
        }
    }
    return -1;
}

int nl_fi_file_lookup(const char *path, const uint8_t **data, size_t *len,
                      int *status) {
    size_t i;
    if (path == NULL) {
        return 0;
    }
    for (i = 0; i < NL_FI_MAX_FILES; ++i) {
        if (g_fi.files[i].used &&
            strcmp(g_fi.files[i].path, path) == 0) {
            if (status != NULL) {
                *status = g_fi.files[i].error;
            }
            if (data != NULL) {
                *data = g_fi.files[i].data;
            }
            if (len != NULL) {
                *len = g_fi.files[i].len;
            }
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Fake TPM backend                                                   */
/* ------------------------------------------------------------------ */

int nl_fi_tpm_available_value(void) { return g_fi.tpm_available; }

int nl_fi_tpm_kind_fake(char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (fi_copy(out, out_cap, "fi-tpm") != 0) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    return NL_OK;
}

int nl_fi_tpm_ek_hash_fake(uint8_t out[32]) {
    size_t i;
    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (nl_fi_should_fail(NL_FI_TPM_EK, NULL)) {
        return NL_E_TPM;
    }
    for (i = 0; i < 32u; ++i) {
        out[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
    }
    return NL_OK;
}

int nl_fi_tpm_seal_fake(const uint8_t *data, size_t len, uint8_t **out,
                        size_t *out_len) {
    uint8_t *buf;
    if (data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (nl_fi_should_fail(NL_FI_TPM_SEAL, NULL) || len > 0xFFFFFFFFu) {
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(8u + len);
    if (buf == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(buf, "NLS1", 4u);
    fi_write_u32le(buf + 4u, (uint32_t)len);
    if (len != 0) {
        memcpy(buf + 8u, data, len);
    }
    *out = buf;
    *out_len = 8u + len;
    return NL_OK;
}

int nl_fi_tpm_unseal_fake(const uint8_t *data, size_t len, uint8_t **out,
                          size_t *out_len) {
    uint32_t inner;
    uint8_t *buf;
    if (data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (nl_fi_should_fail(NL_FI_TPM_UNSEAL, NULL)) {
        return NL_E_TPM;
    }
    if (len < 8u || memcmp(data, "NLS1", 4u) != 0) {
        return NL_E_TPM;
    }
    inner = fi_read_u32le(data + 4u);
    if ((size_t)inner != len - 8u) {
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(inner == 0 ? 1u : inner);
    if (buf == NULL) {
        return NL_E_NO_MEMORY;
    }
    if (inner != 0) {
        memcpy(buf, data + 8u, inner);
    }
    *out = buf;
    *out_len = inner;
    return NL_OK;
}

/* ------------------------------------------------------------------ */
/* Fake TPM NV index                                                  */
/* ------------------------------------------------------------------ */

static nl_fi_nv *fi_nv_find(const char *app_name) {
    size_t i;
    if (app_name == NULL) {
        return NULL;
    }
    for (i = 0; i < NL_FI_NV_MAX_APPS; ++i) {
        if (g_fi.nv[i].used &&
            strcmp(g_fi.nv[i].app, app_name) == 0) {
            return &g_fi.nv[i];
        }
    }
    return NULL;
}

static nl_fi_nv *fi_nv_slot(const char *app_name) {
    nl_fi_nv *slot = fi_nv_find(app_name);
    size_t i;
    if (slot != NULL) {
        return slot;
    }
    for (i = 0; i < NL_FI_NV_MAX_APPS; ++i) {
        if (!g_fi.nv[i].used) {
            slot = &g_fi.nv[i];
            memset(slot, 0, sizeof(*slot));
            if (fi_copy(slot->app, sizeof(slot->app), app_name) != 0) {
                return NULL;
            }
            slot->used = 1;
            return slot;
        }
    }
    return NULL;
}

int nl_fi_tpm_nv_read_fake(const char *app_name, uint8_t *out, size_t cap,
                           size_t *out_len, int *found) {
    nl_fi_nv *slot;

    if (app_name == NULL || out == NULL || out_len == NULL || found == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out_len = 0;
    *found = 0;
    if (nl_fi_should_fail(NL_FI_TPM_NV_READ, NULL)) {
        return NL_E_TPM;
    }
    slot = fi_nv_find(app_name);
    if (slot == NULL) {
        return NL_OK;
    }
    if (cap < slot->len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(out, slot->blob, slot->len);
    *out_len = slot->len;
    *found = 1;
    return NL_OK;
}

int nl_fi_tpm_nv_write_fake(const char *app_name, const uint8_t *data,
                            size_t len) {
    nl_fi_nv *slot;

    if (app_name == NULL || data == NULL ||
        len > NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (nl_fi_should_fail(NL_FI_TPM_NV_WRITE, NULL)) {
        return NL_E_TPM;
    }
    slot = fi_nv_slot(app_name);
    if (slot == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(slot->blob, data, len);
    slot->len = len;
    return NL_OK;
}

int nl_fi_tpm_nv_reset_fake(const char *app_name) {
    if (app_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    nl_fi_tpm_nv_clear_app(app_name);
    return NL_OK;
}

int nl_fi_tpm_nv_set(const char *app_name, const void *data, size_t len) {
    nl_fi_nv *slot;

    if (app_name == NULL || data == NULL ||
        len > NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
    slot = fi_nv_slot(app_name);
    if (slot == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(slot->blob, data, len);
    slot->len = len;
    return NL_OK;
}

void nl_fi_tpm_nv_clear_app(const char *app_name) {
    nl_fi_nv *slot = fi_nv_find(app_name);
    if (slot != NULL) {
        memset(slot, 0, sizeof(*slot));
    }
}

void nl_fi_tpm_nv_clear_all(void) {
    memset(g_fi.nv, 0, sizeof(g_fi.nv));
}

#if defined(_WIN32)
/* --- Windows TBS raw-command mock ------------------------------------ */

#define NL_FI_TBS_NV_MAX 8
#define NL_FI_TBS_NV_INDEX_BASE 0x01000000u
#define NL_FI_TBS_NV_INDEX_MASK 0x007FFFFFu
#define NL_FI_TBS_AUTH_MAX 64
#define NL_FI_TBS_RESP_MAX 1024

typedef struct nl_fi_tbs_nv {
    uint32_t index;
    uint8_t blob[NL_PLATFORM_NV_BLOB_SIZE];
    size_t len;
    int defined;
} nl_fi_tbs_nv;

#define NL_FI_TBS_SEQ_MAX 8
#define NL_FI_TBS_ACT_PASS 0
#define NL_FI_TBS_ACT_RC 1
#define NL_FI_TBS_ACT_RAW 2
#define NL_FI_TBS_ACT_FAIL 3

typedef struct nl_fi_tbs_action {
    int kind;
    uint32_t rc;
    uint8_t raw[NL_FI_TBS_RESP_MAX];
    size_t raw_len;
} nl_fi_tbs_action;

static struct {
    int enabled;
    int fail_left;
    uint8_t auth[NL_FI_TBS_AUTH_MAX];
    size_t auth_len;
    nl_fi_tbs_action seq[NL_FI_TBS_SEQ_MAX];
    int seq_len;
    int seq_pos;
    nl_fi_tbs_nv nv[NL_FI_TBS_NV_MAX];
} g_tbs;

static void fi_tbs_reset(void) {
    memset(&g_tbs, 0, sizeof(g_tbs));
}

static uint16_t fi_tbs_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t fi_tbs_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void fi_tbs_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void fi_tbs_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t fi_tbs_index_of(const char *app_name) {
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    uint32_t value;

    nl_crypto_hash(hash, app_name, strlen(app_name));
    value = ((uint32_t)hash[0] << 16) | ((uint32_t)hash[1] << 8) |
            (uint32_t)hash[2];
    return NL_FI_TBS_NV_INDEX_BASE | (value & NL_FI_TBS_NV_INDEX_MASK);
}

static nl_fi_tbs_nv *fi_tbs_slot(uint32_t index, int create) {
    size_t i;
    nl_fi_tbs_nv *free_slot = NULL;

    for (i = 0; i < NL_FI_TBS_NV_MAX; ++i) {
        if (g_tbs.nv[i].defined && g_tbs.nv[i].index == index) {
            return &g_tbs.nv[i];
        }
        if (free_slot == NULL && !g_tbs.nv[i].defined) {
            free_slot = &g_tbs.nv[i];
        }
    }
    if (!create || free_slot == NULL) {
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->index = index;
    return free_slot;
}

static int fi_tbs_emit(uint8_t *resp, size_t *resp_len, uint16_t tag,
                       uint32_t rc, const uint8_t *body, size_t body_len) {
    size_t total = 10u + body_len;

    if (total > *resp_len) {
        return 0;
    }
    fi_tbs_put16(resp, tag);
    fi_tbs_put32(resp + 2u, (uint32_t)total);
    fi_tbs_put32(resp + 6u, rc);
    if (body_len != 0) {
        memcpy(resp + 10u, body, body_len);
    }
    *resp_len = total;
    return 1;
}

/* Skip the authorization area of a command whose handles end at *off. */
static int fi_tbs_skip_auth(const uint8_t *cmd, size_t cmd_len, size_t *off) {
    uint32_t sessions;
    uint32_t i;

    if (*off + 4u > cmd_len) {
        return -1;
    }
    sessions = fi_tbs_be32(cmd + *off);
    *off += 4u;
    for (i = 0; i < sessions; ++i) {
        uint16_t nonce_len;
        uint16_t hmac_len;

        if (*off + 6u > cmd_len) {
            return -1;
        }
        *off += 4u; /* session handle */
        nonce_len = fi_tbs_be16(cmd + *off);
        *off += 2u;
        if (*off + nonce_len + 3u > cmd_len) {
            return -1;
        }
        *off += nonce_len;
        *off += 1u; /* sessionAttributes */
        hmac_len = fi_tbs_be16(cmd + *off);
        *off += 2u;
        if (*off + hmac_len > cmd_len) {
            return -1;
        }
        *off += hmac_len;
    }
    return 0;
}

static int fi_tbs_handle_command(const uint8_t *cmd, size_t cmd_len,
                                 uint8_t *resp, size_t *resp_len) {
    uint32_t cc;
    uint32_t index;
    size_t off;
    nl_fi_tbs_nv *slot;

    if (cmd_len < 10u) {
        return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
    }
    cc = fi_tbs_be32(cmd + 6u);
    if (cc == 0x00000169u) { /* NV_ReadPublic */
        uint8_t body[16];
        size_t body_len = 2u + 14u;

        if (cmd_len < 14u) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        index = fi_tbs_be32(cmd + 10u);
        slot = fi_tbs_slot(index, 0);
        if (slot == NULL) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x8Bu, NULL, 0);
        }
        fi_tbs_put16(body, 14u);
        fi_tbs_put32(body + 2u, index);
        fi_tbs_put16(body + 6u, 0x000Bu); /* SHA-256 */
        fi_tbs_put32(body + 8u, 0x02060006u);
        fi_tbs_put16(body + 12u, 0u); /* empty authPolicy */
        fi_tbs_put16(body + 14u, (uint16_t)slot->len);
        return fi_tbs_emit(resp, resp_len, 0x8001u, 0, body, body_len);
    }

    /* NV_DefineSpace has no index handle: the index lives in the public
     * area, and the owner authorization starts right after the header. */
    if (cc == 0x0000012Au) {
        uint16_t auth_value_len;
        uint16_t public_len;
        uint16_t data_size;

        if (cmd_len < 14u) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        off = 14u;
        if (fi_tbs_skip_auth(cmd, cmd_len, &off) != 0) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        if (off + 2u > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        auth_value_len = fi_tbs_be16(cmd + off);
        off += 2u + auth_value_len;
        if (off + 2u > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        public_len = fi_tbs_be16(cmd + off);
        off += 2u;
        if (public_len < 14u || off + public_len > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        index = fi_tbs_be32(cmd + off);
        data_size = fi_tbs_be16(cmd + off + 12u);
        if (fi_tbs_slot(index, 0) != NULL) {
            return fi_tbs_emit(resp, resp_len, 0x8002u, 0x14Cu, NULL, 0);
        }
        slot = fi_tbs_slot(index, 1);
        if (slot == NULL) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x14Bu, NULL, 0);
        }
        slot->defined = 1;
        slot->len = data_size <= NL_PLATFORM_NV_BLOB_SIZE
                        ? (size_t)data_size
                        : NL_PLATFORM_NV_BLOB_SIZE;
        memset(slot->blob, 0, sizeof(slot->blob));
        return fi_tbs_emit(resp, resp_len, 0x8002u, 0, NULL, 0);
    }

    /* NV_Read/Write/UndefineSpace: owner handle, index handle, session. */
    if (cmd_len < 18u) {
        return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
    }
    index = fi_tbs_be32(cmd + 14u);
    off = 18u;
    if (fi_tbs_skip_auth(cmd, cmd_len, &off) != 0) {
        return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
    }

    slot = fi_tbs_slot(index, 0);
    if (slot == NULL) {
        return fi_tbs_emit(resp, resp_len, 0x8001u, 0x8Bu, NULL, 0);
    }

    if (cc == 0x00000137u) { /* NV_Write */
        uint16_t size;
        uint16_t offset;

        if (off + 2u > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        size = fi_tbs_be16(cmd + off);
        off += 2u;
        if (off + size + 2u > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        offset = fi_tbs_be16(cmd + off + size);
        if ((size_t)offset + size <= slot->len) {
            memcpy(slot->blob + offset, cmd + off, size);
        }
        return fi_tbs_emit(resp, resp_len, 0x8002u, 0, NULL, 0);
    }

    if (cc == 0x0000014Eu) { /* NV_Read */
        uint8_t body[NL_PLATFORM_NV_BLOB_SIZE + 2u];
        uint16_t size;
        uint16_t offset;
        size_t got;

        if (off + 4u > cmd_len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x1C4u, NULL, 0);
        }
        size = fi_tbs_be16(cmd + off);
        offset = fi_tbs_be16(cmd + off + 2u);
        if ((size_t)offset > slot->len) {
            return fi_tbs_emit(resp, resp_len, 0x8001u, 0x14Eu, NULL, 0);
        }
        got = slot->len - offset;
        if (got > size) {
            got = size;
        }
        fi_tbs_put16(body, (uint16_t)got);
        memcpy(body + 2u, slot->blob + offset, got);
        return fi_tbs_emit(resp, resp_len, 0x8002u, 0, body, got + 2u);
    }

    if (cc == 0x00000122u) { /* NV_UndefineSpace */
        slot->defined = 0;
        return fi_tbs_emit(resp, resp_len, 0x8002u, 0, NULL, 0);
    }

    return fi_tbs_emit(resp, resp_len, 0x8001u, 0x143u, NULL, 0);
}

void nl_fi_tbs_mock(int enabled) {
    if (enabled) {
        /* Re-enabling starts from a clean index, queue and owner auth. */
        fi_tbs_reset();
        g_tbs.enabled = 1;
    } else {
        g_tbs.enabled = 0;
    }
}

int nl_fi_tbs_mock_enabled(void) { return g_tbs.enabled; }

void nl_fi_tbs_fail(int count) { g_tbs.fail_left = count; }

static nl_fi_tbs_action *fi_tbs_queue(int kind) {
    nl_fi_tbs_action *action;

    if (g_tbs.seq_len >= NL_FI_TBS_SEQ_MAX) {
        return NULL;
    }
    action = &g_tbs.seq[g_tbs.seq_len++];
    memset(action, 0, sizeof(*action));
    action->kind = kind;
    return action;
}

int nl_fi_tbs_schedule_pass(void) {
    return fi_tbs_queue(NL_FI_TBS_ACT_PASS) != NULL ? NL_OK
                                                    : NL_E_BUFFER_TOO_SMALL;
}

int nl_fi_tbs_schedule_rc(uint32_t rc) {
    nl_fi_tbs_action *action = fi_tbs_queue(NL_FI_TBS_ACT_RC);
    if (action == NULL) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    action->rc = rc;
    return NL_OK;
}

int nl_fi_tbs_schedule_raw(const void *data, size_t len) {
    nl_fi_tbs_action *action;

    if (data == NULL || len > NL_FI_TBS_RESP_MAX) {
        return NL_E_INVALID_ARGUMENT;
    }
    action = fi_tbs_queue(NL_FI_TBS_ACT_RAW);
    if (action == NULL) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(action->raw, data, len);
    action->raw_len = len;
    return NL_OK;
}

int nl_fi_tbs_schedule_fail(void) {
    return fi_tbs_queue(NL_FI_TBS_ACT_FAIL) != NULL ? NL_OK
                                                    : NL_E_BUFFER_TOO_SMALL;
}

int nl_fi_tbs_owner_auth_set(const void *data, size_t len) {
    if (data == NULL || len > sizeof(g_tbs.auth)) {
        return NL_E_INVALID_ARGUMENT;
    }
    memcpy(g_tbs.auth, data, len);
    g_tbs.auth_len = len;
    return NL_OK;
}

uint16_t nl_fi_tbs_owner_auth(uint8_t *out, size_t cap) {
    if (out == NULL || g_tbs.auth_len > cap) {
        return 0;
    }
    memcpy(out, g_tbs.auth, g_tbs.auth_len);
    return (uint16_t)g_tbs.auth_len;
}

int nl_fi_tbs_nv_seed(const char *app_name, const void *data, size_t len) {
    nl_fi_tbs_nv *slot;

    if (app_name == NULL || data == NULL ||
        len > NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
    slot = fi_tbs_slot(fi_tbs_index_of(app_name), 1);
    if (slot == NULL) {
        return NL_E_NO_MEMORY;
    }
    slot->defined = 1;
    slot->len = len;
    memset(slot->blob, 0, sizeof(slot->blob));
    memcpy(slot->blob, data, len);
    return NL_OK;
}

int nl_fi_tbs_submit(const void *cmd, size_t cmd_len, void *resp,
                     size_t *resp_len) {
    const uint8_t *in = (const uint8_t *)cmd;

    if (in == NULL || resp == NULL || resp_len == NULL || cmd_len == 0) {
        return 0;
    }
    if (g_tbs.seq_pos < g_tbs.seq_len) {
        nl_fi_tbs_action *action = &g_tbs.seq[g_tbs.seq_pos++];
        if (action->kind == NL_FI_TBS_ACT_FAIL) {
            return 0;
        }
        if (action->kind == NL_FI_TBS_ACT_RC) {
            return fi_tbs_emit((uint8_t *)resp, resp_len, 0x8001u, action->rc,
                               NULL, 0);
        }
        if (action->kind == NL_FI_TBS_ACT_RAW) {
            if (action->raw_len > *resp_len) {
                return 0;
            }
            memcpy(resp, action->raw, action->raw_len);
            *resp_len = action->raw_len;
            return 1;
        }
        /* PASS falls through to the emulated index. */
    }
    if (g_tbs.fail_left != 0) {
        if (g_tbs.fail_left > 0) {
            g_tbs.fail_left--;
        }
        return 0;
    }
    return fi_tbs_handle_command(in, cmd_len, (uint8_t *)resp, resp_len);
}
#endif /* _WIN32 */

#endif /* NODELOCK_FAULT_INJECTION */
