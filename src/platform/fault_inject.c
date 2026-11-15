/*
 * NodeLock - test-only fault injection and virtual file system.
 *
 * SPDX-License-Identifier: MIT
 */
#include "platform/fault_inject.h"

#ifdef NODELOCK_FAULT_INJECTION

#include "nodelock/nodelock.h"

#include <stdlib.h>
#include <string.h>

#define NL_FI_MAX_FILES 32
#define NL_FI_PATH_MAX 256

typedef struct nl_fi_file {
    char path[NL_FI_PATH_MAX];
    uint8_t *data;
    size_t len;
    int error;
    int used;
} nl_fi_file;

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
#if defined(_WIN32)
    nl_fi_win_reg_clear();
    nl_fi_win_firmware_clear();
    nl_fi_win_ncrypt_property_clear();
    nl_fi_win_ncrypt_encrypt_clear();
    nl_fi_win_ncrypt_decrypt_clear();
    g_fi.ncrypt_mock = 0;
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

#endif /* NODELOCK_FAULT_INJECTION */
