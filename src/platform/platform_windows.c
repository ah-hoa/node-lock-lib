/*
 * NodeLock - Windows platform layer.
 *
 * SPDX-License-Identifier: MIT
 */
#if defined(_WIN32)

#include "platform/platform.h"
#include "platform/fault_inject.h"
#include "core/nodelock_internal.h"

#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <iphlpapi.h>
#include <intrin.h>
#include <ipifcons.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

static nl_status nl_win_error(DWORD err) {
    switch (err) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return NL_E_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
        return NL_E_IO;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return NL_E_NO_MEMORY;
    default:
        return NL_E_IO;
    }
}

/* Thin wrappers so fault injection can force the exact Win32 call to fail or
 * report a short transfer without changing the surrounding condition. */
static BOOL nl_win_read(HANDLE h, LPVOID buf, DWORD len, LPDWORD read) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WIN_READFILE, NULL)) {
        SetLastError(ERROR_IO_DEVICE);
        return FALSE;
    }
    if (nl_fi_should_fail(NL_FI_WIN_READFILE_SHORT, NULL)) {
        *read = 0;
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
#endif
    return ReadFile(h, buf, len, read, NULL);
}

static BOOL nl_win_write(HANDLE h, const void *data, DWORD len,
                         LPDWORD written) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WIN_WRITEFILE, NULL)) {
        SetLastError(ERROR_IO_DEVICE);
        return FALSE;
    }
    if (nl_fi_should_fail(NL_FI_WIN_WRITEFILE_SHORT, NULL)) {
        *written = len == 0 ? 0 : len - 1u;
        return TRUE;
    }
#endif
    return WriteFile(h, data, len, written, NULL);
}

static BOOL nl_win_flush(HANDLE h) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WIN_FLUSH, NULL)) {
        SetLastError(ERROR_IO_DEVICE);
        return FALSE;
    }
#endif
    return FlushFileBuffers(h);
}

nl_status nl_platform_tpm_require(void) {
#if defined(NODELOCK_TPM)
    return nl_platform_tpm_available() ? NL_OK : NL_E_TPM;
#else
    return NL_OK;
#endif
}

nl_status nl_platform_init(void) { return nl_platform_tpm_require(); }

nl_status nl_platform_random(void *buf, size_t len) {
    if (buf == NULL && len != 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len == 0) {
        return NL_OK;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_RANDOM, NULL)) {
        return NL_E_CRYPTO;
    }
#endif
    if (BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return NL_E_CRYPTO;
    }
    return NL_OK;
}

int64_t nl_platform_time_unix(void) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_time_is_set()) {
        return nl_fi_time_value();
    }
#endif
    return (int64_t)time(NULL);
}

static int nl_win_mkdir(const char *path) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_MKDIR, path)) {
        return 0;
    }
#endif
    if (CreateDirectoryA(path, NULL)) {
        return 1;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

static nl_status nl_win_build_app_dir(const char *base, const char *app_name,
                                      char *out, size_t out_cap) {
    char root[MAX_PATH];
    char app[MAX_PATH];
    int n;
    if (base == NULL) {
        return NL_E_NOT_FOUND;
    }
    n = NL_SNPRINTF(root, sizeof(root), "%s\\NodeLock", base);
    if (n < 0 || (size_t)n >= sizeof(root)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    n = NL_SNPRINTF(app, sizeof(app), "%s\\%s", root, app_name);
    if (n < 0 || (size_t)n >= sizeof(app)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (!nl_win_mkdir(root) || !nl_win_mkdir(app)) {
        return NL_E_IO;
    }
    if (strlen(app) + 1u > out_cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    strcpy(out, app);
    return NL_OK;
}

nl_status nl_platform_app_dir(const char *app_name, char *out, size_t out_cap) {
    char base[MAX_PATH];
    DWORD n;
    nl_status st;

    if (app_name == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    n = GetEnvironmentVariableA("ProgramData", base, (DWORD)sizeof(base));
    if (n > 0 && n < sizeof(base)) {
        st = nl_win_build_app_dir(base, app_name, out, out_cap);
        if (st == NL_OK) {
            return st;
        }
    }
    n = GetEnvironmentVariableA("LOCALAPPDATA", base, (DWORD)sizeof(base));
    if (n == 0 || n >= sizeof(base)) {
        return NL_E_NOT_FOUND;
    }
    st = nl_win_build_app_dir(base, app_name, out, out_cap);
    if (st != NL_OK) {
        return st;
    }
    return NL_OK;
}

nl_status nl_platform_read_file(const char *path, uint8_t **data,
                                size_t *len) {
    HANDLE h;
    LARGE_INTEGER size;
    DWORD read = 0;
    uint8_t *buf;

    if (path == NULL || data == NULL || len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *data = NULL;
    *len = 0;
#ifdef NODELOCK_FAULT_INJECTION
    {
        const uint8_t *vdata = NULL;
        size_t vlen = 0;
        int vstatus = 0;
        if (nl_fi_file_lookup(path, &vdata, &vlen, &vstatus)) {
            if (vstatus != 0) {
                return (nl_status)vstatus;
            }
            buf = (uint8_t *)malloc(vlen == 0 ? 1u : vlen);
            if (buf == NULL) {
                return NL_E_NO_MEMORY;
            }
            if (vlen != 0) {
                memcpy(buf, vdata, vlen);
            }
            *data = buf;
            *len = vlen;
            return NL_OK;
        }
        if (nl_fi_should_fail(NL_FI_OPEN, path)) {
            return nl_fi_errno_value(NL_FI_OPEN, 0) == 2 ? NL_E_NOT_FOUND
                                                         : NL_E_IO;
        }
    }
#endif
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return nl_win_error(GetLastError());
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_FSTAT, NULL)) {
        CloseHandle(h);
        return NL_E_IO;
    }
#endif
    if (!GetFileSizeEx(h, &size)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return nl_win_error(err);
    }
    if (size.QuadPart < 0 || size.QuadPart > (LONGLONG)64 * 1024 * 1024) {
        CloseHandle(h);
        return NL_E_MALFORMED;
    }
    if (size.QuadPart == 0) {
        CloseHandle(h);
        buf = (uint8_t *)malloc(1u);
        if (buf == NULL) {
            return NL_E_NO_MEMORY;
        }
        *data = buf;
        *len = 0;
        return NL_OK;
    }
    buf = (uint8_t *)malloc((size_t)size.QuadPart);
    if (buf == NULL) {
        CloseHandle(h);
        return NL_E_NO_MEMORY;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_READ, NULL)) {
        free(buf);
        CloseHandle(h);
        return NL_E_IO;
    }
#endif
    if (!nl_win_read(h, buf, (DWORD)size.QuadPart, &read) ||
        (LONGLONG)read != size.QuadPart) {
        DWORD err = GetLastError();
        free(buf);
        CloseHandle(h);
        return err != 0 ? nl_win_error(err) : NL_E_IO;
    }
    CloseHandle(h);
    *data = buf;
    *len = (size_t)read;
    return NL_OK;
}

nl_status nl_platform_write_file(const char *path, const uint8_t *data,
                                 size_t len) {
    char temp[MAX_PATH + 32];
    HANDLE h;
    DWORD written = 0;
    int n;
    nl_status st = NL_OK;

    if (path == NULL || (data == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_OPEN, path)) {
        return NL_E_IO;
    }
#endif
    n = NL_SNPRINTF(temp, sizeof(temp), "%s.tmp.%lu", path,
                    (unsigned long)GetCurrentProcessId());
    if (n < 0 || (size_t)n >= sizeof(temp)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    h = CreateFileA(temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return nl_win_error(GetLastError());
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WRITE, NULL)) {
        CloseHandle(h);
        DeleteFileA(temp);
        return NL_E_IO;
    }
#endif
    if (len != 0 &&
        (!nl_win_write(h, data, (DWORD)len, &written) ||
         (size_t)written != len)) {
        st = NL_E_IO;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (st == NL_OK && nl_fi_should_fail(NL_FI_FSYNC, NULL)) {
        st = NL_E_IO;
    }
#endif
    if (st == NL_OK && !nl_win_flush(h)) {
        st = NL_E_IO;
    }
    CloseHandle(h);
    if (st != NL_OK) {
        DeleteFileA(temp);
        return st;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_RENAME, temp)) {
        DeleteFileA(temp);
        return NL_E_IO;
    }
#endif
    if (!MoveFileExA(temp, path,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        st = nl_win_error(GetLastError());
        DeleteFileA(temp);
        return st;
    }
    return NL_OK;
}

nl_status nl_platform_delete_file(const char *path) {
    if (path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_UNLINK, path)) {
        return NL_E_IO;
    }
#endif
    if (DeleteFileA(path)) {
        return NL_OK;
    }
    if (GetLastError() == ERROR_FILE_NOT_FOUND) {
        return NL_OK;
    }
    return nl_win_error(GetLastError());
}

static nl_status nl_win_dpapi_protect(const uint8_t *data, size_t len,
                                      uint8_t **out, size_t *out_len) {
    DATA_BLOB in;
    DATA_BLOB entropy;
    DATA_BLOB blob;
    uint8_t *result;

    in.pbData = (BYTE *)data;
    in.cbData = (DWORD)len;
    entropy.pbData = (BYTE *)"NodeLock-clock";
    entropy.cbData = (DWORD)strlen("NodeLock-clock");
    if (!CryptProtectData(&in, L"NodeLock", &entropy, NULL, NULL,
                          CRYPTPROTECT_LOCAL_MACHINE, &blob)) {
        return NL_E_IO;
    }
    result = (uint8_t *)malloc(1u + blob.cbData);
    if (result == NULL) {
        LocalFree(blob.pbData);
        return NL_E_NO_MEMORY;
    }
    result[0] = 0u; /* method: DPAPI */
    memcpy(result + 1u, blob.pbData, blob.cbData);
    *out = result;
    *out_len = 1u + blob.cbData;
    LocalFree(blob.pbData);
    return NL_OK;
}

static nl_status nl_win_dpapi_unprotect(const uint8_t *data, size_t len,
                                        uint8_t **out, size_t *out_len) {
    DATA_BLOB in;
    DATA_BLOB entropy;
    DATA_BLOB blob;
    uint8_t *result;

    if (len == 0) {
        return NL_E_MALFORMED;
    }
    in.pbData = (BYTE *)data;
    in.cbData = (DWORD)len;
    entropy.pbData = (BYTE *)"NodeLock-clock";
    entropy.cbData = (DWORD)strlen("NodeLock-clock");
    if (!CryptUnprotectData(&in, NULL, &entropy, NULL, NULL, 0, &blob)) {
        return NL_E_TAMPERED;
    }
    result = (uint8_t *)malloc(blob.cbData == 0 ? 1u : blob.cbData);
    if (result == NULL) {
        LocalFree(blob.pbData);
        return NL_E_NO_MEMORY;
    }
    memcpy(result, blob.pbData, blob.cbData);
    *out = result;
    *out_len = blob.cbData;
    SecureZeroMemory(blob.pbData, blob.cbData);
    LocalFree(blob.pbData);
    return NL_OK;
}

nl_status nl_platform_protect(const char *app_name, const uint8_t *data,
                              size_t len, uint8_t **out, size_t *out_len) {
    nl_status st;

    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#if defined(NODELOCK_TPM)
    st = nl_platform_tpm_require();
    if (st != NL_OK) {
        return st;
    }
#endif
    if (nl_platform_tpm_available()) {
        uint8_t *sealed = NULL;
        size_t sealed_len = 0;
        st = nl_platform_tpm_seal(app_name, data, len, &sealed, &sealed_len);
        if (st == NL_OK) {
            uint8_t *result = (uint8_t *)malloc(1u + sealed_len);
            if (result == NULL) {
                free(sealed);
                return NL_E_NO_MEMORY;
            }
            result[0] = 1u; /* method: TPM */
            memcpy(result + 1u, sealed, sealed_len);
            free(sealed);
            *out = result;
            *out_len = 1u + sealed_len;
            return NL_OK;
        }
#if defined(NODELOCK_TPM)
        /* Mandatory TPM builds fail closed instead of downgrading to DPAPI. */
        return st;
#endif
    }
#if defined(NODELOCK_TPM)
    return NL_E_TPM;
#else
    return nl_win_dpapi_protect(data, len, out, out_len);
#endif
}

nl_status nl_platform_unprotect(const char *app_name, const uint8_t *data,
                                size_t len, uint8_t **out, size_t *out_len) {
    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL ||
        len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#if defined(NODELOCK_TPM)
    {
        nl_status st = nl_platform_tpm_require();
        if (st != NL_OK) {
            return st;
        }
    }
#endif
    if (data[0] == 1u) {
        return nl_platform_tpm_unseal(app_name, data + 1u, len - 1u, out,
                                      out_len);
    }
    if (data[0] == 0u) {
#if defined(NODELOCK_TPM)
        /* Mandatory TPM builds reject legacy DPAPI records. */
        return NL_E_TPM;
#else
        return nl_win_dpapi_unprotect(data + 1u, len - 1u, out, out_len);
#endif
    }
    return NL_E_MALFORMED;
}

/* Truncate a record name so the combined registry path stays well below the
 * 255-character limit even for long application names. */
static int nl_win_anchor_key_open(const char *app_name, HKEY *out_key,
                                  int for_write) {
    char path[256];
    char name[64];
    int n;
    size_t i;

    n = NL_SNPRINTF(name, sizeof(name), "%s", app_name);
    if (n < 0 || (size_t)n >= sizeof(name) || name[0] == '\0') {
        return 0;
    }
    /* Strip any characters that are invalid in a registry key name. */
    for (i = 0; name[i] != '\0'; ++i) {
        if (name[i] == '\\') {
            name[i] = '_';
        }
    }
    n = NL_SNPRINTF(path, sizeof(path), "Software\\NodeLock\\Anchor\\%s", name);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return 0;
    }
    {
        DWORD dispos = 0;
        REGSAM access = for_write ? KEY_WRITE : KEY_READ;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, path, 0, NULL, 0, access, NULL,
                            out_key, &dispos) != ERROR_SUCCESS) {
            return 0;
        }
        if (!for_write) {
            /* RegCreateKeyExA creates the key on read; that is harmless but
             * a missing anchor should read as "no value", which it does. */
        }
        return 1;
    }
}

nl_status nl_platform_anchor_write(const char *app_name,
                                   const char *record_name, int64_t value) {
    HKEY key;
    uint8_t raw[8];

    if (app_name == NULL || record_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (!nl_win_anchor_key_open(app_name, &key, 1)) {
        return NL_E_IO;
    }
    nl_write_i64le(raw, value);
    if (RegSetValueExA(key, record_name, 0, REG_BINARY, raw, sizeof(raw)) !=
        ERROR_SUCCESS) {
        RegCloseKey(key);
        return NL_E_IO;
    }
    RegCloseKey(key);
    return NL_OK;
}

nl_status nl_platform_anchor_read(const char *app_name,
                                  const char *record_name, int64_t *value,
                                  int *found) {
    HKEY key;
    uint8_t raw[8];
    DWORD size = sizeof(raw);
    DWORD type = 0;

    if (app_name == NULL || record_name == NULL || value == NULL ||
        found == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *found = 0;
    *value = 0;
    /* Empty or over-long names cannot form a registry key; keep the
     * platform API's missing-record convention for these direct low-level
     * calls.  Other characters (notably backslashes) are sanitized by
     * nl_win_anchor_key_open(), so reads match the write path. */
    {
        size_t name_len = strlen(app_name);
        if (name_len == 0u || name_len >= 64u) {
            return NL_OK;
        }
    }
    if (!nl_win_anchor_key_open(app_name, &key, 0)) {
        return NL_E_IO;
    }
    {
        LONG result = RegGetValueA(key, NULL, record_name,
                                   RRF_RT_REG_BINARY, &type, raw, &size);
        RegCloseKey(key);
        if (result == ERROR_FILE_NOT_FOUND) {
            return NL_OK;
        }
        if (result != ERROR_SUCCESS) {
            return NL_E_IO;
        }
        if (size != sizeof(raw)) {
            return NL_E_MALFORMED;
        }
    }
    *value = nl_read_i64le(raw);
    if (*value < 0) {
        return NL_E_MALFORMED;
    }
    *found = 1;
    return NL_OK;
}

/* ------------------------------------------------------------------ */
/* Machine collection                                                 */
/* ------------------------------------------------------------------ */

static int nl_win_reg_string(HKEY root, const char *subkey, const char *value,
                             char *out, size_t cap) {
    DWORD size = (DWORD)cap;
#ifdef NODELOCK_FAULT_INJECTION
    {
        const char *override = NULL;
        int mode = nl_fi_win_reg_lookup(value, &override);
        if (mode == 1) {
            return 0;
        }
        if (mode == 2) {
            snprintf(out, cap, "%s", override);
            return 1;
        }
    }
    if (nl_fi_should_fail(NL_FI_WIN_REG, value)) {
        return 0;
    }
#endif
    if (RegGetValueA(root, subkey, value, RRF_RT_REG_SZ, NULL, out, &size) !=
        ERROR_SUCCESS) {
        return 0;
    }
    return 1;
}

static int nl_win_smbios_uuid(char *out, size_t cap) {
    DWORD size;
    BYTE *buf;
    DWORD length;
    DWORD offset;
    int found = 0;

#ifdef NODELOCK_FAULT_INJECTION
    {
        const uint8_t *injected = NULL;
        size_t injected_len = 0;
        if (nl_fi_win_firmware_lookup(&injected, &injected_len)) {
            if (injected_len < 8u || injected_len > 0xFFFFFFFFu) {
                return 0;
            }
            size = (DWORD)injected_len;
            buf = (BYTE *)malloc(size);
            if (buf == NULL) {
                return 0;
            }
            memcpy(buf, injected, size);
            goto parsed;
        }
    }
    if (nl_fi_should_fail(NL_FI_WIN_FIRMWARE, NULL)) {
        return 0;
    }
#endif
    size = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    if (size < 8) {
        return 0;
    }
    buf = (BYTE *)malloc(size);
    if (buf == NULL) {
        return 0;
    }
    if (GetSystemFirmwareTable('RSMB', 0, buf, size) != size) {
        free(buf);
        return 0;
    }
#ifdef NODELOCK_FAULT_INJECTION
parsed:
#endif
    length = *(DWORD *)(buf + 4);
    offset = 8u;
    if (length > size - 8u) {
        length = size - 8u;
    }
    while (offset + 4u <= 8u + length) {
        BYTE type = buf[offset];
        BYTE len = buf[offset + 1u];
        DWORD next;
        if (len < 4u || offset + len > 8u + length) {
            break;
        }
        if (type == 1u && len >= 0x19u) {
            const BYTE *u = buf + offset + 0x08u;
            int all_zero = 1;
            int all_ff = 1;
            int i;
            for (i = 0; i < 16; ++i) {
                if (u[i] != 0x00u) {
                    all_zero = 0;
                }
                if (u[i] != 0xFFu) {
                    all_ff = 0;
                }
            }
            if (!all_zero && !all_ff) {
                snprintf(out, cap,
                         "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
                         "%02X%02X%02X%02X%02X%02X",
                         u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                         u[8], u[9], u[10], u[11], u[12], u[13], u[14],
                         u[15]);
                found = 1;
                break;
            }
        }
        /* Skip the formatted area and the string set (ends with 00 00). */
        next = offset + len;
        if (next + 1u >= 8u + length) {
            break;
        }
        while (next + 1u < 8u + length &&
               !(buf[next] == 0u && buf[next + 1u] == 0u)) {
            ++next;
        }
        next += 2u;
        if (next <= offset) {
            break;
        }
        offset = next;
    }
    free(buf);
    return found;
}

static int nl_win_machine_guid(char *out, size_t cap) {
    return nl_win_reg_string(HKEY_LOCAL_MACHINE,
                             "SOFTWARE\\Microsoft\\Cryptography",
                             "MachineGuid", out, cap);
}

static int nl_win_cpu_id(char *out, size_t cap) {
    char name[128] = {0};
    char ident[128] = {0};
    int n;
    if (!nl_win_reg_string(HKEY_LOCAL_MACHINE,
                           "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                           "ProcessorNameString", name, sizeof(name))) {
        return 0;
    }
    (void)nl_win_reg_string(
        HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "Identifier",
        ident, sizeof(ident));
    n = NL_SNPRINTF(out, cap, "%s|%s", name, ident);
    if (n < 0) {
        return 0;
    }
    /* Normalize whitespace runs to a single space. */
    {
        size_t i = 0;
        size_t o = 0;
        int space = 0;
        while (out[i] != '\0' && o + 1u < cap) {
            char c = out[i++];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                if (!space && o != 0) {
                    out[o++] = ' ';
                }
                space = 1;
            } else {
                out[o++] = c;
                space = 0;
            }
        }
        while (o > 0 && out[o - 1u] == ' ') {
            --o;
        }
        out[o] = '\0';
    }
    return out[0] != '\0';
}

static int nl_win_vm_detected(void) {
    char text[512] = {0};
    char disk0[256] = {0};
    static const char *needles[] = {"vmware",  "virtualbox", "vbox",
                                    "qemu",    "xen",        "hyper-v",
                                    "virtual", "kvm"};
    size_t i;

    if (nl_win_reg_string(HKEY_LOCAL_MACHINE,
                          "SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum",
                          "0", disk0, sizeof(disk0))) {
        snprintf(text, sizeof(text), "%s", disk0);
    }
    {
        char vendor[128] = {0};
        char product[128] = {0};
        (void)nl_win_reg_string(HKEY_LOCAL_MACHINE,
                                "HARDWARE\\DESCRIPTION\\System\\BIOS",
                                "SystemManufacturer", vendor, sizeof(vendor));
        (void)nl_win_reg_string(HKEY_LOCAL_MACHINE,
                                "HARDWARE\\DESCRIPTION\\System\\BIOS",
                                "SystemProductName", product, sizeof(product));
        strncat(text, " ", sizeof(text) - strlen(text) - 1u);
        strncat(text, vendor, sizeof(text) - strlen(text) - 1u);
        strncat(text, " ", sizeof(text) - strlen(text) - 1u);
        strncat(text, product, sizeof(text) - strlen(text) - 1u);
    }
    for (i = 0; i < sizeof(needles) / sizeof(needles[0]); ++i) {
        char lower[512];
        size_t j;
        for (j = 0; text[j] != '\0' && j + 1u < sizeof(lower); ++j) {
            char c = text[j];
            lower[j] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        lower[j] = '\0';
        if (strstr(lower, needles[i]) != NULL) {
            return 1;
        }
    }
    return 0;
}

int nl_platform_cpu_hypervisor(void) {
    int regs[4] = {0, 0, 0, 0};
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_cpu_override() >= 0) {
        return nl_fi_cpu_override();
    }
#endif
    __cpuid(regs, 1);
    return (regs[2] & (1 << 31)) != 0 ? 1 : 0;
}

static nl_status nl_win_add_part(nl_machine *machine, const char *name,
                                 const char *value, int strong) {
    nl_machine_part *part;
    size_t len;
    if (machine->part_count >= NL_MAX_MACHINE_PARTS) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (value == NULL || value[0] == '\0') {
        return NL_E_NOT_FOUND;
    }
    len = strlen(value);
    if (len >= NL_MAX_PART_VALUE) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    part = &machine->parts[machine->part_count];
    memset(part, 0, sizeof(*part));
    snprintf(part->name, sizeof(part->name), "%s", name);
    memcpy(part->value, value, len + 1u);
    part->present = 1;
    part->strong = strong;
    machine->part_count++;
    return NL_OK;
}

nl_status nl_platform_collect_parts(nl_machine *machine, uint32_t flags) {
    char buf[NL_MAX_PART_VALUE];
    int have_any = 0;

    if (machine == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    machine->part_count = 0;
    /* DMI/registry heuristics plus the CPUID hypervisor bit (leaf 1, ECX 31):
     * deterministic hardware evidence that string spoofing cannot hide. */
    machine->is_virtual_machine =
        nl_win_vm_detected() || nl_platform_cpu_hypervisor();

    if (nl_win_machine_guid(buf, sizeof(buf))) {
        if (nl_win_add_part(machine, "machine_guid", buf, 1) == NL_OK) {
            have_any = 1;
        }
    }
    if (nl_win_smbios_uuid(buf, sizeof(buf))) {
        if (nl_win_add_part(machine, "system_uuid", buf, 1) == NL_OK) {
            have_any = 1;
        }
    }
    if (nl_win_cpu_id(buf, sizeof(buf))) {
        if (nl_win_add_part(machine, "cpu_id", buf, 0) == NL_OK) {
            have_any = 1;
        }
    }
    (void)flags;
    if (!have_any) {
        return NL_E_NOT_FOUND;
    }
    return NL_OK;
}

#if !defined(NODELOCK_TPM)
/* NODELOCK_TPM=OFF: no CNG/TPM backend is compiled.  The fake backend is
 * still available to fault-injection tests. */
int nl_platform_tpm_available(void) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() >= 0) {
        return nl_fi_tpm_available_value();
    }
#endif
    return 0;
}

nl_status nl_platform_tpm_kind(char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    out[0] = '\0';
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_kind_fake(out, out_cap);
    }
#endif
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_tpm_ek_hash(uint8_t out[NL_HASH_BYTES]) {
    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_ek_hash_fake(out);
    }
#endif
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_tpm_seal(const char *app_name, const uint8_t *data,
                               size_t len, uint8_t **out, size_t *out_len) {
    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_seal_fake(data, len, out, out_len);
    }
#endif
    (void)len;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_tpm_unseal(const char *app_name, const uint8_t *data,
                                 size_t len, uint8_t **out, size_t *out_len) {
    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL ||
        len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_unseal_fake(data, len, out, out_len);
    }
#endif
    return NL_E_UNSUPPORTED;
}

/* NODELOCK_TPM=OFF: NV anchors need the TPM backend. */
nl_status nl_platform_nv_anchor_write(const char *app_name,
                                      const char *record_name, int64_t value) {
    (void)app_name;
    (void)record_name;
    (void)value;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_anchor_read(const char *app_name,
                                     const char *record_name, int64_t *value,
                                     int *found) {
    (void)app_name;
    (void)record_name;
    if (value != NULL) {
        *value = 0;
    }
    if (found != NULL) {
        *found = 0;
    }
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_anchor_reset(const char *app_name) {
    (void)app_name;
    return NL_E_UNSUPPORTED;
}
#endif /* !NODELOCK_TPM */

#endif /* _WIN32 */
