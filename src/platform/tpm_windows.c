/*
 * NodeLock - Windows TPM support via the CNG Platform Crypto Provider.
 *
 * The platform crypto provider exposes the TPM without requiring a separate
 * TSS stack.  We use it for two things:
 *   - the endorsement key public blob (used as an optional strong part), and
 *   - sealing the local clock record to a persisted RSA key.
 *
 * Every function degrades gracefully when no TPM is present so the rest of the
 * library can fall back to DPAPI.
 *
 * SPDX-License-Identifier: MIT
 */
#if defined(_WIN32)

#include "platform/platform.h"
#include "platform/fault_inject.h"
#include "crypto/crypto.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SECURITY_STATUS nl_tpm_open(NCRYPT_PROV_HANDLE *prov) {
    if (prov == NULL) {
        return (SECURITY_STATUS)NTE_INVALID_PARAMETER;
    }
    *prov = 0;
    return NCryptOpenStorageProvider(prov, MS_PLATFORM_CRYPTO_PROVIDER, 0);
}

static void nl_tpm_wide(const char *in, wchar_t *out, size_t out_cap) {
    size_t i = 0;
    if (out == NULL || out_cap == 0) {
        return;
    }
    if (in != NULL) {
        for (; in[i] != '\0' && i + 1u < out_cap; ++i) {
            out[i] = (wchar_t)(unsigned char)in[i];
        }
    }
    out[i] = L'\0';
}

int nl_platform_tpm_available(void) {
    NCRYPT_PROV_HANDLE prov = 0;
    DWORD type = 0;
    DWORD size = 0;
    int available = 0;

#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() >= 0) {
        return nl_fi_tpm_available_value();
    }
#endif
    if (nl_tpm_open(&prov) != ERROR_SUCCESS) {
        return 0;
    }
    if (NCryptGetProperty(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY,
                          (PBYTE)&type, sizeof(type), &size, 0) ==
            ERROR_SUCCESS &&
        size >= sizeof(type)) {
        available = 1;
    } else {
        /* Some providers do not expose the type but still answer EK queries. */
        BYTE probe[16];
        DWORD probe_size = 0;
        if (NCryptGetProperty(prov, NCRYPT_PCP_EKPUB_PROPERTY, probe,
                              sizeof(probe), &probe_size, 0) ==
                ERROR_SUCCESS ||
            NCryptGetProperty(prov, NCRYPT_PCP_RSA_EKPUB_PROPERTY, probe,
                              sizeof(probe), &probe_size, 0) ==
                ERROR_SUCCESS ||
            NCryptGetProperty(prov, NCRYPT_PCP_ECC_EKPUB_PROPERTY, probe,
                              sizeof(probe), &probe_size, 0) ==
                ERROR_SUCCESS) {
            available = 1;
        }
    }
    NCryptFreeObject(prov);
    return available;
}

nl_status nl_platform_tpm_kind(char *out, size_t out_cap) {
    NCRYPT_PROV_HANDLE prov = 0;
    DWORD type = 0;
    DWORD size = 0;
    nl_status st = NL_OK;

    if (out == NULL || out_cap == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    out[0] = '\0';
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_kind_fake(out, out_cap);
    }
#endif
    if (nl_tpm_open(&prov) != ERROR_SUCCESS) {
        return NL_E_TPM;
    }
    if (NCryptGetProperty(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY,
                          (PBYTE)&type, sizeof(type), &size, 0) ==
        ERROR_SUCCESS) {
        if (type == 2u) {
            st = nl_str_copy(out, out_cap, "tpm2.0");
        } else if (type == 1u) {
            st = nl_str_copy(out, out_cap, "tpm1.2");
        } else {
            st = nl_str_copy(out, out_cap, "tpm");
        }
    } else {
        st = NL_E_TPM;
    }
    NCryptFreeObject(prov);
    return st;
}

nl_status nl_platform_tpm_ek_hash(uint8_t out[NL_HASH_BYTES]) {
    NCRYPT_PROV_HANDLE prov = 0;
    static const wchar_t *names[] = {NCRYPT_PCP_EKPUB_PROPERTY,
                                     NCRYPT_PCP_RSA_EKPUB_PROPERTY,
                                     NCRYPT_PCP_ECC_EKPUB_PROPERTY};
    size_t i;
    nl_status st = NL_E_TPM;

    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_ek_hash_fake(out);
    }
#endif
    if (nl_tpm_open(&prov) != ERROR_SUCCESS) {
        return NL_E_TPM;
    }
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        DWORD size = 0;
        PBYTE buf;
        if (NCryptGetProperty(prov, names[i], NULL, 0, &size, 0) !=
                ERROR_SUCCESS ||
            size < 8u) {
            continue;
        }
        buf = (PBYTE)malloc(size);
        if (buf == NULL) {
            st = NL_E_NO_MEMORY;
            break;
        }
        if (NCryptGetProperty(prov, names[i], buf, size, &size, 0) ==
            ERROR_SUCCESS) {
            nl_crypto_hash(out, buf, size);
            SecureZeroMemory(buf, size);
            free(buf);
            st = NL_OK;
            break;
        }
        SecureZeroMemory(buf, size);
        free(buf);
    }
    NCryptFreeObject(prov);
    return st;
}

static nl_status nl_tpm_open_seal_key(NCRYPT_PROV_HANDLE prov,
                                      const char *app_name,
                                      NCRYPT_KEY_HANDLE *key) {
    wchar_t name[128];
    char keyname[80];
    SECURITY_STATUS status;
    DWORD usage;
    DWORD bits;

    if (key == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *key = 0;
    snprintf(keyname, sizeof(keyname), "NodeLockSeal-%s",
             app_name == NULL ? "default" : app_name);
    nl_tpm_wide(keyname, name, sizeof(name) / sizeof(name[0]));

    status = NCryptOpenKey(prov, key, name, 0, 0);
    if (status == ERROR_SUCCESS) {
        return NL_OK;
    }

    status = NCryptCreatePersistedKey(prov, key, NCRYPT_RSA_ALGORITHM, name,
                                      0, 0);
    if (status != ERROR_SUCCESS) {
        return NL_E_TPM;
    }
    bits = 2048;
    if (NCryptSetProperty(*key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits,
                          sizeof(bits), 0) != ERROR_SUCCESS) {
        NCryptFreeObject(*key);
        *key = 0;
        return NL_E_TPM;
    }
    usage = NCRYPT_PCP_ENCRYPTION_KEY;
    if (NCryptSetProperty(*key, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
                          (PBYTE)&usage, sizeof(usage), 0) != ERROR_SUCCESS) {
        NCryptFreeObject(*key);
        *key = 0;
        return NL_E_TPM;
    }
    status = NCryptFinalizeKey(*key, 0);
    if (status != ERROR_SUCCESS) {
        NCryptFreeObject(*key);
        *key = 0;
        return NL_E_TPM;
    }
    return NL_OK;
}

nl_status nl_platform_tpm_seal(const char *app_name, const uint8_t *data,
                               size_t len, uint8_t **out, size_t *out_len) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    DWORD needed = 0;
    uint8_t *buf;
    nl_status st;

    if (data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (len > 0xFFFFFFFFu) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_seal_fake(data, len, out, out_len);
    }
#endif
    if (nl_tpm_open(&prov) != ERROR_SUCCESS) {
        return NL_E_TPM;
    }
    st = nl_tpm_open_seal_key(prov, app_name, &key);
    if (st != NL_OK) {
        NCryptFreeObject(prov);
        return st;
    }
    if (NCryptEncrypt(key, (PBYTE)data, (DWORD)len, NULL, NULL, 0, &needed,
                      NCRYPT_PAD_OAEP_FLAG) != ERROR_SUCCESS) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(needed);
    if (buf == NULL) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    if (NCryptEncrypt(key, (PBYTE)data, (DWORD)len, NULL, buf, needed,
                      &needed, NCRYPT_PAD_OAEP_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(buf, needed);
        free(buf);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    *out = buf;
    *out_len = needed;
    return NL_OK;
}

nl_status nl_platform_tpm_unseal(const char *app_name, const uint8_t *data,
                                 size_t len, uint8_t **out, size_t *out_len) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    DWORD needed = 0;
    uint8_t *buf;
    nl_status st;

    if (data == NULL || out == NULL || out_len == NULL || len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (len > 0xFFFFFFFFu) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_unseal_fake(data, len, out, out_len);
    }
#endif
    if (nl_tpm_open(&prov) != ERROR_SUCCESS) {
        return NL_E_TPM;
    }
    st = nl_tpm_open_seal_key(prov, app_name, &key);
    if (st != NL_OK) {
        NCryptFreeObject(prov);
        return st;
    }
    if (NCryptDecrypt(key, (PBYTE)data, (DWORD)len, NULL, NULL, 0, &needed,
                      NCRYPT_PAD_OAEP_FLAG) != ERROR_SUCCESS) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(needed == 0 ? 1u : needed);
    if (buf == NULL) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    if (NCryptDecrypt(key, (PBYTE)data, (DWORD)len, NULL, buf, needed,
                      &needed, NCRYPT_PAD_OAEP_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(buf, needed);
        free(buf);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    *out = buf;
    *out_len = needed;
    return NL_OK;
}

#endif /* _WIN32 */
