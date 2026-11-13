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
#include "core/nodelock_internal.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Sealed records carry a small self-describing header before the payload:
 *   "NLS1" | SHA-256(payload) | payload
 * RSAES-PKCS1-v1_5 has no integrity protection, so a corrupted ciphertext can
 * occasionally decrypt to a syntactically valid but garbage plaintext.  The
 * header lets unseal reject that deterministically instead of returning
 * attacker- or corruption-controlled bytes. */
#define NL_TPM_SEAL_MAGIC "NLS1"
#define NL_TPM_SEAL_MAGIC_LEN 4u
#define NL_TPM_SEAL_HEADER_LEN (NL_TPM_SEAL_MAGIC_LEN + NL_CRYPTO_HASH_BYTES)

static void nl_tpm_seal_header(uint8_t *out, const uint8_t *data, size_t len) {
    memcpy(out, NL_TPM_SEAL_MAGIC, NL_TPM_SEAL_MAGIC_LEN);
    nl_crypto_hash(out + NL_TPM_SEAL_MAGIC_LEN, data, len);
}

static int nl_tpm_seal_header_ok(const uint8_t *in, size_t len,
                                 size_t *payload_len) {
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    if (in == NULL || len < NL_TPM_SEAL_HEADER_LEN ||
        memcmp(in, NL_TPM_SEAL_MAGIC, NL_TPM_SEAL_MAGIC_LEN) != 0) {
        return 0;
    }
    *payload_len = len - NL_TPM_SEAL_HEADER_LEN;
    nl_crypto_hash(hash, in + NL_TPM_SEAL_HEADER_LEN, *payload_len);
    return memcmp(hash, in + NL_TPM_SEAL_MAGIC_LEN, NL_CRYPTO_HASH_BYTES) == 0;
}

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
    /* Query the size first: newer providers return a UTF-16 description
     * string ("TPM-Version:2.0 ..."), not the documented DWORD, so a fixed
     * 4-byte buffer fails with NTE_BUFFER_TOO_SMALL. */
    if (NCryptGetProperty(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, NULL, 0,
                          &size, 0) == ERROR_SUCCESS &&
        size != 0) {
        available = 1;
    } else {
        static const wchar_t *ek[] = {NCRYPT_PCP_EKPUB_PROPERTY,
                                      NCRYPT_PCP_RSA_EKPUB_PROPERTY,
                                      NCRYPT_PCP_ECC_EKPUB_PROPERTY};
        size_t i;
        /* Some providers do not expose the type but still answer EK queries. */
        for (i = 0; i < sizeof(ek) / sizeof(ek[0]) && !available; ++i) {
            size = 0;
            if (NCryptGetProperty(prov, ek[i], NULL, 0, &size, 0) ==
                    ERROR_SUCCESS &&
                size != 0) {
                available = 1;
            }
        }
    }
    NCryptFreeObject(prov);
    return available;
}

/* Newer Windows builds expose NCRYPT_PCP_PLATFORM_TYPE_PROPERTY as a UTF-16
 * string ("TPM-Version:2.0 -Level:0-...") instead of the documented DWORD.
 * Accept both layouts so detection works on either provider version. */
static nl_status nl_tpm_kind_from_property(const BYTE *buf, DWORD size,
                                           char *out, size_t out_cap) {
    if (buf == NULL || size == 0) {
        return NL_E_TPM;
    }
    if (size >= 6u && buf[0] == 'T' && buf[1] == 0 && buf[2] == 'P' &&
        buf[3] == 0 && buf[4] == 'M' && buf[5] == 0) {
        wchar_t *text = (wchar_t *)malloc((size_t)size + sizeof(wchar_t));
        nl_status st;
        if (text == NULL) {
            return NL_E_NO_MEMORY;
        }
        memcpy(text, buf, size);
        text[(size_t)size / sizeof(wchar_t)] = L'\0';
        if (wcsstr(text, L"Version:2.0") != NULL) {
            st = nl_str_copy(out, out_cap, "tpm2.0");
        } else if (wcsstr(text, L"Version:1.2") != NULL) {
            st = nl_str_copy(out, out_cap, "tpm1.2");
        } else {
            st = nl_str_copy(out, out_cap, "tpm");
        }
        free(text);
        return st;
    }
    if (size >= sizeof(DWORD)) {
        DWORD type;
        memcpy(&type, buf, sizeof(type));
        if (type == 2u) {
            return nl_str_copy(out, out_cap, "tpm2.0");
        }
        if (type == 1u) {
            return nl_str_copy(out, out_cap, "tpm1.2");
        }
        return nl_str_copy(out, out_cap, "tpm");
    }
    return NL_E_TPM;
}

nl_status nl_platform_tpm_kind(char *out, size_t out_cap) {
    NCRYPT_PROV_HANDLE prov = 0;
    DWORD size = 0;
    BYTE *buf = NULL;
    nl_status st;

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
    if (NCryptGetProperty(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, NULL, 0,
                          &size, 0) != ERROR_SUCCESS ||
        size == 0) {
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    buf = (BYTE *)malloc(size);
    if (buf == NULL) {
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    if (NCryptGetProperty(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, buf, size,
                          &size, 0) != ERROR_SUCCESS) {
        free(buf);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    st = nl_tpm_kind_from_property(buf, size, out, out_cap);
    free(buf);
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
    DWORD alloc_len;
    uint8_t *buf;
    uint8_t *plain;
    size_t plain_len;
    nl_status st;

    if (data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (len > 0xFFFFFFFFu - NL_TPM_SEAL_HEADER_LEN) {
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
    plain_len = NL_TPM_SEAL_HEADER_LEN + len;
    plain = (uint8_t *)malloc(plain_len);
    if (plain == NULL) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    nl_tpm_seal_header(plain, data, len);
    memcpy(plain + NL_TPM_SEAL_HEADER_LEN, data, len);
    /* The platform crypto provider's TPM RSA key implements RSAES-PKCS1-v1_5
     * only; NCRYPT_PAD_OAEP_FLAG is rejected with NTE_INVALID_PARAMETER. */
    if (NCryptEncrypt(key, plain, (DWORD)plain_len, NULL, NULL, 0, &needed,
                      NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(needed);
    if (buf == NULL) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    alloc_len = needed;
    if (NCryptEncrypt(key, plain, (DWORD)plain_len, NULL, buf, alloc_len,
                      &needed, NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    SecureZeroMemory(plain, plain_len);
    free(plain);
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
    DWORD alloc_len;
    uint8_t *buf;
    uint8_t *payload;
    size_t payload_len = 0;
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
    /* A wrong key or a corrupted blob makes the provider report success with
     * an empty plaintext after PKCS#1 unpadding, so treat a zero-length or
     * header-less result as tampering and fail closed. */
    if (NCryptDecrypt(key, (PBYTE)data, (DWORD)len, NULL, NULL, 0, &needed,
                      NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS ||
        needed < NL_TPM_SEAL_HEADER_LEN) {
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
    alloc_len = needed;
    if (NCryptDecrypt(key, (PBYTE)data, (DWORD)len, NULL, buf, alloc_len,
                      &needed, NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS ||
        !nl_tpm_seal_header_ok(buf, needed, &payload_len)) {
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_TPM;
    }
    payload = (uint8_t *)malloc(payload_len == 0 ? 1u : payload_len);
    if (payload == NULL) {
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return NL_E_NO_MEMORY;
    }
    if (payload_len != 0) {
        memcpy(payload, buf + NL_TPM_SEAL_HEADER_LEN, payload_len);
    }
    SecureZeroMemory(buf, alloc_len);
    free(buf);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    *out = payload;
    *out_len = payload_len;
    return NL_OK;
}

#endif /* _WIN32 */
