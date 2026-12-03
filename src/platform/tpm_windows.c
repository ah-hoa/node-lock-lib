/*
 * NodeLock - Windows TPM support via the CNG Platform Crypto Provider.
 *
 * The platform crypto provider exposes the TPM without requiring a separate
 * TSS stack.  We use it for two things:
 *   - the endorsement key public blob (a strong fingerprint part unless
 *     explicitly skipped), and
 *   - sealing the local clock record to a persisted RSA key.
 *
 * With NODELOCK_TPM=ON (the default) a TPM is required: the platform layer
 * returns NL_E_TPM when none is present instead of falling back to DPAPI.
 * NODELOCK_TPM=OFF excludes this file entirely; platform_windows.c provides
 * stubs that report no TPM.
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
#include <tbs.h>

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

#ifdef NODELOCK_FAULT_INJECTION
#define NL_TPM_FAKE_PROV ((NCRYPT_PROV_HANDLE)(ULONG_PTR)0x4E4C5052u)
#define NL_TPM_FAKE_KEY ((NCRYPT_KEY_HANDLE)(ULONG_PTR)0x4E4C4B59u)

static int nl_tpm_fake_handle(NCRYPT_HANDLE handle) {
    return handle == (NCRYPT_HANDLE)NL_TPM_FAKE_PROV ||
           handle == (NCRYPT_HANDLE)NL_TPM_FAKE_KEY;
}
#endif

static void nl_tpm_free(NCRYPT_HANDLE handle) {
    if (handle == 0) {
        return;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_tpm_fake_handle(handle)) {
        return;
    }
#endif
    NCryptFreeObject(handle);
}

static SECURITY_STATUS nl_tpm_get_property(NCRYPT_PROV_HANDLE prov,
                                           LPCWSTR name, PBYTE buf,
                                           DWORD buf_len, DWORD *result,
                                           DWORD flags) {
#ifdef NODELOCK_FAULT_INJECTION
    const uint8_t *data = NULL;
    size_t len = 0;
    if (nl_fi_should_fail(NL_FI_WIN_NCRYPT_PROPERTY, NULL)) {
        return (SECURITY_STATUS)NTE_FAIL;
    }
    if (nl_fi_win_ncrypt_property_lookup(&data, &len)) {
        if (buf == NULL) {
            if (result != NULL) {
                *result = (DWORD)len;
            }
            return ERROR_SUCCESS;
        }
        if ((size_t)buf_len < len) {
            return (SECURITY_STATUS)NTE_BUFFER_TOO_SMALL;
        }
        if (len != 0) {
            memcpy(buf, data, len);
        }
        if (result != NULL) {
            *result = (DWORD)len;
        }
        return ERROR_SUCCESS;
    }
    if (nl_fi_win_ncrypt_mock_enabled()) {
        return (SECURITY_STATUS)NTE_NOT_FOUND;
    }
#endif
    return NCryptGetProperty(prov, name, buf, buf_len, result, flags);
}

static SECURITY_STATUS nl_tpm_encrypt(NCRYPT_KEY_HANDLE key, PBYTE input,
                                      DWORD input_len, PBYTE output,
                                      DWORD output_len, DWORD *needed,
                                      DWORD flags) {
#ifdef NODELOCK_FAULT_INJECTION
    const uint8_t *data = NULL;
    size_t len = 0;
    if (nl_fi_should_fail(NL_FI_WIN_NCRYPT_ENCRYPT, NULL)) {
        return (SECURITY_STATUS)NTE_FAIL;
    }
    if (nl_fi_win_ncrypt_encrypt_lookup(&data, &len)) {
        if (output == NULL) {
            *needed = (DWORD)len;
            return ERROR_SUCCESS;
        }
        if ((size_t)output_len < len) {
            return (SECURITY_STATUS)NTE_BUFFER_TOO_SMALL;
        }
        if (len != 0) {
            memcpy(output, data, len);
        }
        *needed = (DWORD)len;
        return ERROR_SUCCESS;
    }
    if (nl_fi_win_ncrypt_mock_enabled()) {
        return (SECURITY_STATUS)NTE_NOT_FOUND;
    }
#endif
    return NCryptEncrypt(key, input, input_len, NULL, output, output_len,
                         needed, flags);
}

static SECURITY_STATUS nl_tpm_decrypt(NCRYPT_KEY_HANDLE key, PBYTE input,
                                      DWORD input_len, PBYTE output,
                                      DWORD output_len, DWORD *needed,
                                      DWORD flags) {
#ifdef NODELOCK_FAULT_INJECTION
    const uint8_t *data = NULL;
    size_t len = 0;
    if (nl_fi_should_fail(NL_FI_WIN_NCRYPT_DECRYPT, NULL)) {
        return (SECURITY_STATUS)NTE_FAIL;
    }
    if (nl_fi_win_ncrypt_decrypt_lookup(&data, &len)) {
        if (output == NULL) {
            *needed = (DWORD)len;
            return ERROR_SUCCESS;
        }
        if ((size_t)output_len < len) {
            return (SECURITY_STATUS)NTE_BUFFER_TOO_SMALL;
        }
        if (len != 0) {
            memcpy(output, data, len);
        }
        *needed = (DWORD)len;
        return ERROR_SUCCESS;
    }
    if (nl_fi_win_ncrypt_mock_enabled()) {
        return (SECURITY_STATUS)NTE_NOT_FOUND;
    }
#endif
    return NCryptDecrypt(key, input, input_len, NULL, output, output_len,
                         needed, flags);
}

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
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WIN_NCRYPT_OPEN, NULL)) {
        return (SECURITY_STATUS)NTE_FAIL;
    }
    if (nl_fi_win_ncrypt_mock_enabled()) {
        *prov = NL_TPM_FAKE_PROV;
        return ERROR_SUCCESS;
    }
#endif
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
    if (nl_tpm_get_property(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, NULL, 0,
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
            if (nl_tpm_get_property(prov, ek[i], NULL, 0, &size, 0) ==
                    ERROR_SUCCESS &&
                size != 0) {
                available = 1;
            }
        }
    }
    nl_tpm_free(prov);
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
    if (nl_tpm_get_property(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, NULL, 0,
                            &size, 0) != ERROR_SUCCESS ||
        size == 0) {
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    buf = (BYTE *)malloc(size);
    if (buf == NULL) {
        nl_tpm_free(prov);
        return NL_E_NO_MEMORY;
    }
    if (nl_tpm_get_property(prov, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, buf, size,
                            &size, 0) != ERROR_SUCCESS) {
        free(buf);
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    st = nl_tpm_kind_from_property(buf, size, out, out_cap);
    free(buf);
    nl_tpm_free(prov);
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
        if (nl_tpm_get_property(prov, names[i], NULL, 0, &size, 0) !=
                ERROR_SUCCESS ||
            size < 8u) {
            continue;
        }
        buf = (PBYTE)malloc(size);
        if (buf == NULL) {
            st = NL_E_NO_MEMORY;
            break;
        }
        if (nl_tpm_get_property(prov, names[i], buf, size, &size, 0) ==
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
    nl_tpm_free(prov);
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
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_WIN_NCRYPT_KEY, NULL)) {
        return NL_E_TPM;
    }
    if (nl_fi_win_ncrypt_mock_enabled()) {
        *key = NL_TPM_FAKE_KEY;
        return NL_OK;
    }
#endif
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
        nl_tpm_free(*key);
        *key = 0;
        return NL_E_TPM;
    }
    usage = NCRYPT_PCP_ENCRYPTION_KEY;
    if (NCryptSetProperty(*key, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
                          (PBYTE)&usage, sizeof(usage), 0) != ERROR_SUCCESS) {
        nl_tpm_free(*key);
        *key = 0;
        return NL_E_TPM;
    }
    status = NCryptFinalizeKey(*key, 0);
    if (status != ERROR_SUCCESS) {
        nl_tpm_free(*key);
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
        nl_tpm_free(prov);
        return st;
    }
    plain_len = NL_TPM_SEAL_HEADER_LEN + len;
    plain = (uint8_t *)malloc(plain_len);
    if (plain == NULL) {
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_NO_MEMORY;
    }
    nl_tpm_seal_header(plain, data, len);
    memcpy(plain + NL_TPM_SEAL_HEADER_LEN, data, len);
    /* The platform crypto provider's TPM RSA key implements RSAES-PKCS1-v1_5
     * only; NCRYPT_PAD_OAEP_FLAG is rejected with NTE_INVALID_PARAMETER. */
    if (nl_tpm_encrypt(key, plain, (DWORD)plain_len, NULL, 0, &needed,
                       NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(needed);
    if (buf == NULL) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_NO_MEMORY;
    }
    alloc_len = needed;
    if (nl_tpm_encrypt(key, plain, (DWORD)plain_len, buf, alloc_len, &needed,
                       NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS) {
        SecureZeroMemory(plain, plain_len);
        free(plain);
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    SecureZeroMemory(plain, plain_len);
    free(plain);
    nl_tpm_free(key);
    nl_tpm_free(prov);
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
        nl_tpm_free(prov);
        return st;
    }
    /* A wrong key or a corrupted blob makes the provider report success with
     * an empty plaintext after PKCS#1 unpadding, so treat a zero-length or
     * header-less result as tampering and fail closed. */
    if (nl_tpm_decrypt(key, (PBYTE)data, (DWORD)len, NULL, 0, &needed,
                       NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS ||
        needed < NL_TPM_SEAL_HEADER_LEN) {
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    buf = (uint8_t *)malloc(needed);
    if (buf == NULL) {
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_NO_MEMORY;
    }
    alloc_len = needed;
    if (nl_tpm_decrypt(key, (PBYTE)data, (DWORD)len, buf, alloc_len, &needed,
                       NCRYPT_PAD_PKCS1_FLAG) != ERROR_SUCCESS ||
        !nl_tpm_seal_header_ok(buf, needed, &payload_len)) {
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_TPM;
    }
    payload = (uint8_t *)malloc(payload_len == 0 ? 1u : payload_len);
    if (payload == NULL) {
        SecureZeroMemory(buf, alloc_len);
        free(buf);
        nl_tpm_free(key);
        nl_tpm_free(prov);
        return NL_E_NO_MEMORY;
    }
    if (payload_len != 0) {
        memcpy(payload, buf + NL_TPM_SEAL_HEADER_LEN, payload_len);
    }
    SecureZeroMemory(buf, alloc_len);
    free(buf);
    nl_tpm_free(key);
    nl_tpm_free(prov);
    *out = payload;
    *out_len = payload_len;
    return NL_OK;
}

/* ------------------------------------------------------------------ */
/* TPM NV anchor table (raw TPM 2.0 commands through TBS)             */
/* ------------------------------------------------------------------ */

#define NL_TBS_ST_NO_SESSIONS 0x8001u
#define NL_TBS_ST_SESSIONS 0x8002u
#define NL_TBS_CC_NV_UNDEFINE_SPACE 0x00000122u
#define NL_TBS_CC_NV_DEFINE_SPACE 0x0000012Au
#define NL_TBS_CC_NV_WRITE 0x00000137u
#define NL_TBS_CC_NV_READ 0x0000014Eu
#define NL_TBS_CC_NV_READ_PUBLIC 0x00000169u
#define NL_TBS_RH_OWNER 0x40000001u
#define NL_TBS_RS_PW 0x40000009u
#define NL_TBS_ALG_SHA256 0x000Bu
/* OWNERWRITE | OWNERREAD | AUTHWRITE | AUTHREAD | NO_DA */
#define NL_TBS_NV_ATTRS 0x02060006u
#define NL_TBS_NV_INDEX_BASE 0x01000000u
#define NL_TBS_NV_INDEX_MASK 0x007FFFFFu
#define NL_TBS_BAD 0xFFFFFFFFu

#define NL_TPM_RC_HANDLE 0x0000008Bu
#define NL_TPM_RC_HIERARCHY 0x00000085u
#define NL_TPM_RC_AUTH_FAIL 0x0000008Eu
#define NL_TPM_RC_BAD_AUTH 0x000000A2u
#define NL_TPM_RC_AUTH_MISSING 0x00000125u
#define NL_TPM_RC_NV_AUTHORIZATION 0x00000149u
#define NL_TPM_RC_NV_DEFINED 0x0000014Cu
#define NL_TPM_RC_NV_SPACE 0x0000014Bu

/* TBS/TPM 1.2-style HRESULTs that mean NV provisioning is not available on
 * this machine (policy-blocked, TPM busy/self-test, service denied). */
#define NL_TBS_E_COMMAND_BLOCKED 0x80280400u
#define NL_TBS_E_RETRY 0x80280800u
#define NL_TBS_E_NEEDS_SELFTEST 0x80280801u
#define NL_TBS_E_DOING_SELFTEST 0x80280802u
#define NL_TBS_E_DEFEND_LOCK_RUNNING 0x80280803u
#define NL_TBS_E_SERVICE_NOT_RUNNING 0x80284008u
#define NL_TBS_E_TPM_NOT_FOUND 0x8028400Fu
#define NL_TBS_E_SERVICE_DISABLED 0x80284010u
#define NL_TBS_E_ACCESS_DENIED 0x80284012u
#define NL_TBS_E_PROVISIONING_NOT_ALLOWED 0x80284013u

static void nl_tbs_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void nl_tbs_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint16_t nl_tbs_read16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t nl_tbs_read32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Format-1 response codes put the handle/session/parameter number in bits
 * 8-11, so compare only the base byte. */
static int nl_tbs_rc_is(uint32_t rc, uint32_t base) {
    return (rc & 0xFFu) == (base & 0xFFu);
}

static int nl_tbs_rc_is_auth(uint32_t rc) {
    return nl_tbs_rc_is(rc, NL_TPM_RC_AUTH_FAIL) ||
           nl_tbs_rc_is(rc, NL_TPM_RC_BAD_AUTH) ||
           nl_tbs_rc_is(rc, NL_TPM_RC_AUTH_MISSING) ||
           nl_tbs_rc_is(rc, NL_TPM_RC_NV_AUTHORIZATION) ||
           nl_tbs_rc_is(rc, NL_TPM_RC_HIERARCHY);
}

/* Errors that mean the NV index cannot be provisioned or used on this machine:
 * a malformed response, missing authorization, NV commands blocked by policy,
 * a TPM that is busy/self-testing, or TBS denying access.  The NV anchor is
 * optional, so these map to NL_E_UNSUPPORTED instead of failing the check.
 * Genuine TPM faults stay fail-closed. */
static int nl_tbs_rc_is_unavailable(uint32_t rc) {
    static const uint32_t unavailable[] = {
        NL_TBS_E_COMMAND_BLOCKED,       NL_TBS_E_RETRY,
        NL_TBS_E_NEEDS_SELFTEST,        NL_TBS_E_DOING_SELFTEST,
        NL_TBS_E_DEFEND_LOCK_RUNNING,   NL_TBS_E_SERVICE_NOT_RUNNING,
        NL_TBS_E_TPM_NOT_FOUND,         NL_TBS_E_SERVICE_DISABLED,
        NL_TBS_E_ACCESS_DENIED,         NL_TBS_E_PROVISIONING_NOT_ALLOWED,
    };
    size_t i;

    if (rc == NL_TBS_BAD || nl_tbs_rc_is_auth(rc)) {
        return 1;
    }
    for (i = 0; i < sizeof(unavailable) / sizeof(unavailable[0]); i++) {
        if (rc == unavailable[i]) {
            return 1;
        }
    }
    return 0;
}

static int nl_tbs_open(TBS_HCONTEXT *out) {
    TBS_CONTEXT_PARAMS2 params;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tbs_mock_enabled()) {
        *out = (TBS_HCONTEXT)(ULONG_PTR)0x4E4C5442u;
        return 1;
    }
#endif
    memset(&params, 0, sizeof(params));
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.requestRaw = 1;
    params.includeTpm20 = 1;
    params.includeTpm12 = 0;
    return Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, out) ==
           TBS_SUCCESS;
}

static void nl_tbs_close(TBS_HCONTEXT ctx) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tbs_mock_enabled()) {
        return;
    }
#endif
    Tbsip_Context_Close(ctx);
}

static uint16_t nl_tbs_owner_auth(TBS_HCONTEXT ctx, uint8_t *auth,
                                  size_t cap) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tbs_mock_enabled()) {
        return nl_fi_tbs_owner_auth(auth, cap);
    }
#endif
#ifdef TBS_OWNERAUTH_TYPE_FULL
    UINT32 len = (UINT32)cap;
    if (cap <= 0xFFFFu &&
        Tbsi_Get_OwnerAuth(ctx, TBS_OWNERAUTH_TYPE_FULL, (PBYTE)auth,
                           &len) == TBS_SUCCESS &&
        len <= cap) {
        return (uint16_t)len;
    }
#else
    (void)ctx;
    (void)auth;
    (void)cap;
#endif
    return 0;
}

static uint32_t nl_tbs_index(const char *app_name) {
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    uint32_t value;

    nl_crypto_hash(hash, app_name, strlen(app_name));
    value = ((uint32_t)hash[0] << 16) | ((uint32_t)hash[1] << 8) |
            (uint32_t)hash[2];
    return NL_TBS_NV_INDEX_BASE | (value & NL_TBS_NV_INDEX_MASK);
}

static size_t nl_tbs_auth_area(uint8_t *p, const uint8_t *auth,
                               uint16_t auth_len) {
    size_t off = 0;

    nl_tbs_be32(p + off, 1u); /* one session */
    off += 4;
    nl_tbs_be32(p + off, NL_TBS_RS_PW);
    off += 4;
    nl_tbs_be16(p + off, 0u); /* nonceCaller */
    off += 2;
    p[off++] = 0u; /* sessionAttributes (no continue) */
    nl_tbs_be16(p + off, auth_len);
    off += 2;
    if (auth_len != 0) {
        memcpy(p + off, auth, auth_len);
        off += auth_len;
    }
    return off;
}

static size_t nl_tbs_nv_public(uint8_t *p, uint32_t index) {
    size_t off = 0;

    nl_tbs_be32(p + off, index);
    off += 4;
    nl_tbs_be16(p + off, NL_TBS_ALG_SHA256);
    off += 2;
    nl_tbs_be32(p + off, NL_TBS_NV_ATTRS);
    off += 4;
    nl_tbs_be16(p + off, 0u); /* empty authPolicy */
    off += 2;
    nl_tbs_be16(p + off, (uint16_t)NL_PLATFORM_NV_BLOB_SIZE);
    off += 2;
    return off;
}

/* Submit a command and return the TPM response code, or NL_TBS_BAD when the
 * TBS call itself or the response envelope failed. */
static uint32_t nl_tbs_call(TBS_HCONTEXT ctx, const uint8_t *cmd,
                            size_t cmd_len, uint8_t *resp, size_t *resp_len,
                            int sessions) {
    UINT32 out = (UINT32)*resp_len;
    uint32_t declared;
    uint32_t rc;
    uint16_t tag;

    if (cmd_len > 0xFFFFFFFFu) {
        return NL_TBS_BAD;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tbs_mock_enabled()) {
        if (!nl_fi_tbs_submit(cmd, cmd_len, resp, resp_len)) {
            return NL_TBS_BAD;
        }
        out = (UINT32)*resp_len;
    } else
#endif
    if (Tbsip_Submit_Command(ctx, TBS_COMMAND_LOCALITY_ZERO,
                             TBS_COMMAND_PRIORITY_NORMAL, (PCBYTE)cmd,
                             (UINT32)cmd_len, (PBYTE)resp,
                             &out) != TBS_SUCCESS) {
        return NL_TBS_BAD;
    }
    if (out < 10u) {
        return NL_TBS_BAD;
    }
    declared = nl_tbs_read32(resp + 2);
    tag = nl_tbs_read16(resp);
    rc = nl_tbs_read32(resp + 6);
    if (declared < 10u || declared > out) {
        return NL_TBS_BAD;
    }
    /* Successful session commands answer with the sessions tag; TPM error
     * responses carry no session and therefore use the no-sessions tag. */
    if (rc == 0 ? (tag != (sessions ? NL_TBS_ST_SESSIONS
                                    : NL_TBS_ST_NO_SESSIONS))
                : (tag != NL_TBS_ST_NO_SESSIONS &&
                   tag != NL_TBS_ST_SESSIONS)) {
        return NL_TBS_BAD;
    }
    *resp_len = declared;
    return rc;
}

static uint32_t nl_tbs_nv_read_public(TBS_HCONTEXT ctx, uint32_t index,
                                      uint16_t *data_size) {
    uint8_t cmd[16];
    uint8_t resp[128];
    size_t cmd_len = 0;
    size_t resp_len = sizeof(resp);
    uint32_t rc;
    size_t off;
    uint16_t public_len;
    uint16_t policy_len;

    nl_tbs_be16(cmd, NL_TBS_ST_NO_SESSIONS);
    cmd_len = 2;
    nl_tbs_be32(cmd + cmd_len, 14u);
    cmd_len += 4;
    nl_tbs_be32(cmd + cmd_len, NL_TBS_CC_NV_READ_PUBLIC);
    cmd_len += 4;
    nl_tbs_be32(cmd + cmd_len, index);
    cmd_len += 4;
    rc = nl_tbs_call(ctx, cmd, cmd_len, resp, &resp_len, 0);
    if (rc != 0) {
        return rc;
    }
    if (resp_len < 12u) {
        return NL_TBS_BAD;
    }
    off = 10u;
    public_len = nl_tbs_read16(resp + off);
    off += 2;
    if (public_len < 14u || off + public_len > resp_len) {
        return NL_TBS_BAD;
    }
    {
        size_t p = off + 4u + 2u + 4u;
        if (p + 2u > off + public_len) {
            return NL_TBS_BAD;
        }
        policy_len = nl_tbs_read16(resp + p);
        p += 2;
        if (p + policy_len + 2u > off + public_len) {
            return NL_TBS_BAD;
        }
        p += policy_len;
        *data_size = nl_tbs_read16(resp + p);
    }
    return 0;
}

static uint32_t nl_tbs_nv_define(TBS_HCONTEXT ctx, uint32_t index,
                                 const uint8_t *auth, uint16_t auth_len) {
    uint8_t cmd[128];
    uint8_t resp[64];
    size_t cmd_len;
    size_t resp_len = sizeof(resp);

    cmd_len = 10u;
    nl_tbs_be32(cmd + cmd_len, NL_TBS_RH_OWNER);
    cmd_len += 4;
    cmd_len += nl_tbs_auth_area(cmd + cmd_len, auth, auth_len);
    nl_tbs_be16(cmd + cmd_len, 0u); /* new index authValue */
    cmd_len += 2;
    {
        size_t public_len = nl_tbs_nv_public(cmd + cmd_len + 2u, index);
        nl_tbs_be16(cmd + cmd_len, (uint16_t)public_len);
        cmd_len += 2u + public_len;
    }
    nl_tbs_be16(cmd, NL_TBS_ST_SESSIONS);
    nl_tbs_be32(cmd + 2, (uint32_t)cmd_len);
    nl_tbs_be32(cmd + 6, NL_TBS_CC_NV_DEFINE_SPACE);
    return nl_tbs_call(ctx, cmd, cmd_len, resp, &resp_len, 1);
}

static uint32_t nl_tbs_nv_read(TBS_HCONTEXT ctx, uint32_t index,
                               const uint8_t *auth, uint16_t auth_len,
                               uint8_t *out, size_t out_len,
                               size_t *got) {
    uint8_t cmd[64];
    uint8_t resp[600];
    size_t cmd_len;
    size_t resp_len = sizeof(resp);
    uint32_t rc;
    uint16_t size;

    cmd_len = 10u;
    nl_tbs_be32(cmd + cmd_len, NL_TBS_RH_OWNER);
    cmd_len += 4;
    nl_tbs_be32(cmd + cmd_len, index);
    cmd_len += 4;
    cmd_len += nl_tbs_auth_area(cmd + cmd_len, auth, auth_len);
    nl_tbs_be16(cmd + cmd_len, (uint16_t)out_len);
    cmd_len += 2;
    nl_tbs_be16(cmd + cmd_len, 0u); /* offset */
    cmd_len += 2;
    nl_tbs_be16(cmd, NL_TBS_ST_SESSIONS);
    nl_tbs_be32(cmd + 2, (uint32_t)cmd_len);
    nl_tbs_be32(cmd + 6, NL_TBS_CC_NV_READ);
    rc = nl_tbs_call(ctx, cmd, cmd_len, resp, &resp_len, 1);
    if (rc != 0) {
        return rc;
    }
    if (resp_len < 12u) {
        return NL_TBS_BAD;
    }
    /* Parameters: TPM2B_MAX_NV_BUFFER { size, data }. */
    size = nl_tbs_read16(resp + 10);
    if (12u + size > resp_len || size > out_len) {
        return NL_TBS_BAD;
    }
    memcpy(out, resp + 12, size);
    *got = size;
    return 0;
}

static uint32_t nl_tbs_nv_write(TBS_HCONTEXT ctx, uint32_t index,
                                const uint8_t *auth, uint16_t auth_len,
                                const uint8_t *data, size_t len) {
    uint8_t cmd[640];
    uint8_t resp[64];
    size_t cmd_len;
    size_t resp_len = sizeof(resp);

    cmd_len = 10u;
    nl_tbs_be32(cmd + cmd_len, NL_TBS_RH_OWNER);
    cmd_len += 4;
    nl_tbs_be32(cmd + cmd_len, index);
    cmd_len += 4;
    cmd_len += nl_tbs_auth_area(cmd + cmd_len, auth, auth_len);
    nl_tbs_be16(cmd + cmd_len, (uint16_t)len);
    cmd_len += 2;
    memcpy(cmd + cmd_len, data, len);
    cmd_len += len;
    nl_tbs_be16(cmd + cmd_len, 0u); /* offset */
    cmd_len += 2;
    nl_tbs_be16(cmd, NL_TBS_ST_SESSIONS);
    nl_tbs_be32(cmd + 2, (uint32_t)cmd_len);
    nl_tbs_be32(cmd + 6, NL_TBS_CC_NV_WRITE);
    return nl_tbs_call(ctx, cmd, cmd_len, resp, &resp_len, 1);
}

static uint32_t nl_tbs_nv_undefine(TBS_HCONTEXT ctx, uint32_t index,
                                   const uint8_t *auth, uint16_t auth_len) {
    uint8_t cmd[64];
    uint8_t resp[64];
    size_t cmd_len;
    size_t resp_len = sizeof(resp);

    cmd_len = 10u;
    nl_tbs_be32(cmd + cmd_len, NL_TBS_RH_OWNER);
    cmd_len += 4;
    nl_tbs_be32(cmd + cmd_len, index);
    cmd_len += 4;
    cmd_len += nl_tbs_auth_area(cmd + cmd_len, auth, auth_len);
    nl_tbs_be16(cmd, NL_TBS_ST_SESSIONS);
    nl_tbs_be32(cmd + 2, (uint32_t)cmd_len);
    nl_tbs_be32(cmd + 6, NL_TBS_CC_NV_UNDEFINE_SPACE);
    return nl_tbs_call(ctx, cmd, cmd_len, resp, &resp_len, 1);
}

nl_status nl_platform_nv_blob_read(const char *app_name, uint8_t *out,
                                   size_t cap, size_t *out_len, int *found) {
    TBS_HCONTEXT ctx = NULL;
    uint8_t auth[64];
    uint16_t auth_len;
    uint32_t index;
    uint16_t data_size = 0;
    size_t got = 0;
    uint32_t rc;
    nl_status st;

    if (app_name == NULL || out == NULL || out_len == NULL || found == NULL ||
        cap < NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out_len = 0;
    *found = 0;
#ifdef NODELOCK_FAULT_INJECTION
    if (!nl_fi_tbs_mock_enabled()) {
        if (nl_fi_tpm_override() == 0) {
            return NL_E_TPM;
        }
        if (nl_fi_tpm_override() > 0) {
            return (nl_status)nl_fi_tpm_nv_read_fake(app_name, out, cap,
                                                     out_len, found);
        }
    }
#endif
    if (!nl_tbs_open(&ctx)) {
        return NL_E_UNSUPPORTED;
    }
    auth_len = nl_tbs_owner_auth(ctx, auth, sizeof(auth));
    index = nl_tbs_index(app_name);
    rc = nl_tbs_nv_read_public(ctx, index, &data_size);
    if (rc != 0) {
        if (nl_tbs_rc_is(rc, NL_TPM_RC_HANDLE)) {
            /* The app has not created its NV index yet. */
            SecureZeroMemory(auth, sizeof(auth));
            nl_tbs_close(ctx);
            return NL_OK;
        }
        st = nl_tbs_rc_is_unavailable(rc) ? NL_E_UNSUPPORTED : NL_E_TPM;
        SecureZeroMemory(auth, sizeof(auth));
        nl_tbs_close(ctx);
        return st;
    }
    if (data_size != NL_PLATFORM_NV_BLOB_SIZE) {
        SecureZeroMemory(auth, sizeof(auth));
        nl_tbs_close(ctx);
        return NL_E_TPM;
    }
    rc = nl_tbs_nv_read(ctx, index, auth, auth_len, out,
                        NL_PLATFORM_NV_BLOB_SIZE, &got);
    if (rc == 0 && got == NL_PLATFORM_NV_BLOB_SIZE) {
        *out_len = got;
        *found = 1;
        st = NL_OK;
    } else if (nl_tbs_rc_is_unavailable(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    SecureZeroMemory(auth, sizeof(auth));
    nl_tbs_close(ctx);
    return st;
}

nl_status nl_platform_nv_blob_write(const char *app_name,
                                    const uint8_t *data, size_t len) {
    TBS_HCONTEXT ctx = NULL;
    uint8_t auth[64];
    uint16_t auth_len;
    uint32_t index;
    uint16_t data_size = 0;
    uint32_t rc;
    nl_status st;

    if (app_name == NULL || data == NULL ||
        len != NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (!nl_fi_tbs_mock_enabled()) {
        if (nl_fi_tpm_override() == 0) {
            return NL_E_TPM;
        }
        if (nl_fi_tpm_override() > 0) {
            return (nl_status)nl_fi_tpm_nv_write_fake(app_name, data, len);
        }
    }
#endif
    if (!nl_tbs_open(&ctx)) {
        return NL_E_UNSUPPORTED;
    }
    auth_len = nl_tbs_owner_auth(ctx, auth, sizeof(auth));
    index = nl_tbs_index(app_name);
    rc = nl_tbs_nv_read_public(ctx, index, &data_size);
    if (rc != 0 && !nl_tbs_rc_is(rc, NL_TPM_RC_HANDLE)) {
        st = nl_tbs_rc_is_unavailable(rc) ? NL_E_UNSUPPORTED : NL_E_TPM;
        SecureZeroMemory(auth, sizeof(auth));
        nl_tbs_close(ctx);
        return st;
    }
    if (rc != 0) {
        rc = nl_tbs_nv_define(ctx, index, auth, auth_len);
        if (rc != 0 && !nl_tbs_rc_is(rc, NL_TPM_RC_NV_DEFINED)) {
            st = (nl_tbs_rc_is_unavailable(rc) ||
                  nl_tbs_rc_is(rc, NL_TPM_RC_NV_SPACE))
                     ? NL_E_UNSUPPORTED
                     : NL_E_TPM;
            SecureZeroMemory(auth, sizeof(auth));
            nl_tbs_close(ctx);
            return st;
        }
    } else if (data_size != NL_PLATFORM_NV_BLOB_SIZE) {
        SecureZeroMemory(auth, sizeof(auth));
        nl_tbs_close(ctx);
        return NL_E_TPM;
    }
    rc = nl_tbs_nv_write(ctx, index, auth, auth_len, data, len);
    if (rc == 0) {
        st = NL_OK;
    } else if (nl_tbs_rc_is_unavailable(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    SecureZeroMemory(auth, sizeof(auth));
    nl_tbs_close(ctx);
    return st;
}

nl_status nl_platform_nv_blob_reset(const char *app_name) {
    TBS_HCONTEXT ctx = NULL;
    uint8_t auth[64];
    uint16_t auth_len;
    uint32_t index;
    uint16_t data_size = 0;
    uint32_t rc;
    nl_status st;

    if (app_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (!nl_fi_tbs_mock_enabled()) {
        if (nl_fi_tpm_override() == 0) {
            return NL_E_TPM;
        }
        if (nl_fi_tpm_override() > 0) {
            return (nl_status)nl_fi_tpm_nv_reset_fake(app_name);
        }
    }
#endif
    if (!nl_tbs_open(&ctx)) {
        return NL_E_UNSUPPORTED;
    }
    auth_len = nl_tbs_owner_auth(ctx, auth, sizeof(auth));
    index = nl_tbs_index(app_name);
    rc = nl_tbs_nv_read_public(ctx, index, &data_size);
    if (rc != 0) {
        if (nl_tbs_rc_is(rc, NL_TPM_RC_HANDLE)) {
            SecureZeroMemory(auth, sizeof(auth));
            nl_tbs_close(ctx);
            return NL_OK;
        }
        st = nl_tbs_rc_is_unavailable(rc) ? NL_E_UNSUPPORTED : NL_E_TPM;
        SecureZeroMemory(auth, sizeof(auth));
        nl_tbs_close(ctx);
        return st;
    }
    rc = nl_tbs_nv_undefine(ctx, index, auth, auth_len);
    if (rc == 0 || nl_tbs_rc_is(rc, NL_TPM_RC_HANDLE)) {
        st = NL_OK;
    } else if (nl_tbs_rc_is_unavailable(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    SecureZeroMemory(auth, sizeof(auth));
    nl_tbs_close(ctx);
    return st;
}

#ifdef NODELOCK_FAULT_INJECTION
/* Test-only entry points for the pure decision helpers above. */
int nl_fi_tpm_test_header_ok(const void *in, size_t len, size_t *payload_len) {
    return nl_tpm_seal_header_ok((const uint8_t *)in, len, payload_len);
}

void nl_fi_tpm_test_wide(const char *in, void *out, size_t out_cap) {
    nl_tpm_wide(in, (wchar_t *)out, out_cap);
}

int nl_fi_tpm_test_kind(const void *buf, size_t size, char *out,
                        size_t out_cap) {
    return (int)nl_tpm_kind_from_property((const BYTE *)buf, (DWORD)size, out,
                                          out_cap);
}
#endif

#endif /* _WIN32 */
