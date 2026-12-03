/*
 * NodeLock - Linux TPM support.
 *
 * When built with NODELOCK_HAVE_TSS2 the library talks to /dev/tpmrm0 through
 * tpm2-tss.  Sealing uses a deterministic owner-hierarchy primary key, so the
 * same TPM can unseal a record created by an earlier process without any
 * persistent handles or NVRAM bookkeeping.
 *
 * NODELOCK_TPM=ON requires tpm2-tss at configure time and a TPM at runtime:
 * the platform layer returns NL_E_TPM instead of falling back.  With
 * NODELOCK_TPM=OFF these stubs report "no TPM" and the caller uses a 0600
 * file (still usable, just not hardware bound).
 *
 * SPDX-License-Identifier: MIT
 */
#if defined(__linux__)

#include "platform/platform.h"
#include "platform/fault_inject.h"
#include "core/nodelock_internal.h"
#include "crypto/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(NODELOCK_HAVE_TSS2)

#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>

/* The TCTI is a build-time choice.  Production builds use the resource
 * manager; CI and simulator builds can select another tpm2-tss TCTI at
 * configure time, e.g.
 *   cmake -DNODELOCK_TPM_TCTI=swtpm:host=127.0.0.1,port=2321
 * There is deliberately no runtime override. */
#ifndef NL_TPM2_TCTI
#define NL_TPM2_TCTI "device:/dev/tpmrm0"
#define NL_TPM2_IS_DEVICE 1
#else
#define NL_TPM2_IS_DEVICE 0
#endif

static TSS2_RC nl_tpm_init(ESYS_CONTEXT **ctx, TSS2_TCTI_CONTEXT **tcti) {
    TSS2_RC rc;
    *ctx = NULL;
    *tcti = NULL;
    if (NL_TPM2_IS_DEVICE && access("/dev/tpmrm0", R_OK | W_OK) != 0) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    rc = Tss2_TctiLdr_Initialize(NL_TPM2_TCTI, tcti);
    if (rc != TSS2_RC_SUCCESS) {
        return rc;
    }
    rc = Esys_Initialize(ctx, *tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        Tss2_TctiLdr_Finalize(tcti);
        *tcti = NULL;
        return rc;
    }
    return TSS2_RC_SUCCESS;
}

static void nl_tpm_fini(ESYS_CONTEXT *ctx, TSS2_TCTI_CONTEXT *tcti) {
    if (ctx != NULL) {
        Esys_Finalize(&ctx);
    }
    if (tcti != NULL) {
        Tss2_TctiLdr_Finalize(&tcti);
    }
}

static void nl_tpm_primary_template(TPM2B_PUBLIC *pub) {
    memset(pub, 0, sizeof(*pub));
    pub->size = 0;
    pub->publicArea.type = TPM2_ALG_RSA;
    pub->publicArea.nameAlg = TPM2_ALG_SHA256;
    pub->publicArea.objectAttributes =
        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_FIXEDTPM |
        TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN |
        TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA;
    pub->publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_AES;
    pub->publicArea.parameters.rsaDetail.symmetric.keyBits.aes = 128;
    pub->publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    pub->publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
    pub->publicArea.parameters.rsaDetail.keyBits = 2048;
    pub->publicArea.parameters.rsaDetail.exponent = 0;
    pub->publicArea.unique.rsa.size = 0;
}

static TSS2_RC nl_tpm_create_primary(ESYS_CONTEXT *ctx, ESYS_TR *handle,
                                     TPM2B_PUBLIC **out_public) {
    TPM2B_SENSITIVE_CREATE sensitive;
    TPM2B_PUBLIC in_public;
    TPM2B_DATA outside;
    TPML_PCR_SELECTION pcr;
    TPM2B_CREATION_DATA *creation_data = NULL;
    TPM2B_DIGEST *creation_hash = NULL;
    TPMT_TK_CREATION *creation_ticket = NULL;
    TSS2_RC rc;

    memset(&sensitive, 0, sizeof(sensitive));
    memset(&outside, 0, sizeof(outside));
    memset(&pcr, 0, sizeof(pcr));
    nl_tpm_primary_template(&in_public);

    rc = Esys_CreatePrimary(ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
                            ESYS_TR_NONE, ESYS_TR_NONE, &sensitive,
                            &in_public, &outside, &pcr, handle, out_public,
                            &creation_data, &creation_hash, &creation_ticket);
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);
    return rc;
}

int nl_platform_tpm_available(void) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPM2_CAP capability = TPM2_CAP_TPM_PROPERTIES;
    TPMS_CAPABILITY_DATA *data = NULL;
    TSS2_RC rc;
    TPMI_YES_NO available = 0;

#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() >= 0) {
        return nl_fi_tpm_available_value();
    }
#endif
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return 0;
    }
    rc = Esys_GetCapability(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            capability, TPM2_PT_MANUFACTURER, 1u, &available,
                            &data);
    Esys_Free(data);
    available = rc == TSS2_RC_SUCCESS ? 1 : 0;
    nl_tpm_fini(ctx, tcti);
    return available;
}

nl_status nl_platform_tpm_kind(char *out, size_t out_cap) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPMS_CAPABILITY_DATA *data = NULL;
    TPMI_YES_NO more = 0;
    TSS2_RC rc;
    nl_status st = NL_E_TPM;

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
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_TPM;
    }
    rc = Esys_GetCapability(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            TPM2_CAP_TPM_PROPERTIES, TPM2_PT_MANUFACTURER, 2u,
                            &more, &data);
    if (rc == TSS2_RC_SUCCESS && data != NULL &&
        data->data.tpmProperties.count > 1u &&
        data->data.tpmProperties.tpmProperty[1].property ==
            TPM2_PT_FIRMWARE_VERSION_1) {
        st = nl_str_copy(out, out_cap, "tpm2.0");
    } else if (rc == TSS2_RC_SUCCESS) {
        st = nl_str_copy(out, out_cap, "tpm2.0");
    }
    Esys_Free(data);
    nl_tpm_fini(ctx, tcti);
    return st;
}

nl_status nl_platform_tpm_ek_hash(uint8_t out[NL_HASH_BYTES]) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_TR primary = ESYS_TR_NONE;
    TPM2B_PUBLIC *pub = NULL;
    uint8_t buffer[1024];
    size_t offset = 0;
    TSS2_RC rc;
    nl_status st;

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
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_TPM;
    }
    rc = nl_tpm_create_primary(ctx, &primary, &pub);
    if (rc != TSS2_RC_SUCCESS || pub == NULL) {
        Esys_Free(pub);
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }
    rc = Tss2_MU_TPM2B_PUBLIC_Marshal(pub, buffer, sizeof(buffer), &offset);
    Esys_Free(pub);
    if (primary != ESYS_TR_NONE) {
        Esys_FlushContext(ctx, primary);
    }
    nl_tpm_fini(ctx, tcti);
    if (rc != TSS2_RC_SUCCESS || offset == 0) {
        return NL_E_TPM;
    }
    nl_crypto_hash(out, buffer, offset);
    st = NL_OK;
    return st;
}

static void nl_tpm_sealed_template(TPM2B_PUBLIC *pub) {
    memset(pub, 0, sizeof(*pub));
    pub->size = 0;
    pub->publicArea.type = TPM2_ALG_KEYEDHASH;
    pub->publicArea.nameAlg = TPM2_ALG_SHA256;
    pub->publicArea.objectAttributes =
        TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA;
    pub->publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;
    pub->publicArea.unique.keyedHash.size = 0;
}

nl_status nl_platform_tpm_seal(const char *app_name, const uint8_t *data,
                               size_t len, uint8_t **out, size_t *out_len) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_TR primary = ESYS_TR_NONE;
    TPM2B_PUBLIC *primary_pub = NULL;
    TPM2B_SENSITIVE_CREATE sensitive;
    TPM2B_PUBLIC in_public;
    TPM2B_DATA outside;
    TPML_PCR_SELECTION pcr;
    TPM2B_PRIVATE *priv = NULL;
    TPM2B_PUBLIC *pub = NULL;
    TPM2B_CREATION_DATA *creation_data = NULL;
    TPM2B_DIGEST *creation_hash = NULL;
    TPMT_TK_CREATION *creation_ticket = NULL;
    uint8_t buffer[4096];
    size_t offset = 0;
    TSS2_RC rc;
    nl_status st = NL_E_TPM;

    (void)app_name;
    if (data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
    if (len == 0 || len > sizeof(sensitive.sensitive.data.buffer)) {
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
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_TPM;
    }
    rc = nl_tpm_create_primary(ctx, &primary, &primary_pub);
    Esys_Free(primary_pub);
    if (rc != TSS2_RC_SUCCESS) {
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }

    memset(&sensitive, 0, sizeof(sensitive));
    sensitive.sensitive.data.size = (UINT16)len;
    memcpy(sensitive.sensitive.data.buffer, data, len);
    /*
     * TPM2B_SENSITIVE_CREATE.size is the marshalled size of the two
     * nested TPM2B values, not sizeof(TPMS_SENSITIVE_CREATE): the latter
     * includes the maximum buffer capacities and shifts every following
     * parameter in the command.
     */
    sensitive.size = (UINT16)(2u + sensitive.sensitive.userAuth.size + 2u +
                              sensitive.sensitive.data.size);
    memset(&outside, 0, sizeof(outside));
    memset(&pcr, 0, sizeof(pcr));
    nl_tpm_sealed_template(&in_public);

    rc = Esys_Create(ctx, primary, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                     ESYS_TR_NONE, &sensitive, &in_public, &outside, &pcr,
                     &priv, &pub, &creation_data, &creation_hash,
                     &creation_ticket);
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(creation_ticket);
    if (rc != TSS2_RC_SUCCESS) {
        Esys_FlushContext(ctx, primary);
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }
    rc = Tss2_MU_TPM2B_PRIVATE_Marshal(priv, buffer, sizeof(buffer), &offset);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PUBLIC_Marshal(pub, buffer, sizeof(buffer),
                                          &offset);
    }
    Esys_Free(priv);
    Esys_Free(pub);
    Esys_FlushContext(ctx, primary);
    nl_tpm_fini(ctx, tcti);
    if (rc != TSS2_RC_SUCCESS) {
        return NL_E_TPM;
    }
    *out = (uint8_t *)malloc(offset);
    if (*out == NULL) {
        return NL_E_NO_MEMORY;
    }
    memcpy(*out, buffer, offset);
    *out_len = offset;
    st = NL_OK;
    return st;
}

nl_status nl_platform_tpm_unseal(const char *app_name, const uint8_t *data,
                                 size_t len, uint8_t **out, size_t *out_len) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_TR primary = ESYS_TR_NONE;
    ESYS_TR object = ESYS_TR_NONE;
    TPM2B_PUBLIC *primary_pub = NULL;
    TPM2B_PRIVATE priv;
    TPM2B_PUBLIC pub;
    TPM2B_SENSITIVE_DATA *unsealed = NULL;
    size_t offset = 0;
    TSS2_RC rc;
    nl_status st = NL_E_TPM;

    (void)app_name;
    if (data == NULL || out == NULL || out_len == NULL || len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_unseal_fake(data, len, out, out_len);
    }
#endif
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_TPM;
    }
    rc = nl_tpm_create_primary(ctx, &primary, &primary_pub);
    Esys_Free(primary_pub);
    if (rc != TSS2_RC_SUCCESS) {
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }
    memset(&priv, 0, sizeof(priv));
    memset(&pub, 0, sizeof(pub));
    rc = Tss2_MU_TPM2B_PRIVATE_Unmarshal(data, len, &offset, &priv);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(data, len, &offset, &pub);
    }
    if (rc != TSS2_RC_SUCCESS) {
        Esys_FlushContext(ctx, primary);
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }
    rc = Esys_Load(ctx, primary, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                   ESYS_TR_NONE, &priv, &pub, &object);
    if (rc != TSS2_RC_SUCCESS) {
        Esys_FlushContext(ctx, primary);
        nl_tpm_fini(ctx, tcti);
        return NL_E_TPM;
    }
    rc = Esys_Unseal(ctx, object, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                     ESYS_TR_NONE, &unsealed);
    if (rc == TSS2_RC_SUCCESS && unsealed != NULL) {
        *out = (uint8_t *)malloc(unsealed->size == 0 ? 1u : unsealed->size);
        if (*out == NULL) {
            st = NL_E_NO_MEMORY;
        } else {
            memcpy(*out, unsealed->buffer, unsealed->size);
            *out_len = unsealed->size;
            st = NL_OK;
        }
    }
    Esys_Free(unsealed);
    Esys_FlushContext(ctx, object);
    Esys_FlushContext(ctx, primary);
    nl_tpm_fini(ctx, tcti);
    return st;
}

/* ------------------------------------------------------------------ */
/* TPM NV anchor table                                                */
/* ------------------------------------------------------------------ */

#define NL_TPM_NV_INDEX_BASE 0x01000000u
#define NL_TPM_NV_INDEX_MASK 0x007FFFFFu

/* A deterministic owner-hierarchy index in the 0x01000000-0x017FFFFF range.
 * One index per application keeps NV space bounded and lets the shared table
 * code address records by name. */
static TPMI_RH_NV_INDEX nl_tpm_nv_index(const char *app_name) {
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    uint32_t value;

    nl_crypto_hash(hash, app_name, strlen(app_name));
    value = ((uint32_t)hash[0] << 16) | ((uint32_t)hash[1] << 8) |
            (uint32_t)hash[2];
    return (TPMI_RH_NV_INDEX)(NL_TPM_NV_INDEX_BASE |
                              (value & NL_TPM_NV_INDEX_MASK));
}

/* Format-1 response codes carry a handle/session/parameter number in the high
 * bits, so compare only the base byte (as the Windows TBS path does). */
static int nl_tpm_nv_rc_is(TSS2_RC rc, TSS2_RC base) {
    return (rc & 0xFFu) == (base & 0xFFu);
}

static int nl_tpm_nv_auth_error(TSS2_RC rc) {
    return nl_tpm_nv_rc_is(rc, TPM2_RC_AUTH_FAIL) ||
           nl_tpm_nv_rc_is(rc, TPM2_RC_BAD_AUTH) ||
           nl_tpm_nv_rc_is(rc, TPM2_RC_AUTH_MISSING) ||
           nl_tpm_nv_rc_is(rc, TPM2_RC_NV_AUTHORIZATION) ||
           nl_tpm_nv_rc_is(rc, TPM2_RC_HIERARCHY);
}

static void nl_tpm_nv_close(ESYS_CONTEXT *ctx, ESYS_TR *nv) {
    if (*nv != ESYS_TR_NONE) {
        Esys_TR_Close(ctx, nv);
        *nv = ESYS_TR_NONE;
    }
}

static TSS2_RC nl_tpm_nv_public_size(ESYS_CONTEXT *ctx, ESYS_TR nv,
                                     UINT16 *data_size) {
    TPM2B_NV_PUBLIC *pub = NULL;
    TPM2B_NAME *name = NULL;
    TSS2_RC rc;

    rc = Esys_NV_ReadPublic(ctx, nv, ESYS_TR_NONE, ESYS_TR_NONE,
                            ESYS_TR_NONE, &pub, &name);
    if (rc == TSS2_RC_SUCCESS) {
        *data_size = pub->nvPublic.dataSize;
    }
    Esys_Free(pub);
    Esys_Free(name);
    return rc;
}

/* Return a handle for the app's NV index.  With create == 0 an absent index
 * is not an error: *nv is left at ESYS_TR_NONE. */
static nl_status nl_tpm_nv_ensure(ESYS_CONTEXT *ctx, TPMI_RH_NV_INDEX index,
                                  int create, ESYS_TR *nv) {
    ESYS_TR handle = ESYS_TR_NONE;
    ESYS_TR created = ESYS_TR_NONE;
    TPM2B_AUTH auth;
    TPM2B_NV_PUBLIC pub;
    UINT16 data_size = 0;
    TSS2_RC rc;

    *nv = ESYS_TR_NONE;
    rc = Esys_TR_FromTPMPublic(ctx, (TPM2_HANDLE)index, ESYS_TR_NONE,
                               ESYS_TR_NONE, ESYS_TR_NONE, &handle);
    if (rc == TSS2_RC_SUCCESS) {
        rc = nl_tpm_nv_public_size(ctx, handle, &data_size);
        if (rc != TSS2_RC_SUCCESS) {
            nl_tpm_nv_close(ctx, &handle);
            return NL_E_TPM;
        }
        if (data_size != NL_PLATFORM_NV_BLOB_SIZE) {
            nl_tpm_nv_close(ctx, &handle);
            return NL_E_TPM;
        }
        *nv = handle;
        return NL_OK;
    }
    /* Only a missing handle means "no index yet".  Any other error (a TPM
     * fault, an authorization failure) must not be mistaken for an absent
     * anchor: reads would then silently ignore a newer high-water mark. */
    if (!nl_tpm_nv_rc_is(rc, TPM2_RC_HANDLE)) {
        return nl_tpm_nv_auth_error(rc) ? NL_E_UNSUPPORTED : NL_E_TPM;
    }
    if (!create) {
        return NL_OK;
    }

    memset(&auth, 0, sizeof(auth));
    memset(&pub, 0, sizeof(pub));
    pub.size = (UINT16)(4u + 2u + 4u + 2u + 2u);
    pub.nvPublic.nvIndex = index;
    pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
    pub.nvPublic.attributes = TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD |
                              TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD |
                              TPMA_NV_NO_DA;
    pub.nvPublic.authPolicy.size = 0;
    pub.nvPublic.dataSize = NL_PLATFORM_NV_BLOB_SIZE;
    rc = Esys_NV_DefineSpace(ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
                             ESYS_TR_NONE, ESYS_TR_NONE, &auth, &pub,
                             &created);
    nl_tpm_nv_close(ctx, &created);
    if (rc != TSS2_RC_SUCCESS) {
        /* A concurrent writer may have defined the index between our lookup
         * and this call.  Retry the lookup once before giving up. */
        if (!nl_tpm_nv_rc_is(rc, TPM2_RC_NV_DEFINED)) {
            return NL_E_UNSUPPORTED;
        }
        rc = Esys_TR_FromTPMPublic(ctx, (TPM2_HANDLE)index, ESYS_TR_NONE,
                                   ESYS_TR_NONE, ESYS_TR_NONE, &handle);
        if (rc != TSS2_RC_SUCCESS) {
            return NL_E_UNSUPPORTED;
        }
        *nv = handle;
        return NL_OK;
    }
    rc = Esys_TR_FromTPMPublic(ctx, (TPM2_HANDLE)index, ESYS_TR_NONE,
                               ESYS_TR_NONE, ESYS_TR_NONE, &handle);
    if (rc != TSS2_RC_SUCCESS) {
        return NL_E_UNSUPPORTED;
    }
    *nv = handle;
    return NL_OK;
}

nl_status nl_platform_nv_blob_read(const char *app_name, uint8_t *out,
                                   size_t cap, size_t *out_len, int *found) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPMI_RH_NV_INDEX index;
    ESYS_TR nv = ESYS_TR_NONE;
    TPM2B_MAX_NV_BUFFER *data = NULL;
    TSS2_RC rc;
    nl_status st;

    if (app_name == NULL || out == NULL || out_len == NULL || found == NULL ||
        cap < NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out_len = 0;
    *found = 0;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return (nl_status)nl_fi_tpm_nv_read_fake(app_name, out, cap, out_len,
                                                 found);
    }
#endif
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_UNSUPPORTED;
    }
    index = nl_tpm_nv_index(app_name);
    st = nl_tpm_nv_ensure(ctx, index, 0, &nv);
    if (st != NL_OK || nv == ESYS_TR_NONE) {
        nl_tpm_fini(ctx, tcti);
        return st;
    }
    rc = Esys_NV_Read(ctx, ESYS_TR_RH_OWNER, nv, ESYS_TR_PASSWORD,
                      ESYS_TR_NONE, ESYS_TR_NONE,
                      (UINT16)NL_PLATFORM_NV_BLOB_SIZE, 0, &data);
    if (rc == TSS2_RC_SUCCESS) {
        memcpy(out, data->buffer, NL_PLATFORM_NV_BLOB_SIZE);
        *out_len = NL_PLATFORM_NV_BLOB_SIZE;
        *found = 1;
        st = NL_OK;
    } else if (nl_tpm_nv_auth_error(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    Esys_Free(data);
    nl_tpm_nv_close(ctx, &nv);
    nl_tpm_fini(ctx, tcti);
    return st;
}

nl_status nl_platform_nv_blob_write(const char *app_name,
                                    const uint8_t *data, size_t len) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPMI_RH_NV_INDEX index;
    ESYS_TR nv = ESYS_TR_NONE;
    TPM2B_MAX_NV_BUFFER buffer;
    TSS2_RC rc;
    nl_status st;

    if (app_name == NULL || data == NULL ||
        len != NL_PLATFORM_NV_BLOB_SIZE) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return (nl_status)nl_fi_tpm_nv_write_fake(app_name, data, len);
    }
#endif
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_UNSUPPORTED;
    }
    index = nl_tpm_nv_index(app_name);
    st = nl_tpm_nv_ensure(ctx, index, 1, &nv);
    if (st != NL_OK) {
        nl_tpm_fini(ctx, tcti);
        return st;
    }
    memset(&buffer, 0, sizeof(buffer));
    buffer.size = (UINT16)len;
    memcpy(buffer.buffer, data, len);
    rc = Esys_NV_Write(ctx, ESYS_TR_RH_OWNER, nv, ESYS_TR_PASSWORD,
                       ESYS_TR_NONE, ESYS_TR_NONE, &buffer, 0);
    if (rc == TSS2_RC_SUCCESS) {
        st = NL_OK;
    } else if (nl_tpm_nv_auth_error(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    nl_tpm_nv_close(ctx, &nv);
    nl_tpm_fini(ctx, tcti);
    return st;
}

nl_status nl_platform_nv_blob_reset(const char *app_name) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPMI_RH_NV_INDEX index;
    ESYS_TR nv = ESYS_TR_NONE;
    TSS2_RC rc;
    nl_status st;

    if (app_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() == 0) {
        return NL_E_TPM;
    }
    if (nl_fi_tpm_override() > 0) {
        return (nl_status)nl_fi_tpm_nv_reset_fake(app_name);
    }
#endif
    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return NL_E_UNSUPPORTED;
    }
    index = nl_tpm_nv_index(app_name);
    st = nl_tpm_nv_ensure(ctx, index, 0, &nv);
    if (st != NL_OK || nv == ESYS_TR_NONE) {
        nl_tpm_fini(ctx, tcti);
        return st;
    }
    rc = Esys_NV_UndefineSpace(ctx, ESYS_TR_RH_OWNER, nv, ESYS_TR_PASSWORD,
                               ESYS_TR_NONE, ESYS_TR_NONE);
    if (rc == TSS2_RC_SUCCESS) {
        st = NL_OK;
    } else if (nl_tpm_nv_auth_error(rc)) {
        st = NL_E_UNSUPPORTED;
    } else {
        st = NL_E_TPM;
    }
    nl_tpm_nv_close(ctx, &nv);
    nl_tpm_fini(ctx, tcti);
    return st;
}

#ifdef NODELOCK_FAULT_INJECTION
int nl_fi_tpm_nv_test_auth_error(uint32_t rc) {
    return nl_tpm_nv_auth_error((TSS2_RC)rc);
}

/* Define the app's NV index with a size the anchor code rejects, so tests can
 * drive the "existing index has the wrong size" failure path. */
int nl_fi_tpm_nv_seed_wrong_size(const char *app_name) {
    ESYS_CONTEXT *ctx = NULL;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    TPM2B_AUTH auth;
    TPM2B_NV_PUBLIC pub;
    ESYS_TR created = ESYS_TR_NONE;
    TPMI_RH_NV_INDEX index;
    TSS2_RC rc;

    if (nl_tpm_init(&ctx, &tcti) != TSS2_RC_SUCCESS) {
        return (int)TSS2_TCTI_RC_IO_ERROR;
    }
    index = nl_tpm_nv_index(app_name);
    memset(&auth, 0, sizeof(auth));
    memset(&pub, 0, sizeof(pub));
    pub.size = (UINT16)(4u + 2u + 4u + 2u + 2u);
    pub.nvPublic.nvIndex = index;
    pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
    pub.nvPublic.attributes = TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD |
                              TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD |
                              TPMA_NV_NO_DA;
    pub.nvPublic.authPolicy.size = 0;
    pub.nvPublic.dataSize = NL_PLATFORM_NV_BLOB_SIZE + 1u;
    rc = Esys_NV_DefineSpace(ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
                             ESYS_TR_NONE, ESYS_TR_NONE, &auth, &pub,
                             &created);
    nl_tpm_nv_close(ctx, &created);
    nl_tpm_fini(ctx, tcti);
    /* Re-running the test against the same TPM (CI runs `tpm_real` from ctest
     * and again as an explicit step) finds the index already defined.  That
     * is the expected seeded state, so treat NV_DEFINED as success. */
    if (nl_tpm_nv_rc_is(rc, TPM2_RC_NV_DEFINED)) {
        return 0;
    }
    return (int)rc;
}
#endif

#else /* !NODELOCK_HAVE_TSS2 */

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
    (void)out;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_ek_hash_fake(out);
    }
#endif
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_tpm_seal(const char *app_name, const uint8_t *data,
                               size_t len, uint8_t **out, size_t *out_len) {
    (void)app_name;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_seal_fake(data, len, out, out_len);
    }
#endif
    (void)data;
    (void)len;
    (void)out;
    (void)out_len;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_tpm_unseal(const char *app_name, const uint8_t *data,
                                 size_t len, uint8_t **out, size_t *out_len) {
    (void)app_name;
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_tpm_override() > 0) {
        return nl_fi_tpm_unseal_fake(data, len, out, out_len);
    }
#endif
    (void)data;
    (void)len;
    (void)out;
    (void)out_len;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_blob_read(const char *app_name, uint8_t *out,
                                   size_t cap, size_t *out_len, int *found) {
    (void)app_name;
    (void)out;
    (void)cap;
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (found != NULL) {
        *found = 0;
    }
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_blob_write(const char *app_name,
                                    const uint8_t *data, size_t len) {
    (void)app_name;
    (void)data;
    (void)len;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_blob_reset(const char *app_name) {
    (void)app_name;
    return NL_E_UNSUPPORTED;
}

#endif /* NODELOCK_HAVE_TSS2 */

#endif /* __linux__ */
