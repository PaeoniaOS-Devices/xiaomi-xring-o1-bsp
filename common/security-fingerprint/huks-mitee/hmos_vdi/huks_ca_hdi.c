/* SPDX-License-Identifier: Apache-2.0
 * huks_ca_hdi.c — Pure OHOS musl libhuks_ca_hdi.z.so (43 @@1.0 symbols)
 * Bridges HarmonyOS HUKS SA (3510) & StorageDaemon (0) to Sidecar keymint.v1.
 * Eliminates TEEC_InitializeContext() -65536 (TEEC_ERROR_GENERIC) on XRING O1!
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vdi_sock_client.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t g_err_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_last_err_msg[512] = "dijun-mitee-huks:ok";

static void record_err(const char *fn, int32_t rc)
{
    if (rc == HKS_SUCCESS) {
        return;
    }
    pthread_mutex_lock(&g_err_mu);
    snprintf(g_last_err_msg, sizeof(g_last_err_msg), "dijun-mitee-huks:%s:rc=%d", fn, rc);
    pthread_mutex_unlock(&g_err_mu);
}

static void hdi_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

/* Serialize up to 4 HksBlobs / HksParamSets into a DIJUN_KM wire request */
static int32_t km_call_blobs(const char *fn_name,
                             uint16_t opcode,
                             const struct HksBlob *b0,
                             const struct HksBlob *b1,
                             const struct HksBlob *b2,
                             const struct HksBlob *b3,
                             uint32_t aux_u32,
                             struct HksBlob *out0,
                             struct HksBlob *out1)
{
    if ((out0 != NULL && out0->size > 0u && out0->data == NULL) ||
        (out1 != NULL && out1->size > 0u && out1->data == NULL)) {
        record_err(fn_name, HKS_ERROR_NULL_POINTER);
        return HKS_ERROR_NULL_POINTER;
    }
    const struct HksBlob *ins[4] = {b0, b1, b2, b3};
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.aux_u32 = aux_u32;

    uint64_t total = sizeof(wh);
    for (int i = 0; i < 4; ++i) {
        if (ins[i] != NULL) {
            if (ins[i]->size > 0 && ins[i]->data == NULL) {
                record_err(fn_name, HKS_ERROR_NULL_POINTER);
                return HKS_ERROR_NULL_POINTER;
            }
            wh.present_mask |= (1u << i);
            wh.blob_lens[i] = ins[i]->size;
            total += ins[i]->size;
        }
    }
    if (total > DIJUN_SC_MAX_PAYLOAD) {
        record_err(fn_name, HKS_ERROR_INVALID_ARGUMENT);
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    uint8_t req[DIJUN_SC_MAX_PAYLOAD];
    memcpy(req, &wh, sizeof(wh));
    uint32_t off = (uint32_t)sizeof(wh);
    for (int i = 0; i < 4; ++i) {
        if (ins[i] && ins[i]->size > 0) {
            memcpy(req + off, ins[i]->data, ins[i]->size);
            off += ins[i]->size;
        }
    }

    uint8_t resp[DIJUN_SC_MAX_PAYLOAD];
    uint32_t resp_len = 0;
    int32_t rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, opcode,
                               req, off, resp, sizeof(resp), &resp_len, NULL, NULL);
    hdi_secure_zero(req, off);
    if (rc != HKS_SUCCESS) {
        /* rpc_on_fd leaves resp_len=0 on non-zero status even if resp received bytes */
        hdi_secure_zero(resp, sizeof(resp));
        record_err(fn_name, rc);
        return rc;
    }
    if (resp_len > sizeof(resp)) {
        hdi_secure_zero(resp, sizeof(resp));
        record_err(fn_name, HKS_ERROR_COMMUNICATION_FAILURE);
        return HKS_ERROR_COMMUNICATION_FAILURE;
    }

    int32_t ret = HKS_SUCCESS;
    if (out0 || out1) {
        if (resp_len < sizeof(struct dijun_km_wire_hdr)) {
            ret = HKS_ERROR_COMMUNICATION_FAILURE;
            goto done;
        }
        struct dijun_km_wire_hdr rwh;
        memcpy(&rwh, resp, sizeof(rwh));
        uint64_t roff = sizeof(rwh);
        if (roff + (uint64_t)rwh.blob_lens[0] + (uint64_t)rwh.blob_lens[1] > (uint64_t)resp_len) {
            ret = HKS_ERROR_COMMUNICATION_FAILURE;
            goto done;
        }
        if (out0) {
            uint32_t l0 = rwh.blob_lens[0];
            if (l0 > 0) {
                if (out0->size < l0) {
                    ret = HKS_ERROR_BUFFER_TOO_SMALL;
                    goto done;
                }
                if (!out0->data) {
                    ret = HKS_ERROR_NULL_POINTER;
                    goto done;
                }
                memcpy(out0->data, resp + roff, l0);
                out0->size = l0;
            } else if ((rwh.present_mask & 1u) != 0u) {
                out0->size = 0;
            }
        }
        roff += rwh.blob_lens[0];
        if (out1 && (rwh.present_mask & 2u)) {
            uint32_t l1 = rwh.blob_lens[1];
            if (l1 > 0 && out1->data && out1->size >= l1) {
                memcpy(out1->data, resp + roff, l1);
                out1->size = l1;
            } else if (out1->data) {
                out1->size = 0;
            }
        }
    }
done:
    hdi_secure_zero(resp, (ret != HKS_SUCCESS || resp_len > sizeof(resp)) ? sizeof(resp) : resp_len);
    if (ret != HKS_SUCCESS) {
        record_err(fn_name, ret);
    }
    return ret;
}

static inline struct HksBlob ps_as_blob(const struct HksParamSet *ps, bool *valid_ptr)
{
    struct HksBlob b = {0, NULL};
    if (!ps) {
        *valid_ptr = false;
        return b;
    }
    *valid_ptr = true;
    b.size = ps->paramSetSize;
    b.data = (uint8_t *)(uintptr_t)ps;
    return b;
}

/* Optional page-aligned CFI stub for OpenHarmony musl cross-DSO compatibility */
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}

/* ============================================================================
 * Core 26 HuksHdi* Exports (@@1.0)
 * ============================================================================ */

__attribute__((visibility("default")))
int32_t HuksHdiModuleInit(void)
{
    int32_t rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                               NULL, 0, NULL, 0, NULL, NULL, NULL);
    record_err("ModuleInit", rc);
    return rc;
}

__attribute__((visibility("default")))
int32_t HuksHdiModuleDestroy(void)
{
    int32_t rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_DESTROY,
                               NULL, 0, NULL, 0, NULL, NULL, NULL);
    dijun_vdi_close_persistent();
    return rc;
}

__attribute__((visibility("default")))
int32_t HuksHdiGenerateKey(const struct HksBlob *keyAlias,
                           const struct HksParamSet *paramSetIn,
                           const struct HksBlob *keyIn,
                           struct HksBlob *keyOut)
{
    if (!paramSetIn || !keyOut) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSetIn, &vp);
    return km_call_blobs("GenerateKey", DIJUN_KM_OP_GENERATE_KEY,
                         keyAlias, vp ? &psb : NULL, keyIn, NULL, keyOut->size, keyOut, NULL);
}

/* Verified at libhuks_hdi_service_1.2.z.so:0x2b94: x0=keyAlias, x1=paramSet, x2=key, x3=keyOut */
__attribute__((visibility("default")))
int32_t HuksHdiImportKey(const struct HksBlob *keyAlias,
                         const struct HksParamSet *paramSet,
                         const struct HksBlob *key,
                         struct HksBlob *keyOut)
{
    if (!paramSet || !key || !keyOut) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("ImportKey", DIJUN_KM_OP_IMPORT_KEY,
                         keyAlias, vp ? &psb : NULL, key, NULL, keyOut->size, keyOut, NULL);
}

/* Verified at libhuks_hdi_service_1.2.z.so:0x2cac: x0=wrappingKeyAlias, x1=key, x2=wrappedKeyData, x3=paramSet, x4=keyOut */
__attribute__((visibility("default")))
int32_t HuksHdiImportWrappedKey(const struct HksBlob *wrappingKeyAlias,
                                const struct HksBlob *key,
                                const struct HksBlob *wrappedKeyData,
                                const struct HksParamSet *paramSet,
                                struct HksBlob *keyOut)
{
    if (!key || !wrappedKeyData || !paramSet || !keyOut) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("ImportWrappedKey", DIJUN_KM_OP_IMPORT_WRAPPED_KEY,
                         wrappingKeyAlias, key, wrappedKeyData, vp ? &psb : NULL,
                         keyOut->size, keyOut, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiExportPublicKey(const struct HksBlob *key,
                               const struct HksParamSet *paramSet,
                               struct HksBlob *keyOut)
{
    if (!key || !keyOut) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("ExportPublicKey", DIJUN_KM_OP_EXPORT_PUBLIC_KEY,
                         key, vp ? &psb : NULL, NULL, NULL, keyOut->size, keyOut, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiDeleteKey(const struct HksBlob *keyAlias,
                         const struct HksParamSet *paramSet)
{
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("DeleteKey", DIJUN_KM_OP_DELETE_KEY,
                         keyAlias, vp ? &psb : NULL, NULL, NULL, 0, NULL, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiGetKeyProperties(const struct HksParamSet *paramSet,
                                const struct HksBlob *key)
{
    if (!key) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("GetKeyProperties", DIJUN_KM_OP_GET_KEY_PROPS,
                         vp ? &psb : NULL, key, NULL, NULL, 0, NULL, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiInit(const struct HksBlob *key,
                    const struct HksParamSet *paramSet,
                    struct HksBlob *handle,
                    struct HksBlob *token)
{
    if (!key || !paramSet || !handle) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Init", DIJUN_KM_OP_INIT,
                         key, vp ? &psb : NULL, NULL, NULL, handle->size, handle, token);
}

__attribute__((visibility("default")))
int32_t HuksHdiUpdate(const struct HksBlob *handle,
                      const struct HksParamSet *paramSet,
                      const struct HksBlob *inData,
                      struct HksBlob *outData)
{
    if (!handle || !inData) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Update", DIJUN_KM_OP_UPDATE,
                         handle, vp ? &psb : NULL, inData, NULL,
                         outData ? outData->size : 0, outData, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiFinish(const struct HksBlob *handle,
                      const struct HksParamSet *paramSet,
                      const struct HksBlob *inData,
                      struct HksBlob *outData)
{
    if (!handle) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Finish", DIJUN_KM_OP_FINISH,
                         handle, vp ? &psb : NULL, inData, NULL,
                         outData ? outData->size : 0, outData, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiAbort(const struct HksBlob *handle,
                     const struct HksParamSet *paramSet)
{
    if (!handle) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Abort", DIJUN_KM_OP_ABORT,
                         handle, vp ? &psb : NULL, NULL, NULL, 0, NULL, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiAttestKey(const struct HksBlob *key,
                         const struct HksParamSet *paramSet,
                         struct HksBlob *certChain)
{
    if (!key || !paramSet || !certChain) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("AttestKey", DIJUN_KM_OP_ATTEST_KEY,
                         key, vp ? &psb : NULL, NULL, NULL, certChain->size, certChain, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiGenerateRandom(const struct HksParamSet *paramSet,
                              struct HksBlob *random)
{
    if (!random || !random->data || random->size == 0) return HKS_ERROR_INVALID_ARGUMENT;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("GenerateRandom", DIJUN_KM_OP_GENERATE_RANDOM,
                         vp ? &psb : NULL, NULL, NULL, NULL, random->size, random, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiSign(const struct HksBlob *key,
                    const struct HksParamSet *paramSet,
                    const struct HksBlob *srcData,
                    struct HksBlob *signature)
{
    if (!key || !paramSet || !srcData || !signature) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Sign", DIJUN_KM_OP_SIGN,
                         key, vp ? &psb : NULL, srcData, NULL, signature->size, signature, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiVerify(const struct HksBlob *key,
                      const struct HksParamSet *paramSet,
                      const struct HksBlob *srcData,
                      const struct HksBlob *signature)
{
    if (!key || !paramSet || !srcData || !signature) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Verify", DIJUN_KM_OP_VERIFY,
                         key, vp ? &psb : NULL, srcData, signature, 0, NULL, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiEncrypt(const struct HksBlob *key,
                       const struct HksParamSet *paramSet,
                       const struct HksBlob *plainText,
                       struct HksBlob *cipherText)
{
    if (!key || !paramSet || !plainText || !cipherText) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Encrypt", DIJUN_KM_OP_ENCRYPT,
                         key, vp ? &psb : NULL, plainText, NULL, cipherText->size, cipherText, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiDecrypt(const struct HksBlob *key,
                       const struct HksParamSet *paramSet,
                       const struct HksBlob *cipherText,
                       struct HksBlob *plainText)
{
    if (!key || !paramSet || !cipherText || !plainText) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Decrypt", DIJUN_KM_OP_DECRYPT,
                         key, vp ? &psb : NULL, cipherText, NULL, plainText->size, plainText, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiAgreeKey(const struct HksParamSet *paramSet,
                        const struct HksBlob *privateKey,
                        const struct HksBlob *peerPublicKey,
                        struct HksBlob *agreedKey)
{
    if (!paramSet || !privateKey || !peerPublicKey || !agreedKey) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("AgreeKey", DIJUN_KM_OP_AGREE_KEY,
                         vp ? &psb : NULL, privateKey, peerPublicKey, NULL,
                         agreedKey->size, agreedKey, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiDeriveKey(const struct HksParamSet *paramSet,
                         const struct HksBlob *kdfKey,
                         struct HksBlob *derivedKey)
{
    if (!paramSet || !kdfKey || !derivedKey) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("DeriveKey", DIJUN_KM_OP_DERIVE_KEY,
                         vp ? &psb : NULL, kdfKey, NULL, NULL,
                         derivedKey->size, derivedKey, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiMac(const struct HksBlob *key,
                   const struct HksParamSet *paramSet,
                   const struct HksBlob *srcData,
                   struct HksBlob *mac)
{
    if (!key || !paramSet || !srcData || !mac) return HKS_ERROR_NULL_POINTER;
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("Mac", DIJUN_KM_OP_MAC,
                         key, vp ? &psb : NULL, srcData, NULL, mac->size, mac, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiUpgradeKey(const struct HksBlob *oldKey,
                          const struct HksParamSet *paramSet,
                          struct HksBlob *newKey)
{
    if (!oldKey || !newKey) {
        record_err("UpgradeKey", HKS_ERROR_NULL_POINTER);
        return HKS_ERROR_NULL_POINTER;
    }
    if (!oldKey->data || oldKey->size == 0u) {
        record_err("UpgradeKey", HKS_ERROR_INVALID_ARGUMENT);
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (!newKey->data) {
        record_err("UpgradeKey", HKS_ERROR_NULL_POINTER);
        return HKS_ERROR_NULL_POINTER;
    }
    /* Codex R2 P0-D: Pre-IPC output buffer capacity validation; refuse zero or
     * undersized newKey buffers before crossing IPC so server never performs
     * side-effecting key upgrades for an unreceivable response. */
    if (newKey->size < DIJUN_OUTER_MTHW_FIXED_LEN) {
        record_err("UpgradeKey", HKS_ERROR_BUFFER_TOO_SMALL);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    bool vp = false;
    struct HksBlob psb = ps_as_blob(paramSet, &vp);
    return km_call_blobs("UpgradeKey", DIJUN_KM_OP_UPGRADE_KEY,
                         oldKey, vp ? &psb : NULL, NULL, NULL, newKey->size, newKey, NULL);
}

__attribute__((visibility("default")))
int32_t HuksHdiGetErrorInfo(struct HksBlob *errorInfo)
{
    if (!errorInfo || !errorInfo->data || errorInfo->size < 16) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    pthread_mutex_lock(&g_err_mu);
    size_t len = strlen(g_last_err_msg) + 1;
    if (len > errorInfo->size) {
        len = errorInfo->size;
    }
    memcpy(errorInfo->data, g_last_err_msg, len);
    errorInfo->data[len - 1] = '\0';
    errorInfo->size = (uint32_t)len;
    pthread_mutex_unlock(&g_err_mu);
    return HKS_SUCCESS;
}

__attribute__((visibility("default")))
int32_t HuksHdiGetStatInfo(struct HksBlob *statInfo)
{
    (void)statInfo;
    return HKS_ERROR_NOT_SUPPORTED;
}

__attribute__((visibility("default")))
int32_t HuksHdiEncapsulate(const struct HksParamSet *paramSet,
                           const struct HksParamSet *sharedKeyParamSet,
                           struct HksEncapsulationResult *encapResult)
{
    (void)paramSet;
    (void)sharedKeyParamSet;
    (void)encapResult;
    return HKS_ERROR_NOT_SUPPORTED;
}

__attribute__((visibility("default")))
int32_t HuksHdiDecapsulate(const struct HksParamSet *paramSet,
                           const struct HksParamSet *sharedKeyParamSet,
                           const struct HksBlob *encapsulatedData,
                           struct HksBlob *sharedSecret)
{
    (void)paramSet;
    (void)sharedKeyParamSet;
    (void)encapsulatedData;
    (void)sharedSecret;
    return HKS_ERROR_NOT_SUPPORTED;
}

/* ============================================================================
 * Extended Wrap / Unwrap / Migrate 7 Exports + DistributeKeyHdi 10 Exports (@@1.0)
 * ============================================================================ */

__attribute__((visibility("default")))
int32_t HuksHdiWrapKey(const struct HksBlob *key, const struct HksParamSet *ps, struct HksBlob *out)
{ (void)key; (void)ps; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiUnwrapKey(const struct HksBlob *key, const struct HksParamSet *ps, struct HksBlob *out)
{ (void)key; (void)ps; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiMigrateKey(const struct HksBlob *key, const struct HksParamSet *ps)
{ (void)key; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiUpgradeData(const struct HksBlob *b0, const struct HksParamSet *ps, const struct HksBlob *b2, struct HksBlob *out)
{ (void)b0; (void)ps; (void)b2; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiWrapData(const struct HksBlob *b0, const struct HksParamSet *ps, const struct HksBlob *b2, struct HksBlob *out)
{ (void)b0; (void)ps; (void)b2; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiUnwrapData(const struct HksBlob *b0, const struct HksParamSet *ps, const struct HksBlob *b2, struct HksBlob *out)
{ (void)b0; (void)ps; (void)b2; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t HuksHdiBatchUnwrapKey(const struct HksBlob *b0, const struct HksBlob *b1, const struct HksBlob *b2, const struct HksParamSet *ps, struct HksBlob *out)
{ (void)b0; (void)b1; (void)b2; (void)ps; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiSliceKey(const struct HksBlob *b0, const struct HksParamSet *ps, const struct HksBlob *b2, struct HksBlob *out)
{ (void)b0; (void)ps; (void)b2; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiLoadKey(const struct HksBlob *b0, const struct HksParamSet *ps, const struct HksBlob *b2, struct HksBlob *out)
{ (void)b0; (void)ps; (void)b2; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiRecoveryKey(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiPrePackKey(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiPackKey(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiPostPackKey(const struct HksBlob *b0, const struct HksParamSet *ps, struct HksBlob *out)
{ (void)b0; (void)ps; (void)out; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiCheckKeyValidity(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiClearRecoveredKey(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiExistsRecoveredKey(const struct HksBlob *b0, const struct HksParamSet *ps)
{ (void)b0; (void)ps; return HKS_ERROR_NOT_SUPPORTED; }

__attribute__((visibility("default")))
int32_t DistributeKeyHdiRefreshKey(const struct HksBlob *b0, const struct HksParamSet *ps, struct HksBlob *out)
{ (void)b0; (void)ps; (void)out; return HKS_ERROR_NOT_SUPPORTED; }
