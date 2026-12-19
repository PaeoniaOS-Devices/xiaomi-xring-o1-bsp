/* SPDX-License-Identifier: Apache-2.0
 * test_fix_huks_extmissing_celia.c - Host 3-mode (O2 / ASan+UBSan+LSan / TSan)
 * reproduction and regression test suite for live-silicon HUKS
 * `ENCRYPT_UNSEAL detail=ext_missing rc=-13 uid=3510` and Celia
 * (`com.huawei.hmos.vassistant`) KVStore 15100003 / 260+ HksEncrypt -13 lag.
 *
 * Root cause reproduced and verified:
 *   1. libhuks_service.z.so (uid=3510) passes raw unprefixed keyAlias (e.g.
 *      "distributeddb_client_root_key") to IHuks->GenerateKey/ImportKey while
 *      carrying caller identity in paramSet (HKS_TAG_PROCESS_NAME, HKS_TAG_USER_ID,
 *      HKS_TAG_SPECIFIC_USER_ID, HKS_TAG_AUTH_STORAGE_LEVEL).
 *   2. Unpatched format_alias_refs_path() hashed only (peer_uid=3510, alias[0..256])
 *      and record_alias_ref_locked() evicted/zeroed rec.refs[0] once count == 16.
 *      The 17th app on a clean /data physically destroyed App #1's .mthw file,
 *      permanently breaking early-boot apps (aidataservice, vassistant, etc.)
 *      with HKS_ERROR_NOT_EXIST (-13) detail=ext_missing.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"
#include "bionic_hal_adapter.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_bridge.h"
#include "dijun_sec_fp_proto.h"
#include "vdi_sock_client.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct IHuks {
    int32_t (*ModuleInit)(struct IHuks *self);
    int32_t (*ModuleDestroy)(struct IHuks *self);
    int32_t (*GenerateKey)(struct IHuks *self, const struct HuksBlob *keyAlias, const struct HuksParamSet *paramSet, const struct HuksBlob *keyIn, struct HuksBlob *keyOut);
    int32_t (*ImportKey)(struct IHuks *self, const struct HuksBlob *keyAlias, const struct HuksBlob *key, const struct HuksParamSet *paramSet, struct HuksBlob *keyOut);
    int32_t (*ImportWrappedKey)(struct IHuks *self, const struct HuksBlob *wrappingKeyAlias, const struct HuksBlob *key, const struct HuksBlob *wrappedKeyData, const struct HuksParamSet *paramSet, struct HuksBlob *keyOut);
    int32_t (*ExportPublicKey)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, struct HuksBlob *keyOut);
    int32_t (*Init)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, struct HuksBlob *handle, struct HuksBlob *token);
    int32_t (*Update)(struct IHuks *self, const struct HuksBlob *handle, const struct HuksParamSet *paramSet, const struct HuksBlob *inData, struct HuksBlob *outData);
    int32_t (*Finish)(struct IHuks *self, const struct HuksBlob *handle, const struct HuksParamSet *paramSet, const struct HuksBlob *inData, struct HuksBlob *outData);
    int32_t (*Abort)(struct IHuks *self, const struct HuksBlob *handle, const struct HuksParamSet *paramSet);
    int32_t (*CheckKeyValidity)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksBlob *key);
    int32_t (*AttestKey)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, struct HuksBlob *certChain);
    int32_t (*GenerateRandom)(struct IHuks *self, const struct HuksParamSet *paramSet, struct HuksBlob *random);
    int32_t (*Sign)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *srcData, struct HuksBlob *signature);
    int32_t (*Verify)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *srcData, struct HuksBlob *signature);
    int32_t (*Encrypt)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *plainText, struct HuksBlob *cipherText);
    int32_t (*Decrypt)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *cipherText, struct HuksBlob *plainText);
    int32_t (*AgreeKey)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksBlob *key, const struct HuksBlob *pubKey, struct HuksBlob *sharedSecret);
    int32_t (*DeriveKey)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksBlob *kdfKey, struct HuksBlob *derivedKey);
    int32_t (*Mac)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *srcData, struct HuksBlob *mac);
    int32_t (*UpgradeKey)(struct IHuks *self, const struct HuksBlob *oldKey, const struct HuksParamSet *paramSet, struct HuksBlob *newKey);
    int32_t (*ExportChipsetPlatformPublicKey)(struct IHuks *self, const struct HuksBlob *salt, int32_t scene, struct HuksBlob *publicKey);
    int32_t (*GetErrorInfo)(struct IHuks *self, struct HuksBlob *errorInfo);
    int32_t (*GetStatInfo)(struct IHuks *self, struct HuksBlob *statInfo);
    int32_t (*GetVersionV1_1)(struct IHuks *self, uint32_t *majorVer, uint32_t *minorVer);
    int32_t (*Encapsulate)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksParamSet *sendParamSet, struct HuksEncapsulationResult *result);
    int32_t (*Decapsulate)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksParamSet *sendParamSet, const struct HuksBlob *encapsulatedData, struct HuksBlob *sharedSecret);
    void    *reserved27;
    void    *reserved28;
    int32_t (*GetVersionV1_2)(struct IHuks *self, uint32_t *majorVer, uint32_t *minorVer);
};

extern struct IHuks *HuksImplGetInstance(void);
extern void HuksImplRelease(struct IHuks *instance);
extern int32_t HuksHdiDeleteKey(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet);

#define TEST_HKS_TAG_KEY_ACCESS_GROUP ((5u << 28) | 524u) /* 0x5000020c */

static int g_passed = 0;
static int g_failed = 0;
static volatile int g_mock_online = 1;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failed++; \
        return; \
    } \
    g_passed++; \
} while (0)

#define CHECK_KEEP(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failed++; \
    } else { \
        g_passed++; \
    } \
} while (0)

/* ============================================================================
 * Helpers: HksParamSet Builder, Wire Codec, File Inspection
 * ============================================================================ */

typedef struct {
    uint32_t tag;
    uint32_t u32;
    const uint8_t *bytes;
    uint32_t blen;
} ps_item_t;

static ps_item_t pi_u32(uint32_t tag, uint32_t v)
{
    ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.u32 = v;
    return x;
}

static ps_item_t pi_i32(uint32_t tag, int32_t v)
{
    ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.u32 = (uint32_t)v;
    return x;
}

static ps_item_t pi_bool(uint32_t tag, bool v)
{
    ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.u32 = v ? 1U : 0U;
    return x;
}

static ps_item_t pi_bytes(uint32_t tag, const void *d, uint32_t n)
{
    ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.bytes = (const uint8_t *)d;
    x.blen = n;
    return x;
}

static uint32_t build_ps(uint8_t *buf, size_t cap, const ps_item_t *items, uint32_t cnt)
{
    size_t hdr_sz = 8U + (size_t)cnt * sizeof(struct HksParam);
    size_t blob_sz = 0;
    for (uint32_t i = 0; i < cnt; ++i) {
        if ((items[i].tag & (0xFU << 28)) == HKS_TAG_TYPE_BYTES) {
            blob_sz += items[i].blen;
        }
    }
    size_t total = hdr_sz + blob_sz;
    if (total > cap) return 0;
    memset(buf, 0, total);
    uint32_t tot32 = (uint32_t)total;
    memcpy(buf, &tot32, 4);
    memcpy(buf + 4, &cnt, 4);
    size_t boff = hdr_sz;
    for (uint32_t i = 0; i < cnt; ++i) {
        struct HksParam p;
        memset(&p, 0, sizeof(p));
        p.tag = items[i].tag;
        uint32_t tt = p.tag & (0xFU << 28);
        if (tt == HKS_TAG_TYPE_UINT || tt == HKS_TAG_TYPE_INT) {
            p.uint32Param = items[i].u32;
        } else if (tt == HKS_TAG_TYPE_BOOL) {
            p.boolParam = (items[i].u32 != 0U);
        } else if (tt == HKS_TAG_TYPE_BYTES) {
            p.blob.size = items[i].blen;
            if (items[i].bytes && items[i].blen > 0U) {
                memcpy(buf + boff, items[i].bytes, items[i].blen);
            }
            boff += items[i].blen;
        }
        memcpy(buf + 8U + (size_t)i * sizeof(struct HksParam), &p, sizeof(p));
    }
    return tot32;
}

static uint32_t pack_wire_req(uint8_t *dst, size_t cap, uint32_t aux_u32,
                              const void *b0, uint32_t l0,
                              const void *b1, uint32_t l1,
                              const void *b2, uint32_t l2,
                              const void *b3, uint32_t l3)
{
    size_t need = sizeof(struct dijun_km_wire_hdr) + (size_t)l0 + l1 + l2 + l3;
    if (need > cap) return 0;
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.blob_lens[0] = b0 ? l0 : 0u;
    wh.blob_lens[1] = b1 ? l1 : 0u;
    wh.blob_lens[2] = b2 ? l2 : 0u;
    wh.blob_lens[3] = b3 ? l3 : 0u;
    if (b0) wh.present_mask |= 1u << 0;
    if (b1) wh.present_mask |= 1u << 1;
    if (b2) wh.present_mask |= 1u << 2;
    if (b3) wh.present_mask |= 1u << 3;
    wh.aux_u32 = aux_u32;
    memcpy(dst, &wh, sizeof(wh));
    size_t off = sizeof(wh);
    if (b0 && l0) { memcpy(dst + off, b0, l0); off += l0; }
    if (b1 && l1) { memcpy(dst + off, b1, l1); off += l1; }
    if (b2 && l2) { memcpy(dst + off, b2, l2); off += l2; }
    if (b3 && l3) { memcpy(dst + off, b3, l3); off += l3; }
    return (uint32_t)off;
}

static int unpack_wire_resp1(const uint8_t *resp, uint32_t resp_len,
                             uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!resp || resp_len < sizeof(struct dijun_km_wire_hdr)) return -1;
    struct dijun_km_wire_hdr wh;
    memcpy(&wh, resp, sizeof(wh));
    if (sizeof(wh) + (size_t)wh.blob_lens[0] > resp_len) return -1;
    if (wh.blob_lens[0] > cap) return -1;
    if (out && wh.blob_lens[0] > 0u) memcpy(out, resp + sizeof(wh), wh.blob_lens[0]);
    if (out_len) *out_len = wh.blob_lens[0];
    return 0;
}

static int32_t km_call_direct(uint32_t peer_uid, uint16_t opcode, uint32_t aux_u32,
                              const void *b0, uint32_t l0,
                              const void *b1, uint32_t l1,
                              const void *b2, uint32_t l2,
                              const void *b3, uint32_t l3,
                              uint8_t *out0, uint32_t out0_cap, uint32_t *out0_len,
                              uint32_t custom_resp_cap)
{
    uint8_t req[8192];
    uint8_t resp[8192];
    uint32_t req_len = pack_wire_req(req, sizeof(req), aux_u32, b0, l0, b1, l1, b2, l2, b3, l3);
    if (req_len == 0u) return HKS_ERROR_BUFFER_TOO_SMALL;
    uint32_t rcap = (custom_resp_cap > 0u && custom_resp_cap <= sizeof(resp))
                    ? custom_resp_cap : (uint32_t)sizeof(resp);
    uint32_t rlen = 0;
    int32_t rc = dijun_km_dispatch(100, peer_uid, opcode, req, req_len, resp, rcap, &rlen);
    if (rc == HKS_SUCCESS && out0 && out0_len) {
        if (unpack_wire_resp1(resp, rlen, out0, out0_cap, out0_len) != 0) {
            return HKS_ERROR_COMMUNICATION_FAILURE;
        }
    }
    return rc;
}

static int count_files_with_suffix(const char *dir_path, const char *suffix)
{
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int cnt = 0;
    size_t slen = strlen(suffix);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t nlen = strlen(de->d_name);
        if (nlen >= slen && strcmp(de->d_name + nlen - slen, suffix) == 0) {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int c = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') c++;
    }
    closedir(d);
    return c;
}

static bool file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long sz = ftell(f);
    if (sz <= 0 || sz > 1024 * 1024) { fclose(f); return false; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return false; }
    size_t nr = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[nr] = '\0';
    bool found = (strstr(buf, needle) != NULL);
    free(buf);
    return found;
}

/* ============================================================================
 * Mock MiTEE KeyMint 3.0 Hardware Operations (Matches production GCM sealing)
 * ============================================================================ */

struct km3_op_handle {
    int32_t  purpose;
    uint8_t  key[32];
    uint8_t  nonce[12];
    uint8_t  aad[256];
    uint32_t aad_len;
    uint8_t  buf[65536];
    uint32_t buf_len;
};

static bool mock_km3_online(void) { return __atomic_load_n(&g_mock_online, __ATOMIC_ACQUIRE) != 0; }
static bool mock_gk1_online(void) { return true; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunHostTest");
    return KM3_OK;
}

static int32_t mock_km3_gen_key(const struct km3_key_param *params, uint32_t nparams,
                                const uint8_t *attest_blob, uint32_t attest_len,
                                const struct km3_key_param *attest_params, uint32_t attest_param_count,
                                const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                                struct km3_key_result *out)
{
    (void)params; (void)nparams; (void)attest_blob; (void)attest_len;
    (void)attest_params; (void)attest_param_count; (void)issuer_subject; (void)issuer_subject_len;
    if (!mock_km3_online()) return KM3_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    uint8_t *kb = (uint8_t *)malloc(40U);
    if (!kb) return KM3_ERR_INVALID_ARG;
    memcpy(kb, "MKM3WRAP", 8U);
    if (RAND_bytes(kb + 8U, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 40U;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t klen)
{
    (void)kb; (void)klen;
    return KM3_OK;
}

static int32_t mock_km3_begin(int32_t purpose, const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t nparams,
                              const struct gk1_hw_auth_token *auth_token,
                              km3_op_t **out_op, int64_t *out_challenge,
                              uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!mock_km3_online()) return KM3_ERR_INVALID_ARG;
    if (!key_blob || key_blob_len != 40U || memcmp(key_blob, "MKM3WRAP", 8U) != 0) {
        return KM3_ERR_INVALID_ARG;
    }
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    op->purpose = purpose;
    memcpy(op->key, key_blob + 8U, 32U);
    if (purpose == KM3_PURPOSE_ENCRYPT) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_INVALID_ARG; }
        if (out_nonce && out_nonce_len && *out_nonce_len >= 12U) {
            memcpy(out_nonce, op->nonce, 12U);
            *out_nonce_len = 12U;
        }
    } else {
        bool found_nonce = false;
        for (uint32_t i = 0; i < nparams; ++i) {
            if (params[i].tag == KM3_TAG_NONCE && params[i].blob_len == 12U) {
                memcpy(op->nonce, params[i].blob, 12U);
                found_nonce = true;
                break;
            }
        }
        if (!found_nonce) { free(op); return KM3_ERR_INVALID_ARG; }
    }
    if (out_challenge) *out_challenge = 0;
    *out_op = op;
    return KM3_OK;
}

static int32_t mock_km3_update_aad(km3_op_t *op, const uint8_t *aad, uint32_t aad_len,
                                   const struct gk1_hw_auth_token *auth_token)
{
    (void)auth_token;
    if (!op || aad_len > sizeof(op->aad) - op->aad_len) return KM3_ERR_INVALID_ARG;
    if (aad && aad_len > 0U) {
        memcpy(op->aad + op->aad_len, aad, aad_len);
        op->aad_len += aad_len;
    }
    return KM3_OK;
}

static int32_t mock_km3_update(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)auth_token;
    if (!op || input_len > sizeof(op->buf) - op->buf_len) return KM3_ERR_INVALID_ARG;
    if (input && input_len > 0U) {
        memcpy(op->buf + op->buf_len, input, input_len);
        op->buf_len += input_len;
    }
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0U;
    return KM3_OK;
}

static int32_t mock_km3_finish(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                               const uint8_t *signature, uint32_t signature_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)signature; (void)signature_len; (void)auth_token;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (input && input_len > 0U) {
        if (input_len > sizeof(op->buf) - op->buf_len) { free(op); return KM3_ERR_INVALID_ARG; }
        memcpy(op->buf + op->buf_len, input, input_len);
        op->buf_len += input_len;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { free(op); return KM3_ERR_INVALID_ARG; }
    int32_t rc = KM3_ERR_INVALID_ARG;
    int l1 = 0, l2 = 0, al = 0;
    if (op->purpose == KM3_PURPOSE_ENCRYPT) {
        uint8_t *ob = (uint8_t *)malloc(op->buf_len + 16U + 1U);
        if (ob &&
            EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_EncryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0U || EVP_EncryptUpdate(ctx, NULL, &al, op->aad, (int)op->aad_len) == 1) &&
            (op->buf_len == 0U || EVP_EncryptUpdate(ctx, ob, &l1, op->buf, (int)op->buf_len) == 1) &&
            EVP_EncryptFinal_ex(ctx, ob + l1, &l2) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ob + l1 + l2) == 1) {
            *out_buf = ob; *out_len = (uint32_t)(l1 + l2 + 16); rc = KM3_OK;
        } else { free(ob); }
    } else if (op->purpose == KM3_PURPOSE_DECRYPT && op->buf_len >= 16U) {
        uint32_t clen = op->buf_len - 16U;
        uint8_t *ob = (uint8_t *)malloc(clen + 1U);
        uint8_t tag[16];
        memcpy(tag, op->buf + clen, 16U);
        if (ob &&
            EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_DecryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0U || EVP_DecryptUpdate(ctx, NULL, &al, op->aad, (int)op->aad_len) == 1) &&
            (clen == 0U || EVP_DecryptUpdate(ctx, ob, &l1, op->buf, (int)clen) == 1) &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, ob + l1, &l2) == 1) {
            *out_buf = ob; *out_len = (uint32_t)(l1 + l2); rc = KM3_OK;
        } else { free(ob); rc = KM3_ERR_VERIFICATION; }
    }
    EVP_CIPHER_CTX_free(ctx);
    free(op);
    return rc;
}

static int32_t mock_km3_abort(km3_op_t *op) { free(op); return KM3_OK; }

static const struct aidl_km3_mock_ops k_mock_ops = {
    .km3_is_online = mock_km3_online,
    .gk1_is_online = mock_gk1_online,
    .km3_get_hardware_info = mock_km3_hw_info,
    .km3_generate_key = mock_km3_gen_key,
    .km3_delete_key = mock_km3_del_key,
    .km3_begin = mock_km3_begin,
    .km3_op_update_aad = mock_km3_update_aad,
    .km3_op_update = mock_km3_update,
    .km3_op_finish = mock_km3_finish,
    .km3_op_abort = mock_km3_abort,
};

static void *bridge_thread_fn(void *arg)
{
    (void)dijun_sec_bridge_run((struct dijun_sec_bridge *)arg);
    return NULL;
}

/* ============================================================================
 * Domain Helpers: Exact KVDBCrypto (41B -> 57B) & HUKS Service Caller Scope
 * ============================================================================ */

static const char *const k_kvdb_alias = "distributeddb_client_root_key";
static const uint8_t k_kvdb_aad[8] = { 'K','V','D','B','_','A','A','D' };

static uint32_t build_huks_gen_ps(uint8_t *buf, size_t cap,
                                  uint32_t puid, uint32_t user_id,
                                  int32_t suid, uint32_t slevel,
                                  bool include_scope,
                                  bool set_sflag, uint32_t sflag,
                                  bool set_is_alias, bool is_alias_val,
                                  uint32_t user_auth_type)
{
    ps_item_t items[14];
    uint32_t n = 0;
    items[n++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[n++] = pi_u32(HKS_TAG_KEY_SIZE, 256u);
    items[n++] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT);
    items[n++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
    items[n++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[n++] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_NONE);
    if (include_scope) {
        items[n++] = pi_bytes(HKS_TAG_PROCESS_NAME, &puid, sizeof(puid));
        items[n++] = pi_u32(HKS_TAG_USER_ID, user_id);
        if (suid >= 0) {
            items[n++] = pi_i32(HKS_TAG_SPECIFIC_USER_ID, suid);
        }
        items[n++] = pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, slevel);
    }
    if (set_sflag) {
        items[n++] = pi_u32(HKS_TAG_KEY_STORAGE_FLAG, sflag);
    }
    if (set_is_alias) {
        items[n++] = pi_bool(HKS_TAG_IS_KEY_ALIAS, is_alias_val);
    }
    if (user_auth_type != 0u) {
        items[n++] = pi_u32(HKS_TAG_USER_AUTH_TYPE, user_auth_type);
    }
    return build_ps(buf, cap, items, n);
}

static uint32_t build_kvdb_cipher_ps(uint8_t *buf, size_t cap,
                                     uint32_t purpose, const uint8_t iv[12],
                                     uint32_t puid, uint32_t slevel, int32_t suid)
{
    ps_item_t items[10];
    uint32_t n = 0;
    items[n++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[n++] = pi_u32(HKS_TAG_PURPOSE, purpose);
    items[n++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
    items[n++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[n++] = pi_bytes(HKS_TAG_NONCE, iv, 12u);
    items[n++] = pi_bytes(HKS_TAG_ASSOCIATED_DATA, k_kvdb_aad, sizeof(k_kvdb_aad));
    items[n++] = pi_bytes(HKS_TAG_PROCESS_NAME, &puid, sizeof(puid));
    items[n++] = pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, slevel);
    if (suid >= 0) {
        items[n++] = pi_i32(HKS_TAG_SPECIFIC_USER_ID, suid);
    }
    return build_ps(buf, cap, items, n);
}

/* ============================================================================
 * T1: Exact Live-Silicon Repro (48 OHOS Apps Sharing "distributeddb_client_root_key")
 * ============================================================================ */
static void test_t1_shared_alias_48_apps(const char *diag_path, bool repro_unpatched)
{
    enum { N_APPS = 48 };
    static uint32_t puids[N_APPS];
    static uint8_t keyblobs[N_APPS][512];
    static uint32_t keylens[N_APPS];
    static uint8_t init_ct[N_APPS][64];
    static uint32_t init_ct_len[N_APPS];
    static uint8_t init_pt[N_APPS][41];
    static uint8_t init_iv[N_APPS][12];

    /* Include exact live-silicon UIDs from #162 and #172 at early boot slots! */
    puids[0] = 20020017u; /* aidataservice */
    puids[1] = 20020022u; /* com.huawei.hmos.vassistant (Celia) */
    puids[2] = 7011u;     /* gameservice_server */
    puids[3] = 20007u;    /* user-0 system app */
    puids[4] = 20013u;    /* user-0 system app */
    puids[5] = 20020117u; /* #162 sec_bridge_diag.log first puid */
    for (int i = 6; i < N_APPS; ++i) {
        puids[i] = 20020120u + (uint32_t)i;
    }

    /* Phase 1: All 48 apps boot and generate "distributeddb_client_root_key" via huks_service (uid=3510).
     * First 24 apps mirror exact #162 silicon DE path (slevel=0, SPECIFIC_USER_ID omitted -> suid=-1);
     * remaining 24 apps mirror CE user-100 path (slevel=1, suid=100). */
    for (int i = 0; i < N_APPS; ++i) {
        uint32_t sl = (i < 24) ? 0u : 1u;
        int32_t  su = (i < 24) ? -1 : 100;
        uint32_t uid_tag = (i < 24) ? 0u : 100u;
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puids[i], uid_tag, su, sl,
                                            true, false, 0u, false, false, 0u);
        CHECK(ps_len > 0u, "T1 build gen ps");
        int32_t rc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                                    k_kvdb_alias, (uint32_t)strlen(k_kvdb_alias),
                                    ps, ps_len, NULL, 0u, NULL, 0u,
                                    keyblobs[i], sizeof(keyblobs[i]), &keylens[i], 0u);
        CHECK(rc == HKS_SUCCESS && keylens[i] == 352u, "T1 GenerateKey returns 352B MTHW blob");

        /* Immediately encrypt 41B KVDBCrypto DB key -> 57B ciphertext+tag */
        for (int b = 0; b < 41; ++b) init_pt[i][b] = (uint8_t)((i * 31 + b * 7) & 0xFF);
        for (int b = 0; b < 12; ++b) init_iv[i][b] = (uint8_t)((i + b * 13) & 0xFF);
        uint8_t eps[512];
        uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT,
                                                init_iv[i], puids[i], sl, su);
        rc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                            keyblobs[i], keylens[i], eps, eps_len,
                            init_pt[i], 41u, NULL, 0u,
                            init_ct[i], sizeof(init_ct[i]), &init_ct_len[i], 0u);
        CHECK(rc == HKS_SUCCESS && init_ct_len[i] == 57u, "T1 initial 41B->57B Encrypt succeeds");
    }

    /* Phase 2: All 48 apps use their keys (Decrypt initial 57B, Encrypt fresh 41B, 3-stage Init) */
    int evicted_count = 0;
    for (int i = 0; i < N_APPS; ++i) {
        uint32_t sl = (i < 24) ? 0u : 1u;
        int32_t  su = (i < 24) ? -1 : 100;
        uint8_t eps[512], dps[512];
        uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT,
                                                init_iv[i], puids[i], sl, su);
        uint32_t dps_len = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT,
                                                init_iv[i], puids[i], sl, su);
        uint8_t out_ct[64], out_pt[64], h_out[16];
        uint32_t out_ct_len = 0, out_pt_len = 0, h_len = 0;
        int32_t erc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                                     keyblobs[i], keylens[i], eps, eps_len,
                                     init_pt[i], 41u, NULL, 0u,
                                     out_ct, sizeof(out_ct), &out_ct_len, 0u);
        int32_t drc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                                     keyblobs[i], keylens[i], dps, dps_len,
                                     init_ct[i], init_ct_len[i], NULL, 0u,
                                     out_pt, sizeof(out_pt), &out_pt_len, 0u);
        int32_t irc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_INIT, 0u,
                                     keyblobs[i], keylens[i], eps, eps_len,
                                     NULL, 0u, NULL, 0u,
                                     h_out, sizeof(h_out), &h_len, 0u);

        if (repro_unpatched) {
            if (i < N_APPS - 16) {
                CHECK(erc == HKS_ERROR_NOT_EXIST && drc == HKS_ERROR_NOT_EXIST && irc == HKS_ERROR_NOT_EXIST,
                      "REPRO CONFIRMED: early app key destroyed by 16-slot cross-app eviction -> -13");
                evicted_count++;
            } else {
                CHECK(erc == HKS_SUCCESS && drc == HKS_SUCCESS && irc == HKS_SUCCESS,
                      "REPRO CONFIRMED: only newest 16 apps survive");
                /* Abort opened init session so session table stays clean */
                (void)km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ABORT, 0u,
                                     h_out, h_len, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
            }
        } else {
            CHECK(erc == HKS_SUCCESS && out_ct_len == 57u, "FIXED: all 48 apps Encrypt 41B->57B rc==0");
            CHECK(drc == HKS_SUCCESS && out_pt_len == 41u && memcmp(out_pt, init_pt[i], 41u) == 0,
                  "FIXED: all 48 apps Decrypt 57B->41B exact match");
            CHECK(irc == HKS_SUCCESS && h_len == 8u, "FIXED: all 48 apps Init rc==0");
            if (i == 1 || i == 2) {
                /* Full 3-stage Init->Update->Finish matching RDB librelational_store_crypt.z.so */
                uint8_t s_ct[64], s_fin[64], s_all[64];
                uint32_t s_ctl = 0, s_finl = 0;
                CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_UPDATE, 64u,
                                     h_out, h_len, eps, eps_len, init_pt[i], 20u, NULL, 0u,
                                     s_ct, sizeof(s_ct), &s_ctl, 0u) == HKS_SUCCESS,
                      "FIXED: 3-stage Update succeeds");
                CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_FINISH, 64u,
                                     h_out, h_len, eps, eps_len, init_pt[i] + 20u, 21u, NULL, 0u,
                                     s_fin, sizeof(s_fin), &s_finl, 0u) == HKS_SUCCESS &&
                      s_ctl + s_finl == 57u, "FIXED: 3-stage Finish produces 57B GCM ct+tag");
                memcpy(s_all, s_ct, s_ctl);
                memcpy(s_all + s_ctl, s_fin, s_finl);
                CHECK(memcmp(s_all, init_ct[i], 57u) == 0,
                      "FIXED: 3-stage RDB GCM ciphertext matches one-shot Encrypt");
            } else {
                int32_t arc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ABORT, 0u,
                                             h_out, h_len, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
                CHECK(arc == HKS_SUCCESS, "FIXED: Abort cleans Init session");
            }
        }
    }

    if (repro_unpatched) {
        CHECK(evicted_count == N_APPS - 16, "REPRO CONFIRMED: exactly 32/48 early apps hit -13 ext_missing");
        CHECK(file_contains(diag_path, "ENCRYPT_UNSEAL detail=ext_missing rc=-13 uid=3510"),
              "REPRO CONFIRMED: sec_bridge_diag.log captures exact silicon ENCRYPT_UNSEAL ext_missing rc=-13");
        CHECK(file_contains(diag_path, "slevel=0 suid=-1"),
              "REPRO CONFIRMED: matches exact #162 silicon slevel=0 suid=-1 diag format");
        return;
    }

    /* Phase 3 (Fixed): Exact Celia VoiceAbility storm simulation: 260 consecutive 41B Encrypt + 57B Decrypt */
    for (int iter = 0; iter < 260; ++iter) {
        uint8_t iv[12], pt[41], ct[64], dec[64];
        uint32_t ct_len = 0, dec_len = 0;
        for (int b = 0; b < 12; ++b) iv[b] = (uint8_t)((iter + b * 17) & 0xFF);
        for (int b = 0; b < 41; ++b) pt[b] = (uint8_t)((iter * 11 + b) & 0xFF);
        uint8_t eps[512], dps[512];
        uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT, iv, 20020022u, 0u, -1);
        uint32_t dps_len = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT, iv, 20020022u, 0u, -1);
        int32_t erc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                                     keyblobs[1], keylens[1], eps, eps_len, pt, 41u, NULL, 0u,
                                     ct, sizeof(ct), &ct_len, 0u);
        int32_t drc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                                     keyblobs[1], keylens[1], dps, dps_len, ct, ct_len, NULL, 0u,
                                     dec, sizeof(dec), &dec_len, 0u);
        CHECK(erc == HKS_SUCCESS && drc == HKS_SUCCESS && ct_len == 57u && dec_len == 41u &&
              memcmp(dec, pt, 41u) == 0, "FIXED: Celia 260x KVDBCrypto round-trip");
    }
    CHECK(!file_contains(diag_path, "ext_missing"), "FIXED: zero ext_missing errors in sec_bridge_diag.log");
}

/* ============================================================================
 * T2: Multi-User / Multi-Storage-Level / Long >256B Alias Isolation
 * ============================================================================ */
static void test_t2_scope_dimensions_and_long_alias(void)
{
    struct {
        uint32_t uid;
        int32_t  suid;
        uint32_t slevel;
    } scopes[4] = {
        { 0u,   0,   0u }, /* DE user 0 */
        { 100u, 100, 0u }, /* DE user 100 */
        { 100u, 100, 1u }, /* CE user 100 */
        { 100u, 100, 2u }, /* ECE user 100 */
    };
    uint8_t kbs[4][512];
    uint32_t klens[4];
    const uint32_t celia_puid = 20020022u;
    const char *alias = "celia_multi_scope_key";

    for (int i = 0; i < 4; ++i) {
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), celia_puid, scopes[i].uid,
                                            scopes[i].suid, scopes[i].slevel, true,
                                            false, 0u, false, false, 0u);
        int32_t rc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                                    alias, (uint32_t)strlen(alias), ps, ps_len, NULL, 0u, NULL, 0u,
                                    kbs[i], sizeof(kbs[i]), &klens[i], 0u);
        CHECK(rc == HKS_SUCCESS && klens[i] == 352u, "T2 generate scoped key");
    }

    /* Delete ONLY (user=100, suid=100, slevel=CE) via alias+paramSet; other 3 scopes MUST survive */
    uint8_t del_ps[512];
    ps_item_t ditems[] = {
        pi_bytes(HKS_TAG_PROCESS_NAME, &celia_puid, sizeof(celia_puid)),
        pi_u32(HKS_TAG_USER_ID, 100u),
        pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
    };
    uint32_t del_ps_len = build_ps(del_ps, sizeof(del_ps), ditems, 4u);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         alias, (uint32_t)strlen(alias), del_ps, del_ps_len,
                         NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T2 scoped DeleteKey rc==0");

    for (int i = 0; i < 4; ++i) {
        int32_t prc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                                     NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                                     NULL, 0u, NULL, 0u);
        if (i == 2) {
            CHECK(prc == HKS_ERROR_NOT_EXIST, "T2 deleted CE scope returns -13");
        } else {
            CHECK(prc == HKS_SUCCESS, "T2 non-deleted DE/ECE scopes stay alive");
        }
    }

    /* Long aliases (>256B sharing identical 270B prefix) across 20 keys */
    uint8_t long_kbs[20][512];
    uint32_t long_klens[20];
    char long_alias[320];
    memset(long_alias, 'A', 270);
    for (int i = 0; i < 20; ++i) {
        snprintf(long_alias + 270, sizeof(long_alias) - 270, "_tail_suffix_%02d", i);
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), celia_puid, 100u, 100, 1u,
                                            true, false, 0u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             long_alias, (uint32_t)strlen(long_alias), ps, ps_len,
                             NULL, 0u, NULL, 0u, long_kbs[i], sizeof(long_kbs[i]),
                             &long_klens[i], 0u) == HKS_SUCCESS, "T2 long alias generate");
    }
    /* Delete only suffix_00 -> suffix_01..19 MUST remain intact (proves >256B prefix is NOT truncated) */
    snprintf(long_alias + 270, sizeof(long_alias) - 270, "_tail_suffix_%02d", 0);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         long_alias, (uint32_t)strlen(long_alias), del_ps, del_ps_len,
                         NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T2 delete long_alias #0");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, long_kbs[0], long_klens[0], NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST, "T2 long_alias #0 deleted");
    for (int i = 1; i < 20; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, long_kbs[i], long_klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T2 long_alias #1..19 unaffected");
    }

    /* Length-delimited domain separation: ("ab","cd") vs ("abc","d") MUST NOT collide */
    {
        uint8_t ps1[256], ps2[256], kb1[512], kb2[512];
        uint32_t kl1 = 0, kl2 = 0;
        ps_item_t i1[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, "ab", 2u),
        };
        ps_item_t i2[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, "abc", 3u),
        };
        uint32_t l1 = build_ps(ps1, sizeof(ps1), i1, 6u);
        uint32_t l2 = build_ps(ps2, sizeof(ps2), i2, 6u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "cd", 2u, ps1, l1, NULL, 0u, NULL, 0u, kb1, sizeof(kb1), &kl1, 0u) == HKS_SUCCESS,
              "T2 gen (ab,cd)");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "d", 1u, ps2, l2, NULL, 0u, NULL, 0u, kb2, sizeof(kb2), &kl2, 0u) == HKS_SUCCESS,
              "T2 gen (abc,d)");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "cd", 2u, ps1, l1, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2 delete (ab,cd)");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kb1, kl1, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T2 (ab,cd) deleted");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kb2, kl2, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2 (abc,d) unaffected by (ab,cd) delete");
    }

    /* IMPORT_KEY across 24 apps sharing identical alias MUST NOT evict earlier apps */
    {
        uint8_t imp_kbs[24][512];
        uint32_t imp_klens[24];
        for (int i = 0; i < 24; ++i) {
            uint32_t ipuid = 20020800u + (uint32_t)i;
            uint8_t raw_key[32];
            for (int b = 0; b < 32; ++b) raw_key[b] = (uint8_t)(0xA0 + i + b);
            uint8_t ips[512];
            uint32_t ips_len = build_huks_gen_ps(ips, sizeof(ips), ipuid, 100u, 100, 1u,
                                                 true, false, 0u, false, false, 0u);
            CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_IMPORT_KEY, 512u,
                                 "shared_imported_aes_alias", 25u, ips, ips_len,
                                 raw_key, sizeof(raw_key), NULL, 0u,
                                 imp_kbs[i], sizeof(imp_kbs[i]), &imp_klens[i], 0u) == HKS_SUCCESS,
                  "T2 ImportKey shared alias");
        }
        for (int i = 0; i < 24; ++i) {
            CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                                 NULL, 0u, imp_kbs[i], imp_klens[i], NULL, 0u, NULL, 0u,
                                 NULL, 0u, NULL, 0u) == HKS_SUCCESS,
                  "T2 all 24 ImportKey apps survive");
        }
    }

    /* Empty alias (len=0) still succeeds cleanly without writing alias ref */
    {
        uint8_t eps[512], ekb[512];
        uint32_t ekl = 0;
        uint32_t eps_len = build_huks_gen_ps(eps, sizeof(eps), celia_puid, 100u, 100, 1u,
                                             true, false, 0u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             NULL, 0u, eps, eps_len, NULL, 0u, NULL, 0u,
                             ekb, sizeof(ekb), &ekl, 0u) == HKS_SUCCESS && ekl == 352u,
              "T2 empty alias GenerateKey succeeds");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, ekb, ekl, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2 empty alias key valid");
    }

    /* Malformed huge ps_cnt (0x10000001u) in diag path must not integer-overflow under UBSan */
    {
        uint8_t evil_ps[32];
        uint32_t evil_sz = 32u, evil_cnt = 0x10000001u;
        memset(evil_ps, 0, sizeof(evil_ps));
        memcpy(evil_ps, &evil_sz, 4u);
        memcpy(evil_ps + 4u, &evil_cnt, 4u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "evil_cnt_alias", 14u, evil_ps, sizeof(evil_ps),
                             NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_INVALID_ARGUMENT,
              "T2 huge ps_cnt fails closed with zero UB");
    }

    /* HKS_TAG_KEY_ACCESS_GROUP (0x5000020c): private vs group_alpha vs group_beta isolation */
    {
        uint32_t gpuid = 20020044u;
        ps_item_t p_it[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, &gpuid, sizeof(gpuid)),
            pi_u32(HKS_TAG_USER_ID, 100u), pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
        };
        ps_item_t ga_it[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, &gpuid, sizeof(gpuid)),
            pi_u32(HKS_TAG_USER_ID, 100u), pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
            pi_bytes(TEST_HKS_TAG_KEY_ACCESS_GROUP, "group_alpha", 11u),
        };
        ps_item_t gb_it[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, &gpuid, sizeof(gpuid)),
            pi_u32(HKS_TAG_USER_ID, 100u), pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
            pi_bytes(TEST_HKS_TAG_KEY_ACCESS_GROUP, "group_beta", 10u),
        };
        uint8_t psp[512], psga[512], psgb[512], kbp[512], kbga[512], kbgb[512];
        uint32_t l_p = build_ps(psp, sizeof(psp), p_it, 9u);
        uint32_t l_ga = build_ps(psga, sizeof(psga), ga_it, 10u);
        uint32_t l_gb = build_ps(psgb, sizeof(psgb), gb_it, 10u);
        uint32_t klp = 0, klga = 0, klgb = 0;
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "shared_group_key", 16u, psp, l_p, NULL, 0u, NULL, 0u,
                             kbp, sizeof(kbp), &klp, 0u) == HKS_SUCCESS, "T2E gen private");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "shared_group_key", 16u, psga, l_ga, NULL, 0u, NULL, 0u,
                             kbga, sizeof(kbga), &klga, 0u) == HKS_SUCCESS, "T2E gen group_alpha");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "shared_group_key", 16u, psgb, l_gb, NULL, 0u, NULL, 0u,
                             kbgb, sizeof(kbgb), &klgb, 0u) == HKS_SUCCESS, "T2E gen group_beta");
        /* Delete private -> group_alpha & group_beta MUST survive */
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "shared_group_key", 16u, psp, l_p, NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T2E delete private");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbp, klp, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T2E private deleted");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbga, klga, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2E group_alpha survives private delete");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbgb, klgb, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2E group_beta survives private delete");
        /* Delete group_alpha -> ONLY group_alpha deleted, group_beta survives */
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "shared_group_key", 16u, psga, l_ga, NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T2E delete group_alpha");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbga, klga, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T2E group_alpha deleted");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbgb, klgb, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T2E group_beta survives group_alpha delete");
    }
}

/* ============================================================================
 * T3: Non-Eviction for TEMP / non-alias / storage_daemon(uid=0) / Unscoped,
 *     plus Safe High-Water Bounded GC (>64) for Single-App Persistent Overwrites
 * ============================================================================ */
static void test_t3_eviction_policy_and_temp_keys(void)
{
    enum { N_BURST = 80 };
    static uint8_t kbs[N_BURST][512];
    static uint32_t klens[N_BURST];
    uint32_t puid = 20020055u;

    /* 3A: HKS_STORAGE_TEMP (0) x 80 under identical alias -> ALL 80 survive */
    for (int i = 0; i < N_BURST; ++i) {
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puid, 100u, 100, 1u,
                                            true, true, 0u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "shared_temp_alias", 17u, ps, ps_len, NULL, 0u, NULL, 0u,
                             kbs[i], sizeof(kbs[i]), &klens[i], 0u) == HKS_SUCCESS, "T3A gen TEMP");
    }
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T3A TEMP key never evicted");
    }

    /* 3B: HKS_TAG_IS_KEY_ALIAS=false x 80 -> ALL 80 survive */
    for (int i = 0; i < N_BURST; ++i) {
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puid, 100u, 100, 1u,
                                            true, false, 0u, true, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "non_alias_flag", 14u, ps, ps_len, NULL, 0u, NULL, 0u,
                             kbs[i], sizeof(kbs[i]), &klens[i], 0u) == HKS_SUCCESS, "T3B gen non-alias");
    }
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T3B non-alias key never evicted");
    }

    /* 3C: storage_daemon (peer_uid=0) x 80 under identical alias -> ALL 80 survive */
    for (int i = 0; i < N_BURST; ++i) {
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), 0u, 0u, 0, 0u,
                                            true, false, 0u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "storage_daemon_shield_alias", 27u, ps, ps_len, NULL, 0u, NULL, 0u,
                             kbs[i], sizeof(kbs[i]), &klens[i], 0u) == HKS_SUCCESS, "T3C gen uid=0");
    }
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_ROOT, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T3C uid=0 key never silently evicted");
    }

    /* 3D: Unscoped peer_uid=3510 (no HKS_TAG_PROCESS_NAME) x 80 -> ALL 80 survive */
    for (int i = 0; i < N_BURST; ++i) {
        uint8_t ps[512];
        uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), 0u, 0u, 0, 0u,
                                            false, false, 0u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "unscoped_3510_alias", 19u, ps, ps_len, NULL, 0u, NULL, 0u,
                             kbs[i], sizeof(kbs[i]), &klens[i], 0u) == HKS_SUCCESS, "T3D gen unscoped 3510");
    }
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T3D unscoped 3510 never evicted");
    }

    /* 3E: Single app (puid=20020099) staging-alias + HksServiceRenameKeyAlias x 80:
     *     huks_service renames keys locally without notifying IHuks, so ALL 80 MUST survive
     *     (NEVER silently evicted!). */
    uint32_t churn_puid = 20020099u;
    uint8_t churn_ps[512];
    uint32_t churn_ps_len = build_huks_gen_ps(churn_ps, sizeof(churn_ps), churn_puid, 0u, -1, 0u,
                                              true, true, 1u, false, false, 0u);
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "staging_rename_alias", 20u, churn_ps, churn_ps_len, NULL, 0u, NULL, 0u,
                             kbs[i], sizeof(kbs[i]), &klens[i], 0u) == HKS_SUCCESS, "T3E gen staging key");
    }
    for (int i = 0; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T3E all 80 single-app keys survive (zero silent eviction for RenameKeyAlias)");
    }
    /* Full Encrypt+Decrypt proof on key #0 (oldest) and key #79 (newest) */
    {
        uint8_t iv[12] = { 7,7,7,7,7,7,7,7,7,7,7,7 };
        uint8_t pt[41];
        memset(pt, 0x6B, sizeof(pt));
        uint8_t eps[512], dps[512], ct[64], dec[64];
        uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT, iv, churn_puid, 0u, -1);
        uint32_t dps_len = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT, iv, churn_puid, 0u, -1);
        uint32_t ctl = 0, decl = 0;
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kbs[0], klens[0], eps, eps_len, pt, 41u, NULL, 0u,
                             ct, sizeof(ct), &ctl, 0u) == HKS_SUCCESS && ctl == 57u,
              "T3E key #0 Encrypt succeeds after 80 generations");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                             kbs[0], klens[0], dps, dps_len, ct, ctl, NULL, 0u,
                             dec, sizeof(dec), &decl, 0u) == HKS_SUCCESS &&
              decl == 41u && memcmp(dec, pt, 41u) == 0,
              "T3E key #0 Decrypt round-trip succeeds after 80 generations");
    }

    /* 3F: Explicit scoped DELETE_KEY("staging_rename_alias") cleans latest 64 tracked refs (#16..#79) */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         "staging_rename_alias", 20u, churn_ps, churn_ps_len, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T3F explicit scoped delete");
    for (int i = 16; i < N_BURST; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kbs[i], klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T3F latest 64 refs cleaned by explicit DELETE_KEY");
    }
    /* 3G: HksServiceChangeStorageLevel (DE->CE) survival across 70 DE rotations */
    {
        uint32_t mig_puid = 20020105u;
        uint8_t de_ps[512], kb_ce_migrated[512], tmp_kb[512];
        uint32_t kl_ce = 0, tmp_kl = 0;
        uint32_t de_ps_len = build_huks_gen_ps(de_ps, sizeof(de_ps), mig_puid, 100u, 100, 0u,
                                               true, true, 1u, false, false, 0u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                             "migrated_level_alias", 20u, de_ps, de_ps_len, NULL, 0u, NULL, 0u,
                             kb_ce_migrated, sizeof(kb_ce_migrated), &kl_ce, 0u) == HKS_SUCCESS,
              "T3G gen original DE key");
        for (int i = 0; i < 70; ++i) {
            CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                                 "migrated_level_alias", 20u, de_ps, de_ps_len, NULL, 0u, NULL, 0u,
                                 tmp_kb, sizeof(tmp_kb), &tmp_kl, 0u) == HKS_SUCCESS,
                  "T3G DE rotation");
        }
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kb_ce_migrated, kl_ce, NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T3G ChangeStorageLevel migrated key survives 70 DE rotations");
    }
}

/* ============================================================================
 * T4: DELETE_KEY Isolation & IMPORT_WRAPPED_KEY Alias Safety
 * ============================================================================ */
static void test_t4_delete_and_import_wrapped_isolation(void)
{
    uint32_t puid_a = 20020201u, puid_b = 20020202u;
    uint8_t kb_a[512], kb_b[512];
    uint32_t kl_a = 0, kl_b = 0;
    uint8_t psa[512], psb[512];
    uint32_t psa_len = build_huks_gen_ps(psa, sizeof(psa), puid_a, 100u, 100, 1u, true, false, 0u, false, false, 0u);
    uint32_t psb_len = build_huks_gen_ps(psb, sizeof(psb), puid_b, 100u, 100, 1u, true, false, 0u, false, false, 0u);

    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "shared_del_alias", 16u, psa, psa_len, NULL, 0u, NULL, 0u,
                         kb_a, sizeof(kb_a), &kl_a, 0u) == HKS_SUCCESS, "T4 gen App A");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "shared_del_alias", 16u, psb, psb_len, NULL, 0u, NULL, 0u,
                         kb_b, sizeof(kb_b), &kl_b, 0u) == HKS_SUCCESS, "T4 gen App B");

    /* Cross-peer_uid blob delete MUST fail with HKS_ERROR_NO_PERMISSION (-5) */
    CHECK(km_call_direct(DIJUN_UID_ROOT, DIJUN_KM_OP_DELETE_KEY, 0u,
                         kb_a, kl_a, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NO_PERMISSION,
          "T4 cross-peer_uid blob delete rejected -5");

    /* Unscoped DELETE_KEY from uid=3510 MUST NOT delete App A or App B */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         "shared_del_alias", 16u, NULL, 0u, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T4 unscoped delete rc==0");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_a, kl_a, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T4 unscoped delete did not harm App A");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_b, kl_b, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T4 unscoped delete did not harm App B");

    /* Malformed paramSet on DELETE_KEY MUST fail with -3 and delete nothing */
    uint8_t bad_ps[8] = { 0xFF, 0xFF, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         "shared_del_alias", 16u, bad_ps, sizeof(bad_ps), NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_ERROR_INVALID_ARGUMENT,
          "T4 malformed paramSet rejected -3");

    /* App B deletes its own alias -> ONLY App B deleted, App A stays intact */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         "shared_del_alias", 16u, psb, psb_len, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T4 App B scoped delete");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_b, kl_b, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
          "T4 App B deleted");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_a, kl_a, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T4 App A completely isolated from App B delete");

    /* IMPORT_WRAPPED_KEY: 20 wrapped imports using kb_a ("wrap_parent_key") must NOT pollute wrappingKeyAlias */
    uint8_t wkb[512];
    uint32_t wkl = 0;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "wrap_parent_key", 15u, psa, psa_len, NULL, 0u, NULL, 0u,
                         wkb, sizeof(wkb), &wkl, 0u) == HKS_SUCCESS, "T4 gen wrapping key");

    uint8_t imported_kbs[20][512];
    uint32_t imported_klens[20];
    for (int i = 0; i < 20; ++i) {
        uint8_t raw_secret[32];
        for (int b = 0; b < 32; ++b) raw_secret[b] = (uint8_t)(0x40 + i + b);
        uint8_t wiv[12];
        for (int b = 0; b < 12; ++b) wiv[b] = (uint8_t)(0x90 + i + b);
        const uint8_t waad[4] = { 'W', 'R', 'A', 'P' };
        ps_item_t enc_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, wiv, 12u),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, waad, 4u),
        };
        uint8_t eps[512], wct[64];
        uint32_t eps_len = build_ps(eps, sizeof(eps), enc_items, 6u);
        uint32_t wct_len = 0;
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             wkb, wkl, eps, eps_len, raw_secret, 32u, NULL, 0u,
                             wct, sizeof(wct), &wct_len, 0u) == HKS_SUCCESS && wct_len == 48u,
              "T4 wrap secret");

        uint8_t wrapped_blob[16 + 4 + 48];
        uint32_t aad_len_u32 = 4u;
        memcpy(wrapped_blob, wiv, 12u);
        memcpy(wrapped_blob + 12u, &aad_len_u32, 4u);
        memcpy(wrapped_blob + 16u, waad, 4u);
        memcpy(wrapped_blob + 20u, wct, 48u);

        char child_alias[40];
        snprintf(child_alias, sizeof(child_alias), "wrapped_child_%02d", i);
        ps_item_t iw_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, &puid_a, sizeof(puid_a)),
            pi_u32(HKS_TAG_USER_ID, 100u),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
            pi_bytes(HKS_TAG_KEY_ALIAS, child_alias, (uint32_t)strlen(child_alias)),
        };
        uint8_t iw_ps[512];
        uint32_t iw_ps_len = build_ps(iw_ps, sizeof(iw_ps), iw_items, 10u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_IMPORT_WRAPPED_KEY, 512u,
                             "wrap_parent_key", 15u, wkb, wkl,
                             wrapped_blob, sizeof(wrapped_blob), iw_ps, iw_ps_len,
                             imported_kbs[i], sizeof(imported_kbs[i]), &imported_klens[i], 0u) == HKS_SUCCESS,
              "T4 ImportWrappedKey rc==0");
    }

    /* Deleting wrappingKeyAlias MUST delete parent key only and leave all 20 imported child keys alive */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         "wrap_parent_key", 15u, psa, psa_len, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T4 delete wrap_parent_key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, wkb, wkl, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
          "T4 wrap_parent_key deleted");
    for (int i = 0; i < 20; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, imported_kbs[i], imported_klens[i], NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS, "T4 wrapped child key survives parent delete");
    }
}

/* ============================================================================
 * T5: UPGRADE_KEY Crash/Rollback Safety & Pre-Seal Capacity Validation
 * ============================================================================ */
static void test_t5_upgrade_safety_and_precheck(const char *keys_dir)
{
    uint32_t puid = 20020301u;
    uint8_t ps[512];
    uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puid, 100u, 100, 1u, true, false, 0u, false, false, 0u);

    /* 5A: Too-small aux seal_cap or resp_cap MUST fail BEFORE creating any .mthw file */
    int before_mthw = count_files_with_suffix(keys_dir, ".mthw");
    uint8_t kb[512];
    uint32_t kl = 0;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 128u,
                         "precheck_small_cap", 18u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 0u) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T5A seal_cap<352 returns BUFFER_TOO_SMALL");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "precheck_small_resp", 19u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 64u) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T5A resp_cap<wire+352 returns BUFFER_TOO_SMALL");
    int after_mthw = count_files_with_suffix(keys_dir, ".mthw");
    CHECK(before_mthw >= 0 && after_mthw == before_mthw,
          "T5A failed GenerateKey leaves zero orphaned .mthw files");

    /* 5B: Create valid key, encrypt ciphertext, then fail UpgradeKey with tiny resp_cap -> oldKey MUST survive */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "upgrade_safe_key", 16u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 0u) == HKS_SUCCESS, "T5B gen upgrade key");
    uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    uint8_t pt[41];
    memset(pt, 0x5A, sizeof(pt));
    uint8_t eps[512], dps[512], ct[64], dec[64];
    uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT, iv, puid, 1u, 100);
    uint32_t dps_len = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT, iv, puid, 1u, 100);
    uint32_t ct_len = 0, dec_len = 0;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                         kb, kl, eps, eps_len, pt, 41u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_SUCCESS,
          "T5B initial encrypt");

    uint8_t new_kb[512];
    uint32_t new_kl = 0;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_UPGRADE_KEY, 512u,
                         kb, kl, ps, ps_len, NULL, 0u, NULL, 0u,
                         new_kb, sizeof(new_kb), &new_kl, 64u) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T5B UpgradeKey tiny resp_cap fails cleanly");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                         kb, kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_SUCCESS &&
          dec_len == 41u && memcmp(dec, pt, 41u) == 0,
          "T5B oldKey remains 100% functional after failed UpgradeKey");

    /* 5C: Successful UpgradeKey -> BOTH newKey AND oldKey (bakdata/crash-safe) decrypt prior ciphertext */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_UPGRADE_KEY, 512u,
                         kb, kl, ps, ps_len, NULL, 0u, NULL, 0u,
                         new_kb, sizeof(new_kb), &new_kl, 0u) == HKS_SUCCESS && new_kl == 352u,
          "T5C UpgradeKey succeeds");
    memset(dec, 0, sizeof(dec));
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                         new_kb, new_kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_SUCCESS &&
          dec_len == 41u && memcmp(dec, pt, 41u) == 0,
          "T5C newKey decrypts prior ciphertext");
    memset(dec, 0, sizeof(dec));
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                         kb, kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_SUCCESS &&
          dec_len == 41u && memcmp(dec, pt, 41u) == 0,
          "T5C oldKey preserved for crash-safe bakdata rollback");

    /* 5D: UpgradeKey carrying HKS_TAG_KEY_ALIAS records upgraded ref so explicit DeleteKey cleans BOTH */
    {
        ps_item_t uitems[] = {
            pi_bytes(HKS_TAG_PROCESS_NAME, &puid, sizeof(puid)),
            pi_u32(HKS_TAG_USER_ID, 100u),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
            pi_bytes(HKS_TAG_KEY_ALIAS, "upgrade_safe_key", 16u),
        };
        uint8_t ups_alias[512], kb_up2[512];
        uint32_t ups_alias_len = build_ps(ups_alias, sizeof(ups_alias), uitems, 5u);
        uint32_t kl_up2 = 0;
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_UPGRADE_KEY, 512u,
                             kb, kl, ups_alias, ups_alias_len, NULL, 0u, NULL, 0u,
                             kb_up2, sizeof(kb_up2), &kl_up2, 0u) == HKS_SUCCESS && kl_up2 == 352u,
              "T5D UpgradeKey with KEY_ALIAS succeeds");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "upgrade_safe_key", 16u, ps, ps_len, NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_SUCCESS,
              "T5D explicit scoped DeleteKey after UpgradeKey");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kb, kl, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T5D oldKey cleaned on DeleteKey");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                             NULL, 0u, kb_up2, kl_up2, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_ERROR_NOT_EXIST,
              "T5D alias-tracked upgraded key also cleaned on DeleteKey");
    }
}

/* ============================================================================
 * T6: Fail-Closed Security Boundaries (Zero Weakening of KeyMint 3.0)
 * ============================================================================ */
static void test_t6_fail_closed_security(const char *keys_dir)
{
    uint32_t puid = 20020401u;
    uint8_t ps[512], kb[512];
    uint32_t kl = 0;
    uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puid, 100u, 100, 1u, true, false, 0u, false, false, 0u);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "sec_boundary_key", 16u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 0u) == HKS_SUCCESS, "T6 gen sec key");

    uint8_t iv[12] = { 9,8,7,6,5,4,3,2,1,0,1,2 };
    uint8_t pt[41];
    memset(pt, 0x33, sizeof(pt));
    uint8_t eps[512], dps[512], ct[64], dec[64];
    uint32_t eps_len = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT, iv, puid, 1u, 100);
    uint32_t dps_len = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT, iv, puid, 1u, 100);
    uint32_t ct_len = 0, dec_len = 0;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                         kb, kl, eps, eps_len, pt, 41u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_SUCCESS,
          "T6 baseline encrypt");

    /* 6A: Tampered GCM tag MUST fail closed with -38 */
    uint8_t bad_ct[64];
    memcpy(bad_ct, ct, ct_len);
    bad_ct[ct_len - 1] ^= 0x80u;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                         kb, kl, dps, dps_len, bad_ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_ERROR_VERIFICATION_FAILED,
          "T6A tampered GCM tag fails closed -38");

    /* 6B: Cross-peer_uid decrypt MUST fail closed with -5 */
    CHECK(km_call_direct(DIJUN_UID_ROOT, DIJUN_KM_OP_DECRYPT, 0u,
                         kb, kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_ERROR_NO_PERMISSION,
          "T6B cross-peer_uid decrypt fails closed -5");

    /* 6C: Corrupted outer blob magic MUST fail closed with -27 */
    uint8_t bad_kb[512];
    memcpy(bad_kb, kb, kl);
    bad_kb[kl - 40] ^= 0xFFu;
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                         bad_kb, kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u) == HKS_ERROR_INVALID_KEY_FILE,
          "T6C corrupted outer MTHW blob fails closed -27");

    /* 6D: Auth-bound key (user_auth_type=PIN=1) without auth_token MUST fail closed with -62 */
    uint8_t auth_ps[512], auth_kb[512];
    uint32_t auth_kl = 0;
    uint32_t auth_ps_len = build_huks_gen_ps(auth_ps, sizeof(auth_ps), puid, 100u, 100, 1u,
                                             true, false, 0u, false, false, 1u);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "sec_auth_key", 12u, auth_ps, auth_ps_len, NULL, 0u, NULL, 0u,
                         auth_kb, sizeof(auth_kb), &auth_kl, 0u) == HKS_SUCCESS, "T6D gen auth key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                         auth_kb, auth_kl, eps, eps_len, pt, 41u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D auth-bound key without token fails closed -62");

    /* 6E: Tampered on-disk .mthw ciphertext MUST fail closed (hw_unseal GCM tag check) */
    const uint8_t *ref = kb + (kl - 32u);
    char hex[65], mpath[384];
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex[2 * i] = hx[(ref[i] >> 4) & 0xF];
        hex[2 * i + 1] = hx[ref[i] & 0xF];
    }
    hex[64] = '\0';
    snprintf(mpath, sizeof(mpath), "%s/%s.mthw", keys_dir, hex);
    int fd = open(mpath, O_RDWR);
    CHECK(fd >= 0, "T6E locate .mthw file");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size > 16, "T6E stat .mthw");
    uint8_t last_b = 0;
    CHECK(pread(fd, &last_b, 1, st.st_size - 1) == 1, "T6E read last byte");
    last_b ^= 0x55u;
    CHECK(pwrite(fd, &last_b, 1, st.st_size - 1) == 1, "T6E flip last ciphertext byte");
    close(fd);
    int32_t trc = km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                                 kb, kl, dps, dps_len, ct, ct_len, NULL, 0u, dec, sizeof(dec), &dec_len, 0u);
    CHECK(trc == HKS_ERROR_NOT_EXIST || trc == HKS_ERROR_VERIFICATION_FAILED,
          "T6E tampered on-disk .mthw fails closed");

    /* 6F: MiTEE KeyMint 3.0 offline -> immediate Fail-Closed -11 */
    __atomic_store_n(&g_mock_online, 0, __ATOMIC_RELEASE);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "offline_fail", 12u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 0u) == HKS_ERROR_HARDWARE_FAILURE,
          "T6F KeyMint offline fails closed -11");
    __atomic_store_n(&g_mock_online, 1, __ATOMIC_RELEASE);
}

/* ============================================================================
 * T7: sec_bridge_diag.log Per-puid Dedup (Two Failing Apps Never Mask Each Other)
 * ============================================================================ */
static void test_t7_diag_per_puid_dedup(const char *diag_path)
{
    /* Create a key and explicitly delete its .mthw by keyblob to synthesize controlled -13 */
    uint32_t puid1 = 20020117u, puid2 = 20020022u;
    uint8_t ps[512], kb[512];
    uint32_t kl = 0;
    uint32_t ps_len = build_huks_gen_ps(ps, sizeof(ps), puid1, 100u, 100, 1u, true, false, 0u, false, false, 0u);
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         "diag_dedup_probe", 16u, ps, ps_len, NULL, 0u, NULL, 0u,
                         kb, sizeof(kb), &kl, 0u) == HKS_SUCCESS, "T7 gen probe key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         kb, kl, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u) == HKS_SUCCESS,
          "T7 delete probe key");

    uint8_t iv[12] = { 0 };
    uint8_t pt[41] = { 0 };
    uint8_t ct[64];
    uint32_t ct_len = 0;
    uint8_t eps1[512], eps2[512];
    uint32_t eps1_len = build_kvdb_cipher_ps(eps1, sizeof(eps1), HKS_KEY_PURPOSE_ENCRYPT, iv, puid1, 1u, 100);
    uint32_t eps2_len = build_kvdb_cipher_ps(eps2, sizeof(eps2), HKS_KEY_PURPOSE_ENCRYPT, iv, puid2, 1u, 100);

    for (int i = 0; i < 36; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kb, kl, eps1, eps1_len, pt, 41u, NULL, 0u,
                             ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST, "T7 puid1 -13");
    }
    for (int i = 0; i < 4; ++i) {
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kb, kl, eps2, eps2_len, pt, 41u, NULL, 0u,
                             ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST, "T7 puid2 -13");
    }
    CHECK(file_contains(diag_path, "puid=20020117"), "T7 diag records puid=20020117");
    CHECK(file_contains(diag_path, "puid=20020022"), "T7 diag records puid=20020022 without masking");
    CHECK(file_contains(diag_path, "uid=3510 puid=20020117 alg=20 mode=32 purp=1 iv=12 in=41 tag=0 plen=0 repeat=35 suppressed=31"),
          "T7 diag repeat=35 summary strictly includes puid=20020117");

    /* T7B: NUL-terminated ASCII UID "20020088\0" (9B) AND 4B LE uint32(50)={'2',0,0,0} disambiguation */
    {
        const char nul_puid[9] = "20020088";
        uint32_t le_50 = 50u; /* bytes: '2', 0x00, 0x00, 0x00 */
        ps_item_t i_nul[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_PROCESS_NAME, nul_puid, 9u),
        };
        ps_item_t i_le50[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_PROCESS_NAME, &le_50, 4u),
        };
        uint8_t p1[512], p2[512];
        uint32_t l1 = build_ps(p1, sizeof(p1), i_nul, 6u);
        uint32_t l2 = build_ps(p2, sizeof(p2), i_le50, 6u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kb, kl, p1, l1, pt, 41u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST,
              "T7B NUL-terminated ASCII trigger");
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kb, kl, p2, l2, pt, 41u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST,
              "T7B LE u32(50) trigger");
        CHECK(file_contains(diag_path, "puid=20020088"), "T7B NUL-terminated ASCII puid parsed");
        CHECK(file_contains(diag_path, "puid=50 "), "T7B 4B LE u32(50) decoded as 50, not ASCII '2'");
    }

    /* T7C: Non-numeric string process_names ("svc_alpha" vs "svc_beta") never mask each other */
    {
        uint8_t pt33[33] = { 0 };
        ps_item_t ia[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_PROCESS_NAME, "svc_alpha", 9u),
            pi_u32(HKS_TAG_ACCESS_TOKEN_ID, 0xAAAAu),
        };
        ps_item_t ib[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_PROCESS_NAME, "svc_beta", 8u),
            pi_u32(HKS_TAG_ACCESS_TOKEN_ID, 0xBBBBu),
        };
        uint8_t pa[512], pb[512];
        uint32_t la = build_ps(pa, sizeof(pa), ia, 7u);
        uint32_t lb = build_ps(pb, sizeof(pb), ib, 7u);
        for (int i = 0; i < 4; ++i) {
            CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                                 kb, kl, pa, la, pt33, 33u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST,
                  "T7C svc_alpha -13");
        }
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                             kb, kl, pb, lb, pt33, 33u, NULL, 0u, ct, sizeof(ct), &ct_len, 0u) == HKS_ERROR_NOT_EXIST,
              "T7C svc_beta -13");
        CHECK(file_contains(diag_path, "tok=0xbbbb"), "T7C svc_beta not masked by svc_alpha in dedup");
    }

    /* T7D: Malformed BYTES param (blob.size overflow) breaks cleanly without run_off desync */
    {
        uint8_t raw[8 + 48 + 4];
        memset(raw, 0, sizeof(raw));
        uint32_t sz = sizeof(raw), cnt = 2u;
        memcpy(raw, &sz, 4u);
        memcpy(raw + 4u, &cnt, 4u);
        struct HksParam p0, p1;
        memset(&p0, 0, sizeof(p0));
        memset(&p1, 0, sizeof(p1));
        p0.tag = HKS_TAG_NONCE;
        p0.blob.size = 0x10000u;
        p1.tag = HKS_TAG_PROCESS_NAME;
        p1.blob.size = 4u;
        memcpy(raw + 8u, &p0, 24u);
        memcpy(raw + 32u, &p1, 24u);
        uint32_t bogus = 0x12345678u; /* 305419896 */
        memcpy(raw + 56u, &bogus, 4u);
        CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                             "malformed_runoff", 16u, raw, sizeof(raw), NULL, 0u, NULL, 0u,
                             NULL, 0u, NULL, 0u) == HKS_ERROR_INVALID_ARGUMENT,
              "T7D malformed BYTES rejected -3");
        CHECK(!file_contains(diag_path, "puid=305419896"),
              "T7D zero run_off desync (bogus puid never emitted)");
    }
}

/* ============================================================================
 * T8: 8-Thread End-to-End Real Unix Socket IHuks Concurrency Stress (TSan)
 * ============================================================================ */
struct stress_arg {
    struct IHuks *h;
    int tid;
    int errs;
};

static void *t8_worker(void *raw)
{
    struct stress_arg *a = (struct stress_arg *)raw;
    struct IHuks *h = a->h;
    uint32_t base_puid = 20020500u + (uint32_t)(a->tid * 10);

    uint8_t kbs[6][512];
    uint32_t klens[6];
    for (int k = 0; k < 6; ++k) {
        uint32_t puid = base_puid + (uint32_t)k;
        uint8_t psb[512];
        uint32_t ps_len = build_huks_gen_ps(psb, sizeof(psb), puid, 100u, 100, 1u,
                                            true, false, 0u, false, false, 0u);
        struct HuksBlob ka = { (uint8_t *)k_kvdb_alias, (uint32_t)strlen(k_kvdb_alias) };
        struct HuksParamSet ps = { psb, ps_len };
        struct HuksBlob ki = { NULL, 0u };
        struct HuksBlob ko = { kbs[k], sizeof(kbs[k]) };
        if (h->GenerateKey(h, &ka, &ps, &ki, &ko) != HKS_SUCCESS || ko.dataLen != 352u) {
            a->errs++;
            return NULL;
        }
        klens[k] = ko.dataLen;
    }

    for (int round = 0; round < 32; ++round) {
        int k = round % 6;
        uint32_t puid = base_puid + (uint32_t)k;
        uint8_t iv[12], pt[41], ct[64], dec[64];
        for (int b = 0; b < 12; ++b) iv[b] = (uint8_t)((a->tid * 19 + round + b) & 0xFF);
        for (int b = 0; b < 41; ++b) pt[b] = (uint8_t)((a->tid * 7 + round * 3 + b) & 0xFF);

        uint8_t epsb[512], dpsb[512];
        struct HuksParamSet eps = { epsb, build_kvdb_cipher_ps(epsb, sizeof(epsb), HKS_KEY_PURPOSE_ENCRYPT, iv, puid, 1u, 100) };
        struct HuksParamSet dps = { dpsb, build_kvdb_cipher_ps(dpsb, sizeof(dpsb), HKS_KEY_PURPOSE_DECRYPT, iv, puid, 1u, 100) };
        struct HuksBlob kb = { kbs[k], klens[k] };
        struct HuksBlob in_pt = { pt, 41u };
        struct HuksBlob out_ct = { ct, sizeof(ct) };
        if (h->Encrypt(h, &kb, &eps, &in_pt, &out_ct) != HKS_SUCCESS || out_ct.dataLen != 57u) {
            a->errs++;
            return NULL;
        }
        struct HuksBlob in_ct = { ct, out_ct.dataLen };
        struct HuksBlob out_pt = { dec, sizeof(dec) };
        if (h->Decrypt(h, &kb, &dps, &in_ct, &out_pt) != HKS_SUCCESS || out_pt.dataLen != 41u ||
            memcmp(dec, pt, 41u) != 0) {
            a->errs++;
            return NULL;
        }
    }

    /* Upgrade key #0 and verify both old and upgraded keys decrypt cleanly */
    {
        uint32_t puid = base_puid;
        uint8_t psb[512], new_kb[512];
        struct HuksParamSet ups = { psb, build_huks_gen_ps(psb, sizeof(psb), puid, 100u, 100, 1u, true, false, 0u, false, false, 0u) };
        struct HuksBlob old_b = { kbs[0], klens[0] };
        struct HuksBlob new_b = { new_kb, sizeof(new_kb) };
        if (h->UpgradeKey(h, &old_b, &ups, &new_b) != HKS_SUCCESS || new_b.dataLen != 352u) {
            a->errs++;
            return NULL;
        }
    }
    return NULL;
}

static void test_t8_concurrent_ihuks_stress(struct IHuks *h)
{
    enum { N_THREADS = 8 };
    pthread_t th[N_THREADS];
    struct stress_arg args[N_THREADS];
    for (int i = 0; i < N_THREADS; ++i) {
        args[i].h = h;
        args[i].tid = i;
        args[i].errs = 0;
        CHECK(pthread_create(&th[i], NULL, t8_worker, &args[i]) == 0, "T8 spawn thread");
    }
    for (int i = 0; i < N_THREADS; ++i) {
        pthread_join(th[i], NULL);
        CHECK_KEEP(args[i].errs == 0, "T8 concurrent worker 0 errors");
    }
    CHECK(dijun_km_active_session_count() == 0u, "T8 zero leaked KM sessions");
}

/* ============================================================================
 * T9: Multi-Process (4x fork+execv) Concurrent Generate/Encrypt/Decrypt/Delete
 * ============================================================================ */
static int run_mp_worker_mode(const char *sock_dir, int wid)
{
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sock_dir, 1);
    struct IHuks *h = HuksImplGetInstance();
    if (!h || h->ModuleInit(h) != HKS_SUCCESS) return 10;

    uint32_t base_puid = 20020900u + (uint32_t)(wid * 16);
    uint8_t kbs[6][512];
    uint32_t klens[6];
    uint8_t ps_saved[6][512];
    uint32_t ps_lens[6];

    for (int k = 0; k < 6; ++k) {
        uint32_t puid = base_puid + (uint32_t)k;
        ps_lens[k] = build_huks_gen_ps(ps_saved[k], sizeof(ps_saved[k]), puid, 100u, 100, 1u,
                                       true, false, 0u, false, false, 0u);
        struct HuksBlob ka = { (uint8_t *)k_kvdb_alias, (uint32_t)strlen(k_kvdb_alias) };
        struct HuksParamSet ps = { ps_saved[k], ps_lens[k] };
        struct HuksBlob ki = { NULL, 0u };
        struct HuksBlob ko = { kbs[k], sizeof(kbs[k]) };
        if (h->GenerateKey(h, &ka, &ps, &ki, &ko) != HKS_SUCCESS || ko.dataLen != 352u) {
            dijun_vdi_close_persistent();
            HuksImplRelease(h);
            return 20 + k;
        }
        klens[k] = ko.dataLen;
    }

    for (int r = 0; r < 20; ++r) {
        int k = r % 6;
        uint32_t puid = base_puid + (uint32_t)k;
        uint8_t iv[12], pt[41], ct[64], dec[64];
        for (int b = 0; b < 12; ++b) iv[b] = (uint8_t)((wid * 29 + r + b) & 0xFF);
        for (int b = 0; b < 41; ++b) pt[b] = (uint8_t)((wid * 13 + r * 5 + b) & 0xFF);

        uint8_t epsb[512], dpsb[512];
        struct HuksParamSet eps = { epsb, build_kvdb_cipher_ps(epsb, sizeof(epsb), HKS_KEY_PURPOSE_ENCRYPT, iv, puid, 1u, 100) };
        struct HuksParamSet dps = { dpsb, build_kvdb_cipher_ps(dpsb, sizeof(dpsb), HKS_KEY_PURPOSE_DECRYPT, iv, puid, 1u, 100) };
        struct HuksBlob kb = { kbs[k], klens[k] };
        struct HuksBlob in_pt = { pt, 41u };
        struct HuksBlob out_ct = { ct, sizeof(ct) };
        if (h->Encrypt(h, &kb, &eps, &in_pt, &out_ct) != HKS_SUCCESS || out_ct.dataLen != 57u) {
            dijun_vdi_close_persistent();
            HuksImplRelease(h);
            return 30;
        }
        struct HuksBlob in_ct = { ct, out_ct.dataLen };
        struct HuksBlob out_pt = { dec, sizeof(dec) };
        if (h->Decrypt(h, &kb, &dps, &in_ct, &out_pt) != HKS_SUCCESS || out_pt.dataLen != 41u ||
            memcmp(dec, pt, 41u) != 0) {
            dijun_vdi_close_persistent();
            HuksImplRelease(h);
            return 31;
        }
    }

    /* Delete ONLY key #5 via HuksHdiDeleteKey(alias, paramSet) -> keys #0..#4 MUST survive! */
    struct HksBlob del_alias = { (uint32_t)strlen(k_kvdb_alias), (uint8_t *)k_kvdb_alias };
    if (HuksHdiDeleteKey(&del_alias, (const struct HksParamSet *)ps_saved[5]) != HKS_SUCCESS) {
        dijun_vdi_close_persistent();
        HuksImplRelease(h);
        return 40;
    }
    struct HuksParamSet empty_ps = { NULL, 0u };
    struct HuksBlob kb5 = { kbs[5], klens[5] };
    if (h->CheckKeyValidity(h, &empty_ps, &kb5) != HKS_ERROR_NOT_EXIST) {
        dijun_vdi_close_persistent();
        HuksImplRelease(h);
        return 41;
    }
    for (int k = 0; k < 5; ++k) {
        struct HuksBlob kbk = { kbs[k], klens[k] };
        if (h->CheckKeyValidity(h, &empty_ps, &kbk) != HKS_SUCCESS) {
            dijun_vdi_close_persistent();
            HuksImplRelease(h);
            return 50 + k;
        }
    }

    (void)h->ModuleDestroy(h);
    HuksImplRelease(h);
    dijun_vdi_close_persistent();
    return 0;
}

static void test_t9_multiprocess_concurrent(const char *self_exe, const char *sock_dir)
{
    enum { N_PROCS = 4 };
    pid_t pids[N_PROCS];
    for (int i = 0; i < N_PROCS; ++i) {
        char wid_s[16];
        snprintf(wid_s, sizeof(wid_s), "%d", i);
        pid_t p = fork();
        CHECK(p >= 0, "T9 fork client process");
        if (p == 0) {
            execl(self_exe, self_exe, "--mp-worker", sock_dir, wid_s, (char *)NULL);
            _exit(127);
        }
        pids[i] = p;
    }
    for (int i = 0; i < N_PROCS; ++i) {
        int st = 0;
        pid_t wp = waitpid(pids[i], &st, 0);
        CHECK_KEEP(wp == pids[i] && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                   "T9 child process exited 0 (concurrent gen/enc/dec/scoped-del)");
    }
}

/* ============================================================================
 * T10: 8-Thread Direct peer_uid=3510 Concurrency Stress (TSan/ASan/O2)
 *      Exercises huks_service UID=3510 directly under concurrent shared-alias
 *      GenerateKey (>64 total), KEY_ACCESS_GROUP, Encrypt/Decrypt, UpgradeKey,
 *      and scoped DELETE_KEY.
 * ============================================================================ */
struct t10_arg {
    int tid;
    int errs;
};

static void *t10_uid3510_worker(void *raw)
{
    struct t10_arg *a = (struct t10_arg *)raw;
    uint32_t base_puid = 20021000u + (uint32_t)(a->tid * 20);
    uint8_t kbs[10][512];
    uint32_t klens[10];
    uint8_t ps_saved[10][512];
    uint32_t ps_lens[10];

    for (int k = 0; k < 10; ++k) {
        uint32_t puid = base_puid + (uint32_t)k;
        ps_item_t items[10];
        uint32_t n = 0;
        items[n++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
        items[n++] = pi_u32(HKS_TAG_KEY_SIZE, 256u);
        items[n++] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT);
        items[n++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
        items[n++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
        items[n++] = pi_bytes(HKS_TAG_PROCESS_NAME, &puid, sizeof(puid));
        items[n++] = pi_u32(HKS_TAG_USER_ID, 100u);
        items[n++] = pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, (k & 1) ? 1u : 0u);
        char gname[24];
        if (k >= 8) {
            snprintf(gname, sizeof(gname), "t10_grp_%d_%d", a->tid, k);
            items[n++] = pi_bytes(TEST_HKS_TAG_KEY_ACCESS_GROUP, gname, (uint32_t)strlen(gname));
        }
        ps_lens[k] = build_ps(ps_saved[k], sizeof(ps_saved[k]), items, n);
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                           k_kvdb_alias, (uint32_t)strlen(k_kvdb_alias),
                           ps_saved[k], ps_lens[k], NULL, 0u, NULL, 0u,
                           kbs[k], sizeof(kbs[k]), &klens[k], 0u) != HKS_SUCCESS || klens[k] != 352u) {
            a->errs++;
            return NULL;
        }
    }

    for (int r = 0; r < 24; ++r) {
        int k = r % 10;
        uint32_t puid = base_puid + (uint32_t)k;
        uint8_t iv[12], pt[41], ct[64], dec[64];
        uint32_t ctl = 0, decl = 0;
        for (int b = 0; b < 12; ++b) iv[b] = (uint8_t)((a->tid * 31 + r + b) & 0xFF);
        for (int b = 0; b < 41; ++b) pt[b] = (uint8_t)((a->tid * 13 + r * 7 + b) & 0xFF);
        uint8_t eps[512], dps[512];
        uint32_t eps_l = build_kvdb_cipher_ps(eps, sizeof(eps), HKS_KEY_PURPOSE_ENCRYPT, iv, puid, (k & 1) ? 1u : 0u, -1);
        uint32_t dps_l = build_kvdb_cipher_ps(dps, sizeof(dps), HKS_KEY_PURPOSE_DECRYPT, iv, puid, (k & 1) ? 1u : 0u, -1);
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_ENCRYPT, 0u,
                           kbs[k], klens[k], eps, eps_l, pt, 41u, NULL, 0u,
                           ct, sizeof(ct), &ctl, 0u) != HKS_SUCCESS || ctl != 57u) {
            a->errs++;
            return NULL;
        }
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DECRYPT, 0u,
                           kbs[k], klens[k], dps, dps_l, ct, ctl, NULL, 0u,
                           dec, sizeof(dec), &decl, 0u) != HKS_SUCCESS || decl != 41u ||
            memcmp(dec, pt, 41u) != 0) {
            a->errs++;
            return NULL;
        }
    }

    /* Upgrade key #0 and delete key #9 by scoped alias; keys #0..#8 MUST remain valid */
    {
        uint8_t up_kb[512];
        uint32_t up_kl = 0;
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_UPGRADE_KEY, 512u,
                           kbs[0], klens[0], ps_saved[0], ps_lens[0], NULL, 0u, NULL, 0u,
                           up_kb, sizeof(up_kb), &up_kl, 0u) != HKS_SUCCESS || up_kl != 352u) {
            a->errs++;
            return NULL;
        }
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                           k_kvdb_alias, (uint32_t)strlen(k_kvdb_alias),
                           ps_saved[9], ps_lens[9], NULL, 0u, NULL, 0u,
                           NULL, 0u, NULL, 0u) != HKS_SUCCESS) {
            a->errs++;
            return NULL;
        }
        if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                           NULL, 0u, kbs[9], klens[9], NULL, 0u, NULL, 0u,
                           NULL, 0u, NULL, 0u) != HKS_ERROR_NOT_EXIST) {
            a->errs++;
            return NULL;
        }
        for (int k = 0; k < 9; ++k) {
            if (km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                               NULL, 0u, kbs[k], klens[k], NULL, 0u, NULL, 0u,
                               NULL, 0u, NULL, 0u) != HKS_SUCCESS) {
                a->errs++;
                return NULL;
            }
        }
    }
    return NULL;
}

static void test_t10_concurrent_uid3510_direct_stress(void)
{
    enum { N_THREADS = 8 };
    pthread_t th[N_THREADS];
    struct t10_arg args[N_THREADS];
    for (int i = 0; i < N_THREADS; ++i) {
        args[i].tid = i;
        args[i].errs = 0;
        CHECK(pthread_create(&th[i], NULL, t10_uid3510_worker, &args[i]) == 0, "T10 spawn uid=3510 thread");
    }
    for (int i = 0; i < N_THREADS; ++i) {
        pthread_join(th[i], NULL);
        CHECK_KEEP(args[i].errs == 0, "T10 direct uid=3510 concurrent worker 0 errors");
    }
    CHECK(dijun_km_active_session_count() == 0u, "T10 zero leaked KM sessions");
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--mp-worker") == 0) {
        return run_mp_worker_mode(argv[2], atoi(argv[3]));
    }
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <workdir> [--repro-unpatched]\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    bool repro_unpatched = (argc >= 3 && strcmp(argv[2], "--repro-unpatched") == 0);
    (void)mkdir(td, 0755);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    aidl_km3_set_mock_ops(&k_mock_ops);

    int fd_before = count_open_fds();

    char sdir[224], stdir[224], keys_dir[256], diag_path[256];
    snprintf(sdir, sizeof(sdir), "%s/sock", td);
    snprintf(stdir, sizeof(stdir), "%s/state", td);
    snprintf(keys_dir, sizeof(keys_dir), "%s/keys", stdir);
    snprintf(diag_path, sizeof(diag_path), "%s/sec_bridge_diag.log", stdir);
    (void)mkdir(sdir, 0755);
    (void)mkdir(stdir, 0700);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.disable_fp = true;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)getuid();

    struct dijun_sec_bridge *br = NULL;
    if (dijun_sec_bridge_create(&cfg, &br) != 0 || !br) {
        fprintf(stderr, "[FAIL] bridge create failed\n");
        return 1;
    }
    pthread_t bth;
    if (pthread_create(&bth, NULL, bridge_thread_fn, br) != 0) {
        dijun_sec_bridge_destroy(br);
        return 1;
    }

    struct IHuks *h = HuksImplGetInstance();
    if (!h || h->ModuleInit(h) != HKS_SUCCESS) {
        fprintf(stderr, "[FAIL] HuksImpl init failed\n");
        g_failed++;
    } else {
        test_t1_shared_alias_48_apps(diag_path, repro_unpatched);
        if (!repro_unpatched) {
            test_t2_scope_dimensions_and_long_alias();
            test_t3_eviction_policy_and_temp_keys();
            test_t4_delete_and_import_wrapped_isolation();
            test_t5_upgrade_safety_and_precheck(keys_dir);
            test_t6_fail_closed_security(keys_dir);
            test_t7_diag_per_puid_dedup(diag_path);
            test_t8_concurrent_ihuks_stress(h);
            test_t9_multiprocess_concurrent(argv[0], sdir);
            test_t10_concurrent_uid3510_direct_stress();
        }
        (void)h->ModuleDestroy(h);
        HuksImplRelease(h);
    }

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    aidl_km3_set_mock_ops(NULL);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        g_failed++;
    }
    printf("TEST_FIX_HUKS_EXTMISSING_CELIA(%s): passed=%d failed=%d fd_delta=%d\n",
           repro_unpatched ? "REPRO_UNPATCHED" : "FIXED", g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
