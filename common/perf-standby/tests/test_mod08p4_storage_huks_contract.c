/* SPDX-License-Identifier: Apache-2.0
 * test_mod08p4_storage_huks_contract.c - 3-mode (O2 / ASan+UBSan+LSan / TSan)
 * offline contract verification of R2 system_b:/system/bin/storage_daemon exact
 * HksParamSet wire flows against crypto_dyn.c + huks_hdi_service_1_2.c + dijun_sec_fp_bridge:
 *   T1: GetVersionV1_1 & GetVersionV1_2 both return (1, 2) -> storage_daemon 0x1d921c v1.2 path.
 *   T2: Exact EL1 GenerateKey (8 static params @ 0x213818) + EncryptKeyEx (64B SHA512 NONCE,
 *       64B AAD, IS_KEY_ALIAS=false, KEY_AUTH_PURPOSE=2) + DecryptKeyEx (detached 16B AE_TAG
 *       0x50002719) round-trip recovery.
 *   T3: Tampered 16B AE_TAG / wrong 64B AAD / wrong 64B NONCE -> Fail-Closed VERIFICATION_FAILED.
 *   T4: Exact EL2/EL3/EL4 v1.2 Branch-1 auth-tagged GenerateKey (0x2000272f=3, 0x20000133=4,
 *       0x20000135=2, 0x1000013d=100, 0x20000131=30) + EncryptKeyEx/DecryptKeyEx with AUTH_TOKEN.
 *   T5: HuksHdiUpgradeKey re-seal preserves decryption of existing EL1 key ciphertext.
 *   T6: Multi-threaded concurrent EncryptKeyEx/DecryptKeyEx TSan stress + fd_delta == 0.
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
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Exact storage_daemon disassembled HKS tags not yet aliased in proto header */
#define SD_TAG_KEY_AUTH_ACCESS_TYPE  ((2u << 28) | 305u)   /* 0x20000131 */
#define SD_TAG_CHALLENGE_TYPE        ((2u << 28) | 307u)   /* 0x20000133 */
#define SD_TAG_KEY_AUTH_PURPOSE      ((2u << 28) | 309u)   /* 0x20000135 */
#define SD_TAG_USER_AUTH_MODE        ((2u << 28) | 10031u) /* 0x2000272f */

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

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failed++; \
        return; \
    } \
    g_passed++; \
} while (0)

typedef struct {
    uint32_t tag;
    uint32_t u32;
    int32_t  i32;
    bool     bval;
    const uint8_t *bytes;
    uint32_t blen;
} sd_ps_item_t;

static sd_ps_item_t mk_u32(uint32_t tag, uint32_t v)
{
    sd_ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.u32 = v;
    return x;
}

static sd_ps_item_t mk_i32(uint32_t tag, int32_t v)
{
    sd_ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.i32 = v;
    return x;
}

static sd_ps_item_t mk_bool(uint32_t tag, bool v)
{
    sd_ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.bval = v;
    return x;
}

static sd_ps_item_t mk_bytes(uint32_t tag, const uint8_t *p, uint32_t len)
{
    sd_ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.bytes = p;
    x.blen = len;
    return x;
}

static uint32_t serialize_ps(uint8_t *buf, uint32_t cap, const sd_ps_item_t *items, uint32_t cnt)
{
    uint32_t hdr = 8u + cnt * (uint32_t)sizeof(struct HksParam);
    uint32_t off = hdr;
    for (uint32_t i = 0; i < cnt; ++i) {
        if ((items[i].tag & (0xFu << 28)) == HKS_TAG_TYPE_BYTES) {
            off += items[i].blen;
        }
    }
    if (off > cap) return 0u;
    memset(buf, 0, off);
    memcpy(buf, &off, 4u);
    memcpy(buf + 4u, &cnt, 4u);
    uint32_t boff = hdr;
    for (uint32_t i = 0; i < cnt; ++i) {
        struct HksParam hp;
        memset(&hp, 0, sizeof(hp));
        hp.tag = items[i].tag;
        uint32_t tt = hp.tag & (0xFu << 28);
        if (tt == HKS_TAG_TYPE_UINT) hp.uint32Param = items[i].u32;
        else if (tt == HKS_TAG_TYPE_INT) hp.int32Param = items[i].i32;
        else if (tt == HKS_TAG_TYPE_BOOL) hp.boolParam = items[i].bval;
        else if (tt == HKS_TAG_TYPE_BYTES) {
            hp.blob.size = items[i].blen;
            if (items[i].blen > 0u && items[i].bytes) {
                memcpy(buf + boff, items[i].bytes, items[i].blen);
                boff += items[i].blen;
            }
        }
        memcpy(buf + 8u + i * sizeof(hp), &hp, sizeof(hp));
    }
    return off;
}

/* Minimal mock KeyMint V3 HW backend (mirrors test_mod08_huks_mitee_and_stage1.c) */
struct km3_op_handle {
    int32_t  purpose;
    uint8_t  key[32];
    uint8_t  nonce[12];
    uint8_t  aad[512];
    uint32_t aad_len;
    uint8_t  buf[65536];
    uint32_t buf_len;
};

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return true; }
static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEE-KM3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "XRING-O1");
    return KM3_OK;
}
static int32_t mock_km3_gen_key(const struct km3_key_param *params, uint32_t param_count,
                                const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                                const struct km3_key_param *attest_params, uint32_t attest_param_count,
                                const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                                struct km3_key_result *out)
{
    (void)params; (void)param_count; (void)attest_key_blob; (void)attest_key_blob_len;
    (void)attest_params; (void)attest_param_count; (void)issuer_subject; (void)issuer_subject_len;
    memset(out, 0, sizeof(*out));
    uint8_t *kb = (uint8_t *)malloc(32u);
    if (!kb || RAND_bytes(kb, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}
static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t kblen) { (void)kb; (void)kblen; return KM3_OK; }
static int32_t mock_km3_begin(int32_t purpose, const uint8_t *kb, uint32_t kblen,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *auth_token,
                              km3_op_t **out_op, int64_t *out_challenge,
                              uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!kb || kblen != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    memcpy(op->key, kb, 32u);
    op->purpose = purpose;
    bool have_nonce = false;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12u) {
            memcpy(op->nonce, params[i].blob, 12u);
            have_nonce = true;
        }
    }
    if (!have_nonce) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_INVALID_ARG; }
        if (out_nonce && out_nonce_len && *out_nonce_len >= 12u) {
            memcpy(out_nonce, op->nonce, 12u);
            *out_nonce_len = 12u;
        }
    } else if (out_nonce_len) {
        *out_nonce_len = 0u;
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
    if (aad && aad_len) { memcpy(op->aad + op->aad_len, aad, aad_len); op->aad_len += aad_len; }
    return KM3_OK;
}
static int32_t mock_km3_update(km3_op_t *op, const uint8_t *in, uint32_t in_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)auth_token;
    if (!op || in_len > sizeof(op->buf) - op->buf_len) return KM3_ERR_INVALID_ARG;
    if (in && in_len) { memcpy(op->buf + op->buf_len, in, in_len); op->buf_len += in_len; }
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0u;
    return KM3_OK;
}
static int32_t mock_km3_finish(km3_op_t *op, const uint8_t *in, uint32_t in_len,
                               const uint8_t *sig, uint32_t sig_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)sig; (void)sig_len; (void)auth_token;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (in && in_len) {
        if (in_len > sizeof(op->buf) - op->buf_len) { free(op); return KM3_ERR_INVALID_ARG; }
        memcpy(op->buf + op->buf_len, in, in_len);
        op->buf_len += in_len;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { free(op); return KM3_ERR_INVALID_ARG; }
    int32_t rc = KM3_ERR_INVALID_ARG;
    int l1 = 0, l2 = 0, al = 0;
    if (op->purpose == KM3_PURPOSE_ENCRYPT) {
        uint8_t *ob = (uint8_t *)malloc(op->buf_len + 16u + 1u);
        if (ob &&
            EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_EncryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0u || EVP_EncryptUpdate(ctx, NULL, &al, op->aad, (int)op->aad_len) == 1) &&
            (op->buf_len == 0u || EVP_EncryptUpdate(ctx, ob, &l1, op->buf, (int)op->buf_len) == 1) &&
            EVP_EncryptFinal_ex(ctx, ob + l1, &l2) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ob + l1 + l2) == 1) {
            *out_buf = ob;
            *out_len = (uint32_t)(l1 + l2 + 16);
            rc = KM3_OK;
        } else {
            free(ob);
        }
    } else if (op->purpose == KM3_PURPOSE_DECRYPT && op->buf_len >= 16u) {
        uint32_t clen = op->buf_len - 16u;
        uint8_t *ob = (uint8_t *)malloc(clen + 1u);
        uint8_t tag[16];
        memcpy(tag, op->buf + clen, 16u);
        if (ob &&
            EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_DecryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0u || EVP_DecryptUpdate(ctx, NULL, &al, op->aad, (int)op->aad_len) == 1) &&
            (clen == 0u || EVP_DecryptUpdate(ctx, ob, &l1, op->buf, (int)clen) == 1) &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, ob + l1, &l2) == 1) {
            *out_buf = ob;
            *out_len = (uint32_t)(l1 + l2);
            rc = KM3_OK;
        } else {
            free(ob);
            rc = KM3_ERR_VERIFICATION;
        }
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

static void *bridge_thread_fn(void *vp)
{
    dijun_sec_bridge_run((struct dijun_sec_bridge *)vp);
    return NULL;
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

static int32_t sd_generate_key(struct IHuks *h, const char *alias_str, bool with_v12_auth,
                               int32_t user_id, uint32_t user_auth_type,
                               uint8_t *key_out, uint32_t key_cap, uint32_t *out_len)
{
    static const uint8_t k_proc_root[4] = { 0, 0, 0, 0 };
    sd_ps_item_t items[16];
    uint32_t cnt = 0;
    /* Exact 8 static params @ storage_daemon 0x213818 */
    items[cnt++] = mk_u32(HKS_TAG_KEY_GENERATE_TYPE, 0u);
    items[cnt++] = mk_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT);
    items[cnt++] = mk_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[cnt++] = mk_u32(HKS_TAG_KEY_SIZE, 256u);
    items[cnt++] = mk_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256);
    items[cnt++] = mk_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
    items[cnt++] = mk_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[cnt++] = mk_bytes(HKS_TAG_PROCESS_NAME, k_proc_root, 4u);
    if (with_v12_auth) {
        /* Exact v1.2 Branch 1 params @ storage_daemon 0x1d9dfc..0x1d9e54 */
        items[cnt++] = mk_u32(SD_TAG_USER_AUTH_MODE, 3u);
        items[cnt++] = mk_u32(SD_TAG_CHALLENGE_TYPE, 4u);
        items[cnt++] = mk_u32(SD_TAG_KEY_AUTH_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        items[cnt++] = mk_i32(HKS_TAG_SPECIFIC_USER_ID, user_id);
        items[cnt++] = mk_u32(SD_TAG_KEY_AUTH_ACCESS_TYPE, 30u);
    }
    if (user_auth_type != 0u) {
        items[cnt++] = mk_u32(HKS_TAG_USER_AUTH_TYPE, user_auth_type);
    }
    uint8_t psbuf[1024];
    struct HuksParamSet ps = { psbuf, serialize_ps(psbuf, sizeof(psbuf), items, cnt) };
    struct HuksBlob alias = { (uint8_t *)alias_str, (uint32_t)strlen(alias_str) };
    struct HuksBlob kin = { NULL, 0u };
    struct HuksBlob kout = { key_out, key_cap };
    int32_t rc = h->GenerateKey(h, &alias, &ps, &kin, &kout);
    if (rc == HKS_SUCCESS) *out_len = kout.dataLen;
    return rc;
}

static int32_t sd_encrypt_or_decrypt_3stage(struct IHuks *h, bool is_encrypt, bool use_update,
                                            const uint8_t *key_blob, uint32_t key_len,
                                            const uint8_t *nonce, uint32_t nonce_len,
                                            const uint8_t *aad, uint32_t aad_len,
                                            const uint8_t *ae_tag16,
                                            const uint8_t *auth_token, uint32_t auth_token_len,
                                            bool v12_auth_tags, int32_t user_id,
                                            const uint8_t *in, uint32_t in_len,
                                            uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    static const uint8_t k_proc_root[4] = { 0, 0, 0, 0 };
    sd_ps_item_t items[16];
    uint32_t cnt = 0;
    /* Exact 7 base params @ storage_daemon 0x1da618 / 0x1db1a0 */
    items[cnt++] = mk_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[cnt++] = mk_u32(HKS_TAG_PURPOSE, is_encrypt ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT);
    items[cnt++] = mk_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[cnt++] = mk_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
    items[cnt++] = mk_bool(HKS_TAG_IS_KEY_ALIAS, false);
    items[cnt++] = mk_u32(SD_TAG_KEY_AUTH_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    items[cnt++] = mk_bytes(HKS_TAG_PROCESS_NAME, k_proc_root, 4u);
    if (!is_encrypt && ae_tag16) {
        items[cnt++] = mk_bytes(HKS_TAG_AE_TAG, ae_tag16, 16u);
    }
    if (v12_auth_tags) {
        items[cnt++] = mk_u32(SD_TAG_USER_AUTH_MODE, 3u);
        items[cnt++] = mk_u32(SD_TAG_CHALLENGE_TYPE, 4u);
        items[cnt++] = mk_i32(HKS_TAG_SPECIFIC_USER_ID, user_id);
    }
    items[cnt++] = mk_bytes(HKS_TAG_NONCE, nonce, nonce_len);
    items[cnt++] = mk_bytes(HKS_TAG_ASSOCIATED_DATA, aad, aad_len);
    if (auth_token && auth_token_len > 0u) {
        items[cnt++] = mk_bytes(HKS_TAG_AUTH_TOKEN, auth_token, auth_token_len);
    }

    uint8_t psbuf[2048];
    struct HuksParamSet ps = { psbuf, serialize_ps(psbuf, sizeof(psbuf), items, cnt) };
    struct HuksBlob kb = { (uint8_t *)key_blob, key_len };
    uint8_t hbuf[8] = {0}, tbuf[16] = {0};
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
    int32_t rc = h->Init(h, &kb, &ps, &hb, &tb);
    if (rc != HKS_SUCCESS) return rc;

    uint32_t written = 0u;
    const uint8_t *rem_in = in;
    uint32_t rem_len = in_len;
    if (use_update && in_len > 16u) {
        uint32_t split = in_len / 2u;
        struct HuksBlob uin = { (uint8_t *)in, split };
        struct HuksBlob uout = { out, out_cap };
        rc = h->Update(h, &hb, &ps, &uin, &uout);
        if (rc != HKS_SUCCESS) {
            (void)h->Abort(h, &hb, &ps);
            return rc;
        }
        written += uout.dataLen;
        rem_in = in + split;
        rem_len = in_len - split;
    }

    struct HuksBlob ib = { (uint8_t *)rem_in, rem_len };
    struct HuksBlob ob = { out + written, (out_cap >= written) ? (out_cap - written) : 0u };
    rc = h->Finish(h, &hb, &ps, &ib, &ob);
    if (rc == HKS_SUCCESS) *out_len = written + ob.dataLen;
    return rc;
}

static int32_t sd_encrypt_or_decrypt(struct IHuks *h, bool is_encrypt,
                                     const uint8_t *key_blob, uint32_t key_len,
                                     const uint8_t *nonce, uint32_t nonce_len,
                                     const uint8_t *aad, uint32_t aad_len,
                                     const uint8_t *ae_tag16,
                                     const uint8_t *auth_token, uint32_t auth_token_len,
                                     bool v12_auth_tags, int32_t user_id,
                                     const uint8_t *in, uint32_t in_len,
                                     uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    return sd_encrypt_or_decrypt_3stage(h, is_encrypt, false, key_blob, key_len,
                                        nonce, nonce_len, aad, aad_len, ae_tag16,
                                        auth_token, auth_token_len, v12_auth_tags, user_id,
                                        in, in_len, out, out_cap, out_len);
}

static void test_storage_daemon_contracts(struct IHuks *h)
{
    /* T1: Version 1.2 contract */
    uint32_t maj1 = 0, min1 = 0, maj2 = 0, min2 = 0;
    CHECK(h->GetVersionV1_1(h, &maj1, &min1) == 0 && maj1 == 1u && min1 == 2u, "T1 GetVersionV1_1 == 1.2");
    CHECK(h->GetVersionV1_2(h, &maj2, &min2) == 0 && maj2 == 1u && min2 == 2u, "T1 GetVersionV1_2 == 1.2");

    /* T2: Exact EL1 64-byte SHA512 nonce + 64-byte AAD + detached 16B AE_TAG round-trip */
    uint8_t el1_key[2048];
    uint32_t el1_klen = 0;
    CHECK(sd_generate_key(h, "storage_daemon_el1_global", false, 0, 0u, el1_key, sizeof(el1_key), &el1_klen) == HKS_SUCCESS,
          "T2 EL1 GenerateKey");

    uint8_t nonce64[64], aad64[64], raw_fscrypt_key[64];
    SHA512((const uint8_t *)"dijun-el1-nonce-seed", 20, nonce64);
    SHA512((const uint8_t *)"dijun-el1-aad-seed", 18, aad64);
    for (uint32_t i = 0; i < sizeof(raw_fscrypt_key); ++i) raw_fscrypt_key[i] = (uint8_t)(0xA0u ^ i);

    uint8_t ct[256];
    uint32_t ct_len = 0;
    CHECK(sd_encrypt_or_decrypt(h, true, el1_key, el1_klen, nonce64, 64u, aad64, 64u,
                                NULL, NULL, 0u, false, 0,
                                raw_fscrypt_key, 64u, ct, sizeof(ct), &ct_len) == HKS_SUCCESS,
          "T2 EL1 EncryptKeyEx (64B nonce + 64B AAD)");
    CHECK(ct_len == 64u + 16u, "T2 EL1 ciphertext == 64B + 16B GCM tag");

    /* storage_daemon AppendAeTag strips trailing 16B into HKS_TAG_AE_TAG (0x50002719) */
    uint8_t pt[256];
    uint32_t pt_len = 0;
    CHECK(sd_encrypt_or_decrypt(h, false, el1_key, el1_klen, nonce64, 64u, aad64, 64u,
                                ct + 64u, NULL, 0u, false, 0,
                                ct, 64u, pt, sizeof(pt), &pt_len) == HKS_SUCCESS,
          "T2 EL1 DecryptKeyEx (detached 16B AE_TAG)");
    CHECK(pt_len == 64u && memcmp(pt, raw_fscrypt_key, 64u) == 0,
          "T2 EL1 decrypted fscrypt key matches 100%");

    /* T3: Tampered AE_TAG, AAD, and NONCE must all fail closed */
    uint8_t bad_tag[16];
    memcpy(bad_tag, ct + 64u, 16u);
    bad_tag[7] ^= 0x01u;
    CHECK(sd_encrypt_or_decrypt(h, false, el1_key, el1_klen, nonce64, 64u, aad64, 64u,
                                bad_tag, NULL, 0u, false, 0,
                                ct, 64u, pt, sizeof(pt), &pt_len) == HKS_ERROR_VERIFICATION_FAILED,
          "T3 tampered AE_TAG rejected");
    uint8_t bad_aad[64];
    memcpy(bad_aad, aad64, 64u);
    bad_aad[0] ^= 0x80u;
    CHECK(sd_encrypt_or_decrypt(h, false, el1_key, el1_klen, nonce64, 64u, bad_aad, 64u,
                                ct + 64u, NULL, 0u, false, 0,
                                ct, 64u, pt, sizeof(pt), &pt_len) == HKS_ERROR_VERIFICATION_FAILED,
          "T3 tampered 64B AAD rejected");
    uint8_t bad_nonce[64];
    memcpy(bad_nonce, nonce64, 64u);
    bad_nonce[63] ^= 0x04u;
    CHECK(sd_encrypt_or_decrypt(h, false, el1_key, el1_klen, bad_nonce, 64u, aad64, 64u,
                                ct + 64u, NULL, 0u, false, 0,
                                ct, 64u, pt, sizeof(pt), &pt_len) == HKS_ERROR_VERIFICATION_FAILED,
          "T3 tampered 64B NONCE rejected");

    /* T4: EL2 v1.2 Branch 1 auth-tagged GenerateKey + EncryptKeyEx/DecryptKeyEx with AUTH_TOKEN */
    uint8_t el2_key[2048];
    uint32_t el2_klen = 0;
    CHECK(sd_generate_key(h, "storage_daemon_el2_u100", true, 100, 0u, el2_key, sizeof(el2_key), &el2_klen) == HKS_SUCCESS,
          "T4 EL2 v1.2 GenerateKey");
    struct dijun_hw_auth_token tok;
    memset(&tok, 0, sizeof(tok));
    tok.version = 0u;
    tok.authenticator_type = 1u; /* PIN */
    memset(tok.hmac, 0x5Au, sizeof(tok.hmac));

    uint8_t ct2[256], pt2[256];
    uint32_t ct2_len = 0, pt2_len = 0;
    CHECK(sd_encrypt_or_decrypt(h, true, el2_key, el2_klen, nonce64, 64u, aad64, 64u,
                                NULL, (const uint8_t *)&tok, sizeof(tok), true, 100,
                                raw_fscrypt_key, 64u, ct2, sizeof(ct2), &ct2_len) == HKS_SUCCESS && ct2_len == 80u,
          "T4 EL2 v1.2 EncryptKeyEx with AUTH_TOKEN");
    CHECK(sd_encrypt_or_decrypt(h, false, el2_key, el2_klen, nonce64, 64u, aad64, 64u,
                                ct2 + 64u, (const uint8_t *)&tok, sizeof(tok), true, 100,
                                ct2, 64u, pt2, sizeof(pt2), &pt2_len) == HKS_SUCCESS &&
          pt2_len == 64u && memcmp(pt2, raw_fscrypt_key, 64u) == 0,
          "T4 EL2 v1.2 DecryptKeyEx round-trip");

    /* T5: UpgradeKey preserves decryption of existing EL1 ciphertext */
    uint8_t upg_key[2048];
    struct HuksBlob old_kb = { el1_key, el1_klen };
    struct HuksBlob new_kb = { upg_key, sizeof(upg_key) };
    sd_ps_item_t uitems[2] = {
        mk_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        mk_u32(HKS_TAG_KEY_SIZE, 256u),
    };
    uint8_t upsbuf[256];
    struct HuksParamSet ups = { upsbuf, serialize_ps(upsbuf, sizeof(upsbuf), uitems, 2u) };
    CHECK(h->UpgradeKey(h, &old_kb, &ups, &new_kb) == HKS_SUCCESS && new_kb.dataLen > 0u,
          "T5 UpgradeKey succeeded");
    pt_len = 0;
    CHECK(sd_encrypt_or_decrypt(h, false, upg_key, new_kb.dataLen, nonce64, 64u, aad64, 64u,
                                ct + 64u, NULL, 0u, false, 0,
                                ct, 64u, pt, sizeof(pt), &pt_len) == HKS_SUCCESS &&
          pt_len == 64u && memcmp(pt, raw_fscrypt_key, 64u) == 0,
          "T5 UpgradeKey still decrypts prior EL1 ciphertext");

    /* T7: Full 3-stage (Init -> Update -> Finish) with HKS_TAG_USER_AUTH_TYPE=4 (PIN) + AUTH_TOKEN
     *     enforcement (Errata R2 §1.6: Fail-Closed without token, PASS with valid token). */
    uint8_t pin_key[2048];
    uint32_t pin_klen = 0;
    CHECK(sd_generate_key(h, "storage_daemon_el2_pin_auth", true, 100, 4u /* OHOS PIN */,
                          pin_key, sizeof(pin_key), &pin_klen) == HKS_SUCCESS,
          "T7 GenerateKey with HKS_TAG_USER_AUTH_TYPE=4 (PIN)");
    uint8_t ct3[256], pt3[256];
    uint32_t ct3_len = 0, pt3_len = 0;
    CHECK(sd_encrypt_or_decrypt_3stage(h, true, true, pin_key, pin_klen, nonce64, 64u, aad64, 64u,
                                       NULL, (const uint8_t *)&tok, sizeof(tok), true, 100,
                                       raw_fscrypt_key, 64u, ct3, sizeof(ct3), &ct3_len) == HKS_SUCCESS &&
          ct3_len == 80u,
          "T7 3-stage Init->Update->Finish EncryptKeyEx with USER_AUTH_TYPE+AUTH_TOKEN");
    /* Fail-Closed: missing AUTH_TOKEN MUST return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED */
    CHECK(sd_encrypt_or_decrypt_3stage(h, false, true, pin_key, pin_klen, nonce64, 64u, aad64, 64u,
                                       ct3 + 64u, NULL, 0u, true, 100,
                                       ct3, 64u, pt3, sizeof(pt3), &pt3_len) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T7 3-stage DecryptKeyEx WITHOUT AUTH_TOKEN rejected Fail-Closed");
    /* Valid PIN AUTH_TOKEN recovers exact 64B fscrypt key across Update + Finish */
    CHECK(sd_encrypt_or_decrypt_3stage(h, false, true, pin_key, pin_klen, nonce64, 64u, aad64, 64u,
                                       ct3 + 64u, (const uint8_t *)&tok, sizeof(tok), true, 100,
                                       ct3, 64u, pt3, sizeof(pt3), &pt3_len) == HKS_SUCCESS &&
          pt3_len == 64u && memcmp(pt3, raw_fscrypt_key, 64u) == 0,
          "T7 3-stage Init->Update->Finish DecryptKeyEx recovers exact 64B key");

    /* T8: UpdateUserAuth re-seal flow (old PIN secret -> new PIN secret/nonce/AAD re-encryption) */
    uint8_t nonce64_new[64], aad64_new[64], ct_reseal[256], pt_reseal[256];
    uint32_t ct_reseal_len = 0, pt_reseal_len = 0;
    SHA512((const uint8_t *)"dijun-el2-new-pin-nonce", 23, nonce64_new);
    SHA512((const uint8_t *)"dijun-el2-new-pin-aad", 21, aad64_new);
    struct dijun_hw_auth_token new_tok = tok;
    memset(new_tok.hmac, 0xA5u, sizeof(new_tok.hmac));
    CHECK(sd_encrypt_or_decrypt_3stage(h, true, true, pin_key, pin_klen, nonce64_new, 64u, aad64_new, 64u,
                                       NULL, (const uint8_t *)&new_tok, sizeof(new_tok), true, 100,
                                       pt3, 64u, ct_reseal, sizeof(ct_reseal), &ct_reseal_len) == HKS_SUCCESS &&
          ct_reseal_len == 80u,
          "T8 UpdateUserAuth 3-stage re-seal with new PIN nonce/AAD");
    CHECK(sd_encrypt_or_decrypt_3stage(h, false, true, pin_key, pin_klen, nonce64_new, 64u, aad64_new, 64u,
                                       ct_reseal + 64u, (const uint8_t *)&new_tok, sizeof(new_tok), true, 100,
                                       ct_reseal, 64u, pt_reseal, sizeof(pt_reseal), &pt_reseal_len) == HKS_SUCCESS &&
          pt_reseal_len == 64u && memcmp(pt_reseal, raw_fscrypt_key, 64u) == 0,
          "T8 UpdateUserAuth re-sealed ciphertext decrypts to original fscrypt key");
    CHECK(sd_encrypt_or_decrypt_3stage(h, false, true, pin_key, pin_klen, nonce64_new, 64u, aad64, 64u,
                                       ct_reseal + 64u, (const uint8_t *)&new_tok, sizeof(new_tok), true, 100,
                                       ct_reseal, 64u, pt_reseal, sizeof(pt_reseal), &pt_reseal_len) == HKS_ERROR_VERIFICATION_FAILED,
          "T8 UpdateUserAuth old AAD rejected Fail-Closed on re-sealed key");
}

struct stress_arg {
    struct IHuks *h;
    const uint8_t *key;
    uint32_t klen;
    int tid;
    int fails;
};

static void *stress_worker(void *vp)
{
    struct stress_arg *a = (struct stress_arg *)vp;
    for (int iter = 0; iter < 12; ++iter) {
        uint8_t nonce64[64], aad64[64], plain[64], ct[128], pt[128];
        memset(nonce64, (int)(0x10 + a->tid * 16 + iter), sizeof(nonce64));
        memset(aad64, (int)(0x70 + iter), sizeof(aad64));
        memset(plain, (int)(0x33 + a->tid + iter), sizeof(plain));
        uint32_t clen = 0, plen = 0;
        if (sd_encrypt_or_decrypt(a->h, true, a->key, a->klen, nonce64, 64u, aad64, 64u,
                                  NULL, NULL, 0u, false, 0, plain, 64u, ct, sizeof(ct), &clen) != HKS_SUCCESS ||
            clen != 80u) {
            a->fails++;
            break;
        }
        if (sd_encrypt_or_decrypt(a->h, false, a->key, a->klen, nonce64, 64u, aad64, 64u,
                                  ct + 64u, NULL, 0u, false, 0, ct, 64u, pt, sizeof(pt), &plen) != HKS_SUCCESS ||
            plen != 64u || memcmp(pt, plain, 64u) != 0) {
            a->fails++;
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    (void)mkdir(td, 0755);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    aidl_km3_set_mock_ops(&k_mock_ops);

    int fd_before = count_open_fds();
    char sdir[256], stdir[256];
    snprintf(sdir, sizeof(sdir), "%s/sock", td);
    snprintf(stdir, sizeof(stdir), "%s/state", td);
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
    if (dijun_sec_bridge_create(&cfg, &br) != 0 || !br) return 1;
    pthread_t bth;
    if (pthread_create(&bth, NULL, bridge_thread_fn, br) != 0) {
        dijun_sec_bridge_destroy(br);
        return 1;
    }

    struct IHuks *h = HuksImplGetInstance();
    if (!h || h->ModuleInit(h) != HKS_SUCCESS) {
        g_failed++;
    } else {
        test_storage_daemon_contracts(h);

        /* T6: 4-thread concurrent storage_daemon EncryptKeyEx/DecryptKeyEx TSan stress */
        uint8_t skey[2048];
        uint32_t sklen = 0;
        if (sd_generate_key(h, "storage_daemon_tsan", false, 0, 0u, skey, sizeof(skey), &sklen) == HKS_SUCCESS) {
            pthread_t ths[4];
            struct stress_arg args[4];
            for (int i = 0; i < 4; ++i) {
                args[i].h = h; args[i].key = skey; args[i].klen = sklen; args[i].tid = i; args[i].fails = 0;
                pthread_create(&ths[i], NULL, stress_worker, &args[i]);
            }
            for (int i = 0; i < 4; ++i) {
                pthread_join(ths[i], NULL);
                if (args[i].fails != 0) g_failed++;
                else g_passed++;
            }
        } else {
            g_failed++;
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
    if (fd_delta != 0) g_failed++;

    printf("TEST_MOD08P4_STORAGE_HUKS_CONTRACT: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return (g_failed == 0) ? 0 : 1;
}
