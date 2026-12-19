/* SPDX-License-Identifier: Apache-2.0
 * test_mod08_huks_djtk_hmac.c - Host 3-mode (Normal / ASan+UBSan+LSan / Release + TSan)
 * adversarial security & functional test suite for #08 HUKS 140B "DJTK" AuthToken
 * true HMAC-SHA256 verification, bounded monotonic TTL, strict authType separation,
 * challenge/secureUid/enrolledId binding, replay protection, and hmac.key lifecycle.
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
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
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

static atomic_int g_passed = 0;
static atomic_int g_failed = 0;
static atomic_ullong g_mock_now_ms = 1000000ULL;

static uint64_t test_clock_ms(void)
{
    return (uint64_t)atomic_load(&g_mock_now_ms);
}

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        atomic_fetch_add(&g_failed, 1); \
        return; \
    } \
    atomic_fetch_add(&g_passed, 1); \
} while (0)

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

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0u; i < 8u; ++i) {
        p[i] = (uint8_t)((v >> (8u * i)) & 0xFFu);
    }
}

/* Mints a 140-byte "DJTK" token byte-for-byte identical to user_auth_interface_service_4_1.cpp */
static void mint_djtk_token(uint8_t out_tok[140],
                            const uint8_t hmac_key[32],
                            uint32_t magic,
                            uint32_t version,
                            int32_t user_id,
                            uint32_t atl,
                            int32_t ua_auth_type,
                            uint64_t issued_ms,
                            uint64_t secure_uid,
                            uint64_t enrolled_id,
                            const uint8_t *challenge,
                            uint32_t ch_len)
{
    memset(out_tok, 0, 140u);
    wr_le32(out_tok + 0u, magic);
    wr_le32(out_tok + 4u, version);
    wr_le32(out_tok + 8u, (uint32_t)user_id);
    wr_le32(out_tok + 12u, atl);
    wr_le32(out_tok + 16u, (uint32_t)ua_auth_type);
    wr_le32(out_tok + 20u, 1u);   /* authMode */
    wr_le32(out_tok + 24u, 3u);   /* ESL3 */
    wr_le32(out_tok + 28u, 0u);   /* tokenType */
    wr_le64(out_tok + 32u, issued_ms);
    wr_le64(out_tok + 40u, secure_uid);
    wr_le64(out_tok + 48u, enrolled_id);
    wr_le64(out_tok + 56u, 0xCAFE0001ULL);
    wr_le32(out_tok + 64u, ch_len);
    wr_le32(out_tok + 68u, 0u);
    if (challenge && ch_len > 0u) {
        uint32_t cp = ch_len > 32u ? 32u : ch_len;
        memcpy(out_tok + 72u, challenge, cp);
    }
    uint8_t msg[DIJUN_DJTK_DOMAIN_LEN + 108u];
    memcpy(msg, DIJUN_DJTK_DOMAIN_STR, DIJUN_DJTK_DOMAIN_LEN);
    memcpy(msg + DIJUN_DJTK_DOMAIN_LEN, out_tok, 108u);
    unsigned int mlen = 0u;
    HMAC(EVP_sha256(), hmac_key, 32, msg, sizeof(msg), out_tok + 108u, &mlen);
}

static void resign_djtk_token(uint8_t tok[140], const uint8_t hmac_key[32])
{
    uint8_t msg[DIJUN_DJTK_DOMAIN_LEN + 108u];
    memcpy(msg, DIJUN_DJTK_DOMAIN_STR, DIJUN_DJTK_DOMAIN_LEN);
    memcpy(msg + DIJUN_DJTK_DOMAIN_LEN, tok, 108u);
    unsigned int mlen = 0u;
    HMAC(EVP_sha256(), hmac_key, 32, msg, sizeof(msg), tok + 108u, &mlen);
}

static int write_raw_file(const char *path, const uint8_t *buf, size_t len, mode_t mode)
{
    char tmp[420];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) { close(fd); unlink(tmp); return -1; }
        off += (size_t)w;
    }
    close(fd);
    if (chmod(tmp, mode) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void *bridge_thread_fn(void *arg)
{
    struct dijun_sec_bridge *br = (struct dijun_sec_bridge *)arg;
    (void)dijun_sec_bridge_run(br);
    return NULL;
}

/* Mock MiTEE KeyMint V3 host implementation (exact aidl_km3_mock_ops signatures) */
struct km3_op_handle {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
    uint8_t buf[65536];
    uint32_t buf_len;
};

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return true; }
static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "dijun-test");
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
    uint8_t *kb = (uint8_t *)malloc(32U);
    if (!kb) return KM3_ERR_INVALID_ARG;
    if (RAND_bytes(kb, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 32U;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}
static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t klen) { (void)kb; (void)klen; return KM3_OK; }
static int32_t mock_km3_begin(int32_t purpose, const uint8_t *kb, uint32_t klen,
                              const struct km3_key_param *params, uint32_t nparams,
                              const struct gk1_hw_auth_token *auth_token,
                              km3_op_t **out_op, int64_t *out_chal,
                              uint8_t *out_nonce, uint32_t *io_nonce_len)
{
    (void)auth_token;
    if (!kb || klen != 32U || !out_op) return KM3_ERR_INVALID_ARG;
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    op->purpose = purpose;
    memcpy(op->key, kb, 32U);
    bool has_nonce = false;
    for (uint32_t i = 0; i < nparams; ++i) {
        if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12U) {
            memcpy(op->nonce, params[i].blob, 12U);
            has_nonce = true;
        }
    }
    if (!has_nonce) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_INVALID_ARG; }
        if (out_nonce && io_nonce_len && *io_nonce_len >= 12U) {
            memcpy(out_nonce, op->nonce, 12U);
            *io_nonce_len = 12U;
        }
    } else if (io_nonce_len) {
        *io_nonce_len = 0U;
    }
    if (out_chal) *out_chal = 0;
    *out_op = op;
    return KM3_OK;
}
static int32_t mock_km3_update_aad(km3_op_t *op, const uint8_t *aad, uint32_t aad_len,
                                   const struct gk1_hw_auth_token *auth_token)
{
    (void)auth_token;
    if (!op || aad_len > sizeof(op->aad) - op->aad_len) return KM3_ERR_INVALID_ARG;
    if (aad && aad_len > 0U) { memcpy(op->aad + op->aad_len, aad, aad_len); op->aad_len += aad_len; }
    return KM3_OK;
}
static int32_t mock_km3_update(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)auth_token;
    if (!op || input_len > sizeof(op->buf) - op->buf_len) return KM3_ERR_INVALID_ARG;
    if (input && input_len > 0U) { memcpy(op->buf + op->buf_len, input, input_len); op->buf_len += input_len; }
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

static int gen_auth_key_full(struct IHuks *h, const char *alias, uint32_t alg, uint32_t bits,
                             uint32_t purpose, uint32_t mode, uint32_t digest,
                             uint32_t hks_auth_type,
                             bool set_chal_type, uint32_t chal_type,
                             bool set_timeout, uint32_t timeout_s,
                             bool set_access, uint32_t access_type,
                             uint64_t secure_uid,
                             const uint32_t *enr_types, const uint64_t *enr_ids, uint32_t enr_cnt,
                             uint8_t *key_out, uint32_t key_cap, uint32_t *out_len)
{
    ps_item_t items[16];
    uint32_t cnt = 0;
    uint8_t suid_le[8];
    uint8_t enr_blob[4 + 8 * 12];
    items[cnt++] = pi_u32(HKS_TAG_ALGORITHM, alg);
    items[cnt++] = pi_u32(HKS_TAG_KEY_SIZE, bits);
    items[cnt++] = pi_u32(HKS_TAG_PURPOSE, purpose);
    if (mode) items[cnt++] = pi_u32(HKS_TAG_BLOCK_MODE, mode);
    items[cnt++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[cnt++] = pi_u32(HKS_TAG_DIGEST, digest);
    if (hks_auth_type != 0u) items[cnt++] = pi_u32(HKS_TAG_USER_AUTH_TYPE, hks_auth_type);
    if (set_chal_type) items[cnt++] = pi_u32(HKS_TAG_CHALLENGE_TYPE, chal_type);
    if (set_timeout) items[cnt++] = pi_u32(HKS_TAG_AUTH_TIMEOUT, timeout_s);
    if (set_access) items[cnt++] = pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, access_type);
    if (secure_uid != 0ULL) {
        wr_le64(suid_le, secure_uid);
        items[cnt++] = pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, suid_le, 8u);
    }
    if (enr_cnt > 0u) {
        wr_le32(enr_blob, enr_cnt);
        for (uint32_t i = 0u; i < enr_cnt; ++i) {
            wr_le32(enr_blob + 4u + i * 12u, enr_types[i]);
            wr_le64(enr_blob + 8u + i * 12u, enr_ids[i]);
        }
        items[cnt++] = pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, enr_blob, 4u + enr_cnt * 12u);
    }
    uint8_t psbuf[1024];
    uint32_t pslen = build_ps(psbuf, sizeof(psbuf), items, cnt);
    struct HuksParamSet ps = { psbuf, pslen };
    struct HuksBlob ka = { (uint8_t *)alias, (uint32_t)strlen(alias) };
    struct HuksBlob ki = { NULL, 0 };
    struct HuksBlob ko = { key_out, key_cap };
    int32_t rc = h->GenerateKey(h, &ka, &ps, &ki, &ko);
    if (rc == HKS_SUCCESS && out_len) *out_len = ko.dataLen;
    return rc;
}

static void extract_ext_ref_from_outer(const uint8_t *key_blob, uint8_t out_ref[32])
{
    memcpy(out_ref, key_blob + 352u - 32u, 32u);
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i]     = hx[(in[i] >> 4) & 0xF];
        out[2 * i + 1] = hx[in[i] & 0xF];
    }
    out[2 * n] = '\0';
}

/* T1: Valid 140B DJTK round-trip across 3-stage NORMAL / CUSTOM(pos 0..3) / NONE and all 1-stage ops */
static void test_t1_djtk_full_flows(struct IHuks *h, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 500000ULL);
    const uint64_t suid = 0x1122334455667788ULL;
    const uint64_t eid_pin = 0xAA00000000000001ULL;
    const uint64_t eid_fp  = 0xBB00000000000004ULL;
    /* Match real API 26 libhuks_service.z.so OnSecUserInfo (0x81e2c..0x81e90): HksUserAuthType (PIN=4, FP=1) */
    const uint32_t etypes[2] = { HKS_USER_AUTH_TYPE_PIN, HKS_USER_AUTH_TYPE_FINGERPRINT };
    const uint64_t eids[2]   = { eid_pin, eid_fp };

    /* 1A) NORMAL challenge 3-stage AES-256-GCM Encrypt + Decrypt with PIN DJTK */
    uint8_t key_norm[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_norm_pin_fp", HKS_ALG_AES, 256u,
                            HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE,
                            HKS_USER_AUTH_TYPE_PIN | HKS_USER_AUTH_TYPE_FINGERPRINT,
                            true, HKS_CHALLENGE_TYPE_NORMAL,
                            true, 60u,
                            true, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL,
                            suid, etypes, eids, 2u,
                            key_norm, sizeof(key_norm), &klen) == HKS_SUCCESS,
          "T1A: gen NORMAL PIN|FP key");
    struct HuksBlob kb = { key_norm, klen };

    uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    const uint8_t pt[] = "HarmonyOS-NEXT-7.0-DJTK-HMAC-Protected-Secret!";
    uint32_t pt_len = (uint32_t)(sizeof(pt) - 1u);

    ps_item_t ei[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
    };
    uint8_t psb[512];
    struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4u) };
    uint8_t hbuf[8] = {0}, chal[32] = {0};
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, cb = { chal, sizeof(chal) };
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_SUCCESS && hb.dataLen == 8u && cb.dataLen == 32u,
          "T1A: NORMAL Init returns 32B CSPRNG challenge");
    uint8_t nz = 0;
    for (int i = 0; i < 32; ++i) nz |= chal[i];
    CHECK(nz != 0u, "T1A: 32B challenge non-zero");

    /* Update before auth must not stream */
    uint8_t uout[64];
    struct HuksBlob uin = { (uint8_t *)pt, 16u }, uob = { uout, sizeof(uout) };
    CHECK(h->Update(h, &hb, &eps, &uin, &uob) == HKS_SUCCESS && uob.dataLen == 0u,
          "T1A: unauth Update buffers 0B");

    /* Finish with authentic PIN DJTK carrying exact 32B challenge */
    uint8_t tok[140];
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, chal, 32u);
    ps_item_t efi[5] = {
        ei[0], ei[1], ei[2], ei[3],
        pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
    };
    uint8_t fpsb[512];
    struct HuksParamSet efps = { fpsb, build_ps(fpsb, sizeof(fpsb), efi, 5u) };
    uint8_t ct[128];
    struct HuksBlob fin_in = { (uint8_t *)(pt + 16u), pt_len - 16u };
    struct HuksBlob ctb = { ct, sizeof(ct) };
    CHECK(h->Finish(h, &hb, &efps, &fin_in, &ctb) == HKS_SUCCESS && ctb.dataLen == pt_len + 16u,
          "T1A: NORMAL Finish with valid PIN DJTK encrypts");

    /* Decrypt using FINGERPRINT DJTK supplied at UPDATE (and verify Finish succeeds with same session) */
    ps_item_t di[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
    };
    struct HuksParamSet dps = { psb, build_ps(psb, sizeof(psb), di, 4u) };
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &dps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u,
          "T1A: decrypt Init returns fresh 32B challenge");
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_FINGERPRINT, test_clock_ms(), suid, eid_fp, chal, 32u);
    ps_item_t dui[5] = { di[0], di[1], di[2], di[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet dups = { fpsb, build_ps(fpsb, sizeof(fpsb), dui, 5u) };
    struct HuksBlob din1 = { ct, 20u };
    uob.dataLen = sizeof(uout);
    CHECK(h->Update(h, &hb, &dups, &din1, &uob) == HKS_SUCCESS,
          "T1A: Update accepts valid FP DJTK");
    uint8_t dec[128];
    struct HuksBlob din2 = { ct + 20u, ctb.dataLen - 20u }, decb = { dec, sizeof(dec) };
    CHECK(h->Finish(h, &hb, &dups, &din2, &decb) == HKS_SUCCESS &&
          decb.dataLen == pt_len && memcmp(dec, pt, pt_len) == 0,
          "T1A: Finish decrypts exact plaintext after FP DJTK auth");

    /* 1-stage Encrypt bypass on a CHALLENGE_TYPE_NORMAL key MUST Fail-Closed (-62)! */
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    struct HuksBlob ptb = { (uint8_t *)pt, pt_len };
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &efps, &ptb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T1A: 1-stage Encrypt cannot bypass CHALLENGE_TYPE_NORMAL key");

    /* 1B) CUSTOM challenge across all 4 positions pos=0..3 */
    uint8_t key_cust[512];
    uint32_t kclen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_custom_pin", HKS_ALG_AES, 256u,
                            HKS_KEY_PURPOSE_ENCRYPT, HKS_MODE_GCM, HKS_DIGEST_NONE,
                            HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_CUSTOM,
                            false, 0u, false, 0u, 0ULL, NULL, NULL, 0u,
                            key_cust, sizeof(key_cust), &kclen) == HKS_SUCCESS,
          "T1B: gen CUSTOM key");
    struct HuksBlob kcb = { key_cust, kclen };
    for (uint32_t pos = 0u; pos < 4u; ++pos) {
        ps_item_t ci[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_CHALLENGE_POS, pos),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        struct HuksParamSet cps = { psb, build_ps(psb, sizeof(psb), ci, 5u) };
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kcb, &cps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 8u,
              "T1B: CUSTOM Init returns 8B challenge");
        uint8_t comp32[32];
        memset(comp32, 0x5A, sizeof(comp32));
        memcpy(comp32 + pos * 8u, chal, 8u);
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, comp32, 32u);
        ps_item_t cfi[6] = { ci[0], ci[1], ci[2], ci[3], ci[4], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
        struct HuksParamSet cfps = { fpsb, build_ps(fpsb, sizeof(fpsb), cfi, 6u) };
        ctb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb, &cfps, &ptb, &ctb) == HKS_SUCCESS,
              "T1B: CUSTOM Finish succeeds for valid slice at pos");
    }

    /* 1B2) R2 regression: CUSTOM multi-session single-token fanout (pos=0 + pos=1 share ONE 140B
     * combined-challenge token -> BOTH succeed; replaying same (token, pos) fails closed -62) */
    {
        uint8_t h0[8], h1[8], c0[32], c1[32], comp_multi[32], tok_multi[140], psb1[512];
        struct HuksBlob hb0 = { h0, sizeof(h0) }, cb0 = { c0, sizeof(c0) };
        struct HuksBlob hb1 = { h1, sizeof(h1) }, cb1 = { c1, sizeof(c1) };
        ps_item_t ci0[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_CHALLENGE_POS, 0u),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        ps_item_t ci1[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_CHALLENGE_POS, 1u),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        struct HuksParamSet cps0 = { psb, build_ps(psb, sizeof(psb), ci0, 5u) };
        struct HuksParamSet cps1 = { psb1, build_ps(psb1, sizeof(psb1), ci1, 5u) };
        CHECK(h->Init(h, &kcb, &cps0, &hb0, &cb0) == HKS_SUCCESS && cb0.dataLen == 8u,
              "T1B2: CUSTOM multi-session Init pos=0");
        CHECK(h->Init(h, &kcb, &cps1, &hb1, &cb1) == HKS_SUCCESS && cb1.dataLen == 8u,
              "T1B2: CUSTOM multi-session Init pos=1");
        memset(comp_multi, 0, sizeof(comp_multi));
        memcpy(comp_multi + 0u, c0, 8u);
        memcpy(comp_multi + 8u, c1, 8u);
        mint_djtk_token(tok_multi, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, comp_multi, 16u);
        ps_item_t cf0[6] = { ci0[0], ci0[1], ci0[2], ci0[3], ci0[4], pi_bytes(HKS_TAG_AUTH_TOKEN, tok_multi, 140u) };
        ps_item_t cf1[6] = { ci1[0], ci1[1], ci1[2], ci1[3], ci1[4], pi_bytes(HKS_TAG_AUTH_TOKEN, tok_multi, 140u) };
        struct HuksParamSet cfps0 = { fpsb, build_ps(fpsb, sizeof(fpsb), cf0, 6u) };
        ctb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb0, &cfps0, &ptb, &ctb) == HKS_SUCCESS,
              "T1B2: single combined CUSTOM token succeeds on pos=0");
        struct HuksParamSet cfps1 = { fpsb, build_ps(fpsb, sizeof(fpsb), cf1, 6u) };
        ctb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb1, &cfps1, &ptb, &ctb) == HKS_SUCCESS,
              "T1B2: SAME combined CUSTOM token ALSO succeeds on pos=1");
        /* Replaying tok_multi on a new pos=0 session MUST still Fail-Closed (-62) */
        hb0.dataLen = sizeof(h0); cb0.dataLen = sizeof(c0);
        CHECK(h->Init(h, &kcb, &cps0, &hb0, &cb0) == HKS_SUCCESS && cb0.dataLen == 8u,
              "T1B2: replay session Init pos=0");
        cfps0.dataLen = build_ps(fpsb, sizeof(fpsb), cf0, 6u);
        ctb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb0, &cfps0, &ptb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T1B2: replaying combined CUSTOM token on pos=0 rejected (-62)");
    }

    /* 1C) CHALLENGE_TYPE_NONE + ALL 1-stage ops (Encrypt, Decrypt, Sign, Mac, DeriveKey) */
    uint8_t key_none[512], key_hmac[512], key_ecc[512];
    uint32_t kn_len = 0u, kh_len = 0u, ke_len = 0u;
    CHECK(gen_auth_key_full(h, "djtk_none_aes", HKS_ALG_AES, 256u,
                            HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE,
                            HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 30u,
                            false, 0u, suid, NULL, NULL, 0u,
                            key_none, sizeof(key_none), &kn_len) == HKS_SUCCESS,
          "T1C: gen NONE AES key");
    CHECK(gen_auth_key_full(h, "djtk_none_hmac", HKS_ALG_HMAC, 256u,
                            HKS_KEY_PURPOSE_MAC | HKS_KEY_PURPOSE_DERIVE,
                            0u, HKS_DIGEST_SHA256,
                            HKS_USER_AUTH_TYPE_FINGERPRINT,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 30u,
                            false, 0u, suid, NULL, NULL, 0u,
                            key_hmac, sizeof(key_hmac), &kh_len) == HKS_SUCCESS,
          "T1C: gen NONE HMAC key");
    CHECK(gen_auth_key_full(h, "djtk_none_ecc", HKS_ALG_ECC, 256u,
                            HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY,
                            0u, HKS_DIGEST_SHA256,
                            HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 30u,
                            false, 0u, suid, NULL, NULL, 0u,
                            key_ecc, sizeof(key_ecc), &ke_len) == HKS_SUCCESS,
          "T1C: gen NONE ECC key");

    struct HuksBlob knb = { key_none, kn_len };
    struct HuksBlob khb = { key_hmac, kh_len };
    struct HuksBlob keb = { key_ecc, ke_len };

    /* Unauthenticated Mac / DeriveKey / Encrypt / Sign MUST ALL fail closed (-62) */
    uint8_t out64[128];
    struct HuksBlob ob64 = { out64, sizeof(out64) };
    ps_item_t mi[2] = { pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC), pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256) };
    struct HuksParamSet mps = { psb, build_ps(psb, sizeof(psb), mi, 2u) };
    CHECK(h->Mac(h, &khb, &mps, &ptb, &ob64) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T1C: unauth 1-stage Mac Fail-Closed -62");

    uint8_t salt[8] = {1,2,3,4,5,6,7,8}, info[4] = {'k','d','f','1'};
    ps_item_t dki[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
        pi_bytes(HKS_TAG_SALT, salt, 8u),
        pi_bytes(HKS_TAG_INFO, info, 4u),
    };
    struct HuksParamSet dkps = { psb, build_ps(psb, sizeof(psb), dki, 5u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->DeriveKey(h, &dkps, &khb, &ob64) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T1C: unauth 1-stage DeriveKey Fail-Closed -62");

    /* Now with valid DJTK tokens -> Mac, DeriveKey, Encrypt, Decrypt all SUCCEED! */
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_FINGERPRINT, test_clock_ms(), suid, eid_fp, NULL, 0u);
    ps_item_t mia[3] = { mi[0], mi[1], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet mpsa = { fpsb, build_ps(fpsb, sizeof(fpsb), mia, 3u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->Mac(h, &khb, &mpsa, &ptb, &ob64) == HKS_SUCCESS && ob64.dataLen == 32u,
          "T1C: 1-stage Mac with valid FP DJTK succeeds");

    ps_item_t dkia[6] = { dki[0], dki[1], dki[2], dki[3], dki[4], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet dkpsa = { fpsb, build_ps(fpsb, sizeof(fpsb), dkia, 6u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->DeriveKey(h, &dkpsa, &khb, &ob64) == HKS_SUCCESS && ob64.dataLen == 32u,
          "T1C: 1-stage DeriveKey with valid FP DJTK succeeds (timed token reusable within TTL)");

    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, NULL, 0u);
    ps_item_t eia[5] = { ei[0], ei[1], ei[2], ei[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), eia, 5u);
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &knb, &efps, &ptb, &ctb) == HKS_SUCCESS && ctb.dataLen == pt_len + 16u,
          "T1C: 1-stage Encrypt with valid PIN DJTK succeeds");

    ps_item_t dia[5] = { di[0], di[1], di[2], di[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet dfps = { fpsb, build_ps(fpsb, sizeof(fpsb), dia, 5u) };
    decb.dataLen = sizeof(dec);
    CHECK(h->Decrypt(h, &knb, &dfps, &ctb, &decb) == HKS_SUCCESS &&
          decb.dataLen == pt_len && memcmp(dec, pt, pt_len) == 0,
          "T1C: 1-stage Decrypt with valid PIN DJTK succeeds");

    /* 1D) 1-stage Sign & AgreeKey on auth-bound ECC keys (unauth -> -62, valid DJTK -> PASS) */
    ps_item_t si[3] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet sps = { psb, build_ps(psb, sizeof(psb), si, 3u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->Sign(h, &keb, &sps, &ptb, &ob64) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T1D: unauth 1-stage Sign Fail-Closed -62");

    ps_item_t sia[4] = { si[0], si[1], si[2], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet spsa = { fpsb, build_ps(fpsb, sizeof(fpsb), sia, 4u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->Sign(h, &keb, &spsa, &ptb, &ob64) == HKS_SUCCESS && ob64.dataLen > 32u,
          "T1D: 1-stage Sign with valid PIN DJTK succeeds");

    uint8_t key_ecdh_a[512], key_ecdh_b[512], pub_b[256];
    uint32_t kea_len = 0u, keb_len = 0u;
    CHECK(gen_auth_key_full(h, "djtk_ecdh_a", HKS_ALG_ECC, 256u, HKS_KEY_PURPOSE_AGREE,
                            0u, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 30u,
                            false, 0u, suid, NULL, NULL, 0u,
                            key_ecdh_a, sizeof(key_ecdh_a), &kea_len) == HKS_SUCCESS, "T1D: gen ECDH key A");
    CHECK(gen_auth_key_full(h, "djtk_ecdh_b", HKS_ALG_ECC, 256u, HKS_KEY_PURPOSE_AGREE,
                            0u, HKS_DIGEST_NONE, 0u,
                            false, 0u, false, 0u, false, 0u, 0ULL, NULL, NULL, 0u,
                            key_ecdh_b, sizeof(key_ecdh_b), &keb_len) == HKS_SUCCESS, "T1D: gen ECDH peer key B");
    struct HuksBlob keab = { key_ecdh_a, kea_len }, kebb = { key_ecdh_b, keb_len };
    struct HuksBlob pubb = { pub_b, sizeof(pub_b) };
    CHECK(h->ExportPublicKey(h, &kebb, &sps, &pubb) == HKS_SUCCESS && pubb.dataLen > 32u,
          "T1D: export peer B public key");
    ps_item_t agi[2] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECDH),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
    };
    struct HuksParamSet agps = { psb, build_ps(psb, sizeof(psb), agi, 2u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->AgreeKey(h, &agps, &keab, &pubb, &ob64) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T1D: unauth 1-stage AgreeKey Fail-Closed -62");
    ps_item_t agia[3] = { agi[0], agi[1], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet agpsa = { fpsb, build_ps(fpsb, sizeof(fpsb), agia, 3u) };
    ob64.dataLen = sizeof(out64);
    CHECK(h->AgreeKey(h, &agpsa, &keab, &pubb, &ob64) == HKS_SUCCESS && ob64.dataLen == 32u,
          "T1D: 1-stage AgreeKey with valid PIN DJTK succeeds");

    /* 1E) R2 regression: ImportWrappedKey enforces DJTK auth on auth-gated wrapping key */
    {
        uint8_t wrap_raw[32];
        memset(wrap_raw, 0x3C, sizeof(wrap_raw));
        uint8_t wct[64], waad[4] = { 'w', 'r', 'a', 'p' };
        struct HuksBlob wrin = { wrap_raw, sizeof(wrap_raw) };
        struct HuksBlob wout = { wct, sizeof(wct) };
        ps_item_t wei[6] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, waad, sizeof(waad)),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet weps = { fpsb, build_ps(fpsb, sizeof(fpsb), wei, 6u) };
        CHECK(h->Encrypt(h, &knb, &weps, &wrin, &wout) == HKS_SUCCESS && wout.dataLen == 48u,
              "T1E: encrypt wrapped key payload with auth-gated wrapping key");

        uint8_t wdata[16u + 4u + 48u];
        memcpy(wdata, iv, 12u);
        wr_le32(wdata + 12u, 4u);
        memcpy(wdata + 16u, waad, 4u);
        memcpy(wdata + 20u, wct, 48u);
        struct HuksBlob walias = { (uint8_t *)"djtk_none_aes", (uint32_t)strlen("djtk_none_aes") };
        struct HuksBlob wdb = { wdata, sizeof(wdata) };
        uint8_t imp_out[512];
        struct HuksBlob impb = { imp_out, sizeof(imp_out) };

        ps_item_t iwi_noauth[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        };
        struct HuksParamSet iwps_no = { psb, build_ps(psb, sizeof(psb), iwi_noauth, 4u) };
        CHECK(h->ImportWrappedKey(h, &walias, &knb, &wdb, &iwps_no, &impb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T1E: unauth ImportWrappedKey on auth-gated wrapping key Fail-Closed (-62)");

        ps_item_t iwi_auth[5] = {
            iwi_noauth[0], iwi_noauth[1], iwi_noauth[2], iwi_noauth[3],
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet iwps_ok = { fpsb, build_ps(fpsb, sizeof(fpsb), iwi_auth, 5u) };
        impb.dataLen = sizeof(imp_out);
        CHECK(h->ImportWrappedKey(h, &walias, &knb, &wdb, &iwps_ok, &impb) == HKS_SUCCESS && impb.dataLen > 0u,
              "T1E: ImportWrappedKey with valid PIN DJTK succeeds");
    }
}

/* T2: Exhaustive 1-bit tamper sweep across all 140 bytes (0..139) -> 140/140 MUST fail closed */
static void test_t2_exhaustive_1bit_tamper(struct IHuks *h, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 600000ULL);
    uint8_t key[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_tamper_aes", HKS_ALG_AES, 256u,
                            HKS_KEY_PURPOSE_ENCRYPT, HKS_MODE_GCM, HKS_DIGEST_NONE,
                            HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u,
                            false, 0u, 0ULL, NULL, NULL, 0u,
                            key, sizeof(key), &klen) == HKS_SUCCESS,
          "T2: gen tamper test key");
    struct HuksBlob kb = { key, klen };

    uint8_t iv[12] = { 9,8,7,6,5,4,3,2,1,0,1,2 };
    uint8_t msg[16] = "tamper-test-msg";
    uint8_t base_tok[140];
    mint_djtk_token(base_tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 0x55AA1234ULL, 0x99887766ULL, NULL, 0u);

    uint8_t psb[512], ct[64];
    struct HuksBlob inb = { msg, 16u }, outb = { ct, sizeof(ct) };
    ps_item_t items[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
        pi_bytes(HKS_TAG_AUTH_TOKEN, base_tok, 140u),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), items, 5u) };
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_SUCCESS, "T2: baseline untampered token succeeds");

    for (size_t off = 0u; off < 140u; ++off) {
        uint8_t bad[140];
        memcpy(bad, base_tok, 140u);
        bad[off] ^= 0x01u;
        items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, bad, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
        outb.dataLen = sizeof(ct);
        int32_t rc = h->Encrypt(h, &kb, &ps, &inb, &outb);
        if (rc != HKS_ERROR_KEY_USER_NOT_AUTHENTICATED) {
            fprintf(stderr, "[FAIL] T2: 1-bit flip at offset %zu returned %d (expected -62)\n", off, rc);
            atomic_fetch_add(&g_failed, 1);
            return;
        }
    }
    atomic_fetch_add(&g_passed, 1);
}

/* T3: Strict authType separation, legacy 69B downgrade rejection, DJTF/malformed rejection */
static void test_t3_authtype_and_malformed_rejection(struct IHuks *h, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 700000ULL);
    uint8_t k_pin[512], k_fp[512];
    uint32_t kp_len = 0u, kf_len = 0u;
    CHECK(gen_auth_key_full(h, "djtk_pin_only", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u, false, 0u, 0ULL, NULL, NULL, 0u,
                            k_pin, sizeof(k_pin), &kp_len) == HKS_SUCCESS, "T3: gen PIN-only key");
    CHECK(gen_auth_key_full(h, "djtk_fp_only", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_FINGERPRINT,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u, false, 0u, 0ULL, NULL, NULL, 0u,
                            k_fp, sizeof(k_fp), &kf_len) == HKS_SUCCESS, "T3: gen FP-only key");
    struct HuksBlob kpb = { k_pin, kp_len }, kfb = { k_fp, kf_len };
    uint8_t iv[12] = { 3,3,3,3,3,3,3,3,3,3,3,3 }, msg[16] = "authtype-sep123", ct[64], psb[512];
    struct HuksBlob inb = { msg, 16u }, outb = { ct, sizeof(ct) };

    /* 3A) Forged legacy 69B version=0 HAT with non-zero HMAC MUST be rejected (-62)! */
    struct dijun_hw_auth_token forged_hat;
    memset(&forged_hat, 0, sizeof(forged_hat));
    forged_hat.version = 0u;
    forged_hat.authenticator_type = 4u;
    memset(forged_hat.hmac, 0xA5, sizeof(forged_hat.hmac));
    ps_item_t items[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
        pi_bytes(HKS_TAG_AUTH_TOKEN, &forged_hat, sizeof(forged_hat)),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), items, 5u) };
    CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T3A: forged 69B legacy HAT blocked (-62)");

    /* 3B) Cross-type unlock MUST fail: PIN token vs FP-only key AND FP token vs PIN-only key */
    uint8_t tok_pin[140], tok_fp[140], tok_face[140];
    mint_djtk_token(tok_pin, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 101ULL, 201ULL, NULL, 0u);
    mint_djtk_token(tok_fp, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_FINGERPRINT, test_clock_ms(), 101ULL, 202ULL, NULL, 0u);
    mint_djtk_token(tok_face, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_FACE, test_clock_ms(), 101ULL, 203ULL, NULL, 0u);

    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_pin, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    CHECK(h->Encrypt(h, &kfb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T3B: PIN DJTK rejected on FP-only key");
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_SUCCESS,
          "T3B: PIN DJTK accepted on PIN-only key");

    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_fp, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T3B: FP DJTK rejected on PIN-only key");
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kfb, &ps, &inb, &outb) == HKS_SUCCESS,
          "T3B: FP DJTK accepted on FP-only key");

    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_face, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T3B: FACE DJTK rejected on PIN-only key");

    /* 3C) Signed "DJTF" failure token, bad lengths (0, 139, 141), and validly-signed malformed headers */
    uint8_t tok_djtf[140];
    mint_djtk_token(tok_djtf, hkey, DIJUN_DJTF_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 101ULL, 201ULL, NULL, 0u);
    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_djtf, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T3C: signed DJTF failure token rejected");

    uint8_t over[141];
    memcpy(over, tok_pin, 140u);
    over[140] = 0u;
    const uint32_t bad_lens[3] = { 0u, 139u, 141u };
    for (int i = 0; i < 3; ++i) {
        items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, over, bad_lens[i]);
        ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
        CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T3C: malformed token length rejected");
    }

    /* Validly-signed malformed fields: reserved!=0, pad_align!=0, tail!=0, chLen=33, suid=0, eid=0,
     * atl=0, atl=9999 (<ATL1), esl<3, authMode=0 (enroll receipt), authMode=2, tokenType=1, userId=-1 */
    uint8_t mal[140];
    for (int c = 0; c < 13; ++c) {
        memcpy(mal, tok_pin, 140u);
        if (c == 0) wr_le32(mal + 68u, 1u);
        if (c == 1) wr_le32(mal + 104u, 1u);
        if (c == 2) mal[72u + 5u] = 0xFFu; /* non-zero past chLen=0 */
        if (c == 3) wr_le32(mal + 64u, 33u);
        if (c == 4) wr_le64(mal + 40u, 0ULL);
        if (c == 5) wr_le64(mal + 48u, 0ULL);
        if (c == 6) wr_le32(mal + 12u, 0u);
        if (c == 7) wr_le32(mal + 12u, 9999u); /* below ATL1 (10000) */
        if (c == 8) wr_le32(mal + 24u, 2u); /* security_level < 3 */
        if (c == 9) wr_le32(mal + 20u, 0u); /* enroll token MUST NOT unlock HUKS keys */
        if (c == 10) wr_le32(mal + 20u, 2u); /* invalid auth_mode */
        if (c == 11) wr_le32(mal + 28u, 1u); /* non-local token_type */
        if (c == 12) wr_le32(mal + 8u, (uint32_t)-1); /* negative user_id */
        resign_djtk_token(mal, hkey);
        items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, mal, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
        CHECK(h->Encrypt(h, &kpb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T3C: signed malformed DJTK header rejected");
    }
}

/* T4: Deterministic TTL boundaries, future timestamp, timeout widening prevention */
static void test_t4_ttl_and_clock_bounds(struct IHuks *h, const uint8_t hkey[32])
{
    uint8_t key10[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_ttl_10s", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 10u,
                            false, 0u, 0ULL, NULL, NULL, 0u,
                            key10, sizeof(key10), &klen) == HKS_SUCCESS, "T4: gen 10s TTL key");
    struct HuksBlob kb = { key10, klen };

    uint64_t t0 = 1000000ULL;
    atomic_store(&g_mock_now_ms, t0);
    uint8_t tok[140], iv[12] = { 5,5,5,5,5,5,5,5,5,5,5,5 }, msg[16] = "ttl-check-bytes", ct[64], psb[512];
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, t0, 777ULL, 888ULL, NULL, 0u);
    struct HuksBlob inb = { msg, 16u }, outb = { ct, sizeof(ct) };
    ps_item_t items[6] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
        pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        pi_u32(HKS_TAG_AUTH_TIMEOUT, 600u), /* attempt to widen 10s key timeout */
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), items, 5u) };

    /* Exact boundary t0 + 10000ms -> PASS */
    atomic_store(&g_mock_now_ms, t0 + 10000ULL);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_SUCCESS, "T4: elapsed==10000ms passes");

    /* 1ms past expiry t0 + 10001ms -> FAIL -62 */
    atomic_store(&g_mock_now_ms, t0 + 10001ULL);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T4: elapsed==10001ms rejected (-62)");

    /* Caller passing wider AUTH_TIMEOUT=600 at op time MUST NOT widen key's 10s TTL */
    ps.dataLen = build_ps(psb, sizeof(psb), items, 6u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T4: op paramSet cannot widen key TTL");

    /* Caller passing tighter AUTH_TIMEOUT=5 at op time enforces 5s */
    items[5] = pi_u32(HKS_TAG_AUTH_TIMEOUT, 5u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 6u);
    atomic_store(&g_mock_now_ms, t0 + 5001ULL);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T4: tighter op AUTH_TIMEOUT=5s enforced");

    /* Future timestamp (issued_ms = now + 1ms) -> FAIL -62 */
    atomic_store(&g_mock_now_ms, t0 - 1ULL);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T4: future timestamp rejected (-62)");

    /* Zero timestamp (issued_ms = 0) -> FAIL -62 */
    atomic_store(&g_mock_now_ms, t0);
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, 0ULL, 777ULL, 888ULL, NULL, 0u);
    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T4: zero timestamp rejected (-62)");
}

/* T5: secureUid, enrolledId, ALWAYS_VALID, replay guard, outer blob & .auth tamper defense, DeleteKey cleanup */
static void test_t5_bindings_replay_and_tamper(struct IHuks *h, const char *stdir, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 2000000ULL);
    const uint64_t suid = 0xDEADBEEFCAFE1001ULL;
    const uint64_t eid_pin = 0x0102030405060708ULL;
    /* Real API 26 libhuks_service.z.so domain: HksUserAuthType (PIN=4) */
    const uint32_t etypes[1] = { HKS_USER_AUTH_TYPE_PIN };
    const uint64_t eids[1]   = { eid_pin };

    uint8_t key[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_bound_strict", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NORMAL, true, 60u,
                            true, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL,
                            suid, etypes, eids, 1u,
                            key, sizeof(key), &klen) == HKS_SUCCESS, "T5: gen strict bound key");
    struct HuksBlob kb = { key, klen };
    uint8_t iv[12] = { 7,7,7,7,7,7,7,7,7,7,7,7 }, msg[16] = "bind-replay-chk", ct[64], psb[512], fpsb[512];
    uint8_t hbuf[8], chal[32];
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, cb = { chal, sizeof(chal) };
    struct HuksBlob inb = { msg, 16u }, outb = { ct, sizeof(ct) };
    ps_item_t ei[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
    };
    struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4u) };

    /* 5A) Wrong secureUid -> FAIL -62 */
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T5A: Init");
    uint8_t tok[140];
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid ^ 1ULL, eid_pin, chal, 32u);
    ps_item_t efi[5] = { ei[0], ei[1], ei[2], ei[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
    struct HuksParamSet efps = { fpsb, build_ps(fpsb, sizeof(fpsb), efi, 5u) };
    CHECK(h->Finish(h, &hb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5A: wrong secureUid rejected (-62)");

    /* 5B) Wrong enrolledId -> FAIL -62 */
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T5B: Init");
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin ^ 1ULL, chal, 32u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Finish(h, &hb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5B: wrong enrolledId rejected (-62)");

    /* 5C) Wrong challenge (1-bit flip) -> FAIL -62 on Update immediately! */
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T5C: Init");
    uint8_t bad_chal[32];
    memcpy(bad_chal, chal, 32u);
    bad_chal[15] ^= 0x80u;
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, bad_chal, 32u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Update(h, &hb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5C: wrong challenge rejected immediately on Update (-62)");
    CHECK(h->Abort(h, &hb, &eps) == HKS_SUCCESS, "T5C: Abort cleans up");

    /* 5C2) Single-use NORMAL challenge token replay across two sessions MUST Fail-Closed (-62) */
    uint8_t tok_used[140];
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T5C2: Init #1");
    mint_djtk_token(tok_used, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, chal, 32u);
    efi[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_used, 140u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Finish(h, &hb, &efps, &inb, &outb) == HKS_SUCCESS, "T5C2: first consume succeeds");
    /* Second session gets a fresh challenge; replaying tok_used MUST fail closed (-62) */
    uint8_t chal2[32];
    struct HuksBlob cb2 = { chal2, sizeof(chal2) };
    hb.dataLen = sizeof(hbuf);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb2) == HKS_SUCCESS && cb2.dataLen == 32u &&
          memcmp(chal, chal2, 32u) != 0, "T5C2: Init #2 yields distinct CSPRNG challenge");
    outb.dataLen = sizeof(ct);
    CHECK(h->Finish(h, &hb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5C2: replayed single-use DJTK token rejected (-62)");
    efi[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u);

    /* 5D) Outer 352B keyblob hdr.reserved[2..11] tamper CANNOT bypass hardware-sealed .auth! */
    uint8_t tampered_key[512];
    memcpy(tampered_key, key, klen);
    const size_t hdr_off = 8u + 10u * sizeof(struct HksParam);
    struct dijun_mthw_hdr mh;
    memcpy(&mh, tampered_key + hdr_off, sizeof(mh));
    memset(mh.reserved + 2u, 0, 10u); /* try clearing HAS_BINDING, challenge_type, timeout */
    memcpy(tampered_key + hdr_off, &mh, sizeof(mh));
    struct HuksBlob tkb = { tampered_key, klen };
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Encrypt(h, &tkb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5D: outer blob reserved[2..11] zeroing still blocked by TEE-sealed .auth");

    /* 5E) Corrupt 1 bit of <ext_ref>.auth on disk -> Fail-Closed -62, then delete -> Fail-Closed -62 */
    uint8_t ext_ref[32];
    char hex[65], auth_path[384];
    extract_ext_ref_from_outer(key, ext_ref);
    bytes_to_hex(ext_ref, 32u, hex);
    snprintf(auth_path, sizeof(auth_path), "%s/keys/%s.auth", stdir, hex);
    struct stat ast;
    CHECK(stat(auth_path, &ast) == 0 && ast.st_size > 60, "T5E: .auth sidecar exists");

    int afd = open(auth_path, O_RDWR | O_CLOEXEC);
    CHECK(afd >= 0, "T5E: open .auth");
    uint8_t b = 0;
    CHECK(pread(afd, &b, 1, ast.st_size - 1) == 1, "T5E: read last byte");
    b ^= 0x01u;
    CHECK(pwrite(afd, &b, 1, ast.st_size - 1) == 1, "T5E: flip last byte");
    close(afd);
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5E: tampered .auth GCM tag fails closed (-62)");

    CHECK(unlink(auth_path) == 0, "T5E: delete .auth");
    hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
    CHECK(h->Init(h, &kb, &eps, &hb, &cb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5E: deleted required .auth fails closed (-62)");

    /* 5F) OHOS HksAuthAccessType semantics:
     *   - ALWAYS_VALID (4): survives BOTH changed enrolledId AND changed secureUid (password cleared/re-set),
     *     while still enforcing explicit runtime op_meta secureUid if provided and DeleteKey cleans up .auth!
     *   - INVALID_CLEAR_PASSWORD (1): survives changed enrolledId (e.g. adding 2nd finger / PIN change)
     *     while rejecting changed secureUid (password cleared)! */
    uint8_t k_av[512], k_cp[512];
    uint32_t kav_len = 0u, kcp_len = 0u;
    CHECK(gen_auth_key_full(h, "djtk_always_valid", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u,
                            true, HKS_AUTH_ACCESS_ALWAYS_VALID,
                            suid, etypes, eids, 1u,
                            k_av, sizeof(k_av), &kav_len) == HKS_SUCCESS, "T5F: gen ALWAYS_VALID key");
    struct HuksBlob kavb = { k_av, kav_len };
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin ^ 0xFFULL, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kavb, &efps, &inb, &outb) == HKS_SUCCESS,
          "T5F: ALWAYS_VALID permits new enrolledId");
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid ^ 0xFFULL, eid_pin ^ 0xAAULL, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kavb, &efps, &inb, &outb) == HKS_SUCCESS,
          "T5F: ALWAYS_VALID survives clear-password (new secureUid)");
    uint8_t rt_suid_le[8];
    wr_le64(rt_suid_le, suid);
    ps_item_t efi_rt[6] = {
        efi[0], efi[1], efi[2], efi[3], efi[4],
        pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, rt_suid_le, 8u),
    };
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi_rt, 6u);
    CHECK(h->Encrypt(h, &kavb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5F: ALWAYS_VALID still enforces explicit runtime op_meta secureUid");

    CHECK(gen_auth_key_full(h, "djtk_clear_pwd", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u,
                            true, HKS_AUTH_ACCESS_INVALID_CLEAR_PASSWORD,
                            suid, etypes, eids, 1u,
                            k_cp, sizeof(k_cp), &kcp_len) == HKS_SUCCESS, "T5F: gen INVALID_CLEAR_PASSWORD key");
    struct HuksBlob kcpb = { k_cp, kcp_len };
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin ^ 0x77ULL, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kcpb, &efps, &inb, &outb) == HKS_SUCCESS,
          "T5F: INVALID_CLEAR_PASSWORD survives rotated enrolledId (same secureUid)");
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid ^ 0x77ULL, eid_pin, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Encrypt(h, &kcpb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5F: INVALID_CLEAR_PASSWORD rejects changed secureUid (-62)");

    extract_ext_ref_from_outer(k_av, ext_ref);
    bytes_to_hex(ext_ref, 32u, hex);
    snprintf(auth_path, sizeof(auth_path), "%s/keys/%s.auth", stdir, hex);
    CHECK(stat(auth_path, &ast) == 0, "T5F: .auth exists before DeleteKey");
    struct HksBlob del_a = { (uint32_t)strlen("djtk_always_valid"), (uint8_t *)"djtk_always_valid" };
    CHECK(HuksHdiDeleteKey(&del_a, NULL) == HKS_SUCCESS, "T5F: DeleteKey succeeds");
    CHECK(stat(auth_path, &ast) != 0 && errno == ENOENT, "T5F: DeleteKey removed .auth sidecar");

    /* 5G) UpgradeKey preserves .auth sidecar (secureUid, enrolledId, TTL, challenge_type)
     * and NEVER propagates attacker-injected outer reserved[2..11]! */
    uint8_t k_upg_old[512], k_upg_new[512];
    uint32_t kuo_len = 0u;
    CHECK(gen_auth_key_full(h, "djtk_upg_key", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 15u,
                            true, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL,
                            suid, etypes, eids, 1u,
                            k_upg_old, sizeof(k_upg_old), &kuo_len) == HKS_SUCCESS,
          "T5G: gen key for UpgradeKey");
    /* Inject poisoned ALWAYS_VALID + 86400s TTL into outer reserved[2..11] before UpgradeKey */
    {
        struct dijun_mthw_hdr pmh;
        memcpy(&pmh, k_upg_old + hdr_off, sizeof(pmh));
        pmh.reserved[3] = 0x0Fu;
        uint32_t big_ttl = 86400u, bad_acc = HKS_AUTH_ACCESS_ALWAYS_VALID;
        memcpy(pmh.reserved + 4u, &big_ttl, 4u);
        memcpy(pmh.reserved + 8u, &bad_acc, 4u);
        memcpy(k_upg_old + hdr_off, &pmh, sizeof(pmh));
    }
    struct HuksBlob kuob = { k_upg_old, kuo_len };
    struct HuksBlob kunb = { k_upg_new, sizeof(k_upg_new) };
    uint8_t upgps_buf[128];
    ps_item_t upg_items[1] = { pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES) };
    struct HuksParamSet upgps = { upgps_buf, build_ps(upgps_buf, sizeof(upgps_buf), upg_items, 1u) };
    CHECK(h->UpgradeKey(h, &kuob, &upgps, &kunb) == HKS_SUCCESS && kunb.dataLen > 0u,
          "T5G: UpgradeKey succeeds on auth-bound key");
    uint64_t upg_t0 = test_clock_ms();
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, upg_t0, suid, eid_pin, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kunb, &efps, &inb, &outb) == HKS_SUCCESS,
          "T5G: upgraded key accepts matching secureUid+enrolledId token");
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, upg_t0, suid, eid_pin ^ 0x55ULL, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Encrypt(h, &kunb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5G: upgraded key STILL rejects mismatched enrolledId (-62)");
    atomic_store(&g_mock_now_ms, upg_t0 + 15001ULL);
    mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, upg_t0, suid, eid_pin, NULL, 0u);
    efps.dataLen = build_ps(fpsb, sizeof(fpsb), efi, 5u);
    CHECK(h->Encrypt(h, &kunb, &efps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T5G: upgraded key STILL enforces 15s TTL (-62)");

    /* 5H) R2 critical security regression: FINISH MUST block unauthenticated HKDF/PBKDF2
     * derivation even if caller forces purpose=HKS_KEY_PURPOSE_VERIFY! */
    {
        uint8_t h_byp[8], c_byp[32], salt_b[8] = {1,2,3,4,5,6,7,8}, info_b[4] = {'r','2','b','p'};
        uint8_t derived[64], init_psb[256], fin_psb[256];
        struct HuksBlob hbb = { h_byp, sizeof(h_byp) }, cbb = { c_byp, sizeof(c_byp) };
        struct HuksBlob empty_in = { NULL, 0u }, dout = { derived, sizeof(derived) };
        ps_item_t init_v[2] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY),
        };
        struct HuksParamSet init_vps = { init_psb, build_ps(init_psb, sizeof(init_psb), init_v, 2u) };
        CHECK(h->Init(h, &kunb, &init_vps, &hbb, &cbb) == HKS_SUCCESS,
              "T5H: Init auth-gated key with purpose=VERIFY");
        ps_item_t fin_hkdf[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_SALT, salt_b, sizeof(salt_b)),
            pi_bytes(HKS_TAG_INFO, info_b, sizeof(info_b)),
        };
        struct HuksParamSet fin_hps = { fin_psb, build_ps(fin_psb, sizeof(fin_psb), fin_hkdf, 5u) };
        CHECK(h->Finish(h, &hbb, &fin_hps, &empty_in, &dout) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T5H: unauth VERIFY+HKDF FINISH bypass strictly blocked (-62)");

        /* Same attack with PBKDF2 */
        hbb.dataLen = sizeof(h_byp); cbb.dataLen = sizeof(c_byp);
        CHECK(h->Init(h, &kunb, &init_vps, &hbb, &cbb) == HKS_SUCCESS,
              "T5H: Init auth-gated key for PBKDF2 bypass test");
        ps_item_t fin_pbkdf[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_PBKDF2),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_u32(HKS_TAG_ITERATION, 1000u),
            pi_bytes(HKS_TAG_SALT, salt_b, sizeof(salt_b)),
        };
        struct HuksParamSet fin_pps = { fin_psb, build_ps(fin_psb, sizeof(fin_psb), fin_pbkdf, 5u) };
        dout.dataLen = sizeof(derived);
        CHECK(h->Finish(h, &hbb, &fin_pps, &empty_in, &dout) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T5H: unauth VERIFY+PBKDF2 FINISH bypass strictly blocked (-62)");
    }
}

/* T6: hmac.key lifecycle (missing -> delayed create -> rotate -> bad perms/symlink/size -> zero diag leak) */
static void test_t6_hmac_key_lifecycle_and_zero_leak(struct IHuks *h, const char *td, const char *stdir)
{
    atomic_store(&g_mock_now_ms, 3000000ULL);
    uint8_t key[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_hkey_life", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NONE, true, 60u, false, 0u, 0ULL, NULL, NULL, 0u,
                            key, sizeof(key), &klen) == HKS_SUCCESS, "T6: gen lifecycle key");
    struct HuksBlob kb = { key, klen };

    char kpath[320], ksym[320];
    snprintf(kpath, sizeof(kpath), "%s/life_hmac.key", td);
    snprintf(ksym, sizeof(ksym), "%s/life_hmac_sym.key", td);
    (void)unlink(kpath);
    (void)unlink(ksym);
    dijun_crypto_set_userauth_hmac_key_path(kpath);

    uint8_t k1[32], k2[32], zeros[32];
    memset(zeros, 0, sizeof(zeros));
    for (int i = 0; i < 32; ++i) {
        k1[i] = (uint8_t)(0xA1u + i);
        k2[i] = (uint8_t)(0x42u + i);
    }

    uint8_t tok1[140], tok2[140], iv[12] = { 2,2,2,2,2,2,2,2,2,2,2,2 }, msg[16] = "key-life-check!", ct[64], psb[512];
    mint_djtk_token(tok1, k1, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 11ULL, 22ULL, NULL, 0u);
    mint_djtk_token(tok2, k2, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                    DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 11ULL, 22ULL, NULL, 0u);
    struct HuksBlob inb = { msg, 16u }, outb = { ct, sizeof(ct) };
    ps_item_t items[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
        pi_bytes(HKS_TAG_AUTH_TOKEN, tok1, 140u),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), items, 5u) };

    /* 6A) Missing hmac.key -> Fail-Closed -62 */
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6A: missing hmac.key fails closed (-62)");

    /* 6B) Delayed creation (0640) -> hot-loads and PASSES */
    CHECK(write_raw_file(kpath, k1, 32u, 0640) == 0, "T6B: create 0640 hmac.key");
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_SUCCESS,
          "T6B: delayed 0640 hmac.key hot-loads and passes");

    /* 6C) Atomic rotation to k2 -> old tok1 fails, new tok2 passes */
    CHECK(write_raw_file(kpath, k2, 32u, 0640) == 0, "T6C: rotate hmac.key -> k2");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6C: rotated key rejects old tok1");
    items[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok2, 140u);
    ps.dataLen = build_ps(psb, sizeof(psb), items, 5u);
    outb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_SUCCESS,
          "T6C: rotated key accepts new tok2");

    /* 6D) World-readable 0644, group-writable 0660, truncated 31B, all-zero 32B, symlink -> ALL Fail-Closed */
    CHECK(chmod(kpath, 0644) == 0, "T6D: chmod 0644");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: world-readable 0644 hmac.key rejected");
    CHECK(chmod(kpath, 0660) == 0, "T6D: chmod 0660");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: group-writable 0660 hmac.key rejected");
    CHECK(chmod(kpath, 0750) == 0, "T6D: chmod 0750 (exec bits)");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: executable 0750 hmac.key rejected");
    CHECK(chmod(kpath, 02640) == 0, "T6D: chmod 02640 (sgid bit)");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: sgid 02640 hmac.key rejected");
    CHECK(write_raw_file(kpath, k2, 31u, 0640) == 0, "T6D: write 31B truncated key");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: truncated 31B hmac.key rejected");
    CHECK(write_raw_file(kpath, zeros, 32u, 0640) == 0, "T6D: write all-zero key");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: all-zero 32B hmac.key rejected");
    CHECK(write_raw_file(kpath, k2, 32u, 0640) == 0, "T6D: restore valid k2");
    CHECK(symlink(kpath, ksym) == 0, "T6D: create symlink to kpath");
    dijun_crypto_set_userauth_hmac_key_path(ksym);
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: symlink hmac.key rejected (O_NOFOLLOW)");
    dijun_crypto_set_userauth_hmac_key_path(kpath);
    CHECK(unlink(kpath) == 0, "T6D: remove hmac.key after cache");
    CHECK(h->Encrypt(h, &kb, &ps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
          "T6D: unlinked hmac.key invalidates cache Fail-Closed");

    /* 6E) Zero key byte leakage in sec_bridge_diag.log (neither raw nor hex) */
    char dpath[384], hex1[65], hex2[65];
    snprintf(dpath, sizeof(dpath), "%s/sec_bridge_diag.log", stdir);
    bytes_to_hex(k1, 32u, hex1);
    bytes_to_hex(k2, 32u, hex2);
    int dfd = open(dpath, O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) {
        char dbuf[65536];
        ssize_t n = read(dfd, dbuf, sizeof(dbuf) - 1u);
        close(dfd);
        if (n > 0) {
            dbuf[n] = '\0';
            CHECK(strstr(dbuf, hex1) == NULL && strstr(dbuf, hex2) == NULL,
                  "T6E: zero hmac.key hex leakage in diag log");
            CHECK(memmem(dbuf, (size_t)n, k1, 32u) == NULL && memmem(dbuf, (size_t)n, k2, 32u) == NULL,
                  "T6E: zero raw hmac.key byte leakage in diag log");
        }
    }
    (void)unlink(ksym);
}

struct tsan_arg {
    struct IHuks *h;
    const uint8_t *key;
    uint32_t klen;
    const uint8_t *hkey;
    int tid;
    int errs;
};

static void *tsan_worker(void *p)
{
    struct tsan_arg *a = (struct tsan_arg *)p;
    struct HuksBlob kb = { (uint8_t *)a->key, a->klen };
    uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,(uint8_t)a->tid, 0 };
    uint8_t msg[16] = "tsan-djtk-conc!";
    uint8_t psb[512], fpsb[512], ct[64], hbuf[8], chal[32], tok[140];
    ps_item_t ei[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12u),
    };
    struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4u) };
    struct HuksBlob inb = { msg, 16u };

    for (int iter = 0; iter < 24; ++iter) {
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, cb = { chal, sizeof(chal) };
        if (a->h->Init(a->h, &kb, &eps, &hb, &cb) != HKS_SUCCESS || cb.dataLen != 32u) {
            a->errs++; break;
        }
        mint_djtk_token(tok, a->hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), 0xAAAULL, 0xBBBULL, chal, 32u);
        bool expect_fail = ((iter & 1) != 0);
        if (expect_fail) tok[120] ^= 0x04u;
        ps_item_t efi[5] = { ei[0], ei[1], ei[2], ei[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
        struct HuksParamSet efps = { fpsb, build_ps(fpsb, sizeof(fpsb), efi, 5u) };
        struct HuksBlob outb = { ct, sizeof(ct) };
        int32_t rc = a->h->Finish(a->h, &hb, &efps, &inb, &outb);
        if (expect_fail ? (rc != HKS_ERROR_KEY_USER_NOT_AUTHENTICATED) : (rc != HKS_SUCCESS)) {
            a->errs++; break;
        }
    }
    return NULL;
}

static void test_t7_tsan_concurrent(struct IHuks *h, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 4000000ULL);
    uint8_t key[512];
    uint32_t klen = 0u;
    CHECK(gen_auth_key_full(h, "djtk_tsan_key", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                            HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                            true, HKS_CHALLENGE_TYPE_NORMAL, true, 60u,
                            false, 0u, 0xAAAULL, NULL, NULL, 0u,
                            key, sizeof(key), &klen) == HKS_SUCCESS, "T7: gen TSan key");
    pthread_t th[4];
    struct tsan_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].h = h;
        args[i].key = key;
        args[i].klen = klen;
        args[i].hkey = hkey;
        args[i].tid = i;
        args[i].errs = 0;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "T7: spawn worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
        CHECK(args[i].errs == 0, "T7: concurrent worker zero errors");
    }
    CHECK(dijun_km_active_session_count() == 0u, "T7: zero leaked sessions");
}

/* T8: Independent R2 deep adversarial regressions (API 26 raw hex tags, enrolledId HksUserAuthType domain,
 * outer reserved[2..11] injection tamper, unspecified challenge, upper-16-bit authType, keygen CHALLENGE_POS,
 * KEY_AUTH_PURPOSE selective gating + pivot blocking, UPDATE failed-auth state preservation). */
static void test_t8_r2_adversarial_regressions(struct IHuks *h, const char *stdir, const uint8_t hkey[32])
{
    atomic_store(&g_mock_now_ms, 5000000ULL);
    const uint64_t suid = 0x2026120700000100ULL;
    const uint64_t eid_pin = 0x9900000000000004ULL;
    const uint64_t eid_fp  = 0x9900000000000001ULL;
    const size_t hdr_off = 8u + 10u * sizeof(struct HksParam);
    uint8_t iv[12] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC };
    uint8_t msg[24] = "R2-adversarial-payload!";
    struct HuksBlob inb = { msg, sizeof(msg) };
    uint8_t ct[128], dec[128], psb[1024], fpsb[1024], tok[140], hbuf[8], chal[32];
    struct HuksBlob outb = { ct, sizeof(ct) }, decb = { dec, sizeof(dec) };
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, cb = { chal, sizeof(chal) };

    /* T8A) Raw API 26 wire hex tags (zero enum aliases!) verified against libhuks.z.so & libhuks_service.z.so:
     *   0x20000130 = USER_AUTH_TYPE, 0x20000131 = AUTH_TIMEOUT, 0x50000132 = AUTH_TOKEN,
     *   0x20000133 = KEY_AUTH_ACCESS_TYPE, 0x20000135 = CHALLENGE_TYPE, 0x20000136 = CHALLENGE_POS,
     *   0x20000137 = KEY_AUTH_PURPOSE, 0x5000271e = ENROLL_ID_INFO, 0x5000271f = SECURE_UID.
     * Prior scrambled enum misread 0x20000133=2 (INVALID_NEW_BIO_ENROLL) as CHALLENGE_TYPE=NONE! */
    {
        uint8_t suid_le[8], enr_raw[4u + 2u * 12u], k_raw[512];
        wr_le64(suid_le, suid);
        wr_le32(enr_raw, 2u);
        wr_le32(enr_raw + 4u, 4u); /* HKS_USER_AUTH_TYPE_PIN */
        wr_le64(enr_raw + 8u, eid_pin);
        wr_le32(enr_raw + 16u, 1u); /* HKS_USER_AUTH_TYPE_FINGERPRINT */
        wr_le64(enr_raw + 20u, eid_fp);
        ps_item_t gi[11] = {
            pi_u32(0x20000001u, 20u), /* AES */
            pi_u32(0x20000003u, 256u),
            pi_u32(0x20000002u, 3u),  /* ENCRYPT | DECRYPT */
            pi_u32(0x20000006u, 32u), /* GCM */
            pi_u32(0x20000005u, 0u),  /* PADDING_NONE */
            pi_u32(0x20000130u, 5u),  /* USER_AUTH_TYPE = FP(1) | PIN(4) */
            pi_u32(0x20000131u, 12u), /* AUTH_TIMEOUT = 12s */
            pi_u32(0x20000133u, 2u),  /* KEY_AUTH_ACCESS_TYPE = INVALID_NEW_BIO_ENROLL */
            pi_u32(0x20000135u, 0u),  /* CHALLENGE_TYPE = NORMAL */
            pi_bytes(0x5000271fu, suid_le, 8u),
            pi_bytes(0x5000271eu, enr_raw, sizeof(enr_raw)),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi, 11u) };
        struct HuksBlob ka = { (uint8_t *)"r2_raw_hex_tags", 15u }, ki = { NULL, 0 }, ko = { k_raw, sizeof(k_raw) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_SUCCESS && ko.dataLen > 0u,
              "T8A: GenerateKey with raw API 26 hex tags succeeds");
        ps_item_t oi[4] = {
            pi_u32(0x20000001u, 20u), pi_u32(0x20000002u, 1u),
            pi_u32(0x20000006u, 32u), pi_bytes(0x50000009u, iv, 12u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 4u) };
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &ops, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u,
              "T8A: raw hex 0x20000133=2 does NOT downgrade 0x20000135=0 NORMAL (returns 32B challenge)");
        /* Mint real FP token (UserAuth::AuthType=4 -> maps to HksUserAuthType=1) and verify 12s TTL */
        uint64_t t0 = test_clock_ms();
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, suid, eid_fp, chal, 32u);
        ps_item_t fi[5] = { oi[0], oi[1], oi[2], oi[3], pi_bytes(0x50000132u, tok, 140u) };
        struct HuksParamSet fps = { fpsb, build_ps(fpsb, sizeof(fpsb), fi, 5u) };
        atomic_store(&g_mock_now_ms, t0 + 12001ULL);
        outb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb, &fps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8A: raw hex 0x20000131=12s TTL enforced (12001ms -> -62)");
        /* Fresh session within 12s succeeds with real FP token */
        atomic_store(&g_mock_now_ms, t0 + 5000ULL);
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &ops, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T8A: Init #2");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, suid, eid_fp, chal, 32u);
        fps.dataLen = build_ps(fpsb, sizeof(fpsb), fi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb, &fps, &inb, &outb) == HKS_SUCCESS,
              "T8A: raw hex API 26 FP token (ua=4 <-> hks=1) succeeds within 12s");
    }

    /* T8B) ENROLL_ID_INFO swapped enum negative test: storing raw UserAuth::AuthType (PIN=1 instead of
     * HksUserAuthType PIN=4) MUST reject PIN DJTK (hks=4) and reject FP DJTK (wrong eid)! */
    {
        const uint32_t wrong_et[1] = { DIJUN_UA_AUTH_TYPE_PIN }; /* raw 1 == HKS_USER_AUTH_TYPE_FINGERPRINT! */
        const uint64_t pin_eid[1]  = { eid_pin };
        uint8_t k_swap[512];
        uint32_t ks_len = 0u;
        CHECK(gen_auth_key_full(h, "r2_swap_enr", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                true, HKS_CHALLENGE_TYPE_NONE, true, 60u,
                                true, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL,
                                suid, wrong_et, pin_eid, 1u,
                                k_swap, sizeof(k_swap), &ks_len) == HKS_SUCCESS, "T8B: gen swapped-domain key");
        struct HuksBlob ksb = { k_swap, ks_len };
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, NULL, 0u);
        ps_item_t ei[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 5u) };
        CHECK(h->Encrypt(h, &ksb, &eps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8B: raw UserAuth::AuthType=1 in ENROLL_ID_INFO does NOT match PIN token (expects HksUserAuthType=4)");
    }

    /* T8C) Outer 352B keyblob mhdr.reserved[2..11] injection defense on default-policy key
     * (no explicit timeout, no explicit access_type, no explicit challenge_type) */
    {
        const uint32_t et_pin[1] = { HKS_USER_AUTH_TYPE_PIN };
        const uint64_t ei_pin[1] = { eid_pin };
        uint8_t k_def[512], k_poison[512];
        uint32_t kd_len = 0u;
        CHECK(gen_auth_key_full(h, "r2_def_policy", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                false, 0u, false, 0u, false, 0u,
                                suid, et_pin, ei_pin, 1u,
                                k_def, sizeof(k_def), &kd_len) == HKS_SUCCESS, "T8C: gen default-policy key");
        memcpy(k_poison, k_def, kd_len);
        struct dijun_mthw_hdr mh;
        memcpy(&mh, k_poison + hdr_off, sizeof(mh));
        mh.reserved[2] = (uint8_t)(HKS_CHALLENGE_TYPE_NONE + 1u); /* try downgrading NORMAL -> NONE */
        mh.reserved[3] = 0x27u; /* inject HAS_BINDING | HAS_TIMEOUT | HAS_ACCESS | HAS_CHAL_TYPE */
        uint32_t huge_ttl = 86400u, force_av = HKS_AUTH_ACCESS_ALWAYS_VALID;
        memcpy(mh.reserved + 4u, &huge_ttl, 4u);
        memcpy(mh.reserved + 8u, &force_av, 4u);
        memcpy(k_poison + hdr_off, &mh, sizeof(mh));
        struct HuksBlob kpb = { k_poison, kd_len };

        ps_item_t oi[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 4u) };
        /* 1) Poisoned reserved[2]=NONE+1 MUST NOT stop Init emitting 32B NORMAL challenge */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kpb, &ops, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u,
              "T8C: injected reserved[2]=NONE+1 cannot downgrade default NORMAL challenge");
        /* 2) Poisoned reserved[8..11]=ALWAYS_VALID MUST NOT bypass enrolledId check */
        uint64_t t0 = test_clock_ms();
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, suid, eid_pin ^ 0x1234ULL, chal, 32u);
        ps_item_t fi[5] = { oi[0], oi[1], oi[2], oi[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
        struct HuksParamSet fps = { fpsb, build_ps(fpsb, sizeof(fpsb), fi, 5u) };
        CHECK(h->Finish(h, &hb, &fps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8C: injected ALWAYS_VALID in outer reserved cannot bypass enrolledId");
        /* 3) Poisoned reserved[4..7]=86400s MUST NOT widen default 300s TTL */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kpb, &ops, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u, "T8C: Init #2");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, suid, eid_pin, chal, 32u);
        fps.dataLen = build_ps(fpsb, sizeof(fpsb), fi, 5u);
        atomic_store(&g_mock_now_ms, t0 + 300001ULL);
        CHECK(h->Finish(h, &hb, &fps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8C: injected 86400s TTL in outer reserved cannot widen 300s default TTL");
        /* 4) T8D: Unspecified challenge_type rejects 1-stage Encrypt, INIT(auth_token), & INIT(NONE) */
        atomic_store(&g_mock_now_ms, t0);
        struct HuksBlob kdb = { k_def, kd_len };
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, suid, eid_pin, NULL, 0u);
        fps.dataLen = build_ps(fpsb, sizeof(fpsb), fi, 5u);
        CHECK(h->Encrypt(h, &kdb, &fps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8D: unspecified challenge_type blocks challenge-less 1-stage Encrypt (-62)");
        CHECK(h->Encrypt(h, &kpb, &fps, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8D: poisoned reserved[2]=NONE+1 blocks 1-stage Encrypt (-62)");
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kdb, &fps, &hb, &cb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8D: unspecified challenge_type blocks INIT pre-auth token (-62)");
        ps_item_t oi_none[5] = { oi[0], oi[1], oi[2], oi[3], pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE) };
        struct HuksParamSet ops_none = { fpsb, build_ps(fpsb, sizeof(fpsb), oi_none, 5u) };
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kdb, &ops_none, &hb, &cb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8D: INIT cannot downgrade unspecified challenge_type to NONE (-62)");
        /* 5) Delete .auth AND zero ALL reserved[2..11] -> STILL Fail-Closed (-62) everywhere! */
        uint8_t xref[32];
        char hx[65], ap[384];
        extract_ext_ref_from_outer(k_def, xref);
        bytes_to_hex(xref, 32u, hx);
        snprintf(ap, sizeof(ap), "%s/keys/%s.auth", stdir, hx);
        CHECK(unlink(ap) == 0, "T8C: unlink .auth");
        memset(mh.reserved + 2u, 0, 10u);
        memcpy(k_poison + hdr_off, &mh, sizeof(mh));
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &kpb, &ops, &hb, &cb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8C: deleted .auth + zeroed reserved[2..11] STILL rejected on Init (-62)");
        uint8_t upg_out[512];
        struct HuksBlob uob = { upg_out, sizeof(upg_out) };
        CHECK(h->UpgradeKey(h, &kpb, &ops, &uob) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8C: deleted .auth + zeroed reserved[2..11] STILL rejected on UpgradeKey (-62)");
    }

    /* T8D2) Reject upper-16-bit HKS_TAG_USER_AUTH_TYPE (no silent downgrade to no-auth),
     * invalid ACCESS_TYPE, invalid CHALLENGE_POS, and invalid KEY_AUTH_PURPOSE */
    {
        uint8_t ktmp[512];
        uint32_t ktlen = 0u;
        CHECK(gen_auth_key_full(h, "r2_hi_ua_only", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, 0x00010000u,
                                false, 0u, false, 0u, false, 0u, 0ULL, NULL, NULL, 0u,
                                ktmp, sizeof(ktmp), &ktlen) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: USER_AUTH_TYPE=0x00010000 rejected (prevents truncation to no-auth)");
        CHECK(gen_auth_key_full(h, "r2_hi_ua_mix", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, 0x00010004u,
                                false, 0u, false, 0u, false, 0u, 0ULL, NULL, NULL, 0u,
                                ktmp, sizeof(ktmp), &ktlen) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: USER_AUTH_TYPE=0x00010004 rejected");
        CHECK(gen_auth_key_full(h, "r2_bad_acc0", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                false, 0u, false, 0u, true, 0u, 0ULL, NULL, NULL, 0u,
                                ktmp, sizeof(ktmp), &ktlen) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: explicit ACCESS_TYPE=0 rejected");
        CHECK(gen_auth_key_full(h, "r2_bad_acc5", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                false, 0u, false, 0u, true, 5u, 0ULL, NULL, NULL, 0u,
                                ktmp, sizeof(ktmp), &ktlen) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: conflicting ALWAYS_VALID|INVALID_CLEAR_PASSWORD (5) rejected");
        ps_item_t bad_cp[7] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT), pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_CUSTOM),
            pi_u32(HKS_TAG_CHALLENGE_POS, 4u),
        };
        struct HuksParamSet bps = { psb, build_ps(psb, sizeof(psb), bad_cp, 7u) };
        struct HuksBlob ka = { (uint8_t *)"r2_bad_cp", 9u }, ki = { NULL, 0 }, ko = { ktmp, sizeof(ktmp) };
        CHECK(h->GenerateKey(h, &ka, &bps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: keygen CHALLENGE_POS=4 rejected");
        bad_cp[6] = pi_u32(HKS_TAG_KEY_AUTH_PURPOSE, HKS_KEY_PURPOSE_SIGN);
        bps.dataLen = build_ps(psb, sizeof(psb), bad_cp, 7u);
        ko.dataLen = sizeof(ktmp);
        CHECK(h->GenerateKey(h, &ka, &bps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T8D2: KEY_AUTH_PURPOSE outside key purpose rejected");
    }

    /* T8E) Keygen-bound HKS_TAG_CHALLENGE_POS (pos=2) persisted across Init & UpgradeKey */
    {
        uint8_t k_cp2[512], k_cp2_upg[512];
        ps_item_t gi[7] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT), pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_CUSTOM),
            pi_u32(HKS_TAG_CHALLENGE_POS, 2u),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi, 7u) };
        struct HuksBlob ka = { (uint8_t *)"r2_kg_cpos2", 11u }, ki = { NULL, 0 }, ko = { k_cp2, sizeof(k_cp2) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_SUCCESS, "T8E: gen CUSTOM pos=2 key");
        struct HuksBlob ku = { k_cp2_upg, sizeof(k_cp2_upg) };
        ps_item_t ui[1] = { pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES) };
        struct HuksParamSet ups = { fpsb, build_ps(fpsb, sizeof(fpsb), ui, 1u) };
        CHECK(h->UpgradeKey(h, &ko, &ups, &ku) == HKS_SUCCESS, "T8E: UpgradeKey preserves keygen pos=2");
        /* Conflicting Init pos=1 rejected (-3) */
        ps_item_t ci_bad[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_u32(HKS_TAG_CHALLENGE_POS, 1u),
        };
        struct HuksParamSet cps_bad = { psb, build_ps(psb, sizeof(psb), ci_bad, 5u) };
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ku, &cps_bad, &hb, &cb) == HKS_ERROR_INVALID_ARGUMENT,
              "T8E: conflicting Init CHALLENGE_POS=1 vs keygen pos=2 rejected (-3)");
        /* Init omitting CHALLENGE_POS inherits keygen pos=2 -> checks bytes [16..24) */
        struct HuksParamSet cps_omit = { psb, build_ps(psb, sizeof(psb), ci_bad, 4u) };
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ku, &cps_omit, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 8u,
              "T8E: Init omitting CHALLENGE_POS emits 8B CUSTOM challenge");
        uint8_t comp32[32];
        memset(comp32, 0x33, sizeof(comp32));
        memcpy(comp32 + 16u, chal, 8u);
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, test_clock_ms(), suid, eid_pin, comp32, 32u);
        ps_item_t fi[5] = { ci_bad[0], ci_bad[1], ci_bad[2], ci_bad[3], pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
        struct HuksParamSet fps = { fpsb, build_ps(fpsb, sizeof(fpsb), fi, 5u) };
        outb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb, &fps, &inb, &outb) == HKS_SUCCESS,
              "T8E: inherited keygen CHALLENGE_POS=2 matches token slice [16..24)");
    }

    /* T8F) Keygen-bound HKS_TAG_KEY_AUTH_PURPOSE = DECRYPT on AES-256-GCM (ENCRYPT|DECRYPT)
     * + failed UPDATE auth preserves original session IV */
    {
        uint8_t k_ap[512];
        ps_item_t gi[7] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_FINGERPRINT),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL),
            pi_u32(HKS_TAG_KEY_AUTH_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi, 7u) };
        struct HuksBlob ka = { (uint8_t *)"r2_auth_purp_dec", 16u }, ki = { NULL, 0 }, ko = { k_ap, sizeof(k_ap) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_SUCCESS, "T8F: gen KEY_AUTH_PURPOSE=DECRYPT key");
        ps_item_t ei[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        ps_item_t di[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4u) };
        struct HuksParamSet dps = { fpsb, build_ps(fpsb, sizeof(fpsb), di, 4u) };
        /* 1-stage ENCRYPT exempt without token */
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &eps, &inb, &outb) == HKS_SUCCESS && outb.dataLen == sizeof(msg) + 16u,
              "T8F: 1-stage ENCRYPT succeeds without token when KEY_AUTH_PURPOSE=DECRYPT");
        /* 1-stage DECRYPT blocked without token */
        decb.dataLen = sizeof(dec);
        CHECK(h->Decrypt(h, &ko, &dps, &outb, &decb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8F: 1-stage DECRYPT blocked without token (-62)");
        /* 3-stage streaming ENCRYPT exempt without token (0B Init challenge) */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 0u,
              "T8F: 3-stage ENCRYPT Init emits 0B challenge (exempt)");
        uint8_t sct[128], ubuf[64];
        struct HuksBlob sin1 = { msg, 12u }, sin2 = { msg + 12u, sizeof(msg) - 12u };
        struct HuksBlob uout = { ubuf, sizeof(ubuf) }, fout = { sct, sizeof(sct) };
        CHECK(h->Update(h, &hb, &eps, &sin1, &uout) == HKS_SUCCESS && uout.dataLen == 12u,
              "T8F: exempt ENCRYPT Update streams cleanly");
        CHECK(h->Finish(h, &hb, &eps, &sin2, &fout) == HKS_SUCCESS && uout.dataLen + fout.dataLen == sizeof(msg) + 16u,
              "T8F: exempt ENCRYPT Finish succeeds without token");
        /* Purpose pivot attack: Init(ENCRYPT) -> Update(DECRYPT) -> Finish MUST Fail-Closed (-62)! */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &eps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 0u, "T8F: pivot Init(ENCRYPT)");
        uout.dataLen = sizeof(ubuf);
        CHECK(h->Update(h, &hb, &dps, &outb, &uout) == HKS_SUCCESS && uout.dataLen == 0u,
              "T8F: pivoted Update(DECRYPT) must NOT stream");
        struct HuksBlob empty_b = { NULL, 0u };
        decb.dataLen = sizeof(dec);
        CHECK(h->Finish(h, &hb, &dps, &empty_b, &decb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8F: pivoted Init(ENCRYPT)->Finish(DECRYPT) strictly blocked (-62)");
        /* Pivot attack 2: Init(ENCRYPT) -> Update(VERIFY) -> Finish(HKDF) MUST Fail-Closed (-62)! */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &eps, &hb, &cb) == HKS_SUCCESS, "T8F: pivot2 Init(ENCRYPT)");
        uint8_t vbuf[128], kbuf[512], salt[8] = {1,2,3,4,5,6,7,8};
        ps_item_t vi[1] = { pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY) };
        struct HuksParamSet vps = { vbuf, build_ps(vbuf, sizeof(vbuf), vi, 1u) };
        uout.dataLen = sizeof(ubuf);
        CHECK(h->Update(h, &hb, &vps, &empty_b, &uout) == HKS_SUCCESS, "T8F: pivot2 Update(VERIFY)");
        ps_item_t hi[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF), pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u), pi_bytes(HKS_TAG_SALT, salt, sizeof(salt)),
        };
        struct HuksParamSet hps = { kbuf, build_ps(kbuf, sizeof(kbuf), hi, 4u) };
        decb.dataLen = sizeof(dec);
        CHECK(h->Finish(h, &hb, &hps, &empty_b, &decb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8F: pivoted Init(ENCRYPT)->VERIFY->HKDF strictly blocked (-62)");
        /* Legitimate 3-stage DECRYPT + failed UPDATE auth leaves original session IV uncorrupted */
        hb.dataLen = sizeof(hbuf); cb.dataLen = sizeof(chal);
        CHECK(h->Init(h, &ko, &dps, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u,
              "T8F: DECRYPT Init emits 32B NORMAL challenge");
        uint8_t bad_iv[12] = { 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF };
        uint8_t bad_tok[140];
        mint_djtk_token(bad_tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, test_clock_ms(), suid, eid_fp, chal, 32u);
        bad_tok[110] ^= 0x01u;
        ps_item_t bui[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, bad_iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, bad_tok, 140u),
        };
        struct HuksParamSet bups = { kbuf, build_ps(kbuf, sizeof(kbuf), bui, 5u) };
        CHECK(bups.dataLen > 0u, "T8F: bad_tok+bad_iv ParamSet serialized cleanly");
        CHECK(h->Update(h, &hb, &bups, &outb, &uout) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8F: failed Update with bad_tok + bad_iv rejected (-62)");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, test_clock_ms(), suid, eid_fp, chal, 32u);
        ps_item_t dfi[1] = { pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u) };
        struct HuksParamSet dfps = { kbuf, build_ps(kbuf, sizeof(kbuf), dfi, 1u) };
        decb.dataLen = sizeof(dec);
        CHECK(h->Finish(h, &hb, &dfps, &outb, &decb) == HKS_SUCCESS &&
              decb.dataLen == sizeof(msg) && memcmp(dec, msg, sizeof(msg)) == 0,
              "T8F: subsequent Finish succeeds with preserved original IV (failed Update did not corrupt session)");
    }

    /* T8G: Exact storage_daemon EL2/EL3/EL4 v1.2 Branch-1 raw hex wire flow (13 params ONLY):
     * 0x2000272f=3 (HKS_TAG_USER_AUTH_TYPE_ATL=ATL3), 0x20000133=4 (ALWAYS_VALID),
     * 0x20000135=2 (CHALLENGE_NONE), 0x1000013d=100 (SPECIFIC_USER_ID),
     * 0x20000131=30 (AUTH_TIMEOUT=30s) — NO 0x20000130 (HKS_TAG_USER_AUTH_TYPE) sent!
     * Verified via storage_daemon HuksMaster::GenerateKey @ 0x1d9df0..0x1da08c. */
    {
        static const uint8_t k_proc_root[4] = { 0, 0, 0, 0 };
        uint8_t sd_key[1024], sd_ps[1024], sd_ps2[1024];
        uint8_t n64[64], a64[64], fkey[64], sct[128], spt[128];
        for (uint32_t i = 0u; i < 64u; ++i) {
            n64[i] = (uint8_t)(0x10u + i);
            a64[i] = (uint8_t)(0x80u ^ i);
            fkey[i] = (uint8_t)(0xA5u ^ (i * 3u));
        }
        ps_item_t sgi13[13] = {
            pi_u32(HKS_TAG_KEY_GENERATE_TYPE, 0u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_PROCESS_NAME, k_proc_root, 4u),
            pi_u32(0x2000272fu, 3u),
            pi_u32(0x20000133u, 4u),
            pi_u32(0x20000135u, 2u),
            pi_u32(0x1000013du, 100u),
            pi_u32(0x20000131u, 30u),
        };
        struct HuksParamSet sgps = { sd_ps, build_ps(sd_ps, sizeof(sd_ps), sgi13, 13u) };
        struct HuksBlob ska = { (uint8_t *)"r2_sd_el2_atl3", 14u }, ski = { NULL, 0 }, sko = { sd_key, sizeof(sd_key) };
        CHECK(sgps.dataLen > 0u && h->GenerateKey(h, &ska, &sgps, &ski, &sko) == HKS_SUCCESS,
              "T8G: storage_daemon exact 13-param EL2/v1.2 (ATL-only, no 0x20000130) GenerateKey succeeds");

        /* Real 140B DJTK PIN token (CHALLENGE_TYPE_NONE) reused across 3-stage Encrypt & Decrypt */
        uint64_t t_sd = test_clock_ms();
        uint8_t zero_chal[32] = {0};
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t_sd, suid + 999u, eid_pin + 999u, zero_chal, 32u);
        ps_item_t sei[12] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(0x20000135u, 2u),
            pi_bytes(HKS_TAG_PROCESS_NAME, k_proc_root, 4u),
            pi_u32(0x2000272fu, 3u),
            pi_u32(0x20000133u, 4u),
            pi_u32(0x1000013du, 100u),
            pi_bytes(HKS_TAG_NONCE, n64, 64u),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, a64, 64u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet seps = { sd_ps, build_ps(sd_ps, sizeof(sd_ps), sei, 12u) };
        uint8_t shbuf[8] = {0}, stbuf[32] = {0}, su_out[128];
        struct HuksBlob shb = { shbuf, sizeof(shbuf) }, stb = { stbuf, sizeof(stbuf) };
        CHECK(seps.dataLen > 0u && h->Init(h, &sko, &seps, &shb, &stb) == HKS_SUCCESS && stb.dataLen == 0u,
              "T8G: storage_daemon Encrypt Init accepts reused NONE PIN DJTK token (0B challenge)");
        struct HuksBlob uin1 = { fkey, 32u }, uin2 = { fkey + 32u, 32u };
        struct HuksBlob uo1 = { su_out, sizeof(su_out) }, fo1 = { sct, sizeof(sct) };
        CHECK(h->Update(h, &shb, &seps, &uin1, &uo1) == HKS_SUCCESS, "T8G: storage_daemon Encrypt Update");
        CHECK(h->Finish(h, &shb, &seps, &uin2, &fo1) == HKS_SUCCESS && uo1.dataLen + fo1.dataLen == 80u,
              "T8G: storage_daemon Encrypt Finish produces 64B ct + 16B tag");
        uint8_t full_ct[80];
        if (uo1.dataLen > 0u) memcpy(full_ct, su_out, uo1.dataLen);
        memcpy(full_ct + uo1.dataLen, sct, fo1.dataLen);

        /* Decrypt reusing the exact same DJTK token + detached 16B AE_TAG within 30s TTL */
        ps_item_t sdi[13];
        memcpy(sdi, sei, sizeof(sei));
        sdi[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        sdi[12] = pi_bytes(HKS_TAG_AE_TAG, full_ct + 64u, 16u);
        struct HuksParamSet sdps = { sd_ps2, build_ps(sd_ps2, sizeof(sd_ps2), sdi, 13u) };
        shb.dataLen = sizeof(shbuf); stb.dataLen = sizeof(stbuf);
        CHECK(sdps.dataLen > 0u && h->Init(h, &sko, &sdps, &shb, &stb) == HKS_SUCCESS,
              "T8G: storage_daemon Decrypt Init reuses NONE PIN DJTK token within 30s TTL");
        struct HuksBlob din1 = { full_ct, 32u }, din2 = { full_ct + 32u, 32u };
        uo1.dataLen = sizeof(su_out);
        struct HuksBlob fo2 = { spt, sizeof(spt) };
        CHECK(h->Update(h, &shb, &sdps, &din1, &uo1) == HKS_SUCCESS, "T8G: storage_daemon Decrypt Update");
        CHECK(h->Finish(h, &shb, &sdps, &din2, &fo2) == HKS_SUCCESS && uo1.dataLen + fo2.dataLen == 64u,
              "T8G: storage_daemon Decrypt Finish recovers 64B");
        uint8_t full_pt[64];
        if (uo1.dataLen > 0u) memcpy(full_pt, su_out, uo1.dataLen);
        memcpy(full_pt + uo1.dataLen, spt, fo2.dataLen);
        CHECK(memcmp(full_pt, fkey, 64u) == 0, "T8G: storage_daemon recovered 64B fscrypt key matches verbatim");

        /* Legacy 69B fake all-0x5A hw_auth_token MUST be rejected Fail-Closed (-62) */
        struct dijun_hw_auth_token legacy_tok;
        memset(&legacy_tok, 0, sizeof(legacy_tok));
        legacy_tok.authenticator_type = 1u;
        memset(legacy_tok.hmac, 0x5Au, sizeof(legacy_tok.hmac));
        sdi[11] = pi_bytes(HKS_TAG_AUTH_TOKEN, (const uint8_t *)&legacy_tok, (uint32_t)sizeof(legacy_tok));
        sdps.dataLen = build_ps(sd_ps2, sizeof(sd_ps2), sdi, 13u);
        shb.dataLen = sizeof(shbuf); stb.dataLen = sizeof(stbuf);
        CHECK(h->Init(h, &sko, &sdps, &shb, &stb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8G: legacy 69B fake 0x5A hw_auth_token rejected Fail-Closed (-62)");

        /* Missing AUTH_TOKEN rejected Fail-Closed (-62) */
        sdi[11] = sdi[12];
        sdps.dataLen = build_ps(sd_ps2, sizeof(sd_ps2), sdi, 12u);
        shb.dataLen = sizeof(shbuf); stb.dataLen = sizeof(stbuf);
        CHECK(h->Init(h, &sko, &sdps, &shb, &stb) == HKS_SUCCESS, "T8G: missing token Init defers to Finish");
        struct HuksBlob din_all = { full_ct, 64u };
        fo2.dataLen = sizeof(spt);
        CHECK(h->Finish(h, &shb, &sdps, &din_all, &fo2) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8G: missing AUTH_TOKEN rejected at Finish (-62)");

        /* Raw 0x20000131=30 (AUTH_TIMEOUT=30s) expires at t_sd + 31s */
        atomic_store(&g_mock_now_ms, t_sd + 31000ULL);
        sdi[11] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u);
        sdi[12] = pi_bytes(HKS_TAG_AE_TAG, full_ct + 64u, 16u);
        sdps.dataLen = build_ps(sd_ps2, sizeof(sd_ps2), sdi, 13u);
        shb.dataLen = sizeof(shbuf); stb.dataLen = sizeof(stbuf);
        CHECK(h->Init(h, &sko, &sdps, &shb, &stb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T8G: raw 0x20000131=30 AUTH_TIMEOUT strictly expires token at +31s (-62)");
        atomic_store(&g_mock_now_ms, t_sd);
    }
}

static void test_t9_r3_adversarial_regressions(struct IHuks *h, const char *stdir, const uint8_t hkey[32])
{
    uint64_t t0 = 5000000ULL;
    atomic_store(&g_mock_now_ms, t0);
    uint8_t iv[12] = { 0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c };
    uint8_t msg[16] = "r3-adv-payload!";
    uint8_t ct[128], pt[128], psb[1024], psb2[1024], tok[140];
    struct HuksBlob inb = { msg, sizeof(msg) };

    /* T9A: R3-F1 ATL1..ATL4 enforcement on ATL-only (no 0x20000130) & mixed keys + UpgradeKey */
    {
        uint8_t k_atl3[512], k_atl3_upg[512], k_mix[512], k_bad[512];
        ps_item_t gi_atl3[9] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 3u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi_atl3, 9u) };
        struct HuksBlob ka = { (uint8_t *)"r3_atl3_only", 12u }, ki = { NULL, 0 }, ko = { k_atl3, sizeof(k_atl3) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_SUCCESS,
              "T9A: ATL-only (0x2000272f=3, no 0x20000130) keygen succeeds");

        /* Missing token on ATL-only key rejected (-62) */
        ps_item_t oi_notok[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
        };
        struct HuksParamSet ops_notok = { psb, build_ps(psb, sizeof(psb), oi_notok, 4u) };
        struct HuksBlob outb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &ko, &ops_notok, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: ATL-only key rejects missing auth token (-62)");

        /* ATL1 (10000) and ATL2 (20000) rejected on ATL3 key; ATL3 (30000) FP & ATL4 (40000) PIN pass */
        ps_item_t oi[6] = {
            oi_notok[0], oi_notok[1], oi_notok[2], oi_notok[3],
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
            pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 1u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 5u) };

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 10000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: ATL1 (10000) token rejected by ATL3 key (-62)");

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 20000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, 1001ULL, 2002ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: ATL2 (20000) token rejected by ATL3 key (-62)");

        /* Caller passing op ATL=1 MUST NOT weaken sealed ATL=3 */
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: op ATL=1 cannot weaken sealed ATL=3 key (-62)");

        /* FP ATL3 (30000) succeeds on ATL-only key (FP|FACE|PIN = 7) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 30000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, 1001ULL, 2002ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9A: FP ATL3 (30000) token unlocks ATL3-only key");

        /* Caller passing op ATL=4 tightens ATL=3 key (rejects ATL3, accepts ATL4) */
        oi[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 4u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: op ATL=4 tightens ATL3 key and rejects ATL3 token (-62)");

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9A: PIN ATL4 (40000) token satisfies tightened op ATL=4");

        /* Invalid op ATL=0 and ATL=5 rejected (-62) */
        oi[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: invalid op ATL=0 rejected (-62)");
        oi[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 5u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: invalid op ATL=5 rejected (-62)");

        /* Invalid keygen ATL=0 and ATL=5 rejected (-3) */
        gi_atl3[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 0u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi_atl3, 9u);
        struct HuksBlob kba = { (uint8_t *)"r3_atl_bad0", 11u }, kbo = { k_bad, sizeof(k_bad) };
        CHECK(h->GenerateKey(h, &kba, &gps, &ki, &kbo) == HKS_ERROR_INVALID_ARGUMENT,
              "T9A: keygen ATL=0 rejected (-3)");
        gi_atl3[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 5u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi_atl3, 9u);
        kbo.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &kba, &gps, &ki, &kbo) == HKS_ERROR_INVALID_ARGUMENT,
              "T9A: keygen ATL=5 rejected (-3)");

        /* UpgradeKey preserves sealed ATL=3 AND bound_user_id=100 */
        ps_item_t ui[1] = { pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES) };
        struct HuksParamSet ups = { psb2, build_ps(psb2, sizeof(psb2), ui, 1u) };
        struct HuksBlob ku = { k_atl3_upg, sizeof(k_atl3_upg) };
        CHECK(h->UpgradeKey(h, &ko, &ups, &ku) == HKS_SUCCESS,
              "T9A: UpgradeKey on ATL3+uid100 key succeeds");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 20000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ku, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: upgraded key still rejects ATL2 token (-62)");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 101, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ku, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: upgraded key still rejects cross-user uid=101 token (-62)");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 30000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ku, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9A: upgraded key accepts matching uid=100 ATL3 token");

        /* Combined USER_AUTH_TYPE=PIN(4) + ATL=3 enforces BOTH auth type and ATL */
        ps_item_t gi_mix[9] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 3u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
        };
        gps.dataLen = build_ps(psb, sizeof(psb), gi_mix, 9u);
        struct HuksBlob kma = { (uint8_t *)"r3_pin_atl3", 11u }, kmo = { k_mix, sizeof(k_mix) };
        CHECK(h->GenerateKey(h, &kma, &gps, &ki, &kmo) == HKS_SUCCESS, "T9A: gen PIN+ATL3 key");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, 1001ULL, 2002ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kmo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: PIN+ATL3 key rejects FP ATL4 token (-62)");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 20000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kmo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9A: PIN+ATL3 key rejects PIN ATL2 token (-62)");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 30000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 1001ULL, 2001ULL, NULL, 0u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kmo, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9A: PIN+ATL3 key accepts PIN ATL3 token");
    }

    /* T9B: R3-F2 Day-0 AddCredential/UpdateCredential PIN authMode=0 scoped allowlist */
    {
        uint8_t k_sd[512], k_sd_norm[512], k_app_pin[512];
        ps_item_t gi_sd[9] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 3u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi_sd, 9u) };
        struct HuksBlob ka1 = { (uint8_t *)"r3_oobe_sd", 10u }, ki = { NULL, 0 }, ksdo = { k_sd, sizeof(k_sd) };
        CHECK(h->GenerateKey(h, &ka1, &gps, &ki, &ksdo) == HKS_SUCCESS, "T9B: gen ATL3+NONE key");

        /* PIN authMode=0 (UpdateEnrollmentResult receipt) uid=100 succeeds on ATL3+NONE */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 3001ULL, 4001ULL, NULL, 0u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ps_item_t oi[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 5u) };
        struct HuksBlob outb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9B: Day-0 PIN authMode=0 receipt accepted for storage_daemon ATL3+NONE key");

        /* Cross-user uid=101 PIN authMode=0 receipt rejected (-62) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 101, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 3002ULL, 4002ULL, NULL, 0u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: cross-user uid=101 PIN authMode=0 rejected (-62)");

        /* FP & FACE authMode=0 enrollment receipts strictly rejected even on ATL3+NONE (-62) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, 3001ULL, 4003ULL, NULL, 0u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: FP authMode=0 receipt rejected on ATL3+NONE (-62)");

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_FACE, t0, 3001ULL, 4004ULL, NULL, 0u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: FACE authMode=0 receipt rejected on ATL3+NONE (-62)");

        /* Invalid authMode=2 and -1 rejected (-62) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 3001ULL, 4001ULL, NULL, 0u);
        wr_le32(tok + 20u, 2u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: PIN authMode=2 rejected (-62)");
        wr_le32(tok + 20u, 0xFFFFFFFFu);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &ksdo, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: PIN authMode=-1 rejected (-62)");

        /* ATL3 + NORMAL challenge key rejects PIN authMode=0 even with matching challenge */
        gi_sd[7] = pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL);
        gps.dataLen = build_ps(psb, sizeof(psb), gi_sd, 9u);
        struct HuksBlob ka2 = { (uint8_t *)"r3_atl3_norm", 12u }, kno = { k_sd_norm, sizeof(k_sd_norm) };
        CHECK(h->GenerateKey(h, &ka2, &gps, &ki, &kno) == HKS_SUCCESS, "T9B: gen ATL3+NORMAL key");
        uint8_t hbuf[8], chal[32];
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, cb = { chal, sizeof(chal) };
        struct HuksParamSet ops4 = { psb2, build_ps(psb2, sizeof(psb2), oi, 4u) };
        CHECK(h->Init(h, &kno, &ops4, &hb, &cb) == HKS_SUCCESS && cb.dataLen == 32u,
              "T9B: ATL3+NORMAL Init emits 32B challenge");
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 3001ULL, 4001ULL, chal, 32u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hb, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: ATL3+NORMAL rejects PIN authMode=0 even with matching challenge (-62)");

        /* Non-ATL application PIN + NONE key rejects PIN authMode=0 (-62) */
        uint32_t klen_app = 0u;
        CHECK(gen_auth_key_full(h, "r3_app_pin_none", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                true, HKS_CHALLENGE_TYPE_NONE, false, 0u,
                                true, HKS_AUTH_ACCESS_ALWAYS_VALID, 0ULL, NULL, NULL, 0u,
                                k_app_pin, sizeof(k_app_pin), &klen_app) == HKS_SUCCESS,
              "T9B: gen non-ATL PIN+NONE app key");
        struct HuksBlob kapp = { k_app_pin, klen_app };
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 3001ULL, 4001ULL, NULL, 0u);
        wr_le32(tok + 20u, 0u);
        resign_djtk_token(tok, hkey);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kapp, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9B: non-ATL PIN+NONE app key rejects PIN authMode=0 (-62)");
    }

    /* T9C: R3-F3 Cross-user tok_user_id isolation (SPECIFIC_USER_ID + FRONT_USER_ID) */
    {
        uint8_t k_av[512], k_bad[512];
        uint32_t kav_len = 0u;
        CHECK(gen_auth_key_full(h, "r3_av_front_uid", HKS_ALG_AES, 256u, HKS_KEY_PURPOSE_ENCRYPT,
                                HKS_MODE_GCM, HKS_DIGEST_NONE, HKS_USER_AUTH_TYPE_PIN,
                                true, HKS_CHALLENGE_TYPE_NONE, false, 0u,
                                true, HKS_AUTH_ACCESS_ALWAYS_VALID, 0ULL, NULL, NULL, 0u,
                                k_av, sizeof(k_av), &kav_len) == HKS_SUCCESS,
              "T9C: gen unbound ALWAYS_VALID key");
        struct HuksBlob kavb = { k_av, kav_len };
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 101, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 5001ULL, 6001ULL, NULL, 0u);
        ps_item_t oi[6] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
            pi_u32(HKS_TAG_FRONT_USER_ID, 100u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 6u) };
        struct HuksBlob outb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &kavb, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9C: FRONT_USER_ID=100 rejects uid=101 token on ALWAYS_VALID key (-62)");

        oi[5] = pi_u32(HKS_TAG_FRONT_USER_ID, 0xFFFFFFFFu);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kavb, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9C: negative op FRONT_USER_ID=-1 rejected (-62)");

        oi[5] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 0xFFFFFFFFu);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kavb, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9C: negative op SPECIFIC_USER_ID=-1 rejected (-62)");

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 5001ULL, 6001ULL, NULL, 0u);
        oi[5] = pi_u32(HKS_TAG_FRONT_USER_ID, 100u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kavb, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9C: FRONT_USER_ID=100 accepts uid=100 token");

        /* Negative / conflicting SPECIFIC_USER_ID & FRONT_USER_ID rejected at keygen (-3) */
        struct HuksBlob ki = { NULL, 0 }, ka = { (uint8_t *)"r3_bad_uid", 10u }, ko = { k_bad, sizeof(k_bad) };
        ps_item_t gi_bad[8] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT), pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_SPECIFIC_USER_ID, 0xFFFFFFFFu),
            pi_u32(HKS_TAG_FRONT_USER_ID, 101u),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi_bad, 7u) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9C: negative keygen SPECIFIC_USER_ID=-1 rejected (-3)");
        gi_bad[6] = pi_u32(HKS_TAG_FRONT_USER_ID, 0xFFFFFFFFu);
        gps.dataLen = build_ps(psb, sizeof(psb), gi_bad, 7u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9C: negative keygen FRONT_USER_ID=-1 rejected (-3)");
        gi_bad[6] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi_bad, 8u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9C: conflicting keygen SPECIFIC_USER_ID=100 vs FRONT_USER_ID=101 rejected (-3)");
    }

    /* T9D: R3-F4 ImportWrappedKey does not contaminate wrapping-key policy with new key's b[3] */
    {
        uint8_t k_wrap[512], k_imp[512];
        uint8_t su_w[8], en_w[16], su_n[8], en_n[16];
        wr_le64(su_w, 0xAA01ULL);
        wr_le32(en_w, 1u); wr_le32(en_w + 4u, HKS_USER_AUTH_TYPE_FINGERPRINT); wr_le64(en_w + 8u, 0xBB01ULL);
        wr_le64(su_n, 0xCC02ULL);
        wr_le32(en_n, 1u); wr_le32(en_n + 4u, HKS_USER_AUTH_TYPE_PIN); wr_le64(en_n + 8u, 0xDD02ULL);

        ps_item_t gi_w[12] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_UNWRAP),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_FINGERPRINT),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 300u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su_w, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en_w, 16u),
        };
        struct HuksParamSet gps_w = { psb, build_ps(psb, sizeof(psb), gi_w, 12u) };
        struct HuksBlob kwa = { (uint8_t *)"r3_wrap_fp", 10u }, ki = { NULL, 0 }, kwo = { k_wrap, sizeof(k_wrap) };
        CHECK(h->GenerateKey(h, &kwa, &gps_w, &ki, &kwo) == HKS_SUCCESS, "T9D: gen FP wrapping key");

        /* Encrypt raw 32B AES key material with wrapping key to form wrappedData */
        uint8_t raw_aes[32], w_aad[4] = { 'w','r','a','p' }, w_ct[64], wrapped[128];
        for (uint32_t i = 0u; i < 32u; ++i) raw_aes[i] = (uint8_t)(0x40u + i);
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 30000u,
                        DIJUN_UA_AUTH_TYPE_FINGERPRINT, t0, 0xAA01ULL, 0xBB01ULL, NULL, 0u);
        ps_item_t ei_w[6] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, w_aad, 4u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet eps_w = { psb, build_ps(psb, sizeof(psb), ei_w, 6u) };
        struct HuksBlob rbin = { raw_aes, 32u }, wctb = { w_ct, sizeof(w_ct) };
        CHECK(h->Encrypt(h, &kwo, &eps_w, &rbin, &wctb) == HKS_SUCCESS && wctb.dataLen == 48u,
              "T9D: wrap 32B AES key with FP wrapping key");
        memcpy(wrapped, iv, 12u);
        wr_le32(wrapped + 12u, 4u);
        memcpy(wrapped + 16u, w_aad, 4u);
        memcpy(wrapped + 20u, w_ct, 48u);
        struct HuksBlob wdata = { wrapped, 68u };

        /* Advance clock +60s: past NEW key's 10s timeout, well within WRAPPING key's 300s timeout! */
        atomic_store(&g_mock_now_ms, t0 + 60000ULL);
        ps_item_t ii_n[15] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 4u),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 10u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_u32(HKS_TAG_SPECIFIC_USER_ID, 101u),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su_n, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en_n, 16u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
            pi_u32(HKS_TAG_FRONT_USER_ID, 101u),
        };
        /* With mismatched FRONT_USER_ID=101 against uid=100 wrapping token -> rejected (-62) */
        struct HuksParamSet ips_bad = { psb, build_ps(psb, sizeof(psb), ii_n, 15u) };
        struct HuksBlob kio = { k_imp, sizeof(k_imp) };
        CHECK(h->ImportWrappedKey(h, &kwa, &kwo, &wdata, &ips_bad, &kio) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9D: ImportWrappedKey still enforces FRONT_USER_ID against wrapping token (-62)");

        /* Without FRONT_USER_ID, differing PIN/ATL4/10s/uid101/suid/eid in b[3] MUST NOT break FP unwrap */
        struct HuksParamSet ips_ok = { psb, build_ps(psb, sizeof(psb), ii_n, 14u) };
        kio.dataLen = sizeof(k_imp);
        CHECK(h->ImportWrappedKey(h, &kwa, &kwo, &wdata, &ips_ok, &kio) == HKS_SUCCESS,
              "T9D: ImportWrappedKey succeeds when new key policy (PIN/ATL4/10s/uid101) differs from FP wrapper");

        /* Newly imported key enforces its own PIN + ATL4 + 10s + uid=101 + suid=0xCC02 + eid=0xDD02 */
        uint64_t t1 = t0 + 60000ULL;
        ps_item_t oi_n[5] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
        };
        struct HuksParamSet ops_n = { psb, 0u };
        struct HuksBlob outb = { ct, sizeof(ct) };
        /* Wrapper's FP token rejected */
        ops_n.dataLen = build_ps(psb, sizeof(psb), oi_n, 5u);
        CHECK(h->Encrypt(h, &kio, &ops_n, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9D: imported PIN key rejects wrapper FP token (-62)");
        /* PIN ATL3 rejected (requires ATL4) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 101, 30000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t1, 0xCC02ULL, 0xDD02ULL, NULL, 0u);
        ops_n.dataLen = build_ps(psb, sizeof(psb), oi_n, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kio, &ops_n, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9D: imported ATL4 key rejects PIN ATL3 token (-62)");
        /* PIN ATL4 uid=100 rejected (requires uid=101) */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t1, 0xCC02ULL, 0xDD02ULL, NULL, 0u);
        ops_n.dataLen = build_ps(psb, sizeof(psb), oi_n, 5u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kio, &ops_n, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9D: imported uid=101 key rejects uid=100 token (-62)");
        /* Exact PIN ATL4 uid=101 suid=0xCC02 eid=0xDD02 passes at +5s, expires at +11s */
        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 101, 40000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t1, 0xCC02ULL, 0xDD02ULL, NULL, 0u);
        ops_n.dataLen = build_ps(psb, sizeof(psb), oi_n, 5u);
        atomic_store(&g_mock_now_ms, t1 + 5000ULL);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kio, &ops_n, &inb, &outb) == HKS_SUCCESS,
              "T9D: imported key accepts matching PIN ATL4 uid=101 token within 10s");
        atomic_store(&g_mock_now_ms, t1 + 11000ULL);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &kio, &ops_n, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9D: imported key enforces its own 10s timeout (-62)");
        atomic_store(&g_mock_now_ms, t0);
    }

    /* T9E: R3-F5 timeout=0, USER_AUTH_TYPE=0, NO_AUTH_REQUIRED conflict, duplicate tags,
     * op_meta.enrolled_cnt on ALWAYS_VALID, and .mthw fhdr.has_chal GCM AAD binding */
    {
        uint8_t k_bad[512], k_ok[512];
        struct HuksBlob ki = { NULL, 0 }, ka = { (uint8_t *)"r3_t9e", 6u }, ko = { k_bad, sizeof(k_bad) };
        ps_item_t gi[10] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT), pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 0u),
        };
        struct HuksParamSet gps = { psb, build_ps(psb, sizeof(psb), gi, 7u) };
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: keygen AUTH_TIMEOUT=0 rejected (-3)");

        gi[4] = pi_u32(HKS_TAG_USER_AUTH_TYPE, 0u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 6u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: keygen USER_AUTH_TYPE=0 rejected (-3)");

        gi[4] = pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN);
        gi[6] = pi_u32(HKS_TAG_NO_AUTH_REQUIRED, 1u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 7u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: keygen NO_AUTH_REQUIRED=true + USER_AUTH_TYPE rejected (-3)");

        gi[4] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 3u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 7u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: keygen NO_AUTH_REQUIRED=true + ATL rejected (-3)");

        /* Duplicate USER_AUTH_TYPE (4 then 0) attempting downgrade to no-auth rejected (-3) */
        gi[4] = pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN);
        gi[6] = pi_u32(HKS_TAG_USER_AUTH_TYPE, 0u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 7u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: duplicate conflicting USER_AUTH_TYPE (4 then 0) rejected (-3)");

        /* Duplicate conflicting AUTH_TIMEOUT (10 then 600) rejected (-3) */
        gi[6] = pi_u32(HKS_TAG_AUTH_TIMEOUT, 10u);
        gi[7] = pi_u32(HKS_TAG_AUTH_TIMEOUT, 600u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 8u);
        ko.dataLen = sizeof(k_bad);
        CHECK(h->GenerateKey(h, &ka, &gps, &ki, &ko) == HKS_ERROR_INVALID_ARGUMENT,
              "T9E: duplicate conflicting keygen AUTH_TIMEOUT rejected (-3)");

        /* Duplicate IDENTICAL SPECIFIC_USER_ID (100, 100) + ALWAYS_VALID accepted */
        gi[6] = pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID);
        gi[7] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u);
        gi[8] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u);
        gps.dataLen = build_ps(psb, sizeof(psb), gi, 9u);
        struct HuksBlob koka = { (uint8_t *)"r3_t9e_ok", 9u }, koko = { k_ok, sizeof(k_ok) };
        CHECK(h->GenerateKey(h, &koka, &gps, &ki, &koko) == HKS_SUCCESS,
              "T9E: duplicate identical SPECIFIC_USER_ID (100, 100) allowed");

        mint_djtk_token(tok, hkey, DIJUN_DJTK_MAGIC, 1u, 100, 30000u,
                        DIJUN_UA_AUTH_TYPE_PIN, t0, 7001ULL, 8001ULL, NULL, 0u);
        ps_item_t oi[8] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES), pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM), pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok, 140u),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 0u),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 600u),
        };
        struct HuksParamSet ops = { psb, build_ps(psb, sizeof(psb), oi, 6u) };
        struct HuksBlob outb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9E: op AUTH_TIMEOUT=0 rejected (-62)");

        /* Duplicate op AUTH_TIMEOUT (5 then 600) enforces strictest min=5s */
        oi[5] = pi_u32(HKS_TAG_AUTH_TIMEOUT, 5u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 7u);
        atomic_store(&g_mock_now_ms, t0 + 4000ULL);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_SUCCESS,
              "T9E: duplicate op AUTH_TIMEOUT (5, 600) passes at +4s");
        atomic_store(&g_mock_now_ms, t0 + 6000ULL);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9E: duplicate op AUTH_TIMEOUT (5, 600) enforces min=5s at +6s (-62)");
        atomic_store(&g_mock_now_ms, t0);

        /* Duplicate op ATL (4 then 1) enforces strictest max=4 (rejects ATL3 token) */
        oi[5] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 4u);
        oi[6] = pi_u32(HKS_TAG_USER_AUTH_TYPE_ATL, 1u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 7u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9E: duplicate op ATL (4, 1) enforces max=4 and rejects ATL3 (-62)");

        /* Duplicate conflicting op SPECIFIC_USER_ID (100 then 101) rejected (-62) */
        oi[5] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 100u);
        oi[6] = pi_u32(HKS_TAG_SPECIFIC_USER_ID, 101u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 7u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9E: duplicate conflicting op SPECIFIC_USER_ID rejected (-62)");

        /* Explicit op ENROLL_ID_INFO enforced even on ALWAYS_VALID key */
        uint8_t en_bad[16];
        wr_le32(en_bad, 1u); wr_le32(en_bad + 4u, HKS_USER_AUTH_TYPE_PIN); wr_le64(en_bad + 8u, 9999ULL);
        oi[5] = pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en_bad, 16u);
        ops.dataLen = build_ps(psb, sizeof(psb), oi, 6u);
        outb.dataLen = sizeof(ct);
        CHECK(h->Encrypt(h, &koko, &ops, &inb, &outb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9E: explicit op ENROLL_ID_INFO mismatch rejected even on ALWAYS_VALID (-62)");

        /* Tampering on-disk .mthw fhdr.has_chal upper 16 bits (offset 130..131) breaks HW GCM AAD */
        const uint32_t hdr_off = 8u + 10u * (uint32_t)sizeof(struct HksParam);
        const uint8_t *xref = k_ok + hdr_off + sizeof(struct dijun_mthw_hdr);
        char hex[65], mpath[512];
        static const char hd[] = "0123456789abcdef";
        for (uint32_t i = 0u; i < 32u; ++i) {
            hex[i * 2u] = hd[(xref[i] >> 4u) & 0xFu];
            hex[i * 2u + 1u] = hd[xref[i] & 0xFu];
        }
        hex[64] = '\0';
        snprintf(mpath, sizeof(mpath), "%s/keys/%s.mthw", stdir, hex);
        int mfd = open(mpath, O_RDWR);
        CHECK(mfd >= 0, "T9E: open on-disk .mthw for AAD tamper check");
        if (mfd >= 0) {
            uint8_t zero2[2] = { 0u, 0u };
            uint8_t orig2[2] = { 0u, 0u };
            ssize_t pr = pread(mfd, orig2, 2u, 130);
            CHECK(pr == 2 && (orig2[0] != 0u || orig2[1] != 0u),
                  "T9E: .mthw fhdr.has_chal upper 16 bits non-zero before tamper");
            CHECK(pwrite(mfd, zero2, 2u, 130) == 2, "T9E: clear .mthw fhdr.has_chal upper 16 bits");
            close(mfd);
            /* Also clear outer reserved[0..1] to attempt full downgrade to no-auth */
            uint8_t k_down[512];
            memcpy(k_down, k_ok, koko.dataLen);
            memset(k_down + hdr_off + offsetof(struct dijun_mthw_hdr, reserved), 0, 2u);
            struct HuksBlob kdb = { k_down, koko.dataLen };
            ops.dataLen = build_ps(psb, sizeof(psb), oi, 4u); /* no auth token */
            struct HuksBlob ptb = { pt, sizeof(pt) };
            CHECK(h->Encrypt(h, &kdb, &ops, &inb, &ptb) != HKS_SUCCESS,
                  "T9E: clearing .mthw fhdr.has_chal upper 16 bits fails HW GCM AAD (no auth bypass)");
        }
    }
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

    char sdir[256], stdir[256], uadir[256], hkey_path[320];
    snprintf(sdir, sizeof(sdir), "%s/sock", td);
    snprintf(stdir, sizeof(stdir), "%s/state", td);
    snprintf(uadir, sizeof(uadir), "%s/userauth", td);
    snprintf(hkey_path, sizeof(hkey_path), "%s/hmac.key", uadir);
    (void)mkdir(sdir, 0755);
    (void)mkdir(stdir, 0700);
    (void)mkdir(uadir, 0750);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);

    uint8_t hkey[32];
    RAND_bytes(hkey, sizeof(hkey));
    if (write_raw_file(hkey_path, hkey, sizeof(hkey), 0640) != 0) {
        fprintf(stderr, "[FAIL] cannot write test hmac.key\n");
        return 1;
    }
    dijun_crypto_set_userauth_hmac_key_path(hkey_path);
    dijun_crypto_set_clock_ms_fn(test_clock_ms);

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
        atomic_fetch_add(&g_failed, 1);
    } else {
        test_t1_djtk_full_flows(h, hkey);
        test_t2_exhaustive_1bit_tamper(h, hkey);
        test_t3_authtype_and_malformed_rejection(h, hkey);
        test_t4_ttl_and_clock_bounds(h, hkey);
        test_t5_bindings_replay_and_tamper(h, stdir, hkey);
        test_t6_hmac_key_lifecycle_and_zero_leak(h, td, stdir);
        dijun_crypto_set_userauth_hmac_key_path(hkey_path);
        test_t7_tsan_concurrent(h, hkey);
        test_t8_r2_adversarial_regressions(h, stdir, hkey);
        test_t9_r3_adversarial_regressions(h, stdir, hkey);
        (void)h->ModuleDestroy(h);
        HuksImplRelease(h);
    }

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    dijun_crypto_set_clock_ms_fn(NULL);
    dijun_crypto_set_userauth_hmac_key_path(NULL);
    aidl_km3_set_mock_ops(NULL);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        atomic_fetch_add(&g_failed, 1);
    }
    int p = atomic_load(&g_passed);
    int f = atomic_load(&g_failed);
    printf("TEST_MOD08_HUKS_DJTK_HMAC: passed=%d failed=%d fd_delta=%d\n", p, f, fd_delta);
    return f == 0 ? 0 : 1;
}
