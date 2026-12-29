/* SPDX-License-Identifier: Apache-2.0
 * test_ag_huks_ed25519_finish14_anonattest.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * end-to-end anti-regression test suite covering:
 *   T1: HKS_ALG_ED25519 (102) full stack (HksKeyMaterial25519, PKCS#8, SPKI, raw 32B,
 *       RFC 8032 test vectors, GenerateKey, ExportPublicKey, 1-stage & 3-stage Sign/Verify,
 *       tampering & malformed/masquerading key rejections).
 *   T2: huawei_id_svc JWT HksUpdate -> HksFinish buffer reuse (out0->size preserved on
 *       non-cipher Update; huks_ca_hdi.c out0->size < l0 -> -7 before !out0->data -> -14;
 *       AES cipher buffered & streaming Update unchanged).
 *   T3: Anonymous attestation DcmBlob wire format matching 7.0 dcm_service
 *       ParseAppIdAndCert + CertChainParser::Parse(cert, 3) (total <= 8192:
 *       [u32 appIdLen][appId + 4B zero pad][u32 cert_size][u32 3][3 x (len+der+pad4)]),
 *       appIdLen 1/2/3/4/5/15/64/512/513/omitted, cache isolation between Normal 4-cert
 *       chain and Anonymous 3-cert DcmBlob, oversized cert atomic failure.
 *   T4: 4-thread TSan concurrency stress & strict fd_delta == 0.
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
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
    int32_t (*Verify)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *srcData, const struct HuksBlob *signature);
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

static pthread_mutex_t g_cnt_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_passed = 0;
static int g_failed = 0;

static void record_check(bool ok, const char *file, int line, const char *msg)
{
    pthread_mutex_lock(&g_cnt_mu);
    if (ok) {
        g_passed++;
    } else {
        fprintf(stderr, "[FAIL] %s:%d: %s\n", file, line, msg);
        g_failed++;
    }
    pthread_mutex_unlock(&g_cnt_mu);
}

#define CHECK(cond, msg) do { \
    bool _ok = (cond); \
    record_check(_ok, __FILE__, __LINE__, (msg)); \
    if (!_ok) return; \
} while (0)

#define CHECK_CONT(cond, msg) do { \
    bool _ok = (cond); \
    record_check(_ok, __FILE__, __LINE__, (msg)); \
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

/* ============================================================================
 * Realistic Mock MiTEE KeyMint V3: supports BOTH AES-256-GCM wrap keys AND
 * EC P-256 / RSA-2048 asymmetric keys with real OpenSSL X.509 4-cert chains.
 * ============================================================================ */

#define MOCK_KM3_ASYM_MAGIC 0x4D4B3341u /* "MK3A" */

struct km3_op_handle {
    int32_t  purpose;
    bool     is_asym;
    int32_t  digest;
    int32_t  padding;
    uint8_t  key[32];
    uint8_t  nonce[12];
    uint8_t  aad[1024];
    uint32_t aad_len;
    uint8_t  buf[65536];
    uint32_t buf_len;
    EVP_PKEY *pkey;
};

static pthread_mutex_t g_mock_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_mock_force_oversize_cert = false;
static uint32_t g_mock_asym_gen_count = 0U;
static uint32_t g_mock_del_count = 0U;

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return false; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunAgHuksTest");
    return KM3_OK;
}

static uint8_t *make_self_signed_cert_der(EVP_PKEY *pk, const char *cn, uint32_t extra_pad_bytes, uint32_t *out_len)
{
    X509 *x = X509_new();
    if (!x) return NULL;
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
    X509_set_pubkey(x, pk);
    X509_NAME *name = X509_NAME_new();
    if (!name) {
        X509_free(x);
        return NULL;
    }
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(x, name);
    X509_set_issuer_name(x, name);
    X509_NAME_free(name);
    if (extra_pad_bytes > 0U) {
        uint8_t *big = (uint8_t *)malloc(extra_pad_bytes);
        ASN1_OBJECT *obj = OBJ_txt2obj("1.3.6.1.4.1.99999.1", 1);
        ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
        if (big && obj && os) {
            memset(big, 0x41, extra_pad_bytes);
            ASN1_OCTET_STRING_set(os, big, (int)extra_pad_bytes);
            X509_EXTENSION *ext = X509_EXTENSION_create_by_OBJ(NULL, obj, 0, os);
            if (ext) {
                X509_add_ext(x, ext, -1);
                X509_EXTENSION_free(ext);
            }
        }
        if (os) ASN1_OCTET_STRING_free(os);
        if (obj) ASN1_OBJECT_free(obj);
        free(big);
    }
    if (X509_sign(x, pk, EVP_sha256()) <= 0) {
        X509_free(x);
        return NULL;
    }
    int len = i2d_X509(x, NULL);
    if (len <= 0) {
        X509_free(x);
        return NULL;
    }
    uint8_t *der = (uint8_t *)malloc((size_t)len);
    if (!der) {
        X509_free(x);
        return NULL;
    }
    unsigned char *p = der;
    i2d_X509(x, &p);
    X509_free(x);
    *out_len = (uint32_t)len;
    return der;
}

static int32_t mock_km3_gen_key(const struct km3_key_param *params, uint32_t param_count,
                                const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                                const struct km3_key_param *attest_params, uint32_t attest_param_count,
                                const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                                struct km3_key_result *out)
{
    (void)attest_key_blob; (void)attest_key_blob_len;
    (void)attest_params; (void)attest_param_count; (void)issuer_subject; (void)issuer_subject_len;
    memset(out, 0, sizeof(*out));

    int32_t alg = KM3_ALG_AES;
    int32_t ksz = 256;
    bool has_chal = false;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_ALGORITHM) alg = params[i].i32;
        if (params[i].tag == KM3_TAG_KEY_SIZE) ksz = params[i].i32;
        if (params[i].tag == KM3_TAG_ATTESTATION_CHALLENGE && params[i].blob_len > 0U) has_chal = true;
    }

    if (alg == KM3_ALG_EC || alg == KM3_ALG_RSA) {
        EVP_PKEY *pk = NULL;
        EVP_PKEY_CTX *kctx = NULL;
        if (alg == KM3_ALG_EC) {
            kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
            int nid = (ksz == 384) ? NID_secp384r1 : (ksz == 521) ? NID_secp521r1 : NID_X9_62_prime256v1;
            if (kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, nid) > 0) {
                (void)EVP_PKEY_keygen(kctx, &pk);
            }
        } else {
            kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
            if (kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
                EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, ksz > 0 ? ksz : 2048) > 0) {
                (void)EVP_PKEY_keygen(kctx, &pk);
            }
        }
        if (kctx) EVP_PKEY_CTX_free(kctx);
        if (!pk) return KM3_ERR_INVALID_ARG;

        int dlen = i2d_PrivateKey(pk, NULL);
        if (dlen <= 0) { EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }
        uint8_t *kb = (uint8_t *)malloc(8U + (size_t)dlen);
        if (!kb) { EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }
        uint32_t magic = MOCK_KM3_ASYM_MAGIC;
        uint32_t alg_u32 = (uint32_t)alg;
        memcpy(kb, &magic, 4);
        memcpy(kb + 4, &alg_u32, 4);
        unsigned char *dp = kb + 8;
        i2d_PrivateKey(pk, &dp);

        uint32_t ccnt = has_chal ? 4U : 1U;
        struct km3_cert *certs = (struct km3_cert *)calloc(ccnt, sizeof(*certs));
        if (!certs) { free(kb); EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }

        pthread_mutex_lock(&g_mock_cfg_mu);
        bool force_big = g_mock_force_oversize_cert;
        g_mock_asym_gen_count++;
        pthread_mutex_unlock(&g_mock_cfg_mu);

        bool cert_ok = true;
        for (uint32_t i = 0; i < ccnt; ++i) {
            char cn[64];
            snprintf(cn, sizeof(cn), "DijunMockKM3Cert-%u", i);
            uint32_t extra = (i == 0 && force_big) ? 8400U : 0U;
            certs[i].der = make_self_signed_cert_der(pk, cn, extra, &certs[i].der_len);
            if (!certs[i].der) { cert_ok = false; break; }
        }
        EVP_PKEY_free(pk);
        if (!cert_ok) {
            for (uint32_t i = 0; i < ccnt; ++i) free(certs[i].der);
            free(certs);
            free(kb);
            return KM3_ERR_INVALID_ARG;
        }
        out->key_blob = kb;
        out->key_blob_len = 8U + (uint32_t)dlen;
        out->certs = certs;
        out->cert_count = ccnt;
        out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
        return KM3_OK;
    }

    uint8_t *kb = (uint8_t *)malloc(32U);
    if (!kb) return KM3_ERR_INVALID_ARG;
    if (RAND_bytes(kb, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 32U;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t len)
{
    (void)kb; (void)len;
    pthread_mutex_lock(&g_mock_cfg_mu);
    g_mock_del_count++;
    pthread_mutex_unlock(&g_mock_cfg_mu);
    return KM3_OK;
}

static int32_t mock_km3_begin(int32_t purpose, const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *auth_token, km3_op_t **out_op,
                              int64_t *out_challenge, uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!key_blob || !out_op) return KM3_ERR_INVALID_ARG;
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    op->purpose = purpose;
    op->digest = KM3_DIGEST_SHA_2_256;
    op->padding = KM3_PAD_RSA_PKCS1_SIGN;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_DIGEST) op->digest = params[i].i32;
        if (params[i].tag == KM3_TAG_PADDING) op->padding = params[i].i32;
    }

    if (key_blob_len > 8U) {
        uint32_t magic = 0, alg_u32 = 0;
        memcpy(&magic, key_blob, 4);
        memcpy(&alg_u32, key_blob + 4, 4);
        if (magic == MOCK_KM3_ASYM_MAGIC) {
            const unsigned char *p = key_blob + 8;
            int ptype = (alg_u32 == (uint32_t)KM3_ALG_RSA) ? EVP_PKEY_RSA : EVP_PKEY_EC;
            op->pkey = d2i_PrivateKey(ptype, NULL, &p, (long)(key_blob_len - 8U));
            if (!op->pkey) { free(op); return KM3_ERR_INVALID_ARG; }
            op->is_asym = true;
            if (out_nonce_len) *out_nonce_len = 0U;
            if (out_challenge) *out_challenge = 0;
            *out_op = op;
            return KM3_OK;
        }
    }

    if (key_blob_len != 32U) { free(op); return KM3_ERR_INVALID_ARG; }
    memcpy(op->key, key_blob, 32U);
    bool have_nonce = false;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12U) {
            memcpy(op->nonce, params[i].blob, 12U);
            have_nonce = true;
        }
    }
    if (!have_nonce) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_INVALID_ARG; }
        if (out_nonce && out_nonce_len && *out_nonce_len >= 12U) {
            memcpy(out_nonce, op->nonce, 12U);
            *out_nonce_len = 12U;
        }
    } else if (out_nonce_len) {
        *out_nonce_len = 0U;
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
        if (input_len > sizeof(op->buf) - op->buf_len) {
            if (op->pkey) EVP_PKEY_free(op->pkey);
            free(op);
            return KM3_ERR_INVALID_ARG;
        }
        memcpy(op->buf + op->buf_len, input, input_len);
        op->buf_len += input_len;
    }

    if (op->is_asym) {
        int32_t rc = KM3_ERR_INVALID_ARG;
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pctx = NULL;
        const EVP_MD *md = (op->digest == KM3_DIGEST_SHA_2_384) ? EVP_sha384()
                         : (op->digest == KM3_DIGEST_SHA_2_512) ? EVP_sha512()
                         : EVP_sha256();
        if (mctx && op->purpose == KM3_PURPOSE_SIGN &&
            EVP_DigestSignInit(mctx, &pctx, md, NULL, op->pkey) == 1) {
            if (EVP_PKEY_base_id(op->pkey) == EVP_PKEY_RSA && pctx) {
                int rpad = (op->padding == KM3_PAD_RSA_PSS) ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
                EVP_PKEY_CTX_set_rsa_padding(pctx, rpad);
                if (rpad == RSA_PKCS1_PSS_PADDING) EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1);
            }
            size_t slen = 0;
            if (EVP_DigestSignUpdate(mctx, op->buf, op->buf_len) == 1 &&
                EVP_DigestSignFinal(mctx, NULL, &slen) == 1 && slen > 0) {
                uint8_t *ob = (uint8_t *)malloc(slen);
                if (ob && EVP_DigestSignFinal(mctx, ob, &slen) == 1) {
                    *out_buf = ob;
                    *out_len = (uint32_t)slen;
                    rc = KM3_OK;
                } else {
                    free(ob);
                }
            }
        }
        if (mctx) EVP_MD_CTX_free(mctx);
        EVP_PKEY_free(op->pkey);
        free(op);
        return rc;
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

static int32_t mock_km3_abort(km3_op_t *op)
{
    if (op) {
        if (op->pkey) EVP_PKEY_free(op->pkey);
        free(op);
    }
    return KM3_OK;
}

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

/* ============================================================================
 * T1: Full HKS_ALG_ED25519 (102) Tests (RFC 8032 vectors + boundaries)
 * ============================================================================ */

/* RFC 8032 Section 7.1 Test Vector 1 (empty message) & Test Vector 2 (1-byte 0x72) */
static const uint8_t k_rfc8032_v1_priv[32] = {
    0x9du, 0x61u, 0xb1u, 0x9du, 0xefu, 0xfdu, 0x5au, 0x60u,
    0xbau, 0x84u, 0x4au, 0xf4u, 0x92u, 0xecu, 0x2cu, 0xc4u,
    0x44u, 0x49u, 0xc5u, 0x69u, 0x7bu, 0x32u, 0x69u, 0x19u,
    0x70u, 0x3bu, 0xacu, 0x03u, 0x1cu, 0xaeu, 0x7fu, 0x60u
};
static const uint8_t k_rfc8032_v1_pub[32] = {
    0xd7u, 0x5au, 0x98u, 0x01u, 0x82u, 0xb1u, 0x0au, 0xb7u,
    0xd5u, 0x4bu, 0xfeu, 0xd3u, 0xc9u, 0x64u, 0x07u, 0x3au,
    0x0eu, 0xe1u, 0x72u, 0xf3u, 0xdau, 0xa6u, 0x23u, 0x25u,
    0xafu, 0x02u, 0x1au, 0x68u, 0xf7u, 0x07u, 0x51u, 0x1au
};
static const uint8_t k_rfc8032_v1_sig_empty[64] = {
    0xe5u, 0x56u, 0x43u, 0x00u, 0xc3u, 0x60u, 0xacu, 0x72u,
    0x90u, 0x86u, 0xe2u, 0xccu, 0x80u, 0x6eu, 0x82u, 0x8au,
    0x84u, 0x87u, 0x7fu, 0x1eu, 0xb8u, 0xe5u, 0xd9u, 0x74u,
    0xd8u, 0x73u, 0xe0u, 0x65u, 0x22u, 0x49u, 0x01u, 0x55u,
    0x5fu, 0xb8u, 0x82u, 0x15u, 0x90u, 0xa3u, 0x3bu, 0xacu,
    0xc6u, 0x1eu, 0x39u, 0x70u, 0x1cu, 0xf9u, 0xb4u, 0x6bu,
    0xd2u, 0x5bu, 0xf5u, 0xf0u, 0x59u, 0x5bu, 0xbeu, 0x24u,
    0x65u, 0x51u, 0x41u, 0x43u, 0x8eu, 0x7au, 0x10u, 0x0bu
};

static const uint8_t k_rfc8032_v2_priv[32] = {
    0x4cu, 0xcdu, 0x08u, 0x9bu, 0x28u, 0xffu, 0x96u, 0xdau,
    0x9du, 0xb6u, 0xc3u, 0x46u, 0xecu, 0x11u, 0x4eu, 0x0fu,
    0x5bu, 0x8au, 0x31u, 0x9fu, 0x35u, 0xabu, 0xa6u, 0x24u,
    0xdau, 0x8cu, 0xf6u, 0xedu, 0x4fu, 0xb8u, 0xa6u, 0xfbu
};
static const uint8_t k_rfc8032_v2_pub[32] = {
    0x3du, 0x40u, 0x17u, 0xc3u, 0xe8u, 0x43u, 0x89u, 0x5au,
    0x92u, 0xb7u, 0x0au, 0xa7u, 0x4du, 0x1bu, 0x7eu, 0xbcu,
    0x9cu, 0x98u, 0x2cu, 0xcfu, 0x2eu, 0xc4u, 0x96u, 0x8cu,
    0xc0u, 0xcdu, 0x55u, 0xf1u, 0x2au, 0xf4u, 0x66u, 0x0cu
};
static const uint8_t k_rfc8032_v2_msg[1] = { 0x72u };
static const uint8_t k_rfc8032_v2_sig[64] = {
    0x92u, 0xa0u, 0x09u, 0xa9u, 0xf0u, 0xd4u, 0xcau, 0xb8u,
    0x72u, 0x0eu, 0x82u, 0x0bu, 0x5fu, 0x64u, 0x25u, 0x40u,
    0xa2u, 0xb2u, 0x7bu, 0x54u, 0x16u, 0x50u, 0x3fu, 0x8fu,
    0xb3u, 0x76u, 0x22u, 0x23u, 0xebu, 0xdbu, 0x69u, 0xdau,
    0x08u, 0x5au, 0xc1u, 0xe4u, 0x3eu, 0x15u, 0x99u, 0x6eu,
    0x45u, 0x8fu, 0x36u, 0x13u, 0xd0u, 0xf1u, 0x1du, 0x8cu,
    0x38u, 0x7bu, 0x2eu, 0xaeu, 0xb4u, 0x30u, 0x2au, 0xeeu,
    0xb0u, 0x0du, 0x29u, 0x16u, 0x12u, 0xbbu, 0x0cu, 0x00u
};

static void test_t1_ed25519_full_suite(struct IHuks *h)
{
    uint8_t psbuf[512];
    uint8_t key_blob[1024];
    uint8_t pub_blob[1024];

    /* T1a: Import 84B HksKeyMaterial25519 keypair (RFC 8032 v1) */
    uint8_t mat84[84];
    struct HksKeyMaterial25519 hdr = { HKS_ALG_ED25519, 256U, 32U, 32U, 0U };
    memcpy(mat84, &hdr, 20);
    memcpy(mat84 + 20, k_rfc8032_v1_pub, 32);
    memcpy(mat84 + 52, k_rfc8032_v1_priv, 32);

    ps_item_t imp_items[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
    };
    uint32_t pslen = build_ps(psbuf, sizeof(psbuf), imp_items, 4);
    struct HuksParamSet ps = { psbuf, pslen };
    struct HuksBlob alias = { (uint8_t *)"push_ed25519_kp", 15 };
    struct HuksBlob km_in = { mat84, sizeof(mat84) };
    struct HuksBlob km_out = { key_blob, sizeof(key_blob) };
    CHECK(h->ImportKey(h, &alias, &km_in, &ps, &km_out) == HKS_SUCCESS, "T1a: ImportKey 84B HksKeyMaterial25519");
    CHECK(km_out.dataLen > 0U, "T1a: sealed keyblob non-empty");

    /* ExportPublicKey must return exact 52B HksKeyMaterial25519 matching RFC 8032 pub */
    uint8_t exp_out_buf[128];
    struct HuksBlob exp_out = { exp_out_buf, sizeof(exp_out_buf) };
    CHECK(h->ExportPublicKey(h, &km_out, &ps, &exp_out) == HKS_SUCCESS, "T1a: ExportPublicKey Ed25519");
    CHECK(exp_out.dataLen == 52U, "T1a: ExportPublicKey len == 52");
    struct HksKeyMaterial25519 ehdr;
    memcpy(&ehdr, exp_out_buf, 20);
    CHECK(ehdr.keyAlg == HKS_ALG_ED25519 && ehdr.keySize == 256U &&
          ehdr.pubKeySize == 32U && ehdr.priKeySize == 0U && ehdr.reserved == 0U &&
          memcmp(exp_out_buf + 20, k_rfc8032_v1_pub, 32) == 0,
          "T1a: ExportPublicKey HksKeyMaterial25519 exact bytes");

    /* 1-stage Sign empty message -> exact RFC 8032 test vector 1 signature! */
    ps_item_t sign_items[2] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
    };
    uint8_t sps_buf[256];
    struct HuksParamSet sps = { sps_buf, build_ps(sps_buf, sizeof(sps_buf), sign_items, 2) };
    struct HuksBlob empty_msg = { (uint8_t *)"", 0 };
    uint8_t sig_buf[128];
    struct HuksBlob sig_out = { sig_buf, sizeof(sig_buf) };
    CHECK(h->Sign(h, &km_out, &sps, &empty_msg, &sig_out) == HKS_SUCCESS, "T1a: 1-stage Ed25519 Sign empty msg");
    CHECK(sig_out.dataLen == 64U && memcmp(sig_buf, k_rfc8032_v1_sig_empty, 64) == 0,
          "T1a: Ed25519 empty-msg signature matches RFC 8032 Vector 1 bit-for-bit");

    /* 1-stage Verify passes on valid sig, rejects 1-bit tampered sig & wrong length */
    ps_item_t ver_items[2] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY),
    };
    uint8_t vps_buf[256];
    struct HuksParamSet vps = { vps_buf, build_ps(vps_buf, sizeof(vps_buf), ver_items, 2) };
    CHECK(h->Verify(h, &km_out, &vps, &empty_msg, &sig_out) == HKS_SUCCESS, "T1a: 1-stage Ed25519 Verify empty msg");

    sig_buf[0] ^= 0x01U;
    CHECK(h->Verify(h, &km_out, &vps, &empty_msg, &sig_out) == HKS_ERROR_VERIFICATION_FAILED,
          "T1a: 1-bit tampered sig rejected (-38)");
    sig_buf[0] ^= 0x01U;

    struct HuksBlob bad_len_sig = { sig_buf, 63 };
    CHECK(h->Verify(h, &km_out, &vps, &empty_msg, &bad_len_sig) == HKS_ERROR_VERIFICATION_FAILED,
          "T1a: 63B truncated sig rejected (-38)");

    struct HuksBlob small_sig = { sig_buf, 63 };
    CHECK(h->Sign(h, &km_out, &sps, &empty_msg, &small_sig) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T1a: 63B output buffer returns BUFFER_TOO_SMALL (-7)");

    /* 3-stage Verify on empty message */
    uint8_t h_buf[16], tok_buf[64];
    struct HuksBlob hdl = { h_buf, sizeof(h_buf) }, tok = { tok_buf, sizeof(tok_buf) };
    CHECK(h->Init(h, &km_out, &vps, &hdl, &tok) == HKS_SUCCESS, "T1a: 3-stage Verify Init (empty msg)");
    struct HuksBlob dummy_out = { NULL, 0 };
    CHECK(h->Finish(h, &hdl, &vps, &sig_out, &dummy_out) == HKS_SUCCESS, "T1a: 3-stage Verify Finish (empty msg)");

    /* T1b: Import 52B private-only HksKeyMaterial25519 (RFC 8032 Vector 2) + 3-stage Sign/Verify */
    uint8_t mat52_priv[52];
    struct HksKeyMaterial25519 hdr_p = { HKS_ALG_ED25519, 256U, 0U, 32U, 0U };
    memcpy(mat52_priv, &hdr_p, 20);
    memcpy(mat52_priv + 20, k_rfc8032_v2_priv, 32);
    imp_items[3] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY);
    ps.dataLen = build_ps(psbuf, sizeof(psbuf), imp_items, 4);
    struct HuksBlob alias2 = { (uint8_t *)"push_ed25519_priv", 17 };
    struct HuksBlob km_in2 = { mat52_priv, sizeof(mat52_priv) };
    struct HuksBlob km_out2 = { key_blob, sizeof(key_blob) };
    CHECK(h->ImportKey(h, &alias2, &km_in2, &ps, &km_out2) == HKS_SUCCESS, "T1b: ImportKey 52B priv-only");

    /* 3-stage Sign Vector 2 message {0x72} */
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &km_out2, &sps, &hdl, &tok) == HKS_SUCCESS, "T1b: 3-stage Sign Init");
    uint8_t upd_buf[128];
    struct HuksBlob upd_out = { upd_buf, sizeof(upd_buf) };
    struct HuksBlob v2_msg = { (uint8_t *)k_rfc8032_v2_msg, sizeof(k_rfc8032_v2_msg) };
    CHECK(h->Update(h, &hdl, &sps, &v2_msg, &upd_out) == HKS_SUCCESS, "T1b: 3-stage Sign Update");
    CHECK(upd_out.dataLen == sizeof(upd_buf), "T1b: Ed25519 Update preserves outData.dataLen");
    CHECK(h->Finish(h, &hdl, &sps, &empty_msg, &upd_out) == HKS_SUCCESS, "T1b: 3-stage Sign Finish");
    CHECK(upd_out.dataLen == 64U && memcmp(upd_buf, k_rfc8032_v2_sig, 64) == 0,
          "T1b: 3-stage Ed25519 signature matches RFC 8032 Vector 2 bit-for-bit");

    /* T1c: Import 84B with zeroed pubKey placeholder succeeds */
    uint8_t mat84_zpub[84];
    memcpy(mat84_zpub, &hdr, 20);
    memset(mat84_zpub + 20, 0, 32);
    memcpy(mat84_zpub + 52, k_rfc8032_v2_priv, 32);
    imp_items[3] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR);
    ps.dataLen = build_ps(psbuf, sizeof(psbuf), imp_items, 4);
    struct HuksBlob km_zpub = { mat84_zpub, sizeof(mat84_zpub) };
    struct HuksBlob km_zout = { pub_blob, sizeof(pub_blob) };
    struct HuksBlob alias_z = { (uint8_t *)"push_ed25519_zpub", 17 };
    CHECK(h->ImportKey(h, &alias_z, &km_zpub, &ps, &km_zout) == HKS_SUCCESS,
          "T1c: 84B HksKeyMaterial25519 zero-pub placeholder accepted");

    /* T1d: Import 84B with mismatched non-zero pubKey REJECTED (-18) */
    uint8_t mat84_badpub[84];
    memcpy(mat84_badpub, mat84, 84);
    mat84_badpub[20] ^= 0xFFU;
    struct HuksBlob km_badpub = { mat84_badpub, sizeof(mat84_badpub) };
    struct HuksBlob km_badout = { pub_blob, sizeof(pub_blob) };
    CHECK(h->ImportKey(h, &alias_z, &km_badpub, &ps, &km_badout) == HKS_ERROR_INVALID_PRIVATE_KEY,
          "T1d: mismatched pub/priv HksKeyMaterial25519 rejected (-18)");

    /* T1e: PKCS#8 DER private import + SPKI DER / 52B HksKeyMaterial25519 / raw 32B public import */
    EVP_PKEY *evp_ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, k_rfc8032_v2_priv, 32);
    CHECK(evp_ed != NULL, "T1e: host OpenSSL create Ed25519");
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(evp_ed);
    CHECK(p8 != NULL, "T1e: EVP_PKEY2PKCS8");
    uint8_t p8_der[128], spki_der[128];
    unsigned char *p8p = p8_der;
    int p8_len = i2d_PKCS8_PRIV_KEY_INFO(p8, &p8p);
    PKCS8_PRIV_KEY_INFO_free(p8);
    unsigned char *spkip = spki_der;
    int spki_len = i2d_PUBKEY(evp_ed, &spkip);
    EVP_PKEY_free(evp_ed);
    CHECK(p8_len > 0 && spki_len == 44, "T1e: PKCS#8 and 44B SPKI DER encoded");

    struct HuksBlob km_p8 = { p8_der, (uint32_t)p8_len };
    struct HuksBlob km_p8_out = { key_blob, sizeof(key_blob) };
    struct HuksBlob alias_p8 = { (uint8_t *)"ed25519_p8", 10 };
    CHECK(h->ImportKey(h, &alias_p8, &km_p8, &ps, &km_p8_out) == HKS_SUCCESS, "T1e: ImportKey PKCS#8 DER");

    /* Import public-only via SPKI DER, 52B HksKeyMaterial25519, and raw 32B */
    ps_item_t pub_imp_items[3] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PUBLIC_KEY),
    };
    uint8_t pps_buf[256];
    struct HuksParamSet pps = { pps_buf, build_ps(pps_buf, sizeof(pps_buf), pub_imp_items, 3) };
    struct HuksBlob spki_in = { spki_der, (uint32_t)spki_len };
    struct HuksBlob spki_kb = { pub_blob, sizeof(pub_blob) };
    struct HuksBlob alias_spki = { (uint8_t *)"ed25519_spki", 12 };
    CHECK(h->ImportKey(h, &alias_spki, &spki_in, &pps, &spki_kb) == HKS_SUCCESS, "T1e: ImportKey SPKI DER pub");

    /* Cross-verify: sign with PKCS#8 key, verify with SPKI pubkey */
    const uint8_t cross_msg[] = "AppGallery-HMS-Push-Ed25519-Contract";
    struct HuksBlob cmsg = { (uint8_t *)cross_msg, (uint32_t)(sizeof(cross_msg) - 1) };
    sig_out.dataLen = sizeof(sig_buf);
    CHECK(h->Sign(h, &km_p8_out, &sps, &cmsg, &sig_out) == HKS_SUCCESS && sig_out.dataLen == 64U,
          "T1e: Sign with PKCS#8 Ed25519");
    CHECK(h->Verify(h, &spki_kb, &vps, &cmsg, &sig_out) == HKS_SUCCESS,
          "T1e: Cross-Verify with SPKI Ed25519 pubkey");

    /* Signing with public-only Ed25519 key MUST fail (-18) */
    struct HuksBlob fail_sig = { sig_buf, sizeof(sig_buf) };
    CHECK(h->Sign(h, &spki_kb, &sps, &cmsg, &fail_sig) == HKS_ERROR_INVALID_PRIVATE_KEY,
          "T1e: Sign with public-only Ed25519 rejected (-18)");

    /* Import public-only via raw 32B and verify same signature */
    struct HuksBlob raw32_pub = { (uint8_t *)k_rfc8032_v2_pub, 32U };
    struct HuksBlob raw_pub_kb = { pub_blob, sizeof(pub_blob) };
    struct HuksBlob alias_r32 = { (uint8_t *)"ed25519_raw32", 13 };
    CHECK(h->ImportKey(h, &alias_r32, &raw32_pub, &pps, &raw_pub_kb) == HKS_SUCCESS, "T1e: ImportKey raw 32B pub");
    CHECK(h->Verify(h, &raw_pub_kb, &vps, &cmsg, &sig_out) == HKS_SUCCESS, "T1e: Verify with raw 32B pub");

    /* Tampered message rejected */
    uint8_t tampered_msg[sizeof(cross_msg)];
    memcpy(tampered_msg, cross_msg, sizeof(cross_msg));
    tampered_msg[5] ^= 0x20U;
    struct HuksBlob tmsg = { tampered_msg, (uint32_t)(sizeof(cross_msg) - 1) };
    CHECK(h->Verify(h, &raw_pub_kb, &vps, &tmsg, &sig_out) == HKS_ERROR_VERIFICATION_FAILED,
          "T1e: Tampered message rejected (-38)");

    /* T1f: GenerateKey Ed25519 -> ExportPublicKey -> 1-stage & 3-stage Sign/Verify */
    ps_item_t gen_items[3] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
    };
    struct HuksParamSet gps = { psbuf, build_ps(psbuf, sizeof(psbuf), gen_items, 3) };
    struct HuksBlob alias_g = { (uint8_t *)"ed25519_gen", 11 };
    struct HuksBlob ki_empty = { NULL, 0 };
    struct HuksBlob gen_kb = { key_blob, sizeof(key_blob) };
    CHECK(h->GenerateKey(h, &alias_g, &gps, &ki_empty, &gen_kb) == HKS_SUCCESS, "T1f: GenerateKey Ed25519");

    exp_out.dataLen = sizeof(exp_out_buf);
    CHECK(h->ExportPublicKey(h, &gen_kb, &gps, &exp_out) == HKS_SUCCESS && exp_out.dataLen == 52U,
          "T1f: ExportPublicKey generated Ed25519");

    sig_out.dataLen = sizeof(sig_buf);
    CHECK(h->Sign(h, &gen_kb, &sps, &cmsg, &sig_out) == HKS_SUCCESS && sig_out.dataLen == 64U,
          "T1f: Sign with generated Ed25519");

    /* Re-import exported 52B HksKeyMaterial25519 public key and verify */
    struct HuksBlob reimp_kb = { pub_blob, sizeof(pub_blob) };
    struct HuksBlob alias_re = { (uint8_t *)"ed25519_repub", 13 };
    CHECK(h->ImportKey(h, &alias_re, &exp_out, &pps, &reimp_kb) == HKS_SUCCESS,
          "T1f: Re-import 52B HksKeyMaterial25519 pubkey");
    CHECK(h->Verify(h, &reimp_kb, &vps, &cmsg, &sig_out) == HKS_SUCCESS,
          "T1f: Verify with re-imported 52B pubkey");

    /* T1g: Boundary / Malformed / Algorithm-confusion rejections */
    gen_items[1] = pi_u32(HKS_TAG_KEY_SIZE, 512U);
    gps.dataLen = build_ps(psbuf, sizeof(psbuf), gen_items, 3);
    struct HuksBlob bad_gen = { key_blob, sizeof(key_blob) };
    CHECK(h->GenerateKey(h, &alias_g, &gps, &ki_empty, &bad_gen) == HKS_ERROR_INVALID_KEY_INFO,
          "T1g: GenerateKey Ed25519 keySize=512 rejected (-19)");

    /* Truncated / trailing / wrong-length HksKeyMaterial25519 */
    imp_items[3] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR);
    ps.dataLen = build_ps(psbuf, sizeof(psbuf), imp_items, 4);
    uint8_t mat85[85];
    memcpy(mat85, mat84, 84);
    mat85[84] = 0xAAU;
    struct HuksBlob b_trunc = { mat84, 83 };
    struct HuksBlob b_trail = { mat85, 85 };
    struct HuksBlob b_out = { pub_blob, sizeof(pub_blob) };
    CHECK(h->ImportKey(h, &alias, &b_trunc, &ps, &b_out) == HKS_ERROR_INVALID_PRIVATE_KEY,
          "T1g: 83B truncated HksKeyMaterial25519 rejected (-18)");
    CHECK(h->ImportKey(h, &alias, &b_trail, &ps, &b_out) == HKS_ERROR_INVALID_PRIVATE_KEY,
          "T1g: 85B trailing-garbage HksKeyMaterial25519 rejected (-18)");

    /* Public import given private key material (priKeySize=32) MUST fail (-17) */
    struct HuksBlob km_priv_as_pub = { mat84, 84 };
    CHECK(h->ImportKey(h, &alias_re, &km_priv_as_pub, &pps, &b_out) == HKS_ERROR_INVALID_PUBLIC_KEY,
          "T1g: Public import with priKeySize=32 rejected (-17)");

    /* EC P-256 key masquerading as Ed25519 PKCS#8 and SPKI MUST fail! */
    EVP_PKEY_CTX *ec_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *ec_pk = NULL;
    CHECK(ec_ctx && EVP_PKEY_keygen_init(ec_ctx) == 1 &&
          EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ec_ctx, NID_X9_62_prime256v1) > 0 &&
          EVP_PKEY_keygen(ec_ctx, &ec_pk) == 1, "T1g: gen EC P-256 decoy");
    EVP_PKEY_CTX_free(ec_ctx);
    PKCS8_PRIV_KEY_INFO *ec_p8 = EVP_PKEY2PKCS8(ec_pk);
    uint8_t ec_p8_der[256], ec_spki_der[256];
    unsigned char *ep1 = ec_p8_der, *ep2 = ec_spki_der;
    int ec_p8_len = i2d_PKCS8_PRIV_KEY_INFO(ec_p8, &ep1);
    int ec_spki_len = i2d_PUBKEY(ec_pk, &ep2);
    PKCS8_PRIV_KEY_INFO_free(ec_p8);
    EVP_PKEY_free(ec_pk);
    struct HuksBlob ec_p8_in = { ec_p8_der, (uint32_t)ec_p8_len };
    struct HuksBlob ec_spki_in = { ec_spki_der, (uint32_t)ec_spki_len };
    CHECK(h->ImportKey(h, &alias, &ec_p8_in, &ps, &b_out) == HKS_ERROR_INVALID_PRIVATE_KEY,
          "T1g: EC PKCS#8 masquerading as Ed25519 rejected (-18)");
    CHECK(h->ImportKey(h, &alias_re, &ec_spki_in, &pps, &b_out) == HKS_ERROR_INVALID_PUBLIC_KEY,
          "T1g: EC SPKI masquerading as Ed25519 rejected (-17)");

    /* T1h: RFC 8410 Ed25519 PKCS#8 v1 (OneAsymmetricKey, with [1] publicKey) — BoringSSL compat! */
    {
        static const uint8_t p8v1_pfx[16] = {
            0x30u, 0x51u, 0x02u, 0x01u, 0x01u, 0x30u, 0x05u, 0x06u,
            0x03u, 0x2bu, 0x65u, 0x70u, 0x04u, 0x22u, 0x04u, 0x20u
        };
        static const uint8_t p8v1_pubtag[3] = { 0x81u, 0x21u, 0x00u };
        uint8_t p8v1[83];
        memcpy(p8v1, p8v1_pfx, 16);
        memcpy(p8v1 + 16, k_rfc8032_v2_priv, 32);
        memcpy(p8v1 + 48, p8v1_pubtag, 3);
        memcpy(p8v1 + 51, k_rfc8032_v2_pub, 32);

        struct HuksBlob kp8v1 = { p8v1, sizeof(p8v1) };
        struct HuksBlob kp8v1_out = { key_blob, sizeof(key_blob) };
        struct HuksBlob alias_v1 = { (uint8_t *)"ed25519_p8v1", 12 };
        CHECK(h->ImportKey(h, &alias_v1, &kp8v1, &ps, &kp8v1_out) == HKS_SUCCESS,
              "T1h: ImportKey RFC 8410 PKCS#8 v1 (OneAsymmetricKey) succeeds");
        sig_out.dataLen = sizeof(sig_buf);
        struct HuksBlob v2m = { (uint8_t *)k_rfc8032_v2_msg, sizeof(k_rfc8032_v2_msg) };
        CHECK(h->Sign(h, &kp8v1_out, &sps, &v2m, &sig_out) == HKS_SUCCESS &&
              sig_out.dataLen == 64U && memcmp(sig_buf, k_rfc8032_v2_sig, 64) == 0,
              "T1h: RFC 8410 PKCS#8 v1 signs RFC 8032 Vector 2 bit-for-bit");

        /* PKCS#8 v1 with mismatched embedded [1] publicKey MUST be rejected (-18) */
        uint8_t p8v1_bad[83];
        memcpy(p8v1_bad, p8v1, sizeof(p8v1));
        p8v1_bad[51] ^= 0xFFU;
        struct HuksBlob kp8v1_bad = { p8v1_bad, sizeof(p8v1_bad) };
        b_out.dataLen = sizeof(pub_blob);
        CHECK(h->ImportKey(h, &alias_v1, &kp8v1_bad, &ps, &b_out) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T1h: PKCS#8 v1 mismatched [1] publicKey rejected (-18)");

        /* X25519 PKCS#8 & SPKI masquerading as Ed25519 MUST be rejected */
        uint8_t x25519_p8[48];
        static const uint8_t xp8_pfx[16] = {
            0x30u, 0x2eu, 0x02u, 0x01u, 0x00u, 0x30u, 0x05u, 0x06u,
            0x03u, 0x2bu, 0x65u, 0x6eu, 0x04u, 0x22u, 0x04u, 0x20u
        };
        memcpy(x25519_p8, xp8_pfx, 16);
        memcpy(x25519_p8 + 16, k_rfc8032_v2_priv, 32);
        struct HuksBlob kxp8 = { x25519_p8, sizeof(x25519_p8) };
        b_out.dataLen = sizeof(pub_blob);
        CHECK(h->ImportKey(h, &alias_v1, &kxp8, &ps, &b_out) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T1h: X25519 PKCS#8 masquerading as Ed25519 rejected (-18)");

        /* GenerateKey Ed25519 omitting HKS_TAG_KEY_SIZE defaults cleanly to 256 */
        ps_item_t gen_nosz[2] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        };
        struct HuksParamSet gnps = { psbuf, build_ps(psbuf, sizeof(psbuf), gen_nosz, 2) };
        struct HuksBlob gn_kb = { key_blob, sizeof(key_blob) };
        struct HuksBlob alias_gn = { (uint8_t *)"ed25519_gen_nosz", 16 };
        CHECK(h->GenerateKey(h, &alias_gn, &gnps, &ki_empty, &gn_kb) == HKS_SUCCESS,
              "T1h: GenerateKey Ed25519 without HKS_TAG_KEY_SIZE defaults to 256");

        /* Explicit keySize == 0 MUST still be rejected (-19) */
        ps_item_t gen_zsz[3] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_KEY_SIZE, 0U),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        };
        gnps.dataLen = build_ps(psbuf, sizeof(psbuf), gen_zsz, 3);
        gn_kb.dataLen = sizeof(key_blob);
        CHECK(h->GenerateKey(h, &alias_gn, &gnps, &ki_empty, &gn_kb) == HKS_ERROR_INVALID_KEY_INFO,
              "T1h: GenerateKey Ed25519 explicit keySize=0 rejected (-19)");

        /* 3-stage VERIFY Finish with empty signature MUST return INVALID_ARGUMENT (-3), not NOT_SUPPORTED (-4) */
        hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
        CHECK(h->Init(h, &kp8v1_out, &vps, &hdl, &tok) == HKS_SUCCESS, "T1h: 3-stage Verify Init for empty sig");
        struct HuksBlob empty_sig = { NULL, 0 };
        CHECK(h->Finish(h, &hdl, &vps, &empty_sig, &dummy_out) == HKS_ERROR_INVALID_ARGUMENT,
              "T1h: 3-stage Verify Finish(empty sig) returns INVALID_ARGUMENT (-3), not -4");
    }
}

/* ============================================================================
 * T2: huawei_id_svc JWT HksUpdate -> HksFinish & huks_ca_hdi.c Buffer Semantics
 * ============================================================================ */

static void test_t2_huawei_id_finish14_and_boundaries(struct IHuks *h)
{
    uint8_t psbuf[512];
    uint8_t ec_kb_buf[1024], rsa_kb_buf[1024], hmac_kb_buf[1024], aes_kb_buf[1024];

    /* Generate ECC P-256 key (exact huawei_id_svc JWT signing algorithm) */
    ps_item_t ec_gen[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet ec_gps = { psbuf, build_ps(psbuf, sizeof(psbuf), ec_gen, 4) };
    struct HuksBlob ec_alias = { (uint8_t *)"hwid_jwt_ecc256", 15 };
    struct HuksBlob empty = { NULL, 0 };
    struct HuksBlob ec_kb = { ec_kb_buf, sizeof(ec_kb_buf) };
    CHECK(h->GenerateKey(h, &ec_alias, &ec_gps, &empty, &ec_kb) == HKS_SUCCESS, "T2a: GenerateKey ECC P-256");

    /* T2a: Exact libhuaweiid_svc.z.so (0x138850..0x138894) sequence:
     *   outData = { data = buf[3072], dataLen = 3072 }
     *   Init(SIGN) -> Update(jwtPayload, &outData) -> Finish(empty, &outData) WITHOUT resetting dataLen! */
    ps_item_t sign_ps_items[3] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    uint8_t sps_buf[256];
    struct HuksParamSet sps = { sps_buf, build_ps(sps_buf, sizeof(sps_buf), sign_ps_items, 3) };
    uint8_t h_buf[16], tok_buf[64];
    struct HuksBlob hdl = { h_buf, sizeof(h_buf) }, tok = { tok_buf, sizeof(tok_buf) };
    CHECK(h->Init(h, &ec_kb, &sps, &hdl, &tok) == HKS_SUCCESS, "T2a: Init ECC SIGN");

    uint8_t jwt_out_buf[3072];
    memset(jwt_out_buf, 0, sizeof(jwt_out_buf));
    struct HuksBlob jwt_out = { jwt_out_buf, 3072U };
    const uint8_t jwt_hdr_payload[] = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWp1bi10ZXN0In0";
    struct HuksBlob jwt_in = { (uint8_t *)jwt_hdr_payload, (uint32_t)(sizeof(jwt_hdr_payload) - 1) };
    struct HuksBlob empty_in = { (uint8_t *)"", 0 };

    CHECK(h->Update(h, &hdl, &sps, &jwt_in, &jwt_out) == HKS_SUCCESS, "T2a: HksUpdate(SIGN) succeeds");
    CHECK(jwt_out.dataLen == 3072U, "T2a: HksUpdate(SIGN) preserves outData.dataLen == 3072");
    CHECK(h->Finish(h, &hdl, &sps, &empty_in, &jwt_out) == HKS_SUCCESS,
          "T2a: HksFinish(SIGN) succeeds reusing same outData (eliminates -14!)");
    CHECK(jwt_out.dataLen >= 64U && jwt_out.dataLen <= 128U, "T2a: ECDSA P-256 DER sig plausible length");

    /* Verify produced JWT signature */
    sign_ps_items[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    uint8_t vps_buf[256];
    struct HuksParamSet vps = { vps_buf, build_ps(vps_buf, sizeof(vps_buf), sign_ps_items, 3) };
    CHECK(h->Verify(h, &ec_kb, &vps, &jwt_in, &jwt_out) == HKS_SUCCESS, "T2a: JWT ECDSA signature verifies");

    /* Also test exact sequence with RSA-2048 SIGN */
    ps_item_t rsa_gen[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
        pi_u32(HKS_TAG_KEY_SIZE, 2048U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
    };
    struct HuksParamSet rsa_gps = { psbuf, build_ps(psbuf, sizeof(psbuf), rsa_gen, 5) };
    struct HuksBlob rsa_alias = { (uint8_t *)"hwid_jwt_rsa2048", 16 };
    struct HuksBlob rsa_kb = { rsa_kb_buf, sizeof(rsa_kb_buf) };
    CHECK(h->GenerateKey(h, &rsa_alias, &rsa_gps, &empty, &rsa_kb) == HKS_SUCCESS, "T2a: GenerateKey RSA-2048");

    ps_item_t rsa_sp[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
    };
    struct HuksParamSet rsps = { sps_buf, build_ps(sps_buf, sizeof(sps_buf), rsa_sp, 4) };
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &rsa_kb, &rsps, &hdl, &tok) == HKS_SUCCESS, "T2a: Init RSA-2048 SIGN");
    jwt_out.dataLen = 3072U;
    CHECK(h->Update(h, &hdl, &rsps, &jwt_in, &jwt_out) == HKS_SUCCESS && jwt_out.dataLen == 3072U,
          "T2a: RSA-2048 Update preserves 3072");
    CHECK(h->Finish(h, &hdl, &rsps, &empty_in, &jwt_out) == HKS_SUCCESS && jwt_out.dataLen == 256U,
          "T2a: RSA-2048 Finish produces 256B sig");

    /* T2b: Update(SIGN) with {NULL, 0} keeps dataLen == 0 */
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &ec_kb, &sps, &hdl, &tok) == HKS_SUCCESS, "T2b: Init ECC SIGN");
    struct HuksBlob null_zero = { NULL, 0 };
    CHECK(h->Update(h, &hdl, &sps, &jwt_in, &null_zero) == HKS_SUCCESS && null_zero.dataLen == 0U,
          "T2b: Update(SIGN) with {NULL,0} keeps dataLen == 0");
    jwt_out.dataLen = 3072U;
    CHECK(h->Finish(h, &hdl, &sps, &empty_in, &jwt_out) == HKS_SUCCESS && jwt_out.dataLen >= 64U,
          "T2b: Finish after {NULL,0} Update succeeds");

    /* T2c: HMAC 3-stage Update preserves outData.dataLen */
    ps_item_t hm_gen[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet hmgps = { psbuf, build_ps(psbuf, sizeof(psbuf), hm_gen, 4) };
    struct HuksBlob hm_alias = { (uint8_t *)"hwid_hmac256", 12 };
    struct HuksBlob hm_kb = { hmac_kb_buf, sizeof(hmac_kb_buf) };
    CHECK(h->GenerateKey(h, &hm_alias, &hmgps, &empty, &hm_kb) == HKS_SUCCESS, "T2c: GenerateKey HMAC-256");
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &hm_kb, &hmgps, &hdl, &tok) == HKS_SUCCESS, "T2c: Init HMAC");
    uint8_t mac_buf[256];
    struct HuksBlob mac_out = { mac_buf, sizeof(mac_buf) };
    CHECK(h->Update(h, &hdl, &hmgps, &jwt_in, &mac_out) == HKS_SUCCESS && mac_out.dataLen == 256U,
          "T2c: HMAC Update preserves outData.dataLen == 256");
    CHECK(h->Finish(h, &hdl, &hmgps, &empty_in, &mac_out) == HKS_SUCCESS && mac_out.dataLen == 32U,
          "T2c: HMAC Finish outputs 32B MAC");

    /* T2d: huks_ca_hdi.c:111-125 exact check-order boundaries */
    /* 1) {data=NULL, dataLen=0} -> HKS_ERROR_BUFFER_TOO_SMALL (-7), NOT -14! */
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &ec_kb, &sps, &hdl, &tok) == HKS_SUCCESS, "T2d-1: Init");
    struct HuksBlob probe_zero = { NULL, 0 };
    CHECK(h->Finish(h, &hdl, &sps, &jwt_in, &probe_zero) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T2d-1: Finish({NULL, 0}) returns BUFFER_TOO_SMALL (-7), not NULL_POINTER (-14)");

    /* 2) {data=buf, dataLen=16} -> HKS_ERROR_BUFFER_TOO_SMALL (-7) */
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &ec_kb, &sps, &hdl, &tok) == HKS_SUCCESS, "T2d-2: Init");
    uint8_t tiny[16];
    struct HuksBlob tiny_out = { tiny, sizeof(tiny) };
    CHECK(h->Finish(h, &hdl, &sps, &jwt_in, &tiny_out) == HKS_ERROR_BUFFER_TOO_SMALL,
          "T2d-2: Finish({buf, 16}) returns BUFFER_TOO_SMALL (-7)");

    /* 3) {data=NULL, dataLen=3072} -> HKS_ERROR_NULL_POINTER (-14) */
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &ec_kb, &sps, &hdl, &tok) == HKS_SUCCESS, "T2d-3: Init");
    struct HuksBlob bad_null_big = { NULL, 3072U };
    CHECK(h->Finish(h, &hdl, &sps, &jwt_in, &bad_null_big) == HKS_ERROR_NULL_POINTER,
          "T2d-3: Finish({NULL, 3072}) still returns NULL_POINTER (-14)");

    /* T2e: AES cipher non-regression (buffered inline-tag GCM decrypt STILL zeros outData.dataLen = 0) */
    ps_item_t aes_gen[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
    };
    struct HuksParamSet aes_gps = { psbuf, build_ps(psbuf, sizeof(psbuf), aes_gen, 5) };
    struct HuksBlob aes_alias = { (uint8_t *)"t2e_aes_gcm", 11 };
    struct HuksBlob aes_kb = { aes_kb_buf, sizeof(aes_kb_buf) };
    CHECK(h->GenerateKey(h, &aes_alias, &aes_gps, &empty, &aes_kb) == HKS_SUCCESS, "T2e: GenerateKey AES-GCM");

    uint8_t nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    ps_item_t enc_items[5] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, nonce, sizeof(nonce)),
    };
    struct HuksParamSet eps = { sps_buf, build_ps(sps_buf, sizeof(sps_buf), enc_items, 5) };
    const uint8_t pt[] = "AES-GCM-inline-tag-must-zero-update-outlen";
    struct HuksBlob pt_in = { (uint8_t *)pt, (uint32_t)(sizeof(pt) - 1) };
    uint8_t ct_buf[256];
    struct HuksBlob ct_out = { ct_buf, sizeof(ct_buf) };
    CHECK(h->Encrypt(h, &aes_kb, &eps, &pt_in, &ct_out) == HKS_SUCCESS && ct_out.dataLen == pt_in.dataLen + 16U,
          "T2e: Encrypt AES-GCM");

    enc_items[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    struct HuksParamSet dps = { vps_buf, build_ps(vps_buf, sizeof(vps_buf), enc_items, 5) };
    hdl.dataLen = sizeof(h_buf); tok.dataLen = sizeof(tok_buf);
    CHECK(h->Init(h, &aes_kb, &dps, &hdl, &tok) == HKS_SUCCESS, "T2e: Init inline-tag AES-GCM Decrypt");
    uint8_t dec_buf[256];
    struct HuksBlob dec_out = { dec_buf, sizeof(dec_buf) };
    CHECK(h->Update(h, &hdl, &dps, &ct_out, &dec_out) == HKS_SUCCESS && dec_out.dataLen == 0U,
          "T2e: Buffered AES-GCM Decrypt Update STILL sets outData.dataLen == 0");
    dec_out.dataLen = sizeof(dec_buf);
    CHECK(h->Finish(h, &hdl, &dps, &empty_in, &dec_out) == HKS_SUCCESS &&
          dec_out.dataLen == pt_in.dataLen && memcmp(dec_buf, pt, pt_in.dataLen) == 0,
          "T2e: Buffered AES-GCM Decrypt Finish recovers exact plaintext");
}

/* ============================================================================
 * T3: Anonymous Attestation DcmBlob Wire Format & 4-Cert Chain Non-Regression
 * ============================================================================ */

/* Exact C replica of HarmonyOS 7.0 libdevice_cert_mgr_service.z.so:
 *   HandleAnonymousAttestRemoteRequest (1 <= total <= 8192)
 *   + ParseAppIdAndCert (0x945d4..0x94814 / 0x96200..0x96464)
 *   + CertChainParser::Parse(certBlob, 3) (0x83284 -> 0x8339c: strict off == cert_size) */
static bool dcm_parse_app_id_and_cert(const uint8_t *blob, uint32_t blob_len,
                                      const uint8_t **out_appid, uint32_t *out_appid_len,
                                      const uint8_t **out_cert, uint32_t *out_cert_len)
{
    if (!blob || blob_len < 16U || blob_len > 8192U) return false;
    uint32_t app_len = 0;
    memcpy(&app_len, blob, 4U);
    if (app_len == 0U || app_len > 512U) return false;
    if (4ULL + (uint64_t)app_len > (uint64_t)blob_len) return false;
    uint32_t aligned_app = (app_len + 3U) & ~3U;
    /* Verify zero-padding bytes are strictly 0x00 */
    for (uint32_t i = app_len; i < aligned_app; ++i) {
        if (blob[4U + i] != 0U) return false;
    }
    uint64_t cert_len_off = 4ULL + (uint64_t)aligned_app;
    if (cert_len_off + 4ULL > (uint64_t)blob_len) return false;
    uint32_t cert_size = 0;
    memcpy(&cert_size, blob + cert_len_off, 4U);
    if (cert_size <= 8U || cert_size > 8192U) return false;
    uint64_t cert_off = cert_len_off + 4ULL;
    if (cert_off + (uint64_t)cert_size != (uint64_t)blob_len) return false;

    /* Inner 3-cert container: [u32 3][u32 len0][der0][pad4][u32 len1][der1][pad4][u32 len2][der2][pad4] */
    const uint8_t *inner = blob + cert_off;
    uint32_t cnt = 0U;
    memcpy(&cnt, inner, 4U);
    if (cnt != 3U) return false;
    uint32_t off = 4U;
    const uint8_t *c0_ptr = NULL;
    uint32_t c0_len = 0U;
    for (uint32_t i = 0U; i < 3U; ++i) {
        if (off + 4U >= cert_size) return false;
        uint32_t clen = 0U;
        memcpy(&clen, inner + off, 4U);
        off += 4U;
        if (clen == 0U || clen > 8192U) return false;
        uint32_t aligned_c = (clen + 3U) & ~3U;
        if ((uint64_t)off + (uint64_t)aligned_c > (uint64_t)cert_size) return false;
        for (uint32_t pzi = clen; pzi < aligned_c; ++pzi) {
            if (inner[off + pzi] != 0U) return false;
        }
        const unsigned char *p = inner + off;
        X509 *x = d2i_X509(NULL, &p, (long)clen);
        if (!x) return false;
        bool exact_der = (p == inner + off + clen);
        X509_free(x);
        if (!exact_der) return false;
        if (i == 0U) {
            c0_ptr = inner + off;
            c0_len = clen;
        }
        off += aligned_c;
    }
    if (off != cert_size) return false;

    if (out_appid) *out_appid = blob + 4U;
    if (out_appid_len) *out_appid_len = app_len;
    if (out_cert) *out_cert = c0_ptr;
    if (out_cert_len) *out_cert_len = c0_len;
    return true;
}

static bool verify_4cert_chain_blob(const uint8_t *blob, uint32_t blob_len,
                                    const uint8_t **out_c0, uint32_t *out_c0_len)
{
    if (!blob || blob_len < 16U) return false;
    uint32_t cnt = 0;
    memcpy(&cnt, blob, 4U);
    if (cnt != 4U) return false;
    uint32_t pos = 4U;
    for (uint32_t i = 0; i < 4U; ++i) {
        if (pos + 4U > blob_len) return false;
        uint32_t clen = 0;
        memcpy(&clen, blob + pos, 4U);
        pos += 4U;
        uint32_t aligned = (clen + 3U) & ~3U;
        if (clen == 0U || (uint64_t)pos + (uint64_t)aligned > (uint64_t)blob_len) return false;
        const unsigned char *p = blob + pos;
        X509 *x = d2i_X509(NULL, &p, (long)clen);
        if (!x) return false;
        X509_free(x);
        if (i == 0U) {
            if (out_c0) *out_c0 = blob + pos;
            if (out_c0_len) *out_c0_len = clen;
        }
        pos += aligned;
    }
    return (pos == blob_len);
}

static void test_t3_anonymous_attestation_and_cache(struct IHuks *h)
{
    uint8_t psbuf[2048];
    uint8_t ec_kb_buf[1024], ec_kb2_buf[1024];
    uint8_t cert_out_buf[16384];

    ps_item_t ec_gen[4] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 256U),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet gps = { psbuf, build_ps(psbuf, sizeof(psbuf), ec_gen, 4) };
    struct HuksBlob empty = { NULL, 0 };
    struct HuksBlob alias1 = { (uint8_t *)"dcm_anon_key1", 13 };
    struct HuksBlob kb1 = { ec_kb_buf, sizeof(ec_kb_buf) };
    CHECK(h->GenerateKey(h, &alias1, &gps, &empty, &kb1) == HKS_SUCCESS, "T3: GenerateKey key1");

    /* T3a: Anonymous AttestKey across all 4-byte alignment residues + boundary 512 */
    static const uint32_t app_lens[] = { 1U, 2U, 3U, 4U, 5U, 15U, 64U, 512U };
    for (size_t i = 0; i < sizeof(app_lens) / sizeof(app_lens[0]); ++i) {
        uint32_t alen = app_lens[i];
        uint8_t app_data[512];
        for (uint32_t j = 0; j < alen; ++j) app_data[j] = (uint8_t)('a' + (j % 26U));
        char chal[32];
        snprintf(chal, sizeof(chal), "anon-chal-%zu", i);
        ps_item_t ap[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, app_data, alen),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps = { psbuf, build_ps(psbuf, sizeof(psbuf), ap, 3) };
        struct HuksBlob out = { cert_out_buf, sizeof(cert_out_buf) };
        CHECK(h->AttestKey(h, &kb1, &aps, &out) == HKS_SUCCESS, "T3a: Anon AttestKey succeeds");
        const uint8_t *p_app = NULL, *p_cert = NULL;
        uint32_t p_alen = 0, p_clen = 0;
        CHECK(dcm_parse_app_id_and_cert(cert_out_buf, out.dataLen, &p_app, &p_alen, &p_cert, &p_clen),
              "T3a: ParseAppIdAndCert passes with exact 4B zero-pad and valid X.509 DER");
        CHECK(p_alen == alen && memcmp(p_app, app_data, alen) == 0,
              "T3a: parsed appId matches exact input bytes");
    }

    /* T3b: Fail-Closed appId validation — omitted OR explicit empty appId MUST fail (-3), never fabricate */
    {
        const char *chal = "anon-chal-no-appid";
        ps_item_t ap[2] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps = { psbuf, build_ps(psbuf, sizeof(psbuf), ap, 2) };
        struct HuksBlob out = { cert_out_buf, sizeof(cert_out_buf) };
        CHECK(h->AttestKey(h, &kb1, &aps, &out) == HKS_ERROR_INVALID_ARGUMENT,
              "T3b: Anon AttestKey omitted appId Fail-Closed rejected (-3)");

        ps_item_t ap_empty[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "", 0U),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        aps.dataLen = build_ps(psbuf, sizeof(psbuf), ap_empty, 3);
        out.dataLen = sizeof(cert_out_buf);
        CHECK(h->AttestKey(h, &kb1, &aps, &out) == HKS_ERROR_INVALID_ARGUMENT,
              "T3b: Anon AttestKey explicit empty appId Fail-Closed rejected (-3)");
    }

    /* T3c: Boundary rejections */
    {
        uint8_t big_app[513];
        memset(big_app, 'Z', sizeof(big_app));
        ps_item_t ap_big[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "chal-513", 8),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, big_app, 513U),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps = { psbuf, build_ps(psbuf, sizeof(psbuf), ap_big, 3) };
        struct HuksBlob out = { cert_out_buf, sizeof(cert_out_buf) };
        CHECK(h->AttestKey(h, &kb1, &aps, &out) == HKS_ERROR_INVALID_ARGUMENT,
              "T3c: appIdLen == 513 rejected (-3)");

        ps_item_t ap_mode[2] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "chal-mode", 9),
            pi_u32(HKS_TAG_ATTESTATION_MODE, 2U),
        };
        aps.dataLen = build_ps(psbuf, sizeof(psbuf), ap_mode, 2);
        CHECK(h->AttestKey(h, &kb1, &aps, &out) == HKS_ERROR_INVALID_ARGUMENT,
              "T3c: invalid attestation_mode == 2 rejected (-3)");
    }

    /* T3d: Cache isolation & interoperability (Normal -> Anon -> Normal AND Anon -> Normal) */
    {
        const char *chal_shared = "shared-chal-normal-first";
        const char *appid_s = "com.huawei.dcm.cache.test";
        ps_item_t ap_norm[2] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal_shared, (uint32_t)strlen(chal_shared)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, appid_s, (uint32_t)strlen(appid_s)),
        };
        struct HuksParamSet aps_n = { psbuf, build_ps(psbuf, sizeof(psbuf), ap_norm, 2) };
        uint8_t norm_buf[16384];
        struct HuksBlob norm_out = { norm_buf, sizeof(norm_buf) };
        CHECK(h->AttestKey(h, &kb1, &aps_n, &norm_out) == HKS_SUCCESS, "T3d-1: Normal AttestKey");
        const uint8_t *norm_c0 = NULL;
        uint32_t norm_c0_len = 0;
        CHECK(verify_4cert_chain_blob(norm_buf, norm_out.dataLen, &norm_c0, &norm_c0_len),
              "T3d-1: Normal AttestKey returns valid 4-cert chain");

        /* Now Anon with SAME challenge hits cache and extracts exact same cert[0] */
        ps_item_t ap_anon[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal_shared, (uint32_t)strlen(chal_shared)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, appid_s, (uint32_t)strlen(appid_s)),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps_a = { psbuf, build_ps(psbuf, sizeof(psbuf), ap_anon, 3) };
        struct HuksBlob anon_out = { cert_out_buf, sizeof(cert_out_buf) };
        CHECK(h->AttestKey(h, &kb1, &aps_a, &anon_out) == HKS_SUCCESS, "T3d-2: Anon AttestKey on cached challenge");
        const uint8_t *p_app = NULL, *p_cert = NULL;
        uint32_t p_alen = 0, p_clen = 0;
        CHECK(dcm_parse_app_id_and_cert(cert_out_buf, anon_out.dataLen, &p_app, &p_alen, &p_cert, &p_clen),
              "T3d-2: Cached Anon DcmBlob parses cleanly");
        CHECK(p_clen == norm_c0_len && memcmp(p_cert, norm_c0, norm_c0_len) == 0,
              "T3d-2: Cached Anon cert matches cached cert[0] bit-for-bit");

        /* Follow-up Normal AttestKey STILL returns full 4-cert chain */
        uint8_t norm2_buf[16384];
        struct HuksBlob norm2_out = { norm2_buf, sizeof(norm2_buf) };
        aps_n.dataLen = build_ps(psbuf, sizeof(psbuf), ap_norm, 2);
        CHECK(h->AttestKey(h, &kb1, &aps_n, &norm2_out) == HKS_SUCCESS &&
              norm2_out.dataLen == norm_out.dataLen &&
              memcmp(norm2_buf, norm_buf, norm_out.dataLen) == 0,
              "T3d-3: Follow-up Normal AttestKey still returns intact 4-cert chain");

        /* Reverse order on fresh key2: Anon FIRST -> Normal SECOND with same challenge */
        gps.dataLen = build_ps(psbuf, sizeof(psbuf), ec_gen, 4);
        struct HuksBlob alias2 = { (uint8_t *)"dcm_anon_key2", 13 };
        struct HuksBlob kb2 = { ec_kb2_buf, sizeof(ec_kb2_buf) };
        CHECK(h->GenerateKey(h, &alias2, &gps, &empty, &kb2) == HKS_SUCCESS, "T3d-4: GenerateKey key2");

        const char *chal2 = "shared-chal-anon-first";
        ps_item_t ap2_a[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal2, (uint32_t)strlen(chal2)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "abc", 3),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps2_a = { psbuf, build_ps(psbuf, sizeof(psbuf), ap2_a, 3) };
        anon_out.dataLen = sizeof(cert_out_buf);
        CHECK(h->AttestKey(h, &kb2, &aps2_a, &anon_out) == HKS_SUCCESS, "T3d-4: Anon-first AttestKey");
        CHECK(dcm_parse_app_id_and_cert(cert_out_buf, anon_out.dataLen, &p_app, &p_alen, &p_cert, &p_clen),
              "T3d-4: Anon-first DcmBlob valid");
        uint8_t saved_c0[4096];
        CHECK(p_clen <= sizeof(saved_c0), "T3d-4: cert fits");
        memcpy(saved_c0, p_cert, p_clen);
        uint32_t saved_c0_len = p_clen;

        ps_item_t ap2_n[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal2, (uint32_t)strlen(chal2)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "abc", 3),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_DEFAULT),
        };
        struct HuksParamSet aps2_n = { psbuf, build_ps(psbuf, sizeof(psbuf), ap2_n, 3) };
        norm_out.dataLen = sizeof(norm_buf);
        CHECK(h->AttestKey(h, &kb2, &aps2_n, &norm_out) == HKS_SUCCESS, "T3d-5: Normal-second AttestKey");
        CHECK(verify_4cert_chain_blob(norm_buf, norm_out.dataLen, &norm_c0, &norm_c0_len) &&
              norm_c0_len == saved_c0_len && memcmp(norm_c0, saved_c0, saved_c0_len) == 0,
              "T3d-5: Normal-second gets intact 4-cert chain matching Anon cert[0]");

        /* Oversized cert (>8192B) fails atomically WITHOUT clobbering cached key2 */
        pthread_mutex_lock(&g_mock_cfg_mu);
        g_mock_force_oversize_cert = true;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        ps_item_t ap_over[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "chal-oversize", 13),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "abc", 3),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps_over = { psbuf, build_ps(psbuf, sizeof(psbuf), ap_over, 3) };
        anon_out.dataLen = sizeof(cert_out_buf);
        int32_t over_rc = h->AttestKey(h, &kb2, &aps_over, &anon_out);
        pthread_mutex_lock(&g_mock_cfg_mu);
        g_mock_force_oversize_cert = false;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        CHECK(over_rc == HKS_ERROR_HARDWARE_FAILURE, "T3d-6: >8192B cert rejected with HARDWARE_FAILURE (-11)");
        /* Key2 must still have its previous cached challenge intact! */
        aps2_n.dataLen = build_ps(psbuf, sizeof(psbuf), ap2_n, 3);
        norm2_out.dataLen = sizeof(norm2_buf);
        CHECK(h->AttestKey(h, &kb2, &aps2_n, &norm2_out) == HKS_SUCCESS &&
              norm2_out.dataLen == norm_out.dataLen &&
              memcmp(norm2_buf, norm_buf, norm_out.dataLen) == 0,
              "T3d-6: Failed oversize Anon AttestKey left previous .mthw key untouched");

        /* T3d-7: Different appId with SAME challenge MUST NOT hit stale cache */
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t gen_before_diff = g_mock_asym_gen_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        ps_item_t ap2_diff[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal2, (uint32_t)strlen(chal2)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "xyz.other.app", 13),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps2_diff = { psbuf, build_ps(psbuf, sizeof(psbuf), ap2_diff, 3) };
        anon_out.dataLen = sizeof(cert_out_buf);
        CHECK(h->AttestKey(h, &kb2, &aps2_diff, &anon_out) == HKS_SUCCESS,
              "T3d-7: Anon AttestKey with same chal + different appId succeeds");
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t gen_after_diff = g_mock_asym_gen_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        CHECK(gen_after_diff == gen_before_diff + 1U,
              "T3d-7: Different appId forced fresh KM3 attestation (zero stale cache poisoning)");
        CHECK(dcm_parse_app_id_and_cert(cert_out_buf, anon_out.dataLen, &p_app, &p_alen, &p_cert, &p_clen) &&
              p_alen == 13U && memcmp(p_app, "xyz.other.app", 13U) == 0,
              "T3d-7: Fresh DcmBlob carries new appId");

        /* T3d-8: Small output buffer on cache-miss returns -7 atomically WITHOUT clobbering .mthw */
        uint8_t saved_diff_blob[8192];
        CHECK(anon_out.dataLen <= sizeof(saved_diff_blob), "T3d-8: fit saved_diff_blob");
        memcpy(saved_diff_blob, cert_out_buf, anon_out.dataLen);
        uint32_t saved_diff_len = anon_out.dataLen;

        ps_item_t ap_small[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "chal-small-buf-atomic", 21),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "com.huawei.small", 16),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps_small = { psbuf, build_ps(psbuf, sizeof(psbuf), ap_small, 3) };
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t del_before_small = g_mock_del_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        struct HuksBlob small16 = { cert_out_buf, 16U };
        CHECK(h->AttestKey(h, &kb2, &aps_small, &small16) == HKS_ERROR_BUFFER_TOO_SMALL,
              "T3d-8: Small buffer (16B) on cache-miss returns BUFFER_TOO_SMALL (-7)");
        struct HuksBlob probe0 = { NULL, 0U };
        CHECK(h->AttestKey(h, &kb2, &aps_small, &probe0) == HKS_ERROR_BUFFER_TOO_SMALL,
              "T3d-8: Zero buffer ({NULL,0}) on cache-miss returns BUFFER_TOO_SMALL (-7)");
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t del_after_small = g_mock_del_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        CHECK(del_after_small == del_before_small + 2U,
              "T3d-8: Both abandoned KM3 temp keys cleaned up without touching old key");

        /* Key2's previous cached (chal2, "xyz.other.app") cert MUST still hit cache bit-for-bit! */
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t gen_before_recheck = g_mock_asym_gen_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        aps2_diff.dataLen = build_ps(psbuf, sizeof(psbuf), ap2_diff, 3);
        anon_out.dataLen = sizeof(cert_out_buf);
        CHECK(h->AttestKey(h, &kb2, &aps2_diff, &anon_out) == HKS_SUCCESS &&
              anon_out.dataLen == saved_diff_len &&
              memcmp(cert_out_buf, saved_diff_blob, saved_diff_len) == 0,
              "T3d-8: Failed small-buffer AttestKey left previous .mthw cert intact bit-for-bit");
        pthread_mutex_lock(&g_mock_cfg_mu);
        uint32_t gen_after_recheck = g_mock_asym_gen_count;
        pthread_mutex_unlock(&g_mock_cfg_mu);
        CHECK(gen_after_recheck == gen_before_recheck,
              "T3d-8: Re-attesting previous (chal2, xyz.other.app) still hits cache (zero key clobber)");
    }
}

/* ============================================================================
 * T4: 4-Thread Concurrent TSan Stress
 * ============================================================================ */

struct worker_arg {
    struct IHuks *h;
    int tid;
};

static void *tsan_worker(void *arg)
{
    struct worker_arg *wa = (struct worker_arg *)arg;
    struct IHuks *h = wa->h;
    int tid = wa->tid;
    uint8_t psbuf[512], kb_buf[1024], out_buf[16384];

    for (int iter = 0; iter < 4; ++iter) {
        /* 1. Ed25519 import + 3-stage sign + verify */
        uint8_t mat84[84];
        struct HksKeyMaterial25519 hdr = { HKS_ALG_ED25519, 256U, 32U, 32U, 0U };
        memcpy(mat84, &hdr, 20);
        memcpy(mat84 + 20, k_rfc8032_v2_pub, 32);
        memcpy(mat84 + 52, k_rfc8032_v2_priv, 32);
        ps_item_t imp[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256U),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
        };
        struct HuksParamSet ps = { psbuf, build_ps(psbuf, sizeof(psbuf), imp, 4) };
        char al[48];
        snprintf(al, sizeof(al), "tsan_ed_%d_%d", tid, iter);
        struct HuksBlob alias = { (uint8_t *)al, (uint32_t)strlen(al) };
        struct HuksBlob kin = { mat84, sizeof(mat84) };
        struct HuksBlob kout = { kb_buf, sizeof(kb_buf) };
        CHECK_CONT(h->ImportKey(h, &alias, &kin, &ps, &kout) == HKS_SUCCESS, "T4: Ed25519 ImportKey");

        ps_item_t sp[2] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        };
        uint8_t sps_b[256];
        struct HuksParamSet sps = { sps_b, build_ps(sps_b, sizeof(sps_b), sp, 2) };
        uint8_t hb[16], tb[64];
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        struct HuksBlob msg = { (uint8_t *)k_rfc8032_v2_msg, 1 };
        struct HuksBlob empty_in = { (uint8_t *)"", 0 };
        struct HuksBlob sout = { out_buf, 3072U };
        CHECK_CONT(h->Init(h, &kout, &sps, &hdl, &tok) == HKS_SUCCESS, "T4: Ed25519 Init");
        CHECK_CONT(h->Update(h, &hdl, &sps, &msg, &sout) == HKS_SUCCESS && sout.dataLen == 3072U,
                   "T4: Ed25519 Update preserves 3072");
        CHECK_CONT(h->Finish(h, &hdl, &sps, &empty_in, &sout) == HKS_SUCCESS &&
                   sout.dataLen == 64U && memcmp(out_buf, k_rfc8032_v2_sig, 64) == 0,
                   "T4: Ed25519 Finish exact RFC 8032 sig");

        /* 2. Concurrent ECC GenerateKey + Anon AttestKey */
        ps_item_t eg[4] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_KEY_SIZE, 256U),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        };
        struct HuksParamSet egps = { psbuf, build_ps(psbuf, sizeof(psbuf), eg, 4) };
        snprintf(al, sizeof(al), "tsan_ec_%d_%d", tid, iter);
        alias.dataLen = (uint32_t)strlen(al);
        struct HuksBlob empty = { NULL, 0 };
        kout.dataLen = sizeof(kb_buf);
        CHECK_CONT(h->GenerateKey(h, &alias, &egps, &empty, &kout) == HKS_SUCCESS, "T4: ECC GenerateKey");

        char chal[48], aid[48];
        snprintf(chal, sizeof(chal), "tsan-c-%d-%d", tid, iter);
        snprintf(aid, sizeof(aid), "tsan.app.%d.%d", tid, iter);
        ps_item_t ap[3] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, aid, (uint32_t)strlen(aid)),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps = { psbuf, build_ps(psbuf, sizeof(psbuf), ap, 3) };
        struct HuksBlob aout = { out_buf, sizeof(out_buf) };
        CHECK_CONT(h->AttestKey(h, &kout, &aps, &aout) == HKS_SUCCESS, "T4: Anon AttestKey");
        const uint8_t *pa = NULL, *pc = NULL;
        uint32_t pal = 0, pcl = 0;
        CHECK_CONT(dcm_parse_app_id_and_cert(out_buf, aout.dataLen, &pa, &pal, &pc, &pcl) &&
                   pal == (uint32_t)strlen(aid) && memcmp(pa, aid, pal) == 0,
                   "T4: Anon DcmBlob valid under concurrency");
    }
    return NULL;
}

static void test_t4_concurrent_tsan(struct IHuks *h)
{
    pthread_t th[4];
    struct worker_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].h = h;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "T4: spawn worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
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

    char sdir[160], stdir[160];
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
        test_t1_ed25519_full_suite(h);
        test_t2_huawei_id_finish14_and_boundaries(h);
        test_t3_anonymous_attestation_and_cache(h);
        test_t4_concurrent_tsan(h);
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
    printf("TEST_AG_HUKS_ED25519_FINISH14_ANONATTEST: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
