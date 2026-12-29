/* SPDX-License-Identifier: Apache-2.0
 * test_p1_17a_huks_hardening.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * anti-regression test suite for dijun P1-17A huks-mitee hardening:
 *   T1: HKS_TAG_KEY_ACCESS_GROUP (0x5000020b) alias_*.ref isolation vs
 *       HKS_TAG_DEVELOPER_ID (0x5000020c) non-contamination.
 *   T2: Strict Fail-Closed (-4) on unsupported digests (SM3/MD5/unknown) across
 *       HMAC, HKDF, PBKDF2, RSA, ECC, Ed25519 while preserving HKS_DIGEST_NONE.
 *   T3: Strict Fail-Closed (-4) on unsupported AES modes (OFB/CFB/CCM/unknown),
 *       OpenSSL reference vector parity for AES-192-ECB/CTR, and Fail-Closed (-4)
 *       when EVP_aes_192_ecb / EVP_aes_192_ctr symbols are absent.
 *   T4: RSA padding (NONE/invalid -> -4 on sign & DIRECT_KM3 decrypt, soft NONE
 *       preserved), HKS_TAG_MGF_DIGEST (31), and HKS_TAG_RSA_PSS_SALT_LEN_TYPE (30).
 *   T5: Non-destructive AttestKey across changing challenges (primary pubkey
 *       unchanged, pre/post signatures verify 100%, primary key_blob never deleted,
 *       ephemeral attestation key_blobs always released).
 *   T6: HarmonyOS 7.0 dcm_service 3-cert anonymous attestation container wire
 *       contract ([appId][pad4][cert_size][u32 3][3 certs], off == cert_size,
 *       exact 8192B pass vs 8196B reject, <3 certs reject, 3-cert anon pass).
 *   T7: 4-thread TSan concurrency stress and strict fd_delta == 0.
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
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

DIJUN_STATIC_ASSERT(DIJUN_HKS_TAG_KEY_ACCESS_GROUP == 0x5000020bu, "KEY_ACCESS_GROUP must be 0x5000020b");
DIJUN_STATIC_ASSERT(DIJUN_HKS_TAG_DEVELOPER_ID == 0x5000020cu, "DEVELOPER_ID must be 0x5000020c");
DIJUN_STATIC_ASSERT(HKS_TAG_RSA_PSS_SALT_LEN_TYPE == 0x2000001eu, "RSA_PSS_SALT_LEN_TYPE must be 0x2000001e");
DIJUN_STATIC_ASSERT(HKS_TAG_MGF_DIGEST == 0x2000001fu, "MGF_DIGEST must be 0x2000001f");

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
    int32_t  i32;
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
    x.i32 = v;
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
        if (tt == HKS_TAG_TYPE_UINT) {
            p.uint32Param = items[i].u32;
        } else if (tt == HKS_TAG_TYPE_INT) {
            p.int32Param = items[i].i32;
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

static int32_t km_call_direct(uint32_t peer_uid, uint16_t opcode, uint32_t aux_u32,
                              const void *b0, uint32_t l0,
                              const void *b1, uint32_t l1,
                              const void *b2, uint32_t l2,
                              const void *b3, uint32_t l3,
                              uint8_t *out0, uint32_t out0_cap, uint32_t *out0_len)
{
    uint8_t req[DIJUN_SC_MAX_PAYLOAD];
    uint8_t resp[DIJUN_SC_MAX_PAYLOAD];
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.aux_u32 = aux_u32;
    const void *bs[4] = { b0, b1, b2, b3 };
    uint32_t ls[4] = { l0, l1, l2, l3 };
    size_t off = sizeof(wh);
    for (int i = 0; i < 4; ++i) {
        if (bs[i]) {
            wh.present_mask |= (1u << i);
            wh.blob_lens[i] = ls[i];
            if (off + ls[i] > sizeof(req)) return HKS_ERROR_INVALID_ARGUMENT;
            if (ls[i] > 0u) memcpy(req + off, bs[i], ls[i]);
            off += ls[i];
        }
    }
    memcpy(req, &wh, sizeof(wh));
    uint32_t rlen = 0u;
    int32_t rc = dijun_km_dispatch(-1, peer_uid, opcode, req, (uint32_t)off, resp, sizeof(resp), &rlen);
    if (rc == HKS_SUCCESS && out0 && out0_len) {
        if (rlen < sizeof(wh)) return HKS_ERROR_COMMUNICATION_FAILURE;
        struct dijun_km_wire_hdr rwh;
        memcpy(&rwh, resp, sizeof(rwh));
        if (rwh.blob_lens[0] > out0_cap || sizeof(wh) + rwh.blob_lens[0] > rlen) {
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        if (rwh.blob_lens[0] > 0u) {
            memcpy(out0, resp + sizeof(wh), rwh.blob_lens[0]);
        }
        *out0_len = rwh.blob_lens[0];
    }
    return rc;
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
 * Mock MiTEE KeyMint V3 with full RSA-OAEP/PSS/PKCS1 + ECC + Cert-Count/Size
 * Controls + Key-Deletion Spy (tracks primary key_blob vs ephemeral key_blobs)
 * ============================================================================ */

#define MOCK_KM3_ASYM_MAGIC 0x4D4B3341u

struct km3_op_handle {
    int32_t  purpose;
    bool     is_asym;
    int32_t  digest;
    int32_t  mgf_digest;
    int32_t  padding;
    uint8_t  key[32];
    uint8_t  nonce[12];
    uint8_t  aad[1024];
    uint32_t aad_len;
    uint8_t  buf[65536];
    uint32_t buf_len;
    EVP_PKEY *pkey;
};

static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_mock_cert_count_override = 0U; /* 0 = default 4 when challenged */
static uint32_t g_mock_exact_cert_der_lens[3] = { 0U, 0U, 0U };
static bool     g_mock_capture_next_asym_blob = false;
static uint8_t  g_mock_watched_primary_blob[4096];
static uint32_t g_mock_watched_primary_len = 0U;
static uint32_t g_mock_watched_primary_del_hits = 0U;
static uint32_t g_mock_ephemeral_del_hits = 0U;
static uint32_t g_mock_last_km3_mgf_digest = 0U;
static uint32_t g_mock_last_km3_padding = 0U;

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return false; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3-P117A");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunHardeningTest");
    return KM3_OK;
}

static uint8_t *make_cert_der_with_target_len(EVP_PKEY *pk, const char *cn, uint32_t target_der_len, uint32_t *out_len)
{
    static const uint8_t k_ed_seed[32] = {
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50
    };
    EVP_PKEY *signer = (target_der_len > 0U)
        ? EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, k_ed_seed, sizeof(k_ed_seed))
        : NULL;
    uint32_t pad = 0U;
    for (int attempt = 0; attempt < 8; ++attempt) {
        X509 *x = X509_new();
        if (!x) { EVP_PKEY_free(signer); return NULL; }
        X509_set_version(x, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
        X509_gmtime_adj(X509_get_notBefore(x), 0);
        X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
        X509_set_pubkey(x, pk);
        X509_NAME *name = X509_NAME_new();
        if (!name) { X509_free(x); EVP_PKEY_free(signer); return NULL; }
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
        X509_set_subject_name(x, name);
        X509_set_issuer_name(x, name);
        X509_NAME_free(name);
        if (pad > 0U) {
            uint8_t *big = (uint8_t *)malloc(pad);
            ASN1_OBJECT *obj = OBJ_txt2obj("1.3.6.1.4.1.99999.2", 1);
            ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
            if (big && obj && os) {
                memset(big, 0x5Au, pad);
                ASN1_OCTET_STRING_set(os, big, (int)pad);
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
        int sign_ok = signer ? X509_sign(x, signer, NULL) : X509_sign(x, pk, EVP_sha256());
        if (sign_ok <= 0) {
            X509_free(x);
            EVP_PKEY_free(signer);
            return NULL;
        }
        int len = i2d_X509(x, NULL);
        if (len <= 0) {
            X509_free(x);
            EVP_PKEY_free(signer);
            return NULL;
        }
        if (target_der_len == 0U || (uint32_t)len == target_der_len || attempt == 7) {
            uint8_t *der = (uint8_t *)malloc((size_t)len);
            if (!der) { X509_free(x); EVP_PKEY_free(signer); return NULL; }
            unsigned char *p = der;
            i2d_X509(x, &p);
            X509_free(x);
            EVP_PKEY_free(signer);
            *out_len = (uint32_t)len;
            return der;
        }
        X509_free(x);
        if ((uint32_t)len < target_der_len) {
            uint32_t diff = target_der_len - (uint32_t)len;
            pad += (pad == 0U && diff > 24U) ? (diff - 22U) : diff;
        } else {
            uint32_t over = (uint32_t)len - target_der_len;
            if (over >= pad) { EVP_PKEY_free(signer); return NULL; }
            pad -= over;
        }
    }
    EVP_PKEY_free(signer);
    return NULL;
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

        pthread_mutex_lock(&g_mock_mu);
        uint32_t ccnt_ov = g_mock_cert_count_override;
        uint32_t tlens[3] = {
            g_mock_exact_cert_der_lens[0],
            g_mock_exact_cert_der_lens[1],
            g_mock_exact_cert_der_lens[2]
        };
        if (g_mock_capture_next_asym_blob && 8U + (uint32_t)dlen <= sizeof(g_mock_watched_primary_blob)) {
            memcpy(g_mock_watched_primary_blob, kb, 8U + (size_t)dlen);
            g_mock_watched_primary_len = 8U + (uint32_t)dlen;
            g_mock_capture_next_asym_blob = false;
        }
        pthread_mutex_unlock(&g_mock_mu);

        uint32_t ccnt = has_chal ? (ccnt_ov ? ccnt_ov : 4U) : 1U;
        struct km3_cert *certs = (struct km3_cert *)calloc(ccnt, sizeof(*certs));
        if (!certs) { free(kb); EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }

        bool cert_ok = true;
        for (uint32_t i = 0; i < ccnt; ++i) {
            char cn[64];
            snprintf(cn, sizeof(cn), "P117AMockCert-%u", i);
            uint32_t tlen = (has_chal && i < 3U) ? tlens[i] : 0U;
            certs[i].der = make_cert_der_with_target_len(pk, cn, tlen, &certs[i].der_len);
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
    if (!kb || RAND_bytes(kb, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 32U;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t len)
{
    pthread_mutex_lock(&g_mock_mu);
    if (kb && len > 0U && g_mock_watched_primary_len > 0U &&
        len == g_mock_watched_primary_len &&
        memcmp(kb, g_mock_watched_primary_blob, len) == 0) {
        g_mock_watched_primary_del_hits++;
    } else if (kb && len > 8U) {
        uint32_t magic = 0U;
        memcpy(&magic, kb, 4U);
        if (magic == MOCK_KM3_ASYM_MAGIC) {
            g_mock_ephemeral_del_hits++;
        }
    }
    pthread_mutex_unlock(&g_mock_mu);
    return KM3_OK;
}

static const EVP_MD *km3_dig_to_evp(int32_t d)
{
    switch (d) {
    case KM3_DIGEST_SHA1:      return EVP_sha1();
    case KM3_DIGEST_SHA_2_224: return EVP_sha224();
    case KM3_DIGEST_SHA_2_256: return EVP_sha256();
    case KM3_DIGEST_SHA_2_384: return EVP_sha384();
    case KM3_DIGEST_SHA_2_512: return EVP_sha512();
    default:                   return NULL;
    }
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
    op->mgf_digest = KM3_DIGEST_SHA_2_256;
    op->padding = KM3_PAD_RSA_PKCS1_SIGN;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_DIGEST) op->digest = params[i].i32;
        if (params[i].tag == KM3_TAG_RSA_OAEP_MGF_DIGEST) op->mgf_digest = params[i].i32;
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
            pthread_mutex_lock(&g_mock_mu);
            g_mock_last_km3_mgf_digest = (uint32_t)op->mgf_digest;
            g_mock_last_km3_padding = (uint32_t)op->padding;
            pthread_mutex_unlock(&g_mock_mu);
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
        if (op->purpose == KM3_PURPOSE_SIGN) {
            const EVP_MD *md = km3_dig_to_evp(op->digest);
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            EVP_PKEY_CTX *pctx = NULL;
            if (mctx && md && EVP_DigestSignInit(mctx, &pctx, md, NULL, op->pkey) == 1) {
                bool ok = true;
                if (EVP_PKEY_base_id(op->pkey) == EVP_PKEY_RSA && pctx) {
                    int rpad = (op->padding == KM3_PAD_RSA_PSS) ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
                    ok = (EVP_PKEY_CTX_set_rsa_padding(pctx, rpad) > 0);
                    if (ok && rpad == RSA_PKCS1_PSS_PADDING) {
                        ok = (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1) > 0);
                    }
                }
                size_t slen = 0;
                if (ok && EVP_DigestSignUpdate(mctx, op->buf, op->buf_len) == 1 &&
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
        } else if (op->purpose == KM3_PURPOSE_DECRYPT && EVP_PKEY_base_id(op->pkey) == EVP_PKEY_RSA) {
            EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(op->pkey, NULL);
            if (pctx && EVP_PKEY_decrypt_init(pctx) == 1) {
                int rpad = (op->padding == KM3_PAD_RSA_OAEP) ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING;
                bool ok = (EVP_PKEY_CTX_set_rsa_padding(pctx, rpad) > 0);
                if (ok && rpad == RSA_PKCS1_OAEP_PADDING) {
                    const EVP_MD *md = km3_dig_to_evp(op->digest);
                    const EVP_MD *mgf = km3_dig_to_evp(op->mgf_digest);
                    ok = (md != NULL && mgf != NULL &&
                          EVP_PKEY_CTX_set_rsa_oaep_md(pctx, md) > 0 &&
                          EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf) > 0);
                }
                size_t plen = 0;
                if (ok && EVP_PKEY_decrypt(pctx, NULL, &plen, op->buf, op->buf_len) == 1 && plen > 0) {
                    uint8_t *ob = (uint8_t *)malloc(plen);
                    if (ob && EVP_PKEY_decrypt(pctx, ob, &plen, op->buf, op->buf_len) == 1) {
                        *out_buf = ob;
                        *out_len = (uint32_t)plen;
                        rc = KM3_OK;
                    } else {
                        free(ob);
                    }
                }
            }
            if (pctx) EVP_PKEY_CTX_free(pctx);
        }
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
 * T1: KEY_ACCESS_GROUP (0x5000020b) vs DEVELOPER_ID (0x5000020c) Isolation
 * ============================================================================ */

static void test_t1_access_group_vs_developer_id(void)
{
    uint32_t puid = 20030011u;
    const char *alias = "p117a_shared_alias";
    uint32_t alen = (uint32_t)strlen(alias);

    ps_item_t base_it[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_PROCESS_NAME, &puid, sizeof(puid)),
        pi_u32(HKS_TAG_USER_ID, 100u),
        pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        pi_u32(HKS_TAG_AUTH_STORAGE_LEVEL, 1u),
    };
    ps_item_t dev_it[10];
    memcpy(dev_it, base_it, sizeof(base_it));
    dev_it[9] = pi_bytes(DIJUN_HKS_TAG_DEVELOPER_ID, "dev_org_999", 11u);

    ps_item_t grp_a_it[10];
    memcpy(grp_a_it, base_it, sizeof(base_it));
    grp_a_it[9] = pi_bytes(DIJUN_HKS_TAG_KEY_ACCESS_GROUP, "grp_alpha", 9u);

    ps_item_t grp_b_it[11];
    memcpy(grp_b_it, base_it, sizeof(base_it));
    grp_b_it[9]  = pi_bytes(DIJUN_HKS_TAG_KEY_ACCESS_GROUP, "grp_beta", 8u);
    grp_b_it[10] = pi_bytes(DIJUN_HKS_TAG_DEVELOPER_ID, "dev_org_999", 11u);

    ps_item_t grp_b_nodev_it[10];
    memcpy(grp_b_nodev_it, base_it, sizeof(base_it));
    grp_b_nodev_it[9] = pi_bytes(DIJUN_HKS_TAG_KEY_ACCESS_GROUP, "grp_beta", 8u);

    uint8_t ps_priv[512], ps_dev[512], ps_ga[512], ps_gb[512], ps_gb_nodev[512];
    uint32_t l_priv = build_ps(ps_priv, sizeof(ps_priv), base_it, 9u);
    uint32_t l_dev  = build_ps(ps_dev, sizeof(ps_dev), dev_it, 10u);
    uint32_t l_ga   = build_ps(ps_ga, sizeof(ps_ga), grp_a_it, 10u);
    uint32_t l_gb   = build_ps(ps_gb, sizeof(ps_gb), grp_b_it, 11u);
    uint32_t l_gb_nd = build_ps(ps_gb_nodev, sizeof(ps_gb_nodev), grp_b_nodev_it, 10u);

    uint8_t kb_priv[512], kb_dev[512], kb_ga[512], kb_gb[512];
    uint32_t kl_priv = 0, kl_dev = 0, kl_ga = 0, kl_gb = 0;

    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         alias, alen, ps_priv, l_priv, NULL, 0u, NULL, 0u,
                         kb_priv, sizeof(kb_priv), &kl_priv) == HKS_SUCCESS, "T1: gen private key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         alias, alen, ps_dev, l_dev, NULL, 0u, NULL, 0u,
                         kb_dev, sizeof(kb_dev), &kl_dev) == HKS_SUCCESS, "T1: gen developer_id-only key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         alias, alen, ps_ga, l_ga, NULL, 0u, NULL, 0u,
                         kb_ga, sizeof(kb_ga), &kl_ga) == HKS_SUCCESS, "T1: gen grp_alpha key");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GENERATE_KEY, 512u,
                         alias, alen, ps_gb, l_gb, NULL, 0u, NULL, 0u,
                         kb_gb, sizeof(kb_gb), &kl_gb) == HKS_SUCCESS, "T1: gen grp_beta+dev key");

    /* Deleting private scope (no KEY_ACCESS_GROUP) MUST delete BOTH kb_priv AND kb_dev
     * because DEVELOPER_ID (0x5000020c) does NOT create a separate access group scope,
     * while grp_alpha and grp_beta (0x5000020b) MUST survive untouched! */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         alias, alen, ps_priv, l_priv, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T1: delete private scope");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_priv, kl_priv, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_ERROR_NOT_EXIST, "T1: kb_priv deleted");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_dev, kl_dev, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_ERROR_NOT_EXIST,
          "T1: kb_dev (DEVELOPER_ID 0x5000020c) shared private scope, did not trigger group isolation");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_ga, kl_ga, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T1: grp_alpha (0x5000020b) survived private delete");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_gb, kl_gb, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T1: grp_beta (0x5000020b) survived private delete");

    /* Deleting grp_beta using KEY_ACCESS_GROUP without DEVELOPER_ID deletes kb_gb while grp_alpha survives */
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_DELETE_KEY, 0u,
                         alias, alen, ps_gb_nodev, l_gb_nd, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T1: delete grp_beta without developer_id");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_gb, kl_gb, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_ERROR_NOT_EXIST, "T1: grp_beta deleted cleanly");
    CHECK(km_call_direct(DIJUN_UID_HUKS_SERVICE, DIJUN_KM_OP_GET_KEY_PROPS, 0u,
                         NULL, 0u, kb_ga, kl_ga, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T1: grp_alpha isolated from grp_beta delete");
}

/* ============================================================================
 * T2: Digest Fail-Closed (SM3 / MD5 / Unknown -> -4) & HKS_DIGEST_NONE Guard
 * ============================================================================ */

static void test_t2_digest_fail_closed(struct IHuks *h)
{
    uint8_t psb[512], out[512], kb_hmac[512], kb_ecc[512], kb_rsa[512], kb_ed[512];
    const uint8_t msg[] = "p117a-digest-fail-closed-vector";
    const uint8_t salt[] = "p117a-salt";
    const uint8_t info[] = "p117a-info";
    const uint8_t raw_hmac_key[32] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
    };

    /* Import raw HMAC key for exact OpenSSL HMAC & PBKDF2 parity */
    ps_item_t hm_imp[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC | HKS_KEY_PURPOSE_DERIVE),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), hm_imp, 4u) };
    struct HuksBlob al = { (uint8_t *)"t2_hmac", 7u };
    struct HuksBlob kin = { (uint8_t *)raw_hmac_key, sizeof(raw_hmac_key) };
    struct HuksBlob khm = { kb_hmac, sizeof(kb_hmac) };
    CHECK(h->ImportKey(h, &al, &kin, &ps, &khm) == HKS_SUCCESS, "T2: ImportKey raw HMAC");

    /* Valid SHA256 HMAC matches OpenSSL HMAC byte-for-byte */
    uint8_t ref_mac[64];
    unsigned int ref_mlen = 0u;
    CHECK(HMAC(EVP_sha256(), raw_hmac_key, 32, msg, sizeof(msg) - 1u, ref_mac, &ref_mlen) != NULL && ref_mlen == 32u,
          "T2: OpenSSL reference HMAC-SHA256");
    ps_item_t mac_ok[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet psm = { psb, build_ps(psb, sizeof(psb), mac_ok, 3u) };
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) };
    struct HuksBlob ob = { out, sizeof(out) };
    CHECK(h->Mac(h, &khm, &psm, &mb, &ob) == HKS_SUCCESS && ob.dataLen == 32u &&
          memcmp(out, ref_mac, 32u) == 0, "T2: HMAC-SHA256 matches OpenSSL");

    /* P1-17B: HKS_DIGEST_SM3 (2) is truly supported on HMAC/HKDF/PBKDF2 via pure C11 gm_sm3
     * and MUST produce genuine SM3 output (never SHA256 fallback). MD5(1)/unknown(99)/NONE(0)
     * MUST continue returning HKS_ERROR_NOT_SUPPORTED (-4). */
    {
        uint8_t sm3_mac1[64], sm3_mac3[64], sha256_hkdf[32], sm3_hkdf1[32], sm3_hkdf3[32];
        uint8_t sha256_pb[32], sm3_pb1[32], sm3_pb3[32];
        uint8_t hb[16], tb[64];
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        struct HuksBlob empty_in = { NULL, 0u };

        /* 1-stage & 3-stage HMAC-SM3 != HMAC-SHA256 */
        ps_item_t mi_sm3[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), mi_sm3, 3u);
        struct HuksBlob m1b = { sm3_mac1, sizeof(sm3_mac1) };
        CHECK(h->Mac(h, &khm, &psm, &mb, &m1b) == HKS_SUCCESS && m1b.dataLen == 32u &&
              memcmp(sm3_mac1, ref_mac, 32u) != 0,
              "T2: 1-stage HMAC-SM3 (digest=2) supported and != SHA256");
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage HMAC-SM3 Init");
        struct HuksBlob m3b = { sm3_mac3, sizeof(sm3_mac3) };
        CHECK(h->Finish(h, &hdl, &psm, &mb, &m3b) == HKS_SUCCESS && m3b.dataLen == 32u &&
              memcmp(sm3_mac3, sm3_mac1, 32u) == 0,
              "T2: 3-stage HMAC-SM3 matches 1-stage");

        /* HKDF-SHA256 ref vs HKDF-SM3 (1-stage & 3-stage) */
        ps_item_t hi_ref[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), hi_ref, 6u);
        struct HuksBlob h256b = { sha256_hkdf, sizeof(sha256_hkdf) };
        CHECK(h->DeriveKey(h, &psm, &khm, &h256b) == HKS_SUCCESS && h256b.dataLen == 32u,
              "T2: HKDF-SHA256 ref");
        hi_ref[2] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3);
        psm.dataLen = build_ps(psb, sizeof(psb), hi_ref, 6u);
        struct HuksBlob hsm1b = { sm3_hkdf1, sizeof(sm3_hkdf1) };
        CHECK(h->DeriveKey(h, &psm, &khm, &hsm1b) == HKS_SUCCESS && hsm1b.dataLen == 32u &&
              memcmp(sm3_hkdf1, sha256_hkdf, 32u) != 0,
              "T2: 1-stage HKDF-SM3 (digest=2) supported and != SHA256");
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage HKDF-SM3 Init");
        struct HuksBlob hsm3b = { sm3_hkdf3, sizeof(sm3_hkdf3) };
        CHECK(h->Finish(h, &hdl, &psm, &empty_in, &hsm3b) == HKS_SUCCESS && hsm3b.dataLen == 32u &&
              memcmp(sm3_hkdf3, sm3_hkdf1, 32u) == 0,
              "T2: 3-stage HKDF-SM3 matches 1-stage");

        /* PBKDF2-SHA256 ref vs PBKDF2-SM3 (1-stage & 3-stage) */
        ps_item_t pb_ref[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_PBKDF2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_ITERATION, 1000u),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), pb_ref, 6u);
        struct HuksBlob p256b = { sha256_pb, sizeof(sha256_pb) };
        CHECK(h->DeriveKey(h, &psm, &khm, &p256b) == HKS_SUCCESS && p256b.dataLen == 32u,
              "T2: PBKDF2-SHA256 ref");
        pb_ref[2] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3);
        psm.dataLen = build_ps(psb, sizeof(psb), pb_ref, 6u);
        struct HuksBlob psm1b = { sm3_pb1, sizeof(sm3_pb1) };
        CHECK(h->DeriveKey(h, &psm, &khm, &psm1b) == HKS_SUCCESS && psm1b.dataLen == 32u &&
              memcmp(sm3_pb1, sha256_pb, 32u) != 0,
              "T2: 1-stage PBKDF2-SM3 (digest=2) supported and != SHA256");
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage PBKDF2-SM3 Init");
        struct HuksBlob psm3b = { sm3_pb3, sizeof(sm3_pb3) };
        CHECK(h->Finish(h, &hdl, &psm, &empty_in, &psm3b) == HKS_SUCCESS && psm3b.dataLen == 32u &&
              memcmp(sm3_pb3, sm3_pb1, 32u) == 0,
              "T2: 3-stage PBKDF2-SM3 matches 1-stage");
    }

    /* Unsupported digests (MD5=1, unknown=99, NONE=0) MUST Fail-Closed (-4) on HMAC/HKDF/PBKDF2 */
    const uint32_t bad_mac_digs[3] = { HKS_DIGEST_MD5, 99u, HKS_DIGEST_NONE };
    for (size_t i = 0; i < 3u; ++i) {
        uint32_t d = bad_mac_digs[i];
        /* 1-stage MAC */
        ps_item_t mi[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
            pi_u32(HKS_TAG_DIGEST, d),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), mi, 3u);
        ob.dataLen = sizeof(out);
        CHECK(h->Mac(h, &khm, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 1-stage HMAC bad digest -> -4");

        /* 3-stage MAC */
        uint8_t hb[16], tb[64];
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage HMAC Init");
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 3-stage HMAC bad digest -> -4");

        /* 1-stage HKDF */
        ps_item_t hi[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DIGEST, d),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), hi, 6u);
        ob.dataLen = sizeof(out);
        CHECK(h->DeriveKey(h, &psm, &khm, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 1-stage HKDF bad digest -> -4");

        /* 3-stage HKDF */
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage HKDF Init");
        struct HuksBlob empty_in = { NULL, 0u };
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &psm, &empty_in, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 3-stage HKDF bad digest -> -4");

        /* 1-stage PBKDF2 */
        ps_item_t pi_pb[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_PBKDF2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DIGEST, d),
            pi_u32(HKS_TAG_ITERATION, 1000u),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), pi_pb, 6u);
        ob.dataLen = sizeof(out);
        CHECK(h->DeriveKey(h, &psm, &khm, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 1-stage PBKDF2 bad digest -> -4");

        /* 3-stage PBKDF2 */
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &khm, &psm, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage PBKDF2 Init");
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &psm, &empty_in, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: 3-stage PBKDF2 bad digest -> -4");
    }

    /* ECC & RSA: SM3 / MD5 / unknown -> -4, while HKS_DIGEST_NONE preserved */
    struct HuksBlob empty = { NULL, 0u };
    ps_item_t ec_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ec_g, 4u);
    struct HuksBlob al_ec = { (uint8_t *)"t2_ecc", 6u };
    struct HuksBlob kec = { kb_ecc, sizeof(kb_ecc) };
    CHECK(h->GenerateKey(h, &al_ec, &ps, &empty, &kec) == HKS_SUCCESS, "T2: Gen ECC");

    /* ECC with HKS_DIGEST_NONE still works cleanly */
    ps_item_t ec_none[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_NONE),
    };
    psm.dataLen = build_ps(psb, sizeof(psb), ec_none, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->Sign(h, &kec, &psm, &mb, &ob) == HKS_SUCCESS && ob.dataLen > 32u,
          "T2: ECC Sign with HKS_DIGEST_NONE preserved");
    ec_none[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    psm.dataLen = build_ps(psb, sizeof(psb), ec_none, 3u);
    CHECK(h->Verify(h, &kec, &psm, &mb, &ob) == HKS_SUCCESS,
          "T2: ECC Verify with HKS_DIGEST_NONE preserved");

    const uint32_t bad_asym_digs[3] = { HKS_DIGEST_SM3, HKS_DIGEST_MD5, 99u };
    for (size_t i = 0; i < 3u; ++i) {
        ps_item_t sbad[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, bad_asym_digs[i]),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), sbad, 3u);
        uint8_t tmp_sig[128];
        struct HuksBlob tsb = { tmp_sig, sizeof(tmp_sig) };
        CHECK(h->Sign(h, &kec, &psm, &mb, &tsb) == HKS_ERROR_NOT_SUPPORTED, "T2: ECC Sign bad digest -> -4");
        sbad[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        psm.dataLen = build_ps(psb, sizeof(psb), sbad, 3u);
        CHECK(h->Verify(h, &kec, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: ECC Verify bad digest -> -4");
    }

    /* RSA-2048 & Ed25519 bad digest -> -4 */
    ps_item_t rsa_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
        pi_u32(HKS_TAG_KEY_SIZE, 2048u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), rsa_g, 5u);
    struct HuksBlob al_rsa = { (uint8_t *)"t2_rsa", 6u };
    struct HuksBlob krsa = { kb_rsa, sizeof(kb_rsa) };
    CHECK(h->GenerateKey(h, &al_rsa, &ps, &empty, &krsa) == HKS_SUCCESS, "T2: Gen RSA-2048");
    for (size_t i = 0; i < 3u; ++i) {
        ps_item_t rbad[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, bad_asym_digs[i]),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), rbad, 4u);
        ob.dataLen = sizeof(out);
        CHECK(h->Sign(h, &krsa, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: RSA Sign bad digest -> -4");

        ps_item_t obad[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, bad_asym_digs[i]),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_OAEP),
        };
        psm.dataLen = build_ps(psb, sizeof(psb), obad, 4u);
        ob.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &krsa, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: RSA-OAEP Encrypt bad digest -> -4");
    }

    ps_item_t ed_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ed_g, 3u);
    struct HuksBlob al_ed = { (uint8_t *)"t2_ed", 5u };
    struct HuksBlob ked = { kb_ed, sizeof(kb_ed) };
    CHECK(h->GenerateKey(h, &al_ed, &ps, &empty, &ked) == HKS_SUCCESS, "T2: Gen Ed25519");
    ps_item_t ed_sm3[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
    };
    psm.dataLen = build_ps(psb, sizeof(psb), ed_sm3, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->Sign(h, &ked, &psm, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: Ed25519 Sign SM3 -> -4");
}

/* ============================================================================
 * T3: AES Mode Fail-Closed (OFB/CFB/CCM/Unknown) + AES-192-ECB/CTR Parity
 * ============================================================================ */

static void test_t3_aes_modes_and_aes192_vectors(struct IHuks *h)
{
    /* NIST SP 800-38A / OpenSSL reference AES-192 key & plaintext (32B = 2 blocks) */
    static const uint8_t k192[24] = {
        0x8eu, 0x73u, 0xb0u, 0xf7u, 0xdau, 0x0eu, 0x64u, 0x52u,
        0xc8u, 0x10u, 0xf3u, 0x2bu, 0x80u, 0x90u, 0x79u, 0xe5u,
        0x62u, 0xf8u, 0xeau, 0xd2u, 0x52u, 0x2cu, 0x6bu, 0x7bu
    };
    static const uint8_t iv16[16] = {
        0xf0u, 0xf1u, 0xf2u, 0xf3u, 0xf4u, 0xf5u, 0xf6u, 0xf7u,
        0xf8u, 0xf9u, 0xfau, 0xfbu, 0xfcu, 0xfdu, 0xfeu, 0xffu
    };
    static const uint8_t pt32[32] = {
        0x6bu, 0xc1u, 0xbeu, 0xe2u, 0x2eu, 0x40u, 0x9fu, 0x96u,
        0xe9u, 0x3du, 0x7eu, 0x11u, 0x73u, 0x93u, 0x17u, 0x2au,
        0xaeu, 0x2du, 0x8au, 0x57u, 0x1eu, 0x03u, 0xacu, 0x9cu,
        0x9eu, 0xb7u, 0x6fu, 0xacu, 0x45u, 0xafu, 0x8eu, 0x51u
    };
    static const uint8_t k256[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };

    uint8_t psb[512], kb192[512], kb256[512], ct[128], dec[128];
    ps_item_t imp192[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 192u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp192, 3u) };
    struct HuksBlob al192 = { (uint8_t *)"t3_aes192", 9u };
    struct HuksBlob kin192 = { (uint8_t *)k192, sizeof(k192) };
    struct HuksBlob k192b = { kb192, sizeof(kb192) };
    CHECK(h->ImportKey(h, &al192, &kin192, &ps, &k192b) == HKS_SUCCESS, "T3: ImportKey AES-192");

    imp192[1] = pi_u32(HKS_TAG_KEY_SIZE, 256u);
    ps.dataLen = build_ps(psb, sizeof(psb), imp192, 3u);
    struct HuksBlob al256 = { (uint8_t *)"t3_aes256", 9u };
    struct HuksBlob kin256 = { (uint8_t *)k256, sizeof(k256) };
    struct HuksBlob k256b = { kb256, sizeof(kb256) };
    CHECK(h->ImportKey(h, &al256, &kin256, &ps, &k256b) == HKS_SUCCESS, "T3: ImportKey AES-256");

    /* 1. Unsupported modes OFB(4), CFB(5), CCM(31), unknown(99) MUST Fail-Closed (-4) */
    const uint32_t bad_modes[4] = { HKS_MODE_OFB, HKS_MODE_CFB, HKS_MODE_CCM, 99u };
    struct HuksBlob ptb = { (uint8_t *)pt32, sizeof(pt32) };
    for (size_t i = 0; i < 4u; ++i) {
        ps_item_t bm[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, bad_modes[i]),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_IV, iv16, sizeof(iv16)),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), bm, 5u);
        struct HuksBlob ctb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &k256b, &ps, &ptb, &ctb) == HKS_ERROR_NOT_SUPPORTED,
              "T3: 1-stage Encrypt unsupported AES mode -> -4");

        bm[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), bm, 5u);
        ctb.dataLen = sizeof(ct);
        CHECK(h->Decrypt(h, &k256b, &ps, &ptb, &ctb) == HKS_ERROR_NOT_SUPPORTED,
              "T3: 1-stage Decrypt unsupported AES mode -> -4");

        /* 3-stage Init -> Update -> Finish MUST also Fail-Closed (-4), never fall back to CBC */
        bm[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), bm, 5u);
        uint8_t hb[16], tb[64];
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        CHECK(h->Init(h, &k256b, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: 3-stage bad-mode Init");
        struct HuksBlob uout = { ct, sizeof(ct) };
        struct HuksBlob part1 = { (uint8_t *)pt32, 16u }, part2 = { (uint8_t *)(pt32 + 16u), 16u };
        CHECK(h->Update(h, &hdl, NULL, &part1, &uout) == HKS_SUCCESS && uout.dataLen == 0u,
              "T3: 3-stage bad-mode Update refuses streaming (0B emitted)");
        uout.dataLen = sizeof(ct);
        CHECK(h->Finish(h, &hdl, NULL, &part2, &uout) == HKS_ERROR_NOT_SUPPORTED,
              "T3: 3-stage bad-mode Finish -> -4");
    }

    /* 2. Real AES-192-ECB and AES-192-CTR OpenSSL standard vector parity (1-stage & 3-stage) */
    uint8_t ref_ecb[32], ref_ctr[32];
    {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0;
        CHECK(c != NULL &&
              EVP_EncryptInit_ex(c, EVP_aes_192_ecb(), NULL, k192, NULL) == 1 &&
              EVP_CIPHER_CTX_set_padding(c, 0) == 1 &&
              EVP_EncryptUpdate(c, ref_ecb, &l1, pt32, 32) == 1 &&
              EVP_EncryptFinal_ex(c, ref_ecb + l1, &l2) == 1 && (l1 + l2) == 32,
              "T3: OpenSSL ref AES-192-ECB");
        EVP_CIPHER_CTX_reset(c);
        l1 = l2 = 0;
        CHECK(EVP_EncryptInit_ex(c, EVP_aes_192_ctr(), NULL, k192, iv16) == 1 &&
              EVP_CIPHER_CTX_set_padding(c, 0) == 1 &&
              EVP_EncryptUpdate(c, ref_ctr, &l1, pt32, 32) == 1 &&
              EVP_EncryptFinal_ex(c, ref_ctr + l1, &l2) == 1 && (l1 + l2) == 32,
              "T3: OpenSSL ref AES-192-CTR");
        EVP_CIPHER_CTX_free(c);
    }

    /* AES-192-ECB 1-stage */
    ps_item_t ecb_e[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_ECB),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ecb_e, 4u);
    struct HuksBlob ctb = { ct, sizeof(ct) };
    CHECK(h->Encrypt(h, &k192b, &ps, &ptb, &ctb) == HKS_SUCCESS && ctb.dataLen == 32u &&
          memcmp(ct, ref_ecb, 32u) == 0, "T3: 1-stage AES-192-ECB matches OpenSSL vector");
    ecb_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ecb_e, 4u);
    struct HuksBlob decb = { dec, sizeof(dec) };
    CHECK(h->Decrypt(h, &k192b, &ps, &ctb, &decb) == HKS_SUCCESS && decb.dataLen == 32u &&
          memcmp(dec, pt32, 32u) == 0, "T3: 1-stage AES-192-ECB round-trip decrypt");

    /* AES-192-ECB 3-stage streaming */
    ecb_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ecb_e, 4u);
    uint8_t hb[16], tb[64], sct[64];
    struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
    CHECK(h->Init(h, &k192b, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: 3-stage AES-192-ECB Init");
    struct HuksBlob p1 = { (uint8_t *)pt32, 16u }, p2 = { (uint8_t *)(pt32 + 16u), 16u };
    struct HuksBlob o1 = { sct, 32u };
    CHECK(h->Update(h, &hdl, NULL, &p1, &o1) == HKS_SUCCESS && o1.dataLen == 16u, "T3: 3-stage AES-192-ECB Update");
    struct HuksBlob o2 = { sct + 16u, 32u };
    CHECK(h->Finish(h, &hdl, NULL, &p2, &o2) == HKS_SUCCESS && o2.dataLen == 16u &&
          memcmp(sct, ref_ecb, 32u) == 0, "T3: 3-stage AES-192-ECB matches OpenSSL vector");

    /* AES-192-CTR 1-stage & 3-stage streaming */
    ps_item_t ctr_e[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CTR),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_IV, iv16, sizeof(iv16)),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ctr_e, 5u);
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &k192b, &ps, &ptb, &ctb) == HKS_SUCCESS && ctb.dataLen == 32u &&
          memcmp(ct, ref_ctr, 32u) == 0, "T3: 1-stage AES-192-CTR matches OpenSSL vector");
    ctr_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ctr_e, 5u);
    decb.dataLen = sizeof(dec);
    CHECK(h->Decrypt(h, &k192b, &ps, &ctb, &decb) == HKS_SUCCESS && decb.dataLen == 32u &&
          memcmp(dec, pt32, 32u) == 0, "T3: 1-stage AES-192-CTR round-trip decrypt");

    ctr_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ctr_e, 5u);
    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &k192b, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: 3-stage AES-192-CTR Init");
    struct HuksBlob c1 = { (uint8_t *)pt32, 13u }, c2 = { (uint8_t *)(pt32 + 13u), 19u };
    o1.data = sct; o1.dataLen = 32u;
    CHECK(h->Update(h, &hdl, NULL, &c1, &o1) == HKS_SUCCESS && o1.dataLen == 13u, "T3: 3-stage AES-192-CTR Update");
    o2.data = sct + 13u; o2.dataLen = 32u;
    CHECK(h->Finish(h, &hdl, NULL, &c2, &o2) == HKS_SUCCESS && o2.dataLen == 19u &&
          memcmp(sct, ref_ctr, 32u) == 0, "T3: 3-stage AES-192-CTR matches OpenSSL vector");

    /* 3. Missing EVP_aes_192_ecb / EVP_aes_192_ctr symbols MUST Fail-Closed (-4), NEVER fall back to AES-256 */
    dijun_crypto_test_set_aes192_ecb_ctr_enabled(false, false);

    ecb_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ecb_e, 4u);
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &k192b, &ps, &ptb, &ctb) == HKS_ERROR_NOT_SUPPORTED,
          "T3: missing EVP_aes_192_ecb 1-stage Fail-Closed -> -4");

    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &k192b, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: missing AES-192-ECB 3-stage Init");
    o1.data = sct; o1.dataLen = sizeof(sct);
    CHECK(h->Update(h, &hdl, NULL, &p1, &o1) == HKS_SUCCESS && o1.dataLen == 0u,
          "T3: missing AES-192-ECB does not stream");
    o1.dataLen = sizeof(sct);
    CHECK(h->Finish(h, &hdl, NULL, &p2, &o1) == HKS_ERROR_NOT_SUPPORTED,
          "T3: missing EVP_aes_192_ecb 3-stage Finish -> -4");

    ctr_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ctr_e, 5u);
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &k192b, &ps, &ptb, &ctb) == HKS_ERROR_NOT_SUPPORTED,
          "T3: missing EVP_aes_192_ctr 1-stage Fail-Closed -> -4");

    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &k192b, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: missing AES-192-CTR 3-stage Init");
    o1.data = sct; o1.dataLen = sizeof(sct);
    CHECK(h->Update(h, &hdl, NULL, &c1, &o1) == HKS_SUCCESS && o1.dataLen == 0u,
          "T3: missing AES-192-CTR does not stream");
    o1.dataLen = sizeof(sct);
    CHECK(h->Finish(h, &hdl, NULL, &c2, &o1) == HKS_ERROR_NOT_SUPPORTED,
          "T3: missing EVP_aes_192_ctr 3-stage Finish -> -4");

    /* AES-192-CBC still works while ECB/CTR 192 symbols are absent */
    ps_item_t cbc192[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_IV, iv16, sizeof(iv16)),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), cbc192, 5u);
    ctb.dataLen = sizeof(ct);
    CHECK(h->Encrypt(h, &k192b, &ps, &ptb, &ctb) == HKS_SUCCESS && ctb.dataLen == 32u,
          "T3: AES-192-CBC unaffected when AES-192-ECB/CTR absent");

    dijun_crypto_test_set_aes192_ecb_ctr_enabled(true, true);
}

/* ============================================================================
 * T4: RSA Padding, MGF_DIGEST (31), and RSA_PSS_SALT_LEN_TYPE (30) Guards
 * ============================================================================ */

static void test_t4_rsa_padding_and_param_guards(struct IHuks *h)
{
    uint8_t psb[512], kb_hw[512], kb_sw[512], out[512], out2[512];
    struct HuksBlob empty = { NULL, 0u };

    /* 1) DIRECT_KM3 RSA-2048 key (generated via GenerateKey) */
    ps_item_t hw_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
        pi_u32(HKS_TAG_KEY_SIZE, 2048u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), hw_g, 5u) };
    struct HuksBlob al_hw = { (uint8_t *)"t4_rsa_hw", 9u };
    struct HuksBlob khw = { kb_hw, sizeof(kb_hw) };
    CHECK(h->GenerateKey(h, &al_hw, &ps, &empty, &khw) == HKS_SUCCESS, "T4: Gen DIRECT_KM3 RSA-2048");

    /* 2) KM3_WRAPPED RSA-2048 key (imported PKCS#8) */
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *rsa_pk = NULL;
    CHECK(kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
          EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) > 0 &&
          EVP_PKEY_keygen(kctx, &rsa_pk) == 1, "T4: gen OpenSSL RSA-2048 for KM3_WRAPPED");
    EVP_PKEY_CTX_free(kctx);
    uint8_t der_priv[2048];
    unsigned char *dp = der_priv;
    int der_len = i2d_PrivateKey(rsa_pk, &dp);
    EVP_PKEY_free(rsa_pk);
    CHECK(der_len > 0 && der_len <= (int)sizeof(der_priv), "T4: encode RSA-2048 priv DER");
    ps_item_t sw_imp[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
        pi_u32(HKS_TAG_KEY_SIZE, 2048u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
    };
    struct HuksParamSet ps_imp = { psb, build_ps(psb, sizeof(psb), sw_imp, 6u) };
    struct HuksBlob al_sw = { (uint8_t *)"t4_rsa_sw", 9u };
    struct HuksBlob kin_sw = { der_priv, (uint32_t)der_len };
    struct HuksBlob ksw = { kb_sw, sizeof(kb_sw) };
    CHECK(h->ImportKey(h, &al_sw, &kin_sw, &ps_imp, &ksw) == HKS_SUCCESS, "T4: Import KM3_WRAPPED RSA-2048");

    const uint8_t msg[] = "p117a-rsa-guard-test-payload";
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) };

    /* 4a) Sign/Verify HKS_PADDING_NONE & invalid paddings MUST Fail-Closed (-4) on BOTH HW and SW */
    const uint32_t bad_sign_pads[4] = { HKS_PADDING_NONE, HKS_PADDING_OAEP, HKS_PADDING_PKCS7, 99u };
    for (size_t i = 0; i < 4u; ++i) {
        ps_item_t sp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, bad_sign_pads[i]),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
        struct HuksBlob ob = { out, sizeof(out) };
        CHECK(h->Sign(h, &khw, &ps, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T4a: HW RSA Sign bad pad -> -4");
        ob.dataLen = sizeof(out);
        CHECK(h->Sign(h, &ksw, &ps, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T4a: SW RSA Sign bad pad -> -4");

        /* Also 3-stage Finish */
        uint8_t hb[16], tb[64];
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        CHECK(h->Init(h, &khw, &ps, &hdl, &tok) == HKS_SUCCESS, "T4a: 3-stage HW Sign Init");
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &ps, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T4a: 3-stage HW Sign bad pad -> -4");
    }

    /* 4b) Valid RSA-PSS (HW DIGEST saltlen; SW DIGEST & MAX saltlen & MGF1-SHA1) */
    {
        ps_item_t pss_dig[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PSS),
            pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, HKS_RSA_PSS_SALTLEN_DIGEST),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        struct HuksBlob sig_hw = { out, sizeof(out) };
        CHECK(h->Sign(h, &khw, &ps, &mb, &sig_hw) == HKS_SUCCESS && sig_hw.dataLen == 256u,
              "T4b: HW RSA-PSS SALTLEN_DIGEST succeeds");
        pss_dig[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        CHECK(h->Verify(h, &khw, &ps, &mb, &sig_hw) == HKS_SUCCESS,
              "T4b: HW RSA-PSS SALTLEN_DIGEST verifies");

        /* Explicit SALTLEN_MAX on DIRECT_KM3 MUST Fail-Closed (-4), never silently produce DIGEST salt */
        pss_dig[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN);
        pss_dig[4] = pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, HKS_RSA_PSS_SALTLEN_MAX);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        struct HuksBlob sig_fail = { out2, sizeof(out2) };
        CHECK(h->Sign(h, &khw, &ps, &mb, &sig_fail) == HKS_ERROR_NOT_SUPPORTED,
              "T4b: HW RSA-PSS explicit SALTLEN_MAX Fail-Closed -> -4");

        /* Explicit SALTLEN_MAX on KM3_WRAPPED genuinely uses max saltlen (does NOT verify under DIGEST) */
        struct HuksBlob sig_sw_max = { out, sizeof(out) };
        CHECK(h->Sign(h, &ksw, &ps, &mb, &sig_sw_max) == HKS_SUCCESS && sig_sw_max.dataLen == 256u,
              "T4b: SW RSA-PSS SALTLEN_MAX succeeds");
        pss_dig[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        CHECK(h->Verify(h, &ksw, &ps, &mb, &sig_sw_max) == HKS_SUCCESS,
              "T4b: SW RSA-PSS SALTLEN_MAX verifies with SALTLEN_MAX");
        pss_dig[4] = pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, HKS_RSA_PSS_SALTLEN_DIGEST);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        CHECK(h->Verify(h, &ksw, &ps, &mb, &sig_sw_max) == HKS_ERROR_VERIFICATION_FAILED,
              "T4b: SW RSA-PSS SALTLEN_MAX rejected when verified as SALTLEN_DIGEST");

        /* Invalid salt_len_type (99) or salt_len_type with PKCS1_V1_5 -> -4 */
        pss_dig[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN);
        pss_dig[4] = pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, 99u);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        sig_fail.dataLen = sizeof(out2);
        CHECK(h->Sign(h, &ksw, &ps, &mb, &sig_fail) == HKS_ERROR_NOT_SUPPORTED,
              "T4b: SW RSA-PSS invalid saltlen type 99 -> -4");

        pss_dig[3] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5);
        pss_dig[4] = pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, HKS_RSA_PSS_SALTLEN_DIGEST);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_dig, 5u);
        sig_fail.dataLen = sizeof(out2);
        CHECK(h->Sign(h, &ksw, &ps, &mb, &sig_fail) == HKS_ERROR_NOT_SUPPORTED,
              "T4b: RSA_PSS_SALT_LEN_TYPE with PKCS1_V1_5 -> -4");

        /* Mismatching MGF_DIGEST on HW PSS -> -4; SW PSS with MGF_DIGEST=SHA1 works */
        ps_item_t pss_mgf[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PSS),
            pi_u32(HKS_TAG_MGF_DIGEST, HKS_DIGEST_SHA1),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), pss_mgf, 5u);
        sig_fail.dataLen = sizeof(out2);
        CHECK(h->Sign(h, &khw, &ps, &mb, &sig_fail) == HKS_ERROR_NOT_SUPPORTED,
              "T4b: HW RSA-PSS mismatched MGF_DIGEST=SHA1 -> -4");
        struct HuksBlob sig_mgf = { out, sizeof(out) };
        CHECK(h->Sign(h, &ksw, &ps, &mb, &sig_mgf) == HKS_SUCCESS && sig_mgf.dataLen == 256u,
              "T4b: SW RSA-PSS MGF_DIGEST=SHA1 succeeds");
        pss_mgf[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_mgf, 5u);
        CHECK(h->Verify(h, &ksw, &ps, &mb, &sig_mgf) == HKS_SUCCESS,
              "T4b: SW RSA-PSS MGF_DIGEST=SHA1 verifies");
        pss_mgf[4] = pi_u32(HKS_TAG_MGF_DIGEST, HKS_DIGEST_SHA256);
        ps.dataLen = build_ps(psb, sizeof(psb), pss_mgf, 5u);
        CHECK(h->Verify(h, &ksw, &ps, &mb, &sig_mgf) == HKS_ERROR_VERIFICATION_FAILED,
              "T4b: SW RSA-PSS MGF_DIGEST=SHA1 fails verify under MGF_DIGEST=SHA256");
    }

    /* 4c) RSA Encrypt/Decrypt: OAEP + MGF_DIGEST, PKCS1, soft NONE vs DIRECT_KM3 NONE -> -4 */
    {
        /* OAEP-SHA256 with MGF1-SHA1 round-trip on DIRECT_KM3 */
        ps_item_t oaep_m1[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_OAEP),
            pi_u32(HKS_TAG_MGF_DIGEST, HKS_DIGEST_SHA1),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), oaep_m1, 5u);
        struct HuksBlob ct = { out, sizeof(out) };
        CHECK(h->Encrypt(h, &khw, &ps, &mb, &ct) == HKS_SUCCESS && ct.dataLen == 256u,
              "T4c: HW RSA-OAEP-SHA256 + MGF1-SHA1 Encrypt");
        oaep_m1[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), oaep_m1, 5u);
        struct HuksBlob pt = { out2, sizeof(out2) };
        CHECK(h->Decrypt(h, &khw, &ps, &ct, &pt) == HKS_SUCCESS &&
              pt.dataLen == mb.dataLen && memcmp(out2, msg, mb.dataLen) == 0,
              "T4c: HW RSA-OAEP-SHA256 + MGF1-SHA1 Decrypt round-trip");
        pthread_mutex_lock(&g_mock_mu);
        uint32_t seen_mgf = g_mock_last_km3_mgf_digest;
        uint32_t seen_pad = g_mock_last_km3_padding;
        pthread_mutex_unlock(&g_mock_mu);
        CHECK(seen_mgf == (uint32_t)KM3_DIGEST_SHA1 && seen_pad == (uint32_t)KM3_PAD_RSA_OAEP,
              "T4c: HW KM3 received exact KM3_DIGEST_SHA1 MGF1 and KM3_PAD_RSA_OAEP");

        /* Unsupported MGF_DIGEST (SHA512 / SM3) on DIRECT_KM3 Decrypt -> -4 */
        oaep_m1[4] = pi_u32(HKS_TAG_MGF_DIGEST, HKS_DIGEST_SHA512);
        ps.dataLen = build_ps(psb, sizeof(psb), oaep_m1, 5u);
        pt.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &khw, &ps, &ct, &pt) == HKS_ERROR_NOT_SUPPORTED,
              "T4c: HW RSA-OAEP unsupported MGF_DIGEST=SHA512 -> -4");
        oaep_m1[4] = pi_u32(HKS_TAG_MGF_DIGEST, HKS_DIGEST_SM3);
        ps.dataLen = build_ps(psb, sizeof(psb), oaep_m1, 5u);
        pt.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &khw, &ps, &ct, &pt) == HKS_ERROR_NOT_SUPPORTED,
              "T4c: HW RSA-OAEP unsupported MGF_DIGEST=SM3 -> -4");

        /* DIRECT_KM3 HKS_PADDING_NONE Decrypt MUST Fail-Closed (-4), never fall into PKCS1 */
        ps_item_t none_dec[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), none_dec, 3u);
        pt.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &khw, &ps, &ct, &pt) == HKS_ERROR_NOT_SUPPORTED,
              "T4c: HW DIRECT_KM3 RSA Decrypt HKS_PADDING_NONE Fail-Closed -> -4");

        /* Soft KM3_WRAPPED HKS_PADDING_NONE raw RSA Encrypt/Decrypt STILL succeeds */
        uint8_t raw256[256];
        memset(raw256, 0, sizeof(raw256));
        raw256[0] = 0x00u; /* strictly < modulus */
        memcpy(raw256 + 1, msg, mb.dataLen);
        struct HuksBlob raw_in = { raw256, sizeof(raw256) };
        ps_item_t none_enc[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), none_enc, 3u);
        ct.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksw, &ps, &raw_in, &ct) == HKS_SUCCESS && ct.dataLen == 256u,
              "T4c: SW KM3_WRAPPED RSA NONE Encrypt preserved");
        ps.dataLen = build_ps(psb, sizeof(psb), none_dec, 3u);
        pt.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &ksw, &ps, &ct, &pt) == HKS_SUCCESS &&
              pt.dataLen == 256u && memcmp(out2, raw256, 256u) == 0,
              "T4c: SW KM3_WRAPPED RSA NONE Decrypt preserved");

        /* Invalid cipher paddings (PSS / PKCS7 / 99) & PSS_SALT_LEN_TYPE on cipher -> -4 */
        const uint32_t bad_cpads[3] = { HKS_PADDING_PSS, HKS_PADDING_PKCS7, 99u };
        for (size_t i = 0; i < 3u; ++i) {
            ps_item_t bcp[] = {
                pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
                pi_u32(HKS_TAG_PADDING, bad_cpads[i]),
            };
            ps.dataLen = build_ps(psb, sizeof(psb), bcp, 3u);
            ct.dataLen = sizeof(out);
            CHECK(h->Encrypt(h, &ksw, &ps, &mb, &ct) == HKS_ERROR_NOT_SUPPORTED,
                  "T4c: RSA Encrypt invalid padding -> -4");
        }
        ps_item_t bad_salt_cipher[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
            pi_u32(HKS_TAG_RSA_PSS_SALT_LEN_TYPE, HKS_RSA_PSS_SALTLEN_DIGEST),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), bad_salt_cipher, 4u);
        ct.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksw, &ps, &mb, &ct) == HKS_ERROR_NOT_SUPPORTED,
              "T4c: RSA_PSS_SALT_LEN_TYPE on RSA Encrypt -> -4");
    }
}

/* ============================================================================
 * T5: Non-Destructive AttestKey (Primary Key Never Overwritten / Deleted)
 * ============================================================================ */

static void test_t5_nondestructive_attest_key(struct IHuks *h)
{
    uint8_t psb[1024], kb_ec[512], pub_before[512], pub_after[512];
    uint8_t sig_before[128], sig_after[128], cert_buf[16384];
    struct HuksBlob empty = { NULL, 0u };

    pthread_mutex_lock(&g_mock_mu);
    g_mock_capture_next_asym_blob = true;
    g_mock_watched_primary_len = 0U;
    g_mock_watched_primary_del_hits = 0U;
    g_mock_ephemeral_del_hits = 0U;
    pthread_mutex_unlock(&g_mock_mu);

    ps_item_t ec_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), ec_g, 4u) };
    struct HuksBlob al = { (uint8_t *)"t5_primary_ec", 13u };
    struct HuksBlob kec = { kb_ec, sizeof(kb_ec) };
    CHECK(h->GenerateKey(h, &al, &ps, &empty, &kec) == HKS_SUCCESS, "T5: GenerateKey primary ECC");

    pthread_mutex_lock(&g_mock_mu);
    uint32_t captured_len = g_mock_watched_primary_len;
    pthread_mutex_unlock(&g_mock_mu);
    CHECK(captured_len > 8U, "T5: captured primary KM3 key_blob");

    /* Export public key BEFORE any AttestKey */
    struct HuksBlob pub_b = { pub_before, sizeof(pub_before) };
    CHECK(h->ExportPublicKey(h, &kec, &ps, &pub_b) == HKS_SUCCESS && pub_b.dataLen > 32u,
          "T5: ExportPublicKey before AttestKey");

    /* Sign M1 BEFORE any AttestKey */
    const uint8_t m1[] = "message-signed-before-attestation";
    const uint8_t m2[] = "message-signed-after-3-attestations";
    struct HuksBlob m1b = { (uint8_t *)m1, (uint32_t)(sizeof(m1) - 1u) };
    struct HuksBlob m2b = { (uint8_t *)m2, (uint32_t)(sizeof(m2) - 1u) };
    ps_item_t sp[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet sps = { psb, build_ps(psb, sizeof(psb), sp, 3u) };
    struct HuksBlob sb = { sig_before, sizeof(sig_before) };
    CHECK(h->Sign(h, &kec, &sps, &m1b, &sb) == HKS_SUCCESS && sb.dataLen > 32u,
          "T5: Sign M1 before AttestKey");

    /* Execute 3 consecutive AttestKey calls with distinct challenges (Default -> Anon -> Default) */
    const char *chals[3] = { "t5-chal-one", "t5-chal-two", "t5-chal-three" };
    const uint32_t modes[3] = {
        HKS_ATTESTATION_MODE_DEFAULT,
        HKS_ATTESTATION_MODE_ANONYMOUS,
        HKS_ATTESTATION_MODE_DEFAULT,
    };
    for (int i = 0; i < 3; ++i) {
        ps_item_t ap[] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chals[i], (uint32_t)strlen(chals[i])),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "{\"processName\":\"t5\"}", 20u),
            pi_u32(HKS_TAG_ATTESTATION_MODE, modes[i]),
        };
        struct HuksParamSet aps = { psb, build_ps(psb, sizeof(psb), ap, 3u) };
        struct HuksBlob cout = { cert_buf, sizeof(cert_buf) };
        CHECK(h->AttestKey(h, &kec, &aps, &cout) == HKS_SUCCESS && cout.dataLen > 64u,
              "T5: AttestKey with rotating challenge succeeds");
    }

    /* ExportPublicKey MUST be 100% byte-for-byte identical after rotating AttestKey calls */
    ps.dataLen = build_ps(psb, sizeof(psb), ec_g, 4u);
    struct HuksBlob pub_a = { pub_after, sizeof(pub_after) };
    CHECK(h->ExportPublicKey(h, &kec, &ps, &pub_a) == HKS_SUCCESS &&
          pub_a.dataLen == pub_b.dataLen &&
          memcmp(pub_after, pub_before, pub_b.dataLen) == 0,
          "T5: primary key ExportPublicKey UNCHANGED after 3 AttestKey calls");

    /* Pre-attestation signature M1 MUST still verify 100% */
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    struct HuksParamSet vps = { psb, build_ps(psb, sizeof(psb), sp, 3u) };
    CHECK(h->Verify(h, &kec, &vps, &m1b, &sb) == HKS_SUCCESS,
          "T5: pre-attestation signature still verifies after AttestKey");

    /* Post-attestation signature M2 MUST verify with BOTH primary key AND imported pre-attest pubkey */
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN);
    sps.dataLen = build_ps(psb, sizeof(psb), sp, 3u);
    struct HuksBlob sa = { sig_after, sizeof(sig_after) };
    CHECK(h->Sign(h, &kec, &sps, &m2b, &sa) == HKS_SUCCESS && sa.dataLen > 32u,
          "T5: Sign M2 after AttestKey succeeds");
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    vps.dataLen = build_ps(psb, sizeof(psb), sp, 3u);
    CHECK(h->Verify(h, &kec, &vps, &m2b, &sa) == HKS_SUCCESS,
          "T5: post-attestation signature verifies with primary key");

    /* Verify primary KeyMint key_blob was NEVER deleted, while all 3 ephemeral keys WERE deleted */
    pthread_mutex_lock(&g_mock_mu);
    uint32_t prim_dels = g_mock_watched_primary_del_hits;
    uint32_t eph_dels  = g_mock_ephemeral_del_hits;
    g_mock_watched_primary_len = 0U;
    pthread_mutex_unlock(&g_mock_mu);
    CHECK(prim_dels == 0U, "T5: primary KeyMint key_blob was NEVER deleted");
    CHECK(eph_dels == 3U, "T5: all 3 ephemeral attestation KeyMint key_blobs were cleanly deleted");
}

/* ============================================================================
 * T6: HarmonyOS 7.0 dcm_service 3-Cert Container Wire Format & 8192B / <3 Gates
 * ============================================================================ */

static bool parse_70_anon_3cert_container(const uint8_t *blob, uint32_t blob_len,
                                          const uint8_t **out_app, uint32_t *out_app_len,
                                          const uint8_t *out_ders[3], uint32_t out_lens[3])
{
    if (!blob || blob_len < 16U || blob_len > 8192U) return false;
    uint32_t app_len = 0U;
    memcpy(&app_len, blob, 4U);
    if (app_len < 1U || app_len > 512U) return false;
    uint32_t aligned_app = (app_len + 3U) & ~3U;
    if (4ULL + (uint64_t)aligned_app + 4ULL > (uint64_t)blob_len) return false;
    for (uint32_t i = app_len; i < aligned_app; ++i) {
        if (blob[4U + i] != 0U) return false;
    }
    uint32_t cert_size = 0U;
    memcpy(&cert_size, blob + 4U + aligned_app, 4U);
    if (cert_size <= 8U || cert_size > 8192U) return false;
    uint32_t inner_off = 8U + aligned_app;
    if ((uint64_t)inner_off + (uint64_t)cert_size != (uint64_t)blob_len) return false;

    const uint8_t *inner = blob + inner_off;
    uint32_t cnt = 0U;
    memcpy(&cnt, inner, 4U);
    if (cnt != 3U) return false;
    uint32_t off = 4U;
    for (uint32_t i = 0U; i < 3U; ++i) {
        if (off + 4U >= cert_size) return false;
        uint32_t clen = 0U;
        memcpy(&clen, inner + off, 4U);
        off += 4U;
        if (clen < 1U || clen > 8192U) return false;
        uint32_t aligned_c = (clen + 3U) & ~3U;
        if ((uint64_t)off + (uint64_t)aligned_c > (uint64_t)cert_size) return false;
        for (uint32_t p = clen; p < aligned_c; ++p) {
            if (inner[off + p] != 0U) return false;
        }
        const unsigned char *dp = inner + off;
        X509 *x = d2i_X509(NULL, &dp, (long)clen);
        if (!x) return false;
        bool exact = (dp == inner + off + clen);
        X509_free(x);
        if (!exact) return false;
        if (out_ders) out_ders[i] = inner + off;
        if (out_lens) out_lens[i] = clen;
        off += aligned_c;
    }
    if (off != cert_size) return false;
    if (out_app) *out_app = blob + 4U;
    if (out_app_len) *out_app_len = app_len;
    return true;
}

static void test_t6_anon_3cert_container_and_8192_gate(struct IHuks *h)
{
    uint8_t psb[1024], kb_ec[512], norm_buf[16384], anon_buf[16384];
    struct HuksBlob empty = { NULL, 0u };

    ps_item_t ec_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), ec_g, 4u) };
    struct HuksBlob al = { (uint8_t *)"t6_anon_ec", 10u };
    struct HuksBlob kec = { kb_ec, sizeof(kb_ec) };
    CHECK(h->GenerateKey(h, &al, &ps, &empty, &kec) == HKS_SUCCESS, "T6: Gen ECC");

    /* 6a) Normal 4-cert chain vs Anon 3-cert container: all 3 certs [0..2] match bit-for-bit */
    const char *appid = "{\"bundleName\":\"com.dijun.test\"}";
    const char *chal = "t6-exact-3cert-match";
    ps_item_t ap_norm[] = {
        pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
        pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, appid, (uint32_t)strlen(appid)),
        pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_DEFAULT),
    };
    struct HuksParamSet aps = { psb, build_ps(psb, sizeof(psb), ap_norm, 3u) };
    struct HuksBlob nout = { norm_buf, sizeof(norm_buf) };
    CHECK(h->AttestKey(h, &kec, &aps, &nout) == HKS_SUCCESS, "T6a: Normal AttestKey");

    ap_norm[2] = pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS);
    aps.dataLen = build_ps(psb, sizeof(psb), ap_norm, 3u);
    struct HuksBlob aout = { anon_buf, sizeof(anon_buf) };
    CHECK(h->AttestKey(h, &kec, &aps, &aout) == HKS_SUCCESS, "T6a: Anon AttestKey");

    const uint8_t *p_app = NULL;
    uint32_t p_alen = 0U;
    const uint8_t *a_ders[3] = { NULL, NULL, NULL };
    uint32_t a_lens[3] = { 0U, 0U, 0U };
    CHECK(parse_70_anon_3cert_container(anon_buf, aout.dataLen, &p_app, &p_alen, a_ders, a_lens),
          "T6a: Anon DcmBlob parses strictly as 7.0 3-cert container with off==cert_size and <=8192");
    CHECK(p_alen == (uint32_t)strlen(appid) && memcmp(p_app, appid, p_alen) == 0,
          "T6a: appId exact bytes");

    /* Compare all 3 certs against Normal 4-cert chain certs[0..2] */
    uint32_t ncnt = 0U, npos = 4U;
    memcpy(&ncnt, norm_buf, 4U);
    CHECK(ncnt == 4U, "T6a: Normal chain has 4 certs");
    for (uint32_t i = 0U; i < 3U; ++i) {
        uint32_t nclen = 0U;
        memcpy(&nclen, norm_buf + npos, 4U);
        npos += 4U;
        CHECK(nclen == a_lens[i] && memcmp(norm_buf + npos, a_ders[i], nclen) == 0,
              "T6a: Anon cert[i] matches Normal cert[i] bit-for-bit");
        npos += (nclen + 3U) & ~3U;
    }

    /* 6b) Exact 8192B boundary MUST SUCCEED; 8196B overflow MUST FAIL (-11)
     * With appId_len = 8 (aligned 8):
     *   header = 4(appId_len) + 8(appId) + 4(cert_size) + 4(cnt=3) + 3*4(len_i) = 32B
     *   Remaining budget for 3 aligned certs = 8192 - 32 = 8160B -> 3 x 2720B = 8160B -> exact 8192B!
     *   With cert2 = 2724B -> total = 8196B (> 8192B even though each cert <= 2724B <= 8192B) -> MUST REJECT (-11)! */
    pthread_mutex_lock(&g_mock_mu);
    g_mock_exact_cert_der_lens[0] = 2720U;
    g_mock_exact_cert_der_lens[1] = 2720U;
    g_mock_exact_cert_der_lens[2] = 2720U;
    pthread_mutex_unlock(&g_mock_mu);

    ps_item_t ap_8192[] = {
        pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "t6-exact-8192", 13u),
        pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, "app12345", 8u),
        pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
    };
    aps.dataLen = build_ps(psb, sizeof(psb), ap_8192, 3u);
    aout.dataLen = sizeof(anon_buf);
    CHECK_CONT(h->AttestKey(h, &kec, &aps, &aout) == HKS_SUCCESS && aout.dataLen == 8192U,
               "T6b: Exact 8192B 3-cert Anon DcmBlob succeeds");
    CHECK_CONT(parse_70_anon_3cert_container(anon_buf, aout.dataLen, NULL, NULL, a_ders, a_lens),
               "T6b: Exact 8192B Anon DcmBlob passes strict 7.0 parser");

    pthread_mutex_lock(&g_mock_mu);
    g_mock_exact_cert_der_lens[2] = 2724U;
    pthread_mutex_unlock(&g_mock_mu);
    ap_8192[0] = pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "t6-over-8196", 12u);
    aps.dataLen = build_ps(psb, sizeof(psb), ap_8192, 3u);
    aout.dataLen = sizeof(anon_buf);
    CHECK_CONT(h->AttestKey(h, &kec, &aps, &aout) == HKS_ERROR_HARDWARE_FAILURE,
               "T6b: 8196B (>8192B) combined 3-cert Anon DcmBlob strictly rejected (-11)");

    pthread_mutex_lock(&g_mock_mu);
    g_mock_exact_cert_der_lens[0] = 0U;
    g_mock_exact_cert_der_lens[1] = 0U;
    g_mock_exact_cert_der_lens[2] = 0U;
    /* 6c) Fewer than 3 certs (cert_count == 2) MUST be rejected (-11) */
    g_mock_cert_count_override = 2U;
    pthread_mutex_unlock(&g_mock_mu);

    ap_8192[0] = pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "t6-only-2-certs", 15u);
    aps.dataLen = build_ps(psb, sizeof(psb), ap_8192, 3u);
    aout.dataLen = sizeof(anon_buf);
    CHECK_CONT(h->AttestKey(h, &kec, &aps, &aout) == HKS_ERROR_HARDWARE_FAILURE,
               "T6c: cert_count == 2 (<3) Anon AttestKey strictly rejected (-11)");

    /* 6d) Exactly 3 certs: Anon succeeds with 3-cert DcmBlob, Normal rejects (<4) */
    pthread_mutex_lock(&g_mock_mu);
    g_mock_cert_count_override = 3U;
    pthread_mutex_unlock(&g_mock_mu);

    ap_8192[0] = pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "t6-exact-3-certs", 16u);
    aps.dataLen = build_ps(psb, sizeof(psb), ap_8192, 3u);
    aout.dataLen = sizeof(anon_buf);
    CHECK_CONT(h->AttestKey(h, &kec, &aps, &aout) == HKS_SUCCESS &&
               parse_70_anon_3cert_container(anon_buf, aout.dataLen, NULL, NULL, a_ders, a_lens),
               "T6d: cert_count == 3 Anon AttestKey succeeds with valid 3-cert container");

    ap_8192[0] = pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, "t6-3-certs-normal", 17u);
    ap_8192[2] = pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_DEFAULT);
    aps.dataLen = build_ps(psb, sizeof(psb), ap_8192, 3u);
    nout.dataLen = sizeof(norm_buf);
    CHECK_CONT(h->AttestKey(h, &kec, &aps, &nout) == HKS_ERROR_HARDWARE_FAILURE,
               "T6d: cert_count == 3 Normal AttestKey still requires 4 certs (-11)");

    pthread_mutex_lock(&g_mock_mu);
    g_mock_cert_count_override = 0U;
    pthread_mutex_unlock(&g_mock_mu);
}

/* ============================================================================
 * T7: 4-Thread Concurrent TSan Stress
 * ============================================================================ */

struct t7_arg {
    struct IHuks *h;
    int tid;
};

static void *t7_worker(void *raw)
{
    struct t7_arg *a = (struct t7_arg *)raw;
    struct IHuks *h = a->h;
    int tid = a->tid;
    uint8_t psb[512], kb[512], pub0[512], pub1[512], out[16384];
    struct HuksBlob empty = { NULL, 0u };

    for (int iter = 0; iter < 3; ++iter) {
        /* 1. Concurrent ECC Gen + rotating Anon 3-cert AttestKey + ExportPublicKey invariance */
        char al[48], chal[48], aid[64];
        snprintf(al, sizeof(al), "t7_ec_%d_%d", tid, iter);
        ps_item_t eg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), eg, 4u) };
        struct HuksBlob alb = { (uint8_t *)al, (uint32_t)strlen(al) };
        struct HuksBlob kbb = { kb, sizeof(kb) };
        CHECK_CONT(h->GenerateKey(h, &alb, &ps, &empty, &kbb) == HKS_SUCCESS, "T7: Gen ECC");

        struct HuksBlob p0 = { pub0, sizeof(pub0) };
        CHECK_CONT(h->ExportPublicKey(h, &kbb, &ps, &p0) == HKS_SUCCESS, "T7: ExportPub before");

        snprintf(chal, sizeof(chal), "t7-chal-%d-%d", tid, iter);
        snprintf(aid, sizeof(aid), "{\"processName\":\"t7_%d_%d\"}", tid, iter);
        ps_item_t ap[] = {
            pi_bytes(HKS_TAG_ATTESTATION_CHALLENGE, chal, (uint32_t)strlen(chal)),
            pi_bytes(HKS_TAG_ATTESTATION_APPLICATION_ID, aid, (uint32_t)strlen(aid)),
            pi_u32(HKS_TAG_ATTESTATION_MODE, HKS_ATTESTATION_MODE_ANONYMOUS),
        };
        struct HuksParamSet aps = { psb, build_ps(psb, sizeof(psb), ap, 3u) };
        struct HuksBlob aout = { out, sizeof(out) };
        CHECK_CONT(h->AttestKey(h, &kbb, &aps, &aout) == HKS_SUCCESS &&
                   parse_70_anon_3cert_container(out, aout.dataLen, NULL, NULL, NULL, NULL),
                   "T7: Anon 3-cert AttestKey valid under concurrency");

        struct HuksBlob p1 = { pub1, sizeof(pub1) };
        ps.dataLen = build_ps(psb, sizeof(psb), eg, 4u);
        CHECK_CONT(h->ExportPublicKey(h, &kbb, &ps, &p1) == HKS_SUCCESS &&
                   p1.dataLen == p0.dataLen && memcmp(pub1, pub0, p0.dataLen) == 0,
                   "T7: Primary pubkey preserved under concurrency");

        /* 2. Concurrent Fail-Closed SM3 rejection */
        ps_item_t sbad[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sbad, 3u);
        struct HuksBlob msg = { (uint8_t *)"t7-msg", 6u };
        struct HuksBlob sout = { out, 256u };
        CHECK_CONT(h->Sign(h, &kbb, &ps, &msg, &sout) == HKS_ERROR_NOT_SUPPORTED,
                   "T7: Concurrent SM3 Fail-Closed -> -4");
    }
    return NULL;
}

static void test_t7_concurrent_tsan(struct IHuks *h)
{
    pthread_t th[4];
    struct t7_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].h = h;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, t7_worker, &args[i]) == 0, "T7: spawn worker");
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
        test_t1_access_group_vs_developer_id();
        test_t2_digest_fail_closed(h);
        test_t3_aes_modes_and_aes192_vectors(h);
        test_t4_rsa_padding_and_param_guards(h);
        test_t5_nondestructive_attest_key(h);
        test_t6_anon_3cert_container_and_8192_gate(h);
        test_t7_concurrent_tsan(h);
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
    printf("TEST_P1_17A_HUKS_HARDENING: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
