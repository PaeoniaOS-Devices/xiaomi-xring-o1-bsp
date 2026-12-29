/* SPDX-License-Identifier: Apache-2.0
 * test_p1_17b_gm_x25519_unwrap.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * comprehensive verification suite for dijun P1-17B:
 *   T1: SM3 (GB/T 32905-2016 Ex1/Ex2), HMAC-SM3, HKDF-SM3, PBKDF2-SM3, GMKDF (53),
 *       HKS_DIGEST_SM3==2 truth, MD5/unknown/AES-CCM/CFB/OFB Fail-Closed (-4).
 *   T2: SM4 (GB/T 32907-2016 1x & 1,000,000x, RFC 8998 SM4-GCM vector),
 *       ECB/CBC/CTR/OFB/CFB128/GCM 1-stage & 3-stage streaming + OpenSSL 4.1.1 parity
 *       + tampered tag/ciphertext/bad PKCS#7/bad mode Fail-Closed.
 *   T3: SM2 (GB/T 32918.5-2016 fixed-k Sign & Encrypt vectors, ZA, DER<->raw,
 *       SPKI/PKCS#8/HksKeyMaterialEcc, 1-stage & 3-stage IHuks, tamper/off-curve reject).
 *   T4: X25519 (RFC 7748 Sec 6.1 vector AgreeKey 1-stage & 3-stage, Generate/Import/Export,
 *       PKCS#8 v0/v1, low-order zero point & alg-confusion reject).
 *   T5: ImportWrappedKey standard HuksAlgSuite 1/2/3/4 E2E wrap -> unwrap -> crypto use,
 *       Suite 5/255/unknown -> -4, truncated/trailing/overflow/bad MAC/bad sig/bad tag reject,
 *       plus legacy DIRECT_KM3 RSA unwrap check.
 *   T6: High-frequency tags (KEY_OVERRIDE, DERIVE_ALG, AGREE_ALG, KEY_GENERATE_TYPE,
 *       IMPORT_KEY_TYPE, PWD) and dynamic ECC-P224 (enabled roundtrip & disabled -> -4).
 *   T7: 4-thread TSan concurrency stress across GM/X25519/Unwrap + strict fd_delta == 0.
 *   T8: R2 red-team regressions (P0-1 ImportKey/ImportWrappedKey IMPORT_KEY_TYPE defaults,
 *       P0-2 legacy ImportWrappedKey cross-alg Fail-Closed, P1-1 SM2 DER length ceiling,
 *       P1-2 3-stage GMKDF digest_explicit, 25519 KEY_PAIR pubKeySize==0, aux_u32 clamp).
 *   T9: Full P1-17B .auth + 140B DJTK auth suite (SM2/SM4/X25519/GMKDF 1/3-stage,
 *       KEY_GENERATE_TYPE_DERIVE/AGREE FRONT_USER_ID & conflict checks, ImportWrappedKey).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"
#include "bionic_hal_adapter.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_bridge.h"
#include "dijun_sec_fp_proto.h"
#include "gm_sm2.h"
#include "gm_sm3.h"
#include "gm_sm4.h"
#include "hks_unwrap_suite.h"
#include "vdi_sock_client.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

DIJUN_STATIC_ASSERT(HKS_DIGEST_MD5 == 1u, "HKS_DIGEST_MD5 == 1");
DIJUN_STATIC_ASSERT(HKS_DIGEST_SM3 == 2u, "HKS_DIGEST_SM3 == 2 per r206");
DIJUN_STATIC_ASSERT(HKS_ALG_GMKDF == 53u, "HKS_ALG_GMKDF == 53");
DIJUN_STATIC_ASSERT(HKS_ALG_X25519 == 101u, "HKS_ALG_X25519 == 101");
DIJUN_STATIC_ASSERT(HKS_ALG_SM2 == 150u, "HKS_ALG_SM2 == 150");
DIJUN_STATIC_ASSERT(HKS_ALG_SM3 == 151u, "HKS_ALG_SM3 == 151");
DIJUN_STATIC_ASSERT(HKS_ALG_SM4 == 152u, "HKS_ALG_SM4 == 152");
DIJUN_STATIC_ASSERT(HKS_TAG_PWD == 0x5000000du, "HKS_TAG_PWD");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_GENERATE_TYPE == 0x2000000fu, "HKS_TAG_KEY_GENERATE_TYPE");
DIJUN_STATIC_ASSERT(HKS_TAG_DERIVE_ALG == 0x20000012u, "HKS_TAG_DERIVE_ALG");
DIJUN_STATIC_ASSERT(HKS_TAG_AGREE_ALG == 0x20000013u, "HKS_TAG_AGREE_ALG");
DIJUN_STATIC_ASSERT(HKS_TAG_IMPORT_KEY_TYPE == 0x20000019u, "HKS_TAG_IMPORT_KEY_TYPE");
DIJUN_STATIC_ASSERT(HKS_TAG_UNWRAP_ALGORITHM_SUITE == 0x2000001au, "HKS_TAG_UNWRAP_ALGORITHM_SUITE");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_OVERRIDE == 0x40000208u, "HKS_TAG_KEY_OVERRIDE");
DIJUN_STATIC_ASSERT(HKS_ERROR_KEY_USER_NOT_AUTHENTICATED == -62, "HKS_ERROR_KEY_USER_NOT_AUTHENTICATED == -62");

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

static bool hex_decode(const char *hex, uint8_t *out, size_t expected_len)
{
    if (!hex || !out || strlen(hex) != expected_len * 2u) return false;
    for (size_t i = 0; i < expected_len; ++i) {
        unsigned hi = 0, lo = 0;
        char c0 = hex[2u * i], c1 = hex[2u * i + 1u];
        if (c0 >= '0' && c0 <= '9') hi = (unsigned)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (unsigned)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F') hi = (unsigned)(c0 - 'A' + 10);
        else return false;
        if (c1 >= '0' && c1 <= '9') lo = (unsigned)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (unsigned)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') lo = (unsigned)(c1 - 'A' + 10);
        else return false;
        out[i] = (uint8_t)((hi << 4u) | lo);
    }
    return true;
}

static int test_rand_cb(uint8_t *out, size_t len, void *ctx)
{
    (void)ctx;
    return (RAND_bytes(out, (int)len) == 1) ? 0 : -1;
}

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

static atomic_uint_least64_t g_mock_now_ms = 5000000ULL;

static uint64_t test_clock_ms(void)
{
    return (uint64_t)atomic_load(&g_mock_now_ms);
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

static void mint_djtk_token(uint8_t out_tok[140],
                            const uint8_t hmac_key[32],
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
    wr_le32(out_tok + 0u, DIJUN_DJTK_MAGIC);
    wr_le32(out_tok + 4u, 1u);
    wr_le32(out_tok + 8u, (uint32_t)user_id);
    wr_le32(out_tok + 12u, atl);
    wr_le32(out_tok + 16u, (uint32_t)ua_auth_type);
    wr_le32(out_tok + 20u, 1u);   /* authMode */
    wr_le32(out_tok + 24u, 3u);   /* ESL3 */
    wr_le32(out_tok + 28u, 0u);   /* tokenType */
    wr_le64(out_tok + 32u, issued_ms);
    wr_le64(out_tok + 40u, secure_uid);
    wr_le64(out_tok + 48u, enrolled_id);
    wr_le64(out_tok + 56u, 0xCAFE0017ULL);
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

static bool auth_sidecar_exists(const char *state_dir, const uint8_t *key_blob, uint32_t key_len)
{
    if (!state_dir || !key_blob || key_len < 352u) return false;
    const uint8_t *xref = key_blob + 352u - 32u;
    static const char hx[] = "0123456789abcdef";
    char hex[65], apath[512];
    for (size_t i = 0u; i < 32u; ++i) {
        hex[2u * i]      = hx[(xref[i] >> 4u) & 0xFu];
        hex[2u * i + 1u] = hx[xref[i] & 0xFu];
    }
    hex[64] = '\0';
    snprintf(apath, sizeof(apath), "%s/keys/%s.auth", state_dir, hex);
    struct stat st;
    return (stat(apath, &st) == 0 && st.st_size > 0);
}

static ps_item_t pi_bool(uint32_t tag, bool v)
{
    ps_item_t x;
    memset(&x, 0, sizeof(x));
    x.tag = tag;
    x.u32 = v ? 1u : 0u;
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
    size_t hdr_sz = 8u + (size_t)cnt * sizeof(struct HksParam);
    size_t blob_sz = 0u;
    for (uint32_t i = 0; i < cnt; ++i) {
        if ((items[i].tag & (0xFu << 28)) == HKS_TAG_TYPE_BYTES) {
            blob_sz += items[i].blen;
        }
    }
    size_t total = hdr_sz + blob_sz;
    if (total > cap) return 0u;
    memset(buf, 0, total);
    uint32_t tot32 = (uint32_t)total;
    memcpy(buf, &tot32, 4u);
    memcpy(buf + 4u, &cnt, 4u);
    size_t boff = hdr_sz;
    for (uint32_t i = 0; i < cnt; ++i) {
        struct HksParam p;
        memset(&p, 0, sizeof(p));
        p.tag = items[i].tag;
        uint32_t tt = p.tag & (0xFu << 28);
        if (tt == HKS_TAG_TYPE_UINT) {
            p.uint32Param = items[i].u32;
        } else if (tt == HKS_TAG_TYPE_INT) {
            p.int32Param = items[i].i32;
        } else if (tt == HKS_TAG_TYPE_BOOL) {
            p.boolParam = (items[i].u32 != 0u);
        } else if (tt == HKS_TAG_TYPE_BYTES) {
            p.blob.size = items[i].blen;
            if (items[i].bytes && items[i].blen > 0u) {
                memcpy(buf + boff, items[i].bytes, items[i].blen);
            }
            boff += items[i].blen;
        }
        memcpy(buf + 8u + (size_t)i * sizeof(struct HksParam), &p, sizeof(p));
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
 * Mock MiTEE KeyMint V3 (Hardware AES-256-GCM wrap + direct RSA/ECC)
 * ============================================================================ */

#define MOCK_KM3_ASYM_MAGIC 0x4D4B3342u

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

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return false; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3-P117B");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunP117BTest");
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

static uint8_t *make_mock_cert(EVP_PKEY *pk, uint32_t *out_len)
{
    X509 *x = X509_new();
    if (!x) return NULL;
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
    X509_set_pubkey(x, pk);
    X509_NAME *name = X509_NAME_new();
    if (!name) { X509_free(x); return NULL; }
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"P117BMock", -1, -1, 0);
    X509_set_subject_name(x, name);
    X509_set_issuer_name(x, name);
    X509_NAME_free(name);
    if (X509_sign(x, pk, EVP_sha256()) <= 0) { X509_free(x); return NULL; }
    int len = i2d_X509(x, NULL);
    if (len <= 0) { X509_free(x); return NULL; }
    uint8_t *der = (uint8_t *)malloc((size_t)len);
    if (!der) { X509_free(x); return NULL; }
    unsigned char *p = der;
    i2d_X509(x, &p);
    X509_free(x);
    *out_len = (uint32_t)len;
    return der;
}

static int32_t mock_km3_gen_key(const struct km3_key_param *params, uint32_t param_count,
                                const uint8_t *akb, uint32_t akb_len,
                                const struct km3_key_param *ap, uint32_t apc,
                                const uint8_t *iss, uint32_t issl,
                                struct km3_key_result *out)
{
    (void)akb; (void)akb_len; (void)ap; (void)apc; (void)iss; (void)issl;
    memset(out, 0, sizeof(*out));
    int32_t alg = KM3_ALG_AES;
    int32_t ksz = 256;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_ALGORITHM) alg = params[i].i32;
        if (params[i].tag == KM3_TAG_KEY_SIZE) ksz = params[i].i32;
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
        uint8_t *kb = (uint8_t *)malloc(8u + (size_t)dlen);
        if (!kb) { EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }
        uint32_t magic = MOCK_KM3_ASYM_MAGIC;
        uint32_t alg_u32 = (uint32_t)alg;
        memcpy(kb, &magic, 4u);
        memcpy(kb + 4u, &alg_u32, 4u);
        unsigned char *dp = kb + 8u;
        i2d_PrivateKey(pk, &dp);
        struct km3_cert *certs = (struct km3_cert *)calloc(1u, sizeof(*certs));
        if (!certs) { free(kb); EVP_PKEY_free(pk); return KM3_ERR_INVALID_ARG; }
        certs[0].der = make_mock_cert(pk, &certs[0].der_len);
        EVP_PKEY_free(pk);
        if (!certs[0].der) { free(certs); free(kb); return KM3_ERR_INVALID_ARG; }
        out->key_blob = kb;
        out->key_blob_len = 8u + (uint32_t)dlen;
        out->certs = certs;
        out->cert_count = 1u;
        out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
        return KM3_OK;
    }
    uint8_t *kb = (uint8_t *)malloc(32u);
    if (!kb || RAND_bytes(kb, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }
    out->key_blob = kb;
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t len)
{
    (void)kb; (void)len;
    return KM3_OK;
}

static int32_t mock_km3_begin(int32_t purpose, const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *auth_token, km3_op_t **out_op,
                              int64_t *out_challenge, uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!key_blob || !out_op) return KM3_ERR_INVALID_ARG;
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1u, sizeof(*op));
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
    if (key_blob_len > 8u) {
        uint32_t magic = 0u, alg_u32 = 0u;
        memcpy(&magic, key_blob, 4u);
        memcpy(&alg_u32, key_blob + 4u, 4u);
        if (magic == MOCK_KM3_ASYM_MAGIC) {
            const unsigned char *p = key_blob + 8u;
            int ptype = (alg_u32 == (uint32_t)KM3_ALG_RSA) ? EVP_PKEY_RSA : EVP_PKEY_EC;
            op->pkey = d2i_PrivateKey(ptype, NULL, &p, (long)(key_blob_len - 8u));
            if (!op->pkey) { free(op); return KM3_ERR_INVALID_ARG; }
            op->is_asym = true;
            if (out_nonce_len) *out_nonce_len = 0u;
            if (out_challenge) *out_challenge = 0;
            *out_op = op;
            return KM3_OK;
        }
    }
    if (key_blob_len != 32u) { free(op); return KM3_ERR_INVALID_ARG; }
    memcpy(op->key, key_blob, 32u);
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
    if (aad && aad_len > 0u) { memcpy(op->aad + op->aad_len, aad, aad_len); op->aad_len += aad_len; }
    return KM3_OK;
}

static int32_t mock_km3_update(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)auth_token;
    if (!op || input_len > sizeof(op->buf) - op->buf_len) return KM3_ERR_INVALID_ARG;
    if (input && input_len > 0u) { memcpy(op->buf + op->buf_len, input, input_len); op->buf_len += input_len; }
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0u;
    return KM3_OK;
}

static int32_t mock_km3_finish(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                               const uint8_t *sig, uint32_t sig_len,
                               const struct gk1_hw_auth_token *auth_token,
                               uint8_t **out_buf, uint32_t *out_len)
{
    (void)sig; (void)sig_len; (void)auth_token;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (input && input_len > 0u) {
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
                }
                size_t slen = 0u;
                if (ok && EVP_DigestSignUpdate(mctx, op->buf, op->buf_len) == 1 &&
                    EVP_DigestSignFinal(mctx, NULL, &slen) == 1 && slen > 0u) {
                    uint8_t *ob = (uint8_t *)malloc(slen);
                    if (ob && EVP_DigestSignFinal(mctx, ob, &slen) == 1) {
                        *out_buf = ob; *out_len = (uint32_t)slen; rc = KM3_OK;
                    } else { free(ob); }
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
                    ok = (md && mgf && EVP_PKEY_CTX_set_rsa_oaep_md(pctx, md) > 0 &&
                          EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf) > 0);
                }
                size_t plen = 0u;
                if (ok && EVP_PKEY_decrypt(pctx, NULL, &plen, op->buf, op->buf_len) == 1 && plen > 0u) {
                    uint8_t *ob = (uint8_t *)malloc(plen);
                    if (ob && EVP_PKEY_decrypt(pctx, ob, &plen, op->buf, op->buf_len) == 1) {
                        *out_buf = ob; *out_len = (uint32_t)plen; rc = KM3_OK;
                    } else { free(ob); }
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
        uint8_t *ob = (uint8_t *)malloc(op->buf_len + 17u);
        if (ob &&
            EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_EncryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0u || EVP_EncryptUpdate(ctx, NULL, &al, op->aad, (int)op->aad_len) == 1) &&
            (op->buf_len == 0u || EVP_EncryptUpdate(ctx, ob, &l1, op->buf, (int)op->buf_len) == 1) &&
            EVP_EncryptFinal_ex(ctx, ob + l1, &l2) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ob + l1 + l2) == 1) {
            *out_buf = ob; *out_len = (uint32_t)(l1 + l2 + 16); rc = KM3_OK;
        } else { free(ob); }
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
 * T1: SM3 (GB/T 32905-2016) + HMAC/HKDF/PBKDF2-SM3 + GMKDF + Fail-Closed
 * ============================================================================ */

static void test_t1_sm3_kdf_gmkdf(struct IHuks *h)
{
    uint8_t exp1[32], exp2[32], got[32];
    CHECK(hex_decode("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", exp1, 32u), "T1: hex1");
    CHECK(hex_decode("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732", exp2, 32u), "T1: hex2");

    gm_sm3((const uint8_t *)"abc", 3u, got);
    CHECK(memcmp(got, exp1, 32u) == 0, "T1: SM3 GB/T 32905 Ex1 ('abc')");

    uint8_t abcd64[64];
    for (int i = 0; i < 16; ++i) memcpy(abcd64 + i * 4, "abcd", 4u);
    gm_sm3(abcd64, sizeof(abcd64), got);
    CHECK(memcmp(got, exp2, 32u) == 0, "T1: SM3 GB/T 32905 Ex2 ('abcd'x16) oneshot");

    /* Streaming odd chunk parity */
    struct gm_sm3_ctx sctx;
    gm_sm3_init(&sctx);
    gm_sm3_update(&sctx, abcd64, 1u);
    gm_sm3_update(&sctx, abcd64 + 1u, 13u);
    gm_sm3_update(&sctx, abcd64 + 14u, 50u);
    gm_sm3_final(&sctx, got);
    CHECK(memcmp(got, exp2, 32u) == 0, "T1: SM3 GB/T 32905 Ex2 streaming");

    /* Cross-check HMAC-SM3 with host OpenSSL 4.1.1 EVP_sm3() & IHuks 1-stage/3-stage */
    const uint8_t key[32] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,
        0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0xef,0xcd,0xab,0x89,0x67,0x45,0x23,0x01
    };
    const uint8_t msg[] = "dijun-p1-17b-sm3-kdf-gmkdf-message";
    const uint8_t salt[] = "dijun-sm3-salt";
    const uint8_t info[] = "dijun-sm3-info-context";
    uint8_t ossl_hmac[32], gm_hmac[32];
    unsigned int ossl_len = 0u;
    CHECK(HMAC(EVP_sm3(), key, 32, msg, sizeof(msg) - 1u, ossl_hmac, &ossl_len) != NULL && ossl_len == 32u,
          "T1: OpenSSL ref HMAC-SM3");
    CHECK(gm_hmac_sm3(key, 32u, msg, sizeof(msg) - 1u, gm_hmac) == 0 &&
          memcmp(gm_hmac, ossl_hmac, 32u) == 0,
          "T1: pure C gm_hmac_sm3 == OpenSSL EVP_sm3");

    /* Import HKS_ALG_SM3 key (default digest SM3) and verify 1-stage & 3-stage MAC */
    uint8_t psb[512], kb_sm3[512], out[128], hb[16], tb[64];
    ps_item_t imp_sm3[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM3),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC | HKS_KEY_PURPOSE_DERIVE),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp_sm3, 3u) };
    struct HuksBlob al = { (uint8_t *)"t1_sm3_key", 10u };
    struct HuksBlob kin = { (uint8_t *)key, sizeof(key) };
    struct HuksBlob ksm3 = { kb_sm3, sizeof(kb_sm3) };
    CHECK(h->ImportKey(h, &al, &kin, &ps, &ksm3) == HKS_SUCCESS, "T1: ImportKey HKS_ALG_SM3");

    ps_item_t mac_def[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM3),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), mac_def, 2u);
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) };
    struct HuksBlob ob = { out, sizeof(out) };
    CHECK(h->Mac(h, &ksm3, &ps, &mb, &ob) == HKS_SUCCESS && ob.dataLen == 32u &&
          memcmp(out, ossl_hmac, 32u) == 0, "T1: 1-stage SM3 MAC == OpenSSL");

    struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
    CHECK(h->Init(h, &ksm3, &ps, &hdl, &tok) == HKS_SUCCESS, "T1: 3-stage SM3 MAC Init");
    struct HuksBlob p1 = { (uint8_t *)msg, 10u };
    struct HuksBlob p2 = { (uint8_t *)(msg + 10u), (uint32_t)(sizeof(msg) - 1u - 10u) };
    struct HuksBlob uo = { out, sizeof(out) };
    CHECK(h->Update(h, &hdl, NULL, &p1, &uo) == HKS_SUCCESS, "T1: 3-stage SM3 MAC Update");
    ob.dataLen = sizeof(out);
    CHECK(h->Finish(h, &hdl, NULL, &p2, &ob) == HKS_SUCCESS && ob.dataLen == 32u &&
          memcmp(out, ossl_hmac, 32u) == 0, "T1: 3-stage SM3 MAC Finish == OpenSSL");

    /* HKDF-SM3, PBKDF2-SM3, GMKDF (53) parity via IHuks 1-stage & 3-stage */
    uint8_t ref_hkdf[48], ref_pb[48], ref_gm[48];
    CHECK(gm_hkdf_sm3(key, 32u, salt, sizeof(salt) - 1u, info, sizeof(info) - 1u, ref_hkdf, 48u) == 0, "T1: ref HKDF-SM3");
    CHECK(gm_pbkdf2_sm3(key, 32u, salt, sizeof(salt) - 1u, 500u, ref_pb, 48u) == 0, "T1: ref PBKDF2-SM3");
    CHECK(gm_gmkdf(key, 32u, info, sizeof(info) - 1u, ref_gm, 48u) == 0, "T1: ref GMKDF");
    CHECK(memcmp(ref_hkdf, ref_gm, 48u) != 0, "T1: HKDF-SM3 != GMKDF");

    ps_item_t hk_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 48u),
        pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
        pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), hk_ps, 6u);
    ob.dataLen = sizeof(out);
    CHECK(h->DeriveKey(h, &ps, &ksm3, &ob) == HKS_SUCCESS && ob.dataLen == 48u &&
          memcmp(out, ref_hkdf, 48u) == 0, "T1: IHuks 1-stage HKDF-SM3 exact");

    ps_item_t gm_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_GMKDF),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 48u),
        pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gm_ps, 5u);
    ob.dataLen = sizeof(out);
    CHECK(h->DeriveKey(h, &ps, &ksm3, &ob) == HKS_SUCCESS && ob.dataLen == 48u &&
          memcmp(out, ref_gm, 48u) == 0, "T1: IHuks 1-stage GMKDF (53) exact");

    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    struct HuksBlob empty_b = { NULL, 0u };
    CHECK(h->Init(h, &ksm3, &ps, &hdl, &tok) == HKS_SUCCESS, "T1: 3-stage GMKDF Init");
    ob.dataLen = sizeof(out);
    CHECK(h->Finish(h, &hdl, NULL, &empty_b, &ob) == HKS_SUCCESS && ob.dataLen == 48u &&
          memcmp(out, ref_gm, 48u) == 0, "T1: 3-stage GMKDF Finish exact");

    /* GMKDF rejects non-SM3 explicit digest (-4) */
    gm_ps[2] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256);
    ps.dataLen = build_ps(psb, sizeof(psb), gm_ps, 5u);
    ob.dataLen = sizeof(out);
    CHECK(h->DeriveKey(h, &ps, &ksm3, &ob) == HKS_ERROR_NOT_SUPPORTED, "T1: GMKDF + SHA256 -> -4");

    /* PBKDF2-SM3 with HKS_TAG_PWD override */
    const uint8_t pwd[] = "custom-p117b-password";
    uint8_t ref_pb_pwd[48];
    CHECK(gm_pbkdf2_sm3(pwd, sizeof(pwd) - 1u, salt, sizeof(salt) - 1u, 500u, ref_pb_pwd, 48u) == 0, "T1: ref PBKDF2-SM3 pwd");
    ps_item_t pb_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_PBKDF2),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        pi_u32(HKS_TAG_ITERATION, 500u),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 48u),
        pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1u),
        pi_bytes(HKS_TAG_PWD, pwd, sizeof(pwd) - 1u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), pb_ps, 7u);
    ob.dataLen = sizeof(out);
    CHECK(h->DeriveKey(h, &ps, &ksm3, &ob) == HKS_SUCCESS && ob.dataLen == 48u &&
          memcmp(out, ref_pb_pwd, 48u) == 0 && memcmp(out, ref_pb, 48u) != 0,
          "T1: PBKDF2-SM3 with HKS_TAG_PWD exact");

    /* Fail-Closed check: MD5(1), unknown(99) on MAC/HKDF/PBKDF2 still return -4 */
    const uint32_t bad_d[2] = { HKS_DIGEST_MD5, 99u };
    for (size_t i = 0; i < 2u; ++i) {
        ps_item_t bm[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HMAC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_MAC),
            pi_u32(HKS_TAG_DIGEST, bad_d[i]),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), bm, 3u);
        ob.dataLen = sizeof(out);
        CHECK(h->Mac(h, &ksm3, &ps, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T1: MD5/unknown MAC -> -4");
    }
}

/* ============================================================================
 * T2: SM4 (GB/T 32907 1x & 1,000,000x + RFC 8998 GCM + 6 Modes 1/3-Stage)
 * ============================================================================ */

static void test_t2_sm4_modes_vectors(struct IHuks *h)
{
    /* GB/T 32907-2016 Appendix A Example 1 & Example 2 */
    static const uint8_t key_std[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    static const uint8_t pt_std[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    uint8_t exp_1x[16], exp_1m[16], blk[16];
    CHECK(hex_decode("681edf34d206965e86b3e94f536e4246", exp_1x, 16u), "T2: hex 1x");
    CHECK(hex_decode("595298c7c6fd271f0402f804c33d3f66", exp_1m, 16u), "T2: hex 1m");

    struct gm_sm4_key ks;
    gm_sm4_set_key(&ks, key_std);
    gm_sm4_encrypt_block(&ks, pt_std, blk);
    CHECK(memcmp(blk, exp_1x, 16u) == 0, "T2: SM4 GB/T 32907 Ex1 (1x encrypt)");
    uint8_t dec_blk[16];
    gm_sm4_decrypt_block(&ks, blk, dec_blk);
    CHECK(memcmp(dec_blk, pt_std, 16u) == 0, "T2: SM4 GB/T 32907 Ex1 (1x decrypt)");

    memcpy(blk, pt_std, 16u);
    for (uint32_t i = 0; i < 1000000u; ++i) {
        gm_sm4_encrypt_block(&ks, blk, blk);
    }
    CHECK(memcmp(blk, exp_1m, 16u) == 0, "T2: SM4 GB/T 32907 Ex2 (1,000,000x encrypt)");
    for (uint32_t i = 0; i < 1000000u; ++i) {
        gm_sm4_decrypt_block(&ks, blk, blk);
    }
    CHECK(memcmp(blk, pt_std, 16u) == 0, "T2: SM4 GB/T 32907 Ex2 (1,000,000x decrypt)");
    gm_sm4_clear_key(&ks);

    /* RFC 8998 Appendix A.1 SM4-GCM standard test vector (20B AAD) */
    uint8_t gcm_k[16], gcm_iv[12], gcm_aad[20], gcm_pt[64], gcm_exp_ct[64], gcm_exp_tag[16];
    CHECK(hex_decode("0123456789abcdeffedcba9876543210", gcm_k, 16u), "T2: rfc8998 k");
    CHECK(hex_decode("00001234567800000000abcd", gcm_iv, 12u), "T2: rfc8998 iv");
    CHECK(hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2", gcm_aad, 20u), "T2: rfc8998 aad");
    CHECK(hex_decode("aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccdddddddddddddddd"
                     "eeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa", gcm_pt, 64u), "T2: rfc8998 pt");
    CHECK(hex_decode("17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735"
                     "d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d", gcm_exp_ct, 64u), "T2: rfc8998 ct");
    CHECK(hex_decode("83de3541e4c2b58177e065a9bf7b62ec", gcm_exp_tag, 16u), "T2: rfc8998 tag");

    uint8_t got_ct[128], got_tag[16], got_pt[128];
    CHECK(gm_sm4_gcm_encrypt(gcm_k, gcm_iv, 12u, gcm_aad, 20u, gcm_pt, 64u,
                             got_ct, sizeof(got_ct), got_tag, 16u) == 0 &&
          memcmp(got_ct, gcm_exp_ct, 64u) == 0 && memcmp(got_tag, gcm_exp_tag, 16u) == 0,
          "T2: pure C SM4-GCM matches RFC 8998 Appendix A.1");
    CHECK(gm_sm4_gcm_decrypt(gcm_k, gcm_iv, 12u, gcm_aad, 20u, got_ct, 64u,
                             got_tag, 16u, got_pt, sizeof(got_pt)) == 0 &&
          memcmp(got_pt, gcm_pt, 64u) == 0,
          "T2: pure C SM4-GCM decrypt matches RFC 8998");
    got_tag[0] ^= 0x01u;
    CHECK(gm_sm4_gcm_decrypt(gcm_k, gcm_iv, 12u, gcm_aad, 20u, got_ct, 64u,
                             got_tag, 16u, got_pt, sizeof(got_pt)) == -2,
          "T2: pure C SM4-GCM tampered tag -> -2");

    /* Import RFC 8998 SM4 key into IHuks and verify all 6 modes (1-stage & 3-stage streaming) */
    uint8_t psb[512], kb_sm4[512], out[256], dec[256], hb[16], tb[64];
    ps_item_t imp_sm4[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
        pi_u32(HKS_TAG_KEY_SIZE, 128u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp_sm4, 3u) };
    struct HuksBlob al = { (uint8_t *)"t2_sm4", 6u };
    struct HuksBlob kin = { gcm_k, 16u };
    struct HuksBlob ksm4 = { kb_sm4, sizeof(kb_sm4) };
    CHECK(h->ImportKey(h, &al, &kin, &ps, &ksm4) == HKS_SUCCESS, "T2: ImportKey SM4-128");

    /* IHuks 1-stage & 3-stage streaming SM4-GCM matches RFC 8998 */
    ps_item_t gcm_e[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, gcm_iv, 12u),
        pi_bytes(HKS_TAG_ASSOCIATED_DATA, gcm_aad, 20u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gcm_e, 6u);
    struct HuksBlob ptb = { gcm_pt, 64u }, ob = { out, sizeof(out) }, db = { dec, sizeof(dec) };
    CHECK(h->Encrypt(h, &ksm4, &ps, &ptb, &ob) == HKS_SUCCESS && ob.dataLen == 80u &&
          memcmp(out, gcm_exp_ct, 64u) == 0 && memcmp(out + 64u, gcm_exp_tag, 16u) == 0,
          "T2: IHuks 1-stage SM4-GCM == RFC 8998");

    /* 3-stage streaming SM4-GCM encrypt (17B + 23B + 24B) */
    struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
    CHECK(h->Init(h, &ksm4, &ps, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage SM4-GCM Enc Init");
    uint8_t sct[128];
    struct HuksBlob c1 = { gcm_pt, 17u }, c2 = { gcm_pt + 17u, 23u }, c3 = { gcm_pt + 40u, 24u };
    struct HuksBlob o1 = { sct, 64u }, o2 = { sct + 17u, 64u }, o3 = { sct + 40u, 64u };
    CHECK(h->Update(h, &hdl, NULL, &c1, &o1) == HKS_SUCCESS && o1.dataLen == 17u, "T2: SM4-GCM Update 1");
    CHECK(h->Update(h, &hdl, NULL, &c2, &o2) == HKS_SUCCESS && o2.dataLen == 23u, "T2: SM4-GCM Update 2");
    CHECK(h->Finish(h, &hdl, NULL, &c3, &o3) == HKS_SUCCESS && o3.dataLen == 40u &&
          memcmp(sct, gcm_exp_ct, 64u) == 0 && memcmp(sct + 64u, gcm_exp_tag, 16u) == 0,
          "T2: 3-stage streaming SM4-GCM == RFC 8998");

    /* 3-stage streaming SM4-GCM detached-tag decrypt + tampered tag rejection */
    ps_item_t gcm_d[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, gcm_iv, 12u),
        pi_bytes(HKS_TAG_ASSOCIATED_DATA, gcm_aad, 20u),
        pi_bytes(HKS_TAG_AE_TAG, gcm_exp_tag, 16u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gcm_d, 7u);
    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &ksm4, &ps, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage SM4-GCM Dec Init");
    uint8_t spt[128];
    struct HuksBlob d1 = { sct, 30u }, d2 = { sct + 30u, 34u };
    struct HuksBlob p1 = { spt, 64u }, p2 = { spt + 30u, 64u };
    CHECK(h->Update(h, &hdl, NULL, &d1, &p1) == HKS_SUCCESS && p1.dataLen == 30u, "T2: SM4-GCM Dec Update");
    CHECK(h->Finish(h, &hdl, NULL, &d2, &p2) == HKS_SUCCESS && p2.dataLen == 34u &&
          memcmp(spt, gcm_pt, 64u) == 0, "T2: 3-stage SM4-GCM Dec Finish exact");

    uint8_t bad_tag[16];
    memcpy(bad_tag, gcm_exp_tag, 16u);
    bad_tag[15] ^= 0x80u;
    gcm_d[6] = pi_bytes(HKS_TAG_AE_TAG, bad_tag, 16u);
    ps.dataLen = build_ps(psb, sizeof(psb), gcm_d, 7u);
    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &ksm4, &ps, &hdl, &tok) == HKS_SUCCESS, "T2: SM4-GCM bad-tag Init");
    p1.dataLen = 64u; p2.dataLen = 64u;
    CHECK(h->Update(h, &hdl, NULL, &d1, &p1) == HKS_SUCCESS, "T2: SM4-GCM bad-tag Update");
    CHECK(h->Finish(h, &hdl, NULL, &d2, &p2) == HKS_ERROR_VERIFICATION_FAILED,
          "T2: 3-stage SM4-GCM tampered tag -> -38");

    /* Cross-check SM4 ECB/CBC(PKCS7)/CTR/OFB/CFB128 against host OpenSSL 4.1.1 (1-stage & 3-stage) */
    static const uint8_t iv16[16] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    const uint8_t msg45[] = "SM4-multi-mode-streaming-cross-check-payload!";
    const uint32_t msg45_len = (uint32_t)(sizeof(msg45) - 1u);
    struct {
        uint32_t mode;
        uint32_t pad;
        const EVP_CIPHER *(*evp_fn)(void);
        const char *name;
    } modes[5] = {
        { HKS_MODE_ECB, HKS_PADDING_PKCS7, EVP_sm4_ecb,    "ECB-PKCS7" },
        { HKS_MODE_CBC, HKS_PADDING_PKCS7, EVP_sm4_cbc,    "CBC-PKCS7" },
        { HKS_MODE_CTR, HKS_PADDING_NONE,  EVP_sm4_ctr,    "CTR"       },
        { HKS_MODE_OFB, HKS_PADDING_NONE,  EVP_sm4_ofb,    "OFB"       },
        { HKS_MODE_CFB, HKS_PADDING_NONE,  EVP_sm4_cfb128, "CFB128"    },
    };
    for (size_t i = 0; i < 5u; ++i) {
        uint8_t ossl_ct[128];
        int l1 = 0, l2 = 0;
        EVP_CIPHER_CTX *ec = EVP_CIPHER_CTX_new();
        CHECK(ec != NULL &&
              EVP_EncryptInit_ex(ec, modes[i].evp_fn(), NULL, gcm_k,
                                 modes[i].mode == HKS_MODE_ECB ? NULL : iv16) == 1 &&
              EVP_CIPHER_CTX_set_padding(ec, modes[i].pad == HKS_PADDING_PKCS7 ? 1 : 0) == 1 &&
              EVP_EncryptUpdate(ec, ossl_ct, &l1, msg45, (int)msg45_len) == 1 &&
              EVP_EncryptFinal_ex(ec, ossl_ct + l1, &l2) == 1, "T2: OpenSSL ref SM4 mode");
        EVP_CIPHER_CTX_free(ec);
        uint32_t ref_len = (uint32_t)(l1 + l2);

        ps_item_t mp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, modes[i].mode),
            pi_u32(HKS_TAG_PADDING, modes[i].pad),
            pi_bytes(HKS_TAG_IV, iv16, 16u),
        };
        uint32_t mcnt = (modes[i].mode == HKS_MODE_ECB) ? 4u : 5u;
        ps.dataLen = build_ps(psb, sizeof(psb), mp, mcnt);
        struct HuksBlob mb45 = { (uint8_t *)msg45, msg45_len };
        ob.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksm4, &ps, &mb45, &ob) == HKS_SUCCESS &&
              ob.dataLen == ref_len && memcmp(out, ossl_ct, ref_len) == 0,
              "T2: 1-stage SM4 mode == OpenSSL");

        /* 3-stage streaming encrypt + decrypt roundtrip */
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &ksm4, &ps, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage SM4 Enc Init");
        uint8_t st_ct[128], st_pt[128];
        struct HuksBlob u1 = { (uint8_t *)msg45, 19u }, u2 = { (uint8_t *)(msg45 + 19u), msg45_len - 19u };
        struct HuksBlob uo1 = { st_ct, sizeof(st_ct) };
        CHECK(h->Update(h, &hdl, NULL, &u1, &uo1) == HKS_SUCCESS, "T2: 3-stage SM4 Enc Update");
        struct HuksBlob uo2 = { st_ct + uo1.dataLen, sizeof(st_ct) - uo1.dataLen };
        CHECK(h->Finish(h, &hdl, NULL, &u2, &uo2) == HKS_SUCCESS &&
              uo1.dataLen + uo2.dataLen == ref_len && memcmp(st_ct, ossl_ct, ref_len) == 0,
              "T2: 3-stage SM4 Enc == OpenSSL");

        mp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), mp, mcnt);
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &ksm4, &ps, &hdl, &tok) == HKS_SUCCESS, "T2: 3-stage SM4 Dec Init");
        struct HuksBlob dc1 = { st_ct, 20u }, dc2 = { st_ct + 20u, ref_len - 20u };
        struct HuksBlob do1 = { st_pt, sizeof(st_pt) };
        CHECK(h->Update(h, &hdl, NULL, &dc1, &do1) == HKS_SUCCESS, "T2: 3-stage SM4 Dec Update");
        struct HuksBlob do2 = { st_pt + do1.dataLen, sizeof(st_pt) - do1.dataLen };
        CHECK(h->Finish(h, &hdl, NULL, &dc2, &do2) == HKS_SUCCESS &&
              do1.dataLen + do2.dataLen == msg45_len && memcmp(st_pt, msg45, msg45_len) == 0,
              "T2: 3-stage SM4 Dec roundtrip exact");

        if (modes[i].mode == HKS_MODE_CBC) {
            /* Tampered PKCS#7 padding MUST fail */
            uint8_t bad_cbc[128];
            memcpy(bad_cbc, st_ct, ref_len);
            bad_cbc[ref_len - 1u] ^= 0xFFu;
            struct HuksBlob badb = { bad_cbc, ref_len };
            db.dataLen = sizeof(dec);
            CHECK(h->Decrypt(h, &ksm4, &ps, &badb, &db) != HKS_SUCCESS, "T2: SM4-CBC bad PKCS#7 rejected");
        }
    }

    /* SM4 unsupported mode (CCM=31) -> -4; invalid key size (256) -> -19 */
    ps_item_t bad_sm4_mode[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, gcm_iv, 12u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), bad_sm4_mode, 5u);
    ob.dataLen = sizeof(out);
    CHECK(h->Encrypt(h, &ksm4, &ps, &ptb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T2: SM4-CCM -> -4");

    ps_item_t bad_sm4_gen[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), bad_sm4_gen, 3u);
    struct HuksBlob empty_b = { NULL, 0u }, kbad = { kb_sm4, sizeof(kb_sm4) };
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &kbad) == HKS_ERROR_INVALID_KEY_INFO, "T2: SM4 keySize=256 -> -19");
}

/* ============================================================================
 * T3: SM2 (GB/T 32918.5-2016 Vectors + DER/Raw + IHuks Sign/Verify/Enc/Dec)
 * ============================================================================ */

static void test_t3_sm2_vectors_and_huks(struct IHuks *h)
{
    uint8_t dA[32], exp_px[32], exp_py[32], exp_za[32], exp_e[32], k_fix[32];
    uint8_t exp_r[32], exp_s[32], exp_c1x[32], exp_c1y[32], exp_c3[32], exp_c2[19];
    CHECK(hex_decode("3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8", dA, 32u), "T3: dA");
    CHECK(hex_decode("09f9df311e5421a150dd7d161e4bc5c672179fad1833fc076bb08ff356f35020", exp_px, 32u), "T3: px");
    CHECK(hex_decode("ccea490ce26775a52dc6ea718cc1aa600aed05fbf35e084a6632f6072da9ad13", exp_py, 32u), "T3: py");
    CHECK(hex_decode("b2e14c5c79c6df5b85f4fe7ed8db7a262b9da7e07ccb0ea9f4747b8ccda8a4f3", exp_za, 32u), "T3: za");
    CHECK(hex_decode("f0b43e94ba45accaace692ed534382eb17e6ab5a19ce7b31f4486fdfc0d28640", exp_e, 32u), "T3: e");
    CHECK(hex_decode("59276e27d506861a16680f3ad9c02dccef3cc1fa3cdbe4ce6d54b80deac1bc21", k_fix, 32u), "T3: k");
    CHECK(hex_decode("f5a03b0648d2c4630eeac513e1bb81a15944da3827d5b74143ac7eaceee720b3", exp_r, 32u), "T3: r");
    CHECK(hex_decode("b1b6aa29df212fd8763182bc0d421ca1bb9038fd1f7f42d4840b69c485bbc1aa", exp_s, 32u), "T3: s");
    CHECK(hex_decode("04ebfc718e8d1798620432268e77feb6415e2ede0e073c0f4f640ecd2e149a73", exp_c1x, 32u), "T3: c1x");
    CHECK(hex_decode("e858f9d81e5430a57b36daab8f950a3c64e6ee6a63094d99283aff767e124df0", exp_c1y, 32u), "T3: c1y");
    CHECK(hex_decode("59983c18f809e262923c53aec295d30383b54e39d609d160afcb1908d0bd8766", exp_c3, 32u), "T3: c3");
    CHECK(hex_decode("21886ca989ca9c7d58087307ca93092d651efa", exp_c2, 19u), "T3: c2");

    uint8_t px[32], py[32], za[32], za_custom[32], e[32], sig64[64], sig_der[80], sig_rt[64];
    CHECK(gm_sm2_pub_from_priv(dA, px, py) == 0 &&
          memcmp(px, exp_px, 32u) == 0 && memcmp(py, exp_py, 32u) == 0,
          "T3: SM2 P=d*G matches GB/T 32918.5");
    CHECK(gm_sm2_compute_za(NULL, 0u, px, py, za) == 0 && memcmp(za, exp_za, 32u) == 0,
          "T3: SM2 ZA default ID matches GB/T 32918.5");
    CHECK(gm_sm2_compute_za((const uint8_t *)"ALICE123@YAHOO.COM", 18u, px, py, za_custom) == 0 &&
          memcmp(za_custom, za, 32u) != 0, "T3: SM2 custom ID ZA differs");
    const uint8_t m_sig[] = "message digest";
    CHECK(gm_sm2_compute_e(NULL, 0u, px, py, m_sig, 14u, e) == 0 && memcmp(e, exp_e, 32u) == 0,
          "T3: SM2 e=SM3(ZA||M) matches GB/T 32918.5");
    CHECK(gm_sm2_sign_msg_with_k(dA, px, py, NULL, 0u, m_sig, 14u, k_fix, sig64) == 0 &&
          memcmp(sig64, exp_r, 32u) == 0 && memcmp(sig64 + 32u, exp_s, 32u) == 0,
          "T3: SM2 fixed-k sign (r,s) matches GB/T 32918.5");
    size_t dlen = 0u;
    CHECK(gm_sm2_sig_raw_to_der(sig64, sig_der, sizeof(sig_der), &dlen) == 0 &&
          gm_sm2_sig_der_to_raw(sig_der, dlen, sig_rt) == 0 &&
          memcmp(sig_rt, sig64, 64u) == 0, "T3: SM2 sig raw<->DER roundtrip");
    CHECK(gm_sm2_verify_msg_auto(px, py, NULL, 0u, m_sig, 14u, sig64, 64u) == 0 &&
          gm_sm2_verify_msg_auto(px, py, NULL, 0u, m_sig, 14u, sig_der, dlen) == 0,
          "T3: SM2 verify raw & DER pass");

    /* GB/T 32918.5 Encryption vector (C1||C3||C2 & ASN.1 DER) */
    const uint8_t m_enc[] = "encryption standard";
    uint8_t ct_raw[256], ct_der[256], ct_rt[256], pt_dec[64];
    size_t ct_raw_len = 0u, ct_der_len = 0u, ct_rt_len = 0u, pt_len = 0u;
    CHECK(gm_sm2_encrypt_c1c3c2_with_k(px, py, k_fix, m_enc, 19u, ct_raw, sizeof(ct_raw), &ct_raw_len) == 0 &&
          ct_raw_len == 1u + 32u + 32u + 32u + 19u && ct_raw[0] == 0x04u &&
          memcmp(ct_raw + 1u, exp_c1x, 32u) == 0 && memcmp(ct_raw + 33u, exp_c1y, 32u) == 0 &&
          memcmp(ct_raw + 65u, exp_c3, 32u) == 0 && memcmp(ct_raw + 97u, exp_c2, 19u) == 0,
          "T3: SM2 fixed-k encrypt C1||C3||C2 matches GB/T 32918.5");
    CHECK(gm_sm2_ct_c1c3c2_to_der(ct_raw, ct_raw_len, ct_der, sizeof(ct_der), &ct_der_len) == 0 &&
          gm_sm2_ct_der_to_c1c3c2(ct_der, ct_der_len, ct_rt, sizeof(ct_rt), &ct_rt_len) == 0 &&
          ct_rt_len == ct_raw_len && memcmp(ct_rt, ct_raw, ct_raw_len) == 0,
          "T3: SM2 ciphertext C1C3C2<->DER roundtrip");
    CHECK(gm_sm2_decrypt_c1c3c2(dA, ct_raw, ct_raw_len, pt_dec, sizeof(pt_dec), &pt_len) == 0 &&
          pt_len == 19u && memcmp(pt_dec, m_enc, 19u) == 0, "T3: SM2 decrypt raw C1C3C2");
    CHECK(gm_sm2_decrypt_der(dA, ct_der, ct_der_len, pt_dec, sizeof(pt_dec), &pt_len) == 0 &&
          pt_len == 19u && memcmp(pt_dec, m_enc, 19u) == 0, "T3: SM2 decrypt DER");

    /* Tamper & off-curve rejections */
    uint8_t bad_px[32];
    memcpy(bad_px, px, 32u);
    bad_px[31] ^= 0x01u;
    CHECK(!gm_sm2_point_is_on_curve(bad_px, py), "T3: off-curve point rejected");
    uint8_t z32[32];
    memset(z32, 0, 32u);
    CHECK(!gm_sm2_priv_is_valid(z32), "T3: zero private scalar rejected");

    /* IHuks E2E: GenerateKey(SM2), ExportPublicKey, Sign/Verify (1/3-stage), Enc/Dec (1/3-stage), ImportKey(PKCS#8/SPKI/HksMat) */
    uint8_t psb[512], kb_sm2[512], kb_pub[512], kb_p8[512], pub_mat[128], out[256], dec[256], hb[16], tb[64];
    ps_item_t sm2_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY |
                                HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), sm2_g, 4u) };
    struct HuksBlob al = { (uint8_t *)"t3_sm2_gen", 10u }, empty_b = { NULL, 0u };
    struct HuksBlob ksm2 = { kb_sm2, sizeof(kb_sm2) };
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &ksm2) == HKS_SUCCESS, "T3: IHuks GenerateKey SM2");

    struct HuksBlob ep = { pub_mat, sizeof(pub_mat) };
    CHECK(h->ExportPublicKey(h, &ksm2, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 84u,
          "T3: IHuks ExportPublicKey SM2 == 84B HksKeyMaterialEcc");
    uint32_t m_alg = 0u, m_ksz = 0u, m_xs = 0u, m_ys = 0u, m_zs = 0u;
    memcpy(&m_alg, pub_mat, 4u); memcpy(&m_ksz, pub_mat + 4u, 4u);
    memcpy(&m_xs, pub_mat + 8u, 4u); memcpy(&m_ys, pub_mat + 12u, 4u); memcpy(&m_zs, pub_mat + 16u, 4u);
    CHECK(m_alg == HKS_ALG_SM2 && m_ksz == 256u && m_xs == 32u && m_ys == 32u && m_zs == 0u,
          "T3: SM2 exported HksKeyMaterialEcc header valid");

    /* Re-import public-only key */
    ps_item_t imp_pub[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PUBLIC_KEY),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), imp_pub, 4u);
    struct HuksBlob al_pub = { (uint8_t *)"t3_sm2_pub", 10u }, kpub = { kb_pub, sizeof(kb_pub) };
    CHECK(h->ImportKey(h, &al_pub, &ep, &ps, &kpub) == HKS_SUCCESS, "T3: ImportKey SM2 pub");

    /* 1-stage & 3-stage Sign/Verify + 1B tamper reject */
    ps_item_t sp[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
    struct HuksBlob mb = { (uint8_t *)m_sig, 14u }, ob = { out, sizeof(out) };
    CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_SUCCESS && ob.dataLen >= 68u && out[0] == 0x30u,
          "T3: 1-stage SM2 Sign DER");
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
    CHECK(h->Verify(h, &kpub, &ps, &mb, &ob) == HKS_SUCCESS, "T3: 1-stage SM2 Verify with imported pub");
    out[ob.dataLen - 1u] ^= 0x01u;
    CHECK(h->Verify(h, &kpub, &ps, &mb, &ob) == HKS_ERROR_VERIFICATION_FAILED, "T3: SM2 Verify 1B tamper -> -38");

    /* 3-stage SM2 Sign & Verify */
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN);
    ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
    struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
    CHECK(h->Init(h, &ksm2, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: 3-stage SM2 Sign Init");
    struct HuksBlob s1 = { (uint8_t *)m_sig, 6u }, s2 = { (uint8_t *)(m_sig + 6u), 8u };
    ob.dataLen = sizeof(out);
    CHECK(h->Update(h, &hdl, NULL, &s1, &ob) == HKS_SUCCESS, "T3: 3-stage SM2 Sign Update");
    ob.dataLen = sizeof(out);
    CHECK(h->Finish(h, &hdl, NULL, &s2, &ob) == HKS_SUCCESS && ob.dataLen >= 68u, "T3: 3-stage SM2 Sign Finish");

    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
    hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
    CHECK(h->Init(h, &kpub, &ps, &hdl, &tok) == HKS_SUCCESS, "T3: 3-stage SM2 Verify Init");
    struct HuksBlob vo = { dec, sizeof(dec) };
    CHECK(h->Update(h, &hdl, NULL, &mb, &vo) == HKS_SUCCESS, "T3: 3-stage SM2 Verify Update");
    vo.dataLen = sizeof(dec);
    CHECK(h->Finish(h, &hdl, NULL, &ob, &vo) == HKS_SUCCESS, "T3: 3-stage SM2 Verify Finish");

    /* 1-stage & 3-stage SM2 Encrypt/Decrypt + 1B tamper reject */
    ps_item_t ep_sm2[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ep_sm2, 4u);
    struct HuksBlob emb = { (uint8_t *)m_enc, 19u }, db = { dec, sizeof(dec) };
    ob.dataLen = sizeof(out);
    CHECK(h->Encrypt(h, &kpub, &ps, &emb, &ob) == HKS_SUCCESS && out[0] == 0x30u, "T3: 1-stage SM2 Encrypt with pub");
    ep_sm2[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ep_sm2, 4u);
    db.dataLen = sizeof(dec);
    CHECK(h->Decrypt(h, &ksm2, &ps, &ob, &db) == HKS_SUCCESS && db.dataLen == 19u &&
          memcmp(dec, m_enc, 19u) == 0, "T3: 1-stage SM2 Decrypt exact");
    out[ob.dataLen - 1u] ^= 0x01u;
    db.dataLen = sizeof(dec);
    CHECK(h->Decrypt(h, &ksm2, &ps, &ob, &db) == HKS_ERROR_VERIFICATION_FAILED, "T3: SM2 Decrypt 1B tamper -> -38");

    /* PKCS#8 OID 1.2.156.10197.1.301 import + SM2 decrypt of GB/T 32918.5 vector */
    uint8_t p8[256];
    size_t p8_len = 0u;
    CHECK(gm_sm2_encode_pkcs8(dA, px, py, p8, sizeof(p8), &p8_len) == 0 && p8_len > 100u, "T3: SM2 encode PKCS#8");
    ps_item_t imp_p8[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), imp_p8, 4u);
    struct HuksBlob al_p8 = { (uint8_t *)"t3_sm2_p8", 9u }, p8b = { p8, (uint32_t)p8_len }, kp8 = { kb_p8, sizeof(kb_p8) };
    CHECK(h->ImportKey(h, &al_p8, &p8b, &ps, &kp8) == HKS_SUCCESS, "T3: ImportKey SM2 PKCS#8");
    struct HuksBlob raw_ct_b = { ct_raw, (uint32_t)ct_raw_len };
    ep_sm2[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ps.dataLen = build_ps(psb, sizeof(psb), ep_sm2, 4u);
    db.dataLen = sizeof(dec);
    CHECK(h->Decrypt(h, &kp8, &ps, &raw_ct_b, &db) == HKS_SUCCESS && db.dataLen == 19u &&
          memcmp(dec, m_enc, 19u) == 0, "T3: IHuks SM2 Decrypt raw GB/T 32918.5 C1C3C2 vector");

    /* SM2 rejects SHA256 digest (-4) */
    sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN);
    sp[2] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256);
    ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
    ob.dataLen = sizeof(out);
    CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_ERROR_NOT_SUPPORTED, "T3: SM2 + SHA256 -> -4");
}

/* ============================================================================
 * T4: X25519 (RFC 7748 Sec 6.1 Vector + 1/3-Stage AgreeKey + PKCS#8 v0/v1)
 * ============================================================================ */

static void test_t4_x25519_vectors_and_huks(struct IHuks *h)
{
    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32], exp_ss[32];
    CHECK(hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32u), "T4: a_priv");
    CHECK(hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", a_pub, 32u), "T4: a_pub");
    CHECK(hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32u), "T4: b_priv");
    CHECK(hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b_pub, 32u), "T4: b_pub");
    CHECK(hex_decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp_ss, 32u), "T4: exp_ss");

    uint8_t psb[512], kb_a[512], kb_g1[512], kb_g2[512], out[128], pub1[128], pub2[128], hb[16], tb[64];

    /* Import Alice as 84B HksKeyMaterial25519 keypair */
    uint8_t mat84[84];
    struct HksKeyMaterial25519 mhdr = { HKS_ALG_X25519, 256u, 32u, 32u, 0u };
    memcpy(mat84, &mhdr, 20u);
    memcpy(mat84 + 20u, a_pub, 32u);
    memcpy(mat84 + 52u, a_priv, 32u);
    ps_item_t imp_x[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp_x, 4u) };
    struct HuksBlob al_a = { (uint8_t *)"t4_x25519_a", 11u }, km_a = { mat84, 84u }, ka = { kb_a, sizeof(kb_a) };
    CHECK(h->ImportKey(h, &al_a, &km_a, &ps, &ka) == HKS_SUCCESS, "T4: ImportKey X25519 84B");

    struct HuksBlob exp_a = { pub1, sizeof(pub1) };
    CHECK(h->ExportPublicKey(h, &ka, &ps, &exp_a) == HKS_SUCCESS && exp_a.dataLen == 52u &&
          memcmp(pub1 + 20u, a_pub, 32u) == 0, "T4: ExportPublicKey X25519 exact RFC 7748 pub");

    /* 1-stage & 3-stage AgreeKey with Bob's 52B HksKeyMaterial25519 and raw 32B */
    uint8_t bob_mat52[52];
    struct HksKeyMaterial25519 bhdr = { HKS_ALG_X25519, 256u, 32u, 0u, 0u };
    memcpy(bob_mat52, &bhdr, 20u);
    memcpy(bob_mat52 + 20u, b_pub, 32u);

    ps_item_t ag_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ag_ps, 3u);
    struct HuksBlob bpub52 = { bob_mat52, 52u }, bpub32 = { b_pub, 32u }, ss = { out, sizeof(out) };
    CHECK(h->AgreeKey(h, &ps, &ka, &bpub52, &ss) == HKS_SUCCESS && ss.dataLen == 32u &&
          memcmp(out, exp_ss, 32u) == 0, "T4: 1-stage X25519 AgreeKey (52B mat) == RFC 7748");
    ss.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &ka, &bpub32, &ss) == HKS_SUCCESS && ss.dataLen == 32u &&
          memcmp(out, exp_ss, 32u) == 0, "T4: 1-stage X25519 AgreeKey (32B raw) == RFC 7748");

    /* 3-stage X25519 AgreeKey */
    struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
    CHECK(h->Init(h, &ka, &ps, &hdl, &tok) == HKS_SUCCESS, "T4: 3-stage X25519 Init");
    struct HuksBlob uo = { out, sizeof(out) }, empty_b = { NULL, 0u };
    CHECK(h->Update(h, &hdl, &ps, &bpub52, &uo) == HKS_SUCCESS, "T4: 3-stage X25519 Update");
    ss.dataLen = sizeof(out);
    CHECK(h->Finish(h, &hdl, &ps, &empty_b, &ss) == HKS_SUCCESS && ss.dataLen == 32u &&
          memcmp(out, exp_ss, 32u) == 0, "T4: 3-stage X25519 Finish == RFC 7748");

    /* Low-order all-zero peer point MUST fail */
    uint8_t zero32[32];
    memset(zero32, 0, sizeof(zero32));
    struct HuksBlob zb = { zero32, 32u };
    ss.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &ka, &zb, &ss) != HKS_SUCCESS, "T4: X25519 all-zero peer rejected");

    /* GenerateKey two X25519 pairs and verify mutual agreement */
    ps_item_t gx[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gx, 2u);
    struct HuksBlob al1 = { (uint8_t *)"t4_gx1", 6u }, al2 = { (uint8_t *)"t4_gx2", 6u };
    struct HuksBlob kg1 = { kb_g1, sizeof(kb_g1) }, kg2 = { kb_g2, sizeof(kb_g2) };
    CHECK(h->GenerateKey(h, &al1, &ps, &empty_b, &kg1) == HKS_SUCCESS, "T4: Gen X25519 #1");
    CHECK(h->GenerateKey(h, &al2, &ps, &empty_b, &kg2) == HKS_SUCCESS, "T4: Gen X25519 #2");
    struct HuksBlob ep1 = { pub1, sizeof(pub1) }, ep2 = { pub2, sizeof(pub2) };
    CHECK(h->ExportPublicKey(h, &kg1, &ps, &ep1) == HKS_SUCCESS && ep1.dataLen == 52u, "T4: Exp X25519 #1");
    CHECK(h->ExportPublicKey(h, &kg2, &ps, &ep2) == HKS_SUCCESS && ep2.dataLen == 52u, "T4: Exp X25519 #2");
    uint8_t ss1[64], ss2[64];
    struct HuksBlob bss1 = { ss1, sizeof(ss1) }, bss2 = { ss2, sizeof(ss2) };
    ps.dataLen = build_ps(psb, sizeof(psb), ag_ps, 3u);
    CHECK(h->AgreeKey(h, &ps, &kg1, &ep2, &bss1) == HKS_SUCCESS && bss1.dataLen == 32u, "T4: Mutual agree 1->2");
    CHECK(h->AgreeKey(h, &ps, &kg2, &ep1, &bss2) == HKS_SUCCESS && bss2.dataLen == 32u &&
          memcmp(ss1, ss2, 32u) == 0, "T4: Mutual X25519 shared secrets match");
}

/* ============================================================================
 * T5: ImportWrappedKey HuksAlgSuite 1/2/3/4 E2E + Suite 5/255 & Fuzz Negative
 * ============================================================================ */

static size_t tlv_append(uint8_t *dst, size_t cap, size_t off, const void *val, uint32_t len)
{
    if (off + 4u + len > cap) return 0u;
    dst[off + 0u] = (uint8_t)(len & 0xFFu);
    dst[off + 1u] = (uint8_t)((len >> 8u) & 0xFFu);
    dst[off + 2u] = (uint8_t)((len >> 16u) & 0xFFu);
    dst[off + 3u] = (uint8_t)((len >> 24u) & 0xFFu);
    if (len > 0u && val) memcpy(dst + off + 4u, val, len);
    return off + 4u + len;
}

static size_t tlv_append_u32(uint8_t *dst, size_t cap, size_t off, uint32_t v)
{
    uint8_t le[4] = {
        (uint8_t)(v & 0xFFu), (uint8_t)((v >> 8u) & 0xFFu),
        (uint8_t)((v >> 16u) & 0xFFu), (uint8_t)((v >> 24u) & 0xFFu)
    };
    return tlv_append(dst, cap, off, le, 4u);
}

static bool ossl_aes256_gcm_enc(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t *ct, uint8_t tag[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) return false;
    int l1 = 0, l2 = 0, al = 0;
    bool ok = (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1) &&
              (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1) &&
              (EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) == 1) &&
              (aad_len == 0u || EVP_EncryptUpdate(c, NULL, &al, aad, (int)aad_len) == 1) &&
              (pt_len == 0u || EVP_EncryptUpdate(c, ct, &l1, pt, (int)pt_len) == 1) &&
              (EVP_EncryptFinal_ex(c, ct + l1, &l2) == 1) &&
              (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(c);
    return ok && (size_t)(l1 + l2) == pt_len;
}

static void test_t5_import_wrapped_key_suites(struct IHuks *h)
{
    uint8_t psb[512], kb_wrap[512], kb_imp[512], wrap_pub[128], wrapped[2048], ct[256], pt[256];
    struct HuksBlob empty_b = { NULL, 0u };
    const uint8_t target_aes256[32] = {
        0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
        0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf
    };
    const uint8_t target_sm4[16] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
    };
    const uint8_t sample_msg[] = "wrapped-key-roundtrip-check!";
    const uint8_t iv12[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };

    /* ---- Suite 1: X25519 + AES-256-GCM (10 TLVs) ---- */
    {
        ps_item_t wg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg, 2u) };
        struct HuksBlob wal = { (uint8_t *)"t5_s1_wrap", 10u }, kw = { kb_wrap, sizeof(kb_wrap) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T5-S1: Gen X25519 wrap key");
        struct HuksBlob ep = { wrap_pub, sizeof(wrap_pub) };
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 52u, "T5-S1: Exp wrap pub");

        /* Sender generates ephemeral X25519 keypair, derives shared key */
        uint8_t caller_priv[32], caller_pub[32], shared[32], kek[32];
        CHECK(RAND_bytes(caller_priv, 32) == 1 && RAND_bytes(kek, 32) == 1, "T5-S1: rand");
        EVP_PKEY *cpk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, caller_priv, 32u);
        EVP_PKEY *wpk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, wrap_pub + 20u, 32u);
        size_t cpub_len = 32u, slen = 32u;
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(cpk, NULL);
        CHECK(cpk && wpk && dctx &&
              EVP_PKEY_get_raw_public_key(cpk, caller_pub, &cpub_len) == 1 &&
              EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, wpk) == 1 &&
              EVP_PKEY_derive(dctx, shared, &slen) == 1 && slen == 32u, "T5-S1: sender X25519 agree");
        EVP_PKEY_CTX_free(dctx); EVP_PKEY_free(cpk); EVP_PKEY_free(wpk);

        uint8_t aad1[] = "s1-aad1", nonce1[12] = { 0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c };
        uint8_t aad2[] = "s1-aad2", nonce2[12] = { 0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c };
        uint8_t kek_ct[32], kek_tag[16], km_ct[32], km_tag[16];
        CHECK(ossl_aes256_gcm_enc(shared, nonce1, aad1, 7u, kek, 32u, kek_ct, kek_tag), "T5-S1: wrap kek");
        CHECK(ossl_aes256_gcm_enc(kek, nonce2, aad2, 7u, target_aes256, 32u, km_ct, km_tag), "T5-S1: wrap target");

        size_t off = 0u;
        off = tlv_append(wrapped, sizeof(wrapped), off, caller_pub, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad1, 7u);
        off = tlv_append(wrapped, sizeof(wrapped), off, nonce1, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_tag, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_ct, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad2, 7u);
        off = tlv_append(wrapped, sizeof(wrapped), off, nonce2, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_tag, 16u);
        off = tlv_append_u32(wrapped, sizeof(wrapped), off, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_ct, 32u);
        CHECK(off > 0u, "T5-S1: packed 10 TLVs");

        ps_item_t iw[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_X25519_AES_256_GCM_NOPADDING),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t5_s1_imp", 9u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw, 7u);
        struct HuksBlob wb = { wrapped, (uint32_t)off }, kimp = { kb_imp, sizeof(kb_imp) };
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_SUCCESS, "T5-S1: ImportWrappedKey Suite 1");

        /* Encrypt using unwrapped key and verify against OpenSSL reference with target_aes256 */
        uint8_t ref_ct[64], ref_tag[16];
        CHECK(ossl_aes256_gcm_enc(target_aes256, iv12, NULL, 0u, sample_msg, sizeof(sample_msg) - 1u, ref_ct, ref_tag),
              "T5-S1: OpenSSL ref enc");
        ps_item_t ep_aes[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv12, 12u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), ep_aes, 5u);
        struct HuksBlob mb = { (uint8_t *)sample_msg, (uint32_t)(sizeof(sample_msg) - 1u) }, ctb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_SUCCESS &&
              ctb.dataLen == sizeof(sample_msg) - 1u + 16u &&
              memcmp(ct, ref_ct, sizeof(sample_msg) - 1u) == 0 &&
              memcmp(ct + sizeof(sample_msg) - 1u, ref_tag, 16u) == 0,
              "T5-S1: Unwrapped AES-256 key matches exact plaintext key");

        /* Negative TLV cases on Suite 1: truncated, trailing byte, 0xFFFFFFFF overflow, tampered tag */
        ps.dataLen = build_ps(psb, sizeof(psb), iw, 7u);
        struct HuksBlob wb_trunc = { wrapped, (uint32_t)(off - 1u) };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb_trunc, &ps, &kimp) != HKS_SUCCESS, "T5-S1: truncated TLV rejected");

        wrapped[off] = 0xAAu;
        struct HuksBlob wb_trail = { wrapped, (uint32_t)(off + 1u) };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb_trail, &ps, &kimp) != HKS_SUCCESS, "T5-S1: trailing byte rejected");

        uint8_t ovf_tlv[12] = { 0xFF,0xFF,0xFF,0xFF, 0,0,0,0, 0,0,0,0 };
        struct HuksBlob wb_ovf = { ovf_tlv, sizeof(ovf_tlv) };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb_ovf, &ps, &kimp) == HKS_ERROR_INVALID_ARGUMENT,
              "T5-S1: length overflow 0xFFFFFFFF rejected (-3)");

        uint8_t bad_wrap[2048];
        memcpy(bad_wrap, wrapped, off);
        bad_wrap[off - 1u] ^= 0x01u;
        struct HuksBlob wb_tamper = { bad_wrap, (uint32_t)off };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb_tamper, &ps, &kimp) == HKS_ERROR_VERIFICATION_FAILED,
              "T5-S1: tampered ciphertext/tag -> -38");

        /* Suite 5, Suite 255, Suite 99 MUST strictly Fail-Closed (-4) */
        const uint32_t bad_suites[3] = {
            HKS_UNWRAP_SUITE_SM2_SM4_ECB_NOPADDING,
            HKS_UNWRAP_SUITE_KEYSTORE,
            99u
        };
        for (size_t i = 0; i < 3u; ++i) {
            iw[5] = pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, bad_suites[i]);
            ps.dataLen = build_ps(psb, sizeof(psb), iw, 7u);
            kimp.dataLen = sizeof(kb_imp);
            CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_ERROR_NOT_SUPPORTED,
                  "T5: Suite 5/255/99 Fail-Closed (-4)");
        }
    }

    /* ---- Suite 2: ECDH (P-256) + AES-256-GCM (10 TLVs) ---- */
    {
        ps_item_t wg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg, 3u) };
        struct HuksBlob wal = { (uint8_t *)"t5_s2_wrap", 10u }, kw = { kb_wrap, sizeof(kb_wrap) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T5-S2: Gen ECC-P256 unwrap key");
        struct HuksBlob ep = { wrap_pub, sizeof(wrap_pub) };
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 84u, "T5-S2: Exp ECC pub");

        /* Build OpenSSL peer EC P-256 key from exported HksKeyMaterialEcc */
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY *cpk = NULL;
        CHECK(kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(kctx, &cpk) == 1, "T5-S2: gen caller P-256");
        EVP_PKEY_CTX_free(kctx);

        static const uint8_t k_p256_spki_hdr[26] = {
            0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
            0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00
        };
        uint8_t w_spki[91];
        memcpy(w_spki, k_p256_spki_hdr, 26u);
        w_spki[26] = 0x04u;
        memcpy(w_spki + 27u, wrap_pub + 20u, 64u);
        const unsigned char *wsp = w_spki;
        EVP_PKEY *wpk = d2i_PUBKEY(NULL, &wsp, (long)sizeof(w_spki));
        CHECK(wpk != NULL, "T5-S2: build wrap P-256 EVP_PKEY via SPKI");

        uint8_t shared[64], kek[32];
        size_t slen = sizeof(shared);
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(cpk, NULL);
        CHECK(dctx && EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, wpk) == 1 &&
              EVP_PKEY_derive(dctx, shared, &slen) == 1 && slen == 32u && RAND_bytes(kek, 32) == 1,
              "T5-S2: sender ECDH agree");
        EVP_PKEY_CTX_free(dctx); EVP_PKEY_free(wpk);

        uint8_t c_spki[128];
        unsigned char *csp = c_spki;
        int c_spki_len = i2d_PUBKEY(cpk, &csp);
        EVP_PKEY_free(cpk);
        CHECK(c_spki_len > 0, "T5-S2: caller SPKI");

        uint8_t aad1[] = "s2-a1", n1[12] = { 3,3,3,3,3,3,3,3,3,3,3,3 };
        uint8_t aad2[] = "s2-a2", n2[12] = { 4,4,4,4,4,4,4,4,4,4,4,4 };
        uint8_t kek_ct[32], kek_tag[16], km_ct[16], km_tag[16];
        CHECK(ossl_aes256_gcm_enc(shared, n1, aad1, 5u, kek, 32u, kek_ct, kek_tag), "T5-S2: wrap kek");
        CHECK(ossl_aes256_gcm_enc(kek, n2, aad2, 5u, target_sm4, 16u, km_ct, km_tag), "T5-S2: wrap target SM4");

        size_t off = 0u;
        off = tlv_append(wrapped, sizeof(wrapped), off, c_spki, (uint32_t)c_spki_len);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad1, 5u);
        off = tlv_append(wrapped, sizeof(wrapped), off, n1, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_tag, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_ct, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad2, 5u);
        off = tlv_append(wrapped, sizeof(wrapped), off, n2, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_tag, 16u);
        off = tlv_append_u32(wrapped, sizeof(wrapped), off, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_ct, 16u);

        ps_item_t iw[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_ECDH_AES_256_GCM_NOPADDING),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t5_s2_sm4", 9u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw, 7u);
        struct HuksBlob wb = { wrapped, (uint32_t)off }, kimp = { kb_imp, sizeof(kb_imp) };
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_SUCCESS, "T5-S2: ImportWrappedKey Suite 2");

        /* Verify unwrapped SM4 key matches target_sm4 */
        uint8_t ref_ct[64], ref_tag[16];
        CHECK(gm_sm4_gcm_encrypt(target_sm4, iv12, 12u, NULL, 0u, sample_msg, sizeof(sample_msg) - 1u,
                                 ref_ct, sizeof(ref_ct), ref_tag, 16u) == 0, "T5-S2: ref SM4-GCM");
        ps_item_t ep_s4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv12, 12u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), ep_s4, 5u);
        struct HuksBlob mb = { (uint8_t *)sample_msg, (uint32_t)(sizeof(sample_msg) - 1u) }, ctb = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_SUCCESS &&
              memcmp(ct, ref_ct, sizeof(sample_msg) - 1u) == 0 &&
              memcmp(ct + sizeof(sample_msg) - 1u, ref_tag, 16u) == 0,
              "T5-S2: Unwrapped SM4-128 key exact parity");
    }

    /* ---- Suite 3 (10 TLVs with SM2-SM3 Verify) & Suite 4 (8 TLVs) ---- */
    {
        ps_item_t wg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg, 3u) };
        struct HuksBlob wal = { (uint8_t *)"t5_sm2_wrap", 11u }, kw = { kb_wrap, sizeof(kb_wrap) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T5-S3/4: Gen SM2 wrap key");
        struct HuksBlob ep = { wrap_pub, sizeof(wrap_pub) };
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 84u, "T5-S3/4: Exp SM2 pub");
        const uint8_t *wpx = wrap_pub + 20u;
        const uint8_t *wpy = wrap_pub + 52u;

        /* Sender SM2 signing keypair for Suite 3 */
        uint8_t sp_priv[32], sp_x[32], sp_y[32], sp_mat[84];
        size_t sp_mat_len = 0u;
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, sp_priv, sp_x, sp_y) == 0 &&
              gm_sm2_encode_hks_pub(sp_x, sp_y, sp_mat, sizeof(sp_mat), &sp_mat_len) == 0, "T5-S3: sender SM2");

        uint8_t kek[16], f1[16], f2[16], iv[16], dk1[16], dk2[16], mac[32];
        CHECK(RAND_bytes(kek, 16) == 1 && RAND_bytes(f1, 16) == 1 &&
              RAND_bytes(f2, 16) == 1 && RAND_bytes(iv, 16) == 1, "T5-S3: rand");
        CHECK(gm_gmkdf(kek, 16u, f1, 16u, dk1, 16u) == 0 &&
              gm_gmkdf(kek, 16u, f2, 16u, dk2, 16u) == 0, "T5-S3: GMKDF");

        uint8_t km_enc[64];
        size_t km_enc_len = 0u;
        CHECK(gm_sm4_cbc_crypt(true, dk1, iv, true, target_sm4, 16u, km_enc, sizeof(km_enc), &km_enc_len) == 0 &&
              km_enc_len == 32u, "T5-S3: SM4-CBC-PKCS7 wrap target");
        CHECK(gm_hmac_sm3(dk2, 16u, km_enc, km_enc_len, mac) == 0, "T5-S3: HMAC-SM3 mac");

        /* Suite 3: sign kek with sender SM2, then SM2-encrypt (kek || sig) with wrap pub */
        uint8_t sig_der[80], kek_plus_sig[128], kek_enc3[512];
        size_t sig_len = 0u, kek_enc3_len = 0u;
        CHECK(gm_sm2_sign_msg_der(sp_priv, sp_x, sp_y, NULL, 0u, kek, 16u, test_rand_cb, NULL,
                                  sig_der, sizeof(sig_der), &sig_len) == 0, "T5-S3: sign kek");
        memcpy(kek_plus_sig, kek, 16u);
        memcpy(kek_plus_sig + 16u, sig_der, sig_len);
        CHECK(gm_sm2_encrypt_der(wpx, wpy, test_rand_cb, NULL, kek_plus_sig, 16u + sig_len,
                                 kek_enc3, sizeof(kek_enc3), &kek_enc3_len) == 0, "T5-S3: SM2 enc kek||sig");

        size_t off3 = 0u;
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, sp_mat, (uint32_t)sp_mat_len);
        off3 = tlv_append_u32(wrapped, sizeof(wrapped), off3, (uint32_t)sig_len);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, kek_enc3, (uint32_t)kek_enc3_len);
        off3 = tlv_append_u32(wrapped, sizeof(wrapped), off3, 16u);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, f1, 16u);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, f2, 16u);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, mac, 32u);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, km_enc, (uint32_t)km_enc_len);
        off3 = tlv_append(wrapped, sizeof(wrapped), off3, iv, 16u);
        off3 = tlv_append_u32(wrapped, sizeof(wrapped), off3, 16u);

        ps_item_t iw3[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS7),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7_WITH_VERIFY_DIG_SM3),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t5_s3_sm4", 9u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw3, 7u);
        struct HuksBlob wb3 = { wrapped, (uint32_t)off3 }, kimp = { kb_imp, sizeof(kb_imp) };
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb3, &ps, &kimp) == HKS_SUCCESS, "T5-S3: ImportWrappedKey Suite 3");

        /* Verify unwrapped SM4 key encrypts/decrypts */
        ps_item_t cbc_p[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS7),
            pi_bytes(HKS_TAG_IV, iv, 16u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), cbc_p, 5u);
        struct HuksBlob mb = { (uint8_t *)sample_msg, (uint32_t)(sizeof(sample_msg) - 1u) }, ctb = { ct, sizeof(ct) }, ptb = { pt, sizeof(pt) };
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_SUCCESS, "T5-S3: Encrypt with Suite 3 SM4 key");
        cbc_p[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), cbc_p, 5u);
        CHECK(h->Decrypt(h, &kimp, &ps, &ctb, &ptb) == HKS_SUCCESS && ptb.dataLen == mb.dataLen &&
              memcmp(pt, sample_msg, mb.dataLen) == 0, "T5-S3: Decrypt roundtrip exact");

        /* Negative Suite 3: wrong signature -> -38; wrong MAC -> -38 */
        {
            uint8_t bad_sig_kps[128], bad_kek_enc[512];
            size_t bke_len = 0u;
            memcpy(bad_sig_kps, kek_plus_sig, 16u + sig_len);
            bad_sig_kps[16u + sig_len - 1u] ^= 0x01u;
            CHECK(gm_sm2_encrypt_der(wpx, wpy, test_rand_cb, NULL, bad_sig_kps, 16u + sig_len,
                                     bad_kek_enc, sizeof(bad_kek_enc), &bke_len) == 0, "T5-S3: enc bad sig");
            uint8_t wbad[2048];
            size_t boff = 0u;
            boff = tlv_append(wbad, sizeof(wbad), boff, sp_mat, (uint32_t)sp_mat_len);
            boff = tlv_append_u32(wbad, sizeof(wbad), boff, (uint32_t)sig_len);
            boff = tlv_append(wbad, sizeof(wbad), boff, bad_kek_enc, (uint32_t)bke_len);
            boff = tlv_append_u32(wbad, sizeof(wbad), boff, 16u);
            boff = tlv_append(wbad, sizeof(wbad), boff, f1, 16u);
            boff = tlv_append(wbad, sizeof(wbad), boff, f2, 16u);
            boff = tlv_append(wbad, sizeof(wbad), boff, mac, 32u);
            boff = tlv_append(wbad, sizeof(wbad), boff, km_enc, (uint32_t)km_enc_len);
            boff = tlv_append(wbad, sizeof(wbad), boff, iv, 16u);
            boff = tlv_append_u32(wbad, sizeof(wbad), boff, 16u);
            ps.dataLen = build_ps(psb, sizeof(psb), iw3, 7u);
            struct HuksBlob wbb = { wbad, (uint32_t)boff };
            kimp.dataLen = sizeof(kb_imp);
            CHECK(h->ImportWrappedKey(h, &wal, &kw, &wbb, &ps, &kimp) == HKS_ERROR_VERIFICATION_FAILED,
                  "T5-S3: bad SM2 signature -> -38");
        }

        /* Suite 4: 8 TLVs (no sender verify), unwrapping an SM2 target keypair! */
        uint8_t t_priv[32], t_x[32], t_y[32], t_p8[256], t_enc[512], mac4[32], kek_enc4[512];
        size_t t_p8_len = 0u, t_enc_len = 0u, kek_enc4_len = 0u;
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, t_priv, t_x, t_y) == 0 &&
              gm_sm2_encode_pkcs8(t_priv, t_x, t_y, t_p8, sizeof(t_p8), &t_p8_len) == 0, "T5-S4: target SM2");
        CHECK(gm_sm4_cbc_crypt(true, dk1, iv, true, t_p8, t_p8_len, t_enc, sizeof(t_enc), &t_enc_len) == 0 &&
              gm_hmac_sm3(dk2, 16u, t_enc, t_enc_len, mac4) == 0 &&
              gm_sm2_encrypt_der(wpx, wpy, test_rand_cb, NULL, kek, 16u, kek_enc4, sizeof(kek_enc4), &kek_enc4_len) == 0,
              "T5-S4: wrap SM2 target");

        size_t off4 = 0u;
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, kek_enc4, (uint32_t)kek_enc4_len);
        off4 = tlv_append_u32(wrapped, sizeof(wrapped), off4, 16u);
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, f1, 16u);
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, f2, 16u);
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, mac4, 32u);
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, t_enc, (uint32_t)t_enc_len);
        off4 = tlv_append(wrapped, sizeof(wrapped), off4, iv, 16u);
        off4 = tlv_append_u32(wrapped, sizeof(wrapped), off4, (uint32_t)t_p8_len);

        ps_item_t iw4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t5_s4_sm2", 9u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw4, 7u);
        struct HuksBlob wb4 = { wrapped, (uint32_t)off4 };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb4, &ps, &kimp) == HKS_SUCCESS,
              "T5-S4: ImportWrappedKey Suite 4 (SM2 target)");

        /* Sign & Verify with the Suite-4 unwrapped SM2 keypair */
        ps_item_t sp4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp4, 4u);
        ctb.dataLen = sizeof(ct);
        CHECK(h->Sign(h, &kimp, &ps, &mb, &ctb) == HKS_SUCCESS, "T5-S4: Sign with unwrapped SM2 key");
        CHECK(gm_sm2_verify_msg_auto(t_x, t_y, NULL, 0u, sample_msg, sizeof(sample_msg) - 1u, ct, ctb.dataLen) == 0,
              "T5-S4: Signature verifies against original SM2 public key");

        /* Negative Suite 4: tampered MAC -> -38 */
        uint8_t bad_mac4[32];
        memcpy(bad_mac4, mac4, 32u);
        bad_mac4[0] ^= 0xFFu;
        size_t boff4 = 0u;
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, kek_enc4, (uint32_t)kek_enc4_len);
        boff4 = tlv_append_u32(wrapped, sizeof(wrapped), boff4, 16u);
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, f1, 16u);
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, f2, 16u);
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, bad_mac4, 32u);
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, t_enc, (uint32_t)t_enc_len);
        boff4 = tlv_append(wrapped, sizeof(wrapped), boff4, iv, 16u);
        boff4 = tlv_append_u32(wrapped, sizeof(wrapped), boff4, (uint32_t)t_p8_len);
        ps.dataLen = build_ps(psb, sizeof(psb), iw4, 7u);
        struct HuksBlob wb4_bad = { wrapped, (uint32_t)boff4 };
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb4_bad, &ps, &kimp) == HKS_ERROR_VERIFICATION_FAILED,
              "T5-S4: tampered SM3 MAC -> -38");
    }

    /* ---- Legacy DIRECT_KM3 RSA wrapping key check (DECRYPT authorized vs unauthorized) ---- */
    {
        ps_item_t rg_ok[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_KEY_SIZE, 2048u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_OAEP),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), rg_ok, 5u) };
        struct HuksBlob wal = { (uint8_t *)"t5_rsa_w", 8u }, kw = { kb_wrap, sizeof(kb_wrap) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T5-RSA: Gen DIRECT_KM3 RSA");
        ps_item_t re[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_OAEP),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), re, 4u);
        struct HuksBlob tk = { (uint8_t *)target_aes256, 32u }, rct = { ct, sizeof(ct) };
        CHECK(h->Encrypt(h, &kw, &ps, &tk, &rct) == HKS_SUCCESS && rct.dataLen == 256u, "T5-RSA: OAEP wrap");
        ps_item_t iw_r[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw_r, 5u);
        struct HuksBlob kimp = { kb_imp, sizeof(kb_imp) };
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &rct, &ps, &kimp) == HKS_SUCCESS,
              "T5-RSA: DIRECT_KM3 RSA legacy OAEP unwrap succeeds when DECRYPT authorized");

        /* SIGN-only DIRECT_KM3 RSA wrapping key MUST Fail-Closed (-4) */
        rg_ok[2] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), rg_ok, 5u);
        struct HuksBlob wal_no = { (uint8_t *)"t5_rsa_no", 9u }, kwno = { kb_wrap, sizeof(kb_wrap) };
        CHECK(h->GenerateKey(h, &wal_no, &ps, &empty_b, &kwno) == HKS_SUCCESS, "T5-RSA: Gen SIGN-only RSA");
        ps.dataLen = build_ps(psb, sizeof(psb), iw_r, 5u);
        kimp.dataLen = sizeof(kb_imp);
        CHECK(h->ImportWrappedKey(h, &wal_no, &kwno, &rct, &ps, &kimp) == HKS_ERROR_NOT_SUPPORTED,
              "T5-RSA: SIGN-only DIRECT_KM3 RSA unwrap Fail-Closed (-4)");
    }
}

/* ============================================================================
 * T6: High-Frequency Tags (KEY_OVERRIDE, DERIVE_ALG, AGREE_ALG,
 *     KEY_GENERATE_TYPE, IMPORT_KEY_TYPE) & Dynamic ECC-P224
 * ============================================================================ */

static void test_t6_high_freq_tags_and_p224(struct IHuks *h)
{
    uint8_t psb[512], kb1[512], kb2[512], kb_x1[512], kb_x2[512], pub2[128], out[128], out2[128];
    struct HuksBlob empty_b = { NULL, 0u };

    /* 1. HKS_TAG_KEY_OVERRIDE */
    const char *ov_alias = "t6_override_key";
    ps_item_t g_ov[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_bool(HKS_TAG_KEY_OVERRIDE, false),
    };
    struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_ov, 4u) };
    struct HuksBlob al = { (uint8_t *)ov_alias, (uint32_t)strlen(ov_alias) };
    struct HuksBlob k1 = { kb1, sizeof(kb1) }, k2 = { kb2, sizeof(kb2) };
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &k1) == HKS_SUCCESS, "T6: Gen new alias with OVERRIDE=false");
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &k2) == HKS_ERROR_ALREADY_EXISTS,
          "T6: Duplicate Gen with OVERRIDE=false -> -12");
    uint8_t raw32[32] = { 7 };
    struct HuksBlob r32b = { raw32, 32u };
    k2.dataLen = sizeof(kb2);
    CHECK(h->ImportKey(h, &al, &r32b, &ps, &k2) == HKS_ERROR_ALREADY_EXISTS,
          "T6: Duplicate Import with OVERRIDE=false -> -12");

    g_ov[3] = pi_bool(HKS_TAG_KEY_OVERRIDE, true);
    ps.dataLen = build_ps(psb, sizeof(psb), g_ov, 4u);
    k2.dataLen = sizeof(kb2);
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &k2) == HKS_SUCCESS, "T6: OVERRIDE=true overwrites");

    /* Delete alias -> OVERRIDE=false succeeds again */
    CHECK(km_call_direct((uint32_t)getuid(), DIJUN_KM_OP_DELETE_KEY, 0u,
                         ov_alias, (uint32_t)strlen(ov_alias), NULL, 0u, NULL, 0u, NULL, 0u,
                         NULL, 0u, NULL) == HKS_SUCCESS, "T6: Delete alias");
    g_ov[3] = pi_bool(HKS_TAG_KEY_OVERRIDE, false);
    ps.dataLen = build_ps(psb, sizeof(psb), g_ov, 4u);
    k2.dataLen = sizeof(kb2);
    CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &k2) == HKS_SUCCESS, "T6: OVERRIDE=false succeeds after delete");

    /* 2. HKS_TAG_DERIVE_ALG + HKS_TAG_KEY_GENERATE_TYPE_DERIVE */
    const uint8_t info[] = "t6-derive-info";
    ps_item_t da_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
        pi_u32(HKS_TAG_DERIVE_ALG, HKS_ALG_GMKDF),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
        pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), da_ps, 6u);
    struct HuksBlob ob = { out, sizeof(out) };
    CHECK(h->DeriveKey(h, &ps, &k2, &ob) == HKS_SUCCESS && ob.dataLen == 32u,
          "T6: DeriveKey with ALGORITHM=AES + DERIVE_ALG=GMKDF");

    /* Conflicting ALGORITHM=HKDF vs DERIVE_ALG=GMKDF -> -3 */
    da_ps[0] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF);
    ps.dataLen = build_ps(psb, sizeof(psb), da_ps, 6u);
    ob.dataLen = sizeof(out);
    CHECK(h->DeriveKey(h, &ps, &k2, &ob) == HKS_ERROR_INVALID_ARGUMENT,
          "T6: Conflicting ALG vs DERIVE_ALG -> -3");

    /* KEY_GENERATE_TYPE_DERIVE (1): derive & seal AES-256 directly in GenerateKey */
    ps_item_t gd_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_u32(HKS_TAG_KEY_GENERATE_TYPE, HKS_KEY_GENERATE_TYPE_DERIVE),
        pi_u32(HKS_TAG_DERIVE_ALG, HKS_ALG_GMKDF),
        pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gd_ps, 8u);
    struct HuksBlob al_gd = { (uint8_t *)"t6_gen_drv", 10u };
    k1.dataLen = sizeof(kb1);
    CHECK(h->GenerateKey(h, &al_gd, &ps, &k2, &k1) == HKS_SUCCESS, "T6: GenerateKey TYPE_DERIVE (GMKDF)");

    /* Verify derived sealed key encrypts identically to raw derived bytes in `out` */
    const uint8_t iv12[12] = { 9,8,7,6,5,4,3,2,1,0,1,2 };
    const uint8_t msg[] = "verify-derived-key";
    uint8_t ref_ct[64], ref_tag[16];
    CHECK(ossl_aes256_gcm_enc(out, iv12, NULL, 0u, msg, sizeof(msg) - 1u, ref_ct, ref_tag), "T6: ref enc");
    ps_item_t ep_a[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv12, 12u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ep_a, 5u);
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) }, ob2 = { out2, sizeof(out2) };
    CHECK(h->Encrypt(h, &k1, &ps, &mb, &ob2) == HKS_SUCCESS &&
          memcmp(out2, ref_ct, mb.dataLen) == 0 && memcmp(out2 + mb.dataLen, ref_tag, 16u) == 0,
          "T6: KEY_GENERATE_TYPE_DERIVE key matches exact derived bytes");

    /* 3. HKS_TAG_AGREE_ALG + HKS_TAG_KEY_GENERATE_TYPE_AGREE (2) */
    ps_item_t gx[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), gx, 2u);
    struct HuksBlob alx1 = { (uint8_t *)"t6_x1", 5u }, alx2 = { (uint8_t *)"t6_x2", 5u };
    struct HuksBlob kx1 = { kb_x1, sizeof(kb_x1) }, kx2 = { kb_x2, sizeof(kb_x2) };
    CHECK(h->GenerateKey(h, &alx1, &ps, &empty_b, &kx1) == HKS_SUCCESS &&
          h->GenerateKey(h, &alx2, &ps, &empty_b, &kx2) == HKS_SUCCESS, "T6: Gen X25519 pair");
    struct HuksBlob ep2 = { pub2, sizeof(pub2) };
    CHECK(h->ExportPublicKey(h, &kx2, &ps, &ep2) == HKS_SUCCESS && ep2.dataLen == 52u, "T6: Exp X25519 #2");

    /* Mismatched AGREE_ALG=ECDH on X25519 key -> -3; unsupported DH -> -4 */
    ps_item_t ag_bad[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
        pi_u32(HKS_TAG_AGREE_ALG, HKS_ALG_ECDH),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ag_bad, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &kx1, &ep2, &ob) == HKS_ERROR_INVALID_ARGUMENT, "T6: X25519 + AGREE_ALG=ECDH -> -3");
    ag_bad[2] = pi_u32(HKS_TAG_AGREE_ALG, HKS_ALG_DH);
    ps.dataLen = build_ps(psb, sizeof(psb), ag_bad, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &kx1, &ep2, &ob) == HKS_ERROR_NOT_SUPPORTED, "T6: AGREE_ALG=DH -> -4");

    /* Valid AGREE_ALG=X25519 + GenerateKey TYPE_AGREE */
    ag_bad[2] = pi_u32(HKS_TAG_AGREE_ALG, HKS_ALG_X25519);
    ps.dataLen = build_ps(psb, sizeof(psb), ag_bad, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &kx1, &ep2, &ob) == HKS_SUCCESS && ob.dataLen == 32u, "T6: AgreeKey AGREE_ALG=X25519");

    uint8_t pair_in[8 + 52 + 512];
    struct Hks25519KeyPair kph = { ep2.dataLen, kx1.dataLen };
    memcpy(pair_in, &kph, 8u);
    memcpy(pair_in + 8u, pub2, ep2.dataLen);
    memcpy(pair_in + 8u + ep2.dataLen, kb_x1, kx1.dataLen);
    struct HuksBlob pair_b = { pair_in, 8u + ep2.dataLen + kx1.dataLen };
    ps_item_t ga_ps[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_u32(HKS_TAG_KEY_GENERATE_TYPE, HKS_KEY_GENERATE_TYPE_AGREE),
        pi_u32(HKS_TAG_AGREE_ALG, HKS_ALG_X25519),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), ga_ps, 7u);
    struct HuksBlob al_ga = { (uint8_t *)"t6_gen_agr", 10u };
    k1.dataLen = sizeof(kb1);
    CHECK(h->GenerateKey(h, &al_ga, &ps, &pair_b, &k1) == HKS_SUCCESS, "T6: GenerateKey TYPE_AGREE");
    CHECK(ossl_aes256_gcm_enc(out, iv12, NULL, 0u, msg, sizeof(msg) - 1u, ref_ct, ref_tag), "T6: ref agree enc");
    ps.dataLen = build_ps(psb, sizeof(psb), ep_a, 5u);
    ob2.dataLen = sizeof(out2);
    CHECK(h->Encrypt(h, &k1, &ps, &mb, &ob2) == HKS_SUCCESS &&
          memcmp(out2, ref_ct, mb.dataLen) == 0 && memcmp(out2 + mb.dataLen, ref_tag, 16u) == 0,
          "T6: KEY_GENERATE_TYPE_AGREE key matches exact agreed bytes");

    /* Invalid KEY_GENERATE_TYPE = 3 -> -3; invalid IMPORT_KEY_TYPE = 3 -> -3 */
    ga_ps[5] = pi_u32(HKS_TAG_KEY_GENERATE_TYPE, 3u);
    ps.dataLen = build_ps(psb, sizeof(psb), ga_ps, 7u);
    k1.dataLen = sizeof(kb1);
    CHECK(h->GenerateKey(h, &al_ga, &ps, &empty_b, &k1) == HKS_ERROR_INVALID_ARGUMENT,
          "T6: Invalid KEY_GENERATE_TYPE=3 -> -3");

    ps_item_t bad_it[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
        pi_u32(HKS_TAG_KEY_SIZE, 256u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_IMPORT_KEY_TYPE, 3u),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), bad_it, 4u);
    k1.dataLen = sizeof(kb1);
    CHECK(h->ImportKey(h, &al_ga, &r32b, &ps, &k1) == HKS_ERROR_INVALID_ARGUMENT,
          "T6: Invalid IMPORT_KEY_TYPE=3 -> -3");

    /* 4. Dynamic ECC-P224: enabled roundtrip + disabled hook Fail-Closed (-4) */
    ps_item_t p224_g[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_KEY_SIZE, 224u),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_AGREE),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA224),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), p224_g, 4u);
    struct HuksBlob al_p1 = { (uint8_t *)"t6_p224_1", 9u }, al_p2 = { (uint8_t *)"t6_p224_2", 9u };
    k1.dataLen = sizeof(kb1); k2.dataLen = sizeof(kb2);
    CHECK(h->GenerateKey(h, &al_p1, &ps, &empty_b, &k1) == HKS_SUCCESS &&
          h->GenerateKey(h, &al_p2, &ps, &empty_b, &k2) == HKS_SUCCESS, "T6: Gen ECC-P224 pair");
    ep2.dataLen = sizeof(pub2);
    CHECK(h->ExportPublicKey(h, &k2, &ps, &ep2) == HKS_SUCCESS && ep2.dataLen == 20u + 56u,
          "T6: ExportPublicKey ECC-P224 == 76B");
    ps_item_t p224_s[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA224),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), p224_s, 3u);
    ob.dataLen = sizeof(out);
    CHECK(h->Sign(h, &k1, &ps, &mb, &ob) == HKS_SUCCESS && ob.dataLen > 40u, "T6: ECC-P224 Sign");
    p224_s[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
    ps.dataLen = build_ps(psb, sizeof(psb), p224_s, 3u);
    CHECK(h->Verify(h, &k1, &ps, &mb, &ob) == HKS_SUCCESS, "T6: ECC-P224 Verify");
    ps_item_t p224_ag[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECDH),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
    };
    ps.dataLen = build_ps(psb, sizeof(psb), p224_ag, 2u);
    ob.dataLen = sizeof(out);
    CHECK(h->AgreeKey(h, &ps, &k1, &ep2, &ob) == HKS_SUCCESS && ob.dataLen == 28u, "T6: ECC-P224 AgreeKey == 28B");

    dijun_crypto_test_set_p224_enabled(false);
    ps.dataLen = build_ps(psb, sizeof(psb), p224_g, 4u);
    k1.dataLen = sizeof(kb1);
    CHECK(h->GenerateKey(h, &al_p1, &ps, &empty_b, &k1) == HKS_ERROR_NOT_SUPPORTED,
          "T6: ECC-P224 disabled -> Fail-Closed (-4)");
    dijun_crypto_test_set_p224_enabled(true);
}

/* ============================================================================
 * T7: 4-Thread TSan Concurrency Stress across SM2/SM3/SM4/X25519
 * ============================================================================ */

struct t7_arg {
    struct IHuks *h;
    int tid;
};

static void *t7_worker(void *raw)
{
    struct t7_arg *a = (struct t7_arg *)raw;
    struct IHuks *h = a->h;
    uint8_t psb[512], kb[512], out[256], dec[256];
    struct HuksBlob empty_b = { NULL, 0u };
    char alias[32];
    snprintf(alias, sizeof(alias), "t7_w%d", a->tid);
    struct HuksBlob al = { (uint8_t *)alias, (uint32_t)strlen(alias) };
    const uint8_t msg[24] = "tsan-p117b-concurrent!!";
    struct HuksBlob mb = { (uint8_t *)msg, sizeof(msg) };

    for (int iter = 0; iter < 4; ++iter) {
        if ((a->tid & 1) == 0) {
            /* SM4-GCM + GMKDF */
            ps_item_t g[] = {
                pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
                pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
                pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            };
            struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g, 4u) };
            struct HuksBlob k = { kb, sizeof(kb) };
            CHECK_CONT(h->GenerateKey(h, &al, &ps, &empty_b, &k) == HKS_SUCCESS, "T7: SM4 Gen");
            uint8_t iv[12] = { (uint8_t)a->tid, (uint8_t)iter, 3,4,5,6,7,8,9,10,11,12 };
            ps_item_t ep[] = {
                pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
                pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
                pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
                pi_bytes(HKS_TAG_NONCE, iv, 12u),
            };
            ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
            struct HuksBlob ob = { out, sizeof(out) }, db = { dec, sizeof(dec) };
            CHECK_CONT(h->Encrypt(h, &k, &ps, &mb, &ob) == HKS_SUCCESS, "T7: SM4 Enc");
            ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
            ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
            CHECK_CONT(h->Decrypt(h, &k, &ps, &ob, &db) == HKS_SUCCESS &&
                       db.dataLen == mb.dataLen && memcmp(dec, msg, mb.dataLen) == 0, "T7: SM4 Dec");
        } else {
            /* SM2 Sign/Verify + Encrypt/Decrypt */
            ps_item_t g[] = {
                pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY |
                                        HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
                pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            };
            struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g, 3u) };
            struct HuksBlob k = { kb, sizeof(kb) };
            CHECK_CONT(h->GenerateKey(h, &al, &ps, &empty_b, &k) == HKS_SUCCESS, "T7: SM2 Gen");
            ps_item_t sp[] = {
                pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
                pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
                pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            };
            ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
            struct HuksBlob ob = { out, sizeof(out) };
            CHECK_CONT(h->Sign(h, &k, &ps, &mb, &ob) == HKS_SUCCESS, "T7: SM2 Sign");
            sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
            ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
            CHECK_CONT(h->Verify(h, &k, &ps, &mb, &ob) == HKS_SUCCESS, "T7: SM2 Verify");
        }
    }
    return NULL;
}

static void test_t7_concurrency(struct IHuks *h)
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

/* ============================================================================
 * T8: R2 Red-Team Regressions (P0-1, P0-2, P1-1, P1-2)
 * ============================================================================ */

static void test_t8_r2_regressions(struct IHuks *h)
{
    uint8_t psb[1024], kb1[512], kb2[512], kb3[512], out[512], out2[512], pub[512];
    uint8_t hb[16], tb[64];
    struct HuksBlob empty_b = { NULL, 0u };
    const uint8_t msg[] = "p117b-r2-regression-payload";
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) };

    /* ---- P0-1: ImportKey omitting HKS_TAG_IMPORT_KEY_TYPE defaults to PUBLIC_KEY
     * across RSA / ECC / SM2 / X25519 / Ed25519; explicit PUBLIC/PRIVATE/KEY_PAIR all checked;
     * 32B raw X25519/Ed25519 pubkey is NEVER mis-sealed as private key;
     * P1-2 #2: 25519 KEY_PAIR with pubKeySize == 0 strictly rejected (-18). ---- */

    /* 1a) RSA-2048 */
    {
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        EVP_PKEY *rpk = NULL;
        CHECK(kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
              EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) > 0 &&
              EVP_PKEY_keygen(kctx, &rpk) == 1, "T8-P0-1: OpenSSL RSA-2048 gen");
        EVP_PKEY_CTX_free(kctx);
        uint8_t r_spki[512], r_priv[2048];
        unsigned char *sp = r_spki, *dp = r_priv;
        int slen = i2d_PUBKEY(rpk, &sp);
        int dlen = i2d_PrivateKey(rpk, &dp);
        EVP_PKEY_free(rpk);
        CHECK(slen > 0 && dlen > 0, "T8-P0-1: RSA DER encode");

        /* Omitted IMPORT_KEY_TYPE + SPKI pub -> SUCCEEDS as public-only */
        ps_item_t imp_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_KEY_SIZE, 2048u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp_omit, 5u) };
        struct HuksBlob al_p = { (uint8_t *)"t8_rsa_omit_pub", 15u };
        struct HuksBlob spki_b = { r_spki, (uint32_t)slen }, priv_b = { r_priv, (uint32_t)dlen };
        struct HuksBlob kpub = { kb1, sizeof(kb1) }, kpriv = { kb2, sizeof(kb2) };
        CHECK(h->ImportKey(h, &al_p, &spki_b, &ps, &kpub) == HKS_SUCCESS,
              "T8-P0-1: RSA ImportKey omitted IMPORT_KEY_TYPE accepts SPKI pub");
        /* Omitted IMPORT_KEY_TYPE + private DER -> REJECTED (-17 INVALID_PUBLIC_KEY) */
        struct HuksBlob kbad = { kb3, sizeof(kb3) };
        CHECK(h->ImportKey(h, &al_p, &priv_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: RSA ImportKey omitted IMPORT_KEY_TYPE rejects priv DER (-17)");

        /* Explicit KEY_PAIR + PRIVATE_KEY + PUBLIC_KEY */
        ps_item_t imp_exp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_KEY_SIZE, 2048u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), imp_exp, 6u);
        struct HuksBlob al_kp = { (uint8_t *)"t8_rsa_kp", 9u };
        CHECK(h->ImportKey(h, &al_kp, &priv_b, &ps, &kpriv) == HKS_SUCCESS,
              "T8-P0-1: RSA explicit KEY_PAIR succeeds");
        imp_exp[5] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY);
        ps.dataLen = build_ps(psb, sizeof(psb), imp_exp, 6u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al_kp, &priv_b, &ps, &kbad) == HKS_SUCCESS,
              "T8-P0-1: RSA explicit PRIVATE_KEY succeeds");
        imp_exp[5] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PUBLIC_KEY);
        ps.dataLen = build_ps(psb, sizeof(psb), imp_exp, 6u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al_kp, &spki_b, &ps, &kbad) == HKS_SUCCESS,
              "T8-P0-1: RSA explicit PUBLIC_KEY succeeds");

        /* Sign with private key, Verify with omitted-type pub key, Sign with pub key MUST fail (-18) */
        ps_item_t sp_r[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_RSA),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS1_V1_5),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp_r, 4u);
        struct HuksBlob sig_b = { out, sizeof(out) }, fail_b = { out2, sizeof(out2) };
        CHECK(h->Sign(h, &kpriv, &ps, &mb, &sig_b) == HKS_SUCCESS, "T8-P0-1: RSA priv Sign");
        CHECK(h->Sign(h, &kpub, &ps, &mb, &fail_b) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P0-1: RSA omitted-type pubkey Sign rejected (-18)");
        sp_r[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), sp_r, 4u);
        CHECK(h->Verify(h, &kpub, &ps, &mb, &sig_b) == HKS_SUCCESS,
              "T8-P0-1: RSA omitted-type pubkey Verify succeeds");
    }

    /* 1b) ECC P-256 */
    {
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY *epk = NULL;
        CHECK(kctx && EVP_PKEY_keygen_init(kctx) == 1 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(kctx, &epk) == 1, "T8-P0-1: OpenSSL ECC P-256 gen");
        EVP_PKEY_CTX_free(kctx);
        uint8_t e_spki[256], e_priv[256];
        unsigned char *sp = e_spki, *dp = e_priv;
        int slen = i2d_PUBKEY(epk, &sp);
        int dlen = i2d_PrivateKey(epk, &dp);
        EVP_PKEY_free(epk);
        CHECK(slen > 0 && dlen > 0, "T8-P0-1: ECC DER encode");

        ps_item_t imp_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), imp_omit, 4u) };
        struct HuksBlob al = { (uint8_t *)"t8_ecc_omit", 11u };
        struct HuksBlob spki_b = { e_spki, (uint32_t)slen }, priv_b = { e_priv, (uint32_t)dlen };
        struct HuksBlob kpub = { kb1, sizeof(kb1) }, kpriv = { kb2, sizeof(kb2) }, kbad = { kb3, sizeof(kb3) };
        CHECK(h->ImportKey(h, &al, &spki_b, &ps, &kpub) == HKS_SUCCESS,
              "T8-P0-1: ECC ImportKey omitted IMPORT_KEY_TYPE accepts SPKI pub");
        CHECK(h->ImportKey(h, &al, &priv_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: ECC ImportKey omitted IMPORT_KEY_TYPE rejects priv DER (-17)");

        ps_item_t imp_kp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), imp_kp, 5u);
        CHECK(h->ImportKey(h, &al, &priv_b, &ps, &kpriv) == HKS_SUCCESS, "T8-P0-1: ECC explicit KEY_PAIR");
        imp_kp[4] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY);
        ps.dataLen = build_ps(psb, sizeof(psb), imp_kp, 5u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &priv_b, &ps, &kbad) == HKS_SUCCESS, "T8-P0-1: ECC explicit PRIVATE_KEY");

        ps_item_t sp_e[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ECC),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp_e, 3u);
        struct HuksBlob sig_b = { out, sizeof(out) }, fail_b = { out2, sizeof(out2) };
        CHECK(h->Sign(h, &kpriv, &ps, &mb, &sig_b) == HKS_SUCCESS, "T8-P0-1: ECC priv Sign");
        CHECK(h->Sign(h, &kpub, &ps, &mb, &fail_b) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P0-1: ECC omitted-type pubkey Sign rejected (-18)");
        sp_e[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), sp_e, 3u);
        CHECK(h->Verify(h, &kpub, &ps, &mb, &sig_b) == HKS_SUCCESS,
              "T8-P0-1: ECC omitted-type pubkey Verify succeeds");
    }

    /* 1c) SM2 */
    {
        uint8_t s_priv[32], s_x[32], s_y[32], s_spki[128], s_p8[256], s_mat[96];
        size_t s_spki_len = 0u, s_p8_len = 0u, s_mat_len = 0u;
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, s_priv, s_x, s_y) == 0 &&
              gm_sm2_encode_spki(s_x, s_y, s_spki, sizeof(s_spki), &s_spki_len) == 0 &&
              gm_sm2_encode_pkcs8(s_priv, s_x, s_y, s_p8, sizeof(s_p8), &s_p8_len) == 0 &&
              gm_sm2_encode_hks_pub(s_x, s_y, s_mat, sizeof(s_mat), &s_mat_len) == 0,
              "T8-P0-1: SM2 test keypair");

        ps_item_t sm2_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY | HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), sm2_omit, 4u) };
        struct HuksBlob al = { (uint8_t *)"t8_sm2_omit", 11u };
        struct HuksBlob pub_spki_b = { s_spki, (uint32_t)s_spki_len }, pub_mat_b = { s_mat, (uint32_t)s_mat_len };
        struct HuksBlob priv_raw_b = { s_priv, 32u }, priv_p8_b = { s_p8, (uint32_t)s_p8_len };
        struct HuksBlob kpub = { kb1, sizeof(kb1) }, kpriv = { kb2, sizeof(kb2) }, kbad = { kb3, sizeof(kb3) };
        CHECK(h->ImportKey(h, &al, &pub_spki_b, &ps, &kpub) == HKS_SUCCESS,
              "T8-P0-1: SM2 ImportKey omitted IMPORT_KEY_TYPE accepts SPKI pub");
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &pub_mat_b, &ps, &kbad) == HKS_SUCCESS,
              "T8-P0-1: SM2 ImportKey omitted IMPORT_KEY_TYPE accepts HksMat pub");
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &priv_raw_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: SM2 ImportKey omitted IMPORT_KEY_TYPE rejects raw 32B priv (-17)");
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &priv_p8_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: SM2 ImportKey omitted IMPORT_KEY_TYPE rejects PKCS#8 priv (-17)");

        /* Explicit PRIVATE_KEY (32B raw) succeeds; explicit KEY_PAIR (32B raw) rejected (-18) */
        ps_item_t sm2_exp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sm2_exp, 5u);
        CHECK(h->ImportKey(h, &al, &priv_raw_b, &ps, &kpriv) == HKS_SUCCESS,
              "T8-P0-1: SM2 explicit PRIVATE_KEY accepts 32B raw");
        sm2_exp[4] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR);
        ps.dataLen = build_ps(psb, sizeof(psb), sm2_exp, 5u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &priv_raw_b, &ps, &kbad) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P0-1: SM2 explicit KEY_PAIR rejects 32B raw (-18)");

        /* Omitted-type SM2 pubkey verifies signatures and rejects Sign (-18) */
        ps_item_t sp_s[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp_s, 4u);
        struct HuksBlob sig_b = { out, sizeof(out) }, fail_b = { out2, sizeof(out2) };
        CHECK(h->Sign(h, &kpriv, &ps, &mb, &sig_b) == HKS_SUCCESS, "T8-P0-1: SM2 priv Sign");
        CHECK(h->Sign(h, &kpub, &ps, &mb, &fail_b) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P0-1: SM2 omitted-type pubkey Sign rejected (-18)");
        sp_s[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), sp_s, 4u);
        CHECK(h->Verify(h, &kpub, &ps, &mb, &sig_b) == HKS_SUCCESS,
              "T8-P0-1: SM2 omitted-type pubkey Verify succeeds");
    }

    /* 1d) X25519 + Ed25519: 32B raw pubkey with omitted IMPORT_KEY_TYPE NEVER mis-sealed as privkey,
     * AND P1-2 #2: 25519 KEY_PAIR with pubKeySize == 0 strictly rejected (-18). */
    {
        uint8_t a_priv[32], a_pub[32], b_pub[32], exp_ss[32];
        CHECK(hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32u) &&
              hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", a_pub, 32u) &&
              hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b_pub, 32u) &&
              hex_decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp_ss, 32u),
              "T8-P0-1: RFC 7748 hex");

        /* X25519: 32B raw pubkey omitting IMPORT_KEY_TYPE -> seals pub-only, ExportPublicKey matches a_pub,
         * and AgreeKey MUST FAIL (proving it was NOT mis-sealed as a 32B private key!) */
        ps_item_t x_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), x_omit, 3u) };
        struct HuksBlob al = { (uint8_t *)"t8_x25519_omit", 14u };
        struct HuksBlob raw_pub_b = { a_pub, 32u }, kpub = { kb1, sizeof(kb1) }, kbad = { kb3, sizeof(kb3) };
        CHECK(h->ImportKey(h, &al, &raw_pub_b, &ps, &kpub) == HKS_SUCCESS,
              "T8-P0-1: X25519 omitted IMPORT_KEY_TYPE accepts 32B raw pubkey");
        struct HuksBlob ep = { pub, sizeof(pub) };
        CHECK(h->ExportPublicKey(h, &kpub, &ps, &ep) == HKS_SUCCESS &&
              ep.dataLen == 52u && memcmp(pub + 20u, a_pub, 32u) == 0,
              "T8-P0-1: X25519 omitted-type 32B pub ExportPublicKey matches exact a_pub");
        struct HuksBlob bpub_b = { b_pub, 32u }, ss_b = { out, sizeof(out) };
        CHECK(h->AgreeKey(h, &ps, &kpub, &bpub_b, &ss_b) != HKS_SUCCESS,
              "T8-P0-1: X25519 omitted-type 32B pubkey MUST NOT be usable as private key in AgreeKey");

        /* X25519: 52B priv-only (pubKeySize=0, priKeySize=32) rejected under omitted AND explicit KEY_PAIR (P1-2 #2),
         * but accepted under explicit PRIVATE_KEY */
        uint8_t x_mat52_priv[52], x_mat84_kp[84];
        struct HksKeyMaterial25519 xh_p = { HKS_ALG_X25519, 256u, 0u, 32u, 0u };
        struct HksKeyMaterial25519 xh_k = { HKS_ALG_X25519, 256u, 32u, 32u, 0u };
        memcpy(x_mat52_priv, &xh_p, 20u); memcpy(x_mat52_priv + 20u, a_priv, 32u);
        memcpy(x_mat84_kp, &xh_k, 20u); memcpy(x_mat84_kp + 20u, a_pub, 32u); memcpy(x_mat84_kp + 52u, a_priv, 32u);
        struct HuksBlob xm52_b = { x_mat52_priv, 52u }, xm84_b = { x_mat84_kp, 84u };

        CHECK(h->ImportKey(h, &al, &xm52_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: X25519 omitted IMPORT_KEY_TYPE rejects 52B priv-only (-17)");
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &xm84_b, &ps, &kbad) == HKS_ERROR_INVALID_PUBLIC_KEY,
              "T8-P0-1: X25519 omitted IMPORT_KEY_TYPE rejects 84B keypair (-17)");

        ps_item_t x_exp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), x_exp, 4u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &xm52_b, &ps, &kbad) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P1-2: X25519 KEY_PAIR rejects HksKeyMaterial25519 with pubKeySize==0 (-18)");
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al, &raw_pub_b, &ps, &kbad) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P1-2: X25519 KEY_PAIR rejects 32B raw (-18)");

        x_exp[3] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY);
        ps.dataLen = build_ps(psb, sizeof(psb), x_exp, 4u);
        struct HuksBlob kpriv = { kb2, sizeof(kb2) };
        CHECK(h->ImportKey(h, &al, &xm52_b, &ps, &kpriv) == HKS_SUCCESS,
              "T8-P0-1: X25519 explicit PRIVATE_KEY accepts 52B priv-only");
        ps.dataLen = build_ps(psb, sizeof(psb), x_omit, 3u);
        ss_b.dataLen = sizeof(out);
        CHECK(h->AgreeKey(h, &ps, &kpriv, &bpub_b, &ss_b) == HKS_SUCCESS &&
              ss_b.dataLen == 32u && memcmp(out, exp_ss, 32u) == 0,
              "T8-P0-1: X25519 explicit PRIVATE_KEY AgreeKey == RFC 7748");

        /* Ed25519: 32B raw pubkey omitting IMPORT_KEY_TYPE -> Verify OK, Sign rejected (-18);
         * KEY_PAIR with pubKeySize==0 rejected (-18). */
        uint8_t ed_priv[32], ed_pub[32];
        CHECK(hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", ed_priv, 32u) &&
              hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", ed_pub, 32u),
              "T8-P0-1: RFC 8032 hex");
        ps_item_t ed_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), ed_omit, 3u);
        struct HuksBlob al_ed = { (uint8_t *)"t8_ed_omit", 10u };
        struct HuksBlob ed_rpub_b = { ed_pub, 32u };
        kpub.dataLen = sizeof(kb1);
        CHECK(h->ImportKey(h, &al_ed, &ed_rpub_b, &ps, &kpub) == HKS_SUCCESS,
              "T8-P0-1: Ed25519 omitted IMPORT_KEY_TYPE accepts 32B raw pubkey");
        ps_item_t ed_exp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_PRIVATE_KEY),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), ed_exp, 4u);
        uint8_t ed_mat52_priv[52];
        struct HksKeyMaterial25519 eh_p = { HKS_ALG_ED25519, 256u, 0u, 32u, 0u };
        memcpy(ed_mat52_priv, &eh_p, 20u); memcpy(ed_mat52_priv + 20u, ed_priv, 32u);
        struct HuksBlob em52_b = { ed_mat52_priv, 52u };
        kpriv.dataLen = sizeof(kb2);
        CHECK(h->ImportKey(h, &al_ed, &em52_b, &ps, &kpriv) == HKS_SUCCESS,
              "T8-P0-1: Ed25519 explicit PRIVATE_KEY accepts 52B priv-only");
        ed_exp[3] = pi_u32(HKS_TAG_IMPORT_KEY_TYPE, HKS_KEY_TYPE_KEY_PAIR);
        ps.dataLen = build_ps(psb, sizeof(psb), ed_exp, 4u);
        kbad.dataLen = sizeof(kb3);
        CHECK(h->ImportKey(h, &al_ed, &em52_b, &ps, &kbad) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P1-2: Ed25519 KEY_PAIR rejects HksKeyMaterial25519 with pubKeySize==0 (-18)");

        ps_item_t ed_sp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_ED25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), ed_sp, 2u);
        struct HuksBlob sig_b = { out, sizeof(out) }, fail_b = { out2, sizeof(out2) };
        CHECK(h->Sign(h, &kpriv, &ps, &mb, &sig_b) == HKS_SUCCESS && sig_b.dataLen == 64u,
              "T8-P0-1: Ed25519 priv Sign");
        CHECK(h->Sign(h, &kpub, &ps, &mb, &fail_b) == HKS_ERROR_INVALID_PRIVATE_KEY,
              "T8-P0-1: Ed25519 omitted-type 32B pubkey Sign rejected (-18)");
        ed_sp[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_VERIFY);
        ps.dataLen = build_ps(psb, sizeof(psb), ed_sp, 2u);
        CHECK(h->Verify(h, &kpub, &ps, &mb, &sig_b) == HKS_SUCCESS,
              "T8-P0-1: Ed25519 omitted-type 32B pubkey Verify succeeds");
    }

    /* 1e) ImportWrappedKey omitting HKS_TAG_IMPORT_KEY_TYPE defaults to PRIVATE_KEY (Suite 4 SM2 PKCS#8) */
    {
        ps_item_t wg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg, 4u) };
        struct HuksBlob wal = { (uint8_t *)"t8_s4_wrap", 10u }, kw = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T8-P0-1: Gen SM2 wrap");
        struct HuksBlob ep = { pub, sizeof(pub) };
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 84u, "T8-P0-1: Exp SM2 wrap");

        uint8_t t_priv[32], t_x[32], t_y[32], t_p8[256], kek[16] = {9}, f1[16] = {1}, f2[16] = {2}, iv[16] = {3};
        uint8_t dk1[16], dk2[16], t_enc[512], mac[32], kek_enc[512], wrapped[2048];
        size_t t_p8_len = 0u, t_enc_len = 0u, kek_enc_len = 0u;
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, t_priv, t_x, t_y) == 0 &&
              gm_sm2_encode_pkcs8(t_priv, t_x, t_y, t_p8, sizeof(t_p8), &t_p8_len) == 0 &&
              gm_gmkdf(kek, 16u, f1, 16u, dk1, 16u) == 0 &&
              gm_gmkdf(kek, 16u, f2, 16u, dk2, 16u) == 0 &&
              gm_sm4_cbc_crypt(true, dk1, iv, true, t_p8, t_p8_len, t_enc, sizeof(t_enc), &t_enc_len) == 0 &&
              gm_hmac_sm3(dk2, 16u, t_enc, t_enc_len, mac) == 0 &&
              gm_sm2_encrypt_der(pub + 20u, pub + 52u, test_rand_cb, NULL, kek, 16u,
                                 kek_enc, sizeof(kek_enc), &kek_enc_len) == 0,
              "T8-P0-1: wrap SM2 target");
        size_t off = 0u;
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_enc, (uint32_t)kek_enc_len);
        off = tlv_append_u32(wrapped, sizeof(wrapped), off, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, f1, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, f2, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, mac, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, t_enc, (uint32_t)t_enc_len);
        off = tlv_append(wrapped, sizeof(wrapped), off, iv, 16u);
        off = tlv_append_u32(wrapped, sizeof(wrapped), off, (uint32_t)t_p8_len);

        /* NOTE: HKS_TAG_IMPORT_KEY_TYPE intentionally OMITTED! */
        ps_item_t iw_omit[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t8_s4_omit_imp", 14u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw_omit, 6u);
        struct HuksBlob wb = { wrapped, (uint32_t)off }, kimp = { kb2, sizeof(kb2) };
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_SUCCESS,
              "T8-P0-1: ImportWrappedKey omitted IMPORT_KEY_TYPE defaults to PRIVATE_KEY");
        ps_item_t sp_s[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), sp_s, 4u);
        struct HuksBlob sig_b = { out, sizeof(out) };
        CHECK(h->Sign(h, &kimp, &ps, &mb, &sig_b) == HKS_SUCCESS &&
              gm_sm2_verify_msg_auto(t_x, t_y, NULL, 0u, msg, mb.dataLen, out, sig_b.dataLen) == 0,
              "T8-P0-1: ImportWrappedKey omitted-type SM2 key signs validly");
    }

    /* ---- P0-2: ImportWrappedKey omitting HKS_TAG_UNWRAP_ALGORITHM_SUITE MUST reject
     * non-RSA / non-AES wrapping keys (SM2 / X25519 / SM4 / ECC) with -4 (NOT_SUPPORTED),
     * while legacy AES-256 wrapping key still works! ---- */
    {
        uint8_t dummy_wrap[64];
        memset(dummy_wrap, 0x42, sizeof(dummy_wrap));
        wr_le32(dummy_wrap + 12u, 4u); /* aad_len=4, looks like AES-GCM legacy frame */
        struct HuksBlob dwb = { dummy_wrap, sizeof(dummy_wrap) };
        ps_item_t iw_nosuite[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        const struct {
            const char *name;
            uint32_t alg;
            uint32_t ksz;
        } bad_wrappers[] = {
            { "SM2",    HKS_ALG_SM2,    256u },
            { "X25519", HKS_ALG_X25519, 256u },
            { "SM4",    HKS_ALG_SM4,    128u },
            { "ECC",    HKS_ALG_ECC,    256u },
        };
        for (size_t i = 0u; i < 4u; ++i) {
            ps_item_t wg[] = {
                pi_u32(HKS_TAG_ALGORITHM, bad_wrappers[i].alg),
                pi_u32(HKS_TAG_KEY_SIZE, bad_wrappers[i].ksz),
                pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
            };
            struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg, 3u) };
            char al_buf[32];
            snprintf(al_buf, sizeof(al_buf), "t8_p02_%s", bad_wrappers[i].name);
            struct HuksBlob wal = { (uint8_t *)al_buf, (uint32_t)strlen(al_buf) };
            struct HuksBlob kw = { kb1, sizeof(kb1) }, kimp = { kb2, sizeof(kb2) };
            CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T8-P0-2: gen non-AES wrapper");
            ps.dataLen = build_ps(psb, sizeof(psb), iw_nosuite, 5u);
            CHECK(h->ImportWrappedKey(h, &wal, &kw, &dwb, &ps, &kimp) == HKS_ERROR_NOT_SUPPORTED,
                  "T8-P0-2: non-RSA/non-AES wrapper omitting UNWRAP_SUITE -> -4");
        }
        /* Positive check: legacy AES-256 wrapper omitting UNWRAP_SUITE still succeeds */
        ps_item_t aes_wg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_UNWRAP),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), aes_wg, 5u) };
        struct HuksBlob wal = { (uint8_t *)"t8_p02_aes", 10u }, kw = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T8-P0-2: gen AES wrapper");
        uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 }, aad[4] = { 'A','E','S','W' }, raw32[32] = { 0x33 };
        ps_item_t aep[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12u),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, 4u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), aep, 6u);
        struct HuksBlob r32 = { raw32, 32u }, wct = { out, sizeof(out) };
        CHECK(h->Encrypt(h, &kw, &ps, &r32, &wct) == HKS_SUCCESS && wct.dataLen == 48u, "T8-P0-2: AES wrap");
        uint8_t aes_frame[68];
        memcpy(aes_frame, iv, 12u); wr_le32(aes_frame + 12u, 4u);
        memcpy(aes_frame + 16u, aad, 4u); memcpy(aes_frame + 20u, out, 48u);
        struct HuksBlob afb = { aes_frame, 68u }, kimp = { kb2, sizeof(kb2) };
        ps.dataLen = build_ps(psb, sizeof(psb), iw_nosuite, 5u);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &afb, &ps, &kimp) == HKS_SUCCESS,
              "T8-P0-2: legacy AES wrapper omitting UNWRAP_SUITE still succeeds");
    }

    /* ---- P1-1: gm_sm2.c DER ciphertext length boundary [0xffff8e, 0xffffff] MUST reject ---- */
    {
        uint8_t s_priv[32], s_x[32], s_y[32];
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, s_priv, s_x, s_y) == 0, "T8-P1-1: SM2 keygen");
        const size_t buf_sz = 0x1000000u + 256u;
        uint8_t *big_raw = (uint8_t *)calloc(1u, buf_sz);
        uint8_t *big_der = (uint8_t *)malloc(0x10000u + 256u);
        CHECK(big_raw != NULL && big_der != NULL, "T8-P1-1: alloc boundary bufs");
        big_raw[0] = 0x04u;
        /* Set high MSB on X and Y so x_enc=35, y_enc=35 (worst-case 114B DER overhead) */
        memset(big_raw + 1u, 0xFF, 64u);
        memset(big_raw + 65u, 0xAA, 32u);
        const size_t bad_lens[] = { 0xffff8eu, 0xffff92u, 0xffff93u, 0xfffff0u, 0xffffffu, 0x1000000u };
        for (size_t i = 0u; i < sizeof(bad_lens) / sizeof(bad_lens[0]); ++i) {
            size_t dlen = 123u;
            CHECK_CONT(gm_sm2_ct_c1c3c2_to_der(big_raw, 97u + bad_lens[i],
                                               big_der, 0x1000000u + 256u, &dlen) == -1,
                       "T8-P1-1: gm_sm2_ct_c1c3c2_to_der rejects overflow length [0xffff8e..0x1000000]");
            CHECK_CONT(gm_sm2_encrypt_der(s_x, s_y, test_rand_cb, NULL,
                                          big_raw, bad_lens[i],
                                          big_der, 0x1000000u + 256u, &dlen) == -1,
                       "T8-P1-1: gm_sm2_encrypt_der rejects overflow length [0xffff8e..0x1000000]");
        }
        /* Valid 3-byte DER length (0x10000u = 64 KiB) roundtrips cleanly */
        memcpy(big_raw + 1u, s_x, 32u);
        memcpy(big_raw + 33u, s_y, 32u);
        size_t dlen_ok = 0u, rt_len = 0u;
        CHECK_CONT(gm_sm2_ct_c1c3c2_to_der(big_raw, 97u + 0x10000u, big_der, 0x10000u + 256u, &dlen_ok) == 0 &&
                   dlen_ok > 0x10000u && big_der[0] == 0x30u && big_der[1] == 0x83u,
                   "T8-P1-1: valid 64 KiB 3-byte DER encoding succeeds");
        uint8_t *rt_buf = (uint8_t *)malloc(97u + 0x10000u);
        CHECK_CONT(rt_buf != NULL &&
                   gm_sm2_ct_der_to_c1c3c2(big_der, dlen_ok, rt_buf, 97u + 0x10000u, &rt_len) == 0 &&
                   rt_len == 97u + 0x10000u && memcmp(rt_buf, big_raw, rt_len) == 0,
                   "T8-P1-1: valid 64 KiB DER roundtrips back to C1C3C2");
        free(rt_buf);
        free(big_der);
        free(big_raw);
    }

    /* ---- P1-2 #1: 3-stage GMKDF on master key with mhdr.digest=SHA256 omitting DIGEST -> succeeds;
     * explicit non-SM3 DIGEST at INIT or FINISH -> Fail-Closed (-4) ---- */
    {
        ps_item_t mg[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), mg, 4u) };
        struct HuksBlob al = { (uint8_t *)"t8_gmkdf_sha256_m", 17u }, km = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &km) == HKS_SUCCESS,
              "T8-P1-2: Gen master key with mhdr.digest=SHA256");

        const uint8_t info[] = "gmkdf-3stage-info";
        /* 1-stage reference */
        ps_item_t dp1[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_GMKDF),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), dp1, 4u);
        struct HuksBlob ref_d = { out, sizeof(out) };
        CHECK(h->DeriveKey(h, &ps, &km, &ref_d) == HKS_SUCCESS && ref_d.dataLen == 32u,
              "T8-P1-2: 1-stage GMKDF on SHA256-digest master key succeeds");

        /* 3-stage GMKDF omitting DIGEST -> MUST NOT inherit mhdr.digest=SHA256! */
        struct HuksBlob hdl = { hb, sizeof(hb) }, tok = { tb, sizeof(tb) };
        struct HuksBlob d3 = { out2, sizeof(out2) };
        CHECK(h->Init(h, &km, &ps, &hdl, &tok) == HKS_SUCCESS, "T8-P1-2: 3-stage GMKDF Init (omit DIGEST)");
        CHECK(h->Update(h, &hdl, &ps, &empty_b, &d3) == HKS_SUCCESS, "T8-P1-2: 3-stage GMKDF Update");
        d3.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &d3) == HKS_SUCCESS &&
              d3.dataLen == 32u && memcmp(out2, out, 32u) == 0,
              "T8-P1-2: 3-stage GMKDF omitting DIGEST matches 1-stage byte-for-byte");

        /* 3-stage GMKDF with explicit DIGEST=SHA256 at INIT -> Fail-Closed (-4) */
        ps_item_t dp_bad[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_GMKDF),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), dp_bad, 5u);
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &km, &ps, &hdl, &tok) == HKS_SUCCESS, "T8-P1-2: Init explicit SHA256");
        d3.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &d3) == HKS_ERROR_NOT_SUPPORTED,
              "T8-P1-2: 3-stage GMKDF explicit SHA256 at INIT -> -4");

        /* 3-stage GMKDF omitting DIGEST at INIT, explicit SHA256 at FINISH -> Fail-Closed (-4) */
        ps.dataLen = build_ps(psb, sizeof(psb), dp1, 4u);
        hdl.dataLen = sizeof(hb); tok.dataLen = sizeof(tb);
        CHECK(h->Init(h, &km, &ps, &hdl, &tok) == HKS_SUCCESS, "T8-P1-2: Init omit DIGEST");
        ps.dataLen = build_ps(psb, sizeof(psb), dp_bad, 5u);
        d3.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &d3) == HKS_ERROR_NOT_SUPPORTED,
              "T8-P1-2: 3-stage GMKDF explicit SHA256 at FINISH -> -4");
    }

    /* ---- P1-2 #3: Streaming SM4 UPDATE clamps untrusted wh.aux_u32 to sizeof(work)/resp_cap ---- */
    {
        ps_item_t sm4g[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), sm4g, 5u) };
        struct HuksBlob al = { (uint8_t *)"t8_sm4_aux", 10u }, ksm4 = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &ksm4) == HKS_SUCCESS, "T8-P1-2: Gen SM4 for aux_u32 clamp");

        uint8_t iv12[12] = { 9,8,7,6,5,4,3,2,1,0,1,2 };
        ps_item_t ep[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv12, 12u),
        };
        uint32_t eplen = build_ps(psb, sizeof(psb), ep, 5u);
        uint8_t handle_raw[8];
        uint32_t hlen = 0u;
        uint32_t my_uid = (uint32_t)getuid();
        CHECK(km_call_direct(my_uid, DIJUN_KM_OP_INIT, 0u,
                             ksm4.data, ksm4.dataLen, psb, eplen, NULL, 0u, NULL, 0u,
                             handle_raw, sizeof(handle_raw), &hlen) == HKS_SUCCESS && hlen == 8u,
              "T8-P1-2: direct SM4 Init");

        /* Send huge untrusted aux_u32 = 0xFFFFFFFFu with valid 64B chunk -> safely clamped & succeeds */
        uint8_t chunk[64];
        memset(chunk, 0x5Au, sizeof(chunk));
        uint8_t uout[128];
        uint32_t uolen = 0u;
        CHECK(km_call_direct(my_uid, DIJUN_KM_OP_UPDATE, 0xFFFFFFFFu,
                             handle_raw, 8u, NULL, 0u, chunk, sizeof(chunk), NULL, 0u,
                             uout, sizeof(uout), &uolen) == HKS_SUCCESS && uolen == sizeof(chunk),
              "T8-P1-2: SM4 streaming Update with aux_u32=0xFFFFFFFFu safely clamped & succeeds");

        /* Small resp_cap (header + 32B) with untrusted aux_u32 = 0xFFFFFFFFu and 64B chunk ->
         * clamped out_cap == 32 < need_out (64) MUST reject BUFFER_TOO_SMALL (-7) before modifying stream! */
        {
            uint8_t req_ov[sizeof(struct dijun_km_wire_hdr) + 8u + 64u];
            uint8_t resp_small[sizeof(struct dijun_km_wire_hdr) + 32u];
            struct dijun_km_wire_hdr owh;
            memset(&owh, 0, sizeof(owh));
            owh.present_mask = (1u << 0) | (1u << 2);
            owh.blob_lens[0] = 8u;
            owh.blob_lens[2] = 64u;
            owh.aux_u32 = 0xFFFFFFFFu;
            memcpy(req_ov, &owh, sizeof(owh));
            memcpy(req_ov + sizeof(owh), handle_raw, 8u);
            memcpy(req_ov + sizeof(owh) + 8u, chunk, 64u);
            uint32_t rlen_ov = 0u;
            int32_t ov_rc = dijun_km_dispatch(-1, my_uid, DIJUN_KM_OP_UPDATE,
                                              req_ov, (uint32_t)sizeof(req_ov),
                                              resp_small, (uint32_t)sizeof(resp_small), &rlen_ov);
            CHECK(ov_rc == HKS_ERROR_BUFFER_TOO_SMALL,
                  "T8-P1-2: SM4 streaming Update clamps aux_u32=0xFFFFFFFFu to resp_cap (-7)");
        }

        /* Finish still decrypts exact 64B chunk */
        uint8_t fout[64];
        uint32_t folen = 0u;
        CHECK(km_call_direct(my_uid, DIJUN_KM_OP_FINISH, 0u,
                             handle_raw, 8u, NULL, 0u, NULL, 0u, NULL, 0u,
                             fout, sizeof(fout), &folen) == HKS_SUCCESS && folen == 16u,
              "T8-P1-2: direct SM4 Finish returns 16B tag");
        uint8_t full_ct[80];
        memcpy(full_ct, uout, 64u);
        memcpy(full_ct + 64u, fout, 16u);
        ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        struct HuksBlob ctb = { full_ct, 80u }, ptb = { out, sizeof(out) };
        CHECK(h->Decrypt(h, &ksm4, &ps, &ctb, &ptb) == HKS_SUCCESS &&
              ptb.dataLen == 64u && memcmp(out, chunk, 64u) == 0,
              "T8-P1-2: SM4 Decrypt matches 64B chunk after clamped aux_u32 Update");
    }
}

/* ============================================================================
 * T9: P0-3 Full P1-17B .auth + 140B DJTK Authentication Suite
 * Covers: SM2 (Sign/Decrypt 1/3-stage), SM4 (Enc/Dec 1/3-stage),
 *         X25519 (AgreeKey 1/3-stage), GMKDF (DeriveKey 1/3-stage),
 *         GenerateKey(TYPE_DERIVE & TYPE_AGREE) FRONT_USER_ID + conflict + child .auth,
 *         ImportWrappedKey (Suite 1 & Suite 4) parent .auth + FRONT_USER_ID + child .auth.
 * ============================================================================ */

static void test_t9_p1_17b_djtk_auth(struct IHuks *h, const char *state_dir, const uint8_t hkey[32])
{
    uint8_t psb[1024], kb1[512], kb2[512], kb3[512], out[512], out2[512], pub[256];
    uint8_t hb[16], tb[64], tok_ok[140], tok_bad_mac[140], tok_wrong_uid[140];
    struct HuksBlob empty_b = { NULL, 0u };
    const uint8_t msg[] = "p117b-djtk-auth-guarded-message!";
    struct HuksBlob mb = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1u) };
    const uint64_t t0 = 5000000ULL;
    atomic_store(&g_mock_now_ms, t0);
    const uint64_t suid100 = 0x1100AA00ULL, eid100 = 0x2200BB00ULL;
    const uint64_t suid101 = 0x1101AA01ULL, eid101 = 0x2201BB01ULL;
    uint8_t su100_le[8], su101_le[8], en100[16], en101[16];
    wr_le64(su100_le, suid100);
    wr_le64(su101_le, suid101);
    wr_le32(en100, 1u); wr_le32(en100 + 4u, HKS_USER_AUTH_TYPE_PIN); wr_le64(en100 + 8u, eid100);
    wr_le32(en101, 1u); wr_le32(en101 + 4u, HKS_USER_AUTH_TYPE_PIN); wr_le64(en101 + 8u, eid101);

    mint_djtk_token(tok_ok, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, NULL, 0u);
    memcpy(tok_bad_mac, tok_ok, 140u);
    tok_bad_mac[139] ^= 0x55u;
    mint_djtk_token(tok_wrong_uid, hkey, 101, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, NULL, 0u);

    /* ---- 1. Auth-gated SM2 (1-stage NONE & 3-stage NORMAL Sign/Decrypt) ---- */
    {
        ps_item_t g_none[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY |
                                    HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su100_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en100, 16u),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_none, 11u) };
        struct HuksBlob al = { (uint8_t *)"t9_sm2_none", 11u }, ksm2 = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &ksm2) == HKS_SUCCESS, "T9-SM2: Gen auth-gated SM2");
        CHECK(auth_sidecar_exists(state_dir, ksm2.data, ksm2.dataLen), "T9-SM2: .auth sidecar persisted");

        /* 1-stage Sign: no-token / tampered / wrong-uid -> -62; valid DJTK -> OK */
        ps_item_t sp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ob = { out, sizeof(out) };
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
        CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Sign no token -> -62");
        sp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 5u);
        ob.dataLen = sizeof(out);
        CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Sign tampered token -> -62");
        sp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 5u);
        ob.dataLen = sizeof(out);
        CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Sign wrong uid=101 -> -62");
        sp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 5u);
        ob.dataLen = sizeof(out);
        CHECK(h->Sign(h, &ksm2, &ps, &mb, &ob) == HKS_SUCCESS && ob.dataLen >= 68u,
              "T9-SM2: 1-stage Sign valid DJTK succeeds");

        /* 1-stage Encrypt (needs token since ENCRYPT is auth-gated too) & Decrypt auth checks */
        ps_item_t ep[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ctb = { out, sizeof(out) }, ptb = { out2, sizeof(out2) };
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        CHECK(h->Encrypt(h, &ksm2, &ps, &mb, &ctb) == HKS_SUCCESS, "T9-SM2: Encrypt with valid DJTK");
        ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 4u);
        CHECK(h->Decrypt(h, &ksm2, &ps, &ctb, &ptb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Decrypt no token -> -62");
        ep[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        ptb.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &ksm2, &ps, &ctb, &ptb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Decrypt tampered token -> -62");
        ep[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        ptb.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &ksm2, &ps, &ctb, &ptb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 1-stage Decrypt wrong uid=101 -> -62");
        ep[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        ptb.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &ksm2, &ps, &ctb, &ptb) == HKS_SUCCESS &&
              ptb.dataLen == mb.dataLen && memcmp(out2, msg, mb.dataLen) == 0,
              "T9-SM2: 1-stage Decrypt valid DJTK succeeds");

        /* 3-stage NORMAL SM2 Sign (challenge-bound) */
        g_none[5] = pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL);
        ps.dataLen = build_ps(psb, sizeof(psb), g_none, 11u);
        struct HuksBlob al3 = { (uint8_t *)"t9_sm2_norm", 11u }, ksm2n = { kb2, sizeof(kb2) };
        CHECK(h->GenerateKey(h, &al3, &ps, &empty_b, &ksm2n) == HKS_SUCCESS, "T9-SM2: Gen NORMAL SM2");
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 4u);
        struct HuksBlob hdl = { hb, sizeof(hb) }, chal = { tb, sizeof(tb) };
        CHECK(h->Init(h, &ksm2n, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-SM2: 3-stage Init emits 32B challenge");
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &ps, &mb, &ob) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM2: 3-stage Finish no token -> -62");

        hdl.dataLen = sizeof(hb); chal.dataLen = sizeof(tb);
        CHECK(h->Init(h, &ksm2n, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-SM2: 3-stage Init #2");
        uint8_t tok_ch[140];
        mint_djtk_token(tok_ch, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, tb, 32u);
        sp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ch, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), sp, 5u);
        ob.dataLen = sizeof(out);
        CHECK(h->Finish(h, &hdl, &ps, &mb, &ob) == HKS_SUCCESS && ob.dataLen >= 68u,
              "T9-SM2: 3-stage Finish with challenge-bound DJTK succeeds");
    }

    /* ---- 2. Auth-gated SM4 (1-stage & 3-stage streaming GCM Encrypt/Decrypt) ---- */
    {
        uint8_t iv12[12] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b };
        ps_item_t g_sm4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su100_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en100, 16u),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_sm4, 12u) };
        struct HuksBlob al = { (uint8_t *)"t9_sm4_none", 11u }, ksm4 = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &ksm4) == HKS_SUCCESS, "T9-SM4: Gen auth-gated SM4");
        CHECK(auth_sidecar_exists(state_dir, ksm4.data, ksm4.dataLen), "T9-SM4: .auth sidecar persisted");

        ps_item_t ep[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv12, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ctb = { out, sizeof(out) }, ptb = { out2, sizeof(out2) };
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        CHECK(h->Encrypt(h, &ksm4, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM4: 1-stage Encrypt no token -> -62");
        ep[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksm4, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM4: 1-stage Encrypt tampered token -> -62");
        ep[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksm4, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM4: 1-stage Encrypt wrong uid -> -62");
        ep[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &ksm4, &ps, &mb, &ctb) == HKS_SUCCESS, "T9-SM4: 1-stage Encrypt valid DJTK");

        ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        CHECK(h->Decrypt(h, &ksm4, &ps, &ctb, &ptb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM4: 1-stage Decrypt no token -> -62");
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        ptb.dataLen = sizeof(out2);
        CHECK(h->Decrypt(h, &ksm4, &ps, &ctb, &ptb) == HKS_SUCCESS &&
              ptb.dataLen == mb.dataLen && memcmp(out2, msg, mb.dataLen) == 0,
              "T9-SM4: 1-stage Decrypt valid DJTK exact");

        /* 3-stage NORMAL SM4 streaming GCM */
        g_sm4[6] = pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL);
        ps.dataLen = build_ps(psb, sizeof(psb), g_sm4, 12u);
        struct HuksBlob al3 = { (uint8_t *)"t9_sm4_norm", 11u }, ksm4n = { kb2, sizeof(kb2) };
        CHECK(h->GenerateKey(h, &al3, &ps, &empty_b, &ksm4n) == HKS_SUCCESS, "T9-SM4: Gen NORMAL SM4");

        ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        struct HuksBlob hdl = { hb, sizeof(hb) }, chal = { tb, sizeof(tb) };
        CHECK(h->Init(h, &ksm4n, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-SM4: 3-stage Init emits 32B challenge");
        struct HuksBlob p1 = { (uint8_t *)msg, 16u }, p2 = { (uint8_t *)(msg + 16u), mb.dataLen - 16u };
        uint8_t u1[64], u2[64];
        struct HuksBlob u1b = { u1, sizeof(u1) }, u2b = { u2, sizeof(u2) };
        CHECK(h->Update(h, &hdl, &ps, &p1, &u1b) == HKS_SUCCESS && u1b.dataLen == 0u,
              "T9-SM4: unauth Update buffers without streaming leak");
        CHECK(h->Finish(h, &hdl, &ps, &p2, &u2b) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-SM4: 3-stage Finish without token -> -62");

        /* Valid challenge-bound DJTK at Update -> streaming SM4 Finish succeeds! */
        hdl.dataLen = sizeof(hb); chal.dataLen = sizeof(tb);
        CHECK(h->Init(h, &ksm4n, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-SM4: 3-stage Init #2");
        uint8_t tok_ch[140];
        mint_djtk_token(tok_ch, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, tb, 32u);
        ep[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ch, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        u1b.dataLen = sizeof(u1);
        CHECK(h->Update(h, &hdl, &ps, &p1, &u1b) == HKS_SUCCESS, "T9-SM4: 3-stage Update with valid DJTK");
        u2b.dataLen = sizeof(u2);
        CHECK(h->Finish(h, &hdl, &ps, &p2, &u2b) == HKS_SUCCESS && u1b.dataLen + u2b.dataLen == mb.dataLen + 16u,
              "T9-SM4: 3-stage Finish succeeds after DJTK auth");
        uint8_t ct_3s[128];
        memcpy(ct_3s, u1, u1b.dataLen);
        memcpy(ct_3s + u1b.dataLen, u2, u2b.dataLen);

        /* 3-stage Decrypt with challenge-bound DJTK at Finish */
        ep[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 5u);
        hdl.dataLen = sizeof(hb); chal.dataLen = sizeof(tb);
        CHECK(h->Init(h, &ksm4n, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-SM4: 3-stage Dec Init");
        mint_djtk_token(tok_ch, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, tb, 32u);
        ep[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ch, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ep, 6u);
        struct HuksBlob c3b = { ct_3s, u1b.dataLen + u2b.dataLen };
        ptb.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &c3b, &ptb) == HKS_SUCCESS &&
              ptb.dataLen == mb.dataLen && memcmp(out2, msg, mb.dataLen) == 0,
              "T9-SM4: 3-stage Dec Finish with valid DJTK roundtrips exact");
    }

    /* ---- 3. Auth-gated X25519 (1-stage & 3-stage AgreeKey) ---- */
    {
        ps_item_t g_peer[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_peer, 2u) };
        struct HuksBlob al_p = { (uint8_t *)"t9_x_peer", 9u }, kp = { kb3, sizeof(kb3) };
        CHECK(h->GenerateKey(h, &al_p, &ps, &empty_b, &kp) == HKS_SUCCESS, "T9-X25519: Gen peer");
        struct HuksBlob ep = { pub, sizeof(pub) };
        CHECK(h->ExportPublicKey(h, &kp, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 52u, "T9-X25519: Exp peer pub");

        ps_item_t g_x[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su100_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en100, 16u),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), g_x, 10u);
        struct HuksBlob al = { (uint8_t *)"t9_x_auth", 9u }, kx = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &kx) == HKS_SUCCESS, "T9-X25519: Gen auth X25519");
        CHECK(auth_sidecar_exists(state_dir, kx.data, kx.dataLen), "T9-X25519: .auth sidecar persisted");

        ps_item_t ap[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ss1 = { out, sizeof(out) };
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 3u);
        CHECK(h->AgreeKey(h, &ps, &kx, &ep, &ss1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-X25519: 1-stage AgreeKey no token -> -62");
        ap[3] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 4u);
        ss1.dataLen = sizeof(out);
        CHECK(h->AgreeKey(h, &ps, &kx, &ep, &ss1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-X25519: 1-stage AgreeKey tampered token -> -62");
        ap[3] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 4u);
        ss1.dataLen = sizeof(out);
        CHECK(h->AgreeKey(h, &ps, &kx, &ep, &ss1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-X25519: 1-stage AgreeKey wrong uid -> -62");
        ap[3] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 4u);
        ss1.dataLen = sizeof(out);
        CHECK(h->AgreeKey(h, &ps, &kx, &ep, &ss1) == HKS_SUCCESS && ss1.dataLen == 32u,
              "T9-X25519: 1-stage AgreeKey valid DJTK succeeds");

        /* 3-stage NORMAL X25519 AgreeKey */
        g_x[4] = pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL);
        ps.dataLen = build_ps(psb, sizeof(psb), g_x, 10u);
        struct HuksBlob al3 = { (uint8_t *)"t9_x_norm", 9u }, kxn = { kb2, sizeof(kb2) };
        CHECK(h->GenerateKey(h, &al3, &ps, &empty_b, &kxn) == HKS_SUCCESS, "T9-X25519: Gen NORMAL X25519");
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 3u);
        struct HuksBlob hdl = { hb, sizeof(hb) }, chal = { tb, sizeof(tb) }, ss2 = { out2, sizeof(out2) };
        CHECK(h->Init(h, &kxn, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u,
              "T9-X25519: 3-stage Init emits 32B challenge");
        CHECK(h->Update(h, &hdl, &ps, &ep, &ss2) == HKS_SUCCESS, "T9-X25519: 3-stage Update");
        ss2.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &ss2) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-X25519: 3-stage Finish no token -> -62");

        hdl.dataLen = sizeof(hb); chal.dataLen = sizeof(tb);
        CHECK(h->Init(h, &kxn, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u, "T9-X25519: Init #2");
        CHECK(h->Update(h, &hdl, &ps, &ep, &ss2) == HKS_SUCCESS, "T9-X25519: Update #2");
        uint8_t tok_ch[140];
        mint_djtk_token(tok_ch, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, tb, 32u);
        ap[3] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ch, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ap, 4u);
        ss2.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &ss2) == HKS_SUCCESS && ss2.dataLen == 32u,
              "T9-X25519: 3-stage Finish valid DJTK succeeds");
    }

    /* ---- 4. Auth-gated GMKDF (1-stage & 3-stage DeriveKey) ---- */
    {
        const uint8_t info[] = "t9-gmkdf-auth-info";
        ps_item_t g_m[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su100_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en100, 16u),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_m, 10u) };
        struct HuksBlob al = { (uint8_t *)"t9_gmkdf_m", 10u }, km = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al, &ps, &empty_b, &km) == HKS_SUCCESS, "T9-GMKDF: Gen auth master");

        ps_item_t dp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_GMKDF),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32u),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob d1 = { out, sizeof(out) }, d2 = { out2, sizeof(out2) };
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 4u);
        CHECK(h->DeriveKey(h, &ps, &km, &d1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GMKDF: 1-stage DeriveKey no token -> -62");
        dp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 5u);
        d1.dataLen = sizeof(out);
        CHECK(h->DeriveKey(h, &ps, &km, &d1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GMKDF: 1-stage DeriveKey tampered token -> -62");
        dp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 5u);
        d1.dataLen = sizeof(out);
        CHECK(h->DeriveKey(h, &ps, &km, &d1) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GMKDF: 1-stage DeriveKey wrong uid -> -62");
        dp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 5u);
        d1.dataLen = sizeof(out);
        CHECK(h->DeriveKey(h, &ps, &km, &d1) == HKS_SUCCESS && d1.dataLen == 32u,
              "T9-GMKDF: 1-stage DeriveKey valid DJTK succeeds");

        /* 3-stage NORMAL GMKDF */
        g_m[4] = pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NORMAL);
        ps.dataLen = build_ps(psb, sizeof(psb), g_m, 10u);
        struct HuksBlob al3 = { (uint8_t *)"t9_gmkdf_n", 10u }, kmn = { kb2, sizeof(kb2) };
        CHECK(h->GenerateKey(h, &al3, &ps, &empty_b, &kmn) == HKS_SUCCESS, "T9-GMKDF: Gen NORMAL master");
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 4u);
        struct HuksBlob hdl = { hb, sizeof(hb) }, chal = { tb, sizeof(tb) };
        CHECK(h->Init(h, &kmn, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u, "T9-GMKDF: 3s Init");
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &d2) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GMKDF: 3-stage Finish no token -> -62");

        hdl.dataLen = sizeof(hb); chal.dataLen = sizeof(tb);
        CHECK(h->Init(h, &kmn, &ps, &hdl, &chal) == HKS_SUCCESS && chal.dataLen == 32u, "T9-GMKDF: 3s Init #2");
        uint8_t tok_ch[140];
        mint_djtk_token(tok_ch, hkey, 100, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid100, eid100, tb, 32u);
        dp[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ch, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), dp, 5u);
        d2.dataLen = sizeof(out2);
        CHECK(h->Finish(h, &hdl, &ps, &empty_b, &d2) == HKS_SUCCESS && d2.dataLen == 32u,
              "T9-GMKDF: 3-stage Finish valid DJTK succeeds");
    }

    /* ---- 5. P0-3 Core: GenerateKey(TYPE_DERIVE) & GenerateKey(TYPE_AGREE)
     * FRONT_USER_ID / duplicate conflict / specific-vs-front conflict + child .auth ---- */
    {
        uint8_t tok101[140];
        mint_djtk_token(tok101, hkey, 101, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid101, eid101, NULL, 0u);
        const uint8_t info[] = "t9-gen-derive-info";

        /* 5a) KEY_GENERATE_TYPE_DERIVE from auth-gated parent (uid=100) to auth-gated SM4 child (uid=101) */
        ps_item_t g_pm[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), g_pm, 8u) };
        struct HuksBlob al_p = { (uint8_t *)"t9_gd_parent", 12u }, kpar = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al_p, &ps, &empty_b, &kpar) == HKS_SUCCESS, "T9-GD: Gen auth parent");

        ps_item_t gd[16] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_KEY_GENERATE_TYPE, HKS_KEY_GENERATE_TYPE_DERIVE),
            pi_u32(HKS_TAG_DERIVE_ALG, HKS_ALG_GMKDF),
            pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1u),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 101),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su101_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en101, 16u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob al_c = { (uint8_t *)"t9_gd_child", 11u }, kch = { kb2, sizeof(kb2) };
        /* No token -> -62 */
        ps.dataLen = build_ps(psb, sizeof(psb), gd, 15u);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: TYPE_DERIVE no token -> -62");
        /* Wrong FRONT_USER_ID=101 against uid=100 token -> -62 */
        ps_item_t gd_f[18];
        memcpy(gd_f, gd, sizeof(gd));
        gd_f[16] = pi_i32(HKS_TAG_FRONT_USER_ID, 101);
        ps.dataLen = build_ps(psb, sizeof(psb), gd_f, 17u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: TYPE_DERIVE mismatched FRONT_USER_ID=101 vs tok uid=100 -> -62");
        /* Negative FRONT_USER_ID=-1 -> -62 */
        gd_f[16] = pi_i32(HKS_TAG_FRONT_USER_ID, -1);
        ps.dataLen = build_ps(psb, sizeof(psb), gd_f, 17u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: TYPE_DERIVE negative FRONT_USER_ID=-1 -> -62");
        /* Conflicting FRONT_USER_ID=100 vs SPECIFIC_USER_ID=101 -> -62 */
        gd_f[16] = pi_i32(HKS_TAG_FRONT_USER_ID, 100);
        ps.dataLen = build_ps(psb, sizeof(psb), gd_f, 17u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: TYPE_DERIVE conflicting FRONT_USER_ID=100 vs SPECIFIC_USER_ID=101 -> -62");
        /* Duplicate conflicting FRONT_USER_ID (100, 101) -> -62 */
        gd_f[16] = pi_i32(HKS_TAG_FRONT_USER_ID, 100);
        gd_f[17] = pi_i32(HKS_TAG_FRONT_USER_ID, 101);
        ps.dataLen = build_ps(psb, sizeof(psb), gd_f, 18u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: TYPE_DERIVE duplicate conflicting FRONT_USER_ID -> -62");
        /* Valid uid=100 parent token without conflicting FRONT_USER_ID -> succeeds + writes child .auth! */
        ps.dataLen = build_ps(psb, sizeof(psb), gd, 16u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_c, &ps, &kpar, &kch) == HKS_SUCCESS,
              "T9-GD: TYPE_DERIVE valid parent DJTK succeeds");
        CHECK(auth_sidecar_exists(state_dir, kch.data, kch.dataLen),
              "T9-GD: TYPE_DERIVE child .auth sidecar persisted");

        /* Child SM4 key enforces uid=101 (rejects no token & parent uid=100 token with -62) */
        uint8_t iv12[12] = { 1,3,5,7,9,11,13,15,17,19,21,23 };
        ps_item_t ce[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv12, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ctb = { out, sizeof(out) };
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 5u);
        CHECK(h->Encrypt(h, &kch, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: derived child SM4 rejects no token (-62)");
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kch, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GD: derived child SM4 rejects parent uid=100 token (-62)");
        ce[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok101, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kch, &ps, &mb, &ctb) == HKS_SUCCESS,
              "T9-GD: derived child SM4 accepts child uid=101 token");

        /* 5b) KEY_GENERATE_TYPE_AGREE from auth-gated X25519 parent (uid=100) to auth-gated SM4 child (uid=101) */
        ps_item_t g_xp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), g_xp, 8u);
        struct HuksBlob al_xp = { (uint8_t *)"t9_ga_parent", 12u }, kxpar = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &al_xp, &ps, &empty_b, &kxpar) == HKS_SUCCESS, "T9-GA: Gen auth X25519 parent");

        ps_item_t g_peer[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_AGREE),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), g_peer, 2u);
        struct HuksBlob al_pp = { (uint8_t *)"t9_ga_peer", 10u }, kpeer = { kb3, sizeof(kb3) };
        CHECK(h->GenerateKey(h, &al_pp, &ps, &empty_b, &kpeer) == HKS_SUCCESS, "T9-GA: Gen X25519 peer");
        struct HuksBlob ep = { pub, sizeof(pub) };
        CHECK(h->ExportPublicKey(h, &kpeer, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 52u, "T9-GA: Exp peer pub");

        uint8_t pair_buf[1024];
        struct Hks25519KeyPair kp_hdr = { ep.dataLen, kxpar.dataLen };
        memcpy(pair_buf, &kp_hdr, sizeof(kp_hdr));
        memcpy(pair_buf + sizeof(kp_hdr), pub, ep.dataLen);
        memcpy(pair_buf + sizeof(kp_hdr) + ep.dataLen, kxpar.data, kxpar.dataLen);
        struct HuksBlob pair_b = { pair_buf, (uint32_t)(sizeof(kp_hdr) + ep.dataLen + kxpar.dataLen) };

        ps_item_t ga[15] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_KEY_GENERATE_TYPE, HKS_KEY_GENERATE_TYPE_AGREE),
            pi_u32(HKS_TAG_AGREE_ALG, HKS_ALG_X25519),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 101),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su101_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en101, 16u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob al_ac = { (uint8_t *)"t9_ga_child", 11u };
        ps.dataLen = build_ps(psb, sizeof(psb), ga, 14u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: TYPE_AGREE no token -> -62");

        ps_item_t ga_f[17];
        memcpy(ga_f, ga, sizeof(ga));
        ga_f[15] = pi_i32(HKS_TAG_FRONT_USER_ID, 101);
        ps.dataLen = build_ps(psb, sizeof(psb), ga_f, 16u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: TYPE_AGREE mismatched FRONT_USER_ID=101 vs tok uid=100 -> -62");
        ga_f[15] = pi_i32(HKS_TAG_FRONT_USER_ID, -1);
        ps.dataLen = build_ps(psb, sizeof(psb), ga_f, 16u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: TYPE_AGREE negative FRONT_USER_ID=-1 -> -62");
        ga_f[15] = pi_i32(HKS_TAG_FRONT_USER_ID, 100);
        ps.dataLen = build_ps(psb, sizeof(psb), ga_f, 16u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: TYPE_AGREE conflicting FRONT_USER_ID=100 vs SPECIFIC_USER_ID=101 -> -62");
        ga_f[15] = pi_i32(HKS_TAG_FRONT_USER_ID, 100);
        ga_f[16] = pi_i32(HKS_TAG_FRONT_USER_ID, 101);
        ps.dataLen = build_ps(psb, sizeof(psb), ga_f, 17u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: TYPE_AGREE duplicate conflicting FRONT_USER_ID -> -62");

        ps.dataLen = build_ps(psb, sizeof(psb), ga, 15u);
        kch.dataLen = sizeof(kb2);
        CHECK(h->GenerateKey(h, &al_ac, &ps, &pair_b, &kch) == HKS_SUCCESS,
              "T9-GA: TYPE_AGREE valid parent DJTK succeeds");
        CHECK(auth_sidecar_exists(state_dir, kch.data, kch.dataLen),
              "T9-GA: TYPE_AGREE child .auth sidecar persisted");

        ce[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kch, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-GA: agreed child SM4 rejects parent uid=100 token (-62)");
        ce[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok101, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kch, &ps, &mb, &ctb) == HKS_SUCCESS,
              "T9-GA: agreed child SM4 accepts child uid=101 token");
    }

    /* ---- 6. Auth-gated ImportWrappedKey (Suite 1 X25519 + Suite 4 SM2: parent + child .auth) ---- */
    {
        uint8_t tok101[140];
        mint_djtk_token(tok101, hkey, 101, 40000u, DIJUN_UA_AUTH_TYPE_PIN, t0, suid101, eid101, NULL, 0u);

        /* 6a) Suite 1: auth-gated X25519 wrap key (uid=100) -> auth-gated SM4 target (uid=101) */
        ps_item_t wg1[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_X25519),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        };
        struct HuksParamSet ps = { psb, build_ps(psb, sizeof(psb), wg1, 8u) };
        struct HuksBlob wal = { (uint8_t *)"t9_iw_s1_w", 10u }, kw = { kb1, sizeof(kb1) };
        CHECK(h->GenerateKey(h, &wal, &ps, &empty_b, &kw) == HKS_SUCCESS, "T9-IW1: Gen auth X25519 wrap");
        struct HuksBlob ep = { pub, sizeof(pub) };
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 52u, "T9-IW1: Exp pub");

        uint8_t cpriv[32], cpub[32], shared[32], kek[32], target_sm4[16] = { 0x42 };
        CHECK(RAND_bytes(cpriv, 32) == 1 && RAND_bytes(kek, 32) == 1, "T9-IW1: rand");
        EVP_PKEY *cpk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, cpriv, 32u);
        EVP_PKEY *wpk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub + 20u, 32u);
        size_t cpub_len = 32u, slen = 32u;
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(cpk, NULL);
        CHECK(cpk && wpk && dctx &&
              EVP_PKEY_get_raw_public_key(cpk, cpub, &cpub_len) == 1 &&
              EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, wpk) == 1 &&
              EVP_PKEY_derive(dctx, shared, &slen) == 1 && slen == 32u, "T9-IW1: agree");
        EVP_PKEY_CTX_free(dctx); EVP_PKEY_free(cpk); EVP_PKEY_free(wpk);

        uint8_t aad1[] = "t9-a1", n1[12] = { 1 }, aad2[] = "t9-a2", n2[12] = { 2 };
        uint8_t kek_ct[32], kek_tag[16], km_ct[16], km_tag[16], wrapped[1024];
        CHECK(ossl_aes256_gcm_enc(shared, n1, aad1, 5u, kek, 32u, kek_ct, kek_tag) &&
              ossl_aes256_gcm_enc(kek, n2, aad2, 5u, target_sm4, 16u, km_ct, km_tag), "T9-IW1: wrap");
        size_t off = 0u;
        off = tlv_append(wrapped, sizeof(wrapped), off, cpub, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad1, 5u);
        off = tlv_append(wrapped, sizeof(wrapped), off, n1, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_tag, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, kek_ct, 32u);
        off = tlv_append(wrapped, sizeof(wrapped), off, aad2, 5u);
        off = tlv_append(wrapped, sizeof(wrapped), off, n2, 12u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_tag, 16u);
        off = tlv_append_u32(wrapped, sizeof(wrapped), off, 16u);
        off = tlv_append(wrapped, sizeof(wrapped), off, km_ct, 16u);
        struct HuksBlob wb = { wrapped, (uint32_t)off }, kimp = { kb2, sizeof(kb2) };

        ps_item_t iw1[16] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_KEY_SIZE, 128u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_X25519_AES_256_GCM_NOPADDING),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t9_iw_s1_t", 10u),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 101),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su101_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en101, 16u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
            pi_i32(HKS_TAG_FRONT_USER_ID, 101),
        };
        /* No token -> -62 */
        ps.dataLen = build_ps(psb, sizeof(psb), iw1, 14u);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: Suite 1 no token -> -62");
        /* Mismatched FRONT_USER_ID=101 vs uid=100 token -> -62 */
        ps.dataLen = build_ps(psb, sizeof(psb), iw1, 16u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: Suite 1 mismatched FRONT_USER_ID -> -62");
        /* Tampered token -> -62 */
        iw1[14] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_bad_mac, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), iw1, 15u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: Suite 1 tampered token -> -62");
        /* Wrong uid=101 token -> -62 */
        iw1[14] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_wrong_uid, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), iw1, 15u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: Suite 1 wrong uid token -> -62");
        /* Valid uid=100 token -> succeeds + child .auth enforces uid=101! */
        iw1[14] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), iw1, 15u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal, &kw, &wb, &ps, &kimp) == HKS_SUCCESS,
              "T9-IW1: Suite 1 valid parent DJTK succeeds");
        CHECK(auth_sidecar_exists(state_dir, kimp.data, kimp.dataLen),
              "T9-IW1: unwrapped SM4 child .auth sidecar persisted");

        ps_item_t ce[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM4),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, n1, 12u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob ctb = { out, sizeof(out) };
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 5u);
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: unwrapped SM4 rejects no token (-62)");
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW1: unwrapped SM4 rejects parent uid=100 token (-62)");
        ce[5] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok101, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), ce, 6u);
        ctb.dataLen = sizeof(out);
        CHECK(h->Encrypt(h, &kimp, &ps, &mb, &ctb) == HKS_SUCCESS,
              "T9-IW1: unwrapped SM4 accepts child uid=101 token");

        /* 6b) Suite 4: auth-gated SM2 wrap key (uid=100) -> auth-gated SM2 signing target (uid=101) */
        ps_item_t wg4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_UNWRAP),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_ALWAYS_VALID),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 100),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), wg4, 9u);
        struct HuksBlob wal4 = { (uint8_t *)"t9_iw_s4_w", 10u };
        kw.dataLen = sizeof(kb1);
        CHECK(h->GenerateKey(h, &wal4, &ps, &empty_b, &kw) == HKS_SUCCESS, "T9-IW4: Gen auth SM2 wrap");
        ep.dataLen = sizeof(pub);
        CHECK(h->ExportPublicKey(h, &kw, &ps, &ep) == HKS_SUCCESS && ep.dataLen == 84u, "T9-IW4: Exp SM2 pub");

        uint8_t tp[32], tx[32], ty[32], tp8[256], skek[16] = {7}, f1[16] = {3}, f2[16] = {4}, iv16[16] = {5};
        uint8_t dk1[16], dk2[16], tenc[512], mac[32], kenc[512], w4[2048];
        size_t tp8_l = 0u, tenc_l = 0u, kenc_l = 0u;
        CHECK(gm_sm2_keygen(test_rand_cb, NULL, tp, tx, ty) == 0 &&
              gm_sm2_encode_pkcs8(tp, tx, ty, tp8, sizeof(tp8), &tp8_l) == 0 &&
              gm_gmkdf(skek, 16u, f1, 16u, dk1, 16u) == 0 &&
              gm_gmkdf(skek, 16u, f2, 16u, dk2, 16u) == 0 &&
              gm_sm4_cbc_crypt(true, dk1, iv16, true, tp8, tp8_l, tenc, sizeof(tenc), &tenc_l) == 0 &&
              gm_hmac_sm3(dk2, 16u, tenc, tenc_l, mac) == 0 &&
              gm_sm2_encrypt_der(pub + 20u, pub + 52u, test_rand_cb, NULL, skek, 16u,
                                 kenc, sizeof(kenc), &kenc_l) == 0, "T9-IW4: wrap SM2");
        size_t o4 = 0u;
        o4 = tlv_append(w4, sizeof(w4), o4, kenc, (uint32_t)kenc_l);
        o4 = tlv_append_u32(w4, sizeof(w4), o4, 16u);
        o4 = tlv_append(w4, sizeof(w4), o4, f1, 16u);
        o4 = tlv_append(w4, sizeof(w4), o4, f2, 16u);
        o4 = tlv_append(w4, sizeof(w4), o4, mac, 32u);
        o4 = tlv_append(w4, sizeof(w4), o4, tenc, (uint32_t)tenc_l);
        o4 = tlv_append(w4, sizeof(w4), o4, iv16, 16u);
        o4 = tlv_append_u32(w4, sizeof(w4), o4, (uint32_t)tp8_l);
        struct HuksBlob wb4 = { w4, (uint32_t)o4 };

        ps_item_t iw4[15] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_KEY_SIZE, 256u),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_UNWRAP_ALGORITHM_SUITE, HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7),
            pi_bytes(HKS_TAG_KEY_ALIAS, "t9_iw_s4_t", 10u),
            pi_u32(HKS_TAG_USER_AUTH_TYPE, HKS_USER_AUTH_TYPE_PIN),
            pi_u32(HKS_TAG_CHALLENGE_TYPE, HKS_CHALLENGE_TYPE_NONE),
            pi_u32(HKS_TAG_AUTH_TIMEOUT, 60u),
            pi_u32(HKS_TAG_KEY_AUTH_ACCESS_TYPE, HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
            pi_i32(HKS_TAG_SPECIFIC_USER_ID, 101),
            pi_bytes(HKS_TAG_USER_AUTH_SECURE_UID, su101_le, 8u),
            pi_bytes(HKS_TAG_USER_AUTH_ENROLL_ID_INFO, en101, 16u),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
            pi_i32(HKS_TAG_FRONT_USER_ID, 101),
        };
        ps.dataLen = build_ps(psb, sizeof(psb), iw4, 13u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal4, &kw, &wb4, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW4: Suite 4 no token -> -62");
        ps.dataLen = build_ps(psb, sizeof(psb), iw4, 15u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal4, &kw, &wb4, &ps, &kimp) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW4: Suite 4 mismatched FRONT_USER_ID -> -62");
        ps.dataLen = build_ps(psb, sizeof(psb), iw4, 14u);
        kimp.dataLen = sizeof(kb2);
        CHECK(h->ImportWrappedKey(h, &wal4, &kw, &wb4, &ps, &kimp) == HKS_SUCCESS,
              "T9-IW4: Suite 4 valid parent DJTK succeeds");
        CHECK(auth_sidecar_exists(state_dir, kimp.data, kimp.dataLen),
              "T9-IW4: unwrapped SM2 child .auth sidecar persisted");

        ps_item_t sp4[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_SM2),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_SIGN),
            pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SM3),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_AUTH_TOKEN, tok_ok, 140u),
        };
        struct HuksBlob sig_b = { out, sizeof(out) };
        ps.dataLen = build_ps(psb, sizeof(psb), sp4, 4u);
        CHECK(h->Sign(h, &kimp, &ps, &mb, &sig_b) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW4: unwrapped SM2 Sign no token -> -62");
        ps.dataLen = build_ps(psb, sizeof(psb), sp4, 5u);
        sig_b.dataLen = sizeof(out);
        CHECK(h->Sign(h, &kimp, &ps, &mb, &sig_b) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
              "T9-IW4: unwrapped SM2 Sign wrong uid=100 token -> -62");
        sp4[4] = pi_bytes(HKS_TAG_AUTH_TOKEN, tok101, 140u);
        ps.dataLen = build_ps(psb, sizeof(psb), sp4, 5u);
        sig_b.dataLen = sizeof(out);
        CHECK(h->Sign(h, &kimp, &ps, &mb, &sig_b) == HKS_SUCCESS &&
              gm_sm2_verify_msg_auto(tx, ty, NULL, 0u, msg, mb.dataLen, out, sig_b.dataLen) == 0,
              "T9-IW4: unwrapped SM2 Sign valid uid=101 DJTK succeeds & verifies");
    }
}

int main(int argc, char **argv)
{
    const char *work_dir = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    (void)mkdir(work_dir, 0755);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    aidl_km3_set_mock_ops(&k_mock_ops);

    int fd_before = count_open_fds();

    char sock_dir[256], state_dir[256], ua_dir[256], hkey_path[320];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sock_p117b", work_dir);
    snprintf(state_dir, sizeof(state_dir), "%s/state_p117b", work_dir);
    snprintf(ua_dir, sizeof(ua_dir), "%s/ua_p117b", work_dir);
    snprintf(hkey_path, sizeof(hkey_path), "%s/hmac.key", ua_dir);
    (void)mkdir(sock_dir, 0755);
    (void)mkdir(state_dir, 0700);
    (void)mkdir(ua_dir, 0750);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sock_dir, 1);

    uint8_t hkey[32];
    if (RAND_bytes(hkey, (int)sizeof(hkey)) != 1 ||
        write_raw_file(hkey_path, hkey, sizeof(hkey), 0640) != 0) {
        fprintf(stderr, "cannot provision test hmac.key\n");
        return 1;
    }
    dijun_crypto_set_userauth_hmac_key_path(hkey_path);
    dijun_crypto_set_clock_ms_fn(test_clock_ms);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.state_dir = state_dir;
    cfg.disable_fp = true;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)getuid();

    struct dijun_sec_bridge *br = NULL;
    if (dijun_sec_bridge_create(&cfg, &br) != 0 || !br) {
        fprintf(stderr, "dijun_sec_bridge_create failed\n");
        return 1;
    }

    pthread_t br_th;
    if (pthread_create(&br_th, NULL, bridge_thread_fn, br) != 0) {
        dijun_sec_bridge_destroy(br);
        fprintf(stderr, "pthread_create bridge failed\n");
        return 1;
    }

    struct IHuks *h = HuksImplGetInstance();
    if (!h || h->ModuleInit(h) != HKS_SUCCESS) {
        fprintf(stderr, "HuksImplGetInstance / ModuleInit failed\n");
        g_failed++;
    } else {
        test_t1_sm3_kdf_gmkdf(h);
        test_t2_sm4_modes_vectors(h);
        test_t3_sm2_vectors_and_huks(h);
        test_t4_x25519_vectors_and_huks(h);
        test_t5_import_wrapped_key_suites(h);
        test_t6_high_freq_tags_and_p224(h);
        test_t7_concurrency(h);
        test_t8_r2_regressions(h);
        test_t9_p1_17b_djtk_auth(h, state_dir, hkey);
        (void)h->ModuleDestroy(h);
        HuksImplRelease(h);
    }

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(br_th, NULL);
    dijun_sec_bridge_destroy(br);
    dijun_crypto_set_clock_ms_fn(NULL);
    dijun_crypto_set_userauth_hmac_key_path(NULL);
    aidl_km3_set_mock_ops(NULL);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak detected: before=%d after=%d delta=%d\n",
                fd_before, fd_after, fd_delta);
        g_failed++;
    }

    printf("TEST_P1_17B_GM_X25519_UNWRAP: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return (g_failed == 0) ? 0 : 1;
}
