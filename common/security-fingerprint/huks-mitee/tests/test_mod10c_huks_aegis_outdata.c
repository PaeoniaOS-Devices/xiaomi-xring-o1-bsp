/* SPDX-License-Identifier: Apache-2.0
 * test_mod10c_huks_aegis_outdata.c - Host 3-mode (O2 / ASan+UBSan+LSan / TSan)
 * regression & reproduction test suite for #10C Aegis-crypto
 * "Cannot read property outData of null (err code: 30001)".
 *
 * Models the exact HarmonyOS NEXT 7.0 3-layer contract verified from R2 binaries:
 *   1. @hms-security.agoh-crypto@1.4.11-304 (BRID.hap / himovie / music):
 *      - Encrypt: Init(PURPOSE=ENCRYPT, GCM, NONE, NONCE=iv12, AE_TAG=zero16, [AAD])
 *                 -> Update(chunk) [MUST return outData.dataLen == chunk_len > 0]
 *                 -> Finish(inData=empty) [MUST return outData.dataLen == 16]
 *      - Decrypt: Init(PURPOSE=DECRYPT, GCM, NONE, NONCE=iv12, AE_TAG=tag16, [AAD])
 *                 -> Update(chunk) [MUST return outData.dataLen == chunk_len > 0;
 *                    if 0B, libhuks.z.so GenerateHuksResult calls napi_get_null -> crash!]
 *                 -> Finish(inData=empty) [Aegis discards Finish return value, relies
 *                    100% on Update outData + Finish throwing on tag mismatch!]
 *   2. @hms-security.ucs-appauth-core@1.1.1-301 (innerHuksSessionForCrypto):
 *      - Update requires non-empty outData; Finish optionally appends outData.
 *   3. Security & backward-compatibility invariants:
 *      - Tampered AE_TAG, tampered ciphertext, tampered AAD -> Finish MUST fail with
 *        HKS_ERROR_VERIFICATION_FAILED (-38).
 *      - Mid-stream HKS_TAG_AE_TAG tamper on Update#2 or Finish -> HKS_ERROR_INVALID_ARGUMENT.
 *      - Inline-tag GCM decrypt (no HKS_TAG_AE_TAG) STILL buffers 0B in Update.
 *      - Auth-bound key (user_auth_type != 0) STILL refuses streaming before auth.
 *      - BUFFER_TOO_SMALL preserves session integrity; Abort frees evp_ctx (LSan=0).
 *      - 4-thread TSan concurrency stress (0 data races, 0 leaks, fd_delta == 0).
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

#define CHECK_RET(cond, msg, rv) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return (rv); \
    } \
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

/* Simulates libhuks.z.so GenerateHuksResult (0x2f9e4..0x30174):
 * returns true iff JS receives non-null { outData: Uint8Array } (outData->size > 0). */
static bool napi_generate_huks_result_non_null(const struct HuksBlob *outData)
{
    return (outData != NULL && outData->data != NULL && outData->dataLen > 0U);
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

static int gen_aes_key(struct IHuks *h, const char *alias, uint32_t bits, uint32_t purpose,
                       uint32_t user_auth_type, uint8_t *key_out, uint32_t key_cap, uint32_t *out_len)
{
    ps_item_t items[8];
    uint32_t cnt = 0;
    items[cnt++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[cnt++] = pi_u32(HKS_TAG_KEY_SIZE, bits);
    items[cnt++] = pi_u32(HKS_TAG_PURPOSE, purpose);
    items[cnt++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
    items[cnt++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
    items[cnt++] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_NONE);
    if (user_auth_type != 0U) {
        items[cnt++] = pi_u32(HKS_TAG_USER_AUTH_TYPE, user_auth_type);
    }
    uint8_t psbuf[512];
    uint32_t pslen = build_ps(psbuf, sizeof(psbuf), items, cnt);
    struct HuksParamSet ps = { psbuf, pslen };
    struct HuksBlob ka = { (uint8_t *)alias, (uint32_t)strlen(alias) };
    struct HuksBlob ki = { NULL, 0 };
    struct HuksBlob ko = { key_out, key_cap };
    int32_t rc = h->GenerateKey(h, &ka, &ps, &ki, &ko);
    if (rc == HKS_SUCCESS && out_len) *out_len = ko.dataLen;
    return rc;
}

/* T1: Exact Aegis-crypto ohAegHuksEnc + ohAegHuksDec flow across AES-256/192/128-GCM
 * (with dummy 16 zero-byte AE_TAG on encrypt, detached 16B AE_TAG on decrypt,
 * Finish called with empty Uint8Array(0) and Finish return ignored on decrypt!). */
static void test_aegis_enc_dec_exact_flow(struct IHuks *h, bool expect_repro_bug)
{
    const uint32_t key_bits[3] = { 256U, 192U, 128U };
    const uint8_t plain_sample[] = "tencent_app_key=wx9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";
    const uint8_t aad_sample[] = "himovie-aegis-gcm-aad-v1";
    const uint8_t zero_tag[16] = { 0 };

    for (int ki = 0; ki < 3; ++ki) {
        for (int use_aad = 0; use_aad < 2; ++use_aad) {
            uint32_t bits = key_bits[ki];
            uint8_t key[2048];
            uint32_t klen = 0;
            char alias[64];
            snprintf(alias, sizeof(alias), "aegis_gcm_%u_%d", bits, use_aad);
            CHECK(gen_aes_key(h, alias, bits,
                              HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                              0U, key, sizeof(key), &klen) == HKS_SUCCESS,
                  "gen Aegis GCM key");
            struct HuksBlob kb = { key, klen };

            uint8_t iv[12] = { 0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xa9,(uint8_t)ki,(uint8_t)use_aad };
            uint32_t pt_len = (uint32_t)(sizeof(plain_sample) - 1U);

            /* --- Step A: ohAegHuksEnc (getAESGcm256CryptoOptions puts dummy zero16 AE_TAG!) --- */
            ps_item_t e_items[9];
            uint32_t ec = 0;
            e_items[ec++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
            e_items[ec++] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
            e_items[ec++] = pi_u32(HKS_TAG_KEY_SIZE, bits);
            e_items[ec++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
            e_items[ec++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
            e_items[ec++] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_NONE);
            e_items[ec++] = pi_bytes(HKS_TAG_NONCE, iv, sizeof(iv));
            e_items[ec++] = pi_bytes(HKS_TAG_AE_TAG, zero_tag, sizeof(zero_tag));
            if (use_aad) {
                e_items[ec++] = pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad_sample, sizeof(aad_sample) - 1U);
            }
            uint8_t epsb[768];
            struct HuksParamSet eps = { epsb, build_ps(epsb, sizeof(epsb), e_items, ec) };
            uint8_t hbuf[8] = {0}, tbuf[64] = {0};
            struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
            CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS && hb.dataLen == 8U,
                  "Aegis enc Init");

            uint8_t ct_plus_tag[256];
            struct HuksBlob ein = { (uint8_t *)plain_sample, pt_len };
            struct HuksBlob eout = { ct_plus_tag, sizeof(ct_plus_tag) };
            CHECK(h->Update(h, &hb, &eps, &ein, &eout) == HKS_SUCCESS, "Aegis enc Update");
            CHECK(napi_generate_huks_result_non_null(&eout) && eout.dataLen == pt_len,
                  "Aegis enc Update returns non-null exact ct chunk");

            uint8_t empty_byte = 0;
            struct HuksBlob empty_in = { &empty_byte, 0U };
            struct HuksBlob efout = { ct_plus_tag + eout.dataLen, sizeof(ct_plus_tag) - eout.dataLen };
            CHECK(h->Finish(h, &hb, &eps, &empty_in, &efout) == HKS_SUCCESS, "Aegis enc Finish");
            CHECK(napi_generate_huks_result_non_null(&efout) && efout.dataLen == 16U,
                  "Aegis enc Finish returns non-null exact 16B AE_TAG");
            uint32_t total_ct = eout.dataLen + efout.dataLen;
            CHECK(total_ct == pt_len + 16U, "Aegis enc total len == pt_len + 16");

            /* --- Step B: ohAegHuksDec (preprocessAuthParams strips trailing 16B AE_TAG!) --- */
            const uint8_t *ct_body = ct_plus_tag;
            const uint8_t *tag16 = ct_plus_tag + pt_len;
            ps_item_t d_items[9];
            uint32_t dc = 0;
            d_items[dc++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
            d_items[dc++] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
            d_items[dc++] = pi_u32(HKS_TAG_KEY_SIZE, bits);
            d_items[dc++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
            d_items[dc++] = pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM);
            d_items[dc++] = pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_NONE);
            d_items[dc++] = pi_bytes(HKS_TAG_NONCE, iv, sizeof(iv));
            d_items[dc++] = pi_bytes(HKS_TAG_AE_TAG, tag16, 16U);
            if (use_aad) {
                d_items[dc++] = pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad_sample, sizeof(aad_sample) - 1U);
            }
            uint8_t dpsb[768];
            struct HuksParamSet dps = { dpsb, build_ps(dpsb, sizeof(dpsb), d_items, dc) };
            hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
            CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "Aegis dec Init");

            uint8_t pt_out[256];
            memset(pt_out, 0xCC, sizeof(pt_out));
            struct HuksBlob din = { (uint8_t *)ct_body, pt_len };
            struct HuksBlob dout = { pt_out, sizeof(pt_out) };
            CHECK(h->Update(h, &hb, &dps, &din, &dout) == HKS_SUCCESS, "Aegis dec Update rc==0");

            if (expect_repro_bug) {
                /* On unpatched R2 bridge: Update returns HKS_SUCCESS with 0B outData -> NAPI null! */
                CHECK(!napi_generate_huks_result_non_null(&dout) && dout.dataLen == 0U,
                      "REPRO CONFIRMED: unpatched bridge returns 0B outData -> NAPI null");
                CHECK(h->Abort(h, &hb, &dps) == HKS_SUCCESS, "Aegis catch handler aborts session");
                continue;
            }

            CHECK(napi_generate_huks_result_non_null(&dout) && dout.dataLen == pt_len,
                  "FIXED: Aegis dec Update returns non-null exact pt_len");

            /* Aegis doCrypto discards Finish return value (inData = new Uint8Array()) */
            uint8_t fin_discard[64];
            struct HuksBlob dfout = { fin_discard, sizeof(fin_discard) };
            CHECK(h->Finish(h, &hb, &dps, &empty_in, &dfout) == HKS_SUCCESS,
                  "FIXED: Aegis dec Finish verifies 16B tag");
            CHECK(dfout.dataLen == 0U, "Aegis dec Finish with empty inData emits 0B");
            CHECK(memcmp(pt_out, plain_sample, pt_len) == 0,
                  "FIXED: Aegis dec Update plaintext matches original byte-for-byte");
        }
    }
    CHECK(dijun_km_active_session_count() == 0U, "no leaked Aegis sessions");
}

/* T2: Multi-chunk streaming (3 chunks up to 60KB), empty 0B payload, 12B tag, tail-in-Finish,
 * tampered tag / tampered ciphertext / tampered AAD / mid-stream AE_TAG tamper,
 * BUFFER_TOO_SMALL recovery, Abort cleanup, inline-tag compat, and auth-bound key guard. */
static void test_aegis_edge_and_security_cases(struct IHuks *h)
{
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "aegis_edge_256", 256U,
                      HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                      0U, key, sizeof(key), &klen) == HKS_SUCCESS, "gen edge key");
    struct HuksBlob kb = { key, klen };

    uint8_t iv[12] = { 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x18,0x29,0x3A,0x4B,0x5C };
    const uint8_t aad[] = "multi-chunk-aad";
    const uint8_t zero_tag[16] = { 0 };
    uint8_t empty_byte = 0;
    struct HuksBlob empty_in = { &empty_byte, 0U };

    /* 1) Multi-chunk 60128B (17 + 111 + 60000) encrypt + streaming detached-tag decrypt */
    const size_t total_len = 17U + 111U + 60000U;
    uint8_t *big_pt = (uint8_t *)malloc(total_len);
    uint8_t *big_ct = (uint8_t *)malloc(total_len + 16U);
    uint8_t *big_dec = (uint8_t *)malloc(total_len);
    CHECK(big_pt && big_ct && big_dec, "alloc multi-chunk buffers");
    for (size_t i = 0; i < total_len; ++i) big_pt[i] = (uint8_t)((i * 73U + 19U) & 0xFFU);

    ps_item_t ei[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
        pi_bytes(HKS_TAG_AE_TAG, zero_tag, 16U),
        pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, sizeof(aad) - 1U),
    };
    uint8_t psb[512], hbuf[8], tbuf[32];
    struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 7U) };
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
    CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "multi-chunk enc Init");

    const size_t chunks[3] = { 17U, 111U, 60000U };
    size_t off = 0;
    for (int c = 0; c < 3; ++c) {
        struct HuksBlob inb = { big_pt + off, (uint32_t)chunks[c] };
        struct HuksBlob outb = { big_ct + off, (uint32_t)chunks[c] };
        CHECK(h->Update(h, &hb, &eps, &inb, &outb) == HKS_SUCCESS && outb.dataLen == chunks[c],
              "multi-chunk enc Update");
        off += chunks[c];
    }
    struct HuksBlob efb = { big_ct + total_len, 16U };
    CHECK(h->Finish(h, &hb, &eps, &empty_in, &efb) == HKS_SUCCESS && efb.dataLen == 16U,
          "multi-chunk enc Finish 16B tag");

    const uint8_t *big_tag = big_ct + total_len;
    ei[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ei[5] = pi_bytes(HKS_TAG_AE_TAG, big_tag, 16U);
    uint8_t dpsb[512];
    struct HuksParamSet dps = { dpsb, build_ps(dpsb, sizeof(dpsb), ei, 7U) };

    /* 1a) Multi-chunk decrypt with BUFFER_TOO_SMALL probe before first chunk */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "multi-chunk dec Init");
    uint8_t tiny[8];
    struct HuksBlob in0 = { big_ct, 17U };
    struct HuksBlob out_small = { tiny, 8U };
    CHECK(h->Update(h, &hb, &dps, &in0, &out_small) == HKS_ERROR_BUFFER_TOO_SMALL,
          "GCM dec Update rejects too-small outData without breaking session");

    off = 0;
    for (int c = 0; c < 3; ++c) {
        struct HuksBlob inb = { big_ct + off, (uint32_t)chunks[c] };
        struct HuksBlob outb = { big_dec + off, (uint32_t)chunks[c] };
        CHECK(h->Update(h, &hb, &dps, &inb, &outb) == HKS_SUCCESS &&
              napi_generate_huks_result_non_null(&outb) && outb.dataLen == chunks[c],
              "multi-chunk dec Update streams exact chunk");
        off += chunks[c];
    }
    uint8_t df_tmp[32];
    struct HuksBlob dfb = { df_tmp, sizeof(df_tmp) };
    CHECK(h->Finish(h, &hb, &dps, &empty_in, &dfb) == HKS_SUCCESS && dfb.dataLen == 0U,
          "multi-chunk dec Finish verifies tag");
    CHECK(memcmp(big_dec, big_pt, total_len) == 0, "multi-chunk dec matches 60128B plaintext");

    /* 1b) Tail ciphertext passed in Finish (UCS style: Update(60000B) + Finish(128B)) */
    memset(big_dec, 0, total_len);
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "tail-Finish dec Init");
    struct HuksBlob uin_head = { big_ct, 60000U }, uout_head = { big_dec, 60000U };
    CHECK(h->Update(h, &hb, &dps, &uin_head, &uout_head) == HKS_SUCCESS && uout_head.dataLen == 60000U,
          "tail-Finish dec Update 60000B");
    struct HuksBlob fin_tail = { big_ct + 60000U, 128U }, fout_tail = { big_dec + 60000U, 128U };
    CHECK(h->Finish(h, &hb, &dps, &fin_tail, &fout_tail) == HKS_SUCCESS && fout_tail.dataLen == 128U,
          "tail-Finish dec Finish 128B");
    CHECK(memcmp(big_dec, big_pt, total_len) == 0, "tail-Finish dec matches 60128B plaintext");

    /* 2) Tampered AE_TAG -> Finish MUST return HKS_ERROR_VERIFICATION_FAILED (-38) */
    uint8_t bad_tag[16];
    memcpy(bad_tag, big_tag, 16U);
    bad_tag[15] ^= 0x80U;
    ei[5] = pi_bytes(HKS_TAG_AE_TAG, bad_tag, 16U);
    struct HuksParamSet bad_tps = { dpsb, build_ps(dpsb, sizeof(dpsb), ei, 7U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &bad_tps, &hb, &tb) == HKS_SUCCESS, "bad-tag Init");
    uout_head.dataLen = 60000U;
    CHECK(h->Update(h, &hb, &bad_tps, &uin_head, &uout_head) == HKS_SUCCESS && uout_head.dataLen == 60000U,
          "bad-tag Update streams");
    fout_tail.dataLen = 128U;
    CHECK(h->Finish(h, &hb, &bad_tps, &fin_tail, &fout_tail) == HKS_ERROR_VERIFICATION_FAILED,
          "bad-tag Finish MUST fail with HKS_ERROR_VERIFICATION_FAILED (-38)");

    /* 3) Tampered ciphertext byte -> Finish MUST return HKS_ERROR_VERIFICATION_FAILED (-38) */
    ei[5] = pi_bytes(HKS_TAG_AE_TAG, big_tag, 16U);
    dps.dataLen = build_ps(dpsb, sizeof(dpsb), ei, 7U);
    big_ct[42] ^= 0x01U;
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "bad-ct Init");
    uout_head.dataLen = 60000U;
    CHECK(h->Update(h, &hb, &dps, &uin_head, &uout_head) == HKS_SUCCESS, "bad-ct Update");
    fout_tail.dataLen = 128U;
    CHECK(h->Finish(h, &hb, &dps, &fin_tail, &fout_tail) == HKS_ERROR_VERIFICATION_FAILED,
          "tampered ciphertext Finish MUST fail with HKS_ERROR_VERIFICATION_FAILED (-38)");
    big_ct[42] ^= 0x01U;

    /* 4) Tampered AAD -> Finish MUST return HKS_ERROR_VERIFICATION_FAILED (-38) */
    const uint8_t bad_aad[] = "multi-chunk-XXX";
    ei[6] = pi_bytes(HKS_TAG_ASSOCIATED_DATA, bad_aad, sizeof(bad_aad) - 1U);
    struct HuksParamSet bad_aps = { dpsb, build_ps(dpsb, sizeof(dpsb), ei, 7U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &bad_aps, &hb, &tb) == HKS_SUCCESS, "bad-aad Init");
    uout_head.dataLen = 60000U;
    CHECK(h->Update(h, &hb, &bad_aps, &uin_head, &uout_head) == HKS_SUCCESS, "bad-aad Update");
    fout_tail.dataLen = 128U;
    CHECK(h->Finish(h, &hb, &bad_aps, &fin_tail, &fout_tail) == HKS_ERROR_VERIFICATION_FAILED,
          "tampered AAD Finish MUST fail with HKS_ERROR_VERIFICATION_FAILED (-38)");
    ei[6] = pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, sizeof(aad) - 1U);
    dps.dataLen = build_ps(dpsb, sizeof(dpsb), ei, 7U);

    /* 5) Mid-stream HKS_TAG_AE_TAG tamper on Update#2 and Finish rejected with INVALID_ARGUMENT */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "mid-stream tag tamper Init");
    struct HuksBlob c1 = { big_ct, 17U }, d1 = { big_dec, 17U };
    CHECK(h->Update(h, &hb, &dps, &c1, &d1) == HKS_SUCCESS && d1.dataLen == 17U, "mid-stream Update#1");
    ps_item_t t_bad[] = { pi_bytes(HKS_TAG_AE_TAG, bad_tag, 16U) };
    uint8_t tb_psb[128];
    struct HuksParamSet ps_tbad = { tb_psb, build_ps(tb_psb, sizeof(tb_psb), t_bad, 1U) };
    struct HuksBlob c2 = { big_ct + 17U, 111U }, d2 = { big_dec + 17U, 111U };
    CHECK(h->Update(h, &hb, &ps_tbad, &c2, &d2) == HKS_ERROR_INVALID_ARGUMENT,
          "mid-stream AE_TAG flip on Update#2 rejected");
    CHECK(h->Finish(h, &hb, &ps_tbad, &empty_in, &dfb) == HKS_ERROR_INVALID_ARGUMENT,
          "mid-stream AE_TAG flip on Finish rejected");
    CHECK(dijun_km_active_session_count() == 0U, "failed Finish freed session");

    /* 6) Mid-stream Abort frees streaming GCM decrypt evp_ctx (LSan verifies 0 leaks) */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "abort GCM dec Init");
    d1.dataLen = 17U;
    CHECK(h->Update(h, &hb, &dps, &c1, &d1) == HKS_SUCCESS && d1.dataLen == 17U, "abort GCM dec Update");
    CHECK(h->Abort(h, &hb, &dps) == HKS_SUCCESS, "abort GCM dec Abort");
    CHECK(dijun_km_active_session_count() == 0U, "abort freed GCM dec session");

    /* 7) Empty 0B plaintext Aegis encrypt & decrypt */
    ei[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
    ei[5] = pi_bytes(HKS_TAG_AE_TAG, zero_tag, 16U);
    eps.dataLen = build_ps(psb, sizeof(psb), ei, 7U);
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "empty-pt enc Init");
    uint8_t empty_tag[32];
    struct HuksBlob etout = { empty_tag, sizeof(empty_tag) };
    CHECK(h->Finish(h, &hb, &eps, &empty_in, &etout) == HKS_SUCCESS && etout.dataLen == 16U,
          "empty-pt enc Finish emits exact 16B tag");
    ei[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
    ei[5] = pi_bytes(HKS_TAG_AE_TAG, empty_tag, 16U);
    dps.dataLen = build_ps(dpsb, sizeof(dpsb), ei, 7U);
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "empty-pt dec Init");
    dfb.dataLen = sizeof(df_tmp);
    CHECK(h->Finish(h, &hb, &dps, &empty_in, &dfb) == HKS_SUCCESS && dfb.dataLen == 0U,
          "empty-pt dec Finish verifies 16B tag");

    /* 8) 12-byte detached GCM tag streaming decrypt + tampered 12B tag rejection */
    {
        const uint8_t m12[] = "twelve-byte-gcm-tag-stream-test";
        uint8_t ct12[64], pt12[64];
        ps_item_t e12[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_AE_TAG_LEN, 12U),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps12e = { psb, build_ps(psb, sizeof(psb), e12, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps12e, &hb, &tb) == HKS_SUCCESS, "12B-tag enc Init");
        struct HuksBlob m12b = { (uint8_t *)m12, (uint32_t)(sizeof(m12) - 1U) };
        struct HuksBlob c12b = { ct12, sizeof(ct12) };
        CHECK(h->Finish(h, &hb, &ps12e, &m12b, &c12b) == HKS_SUCCESS &&
              c12b.dataLen == m12b.dataLen + 12U, "12B-tag enc Finish");

        const uint8_t *t12 = ct12 + m12b.dataLen;
        ps_item_t d12[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_AE_TAG, t12, 12U),
        };
        struct HuksParamSet ps12d = { dpsb, build_ps(dpsb, sizeof(dpsb), d12, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps12d, &hb, &tb) == HKS_SUCCESS, "12B-tag stream dec Init");
        struct HuksBlob in12 = { ct12, m12b.dataLen }, out12 = { pt12, sizeof(pt12) };
        CHECK(h->Update(h, &hb, &ps12d, &in12, &out12) == HKS_SUCCESS && out12.dataLen == m12b.dataLen,
              "12B-tag stream dec Update emits plaintext");
        dfb.dataLen = sizeof(df_tmp);
        CHECK(h->Finish(h, &hb, &ps12d, &empty_in, &dfb) == HKS_SUCCESS &&
              memcmp(pt12, m12, m12b.dataLen) == 0, "12B-tag stream dec Finish verifies");
    }

    /* 9) Inline-tag GCM decrypt (NO HKS_TAG_AE_TAG) STILL buffers 0B in Update */
    {
        ps_item_t d_inline[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, sizeof(aad) - 1U),
        };
        struct HuksParamSet ps_in = { dpsb, build_ps(dpsb, sizeof(dpsb), d_inline, 6U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps_in, &hb, &tb) == HKS_SUCCESS, "inline-tag Init");
        struct HuksBlob i_in = { big_ct, 100U }, i_out = { big_dec, 200U };
        CHECK(h->Update(h, &hb, &ps_in, &i_in, &i_out) == HKS_SUCCESS && i_out.dataLen == 0U,
              "inline-tag GCM decrypt STILL buffers 0B in Update");
        CHECK(h->Abort(h, &hb, &ps_in) == HKS_SUCCESS, "inline-tag Abort");
    }

    /* 10) Auth-bound key with detached HKS_TAG_AE_TAG MUST NOT stream before auth */
    {
        uint8_t akey[2048];
        uint32_t aklen = 0;
        CHECK(gen_aes_key(h, "aegis_auth_256", 256U,
                          HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                          1U /* PIN */, akey, sizeof(akey), &aklen) == HKS_SUCCESS,
              "gen auth-bound GCM key");
        struct HuksBlob akb = { akey, aklen };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        int32_t irc = h->Init(h, &akb, &dps, &hb, &tb);
        if (irc == HKS_SUCCESS) {
            struct HuksBlob uout = { big_dec, 64U };
            CHECK(h->Update(h, &hb, &dps, &c1, &uout) == HKS_SUCCESS && uout.dataLen == 0U,
                  "auth-bound detached-AEAD Update MUST NOT stream unauthenticated");
            dfb.dataLen = sizeof(df_tmp);
            CHECK(h->Finish(h, &hb, &dps, &empty_in, &dfb) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
                  "auth-bound detached-AEAD Finish enforces NOT_AUTHENTICATED");
        } else {
            CHECK(irc == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED, "auth-bound Init enforces NOT_AUTHENTICATED");
        }
    }

    /* 11) Explicit HKS_TAG_AE_TAG_LEN=12 + 16B padded HKS_TAG_AE_TAG blob repeated across
     *     Init / Update#1 / Update#2 / Finish MUST succeed (matching apply_session_ae_tag_locked),
     *     while flipping any byte in 0..11 or escalating AE_TAG_LEN=16 MUST fail closed,
     *     and implicit 12B AE_TAG followed by 16B blob MUST STILL fail closed! */
    {
        const uint8_t m11[] = "0123456789abcdef0123456789abcdef";
        uint8_t ct11[64], pt11[64];
        ps_item_t e11[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_AE_TAG_LEN, 12U),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps11e = { psb, build_ps(psb, sizeof(psb), e11, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps11e, &hb, &tb) == HKS_SUCCESS, "11: 12B enc Init");
        struct HuksBlob m11b = { (uint8_t *)m11, 32U }, c11b = { ct11, sizeof(ct11) };
        CHECK(h->Finish(h, &hb, &ps11e, &m11b, &c11b) == HKS_SUCCESS && c11b.dataLen == 44U,
              "11: 12B enc Finish");

        uint8_t padded_t16[16];
        memset(padded_t16, 0xA5, sizeof(padded_t16));
        memcpy(padded_t16, ct11 + 32U, 12U);

        ps_item_t d11[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_AE_TAG_LEN, 12U),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_AE_TAG, padded_t16, 16U),
        };
        struct HuksParamSet ps11d = { dpsb, build_ps(dpsb, sizeof(dpsb), d11, 6U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        memset(pt11, 0, sizeof(pt11));
        CHECK(h->Init(h, &kb, &ps11d, &hb, &tb) == HKS_SUCCESS, "11: explicit 12B + 16B padded Init");
        struct HuksBlob ca = { ct11, 16U }, pa = { pt11, 16U };
        struct HuksBlob cb = { ct11 + 16U, 16U }, pb = { pt11 + 16U, 16U };
        CHECK(h->Update(h, &hb, &ps11d, &ca, &pa) == HKS_SUCCESS && pa.dataLen == 16U,
              "11: explicit 12B + 16B padded Update#1");
        CHECK(h->Update(h, &hb, &ps11d, &cb, &pb) == HKS_SUCCESS && pb.dataLen == 16U,
              "11: explicit 12B + 16B padded Update#2 (same ParamSet)");
        dfb.dataLen = sizeof(df_tmp);
        CHECK(h->Finish(h, &hb, &ps11d, &empty_in, &dfb) == HKS_SUCCESS && dfb.dataLen == 0U &&
              memcmp(pt11, m11, 32U) == 0,
              "11: explicit 12B + 16B padded Finish verifies and matches");

        /* Implicit 12B AE_TAG (no explicit AE_TAG_LEN) followed by 16B blob MUST still reject */
        ps_item_t d11_imp[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_AE_TAG, ct11 + 32U, 12U),
        };
        struct HuksParamSet ps11_imp = { dpsb, build_ps(dpsb, sizeof(dpsb), d11_imp, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps11_imp, &hb, &tb) == HKS_SUCCESS, "11b: implicit 12B Init");
        pa.dataLen = 16U;
        CHECK(h->Update(h, &hb, &ps11_imp, &ca, &pa) == HKS_SUCCESS && pa.dataLen == 16U,
              "11b: implicit 12B Update#1");
        ps_item_t d11_grow[] = { pi_bytes(HKS_TAG_AE_TAG, padded_t16, 16U) };
        uint8_t grow_psb[128];
        struct HuksParamSet ps11_grow = { grow_psb, build_ps(grow_psb, sizeof(grow_psb), d11_grow, 1U) };
        pb.dataLen = 16U;
        CHECK(h->Update(h, &hb, &ps11_grow, &cb, &pb) == HKS_ERROR_INVALID_ARGUMENT,
              "11b: implicit 12B -> 16B blob mid-stream rejected");
        CHECK(h->Abort(h, &hb, &ps11_imp) == HKS_SUCCESS, "11b: Abort");
    }

    /* 12) 16-byte valid GCM nonce streaming decrypt + interleaved 0B Updates + 0B Finish bad-tag */
    {
        uint8_t iv16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        const uint8_t m12n[] = "sixteen-byte-gcm-nonce-stream-ok";
        uint8_t ct16[64], pt16[64];
        ps_item_t e16n[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv16, 16U),
        };
        struct HuksParamSet ps16e = { psb, build_ps(psb, sizeof(psb), e16n, 4U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps16e, &hb, &tb) == HKS_SUCCESS, "12: 16B-nonce enc Init");
        struct HuksBlob mb = { (uint8_t *)m12n, 32U }, cb16 = { ct16, sizeof(ct16) };
        CHECK(h->Finish(h, &hb, &ps16e, &mb, &cb16) == HKS_SUCCESS && cb16.dataLen == 48U,
              "12: 16B-nonce enc Finish");

        ps_item_t d16n[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv16, 16U),
            pi_bytes(HKS_TAG_AE_TAG, ct16 + 32U, 16U),
        };
        struct HuksParamSet ps16d = { dpsb, build_ps(dpsb, sizeof(dpsb), d16n, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        memset(pt16, 0, sizeof(pt16));
        CHECK(h->Init(h, &kb, &ps16d, &hb, &tb) == HKS_SUCCESS, "12: 16B-nonce dec Init");
        struct HuksBlob o0 = { pt16, 16U };
        CHECK(h->Update(h, &hb, &ps16d, &empty_in, &o0) == HKS_SUCCESS && o0.dataLen == 0U,
              "12: leading 0B Update stays clean");
        struct HuksBlob c16_a = { ct16, 16U }, p16_a = { pt16, 16U };
        CHECK(h->Update(h, &hb, &ps16d, &c16_a, &p16_a) == HKS_SUCCESS && p16_a.dataLen == 16U,
              "12: 16B-nonce Update#1 streams 16B");
        struct HuksBlob o1 = { pt16 + 16U, 16U };
        CHECK(h->Update(h, &hb, &ps16d, &empty_in, &o1) == HKS_SUCCESS && o1.dataLen == 0U,
              "12: mid-stream 0B Update stays clean");
        struct HuksBlob c16_b = { ct16 + 16U, 16U }, p16_b = { pt16 + 16U, 16U };
        CHECK(h->Finish(h, &hb, &ps16d, &c16_b, &p16_b) == HKS_SUCCESS && p16_b.dataLen == 16U &&
              memcmp(pt16, m12n, 32U) == 0,
              "12: 16B-nonce Finish tail 16B matches");

        /* 0B Finish-only with tampered tag -> HKS_ERROR_VERIFICATION_FAILED (-38) */
        uint8_t bad16[16];
        memcpy(bad16, ct16 + 32U, 16U);
        bad16[0] ^= 0xFFU;
        d16n[4] = pi_bytes(HKS_TAG_AE_TAG, bad16, 16U);
        ps16d.dataLen = build_ps(dpsb, sizeof(dpsb), d16n, 5U);
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps16d, &hb, &tb) == HKS_SUCCESS, "12b: 0B bad-tag Init");
        dfb.dataLen = sizeof(df_tmp);
        CHECK(h->Finish(h, &hb, &ps16d, &empty_in, &dfb) == HKS_ERROR_VERIFICATION_FAILED,
              "12b: 0B Finish-only tampered tag fails with -38");
    }

    free(big_pt);
    free(big_ct);
    free(big_dec);
    CHECK(dijun_km_active_session_count() == 0U, "no leaked edge sessions");
}

typedef struct {
    struct IHuks *h;
    const uint8_t *key;
    uint32_t klen;
    int tid;
} tsan_arg_t;

static void *tsan_aegis_worker(void *arg)
{
    tsan_arg_t *wa = (tsan_arg_t *)arg;
    struct HuksBlob kb = { (uint8_t *)wa->key, wa->klen };
    const uint8_t zero_tag[16] = { 0 };
    uint8_t empty_byte = 0;
    struct HuksBlob empty_in = { &empty_byte, 0U };

    for (int i = 0; i < 32; ++i) {
        uint8_t iv[12], plain[96], ct[128], pt[128], psb[512], hbuf[8], tbuf[32], ftmp[32];
        memset(iv, (int)(wa->tid * 31 + i + 1), sizeof(iv));
        for (size_t b = 0; b < sizeof(plain); ++b) plain[b] = (uint8_t)(b ^ wa->tid ^ i);

        ps_item_t ei[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_AE_TAG, zero_tag, 16U),
        };
        struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 6U) };
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
        CHECK_RET(wa->h->Init(wa->h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "tsan enc Init", (void *)1);
        struct HuksBlob uin = { plain, 96U }, uout = { ct, 96U };
        CHECK_RET(wa->h->Update(wa->h, &hb, &eps, &uin, &uout) == HKS_SUCCESS && uout.dataLen == 96U,
                  "tsan enc Update", (void *)2);
        struct HuksBlob fout = { ct + 96U, 16U };
        CHECK_RET(wa->h->Finish(wa->h, &hb, &eps, &empty_in, &fout) == HKS_SUCCESS && fout.dataLen == 16U,
                  "tsan enc Finish", (void *)3);

        ei[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        ei[5] = pi_bytes(HKS_TAG_AE_TAG, ct + 96U, 16U);
        struct HuksParamSet dps = { psb, build_ps(psb, sizeof(psb), ei, 6U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK_RET(wa->h->Init(wa->h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "tsan dec Init", (void *)4);
        struct HuksBlob din1 = { ct, 40U }, dout1 = { pt, 40U };
        CHECK_RET(wa->h->Update(wa->h, &hb, &dps, &din1, &dout1) == HKS_SUCCESS && dout1.dataLen == 40U,
                  "tsan dec Update#1", (void *)5);
        struct HuksBlob din2 = { ct + 40U, 56U }, dout2 = { pt + 40U, 56U };
        CHECK_RET(wa->h->Update(wa->h, &hb, &dps, &din2, &dout2) == HKS_SUCCESS && dout2.dataLen == 56U,
                  "tsan dec Update#2", (void *)6);
        struct HuksBlob dfout = { ftmp, sizeof(ftmp) };
        CHECK_RET(wa->h->Finish(wa->h, &hb, &dps, &empty_in, &dfout) == HKS_SUCCESS && dfout.dataLen == 0U,
                  "tsan dec Finish", (void *)7);
        CHECK_RET(memcmp(pt, plain, 96U) == 0, "tsan round-trip mismatch", (void *)8);

        /* Tampered tag rejection under concurrency */
        ct[111] ^= 0x55U;
        ei[5] = pi_bytes(HKS_TAG_AE_TAG, ct + 96U, 16U);
        dps.dataLen = build_ps(psb, sizeof(psb), ei, 6U);
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK_RET(wa->h->Init(wa->h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "tsan bad Init", (void *)9);
        dout1.dataLen = 40U;
        CHECK_RET(wa->h->Update(wa->h, &hb, &dps, &din1, &dout1) == HKS_SUCCESS, "tsan bad Update", (void *)10);
        dfout.dataLen = sizeof(ftmp);
        CHECK_RET(wa->h->Finish(wa->h, &hb, &dps, &empty_in, &dfout) == HKS_ERROR_VERIFICATION_FAILED,
                  "tsan bad Finish verify fail", (void *)11);
    }
    return NULL;
}

static void test_tsan_aegis_concurrent(struct IHuks *h)
{
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "aegis_tsan_256", 256U,
                      HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                      0U, key, sizeof(key), &klen) == HKS_SUCCESS, "gen tsan Aegis key");
    pthread_t th[4];
    tsan_arg_t wa[4];
    for (int i = 0; i < 4; ++i) {
        wa[i].h = h; wa[i].key = key; wa[i].klen = klen; wa[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, tsan_aegis_worker, &wa[i]) == 0, "spawn tsan Aegis worker");
    }
    for (int i = 0; i < 4; ++i) {
        void *rv = NULL;
        CHECK(pthread_join(th[i], &rv) == 0 && rv == NULL, "tsan Aegis worker ok");
    }
    CHECK(dijun_km_active_session_count() == 0U, "no leaked TSan Aegis sessions");
}

/* ---------------- Minimal OpenSSL AES-256-GCM KeyMint V3 Mock ---------------- */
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
static bool mock_gk1_online(void) { return false; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockMiTEEKeyMint3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunMod10cTest");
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

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t len) { (void)kb; (void)len; return KM3_OK; }

static int32_t mock_km3_begin(int32_t purpose, const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *auth_token, km3_op_t **out_op,
                              int64_t *out_challenge, uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!key_blob || key_blob_len != 32U || !out_op) return KM3_ERR_INVALID_ARG;
    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    op->purpose = purpose;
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

int main(int argc, char **argv)
{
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
        test_aegis_enc_dec_exact_flow(h, repro_unpatched);
        if (!repro_unpatched) {
            test_aegis_edge_and_security_cases(h);
            test_tsan_aegis_concurrent(h);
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
    printf("TEST_MOD10C_HUKS_AEGIS(%s): passed=%d failed=%d fd_delta=%d\n",
           repro_unpatched ? "REPRO_UNPATCHED" : "FIXED", g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
