/* SPDX-License-Identifier: Apache-2.0
 * huks_hdi_service_1_2.c — Pure OHOS musl /vendor/lib64/passthrough/libhuks_hdi_service_1.2.z.so
 * Exact 240-byte (30-slot) struct IHuks passthrough table verified against .115 disassembly:
 *   +0xc0 (slot 24, v1.1 GetVersion) AND +0xe8 (slot 29, v1.2 GetVersion) BOTH write (1, 2).
 *   Converts IDL HuksBlob {data, dataLen} <-> Engine HksBlob {size, data}.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sec_fp_proto.h"

#include <stdlib.h>
#include <string.h>

/* Declarations of libhuks_ca_hdi.z.so @@1.0 functions */
extern int32_t HuksHdiModuleInit(void);
extern int32_t HuksHdiModuleDestroy(void);
extern int32_t HuksHdiGenerateKey(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiImportKey(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiImportWrappedKey(const struct HksBlob *, const struct HksBlob *, const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
extern int32_t HuksHdiExportPublicKey(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
extern int32_t HuksHdiGetKeyProperties(const struct HksParamSet *, const struct HksBlob *);
extern int32_t HuksHdiInit(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiUpdate(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiFinish(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiAbort(const struct HksBlob *, const struct HksParamSet *);
extern int32_t HuksHdiAttestKey(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
extern int32_t HuksHdiGenerateRandom(const struct HksParamSet *, struct HksBlob *);
extern int32_t HuksHdiSign(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiVerify(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, const struct HksBlob *);
extern int32_t HuksHdiEncrypt(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiDecrypt(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiAgreeKey(const struct HksParamSet *, const struct HksBlob *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiDeriveKey(const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiMac(const struct HksBlob *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);
extern int32_t HuksHdiUpgradeKey(const struct HksBlob *, const struct HksParamSet *, struct HksBlob *);
extern int32_t HuksHdiGetErrorInfo(struct HksBlob *);
extern int32_t HuksHdiGetStatInfo(struct HksBlob *);
extern int32_t HuksHdiEncapsulate(const struct HksParamSet *, const struct HksParamSet *, struct HksEncapsulationResult *);
extern int32_t HuksHdiDecapsulate(const struct HksParamSet *, const struct HksParamSet *, const struct HksBlob *, struct HksBlob *);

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
    int32_t (*AgreeKey)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksBlob *privateKey, const struct HuksBlob *peerPublicKey, struct HuksBlob *agreedKey);
    int32_t (*DeriveKey)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksBlob *kdfKey, struct HuksBlob *derivedKey);
    int32_t (*Mac)(struct IHuks *self, const struct HuksBlob *key, const struct HuksParamSet *paramSet, const struct HuksBlob *srcData, struct HuksBlob *mac);
    int32_t (*UpgradeKey)(struct IHuks *self, const struct HuksBlob *oldKey, const struct HuksParamSet *paramSet, struct HuksBlob *newKey);
    int32_t (*ExportChipsetPlatformPublicKey)(struct IHuks *self, const struct HuksBlob *salt, int32_t scene, struct HuksBlob *publicKey);
    int32_t (*GetErrorInfo)(struct IHuks *self, struct HuksBlob *errorInfo);
    int32_t (*GetStatInfo)(struct IHuks *self, struct HuksBlob *statInfo);
    int32_t (*GetVersionV1_1)(struct IHuks *self, uint32_t *majorVer, uint32_t *minorVer); /* +0xc0 */
    int32_t (*Encapsulate)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksParamSet *sharedKeyParamSet, struct HuksEncapsulationResult *encapResult);
    int32_t (*Decapsulate)(struct IHuks *self, const struct HuksParamSet *paramSet, const struct HuksParamSet *sharedKeyParamSet, const struct HuksBlob *encapsData, struct HuksBlob *sharedSecret);
    void    *reserved27; /* +0xd8 */
    void    *reserved28; /* +0xe0 */
    int32_t (*GetVersionV1_2)(struct IHuks *self, uint32_t *majorVer, uint32_t *minorVer); /* +0xe8 */
};

DIJUN_STATIC_ASSERT(sizeof(struct IHuks) == 240, "IHuks must be exactly 240 bytes (30 slots)");
DIJUN_STATIC_ASSERT(offsetof(struct IHuks, GetVersionV1_1) == 0xc0, "v1.1 GetVersion must be at +0xc0");
DIJUN_STATIC_ASSERT(offsetof(struct IHuks, GetVersionV1_2) == 0xe8, "v1.2 GetVersion must be at +0xe8");

static inline const struct HksParamSet *unwrap_ps(const struct HuksParamSet *p)
{
    if (!p || !p->data || p->dataLen < 8) return NULL;
    return (const struct HksParamSet *)(const void *)p->data;
}

static inline struct HksBlob to_hks(const struct HuksBlob *b)
{
    struct HksBlob r = {0, NULL};
    if (b) { r.size = b->dataLen; r.data = b->data; }
    return r;
}

static inline void sync_out(struct HuksBlob *dst, const struct HksBlob *src)
{
    if (dst) { dst->data = src->data; dst->dataLen = src->size; }
}

static int32_t s_ModuleInit(struct IHuks *self) { (void)self; return HuksHdiModuleInit(); }
static int32_t s_ModuleDestroy(struct IHuks *self) { (void)self; return HuksHdiModuleDestroy(); }

static int32_t s_GenerateKey(struct IHuks *self, const struct HuksBlob *a, const struct HuksParamSet *ps, const struct HuksBlob *in, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob ha = to_hks(a), hin = to_hks(in), hout = to_hks(out);
    int32_t rc = HuksHdiGenerateKey(a ? &ha : NULL, unwrap_ps(ps), in ? &hin : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_ImportKey(struct IHuks *self, const struct HuksBlob *a, const struct HuksBlob *k, const struct HuksParamSet *ps, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob ha = to_hks(a), hk = to_hks(k), hout = to_hks(out);
    int32_t rc = HuksHdiImportKey(a ? &ha : NULL, unwrap_ps(ps), k ? &hk : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_ImportWrappedKey(struct IHuks *self, const struct HuksBlob *wa, const struct HuksBlob *k, const struct HuksBlob *wd, const struct HuksParamSet *ps, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hwa = to_hks(wa), hk = to_hks(k), hwd = to_hks(wd), hout = to_hks(out);
    int32_t rc = HuksHdiImportWrappedKey(wa ? &hwa : NULL, k ? &hk : NULL, wd ? &hwd : NULL, unwrap_ps(ps), out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_ExportPublicKey(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hout = to_hks(out);
    int32_t rc = HuksHdiExportPublicKey(k ? &hk : NULL, unwrap_ps(ps), out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_Init(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, struct HuksBlob *h, struct HuksBlob *tok)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hh = to_hks(h), htok = to_hks(tok);
    int32_t rc = HuksHdiInit(k ? &hk : NULL, unwrap_ps(ps), h ? &hh : NULL, tok ? &htok : NULL);
    sync_out(h, &hh);
    sync_out(tok, &htok);
    return rc;
}

static int32_t s_Update(struct IHuks *self, const struct HuksBlob *h, const struct HuksParamSet *ps, const struct HuksBlob *in, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hh = to_hks(h), hin = to_hks(in), hout = to_hks(out);
    int32_t rc = HuksHdiUpdate(h ? &hh : NULL, unwrap_ps(ps), in ? &hin : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_Finish(struct IHuks *self, const struct HuksBlob *h, const struct HuksParamSet *ps, const struct HuksBlob *in, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hh = to_hks(h), hin = to_hks(in), hout = to_hks(out);
    int32_t rc = HuksHdiFinish(h ? &hh : NULL, unwrap_ps(ps), in ? &hin : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_Abort(struct IHuks *self, const struct HuksBlob *h, const struct HuksParamSet *ps)
{
    (void)self;
    struct HksBlob hh = to_hks(h);
    return HuksHdiAbort(h ? &hh : NULL, unwrap_ps(ps));
}

static int32_t s_CheckKeyValidity(struct IHuks *self, const struct HuksParamSet *ps, const struct HuksBlob *k)
{
    (void)self;
    struct HksBlob hk = to_hks(k);
    return HuksHdiGetKeyProperties(unwrap_ps(ps), k ? &hk : NULL);
}

static int32_t s_AttestKey(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, struct HuksBlob *cc)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hcc = to_hks(cc);
    int32_t rc = HuksHdiAttestKey(k ? &hk : NULL, unwrap_ps(ps), cc ? &hcc : NULL);
    sync_out(cc, &hcc);
    return rc;
}

static int32_t s_GenerateRandom(struct IHuks *self, const struct HuksParamSet *ps, struct HuksBlob *rnd)
{
    (void)self;
    struct HksBlob hr = to_hks(rnd);
    int32_t rc = HuksHdiGenerateRandom(unwrap_ps(ps), rnd ? &hr : NULL);
    sync_out(rnd, &hr);
    return rc;
}

static int32_t s_Sign(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, const struct HuksBlob *src, struct HuksBlob *sig)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hsrc = to_hks(src), hsig = to_hks(sig);
    int32_t rc = HuksHdiSign(k ? &hk : NULL, unwrap_ps(ps), src ? &hsrc : NULL, sig ? &hsig : NULL);
    sync_out(sig, &hsig);
    return rc;
}

static int32_t s_Verify(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, const struct HuksBlob *src, const struct HuksBlob *sig)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hsrc = to_hks(src), hsig = to_hks(sig);
    return HuksHdiVerify(k ? &hk : NULL, unwrap_ps(ps), src ? &hsrc : NULL, sig ? &hsig : NULL);
}

static int32_t s_Encrypt(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, const struct HuksBlob *pt, struct HuksBlob *ct)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hpt = to_hks(pt), hct = to_hks(ct);
    int32_t rc = HuksHdiEncrypt(k ? &hk : NULL, unwrap_ps(ps), pt ? &hpt : NULL, ct ? &hct : NULL);
    sync_out(ct, &hct);
    return rc;
}

static int32_t s_Decrypt(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, const struct HuksBlob *ct, struct HuksBlob *pt)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hct = to_hks(ct), hpt = to_hks(pt);
    int32_t rc = HuksHdiDecrypt(k ? &hk : NULL, unwrap_ps(ps), ct ? &hct : NULL, pt ? &hpt : NULL);
    sync_out(pt, &hpt);
    return rc;
}

static int32_t s_AgreeKey(struct IHuks *self, const struct HuksParamSet *ps, const struct HuksBlob *priv, const struct HuksBlob *pub, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hpriv = to_hks(priv), hpub = to_hks(pub), hout = to_hks(out);
    int32_t rc = HuksHdiAgreeKey(unwrap_ps(ps), priv ? &hpriv : NULL, pub ? &hpub : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_DeriveKey(struct IHuks *self, const struct HuksParamSet *ps, const struct HuksBlob *kdf, struct HuksBlob *out)
{
    (void)self;
    struct HksBlob hkdf = to_hks(kdf), hout = to_hks(out);
    int32_t rc = HuksHdiDeriveKey(unwrap_ps(ps), kdf ? &hkdf : NULL, out ? &hout : NULL);
    sync_out(out, &hout);
    return rc;
}

static int32_t s_Mac(struct IHuks *self, const struct HuksBlob *k, const struct HuksParamSet *ps, const struct HuksBlob *src, struct HuksBlob *mac)
{
    (void)self;
    struct HksBlob hk = to_hks(k), hsrc = to_hks(src), hmac = to_hks(mac);
    int32_t rc = HuksHdiMac(k ? &hk : NULL, unwrap_ps(ps), src ? &hsrc : NULL, mac ? &hmac : NULL);
    sync_out(mac, &hmac);
    return rc;
}

static int32_t s_UpgradeKey(struct IHuks *self, const struct HuksBlob *oldk, const struct HuksParamSet *ps, struct HuksBlob *newk)
{
    (void)self;
    struct HksBlob ho = to_hks(oldk), hn = to_hks(newk);
    int32_t rc = HuksHdiUpgradeKey(oldk ? &ho : NULL, unwrap_ps(ps), newk ? &hn : NULL);
    sync_out(newk, &hn);
    return rc;
}

static int32_t s_ExportChipsetPub(struct IHuks *self, const struct HuksBlob *salt, int32_t scene, struct HuksBlob *pub)
{
    (void)self; (void)salt; (void)scene; (void)pub;
    return HKS_ERROR_NOT_SUPPORTED;
}

static int32_t s_GetErrorInfo(struct IHuks *self, struct HuksBlob *err)
{
    (void)self;
    struct HksBlob he = to_hks(err);
    int32_t rc = HuksHdiGetErrorInfo(err ? &he : NULL);
    sync_out(err, &he);
    return rc;
}

static int32_t s_GetStatInfo(struct IHuks *self, struct HuksBlob *st)
{
    (void)self;
    struct HksBlob hs = to_hks(st);
    int32_t rc = HuksHdiGetStatInfo(st ? &hs : NULL);
    sync_out(st, &hs);
    return rc;
}

static int32_t s_GetVersion(struct IHuks *self, uint32_t *majorVer, uint32_t *minorVer)
{
    (void)self;
    if (!majorVer || !minorVer) return HKS_ERROR_NULL_POINTER;
    *majorVer = 1u;
    *minorVer = 2u;
    return 0;
}

static int32_t s_Encapsulate(struct IHuks *self, const struct HuksParamSet *ps, const struct HuksParamSet *sps, struct HuksEncapsulationResult *res)
{
    (void)self;
    struct HksEncapsulationResult hr;
    memset(&hr, 0, sizeof(hr));
    if (res) {
        hr.encapsulatedData = to_hks(&res->encapsulatedData);
        hr.sharedSecret     = to_hks(&res->sharedSecret);
    }
    int32_t rc = HuksHdiEncapsulate(unwrap_ps(ps), unwrap_ps(sps), res ? &hr : NULL);
    if (res) {
        sync_out(&res->encapsulatedData, &hr.encapsulatedData);
        sync_out(&res->sharedSecret, &hr.sharedSecret);
    }
    return rc;
}

static int32_t s_Decapsulate(struct IHuks *self, const struct HuksParamSet *ps, const struct HuksParamSet *sps, const struct HuksBlob *ed, struct HuksBlob *ss)
{
    (void)self;
    struct HksBlob hed = to_hks(ed), hss = to_hks(ss);
    int32_t rc = HuksHdiDecapsulate(unwrap_ps(ps), unwrap_ps(sps), ed ? &hed : NULL, ss ? &hss : NULL);
    sync_out(ss, &hss);
    return rc;
}

__attribute__((visibility("default")))
struct IHuks *HuksImplGetInstance(void)
{
    struct IHuks *inst = (struct IHuks *)calloc(1, sizeof(struct IHuks));
    if (!inst) {
        return NULL;
    }
    inst->ModuleInit                     = s_ModuleInit;
    inst->ModuleDestroy                  = s_ModuleDestroy;
    inst->GenerateKey                    = s_GenerateKey;
    inst->ImportKey                      = s_ImportKey;
    inst->ImportWrappedKey               = s_ImportWrappedKey;
    inst->ExportPublicKey                = s_ExportPublicKey;
    inst->Init                           = s_Init;
    inst->Update                         = s_Update;
    inst->Finish                         = s_Finish;
    inst->Abort                          = s_Abort;
    inst->CheckKeyValidity               = s_CheckKeyValidity;
    inst->AttestKey                      = s_AttestKey;
    inst->GenerateRandom                 = s_GenerateRandom;
    inst->Sign                           = s_Sign;
    inst->Verify                         = s_Verify;
    inst->Encrypt                        = s_Encrypt;
    inst->Decrypt                        = s_Decrypt;
    inst->AgreeKey                       = s_AgreeKey;
    inst->DeriveKey                      = s_DeriveKey;
    inst->Mac                            = s_Mac;
    inst->UpgradeKey                     = s_UpgradeKey;
    inst->ExportChipsetPlatformPublicKey = s_ExportChipsetPub;
    inst->GetErrorInfo                   = s_GetErrorInfo;
    inst->GetStatInfo                    = s_GetStatInfo;
    inst->GetVersionV1_1                 = s_GetVersion;
    inst->Encapsulate                    = s_Encapsulate;
    inst->Decapsulate                    = s_Decapsulate;
    inst->GetVersionV1_2                 = s_GetVersion;
    return inst;
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}

__attribute__((visibility("default")))
void HuksImplRelease(struct IHuks *instance)
{
    if (instance) {
        free(instance);
    }
}
