/* SPDX-License-Identifier: Apache-2.0
 * crypto_dyn.c — Hardware-backed MiTEE KeyMint V3 Crypto Engine for dijun Sidecar
 *
 * Security & Compatibility Contracts:
 *   - ZERO REE software master keys, ZERO software seed files, ZERO self-signed CA certs.
 *   - Fail-closed (-11 HKS_ERROR_HARDWARE_FAILURE) whenever IKeyMintDevice/default is offline.
 *   - Root sealing key (<state_dir>/hw_wrap.km3blob) generated and executed inside MiTEE TEE.
 *   - Asymmetric keys (ECC/RSA) generated directly in MiTEE TEE (DIJUN_MTHW_KIND_DIRECT_KM3)
 *     with hardware attestation chains returned verbatim (must be 4 certs).
 *   - Symmetric/derived keys sealed inside MiTEE TEE via hw_wrap.km3blob
 *     (DIJUN_MTHW_KIND_KM3_WRAPPED), preserving OHOS storage_daemon 64B nonce,
 *     asset_service 4B padding + 12B auto_nonce, detached AE_TAG, and 352B outer handles.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "crypto_dyn.h"
#include "../common/aidl_km3_gk_client.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct evp_md_st          OSSL_MD;
typedef struct evp_cipher_st      OSSL_CIPHER;
typedef struct evp_cipher_ctx_st  OSSL_CIPHER_CTX;
typedef struct evp_md_ctx_st      OSSL_MD_CTX;
typedef struct evp_pkey_st        OSSL_PKEY;
typedef struct evp_pkey_ctx_st    OSSL_PKEY_CTX;
typedef struct bignum_st          OSSL_BIGNUM;
typedef struct rsa_st             OSSL_RSA;
typedef struct ec_key_st          OSSL_EC_KEY;
typedef struct ec_group_st        OSSL_EC_GROUP;
typedef struct ec_point_st        OSSL_EC_POINT;
typedef struct x509_st            OSSL_X509;

#define OSSL_CTRL_GCM_SET_IVLEN   9
#define OSSL_CTRL_GCM_GET_TAG     16
#define OSSL_CTRL_GCM_SET_TAG     17

#define OSSL_EVP_PKEY_RSA         6
#define OSSL_EVP_PKEY_EC          408

#define OSSL_NID_P256             415
#define OSSL_NID_P384             715
#define OSSL_NID_P521             716

#define OSSL_RSA_PKCS1_PADDING    1
#define OSSL_RSA_NO_PADDING       3
#define OSSL_RSA_OAEP_PADDING     4
#define OSSL_RSA_PSS_PADDING      6

struct crypto_vtable {
    void *handle;
    int (*RAND_bytes)(uint8_t *buf, size_t num);
    const OSSL_MD *(*EVP_sha1)(void);
    const OSSL_MD *(*EVP_sha224)(void);
    const OSSL_MD *(*EVP_sha256)(void);
    const OSSL_MD *(*EVP_sha384)(void);
    const OSSL_MD *(*EVP_sha512)(void);

    const OSSL_CIPHER *(*EVP_aes_128_ecb)(void);
    const OSSL_CIPHER *(*EVP_aes_256_ecb)(void);
    const OSSL_CIPHER *(*EVP_aes_128_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_192_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_256_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_128_ctr)(void);
    const OSSL_CIPHER *(*EVP_aes_256_ctr)(void);
    const OSSL_CIPHER *(*EVP_aes_128_gcm)(void);
    const OSSL_CIPHER *(*EVP_aes_192_gcm)(void);
    const OSSL_CIPHER *(*EVP_aes_256_gcm)(void);

    OSSL_CIPHER_CTX *(*EVP_CIPHER_CTX_new)(void);
    void (*EVP_CIPHER_CTX_free)(OSSL_CIPHER_CTX *ctx);
    int (*EVP_EncryptInit_ex)(OSSL_CIPHER_CTX *ctx, const OSSL_CIPHER *t, void *impl, const uint8_t *k, const uint8_t *iv);
    int (*EVP_EncryptUpdate)(OSSL_CIPHER_CTX *ctx, uint8_t *out, int *outl, const uint8_t *in, int inl);
    int (*EVP_EncryptFinal_ex)(OSSL_CIPHER_CTX *ctx, uint8_t *out, int *outl);
    int (*EVP_DecryptInit_ex)(OSSL_CIPHER_CTX *ctx, const OSSL_CIPHER *t, void *impl, const uint8_t *k, const uint8_t *iv);
    int (*EVP_DecryptUpdate)(OSSL_CIPHER_CTX *ctx, uint8_t *out, int *outl, const uint8_t *in, int inl);
    int (*EVP_DecryptFinal_ex)(OSSL_CIPHER_CTX *ctx, uint8_t *out, int *outl);
    int (*EVP_CIPHER_CTX_ctrl)(OSSL_CIPHER_CTX *ctx, int type, int arg, void *ptr);
    int (*EVP_CIPHER_CTX_set_padding)(OSSL_CIPHER_CTX *ctx, int pad);

    uint8_t *(*HMAC)(const OSSL_MD *md, const void *key, int key_len, const uint8_t *d, size_t n, uint8_t *md_out, unsigned int *md_len);
    int (*PKCS5_PBKDF2_HMAC)(const char *pass, int passlen, const uint8_t *salt, int saltlen, int iter, const OSSL_MD *digest, int keylen, uint8_t *out);

    OSSL_PKEY_CTX *(*EVP_PKEY_CTX_new_id)(int id, void *e);
    OSSL_PKEY_CTX *(*EVP_PKEY_CTX_new)(OSSL_PKEY *pkey, void *e);
    void (*EVP_PKEY_CTX_free)(OSSL_PKEY_CTX *ctx);
    int (*EVP_PKEY_keygen_init)(OSSL_PKEY_CTX *ctx);
    int (*EVP_PKEY_keygen)(OSSL_PKEY_CTX *ctx, OSSL_PKEY **ppkey);
    int (*EVP_PKEY_CTX_set_ec_paramgen_curve_nid)(OSSL_PKEY_CTX *ctx, int nid);
    int (*EVP_PKEY_CTX_set_rsa_keygen_bits)(OSSL_PKEY_CTX *ctx, int bits);
    void (*EVP_PKEY_free)(OSSL_PKEY *pkey);

    int (*i2d_PUBKEY)(const OSSL_PKEY *a, uint8_t **pp);
    OSSL_PKEY *(*d2i_PUBKEY)(OSSL_PKEY **a, const uint8_t **pp, long length);
    int (*i2d_PrivateKey)(const OSSL_PKEY *a, uint8_t **pp);
    OSSL_PKEY *(*d2i_PrivateKey)(int type, OSSL_PKEY **a, const uint8_t **pp, long length);
    OSSL_PKEY *(*EVP_PKEY_new)(void);
    const OSSL_RSA *(*EVP_PKEY_get0_RSA)(const OSSL_PKEY *pkey);
    int (*EVP_PKEY_set1_RSA)(OSSL_PKEY *pkey, OSSL_RSA *key);
    OSSL_RSA *(*RSA_new)(void);
    void (*RSA_free)(OSSL_RSA *r);
    void (*RSA_get0_key)(const OSSL_RSA *r, const OSSL_BIGNUM **n, const OSSL_BIGNUM **e, const OSSL_BIGNUM **d);
    int (*RSA_set0_key)(OSSL_RSA *r, OSSL_BIGNUM *n, OSSL_BIGNUM *e, OSSL_BIGNUM *d);
    const OSSL_EC_KEY *(*EVP_PKEY_get0_EC_KEY)(const OSSL_PKEY *pkey);
    int (*EVP_PKEY_set1_EC_KEY)(OSSL_PKEY *pkey, OSSL_EC_KEY *key);
    OSSL_EC_KEY *(*EC_KEY_new_by_curve_name)(int nid);
    void (*EC_KEY_free)(OSSL_EC_KEY *key);
    const OSSL_EC_GROUP *(*EC_KEY_get0_group)(const OSSL_EC_KEY *key);
    const OSSL_EC_POINT *(*EC_KEY_get0_public_key)(const OSSL_EC_KEY *key);
    int (*EC_GROUP_get_degree)(const OSSL_EC_GROUP *group);
    int (*EC_POINT_get_affine_coordinates)(const OSSL_EC_GROUP *group, const OSSL_EC_POINT *p,
                                           OSSL_BIGNUM *x, OSSL_BIGNUM *y, void *ctx);
    int (*EC_KEY_set_public_key_affine_coordinates)(OSSL_EC_KEY *key, OSSL_BIGNUM *x, OSSL_BIGNUM *y);
    int (*EC_KEY_set_private_key)(OSSL_EC_KEY *key, const OSSL_BIGNUM *prv);

    OSSL_BIGNUM *(*BN_new)(void);
    void (*BN_free)(OSSL_BIGNUM *a);
    int (*BN_num_bits)(const OSSL_BIGNUM *a);
    OSSL_BIGNUM *(*BN_bin2bn)(const uint8_t *s, int len, OSSL_BIGNUM *ret);
    int (*BN_bn2binpad)(const OSSL_BIGNUM *a, uint8_t *to, int tolen);

    OSSL_MD_CTX *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(OSSL_MD_CTX *ctx);
    int (*EVP_DigestInit_ex)(OSSL_MD_CTX *ctx, const OSSL_MD *type, void *impl);
    int (*EVP_DigestUpdate)(OSSL_MD_CTX *ctx, const void *d, size_t cnt);
    int (*EVP_DigestFinal_ex)(OSSL_MD_CTX *ctx, uint8_t *md, unsigned int *s);
    int (*EVP_DigestSignInit)(OSSL_MD_CTX *ctx, OSSL_PKEY_CTX **pctx, const OSSL_MD *type, void *e, OSSL_PKEY *pkey);
    int (*EVP_DigestSignUpdate)(OSSL_MD_CTX *ctx, const void *d, size_t cnt);
    int (*EVP_DigestSignFinal)(OSSL_MD_CTX *ctx, uint8_t *sig, size_t *siglen);
    int (*EVP_DigestVerifyInit)(OSSL_MD_CTX *ctx, OSSL_PKEY_CTX **pctx, const OSSL_MD *type, void *e, OSSL_PKEY *pkey);
    int (*EVP_DigestVerifyUpdate)(OSSL_MD_CTX *ctx, const void *d, size_t cnt);
    int (*EVP_DigestVerifyFinal)(OSSL_MD_CTX *ctx, const uint8_t *sig, size_t siglen);

    int (*EVP_PKEY_encrypt_init)(OSSL_PKEY_CTX *ctx);
    int (*EVP_PKEY_encrypt)(OSSL_PKEY_CTX *ctx, uint8_t *out, size_t *outlen, const uint8_t *in, size_t inlen);
    int (*EVP_PKEY_decrypt_init)(OSSL_PKEY_CTX *ctx);
    int (*EVP_PKEY_decrypt)(OSSL_PKEY_CTX *ctx, uint8_t *out, size_t *outlen, const uint8_t *in, size_t inlen);
    int (*EVP_PKEY_derive_init)(OSSL_PKEY_CTX *ctx);
    int (*EVP_PKEY_derive_set_peer)(OSSL_PKEY_CTX *ctx, OSSL_PKEY *peer);
    int (*EVP_PKEY_derive)(OSSL_PKEY_CTX *ctx, uint8_t *key, size_t *keylen);
    int (*EVP_PKEY_CTX_set_rsa_padding)(OSSL_PKEY_CTX *ctx, int pad);
    int (*EVP_PKEY_CTX_set_rsa_pss_saltlen)(OSSL_PKEY_CTX *ctx, int len);
    int (*EVP_PKEY_CTX_set_rsa_oaep_md)(OSSL_PKEY_CTX *ctx, const OSSL_MD *md);
    int (*EVP_PKEY_CTX_set_rsa_mgf1_md)(OSSL_PKEY_CTX *ctx, const OSSL_MD *md);

    OSSL_X509 *(*d2i_X509)(OSSL_X509 **px, const uint8_t **in, long len);
    void (*X509_free)(OSSL_X509 *x);
    OSSL_PKEY *(*X509_get0_pubkey)(const OSSL_X509 *x);
};

static struct crypto_vtable g_ossl;
static pthread_mutex_t g_km_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_crypto_ready = false;
static bool g_require_hw_tee = true;
static bool g_hw_keymint_online = false;

static uint8_t  g_hw_wrap_blob[2048];
static uint32_t g_hw_wrap_blob_len = 0;
static bool     g_hw_wrap_loaded = false;

/* Read-only legacy sidecar_kek.seed cache for one-way MTKB -> MTHW upgrade and
 * SA 931 DJBS v1 -> DJBW v2 migration. NEVER created or written by unified HW bridge! */
static uint8_t  g_legacy_master_kek[32];
static uint8_t  g_legacy_auth_token_key[32];
static bool     g_has_legacy_kek = false;

static char g_state_dir[256];
static char g_keys_dir[320];
static char g_diag_path[320];
static bool g_diag_capped = false;
static uint32_t g_diag_err_lines = 0;

/* P1-HUKS: Per-tuple km-err deduplication (first 3 verbatim, then every 32 repeats) */
#define DIJUN_DIAG_DEDUP_SLOTS     32u
struct diag_dedup_entry {
    bool     used;
    char     op[24];
    char     detail[32];
    int32_t  rc;
    uint32_t uid;
    uint32_t alg;
    uint32_t mode;
    uint32_t in_len;
    uint32_t seen_cnt;
};
static struct diag_dedup_entry g_diag_dedup[DIJUN_DIAG_DEDUP_SLOTS];
static uint32_t g_diag_dedup_next = 0u;

#define DIJUN_SEC_DIAG_MAX_BYTES   (256u * 1024u)
#define DIJUN_SEC_DIAG_MAX_ERRS    512u
#define DIJUN_EXT_MTHW_MAGIC       0x4D544846u /* "MTHF" */
#define DIJUN_EXT_MTHW_VERSION     0x0002u
#define DIJUN_EXT_KEYFILE_MAGIC    0x444A584Bu /* legacy "DJXK" */
#define DIJUN_EXT_KEYFILE_VERSION  0x0001u
#define DIJUN_EXT_KEY_REF_LEN      32u
#define DIJUN_ALIAS_REF_MAGIC      0x444A4152u /* "DJAR" */
#define DIJUN_MAX_SECRET_BUF       8192u
#define DIJUN_MAX_CERTS_BLOB       32768u
#define DIJUN_OUTER_MTHW_FIXED_LEN 352u

struct dijun_ext_keyfile_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint32_t alg;
    uint32_t key_size;
    uint32_t purpose;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t owner_uid;
    uint32_t ct_len;
    uint32_t pub_len;
    uint8_t  key_ref[DIJUN_EXT_KEY_REF_LEN];
    uint8_t  iv[12];
    uint8_t  gcm_tag[16];
} __attribute__((packed));
DIJUN_STATIC_ASSERT(sizeof(struct dijun_ext_keyfile_hdr) == 104, "dijun_ext_keyfile_hdr must be 104 bytes");

struct dijun_ext_mthw_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t key_kind;
    uint8_t  key_ref[DIJUN_EXT_KEY_REF_LEN];
    uint32_t alg;
    uint32_t key_size;
    uint32_t purpose;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t owner_uid;
    uint8_t  nonce[12];
    uint32_t payload_len;
    uint32_t pub_len;
    uint32_t cert_cnt;
    uint32_t certs_blob_len;
    uint8_t  chal_sha256[32];
    uint32_t has_chal;
} __attribute__((packed));

/* Kept 0 in upper 32 bits for .115 libhuks_service.z.so IsSeHandle compatibility */
static uint32_t g_next_handle = 1u;

static uint64_t alloc_km_handle_locked(void)
{
    uint32_t hid = g_next_handle++;
    if (hid == 0u) {
        hid = g_next_handle++;
    }
    return (uint64_t)hid;
}

#define DIJUN_MAX_KM_SESSIONS 256
static uint64_t g_km_seq = 1;

struct km_session {
    bool     in_use;
    uint64_t last_seq;
    int      owner_fd;
    uint32_t owner_uid;
    uint64_t handle;
    uint32_t alg;
    uint32_t key_size;
    uint32_t purpose;
    bool     purpose_explicit;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t key_kind;
    uint8_t  secret[DIJUN_MAX_SECRET_BUF];
    uint32_t secret_len;
    uint8_t  pub_spki[1024];
    uint32_t pub_len;
    uint8_t  iv[64];
    uint32_t iv_len;
    uint8_t  aad[1024];
    uint32_t aad_len;
    uint8_t  ae_tag[16];
    uint32_t ae_tag_len;
    bool     ae_tag_len_explicit;
    bool     has_ae_tag;
    uint32_t payload_len;
    bool     has_payload_len;
    uint32_t user_auth_type;
    uint8_t  ext_ref[DIJUN_EXT_KEY_REF_LEN];
    bool     has_ext_ref;
    OSSL_CIPHER_CTX *evp_ctx;
    bool     stream_encrypt;
    bool     stream_append_nonce;
    uint8_t  stream_auto_nonce[12];
    uint32_t stream_tag_bytes;
    uint32_t stream_pending;
    uint8_t *buf;
    size_t   buf_len;
    size_t   buf_cap;
};

static struct km_session g_sessions[DIJUN_MAX_KM_SESSIONS];

static void secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static void free_session_locked(struct km_session *s)
{
    if (!s) return;
    if (s->evp_ctx) {
        if (g_ossl.EVP_CIPHER_CTX_free) {
            g_ossl.EVP_CIPHER_CTX_free(s->evp_ctx);
        }
        s->evp_ctx = NULL;
    }
    if (s->buf) {
        secure_zero(s->buf, s->buf_cap);
        free(s->buf);
        s->buf = NULL;
    }
    secure_zero(s->secret, sizeof(s->secret));
    secure_zero(s->iv, sizeof(s->iv));
    secure_zero(s->aad, sizeof(s->aad));
    secure_zero(s->ae_tag, sizeof(s->ae_tag));
    secure_zero(s->ext_ref, sizeof(s->ext_ref));
    secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
    memset(s, 0, sizeof(*s));
}

static int load_libcrypto(void)
{
    const char *candidates[] = {
        "/vendor/lib64/libcrypto.so",
        "/system/lib64/libcrypto.so",
        "libcrypto.so.4",
        "libcrypto.so.3",
        "libcrypto.so",
        NULL
    };
    void *h = NULL;
    for (int i = 0; candidates[i]; ++i) {
        h = dlopen(candidates[i], RTLD_NOW | RTLD_LOCAL);
        if (h) break;
    }
    if (!h) {
        return -ENOENT;
    }

#define LOAD_SYM(name)                                                      \
    do {                                                                    \
        void *sym = dlsym(h, #name);                                        \
        if (!sym) {                                                         \
            dlclose(h);                                                     \
            memset(&g_ossl, 0, sizeof(g_ossl));                             \
            return -ENOENT;                                                 \
        }                                                                   \
        memcpy(&g_ossl.name, &sym, sizeof(sym));                            \
    } while (0)

    g_ossl.handle = h;
    LOAD_SYM(RAND_bytes);
    LOAD_SYM(EVP_sha1);
    LOAD_SYM(EVP_sha224);
    LOAD_SYM(EVP_sha256);
    LOAD_SYM(EVP_sha384);
    LOAD_SYM(EVP_sha512);
    LOAD_SYM(EVP_aes_128_ecb);
    LOAD_SYM(EVP_aes_256_ecb);
    LOAD_SYM(EVP_aes_128_cbc);
    LOAD_SYM(EVP_aes_192_cbc);
    LOAD_SYM(EVP_aes_256_cbc);
    LOAD_SYM(EVP_aes_128_ctr);
    LOAD_SYM(EVP_aes_256_ctr);
    LOAD_SYM(EVP_aes_128_gcm);
    LOAD_SYM(EVP_aes_192_gcm);
    LOAD_SYM(EVP_aes_256_gcm);
    LOAD_SYM(EVP_CIPHER_CTX_new);
    LOAD_SYM(EVP_CIPHER_CTX_free);
    LOAD_SYM(EVP_EncryptInit_ex);
    LOAD_SYM(EVP_EncryptUpdate);
    LOAD_SYM(EVP_EncryptFinal_ex);
    LOAD_SYM(EVP_DecryptInit_ex);
    LOAD_SYM(EVP_DecryptUpdate);
    LOAD_SYM(EVP_DecryptFinal_ex);
    LOAD_SYM(EVP_CIPHER_CTX_ctrl);
    LOAD_SYM(EVP_CIPHER_CTX_set_padding);
    LOAD_SYM(HMAC);
    LOAD_SYM(PKCS5_PBKDF2_HMAC);
    LOAD_SYM(EVP_PKEY_CTX_new_id);
    LOAD_SYM(EVP_PKEY_CTX_new);
    LOAD_SYM(EVP_PKEY_CTX_free);
    LOAD_SYM(EVP_PKEY_keygen_init);
    LOAD_SYM(EVP_PKEY_keygen);
    LOAD_SYM(EVP_PKEY_CTX_set_ec_paramgen_curve_nid);
    {
        void *rsa_bits_sym = dlsym(h, "EVP_PKEY_CTX_set_rsa_keygen_bits");
        if (rsa_bits_sym) {
            memcpy(&g_ossl.EVP_PKEY_CTX_set_rsa_keygen_bits, &rsa_bits_sym, sizeof(rsa_bits_sym));
        }
    }
    LOAD_SYM(EVP_PKEY_free);
    LOAD_SYM(i2d_PUBKEY);
    LOAD_SYM(d2i_PUBKEY);
    LOAD_SYM(i2d_PrivateKey);
    LOAD_SYM(d2i_PrivateKey);
    LOAD_SYM(EVP_PKEY_new);
    LOAD_SYM(EVP_PKEY_get0_RSA);
    LOAD_SYM(EVP_PKEY_set1_RSA);
    LOAD_SYM(RSA_new);
    LOAD_SYM(RSA_free);
    LOAD_SYM(RSA_get0_key);
    LOAD_SYM(RSA_set0_key);
    LOAD_SYM(EVP_PKEY_get0_EC_KEY);
    LOAD_SYM(EVP_PKEY_set1_EC_KEY);
    LOAD_SYM(EC_KEY_new_by_curve_name);
    LOAD_SYM(EC_KEY_free);
    LOAD_SYM(EC_KEY_get0_group);
    LOAD_SYM(EC_KEY_get0_public_key);
    LOAD_SYM(EC_GROUP_get_degree);
    LOAD_SYM(EC_POINT_get_affine_coordinates);
    LOAD_SYM(EC_KEY_set_public_key_affine_coordinates);
    LOAD_SYM(EC_KEY_set_private_key);
    LOAD_SYM(BN_new);
    LOAD_SYM(BN_free);
    LOAD_SYM(BN_num_bits);
    LOAD_SYM(BN_bin2bn);
    LOAD_SYM(BN_bn2binpad);
    LOAD_SYM(EVP_MD_CTX_new);
    LOAD_SYM(EVP_MD_CTX_free);
    LOAD_SYM(EVP_DigestInit_ex);
    LOAD_SYM(EVP_DigestUpdate);
    LOAD_SYM(EVP_DigestFinal_ex);
    LOAD_SYM(EVP_DigestSignInit);
    LOAD_SYM(EVP_DigestSignUpdate);
    LOAD_SYM(EVP_DigestSignFinal);
    LOAD_SYM(EVP_DigestVerifyInit);
    LOAD_SYM(EVP_DigestVerifyUpdate);
    LOAD_SYM(EVP_DigestVerifyFinal);
    LOAD_SYM(EVP_PKEY_encrypt_init);
    LOAD_SYM(EVP_PKEY_encrypt);
    LOAD_SYM(EVP_PKEY_decrypt_init);
    LOAD_SYM(EVP_PKEY_decrypt);
    LOAD_SYM(EVP_PKEY_derive_init);
    LOAD_SYM(EVP_PKEY_derive_set_peer);
    LOAD_SYM(EVP_PKEY_derive);
    LOAD_SYM(EVP_PKEY_CTX_set_rsa_padding);
    LOAD_SYM(EVP_PKEY_CTX_set_rsa_pss_saltlen);
    LOAD_SYM(EVP_PKEY_CTX_set_rsa_oaep_md);
    LOAD_SYM(EVP_PKEY_CTX_set_rsa_mgf1_md);
    LOAD_SYM(d2i_X509);
    LOAD_SYM(X509_free);
    LOAD_SYM(X509_get0_pubkey);
#undef LOAD_SYM
    return 0;
}

static int sha256_bytes(const uint8_t *in, size_t len, uint8_t out32[32])
{
    if (!g_ossl.EVP_MD_CTX_new || !g_ossl.EVP_sha256) return -1;
    OSSL_MD_CTX *ctx = g_ossl.EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int olen = 0;
    int ok = (g_ossl.EVP_DigestInit_ex(ctx, g_ossl.EVP_sha256(), NULL) == 1) &&
             (len == 0 || g_ossl.EVP_DigestUpdate(ctx, in, len) == 1) &&
             (g_ossl.EVP_DigestFinal_ex(ctx, out32, &olen) == 1) &&
             (olen == 32u);
    g_ossl.EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static OSSL_PKEY *generate_rsa_pkey(uint32_t bits)
{
    if (!g_ossl.EVP_PKEY_CTX_set_rsa_keygen_bits) return NULL;
    OSSL_PKEY_CTX *ctx = g_ossl.EVP_PKEY_CTX_new_id(OSSL_EVP_PKEY_RSA, NULL);
    if (!ctx) return NULL;
    OSSL_PKEY *pk = NULL;
    if (g_ossl.EVP_PKEY_keygen_init(ctx) != 1 ||
        g_ossl.EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, (int)bits) <= 0 ||
        g_ossl.EVP_PKEY_keygen(ctx, &pk) != 1) {
        if (pk) g_ossl.EVP_PKEY_free(pk);
        pk = NULL;
    }
    g_ossl.EVP_PKEY_CTX_free(ctx);
    return pk;
}

static OSSL_PKEY *generate_ec_pkey(int nid)
{
    OSSL_PKEY_CTX *ctx = g_ossl.EVP_PKEY_CTX_new_id(OSSL_EVP_PKEY_EC, NULL);
    if (!ctx) return NULL;
    OSSL_PKEY *pk = NULL;
    if (g_ossl.EVP_PKEY_keygen_init(ctx) != 1 ||
        g_ossl.EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid) != 1 ||
        g_ossl.EVP_PKEY_keygen(ctx, &pk) != 1) {
        g_ossl.EVP_PKEY_CTX_free(ctx);
        if (pk) g_ossl.EVP_PKEY_free(pk);
        return NULL;
    }
    g_ossl.EVP_PKEY_CTX_free(ctx);
    return pk;
}

static void sec_bytes_to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2u * i]     = hx[(in[i] >> 4) & 0x0fu];
        out[2u * i + 1] = hx[in[i] & 0x0fu];
    }
    out[2u * n] = '\0';
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static uint64_t g_atomic_tmp_seq = 0u;

static int write_file_atomic_0600(const char *path, const uint8_t *data, size_t len)
{
    if (!path || !path[0]) return -1;
    uint64_t seq = __atomic_fetch_add(&g_atomic_tmp_seq, 1u, __ATOMIC_RELAXED);
    char tmp[384];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%llu",
                      path, (long)getpid(), (unsigned long long)seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return -1;
    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
    bool ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) &&
              (write_all_fd(fd, data, len) == 0) &&
              (fsync(fd) == 0);
    if (close(fd) != 0) ok = false;
    if (ok) {
        (void)chmod(tmp, 0600);
        if (rename(tmp, path) != 0) ok = false;
    }
    if (!ok) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int read_file_bounded(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!path || !buf || !out_len) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > cap) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            secure_zero(buf, off);
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return 0;
}

static void sec_diag_write_line_locked_inner(const char *line)
{
    if (g_diag_path[0] == '\0' || !line || g_diag_capped) return;
    int fd = open(g_diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0640);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            if ((uint64_t)st.st_size >= (uint64_t)DIJUN_SEC_DIAG_MAX_BYTES) {
                const char cap_msg[] = "vdi-diag capped=1 reason=256KiB_limit\n";
                (void)write_all_fd(fd, (const uint8_t *)cap_msg, sizeof(cap_msg) - 1u);
                g_diag_capped = true;
            } else {
                (void)write_all_fd(fd, (const uint8_t *)line, strlen(line));
            }
            (void)chmod(g_diag_path, 0640);
        }
        close(fd);
    }
}

static void sec_diag_write_line_locked(const char *line)
{
    pthread_mutex_lock(&g_diag_mu);
    sec_diag_write_line_locked_inner(line);
    pthread_mutex_unlock(&g_diag_mu);
}

static void sec_diag_log_km_err_detail(const char *op_name,
                                       const char *detail,
                                       int32_t rc,
                                       uint32_t peer_uid,
                                       uint32_t alg,
                                       uint32_t mode,
                                       uint32_t purpose,
                                       uint32_t iv_len,
                                       uint32_t in_len,
                                       int has_tag,
                                       int has_plen,
                                       const uint8_t *ps_raw,
                                       uint32_t ps_raw_len)
{
    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped || g_diag_path[0] == '\0' || g_diag_err_lines >= DIJUN_SEC_DIAG_MAX_ERRS) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }

    const char *eff_op = op_name ? op_name : "OP";
    const char *eff_det = (detail && detail[0]) ? detail : "-";
    uint32_t repeat_cnt = 1u;
    struct diag_dedup_entry *matched = NULL;
    for (uint32_t i = 0u; i < DIJUN_DIAG_DEDUP_SLOTS; ++i) {
        if (g_diag_dedup[i].used &&
            g_diag_dedup[i].rc == rc &&
            g_diag_dedup[i].uid == peer_uid &&
            g_diag_dedup[i].alg == alg &&
            g_diag_dedup[i].mode == mode &&
            g_diag_dedup[i].in_len == in_len &&
            strcmp(g_diag_dedup[i].op, eff_op) == 0 &&
            strcmp(g_diag_dedup[i].detail, eff_det) == 0) {
            matched = &g_diag_dedup[i];
            break;
        }
    }
    if (matched) {
        matched->seen_cnt++;
        repeat_cnt = matched->seen_cnt;
        if (repeat_cnt > 3u && ((repeat_cnt - 3u) % 32u) != 0u) {
            pthread_mutex_unlock(&g_diag_mu);
            return;
        }
    } else {
        struct diag_dedup_entry *slot = &g_diag_dedup[g_diag_dedup_next % DIJUN_DIAG_DEDUP_SLOTS];
        g_diag_dedup_next++;
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        snprintf(slot->op, sizeof(slot->op), "%s", eff_op);
        snprintf(slot->detail, sizeof(slot->detail), "%s", eff_det);
        slot->rc = rc;
        slot->uid = peer_uid;
        slot->alg = alg;
        slot->mode = mode;
        slot->in_len = in_len;
        slot->seen_cnt = 1u;
    }

    g_diag_err_lines++;

    char tags_buf[256];
    char ctx_buf[128];
    size_t tpos = 0;
    tags_buf[0] = '\0';
    ctx_buf[0] = '\0';
    if (ps_raw && ps_raw_len >= 8u) {
        uint32_t ps_size = 0, ps_cnt = 0;
        memcpy(&ps_size, ps_raw, 4);
        memcpy(&ps_cnt, ps_raw + 4, 4);
        uint32_t limit = ps_cnt < 16u ? ps_cnt : 16u;
        uint32_t dec_slevel = 0xFFFFFFFFu, dec_puid = 0u, dec_tok = 0u;
        int32_t  dec_suid = -1;
        int      dec_scr = -1;
        uint32_t run_off = 8u + 24u * ps_cnt;
        for (uint32_t i = 0; i < ps_cnt; ++i) {
            uint64_t off = 8ULL + 24ULL * (uint64_t)i;
            if (off + 24ULL > ps_raw_len) break;
            struct HksParam hp;
            memcpy(&hp, ps_raw + off, sizeof(hp));
            if (i < limit) {
                int n = snprintf(tags_buf + tpos, sizeof(tags_buf) - tpos, "%s0x%08x", (i == 0) ? "" : ",", hp.tag);
                if (n > 0 && tpos + (size_t)n < sizeof(tags_buf)) {
                    tpos += (size_t)n;
                }
            }
            if (hp.tag == HKS_TAG_AUTH_STORAGE_LEVEL) {
                dec_slevel = hp.uint32Param;
            } else if (hp.tag == HKS_TAG_SPECIFIC_USER_ID) {
                dec_suid = hp.int32Param;
            } else if (hp.tag == HKS_TAG_SCREEN_STATE) {
                dec_scr = hp.boolParam ? 1 : 0;
            } else if (hp.tag == HKS_TAG_ACCESS_TOKEN_ID) {
                dec_tok = hp.uint32Param;
            } else if ((hp.tag & (0xFu << 28)) == HKS_TAG_TYPE_BYTES) {
                uint32_t bsz = hp.blob.size;
                if ((uint64_t)run_off + (uint64_t)bsz <= ps_raw_len) {
                    if (hp.tag == HKS_TAG_PROCESS_NAME && bsz == 4u) {
                        const uint8_t *bp = ps_raw + run_off;
                        if (bp[0] >= '0' && bp[0] <= '9' && bp[1] >= '0' && bp[1] <= '9' &&
                            bp[2] >= '0' && bp[2] <= '9' && bp[3] >= '0' && bp[3] <= '9') {
                            dec_puid = (uint32_t)((bp[0] - '0') * 1000u + (bp[1] - '0') * 100u +
                                                  (bp[2] - '0') * 10u + (bp[3] - '0'));
                        } else {
                            memcpy(&dec_puid, bp, 4u);
                        }
                    }
                    run_off += bsz;
                }
            }
        }
        if (dec_slevel != 0xFFFFFFFFu || dec_suid >= 0 || dec_puid != 0u || dec_scr >= 0 || dec_tok != 0u) {
            snprintf(ctx_buf, sizeof(ctx_buf), " slevel=%u suid=%d puid=%u scr=%d tok=0x%x",
                     dec_slevel == 0xFFFFFFFFu ? 0u : dec_slevel, dec_suid, dec_puid, dec_scr, dec_tok);
        }
    }

    char line[768];
    if (repeat_cnt > 3u) {
        snprintf(line, sizeof(line),
                 "km-err op=%s detail=%s rc=%d uid=%u alg=%u mode=%u purp=%u iv=%u in=%u tag=%d plen=%d repeat=%u suppressed=31\n",
                 eff_op, eff_det, rc, peer_uid, alg, mode, purpose, iv_len, in_len,
                 has_tag, has_plen, repeat_cnt);
    } else {
        snprintf(line, sizeof(line),
                 "km-err op=%s detail=%s rc=%d uid=%u alg=%u mode=%u purp=%u iv=%u in=%u tag=%d plen=%d ps=%u%s tags=[%s]\n",
                 eff_op, eff_det, rc, peer_uid, alg, mode, purpose, iv_len, in_len,
                 has_tag, has_plen, ps_raw_len, ctx_buf, tags_buf[0] ? tags_buf : "-");
    }
    sec_diag_write_line_locked_inner(line);
    pthread_mutex_unlock(&g_diag_mu);
}

static void sec_diag_log_km_err_locked(const char *op_name,
                                       int32_t rc,
                                       uint32_t peer_uid,
                                       uint32_t alg,
                                       uint32_t mode,
                                       uint32_t purpose,
                                       uint32_t iv_len,
                                       uint32_t in_len,
                                       int has_tag,
                                       const uint8_t *ps_raw,
                                       uint32_t ps_raw_len)
{
    sec_diag_log_km_err_detail(op_name, "-", rc, peer_uid, alg, mode, purpose,
                               iv_len, in_len, has_tag, 0, ps_raw, ps_raw_len);
}

void dijun_sec_diag_log_event(const char *subsys,
                              const char *op_name,
                              int32_t status,
                              uint32_t arg0,
                              uint32_t arg1,
                              uint32_t arg2,
                              uint32_t arg3,
                              const char *detail)
{
    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped || g_diag_path[0] == '\0' || g_diag_err_lines >= DIJUN_SEC_DIAG_MAX_ERRS) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    g_diag_err_lines++;
    char line[512];
    snprintf(line, sizeof(line),
             "sec-evt sub=%s op=%s rc=%d a0=%u a1=%u a2=%u a3=%u det=%s\n",
             subsys ? subsys : "-",
             op_name ? op_name : "-",
             status, arg0, arg1, arg2, arg3,
             detail ? detail : "-");
    sec_diag_write_line_locked_inner(line);
    pthread_mutex_unlock(&g_diag_mu);
}

static int ensure_dir_0700(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0700);
        return 0;
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    (void)chmod(path, 0700);
    return 0;
}

int dijun_crypto_global_init(const char *state_dir, bool require_hw_tee)
{
    pthread_mutex_lock(&g_km_mu);
    if (g_crypto_ready) {
        g_require_hw_tee = require_hw_tee;
        pthread_mutex_unlock(&g_km_mu);
        return 0;
    }
    if (load_libcrypto() != 0) {
        pthread_mutex_unlock(&g_km_mu);
        return -1;
    }
    if (km3_init() != 0) {
        if (g_ossl.handle) dlclose(g_ossl.handle);
        memset(&g_ossl, 0, sizeof(g_ossl));
        pthread_mutex_unlock(&g_km_mu);
        return -1;
    }

    g_require_hw_tee = require_hw_tee;
    g_hw_wrap_blob_len = 0;
    g_hw_wrap_loaded = false;
    secure_zero(g_legacy_master_kek, sizeof(g_legacy_master_kek));
    secure_zero(g_legacy_auth_token_key, sizeof(g_legacy_auth_token_key));
    g_has_legacy_kek = false;

    pthread_mutex_lock(&g_diag_mu);
    g_diag_path[0] = '\0';
    g_diag_capped = false;
    g_diag_err_lines = 0;
    memset(g_diag_dedup, 0, sizeof(g_diag_dedup));
    g_diag_dedup_next = 0u;
    pthread_mutex_unlock(&g_diag_mu);

    if (state_dir && state_dir[0] != '\0') {
        snprintf(g_state_dir, sizeof(g_state_dir), "%s", state_dir);
        if (ensure_dir_0700(g_state_dir) != 0) {
            pthread_mutex_unlock(&g_km_mu);
            return -1;
        }
        snprintf(g_keys_dir, sizeof(g_keys_dir), "%s/keys", g_state_dir);
        if (ensure_dir_0700(g_keys_dir) != 0) {
            pthread_mutex_unlock(&g_km_mu);
            return -1;
        }
        /* Read-only legacy seed probe ONLY for one-way MTKB->MTHW / DJBS->DJBW migration.
         * NEVER creates or writes sidecar_kek.seed! */
        const char *mig_env = getenv("DIJUN_LEGACY_MTKB_MIGRATE");
        if (!mig_env || strcmp(mig_env, "0") != 0) {
            char seed_path[384];
            snprintf(seed_path, sizeof(seed_path), "%s/sidecar_kek.seed", g_state_dir);
            int sfd = open(seed_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (sfd >= 0) {
                struct stat sst;
                uint8_t sbuf[64];
                if (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size == (off_t)sizeof(sbuf)) {
                    size_t got = 0u;
                    while (got < sizeof(sbuf)) {
                        ssize_t rr = read(sfd, sbuf + got, sizeof(sbuf) - got);
                        if (rr < 0 && errno == EINTR) continue;
                        if (rr <= 0) break;
                        got += (size_t)rr;
                    }
                    if (got == sizeof(sbuf)) {
                        memcpy(g_legacy_master_kek, sbuf, 32u);
                        memcpy(g_legacy_auth_token_key, sbuf + 32u, 32u);
                        g_has_legacy_kek = true;
                    }
                }
                secure_zero(sbuf, sizeof(sbuf));
                close(sfd);
            }
        }
        snprintf(g_diag_path, sizeof(g_diag_path), "%s/sec_bridge_diag.log", g_state_dir);
        int dfd = open(g_diag_path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0640);
        if (dfd >= 0) {
            struct stat dst;
            if (fstat(dfd, &dst) == 0 && S_ISREG(dst.st_mode)) {
                (void)ftruncate(dfd, 0);
                (void)chmod(g_diag_path, 0640);
            }
            close(dfd);
        }
    } else {
        g_state_dir[0] = '\0';
        g_keys_dir[0]  = '\0';
    }

    g_hw_keymint_online = km3_is_online();
    bool gk_on = gk1_is_online();

    if (g_diag_path[0] != '\0') {
        char banner[360];
        snprintf(banner, sizeof(banner),
                 "vdi-build tag=dijun-sec-fp-hw-unified-w42p1-km3-fix-20261125 fmt=MTHW require_hw_tee=%d hw_keymint_online=%d hw_gatekeeper_online=%d legacy_ro_migrate=%d software_fallback=0 state_dir=%s\n",
                 g_require_hw_tee ? 1 : 0,
                 g_hw_keymint_online ? 1 : 0,
                 gk_on ? 1 : 0,
                 g_has_legacy_kek ? 1 : 0,
                 g_state_dir);
        sec_diag_write_line_locked(banner);
    }

    memset(g_sessions, 0, sizeof(g_sessions));
    g_crypto_ready = true;
    pthread_mutex_unlock(&g_km_mu);
    return 0;
}

void dijun_crypto_global_cleanup(void)
{
    pthread_mutex_lock(&g_km_mu);
    for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
        if (g_sessions[i].in_use) {
            free_session_locked(&g_sessions[i]);
        }
    }
    secure_zero(g_hw_wrap_blob, sizeof(g_hw_wrap_blob));
    g_hw_wrap_blob_len = 0;
    g_hw_wrap_loaded = false;
    g_hw_keymint_online = false;
    secure_zero(g_legacy_master_kek, sizeof(g_legacy_master_kek));
    secure_zero(g_legacy_auth_token_key, sizeof(g_legacy_auth_token_key));
    g_has_legacy_kek = false;
    pthread_mutex_lock(&g_diag_mu);
    memset(g_diag_dedup, 0, sizeof(g_diag_dedup));
    g_diag_dedup_next = 0u;
    pthread_mutex_unlock(&g_diag_mu);
    km3_shutdown();
    if (g_ossl.handle) {
        dlclose(g_ossl.handle);
    }
    memset(&g_ossl, 0, sizeof(g_ossl));
    g_crypto_ready = false;
    pthread_mutex_unlock(&g_km_mu);
}

bool dijun_crypto_require_hw_tee(void)
{
    return g_require_hw_tee;
}

bool dijun_crypto_hw_is_ready(void)
{
    pthread_mutex_lock(&g_km_mu);
    bool on = g_crypto_ready && km3_is_online();
    g_hw_keymint_online = on;
    pthread_mutex_unlock(&g_km_mu);
    return on;
}

uint32_t dijun_km_reap_client_sessions(int client_fd)
{
    uint32_t reaped = 0;
    pthread_mutex_lock(&g_km_mu);
    for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
        if (g_sessions[i].in_use && g_sessions[i].owner_fd == client_fd) {
            free_session_locked(&g_sessions[i]);
            reaped++;
        }
    }
    pthread_mutex_unlock(&g_km_mu);
    return reaped;
}

uint32_t dijun_km_active_session_count(void)
{
    uint32_t cnt = 0;
    pthread_mutex_lock(&g_km_mu);
    for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
        if (g_sessions[i].in_use) cnt++;
    }
    pthread_mutex_unlock(&g_km_mu);
    return cnt;
}

int dijun_crypto_rand_bytes(uint8_t *out, size_t len)
{
    if (!g_crypto_ready || !out || len == 0) return -1;
    return (g_ossl.RAND_bytes(out, len) == 1) ? 0 : -1;
}

int dijun_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t out_mac[32])
{
    if (!g_crypto_ready || !key || !out_mac) return -1;
    unsigned int olen = 0;
    uint8_t *res = g_ossl.HMAC(g_ossl.EVP_sha256(), key, (int)key_len, msg, msg_len, out_mac, &olen);
    return (res != NULL && olen == 32u) ? 0 : -1;
}

/* ============================================================================
 * MiTEE Hardware Root Key (hw_wrap.km3blob) & Hardware GCM Sealing
 * ============================================================================ */

static int load_or_create_hw_wrap_locked(void)
{
    if (g_hw_wrap_loaded && g_hw_wrap_blob_len >= 16u) {
        return HKS_SUCCESS;
    }

    if (g_state_dir[0] != '\0') {
        char wrap_path[320];
        snprintf(wrap_path, sizeof(wrap_path), "%s/hw_wrap.km3blob", g_state_dir);
        size_t sz = 0;
        if (read_file_bounded(wrap_path, g_hw_wrap_blob, sizeof(g_hw_wrap_blob), &sz) == 0 &&
            sz >= 16u && sz <= sizeof(g_hw_wrap_blob)) {
            g_hw_wrap_blob_len = (uint32_t)sz;
            g_hw_wrap_loaded = true;
            return HKS_SUCCESS;
        }
    }

    const struct km3_key_param wp[] = {
        km3_param_i32(KM3_TAG_ALGORITHM, KM3_ALG_AES),
        km3_param_i32(KM3_TAG_KEY_SIZE, 256),
        km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_ENCRYPT),
        km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_DECRYPT),
        km3_param_i32(KM3_TAG_BLOCK_MODE, KM3_MODE_GCM),
        km3_param_i32(KM3_TAG_PADDING, KM3_PAD_NONE),
        km3_param_i32(KM3_TAG_MIN_MAC_LENGTH, 128),
        km3_param_bool(KM3_TAG_NO_AUTH_REQUIRED, true),
    };
    struct km3_key_result res;
    memset(&res, 0, sizeof(res));
    int32_t rc = km3_generate_key(wp, 8, NULL, 0, NULL, 0, NULL, 0, &res);
    if (rc != 0 || !res.key_blob || res.key_blob_len < 16u || res.key_blob_len > sizeof(g_hw_wrap_blob)) {
        sec_diag_log_km_err_detail("HW_WRAP_GEN", "km3_gen_fail", rc, 0u, KM3_ALG_AES, KM3_MODE_GCM,
                                   0u, 0u, res.key_blob_len, 0, 0, NULL, 0u);
        km3_free_key_result(&res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (g_state_dir[0] != '\0') {
        char wrap_path[320];
        snprintf(wrap_path, sizeof(wrap_path), "%s/hw_wrap.km3blob", g_state_dir);
        if (write_file_atomic_0600(wrap_path, res.key_blob, res.key_blob_len) != 0) {
            km3_free_key_result(&res);
            return HKS_ERROR_STORAGE_FAILURE;
        }
    }

    memcpy(g_hw_wrap_blob, res.key_blob, res.key_blob_len);
    g_hw_wrap_blob_len = res.key_blob_len;
    g_hw_wrap_loaded = true;
    km3_free_key_result(&res);
    return HKS_SUCCESS;
}

static int ensure_hw_ready_locked(void)
{
    if (!g_crypto_ready) return HKS_ERROR_BAD_STATE;
    if (!km3_is_online()) {
        if (g_hw_keymint_online) {
            sec_diag_log_km_err_detail("HW_GATE", "km3_went_offline", HKS_ERROR_HARDWARE_FAILURE,
                                       0u, 0u, 0u, 0u, 0u, 0u, 0, 0, NULL, 0u);
        }
        g_hw_keymint_online = false;
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (!g_hw_keymint_online) {
        g_hw_keymint_online = true;
        char ev[160];
        snprintf(ev, sizeof(ev), "hw-transition hw_keymint_online=1 software_fallback=0 require_hw_tee=%d\n",
                 g_require_hw_tee ? 1 : 0);
        sec_diag_write_line_locked(ev);
    }
    return load_or_create_hw_wrap_locked();
}

static int km3_upgrade_hw_wrap_locked(void)
{
    uint8_t *nb = NULL;
    uint32_t nl = 0;
    int32_t rc = km3_upgrade_key(g_hw_wrap_blob, g_hw_wrap_blob_len, NULL, 0, &nb, &nl);
    if (rc != 0 || !nb || nl < 16u || nl > sizeof(g_hw_wrap_blob)) {
        free(nb);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (g_state_dir[0] != '\0') {
        char wrap_path[320];
        snprintf(wrap_path, sizeof(wrap_path), "%s/hw_wrap.km3blob", g_state_dir);
        (void)write_file_atomic_0600(wrap_path, nb, nl);
    }
    memcpy(g_hw_wrap_blob, nb, nl);
    g_hw_wrap_blob_len = nl;
    free(nb);
    return HKS_SUCCESS;
}

static int hw_seal_gcm_locked(const uint8_t *aad, uint32_t aad_len,
                              const uint8_t *plain, uint32_t plain_len,
                              uint8_t nonce12[12],
                              uint8_t *out_ct, uint32_t out_cap, uint32_t *out_ct_len)
{
    if (!plain || !nonce12 || !out_ct || !out_ct_len) return HKS_ERROR_INVALID_ARGUMENT;
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    const struct km3_key_param ep[] = {
        km3_param_i32(KM3_TAG_BLOCK_MODE, KM3_MODE_GCM),
        km3_param_i32(KM3_TAG_PADDING, KM3_PAD_NONE),
        km3_param_i32(KM3_TAG_MAC_LENGTH, 128),
    };
    uint8_t nbuf[16];
    uint32_t nlen = (uint32_t)sizeof(nbuf);
    km3_op_t *op = NULL;
    int32_t rc = km3_begin(KM3_PURPOSE_ENCRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                           ep, 3, NULL, &op, NULL, nbuf, &nlen);
    if (rc == KM3_ERR_KEY_REQUIRES_UPG && km3_upgrade_hw_wrap_locked() == HKS_SUCCESS) {
        nlen = (uint32_t)sizeof(nbuf);
        rc = km3_begin(KM3_PURPOSE_ENCRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                       ep, 3, NULL, &op, NULL, nbuf, &nlen);
    }
    if (rc != 0 || !op || nlen != 12u) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    memcpy(nonce12, nbuf, 12u);

    if (aad && aad_len > 0u) {
        rc = km3_op_update_aad(op, aad, aad_len, NULL);
        if (rc != 0) {
            km3_op_abort(op);
            return HKS_ERROR_HARDWARE_FAILURE;
        }
    }

    uint8_t *fin = NULL;
    uint32_t fin_len = 0;
    rc = km3_op_finish(op, plain, plain_len, NULL, 0, NULL, &fin, &fin_len);
    if (rc != 0 || !fin || fin_len <= 16u) {
        free(fin);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (fin_len > out_cap) {
        secure_zero(fin, fin_len);
        free(fin);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(out_ct, fin, fin_len);
    *out_ct_len = fin_len;
    secure_zero(fin, fin_len);
    free(fin);
    return HKS_SUCCESS;
}

static int hw_unseal_gcm_locked(const uint8_t *aad, uint32_t aad_len,
                                const uint8_t nonce12[12],
                                const uint8_t *ct, uint32_t ct_len,
                                uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len)
{
    if (!nonce12 || !ct || ct_len < 16u || !out_plain || !out_plain_len) return HKS_ERROR_INVALID_ARGUMENT;
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    const struct km3_key_param dp[] = {
        km3_param_i32(KM3_TAG_BLOCK_MODE, KM3_MODE_GCM),
        km3_param_i32(KM3_TAG_PADDING, KM3_PAD_NONE),
        km3_param_i32(KM3_TAG_MAC_LENGTH, 128),
        km3_param_bytes(KM3_TAG_NONCE, nonce12, 12u),
    };
    km3_op_t *op = NULL;
    int32_t rc = km3_begin(KM3_PURPOSE_DECRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                           dp, 4, NULL, &op, NULL, NULL, NULL);
    if (rc == KM3_ERR_KEY_REQUIRES_UPG && km3_upgrade_hw_wrap_locked() == HKS_SUCCESS) {
        rc = km3_begin(KM3_PURPOSE_DECRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                       dp, 4, NULL, &op, NULL, NULL, NULL);
    }
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (aad && aad_len > 0u) {
        rc = km3_op_update_aad(op, aad, aad_len, NULL);
        if (rc != 0) {
            km3_op_abort(op);
            return HKS_ERROR_HARDWARE_FAILURE;
        }
    }

    uint8_t *upd = NULL, *fin = NULL;
    uint32_t upd_len = 0, fin_len = 0;
    rc = km3_op_update(op, ct, ct_len, NULL, &upd, &upd_len);
    if (rc != 0) {
        free(upd);
        km3_op_abort(op);
        return HKS_ERROR_VERIFICATION_FAILED;
    }
    rc = km3_op_finish(op, NULL, 0, NULL, 0, NULL, &fin, &fin_len);
    if (rc != 0) {
        if (upd) { secure_zero(upd, upd_len); free(upd); }
        if (fin) { secure_zero(fin, fin_len); free(fin); }
        return HKS_ERROR_VERIFICATION_FAILED;
    }
    uint32_t total = upd_len + fin_len;
    if (total > out_cap) {
        if (upd) { secure_zero(upd, upd_len); free(upd); }
        if (fin) { secure_zero(fin, fin_len); free(fin); }
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    if (upd_len > 0u && upd) memcpy(out_plain, upd, upd_len);
    if (fin_len > 0u && fin) memcpy(out_plain + upd_len, fin, fin_len);
    *out_plain_len = total;
    if (upd) { secure_zero(upd, upd_len); free(upd); }
    if (fin) { secure_zero(fin, fin_len); free(fin); }
    return HKS_SUCCESS;
}

int dijun_crypto_hw_seal_blob(const uint8_t *aad, uint32_t aad_len,
                              const uint8_t *plain, uint32_t plain_len,
                              uint8_t nonce12[12],
                              uint8_t *out_ct, uint32_t out_cap, uint32_t *out_ct_len)
{
    pthread_mutex_lock(&g_km_mu);
    int rc = hw_seal_gcm_locked(aad, aad_len, plain, plain_len, nonce12, out_ct, out_cap, out_ct_len);
    pthread_mutex_unlock(&g_km_mu);
    return rc;
}

int dijun_crypto_hw_unseal_blob(const uint8_t *aad, uint32_t aad_len,
                                const uint8_t nonce12[12],
                                const uint8_t *ct, uint32_t ct_len,
                                uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len)
{
    pthread_mutex_lock(&g_km_mu);
    int rc = hw_unseal_gcm_locked(aad, aad_len, nonce12, ct, ct_len, out_plain, out_cap, out_plain_len);
    pthread_mutex_unlock(&g_km_mu);
    return rc;
}

int dijun_crypto_legacy_seal_mac(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32])
{
    if (!msg || !out_mac) return -EINVAL;
    pthread_mutex_lock(&g_km_mu);
    if (!g_crypto_ready || !g_has_legacy_kek) {
        pthread_mutex_unlock(&g_km_mu);
        return -ENOENT;
    }
    int rc = dijun_crypto_hmac_sha256(g_legacy_auth_token_key, sizeof(g_legacy_auth_token_key),
                                      msg, msg_len, out_mac);
    pthread_mutex_unlock(&g_km_mu);
    return rc;
}

/* ============================================================================
 * HUKS ParamSet Parsing
 * ============================================================================ */

struct parsed_params {
    uint32_t alg;
    uint32_t key_size;
    uint32_t param_count;
    uint32_t purpose;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t iter;
    uint32_t derive_size;
    uint32_t import_type;
    uint32_t ae_tag_len;
    uint32_t payload_len;
    uint32_t user_auth_type;
    uint32_t user_id;
    int32_t  specific_user_id;
    uint32_t storage_level;
    uint32_t access_token_id;
    uint32_t process_uid;
    uint32_t calling_pkg_type;
    uint32_t access_time;
    uint32_t uses_time;
    uint64_t is_key_handle;
    uint64_t crypto_ctx;
    bool     has_alg;
    bool     has_key_size;
    bool     has_purpose;
    bool     has_padding;
    bool     has_payload_len;
    bool     has_ae_tag_len;
    bool     has_user_auth_type;
    bool     has_user_id;
    bool     has_specific_user_id;
    bool     has_storage_level;
    bool     has_access_token_id;
    bool     has_process_uid;
    bool     has_is_key_alias;
    bool     is_key_alias;
    bool     has_screen_state;
    bool     screen_state;
    bool     no_auth_required;
    const uint8_t *nonce;        uint32_t nonce_len;
    const uint8_t *aad;          uint32_t aad_len;
    const uint8_t *ae_tag;       uint32_t ae_tag_blob_len;
    const uint8_t *auth_token;   uint32_t auth_token_len;
    const uint8_t *salt;         uint32_t salt_len;
    const uint8_t *info;         uint32_t info_len;
    const uint8_t *challenge;    uint32_t challenge_len;
    const uint8_t *app_id;       uint32_t app_id_len;
    const uint8_t *process_name; uint32_t process_name_len;
    const uint8_t *key_alias;    uint32_t key_alias_len;
    const uint8_t *mthw_blob;    uint32_t mthw_blob_len;
};

static uint32_t normalize_gcm_tag_bytes(uint32_t raw_val)
{
    if (raw_val >= 96u && raw_val <= 128u && (raw_val % 8u) == 0u) {
        return raw_val / 8u;
    }
    if (raw_val >= 12u && raw_val <= 16u) {
        return raw_val;
    }
    return 16u;
}

static int parse_hks_paramset(const uint8_t *raw, uint32_t raw_len, struct parsed_params *out)
{
    memset(out, 0, sizeof(*out));
    out->ae_tag_len = 16;
    if (!raw || raw_len == 0) return 0;
    if (raw_len < 8) return HKS_ERROR_INVALID_ARGUMENT;

    uint32_t ps_size = 0, ps_cnt = 0;
    memcpy(&ps_size, raw, 4);
    memcpy(&ps_cnt, raw + 4, 4);
    if (ps_size < 8 || ps_size > raw_len || ps_cnt > 128u) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    uint64_t tail_off = 8ULL + 24ULL * (uint64_t)ps_cnt;
    if (tail_off > ps_size) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    out->param_count = ps_cnt;

    uint32_t running_off = (uint32_t)tail_off;
    for (uint32_t i = 0; i < ps_cnt; ++i) {
        struct HksParam p;
        memcpy(&p, raw + 8u + i * sizeof(struct HksParam), sizeof(p));
        uint32_t tag_type = p.tag & (0xFu << 28);
        if (tag_type == HKS_TAG_TYPE_UINT || tag_type == HKS_TAG_TYPE_INT) {
            switch (p.tag) {
            case HKS_TAG_ALGORITHM:          out->alg = p.uint32Param; out->has_alg = true; break;
            case HKS_TAG_KEY_SIZE:           out->key_size = p.uint32Param; out->has_key_size = true; break;
            case HKS_TAG_PURPOSE:            out->purpose = p.uint32Param; out->has_purpose = true; break;
            case HKS_TAG_DIGEST:             out->digest = p.uint32Param; break;
            case HKS_TAG_PADDING:            out->padding = p.uint32Param; out->has_padding = true; break;
            case HKS_TAG_BLOCK_MODE:         out->block_mode = p.uint32Param; break;
            case HKS_TAG_ITERATION:          out->iter = p.uint32Param; break;
            case HKS_TAG_DERIVE_KEY_SIZE:    out->derive_size = p.uint32Param; break;
            case HKS_TAG_IMPORT_KEY_TYPE:    out->import_type = p.uint32Param; break;
            case HKS_TAG_AE_TAG_LEN:
                out->ae_tag_len = normalize_gcm_tag_bytes(p.uint32Param);
                out->has_ae_tag_len = true;
                break;
            case HKS_TAG_PAYLOAD_LEN:        out->payload_len = p.uint32Param; out->has_payload_len = true; break;
            case HKS_TAG_USER_AUTH_TYPE:     out->user_auth_type = p.uint32Param; out->has_user_auth_type = true; break;
            case HKS_TAG_USER_ID:            out->user_id = p.uint32Param; out->has_user_id = true; break;
            case HKS_TAG_SPECIFIC_USER_ID:   out->specific_user_id = p.int32Param; out->has_specific_user_id = true; break;
            case HKS_TAG_AUTH_STORAGE_LEVEL: out->storage_level = p.uint32Param; out->has_storage_level = true; break;
            case HKS_TAG_ACCESS_TOKEN_ID:    out->access_token_id = p.uint32Param; out->has_access_token_id = true; break;
            case HKS_TAG_CALLING_PKG_TYPE:   out->calling_pkg_type = p.uint32Param; break;
            case HKS_TAG_ACCESS_TIME:        out->access_time = p.uint32Param; break;
            case HKS_TAG_USES_TIME:          out->uses_time = p.uint32Param; break;
            default: break;
            }
        } else if (tag_type == HKS_TAG_TYPE_ULONG) {
            switch (p.tag) {
            case HKS_TAG_IS_KEY_HANDLE:      out->is_key_handle = p.uint64Param; break;
            case HKS_TAG_CRYPTO_CTX:         out->crypto_ctx = p.uint64Param; break;
            default: break;
            }
        } else if (tag_type == HKS_TAG_TYPE_BOOL) {
            switch (p.tag) {
            case HKS_TAG_NO_AUTH_REQUIRED:   out->no_auth_required = p.boolParam; break;
            case HKS_TAG_IS_KEY_ALIAS:       out->is_key_alias = p.boolParam; out->has_is_key_alias = true; break;
            case HKS_TAG_SCREEN_STATE:       out->screen_state = p.boolParam; out->has_screen_state = true; break;
            default: break;
            }
        } else if (tag_type == HKS_TAG_TYPE_BYTES) {
            uint32_t bsz = p.blob.size;
            if ((uint64_t)running_off + (uint64_t)bsz > ps_size) {
                return HKS_ERROR_INVALID_ARGUMENT;
            }
            const uint8_t *bptr = raw + running_off;
            running_off += bsz;
            switch (p.tag) {
            case HKS_TAG_NONCE:
            case HKS_TAG_IV:
                out->nonce = bptr; out->nonce_len = bsz; break;
            case HKS_TAG_ASSOCIATED_DATA:
            case HKS_TAG_AAD:
                out->aad = bptr; out->aad_len = bsz; break;
            case HKS_TAG_AE_TAG:
                out->ae_tag = bptr; out->ae_tag_blob_len = bsz; break;
            case HKS_TAG_AUTH_TOKEN:
                out->auth_token = bptr; out->auth_token_len = bsz; break;
            case HKS_TAG_SALT:
                out->salt = bptr; out->salt_len = bsz; break;
            case HKS_TAG_INFO:
            case HKS_TAG_DERIVE_FACTOR:
                out->info = bptr; out->info_len = bsz; break;
            case HKS_TAG_ATTESTATION_CHALLENGE:
                out->challenge = bptr; out->challenge_len = bsz; break;
            case HKS_TAG_ATTESTATION_APPLICATION_ID:
                out->app_id = bptr; out->app_id_len = bsz; break;
            case HKS_TAG_PROCESS_NAME:
                out->process_name = bptr; out->process_name_len = bsz;
                /* .115 HksGetProcessInfoForIPC: native SA processName is 4-byte LE uint32 uid (e.g. 05 0d 00 00 = 3333) */
                if (bsz == 4u) {
                    uint32_t raw_uid = 0u;
                    memcpy(&raw_uid, bptr, 4u);
                    if (bptr[0] >= '0' && bptr[0] <= '9' && bptr[1] >= '0' && bptr[1] <= '9' &&
                        bptr[2] >= '0' && bptr[2] <= '9' && bptr[3] >= '0' && bptr[3] <= '9') {
                        out->process_uid = (uint32_t)((bptr[0] - '0') * 1000u + (bptr[1] - '0') * 100u +
                                                      (bptr[2] - '0') * 10u + (bptr[3] - '0'));
                    } else {
                        out->process_uid = raw_uid;
                    }
                    out->has_process_uid = true;
                }
                break;
            case HKS_TAG_KEY_ALIAS:
                out->key_alias = bptr; out->key_alias_len = bsz; break;
            case HKS_TAG_KEY:
                out->mthw_blob = bptr; out->mthw_blob_len = bsz; break;
            default: break;
            }
        }
    }
    if (running_off > ps_size || (ps_size - running_off) >= 4u) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    return HKS_SUCCESS;
}

/* ============================================================================
 * External .mthw Key Store & Alias Registry
 * ============================================================================ */

static int format_ext_key_path(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN], char *out, size_t out_cap)
{
    if (g_keys_dir[0] == '\0') return -1;
    char hex[DIJUN_EXT_KEY_REF_LEN * 2u + 1u];
    sec_bytes_to_hex(key_ref, DIJUN_EXT_KEY_REF_LEN, hex);
    int n = snprintf(out, out_cap, "%s/%s.mthw", g_keys_dir, hex);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static int format_alias_refs_path(uint32_t peer_uid, const uint8_t *alias, uint32_t alias_len,
                                  char *out, size_t out_cap)
{
    if (g_keys_dir[0] == '\0' || !alias || alias_len == 0u) return -1;
    uint8_t digest[32];
    uint8_t buf[32 + 256];
    uint32_t copy_len = alias_len > 256u ? 256u : alias_len;
    memcpy(buf, &peer_uid, 4);
    memcpy(buf + 4, &alias_len, 4);
    memcpy(buf + 8, alias, copy_len);
    if (sha256_bytes(buf, 8u + copy_len, digest) != 0) return -1;
    char hex[65];
    sec_bytes_to_hex(digest, 32u, hex);
    int n = snprintf(out, out_cap, "%s/alias_%s.ref", g_keys_dir, hex);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static void zero_and_unlink(const char *path)
{
    if (!path) return;
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 262144) {
            uint8_t z[512];
            memset(z, 0, sizeof(z));
            off_t left = st.st_size;
            lseek(fd, 0, SEEK_SET);
            while (left > 0) {
                size_t chunk = (left > (off_t)sizeof(z)) ? sizeof(z) : (size_t)left;
                if (write(fd, z, chunk) <= 0) break;
                left -= (off_t)chunk;
            }
            (void)fsync(fd);
        }
        close(fd);
    }
    unlink(path);
}

static int read_ext_mthw_file_locked(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                     struct dijun_ext_mthw_hdr *out_hdr,
                                     uint8_t **out_buf, size_t *out_sz)
{
    char path[384];
    if (format_ext_key_path(key_ref, path, sizeof(path)) != 0) return HKS_ERROR_STORAGE_FAILURE;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return HKS_ERROR_NOT_EXIST;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(*out_hdr) || st.st_size > 131072) {
        close(fd);
        return HKS_ERROR_INVALID_KEY_FILE;
    }
    size_t fsize = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(fsize);
    if (!buf) {
        close(fd);
        return HKS_ERROR_MALLOC_FAIL;
    }
    size_t off = 0;
    while (off < fsize) {
        ssize_t r = read(fd, buf + off, fsize - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            secure_zero(buf, fsize);
            free(buf);
            return HKS_ERROR_STORAGE_FAILURE;
        }
        off += (size_t)r;
    }
    close(fd);

    struct dijun_ext_mthw_hdr hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != DIJUN_EXT_MTHW_MAGIC || hdr.version != DIJUN_EXT_MTHW_VERSION ||
        memcmp(hdr.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN) != 0 ||
        sizeof(hdr) + (uint64_t)hdr.payload_len + (uint64_t)hdr.pub_len + (uint64_t)hdr.certs_blob_len != fsize) {
        secure_zero(buf, fsize);
        free(buf);
        return HKS_ERROR_INVALID_KEY_FILE;
    }
    *out_hdr = hdr;
    *out_buf = buf;
    *out_sz  = fsize;
    return HKS_SUCCESS;
}

static int write_ext_mthw_file_locked(const struct dijun_ext_mthw_hdr *hdr,
                                      const uint8_t *payload, uint32_t payload_len,
                                      const uint8_t *pub_spki, uint32_t pub_len,
                                      const uint8_t *certs_blob, uint32_t certs_blob_len)
{
    char path[384];
    if (format_ext_key_path(hdr->key_ref, path, sizeof(path)) != 0) return HKS_ERROR_STORAGE_FAILURE;
    size_t total = sizeof(*hdr) + (size_t)payload_len + (size_t)pub_len + (size_t)certs_blob_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return HKS_ERROR_MALLOC_FAIL;
    size_t pos = 0;
    memcpy(buf + pos, hdr, sizeof(*hdr)); pos += sizeof(*hdr);
    if (payload_len > 0u && payload) { memcpy(buf + pos, payload, payload_len); pos += payload_len; }
    if (pub_len > 0u && pub_spki) { memcpy(buf + pos, pub_spki, pub_len); pos += pub_len; }
    if (certs_blob_len > 0u && certs_blob) { memcpy(buf + pos, certs_blob, certs_blob_len); pos += certs_blob_len; }
    int wrc = write_file_atomic_0600(path, buf, total);
    secure_zero(buf, total);
    free(buf);
    return (wrc == 0) ? HKS_SUCCESS : HKS_ERROR_STORAGE_FAILURE;
}

static void delete_external_key_ref_locked(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN])
{
    struct dijun_ext_mthw_hdr hdr;
    uint8_t *buf = NULL;
    size_t fsize = 0;
    if (read_ext_mthw_file_locked(key_ref, &hdr, &buf, &fsize) == HKS_SUCCESS) {
        if (hdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3 && hdr.payload_len > 0u && km3_is_online()) {
            (void)km3_delete_key(buf + sizeof(hdr), hdr.payload_len);
        }
        secure_zero(buf, fsize);
        free(buf);
    }
    char path[384];
    if (format_ext_key_path(key_ref, path, sizeof(path)) == 0) {
        zero_and_unlink(path);
    }
}

static void record_alias_ref_locked(uint32_t peer_uid, const uint8_t *alias, uint32_t alias_len,
                                    const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN])
{
    char rpath[384];
    if (format_alias_refs_path(peer_uid, alias, alias_len, rpath, sizeof(rpath)) != 0) return;

    struct {
        uint32_t magic;
        uint32_t count;
        uint8_t  refs[16][DIJUN_EXT_KEY_REF_LEN];
    } rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = DIJUN_ALIAS_REF_MAGIC;

    int fd = open(rpath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat rst;
        ssize_t n = (fstat(fd, &rst) == 0 && S_ISREG(rst.st_mode)) ? read(fd, &rec, sizeof(rec)) : -1;
        close(fd);
        if (n < 8 || rec.magic != DIJUN_ALIAS_REF_MAGIC || rec.count > 16u) {
            memset(&rec, 0, sizeof(rec));
            rec.magic = DIJUN_ALIAS_REF_MAGIC;
        }
    }

    for (uint32_t i = 0; i < rec.count; ++i) {
        if (memcmp(rec.refs[i], key_ref, DIJUN_EXT_KEY_REF_LEN) == 0) return;
    }
    if (rec.count == 16u) {
        delete_external_key_ref_locked(rec.refs[0]);
        memmove(rec.refs[0], rec.refs[1], 15u * DIJUN_EXT_KEY_REF_LEN);
        rec.count = 15u;
    }
    memcpy(rec.refs[rec.count], key_ref, DIJUN_EXT_KEY_REF_LEN);
    rec.count++;
    (void)write_file_atomic_0600(rpath, (const uint8_t *)&rec, 8u + (size_t)rec.count * DIJUN_EXT_KEY_REF_LEN);
}

static void delete_alias_refs_locked(uint32_t peer_uid, const uint8_t *alias, uint32_t alias_len)
{
    char rpath[384];
    if (format_alias_refs_path(peer_uid, alias, alias_len, rpath, sizeof(rpath)) != 0) return;
    struct {
        uint32_t magic;
        uint32_t count;
        uint8_t  refs[16][DIJUN_EXT_KEY_REF_LEN];
    } rec;
    memset(&rec, 0, sizeof(rec));
    int fd = open(rpath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat rst;
        ssize_t n = (fstat(fd, &rst) == 0 && S_ISREG(rst.st_mode)) ? read(fd, &rec, sizeof(rec)) : -1;
        close(fd);
        if (n >= 8 && rec.magic == DIJUN_ALIAS_REF_MAGIC && rec.count <= 16u) {
            for (uint32_t i = 0; i < rec.count; ++i) {
                delete_external_key_ref_locked(rec.refs[i]);
            }
        }
    }
    zero_and_unlink(rpath);
}

static void ext_hdr_aad(const struct dijun_ext_mthw_hdr *h, uint8_t out_aad[48])
{
    memset(out_aad, 0, 48);
    memcpy(out_aad, h->key_ref, 16);
    memcpy(out_aad + 16, &h->alg, 4);
    memcpy(out_aad + 20, &h->key_size, 4);
    memcpy(out_aad + 24, &h->purpose, 4);
    memcpy(out_aad + 28, &h->digest, 4);
    memcpy(out_aad + 32, &h->padding, 4);
    memcpy(out_aad + 36, &h->block_mode, 4);
    memcpy(out_aad + 40, &h->owner_uid, 4);
    memcpy(out_aad + 44, &h->key_kind, 2);
}

static int seal_keyblob_hw_locked(uint32_t peer_uid,
                                  uint32_t key_kind,
                                  uint32_t alg,
                                  uint32_t key_size,
                                  uint32_t purpose,
                                  uint32_t digest,
                                  uint32_t padding,
                                  uint32_t block_mode,
                                  uint32_t user_auth_type,
                                  const uint8_t *secret_or_km3blob, uint32_t sec_len,
                                  const uint8_t *pub_spki, uint32_t pub_len,
                                  uint32_t cert_cnt,
                                  const uint8_t *certs_blob, uint32_t certs_blob_len,
                                  const uint8_t *chal_sha256, bool has_chal,
                                  const uint8_t *alias, uint32_t alias_len,
                                  uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;
    if (out_cap < DIJUN_OUTER_MTHW_FIXED_LEN) return HKS_ERROR_BUFFER_TOO_SMALL;
    if (g_keys_dir[0] == '\0') return HKS_ERROR_STORAGE_FAILURE;

    uint8_t ext_ref[DIJUN_EXT_KEY_REF_LEN];
    if (g_ossl.RAND_bytes(ext_ref, sizeof(ext_ref)) != 1) return HKS_ERROR_CRYPTO_ENGINE_ERROR;

    struct dijun_ext_mthw_hdr fhdr;
    memset(&fhdr, 0, sizeof(fhdr));
    fhdr.magic      = DIJUN_EXT_MTHW_MAGIC;
    fhdr.version    = DIJUN_EXT_MTHW_VERSION;
    fhdr.key_kind   = (uint16_t)key_kind;
    memcpy(fhdr.key_ref, ext_ref, DIJUN_EXT_KEY_REF_LEN);
    fhdr.alg        = alg;
    fhdr.key_size   = key_size;
    fhdr.purpose    = purpose;
    fhdr.digest     = digest;
    fhdr.padding    = padding;
    fhdr.block_mode = block_mode;
    fhdr.owner_uid  = peer_uid;
    fhdr.pub_len    = pub_len;
    fhdr.cert_cnt   = cert_cnt;
    fhdr.certs_blob_len = certs_blob_len;
    if (has_chal && chal_sha256) {
        memcpy(fhdr.chal_sha256, chal_sha256, 32);
        fhdr.has_chal = 1u;
    }
    if (user_auth_type != 0u) {
        fhdr.has_chal |= ((user_auth_type & 0xFFFFu) << 16);
    }

    uint8_t wrapped_buf[DIJUN_MAX_SECRET_BUF + 64u];
    const uint8_t *disk_payload = NULL;
    uint32_t disk_payload_len = 0;

    if (key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
        disk_payload = secret_or_km3blob;
        disk_payload_len = sec_len;
    } else {
        uint8_t aad[48];
        ext_hdr_aad(&fhdr, aad);
        int wrc = hw_seal_gcm_locked(aad, sizeof(aad), secret_or_km3blob, sec_len,
                                     fhdr.nonce, wrapped_buf, sizeof(wrapped_buf), &disk_payload_len);
        if (wrc != HKS_SUCCESS) {
            secure_zero(wrapped_buf, sizeof(wrapped_buf));
            return wrc;
        }
        disk_payload = wrapped_buf;
    }
    fhdr.payload_len = disk_payload_len;

    int frc = write_ext_mthw_file_locked(&fhdr, disk_payload, disk_payload_len,
                                         pub_spki, pub_len, certs_blob, certs_blob_len);
    secure_zero(wrapped_buf, sizeof(wrapped_buf));
    if (frc != HKS_SUCCESS) return frc;

    if (alias && alias_len > 0u) {
        record_alias_ref_locked(peer_uid, alias, alias_len, ext_ref);
    }

    const uint32_t hdr_bytes = (uint32_t)sizeof(struct dijun_mthw_hdr);
    const uint32_t mthw_len  = hdr_bytes + DIJUN_EXT_KEY_REF_LEN;
    const uint32_t param_cnt = 10u;
    const uint32_t hdr_ps    = 8u + param_cnt * (uint32_t)sizeof(struct HksParam);

    uint32_t total = hdr_ps + mthw_len;
    if (total > out_cap) {
        delete_external_key_ref_locked(ext_ref);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }

    struct HksParamSet outer;
    outer.paramSetSize = total;
    outer.paramsCnt    = param_cnt;

    struct HksParam kparams[10];
    memset(kparams, 0, sizeof(kparams));
    kparams[0].tag = HKS_TAG_USER_ID;           kparams[0].uint32Param = peer_uid;
    kparams[1].tag = HKS_TAG_KEY_VERSION;       kparams[1].uint32Param = 3u;
    kparams[2].tag = HKS_TAG_ALGORITHM;         kparams[2].uint32Param = alg;
    kparams[3].tag = HKS_TAG_KEY_FLAG;          kparams[3].uint32Param = 0u;
    kparams[4].tag = HKS_TAG_KEY_SIZE;          kparams[4].uint32Param = key_size;
    kparams[5].tag = HKS_TAG_PURPOSE;           kparams[5].uint32Param = purpose;
    kparams[6].tag = HKS_TAG_DIGEST;            kparams[6].uint32Param = digest;
    kparams[7].tag = HKS_TAG_PADDING;           kparams[7].uint32Param = padding;
    kparams[8].tag = HKS_TAG_BLOCK_MODE;        kparams[8].uint32Param = block_mode;
    kparams[9].tag = HKS_TAG_KEY;               kparams[9].blob.size   = mthw_len;

    struct dijun_mthw_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_MTHW_MAGIC;
    hdr.version     = DIJUN_MTHW_VERSION;
    hdr.backend_flg = (uint16_t)(DIJUN_MTHW_FLAG_HW_KEYMINT |
                                 DIJUN_MTHW_FLAG_KM3_SEALED |
                                 DIJUN_MTHW_FLAG_EXTERNAL_REF);
    hdr.alg         = alg;
    hdr.key_size    = key_size;
    hdr.purpose     = purpose;
    hdr.digest      = digest;
    hdr.padding     = padding;
    hdr.block_mode  = block_mode;
    hdr.key_kind    = key_kind;
    hdr.owner_uid   = peer_uid;
    memcpy(hdr.nonce, fhdr.nonce, sizeof(hdr.nonce));
    if (user_auth_type != 0u) {
        uint32_t ua = user_auth_type & 0xFFFFu;
        memcpy(hdr.reserved, &ua, sizeof(ua));
    }
    hdr.ct_len      = DIJUN_EXT_KEY_REF_LEN;
    hdr.pub_len     = 0u;

    memcpy(out, &outer, 8);
    memcpy(out + 8, kparams, sizeof(kparams));
    memcpy(out + hdr_ps, &hdr, hdr_bytes);
    memcpy(out + hdr_ps + hdr_bytes, ext_ref, DIJUN_EXT_KEY_REF_LEN);
    *out_len = total;
    secure_zero(ext_ref, sizeof(ext_ref));
    return HKS_SUCCESS;
}

static int format_legacy_ext_mtkb_path(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                       char *out, size_t out_cap)
{
    if (g_keys_dir[0] == '\0') return -1;
    char hex[DIJUN_EXT_KEY_REF_LEN * 2u + 1u];
    sec_bytes_to_hex(key_ref, DIJUN_EXT_KEY_REF_LEN, hex);
    int n = snprintf(out, out_cap, "%s/%s.mtkb", g_keys_dir, hex);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static int unseal_legacy_mtkb_locked(uint32_t peer_uid,
                                     const uint8_t *blob, uint32_t blob_len,
                                     const struct parsed_params *pp,
                                     struct dijun_mthw_hdr *out_hdr,
                                     uint8_t *out_secret, uint32_t secret_cap, uint32_t *out_secret_len,
                                     uint8_t *out_pub, uint32_t pub_cap, uint32_t *out_pub_len,
                                     const char **out_stage)
{
    if (!pp->mthw_blob || pp->mthw_blob_len < sizeof(struct dijun_mtkb_hdr)) {
        if (out_stage) *out_stage = "legacy_mtkb_minlen";
        return HKS_ERROR_NOT_EXIST;
    }
    struct dijun_mtkb_hdr hdr;
    memcpy(&hdr, pp->mthw_blob, sizeof(hdr));
    if (hdr.magic != DIJUN_MTKB_MAGIC || hdr.version != DIJUN_MTKB_VERSION) {
        if (out_stage) *out_stage = "legacy_mtkb_hdr";
        return HKS_ERROR_NOT_EXIST;
    }
    if (hdr.owner_uid != peer_uid) {
        if (out_stage) *out_stage = "legacy_mtkb_uid";
        return HKS_ERROR_NO_PERMISSION;
    }
    if (!g_has_legacy_kek) {
        /* Orphaned legacy software keyblob after KEK migration -> -13 triggers clean MTHW rebuild */
        if (out_stage) *out_stage = "legacy_mtkb_orphan";
        return HKS_ERROR_NOT_EXIST;
    }
    if (hdr.ct_len == 0u || hdr.ct_len > DIJUN_MAX_SECRET_BUF ||
        sizeof(hdr) + (uint64_t)hdr.ct_len + (uint64_t)hdr.pub_len != pp->mthw_blob_len) {
        if (out_stage) *out_stage = "legacy_mtkb_size";
        return HKS_ERROR_NOT_EXIST;
    }

    uint32_t outer_hdr_len = (uint32_t)(pp->mthw_blob - blob);
    if (outer_hdr_len >= blob_len) {
        if (out_stage) *out_stage = "legacy_mtkb_off";
        return HKS_ERROR_NOT_EXIST;
    }
    const uint8_t *ct_ptr  = pp->mthw_blob + sizeof(hdr);
    const uint8_t *pub_ptr = ct_ptr + hdr.ct_len;
    uint8_t tag_copy[16];
    memcpy(tag_copy, hdr.gcm_tag, 16u);

    uint8_t tmp_plain[DIJUN_MAX_SECRET_BUF];
    OSSL_CIPHER_CTX *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (!ctx) return HKS_ERROR_MALLOC_FAIL;
    int l1 = 0, l2 = 0;
    bool ok = (g_ossl.EVP_DecryptInit_ex(ctx, g_ossl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1) &&
              (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_IVLEN, 12, NULL) == 1) &&
              (g_ossl.EVP_DecryptInit_ex(ctx, NULL, NULL, g_legacy_master_kek, hdr.iv) == 1) &&
              (g_ossl.EVP_DecryptUpdate(ctx, NULL, &l1, blob, (int)outer_hdr_len) == 1) &&
              (g_ossl.EVP_DecryptUpdate(ctx, NULL, &l1, (const uint8_t *)&hdr,
                                        (int)offsetof(struct dijun_mtkb_hdr, gcm_tag)) == 1) &&
              (hdr.pub_len == 0u || g_ossl.EVP_DecryptUpdate(ctx, NULL, &l1, pub_ptr, (int)hdr.pub_len) == 1) &&
              (g_ossl.EVP_DecryptUpdate(ctx, tmp_plain, &l1, ct_ptr, (int)hdr.ct_len) == 1) &&
              (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_TAG, 16, tag_copy) == 1) &&
              (g_ossl.EVP_DecryptFinal_ex(ctx, tmp_plain + l1, &l2) == 1);
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok || (uint32_t)(l1 + l2) != hdr.ct_len) {
        secure_zero(tmp_plain, sizeof(tmp_plain));
        if (out_stage) *out_stage = "legacy_mtkb_kek_rotated";
        return HKS_ERROR_NOT_EXIST;
    }

    uint32_t final_sec_len = hdr.ct_len;
    uint32_t final_pub_len = hdr.pub_len;
    uint8_t  final_pub_buf[2048];
    if (final_pub_len > 0u && final_pub_len <= sizeof(final_pub_buf)) {
        memcpy(final_pub_buf, pub_ptr, final_pub_len);
    }

    if ((hdr.backend_flg & DIJUN_MTKB_FLAG_EXTERNAL_REF) != 0u) {
        if (hdr.ct_len != DIJUN_EXT_KEY_REF_LEN) {
            secure_zero(tmp_plain, sizeof(tmp_plain));
            if (out_stage) *out_stage = "legacy_ext_ref_len";
            return HKS_ERROR_NOT_EXIST;
        }
        uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN];
        memcpy(key_ref, tmp_plain, DIJUN_EXT_KEY_REF_LEN);
        secure_zero(tmp_plain, DIJUN_EXT_KEY_REF_LEN);

        char epath[384];
        if (format_legacy_ext_mtkb_path(key_ref, epath, sizeof(epath)) != 0) {
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_path";
            return HKS_ERROR_NOT_EXIST;
        }
        int efd = open(epath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (efd < 0) {
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_missing";
            return HKS_ERROR_NOT_EXIST;
        }
        struct stat est;
        if (fstat(efd, &est) != 0 ||
            !S_ISREG(est.st_mode) ||
            est.st_size < (off_t)sizeof(struct dijun_ext_keyfile_hdr) ||
            est.st_size > (off_t)(sizeof(struct dijun_ext_keyfile_hdr) + DIJUN_MAX_SECRET_BUF + 2048u)) {
            close(efd);
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_size";
            return HKS_ERROR_NOT_EXIST;
        }
        size_t efsize = (size_t)est.st_size;
        uint8_t *efbuf = (uint8_t *)malloc(efsize);
        if (!efbuf) {
            close(efd);
            secure_zero(key_ref, sizeof(key_ref));
            return HKS_ERROR_MALLOC_FAIL;
        }
        size_t roff = 0;
        while (roff < efsize) {
            ssize_t rn = read(efd, efbuf + roff, efsize - roff);
            if (rn <= 0) {
                if (rn < 0 && errno == EINTR) continue;
                break;
            }
            roff += (size_t)rn;
        }
        close(efd);
        if (roff != efsize) {
            secure_zero(efbuf, efsize);
            free(efbuf);
            secure_zero(key_ref, sizeof(key_ref));
            return HKS_ERROR_NOT_EXIST;
        }
        struct dijun_ext_keyfile_hdr efh;
        memcpy(&efh, efbuf, sizeof(efh));
        if (efh.magic != DIJUN_EXT_KEYFILE_MAGIC || efh.version != DIJUN_EXT_KEYFILE_VERSION ||
            memcmp(efh.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN) != 0 ||
            efh.ct_len == 0u || efh.ct_len > sizeof(tmp_plain) || efh.pub_len > sizeof(final_pub_buf) ||
            sizeof(efh) + (uint64_t)efh.ct_len + (uint64_t)efh.pub_len != (uint64_t)efsize) {
            secure_zero(efbuf, efsize);
            free(efbuf);
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_hdr";
            return HKS_ERROR_NOT_EXIST;
        }
        if (efh.owner_uid != peer_uid) {
            secure_zero(efbuf, efsize);
            free(efbuf);
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_uid";
            return HKS_ERROR_NO_PERMISSION;
        }
        const uint8_t *ect = efbuf + sizeof(efh);
        const uint8_t *epub = ect + efh.ct_len;
        uint8_t etag[16];
        memcpy(etag, efh.gcm_tag, 16u);
        OSSL_CIPHER_CTX *ectx = g_ossl.EVP_CIPHER_CTX_new();
        if (!ectx) {
            secure_zero(efbuf, efsize);
            free(efbuf);
            secure_zero(key_ref, sizeof(key_ref));
            return HKS_ERROR_MALLOC_FAIL;
        }
        int el1 = 0, el2 = 0;
        bool eok = (g_ossl.EVP_DecryptInit_ex(ectx, g_ossl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1) &&
                   (g_ossl.EVP_CIPHER_CTX_ctrl(ectx, OSSL_CTRL_GCM_SET_IVLEN, 12, NULL) == 1) &&
                   (g_ossl.EVP_DecryptInit_ex(ectx, NULL, NULL, g_legacy_master_kek, efh.iv) == 1) &&
                   (g_ossl.EVP_DecryptUpdate(ectx, NULL, &el1, (const uint8_t *)&efh,
                                             (int)offsetof(struct dijun_ext_keyfile_hdr, gcm_tag)) == 1) &&
                   (efh.pub_len == 0u || g_ossl.EVP_DecryptUpdate(ectx, NULL, &el1, epub, (int)efh.pub_len) == 1) &&
                   (g_ossl.EVP_DecryptUpdate(ectx, tmp_plain, &el1, ect, (int)efh.ct_len) == 1) &&
                   (g_ossl.EVP_CIPHER_CTX_ctrl(ectx, OSSL_CTRL_GCM_SET_TAG, 16, etag) == 1) &&
                   (g_ossl.EVP_DecryptFinal_ex(ectx, tmp_plain + el1, &el2) == 1);
        g_ossl.EVP_CIPHER_CTX_free(ectx);
        if (!eok || (uint32_t)(el1 + el2) != efh.ct_len) {
            secure_zero(tmp_plain, sizeof(tmp_plain));
            secure_zero(efbuf, efsize);
            free(efbuf);
            secure_zero(key_ref, sizeof(key_ref));
            if (out_stage) *out_stage = "legacy_ext_kek_rotated";
            return HKS_ERROR_NOT_EXIST;
        }
        final_sec_len = efh.ct_len;
        final_pub_len = efh.pub_len;
        if (final_pub_len > 0u) memcpy(final_pub_buf, epub, final_pub_len);
        secure_zero(efbuf, efsize);
        free(efbuf);
        secure_zero(key_ref, sizeof(key_ref));
    }

    if (out_secret && out_secret_len) {
        if (final_sec_len > secret_cap) {
            secure_zero(tmp_plain, sizeof(tmp_plain));
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        memcpy(out_secret, tmp_plain, final_sec_len);
        *out_secret_len = final_sec_len;
    }
    if (out_pub && out_pub_len) {
        if (final_pub_len > pub_cap) {
            secure_zero(tmp_plain, sizeof(tmp_plain));
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        if (final_pub_len > 0u) memcpy(out_pub, final_pub_buf, final_pub_len);
        *out_pub_len = final_pub_len;
    }

    memset(out_hdr, 0, sizeof(*out_hdr));
    out_hdr->magic       = DIJUN_MTKB_MAGIC;
    out_hdr->version     = DIJUN_MTKB_VERSION;
    out_hdr->backend_flg = hdr.backend_flg;
    out_hdr->alg         = hdr.alg;
    out_hdr->key_size    = hdr.key_size;
    out_hdr->purpose     = hdr.purpose;
    out_hdr->digest      = hdr.digest;
    out_hdr->padding     = hdr.padding;
    out_hdr->block_mode  = hdr.block_mode;
    out_hdr->key_kind    = DIJUN_MTHW_KIND_KM3_WRAPPED;
    out_hdr->owner_uid   = hdr.owner_uid;
    out_hdr->ct_len      = final_sec_len;
    out_hdr->pub_len     = final_pub_len;
    if (out_stage) *out_stage = "legacy_mtkb_ok";
    secure_zero(tmp_plain, sizeof(tmp_plain));
    return HKS_SUCCESS;
}

static int parse_outer_mthw_locked(uint32_t peer_uid,
                                   const uint8_t *blob, uint32_t blob_len,
                                   struct dijun_mthw_hdr *out_hdr,
                                   uint8_t out_ref[DIJUN_EXT_KEY_REF_LEN],
                                   const char **out_stage)
{
    if (!blob || blob_len < 8u + sizeof(struct dijun_mthw_hdr)) {
        if (out_stage) *out_stage = "outer_minlen";
        return HKS_ERROR_INVALID_KEY_FILE;
    }
    struct parsed_params pp;
    if (parse_hks_paramset(blob, blob_len, &pp) != HKS_SUCCESS ||
        !pp.mthw_blob || pp.mthw_blob_len < sizeof(struct dijun_mthw_hdr)) {
        if (out_stage) *out_stage = "outer_ps";
        return HKS_ERROR_INVALID_KEY_FILE;
    }
    uint32_t raw_magic = 0;
    memcpy(&raw_magic, pp.mthw_blob, 4);
    if (raw_magic == DIJUN_MTKB_MAGIC) {
        if (out_stage) *out_stage = "legacy_mtkb_orphan";
        return HKS_ERROR_NOT_EXIST;
    }
    struct dijun_mthw_hdr hdr;
    memcpy(&hdr, pp.mthw_blob, sizeof(hdr));
    if (hdr.magic != DIJUN_MTHW_MAGIC || hdr.version != DIJUN_MTHW_VERSION ||
        (hdr.backend_flg & DIJUN_MTHW_FLAG_EXTERNAL_REF) == 0u ||
        hdr.ct_len != DIJUN_EXT_KEY_REF_LEN ||
        sizeof(hdr) + (uint64_t)hdr.ct_len != pp.mthw_blob_len) {
        if (out_stage) *out_stage = "outer_magic";
        return HKS_ERROR_INVALID_KEY_FILE;
    }
    if (hdr.owner_uid != peer_uid) {
        if (out_stage) *out_stage = "outer_uid";
        return HKS_ERROR_NO_PERMISSION;
    }
    *out_hdr = hdr;
    memcpy(out_ref, pp.mthw_blob + sizeof(hdr), DIJUN_EXT_KEY_REF_LEN);
    return HKS_SUCCESS;
}

static int unseal_keyblob_hw_locked(uint32_t peer_uid,
                                    const uint8_t *blob, uint32_t blob_len,
                                    struct dijun_mthw_hdr *out_hdr,
                                    uint8_t *out_secret, uint32_t secret_cap, uint32_t *out_secret_len,
                                    uint8_t *out_pub, uint32_t pub_cap, uint32_t *out_pub_len,
                                    uint8_t out_ext_ref[DIJUN_EXT_KEY_REF_LEN],
                                    struct dijun_ext_mthw_hdr *out_fhdr,
                                    uint8_t **out_certs_blob, uint32_t *out_certs_len,
                                    const char **out_stage)
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) {
        if (out_stage) *out_stage = "hw_offline";
        return hrc;
    }

    /* Inspect outer magic first to support controlled legacy MTKB one-way read/upgrade
     * and P1-HUKS orphan recovery (-13 HKS_ERROR_NOT_EXIST). */
    if (blob && blob_len >= 8u + sizeof(struct dijun_mthw_hdr)) {
        struct parsed_params pp_pre;
        if (parse_hks_paramset(blob, blob_len, &pp_pre) == HKS_SUCCESS &&
            pp_pre.mthw_blob && pp_pre.mthw_blob_len >= 4u) {
            uint32_t raw_magic = 0;
            memcpy(&raw_magic, pp_pre.mthw_blob, 4u);
            if (raw_magic == DIJUN_MTKB_MAGIC) {
                if (out_ext_ref) memset(out_ext_ref, 0, DIJUN_EXT_KEY_REF_LEN);
                if (out_fhdr) memset(out_fhdr, 0, sizeof(*out_fhdr));
                if (out_certs_blob) *out_certs_blob = NULL;
                if (out_certs_len) *out_certs_len = 0u;
                return unseal_legacy_mtkb_locked(peer_uid, blob, blob_len, &pp_pre,
                                                 out_hdr, out_secret, secret_cap, out_secret_len,
                                                 out_pub, pub_cap, out_pub_len, out_stage);
            }
        }
    }

    struct dijun_mthw_hdr hdr;
    uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN];
    int orc = parse_outer_mthw_locked(peer_uid, blob, blob_len, &hdr, key_ref, out_stage);
    if (orc != HKS_SUCCESS) return orc;

    struct dijun_ext_mthw_hdr fhdr;
    uint8_t *fbuf = NULL;
    size_t fsize = 0;
    int rrc = read_ext_mthw_file_locked(key_ref, &fhdr, &fbuf, &fsize);
    if (rrc != HKS_SUCCESS) {
        if (out_stage) *out_stage = (rrc == HKS_ERROR_NOT_EXIST) ? "ext_missing" : "ext_io";
        return rrc;
    }
    if (fhdr.owner_uid != peer_uid) {
        secure_zero(fbuf, fsize);
        free(fbuf);
        if (out_stage) *out_stage = "ext_uid";
        return HKS_ERROR_NO_PERMISSION;
    }
    if (fhdr.alg != hdr.alg || fhdr.key_size != hdr.key_size || fhdr.key_kind != hdr.key_kind) {
        secure_zero(fbuf, fsize);
        free(fbuf);
        if (out_stage) *out_stage = "ext_meta_mismatch";
        return HKS_ERROR_NOT_EXIST;
    }
    if (fhdr.pub_len > pub_cap) {
        secure_zero(fbuf, fsize);
        free(fbuf);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }

    const uint8_t *disk_payload = fbuf + sizeof(fhdr);
    const uint8_t *disk_pub     = disk_payload + fhdr.payload_len;
    const uint8_t *disk_certs   = disk_pub + fhdr.pub_len;

    if (out_secret && out_secret_len) {
        if (fhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
            if (fhdr.payload_len > secret_cap) {
                secure_zero(fbuf, fsize);
                free(fbuf);
                return HKS_ERROR_BUFFER_TOO_SMALL;
            }
            memcpy(out_secret, disk_payload, fhdr.payload_len);
            *out_secret_len = fhdr.payload_len;
        } else {
            uint8_t aad[48];
            ext_hdr_aad(&fhdr, aad);
            int urc = hw_unseal_gcm_locked(aad, sizeof(aad), fhdr.nonce,
                                           disk_payload, fhdr.payload_len,
                                           out_secret, secret_cap, out_secret_len);
            if (urc != HKS_SUCCESS) {
                secure_zero(fbuf, fsize);
                free(fbuf);
                /* P1-HUKS unified rule: outer keyblob unseal failure after KEK
                 * rotation maps to HKS_ERROR_NOT_EXIST (-13) so OHOS rebuilds cleanly,
                 * while genuine data ciphertext tag failures still return -38. */
                if (urc == HKS_ERROR_VERIFICATION_FAILED) {
                    if (out_stage) *out_stage = "mthw_kek_rotated";
                    return HKS_ERROR_NOT_EXIST;
                }
                if (out_stage) *out_stage = "hw_unseal";
                return urc;
            }
        }
    }
    if (out_pub && out_pub_len) {
        if (fhdr.pub_len > 0u) memcpy(out_pub, disk_pub, fhdr.pub_len);
        *out_pub_len = fhdr.pub_len;
    }
    if (out_certs_blob && out_certs_len) {
        *out_certs_blob = NULL;
        *out_certs_len  = 0;
        if (fhdr.certs_blob_len > 0u) {
            uint8_t *cb = (uint8_t *)malloc(fhdr.certs_blob_len);
            if (!cb) {
                secure_zero(fbuf, fsize);
                free(fbuf);
                return HKS_ERROR_MALLOC_FAIL;
            }
            memcpy(cb, disk_certs, fhdr.certs_blob_len);
            *out_certs_blob = cb;
            *out_certs_len  = fhdr.certs_blob_len;
        }
    }
    if (out_fhdr) *out_fhdr = fhdr;
    if (out_ext_ref) memcpy(out_ext_ref, key_ref, DIJUN_EXT_KEY_REF_LEN);
    {
        uint32_t disk_ua = (fhdr.has_chal >> 16) & 0xFFFFu;
        if (disk_ua != 0u) {
            memcpy(hdr.reserved, &disk_ua, sizeof(disk_ua));
        }
    }
    *out_hdr = hdr;
    secure_zero(fbuf, fsize);
    free(fbuf);
    return HKS_SUCCESS;
}

/* ============================================================================
 * Software-Sealed Primitives (AES/HMAC/HKDF/PBKDF2/ECDH after HW TEE unseal)
 * ============================================================================ */

static const OSSL_MD *select_md(uint32_t digest)
{
    switch (digest) {
    case HKS_DIGEST_SHA1:   return g_ossl.EVP_sha1();
    case HKS_DIGEST_SHA224: return g_ossl.EVP_sha224();
    case HKS_DIGEST_SHA384: return g_ossl.EVP_sha384();
    case HKS_DIGEST_SHA512: return g_ossl.EVP_sha512();
    case HKS_DIGEST_SHA256:
    default:                return g_ossl.EVP_sha256();
    }
}

static uint32_t md_byte_len(uint32_t digest)
{
    switch (digest) {
    case HKS_DIGEST_SHA1:   return 20;
    case HKS_DIGEST_SHA224: return 28;
    case HKS_DIGEST_SHA384: return 48;
    case HKS_DIGEST_SHA512: return 64;
    case HKS_DIGEST_SHA256:
    default:                return 32;
    }
}

static int compute_hkdf(uint32_t digest,
                        const uint8_t *ikm, uint32_t ikm_len,
                        const uint8_t *salt, uint32_t salt_len,
                        const uint8_t *info, uint32_t info_len,
                        uint8_t *okm, uint32_t okm_len)
{
    const OSSL_MD *md = select_md(digest);
    uint32_t hlen = md_byte_len(digest);
    if (okm_len == 0 || okm_len > 255u * hlen) return HKS_ERROR_INVALID_ARGUMENT;

    uint8_t zero_salt[64];
    memset(zero_salt, 0, sizeof(zero_salt));
    const uint8_t *eff_salt = (salt && salt_len > 0) ? salt : zero_salt;
    uint32_t eff_slen = (salt && salt_len > 0) ? salt_len : hlen;

    uint8_t prk[64];
    unsigned int prk_len = 0;
    if (!g_ossl.HMAC(md, eff_salt, (int)eff_slen, ikm, ikm_len, prk, &prk_len)) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }

    uint8_t t[64];
    uint8_t msg[64 + 512 + 1];
    if (info_len > 512u) {
        secure_zero(prk, sizeof(prk));
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    uint32_t tlen = 0;
    uint32_t pos = 0;
    uint8_t ctr = 1;
    while (pos < okm_len) {
        uint32_t mlen = 0;
        if (tlen > 0) { memcpy(msg, t, tlen); mlen += tlen; }
        if (info && info_len > 0) { memcpy(msg + mlen, info, info_len); mlen += info_len; }
        msg[mlen++] = ctr++;
        unsigned int olen = 0;
        if (!g_ossl.HMAC(md, prk, (int)prk_len, msg, mlen, t, &olen)) {
            secure_zero(prk, sizeof(prk));
            secure_zero(t, sizeof(t));
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        tlen = olen;
        uint32_t cp = (okm_len - pos < tlen) ? (okm_len - pos) : tlen;
        memcpy(okm + pos, t, cp);
        pos += cp;
    }
    secure_zero(prk, sizeof(prk));
    secure_zero(t, sizeof(t));
    secure_zero(msg, sizeof(msg));
    return HKS_SUCCESS;
}

static int verify_key_user_auth_token_locked(const struct dijun_mthw_hdr *mhdr,
                                             const uint8_t *tok_raw,
                                             uint32_t tok_len)
{
    if (!mhdr) return HKS_SUCCESS;
    uint32_t req_auth = 0u;
    memcpy(&req_auth, mhdr->reserved, sizeof(req_auth));
    req_auth &= 0xFFFFu;
    if (req_auth == 0u) {
        return HKS_SUCCESS;
    }
    if (!tok_raw || tok_len < sizeof(struct dijun_hw_auth_token)) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    struct dijun_hw_auth_token tok;
    memcpy(&tok, tok_raw, sizeof(tok));
    if (tok.version != 0u) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    uint8_t hmac_nz = 0u;
    for (size_t i = 0; i < sizeof(tok.hmac); ++i) {
        hmac_nz |= tok.hmac[i];
    }
    if (hmac_nz == 0u) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    uint32_t at_host = tok.authenticator_type;
    uint32_t at_be   = __builtin_bswap32(tok.authenticator_type);
    uint32_t eff_at  = (at_host != 0u && at_host <= 0xFFu) ? at_host : at_be;
    if (eff_at == 0u) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    /* Map KeyMint HardwareAuthenticatorType (1=PASSWORD/PIN, 2=FINGERPRINT) and
     * OHOS UserAuthType (1=FINGERPRINT, 2=FACE, 4=PIN, 32=TUI_PIN) cleanly. */
    uint32_t ohos_mask = eff_at;
    if (eff_at == 1u) ohos_mask |= (1u | 4u);
    if (eff_at == 2u) ohos_mask |= (1u | 2u);
    if (eff_at == 4u) ohos_mask |= (1u | 4u);
    if ((ohos_mask & req_auth) == 0u) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    return HKS_SUCCESS;
}

static int do_aes_cipher(bool encrypt,
                         uint32_t key_size,
                         uint32_t block_mode,
                         uint32_t padding,
                         const uint8_t *key, uint32_t key_len,
                         const uint8_t *iv, uint32_t iv_len,
                         const uint8_t *aad, uint32_t aad_len,
                         const uint8_t *detached_tag, uint32_t detached_tag_len, bool has_detached_tag,
                         uint32_t payload_len, bool has_payload_len,
                         const uint8_t *in, uint32_t in_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (!key || key_len != key_size / 8u) return HKS_ERROR_INVALID_KEY_INFO;

    if (block_mode == HKS_MODE_GCM) {
        uint32_t tag_bytes = normalize_gcm_tag_bytes(detached_tag_len);
        const OSSL_CIPHER *cip = (key_size == 128) ? g_ossl.EVP_aes_128_gcm()
                               : (key_size == 192) ? g_ossl.EVP_aes_192_gcm()
                                                   : g_ossl.EVP_aes_256_gcm();
        uint8_t auto_nonce[12];
        bool append_nonce = false;
        const uint8_t *eff_iv = iv;
        uint32_t eff_iv_len = iv_len;
        bool has_valid_iv = (iv != NULL && iv_len >= 12u);
        if (encrypt && (!iv || iv_len == 0u)) {
            if (g_ossl.RAND_bytes(auto_nonce, sizeof(auto_nonce)) != 1) {
                return HKS_ERROR_CRYPTO_ENGINE_ERROR;
            }
            eff_iv = auto_nonce;
            eff_iv_len = (uint32_t)sizeof(auto_nonce);
            append_nonce = true;
            has_valid_iv = true;
        } else if (encrypt && !has_valid_iv) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }

        if (encrypt) {
            uint32_t tail_len = append_nonce ? (tag_bytes + 12u) : tag_bytes;
            if ((uint64_t)in_len + (uint64_t)tail_len > (uint64_t)out_cap) {
                if (append_nonce) secure_zero(auto_nonce, sizeof(auto_nonce));
                return HKS_ERROR_BUFFER_TOO_SMALL;
            }
            OSSL_CIPHER_CTX *ctx = g_ossl.EVP_CIPHER_CTX_new();
            if (!ctx) {
                if (append_nonce) secure_zero(auto_nonce, sizeof(auto_nonce));
                return HKS_ERROR_MALLOC_FAIL;
            }
            int l1 = 0, l2 = 0, al = 0;
            bool ok = (g_ossl.EVP_EncryptInit_ex(ctx, cip, NULL, NULL, NULL) == 1) &&
                      (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_IVLEN, (int)eff_iv_len, NULL) == 1) &&
                      (g_ossl.EVP_EncryptInit_ex(ctx, NULL, NULL, key, eff_iv) == 1) &&
                      (!aad || aad_len == 0 || g_ossl.EVP_EncryptUpdate(ctx, NULL, &al, aad, (int)aad_len) == 1) &&
                      (in_len == 0 || g_ossl.EVP_EncryptUpdate(ctx, out, &l1, in, (int)in_len) == 1) &&
                      (g_ossl.EVP_EncryptFinal_ex(ctx, out + l1, &l2) == 1) &&
                      (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_GET_TAG, (int)tag_bytes, out + l1 + l2) == 1);
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            if (!ok) {
                secure_zero(out, (uint32_t)in_len + tail_len);
                if (append_nonce) secure_zero(auto_nonce, sizeof(auto_nonce));
                return HKS_ERROR_CRYPTO_ENGINE_ERROR;
            }
            if (append_nonce) {
                memcpy(out + l1 + l2 + tag_bytes, auto_nonce, sizeof(auto_nonce));
                secure_zero(auto_nonce, sizeof(auto_nonce));
            }
            *out_len = (uint32_t)(l1 + l2) + tail_len;
            return HKS_SUCCESS;
        } else {
            struct gcm_candidate {
                const uint8_t *iv_ptr;
                uint32_t       iv_bytes;
                uint32_t       ct_bytes;
                uint32_t       tag_len;
                uint8_t        tag_bytes[16];
            } cands[5];
            uint32_t cand_cnt = 0u;

            if (has_detached_tag && detached_tag != NULL) {
                uint32_t base_ct_len = in_len;
                if (has_payload_len) {
                    if (payload_len == in_len ||
                        (uint64_t)payload_len == (uint64_t)in_len + (uint64_t)tag_bytes ||
                        (uint64_t)payload_len == (uint64_t)in_len + (uint64_t)tag_bytes + 12ULL) {
                        base_ct_len = in_len;
                    } else if ((uint64_t)payload_len + (uint64_t)tag_bytes == (uint64_t)in_len ||
                               (uint64_t)payload_len + (uint64_t)tag_bytes + 12ULL == (uint64_t)in_len) {
                        base_ct_len = payload_len;
                    } else if (payload_len < in_len) {
                        base_ct_len = payload_len;
                    } else {
                        return HKS_ERROR_INVALID_ARGUMENT;
                    }
                }
                if (has_valid_iv) {
                    cands[cand_cnt].iv_ptr   = iv;
                    cands[cand_cnt].iv_bytes = iv_len;
                    cands[cand_cnt].ct_bytes = base_ct_len;
                    cands[cand_cnt].tag_len  = tag_bytes;
                    memset(cands[cand_cnt].tag_bytes, 0, 16u);
                    memcpy(cands[cand_cnt].tag_bytes, detached_tag, tag_bytes);
                    cand_cnt++;

                    if (in_len >= tag_bytes && base_ct_len == in_len) {
                        cands[cand_cnt].iv_ptr   = iv;
                        cands[cand_cnt].iv_bytes = iv_len;
                        cands[cand_cnt].ct_bytes = in_len - tag_bytes;
                        cands[cand_cnt].tag_len  = tag_bytes;
                        memset(cands[cand_cnt].tag_bytes, 0, 16u);
                        memcpy(cands[cand_cnt].tag_bytes, detached_tag, tag_bytes);
                        cand_cnt++;
                    }
                    if (in_len >= tag_bytes) {
                        uint8_t tail_diff = 0u;
                        for (uint32_t i = 0u; i < tag_bytes; ++i) {
                            tail_diff |= (uint8_t)(in[in_len - tag_bytes + i] ^ detached_tag[i]);
                        }
                        if (tail_diff != 0u) {
                            cands[cand_cnt].iv_ptr   = iv;
                            cands[cand_cnt].iv_bytes = iv_len;
                            cands[cand_cnt].ct_bytes = in_len - tag_bytes;
                            cands[cand_cnt].tag_len  = tag_bytes;
                            memset(cands[cand_cnt].tag_bytes, 0, 16u);
                            memcpy(cands[cand_cnt].tag_bytes, in + (in_len - tag_bytes), tag_bytes);
                            cand_cnt++;
                        }
                    }
                }
                /* asset_service CT || TAG(16B) || AUTO_NONCE(12B) split by caller cutting last 16B into AE_TAG */
                if (tag_bytes == 16u && in_len >= 12u) {
                    uint8_t recomb_tag[16];
                    memcpy(recomb_tag, in + (in_len - 12u), 12u);
                    memcpy(recomb_tag + 12u, detached_tag, 4u);
                    memcpy(auto_nonce, detached_tag + 4u, 12u);
                    cands[cand_cnt].iv_ptr   = auto_nonce;
                    cands[cand_cnt].iv_bytes = 12u;
                    cands[cand_cnt].ct_bytes = in_len - 12u;
                    cands[cand_cnt].tag_len  = 16u;
                    memcpy(cands[cand_cnt].tag_bytes, recomb_tag, 16u);
                    cand_cnt++;
                }
            } else {
                if (in_len < tag_bytes) return HKS_ERROR_INVALID_ARGUMENT;
                if (has_valid_iv) {
                    cands[cand_cnt].iv_ptr   = iv;
                    cands[cand_cnt].iv_bytes = iv_len;
                    cands[cand_cnt].ct_bytes = in_len - tag_bytes;
                    cands[cand_cnt].tag_len  = tag_bytes;
                    memset(cands[cand_cnt].tag_bytes, 0, 16u);
                    memcpy(cands[cand_cnt].tag_bytes, in + (in_len - tag_bytes), tag_bytes);
                    cand_cnt++;
                }
                if (tag_bytes == 16u && in_len >= 28u) {
                    cands[cand_cnt].iv_ptr   = in + (in_len - 12u);
                    cands[cand_cnt].iv_bytes = 12u;
                    cands[cand_cnt].ct_bytes = in_len - 28u;
                    cands[cand_cnt].tag_len  = 16u;
                    memcpy(cands[cand_cnt].tag_bytes, in + (in_len - 28u), 16u);
                    cand_cnt++;
                }
            }
            if (cand_cnt == 0u) {
                return HKS_ERROR_INVALID_ARGUMENT;
            }

            bool ok = false;
            int l1 = 0, l2 = 0, al = 0;
            for (uint32_t ci = 0u; ci < cand_cnt; ++ci) {
                uint32_t try_len = cands[ci].ct_bytes;
                if (try_len > out_cap) {
                    if (ci == 0u) {
                        secure_zero(auto_nonce, sizeof(auto_nonce));
                        return HKS_ERROR_BUFFER_TOO_SMALL;
                    }
                    continue;
                }
                OSSL_CIPHER_CTX *ctx = g_ossl.EVP_CIPHER_CTX_new();
                if (!ctx) {
                    secure_zero(auto_nonce, sizeof(auto_nonce));
                    return HKS_ERROR_MALLOC_FAIL;
                }
                l1 = l2 = al = 0;
                uint8_t tag_try[16];
                memcpy(tag_try, cands[ci].tag_bytes, 16u);
                ok = (g_ossl.EVP_DecryptInit_ex(ctx, cip, NULL, NULL, NULL) == 1) &&
                     (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_IVLEN, (int)cands[ci].iv_bytes, NULL) == 1) &&
                     (g_ossl.EVP_DecryptInit_ex(ctx, NULL, NULL, key, cands[ci].iv_ptr) == 1) &&
                     (!aad || aad_len == 0 || g_ossl.EVP_DecryptUpdate(ctx, NULL, &al, aad, (int)aad_len) == 1) &&
                     (try_len == 0 || g_ossl.EVP_DecryptUpdate(ctx, out, &l1, in, (int)try_len) == 1) &&
                     (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_TAG, (int)cands[ci].tag_len, tag_try) == 1) &&
                     (g_ossl.EVP_DecryptFinal_ex(ctx, out + l1, &l2) == 1);
                g_ossl.EVP_CIPHER_CTX_free(ctx);
                if (ok) {
                    break;
                }
                secure_zero(out, try_len);
            }
            secure_zero(auto_nonce, sizeof(auto_nonce));
            if (!ok) {
                return HKS_ERROR_VERIFICATION_FAILED;
            }
            *out_len = (uint32_t)(l1 + l2);
            return HKS_SUCCESS;
        }
    }

    const OSSL_CIPHER *cip = NULL;
    if (block_mode == HKS_MODE_ECB) {
        cip = (key_size == 128) ? g_ossl.EVP_aes_128_ecb() : g_ossl.EVP_aes_256_ecb();
    } else if (block_mode == HKS_MODE_CTR) {
        if (!iv || iv_len != 16u) return HKS_ERROR_INVALID_ARGUMENT;
        cip = (key_size == 128) ? g_ossl.EVP_aes_128_ctr() : g_ossl.EVP_aes_256_ctr();
    } else {
        if (!iv || iv_len != 16u) return HKS_ERROR_INVALID_ARGUMENT;
        cip = (key_size == 128) ? g_ossl.EVP_aes_128_cbc()
            : (key_size == 192) ? g_ossl.EVP_aes_192_cbc()
                                : g_ossl.EVP_aes_256_cbc();
    }

    int pad_on = (block_mode == HKS_MODE_CTR) ? 0 : ((padding == HKS_PADDING_NONE) ? 0 : 1);
    OSSL_CIPHER_CTX *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (!ctx) return HKS_ERROR_MALLOC_FAIL;
    int l1 = 0, l2 = 0;
    bool ok;
    if (encrypt) {
        if ((uint64_t)in_len + 16ULL > (uint64_t)out_cap) {
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        ok = (g_ossl.EVP_EncryptInit_ex(ctx, cip, NULL, key, iv) == 1) &&
             (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, pad_on) == 1) &&
             (in_len == 0 || g_ossl.EVP_EncryptUpdate(ctx, out, &l1, in, (int)in_len) == 1) &&
             (g_ossl.EVP_EncryptFinal_ex(ctx, out + l1, &l2) == 1);
    } else {
        if (in_len > out_cap) {
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        ok = (g_ossl.EVP_DecryptInit_ex(ctx, cip, NULL, key, iv) == 1) &&
             (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, pad_on) == 1) &&
             (in_len == 0 || g_ossl.EVP_DecryptUpdate(ctx, out, &l1, in, (int)in_len) == 1) &&
             (g_ossl.EVP_DecryptFinal_ex(ctx, out + l1, &l2) == 1);
    }
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok) return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    *out_len = (uint32_t)(l1 + l2);
    return HKS_SUCCESS;
}

/* Historical same-UID AES-GCM key-ring recovery:
 * When an OHOS service (e.g. deviceauth_service callingUid=3333 via huks_service uid=3510)
 * regenerates a DE alias handle (such as +0+*-8-I during MTHW cutover) without deleting its
 * previously encrypted cache file (/data/service/el2/100/deviceauth/account/downloadTime, 52B),
 * a retained .mthw (MTHF v2), external .mtkb (DJXK v1), or inline MTKB backup keyblob
 * (raw MTKB header or HksParamSet-wrapped OHOS maindata/bakdata backup under keys/ or
 * inline_mtkb_backup/) can hold the exact 256-bit AES key owned by peer_uid.
 * Because 128-bit GCM authentication has 2^-128 false-positive probability, trying retained
 * same-UID non-auth-bound AES keys recovers genuine pre-rotation ciphertexts losslessly
 * while still rejecting tampered ciphertexts with -38 (HKS_ERROR_VERIFICATION_FAILED). */
static int try_historical_aes_dir_locked(const char *scan_dir,
                                         bool accept_any_regular,
                                         uint32_t peer_uid,
                                         const uint8_t active_ext_ref[DIJUN_EXT_KEY_REF_LEN],
                                         bool has_active_ref,
                                         uint32_t key_size,
                                         const uint8_t *iv, uint32_t iv_len,
                                         const uint8_t *aad, uint32_t aad_len,
                                         const uint8_t *dtag, uint32_t dtag_len, bool has_dtag,
                                         uint32_t payload_len, bool has_payload_len,
                                         const uint8_t *in, uint32_t in_len,
                                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    DIR *dir = opendir(scan_dir);
    if (!dir) {
        return HKS_ERROR_VERIFICATION_FAILED;
    }

    uint32_t scanned = 0u;
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL && scanned < 192u) {
        const char *nm = de->d_name;
        if (nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        bool is_mthw = (nlen > 5u && strcmp(nm + nlen - 5u, ".mthw") == 0);
        bool is_mtkb = (nlen > 5u && strcmp(nm + nlen - 5u, ".mtkb") == 0) ||
                       (nlen > 4u && strcmp(nm + nlen - 4u, ".key") == 0) ||
                       (nlen > 4u && strcmp(nm + nlen - 4u, ".bak") == 0) ||
                       (nlen > 12u && strcmp(nm + nlen - 12u, ".mtkb_inline") == 0);
        if (!accept_any_regular && !is_mthw && !is_mtkb) continue;
        if (!is_mthw && !g_has_legacy_kek) continue;

        char fpath[640];
        int pn = snprintf(fpath, sizeof(fpath), "%s/%s", scan_dir, nm);
        if (pn <= 0 || (size_t)pn >= sizeof(fpath)) continue;

        int fd = open(fpath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64 || st.st_size > 4096) {
            close(fd);
            continue;
        }
        scanned++;

        uint8_t fbuf[4096];
        ssize_t rlen = read(fd, fbuf, sizeof(fbuf));
        close(fd);
        if (rlen < 64) {
            secure_zero(fbuf, sizeof(fbuf));
            continue;
        }

        uint8_t alt_sec[64];
        uint32_t alt_sec_len = 0u;
        bool got_sec = false;
        uint32_t magic0 = 0u;
        memcpy(&magic0, fbuf, 4u);

        if (is_mthw && magic0 == DIJUN_EXT_MTHW_MAGIC &&
            (size_t)rlen >= sizeof(struct dijun_ext_mthw_hdr)) {
            struct dijun_ext_mthw_hdr fhdr;
            memcpy(&fhdr, fbuf, sizeof(fhdr));
            if (fhdr.version == DIJUN_EXT_MTHW_VERSION &&
                fhdr.owner_uid == peer_uid &&
                fhdr.alg == HKS_ALG_AES &&
                fhdr.key_size == key_size &&
                fhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED &&
                ((fhdr.has_chal >> 16) & 0xFFFFu) == 0u &&
                fhdr.payload_len >= 16u &&
                sizeof(fhdr) + (size_t)fhdr.payload_len <= (size_t)rlen &&
                (!has_active_ref || memcmp(fhdr.key_ref, active_ext_ref, DIJUN_EXT_KEY_REF_LEN) != 0)) {
                uint8_t haad[48];
                ext_hdr_aad(&fhdr, haad);
                if (hw_unseal_gcm_locked(haad, sizeof(haad), fhdr.nonce,
                                         fbuf + sizeof(fhdr), fhdr.payload_len,
                                         alt_sec, sizeof(alt_sec), &alt_sec_len) == HKS_SUCCESS &&
                    alt_sec_len == key_size / 8u) {
                    got_sec = true;
                }
            }
        } else if (g_has_legacy_kek && magic0 == DIJUN_EXT_KEYFILE_MAGIC &&
                   (size_t)rlen >= sizeof(struct dijun_ext_keyfile_hdr)) {
            struct dijun_ext_keyfile_hdr efh;
            memcpy(&efh, fbuf, sizeof(efh));
            if (efh.version == DIJUN_EXT_KEYFILE_VERSION &&
                efh.owner_uid == peer_uid &&
                efh.alg == HKS_ALG_AES &&
                efh.key_size == key_size &&
                efh.ct_len == key_size / 8u &&
                sizeof(efh) + (size_t)efh.ct_len + (size_t)efh.pub_len == (size_t)rlen) {
                const uint8_t *ect = fbuf + sizeof(efh);
                const uint8_t *epub = ect + efh.ct_len;
                uint8_t etag[16];
                memcpy(etag, efh.gcm_tag, 16u);
                OSSL_CIPHER_CTX *ectx = g_ossl.EVP_CIPHER_CTX_new();
                if (ectx) {
                    int el1 = 0, el2 = 0;
                    bool eok = (g_ossl.EVP_DecryptInit_ex(ectx, g_ossl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1) &&
                               (g_ossl.EVP_CIPHER_CTX_ctrl(ectx, OSSL_CTRL_GCM_SET_IVLEN, 12, NULL) == 1) &&
                               (g_ossl.EVP_DecryptInit_ex(ectx, NULL, NULL, g_legacy_master_kek, efh.iv) == 1) &&
                               (g_ossl.EVP_DecryptUpdate(ectx, NULL, &el1, (const uint8_t *)&efh,
                                                         (int)offsetof(struct dijun_ext_keyfile_hdr, gcm_tag)) == 1) &&
                               (efh.pub_len == 0u || g_ossl.EVP_DecryptUpdate(ectx, NULL, &el1, epub, (int)efh.pub_len) == 1) &&
                               (g_ossl.EVP_DecryptUpdate(ectx, alt_sec, &el1, ect, (int)efh.ct_len) == 1) &&
                               (g_ossl.EVP_CIPHER_CTX_ctrl(ectx, OSSL_CTRL_GCM_SET_TAG, 16, etag) == 1) &&
                               (g_ossl.EVP_DecryptFinal_ex(ectx, alt_sec + el1, &el2) == 1);
                    g_ossl.EVP_CIPHER_CTX_free(ectx);
                    if (eok && (uint32_t)(el1 + el2) == efh.ct_len) {
                        alt_sec_len = efh.ct_len;
                        got_sec = true;
                    }
                }
            }
        } else if (g_has_legacy_kek && magic0 == DIJUN_MTKB_MAGIC &&
                   (size_t)rlen >= sizeof(struct dijun_mtkb_hdr)) {
            /* Raw unwrapped inline MTKB keyblob backup (secret_len <= 512B) */
            struct dijun_mtkb_hdr mhdr_raw;
            memcpy(&mhdr_raw, fbuf, sizeof(mhdr_raw));
            if (mhdr_raw.version == DIJUN_MTKB_VERSION &&
                (mhdr_raw.backend_flg & DIJUN_MTKB_FLAG_EXTERNAL_REF) == 0u &&
                mhdr_raw.owner_uid == peer_uid &&
                mhdr_raw.alg == HKS_ALG_AES &&
                mhdr_raw.key_size == key_size &&
                mhdr_raw.ct_len == key_size / 8u &&
                sizeof(mhdr_raw) + (size_t)mhdr_raw.ct_len + (size_t)mhdr_raw.pub_len == (size_t)rlen) {
                const uint8_t *mct = fbuf + sizeof(mhdr_raw);
                const uint8_t *mpub = mct + mhdr_raw.ct_len;
                uint8_t mtag[16];
                memcpy(mtag, mhdr_raw.gcm_tag, 16u);
                OSSL_CIPHER_CTX *mctx = g_ossl.EVP_CIPHER_CTX_new();
                if (mctx) {
                    int ml1 = 0, ml2 = 0;
                    bool mok = (g_ossl.EVP_DecryptInit_ex(mctx, g_ossl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1) &&
                               (g_ossl.EVP_CIPHER_CTX_ctrl(mctx, OSSL_CTRL_GCM_SET_IVLEN, 12, NULL) == 1) &&
                               (g_ossl.EVP_DecryptInit_ex(mctx, NULL, NULL, g_legacy_master_kek, mhdr_raw.iv) == 1) &&
                               (g_ossl.EVP_DecryptUpdate(mctx, NULL, &ml1, (const uint8_t *)&mhdr_raw,
                                                         (int)offsetof(struct dijun_mtkb_hdr, gcm_tag)) == 1) &&
                               (mhdr_raw.pub_len == 0u || g_ossl.EVP_DecryptUpdate(mctx, NULL, &ml1, mpub, (int)mhdr_raw.pub_len) == 1) &&
                               (g_ossl.EVP_DecryptUpdate(mctx, alt_sec, &ml1, mct, (int)mhdr_raw.ct_len) == 1) &&
                               (g_ossl.EVP_CIPHER_CTX_ctrl(mctx, OSSL_CTRL_GCM_SET_TAG, 16, mtag) == 1) &&
                               (g_ossl.EVP_DecryptFinal_ex(mctx, alt_sec + ml1, &ml2) == 1);
                    g_ossl.EVP_CIPHER_CTX_free(mctx);
                    if (mok && (uint32_t)(ml1 + ml2) == mhdr_raw.ct_len) {
                        alt_sec_len = mhdr_raw.ct_len;
                        got_sec = true;
                    }
                }
            }
        } else if (g_has_legacy_kek) {
            /* OHOS HksParamSet-wrapped inline MTKB backup (exact maindata/bakdata keyblob copy) */
            struct parsed_params fpp;
            if (parse_hks_paramset(fbuf, (uint32_t)rlen, &fpp) == HKS_SUCCESS &&
                fpp.mthw_blob && fpp.mthw_blob_len >= sizeof(struct dijun_mtkb_hdr)) {
                struct dijun_mtkb_hdr ihdr_pre;
                memcpy(&ihdr_pre, fpp.mthw_blob, sizeof(ihdr_pre));
                if (ihdr_pre.magic == DIJUN_MTKB_MAGIC &&
                    ihdr_pre.version == DIJUN_MTKB_VERSION &&
                    (ihdr_pre.backend_flg & DIJUN_MTKB_FLAG_EXTERNAL_REF) == 0u &&
                    ihdr_pre.owner_uid == peer_uid &&
                    ihdr_pre.alg == HKS_ALG_AES &&
                    ihdr_pre.key_size == key_size &&
                    ihdr_pre.ct_len == key_size / 8u) {
                    struct dijun_mthw_hdr out_ihdr;
                    if (unseal_legacy_mtkb_locked(peer_uid, fbuf, (uint32_t)rlen, &fpp, &out_ihdr,
                                                  alt_sec, sizeof(alt_sec), &alt_sec_len,
                                                  NULL, 0u, NULL, NULL) == HKS_SUCCESS &&
                        alt_sec_len == key_size / 8u) {
                        got_sec = true;
                    }
                }
            }
        }
        secure_zero(fbuf, sizeof(fbuf));

        if (got_sec) {
            int drc = do_aes_cipher(false, key_size, HKS_MODE_GCM, HKS_PADDING_NONE,
                                    alt_sec, alt_sec_len, iv, iv_len, aad, aad_len,
                                    dtag, dtag_len, has_dtag, payload_len, has_payload_len,
                                    in, in_len, out, out_cap, out_len);
            secure_zero(alt_sec, sizeof(alt_sec));
            if (drc == HKS_SUCCESS) {
                closedir(dir);
                return HKS_SUCCESS;
            }
        } else {
            secure_zero(alt_sec, sizeof(alt_sec));
        }
    }
    closedir(dir);
    return HKS_ERROR_VERIFICATION_FAILED;
}

static int try_historical_aes_decrypt_locked(uint32_t peer_uid,
                                             const uint8_t active_ext_ref[DIJUN_EXT_KEY_REF_LEN],
                                             bool has_active_ref,
                                             uint32_t key_size,
                                             const uint8_t *iv, uint32_t iv_len,
                                             const uint8_t *aad, uint32_t aad_len,
                                             const uint8_t *dtag, uint32_t dtag_len, bool has_dtag,
                                             uint32_t payload_len, bool has_payload_len,
                                             const uint8_t *in, uint32_t in_len,
                                             uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (g_keys_dir[0] == '\0' || (key_size != 128u && key_size != 192u && key_size != 256u)) {
        return HKS_ERROR_VERIFICATION_FAILED;
    }
    int rc = try_historical_aes_dir_locked(g_keys_dir, false, peer_uid, active_ext_ref, has_active_ref,
                                           key_size, iv, iv_len, aad, aad_len, dtag, dtag_len, has_dtag,
                                           payload_len, has_payload_len, in, in_len, out, out_cap, out_len);
    if (rc == HKS_SUCCESS) {
        return HKS_SUCCESS;
    }
    if (g_has_legacy_kek && g_state_dir[0] != '\0') {
        static const char *const kExtraDirs[] = {
            "inline_mtkb_backup",
            "huks_bak_keyring"
        };
        for (size_t di = 0u; di < sizeof(kExtraDirs) / sizeof(kExtraDirs[0]); ++di) {
            char extra_dir[320];
            int dn = snprintf(extra_dir, sizeof(extra_dir), "%s/%s", g_state_dir, kExtraDirs[di]);
            if (dn > 0 && (size_t)dn < sizeof(extra_dir)) {
                rc = try_historical_aes_dir_locked(extra_dir, true, peer_uid, active_ext_ref, has_active_ref,
                                                   key_size, iv, iv_len, aad, aad_len, dtag, dtag_len, has_dtag,
                                                   payload_len, has_payload_len, in, in_len, out, out_cap, out_len);
                if (rc == HKS_SUCCESS) {
                    return HKS_SUCCESS;
                }
            }
        }
    }
    return HKS_ERROR_VERIFICATION_FAILED;
}

/* ============================================================================
 * Public/Private KeyMaterial Decoding, SPKI Extraction & MiTEE KeyMint V3 Ops
 * ============================================================================ */

struct HksKeyMaterialPub {
    uint32_t keyAlg;
    uint32_t keySize;
    uint32_t nOrXSize;
    uint32_t eOrYSize;
    uint32_t dOrZSize;
} __attribute__((packed));

static OSSL_PKEY *decode_private_pkey(uint32_t alg, const uint8_t *der, uint32_t der_len)
{
    int pkey_type = (alg == HKS_ALG_RSA) ? OSSL_EVP_PKEY_RSA : OSSL_EVP_PKEY_EC;
    const uint8_t *p = der;
    OSSL_PKEY *pk = g_ossl.d2i_PrivateKey(pkey_type, NULL, &p, (long)der_len);
    if (pk) return pk;
    if (der_len < sizeof(struct HksKeyMaterialPub)) return NULL;
    struct HksKeyMaterialPub hdr;
    memcpy(&hdr, der, sizeof(hdr));
    uint64_t expected = (uint64_t)sizeof(hdr) + hdr.nOrXSize + hdr.eOrYSize + hdr.dOrZSize;
    if (expected > der_len) return NULL;
    const uint8_t *part1 = der + sizeof(hdr);
    const uint8_t *part2 = part1 + hdr.nOrXSize;
    const uint8_t *part3 = part2 + hdr.eOrYSize;
    if (hdr.keyAlg == HKS_ALG_RSA && hdr.dOrZSize > 0) {
        OSSL_BIGNUM *bn_n = g_ossl.BN_bin2bn(part1, (int)hdr.nOrXSize, NULL);
        OSSL_BIGNUM *bn_e = g_ossl.BN_bin2bn(part2, (int)hdr.eOrYSize, NULL);
        OSSL_BIGNUM *bn_d = g_ossl.BN_bin2bn(part3, (int)hdr.dOrZSize, NULL);
        OSSL_RSA *rsa = g_ossl.RSA_new();
        if (!bn_n || !bn_e || !bn_d || !rsa || g_ossl.RSA_set0_key(rsa, bn_n, bn_e, bn_d) != 1) {
            if (bn_n) g_ossl.BN_free(bn_n);
            if (bn_e) g_ossl.BN_free(bn_e);
            if (bn_d) g_ossl.BN_free(bn_d);
            if (rsa) g_ossl.RSA_free(rsa);
            return NULL;
        }
        pk = g_ossl.EVP_PKEY_new();
        if (!pk || g_ossl.EVP_PKEY_set1_RSA(pk, rsa) != 1) {
            if (pk) g_ossl.EVP_PKEY_free(pk);
            g_ossl.RSA_free(rsa);
            return NULL;
        }
        g_ossl.RSA_free(rsa);
        return pk;
    }
    if ((hdr.keyAlg == HKS_ALG_ECC || hdr.keyAlg == HKS_ALG_ECDH) && hdr.dOrZSize > 0) {
        int nid = (hdr.keySize == 256) ? OSSL_NID_P256 :
                  (hdr.keySize == 384) ? OSSL_NID_P384 :
                  (hdr.keySize == 521) ? OSSL_NID_P521 : 0;
        if (nid == 0) return NULL;
        OSSL_BIGNUM *bd = g_ossl.BN_bin2bn(part3, (int)hdr.dOrZSize, NULL);
        OSSL_BIGNUM *bx = g_ossl.BN_bin2bn(part1, (int)hdr.nOrXSize, NULL);
        OSSL_BIGNUM *by = g_ossl.BN_bin2bn(part2, (int)hdr.eOrYSize, NULL);
        OSSL_EC_KEY *ec = g_ossl.EC_KEY_new_by_curve_name(nid);
        int ok = (bd && bx && by && ec) ?
                 (g_ossl.EC_KEY_set_private_key(ec, bd) == 1 &&
                  g_ossl.EC_KEY_set_public_key_affine_coordinates(ec, bx, by) == 1) : 0;
        if (bd) g_ossl.BN_free(bd);
        if (bx) g_ossl.BN_free(bx);
        if (by) g_ossl.BN_free(by);
        if (!ok) { if (ec) g_ossl.EC_KEY_free(ec); return NULL; }
        pk = g_ossl.EVP_PKEY_new();
        if (!pk || g_ossl.EVP_PKEY_set1_EC_KEY(pk, ec) != 1) {
            if (pk) g_ossl.EVP_PKEY_free(pk);
            g_ossl.EC_KEY_free(ec);
            return NULL;
        }
        g_ossl.EC_KEY_free(ec);
        return pk;
    }
    return NULL;
}

static OSSL_PKEY *decode_public_pkey(const uint8_t *der, uint32_t der_len)
{
    const uint8_t *p = der;
    OSSL_PKEY *pk = g_ossl.d2i_PUBKEY(NULL, &p, (long)der_len);
    if (pk) return pk;
    if (der_len < sizeof(struct HksKeyMaterialPub)) return NULL;
    struct HksKeyMaterialPub hdr;
    memcpy(&hdr, der, sizeof(hdr));
    uint64_t expected = (uint64_t)sizeof(hdr) + hdr.nOrXSize + hdr.eOrYSize;
    if (expected > der_len) return NULL;
    const uint8_t *part1 = der + sizeof(hdr);
    const uint8_t *part2 = part1 + hdr.nOrXSize;

    if (hdr.keyAlg == HKS_ALG_RSA) {
        OSSL_BIGNUM *bn_n = g_ossl.BN_bin2bn(part1, (int)hdr.nOrXSize, NULL);
        OSSL_BIGNUM *bn_e = g_ossl.BN_bin2bn(part2, (int)hdr.eOrYSize, NULL);
        OSSL_RSA *rsa = g_ossl.RSA_new();
        if (!bn_n || !bn_e || !rsa || g_ossl.RSA_set0_key(rsa, bn_n, bn_e, NULL) != 1) {
            if (bn_n) g_ossl.BN_free(bn_n);
            if (bn_e) g_ossl.BN_free(bn_e);
            if (rsa) g_ossl.RSA_free(rsa);
            return NULL;
        }
        pk = g_ossl.EVP_PKEY_new();
        if (!pk || g_ossl.EVP_PKEY_set1_RSA(pk, rsa) != 1) {
            if (pk) g_ossl.EVP_PKEY_free(pk);
            g_ossl.RSA_free(rsa);
            return NULL;
        }
        g_ossl.RSA_free(rsa);
        return pk;
    }
    if (hdr.keyAlg == HKS_ALG_ECC || hdr.keyAlg == HKS_ALG_ECDH) {
        int nid = (hdr.keySize == 256) ? OSSL_NID_P256 :
                  (hdr.keySize == 384) ? OSSL_NID_P384 :
                  (hdr.keySize == 521) ? OSSL_NID_P521 : 0;
        if (nid == 0) return NULL;
        OSSL_BIGNUM *bx = g_ossl.BN_bin2bn(part1, (int)hdr.nOrXSize, NULL);
        OSSL_BIGNUM *by = g_ossl.BN_bin2bn(part2, (int)hdr.eOrYSize, NULL);
        OSSL_EC_KEY *ec = g_ossl.EC_KEY_new_by_curve_name(nid);
        int set_ok = (bx && by && ec) ? g_ossl.EC_KEY_set_public_key_affine_coordinates(ec, bx, by) : 0;
        if (bx) g_ossl.BN_free(bx);
        if (by) g_ossl.BN_free(by);
        if (set_ok != 1) {
            if (ec) g_ossl.EC_KEY_free(ec);
            return NULL;
        }
        pk = g_ossl.EVP_PKEY_new();
        if (!pk || g_ossl.EVP_PKEY_set1_EC_KEY(pk, ec) != 1) {
            if (pk) g_ossl.EVP_PKEY_free(pk);
            g_ossl.EC_KEY_free(ec);
            return NULL;
        }
        g_ossl.EC_KEY_free(ec);
        return pk;
    }
    return NULL;
}

static int extract_spki_from_x509_der(const uint8_t *cert_der, uint32_t cert_len,
                                      uint8_t *out_spki, uint32_t spki_cap, uint32_t *out_spki_len)
{
    if (!cert_der || cert_len == 0u || !out_spki || !out_spki_len) return HKS_ERROR_INVALID_PUBLIC_KEY;
    const uint8_t *p = cert_der;
    OSSL_X509 *x = g_ossl.d2i_X509(NULL, &p, (long)cert_len);
    if (!x) return HKS_ERROR_INVALID_PUBLIC_KEY;
    OSSL_PKEY *pk = g_ossl.X509_get0_pubkey(x);
    if (!pk) {
        g_ossl.X509_free(x);
        return HKS_ERROR_INVALID_PUBLIC_KEY;
    }
    int slen = g_ossl.i2d_PUBKEY(pk, NULL);
    if (slen <= 0 || (uint32_t)slen > spki_cap) {
        g_ossl.X509_free(x);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    uint8_t *dst = out_spki;
    g_ossl.i2d_PUBKEY(pk, &dst);
    *out_spki_len = (uint32_t)slen;
    g_ossl.X509_free(x);
    return HKS_SUCCESS;
}

static int export_hks_key_material_pub(uint32_t alg,
                                       uint32_t key_size_hint,
                                       const OSSL_PKEY *pkey,
                                       uint8_t *out,
                                       uint32_t out_cap,
                                       uint32_t *out_len)
{
    if (!pkey || !out || !out_len) return HKS_ERROR_INVALID_ARGUMENT;
    if (alg == HKS_ALG_RSA) {
        const OSSL_RSA *rsa = g_ossl.EVP_PKEY_get0_RSA(pkey);
        if (!rsa) return HKS_ERROR_INVALID_PUBLIC_KEY;
        const OSSL_BIGNUM *bn_n = NULL, *bn_e = NULL;
        g_ossl.RSA_get0_key(rsa, &bn_n, &bn_e, NULL);
        if (!bn_n || !bn_e) return HKS_ERROR_INVALID_PUBLIC_KEY;
        int n_bits = g_ossl.BN_num_bits(bn_n);
        int e_bits = g_ossl.BN_num_bits(bn_e);
        if (n_bits <= 0 || e_bits <= 0) return HKS_ERROR_INVALID_PUBLIC_KEY;
        uint32_t n_len = (uint32_t)((n_bits + 7) / 8);
        uint32_t e_len = (uint32_t)((e_bits + 7) / 8);
        uint32_t total = (uint32_t)sizeof(struct HksKeyMaterialPub) + n_len + e_len;
        if (total > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        struct HksKeyMaterialPub hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.keyAlg   = HKS_ALG_RSA;
        hdr.keySize  = key_size_hint ? key_size_hint : (uint32_t)n_bits;
        hdr.nOrXSize = n_len;
        hdr.eOrYSize = e_len;
        hdr.dOrZSize = 0u;
        memcpy(out, &hdr, sizeof(hdr));
        if (g_ossl.BN_bn2binpad(bn_n, out + sizeof(hdr), (int)n_len) != (int)n_len ||
            g_ossl.BN_bn2binpad(bn_e, out + sizeof(hdr) + n_len, (int)e_len) != (int)e_len) {
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        *out_len = total;
        return HKS_SUCCESS;
    }
    if (alg == HKS_ALG_ECC || alg == HKS_ALG_ECDH) {
        const OSSL_EC_KEY *ec = g_ossl.EVP_PKEY_get0_EC_KEY(pkey);
        if (!ec) return HKS_ERROR_INVALID_PUBLIC_KEY;
        const OSSL_EC_GROUP *grp = g_ossl.EC_KEY_get0_group(ec);
        const OSSL_EC_POINT *pt  = g_ossl.EC_KEY_get0_public_key(ec);
        if (!grp || !pt) return HKS_ERROR_INVALID_PUBLIC_KEY;
        int deg = g_ossl.EC_GROUP_get_degree(grp);
        uint32_t key_bits = key_size_hint ? key_size_hint : (deg > 0 ? (uint32_t)deg : 0u);
        if (key_bits == 0u) return HKS_ERROR_INVALID_PUBLIC_KEY;
        uint32_t coord_len = (key_bits + 7u) / 8u;
        uint32_t total = (uint32_t)sizeof(struct HksKeyMaterialPub) + 2u * coord_len;
        if (total > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        OSSL_BIGNUM *bx = g_ossl.BN_new();
        OSSL_BIGNUM *by = g_ossl.BN_new();
        if (!bx || !by) {
            if (bx) g_ossl.BN_free(bx);
            if (by) g_ossl.BN_free(by);
            return HKS_ERROR_MALLOC_FAIL;
        }
        bool ok = (g_ossl.EC_POINT_get_affine_coordinates(grp, pt, bx, by, NULL) == 1) &&
                  (g_ossl.BN_bn2binpad(bx, out + sizeof(struct HksKeyMaterialPub), (int)coord_len) == (int)coord_len) &&
                  (g_ossl.BN_bn2binpad(by, out + sizeof(struct HksKeyMaterialPub) + coord_len, (int)coord_len) == (int)coord_len);
        g_ossl.BN_free(bx);
        g_ossl.BN_free(by);
        if (!ok) return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        struct HksKeyMaterialPub hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.keyAlg   = HKS_ALG_ECC;
        hdr.keySize  = key_bits;
        hdr.nOrXSize = coord_len;
        hdr.eOrYSize = coord_len;
        hdr.dOrZSize = 0u;
        memcpy(out, &hdr, sizeof(hdr));
        *out_len = total;
        return HKS_SUCCESS;
    }
    return HKS_ERROR_NOT_SUPPORTED;
}

static int32_t map_hks_digest_to_km3(uint32_t digest)
{
    switch (digest) {
    case HKS_DIGEST_SHA1:   return KM3_DIGEST_SHA1;
    case HKS_DIGEST_SHA224: return KM3_DIGEST_SHA_2_224;
    case HKS_DIGEST_SHA384: return KM3_DIGEST_SHA_2_384;
    case HKS_DIGEST_SHA512: return KM3_DIGEST_SHA_2_512;
    case HKS_DIGEST_SHA256:
    case HKS_DIGEST_NONE:
    default:                return KM3_DIGEST_SHA_2_256;
    }
}

static int km3_generate_asym_hw_locked(uint32_t alg,
                                       uint32_t key_size,
                                       uint32_t purpose,
                                       const uint8_t *challenge, uint32_t challenge_len,
                                       const uint8_t *app_id, uint32_t app_id_len,
                                       struct km3_key_result *out_res,
                                       uint8_t *out_spki, uint32_t spki_cap, uint32_t *out_spki_len)
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    static const uint8_t cert_serial[] = { 0x01 };
    static const uint8_t cert_subject[32] = {
        0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x13, 0x44, 0x69, 0x6a,
        0x75, 0x6e, 0x20, 0x48, 0x4d, 0x4f, 0x53, 0x20,
        0x48, 0x57, 0x20, 0x42, 0x72, 0x69, 0x64, 0x67
    };
    static const uint8_t def_appid[] = "org.dijun.hmos.huks";

    struct km3_key_param kp[32];
    uint32_t kcnt = 0;

    if (alg == HKS_ALG_ECC) {
        int32_t curve = (key_size == 256) ? KM3_EC_CURVE_P_256
                      : (key_size == 384) ? KM3_EC_CURVE_P_384
                      : (key_size == 521) ? KM3_EC_CURVE_P_521 : -1;
        if (curve < 0) return HKS_ERROR_INVALID_KEY_INFO;
        kp[kcnt++] = km3_param_i32(KM3_TAG_ALGORITHM, KM3_ALG_EC);
        kp[kcnt++] = km3_param_i32(KM3_TAG_EC_CURVE, curve);
        kp[kcnt++] = km3_param_i32(KM3_TAG_KEY_SIZE, (int32_t)key_size);
        kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_SIGN);
        kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_VERIFY);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_256);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_384);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_512);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_NONE);
    } else if (alg == HKS_ALG_RSA) {
        if (key_size != 2048u && key_size != 3072u && key_size != 4096u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        kp[kcnt++] = km3_param_i32(KM3_TAG_ALGORITHM, KM3_ALG_RSA);
        kp[kcnt++] = km3_param_i32(KM3_TAG_KEY_SIZE, (int32_t)key_size);
        kp[kcnt++] = km3_param_i64(KM3_TAG_RSA_PUBLIC_EXPONENT, 65537LL);
        bool want_sign = (purpose == 0u) || ((purpose & (HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY)) != 0u);
        bool want_enc  = ((purpose & (HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT)) != 0u);
        if (want_sign) {
            kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_SIGN);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_VERIFY);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_PKCS1_SIGN);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_PSS);
        }
        if (want_enc) {
            kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_ENCRYPT);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PURPOSE, KM3_PURPOSE_DECRYPT);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_PKCS1_ENCRYPT);
            kp[kcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_OAEP);
            kp[kcnt++] = km3_param_i32(KM3_TAG_RSA_OAEP_MGF_DIGEST, KM3_DIGEST_SHA1);
            kp[kcnt++] = km3_param_i32(KM3_TAG_RSA_OAEP_MGF_DIGEST, KM3_DIGEST_SHA_2_256);
        }
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_NONE);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA1);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_256);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_384);
        kp[kcnt++] = km3_param_i32(KM3_TAG_DIGEST, KM3_DIGEST_SHA_2_512);
    } else {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    kp[kcnt++] = km3_param_bool(KM3_TAG_NO_AUTH_REQUIRED, true);
    kp[kcnt++] = km3_param_i64(KM3_TAG_CERTIFICATE_NOT_BEFORE, 1700000000000LL);
    kp[kcnt++] = km3_param_i64(KM3_TAG_CERTIFICATE_NOT_AFTER, 2524608000000LL);
    kp[kcnt++] = km3_param_bytes(KM3_TAG_CERTIFICATE_SERIAL, cert_serial, sizeof(cert_serial));
    kp[kcnt++] = km3_param_bytes(KM3_TAG_CERTIFICATE_SUBJECT, cert_subject, sizeof(cert_subject));
    if (challenge && challenge_len > 0u) {
        kp[kcnt++] = km3_param_bytes(KM3_TAG_ATTESTATION_CHALLENGE, challenge, challenge_len);
        if (app_id && app_id_len > 0u) {
            kp[kcnt++] = km3_param_bytes(KM3_TAG_ATTESTATION_APPLICATION_ID, app_id, app_id_len);
        } else {
            kp[kcnt++] = km3_param_bytes(KM3_TAG_ATTESTATION_APPLICATION_ID, def_appid, (uint32_t)(sizeof(def_appid) - 1u));
        }
    }

    memset(out_res, 0, sizeof(*out_res));
    int32_t rc = km3_generate_key(kp, kcnt, NULL, 0, NULL, 0, NULL, 0, out_res);
    if (rc != 0 || !out_res->key_blob || out_res->key_blob_len == 0u ||
        out_res->cert_count == 0u || !out_res->certs || !out_res->certs[0].der) {
        sec_diag_log_km_err_detail("KM3_ASYM_GEN", "km3_fail", rc, 0u, alg, 0u, purpose,
                                   0u, challenge_len, 0, 0, NULL, 0u);
        km3_free_key_result(out_res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (challenge && challenge_len > 0u && out_res->cert_count < 4u) {
        sec_diag_log_km_err_detail("KM3_ASYM_ATTEST", "cert_count_lt_4", HKS_ERROR_HARDWARE_FAILURE,
                                   0u, alg, 0u, purpose, 0u, out_res->cert_count, 0, 0, NULL, 0u);
        km3_free_key_result(out_res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    int srx = extract_spki_from_x509_der(out_res->certs[0].der, out_res->certs[0].der_len,
                                         out_spki, spki_cap, out_spki_len);
    if (srx != HKS_SUCCESS) {
        km3_free_key_result(out_res);
        return srx;
    }
    return HKS_SUCCESS;
}

static int pack_km3_certs_blob(const struct km3_key_result *res, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!res || res->cert_count < 4u || cap < 16u) return HKS_ERROR_HARDWARE_FAILURE;
    uint32_t count = 4u;
    uint32_t pos = 4u;
    memcpy(out, &count, 4);
    for (uint32_t i = 0; i < 4u; ++i) {
        if (!res->certs[i].der || res->certs[i].der_len == 0u) return HKS_ERROR_HARDWARE_FAILURE;
        uint32_t clen = res->certs[i].der_len;
        uint32_t aligned = (clen + 3u) & ~3u;
        if (pos + 4u + aligned > cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        memcpy(out + pos, &clen, 4);
        pos += 4u;
        memset(out + pos, 0, aligned);
        memcpy(out + pos, res->certs[i].der, clen);
        pos += aligned;
    }
    *out_len = pos;
    return HKS_SUCCESS;
}

static int km3_direct_sign_locked(const uint8_t *km3_blob, uint32_t km3_len,
                                  uint32_t alg, uint32_t digest, uint32_t padding,
                                  const uint8_t *msg, uint32_t msg_len,
                                  uint8_t *out_sig, uint32_t out_cap, uint32_t *out_sig_len)
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    struct km3_key_param sp[4];
    uint32_t scnt = 0;
    sp[scnt++] = km3_param_i32(KM3_TAG_DIGEST, map_hks_digest_to_km3(digest));
    if (alg == HKS_ALG_RSA) {
        int32_t pad = (padding == HKS_PADDING_PSS) ? KM3_PAD_RSA_PSS : KM3_PAD_RSA_PKCS1_SIGN;
        sp[scnt++] = km3_param_i32(KM3_TAG_PADDING, pad);
    }

    km3_op_t *op = NULL;
    int32_t rc = km3_begin(KM3_PURPOSE_SIGN, km3_blob, km3_len, sp, scnt, NULL, &op, NULL, NULL, NULL);
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint32_t sent = 0;
    while (msg_len - sent > 8192u) {
        uint8_t *uout = NULL;
        uint32_t ulen = 0;
        rc = km3_op_update(op, msg + sent, 8192u, NULL, &uout, &ulen);
        free(uout);
        if (rc != 0) {
            km3_op_abort(op);
            return HKS_ERROR_HARDWARE_FAILURE;
        }
        sent += 8192u;
    }
    uint8_t *sig = NULL;
    uint32_t slen = 0;
    rc = km3_op_finish(op, msg + sent, msg_len - sent, NULL, 0, NULL, &sig, &slen);
    if (rc != 0 || !sig || slen == 0u) {
        free(sig);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (slen > out_cap) {
        free(sig);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(out_sig, sig, slen);
    *out_sig_len = slen;
    free(sig);
    return HKS_SUCCESS;
}

static int km3_direct_rsa_decrypt_locked(const uint8_t *km3_blob, uint32_t km3_len,
                                         uint32_t digest, uint32_t padding,
                                         const uint8_t *in, uint32_t in_len,
                                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    struct km3_key_param dp[4];
    uint32_t dcnt = 0;
    if (padding == HKS_PADDING_OAEP) {
        dp[dcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_OAEP);
        dp[dcnt++] = km3_param_i32(KM3_TAG_DIGEST, map_hks_digest_to_km3(digest));
        dp[dcnt++] = km3_param_i32(KM3_TAG_RSA_OAEP_MGF_DIGEST, KM3_DIGEST_SHA_2_256);
    } else {
        dp[dcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_PKCS1_ENCRYPT);
    }
    km3_op_t *op = NULL;
    int32_t rc = km3_begin(KM3_PURPOSE_DECRYPT, km3_blob, km3_len, dp, dcnt, NULL, &op, NULL, NULL, NULL);
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint8_t *pt = NULL;
    uint32_t plen = 0;
    rc = km3_op_finish(op, in, in_len, NULL, 0, NULL, &pt, &plen);
    if (rc != 0 || !pt) {
        free(pt);
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    if (plen > out_cap) {
        secure_zero(pt, plen);
        free(pt);
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(out, pt, plen);
    *out_len = plen;
    secure_zero(pt, plen);
    free(pt);
    return HKS_SUCCESS;
}

static int do_asym_sign_verify(bool is_sign,
                               uint32_t alg,
                               uint32_t digest,
                               uint32_t padding,
                               const uint8_t *priv_der, uint32_t priv_len,
                               const uint8_t *pub_der, uint32_t pub_len,
                               const uint8_t *msg, uint32_t msg_len,
                               uint8_t *sig_io, uint32_t sig_cap_or_len, uint32_t *out_sig_len)
{
    OSSL_PKEY *pkey = is_sign ? decode_private_pkey(alg, priv_der, priv_len)
                              : (pub_len > 0 ? decode_public_pkey(pub_der, pub_len)
                                             : decode_private_pkey(alg, priv_der, priv_len));
    if (!pkey) return is_sign ? HKS_ERROR_INVALID_PRIVATE_KEY : HKS_ERROR_INVALID_PUBLIC_KEY;

    const OSSL_MD *md = select_md(digest == HKS_DIGEST_NONE ? HKS_DIGEST_SHA256 : digest);
    OSSL_MD_CTX *mctx = g_ossl.EVP_MD_CTX_new();
    if (!mctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return HKS_ERROR_MALLOC_FAIL;
    }

    OSSL_PKEY_CTX *pctx = NULL;
    int rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
    if (is_sign) {
        if (g_ossl.EVP_DigestSignInit(mctx, &pctx, md, NULL, pkey) == 1) {
            if (alg == HKS_ALG_RSA && pctx) {
                int rpad = (padding == HKS_PADDING_PSS) ? OSSL_RSA_PSS_PADDING : OSSL_RSA_PKCS1_PADDING;
                g_ossl.EVP_PKEY_CTX_set_rsa_padding(pctx, rpad);
                if (rpad == OSSL_RSA_PSS_PADDING) g_ossl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1);
            }
            size_t slen = sig_cap_or_len;
            if (g_ossl.EVP_DigestSignUpdate(mctx, msg, msg_len) == 1 &&
                g_ossl.EVP_DigestSignFinal(mctx, sig_io, &slen) == 1) {
                *out_sig_len = (uint32_t)slen;
                rc = HKS_SUCCESS;
            }
        }
    } else {
        if (g_ossl.EVP_DigestVerifyInit(mctx, &pctx, md, NULL, pkey) == 1) {
            if (alg == HKS_ALG_RSA && pctx) {
                int rpad = (padding == HKS_PADDING_PSS) ? OSSL_RSA_PSS_PADDING : OSSL_RSA_PKCS1_PADDING;
                g_ossl.EVP_PKEY_CTX_set_rsa_padding(pctx, rpad);
                if (rpad == OSSL_RSA_PSS_PADDING) g_ossl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1);
            }
            if (g_ossl.EVP_DigestVerifyUpdate(mctx, msg, msg_len) == 1 &&
                g_ossl.EVP_DigestVerifyFinal(mctx, sig_io, sig_cap_or_len) == 1) {
                rc = HKS_SUCCESS;
            } else {
                rc = HKS_ERROR_VERIFICATION_FAILED;
            }
        }
    }
    g_ossl.EVP_MD_CTX_free(mctx);
    g_ossl.EVP_PKEY_free(pkey);
    return rc;
}

static int do_rsa_cipher(bool encrypt,
                         uint32_t digest,
                         uint32_t padding,
                         const uint8_t *priv_der, uint32_t priv_len,
                         const uint8_t *pub_der, uint32_t pub_len,
                         const uint8_t *in, uint32_t in_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    OSSL_PKEY *pkey = encrypt ? (pub_len > 0 ? decode_public_pkey(pub_der, pub_len)
                                             : decode_private_pkey(HKS_ALG_RSA, priv_der, priv_len))
                              : decode_private_pkey(HKS_ALG_RSA, priv_der, priv_len);
    if (!pkey) return encrypt ? HKS_ERROR_INVALID_PUBLIC_KEY : HKS_ERROR_INVALID_PRIVATE_KEY;

    OSSL_PKEY_CTX *ctx = g_ossl.EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return HKS_ERROR_MALLOC_FAIL;
    }

    int rpad = (padding == HKS_PADDING_OAEP) ? OSSL_RSA_OAEP_PADDING :
               (padding == HKS_PADDING_NONE) ? OSSL_RSA_NO_PADDING :
                                               OSSL_RSA_PKCS1_PADDING;
    size_t olen = out_cap;
    bool ok = false;
    if (encrypt) {
        ok = (g_ossl.EVP_PKEY_encrypt_init(ctx) == 1) &&
             (g_ossl.EVP_PKEY_CTX_set_rsa_padding(ctx, rpad) == 1);
        if (ok && rpad == OSSL_RSA_OAEP_PADDING) {
            const OSSL_MD *md = select_md(digest == HKS_DIGEST_NONE ? HKS_DIGEST_SHA256 : digest);
            ok = (g_ossl.EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) == 1) &&
                 (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) == 1);
        }
        if (ok) ok = (g_ossl.EVP_PKEY_encrypt(ctx, out, &olen, in, in_len) == 1);
    } else {
        ok = (g_ossl.EVP_PKEY_decrypt_init(ctx) == 1) &&
             (g_ossl.EVP_PKEY_CTX_set_rsa_padding(ctx, rpad) == 1);
        if (ok && rpad == OSSL_RSA_OAEP_PADDING) {
            const OSSL_MD *md = select_md(digest == HKS_DIGEST_NONE ? HKS_DIGEST_SHA256 : digest);
            ok = (g_ossl.EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) == 1) &&
                 (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) == 1);
        }
        if (ok) ok = (g_ossl.EVP_PKEY_decrypt(ctx, out, &olen, in, in_len) == 1);
    }
    g_ossl.EVP_PKEY_CTX_free(ctx);
    g_ossl.EVP_PKEY_free(pkey);
    if (!ok) return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    *out_len = (uint32_t)olen;
    return HKS_SUCCESS;
}

static int do_ecdh_agree(const uint8_t *priv_der, uint32_t priv_len,
                         const uint8_t *peer_pub_der, uint32_t peer_pub_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    OSSL_PKEY *priv = decode_private_pkey(HKS_ALG_ECC, priv_der, priv_len);
    OSSL_PKEY *peer = decode_public_pkey(peer_pub_der, peer_pub_len);
    if (!priv || !peer) {
        if (priv) g_ossl.EVP_PKEY_free(priv);
        if (peer) g_ossl.EVP_PKEY_free(peer);
        return HKS_ERROR_INVALID_KEY_INFO;
    }
    OSSL_PKEY_CTX *ctx = g_ossl.EVP_PKEY_CTX_new(priv, NULL);
    size_t slen = out_cap;
    bool ok = ctx &&
              (g_ossl.EVP_PKEY_derive_init(ctx) == 1) &&
              (g_ossl.EVP_PKEY_derive_set_peer(ctx, peer) == 1) &&
              (g_ossl.EVP_PKEY_derive(ctx, out, &slen) == 1);
    if (ctx) g_ossl.EVP_PKEY_CTX_free(ctx);
    g_ossl.EVP_PKEY_free(priv);
    g_ossl.EVP_PKEY_free(peer);
    if (!ok) return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    *out_len = (uint32_t)slen;
    return HKS_SUCCESS;
}

/* Wire blob unpack / pack helpers */
static int unpack_km_wire(const uint8_t *payload, uint32_t len,
                          struct dijun_km_wire_hdr *wh,
                          const uint8_t *blobs[4])
{
    if (!payload || len < sizeof(*wh)) return HKS_ERROR_INVALID_ARGUMENT;
    memcpy(wh, payload, sizeof(*wh));
    uint64_t off = sizeof(*wh);
    for (int i = 0; i < 4; ++i) {
        if (off + wh->blob_lens[i] > len) return HKS_ERROR_INVALID_ARGUMENT;
        blobs[i] = (wh->present_mask & (1u << i)) ? (payload + off) : NULL;
        off += wh->blob_lens[i];
    }
    return HKS_SUCCESS;
}

static int pack_km_resp1(const uint8_t *b0, uint32_t l0,
                         uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len)
{
    if (sizeof(struct dijun_km_wire_hdr) + (uint64_t)l0 > resp_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.blob_lens[0] = l0;
    wh.present_mask = 1u;
    memcpy(resp, &wh, sizeof(wh));
    if (l0 > 0 && b0) memcpy(resp + sizeof(wh), b0, l0);
    *out_resp_len = (uint32_t)sizeof(wh) + l0;
    return HKS_SUCCESS;
}

static int pack_km_resp2(const uint8_t *b0, uint32_t l0,
                         const uint8_t *b1, uint32_t l1,
                         uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len)
{
    if (sizeof(struct dijun_km_wire_hdr) + (uint64_t)l0 + (uint64_t)l1 > resp_cap) {
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.blob_lens[0] = l0;
    wh.blob_lens[1] = l1;
    wh.present_mask = 3u;
    memcpy(resp, &wh, sizeof(wh));
    if (l0 > 0 && b0) memcpy(resp + sizeof(wh), b0, l0);
    if (l1 > 0 && b1) memcpy(resp + sizeof(wh) + l0, b1, l1);
    *out_resp_len = (uint32_t)sizeof(wh) + l0 + l1;
    return HKS_SUCCESS;
}

/* Bitwise cipher purpose resolver (fixes legacy exact `==` rejection of combined
 * purpose bitmasks such as ENCRYPT|WRAP, while staying strictly Fail-Closed on
 * ambiguous ENCRYPT|DECRYPT dual-bit masks lacking detached AE tag or single-bit purpose).
 * Returns:
 *   1  -> unambiguous cipher direction stored in *out_encrypt
 *   0  -> neither ENCRYPT nor DECRYPT bit is set
 *  -1  -> ambiguous dual-bit cipher mask (caller must fail closed with HKS_ERROR_INVALID_ARGUMENT)
 */
static int resolve_session_cipher_purpose(uint32_t purpose,
                                          bool purpose_explicit,
                                          bool has_ae_tag,
                                          bool *out_encrypt)
{
    bool has_enc = (purpose & HKS_KEY_PURPOSE_ENCRYPT) != 0u;
    bool has_dec = (purpose & HKS_KEY_PURPOSE_DECRYPT) != 0u;
    if (!has_enc && !has_dec) {
        return 0;
    }
    if (has_enc && !has_dec) {
        if (out_encrypt) *out_encrypt = true;
        return 1;
    }
    if (has_dec && !has_enc) {
        if (out_encrypt) *out_encrypt = false;
        return 1;
    }
    /* Both ENCRYPT and DECRYPT bits are set. */
    if (purpose_explicit) {
        return -1;
    }
    if (has_ae_tag) {
        if (out_encrypt) *out_encrypt = false;
        return 1;
    }
    return -1;
}

static bool aes_session_can_stream(const struct km_session *s, bool *out_enc)
{
    bool enc = false;
    if (!s || s->alg != HKS_ALG_AES || s->user_auth_type != 0u) return false;
    if (s->key_size != 128u && s->key_size != 192u && s->key_size != 256u) return false;
    if (s->secret_len != s->key_size / 8u) return false;
    if (resolve_session_cipher_purpose(s->purpose, s->purpose_explicit, s->has_ae_tag, &enc) != 1) {
        return false;
    }
    if (s->block_mode == HKS_MODE_GCM) {
        if (enc) {
            if (s->iv_len != 0u && s->iv_len < 12u) return false;
        } else {
            /* OpenHarmony HUKS detached-AEAD 3-stage contract (verified against official
             * libhuks_engine_core_standard.z.so HksOpensslAesDecryptUpdate and Huawei
             * @hms-security.agoh-crypto / ucs-appauth-core): when the caller supplies an
             * explicit detached HKS_TAG_AE_TAG and valid nonce (>= 12B, without legacy
             * payload_len heuristics), UPDATE streams EVP_DecryptUpdate output so
             * libhuks.z.so GenerateHuksResult never resolves JS Promise to null on 0B
             * outData, and FINISH enforces EVP_CTRL_GCM_SET_TAG + EVP_DecryptFinal_ex.
             * Inline-tag callers (s->has_ae_tag == false) remain buffered until FINISH. */
            if (!s->has_ae_tag || s->has_payload_len) return false;
            if (s->iv_len < 12u) return false;
            if (s->ae_tag_len < 12u || s->ae_tag_len > sizeof(s->ae_tag)) return false;
        }
    } else if (s->block_mode == HKS_MODE_ECB) {
        if (s->key_size != 128u && s->key_size != 256u) return false;
    } else if (s->block_mode == HKS_MODE_CTR) {
        if ((s->key_size != 128u && s->key_size != 256u) || s->iv_len != 16u) return false;
    } else if (s->block_mode == 0u || s->block_mode == HKS_MODE_CBC) {
        /* CBC (default non-GCM mode, matching do_aes_cipher) */
        if (s->iv_len != 16u) return false;
    } else {
        return false;
    }
    if (out_enc) *out_enc = enc;
    return true;
}

static uint32_t aes_stream_expected_update_out(const struct km_session *s,
                                               bool enc,
                                               uint32_t in_len)
{
    if (s->block_mode == HKS_MODE_GCM || s->block_mode == HKS_MODE_CTR) {
        return in_len;
    }
    int pad_on = (s->padding == HKS_PADDING_NONE) ? 0 : 1;
    uint64_t tot = (uint64_t)s->stream_pending + (uint64_t)in_len;
    if (!enc && pad_on) {
        return (tot > 16ULL) ? (uint32_t)(((tot - 1ULL) / 16ULL) * 16ULL) : 0u;
    }
    return (uint32_t)((tot / 16ULL) * 16ULL);
}

static int aes_session_stream_init_locked(struct km_session *s, bool enc)
{
    OSSL_CIPHER_CTX *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (!ctx) return HKS_ERROR_MALLOC_FAIL;

    bool ok = false;
    s->stream_append_nonce = false;
    secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
    s->stream_tag_bytes = 0u;
    s->stream_pending = 0u;

    if (s->block_mode == HKS_MODE_GCM) {
        const OSSL_CIPHER *cip = (s->key_size == 128u) ? g_ossl.EVP_aes_128_gcm()
                               : (s->key_size == 192u) ? g_ossl.EVP_aes_192_gcm()
                                                       : g_ossl.EVP_aes_256_gcm();
        if (!cip) {
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (enc) {
            const uint8_t *eff_iv = s->iv;
            uint32_t eff_iv_len = s->iv_len;
            if (s->iv_len == 0u) {
                if (g_ossl.RAND_bytes(s->stream_auto_nonce, sizeof(s->stream_auto_nonce)) != 1) {
                    g_ossl.EVP_CIPHER_CTX_free(ctx);
                    return HKS_ERROR_CRYPTO_ENGINE_ERROR;
                }
                eff_iv = s->stream_auto_nonce;
                eff_iv_len = (uint32_t)sizeof(s->stream_auto_nonce);
                s->stream_append_nonce = true;
            }
            int al = 0;
            ok = (g_ossl.EVP_EncryptInit_ex(ctx, cip, NULL, NULL, NULL) == 1) &&
                 (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_IVLEN, (int)eff_iv_len, NULL) == 1) &&
                 (g_ossl.EVP_EncryptInit_ex(ctx, NULL, NULL, s->secret, eff_iv) == 1) &&
                 (s->aad_len == 0u || g_ossl.EVP_EncryptUpdate(ctx, NULL, &al, s->aad, (int)s->aad_len) == 1);
            s->stream_tag_bytes = normalize_gcm_tag_bytes(s->ae_tag_len ? s->ae_tag_len : 16u);
        } else {
            if (!s->has_ae_tag || s->iv_len < 12u ||
                s->ae_tag_len < 12u || s->ae_tag_len > sizeof(s->ae_tag)) {
                g_ossl.EVP_CIPHER_CTX_free(ctx);
                return HKS_ERROR_INVALID_ARGUMENT;
            }
            int al = 0;
            ok = (g_ossl.EVP_DecryptInit_ex(ctx, cip, NULL, NULL, NULL) == 1) &&
                 (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, OSSL_CTRL_GCM_SET_IVLEN, (int)s->iv_len, NULL) == 1) &&
                 (g_ossl.EVP_DecryptInit_ex(ctx, NULL, NULL, s->secret, s->iv) == 1) &&
                 (s->aad_len == 0u || g_ossl.EVP_DecryptUpdate(ctx, NULL, &al, s->aad, (int)s->aad_len) == 1);
            s->stream_tag_bytes = s->ae_tag_len;
        }
    } else {
        const OSSL_CIPHER *cip = NULL;
        if (s->block_mode == HKS_MODE_ECB) {
            cip = (s->key_size == 128u) ? g_ossl.EVP_aes_128_ecb() : g_ossl.EVP_aes_256_ecb();
        } else if (s->block_mode == HKS_MODE_CTR) {
            cip = (s->key_size == 128u) ? g_ossl.EVP_aes_128_ctr() : g_ossl.EVP_aes_256_ctr();
        } else {
            cip = (s->key_size == 128u) ? g_ossl.EVP_aes_128_cbc()
                : (s->key_size == 192u) ? g_ossl.EVP_aes_192_cbc()
                                        : g_ossl.EVP_aes_256_cbc();
        }
        if (!cip) {
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            return HKS_ERROR_NOT_SUPPORTED;
        }
        int pad_on = (s->block_mode == HKS_MODE_CTR) ? 0 : ((s->padding == HKS_PADDING_NONE) ? 0 : 1);
        if (enc) {
            ok = (g_ossl.EVP_EncryptInit_ex(ctx, cip, NULL, s->secret,
                                            (s->block_mode == HKS_MODE_ECB) ? NULL : s->iv) == 1) &&
                 (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, pad_on) == 1);
        } else {
            ok = (g_ossl.EVP_DecryptInit_ex(ctx, cip, NULL, s->secret,
                                            (s->block_mode == HKS_MODE_ECB) ? NULL : s->iv) == 1) &&
                 (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, pad_on) == 1);
        }
    }
    if (!ok) {
        g_ossl.EVP_CIPHER_CTX_free(ctx);
        secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
        s->stream_append_nonce = false;
        s->stream_tag_bytes = 0u;
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    s->evp_ctx = ctx;
    s->stream_encrypt = enc;
    return HKS_SUCCESS;
}

static int apply_session_ae_tag_locked(struct km_session *s, const struct parsed_params *pp)
{
    if (!s || !pp) return HKS_SUCCESS;
    uint32_t next_len = pp->has_ae_tag_len ? pp->ae_tag_len : s->ae_tag_len;
    bool next_explicit = s->ae_tag_len_explicit || pp->has_ae_tag_len;

    if (pp->ae_tag && pp->ae_tag_blob_len > 0u) {
        if (pp->ae_tag_blob_len < 12u || pp->ae_tag_blob_len > sizeof(s->ae_tag)) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        uint32_t req_tlen = pp->has_ae_tag_len
                                ? pp->ae_tag_len
                                : (s->ae_tag_len_explicit ? s->ae_tag_len : pp->ae_tag_blob_len);
        /* Fail closed: never read past ae_tag_blob_len AND never silently downgrade an
         * explicitly requested tag length (e.g. 16B) down to a truncated 12B tag blob. */
        if (req_tlen < 12u || req_tlen > sizeof(s->ae_tag) || pp->ae_tag_blob_len < req_tlen) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        s->ae_tag_len = req_tlen;
        s->ae_tag_len_explicit = next_explicit;
        memset(s->ae_tag, 0, sizeof(s->ae_tag));
        memcpy(s->ae_tag, pp->ae_tag, req_tlen);
        s->has_ae_tag = true;
        return HKS_SUCCESS;
    }

    if (pp->has_ae_tag_len) {
        s->ae_tag_len = next_len;
        s->ae_tag_len_explicit = true;
    }
    return HKS_SUCCESS;
}

static bool aes_stream_params_compatible(const struct km_session *s,
                                         const struct parsed_params *pp)
{
    if (!s || !s->evp_ctx || !pp) return true;
    if (pp->has_purpose && pp->purpose != 0u) {
        bool p_enc = false;
        if (resolve_session_cipher_purpose(pp->purpose, true, s->has_ae_tag, &p_enc) != 1 ||
            p_enc != s->stream_encrypt) {
            return false;
        }
    }
    uint32_t eff_mode = (s->block_mode == 0u) ? HKS_MODE_CBC : s->block_mode;
    if (pp->block_mode != 0u && pp->block_mode != eff_mode) return false;
    if (pp->has_padding && pp->padding != s->padding) return false;
    if (pp->has_ae_tag_len && s->block_mode == HKS_MODE_GCM &&
        pp->ae_tag_len != s->stream_tag_bytes) {
        return false;
    }
    if (pp->nonce && pp->nonce_len > 0u) {
        if (s->stream_append_nonce || pp->nonce_len != s->iv_len ||
            memcmp(pp->nonce, s->iv, s->iv_len) != 0) {
            return false;
        }
    }
    if (pp->aad && pp->aad_len > 0u) {
        if (pp->aad_len != s->aad_len || memcmp(pp->aad, s->aad, s->aad_len) != 0) {
            return false;
        }
    }
    if (s->block_mode == HKS_MODE_GCM && !s->stream_encrypt &&
        pp->ae_tag && pp->ae_tag_blob_len > 0u) {
        uint32_t eff_tlen = pp->has_ae_tag_len
                                ? pp->ae_tag_len
                                : (s->ae_tag_len_explicit ? s->ae_tag_len : pp->ae_tag_blob_len);
        if (!s->has_ae_tag ||
            pp->ae_tag_blob_len < s->stream_tag_bytes ||
            pp->ae_tag_blob_len > sizeof(s->ae_tag) ||
            eff_tlen != s->stream_tag_bytes ||
            (!s->ae_tag_len_explicit && !pp->has_ae_tag_len &&
             pp->ae_tag_blob_len != s->stream_tag_bytes) ||
            memcmp(pp->ae_tag, s->ae_tag, s->stream_tag_bytes) != 0) {
            return false;
        }
    }
    return true;
}

int32_t dijun_km_dispatch(int client_fd,
                          uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req_payload,
                          uint32_t req_len,
                          uint8_t *resp_payload,
                          uint32_t resp_cap,
                          uint32_t *out_resp_len)
{
    *out_resp_len = 0;
    if (!g_crypto_ready) return HKS_ERROR_BAD_STATE;

    if (opcode == DIJUN_KM_OP_MODULE_DESTROY) {
        return HKS_SUCCESS;
    }

    pthread_mutex_lock(&g_km_mu);

    /* baseline-P1: Serve kernel CSPRNG random bytes and local session ABORT BEFORE the
     * KeyMint hardware gate so CleanFile random wipes and session cleanup never suffer
     * collateral -11 failures during a transient KeyMint reconnect. */
    if (opcode == DIJUN_KM_OP_GENERATE_RANDOM || opcode == DIJUN_KM_OP_ABORT) {
        struct dijun_km_wire_hdr fwh;
        const uint8_t *fb[4] = {NULL, NULL, NULL, NULL};
        int32_t frc = unpack_km_wire(req_payload, req_len, &fwh, fb);
        if (frc == HKS_SUCCESS) {
            if (opcode == DIJUN_KM_OP_GENERATE_RANDOM) {
                uint32_t rlen = fwh.aux_u32;
                if (rlen == 0u || rlen > 4096u) {
                    frc = HKS_ERROR_INVALID_ARGUMENT;
                } else {
                    uint8_t rbuf[4096];
                    if (g_ossl.RAND_bytes(rbuf, rlen) == 1) {
                        frc = pack_km_resp1(rbuf, rlen, resp_payload, resp_cap, out_resp_len);
                    } else {
                        frc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                    }
                    secure_zero(rbuf, rlen);
                }
            } else {
                if (!fb[0] || fwh.blob_lens[0] != sizeof(uint64_t)) {
                    frc = HKS_ERROR_INVALID_ARGUMENT;
                } else {
                    uint64_t h = 0;
                    memcpy(&h, fb[0], sizeof(h));
                    for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
                        if (g_sessions[i].in_use && g_sessions[i].handle == h && g_sessions[i].owner_uid == peer_uid) {
                            free_session_locked(&g_sessions[i]);
                            break;
                        }
                    }
                    frc = HKS_SUCCESS;
                }
            }
        }
        pthread_mutex_unlock(&g_km_mu);
        return frc;
    }

    /* Fail closed immediately if MiTEE hardware KeyMint is offline */
    if (ensure_hw_ready_locked() != HKS_SUCCESS) {
        sec_diag_log_km_err_detail("HW_FAILCLOSED", "keymint_offline", HKS_ERROR_HARDWARE_FAILURE,
                                   peer_uid, opcode, 0u, 0u, 0u, req_len, 0, 0, NULL, 0u);
        pthread_mutex_unlock(&g_km_mu);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (opcode == DIJUN_KM_OP_MODULE_INIT) {
        pthread_mutex_unlock(&g_km_mu);
        return HKS_SUCCESS;
    }

    struct dijun_km_wire_hdr wh;
    const uint8_t *b[4] = {NULL, NULL, NULL, NULL};
    int32_t rc = unpack_km_wire(req_payload, req_len, &wh, b);
    if (rc != HKS_SUCCESS) {
        sec_diag_log_km_err_detail("KM_UNPACK", "wire_hdr", rc, peer_uid,
                                   opcode, 0u, 0u, 0u, req_len, 0, 0, NULL, 0u);
        pthread_mutex_unlock(&g_km_mu);
        return rc;
    }

    uint8_t secret[DIJUN_MAX_SECRET_BUF];
    uint8_t pub_spki[1024];
    uint8_t work[DIJUN_SC_MAX_PAYLOAD];
    uint32_t secret_len = 0, pub_len = 0, work_len = 0;
    struct parsed_params pp;
    struct dijun_mthw_hdr mhdr;
    const char *diag_op = NULL;
    const char *diag_detail = NULL;
    uint32_t diag_alg = 0u, diag_mode = 0u, diag_purpose = 0u;
    uint32_t diag_iv_len = 0u, diag_in_len = 0u;
    int diag_has_tag = 0, diag_has_plen = 0;
    const uint8_t *diag_ps = NULL;
    uint32_t diag_ps_len = 0u;

    switch (opcode) {
    case DIJUN_KM_OP_GENERATE_KEY: {
        diag_op = "GEN_KEY";
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS || !pp.has_alg || !pp.has_key_size) {
            diag_detail = "paramset";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        diag_alg = pp.alg;
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        uint32_t req_uauth = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;

        if (pp.alg == HKS_ALG_AES || pp.alg == HKS_ALG_HMAC) {
            if (pp.alg == HKS_ALG_AES && pp.key_size != 128u && pp.key_size != 192u && pp.key_size != 256u) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            if (pp.key_size < 64u || pp.key_size > 4096u || (pp.key_size % 8u) != 0u) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            secret_len = pp.key_size / 8u;
            if (g_ossl.RAND_bytes(secret, secret_len) != 1) {
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, NULL, 0u,
                                        0u, NULL, 0u, NULL, false,
                                        b[0], wh.blob_lens[0], work, seal_cap, &work_len);
        } else if (pp.alg == HKS_ALG_ECDH) {
            int nid = (pp.key_size == 256u) ? OSSL_NID_P256 :
                      (pp.key_size == 384u) ? OSSL_NID_P384 :
                      (pp.key_size == 521u) ? OSSL_NID_P521 : 0;
            if (nid == 0) { rc = HKS_ERROR_INVALID_KEY_INFO; break; }
            OSSL_PKEY *pkey = generate_ec_pkey(nid);
            if (!pkey) { rc = HKS_ERROR_CRYPTO_ENGINE_ERROR; break; }
            int dlen = g_ossl.i2d_PrivateKey(pkey, NULL);
            if (dlen <= 0 || (uint32_t)dlen > sizeof(secret)) {
                g_ossl.EVP_PKEY_free(pkey);
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            uint8_t *dp = secret;
            g_ossl.i2d_PrivateKey(pkey, &dp);
            secret_len = (uint32_t)dlen;
            int plen = g_ossl.i2d_PUBKEY(pkey, NULL);
            if (plen > 0 && (uint32_t)plen <= sizeof(pub_spki)) {
                uint8_t *pp_p = pub_spki;
                g_ossl.i2d_PUBKEY(pkey, &pp_p);
                pub_len = (uint32_t)plen;
            }
            g_ossl.EVP_PKEY_free(pkey);
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, pub_spki, pub_len,
                                        0u, NULL, 0u, NULL, false,
                                        b[0], wh.blob_lens[0], work, seal_cap, &work_len);
        } else if (pp.alg == HKS_ALG_ECC || pp.alg == HKS_ALG_RSA) {
            struct km3_key_result kres;
            rc = km3_generate_asym_hw_locked(pp.alg, pp.key_size, pp.purpose,
                                             pp.challenge, pp.challenge_len,
                                             pp.app_id, pp.app_id_len,
                                             &kres, pub_spki, sizeof(pub_spki), &pub_len);
            if (rc == HKS_SUCCESS) {
                uint8_t *cblob = NULL;
                uint32_t cblen = 0;
                uint32_t ccnt = 0;
                uint8_t chal_hash[32];
                bool has_c = false;
                if (pp.challenge && pp.challenge_len > 0u && kres.cert_count >= 4u) {
                    cblob = (uint8_t *)malloc(DIJUN_MAX_CERTS_BLOB);
                    if (cblob && pack_km3_certs_blob(&kres, cblob, DIJUN_MAX_CERTS_BLOB, &cblen) == HKS_SUCCESS &&
                        sha256_bytes(pp.challenge, pp.challenge_len, chal_hash) == 0) {
                        ccnt = 4u;
                        has_c = true;
                    }
                }
                rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_DIRECT_KM3,
                                            pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                            req_uauth, kres.key_blob, kres.key_blob_len, pub_spki, pub_len,
                                            ccnt, cblob, cblen, chal_hash, has_c,
                                            b[0], wh.blob_lens[0], work, seal_cap, &work_len);
                if (rc != HKS_SUCCESS) (void)km3_delete_key(kres.key_blob, kres.key_blob_len);
                free(cblob);
                km3_free_key_result(&kres);
            } else if ((!pp.challenge || pp.challenge_len == 0u) && ensure_hw_ready_locked() == HKS_SUCCESS) {
                /* baseline-P1: For non-attested RSA/ECC app keys (e.g. CMCC_SS*KEY_2048), if direct
                 * KeyMint asym generation rejects a parameter combination while MiTEE hw_wrap is online,
                 * generate keypair and seal private key inside MiTEE hardware hw_wrap.km3blob
                 * (DIJUN_MTHW_KIND_KM3_WRAPPED, still 100% hardware-sealed in MiTEE). */
                OSSL_PKEY *fpkey = NULL;
                if (pp.alg == HKS_ALG_RSA && (pp.key_size == 2048u || pp.key_size == 3072u || pp.key_size == 4096u)) {
                    fpkey = generate_rsa_pkey(pp.key_size);
                } else if (pp.alg == HKS_ALG_ECC) {
                    int fnid = (pp.key_size == 256u) ? OSSL_NID_P256 :
                               (pp.key_size == 384u) ? OSSL_NID_P384 :
                               (pp.key_size == 521u) ? OSSL_NID_P521 : 0;
                    if (fnid != 0) fpkey = generate_ec_pkey(fnid);
                }
                if (fpkey) {
                    int dlen = g_ossl.i2d_PrivateKey(fpkey, NULL);
                    int plen = g_ossl.i2d_PUBKEY(fpkey, NULL);
                    if (dlen > 0 && (uint32_t)dlen <= sizeof(secret) &&
                        plen > 0 && (uint32_t)plen <= sizeof(pub_spki)) {
                        uint8_t *dp = secret;
                        uint8_t *pp_p = pub_spki;
                        g_ossl.i2d_PrivateKey(fpkey, &dp);
                        g_ossl.i2d_PUBKEY(fpkey, &pp_p);
                        secret_len = (uint32_t)dlen;
                        pub_len = (uint32_t)plen;
                        rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                                    pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                                    req_uauth, secret, secret_len, pub_spki, pub_len,
                                                    0u, NULL, 0u, NULL, false,
                                                    b[0], wh.blob_lens[0], work, seal_cap, &work_len);
                        if (rc == HKS_SUCCESS) {
                            sec_diag_log_km_err_detail("GEN_KEY_ASYM", "km3_wrapped_fallback_ok", 0, peer_uid,
                                                       pp.alg, pp.block_mode, pp.purpose, 0u, pp.key_size, 0, 0, NULL, 0u);
                        }
                    }
                    g_ossl.EVP_PKEY_free(fpkey);
                }
            }
        } else {
            rc = HKS_ERROR_NOT_SUPPORTED;
        }
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        }
        break;
    }

    case DIJUN_KM_OP_IMPORT_KEY: {
        diag_op = "IMPORT_KEY";
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS || !b[2] || wh.blob_lens[2] == 0u || !pp.has_alg) {
            diag_detail = "paramset_or_arg";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        diag_alg = pp.alg;
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        if (pp.alg == HKS_ALG_AES || pp.alg == HKS_ALG_HMAC) {
            if (wh.blob_lens[2] > sizeof(secret)) { rc = HKS_ERROR_INVALID_KEY_INFO; break; }
            memcpy(secret, b[2], wh.blob_lens[2]);
            secret_len = wh.blob_lens[2];
            if (!pp.has_key_size) pp.key_size = secret_len * 8u;
        } else if (pp.import_type == HKS_KEY_TYPE_PUBLIC_KEY) {
            OSSL_PKEY *pub = decode_public_pkey(b[2], wh.blob_lens[2]);
            if (!pub) { rc = HKS_ERROR_INVALID_PUBLIC_KEY; break; }
            int plen = g_ossl.i2d_PUBKEY(pub, NULL);
            if (plen <= 0 || (uint32_t)plen > sizeof(pub_spki)) {
                g_ossl.EVP_PKEY_free(pub);
                rc = HKS_ERROR_INVALID_PUBLIC_KEY;
                break;
            }
            uint8_t *pp_ptr = pub_spki;
            g_ossl.i2d_PUBKEY(pub, &pp_ptr);
            g_ossl.EVP_PKEY_free(pub);
            pub_len = (uint32_t)plen;
            secret[0] = 0xA5;
            secret_len = 1u;
        } else {
            OSSL_PKEY *priv = decode_private_pkey(pp.alg, b[2], wh.blob_lens[2]);
            if (!priv) { rc = HKS_ERROR_INVALID_PRIVATE_KEY; break; }
            int dlen = g_ossl.i2d_PrivateKey(priv, NULL);
            if (dlen <= 0 || (uint32_t)dlen > sizeof(secret)) {
                g_ossl.EVP_PKEY_free(priv);
                rc = HKS_ERROR_INVALID_PRIVATE_KEY;
                break;
            }
            uint8_t *dp = secret;
            g_ossl.i2d_PrivateKey(priv, &dp);
            secret_len = (uint32_t)dlen;
            int plen = g_ossl.i2d_PUBKEY(priv, NULL);
            if (plen > 0 && (uint32_t)plen <= sizeof(pub_spki)) {
                uint8_t *pp_ptr = pub_spki;
                g_ossl.i2d_PUBKEY(priv, &pp_ptr);
                pub_len = (uint32_t)plen;
            }
            g_ossl.EVP_PKEY_free(priv);
        }
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        uint32_t req_uauth_imp = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;
        rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                    pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                    req_uauth_imp, secret, secret_len, pub_spki, pub_len,
                                    0u, NULL, 0u, NULL, false,
                                    b[0], wh.blob_lens[0], work, seal_cap, &work_len);
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        } else {
            diag_detail = "seal";
        }
        break;
    }

    case DIJUN_KM_OP_IMPORT_WRAPPED_KEY: {
        diag_op = "IMPORT_WRAPPED";
        diag_ps = b[3];
        diag_ps_len = wh.blob_lens[3];
        diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[3], wh.blob_lens[3], &pp);
        if (rc != HKS_SUCCESS || !b[1] || !b[2] || wh.blob_lens[2] < 32u) {
            diag_detail = "paramset_or_arg";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        diag_alg = pp.alg;
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;

        uint32_t aad_len_w = 0;
        memcpy(&aad_len_w, b[2] + 12, 4);
        if (16u + (uint64_t)aad_len_w + 16u > wh.blob_lens[2]) {
            diag_detail = "wrapped_len";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        const uint8_t *w_iv  = b[2];
        const uint8_t *w_aad = b[2] + 16;
        const uint8_t *w_ct  = b[2] + 16 + aad_len_w;
        uint32_t w_ct_len    = wh.blob_lens[2] - (16u + aad_len_w);
        uint8_t pt[1024];
        uint32_t pt_len = 0;
        if (mhdr.alg == HKS_ALG_RSA && mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
            rc = HKS_ERROR_NOT_SUPPORTED;
        } else if (mhdr.alg == HKS_ALG_RSA) {
            rc = do_rsa_cipher(false, HKS_DIGEST_SHA256, HKS_PADDING_OAEP,
                               secret, secret_len, pub_spki, pub_len,
                               b[2], wh.blob_lens[2], pt, sizeof(pt), &pt_len);
        } else {
            rc = do_aes_cipher(false, mhdr.key_size, HKS_MODE_GCM, HKS_PADDING_NONE,
                               secret, secret_len, w_iv, 12u, w_aad, aad_len_w,
                               NULL, 16u, false, 0u, false, w_ct, w_ct_len, pt, sizeof(pt), &pt_len);
        }
        if (rc != HKS_SUCCESS) {
            secure_zero(pt, sizeof(pt));
            diag_detail = "unwrap";
            break;
        }
        uint32_t alg_out  = pp.has_alg ? pp.alg : HKS_ALG_AES;
        uint32_t ksz_out  = pp.has_key_size ? pp.key_size : (pt_len * 8u);
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        uint32_t req_uauth_w = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;
        rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                    alg_out, ksz_out, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                    req_uauth_w, pt, pt_len, NULL, 0u,
                                    0u, NULL, 0u, NULL, false,
                                    b[0], wh.blob_lens[0], work, seal_cap, &work_len);
        secure_zero(pt, sizeof(pt));
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        }
        break;
    }

    case DIJUN_KM_OP_EXPORT_PUBLIC_KEY: {
        diag_op = "EXPORT_PUB";
        diag_in_len = wh.blob_lens[0];
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        diag_alg = mhdr.alg;
        diag_purpose = mhdr.purpose;
        OSSL_PKEY *pkey = NULL;
        if (pub_len > 0u) {
            pkey = decode_public_pkey(pub_spki, pub_len);
        }
        if (!pkey && mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED &&
            (mhdr.alg == HKS_ALG_RSA || mhdr.alg == HKS_ALG_ECC || mhdr.alg == HKS_ALG_ECDH) && secret_len > 1u) {
            pkey = decode_private_pkey(mhdr.alg, secret, secret_len);
        }
        if (!pkey) {
            diag_detail = "decode_pub";
            rc = HKS_ERROR_INVALID_PUBLIC_KEY;
            break;
        }
        rc = export_hks_key_material_pub(mhdr.alg, mhdr.key_size, pkey, work, sizeof(work), &work_len);
        g_ossl.EVP_PKEY_free(pkey);
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        } else {
            diag_detail = "export_mat";
        }
        break;
    }

    case DIJUN_KM_OP_DELETE_KEY: {
        diag_op = "DELETE_KEY";
        diag_in_len = wh.blob_lens[0];
        rc = HKS_SUCCESS;
        if (b[0] && wh.blob_lens[0] > 0u) {
            struct dijun_mthw_hdr dhdr;
            uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN];
            int orc = parse_outer_mthw_locked(peer_uid, b[0], wh.blob_lens[0], &dhdr, key_ref, NULL);
            if (orc == HKS_SUCCESS) {
                delete_external_key_ref_locked(key_ref);
                secure_zero(key_ref, sizeof(key_ref));
            } else if (orc == HKS_ERROR_NO_PERMISSION) {
                diag_detail = "perm_uid_mismatch";
                rc = HKS_ERROR_NO_PERMISSION;
            } else {
                delete_alias_refs_locked(peer_uid, b[0], wh.blob_lens[0]);
            }
        }
        break;
    }

    case DIJUN_KM_OP_GET_KEY_PROPS: {
        diag_op = "GET_PROPS";
        diag_in_len = wh.blob_lens[1];
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      NULL, NULL, NULL, NULL, &diag_detail);
        break;
    }

    case DIJUN_KM_OP_UPGRADE_KEY: {
        diag_op = "UPGRADE_KEY";
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        diag_in_len = wh.blob_lens[0];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) {
            diag_detail = "paramset";
            break;
        }
        uint8_t old_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        struct dijun_ext_mthw_hdr fhdr;
        uint8_t *old_certs = NULL;
        uint32_t old_certs_len = 0;
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      old_ext_ref, &fhdr, &old_certs, &old_certs_len, &diag_detail);
        if (rc != HKS_SUCCESS) break;

        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
            uint8_t *up_blob = NULL;
            uint32_t up_len = 0;
            int32_t urc = km3_upgrade_key(secret, secret_len, NULL, 0, &up_blob, &up_len);
            if (urc == 0 && up_blob && up_len > 0u && up_len <= sizeof(secret)) {
                memcpy(secret, up_blob, up_len);
                secret_len = up_len;
            }
            free(up_blob);
        }
        rc = seal_keyblob_hw_locked(peer_uid, mhdr.key_kind, mhdr.alg, mhdr.key_size,
                                    mhdr.purpose, mhdr.digest, mhdr.padding, mhdr.block_mode,
                                    (fhdr.has_chal >> 16) & 0xFFFFu,
                                    secret, secret_len, pub_spki, pub_len,
                                    fhdr.cert_cnt, old_certs, old_certs_len,
                                    fhdr.chal_sha256, (fhdr.has_chal & 1u) != 0u,
                                    NULL, 0u, work, seal_cap, &work_len);
        free(old_certs);
        if (rc == HKS_SUCCESS) {
            /* Retain TEE key if DIRECT_KM3 failed upgrade; delete old MTHW file only if upgrading from MTHW */
            if (mhdr.magic == DIJUN_MTHW_MAGIC) {
                char opath[384];
                if (format_ext_key_path(old_ext_ref, opath, sizeof(opath)) == 0) zero_and_unlink(opath);
            }
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        } else {
            diag_detail = "seal";
        }
        secure_zero(old_ext_ref, sizeof(old_ext_ref));
        break;
    }

    case DIJUN_KM_OP_GENERATE_RANDOM: {
        diag_op = "GEN_RAND";
        uint32_t rlen = wh.aux_u32;
        diag_in_len = rlen;
        if (rlen == 0u || rlen > 4096u) {
            diag_detail = "range";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        if (g_ossl.RAND_bytes(work, rlen) != 1) {
            diag_detail = "rand_bytes";
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }
        rc = pack_km_resp1(work, rlen, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_ATTEST_KEY: {
        diag_op = "ATTEST_KEY";
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        diag_in_len = wh.blob_lens[0];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) {
            diag_detail = "paramset";
            break;
        }
        if (!pp.challenge || pp.challenge_len == 0u) {
            diag_detail = "missing_challenge";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN];
        struct dijun_ext_mthw_hdr fhdr;
        uint8_t *cached_certs = NULL;
        uint32_t cached_certs_len = 0;
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      key_ref, &fhdr, &cached_certs, &cached_certs_len, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        diag_alg = mhdr.alg;
        diag_purpose = mhdr.purpose;

        if (mhdr.alg != HKS_ALG_ECC && mhdr.alg != HKS_ALG_RSA) {
            free(cached_certs);
            diag_detail = "asym_required";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }

        uint8_t chal_hash[32];
        if (sha256_bytes(pp.challenge, pp.challenge_len, chal_hash) != 0) {
            free(cached_certs);
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }

        if (fhdr.cert_cnt == 4u && (fhdr.has_chal & 1u) != 0u &&
            cached_certs && cached_certs_len > 16u &&
            memcmp(chal_hash, fhdr.chal_sha256, 32) == 0) {
            if (cached_certs_len <= sizeof(work)) {
                memcpy(work, cached_certs, cached_certs_len);
                work_len = cached_certs_len;
                rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
            } else {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
            }
            free(cached_certs);
            break;
        }
        free(cached_certs);

        struct km3_key_result ares;
        uint8_t new_spki[1024];
        uint32_t new_spki_len = 0;
        rc = km3_generate_asym_hw_locked(mhdr.alg, mhdr.key_size, mhdr.purpose,
                                         pp.challenge, pp.challenge_len,
                                         pp.app_id, pp.app_id_len,
                                         &ares, new_spki, sizeof(new_spki), &new_spki_len);
        if (rc != HKS_SUCCESS) {
            diag_detail = "km3_attest_gen";
            break;
        }
        rc = pack_km3_certs_blob(&ares, work, sizeof(work), &work_len);
        if (rc == HKS_SUCCESS) {
            struct dijun_ext_mthw_hdr new_fhdr = fhdr;
            new_fhdr.key_kind       = DIJUN_MTHW_KIND_DIRECT_KM3;
            new_fhdr.payload_len    = ares.key_blob_len;
            new_fhdr.pub_len        = new_spki_len;
            new_fhdr.cert_cnt       = 4u;
            new_fhdr.certs_blob_len = work_len;
            memcpy(new_fhdr.chal_sha256, chal_hash, 32);
            new_fhdr.has_chal       = (fhdr.has_chal & 0xFFFF0000u) | 1u;

            int wrc = write_ext_mthw_file_locked(&new_fhdr,
                                                 ares.key_blob, ares.key_blob_len,
                                                 new_spki, new_spki_len,
                                                 work, work_len);
            if (wrc == HKS_SUCCESS) {
                if (fhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3 && secret_len > 0u) {
                    (void)km3_delete_key(secret, secret_len);
                }
                rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
            } else {
                (void)km3_delete_key(ares.key_blob, ares.key_blob_len);
                rc = wrc;
            }
        } else {
            (void)km3_delete_key(ares.key_blob, ares.key_blob_len);
        }
        km3_free_key_result(&ares);
        break;
    }

    case DIJUN_KM_OP_ENCRYPT:
    case DIJUN_KM_OP_DECRYPT: {
        bool enc = (opcode == DIJUN_KM_OP_ENCRYPT);
        const char *ustage = NULL;
        uint8_t active_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(active_ext_ref, 0, sizeof(active_ext_ref));
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) {
            diag_op = enc ? "ENCRYPT_PARSE" : "DECRYPT_PARSE";
            diag_detail = "paramset"; diag_ps = b[1]; diag_ps_len = wh.blob_lens[1]; diag_in_len = wh.blob_lens[2];
            break;
        }
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      active_ext_ref, NULL, NULL, NULL, &ustage);
        if (rc != HKS_SUCCESS) {
            diag_op = enc ? "ENCRYPT_UNSEAL" : "DECRYPT_UNSEAL";
            diag_detail = ustage; diag_alg = pp.alg; diag_mode = pp.block_mode; diag_purpose = pp.purpose;
            diag_iv_len = pp.nonce_len; diag_in_len = wh.blob_lens[2];
            diag_has_tag = pp.ae_tag ? 1 : 0; diag_has_plen = pp.has_payload_len ? 1 : 0;
            diag_ps = b[1]; diag_ps_len = wh.blob_lens[1];
            break;
        }
        uint32_t eff_mode = pp.block_mode ? pp.block_mode : mhdr.block_mode;
        uint32_t eff_pad  = pp.padding ? pp.padding : mhdr.padding;
        rc = verify_key_user_auth_token_locked(&mhdr, pp.auth_token, pp.auth_token_len);
        if (rc != HKS_SUCCESS) {
            diag_op = enc ? "ENCRYPT_AUTH" : "DECRYPT_AUTH";
            diag_detail = "user_not_authenticated";
            diag_alg = mhdr.alg; diag_mode = eff_mode; diag_purpose = pp.purpose ? pp.purpose : mhdr.purpose;
            diag_iv_len = pp.nonce_len; diag_in_len = wh.blob_lens[2];
            diag_has_tag = pp.ae_tag ? 1 : 0; diag_has_plen = pp.has_payload_len ? 1 : 0;
            diag_ps = b[1]; diag_ps_len = wh.blob_lens[1];
            break;
        }
        if (mhdr.alg == HKS_ALG_AES) {
            uint32_t req_tlen = pp.has_ae_tag_len ? pp.ae_tag_len
                              : (pp.ae_tag && pp.ae_tag_blob_len >= 12u && pp.ae_tag_blob_len <= 16u)
                                  ? pp.ae_tag_blob_len : 16u;
            uint8_t dtag[16];
            memset(dtag, 0, sizeof(dtag));
            bool has_dtag = (pp.ae_tag && pp.ae_tag_blob_len >= req_tlen);
            if (has_dtag) memcpy(dtag, pp.ae_tag, req_tlen);
            rc = do_aes_cipher(enc, mhdr.key_size, eff_mode, eff_pad,
                               secret, secret_len, pp.nonce, pp.nonce_len,
                               pp.aad, pp.aad_len, dtag, req_tlen, has_dtag,
                               pp.payload_len, pp.has_payload_len,
                               b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            if (!enc && rc == HKS_ERROR_VERIFICATION_FAILED && eff_mode == HKS_MODE_GCM) {
                uint32_t req_ua = 0u;
                memcpy(&req_ua, mhdr.reserved, sizeof(req_ua));
                if ((req_ua & 0xFFFFu) == 0u) {
                    bool has_ref = (mhdr.magic == DIJUN_MTHW_MAGIC);
                    rc = try_historical_aes_decrypt_locked(peer_uid, active_ext_ref, has_ref,
                                                           mhdr.key_size, pp.nonce, pp.nonce_len,
                                                           pp.aad, pp.aad_len, dtag, req_tlen, has_dtag,
                                                           pp.payload_len, pp.has_payload_len,
                                                           b[2], wh.blob_lens[2],
                                                           work, sizeof(work), &work_len);
                }
            }
            secure_zero(dtag, sizeof(dtag));
        } else if (mhdr.alg == HKS_ALG_RSA) {
            if (!enc && mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_rsa_decrypt_locked(secret, secret_len,
                                                   pp.digest ? pp.digest : mhdr.digest, eff_pad,
                                                   b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            } else {
                rc = do_rsa_cipher(enc, pp.digest ? pp.digest : mhdr.digest, eff_pad,
                                   secret, secret_len, pub_spki, pub_len,
                                   b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            }
        } else {
            rc = HKS_ERROR_NOT_SUPPORTED;
        }
        if (rc != HKS_SUCCESS) {
            diag_op = enc ? "ENCRYPT_CIPHER" : "DECRYPT_CIPHER";
            if (!enc && rc == HKS_ERROR_VERIFICATION_FAILED && eff_mode == HKS_MODE_GCM) {
                diag_detail = "gcm_tag_mismatch_orphan_or_tamper";
            }
            diag_alg = mhdr.alg; diag_mode = eff_mode; diag_purpose = pp.purpose ? pp.purpose : mhdr.purpose;
            diag_iv_len = pp.nonce_len; diag_in_len = wh.blob_lens[2];
            diag_has_tag = pp.ae_tag ? 1 : 0; diag_has_plen = pp.has_payload_len ? 1 : 0;
            diag_ps = b[1]; diag_ps_len = wh.blob_lens[1];
            break;
        }
        rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_SIGN:
    case DIJUN_KM_OP_VERIFY: {
        bool is_sign = (opcode == DIJUN_KM_OP_SIGN);
        diag_op = is_sign ? "SIGN" : "VERIFY";
        diag_ps = b[1]; diag_ps_len = wh.blob_lens[1]; diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) { diag_detail = "paramset"; break; }
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        diag_alg = mhdr.alg; diag_purpose = mhdr.purpose;
        if (is_sign) {
            rc = verify_key_user_auth_token_locked(&mhdr, pp.auth_token, pp.auth_token_len);
            if (rc != HKS_SUCCESS) {
                diag_detail = "user_not_authenticated";
                break;
            }
        }
        uint32_t eff_dig = pp.digest ? pp.digest : mhdr.digest;
        uint32_t eff_pad = pp.padding ? pp.padding : mhdr.padding;

        if (is_sign) {
            if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_sign_locked(secret, secret_len, mhdr.alg, eff_dig, eff_pad,
                                            b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            } else {
                rc = do_asym_sign_verify(true, mhdr.alg, eff_dig, eff_pad,
                                         secret, secret_len, pub_spki, pub_len,
                                         b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            }
            if (rc == HKS_SUCCESS) rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        } else {
            if (!b[3] || wh.blob_lens[3] == 0u || wh.blob_lens[3] > sizeof(work)) {
                diag_detail = "sig_arg"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
            }
            memcpy(work, b[3], wh.blob_lens[3]);
            rc = do_asym_sign_verify(false, mhdr.alg, eff_dig, eff_pad,
                                     (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret : NULL,
                                     (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret_len : 0u,
                                     pub_spki, pub_len,
                                     b[2], wh.blob_lens[2], work, wh.blob_lens[3], &work_len);
        }
        break;
    }

    case DIJUN_KM_OP_MAC: {
        diag_op = "MAC";
        diag_ps = b[1]; diag_ps_len = wh.blob_lens[1]; diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) { diag_detail = "paramset"; break; }
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        diag_alg = mhdr.alg; diag_purpose = mhdr.purpose;
        unsigned int mlen = 0;
        const OSSL_MD *md = select_md(pp.digest ? pp.digest : mhdr.digest);
        if (!g_ossl.HMAC(md, secret, (int)secret_len, b[2], wh.blob_lens[2], work, &mlen)) {
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR; break;
        }
        rc = pack_km_resp1(work, mlen, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_AGREE_KEY: {
        diag_op = "AGREE_KEY";
        diag_ps = b[0]; diag_ps_len = wh.blob_lens[0]; diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[0], wh.blob_lens[0], &pp);
        if (rc != HKS_SUCCESS || !b[1] || !b[2]) {
            diag_detail = "paramset_or_arg"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
        }
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) { rc = HKS_ERROR_NOT_SUPPORTED; break; }
        rc = do_ecdh_agree(secret, secret_len, b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
        if (rc == HKS_SUCCESS) rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_DERIVE_KEY: {
        diag_op = "DERIVE_KEY";
        diag_ps = b[0]; diag_ps_len = wh.blob_lens[0]; diag_in_len = wh.blob_lens[1];
        rc = parse_hks_paramset(b[0], wh.blob_lens[0], &pp);
        if (rc != HKS_SUCCESS || !b[1]) {
            diag_detail = "paramset_or_arg"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
        }
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, NULL, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) break;
        uint32_t out_bytes = pp.derive_size ? pp.derive_size : 32u;
        if (out_bytes > sizeof(work)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
        uint32_t alg_d = pp.alg ? pp.alg : mhdr.alg;
        uint32_t dig_d = pp.digest ? pp.digest : mhdr.digest;
        if (alg_d == HKS_ALG_PBKDF2) {
            uint32_t iters = pp.iter ? pp.iter : 1000u;
            if (g_ossl.PKCS5_PBKDF2_HMAC((const char *)secret, (int)secret_len,
                                         pp.salt, (int)pp.salt_len, (int)iters,
                                         select_md(dig_d), (int)out_bytes, work) == 1) {
                work_len = out_bytes;
                rc = HKS_SUCCESS;
            } else {
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            }
        } else {
            rc = compute_hkdf(dig_d, secret, secret_len, pp.salt, pp.salt_len, pp.info, pp.info_len, work, out_bytes);
            work_len = out_bytes;
        }
        if (rc == HKS_SUCCESS) rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_INIT: {
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) {
            sec_diag_log_km_err_locked("INIT_PARSE", rc, peer_uid, 0u, 0u, 0u, 0u, wh.blob_lens[0], 0,
                                       b[1], wh.blob_lens[1]);
            break;
        }
        const char *ustage = NULL;
        uint8_t init_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(init_ext_ref, 0, sizeof(init_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      init_ext_ref, NULL, NULL, NULL, &ustage);
        if (rc != HKS_SUCCESS) {
            sec_diag_log_km_err_detail("INIT_UNSEAL", ustage, rc, peer_uid, pp.alg, pp.block_mode, pp.purpose,
                                       pp.nonce_len, wh.blob_lens[0], pp.ae_tag ? 1 : 0,
                                       pp.has_payload_len ? 1 : 0, b[1], wh.blob_lens[1]);
            break;
        }
        {
            uint32_t init_ua = 0u;
            memcpy(&init_ua, mhdr.reserved, sizeof(init_ua));
            init_ua &= 0xFFFFu;
            if (init_ua != 0u && pp.auth_token && pp.auth_token_len > 0u) {
                rc = verify_key_user_auth_token_locked(&mhdr, pp.auth_token, pp.auth_token_len);
                if (rc != HKS_SUCCESS) {
                    sec_diag_log_km_err_detail("INIT_AUTH", "user_not_authenticated", rc, peer_uid,
                                               mhdr.alg, pp.block_mode, pp.purpose,
                                               pp.nonce_len, wh.blob_lens[0], 0, 0, b[1], wh.blob_lens[1]);
                    break;
                }
                init_ua = 0u; /* authenticated at INIT */
            }
            int slot = -1;
            for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
                if (!g_sessions[i].in_use) { slot = i; break; }
            }
            if (slot < 0) {
                int lru = 0;
                for (int i = 1; i < DIJUN_MAX_KM_SESSIONS; ++i) {
                    if (g_sessions[i].last_seq < g_sessions[lru].last_seq) lru = i;
                }
                free_session_locked(&g_sessions[lru]);
                slot = lru;
            }
            struct km_session *s = &g_sessions[slot];
            memset(s, 0, sizeof(*s));
            s->in_use     = true;
            s->last_seq   = g_km_seq++;
            s->owner_fd   = client_fd;
            s->owner_uid  = peer_uid;
            s->handle     = alloc_km_handle_locked();
            s->alg        = mhdr.alg;
            s->key_size   = mhdr.key_size;
            s->purpose          = pp.purpose ? pp.purpose : mhdr.purpose;
            s->purpose_explicit = (pp.has_purpose && pp.purpose != 0u);
            s->digest     = pp.digest ? pp.digest : mhdr.digest;
            s->padding    = pp.padding ? pp.padding : mhdr.padding;
            s->block_mode = pp.block_mode ? pp.block_mode : mhdr.block_mode;
            s->key_kind   = mhdr.key_kind;
            s->ae_tag_len = pp.ae_tag_len ? pp.ae_tag_len : 16u;
            s->ae_tag_len_explicit = pp.has_ae_tag_len;
            s->user_auth_type = init_ua;
            if (mhdr.magic == DIJUN_MTHW_MAGIC) {
                memcpy(s->ext_ref, init_ext_ref, DIJUN_EXT_KEY_REF_LEN);
                s->has_ext_ref = true;
            }
            memcpy(s->secret, secret, secret_len);
            s->secret_len = secret_len;
            if (pub_len > 0u) { memcpy(s->pub_spki, pub_spki, pub_len); s->pub_len = pub_len; }
            if (pp.nonce && pp.nonce_len > 0u && pp.nonce_len <= sizeof(s->iv)) {
                memcpy(s->iv, pp.nonce, pp.nonce_len);
                s->iv_len = pp.nonce_len;
            }
            if (pp.aad && pp.aad_len > 0u && pp.aad_len <= sizeof(s->aad)) {
                memcpy(s->aad, pp.aad, pp.aad_len);
                s->aad_len = pp.aad_len;
            }
            rc = apply_session_ae_tag_locked(s, &pp);
            if (rc != HKS_SUCCESS) {
                free_session_locked(s);
                secure_zero(init_ext_ref, sizeof(init_ext_ref));
                break;
            }
            if (pp.has_payload_len) {
                s->payload_len = pp.payload_len;
                s->has_payload_len = true;
            }
            rc = pack_km_resp2((const uint8_t *)&s->handle, sizeof(s->handle), NULL, 0u,
                               resp_payload, resp_cap, out_resp_len);
            if (rc != HKS_SUCCESS) free_session_locked(s);
        }
        secure_zero(init_ext_ref, sizeof(init_ext_ref));
        break;
    }

    case DIJUN_KM_OP_UPDATE: {
        if (!b[0] || wh.blob_lens[0] != sizeof(uint64_t)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
        uint64_t h = 0;
        memcpy(&h, b[0], sizeof(h));
        struct km_session *s = NULL;
        for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
            if (g_sessions[i].in_use && g_sessions[i].handle == h && g_sessions[i].owner_uid == peer_uid) {
                s = &g_sessions[i]; break;
            }
        }
        if (!s) { rc = HKS_ERROR_NOT_EXIST; break; }
        s->last_seq = g_km_seq++;
        memset(&pp, 0, sizeof(pp));
        if (b[1] && wh.blob_lens[1] > 0u) {
            int prc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
            if (prc == HKS_SUCCESS) {
                if (s->evp_ctx != NULL) {
                    if (!aes_stream_params_compatible(s, &pp)) {
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                        break;
                    }
                } else {
                    if (pp.has_purpose && pp.purpose != 0u) {
                        s->purpose = pp.purpose;
                        s->purpose_explicit = true;
                    }
                    if (pp.digest != 0u) s->digest = pp.digest;
                    if (pp.padding != 0u) s->padding = pp.padding;
                    if (pp.block_mode != 0u) s->block_mode = pp.block_mode;
                    if (pp.nonce && pp.nonce_len > 0u && pp.nonce_len <= sizeof(s->iv)) {
                        memcpy(s->iv, pp.nonce, pp.nonce_len);
                        s->iv_len = pp.nonce_len;
                    }
                    if (pp.aad && pp.aad_len > 0u && pp.aad_len <= sizeof(s->aad)) {
                        memcpy(s->aad, pp.aad, pp.aad_len);
                        s->aad_len = pp.aad_len;
                    }
                    int trc = apply_session_ae_tag_locked(s, &pp);
                    if (trc != HKS_SUCCESS) {
                        rc = trc;
                        break;
                    }
                    if (pp.has_payload_len) {
                        s->payload_len = pp.payload_len;
                        s->has_payload_len = true;
                    }
                }
                if (s->user_auth_type != 0u && pp.auth_token && pp.auth_token_len > 0u) {
                    struct dijun_mthw_hdr tmp_mh;
                    memset(&tmp_mh, 0, sizeof(tmp_mh));
                    memcpy(tmp_mh.reserved, &s->user_auth_type, sizeof(s->user_auth_type));
                    if (verify_key_user_auth_token_locked(&tmp_mh, pp.auth_token, pp.auth_token_len) == HKS_SUCCESS) {
                        s->user_auth_type = 0u;
                    }
                }
            }
        }
        uint32_t in_len = b[2] ? wh.blob_lens[2] : 0u;
        bool stream_enc = false;
        if (in_len > 0u &&
            (s->evp_ctx != NULL ||
             (s->buf_len == 0u && wh.aux_u32 > 0u && aes_session_can_stream(s, &stream_enc)))) {
            if (s->evp_ctx != NULL) {
                stream_enc = s->stream_encrypt;
            }
            if (in_len > sizeof(work) - 32u) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            uint32_t need_out = aes_stream_expected_update_out(s, stream_enc, in_len);
            if (need_out > wh.aux_u32) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            if ((uint64_t)need_out + 16ULL > (uint64_t)sizeof(work) ||
                (uint64_t)sizeof(struct dijun_km_wire_hdr) + (uint64_t)need_out > (uint64_t)resp_cap) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            if (s->evp_ctx == NULL) {
                rc = aes_session_stream_init_locked(s, stream_enc);
                if (rc != HKS_SUCCESS) break;
            }
            int olen = 0;
            int uok = stream_enc
                          ? g_ossl.EVP_EncryptUpdate(s->evp_ctx, work, &olen, b[2], (int)in_len)
                          : g_ossl.EVP_DecryptUpdate(s->evp_ctx, work, &olen, b[2], (int)in_len);
            if (uok != 1 || olen < 0 || (uint32_t)olen > wh.aux_u32 || (uint32_t)olen > sizeof(work)) {
                free_session_locked(s);
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            if (s->block_mode != HKS_MODE_GCM && s->block_mode != HKS_MODE_CTR) {
                uint64_t tot = (uint64_t)s->stream_pending + (uint64_t)in_len;
                s->stream_pending = (tot >= (uint64_t)olen) ? (uint32_t)(tot - (uint64_t)olen) : 0u;
            }
            work_len = (uint32_t)olen;
            rc = pack_km_resp1(work_len > 0u ? work : NULL, work_len, resp_payload, resp_cap, out_resp_len);
            break;
        }
        if (in_len > 0u) {
            if (in_len > 262144u || s->buf_len > 262144u - in_len) {
                rc = HKS_ERROR_INSUFFICIENT_MEMORY;
                break;
            }
            if (s->buf_len + in_len > s->buf_cap) {
                size_t need = (s->buf_len + in_len + 4095u) & ~4095u;
                uint8_t *nb = (uint8_t *)malloc(need);
                if (!nb) { rc = HKS_ERROR_MALLOC_FAIL; break; }
                if (s->buf && s->buf_len > 0u) memcpy(nb, s->buf, s->buf_len);
                if (s->buf) { secure_zero(s->buf, s->buf_cap); free(s->buf); }
                s->buf = nb; s->buf_cap = need;
            }
            memcpy(s->buf + s->buf_len, b[2], in_len);
            s->buf_len += in_len;
        }
        rc = pack_km_resp1(NULL, 0u, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_FINISH: {
        if (!b[0] || wh.blob_lens[0] != sizeof(uint64_t)) {
            rc = HKS_ERROR_INVALID_ARGUMENT;
            sec_diag_log_km_err_locked("FINISH_HDR", rc, peer_uid, 0u, 0u, 0u, 0u, wh.blob_lens[2], 0,
                                       b[1], wh.blob_lens[1]);
            break;
        }
        uint64_t h = 0;
        memcpy(&h, b[0], sizeof(h));
        struct km_session *s = NULL;
        for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
            if (g_sessions[i].in_use && g_sessions[i].handle == h && g_sessions[i].owner_uid == peer_uid) {
                s = &g_sessions[i]; break;
            }
        }
        if (!s) {
            rc = HKS_ERROR_NOT_EXIST;
            sec_diag_log_km_err_locked("FINISH_NOHANDLE", rc, peer_uid, 0u, 0u, 0u, 0u, wh.blob_lens[2], 0,
                                       b[1], wh.blob_lens[1]);
            break;
        }
        memset(&pp, 0, sizeof(pp));
        if (b[1] && wh.blob_lens[1] > 0u) {
            int prc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
            if (prc == HKS_SUCCESS) {
                if (s->evp_ctx != NULL) {
                    if (!aes_stream_params_compatible(s, &pp)) {
                        free_session_locked(s);
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                        break;
                    }
                } else {
                    if (pp.has_purpose && pp.purpose != 0u) {
                        s->purpose = pp.purpose;
                        s->purpose_explicit = true;
                    }
                    if (pp.digest != 0u) s->digest = pp.digest;
                    if (pp.padding != 0u) s->padding = pp.padding;
                    if (pp.block_mode != 0u) s->block_mode = pp.block_mode;
                    if (pp.nonce && pp.nonce_len > 0u && pp.nonce_len <= sizeof(s->iv)) {
                        memcpy(s->iv, pp.nonce, pp.nonce_len);
                        s->iv_len = pp.nonce_len;
                    }
                    if (pp.aad && pp.aad_len > 0u && pp.aad_len <= sizeof(s->aad)) {
                        memcpy(s->aad, pp.aad, pp.aad_len);
                        s->aad_len = pp.aad_len;
                    }
                    int trc = apply_session_ae_tag_locked(s, &pp);
                    if (trc != HKS_SUCCESS) {
                        free_session_locked(s);
                        rc = trc;
                        break;
                    }
                    if (pp.has_payload_len) {
                        s->payload_len = pp.payload_len;
                        s->has_payload_len = true;
                    }
                }
                if (s->user_auth_type != 0u && pp.auth_token && pp.auth_token_len > 0u) {
                    struct dijun_mthw_hdr tmp_mh;
                    memset(&tmp_mh, 0, sizeof(tmp_mh));
                    memcpy(tmp_mh.reserved, &s->user_auth_type, sizeof(s->user_auth_type));
                    if (verify_key_user_auth_token_locked(&tmp_mh, pp.auth_token, pp.auth_token_len) == HKS_SUCCESS) {
                        s->user_auth_type = 0u;
                    }
                }
            }
        }
        uint32_t fin_in_len = b[2] ? wh.blob_lens[2] : 0u;
        const uint8_t *fin_in = b[2];

        /* Finalize active streaming AES context (GCM encrypt/detached-tag decrypt / CBC / CTR / ECB) */
        if (s->evp_ctx != NULL) {
            uint64_t final_tail = 0ULL;
            uint64_t upd_pad = 0ULL;
            if (s->block_mode == HKS_MODE_GCM && s->stream_encrypt) {
                final_tail = (uint64_t)s->stream_tag_bytes + (s->stream_append_nonce ? 12ULL : 0ULL);
            } else if (s->block_mode != HKS_MODE_GCM && s->block_mode != HKS_MODE_CTR) {
                upd_pad = 16ULL;
                final_tail = 16ULL;
            }
            if ((uint64_t)fin_in_len + upd_pad + final_tail > (uint64_t)sizeof(work)) {
                free_session_locked(s);
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            int l1 = 0, l2 = 0;
            bool ok = true;
            bool gcm_dec_tag_fail = false;
            if (fin_in_len > 0u && fin_in) {
                ok = s->stream_encrypt
                         ? (g_ossl.EVP_EncryptUpdate(s->evp_ctx, work, &l1, fin_in, (int)fin_in_len) == 1)
                         : (g_ossl.EVP_DecryptUpdate(s->evp_ctx, work, &l1, fin_in, (int)fin_in_len) == 1);
            }
            if (ok && (l1 < 0 || (uint64_t)l1 + final_tail > (uint64_t)sizeof(work))) {
                ok = false;
            }
            if (ok && s->block_mode == HKS_MODE_GCM && !s->stream_encrypt) {
                uint8_t tag_copy[16];
                if (!s->has_ae_tag || s->stream_tag_bytes < 12u || s->stream_tag_bytes > sizeof(tag_copy)) {
                    ok = false;
                } else {
                    memcpy(tag_copy, s->ae_tag, s->stream_tag_bytes);
                    ok = (g_ossl.EVP_CIPHER_CTX_ctrl(s->evp_ctx, OSSL_CTRL_GCM_SET_TAG,
                                                     (int)s->stream_tag_bytes, tag_copy) == 1);
                    secure_zero(tag_copy, sizeof(tag_copy));
                }
            }
            if (ok) {
                ok = s->stream_encrypt
                         ? (g_ossl.EVP_EncryptFinal_ex(s->evp_ctx, work + l1, &l2) == 1)
                         : (g_ossl.EVP_DecryptFinal_ex(s->evp_ctx, work + l1, &l2) == 1);
                if (!ok && s->block_mode == HKS_MODE_GCM && !s->stream_encrypt) {
                    gcm_dec_tag_fail = true;
                }
            }
            if (ok && (l2 < 0 || (uint64_t)l1 + (uint64_t)l2 > (uint64_t)sizeof(work))) {
                ok = false;
            }
            if (ok && s->block_mode == HKS_MODE_GCM && s->stream_encrypt) {
                uint64_t gcm_extra = (uint64_t)s->stream_tag_bytes + (s->stream_append_nonce ? 12ULL : 0ULL);
                ok = ((uint64_t)l1 + (uint64_t)l2 + gcm_extra <= (uint64_t)sizeof(work)) &&
                     (g_ossl.EVP_CIPHER_CTX_ctrl(s->evp_ctx, OSSL_CTRL_GCM_GET_TAG,
                                                 (int)s->stream_tag_bytes, work + l1 + l2) == 1);
                if (ok && s->stream_append_nonce) {
                    memcpy(work + l1 + l2 + s->stream_tag_bytes,
                           s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
                }
            }
            if (!ok || l1 < 0 || l2 < 0) {
                secure_zero(work, sizeof(work));
                rc = gcm_dec_tag_fail ? HKS_ERROR_VERIFICATION_FAILED : HKS_ERROR_CRYPTO_ENGINE_ERROR;
                sec_diag_log_km_err_detail("FINISH_STREAM",
                                           gcm_dec_tag_fail ? "gcm_tag_verify_fail" : "evp_final_fail",
                                           rc, peer_uid,
                                           s->alg, s->block_mode, s->purpose, s->iv_len, fin_in_len,
                                           s->has_ae_tag ? 1 : 0, s->has_payload_len ? 1 : 0,
                                           b[1], wh.blob_lens[1]);
                free_session_locked(s);
                break;
            }
            work_len = (uint32_t)(l1 + l2);
            if (s->block_mode == HKS_MODE_GCM && s->stream_encrypt) {
                work_len += s->stream_tag_bytes + (s->stream_append_nonce ? 12u : 0u);
            }
            free_session_locked(s);
            rc = pack_km_resp1(work_len > 0u ? work : NULL, work_len, resp_payload, resp_cap, out_resp_len);
            break;
        }

        /* Multi-stage verify: Update(msg) followed by Finish(signature) */
        if ((s->purpose & HKS_KEY_PURPOSE_VERIFY) != 0u &&
            (s->purpose & HKS_KEY_PURPOSE_SIGN) == 0u &&
            s->buf_len > 0u && fin_in && fin_in_len > 0u && fin_in_len <= sizeof(work)) {
            memcpy(work, fin_in, fin_in_len);
            rc = do_asym_sign_verify(false, s->alg, s->digest, s->padding,
                                     (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret : NULL,
                                     (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret_len : 0u,
                                     s->pub_spki, s->pub_len,
                                     s->buf, (uint32_t)s->buf_len, work, fin_in_len, &work_len);
            work_len = 0u;
            free_session_locked(s);
            if (rc == HKS_SUCCESS) rc = pack_km_resp1(NULL, 0u, resp_payload, resp_cap, out_resp_len);
            break;
        }

        if (fin_in_len > 0u && fin_in) {
            if (fin_in_len > 262144u || s->buf_len > 262144u - fin_in_len) {
                free_session_locked(s); rc = HKS_ERROR_INSUFFICIENT_MEMORY; break;
            }
            if (s->buf_len + fin_in_len > s->buf_cap) {
                size_t need = (s->buf_len + fin_in_len + 4095u) & ~4095u;
                uint8_t *nb = (uint8_t *)malloc(need);
                if (!nb) { free_session_locked(s); rc = HKS_ERROR_MALLOC_FAIL; break; }
                if (s->buf && s->buf_len > 0u) memcpy(nb, s->buf, s->buf_len);
                if (s->buf) { secure_zero(s->buf, s->buf_cap); free(s->buf); }
                s->buf = nb; s->buf_cap = need;
            }
            memcpy(s->buf + s->buf_len, fin_in, fin_in_len);
            s->buf_len += fin_in_len;
        }
        const uint8_t *msg_ptr = s->buf ? s->buf : (const uint8_t *)"";
        uint32_t msg_len = (uint32_t)s->buf_len;

        if (s->user_auth_type != 0u &&
            (s->purpose & (HKS_KEY_PURPOSE_ENCRYPT |
                           HKS_KEY_PURPOSE_DECRYPT |
                           HKS_KEY_PURPOSE_WRAP |
                           HKS_KEY_PURPOSE_UNWRAP |
                           HKS_KEY_PURPOSE_SIGN |
                           HKS_KEY_PURPOSE_DERIVE |
                           HKS_KEY_PURPOSE_MAC |
                           HKS_KEY_PURPOSE_AGREE)) != 0u) {
            rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
            sec_diag_log_km_err_detail("FINISH_AUTH", "user_not_authenticated", rc, peer_uid,
                                       s->alg, s->block_mode, s->purpose, s->iv_len, msg_len,
                                       s->has_ae_tag ? 1 : 0, s->has_payload_len ? 1 : 0,
                                       b[1], wh.blob_lens[1]);
            free_session_locked(s);
            break;
        }

        bool enc = false;
        int cpres = resolve_session_cipher_purpose(s->purpose, s->purpose_explicit, s->has_ae_tag, &enc);
        if (cpres < 0) {
            rc = HKS_ERROR_INVALID_ARGUMENT;
            sec_diag_log_km_err_detail("FINISH_PURPOSE", "ambiguous_dual_cipher_purpose", rc, peer_uid,
                                       s->alg, s->block_mode, s->purpose, s->iv_len, msg_len,
                                       s->has_ae_tag ? 1 : 0, s->has_payload_len ? 1 : 0,
                                       b[1], wh.blob_lens[1]);
            free_session_locked(s);
            break;
        } else if (cpres == 1) {
            if (s->alg == HKS_ALG_AES) {
                uint32_t ftlen = s->ae_tag_len ? s->ae_tag_len : 16u;
                rc = do_aes_cipher(enc, s->key_size, s->block_mode, s->padding,
                                   s->secret, s->secret_len, s->iv, s->iv_len,
                                   s->aad, s->aad_len, s->ae_tag, ftlen, s->has_ae_tag,
                                   s->payload_len, s->has_payload_len,
                                   msg_ptr, msg_len, work, sizeof(work), &work_len);
                if (!enc && rc == HKS_ERROR_VERIFICATION_FAILED && s->block_mode == HKS_MODE_GCM) {
                    rc = try_historical_aes_decrypt_locked(peer_uid, s->ext_ref, s->has_ext_ref,
                                                           s->key_size, s->iv, s->iv_len,
                                                           s->aad, s->aad_len, s->ae_tag, ftlen, s->has_ae_tag,
                                                           s->payload_len, s->has_payload_len,
                                                           msg_ptr, msg_len,
                                                           work, sizeof(work), &work_len);
                }
            } else if (s->alg == HKS_ALG_RSA) {
                if (!enc && s->key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                    rc = km3_direct_rsa_decrypt_locked(s->secret, s->secret_len,
                                                       s->digest, s->padding,
                                                       msg_ptr, msg_len, work, sizeof(work), &work_len);
                } else {
                    rc = do_rsa_cipher(enc, s->digest, s->padding,
                                       s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                       msg_ptr, msg_len, work, sizeof(work), &work_len);
                }
            } else {
                rc = HKS_ERROR_NOT_SUPPORTED;
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_DERIVE) != 0u ||
                   s->alg == HKS_ALG_HKDF || s->alg == HKS_ALG_PBKDF2 ||
                   pp.alg == HKS_ALG_HKDF || pp.alg == HKS_ALG_PBKDF2) {
            uint32_t out_bytes = pp.derive_size ? pp.derive_size : 32u;
            if (out_bytes > sizeof(work)) {
                rc = HKS_ERROR_INVALID_ARGUMENT;
            } else if (s->alg == HKS_ALG_PBKDF2 || pp.alg == HKS_ALG_PBKDF2) {
                uint32_t iters = pp.iter ? pp.iter : 1000u;
                if (g_ossl.PKCS5_PBKDF2_HMAC((const char *)s->secret, (int)s->secret_len,
                                             pp.salt, (int)pp.salt_len, (int)iters,
                                             select_md(s->digest), (int)out_bytes, work) == 1) {
                    work_len = out_bytes; rc = HKS_SUCCESS;
                } else {
                    rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                }
            } else {
                rc = compute_hkdf(s->digest, s->secret, s->secret_len, pp.salt, pp.salt_len,
                                  pp.info, pp.info_len, work, out_bytes);
                work_len = out_bytes;
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_MAC) != 0u && s->alg == HKS_ALG_HMAC) {
            unsigned int mlen = 0;
            if (g_ossl.HMAC(select_md(s->digest), s->secret, (int)s->secret_len, msg_ptr, msg_len, work, &mlen)) {
                work_len = mlen; rc = HKS_SUCCESS;
            } else {
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_SIGN) != 0u) {
            if (s->key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_sign_locked(s->secret, s->secret_len, s->alg, s->digest, s->padding,
                                            msg_ptr, msg_len, work, sizeof(work), &work_len);
            } else {
                rc = do_asym_sign_verify(true, s->alg, s->digest, s->padding,
                                         s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                         msg_ptr, msg_len, work, sizeof(work), &work_len);
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_AGREE) != 0u) {
            rc = do_ecdh_agree(s->secret, s->secret_len, msg_ptr, msg_len, work, sizeof(work), &work_len);
        } else {
            rc = HKS_ERROR_NOT_SUPPORTED;
        }

        if (rc != HKS_SUCCESS) {
            sec_diag_log_km_err_locked("FINISH", rc, peer_uid, s->alg, s->block_mode,
                                       s->purpose, s->iv_len, msg_len, s->has_ae_tag ? 1 : 0,
                                       b[1], wh.blob_lens[1]);
        }
        free_session_locked(s);
        if (rc == HKS_SUCCESS) rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        break;
    }

    case DIJUN_KM_OP_ABORT: {
        diag_op = "ABORT";
        diag_in_len = wh.blob_lens[0];
        if (!b[0] || wh.blob_lens[0] != sizeof(uint64_t)) {
            diag_detail = "bad_handle"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
        }
        uint64_t h = 0;
        memcpy(&h, b[0], sizeof(h));
        for (int i = 0; i < DIJUN_MAX_KM_SESSIONS; ++i) {
            if (g_sessions[i].in_use && g_sessions[i].handle == h && g_sessions[i].owner_uid == peer_uid) {
                free_session_locked(&g_sessions[i]);
                break;
            }
        }
        rc = HKS_SUCCESS;
        break;
    }

    default:
        diag_op = "UNSUPPORTED";
        diag_alg = opcode;
        diag_detail = "opcode";
        rc = HKS_ERROR_NOT_SUPPORTED;
        break;
    }

    if (rc != HKS_SUCCESS && diag_op != NULL) {
        sec_diag_log_km_err_detail(diag_op, diag_detail ? diag_detail : "err",
                                   rc, peer_uid, diag_alg, diag_mode, diag_purpose,
                                   diag_iv_len, diag_in_len, diag_has_tag,
                                   diag_has_plen, diag_ps, diag_ps_len);
    }

    pthread_mutex_unlock(&g_km_mu);
    secure_zero(secret, sizeof(secret));
    secure_zero(pub_spki, sizeof(pub_spki));
    secure_zero(work, sizeof(work));
    return rc;
}
