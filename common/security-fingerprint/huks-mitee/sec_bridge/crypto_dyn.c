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
#include "gm_sm2.h"
#include "gm_sm3.h"
#include "gm_sm4.h"
#include "hks_unwrap_suite.h"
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
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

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
    const OSSL_CIPHER *(*EVP_aes_192_ecb)(void);
    const OSSL_CIPHER *(*EVP_aes_256_ecb)(void);
    const OSSL_CIPHER *(*EVP_aes_128_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_192_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_256_cbc)(void);
    const OSSL_CIPHER *(*EVP_aes_128_ctr)(void);
    const OSSL_CIPHER *(*EVP_aes_192_ctr)(void);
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

    OSSL_PKEY *(*EVP_PKEY_new_raw_private_key)(int type, void *e, const uint8_t *priv, size_t len);
    OSSL_PKEY *(*EVP_PKEY_new_raw_public_key)(int type, void *e, const uint8_t *pub, size_t len);
    int (*EVP_PKEY_get_raw_private_key)(const OSSL_PKEY *pkey, uint8_t *priv, size_t *len);
    int (*EVP_PKEY_get_raw_public_key)(const OSSL_PKEY *pkey, uint8_t *pub, size_t *len);
    int (*EVP_PKEY_base_id)(const OSSL_PKEY *pkey);
    OSSL_PKEY *(*d2i_AutoPrivateKey)(OSSL_PKEY **a, const uint8_t **pp, long length);
    int (*EVP_DigestSign)(OSSL_MD_CTX *ctx, uint8_t *sigret, size_t *siglen, const uint8_t *tbs, size_t tbslen);
    int (*EVP_DigestVerify)(OSSL_MD_CTX *ctx, const uint8_t *sigret, size_t siglen, const uint8_t *tbs, size_t tbslen);
    int (*OBJ_txt2nid)(const char *s);
    int (*OBJ_sn2nid)(const char *s);
    int nid_ed25519;
    int nid_x25519;
    int nid_p224;
};

static struct crypto_vtable g_ossl;
static pthread_mutex_t g_km_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_inflight_mu = PTHREAD_MUTEX_INITIALIZER;
static struct dijun_km_inflight_snap g_km_inflight;
static uint32_t g_km_inflight_seq = 0u;
static uint32_t g_active_session_count = 0u;
static bool g_crypto_ready = false;
static bool g_require_hw_tee = true;
static bool g_hw_keymint_online = false;

static uint8_t  g_hw_wrap_blob[2048];
static uint32_t g_hw_wrap_blob_len = 0;
static bool     g_hw_wrap_loaded = false;
static bool     g_hw_wrap_needs_recovery = false;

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
#define DIJUN_DIAG_DEDUP_SLOTS     64u
struct diag_dedup_entry {
    bool     used;
    char     op[24];
    char     detail[32];
    int32_t  rc;
    uint32_t uid;
    uint32_t puid;
    uint32_t pname_hash;
    uint32_t alg;
    uint32_t mode;
    uint32_t in_len;
    uint32_t seen_cnt;
};
static struct diag_dedup_entry g_diag_dedup[DIJUN_DIAG_DEDUP_SLOTS];
static uint32_t g_diag_dedup_next = 0u;

#define DIJUN_SEC_DIAG_MAX_BYTES   (256u * 1024u)
#define DIJUN_SEC_DIAG_MAX_ERRS    512u
#define DIJUN_KM_SLOW_DEFAULT_MS   1000u
#define DIJUN_EXT_MTHW_MAGIC       0x4D544846u /* "MTHF" */
#define DIJUN_EXT_MTHW_VERSION     0x0002u
#define DIJUN_EXT_KEYFILE_MAGIC    0x444A584Bu /* legacy "DJXK" */
#define DIJUN_EXT_KEYFILE_VERSION  0x0001u
#define DIJUN_EXT_KEY_REF_LEN      32u
#define DIJUN_ALIAS_REF_MAGIC      0x444A4152u /* "DJAR" */
#define DIJUN_ALIAS_REF_MAX        64u
#define DIJUN_HKS_STORAGE_PERSIST  1u
#define DIJUN_HKS_STORAGE_HUKS     2u
/* DIJUN_HKS_TAG_KEY_ACCESS_GROUP (0x5000020b) and DIJUN_HKS_TAG_DEVELOPER_ID (0x5000020c)
 * are defined and static-asserted in dijun_sec_fp_proto.h. */
#define DIJUN_MAX_SECRET_BUF       8192u
#define DIJUN_MAX_CERTS_BLOB       32768u
#ifndef DIJUN_OUTER_MTHW_FIXED_LEN
#define DIJUN_OUTER_MTHW_FIXED_LEN 352u
#endif
DIJUN_STATIC_ASSERT(8u + 10u * sizeof(struct HksParam) + sizeof(struct dijun_mthw_hdr) + DIJUN_EXT_KEY_REF_LEN == DIJUN_OUTER_MTHW_FIXED_LEN,
                    "DIJUN_OUTER_MTHW_FIXED_LEN must match exact outer MTHW layout");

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
    bool     digest_explicit;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t mgf_digest;
    bool     has_mgf_digest;
    uint32_t rsa_pss_salt_len_type;
    bool     has_rsa_pss_salt_len_type;
    uint32_t derive_alg;
    bool     has_derive_alg;
    uint32_t derive_size;
    uint32_t agree_alg;
    bool     has_agree_alg;
    uint32_t iter;
    bool     has_iter;
    uint8_t  pwd[256];
    uint32_t pwd_len;
    bool     has_pwd;
    uint8_t  salt[128];
    uint32_t salt_len;
    uint8_t  info[512];
    uint32_t info_len;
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
    uint8_t  auth_mthw_reserved[12];
    uint8_t  auth_challenge[32];
    uint32_t auth_challenge_len;
    uint32_t auth_challenge_type;
    uint32_t auth_challenge_pos;
    bool     auth_verified;
    bool     was_auth_gated;
    bool     has_key_auth_purpose;
    uint32_t key_purpose;
    uint32_t key_auth_purpose;
    uint8_t  ext_ref[DIJUN_EXT_KEY_REF_LEN];
    bool     has_ext_ref;
    OSSL_CIPHER_CTX *evp_ctx;
    struct gm_sm4_stream_ctx *sm4_ctx;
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
static void djtk_state_cleanup_locked(void);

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
    bool was_in_use = s->in_use;
    if (s->evp_ctx) {
        if (g_ossl.EVP_CIPHER_CTX_free) {
            g_ossl.EVP_CIPHER_CTX_free(s->evp_ctx);
        }
        s->evp_ctx = NULL;
    }
    if (s->sm4_ctx) {
        gm_sm4_stream_clear(s->sm4_ctx);
        free(s->sm4_ctx);
        s->sm4_ctx = NULL;
    }
    if (s->buf) {
        secure_zero(s->buf, s->buf_cap);
        free(s->buf);
        s->buf = NULL;
    }
    secure_zero(s->secret, sizeof(s->secret));
    secure_zero(s->pwd, sizeof(s->pwd));
    secure_zero(s->salt, sizeof(s->salt));
    secure_zero(s->info, sizeof(s->info));
    secure_zero(s->iv, sizeof(s->iv));
    secure_zero(s->aad, sizeof(s->aad));
    secure_zero(s->ae_tag, sizeof(s->ae_tag));
    secure_zero(s->auth_challenge, sizeof(s->auth_challenge));
    secure_zero(s->auth_mthw_reserved, sizeof(s->auth_mthw_reserved));
    secure_zero(s->ext_ref, sizeof(s->ext_ref));
    secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
    memset(s, 0, sizeof(*s));
    if (was_in_use) {
        __atomic_fetch_sub(&g_active_session_count, 1u, __ATOMIC_RELEASE);
    }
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
    {
        void *sym = dlsym(h, "EVP_aes_192_ecb");
        if (sym) memcpy(&g_ossl.EVP_aes_192_ecb, &sym, sizeof(sym));
    }
    LOAD_SYM(EVP_aes_256_ecb);
    LOAD_SYM(EVP_aes_128_cbc);
    LOAD_SYM(EVP_aes_192_cbc);
    LOAD_SYM(EVP_aes_256_cbc);
    LOAD_SYM(EVP_aes_128_ctr);
    {
        void *sym = dlsym(h, "EVP_aes_192_ctr");
        if (sym) memcpy(&g_ossl.EVP_aes_192_ctr, &sym, sizeof(sym));
    }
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
    LOAD_SYM(EVP_PKEY_new_raw_private_key);
    LOAD_SYM(EVP_PKEY_new_raw_public_key);
    LOAD_SYM(EVP_PKEY_get_raw_private_key);
    LOAD_SYM(EVP_PKEY_get_raw_public_key);
    LOAD_SYM(d2i_AutoPrivateKey);
    LOAD_SYM(EVP_DigestSign);
    LOAD_SYM(EVP_DigestVerify);
    LOAD_SYM(OBJ_txt2nid);
    LOAD_SYM(OBJ_sn2nid);
#undef LOAD_SYM

    /* BoringSSL exports EVP_PKEY_base_id; OpenSSL 3.x exports EVP_PKEY_get_base_id. */
    {
        void *sym = dlsym(h, "EVP_PKEY_base_id");
        if (!sym) sym = dlsym(h, "EVP_PKEY_get_base_id");
        if (!sym) {
            dlclose(h);
            memset(&g_ossl, 0, sizeof(g_ossl));
            return -ENOENT;
        }
        memcpy(&g_ossl.EVP_PKEY_base_id, &sym, sizeof(sym));
    }

    /* Dynamically resolve Ed25519 EVP_PKEY NID: BoringSSL uses 949, OpenSSL 3.x uses 1087.
     * Verify candidate via one-shot EVP_DigestSign -> 64B sig so X25519 can never match. */
    int ed_cands[4];
    ed_cands[0] = g_ossl.OBJ_sn2nid("ED25519");
    ed_cands[1] = g_ossl.OBJ_txt2nid("1.3.101.112");
    ed_cands[2] = 949;
    ed_cands[3] = 1087;
    static const uint8_t probe_seed[32] = {
        0x9du, 0x61u, 0xb1u, 0x9du, 0xefu, 0xfdu, 0x5au, 0x60u,
        0xbau, 0x84u, 0x4au, 0xf4u, 0x92u, 0xecu, 0x2cu, 0xc4u,
        0x44u, 0x49u, 0xc5u, 0x69u, 0x7bu, 0x32u, 0x69u, 0x19u,
        0x70u, 0x3bu, 0xacu, 0x03u, 0x1cu, 0xaeu, 0x7fu, 0x60u
    };
    static const uint8_t probe_msg[1] = { 0x42u };
    g_ossl.nid_ed25519 = 0;
    for (size_t i = 0; i < sizeof(ed_cands) / sizeof(ed_cands[0]); ++i) {
        int cand = ed_cands[i];
        if (cand <= 0) continue;
        OSSL_PKEY *pk = g_ossl.EVP_PKEY_new_raw_private_key(cand, NULL, probe_seed, sizeof(probe_seed));
        if (!pk) continue;
        OSSL_MD_CTX *mctx = g_ossl.EVP_MD_CTX_new();
        uint8_t sig[64];
        size_t slen = sizeof(sig);
        bool ok = (mctx != NULL) &&
                  (g_ossl.EVP_PKEY_base_id(pk) == cand) &&
                  (g_ossl.EVP_DigestSignInit(mctx, NULL, NULL, NULL, pk) == 1) &&
                  (g_ossl.EVP_DigestSign(mctx, sig, &slen, probe_msg, sizeof(probe_msg)) == 1) &&
                  (slen == 64u);
        secure_zero(sig, sizeof(sig));
        if (mctx) g_ossl.EVP_MD_CTX_free(mctx);
        g_ossl.EVP_PKEY_free(pk);
        if (ok) {
            g_ossl.nid_ed25519 = cand;
            break;
        }
    }
    if (g_ossl.nid_ed25519 <= 0) {
        dlclose(h);
        memset(&g_ossl, 0, sizeof(g_ossl));
        return -ENOENT;
    }

    /* Dynamically resolve X25519 EVP_PKEY NID: BoringSSL uses 948, OpenSSL 3/4 uses 1034.
     * Verify via RFC 7748 Section 6.1 public derivation and shared secret so Ed25519 cannot match.
     * If absent, keep nid_x25519 == 0 (Fail-Closed -4 on X25519) without breaking global init. */
    {
        static const uint8_t rfc7748_alice_priv[32] = {
            0x77u, 0x07u, 0x6du, 0x0au, 0x73u, 0x18u, 0xa5u, 0x7du,
            0x3cu, 0x16u, 0xc1u, 0x72u, 0x51u, 0xb2u, 0x66u, 0x45u,
            0xdfu, 0x4cu, 0x2fu, 0x87u, 0xebu, 0xc0u, 0x99u, 0x2au,
            0xb1u, 0x77u, 0xfbu, 0xa5u, 0x1du, 0xb9u, 0x2cu, 0x2au
        };
        static const uint8_t rfc7748_alice_pub[32] = {
            0x85u, 0x20u, 0xf0u, 0x09u, 0x89u, 0x30u, 0xa7u, 0x54u,
            0x74u, 0x8bu, 0x7du, 0xdcu, 0xb4u, 0x3eu, 0xf7u, 0x5au,
            0x0du, 0xbfu, 0x3au, 0x0du, 0x26u, 0x38u, 0x1au, 0xf4u,
            0xebu, 0xa4u, 0xa9u, 0x8eu, 0xaau, 0x9bu, 0x4eu, 0x6au
        };
        static const uint8_t rfc7748_bob_pub[32] = {
            0xdeu, 0x9eu, 0xdbu, 0x7du, 0x7bu, 0x7du, 0xc1u, 0xb4u,
            0xd3u, 0x5bu, 0x61u, 0xc2u, 0xecu, 0xe4u, 0x35u, 0x37u,
            0x3fu, 0x83u, 0x43u, 0xc8u, 0x5bu, 0x78u, 0x67u, 0x4du,
            0xadu, 0xfcu, 0x7eu, 0x14u, 0x6fu, 0x88u, 0x2bu, 0x4fu
        };
        static const uint8_t rfc7748_shared[32] = {
            0x4au, 0x5du, 0x9du, 0x5bu, 0xa4u, 0xceu, 0x2du, 0xe1u,
            0x72u, 0x8eu, 0x3bu, 0xf4u, 0x80u, 0x35u, 0x0fu, 0x25u,
            0xe0u, 0x7eu, 0x21u, 0xc9u, 0x47u, 0xd1u, 0x9eu, 0x33u,
            0x76u, 0xf0u, 0x9bu, 0x3cu, 0x1eu, 0x16u, 0x17u, 0x42u
        };
        int x_cands[4];
        x_cands[0] = g_ossl.OBJ_sn2nid("X25519");
        x_cands[1] = g_ossl.OBJ_txt2nid("1.3.101.110");
        x_cands[2] = 948;
        x_cands[3] = 1034;
        g_ossl.nid_x25519 = 0;
        for (size_t i = 0; i < sizeof(x_cands) / sizeof(x_cands[0]); ++i) {
            int cand = x_cands[i];
            if (cand <= 0 || cand == g_ossl.nid_ed25519) continue;
            OSSL_PKEY *alice = g_ossl.EVP_PKEY_new_raw_private_key(cand, NULL, rfc7748_alice_priv, 32u);
            if (!alice) continue;
            uint8_t got_pub[32];
            size_t got_plen = sizeof(got_pub);
            bool pub_ok = (g_ossl.EVP_PKEY_base_id(alice) == cand) &&
                          (g_ossl.EVP_PKEY_get_raw_public_key(alice, got_pub, &got_plen) == 1) &&
                          (got_plen == 32u) &&
                          (memcmp(got_pub, rfc7748_alice_pub, 32u) == 0);
            bool drv_ok = false;
            if (pub_ok) {
                OSSL_PKEY *bob = g_ossl.EVP_PKEY_new_raw_public_key(cand, NULL, rfc7748_bob_pub, 32u);
                OSSL_PKEY_CTX *dctx = bob ? g_ossl.EVP_PKEY_CTX_new(alice, NULL) : NULL;
                uint8_t got_sh[32];
                size_t got_slen = sizeof(got_sh);
                drv_ok = (bob != NULL && dctx != NULL) &&
                         (g_ossl.EVP_PKEY_derive_init(dctx) == 1) &&
                         (g_ossl.EVP_PKEY_derive_set_peer(dctx, bob) == 1) &&
                         (g_ossl.EVP_PKEY_derive(dctx, got_sh, &got_slen) == 1) &&
                         (got_slen == 32u) &&
                         (memcmp(got_sh, rfc7748_shared, 32u) == 0);
                secure_zero(got_sh, sizeof(got_sh));
                if (dctx) g_ossl.EVP_PKEY_CTX_free(dctx);
                if (bob) g_ossl.EVP_PKEY_free(bob);
            }
            secure_zero(got_pub, sizeof(got_pub));
            g_ossl.EVP_PKEY_free(alice);
            if (drv_ok) {
                g_ossl.nid_x25519 = cand;
                break;
            }
        }
    }

    /* Probe secp224r1 (ECC-P224) dynamically; only enable P224 when runtime libcrypto supports it. */
    {
        int p224_cands[3];
        p224_cands[0] = g_ossl.OBJ_sn2nid("secp224r1");
        p224_cands[1] = g_ossl.OBJ_txt2nid("1.3.132.0.33");
        p224_cands[2] = 713;
        g_ossl.nid_p224 = 0;
        for (size_t i = 0; i < sizeof(p224_cands) / sizeof(p224_cands[0]); ++i) {
            int cand = p224_cands[i];
            if (cand <= 0) continue;
            OSSL_EC_KEY *ec = g_ossl.EC_KEY_new_by_curve_name(cand);
            if (!ec) continue;
            const OSSL_EC_GROUP *grp = g_ossl.EC_KEY_get0_group(ec);
            int deg = grp ? g_ossl.EC_GROUP_get_degree(grp) : 0;
            g_ossl.EC_KEY_free(ec);
            if (deg == 224) {
                g_ossl.nid_p224 = cand;
                break;
            }
        }
    }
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

#ifdef DIJUN_HOST_TEST_BUILD
static dijun_fsync_dir_hook_fn g_test_fsync_dir_hook = NULL;
static dijun_rename_hook_fn    g_test_rename_hook    = NULL;
static int                     g_test_hw_wait_override = 0;
static unsigned                g_test_hw_wait_max_ms   = 0u;
static dijun_hw_wait_sleep_fn  g_test_hw_wait_sleep_fn = NULL;
static int                     g_test_disable_aes192_ecb = 0;
static int                     g_test_disable_aes192_ctr = 0;
static int                     g_test_disable_p224       = 0;

void dijun_crypto_test_set_fsync_dir_hook(dijun_fsync_dir_hook_fn fn)
{
    __atomic_store_n(&g_test_fsync_dir_hook, fn, __ATOMIC_RELEASE);
}

void dijun_crypto_test_set_rename_hook(dijun_rename_hook_fn fn)
{
    __atomic_store_n(&g_test_rename_hook, fn, __ATOMIC_RELEASE);
}

void dijun_crypto_test_set_hw_wait_hooks(unsigned max_wait_ms, dijun_hw_wait_sleep_fn sleep_fn)
{
    __atomic_store_n(&g_test_hw_wait_max_ms, max_wait_ms, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_hw_wait_sleep_fn, sleep_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_hw_wait_override, 1, __ATOMIC_RELEASE);
}

void dijun_crypto_test_reset_hw_wait_hooks(void)
{
    __atomic_store_n(&g_test_hw_wait_override, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_hw_wait_max_ms, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_hw_wait_sleep_fn, NULL, __ATOMIC_RELEASE);
}

void dijun_crypto_test_set_aes192_ecb_ctr_enabled(bool enable_ecb, bool enable_ctr)
{
    __atomic_store_n(&g_test_disable_aes192_ecb, enable_ecb ? 0 : 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_disable_aes192_ctr, enable_ctr ? 0 : 1, __ATOMIC_RELEASE);
}

void dijun_crypto_test_set_p224_enabled(bool enable_p224)
{
    __atomic_store_n(&g_test_disable_p224, enable_p224 ? 0 : 1, __ATOMIC_RELEASE);
}
#endif

static int gm_ossl_rand_cb(uint8_t *out, size_t len, void *ctx)
{
    (void)ctx;
    if (!g_ossl.RAND_bytes || !out || len == 0u) return -1;
    return (g_ossl.RAND_bytes(out, len) == 1) ? 0 : -1;
}

static int ecc_curve_nid_for_bits(uint32_t key_size)
{
    switch (key_size) {
    case 224u:
#ifdef DIJUN_HOST_TEST_BUILD
        if (__atomic_load_n(&g_test_disable_p224, __ATOMIC_ACQUIRE) != 0) return 0;
#endif
        return g_ossl.nid_p224;
    case 256u: return OSSL_NID_P256;
    case 384u: return OSSL_NID_P384;
    case 521u: return OSSL_NID_P521;
    default:   return 0;
    }
}

static int do_atomic_rename(const char *oldpath, const char *newpath)
{
#ifdef DIJUN_HOST_TEST_BUILD
    dijun_rename_hook_fn hook = __atomic_load_n(&g_test_rename_hook, __ATOMIC_ACQUIRE);
    if (hook != NULL) {
        return hook(oldpath, newpath);
    }
#endif
    return rename(oldpath, newpath);
}

static int fsync_parent_dir(const char *path)
{
    if (!path || !path[0]) {
        errno = EINVAL;
        return -1;
    }
    char dir[448];
    const char *slash = strrchr(path, '/');
    if (!slash) {
        dir[0] = '.';
        dir[1] = '\0';
    } else if (slash == path) {
        dir[0] = '/';
        dir[1] = '\0';
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int frc = -1;
    int ferr = 0;
    if (dfd >= 0) {
        frc = fsync(dfd);
        ferr = (frc != 0) ? (errno ? errno : EIO) : 0;
        close(dfd);
    } else {
        ferr = errno ? errno : EIO;
    }
#ifdef DIJUN_HOST_TEST_BUILD
    {
        dijun_fsync_dir_hook_fn hook = __atomic_load_n(&g_test_fsync_dir_hook, __ATOMIC_ACQUIRE);
        if (hook != NULL) {
            return hook(path, frc, ferr);
        }
    }
#endif
    if (frc != 0) {
        errno = ferr;
        return -1;
    }
    return 0;
}

/* Enforce exact 0600 on freshly created O_EXCL temp file without invoking fchmod()
 * (preserves OHOS/dijun ELF fchmod=0 security contract gate). */
static int ensure_tmp_mode_0600(const char *tmp_path, int fd, const struct stat *fd_st)
{
    if ((fd_st->st_mode & 0777) == 0600) {
        return 0;
    }
    struct stat lst;
    if (lstat(tmp_path, &lst) != 0 || !S_ISREG(lst.st_mode) ||
        lst.st_dev != fd_st->st_dev || lst.st_ino != fd_st->st_ino) {
        errno = EPERM;
        return -1;
    }
    if (chmod(tmp_path, 0600) != 0) {
        return -1;
    }
    struct stat st2;
    if (fstat(fd, &st2) != 0 || (st2.st_mode & 0777) != 0600) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int stage_temp_file_0600(const char *path, const uint8_t *data, size_t len,
                                char *out_tmp, size_t tmp_cap)
{
    if (!path || !path[0] || !out_tmp || tmp_cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    uint64_t seq = __atomic_fetch_add(&g_atomic_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(out_tmp, tmp_cap, "%s.tmp.%ld.%llu",
                      path, (long)getpid(), (unsigned long long)seq);
    if (tn <= 0 || (size_t)tn >= tmp_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    (void)unlink(out_tmp);
    int fd = open(out_tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;

    struct stat st;
    int saved_err = 0;
    bool ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) &&
              (write_all_fd(fd, data, len) == 0) &&
              (ensure_tmp_mode_0600(out_tmp, fd, &st) == 0) &&
              (fsync(fd) == 0);
    if (!ok) saved_err = errno ? errno : EIO;
    if (close(fd) != 0) {
        if (ok) saved_err = errno ? errno : EIO;
        ok = false;
    }
    if (!ok) {
        (void)unlink(out_tmp);
        errno = saved_err ? saved_err : EIO;
        return -1;
    }
    return 0;
}

static int write_file_atomic_0600_impl(const char *path, const uint8_t *data, size_t len, bool create_only)
{
    char tmp[384];
    if (stage_temp_file_0600(path, data, len, tmp, sizeof(tmp)) != 0) {
        return -1;
    }
    int saved_err = 0;
    if (create_only) {
        /* Non-clobbering atomic create via renameat2(RENAME_NOREPLACE): fails with EEXIST
         * if path appeared concurrently, never leaves an orphan tmp on success, and requires
         * only SELinux file { rename } + dir { add_name remove_name } (zero file { link }). */
        if (syscall(SYS_renameat2, AT_FDCWD, tmp, AT_FDCWD, path, (unsigned int)RENAME_NOREPLACE) != 0) {
            saved_err = errno ? errno : EIO;
            (void)unlink(tmp);
            errno = saved_err;
            return -1;
        }
        if (fsync_parent_dir(path) != 0) {
            saved_err = errno ? errno : EIO;
            errno = saved_err;
            return -1;
        }
        return 0;
    }
    if (do_atomic_rename(tmp, path) != 0) {
        saved_err = errno ? errno : EIO;
        (void)unlink(tmp);
        errno = saved_err;
        return -1;
    }
    if (fsync_parent_dir(path) != 0) {
        saved_err = errno ? errno : EIO;
        errno = saved_err;
        return -1;
    }
    return 0;
}

typedef enum {
    DIJUN_UPG_COMMIT_OK          =  0,
    DIJUN_UPG_ERR_UNCHANGED      = -1, /* Failed before rename OR cleanly rolled back + dir-fsynced */
    DIJUN_UPG_ERR_NEEDS_RECOVERY = -2, /* Post-rename dir fsync failed AND rollback not durably confirmed */
} dijun_upg_persist_rc_t;

/* Restore wrap_path from already-durable bak_data WITHOUT prematurely consuming bak_path.
 * Stages bak_data to an isolated O_EXCL 0600 temp file (zero fchmod(), fsync'd), atomically
 * renames over wrap_path, and ONLY unlinks bak_path (+ dir-fsync) AFTER fsync_parent_dir(wrap_path)
 * confirms the restored primary entry is durable. If dir-fsync fails with EIO, bak_path stays on
 * disk as crash/restart-visible recovery evidence so a service restart cannot skip recovery. */
static int restore_primary_preserving_bak_0600(const char *wrap_path,
                                               const char *bak_path,
                                               const uint8_t *bak_data,
                                               size_t bak_len,
                                               int *out_err)
{
    if (out_err) *out_err = 0;
    char rb_tmp[384];
    if (stage_temp_file_0600(bak_path, bak_data, bak_len, rb_tmp, sizeof(rb_tmp)) != 0) {
        int e = errno ? errno : EIO;
        if (out_err) *out_err = e;
        errno = e;
        return -1;
    }
    if (do_atomic_rename(rb_tmp, wrap_path) != 0) {
        int e = errno ? errno : EIO;
        (void)unlink(rb_tmp);
        if (out_err) *out_err = e;
        errno = e;
        return -1;
    }
    if (fsync_parent_dir(wrap_path) != 0) {
        int e = errno ? errno : EIO;
        /* Keep bak_path intact on disk until parent dir fsync durably confirms primary. */
        if (out_err) *out_err = e;
        errno = e;
        return -1;
    }
    if (unlink(bak_path) != 0 && errno != ENOENT) {
        int e = errno ? errno : EIO;
        if (out_err) *out_err = e;
        errno = e;
        return -1;
    }
    if (fsync_parent_dir(bak_path) != 0) {
        int e = errno ? errno : EIO;
        if (out_err) *out_err = e;
        errno = e;
        return -1;
    }
    return 0;
}

/* Codex R2/R3 P0-C: Two-phase recoverable replacement for hw_wrap.km3blob.
 * 1) Persists immutable .bak backup of old_data (+ fsync(file) + fsync(dir)) BEFORE touching wrap_path.
 * 2) Stages new_data to O_EXCL .tmp (+ 0600 + fsync(file)) and atomically renames over wrap_path.
 * 3) Calls fsync_parent_dir(wrap_path). If EIO occurs post-rename:
 *    - Rolls back wrap_path to old_data via restore_primary_preserving_bak_0600() (stages tmp ->
 *      atomic rename -> dir-fsync -> only then unlinks .bak + dir-fsync), so .bak is NEVER consumed
 *      before rollback dir-fsync actually succeeds.
 *    - If rollback + dir-fsync + .bak cleanup succeed -> returns DIJUN_UPG_ERR_UNCHANGED (disk == old == RAM).
 *    - Otherwise -> returns DIJUN_UPG_ERR_NEEDS_RECOVERY with .bak preserved on disk (if primary
 *      dir-fsync failed), so both in-process retries and full daemon restarts stay Fail-Closed
 *      until parent directory fsync succeeds. */
static dijun_upg_persist_rc_t replace_hw_wrap_recoverable_0600(const char *wrap_path,
                                                               const char *bak_path,
                                                               const uint8_t *old_data, size_t old_len,
                                                               const uint8_t *new_data, size_t new_len,
                                                               int *out_commit_err,
                                                               int *out_rollback_err)
{
    if (out_commit_err) *out_commit_err = 0;
    if (out_rollback_err) *out_rollback_err = 0;

    /* Phase 0: Durably persist old key backup before mutating primary path. */
    if (write_file_atomic_0600_impl(bak_path, old_data, old_len, false) != 0) {
        int e = errno ? errno : EIO;
        (void)unlink(bak_path);
        if (out_commit_err) *out_commit_err = e;
        errno = e;
        return DIJUN_UPG_ERR_UNCHANGED;
    }

    /* Phase 1: Stage new key to isolated O_EXCL 0600 temp file and fsync it. */
    char tmp[384];
    if (stage_temp_file_0600(wrap_path, new_data, new_len, tmp, sizeof(tmp)) != 0) {
        int e = errno ? errno : EIO;
        (void)unlink(bak_path);
        (void)fsync_parent_dir(bak_path);
        if (out_commit_err) *out_commit_err = e;
        errno = e;
        return DIJUN_UPG_ERR_UNCHANGED;
    }

    /* Phase 2: Atomic switch over primary path. */
    if (do_atomic_rename(tmp, wrap_path) != 0) {
        int e = errno ? errno : EIO;
        (void)unlink(tmp);
        (void)unlink(bak_path);
        (void)fsync_parent_dir(bak_path);
        if (out_commit_err) *out_commit_err = e;
        errno = e;
        return DIJUN_UPG_ERR_UNCHANGED;
    }

    /* Phase 3: Parent directory fsync durability barrier. */
    if (fsync_parent_dir(wrap_path) == 0) {
        if (unlink(bak_path) == 0) {
            (void)fsync_parent_dir(bak_path);
        }
        return DIJUN_UPG_COMMIT_OK;
    }

    /* Post-rename parent directory fsync FAILED (e.g. EIO)!
     * Roll back primary to old_data via staged temp + atomic rename + dir-fsync, preserving
     * durable .bak on disk until rollback dir-fsync succeeds. */
    int commit_err = errno ? errno : EIO;
    if (out_commit_err) *out_commit_err = commit_err;

    int rb_err = 0;
    if (restore_primary_preserving_bak_0600(wrap_path, bak_path, old_data, old_len, &rb_err) == 0) {
        errno = commit_err;
        return DIJUN_UPG_ERR_UNCHANGED;
    }

    if (out_rollback_err) *out_rollback_err = rb_err ? rb_err : EIO;
    errno = commit_err;
    return DIJUN_UPG_ERR_NEEDS_RECOVERY;
}

static int write_file_atomic_0600(const char *path, const uint8_t *data, size_t len)
{
    return write_file_atomic_0600_impl(path, data, len, false);
}

static int write_file_create_new_atomic_0600(const char *path, const uint8_t *data, size_t len)
{
    return write_file_atomic_0600_impl(path, data, len, true);
}

#ifdef DIJUN_HOST_TEST_BUILD
int dijun_crypto_test_write_create_new_atomic_0600(const char *path, const uint8_t *data, size_t len)
{
    return write_file_create_new_atomic_0600(path, data, len);
}
#endif

static int read_file_bounded(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!path || !buf || !out_len) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno ? errno : EIO;
        close(fd);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return -1;
    }
    if (st.st_size < 0 || (size_t)st.st_size > cap) {
        close(fd);
        errno = EFBIG;
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            int e = (r < 0 && errno) ? errno : EIO;
            close(fd);
            secure_zero(buf, off);
            errno = e;
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return 0;
}

static uint64_t sec_diag_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static unsigned km_slow_threshold_ms(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_KM_SLOW_MS");
    if (ov && ov[0] != '\0') {
        char *ep = NULL;
        unsigned long v = strtoul(ov, &ep, 10);
        if (ep != ov && *ep == '\0' && v >= 10UL && v <= 60000UL) {
            return (unsigned)v;
        }
    }
#endif
    return DIJUN_KM_SLOW_DEFAULT_MS;
}

static uint32_t km_inflight_begin(uint32_t uid, uint32_t op, uint32_t stage, uint64_t start_ms)
{
    pthread_mutex_lock(&g_inflight_mu);
    uint32_t seq = ++g_km_inflight_seq;
    if (seq == 0u) {
        seq = ++g_km_inflight_seq;
    }
    g_km_inflight.active        = true;
    g_km_inflight.seq           = seq;
    g_km_inflight.uid           = uid;
    g_km_inflight.op            = op;
    g_km_inflight.alg           = 0u;
    g_km_inflight.stage         = stage;
    g_km_inflight.start_mono_ms = start_ms;
    pthread_mutex_unlock(&g_inflight_mu);
    return seq;
}

static void km_inflight_set_stage(uint32_t stage)
{
    pthread_mutex_lock(&g_inflight_mu);
    if (g_km_inflight.active) {
        g_km_inflight.stage = stage;
    }
    pthread_mutex_unlock(&g_inflight_mu);
}

static void km_inflight_set_alg(uint32_t alg)
{
    pthread_mutex_lock(&g_inflight_mu);
    if (g_km_inflight.active) {
        g_km_inflight.alg = alg;
    }
    pthread_mutex_unlock(&g_inflight_mu);
}

static void km_inflight_end(void)
{
    pthread_mutex_lock(&g_inflight_mu);
    g_km_inflight.active = false;
    g_km_inflight.stage  = DIJUN_KM_STAGE_NONE;
    pthread_mutex_unlock(&g_inflight_mu);
}

bool dijun_km_get_inflight_snapshot(struct dijun_km_inflight_snap *out)
{
    if (!out) return false;
    pthread_mutex_lock(&g_inflight_mu);
    *out = g_km_inflight;
    pthread_mutex_unlock(&g_inflight_mu);
    return out->active;
}

static void km_maybe_log_slow(uint32_t seq, uint32_t uid, uint16_t opcode,
                              uint32_t alg, int32_t rc, uint64_t start_ms)
{
    uint64_t now = sec_diag_mono_ms();
    uint64_t elapsed = (now >= start_ms) ? (now - start_ms) : 0ULL;
    if (elapsed < (uint64_t)km_slow_threshold_ms()) {
        return;
    }
    uint32_t ms32 = (elapsed > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)elapsed;
    char det[32];
    snprintf(det, sizeof(det), "uid=%u", uid);
    dijun_sec_diag_log_event_ex("km", "SLOW", rc, seq, (uint32_t)opcode, alg, ms32, det, false, false);
}

static void sec_diag_write_prefixed_fd(int fd, const char *line, size_t line_len)
{
    char pfx[32];
    int pn = snprintf(pfx, sizeof(pfx), "[%llu] ", (unsigned long long)sec_diag_mono_ms());
    if (pn <= 0 || (size_t)pn >= sizeof(pfx)) {
        (void)write_all_fd(fd, (const uint8_t *)line, line_len);
        return;
    }
    char buf[896];
    if ((size_t)pn + line_len <= sizeof(buf)) {
        memcpy(buf, pfx, (size_t)pn);
        memcpy(buf + (size_t)pn, line, line_len);
        (void)write_all_fd(fd, (const uint8_t *)buf, (size_t)pn + line_len);
        return;
    }
    (void)write_all_fd(fd, (const uint8_t *)pfx, (size_t)pn);
    (void)write_all_fd(fd, (const uint8_t *)line, line_len);
}

static void sec_diag_write_line_locked_ex(const char *line, bool sync_disk)
{
    if (g_diag_path[0] == '\0' || !line || g_diag_capped) return;
    int fd = open(g_diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0640);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            if ((uint64_t)st.st_size >= (uint64_t)DIJUN_SEC_DIAG_MAX_BYTES) {
                const char cap_msg[] = "vdi-diag capped=1 reason=256KiB_limit\n";
                sec_diag_write_prefixed_fd(fd, cap_msg, sizeof(cap_msg) - 1u);
                g_diag_capped = true;
            } else {
                sec_diag_write_prefixed_fd(fd, line, strlen(line));
            }
            if (sync_disk) {
                (void)fdatasync(fd);
            }
            (void)chmod(g_diag_path, 0640);
        }
        close(fd);
    }
}

static void sec_diag_write_line_locked_inner(const char *line)
{
    sec_diag_write_line_locked_ex(line, false);
}

static void sec_diag_write_line_locked(const char *line)
{
    pthread_mutex_lock(&g_diag_mu);
    sec_diag_write_line_locked_inner(line);
    pthread_mutex_unlock(&g_diag_mu);
}

static bool parse_process_name_uid(const uint8_t *bp, uint32_t bsz, uint32_t *out_uid)
{
    if (!bp || bsz == 0u || !out_uid) return false;
    /* Strip a single trailing NUL only when bsz != 4, so 4-byte LE uint32 values
     * whose upper bytes are 0x00 (e.g. uid=50 -> {'2',0,0,0}) stay unambiguous. */
    uint32_t eff = bsz;
    if (bsz != 4u && bsz >= 2u && bsz <= 11u && bp[bsz - 1u] == '\0') {
        eff = bsz - 1u;
    }
    if (eff >= 1u && eff <= 10u) {
        bool all_digits = true;
        uint64_t acc = 0u;
        for (uint32_t i = 0u; i < eff; ++i) {
            if (bp[i] < '0' || bp[i] > '9') {
                all_digits = false;
                break;
            }
            acc = acc * 10u + (uint64_t)(bp[i] - '0');
        }
        if (all_digits && acc <= UINT32_MAX) {
            *out_uid = (uint32_t)acc;
            return true;
        }
    }
    if (bsz == 4u) {
        uint32_t raw_uid = 0u;
        memcpy(&raw_uid, bp, 4u);
        *out_uid = raw_uid;
        return true;
    }
    return false;
}

static uint32_t fnv1a_u32_nonzero(const uint8_t *p, uint32_t len)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < len; ++i) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return (h == 0u) ? 1u : h;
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

    char tags_buf[256];
    char ctx_buf[128];
    size_t tpos = 0;
    tags_buf[0] = '\0';
    ctx_buf[0] = '\0';
    uint32_t dec_puid = 0u;
    uint32_t dec_pname_hash = 0u;
    bool has_dec_puid = false;
    if (ps_raw && ps_raw_len >= 8u) {
        uint32_t ps_size = 0, ps_cnt = 0;
        memcpy(&ps_size, ps_raw, 4);
        memcpy(&ps_cnt, ps_raw + 4, 4);
        uint32_t eff_len = (ps_size >= 8u && ps_size <= ps_raw_len) ? ps_size : ps_raw_len;
        if (ps_cnt <= 128u && 8ULL + 24ULL * (uint64_t)ps_cnt <= (uint64_t)eff_len) {
            uint32_t limit = ps_cnt < 16u ? ps_cnt : 16u;
            uint32_t dec_slevel = 0xFFFFFFFFu, dec_tok = 0u;
            int32_t  dec_suid = -1;
            int      dec_scr = -1;
            uint32_t run_off = 8u + 24u * ps_cnt;
            for (uint32_t i = 0; i < ps_cnt; ++i) {
                uint64_t off = 8ULL + 24ULL * (uint64_t)i;
                if (off + 24ULL > (uint64_t)eff_len) break;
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
                    if ((uint64_t)run_off + (uint64_t)bsz > (uint64_t)eff_len) {
                        break;
                    }
                    if (hp.tag == HKS_TAG_PROCESS_NAME) {
                        if (parse_process_name_uid(ps_raw + run_off, bsz, &dec_puid)) {
                            has_dec_puid = true;
                        }
                        dec_pname_hash = fnv1a_u32_nonzero(ps_raw + run_off, bsz);
                    }
                    run_off += bsz;
                }
            }
            if (dec_slevel != 0xFFFFFFFFu || dec_suid >= 0 || has_dec_puid || dec_scr >= 0 || dec_tok != 0u) {
                snprintf(ctx_buf, sizeof(ctx_buf), " slevel=%u suid=%d puid=%u scr=%d tok=0x%x",
                         dec_slevel == 0xFFFFFFFFu ? 0u : dec_slevel, dec_suid, dec_puid, dec_scr, dec_tok);
            }
        }
    }

    const char *eff_op = op_name ? op_name : "OP";
    const char *eff_det = (detail && detail[0]) ? detail : "-";
    uint32_t repeat_cnt = 1u;
    struct diag_dedup_entry *matched = NULL;
    for (uint32_t i = 0u; i < DIJUN_DIAG_DEDUP_SLOTS; ++i) {
        if (g_diag_dedup[i].used &&
            g_diag_dedup[i].rc == rc &&
            g_diag_dedup[i].uid == peer_uid &&
            g_diag_dedup[i].puid == dec_puid &&
            g_diag_dedup[i].pname_hash == dec_pname_hash &&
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
        slot->puid = dec_puid;
        slot->pname_hash = dec_pname_hash;
        slot->alg = alg;
        slot->mode = mode;
        slot->in_len = in_len;
        slot->seen_cnt = 1u;
    }

    g_diag_err_lines++;

    char line[768];
    if (repeat_cnt > 3u) {
        snprintf(line, sizeof(line),
                 "km-err op=%s detail=%s rc=%d uid=%u puid=%u alg=%u mode=%u purp=%u iv=%u in=%u tag=%d plen=%d repeat=%u suppressed=31\n",
                 eff_op, eff_det, rc, peer_uid, dec_puid, alg, mode, purpose, iv_len, in_len,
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

void dijun_sec_diag_log_event_ex(const char *subsys,
                                 const char *op_name,
                                 int32_t status,
                                 uint32_t arg0,
                                 uint32_t arg1,
                                 uint32_t arg2,
                                 uint32_t arg3,
                                 const char *detail,
                                 bool sync_disk,
                                 bool bypass_err_cap)
{
    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped || g_diag_path[0] == '\0' ||
        (!bypass_err_cap && g_diag_err_lines >= DIJUN_SEC_DIAG_MAX_ERRS)) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    if (!bypass_err_cap) {
        g_diag_err_lines++;
    }
    char line[512];
    snprintf(line, sizeof(line),
             "sec-evt sub=%s op=%s rc=%d a0=%u a1=%u a2=%u a3=%u det=%s\n",
             subsys ? subsys : "-",
             op_name ? op_name : "-",
             status, arg0, arg1, arg2, arg3,
             detail ? detail : "-");
    sec_diag_write_line_locked_ex(line, sync_disk);
    pthread_mutex_unlock(&g_diag_mu);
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
    dijun_sec_diag_log_event_ex(subsys, op_name, status, arg0, arg1, arg2, arg3, detail, false, false);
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
    g_hw_wrap_needs_recovery = false;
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

    pthread_mutex_lock(&g_inflight_mu);
    memset(&g_km_inflight, 0, sizeof(g_km_inflight));
    g_km_inflight_seq = 0u;
    pthread_mutex_unlock(&g_inflight_mu);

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
            char seed_path[448];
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
    __atomic_store_n(&g_active_session_count, 0u, __ATOMIC_RELEASE);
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
    g_hw_wrap_needs_recovery = false;
    g_hw_keymint_online = false;
    secure_zero(g_legacy_master_kek, sizeof(g_legacy_master_kek));
    secure_zero(g_legacy_auth_token_key, sizeof(g_legacy_auth_token_key));
    g_has_legacy_kek = false;
    djtk_state_cleanup_locked();
    pthread_mutex_lock(&g_diag_mu);
    memset(g_diag_dedup, 0, sizeof(g_diag_dedup));
    g_diag_dedup_next = 0u;
    pthread_mutex_unlock(&g_diag_mu);
    pthread_mutex_lock(&g_inflight_mu);
    memset(&g_km_inflight, 0, sizeof(g_km_inflight));
    pthread_mutex_unlock(&g_inflight_mu);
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

bool dijun_crypto_hw_is_ready_nonblock(void)
{
    if (pthread_mutex_trylock(&g_km_mu) != 0) {
        return false;
    }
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
    return __atomic_load_n(&g_active_session_count, __ATOMIC_ACQUIRE);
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
    if (g_hw_wrap_loaded && !g_hw_wrap_needs_recovery && g_hw_wrap_blob_len >= 16u) {
        return HKS_SUCCESS;
    }

    char wrap_path[320];
    char bak_path[328];
    bool has_state_dir = (g_state_dir[0] != '\0');
    if (has_state_dir) {
        int pn = snprintf(wrap_path, sizeof(wrap_path), "%s/hw_wrap.km3blob", g_state_dir);
        int bn = snprintf(bak_path, sizeof(bak_path), "%s/hw_wrap.km3blob.bak", g_state_dir);
        if (pn <= 0 || (size_t)pn >= sizeof(wrap_path) ||
            bn <= 0 || (size_t)bn >= sizeof(bak_path)) {
            return HKS_ERROR_STORAGE_FAILURE;
        }
        uint8_t tmp_blob[sizeof(g_hw_wrap_blob)];
        uint8_t bak_blob[sizeof(g_hw_wrap_blob)];
        size_t sz = 0, bsz = 0;
        errno = 0;
        int rrc = read_file_bounded(wrap_path, tmp_blob, sizeof(tmp_blob), &sz);
        int rerr = errno;
        errno = 0;
        int brc = read_file_bounded(bak_path, bak_blob, sizeof(bak_blob), &bsz);
        int berr = errno;

        bool wrap_valid = (rrc == 0 && sz >= 16u && sz <= sizeof(g_hw_wrap_blob));
        bool bak_valid  = (brc == 0 && bsz >= 16u && bsz <= sizeof(g_hw_wrap_blob));

        struct stat lst;
        errno = 0;
        bool wrap_truly_absent = (!wrap_valid && rrc != 0 && rerr == ENOENT &&
                                  lstat(wrap_path, &lst) != 0 && errno == ENOENT);
        errno = 0;
        bool bak_truly_absent  = (!bak_valid && brc != 0 && berr == ENOENT &&
                                  lstat(bak_path, &lst) != 0 && errno == ENOENT);

        if (wrap_valid) {
            if (!bak_valid && !bak_truly_absent) {
                /* Anomalous non-valid .bak artifact present alongside primary -> Fail-Closed. */
                secure_zero(tmp_blob, sizeof(tmp_blob));
                secure_zero(bak_blob, sizeof(bak_blob));
                sec_diag_log_km_err_detail("HW_WRAP_LOAD", "anomalous_bak", HKS_ERROR_STORAGE_FAILURE,
                                           (uint32_t)(brc == 0 ? bsz : (size_t)berr), KM3_ALG_AES, KM3_MODE_GCM,
                                           0u, 0u, (uint32_t)sz, 0, 0, NULL, 0u);
                return HKS_ERROR_STORAGE_FAILURE;
            }
            bool was_recovery = (bak_valid || g_hw_wrap_needs_recovery);
            /* Codex R3 P0-C: Unconditionally enforce parent directory fsync durability barrier
             * on every cold/recovery load of hw_wrap.km3blob before trusting primary. Even across
             * a full process restart where RAM flags are reset (and even if .bak is absent),
             * persistent directory EIO MUST remain strictly Fail-Closed. */
            if (fsync_parent_dir(wrap_path) != 0) {
                int ferr = errno ? errno : EIO;
                g_hw_wrap_needs_recovery = true;
                secure_zero(tmp_blob, sizeof(tmp_blob));
                secure_zero(bak_blob, sizeof(bak_blob));
                sec_diag_log_km_err_detail(was_recovery ? "HW_WRAP_RECOVER" : "HW_WRAP_LOAD",
                                           "dir_fsync_fail", HKS_ERROR_STORAGE_FAILURE,
                                           (uint32_t)ferr, KM3_ALG_AES, KM3_MODE_GCM,
                                           0u, 0u, (uint32_t)sz, 0, 0, NULL, 0u);
                return HKS_ERROR_STORAGE_FAILURE;
            }
            if (was_recovery) {
                if (bak_valid) {
                    if (unlink(bak_path) != 0 && errno != ENOENT) {
                        int uerr = errno ? errno : EIO;
                        g_hw_wrap_needs_recovery = true;
                        secure_zero(tmp_blob, sizeof(tmp_blob));
                        secure_zero(bak_blob, sizeof(bak_blob));
                        sec_diag_log_km_err_detail("HW_WRAP_RECOVER", "bak_unlink_fail", HKS_ERROR_STORAGE_FAILURE,
                                                   (uint32_t)uerr, KM3_ALG_AES, KM3_MODE_GCM,
                                                   0u, 0u, (uint32_t)bsz, 0, 0, NULL, 0u);
                        return HKS_ERROR_STORAGE_FAILURE;
                    }
                    if (fsync_parent_dir(bak_path) != 0) {
                        int ferr = errno ? errno : EIO;
                        g_hw_wrap_needs_recovery = true;
                        secure_zero(tmp_blob, sizeof(tmp_blob));
                        secure_zero(bak_blob, sizeof(bak_blob));
                        sec_diag_log_km_err_detail("HW_WRAP_RECOVER", "bak_dir_fsync_fail", HKS_ERROR_STORAGE_FAILURE,
                                                   (uint32_t)ferr, KM3_ALG_AES, KM3_MODE_GCM,
                                                   0u, 0u, (uint32_t)bsz, 0, 0, NULL, 0u);
                        return HKS_ERROR_STORAGE_FAILURE;
                    }
                }
                sec_diag_write_line_locked(bak_valid
                                           ? "hw-wrap-recover action=confirmed_primary_cleaned_bak\n"
                                           : "hw-wrap-recover action=confirmed_primary\n");
            }
            memcpy(g_hw_wrap_blob, tmp_blob, sz);
            g_hw_wrap_blob_len = (uint32_t)sz;
            g_hw_wrap_loaded = true;
            g_hw_wrap_needs_recovery = false;
            secure_zero(tmp_blob, sizeof(tmp_blob));
            secure_zero(bak_blob, sizeof(bak_blob));
            return HKS_SUCCESS;
        }

        /* Codex R2/R3 P0-C: Self-heal on startup/recovery when durable .bak survived an
         * interrupted upgrade that left primary absent or truncated (<16B regular file).
         * Preserve .bak until restored primary dir-fsync succeeds; never clobber symlinks,
         * directories, unreadable, or oversized primaries. */
        if (bak_valid && (wrap_truly_absent || (rrc == 0 && sz < 16u))) {
            int rberr = 0;
            if (restore_primary_preserving_bak_0600(wrap_path, bak_path, bak_blob, bsz, &rberr) != 0) {
                g_hw_wrap_needs_recovery = true;
                secure_zero(tmp_blob, sizeof(tmp_blob));
                secure_zero(bak_blob, sizeof(bak_blob));
                sec_diag_log_km_err_detail("HW_WRAP_RECOVER", "restore_bak_fail", HKS_ERROR_STORAGE_FAILURE,
                                           (uint32_t)(rberr ? rberr : EIO), KM3_ALG_AES, KM3_MODE_GCM,
                                           0u, 0u, (uint32_t)bsz, 0, 0, NULL, 0u);
                return HKS_ERROR_STORAGE_FAILURE;
            }
            memcpy(g_hw_wrap_blob, bak_blob, bsz);
            g_hw_wrap_blob_len = (uint32_t)bsz;
            g_hw_wrap_loaded = true;
            g_hw_wrap_needs_recovery = false;
            secure_zero(tmp_blob, sizeof(tmp_blob));
            secure_zero(bak_blob, sizeof(bak_blob));
            sec_diag_write_line_locked("hw-wrap-recover action=restored_from_bak\n");
            return HKS_SUCCESS;
        }

        secure_zero(tmp_blob, sizeof(tmp_blob));
        secure_zero(bak_blob, sizeof(bak_blob));

        if (rrc == 0) {
            /* Codex P0-03: Existing hw_wrap file is empty/truncated/corrupt with no valid .bak.
             * Fail-Closed and preserve the on-disk file; NEVER silently regenerate/overwrite. */
            sec_diag_log_km_err_detail("HW_WRAP_LOAD", "existing_corrupt_len", HKS_ERROR_STORAGE_FAILURE,
                                       (uint32_t)sz, KM3_ALG_AES, KM3_MODE_GCM,
                                       0u, 0u, (uint32_t)sz, 0, 0, NULL, 0u);
            return HKS_ERROR_STORAGE_FAILURE;
        }

        /* Codex P0-03: Only allow first-time creation when BOTH primary and .bak are truly ENOENT. */
        if (!wrap_truly_absent || !bak_truly_absent) {
            sec_diag_log_km_err_detail("HW_WRAP_LOAD", "existing_read_err", HKS_ERROR_STORAGE_FAILURE,
                                       (uint32_t)(!wrap_truly_absent ? rerr : berr), KM3_ALG_AES, KM3_MODE_GCM,
                                       0u, 0u, 0u, 0, 0, NULL, 0u);
            return HKS_ERROR_STORAGE_FAILURE;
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
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_WRAP_GEN);
    int32_t rc = km3_generate_key(wp, 8, NULL, 0, NULL, 0, NULL, 0, &res);
    if (rc != 0 || !res.key_blob || res.key_blob_len < 16u || res.key_blob_len > sizeof(g_hw_wrap_blob)) {
        sec_diag_log_km_err_detail("HW_WRAP_GEN", "km3_gen_fail", rc, 0u, KM3_ALG_AES, KM3_MODE_GCM,
                                   0u, 0u, res.key_blob_len, 0, 0, NULL, 0u);
        km3_free_key_result(&res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (has_state_dir) {
        if (write_file_create_new_atomic_0600(wrap_path, res.key_blob, res.key_blob_len) != 0) {
            int werr = errno;
            struct stat st_chk;
            if (lstat(wrap_path, &st_chk) == 0) {
                /* File was published onto wrap_path via renameat2(RENAME_NOREPLACE) before dir fsync failed; require recovery barrier. */
                g_hw_wrap_needs_recovery = true;
            }
            sec_diag_log_km_err_detail("HW_WRAP_CREATE", "atomic_create_fail", HKS_ERROR_STORAGE_FAILURE,
                                       (uint32_t)werr, KM3_ALG_AES, KM3_MODE_GCM,
                                       0u, 0u, res.key_blob_len, 0, 0, NULL, 0u);
            km3_free_key_result(&res);
            return HKS_ERROR_STORAGE_FAILURE;
        }
    }

    memcpy(g_hw_wrap_blob, res.key_blob, res.key_blob_len);
    g_hw_wrap_blob_len = res.key_blob_len;
    g_hw_wrap_loaded = true;
    g_hw_wrap_needs_recovery = false;
    km3_free_key_result(&res);
    return HKS_SUCCESS;
}

#define DIJUN_HW_WAIT_ONLINE_DEFAULT_MAX_MS 8000u

static uint64_t hw_wait_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void hw_wait_sleep_ms(unsigned ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

static unsigned hw_wait_next_step_ms(unsigned cur_ms)
{
    if (cur_ms < 100u) return 100u;
    return 200u;
}

static int ensure_hw_ready_locked(void)
{
    if (!g_crypto_ready) return HKS_ERROR_BAD_STATE;
    if (!km3_is_online()) {
        if (g_hw_keymint_online) {
            sec_diag_log_km_err_detail("HW_GATE", "km3_went_offline", HKS_ERROR_HARDWARE_FAILURE,
                                       0u, 0u, 0u, 0u, 0u, 0u, 0, 0, NULL, 0u);
            g_hw_keymint_online = false;
            return HKS_ERROR_HARDWARE_FAILURE;
        }

        /* Cold-boot bounded hardware KeyMint V3 AIDL online convergence (strictly Fail-Closed:
         * ZERO software fallback; returns HKS_ERROR_HARDWARE_FAILURE if still offline at cap). */
        unsigned max_wait_ms = DIJUN_HW_WAIT_ONLINE_DEFAULT_MAX_MS;
#ifdef DIJUN_HOST_TEST_BUILD
        dijun_hw_wait_sleep_fn test_sleep = __atomic_load_n(&g_test_hw_wait_sleep_fn, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_test_hw_wait_override, __ATOMIC_ACQUIRE)) {
            max_wait_ms = __atomic_load_n(&g_test_hw_wait_max_ms, __ATOMIC_ACQUIRE);
        }
#endif
        bool online = false;
        unsigned waited_ms = 0u;
        unsigned polls = 1u;
        unsigned step_ms = 50u;
        const uint64_t t0 = hw_wait_monotonic_ms();
        km_inflight_set_stage(DIJUN_KM_STAGE_HW_WAIT);

        while (waited_ms < max_wait_ms) {
            unsigned rem = max_wait_ms - waited_ms;
            unsigned slp = (step_ms < rem) ? step_ms : rem;
            if (slp == 0u) break;
#ifdef DIJUN_HOST_TEST_BUILD
            if (test_sleep != NULL) {
                test_sleep(slp);
                waited_ms += slp;
            } else {
                hw_wait_sleep_ms(slp);
                uint64_t now = hw_wait_monotonic_ms();
                unsigned elapsed = (now >= t0) ? (unsigned)(now - t0) : (waited_ms + slp);
                waited_ms = (elapsed > waited_ms) ? elapsed : (waited_ms + slp);
            }
#else
            hw_wait_sleep_ms(slp);
            uint64_t now = hw_wait_monotonic_ms();
            unsigned elapsed = (now >= t0) ? (unsigned)(now - t0) : (waited_ms + slp);
            waited_ms = (elapsed > waited_ms) ? elapsed : (waited_ms + slp);
#endif
            polls++;
            if (km3_is_online()) {
                online = true;
                break;
            }
            step_ms = hw_wait_next_step_ms(step_ms);
        }

        char wmsg[192];
        snprintf(wmsg, sizeof(wmsg),
                 "hw-wait-online waited_ms=%u online=%d budget_ms=%u polls=%u software_fallback=0\n",
                 waited_ms, online ? 1 : 0, max_wait_ms, polls);
        sec_diag_write_line_locked(wmsg);

        if (!online) {
            g_hw_keymint_online = false;
            return HKS_ERROR_HARDWARE_FAILURE;
        }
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
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_WRAP_UPG);
    int32_t rc = km3_upgrade_key(g_hw_wrap_blob, g_hw_wrap_blob_len, NULL, 0, &nb, &nl);
    if (rc != 0 || !nb || nl < 16u || nl > sizeof(g_hw_wrap_blob)) {
        if (nb) {
            secure_zero(nb, nl);
            free(nb);
        }
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (g_state_dir[0] != '\0') {
        char wrap_path[320];
        char bak_path[328];
        int pn = snprintf(wrap_path, sizeof(wrap_path), "%s/hw_wrap.km3blob", g_state_dir);
        int bn = snprintf(bak_path, sizeof(bak_path), "%s/hw_wrap.km3blob.bak", g_state_dir);
        if (pn <= 0 || (size_t)pn >= sizeof(wrap_path) ||
            bn <= 0 || (size_t)bn >= sizeof(bak_path)) {
            secure_zero(nb, nl);
            free(nb);
            return HKS_ERROR_STORAGE_FAILURE;
        }
        int commit_err = 0, rollback_err = 0;
        dijun_upg_persist_rc_t prc = replace_hw_wrap_recoverable_0600(
            wrap_path, bak_path,
            g_hw_wrap_blob, g_hw_wrap_blob_len,
            nb, nl,
            &commit_err, &rollback_err);
        if (prc == DIJUN_UPG_ERR_UNCHANGED) {
            /* Failed before rename OR cleanly rolled back + dir-fsynced: disk == old == RAM. */
            sec_diag_log_km_err_detail("HW_WRAP_UPG", "persist_fail_rolled_back", HKS_ERROR_STORAGE_FAILURE,
                                       (uint32_t)commit_err, KM3_ALG_AES, KM3_MODE_GCM,
                                       0u, 0u, nl, 0, 0, NULL, 0u);
            secure_zero(nb, nl);
            free(nb);
            return HKS_ERROR_STORAGE_FAILURE;
        }
        if (prc == DIJUN_UPG_ERR_NEEDS_RECOVERY) {
            /* Codex R2 P0-C: Post-rename dir fsync failed AND rollback could not be durably
             * confirmed. Clear RAM loaded state and arm Fail-Closed recovery marker so RAM
             * can NEVER silently diverge from on-disk state. */
            secure_zero(g_hw_wrap_blob, sizeof(g_hw_wrap_blob));
            g_hw_wrap_blob_len = 0u;
            g_hw_wrap_loaded = false;
            g_hw_wrap_needs_recovery = true;
            sec_diag_log_km_err_detail("HW_WRAP_UPG", "dir_fsync_fail_needs_recovery", HKS_ERROR_STORAGE_FAILURE,
                                       (uint32_t)commit_err, KM3_ALG_AES, KM3_MODE_GCM,
                                       (uint32_t)rollback_err, 0u, nl, 0, 0, NULL, 0u);
            secure_zero(nb, nl);
            free(nb);
            return HKS_ERROR_STORAGE_FAILURE;
        }
    }
    memcpy(g_hw_wrap_blob, nb, nl);
    g_hw_wrap_blob_len = nl;
    g_hw_wrap_needs_recovery = false;
    secure_zero(nb, nl);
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
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_SEAL_BEGIN);
    int32_t rc = km3_begin(KM3_PURPOSE_ENCRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                           ep, 3, NULL, &op, NULL, nbuf, &nlen);
    if (rc == KM3_ERR_KEY_REQUIRES_UPG) {
        int urc = km3_upgrade_hw_wrap_locked();
        if (urc != HKS_SUCCESS) {
            if (op) km3_op_abort(op);
            return urc;
        }
        nlen = (uint32_t)sizeof(nbuf);
        km_inflight_set_stage(DIJUN_KM_STAGE_HW_SEAL_BEGIN);
        rc = km3_begin(KM3_PURPOSE_ENCRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                       ep, 3, NULL, &op, NULL, nbuf, &nlen);
    }
    if (rc != 0 || !op || nlen != 12u) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    memcpy(nonce12, nbuf, 12u);

    if (aad && aad_len > 0u) {
        km_inflight_set_stage(DIJUN_KM_STAGE_HW_SEAL_AAD);
        rc = km3_op_update_aad(op, aad, aad_len, NULL);
        if (rc != 0) {
            km3_op_abort(op);
            return HKS_ERROR_HARDWARE_FAILURE;
        }
    }

    uint8_t *fin = NULL;
    uint32_t fin_len = 0;
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_SEAL_FINISH);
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
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_UNSEAL_BEGIN);
    int32_t rc = km3_begin(KM3_PURPOSE_DECRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                           dp, 4, NULL, &op, NULL, NULL, NULL);
    if (rc == KM3_ERR_KEY_REQUIRES_UPG) {
        int urc = km3_upgrade_hw_wrap_locked();
        if (urc != HKS_SUCCESS) {
            if (op) km3_op_abort(op);
            return urc;
        }
        km_inflight_set_stage(DIJUN_KM_STAGE_HW_UNSEAL_BEGIN);
        rc = km3_begin(KM3_PURPOSE_DECRYPT, g_hw_wrap_blob, g_hw_wrap_blob_len,
                       dp, 4, NULL, &op, NULL, NULL, NULL);
    }
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (aad && aad_len > 0u) {
        km_inflight_set_stage(DIJUN_KM_STAGE_HW_UNSEAL_AAD);
        rc = km3_op_update_aad(op, aad, aad_len, NULL);
        if (rc != 0) {
            km3_op_abort(op);
            return HKS_ERROR_HARDWARE_FAILURE;
        }
    }

    uint8_t *upd = NULL, *fin = NULL;
    uint32_t upd_len = 0, fin_len = 0;
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_UNSEAL_UPD);
    rc = km3_op_update(op, ct, ct_len, NULL, &upd, &upd_len);
    if (rc != 0) {
        free(upd);
        km3_op_abort(op);
        return HKS_ERROR_VERIFICATION_FAILED;
    }
    km_inflight_set_stage(DIJUN_KM_STAGE_HW_UNSEAL_FIN);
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

int dijun_crypto_hw_seal_blob_nonblock(const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *plain, uint32_t plain_len,
                                       uint8_t nonce12[12],
                                       uint8_t *out_ct, uint32_t out_cap, uint32_t *out_ct_len)
{
    if (pthread_mutex_trylock(&g_km_mu) != 0) {
        return -EBUSY;
    }
    if (!g_crypto_ready) {
        pthread_mutex_unlock(&g_km_mu);
        return HKS_ERROR_BAD_STATE;
    }
    if (!km3_is_online()) {
        g_hw_keymint_online = false;
        pthread_mutex_unlock(&g_km_mu);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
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

int dijun_crypto_hw_unseal_blob_nonblock(const uint8_t *aad, uint32_t aad_len,
                                         const uint8_t nonce12[12],
                                         const uint8_t *ct, uint32_t ct_len,
                                         uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len)
{
    if (pthread_mutex_trylock(&g_km_mu) != 0) {
        return -EBUSY;
    }
    if (!g_crypto_ready) {
        pthread_mutex_unlock(&g_km_mu);
        return HKS_ERROR_BAD_STATE;
    }
    if (!km3_is_online()) {
        g_hw_keymint_online = false;
        pthread_mutex_unlock(&g_km_mu);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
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

int dijun_crypto_legacy_seal_mac_nonblock(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32])
{
    if (!msg || !out_mac) return -EINVAL;
    if (pthread_mutex_trylock(&g_km_mu) != 0) {
        return -EBUSY;
    }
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
    uint32_t mgf_digest;
    uint32_t rsa_pss_salt_len_type;
    uint32_t iter;
    uint32_t key_gen_type;
    uint32_t derive_alg;
    uint32_t agree_alg;
    uint32_t derive_size;
    uint32_t import_type;
    uint32_t unwrap_suite;
    uint32_t attestation_mode;
    uint32_t ae_tag_len;
    uint32_t payload_len;
    uint32_t user_auth_type;
    uint32_t user_id;
    int32_t  specific_user_id;
    uint32_t storage_level;
    uint32_t storage_flag;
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
    bool     has_digest;
    bool     has_padding;
    bool     has_block_mode;
    bool     has_mgf_digest;
    bool     has_rsa_pss_salt_len_type;
    bool     has_iter;
    bool     has_key_gen_type;
    bool     has_derive_alg;
    bool     has_agree_alg;
    bool     has_derive_size;
    bool     has_import_type;
    bool     has_unwrap_suite;
    bool     has_attestation_mode;
    bool     has_key_override;
    bool     key_override;
    bool     has_agree_pub_is_alias;
    bool     agree_pub_is_alias;
    bool     has_app_id;
    bool     has_payload_len;
    bool     has_ae_tag_len;
    bool     has_user_auth_type;
    bool     has_user_id;
    bool     has_specific_user_id;
    bool     has_storage_level;
    bool     has_storage_flag;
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
    const uint8_t *pwd;          uint32_t pwd_len;
    const uint8_t *challenge;    uint32_t challenge_len;
    const uint8_t *app_id;       uint32_t app_id_len;
    const uint8_t *process_name; uint32_t process_name_len;
    const uint8_t *access_group; uint32_t access_group_len;
    const uint8_t *developer_id; uint32_t developer_id_len;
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
    bool saw_auth_atl = false;
    for (uint32_t i = 0; i < ps_cnt; ++i) {
        struct HksParam p;
        memcpy(&p, raw + 8u + i * sizeof(struct HksParam), sizeof(p));
        uint32_t tag_type = p.tag & (0xFu << 28);
        if (tag_type == HKS_TAG_TYPE_UINT || tag_type == HKS_TAG_TYPE_INT) {
            switch (p.tag) {
            case HKS_TAG_ALGORITHM:             out->alg = p.uint32Param; out->has_alg = true; break;
            case HKS_TAG_KEY_SIZE:              out->key_size = p.uint32Param; out->has_key_size = true; break;
            case HKS_TAG_PURPOSE:               out->purpose = p.uint32Param; out->has_purpose = true; break;
            case HKS_TAG_DIGEST:                out->digest = p.uint32Param; out->has_digest = true; break;
            case HKS_TAG_PADDING:               out->padding = p.uint32Param; out->has_padding = true; break;
            case HKS_TAG_BLOCK_MODE:            out->block_mode = p.uint32Param; out->has_block_mode = true; break;
            case HKS_TAG_RSA_PSS_SALT_LEN_TYPE: out->rsa_pss_salt_len_type = p.uint32Param; out->has_rsa_pss_salt_len_type = true; break;
            case HKS_TAG_MGF_DIGEST:            out->mgf_digest = p.uint32Param; out->has_mgf_digest = true; break;
            case HKS_TAG_ITERATION:             out->iter = p.uint32Param; out->has_iter = true; break;
            case HKS_TAG_KEY_GENERATE_TYPE:     out->key_gen_type = p.uint32Param; out->has_key_gen_type = true; break;
            case HKS_TAG_DERIVE_ALG:            out->derive_alg = p.uint32Param; out->has_derive_alg = true; break;
            case HKS_TAG_AGREE_ALG:             out->agree_alg = p.uint32Param; out->has_agree_alg = true; break;
            case HKS_TAG_DERIVE_KEY_SIZE:       out->derive_size = p.uint32Param; out->has_derive_size = true; break;
            case HKS_TAG_IMPORT_KEY_TYPE:       out->import_type = p.uint32Param; out->has_import_type = true; break;
            case HKS_TAG_UNWRAP_ALGORITHM_SUITE:out->unwrap_suite = p.uint32Param; out->has_unwrap_suite = true; break;
            case HKS_TAG_ATTESTATION_MODE:      out->attestation_mode = p.uint32Param; out->has_attestation_mode = true; break;
            case HKS_TAG_AE_TAG_LEN:
                out->ae_tag_len = normalize_gcm_tag_bytes(p.uint32Param);
                out->has_ae_tag_len = true;
                break;
            case HKS_TAG_PAYLOAD_LEN:        out->payload_len = p.uint32Param; out->has_payload_len = true; break;
            case HKS_TAG_USER_AUTH_TYPE:     out->user_auth_type = p.uint32Param; out->has_user_auth_type = true; break;
            case HKS_TAG_USER_ID:            out->user_id = p.uint32Param; out->has_user_id = true; break;
            case HKS_TAG_SPECIFIC_USER_ID:   out->specific_user_id = p.int32Param; out->has_specific_user_id = true; break;
            case HKS_TAG_AUTH_STORAGE_LEVEL: out->storage_level = p.uint32Param; out->has_storage_level = true; break;
            case HKS_TAG_KEY_STORAGE_FLAG:   out->storage_flag = p.uint32Param; out->has_storage_flag = true; break;
            case HKS_TAG_ACCESS_TOKEN_ID:    out->access_token_id = p.uint32Param; out->has_access_token_id = true; break;
            case HKS_TAG_CALLING_PKG_TYPE:   out->calling_pkg_type = p.uint32Param; break;
            case HKS_TAG_ACCESS_TIME:        out->access_time = p.uint32Param; break;
            case HKS_TAG_USES_TIME:          out->uses_time = p.uint32Param; break;
            case HKS_TAG_USER_AUTH_TYPE_ATL: saw_auth_atl = true; break;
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
            case HKS_TAG_KEY_OVERRIDE:       out->key_override = p.boolParam; out->has_key_override = true; break;
            case HKS_TAG_AGREE_PUBLIC_KEY_IS_KEY_ALIAS:
                out->agree_pub_is_alias = p.boolParam;
                out->has_agree_pub_is_alias = true;
                break;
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
            case HKS_TAG_PWD:
                out->pwd = bptr; out->pwd_len = bsz; break;
            case HKS_TAG_INFO:
            case HKS_TAG_DERIVE_FACTOR:
                out->info = bptr; out->info_len = bsz; break;
            case HKS_TAG_ATTESTATION_CHALLENGE:
                out->challenge = bptr; out->challenge_len = bsz; break;
            case HKS_TAG_ATTESTATION_APPLICATION_ID:
                out->app_id = bptr; out->app_id_len = bsz; out->has_app_id = true; break;
            case HKS_TAG_PROCESS_NAME:
                out->process_name = bptr; out->process_name_len = bsz;
                /* .115 HksGetProcessInfoForIPC: native SA / app processName is 4-byte LE uint32 uid or ASCII decimal uid */
                if (parse_process_name_uid(bptr, bsz, &out->process_uid)) {
                    out->has_process_uid = true;
                }
                break;
            case DIJUN_HKS_TAG_KEY_ACCESS_GROUP:
                out->access_group = bptr; out->access_group_len = bsz; break;
            case DIJUN_HKS_TAG_DEVELOPER_ID:
                /* Tracked separately so HKS_TAG_DEVELOPER_ID (0x5000020c) NEVER contaminates
                 * access_group (0x5000020b) alias_*.ref isolation scope. */
                out->developer_id = bptr; out->developer_id_len = bsz; break;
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
    if (saw_auth_atl && !out->has_user_auth_type) {
        /* storage_daemon v1.2 Branch-1 sends HKS_TAG_USER_AUTH_TYPE_ATL (0x2000272f)
         * without HKS_TAG_USER_AUTH_TYPE (0x20000130); gate across FP|FACE|PIN (7). */
        out->user_auth_type = HKS_USER_AUTH_TYPE_FINGERPRINT |
                              HKS_USER_AUTH_TYPE_FACE |
                              HKS_USER_AUTH_TYPE_PIN;
        out->has_user_auth_type = true;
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

struct dijun_alias_scope {
    const uint8_t *process_name;
    uint32_t       process_name_len;
    const uint8_t *access_group;
    uint32_t       access_group_len;
    uint32_t       user_id;
    int32_t        specific_user_id;
    uint32_t       storage_level;
    bool           has_process_name;
    bool           has_access_group;
    bool           has_user_id;
    bool           has_specific_user_id;
    bool           has_storage_level;
    bool           skip_alias_record;
};

static void build_alias_scope(const struct parsed_params *pp, struct dijun_alias_scope *out)
{
    memset(out, 0, sizeof(*out));
    if (!pp) return;
    if (pp->process_name && pp->process_name_len > 0u) {
        out->process_name = pp->process_name;
        out->process_name_len = pp->process_name_len;
        out->has_process_name = true;
    }
    if (pp->access_group && pp->access_group_len > 0u) {
        out->access_group = pp->access_group;
        out->access_group_len = pp->access_group_len;
        out->has_access_group = true;
    }
    if (pp->has_user_id) {
        out->user_id = pp->user_id;
        out->has_user_id = true;
    }
    if (pp->has_specific_user_id) {
        out->specific_user_id = pp->specific_user_id;
        out->has_specific_user_id = true;
    }
    if (pp->has_storage_level) {
        out->storage_level = pp->storage_level;
        out->has_storage_level = true;
    }
    if ((pp->has_storage_flag &&
         pp->storage_flag != DIJUN_HKS_STORAGE_PERSIST &&
         pp->storage_flag != DIJUN_HKS_STORAGE_HUKS) ||
        (pp->has_is_key_alias && !pp->is_key_alias)) {
        out->skip_alias_record = true;
    }
}

static int format_alias_refs_path_v2(uint32_t peer_uid,
                                     const struct dijun_alias_scope *scope,
                                     const uint8_t *alias, uint32_t alias_len,
                                     char *out, size_t out_cap)
{
    if (g_keys_dir[0] == '\0' || !alias || alias_len == 0u || !g_crypto_ready) return -1;
    OSSL_MD_CTX *ctx = g_ossl.EVP_MD_CTX_new();
    if (!ctx) return -1;

    static const uint8_t kDomain[8] = { 'D', 'J', 'A', 'R', 'v', '2', 0, 0 };
    uint32_t flags = 0u;
    uint32_t pname_len = 0u;
    uint32_t ag_len = 0u;
    uint32_t uid_tag = 0u;
    int32_t  suid_tag = 0;
    uint32_t slevel_tag = 0u;
    if (scope) {
        if (scope->has_process_name && scope->process_name && scope->process_name_len > 0u) {
            flags |= 1u << 0;
            pname_len = scope->process_name_len;
        }
        if (scope->has_user_id) {
            flags |= 1u << 1;
            uid_tag = scope->user_id;
        }
        if (scope->has_specific_user_id) {
            flags |= 1u << 2;
            suid_tag = scope->specific_user_id;
        }
        if (scope->has_storage_level) {
            flags |= 1u << 3;
            slevel_tag = scope->storage_level;
        }
        if (scope->has_access_group && scope->access_group && scope->access_group_len > 0u) {
            flags |= 1u << 4;
            ag_len = scope->access_group_len;
        }
    }

    uint8_t digest[32];
    unsigned int dlen = 0u;
    bool ok = (g_ossl.EVP_DigestInit_ex(ctx, g_ossl.EVP_sha256(), NULL) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, kDomain, sizeof(kDomain)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &peer_uid, sizeof(peer_uid)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &flags, sizeof(flags)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &uid_tag, sizeof(uid_tag)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &suid_tag, sizeof(suid_tag)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &slevel_tag, sizeof(slevel_tag)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &pname_len, sizeof(pname_len)) == 1) &&
              (pname_len == 0u || g_ossl.EVP_DigestUpdate(ctx, scope->process_name, pname_len) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &ag_len, sizeof(ag_len)) == 1) &&
              (ag_len == 0u || g_ossl.EVP_DigestUpdate(ctx, scope->access_group, ag_len) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, &alias_len, sizeof(alias_len)) == 1) &&
              (g_ossl.EVP_DigestUpdate(ctx, alias, alias_len) == 1) &&
              (g_ossl.EVP_DigestFinal_ex(ctx, digest, &dlen) == 1) &&
              (dlen == 32u);
    g_ossl.EVP_MD_CTX_free(ctx);
    if (!ok) return -1;

    char hex[65];
    sec_bytes_to_hex(digest, 32u, hex);
    int n = snprintf(out, out_cap, "%s/alias_%s.ref", g_keys_dir, hex);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static int format_alias_refs_path_legacy_v1(uint32_t peer_uid, const uint8_t *alias, uint32_t alias_len,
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
    size_t plen = strlen(path);
    if (plen > 5u && strcmp(path + plen - 5u, ".mthw") == 0 && plen < 440u) {
        char auth_path[448];
        memcpy(auth_path, path, plen - 5u);
        memcpy(auth_path + (plen - 5u), ".auth", 6u);
        zero_and_unlink(auth_path);
    }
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
    char path[448];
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
    char path[448];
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
            km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
            (void)km3_delete_key(buf + sizeof(hdr), hdr.payload_len);
        }
        secure_zero(buf, fsize);
        free(buf);
    }
    char path[448];
    if (format_ext_key_path(key_ref, path, sizeof(path)) == 0) {
        zero_and_unlink(path);
    }
}

struct dijun_alias_ref_file {
    uint32_t magic;
    uint32_t count;
    uint8_t  refs[DIJUN_ALIAS_REF_MAX][DIJUN_EXT_KEY_REF_LEN];
};

static bool alias_has_live_key_locked(uint32_t peer_uid,
                                      const struct dijun_alias_scope *scope,
                                      const uint8_t *alias, uint32_t alias_len)
{
    if (!alias || alias_len == 0u || (scope && scope->skip_alias_record)) {
        return false;
    }
    char rpath[448];
    if (format_alias_refs_path_v2(peer_uid, scope, alias, alias_len, rpath, sizeof(rpath)) != 0) {
        return false;
    }
    struct dijun_alias_ref_file rec;
    memset(&rec, 0, sizeof(rec));
    size_t rbytes = 0u;
    if (read_file_bounded(rpath, (uint8_t *)&rec, sizeof(rec), &rbytes) != 0) {
        return false;
    }
    if (rbytes < 8u || rec.magic != DIJUN_ALIAS_REF_MAGIC ||
        rec.count == 0u || rec.count > DIJUN_ALIAS_REF_MAX ||
        rbytes != 8u + (size_t)rec.count * DIJUN_EXT_KEY_REF_LEN) {
        return false;
    }
    for (uint32_t i = 0u; i < rec.count; ++i) {
        char kpath[448];
        if (format_ext_key_path(rec.refs[i], kpath, sizeof(kpath)) == 0) {
            struct stat st;
            if (lstat(kpath, &st) == 0 && S_ISREG(st.st_mode)) {
                return true;
            }
        }
    }
    return false;
}

static void record_alias_ref_locked(uint32_t peer_uid,
                                    const struct dijun_alias_scope *scope,
                                    const uint8_t *alias, uint32_t alias_len,
                                    const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN])
{
    if (scope && scope->skip_alias_record) return;
    char rpath[448];
    if (format_alias_refs_path_v2(peer_uid, scope, alias, alias_len, rpath, sizeof(rpath)) != 0) return;

    struct dijun_alias_ref_file rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = DIJUN_ALIAS_REF_MAGIC;

    size_t rbytes = 0u;
    if (read_file_bounded(rpath, (uint8_t *)&rec, sizeof(rec), &rbytes) == 0) {
        if (rbytes < 8u || rec.magic != DIJUN_ALIAS_REF_MAGIC || rec.count > DIJUN_ALIAS_REF_MAX ||
            rbytes != 8u + (size_t)rec.count * DIJUN_EXT_KEY_REF_LEN) {
            memset(&rec, 0, sizeof(rec));
            rec.magic = DIJUN_ALIAS_REF_MAGIC;
        }
    }

    for (uint32_t i = 0; i < rec.count; ++i) {
        if (memcmp(rec.refs[i], key_ref, DIJUN_EXT_KEY_REF_LEN) == 0) return;
    }
    if (rec.count == DIJUN_ALIAS_REF_MAX) {
        /* NEVER silently unlink external .mthw files on GenerateKey/ImportKey/UpgradeKey:
         * libhuks_service.z.so (uid=3510) performs HksServiceRenameKeyAlias,
         * HksServiceChangeStorageLevel, bakdata fallback, and KEY_OVERRIDE checks
         * purely in its POSIX store without notifying IHuks, so older key_refs
         * previously recorded under this alias may still be live under another alias
         * or storage level. Keep only the bounded newest index for explicit DELETE_KEY. */
        memmove(rec.refs[0], rec.refs[1], (DIJUN_ALIAS_REF_MAX - 1u) * DIJUN_EXT_KEY_REF_LEN);
        rec.count = DIJUN_ALIAS_REF_MAX - 1u;
    }
    memcpy(rec.refs[rec.count], key_ref, DIJUN_EXT_KEY_REF_LEN);
    rec.count++;
    (void)write_file_atomic_0600(rpath, (const uint8_t *)&rec, 8u + (size_t)rec.count * DIJUN_EXT_KEY_REF_LEN);
}

static void delete_alias_refs_file_locked(const char *rpath)
{
    if (!rpath || !rpath[0]) return;
    struct dijun_alias_ref_file rec;
    memset(&rec, 0, sizeof(rec));
    size_t rbytes = 0u;
    if (read_file_bounded(rpath, (uint8_t *)&rec, sizeof(rec), &rbytes) == 0) {
        if (rbytes >= 8u && rec.magic == DIJUN_ALIAS_REF_MAGIC && rec.count <= DIJUN_ALIAS_REF_MAX &&
            rbytes == 8u + (size_t)rec.count * DIJUN_EXT_KEY_REF_LEN) {
            for (uint32_t i = 0; i < rec.count; ++i) {
                delete_external_key_ref_locked(rec.refs[i]);
            }
        }
    }
    zero_and_unlink(rpath);
}

static void delete_alias_refs_locked(uint32_t peer_uid,
                                     const struct dijun_alias_scope *scope,
                                     const uint8_t *alias, uint32_t alias_len)
{
    char rpath[448];
    if (format_alias_refs_path_v2(peer_uid, scope, alias, alias_len, rpath, sizeof(rpath)) == 0) {
        delete_alias_refs_file_locked(rpath);
    }
    /* Backward-compatible cleanup for pre-v2 unscoped direct callers (NEVER uid=3510,
     * where a legacy v1 file could have mixed multiple apps' keys under one shared alias). */
    bool is_unscoped = (!scope || (!scope->has_process_name && !scope->has_access_group &&
                                   !scope->has_user_id && !scope->has_specific_user_id &&
                                   !scope->has_storage_level));
    if (peer_uid != DIJUN_UID_HUKS_SERVICE && is_unscoped) {
        char legacy_path[448];
        if (format_alias_refs_path_legacy_v1(peer_uid, alias, alias_len, legacy_path, sizeof(legacy_path)) == 0) {
            delete_alias_refs_file_locked(legacy_path);
        }
    }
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
    /* Bind auth-gate mask into unused trailing 2 bytes (0x0000 for legacy non-auth keys) */
    uint16_t ua_bits = (uint16_t)((h->has_chal >> 16) & 0xFFFFu);
    memcpy(out_aad + 46, &ua_bits, 2);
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
                                  const struct dijun_alias_scope *alias_scope,
                                  const uint8_t *alias, uint32_t alias_len,
                                  uint8_t *out, uint32_t out_cap, uint32_t *out_len,
                                  uint8_t out_ext_ref_opt[DIJUN_EXT_KEY_REF_LEN])
{
    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;
    const uint32_t hdr_bytes = (uint32_t)sizeof(struct dijun_mthw_hdr);
    const uint32_t mthw_len  = hdr_bytes + DIJUN_EXT_KEY_REF_LEN;
    const uint32_t param_cnt = 10u;
    const uint32_t hdr_ps    = 8u + param_cnt * (uint32_t)sizeof(struct HksParam);
    const uint32_t total     = hdr_ps + mthw_len;
    if (out_cap < DIJUN_OUTER_MTHW_FIXED_LEN || total > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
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
        record_alias_ref_locked(peer_uid, alias_scope, alias, alias_len, ext_ref);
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
    if (out_ext_ref_opt) {
        memcpy(out_ext_ref_opt, ext_ref, DIJUN_EXT_KEY_REF_LEN);
    }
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

        char epath[448];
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
    if (out_pub && out_pub_len && fhdr.pub_len > pub_cap) {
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
        uint16_t disk_ua = (uint16_t)((fhdr.has_chal >> 16) & 0xFFFFu);
        memcpy(hdr.reserved, &disk_ua, sizeof(disk_ua));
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
    case HKS_DIGEST_SHA1:   return g_ossl.EVP_sha1 ? g_ossl.EVP_sha1() : NULL;
    case HKS_DIGEST_SHA224: return g_ossl.EVP_sha224 ? g_ossl.EVP_sha224() : NULL;
    case HKS_DIGEST_SHA256: return g_ossl.EVP_sha256 ? g_ossl.EVP_sha256() : NULL;
    case HKS_DIGEST_SHA384: return g_ossl.EVP_sha384 ? g_ossl.EVP_sha384() : NULL;
    case HKS_DIGEST_SHA512: return g_ossl.EVP_sha512 ? g_ossl.EVP_sha512() : NULL;
    default:                return NULL;
    }
}

static uint32_t md_byte_len(uint32_t digest)
{
    switch (digest) {
    case HKS_DIGEST_SHA1:   return 20u;
    case HKS_DIGEST_SHA224: return 28u;
    case HKS_DIGEST_SHA256: return 32u;
    case HKS_DIGEST_SHA384: return 48u;
    case HKS_DIGEST_SHA512: return 64u;
    default:                return 0u;
    }
}

static const OSSL_CIPHER *select_aes_cipher(uint32_t block_mode, uint32_t key_size)
{
    switch (block_mode) {
    case HKS_MODE_GCM:
        if (key_size == 128u) return g_ossl.EVP_aes_128_gcm ? g_ossl.EVP_aes_128_gcm() : NULL;
        if (key_size == 192u) return g_ossl.EVP_aes_192_gcm ? g_ossl.EVP_aes_192_gcm() : NULL;
        if (key_size == 256u) return g_ossl.EVP_aes_256_gcm ? g_ossl.EVP_aes_256_gcm() : NULL;
        return NULL;
    case HKS_MODE_ECB:
        if (key_size == 128u) return g_ossl.EVP_aes_128_ecb ? g_ossl.EVP_aes_128_ecb() : NULL;
        if (key_size == 192u) {
#ifdef DIJUN_HOST_TEST_BUILD
            if (__atomic_load_n(&g_test_disable_aes192_ecb, __ATOMIC_ACQUIRE) != 0) return NULL;
#endif
            return g_ossl.EVP_aes_192_ecb ? g_ossl.EVP_aes_192_ecb() : NULL;
        }
        if (key_size == 256u) return g_ossl.EVP_aes_256_ecb ? g_ossl.EVP_aes_256_ecb() : NULL;
        return NULL;
    case HKS_MODE_CTR:
        if (key_size == 128u) return g_ossl.EVP_aes_128_ctr ? g_ossl.EVP_aes_128_ctr() : NULL;
        if (key_size == 192u) {
#ifdef DIJUN_HOST_TEST_BUILD
            if (__atomic_load_n(&g_test_disable_aes192_ctr, __ATOMIC_ACQUIRE) != 0) return NULL;
#endif
            return g_ossl.EVP_aes_192_ctr ? g_ossl.EVP_aes_192_ctr() : NULL;
        }
        if (key_size == 256u) return g_ossl.EVP_aes_256_ctr ? g_ossl.EVP_aes_256_ctr() : NULL;
        return NULL;
    case 0u:
    case HKS_MODE_CBC:
        if (key_size == 128u) return g_ossl.EVP_aes_128_cbc ? g_ossl.EVP_aes_128_cbc() : NULL;
        if (key_size == 192u) return g_ossl.EVP_aes_192_cbc ? g_ossl.EVP_aes_192_cbc() : NULL;
        if (key_size == 256u) return g_ossl.EVP_aes_256_cbc ? g_ossl.EVP_aes_256_cbc() : NULL;
        return NULL;
    default:
        /* OFB (4), CFB (5), CCM (31), and unknown modes MUST Fail-Closed (-4). */
        return NULL;
    }
}

static int compute_hkdf(uint32_t digest,
                        const uint8_t *ikm, uint32_t ikm_len,
                        const uint8_t *salt, uint32_t salt_len,
                        const uint8_t *info, uint32_t info_len,
                        uint8_t *okm, uint32_t okm_len)
{
    if (digest == HKS_DIGEST_SM3) {
        if (okm_len == 0u || okm_len > 255u * GM_SM3_DIGEST_SIZE) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        return (gm_hkdf_sm3(ikm, ikm_len, salt, salt_len, info, info_len, okm, okm_len) == 0)
                   ? HKS_SUCCESS
                   : HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    const OSSL_MD *md = select_md(digest);
    uint32_t hlen = md_byte_len(digest);
    if (!md || hlen == 0u) return HKS_ERROR_NOT_SUPPORTED;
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

static int do_hmac_digest(uint32_t digest,
                          const uint8_t *key, uint32_t key_len,
                          const uint8_t *msg, uint32_t msg_len,
                          uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (!out || !out_len) return HKS_ERROR_NULL_POINTER;
    if (digest == HKS_DIGEST_SM3) {
        if (out_cap < GM_SM3_DIGEST_SIZE) return HKS_ERROR_BUFFER_TOO_SMALL;
        if (gm_hmac_sm3(key, key_len, msg, msg_len, out) != 0) {
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        *out_len = GM_SM3_DIGEST_SIZE;
        return HKS_SUCCESS;
    }
    const OSSL_MD *md = select_md(digest);
    uint32_t hlen = md_byte_len(digest);
    if (!md || hlen == 0u) return HKS_ERROR_NOT_SUPPORTED;
    if (out_cap < hlen) return HKS_ERROR_BUFFER_TOO_SMALL;
    unsigned int mlen = 0u;
    if (!g_ossl.HMAC(md, key, (int)key_len, msg, msg_len, out, &mlen)) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    *out_len = mlen;
    return HKS_SUCCESS;
}

static int do_pbkdf2_derive(uint32_t digest,
                            const uint8_t *pwd, uint32_t pwd_len,
                            const uint8_t *salt, uint32_t salt_len,
                            uint32_t iterations,
                            uint8_t *out, uint32_t out_len)
{
    if (!out || out_len == 0u || iterations == 0u || iterations > 10000000u) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (digest == HKS_DIGEST_SM3) {
        return (gm_pbkdf2_sm3(pwd, pwd_len, salt, salt_len, iterations, out, out_len) == 0)
                   ? HKS_SUCCESS
                   : HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    const OSSL_MD *md = select_md(digest);
    if (!md) return HKS_ERROR_NOT_SUPPORTED;
    if (g_ossl.PKCS5_PBKDF2_HMAC((const char *)pwd, (int)pwd_len,
                                 salt, (int)salt_len, (int)iterations,
                                 md, (int)out_len, out) != 1) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    return HKS_SUCCESS;
}

static int do_derive_key_unified(uint32_t derive_alg,
                                 uint32_t digest,
                                 bool has_explicit_digest,
                                 const uint8_t *key, uint32_t key_len,
                                 const uint8_t *pwd, uint32_t pwd_len,
                                 const uint8_t *salt, uint32_t salt_len,
                                 const uint8_t *info, uint32_t info_len,
                                 uint32_t iter, bool has_iter,
                                 uint8_t *out, uint32_t out_len)
{
    if (!out || out_len == 0u) return HKS_ERROR_INVALID_ARGUMENT;
    if (has_iter && iter == 0u) return HKS_ERROR_INVALID_ARGUMENT;

    switch (derive_alg) {
    case HKS_ALG_PBKDF2: {
        const uint8_t *eff_pwd = (pwd && pwd_len > 0u) ? pwd : key;
        uint32_t eff_pwd_len = (pwd && pwd_len > 0u) ? pwd_len : key_len;
        uint32_t eff_iter = has_iter ? iter : 1000u;
        return do_pbkdf2_derive(digest, eff_pwd, eff_pwd_len, salt, salt_len, eff_iter, out, out_len);
    }
    case HKS_ALG_GMKDF: {
        if (has_explicit_digest && digest != HKS_DIGEST_SM3 && digest != HKS_DIGEST_NONE) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        return (gm_gmkdf(key, key_len, info, info_len, out, out_len) == 0)
                   ? HKS_SUCCESS
                   : HKS_ERROR_INVALID_ARGUMENT;
    }
    case HKS_ALG_HKDF:
        return compute_hkdf(digest, key, key_len, salt, salt_len, info, info_len, out, out_len);
    default:
        return HKS_ERROR_NOT_SUPPORTED;
    }
}

/* ============================================================================
 * 140-Byte "DJTK" UserAuth AuthToken Verification (True HMAC-SHA256 + TTL +
 * Challenge/SecureUid/EnrolledId Binding + Constant-Time Compare + Replay Guard)
 * ============================================================================ */

#define DIJUN_DJTK_DEFAULT_TTL_MS       (300ULL * 1000ULL)          /* 5 min bounded default */
#define DIJUN_DJTK_MAX_TTL_MS           (24ULL * 3600ULL * 1000ULL) /* 24 h ceiling matching user_auth */
#define DIJUN_DJTK_REPLAY_RING_SIZE     256u
#define DIJUN_KEY_AUTH_BIND_MAGIC             0x42414A44u /* "DJAB" */
#define DIJUN_KEY_AUTH_BIND_VERSION           3u
#define DIJUN_KEY_AUTH_MAX_ENROLLED           8u

#define DIJUN_MTHW_AUTH_FLAG_HAS_BINDING      (1u << 0)
#define DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT      (1u << 1)
#define DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS       (1u << 2)
#define DIJUN_MTHW_AUTH_FLAG_HAS_SECURE_UID   (1u << 3)
#define DIJUN_MTHW_AUTH_FLAG_HAS_ENROLLED     (1u << 4)
#define DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE    (1u << 5)
#define DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS     (1u << 6)
#define DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE (1u << 7)
#define DIJUN_MTHW_AUTH_FLAG_HAS_ATL          (1u << 8)
#define DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID      (1u << 9)

struct djtk_auth_param_meta {
    bool     has_user_auth_type;
    uint32_t user_auth_type;
    bool     has_auth_atl;
    uint32_t user_auth_type_atl; /* 1..4 -> ATL1..ATL4 (10000..40000) */
    bool     has_invalid_atl;
    bool     has_atl_dup;
    bool     has_no_auth_tag;
    bool     no_auth_required;
    bool     has_challenge_type;
    uint32_t challenge_type;
    bool     has_challenge_pos;
    uint32_t challenge_pos;
    bool     has_auth_timeout;
    uint32_t auth_timeout_s;
    bool     seen_zero_timeout;
    bool     has_timeout_dup;
    bool     has_access_type;
    uint32_t auth_access_type;
    bool     has_auth_purpose;
    uint32_t key_auth_purpose;
    bool     has_specific_user_id;
    int32_t  specific_user_id;
    bool     has_front_user_id;
    int32_t  front_user_id;
    bool     has_secure_uid;
    uint64_t secure_uid;
    bool     has_enrolled_tag;
    bool     has_dup_conflict;
    uint32_t enrolled_cnt;
    uint32_t enrolled_auth_types[DIJUN_KEY_AUTH_MAX_ENROLLED]; /* HksUserAuthType: 1=FP, 2=FACE, 4=PIN */
    uint64_t enrolled_ids[DIJUN_KEY_AUTH_MAX_ENROLLED];
};

struct dijun_key_auth_binding_plain {
    uint32_t magic;
    uint32_t version;
    uint8_t  key_ref[DIJUN_EXT_KEY_REF_LEN];
    uint32_t owner_uid;
    uint32_t user_auth_type;
    uint32_t flags;
    uint32_t challenge_type;
    uint32_t auth_timeout_s;
    uint32_t auth_access_type;
    uint64_t secure_uid;
    uint32_t enrolled_cnt;
    uint32_t challenge_pos;
    uint32_t key_purpose;
    uint32_t key_auth_purpose;
    uint32_t enrolled_auth_types[DIJUN_KEY_AUTH_MAX_ENROLLED];
    uint64_t enrolled_ids[DIJUN_KEY_AUTH_MAX_ENROLLED];
    uint32_t user_auth_type_atl;
    int32_t  bound_user_id;
} __attribute__((packed));

struct dijun_key_auth_file_hdr {
    uint32_t magic;
    uint32_t version;
    uint8_t  key_ref[DIJUN_EXT_KEY_REF_LEN];
    uint32_t owner_uid;
    uint32_t user_auth_type;
    uint8_t  nonce[12];
    uint32_t ct_len;
} __attribute__((packed));

static char              g_djtk_hmac_path[384] = DIJUN_DJTK_DEFAULT_HMAC_KEY_PATH;
static bool              g_djtk_hmac_path_override = false;
static uint8_t           g_djtk_hmac_key[DIJUN_DJTK_HMAC_KEY_SIZE];
static bool              g_djtk_hmac_loaded = false;
static dev_t             g_djtk_hmac_dev = 0;
static ino_t             g_djtk_hmac_ino = 0;
static struct timespec   g_djtk_hmac_mtim = { 0, 0 };
static dijun_clock_ms_fn g_djtk_clock_fn = NULL;

static uint8_t           g_djtk_replay_ring[DIJUN_DJTK_REPLAY_RING_SIZE][32];
static uint32_t          g_djtk_replay_head = 0u;
static uint32_t          g_djtk_replay_count = 0u;

static void djtk_state_cleanup_locked(void)
{
    secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
    g_djtk_hmac_loaded = false;
    g_djtk_hmac_dev = 0;
    g_djtk_hmac_ino = 0;
    g_djtk_hmac_mtim.tv_sec = 0;
    g_djtk_hmac_mtim.tv_nsec = 0;
    secure_zero(g_djtk_replay_ring, sizeof(g_djtk_replay_ring));
    g_djtk_replay_head = 0u;
    g_djtk_replay_count = 0u;
}

void dijun_crypto_set_userauth_hmac_key_path(const char *path)
{
    pthread_mutex_lock(&g_km_mu);
    if (path && path[0] != '\0' && strlen(path) < sizeof(g_djtk_hmac_path)) {
        snprintf(g_djtk_hmac_path, sizeof(g_djtk_hmac_path), "%s", path);
        g_djtk_hmac_path_override = true;
    } else {
        snprintf(g_djtk_hmac_path, sizeof(g_djtk_hmac_path), "%s", DIJUN_DJTK_DEFAULT_HMAC_KEY_PATH);
        g_djtk_hmac_path_override = false;
    }
    djtk_state_cleanup_locked();
    pthread_mutex_unlock(&g_km_mu);
}

void dijun_crypto_set_clock_ms_fn(dijun_clock_ms_fn fn)
{
    pthread_mutex_lock(&g_km_mu);
    g_djtk_clock_fn = fn;
    pthread_mutex_unlock(&g_km_mu);
}

static bool ct_memeq(const uint8_t *a, const uint8_t *b, size_t n)
{
    if (!a || !b) return false;
    volatile uint8_t diff = 0u;
    for (size_t i = 0u; i < n; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0u;
}

static uint64_t djtk_monotonic_ms_locked(void)
{
    if (g_djtk_clock_fn != NULL) {
        return g_djtk_clock_fn();
    }
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return 0ULL;
}

static uint32_t djtk_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

static uint64_t djtk_read_le64(const uint8_t *p)
{
    uint64_t v = 0ULL;
    for (unsigned i = 0u; i < 8u; ++i) {
        v |= ((uint64_t)p[i]) << (8u * i);
    }
    return v;
}

static int parse_hks_auth_meta(const uint8_t *raw, uint32_t raw_len,
                               struct djtk_auth_param_meta *out)
{
    memset(out, 0, sizeof(*out));
    if (!raw || raw_len == 0u) return HKS_SUCCESS;
    if (raw_len < 8u) return HKS_ERROR_INVALID_ARGUMENT;

    uint32_t ps_size = 0u, ps_cnt = 0u;
    memcpy(&ps_size, raw, 4u);
    memcpy(&ps_cnt, raw + 4u, 4u);
    if (ps_size < 8u || ps_size > raw_len || ps_cnt > 128u) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    uint64_t tail_off = 8ULL + 24ULL * (uint64_t)ps_cnt;
    if (tail_off > ps_size) return HKS_ERROR_INVALID_ARGUMENT;

    uint32_t running_off = (uint32_t)tail_off;
    for (uint32_t i = 0u; i < ps_cnt; ++i) {
        struct HksParam p;
        memcpy(&p, raw + 8u + i * sizeof(struct HksParam), sizeof(p));
        uint32_t tag_type = p.tag & (0xFu << 28);
        if (tag_type == HKS_TAG_TYPE_UINT || tag_type == HKS_TAG_TYPE_INT) {
            switch (p.tag) {
            case HKS_TAG_USER_AUTH_TYPE:
                if (out->has_user_auth_type && out->user_auth_type != p.uint32Param) {
                    out->has_dup_conflict = true;
                }
                out->user_auth_type = p.uint32Param;
                out->has_user_auth_type = true;
                break;
            case HKS_TAG_USER_AUTH_TYPE_ATL:
                if (p.uint32Param < 1u || p.uint32Param > 4u) {
                    out->has_invalid_atl = true;
                }
                if (out->has_auth_atl) {
                    if (out->user_auth_type_atl != p.uint32Param) {
                        out->has_atl_dup = true;
                    }
                    if (p.uint32Param > out->user_auth_type_atl) {
                        out->user_auth_type_atl = p.uint32Param;
                    }
                } else {
                    out->user_auth_type_atl = p.uint32Param;
                    out->has_auth_atl = true;
                }
                break;
            case HKS_TAG_KEY_AUTH_ACCESS_TYPE:
                if (out->has_access_type && out->auth_access_type != p.uint32Param) {
                    out->has_dup_conflict = true;
                }
                out->auth_access_type = p.uint32Param;
                out->has_access_type = true;
                break;
            case HKS_TAG_CHALLENGE_TYPE:
                if (out->has_challenge_type && out->challenge_type != p.uint32Param) {
                    out->has_dup_conflict = true;
                }
                out->challenge_type = p.uint32Param;
                out->has_challenge_type = true;
                break;
            case HKS_TAG_CHALLENGE_POS:
                if (out->has_challenge_pos && out->challenge_pos != p.uint32Param) {
                    out->has_dup_conflict = true;
                }
                out->challenge_pos = p.uint32Param;
                out->has_challenge_pos = true;
                break;
            case HKS_TAG_KEY_AUTH_PURPOSE:
                if (out->has_auth_purpose && out->key_auth_purpose != p.uint32Param) {
                    out->has_dup_conflict = true;
                }
                out->key_auth_purpose = p.uint32Param;
                out->has_auth_purpose = true;
                break;
            case HKS_TAG_AUTH_TIMEOUT:
                if (p.uint32Param == 0u) {
                    out->seen_zero_timeout = true;
                }
                if (out->has_auth_timeout) {
                    if (out->auth_timeout_s != p.uint32Param) {
                        out->has_timeout_dup = true;
                    }
                    if (p.uint32Param == 0u ||
                        (out->auth_timeout_s != 0u && p.uint32Param < out->auth_timeout_s)) {
                        out->auth_timeout_s = p.uint32Param;
                    }
                } else {
                    out->auth_timeout_s = p.uint32Param;
                    out->has_auth_timeout = true;
                }
                break;
            case HKS_TAG_SPECIFIC_USER_ID:
                if (out->has_specific_user_id && out->specific_user_id != p.int32Param) {
                    out->has_dup_conflict = true;
                }
                out->specific_user_id = p.int32Param;
                out->has_specific_user_id = true;
                break;
            case HKS_TAG_FRONT_USER_ID:
                if (out->has_front_user_id && out->front_user_id != p.int32Param) {
                    out->has_dup_conflict = true;
                }
                out->front_user_id = p.int32Param;
                out->has_front_user_id = true;
                break;
            default:
                break;
            }
        } else if (tag_type == HKS_TAG_TYPE_BOOL) {
            if (p.tag == HKS_TAG_NO_AUTH_REQUIRED) {
                if (out->has_no_auth_tag && out->no_auth_required != p.boolParam) {
                    out->has_dup_conflict = true;
                }
                out->no_auth_required = p.boolParam;
                out->has_no_auth_tag = true;
            }
        } else if (tag_type == HKS_TAG_TYPE_BYTES) {
            uint32_t bsz = p.blob.size;
            if ((uint64_t)running_off + (uint64_t)bsz > ps_size) {
                return HKS_ERROR_INVALID_ARGUMENT;
            }
            const uint8_t *bptr = raw + running_off;
            running_off += bsz;
            if (p.tag == HKS_TAG_USER_AUTH_SECURE_UID) {
                if (bsz != 8u) return HKS_ERROR_INVALID_ARGUMENT;
                uint64_t su = djtk_read_le64(bptr);
                if (out->has_secure_uid && out->secure_uid != su) {
                    out->has_dup_conflict = true;
                }
                out->secure_uid = su;
                out->has_secure_uid = true;
            } else if (p.tag == HKS_TAG_USER_AUTH_ENROLL_ID_INFO) {
                if (bsz < 4u) return HKS_ERROR_INVALID_ARGUMENT;
                uint32_t ecnt = djtk_read_le32(bptr);
                if (ecnt > DIJUN_KEY_AUTH_MAX_ENROLLED ||
                    4u + ecnt * 12u != bsz) {
                    return HKS_ERROR_INVALID_ARGUMENT;
                }
                if (out->has_enrolled_tag) {
                    bool same = (out->enrolled_cnt == ecnt);
                    for (uint32_t e = 0u; same && e < ecnt; ++e) {
                        const uint8_t *ep = bptr + 4u + e * 12u;
                        if (out->enrolled_auth_types[e] != djtk_read_le32(ep) ||
                            out->enrolled_ids[e] != djtk_read_le64(ep + 4u)) {
                            same = false;
                        }
                    }
                    if (!same) {
                        out->has_dup_conflict = true;
                    }
                }
                out->has_enrolled_tag = true;
                out->enrolled_cnt = ecnt;
                for (uint32_t e = 0u; e < ecnt; ++e) {
                    const uint8_t *ep = bptr + 4u + e * 12u;
                    out->enrolled_auth_types[e] = djtk_read_le32(ep);
                    out->enrolled_ids[e] = djtk_read_le64(ep + 4u);
                }
            }
        }
    }
    return HKS_SUCCESS;
}

static int format_ext_auth_path(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                char *out, size_t out_cap)
{
    if (g_keys_dir[0] == '\0') return -1;
    char hex[DIJUN_EXT_KEY_REF_LEN * 2u + 1u];
    sec_bytes_to_hex(key_ref, DIJUN_EXT_KEY_REF_LEN, hex);
    int n = snprintf(out, out_cap, "%s/%s.auth", g_keys_dir, hex);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static void key_auth_binding_aad(const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                 uint32_t owner_uid,
                                 uint32_t user_auth_type,
                                 uint8_t out_aad[44])
{
    uint32_t magic = DIJUN_KEY_AUTH_BIND_MAGIC;
    memcpy(out_aad, &magic, 4u);
    memcpy(out_aad + 4u, key_ref, DIJUN_EXT_KEY_REF_LEN);
    memcpy(out_aad + 36u, &owner_uid, 4u);
    memcpy(out_aad + 40u, &user_auth_type, 4u);
}

static bool djtk_is_single_bit_u32(uint32_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

static bool djtk_access_type_valid(uint32_t a)
{
    const uint32_t all_bits = HKS_AUTH_ACCESS_INVALID_CLEAR_PASSWORD |
                              HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL |
                              HKS_AUTH_ACCESS_ALWAYS_VALID;
    if (a == 0u || (a & ~all_bits) != 0u) return false;
    if ((a & HKS_AUTH_ACCESS_ALWAYS_VALID) != 0u && a != HKS_AUTH_ACCESS_ALWAYS_VALID) return false;
    return true;
}

static bool djtk_purpose_is_exempt(bool has_auth_purpose,
                                   uint32_t key_purpose,
                                   uint32_t key_auth_purpose,
                                   uint32_t op_single_purpose)
{
    if (!has_auth_purpose || key_auth_purpose == 0u) return false;
    if (!djtk_is_single_bit_u32(op_single_purpose)) return false;
    if ((op_single_purpose & key_purpose) != op_single_purpose) return false;
    return (op_single_purpose & key_auth_purpose) == 0u;
}

static void djtk_fill_hdr_reserved_from_meta(uint8_t reserved[12],
                                             const struct djtk_auth_param_meta *meta)
{
    memset(reserved + 2u, 0, 10u);
    uint8_t aflags = DIJUN_MTHW_AUTH_FLAG_HAS_BINDING;
    if (meta->has_challenge_type) {
        reserved[2] = (uint8_t)(meta->challenge_type + 1u);
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE;
    }
    if (meta->has_auth_timeout && meta->auth_timeout_s > 0u) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT;
        memcpy(reserved + 4u, &meta->auth_timeout_s, 4u);
    }
    if (meta->has_access_type) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS;
        memcpy(reserved + 8u, &meta->auth_access_type, 4u);
    }
    if (meta->has_secure_uid && meta->secure_uid != 0ULL) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_SECURE_UID;
    }
    if (meta->enrolled_cnt > 0u) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_ENROLLED;
    }
    if (meta->has_challenge_pos) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS;
    }
    if (meta->has_auth_purpose) {
        aflags |= DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE;
    }
    reserved[3] = aflags;
}

static int write_key_auth_binding_locked(uint32_t owner_uid,
                                         const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                         uint32_t user_auth_type,
                                         uint32_t key_purpose,
                                         const struct djtk_auth_param_meta *meta)
{
    char path[448];
    if (format_ext_auth_path(key_ref, path, sizeof(path)) != 0) {
        return HKS_ERROR_STORAGE_FAILURE;
    }

    struct dijun_key_auth_binding_plain plain;
    memset(&plain, 0, sizeof(plain));
    plain.magic          = DIJUN_KEY_AUTH_BIND_MAGIC;
    plain.version        = DIJUN_KEY_AUTH_BIND_VERSION;
    memcpy(plain.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN);
    plain.owner_uid      = owner_uid;
    plain.user_auth_type = user_auth_type & 0xFFFFu;
    plain.key_purpose    = key_purpose;
    plain.flags          = DIJUN_MTHW_AUTH_FLAG_HAS_BINDING;
    if (meta->has_challenge_type) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE;
        plain.challenge_type = meta->challenge_type;
    }
    if (meta->has_challenge_pos) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS;
        plain.challenge_pos = meta->challenge_pos;
    }
    if (meta->has_auth_timeout && meta->auth_timeout_s > 0u) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT;
        plain.auth_timeout_s = meta->auth_timeout_s;
    }
    if (meta->has_access_type) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS;
        plain.auth_access_type = meta->auth_access_type;
    }
    if (meta->has_auth_purpose) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE;
        plain.key_auth_purpose = meta->key_auth_purpose;
    }
    if (meta->has_secure_uid && meta->secure_uid != 0ULL) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_SECURE_UID;
        plain.secure_uid = meta->secure_uid;
    }
    if (meta->enrolled_cnt > 0u) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_ENROLLED;
        plain.enrolled_cnt = meta->enrolled_cnt;
        for (uint32_t i = 0u; i < meta->enrolled_cnt && i < DIJUN_KEY_AUTH_MAX_ENROLLED; ++i) {
            plain.enrolled_auth_types[i] = meta->enrolled_auth_types[i];
            plain.enrolled_ids[i] = meta->enrolled_ids[i];
        }
    }
    if (meta->has_auth_atl) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_ATL;
        plain.user_auth_type_atl = meta->user_auth_type_atl;
    }
    if (meta->has_specific_user_id) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID;
        plain.bound_user_id = meta->specific_user_id;
    } else if (meta->has_front_user_id) {
        plain.flags |= DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID;
        plain.bound_user_id = meta->front_user_id;
    }

    struct dijun_key_auth_file_hdr fhdr;
    memset(&fhdr, 0, sizeof(fhdr));
    fhdr.magic          = DIJUN_KEY_AUTH_BIND_MAGIC;
    fhdr.version        = DIJUN_KEY_AUTH_BIND_VERSION;
    memcpy(fhdr.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN);
    fhdr.owner_uid      = owner_uid;
    fhdr.user_auth_type = user_auth_type & 0xFFFFu;

    uint8_t aad[44];
    key_auth_binding_aad(key_ref, owner_uid, fhdr.user_auth_type, aad);

    uint8_t ct[sizeof(plain) + 32u];
    uint32_t ct_len = 0u;
    int rc = hw_seal_gcm_locked(aad, sizeof(aad),
                                (const uint8_t *)&plain, (uint32_t)sizeof(plain),
                                fhdr.nonce, ct, (uint32_t)sizeof(ct), &ct_len);
    secure_zero(&plain, sizeof(plain));
    if (rc != HKS_SUCCESS) {
        secure_zero(ct, sizeof(ct));
        return rc;
    }
    fhdr.ct_len = ct_len;

    uint8_t file_buf[sizeof(fhdr) + sizeof(ct)];
    memcpy(file_buf, &fhdr, sizeof(fhdr));
    memcpy(file_buf + sizeof(fhdr), ct, ct_len);
    int wrc = write_file_atomic_0600(path, file_buf, sizeof(fhdr) + (size_t)ct_len);
    secure_zero(ct, sizeof(ct));
    secure_zero(file_buf, sizeof(file_buf));
    return (wrc == 0) ? HKS_SUCCESS : HKS_ERROR_STORAGE_FAILURE;
}

static int load_key_auth_binding_locked(uint32_t owner_uid,
                                        const uint8_t key_ref[DIJUN_EXT_KEY_REF_LEN],
                                        uint32_t req_auth,
                                        bool required,
                                        struct dijun_key_auth_binding_plain *out_bind)
{
    memset(out_bind, 0, sizeof(*out_bind));
    char path[448];
    if (format_ext_auth_path(key_ref, path, sizeof(path)) != 0) {
        return required ? -1 : 0;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT && !required) return 0;
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)sizeof(struct dijun_key_auth_file_hdr) ||
        st.st_size > 4096) {
        close(fd);
        return -1;
    }
    size_t fsize = (size_t)st.st_size;
    uint8_t fbuf[4096];
    size_t off = 0u;
    while (off < fsize) {
        ssize_t r = read(fd, fbuf + off, fsize - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            secure_zero(fbuf, fsize);
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);

    struct dijun_key_auth_file_hdr fhdr;
    memcpy(&fhdr, fbuf, sizeof(fhdr));
    if (fhdr.magic != DIJUN_KEY_AUTH_BIND_MAGIC ||
        fhdr.version != DIJUN_KEY_AUTH_BIND_VERSION ||
        !ct_memeq(fhdr.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN) ||
        fhdr.owner_uid != owner_uid ||
        fhdr.user_auth_type != (req_auth & 0xFFFFu) ||
        sizeof(fhdr) + (uint64_t)fhdr.ct_len != (uint64_t)fsize) {
        secure_zero(fbuf, fsize);
        return -1;
    }

    uint8_t aad[44];
    key_auth_binding_aad(key_ref, owner_uid, fhdr.user_auth_type, aad);
    struct dijun_key_auth_binding_plain plain;
    uint32_t plain_len = 0u;
    int urc = hw_unseal_gcm_locked(aad, sizeof(aad), fhdr.nonce,
                                   fbuf + sizeof(fhdr), fhdr.ct_len,
                                   (uint8_t *)&plain, (uint32_t)sizeof(plain), &plain_len);
    secure_zero(fbuf, fsize);
    if (urc != HKS_SUCCESS || plain_len != (uint32_t)sizeof(plain) ||
        plain.magic != DIJUN_KEY_AUTH_BIND_MAGIC ||
        plain.version != DIJUN_KEY_AUTH_BIND_VERSION ||
        !ct_memeq(plain.key_ref, key_ref, DIJUN_EXT_KEY_REF_LEN) ||
        plain.owner_uid != owner_uid ||
        plain.user_auth_type != (req_auth & 0xFFFFu) ||
        plain.enrolled_cnt > DIJUN_KEY_AUTH_MAX_ENROLLED ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE) != 0u && plain.challenge_type > HKS_CHALLENGE_TYPE_NONE) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS) != 0u && plain.challenge_pos > 3u) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT) != 0u && plain.auth_timeout_s == 0u) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS) != 0u && !djtk_access_type_valid(plain.auth_access_type)) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE) != 0u && plain.key_auth_purpose == 0u) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ATL) != 0u &&
         (plain.user_auth_type_atl < 1u || plain.user_auth_type_atl > 4u)) ||
        ((plain.flags & DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID) != 0u && plain.bound_user_id < 0)) {
        secure_zero(&plain, sizeof(plain));
        return -1;
    }
    *out_bind = plain;
    secure_zero(&plain, sizeof(plain));
    return 1;
}

static int load_userauth_hmac_key_locked(uint8_t out_key[DIJUN_DJTK_HMAC_KEY_SIZE])
{
#ifdef DIJUN_HOST_TEST_BUILD
    if (!g_djtk_hmac_path_override) {
        const char *env_p = getenv("DIJUN_USERAUTH_HMAC_KEY_PATH");
        if (env_p && env_p[0] != '\0' && strlen(env_p) < sizeof(g_djtk_hmac_path)) {
            if (strcmp(g_djtk_hmac_path, env_p) != 0) {
                snprintf(g_djtk_hmac_path, sizeof(g_djtk_hmac_path), "%s", env_p);
                g_djtk_hmac_loaded = false;
                secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
            }
        }
    }
#endif

    int fd = open(g_djtk_hmac_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
        g_djtk_hmac_loaded = false;
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }

    struct stat st;
    /* Reject symlinks (O_NOFOLLOW above), non-regular files, wrong size, world rwx,
     * group wx, user exec, and SUID/SGID/sticky bits (allow only 0400/0600/0440/0640). */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size != (off_t)DIJUN_DJTK_HMAC_KEY_SIZE ||
        (st.st_mode & 07137) != 0) {
        close(fd);
        secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
        g_djtk_hmac_loaded = false;
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }

    if (g_djtk_hmac_loaded &&
        st.st_dev == g_djtk_hmac_dev &&
        st.st_ino == g_djtk_hmac_ino &&
        st.st_mtim.tv_sec == g_djtk_hmac_mtim.tv_sec &&
        st.st_mtim.tv_nsec == g_djtk_hmac_mtim.tv_nsec) {
        close(fd);
        memcpy(out_key, g_djtk_hmac_key, DIJUN_DJTK_HMAC_KEY_SIZE);
        return HKS_SUCCESS;
    }

    uint8_t raw[DIJUN_DJTK_HMAC_KEY_SIZE + 1u];
    size_t got = 0u;
    while (got < sizeof(raw)) {
        ssize_t r = read(fd, raw + got, sizeof(raw) - got);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(fd);
            secure_zero(raw, sizeof(raw));
            secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
            g_djtk_hmac_loaded = false;
            return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
        }
    }
    close(fd);

    if (got != DIJUN_DJTK_HMAC_KEY_SIZE) {
        secure_zero(raw, sizeof(raw));
        secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
        g_djtk_hmac_loaded = false;
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }

    uint8_t nz = 0u;
    for (size_t i = 0u; i < DIJUN_DJTK_HMAC_KEY_SIZE; ++i) {
        nz |= raw[i];
    }
    if (nz == 0u) {
        secure_zero(raw, sizeof(raw));
        secure_zero(g_djtk_hmac_key, sizeof(g_djtk_hmac_key));
        g_djtk_hmac_loaded = false;
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }

    memcpy(g_djtk_hmac_key, raw, DIJUN_DJTK_HMAC_KEY_SIZE);
    g_djtk_hmac_dev = st.st_dev;
    g_djtk_hmac_ino = st.st_ino;
    g_djtk_hmac_mtim = st.st_mtim;
    g_djtk_hmac_loaded = true;
    memcpy(out_key, raw, DIJUN_DJTK_HMAC_KEY_SIZE);
    secure_zero(raw, sizeof(raw));
    return HKS_SUCCESS;
}

static bool djtk_replay_check_and_record_locked(const uint8_t tok_sha256[32])
{
    uint32_t cnt = (g_djtk_replay_count < DIJUN_DJTK_REPLAY_RING_SIZE)
                       ? g_djtk_replay_count
                       : DIJUN_DJTK_REPLAY_RING_SIZE;
    bool seen = false;
    for (uint32_t i = 0u; i < cnt; ++i) {
        if (ct_memeq(g_djtk_replay_ring[i], tok_sha256, 32u)) {
            seen = true;
        }
    }
    if (seen) return false;
    memcpy(g_djtk_replay_ring[g_djtk_replay_head], tok_sha256, 32u);
    g_djtk_replay_head = (g_djtk_replay_head + 1u) % DIJUN_DJTK_REPLAY_RING_SIZE;
    if (g_djtk_replay_count < DIJUN_DJTK_REPLAY_RING_SIZE) {
        g_djtk_replay_count++;
    }
    return true;
}

static uint32_t map_ua_authtype_to_hks_bit(int32_t ua_auth_type)
{
    switch (ua_auth_type) {
    case DIJUN_UA_AUTH_TYPE_PIN:         return HKS_USER_AUTH_TYPE_PIN;         /* 1 -> 4 */
    case DIJUN_UA_AUTH_TYPE_FACE:        return HKS_USER_AUTH_TYPE_FACE;        /* 2 -> 2 */
    case DIJUN_UA_AUTH_TYPE_FINGERPRINT: return HKS_USER_AUTH_TYPE_FINGERPRINT; /* 4 -> 1 */
    default:                             return 0u;
    }
}

/* auth_types[] entries carry HksUserAuthType (1=FP, 2=FACE, 4=PIN), matching
 * libhuks_service.z.so OnSecUserInfo (0x81e2c..0x81e90) + AddEnrolledInfoInParamSet (0x537dc). */
static bool enrolled_list_matches(const uint32_t *auth_types,
                                  const uint64_t *enrolled_ids,
                                  uint32_t cnt,
                                  uint32_t tok_hks_auth_type,
                                  uint64_t tok_enrolled_id)
{
    for (uint32_t i = 0u; i < cnt; ++i) {
        if (auth_types[i] == tok_hks_auth_type && enrolled_ids[i] == tok_enrolled_id) {
            return true;
        }
    }
    return false;
}

static int verify_djtk_auth_token_locked(uint32_t peer_uid,
                                         const struct dijun_mthw_hdr *mhdr,
                                         const uint8_t ext_ref[DIJUN_EXT_KEY_REF_LEN],
                                         bool has_ext_ref,
                                         uint32_t op_single_purpose,
                                         const uint8_t *op_ps,
                                         uint32_t op_ps_len,
                                         const uint8_t *session_chal,
                                         uint32_t session_chal_len,
                                         uint32_t session_chal_type,
                                         uint32_t session_chal_pos,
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

    /* Always require hardware-GCM-sealed .auth sidecar for auth-gated keys; NEVER fall back
     * to untrusted caller-controlled outer mhdr->reserved[2..11]. */
    if (!has_ext_ref || ext_ref == NULL) {
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }
    struct dijun_key_auth_binding_plain bind;
    memset(&bind, 0, sizeof(bind));
    if (load_key_auth_binding_locked(peer_uid, ext_ref, req_auth, true, &bind) != 1) {
        secure_zero(&bind, sizeof(bind));
        return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
    }

    /* Honor keygen-bound HKS_TAG_KEY_AUTH_PURPOSE (e.g. ENCRYPT exempt when only DECRYPT gated) */
    if (op_single_purpose != 0u &&
        djtk_purpose_is_exempt((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE) != 0u,
                               bind.key_purpose, bind.key_auth_purpose, op_single_purpose)) {
        secure_zero(&bind, sizeof(bind));
        return HKS_SUCCESS;
    }

    int ret = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;

    /* Strictly require exact 140B "DJTK" token (closes unverified 69B legacy HAT bypass) */
    if (!tok_raw || tok_len != DIJUN_DJTK_WIRE_SIZE) {
        goto out;
    }
    if (!g_ossl.HMAC || !g_ossl.EVP_sha256) {
        goto out;
    }

    uint32_t magic            = djtk_read_le32(tok_raw + 0u);
    uint32_t version          = djtk_read_le32(tok_raw + 4u);
    int32_t  tok_user_id      = (int32_t)djtk_read_le32(tok_raw + 8u);
    uint32_t auth_trust_level = djtk_read_le32(tok_raw + 12u);
    int32_t  tok_auth_type    = (int32_t)djtk_read_le32(tok_raw + 16u);
    int32_t  tok_auth_mode    = (int32_t)djtk_read_le32(tok_raw + 20u);
    uint32_t security_level   = djtk_read_le32(tok_raw + 24u);
    int32_t  tok_token_type   = (int32_t)djtk_read_le32(tok_raw + 28u);
    uint64_t issued_ms        = djtk_read_le64(tok_raw + 32u);
    uint64_t secure_uid       = djtk_read_le64(tok_raw + 40u);
    uint64_t enrolled_id      = djtk_read_le64(tok_raw + 48u);
    uint32_t ch_len           = djtk_read_le32(tok_raw + 64u);
    uint32_t reserved         = djtk_read_le32(tok_raw + 68u);
    uint32_t pad_align        = djtk_read_le32(tok_raw + 104u);

    /* Require auth_mode==1 for normal auth, except allow PIN auth_mode==0 enrollment/update
     * receipt strictly on challenge-less ATL-gated keys (storage_daemon v1.2 AddCredential /
     * UpdateCredential PIN -> UpdateStorageUserAuth flow; BeginEnrollmentExt already enforces
     * old authToken when a PIN exists). All bio (FP/FACE) enroll receipts, NORMAL/CUSTOM keys,
     * and non-ATL application keys continue rejecting auth_mode==0 Fail-Closed. */
    bool allow_pin_enroll_mode =
        (tok_auth_mode == 0 &&
         tok_auth_type == DIJUN_UA_AUTH_TYPE_PIN &&
         (session_chal == NULL || session_chal_len == 0u) &&
         (bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ATL) != 0u &&
         (bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE) != 0u &&
         bind.challenge_type == HKS_CHALLENGE_TYPE_NONE);
    if (magic != DIJUN_DJTK_MAGIC || version != DIJUN_DJTK_VERSION ||
        tok_user_id < 0 ||
        auth_trust_level < 10000u ||
        (tok_auth_mode != 1 && !allow_pin_enroll_mode) ||
        security_level < 3u ||
        tok_token_type != 0 ||
        ch_len > 32u || reserved != 0u || pad_align != 0u ||
        secure_uid == 0ULL || enrolled_id == 0ULL) {
        goto out;
    }
    for (uint32_t i = ch_len; i < 32u; ++i) {
        if (tok_raw[72u + i] != 0u) {
            goto out;
        }
    }

    /* Strict UserAuth::AuthType -> HksUserAuthType mapping (no PIN<->FP cross-unlock) */
    uint32_t hks_auth_bit = map_ua_authtype_to_hks_bit(tok_auth_type);
    if (hks_auth_bit == 0u || (hks_auth_bit & req_auth) == 0u) {
        goto out;
    }

    /* Load read-only UserAuth HMAC key and verify HMAC-SHA256 in constant time */
    uint8_t hkey[DIJUN_DJTK_HMAC_KEY_SIZE];
    int krc = load_userauth_hmac_key_locked(hkey);
    if (krc != HKS_SUCCESS) {
        secure_zero(hkey, sizeof(hkey));
        goto out;
    }

    uint8_t mac_msg[DIJUN_DJTK_DOMAIN_LEN + 108u];
    memcpy(mac_msg, DIJUN_DJTK_DOMAIN_STR, DIJUN_DJTK_DOMAIN_LEN);
    memcpy(mac_msg + DIJUN_DJTK_DOMAIN_LEN, tok_raw, 108u);

    uint8_t expected_mac[32];
    unsigned int expected_len = 0u;
    uint8_t *hm = g_ossl.HMAC(g_ossl.EVP_sha256(), hkey, (int)sizeof(hkey),
                              mac_msg, sizeof(mac_msg), expected_mac, &expected_len);
    secure_zero(hkey, sizeof(hkey));
    secure_zero(mac_msg, sizeof(mac_msg));
    bool mac_ok = (hm != NULL && expected_len == 32u &&
                   ct_memeq(expected_mac, tok_raw + 108u, 32u));
    secure_zero(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        goto out;
    }

    /* Parse op paramSet metadata (caller may only tighten TTL/ATL or assert runtime bindings) */
    struct djtk_auth_param_meta op_meta;
    if (parse_hks_auth_meta(op_ps, op_ps_len, &op_meta) != HKS_SUCCESS ||
        op_meta.has_dup_conflict ||
        op_meta.has_invalid_atl ||
        op_meta.seen_zero_timeout ||
        (op_meta.has_specific_user_id && op_meta.specific_user_id < 0) ||
        (op_meta.has_front_user_id && op_meta.front_user_id < 0)) {
        goto out;
    }

    /* Enforce minimum AuthTrustLevel from sealed .auth ATL (1..4 -> 10000..40000); op may only tighten */
    uint32_t min_atl = 10000u;
    if ((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ATL) != 0u) {
        if (bind.user_auth_type_atl < 1u || bind.user_auth_type_atl > 4u) {
            goto out;
        }
        uint32_t b_atl = bind.user_auth_type_atl * 10000u;
        if (b_atl > min_atl) min_atl = b_atl;
    }
    if (op_meta.has_auth_atl) {
        uint32_t o_atl = op_meta.user_auth_type_atl * 10000u;
        if (o_atl > min_atl) min_atl = o_atl;
    }
    if (auth_trust_level < min_atl) {
        goto out;
    }

    /* Cross-user isolation: bind tok_user_id to sealed bound_user_id and op SPECIFIC/FRONT_USER_ID
     * (critical for ALWAYS_VALID keys including storage_daemon EL2/EL3/EL4 fscrypt keys). */
    if ((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID) != 0u &&
        tok_user_id != bind.bound_user_id) {
        goto out;
    }
    if (op_meta.has_specific_user_id && tok_user_id != op_meta.specific_user_id) {
        goto out;
    }
    if (op_meta.has_front_user_id && tok_user_id != op_meta.front_user_id) {
        goto out;
    }

    /* Bounded monotonic/boottime TTL check strictly from sealed .auth binding */
    uint64_t now_ms = djtk_monotonic_ms_locked();
    if (issued_ms == 0ULL || now_ms < issued_ms) {
        goto out;
    }
    uint64_t elapsed_ms = now_ms - issued_ms;

    uint64_t eff_ttl_ms = DIJUN_DJTK_DEFAULT_TTL_MS;
    if ((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT) != 0u && bind.auth_timeout_s > 0u) {
        uint64_t kt_ms = (uint64_t)bind.auth_timeout_s * 1000ULL;
        eff_ttl_ms = (kt_ms > DIJUN_DJTK_MAX_TTL_MS) ? DIJUN_DJTK_MAX_TTL_MS : kt_ms;
    }
    if (op_meta.has_auth_timeout && op_meta.auth_timeout_s > 0u) {
        uint64_t ot_ms = (uint64_t)op_meta.auth_timeout_s * 1000ULL;
        if (ot_ms > DIJUN_DJTK_MAX_TTL_MS) ot_ms = DIJUN_DJTK_MAX_TTL_MS;
        if (ot_ms < eff_ttl_ms) eff_ttl_ms = ot_ms;
    }
    if (eff_ttl_ms > DIJUN_DJTK_MAX_TTL_MS) eff_ttl_ms = DIJUN_DJTK_MAX_TTL_MS;
    if (elapsed_ms > eff_ttl_ms) {
        goto out;
    }

    /* Enforce secureUid & enrolledId per OHOS HksAuthAccessType contract (from sealed .auth only):
     *   - ALWAYS_VALID (4): survives clear-password (secureUid change) & bio re-enroll (enrolledId change).
     *   - INVALID_CLEAR_PASSWORD (1, without bit 2): checks secureUid; survives bio re-enroll / PIN update.
     *   - INVALID_NEW_BIO_ENROLL (2), (1|2), or unset (0, fail-closed): checks both secureUid & enrolledId
     *     using HksUserAuthType (hks_auth_bit: 1=FP, 2=FACE, 4=PIN). */
    uint32_t eff_access_type = ((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS) != 0u)
                                   ? bind.auth_access_type
                                   : 0u;
    bool check_bind_suid = (eff_access_type != HKS_AUTH_ACCESS_ALWAYS_VALID);
    bool check_bind_enr  = (eff_access_type != HKS_AUTH_ACCESS_ALWAYS_VALID &&
                            eff_access_type != HKS_AUTH_ACCESS_INVALID_CLEAR_PASSWORD);

    if (check_bind_suid && (bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_SECURE_UID) != 0u) {
        if (secure_uid != bind.secure_uid) {
            goto out;
        }
    }
    if (op_meta.has_secure_uid && op_meta.secure_uid != 0ULL) {
        if (secure_uid != op_meta.secure_uid) {
            goto out;
        }
    }

    if (check_bind_enr &&
        (bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_ENROLLED) != 0u && bind.enrolled_cnt > 0u) {
        if (!enrolled_list_matches(bind.enrolled_auth_types, bind.enrolled_ids,
                                   bind.enrolled_cnt, hks_auth_bit, enrolled_id)) {
            goto out;
        }
    }
    if (op_meta.enrolled_cnt > 0u) {
        if (!enrolled_list_matches(op_meta.enrolled_auth_types, op_meta.enrolled_ids,
                                   op_meta.enrolled_cnt, hks_auth_bit, enrolled_id)) {
            goto out;
        }
    }

    /* Challenge match & single-use replay guard */
    if (session_chal != NULL && session_chal_len > 0u) {
        if (session_chal_type == HKS_CHALLENGE_TYPE_CUSTOM && session_chal_len == 8u) {
            if (session_chal_pos > 3u || ch_len < (session_chal_pos + 1u) * 8u ||
                !ct_memeq(tok_raw + 72u + session_chal_pos * 8u, session_chal, 8u)) {
                goto out;
            }
        } else {
            if (ch_len != session_chal_len ||
                !ct_memeq(tok_raw + 72u, session_chal, session_chal_len)) {
                goto out;
            }
        }
        /* Domain-separated replay key binds (token, challenge_type, challenge_pos):
         * - NORMAL (type=0, pos=0): strictly single-use across all sessions.
         * - CUSTOM (type=1, pos=0..3): one combined 32B-challenge token can validly
         *   authenticate up to 4 distinct slice positions (once per pos), while
         *   replaying the same (token, pos) is strictly blocked. */
        uint8_t replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 8u];
        memcpy(replay_msg, "DJTK-REPLAY-V1", 14u);
        memcpy(replay_msg + 14u, tok_raw, DIJUN_DJTK_WIRE_SIZE);
        uint32_t r_type = (session_chal_type == HKS_CHALLENGE_TYPE_CUSTOM && session_chal_len == 8u)
                              ? HKS_CHALLENGE_TYPE_CUSTOM
                              : HKS_CHALLENGE_TYPE_NORMAL;
        uint32_t r_pos  = (r_type == HKS_CHALLENGE_TYPE_CUSTOM) ? session_chal_pos : 0u;
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 0u] = (uint8_t)(r_type & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 1u] = (uint8_t)((r_type >> 8u) & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 2u] = (uint8_t)((r_type >> 16u) & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 3u] = (uint8_t)((r_type >> 24u) & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 4u] = (uint8_t)(r_pos & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 5u] = (uint8_t)((r_pos >> 8u) & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 6u] = (uint8_t)((r_pos >> 16u) & 0xFFu);
        replay_msg[14u + DIJUN_DJTK_WIRE_SIZE + 7u] = (uint8_t)((r_pos >> 24u) & 0xFFu);
        uint8_t tok_digest[32];
        bool replay_ok = (sha256_bytes(replay_msg, sizeof(replay_msg), tok_digest) == 0 &&
                          djtk_replay_check_and_record_locked(tok_digest));
        secure_zero(replay_msg, sizeof(replay_msg));
        secure_zero(tok_digest, sizeof(tok_digest));
        if (!replay_ok) {
            goto out;
        }
    } else {
        /* 1-stage op or INIT with pre-auth token: ONLY allowed when key explicitly opted into
         * HKS_CHALLENGE_TYPE_NONE in hardware-sealed .auth (unspecified defaults to NORMAL). */
        if ((bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE) == 0u ||
            bind.challenge_type != HKS_CHALLENGE_TYPE_NONE) {
            goto out;
        }
    }

    ret = HKS_SUCCESS;
out:
    secure_zero(&bind, sizeof(bind));
    return ret;
}

static int verify_parent_key_front_user_locked(const struct dijun_mthw_hdr *mhdr,
                                               const uint8_t *gen_ps,
                                               uint32_t gen_ps_len,
                                               const uint8_t *auth_token,
                                               uint32_t auth_token_len)
{
    if (!mhdr) return HKS_ERROR_INVALID_ARGUMENT;
    uint32_t req_ua = 0u;
    memcpy(&req_ua, mhdr->reserved, sizeof(req_ua));
    if ((req_ua & 0xFFFFu) != 0u &&
        auth_token && auth_token_len == DIJUN_DJTK_WIRE_SIZE) {
        struct djtk_auth_param_meta op_meta;
        if (parse_hks_auth_meta(gen_ps, gen_ps_len, &op_meta) != HKS_SUCCESS ||
            op_meta.has_dup_conflict) {
            return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
        }
        if (op_meta.has_front_user_id) {
            int32_t tok_uid = (int32_t)djtk_read_le32(auth_token + 8u);
            if (op_meta.front_user_id < 0 || tok_uid != op_meta.front_user_id) {
                return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
            }
            if (op_meta.has_specific_user_id &&
                (op_meta.specific_user_id < 0 || op_meta.specific_user_id != op_meta.front_user_id)) {
                return HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
            }
        }
    }
    return HKS_SUCCESS;
}

static int finalize_key_auth_binding_locked(uint32_t peer_uid,
                                            const uint8_t *ps_raw,
                                            uint32_t ps_len,
                                            uint8_t *resp_payload,
                                            uint32_t resp_len)
{
    if (!resp_payload || resp_len < sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN) {
        return HKS_SUCCESS;
    }
    struct dijun_km_wire_hdr rwh;
    memcpy(&rwh, resp_payload, sizeof(rwh));
    if ((rwh.present_mask & 1u) == 0u || rwh.blob_lens[0] != DIJUN_OUTER_MTHW_FIXED_LEN) {
        return HKS_SUCCESS;
    }
    uint8_t *outer = resp_payload + sizeof(rwh);
    const uint32_t hdr_off = 8u + 10u * (uint32_t)sizeof(struct HksParam);
    struct dijun_mthw_hdr hdr;
    memcpy(&hdr, outer + hdr_off, sizeof(hdr));
    if (hdr.magic != DIJUN_MTHW_MAGIC || hdr.version != DIJUN_MTHW_VERSION ||
        hdr.ct_len != DIJUN_EXT_KEY_REF_LEN) {
        return HKS_SUCCESS;
    }
    uint32_t req_auth = 0u;
    memcpy(&req_auth, hdr.reserved, sizeof(req_auth));
    req_auth &= 0xFFFFu;

    const uint8_t *ext_ref = outer + hdr_off + sizeof(hdr);
    struct djtk_auth_param_meta meta;
    int prc = parse_hks_auth_meta(ps_raw, ps_len, &meta);
    if (prc == HKS_SUCCESS) {
        if (meta.no_auth_required && (meta.has_user_auth_type || meta.has_auth_atl)) {
            delete_external_key_ref_locked(ext_ref);
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if (!meta.no_auth_required && meta.has_user_auth_type &&
            (meta.user_auth_type == 0u || (meta.user_auth_type & ~0xFFFFu) != 0u)) {
            /* Reject zero or upper-16-bit HKS_TAG_USER_AUTH_TYPE (no silent downgrade to no-auth) */
            delete_external_key_ref_locked(ext_ref);
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if (!meta.no_auth_required && meta.has_auth_atl &&
            (meta.has_invalid_atl || meta.user_auth_type_atl < 1u || meta.user_auth_type_atl > 4u)) {
            delete_external_key_ref_locked(ext_ref);
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if ((meta.has_user_auth_type || meta.has_auth_atl) &&
            (meta.has_dup_conflict || meta.has_timeout_dup || meta.has_atl_dup)) {
            delete_external_key_ref_locked(ext_ref);
            return HKS_ERROR_INVALID_ARGUMENT;
        }
    }
    if (req_auth == 0u) {
        return HKS_SUCCESS;
    }
    if (prc != HKS_SUCCESS) {
        delete_external_key_ref_locked(ext_ref);
        return prc;
    }
    if (meta.has_dup_conflict || meta.has_timeout_dup || meta.has_atl_dup ||
        meta.seen_zero_timeout || (meta.has_auth_timeout && meta.auth_timeout_s == 0u) ||
        (meta.has_specific_user_id && meta.specific_user_id < 0) ||
        (meta.has_front_user_id && meta.front_user_id < 0) ||
        (meta.has_specific_user_id && meta.has_front_user_id &&
         meta.specific_user_id != meta.front_user_id) ||
        (meta.has_challenge_type && meta.challenge_type > HKS_CHALLENGE_TYPE_NONE) ||
        (meta.has_challenge_pos && meta.challenge_pos > 3u) ||
        (meta.has_access_type && !djtk_access_type_valid(meta.auth_access_type)) ||
        (meta.has_auth_purpose && (meta.key_auth_purpose == 0u ||
         (hdr.purpose != 0u && (meta.key_auth_purpose & hdr.purpose) != meta.key_auth_purpose)))) {
        delete_external_key_ref_locked(ext_ref);
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    djtk_fill_hdr_reserved_from_meta(hdr.reserved, &meta);
    int wrc = write_key_auth_binding_locked(peer_uid, ext_ref, req_auth, hdr.purpose, &meta);
    if (wrc != HKS_SUCCESS) {
        delete_external_key_ref_locked(ext_ref);
        return wrc;
    }
    memcpy(outer + hdr_off, &hdr, sizeof(hdr));
    return HKS_SUCCESS;
}

static int finalize_upgraded_key_auth_binding_locked(
    uint32_t peer_uid,
    const struct dijun_key_auth_binding_plain *bind,
    uint8_t *resp_payload, uint32_t resp_len)
{
    if (!bind || !resp_payload || resp_len < sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    struct dijun_km_wire_hdr rwh;
    memcpy(&rwh, resp_payload, sizeof(rwh));
    if ((rwh.present_mask & 1u) == 0u || rwh.blob_lens[0] != DIJUN_OUTER_MTHW_FIXED_LEN) {
        return HKS_ERROR_INVALID_KEY_INFO;
    }
    uint8_t *outer = resp_payload + sizeof(rwh);
    const uint32_t hdr_off = 8u + 10u * (uint32_t)sizeof(struct HksParam);
    struct dijun_mthw_hdr hdr;
    memcpy(&hdr, outer + hdr_off, sizeof(hdr));
    if (hdr.magic != DIJUN_MTHW_MAGIC || hdr.version != DIJUN_MTHW_VERSION ||
        hdr.ct_len != DIJUN_EXT_KEY_REF_LEN) {
        return HKS_ERROR_INVALID_KEY_INFO;
    }
    uint16_t req_auth_u16 = 0u;
    memcpy(&req_auth_u16, hdr.reserved, sizeof(req_auth_u16));
    uint32_t req_auth = req_auth_u16;
    if (req_auth == 0u) {
        return HKS_ERROR_INVALID_KEY_INFO;
    }

    struct djtk_auth_param_meta meta;
    memset(&meta, 0, sizeof(meta));
    meta.has_challenge_type = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE) != 0u;
    meta.challenge_type     = bind->challenge_type;
    meta.has_challenge_pos  = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS) != 0u;
    meta.challenge_pos      = bind->challenge_pos;
    meta.has_auth_timeout   = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_TIMEOUT) != 0u;
    meta.auth_timeout_s     = bind->auth_timeout_s;
    meta.has_access_type    = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_ACCESS) != 0u;
    meta.auth_access_type   = bind->auth_access_type;
    meta.has_auth_purpose   = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE) != 0u;
    meta.key_auth_purpose   = bind->key_auth_purpose;
    meta.has_secure_uid       = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_SECURE_UID) != 0u;
    meta.secure_uid           = bind->secure_uid;
    meta.has_auth_atl         = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_ATL) != 0u;
    meta.user_auth_type_atl   = bind->user_auth_type_atl;
    meta.has_specific_user_id = (bind->flags & DIJUN_MTHW_AUTH_FLAG_HAS_USER_ID) != 0u;
    meta.specific_user_id     = bind->bound_user_id;
    meta.enrolled_cnt         = bind->enrolled_cnt;
    for (uint32_t i = 0u; i < bind->enrolled_cnt && i < DIJUN_KEY_AUTH_MAX_ENROLLED; ++i) {
        meta.enrolled_auth_types[i] = bind->enrolled_auth_types[i];
        meta.enrolled_ids[i]        = bind->enrolled_ids[i];
    }

    const uint8_t *new_ext_ref = outer + hdr_off + sizeof(hdr);
    uint32_t eff_kp = (bind->key_purpose != 0u) ? bind->key_purpose : hdr.purpose;
    int wrc = write_key_auth_binding_locked(peer_uid, new_ext_ref, req_auth, eff_kp, &meta);
    if (wrc != HKS_SUCCESS) {
        delete_external_key_ref_locked(new_ext_ref);
        return wrc;
    }
    djtk_fill_hdr_reserved_from_meta(hdr.reserved, &meta);
    memcpy(outer + hdr_off, &hdr, sizeof(hdr));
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
        const OSSL_CIPHER *cip = select_aes_cipher(HKS_MODE_GCM, key_size);
        if (!cip) return HKS_ERROR_NOT_SUPPORTED;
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

    const OSSL_CIPHER *cip = select_aes_cipher(block_mode, key_size);
    if (!cip) return HKS_ERROR_NOT_SUPPORTED;
    switch (block_mode) {
    case HKS_MODE_ECB:
        break;
    case HKS_MODE_CTR:
    case 0u:
    case HKS_MODE_CBC:
        if (!iv || iv_len != 16u) return HKS_ERROR_INVALID_ARGUMENT;
        break;
    default:
        return HKS_ERROR_NOT_SUPPORTED;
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

static OSSL_PKEY *generate_ed25519_pkey(void)
{
    if (g_ossl.nid_ed25519 <= 0 || !g_ossl.RAND_bytes || !g_ossl.EVP_PKEY_new_raw_private_key) {
        return NULL;
    }
    uint8_t seed[32];
    if (g_ossl.RAND_bytes(seed, sizeof(seed)) != 1) {
        secure_zero(seed, sizeof(seed));
        return NULL;
    }
    OSSL_PKEY *pk = g_ossl.EVP_PKEY_new_raw_private_key(g_ossl.nid_ed25519, NULL, seed, sizeof(seed));
    secure_zero(seed, sizeof(seed));
    return pk;
}

static OSSL_PKEY *generate_x25519_pkey(void)
{
    if (g_ossl.nid_x25519 <= 0 || !g_ossl.RAND_bytes || !g_ossl.EVP_PKEY_new_raw_private_key) {
        return NULL;
    }
    uint8_t seed[32];
    if (g_ossl.RAND_bytes(seed, sizeof(seed)) != 1) {
        secure_zero(seed, sizeof(seed));
        return NULL;
    }
    OSSL_PKEY *pk = g_ossl.EVP_PKEY_new_raw_private_key(g_ossl.nid_x25519, NULL, seed, sizeof(seed));
    secure_zero(seed, sizeof(seed));
    return pk;
}

static bool parse_der_tlv(const uint8_t *buf, uint32_t len, uint32_t *pos,
                          uint8_t *out_tag, const uint8_t **out_val, uint32_t *out_vlen)
{
    if (!buf || !pos || !out_tag || !out_val || !out_vlen) return false;
    uint32_t p = *pos;
    if (p + 2u > len) return false;
    uint8_t tag = buf[p++];
    uint8_t b1 = buf[p++];
    uint32_t vlen = 0u;
    if ((b1 & 0x80u) == 0u) {
        vlen = b1;
    } else {
        uint32_t nbytes = b1 & 0x7Fu;
        if (nbytes == 0u || nbytes > 2u || p + nbytes > len) return false;
        if (buf[p] == 0u) return false; /* reject non-minimal DER length */
        for (uint32_t i = 0u; i < nbytes; ++i) {
            vlen = (vlen << 8u) | buf[p++];
        }
        if (vlen < 0x80u) return false; /* reject non-minimal DER length */
    }
    if ((uint64_t)p + (uint64_t)vlen > (uint64_t)len) return false;
    *out_tag = tag;
    *out_val = buf + p;
    *out_vlen = vlen;
    *pos = p + vlen;
    return true;
}

/* Strict RFC 8410 Ed25519 / X25519 PrivateKeyInfo (v0) & OneAsymmetricKey (v1) DER decoder.
 * Required because BoringSSL d2i_AutoPrivateKey rejects PKCS#8 v1 ([1] publicKey),
 * and ensures embedded v1 publicKey is verified identically on BoringSSL & OpenSSL 3/4. */
static OSSL_PKEY *decode_curve25519_pkcs8_der(uint32_t alg, const uint8_t *der, uint32_t der_len,
                                              bool *out_matched_oid)
{
    static const uint8_t k_ed25519_oid[3] = { 0x2bu, 0x65u, 0x70u };
    static const uint8_t k_x25519_oid[3]  = { 0x2bu, 0x65u, 0x6eu };
    const uint8_t *want_oid = (alg == HKS_ALG_X25519) ? k_x25519_oid : k_ed25519_oid;
    int target_nid = (alg == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
    if (out_matched_oid) *out_matched_oid = false;
    if (target_nid <= 0 || !der || der_len < 16u || der[0] != 0x30u) return NULL;

    uint32_t outer_pos = 0u;
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0u;
    if (!parse_der_tlv(der, der_len, &outer_pos, &tag, &seq, &seq_len) ||
        tag != 0x30u || outer_pos != der_len) {
        return NULL;
    }

    uint32_t spos = 0u;
    const uint8_t *val = NULL;
    uint32_t vlen = 0u;
    if (!parse_der_tlv(seq, seq_len, &spos, &tag, &val, &vlen) ||
        tag != 0x02u || vlen != 1u || (val[0] != 0u && val[0] != 1u)) {
        return NULL;
    }
    uint8_t ver = val[0];

    const uint8_t *alg_seq = NULL;
    uint32_t alg_len = 0u;
    if (!parse_der_tlv(seq, seq_len, &spos, &tag, &alg_seq, &alg_len) || tag != 0x30u) {
        return NULL;
    }
    uint32_t apos = 0u;
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0u;
    if (!parse_der_tlv(alg_seq, alg_len, &apos, &tag, &oid, &oid_len) ||
        tag != 0x06u || oid_len != 3u ||
        memcmp(oid, want_oid, 3u) != 0) {
        return NULL;
    }
    if (out_matched_oid) *out_matched_oid = true;
    /* RFC 8410 Section 3: AlgorithmIdentifier parameters MUST be absent for Curve25519 */
    if (apos != alg_len) return NULL;

    const uint8_t *priv_oct = NULL;
    uint32_t priv_oct_len = 0u;
    if (!parse_der_tlv(seq, seq_len, &spos, &tag, &priv_oct, &priv_oct_len) || tag != 0x04u) {
        return NULL;
    }
    uint32_t ppos = 0u;
    const uint8_t *seed = NULL;
    uint32_t seed_len = 0u;
    if (!parse_der_tlv(priv_oct, priv_oct_len, &ppos, &tag, &seed, &seed_len) ||
        tag != 0x04u || seed_len != 32u || ppos != priv_oct_len) {
        return NULL;
    }

    if (spos < seq_len && seq[spos] == 0xA0u) {
        if (!parse_der_tlv(seq, seq_len, &spos, &tag, &val, &vlen)) return NULL;
    }

    const uint8_t *emb_pub = NULL;
    if (ver == 1u && spos < seq_len && (seq[spos] == 0x81u || seq[spos] == 0xA1u)) {
        if (!parse_der_tlv(seq, seq_len, &spos, &tag, &val, &vlen)) return NULL;
        if (tag == 0x81u) {
            if (vlen != 33u || val[0] != 0x00u) return NULL;
            emb_pub = val + 1u;
        } else {
            uint32_t bpos = 0u;
            uint8_t btag = 0u;
            const uint8_t *bval = NULL;
            uint32_t bvlen = 0u;
            if (!parse_der_tlv(val, vlen, &bpos, &btag, &bval, &bvlen) ||
                btag != 0x03u || bvlen != 33u || bval[0] != 0x00u || bpos != vlen) {
                return NULL;
            }
            emb_pub = bval + 1u;
        }
    }
    if (spos != seq_len) return NULL;

    OSSL_PKEY *pk = g_ossl.EVP_PKEY_new_raw_private_key(target_nid, NULL, seed, 32u);
    if (!pk) return NULL;
    if (emb_pub) {
        uint8_t derived_pub[32];
        size_t dplen = sizeof(derived_pub);
        bool match = (g_ossl.EVP_PKEY_get_raw_public_key(pk, derived_pub, &dplen) == 1) &&
                     (dplen == 32u) && (memcmp(derived_pub, emb_pub, 32u) == 0);
        secure_zero(derived_pub, sizeof(derived_pub));
        if (!match) {
            g_ossl.EVP_PKEY_free(pk);
            return NULL;
        }
    }
    return pk;
}

static OSSL_PKEY *decode_private_pkey(uint32_t alg, const uint8_t *der, uint32_t der_len)
{
    if (!der || der_len == 0u) return NULL;
    if (alg == HKS_ALG_ED25519 || alg == HKS_ALG_X25519) {
        int nid = (alg == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
        if (nid <= 0) return NULL;
        /* 1. Raw 32-byte private key (also our sealed .mthw secret format) */
        if (der_len == 32u) {
            return g_ossl.EVP_PKEY_new_raw_private_key(nid, NULL, der, 32u);
        }
        /* 2. OpenHarmony HksKeyMaterial25519 (20B hdr + [32B pub] + 32B priv) */
        if (der_len >= sizeof(struct HksKeyMaterial25519)) {
            struct HksKeyMaterial25519 hdr;
            memcpy(&hdr, der, sizeof(hdr));
            if (hdr.keyAlg == alg) {
                if ((hdr.keySize != 256u && hdr.keySize != 0u) ||
                    hdr.priKeySize != 32u ||
                    (hdr.pubKeySize != 0u && hdr.pubKeySize != 32u) ||
                    (uint64_t)sizeof(hdr) + (uint64_t)hdr.pubKeySize + (uint64_t)hdr.priKeySize != (uint64_t)der_len) {
                    return NULL;
                }
                const uint8_t *priv_raw = der + sizeof(hdr) + hdr.pubKeySize;
                OSSL_PKEY *pk = g_ossl.EVP_PKEY_new_raw_private_key(nid, NULL, priv_raw, 32u);
                if (!pk) return NULL;
                if (hdr.pubKeySize == 32u) {
                    const uint8_t *pub_raw = der + sizeof(hdr);
                    bool all_zero = true;
                    for (size_t i = 0; i < 32u; ++i) {
                        if (pub_raw[i] != 0u) { all_zero = false; break; }
                    }
                    if (!all_zero) {
                        uint8_t derived_pub[32];
                        size_t dplen = sizeof(derived_pub);
                        if (g_ossl.EVP_PKEY_get_raw_public_key(pk, derived_pub, &dplen) != 1 ||
                            dplen != 32u || memcmp(derived_pub, pub_raw, 32u) != 0) {
                            secure_zero(derived_pub, sizeof(derived_pub));
                            g_ossl.EVP_PKEY_free(pk);
                            return NULL;
                        }
                        secure_zero(derived_pub, sizeof(derived_pub));
                    }
                }
                return pk;
            }
        }
        /* 3. Strict RFC 8410 PKCS#8 v0/v1 (OneAsymmetricKey) DER parser (BoringSSL + OpenSSL 3/4) */
        bool matched_oid = false;
        OSSL_PKEY *pk = decode_curve25519_pkcs8_der(alg, der, der_len, &matched_oid);
        if (pk || matched_oid) return pk;
        /* 4. Fallback to d2i_AutoPrivateKey (reject wrong key type and trailing bytes) */
        const uint8_t *p = der;
        pk = g_ossl.d2i_AutoPrivateKey(NULL, &p, (long)der_len);
        if (pk) {
            if (p != der + der_len || g_ossl.EVP_PKEY_base_id(pk) != nid) {
                g_ossl.EVP_PKEY_free(pk);
                return NULL;
            }
            return pk;
        }
        return NULL;
    }
    int pkey_type = (alg == HKS_ALG_RSA) ? OSSL_EVP_PKEY_RSA : OSSL_EVP_PKEY_EC;
    const uint8_t *p = der;
    OSSL_PKEY *pk = g_ossl.d2i_PrivateKey(pkey_type, NULL, &p, (long)der_len);
    if (pk) {
        if (p != der + der_len) {
            g_ossl.EVP_PKEY_free(pk);
            return NULL;
        }
        return pk;
    }
    if (der_len < sizeof(struct HksKeyMaterialPub)) return NULL;
    struct HksKeyMaterialPub hdr;
    memcpy(&hdr, der, sizeof(hdr));
    uint64_t expected = (uint64_t)sizeof(hdr) + (uint64_t)hdr.nOrXSize + (uint64_t)hdr.eOrYSize + (uint64_t)hdr.dOrZSize;
    if (hdr.nOrXSize == 0u || hdr.eOrYSize == 0u || hdr.dOrZSize == 0u || expected != (uint64_t)der_len) {
        return NULL;
    }
    if (alg == HKS_ALG_RSA && hdr.keyAlg != HKS_ALG_RSA) return NULL;
    if ((alg == HKS_ALG_ECC || alg == HKS_ALG_ECDH) &&
        hdr.keyAlg != HKS_ALG_ECC && hdr.keyAlg != HKS_ALG_ECDH) {
        return NULL;
    }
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
        int nid = ecc_curve_nid_for_bits(hdr.keySize);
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

static OSSL_PKEY *decode_public_pkey_for_alg(uint32_t alg_hint, const uint8_t *der, uint32_t der_len)
{
    if (!der || der_len == 0u) return NULL;
    const uint8_t *p = der;
    OSSL_PKEY *pk = g_ossl.d2i_PUBKEY(NULL, &p, (long)der_len);
    if (pk) {
        if (p != der + der_len) {
            g_ossl.EVP_PKEY_free(pk);
            return NULL;
        }
        if (alg_hint == HKS_ALG_ED25519 || alg_hint == HKS_ALG_X25519) {
            int nid = (alg_hint == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
            if (nid <= 0 || g_ossl.EVP_PKEY_base_id(pk) != nid) {
                g_ossl.EVP_PKEY_free(pk);
                return NULL;
            }
        } else if (alg_hint == HKS_ALG_RSA) {
            if (g_ossl.EVP_PKEY_base_id(pk) != OSSL_EVP_PKEY_RSA) {
                g_ossl.EVP_PKEY_free(pk);
                return NULL;
            }
        } else if (alg_hint == HKS_ALG_ECC || alg_hint == HKS_ALG_ECDH) {
            if (g_ossl.EVP_PKEY_base_id(pk) != OSSL_EVP_PKEY_EC) {
                g_ossl.EVP_PKEY_free(pk);
                return NULL;
            }
        }
        return pk;
    }
    if ((alg_hint == HKS_ALG_ED25519 || alg_hint == HKS_ALG_X25519 || alg_hint == 0u) &&
        der_len >= sizeof(struct HksKeyMaterial25519)) {
        struct HksKeyMaterial25519 hdr25519;
        memcpy(&hdr25519, der, sizeof(hdr25519));
        if ((hdr25519.keyAlg == HKS_ALG_ED25519 || hdr25519.keyAlg == HKS_ALG_X25519) &&
            (alg_hint == 0u || alg_hint == hdr25519.keyAlg)) {
            int nid = (hdr25519.keyAlg == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
            if (nid <= 0 ||
                (hdr25519.keySize != 256u && hdr25519.keySize != 0u) ||
                hdr25519.pubKeySize != 32u ||
                hdr25519.priKeySize != 0u ||
                (uint64_t)sizeof(hdr25519) + (uint64_t)hdr25519.pubKeySize != (uint64_t)der_len) {
                return NULL;
            }
            return g_ossl.EVP_PKEY_new_raw_public_key(nid, NULL, der + sizeof(hdr25519), 32u);
        }
    }
    if (alg_hint == HKS_ALG_ED25519 || alg_hint == HKS_ALG_X25519) {
        int nid = (alg_hint == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
        if (der_len == 32u && nid > 0) {
            return g_ossl.EVP_PKEY_new_raw_public_key(nid, NULL, der, 32u);
        }
        return NULL;
    }
    /* Support uncompressed raw EC point 0x04 || X || Y for ECC/ECDH (P-224/256/384/521) */
    if ((alg_hint == HKS_ALG_ECC || alg_hint == HKS_ALG_ECDH || alg_hint == 0u) &&
        der[0] == 0x04u &&
        (der_len == 57u || der_len == 65u || der_len == 97u || der_len == 133u)) {
        uint32_t bits = (der_len == 57u) ? 224u : (der_len == 65u) ? 256u : (der_len == 97u) ? 384u : 521u;
        uint32_t clen = (der_len - 1u) / 2u;
        int nid = ecc_curve_nid_for_bits(bits);
        if (nid > 0) {
            OSSL_BIGNUM *bx = g_ossl.BN_bin2bn(der + 1u, (int)clen, NULL);
            OSSL_BIGNUM *by = g_ossl.BN_bin2bn(der + 1u + clen, (int)clen, NULL);
            OSSL_EC_KEY *ec = g_ossl.EC_KEY_new_by_curve_name(nid);
            int set_ok = (bx && by && ec) ? g_ossl.EC_KEY_set_public_key_affine_coordinates(ec, bx, by) : 0;
            if (bx) g_ossl.BN_free(bx);
            if (by) g_ossl.BN_free(by);
            if (set_ok == 1) {
                pk = g_ossl.EVP_PKEY_new();
                if (pk && g_ossl.EVP_PKEY_set1_EC_KEY(pk, ec) == 1) {
                    g_ossl.EC_KEY_free(ec);
                    return pk;
                }
                if (pk) g_ossl.EVP_PKEY_free(pk);
            }
            if (ec) g_ossl.EC_KEY_free(ec);
        }
    }
    if (der_len < sizeof(struct HksKeyMaterialPub)) return NULL;
    struct HksKeyMaterialPub hdr;
    memcpy(&hdr, der, sizeof(hdr));
    uint64_t expected = (uint64_t)sizeof(hdr) + (uint64_t)hdr.nOrXSize + (uint64_t)hdr.eOrYSize;
    if (hdr.nOrXSize == 0u || hdr.eOrYSize == 0u || hdr.dOrZSize != 0u || expected != (uint64_t)der_len) {
        return NULL;
    }
    if (alg_hint == HKS_ALG_RSA && hdr.keyAlg != HKS_ALG_RSA) return NULL;
    if ((alg_hint == HKS_ALG_ECC || alg_hint == HKS_ALG_ECDH) &&
        hdr.keyAlg != HKS_ALG_ECC && hdr.keyAlg != HKS_ALG_ECDH) {
        return NULL;
    }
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
        int nid = ecc_curve_nid_for_bits(hdr.keySize);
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

static OSSL_PKEY *decode_public_pkey(const uint8_t *der, uint32_t der_len)
{
    return decode_public_pkey_for_alg(0u, der, der_len);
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
    if (alg == HKS_ALG_ED25519 || alg == HKS_ALG_X25519) {
        int nid = (alg == HKS_ALG_X25519) ? g_ossl.nid_x25519 : g_ossl.nid_ed25519;
        uint32_t total = (uint32_t)sizeof(struct HksKeyMaterial25519) + 32u;
        if (total > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        if (nid <= 0 || g_ossl.EVP_PKEY_base_id(pkey) != nid) {
            return HKS_ERROR_INVALID_PUBLIC_KEY;
        }
        size_t raw_len = 32u;
        if (g_ossl.EVP_PKEY_get_raw_public_key(pkey, out + sizeof(struct HksKeyMaterial25519), &raw_len) != 1 ||
            raw_len != 32u) {
            return HKS_ERROR_INVALID_PUBLIC_KEY;
        }
        struct HksKeyMaterial25519 hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.keyAlg     = alg;
        hdr.keySize    = 256u;
        hdr.pubKeySize = 32u;
        hdr.priKeySize = 0u;
        hdr.reserved   = 0u;
        memcpy(out, &hdr, sizeof(hdr));
        *out_len = total;
        return HKS_SUCCESS;
    }
    return HKS_ERROR_NOT_SUPPORTED;
}

static bool map_hks_digest_to_km3(uint32_t digest, int32_t *out_km3_digest)
{
    if (!out_km3_digest) return false;
    switch (digest) {
    case HKS_DIGEST_SHA1:   *out_km3_digest = KM3_DIGEST_SHA1; return true;
    case HKS_DIGEST_SHA224: *out_km3_digest = KM3_DIGEST_SHA_2_224; return true;
    case HKS_DIGEST_SHA256: *out_km3_digest = KM3_DIGEST_SHA_2_256; return true;
    case HKS_DIGEST_SHA384: *out_km3_digest = KM3_DIGEST_SHA_2_384; return true;
    case HKS_DIGEST_SHA512: *out_km3_digest = KM3_DIGEST_SHA_2_512; return true;
    case HKS_DIGEST_NONE:   *out_km3_digest = KM3_DIGEST_SHA_2_256; return true;
    default:                return false;
    }
}

static int km3_generate_asym_hw_locked(uint32_t alg,
                                       uint32_t key_size,
                                       uint32_t purpose,
                                       const uint8_t *challenge, uint32_t challenge_len,
                                       const uint8_t *app_id, uint32_t app_id_len,
                                       uint32_t min_attest_certs,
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
    km_inflight_set_stage(DIJUN_KM_STAGE_ASYM_GEN);
    int32_t rc = km3_generate_key(kp, kcnt, NULL, 0, NULL, 0, NULL, 0, out_res);
    if (rc != 0 || !out_res->key_blob || out_res->key_blob_len == 0u ||
        out_res->cert_count == 0u || !out_res->certs || !out_res->certs[0].der) {
        sec_diag_log_km_err_detail("KM3_ASYM_GEN", "km3_fail", rc, 0u, alg, 0u, purpose,
                                   0u, challenge_len, 0, 0, NULL, 0u);
        km3_free_key_result(out_res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint32_t req_certs = (min_attest_certs > 0u) ? min_attest_certs : 4u;
    if (challenge && challenge_len > 0u && out_res->cert_count < req_certs) {
        sec_diag_log_km_err_detail("KM3_ASYM_ATTEST", "cert_count_insufficient", HKS_ERROR_HARDWARE_FAILURE,
                                   0u, alg, 0u, purpose, 0u, out_res->cert_count, 0, 0, NULL, 0u);
        if (out_res->key_blob && out_res->key_blob_len > 0u) {
            km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
            (void)km3_delete_key(out_res->key_blob, out_res->key_blob_len);
        }
        km3_free_key_result(out_res);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    int srx = extract_spki_from_x509_der(out_res->certs[0].der, out_res->certs[0].der_len,
                                         out_spki, spki_cap, out_spki_len);
    if (srx != HKS_SUCCESS) {
        if (out_res->key_blob && out_res->key_blob_len > 0u) {
            km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
            (void)km3_delete_key(out_res->key_blob, out_res->key_blob_len);
        }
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

/* Verified against HarmonyOS 7.0 libdevice_cert_mgr_service.z.so:
 *   HandleAnonymousAttestRemoteRequest (0x92dd8..0x92dec): 1 <= total <= 8192
 *   ParseAppIdAndCert (0x945d4..0x94814 / 0x96200..0x96464):
 *     [u32 appId_len (1..512)][appId][0..3 zero pad4][u32 cert_size (1..8192)][certChain]
 *   CertChainParser::Parse(certBlob, 3) (0x83284 -> 0x8339c):
 *     [u32 3][u32 len0][der0][pad4][u32 len1][der1][pad4][u32 len2][der2][pad4]
 *     with 1 <= len_i <= 8192 and strict off == cert_size.
 * Never forges Huawei G2/CA certificates; packs real MiTEE KeyMint V3 certs[0..2].
 */
#define DIJUN_DCM_ANON_MAX_APPID_LEN 512u
#define DIJUN_DCM_ANON_MAX_CERT_LEN  8192u
#define DIJUN_DCM_ANON_MAX_TOTAL_LEN 8192u
#define DIJUN_DCM_ANON_CERT_COUNT    3u

static int compute_attest_cache_hash(const uint8_t *chal, uint32_t chal_len,
                                     const uint8_t *app_id, uint32_t app_id_len,
                                     uint8_t out32[32])
{
    if (!chal || chal_len == 0u || !out32) return -1;
    /* Preserve legacy SHA256(challenge) when app_id is absent for existing .mthw compatibility;
     * bind both challenge and app_id via domain-separated SHA-256 whenever app_id is present so
     * distinct app_ids sharing a challenge never reuse a stale hardware certificate. */
    if (!app_id || app_id_len == 0u) {
        return sha256_bytes(chal, chal_len, out32);
    }
    if (!g_ossl.EVP_MD_CTX_new || !g_ossl.EVP_sha256) return -1;
    OSSL_MD_CTX *ctx = g_ossl.EVP_MD_CTX_new();
    if (!ctx) return -1;
    static const uint8_t kDomain[8] = { 'D', 'J', 'A', 'T', 'v', '2', 0, 0 };
    unsigned int olen = 0u;
    int ok = (g_ossl.EVP_DigestInit_ex(ctx, g_ossl.EVP_sha256(), NULL) == 1) &&
             (g_ossl.EVP_DigestUpdate(ctx, kDomain, sizeof(kDomain)) == 1) &&
             (g_ossl.EVP_DigestUpdate(ctx, &chal_len, sizeof(chal_len)) == 1) &&
             (g_ossl.EVP_DigestUpdate(ctx, chal, chal_len) == 1) &&
             (g_ossl.EVP_DigestUpdate(ctx, &app_id_len, sizeof(app_id_len)) == 1) &&
             (g_ossl.EVP_DigestUpdate(ctx, app_id, app_id_len) == 1) &&
             (g_ossl.EVP_DigestFinal_ex(ctx, out32, &olen) == 1) &&
             (olen == 32u);
    g_ossl.EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int pack_anon_attest_dcm_blob(const uint8_t *app_id, uint32_t app_id_len,
                                     const uint8_t *const *cert_ders,
                                     const uint32_t *cert_lens,
                                     uint32_t cert_count,
                                     uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!out || !out_len) return HKS_ERROR_NULL_POINTER;
    if (!app_id || app_id_len == 0u || app_id_len > DIJUN_DCM_ANON_MAX_APPID_LEN) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (!cert_ders || !cert_lens || cert_count < DIJUN_DCM_ANON_CERT_COUNT) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    uint64_t inner_size = 4ULL; /* [u32 3] */
    for (uint32_t i = 0u; i < DIJUN_DCM_ANON_CERT_COUNT; ++i) {
        if (!cert_ders[i] || cert_lens[i] == 0u || cert_lens[i] > DIJUN_DCM_ANON_MAX_CERT_LEN) {
            return HKS_ERROR_HARDWARE_FAILURE;
        }
        uint64_t aligned_c = ((uint64_t)cert_lens[i] + 3ULL) & ~3ULL;
        inner_size += 4ULL + aligned_c;
    }
    if (inner_size == 0ULL || inner_size > (uint64_t)DIJUN_DCM_ANON_MAX_CERT_LEN) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    uint32_t aligned_app = (app_id_len + 3u) & ~3u;
    uint64_t total = 4ULL + (uint64_t)aligned_app + 4ULL + inner_size;
    if (total > (uint64_t)DIJUN_DCM_ANON_MAX_TOTAL_LEN) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    if (total > (uint64_t)cap) {
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }

    uint32_t pos = 0u;
    memcpy(out + pos, &app_id_len, 4u);
    pos += 4u;
    memset(out + pos, 0, aligned_app);
    memcpy(out + pos, app_id, app_id_len);
    pos += aligned_app;

    uint32_t cert_size = (uint32_t)inner_size;
    memcpy(out + pos, &cert_size, 4u);
    pos += 4u;

    uint32_t inner_start = pos;
    uint32_t ccnt = DIJUN_DCM_ANON_CERT_COUNT;
    memcpy(out + pos, &ccnt, 4u);
    pos += 4u;
    for (uint32_t i = 0u; i < DIJUN_DCM_ANON_CERT_COUNT; ++i) {
        uint32_t clen = cert_lens[i];
        uint32_t aligned_c = (clen + 3u) & ~3u;
        memcpy(out + pos, &clen, 4u);
        pos += 4u;
        memset(out + pos, 0, aligned_c);
        memcpy(out + pos, cert_ders[i], clen);
        pos += aligned_c;
    }
    if ((pos - inner_start) != cert_size || (uint64_t)pos != total) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    *out_len = pos;
    return HKS_SUCCESS;
}

static int extract_3certs_from_km3_blob(const uint8_t *certs_blob, uint32_t certs_blob_len,
                                        const uint8_t *out_ders[DIJUN_DCM_ANON_CERT_COUNT],
                                        uint32_t out_lens[DIJUN_DCM_ANON_CERT_COUNT])
{
    if (!certs_blob || certs_blob_len < 16u || !out_ders || !out_lens) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint32_t count = 0u;
    memcpy(&count, certs_blob, 4u);
    if (count < DIJUN_DCM_ANON_CERT_COUNT) {
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint64_t pos = 4ULL;
    for (uint32_t i = 0u; i < DIJUN_DCM_ANON_CERT_COUNT; ++i) {
        if (pos + 4ULL > (uint64_t)certs_blob_len) {
            return HKS_ERROR_HARDWARE_FAILURE;
        }
        uint32_t clen = 0u;
        memcpy(&clen, certs_blob + pos, 4u);
        pos += 4ULL;
        if (clen == 0u || clen > DIJUN_DCM_ANON_MAX_CERT_LEN) {
            return HKS_ERROR_HARDWARE_FAILURE;
        }
        uint64_t aligned_c = ((uint64_t)clen + 3ULL) & ~3ULL;
        if (pos + aligned_c > (uint64_t)certs_blob_len) {
            return HKS_ERROR_HARDWARE_FAILURE;
        }
        out_ders[i] = certs_blob + pos;
        out_lens[i] = clen;
        pos += aligned_c;
    }
    return HKS_SUCCESS;
}

static int km3_direct_sign_locked(const uint8_t *km3_blob, uint32_t km3_len,
                                  uint32_t alg, uint32_t digest, uint32_t padding,
                                  bool has_mgf_digest, uint32_t mgf_digest,
                                  bool has_pss_salt_type, uint32_t pss_salt_type,
                                  const uint8_t *msg, uint32_t msg_len,
                                  uint8_t *out_sig, uint32_t out_cap, uint32_t *out_sig_len)
{
    int32_t km3_dig = 0;
    if (!map_hks_digest_to_km3(digest, &km3_dig)) {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    struct km3_key_param sp[4];
    uint32_t scnt = 0;
    sp[scnt++] = km3_param_i32(KM3_TAG_DIGEST, km3_dig);
    if (alg == HKS_ALG_RSA) {
        int32_t pad = 0;
        switch (padding) {
        case HKS_PADDING_PKCS1_V1_5:
            pad = KM3_PAD_RSA_PKCS1_SIGN;
            break;
        case HKS_PADDING_PSS:
            pad = KM3_PAD_RSA_PSS;
            break;
        default:
            /* Fail-Closed: HKS_PADDING_NONE and invalid RSA sign paddings never fall back to PKCS1. */
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (has_pss_salt_type) {
            /* KeyMint V3 RSA-PSS enforces saltLen == digestLen; reject non-PSS or explicit SALTLEN_MAX/unknown. */
            if (padding != HKS_PADDING_PSS || pss_salt_type != HKS_RSA_PSS_SALTLEN_DIGEST) {
                return HKS_ERROR_NOT_SUPPORTED;
            }
        }
        if (has_mgf_digest) {
            int32_t km3_mgf = 0;
            if (padding != HKS_PADDING_PSS || mgf_digest == HKS_DIGEST_NONE ||
                !map_hks_digest_to_km3(mgf_digest, &km3_mgf) || km3_mgf != km3_dig) {
                return HKS_ERROR_NOT_SUPPORTED;
            }
        }
        sp[scnt++] = km3_param_i32(KM3_TAG_PADDING, pad);
    } else if (has_pss_salt_type || has_mgf_digest) {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    km3_op_t *op = NULL;
    km_inflight_set_stage(DIJUN_KM_STAGE_SIGN_BEGIN);
    int32_t rc = km3_begin(KM3_PURPOSE_SIGN, km3_blob, km3_len, sp, scnt, NULL, &op, NULL, NULL, NULL);
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint32_t sent = 0;
    while (msg_len - sent > 8192u) {
        uint8_t *uout = NULL;
        uint32_t ulen = 0;
        km_inflight_set_stage(DIJUN_KM_STAGE_SIGN_UPDATE);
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
    km_inflight_set_stage(DIJUN_KM_STAGE_SIGN_FINISH);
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
                                         bool has_mgf_digest, uint32_t mgf_digest,
                                         bool has_pss_salt_type,
                                         const uint8_t *in, uint32_t in_len,
                                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (has_pss_salt_type) {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    struct km3_key_param dp[4];
    uint32_t dcnt = 0;
    switch (padding) {
    case HKS_PADDING_OAEP: {
        int32_t km3_dig = 0;
        if (!map_hks_digest_to_km3(digest, &km3_dig)) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        int32_t km3_mgf = KM3_DIGEST_SHA_2_256;
        if (has_mgf_digest) {
            if (mgf_digest == HKS_DIGEST_SHA1) {
                km3_mgf = KM3_DIGEST_SHA1;
            } else if (mgf_digest == HKS_DIGEST_SHA256) {
                km3_mgf = KM3_DIGEST_SHA_2_256;
            } else {
                /* DIRECT_KM3 keys only authorize MGF1 SHA1/SHA256; never silently ignore other digests. */
                return HKS_ERROR_NOT_SUPPORTED;
            }
        } else {
            if (km3_dig == KM3_DIGEST_SHA1) {
                km3_mgf = KM3_DIGEST_SHA1;
            } else if (km3_dig == KM3_DIGEST_SHA_2_256) {
                km3_mgf = KM3_DIGEST_SHA_2_256;
            } else {
                return HKS_ERROR_NOT_SUPPORTED;
            }
        }
        dp[dcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_OAEP);
        dp[dcnt++] = km3_param_i32(KM3_TAG_DIGEST, km3_dig);
        dp[dcnt++] = km3_param_i32(KM3_TAG_RSA_OAEP_MGF_DIGEST, km3_mgf);
        break;
    }
    case HKS_PADDING_PKCS1_V1_5:
        if (has_mgf_digest) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        dp[dcnt++] = km3_param_i32(KM3_TAG_PADDING, KM3_PAD_RSA_PKCS1_ENCRYPT);
        break;
    default:
        /* Fail-Closed: DIRECT_KM3 RSA keys do not authorize PAD_NONE/PSS/PKCS5/PKCS7; never fall into PKCS1. */
        return HKS_ERROR_NOT_SUPPORTED;
    }

    int hrc = ensure_hw_ready_locked();
    if (hrc != HKS_SUCCESS) return hrc;

    km3_op_t *op = NULL;
    km_inflight_set_stage(DIJUN_KM_STAGE_DEC_BEGIN);
    int32_t rc = km3_begin(KM3_PURPOSE_DECRYPT, km3_blob, km3_len, dp, dcnt, NULL, &op, NULL, NULL, NULL);
    if (rc != 0 || !op) {
        if (op) km3_op_abort(op);
        return HKS_ERROR_HARDWARE_FAILURE;
    }
    uint8_t *pt = NULL;
    uint32_t plen = 0;
    km_inflight_set_stage(DIJUN_KM_STAGE_DEC_FINISH);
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
                               bool has_mgf_digest, uint32_t mgf_digest,
                               bool has_pss_salt_type, uint32_t pss_salt_type,
                               const uint8_t *priv_der, uint32_t priv_len,
                               const uint8_t *pub_der, uint32_t pub_len,
                               const uint8_t *msg, uint32_t msg_len,
                               uint8_t *sig_io, uint32_t sig_cap_or_len, uint32_t *out_sig_len)
{
    if (alg == HKS_ALG_ED25519) {
        if (has_mgf_digest || has_pss_salt_type) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (digest != HKS_DIGEST_NONE && select_md(digest) == NULL) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
    }

    uint32_t eff_digest = (digest == HKS_DIGEST_NONE) ? HKS_DIGEST_SHA256 : digest;
    const OSSL_MD *md = NULL;
    uint32_t hlen = 0u;
    int rpad = 0;
    const OSSL_MD *mgf_md = NULL;

    if (alg != HKS_ALG_ED25519) {
        md = select_md(eff_digest);
        hlen = md_byte_len(eff_digest);
        if (!md || hlen == 0u) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (alg == HKS_ALG_RSA) {
            switch (padding) {
            case HKS_PADDING_PKCS1_V1_5:
                rpad = OSSL_RSA_PKCS1_PADDING;
                break;
            case HKS_PADDING_PSS:
                rpad = OSSL_RSA_PSS_PADDING;
                break;
            default:
                /* Fail-Closed: HKS_PADDING_NONE and invalid RSA sign/verify paddings never fall back to PKCS1. */
                return HKS_ERROR_NOT_SUPPORTED;
            }
            if (has_pss_salt_type) {
                if (padding != HKS_PADDING_PSS ||
                    (pss_salt_type != HKS_RSA_PSS_SALTLEN_DIGEST &&
                     pss_salt_type != HKS_RSA_PSS_SALTLEN_MAX)) {
                    return HKS_ERROR_NOT_SUPPORTED;
                }
            }
            if (has_mgf_digest) {
                if (padding != HKS_PADDING_PSS) {
                    return HKS_ERROR_NOT_SUPPORTED;
                }
                mgf_md = select_md(mgf_digest);
                if (!mgf_md) {
                    return HKS_ERROR_NOT_SUPPORTED;
                }
            }
        } else if (has_pss_salt_type || has_mgf_digest) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
    }

    OSSL_PKEY *pkey = is_sign ? decode_private_pkey(alg, priv_der, priv_len)
                              : (pub_len > 0 ? decode_public_pkey_for_alg(alg, pub_der, pub_len)
                                             : decode_private_pkey(alg, priv_der, priv_len));
    if (!pkey) return is_sign ? HKS_ERROR_INVALID_PRIVATE_KEY : HKS_ERROR_INVALID_PUBLIC_KEY;

    OSSL_MD_CTX *mctx = g_ossl.EVP_MD_CTX_new();
    if (!mctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return HKS_ERROR_MALLOC_FAIL;
    }

    if (alg == HKS_ALG_ED25519) {
        const uint8_t *safe_msg = msg ? msg : (const uint8_t *)"";
        int rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
        if (is_sign) {
            if (!sig_io || !out_sig_len) {
                rc = HKS_ERROR_NULL_POINTER;
            } else if (sig_cap_or_len < 64u) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
            } else if (g_ossl.EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) == 1) {
                size_t slen = sig_cap_or_len;
                if (g_ossl.EVP_DigestSign(mctx, sig_io, &slen, safe_msg, msg_len) == 1 &&
                    slen == 64u) {
                    *out_sig_len = (uint32_t)slen;
                    rc = HKS_SUCCESS;
                }
            }
        } else {
            if (!sig_io || sig_cap_or_len != 64u) {
                rc = HKS_ERROR_VERIFICATION_FAILED;
            } else if (g_ossl.EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
                       g_ossl.EVP_DigestVerify(mctx, sig_io, sig_cap_or_len, safe_msg, msg_len) == 1) {
                rc = HKS_SUCCESS;
            } else {
                rc = HKS_ERROR_VERIFICATION_FAILED;
            }
        }
        g_ossl.EVP_MD_CTX_free(mctx);
        g_ossl.EVP_PKEY_free(pkey);
        return rc;
    }

    int pss_salt_len = -1;
    if (alg == HKS_ALG_RSA && rpad == OSSL_RSA_PSS_PADDING &&
        has_pss_salt_type && pss_salt_type == HKS_RSA_PSS_SALTLEN_MAX) {
        const OSSL_RSA *rsa = g_ossl.EVP_PKEY_get0_RSA(pkey);
        const OSSL_BIGNUM *n = NULL;
        if (rsa) g_ossl.RSA_get0_key(rsa, &n, NULL, NULL);
        int nbits = n ? g_ossl.BN_num_bits(n) : 0;
        if (nbits <= 1) {
            g_ossl.EVP_MD_CTX_free(mctx);
            g_ossl.EVP_PKEY_free(pkey);
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        uint32_t em_len = (uint32_t)((nbits - 1 + 7) / 8);
        if (em_len < hlen + 2u) {
            g_ossl.EVP_MD_CTX_free(mctx);
            g_ossl.EVP_PKEY_free(pkey);
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        pss_salt_len = (int)(em_len - hlen - 2u);
    }

    OSSL_PKEY_CTX *pctx = NULL;
    int rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
    if (is_sign) {
        if (g_ossl.EVP_DigestSignInit(mctx, &pctx, md, NULL, pkey) == 1) {
            bool cfg_ok = true;
            if (alg == HKS_ALG_RSA && pctx) {
                cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_padding(pctx, rpad) > 0);
                if (cfg_ok && rpad == OSSL_RSA_PSS_PADDING) {
                    cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, pss_salt_len) > 0);
                    if (cfg_ok && mgf_md) {
                        cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf_md) > 0);
                    }
                }
            }
            size_t slen = sig_cap_or_len;
            if (cfg_ok &&
                g_ossl.EVP_DigestSignUpdate(mctx, msg, msg_len) == 1 &&
                g_ossl.EVP_DigestSignFinal(mctx, sig_io, &slen) == 1) {
                *out_sig_len = (uint32_t)slen;
                rc = HKS_SUCCESS;
            }
        }
    } else {
        if (g_ossl.EVP_DigestVerifyInit(mctx, &pctx, md, NULL, pkey) == 1) {
            bool cfg_ok = true;
            if (alg == HKS_ALG_RSA && pctx) {
                cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_padding(pctx, rpad) > 0);
                if (cfg_ok && rpad == OSSL_RSA_PSS_PADDING) {
                    cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, pss_salt_len) > 0);
                    if (cfg_ok && mgf_md) {
                        cfg_ok = (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf_md) > 0);
                    }
                }
            }
            if (cfg_ok &&
                g_ossl.EVP_DigestVerifyUpdate(mctx, msg, msg_len) == 1 &&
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
                         bool has_mgf_digest, uint32_t mgf_digest,
                         bool has_pss_salt_type,
                         const uint8_t *priv_der, uint32_t priv_len,
                         const uint8_t *pub_der, uint32_t pub_len,
                         const uint8_t *in, uint32_t in_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (has_pss_salt_type) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    int rpad = 0;
    switch (padding) {
    case HKS_PADDING_OAEP:
        rpad = OSSL_RSA_OAEP_PADDING;
        break;
    case HKS_PADDING_NONE:
        rpad = OSSL_RSA_NO_PADDING;
        break;
    case HKS_PADDING_PKCS1_V1_5:
        rpad = OSSL_RSA_PKCS1_PADDING;
        break;
    default:
        /* Fail-Closed: invalid RSA cipher padding (PSS/PKCS5/PKCS7/unknown) never falls into PKCS1. */
        return HKS_ERROR_NOT_SUPPORTED;
    }

    const OSSL_MD *oaep_md = NULL;
    const OSSL_MD *mgf_md = NULL;
    if (rpad == OSSL_RSA_OAEP_PADDING) {
        oaep_md = select_md(digest == HKS_DIGEST_NONE ? HKS_DIGEST_SHA256 : digest);
        if (!oaep_md) return HKS_ERROR_NOT_SUPPORTED;
        if (has_mgf_digest) {
            mgf_md = select_md(mgf_digest);
            if (!mgf_md) return HKS_ERROR_NOT_SUPPORTED;
        } else {
            mgf_md = oaep_md;
        }
    } else if (has_mgf_digest) {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    OSSL_PKEY *pkey = encrypt ? (pub_len > 0 ? decode_public_pkey(pub_der, pub_len)
                                             : decode_private_pkey(HKS_ALG_RSA, priv_der, priv_len))
                              : decode_private_pkey(HKS_ALG_RSA, priv_der, priv_len);
    if (!pkey) return encrypt ? HKS_ERROR_INVALID_PUBLIC_KEY : HKS_ERROR_INVALID_PRIVATE_KEY;

    OSSL_PKEY_CTX *ctx = g_ossl.EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return HKS_ERROR_MALLOC_FAIL;
    }

    size_t olen = out_cap;
    bool ok = false;
    if (encrypt) {
        ok = (g_ossl.EVP_PKEY_encrypt_init(ctx) == 1) &&
             (g_ossl.EVP_PKEY_CTX_set_rsa_padding(ctx, rpad) == 1);
        if (ok && rpad == OSSL_RSA_OAEP_PADDING) {
            ok = (g_ossl.EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaep_md) == 1) &&
                 (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf_md) == 1);
        }
        if (ok) ok = (g_ossl.EVP_PKEY_encrypt(ctx, out, &olen, in, in_len) == 1);
    } else {
        ok = (g_ossl.EVP_PKEY_decrypt_init(ctx) == 1) &&
             (g_ossl.EVP_PKEY_CTX_set_rsa_padding(ctx, rpad) == 1);
        if (ok && rpad == OSSL_RSA_OAEP_PADDING) {
            ok = (g_ossl.EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaep_md) == 1) &&
                 (g_ossl.EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf_md) == 1);
        }
        if (ok) ok = (g_ossl.EVP_PKEY_decrypt(ctx, out, &olen, in, in_len) == 1);
    }
    g_ossl.EVP_PKEY_CTX_free(ctx);
    g_ossl.EVP_PKEY_free(pkey);
    if (!ok) return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    *out_len = (uint32_t)olen;
    return HKS_SUCCESS;
}

static int do_sm4_cipher(bool encrypt,
                         uint32_t key_size,
                         uint32_t block_mode,
                         uint32_t padding,
                         const uint8_t *key, uint32_t key_len,
                         const uint8_t *iv, uint32_t iv_len,
                         const uint8_t *aad, uint32_t aad_len,
                         const uint8_t *detached_tag, uint32_t detached_tag_len, bool has_detached_tag,
                         const uint8_t *in, uint32_t in_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (!key || key_len != GM_SM4_KEY_SIZE || (key_size != 0u && key_size != 128u)) {
        return HKS_ERROR_INVALID_KEY_INFO;
    }
    if (!out_len) return HKS_ERROR_NULL_POINTER;
    *out_len = 0u;

    if (block_mode == HKS_MODE_GCM) {
        uint32_t tag_bytes = normalize_gcm_tag_bytes(detached_tag_len);
        uint8_t auto_nonce[12];
        bool append_nonce = false;
        const uint8_t *eff_iv = iv;
        uint32_t eff_iv_len = iv_len;

        if (encrypt) {
            if (!iv || iv_len == 0u) {
                if (g_ossl.RAND_bytes(auto_nonce, sizeof(auto_nonce)) != 1) {
                    return HKS_ERROR_CRYPTO_ENGINE_ERROR;
                }
                eff_iv = auto_nonce;
                eff_iv_len = sizeof(auto_nonce);
                append_nonce = true;
            } else if (iv_len < 12u) {
                return HKS_ERROR_INVALID_ARGUMENT;
            }
            uint32_t tail_len = append_nonce ? (tag_bytes + 12u) : tag_bytes;
            if ((uint64_t)in_len + (uint64_t)tail_len > (uint64_t)out_cap) {
                if (append_nonce) secure_zero(auto_nonce, sizeof(auto_nonce));
                return HKS_ERROR_BUFFER_TOO_SMALL;
            }
            int grc = gm_sm4_gcm_encrypt(key, eff_iv, eff_iv_len, aad, aad_len,
                                         in, in_len, out, out_cap, out + in_len, tag_bytes);
            if (grc != 0) {
                if (append_nonce) secure_zero(auto_nonce, sizeof(auto_nonce));
                return HKS_ERROR_CRYPTO_ENGINE_ERROR;
            }
            if (append_nonce) {
                memcpy(out + in_len + tag_bytes, auto_nonce, sizeof(auto_nonce));
                secure_zero(auto_nonce, sizeof(auto_nonce));
            }
            *out_len = in_len + tail_len;
            return HKS_SUCCESS;
        }
        /* SM4-GCM Decrypt */
        const uint8_t *tag_ptr = NULL;
        uint32_t ct_len = 0u;
        if (has_detached_tag && detached_tag != NULL) {
            if (!iv || iv_len < 12u) return HKS_ERROR_INVALID_ARGUMENT;
            tag_ptr = detached_tag;
            ct_len = in_len;
        } else if (iv && iv_len >= 12u) {
            if (in_len < tag_bytes) return HKS_ERROR_INVALID_ARGUMENT;
            ct_len = in_len - tag_bytes;
            tag_ptr = in + ct_len;
        } else if (tag_bytes == 16u && in_len >= 28u) {
            eff_iv = in + (in_len - 12u);
            eff_iv_len = 12u;
            ct_len = in_len - 28u;
            tag_ptr = in + ct_len;
        } else {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if (ct_len > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        int drc = gm_sm4_gcm_decrypt(key, eff_iv, eff_iv_len, aad, aad_len,
                                     in, ct_len, tag_ptr, tag_bytes, out, out_cap);
        if (drc != 0) {
            return (drc == -2) ? HKS_ERROR_VERIFICATION_FAILED : HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        *out_len = ct_len;
        return HKS_SUCCESS;
    }

    size_t olen = 0u;
    int rc = -1;
    switch (block_mode) {
    case HKS_MODE_ECB:
    case 0u:
    case HKS_MODE_CBC: {
        bool pad_on = false;
        if (padding == HKS_PADDING_NONE) {
            pad_on = false;
        } else if (padding == HKS_PADDING_PKCS7 || padding == HKS_PADDING_PKCS5) {
            pad_on = true;
        } else {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (block_mode != HKS_MODE_ECB && (!iv || iv_len != GM_SM4_BLOCK_SIZE)) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if (encrypt && (uint64_t)in_len + 16ULL > (uint64_t)out_cap) {
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        if (!encrypt && in_len > out_cap) {
            return HKS_ERROR_BUFFER_TOO_SMALL;
        }
        rc = (block_mode == HKS_MODE_ECB)
                 ? gm_sm4_ecb_crypt(encrypt, key, pad_on, in, in_len, out, out_cap, &olen)
                 : gm_sm4_cbc_crypt(encrypt, key, iv, pad_on, in, in_len, out, out_cap, &olen);
        break;
    }
    case HKS_MODE_CTR:
        if (padding != HKS_PADDING_NONE && padding != 0u) return HKS_ERROR_NOT_SUPPORTED;
        if (!iv || iv_len != GM_SM4_BLOCK_SIZE) return HKS_ERROR_INVALID_ARGUMENT;
        if (in_len > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        rc = gm_sm4_ctr_crypt(key, iv, in, in_len, out, out_cap, &olen);
        break;
    case HKS_MODE_OFB:
        if (padding != HKS_PADDING_NONE && padding != 0u) return HKS_ERROR_NOT_SUPPORTED;
        if (!iv || iv_len != GM_SM4_BLOCK_SIZE) return HKS_ERROR_INVALID_ARGUMENT;
        if (in_len > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        rc = gm_sm4_ofb_crypt(key, iv, in, in_len, out, out_cap, &olen);
        break;
    case HKS_MODE_CFB:
        if (padding != HKS_PADDING_NONE && padding != 0u) return HKS_ERROR_NOT_SUPPORTED;
        if (!iv || iv_len != GM_SM4_BLOCK_SIZE) return HKS_ERROR_INVALID_ARGUMENT;
        if (in_len > out_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
        rc = gm_sm4_cfb128_crypt(encrypt, key, iv, in, in_len, out, out_cap, &olen);
        break;
    default:
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (rc != 0) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    *out_len = (uint32_t)olen;
    return HKS_SUCCESS;
}

static int do_sm2_sign_verify(bool is_sign,
                              uint32_t digest,
                              uint32_t padding,
                              bool has_mgf_digest,
                              bool has_pss_salt_type,
                              const uint8_t *priv, uint32_t priv_len,
                              const uint8_t *pub_spki, uint32_t pub_len,
                              const uint8_t *msg, uint32_t msg_len,
                              uint8_t *sig_io, uint32_t sig_cap_or_len, uint32_t *out_sig_len)
{
    if (has_mgf_digest || has_pss_salt_type) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (padding != HKS_PADDING_NONE) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (digest != HKS_DIGEST_SM3 && digest != HKS_DIGEST_NONE) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (digest == HKS_DIGEST_NONE && msg_len != GM_SM3_DIGEST_SIZE) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    uint8_t pub_x[GM_SM2_KEY_BYTES], pub_y[GM_SM2_KEY_BYTES];
    bool have_pub = false;
    if (pub_spki && pub_len > 0u &&
        gm_sm2_decode_pub_any(pub_spki, pub_len, pub_x, pub_y) == 0) {
        have_pub = true;
    } else if (priv && priv_len == GM_SM2_KEY_BYTES &&
               gm_sm2_pub_from_priv(priv, pub_x, pub_y) == 0) {
        have_pub = true;
    }
    if (!have_pub) {
        return is_sign ? HKS_ERROR_INVALID_PRIVATE_KEY : HKS_ERROR_INVALID_PUBLIC_KEY;
    }

    const uint8_t *safe_msg = msg ? msg : (const uint8_t *)"";
    int rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
    if (is_sign) {
        if (!priv || priv_len != GM_SM2_KEY_BYTES || !gm_sm2_priv_is_valid(priv)) {
            return HKS_ERROR_INVALID_PRIVATE_KEY;
        }
        if (!sig_io || !out_sig_len) return HKS_ERROR_NULL_POINTER;
        size_t slen = 0u;
        if (digest == HKS_DIGEST_SM3) {
            if (gm_sm2_sign_msg_der(priv, pub_x, pub_y, NULL, 0u, safe_msg, msg_len,
                                    gm_ossl_rand_cb, NULL, sig_io, sig_cap_or_len, &slen) == 0) {
                *out_sig_len = (uint32_t)slen;
                rc = HKS_SUCCESS;
            } else if (sig_cap_or_len < GM_SM2_SIG_DER_MAX_BYTES) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
            }
        } else {
            uint8_t raw64[GM_SM2_SIG_RAW_BYTES];
            if (gm_sm2_sign_digest_raw(priv, safe_msg, gm_ossl_rand_cb, NULL, raw64) == 0) {
                if (gm_sm2_sig_raw_to_der(raw64, sig_io, sig_cap_or_len, &slen) == 0) {
                    *out_sig_len = (uint32_t)slen;
                    rc = HKS_SUCCESS;
                } else {
                    rc = HKS_ERROR_BUFFER_TOO_SMALL;
                }
            }
            secure_zero(raw64, sizeof(raw64));
        }
    } else {
        if (!sig_io || sig_cap_or_len == 0u) return HKS_ERROR_VERIFICATION_FAILED;
        int vrc = (digest == HKS_DIGEST_SM3)
                      ? gm_sm2_verify_msg_auto(pub_x, pub_y, NULL, 0u, safe_msg, msg_len,
                                               sig_io, sig_cap_or_len)
                      : gm_sm2_verify_digest_auto(pub_x, pub_y, safe_msg, sig_io, sig_cap_or_len);
        rc = (vrc == 0) ? HKS_SUCCESS : HKS_ERROR_VERIFICATION_FAILED;
    }
    return rc;
}

static int do_sm2_cipher(bool encrypt,
                         uint32_t digest,
                         uint32_t padding,
                         bool has_mgf_digest,
                         bool has_pss_salt_type,
                         const uint8_t *priv, uint32_t priv_len,
                         const uint8_t *pub_spki, uint32_t pub_len,
                         const uint8_t *in, uint32_t in_len,
                         uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (has_mgf_digest || has_pss_salt_type || padding != HKS_PADDING_NONE) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (digest != HKS_DIGEST_NONE && digest != HKS_DIGEST_SM3) {
        return HKS_ERROR_NOT_SUPPORTED;
    }
    if (!in || in_len == 0u || !out || !out_len) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    size_t olen = 0u;
    if (encrypt) {
        uint8_t pub_x[GM_SM2_KEY_BYTES], pub_y[GM_SM2_KEY_BYTES];
        bool have_pub = false;
        if (pub_spki && pub_len > 0u &&
            gm_sm2_decode_pub_any(pub_spki, pub_len, pub_x, pub_y) == 0) {
            have_pub = true;
        } else if (priv && priv_len == GM_SM2_KEY_BYTES &&
                   gm_sm2_pub_from_priv(priv, pub_x, pub_y) == 0) {
            have_pub = true;
        }
        if (!have_pub) return HKS_ERROR_INVALID_PUBLIC_KEY;
        if (gm_sm2_encrypt_der(pub_x, pub_y, gm_ossl_rand_cb, NULL,
                               in, in_len, out, out_cap, &olen) != 0) {
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
        *out_len = (uint32_t)olen;
        return HKS_SUCCESS;
    }

    if (!priv || priv_len != GM_SM2_KEY_BYTES || !gm_sm2_priv_is_valid(priv)) {
        return HKS_ERROR_INVALID_PRIVATE_KEY;
    }
    int drc = gm_sm2_decrypt_auto(priv, in, in_len, out, out_cap, &olen);
    if (drc != 0) {
        return (drc == -2) ? HKS_ERROR_VERIFICATION_FAILED : HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    *out_len = (uint32_t)olen;
    return HKS_SUCCESS;
}

static int do_key_agree(uint32_t key_alg,
                        uint32_t agree_alg_opt, bool has_agree_alg,
                        const uint8_t *priv_der, uint32_t priv_len,
                        const uint8_t *peer_pub_der, uint32_t peer_pub_len,
                        uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    if (!priv_der || priv_len == 0u || !peer_pub_der || peer_pub_len == 0u || !out || !out_len) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (has_agree_alg) {
        if (agree_alg_opt != HKS_ALG_ECDH &&
            agree_alg_opt != HKS_ALG_X25519 &&
            agree_alg_opt != HKS_ALG_ECC) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
    }

    uint32_t decode_alg = 0u;
    if (key_alg == HKS_ALG_X25519) {
        if (has_agree_alg && agree_alg_opt != HKS_ALG_X25519) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        if (g_ossl.nid_x25519 <= 0) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        decode_alg = HKS_ALG_X25519;
    } else if (key_alg == HKS_ALG_ECC || key_alg == HKS_ALG_ECDH) {
        if (has_agree_alg && agree_alg_opt != HKS_ALG_ECDH && agree_alg_opt != HKS_ALG_ECC) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        decode_alg = HKS_ALG_ECC;
    } else {
        return HKS_ERROR_NOT_SUPPORTED;
    }

    OSSL_PKEY *priv = decode_private_pkey(decode_alg, priv_der, priv_len);
    OSSL_PKEY *peer = decode_public_pkey_for_alg(decode_alg, peer_pub_der, peer_pub_len);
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
    if (!ok || slen == 0u || slen > out_cap) {
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    if (decode_alg == HKS_ALG_X25519) {
        uint8_t acc = 0u;
        for (size_t i = 0u; i < slen; ++i) acc |= out[i];
        if (slen != 32u || acc == 0u) {
            secure_zero(out, slen);
            return HKS_ERROR_CRYPTO_ENGINE_ERROR;
        }
    }
    *out_len = (uint32_t)slen;
    return HKS_SUCCESS;
}

static int unwrap_agree_cb(uint32_t agree_alg,
                           const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                           const uint8_t *peer_pub, uint32_t peer_pub_len,
                           uint8_t *out_shared, uint32_t out_cap, uint32_t *out_len)
{
    uint32_t key_alg = (agree_alg == HKS_ALG_X25519) ? HKS_ALG_X25519 : HKS_ALG_ECDH;
    return do_key_agree(key_alg, agree_alg, true,
                        wrap_priv, wrap_priv_len, peer_pub, peer_pub_len,
                        out_shared, out_cap, out_len);
}

static int unwrap_aes_gcm_dec_cb(const uint8_t *key, uint32_t key_len,
                                 const uint8_t *nonce, uint32_t nonce_len,
                                 const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *tag, uint32_t tag_len,
                                 const uint8_t *ct, uint32_t ct_len,
                                 uint8_t *pt, uint32_t pt_cap, uint32_t *pt_len)
{
    return do_aes_cipher(false, key_len * 8u, HKS_MODE_GCM, HKS_PADDING_NONE,
                         key, key_len, nonce, nonce_len, aad, aad_len,
                         tag, tag_len, true, 0u, false,
                         ct, ct_len, pt, pt_cap, pt_len);
}

static int import_key_material_to_secret_pub(uint32_t alg,
                                             uint32_t *inout_key_size, bool has_key_size,
                                             uint32_t import_type, bool has_import_type,
                                             uint32_t default_asym_import_type,
                                             const uint8_t *raw_key, uint32_t raw_len,
                                             uint8_t *secret, uint32_t secret_cap, uint32_t *out_secret_len,
                                             uint8_t *pub_spki, uint32_t pub_cap, uint32_t *out_pub_len)
{
    if (!raw_key || raw_len == 0u || !inout_key_size || !secret || !out_secret_len || !out_pub_len) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    *out_secret_len = 0u;
    *out_pub_len = 0u;

    if (has_import_type && import_type > HKS_KEY_TYPE_KEY_PAIR) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    uint32_t eff_import_type = has_import_type ? import_type : default_asym_import_type;

    if (alg == HKS_ALG_AES || alg == HKS_ALG_HMAC || alg == HKS_ALG_SM3) {
        if (raw_len > secret_cap) return HKS_ERROR_INVALID_KEY_INFO;
        if (alg == HKS_ALG_AES && raw_len != 16u && raw_len != 24u && raw_len != 32u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        if (alg == HKS_ALG_AES && has_key_size && *inout_key_size != raw_len * 8u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        memcpy(secret, raw_key, raw_len);
        *out_secret_len = raw_len;
        if (!has_key_size) *inout_key_size = raw_len * 8u;
        return HKS_SUCCESS;
    }

    if (alg == HKS_ALG_SM4) {
        if (raw_len != GM_SM4_KEY_SIZE || raw_len > secret_cap) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        if (has_key_size && *inout_key_size != 128u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        memcpy(secret, raw_key, GM_SM4_KEY_SIZE);
        *out_secret_len = GM_SM4_KEY_SIZE;
        *inout_key_size = 128u;
        return HKS_SUCCESS;
    }

    if (alg == HKS_ALG_SM2) {
        if (has_key_size && *inout_key_size != 256u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        *inout_key_size = 256u;
        uint8_t px[GM_SM2_KEY_BYTES], py[GM_SM2_KEY_BYTES];
        size_t spki_len = 0u;
        if (eff_import_type == HKS_KEY_TYPE_PUBLIC_KEY) {
            if (gm_sm2_decode_pub_any(raw_key, raw_len, px, py) != 0 ||
                gm_sm2_encode_spki(px, py, pub_spki, pub_cap, &spki_len) != 0) {
                return HKS_ERROR_INVALID_PUBLIC_KEY;
            }
            secret[0] = 0xA5u;
            *out_secret_len = 1u;
            *out_pub_len = (uint32_t)spki_len;
            return HKS_SUCCESS;
        }
        bool req_pair = (eff_import_type == HKS_KEY_TYPE_KEY_PAIR);
        if (secret_cap < GM_SM2_KEY_BYTES ||
            gm_sm2_decode_priv_any(raw_key, raw_len, req_pair, secret, px, py) != 0 ||
            gm_sm2_encode_spki(px, py, pub_spki, pub_cap, &spki_len) != 0) {
            secure_zero(secret, secret_cap < GM_SM2_KEY_BYTES ? secret_cap : GM_SM2_KEY_BYTES);
            return HKS_ERROR_INVALID_PRIVATE_KEY;
        }
        *out_secret_len = GM_SM2_KEY_BYTES;
        *out_pub_len = (uint32_t)spki_len;
        return HKS_SUCCESS;
    }

    if (alg == HKS_ALG_ED25519 || alg == HKS_ALG_X25519) {
        if (alg == HKS_ALG_X25519 && g_ossl.nid_x25519 <= 0) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (has_key_size && *inout_key_size != 256u) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
        *inout_key_size = 256u;
        if (eff_import_type == HKS_KEY_TYPE_PUBLIC_KEY) {
            OSSL_PKEY *pub = decode_public_pkey_for_alg(alg, raw_key, raw_len);
            if (!pub) return HKS_ERROR_INVALID_PUBLIC_KEY;
            int plen = g_ossl.i2d_PUBKEY(pub, NULL);
            if (plen <= 0 || (uint32_t)plen > pub_cap) {
                g_ossl.EVP_PKEY_free(pub);
                return HKS_ERROR_INVALID_PUBLIC_KEY;
            }
            uint8_t *pp_ptr = pub_spki;
            g_ossl.i2d_PUBKEY(pub, &pp_ptr);
            g_ossl.EVP_PKEY_free(pub);
            *out_pub_len = (uint32_t)plen;
            secret[0] = 0xA5u;
            *out_secret_len = 1u;
            return HKS_SUCCESS;
        }
        if (eff_import_type == HKS_KEY_TYPE_KEY_PAIR) {
            if (raw_len == 32u) {
                return HKS_ERROR_INVALID_PRIVATE_KEY;
            }
            if (raw_len >= sizeof(struct HksKeyMaterial25519)) {
                struct HksKeyMaterial25519 hdr25519;
                memcpy(&hdr25519, raw_key, sizeof(hdr25519));
                if (hdr25519.keyAlg == alg &&
                    (hdr25519.pubKeySize != 32u || hdr25519.priKeySize != 32u)) {
                    return HKS_ERROR_INVALID_PRIVATE_KEY;
                }
            }
        }
        OSSL_PKEY *priv = decode_private_pkey(alg, raw_key, raw_len);
        if (!priv) return HKS_ERROR_INVALID_PRIVATE_KEY;
        size_t raw_priv_len = secret_cap;
        if (g_ossl.EVP_PKEY_get_raw_private_key(priv, secret, &raw_priv_len) != 1 ||
            raw_priv_len != 32u) {
            g_ossl.EVP_PKEY_free(priv);
            return HKS_ERROR_INVALID_PRIVATE_KEY;
        }
        *out_secret_len = 32u;
        int plen = g_ossl.i2d_PUBKEY(priv, NULL);
        if (plen <= 0 || (uint32_t)plen > pub_cap) {
            g_ossl.EVP_PKEY_free(priv);
            return HKS_ERROR_INVALID_PRIVATE_KEY;
        }
        uint8_t *pp_ptr = pub_spki;
        g_ossl.i2d_PUBKEY(priv, &pp_ptr);
        *out_pub_len = (uint32_t)plen;
        g_ossl.EVP_PKEY_free(priv);
        return HKS_SUCCESS;
    }

    if (alg == HKS_ALG_ECC || alg == HKS_ALG_ECDH || alg == HKS_ALG_RSA) {
        if ((alg == HKS_ALG_ECC || alg == HKS_ALG_ECDH) &&
            has_key_size && *inout_key_size == 224u && ecc_curve_nid_for_bits(224u) == 0) {
            return HKS_ERROR_NOT_SUPPORTED;
        }
        if (eff_import_type == HKS_KEY_TYPE_PUBLIC_KEY) {
            OSSL_PKEY *pub = decode_public_pkey_for_alg(alg, raw_key, raw_len);
            if (!pub) return HKS_ERROR_INVALID_PUBLIC_KEY;
            int plen = g_ossl.i2d_PUBKEY(pub, NULL);
            if (plen <= 0 || (uint32_t)plen > pub_cap) {
                g_ossl.EVP_PKEY_free(pub);
                return HKS_ERROR_INVALID_PUBLIC_KEY;
            }
            uint8_t *pp_ptr = pub_spki;
            g_ossl.i2d_PUBKEY(pub, &pp_ptr);
            g_ossl.EVP_PKEY_free(pub);
            *out_pub_len = (uint32_t)plen;
            secret[0] = 0xA5u;
            *out_secret_len = 1u;
            return HKS_SUCCESS;
        }
        OSSL_PKEY *priv = decode_private_pkey(alg, raw_key, raw_len);
        if (!priv) return HKS_ERROR_INVALID_PRIVATE_KEY;
        int dlen = g_ossl.i2d_PrivateKey(priv, NULL);
        if (dlen <= 0 || (uint32_t)dlen > secret_cap) {
            g_ossl.EVP_PKEY_free(priv);
            return HKS_ERROR_INVALID_PRIVATE_KEY;
        }
        uint8_t *dp = secret;
        g_ossl.i2d_PrivateKey(priv, &dp);
        *out_secret_len = (uint32_t)dlen;
        int plen = g_ossl.i2d_PUBKEY(priv, NULL);
        if (plen > 0 && (uint32_t)plen <= pub_cap) {
            uint8_t *pp_ptr = pub_spki;
            g_ossl.i2d_PUBKEY(priv, &pp_ptr);
            *out_pub_len = (uint32_t)plen;
        }
        g_ossl.EVP_PKEY_free(priv);
        return HKS_SUCCESS;
    }

    return HKS_ERROR_NOT_SUPPORTED;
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

static int pack_km_resp0_preserve(uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len)
{
    if (!resp || !out_resp_len) return HKS_ERROR_NULL_POINTER;
    if (sizeof(struct dijun_km_wire_hdr) > resp_cap) return HKS_ERROR_BUFFER_TOO_SMALL;
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    /* present_mask = 0 preserves caller's out0->size in huks_ca_hdi.c (matches stock
     * HksCoreSignVerifyThreeStageUpdate / Mac / Agree / Derive which do not zero outData->size). */
    memcpy(resp, &wh, sizeof(wh));
    *out_resp_len = (uint32_t)sizeof(wh);
    return HKS_SUCCESS;
}

static int pack_km_resp1(const uint8_t *b0, uint32_t l0,
                         uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len)
{
    if (!resp || !out_resp_len) return HKS_ERROR_NULL_POINTER;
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
    if (!s || s->alg != HKS_ALG_AES) return false;
    if (s->key_size != 128u && s->key_size != 192u && s->key_size != 256u) return false;
    if (s->secret_len != s->key_size / 8u) return false;
    if (resolve_session_cipher_purpose(s->purpose, s->purpose_explicit, s->has_ae_tag, &enc) != 1) {
        return false;
    }
    if (s->user_auth_type != 0u &&
        !djtk_purpose_is_exempt(s->has_key_auth_purpose, s->key_purpose, s->key_auth_purpose,
                                enc ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT)) {
        return false;
    }
    if (!select_aes_cipher(s->block_mode, s->key_size)) {
        return false;
    }
    switch (s->block_mode) {
    case HKS_MODE_GCM:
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
        break;
    case HKS_MODE_ECB:
        break;
    case HKS_MODE_CTR:
    case 0u:
    case HKS_MODE_CBC:
        if (s->iv_len != 16u) return false;
        break;
    default:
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
        const OSSL_CIPHER *cip = select_aes_cipher(HKS_MODE_GCM, s->key_size);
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
        switch (s->block_mode) {
        case HKS_MODE_ECB:
        case HKS_MODE_CTR:
        case 0u:
        case HKS_MODE_CBC:
            break;
        default:
            g_ossl.EVP_CIPHER_CTX_free(ctx);
            return HKS_ERROR_NOT_SUPPORTED;
        }
        const OSSL_CIPHER *cip = select_aes_cipher(s->block_mode, s->key_size);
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

static bool sm4_session_can_stream(const struct km_session *s, bool *out_enc)
{
    bool enc = false;
    if (!s || s->alg != HKS_ALG_SM4 || s->secret_len != GM_SM4_KEY_SIZE) return false;
    if (s->key_size != 0u && s->key_size != 128u) return false;
    if (resolve_session_cipher_purpose(s->purpose, s->purpose_explicit, s->has_ae_tag, &enc) != 1) {
        return false;
    }
    if (s->user_auth_type != 0u &&
        !djtk_purpose_is_exempt(s->has_key_auth_purpose, s->key_purpose, s->key_auth_purpose,
                                enc ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT)) {
        return false;
    }
    switch (s->block_mode) {
    case HKS_MODE_GCM:
        if (enc) {
            if (s->iv_len != 0u && s->iv_len < 12u) return false;
        } else {
            if (!s->has_ae_tag || s->has_payload_len) return false;
            if (s->iv_len < 12u) return false;
            if (s->ae_tag_len < 12u || s->ae_tag_len > sizeof(s->ae_tag)) return false;
        }
        break;
    case HKS_MODE_ECB:
        if (s->padding != HKS_PADDING_NONE && s->padding != HKS_PADDING_PKCS7 &&
            s->padding != HKS_PADDING_PKCS5) {
            return false;
        }
        break;
    case 0u:
    case HKS_MODE_CBC:
        if (s->iv_len != GM_SM4_BLOCK_SIZE) return false;
        if (s->padding != HKS_PADDING_NONE && s->padding != HKS_PADDING_PKCS7 &&
            s->padding != HKS_PADDING_PKCS5) {
            return false;
        }
        break;
    case HKS_MODE_CTR:
    case HKS_MODE_OFB:
    case HKS_MODE_CFB:
        if (s->iv_len != GM_SM4_BLOCK_SIZE) return false;
        if (s->padding != HKS_PADDING_NONE && s->padding != 0u) return false;
        break;
    default:
        return false;
    }
    if (out_enc) *out_enc = enc;
    return true;
}

static int sm4_session_stream_init_locked(struct km_session *s, bool enc)
{
    struct gm_sm4_stream_ctx *ctx = (struct gm_sm4_stream_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) return HKS_ERROR_MALLOC_FAIL;

    s->stream_append_nonce = false;
    secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
    s->stream_tag_bytes = 0u;
    s->stream_pending = 0u;

    uint32_t eff_mode = (s->block_mode == 0u) ? HKS_MODE_CBC : s->block_mode;
    const uint8_t *eff_iv = s->iv;
    uint32_t eff_iv_len = s->iv_len;
    bool pad_on = (eff_mode == HKS_MODE_ECB || eff_mode == HKS_MODE_CBC) &&
                  (s->padding != HKS_PADDING_NONE);
    uint32_t tag_len = 0u;

    if (eff_mode == HKS_MODE_GCM) {
        if (enc) {
            if (s->iv_len == 0u) {
                if (g_ossl.RAND_bytes(s->stream_auto_nonce, sizeof(s->stream_auto_nonce)) != 1) {
                    free(ctx);
                    return HKS_ERROR_CRYPTO_ENGINE_ERROR;
                }
                eff_iv = s->stream_auto_nonce;
                eff_iv_len = sizeof(s->stream_auto_nonce);
                s->stream_append_nonce = true;
            }
            tag_len = normalize_gcm_tag_bytes(s->ae_tag_len ? s->ae_tag_len : 16u);
        } else {
            tag_len = s->ae_tag_len;
        }
        s->stream_tag_bytes = tag_len;
    }

    int irc = gm_sm4_stream_init(ctx, eff_mode, enc, pad_on, s->secret,
                                 (eff_mode == HKS_MODE_ECB) ? NULL : eff_iv,
                                 (eff_mode == HKS_MODE_ECB) ? 0u : eff_iv_len,
                                 (eff_mode == HKS_MODE_GCM) ? s->aad : NULL,
                                 (eff_mode == HKS_MODE_GCM) ? s->aad_len : 0u,
                                 tag_len);
    if (irc != 0) {
        gm_sm4_stream_clear(ctx);
        free(ctx);
        secure_zero(s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
        s->stream_append_nonce = false;
        s->stream_tag_bytes = 0u;
        return HKS_ERROR_CRYPTO_ENGINE_ERROR;
    }
    s->sm4_ctx = ctx;
    s->stream_encrypt = enc;
    return HKS_SUCCESS;
}

static bool aes_stream_params_compatible(const struct km_session *s,
                                         const struct parsed_params *pp)
{
    if (!s || (!s->evp_ctx && !s->sm4_ctx) || !pp) return true;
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

static bool is_kdf_alg(uint32_t alg)
{
    return alg == HKS_ALG_HKDF || alg == HKS_ALG_PBKDF2 || alg == HKS_ALG_GMKDF;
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
    uint64_t km_t0 = sec_diag_mono_ms();
    uint32_t km_seq = km_inflight_begin(peer_uid, (uint32_t)opcode, DIJUN_KM_STAGE_DISPATCH, km_t0);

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
        km_inflight_end();
        pthread_mutex_unlock(&g_km_mu);
        km_maybe_log_slow(km_seq, peer_uid, opcode, 0u, frc, km_t0);
        return frc;
    }

    /* Fail closed immediately if MiTEE hardware KeyMint is offline */
    if (ensure_hw_ready_locked() != HKS_SUCCESS) {
        sec_diag_log_km_err_detail("HW_FAILCLOSED", "keymint_offline", HKS_ERROR_HARDWARE_FAILURE,
                                   peer_uid, opcode, 0u, 0u, 0u, req_len, 0, 0, NULL, 0u);
        km_inflight_end();
        pthread_mutex_unlock(&g_km_mu);
        km_maybe_log_slow(km_seq, peer_uid, opcode, 0u, HKS_ERROR_HARDWARE_FAILURE, km_t0);
        return HKS_ERROR_HARDWARE_FAILURE;
    }

    if (opcode == DIJUN_KM_OP_MODULE_INIT) {
        km_inflight_end();
        pthread_mutex_unlock(&g_km_mu);
        km_maybe_log_slow(km_seq, peer_uid, opcode, 0u, HKS_SUCCESS, km_t0);
        return HKS_SUCCESS;
    }

    struct dijun_km_wire_hdr wh;
    const uint8_t *b[4] = {NULL, NULL, NULL, NULL};
    int32_t rc = unpack_km_wire(req_payload, req_len, &wh, b);
    if (rc != HKS_SUCCESS) {
        sec_diag_log_km_err_detail("KM_UNPACK", "wire_hdr", rc, peer_uid,
                                   opcode, 0u, 0u, 0u, req_len, 0, 0, NULL, 0u);
        km_inflight_end();
        pthread_mutex_unlock(&g_km_mu);
        km_maybe_log_slow(km_seq, peer_uid, opcode, 0u, rc, km_t0);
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
    struct dijun_key_auth_binding_plain upg_auth_bind;
    bool upg_has_auth_bind = false;
    memset(&upg_auth_bind, 0, sizeof(upg_auth_bind));

    switch (opcode) {
    case DIJUN_KM_OP_GENERATE_KEY: {
        diag_op = "GEN_KEY";
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        bool opt_ksz_alg = (pp.alg == HKS_ALG_ED25519 || pp.alg == HKS_ALG_X25519 ||
                            pp.alg == HKS_ALG_SM2 || pp.alg == HKS_ALG_SM4 || pp.alg == HKS_ALG_SM3);
        if (rc != HKS_SUCCESS || !pp.has_alg || (!pp.has_key_size && !opt_ksz_alg)) {
            diag_detail = "paramset";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        if (pp.has_key_gen_type && pp.key_gen_type > HKS_KEY_GENERATE_TYPE_AGREE) {
            diag_detail = "bad_gen_type";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        if (!pp.has_key_size) {
            if (pp.alg == HKS_ALG_SM4) {
                pp.key_size = 128u;
            } else {
                pp.key_size = 256u;
            }
        }
        diag_alg = pp.alg;
        km_inflight_set_alg(pp.alg);
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        if (!resp_payload || !out_resp_len || seal_cap < DIJUN_OUTER_MTHW_FIXED_LEN ||
            (uint64_t)sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN > (uint64_t)resp_cap) {
            diag_detail = "resp_cap";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        struct dijun_alias_scope ascope;
        build_alias_scope(&pp, &ascope);
        if (pp.has_key_override && !pp.key_override &&
            alias_has_live_key_locked(peer_uid, &ascope, b[0], wh.blob_lens[0])) {
            diag_detail = "key_already_exists";
            rc = HKS_ERROR_ALREADY_EXISTS;
            break;
        }
        uint32_t req_uauth = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;
        uint32_t gen_type = pp.has_key_gen_type ? pp.key_gen_type : HKS_KEY_GENERATE_TYPE_DEFAULT;

        if (gen_type == HKS_KEY_GENERATE_TYPE_DERIVE) {
            if (!b[2] || wh.blob_lens[2] == 0u || !pp.has_derive_alg) {
                diag_detail = "gen_derive_arg";
                rc = HKS_ERROR_INVALID_ARGUMENT;
                break;
            }
            if ((pp.alg == HKS_ALG_AES && pp.key_size != 128u && pp.key_size != 192u && pp.key_size != 256u) ||
                (pp.alg == HKS_ALG_SM4 && pp.key_size != 128u) ||
                ((pp.alg == HKS_ALG_HMAC || pp.alg == HKS_ALG_SM3) &&
                 (pp.key_size < 64u || pp.key_size > 4096u || (pp.key_size % 8u) != 0u)) ||
                (pp.alg != HKS_ALG_AES && pp.alg != HKS_ALG_HMAC &&
                 pp.alg != HKS_ALG_SM3 && pp.alg != HKS_ALG_SM4)) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            uint8_t *main_sec = (uint8_t *)malloc(DIJUN_MAX_SECRET_BUF);
            if (!main_sec) { rc = HKS_ERROR_MALLOC_FAIL; break; }
            uint32_t main_sec_len = 0u;
            uint8_t main_ext_ref[DIJUN_EXT_KEY_REF_LEN];
            memset(main_ext_ref, 0, sizeof(main_ext_ref));
            rc = unseal_keyblob_hw_locked(peer_uid, b[2], wh.blob_lens[2], &mhdr,
                                          main_sec, DIJUN_MAX_SECRET_BUF, &main_sec_len,
                                          NULL, 0u, NULL, main_ext_ref, NULL, NULL, NULL, &diag_detail);
            if (rc == HKS_SUCCESS) {
                rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                                   main_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                                   HKS_KEY_PURPOSE_DERIVE,
                                                   NULL, 0u, NULL, 0u, 0u, 0u,
                                                   pp.auth_token, pp.auth_token_len);
                if (rc == HKS_SUCCESS) {
                    rc = verify_parent_key_front_user_locked(&mhdr, b[1], wh.blob_lens[1],
                                                             pp.auth_token, pp.auth_token_len);
                }
                if (rc != HKS_SUCCESS) {
                    diag_detail = "user_not_authenticated";
                }
            }
            secure_zero(main_ext_ref, sizeof(main_ext_ref));
            if (rc == HKS_SUCCESS) {
                secret_len = pp.key_size / 8u;
                uint32_t d_dig = pp.has_digest ? pp.digest
                               : ((pp.derive_alg == HKS_ALG_GMKDF) ? HKS_DIGEST_SM3 : mhdr.digest);
                rc = do_derive_key_unified(pp.derive_alg, d_dig, pp.has_digest,
                                           main_sec, main_sec_len,
                                           pp.pwd, pp.pwd_len,
                                           pp.salt, pp.salt_len,
                                           pp.info, pp.info_len,
                                           pp.iter, pp.has_iter,
                                           secret, secret_len);
            }
            secure_zero(main_sec, DIJUN_MAX_SECRET_BUF);
            free(main_sec);
            if (rc == HKS_SUCCESS) {
                uint32_t seal_dig = (pp.alg == HKS_ALG_SM3 && !pp.has_digest) ? HKS_DIGEST_SM3 : pp.digest;
                rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                            pp.alg, pp.key_size, pp.purpose, seal_dig, pp.padding, pp.block_mode,
                                            req_uauth, secret, secret_len, NULL, 0u,
                                            0u, NULL, 0u, NULL, false,
                                            &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
            }
        } else if (gen_type == HKS_KEY_GENERATE_TYPE_AGREE) {
            if (!b[2] || wh.blob_lens[2] < sizeof(struct Hks25519KeyPair)) {
                diag_detail = "gen_agree_arg";
                rc = HKS_ERROR_INVALID_ARGUMENT;
                break;
            }
            struct Hks25519KeyPair kp;
            memcpy(&kp, b[2], sizeof(kp));
            if (kp.publicBufferSize == 0u || kp.privateBufferSize == 0u ||
                sizeof(kp) + (uint64_t)kp.publicBufferSize + (uint64_t)kp.privateBufferSize != (uint64_t)wh.blob_lens[2]) {
                diag_detail = "gen_agree_pair_len";
                rc = HKS_ERROR_INVALID_ARGUMENT;
                break;
            }
            if ((pp.alg == HKS_ALG_AES && pp.key_size != 128u && pp.key_size != 192u && pp.key_size != 256u) ||
                (pp.alg == HKS_ALG_SM4 && pp.key_size != 128u) ||
                ((pp.alg == HKS_ALG_HMAC || pp.alg == HKS_ALG_SM3) &&
                 (pp.key_size < 64u || pp.key_size > 4096u || (pp.key_size % 8u) != 0u)) ||
                (pp.alg != HKS_ALG_AES && pp.alg != HKS_ALG_HMAC &&
                 pp.alg != HKS_ALG_SM3 && pp.alg != HKS_ALG_SM4)) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            const uint8_t *pub_part  = b[2] + sizeof(kp);
            const uint8_t *priv_part = pub_part + kp.publicBufferSize;
            uint8_t *priv_sec = (uint8_t *)malloc(DIJUN_MAX_SECRET_BUF);
            if (!priv_sec) { rc = HKS_ERROR_MALLOC_FAIL; break; }
            uint32_t priv_sec_len = 0u;
            uint8_t ag_ext_ref[DIJUN_EXT_KEY_REF_LEN];
            memset(ag_ext_ref, 0, sizeof(ag_ext_ref));
            rc = unseal_keyblob_hw_locked(peer_uid, priv_part, kp.privateBufferSize, &mhdr,
                                          priv_sec, DIJUN_MAX_SECRET_BUF, &priv_sec_len,
                                          NULL, 0u, NULL, ag_ext_ref, NULL, NULL, NULL, &diag_detail);
            if (rc == HKS_SUCCESS) {
                rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                                   ag_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                                   HKS_KEY_PURPOSE_AGREE,
                                                   NULL, 0u, NULL, 0u, 0u, 0u,
                                                   pp.auth_token, pp.auth_token_len);
                if (rc == HKS_SUCCESS) {
                    rc = verify_parent_key_front_user_locked(&mhdr, b[1], wh.blob_lens[1],
                                                             pp.auth_token, pp.auth_token_len);
                }
                if (rc != HKS_SUCCESS) {
                    diag_detail = "user_not_authenticated";
                }
            }
            secure_zero(ag_ext_ref, sizeof(ag_ext_ref));
            if (rc == HKS_SUCCESS && mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = HKS_ERROR_NOT_SUPPORTED;
            }
            const uint8_t *eff_peer_pub = pub_part;
            uint32_t eff_peer_pub_len = kp.publicBufferSize;
            if (rc == HKS_SUCCESS && pp.has_agree_pub_is_alias && pp.agree_pub_is_alias) {
                struct dijun_mthw_hdr pub_mhdr;
                uint32_t tmp_pub_len = 0u;
                rc = unseal_keyblob_hw_locked(peer_uid, pub_part, kp.publicBufferSize, &pub_mhdr,
                                              NULL, 0u, NULL,
                                              pub_spki, sizeof(pub_spki), &tmp_pub_len,
                                              NULL, NULL, NULL, NULL, &diag_detail);
                if (rc == HKS_SUCCESS && tmp_pub_len > 0u) {
                    eff_peer_pub = pub_spki;
                    eff_peer_pub_len = tmp_pub_len;
                } else if (rc == HKS_SUCCESS) {
                    rc = HKS_ERROR_INVALID_PUBLIC_KEY;
                }
            }
            uint8_t agreed_buf[256];
            uint32_t agreed_len = 0u;
            if (rc == HKS_SUCCESS) {
                rc = do_key_agree(mhdr.alg, pp.agree_alg, pp.has_agree_alg,
                                  priv_sec, priv_sec_len, eff_peer_pub, eff_peer_pub_len,
                                  agreed_buf, sizeof(agreed_buf), &agreed_len);
            }
            secure_zero(priv_sec, DIJUN_MAX_SECRET_BUF);
            free(priv_sec);
            if (rc == HKS_SUCCESS) {
                uint32_t need_bytes = pp.key_size / 8u;
                if (agreed_len < need_bytes) {
                    rc = HKS_ERROR_INVALID_KEY_INFO;
                } else {
                    memcpy(secret, agreed_buf, need_bytes);
                    secret_len = need_bytes;
                    uint32_t seal_dig = (pp.alg == HKS_ALG_SM3 && !pp.has_digest) ? HKS_DIGEST_SM3 : pp.digest;
                    rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                                pp.alg, pp.key_size, pp.purpose, seal_dig, pp.padding, pp.block_mode,
                                                req_uauth, secret, secret_len, NULL, 0u,
                                                0u, NULL, 0u, NULL, false,
                                                &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
                }
            }
            secure_zero(agreed_buf, sizeof(agreed_buf));
        } else if (pp.alg == HKS_ALG_AES || pp.alg == HKS_ALG_HMAC || pp.alg == HKS_ALG_SM3) {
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
            uint32_t seal_dig = (pp.alg == HKS_ALG_SM3 && !pp.has_digest) ? HKS_DIGEST_SM3 : pp.digest;
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, pp.key_size, pp.purpose, seal_dig, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, NULL, 0u,
                                        0u, NULL, 0u, NULL, false,
                                        &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
        } else if (pp.alg == HKS_ALG_SM4) {
            if (pp.key_size != 128u) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            secret_len = GM_SM4_KEY_SIZE;
            if (g_ossl.RAND_bytes(secret, secret_len) != 1) {
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, 128u, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, NULL, 0u,
                                        0u, NULL, 0u, NULL, false,
                                        &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
        } else if (pp.alg == HKS_ALG_SM2) {
            if (pp.key_size != 256u) {
                rc = HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
            uint8_t px[GM_SM2_KEY_BYTES], py[GM_SM2_KEY_BYTES];
            size_t spki_len = 0u;
            if (gm_sm2_keygen(gm_ossl_rand_cb, NULL, secret, px, py) != 0 ||
                gm_sm2_encode_spki(px, py, pub_spki, sizeof(pub_spki), &spki_len) != 0) {
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            secret_len = GM_SM2_KEY_BYTES;
            pub_len = (uint32_t)spki_len;
            uint32_t seal_dig = pp.has_digest ? pp.digest : HKS_DIGEST_SM3;
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, 256u, pp.purpose, seal_dig, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, pub_spki, pub_len,
                                        0u, NULL, 0u, NULL, false,
                                        &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
        } else if (pp.alg == HKS_ALG_ECDH ||
                   (pp.alg == HKS_ALG_ECC && (!pp.challenge || pp.challenge_len == 0u) &&
                    (pp.key_size == 224u ||
                     (pp.purpose & (HKS_KEY_PURPOSE_AGREE | HKS_KEY_PURPOSE_UNWRAP)) != 0u))) {
            int nid = ecc_curve_nid_for_bits(pp.key_size);
            if (nid == 0) {
                rc = (pp.key_size == 224u) ? HKS_ERROR_NOT_SUPPORTED : HKS_ERROR_INVALID_KEY_INFO;
                break;
            }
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
                                        &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
        } else if (pp.alg == HKS_ALG_ED25519 || pp.alg == HKS_ALG_X25519) {
            if (pp.alg == HKS_ALG_X25519 && g_ossl.nid_x25519 <= 0) {
                rc = HKS_ERROR_NOT_SUPPORTED;
                break;
            }
            if (pp.key_size != 256u) { rc = HKS_ERROR_INVALID_KEY_INFO; break; }
            OSSL_PKEY *pkey = (pp.alg == HKS_ALG_X25519) ? generate_x25519_pkey() : generate_ed25519_pkey();
            if (!pkey) { rc = HKS_ERROR_CRYPTO_ENGINE_ERROR; break; }
            size_t raw_priv_len = sizeof(secret);
            if (g_ossl.EVP_PKEY_get_raw_private_key(pkey, secret, &raw_priv_len) != 1 ||
                raw_priv_len != 32u) {
                g_ossl.EVP_PKEY_free(pkey);
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            secret_len = 32u;
            int plen = g_ossl.i2d_PUBKEY(pkey, NULL);
            if (plen <= 0 || (uint32_t)plen > sizeof(pub_spki)) {
                g_ossl.EVP_PKEY_free(pkey);
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
            }
            uint8_t *pp_p = pub_spki;
            g_ossl.i2d_PUBKEY(pkey, &pp_p);
            pub_len = (uint32_t)plen;
            g_ossl.EVP_PKEY_free(pkey);
            rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                        pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                        req_uauth, secret, secret_len, pub_spki, pub_len,
                                        0u, NULL, 0u, NULL, false,
                                        &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
        } else if (pp.alg == HKS_ALG_ECC || pp.alg == HKS_ALG_RSA) {
            if (pp.alg == HKS_ALG_ECC && pp.key_size == 224u) {
                rc = HKS_ERROR_NOT_SUPPORTED;
                break;
            }
            struct km3_key_result kres;
            rc = km3_generate_asym_hw_locked(pp.alg, pp.key_size, pp.purpose,
                                             pp.challenge, pp.challenge_len,
                                             pp.app_id, pp.app_id_len, 4u,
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
                        compute_attest_cache_hash(pp.challenge, pp.challenge_len,
                                                  pp.app_id, pp.app_id_len, chal_hash) == 0) {
                        ccnt = 4u;
                        has_c = true;
                    }
                }
                rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_DIRECT_KM3,
                                            pp.alg, pp.key_size, pp.purpose, pp.digest, pp.padding, pp.block_mode,
                                            req_uauth, kres.key_blob, kres.key_blob_len, pub_spki, pub_len,
                                            ccnt, cblob, cblen, chal_hash, has_c,
                                            &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
                if (rc != HKS_SUCCESS) {
                    km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
                    (void)km3_delete_key(kres.key_blob, kres.key_blob_len);
                }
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
                    int fnid = ecc_curve_nid_for_bits(pp.key_size);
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
                                                    &ascope, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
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
        km_inflight_set_alg(pp.alg);
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        struct dijun_alias_scope ascope_imp;
        build_alias_scope(&pp, &ascope_imp);
        if (pp.has_key_override && !pp.key_override &&
            alias_has_live_key_locked(peer_uid, &ascope_imp, b[0], wh.blob_lens[0])) {
            diag_detail = "key_already_exists";
            rc = HKS_ERROR_ALREADY_EXISTS;
            break;
        }
        rc = import_key_material_to_secret_pub(pp.alg, &pp.key_size, pp.has_key_size,
                                               pp.import_type, pp.has_import_type,
                                               HKS_KEY_TYPE_PUBLIC_KEY,
                                               b[2], wh.blob_lens[2],
                                               secret, sizeof(secret), &secret_len,
                                               pub_spki, sizeof(pub_spki), &pub_len);
        if (rc != HKS_SUCCESS) {
            diag_detail = "import_mat";
            break;
        }
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        if (!resp_payload || !out_resp_len || seal_cap < DIJUN_OUTER_MTHW_FIXED_LEN ||
            (uint64_t)sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN > (uint64_t)resp_cap) {
            diag_detail = "resp_cap";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        uint32_t req_uauth_imp = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;
        uint32_t seal_dig_imp = (pp.alg == HKS_ALG_SM3 && !pp.has_digest) ? HKS_DIGEST_SM3
                              : (pp.alg == HKS_ALG_SM2 && !pp.has_digest) ? HKS_DIGEST_SM3
                              : pp.digest;
        rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                    pp.alg, pp.key_size, pp.purpose, seal_dig_imp, pp.padding, pp.block_mode,
                                    req_uauth_imp, secret, secret_len, pub_spki, pub_len,
                                    0u, NULL, 0u, NULL, false,
                                    &ascope_imp, b[0], wh.blob_lens[0], work, seal_cap, &work_len, NULL);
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
        if (rc != HKS_SUCCESS || !b[1] || !b[2] || wh.blob_lens[2] == 0u) {
            diag_detail = "paramset_or_arg";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        diag_alg = pp.alg;
        km_inflight_set_alg(pp.alg);
        diag_mode = pp.block_mode;
        diag_purpose = pp.purpose;
        struct dijun_alias_scope ascope_w;
        build_alias_scope(&pp, &ascope_w);
        if (pp.has_key_override && !pp.key_override &&
            pp.key_alias && pp.key_alias_len > 0u &&
            alias_has_live_key_locked(peer_uid, &ascope_w, pp.key_alias, pp.key_alias_len)) {
            diag_detail = "key_already_exists";
            rc = HKS_ERROR_ALREADY_EXISTS;
            break;
        }
        uint8_t wrap_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(wrap_ext_ref, 0, sizeof(wrap_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      wrap_ext_ref, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) { secure_zero(wrap_ext_ref, sizeof(wrap_ext_ref)); break; }
        /* b[3] carries the newly imported key's paramSet (its own timeout/ATL/enrolledIds/uid);
         * NEVER feed b[3] as op_ps for wrapping key b[1] or it contaminates wrapping-key policy.
         * Enforce only wrapping key's sealed .auth plus optional foreground HKS_TAG_FRONT_USER_ID. */
        rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                           wrap_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                           HKS_KEY_PURPOSE_UNWRAP,
                                           NULL, 0u,
                                           NULL, 0u, 0u, 0u,
                                           pp.auth_token, pp.auth_token_len);
        if (rc == HKS_SUCCESS) {
            rc = verify_parent_key_front_user_locked(&mhdr, b[3], wh.blob_lens[3],
                                                     pp.auth_token, pp.auth_token_len);
        }
        secure_zero(wrap_ext_ref, sizeof(wrap_ext_ref));
        if (rc != HKS_SUCCESS) { diag_detail = "user_not_authenticated"; break; }

        uint8_t *pt = (uint8_t *)malloc(DIJUN_MAX_SECRET_BUF);
        if (!pt) { rc = HKS_ERROR_MALLOC_FAIL; break; }
        uint32_t pt_len = 0u;

        if (pp.has_unwrap_suite) {
            if (pp.unwrap_suite < HKS_UNWRAP_SUITE_X25519_AES_256_GCM_NOPADDING ||
                pp.unwrap_suite > HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7) {
                diag_detail = "unsupported_unwrap_suite";
                rc = HKS_ERROR_NOT_SUPPORTED;
            } else if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                diag_detail = "direct_km3_unwrap_suite";
                rc = HKS_ERROR_NOT_SUPPORTED;
            } else {
                struct hks_unwrap_ops uops = {
                    .agree_key       = unwrap_agree_cb,
                    .aes_gcm_decrypt = unwrap_aes_gcm_dec_cb,
                };
                rc = hks_unwrap_suite_execute(pp.unwrap_suite, mhdr.alg,
                                              secret, secret_len,
                                              b[2], wh.blob_lens[2],
                                              &uops, pt, DIJUN_MAX_SECRET_BUF, &pt_len);
            }
        } else {
            if (mhdr.alg == HKS_ALG_RSA && mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                if ((mhdr.purpose & HKS_KEY_PURPOSE_DECRYPT) != 0u) {
                    rc = km3_direct_rsa_decrypt_locked(secret, secret_len,
                                                       HKS_DIGEST_SHA256, HKS_PADDING_OAEP,
                                                       false, 0u, false,
                                                       b[2], wh.blob_lens[2],
                                                       pt, DIJUN_MAX_SECRET_BUF, &pt_len);
                } else {
                    rc = HKS_ERROR_NOT_SUPPORTED;
                }
            } else if (mhdr.alg == HKS_ALG_RSA) {
                rc = do_rsa_cipher(false, HKS_DIGEST_SHA256, HKS_PADDING_OAEP,
                                   false, 0u, false,
                                   secret, secret_len, pub_spki, pub_len,
                                   b[2], wh.blob_lens[2], pt, DIJUN_MAX_SECRET_BUF, &pt_len);
            } else if (mhdr.alg == HKS_ALG_AES) {
                if (wh.blob_lens[2] < 32u) {
                    diag_detail = "wrapped_len";
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                } else {
                    uint32_t aad_len_w = 0u;
                    memcpy(&aad_len_w, b[2] + 12u, 4u);
                    if (16u + (uint64_t)aad_len_w + 16u > (uint64_t)wh.blob_lens[2]) {
                        diag_detail = "wrapped_len";
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                    } else {
                        const uint8_t *w_iv  = b[2];
                        const uint8_t *w_aad = b[2] + 16u;
                        const uint8_t *w_ct  = b[2] + 16u + aad_len_w;
                        uint32_t w_ct_len    = wh.blob_lens[2] - (16u + aad_len_w);
                        rc = do_aes_cipher(false, mhdr.key_size, HKS_MODE_GCM, HKS_PADDING_NONE,
                                           secret, secret_len, w_iv, 12u, w_aad, aad_len_w,
                                           NULL, 16u, false, 0u, false, w_ct, w_ct_len,
                                           pt, DIJUN_MAX_SECRET_BUF, &pt_len);
                    }
                }
            } else {
                diag_detail = "unsupported_legacy_wrap_alg";
                rc = HKS_ERROR_NOT_SUPPORTED;
            }
        }
        if (rc != HKS_SUCCESS) {
            secure_zero(pt, DIJUN_MAX_SECRET_BUF);
            free(pt);
            if (!diag_detail) diag_detail = "unwrap";
            break;
        }
        uint32_t alg_out  = pp.has_alg ? pp.alg : HKS_ALG_AES;
        uint32_t ksz_out  = pp.has_key_size ? pp.key_size : 0u;
        /* Reuse secret/pub_spki after wiping wrapping key material so epilogue scrubs them too */
        secure_zero(secret, sizeof(secret));
        secure_zero(pub_spki, sizeof(pub_spki));
        secret_len = 0u;
        pub_len = 0u;
        rc = import_key_material_to_secret_pub(alg_out, &ksz_out, pp.has_key_size,
                                               pp.import_type, pp.has_import_type,
                                               HKS_KEY_TYPE_PRIVATE_KEY,
                                               pt, pt_len,
                                               secret, sizeof(secret), &secret_len,
                                               pub_spki, sizeof(pub_spki), &pub_len);
        secure_zero(pt, DIJUN_MAX_SECRET_BUF);
        free(pt);
        if (rc != HKS_SUCCESS) {
            diag_detail = "unwrap_mat";
            break;
        }
        uint32_t seal_cap = (wh.aux_u32 > 0u && wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        if (!resp_payload || !out_resp_len || seal_cap < DIJUN_OUTER_MTHW_FIXED_LEN ||
            (uint64_t)sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN > (uint64_t)resp_cap) {
            diag_detail = "resp_cap";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        /* b[0] is wrappingKeyAlias (the parent wrapping key), NOT the newly imported key's alias.
         * Use pp.key_alias (HKS_TAG_KEY_ALIAS) if provided, otherwise do not bind to wrappingKeyAlias. */
        uint32_t req_uauth_w = (!pp.no_auth_required && pp.has_user_auth_type) ? pp.user_auth_type : 0u;
        uint32_t seal_dig_w = (alg_out == HKS_ALG_SM3 && !pp.has_digest) ? HKS_DIGEST_SM3
                            : (alg_out == HKS_ALG_SM2 && !pp.has_digest) ? HKS_DIGEST_SM3
                            : pp.digest;
        rc = seal_keyblob_hw_locked(peer_uid, DIJUN_MTHW_KIND_KM3_WRAPPED,
                                    alg_out, ksz_out, pp.purpose, seal_dig_w, pp.padding, pp.block_mode,
                                    req_uauth_w, secret, secret_len, pub_spki, pub_len,
                                    0u, NULL, 0u, NULL, false,
                                    &ascope_w, pp.key_alias, pp.key_alias_len, work, seal_cap, &work_len, NULL);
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
        if (mhdr.alg == HKS_ALG_SM2) {
            uint8_t px[GM_SM2_KEY_BYTES], py[GM_SM2_KEY_BYTES];
            bool have_pub = false;
            if (pub_len > 0u && gm_sm2_decode_pub_any(pub_spki, pub_len, px, py) == 0) {
                have_pub = true;
            } else if (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED &&
                       secret_len == GM_SM2_KEY_BYTES &&
                       gm_sm2_pub_from_priv(secret, px, py) == 0) {
                have_pub = true;
            }
            if (!have_pub) {
                diag_detail = "decode_sm2_pub";
                rc = HKS_ERROR_INVALID_PUBLIC_KEY;
                break;
            }
            size_t mlen = 0u;
            if (gm_sm2_encode_hks_pub(px, py, work, sizeof(work), &mlen) != 0) {
                diag_detail = "export_sm2_mat";
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            work_len = (uint32_t)mlen;
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
            break;
        }
        OSSL_PKEY *pkey = NULL;
        if (pub_len > 0u) {
            pkey = decode_public_pkey_for_alg(mhdr.alg, pub_spki, pub_len);
        }
        if (!pkey && mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED &&
            (mhdr.alg == HKS_ALG_RSA || mhdr.alg == HKS_ALG_ECC ||
             mhdr.alg == HKS_ALG_ECDH || mhdr.alg == HKS_ALG_ED25519 ||
             mhdr.alg == HKS_ALG_X25519) && secret_len > 1u) {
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
        diag_ps = b[1];
        diag_ps_len = wh.blob_lens[1];
        diag_in_len = wh.blob_lens[0];
        rc = HKS_SUCCESS;
        memset(&pp, 0, sizeof(pp));
        if (b[1] && wh.blob_lens[1] > 0u) {
            int prc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
            if (prc != HKS_SUCCESS) {
                diag_detail = "paramset";
                rc = prc;
                break;
            }
        }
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
                struct dijun_alias_scope dscope;
                build_alias_scope(&pp, &dscope);
                delete_alias_refs_locked(peer_uid, &dscope, b[0], wh.blob_lens[0]);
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

        /* Codex R2 P0-D: Pre-validate output buffer capacity (both caller aux_u32 and wire
         * resp_cap) BEFORE touching KeyMint or writing any new .mthw file; NEVER treat
         * aux_u32 == 0 as unbounded sizeof(work). */
        uint32_t min_resp_bytes = (uint32_t)sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN;
        if (wh.aux_u32 < DIJUN_OUTER_MTHW_FIXED_LEN) {
            diag_detail = "out_cap_small";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        if (resp_cap < min_resp_bytes) {
            diag_detail = "resp_cap_small";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }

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
        {
            uint32_t upg_req_auth = (fhdr.has_chal >> 16) & 0xFFFFu;
            if (upg_req_auth != 0u) {
                int brc = (mhdr.magic == DIJUN_MTHW_MAGIC)
                              ? load_key_auth_binding_locked(peer_uid, old_ext_ref, upg_req_auth,
                                                             true, &upg_auth_bind)
                              : -1;
                if (brc != 1) {
                    free(old_certs);
                    secure_zero(old_ext_ref, sizeof(old_ext_ref));
                    secure_zero(&upg_auth_bind, sizeof(upg_auth_bind));
                    diag_detail = "auth_bind";
                    rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                    break;
                }
                upg_has_auth_bind = true;
            }
        }

        uint32_t seal_cap = (wh.aux_u32 < (uint32_t)sizeof(work))
                            ? wh.aux_u32 : (uint32_t)sizeof(work);
        if (!resp_payload || !out_resp_len || seal_cap < DIJUN_OUTER_MTHW_FIXED_LEN ||
            (uint64_t)sizeof(struct dijun_km_wire_hdr) + DIJUN_OUTER_MTHW_FIXED_LEN > (uint64_t)resp_cap) {
            free(old_certs);
            secure_zero(old_ext_ref, sizeof(old_ext_ref));
            diag_detail = "resp_cap";
            rc = HKS_ERROR_BUFFER_TOO_SMALL;
            break;
        }
        bool did_km3_upgrade = false;
        if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
            uint8_t *up_blob = NULL;
            uint32_t up_len = 0;
            km_inflight_set_stage(DIJUN_KM_STAGE_UPGRADE_KEY);
            int32_t urc = km3_upgrade_key(secret, secret_len, NULL, 0, &up_blob, &up_len);
            if (urc != 0 || !up_blob || up_len == 0u || up_len > sizeof(secret)) {
                /* Codex P0-03: Fail-Closed on KM3 key upgrade failure; keep old MTHW key intact. */
                if (up_blob) {
                    secure_zero(up_blob, up_len);
                    free(up_blob);
                }
                free(old_certs);
                secure_zero(old_ext_ref, sizeof(old_ext_ref));
                diag_detail = "km3_upgrade";
                rc = (urc != 0) ? HKS_ERROR_HARDWARE_FAILURE : HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            memcpy(secret, up_blob, up_len);
            secret_len = up_len;
            did_km3_upgrade = true;
            secure_zero(up_blob, up_len);
            free(up_blob);
        }
        struct dijun_alias_scope ascope_up;
        build_alias_scope(&pp, &ascope_up);
        uint8_t new_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(new_ext_ref, 0, sizeof(new_ext_ref));
        rc = seal_keyblob_hw_locked(peer_uid, mhdr.key_kind, mhdr.alg, mhdr.key_size,
                                    mhdr.purpose, mhdr.digest, mhdr.padding, mhdr.block_mode,
                                    (fhdr.has_chal >> 16) & 0xFFFFu,
                                    secret, secret_len, pub_spki, pub_len,
                                    fhdr.cert_cnt, old_certs, old_certs_len,
                                    fhdr.chal_sha256, (fhdr.has_chal & 1u) != 0u,
                                    &ascope_up, pp.key_alias, pp.key_alias_len,
                                    work, seal_cap, &work_len, new_ext_ref);
        free(old_certs);
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
            if (rc == HKS_SUCCESS) {
                /* Codex R2 P0-D: NEVER unlink old .mthw upon in-memory pack_km_resp1().
                 * Socket transmission may still fail or the client (HUKS SA) may crash
                 * before persisting the upgraded key reference. Retain old .mthw intact
                 * for safe fallback until explicit DIJUN_KM_OP_DELETE_KEY cleanup. */
            } else {
                /* Roll back only the newly created .mthw file; keep old_ext_ref intact. */
                if (memcmp(new_ext_ref, old_ext_ref, DIJUN_EXT_KEY_REF_LEN) != 0) {
                    if (did_km3_upgrade) {
                        delete_external_key_ref_locked(new_ext_ref);
                    } else {
                        char npath[448];
                        if (format_ext_key_path(new_ext_ref, npath, sizeof(npath)) == 0) {
                            zero_and_unlink(npath);
                        }
                    }
                }
                diag_detail = "pack_resp";
            }
        } else {
            if (did_km3_upgrade && km3_is_online()) {
                km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
                (void)km3_delete_key(secret, secret_len);
            }
            diag_detail = "seal";
        }
        secure_zero(new_ext_ref, sizeof(new_ext_ref));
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
        if (pp.has_attestation_mode && pp.attestation_mode > HKS_ATTESTATION_MODE_ANONYMOUS) {
            diag_detail = "bad_attest_mode";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        bool is_anon_attest = (pp.has_attestation_mode &&
                               pp.attestation_mode == HKS_ATTESTATION_MODE_ANONYMOUS);
        if (is_anon_attest &&
            (!pp.has_app_id || !pp.app_id || pp.app_id_len == 0u ||
             pp.app_id_len > DIJUN_DCM_ANON_MAX_APPID_LEN)) {
            diag_detail = "anon_appid_invalid";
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
        if (compute_attest_cache_hash(pp.challenge, pp.challenge_len,
                                      pp.app_id, pp.app_id_len, chal_hash) != 0) {
            free(cached_certs);
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }

        if (fhdr.cert_cnt == 4u && (fhdr.has_chal & 1u) != 0u &&
            cached_certs && cached_certs_len > 16u &&
            memcmp(chal_hash, fhdr.chal_sha256, 32) == 0) {
            if (is_anon_attest) {
                const uint8_t *c_ders[DIJUN_DCM_ANON_CERT_COUNT];
                uint32_t c_lens[DIJUN_DCM_ANON_CERT_COUNT];
                rc = extract_3certs_from_km3_blob(cached_certs, cached_certs_len, c_ders, c_lens);
                if (rc == HKS_SUCCESS) {
                    rc = pack_anon_attest_dcm_blob(pp.app_id, pp.app_id_len,
                                                   c_ders, c_lens, DIJUN_DCM_ANON_CERT_COUNT,
                                                   work, DIJUN_DCM_ANON_MAX_TOTAL_LEN, &work_len);
                }
                if (rc == HKS_SUCCESS && work_len > wh.aux_u32) {
                    rc = HKS_ERROR_BUFFER_TOO_SMALL;
                }
                if (rc == HKS_SUCCESS) {
                    rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
                }
            } else if (cached_certs_len > wh.aux_u32 || cached_certs_len > sizeof(work)) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
            } else {
                memcpy(work, cached_certs, cached_certs_len);
                work_len = cached_certs_len;
                rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
            }
            free(cached_certs);
            break;
        }
        free(cached_certs);

        /* Non-destructive attestation on KeyMint V3: mint an ephemeral hardware attestation
         * chain via km3_generate_key, ALWAYS delete the ephemeral KeyMint key_blob, and
         * NEVER overwrite or delete the primary key's key_blob or pub_spki in .mthw. */
        struct km3_key_result ares;
        uint8_t tmp_spki[1024];
        uint32_t tmp_spki_len = 0;
        rc = km3_generate_asym_hw_locked(mhdr.alg, mhdr.key_size, mhdr.purpose,
                                         pp.challenge, pp.challenge_len,
                                         pp.app_id, pp.app_id_len,
                                         is_anon_attest ? DIJUN_DCM_ANON_CERT_COUNT : 4u,
                                         &ares, tmp_spki, sizeof(tmp_spki), &tmp_spki_len);
        secure_zero(tmp_spki, sizeof(tmp_spki));
        if (rc != HKS_SUCCESS) {
            diag_detail = "km3_attest_gen";
            break;
        }

        uint8_t *anon_buf = NULL;
        uint32_t anon_len = 0u;
        bool have_4cert_cache = false;
        if (is_anon_attest) {
            anon_buf = (uint8_t *)malloc(DIJUN_DCM_ANON_MAX_TOTAL_LEN);
            if (!anon_buf) {
                rc = HKS_ERROR_MALLOC_FAIL;
            } else if (ares.cert_count < DIJUN_DCM_ANON_CERT_COUNT || !ares.certs) {
                rc = HKS_ERROR_HARDWARE_FAILURE;
            } else {
                const uint8_t *c_ders[DIJUN_DCM_ANON_CERT_COUNT];
                uint32_t c_lens[DIJUN_DCM_ANON_CERT_COUNT];
                for (uint32_t ci = 0u; ci < DIJUN_DCM_ANON_CERT_COUNT; ++ci) {
                    c_ders[ci] = ares.certs[ci].der;
                    c_lens[ci] = ares.certs[ci].der_len;
                }
                rc = pack_anon_attest_dcm_blob(pp.app_id, pp.app_id_len,
                                               c_ders, c_lens, ares.cert_count,
                                               anon_buf, DIJUN_DCM_ANON_MAX_TOTAL_LEN, &anon_len);
            }
            if (rc == HKS_SUCCESS && ares.cert_count >= 4u) {
                have_4cert_cache = (pack_km3_certs_blob(&ares, work, sizeof(work), &work_len) == HKS_SUCCESS);
            }
        } else {
            rc = pack_km3_certs_blob(&ares, work, sizeof(work), &work_len);
            have_4cert_cache = (rc == HKS_SUCCESS);
        }

        /* Validate caller output buffer capacity BEFORE updating the .mthw attestation cache
         * so a small-buffer probe stays strictly atomic. */
        if (rc == HKS_SUCCESS) {
            uint32_t final_out_len = is_anon_attest ? anon_len : work_len;
            if (final_out_len > wh.aux_u32 ||
                !resp_payload || !out_resp_len ||
                (uint64_t)sizeof(struct dijun_km_wire_hdr) + (uint64_t)final_out_len > (uint64_t)resp_cap) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
            }
        }
        if (rc == HKS_SUCCESS) {
            if (have_4cert_cache && mhdr.magic == DIJUN_MTHW_MAGIC) {
                struct dijun_ext_mthw_hdr orig_fhdr;
                uint8_t *orig_fbuf = NULL;
                size_t orig_fsz = 0u;
                int rrc = read_ext_mthw_file_locked(key_ref, &orig_fhdr, &orig_fbuf, &orig_fsz);
                if (rrc == HKS_SUCCESS) {
                    const uint8_t *orig_payload = orig_fbuf + sizeof(orig_fhdr);
                    const uint8_t *orig_pub     = orig_payload + orig_fhdr.payload_len;
                    struct dijun_ext_mthw_hdr new_fhdr = orig_fhdr;
                    /* Preserve key_kind, payload_len, pub_len, nonce, and auth-gate upper 16 bits
                     * verbatim; update ONLY attestation cache fields (cert_cnt, certs_blob, chal_sha256). */
                    new_fhdr.cert_cnt       = 4u;
                    new_fhdr.certs_blob_len = work_len;
                    memcpy(new_fhdr.chal_sha256, chal_hash, 32);
                    new_fhdr.has_chal       = (orig_fhdr.has_chal & 0xFFFF0000u) | 1u;
                    rc = write_ext_mthw_file_locked(&new_fhdr,
                                                    orig_payload, orig_fhdr.payload_len,
                                                    orig_pub, orig_fhdr.pub_len,
                                                    work, work_len);
                    secure_zero(orig_fbuf, orig_fsz);
                    free(orig_fbuf);
                } else {
                    rc = rrc;
                }
            }
            if (rc == HKS_SUCCESS) {
                if (is_anon_attest) {
                    rc = pack_km_resp1(anon_buf, anon_len, resp_payload, resp_cap, out_resp_len);
                } else {
                    rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
                }
            }
        }

        /* Always release the ephemeral KeyMint key; NEVER delete the primary key's key_blob. */
        if (ares.key_blob && ares.key_blob_len > 0u) {
            km_inflight_set_stage(DIJUN_KM_STAGE_DELETE_KEY);
            (void)km3_delete_key(ares.key_blob, ares.key_blob_len);
        }
        free(anon_buf);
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
        uint32_t eff_pad  = pp.has_padding ? pp.padding : mhdr.padding;
        uint32_t eff_dig  = pp.has_digest ? pp.digest : mhdr.digest;
        rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                           active_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                           enc ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT,
                                           b[1], wh.blob_lens[1],
                                           NULL, 0u, 0u, 0u,
                                           pp.auth_token, pp.auth_token_len);
        if (rc != HKS_SUCCESS) {
            secure_zero(active_ext_ref, sizeof(active_ext_ref));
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
        } else if (mhdr.alg == HKS_ALG_SM4) {
            uint32_t req_tlen = pp.has_ae_tag_len ? pp.ae_tag_len
                              : (pp.ae_tag && pp.ae_tag_blob_len >= 12u && pp.ae_tag_blob_len <= 16u)
                                  ? pp.ae_tag_blob_len : 16u;
            uint8_t dtag[16];
            memset(dtag, 0, sizeof(dtag));
            bool has_dtag = false;
            if (pp.ae_tag && pp.ae_tag_blob_len > 0u) {
                if (pp.ae_tag_blob_len < 12u || pp.ae_tag_blob_len > 16u ||
                    pp.ae_tag_blob_len < req_tlen) {
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                } else {
                    memcpy(dtag, pp.ae_tag, req_tlen);
                    has_dtag = true;
                }
            }
            if (rc == HKS_SUCCESS) {
                rc = do_sm4_cipher(enc, mhdr.key_size, eff_mode, eff_pad,
                                   secret, secret_len, pp.nonce, pp.nonce_len,
                                   pp.aad, pp.aad_len, dtag, req_tlen, has_dtag,
                                   b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            }
            secure_zero(dtag, sizeof(dtag));
        } else if (mhdr.alg == HKS_ALG_SM2) {
            rc = do_sm2_cipher(enc, eff_dig, eff_pad,
                               pp.has_mgf_digest, pp.has_rsa_pss_salt_len_type,
                               secret, secret_len, pub_spki, pub_len,
                               b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
        } else if (mhdr.alg == HKS_ALG_RSA) {
            if (!enc && mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_rsa_decrypt_locked(secret, secret_len,
                                                   eff_dig, eff_pad,
                                                   pp.has_mgf_digest, pp.mgf_digest,
                                                   pp.has_rsa_pss_salt_len_type,
                                                   b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            } else {
                rc = do_rsa_cipher(enc, eff_dig, eff_pad,
                                   pp.has_mgf_digest, pp.mgf_digest,
                                   pp.has_rsa_pss_salt_len_type,
                                   secret, secret_len, pub_spki, pub_len,
                                   b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            }
        } else {
            rc = HKS_ERROR_NOT_SUPPORTED;
        }
        secure_zero(active_ext_ref, sizeof(active_ext_ref));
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
        uint8_t sign_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(sign_ext_ref, 0, sizeof(sign_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      pub_spki, sizeof(pub_spki), &pub_len,
                                      sign_ext_ref, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) { secure_zero(sign_ext_ref, sizeof(sign_ext_ref)); break; }
        diag_alg = mhdr.alg; diag_purpose = mhdr.purpose;
        if (is_sign) {
            rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                               sign_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                               HKS_KEY_PURPOSE_SIGN,
                                               b[1], wh.blob_lens[1],
                                               NULL, 0u, 0u, 0u,
                                               pp.auth_token, pp.auth_token_len);
            secure_zero(sign_ext_ref, sizeof(sign_ext_ref));
            if (rc != HKS_SUCCESS) {
                diag_detail = "user_not_authenticated";
                break;
            }
        } else {
            secure_zero(sign_ext_ref, sizeof(sign_ext_ref));
        }
        uint32_t eff_dig = pp.has_digest ? pp.digest : mhdr.digest;
        uint32_t eff_pad = pp.has_padding ? pp.padding : mhdr.padding;

        if (is_sign) {
            if (mhdr.alg == HKS_ALG_SM2) {
                rc = do_sm2_sign_verify(true, eff_dig, eff_pad,
                                        pp.has_mgf_digest, pp.has_rsa_pss_salt_len_type,
                                        secret, secret_len, pub_spki, pub_len,
                                        b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            } else if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_sign_locked(secret, secret_len, mhdr.alg, eff_dig, eff_pad,
                                            pp.has_mgf_digest, pp.mgf_digest,
                                            pp.has_rsa_pss_salt_len_type, pp.rsa_pss_salt_len_type,
                                            b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            } else {
                rc = do_asym_sign_verify(true, mhdr.alg, eff_dig, eff_pad,
                                         pp.has_mgf_digest, pp.mgf_digest,
                                         pp.has_rsa_pss_salt_len_type, pp.rsa_pss_salt_len_type,
                                         secret, secret_len, pub_spki, pub_len,
                                         b[2], wh.blob_lens[2], work, sizeof(work), &work_len);
            }
            if (rc == HKS_SUCCESS) rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        } else {
            if (!b[3] || wh.blob_lens[3] == 0u || wh.blob_lens[3] > sizeof(work)) {
                diag_detail = "sig_arg"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
            }
            memcpy(work, b[3], wh.blob_lens[3]);
            if (mhdr.alg == HKS_ALG_SM2) {
                rc = do_sm2_sign_verify(false, eff_dig, eff_pad,
                                        pp.has_mgf_digest, pp.has_rsa_pss_salt_len_type,
                                        (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret : NULL,
                                        (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret_len : 0u,
                                        pub_spki, pub_len,
                                        b[2], wh.blob_lens[2], work, wh.blob_lens[3], &work_len);
            } else {
                rc = do_asym_sign_verify(false, mhdr.alg, eff_dig, eff_pad,
                                         pp.has_mgf_digest, pp.mgf_digest,
                                         pp.has_rsa_pss_salt_len_type, pp.rsa_pss_salt_len_type,
                                         (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret : NULL,
                                         (mhdr.key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? secret_len : 0u,
                                         pub_spki, pub_len,
                                         b[2], wh.blob_lens[2], work, wh.blob_lens[3], &work_len);
            }
        }
        break;
    }

    case DIJUN_KM_OP_MAC: {
        diag_op = "MAC";
        diag_ps = b[1]; diag_ps_len = wh.blob_lens[1]; diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
        if (rc != HKS_SUCCESS) { diag_detail = "paramset"; break; }
        uint8_t mac_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(mac_ext_ref, 0, sizeof(mac_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[0], wh.blob_lens[0], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, mac_ext_ref, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) { secure_zero(mac_ext_ref, sizeof(mac_ext_ref)); break; }
        diag_alg = mhdr.alg; diag_purpose = mhdr.purpose;
        rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                           mac_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                           HKS_KEY_PURPOSE_MAC,
                                           b[1], wh.blob_lens[1],
                                           NULL, 0u, 0u, 0u,
                                           pp.auth_token, pp.auth_token_len);
        secure_zero(mac_ext_ref, sizeof(mac_ext_ref));
        if (rc != HKS_SUCCESS) { diag_detail = "user_not_authenticated"; break; }
        uint32_t eff_dig = pp.has_digest ? pp.digest
                         : ((mhdr.alg == HKS_ALG_SM3 && mhdr.digest == 0u) ? HKS_DIGEST_SM3 : mhdr.digest);
        rc = do_hmac_digest(eff_dig, secret, secret_len, b[2], wh.blob_lens[2],
                            work, sizeof(work), &work_len);
        if (rc == HKS_ERROR_NOT_SUPPORTED) {
            diag_detail = "unsupported_digest";
            break;
        }
        if (rc == HKS_SUCCESS) {
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        }
        break;
    }

    case DIJUN_KM_OP_AGREE_KEY: {
        diag_op = "AGREE_KEY";
        diag_ps = b[0]; diag_ps_len = wh.blob_lens[0]; diag_in_len = wh.blob_lens[2];
        rc = parse_hks_paramset(b[0], wh.blob_lens[0], &pp);
        if (rc != HKS_SUCCESS || !b[1] || !b[2]) {
            diag_detail = "paramset_or_arg"; rc = HKS_ERROR_INVALID_ARGUMENT; break;
        }
        uint8_t agree_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(agree_ext_ref, 0, sizeof(agree_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, agree_ext_ref, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) { secure_zero(agree_ext_ref, sizeof(agree_ext_ref)); break; }
        rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                           agree_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                           HKS_KEY_PURPOSE_AGREE,
                                           b[0], wh.blob_lens[0],
                                           NULL, 0u, 0u, 0u,
                                           pp.auth_token, pp.auth_token_len);
        secure_zero(agree_ext_ref, sizeof(agree_ext_ref));
        if (rc != HKS_SUCCESS) { diag_detail = "user_not_authenticated"; break; }
        if (mhdr.key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) { rc = HKS_ERROR_NOT_SUPPORTED; break; }
        bool has_ag = pp.has_agree_alg || (pp.has_alg && (pp.alg == HKS_ALG_ECDH || pp.alg == HKS_ALG_X25519));
        uint32_t ag_opt = pp.has_agree_alg ? pp.agree_alg : pp.alg;
        rc = do_key_agree(mhdr.alg, ag_opt, has_ag,
                          secret, secret_len, b[2], wh.blob_lens[2],
                          work, sizeof(work), &work_len);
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
        if (pp.has_derive_alg && pp.has_alg && is_kdf_alg(pp.alg) && pp.alg != pp.derive_alg) {
            diag_detail = "derive_alg_conflict";
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        uint8_t derive_ext_ref[DIJUN_EXT_KEY_REF_LEN];
        memset(derive_ext_ref, 0, sizeof(derive_ext_ref));
        rc = unseal_keyblob_hw_locked(peer_uid, b[1], wh.blob_lens[1], &mhdr,
                                      secret, sizeof(secret), &secret_len,
                                      NULL, 0u, NULL, derive_ext_ref, NULL, NULL, NULL, &diag_detail);
        if (rc != HKS_SUCCESS) { secure_zero(derive_ext_ref, sizeof(derive_ext_ref)); break; }
        rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                           derive_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                           HKS_KEY_PURPOSE_DERIVE,
                                           b[0], wh.blob_lens[0],
                                           NULL, 0u, 0u, 0u,
                                           pp.auth_token, pp.auth_token_len);
        secure_zero(derive_ext_ref, sizeof(derive_ext_ref));
        if (rc != HKS_SUCCESS) { diag_detail = "user_not_authenticated"; break; }
        uint32_t out_bytes = pp.derive_size ? pp.derive_size : 32u;
        if (out_bytes > sizeof(work)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
        uint32_t alg_d = pp.has_derive_alg ? pp.derive_alg
                       : (pp.has_alg && is_kdf_alg(pp.alg)) ? pp.alg
                       : is_kdf_alg(mhdr.alg) ? mhdr.alg
                       : HKS_ALG_HKDF;
        uint32_t dig_d = pp.has_digest ? pp.digest
                       : ((alg_d == HKS_ALG_GMKDF) ? HKS_DIGEST_SM3 : mhdr.digest);
        rc = do_derive_key_unified(alg_d, dig_d, pp.has_digest,
                                   secret, secret_len,
                                   pp.pwd, pp.pwd_len,
                                   pp.salt, pp.salt_len,
                                   pp.info, pp.info_len,
                                   pp.iter, pp.has_iter,
                                   work, out_bytes);
        if (rc == HKS_ERROR_NOT_SUPPORTED) {
            diag_detail = "unsupported_derive_or_digest";
            break;
        }
        if (rc == HKS_SUCCESS) {
            work_len = out_bytes;
            rc = pack_km_resp1(work, work_len, resp_payload, resp_cap, out_resp_len);
        }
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
            bool     init_was_auth_gated = (init_ua != 0u);
            bool     init_has_auth_purpose = false;
            uint32_t init_key_purpose = 0u;
            uint32_t init_key_auth_purpose = 0u;
            uint32_t eff_chal_type = HKS_CHALLENGE_TYPE_NORMAL;
            uint32_t eff_chal_pos  = 0u;
            uint8_t  init_chal[32];
            uint32_t init_chal_len = 0u;
            memset(init_chal, 0, sizeof(init_chal));

            if (init_ua != 0u) {
                struct djtk_auth_param_meta init_meta;
                int mrc = parse_hks_auth_meta(b[1], wh.blob_lens[1], &init_meta);
                if (mrc != HKS_SUCCESS) {
                    rc = mrc;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }
                if (init_meta.has_challenge_type && init_meta.challenge_type > HKS_CHALLENGE_TYPE_NONE) {
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }
                if (init_meta.has_challenge_pos && init_meta.challenge_pos > 3u) {
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }
                if (!(pp.auth_token && pp.auth_token_len > 0u) &&
                    (init_meta.has_dup_conflict || init_meta.has_invalid_atl ||
                     init_meta.seen_zero_timeout ||
                     (init_meta.has_specific_user_id && init_meta.specific_user_id < 0) ||
                     (init_meta.has_front_user_id && init_meta.front_user_id < 0))) {
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }

                /* Always require hardware-GCM-sealed .auth sidecar; NEVER fall back to untrusted outer mhdr.reserved */
                struct dijun_key_auth_binding_plain init_bind;
                memset(&init_bind, 0, sizeof(init_bind));
                if (mhdr.magic != DIJUN_MTHW_MAGIC ||
                    load_key_auth_binding_locked(peer_uid, init_ext_ref, init_ua,
                                                 true, &init_bind) != 1) {
                    secure_zero(&init_bind, sizeof(init_bind));
                    rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }

                bool key_has_ct = (init_bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_TYPE) != 0u;
                uint32_t key_ct = key_has_ct ? init_bind.challenge_type : HKS_CHALLENGE_TYPE_NORMAL;
                bool key_has_cp = (init_bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_CHAL_POS) != 0u;
                uint32_t key_cp = init_bind.challenge_pos;
                init_has_auth_purpose = (init_bind.flags & DIJUN_MTHW_AUTH_FLAG_HAS_AUTH_PURPOSE) != 0u;
                init_key_purpose      = init_bind.key_purpose;
                init_key_auth_purpose = init_bind.key_auth_purpose;
                secure_zero(&init_bind, sizeof(init_bind));

                /* Never permit caller INIT paramSet to downgrade key policy to challenge-less NONE */
                if ((!key_has_ct || key_ct != HKS_CHALLENGE_TYPE_NONE) &&
                    init_meta.has_challenge_type && init_meta.challenge_type == HKS_CHALLENGE_TYPE_NONE) {
                    rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    break;
                }
                if (key_has_ct) {
                    eff_chal_type = key_ct;
                } else if (init_meta.has_challenge_type) {
                    eff_chal_type = init_meta.challenge_type;
                }
                if (key_has_cp) {
                    if (init_meta.has_challenge_pos && init_meta.challenge_pos != key_cp) {
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                        secure_zero(init_ext_ref, sizeof(init_ext_ref));
                        break;
                    }
                    eff_chal_pos = key_cp;
                } else if (init_meta.has_challenge_pos) {
                    eff_chal_pos = init_meta.challenge_pos;
                }

                bool init_purpose_exempt = (pp.has_purpose &&
                    djtk_purpose_is_exempt(init_has_auth_purpose, init_key_purpose,
                                           init_key_auth_purpose, pp.purpose));

                if (pp.auth_token && pp.auth_token_len > 0u) {
                    rc = verify_djtk_auth_token_locked(peer_uid, &mhdr,
                                                       init_ext_ref, (mhdr.magic == DIJUN_MTHW_MAGIC),
                                                       0u,
                                                       b[1], wh.blob_lens[1],
                                                       NULL, 0u, eff_chal_type, eff_chal_pos,
                                                       pp.auth_token, pp.auth_token_len);
                    if (rc != HKS_SUCCESS) {
                        sec_diag_log_km_err_detail("INIT_AUTH", "user_not_authenticated", rc, peer_uid,
                                                   mhdr.alg, pp.block_mode, pp.purpose,
                                                   pp.nonce_len, wh.blob_lens[0], 0, 0, b[1], wh.blob_lens[1]);
                        secure_zero(init_ext_ref, sizeof(init_ext_ref));
                        break;
                    }
                    init_ua = 0u; /* authenticated at INIT */
                } else if (init_purpose_exempt) {
                    /* Non-auth purpose (per sealed KEY_AUTH_PURPOSE): emit 0B challenge while
                     * keeping s->user_auth_type armed so UPDATE/FINISH cannot pivot to a gated purpose. */
                    init_chal_len = 0u;
                } else if (eff_chal_type == HKS_CHALLENGE_TYPE_CUSTOM) {
                    if (g_ossl.RAND_bytes(init_chal, 8u) != 1) {
                        rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                        secure_zero(init_ext_ref, sizeof(init_ext_ref));
                        break;
                    }
                    init_chal_len = 8u;
                } else if (eff_chal_type == HKS_CHALLENGE_TYPE_NORMAL) {
                    if (g_ossl.RAND_bytes(init_chal, 32u) != 1) {
                        rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                        secure_zero(init_ext_ref, sizeof(init_ext_ref));
                        break;
                    }
                    init_chal_len = 32u;
                }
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
            __atomic_fetch_add(&g_active_session_count, 1u, __ATOMIC_RELEASE);
            s->last_seq   = g_km_seq++;
            s->owner_fd   = client_fd;
            s->owner_uid  = peer_uid;
            s->handle     = alloc_km_handle_locked();
            s->alg        = mhdr.alg;
            s->key_size   = mhdr.key_size;
            s->purpose          = pp.purpose ? pp.purpose : mhdr.purpose;
            s->purpose_explicit = (pp.has_purpose && pp.purpose != 0u);
            s->digest           = pp.has_digest ? pp.digest : mhdr.digest;
            s->digest_explicit  = pp.has_digest;
            s->padding    = pp.has_padding ? pp.padding : mhdr.padding;
            s->block_mode = pp.block_mode ? pp.block_mode : mhdr.block_mode;
            s->mgf_digest = pp.mgf_digest;
            s->has_mgf_digest = pp.has_mgf_digest;
            s->rsa_pss_salt_len_type = pp.rsa_pss_salt_len_type;
            s->has_rsa_pss_salt_len_type = pp.has_rsa_pss_salt_len_type;
            if (pp.has_derive_alg) {
                s->derive_alg = pp.derive_alg;
                s->has_derive_alg = true;
            } else if (pp.has_alg && is_kdf_alg(pp.alg)) {
                s->derive_alg = pp.alg;
                s->has_derive_alg = true;
            }
            if (pp.has_derive_size) s->derive_size = pp.derive_size;
            if (pp.has_agree_alg) {
                s->agree_alg = pp.agree_alg;
                s->has_agree_alg = true;
            } else if (pp.has_alg && (pp.alg == HKS_ALG_ECDH || pp.alg == HKS_ALG_X25519)) {
                s->agree_alg = pp.alg;
                s->has_agree_alg = true;
            }
            if (pp.has_iter) { s->iter = pp.iter; s->has_iter = true; }
            if (pp.pwd && pp.pwd_len > 0u) {
                if (pp.pwd_len > sizeof(s->pwd)) {
                    free_session_locked(s);
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    break;
                }
                memcpy(s->pwd, pp.pwd, pp.pwd_len);
                s->pwd_len = pp.pwd_len;
                s->has_pwd = true;
            }
            if (pp.salt && pp.salt_len > 0u) {
                if (pp.salt_len > sizeof(s->salt)) {
                    free_session_locked(s);
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    break;
                }
                memcpy(s->salt, pp.salt, pp.salt_len);
                s->salt_len = pp.salt_len;
            }
            if (pp.info && pp.info_len > 0u) {
                if (pp.info_len > sizeof(s->info)) {
                    free_session_locked(s);
                    secure_zero(init_ext_ref, sizeof(init_ext_ref));
                    rc = HKS_ERROR_INVALID_ARGUMENT;
                    break;
                }
                memcpy(s->info, pp.info, pp.info_len);
                s->info_len = pp.info_len;
            }
            s->key_kind   = mhdr.key_kind;
            s->ae_tag_len = pp.ae_tag_len ? pp.ae_tag_len : 16u;
            s->ae_tag_len_explicit = pp.has_ae_tag_len;
            s->user_auth_type       = init_ua;
            s->was_auth_gated       = init_was_auth_gated;
            s->auth_verified        = (init_was_auth_gated && init_ua == 0u);
            s->has_key_auth_purpose = init_has_auth_purpose;
            s->key_purpose          = init_key_purpose;
            s->key_auth_purpose     = init_key_auth_purpose;
            memcpy(s->auth_mthw_reserved, mhdr.reserved, sizeof(s->auth_mthw_reserved));
            if (init_chal_len > 0u) {
                memcpy(s->auth_challenge, init_chal, init_chal_len);
                s->auth_challenge_len  = init_chal_len;
                s->auth_challenge_type = eff_chal_type;
                s->auth_challenge_pos  = eff_chal_pos;
            }
            secure_zero(init_chal, sizeof(init_chal));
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
            rc = pack_km_resp2((const uint8_t *)&s->handle, sizeof(s->handle),
                               s->auth_challenge_len > 0u ? s->auth_challenge : NULL,
                               s->auth_challenge_len,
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
                /* Verify supplied auth_token BEFORE mutating session parameters so failed
                 * authentication leaves session state cleanly untouched. */
                if (s->user_auth_type != 0u && pp.auth_token && pp.auth_token_len > 0u) {
                    struct dijun_mthw_hdr tmp_mh;
                    memset(&tmp_mh, 0, sizeof(tmp_mh));
                    memcpy(tmp_mh.reserved, s->auth_mthw_reserved, sizeof(tmp_mh.reserved));
                    uint16_t cur_ua = (uint16_t)(s->user_auth_type & 0xFFFFu);
                    memcpy(tmp_mh.reserved, &cur_ua, sizeof(cur_ua));
                    int arc = verify_djtk_auth_token_locked(peer_uid, &tmp_mh,
                                                            s->ext_ref, s->has_ext_ref,
                                                            0u,
                                                            b[1], wh.blob_lens[1],
                                                            s->auth_challenge, s->auth_challenge_len,
                                                            s->auth_challenge_type, s->auth_challenge_pos,
                                                            pp.auth_token, pp.auth_token_len);
                    if (arc != HKS_SUCCESS) {
                        rc = arc;
                        break;
                    }
                    s->user_auth_type = 0u;
                    s->auth_verified = true;
                    secure_zero(s->auth_challenge, sizeof(s->auth_challenge));
                    s->auth_challenge_len = 0u;
                }
                if (s->evp_ctx != NULL || s->sm4_ctx != NULL) {
                    if (!aes_stream_params_compatible(s, &pp)) {
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                        break;
                    }
                } else {
                    if (pp.has_purpose && pp.purpose != 0u) {
                        s->purpose = pp.purpose;
                        s->purpose_explicit = true;
                    }
                    if (pp.has_digest) { s->digest = pp.digest; s->digest_explicit = true; }
                    if (pp.has_padding) s->padding = pp.padding;
                    if (pp.block_mode != 0u) s->block_mode = pp.block_mode;
                    if (pp.has_mgf_digest) { s->mgf_digest = pp.mgf_digest; s->has_mgf_digest = true; }
                    if (pp.has_rsa_pss_salt_len_type) {
                        s->rsa_pss_salt_len_type = pp.rsa_pss_salt_len_type;
                        s->has_rsa_pss_salt_len_type = true;
                    }
                    if (pp.has_derive_alg) { s->derive_alg = pp.derive_alg; s->has_derive_alg = true; }
                    else if (pp.has_alg && is_kdf_alg(pp.alg)) { s->derive_alg = pp.alg; s->has_derive_alg = true; }
                    if (pp.has_derive_size) s->derive_size = pp.derive_size;
                    if (pp.has_agree_alg) { s->agree_alg = pp.agree_alg; s->has_agree_alg = true; }
                    else if (pp.has_alg && (pp.alg == HKS_ALG_ECDH || pp.alg == HKS_ALG_X25519)) {
                        s->agree_alg = pp.alg; s->has_agree_alg = true;
                    }
                    if (pp.has_iter) { s->iter = pp.iter; s->has_iter = true; }
                    if (pp.pwd && pp.pwd_len > 0u) {
                        if (pp.pwd_len > sizeof(s->pwd)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
                        memcpy(s->pwd, pp.pwd, pp.pwd_len);
                        s->pwd_len = pp.pwd_len;
                        s->has_pwd = true;
                    }
                    if (pp.salt && pp.salt_len > 0u) {
                        if (pp.salt_len > sizeof(s->salt)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
                        memcpy(s->salt, pp.salt, pp.salt_len);
                        s->salt_len = pp.salt_len;
                    }
                    if (pp.info && pp.info_len > 0u) {
                        if (pp.info_len > sizeof(s->info)) { rc = HKS_ERROR_INVALID_ARGUMENT; break; }
                        memcpy(s->info, pp.info, pp.info_len);
                        s->info_len = pp.info_len;
                    }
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
        bool sm4_stream_enc = false;
        if (in_len > 0u &&
            (s->sm4_ctx != NULL ||
             (s->buf_len == 0u && wh.aux_u32 > 0u && sm4_session_can_stream(s, &sm4_stream_enc)))) {
            if (s->sm4_ctx != NULL) {
                sm4_stream_enc = s->stream_encrypt;
            }
            if (in_len > sizeof(work) - 32u) {
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            bool just_inited = false;
            if (s->sm4_ctx == NULL) {
                rc = sm4_session_stream_init_locked(s, sm4_stream_enc);
                if (rc != HKS_SUCCESS) break;
                just_inited = true;
            }
            size_t max_resp_out = (resp_cap > sizeof(struct dijun_km_wire_hdr))
                                      ? (size_t)(resp_cap - sizeof(struct dijun_km_wire_hdr))
                                      : 0u;
            size_t out_cap = (size_t)wh.aux_u32;
            if (out_cap > sizeof(work)) out_cap = sizeof(work);
            if (out_cap > max_resp_out) out_cap = max_resp_out;
            size_t need_out = gm_sm4_stream_expected_update_out(s->sm4_ctx, in_len);
            if (need_out > out_cap || (uint64_t)need_out + 16ULL > (uint64_t)sizeof(work)) {
                if (just_inited) {
                    gm_sm4_stream_clear(s->sm4_ctx);
                    free(s->sm4_ctx);
                    s->sm4_ctx = NULL;
                }
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            size_t olen = 0u;
            int urc = gm_sm4_stream_update(s->sm4_ctx, b[2], in_len, work, out_cap, &olen);
            if (urc != 0 || olen > out_cap) {
                free_session_locked(s);
                rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
                break;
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
        bool is_noncipher_update =
            ((s->purpose & (HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY |
                            HKS_KEY_PURPOSE_MAC | HKS_KEY_PURPOSE_AGREE |
                            HKS_KEY_PURPOSE_DERIVE)) != 0u) &&
            ((s->purpose & (HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT |
                            HKS_KEY_PURPOSE_WRAP | HKS_KEY_PURPOSE_UNWRAP)) == 0u);
        if (is_noncipher_update) {
            rc = pack_km_resp0_preserve(resp_payload, resp_cap, out_resp_len);
        } else {
            rc = pack_km_resp1(NULL, 0u, resp_payload, resp_cap, out_resp_len);
        }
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
        diag_alg = s->alg;
        km_inflight_set_alg(s->alg);
        memset(&pp, 0, sizeof(pp));
        if (b[1] && wh.blob_lens[1] > 0u) {
            int prc = parse_hks_paramset(b[1], wh.blob_lens[1], &pp);
            if (prc == HKS_SUCCESS) {
                if (s->evp_ctx != NULL || s->sm4_ctx != NULL) {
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
                    if (pp.has_digest) { s->digest = pp.digest; s->digest_explicit = true; }
                    if (pp.has_padding) s->padding = pp.padding;
                    if (pp.block_mode != 0u) s->block_mode = pp.block_mode;
                    if (pp.has_mgf_digest) { s->mgf_digest = pp.mgf_digest; s->has_mgf_digest = true; }
                    if (pp.has_rsa_pss_salt_len_type) {
                        s->rsa_pss_salt_len_type = pp.rsa_pss_salt_len_type;
                        s->has_rsa_pss_salt_len_type = true;
                    }
                    if (pp.has_derive_alg && pp.has_alg && is_kdf_alg(pp.alg) && pp.alg != pp.derive_alg) {
                        free_session_locked(s);
                        rc = HKS_ERROR_INVALID_ARGUMENT;
                        break;
                    }
                    if (pp.has_derive_alg) { s->derive_alg = pp.derive_alg; s->has_derive_alg = true; }
                    else if (pp.has_alg && is_kdf_alg(pp.alg)) { s->derive_alg = pp.alg; s->has_derive_alg = true; }
                    if (pp.has_derive_size) s->derive_size = pp.derive_size;
                    if (pp.has_agree_alg) { s->agree_alg = pp.agree_alg; s->has_agree_alg = true; }
                    else if (pp.has_alg && (pp.alg == HKS_ALG_ECDH || pp.alg == HKS_ALG_X25519)) {
                        s->agree_alg = pp.alg; s->has_agree_alg = true;
                    }
                    if (pp.has_iter) { s->iter = pp.iter; s->has_iter = true; }
                    if (pp.pwd && pp.pwd_len > 0u) {
                        if (pp.pwd_len > sizeof(s->pwd)) {
                            free_session_locked(s);
                            rc = HKS_ERROR_INVALID_ARGUMENT;
                            break;
                        }
                        memcpy(s->pwd, pp.pwd, pp.pwd_len);
                        s->pwd_len = pp.pwd_len;
                        s->has_pwd = true;
                    }
                    if (pp.salt && pp.salt_len > 0u) {
                        if (pp.salt_len > sizeof(s->salt)) {
                            free_session_locked(s);
                            rc = HKS_ERROR_INVALID_ARGUMENT;
                            break;
                        }
                        memcpy(s->salt, pp.salt, pp.salt_len);
                        s->salt_len = pp.salt_len;
                    }
                    if (pp.info && pp.info_len > 0u) {
                        if (pp.info_len > sizeof(s->info)) {
                            free_session_locked(s);
                            rc = HKS_ERROR_INVALID_ARGUMENT;
                            break;
                        }
                        memcpy(s->info, pp.info, pp.info_len);
                        s->info_len = pp.info_len;
                    }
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
                    memcpy(tmp_mh.reserved, s->auth_mthw_reserved, sizeof(tmp_mh.reserved));
                    uint16_t cur_ua = (uint16_t)(s->user_auth_type & 0xFFFFu);
                    memcpy(tmp_mh.reserved, &cur_ua, sizeof(cur_ua));
                    int arc = verify_djtk_auth_token_locked(peer_uid, &tmp_mh,
                                                            s->ext_ref, s->has_ext_ref,
                                                            0u,
                                                            b[1], wh.blob_lens[1],
                                                            s->auth_challenge, s->auth_challenge_len,
                                                            s->auth_challenge_type, s->auth_challenge_pos,
                                                            pp.auth_token, pp.auth_token_len);
                    if (arc != HKS_SUCCESS) {
                        free_session_locked(s);
                        rc = arc;
                        break;
                    }
                    s->user_auth_type = 0u;
                    s->auth_verified = true;
                    secure_zero(s->auth_challenge, sizeof(s->auth_challenge));
                    s->auth_challenge_len = 0u;
                }
            }
        }
        uint32_t fin_in_len = b[2] ? wh.blob_lens[2] : 0u;
        const uint8_t *fin_in = b[2];

        /* Finalize active streaming AES context (GCM encrypt/detached-tag decrypt / CBC / CTR / ECB) */
        if (s->evp_ctx != NULL) {
            if (s->user_auth_type != 0u &&
                !djtk_purpose_is_exempt(s->has_key_auth_purpose, s->key_purpose, s->key_auth_purpose,
                                        s->stream_encrypt ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT)) {
                free_session_locked(s);
                rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                break;
            }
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

        /* Finalize active streaming SM4 context (GCM/CBC/ECB/CTR/OFB/CFB128) */
        if (s->sm4_ctx != NULL) {
            if (s->user_auth_type != 0u &&
                !djtk_purpose_is_exempt(s->has_key_auth_purpose, s->key_purpose, s->key_auth_purpose,
                                        s->stream_encrypt ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT)) {
                free_session_locked(s);
                rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                break;
            }
            uint64_t final_tail = 0ULL;
            if (s->block_mode == HKS_MODE_GCM && s->stream_encrypt) {
                final_tail = (uint64_t)s->stream_tag_bytes + (s->stream_append_nonce ? 12ULL : 0ULL);
            } else {
                final_tail = 32ULL;
            }
            if ((uint64_t)fin_in_len + 32ULL + final_tail > (uint64_t)sizeof(work)) {
                free_session_locked(s);
                rc = HKS_ERROR_BUFFER_TOO_SMALL;
                break;
            }
            size_t l1 = 0u, l2 = 0u;
            int urc = 0;
            if (fin_in_len > 0u && fin_in) {
                urc = gm_sm4_stream_update(s->sm4_ctx, fin_in, fin_in_len, work, sizeof(work), &l1);
            }
            uint8_t tag_buf[16];
            memset(tag_buf, 0, sizeof(tag_buf));
            uint32_t tlen_arg = 0u;
            uint8_t *tag_ptr = NULL;
            if (urc == 0 && s->block_mode == HKS_MODE_GCM) {
                tlen_arg = s->stream_tag_bytes;
                tag_ptr = tag_buf;
                if (!s->stream_encrypt) {
                    if (!s->has_ae_tag || tlen_arg < 12u || tlen_arg > sizeof(tag_buf)) {
                        urc = -1;
                    } else {
                        memcpy(tag_buf, s->ae_tag, tlen_arg);
                    }
                }
            }
            int frc = (urc == 0)
                          ? gm_sm4_stream_finish(s->sm4_ctx, work + l1, sizeof(work) - l1, &l2, tag_ptr, tlen_arg)
                          : urc;
            if (frc == 0 && s->block_mode == HKS_MODE_GCM && s->stream_encrypt) {
                uint64_t gcm_extra = (uint64_t)tlen_arg + (s->stream_append_nonce ? 12ULL : 0ULL);
                if (l1 + l2 + gcm_extra > sizeof(work)) {
                    frc = -1;
                } else {
                    memcpy(work + l1 + l2, tag_buf, tlen_arg);
                    if (s->stream_append_nonce) {
                        memcpy(work + l1 + l2 + tlen_arg, s->stream_auto_nonce, sizeof(s->stream_auto_nonce));
                    }
                }
            }
            secure_zero(tag_buf, sizeof(tag_buf));
            if (frc != 0) {
                secure_zero(work, sizeof(work));
                rc = (frc == -2) ? HKS_ERROR_VERIFICATION_FAILED : HKS_ERROR_CRYPTO_ENGINE_ERROR;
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

        /* Multi-stage verify: Update(msg) followed by Finish(signature) - asymmetric public-key only */
        if ((s->purpose & HKS_KEY_PURPOSE_VERIFY) != 0u &&
            (s->purpose & (HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_DERIVE |
                           HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT)) == 0u &&
            (s->alg == HKS_ALG_RSA || s->alg == HKS_ALG_ECC ||
             s->alg == HKS_ALG_ED25519 || s->alg == HKS_ALG_SM2) &&
            !is_kdf_alg(pp.alg) && !pp.has_derive_alg && !s->has_derive_alg) {
            if (!fin_in || fin_in_len == 0u || fin_in_len > sizeof(work)) {
                rc = HKS_ERROR_INVALID_ARGUMENT;
            } else {
                memcpy(work, fin_in, fin_in_len);
                const uint8_t *vmsg = s->buf ? s->buf : (const uint8_t *)"";
                if (s->alg == HKS_ALG_SM2) {
                    rc = do_sm2_sign_verify(false, s->digest, s->padding,
                                            s->has_mgf_digest, s->has_rsa_pss_salt_len_type,
                                            (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret : NULL,
                                            (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret_len : 0u,
                                            s->pub_spki, s->pub_len,
                                            vmsg, (uint32_t)s->buf_len, work, fin_in_len, &work_len);
                } else {
                    rc = do_asym_sign_verify(false, s->alg, s->digest, s->padding,
                                             s->has_mgf_digest, s->mgf_digest,
                                             s->has_rsa_pss_salt_len_type, s->rsa_pss_salt_len_type,
                                             (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret : NULL,
                                             (s->key_kind == DIJUN_MTHW_KIND_KM3_WRAPPED) ? s->secret_len : 0u,
                                             s->pub_spki, s->pub_len,
                                             vmsg, (uint32_t)s->buf_len, work, fin_in_len, &work_len);
                }
            }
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

        bool enc = false;
        int cpres = resolve_session_cipher_purpose(s->purpose, s->purpose_explicit, s->has_ae_tag, &enc);
        /* Pure public-key VERIFY was already dispatched above; every remaining FINISH branch
         * consumes unsealed key material (including HKDF/PBKDF2/GMKDF via pp.alg or derive_alg).
         * Resolve the exact single-bit purpose that will actually execute and Fail-Closed unless
         * sealed HKS_TAG_KEY_AUTH_PURPOSE explicitly exempts it (and key_purpose allows it). */
        if (s->user_auth_type != 0u) {
            uint32_t fin_op_purpose = 0u;
            if (cpres == 1) {
                fin_op_purpose = enc ? HKS_KEY_PURPOSE_ENCRYPT : HKS_KEY_PURPOSE_DECRYPT;
            } else if (cpres == 0) {
                if ((s->purpose & HKS_KEY_PURPOSE_DERIVE) != 0u ||
                    is_kdf_alg(s->alg) || is_kdf_alg(pp.alg) ||
                    s->has_derive_alg || pp.has_derive_alg) {
                    fin_op_purpose = HKS_KEY_PURPOSE_DERIVE;
                } else if ((s->purpose & HKS_KEY_PURPOSE_MAC) != 0u &&
                           (s->alg == HKS_ALG_HMAC || s->alg == HKS_ALG_SM3)) {
                    fin_op_purpose = HKS_KEY_PURPOSE_MAC;
                } else if ((s->purpose & HKS_KEY_PURPOSE_SIGN) != 0u) {
                    fin_op_purpose = HKS_KEY_PURPOSE_SIGN;
                } else if ((s->purpose & HKS_KEY_PURPOSE_AGREE) != 0u) {
                    fin_op_purpose = HKS_KEY_PURPOSE_AGREE;
                }
            }
            if (!djtk_purpose_is_exempt(s->has_key_auth_purpose, s->key_purpose,
                                        s->key_auth_purpose, fin_op_purpose)) {
                rc = HKS_ERROR_KEY_USER_NOT_AUTHENTICATED;
                sec_diag_log_km_err_detail("FINISH_AUTH", "user_not_authenticated", rc, peer_uid,
                                           s->alg, s->block_mode, s->purpose, s->iv_len, msg_len,
                                           s->has_ae_tag ? 1 : 0, s->has_payload_len ? 1 : 0,
                                           b[1], wh.blob_lens[1]);
                free_session_locked(s);
                break;
            }
        }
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
                if (!s->was_auth_gated && !enc && rc == HKS_ERROR_VERIFICATION_FAILED && s->block_mode == HKS_MODE_GCM) {
                    rc = try_historical_aes_decrypt_locked(peer_uid, s->ext_ref, s->has_ext_ref,
                                                           s->key_size, s->iv, s->iv_len,
                                                           s->aad, s->aad_len, s->ae_tag, ftlen, s->has_ae_tag,
                                                           s->payload_len, s->has_payload_len,
                                                           msg_ptr, msg_len,
                                                           work, sizeof(work), &work_len);
                }
            } else if (s->alg == HKS_ALG_SM4) {
                uint32_t ftlen = s->ae_tag_len ? s->ae_tag_len : 16u;
                rc = do_sm4_cipher(enc, s->key_size, s->block_mode, s->padding,
                                   s->secret, s->secret_len, s->iv, s->iv_len,
                                   s->aad, s->aad_len, s->ae_tag, ftlen, s->has_ae_tag,
                                   msg_ptr, msg_len, work, sizeof(work), &work_len);
            } else if (s->alg == HKS_ALG_SM2) {
                rc = do_sm2_cipher(enc, s->digest, s->padding,
                                   s->has_mgf_digest, s->has_rsa_pss_salt_len_type,
                                   s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                   msg_ptr, msg_len, work, sizeof(work), &work_len);
            } else if (s->alg == HKS_ALG_RSA) {
                if (!enc && s->key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                    rc = km3_direct_rsa_decrypt_locked(s->secret, s->secret_len,
                                                       s->digest, s->padding,
                                                       s->has_mgf_digest, s->mgf_digest,
                                                       s->has_rsa_pss_salt_len_type,
                                                       msg_ptr, msg_len, work, sizeof(work), &work_len);
                } else {
                    rc = do_rsa_cipher(enc, s->digest, s->padding,
                                       s->has_mgf_digest, s->mgf_digest,
                                       s->has_rsa_pss_salt_len_type,
                                       s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                       msg_ptr, msg_len, work, sizeof(work), &work_len);
                }
            } else {
                rc = HKS_ERROR_NOT_SUPPORTED;
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_DERIVE) != 0u ||
                   is_kdf_alg(s->alg) || is_kdf_alg(pp.alg) ||
                   s->has_derive_alg || pp.has_derive_alg) {
            uint32_t out_bytes = pp.derive_size ? pp.derive_size
                               : (s->derive_size ? s->derive_size : 32u);
            if (out_bytes > sizeof(work)) {
                rc = HKS_ERROR_INVALID_ARGUMENT;
            } else {
                uint32_t d_alg = s->has_derive_alg ? s->derive_alg
                               : is_kdf_alg(s->alg) ? s->alg
                               : HKS_ALG_HKDF;
                const uint8_t *eff_pwd  = s->has_pwd ? s->pwd : NULL;
                uint32_t eff_pwd_len    = s->has_pwd ? s->pwd_len : 0u;
                const uint8_t *eff_salt = s->salt_len > 0u ? s->salt : NULL;
                uint32_t eff_salt_len   = s->salt_len;
                const uint8_t *eff_info = s->info_len > 0u ? s->info : NULL;
                uint32_t eff_info_len   = s->info_len;
                uint32_t d_dig = s->digest_explicit ? s->digest
                               : ((d_alg == HKS_ALG_GMKDF) ? HKS_DIGEST_SM3 : s->digest);
                rc = do_derive_key_unified(d_alg, d_dig, s->digest_explicit,
                                           s->secret, s->secret_len,
                                           eff_pwd, eff_pwd_len,
                                           eff_salt, eff_salt_len,
                                           eff_info, eff_info_len,
                                           s->iter, s->has_iter,
                                           work, out_bytes);
                if (rc == HKS_SUCCESS) work_len = out_bytes;
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_MAC) != 0u &&
                   (s->alg == HKS_ALG_HMAC || s->alg == HKS_ALG_SM3)) {
            uint32_t eff_dig = (s->alg == HKS_ALG_SM3 && s->digest == 0u) ? HKS_DIGEST_SM3 : s->digest;
            rc = do_hmac_digest(eff_dig, s->secret, s->secret_len, msg_ptr, msg_len,
                                work, sizeof(work), &work_len);
        } else if ((s->purpose & HKS_KEY_PURPOSE_SIGN) != 0u) {
            if (s->alg == HKS_ALG_SM2) {
                rc = do_sm2_sign_verify(true, s->digest, s->padding,
                                        s->has_mgf_digest, s->has_rsa_pss_salt_len_type,
                                        s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                        msg_ptr, msg_len, work, sizeof(work), &work_len);
            } else if (s->key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = km3_direct_sign_locked(s->secret, s->secret_len, s->alg, s->digest, s->padding,
                                            s->has_mgf_digest, s->mgf_digest,
                                            s->has_rsa_pss_salt_len_type, s->rsa_pss_salt_len_type,
                                            msg_ptr, msg_len, work, sizeof(work), &work_len);
            } else {
                rc = do_asym_sign_verify(true, s->alg, s->digest, s->padding,
                                         s->has_mgf_digest, s->mgf_digest,
                                         s->has_rsa_pss_salt_len_type, s->rsa_pss_salt_len_type,
                                         s->secret, s->secret_len, s->pub_spki, s->pub_len,
                                         msg_ptr, msg_len, work, sizeof(work), &work_len);
            }
        } else if ((s->purpose & HKS_KEY_PURPOSE_AGREE) != 0u) {
            if (s->key_kind == DIJUN_MTHW_KIND_DIRECT_KM3) {
                rc = HKS_ERROR_NOT_SUPPORTED;
            } else {
                rc = do_key_agree(s->alg, s->agree_alg, s->has_agree_alg,
                                  s->secret, s->secret_len, msg_ptr, msg_len,
                                  work, sizeof(work), &work_len);
            }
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

    if (rc == HKS_SUCCESS &&
        (opcode == DIJUN_KM_OP_GENERATE_KEY ||
         opcode == DIJUN_KM_OP_IMPORT_KEY ||
         opcode == DIJUN_KM_OP_IMPORT_WRAPPED_KEY)) {
        const uint8_t *auth_ps = (opcode == DIJUN_KM_OP_IMPORT_WRAPPED_KEY) ? b[3] : b[1];
        uint32_t auth_ps_len   = (opcode == DIJUN_KM_OP_IMPORT_WRAPPED_KEY) ? wh.blob_lens[3] : wh.blob_lens[1];
        int brc = finalize_key_auth_binding_locked(peer_uid, auth_ps, auth_ps_len,
                                                   resp_payload, out_resp_len ? *out_resp_len : 0u);
        if (brc != HKS_SUCCESS) {
            rc = brc;
            if (out_resp_len) *out_resp_len = 0u;
        }
    } else if (rc == HKS_SUCCESS &&
               opcode == DIJUN_KM_OP_UPGRADE_KEY &&
               upg_has_auth_bind) {
        int brc = finalize_upgraded_key_auth_binding_locked(
            peer_uid, &upg_auth_bind,
            resp_payload, out_resp_len ? *out_resp_len : 0u);
        if (brc != HKS_SUCCESS) {
            rc = brc;
            if (out_resp_len) *out_resp_len = 0u;
        }
    }
    secure_zero(&upg_auth_bind, sizeof(upg_auth_bind));

    if (rc != HKS_SUCCESS && diag_op != NULL) {
        sec_diag_log_km_err_detail(diag_op, diag_detail ? diag_detail : "err",
                                   rc, peer_uid, diag_alg, diag_mode, diag_purpose,
                                   diag_iv_len, diag_in_len, diag_has_tag,
                                   diag_has_plen, diag_ps, diag_ps_len);
    }

    km_inflight_end();
    pthread_mutex_unlock(&g_km_mu);
    km_maybe_log_slow(km_seq, peer_uid, opcode, diag_alg, rc, km_t0);
    secure_zero(secret, sizeof(secret));
    secure_zero(pub_spki, sizeof(pub_spki));
    secure_zero(work, sizeof(work));
    return rc;
}
