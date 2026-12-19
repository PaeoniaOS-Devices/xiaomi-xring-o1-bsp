/* SPDX-License-Identifier: Apache-2.0
 * test_kb5_sec_bridge_key_guards.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * unit tests for Codex P0-03 sec_bridge/crypto_dyn.c key persistence & anti-clobber guards:
 *   S1: Fresh ENOENT hw_wrap creation (0600, atomic, zero .tmp leftovers) + reload without regen.
 *   S2: Existing anomalous hw_wrap.km3blob MUST Fail-Closed & NEVER clobber:
 *       0B empty, 15B truncated, 2049B oversized (EFBIG), chmod 0000 (EACCES),
 *       symlink (ELOOP), dangling symlink (ELOOP/lstat), directory (EISDIR),
 *       plus read-only state_dir atomic create failure.
 *   S3: hw_wrap upgrade writeback:
 *       - read-only state_dir persist failure aborts with HKS_ERROR_STORAGE_FAILURE
 *         on BOTH hw_seal and hw_unseal, preserving old disk file AND old in-memory key;
 *       - writable state_dir atomically replaces hw_wrap.km3blob (0600) and reloads cleanly.
 *   S4: DIJUN_KM_OP_UPGRADE_KEY (DIRECT_KM3 EC P-256 + KM3_WRAPPED AES-256):
 *       - km3_upgrade_key error fails closed preserving old .mthw file;
 *       - pack_km_resp1 BUFFER_TOO_SMALL preserves old .mthw and removes orphan new .mthw;
 *       - read-only keys/ dir seal failure preserves old .mthw;
 *       - happy path atomically replaces old .mthw only after seal + pack succeed.
 *   S5: 4-thread TSan concurrency stress + strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_proto.h"
#include "vdi_sock_client.h"

/* Client HDI functions from hmos_vdi/huks_ca_hdi.c */
extern int32_t HuksHdiUpgradeKey(const struct HksBlob *oldKey,
                                 const struct HksParamSet *paramSet,
                                 struct HksBlob *newKey);
extern int32_t HuksHdiGetKeyProperties(const struct HksParamSet *paramSet,
                                       const struct HksBlob *key);
extern int32_t HuksHdiDeleteKey(const struct HksBlob *keyAlias,
                                const struct HksParamSet *paramSet);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/ec.h>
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
#include <sys/types.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define KCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failed++; \
        return; \
    } \
    g_passed++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int read_all_bytes(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < cap) {
        ssize_t r = read(fd, buf + off, cap - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return 0;
}

static int write_exact_bytes(const char *path, const uint8_t *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return chmod(path, mode);
}

static int count_dir_files_with_substr(const char *dir, const char *substr)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!substr || strstr(de->d_name, substr) != NULL) cnt++;
    }
    closedir(d);
    return cnt;
}

static int find_first_mthw_file(const char *keys_dir, char *out_path, size_t cap)
{
    DIR *d = opendir(keys_dir);
    if (!d) return -1;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".mthw") != NULL && strstr(de->d_name, ".tmp.") == NULL) {
            snprintf(out_path, cap, "%s/%s", keys_dir, de->d_name);
            found = 1;
            break;
        }
    }
    closedir(d);
    return found ? 0 : -1;
}

/* ---------------- Programmable Mock KeyMint V3 Backend ---------------- */
/* Key blob format for hw_wrap: 4-byte version tag ("KWV1" or "KWV2") + 32-byte AES-256 key = 36 bytes.
 * Key blob format for DIRECT_KM3 EC: 4-byte tag ("ECV1" or "ECV2") + 32-byte material = 36 bytes. */

struct km3_op_handle {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[256];
    uint32_t aad_len;
    uint8_t buf[16384];
    uint32_t buf_len;
};

static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_mock_gen_calls = 0;
static uint32_t g_mock_upgrade_calls = 0;
static bool g_mock_require_hw_wrap_upgrade = false;
static int32_t g_mock_upgrade_rc = KM3_OK;
static uint32_t g_mock_upgrade_override_len = 0;

static void mock_reset_flags(void)
{
    pthread_mutex_lock(&g_mock_mu);
    g_mock_gen_calls = 0;
    g_mock_upgrade_calls = 0;
    g_mock_require_hw_wrap_upgrade = false;
    g_mock_upgrade_rc = KM3_OK;
    g_mock_upgrade_override_len = 0;
    pthread_mutex_unlock(&g_mock_mu);
}

static bool mock_km3_online(void) { return true; }
static bool mock_gk1_online(void) { return true; }

static int32_t mock_km3_hw_info(struct km3_hw_info *out)
{
    if (!out) return KM3_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->version_number = 300;
    out->security_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    snprintf(out->keymint_name, sizeof(out->keymint_name), "MockKM3");
    snprintf(out->keymint_author, sizeof(out->keymint_author), "KB5Test");
    return KM3_OK;
}

static int make_dummy_ec_cert_der(uint8_t **out_der, uint32_t *out_len)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!pctx) return -1;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(pctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    EVP_PKEY_CTX_free(pctx);

    X509 *x = X509_new();
    if (!x) { EVP_PKEY_free(pkey); return -1; }
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, pkey);
    if (X509_sign(x, pkey, EVP_sha256()) <= 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return -1;
    }
    int dlen = i2d_X509(x, NULL);
    if (dlen <= 0) { X509_free(x); EVP_PKEY_free(pkey); return -1; }
    uint8_t *der = (uint8_t *)malloc((size_t)dlen);
    if (!der) { X509_free(x); EVP_PKEY_free(pkey); return -1; }
    uint8_t *p = der;
    i2d_X509(x, &p);
    X509_free(x);
    EVP_PKEY_free(pkey);
    *out_der = der;
    *out_len = (uint32_t)dlen;
    return 0;
}

static int32_t mock_km3_gen_key(const struct km3_key_param *params, uint32_t param_count,
                                const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                                const struct km3_key_param *attest_params, uint32_t attest_param_count,
                                const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                                struct km3_key_result *out)
{
    (void)attest_key_blob; (void)attest_key_blob_len;
    (void)attest_params; (void)attest_param_count;
    (void)issuer_subject; (void)issuer_subject_len;
    if (!out) return KM3_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));

    int32_t alg = KM3_ALG_AES;
    for (uint32_t i = 0; i < param_count; ++i) {
        if (params[i].tag == KM3_TAG_ALGORITHM) alg = params[i].i32;
    }

    uint8_t *kb = (uint8_t *)malloc(36U);
    if (!kb) return KM3_ERR_INVALID_ARG;
    memcpy(kb, (alg == KM3_ALG_EC) ? "ECV1" : "KWV1", 4U);
    if (RAND_bytes(kb + 4U, 32) != 1) { free(kb); return KM3_ERR_INVALID_ARG; }

    if (alg == KM3_ALG_EC) {
        uint8_t *der = NULL;
        uint32_t dlen = 0;
        if (make_dummy_ec_cert_der(&der, &dlen) != 0) { free(kb); return KM3_ERR_INVALID_ARG; }
        out->certs = (struct km3_cert *)calloc(1, sizeof(struct km3_cert));
        if (!out->certs) { free(der); free(kb); return KM3_ERR_INVALID_ARG; }
        out->certs[0].der = der;
        out->certs[0].der_len = dlen;
        out->cert_count = 1U;
    }

    pthread_mutex_lock(&g_mock_mu);
    g_mock_gen_calls++;
    pthread_mutex_unlock(&g_mock_mu);

    out->key_blob = kb;
    out->key_blob_len = 36U;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_upgrade_key(const uint8_t *key_blob, uint32_t key_blob_len,
                                    const struct km3_key_param *upgrade_params, uint32_t param_count,
                                    uint8_t **out_new_blob, uint32_t *out_new_len)
{
    (void)upgrade_params; (void)param_count;
    pthread_mutex_lock(&g_mock_mu);
    g_mock_upgrade_calls++;
    int32_t forced_rc = g_mock_upgrade_rc;
    uint32_t override_len = g_mock_upgrade_override_len;
    pthread_mutex_unlock(&g_mock_mu);

    if (forced_rc != KM3_OK) return forced_rc;
    if (!key_blob || key_blob_len != 36U || !out_new_blob || !out_new_len) return KM3_ERR_INVALID_ARG;

    uint32_t nlen = override_len ? override_len : 36U;
    uint8_t *nb = (uint8_t *)malloc(nlen);
    if (!nb) return KM3_ERR_INVALID_ARG;
    memset(nb, 0x77, nlen);
    if (nlen >= 36U) {
        memcpy(nb, key_blob, 36U);
        nb[3] = (nb[3] == '1') ? '2' : '3'; /* Bump version tag KWV1->KWV2 or ECV1->ECV2 */
    }
    *out_new_blob = nb;
    *out_new_len = nlen;
    return KM3_OK;
}

static int32_t mock_km3_del_key(const uint8_t *key_blob, uint32_t key_blob_len)
{
    (void)key_blob; (void)key_blob_len;
    return KM3_OK;
}

static int32_t mock_km3_begin(int32_t purpose,
                              const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *auth_token,
                              km3_op_t **out_op,
                              int64_t *out_challenge,
                              uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)auth_token;
    if (!key_blob || key_blob_len != 36U || !out_op) return KM3_ERR_INVALID_ARG;

    pthread_mutex_lock(&g_mock_mu);
    bool need_upg = g_mock_require_hw_wrap_upgrade;
    pthread_mutex_unlock(&g_mock_mu);

    if (need_upg && memcmp(key_blob, "KWV1", 4U) == 0) {
        return KM3_ERR_KEY_REQUIRES_UPG;
    }

    struct km3_op_handle *op = (struct km3_op_handle *)calloc(1, sizeof(*op));
    if (!op) return KM3_ERR_INVALID_ARG;
    op->purpose = purpose;
    memcpy(op->key, key_blob + 4U, 32U);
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
            *out_buf = ob;
            *out_len = (uint32_t)(l1 + l2 + 16);
            rc = KM3_OK;
        } else {
            free(ob);
        }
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
    .km3_upgrade_key = mock_km3_upgrade_key,
    .km3_delete_key = mock_km3_del_key,
    .km3_begin = mock_km3_begin,
    .km3_op_update_aad = mock_km3_update_aad,
    .km3_op_update = mock_km3_update,
    .km3_op_finish = mock_km3_finish,
    .km3_op_abort = mock_km3_abort,
};

/* ---------------- HKS ParamSet & Wire Builders ---------------- */
static uint32_t build_u32_ps(uint8_t *buf, size_t cap, const uint32_t *tags, const uint32_t *vals, uint32_t cnt)
{
    size_t total = 8U + (size_t)cnt * sizeof(struct HksParam);
    if (total > cap) return 0;
    memset(buf, 0, total);
    uint32_t tot32 = (uint32_t)total;
    memcpy(buf, &tot32, 4);
    memcpy(buf + 4, &cnt, 4);
    for (uint32_t i = 0; i < cnt; ++i) {
        struct HksParam p;
        memset(&p, 0, sizeof(p));
        p.tag = tags[i];
        p.uint32Param = vals[i];
        memcpy(buf + 8U + (size_t)i * sizeof(p), &p, sizeof(p));
    }
    return tot32;
}

static uint32_t pack_km_req(uint8_t *out, size_t cap, uint32_t aux_u32,
                            const uint8_t *b0, uint32_t l0,
                            const uint8_t *b1, uint32_t l1)
{
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.blob_lens[0] = l0;
    wh.blob_lens[1] = l1;
    wh.present_mask = (b0 ? 1u : 0u) | (b1 ? 2u : 0u);
    wh.aux_u32 = aux_u32;
    size_t total = sizeof(wh) + (size_t)l0 + (size_t)l1;
    if (total > cap) return 0;
    memcpy(out, &wh, sizeof(wh));
    size_t off = sizeof(wh);
    if (b0 && l0) { memcpy(out + off, b0, l0); off += l0; }
    if (b1 && l1) { memcpy(out + off, b1, l1); off += l1; }
    return (uint32_t)total;
}

static int unpack_km_resp1(const uint8_t *resp, uint32_t resp_len, const uint8_t **out_b0, uint32_t *out_l0)
{
    if (!resp || resp_len < sizeof(struct dijun_km_wire_hdr)) return -1;
    struct dijun_km_wire_hdr wh;
    memcpy(&wh, resp, sizeof(wh));
    if (sizeof(wh) + wh.blob_lens[0] > resp_len) return -1;
    *out_b0 = resp + sizeof(wh);
    *out_l0 = wh.blob_lens[0];
    return 0;
}

static uint32_t g_vdi_rpc_calls = 0;

void dijun_vdi_close_persistent(void)
{
}

int32_t dijun_vdi_rpc(const char *sock_name,
                      uint8_t subsys,
                      uint16_t opcode,
                      const void *req_payload,
                      uint32_t req_len,
                      uint8_t *resp_payload,
                      uint32_t resp_cap,
                      uint32_t *out_resp_len,
                      dijun_vdi_evt_cb evt_cb,
                      void *evt_ctx)
{
    (void)sock_name;
    (void)subsys;
    (void)evt_cb;
    (void)evt_ctx;
    __atomic_fetch_add(&g_vdi_rpc_calls, 1u, __ATOMIC_RELAXED);
    return dijun_km_dispatch(1, 3510u, opcode,
                             (const uint8_t *)req_payload, req_len,
                             resp_payload, resp_cap, out_resp_len);
}

/* Programmable fsync_parent_dir / rename fault-injection hooks for Codex R2/R3 P0-C */
static int g_fsync_dir_call_idx = 0;
static int g_fsync_fail_from = 0; /* 1-based inclusive */
static int g_fsync_fail_to   = 0; /* 1-based inclusive (0 = disabled) */
static uint64_t g_fsync_fail_mask = 0u; /* bit (call_idx - 1) fails with EIO when set */
static int g_rename_fail_bak_to_primary = 0;

static void fault_hooks_reset(void)
{
    dijun_crypto_test_set_fsync_dir_hook(NULL);
    dijun_crypto_test_set_rename_hook(NULL);
    g_fsync_dir_call_idx = 0;
    g_fsync_fail_from = 0;
    g_fsync_fail_to = 0;
    g_fsync_fail_mask = 0u;
    g_rename_fail_bak_to_primary = 0;
}

static int test_fsync_dir_hook(const char *path, int real_rc, int real_errno)
{
    (void)path;
    int idx = ++g_fsync_dir_call_idx;
    bool mask_hit = (g_fsync_fail_mask != 0u && idx >= 1 && idx <= 64 &&
                     ((g_fsync_fail_mask & (1ULL << (unsigned)(idx - 1))) != 0u));
    if (mask_hit || (g_fsync_fail_from > 0 && idx >= g_fsync_fail_from && idx <= g_fsync_fail_to)) {
        errno = EIO;
        return -1;
    }
    errno = real_errno;
    return real_rc;
}

static bool str_ends_with(const char *s, const char *suf)
{
    if (!s || !suf) return false;
    size_t sl = strlen(s), sufl = strlen(suf);
    return sl >= sufl && memcmp(s + (sl - sufl), suf, sufl) == 0;
}

static int test_rename_hook(const char *oldpath, const char *newpath)
{
    if (g_rename_fail_bak_to_primary &&
        strstr(oldpath, "hw_wrap.km3blob.bak") != NULL &&
        str_ends_with(newpath, "hw_wrap.km3blob")) {
        errno = EIO;
        return -1;
    }
    return rename(oldpath, newpath);
}

/* ---------------- S1: Fresh ENOENT creation + reload without regeneration ---------------- */
static void test_s1_fresh_create_and_reload(const char *td)
{
    char stdir[256], wpath[320];
    snprintf(stdir, sizeof(stdir), "%s/s1_fresh", td);
    snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
    (void)mkdir(stdir, 0700);
    mock_reset_flags();

    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S1 init");
    const uint8_t aad[] = "kb5-aad-s1";
    const uint8_t plain[] = "secret-payload-s1-fresh";
    uint8_t nonce[12], ct[128], pt[128];
    uint32_t ct_len = 0, pt_len = 0;

    KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain, sizeof(plain) - 1u,
                                     nonce, ct, sizeof(ct), &ct_len) == HKS_SUCCESS,
           "S1 fresh seal creates hw_wrap");
    KCHECK(g_mock_gen_calls == 1u, "S1 generated exactly 1 hw_wrap");

    struct stat st;
    KCHECK(lstat(wpath, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600,
           "S1 hw_wrap created with mode 0600");
    KCHECK(count_dir_files_with_substr(stdir, ".tmp.") == 0, "S1 zero .tmp leftovers");

    uint8_t disk1[64];
    size_t disk1_len = 0;
    KCHECK(read_all_bytes(wpath, disk1, sizeof(disk1), &disk1_len) == 0 && disk1_len == 36u &&
           memcmp(disk1, "KWV1", 4u) == 0,
           "S1 hw_wrap persisted 36B KWV1");

    /* Re-init and unseal: MUST load from disk without calling km3_generate_key again */
    dijun_crypto_global_cleanup();
    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S1 re-init");
    KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, nonce, ct, ct_len,
                                       pt, sizeof(pt), &pt_len) == HKS_SUCCESS,
           "S1 reload unseal ok");
    KCHECK(g_mock_gen_calls == 1u, "S1 reload did NOT regenerate hw_wrap");
    KCHECK(pt_len == sizeof(plain) - 1u && memcmp(pt, plain, pt_len) == 0, "S1 plaintext matches");
    dijun_crypto_global_cleanup();
}

/* ---------------- S2: Existing anomalous hw_wrap NEVER silently clobbered ---------------- */
static void test_s2_existing_anomalies_fail_closed(const char *td)
{
    const uint8_t aad[] = "kb5-aad-s2";
    const uint8_t plain[] = "plain-s2";
    uint8_t nonce[12], ct[128];
    uint32_t ct_len = 0;

    /* 2a) 0-byte empty existing file */
    {
        char stdir[256], wpath[320];
        snprintf(stdir, sizeof(stdir), "%s/s2_empty", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        KCHECK(write_exact_bytes(wpath, (const uint8_t *)"", 0, 0600) == 0, "S2a create 0B");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2a init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2a 0B hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2a zero km3_generate_key calls");
        struct stat st;
        KCHECK(lstat(wpath, &st) == 0 && st.st_size == 0, "S2a 0B file untouched");
        dijun_crypto_global_cleanup();
    }

    /* 2b) 15-byte truncated (<16B) existing file */
    {
        char stdir[256], wpath[320];
        uint8_t sent[15], after[32];
        size_t alen = 0;
        memset(sent, 0x5A, sizeof(sent));
        snprintf(stdir, sizeof(stdir), "%s/s2_trunc15", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        KCHECK(write_exact_bytes(wpath, sent, sizeof(sent), 0600) == 0, "S2b create 15B");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2b init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2b 15B hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2b zero regen");
        KCHECK(read_all_bytes(wpath, after, sizeof(after), &alen) == 0 &&
               alen == sizeof(sent) && memcmp(after, sent, sizeof(sent)) == 0,
               "S2b 15B sentinel bytes preserved");
        dijun_crypto_global_cleanup();
    }

    /* 2c) 2049-byte oversized (>2048B, EFBIG) existing file */
    {
        char stdir[256], wpath[320];
        uint8_t sent[2049], after[2060];
        size_t alen = 0;
        memset(sent, 0xA5, sizeof(sent));
        snprintf(stdir, sizeof(stdir), "%s/s2_big2049", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        KCHECK(write_exact_bytes(wpath, sent, sizeof(sent), 0600) == 0, "S2c create 2049B");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2c init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2c 2049B hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2c zero regen");
        KCHECK(read_all_bytes(wpath, after, sizeof(after), &alen) == 0 &&
               alen == sizeof(sent) && memcmp(after, sent, sizeof(sent)) == 0,
               "S2c 2049B sentinel bytes preserved");
        dijun_crypto_global_cleanup();
    }

    /* 2d) Unreadable file (chmod 0000, EACCES) when non-root */
    if (geteuid() != 0) {
        char stdir[256], wpath[320];
        uint8_t sent[36], after[64];
        size_t alen = 0;
        memset(sent, 0x3C, sizeof(sent));
        snprintf(stdir, sizeof(stdir), "%s/s2_eacces", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        KCHECK(write_exact_bytes(wpath, sent, sizeof(sent), 0000) == 0, "S2d create 0000");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2d init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2d EACCES hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2d zero regen");
        KCHECK(chmod(wpath, 0600) == 0, "S2d restore perms");
        KCHECK(read_all_bytes(wpath, after, sizeof(after), &alen) == 0 &&
               alen == sizeof(sent) && memcmp(after, sent, sizeof(sent)) == 0,
               "S2d 0000 file preserved intact");
        dijun_crypto_global_cleanup();
    }

    /* 2e) Symlink to valid target (ELOOP) */
    {
        char stdir[256], wpath[320], tgt[320];
        uint8_t dummy[36];
        memset(dummy, 0x44, sizeof(dummy));
        snprintf(stdir, sizeof(stdir), "%s/s2_symlink", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        snprintf(tgt, sizeof(tgt), "%s/target.bin", stdir);
        (void)mkdir(stdir, 0700);
        KCHECK(write_exact_bytes(tgt, dummy, sizeof(dummy), 0600) == 0, "S2e target");
        (void)unlink(wpath);
        KCHECK(symlink(tgt, wpath) == 0, "S2e symlink");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2e init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2e symlink hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2e zero regen");
        struct stat st;
        KCHECK(lstat(wpath, &st) == 0 && S_ISLNK(st.st_mode), "S2e symlink preserved");
        dijun_crypto_global_cleanup();
    }

    /* 2f) Dangling symlink (target absent) MUST STILL Fail-Closed! */
    {
        char stdir[256], wpath[320];
        snprintf(stdir, sizeof(stdir), "%s/s2_dangling", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        (void)unlink(wpath);
        KCHECK(symlink("/nonexistent_kb5_dangling_target", wpath) == 0, "S2f dangling symlink");
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2f init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2f dangling symlink Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2f zero regen");
        struct stat st;
        KCHECK(lstat(wpath, &st) == 0 && S_ISLNK(st.st_mode), "S2f dangling symlink preserved");
        dijun_crypto_global_cleanup();
    }

    /* 2g) Directory named hw_wrap.km3blob (EISDIR) */
    {
        char stdir[256], wpath[320];
        snprintf(stdir, sizeof(stdir), "%s/s2_dir", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        (void)mkdir(wpath, 0700);
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2g init");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2g directory hw_wrap Fail-Closed");
        KCHECK(g_mock_gen_calls == 0u, "S2g zero regen");
        struct stat st;
        KCHECK(lstat(wpath, &st) == 0 && S_ISDIR(st.st_mode), "S2g dir preserved");
        dijun_crypto_global_cleanup();
    }

    /* 2h) Read-only state_dir atomic create failure (non-root) */
    if (geteuid() != 0) {
        char stdir[256], wpath[320];
        snprintf(stdir, sizeof(stdir), "%s/s2_rodir", td);
        snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
        (void)mkdir(stdir, 0700);
        mock_reset_flags();
        KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S2h init");
        KCHECK(chmod(stdir, 0500) == 0, "S2h chmod 0500");
        KCHECK(dijun_crypto_hw_seal_blob(aad, 10, plain, 8, nonce, ct, sizeof(ct), &ct_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S2h read-only dir create Fail-Closed");
        KCHECK(chmod(stdir, 0700) == 0, "S2h restore perms");
        KCHECK(count_dir_files_with_substr(stdir, ".tmp.") == 0, "S2h zero .tmp leftovers");
        struct stat st;
        KCHECK(lstat(wpath, &st) != 0 && errno == ENOENT, "S2h hw_wrap not created");
        dijun_crypto_global_cleanup();
    }
}

/* ---------------- S3: hw_wrap atomic upgrade writeback & failure rollback ---------------- */
static void test_s3_hw_wrap_upgrade_guards(const char *td)
{
    char stdir[256], wpath[320];
    snprintf(stdir, sizeof(stdir), "%s/s3_upg", td);
    snprintf(wpath, sizeof(wpath), "%s/hw_wrap.km3blob", stdir);
    (void)mkdir(stdir, 0700);
    mock_reset_flags();

    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S3 init");
    const uint8_t aad[] = "kb5-aad-s3";
    const uint8_t plain1[] = "s3-plaintext-before-upgrade";
    uint8_t nonce1[12], ct1[128], pt1[128];
    uint32_t ct1_len = 0, pt1_len = 0;

    KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                     nonce1, ct1, sizeof(ct1), &ct1_len) == HKS_SUCCESS,
           "S3 initial seal with KWV1");

    uint8_t disk_v1[64], disk_chk[64];
    size_t v1_len = 0, chk_len = 0;
    KCHECK(read_all_bytes(wpath, disk_v1, sizeof(disk_v1), &v1_len) == 0 && v1_len == 36u &&
           memcmp(disk_v1, "KWV1", 4u) == 0,
           "S3 disk has KWV1");

    /* 3a) Persist failure during upgrade on BOTH seal and unseal -> preserves disk AND RAM key! */
    if (geteuid() != 0) {
        KCHECK(chmod(stdir, 0500) == 0, "S3a make state_dir read-only");
        g_mock_require_hw_wrap_upgrade = true;

        uint8_t n_fail[12], ct_fail[128];
        uint32_t ct_fail_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n_fail, ct_fail, sizeof(ct_fail), &ct_fail_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S3a seal upgrade persist fail returns STORAGE_FAILURE");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, nonce1, ct1, ct1_len,
                                           pt1, sizeof(pt1), &pt1_len) ==
                   HKS_ERROR_STORAGE_FAILURE,
               "S3a unseal upgrade persist fail returns STORAGE_FAILURE");

        KCHECK(chmod(stdir, 0700) == 0, "S3a restore state_dir perms");
        KCHECK(read_all_bytes(wpath, disk_chk, sizeof(disk_chk), &chk_len) == 0 &&
               chk_len == v1_len && memcmp(disk_chk, disk_v1, v1_len) == 0,
               "S3a disk KWV1 untouched after failed upgrade");
        KCHECK(count_dir_files_with_substr(stdir, ".tmp.") == 0, "S3a zero .tmp leftovers");

        /* Confirm in-memory key was NOT mutated to KWV2: disable upgrade req -> unseal works! */
        g_mock_require_hw_wrap_upgrade = false;
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, nonce1, ct1, ct1_len,
                                           pt1, sizeof(pt1), &pt1_len) == HKS_SUCCESS &&
               pt1_len == sizeof(plain1) - 1u && memcmp(pt1, plain1, pt1_len) == 0,
               "S3a RAM key still intact KWV1 after failed upgrade");
    }

    /* 3b) Successful atomic upgrade: KWV1 -> KWV2 on disk (0600) + in RAM */
    g_mock_require_hw_wrap_upgrade = true;
    uint8_t nonce2[12], ct2[128], pt2[128];
    uint32_t ct2_len = 0, pt2_len = 0;
    KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                     nonce2, ct2, sizeof(ct2), &ct2_len) == HKS_SUCCESS,
           "S3b upgrade KWV1->KWV2 and seal succeeds");
    KCHECK(g_mock_upgrade_calls >= 1u, "S3b km3_upgrade_key invoked");
    KCHECK(read_all_bytes(wpath, disk_chk, sizeof(disk_chk), &chk_len) == 0 &&
           chk_len == 36u && memcmp(disk_chk, "KWV2", 4u) == 0 &&
           memcmp(disk_chk + 4u, disk_v1 + 4u, 32u) == 0,
           "S3b disk atomically updated to KWV2");
    struct stat st;
    KCHECK(lstat(wpath, &st) == 0 && (st.st_mode & 0777) == 0600, "S3b upgraded hw_wrap mode 0600");
    KCHECK(count_dir_files_with_substr(stdir, ".tmp.") == 0, "S3b zero .tmp leftovers");

    /* Re-init and verify upgraded KWV2 loads and unseals BOTH ct1 and ct2 */
    dijun_crypto_global_cleanup();
    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S3b re-init");
    KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, nonce2, ct2, ct2_len,
                                       pt2, sizeof(pt2), &pt2_len) == HKS_SUCCESS &&
           pt2_len == sizeof(plain1) - 1u && memcmp(pt2, plain1, pt2_len) == 0,
           "S3b reloaded KWV2 unseals ct2");
    dijun_crypto_global_cleanup();

    /* 3c) Codex R2 P0-C: Post-rename parent dir fsync EIO -> atomic rollback restores KWV1 (0 split!) */
    {
        char d3c[256], p3c[320], b3c[328];
        snprintf(d3c, sizeof(d3c), "%s/s3c_dir_fsync_rb", td);
        snprintf(p3c, sizeof(p3c), "%s/hw_wrap.km3blob", d3c);
        snprintf(b3c, sizeof(b3c), "%s/hw_wrap.km3blob.bak", d3c);
        (void)mkdir(d3c, 0700);
        mock_reset_flags();
        fault_hooks_reset();
        KCHECK(dijun_crypto_global_init(d3c, true) == HKS_SUCCESS, "S3c init");

        uint8_t n1[12], c1[128], outp[128], orig[64], after[64];
        uint32_t c1_len = 0, outp_len = 0;
        size_t orig_len = 0, after_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n1, c1, sizeof(c1), &c1_len) == HKS_SUCCESS, "S3c initial seal KWV1");
        KCHECK(read_all_bytes(p3c, orig, sizeof(orig), &orig_len) == 0 && orig_len == 36u &&
               memcmp(orig, "KWV1", 4u) == 0, "S3c disk has KWV1");

        /* Call 1 = backup dir fsync (OK), Call 2 = post-rename primary dir fsync (EIO!), Call 3 = rollback dir fsync (OK) */
        g_mock_require_hw_wrap_upgrade = true;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 2;
        g_fsync_fail_to = 2;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);

        uint8_t nf[12], cf[128];
        uint32_t cf_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3c post-rename dir fsync EIO returns STORAGE_FAILURE");
        fault_hooks_reset();

        /* Disk MUST be rolled back to exact KWV1 bytes, .bak/.tmp removed, RAM still KWV1 */
        KCHECK(read_all_bytes(p3c, after, sizeof(after), &after_len) == 0 &&
               after_len == orig_len && memcmp(after, orig, orig_len) == 0,
               "S3c disk atomically rolled back to KWV1");
        KCHECK(lstat(b3c, &st) != 0 && errno == ENOENT, "S3c .bak cleaned after rollback");
        KCHECK(count_dir_files_with_substr(d3c, ".tmp.") == 0, "S3c zero .tmp leftovers");

        g_mock_require_hw_wrap_upgrade = false;
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3c RAM and disk remain consistent KWV1");
        dijun_crypto_global_cleanup();
    }

    /* 3d) Codex R2 P0-C: Persistent dir fsync EIO (both commit AND rollback dir fsync fail) ->
     * Fail-Closed recovery marker until EIO clears, then self-heals with zero regen. */
    {
        char d3d[256], p3d[320];
        snprintf(d3d, sizeof(d3d), "%s/s3d_double_eio", td);
        snprintf(p3d, sizeof(p3d), "%s/hw_wrap.km3blob", d3d);
        (void)mkdir(d3d, 0700);
        mock_reset_flags();
        fault_hooks_reset();
        KCHECK(dijun_crypto_global_init(d3d, true) == HKS_SUCCESS, "S3d init");

        uint8_t n1[12], c1[128], outp[128], orig[64], after[64];
        uint32_t c1_len = 0, outp_len = 0;
        size_t orig_len = 0, after_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n1, c1, sizeof(c1), &c1_len) == HKS_SUCCESS, "S3d initial seal KWV1");
        KCHECK(read_all_bytes(p3d, orig, sizeof(orig), &orig_len) == 0 && orig_len == 36u, "S3d read KWV1");
        uint32_t gens_before = g_mock_gen_calls;

        /* Fail calls 2..4 (commit dir fsync + rollback dir fsync + immediate recovery probe) */
        g_mock_require_hw_wrap_upgrade = true;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 2;
        g_fsync_fail_to = 4;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);

        uint8_t nf[12], cf[128];
        uint32_t cf_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3d double dir fsync EIO enters recovery Fail-Closed");

        /* While EIO persists (call 4), even non-upgrading unseal MUST stay Fail-Closed! */
        g_mock_require_hw_wrap_upgrade = false;
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3d stays Fail-Closed while recovery dir fsync still returns EIO");

        /* Once storage recovers (call 5+ succeeds), in-process self-heal reloads KWV1 cleanly */
        fault_hooks_reset();
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3d self-heals once dir fsync succeeds");
        KCHECK(g_mock_gen_calls == gens_before, "S3d zero key regeneration during recovery");
        KCHECK(read_all_bytes(p3d, after, sizeof(after), &after_len) == 0 &&
               after_len == orig_len && memcmp(after, orig, orig_len) == 0,
               "S3d disk KWV1 intact after recovery");
        dijun_crypto_global_cleanup();
    }

    /* 3e) Codex R2 P0-C: Commit dir fsync EIO + rollback rename EIO -> restart self-heal reconciles
     * primary (KWV2) and cleans stale .bak without regenerating or losing prior ciphertext. */
    {
        char d3e[256], p3e[320], b3e[328];
        snprintf(d3e, sizeof(d3e), "%s/s3e_rb_rename_eio", td);
        snprintf(p3e, sizeof(p3e), "%s/hw_wrap.km3blob", d3e);
        snprintf(b3e, sizeof(b3e), "%s/hw_wrap.km3blob.bak", d3e);
        (void)mkdir(d3e, 0700);
        mock_reset_flags();
        fault_hooks_reset();
        KCHECK(dijun_crypto_global_init(d3e, true) == HKS_SUCCESS, "S3e init");

        uint8_t n1[12], c1[128], outp[128], after[64];
        uint32_t c1_len = 0, outp_len = 0;
        size_t after_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n1, c1, sizeof(c1), &c1_len) == HKS_SUCCESS, "S3e initial seal KWV1");
        uint32_t gens_before = g_mock_gen_calls;

        g_mock_require_hw_wrap_upgrade = true;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 2;
        g_fsync_fail_to = 2;
        g_rename_fail_bak_to_primary = 1;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);
        dijun_crypto_test_set_rename_hook(test_rename_hook);

        uint8_t nf[12], cf[128];
        uint32_t cf_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3e commit fsync + rollback rename EIO fails closed");
        fault_hooks_reset();

        /* Both primary (KWV2) and .bak (KWV1) preserved on disk */
        KCHECK(read_all_bytes(p3e, after, sizeof(after), &after_len) == 0 && after_len == 36u &&
               memcmp(after, "KWV2", 4u) == 0, "S3e primary holds KWV2");
        KCHECK(read_all_bytes(b3e, after, sizeof(after), &after_len) == 0 && after_len == 36u &&
               memcmp(after, "KWV1", 4u) == 0, "S3e .bak holds KWV1");

        /* Restart daemon: load_or_create_hw_wrap_locked reconciles KWV2, cleans .bak, unseals ct1! */
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3e, true) == HKS_SUCCESS, "S3e restart init");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3e restart self-heals KWV2 and unseals prior ct1");
        KCHECK(lstat(b3e, &st) != 0 && errno == ENOENT, "S3e stale .bak removed during restart recovery");
        KCHECK(g_mock_gen_calls == gens_before, "S3e zero key regen on restart recovery");
        dijun_crypto_global_cleanup();
    }

    /* 3f) Codex R2 P0-C: Restart self-heal when primary is missing or 0B while durable .bak exists */
    {
        char d3f[256], p3f[320], b3f[328];
        snprintf(d3f, sizeof(d3f), "%s/s3f_bak_restore", td);
        snprintf(p3f, sizeof(p3f), "%s/hw_wrap.km3blob", d3f);
        snprintf(b3f, sizeof(b3f), "%s/hw_wrap.km3blob.bak", d3f);
        (void)mkdir(d3f, 0700);
        mock_reset_flags();
        fault_hooks_reset();
        KCHECK(dijun_crypto_global_init(d3f, true) == HKS_SUCCESS, "S3f init");

        uint8_t n1[12], c1[128], outp[128], saved[64], after[64];
        uint32_t c1_len = 0, outp_len = 0;
        size_t saved_len = 0, after_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n1, c1, sizeof(c1), &c1_len) == HKS_SUCCESS, "S3f initial seal");
        KCHECK(read_all_bytes(p3f, saved, sizeof(saved), &saved_len) == 0 && saved_len == 36u, "S3f read primary");
        uint32_t gens_before = g_mock_gen_calls;
        dijun_crypto_global_cleanup();

        /* Case 1: primary missing (ENOENT), durable .bak exists -> auto-restores primary from .bak */
        KCHECK(write_exact_bytes(b3f, saved, saved_len, 0600) == 0 && unlink(p3f) == 0, "S3f stage missing primary + .bak");
        KCHECK(dijun_crypto_global_init(d3f, true) == HKS_SUCCESS, "S3f re-init missing primary");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3f missing primary restored from .bak and unseals ct1");
        KCHECK(g_mock_gen_calls == gens_before, "S3f zero regen on missing-primary recovery");
        KCHECK(read_all_bytes(p3f, after, sizeof(after), &after_len) == 0 &&
               after_len == saved_len && memcmp(after, saved, saved_len) == 0,
               "S3f restored primary matches original bytes");
        KCHECK(lstat(b3f, &st) != 0 && errno == ENOENT, "S3f .bak moved to primary");
        dijun_crypto_global_cleanup();

        /* Case 2: primary truncated to 0B, durable .bak exists -> auto-restores primary from .bak */
        KCHECK(write_exact_bytes(b3f, saved, saved_len, 0600) == 0 &&
               write_exact_bytes(p3f, (const uint8_t *)"", 0, 0600) == 0, "S3f stage 0B primary + .bak");
        KCHECK(dijun_crypto_global_init(d3f, true) == HKS_SUCCESS, "S3f re-init 0B primary");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3f 0B primary restored from .bak and unseals ct1");
        KCHECK(g_mock_gen_calls == gens_before, "S3f zero regen on 0B-primary recovery");
        dijun_crypto_global_cleanup();
    }

    /* 3g) Codex R3 P0-C: Double dir-fsync EIO + full service restart (memory state wiped)
     *     Subcase 1: Persistent EIO across restart -> MUST remain Fail-Closed (.bak preserved!)
     *     Subcase 2: Transient EIO clears -> restart/reload self-heals old KWV1, cleans .bak, unseals ct1
     *     Subcase 3: Post-unlink .bak dir-fsync EIO (.bak absent) + restart under persistent EIO ->
     *                unconditional cold-load dir-fsync STILL stays Fail-Closed, heals once EIO clears
     *     Subcase 4: Missing primary + .bak restore hits dir-fsync EIO -> .bak preserved across restart,
     *                stays Fail-Closed under persistent EIO, self-heals once EIO clears. */
    {
        char d3g[256], p3g[320], b3g[328];
        snprintf(d3g, sizeof(d3g), "%s/s3g_double_eio_restart", td);
        snprintf(p3g, sizeof(p3g), "%s/hw_wrap.km3blob", d3g);
        snprintf(b3g, sizeof(b3g), "%s/hw_wrap.km3blob.bak", d3g);
        (void)mkdir(d3g, 0700);
        mock_reset_flags();
        fault_hooks_reset();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g init");

        uint8_t n1[12], c1[128], outp[128], orig[64], after[64], bak_chk[64];
        uint32_t c1_len = 0, outp_len = 0;
        size_t orig_len = 0, after_len = 0, bak_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         n1, c1, sizeof(c1), &c1_len) == HKS_SUCCESS,
               "S3g initial seal KWV1");
        KCHECK(read_all_bytes(p3g, orig, sizeof(orig), &orig_len) == 0 && orig_len == 36u &&
               memcmp(orig, "KWV1", 4u) == 0,
               "S3g disk has initial KWV1");
        uint32_t gens_before = g_mock_gen_calls;

        /* Subcase 1: Commit dir-fsync EIO (call 2) -> rollback writeback to primary OK ->
         * rollback dir-fsync EIO (call 3) -> full service restart under persistent EIO. */
        g_mock_require_hw_wrap_upgrade = true;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 2;
        g_fsync_fail_to = 100;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);

        uint8_t nf[12], cf[128];
        uint32_t cf_len = 0;
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-1 double dir-fsync EIO returns STORAGE_FAILURE");
        KCHECK(g_fsync_dir_call_idx == 3, "S3g-1 exact 3 dir-fsync calls (bak OK, commit EIO, rollback EIO)");
        KCHECK(read_all_bytes(p3g, after, sizeof(after), &after_len) == 0 &&
               after_len == orig_len && memcmp(after, orig, orig_len) == 0,
               "S3g-1 rollback wrote KWV1 back to primary");
        KCHECK(read_all_bytes(b3g, bak_chk, sizeof(bak_chk), &bak_len) == 0 &&
               bak_len == orig_len && memcmp(bak_chk, orig, orig_len) == 0,
               "S3g-1 durable .bak preserved on disk after rollback dir-fsync EIO");
        KCHECK(count_dir_files_with_substr(d3g, ".tmp.") == 0, "S3g-1 zero .tmp leftovers");

        /* Simulate full service process restart (all RAM globals wiped, incl. g_hw_wrap_needs_recovery) */
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-1 restart init");

        /* Persistent EIO remains active across restart -> MUST refuse both unseal and seal! */
        g_mock_require_hw_wrap_upgrade = false;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 1;
        g_fsync_fail_to = 100;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-1 restarted daemon stays Fail-Closed on unseal under persistent EIO");
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-1 restarted daemon stays Fail-Closed on seal under persistent EIO");
        KCHECK(g_fsync_dir_call_idx >= 2, "S3g-1 restarted cold-load enforced parent dir fsync");
        KCHECK(g_mock_gen_calls == gens_before, "S3g-1 zero key regen under persistent EIO");
        KCHECK(lstat(b3g, &st) == 0 && S_ISREG(st.st_mode), "S3g-1 .bak still preserved while EIO persists");

        /* Subcase 2: Clear transient EIO -> restart/reload self-heals KWV1, cleans .bak, decrypts ct1 */
        fault_hooks_reset();
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-2 post-EIO restart init");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3g-2 self-heals old KWV1 and decrypts original ciphertext after EIO clears");
        KCHECK(lstat(b3g, &st) != 0 && errno == ENOENT, "S3g-2 residual .bak cleaned after self-heal");
        KCHECK(read_all_bytes(p3g, after, sizeof(after), &after_len) == 0 &&
               after_len == orig_len && memcmp(after, orig, orig_len) == 0,
               "S3g-2 primary intact KWV1 after self-heal");
        KCHECK(count_dir_files_with_substr(d3g, ".tmp.") == 0, "S3g-2 zero .tmp leftovers");
        KCHECK(g_mock_gen_calls == gens_before, "S3g-2 zero key regen on recovery");

        /* Subcase 3: Rollback primary dir-fsync OK (call 3), .bak unlinked, then .bak-unlink dir-fsync
         * fails with EIO (call 4) -> .bak is absent on disk AND memory is wiped by restart, yet
         * unconditional cold-load dir-fsync STILL keeps daemon Fail-Closed under persistent EIO! */
        g_mock_require_hw_wrap_upgrade = true;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 0;
        g_fsync_fail_to = 0;
        g_fsync_fail_mask = (1ULL << 1) | (1ULL << 3); /* fail call 2 (commit) and call 4 (bak-unlink dir-fsync) */
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);
        KCHECK(dijun_crypto_hw_seal_blob(aad, sizeof(aad) - 1u, plain1, sizeof(plain1) - 1u,
                                         nf, cf, sizeof(cf), &cf_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-3 bak-unlink dir-fsync EIO returns STORAGE_FAILURE");
        KCHECK(g_fsync_dir_call_idx == 4, "S3g-3 exact 4 dir-fsync calls");
        KCHECK(lstat(b3g, &st) != 0 && errno == ENOENT, "S3g-3 .bak already unlinked before call 4 EIO");

        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-3 restart init (.bak absent)");
        g_mock_require_hw_wrap_upgrade = false;
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_mask = 0u;
        g_fsync_fail_from = 1;
        g_fsync_fail_to = 100;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-3 restarted daemon with absent .bak STILL Fail-Closed under persistent dir EIO");
        KCHECK(g_fsync_dir_call_idx == 1, "S3g-3 unconditional cold-load dir-fsync triggered");

        fault_hooks_reset();
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-3 recovery restart init");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3g-3 cold-load succeeds and decrypts once EIO clears");
        KCHECK(g_mock_gen_calls == gens_before, "S3g-3 zero key regen");
        dijun_crypto_global_cleanup();

        /* Subcase 4: Missing primary + durable .bak restore hits dir-fsync EIO -> .bak preserved
         * across restart, stays Fail-Closed while EIO persists, self-heals once EIO clears. */
        KCHECK(write_exact_bytes(b3g, orig, orig_len, 0600) == 0 && unlink(p3g) == 0,
               "S3g-4 stage missing primary + durable .bak");
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-4 init");
        g_fsync_dir_call_idx = 0;
        g_fsync_fail_from = 1;
        g_fsync_fail_to = 100;
        dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-4 restore from .bak dir-fsync EIO fails closed");
        KCHECK(read_all_bytes(p3g, after, sizeof(after), &after_len) == 0 &&
               after_len == orig_len && memcmp(after, orig, orig_len) == 0,
               "S3g-4 primary restored from .bak");
        KCHECK(read_all_bytes(b3g, bak_chk, sizeof(bak_chk), &bak_len) == 0 &&
               bak_len == orig_len && memcmp(bak_chk, orig, orig_len) == 0,
               "S3g-4 .bak NOT consumed when restore dir-fsync returned EIO");
        KCHECK(count_dir_files_with_substr(d3g, ".tmp.") == 0, "S3g-4 zero .tmp leftovers");

        /* Restart again with persistent EIO -> still Fail-Closed */
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-4 restart under EIO");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S3g-4 restart stays Fail-Closed under persistent EIO");

        /* Clear EIO -> restart self-heals KWV1 and removes .bak */
        fault_hooks_reset();
        dijun_crypto_global_cleanup();
        KCHECK(dijun_crypto_global_init(d3g, true) == HKS_SUCCESS, "S3g-4 recovery restart");
        KCHECK(dijun_crypto_hw_unseal_blob(aad, sizeof(aad) - 1u, n1, c1, c1_len,
                                           outp, sizeof(outp), &outp_len) == HKS_SUCCESS &&
               outp_len == sizeof(plain1) - 1u && memcmp(outp, plain1, outp_len) == 0,
               "S3g-4 self-heals KWV1 and decrypts ct1 after EIO clears");
        KCHECK(lstat(b3g, &st) != 0 && errno == ENOENT, "S3g-4 .bak cleaned after recovery");
        KCHECK(g_mock_gen_calls == gens_before, "S3g-4 zero key regen");
        dijun_crypto_global_cleanup();
    }
}

/* ---------------- S4: DIJUN_KM_OP_UPGRADE_KEY anti-delete & rollback guards ---------------- */
static void test_s4_km_upgrade_key_guards(const char *td)
{
    char stdir[256], kdir[320];
    snprintf(stdir, sizeof(stdir), "%s/s4_kmupg", td);
    snprintf(kdir, sizeof(kdir), "%s/keys", stdir);
    (void)mkdir(stdir, 0700);
    mock_reset_flags();

    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S4 init");

    /* Generate a DIRECT_KM3 EC P-256 key via dijun_km_dispatch */
    uint8_t ps[512], req[4096], resp[8192];
    uint32_t resp_len = 0;
    const uint32_t gen_tags[] = {
        HKS_TAG_ALGORITHM, HKS_TAG_KEY_SIZE, HKS_TAG_PURPOSE, HKS_TAG_DIGEST
    };
    const uint32_t gen_vals[] = {
        HKS_ALG_ECC, 256u, HKS_KEY_PURPOSE_SIGN | HKS_KEY_PURPOSE_VERIFY, HKS_DIGEST_SHA256
    };
    uint32_t ps_len = build_u32_ps(ps, sizeof(ps), gen_tags, gen_vals, 4u);
    KCHECK(ps_len > 0, "S4 build EC paramset");

    const uint8_t alias[] = "kb5_ec_upg_test";
    uint32_t req_len = pack_km_req(req, sizeof(req), 4096u, alias, sizeof(alias) - 1u, ps, ps_len);
    KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_GENERATE_KEY, req, req_len,
                             resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
           "S4 GENERATE_KEY EC P-256 ok");

    const uint8_t *kblob_p = NULL;
    uint32_t kblob_len = 0;
    KCHECK(unpack_km_resp1(resp, resp_len, &kblob_p, &kblob_len) == 0 && kblob_len > 0, "S4 unpack keyblob");
    uint8_t old_kblob[2048];
    KCHECK(kblob_len <= sizeof(old_kblob), "S4 keyblob fits");
    memcpy(old_kblob, kblob_p, kblob_len);

    char old_mthw_path[384];
    uint8_t old_mthw_bytes[4096], chk_bytes[4096];
    size_t old_mthw_len = 0, chk_len = 0;
    KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4 1 .mthw created");
    KCHECK(find_first_mthw_file(kdir, old_mthw_path, sizeof(old_mthw_path)) == 0, "S4 locate old .mthw");
    KCHECK(read_all_bytes(old_mthw_path, old_mthw_bytes, sizeof(old_mthw_bytes), &old_mthw_len) == 0 &&
           old_mthw_len > 64u,
           "S4 read old .mthw snapshot");

    uint32_t upg_req_len = pack_km_req(req, sizeof(req), 4096u, old_kblob, kblob_len, ps, ps_len);

    /* 4a) km3_upgrade_key returns error -> MUST Fail-Closed & keep old .mthw intact! */
    g_mock_upgrade_rc = KM3_ERR_INVALID_ARG;
    resp_len = 0;
    KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, upg_req_len,
                             resp, sizeof(resp), &resp_len) == HKS_ERROR_HARDWARE_FAILURE,
           "S4a km3_upgrade_key fail returns HARDWARE_FAILURE");
    KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4a still exactly 1 .mthw");
    KCHECK(read_all_bytes(old_mthw_path, chk_bytes, sizeof(chk_bytes), &chk_len) == 0 &&
           chk_len == old_mthw_len && memcmp(chk_bytes, old_mthw_bytes, old_mthw_len) == 0,
           "S4a old .mthw preserved intact");
    g_mock_upgrade_rc = KM3_OK;

    /* 4b) resp_cap too small AND aux_u32 == 0 / undersized -> pre-rejected BEFORE upgrade! */
    {
        uint32_t upg_before = g_mock_upgrade_calls;
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, upg_req_len,
                                 resp, 16u, &resp_len) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4b tiny resp_cap returns BUFFER_TOO_SMALL");
        KCHECK(g_mock_upgrade_calls == upg_before, "S4b tiny resp_cap did not invoke km3_upgrade_key");
        KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4b count == 1");
        KCHECK(read_all_bytes(old_mthw_path, chk_bytes, sizeof(chk_bytes), &chk_len) == 0 &&
               chk_len == old_mthw_len && memcmp(chk_bytes, old_mthw_bytes, old_mthw_len) == 0,
               "S4b old .mthw preserved intact after resp_cap rejection");

        uint32_t req_zero_len = pack_km_req(req, sizeof(req), 0u, old_kblob, kblob_len, ps, ps_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, req_zero_len,
                                 resp, sizeof(resp), &resp_len) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4b2 server rejects aux_u32==0 with BUFFER_TOO_SMALL");
        KCHECK(g_mock_upgrade_calls == upg_before, "S4b2 aux_u32==0 never calls km3_upgrade_key");

        uint32_t req_short_len = pack_km_req(req, sizeof(req), DIJUN_OUTER_MTHW_FIXED_LEN - 1u,
                                             old_kblob, kblob_len, ps, ps_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, req_short_len,
                                 resp, sizeof(resp), &resp_len) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4b3 server rejects aux_u32==351 with BUFFER_TOO_SMALL");
        KCHECK(g_mock_upgrade_calls == upg_before && count_dir_files_with_substr(kdir, ".mthw") == 1,
               "S4b3 aux_u32==351 triggers zero upgrade and zero orphan .mthw");
    }

    /* Restore normal upg_req_len for subsequent cases */
    upg_req_len = pack_km_req(req, sizeof(req), 4096u, old_kblob, kblob_len, ps, ps_len);

    /* 4c) Read-only keys/ dir seal write failure -> old .mthw preserved! */
    if (geteuid() != 0) {
        KCHECK(chmod(kdir, 0500) == 0, "S4c chmod keys/ 0500");
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, upg_req_len,
                                 resp, sizeof(resp), &resp_len) == HKS_ERROR_STORAGE_FAILURE,
               "S4c read-only keys/ fails closed with STORAGE_FAILURE");
        KCHECK(chmod(kdir, 0700) == 0, "S4c restore keys/ perms");
        KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4c still 1 .mthw");
        KCHECK(read_all_bytes(old_mthw_path, chk_bytes, sizeof(chk_bytes), &chk_len) == 0 &&
               chk_len == old_mthw_len && memcmp(chk_bytes, old_mthw_bytes, old_mthw_len) == 0,
               "S4c old .mthw preserved after seal write failure");
    }

    /* 4d) Old key is still valid via CHECK_KEY_VALIDITY (GET_KEY_PROPS) before happy upgrade */
    {
        uint32_t chk_req_len = pack_km_req(req, sizeof(req), 0u, ps, ps_len, old_kblob, kblob_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_GET_KEY_PROPS, req, chk_req_len,
                                 resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
               "S4d old key still valid after all failed upgrade attempts");
    }

    /* 4e) Codex R2 P0-D: Happy path upgrade writes new .mthw and RETAINS old .mthw on disk
     * (ZERO key loss on socket drop / client crash before persistence)! */
    resp_len = 0;
    upg_req_len = pack_km_req(req, sizeof(req), 4096u, old_kblob, kblob_len, ps, ps_len);
    KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_UPGRADE_KEY, req, upg_req_len,
                             resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
           "S4e happy upgrade succeeds");
    KCHECK(g_mock_upgrade_calls >= 1u, "S4e km3_upgrade_key invoked");
    const uint8_t *new_kb = NULL;
    uint32_t new_kb_len = 0;
    KCHECK(unpack_km_resp1(resp, resp_len, &new_kb, &new_kb_len) == 0 &&
           new_kb_len == DIJUN_OUTER_MTHW_FIXED_LEN, "S4e unpack 352B new key");
    KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 2,
           "S4e BOTH old and new .mthw retained post-upgrade");
    KCHECK(read_all_bytes(old_mthw_path, chk_bytes, sizeof(chk_bytes), &chk_len) == 0 &&
           chk_len == old_mthw_len && memcmp(chk_bytes, old_mthw_bytes, old_mthw_len) == 0,
           "S4e old .mthw intact for fallback until explicit DELETE_KEY");

    uint8_t new_kblob_copy[2048];
    memcpy(new_kblob_copy, new_kb, new_kb_len);
    {
        uint32_t chk_old_len = pack_km_req(req, sizeof(req), 0u, ps, ps_len, old_kblob, kblob_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_GET_KEY_PROPS, req, chk_old_len,
                                 resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
               "S4e old key remains usable after upgrade");

        uint32_t chk_new_len = pack_km_req(req, sizeof(req), 0u, ps, ps_len, new_kblob_copy, new_kb_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_GET_KEY_PROPS, req, chk_new_len,
                                 resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
               "S4e upgraded key passes GET_KEY_PROPS");
    }

    /* 4f) Explicit client DELETE_KEY(old_kblob) cleans ONLY old .mthw while keeping new key intact */
    {
        uint32_t del_req_len = pack_km_req(req, sizeof(req), 0u, old_kblob, kblob_len, ps, ps_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_DELETE_KEY, req, del_req_len,
                                 resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
               "S4f explicit DELETE_KEY(old) succeeds");
        struct stat st;
        KCHECK(lstat(old_mthw_path, &st) != 0 && errno == ENOENT, "S4f old .mthw deleted on explicit DELETE_KEY");
        KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4f exactly 1 new .mthw remains");

        uint32_t chk_new_len = pack_km_req(req, sizeof(req), 0u, ps, ps_len, new_kblob_copy, new_kb_len);
        resp_len = 0;
        KCHECK(dijun_km_dispatch(1, 3510u, DIJUN_KM_OP_GET_KEY_PROPS, req, chk_new_len,
                                 resp, sizeof(resp), &resp_len) == HKS_SUCCESS,
               "S4f upgraded key still valid after deleting old key");
    }

    /* 4g) Codex R2 P0-D: Client-side huks_ca_hdi.c HuksHdiUpgradeKey pre-IPC capacity & null guards */
    {
        const struct HksParamSet *ps_ptr = (const struct HksParamSet *)(const void *)ps;
        struct HksBlob old_b = { .size = new_kb_len, .data = new_kblob_copy };
        uint8_t out_buf[512];
        struct HksBlob out_b;
        uint32_t upg_before = g_mock_upgrade_calls;

        __atomic_store_n(&g_vdi_rpc_calls, 0u, __ATOMIC_RELEASE);

        /* Zero capacity -> rejected BEFORE IPC! */
        out_b.size = 0u;
        out_b.data = out_buf;
        KCHECK(HuksHdiUpgradeKey(&old_b, ps_ptr, &out_b) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4g client HuksHdiUpgradeKey rejects size=0");
        KCHECK(__atomic_load_n(&g_vdi_rpc_calls, __ATOMIC_ACQUIRE) == 0u && g_mock_upgrade_calls == upg_before,
               "S4g size=0 triggers ZERO IPC and ZERO server upgrade");

        /* Undersized capacity (16B and 351B) -> rejected BEFORE IPC! */
        out_b.size = 16u;
        out_b.data = out_buf;
        KCHECK(HuksHdiUpgradeKey(&old_b, ps_ptr, &out_b) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4g client HuksHdiUpgradeKey rejects size=16");
        out_b.size = DIJUN_OUTER_MTHW_FIXED_LEN - 1u;
        out_b.data = out_buf;
        KCHECK(HuksHdiUpgradeKey(&old_b, ps_ptr, &out_b) == HKS_ERROR_BUFFER_TOO_SMALL,
               "S4g client HuksHdiUpgradeKey rejects size=351");
        KCHECK(__atomic_load_n(&g_vdi_rpc_calls, __ATOMIC_ACQUIRE) == 0u && g_mock_upgrade_calls == upg_before,
               "S4g undersized buffers trigger ZERO IPC");

        /* NULL out_b.data -> rejected BEFORE IPC! */
        out_b.size = sizeof(out_buf);
        out_b.data = NULL;
        KCHECK(HuksHdiUpgradeKey(&old_b, ps_ptr, &out_b) == HKS_ERROR_NULL_POINTER,
               "S4g client rejects NULL newKey->data");
        KCHECK(__atomic_load_n(&g_vdi_rpc_calls, __ATOMIC_ACQUIRE) == 0u, "S4g NULL data triggers ZERO IPC");

        /* Empty oldKey -> rejected BEFORE IPC! */
        struct HksBlob empty_old = { .size = 0u, .data = new_kblob_copy };
        out_b.size = sizeof(out_buf);
        out_b.data = out_buf;
        KCHECK(HuksHdiUpgradeKey(&empty_old, ps_ptr, &out_b) == HKS_ERROR_INVALID_ARGUMENT,
               "S4g client rejects empty oldKey");
        KCHECK(__atomic_load_n(&g_vdi_rpc_calls, __ATOMIC_ACQUIRE) == 0u, "S4g empty oldKey triggers ZERO IPC");

        /* Exact boundary capacity (352B) -> crosses IPC, succeeds, retains old .mthw until DeleteKey! */
        out_b.size = DIJUN_OUTER_MTHW_FIXED_LEN;
        out_b.data = out_buf;
        KCHECK(HuksHdiUpgradeKey(&old_b, ps_ptr, &out_b) == HKS_SUCCESS &&
               out_b.size == DIJUN_OUTER_MTHW_FIXED_LEN,
               "S4g client exact 352B capacity upgrade succeeds");
        KCHECK(__atomic_load_n(&g_vdi_rpc_calls, __ATOMIC_ACQUIRE) == 1u, "S4g exact 1 IPC call");
        KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 2,
               "S4g client upgrade retains previous .mthw (count==2)");
        KCHECK(HuksHdiGetKeyProperties(ps_ptr, &old_b) == HKS_SUCCESS, "S4g previous key still valid");
        KCHECK(HuksHdiGetKeyProperties(ps_ptr, &out_b) == HKS_SUCCESS, "S4g upgraded key valid");
        KCHECK(HuksHdiDeleteKey(&old_b, ps_ptr) == HKS_SUCCESS, "S4g explicit HuksHdiDeleteKey(old) succeeds");
        KCHECK(count_dir_files_with_substr(kdir, ".mthw") == 1, "S4g count drops to 1 after explicit delete");
        KCHECK(HuksHdiGetKeyProperties(ps_ptr, &out_b) == HKS_SUCCESS, "S4g upgraded key still valid after old delete");
    }

    dijun_crypto_global_cleanup();
}

/* ---------------- S5: 4-thread TSan concurrency stress ---------------- */
static void *tsan_worker(void *arg)
{
    int tid = *(int *)arg;
    for (int i = 0; i < 24; ++i) {
        uint8_t aad[16], plain[32], nonce[12], ct[96], pt[96];
        uint32_t ct_len = 0, pt_len = 0;
        snprintf((char *)aad, sizeof(aad), "t%d-i%d", tid, i);
        snprintf((char *)plain, sizeof(plain), "payload-%d-%d", tid, i);
        if (dijun_crypto_hw_seal_blob(aad, (uint32_t)strlen((const char *)aad),
                                      plain, (uint32_t)strlen((const char *)plain),
                                      nonce, ct, sizeof(ct), &ct_len) != HKS_SUCCESS) {
            return (void *)1;
        }
        if (dijun_crypto_hw_unseal_blob(aad, (uint32_t)strlen((const char *)aad),
                                        nonce, ct, ct_len, pt, sizeof(pt), &pt_len) != HKS_SUCCESS) {
            return (void *)2;
        }
        if (pt_len != strlen((const char *)plain) || memcmp(pt, plain, pt_len) != 0) {
            return (void *)3;
        }
    }
    return NULL;
}

static void test_s5_tsan_concurrent(const char *td)
{
    char stdir[256];
    snprintf(stdir, sizeof(stdir), "%s/s5_tsan", td);
    (void)mkdir(stdir, 0700);
    mock_reset_flags();
    g_mock_require_hw_wrap_upgrade = true; /* First seal also exercises atomic KWV1->KWV2 under lock! */

    KCHECK(dijun_crypto_global_init(stdir, true) == HKS_SUCCESS, "S5 init");
    pthread_t th[4];
    int ids[4] = { 0, 1, 2, 3 };
    for (int i = 0; i < 4; ++i) {
        KCHECK(pthread_create(&th[i], NULL, tsan_worker, &ids[i]) == 0, "S5 spawn thread");
    }
    for (int i = 0; i < 4; ++i) {
        void *rv = NULL;
        KCHECK(pthread_join(th[i], &rv) == 0 && rv == NULL, "S5 thread clean");
    }
    KCHECK(count_dir_files_with_substr(stdir, ".tmp.") == 0, "S5 zero .tmp leftovers");
    dijun_crypto_global_cleanup();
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
    test_s1_fresh_create_and_reload(td);
    test_s2_existing_anomalies_fail_closed(td);
    test_s3_hw_wrap_upgrade_guards(td);
    test_s4_km_upgrade_key_guards(td);
    test_s5_tsan_concurrent(td);
    aidl_km3_set_mock_ops(NULL);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        g_failed++;
    }

    printf("TEST_KB5_SEC_BRIDGE_KEY_GUARDS: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
