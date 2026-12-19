/* SPDX-License-Identifier: Apache-2.0
 * test_r5_day0_hw_wait_and_failclosed.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R5 Day-0 Ring-C crypto_dyn.c ensure_hw_ready_locked():
 *   T1: Cold-boot offline -> online on Nth poll converges cleanly (HKS_SUCCESS),
 *       verifies exact 50->100->200ms backoff steps and diagnostic log output.
 *   T2: Persistent offline through full 8000ms budget strictly Fail-Closed (-11),
 *       zero software fallback, zero hw_wrap/key artifacts created.
 *   T3: Already-online fast path incurs ZERO sleep calls / ZERO wait overhead.
 *   T4: Runtime drop after previously online fails closed IMMEDIATELY (-11, 0 sleeps).
 *   T5: 4-thread TSan concurrency convergence stress + strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_proto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define HCHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return; \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_h(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static int read_text_h(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

/* ---- Minimal AES-256-GCM hardware KeyMint V3 mock (matches production hw_wrap contract) ---- */
static pthread_mutex_t g_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_online_after_polls = 0; /* <0: always offline; 0: immediately online; >0: online on poll #N */
static int g_online_poll_count = 0;

static unsigned g_sleep_steps[128];
static unsigned g_sleep_calls = 0u;
static unsigned g_sleep_total_ms = 0u;

static void reset_sleep_log(void)
{
    pthread_mutex_lock(&g_mock_mu);
    memset(g_sleep_steps, 0, sizeof(g_sleep_steps));
    g_sleep_calls = 0u;
    g_sleep_total_ms = 0u;
    pthread_mutex_unlock(&g_mock_mu);
}

static void mock_hw_sleep(unsigned ms)
{
    pthread_mutex_lock(&g_mock_mu);
    if (g_sleep_calls < 128u) {
        g_sleep_steps[g_sleep_calls] = ms;
    }
    g_sleep_calls++;
    g_sleep_total_ms += ms;
    pthread_mutex_unlock(&g_mock_mu);
}

static bool mock_km3_is_online(void)
{
    pthread_mutex_lock(&g_mock_mu);
    g_online_poll_count++;
    bool on = false;
    if (g_online_after_polls == 0) {
        on = true;
    } else if (g_online_after_polls > 0 && g_online_poll_count >= g_online_after_polls) {
        on = true;
    }
    pthread_mutex_unlock(&g_mock_mu);
    return on;
}

static bool mock_gk1_is_online(void)
{
    return false;
}

struct mock_op {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
};

static int32_t mock_km3_generate_key(const struct km3_key_param *params, uint32_t param_count,
                                     const uint8_t *akb, uint32_t akl,
                                     const struct km3_key_param *ap, uint32_t apc,
                                     const uint8_t *isub, uint32_t isubl,
                                     struct km3_key_result *out)
{
    (void)params; (void)param_count; (void)akb; (void)akl; (void)ap; (void)apc; (void)isub; (void)isubl;
    memset(out, 0, sizeof(*out));
    out->key_blob = (uint8_t *)malloc(32u);
    if (!out->key_blob) return KM3_ERR_OFFLINE;
    if (RAND_bytes(out->key_blob, 32) != 1) {
        free(out->key_blob);
        out->key_blob = NULL;
        return KM3_ERR_OFFLINE;
    }
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mock_km3_begin(int32_t purpose,
                              const uint8_t *key_blob, uint32_t key_blob_len,
                              const struct km3_key_param *params, uint32_t param_count,
                              const struct gk1_hw_auth_token *tok,
                              km3_op_t **out_op, int64_t *out_chal,
                              uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)tok;
    if (!key_blob || key_blob_len != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    struct mock_op *op = (struct mock_op *)calloc(1u, sizeof(*op));
    if (!op) return KM3_ERR_OFFLINE;
    op->purpose = purpose;
    memcpy(op->key, key_blob, 32u);
    if (purpose == KM3_PURPOSE_ENCRYPT) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_OFFLINE; }
        if (out_nonce && out_nonce_len && *out_nonce_len >= 12u) {
            memcpy(out_nonce, op->nonce, 12u);
            *out_nonce_len = 12u;
        }
    } else {
        for (uint32_t i = 0; i < param_count; i++) {
            if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12u) {
                memcpy(op->nonce, params[i].blob, 12u);
            }
        }
    }
    if (out_chal) *out_chal = 0;
    *out_op = (km3_op_t *)op;
    return KM3_OK;
}

static int32_t mock_km3_op_update_aad(km3_op_t *op_h, const uint8_t *aad, uint32_t aad_len,
                                      const struct gk1_hw_auth_token *tok)
{
    (void)tok;
    struct mock_op *op = (struct mock_op *)op_h;
    if (!op || aad_len > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    memcpy(op->aad, aad, aad_len);
    op->aad_len = aad_len;
    return KM3_OK;
}

static int32_t mock_km3_op_update(km3_op_t *op_h, const uint8_t *in, uint32_t in_len,
                                  const struct gk1_hw_auth_token *tok,
                                  uint8_t **out_buf, uint32_t *out_len)
{
    (void)tok;
    struct mock_op *op = (struct mock_op *)op_h;
    if (!op || op->purpose != KM3_PURPOSE_DECRYPT || in_len < 16u) return KM3_ERR_INVALID_ARG;
    uint32_t clen = in_len - 16u;
    uint8_t *pt = (uint8_t *)malloc(clen ? clen : 1u);
    if (!pt) return KM3_ERR_OFFLINE;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0;
    int ok = ctx &&
             EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_DecryptUpdate(ctx, NULL, &len, op->aad, (int)op->aad_len) == 1) &&
             EVP_DecryptUpdate(ctx, pt, &len, in, (int)clen) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + clen)) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt + len, &flen) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (!ok) { free(pt); return KM3_ERR_VERIFICATION; }
    *out_buf = pt;
    *out_len = (uint32_t)(len + flen);
    return KM3_OK;
}

static int32_t mock_km3_op_finish(km3_op_t *op_h, const uint8_t *in, uint32_t in_len,
                                  const uint8_t *sig, uint32_t sig_len,
                                  const struct gk1_hw_auth_token *tok,
                                  uint8_t **out_buf, uint32_t *out_len)
{
    (void)sig; (void)sig_len; (void)tok;
    struct mock_op *op = (struct mock_op *)op_h;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (op->purpose == KM3_PURPOSE_DECRYPT) {
        free(op);
        *out_buf = NULL;
        *out_len = 0u;
        return KM3_OK;
    }
    uint8_t *ct = (uint8_t *)malloc(in_len + 16u);
    if (!ct) { free(op); return KM3_ERR_OFFLINE; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0;
    int ok = ctx &&
             EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_EncryptUpdate(ctx, NULL, &len, op->aad, (int)op->aad_len) == 1) &&
             EVP_EncryptUpdate(ctx, ct, &len, in, (int)in_len) == 1 &&
             EVP_EncryptFinal_ex(ctx, ct + len, &flen) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ct + len + flen) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(op);
    if (!ok) { free(ct); return KM3_ERR_OFFLINE; }
    *out_buf = ct;
    *out_len = (uint32_t)(len + flen + 16);
    return KM3_OK;
}

static int32_t mock_km3_op_abort(km3_op_t *op_h)
{
    free(op_h);
    return KM3_OK;
}

static void install_mock(void)
{
    struct aidl_km3_mock_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.km3_is_online     = mock_km3_is_online;
    ops.gk1_is_online     = mock_gk1_is_online;
    ops.km3_generate_key  = mock_km3_generate_key;
    ops.km3_begin         = mock_km3_begin;
    ops.km3_op_update_aad = mock_km3_op_update_aad;
    ops.km3_op_update     = mock_km3_op_update;
    ops.km3_op_finish     = mock_km3_op_finish;
    ops.km3_op_abort      = mock_km3_op_abort;
    aidl_km3_set_mock_ops(&ops);
}

static uint32_t build_aes256_gen_ps(uint8_t *buf, size_t cap)
{
    struct HksParam params[5];
    memset(params, 0, sizeof(params));
    params[0].tag = HKS_TAG_ALGORITHM;  params[0].uint32Param = HKS_ALG_AES;
    params[1].tag = HKS_TAG_KEY_SIZE;   params[1].uint32Param = 256u;
    params[2].tag = HKS_TAG_PURPOSE;    params[2].uint32Param = HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT;
    params[3].tag = HKS_TAG_BLOCK_MODE; params[3].uint32Param = HKS_MODE_GCM;
    params[4].tag = HKS_TAG_PADDING;    params[4].uint32Param = HKS_PADDING_NONE;
    uint32_t sz = 8u + 5u * (uint32_t)sizeof(struct HksParam);
    if (sz > cap) return 0u;
    uint32_t cnt = 5u;
    memcpy(buf, &sz, 4u);
    memcpy(buf + 4u, &cnt, 4u);
    memcpy(buf + 8u, params, sizeof(params));
    return sz;
}

static uint32_t pack_gen_req(uint8_t *dst, size_t cap, const char *alias, const uint8_t *ps, uint32_t ps_len)
{
    uint32_t alen = (uint32_t)strlen(alias);
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.aux_u32 = 512u;
    wh.blob_lens[0] = alen;
    wh.blob_lens[1] = ps_len;
    wh.present_mask = 0x3u;
    uint32_t total = (uint32_t)sizeof(wh) + alen + ps_len;
    if (total > cap) return 0u;
    memcpy(dst, &wh, sizeof(wh));
    memcpy(dst + sizeof(wh), alias, alen);
    memcpy(dst + sizeof(wh) + alen, ps, ps_len);
    return total;
}

/* T1: Cold-boot offline -> online on 6th poll converges cleanly + logs */
static void test_t1_coldboot_converges_on_nth_poll(const char *td)
{
    char sdir[256], diag[320];
    snprintf(sdir, sizeof(sdir), "%s/t1_state", td);
    mkdir_p_h(sdir);

    /* Init sees KeyMint offline (reproduces Day-0 Window #8 initial hw_keymint_online=0) */
    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = -1;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);

    HCHECK(dijun_crypto_global_init(sdir, true) == 0, "T1 crypto init ok");
    HCHECK(dijun_crypto_require_hw_tee() == true, "T1 require_hw_tee == true");

    /* Now configure KeyMint to come online on the 6th poll (1 initial + 5 retries) */
    reset_sleep_log();
    dijun_crypto_test_set_hw_wait_hooks(8000u, mock_hw_sleep);
    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = 6;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);

    uint8_t ps[256], req[512], resp[1024];
    uint32_t ps_len = build_aes256_gen_ps(ps, sizeof(ps));
    uint32_t req_len = pack_gen_req(req, sizeof(req), "r5_t1_key", ps, ps_len);
    uint32_t resp_len = 0u;
    int32_t rc = dijun_km_dispatch(1, DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY,
                                   req, req_len, resp, sizeof(resp), &resp_len);
    HCHECK(rc == HKS_SUCCESS, "T1 cold-boot delayed online converges to HKS_SUCCESS");
    HCHECK(resp_len > 32u, "T1 generated non-empty hardware-sealed keyblob");

    /* Verify exact backoff progression 50 -> 100 -> 200 -> 200 -> 200 = 750ms */
    pthread_mutex_lock(&g_mock_mu);
    unsigned sc = g_sleep_calls;
    unsigned stot = g_sleep_total_ms;
    unsigned s0 = g_sleep_steps[0], s1 = g_sleep_steps[1], s2 = g_sleep_steps[2],
             s3 = g_sleep_steps[3], s4 = g_sleep_steps[4];
    pthread_mutex_unlock(&g_mock_mu);
    HCHECK(sc == 5u && stot == 750u, "T1 exact 5 backoff sleeps totaling 750ms");
    HCHECK(s0 == 50u && s1 == 100u && s2 == 200u && s3 == 200u && s4 == 200u,
           "T1 backoff schedule strictly 50->100->200->200->200");

    snprintf(diag, sizeof(diag), "%s/sec_bridge_diag.log", sdir);
    char dbuf[4096];
    HCHECK(read_text_h(diag, dbuf, sizeof(dbuf)) > 0, "T1 read diag log");
    HCHECK(strstr(dbuf, "hw-wait-online waited_ms=750 online=1 budget_ms=8000 polls=6 software_fallback=0") != NULL,
           "T1 diag log records hw-wait-online convergence with software_fallback=0");
    HCHECK(strstr(dbuf, "hw-transition hw_keymint_online=1 software_fallback=0 require_hw_tee=1") != NULL,
           "T1 diag log records hw-transition online=1");

    /* T3: Already-online fast path incurs ZERO sleeps */
    reset_sleep_log();
    for (int i = 0; i < 10; i++) {
        char alias[32];
        snprintf(alias, sizeof(alias), "r5_fast_%d", i);
        req_len = pack_gen_req(req, sizeof(req), alias, ps, ps_len);
        resp_len = 0u;
        rc = dijun_km_dispatch(1, DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY,
                               req, req_len, resp, sizeof(resp), &resp_len);
        HCHECK(rc == HKS_SUCCESS, "T3 online fast-path GENERATE_KEY succeeds");
    }
    pthread_mutex_lock(&g_mock_mu);
    unsigned fast_sleeps = g_sleep_calls;
    pthread_mutex_unlock(&g_mock_mu);
    HCHECK(fast_sleeps == 0u, "T3 already-online fast path performs ZERO sleeps");

    /* T4: Runtime drop after online fails closed IMMEDIATELY (-11, 0 sleeps) */
    reset_sleep_log();
    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = -1;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);
    req_len = pack_gen_req(req, sizeof(req), "r5_drop_key", ps, ps_len);
    resp_len = 0u;
    rc = dijun_km_dispatch(1, DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY,
                           req, req_len, resp, sizeof(resp), &resp_len);
    pthread_mutex_lock(&g_mock_mu);
    unsigned drop_sleeps = g_sleep_calls;
    pthread_mutex_unlock(&g_mock_mu);
    HCHECK(rc == HKS_ERROR_HARDWARE_FAILURE, "T4 runtime drop returns -11 immediately");
    HCHECK(drop_sleeps == 0u, "T4 runtime drop incurs ZERO 8000ms wait");
    HCHECK(read_text_h(diag, dbuf, sizeof(dbuf)) > 0 && strstr(dbuf, "km3_went_offline") != NULL,
           "T4 diag log records km3_went_offline");

    dijun_crypto_test_reset_hw_wait_hooks();
    dijun_crypto_global_cleanup();
}

/* T2: Permanent offline exhausts full 8000ms budget and strictly Fail-Closed returns -11 */
static void test_t2_permanent_offline_fail_closed(const char *td)
{
    char sdir[256], diag[320], wrap_p[320];
    snprintf(sdir, sizeof(sdir), "%s/t2_state", td);
    mkdir_p_h(sdir);

    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = -1;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);

    HCHECK(dijun_crypto_global_init(sdir, true) == 0, "T2 crypto init ok");
    reset_sleep_log();
    dijun_crypto_test_set_hw_wait_hooks(8000u, mock_hw_sleep);

    uint8_t ps[256], req[512], resp[1024];
    uint32_t ps_len = build_aes256_gen_ps(ps, sizeof(ps));
    uint32_t req_len = pack_gen_req(req, sizeof(req), "r5_t2_offline", ps, ps_len);
    uint32_t resp_len = 0u;
    int32_t rc = dijun_km_dispatch(1, DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY,
                                   req, req_len, resp, sizeof(resp), &resp_len);
    HCHECK(rc == HKS_ERROR_HARDWARE_FAILURE, "T2 persistent offline strictly returns -11");
    HCHECK(resp_len == 0u, "T2 no keyblob returned on hardware failure");

    pthread_mutex_lock(&g_mock_mu);
    unsigned stot = g_sleep_total_ms;
    unsigned sc = g_sleep_calls;
    pthread_mutex_unlock(&g_mock_mu);
    HCHECK(stot == 8000u && sc > 10u, "T2 exhausted exact 8000ms bounded budget");

    snprintf(wrap_p, sizeof(wrap_p), "%s/hw_wrap.km3blob", sdir);
    struct stat st;
    HCHECK(lstat(wrap_p, &st) != 0 && errno == ENOENT, "T2 zero hw_wrap.km3blob created offline");

    snprintf(diag, sizeof(diag), "%s/sec_bridge_diag.log", sdir);
    char dbuf[4096];
    HCHECK(read_text_h(diag, dbuf, sizeof(dbuf)) > 0, "T2 read diag log");
    HCHECK(strstr(dbuf, "hw-wait-online waited_ms=8000 online=0 budget_ms=8000") != NULL &&
           strstr(dbuf, "software_fallback=0") != NULL,
           "T2 diag log confirms Fail-Closed online=0 software_fallback=0");

    dijun_crypto_test_reset_hw_wait_hooks();
    dijun_crypto_global_cleanup();
}

struct mt_km_arg {
    int tid;
    int ok_cnt;
    int err_cnt;
};

static void *mt_km_worker(void *vp)
{
    struct mt_km_arg *a = (struct mt_km_arg *)vp;
    uint8_t ps[256], req[512], resp[1024];
    uint32_t ps_len = build_aes256_gen_ps(ps, sizeof(ps));
    for (int i = 0; i < 4; i++) {
        char alias[48];
        snprintf(alias, sizeof(alias), "r5_mt_t%d_i%d", a->tid, i);
        uint32_t req_len = pack_gen_req(req, sizeof(req), alias, ps, ps_len);
        uint32_t resp_len = 0u;
        int32_t rc = dijun_km_dispatch(10 + a->tid, DIJUN_UID_ROOT, DIJUN_KM_OP_GENERATE_KEY,
                                       req, req_len, resp, sizeof(resp), &resp_len);
        if (rc == HKS_SUCCESS && resp_len > 32u) a->ok_cnt++;
        else a->err_cnt++;
    }
    return NULL;
}

/* T5: 4-thread concurrent cold-boot convergence under TSan */
static void test_t5_mt_coldboot_tsan(const char *td)
{
    char sdir[256];
    snprintf(sdir, sizeof(sdir), "%s/t5_state", td);
    mkdir_p_h(sdir);

    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = -1;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);

    HCHECK(dijun_crypto_global_init(sdir, true) == 0, "T5 crypto init ok");
    reset_sleep_log();
    dijun_crypto_test_set_hw_wait_hooks(4000u, mock_hw_sleep);

    pthread_mutex_lock(&g_mock_mu);
    g_online_after_polls = 4;
    g_online_poll_count = 0;
    pthread_mutex_unlock(&g_mock_mu);

    pthread_t ths[4];
    struct mt_km_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].ok_cnt = 0;
        args[i].err_cnt = 0;
        HCHECK(pthread_create(&ths[i], NULL, mt_km_worker, &args[i]) == 0, "T5 spawn worker");
    }
    int tot_ok = 0, tot_err = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(ths[i], NULL);
        tot_ok += args[i].ok_cnt;
        tot_err += args[i].err_cnt;
    }
    HCHECK(tot_ok == 16 && tot_err == 0, "T5 all 16 concurrent cold-boot keygen ops succeeded");

    dijun_crypto_test_reset_hw_wait_hooks();
    dijun_crypto_global_cleanup();
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char td[128];
    snprintf(td, sizeof(td), "%s/r5hw_%ld", base, (long)getpid());
    mkdir_p_h(td);

    install_mock();
    int fd0 = count_open_fds();
    test_t1_coldboot_converges_on_nth_poll(td);
    test_t2_permanent_offline_fail_closed(td);
    test_t5_mt_coldboot_tsan(td);
    aidl_km3_set_mock_ops(NULL);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd_delta=%d\n", fd_delta);
        atomic_fetch_add(&g_fail, 1);
    } else {
        atomic_fetch_add(&g_pass, 1);
    }

    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("TEST_R5_DAY0_HW_WAIT_FAILCLOSED pass=%d fail=%d fd_delta=%d\n", pass, fail, fd_delta);
    return (fail == 0) ? 0 : 1;
}
