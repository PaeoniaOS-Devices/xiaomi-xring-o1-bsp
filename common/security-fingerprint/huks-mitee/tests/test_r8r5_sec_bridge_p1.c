/* SPDX-License-Identifier: Apache-2.0
 * test_r8r5_sec_bridge_p1.c - Host 3-mode adversarial tests for R8-r4 blind-review P1-1..P1-3:
 *   (b) P1-1: When !g_bio_state_synced && has_disk_state, GET_EXECUTOR_INFO / GET_PROPERTY
 *       return -EAGAIN (never ephemeral random key or enrolled=0), both when KM is offline
 *       and when g_km_mu is held by a slow KM op; once unblocked, exact persisted pubkey
 *       and credential_length == 6 are returned. Also verifies --no-fp / disable_fp skips fp.v1
 *       and dijun_sidecar_init.c passes "--no-fp".
 *   (c) P1-2: While GK is blocked inside gk1_verify(), concurrent FP requests and GK
 *       GET_PROPERTY complete in < 200ms with zero deadlock / TSan warning.
 *   (d) P1-3: bridge_map_status maps KM -EBUSY/-ENOMEM/-ENOTSUP to HKS_ERROR_* (-39/-8/-4)
 *       while preserving non-mapped KM codes and leaving GK/FP untouched; live KM queue-full
 *       returns HKS_ERROR_SESSION_REACHED_LIMIT (-39).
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
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern int32_t dijun_sec_bridge_map_status_for_test(uint8_t subsys, int32_t rc);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define PEXPECT(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[R8R5_SEC_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define PCHECK(cond, msg) do { \
    bool _dijun_ok = (cond); \
    PEXPECT(_dijun_ok, msg); \
    if (!_dijun_ok) return; \
} while (0)

static uint64_t mono_ms_p(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_p(unsigned ms)
{
    uint64_t end = mono_ms_p() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms_p();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)(rem % 1000ULL) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
}

static int count_open_fds_p(void)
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

/* ---- Controllable KM3 + GK1 mock ---- */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static bool g_km_online = true;
static bool g_km_block_begin = false;
static bool g_km_block_gen = false;
static bool g_km_in_block = false;
static bool g_km_release = false;
static bool g_gk_block_verify = false;
static bool g_gk_in_verify = false;
static bool g_gk_release_verify = false;
static const char k_wrap_key[] = "R8R5_TEST_WRAP_KEY_32_BYTES_0001";

struct mk_op_p {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
};

static void mock_reset_p(bool km_on)
{
    pthread_mutex_lock(&g_mu);
    g_km_online = km_on;
    g_km_block_begin = false;
    g_km_block_gen = false;
    g_km_in_block = false;
    g_km_release = false;
    g_gk_block_verify = false;
    g_gk_in_verify = false;
    g_gk_release_verify = false;
    pthread_mutex_unlock(&g_mu);
}

static void mock_set_km_online(bool on)
{
    pthread_mutex_lock(&g_mu);
    g_km_online = on;
    pthread_mutex_unlock(&g_mu);
}

static bool mock_wait_flag(bool *flag, unsigned timeout_ms)
{
    uint64_t end = mono_ms_p() + (uint64_t)timeout_ms;
    for (;;) {
        pthread_mutex_lock(&g_mu);
        bool v = *flag;
        pthread_mutex_unlock(&g_mu);
        if (v) return true;
        if (mono_ms_p() >= end) return false;
        sleep_ms_p(5u);
    }
}

static bool p_km_is_online(void)
{
    pthread_mutex_lock(&g_mu);
    bool v = g_km_online;
    pthread_mutex_unlock(&g_mu);
    return v;
}
static bool p_gk_is_online(void) { return true; }

static int32_t p_km_gen(const struct km3_key_param *p, uint32_t pc,
                        const uint8_t *akb, uint32_t akl,
                        const struct km3_key_param *ap, uint32_t apc,
                        const uint8_t *isub, uint32_t isubl,
                        struct km3_key_result *out)
{
    (void)p; (void)pc; (void)akb; (void)akl; (void)ap; (void)apc; (void)isub; (void)isubl;
    pthread_mutex_lock(&g_mu);
    if (g_km_block_gen) {
        g_km_block_gen = false;
        g_km_in_block = true;
        pthread_cond_broadcast(&g_cv);
        while (!g_km_release) pthread_cond_wait(&g_cv, &g_mu);
        g_km_in_block = false;
    }
    pthread_mutex_unlock(&g_mu);
    memset(out, 0, sizeof(*out));
    out->key_blob = (uint8_t *)malloc(32u);
    if (!out->key_blob) return KM3_ERR_OFFLINE;
    memcpy(out->key_blob, k_wrap_key, 32u);
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t p_km_begin(int32_t purpose, const uint8_t *kb, uint32_t kbl,
                          const struct km3_key_param *params, uint32_t pc,
                          const struct gk1_hw_auth_token *tok,
                          km3_op_t **out_op, int64_t *out_chal,
                          uint8_t *out_nonce, uint32_t *out_nlen)
{
    (void)tok;
    pthread_mutex_lock(&g_mu);
    if (g_km_block_begin) {
        g_km_block_begin = false;
        g_km_in_block = true;
        pthread_cond_broadcast(&g_cv);
        while (!g_km_release) pthread_cond_wait(&g_cv, &g_mu);
        g_km_in_block = false;
    }
    pthread_mutex_unlock(&g_mu);
    if (!kb || kbl != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    struct mk_op_p *op = (struct mk_op_p *)calloc(1u, sizeof(*op));
    if (!op) return KM3_ERR_OFFLINE;
    op->purpose = purpose;
    memcpy(op->key, kb, 32u);
    if (purpose == KM3_PURPOSE_ENCRYPT) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_OFFLINE; }
        if (out_nonce && out_nlen && *out_nlen >= 12u) {
            memcpy(out_nonce, op->nonce, 12u);
            *out_nlen = 12u;
        }
    } else {
        for (uint32_t i = 0; i < pc; ++i) {
            if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12u) {
                memcpy(op->nonce, params[i].blob, 12u);
            }
        }
    }
    if (out_chal) *out_chal = 0;
    *out_op = (km3_op_t *)op;
    return KM3_OK;
}

static int32_t p_km_uaad(km3_op_t *oh, const uint8_t *aad, uint32_t al, const struct gk1_hw_auth_token *t)
{
    (void)t;
    struct mk_op_p *op = (struct mk_op_p *)oh;
    if (!op || al > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    memcpy(op->aad, aad, al);
    op->aad_len = al;
    return KM3_OK;
}

static int32_t p_km_upd(km3_op_t *oh, const uint8_t *in, uint32_t il,
                        const struct gk1_hw_auth_token *t, uint8_t **ob, uint32_t *ol)
{
    (void)t;
    struct mk_op_p *op = (struct mk_op_p *)oh;
    if (!op || op->purpose != KM3_PURPOSE_DECRYPT || il < 16u) return KM3_ERR_INVALID_ARG;
    uint32_t cl = il - 16u;
    uint8_t *pt = (uint8_t *)malloc(cl ? cl : 1u);
    if (!pt) return KM3_ERR_OFFLINE;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = ctx &&
             EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_DecryptUpdate(ctx, NULL, &l1, op->aad, (int)op->aad_len) == 1) &&
             EVP_DecryptUpdate(ctx, pt, &l1, in, (int)cl) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + cl)) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt + l1, &l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (!ok) { free(pt); return KM3_ERR_VERIFICATION; }
    *ob = pt;
    *ol = (uint32_t)(l1 + l2);
    return KM3_OK;
}

static int32_t p_km_fin(km3_op_t *oh, const uint8_t *in, uint32_t il,
                        const uint8_t *sig, uint32_t sl,
                        const struct gk1_hw_auth_token *t, uint8_t **ob, uint32_t *ol)
{
    (void)sig; (void)sl; (void)t;
    struct mk_op_p *op = (struct mk_op_p *)oh;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (op->purpose == KM3_PURPOSE_DECRYPT) {
        free(op);
        *ob = NULL;
        *ol = 0u;
        return KM3_OK;
    }
    uint8_t *ct = (uint8_t *)malloc(il + 16u);
    if (!ct) { free(op); return KM3_ERR_OFFLINE; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = ctx &&
             EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, op->key, op->nonce) == 1 &&
             (op->aad_len == 0u || EVP_EncryptUpdate(ctx, NULL, &l1, op->aad, (int)op->aad_len) == 1) &&
             EVP_EncryptUpdate(ctx, ct, &l1, in, (int)il) == 1 &&
             EVP_EncryptFinal_ex(ctx, ct + l1, &l2) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ct + l1 + l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    free(op);
    if (!ok) { free(ct); return KM3_ERR_OFFLINE; }
    *ob = ct;
    *ol = (uint32_t)(l1 + l2 + 16);
    return KM3_OK;
}

static int32_t p_km_abort(km3_op_t *oh) { free(oh); return KM3_OK; }

static int32_t p_gk_enroll(int32_t uid, const uint8_t *ch, uint32_t chl,
                           const uint8_t *cs, uint32_t csl,
                           const uint8_t *ns, uint32_t nsl,
                           struct gk1_enroll_res *out)
{
    (void)ch; (void)chl; (void)cs; (void)csl;
    if (!ns || nsl == 0u || nsl > 64u) return -EINVAL;
    memset(out, 0, sizeof(*out));
    uint32_t hl = 12u + nsl;
    uint8_t *h = (uint8_t *)malloc(hl);
    if (!h) return -ENOMEM;
    memcpy(h, "GKH1", 4u);
    memcpy(h + 4u, &uid, 4u);
    memcpy(h + 8u, &nsl, 4u);
    memcpy(h + 12u, ns, nsl);
    out->status_code = GK1_STATUS_OK;
    out->secure_user_id = 0x2233445566000000LL | (int64_t)(uint32_t)uid;
    out->handle = h;
    out->handle_len = hl;
    return 0;
}

static int32_t p_gk_verify(int32_t uid, int64_t challenge,
                           const uint8_t *eh, uint32_t ehl,
                           const uint8_t *ps, uint32_t psl,
                           struct gk1_verify_res *out)
{
    pthread_mutex_lock(&g_mu);
    if (g_gk_block_verify) {
        g_gk_block_verify = false;
        g_gk_in_verify = true;
        pthread_cond_broadcast(&g_cv);
        while (!g_gk_release_verify) pthread_cond_wait(&g_cv, &g_mu);
        g_gk_in_verify = false;
    }
    pthread_mutex_unlock(&g_mu);
    memset(out, 0, sizeof(*out));
    if (!eh || ehl < 12u || memcmp(eh, "GKH1", 4u) != 0) {
        out->status_code = GK1_ERR_GENERAL_FAILURE;
        return 0;
    }
    uint32_t hl = 0u;
    memcpy(&hl, eh + 8u, 4u);
    if (12u + hl != ehl || hl != psl || memcmp(eh + 12u, ps, psl) != 0) {
        out->status_code = GK1_ERR_GENERAL_FAILURE;
        return 0;
    }
    out->status_code = GK1_STATUS_OK;
    out->has_auth_token = true;
    out->auth_token.challenge = challenge;
    out->auth_token.user_id = 0x2233445566000000LL | (int64_t)(uint32_t)uid;
    out->auth_token.authenticator_id = 0xBEEF0001LL;
    out->auth_token.authenticator_type = 1;
    out->auth_token.timestamp_ms = 999999LL;
    memset(out->auth_token.mac, 0x5Au, sizeof(out->auth_token.mac));
    return 0;
}

static int32_t p_gk_del(int32_t uid) { (void)uid; return 0; }

static void install_mock_p(void)
{
    struct aidl_km3_mock_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.km3_is_online = p_km_is_online;
    ops.gk1_is_online = p_gk_is_online;
    ops.km3_generate_key = p_km_gen;
    ops.km3_begin = p_km_begin;
    ops.km3_op_update_aad = p_km_uaad;
    ops.km3_op_update = p_km_upd;
    ops.km3_op_finish = p_km_fin;
    ops.km3_op_abort = p_km_abort;
    ops.gk1_enroll = p_gk_enroll;
    ops.gk1_verify = p_gk_verify;
    ops.gk1_delete_user = p_gk_del;
    aidl_km3_set_mock_ops(&ops);
}

static void *bridge_run_p(void *vp)
{
    (void)dijun_sec_bridge_run((struct dijun_sec_bridge *)vp);
    return NULL;
}

static uint32_t pack_km_gen_p(uint8_t *dst, size_t cap, const char *alias)
{
    struct HksParam params[5];
    memset(params, 0, sizeof(params));
    params[0].tag = HKS_TAG_ALGORITHM;  params[0].uint32Param = HKS_ALG_AES;
    params[1].tag = HKS_TAG_KEY_SIZE;   params[1].uint32Param = 256u;
    params[2].tag = HKS_TAG_PURPOSE;    params[2].uint32Param = HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT;
    params[3].tag = HKS_TAG_BLOCK_MODE; params[3].uint32Param = HKS_MODE_GCM;
    params[4].tag = HKS_TAG_PADDING;    params[4].uint32Param = HKS_PADDING_NONE;
    uint32_t ps_sz = 8u + 5u * (uint32_t)sizeof(struct HksParam);
    uint32_t al = (uint32_t)strlen(alias);
    struct dijun_km_wire_hdr wh;
    memset(&wh, 0, sizeof(wh));
    wh.aux_u32 = 512u;
    wh.blob_lens[0] = al;
    wh.blob_lens[1] = ps_sz;
    wh.present_mask = 0x3u;
    uint32_t tot = (uint32_t)sizeof(wh) + al + ps_sz;
    if (tot > cap) return 0u;
    memcpy(dst, &wh, sizeof(wh));
    memcpy(dst + sizeof(wh), alias, al);
    uint32_t cnt = 5u;
    memcpy(dst + sizeof(wh) + al, &ps_sz, 4u);
    memcpy(dst + sizeof(wh) + al + 4u, &cnt, 4u);
    memcpy(dst + sizeof(wh) + al + 8u, params, sizeof(params));
    return tot;
}

struct km_arg_p { const char *alias; int32_t rc; uint32_t olen; };
static void *km_gen_thr_p(void *vp)
{
    struct km_arg_p *a = (struct km_arg_p *)vp;
    uint8_t req[512], resp[1024];
    uint32_t rl = pack_km_gen_p(req, sizeof(req), a->alias);
    a->rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_GENERATE_KEY,
                          req, rl, resp, sizeof(resp), &a->olen, NULL, NULL);
    return NULL;
}

static void test_b_p1_failclosed_unsynced_disk_state(const char *base)
{
    char sdir[64], stdir[64], bpath[96];
    snprintf(sdir, sizeof(sdir), "%s/bs", base);
    snprintf(stdir, sizeof(stdir), "%s/bd", base);
    snprintf(bpath, sizeof(bpath), "%s/bio_state.bin", stdir);

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    /* Single-shot Fail-Closed check: R8-r6 P0-1 bounded retry is tested in test_r8r6_sec_p01_p118.c */
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "0", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "0", 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "5000", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "10000", 1);
    dijun_vdi_close_persistent();
    mock_reset_p(true);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    PCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "b: create phase1");
    pthread_t bth;
    PCHECK(pthread_create(&bth, NULL, bridge_run_p, br) == 0, "b: run phase1");

    /* Enroll 6-digit PIN so bio_state.bin is sealed to disk */
    struct dijun_gk_enroll_req er;
    memset(&er, 0, sizeof(er));
    er.schedule_id = 1001ULL;
    er.auth_sub_type = 10000ULL;
    er.user_id = 100u;
    er.pin_len = 6u;
    er.pin_digits = 6u;
    memcpy(er.pin_data, "123456", 6u);
    struct dijun_gk_enroll_resp eresp;
    uint32_t elen = 0u;
    int32_t erc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_ENROLL,
                                &er, sizeof(er), (uint8_t *)&eresp, sizeof(eresp), &elen, NULL, NULL);
    PCHECK(erc == 0 && eresp.template_id != 0ULL, "b: enroll PIN phase1");

    struct dijun_gk_prop_resp gk_ref;
    uint32_t gl = 0u;
    PCHECK(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                         NULL, 0u, (uint8_t *)&gk_ref, sizeof(gk_ref), &gl, NULL, NULL) == 0,
           "b: GK get_executor_info phase1");

    struct dijun_fp_info_resp fp_ref;
    uint32_t fl = 0u;
    PCHECK(dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_EXECUTOR_INFO,
                         NULL, 0u, (uint8_t *)&fp_ref, sizeof(fp_ref), &fl, NULL, NULL) == 0,
           "b: FP get_executor_info phase1");

    struct stat st;
    PEXPECT(stat(bpath, &st) == 0 && st.st_size > 0, "b: bio_state.bin persisted");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    br = NULL;

    /* Phase 2: restart with km3 offline -> !g_bio_state_synced && has_disk_state */
    mock_reset_p(false);
    PCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "b: create phase2 offline");
    PCHECK(pthread_create(&bth, NULL, bridge_run_p, br) == 0, "b: run phase2 offline");

    struct dijun_gk_prop_req gpreq = { eresp.template_id };
    struct dijun_gk_prop_resp gpr;
    struct dijun_fp_info_resp fpi;
    struct dijun_fp_prop_resp fpr;
    struct dijun_fp_prop_req fpreq;
    memset(&fpreq, 0, sizeof(fpreq));

    gl = 99u;
    PEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                          NULL, 0u, (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL) == -EAGAIN && gl == 0u,
            "b: GK GET_EXECUTOR_INFO returns -EAGAIN when KM offline with disk state");
    gl = 99u;
    PEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                          &gpreq, sizeof(gpreq), (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL) == -EAGAIN && gl == 0u,
            "b: GK GET_PROPERTY returns -EAGAIN when KM offline with disk state");
    fl = 99u;
    PEXPECT(dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_EXECUTOR_INFO,
                          NULL, 0u, (uint8_t *)&fpi, sizeof(fpi), &fl, NULL, NULL) == -EAGAIN && fl == 0u,
            "b: FP GET_EXECUTOR_INFO returns -EAGAIN when KM offline with disk state");
    fl = 99u;
    PEXPECT(dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_PROPERTY,
                          &fpreq, sizeof(fpreq), (uint8_t *)&fpr, sizeof(fpr), &fl, NULL, NULL) == -EAGAIN && fl == 0u,
            "b: FP GET_PROPERTY returns -EAGAIN when KM offline with disk state");

    /* Phase 3: bring KM online but hold g_km_mu inside km3_begin (hw_wrap already on disk) */
    pthread_mutex_lock(&g_mu);
    g_km_block_begin = true;
    g_km_block_gen = true;
    pthread_mutex_unlock(&g_mu);
    mock_set_km_online(true);

    struct km_arg_p ka = { .alias = "hold_km_p1", .rc = -999, .olen = 0u };
    pthread_t kth;
    PCHECK(pthread_create(&kth, NULL, km_gen_thr_p, &ka) == 0, "b: start KM holder");
    PCHECK(mock_wait_flag(&g_km_in_block, 3000u), "b: KM blocked holding g_km_mu");

    uint64_t t0 = mono_ms_p();
    gl = 99u;
    int32_t rc_gk_e = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                    NULL, 0u, (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL);
    uint64_t dt_gk = mono_ms_p() - t0;
    PEXPECT(rc_gk_e == -EAGAIN && gl == 0u && dt_gk < 100ULL,
            "b: GK GET_EXECUTOR_INFO returns -EAGAIN < 100ms while g_km_mu busy");

    t0 = mono_ms_p();
    gl = 99u;
    int32_t rc_gk_p = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                                    &gpreq, sizeof(gpreq), (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL);
    PEXPECT(rc_gk_p == -EAGAIN && gl == 0u && (mono_ms_p() - t0) < 100ULL,
            "b: GK GET_PROPERTY returns -EAGAIN < 100ms while g_km_mu busy");

    t0 = mono_ms_p();
    fl = 99u;
    int32_t rc_fp_e = dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_EXECUTOR_INFO,
                                    NULL, 0u, (uint8_t *)&fpi, sizeof(fpi), &fl, NULL, NULL);
    PEXPECT(rc_fp_e == -EAGAIN && fl == 0u && (mono_ms_p() - t0) < 100ULL,
            "b: FP GET_EXECUTOR_INFO returns -EAGAIN < 100ms while g_km_mu busy");

    /* Release KM blocker; next bio queries must unseal disk state and match exact pubkey + cred_len=6 */
    pthread_mutex_lock(&g_mu);
    g_km_block_begin = false;
    g_km_block_gen = false;
    g_km_release = true;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(kth, NULL);
    PEXPECT(ka.rc == HKS_SUCCESS, "b: KM holder completed OK");

    gl = 0u;
    PEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                          NULL, 0u, (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL) == 0 &&
            gl == sizeof(gpr) &&
            memcmp(gpr.executor_pub_key, gk_ref.executor_pub_key, 32u) == 0,
            "b: GK GET_EXECUTOR_INFO returns exact persisted pubkey after unseal");
    gl = 0u;
    PEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                          &gpreq, sizeof(gpreq), (uint8_t *)&gpr, sizeof(gpr), &gl, NULL, NULL) == 0 &&
            gpr.credential_length == 6u,
            "b: GK GET_PROPERTY returns exact persisted credential_length == 6");
    fl = 0u;
    PEXPECT(dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_EXECUTOR_INFO,
                          NULL, 0u, (uint8_t *)&fpi, sizeof(fpi), &fl, NULL, NULL) == 0 &&
            fl == sizeof(fpi) &&
            memcmp(fpi.public_key, fp_ref.public_key, 32u) == 0,
            "b: FP GET_EXECUTOR_INFO returns exact persisted pubkey after unseal");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    br = NULL;

    /* disable_fp skips fp.v1 creation while serving keymint.v1 and gatekeeper.v1 */
    char nsdir[64], nfp[96], nkm[96], ngk[96];
    snprintf(nsdir, sizeof(nsdir), "%s/bnofp", base);
    snprintf(nfp, sizeof(nfp), "%s/%s", nsdir, DIJUN_FP_SOCK_NAME);
    snprintf(nkm, sizeof(nkm), "%s/%s", nsdir, DIJUN_KM_SOCK_NAME);
    snprintf(ngk, sizeof(ngk), "%s/%s", nsdir, DIJUN_GK_SOCK_NAME);
    cfg.sock_dir = nsdir;
    cfg.disable_fp = true;
    PCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "b: create with disable_fp=true");
    PEXPECT(lstat(nfp, &st) != 0 && errno == ENOENT, "b: disable_fp skips fp.v1");
    PEXPECT(lstat(nkm, &st) == 0 && lstat(ngk, &st) == 0, "b: disable_fp still creates keymint.v1 and gatekeeper.v1");
    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_BIO_LOAD_WAIT_MS");
    unsetenv("DIJUN_VDI_GK_EXEC_RETRY_MS");
}

struct gk_ver_arg {
    uint64_t tid;
    int32_t rc;
    int32_t vres;
};
static void *gk_ver_thr(void *vp)
{
    struct gk_ver_arg *a = (struct gk_ver_arg *)vp;
    struct dijun_gk_verify_req vr;
    memset(&vr, 0, sizeof(vr));
    vr.schedule_id = 3001ULL;
    vr.template_id = a->tid;
    vr.pin_len = 6u;
    memcpy(vr.pin_data, "654321", 6u);
    vr.challenge = 0x7777ULL;
    struct dijun_gk_verify_resp vresp;
    uint32_t vl = 0u;
    a->rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_VERIFY,
                          &vr, sizeof(vr), (uint8_t *)&vresp, sizeof(vresp), &vl, NULL, NULL);
    a->vres = (a->rc == 0) ? vresp.verify_result : -1;
    return NULL;
}

struct fp_conc_arg {
    int kind;
    uint64_t dt_ms;
    int32_t rc;
};
static void *fp_conc_thr(void *vp)
{
    struct fp_conc_arg *a = (struct fp_conc_arg *)vp;
    uint64_t t0 = mono_ms_p();
    uint32_t ol = 0u;
    if (a->kind == 0) {
        struct dijun_fp_info_resp r;
        a->rc = dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_EXECUTOR_INFO,
                              NULL, 0u, (uint8_t *)&r, sizeof(r), &ol, NULL, NULL);
    } else if (a->kind == 1) {
        struct dijun_fp_prop_req q;
        memset(&q, 0, sizeof(q));
        struct dijun_fp_prop_resp r;
        a->rc = dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_GET_PROPERTY,
                              &q, sizeof(q), (uint8_t *)&r, sizeof(r), &ol, NULL, NULL);
    } else if (a->kind == 2) {
        struct dijun_fp_screen_cmd_req q;
        memset(&q, 0, sizeof(q));
        q.command_id = DIJUN_FP_CMD_SCREEN_ON;
        struct dijun_fp_screen_cmd_resp r;
        a->rc = dijun_vdi_rpc(DIJUN_FP_SOCK_NAME, DIJUN_SUBSYS_FP, DIJUN_FP_OP_SCREEN_COMMAND,
                              &q, sizeof(q), (uint8_t *)&r, sizeof(r), &ol, NULL, NULL);
    } else {
        struct dijun_gk_prop_resp r;
        a->rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                              NULL, 0u, (uint8_t *)&r, sizeof(r), &ol, NULL, NULL);
    }
    a->dt_ms = mono_ms_p() - t0;
    return NULL;
}

static void test_c_p1_2_gk_fp_lock_split_no_deadlock(const char *base)
{
    char sdir[64], stdir[64];
    snprintf(sdir, sizeof(sdir), "%s/cs", base);
    snprintf(stdir, sizeof(stdir), "%s/cd", base);

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    dijun_vdi_close_persistent();
    mock_reset_p(true);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    PCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "c: create bridge");
    pthread_t bth;
    PCHECK(pthread_create(&bth, NULL, bridge_run_p, br) == 0, "c: run bridge");

    struct dijun_gk_enroll_req er;
    memset(&er, 0, sizeof(er));
    er.schedule_id = 3000ULL;
    er.auth_sub_type = 10000ULL;
    er.user_id = 100u;
    er.pin_len = 6u;
    er.pin_digits = 6u;
    memcpy(er.pin_data, "654321", 6u);
    struct dijun_gk_enroll_resp eresp;
    uint32_t el = 0u;
    PCHECK(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_ENROLL,
                         &er, sizeof(er), (uint8_t *)&eresp, sizeof(eresp), &el, NULL, NULL) == 0,
           "c: enroll PIN");

    /* Block GK inside gk1_verify */
    pthread_mutex_lock(&g_mu);
    g_gk_block_verify = true;
    pthread_mutex_unlock(&g_mu);

    struct gk_ver_arg va = { .tid = eresp.template_id, .rc = -999, .vres = -999 };
    pthread_t vth;
    PCHECK(pthread_create(&vth, NULL, gk_ver_thr, &va) == 0, "c: start GK verify");
    PCHECK(mock_wait_flag(&g_gk_in_verify, 3000u), "c: GK entered blocked gk1_verify");

    /* Note: GK worker is single-threaded per subsystem, so test all 3 FP calls concurrently
     * while GK is blocked inside gk1_verify (FP worker has its own g_fp_mu). */
    struct fp_conc_arg fa[3] = { {0, 0, -999}, {1, 0, -999}, {2, 0, -999} };
    pthread_t fth[3];
    for (int i = 0; i < 3; ++i) {
        PCHECK(pthread_create(&fth[i], NULL, fp_conc_thr, &fa[i]) == 0, "c: start FP thread");
    }
    for (int i = 0; i < 3; ++i) {
        pthread_join(fth[i], NULL);
        PEXPECT(fa[i].dt_ms < 200ULL, "c: FP RPC completed < 200ms while GK blocked");
    }
    PEXPECT(fa[0].rc == 0 && fa[1].rc == 0 && fa[2].rc == 0, "c: FP RPCs succeeded while GK blocked");

    /* Release gk1_verify and confirm VERIFY finishes cleanly */
    pthread_mutex_lock(&g_mu);
    g_gk_release_verify = true;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(vth, NULL);
    PEXPECT(va.rc == 0 && va.vres == 0, "c: GK VERIFY succeeded after release");

    /* Also test direct bionic_hal_adapter g_gk_mu drop: gk1_verify holds g_gk_op_mu only,
     * so concurrent GET_PROPERTY completes in < 200ms without waiting on gk1_verify. */
    pthread_mutex_lock(&g_mu);
    g_gk_block_verify = true;
    g_gk_in_verify = false;
    g_gk_release_verify = false;
    pthread_mutex_unlock(&g_mu);
    va.rc = -999; va.vres = -999;
    PCHECK(pthread_create(&vth, NULL, gk_ver_thr, &va) == 0, "c: start GK verify 2");
    PCHECK(mock_wait_flag(&g_gk_in_verify, 3000u), "c: GK entered blocked gk1_verify 2");

    uint64_t t0 = mono_ms_p();
    struct dijun_gk_prop_req gpq = { eresp.template_id };
    struct dijun_gk_prop_resp gpr;
    uint32_t gpl = 0u;
    int32_t prc = dijun_gk_dispatch(0u, DIJUN_GK_OP_GET_PROPERTY, (const uint8_t *)&gpq, sizeof(gpq),
                                    (uint8_t *)&gpr, sizeof(gpr), &gpl);
    uint64_t pdt = mono_ms_p() - t0;
    PEXPECT(prc == 0 && pdt < 200ULL && gpr.credential_length == 6u,
            "c: direct GK GET_PROPERTY succeeded < 200ms while gk1_verify blocked");

    pthread_mutex_lock(&g_mu);
    g_gk_release_verify = true;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(vth, NULL);
    PEXPECT(va.rc == 0 && va.vres == 0, "c: GK VERIFY 2 succeeded");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
}

static void test_d_p1_3_status_map_and_source_guard(const char *base, const char *bsp_root)
{
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EBUSY) == HKS_ERROR_SESSION_REACHED_LIMIT,
            "d: KM -EBUSY -> HKS_ERROR_SESSION_REACHED_LIMIT (-39)");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -ENOMEM) == HKS_ERROR_INSUFFICIENT_MEMORY,
            "d: KM -ENOMEM -> HKS_ERROR_INSUFFICIENT_MEMORY (-8)");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -ENOTSUP) == HKS_ERROR_NOT_SUPPORTED,
            "d: KM -ENOTSUP -> HKS_ERROR_NOT_SUPPORTED (-4)");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EPERM) == -EPERM,
            "d: KM -EPERM unchanged");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -5) == -5,
            "d: KM -5 unchanged");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_GK, -EBUSY) == -EBUSY,
            "d: GK -EBUSY unchanged");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_GK, -ENOMEM) == -ENOMEM,
            "d: GK -ENOMEM unchanged");
    PEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_FP, -ENOTSUP) == -ENOTSUP,
            "d: FP -ENOTSUP unchanged");

    /* Live KM queue-full check returns -39 (not -16) */
    char sdir[64], stdir[64];
    snprintf(sdir, sizeof(sdir), "%s/ds", base);
    snprintf(stdir, sizeof(stdir), "%s/dd", base);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_BRIDGE_REQ_CAP", "2", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    dijun_vdi_close_persistent();
    mock_reset_p(false);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    PCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "d: create bridge");
    pthread_t bth;
    PCHECK(pthread_create(&bth, NULL, bridge_run_p, br) == 0, "d: run bridge");
    pthread_mutex_lock(&g_mu);
    g_km_block_gen = true;
    pthread_mutex_unlock(&g_mu);
    mock_set_km_online(true);

    struct km_arg_p ka = { .alias = "d_hold", .rc = -999, .olen = 0u };
    pthread_t kth;
    PCHECK(pthread_create(&kth, NULL, km_gen_thr_p, &ka) == 0, "d: start blocker");
    PCHECK(mock_wait_flag(&g_km_in_block, 3000u), "d: KM blocked");

    int qfds[2] = { -1, -1 };
    for (int i = 0; i < 2; ++i) {
        qfds[i] = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
        if (qfds[i] >= 0) {
            (void)dijun_vdi_send(qfds[i], DIJUN_SUBSYS_KM, DIJUN_MSG_REQ,
                                 DIJUN_KM_OP_MODULE_INIT, (uint32_t)(10 + i), NULL, 0u);
        }
    }
    sleep_ms_p(40u);

    int xfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    PEXPECT(xfd >= 0, "d: connect overflow");
    if (xfd >= 0) {
        int src = dijun_vdi_send(xfd, DIJUN_SUBSYS_KM, DIJUN_MSG_REQ, DIJUN_KM_OP_MODULE_INIT, 99u, NULL, 0u);
        struct dijun_sc_hdr rh;
        int rrc = dijun_vdi_recv(xfd, &rh, NULL, 0u, 500);
        PEXPECT(src == 0 && rrc == 0 && rh.status == HKS_ERROR_SESSION_REACHED_LIMIT,
                "d: live KM queue-full returned -39");
        close(xfd);
    }

    pthread_mutex_lock(&g_mu);
    g_km_release = true;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(kth, NULL);
    for (int i = 0; i < 2; ++i) {
        if (qfds[i] >= 0) {
            struct dijun_sc_hdr rh;
            (void)dijun_vdi_recv(qfds[i], &rh, NULL, 0u, 2000);
            close(qfds[i]);
        }
    }
    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_BRIDGE_REQ_CAP");

    /* Source guard: dijun_sidecar_init.c passes "--no-fp" in sec_argv */
    if (bsp_root && bsp_root[0]) {
        char path[512];
        snprintf(path, sizeof(path), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
        FILE *fp = fopen(path, "rb");
        PEXPECT(fp != NULL, "d: open dijun_sidecar_init.c");
        if (fp) {
            fseek(fp, 0, SEEK_END);
            long sz = ftell(fp);
            fseek(fp, 0, SEEK_SET);
            if (sz > 0 && sz < 2 * 1024 * 1024) {
                char *buf = (char *)malloc((size_t)sz + 1u);
                if (buf) {
                    size_t n = fread(buf, 1u, (size_t)sz, fp);
                    buf[n] = '\0';
                    const char *p = strstr(buf, " sec_argv[]");
                    const char *e = p ? strstr(p, "};") : NULL;
                    const char *nf = p ? strstr(p, "\"--no-fp\"") : NULL;
                    PEXPECT(p != NULL && e != NULL && nf != NULL && nf < e,
                            "d: dijun_sidecar_init.c sec_argv contains \"--no-fp\"");
                    free(buf);
                }
            }
            fclose(fp);
        }
    }
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2) ? argv[2] : "";
    signal(SIGPIPE, SIG_IGN);
    install_mock_p();
    int fd0 = count_open_fds_p();

    test_b_p1_failclosed_unsynced_disk_state(base);
    test_c_p1_2_gk_fp_lock_split_no_deadlock(base);
    test_d_p1_3_status_map_and_source_guard(base, bsp_root);

    dijun_vdi_close_persistent();
    aidl_km3_set_mock_ops(NULL);
    int fd1 = count_open_fds_p();
    int fd_delta = fd1 - fd0;
    PEXPECT(fd_delta == 0, "fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("TEST_R8R5_SEC_BRIDGE_P1 pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
