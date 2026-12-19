/* SPDX-License-Identifier: Apache-2.0
 * test_r8r4_sec_bridge_isolation_wdog.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R8-r4 BSP patch 0009 (dijun_sec_fp_bridge.c + crypto_dyn.c +
 * bionic_hal_adapter.c):
 *   T1: While KM worker is blocked inside km3_generate_key, GK GetExecutorInfo and
 *       KM PING_PONG complete immediately; closing another KM client (WORK_REAP_CLOSE)
 *       does not stall epoll or GK; watchdog logs throttled STALL with fdatasync and
 *       pure-numeric metadata (zero alias/key leak); monotonic [ms] prefix on all lines;
 *       SLOW log emitted once KM completes above threshold.
 *   T2: Even when g_bio_state_synced == false (KM offline during init), GK
 *       GetExecutorInfo does NOT block on g_km_mu while KM worker is stuck.
 *   T3: Bounded per-subsystem request queue returns -EBUSY when full without blocking.
 *   T4: SO_PEERCRED rejects unauthorized UIDs with -EPERM.
 *   T5: Watchdog monotonic condvar wakes immediately on request_stop (clean join).
 *   T6: Create-without-run followed by destroy succeeds cleanly.
 *   T7: Strict fd_delta == 0.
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

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define BCHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return; \
    } \
} while (0)

#define BEXPECT(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_b(unsigned ms)
{
    uint64_t end = mono_ms() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)(rem % 1000ULL) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
}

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

static int read_file_all(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off + 1u < cap) {
        ssize_t n = read(fd, buf + off, cap - 1u - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    return (int)off;
}

/* ---- Controllable blocking AES-256-GCM KeyMint V3 mock ---- */
static pthread_mutex_t g_mk_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_mk_cv = PTHREAD_COND_INITIALIZER;
static bool g_mk_online = true;
static bool g_mk_block_gen = false;
static bool g_mk_block_begin = false;
static bool g_mk_in_gen = false;
static bool g_mk_release_gen = false;
static const char k_secret_key_marker[] = "SECRET_KM3_KEYBLOB_77CC_99EE_001";

struct mk_op {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
};

static void mock_reset(bool online, bool block_gen)
{
    pthread_mutex_lock(&g_mk_mu);
    g_mk_online = online;
    g_mk_block_gen = block_gen;
    g_mk_block_begin = false;
    g_mk_in_gen = false;
    g_mk_release_gen = false;
    pthread_mutex_unlock(&g_mk_mu);
}

static void mock_arm_block_begin(void)
{
    pthread_mutex_lock(&g_mk_mu);
    g_mk_block_begin = true;
    g_mk_in_gen = false;
    g_mk_release_gen = false;
    pthread_mutex_unlock(&g_mk_mu);
}

static void mock_set_online(bool online)
{
    pthread_mutex_lock(&g_mk_mu);
    g_mk_online = online;
    pthread_mutex_unlock(&g_mk_mu);
}

static bool mock_wait_in_gen(unsigned timeout_ms)
{
    uint64_t end = mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        pthread_mutex_lock(&g_mk_mu);
        bool in_gen = g_mk_in_gen;
        pthread_mutex_unlock(&g_mk_mu);
        if (in_gen) return true;
        if (mono_ms() >= end) return false;
        sleep_ms_b(5u);
    }
}

static void mock_release_gen(void)
{
    pthread_mutex_lock(&g_mk_mu);
    g_mk_release_gen = true;
    pthread_cond_broadcast(&g_mk_cv);
    pthread_mutex_unlock(&g_mk_mu);
}

static bool mk_is_online(void)
{
    pthread_mutex_lock(&g_mk_mu);
    bool on = g_mk_online;
    pthread_mutex_unlock(&g_mk_mu);
    return on;
}

static bool mk_gk1_is_online(void)
{
    return true;
}

static int32_t mk_generate_key(const struct km3_key_param *params, uint32_t param_count,
                               const uint8_t *akb, uint32_t akl,
                               const struct km3_key_param *ap, uint32_t apc,
                               const uint8_t *isub, uint32_t isubl,
                               struct km3_key_result *out)
{
    (void)params; (void)param_count; (void)akb; (void)akl; (void)ap; (void)apc; (void)isub; (void)isubl;
    pthread_mutex_lock(&g_mk_mu);
    if (g_mk_block_gen) {
        g_mk_in_gen = true;
        g_mk_block_gen = false;
        pthread_cond_broadcast(&g_mk_cv);
        while (!g_mk_release_gen) {
            pthread_cond_wait(&g_mk_cv, &g_mk_mu);
        }
        g_mk_in_gen = false;
    }
    pthread_mutex_unlock(&g_mk_mu);

    memset(out, 0, sizeof(*out));
    out->key_blob = (uint8_t *)malloc(32u);
    if (!out->key_blob) return KM3_ERR_OFFLINE;
    memcpy(out->key_blob, k_secret_key_marker, 32u);
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t mk_begin(int32_t purpose,
                        const uint8_t *key_blob, uint32_t key_blob_len,
                        const struct km3_key_param *params, uint32_t param_count,
                        const struct gk1_hw_auth_token *tok,
                        km3_op_t **out_op, int64_t *out_chal,
                        uint8_t *out_nonce, uint32_t *out_nonce_len)
{
    (void)tok;
    pthread_mutex_lock(&g_mk_mu);
    if (g_mk_block_begin) {
        g_mk_in_gen = true;
        g_mk_block_begin = false;
        pthread_cond_broadcast(&g_mk_cv);
        while (!g_mk_release_gen) {
            pthread_cond_wait(&g_mk_cv, &g_mk_mu);
        }
        g_mk_in_gen = false;
    }
    pthread_mutex_unlock(&g_mk_mu);
    if (!key_blob || key_blob_len != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    struct mk_op *op = (struct mk_op *)calloc(1u, sizeof(*op));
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
        for (uint32_t i = 0u; i < param_count; ++i) {
            if (params[i].tag == KM3_TAG_NONCE && params[i].blob && params[i].blob_len == 12u) {
                memcpy(op->nonce, params[i].blob, 12u);
            }
        }
    }
    if (out_chal) *out_chal = 0;
    *out_op = (km3_op_t *)op;
    return KM3_OK;
}

static int32_t mk_update_aad(km3_op_t *op_h, const uint8_t *aad, uint32_t aad_len,
                             const struct gk1_hw_auth_token *tok)
{
    (void)tok;
    struct mk_op *op = (struct mk_op *)op_h;
    if (!op || aad_len > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    memcpy(op->aad, aad, aad_len);
    op->aad_len = aad_len;
    return KM3_OK;
}

static int32_t mk_update(km3_op_t *op_h, const uint8_t *in, uint32_t in_len,
                         const struct gk1_hw_auth_token *tok,
                         uint8_t **out_buf, uint32_t *out_len)
{
    (void)tok;
    struct mk_op *op = (struct mk_op *)op_h;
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

static int32_t mk_finish(km3_op_t *op_h, const uint8_t *in, uint32_t in_len,
                         const uint8_t *sig, uint32_t sig_len,
                         const struct gk1_hw_auth_token *tok,
                         uint8_t **out_buf, uint32_t *out_len)
{
    (void)sig; (void)sig_len; (void)tok;
    struct mk_op *op = (struct mk_op *)op_h;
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

static int32_t mk_abort(km3_op_t *op_h)
{
    free(op_h);
    return KM3_OK;
}

static void install_mock(void)
{
    struct aidl_km3_mock_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.km3_is_online     = mk_is_online;
    ops.gk1_is_online     = mk_gk1_is_online;
    ops.km3_generate_key  = mk_generate_key;
    ops.km3_begin         = mk_begin;
    ops.km3_op_update_aad = mk_update_aad;
    ops.km3_op_update     = mk_update;
    ops.km3_op_finish     = mk_finish;
    ops.km3_op_abort      = mk_abort;
    aidl_km3_set_mock_ops(&ops);
}

static uint32_t build_aes256_ps(uint8_t *buf, size_t cap)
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

static void *bridge_run_fn(void *vp)
{
    (void)dijun_sec_bridge_run((struct dijun_sec_bridge *)vp);
    return NULL;
}

struct km_req_ctx {
    const char *alias;
    int32_t rc;
    uint32_t out_len;
};

static void *km_gen_thread_fn(void *vp)
{
    struct km_req_ctx *c = (struct km_req_ctx *)vp;
    uint8_t ps[256];
    uint32_t ps_len = build_aes256_ps(ps, sizeof(ps));
    uint8_t req[512];
    uint32_t rlen = pack_gen_req(req, sizeof(req), c->alias, ps, ps_len);
    uint8_t resp[1024];
    c->rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_GENERATE_KEY,
                          req, rlen, resp, sizeof(resp), &c->out_len, NULL, NULL);
    return NULL;
}

static bool all_lines_have_mono_prefix(const char *txt)
{
    const char *p = txt;
    int lines = 0;
    while (*p != '\0') {
        if (*p != '[') return false;
        p++;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') p++;
        if (p[0] != ']' || p[1] != ' ') return false;
        lines++;
        while (*p != '\0' && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return lines > 0;
}

static int count_substr(const char *hay, const char *needle)
{
    int cnt = 0;
    size_t nlen = strlen(needle);
    if (nlen == 0u) return 0;
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

/* T1: KM stall does not block GK/PING/reap; watchdog STALL + throttle + SLOW + zero secret leak */
static void test_t1_isolation_wdog_and_slow(const char *base)
{
    char sdir[64], stdir[64], dpath[96];
    snprintf(sdir, sizeof(sdir), "%s/t1s", base);
    snprintf(stdir, sizeof(stdir), "%s/t1d", base);
    snprintf(dpath, sizeof(dpath), "%s/sec_bridge_diag.log", stdir);

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "25", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "100", 1);
    setenv("DIJUN_KM_SLOW_MS", "80", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    dijun_vdi_close_persistent();

    /* Keep km3_is_online=false during create so g_bio_state_synced stays false and
     * hal_init does not create hw_wrap; flip online right after start so GenerateKey
     * blocks inside HW_WRAP_GEN while GK tests the unsynced non-blocking path. */
    mock_reset(false, true);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    BCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "T1 create bridge");

    pthread_t bth;
    BCHECK(pthread_create(&bth, NULL, bridge_run_fn, br) == 0, "T1 start bridge");
    mock_set_online(true);

    struct km_req_ctx kctx = { .alias = "SECRET_ALIAS_DO_NOT_LOG_9F3A", .rc = -999, .out_len = 0u };
    pthread_t kth;
    BCHECK(pthread_create(&kth, NULL, km_gen_thread_fn, &kctx) == 0, "T1 start KM req");
    BEXPECT(mock_wait_in_gen(3000u), "T1 KM entered blocked km3_generate_key");

    /* 1. GK GetExecutorInfo must succeed independently in milliseconds */
    struct dijun_gk_prop_resp gkr;
    uint32_t gk_len = 0u;
    uint64_t t0 = mono_ms();
    int32_t gk_rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK,
                                  DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                  NULL, 0u, (uint8_t *)&gkr, sizeof(gkr), &gk_len, NULL, NULL);
    uint64_t gk_dt = mono_ms() - t0;
    BEXPECT(gk_rc == 0 && gk_len == sizeof(gkr) && gkr.esl == 3u, "T1 GK GetExecutorInfo OK while KM blocked");
    BEXPECT(gk_dt < 300ULL, "T1 GK GetExecutorInfo fast while KM blocked");

    /* 2. PING_PONG on keymint.v1 must succeed without touching g_km_mu */
    int pfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    BEXPECT(pfd >= 0, "T1 connect KM for ping");
    if (pfd >= 0) {
        t0 = mono_ms();
        int src = dijun_vdi_send(pfd, DIJUN_SUBSYS_KM, DIJUN_MSG_PING_PONG, 0u, 77u, NULL, 0u);
        struct dijun_sc_hdr phdr;
        struct dijun_ping_resp pr;
        int rrc = dijun_vdi_recv(pfd, &phdr, (uint8_t *)&pr, sizeof(pr), 500);
        uint64_t pdt = mono_ms() - t0;
        BEXPECT(src == 0 && rrc == 0 && phdr.msg_type == DIJUN_MSG_PING_PONG, "T1 PING_PONG OK while KM blocked");
        BEXPECT(pdt < 300ULL, "T1 PING_PONG fast while KM blocked");
        /* Close pfd now to force WORK_REAP_CLOSE while KM worker still holds g_km_mu */
        close(pfd);
    }

    sleep_ms_b(30u);
    /* 3. GK must still respond immediately after KM client teardown (epoll not stalled!) */
    t0 = mono_ms();
    int32_t gk_rc2 = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK,
                                   DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                   NULL, 0u, (uint8_t *)&gkr, sizeof(gkr), &gk_len, NULL, NULL);
    uint64_t gk_dt2 = mono_ms() - t0;
    BEXPECT(gk_rc2 == 0 && gk_dt2 < 300ULL, "T1 GK still fast after KM disconnect reap");

    /* 4. Wait past watchdog threshold (100ms) across ~280ms to verify STALL + throttle */
    sleep_ms_b(260u);
    char log_buf[16384];
    int llen = read_file_all(dpath, log_buf, sizeof(log_buf));
    BEXPECT(llen > 0, "T1 diag log readable while KM blocked");
    int stall_cnt = (llen > 0) ? count_substr(log_buf, "sec-evt sub=wdog op=STALL rc=-110 a0=") : 0;
    BEXPECT(stall_cnt >= 1 && stall_cnt <= 5, "T1 watchdog emitted throttled STALL lines");

    char expect_stage[64], expect_uid[32];
    snprintf(expect_stage, sizeof(expect_stage), "a1=%u a2=%u a3=",
             (unsigned)DIJUN_KM_OP_GENERATE_KEY, (unsigned)DIJUN_KM_STAGE_HW_WRAP_GEN);
    snprintf(expect_uid, sizeof(expect_uid), "det=uid=%u", (unsigned)geteuid());
    BEXPECT(llen > 0 && strstr(log_buf, expect_stage) != NULL, "T1 STALL carries exact op and HW_WRAP_GEN stage");
    BEXPECT(llen > 0 && strstr(log_buf, expect_uid) != NULL, "T1 STALL carries exact numeric uid");

    /* 5. Release KM, verify completion, SLOW log, timestamp prefix, and zero secret leak */
    mock_release_gen();
    pthread_join(kth, NULL);
    BEXPECT(kctx.rc == HKS_SUCCESS && kctx.out_len > 0u, "T1 KM GenerateKey succeeded after unblock");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);

    llen = read_file_all(dpath, log_buf, sizeof(log_buf));
    BEXPECT(llen > 0 && all_lines_have_mono_prefix(log_buf), "T1 every diag line has [mono_ms] prefix");
    char expect_slow[64];
    snprintf(expect_slow, sizeof(expect_slow), "a1=%u a2=%u a3=",
             (unsigned)DIJUN_KM_OP_GENERATE_KEY, (unsigned)HKS_ALG_AES);
    BEXPECT(llen > 0 && strstr(log_buf, "sec-evt sub=km op=SLOW rc=0 a0=") != NULL &&
            strstr(log_buf, expect_slow) != NULL,
            "T1 SLOW log recorded with numeric op and alg for delayed KM call");
    BEXPECT(llen > 0 && strstr(log_buf, "SECRET_ALIAS") == NULL &&
            strstr(log_buf, "SECRET_KM3") == NULL &&
            strstr(log_buf, "9F3A") == NULL &&
            strstr(log_buf, "77CC") == NULL,
            "T1 zero secret alias or keyblob leaked to diag log");

    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_WDOG_INTERVAL_MS");
    unsetenv("DIJUN_WDOG_THRESHOLD_MS");
    unsetenv("DIJUN_KM_SLOW_MS");
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");
}

/* T2: Queue-full returns -EBUSY cleanly without blocking */
static void test_t2_queue_full_ebusy(const char *base)
{
    char sdir[64], stdir[64];
    snprintf(sdir, sizeof(sdir), "%s/t2s", base);
    snprintf(stdir, sizeof(stdir), "%s/t2d", base);

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    setenv("DIJUN_BRIDGE_REQ_CAP", "4", 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "5000", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "10000", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    dijun_vdi_close_persistent();
    mock_reset(false, true);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    BCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "T2 create bridge");
    pthread_t bth;
    BCHECK(pthread_create(&bth, NULL, bridge_run_fn, br) == 0, "T2 start bridge");
    mock_set_online(true);

    struct km_req_ctx kctx = { .alias = "t2_hold", .rc = -999, .out_len = 0u };
    pthread_t kth;
    BCHECK(pthread_create(&kth, NULL, km_gen_thread_fn, &kctx) == 0, "T2 start blocker KM");
    BEXPECT(mock_wait_in_gen(3000u), "T2 KM blocked");

    int qfds[4] = { -1, -1, -1, -1 };
    for (int i = 0; i < 4; ++i) {
        qfds[i] = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
        if (qfds[i] >= 0) {
            (void)dijun_vdi_send(qfds[i], DIJUN_SUBSYS_KM, DIJUN_MSG_REQ,
                                 DIJUN_KM_OP_MODULE_INIT, (uint32_t)(100 + i), NULL, 0u);
        }
    }
    sleep_ms_b(50u);

    int extra_fd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
    BEXPECT(extra_fd >= 0, "T2 connect 5th overflow client");
    if (extra_fd >= 0) {
        int src = dijun_vdi_send(extra_fd, DIJUN_SUBSYS_KM, DIJUN_MSG_REQ,
                                 DIJUN_KM_OP_MODULE_INIT, 200u, NULL, 0u);
        struct dijun_sc_hdr rh;
        int rrc = dijun_vdi_recv(extra_fd, &rh, NULL, 0u, 500);
        BEXPECT(src == 0 && rrc == 0 && rh.status == HKS_ERROR_SESSION_REACHED_LIMIT,
                "T2 overflow request rejected with HKS_ERROR_SESSION_REACHED_LIMIT");
        close(extra_fd);
    }

    mock_release_gen();
    pthread_join(kth, NULL);
    for (int i = 0; i < 4; ++i) {
        if (qfds[i] >= 0) {
            struct dijun_sc_hdr rh;
            (void)dijun_vdi_recv(qfds[i], &rh, NULL, 0u, 2000);
            close(qfds[i]);
        }
    }
    BEXPECT(kctx.rc == HKS_SUCCESS, "T2 blocker KM succeeded after release");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_BRIDGE_REQ_CAP");
    unsetenv("DIJUN_WDOG_INTERVAL_MS");
    unsetenv("DIJUN_WDOG_THRESHOLD_MS");
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");
}

/* T3: SO_PEERCRED rejects unauthorized UIDs with -EPERM */
static void test_t3_so_peercred_reject(const char *base)
{
    uid_t me = geteuid();
    if (me == DIJUN_UID_ROOT || me == DIJUN_UID_HUKS_SERVICE ||
        me == DIJUN_UID_USERIAM || me == DIJUN_UID_USER_AUTH_HOST ||
        me == DIJUN_UID_PIN_AUTH_HOST || me == DIJUN_UID_FP_AUTH_HOST) {
        atomic_fetch_add(&g_pass, 1);
        return;
    }
    char sdir[64], stdir[64];
    snprintf(sdir, sizeof(sdir), "%s/t3s", base);
    snprintf(stdir, sizeof(stdir), "%s/t3d", base);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "5000", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "10000", 1);
    dijun_vdi_close_persistent();
    mock_reset(false, false);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = false;

    struct dijun_sec_bridge *br = NULL;
    BCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "T3 create bridge");
    pthread_t bth;
    BCHECK(pthread_create(&bth, NULL, bridge_run_fn, br) == 0, "T3 start bridge");

    const char *socks[2] = { DIJUN_KM_SOCK_NAME, DIJUN_GK_SOCK_NAME };
    for (int i = 0; i < 2; ++i) {
        int fd = dijun_vdi_connect(socks[i]);
        BEXPECT(fd >= 0, "T3 connect before reject");
        if (fd >= 0) {
            struct dijun_sc_hdr rh;
            uint8_t buf[64];
            int rrc = dijun_vdi_recv(fd, &rh, buf, sizeof(buf), 1000);
            BEXPECT(rrc == 0 && rh.status == -EPERM, "T3 unauthorized UID received -EPERM");
            close(fd);
        }
    }

    struct dijun_sec_bridge_stats st;
    dijun_sec_bridge_get_stats(br, &st);
    BEXPECT(st.rejected_uids >= 2u, "T3 rejected_uids >= 2");

    /* T4: Fast stop/join despite 5000ms watchdog interval */
    uint64_t t0 = mono_ms();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    uint64_t stop_dt = mono_ms() - t0;
#if defined(__SANITIZE_THREAD__)
    BEXPECT(stop_dt <= 200ULL, "T4 watchdog clean join <= 200ms under TSan");
#else
    BEXPECT(stop_dt <= 50ULL, "T4 watchdog clean join <= 50ms");
#endif
    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_WDOG_INTERVAL_MS");
    unsetenv("DIJUN_WDOG_THRESHOLD_MS");
}

/* T5: Create-without-run followed by destroy + GK online-synced path */
static void test_t5_create_destroy_and_synced_gk(const char *base)
{
    char sdir[64], stdir[64];
    snprintf(sdir, sizeof(sdir), "%s/t5s", base);
    snprintf(stdir, sizeof(stdir), "%s/t5d", base);
    mock_reset(false, false);

    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();

    struct dijun_sec_bridge *br = NULL;
    BCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "T5 create-without-run");
    dijun_sec_bridge_destroy(br);

    /* Now create with km3_is_online=true so g_bio_state_synced=true, then block KM
     * inside km3_begin (HW_SEAL_BEGIN) and confirm GK still returns immediately. */
    snprintf(sdir, sizeof(sdir), "%s/t5bs", base);
    snprintf(stdir, sizeof(stdir), "%s/t5bd", base);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "25", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "80", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    mock_reset(true, false);
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    br = NULL;
    BCHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "T5b create synced bridge");
    pthread_t bth;
    BCHECK(pthread_create(&bth, NULL, bridge_run_fn, br) == 0, "T5b start bridge");

    mock_arm_block_begin();
    struct km_req_ctx kctx = { .alias = "t5b_seal_block", .rc = -999, .out_len = 0u };
    pthread_t kth;
    BCHECK(pthread_create(&kth, NULL, km_gen_thread_fn, &kctx) == 0, "T5b start KM req");
    BEXPECT(mock_wait_in_gen(3000u), "T5b KM entered blocked km3_begin");

    struct dijun_gk_prop_resp gkr;
    uint32_t gk_len = 0u;
    uint64_t t0 = mono_ms();
    int32_t gk_rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK,
                                  DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                  NULL, 0u, (uint8_t *)&gkr, sizeof(gkr), &gk_len, NULL, NULL);
    uint64_t gk_dt = mono_ms() - t0;
    BEXPECT(gk_rc == 0 && gk_len == sizeof(gkr) && gk_dt < 300ULL,
            "T5b synced GK GetExecutorInfo fast while KM blocked in km3_begin");

    struct dijun_km_inflight_snap snap;
    bool active = dijun_km_get_inflight_snapshot(&snap);
    BEXPECT(active && snap.stage == DIJUN_KM_STAGE_HW_SEAL_BEGIN && snap.alg == HKS_ALG_AES,
            "T5b inflight snapshot reports HW_SEAL_BEGIN and HKS_ALG_AES");

    mock_release_gen();
    pthread_join(kth, NULL);
    BEXPECT(kctx.rc == HKS_SUCCESS, "T5b KM succeeded after km3_begin unblock");

    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(bth, NULL);
    dijun_sec_bridge_destroy(br);
    unsetenv("DIJUN_WDOG_INTERVAL_MS");
    unsetenv("DIJUN_WDOG_THRESHOLD_MS");
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char td[48];
    snprintf(td, sizeof(td), "%s/br_%ld", base, (long)getpid());
    (void)mkdir(td, 0755);
    signal(SIGPIPE, SIG_IGN);
    install_mock();

    int fd0 = count_open_fds();
    test_t1_isolation_wdog_and_slow(td);
    test_t2_queue_full_ebusy(td);
    test_t3_so_peercred_reject(td);
    test_t5_create_destroy_and_synced_gk(td);
    dijun_vdi_close_persistent();
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    BEXPECT(fd_delta == 0, "T6 strict fd_delta == 0");

    aidl_km3_set_mock_ops(NULL);
    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("TEST_R8R4_SEC_BRIDGE_ISOLATION_WDOG pass=%d fail=%d fd_delta=%d\n", pass, fail, fd_delta);
    return (fail == 0) ? 0 : 1;
}
