/* SPDX-License-Identifier: Apache-2.0
 * test_r8r6_sec_p01_p118.c - Host 3-mode regression tests for R8-r6:
 *   P0-1:  Server bounded wait on g_km_mu contention for GK GET_EXECUTOR_INFO,
 *          client monotonic backoff retry on -EAGAIN (GK GET_EXECUTOR_INFO only),
 *          bounded Fail-Closed exhaustion, and zero retry on -EBADMSG.
 *   P1-18: ENROLL refuses Fail-Closed when KM offline with existing bio_state.bin
 *          (no overwrite, no gk1_delete/enroll), refuses on fresh dir when KM offline,
 *          rolls back on mid-enroll KM drop; VERIFY/DELETE return -EAGAIN/-EBADMSG
 *          instead of -ENOENT/0; corrupt/truncated bio_state.bin returns -EBADMSG
 *          without clearing/forging, and recovers cleanly once removed.
 *   P2:    KM bridge_map_status covers -EBADMSG/-EPROTO/-EACCES/-EOVERFLOW both in
 *          unit checks and on live wire (never -13 HKS_ERROR_NOT_EXIST); PING_PONG
 *          omits DIJUN_SUBSYS_FP bit when disable_fp=true.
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern int32_t dijun_sec_bridge_map_status_for_test(uint8_t subsys, int32_t rc);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define SEXPECT(cond, msg) do { \
    if (cond) { atomic_fetch_add(&g_pass, 1); } \
    else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[R8R6_SEC_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

#define SCHECK(cond, msg) do { \
    bool _ok = (cond); \
    SEXPECT(_ok, msg); \
    if (!_ok) return; \
} while (0)

static uint64_t mono_ms_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_s(unsigned ms)
{
    uint64_t end = mono_ms_s() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms_s();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)((rem % 1000ULL) * 1000000ULL);
        (void)nanosleep(&ts, NULL);
    }
}

static int count_open_fds_s(void)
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

static int read_file_s(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t tot = 0u;
    while (tot < cap) {
        ssize_t n = read(fd, buf + tot, cap - tot);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    if (out_len) *out_len = tot;
    return 0;
}

static int write_file_s(const char *path, const uint8_t *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return -EIO; }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

/* ---- Controllable KM3 + GK1 mock ---- */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static bool g_km_online = true;
static bool g_km_block_gen = false;
static bool g_km_block_begin = false;
static bool g_km_in_block = false;
static bool g_km_release = false;
static bool g_gk_drop_km_in_verify = false;
static atomic_int g_gk_enroll_cnt = 0;
static atomic_int g_gk_del_cnt = 0;
static const char k_wrap_key[] = "R8R6_TEST_WRAP_KEY_32_BYTES_0001";

struct mk_op_s {
    int32_t purpose;
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[512];
    uint32_t aad_len;
};

static void mock_reset_s(bool km_on)
{
    pthread_mutex_lock(&g_mu);
    g_km_online = km_on;
    g_km_block_gen = false;
    g_km_block_begin = false;
    g_km_in_block = false;
    g_km_release = false;
    g_gk_drop_km_in_verify = false;
    pthread_mutex_unlock(&g_mu);
}

static void mock_set_km_s(bool on)
{
    pthread_mutex_lock(&g_mu);
    g_km_online = on;
    pthread_mutex_unlock(&g_mu);
}

static bool s_km_is_online(void)
{
    pthread_mutex_lock(&g_mu);
    bool v = g_km_online;
    pthread_mutex_unlock(&g_mu);
    return v;
}
static bool s_gk_is_online(void) { return true; }

static int32_t s_km_gen(const struct km3_key_param *p, uint32_t pc,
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
    bool on = g_km_online;
    pthread_mutex_unlock(&g_mu);
    if (!on) return KM3_ERR_OFFLINE;
    memset(out, 0, sizeof(*out));
    out->key_blob = (uint8_t *)malloc(32u);
    if (!out->key_blob) return KM3_ERR_OFFLINE;
    memcpy(out->key_blob, k_wrap_key, 32u);
    out->key_blob_len = 32u;
    out->highest_sec_level = KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT;
    return KM3_OK;
}

static int32_t s_km_begin(int32_t purpose, const uint8_t *kb, uint32_t kbl,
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
    bool on = g_km_online;
    pthread_mutex_unlock(&g_mu);
    if (!on) return KM3_ERR_OFFLINE;
    if (!kb || kbl != 32u || !out_op) return KM3_ERR_INVALID_ARG;
    struct mk_op_s *op = (struct mk_op_s *)calloc(1u, sizeof(*op));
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

static int32_t s_km_uaad(km3_op_t *oh, const uint8_t *aad, uint32_t al, const struct gk1_hw_auth_token *t)
{
    (void)t;
    struct mk_op_s *op = (struct mk_op_s *)oh;
    if (!op || al > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    memcpy(op->aad, aad, al);
    op->aad_len = al;
    return KM3_OK;
}

static int32_t s_km_upd(km3_op_t *oh, const uint8_t *in, uint32_t il,
                        const struct gk1_hw_auth_token *t, uint8_t **ob, uint32_t *ol)
{
    (void)t;
    struct mk_op_s *op = (struct mk_op_s *)oh;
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

static int32_t s_km_fin(km3_op_t *oh, const uint8_t *in, uint32_t il,
                        const uint8_t *sig, uint32_t sl,
                        const struct gk1_hw_auth_token *t, uint8_t **ob, uint32_t *ol)
{
    (void)sig; (void)sl; (void)t;
    struct mk_op_s *op = (struct mk_op_s *)oh;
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

static int32_t s_km_abort(km3_op_t *oh) { free(oh); return KM3_OK; }

static int32_t s_gk_enroll(int32_t uid, const uint8_t *ch, uint32_t chl,
                           const uint8_t *cs, uint32_t csl,
                           const uint8_t *ns, uint32_t nsl,
                           struct gk1_enroll_res *out)
{
    (void)ch; (void)chl; (void)cs; (void)csl;
    atomic_fetch_add(&g_gk_enroll_cnt, 1);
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

static int32_t s_gk_verify(int32_t uid, int64_t challenge,
                           const uint8_t *eh, uint32_t ehl,
                           const uint8_t *ps, uint32_t psl,
                           struct gk1_verify_res *out)
{
    pthread_mutex_lock(&g_mu);
    if (g_gk_drop_km_in_verify) {
        g_gk_drop_km_in_verify = false;
        g_km_online = false;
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

static int32_t s_gk_del(int32_t uid) { (void)uid; atomic_fetch_add(&g_gk_del_cnt, 1); return 0; }

static void install_mock_s(void)
{
    struct aidl_km3_mock_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.km3_is_online = s_km_is_online;
    ops.gk1_is_online = s_gk_is_online;
    ops.km3_generate_key = s_km_gen;
    ops.km3_begin = s_km_begin;
    ops.km3_op_update_aad = s_km_uaad;
    ops.km3_op_update = s_km_upd;
    ops.km3_op_finish = s_km_fin;
    ops.km3_op_abort = s_km_abort;
    ops.gk1_enroll = s_gk_enroll;
    ops.gk1_verify = s_gk_verify;
    ops.gk1_delete_user = s_gk_del;
    aidl_km3_set_mock_ops(&ops);
}

static void *bridge_run_s(void *vp)
{
    (void)dijun_sec_bridge_run((struct dijun_sec_bridge *)vp);
    return NULL;
}

static bool start_br_s(const char *sdir, const char *stdir, bool disable_fp,
                       struct dijun_sec_bridge **out_br, pthread_t *out_th)
{
    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sdir;
    cfg.state_dir = stdir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)geteuid();
    cfg.disable_fp = disable_fp;
    if (dijun_sec_bridge_create(&cfg, out_br) != 0 || !*out_br) return false;
    if (pthread_create(out_th, NULL, bridge_run_s, *out_br) != 0) {
        dijun_sec_bridge_destroy(*out_br);
        *out_br = NULL;
        return false;
    }
    return true;
}

static void stop_br_s(struct dijun_sec_bridge *br, pthread_t th)
{
    dijun_vdi_close_persistent();
    dijun_sec_bridge_request_stop(br);
    pthread_join(th, NULL);
    dijun_sec_bridge_destroy(br);
}

static int32_t do_enroll_s(const char *pin, uint64_t *out_tid)
{
    struct dijun_gk_enroll_req er;
    memset(&er, 0, sizeof(er));
    er.schedule_id = 1001ULL;
    er.auth_sub_type = 10000ULL;
    er.user_id = 100u;
    er.pin_len = (uint32_t)strlen(pin);
    er.pin_digits = er.pin_len;
    memcpy(er.pin_data, pin, er.pin_len);
    struct dijun_gk_enroll_resp resp;
    uint32_t rlen = 0u;
    int32_t rc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_ENROLL,
                               &er, sizeof(er), (uint8_t *)&resp, sizeof(resp), &rlen, NULL, NULL);
    if (rc == 0 && out_tid) *out_tid = resp.template_id;
    return rc;
}

static uint32_t pack_km_gen_s(uint8_t *dst, size_t cap, const char *alias)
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
    wh.aux_u32 = 512u; wh.blob_lens[0] = al; wh.blob_lens[1] = ps_sz; wh.present_mask = 0x3u;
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

struct km_hold_arg { const char *alias; int32_t rc; };
static void *km_hold_thr(void *vp)
{
    struct km_hold_arg *a = (struct km_hold_arg *)vp;
    uint8_t req[512], resp[1024];
    uint32_t rl = pack_km_gen_s(req, sizeof(req), a->alias);
    uint32_t ol = 0u;
    a->rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_GENERATE_KEY,
                          req, rl, resp, sizeof(resp), &ol, NULL, NULL);
    return NULL;
}

static void *delayed_release_km_thr(void *vp)
{
    unsigned ms = *(unsigned *)vp;
    sleep_ms_s(ms);
    pthread_mutex_lock(&g_mu);
    g_km_release = true;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

static void *delayed_online_km_thr(void *vp)
{
    unsigned ms = *(unsigned *)vp;
    sleep_ms_s(ms);
    mock_set_km_s(true);
    return NULL;
}

static void test_p01_and_p118(const char *base)
{
    char sdir[64], stdir[64], bpath[96];
    snprintf(sdir, sizeof(sdir), "%s/ps", base);
    snprintf(stdir, sizeof(stdir), "%s/pd", base);
    snprintf(bpath, sizeof(bpath), "%s/bio_state.bin", stdir);

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "4000", 1);
    setenv("DIJUN_WDOG_INTERVAL_MS", "5000", 1);
    setenv("DIJUN_WDOG_THRESHOLD_MS", "10000", 1);

    /* Phase 1: enroll and capture persisted GK pubkey + raw bio_state.bin bytes */
    mock_reset_s(true);
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "600", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "0", 1);
    struct dijun_sec_bridge *br = NULL;
    pthread_t bth;
    SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p01: start phase1");
    uint64_t tid = 0ULL;
    SCHECK(do_enroll_s("123456", &tid) == 0 && tid != 0ULL, "p01: enroll phase1");
    struct dijun_gk_prop_resp ref_pk;
    uint32_t gl = 0u;
    SCHECK(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                         NULL, 0u, (uint8_t *)&ref_pk, sizeof(ref_pk), &gl, NULL, NULL) == 0,
           "p01: get ref pubkey");
    stop_br_s(br, bth);

    uint8_t ref_bin[8192];
    size_t ref_len = 0u;
    SCHECK(read_file_s(bpath, ref_bin, sizeof(ref_bin), &ref_len) == 0 && ref_len > 32u,
           "p01: read ref bio_state.bin");

    /* P0-1a: server bounded wait (600ms) handles 150ms g_km_mu contention on single RPC */
    mock_reset_s(false);
    SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p01a: start offline");
    pthread_mutex_lock(&g_mu);
    g_km_block_begin = true; g_km_block_gen = true;
    pthread_mutex_unlock(&g_mu);
    mock_set_km_s(true);
    struct km_hold_arg ha = { "r6_hold", -999 };
    pthread_t kth, rth;
    SCHECK(pthread_create(&kth, NULL, km_hold_thr, &ha) == 0, "p01a: spawn km holder");
    for (int i = 0; i < 300; ++i) {
        pthread_mutex_lock(&g_mu);
        bool inb = g_km_in_block;
        pthread_mutex_unlock(&g_mu);
        if (inb) break;
        sleep_ms_s(5u);
    }
    unsigned rel_ms = 150u;
    SCHECK(pthread_create(&rth, NULL, delayed_release_km_thr, &rel_ms) == 0, "p01a: spawn releaser");
    struct dijun_gk_prop_resp got;
    gl = 0u;
    uint64_t t0 = mono_ms_s();
    int32_t rc_a = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                 NULL, 0u, (uint8_t *)&got, sizeof(got), &gl, NULL, NULL);
    uint64_t dt_a = mono_ms_s() - t0;
    pthread_join(rth, NULL);
    pthread_join(kth, NULL);
    SEXPECT(rc_a == 0 && memcmp(got.executor_pub_key, ref_pk.executor_pub_key, 32u) == 0 &&
            dt_a >= 100ULL && dt_a < 1500ULL,
            "p01a: server bounded wait succeeded after 150ms g_km_mu hold with exact pubkey");
    stop_br_s(br, bth);

    /* P0-1b: client backoff retry (1500ms) handles 220ms KM offline */
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "0", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "1500", 1);
    mock_reset_s(false);
    SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p01b: start offline");
    unsigned on_ms = 220u;
    pthread_t oth;
    SCHECK(pthread_create(&oth, NULL, delayed_online_km_thr, &on_ms) == 0, "p01b: spawn onliner");
    gl = 0u;
    t0 = mono_ms_s();
    int32_t rc_b = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                 NULL, 0u, (uint8_t *)&got, sizeof(got), &gl, NULL, NULL);
    uint64_t dt_b = mono_ms_s() - t0;
    pthread_join(oth, NULL);
    SEXPECT(rc_b == 0 && memcmp(got.executor_pub_key, ref_pk.executor_pub_key, 32u) == 0 &&
            dt_b >= 180ULL && dt_b < 2000ULL,
            "p01b: client backoff succeeded after 220ms KM offline with exact pubkey");
    stop_br_s(br, bth);

    /* P0-1c + P1-18a: bounded Fail-Closed exhaustion & ENROLL/VERIFY/DELETE offline */
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "0", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "300", 1);
    mock_reset_s(false);
    SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p01c: start offline");
    gl = 77u;
    t0 = mono_ms_s();
    int32_t rc_c = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                 NULL, 0u, (uint8_t *)&got, sizeof(got), &gl, NULL, NULL);
    uint64_t dt_c = mono_ms_s() - t0;
    SEXPECT(rc_c == -EAGAIN && gl == 0u && dt_c >= 220ULL && dt_c <= 1000ULL,
            "p01c: client backoff exhausted with -EAGAIN in bounded window");

    int ec0 = atomic_load(&g_gk_enroll_cnt);
    int dc0 = atomic_load(&g_gk_del_cnt);
    SEXPECT(do_enroll_s("999999", NULL) == -EAGAIN, "p118a: ENROLL offline with disk state -> -EAGAIN");
    SEXPECT(atomic_load(&g_gk_enroll_cnt) == ec0 && atomic_load(&g_gk_del_cnt) == dc0,
            "p118a: ENROLL offline did not invoke gk1_enroll/gk1_delete_user");
    uint8_t cur_bin[8192];
    size_t cur_len = 0u;
    SEXPECT(read_file_s(bpath, cur_bin, sizeof(cur_bin), &cur_len) == 0 &&
            cur_len == ref_len && memcmp(cur_bin, ref_bin, ref_len) == 0,
            "p118a: bio_state.bin bytes untouched after refused ENROLL");

    struct dijun_gk_verify_req vr;
    memset(&vr, 0, sizeof(vr));
    vr.schedule_id = 2001ULL; vr.template_id = tid; vr.pin_len = 6u; memcpy(vr.pin_data, "123456", 6u);
    struct dijun_gk_verify_resp vresp;
    uint32_t vl = 0u;
    SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_VERIFY,
                          &vr, sizeof(vr), (uint8_t *)&vresp, sizeof(vresp), &vl, NULL, NULL) == -EAGAIN,
            "p118a: VERIFY offline returns -EAGAIN (not -ENOENT)");
    struct dijun_gk_prop_req dreq = { tid };
    SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_DELETE,
                          &dreq, sizeof(dreq), NULL, 0u, &vl, NULL, NULL) == -EAGAIN,
            "p118a: DELETE offline returns -EAGAIN (not 0)");

    /* Bring KM online -> original PIN 123456 still verifies */
    mock_set_km_s(true);
    SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_VERIFY,
                          &vr, sizeof(vr), (uint8_t *)&vresp, sizeof(vresp), &vl, NULL, NULL) == 0 &&
            vresp.verify_result == 0,
            "p118a: original PIN verifies after KM returns online");
    stop_br_s(br, bth);

    /* P0-1c (part 2) + P1-18c: corrupt ciphertext, 0B, 8B truncated, 64B bad magic */
    uint8_t bad_ct[8192];
    memcpy(bad_ct, ref_bin, ref_len);
    bad_ct[ref_len - 1u] ^= 0xFFu;
    uint8_t bad_trunc[8] = { 'D', 'J', 'B', 'S', 2, 0, 0, 0 };
    uint8_t bad_magic[64];
    memset(bad_magic, 0xCC, sizeof(bad_magic));
    const struct { const char *tag; const uint8_t *data; size_t len; } cases[] = {
        { "gcm_tag_flip", bad_ct, ref_len },
        { "zero_byte", bad_trunc, 0u },
        { "trunc_8b", bad_trunc, 8u },
        { "bad_magic_64b", bad_magic, 64u },
    };
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "500", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "500", 1);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        SCHECK(write_file_s(bpath, cases[i].data, cases[i].len) == 0, cases[i].tag);
        mock_reset_s(true);
        SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p118c: start");
        t0 = mono_ms_s();
        gl = 0u;
        int32_t rc_e = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                     NULL, 0u, (uint8_t *)&got, sizeof(got), &gl, NULL, NULL);
        uint64_t dt_e = mono_ms_s() - t0;
        SEXPECT(rc_e == -EBADMSG && dt_e < 200ULL, "p118c: GET_EXECUTOR_INFO returns -EBADMSG without retry");
        SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                              &dreq, sizeof(dreq), (uint8_t *)&got, sizeof(got), &gl, NULL, NULL) == -EBADMSG,
                "p118c: GET_PROPERTY returns -EBADMSG");
        SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_VERIFY,
                              &vr, sizeof(vr), (uint8_t *)&vresp, sizeof(vresp), &vl, NULL, NULL) == -EBADMSG,
                "p118c: VERIFY returns -EBADMSG");
        SEXPECT(do_enroll_s("222222", NULL) == -EBADMSG, "p118c: ENROLL returns -EBADMSG");
        SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_DELETE,
                              &dreq, sizeof(dreq), NULL, 0u, &vl, NULL, NULL) == -EBADMSG,
                "p118c: DELETE returns -EBADMSG");
        struct stat st;
        SEXPECT(lstat(bpath, &st) == 0 && (size_t)st.st_size == cases[i].len,
                "p118c: corrupt bio_state.bin preserved (not wiped)");
        stop_br_s(br, bth);
    }

    /* Removing corrupt file allows clean recovery */
    SEXPECT(unlink(bpath) == 0, "p118c: unlink corrupt bio_state.bin");
    mock_reset_s(true);
    SCHECK(start_br_s(sdir, stdir, false, &br, &bth), "p118c: start after unlink");
    gl = 0u;
    SEXPECT(dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                          NULL, 0u, (uint8_t *)&got, sizeof(got), &gl, NULL, NULL) == 0,
            "p118c: clean recovery after removing corrupt file");
    stop_br_s(br, bth);

    /* P1-18b: fresh empty dir with KM offline refuses ENROLL, and mid-enroll KM drop rolls back */
    char fsdir[64], fstdir[64], fbpath[96];
    snprintf(fsdir, sizeof(fsdir), "%s/fs", base);
    snprintf(fstdir, sizeof(fstdir), "%s/fd", base);
    snprintf(fbpath, sizeof(fbpath), "%s/bio_state.bin", fstdir);
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", fsdir, 1);
    setenv("DIJUN_BIO_LOAD_WAIT_MS", "0", 1);
    setenv("DIJUN_VDI_GK_EXEC_RETRY_MS", "0", 1);

    mock_reset_s(false);
    SCHECK(start_br_s(fsdir, fstdir, false, &br, &bth), "p118b: start fresh offline");
    SEXPECT(do_enroll_s("111111", NULL) == -EAGAIN, "p118b: fresh ENROLL offline -> -EAGAIN");
    struct stat fst;
    SEXPECT(lstat(fbpath, &fst) != 0 && errno == ENOENT, "p118b: bio_state.bin not created offline");
    stop_br_s(br, bth);

    mock_reset_s(true);
    pthread_mutex_lock(&g_mu);
    g_gk_drop_km_in_verify = true;
    pthread_mutex_unlock(&g_mu);
    SCHECK(start_br_s(fsdir, fstdir, false, &br, &bth), "p118b: start mid-drop");
    SEXPECT(do_enroll_s("333333", NULL) == -EAGAIN, "p118b: mid-enroll KM drop -> -EAGAIN");
    mock_set_km_s(true);
    struct dijun_gk_prop_req pq0 = { 0ULL };
    gl = 0u;
    int32_t prc = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_PROPERTY,
                                &pq0, sizeof(pq0), (uint8_t *)&got, sizeof(got), &gl, NULL, NULL);
    SEXPECT(prc == 0 && got.credential_length == 0u, "p118b: mid-enroll failure rolled back g_pin_rec");
    uint64_t tid2 = 0ULL;
    SEXPECT(do_enroll_s("444444", &tid2) == 0 && tid2 != 0ULL, "p118b: subsequent ENROLL succeeds once KM online");
    stop_br_s(br, bth);
}

static void test_p2_wire_status_and_ping_mask(const char *base)
{
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EBADMSG) == HKS_ERROR_INVALID_ARGUMENT,
            "p2: KM -EBADMSG -> -3");
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EPROTO) == HKS_ERROR_COMMUNICATION_FAILURE,
            "p2: KM -EPROTO -> -9");
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EACCES) == HKS_ERROR_NO_PERMISSION,
            "p2: KM -EACCES -> -5 (not -13)");
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_KM, -EOVERFLOW) == HKS_ERROR_BUFFER_TOO_SMALL,
            "p2: KM -EOVERFLOW -> -7");
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_GK, -EACCES) == -EACCES,
            "p2: GK -EACCES unchanged");
    SEXPECT(dijun_sec_bridge_map_status_for_test(DIJUN_SUBSYS_FP, -EPROTO) == -EPROTO,
            "p2: FP -EPROTO unchanged");

    for (int no_fp = 0; no_fp < 2; ++no_fp) {
        char sdir[64], stdir[64];
        snprintf(sdir, sizeof(sdir), "%s/ws%d", base, no_fp);
        snprintf(stdir, sizeof(stdir), "%s/wd%d", base, no_fp);
        setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
        mock_reset_s(true);
        struct dijun_sec_bridge *br = NULL;
        pthread_t bth;
        SCHECK(start_br_s(sdir, stdir, no_fp != 0, &br, &bth), "p2: start bridge");

        /* PING_PONG stage_mask */
        int pfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
        SCHECK(pfd >= 0, "p2: connect ping");
        SCHECK(dijun_vdi_send(pfd, DIJUN_SUBSYS_KM, DIJUN_MSG_PING_PONG, 0u, 1u, NULL, 0u) == 0, "p2: send ping");
        struct dijun_sc_hdr rh;
        struct dijun_ping_resp pr;
        memset(&pr, 0, sizeof(pr));
        SCHECK(dijun_vdi_recv(pfd, &rh, (uint8_t *)&pr, sizeof(pr), 1000) == 0, "p2: recv ping");
        bool has_fp = (pr.stage_mask & (1u << DIJUN_SUBSYS_FP)) != 0u;
        SEXPECT(no_fp ? !has_fp : has_fp,
                no_fp ? "p2: PING_PONG omits FP bit with disable_fp=true"
                      : "p2: PING_PONG sets FP bit with disable_fp=false");
        close(pfd);

        if (no_fp == 0) {
            /* Live truncated frame -> -3 */
            int fd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
            uint8_t short_f[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            SCHECK(fd >= 0 && send(fd, short_f, sizeof(short_f), 0) == 8, "p2: send trunc");
            SEXPECT(dijun_vdi_recv(fd, &rh, NULL, 0u, 1000) == 0 && rh.status == HKS_ERROR_INVALID_ARGUMENT,
                    "p2: live KM truncated frame -> -3");
            close(fd);

            /* Live bad magic -> -9 */
            fd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
            struct dijun_sc_hdr bh;
            memset(&bh, 0, sizeof(bh));
            bh.magic = 0xDEADBEEFu; bh.version = DIJUN_SC_VERSION; bh.subsys = DIJUN_SUBSYS_KM;
            SCHECK(fd >= 0 && send(fd, &bh, sizeof(bh), 0) == (ssize_t)sizeof(bh), "p2: send bad magic");
            SEXPECT(dijun_vdi_recv(fd, &rh, NULL, 0u, 1000) == 0 && rh.status == HKS_ERROR_COMMUNICATION_FAILURE,
                    "p2: live KM bad magic -> -9");
            close(fd);

            /* Live cross-subsystem -> -5 (not -13 HKS_ERROR_NOT_EXIST) */
            fd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
            memset(&bh, 0, sizeof(bh));
            bh.magic = DIJUN_SC_MAGIC; bh.version = DIJUN_SC_VERSION;
            bh.subsys = DIJUN_SUBSYS_GK; bh.msg_type = DIJUN_MSG_REQ;
            SCHECK(fd >= 0 && send(fd, &bh, sizeof(bh), 0) == (ssize_t)sizeof(bh), "p2: send xsub");
            SEXPECT(dijun_vdi_recv(fd, &rh, NULL, 0u, 1000) == 0 && rh.status == HKS_ERROR_NO_PERMISSION,
                    "p2: live KM cross-subsys -> -5 (not -13)");
            close(fd);
        }
        stop_br_s(br, bth);
    }
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : ".";
    signal(SIGPIPE, SIG_IGN);
    install_mock_s();
    int fd0 = count_open_fds_s();

    test_p01_and_p118(base);
    test_p2_wire_status_and_ping_mask(base);

    dijun_vdi_close_persistent();
    aidl_km3_set_mock_ops(NULL);
    unsetenv("DIJUN_BIO_LOAD_WAIT_MS");
    unsetenv("DIJUN_VDI_GK_EXEC_RETRY_MS");
    unsetenv("DIJUN_SC_SOCK_DIR_OVERRIDE");

    int fd1 = count_open_fds_s();
    int fd_delta = fd1 - fd0;
    SEXPECT(fd_delta == 0, "fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("TEST_R8R6_SEC_P01_P118 pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
