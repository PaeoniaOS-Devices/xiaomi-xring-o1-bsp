/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r4_b2_pin_tid_selfheal.c - 5-Mode Host Security & Regression Suite for #558:
 * Hardware-gk1_verify()-gated single-slot PIN template_id self-heal in bionic_hal_adapter.c.
 *
 * Scenarios verified (Normal / ASan+UBSan+LSan / TSan / Clang+GCC FORTIFY_SOURCE=3):
 *   T1: Correct PIN (including donor .115/.130 96B [Scrypt64||SHA256]) targeting historical
 *       T1 < g_pin_rec.template_id (T2) -> invokes real hardware gk1_verify(), heals
 *       g_pin_rec.template_id = T1, re-seals bio_state.bin under hardware KeyMint V3,
 *       returns out.template_id == T1 + valid 69B auth_token + diag det="match_tid_healed".
 *       Cold reload from bio_state.bin persists T1 permanently and rejects T2 (> T1).
 *   T2: Wrong PIN targeting historical T1 -> decrements remain_attempts 4..0, arms 30s
 *       lockout, saves lockout state, NEVER modifies g_pin_rec.template_id (stays T2).
 *   T3: Lockout gate enforcement -> while locked, even CORRECT PIN targeting T1 is rejected
 *       with verify_result == 3 (LOCKED) without invoking gk1_verify() and without healing.
 *       After 30s monotonic cooldown, CORRECT PIN targeting T1 succeeds and heals to T1.
 *   T4: Adversarial Fail-Closed rejections -> illegal prefix (FP/random), sub-ID 0
 *       (0x50494E0000000000), future ID (> current), secondary uid (101), missing hardware
 *       auth_token (has_auth_token=false) ALL fail closed without healing; GK1_STATUS_REENROLL
 *       with valid auth_token re-enrolls handle AND heals template_id cleanly.
 *   T5: 4-thread TSan concurrency stress + strict fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"
#include "bionic_hal_adapter.h"
#include "crypto_dyn.h"
#include "dijun_sec_fp_proto.h"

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

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_chk_mu = PTHREAD_MUTEX_INITIALIZER;

static void chk_impl(int cond, int line, const char *msg)
{
    pthread_mutex_lock(&g_chk_mu);
    if (!cond) {
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, line, msg);
        g_fail++;
    } else {
        g_pass++;
    }
    pthread_mutex_unlock(&g_chk_mu);
}

#define CHK(cond, msg) chk_impl((cond) ? 1 : 0, __LINE__, (msg))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

/* ---- Thread-safe Hardware KeyMint V3 + Gatekeeper V1 Mock TEE ---- */
struct mock_km3_op {
    int32_t  purpose;
    uint8_t  key[32];
    uint8_t  nonce[12];
    uint8_t  aad[256];
    uint32_t aad_len;
    uint8_t  buf[8192];
    uint32_t buf_len;
};

static pthread_mutex_t g_tee_mu = PTHREAD_MUTEX_INITIALIZER;
static const uint8_t kTeeKek[32] = {
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,
    0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x10,0x32,0x54,0x76,0x98,0xBA,0xDC,0xFE,0x90
};

static uint32_t g_gk_verify_calls = 0u;
static bool     g_gk_force_no_token = false;
static bool     g_gk_force_reenroll = false;
static bool     g_gk_force_throttle = false;
static bool     g_km3_fail_encrypt = false;

static bool m_km3_online(void) { return true; }
static bool m_gk1_online(void) { return true; }

static int32_t m_km3_gen_key(const struct km3_key_param *p, uint32_t pc,
                             const uint8_t *ab, uint32_t abl,
                             const struct km3_key_param *ap, uint32_t apc,
                             const uint8_t *is, uint32_t isl,
                             struct km3_key_result *out)
{
    (void)p; (void)pc; (void)ab; (void)abl; (void)ap; (void)apc; (void)is; (void)isl;
    memset(out, 0, sizeof(*out));
    uint8_t raw[32];
    if (RAND_bytes(raw, sizeof(raw)) != 1) return KM3_ERR_OFFLINE;
    uint8_t *blob = (uint8_t *)malloc(36u);
    if (!blob) return KM3_ERR_OFFLINE;
    memcpy(blob, "KM3T", 4u);
    for (int i = 0; i < 32; i++) blob[4 + i] = (uint8_t)(raw[i] ^ kTeeKek[i]);
    out->key_blob = blob;
    out->key_blob_len = 36u;
    return KM3_OK;
}

static int32_t m_km3_begin(int32_t purpose, const uint8_t *kb, uint32_t kbl,
                           const struct km3_key_param *params, uint32_t pcnt,
                           const struct gk1_hw_auth_token *tok, km3_op_t **out_op,
                           int64_t *out_ch, uint8_t *out_nonce, uint32_t *out_nlen)
{
    (void)tok;
    pthread_mutex_lock(&g_tee_mu);
    bool fail_enc = g_km3_fail_encrypt;
    pthread_mutex_unlock(&g_tee_mu);
    if (purpose == KM3_PURPOSE_ENCRYPT && fail_enc) return KM3_ERR_OFFLINE;
    if (!kb || kbl != 36u || memcmp(kb, "KM3T", 4u) != 0) return KM3_ERR_INVALID_ARG;
    struct mock_km3_op *op = (struct mock_km3_op *)calloc(1u, sizeof(*op));
    if (!op) return KM3_ERR_OFFLINE;
    op->purpose = purpose;
    for (int i = 0; i < 32; i++) op->key[i] = (uint8_t)(kb[4 + i] ^ kTeeKek[i]);
    bool has_nonce = false;
    for (uint32_t i = 0u; i < pcnt; i++) {
        if (params[i].tag == KM3_TAG_NONCE && params[i].blob_len == 12u) {
            memcpy(op->nonce, params[i].blob, 12u);
            has_nonce = true;
        }
    }
    if (!has_nonce) {
        if (RAND_bytes(op->nonce, 12) != 1) { free(op); return KM3_ERR_OFFLINE; }
    }
    if (out_nonce && out_nlen) {
        memcpy(out_nonce, op->nonce, 12u);
        *out_nlen = 12u;
    }
    if (out_ch) *out_ch = 0;
    *out_op = (km3_op_t *)op;
    return KM3_OK;
}

static int32_t m_km3_aad(km3_op_t *op_h, const uint8_t *aad, uint32_t len, const struct gk1_hw_auth_token *tok)
{
    (void)tok;
    struct mock_km3_op *op = (struct mock_km3_op *)op_h;
    if (!op || len > sizeof(op->aad)) return KM3_ERR_INVALID_ARG;
    memcpy(op->aad, aad, len);
    op->aad_len = len;
    return KM3_OK;
}

static int32_t m_km3_update(km3_op_t *op_h, const uint8_t *in, uint32_t ilen,
                            const struct gk1_hw_auth_token *tok, uint8_t **ob, uint32_t *ol)
{
    (void)tok;
    struct mock_km3_op *op = (struct mock_km3_op *)op_h;
    if (!op || op->buf_len + ilen > sizeof(op->buf)) return KM3_ERR_INVALID_ARG;
    if (in && ilen > 0u) {
        memcpy(op->buf + op->buf_len, in, ilen);
        op->buf_len += ilen;
    }
    if (ob) *ob = NULL;
    if (ol) *ol = 0u;
    return KM3_OK;
}

static int32_t m_km3_finish(km3_op_t *op_h, const uint8_t *in, uint32_t ilen,
                            const uint8_t *sig, uint32_t slen,
                            const struct gk1_hw_auth_token *tok, uint8_t **ob, uint32_t *ol)
{
    (void)sig; (void)slen; (void)tok;
    struct mock_km3_op *op = (struct mock_km3_op *)op_h;
    if (!op) return KM3_ERR_INVALID_ARG;
    if (in && ilen > 0u) {
        if (op->buf_len + ilen > sizeof(op->buf)) { free(op); return KM3_ERR_INVALID_ARG; }
        memcpy(op->buf + op->buf_len, in, ilen);
        op->buf_len += ilen;
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int32_t rc = KM3_ERR_VERIFICATION;
    if (!c) { free(op); return KM3_ERR_OFFLINE; }
    if (op->purpose == KM3_PURPOSE_ENCRYPT) {
        uint8_t *out = (uint8_t *)malloc(op->buf_len + 16u);
        int l1 = 0, l2 = 0;
        if (out &&
            EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_EncryptInit_ex(c, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0u || EVP_EncryptUpdate(c, NULL, &l1, op->aad, (int)op->aad_len) == 1) &&
            EVP_EncryptUpdate(c, out, &l1, op->buf, (int)op->buf_len) == 1 &&
            EVP_EncryptFinal_ex(c, out + l1, &l2) == 1 &&
            EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + l1 + l2) == 1) {
            *ob = out;
            *ol = (uint32_t)(l1 + l2 + 16);
            rc = KM3_OK;
        } else {
            free(out);
        }
    } else if (op->purpose == KM3_PURPOSE_DECRYPT && op->buf_len >= 16u) {
        uint32_t clen = op->buf_len - 16u;
        uint8_t *out = (uint8_t *)malloc(clen + 1u);
        int l1 = 0, l2 = 0;
        if (out &&
            EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
            EVP_DecryptInit_ex(c, NULL, NULL, op->key, op->nonce) == 1 &&
            (op->aad_len == 0u || EVP_DecryptUpdate(c, NULL, &l1, op->aad, (int)op->aad_len) == 1) &&
            EVP_DecryptUpdate(c, out, &l1, op->buf, (int)clen) == 1 &&
            EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, op->buf + clen) == 1 &&
            EVP_DecryptFinal_ex(c, out + l1, &l2) == 1) {
            *ob = out;
            *ol = (uint32_t)(l1 + l2);
            rc = KM3_OK;
        } else {
            free(out);
        }
    }
    EVP_CIPHER_CTX_free(c);
    free(op);
    return rc;
}

static int32_t m_km3_abort(km3_op_t *op_h) { free(op_h); return KM3_OK; }

static int32_t m_gk1_enroll(int32_t uid, const uint8_t *ch, uint32_t chl,
                            const uint8_t *cs, uint32_t csl,
                            const uint8_t *ns, uint32_t nsl,
                            struct gk1_enroll_res *out)
{
    (void)ch; (void)chl; (void)cs; (void)csl;
    if (!ns || nsl == 0u || nsl > 64u) return -EINVAL;
    memset(out, 0, sizeof(*out));
    /* Handle layout: "GKH1" (4B) + uid (4B) + nsl (4B) + secret[nsl] */
    uint32_t hlen = 12u + nsl;
    uint8_t *h = (uint8_t *)malloc(hlen);
    if (!h) return -ENOMEM;
    memcpy(h, "GKH1", 4u);
    memcpy(h + 4u, &uid, 4u);
    memcpy(h + 8u, &nsl, 4u);
    memcpy(h + 12u, ns, nsl);
    out->status_code = GK1_STATUS_OK;
    out->secure_user_id = 0x1122334455660000LL | (int64_t)(uint32_t)uid;
    out->handle = h;
    out->handle_len = hlen;
    return 0;
}

static int32_t m_gk1_verify(int32_t uid, int64_t challenge,
                            const uint8_t *eh, uint32_t ehl,
                            const uint8_t *ps, uint32_t psl,
                            struct gk1_verify_res *out)
{
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_tee_mu);
    g_gk_verify_calls++;
    bool no_tok = g_gk_force_no_token;
    bool reenroll = g_gk_force_reenroll;
    bool throttle = g_gk_force_throttle;
    pthread_mutex_unlock(&g_tee_mu);

    if (throttle) {
        out->status_code = GK1_ERR_RETRY_TIMEOUT;
        out->timeout_ms = 30000;
        return 0;
    }

    if (!eh || ehl < 12u || memcmp(eh, "GKH1", 4u) != 0) {
        out->status_code = GK1_ERR_GENERAL_FAILURE;
        return 0;
    }
    int32_t h_uid = 0;
    uint32_t h_len = 0u;
    memcpy(&h_uid, eh + 4u, 4u);
    memcpy(&h_len, eh + 8u, 4u);
    if (h_uid != uid || 12u + h_len != ehl || h_len != psl || memcmp(eh + 12u, ps, psl) != 0) {
        out->status_code = GK1_ERR_GENERAL_FAILURE;
        return 0;
    }
    out->status_code = reenroll ? GK1_STATUS_REENROLL : GK1_STATUS_OK;
    if (!no_tok) {
        out->has_auth_token = true;
        out->auth_token.challenge = challenge;
        out->auth_token.user_id = 0x1122334455660000LL | (int64_t)(uint32_t)uid;
        out->auth_token.authenticator_id = 0xABCD0001LL;
        out->auth_token.authenticator_type = 1;
        out->auth_token.timestamp_ms = 12345678LL;
        memset(out->auth_token.mac, 0x7E, sizeof(out->auth_token.mac));
    }
    return 0;
}

static int32_t m_gk1_delete_user(int32_t uid) { (void)uid; return 0; }

static int32_t do_enroll(uint32_t uid, const uint8_t *secret, uint32_t slen, uint64_t *out_tid)
{
    struct dijun_gk_enroll_req er;
    memset(&er, 0, sizeof(er));
    er.schedule_id = 1001ULL;
    er.auth_sub_type = 10000ULL;
    er.user_id = uid;
    er.pin_len = slen;
    er.pin_digits = 6u;
    memcpy(er.pin_data, secret, slen);
    uint64_t ch = 0xCAFEBABE12345678ULL;
    memcpy(er.challenge, &ch, sizeof(ch));

    struct dijun_gk_enroll_resp resp;
    memset(&resp, 0, sizeof(resp));
    uint32_t rlen = 0u;
    int32_t rc = dijun_gk_dispatch(DIJUN_UID_PIN_AUTH_HOST, DIJUN_GK_OP_ENROLL,
                                   (const uint8_t *)&er, (uint32_t)sizeof(er),
                                   (uint8_t *)&resp, (uint32_t)sizeof(resp), &rlen);
    if (rc == 0 && out_tid) *out_tid = resp.template_id;
    return rc;
}

static int32_t do_verify(uint64_t tid, const uint8_t *secret, uint32_t slen,
                         struct dijun_gk_verify_resp *out_resp)
{
    struct dijun_gk_verify_req vr;
    memset(&vr, 0, sizeof(vr));
    vr.schedule_id = 2002ULL;
    vr.template_id = tid;
    vr.pin_len = slen;
    memcpy(vr.pin_data, secret, slen);
    vr.challenge = 0x1122334455667788ULL;
    memset(out_resp, 0, sizeof(*out_resp));
    uint32_t rlen = 0u;
    return dijun_gk_dispatch(DIJUN_UID_PIN_AUTH_HOST, DIJUN_GK_OP_VERIFY,
                             (const uint8_t *)&vr, (uint32_t)sizeof(vr),
                             (uint8_t *)out_resp, (uint32_t)sizeof(*out_resp), &rlen);
}

static void clean_dir_files(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    char p[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(dir);
}

static int file_has_text(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 2 * 1024 * 1024) { fclose(f); return 0; }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return 0; }
    size_t n = fread(buf, 1u, (size_t)sz, f);
    buf[n] = '\0';
    fclose(f);
    int hit = (strstr(buf, needle) != NULL);
    free(buf);
    return hit;
}

struct conc_arg {
    uint64_t hist_tid;
    uint64_t bad_tid;
    const uint8_t *pin96;
};

static void *conc_worker(void *arg)
{
    struct conc_arg *ca = (struct conc_arg *)arg;
    for (int i = 0; i < 20; i++) {
        struct dijun_gk_verify_resp r;
        int32_t rc_bad = do_verify(ca->bad_tid, ca->pin96, 96u, &r);
        CHK(rc_bad == -ENOENT, "T5 concurrent bad prefix rejected");
        int32_t rc_ok = do_verify(ca->hist_tid, ca->pin96, 96u, &r);
        CHK(rc_ok == 0 && r.verify_result == 0 && r.template_id == ca->hist_tid,
            "T5 concurrent verify/heal succeeds cleanly");
    }
    return NULL;
}

int main(void)
{
    int fd0 = count_open_fds();

    const char *tmpd = getenv("TMPDIR");
    if (!tmpd || tmpd[0] == '\0') tmpd = ".";
    char state_dir[256];
    snprintf(state_dir, sizeof(state_dir), "%s/pin_heal_r4b2_%ld", tmpd, (long)getpid());
    mkdir(state_dir, 0700);

    static const struct aidl_km3_mock_ops mocks = {
        .km3_is_online = m_km3_online,
        .gk1_is_online = m_gk1_online,
        .km3_generate_key = m_km3_gen_key,
        .km3_begin = m_km3_begin,
        .km3_op_update_aad = m_km3_aad,
        .km3_op_update = m_km3_update,
        .km3_op_finish = m_km3_finish,
        .km3_op_abort = m_km3_abort,
        .gk1_enroll = m_gk1_enroll,
        .gk1_verify = m_gk1_verify,
        .gk1_delete_user = m_gk1_delete_user,
    };
    aidl_km3_set_mock_ops(&mocks);

    /* Synthetic non-PII 96B [Scrypt64 || SHA256] PIN vectors (NOT any real user PIN!) */
    uint8_t good_pin96[96];
    uint8_t bad_pin96[96];
    for (int i = 0; i < 96; i++) {
        good_pin96[i] = (uint8_t)(0xA0u ^ (uint8_t)i);
        bad_pin96[i]  = (uint8_t)(0x55u ^ (uint8_t)i);
    }

    CHK(dijun_crypto_global_init(state_dir, true) == 0, "crypto init");
    CHK(dijun_hal_global_init(state_dir, NULL) == 0, "hal init");
    dijun_hal_test_reset_clock();

    /* Enroll T1 (.115) then re-enroll T2 (.130 S3.7) with same PIN secret */
    uint64_t tid1 = 0ULL, tid2 = 0ULL;
    CHK(do_enroll(100u, good_pin96, 96u, &tid1) == 0 && tid1 == 0x50494E0000000001ULL,
        "T1 enroll tid1 (.115)");
    CHK(do_enroll(100u, good_pin96, 96u, &tid2) == 0 && tid2 == 0x50494E0000000002ULL,
        "T1 re-enroll tid2 (.130 S3.7)");

    /* T2: Wrong PIN targeting historical tid1 decrements attempts, arms lockout, NEVER mutates tid2 */
    struct dijun_gk_verify_resp vr;
    for (int attempt = 1; attempt <= 5; attempt++) {
        int32_t rc = do_verify(tid1, bad_pin96, 96u, &vr);
        CHK(rc == 0, "T2 wrong PIN returns structured verify_resp");
        CHK(vr.template_id == tid2, "T2 wrong PIN MUST NOT change template_id from tid2");
        if (attempt < 5) {
            CHK(vr.verify_result == 1 && vr.remain_attempts == (5 - attempt), "T2 wrong PIN decrements remain_attempts");
        } else {
            CHK(vr.verify_result == 3 && vr.remain_attempts == 0 && vr.lockout_duration_ms == 30000,
                "T2 5th wrong PIN arms 30s lockout");
        }
    }

    /* T3: While locked, even CORRECT PIN on historical tid1 is rejected WITHOUT calling gk1_verify() */
    pthread_mutex_lock(&g_tee_mu);
    uint32_t calls_before_lock = g_gk_verify_calls;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == 0 && vr.verify_result == 3 && vr.template_id == tid2,
        "T3 locked state rejects correct PIN on historical tid1");
    pthread_mutex_lock(&g_tee_mu);
    CHK(g_gk_verify_calls == calls_before_lock, "T3 locked state zero gk1_verify() calls");
    pthread_mutex_unlock(&g_tee_mu);

    /* Advance clock past 30s lockout -> T1: CORRECT PIN heals tid2 -> tid1 & re-seals bio_state.bin! */
    dijun_hal_test_advance_clock_ms(30001ULL);
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == 0 &&
        vr.verify_result == 0 && vr.template_id == tid1 && vr.remain_attempts == 5 &&
        vr.auth_token.hmac[0] == 0x7Eu,
        "T1 hardware gk1_verify() OK heals template_id to tid1 with valid auth_token");

    char diag_file[320];
    snprintf(diag_file, sizeof(diag_file), "%s/sec_bridge_diag.log", state_dir);
    CHK(file_has_text(diag_file, "match_tid_healed"), "T1 diag recorded det=match_tid_healed");

    /* Cold reload from KeyMint-sealed bio_state.bin: tid1 now matches natively; tid2 (> tid1) rejected! */
    dijun_hal_global_cleanup();
    dijun_crypto_global_cleanup();
    CHK(dijun_crypto_global_init(state_dir, true) == 0, "T1 cold reload crypto");
    CHK(dijun_hal_global_init(state_dir, NULL) == 0, "T1 cold reload hal");
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == 0 && vr.verify_result == 0 && vr.template_id == tid1,
        "T1 reloaded bio_state.bin verifies healed tid1");
    CHK(do_verify(tid2, good_pin96, 96u, &vr) == -ENOENT,
        "T1 reloaded bio_state.bin rejects future tid2 (> tid1) with -ENOENT");

    /* T4: Adversarial Fail-Closed checks */
    uint64_t tid3 = 0ULL;
    CHK(do_enroll(100u, good_pin96, 96u, &tid3) == 0 && tid3 == 0x50494E0000000003ULL,
        "T4 monotonic g_next_pin_tid issues tid3 (never collides with healed tid1)");

    pthread_mutex_lock(&g_tee_mu);
    uint32_t calls_before_adv = g_gk_verify_calls;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(0x4758555300000001ULL, good_pin96, 96u, &vr) == -ENOENT, "T4 FP prefix rejected");
    CHK(do_verify(0x1234567800000001ULL, good_pin96, 96u, &vr) == -ENOENT, "T4 random prefix rejected");
    CHK(do_verify(0x50494E0000000000ULL, good_pin96, 96u, &vr) == -ENOENT, "T4 PIN sub-id 0 rejected");
    CHK(do_verify(0x50494E0000000004ULL, good_pin96, 96u, &vr) == -ENOENT, "T4 future tid4 > tid3 rejected");
    pthread_mutex_lock(&g_tee_mu);
    CHK(g_gk_verify_calls == calls_before_adv, "T4 invalid template_ids never invoke gk1_verify()");
    /* Missing hardware auth_token MUST NOT heal */
    g_gk_force_no_token = true;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == 0 && vr.verify_result != 0 && vr.template_id == tid3,
        "T4 missing auth_token fails closed without healing template_id");
    pthread_mutex_lock(&g_tee_mu);
    g_gk_force_no_token = false;
    /* GK1_STATUS_REENROLL + valid auth_token heals cleanly */
    g_gk_force_reenroll = true;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(tid2, good_pin96, 96u, &vr) == 0 && vr.verify_result == 0 && vr.template_id == tid2,
        "T4 GK1_STATUS_REENROLL with valid auth_token heals template_id to tid2");
    pthread_mutex_lock(&g_tee_mu);
    g_gk_force_reenroll = false;
    pthread_mutex_unlock(&g_tee_mu);

    /* T4b: KeyMint seal failure during tid_heal MUST roll back RAM template_id and fail closed (-EIO) */
    uint64_t tid_seal_test = 0ULL;
    CHK(do_enroll(100u, good_pin96, 96u, &tid_seal_test) == 0 && tid_seal_test == 0x50494E0000000004ULL,
        "T4b enroll tid4 for seal-failure rollback test");
    pthread_mutex_lock(&g_tee_mu);
    g_km3_fail_encrypt = true;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == -EIO,
        "T4b KeyMint seal failure during tid heal returns -EIO (Fail-Closed)");
    pthread_mutex_lock(&g_tee_mu);
    g_km3_fail_encrypt = false;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(file_has_text(diag_file, "tid_heal_save_fail"),
        "T4b diag logged det=tid_heal_save_fail");
    /* Verify RAM template_id was rolled back to tid4 (matches tid4 natively, no split-brain!) */
    CHK(do_verify(tid_seal_test, good_pin96, 96u, &vr) == 0 && vr.verify_result == 0 && vr.template_id == tid_seal_test,
        "T4b RAM template_id cleanly rolled back to tid4 after seal failure");

    /* T4c: GK1_ERR_RETRY_TIMEOUT on tid_heal_candidate arms lockout WITHOUT mutating template_id */
    pthread_mutex_lock(&g_tee_mu);
    g_gk_force_throttle = true;
    pthread_mutex_unlock(&g_tee_mu);
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == 0 && vr.verify_result == 3 &&
        vr.lockout_duration_ms == 30000 && vr.template_id == tid_seal_test,
        "T4c GK1_ERR_RETRY_TIMEOUT on tid heal arms lockout without mutating template_id");
    pthread_mutex_lock(&g_tee_mu);
    g_gk_force_throttle = false;
    pthread_mutex_unlock(&g_tee_mu);
    dijun_hal_test_advance_clock_ms(30001ULL);

    /* Secondary user uid=101 MUST NOT trigger single-user historical heal */
    uint64_t tid_u101 = 0ULL;
    CHK(do_enroll(101u, good_pin96, 96u, &tid_u101) == 0 && tid_u101 == 0x50494E0000000005ULL,
        "T4 enroll secondary uid=101");
    CHK(do_verify(tid1, good_pin96, 96u, &vr) == -ENOENT,
        "T4 secondary uid=101 rejects historical tid1 self-heal");

    /* T5: 4-thread TSan concurrency stress */
    uint64_t tid_t5 = 0ULL;
    CHK(do_enroll(100u, good_pin96, 96u, &tid_t5) == 0 && tid_t5 == 0x50494E0000000006ULL,
        "T5 enroll primary uid=100 tid6");
    struct conc_arg ca = { .hist_tid = tid1, .bad_tid = 0x9999999900000001ULL, .pin96 = good_pin96 };
    pthread_t ths[4];
    for (int t = 0; t < 4; t++) CHK(pthread_create(&ths[t], NULL, conc_worker, &ca) == 0, "T5 spawn");
    for (int t = 0; t < 4; t++) pthread_join(ths[t], NULL);

    dijun_hal_global_cleanup();
    dijun_crypto_global_cleanup();
    aidl_km3_set_mock_ops(NULL);
    clean_dir_files(state_dir);

    int fd1 = count_open_fds();
    CHK(fd0 >= 0 && fd1 >= 0 && fd1 == fd0, "T5 strict fd_delta == 0");

    printf("TEST_R4_B2_PIN_SELFHEAL_SUMMARY pass=%d fail=%d fd_before=%d fd_after=%d\n",
           g_pass, g_fail, fd0, fd1);
    return (g_fail == 0) ? 0 : 1;
}
