/* SPDX-License-Identifier: Apache-2.0
 * test_mod08_huks_mitee_and_stage1.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * adversarial security & functional test suite for MOD08 WS-B huks-mitee fixes:
 *   T1: Socket mode strictly 0660 (never 0666), symlink sock_dir rejected,
 *       external fp.v1 SOCK_SEQPACKET listener preserved while symlink fp.v1 ignored,
 *       SO_PEERCRED unauthorized UID rejection.
 *   T2: sec_bridge_diag.log strictly 0640, symlink and FIFO decoy safe (no clobber / no block).
 *   T3: Streaming AES-GCM-256 & AES-GCM-128 UPDATE non-empty ciphertext chunks
 *       (explicit 12B IV + auto 12B nonce + AAD), round-trip equals one-shot decrypt;
 *       AES-GCM DECRYPT buffers all bytes during UPDATE (0B unauthenticated release),
 *       tampered tag fails FINISH with HKS_ERROR_VERIFICATION_FAILED.
 *   T4: Streaming AES-CBC (PKCS7 & NONE) / AES-CTR / AES-ECB UPDATE encrypt & decrypt,
 *       exact 16B first-block capacity, BUFFER_TOO_SMALL preserves session integrity,
 *       sub-block buffering, outData=NULL/0 backward-compat buffering, mid-stream
 *       parameter tampering rejected, repeated identical params allowed, ABORT frees evp_ctx.
 *   T5: purpose bitmask handling (ENCRYPT|WRAP, DECRYPT|UNWRAP, DERIVE|MAC, MAC|SIGN,
 *       inherited ENCRYPT|DECRYPT refined by UPDATE, inherited 3 + ae_tag -> decrypt,
 *       ambiguous explicit/inherited 3 -> Fail-Closed HKS_ERROR_INVALID_ARGUMENT),
 *       mismatched ae_tag_len=16 with 12B ae_tag blob zero OOB read (ASan),
 *       user_auth_type enforced on composite masks including WRAP/UNWRAP.
 *   T6: Abnormal client disconnect SessionReaper frees streaming evp_ctx (LSan=0);
 *       LRU eviction over 256 active streaming sessions frees evp_ctx (LSan=0).
 *   T7: Multi-threaded TSan stress across 4 concurrent clients (race=0).
 *   T8: Strict fd_delta == 0 check.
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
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
                       uint32_t mode, uint32_t pad, uint32_t user_auth_type,
                       uint8_t *key_out, uint32_t key_cap, uint32_t *out_len)
{
    ps_item_t items[8];
    uint32_t cnt = 0;
    items[cnt++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
    items[cnt++] = pi_u32(HKS_TAG_KEY_SIZE, bits);
    items[cnt++] = pi_u32(HKS_TAG_PURPOSE, purpose);
    items[cnt++] = pi_u32(HKS_TAG_BLOCK_MODE, mode);
    items[cnt++] = pi_u32(HKS_TAG_PADDING, pad);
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

static void test_t1_socket_0660_symlink_external_peercred(const char *td)
{
    char real_dir[128], sym_dir[128], st_dir[128];
    snprintf(real_dir, sizeof(real_dir), "%s/s1", td);
    snprintf(sym_dir, sizeof(sym_dir), "%s/s1_sym", td);
    snprintf(st_dir, sizeof(st_dir), "%s/st1", td);
    (void)mkdir(real_dir, 0755);
    (void)mkdir(st_dir, 0700);
    (void)unlink(sym_dir);
    CHECK(symlink(real_dir, sym_dir) == 0, "create symlink sock_dir");

    /* 1) Symlink sock_dir must be rejected with -ENOTDIR */
    struct dijun_sec_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sym_dir;
    cfg.state_dir = st_dir;
    cfg.has_test_allow_uid = true;
    cfg.test_allow_uid = (uint32_t)getuid();
    struct dijun_sec_bridge *br = NULL;
    int rc = dijun_sec_bridge_create(&cfg, &br);
    CHECK(rc == -ENOTDIR && br == NULL, "symlink sock_dir rejected with -ENOTDIR");

    /* 2) Place a real external SOCK_SEQPACKET listener on fp.v1: bridge must defer & preserve it */
    char fp_path[160];
    snprintf(fp_path, sizeof(fp_path), "%s/%s", real_dir, DIJUN_FP_SOCK_NAME);
    (void)unlink(fp_path);
    int ext_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK(ext_fd >= 0, "create external fp socket");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", fp_path);
    CHECK(bind(ext_fd, (struct sockaddr *)&sun, sizeof(sun)) == 0, "bind external fp.v1");
    CHECK(listen(ext_fd, 4) == 0, "listen external fp.v1");
    struct stat ext_st_before, ext_st_after;
    CHECK(lstat(fp_path, &ext_st_before) == 0, "lstat external fp.v1 before");

    cfg.sock_dir = real_dir;
    /* Set test_allow_uid to an unauthorized UID first to test SO_PEERCRED denial */
    uint32_t my_uid = (uint32_t)getuid();
    cfg.test_allow_uid = (my_uid == 42424U) ? 42425U : 42424U;
    rc = dijun_sec_bridge_create(&cfg, &br);
    CHECK(rc == 0 && br != NULL, "bridge create succeeded with external fp.v1");

    /* Check external fp.v1 inode preserved */
    CHECK(lstat(fp_path, &ext_st_after) == 0 && ext_st_after.st_ino == ext_st_before.st_ino,
          "external fp.v1 inode preserved");

    /* Check keymint.v1 & gatekeeper.v1 strictly 0660 (zero world access!) */
    char km_path[160], gk_path[160];
    snprintf(km_path, sizeof(km_path), "%s/%s", real_dir, DIJUN_KM_SOCK_NAME);
    snprintf(gk_path, sizeof(gk_path), "%s/%s", real_dir, DIJUN_GK_SOCK_NAME);
    struct stat st_km, st_gk, st_log;
    CHECK(lstat(km_path, &st_km) == 0 && S_ISSOCK(st_km.st_mode), "km is socket");
    CHECK((st_km.st_mode & 0777) == 0660, "keymint.v1 mode strictly 0660");
    CHECK(lstat(gk_path, &st_gk) == 0 && S_ISSOCK(st_gk.st_mode), "gk is socket");
    CHECK((st_gk.st_mode & 0777) == 0660, "gatekeeper.v1 mode strictly 0660");

    /* Check diag log mode strictly 0640 */
    char log_path[160];
    snprintf(log_path, sizeof(log_path), "%s/sec_bridge_diag.log", st_dir);
    CHECK(lstat(log_path, &st_log) == 0 && S_ISREG(st_log.st_mode), "diag log is reg");
    CHECK((st_log.st_mode & 0777) == 0640, "sec_bridge_diag.log mode strictly 0640");

    /* If not running as root/huks_server, verify SO_PEERCRED denies our UID */
    if (my_uid != 0U && my_uid != DIJUN_UID_HUKS_SERVICE) {
        pthread_t th;
        CHECK(pthread_create(&th, NULL, bridge_thread_fn, br) == 0, "start bridge for peercred");
        setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", real_dir, 1);
        int cfd = dijun_vdi_connect(DIJUN_KM_SOCK_NAME);
        CHECK(cfd >= 0, "connect km for peercred denial");
        struct dijun_sc_hdr rh;
        uint8_t rp[64];
        int rrc = dijun_vdi_recv(cfd, &rh, rp, sizeof(rp), 1000);
        CHECK(rrc == 0 && rh.status == -EPERM, "unauthorized UID gets -EPERM frame");
        close(cfd);
        struct dijun_sec_bridge_stats stats;
        dijun_sec_bridge_get_stats(br, &stats);
        CHECK(stats.rejected_uids >= 1U, "rejected_uids incremented");
        dijun_sec_bridge_request_stop(br);
        pthread_join(th, NULL);
    }

    dijun_sec_bridge_destroy(br);
    close(ext_fd);
    (void)unlink(fp_path);

    /* 3) Symlink at fp.v1 must NOT trick has_external_seqpacket_listener: bridge replaces it with 0660 socket */
    char decoy_sock[160];
    snprintf(decoy_sock, sizeof(decoy_sock), "%s/decoy.sock", td);
    (void)unlink(decoy_sock);
    int dfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK(dfd >= 0, "create decoy socket");
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", decoy_sock);
    CHECK(bind(dfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 && listen(dfd, 2) == 0, "listen decoy");
    CHECK(symlink(decoy_sock, fp_path) == 0, "symlink fp.v1 -> decoy");

    cfg.test_allow_uid = my_uid;
    br = NULL;
    CHECK(dijun_sec_bridge_create(&cfg, &br) == 0 && br != NULL, "bridge ignores symlink fp.v1");
    struct stat st_fp;
    CHECK(lstat(fp_path, &st_fp) == 0 && S_ISSOCK(st_fp.st_mode) && (st_fp.st_mode & 0777) == 0660,
          "fp.v1 replaced with real 0660 socket");
    dijun_sec_bridge_destroy(br);
    close(dfd);
    (void)unlink(decoy_sock);
    (void)unlink(sym_dir);
}

static void test_t2_diag_log_symlink_and_fifo_guard(const char *td)
{
    char st_sym[128], st_fifo[128], victim[160], lp_sym[160], lp_fifo[160];
    snprintf(st_sym, sizeof(st_sym), "%s/st_log_sym", td);
    snprintf(st_fifo, sizeof(st_fifo), "%s/st_log_fifo", td);
    snprintf(victim, sizeof(victim), "%s/victim.txt", td);
    snprintf(lp_sym, sizeof(lp_sym), "%s/sec_bridge_diag.log", st_sym);
    snprintf(lp_fifo, sizeof(lp_fifo), "%s/sec_bridge_diag.log", st_fifo);
    (void)mkdir(st_sym, 0700);
    (void)mkdir(st_fifo, 0700);

    int vfd = open(victim, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(vfd >= 0, "create victim.txt");
    CHECK(write(vfd, "SAFE", 4) == 4, "write victim.txt");
    close(vfd);
    (void)unlink(lp_sym);
    CHECK(symlink(victim, lp_sym) == 0, "symlink diag log -> victim");

    CHECK(dijun_crypto_global_init(st_sym, false) == 0, "init with symlink diag log");
    dijun_sec_diag_log_event("test", "SYMLINK_PROBE", 0, 1, 2, 3, 4, "must_not_clobber");
    dijun_crypto_global_cleanup();

    char vbuf[16] = {0};
    vfd = open(victim, O_RDONLY | O_CLOEXEC);
    CHECK(vfd >= 0 && read(vfd, vbuf, sizeof(vbuf)) == 4 && memcmp(vbuf, "SAFE", 4) == 0,
          "symlink target untouched by diag logger");
    close(vfd);

    (void)unlink(lp_fifo);
    CHECK(mkfifo(lp_fifo, 0600) == 0, "create FIFO diag log");
    CHECK(dijun_crypto_global_init(st_fifo, false) == 0, "init with FIFO diag log");
    dijun_sec_diag_log_event("test", "FIFO_PROBE", 0, 1, 2, 3, 4, "must_not_block");
    dijun_crypto_global_cleanup();
    (void)unlink(lp_sym);
    (void)unlink(lp_fifo);
}

static void test_t3_streaming_aes_gcm(struct IHuks *h)
{
    const uint32_t key_bits[2] = { 256U, 128U };
    for (int ki = 0; ki < 2; ++ki) {
        uint32_t bits = key_bits[ki];
        uint8_t key[2048];
        uint32_t key_len = 0;
        CHECK(gen_aes_key(h, ki == 0 ? "gcm256" : "gcm128", bits,
                          HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                          HKS_MODE_GCM, HKS_PADDING_NONE, 0U,
                          key, sizeof(key), &key_len) == HKS_SUCCESS, "gen GCM key");

        uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,(uint8_t)(12 + ki) };
        const uint8_t aad[] = "dijun-mod08-aad-header";
        uint8_t plain[300];
        for (size_t i = 0; i < sizeof(plain); ++i) plain[i] = (uint8_t)((i * 37U + bits) & 0xFFU);

        /* Case A: explicit 12B IV + AAD multi-chunk streaming UPDATE encrypt */
        ps_item_t e_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, sizeof(iv)),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, sizeof(aad) - 1U),
        };
        uint8_t psbuf[512];
        struct HuksParamSet eps = { psbuf, build_ps(psbuf, sizeof(psbuf), e_items, 6U) };
        struct HuksBlob kb = { key, key_len };
        uint8_t hbuf[8] = {0}, tbuf[64] = {0};
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
        CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS && hb.dataLen == 8U, "GCM enc Init");

        uint8_t ct_all[512];
        size_t ct_off = 0;
        const size_t chunks[3] = { 17, 111, 99 };
        size_t p_off = 0;
        for (int c = 0; c < 3; ++c) {
            uint8_t outc[256];
            struct HuksBlob inb = { plain + p_off, (uint32_t)chunks[c] };
            struct HuksBlob outb = { outc, sizeof(outc) };
            CHECK(h->Update(h, &hb, &eps, &inb, &outb) == HKS_SUCCESS, "GCM enc Update");
            CHECK(outb.dataLen == chunks[c], "GCM enc Update returns NON-EMPTY streaming ciphertext");
            memcpy(ct_all + ct_off, outc, outb.dataLen);
            ct_off += outb.dataLen;
            p_off += chunks[c];
        }
        uint8_t fout[256];
        struct HuksBlob fin_in = { plain + p_off, (uint32_t)(sizeof(plain) - p_off) };
        struct HuksBlob fin_out = { fout, sizeof(fout) };
        CHECK(h->Finish(h, &hb, &eps, &fin_in, &fin_out) == HKS_SUCCESS, "GCM enc Finish");
        CHECK(fin_out.dataLen == (sizeof(plain) - p_off) + 16U, "GCM enc Finish has tail + 16B tag");
        memcpy(ct_all + ct_off, fout, fin_out.dataLen);
        ct_off += fin_out.dataLen;
        CHECK(ct_off == sizeof(plain) + 16U, "GCM total ct length");

        /* Verify one-shot Decrypt matches exact plaintext */
        ps_item_t d_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, iv, sizeof(iv)),
            pi_bytes(HKS_TAG_ASSOCIATED_DATA, aad, sizeof(aad) - 1U),
        };
        uint8_t dpsbuf[512];
        struct HuksParamSet dps = { dpsbuf, build_ps(dpsbuf, sizeof(dpsbuf), d_items, 6U) };
        uint8_t dec1[512];
        struct HuksBlob ctb = { ct_all, (uint32_t)ct_off };
        struct HuksBlob decb = { dec1, sizeof(dec1) };
        CHECK(h->Decrypt(h, &kb, &dps, &ctb, &decb) == HKS_SUCCESS, "one-shot GCM decrypt");
        CHECK(decb.dataLen == sizeof(plain) && memcmp(dec1, plain, sizeof(plain)) == 0,
              "streaming GCM ciphertext matches one-shot decrypt");

        /* Case B: GCM DECRYPT MUST NOT release unauthenticated plaintext during UPDATE (NIST SP 800-38D) */
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "GCM dec Init");
        uint8_t tmp_out[512];
        memset(tmp_out, 0xAA, sizeof(tmp_out));
        struct HuksBlob din1 = { ct_all, 150U };
        struct HuksBlob dout1 = { tmp_out, sizeof(tmp_out) };
        CHECK(h->Update(h, &hb, &dps, &din1, &dout1) == HKS_SUCCESS, "GCM dec Update");
        CHECK(dout1.dataLen == 0U, "GCM dec Update releases 0 unauthenticated bytes");
        struct HuksBlob din2 = { ct_all + 150U, (uint32_t)(ct_off - 150U) };
        struct HuksBlob dout2 = { tmp_out, sizeof(tmp_out) };
        CHECK(h->Finish(h, &hb, &dps, &din2, &dout2) == HKS_SUCCESS, "GCM dec Finish");
        CHECK(dout2.dataLen == sizeof(plain) && memcmp(tmp_out, plain, sizeof(plain)) == 0,
              "GCM dec Finish returns verified plaintext");

        /* Tampered tag fails FINISH with HKS_ERROR_VERIFICATION_FAILED */
        uint8_t bad_ct[512];
        memcpy(bad_ct, ct_all, ct_off);
        bad_ct[ct_off - 1U] ^= 0x01U;
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "GCM bad dec Init");
        struct HuksBlob bdin1 = { bad_ct, 200U };
        struct HuksBlob bdout1 = { tmp_out, sizeof(tmp_out) };
        CHECK(h->Update(h, &hb, &dps, &bdin1, &bdout1) == HKS_SUCCESS && bdout1.dataLen == 0U,
              "GCM bad dec Update releases 0 bytes");
        struct HuksBlob bdin2 = { bad_ct + 200U, (uint32_t)(ct_off - 200U) };
        struct HuksBlob bdout2 = { tmp_out, sizeof(tmp_out) };
        CHECK(h->Finish(h, &hb, &dps, &bdin2, &bdout2) == HKS_ERROR_VERIFICATION_FAILED,
              "tampered GCM tag rejected at Finish");

        /* Case C: Auto 12B nonce streaming GCM encrypt (appends tag16 || nonce12) */
        ps_item_t ea_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        };
        uint8_t eapsb[256];
        struct HuksParamSet eaps = { eapsb, build_ps(eapsb, sizeof(eapsb), ea_items, 4U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &eaps, &hb, &tb) == HKS_SUCCESS, "GCM auto-nonce Init");
        uint8_t auto_ct[512];
        struct HuksBlob ain1 = { plain, 100U };
        struct HuksBlob aout1 = { auto_ct, sizeof(auto_ct) };
        CHECK(h->Update(h, &hb, &eaps, &ain1, &aout1) == HKS_SUCCESS && aout1.dataLen == 100U,
              "GCM auto-nonce Update streams 100B");
        struct HuksBlob ain2 = { plain + 100U, 200U };
        struct HuksBlob aout2 = { auto_ct + 100U, sizeof(auto_ct) - 100U };
        CHECK(h->Finish(h, &hb, &eaps, &ain2, &aout2) == HKS_SUCCESS && aout2.dataLen == 200U + 16U + 12U,
              "GCM auto-nonce Finish appends tag16+nonce12");
        const uint8_t *auto_iv = auto_ct + 300U + 16U;
        ps_item_t da_items[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
            pi_bytes(HKS_TAG_NONCE, auto_iv, 12U),
        };
        uint8_t dapsb[256];
        struct HuksParamSet daps = { dapsb, build_ps(dapsb, sizeof(dapsb), da_items, 5U) };
        struct HuksBlob actb = { auto_ct, 316U };
        decb.dataLen = sizeof(dec1);
        CHECK(h->Decrypt(h, &kb, &daps, &actb, &decb) == HKS_SUCCESS &&
              decb.dataLen == 300U && memcmp(dec1, plain, 300U) == 0,
              "GCM auto-nonce stream decrypt round-trip");
    }
    CHECK(dijun_km_active_session_count() == 0U, "no leaked GCM sessions");
}

static void test_t4_streaming_cbc_ctr_ecb_and_guards(struct IHuks *h)
{
    uint8_t iv16[16];
    for (int i = 0; i < 16; ++i) iv16[i] = (uint8_t)(0xA0 + i);
    uint8_t plain[64];
    for (int i = 0; i < 64; ++i) plain[i] = (uint8_t)(i ^ 0x5AU);

    /* 1) AES-256-CBC PKCS7: exact 16B output cap, BUFFER_TOO_SMALL preserves session, sub-block, tamper reject */
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "cbc_pkcs7", 256U, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                      HKS_MODE_CBC, HKS_PADDING_PKCS7, 0U, key, sizeof(key), &klen) == HKS_SUCCESS,
          "gen CBC key");
    struct HuksBlob kb = { key, klen };

    ps_item_t e_cbc[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS7),
        pi_bytes(HKS_TAG_IV, iv16, 16U),
    };
    uint8_t epsb[256];
    struct HuksParamSet eps = { epsb, build_ps(epsb, sizeof(epsb), e_cbc, 5U) };
    uint8_t hbuf[8], tbuf[32];
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
    CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "CBC enc Init");

    uint8_t ct[128];
    size_t ct_len = 0;
    /* Too-small output buffer (15B for 16B input) -> BUFFER_TOO_SMALL, session stays valid! */
    uint8_t small[16];
    struct HuksBlob in16 = { plain, 16U };
    struct HuksBlob out15 = { small, 15U };
    CHECK(h->Update(h, &hb, &eps, &in16, &out15) == HKS_ERROR_BUFFER_TOO_SMALL,
          "CBC Update rejects 15B cap for 16B block");
    /* Exact 16B cap succeeds */
    struct HuksBlob out16 = { ct, 16U };
    CHECK(h->Update(h, &hb, &eps, &in16, &out16) == HKS_SUCCESS && out16.dataLen == 16U,
          "CBC Update succeeds with exact 16B cap after BUFFER_TOO_SMALL");
    ct_len += 16U;

    /* Mid-stream parameter tampering must be rejected (purpose flip / IV flip / mode flip) */
    uint8_t bad_iv[16];
    memcpy(bad_iv, iv16, 16U);
    bad_iv[0] ^= 0xFFU;
    ps_item_t t_flip_iv[] = { pi_bytes(HKS_TAG_IV, bad_iv, 16U) };
    ps_item_t t_flip_purp[] = { pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT) };
    ps_item_t t_flip_mode[] = { pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CTR) };
    uint8_t tpsb[128];
    struct HuksParamSet tps_iv = { tpsb, build_ps(tpsb, sizeof(tpsb), t_flip_iv, 1U) };
    struct HuksBlob in5 = { plain + 16U, 5U };
    struct HuksBlob out_t = { small, sizeof(small) };
    CHECK(h->Update(h, &hb, &tps_iv, &in5, &out_t) == HKS_ERROR_INVALID_ARGUMENT, "tampered IV rejected");
    struct HuksParamSet tps_p = { tpsb, build_ps(tpsb, sizeof(tpsb), t_flip_purp, 1U) };
    CHECK(h->Update(h, &hb, &tps_p, &in5, &out_t) == HKS_ERROR_INVALID_ARGUMENT, "tampered purpose rejected");
    struct HuksParamSet tps_m = { tpsb, build_ps(tpsb, sizeof(tpsb), t_flip_mode, 1U) };
    CHECK(h->Update(h, &hb, &tps_m, &in5, &out_t) == HKS_ERROR_INVALID_ARGUMENT, "tampered mode rejected");

    /* Repeated identical params allowed; sub-block 5B emits 0B then 11B emits 16B */
    struct HuksBlob out_sub = { ct + ct_len, sizeof(ct) - ct_len };
    CHECK(h->Update(h, &hb, &eps, &in5, &out_sub) == HKS_SUCCESS && out_sub.dataLen == 0U,
          "CBC 5B sub-block buffers");
    struct HuksBlob in11 = { plain + 21U, 11U };
    out_sub.dataLen = sizeof(ct) - ct_len;
    CHECK(h->Update(h, &hb, &eps, &in11, &out_sub) == HKS_SUCCESS && out_sub.dataLen == 16U,
          "CBC 5B+11B emits 16B");
    ct_len += 16U;

    struct HuksBlob fin_in = { plain + 32U, 21U }; /* total plain = 53B -> PKCS7 pads to 64B */
    struct HuksBlob fin_out = { ct + ct_len, sizeof(ct) - ct_len };
    CHECK(h->Finish(h, &hb, &eps, &fin_in, &fin_out) == HKS_SUCCESS && fin_out.dataLen == 32U,
          "CBC Finish emits 32B");
    ct_len += fin_out.dataLen;
    CHECK(ct_len == 64U, "CBC PKCS7 total 64B");

    /* Streaming CBC decrypt back */
    ps_item_t d_cbc[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS7),
        pi_bytes(HKS_TAG_IV, iv16, 16U),
    };
    uint8_t dpsb[256];
    struct HuksParamSet dps = { dpsb, build_ps(dpsb, sizeof(dpsb), d_cbc, 5U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &dps, &hb, &tb) == HKS_SUCCESS, "CBC dec Init");
    uint8_t dec[128];
    size_t dec_len = 0;
    struct HuksBlob c1 = { ct, 32U }, d1 = { dec, sizeof(dec) };
    CHECK(h->Update(h, &hb, &dps, &c1, &d1) == HKS_SUCCESS && d1.dataLen == 16U,
          "CBC PKCS7 dec Update 32B emits 16B (holds final block for unpad)");
    dec_len += d1.dataLen;
    struct HuksBlob c2 = { ct + 32U, 32U }, d2 = { dec + dec_len, sizeof(dec) - dec_len };
    CHECK(h->Finish(h, &hb, &dps, &c2, &d2) == HKS_SUCCESS, "CBC dec Finish");
    dec_len += d2.dataLen;
    CHECK(dec_len == 53U && memcmp(dec, plain, 53U) == 0, "CBC PKCS7 stream dec matches 53B");

    /* 2) Backward-compat buffering: first Update with outData size=0 buffers, second with size>0 stays buffered */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "CBC compat Init");
    struct HuksBlob zin = { plain, 16U };
    struct HuksBlob zout = { NULL, 0U };
    CHECK(h->Update(h, &hb, &eps, &zin, &zout) == HKS_SUCCESS && zout.dataLen == 0U,
          "compat Update out=NULL buffers");
    struct HuksBlob zin2 = { plain + 16U, 16U };
    uint8_t zbuf[128];
    struct HuksBlob zout2 = { zbuf, sizeof(zbuf) };
    CHECK(h->Update(h, &hb, &eps, &zin2, &zout2) == HKS_SUCCESS && zout2.dataLen == 0U,
          "subsequent Update keeps buffering without losing prior 16B");
    struct HuksBlob zfin_in = { plain + 32U, 21U };
    struct HuksBlob zfin_out = { zbuf, sizeof(zbuf) };
    CHECK(h->Finish(h, &hb, &eps, &zfin_in, &zfin_out) == HKS_SUCCESS &&
          zfin_out.dataLen == 64U && memcmp(zbuf, ct, 64U) == 0,
          "compat Finish emits exact same 64B ciphertext");

    /* 3) AES-128-CBC NONE, AES-256-CTR, AES-128-ECB streaming + ABORT cleanup */
    const uint32_t modes[3] = { HKS_MODE_CBC, HKS_MODE_CTR, HKS_MODE_ECB };
    const uint32_t mbits[3] = { 128U, 256U, 128U };
    for (int m = 0; m < 3; ++m) {
        uint8_t mk[2048];
        uint32_t mklen = 0;
        CHECK(gen_aes_key(h, m == 0 ? "cbc_none" : (m == 1 ? "ctr256" : "ecb128"),
                          mbits[m], HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                          modes[m], HKS_PADDING_NONE, 0U, mk, sizeof(mk), &mklen) == HKS_SUCCESS,
              "gen mode key");
        struct HuksBlob mkb = { mk, mklen };
        ps_item_t me[5];
        uint32_t mc = 0;
        me[mc++] = pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES);
        me[mc++] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT);
        me[mc++] = pi_u32(HKS_TAG_BLOCK_MODE, modes[m]);
        me[mc++] = pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE);
        if (modes[m] != HKS_MODE_ECB) me[mc++] = pi_bytes(HKS_TAG_IV, iv16, 16U);
        uint8_t mpsb[256];
        struct HuksParamSet mps = { mpsb, build_ps(mpsb, sizeof(mpsb), me, mc) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &mkb, &mps, &hb, &tb) == HKS_SUCCESS, "mode enc Init");
        uint8_t mct[64], mpt[64];
        size_t u1 = (modes[m] == HKS_MODE_CTR) ? 19U : 32U;
        struct HuksBlob i1 = { plain, (uint32_t)u1 }, o1 = { mct, sizeof(mct) };
        CHECK(h->Update(h, &hb, &mps, &i1, &o1) == HKS_SUCCESS && o1.dataLen == u1,
              "mode enc Update streamed");
        struct HuksBlob i2 = { plain + u1, (uint32_t)(64U - u1) }, o2 = { mct + u1, sizeof(mct) - (uint32_t)u1 };
        CHECK(h->Finish(h, &hb, &mps, &i2, &o2) == HKS_SUCCESS && o2.dataLen == 64U - u1,
              "mode enc Finish");

        me[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT);
        mps.dataLen = build_ps(mpsb, sizeof(mpsb), me, mc);
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &mkb, &mps, &hb, &tb) == HKS_SUCCESS, "mode dec Init");
        struct HuksBlob di1 = { mct, (uint32_t)u1 }, do1 = { mpt, sizeof(mpt) };
        CHECK(h->Update(h, &hb, &mps, &di1, &do1) == HKS_SUCCESS && do1.dataLen == u1,
              "mode dec Update streamed");
        struct HuksBlob di2 = { mct + u1, (uint32_t)(64U - u1) }, do2 = { mpt + u1, sizeof(mpt) - (uint32_t)u1 };
        CHECK(h->Finish(h, &hb, &mps, &di2, &do2) == HKS_SUCCESS && do2.dataLen == 64U - u1,
              "mode dec Finish");
        CHECK(memcmp(mpt, plain, 64U) == 0, "mode round-trip exact");
    }

    /* ABORT active streaming session frees evp_ctx */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "abort test Init");
    struct HuksBlob aout = { ct, sizeof(ct) };
    CHECK(h->Update(h, &hb, &eps, &in16, &aout) == HKS_SUCCESS && aout.dataLen == 16U,
          "abort test Update created evp_ctx");
    CHECK(h->Abort(h, &hb, &eps) == HKS_SUCCESS, "Abort returns HKS_SUCCESS");
    CHECK(dijun_km_active_session_count() == 0U, "Abort cleared active session");
}

static void test_t5_purpose_bitmasks_tag_oob_and_user_auth(struct IHuks *h)
{
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "mask_aes", 256U,
                      HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT |
                      HKS_KEY_PURPOSE_WRAP | HKS_KEY_PURPOSE_UNWRAP,
                      HKS_MODE_GCM, HKS_PADDING_NONE, 0U,
                      key, sizeof(key), &klen) == HKS_SUCCESS, "gen bitmask AES key");
    struct HuksBlob kb = { key, klen };
    uint8_t iv[12] = { 9,8,7,6,5,4,3,2,1,0,1,2 };
    const uint8_t msg[] = "purpose-bitmask-payload-2026";
    uint8_t ct[128], pt[128], psb[512], hbuf[8], tbuf[32];
    struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };

    /* 1) ENCRYPT | WRAP (33) -> encrypt succeeds (streaming too!) */
    ps_item_t ew[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_WRAP),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
    };
    struct HuksParamSet ps_ew = { psb, build_ps(psb, sizeof(psb), ew, 5U) };
    CHECK(h->Init(h, &kb, &ps_ew, &hb, &tb) == HKS_SUCCESS, "ENCRYPT|WRAP Init");
    struct HuksBlob uin = { (uint8_t *)msg, 12U }, uout = { ct, sizeof(ct) };
    CHECK(h->Update(h, &hb, &ps_ew, &uin, &uout) == HKS_SUCCESS && uout.dataLen == 12U,
          "ENCRYPT|WRAP Update streams");
    struct HuksBlob fin = { (uint8_t *)(msg + 12U), (uint32_t)(sizeof(msg) - 1U - 12U) };
    struct HuksBlob fout = { ct + 12U, sizeof(ct) - 12U };
    CHECK(h->Finish(h, &hb, &ps_ew, &fin, &fout) == HKS_SUCCESS, "ENCRYPT|WRAP Finish");
    uint32_t total_ct = 12U + fout.dataLen;

    /* 2) DECRYPT | UNWRAP (66) -> decrypt succeeds */
    ps_item_t du[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_UNWRAP),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
    };
    struct HuksParamSet ps_du = { psb, build_ps(psb, sizeof(psb), du, 5U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_du, &hb, &tb) == HKS_SUCCESS, "DECRYPT|UNWRAP Init");
    struct HuksBlob cin = { ct, total_ct }, pout = { pt, sizeof(pt) };
    CHECK(h->Finish(h, &hb, &ps_du, &cin, &pout) == HKS_SUCCESS &&
          pout.dataLen == sizeof(msg) - 1U && memcmp(pt, msg, sizeof(msg) - 1U) == 0,
          "DECRYPT|UNWRAP Finish decrypts cleanly");

    /* 3) Inherited dual-bit ENCRYPT|DECRYPT (3) WITHOUT purpose in Init, refined by UPDATE */
    uint8_t psb_nop[256];
    ps_item_t no_p[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
    };
    struct HuksParamSet ps_nop = { psb_nop, build_ps(psb_nop, sizeof(psb_nop), no_p, 4U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_nop, &hb, &tb) == HKS_SUCCESS, "inherited dual-bit Init");
    ps_item_t only_dec[] = { pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT) };
    uint8_t psb2[128];
    struct HuksParamSet ps_dec = { psb2, build_ps(psb2, sizeof(psb2), only_dec, 1U) };
    struct HuksBlob d_uout = { pt, sizeof(pt) };
    CHECK(h->Update(h, &hb, &ps_dec, &cin, &d_uout) == HKS_SUCCESS && d_uout.dataLen == 0U,
          "inherited dual-bit refined to DECRYPT at Update");
    struct HuksBlob empty_in = { NULL, 0U };
    pout.dataLen = sizeof(pt);
    CHECK(h->Finish(h, &hb, &ps_dec, &empty_in, &pout) == HKS_SUCCESS &&
          pout.dataLen == sizeof(msg) - 1U && memcmp(pt, msg, sizeof(msg) - 1U) == 0,
          "refined DECRYPT Finish matches");

    /* 4) Inherited dual-bit + separate HKS_TAG_AE_TAG -> auto-resolves to DECRYPT */
    const uint8_t *tag16 = ct + (sizeof(msg) - 1U);
    ps_item_t inh_tag[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
        pi_bytes(HKS_TAG_AE_TAG, tag16, 16U),
    };
    struct HuksParamSet ps_it = { psb, build_ps(psb, sizeof(psb), inh_tag, 5U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_it, &hb, &tb) == HKS_SUCCESS, "inherited+ae_tag Init");
    struct HuksBlob ct_body = { ct, (uint32_t)(sizeof(msg) - 1U) };
    pout.dataLen = sizeof(pt);
    CHECK(h->Finish(h, &hb, &ps_it, &ct_body, &pout) == HKS_SUCCESS &&
          pout.dataLen == sizeof(msg) - 1U && memcmp(pt, msg, sizeof(msg) - 1U) == 0,
          "inherited dual-bit + ae_tag decrypts");

    /* 5) Ambiguous dual-bit (both inherited without ae_tag, and explicit 3 even with ae_tag) -> Fail-Closed */
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_nop, &hb, &tb) == HKS_SUCCESS, "ambiguous inh Init");
    pout.dataLen = sizeof(pt);
    CHECK(h->Finish(h, &hb, &ps_nop, &cin, &pout) == HKS_ERROR_INVALID_ARGUMENT,
          "ambiguous inherited ENCRYPT|DECRYPT fails closed");

    ps_item_t exp_dual[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
        pi_bytes(HKS_TAG_AE_TAG, tag16, 16U),
    };
    struct HuksParamSet ps_ed = { psb, build_ps(psb, sizeof(psb), exp_dual, 6U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_ed, &hb, &tb) == HKS_SUCCESS, "explicit dual Init");
    pout.dataLen = sizeof(pt);
    CHECK(h->Finish(h, &hb, &ps_ed, &ct_body, &pout) == HKS_ERROR_INVALID_ARGUMENT,
          "explicit ENCRYPT|DECRYPT fails closed even with ae_tag");

    /* 6) Adversarial ASan OOB read & tag-downgrade test:
     *    ae_tag_len=16 with exact 12B heap-end ae_tag blob MUST fail closed (no OOB read,
     *    no silent downgrade from 128-bit to 96-bit authentication). */
    uint8_t tag12[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    ps_item_t short_tag[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_u32(HKS_TAG_AE_TAG_LEN, 16U),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
        pi_bytes(HKS_TAG_AE_TAG, tag12, 12U),
    };
    uint32_t st_len = build_ps(psb, sizeof(psb), short_tag, 6U);
    uint8_t *exact_ps = (uint8_t *)malloc(st_len);
    CHECK(exact_ps != NULL, "alloc exact_ps");
    memcpy(exact_ps, psb, st_len);
    struct HuksParamSet ps_st = { exact_ps, st_len };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_st, &hb, &tb) == HKS_ERROR_INVALID_ARGUMENT,
          "short 12B ae_tag with explicit ae_tag_len=16 rejected at Init without OOB read");
    free(exact_ps);

    /* 6b) Genuine 12B GCM ciphertext MUST be rejected when caller explicitly demands ae_tag_len=16
     *     (prevents 128-bit -> 96-bit security downgrade), both inline at Init and split at Finish. */
    {
        uint8_t ct12[64];
        struct HuksBlob c12out = { ct12, sizeof(ct12) };
        ps_item_t e12[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_AE_TAG_LEN, 12U),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps_e12 = { psb, build_ps(psb, sizeof(psb), e12, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps_e12, &hb, &tb) == HKS_SUCCESS, "12B-tag GCM Init");
        struct HuksBlob full_msg = { (uint8_t *)msg, (uint32_t)(sizeof(msg) - 1U) };
        CHECK(h->Finish(h, &hb, &ps_e12, &full_msg, &c12out) == HKS_SUCCESS &&
              c12out.dataLen == (sizeof(msg) - 1U) + 12U, "12B-tag GCM encrypt");

        const uint8_t *real_t12 = ct12 + (sizeof(msg) - 1U);
        struct HuksBlob c12body = { ct12, (uint32_t)(sizeof(msg) - 1U) };
        ps_item_t d16_i[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_u32(HKS_TAG_AE_TAG_LEN, 16U),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps_d16i = { psb, build_ps(psb, sizeof(psb), d16_i, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps_d16i, &hb, &tb) == HKS_SUCCESS, "split d16 Init");
        ps_item_t d12_f[] = { pi_bytes(HKS_TAG_AE_TAG, real_t12, 12U) };
        uint8_t psb_f[128];
        struct HuksParamSet ps_d12f = { psb_f, build_ps(psb_f, sizeof(psb_f), d12_f, 1U) };
        pout.dataLen = sizeof(pt);
        CHECK(h->Finish(h, &hb, &ps_d12f, &c12body, &pout) == HKS_ERROR_INVALID_ARGUMENT,
              "split 12B real tag rejected when Init demanded ae_tag_len=16");

        /* Legitimate 12B tag decrypt when ae_tag_len is NOT forced to 16 still works */
        ps_item_t d12_ok[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
            pi_bytes(HKS_TAG_AE_TAG, real_t12, 12U),
        };
        struct HuksParamSet ps_d12ok = { psb, build_ps(psb, sizeof(psb), d12_ok, 5U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps_d12ok, &hb, &tb) == HKS_SUCCESS, "legit 12B tag Init");
        pout.dataLen = sizeof(pt);
        CHECK(h->Finish(h, &hb, &ps_d12ok, &c12body, &pout) == HKS_SUCCESS &&
              pout.dataLen == sizeof(msg) - 1U && memcmp(pt, msg, sizeof(msg) - 1U) == 0,
              "legit 12B tag decrypt succeeds");
    }

    /* 6c) Streaming param normalization & HKS_PADDING_NONE(0) tamper guard & 62KB UPDATE */
    {
        uint8_t def_key[2048];
        uint32_t dk_len = 0;
        CHECK(gen_aes_key(h, "def_cbc_aes", 256U,
                          HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT,
                          0U, 0U, 0U, def_key, sizeof(def_key), &dk_len) == HKS_SUCCESS,
              "gen AES key with implicit block_mode=0");
        struct HuksBlob dkb_k = { def_key, dk_len };
        uint8_t iv16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        uint8_t blk32[32] = "implicit-cbc-block-123456789012";
        uint8_t ob[64];
        ps_item_t i_imp[] = {
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_PADDING, HKS_PADDING_PKCS7),
            pi_bytes(HKS_TAG_IV, iv16, 16U),
        };
        struct HuksParamSet ps_imp = { psb, build_ps(psb, sizeof(psb), i_imp, 3U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &dkb_k, &ps_imp, &hb, &tb) == HKS_SUCCESS, "implicit mode=0 Init");
        struct HuksBlob in1 = { blk32, 16U }, out1 = { ob, sizeof(ob) };
        CHECK(h->Update(h, &hb, NULL, &in1, &out1) == HKS_SUCCESS && out1.dataLen == 16U,
              "implicit mode=0 stream Update emits 16B");
        /* Explicit HKS_MODE_CBC must match implicit mode=0 CBC default */
        ps_item_t f_cbc[] = { pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_CBC) };
        uint8_t psb_c[128];
        struct HuksParamSet ps_fcbc = { psb_c, build_ps(psb_c, sizeof(psb_c), f_cbc, 1U) };
        struct HuksBlob in2 = { blk32 + 16U, 16U }, out2 = { ob, sizeof(ob) };
        CHECK(h->Finish(h, &hb, &ps_fcbc, &in2, &out2) == HKS_SUCCESS && out2.dataLen == 32U,
              "explicit HKS_MODE_CBC accepted after implicit mode=0 stream start");

        /* Mid-stream tamper from PKCS7(5) to HKS_PADDING_NONE(0) MUST be rejected! */
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &dkb_k, &ps_imp, &hb, &tb) == HKS_SUCCESS, "PKCS7 tamper Init");
        out1.dataLen = sizeof(ob);
        CHECK(h->Update(h, &hb, NULL, &in1, &out1) == HKS_SUCCESS, "PKCS7 tamper Update#1");
        ps_item_t u_none[] = { pi_u32(HKS_TAG_PADDING, HKS_PADDING_NONE) };
        struct HuksParamSet ps_unone = { psb_c, build_ps(psb_c, sizeof(psb_c), u_none, 1U) };
        out2.dataLen = sizeof(ob);
        CHECK(h->Update(h, &hb, &ps_unone, &in2, &out2) == HKS_ERROR_INVALID_ARGUMENT,
              "mid-stream padding tamper PKCS7 -> HKS_PADDING_NONE(0) rejected");
        CHECK(h->Abort(h, &hb, NULL) == HKS_SUCCESS, "PKCS7 tamper Abort");

        /* Large 62000B streaming GCM UPDATE (past legacy 61440B work[] buffer, < 65536B wire cap) */
        uint8_t *big_pt = (uint8_t *)malloc(62000U);
        uint8_t *big_ct = (uint8_t *)malloc(62032U);
        CHECK(big_pt != NULL && big_ct != NULL, "alloc 62KB streaming buffers");
        memset(big_pt, 0x5AU, 62000U);
        ps_item_t g62[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps_g62 = { psb, build_ps(psb, sizeof(psb), g62, 4U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        CHECK(h->Init(h, &kb, &ps_g62, &hb, &tb) == HKS_SUCCESS, "62KB GCM Init");
        struct HuksBlob bin = { big_pt, 62000U }, bout = { big_ct, 62000U };
        CHECK(h->Update(h, &hb, NULL, &bin, &bout) == HKS_SUCCESS && bout.dataLen == 62000U,
              "62KB GCM streaming Update succeeds with 62000B output");
        struct HuksBlob bout_f = { big_ct + 62000U, 32U };
        CHECK(h->Finish(h, &hb, NULL, &empty_in, &bout_f) == HKS_SUCCESS && bout_f.dataLen == 16U,
              "62KB GCM streaming Finish appends 16B tag");
        free(big_pt);
        free(big_ct);
    }

    /* 7) Composite DERIVE | MAC (144) on AES key via HKDF */
    const uint8_t salt[] = "mod08-salt";
    const uint8_t info[] = "mod08-info";
    ps_item_t dm[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_HKDF),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DERIVE | HKS_KEY_PURPOSE_MAC),
        pi_u32(HKS_TAG_DIGEST, HKS_DIGEST_SHA256),
        pi_u32(HKS_TAG_DERIVE_KEY_SIZE, 32U),
        pi_bytes(HKS_TAG_SALT, salt, sizeof(salt) - 1U),
        pi_bytes(HKS_TAG_INFO, info, sizeof(info) - 1U),
    };
    struct HuksParamSet ps_dm = { psb, build_ps(psb, sizeof(psb), dm, 6U) };
    hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
    CHECK(h->Init(h, &kb, &ps_dm, &hb, &tb) == HKS_SUCCESS, "DERIVE|MAC Init");
    uint8_t dk[32];
    struct HuksBlob dkb = { dk, sizeof(dk) };
    CHECK(h->Finish(h, &hb, &ps_dm, &empty_in, &dkb) == HKS_SUCCESS && dkb.dataLen == 32U,
          "DERIVE|MAC Finish yields 32B");

    /* 8) user_auth_type != 0 cannot be bypassed via ENCRYPT|WRAP, DECRYPT|UNWRAP, or WRAP */
    uint8_t akey[2048];
    uint32_t aklen = 0;
    CHECK(gen_aes_key(h, "auth_aes", 256U,
                      HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_WRAP,
                      HKS_MODE_GCM, HKS_PADDING_NONE, 1U /* PIN */,
                      akey, sizeof(akey), &aklen) == HKS_SUCCESS, "gen auth-bound AES key");
    struct HuksBlob akb = { akey, aklen };
    const uint32_t auth_purps[3] = {
        HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_WRAP,
        HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_UNWRAP,
        HKS_KEY_PURPOSE_WRAP,
    };
    for (int ap = 0; ap < 3; ++ap) {
        ps_item_t ai[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, auth_purps[ap]),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        struct HuksParamSet ps_ai = { psb, build_ps(psb, sizeof(psb), ai, 4U) };
        hb.dataLen = sizeof(hbuf); tb.dataLen = sizeof(tbuf);
        int32_t irc = h->Init(h, &akb, &ps_ai, &hb, &tb);
        if (irc == HKS_SUCCESS) {
            /* Update must NOT stream before authentication! */
            uint8_t tmp[64];
            struct HuksBlob uo = { tmp, sizeof(tmp) };
            CHECK(h->Update(h, &hb, &ps_ai, &uin, &uo) == HKS_SUCCESS && uo.dataLen == 0U,
                  "auth-bound Update must NOT stream unauthenticated");
            uo.dataLen = sizeof(tmp);
            CHECK(h->Finish(h, &hb, &ps_ai, &empty_in, &uo) == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
                  "auth-bound Finish enforces HKS_ERROR_KEY_USER_NOT_AUTHENTICATED");
        } else {
            CHECK(irc == HKS_ERROR_KEY_USER_NOT_AUTHENTICATED,
                  "auth-bound Init fails with NOT_AUTHENTICATED");
        }
    }
    CHECK(dijun_km_active_session_count() == 0U, "no leaked T5 sessions");
}

static void test_t6_reaper_and_lru_eviction(struct IHuks *h, struct dijun_sec_bridge *br)
{
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "lru_aes", 256U, HKS_KEY_PURPOSE_ENCRYPT,
                      HKS_MODE_GCM, HKS_PADDING_NONE, 0U,
                      key, sizeof(key), &klen) == HKS_SUCCESS, "gen LRU AES key");
    struct HuksBlob kb = { key, klen };
    uint8_t iv[12] = { 4,4,4,4,4,4,4,4,4,4,4,4 };
    ps_item_t ei[] = {
        pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
        pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT),
        pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
        pi_bytes(HKS_TAG_NONCE, iv, 12U),
    };
    uint8_t psb[256];
    struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4U) };
    uint8_t msg[16] = "evict-me-stream";
    uint8_t out[32];

    /* 1) Open 260 streaming sessions (> DIJUN_MAX_KM_SESSIONS=256) to force LRU eviction of live EVP_CIPHER_CTX */
    for (int i = 0; i < 260; ++i) {
        uint8_t hbuf[8], tbuf[16];
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
        CHECK(h->Init(h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "LRU Init");
        struct HuksBlob ib = { msg, 16U }, ob = { out, sizeof(out) };
        CHECK(h->Update(h, &hb, &eps, &ib, &ob) == HKS_SUCCESS && ob.dataLen == 16U, "LRU stream Update");
    }
    CHECK(dijun_km_active_session_count() == 256U, "LRU caps active sessions at 256");

    /* 2) Drop persistent client fd -> SessionReaper must reap all 256 streaming evp_ctx (LSan verifies 0 leaks!) */
    dijun_vdi_close_persistent();
    for (int w = 0; w < 100 && dijun_km_active_session_count() != 0U; ++w) {
        usleep(10000);
    }
    CHECK(dijun_km_active_session_count() == 0U, "SessionReaper cleared all 256 streaming sessions");
    struct dijun_sec_bridge_stats st;
    dijun_sec_bridge_get_stats(br, &st);
    CHECK(st.reaped_sessions >= 256U, "reaped_sessions >= 256");
}

typedef struct {
    struct IHuks *h;
    const uint8_t *key;
    uint32_t klen;
    int tid;
} worker_arg_t;

static void *tsan_huks_worker(void *p)
{
    worker_arg_t *wa = (worker_arg_t *)p;
    struct HuksBlob kb = { (uint8_t *)wa->key, wa->klen };
    for (int i = 0; i < 16; ++i) {
        uint8_t iv[12];
        memset(iv, (int)(wa->tid * 17 + i), sizeof(iv));
        ps_item_t ei[] = {
            pi_u32(HKS_TAG_ALGORITHM, HKS_ALG_AES),
            pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_WRAP),
            pi_u32(HKS_TAG_BLOCK_MODE, HKS_MODE_GCM),
            pi_bytes(HKS_TAG_NONCE, iv, 12U),
        };
        uint8_t psb[256], hbuf[8], tbuf[16], plain[48], ct[80], pt[80];
        for (int b = 0; b < 48; ++b) plain[b] = (uint8_t)(b + wa->tid + i);
        struct HuksParamSet eps = { psb, build_ps(psb, sizeof(psb), ei, 4U) };
        struct HuksBlob hb = { hbuf, sizeof(hbuf) }, tb = { tbuf, sizeof(tbuf) };
        CHECK_RET(wa->h->Init(wa->h, &kb, &eps, &hb, &tb) == HKS_SUCCESS, "tsan Init", (void *)1);
        struct HuksBlob uin = { plain, 24U }, uout = { ct, 40U };
        CHECK_RET(wa->h->Update(wa->h, &hb, &eps, &uin, &uout) == HKS_SUCCESS && uout.dataLen == 24U,
                  "tsan Update", (void *)2);
        struct HuksBlob fin = { plain + 24U, 24U }, fout = { ct + 24U, 56U };
        CHECK_RET(wa->h->Finish(wa->h, &hb, &eps, &fin, &fout) == HKS_SUCCESS && fout.dataLen == 40U,
                  "tsan Finish", (void *)3);

        ei[1] = pi_u32(HKS_TAG_PURPOSE, HKS_KEY_PURPOSE_DECRYPT | HKS_KEY_PURPOSE_UNWRAP);
        eps.dataLen = build_ps(psb, sizeof(psb), ei, 4U);
        struct HuksBlob ctb = { ct, 64U }, ptb = { pt, sizeof(pt) };
        CHECK_RET(wa->h->Decrypt(wa->h, &kb, &eps, &ctb, &ptb) == HKS_SUCCESS &&
                  ptb.dataLen == 48U && memcmp(pt, plain, 48U) == 0,
                  "tsan Decrypt", (void *)4);

        uint8_t rnd[16];
        struct HuksBlob rb = { rnd, sizeof(rnd) };
        struct HuksParamSet rps = { NULL, 0U };
        CHECK_RET(wa->h->GenerateRandom(wa->h, &rps, &rb) == HKS_SUCCESS && rb.dataLen == 16U,
                  "tsan GenerateRandom", (void *)5);
    }
    return NULL;
}

static void test_t7_tsan_concurrent(struct IHuks *h)
{
    uint8_t key[2048];
    uint32_t klen = 0;
    CHECK(gen_aes_key(h, "tsan_aes", 256U,
                      HKS_KEY_PURPOSE_ENCRYPT | HKS_KEY_PURPOSE_DECRYPT |
                      HKS_KEY_PURPOSE_WRAP | HKS_KEY_PURPOSE_UNWRAP,
                      HKS_MODE_GCM, HKS_PADDING_NONE, 0U,
                      key, sizeof(key), &klen) == HKS_SUCCESS, "gen tsan AES key");
    pthread_t th[4];
    worker_arg_t wa[4];
    for (int i = 0; i < 4; ++i) {
        wa[i].h = h; wa[i].key = key; wa[i].klen = klen; wa[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, tsan_huks_worker, &wa[i]) == 0, "spawn tsan worker");
    }
    for (int i = 0; i < 4; ++i) {
        void *rv = NULL;
        CHECK(pthread_join(th[i], &rv) == 0 && rv == NULL, "tsan worker ok");
    }
    CHECK(dijun_km_active_session_count() == 0U, "no leaked T7 sessions");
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
    snprintf(out->keymint_author, sizeof(out->keymint_author), "DijunHostTest");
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

static int32_t mock_km3_del_key(const uint8_t *kb, uint32_t len)
{
    (void)kb; (void)len;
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
        fprintf(stderr, "Usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    (void)mkdir(td, 0755);
    setenv("DIJUN_REQUIRE_HW_TEE", "1", 1);
    aidl_km3_set_mock_ops(&k_mock_ops);

    int fd_before = count_open_fds();

    test_t1_socket_0660_symlink_external_peercred(td);
    test_t2_diag_log_symlink_and_fifo_guard(td);

    char sdir[128], stdir[128];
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
        fprintf(stderr, "[FAIL] main bridge create failed\n");
        return 1;
    }
    pthread_t bth;
    if (pthread_create(&bth, NULL, bridge_thread_fn, br) != 0) {
        dijun_sec_bridge_destroy(br);
        return 1;
    }

    struct IHuks *h = HuksImplGetInstance();
    if (!h) {
        fprintf(stderr, "[FAIL] HuksImplGetInstance returned NULL\n");
        g_failed++;
    } else {
        uint32_t maj = 0, min = 0;
        if (h->GetVersionV1_2(h, &maj, &min) != 0 || maj != 1U || min != 2U) {
            fprintf(stderr, "[FAIL] GetVersionV1_2 != 1.2\n");
            g_failed++;
        } else {
            g_passed++;
        }
        if (h->ModuleInit(h) != HKS_SUCCESS) {
            fprintf(stderr, "[FAIL] ModuleInit failed\n");
            g_failed++;
        } else {
            g_passed++;
            test_t3_streaming_aes_gcm(h);
            test_t4_streaming_cbc_ctr_ecb_and_guards(h);
            test_t5_purpose_bitmasks_tag_oob_and_user_auth(h);
            test_t6_reaper_and_lru_eviction(h, br);
            test_t7_tsan_concurrent(h);
            (void)h->ModuleDestroy(h);
        }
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
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n",
                fd_before, fd_after, fd_delta);
        g_failed++;
    }

    printf("TEST_MOD08_HUKS_MITEE: passed=%d failed=%d fd_delta=%d\n",
           g_passed, g_failed, fd_delta);
    return g_failed == 0 ? 0 : 1;
}
