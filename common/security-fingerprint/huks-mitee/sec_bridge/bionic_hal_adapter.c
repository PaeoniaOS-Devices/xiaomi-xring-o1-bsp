/* SPDX-License-Identifier: Apache-2.0
 * bionic_hal_adapter.c — Bionic [vendor] KeyMint/Gatekeeper/Goodix Fingerprint Adapter
 *
 * Strictly enforces:
 *   - ZERO /dev/rpmb0 opens/writes and ZERO rpmb_program_key ioctl calls.
 *   - Goodix ultrasonic sensor (fingerprint.goodix_us.so / mi_fp.ko):
 *     oled_hbm_spot_requested is ALWAYS 0 (no OLED burn-in risk).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "bionic_hal_adapter.h"
#include "crypto_dyn.h"
#include "../common/aidl_km3_gk_client.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>

#define NETLINK_MI_FP 29 /* Verified from mi_fp.ko DTS: xiaomi,xiaomi-fp netlink-event = 0x1d */

/* Strict ascending lock hierarchy (zero AB-BA cycles):
 *   1. g_gk_op_mu    : serializes mutating Gatekeeper IPC (ENROLL / VERIFY / DELETE)
 *   2. g_bio_disk_mu : serializes bio_state.bin load/save (never held across gk1_* IPC)
 *   3. g_gk_mu       : short memory-only lock for g_pin_rec / g_next_pin_tid / g_pin_lockout_until_ms
 *   4. g_fp_mu       : short memory-only lock for FP templates / active op / lockout / salt
 *   5. g_km_mu       : leaf lock inside crypto_dyn.c (never held above any bio lock)
 */
static pthread_mutex_t g_gk_op_mu    = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_bio_disk_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_gk_mu       = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_fp_mu       = PTHREAD_MUTEX_INITIALIZER;
static void *g_binder_ndk_dl = NULL;
static struct dijun_hal_probe_state g_hal_state;

/* Gatekeeper PIN state (hardware-backed via IGatekeeper/default) */
struct gk_pin_record {
    bool     enrolled;
    uint32_t uid;
    uint32_t pin_digits;
    uint64_t template_id;
    uint64_t sec_user_id;
    uint64_t auth_sub_type;
    uint8_t  gk_handle[256];
    uint32_t gk_handle_len;
    int32_t  remain_attempts;
    int32_t  lockout_duration_ms;
    uint8_t  executor_pub_key[32];
};

static struct gk_pin_record g_pin_rec;
static uint64_t g_next_pin_tid = 0x50494E0000000001ULL;

/* Goodix Ultrasonic Fingerprint state */
#define DIJUN_MAX_FP_TEMPLATES 5
struct fp_template_rec {
    bool     valid;
    uint64_t template_id;
    uint32_t user_id;
    uint8_t  sample_digest[32]; /* Salted HMAC-SHA256 of acoustic feature vector */
};

struct fp_active_op {
    bool     active;
    int      owner_fd;
    uint16_t op_kind; /* ENROLL_START / AUTHENTICATE / IDENTIFY */
    uint64_t schedule_id;
    uint64_t challenge;
    uint32_t user_id;
    uint32_t total_steps;
    uint32_t template_count;
    uint64_t template_ids[8];
};

static struct fp_template_rec g_fp_tmpls[DIJUN_MAX_FP_TEMPLATES];
static struct fp_active_op g_fp_op;
static uint32_t g_fp_active_op_cnt = 0u;
static uint64_t g_next_fp_tid = 0x4758555300000001ULL;
static int32_t  g_fp_remain_attempts = 5;
static int32_t  g_fp_lockout_ms = 0;
static int32_t  g_fp_screen_state = 1; /* 1 = SCREEN_ON, 0 = SCREEN_OFF */
static uint32_t g_fp_templates_locked = 0;
static uint8_t  g_fp_pub_key[32];
static uint8_t  g_bio_hmac_salt[32];
static char     g_last_enroll_progress[96] = DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON;
static char     g_bio_state_dir[256] = "";
static bool     g_bio_state_synced = false;
static bool     g_bio_has_disk_state = false;
static int      g_bio_disk_err = 0; /* 0=OK, 1=TRANSIENT, 2=CORRUPT */
static uint64_t g_pin_lockout_until_ms = 0ULL;
static uint64_t g_fp_lockout_until_ms = 0ULL;
#ifdef DIJUN_HOST_TEST_BUILD
static uint64_t g_test_mono_offset_ms = 0ULL;
#endif

#define DIJUN_BIO_DISK_ERR_OK          0
#define DIJUN_BIO_DISK_ERR_TRANSIENT   1
#define DIJUN_BIO_DISK_ERR_CORRUPT     2
#define DIJUN_BIO_LOAD_WAIT_DEFAULT_MS 1500u

#define DIJUN_BIO_STATE_MAGIC     0x444A4253u /* "DJBS" */
#define DIJUN_BIO_STATE_VERSION   2u
#define DIJUN_BIO_SEALED_MAGIC    0x444A4257u /* "DJBW" */
#define DIJUN_PIN_TID_PREFIX_MASK 0xFFFFFFFF00000000ULL
#define DIJUN_PIN_TID_PREFIX_VAL  0x50494E0000000000ULL /* "PIN\0" << 32 */
#define DIJUN_PIN_TID_MIN_VALID   0x50494E0000000001ULL

struct bio_fp_disk_rec {
    uint8_t  valid;
    uint8_t  pad[3];
    uint32_t user_id;
    uint64_t template_id;
    uint8_t  sample_digest[32];
} __attribute__((packed));

struct bio_persist_blob {
    uint32_t magic;
    uint32_t version;
    uint64_t next_pin_tid;
    uint64_t next_fp_tid;
    uint8_t  bio_hmac_salt[32];
    uint8_t  fp_pub_key[32];
    int32_t  fp_remain_attempts;
    int32_t  fp_lockout_ms;
    uint32_t fp_templates_locked;
    uint8_t  pin_enrolled;
    uint8_t  pin_pad[3];
    uint32_t pin_uid;
    uint64_t pin_template_id;
    uint64_t pin_sec_user_id;
    uint64_t pin_auth_sub_type;
    uint32_t pin_gk_handle_len;
    uint8_t  pin_gk_handle[256];
    int32_t  pin_remain_attempts;
    int32_t  pin_lockout_duration_ms;
    uint8_t  pin_executor_pub_key[32];
    struct bio_fp_disk_rec fp_tmpls[DIJUN_MAX_FP_TEMPLATES];
} __attribute__((packed));

struct bio_sealed_disk_hdr {
    uint32_t magic;
    uint32_t version;
    uint8_t  nonce[12];
    uint32_t ct_len;
} __attribute__((packed));

static void wipe_mem(void *p, size_t n);
static uint64_t monotonic_ms(void);

DIJUN_STATIC_ASSERT(offsetof(struct bio_persist_blob, pin_uid) == 104,
                    "bio_persist_blob layout must stay 100% binary compatible with live DJBW v2");

static uint32_t default_pin_digits_for_subtype(uint64_t auth_sub_type)
{
    if (auth_sub_type == 10003ULL) {
        return 4u;
    }
    return 6u;
}

static bool bio_state_file_exists_locked(void)
{
    if (g_bio_state_dir[0] == '\0') {
        return false;
    }
    char path[320];
    snprintf(path, sizeof(path), "%s/bio_state.bin", g_bio_state_dir);
    struct stat st;
    if (lstat(path, &st) == 0) {
        return true;
    }
    return (errno != ENOENT);
}

static uint32_t g_bio_tmp_seq = 0u;

static bool bio_state_is_unsynced_with_disk(void)
{
    return !__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&g_bio_has_disk_state, __ATOMIC_ACQUIRE);
}

static int32_t bio_state_unsynced_err(void)
{
    if (!bio_state_is_unsynced_with_disk()) {
        return 0;
    }
    return (__atomic_load_n(&g_bio_disk_err, __ATOMIC_ACQUIRE) == DIJUN_BIO_DISK_ERR_CORRUPT)
           ? -EBADMSG : -EAGAIN;
}

static uint64_t bio_raw_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void bio_sleep_ms(uint32_t ms)
{
    if (ms == 0u) {
        return;
    }
    uint64_t end = bio_raw_mono_ms() + (uint64_t)ms;
    for (;;) {
        uint64_t now = bio_raw_mono_ms();
        if (now >= end) {
            break;
        }
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)((rem % 1000ULL) * 1000000ULL);
        if (nanosleep(&ts, NULL) == 0 || errno != EINTR) {
            break;
        }
    }
}

static uint32_t bio_load_wait_budget_ms(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_BIO_LOAD_WAIT_MS");
    if (ov && ov[0] != '\0') {
        char *ep = NULL;
        unsigned long v = strtoul(ov, &ep, 10);
        if (ep != ov && *ep == '\0') {
            return (v > 10000UL) ? 10000u : (uint32_t)v;
        }
    }
#endif
    return DIJUN_BIO_LOAD_WAIT_DEFAULT_MS;
}

static bool save_bio_state_disk_locked(bool nonblock)
{
    if (g_bio_state_dir[0] == '\0') {
        return true;
    }
    if (!nonblock && !dijun_crypto_hw_is_ready()) {
        return false;
    }
    /* Guard against overwriting an existing sealed bio_state.bin on disk before
     * lazy-load has unsealed it when KeyMint came online after daemon startup. */
    if (!__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE) && bio_state_file_exists_locked()) {
        __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
        return false;
    }
    struct bio_persist_blob b;
    memset(&b, 0, sizeof(b));
    b.magic   = DIJUN_BIO_STATE_MAGIC;
    b.version = DIJUN_BIO_STATE_VERSION;

    pthread_mutex_lock(&g_gk_mu);
    pthread_mutex_lock(&g_fp_mu);
    b.next_pin_tid            = g_next_pin_tid;
    b.next_fp_tid             = g_next_fp_tid;
    memcpy(b.bio_hmac_salt, g_bio_hmac_salt, sizeof(b.bio_hmac_salt));
    memcpy(b.fp_pub_key, g_fp_pub_key, sizeof(b.fp_pub_key));
    b.fp_remain_attempts      = g_fp_remain_attempts;
    b.fp_lockout_ms           = g_fp_lockout_ms;
    b.fp_templates_locked     = g_fp_templates_locked;
    b.pin_enrolled            = g_pin_rec.enrolled ? 1u : 0u;
    /* Store pin_digits in previously zero-padded pin_pad[0] without changing sizeof(bio_persist_blob) */
    b.pin_pad[0]              = (g_pin_rec.enrolled && g_pin_rec.pin_digits >= 4u && g_pin_rec.pin_digits <= 64u)
                                ? (uint8_t)g_pin_rec.pin_digits : 0u;
    b.pin_uid                 = g_pin_rec.uid;
    b.pin_template_id         = g_pin_rec.template_id;
    b.pin_sec_user_id         = g_pin_rec.sec_user_id;
    b.pin_auth_sub_type       = g_pin_rec.auth_sub_type;
    b.pin_gk_handle_len       = (g_pin_rec.gk_handle_len <= sizeof(b.pin_gk_handle))
                                ? g_pin_rec.gk_handle_len : 0u;
    if (b.pin_gk_handle_len > 0u) {
        memcpy(b.pin_gk_handle, g_pin_rec.gk_handle, b.pin_gk_handle_len);
    }
    b.pin_remain_attempts     = g_pin_rec.remain_attempts;
    b.pin_lockout_duration_ms = g_pin_rec.lockout_duration_ms;
    memcpy(b.pin_executor_pub_key, g_pin_rec.executor_pub_key, sizeof(b.pin_executor_pub_key));
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        b.fp_tmpls[i].valid       = g_fp_tmpls[i].valid ? 1u : 0u;
        b.fp_tmpls[i].user_id     = g_fp_tmpls[i].user_id;
        b.fp_tmpls[i].template_id = g_fp_tmpls[i].template_id;
        memcpy(b.fp_tmpls[i].sample_digest, g_fp_tmpls[i].sample_digest, 32);
    }
    pthread_mutex_unlock(&g_fp_mu);
    pthread_mutex_unlock(&g_gk_mu);

    static const uint8_t bio_aad[] = "DIJUN_BIO_STATE_V2";
    uint8_t sealed_buf[sizeof(struct bio_sealed_disk_hdr) + sizeof(struct bio_persist_blob) + 64u];
    struct bio_sealed_disk_hdr shdr;
    memset(&shdr, 0, sizeof(shdr));
    shdr.magic   = DIJUN_BIO_SEALED_MAGIC;
    shdr.version = DIJUN_BIO_STATE_VERSION;
    uint32_t ct_len = 0;
    int s_rc = nonblock
        ? dijun_crypto_hw_seal_blob_nonblock(bio_aad, (uint32_t)(sizeof(bio_aad) - 1u),
                                             (const uint8_t *)&b, (uint32_t)sizeof(b),
                                             shdr.nonce,
                                             sealed_buf + sizeof(shdr),
                                             (uint32_t)(sizeof(sealed_buf) - sizeof(shdr)),
                                             &ct_len)
        : dijun_crypto_hw_seal_blob(bio_aad, (uint32_t)(sizeof(bio_aad) - 1u),
                                    (const uint8_t *)&b, (uint32_t)sizeof(b),
                                    shdr.nonce,
                                    sealed_buf + sizeof(shdr),
                                    (uint32_t)(sizeof(sealed_buf) - sizeof(shdr)),
                                    &ct_len);
    if (s_rc != 0) {
        wipe_mem(&b, sizeof(b));
        wipe_mem(sealed_buf, sizeof(sealed_buf));
        return false;
    }
    shdr.ct_len = ct_len;
    memcpy(sealed_buf, &shdr, sizeof(shdr));
    size_t total = sizeof(shdr) + (size_t)ct_len;
    wipe_mem(&b, sizeof(b));

    char path[320], tmp[360];
    uint32_t seq = ++g_bio_tmp_seq;
    snprintf(path, sizeof(path), "%s/bio_state.bin", g_bio_state_dir);
    snprintf(tmp, sizeof(tmp), "%s/bio_state.bin.tmp.%ld.%u", g_bio_state_dir, (long)getpid(), seq);
    bool persisted = false;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        size_t off = 0;
        bool ok = true;
        while (off < total) {
            ssize_t n = write(fd, sealed_buf + off, total - off);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                ok = false;
                break;
            }
            off += (size_t)n;
        }
        if (ok && fsync(fd) == 0) {
            close(fd);
            if (rename(tmp, path) == 0) {
                persisted = true;
                __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
            } else {
                unlink(tmp);
            }
        } else {
            close(fd);
            unlink(tmp);
        }
    }
    wipe_mem(sealed_buf, sizeof(sealed_buf));
    return persisted;
}

static bool save_bio_state(bool nonblock)
{
    if (nonblock) {
        if (pthread_mutex_trylock(&g_bio_disk_mu) != 0) {
            return false;
        }
    } else {
        pthread_mutex_lock(&g_bio_disk_mu);
    }
    bool ok = save_bio_state_disk_locked(nonblock);
    pthread_mutex_unlock(&g_bio_disk_mu);
    return ok;
}

struct bio_persist_blob_v1_legacy {
    uint32_t magic;
    uint32_t version;
    uint64_t next_pin_tid;
    uint64_t next_fp_tid;
    uint8_t  bio_hmac_salt[32];
    uint8_t  fp_pub_key[32];
    int32_t  fp_remain_attempts;
    int32_t  fp_lockout_ms;
    uint32_t fp_templates_locked;
    uint8_t  pin_enrolled;
    uint8_t  pin_pad[3];
    uint64_t pin_template_id;
    uint64_t pin_sec_user_id;
    uint64_t pin_auth_sub_type;
    uint8_t  pin_salt[16];
    uint8_t  pin_mac[32];
    int32_t  pin_remain_attempts;
    int32_t  pin_lockout_duration_ms;
    uint8_t  pin_executor_pub_key[32];
    struct bio_fp_disk_rec fp_tmpls[DIJUN_MAX_FP_TEMPLATES];
    uint8_t  mac[32];
} __attribute__((packed));

static bool load_bio_state_disk_locked(bool nonblock, bool *out_busy, int *out_disk_err,
                                       uint32_t *out_pin_enr, uint32_t *out_fp_cnt)
{
    if (out_busy) *out_busy = false;
    if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_TRANSIENT;
    if (out_pin_enr) *out_pin_enr = 0u;
    if (out_fp_cnt) *out_fp_cnt = 0u;
    if (g_bio_state_dir[0] == '\0') {
        if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_OK;
        return false;
    }
    char path[320];
    snprintf(path, sizeof(path), "%s/bio_state.bin", g_bio_state_dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int oerr = errno;
        if (oerr == ENOENT) {
            __atomic_store_n(&g_bio_has_disk_state, false, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
            if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_OK;
        } else if (oerr == ELOOP) {
            __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
            if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        } else {
            __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
        }
        return false;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
        if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        return false;
    }
    uint8_t raw[sizeof(struct bio_sealed_disk_hdr) + sizeof(struct bio_persist_blob) + 64u];
    size_t off = 0;
    bool read_io_err = false;
    while (off < sizeof(raw)) {
        ssize_t n = read(fd, raw + off, sizeof(raw) - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) read_io_err = true;
            break;
        }
        off += (size_t)n;
    }
    bool oversized = false;
    if (!read_io_err && off == sizeof(raw)) {
        uint8_t extra = 0u;
        ssize_t en = read(fd, &extra, 1u);
        if (en > 0) {
            oversized = true;
        } else if (en < 0 && errno != EINTR) {
            read_io_err = true;
        }
    }
    close(fd);
    __atomic_store_n(&g_bio_has_disk_state, true, __ATOMIC_RELEASE);
    if (read_io_err) {
        wipe_mem(raw, sizeof(raw));
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
        return false;
    }
    if (oversized || off < sizeof(struct bio_sealed_disk_hdr)) {
        wipe_mem(raw, sizeof(raw));
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
        if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        return false;
    }

    /* Seamless SA 931 migration: detect legacy DJBS v1 bio_state.bin and upgrade to DJBW v2 */
    uint32_t raw_magic = 0;
    memcpy(&raw_magic, raw, sizeof(raw_magic));
    if (raw_magic == DIJUN_BIO_STATE_MAGIC && off == sizeof(struct bio_persist_blob_v1_legacy)) {
        struct bio_persist_blob_v1_legacy v1;
        memcpy(&v1, raw, sizeof(v1));
        wipe_mem(raw, sizeof(raw));
        if (v1.version == 1u) {
            uint8_t expect_mac[32];
            int mrc = nonblock
                ? dijun_crypto_legacy_seal_mac_nonblock((const uint8_t *)&v1,
                                                        offsetof(struct bio_persist_blob_v1_legacy, mac),
                                                        expect_mac)
                : dijun_crypto_legacy_seal_mac((const uint8_t *)&v1,
                                               offsetof(struct bio_persist_blob_v1_legacy, mac),
                                               expect_mac);
            if (mrc == -EBUSY) {
                if (out_busy) *out_busy = true;
                __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
                wipe_mem(&v1, sizeof(v1));
                return false;
            }
            if (mrc == 0) {
                uint8_t diff = 0u;
                for (int i = 0; i < 32; ++i) diff |= (uint8_t)(expect_mac[i] ^ v1.mac[i]);
                wipe_mem(expect_mac, sizeof(expect_mac));
                if (diff == 0u) {
                    uint32_t fp_cnt = 0u;
                    pthread_mutex_lock(&g_gk_mu);
                    pthread_mutex_lock(&g_fp_mu);
                    g_next_pin_tid            = v1.next_pin_tid ? v1.next_pin_tid : 0x50494E0000000001ULL;
                    g_next_fp_tid             = v1.next_fp_tid ? v1.next_fp_tid : 0x4758555300000001ULL;
                    memcpy(g_bio_hmac_salt, v1.bio_hmac_salt, sizeof(g_bio_hmac_salt));
                    memcpy(g_fp_pub_key, v1.fp_pub_key, sizeof(g_fp_pub_key));
                    g_fp_remain_attempts      = v1.fp_remain_attempts;
                    g_fp_lockout_ms           = v1.fp_lockout_ms;
                    g_fp_templates_locked     = v1.fp_templates_locked;
                    g_pin_rec.enrolled        = (v1.pin_enrolled != 0);
                    g_pin_rec.uid             = 0u;
                    g_pin_rec.template_id     = v1.pin_template_id;
                    g_pin_rec.sec_user_id     = v1.pin_sec_user_id;
                    g_pin_rec.auth_sub_type   = v1.pin_auth_sub_type;
                    g_pin_rec.pin_digits      = g_pin_rec.enrolled
                                                ? default_pin_digits_for_subtype(g_pin_rec.auth_sub_type) : 0u;
                    g_pin_rec.gk_handle_len   = 0u;
                    g_pin_rec.remain_attempts     = v1.pin_remain_attempts;
                    g_pin_rec.lockout_duration_ms = v1.pin_lockout_duration_ms;
                    memcpy(g_pin_rec.executor_pub_key, v1.pin_executor_pub_key, sizeof(g_pin_rec.executor_pub_key));
                    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                        g_fp_tmpls[i].valid       = (v1.fp_tmpls[i].valid != 0);
                        g_fp_tmpls[i].user_id     = v1.fp_tmpls[i].user_id;
                        g_fp_tmpls[i].template_id = v1.fp_tmpls[i].template_id;
                        memcpy(g_fp_tmpls[i].sample_digest, v1.fp_tmpls[i].sample_digest, 32);
                        if (g_fp_tmpls[i].valid) fp_cnt++;
                    }
                    uint32_t pin_enr = g_pin_rec.enrolled ? 1u : 0u;
                    pthread_mutex_unlock(&g_fp_mu);
                    pthread_mutex_unlock(&g_gk_mu);
                    wipe_mem(&v1, sizeof(v1));
                    __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
                    __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
                    /* Re-seal under hardware MiTEE KeyMint V3 hw_wrap.km3blob */
                    (void)save_bio_state_disk_locked(nonblock);
                    if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_OK;
                    if (out_pin_enr) *out_pin_enr = pin_enr;
                    if (out_fp_cnt) *out_fp_cnt = fp_cnt;
                    dijun_sec_diag_log_event("bio", "MIGRATE_DJBS_TO_DJBW", 0, 1u, 2u, 0u, 0u, "ok");
                    return true;
                }
                __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
                if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
            } else if (mrc == -ENOENT &&
                       (nonblock ? dijun_crypto_hw_is_ready_nonblock() : dijun_crypto_hw_is_ready())) {
                __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
                if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
            } else {
                __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
            }
        } else {
            __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
            if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        }
        wipe_mem(&v1, sizeof(v1));
        return false;
    }

    struct bio_sealed_disk_hdr shdr;
    memcpy(&shdr, raw, sizeof(shdr));
    if (shdr.magic != DIJUN_BIO_SEALED_MAGIC || shdr.version != DIJUN_BIO_STATE_VERSION ||
        shdr.ct_len < 16u || sizeof(shdr) + (size_t)shdr.ct_len != off) {
        wipe_mem(raw, sizeof(raw));
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
        if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        return false;
    }
    if (!nonblock && !dijun_crypto_hw_is_ready()) {
        wipe_mem(raw, sizeof(raw));
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
        return false;
    }
    static const uint8_t bio_aad[] = "DIJUN_BIO_STATE_V2";
    struct bio_persist_blob b;
    uint32_t plen = 0;
    int urc = nonblock
        ? dijun_crypto_hw_unseal_blob_nonblock(bio_aad, (uint32_t)(sizeof(bio_aad) - 1u),
                                               shdr.nonce, raw + sizeof(shdr), shdr.ct_len,
                                               (uint8_t *)&b, (uint32_t)sizeof(b), &plen)
        : dijun_crypto_hw_unseal_blob(bio_aad, (uint32_t)(sizeof(bio_aad) - 1u),
                                      shdr.nonce, raw + sizeof(shdr), shdr.ct_len,
                                      (uint8_t *)&b, (uint32_t)sizeof(b), &plen);
    wipe_mem(raw, sizeof(raw));
    if (urc == -EBUSY) {
        if (out_busy) *out_busy = true;
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_TRANSIENT, __ATOMIC_RELEASE);
        wipe_mem(&b, sizeof(b));
        return false;
    }
    if (urc != 0) {
        int derr = (urc == HKS_ERROR_VERIFICATION_FAILED ||
                    urc == HKS_ERROR_INVALID_ARGUMENT ||
                    urc == HKS_ERROR_BUFFER_TOO_SMALL)
                   ? DIJUN_BIO_DISK_ERR_CORRUPT
                   : DIJUN_BIO_DISK_ERR_TRANSIENT;
        __atomic_store_n(&g_bio_disk_err, derr, __ATOMIC_RELEASE);
        if (out_disk_err) *out_disk_err = derr;
        wipe_mem(&b, sizeof(b));
        return false;
    }
    if (plen != sizeof(b) ||
        b.magic != DIJUN_BIO_STATE_MAGIC || b.version != DIJUN_BIO_STATE_VERSION) {
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_CORRUPT, __ATOMIC_RELEASE);
        if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_CORRUPT;
        wipe_mem(&b, sizeof(b));
        return false;
    }

    uint64_t now_ms = monotonic_ms();
    uint32_t fp_cnt = 0u;
    pthread_mutex_lock(&g_gk_mu);
    pthread_mutex_lock(&g_fp_mu);
    g_next_pin_tid            = b.next_pin_tid ? b.next_pin_tid : 0x50494E0000000001ULL;
    g_next_fp_tid             = b.next_fp_tid ? b.next_fp_tid : 0x4758555300000001ULL;
    memcpy(g_bio_hmac_salt, b.bio_hmac_salt, sizeof(g_bio_hmac_salt));
    memcpy(g_fp_pub_key, b.fp_pub_key, sizeof(g_fp_pub_key));
    g_fp_remain_attempts      = b.fp_remain_attempts;
    g_fp_lockout_ms           = b.fp_lockout_ms;
    g_fp_templates_locked     = b.fp_templates_locked;
    g_pin_rec.enrolled        = (b.pin_enrolled != 0);
    g_pin_rec.uid             = b.pin_uid;
    g_pin_rec.template_id     = b.pin_template_id;
    if (g_pin_rec.enrolled &&
        (g_pin_rec.template_id & DIJUN_PIN_TID_PREFIX_MASK) == DIJUN_PIN_TID_PREFIX_VAL &&
        g_pin_rec.template_id < (DIJUN_PIN_TID_PREFIX_VAL | 0xFFFFFFFFULL) &&
        g_next_pin_tid <= g_pin_rec.template_id) {
        g_next_pin_tid = g_pin_rec.template_id + 1ULL;
    }
    g_pin_rec.sec_user_id     = b.pin_sec_user_id;
    g_pin_rec.auth_sub_type   = b.pin_auth_sub_type;
    if (b.pin_pad[0] >= 4u && b.pin_pad[0] <= 64u) {
        g_pin_rec.pin_digits  = (uint32_t)b.pin_pad[0];
    } else {
        g_pin_rec.pin_digits  = g_pin_rec.enrolled
                                ? default_pin_digits_for_subtype(g_pin_rec.auth_sub_type) : 0u;
    }
    g_pin_rec.gk_handle_len   = (b.pin_gk_handle_len <= sizeof(g_pin_rec.gk_handle))
                                ? b.pin_gk_handle_len : 0u;
    if (g_pin_rec.gk_handle_len > 0u) {
        memcpy(g_pin_rec.gk_handle, b.pin_gk_handle, g_pin_rec.gk_handle_len);
    }
    g_pin_rec.remain_attempts     = b.pin_remain_attempts;
    g_pin_rec.lockout_duration_ms = b.pin_lockout_duration_ms;
    memcpy(g_pin_rec.executor_pub_key, b.pin_executor_pub_key, sizeof(g_pin_rec.executor_pub_key));
    g_pin_lockout_until_ms = (g_pin_rec.remain_attempts <= 0 || g_pin_rec.lockout_duration_ms > 0)
        ? (now_ms + (uint64_t)(g_pin_rec.lockout_duration_ms > 0 ? g_pin_rec.lockout_duration_ms : 30000))
        : 0ULL;
    g_fp_lockout_until_ms = (g_fp_remain_attempts <= 0 || g_fp_lockout_ms > 0)
        ? (now_ms + (uint64_t)(g_fp_lockout_ms > 0 ? g_fp_lockout_ms : 30000))
        : 0ULL;
    for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
        g_fp_tmpls[i].valid       = (b.fp_tmpls[i].valid != 0);
        g_fp_tmpls[i].user_id     = b.fp_tmpls[i].user_id;
        g_fp_tmpls[i].template_id = b.fp_tmpls[i].template_id;
        memcpy(g_fp_tmpls[i].sample_digest, b.fp_tmpls[i].sample_digest, 32);
        if (g_fp_tmpls[i].valid) fp_cnt++;
    }
    uint32_t pin_enr = g_pin_rec.enrolled ? 1u : 0u;
    pthread_mutex_unlock(&g_fp_mu);
    pthread_mutex_unlock(&g_gk_mu);
    wipe_mem(&b, sizeof(b));
    __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
    if (out_disk_err) *out_disk_err = DIJUN_BIO_DISK_ERR_OK;
    if (out_pin_enr) *out_pin_enr = pin_enr;
    if (out_fp_cnt) *out_fp_cnt = fp_cnt;
    return true;
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t base = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#ifdef DIJUN_HOST_TEST_BUILD
    base += __atomic_load_n(&g_test_mono_offset_ms, __ATOMIC_ACQUIRE);
#endif
    return base;
}

#ifdef DIJUN_HOST_TEST_BUILD
void dijun_hal_test_advance_clock_ms(uint64_t delta_ms)
{
    __atomic_fetch_add(&g_test_mono_offset_ms, delta_ms, __ATOMIC_ACQ_REL);
}

void dijun_hal_test_reset_clock(void)
{
    __atomic_store_n(&g_test_mono_offset_ms, 0ULL, __ATOMIC_RELEASE);
}
#endif

static void ensure_bio_state_loaded_timed(bool nonblock, uint32_t max_wait_ms)
{
    if (__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint64_t deadline = (nonblock && max_wait_ms > 0u)
                        ? (bio_raw_mono_ms() + (uint64_t)max_wait_ms) : 0ULL;
    static const uint32_t k_steps[] = { 10u, 20u, 40u, 50u };
    size_t sidx = 0u;
    bool saw_busy = false;
    for (;;) {
        if (__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE)) {
            return;
        }
        if (nonblock) {
            if (pthread_mutex_trylock(&g_bio_disk_mu) != 0) {
                saw_busy = true;
                if (max_wait_ms == 0u) {
                    return;
                }
                uint64_t now = bio_raw_mono_ms();
                if (now >= deadline) {
                    dijun_sec_diag_log_event("bio", "LAZY_LOAD", -EAGAIN, 0u, 0u, 0u, 0u, "disk_mu_busy");
                    return;
                }
                uint32_t step = k_steps[sidx];
                if (sidx + 1u < sizeof(k_steps) / sizeof(k_steps[0])) sidx++;
                uint64_t rem = deadline - now;
                bio_sleep_ms((rem < (uint64_t)step) ? (uint32_t)rem : step);
                continue;
            }
        } else {
            pthread_mutex_lock(&g_bio_disk_mu);
        }
        if (__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE) || g_bio_state_dir[0] == '\0') {
            pthread_mutex_unlock(&g_bio_disk_mu);
            return;
        }
        bool exists = bio_state_file_exists_locked();
        __atomic_store_n(&g_bio_has_disk_state, exists, __ATOMIC_RELEASE);
        if (exists) {
            bool busy = false;
            int derr = DIJUN_BIO_DISK_ERR_TRANSIENT;
            uint32_t pin_enr = 0u, fp_cnt = 0u;
            bool loaded = load_bio_state_disk_locked(nonblock, &busy, &derr, &pin_enr, &fp_cnt);
            pthread_mutex_unlock(&g_bio_disk_mu);
            if (loaded) {
                dijun_sec_diag_log_event("bio", "LAZY_LOAD", 0, 0u, pin_enr, fp_cnt, 0u, "ok");
                return;
            }
            if (derr == DIJUN_BIO_DISK_ERR_CORRUPT) {
                dijun_sec_diag_log_event("bio", "LAZY_LOAD", -EBADMSG, 0u, 0u, 0u, 0u, "unseal_corrupt");
                return;
            }
            if (busy && nonblock && max_wait_ms > 0u) {
                saw_busy = true;
                uint64_t now = bio_raw_mono_ms();
                if (now < deadline) {
                    uint32_t step = k_steps[sidx];
                    if (sidx + 1u < sizeof(k_steps) / sizeof(k_steps[0])) sidx++;
                    uint64_t rem = deadline - now;
                    bio_sleep_ms((rem < (uint64_t)step) ? (uint32_t)rem : step);
                    continue;
                }
            }
            dijun_sec_diag_log_event("bio", "LAZY_LOAD", (busy || saw_busy) ? -EAGAIN : -1,
                                     0u, 0u, 0u, 0u, (busy || saw_busy) ? "km_busy" : "unseal_err");
            return;
        }
        __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
        bool hw_ready = nonblock ? dijun_crypto_hw_is_ready_nonblock() : dijun_crypto_hw_is_ready();
        if (hw_ready) {
            bool saved = save_bio_state_disk_locked(nonblock);
            if (saved) {
                __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&g_bio_disk_mu);
            if (saved) {
                dijun_sec_diag_log_event("bio", "LAZY_INIT", 0, 0u, 0u, 0u, 0u, "fresh");
            }
            return;
        }
        pthread_mutex_unlock(&g_bio_disk_mu);
        return;
    }
}

static bool refresh_pin_lockout_locked(void)
{
    if (g_pin_rec.remain_attempts > 0 && g_pin_rec.lockout_duration_ms <= 0) {
        g_pin_lockout_until_ms = 0ULL;
        return false;
    }
    uint64_t now = monotonic_ms();
    if (g_pin_lockout_until_ms == 0ULL) {
        uint64_t dur = (g_pin_rec.lockout_duration_ms > 0)
                       ? (uint64_t)g_pin_rec.lockout_duration_ms : 30000ULL;
        g_pin_lockout_until_ms = now + dur;
    }
    if (now >= g_pin_lockout_until_ms) {
        g_pin_rec.remain_attempts     = 5;
        g_pin_rec.lockout_duration_ms = 0;
        g_pin_lockout_until_ms        = 0ULL;
        return true;
    }
    uint64_t rem = g_pin_lockout_until_ms - now;
    g_pin_rec.lockout_duration_ms = (rem > 0x7fffffffULL) ? 0x7fffffff : (int32_t)rem;
    return false;
}

static bool refresh_fp_lockout_locked(void)
{
    if (!g_fp_templates_locked && g_fp_remain_attempts > 0 && g_fp_lockout_ms <= 0) {
        g_fp_lockout_until_ms = 0ULL;
        return false;
    }
    if (g_fp_templates_locked) {
        return false;
    }
    uint64_t now = monotonic_ms();
    if (g_fp_lockout_until_ms == 0ULL) {
        uint64_t dur = (g_fp_lockout_ms > 0) ? (uint64_t)g_fp_lockout_ms : 30000ULL;
        g_fp_lockout_until_ms = now + dur;
    }
    if (now >= g_fp_lockout_until_ms) {
        g_fp_remain_attempts  = 5;
        g_fp_lockout_ms       = 0;
        g_fp_lockout_until_ms = 0ULL;
        return true;
    }
    uint64_t rem = g_fp_lockout_until_ms - now;
    g_fp_lockout_ms = (rem > 0x7fffffffULL) ? 0x7fffffff : (int32_t)rem;
    return false;
}

static int64_t ensure_nonzero_gk_challenge(uint64_t raw_chal, uint64_t salt_id)
{
    if (raw_chal != 0ULL) {
        return (int64_t)raw_chal;
    }
    uint64_t mixed = 0x444A474B56524659ULL ^ (salt_id != 0ULL ? salt_id : monotonic_ms());
    mixed |= 1ULL;
    return (int64_t)mixed;
}

static void wipe_mem(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) *vp++ = 0;
}

/* Best-effort non-blocking screen state notification to mi_fp.ko NETLINK_MI_FP (29) */
static uint32_t notify_mi_fp_netlink(int32_t screen_on)
{
    if (!__atomic_load_n(&g_hal_state.xiaomi_fp_dev_present, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_MI_FP);
    if (nl < 0) {
        return 0;
    }
    struct {
        struct nlmsghdr nlh;
        int32_t cmd;
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(int32_t));
    msg.nlh.nlmsg_pid = (uint32_t)getpid();
    msg.cmd = screen_on ? 1 : 0;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    ssize_t sent = sendto(nl, &msg, msg.nlh.nlmsg_len, MSG_DONTWAIT | MSG_NOSIGNAL,
                          (struct sockaddr *)&dst, sizeof(dst));
    close(nl);
    return (sent > 0) ? 1u : 0u;
}

int dijun_hal_global_init(const char *state_dir, struct dijun_hal_probe_state *out_state)
{
    pthread_mutex_lock(&g_gk_op_mu);
    pthread_mutex_lock(&g_bio_disk_mu);
    pthread_mutex_lock(&g_gk_mu);
    pthread_mutex_lock(&g_fp_mu);
    if (state_dir && state_dir[0] != '\0') {
        snprintf(g_bio_state_dir, sizeof(g_bio_state_dir), "%s", state_dir);
    } else {
        g_bio_state_dir[0] = '\0';
    }
    memset(&g_hal_state, 0, sizeof(g_hal_state));

    struct stat st;
    if (stat("/dev/xiaomi-fp", &st) == 0 && S_ISCHR(st.st_mode)) {
        __atomic_store_n(&g_hal_state.xiaomi_fp_dev_present, true, __ATOMIC_RELEASE);
    }

    g_binder_ndk_dl = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (g_binder_ndk_dl) {
        g_hal_state.binder_ndk_loaded = true;
        typedef bool (*is_declared_fn)(const char *);
        is_declared_fn is_decl = (is_declared_fn)dlsym(g_binder_ndk_dl, "AServiceManager_isDeclared");
        if (is_decl) {
            g_hal_state.hw_keymint_declared =
                is_decl("android.hardware.security.keymint.IKeyMintDevice/default");
            g_hal_state.hw_gatekeeper_declared =
                is_decl("android.hardware.gatekeeper.IGatekeeper/default");
            g_hal_state.hw_fingerprint_declared =
                is_decl("android.hardware.biometrics.fingerprint.IFingerprint/default");
        }
    }

    memset(&g_pin_rec, 0, sizeof(g_pin_rec));
    g_pin_rec.remain_attempts = 5;
    dijun_crypto_rand_bytes(g_pin_rec.executor_pub_key, sizeof(g_pin_rec.executor_pub_key));

    memset(g_fp_tmpls, 0, sizeof(g_fp_tmpls));
    memset(&g_fp_op, 0, sizeof(g_fp_op));
    __atomic_store_n(&g_fp_active_op_cnt, 0u, __ATOMIC_RELEASE);
    g_fp_remain_attempts = 5;
    g_fp_lockout_ms = 0;
    g_fp_screen_state = 1;
    g_fp_templates_locked = 0;
    snprintf(g_last_enroll_progress, sizeof(g_last_enroll_progress), "%s", DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);
    __atomic_store_n(&g_bio_state_synced, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bio_has_disk_state, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
    g_pin_lockout_until_ms = 0ULL;
    g_fp_lockout_until_ms = 0ULL;
    dijun_crypto_rand_bytes(g_fp_pub_key, sizeof(g_fp_pub_key));
    dijun_crypto_rand_bytes(g_bio_hmac_salt, sizeof(g_bio_hmac_salt));
    uint32_t fp_present = g_hal_state.xiaomi_fp_dev_present ? 1u : 0u;
    if (out_state) {
        *out_state = g_hal_state;
    }
    pthread_mutex_unlock(&g_fp_mu);
    pthread_mutex_unlock(&g_gk_mu);

    bool has_disk_state = bio_state_file_exists_locked();
    __atomic_store_n(&g_bio_has_disk_state, has_disk_state, __ATOMIC_RELEASE);
    uint32_t pin_enr = 0u, fp_cnt = 0u;
    int init_derr = DIJUN_BIO_DISK_ERR_OK;
    bool bio_loaded = load_bio_state_disk_locked(false, NULL, &init_derr, &pin_enr, &fp_cnt);
    if (!bio_loaded && !has_disk_state && dijun_crypto_hw_is_ready()) {
        if (save_bio_state_disk_locked(false)) {
            __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&g_bio_disk_mu);
    pthread_mutex_unlock(&g_gk_op_mu);
    dijun_sec_diag_log_event("bio", "INIT", (init_derr == DIJUN_BIO_DISK_ERR_CORRUPT) ? -EBADMSG : 0,
                             0u, pin_enr, fp_cnt, fp_present,
                             bio_loaded ? "loaded"
                             : (init_derr == DIJUN_BIO_DISK_ERR_CORRUPT ? "corrupt"
                                : (has_disk_state ? "deferred" : "fresh")));
    return 0;
}

void dijun_hal_global_cleanup(void)
{
    pthread_mutex_lock(&g_gk_op_mu);
    pthread_mutex_lock(&g_bio_disk_mu);
    pthread_mutex_lock(&g_gk_mu);
    pthread_mutex_lock(&g_fp_mu);
    wipe_mem(&g_pin_rec, sizeof(g_pin_rec));
    wipe_mem(g_fp_tmpls, sizeof(g_fp_tmpls));
    wipe_mem(&g_fp_op, sizeof(g_fp_op));
    __atomic_store_n(&g_fp_active_op_cnt, 0u, __ATOMIC_RELEASE);
    wipe_mem(g_bio_hmac_salt, sizeof(g_bio_hmac_salt));
    g_bio_state_dir[0] = '\0';
    __atomic_store_n(&g_bio_state_synced, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bio_has_disk_state, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
    g_pin_lockout_until_ms = 0ULL;
    g_fp_lockout_until_ms = 0ULL;
    if (g_binder_ndk_dl) {
        dlclose(g_binder_ndk_dl);
        g_binder_ndk_dl = NULL;
    }
    pthread_mutex_unlock(&g_fp_mu);
    pthread_mutex_unlock(&g_gk_mu);
    pthread_mutex_unlock(&g_bio_disk_mu);
    pthread_mutex_unlock(&g_gk_op_mu);
}

uint32_t dijun_fp_reap_client_ops(int client_fd)
{
    uint32_t reaped = 0;
    pthread_mutex_lock(&g_fp_mu);
    if (g_fp_op.active && g_fp_op.owner_fd == client_fd) {
        wipe_mem(&g_fp_op, sizeof(g_fp_op));
        __atomic_store_n(&g_fp_active_op_cnt, 0u, __ATOMIC_RELEASE);
        reaped = 1;
    }
    pthread_mutex_unlock(&g_fp_mu);
    return reaped;
}

uint32_t dijun_fp_active_op_count(void)
{
    return __atomic_load_n(&g_fp_active_op_cnt, __ATOMIC_ACQUIRE);
}

static void fp_sign_local_auth_token(struct dijun_hw_auth_token *tok)
{
    if (!tok) return;
    tok->version = 0;
    memset(tok->hmac, 0, sizeof(tok->hmac));
    (void)dijun_crypto_hmac_sha256(g_bio_hmac_salt, sizeof(g_bio_hmac_salt),
                                   (const uint8_t *)tok,
                                   offsetof(struct dijun_hw_auth_token, hmac),
                                   tok->hmac);
}

int32_t dijun_gk_dispatch(uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req, uint32_t req_len,
                          uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len)
{
    *out_resp_len = 0;
    int32_t rc = 0;
    const char *gk_op = NULL;
    const char *gk_det = NULL;
    int32_t gk_diag_rc = 0;
    uint32_t gk_a0 = 0u, gk_a1 = 0u, gk_a2 = 0u;

    if (opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO) {
        ensure_bio_state_loaded_timed(true, bio_load_wait_budget_ms());
    } else {
        bool gk_ro_fast = (opcode == DIJUN_GK_OP_GET_PROPERTY ||
                           opcode == DIJUN_GK_OP_SET_FRAMEWORK_KEY);
        ensure_bio_state_loaded_timed(gk_ro_fast, 0u);
    }

    switch (opcode) {
    case DIJUN_GK_OP_GET_EXECUTOR_INFO:
    case DIJUN_GK_OP_GET_PROPERTY: {
        int32_t uerr = bio_state_unsynced_err();
        if (uerr != 0) {
            rc = uerr;
            gk_op = (opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO) ? "GET_EXEC" : "PROP";
            gk_diag_rc = rc;
            gk_det = (uerr == -EBADMSG) ? "bio_state_corrupt" : "bio_state_deferred";
            break;
        }
        pthread_mutex_lock(&g_gk_mu);
        bool need_save = refresh_pin_lockout_locked();
        if (resp_cap < sizeof(struct dijun_gk_prop_resp)) {
            pthread_mutex_unlock(&g_gk_mu);
            if (need_save) (void)save_bio_state(true);
            rc = -ENOSPC;
            gk_op = "PROP";
            gk_diag_rc = rc;
            gk_det = "nospc";
            break;
        }
        struct dijun_gk_prop_resp pr;
        memset(&pr, 0, sizeof(pr));
        pr.auth_sub_type        = g_pin_rec.enrolled
                                  ? (g_pin_rec.auth_sub_type ? g_pin_rec.auth_sub_type : 10000ULL)
                                  : ((opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO) ? 10000ULL : 0ULL);
        pr.lockout_duration_ms  = g_pin_rec.lockout_duration_ms;
        pr.remain_attempts      = g_pin_rec.remain_attempts;
        pr.next_fail_lockout_ms = (g_pin_rec.remain_attempts <= 1) ? 30000ULL : 0ULL;
        memcpy(pr.executor_pub_key, g_pin_rec.executor_pub_key, 32);
        pr.esl                  = 3u; /* ESL3: MiTEE Hardware Gatekeeper TA unlocks ATL4 (40000) */
        pr.max_template_acl     = 4u;
        pr.credential_length    = g_pin_rec.enrolled
                                  ? (g_pin_rec.pin_digits ? g_pin_rec.pin_digits
                                                          : default_pin_digits_for_subtype(g_pin_rec.auth_sub_type))
                                  : 0u;
        bool was_enrolled = g_pin_rec.enrolled;
        pthread_mutex_unlock(&g_gk_mu);
        if (need_save) (void)save_bio_state(true);
        memcpy(resp, &pr, sizeof(pr));
        *out_resp_len = sizeof(pr);
        if (opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO || pr.lockout_duration_ms > 0) {
            gk_op = (opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO) ? "GET_EXEC" : "PROP_LOCKED";
            gk_diag_rc = 0;
            gk_a0 = was_enrolled ? 1u : 0u;
            gk_a1 = (uint32_t)pr.remain_attempts;
            gk_a2 = (uint32_t)pr.lockout_duration_ms;
            gk_det = (pr.lockout_duration_ms > 0) ? "locked" : "ok";
        }
        break;
    }

    case DIJUN_GK_OP_SET_FRAMEWORK_KEY: {
        rc = 0;
        break;
    }

    case DIJUN_GK_OP_ENROLL: {
        gk_op = "ENROLL";
        pthread_mutex_lock(&g_gk_op_mu);
        if (!req || req_len < sizeof(struct dijun_gk_enroll_req) || resp_cap < sizeof(struct dijun_gk_enroll_resp)) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -EINVAL;
            gk_diag_rc = rc;
            gk_det = "bad_req";
            break;
        }
        if (!gk1_is_online()) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_det = "gk_offline";
            break;
        }
        /* P1-18 Fail-Closed: Never delete GK user or overwrite bio_state.bin when an
         * existing on-disk state cannot be unsealed, or when KeyMint is offline. */
        pthread_mutex_lock(&g_bio_disk_mu);
        if (g_bio_state_dir[0] != '\0') {
            if (!__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE)) {
                bool exists = bio_state_file_exists_locked();
                __atomic_store_n(&g_bio_has_disk_state, exists, __ATOMIC_RELEASE);
                if (exists) {
                    int derr = DIJUN_BIO_DISK_ERR_TRANSIENT;
                    (void)load_bio_state_disk_locked(false, NULL, &derr, NULL, NULL);
                    if (!__atomic_load_n(&g_bio_state_synced, __ATOMIC_ACQUIRE)) {
                        pthread_mutex_unlock(&g_bio_disk_mu);
                        pthread_mutex_unlock(&g_gk_op_mu);
                        rc = (derr == DIJUN_BIO_DISK_ERR_CORRUPT) ? -EBADMSG : -EAGAIN;
                        gk_diag_rc = rc;
                        gk_det = (rc == -EBADMSG) ? "bio_state_corrupt" : "bio_state_unsynced";
                        break;
                    }
                }
            }
            if (!dijun_crypto_hw_is_ready()) {
                pthread_mutex_unlock(&g_bio_disk_mu);
                pthread_mutex_unlock(&g_gk_op_mu);
                rc = -EAGAIN;
                gk_diag_rc = rc;
                gk_det = "km_offline";
                break;
            }
        }
        pthread_mutex_unlock(&g_bio_disk_mu);
        struct dijun_gk_enroll_req er;
        memcpy(&er, req, sizeof(er));
        /* Defense-in-depth for donor .115 96B ([0..63] Scrypt64 || [64..95] SHA256) payload */
        if (er.pin_len == 96u) {
            er.pin_len = 64u;
        }
        if (er.pin_len == 0 || er.pin_len > 64u) {
            wipe_mem(&er, sizeof(er));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -EINVAL;
            gk_diag_rc = rc;
            gk_det = "bad_pin_len";
            break;
        }

        pthread_mutex_lock(&g_gk_mu);
        bool prev_enrolled = g_pin_rec.enrolled;
        uint32_t prev_uid  = g_pin_rec.uid;
        pthread_mutex_unlock(&g_gk_mu);

        (void)gk1_delete_user((int32_t)er.user_id);
        if (prev_enrolled && prev_uid != er.user_id) {
            (void)gk1_delete_user((int32_t)prev_uid);
        }

        struct gk1_enroll_res eres;
        memset(&eres, 0, sizeof(eres));
        int32_t erc = gk1_enroll((int32_t)er.user_id, NULL, 0, NULL, 0,
                                 er.pin_data, er.pin_len, &eres);
        if (erc != 0 || eres.status_code != GK1_STATUS_OK || !eres.handle ||
            eres.handle_len == 0 || eres.handle_len > sizeof(g_pin_rec.gk_handle)) {
            gk_a0 = (erc < 0) ? (uint32_t)(-erc) : (uint32_t)(-eres.status_code);
            gk1_free_enroll_res(&eres);
            wipe_mem(&er, sizeof(er));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_det = "gk_enroll_fail";
            break;
        }

        uint64_t raw_chal = 0ULL;
        memcpy(&raw_chal, er.challenge, sizeof(raw_chal));
        int64_t chal64 = ensure_nonzero_gk_challenge(raw_chal, er.schedule_id);
        struct gk1_verify_res vres;
        memset(&vres, 0, sizeof(vres));
        int32_t vrc = gk1_verify((int32_t)er.user_id, chal64, eres.handle, eres.handle_len,
                                 er.pin_data, er.pin_len, &vres);
        if (vrc != 0 ||
            (vres.status_code != GK1_STATUS_OK && vres.status_code != GK1_STATUS_REENROLL) ||
            !vres.has_auth_token) {
            gk_a0 = (vrc < 0) ? (uint32_t)(-vrc) : (uint32_t)(-vres.status_code);
            gk1_free_enroll_res(&eres);
            wipe_mem(&er, sizeof(er));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_det = "gk_token_fail";
            break;
        }

        struct gk_pin_record prev_pin_rec;
        uint64_t prev_next_pin_tid = 0ULL;
        uint64_t prev_lockout_until = 0ULL;
        struct dijun_gk_enroll_resp out;
        memset(&out, 0, sizeof(out));
        pthread_mutex_lock(&g_gk_mu);
        prev_pin_rec                  = g_pin_rec;
        prev_next_pin_tid             = g_next_pin_tid;
        prev_lockout_until            = g_pin_lockout_until_ms;
        g_pin_rec.enrolled            = true;
        g_pin_rec.uid                 = er.user_id;
        g_pin_rec.template_id         = g_next_pin_tid++;
        g_pin_rec.sec_user_id         = (uint64_t)eres.secure_user_id;
        g_pin_rec.auth_sub_type       = er.auth_sub_type ? er.auth_sub_type : 10000ULL;
        g_pin_rec.pin_digits          = (er.pin_digits >= 4u && er.pin_digits <= 64u)
                                        ? er.pin_digits
                                        : default_pin_digits_for_subtype(g_pin_rec.auth_sub_type);
        memcpy(g_pin_rec.gk_handle, eres.handle, eres.handle_len);
        g_pin_rec.gk_handle_len       = eres.handle_len;
        g_pin_rec.remain_attempts     = 5;
        g_pin_rec.lockout_duration_ms = 0;
        g_pin_lockout_until_ms        = 0ULL;
        out.template_id   = g_pin_rec.template_id;
        out.sec_user_id   = g_pin_rec.sec_user_id;
        out.auth_sub_type = g_pin_rec.auth_sub_type;
        memcpy(out.ed25519_pub, g_pin_rec.executor_pub_key, 32);
        pthread_mutex_unlock(&g_gk_mu);

        uint8_t raw69[69];
        km3_auth_token_serialize_69b(&vres.auth_token, raw69);
        memcpy(&out.auth_token, raw69, sizeof(raw69));
        wipe_mem(raw69, sizeof(raw69));

        bool enroll_saved = false;
        pthread_mutex_lock(&g_bio_disk_mu);
        if (g_bio_state_dir[0] == '\0') {
            __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
            enroll_saved = true;
        } else if (save_bio_state_disk_locked(false)) {
            __atomic_store_n(&g_bio_disk_err, DIJUN_BIO_DISK_ERR_OK, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bio_state_synced, true, __ATOMIC_RELEASE);
            enroll_saved = true;
        }
        pthread_mutex_unlock(&g_bio_disk_mu);
        if (!enroll_saved) {
            pthread_mutex_lock(&g_gk_mu);
            g_pin_rec              = prev_pin_rec;
            g_next_pin_tid         = prev_next_pin_tid;
            g_pin_lockout_until_ms = prev_lockout_until;
            pthread_mutex_unlock(&g_gk_mu);
            pthread_mutex_unlock(&g_gk_op_mu);
            wipe_mem(&prev_pin_rec, sizeof(prev_pin_rec));
            wipe_mem(&out, sizeof(out));
            wipe_mem(&er, sizeof(er));
            gk1_free_enroll_res(&eres);
            rc = -EAGAIN;
            gk_diag_rc = rc;
            gk_det = "bio_state_save_fail";
            break;
        }
        pthread_mutex_unlock(&g_gk_op_mu);
        wipe_mem(&prev_pin_rec, sizeof(prev_pin_rec));

        gk1_free_enroll_res(&eres);
        memcpy(resp, &out, sizeof(out));
        *out_resp_len = sizeof(out);
        gk_diag_rc = 0;
        gk_a0 = er.user_id;
        gk_a1 = (uint32_t)out.auth_sub_type;
        gk_a2 = 1u;
        gk_det = "ok";
        wipe_mem(&er, sizeof(er));
        break;
    }

    case DIJUN_GK_OP_VERIFY: {
        gk_op = "VERIFY";
        pthread_mutex_lock(&g_gk_op_mu);
        if (!req || req_len < sizeof(struct dijun_gk_verify_req) || resp_cap < sizeof(struct dijun_gk_verify_resp)) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -EINVAL;
            gk_diag_rc = rc;
            gk_det = "bad_req";
            break;
        }
        if (!gk1_is_online()) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_det = "gk_offline";
            break;
        }
        {
            int32_t uerr = bio_state_unsynced_err();
            if (uerr != 0) {
                pthread_mutex_unlock(&g_gk_op_mu);
                rc = uerr;
                gk_diag_rc = rc;
                gk_det = (uerr == -EBADMSG) ? "bio_state_corrupt" : "bio_state_deferred";
                break;
            }
        }
        struct dijun_gk_verify_req vr;
        memcpy(&vr, req, sizeof(vr));
        struct dijun_gk_verify_resp out;
        memset(&out, 0, sizeof(out));

        /* Defense-in-depth: normalize donor .115 96B ([0..63] Scrypt64 || [64..95] SHA256) to [0..63] */
        if (vr.pin_len == 96u) {
            vr.pin_len = 64u;
        }
        if (vr.pin_len == 0u || vr.pin_len > 64u) {
            wipe_mem(&vr, sizeof(vr));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -EINVAL;
            gk_diag_rc = rc;
            gk_det = "bad_pin_len";
            break;
        }

        uint32_t snap_uid = 0u;
        uint8_t  snap_handle[sizeof(g_pin_rec.gk_handle)];
        uint32_t snap_handle_len = 0u;
        uint64_t snap_tid = 0ULL;
        bool tid_heal_candidate = false;
        bool expired_save = false;
        bool is_locked = false;
        int32_t locked_dur = 0;

        pthread_mutex_lock(&g_gk_mu);
        if (!g_pin_rec.enrolled || g_pin_rec.gk_handle_len == 0u) {
            pthread_mutex_unlock(&g_gk_mu);
            wipe_mem(&vr, sizeof(vr));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -ENOENT;
            gk_diag_rc = rc;
            gk_a0 = 0u;
            gk_det = "no_tmpl";
            break;
        }
        if (vr.template_id != 0ULL && vr.template_id != g_pin_rec.template_id) {
            /* #558 single-slot PIN template_id self-heal gate:
             * Strictly allow ONLY historical single-user PIN template_ids in the
             * canonical 0x50494E0000000001..(< g_pin_rec.template_id) namespace.
             * Actual template_id alignment happens ONLY AFTER real MiTEE hardware
             * gk1_verify() returns OK/REENROLL with a valid hardware auth_token. */
            bool valid_hist_tid =
                ((vr.template_id & DIJUN_PIN_TID_PREFIX_MASK) == DIJUN_PIN_TID_PREFIX_VAL) &&
                ((g_pin_rec.template_id & DIJUN_PIN_TID_PREFIX_MASK) == DIJUN_PIN_TID_PREFIX_VAL) &&
                (vr.template_id >= DIJUN_PIN_TID_MIN_VALID) &&
                (vr.template_id < g_pin_rec.template_id) &&
                (g_pin_rec.uid == 100u || g_pin_rec.uid == 0u);
            if (!valid_hist_tid) {
                pthread_mutex_unlock(&g_gk_mu);
                wipe_mem(&vr, sizeof(vr));
                pthread_mutex_unlock(&g_gk_op_mu);
                rc = -ENOENT;
                gk_diag_rc = rc;
                gk_a0 = 1u;
                gk_det = "no_tmpl";
                break;
            }
            tid_heal_candidate = true;
        }
        expired_save = refresh_pin_lockout_locked();
        snap_tid = g_pin_rec.template_id;
        if (g_pin_rec.remain_attempts <= 0 || g_pin_rec.lockout_duration_ms > 0) {
            is_locked = true;
            locked_dur = g_pin_rec.lockout_duration_ms > 0 ? g_pin_rec.lockout_duration_ms : 30000;
        } else {
            snap_uid = g_pin_rec.uid;
            snap_handle_len = g_pin_rec.gk_handle_len;
            memcpy(snap_handle, g_pin_rec.gk_handle, snap_handle_len);
        }
        pthread_mutex_unlock(&g_gk_mu);

        if (expired_save) {
            (void)save_bio_state(false);
        }
        if (is_locked) {
            out.verify_result        = 3; /* LOCKED */
            out.remain_attempts      = 0;
            out.lockout_duration_ms  = locked_dur;
            out.next_fail_lockout_ms = 30000ULL;
            out.template_id          = snap_tid;
            memcpy(resp, &out, sizeof(out));
            *out_resp_len = sizeof(out);
            gk_diag_rc = out.verify_result;
            gk_a0 = (uint32_t)out.verify_result;
            gk_a1 = 0u;
            gk_a2 = (uint32_t)out.lockout_duration_ms;
            gk_det = "locked";
            wipe_mem(&vr, sizeof(vr));
            pthread_mutex_unlock(&g_gk_op_mu);
            break;
        }

        struct gk1_verify_res vres;
        memset(&vres, 0, sizeof(vres));
        uint32_t plen = vr.pin_len <= sizeof(vr.pin_data) ? vr.pin_len : (uint32_t)sizeof(vr.pin_data);
        int64_t chal64 = ensure_nonzero_gk_challenge(vr.challenge, vr.schedule_id);
        int32_t vrc = gk1_verify((int32_t)snap_uid, chal64,
                                 snap_handle, snap_handle_len,
                                 vr.pin_data, plen, &vres);
        if (vrc < 0) {
            wipe_mem(snap_handle, sizeof(snap_handle));
            wipe_mem(&vr, sizeof(vr));
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_a0 = (uint32_t)(-vrc);
            gk_det = "gk_ipc_fail";
            break;
        }

        bool reenrolled = false;
        uint8_t new_handle[sizeof(g_pin_rec.gk_handle)];
        uint32_t new_handle_len = 0u;
        if ((vres.status_code == GK1_STATUS_REENROLL) && vres.has_auth_token) {
            struct gk1_enroll_res re_res;
            memset(&re_res, 0, sizeof(re_res));
            if (gk1_enroll((int32_t)snap_uid,
                           snap_handle, snap_handle_len,
                           vr.pin_data, plen,
                           vr.pin_data, plen, &re_res) == 0 &&
                re_res.status_code == GK1_STATUS_OK && re_res.handle &&
                re_res.handle_len > 0u && re_res.handle_len <= sizeof(new_handle)) {
                memcpy(new_handle, re_res.handle, re_res.handle_len);
                new_handle_len = re_res.handle_len;
                reenrolled = true;
            }
            gk1_free_enroll_res(&re_res);
        }
        wipe_mem(snap_handle, sizeof(snap_handle));

        bool tid_healed_now = false;
        pthread_mutex_lock(&g_gk_mu);
        uint64_t prev_tid = g_pin_rec.template_id;
        if ((vres.status_code == GK1_STATUS_OK || vres.status_code == GK1_STATUS_REENROLL) &&
            vres.has_auth_token) {
            if (reenrolled) {
                memcpy(g_pin_rec.gk_handle, new_handle, new_handle_len);
                g_pin_rec.gk_handle_len = new_handle_len;
            }
            if (tid_heal_candidate) {
                /* Hardware MiTEE gk1_verify() succeeded with valid auth_token:
                 * realign single-slot template_id to historical ID and atomically
                 * require hardware KeyMint V3 bio_state.bin re-seal below. */
                g_pin_rec.template_id = vr.template_id;
                tid_healed_now = true;
            }
            g_pin_rec.remain_attempts     = 5;
            g_pin_rec.lockout_duration_ms = 0;
            g_pin_lockout_until_ms        = 0ULL;
            out.verify_result             = 0; /* SUCCESS */
            out.remain_attempts           = 5;
            out.lockout_duration_ms       = 0;
            out.next_fail_lockout_ms      = 0;
            out.template_id               = g_pin_rec.template_id;
            uint8_t raw69[69];
            km3_auth_token_serialize_69b(&vres.auth_token, raw69);
            memcpy(&out.auth_token, raw69, sizeof(raw69));
            wipe_mem(raw69, sizeof(raw69));
            gk_det = tid_heal_candidate ? "match_tid_healed"
                                        : (reenrolled ? "match_reenroll" : "match");
        } else if (vres.status_code == GK1_ERR_RETRY_TIMEOUT) {
            int32_t dur = (vres.timeout_ms > 0) ? vres.timeout_ms : 30000;
            g_pin_rec.remain_attempts     = 0;
            g_pin_rec.lockout_duration_ms = dur;
            g_pin_lockout_until_ms        = monotonic_ms() + (uint64_t)dur;
            out.verify_result             = 3; /* LOCKED / THROTTLED */
            out.remain_attempts           = 0;
            out.lockout_duration_ms       = dur;
            out.next_fail_lockout_ms      = 30000ULL;
            out.template_id               = g_pin_rec.template_id;
            gk_det = "gk_throttle";
        } else {
            g_pin_rec.remain_attempts--;
            if (g_pin_rec.remain_attempts <= 0) {
                int32_t dur = (vres.timeout_ms > 0) ? vres.timeout_ms : 30000;
                g_pin_rec.remain_attempts     = 0;
                g_pin_rec.lockout_duration_ms = dur;
                g_pin_lockout_until_ms        = monotonic_ms() + (uint64_t)dur;
            } else if (vres.timeout_ms > 0) {
                g_pin_rec.lockout_duration_ms = vres.timeout_ms;
                g_pin_lockout_until_ms        = monotonic_ms() + (uint64_t)vres.timeout_ms;
            }
            out.verify_result        = (g_pin_rec.remain_attempts <= 0 || g_pin_rec.lockout_duration_ms > 0) ? 3 : 1;
            out.remain_attempts      = g_pin_rec.remain_attempts;
            out.lockout_duration_ms  = g_pin_rec.lockout_duration_ms;
            out.next_fail_lockout_ms = (g_pin_rec.remain_attempts <= 1) ? 30000ULL : 0ULL;
            out.template_id          = g_pin_rec.template_id;
            gk_det = (out.verify_result == 3) ? "lockout_armed" : "mismatch";
        }
        pthread_mutex_unlock(&g_gk_mu);
        wipe_mem(new_handle, sizeof(new_handle));

        bool state_saved = save_bio_state(false);
        if (tid_healed_now && !state_saved) {
            /* Fail-Closed atomicity: never allow RAM template_id to diverge from sealed disk state */
            pthread_mutex_lock(&g_gk_mu);
            g_pin_rec.template_id = prev_tid;
            pthread_mutex_unlock(&g_gk_mu);
            pthread_mutex_unlock(&g_gk_op_mu);
            wipe_mem(&out, sizeof(out));
            wipe_mem(&vr, sizeof(vr));
            rc = -EIO;
            gk_diag_rc = rc;
            gk_a0 = 1u;
            gk_det = "tid_heal_save_fail";
            break;
        }
        pthread_mutex_unlock(&g_gk_op_mu);
        memcpy(resp, &out, sizeof(out));
        *out_resp_len = sizeof(out);
        gk_diag_rc = out.verify_result;
        gk_a0 = (uint32_t)out.verify_result;
        gk_a1 = (uint32_t)out.remain_attempts;
        gk_a2 = (uint32_t)out.lockout_duration_ms;
        wipe_mem(&vr, sizeof(vr));
        break;
    }

    case DIJUN_GK_OP_DELETE: {
        gk_op = "DELETE";
        pthread_mutex_lock(&g_gk_op_mu);
        if (!req || req_len < sizeof(struct dijun_gk_prop_req)) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -EINVAL;
            gk_diag_rc = rc;
            gk_det = "bad_req";
            break;
        }
        if (!gk1_is_online()) {
            pthread_mutex_unlock(&g_gk_op_mu);
            rc = -11;
            gk_diag_rc = rc;
            gk_det = "gk_offline";
            break;
        }
        {
            int32_t uerr = bio_state_unsynced_err();
            if (uerr != 0) {
                pthread_mutex_unlock(&g_gk_op_mu);
                rc = uerr;
                gk_diag_rc = rc;
                gk_det = (uerr == -EBADMSG) ? "bio_state_corrupt" : "bio_state_deferred";
                break;
            }
        }
        struct dijun_gk_prop_req dr;
        memcpy(&dr, req, sizeof(dr));
        bool del_hit = false;
        uint32_t del_uid = 0u;
        pthread_mutex_lock(&g_gk_mu);
        if (g_pin_rec.enrolled && (dr.template_id == 0 || dr.template_id == g_pin_rec.template_id)) {
            del_hit = true;
            del_uid = g_pin_rec.uid;
        }
        pthread_mutex_unlock(&g_gk_mu);
        if (del_hit) {
            (void)gk1_delete_user((int32_t)del_uid);
            pthread_mutex_lock(&g_gk_mu);
            wipe_mem(g_pin_rec.gk_handle, sizeof(g_pin_rec.gk_handle));
            g_pin_rec.gk_handle_len       = 0;
            g_pin_rec.enrolled            = false;
            g_pin_rec.pin_digits          = 0u;
            g_pin_rec.template_id         = 0;
            g_pin_rec.remain_attempts     = 5;
            g_pin_rec.lockout_duration_ms = 0;
            g_pin_lockout_until_ms        = 0ULL;
            pthread_mutex_unlock(&g_gk_mu);
            (void)save_bio_state(false);
        }
        pthread_mutex_unlock(&g_gk_op_mu);
        gk_diag_rc = 0;
        gk_a0 = dr.template_id != 0 ? 1u : 0u;
        gk_a1 = del_hit ? 1u : 0u;
        gk_det = del_hit ? "deleted" : "noop";
        break;
    }

    default:
        rc = -ENOTSUP;
        gk_op = "UNSUP";
        gk_diag_rc = rc;
        gk_a0 = opcode;
        gk_det = "unsup";
        break;
    }

    if (gk_op != NULL) {
        dijun_sec_diag_log_event("gk", gk_op, gk_diag_rc, peer_uid,
                                 gk_a0, gk_a1, gk_a2, gk_det);
    }
    return rc;
}

/* Security Hardening: Fallback software FP path inside dijun_sec_fp_bridge is
 * strictly Fail-Closed (0 software sample derivation, 0 synthetic sample unlock).
 * Real fingerprint operations run exclusively in dijun_fp_sidecar_bridge against Goodix HAL/TA.
 * Preserves struct bio_persist_blob (DJBW v2) 100% byte-for-byte intact for 6-digit PIN! */
static void execute_fp_enroll_locked(int client_fd,
                                     uint64_t schedule_id,
                                     uint32_t user_id,
                                     uint32_t steps,
                                     uint64_t challenge,
                                     uint64_t sample_id,
                                     dijun_send_evt_fn send_evt)
{
    (void)steps;
    (void)challenge;
    (void)sample_id;
    struct dijun_fp_async_evt fin;
    memset(&fin, 0, sizeof(fin));
    fin.evt_kind           = DIJUN_FP_EVT_RESULT;
    fin.result_or_tip_code = 1; /* FAIL-CLOSED: no software fake enrollment */
    fin.schedule_id        = schedule_id;
    fin.remain_attempts    = g_fp_remain_attempts;
    fin.oled_hbm_spot      = 0u;
    fin.auth_token.version = 0xFEu;
    if (send_evt) {
        send_evt(client_fd, DIJUN_SUBSYS_FP, DIJUN_FP_OP_ENROLL_START, &fin, sizeof(fin));
    }
    dijun_sec_diag_log_event("fp", "ENROLL_FAILCLOSED", 1, user_id, 0u, 0u, 0u, "w43_no_sw_fp");
}

static bool execute_fp_match_locked(int client_fd,
                                    uint16_t opcode,
                                    uint64_t schedule_id,
                                    const uint64_t *filter_ids,
                                    uint32_t filter_cnt,
                                    uint64_t challenge,
                                    uint64_t sample_id,
                                    dijun_send_evt_fn send_evt)
{
    (void)filter_ids;
    (void)filter_cnt;
    (void)challenge;
    (void)sample_id;
    (void)fp_sign_local_auth_token;

    struct dijun_fp_async_evt res;
    memset(&res, 0, sizeof(res));
    res.evt_kind           = DIJUN_FP_EVT_RESULT;
    res.schedule_id        = schedule_id;
    res.oled_hbm_spot      = 0u;
    res.auth_token.version = 0xFEu;

    bool need_save = refresh_fp_lockout_locked();
    if (g_fp_templates_locked || g_fp_remain_attempts <= 0) {
        res.result_or_tip_code  = 3; /* LOCKED */
        res.remain_attempts     = 0;
        res.lockout_duration_ms = g_fp_lockout_ms > 0 ? g_fp_lockout_ms : 30000;
    } else {
        g_fp_remain_attempts--;
        if (g_fp_remain_attempts <= 0) {
            g_fp_remain_attempts  = 0;
            g_fp_lockout_ms       = 30000;
            g_fp_lockout_until_ms = monotonic_ms() + 30000ULL;
        }
        res.result_or_tip_code  = 1; /* FAIL-CLOSED */
        res.remain_attempts     = g_fp_remain_attempts;
        res.lockout_duration_ms = g_fp_lockout_ms;
        need_save = true;
    }
    if (send_evt) {
        send_evt(client_fd, DIJUN_SUBSYS_FP, opcode, &res, sizeof(res));
    }
    dijun_sec_diag_log_event("fp", "MATCH_FAILCLOSED", res.result_or_tip_code, 0u,
                             opcode, (uint32_t)res.remain_attempts, 0u, "w43_no_sw_fp");
    return need_save;
}

int32_t dijun_fp_dispatch(int client_fd,
                          uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req, uint32_t req_len,
                          uint8_t *resp, uint32_t resp_cap, uint32_t *out_resp_len,
                          dijun_send_evt_fn send_evt)
{
    *out_resp_len = 0;
    int32_t rc = 0;
    const char *fp_op = NULL;
    const char *fp_det = NULL;
    int32_t fp_diag_rc = 0;
    uint32_t fp_a0 = 0u, fp_a1 = 0u, fp_a2 = 0u;
    bool fp_need_save = false;

    bool fp_ro_fast = (opcode == DIJUN_FP_OP_GET_EXECUTOR_INFO ||
                       opcode == DIJUN_FP_OP_GET_PROPERTY ||
                       opcode == DIJUN_FP_OP_SET_CACHED_TMPLS);
    ensure_bio_state_loaded_timed(fp_ro_fast, 0u);

    if (opcode == DIJUN_FP_OP_GET_EXECUTOR_INFO || opcode == DIJUN_FP_OP_GET_PROPERTY) {
        int32_t uerr = bio_state_unsynced_err();
        if (uerr != 0) {
            dijun_sec_diag_log_event("fp",
                                     (opcode == DIJUN_FP_OP_GET_EXECUTOR_INFO) ? "GET_EXEC" : "PROP",
                                     uerr, peer_uid, 0u, 0u, 0u,
                                     (uerr == -EBADMSG) ? "bio_state_corrupt" : "bio_state_deferred");
            return uerr;
        }
    }

    pthread_mutex_lock(&g_fp_mu);

    switch (opcode) {
    case DIJUN_FP_OP_GET_EXECUTOR_INFO: {
        fp_op = "GET_EXEC";
        if (resp_cap < sizeof(struct dijun_fp_info_resp)) {
            rc = -ENOSPC;
            fp_diag_rc = rc;
            fp_det = "nospc";
            break;
        }
        struct dijun_fp_info_resp inf;
        memset(&inf, 0, sizeof(inf));
        inf.sensor_id        = 1u;
        inf.ultrasonic_flag  = 1u;
        inf.executor_matcher = 0x0101u;
        inf.max_template_acl = DIJUN_MAX_FP_TEMPLATES;
        inf.executor_role    = 3; /* ALL_IN_ONE */
        inf.auth_type        = 4; /* FINGERPRINT */
        inf.esl              = 3; /* ESL3: Hardware Ultrasonic + MiTEE TA unlocks ATL4 (40000) */
        memcpy(inf.public_key, g_fp_pub_key, 32);
        snprintf(inf.sensor_info, sizeof(inf.sensor_info), "%s", DIJUN_FP_SENSOR_INFO_JSON);
        memcpy(resp, &inf, sizeof(inf));
        *out_resp_len = sizeof(inf);
        fp_diag_rc = 0;
        fp_a0 = (uint32_t)inf.auth_type;
        fp_a1 = inf.max_template_acl;
        fp_a2 = inf.ultrasonic_flag;
        fp_det = "ok";
        break;
    }

    case DIJUN_FP_OP_GET_PROPERTY: {
        if (refresh_fp_lockout_locked()) fp_need_save = true;
        if (resp_cap < sizeof(struct dijun_fp_prop_resp)) {
            rc = -ENOSPC;
            fp_op = "PROP";
            fp_diag_rc = rc;
            fp_det = "nospc";
            break;
        }
        struct dijun_fp_prop_resp pr;
        memset(&pr, 0, sizeof(pr));
        pr.auth_sub_type       = 20000ULL; /* Ultrasonic FP */
        pr.lockout_duration_ms = g_fp_lockout_ms;
        pr.remain_attempts     = g_fp_remain_attempts;
        snprintf(pr.enrollment_progress, sizeof(pr.enrollment_progress), "%s",
                 g_last_enroll_progress[0] == '{' ? g_last_enroll_progress : DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON);
        snprintf(pr.sensor_info, sizeof(pr.sensor_info), "%s", DIJUN_FP_SENSOR_INFO_JSON);
        memcpy(resp, &pr, sizeof(pr));
        *out_resp_len = sizeof(pr);
        if (g_fp_lockout_ms > 0) {
            fp_op = "PROP_LOCKED";
            fp_a0 = g_fp_templates_locked;
            fp_a1 = (uint32_t)g_fp_remain_attempts;
            fp_a2 = (uint32_t)g_fp_lockout_ms;
            fp_det = "locked";
        }
        break;
    }

    case DIJUN_FP_OP_ENROLL_START: {
        if (!req || req_len < sizeof(struct dijun_fp_enroll_req)) {
            rc = -EINVAL;
            fp_op = "ENROLL_START";
            fp_diag_rc = rc;
            fp_det = "bad_req";
            break;
        }
        struct dijun_fp_enroll_req er;
        memcpy(&er, req, sizeof(er));
        if (er.finger_sample_id == 0) {
            /* Armed pending state: awaits Cancel or SIM_FINGER_SAMPLE / live sensor */
            memset(&g_fp_op, 0, sizeof(g_fp_op));
            g_fp_op.active      = true;
            __atomic_store_n(&g_fp_active_op_cnt, 1u, __ATOMIC_RELEASE);
            g_fp_op.owner_fd    = client_fd;
            g_fp_op.op_kind     = DIJUN_FP_OP_ENROLL_START;
            g_fp_op.schedule_id = er.schedule_id;
            g_fp_op.challenge   = er.challenge;
            g_fp_op.user_id     = er.user_id;
            g_fp_op.total_steps = er.total_steps ? er.total_steps : 4;
            fp_op = "ENROLL_ARMED";
            fp_a0 = er.user_id;
            fp_a1 = g_fp_op.total_steps;
            fp_det = "armed";
        } else {
            execute_fp_enroll_locked(client_fd, er.schedule_id, er.user_id,
                                     er.total_steps ? er.total_steps : 4,
                                     er.challenge, er.finger_sample_id, send_evt);
        }
        break;
    }

    case DIJUN_FP_OP_AUTHENTICATE:
    case DIJUN_FP_OP_IDENTIFY: {
        if (!req || req_len < sizeof(struct dijun_fp_auth_req)) {
            rc = -EINVAL;
            fp_op = "AUTH_START";
            fp_diag_rc = rc;
            fp_det = "bad_req";
            break;
        }
        struct dijun_fp_auth_req ar;
        memcpy(&ar, req, sizeof(ar));
        uint32_t tcnt = (opcode == DIJUN_FP_OP_IDENTIFY) ? 0u : ar.template_count;
        if (ar.finger_sample_id == 0) {
            memset(&g_fp_op, 0, sizeof(g_fp_op));
            g_fp_op.active         = true;
            __atomic_store_n(&g_fp_active_op_cnt, 1u, __ATOMIC_RELEASE);
            g_fp_op.owner_fd       = client_fd;
            g_fp_op.op_kind        = opcode;
            g_fp_op.schedule_id    = ar.schedule_id;
            g_fp_op.challenge      = ar.challenge;
            g_fp_op.template_count = tcnt > 8 ? 8 : tcnt;
            memcpy(g_fp_op.template_ids, ar.template_ids, sizeof(g_fp_op.template_ids));
            fp_op = (opcode == DIJUN_FP_OP_IDENTIFY) ? "IDENTIFY_ARMED" : "AUTH_ARMED";
            fp_a0 = g_fp_op.template_count;
            fp_det = "armed";
        } else {
            if (execute_fp_match_locked(client_fd, opcode, ar.schedule_id,
                                        ar.template_ids, tcnt, ar.challenge, ar.finger_sample_id, send_evt)) {
                fp_need_save = true;
            }
        }
        break;
    }

    case DIJUN_FP_OP_CANCEL: {
        fp_op = "CANCEL";
        if (!req || req_len < sizeof(struct dijun_fp_cancel_req)) {
            rc = -EINVAL;
            fp_diag_rc = rc;
            fp_det = "bad_req";
            break;
        }
        struct dijun_fp_cancel_req cr;
        memcpy(&cr, req, sizeof(cr));
        bool canceled = false;
        if (g_fp_op.active && (cr.schedule_id == 0 || g_fp_op.schedule_id == cr.schedule_id)) {
            struct dijun_fp_async_evt ev;
            memset(&ev, 0, sizeof(ev));
            ev.evt_kind           = DIJUN_FP_EVT_RESULT;
            ev.result_or_tip_code = 2; /* CANCELED */
            ev.schedule_id        = g_fp_op.schedule_id;
            ev.remain_attempts    = g_fp_remain_attempts;
            ev.oled_hbm_spot      = 0u;
            int target_fd = g_fp_op.owner_fd;
            uint16_t okind = g_fp_op.op_kind;
            wipe_mem(&g_fp_op, sizeof(g_fp_op));
            __atomic_store_n(&g_fp_active_op_cnt, 0u, __ATOMIC_RELEASE);
            if (send_evt) {
                send_evt(target_fd, DIJUN_SUBSYS_FP, okind, &ev, sizeof(ev));
            }
            canceled = true;
        }
        fp_a0 = canceled ? 1u : 0u;
        fp_det = canceled ? "canceled" : "idle";
        break;
    }

    case DIJUN_FP_OP_DELETE: {
        fp_op = "DELETE";
        if (!req || req_len < sizeof(struct dijun_fp_delete_req)) {
            rc = -EINVAL;
            fp_diag_rc = rc;
            fp_det = "bad_req";
            break;
        }
        struct dijun_fp_delete_req dr;
        memcpy(&dr, req, sizeof(dr));
        bool changed = false;
        for (uint32_t k = 0; k < dr.template_count && k < 8; ++k) {
            for (int i = 0; i < DIJUN_MAX_FP_TEMPLATES; ++i) {
                if (g_fp_tmpls[i].valid && g_fp_tmpls[i].template_id == dr.template_ids[k]) {
                    wipe_mem(&g_fp_tmpls[i], sizeof(g_fp_tmpls[i]));
                    changed = true;
                }
            }
        }
        if (changed) fp_need_save = true;
        fp_a0 = dr.template_count;
        fp_a1 = changed ? 1u : 0u;
        fp_det = changed ? "deleted" : "noop";
        break;
    }

    case DIJUN_FP_OP_SET_CACHED_TMPLS: {
        rc = 0;
        break;
    }

    case DIJUN_FP_OP_SCREEN_COMMAND: {
        fp_op = "SCREEN_CMD";
        if (!req || req_len < sizeof(struct dijun_fp_screen_cmd_req) || resp_cap < sizeof(struct dijun_fp_screen_cmd_resp)) {
            rc = -EINVAL;
            fp_diag_rc = rc;
            fp_det = "bad_req";
            break;
        }
        struct dijun_fp_screen_cmd_req sr;
        memcpy(&sr, req, sizeof(sr));
        uint32_t nl_fwd = 0;
        if (sr.command_id == DIJUN_FP_CMD_SCREEN_ON) {
            g_fp_screen_state = 1;
            nl_fwd = notify_mi_fp_netlink(1);
        } else if (sr.command_id == DIJUN_FP_CMD_SCREEN_OFF) {
            g_fp_screen_state = 0;
            nl_fwd = notify_mi_fp_netlink(0);
        } else if (sr.command_id == DIJUN_FP_CMD_LOCK_TEMPLATE) {
            g_fp_templates_locked = 1;
            fp_need_save = true;
        } else if (sr.command_id == DIJUN_FP_CMD_UNLOCK_TEMPLATE) {
            g_fp_templates_locked = 0;
            g_fp_remain_attempts  = 5;
            g_fp_lockout_ms       = 0;
            fp_need_save = true;
        } else if (sr.command_id == DIJUN_FP_CMD_SIM_FINGER_SAMPLE && g_fp_op.active && sr.finger_sample_id != 0) {
            struct fp_active_op snap = g_fp_op;
            wipe_mem(&g_fp_op, sizeof(g_fp_op));
            __atomic_store_n(&g_fp_active_op_cnt, 0u, __ATOMIC_RELEASE);
            if (snap.op_kind == DIJUN_FP_OP_ENROLL_START) {
                execute_fp_enroll_locked(snap.owner_fd, snap.schedule_id, snap.user_id,
                                         snap.total_steps, snap.challenge, sr.finger_sample_id, send_evt);
            } else {
                if (execute_fp_match_locked(snap.owner_fd, snap.op_kind, snap.schedule_id,
                                            snap.template_ids, snap.template_count, snap.challenge,
                                            sr.finger_sample_id, send_evt)) {
                    fp_need_save = true;
                }
            }
        }
        struct dijun_fp_screen_cmd_resp out;
        memset(&out, 0, sizeof(out));
        out.screen_state            = g_fp_screen_state;
        out.oled_hbm_spot_requested = 0u; /* Ultrasonic: NEVER requests OLED HBM spot! */
        out.templates_locked        = g_fp_templates_locked;
        out.netlink_forwarded       = nl_fwd;
        memcpy(resp, &out, sizeof(out));
        *out_resp_len = sizeof(out);
        fp_a0 = (uint32_t)sr.command_id;
        fp_a1 = out.screen_state;
        fp_a2 = out.oled_hbm_spot_requested;
        fp_det = (sr.command_id == DIJUN_FP_CMD_SIM_FINGER_SAMPLE) ? "sim_sample" :
                 (out.templates_locked ? "tmpls_locked" : "ok");
        break;
    }

    default:
        rc = -ENOTSUP;
        fp_op = "UNSUP";
        fp_diag_rc = rc;
        fp_a0 = opcode;
        fp_det = "unsup";
        break;
    }

    pthread_mutex_unlock(&g_fp_mu);
    if (fp_need_save) {
        (void)save_bio_state(fp_ro_fast);
    }
    if (fp_op != NULL) {
        dijun_sec_diag_log_event("fp", fp_op, fp_diag_rc, peer_uid,
                                 fp_a0, fp_a1, fp_a2, fp_det);
    }
    return rc;
}
