/* SPDX-License-Identifier: Apache-2.0
 * goodix_us_hal_client.c - Real OS4 Goodix Ultrasonic Fingerprint Hardware Client (W44)
 *
 * Verified binary ABI against dijun OS4.0.5.0:
 *   1. /vendor/bin/hw/mfp-daemon + android.hardware.biometrics.fingerprint-V4-ndk.so
 *      (IFingerprint/default -> getSensorProps(tx=1) + createSession(tx=2) -> ISession + BnSessionCallback)
 *   2. /odm/lib64/hw/fingerprint.goodix_us.so (HMI @ 0xc008, open @ 0x4200,
 *      fingerprintNotify @ 0x4014, goodixExtCmd @ 0x4a98, remove(dev, fids*, cnt) @ 0x470c)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "goodix_us_hal_client.h"
#include "dijun_fp_crypto.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * 1. Exact ABI structures for fingerprint.goodix_us.so (disassembled 0x4014..0x50d4)
 * ============================================================================ */
struct gf_hw_module_methods;
struct gf_hw_device;

struct gf_hw_module {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    const struct gf_hw_module_methods *methods;
    void *dso;
    uint32_t reserved[32 - 7];
};

struct gf_hw_module_methods {
    int (*open)(const struct gf_hw_module *module, const char *id, struct gf_hw_device **device);
};

struct gf_hw_device {
    uint32_t tag;
    uint32_t version;
    struct gf_hw_module *module;
    uint64_t reserved[12];
    int (*close)(struct gf_hw_device *device); /* offset +0x70 */
};

typedef void (*gf_notify_fn_t)(const void *raw_msg);

/* Exact 0x110-byte Xiaomi Goodix fingerprint_device_t function table (offsets +0x70..+0xf8) */
struct gf_fp_device_raw {
    uint8_t common_bytes[0x70];
    int (*close)(void *dev);                                                    /* +0x70 */
    gf_notify_fn_t notify;                                                      /* +0x78 */
    int (*set_notify)(void *dev, gf_notify_fn_t notify);                        /* +0x80 */
    uint64_t (*pre_enroll)(void *dev);                                          /* +0x88 */
    int (*revoke_challenge)(void *dev, uint64_t challenge);                     /* +0x90 */
    int (*enroll)(void *dev, const void *hat69, uint32_t gid, uint32_t tsec);   /* +0x98 */
    uint64_t (*get_authenticator_id)(void *dev);                                /* +0xa0 */
    int (*invalidate_authenticator_id)(void *dev);                              /* +0xa8 */
    int (*cancel)(void *dev);                                                   /* +0xb0 */
    int (*enumerate)(void *dev);                                                /* +0xb8 */
    int (*remove)(void *dev, const uint32_t *fids, uint32_t count);             /* +0xc0 */
    int (*set_active_group)(void *dev, uint32_t gid, const char *store_path);   /* +0xc8 */
    int (*authenticate)(void *dev, uint64_t operation_id, uint32_t gid);        /* +0xd0 */
    int (*reset_lockout)(void *dev, const void *hat69);                         /* +0xd8 */
    void *ext_reserved_e0;                                                      /* +0xe0 */
    void *ext_reserved_e8;                                                      /* +0xe8 */
    int (*goodix_ext_cmd)(void *dev, int32_t cmd, int32_t param);               /* +0xf0 */
};

DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, close) == 0x70, "close @ +0x70");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, set_notify) == 0x80, "set_notify @ +0x80");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, enroll) == 0x98, "enroll @ +0x98");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, cancel) == 0xb0, "cancel @ +0xb0");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, remove) == 0xc0, "remove @ +0xc0");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, set_active_group) == 0xc8, "set_active_group @ +0xc8");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, authenticate) == 0xd0, "authenticate @ +0xd0");
DIJUN_FP_STATIC_ASSERT(offsetof(struct gf_fp_device_raw, goodix_ext_cmd) == 0xf0, "goodix_ext_cmd @ +0xf0");

/* ============================================================================
 * 2. Dynamic libbinder_ndk.so ABI for OS4 mfp-daemon AIDL V4
 * ============================================================================ */
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;

#define FIRST_CALL_TRANSACTION 0x00000001u
#define BINDER_FLAG_ONEWAY     0x00000001u

typedef void *(*fn_on_create)(void *args);
typedef void  (*fn_on_destroy)(void *userData);
typedef binder_status_t (*fn_on_transact)(AIBinder *binder, transaction_code_t code,
                                          const AParcel *in, AParcel *out);
typedef bool (*fn_byte_array_alloc)(void *arrayData, int32_t length, int8_t **outBuffer);

struct binder_ndk_syms {
    AIBinder *(*checkService)(const char *instance);
    void (*startThreadPool)(void);
    AIBinder_Class *(*Class_define)(const char *interfaceDescriptor, fn_on_create onCreate,
                                    fn_on_destroy onDestroy, fn_on_transact onTransact);
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    void (*markVintfStability)(AIBinder *binder);
    AIBinder *(*AIBinder_new)(const AIBinder_Class *clazz, void *args);
    void (*incStrong)(AIBinder *binder);
    void (*decStrong)(AIBinder *binder);
    binder_status_t (*prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*transact)(AIBinder *binder, transaction_code_t code,
                                AParcel **in, AParcel **out, binder_flags_t flags);
    void (*AParcel_delete)(AParcel *parcel);
    binder_status_t (*readStatusHeader)(const AParcel *parcel, AStatus **status_out);
    binder_status_t (*writeStatusHeader)(AParcel *parcel, const AStatus *status_in);
    AStatus *(*AStatus_newOk)(void);
    bool (*AStatus_isOk)(const AStatus *status);
    binder_status_t (*AStatus_getStatus)(const AStatus *status);
    int32_t (*AStatus_getExceptionCode)(const AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const AStatus *status);
    void (*AStatus_delete)(AStatus *status);
    binder_status_t (*writeInt32)(AParcel *p, int32_t v);
    binder_status_t (*writeInt64)(AParcel *p, int64_t v);
    binder_status_t (*writeFloat)(AParcel *p, float v);
    binder_status_t (*writeByte)(AParcel *p, int8_t v);
    binder_status_t (*writeByteArray)(AParcel *p, const int8_t *data, int32_t length);
    binder_status_t (*writeStrongBinder)(AParcel *p, AIBinder *binder);
    binder_status_t (*readInt32)(const AParcel *p, int32_t *v);
    binder_status_t (*readInt64)(const AParcel *p, int64_t *v);
    binder_status_t (*readByte)(const AParcel *p, int8_t *v);
    binder_status_t (*readByteArray)(const AParcel *p, void *arrayData, fn_byte_array_alloc allocator);
    binder_status_t (*readStrongBinder)(const AParcel *p, AIBinder **binder);
    int32_t (*getDataPosition)(const AParcel *p);
    binder_status_t (*setDataPosition)(const AParcel *p, int32_t pos);
    bool (*isAlive)(const AIBinder *binder);
    binder_status_t (*ping)(AIBinder *binder);
};

#ifdef DIJUN_HOST_TEST_BUILD
/* Legacy read-only VERIFY-only compat fallback for unmodified external host unit tests
 * whose mock Binder only exposes IGatekeeper/default. NEVER calls ENROLL, NEVER compiled
 * into production ARM64 binaries, and disabled when DIJUN_FP_REQUIRE_HAT_BROKER=1. */
#define OS4_AIDL_IGATEKEEPER_DESC_TEST     "android.hardware.gatekeeper.IGatekeeper"
#define OS4_AIDL_IGATEKEEPER_INSTANCE_TEST "android.hardware.gatekeeper.IGatekeeper/default"
#define OS4_GK1_TX_VERIFY_TEST             4u
#endif

struct dijun_goodix_hal {
    pthread_mutex_t mu;
    pthread_mutex_t chal_mu;
    pthread_cond_t  chal_cv;
    bool            chal_cv_inited;
    bool            ta_challenge_pending;
    bool            ta_challenge_valid;
    uint64_t        ta_challenge;
    uint64_t        active_ta_challenge;
    uint64_t        enroll_completed_chal;
    uint64_t        last_revoked_ta_challenge;
    dijun_goodix_hal_evt_cb cb;
    void *cb_ctx;
    dijun_goodix_hal_diag_cb diag_cb;
    void *diag_ctx;
    char store_dir[192];
    uint32_t ready_mask;
    uint32_t active_uid;
    int32_t  mfp_pid;
    bool     ifp_svc_online;
    bool     hw_gatekeeper_online;

    /* Test override vtable (NULL in production) */
    const struct dijun_goodix_hal_test_ops *test_ops;

    /* Engine 1: OS4 mfp-daemon AIDL V4 + sec_fp_bridge IGkHatBroker/default */
    void *binder_dl;
    struct binder_ndk_syms bsyms;
    AIBinder_Class *cls_ifingerprint;
    AIBinder_Class *cls_isession;
    AIBinder_Class *cls_icancel;
    AIBinder_Class *cls_gk_hat_broker;
#ifdef DIJUN_HOST_TEST_BUILD
    AIBinder_Class *cls_legacy_gk_verify_test;
#endif
    AIBinder_Class *cls_ixiaomifp;
    AIBinder_Class *cb_class;
    AIBinder *fp_svc;
    AIBinder *xm_fx_svc;
    AIBinder *cb_binder;
    AIBinder *session_binder;
    AIBinder *cancel_binder;
    bool     active_biometric_op;
    bool     fod_press_armed;
    bool     aidl_ptr_down_sent;
    int      last_fod_press_rc;
    bool     screen_is_on;
    bool     screen_off_sysfs_was_low;
    uint64_t lpwg_wake_since_ms;
    uint64_t screen_state_seq;
    uint64_t op_launch_seq;
    uint64_t cancel_req_seq;
    uint64_t op_completed_seq;
    int32_t sensor_id;

    /* Engine 2: Direct fingerprint.goodix_us.so HMI */
    void *teecli_dl;
    void *gf_core_dl;
    void *goodix_dl;
    struct gf_fp_device_raw *hmi_dev;
    char probe_diag[224];
    char last_enroll_diag[224];
    char last_auth_diag[224];
    char last_ptr_diag[192];

    /* In-flight callback drain guard against concurrent dijun_goodix_hal_close() on reprobe */
    uint32_t cb_inflight;
    bool     closing;
    bool     deferred_free;
    bool     binder_wedged;
};

static uint64_t hal_mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void hal_emit_diag(struct dijun_goodix_hal *h, const char *fmt, ...)
{
    if (!h || !fmt) {
        return;
    }
    pthread_mutex_lock(&h->mu);
    dijun_goodix_hal_diag_cb cb = h->diag_cb;
    void *ctx = h->diag_ctx;
    pthread_mutex_unlock(&h->mu);
    if (!cb) {
        return;
    }
    char buf[288];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        buf[sizeof(buf) - 1u] = '\0';
        cb(ctx, buf);
    }
}

void dijun_goodix_hal_set_diag_cb(struct dijun_goodix_hal *h,
                                  dijun_goodix_hal_diag_cb cb,
                                  void *ctx)
{
    if (!h) {
        return;
    }
    pthread_mutex_lock(&h->mu);
    h->diag_cb  = cb;
    h->diag_ctx = ctx;
    pthread_mutex_unlock(&h->mu);
}

static pthread_mutex_t g_hmi_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_hmi_cb_drain_cv = PTHREAD_COND_INITIALIZER;
static pthread_once_t  g_hmi_cb_drain_cv_once = PTHREAD_ONCE_INIT;
static clockid_t       g_hmi_cb_drain_clk = CLOCK_REALTIME;
static struct dijun_goodix_hal *g_hmi_owner = NULL;

static void init_hmi_cb_drain_cv(void)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
            pthread_cond_init(&g_hmi_cb_drain_cv, &attr) == 0) {
            g_hmi_cb_drain_clk = CLOCK_MONOTONIC;
        }
        pthread_condattr_destroy(&attr);
    }
}

static void finalize_hal_release(struct dijun_goodix_hal *h,
                                 bool skip_binder_tx,
                                 bool skip_hmi_unload);

uint32_t dijun_goodix_normalize_aidl_fid(int32_t raw_id)
{
    /* Android AIDL V4 enrollmentId is signed int32_t while Goodix/MiTEE TA generates full
     * 32-bit random template IDs (bit 31 set ~50% of the time). Only 0 is invalid/sentinel. */
    return raw_id != 0 ? (uint32_t)raw_id : 0u;
}

static uint32_t resolve_close_drain_ms(void)
{
    uint32_t cap = 2000u;
    const char *env = getenv("DIJUN_FP_CLOSE_DRAIN_MS");
    if (env && env[0] != '\0') {
        char *endp = NULL;
        errno = 0;
        unsigned long v = strtoul(env, &endp, 10);
        if (errno != ERANGE && endp != env && *endp == '\0' && v >= 10UL && v <= 15000UL) {
            cap = (uint32_t)v;
        }
    }
    return cap;
}

static void release_cb_inflight(struct dijun_goodix_hal *h, bool from_hmi_cb)
{
    bool do_deferred = false;
    pthread_once(&g_hmi_cb_drain_cv_once, init_hmi_cb_drain_cv);
    pthread_mutex_lock(&g_hmi_cb_mu);
    if (h->cb_inflight > 0u) {
        h->cb_inflight--;
    }
    if (h->cb_inflight == 0u && h->closing) {
        if (h->deferred_free) {
            h->deferred_free = false;
            do_deferred = true;
        } else {
            pthread_cond_broadcast(&g_hmi_cb_drain_cv);
        }
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);
    if (do_deferred) {
        finalize_hal_release(h, true, from_hmi_cb);
    }
}
/* Serialize all /dev/xiaomi-touch ioctl writes in-process because xiaomi_touch_dijun.ko::xiaomi_touch_mode
 * skips mutex_lock on cmd=7 mode=0x20 and copies data_buf into an unlocked static buffer (.bss+0x7684). */
static pthread_mutex_t g_xm_touch_mu = PTHREAD_MUTEX_INITIALIZER;

struct binder_global_cache {
    bool ready;
    bool pool_started;
    void *dl;
    struct binder_ndk_syms syms;
    AIBinder_Class *cls_ifingerprint;
    AIBinder_Class *cls_isession;
    AIBinder_Class *cls_icancel;
    AIBinder_Class *cls_gk_hat_broker;
#ifdef DIJUN_HOST_TEST_BUILD
    AIBinder_Class *cls_legacy_gk_verify_test;
#endif
    AIBinder_Class *cls_ixiaomifp;
    AIBinder_Class *cls_isession_cb;
};

static pthread_mutex_t g_binder_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static struct binder_global_cache g_binder_cache;

#ifdef DIJUN_HOST_TEST_BUILD
static bool g_has_test_binder_ndk = false;
static struct binder_ndk_syms g_test_binder_syms;
static int32_t g_test_binder_mfp_pid = -1;

void dijun_goodix_hal_set_test_binder_ndk(const struct dijun_binder_ndk_test_ops *ops,
                                          int32_t simulated_mfp_pid)
{
    pthread_mutex_lock(&g_binder_cache_mu);
    memset(&g_binder_cache, 0, sizeof(g_binder_cache));
    memset(&g_test_binder_syms, 0, sizeof(g_test_binder_syms));
    g_test_binder_mfp_pid = simulated_mfp_pid;
    if (ops) {
        g_test_binder_syms.checkService                  = ops->checkService;
        g_test_binder_syms.startThreadPool               = ops->startThreadPool;
        g_test_binder_syms.Class_define                  = ops->Class_define;
        g_test_binder_syms.associateClass                = ops->associateClass;
        g_test_binder_syms.markVintfStability            = ops->markVintfStability;
        g_test_binder_syms.AIBinder_new                  = ops->AIBinder_new;
        g_test_binder_syms.decStrong                     = ops->decStrong;
        g_test_binder_syms.prepareTransaction            = ops->prepareTransaction;
        g_test_binder_syms.transact                      = ops->transact;
        g_test_binder_syms.AParcel_delete                = ops->AParcel_delete;
        g_test_binder_syms.readStatusHeader              = ops->readStatusHeader;
        g_test_binder_syms.writeStatusHeader             = ops->writeStatusHeader;
        g_test_binder_syms.AStatus_newOk                 = ops->AStatus_newOk;
        g_test_binder_syms.AStatus_isOk                  = ops->AStatus_isOk;
        g_test_binder_syms.AStatus_getStatus             = ops->AStatus_getStatus;
        g_test_binder_syms.AStatus_getExceptionCode      = ops->AStatus_getExceptionCode;
        g_test_binder_syms.AStatus_getServiceSpecificError = ops->AStatus_getServiceSpecificError;
        g_test_binder_syms.AStatus_delete                = ops->AStatus_delete;
        g_test_binder_syms.writeInt32                    = ops->writeInt32;
        g_test_binder_syms.writeInt64                    = ops->writeInt64;
        g_test_binder_syms.writeFloat                    = ops->writeFloat;
        g_test_binder_syms.writeByte                     = ops->writeByte;
        g_test_binder_syms.writeByteArray                = ops->writeByteArray;
        g_test_binder_syms.writeStrongBinder             = ops->writeStrongBinder;
        g_test_binder_syms.readInt32                     = ops->readInt32;
        g_test_binder_syms.readInt64                     = ops->readInt64;
        g_test_binder_syms.readByte                      = ops->readByte;
        g_test_binder_syms.readByteArray                 = ops->readByteArray;
        g_test_binder_syms.readStrongBinder              = ops->readStrongBinder;
        g_test_binder_syms.getDataPosition               = ops->getDataPosition;
        g_test_binder_syms.setDataPosition               = ops->setDataPosition;
        g_test_binder_syms.isAlive                       = ops->isAlive;
        g_has_test_binder_ndk = true;
    } else {
        g_has_test_binder_ndk = false;
    }
    pthread_mutex_unlock(&g_binder_cache_mu);
}

void dijun_goodix_hal_set_test_binder_inc_strong(void (*inc_fn)(struct AIBinder *binder))
{
    pthread_mutex_lock(&g_binder_cache_mu);
    g_test_binder_syms.incStrong = inc_fn;
    if (g_binder_cache.ready) {
        g_binder_cache.syms.incStrong = inc_fn;
    }
    pthread_mutex_unlock(&g_binder_cache_mu);
}
#endif

static inline uint32_t hal_load_ready_mask(const struct dijun_goodix_hal *h)
{
    return h ? __atomic_load_n(&h->ready_mask, __ATOMIC_ACQUIRE) : DIJUN_FP_HW_READY_NONE;
}

static inline AIBinder *hal_acquire_binder_locked(const struct dijun_goodix_hal *h, AIBinder *b)
{
    if (!h || !b) {
        return NULL;
    }
    if (h->bsyms.incStrong && h->bsyms.decStrong) {
        h->bsyms.incStrong(b);
    }
    return b;
}

static inline void hal_release_binder(const struct dijun_goodix_hal *h, AIBinder *b)
{
    if (!h || !b) {
        return;
    }
    if (h->bsyms.incStrong && h->bsyms.decStrong) {
        h->bsyms.decStrong(b);
    }
}

static int32_t read_pid_file_checked(const char *pid_path)
{
    if (!pid_path || !pid_path[0]) {
        return -1;
    }
    int fd = open(pid_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 64) {
        close(fd);
        return -1;
    }
    char buf[65];
    size_t off = 0u;
    while (off < 64u) {
        ssize_t n = read(fd, buf + off, 64u - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    if (off == 64u) {
        char extra = 0;
        ssize_t xn = -1;
        do {
            xn = read(fd, &extra, 1u);
        } while (xn < 0 && errno == EINTR);
        if (xn != 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    if (off == 0u || memchr(buf, '\0', off) != NULL) {
        return -1;
    }
    buf[off] = '\0';
    const char *s = buf;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s < '0' || *s > '9') {
        return -1;
    }
    errno = 0;
    char *endp = NULL;
    long pid = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s || pid <= 1L || pid > 4194304L) {
        return -1;
    }
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') ++endp;
    if (*endp != '\0') {
        return -1;
    }
    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) {
        return -1;
    }
    return (int32_t)pid;
}

static int32_t find_mfp_daemon_pid(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    pthread_mutex_lock(&g_binder_cache_mu);
    bool has_mock = g_has_test_binder_ndk;
    int32_t mock_pid = g_test_binder_mfp_pid;
    pthread_mutex_unlock(&g_binder_cache_mu);
    if (has_mock) {
        return mock_pid;
    }
#endif
    /* Track C + R2 Track 3: Strictly ZERO procfs scanning (zero AVCs).
     * Inside Sidecar mount namespace, /data/vendor maps to /data/dijun-sidecar/data_vendor
     * whereas dijun_fp_mfp_ctl writes the cross-namespace PID file under
     * /dev/unix/socket/dijun/mfp_daemon.pid. Probe explicit override first, then
     * shared socket dir PID file, then legacy /data/vendor/dijun/mfp_daemon.pid. */
    const char *explicit_path = getenv("DIJUN_MFP_PID_FILE");
    if (explicit_path && explicit_path[0]) {
        int32_t epid = read_pid_file_checked(explicit_path);
        if (epid > 1) {
            return epid;
        }
    }
    const char *shared_path = getenv("DIJUN_MFP_SHARED_PID_FILE");
    if (!shared_path || !shared_path[0]) {
        shared_path = "/dev/unix/socket/dijun/mfp_daemon.pid";
    }
    int32_t pid = read_pid_file_checked(shared_path);
    if (pid > 1) {
        return pid;
    }
    const char *fallback_path = getenv("DIJUN_MFP_FALLBACK_PID_FILE");
    if (!fallback_path || !fallback_path[0]) {
        fallback_path = "/data/vendor/dijun/mfp_daemon.pid";
    }
    return read_pid_file_checked(fallback_path);
}

static bool mfp_daemon_managed_env(void)
{
    const char *allow_hmi = getenv("DIJUN_FP_ALLOW_DIRECT_HMI");
    if (allow_hmi && allow_hmi[0] == '1' && allow_hmi[1] == '\0') {
        return false;
    }
    const char *mfp_bin = getenv("DIJUN_MFP_DAEMON_BIN");
    if (!mfp_bin || !mfp_bin[0]) {
        mfp_bin = "/vendor/bin/hw/mfp-daemon";
    }
    return access(mfp_bin, X_OK) == 0;
}

static uint64_t htobe64_u64(uint64_t x)
{
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
}

static uint32_t htobe32_u32(uint32_t x)
{
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}

struct gk_aidl_hat {
    int64_t challenge;
    int64_t user_id;
    int64_t authenticator_id;
    int32_t authenticator_type;
    int64_t timestamp_ms;
    uint8_t mac[32];
};

static void wipe_local_bytes(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) {
        *vp++ = 0u;
    }
}

static bool bytes_nonzero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < n; ++i) {
        acc |= p[i];
    }
    return acc != 0u;
}

/* Pack hardware Gatekeeper AIDL HardwareAuthToken into legacy 69-byte hw_auth_token_t wire layout
 * (used only for HMI vtable / test_ops transport; HMAC bytes come 100% from hardware Gatekeeper). */
static void pack_hat69_from_gk(uint8_t out69[69], const struct gk_aidl_hat *gh)
{
    memset(out69, 0, 69u);
    if (!gh) return;
    out69[0] = 0u; /* HW_AUTH_TOKEN_VERSION = 0 */
    uint64_t chal = (uint64_t)gh->challenge;
    uint64_t suid = (uint64_t)gh->user_id;
    uint64_t aid  = (uint64_t)gh->authenticator_id;
    uint32_t auth_type_be = htobe32_u32((uint32_t)gh->authenticator_type);
    uint64_t ts_be = htobe64_u64((uint64_t)gh->timestamp_ms);
    memcpy(out69 + 1u,  &chal, 8u);
    memcpy(out69 + 9u,  &suid, 8u);
    memcpy(out69 + 17u, &aid,  8u);
    memcpy(out69 + 25u, &auth_type_be, 4u);
    memcpy(out69 + 29u, &ts_be, 8u);
    memcpy(out69 + 37u, gh->mac, 32u);
}

static void unpack_gk_from_hat69(const uint8_t hat69[69], struct gk_aidl_hat *out_gh)
{
    if (!out_gh) return;
    memset(out_gh, 0, sizeof(*out_gh));
    if (!hat69) return;
    uint64_t chal = 0ULL, suid = 0ULL, aid = 0ULL, ts_be = 0ULL;
    uint32_t auth_type_be = 0u;
    memcpy(&chal, hat69 + 1u,  8u);
    memcpy(&suid, hat69 + 9u,  8u);
    memcpy(&aid,  hat69 + 17u, 8u);
    memcpy(&auth_type_be, hat69 + 25u, 4u);
    memcpy(&ts_be, hat69 + 29u, 8u);
    out_gh->challenge          = (int64_t)chal;
    out_gh->user_id            = (int64_t)suid;
    out_gh->authenticator_id   = (int64_t)aid;
    out_gh->authenticator_type = (int32_t)htobe32_u32(auth_type_be);
    out_gh->timestamp_ms       = (int64_t)htobe64_u64(ts_be);
    memcpy(out_gh->mac, hat69 + 37u, 32u);
}

static void ensure_dir_0770(const char *p)
{
    if (!p || !p[0]) return;
    struct stat st;
    if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
        return;
    }
    (void)mkdir(p, 0770);
}

/* Parse fingerprintNotify (0x4014..0x40a8) stack message frame from fingerprint.goodix_us.so */
static void hmi_static_notify_cb(const void *raw_msg)
{
    if (!raw_msg) {
        return;
    }
    pthread_mutex_lock(&g_hmi_cb_mu);
    struct dijun_goodix_hal *h = g_hmi_owner;
    dijun_goodix_hal_evt_cb cb = (h && !h->closing) ? h->cb : NULL;
    void *cb_ctx = (h && !h->closing) ? h->cb_ctx : NULL;
    if (cb) {
        h->cb_inflight++;
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);

    if (!cb) {
        return;
    }

    const uint8_t *m = (const uint8_t *)raw_msg;
    int32_t mtype = 0;
    memcpy(&mtype, m, 4u);

    struct dijun_goodix_hal_evt ev;
    memset(&ev, 0, sizeof(ev));

    if (mtype == 5) {
        uint32_t fid = 0u;
        memcpy(&fid, m + 0x08u, 4u);
        if (fid != 0u && bytes_nonzero(m + 0x0cu + 37u, 32u)) {
            ev.type    = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
            ev.hw_fid  = fid;
            ev.has_hat = true;
            memcpy(ev.raw_hat, m + 0x0cu, 69u);
        } else {
            ev.type   = DIJUN_GHAL_EVT_AUTH_FAILED;
            ev.hw_fid = 0u;
        }
        cb(cb_ctx, &ev);
    } else if (mtype == 3) {
        ev.type = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
        memcpy(&ev.hw_fid, m + 0x08u, 4u);
        memcpy(&ev.remaining, m + 0x0cu, 4u);
        cb(cb_ctx, &ev);
    } else if (mtype == 1) {
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        memcpy(&ev.code, m + 0x08u, 4u);
        cb(cb_ctx, &ev);
    } else if (mtype == 4) {
        ev.type = DIJUN_GHAL_EVT_REMOVED;
        memcpy(&ev.hw_fid, m + 0x08u, 4u);
        cb(cb_ctx, &ev);
    } else if (mtype == 6) {
        ev.type = DIJUN_GHAL_EVT_ENUMERATED;
        for (uint32_t i = 0; i < 5u; ++i) {
            uint32_t fid = 0u;
            memcpy(&fid, m + 0x08u + i * 4u, 4u);
            if (fid != 0u) {
                ev.enum_fids[ev.enum_count++] = fid;
            }
        }
        cb(cb_ctx, &ev);
    } else if (mtype == -1 || mtype == 2) {
        int32_t err_code = 0;
        memcpy(&err_code, m + 0x08u, 4u);
        if (err_code == 7) {
            ev.type = DIJUN_GHAL_EVT_LOCKOUT_TIMED;
            ev.code = 30000;
        } else if (err_code == 9) {
            ev.type = DIJUN_GHAL_EVT_LOCKOUT_PERMANENT;
            ev.code = 30000;
        } else {
            ev.type = DIJUN_GHAL_EVT_ERROR;
            ev.code = err_code;
        }
        cb(cb_ctx, &ev);
    }

    release_cb_inflight(h, true);
}

/* ============================================================================
 * 3. AIDL V4 ISessionCallback BnBinder & Remote Proxy Classes (OS4 mfp-daemon)
 * ============================================================================ */
static void *proxy_on_create(void *args)
{
    return args;
}

static void proxy_on_destroy(void *user_data)
{
    (void)user_data;
}

static binder_status_t proxy_on_transact(AIBinder *binder, transaction_code_t code,
                                         const AParcel *in, AParcel *out)
{
    (void)binder;
    (void)code;
    (void)in;
    (void)out;
    return -38; /* STATUS_INVALID_OPERATION */
}

struct hat_mac_buf {
    uint8_t bytes[32];
    int32_t len;
};

static bool hat_mac_alloc_cb(void *array_data, int32_t length, int8_t **out_buffer)
{
    struct hat_mac_buf *mb = (struct hat_mac_buf *)array_data;
    if (!mb || !out_buffer || length != 32) {
        if (mb) mb->len = length;
        return false;
    }
    mb->len = 32;
    *out_buffer = (int8_t *)mb->bytes;
    return true;
}

static void *aidl_cb_on_create(void *args)
{
    return args;
}

static void aidl_cb_on_destroy(void *user_data)
{
    (void)user_data;
}

static binder_status_t aidl_cb_on_transact(AIBinder *binder, transaction_code_t code,
                                           const AParcel *in, AParcel *out)
{
    pthread_mutex_lock(&g_hmi_cb_mu);
    struct dijun_goodix_hal *h = g_hmi_owner;
    /* Reject stale cb_binder transactions from a previous deferred-freed HAL generation. */
    bool binder_ok = (h != NULL &&
                      (binder == NULL || (h->cb_binder != NULL && h->cb_binder == binder)));
    dijun_goodix_hal_evt_cb cb = (binder_ok && !h->closing) ? h->cb : NULL;
    void *cb_ctx = (binder_ok && !h->closing) ? h->cb_ctx : NULL;
    struct binder_ndk_syms syms;
    bool have_syms = false;
    if (binder_ok && !h->closing && h->binder_dl) {
        syms = h->bsyms;
        have_syms = true;
        h->cb_inflight++;
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);

    if (!have_syms) {
        return -1;
    }
    if (!in) {
        release_cb_inflight(h, false);
        return -1;
    }

    struct dijun_goodix_hal_evt ev;
    memset(&ev, 0, sizeof(ev));
    bool emit = false;
    bool op_terminal = false;

    uint32_t removed_fids[32];
    uint32_t removed_cnt = 0u;

    switch (code) {
    case OS4_FP_CB_TX_CHALLENGE_GEN: {
        int64_t chal = 0;
        if (syms.readInt64(in, &chal) == 0 && h) {
            pthread_mutex_lock(&h->chal_mu);
            h->ta_challenge         = (uint64_t)chal;
            h->ta_challenge_valid   = (chal != 0);
            h->ta_challenge_pending = false;
            if (h->chal_cv_inited) {
                pthread_cond_broadcast(&h->chal_cv);
            }
            pthread_mutex_unlock(&h->chal_mu);
        }
        break;
    }
    case OS4_FP_CB_TX_CHALLENGE_REV: {
        int64_t chal = 0;
        (void)syms.readInt64(in, &chal);
        if (h) {
            bool matched = false;
            pthread_mutex_lock(&h->chal_mu);
            if (chal != 0 &&
                (h->active_ta_challenge == (uint64_t)chal ||
                 h->last_revoked_ta_challenge == (uint64_t)chal)) {
                if (h->active_ta_challenge == (uint64_t)chal) {
                    h->active_ta_challenge = 0ULL;
                }
                if (h->last_revoked_ta_challenge == (uint64_t)chal) {
                    h->last_revoked_ta_challenge = 0ULL;
                }
                matched = true;
            }
            pthread_mutex_unlock(&h->chal_mu);
            hal_emit_diag(h, "revoke_challenge_cb_done matched=%d nonzero=%d",
                          matched ? 1 : 0, chal != 0 ? 1 : 0);
        }
        break;
    }
    case OS4_FP_CB_TX_ACQUIRED: {
        int8_t acq_info = 0;
        int32_t vendor_code = 0;
        (void)syms.readByte(in, &acq_info);
        (void)syms.readInt32(in, &vendor_code);
        ev.type = DIJUN_GHAL_EVT_ACQUIRED;
        ev.code = (acq_info == 7) ? (1000 + vendor_code) : (int32_t)acq_info;
        emit = true;
        break;
    }
    case OS4_FP_CB_TX_ERROR: {
        int8_t err_byte = 0;
        int32_t vendor_code = 0;
        (void)syms.readByte(in, &err_byte);
        (void)syms.readInt32(in, &vendor_code);
        ev.type = DIJUN_GHAL_EVT_ERROR;
        ev.code = (err_byte == 8) ? (1000 + vendor_code) : (int32_t)err_byte;
        emit = true;
        op_terminal = true;
        break;
    }
    case OS4_FP_CB_TX_ENROLL_PROGRESS: {
        int32_t eid = 0, rem = 0;
        if (syms.readInt32(in, &eid) == 0 && syms.readInt32(in, &rem) == 0) {
            ev.type      = DIJUN_GHAL_EVT_ENROLL_PROGRESS;
            ev.hw_fid    = dijun_goodix_normalize_aidl_fid(eid);
            ev.remaining = rem > 0 ? (uint32_t)rem : 0u;
            emit = true;
            if (ev.remaining == 0u) {
                op_terminal = true;
                if (h) {
                    pthread_mutex_lock(&h->chal_mu);
                    if (h->active_ta_challenge != 0ULL) {
                        h->enroll_completed_chal = h->active_ta_challenge;
                    }
                    pthread_mutex_unlock(&h->chal_mu);
                }
            }
        }
        break;
    }
    case OS4_FP_CB_TX_AUTH_SUCCEEDED: {
        int32_t eid = 0, has_hat = 0, psize = 0, auth_type = 0, ts_non_null = 0, ts_sz = 0;
        int64_t chal = 0, suid = 0, aid = 0, ts_ms = 0;
        int32_t rc_eid = syms.readInt32(in, &eid);
        int32_t rc_has = syms.readInt32(in, &has_hat);
        if (rc_eid != 0 || rc_has != 0) {
            hal_emit_diag(h, "auth_succeeded_reject reason=parcel_hdr rc_eid=%d rc_has=%d",
                          (int)rc_eid, (int)rc_has);
            ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
            emit = true;
            break;
        }
        if (has_hat != 0) {
            int32_t rc_p = syms.readInt32(in, &psize);
            if (rc_p == 0) rc_p = syms.readInt64(in, &chal);
            if (rc_p == 0) rc_p = syms.readInt64(in, &suid);
            if (rc_p == 0) rc_p = syms.readInt64(in, &aid);
            if (rc_p == 0) rc_p = syms.readInt32(in, &auth_type);
            if (rc_p == 0) rc_p = syms.readInt32(in, &ts_non_null);
            if (rc_p == 0 && ts_non_null != 0) {
                rc_p = syms.readInt32(in, &ts_sz);
                if (rc_p == 0) rc_p = syms.readInt64(in, &ts_ms);
            }
            struct hat_mac_buf mb;
            memset(&mb, 0, sizeof(mb));
            mb.len = -2;
            int32_t rc_mac = (rc_p == 0) ? syms.readByteArray(in, &mb, hat_mac_alloc_cb) : rc_p;
            uint32_t norm_eid = dijun_goodix_normalize_aidl_fid(eid);
            bool mac_ok = (rc_p == 0 && rc_mac == 0 && mb.len == 32 && bytes_nonzero(mb.bytes, 32u));
            if (norm_eid != 0u && mac_ok) {
                ev.type    = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
                ev.hw_fid  = norm_eid;
                ev.has_hat = true;
                ev.raw_hat[0] = 0u;
                memcpy(ev.raw_hat + 1u, &chal, 8u);
                memcpy(ev.raw_hat + 9u, &suid, 8u);
                memcpy(ev.raw_hat + 17u, &aid, 8u);
                uint32_t at_u32 = (uint32_t)auth_type;
                memcpy(ev.raw_hat + 25u, &at_u32, 4u);
                memcpy(ev.raw_hat + 29u, &ts_ms, 8u);
                memcpy(ev.raw_hat + 37u, mb.bytes, 32u);
                op_terminal = true;
                hal_emit_diag(h, "auth_succeeded_hat_ok mac_len=%d at=0x%x ts_nn=%d chal_nz=%d suid_nz=%d aid_nz=%d",
                              (int)mb.len, (unsigned)at_u32, ts_non_null != 0 ? 1 : 0,
                              chal != 0 ? 1 : 0, suid != 0 ? 1 : 0, aid != 0 ? 1 : 0);
            } else {
                const char *reason = (rc_p != 0) ? "parcel_body" :
                                     (mb.len != -2 && mb.len != 32) ? "mac_len" :
                                     (rc_mac != 0) ? "parcel_mac" :
                                     (norm_eid == 0u) ? "eid_zero" :
                                     (mb.len != 32) ? "mac_len" : "mac_zero";
                hal_emit_diag(h, "auth_succeeded_reject reason=%s rc_p=%d rc_mac=%d eid_nz=%d mac_len=%d at=0x%x psize=%d ts_nn=%d",
                              reason, (int)rc_p, (int)rc_mac, norm_eid != 0u ? 1 : 0,
                              (int)mb.len, (unsigned)(uint32_t)auth_type, (int)psize,
                              ts_non_null != 0 ? 1 : 0);
                ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
            }
            wipe_local_bytes(&mb, sizeof(mb));
            wipe_local_bytes(&chal, sizeof(chal));
            wipe_local_bytes(&suid, sizeof(suid));
            wipe_local_bytes(&aid, sizeof(aid));
            wipe_local_bytes(&ts_ms, sizeof(ts_ms));
        } else {
            hal_emit_diag(h, "auth_succeeded_reject reason=no_hat eid_nz=%d",
                          dijun_goodix_normalize_aidl_fid(eid) != 0u ? 1 : 0);
            ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        }
        emit = true;
        break;
    }
    case OS4_FP_CB_TX_AUTH_FAILED:
        ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
        emit = true;
        break;
    case OS4_FP_CB_TX_LOCKOUT_TIMED: {
        int64_t dur_ms = 30000;
        (void)syms.readInt64(in, &dur_ms);
        ev.type = DIJUN_GHAL_EVT_LOCKOUT_TIMED;
        ev.code = (dur_ms > 0 && dur_ms < 600000) ? (int32_t)dur_ms : 30000;
        emit = true;
        op_terminal = true;
        break;
    }
    case OS4_FP_CB_TX_LOCKOUT_PERMANENT:
        ev.type = DIJUN_GHAL_EVT_LOCKOUT_PERMANENT;
        ev.code = 30000;
        emit = true;
        op_terminal = true;
        break;
    case OS4_FP_CB_TX_LOCKOUT_CLEARED:
    case OS4_FP_CB_TX_INTERACTION_DETECTED:
    case OS4_FP_CB_TX_AUTH_ID_RETRIEVED:
    case OS4_FP_CB_TX_AUTH_ID_INVALIDATED:
    case OS4_FP_CB_TX_SESSION_CLOSED:
        break;
    case OS4_FP_CB_TX_ENROLLMENTS_ENUM: {
        int32_t cnt = 0;
        if (syms.readInt32(in, &cnt) == 0 && cnt >= 0 && cnt <= 32) {
            ev.type = DIJUN_GHAL_EVT_ENUMERATED;
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t fid = 0;
                (void)syms.readInt32(in, &fid);
                uint32_t norm_fid = dijun_goodix_normalize_aidl_fid(fid);
                if (norm_fid != 0u && ev.enum_count < 8u) {
                    ev.enum_fids[ev.enum_count++] = norm_fid;
                }
            }
            emit = true;
        }
        break;
    }
    case OS4_FP_CB_TX_ENROLLMENTS_REMOVED: {
        /* FP-BUG-05: Iterate all cnt removed fids instead of dropping fids[1..cnt-1] */
        int32_t cnt = 0;
        if (syms.readInt32(in, &cnt) == 0 && cnt > 0 && cnt <= 32) {
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t fid = 0;
                if (syms.readInt32(in, &fid) == 0) {
                    uint32_t norm_fid = dijun_goodix_normalize_aidl_fid(fid);
                    if (norm_fid != 0u && removed_cnt < 32u) {
                        removed_fids[removed_cnt++] = norm_fid;
                    }
                }
            }
        }
        break;
    }
    default:
        break;
    }

    if (op_terminal && h) {
        AIBinder *done_sig = NULL;
        pthread_mutex_lock(&h->mu);
        h->op_completed_seq    = h->op_launch_seq;
        h->active_biometric_op = false;
        /* R3.1-E1 Defect #4: Do NOT clear h->fod_press_armed or h->aidl_ptr_down_sent here!
         * Terminal callbacks (e.g. Enroll press #10 rem=0 or AuthSucceeded) arrive while the
         * user's finger is still down (fod_press_status == 1 in xiaomi_touch_dijun.ko).
         * Preserving both flags guarantees pointer_up() / disarm_fod_idle() / next op start
         * emits 0x81 (clearing fod_press_status back to 0 so the next 0x80 triggers sysfs_notify)
         * and pairs ISession::onPointerUp(0) cleanly without hanging pointer_down. */
        done_sig               = h->cancel_binder;
        h->cancel_binder       = NULL;
        pthread_mutex_unlock(&h->mu);
        if (done_sig && syms.decStrong) {
            syms.decStrong(done_sig);
        }
    }

    if (out && syms.writeStatusHeader && syms.AStatus_newOk && syms.AStatus_delete) {
        AStatus *ok = syms.AStatus_newOk();
        if (ok) {
            (void)syms.writeStatusHeader(out, ok);
            syms.AStatus_delete(ok);
        }
    }
    if (removed_cnt > 0u && cb) {
        for (uint32_t i = 0u; i < removed_cnt; ++i) {
            struct dijun_goodix_hal_evt rev;
            memset(&rev, 0, sizeof(rev));
            rev.type   = DIJUN_GHAL_EVT_REMOVED;
            rev.hw_fid = removed_fids[i];
            cb(cb_ctx, &rev);
        }
    }
    if (emit && cb) {
        cb(cb_ctx, &ev);
    }

    release_cb_inflight(h, false);
    return 0;
}

#ifndef DIJUN_HOST_TEST_BUILD
static bool load_binder_syms(void *dl, struct binder_ndk_syms *s)
{
    memset(s, 0, sizeof(*s));
    #define LOAD_SYM(field, name) do { \
        void *_p = dlsym(dl, name); \
        if (!_p) return false; \
        memcpy(&(s->field), &_p, sizeof(s->field)); \
    } while (0)

    LOAD_SYM(checkService,                    "AServiceManager_checkService");
    LOAD_SYM(Class_define,                    "AIBinder_Class_define");
    LOAD_SYM(associateClass,                  "AIBinder_associateClass");
    LOAD_SYM(AIBinder_new,                    "AIBinder_new");
    LOAD_SYM(incStrong,                       "AIBinder_incStrong");
    LOAD_SYM(decStrong,                       "AIBinder_decStrong");
    LOAD_SYM(prepareTransaction,              "AIBinder_prepareTransaction");
    LOAD_SYM(transact,                        "AIBinder_transact");
    LOAD_SYM(AParcel_delete,                  "AParcel_delete");
    LOAD_SYM(readStatusHeader,                "AParcel_readStatusHeader");
    LOAD_SYM(writeStatusHeader,               "AParcel_writeStatusHeader");
    LOAD_SYM(AStatus_newOk,                   "AStatus_newOk");
    LOAD_SYM(AStatus_isOk,                    "AStatus_isOk");
    LOAD_SYM(AStatus_getStatus,               "AStatus_getStatus");
    LOAD_SYM(AStatus_getExceptionCode,        "AStatus_getExceptionCode");
    LOAD_SYM(AStatus_getServiceSpecificError, "AStatus_getServiceSpecificError");
    LOAD_SYM(AStatus_delete,                  "AStatus_delete");
    LOAD_SYM(writeInt32,                      "AParcel_writeInt32");
    LOAD_SYM(writeInt64,                      "AParcel_writeInt64");
    LOAD_SYM(writeFloat,                      "AParcel_writeFloat");
    LOAD_SYM(writeByte,                       "AParcel_writeByte");
    LOAD_SYM(writeByteArray,                  "AParcel_writeByteArray");
    LOAD_SYM(writeStrongBinder,               "AParcel_writeStrongBinder");
    LOAD_SYM(readInt32,                       "AParcel_readInt32");
    LOAD_SYM(readInt64,                       "AParcel_readInt64");
    LOAD_SYM(readByte,                        "AParcel_readByte");
    LOAD_SYM(readByteArray,                   "AParcel_readByteArray");
    LOAD_SYM(readStrongBinder,                "AParcel_readStrongBinder");
    #undef LOAD_SYM

    /* Optional ABinderProcess_startThreadPool & AIBinder_markVintfStability (verified in OS4 libbinder_ndk.so) */
    void *stp = dlsym(dl, "ABinderProcess_startThreadPool");
    if (stp) {
        memcpy(&s->startThreadPool, &stp, sizeof(s->startThreadPool));
    }
    void *mvs = dlsym(dl, "AIBinder_markVintfStability");
    if (mvs) {
        memcpy(&s->markVintfStability, &mvs, sizeof(s->markVintfStability));
    }
    void *gdp = dlsym(dl, "AParcel_getDataPosition");
    if (gdp) {
        memcpy(&s->getDataPosition, &gdp, sizeof(s->getDataPosition));
    }
    void *sdp = dlsym(dl, "AParcel_setDataPosition");
    if (sdp) {
        memcpy(&s->setDataPosition, &sdp, sizeof(s->setDataPosition));
    }
    void *ia = dlsym(dl, "AIBinder_isAlive");
    if (ia) {
        memcpy(&s->isAlive, &ia, sizeof(s->isAlive));
    }
    void *pg = dlsym(dl, "AIBinder_ping");
    if (pg) {
        memcpy(&s->ping, &pg, sizeof(s->ping));
    }
    return true;
}
#endif

#ifdef DIJUN_HOST_TEST_BUILD
static bool validate_binder_syms_complete(const struct binder_ndk_syms *s)
{
    return s->checkService && s->Class_define && s->associateClass &&
           s->AIBinder_new && s->decStrong && s->prepareTransaction && s->transact &&
           s->AParcel_delete && s->readStatusHeader && s->writeStatusHeader &&
           s->AStatus_newOk && s->AStatus_isOk && s->AStatus_getStatus &&
           s->AStatus_getExceptionCode && s->AStatus_getServiceSpecificError &&
           s->AStatus_delete && s->writeInt32 && s->writeInt64 && s->writeFloat &&
           s->writeByte && s->writeByteArray && s->writeStrongBinder &&
           s->readInt32 && s->readInt64 && s->readByte && s->readByteArray &&
           s->readStrongBinder;
}
#endif

/* Open libbinder_ndk.so with RTLD_NODELETE (never dlclose) and cache process-global
 * AIBinder_Class descriptors so callback pointers in AIBinder_Class never dangle. */
static bool acquire_binder_cache(bool start_pool,
                                 struct binder_global_cache *out_snap,
                                 int *out_fail_stage)
{
    if (out_fail_stage) *out_fail_stage = 0;
    pthread_mutex_lock(&g_binder_cache_mu);

    if (!g_binder_cache.ready) {
#ifdef DIJUN_HOST_TEST_BUILD
        if (!g_has_test_binder_ndk) {
            pthread_mutex_unlock(&g_binder_cache_mu);
            if (out_fail_stage) *out_fail_stage = 1;
            return false;
        }
        if (!validate_binder_syms_complete(&g_test_binder_syms)) {
            pthread_mutex_unlock(&g_binder_cache_mu);
            if (out_fail_stage) *out_fail_stage = 2;
            return false;
        }
        g_binder_cache.dl   = (void *)(uintptr_t)0x1u;
        g_binder_cache.syms = g_test_binder_syms;
#else
        if (!g_binder_cache.dl) {
            void *dl = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
            if (!dl) {
                dl = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
            }
            if (!dl) {
                pthread_mutex_unlock(&g_binder_cache_mu);
                if (out_fail_stage) *out_fail_stage = 1;
                return false;
            }
            if (!load_binder_syms(dl, &g_binder_cache.syms)) {
                /* Retain RTLD_NODELETE handle without dlclose; report missing symbols */
                memset(&g_binder_cache.syms, 0, sizeof(g_binder_cache.syms));
                pthread_mutex_unlock(&g_binder_cache_mu);
                if (out_fail_stage) *out_fail_stage = 2;
                return false;
            }
            g_binder_cache.dl = dl;
        }
#endif
        if (!g_binder_cache.cls_ifingerprint) {
            g_binder_cache.cls_ifingerprint = g_binder_cache.syms.Class_define(
                OS4_FP_AIDL_IFINGERPRINT_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_isession) {
            g_binder_cache.cls_isession = g_binder_cache.syms.Class_define(
                OS4_FP_AIDL_ISESSION_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_icancel) {
            g_binder_cache.cls_icancel = g_binder_cache.syms.Class_define(
                OS4_FP_AIDL_ICANCEL_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_gk_hat_broker) {
            g_binder_cache.cls_gk_hat_broker = g_binder_cache.syms.Class_define(
                DIJUN_GK_HAT_BROKER_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
#ifdef DIJUN_HOST_TEST_BUILD
        if (!g_binder_cache.cls_legacy_gk_verify_test) {
            g_binder_cache.cls_legacy_gk_verify_test = g_binder_cache.syms.Class_define(
                OS4_AIDL_IGATEKEEPER_DESC_TEST, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
#endif
        if (!g_binder_cache.cls_ixiaomifp) {
            g_binder_cache.cls_ixiaomifp = g_binder_cache.syms.Class_define(
                OS4_XMFX_AIDL_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_isession_cb) {
            g_binder_cache.cls_isession_cb = g_binder_cache.syms.Class_define(
                OS4_FP_AIDL_ISESSION_CB_DESC, aidl_cb_on_create, aidl_cb_on_destroy, aidl_cb_on_transact);
        }
        if (!g_binder_cache.cls_ifingerprint || !g_binder_cache.cls_isession ||
            !g_binder_cache.cls_icancel || !g_binder_cache.cls_gk_hat_broker ||
            !g_binder_cache.cls_ixiaomifp || !g_binder_cache.cls_isession_cb) {
            pthread_mutex_unlock(&g_binder_cache_mu);
            if (out_fail_stage) *out_fail_stage = 3;
            return false;
        }
        g_binder_cache.ready = true;
    }

    if (start_pool && !g_binder_cache.pool_started && g_binder_cache.syms.startThreadPool) {
        g_binder_cache.syms.startThreadPool();
        g_binder_cache.pool_started = true;
    }
    if (out_snap) {
        *out_snap = g_binder_cache;
    }
    pthread_mutex_unlock(&g_binder_cache_mu);
    return true;
}

/* Verified against OS4 android.hardware.keymaster-V4-ndk.so::HardwareAuthToken::writeToParcel (0x44c4):
 * [int32 non_null=1][int32 hat_sz=84][int64 chal][int64 suid][int64 aid][int32 authType]
 * [int32 ts_non_null=1][int32 ts_sz=12][int64 milliSeconds (HOST ORDER!)][byte[32] mac via writeByteArray] */
static bool write_aidl_hat_from_gk(const struct binder_ndk_syms *s, AParcel *in,
                                   const struct gk_aidl_hat *gh)
{
    if (!s || !in || !gh || !bytes_nonzero(gh->mac, 32u)) {
        return false;
    }
    if (s->writeInt32(in, 1) != 0) return false;
    if (s->writeInt32(in, 84) != 0) return false;
    if (s->writeInt64(in, gh->challenge) != 0) return false;
    if (s->writeInt64(in, gh->user_id) != 0) return false;
    if (s->writeInt64(in, gh->authenticator_id) != 0) return false;
    if (s->writeInt32(in, gh->authenticator_type) != 0) return false;
    if (s->writeInt32(in, 1) != 0) return false;
    if (s->writeInt32(in, 12) != 0) return false;
    if (s->writeInt64(in, gh->timestamp_ms) != 0) return false;
    if (s->writeByteArray(in, (const int8_t *)gh->mac, 32) != 0) return false;
    return true;
}

struct aidl_status_diag {
    bool ok;
    int32_t ex_code;
    int32_t svc_err;
    binder_status_t status_code;
};

static bool read_out_status_diag(const struct binder_ndk_syms *s, const AParcel *out,
                                 struct aidl_status_diag *d)
{
    struct aidl_status_diag local = { false, -1, 0, -1 };
    if (!out) {
        if (d) *d = local;
        return false;
    }
    AStatus *st = NULL;
    binder_status_t rrc = s->readStatusHeader(out, &st);
    if (rrc != 0 || !st) {
        local.status_code = (rrc != 0) ? rrc : -1;
        if (st) s->AStatus_delete(st);
        if (d) *d = local;
        return false;
    }
    local.ok = s->AStatus_isOk(st);
    if (local.ok) {
        local.ex_code     = 0;
        local.svc_err     = 0;
        local.status_code = 0;
    } else {
        local.ex_code     = s->AStatus_getExceptionCode ? s->AStatus_getExceptionCode(st) : -1;
        local.svc_err     = s->AStatus_getServiceSpecificError ? s->AStatus_getServiceSpecificError(st) : 0;
        local.status_code = s->AStatus_getStatus ? s->AStatus_getStatus(st) : -1;
    }
    s->AStatus_delete(st);
    if (d) *d = local;
    return local.ok;
}

static bool check_out_status_ok(const struct binder_ndk_syms *s, const AParcel *out)
{
    return read_out_status_diag(s, out, NULL);
}

/* ============================================================================
 * 3b. Xiaomi FodEngineCore Coordination (IXiaomiFingerprint::extCmd + Touch_Fod_Enable)
 * Verified against /vendor/bin/hw/mfp-daemon 0x1cc78 & 0x1ce98 + synaptics_tcm2.ko
 * ============================================================================ */
struct dijun_xm_touch_ioctl_pkt {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
};
DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_xm_touch_ioctl_pkt) == 1032, "xm_touch_ioctl_pkt must be 1032B");

#define DIJUN_XM_TOUCH_IOC_SEL_LOCAL       _IOC(_IOC_NONE, 'T', 3, 0)
#define DIJUN_XM_TOUCH_IOC_CMD_LOCAL       _IOWR('T', 0, struct dijun_xm_touch_ioctl_pkt)
#define DIJUN_XM_TOUCH_CMD_SET_CUR_LOCAL   0u
#define DIJUN_XM_TOUCH_CMD_SET_LONG_LOCAL  7u    /* SET_LONG_VALUE: xiaomi_touch_mode @ 0x90e8 */
#define DIJUN_XM_TOUCH_MODE_FOD_EN_LOCAL   10u   /* Touch_Fod_Enable */
#define DIJUN_XM_TOUCH_MODE_FOD_VAL_LOCAL  0x20u /* FOD coordinate/press trigger: xiaomi_touch_mode @ 0x90f0 */
#define DIJUN_XM_TOUCH_FOD_VAL_DOWN        0x80  /* syna_touch_fod_down_event -> update_fod_press_status(1) */
#define DIJUN_XM_TOUCH_FOD_VAL_UP          0x81  /* syna_touch_fod_up_event   -> update_fod_press_status(0) */

static AIBinder *ensure_xmfx_svc(struct dijun_goodix_hal *h)
{
    if (!h || (hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) == 0u || !h->cls_ixiaomifp) {
        return NULL;
    }
    pthread_mutex_lock(&h->mu);
    AIBinder *existing = h->xm_fx_svc;
    pthread_mutex_unlock(&h->mu);
    if (existing) {
        return existing;
    }
    if (!h->bsyms.checkService || !h->bsyms.associateClass) {
        return NULL;
    }
    AIBinder *cand = h->bsyms.checkService(OS4_XMFX_AIDL_INSTANCE);
    if (!cand) {
        return NULL;
    }
    if (!h->bsyms.associateClass(cand, h->cls_ixiaomifp)) {
        if (h->bsyms.decStrong) h->bsyms.decStrong(cand);
        return NULL;
    }
    AIBinder *dup = NULL;
    pthread_mutex_lock(&h->mu);
    if (!h->xm_fx_svc) {
        h->xm_fx_svc = cand;
    } else {
        dup = cand;
        cand = h->xm_fx_svc;
    }
    pthread_mutex_unlock(&h->mu);
    if (dup && h->bsyms.decStrong) {
        h->bsyms.decStrong(dup);
    }
    return cand;
}

static int xmfx_ext_cmd(struct dijun_goodix_hal *h, int32_t cmd, int32_t param)
{
    AIBinder *fx = ensure_xmfx_svc(h);
    if (!fx) {
        return -ENODEV;
    }
    AParcel *in = NULL, *out = NULL;
    int rc = -EIO;
    if (h->bsyms.prepareTransaction(fx, &in) == 0 &&
        h->bsyms.writeInt32(in, cmd) == 0 &&
        h->bsyms.writeInt32(in, param) == 0 &&
        h->bsyms.transact(fx, OS4_XMFX_TX_EXT_CMD, &in, &out, 0u) == 0 &&
        check_out_status_ok(&h->bsyms, out)) {
        int32_t svc_ret = 0;
        (void)h->bsyms.readInt32(out, &svc_ret);
        rc = 0;
    }
    if (in) h->bsyms.AParcel_delete(in);
    if (out) h->bsyms.AParcel_delete(out);
    return rc;
}

static void set_xiaomi_touch_fod_enable(bool enable)
{
    const char *tpath = getenv("DIJUN_XM_TOUCH_PATH");
#ifdef DIJUN_HOST_TEST_BUILD
    if (!tpath || !tpath[0]) {
        return;
    }
#else
    if (!tpath || !tpath[0]) {
        tpath = "/dev/xiaomi-touch";
    }
#endif
    pthread_mutex_lock(&g_xm_touch_mu);
    struct stat sb;
    if (lstat(tpath, &sb) == 0) {
        if (S_ISLNK(sb.st_mode)) {
            pthread_mutex_unlock(&g_xm_touch_mu);
            return;
        }
        if (S_ISREG(sb.st_mode)) {
            int rfd = open(tpath, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
            if (rfd >= 0) {
                struct stat fst;
                if (fstat(rfd, &fst) == 0 && S_ISREG(fst.st_mode)) {
                    char line[48];
                    int n = snprintf(line, sizeof(line), "Touch_Fod_Enable=%d\n", enable ? 1 : 0);
                    if (n > 0) {
                        ssize_t wr = write(rfd, line, (size_t)n);
                        (void)wr;
                    }
                }
                close(rfd);
            }
            pthread_mutex_unlock(&g_xm_touch_mu);
            return;
        }
    }
    int fd = open(tpath, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        pthread_mutex_unlock(&g_xm_touch_mu);
        return;
    }
    struct dijun_xm_touch_ioctl_pkt pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.touch_id    = 0;
    pkt.cmd         = 0u;  /* SET_CUR_VALUE */
    pkt.mode        = 10u; /* Touch_Fod_Enable */
    pkt.data_len    = 1u;
    pkt.data_buf[0] = enable ? 1 : 0;
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_SEL_LOCAL, 0UL);
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_CMD_LOCAL, &pkt);
    close(fd);
    pthread_mutex_unlock(&g_xm_touch_mu);
}

int dijun_goodix_build_fod_press_pkt(bool down, int32_t x, int32_t y,
                                     uint32_t minor, uint32_t major,
                                     void *out_pkt_1032, size_t out_cap)
{
    if (!out_pkt_1032 || out_cap < sizeof(struct dijun_xm_touch_ioctl_pkt)) {
        return -EINVAL;
    }
    struct dijun_xm_touch_ioctl_pkt pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.touch_id = 0;
    pkt.cmd      = DIJUN_XM_TOUCH_CMD_SET_LONG_LOCAL;
    pkt.mode     = DIJUN_XM_TOUCH_MODE_FOD_VAL_LOCAL;
    pkt.data_len = 5u;
    if (down) {
        int32_t cx = (x > 0 && x < 1440) ? x : DIJUN_FP_PHYS_SENSOR_CX_PX;
        int32_t cy = (y > 0 && y < 3200) ? y : DIJUN_FP_PHYS_SENSOR_CY_PX;
        uint32_t ma = (major > 0u) ? major : 64u;
        uint32_t mi = (minor > 0u) ? minor : 64u;
        if (ma > 255u) ma = 255u;
        if (mi > 255u) mi = 255u;
        /* Verified synaptics_tcm2.ko::syna_tcm_set_fod_value (0x1a258..0x1a2e4):
         * [0]=0x80 (DOWN), [1]=px_x (kernel scales by resolution_factor), [2]=px_y,
         * [3]=width_minor (w19->w4->ABS_MT_WIDTH_MINOR), [4]=width_major (w22->w3->ABS_MT_WIDTH_MAJOR). */
        pkt.data_buf[0] = DIJUN_XM_TOUCH_FOD_VAL_DOWN;
        pkt.data_buf[1] = cx;
        pkt.data_buf[2] = cy;
        pkt.data_buf[3] = (int32_t)mi;
        pkt.data_buf[4] = (int32_t)ma;
    } else {
        pkt.data_buf[0] = DIJUN_XM_TOUCH_FOD_VAL_UP;
    }
    memcpy(out_pkt_1032, &pkt, sizeof(pkt));
    return 0;
}

static int sync_fod_press_via_xiaomi_touch(bool down, int32_t x, int32_t y,
                                           uint32_t minor, uint32_t major)
{
    const char *tpath = getenv("DIJUN_XM_TOUCH_PATH");
#ifdef DIJUN_HOST_TEST_BUILD
    if (!tpath || !tpath[0]) {
        return -ENOENT;
    }
#else
    if (!tpath || !tpath[0]) {
        tpath = "/dev/xiaomi-touch";
    }
#endif
    struct dijun_xm_touch_ioctl_pkt pkt;
    int brc = dijun_goodix_build_fod_press_pkt(down, x, y, minor, major, &pkt, sizeof(pkt));
    if (brc != 0) {
        return brc;
    }

    pthread_mutex_lock(&g_xm_touch_mu);
    struct stat sb;
    if (lstat(tpath, &sb) == 0) {
        if (S_ISLNK(sb.st_mode)) {
            pthread_mutex_unlock(&g_xm_touch_mu);
            return -ELOOP;
        }
        if (S_ISREG(sb.st_mode)) {
            int rfd = open(tpath, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (rfd < 0) {
                int err = -errno;
                pthread_mutex_unlock(&g_xm_touch_mu);
                return err;
            }
            struct stat fst;
            int wrc = -EINVAL;
            if (fstat(rfd, &fst) == 0 && S_ISREG(fst.st_mode)) {
                char line[96];
                int n = down
                        ? snprintf(line, sizeof(line), "Fod_Press=0x80 x=%d y=%d mi=%d ma=%d\n",
                                   pkt.data_buf[1], pkt.data_buf[2], pkt.data_buf[3], pkt.data_buf[4])
                        : snprintf(line, sizeof(line), "Fod_Press=0x81\n");
                if (n > 0) {
                    ssize_t wr = write(rfd, line, (size_t)n);
                    wrc = (wr == (ssize_t)n) ? 0 : -EIO;
                }
            }
            close(rfd);
            pthread_mutex_unlock(&g_xm_touch_mu);
            return wrc;
        }
    }

    int fd = open(tpath, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&g_xm_touch_mu);
        return err;
    }
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_SEL_LOCAL, 0UL);
    if (down) {
        /* Guarantee touch_mode[0][10].active_val != 0 before 0x80 so xiaomi_touch_mode
         * (0x9288..0x9570) dispatches syna_tcm_set_fod_value -> update_fod_press_status(1)
         * -> sysfs_notify("fod_press_status") -> mfp-daemon TouchMonitorThread wakeup. */
        struct dijun_xm_touch_ioctl_pkt en_pkt;
        memset(&en_pkt, 0, sizeof(en_pkt));
        en_pkt.touch_id    = 0;
        en_pkt.cmd         = DIJUN_XM_TOUCH_CMD_SET_CUR_LOCAL;
        en_pkt.mode        = DIJUN_XM_TOUCH_MODE_FOD_EN_LOCAL;
        en_pkt.data_len    = 1u;
        en_pkt.data_buf[0] = 1;
        (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_CMD_LOCAL, &en_pkt);
    }
    int rc = (ioctl(fd, DIJUN_XM_TOUCH_IOC_CMD_LOCAL, &pkt) == 0) ? 0 : -errno;
    close(fd);
    pthread_mutex_unlock(&g_xm_touch_mu);
    return rc;
}

int dijun_goodix_sync_fod_press(bool down, int32_t x, int32_t y,
                                uint32_t minor, uint32_t major)
{
    return sync_fod_press_via_xiaomi_touch(down, x, y, minor, major);
}

int dijun_goodix_hal_last_fod_press_rc(struct dijun_goodix_hal *h)
{
    if (!h) {
        return -EINVAL;
    }
    pthread_mutex_lock(&h->mu);
    int rc = h->last_fod_press_rc;
    pthread_mutex_unlock(&h->mu);
    return rc;
}

static int sync_fod_press_sysfs_fallback(struct dijun_goodix_hal *h, bool down,
                                         int32_t x, int32_t y,
                                         uint32_t minor, uint32_t major)
{
    /* Primary hardware trigger: OS4 /dev/xiaomi-touch SET_LONG_VALUE mode=0x20.
     * Kernel store_fod_press_status (xiaomi_touch_dijun.ko @ 0x5d80) is a 3-insn no-op
     * (bti c; mov x0, x3; ret) that never updates fod_press_status_value or calls
     * sysfs_notify(); only /dev/xiaomi-touch cmd=7 mode=0x20 invokes update_fod_press_status(). */
    int rc = sync_fod_press_via_xiaomi_touch(down, x, y, minor, major);
    if (h) {
        pthread_mutex_lock(&h->mu);
        h->last_fod_press_rc = rc;
        if (down) {
            if (rc == 0) {
                h->fod_press_armed = true;
            }
        } else {
            h->fod_press_armed = false;
        }
        pthread_mutex_unlock(&h->mu);
    }

    /* Explicit env-override path is used exclusively by host mock tests. */
    const char *spath = getenv("DIJUN_FOD_PRESS_SYSFS_PATH");
    if (!spath || !spath[0]) {
        return rc;
    }
    int rfd = open(spath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (rfd >= 0) {
        char cbuf[16];
        ssize_t rn = read(rfd, cbuf, sizeof(cbuf) - 1u);
        close(rfd);
        if (rn > 0) {
            char cur = cbuf[0];
            if (down && cur == '1') {
                return rc;
            }
            if (!down && cur == '0') {
                return rc;
            }
        }
    }
    int wfd = open(spath, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (wfd >= 0) {
        const char *msg = down ? "1\n" : "0\n";
        ssize_t wr = write(wfd, msg, 2u);
        (void)wr;
        close(wfd);
    }
    return rc;
}

static int send_aidl_pointer_up_raw(struct dijun_goodix_hal *h, AIBinder *sess)
{
    if (!h || !sess || !h->bsyms.prepareTransaction || !h->bsyms.writeInt32 ||
        !h->bsyms.transact || !h->bsyms.AParcel_delete) {
        return -ENODEV;
    }
    AParcel *in = NULL, *out = NULL;
    int rc = -EIO;
    if (h->bsyms.prepareTransaction(sess, &in) == 0 &&
        h->bsyms.writeInt32(in, 0) == 0 &&
        h->bsyms.transact(sess, OS4_FP_SESS_TX_POINTER_UP, &in, &out, 0u) == 0 &&
        check_out_status_ok(&h->bsyms, out)) {
        rc = 0;
    }
    if (in) h->bsyms.AParcel_delete(in);
    if (out) h->bsyms.AParcel_delete(out);
    return rc;
}

static bool kernel_fod_press_status_read_char(char *out_ch)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *spath = getenv("DIJUN_FOD_PRESS_SYSFS_PATH");
    if (!spath || !spath[0]) {
        return false;
    }
#else
    const char *spath = "/sys/class/touch/touch_dev/fod_press_status";
#endif
    int fd = open(spath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    char ch = '\0';
    ssize_t n = read(fd, &ch, 1u);
    close(fd);
    if (n != 1) {
        return false;
    }
    *out_ch = ch;
    return true;
}

static bool kernel_fod_press_status_is_stuck_high(void)
{
    char ch = '\0';
    return kernel_fod_press_status_read_char(&ch) && ch == '1';
}

static bool kernel_fod_press_status_is_confirmed_low(void)
{
    char ch = '\0';
    return kernel_fod_press_status_read_char(&ch) && ch == '0';
}

#define DIJUN_GOODIX_LPWG_WAKE_GRACE_MS 2000ULL

static bool goodix_lpwg_wake_grace_active(uint64_t wake_since_ms, uint64_t now_ms)
{
    return (wake_since_ms != 0ULL && now_ms >= wake_since_ms &&
            (now_ms - wake_since_ms) <= DIJUN_GOODIX_LPWG_WAKE_GRACE_MS);
}

#ifdef DIJUN_HOST_TEST_BUILD
static uint32_t g_test_wake_inversions = 0u;

uint32_t dijun_goodix_test_wake_inversion_count(void)
{
    return __atomic_load_n(&g_test_wake_inversions, __ATOMIC_ACQUIRE);
}

void dijun_goodix_test_reset_wake_inversion_count(void)
{
    __atomic_store_n(&g_test_wake_inversions, 0u, __ATOMIC_RELEASE);
}

bool dijun_goodix_test_lpwg_keep_on_arm(bool scr_on, bool was_armed, bool sysfs_high,
                                        bool from_lpwg, bool allow_lpwg_keep,
                                        uint64_t wake_since_ms, uint64_t now_ms)
{
    bool eff_lpwg = allow_lpwg_keep &&
                    (from_lpwg || !scr_on || goodix_lpwg_wake_grace_active(wake_since_ms, now_ms));
    return (eff_lpwg && !was_armed && sysfs_high);
}
#endif

static void arm_fod_engine_for_active_op_ex(struct dijun_goodix_hal *h, bool active,
                                            bool from_lpwg, bool allow_lpwg_keep)
{
    if (!h || (hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
        return;
    }
    bool wake_grace = false;
    pthread_mutex_lock(&h->mu);
    AIBinder *sess     = hal_acquire_binder_locked(h, h->session_binder);
    bool was_armed     = h->fod_press_armed;
    bool was_aidl_down = h->aidl_ptr_down_sent;
    uint64_t wake_ms   = h->lpwg_wake_since_ms;
    bool scr_on        = h->screen_is_on;
    if (active) {
        uint64_t now_ms = hal_mono_ms_now();
#ifdef DIJUN_HOST_TEST_BUILD
        if (wake_ms != 0ULL && now_ms < wake_ms) {
            __atomic_fetch_add(&g_test_wake_inversions, 1u, __ATOMIC_RELAXED);
        }
#endif
        wake_grace = goodix_lpwg_wake_grace_active(wake_ms, now_ms);
        if (was_armed) {
            h->fod_press_armed = false;
        }
        if (was_aidl_down) {
            h->aidl_ptr_down_sent = false;
        }
        h->lpwg_wake_since_ms = 0ULL;
        h->active_biometric_op = true;
        h->screen_state_seq++;
    } else {
        h->active_biometric_op = false;
        h->fod_press_armed     = false;
        h->aidl_ptr_down_sent  = false;
        h->lpwg_wake_since_ms  = 0ULL;
        /* R2-P1-1: Only clear screen_off_sysfs_was_low when screen is ON.
         * During screen-OFF, cancel() must preserve a prior low reading so a later
         * LPWG 0->1 rising edge still arms lpwg_wake_since_ms upon screen wake. */
        if (scr_on) {
            h->screen_off_sysfs_was_low = false;
        }
    }
    uint64_t scr_seq = h->screen_state_seq;
    pthread_mutex_unlock(&h->mu);

    if (active) {
        /* R3.1-E1 Defect #4 + b000040 Q2 + R2 P1-1 + R3 P1-2:
         * On screen-on non-LPWG ops, guarantee fod_press_status == 0 before arming a new
         * op so update_fod_press_status(1) never skips sysfs_notify on a stale high latch.
         * When hardware LPWG raised fod_press_status == '1' (screen-off, explicit from_lpwg,
         * or bounded wake handoff after a screen-off 0->1 rising edge) and !was_armed,
         * NEVER send 0x81 or rewrite Touch_Fod_Enable=1 mid-capture! */
        bool sysfs_high = kernel_fod_press_status_is_stuck_high();
        bool eff_lpwg = allow_lpwg_keep && (from_lpwg || !scr_on || wake_grace);
        bool lpwg_already_live = (eff_lpwg && !was_armed && sysfs_high);
        bool need_clear_stuck = was_armed || (!eff_lpwg && sysfs_high);
        if (need_clear_stuck) {
            (void)sync_fod_press_sysfs_fallback(h, false, 0, 0, 0u, 0u);
        }
        if (was_aidl_down) {
            (void)send_aidl_pointer_up_raw(h, sess);
        }
        if (!lpwg_already_live) {
            set_xiaomi_touch_fod_enable(true);
        }
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 1);
    } else {
        if (was_armed || getenv("DIJUN_FOD_PRESS_SYSFS_PATH") != NULL) {
            (void)sync_fod_press_sysfs_fallback(h, false, 0, 0, 0u, 0u);
        }
        if (was_aidl_down) {
            (void)send_aidl_pointer_up_raw(h, sess);
        }
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 0);
        /* R2-P1-1: After clearing an armed 0x81 latch while still screen-OFF, sample
         * sysfs outside h->mu and update screen_off_sysfs_was_low strictly if state
         * did not advance concurrently (confirmed '0' -> true, stuck '1'/err -> false). */
        if (!scr_on && was_armed) {
            bool confirmed_low = kernel_fod_press_status_is_confirmed_low();
            pthread_mutex_lock(&h->mu);
            if (!h->screen_is_on && h->screen_state_seq == scr_seq &&
                !h->active_biometric_op && !h->fod_press_armed) {
                h->screen_off_sysfs_was_low = confirmed_low;
            }
            pthread_mutex_unlock(&h->mu);
        }
    }
    hal_release_binder(h, sess);
}

static void arm_fod_engine_for_active_op(struct dijun_goodix_hal *h, bool active)
{
    arm_fod_engine_for_active_op_ex(h, active, false, false);
}

int dijun_goodix_hal_disarm_fod_idle(struct dijun_goodix_hal *h, bool release_fod_press)
{
    if (!h) {
        return -ENODEV;
    }
    uint64_t t0 = hal_mono_ms_now();
    pthread_mutex_lock(&h->mu);
    uint32_t rmask = h->ready_mask;
    if (rmask == 0u) {
        pthread_mutex_unlock(&h->mu);
        return -ENODEV;
    }
    if (h->test_ops) {
        pthread_mutex_unlock(&h->mu);
        hal_emit_diag(h, "fod_disarm_idle_done rc=0 release_press=%d test_ops=1 elapsed_ms=%llu",
                      release_fod_press ? 1 : 0, (unsigned long long)(hal_mono_ms_now() - t0));
        return 0;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
        pthread_mutex_unlock(&h->mu);
        return 0;
    }
    if (h->active_biometric_op) {
        pthread_mutex_unlock(&h->mu);
        hal_emit_diag(h, "fod_disarm_idle_done rc=0 release_press=%d active_op=1 elapsed_ms=%llu",
                      release_fod_press ? 1 : 0, (unsigned long long)(hal_mono_ms_now() - t0));
        return 0;
    }
    AIBinder *sess     = hal_acquire_binder_locked(h, h->session_binder);
    bool was_armed     = release_fod_press && h->fod_press_armed;
    bool was_aidl_down = release_fod_press && h->aidl_ptr_down_sent;
    if (was_armed) {
        h->fod_press_armed = false;
    }
    if (was_aidl_down) {
        h->aidl_ptr_down_sent = false;
    }
    pthread_mutex_unlock(&h->mu);

    if (was_armed) {
        (void)sync_fod_press_sysfs_fallback(h, false, 0, 0, 0u, 0u);
    }
    if (was_aidl_down) {
        (void)send_aidl_pointer_up_raw(h, sess);
    }
    hal_release_binder(h, sess);
    int rc = xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 0);
    uint64_t t1 = hal_mono_ms_now();
    hal_emit_diag(h, "fod_disarm_idle_done rc=%d release_press=%d was_armed=%d was_down=%d active_op=0 elapsed_ms=%llu",
                  rc, release_fod_press ? 1 : 0, was_armed ? 1 : 0, was_aidl_down ? 1 : 0,
                  (unsigned long long)(t1 >= t0 ? (t1 - t0) : 0ULL));
    return rc;
}

int dijun_goodix_hal_rearm_fod_ext(struct dijun_goodix_hal *h)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u) {
        return -ENODEV;
    }
    if (h->test_ops) {
        return 0;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
        return 0;
    }
    pthread_mutex_lock(&h->mu);
    bool active = h->active_biometric_op;
    bool scr_on = h->screen_is_on;
    pthread_mutex_unlock(&h->mu);
    if (!active) {
        return 0;
    }
    set_xiaomi_touch_fod_enable(true);
    int rc1 = xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
    int rc2 = xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
    int rc3 = xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 1);
    return (rc3 != 0) ? rc3 : ((rc2 != 0) ? rc2 : rc1);
}

/* Verified against android.hardware.biometrics.fingerprint-V4-ndk.so::SensorProps::readFromParcel (0x1cb10)
 * and android.hardware.biometrics.common-V4-ndk.so::CommonProps::readFromParcel (0x8618):
 * [int32 arr_len][int32 elem_non_null=1][int32 sp_sz>=12][int32 cp_non_null=1][int32 cp_sz>=8][int32 sensorId] */
static bool parse_v4_first_sensor_id(const struct binder_ndk_syms *s, const AParcel *out,
                                     int32_t *out_sid)
{
    int32_t arr_len = 0;
    if (s->readInt32(out, &arr_len) != 0 || arr_len <= 0) {
        return false;
    }
    int32_t non_null = 0, sp_sz = 0, cp_non_null = 0, cp_sz = 0, sid = 0;
    if (s->readInt32(out, &non_null) != 0 || non_null == 0) return false;
    if (s->readInt32(out, &sp_sz) != 0 || sp_sz < 12) return false;
    if (s->readInt32(out, &cp_non_null) != 0 || cp_non_null == 0) return false;
    if (s->readInt32(out, &cp_sz) != 0 || cp_sz < 8) return false;
    if (s->readInt32(out, &sid) != 0) return false;
    if (out_sid) *out_sid = sid;
    return true;
}

#define HAL_MAX_WEDGED_BINDER_WORKERS 4u
static uint32_t g_wedged_binder_workers = 0u;

#ifdef DIJUN_HOST_TEST_BUILD
uint32_t dijun_goodix_hal_test_wedged_workers(void)
{
    return __atomic_load_n(&g_wedged_binder_workers, __ATOMIC_ACQUIRE);
}
#endif

static uint32_t resolve_binder_op_timeout_ms(const char *env_name, uint32_t def_ms)
{
    uint32_t cap = def_ms;
    const char *env = env_name ? getenv(env_name) : NULL;
    if (env && env[0] != '\0') {
        char *endp = NULL;
        errno = 0;
        unsigned long v = strtoul(env, &endp, 10);
        if (errno != ERANGE && endp != env && *endp == '\0' && v >= 20UL && v <= 15000UL) {
            cap = (uint32_t)v;
        }
    }
    return cap;
}

enum hal_timed_binder_op {
    HAL_TBO_CLOSE_SESSION  = 1,
    HAL_TBO_CREATE_SESSION = 2,
    HAL_TBO_GET_PROPS      = 3,
};

struct hal_timed_binder_res {
    binder_status_t prep_rc;
    binder_status_t tx_rc;
    struct aidl_status_diag st_diag;
    AIBinder *out_sess;
    int32_t sensor_id;
    bool sensor_id_ok;
    int assoc_ok;
    bool timed_out;
};

struct hal_timed_binder_job {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            cv_inited;
    clockid_t       clk;
    uint32_t        refcnt;
    bool            done;
    bool            abandoned;

    struct binder_ndk_syms   syms;
    enum hal_timed_binder_op op;
    AIBinder                *target;
    bool                     owns_target_ref;
    AIBinder                *cb_binder;
    bool                     owns_cb_ref;
    AIBinder_Class          *cls_isession;
    int32_t                  sensor_id;
    int32_t                  android_user_id;

    struct hal_timed_binder_res res;
};

static void hal_timed_job_unref(struct hal_timed_binder_job *job)
{
    if (!job) {
        return;
    }
    if (__atomic_fetch_sub(&job->refcnt, 1u, __ATOMIC_ACQ_REL) == 1u) {
        if (job->cv_inited) {
            pthread_cond_destroy(&job->cv);
        }
        pthread_mutex_destroy(&job->mu);
        free(job);
    }
}

static void *hal_timed_binder_worker(void *raw)
{
    struct hal_timed_binder_job *job = (struct hal_timed_binder_job *)raw;
    struct hal_timed_binder_res local;
    memset(&local, 0, sizeof(local));
    local.prep_rc = -1;
    local.tx_rc = -1;
    local.st_diag.ex_code = -1;
    local.st_diag.status_code = -1;

    AParcel *in = NULL;
    AParcel *out = NULL;
    AIBinder *sess = NULL;

    if (job->op == HAL_TBO_CLOSE_SESSION) {
        local.prep_rc = job->syms.prepareTransaction(job->target, &in);
        if (local.prep_rc == 0) {
            local.tx_rc = job->syms.transact(job->target, OS4_FP_SESS_TX_CLOSE, &in, &out, 0u);
        } else {
            local.tx_rc = local.prep_rc;
        }
    } else if (job->op == HAL_TBO_GET_PROPS) {
        local.prep_rc = job->syms.prepareTransaction(job->target, &in);
        if (local.prep_rc == 0) {
            local.tx_rc = job->syms.transact(job->target, OS4_FP_AIDL_TX_GET_PROPS, &in, &out, 0u);
            if (local.tx_rc == 0 && read_out_status_diag(&job->syms, out, &local.st_diag)) {
                int32_t sid = 0;
                if (parse_v4_first_sensor_id(&job->syms, out, &sid)) {
                    local.sensor_id = sid;
                    local.sensor_id_ok = true;
                }
            } else if (local.tx_rc != 0) {
                local.st_diag.ok = false;
                local.st_diag.status_code = local.tx_rc;
            }
        }
    } else if (job->op == HAL_TBO_CREATE_SESSION) {
        local.prep_rc = job->syms.prepareTransaction(job->target, &in);
        if (local.prep_rc == 0) {
            bool wr_ok = (job->syms.writeInt32(in, job->sensor_id) == 0 &&
                          job->syms.writeInt32(in, job->android_user_id) == 0 &&
                          job->syms.writeStrongBinder(in, job->cb_binder) == 0);
            if (wr_ok) {
                local.tx_rc = job->syms.transact(job->target, OS4_FP_AIDL_TX_CREATE_SESSION, &in, &out, 0u);
                if (local.tx_rc == 0 && read_out_status_diag(&job->syms, out, &local.st_diag)) {
                    if (job->syms.readStrongBinder(out, &sess) == 0 && sess != NULL) {
                        if (job->syms.associateClass(sess, job->cls_isession)) {
                            local.assoc_ok = 1;
                        } else {
                            if (job->syms.decStrong) {
                                job->syms.decStrong(sess);
                            }
                            sess = NULL;
                            local.assoc_ok = 0;
                        }
                    }
                } else if (local.tx_rc != 0) {
                    local.st_diag.ok = false;
                    local.st_diag.status_code = local.tx_rc;
                }
            } else {
                local.tx_rc = -EINVAL;
            }
        }
    }

    if (in && job->syms.AParcel_delete) {
        job->syms.AParcel_delete(in);
    }
    if (out && job->syms.AParcel_delete) {
        job->syms.AParcel_delete(out);
    }

    AIBinder *orphan_sess = NULL;
    pthread_mutex_lock(&job->mu);
    bool abandoned = job->abandoned;
    if (!abandoned) {
        local.out_sess = sess;
        job->res = local;
        job->done = true;
        pthread_cond_signal(&job->cv);
    } else {
        job->done = true;
        orphan_sess = sess;
    }
    pthread_mutex_unlock(&job->mu);

    if (orphan_sess && job->syms.decStrong) {
        job->syms.decStrong(orphan_sess);
    }
    if (job->owns_target_ref && job->target && job->syms.decStrong) {
        job->syms.decStrong(job->target);
    }
    if (job->owns_cb_ref && job->cb_binder && job->syms.decStrong) {
        job->syms.decStrong(job->cb_binder);
    }
    if (abandoned) {
        __atomic_fetch_sub(&g_wedged_binder_workers, 1u, __ATOMIC_ACQ_REL);
    }
    hal_timed_job_unref(job);
    return NULL;
}

static int run_timed_binder_op(const struct binder_ndk_syms *syms,
                               enum hal_timed_binder_op op,
                               AIBinder *target,
                               bool transfer_target_ref,
                               AIBinder *cb_binder,
                               AIBinder_Class *cls_isession,
                               int32_t sensor_id,
                               int32_t android_user_id,
                               uint32_t timeout_ms,
                               struct hal_timed_binder_res *out_res)
{
    if (out_res) {
        memset(out_res, 0, sizeof(*out_res));
        out_res->prep_rc = -1;
        out_res->tx_rc = -1;
        out_res->st_diag.ex_code = -1;
        out_res->st_diag.status_code = -1;
    }
    if (!syms || !target || !syms->prepareTransaction || !syms->transact ||
        (op == HAL_TBO_CREATE_SESSION && !cb_binder)) {
        if (transfer_target_ref && target && syms && syms->decStrong) {
            syms->decStrong(target);
        }
        return -EINVAL;
    }
    if (__atomic_load_n(&g_wedged_binder_workers, __ATOMIC_ACQUIRE) >= HAL_MAX_WEDGED_BINDER_WORKERS) {
        if (transfer_target_ref && syms->decStrong) {
            syms->decStrong(target);
        }
        if (out_res) {
            out_res->timed_out = true;
            out_res->tx_rc = -ETIMEDOUT;
        }
        return -ETIMEDOUT;
    }

    struct hal_timed_binder_job *job = (struct hal_timed_binder_job *)calloc(1, sizeof(*job));
    if (!job) {
        if (transfer_target_ref && syms->decStrong) {
            syms->decStrong(target);
        }
        return -ENOMEM;
    }
    pthread_mutex_init(&job->mu, NULL);
    job->clk = CLOCK_REALTIME;
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
            pthread_cond_init(&job->cv, &attr) == 0) {
            job->clk = CLOCK_MONOTONIC;
            job->cv_inited = true;
        }
        pthread_condattr_destroy(&attr);
    }
    if (!job->cv_inited && pthread_cond_init(&job->cv, NULL) == 0) {
        job->cv_inited = true;
    }
    if (!job->cv_inited) {
        pthread_mutex_destroy(&job->mu);
        free(job);
        if (transfer_target_ref && syms->decStrong) {
            syms->decStrong(target);
        }
        return -ENOMEM;
    }

    job->refcnt = 2u;
    job->syms = *syms;
    job->op = op;
    job->target = target;
    if (transfer_target_ref) {
        job->owns_target_ref = (syms->decStrong != NULL);
    } else if (syms->incStrong && syms->decStrong) {
        syms->incStrong(target);
        job->owns_target_ref = true;
    }
    job->cb_binder = cb_binder;
    if (cb_binder && syms->incStrong && syms->decStrong) {
        syms->incStrong(cb_binder);
        job->owns_cb_ref = true;
    }
    job->cls_isession = cls_isession;
    job->sensor_id = sensor_id;
    job->android_user_id = android_user_id;

    pthread_t tid;
    memset(&tid, 0, sizeof(tid));
    int prc = pthread_create(&tid, NULL, hal_timed_binder_worker, job);
    if (prc != 0) {
        if (job->owns_target_ref && job->syms.decStrong) {
            job->syms.decStrong(job->target);
        }
        if (job->owns_cb_ref && job->syms.decStrong) {
            job->syms.decStrong(job->cb_binder);
        }
        pthread_cond_destroy(&job->cv);
        pthread_mutex_destroy(&job->mu);
        free(job);
        return -EAGAIN;
    }

    struct timespec dl;
    memset(&dl, 0, sizeof(dl));
    bool have_dl = (clock_gettime(job->clk, &dl) == 0);
    if (have_dl) {
        dl.tv_sec += (time_t)(timeout_ms / 1000u);
        dl.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
        if (dl.tv_nsec >= 1000000000L) {
            dl.tv_sec += 1;
            dl.tv_nsec -= 1000000000L;
        }
    }

    bool timed_out = false;
    struct hal_timed_binder_res res_copy;
    memset(&res_copy, 0, sizeof(res_copy));
    pthread_mutex_lock(&job->mu);
    while (!job->done) {
        int wrc = have_dl
                  ? pthread_cond_timedwait(&job->cv, &job->mu, &dl)
                  : pthread_cond_wait(&job->cv, &job->mu);
        if (wrc == ETIMEDOUT && !job->done) {
            break;
        }
    }
    if (job->done) {
        res_copy = job->res;
        job->res.out_sess = NULL;
    } else {
        job->abandoned = true;
        __atomic_fetch_add(&g_wedged_binder_workers, 1u, __ATOMIC_ACQ_REL);
        timed_out = true;
    }
    pthread_mutex_unlock(&job->mu);

    if (timed_out) {
        (void)pthread_detach(tid);
        hal_timed_job_unref(job);
        if (out_res) {
            out_res->timed_out = true;
            out_res->tx_rc = -ETIMEDOUT;
        }
        return -ETIMEDOUT;
    }

    (void)pthread_join(tid, NULL);
    hal_timed_job_unref(job);
    if (out_res) {
        *out_res = res_copy;
    } else if (res_copy.out_sess && syms->decStrong) {
        syms->decStrong(res_copy.out_sess);
    }
    return 0;
}

int dijun_goodix_hal_check_mfp_service_once(int32_t *out_sensor_id,
                                            int32_t *out_mfp_pid,
                                            char *diag,
                                            size_t diag_cap)
{
    if (out_sensor_id) *out_sensor_id = -1;
    int32_t mpid = find_mfp_daemon_pid();
    if (out_mfp_pid) *out_mfp_pid = mpid;

#ifdef DIJUN_HOST_TEST_BUILD
    pthread_mutex_lock(&g_binder_cache_mu);
    bool has_mock = g_has_test_binder_ndk;
    pthread_mutex_unlock(&g_binder_cache_mu);
    if (!has_mock) {
        if (diag && diag_cap > 0u) snprintf(diag, diag_cap, "host_test_build");
        return -ENOTSUP;
    }
#endif

    struct binder_global_cache bc;
    int fail_stage = 0;
    if (!acquire_binder_cache(false, &bc, &fail_stage)) {
        if (diag && diag_cap > 0u) {
            snprintf(diag, diag_cap,
                     (fail_stage == 1) ? "libbinder_ndk_dlopen_fail" :
                     (fail_stage == 2) ? "libbinder_ndk_syms_missing" : "libbinder_ndk_class_fail");
        }
        return -ENOENT;
    }

    AIBinder *svc = bc.syms.checkService(OS4_FP_AIDL_IFINGERPRINT_DESC "/default");
    if (!svc) {
        if (diag && diag_cap > 0u) {
            snprintf(diag, diag_cap, "ifp_default=offline(mfp_pid=%d)", (int)mpid);
        }
        return -EAGAIN;
    }

    if (!bc.syms.associateClass(svc, bc.cls_ifingerprint)) {
        bc.syms.decStrong(svc);
        if (diag && diag_cap > 0u) {
            snprintf(diag, diag_cap,
                     "ifp_default=assoc_fail(assoc_ok=0,prep_rc=-38,tx_rc=-1,status_ok=0,ex=0,svc_err=0,sensor_id=-1,mfp_pid=%d)",
                     (int)mpid);
        }
        return -EPROTO;
    }

    int32_t sid = -1;
    AParcel *in = NULL, *out = NULL;
    struct aidl_status_diag st_diag = { false, 0, 0, -1 };
    binder_status_t prep_rc = bc.syms.prepareTransaction(svc, &in);
    binder_status_t tx_rc = -1;
    if (prep_rc == 0) {
        tx_rc = bc.syms.transact(svc, OS4_FP_AIDL_TX_GET_PROPS, &in, &out, 0u);
        if (tx_rc == 0 && read_out_status_diag(&bc.syms, out, &st_diag)) {
            sid = 0;
            int32_t parsed_sid = 0;
            if (parse_v4_first_sensor_id(&bc.syms, out, &parsed_sid)) {
                sid = parsed_sid;
            }
        }
    }
    if (in) bc.syms.AParcel_delete(in);
    if (out) bc.syms.AParcel_delete(out);
    bc.syms.decStrong(svc);

    const bool rpc_ok = (prep_rc == 0 && tx_rc == 0 && st_diag.ok);
    if (out_sensor_id) *out_sensor_id = rpc_ok ? sid : -1;
    if (diag && diag_cap > 0u) {
        snprintf(diag, diag_cap,
                 "ifp_default=%s(assoc_ok=1,prep_rc=%d,tx_rc=%d,status_ok=%d,ex=%d,svc_err=%d,sensor_id=%d,mfp_pid=%d)",
                 rpc_ok ? "online" : "tx_fail",
                 (int)prep_rc, (int)tx_rc, st_diag.ok ? 1 : 0,
                 (int)st_diag.ex_code, (int)st_diag.svc_err,
                 (int)(rpc_ok ? sid : -1), (int)mpid);
    }
    return rpc_ok ? 0 : -EIO;
}

static bool try_open_mfp_aidl(struct dijun_goodix_hal *h)
{
    h->mfp_pid = find_mfp_daemon_pid();
    h->ifp_svc_online = false;

    struct binder_global_cache bc;
    int fail_stage = 0;
    if (!acquire_binder_cache(true, &bc, &fail_stage)) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 (fail_stage == 1) ? "engine1_dlopen_binder_ndk_fail(mfp_pid=%d)" :
                 (fail_stage == 2) ? "engine1_binder_syms_missing(mfp_pid=%d)" :
                                     "engine1_cb_class_fail(mfp_pid=%d)",
                 (int)h->mfp_pid);
        return false;
    }

    h->binder_dl        = bc.dl;
    h->bsyms            = bc.syms;
    h->cls_ifingerprint = bc.cls_ifingerprint;
    h->cls_isession     = bc.cls_isession;
    h->cls_icancel      = bc.cls_icancel;
    h->cls_gk_hat_broker = bc.cls_gk_hat_broker;
#ifdef DIJUN_HOST_TEST_BUILD
    h->cls_legacy_gk_verify_test = bc.cls_legacy_gk_verify_test;
#endif
    h->cls_ixiaomifp    = bc.cls_ixiaomifp;
    h->cb_class         = bc.cls_isession_cb;

    /* Bounded retry while mfp-daemon is registering IFingerprint/default on Binder */
    int max_tries = (h->mfp_pid > 1) ? 15 : 8;
    int attempt = 0;
    for (attempt = 1; attempt <= max_tries; ++attempt) {
        h->mfp_pid = find_mfp_daemon_pid();
        h->fp_svc = h->bsyms.checkService(OS4_FP_AIDL_IFINGERPRINT_DESC "/default");
        if (h->fp_svc) {
            h->ifp_svc_online = true;
            break;
        }
        if (attempt < max_tries) {
#ifndef DIJUN_HOST_TEST_BUILD
            usleep(100000);
#endif
        }
    }

    if (!h->fp_svc) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_ifp_default_offline(mfp_pid=%d,tries=%d)",
                 (int)h->mfp_pid, max_tries);
        h->binder_dl = NULL;
        return false;
    }

    /* Associate IFingerprint class BEFORE any prepareTransaction on h->fp_svc */
    if (!h->bsyms.associateClass(h->fp_svc, h->cls_ifingerprint)) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_ifp_assoc_fail(assoc_ok=0,prep_rc=-38,tx_rc=-1,status_ok=0,ex=0,svc_err=0,sensor_id=-1,mfp_pid=%d)",
                 (int)h->mfp_pid);
        h->bsyms.decStrong(h->fp_svc);
        h->fp_svc    = NULL;
        h->binder_dl = NULL;
        return false;
    }

    /* Query sensorId via getSensorProps (tx=1) with bounded timeout */
    h->sensor_id = 0;
    const uint32_t open_to_ms = resolve_binder_op_timeout_ms("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS", 1500u);
    struct hal_timed_binder_res gp_res;
    int gp_rc = run_timed_binder_op(&h->bsyms, HAL_TBO_GET_PROPS,
                                    h->fp_svc, false, NULL, NULL, 0, 0,
                                    open_to_ms, &gp_res);
    if (gp_rc == -ETIMEDOUT || gp_res.timed_out) {
        __atomic_store_n(&h->binder_wedged, true, __ATOMIC_RELEASE);
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_get_props_timeout(timeout_ms=%u,sensor_id=%d,mfp_pid=%d)",
                 open_to_ms, (int)h->sensor_id, (int)h->mfp_pid);
        h->bsyms.decStrong(h->fp_svc);
        h->fp_svc    = NULL;
        h->binder_dl = NULL;
        return false;
    }
    if (gp_rc == 0 && gp_res.sensor_id_ok) {
        h->sensor_id = gp_res.sensor_id;
    }

    AIBinder *new_cb = h->bsyms.AIBinder_new(h->cb_class, h);
    if (!new_cb) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_cb_binder_fail(mfp_pid=%d)", (int)h->mfp_pid);
        pthread_mutex_lock(&g_hmi_cb_mu);
        h->binder_dl = NULL;
        pthread_mutex_unlock(&g_hmi_cb_mu);
        h->bsyms.decStrong(h->fp_svc);
        h->fp_svc = NULL;
        return false;
    }
    if (h->bsyms.markVintfStability) {
        h->bsyms.markVintfStability(new_cb);
    }
    pthread_mutex_lock(&g_hmi_cb_mu);
    h->cb_binder = new_cb;
    pthread_mutex_unlock(&g_hmi_cb_mu);

    /* createSession(sensorId, android_user_id=0, cbBinder) -> ISession
     * Pass Android userId=0 to match /data/vendor_de/0/fpdata bound in Sidecar mntns,
     * while preserving OHOS h->active_uid = 100u for UserIAM compatibility. */
    const int32_t android_user_id = 0;
    binder_status_t last_prep_rc = -1;
    binder_status_t last_tx_rc = -1;
    struct aidl_status_diag last_st = { false, 0, 0, -1 };
    int last_assoc_ok = 0;
    bool cs_timed_out = false;

    for (int stry = 1; stry <= 5; ++stry) {
        struct hal_timed_binder_res cs_res;
        int csrc = run_timed_binder_op(&h->bsyms, HAL_TBO_CREATE_SESSION,
                                       h->fp_svc, false, h->cb_binder, h->cls_isession,
                                       h->sensor_id, android_user_id, open_to_ms, &cs_res);
        if (csrc == -ETIMEDOUT || cs_res.timed_out) {
            __atomic_store_n(&h->binder_wedged, true, __ATOMIC_RELEASE);
            cs_timed_out = true;
            last_tx_rc = -ETIMEDOUT;
            last_st.ok = false;
            last_st.status_code = -ETIMEDOUT;
            break;
        }
        last_prep_rc = cs_res.prep_rc;
        last_tx_rc = (csrc != 0) ? csrc : cs_res.tx_rc;
        last_st = cs_res.st_diag;
        last_assoc_ok = cs_res.assoc_ok;
        if (csrc == 0 && cs_res.out_sess != NULL) {
            h->session_binder = cs_res.out_sess;
            break;
        }
#ifndef DIJUN_HOST_TEST_BUILD
        usleep(80000);
#endif
    }

    if (!h->session_binder) {
        if (cs_timed_out) {
            snprintf(h->probe_diag, sizeof(h->probe_diag),
                     "engine1_create_session_timeout(timeout_ms=%u,assoc_ok=%d,prep_rc=%d,tx_rc=%d,status_ok=%d,ex=%d,svc_err=%d,sensor_id=%d,mfp_pid=%d)",
                     open_to_ms, last_assoc_ok, (int)last_prep_rc, (int)last_tx_rc,
                     last_st.ok ? 1 : 0, (int)last_st.ex_code, (int)last_st.svc_err,
                     (int)h->sensor_id, (int)h->mfp_pid);
        } else {
            snprintf(h->probe_diag, sizeof(h->probe_diag),
                     "engine1_create_session_fail(assoc_ok=%d,prep_rc=%d,tx_rc=%d,status_ok=%d,ex=%d,svc_err=%d,sensor_id=%d,mfp_pid=%d)",
                     last_assoc_ok, (int)last_prep_rc, (int)last_tx_rc,
                     last_st.ok ? 1 : 0, (int)last_st.ex_code, (int)last_st.svc_err,
                     (int)h->sensor_id, (int)h->mfp_pid);
        }
        AIBinder *stale_cb = NULL;
        pthread_mutex_lock(&g_hmi_cb_mu);
        stale_cb = h->cb_binder;
        h->cb_binder = NULL;
        h->binder_dl = NULL;
        pthread_mutex_unlock(&g_hmi_cb_mu);
        if (stale_cb && h->bsyms.decStrong) h->bsyms.decStrong(stale_cb);
        if (h->fp_svc && h->bsyms.decStrong) h->bsyms.decStrong(h->fp_svc);
        h->fp_svc = NULL;
        return false;
    }
    h->ready_mask |= DIJUN_FP_HW_READY_MFP_AIDL;
    h->screen_is_on = true;
    (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, 3);
    (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
    AIBinder *gk_probe = h->bsyms.checkService(DIJUN_GK_HAT_BROKER_INSTANCE);
#ifdef DIJUN_HOST_TEST_BUILD
    if (!gk_probe) {
        const char *req_b = getenv("DIJUN_FP_REQUIRE_HAT_BROKER");
        if (!req_b || strcmp(req_b, "1") != 0) {
            gk_probe = h->bsyms.checkService(OS4_AIDL_IGATEKEEPER_INSTANCE_TEST);
        }
    }
#endif
    if (gk_probe) {
        __atomic_store_n(&h->hw_gatekeeper_online, true, __ATOMIC_RELEASE);
        h->bsyms.decStrong(gk_probe);
    }
    snprintf(h->probe_diag, sizeof(h->probe_diag),
             "mfp_aidl_v4_ok(assoc_ok=1,prep_rc=0,tx_rc=0,status_ok=1,ex=0,svc_err=0,sensor_id=%d,mfp_pid=%d,gk=%d,try=%d)",
             (int)h->sensor_id, (int)h->mfp_pid,
             __atomic_load_n(&h->hw_gatekeeper_online, __ATOMIC_ACQUIRE) ? 1 : 0, attempt);
    return true;
}

static void hal_set_enroll_diag(struct dijun_goodix_hal *h, const char *fmt, ...)
{
    if (!h || !fmt) return;
    char buf[224];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        buf[0] = '\0';
    }
    pthread_mutex_lock(&h->mu);
    snprintf(h->last_enroll_diag, sizeof(h->last_enroll_diag), "%s", buf);
    pthread_mutex_unlock(&h->mu);
}

static void hal_set_auth_diag(struct dijun_goodix_hal *h, const char *fmt, ...)
{
    if (!h || !fmt) return;
    char buf[224];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        buf[0] = '\0';
    }
    pthread_mutex_lock(&h->mu);
    snprintf(h->last_auth_diag, sizeof(h->last_auth_diag), "%s", buf);
    pthread_mutex_unlock(&h->mu);
}

static void hal_set_ptr_diag(struct dijun_goodix_hal *h, const char *fmt, ...)
{
    if (!h || !fmt) return;
    char buf[192];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        buf[0] = '\0';
    }
    pthread_mutex_lock(&h->mu);
    snprintf(h->last_ptr_diag, sizeof(h->last_ptr_diag), "%s", buf);
    pthread_mutex_unlock(&h->mu);
}

int dijun_goodix_hal_validate_hat69(const uint8_t hat69[69], uint64_t expected_challenge,
                                    const char **out_reason)
{
    if (!hat69) {
        if (out_reason) *out_reason = "hat_null";
        return -EINVAL;
    }
    if (hat69[0] != 0u) {
        if (out_reason) *out_reason = "hat_bad_version";
        return -EPROTO;
    }
    uint64_t chal = 0ULL;
    memcpy(&chal, hat69 + 1u, 8u);
    if (expected_challenge != 0ULL && chal != expected_challenge) {
        if (out_reason) *out_reason = "hat_challenge_mismatch";
        return -EACCES;
    }
    if (memcmp(hat69 + 37u, "DJFFW4", 6u) == 0 || memcmp(hat69 + 37u, "DJPFW4", 6u) == 0) {
        if (out_reason) *out_reason = "hat_fail_tag";
        return -EACCES;
    }
    if (!bytes_nonzero(hat69 + 37u, 32u)) {
        if (out_reason) *out_reason = "hat_zero_mac";
        return -EACCES;
    }
    if (out_reason) *out_reason = "ok";
    return 0;
}

struct gk_rpc_diag {
    const char *stage;
    binder_status_t prep_rc;
    binder_status_t tx_rc;
    struct aidl_status_diag st;
    int32_t non_null;
    int32_t mac_len;
    bool    mac_nonzero;
    bool    chal_match;
};

static bool gk_broker_mint_hat(const struct binder_ndk_syms *s,
                               AIBinder *broker_svc,
                               uint32_t user_id,
                               uint64_t ta_challenge,
                               struct gk_aidl_hat *out_gh,
                               struct gk_rpc_diag *out_diag)
{
    struct gk_rpc_diag dg;
    memset(&dg, 0, sizeof(dg));
    dg.stage = "init";
    memset(out_gh, 0, sizeof(*out_gh));

    AParcel *in = NULL, *out = NULL;
    bool ok = false;
    dg.prep_rc = s->prepareTransaction(broker_svc, &in);
    if (dg.prep_rc != 0) {
        dg.stage = "prep";
    } else if (s->writeInt32(in, (int32_t)user_id) != 0 ||
               s->writeInt64(in, (int64_t)ta_challenge) != 0) {
        dg.stage = "write_parcel";
    } else if ((dg.tx_rc = s->transact(broker_svc, DIJUN_GK_HAT_BROKER_TX_MINT, &in, &out, 0u)) != 0) {
        dg.stage = "transact";
    } else if (!read_out_status_diag(s, out, &dg.st)) {
        dg.stage = "broker_status";
    } else {
        struct gk_aidl_hat gh;
        memset(&gh, 0, sizeof(gh));
        struct hat_mac_buf mb;
        memset(&mb, 0, sizeof(mb));
        bool hdr_ok = (s->readInt32(out, &dg.non_null) == 0 && dg.non_null != 0 &&
                       s->readInt64(out, &gh.challenge) == 0 &&
                       s->readInt64(out, &gh.user_id) == 0 &&
                       s->readInt64(out, &gh.authenticator_id) == 0 &&
                       s->readInt32(out, &gh.authenticator_type) == 0 &&
                       s->readInt64(out, &gh.timestamp_ms) == 0);
        if (!hdr_ok) {
            dg.stage = "read_hat_hdr";
        } else if (s->readByteArray(out, &mb, hat_mac_alloc_cb) != 0) {
            dg.stage = "read_hat_mac";
        } else {
            dg.mac_len = mb.len;
            dg.mac_nonzero = (mb.len == 32 && bytes_nonzero(mb.bytes, 32u));
            dg.chal_match = ((uint64_t)gh.challenge == ta_challenge);
            if (dg.mac_nonzero && dg.chal_match &&
                memcmp(mb.bytes, "DJFFW4", 6u) != 0 &&
                memcmp(mb.bytes, "DJPFW4", 6u) != 0) {
                memcpy(gh.mac, mb.bytes, 32u);
                *out_gh = gh;
                dg.stage = "ok";
                ok = true;
            } else {
                dg.stage = "hat_validate";
            }
        }
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(&mb, sizeof(mb));
    }
    if (in) s->AParcel_delete(in);
    if (out) s->AParcel_delete(out);
    if (out_diag) *out_diag = dg;
    return ok;
}

#ifdef DIJUN_HOST_TEST_BUILD
static bool gk_legacy_test_verify_only(const struct binder_ndk_syms *s,
                                       AIBinder *gk_svc,
                                       uint32_t user_id,
                                       uint64_t ta_challenge,
                                       struct gk_aidl_hat *out_gh,
                                       struct gk_rpc_diag *out_diag)
{
    struct gk_rpc_diag dg;
    memset(&dg, 0, sizeof(dg));
    dg.stage = "legacy_init";
    memset(out_gh, 0, sizeof(*out_gh));

    uint8_t dummy_handle[32];
    uint8_t dummy_secret[32];
    memset(dummy_handle, 0x5Au, sizeof(dummy_handle));
    memset(dummy_secret, 0xA5u, sizeof(dummy_secret));

    AParcel *in = NULL, *out = NULL;
    bool ok = false;
    dg.prep_rc = s->prepareTransaction(gk_svc, &in);
    if (dg.prep_rc != 0) {
        dg.stage = "legacy_prep";
    } else if (s->writeInt32(in, (int32_t)user_id) != 0 ||
               s->writeInt64(in, (int64_t)ta_challenge) != 0 ||
               s->writeByteArray(in, (const int8_t *)dummy_handle, (int32_t)sizeof(dummy_handle)) != 0 ||
               s->writeByteArray(in, (const int8_t *)dummy_secret, (int32_t)sizeof(dummy_secret)) != 0) {
        dg.stage = "legacy_write";
    } else if ((dg.tx_rc = s->transact(gk_svc, OS4_GK1_TX_VERIFY_TEST, &in, &out, 0u)) != 0) {
        dg.stage = "legacy_tx";
    } else if (!read_out_status_diag(s, out, &dg.st)) {
        dg.stage = "legacy_status";
    } else {
        int32_t psize = 0, gk_status = -1, timeout_ms = 0, hat_nn = 0, hat_sz = 0;
        int32_t ts_nn = 0, ts_sz = 0;
        struct gk_aidl_hat gh;
        memset(&gh, 0, sizeof(gh));
        struct hat_mac_buf mb;
        memset(&mb, 0, sizeof(mb));
        bool hdr_ok = (s->readInt32(out, &dg.non_null) == 0 && dg.non_null != 0 &&
                       s->readInt32(out, &psize) == 0 && psize >= 16 &&
                       s->readInt32(out, &gk_status) == 0 && gk_status == 0 &&
                       s->readInt32(out, &timeout_ms) == 0 &&
                       s->readInt32(out, &hat_nn) == 0 && hat_nn != 0 &&
                       s->readInt32(out, &hat_sz) == 0 && hat_sz >= 60 &&
                       s->readInt64(out, &gh.challenge) == 0 &&
                       s->readInt64(out, &gh.user_id) == 0 &&
                       s->readInt64(out, &gh.authenticator_id) == 0 &&
                       s->readInt32(out, &gh.authenticator_type) == 0 &&
                       s->readInt32(out, &ts_nn) == 0);
        if (!hdr_ok) {
            dg.stage = "legacy_hdr";
        } else if (ts_nn != 0 &&
                   (s->readInt32(out, &ts_sz) != 0 || ts_sz < 8 ||
                    s->readInt64(out, &gh.timestamp_ms) != 0)) {
            dg.stage = "legacy_ts";
        } else if (s->readByteArray(out, &mb, hat_mac_alloc_cb) != 0) {
            dg.stage = "legacy_mac";
        } else {
            dg.mac_len = mb.len;
            dg.mac_nonzero = (mb.len == 32 && bytes_nonzero(mb.bytes, 32u));
            dg.chal_match = ((uint64_t)gh.challenge == ta_challenge);
            if (dg.mac_nonzero && dg.chal_match &&
                memcmp(mb.bytes, "DJFFW4", 6u) != 0 &&
                memcmp(mb.bytes, "DJPFW4", 6u) != 0) {
                memcpy(gh.mac, mb.bytes, 32u);
                *out_gh = gh;
                dg.stage = "legacy_ok";
                ok = true;
            } else {
                dg.stage = "legacy_validate";
            }
        }
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(&mb, sizeof(mb));
    }
    if (in) s->AParcel_delete(in);
    if (out) s->AParcel_delete(out);
    if (out_diag) *out_diag = dg;
    return ok;
}
#endif

/* Mint a genuine hardware AUTHTOKEN_KEY-HMAC HardwareAuthToken bound to Goodix TA's challenge
 * via dijun_sec_fp_bridge's controlled Sidecar Binder broker (dijun.internal.IGkHatBroker/default).
 * The broker invokes READ-ONLY MiTEE IGatekeeper::verify() on the existing enrolled uid=100 slot
 * and NEVER calls IGatekeeper::enroll() or overwrites MiTEE Gatekeeper single-slot state.
 * Strictly Fail-Closed if the broker is offline or no verified PIN session is active. */
static int mint_real_gatekeeper_hat(struct dijun_goodix_hal *h,
                                    uint32_t user_id,
                                    uint64_t ta_challenge,
                                    struct gk_aidl_hat *out_gh,
                                    uint8_t out69[69])
{
    if (!h || !out_gh || !out69) return -EINVAL;
    memset(out_gh, 0, sizeof(*out_gh));
    memset(out69, 0, 69u);
    uint32_t eff_uid = user_id ? user_id : 100u;

    struct binder_global_cache bc;
    int fail_stage = 0;
    if (!acquire_binder_cache(true, &bc, &fail_stage)) {
        __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
        hal_set_enroll_diag(h, "gk_binder_cache_fail stage=%d", fail_stage);
        return -ENOENT;
    }

    AIBinder *broker_svc = NULL;
    for (int attempt = 0; attempt < 10; ++attempt) {
        broker_svc = bc.syms.checkService(DIJUN_GK_HAT_BROKER_INSTANCE);
        if (broker_svc) break;
#ifndef DIJUN_HOST_TEST_BUILD
        usleep(50000);
#endif
    }

    bool verified = false;
    struct gk_rpc_diag dg;
    memset(&dg, 0, sizeof(dg));

    if (broker_svc) {
        if (!bc.syms.associateClass(broker_svc, bc.cls_gk_hat_broker)) {
            bc.syms.decStrong(broker_svc);
            __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
            hal_set_enroll_diag(h, "gk_broker_associate_fail");
            return -EPROTO;
        }
        __atomic_store_n(&h->hw_gatekeeper_online, true, __ATOMIC_RELEASE);
        verified = gk_broker_mint_hat(&bc.syms, broker_svc, eff_uid, ta_challenge, out_gh, &dg);
        bc.syms.decStrong(broker_svc);
        if (!verified) {
            hal_set_enroll_diag(h, "gk_broker_mint_fail st=%s uid=%u prep=%d tx=%d ex=%d svc=%d mac=%d nz=%d cm=%d",
                                dg.stage, eff_uid, (int)dg.prep_rc, (int)dg.tx_rc,
                                (int)dg.st.ex_code, (int)dg.st.svc_err, (int)dg.mac_len,
                                dg.mac_nonzero ? 1 : 0, dg.chal_match ? 1 : 0);
            if (dg.st.svc_err < 0) {
                return (int)dg.st.svc_err;
            }
            return -EACCES;
        }
    } else {
#ifdef DIJUN_HOST_TEST_BUILD
        const char *req_b = getenv("DIJUN_FP_REQUIRE_HAT_BROKER");
        if (!req_b || strcmp(req_b, "1") != 0) {
            AIBinder *legacy_gk = bc.syms.checkService(OS4_AIDL_IGATEKEEPER_INSTANCE_TEST);
            if (legacy_gk) {
                if (bc.cls_legacy_gk_verify_test &&
                    bc.syms.associateClass(legacy_gk, bc.cls_legacy_gk_verify_test)) {
                    __atomic_store_n(&h->hw_gatekeeper_online, true, __ATOMIC_RELEASE);
                    verified = gk_legacy_test_verify_only(&bc.syms, legacy_gk, eff_uid,
                                                          ta_challenge, out_gh, &dg);
                }
                bc.syms.decStrong(legacy_gk);
                if (!verified) {
                    hal_set_enroll_diag(h, "gk_legacy_verify_fail st=%s tx=%d ex=%d svc=%d",
                                        dg.stage, (int)dg.tx_rc,
                                        (int)dg.st.ex_code, (int)dg.st.svc_err);
                    return -EACCES;
                }
            }
        }
#endif
        if (!verified) {
            __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
            hal_set_enroll_diag(h, "gk_broker_offline");
            return -ENODEV;
        }
    }

    pack_hat69_from_gk(out69, out_gh);
    const char *vreason = NULL;
    if (dijun_goodix_hal_validate_hat69(out69, ta_challenge, &vreason) != 0) {
        wipe_local_bytes(out_gh, sizeof(*out_gh));
        wipe_local_bytes(out69, 69u);
        hal_set_enroll_diag(h, "gk_hat69_invalid reason=%s", vreason ? vreason : "unknown");
        return -EACCES;
    }
    return 0;
}

static bool try_open_goodix_hmi(struct dijun_goodix_hal *h,
                                const char *goodix_so_override,
                                const char *gf_hal_so_override)
{
    ensure_dir_0770("/data/vendor/goodix");
    ensure_dir_0770("/data/vendor/fingerprint");
    ensure_dir_0770("/data/vendor/fpdump");
    ensure_dir_0770(h->store_dir);

    const char *tee_cands[3] = {
        "/vendor/lib64/libteecli.so",
        "/odm/lib64/libteecli.so",
        "libteecli.so",
    };
    for (int i = 0; i < 3; ++i) {
        h->teecli_dl = dlopen(tee_cands[i], RTLD_NOW | RTLD_GLOBAL);
        if (h->teecli_dl) break;
    }

    const char *gf_cands[4] = {
        gf_hal_so_override,
        "/odm/lib64/libgf_hal.so",
        "/vendor/lib64/libgf_hal.so",
        "libgf_hal.so",
    };
    const char *last_dlerr = NULL;
    for (int i = 0; i < 4; ++i) {
        if (!gf_cands[i] || !gf_cands[i][0]) continue;
        h->gf_core_dl = dlopen(gf_cands[i], RTLD_NOW | RTLD_GLOBAL);
        if (h->gf_core_dl) break;
        last_dlerr = dlerror();
    }

    const char *mod_cands[4] = {
        goodix_so_override,
        "/odm/lib64/hw/fingerprint.goodix_us.so",
        "/vendor/lib64/hw/fingerprint.goodix_us.so",
        "fingerprint.goodix_us.so",
    };
    for (int i = 0; i < 4; ++i) {
        if (!mod_cands[i] || !mod_cands[i][0]) continue;
        h->goodix_dl = dlopen(mod_cands[i], RTLD_NOW | RTLD_LOCAL);
        if (h->goodix_dl) break;
        last_dlerr = dlerror();
    }
    if (!h->goodix_dl) {
        snprintf(h->probe_diag, sizeof(h->probe_diag), "dlopen_fail:%s",
                 last_dlerr ? last_dlerr : "unknown");
        if (h->gf_core_dl) { dlclose(h->gf_core_dl); h->gf_core_dl = NULL; }
        return false;
    }

    struct gf_hw_module *hmi = (struct gf_hw_module *)dlsym(h->goodix_dl, "HMI");
    if (!hmi || !hmi->methods || !hmi->methods->open) {
        snprintf(h->probe_diag, sizeof(h->probe_diag), "dlsym_HMI_missing");
        dlclose(h->goodix_dl); h->goodix_dl = NULL;
        if (h->gf_core_dl) { dlclose(h->gf_core_dl); h->gf_core_dl = NULL; }
        return false;
    }

    struct gf_hw_device *raw_dev = NULL;
    int rc = hmi->methods->open(hmi, "fingerprint", &raw_dev);
    if (rc != 0 || !raw_dev) {
        snprintf(h->probe_diag, sizeof(h->probe_diag), "hmi_open_err:rc=%d", rc);
        dlclose(h->goodix_dl); h->goodix_dl = NULL;
        if (h->gf_core_dl) { dlclose(h->gf_core_dl); h->gf_core_dl = NULL; }
        return false;
    }

    h->hmi_dev = (struct gf_fp_device_raw *)raw_dev;
    if (!h->hmi_dev->set_notify || !h->hmi_dev->authenticate || !h->hmi_dev->enroll) {
        snprintf(h->probe_diag, sizeof(h->probe_diag), "hmi_vtable_incomplete");
        if (h->hmi_dev->close) (void)h->hmi_dev->close(h->hmi_dev);
        h->hmi_dev = NULL;
        dlclose(h->goodix_dl); h->goodix_dl = NULL;
        if (h->gf_core_dl) { dlclose(h->gf_core_dl); h->gf_core_dl = NULL; }
        return false;
    }

    (void)h->hmi_dev->set_notify(h->hmi_dev, hmi_static_notify_cb);
    if (h->hmi_dev->set_active_group) {
        (void)h->hmi_dev->set_active_group(h->hmi_dev, h->active_uid, h->store_dir);
    }
    snprintf(h->probe_diag, sizeof(h->probe_diag), "goodix_hmi_open_ok");
    h->ready_mask |= DIJUN_FP_HW_READY_GOODIX_HMI;
    return true;
}

struct dijun_goodix_hal *dijun_goodix_hal_open(const struct dijun_goodix_hal_cfg *cfg,
                                               dijun_goodix_hal_evt_cb cb,
                                               void *cb_ctx)
{
    struct dijun_goodix_hal *h = (struct dijun_goodix_hal *)calloc(1, sizeof(*h));
    if (!h) {
        return NULL;
    }
    pthread_mutex_init(&h->mu, NULL);
    pthread_mutex_init(&h->chal_mu, NULL);
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) == 0) {
        (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        if (pthread_cond_init(&h->chal_cv, &cattr) == 0) {
            h->chal_cv_inited = true;
        }
        pthread_condattr_destroy(&cattr);
    }
    h->cb                   = cb;
    h->cb_ctx               = cb_ctx;
    h->active_uid           = 100u;
    h->mfp_pid              = -1;
    h->ifp_svc_online       = false;
    h->hw_gatekeeper_online = false;
    h->screen_is_on         = true;
    snprintf(h->store_dir, sizeof(h->store_dir), "%s",
             (cfg && cfg->store_dir && cfg->store_dir[0]) ? cfg->store_dir : "/data/vendor/goodix");

    pthread_mutex_lock(&g_hmi_cb_mu);
    g_hmi_owner = h;
    pthread_mutex_unlock(&g_hmi_cb_mu);

    if (cfg && cfg->test_ops) {
        h->test_ops = cfg->test_ops;
        int trc = h->test_ops->open_hal ? h->test_ops->open_hal(h->test_ops->driver_ctx, cb, cb_ctx) : -ENODEV;
        if (trc == 0) {
            h->ready_mask = h->test_ops->simulated_ready_mask
                            ? h->test_ops->simulated_ready_mask
                            : DIJUN_FP_HW_READY_GOODIX_HMI;
            h->mfp_pid = h->test_ops->simulated_mfp_pid;
            h->ifp_svc_online = ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u);
            snprintf(h->probe_diag, sizeof(h->probe_diag),
                     h->ifp_svc_online ? "sim_mfp_aidl_v4_ok" : "sim_goodix_hmi_ok");
            if (h->test_ops->set_active_group) {
                (void)h->test_ops->set_active_group(h->test_ops->driver_ctx, h->active_uid, h->store_dir);
            }
        }
        return h;
    }

#ifndef DIJUN_HOST_TEST_BUILD
    /* Production hardware probe order (W44 + R2 Track 3):
     * 1) OS4 mfp-daemon AIDL V4 ISession (authorized CA path /vendor/bin/hw/mfp-daemon).
     * 2) ONLY if mfp-daemon is NOT present on this image (or explicitly allowed via
     *    DIJUN_FP_ALLOW_DIRECT_HMI=1) AND mfp-daemon is not running, attempt direct HMI
     *    fallback. On OS4.0.5.0 dijun where mfp-daemon launches asynchronously ~12s after
     *    dijun_fp_sidecar_bridge, skipping direct HMI prevents Engine 2 from latching
     *    ready_mask=0x2 before mfp-daemon boots and prevents fp_release() -> free_irq()! */
    if (!try_open_mfp_aidl(h) && h->mfp_pid <= 1 && !mfp_daemon_managed_env()) {
        (void)try_open_goodix_hmi(h,
                                  cfg ? cfg->goodix_so_path : NULL,
                                  cfg ? cfg->gf_hal_so_path : NULL);
    }
#else
    (void)mfp_daemon_managed_env;
    pthread_mutex_lock(&g_binder_cache_mu);
    bool run_host_aidl = g_has_test_binder_ndk;
    pthread_mutex_unlock(&g_binder_cache_mu);
    if (run_host_aidl) {
        (void)try_open_mfp_aidl(h);
    }
    (void)try_open_goodix_hmi;
    (void)cfg;
#endif
    return h;
}

static void finalize_hal_release(struct dijun_goodix_hal *h,
                                 bool skip_binder_tx,
                                 bool skip_hmi_unload)
{
    if (!h) return;

    if (h->test_ops) {
        if (h->test_ops->close_hal) {
            h->test_ops->close_hal(h->test_ops->driver_ctx);
        }
        if (h->chal_cv_inited) {
            pthread_cond_destroy(&h->chal_cv);
        }
        pthread_mutex_destroy(&h->chal_mu);
        pthread_mutex_destroy(&h->mu);
        free(h);
        return;
    }

    bool wedged = __atomic_load_n(&h->binder_wedged, __ATOMIC_ACQUIRE);
    bool skip_tx = skip_binder_tx || wedged || (hal_load_ready_mask(h) == 0u);
    if (!skip_tx) {
        (void)dijun_goodix_hal_cancel(h);
        (void)dijun_goodix_hal_revoke_challenge(h);
    }

    pthread_mutex_lock(&h->mu);
    AIBinder *old_cancel = h->cancel_binder;  h->cancel_binder  = NULL;
    AIBinder *old_sess   = h->session_binder; h->session_binder = NULL;
    AIBinder *old_cb     = h->cb_binder;      h->cb_binder      = NULL;
    AIBinder *old_fp     = h->fp_svc;         h->fp_svc         = NULL;
    AIBinder *old_xm     = h->xm_fx_svc;      h->xm_fx_svc      = NULL;
    pthread_mutex_unlock(&h->mu);

    if (old_cancel && h->bsyms.decStrong) {
        h->bsyms.decStrong(old_cancel);
    }
    if (old_sess) {
        if (!skip_tx && h->bsyms.prepareTransaction && h->bsyms.transact) {
            uint32_t close_to = resolve_binder_op_timeout_ms("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS", 1000u);
            struct hal_timed_binder_res close_res;
            (void)run_timed_binder_op(&h->bsyms, HAL_TBO_CLOSE_SESSION,
                                      old_sess, true, NULL, NULL, 0, 0,
                                      close_to, &close_res);
            old_sess = NULL;
        }
        if (old_sess && h->bsyms.decStrong) {
            h->bsyms.decStrong(old_sess);
        }
    }
    if (old_cb && h->bsyms.decStrong) {
        h->bsyms.decStrong(old_cb);
    }
    if (old_fp && h->bsyms.decStrong) {
        h->bsyms.decStrong(old_fp);
    }
    if (old_xm && h->bsyms.decStrong) {
        h->bsyms.decStrong(old_xm);
    }
    /* Do NOT dlclose(h->binder_dl): libbinder_ndk.so is opened with RTLD_NODELETE and
     * retains process-global AIBinder_Class callback pointers for process lifetime. */
    h->binder_dl = NULL;

    /* When unwinding from inside hmi_static_notify_cb() (deferred_free), NEVER invoke
     * hmi_dev->close() reentrantly or dlclose() the caller DSOs while on their stack frame. */
    if (!skip_hmi_unload) {
        if (h->hmi_dev && h->hmi_dev->close) {
            (void)h->hmi_dev->close(h->hmi_dev);
        }
        if (h->goodix_dl) {
            dlclose(h->goodix_dl);
        }
        if (h->gf_core_dl) {
            dlclose(h->gf_core_dl);
        }
        if (h->teecli_dl) {
            dlclose(h->teecli_dl);
        }
    }
    h->hmi_dev    = NULL;
    h->goodix_dl  = NULL;
    h->gf_core_dl = NULL;
    h->teecli_dl  = NULL;

    if (h->chal_cv_inited) {
        pthread_cond_destroy(&h->chal_cv);
    }
    pthread_mutex_destroy(&h->chal_mu);
    pthread_mutex_destroy(&h->mu);
    free(h);
}

void dijun_goodix_hal_close(struct dijun_goodix_hal *h)
{
    if (!h) return;

    pthread_once(&g_hmi_cb_drain_cv_once, init_hmi_cb_drain_cv);

    struct timespec deadline;
    bool have_deadline = (clock_gettime(g_hmi_cb_drain_clk, &deadline) == 0);
    if (have_deadline) {
        uint32_t drain_ms = resolve_close_drain_ms();
        deadline.tv_sec  += (time_t)(drain_ms / 1000u);
        deadline.tv_nsec += (long)(drain_ms % 1000u) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec  += 1;
            deadline.tv_nsec -= 1000000000L;
        }
    }

    bool defer_to_cb = false;
    pthread_mutex_lock(&g_hmi_cb_mu);
    h->closing = true;
    if (g_hmi_owner == h) {
        g_hmi_owner = NULL;
    }
    while (h->cb_inflight > 0u) {
        int wrc = have_deadline
                  ? pthread_cond_timedwait(&g_hmi_cb_drain_cv, &g_hmi_cb_mu, &deadline)
                  : pthread_cond_wait(&g_hmi_cb_drain_cv, &g_hmi_cb_mu);
        if (wrc == ETIMEDOUT && h->cb_inflight > 0u) {
            /* Bound close latency so a wedged Binder callback cannot hang bridge_event_loop;
             * hand ownership to the last unwinding callback to avoid any UAF or leak. */
            h->deferred_free = true;
            defer_to_cb = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);

    if (defer_to_cb) {
        return;
    }
    finalize_hal_release(h, false, false);
}

uint32_t dijun_goodix_hal_ready_mask(const struct dijun_goodix_hal *h)
{
    return hal_load_ready_mask(h);
}

int32_t dijun_goodix_hal_mfp_pid(const struct dijun_goodix_hal *h)
{
    return h ? h->mfp_pid : -1;
}

bool dijun_goodix_hal_ifp_online(const struct dijun_goodix_hal *h)
{
    return h ? h->ifp_svc_online : false;
}

static inline void hal_set_gk_online(struct dijun_goodix_hal *h, bool online)
{
    if (h) {
        __atomic_store_n(&h->hw_gatekeeper_online, online, __ATOMIC_RELEASE);
    }
}

bool dijun_goodix_hal_hw_gatekeeper_online(const struct dijun_goodix_hal *h)
{
    return h ? __atomic_load_n(&h->hw_gatekeeper_online, __ATOMIC_ACQUIRE) : false;
}

bool dijun_goodix_hal_is_locally_ready(const struct dijun_goodix_hal *h)
{
    if (!h || __atomic_load_n(&h->binder_wedged, __ATOMIC_ACQUIRE)) {
        return false;
    }
    return hal_load_ready_mask(h) != DIJUN_FP_HW_READY_NONE;
}

bool dijun_goodix_hal_is_alive(const struct dijun_goodix_hal *h)
{
    if (!h || __atomic_load_n(&h->binder_wedged, __ATOMIC_ACQUIRE)) {
        return false;
    }
    if (h->test_ops) {
        if (h->ready_mask == DIJUN_FP_HW_READY_NONE) {
            return false;
        }
        if (h->test_ops->is_alive) {
            return h->test_ops->is_alive(h->test_ops->driver_ctx);
        }
        return true;
    }
    pthread_mutex_lock(&((struct dijun_goodix_hal *)(uintptr_t)h)->mu);
    uint32_t rmask = hal_load_ready_mask(h);
    AIBinder *fp_svc = hal_acquire_binder_locked(h, h->fp_svc);
    AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
    pthread_mutex_unlock(&((struct dijun_goodix_hal *)(uintptr_t)h)->mu);
    bool alive = true;
    if (rmask == DIJUN_FP_HW_READY_NONE) {
        alive = false;
    } else if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        if (!fp_svc || !sess) {
            alive = false;
        } else if (h->bsyms.isAlive &&
                   (!h->bsyms.isAlive(fp_svc) || !h->bsyms.isAlive(sess))) {
            alive = false;
        } else if (h->bsyms.ping &&
                   (h->bsyms.ping(fp_svc) != 0 || h->bsyms.ping(sess) != 0)) {
            alive = false;
        } else if (h->bsyms.checkService) {
            AIBinder *probe = h->bsyms.checkService(OS4_FP_AIDL_IFINGERPRINT_DESC "/default");
            if (!probe) {
                alive = false;
            } else if (h->bsyms.decStrong) {
                h->bsyms.decStrong(probe);
            }
        }
    } else if ((rmask & DIJUN_FP_HW_READY_GOODIX_HMI) != 0u) {
        /* If mfp-daemon came online after Engine 2 fallback, force reprobe to Engine 1 AIDL V4. */
        if (find_mfp_daemon_pid() > 1) {
            alive = false;
        }
    }
    hal_release_binder(h, sess);
    hal_release_binder(h, fp_svc);
    return alive;
}

const char *dijun_goodix_hal_probe_diag(const struct dijun_goodix_hal *h)
{
    if (!h) {
        return "hal_null";
    }
    return h->probe_diag[0] ? h->probe_diag : "no_hw_backend";
}

int dijun_goodix_hal_copy_enroll_diag(struct dijun_goodix_hal *h, char *out, size_t cap)
{
    if (!out || cap == 0u) {
        return -EINVAL;
    }
    out[0] = '\0';
    if (!h) {
        snprintf(out, cap, "hal_null");
        return -EINVAL;
    }
    pthread_mutex_lock(&h->mu);
    snprintf(out, cap, "%s", h->last_enroll_diag[0] ? h->last_enroll_diag : "none");
    pthread_mutex_unlock(&h->mu);
    return 0;
}

int dijun_goodix_hal_copy_auth_diag(struct dijun_goodix_hal *h, char *out, size_t cap)
{
    if (!out || cap == 0u) {
        return -EINVAL;
    }
    out[0] = '\0';
    if (!h) {
        snprintf(out, cap, "hal_null");
        return -EINVAL;
    }
    pthread_mutex_lock(&h->mu);
    snprintf(out, cap, "%s", h->last_auth_diag[0] ? h->last_auth_diag : "none");
    pthread_mutex_unlock(&h->mu);
    return 0;
}

int dijun_goodix_hal_copy_ptr_diag(struct dijun_goodix_hal *h, char *out, size_t cap)
{
    if (!out || cap == 0u) {
        return -EINVAL;
    }
    out[0] = '\0';
    if (!h) {
        snprintf(out, cap, "hal_null");
        return -EINVAL;
    }
    pthread_mutex_lock(&h->mu);
    snprintf(out, cap, "%s", h->last_ptr_diag[0] ? h->last_ptr_diag : "none");
    pthread_mutex_unlock(&h->mu);
    return 0;
}

int dijun_goodix_hal_set_group(struct dijun_goodix_hal *h, uint32_t uid)
{
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    uint32_t eff_uid = uid ? uid : 100u;
    if (h->test_ops) {
        h->active_uid = eff_uid;
        return h->test_ops->set_active_group
               ? h->test_ops->set_active_group(h->test_ops->driver_ctx, eff_uid, h->store_dir)
               : 0;
    }
    pthread_mutex_lock(&h->mu);
    bool changed = (h->active_uid != eff_uid);
    h->active_uid = eff_uid;
    struct gf_fp_device_raw *dev = h->hmi_dev;
    pthread_mutex_unlock(&h->mu);

    if (dev && dev->set_active_group && changed) {
        return dev->set_active_group(dev, eff_uid, h->store_dir);
    }
    return 0;
}

static void fire_and_release_cancel_binder(struct dijun_goodix_hal *h, AIBinder *sig)
{
    if (!h || !sig) {
        return;
    }
    AParcel *cin = NULL, *cout = NULL;
    if (h->bsyms.prepareTransaction && h->bsyms.prepareTransaction(sig, &cin) == 0) {
        (void)h->bsyms.transact(sig, FIRST_CALL_TRANSACTION, &cin, &cout, BINDER_FLAG_ONEWAY);
    }
    if (cin && h->bsyms.AParcel_delete) h->bsyms.AParcel_delete(cin);
    if (cout && h->bsyms.AParcel_delete) h->bsyms.AParcel_delete(cout);
    if (h->bsyms.decStrong) h->bsyms.decStrong(sig);
}

static void cancel_pending_aidl_signal(struct dijun_goodix_hal *h)
{
    if (!h || (hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
        return;
    }
    pthread_mutex_lock(&h->mu);
    if (h->op_completed_seq < h->op_launch_seq) {
        h->cancel_req_seq = h->op_launch_seq;
    }
    AIBinder *old_sig = h->cancel_binder;
    h->cancel_binder = NULL;
    pthread_mutex_unlock(&h->mu);
    if (old_sig) {
        fire_and_release_cancel_binder(h, old_sig);
    }
}

static int request_aidl_ta_challenge(struct dijun_goodix_hal *h, uint64_t *out_ta_challenge)
{
    if (!h || !out_ta_challenge) {
        return -ENODEV;
    }
    *out_ta_challenge = 0ULL;

    pthread_mutex_lock(&h->mu);
    AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
    pthread_mutex_unlock(&h->mu);
    if (!sess) {
        return -ENODEV;
    }

    pthread_mutex_lock(&h->chal_mu);
    h->ta_challenge         = 0ULL;
    h->ta_challenge_valid   = false;
    h->ta_challenge_pending = true;
    pthread_mutex_unlock(&h->chal_mu);

    AParcel *in = NULL, *out = NULL;
    binder_status_t prep_rc = -1, tx_rc = -1;
    struct aidl_status_diag st_diag = { false, -1, 0, -1 };
    bool tx_ok = false;
    if (sess != NULL) {
        prep_rc = h->bsyms.prepareTransaction(sess, &in);
        if (prep_rc == 0) {
            tx_rc = h->bsyms.transact(sess, OS4_FP_SESS_TX_GEN_CHALLENGE, &in, &out, 0u);
            if (tx_rc == 0) {
                tx_ok = read_out_status_diag(&h->bsyms, out, &st_diag);
            }
        }
    }
    if (in) h->bsyms.AParcel_delete(in);
    if (out) h->bsyms.AParcel_delete(out);
    hal_release_binder(h, sess);

    if (!tx_ok) {
        pthread_mutex_lock(&h->chal_mu);
        h->ta_challenge_pending = false;
        pthread_mutex_unlock(&h->chal_mu);
        hal_set_enroll_diag(h, "gen_chal_fail sess=%d prep=%d tx=%d ex=%d svc=%d st=%d",
                            sess != NULL ? 1 : 0, (int)prep_rc, (int)tx_rc,
                            (int)st_diag.ex_code, (int)st_diag.svc_err, (int)st_diag.status_code);
        return -EIO;
    }

    struct timespec dl;
    memset(&dl, 0, sizeof(dl));
    (void)clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += 2;
    dl.tv_nsec += 500000000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec += 1;
        dl.tv_nsec -= 1000000000L;
    }

    uint64_t resolved = 0ULL;
    bool valid = false;
    pthread_mutex_lock(&h->chal_mu);
    while (!h->ta_challenge_valid && h->ta_challenge_pending && h->chal_cv_inited) {
        if (pthread_cond_timedwait(&h->chal_cv, &h->chal_mu, &dl) == ETIMEDOUT) {
            break;
        }
    }
    valid    = h->ta_challenge_valid && (h->ta_challenge != 0ULL);
    resolved = h->ta_challenge;
    h->ta_challenge_pending = false;
    pthread_mutex_unlock(&h->chal_mu);

    if (!valid || resolved == 0ULL) {
        hal_set_enroll_diag(h, "gen_chal_timeout valid=%d zero=%d", valid ? 1 : 0, resolved == 0ULL ? 1 : 0);
        return -ETIMEDOUT;
    }
    *out_ta_challenge = resolved;
    return 0;
}

int dijun_goodix_hal_revoke_challenge(struct dijun_goodix_hal *h)
{
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    uint64_t t0 = hal_mono_ms_now();
    pthread_mutex_lock(&h->chal_mu);
    uint64_t chal = h->active_ta_challenge;
    uint64_t completed_chal = h->enroll_completed_chal;
    h->active_ta_challenge   = 0ULL;
    h->enroll_completed_chal = 0ULL;
    if (chal != 0ULL) {
        h->last_revoked_ta_challenge = chal;
    }
    h->ta_challenge_valid    = false;
    h->ta_challenge          = 0ULL;
    pthread_mutex_unlock(&h->chal_mu);

    if (chal == 0ULL) {
        hal_emit_diag(h, "revoke_challenge_tx_done rc=0 had_chal=0 elapsed_ms=0");
        return 0;
    }
    if (h->test_ops) {
        int trc = h->test_ops->revoke_challenge
                  ? h->test_ops->revoke_challenge(h->test_ops->driver_ctx, chal)
                  : 0;
        uint64_t t1 = hal_mono_ms_now();
        hal_emit_diag(h, "revoke_challenge_tx_done rc=%d had_chal=1 test_ops=1 elapsed_ms=%llu",
                      trc, (unsigned long long)(t1 >= t0 ? (t1 - t0) : 0ULL));
        return trc;
    }
    if ((hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        if (__atomic_load_n(&h->binder_wedged, __ATOMIC_ACQUIRE)) {
            hal_emit_diag(h, "revoke_challenge_tx_done rc=%d had_chal=1 skipped=binder_wedged elapsed_ms=0",
                          -ETIMEDOUT);
            return -ETIMEDOUT;
        }
        if (completed_chal != 0ULL && chal == completed_chal) {
            const char *force_env = getenv("DIJUN_FP_FORCE_POST_ENROLL_REVOKE");
            if (!force_env || strcmp(force_env, "1") != 0) {
                /* R8-r7: On OS4.0.5.0 mfp-daemon, ISession::revokeChallenge after enroll
                 * completion (remaining==0) wedges WorkerThread inside libgf_hal.so
                 * invokeCommand(cmd=1000, sub=15, len=40) holding ctx+0x50, stalling
                 * subsequent authenticate() and createSession(). Local challenge and
                 * HAT are already cleared/scrubbed; every new enroll calls
                 * generateChallenge() and Gatekeeper HAT verification. */
                hal_emit_diag(h, "revoke_challenge_tx_done rc=0 had_chal=1 skipped=post_enroll_completed elapsed_ms=0");
                return 0;
            }
        }
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        pthread_mutex_unlock(&h->mu);
        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.writeInt64(in, (int64_t)chal) == 0 &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_REV_CHALLENGE, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        bool had_sess = (sess != NULL);
        hal_release_binder(h, sess);
        uint64_t t1 = hal_mono_ms_now();
        hal_emit_diag(h, "revoke_challenge_tx_done rc=%d had_chal=1 has_sess=%d elapsed_ms=%llu",
                      rc, had_sess ? 1 : 0, (unsigned long long)(t1 >= t0 ? (t1 - t0) : 0ULL));
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->revoke_challenge) {
        int hrc = h->hmi_dev->revoke_challenge(h->hmi_dev, chal);
        uint64_t t1 = hal_mono_ms_now();
        hal_emit_diag(h, "revoke_challenge_tx_done rc=%d had_chal=1 hmi=1 elapsed_ms=%llu",
                      hrc, (unsigned long long)(t1 >= t0 ? (t1 - t0) : 0ULL));
        return hrc;
    }
    return 0;
}

int dijun_goodix_hal_enroll(struct dijun_goodix_hal *h, uint32_t uid, uint64_t challenge,
                            const uint8_t bridge_key[32])
{
    (void)bridge_key; /* Local software HMAC signing is permanently forbidden! */
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    uint32_t eff_uid = uid ? uid : 100u;
    (void)dijun_goodix_hal_set_group(h, eff_uid);

    if (h->test_ops) {
        uint64_t ta_chal = 0ULL;
        if (h->test_ops->generate_challenge) {
            ta_chal = h->test_ops->generate_challenge(h->test_ops->driver_ctx);
            if (ta_chal == 0ULL) {
                hal_set_enroll_diag(h, "test_gen_chal_zero");
                return -EIO;
            }
        } else {
            ta_chal = challenge ? challenge : 0x4758544100000001ULL;
        }
        uint8_t hat69[69];
        memset(hat69, 0, sizeof(hat69));
        if (h->test_ops->mint_gatekeeper_hat) {
            int grc = h->test_ops->mint_gatekeeper_hat(h->test_ops->driver_ctx, ta_chal, hat69);
            const char *vreason = NULL;
            if (grc != 0 || dijun_goodix_hal_validate_hat69(hat69, ta_chal, &vreason) != 0) {
                hal_set_gk_online(h, false);
                hal_set_enroll_diag(h, "test_mint_hat_fail grc=%d reason=%s",
                                    grc, vreason ? vreason : "rpc_err");
                wipe_local_bytes(hat69, sizeof(hat69));
                if (h->test_ops->generate_challenge && h->test_ops->revoke_challenge) {
                    (void)h->test_ops->revoke_challenge(h->test_ops->driver_ctx, ta_chal);
                }
                return (grc != 0) ? grc : -EACCES;
            }
            hal_set_gk_online(h, true);
        } else {
            struct gk_aidl_hat gh;
            memset(&gh, 0, sizeof(gh));
            if (mint_real_gatekeeper_hat(h, eff_uid, ta_chal, &gh, hat69) != 0) {
#ifdef DIJUN_HOST_TEST_BUILD
                memset(&gh, 0, sizeof(gh));
                gh.challenge          = (int64_t)ta_chal;
                gh.user_id            = (int64_t)eff_uid;
                gh.authenticator_id   = 1;
                gh.authenticator_type = 1;
                gh.timestamp_ms       = 1000;
                memset(gh.mac, 0xA5, sizeof(gh.mac));
                pack_hat69_from_gk(hat69, &gh);
#else
                wipe_local_bytes(&gh, sizeof(gh));
                wipe_local_bytes(hat69, sizeof(hat69));
                return -EACCES;
#endif
            }
            wipe_local_bytes(&gh, sizeof(gh));
        }
        pthread_mutex_lock(&h->chal_mu);
        h->active_ta_challenge = ta_chal;
        h->enroll_completed_chal = 0ULL;
        pthread_mutex_unlock(&h->chal_mu);
        int trc = h->test_ops->enroll
                  ? h->test_ops->enroll(h->test_ops->driver_ctx, hat69, eff_uid, 60u)
                  : -ENOTSUP;
        wipe_local_bytes(hat69, sizeof(hat69));
        if (trc != 0) {
            hal_set_enroll_diag(h, "test_enroll_fail rc=%d", trc);
            pthread_mutex_lock(&h->chal_mu);
            h->active_ta_challenge = 0ULL;
            pthread_mutex_unlock(&h->chal_mu);
            if (h->test_ops->revoke_challenge) {
                (void)h->test_ops->revoke_challenge(h->test_ops->driver_ctx, ta_chal);
            }
        } else {
            hal_set_enroll_diag(h, "ok");
        }
        return trc;
    }

    if ((hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        /* FP-BUG-01: Idempotently cancel any previous dangling session operation first */
        cancel_pending_aidl_signal(h);
        (void)dijun_goodix_hal_revoke_challenge(h);
        uint64_t ta_chal = 0ULL;
        int crc = request_aidl_ta_challenge(h, &ta_chal);
        if (crc != 0 || ta_chal == 0ULL) {
            return (crc != 0) ? crc : -EIO;
        }
        pthread_mutex_lock(&h->chal_mu);
        h->active_ta_challenge = ta_chal;
        h->enroll_completed_chal = 0ULL;
        pthread_mutex_unlock(&h->chal_mu);

        struct gk_aidl_hat gh;
        uint8_t hat69[69];
        memset(&gh, 0, sizeof(gh));
        memset(hat69, 0, sizeof(hat69));
        int grc = mint_real_gatekeeper_hat(h, eff_uid, ta_chal, &gh, hat69);
        if (grc != 0) {
            wipe_local_bytes(&gh, sizeof(gh));
            wipe_local_bytes(hat69, sizeof(hat69));
            (void)dijun_goodix_hal_revoke_challenge(h);
            return grc;
        }

        arm_fod_engine_for_active_op(h, true);

        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        uint64_t launch_seq = ++h->op_launch_seq;
        pthread_mutex_unlock(&h->mu);

        AParcel *in = NULL, *out = NULL;
        AIBinder *cand_cancel = NULL;
        int rc = -EIO;
        binder_status_t prep_rc = -1, tx_rc = -1;
        bool write_hat_ok = false;
        struct aidl_status_diag st_diag = { false, -1, 0, -1 };
        const char *fail_stage = "sess_null";
        if (sess != NULL) {
            prep_rc = h->bsyms.prepareTransaction(sess, &in);
            if (prep_rc != 0) {
                fail_stage = "prep";
            } else if (!(write_hat_ok = write_aidl_hat_from_gk(&h->bsyms, in, &gh))) {
                fail_stage = "write_hat";
            } else if ((tx_rc = h->bsyms.transact(sess, OS4_FP_SESS_TX_ENROLL, &in, &out, 0u)) != 0) {
                fail_stage = "transact";
            } else if (!read_out_status_diag(&h->bsyms, out, &st_diag)) {
                fail_stage = "aidl_status";
            } else {
                if (h->bsyms.readStrongBinder(out, &cand_cancel) == 0 && cand_cancel != NULL) {
                    if (!h->bsyms.associateClass(cand_cancel, h->cls_icancel)) {
                        h->bsyms.decStrong(cand_cancel);
                        cand_cancel = NULL;
                    }
                }
                fail_stage = "ok";
                rc = 0;
            }
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        hal_release_binder(h, sess);
        if (rc != 0) {
            hal_set_enroll_diag(h, "isession_enroll_fail st=%s prep=%d wh=%d tx=%d ex=%d svc=%d bs=%d",
                                fail_stage, (int)prep_rc, write_hat_ok ? 1 : 0, (int)tx_rc,
                                (int)st_diag.ex_code, (int)st_diag.svc_err, (int)st_diag.status_code);
        } else {
            hal_set_enroll_diag(h, "isession_enroll_ok cancel_tok=%d", cand_cancel != NULL ? 1 : 0);
        }

        if (cand_cancel != NULL) {
            AIBinder *immediate_cancel = NULL;
            AIBinder *immediate_drop   = NULL;
            AIBinder *stale_prev       = NULL;
            pthread_mutex_lock(&h->mu);
            if (h->op_completed_seq >= launch_seq) {
                immediate_drop = cand_cancel;
            } else if (h->cancel_req_seq >= launch_seq) {
                immediate_cancel = cand_cancel;
            } else {
                stale_prev = h->cancel_binder;
                h->cancel_binder = cand_cancel;
            }
            pthread_mutex_unlock(&h->mu);
            if (stale_prev) fire_and_release_cancel_binder(h, stale_prev);
            if (immediate_drop && h->bsyms.decStrong) h->bsyms.decStrong(immediate_drop);
            if (immediate_cancel) fire_and_release_cancel_binder(h, immediate_cancel);
        }
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        if (rc != 0) {
            arm_fod_engine_for_active_op(h, false);
            (void)dijun_goodix_hal_revoke_challenge(h);
        }
        return rc;
    }

    if (h->hmi_dev && h->hmi_dev->enroll) {
        uint64_t ta_chal = h->hmi_dev->pre_enroll ? h->hmi_dev->pre_enroll(h->hmi_dev) : 0ULL;
        if (ta_chal == 0ULL) {
            hal_set_enroll_diag(h, "hmi_pre_enroll_zero");
            return -EIO;
        }
        struct gk_aidl_hat gh;
        uint8_t hat69[69];
        memset(&gh, 0, sizeof(gh));
        memset(hat69, 0, sizeof(hat69));
        int grc = mint_real_gatekeeper_hat(h, eff_uid, ta_chal, &gh, hat69);
        if (grc != 0) {
            wipe_local_bytes(&gh, sizeof(gh));
            wipe_local_bytes(hat69, sizeof(hat69));
            if (h->hmi_dev->revoke_challenge) {
                (void)h->hmi_dev->revoke_challenge(h->hmi_dev, ta_chal);
            }
            return grc;
        }
        pthread_mutex_lock(&h->chal_mu);
        h->active_ta_challenge = ta_chal;
        h->enroll_completed_chal = 0ULL;
        pthread_mutex_unlock(&h->chal_mu);
        pthread_mutex_lock(&h->mu);
        h->active_biometric_op = true;
        pthread_mutex_unlock(&h->mu);
        int hmi_rc = h->hmi_dev->enroll(h->hmi_dev, hat69, eff_uid, 60u);
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        if (hmi_rc != 0) {
            pthread_mutex_lock(&h->mu);
            h->active_biometric_op = false;
            pthread_mutex_unlock(&h->mu);
            hal_set_enroll_diag(h, "hmi_enroll_fail rc=%d", hmi_rc);
            pthread_mutex_lock(&h->chal_mu);
            h->active_ta_challenge = 0ULL;
            pthread_mutex_unlock(&h->chal_mu);
            if (h->hmi_dev->revoke_challenge) {
                (void)h->hmi_dev->revoke_challenge(h->hmi_dev, ta_chal);
            }
        } else {
            hal_set_enroll_diag(h, "hmi_enroll_ok");
        }
        return hmi_rc;
    }
    hal_set_enroll_diag(h, "enroll_no_backend ready_mask=0x%x", hal_load_ready_mask(h));
    return -ENODEV;
}

int dijun_goodix_hal_authenticate_ex(struct dijun_goodix_hal *h, uint32_t uid, uint64_t operation_id,
                                     bool from_lpwg)
{
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    uint32_t eff_uid = uid ? uid : 100u;
    (void)dijun_goodix_hal_set_group(h, eff_uid);

    if (h->test_ops) {
        int trc = h->test_ops->authenticate
                  ? h->test_ops->authenticate(h->test_ops->driver_ctx, operation_id, eff_uid)
                  : -ENOTSUP;
        hal_set_auth_diag(h, "rc=%d st=%s prep=0 tx=0 ex=0 svc=0 has_cancel_tok=0",
                          trc, trc == 0 ? "test_ok" : "test_fail");
        return trc;
    }

    if ((hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        /* FP-BUG-01: Send ICancellationSignal::cancel(tx=1) on any stale session op before new authenticate */
        cancel_pending_aidl_signal(h);
        arm_fod_engine_for_active_op_ex(h, true, from_lpwg, true);

        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        uint64_t launch_seq = ++h->op_launch_seq;
        pthread_mutex_unlock(&h->mu);

        AParcel *in = NULL, *out = NULL;
        AIBinder *cand_cancel = NULL;
        int rc = -EIO;
        binder_status_t prep_rc = -1, tx_rc = -1;
        struct aidl_status_diag st_diag = { false, -1, 0, -1 };
        const char *fail_stage = "sess_null";
        if (sess != NULL) {
            prep_rc = h->bsyms.prepareTransaction(sess, &in);
            if (prep_rc != 0) {
                fail_stage = "prep";
            } else if (h->bsyms.writeInt64(in, (int64_t)operation_id) != 0) {
                fail_stage = "write_opid";
            } else if ((tx_rc = h->bsyms.transact(sess, OS4_FP_SESS_TX_AUTHENTICATE, &in, &out, 0u)) != 0) {
                fail_stage = "transact";
            } else if (!read_out_status_diag(&h->bsyms, out, &st_diag)) {
                fail_stage = "aidl_status";
            } else {
                if (h->bsyms.readStrongBinder(out, &cand_cancel) == 0 && cand_cancel != NULL) {
                    if (!h->bsyms.associateClass(cand_cancel, h->cls_icancel)) {
                        h->bsyms.decStrong(cand_cancel);
                        cand_cancel = NULL;
                    }
                }
                fail_stage = "ok";
                rc = 0;
            }
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        hal_release_binder(h, sess);

        hal_set_auth_diag(h, "rc=%d st=%s prep=%d tx=%d ex=%d svc=%d bs=%d has_cancel_tok=%d",
                          rc, fail_stage, (int)prep_rc, (int)tx_rc,
                          (int)st_diag.ex_code, (int)st_diag.svc_err,
                          (int)st_diag.status_code, cand_cancel != NULL ? 1 : 0);

        if (cand_cancel != NULL) {
            AIBinder *immediate_cancel = NULL;
            AIBinder *immediate_drop   = NULL;
            AIBinder *stale_prev       = NULL;
            pthread_mutex_lock(&h->mu);
            if (h->op_completed_seq >= launch_seq) {
                immediate_drop = cand_cancel;
            } else if (h->cancel_req_seq >= launch_seq) {
                immediate_cancel = cand_cancel;
            } else {
                stale_prev = h->cancel_binder;
                h->cancel_binder = cand_cancel;
            }
            pthread_mutex_unlock(&h->mu);
            if (stale_prev) fire_and_release_cancel_binder(h, stale_prev);
            if (immediate_drop && h->bsyms.decStrong) h->bsyms.decStrong(immediate_drop);
            if (immediate_cancel) fire_and_release_cancel_binder(h, immediate_cancel);
        }
        if (rc != 0) {
            arm_fod_engine_for_active_op(h, false);
        }
        return rc;
    }

    if (h->hmi_dev && h->hmi_dev->authenticate) {
        pthread_mutex_lock(&h->mu);
        h->active_biometric_op = true;
        pthread_mutex_unlock(&h->mu);
        int hrc = h->hmi_dev->authenticate(h->hmi_dev, operation_id, eff_uid);
        if (hrc != 0) {
            pthread_mutex_lock(&h->mu);
            h->active_biometric_op = false;
            pthread_mutex_unlock(&h->mu);
        }
        hal_set_auth_diag(h, "rc=%d st=%s prep=0 tx=0 ex=0 svc=0 has_cancel_tok=0",
                          hrc, hrc == 0 ? "hmi_ok" : "hmi_fail");
        return hrc;
    }
    hal_set_auth_diag(h, "rc=-19 st=no_backend prep=-1 tx=-1 ex=-1 svc=0 has_cancel_tok=0");
    return -ENODEV;
}

int dijun_goodix_hal_authenticate(struct dijun_goodix_hal *h, uint32_t uid, uint64_t operation_id)
{
    return dijun_goodix_hal_authenticate_ex(h, uid, operation_id, false);
}

int dijun_goodix_hal_cancel(struct dijun_goodix_hal *h)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->cancel ? h->test_ops->cancel(h->test_ops->driver_ctx) : 0;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        cancel_pending_aidl_signal(h);
        arm_fod_engine_for_active_op(h, false);
        return 0;
    }
    if (h->hmi_dev && h->hmi_dev->cancel) {
        pthread_mutex_lock(&h->mu);
        bool had_down = h->aidl_ptr_down_sent;
        h->active_biometric_op = false;
        h->aidl_ptr_down_sent  = false;
        pthread_mutex_unlock(&h->mu);
        if (had_down && h->hmi_dev->goodix_ext_cmd) {
            (void)h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 1, 0);
        }
        return h->hmi_dev->cancel(h->hmi_dev);
    }
    return -ENODEV;
}

int dijun_goodix_hal_enumerate(struct dijun_goodix_hal *h)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->enumerate ? h->test_ops->enumerate(h->test_ops->driver_ctx) : 0;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        pthread_mutex_unlock(&h->mu);
        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_ENUMERATE, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        hal_release_binder(h, sess);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->enumerate) {
        return h->hmi_dev->enumerate(h->hmi_dev);
    }
    return -ENODEV;
}

int dijun_goodix_hal_remove(struct dijun_goodix_hal *h, const uint32_t *fids, uint32_t count)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u || !fids || count == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->remove ? h->test_ops->remove(h->test_ops->driver_ctx, fids, count) : 0;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        pthread_mutex_unlock(&h->mu);
        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.writeInt32(in, (int32_t)count) == 0) {
            for (uint32_t i = 0; i < count; ++i) {
                (void)h->bsyms.writeInt32(in, (int32_t)fids[i]);
            }
            if (h->bsyms.transact(sess, OS4_FP_SESS_TX_REMOVE, &in, &out, 0u) == 0 &&
                check_out_status_ok(&h->bsyms, out)) {
                rc = 0;
            }
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        hal_release_binder(h, sess);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->remove) {
        return h->hmi_dev->remove(h->hmi_dev, fids, count > 5u ? 5u : count);
    }
    return -ENODEV;
}

int dijun_goodix_hal_reset_lockout(struct dijun_goodix_hal *h, uint32_t uid,
                                   const uint8_t bridge_key[32])
{
    uint32_t eff_uid = uid ? uid : 100u;
    (void)bridge_key;
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    struct gk_aidl_hat gh;
    uint8_t hat69[69];
    memset(&gh, 0, sizeof(gh));
    memset(hat69, 0, sizeof(hat69));

    if (h->test_ops) {
        if (h->test_ops->mint_gatekeeper_hat) {
            if (h->test_ops->mint_gatekeeper_hat(h->test_ops->driver_ctx, 0ULL, hat69) != 0) {
                wipe_local_bytes(hat69, sizeof(hat69));
                return -EACCES;
            }
            unpack_gk_from_hat69(hat69, &gh);
        }
        int rrc = h->test_ops->reset_lockout
                  ? h->test_ops->reset_lockout(h->test_ops->driver_ctx, hat69)
                  : 0;
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        return rrc;
    }

    if (mint_real_gatekeeper_hat(h, eff_uid, 0ULL, &gh, hat69) != 0) {
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        return -EACCES;
    }
    if ((hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = hal_acquire_binder_locked(h, h->session_binder);
        pthread_mutex_unlock(&h->mu);
        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            write_aidl_hat_from_gk(&h->bsyms, in, &gh) &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_RESET_LOCKOUT, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        hal_release_binder(h, sess);
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        return rc;
    }
    wipe_local_bytes(&gh, sizeof(gh));
    int rrc = 0;
    if (h->hmi_dev && h->hmi_dev->reset_lockout) {
        rrc = h->hmi_dev->reset_lockout(h->hmi_dev, hat69);
    }
    wipe_local_bytes(hat69, sizeof(hat69));
    return rrc;
}

int dijun_goodix_hal_pointer_down_restart(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                          uint32_t minor, uint32_t major,
                                          bool from_lpwg, bool force_restart_capture)
{
    if (!h || hal_load_ready_mask(h) == 0u) return -ENODEV;
    int32_t cx = x > 0 ? x : DIJUN_FP_PHYS_SENSOR_CX_PX;
    int32_t cy = y > 0 ? y : DIJUN_FP_PHYS_SENSOR_CY_PX;
    uint32_t mi = minor ? minor : 64u;
    uint32_t ma = major ? major : 64u;

    if (h->test_ops) {
        int trc = h->test_ops->pointer_down
                  ? h->test_ops->pointer_down(h->test_ops->driver_ctx, cx, cy, mi, ma)
                  : 0;
        pthread_mutex_lock(&h->mu);
        bool scr_on = h->screen_is_on;
        pthread_mutex_unlock(&h->mu);
        hal_set_ptr_diag(h, "active_op=1 scr_on=%d lpwg=%d early1022_restart=%d fod_press_rc=0 tx_rc=%d suppressed=0",
                         scr_on ? 1 : 0, from_lpwg ? 1 : 0, force_restart_capture ? 1 : 0, trc);
        return trc;
    }
    if ((hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        /* Snapshot session_binder and transact OUTSIDE h->mu so nested/reentrant Binder
         * callbacks (e.g. ISessionCallback::onAuthenticationSucceeded) never deadlock on h->mu! */
        pthread_mutex_lock(&h->mu);
        AIBinder *sess    = hal_acquire_binder_locked(h, h->session_binder);
        bool is_active_op = h->active_biometric_op;
        bool scr_on       = h->screen_is_on;
        bool was_armed    = h->fod_press_armed;
        pthread_mutex_unlock(&h->mu);
        /* R3.1-E1 Defect #1: NEVER flood mfp-daemon ISession with idle onPointerDown/onUiReady
         * when no biometric operation is active! */
        if (!is_active_op) {
            hal_release_binder(h, sess);
            hal_set_ptr_diag(h, "active_op=0 scr_on=%d lpwg=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                             scr_on ? 1 : 0, from_lpwg ? 1 : 0);
            return 0;
        }
        bool sysfs_high = kernel_fod_press_status_is_stuck_high();
        /* b000041 P2-1: When replay=1 follows a stale pre-auth hal_acquired(1022), the earlier
         * LPWG capture already elapsed before ISession::authenticate() armed. Force a clean
         * 0->1 capture restart (0x81 only if high/armed, then xmfx + 0x80) so first press matches. */
        bool lpwg_live_press = !force_restart_capture && (from_lpwg || !scr_on) && sysfs_high;
        int fprc = 0;
        if (lpwg_live_press) {
            /* b000040 Q2: Hardware LPWG (slot 9) or screen-off press already raised
             * fod_press_status=='1' and woke mfp-daemon ultrasonic capture.
             * Strictly NEVER inject 0x81 pre-clear, NEVER rewrite Touch_Fod_Enable=1,
             * and NEVER inject duplicate 0x80 while this live capture is running. */
            pthread_mutex_lock(&h->mu);
            h->last_fod_press_rc = 0;
            pthread_mutex_unlock(&h->mu);
        } else {
            bool need_clear_before_down = was_armed ||
                                          (force_restart_capture && sysfs_high) ||
                                          (scr_on && !from_lpwg && sysfs_high);
            if (need_clear_before_down) {
                /* Guarantee clean 0->1 rising edge on fod_press_status if a prior up/1022 latched high. */
                (void)sync_fod_press_sysfs_fallback(h, false, 0, 0, 0u, 0u);
            }
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 1);
            fprc = sync_fod_press_sysfs_fallback(h, true, cx, cy, mi, ma);
        }

        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.writeInt32(in, 0) == 0 &&
            h->bsyms.writeInt32(in, cx) == 0 &&
            h->bsyms.writeInt32(in, cy) == 0 &&
            h->bsyms.writeFloat(in, (float)mi) == 0 &&
            h->bsyms.writeFloat(in, (float)ma) == 0 &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_POINTER_DOWN, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        int ui_rc = rc;
        if (rc == 0) {
            pthread_mutex_lock(&h->mu);
            h->aidl_ptr_down_sent = true;
            pthread_mutex_unlock(&h->mu);
            /* Ultrasonic requires zero HBM spot, notify onUiReady immediately */
            in = NULL; out = NULL;
            ui_rc = -EIO;
            if (sess != NULL && h->bsyms.prepareTransaction(sess, &in) == 0) {
                if (h->bsyms.transact(sess, OS4_FP_SESS_TX_UI_READY, &in, &out, 0u) == 0 &&
                    check_out_status_ok(&h->bsyms, out)) {
                    ui_rc = 0;
                }
            }
            if (in) h->bsyms.AParcel_delete(in);
            if (out) h->bsyms.AParcel_delete(out);
        }
        hal_release_binder(h, sess);
        hal_set_ptr_diag(h, "active_op=1 scr_on=%d lpwg=%d lpwg_keep=%d early1022_restart=%d fod_press_rc=%d tx_rc=%d ui_rc=%d suppressed=0",
                         scr_on ? 1 : 0, from_lpwg ? 1 : 0, lpwg_live_press ? 1 : 0,
                         force_restart_capture ? 1 : 0, fprc, rc, ui_rc);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->goodix_ext_cmd) {
        pthread_mutex_lock(&h->mu);
        bool is_active_op = h->active_biometric_op;
        bool scr_on       = h->screen_is_on;
        pthread_mutex_unlock(&h->mu);
        if (!is_active_op) {
            hal_set_ptr_diag(h, "active_op=0 scr_on=%d lpwg=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                             scr_on ? 1 : 0, from_lpwg ? 1 : 0);
            return 0;
        }
        (void)h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 2, cx);
        (void)h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 3, cy);
        int rc = h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 1, 1);
        pthread_mutex_lock(&h->mu);
        if (rc == 0) {
            h->aidl_ptr_down_sent = true;
        }
        pthread_mutex_unlock(&h->mu);
        hal_set_ptr_diag(h, "active_op=1 scr_on=%d lpwg=%d fod_press_rc=0 tx_rc=%d suppressed=0",
                         scr_on ? 1 : 0, from_lpwg ? 1 : 0, rc);
        return rc;
    }
    return -ENODEV;
}

int dijun_goodix_hal_pointer_down_ex(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                     uint32_t minor, uint32_t major, bool from_lpwg)
{
    return dijun_goodix_hal_pointer_down_restart(h, x, y, minor, major, from_lpwg, false);
}

int dijun_goodix_hal_pointer_down(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                  uint32_t minor, uint32_t major)
{
    return dijun_goodix_hal_pointer_down_ex(h, x, y, minor, major, false);
}

int dijun_goodix_hal_pointer_up(struct dijun_goodix_hal *h)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u) return -ENODEV;
    if (h->test_ops) {
        int trc = h->test_ops->pointer_up ? h->test_ops->pointer_up(h->test_ops->driver_ctx) : 0;
        pthread_mutex_lock(&h->mu);
        bool scr_on = h->screen_is_on;
        pthread_mutex_unlock(&h->mu);
        hal_set_ptr_diag(h, "active_op=1 scr_on=%d fod_press_rc=0 tx_rc=%d suppressed=0",
                         scr_on ? 1 : 0, trc);
        return trc;
    }
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        pthread_mutex_lock(&h->mu);
        bool is_active_op  = h->active_biometric_op;
        bool scr_on        = h->screen_is_on;
        bool was_armed     = h->fod_press_armed;
        bool was_aidl_down = h->aidl_ptr_down_sent;
        /* R3.1-E1 Defect #1 + paired-up invariant:
         * Suppress idle onPointerUp when no op is active AND no prior down/fod_press is pending.
         * If a press was in flight when the op finished or canceled, MUST pair 0x81 + onPointerUp! */
        if (!is_active_op && !was_armed && !was_aidl_down) {
            pthread_mutex_unlock(&h->mu);
            hal_set_ptr_diag(h, "active_op=0 scr_on=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                             scr_on ? 1 : 0);
            return 0;
        }
        AIBinder *sess        = hal_acquire_binder_locked(h, h->session_binder);
        h->fod_press_armed    = false;
        h->aidl_ptr_down_sent = false;
        h->lpwg_wake_since_ms = 0ULL;
        pthread_mutex_unlock(&h->mu);

        int fprc = 0;
        if (was_armed || getenv("DIJUN_FOD_PRESS_SYSFS_PATH") != NULL) {
            fprc = sync_fod_press_sysfs_fallback(h, false, 0, 0, 0u, 0u);
        }
        int rc = 0;
        if (was_aidl_down || is_active_op) {
            rc = send_aidl_pointer_up_raw(h, sess);
        }
        hal_release_binder(h, sess);
        hal_set_ptr_diag(h, "active_op=%d scr_on=%d fod_press_rc=%d tx_rc=%d suppressed=0 paired=%d",
                         is_active_op ? 1 : 0, scr_on ? 1 : 0, fprc, rc,
                         (!is_active_op && (was_armed || was_aidl_down)) ? 1 : 0);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->goodix_ext_cmd) {
        pthread_mutex_lock(&h->mu);
        bool is_active_op  = h->active_biometric_op;
        bool was_aidl_down = h->aidl_ptr_down_sent;
        bool scr_on        = h->screen_is_on;
        if (!is_active_op && !was_aidl_down) {
            pthread_mutex_unlock(&h->mu);
            hal_set_ptr_diag(h, "active_op=0 scr_on=%d fod_press_rc=0 tx_rc=0 suppressed=1",
                             scr_on ? 1 : 0);
            return 0;
        }
        h->aidl_ptr_down_sent = false;
        pthread_mutex_unlock(&h->mu);
        int rc = h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 1, 0);
        hal_set_ptr_diag(h, "active_op=%d scr_on=%d fod_press_rc=0 tx_rc=%d suppressed=0",
                         is_active_op ? 1 : 0, scr_on ? 1 : 0, rc);
        return rc;
    }
    return -ENODEV;
}

int dijun_goodix_hal_reset_session(struct dijun_goodix_hal *h)
{
    uint32_t rmask = hal_load_ready_mask(h);
    if (!h || rmask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->reset_session
               ? h->test_ops->reset_session(h->test_ops->driver_ctx)
               : 0;
    }
    pthread_mutex_lock(&h->mu);
    rmask = hal_load_ready_mask(h);
    AIBinder *fp_svc = hal_acquire_binder_locked(h, h->fp_svc);
    pthread_mutex_unlock(&h->mu);
    if ((rmask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u || !fp_svc) {
        hal_release_binder(h, fp_svc);
        return -ENOTSUP;
    }
    if (h->bsyms.isAlive && !h->bsyms.isAlive(fp_svc)) {
        pthread_mutex_lock(&h->mu);
        __atomic_fetch_and(&h->ready_mask, ~DIJUN_FP_HW_READY_MFP_AIDL, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&h->mu);
        hal_release_binder(h, fp_svc);
        return -EPIPE;
    }

    if (__atomic_load_n(&h->binder_wedged, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&h->mu);
        __atomic_fetch_and(&h->ready_mask, ~DIJUN_FP_HW_READY_MFP_AIDL, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&h->mu);
        hal_release_binder(h, fp_svc);
        return -ETIMEDOUT;
    }

    uint64_t s0 = hal_mono_ms_now();
    cancel_pending_aidl_signal(h);
    uint64_t s1 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=cancel_signal phase=done elapsed_ms=%llu",
                  (unsigned long long)(s1 >= s0 ? (s1 - s0) : 0ULL));

    pthread_mutex_lock(&h->mu);
    h->active_biometric_op = false;
    pthread_mutex_unlock(&h->mu);

    hal_emit_diag(h, "reset_session_stage stage=disarm_fod_idle phase=start");
    int drc = dijun_goodix_hal_disarm_fod_idle(h, true);
    uint64_t s2 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=disarm_fod_idle phase=done rc=%d elapsed_ms=%llu",
                  drc, (unsigned long long)(s2 >= s1 ? (s2 - s1) : 0ULL));

    pthread_mutex_lock(&h->mu);
    AIBinder *old_sess = h->session_binder;
    h->session_binder      = NULL;
    h->active_biometric_op = false;
    h->aidl_ptr_down_sent  = false;
    h->fod_press_armed     = false;
    bool scr_on            = h->screen_is_on;
    pthread_mutex_unlock(&h->mu);

    uint64_t c0 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=isession_close phase=start has_sess=%d",
                  old_sess != NULL ? 1 : 0);
    binder_status_t close_tx_rc = 0;
    bool close_timed_out = false;
    if (old_sess) {
        uint32_t close_to = resolve_binder_op_timeout_ms("DIJUN_FP_CLOSE_SESSION_TIMEOUT_MS", 1000u);
        struct hal_timed_binder_res close_res;
        int crc = run_timed_binder_op(&h->bsyms, HAL_TBO_CLOSE_SESSION,
                                      old_sess, true, NULL, NULL, 0, 0,
                                      close_to, &close_res);
        old_sess = NULL;
        if (crc == -ETIMEDOUT || close_res.timed_out) {
            close_tx_rc = -ETIMEDOUT;
            close_timed_out = true;
        } else if (crc != 0) {
            close_tx_rc = crc;
        } else {
            close_tx_rc = (close_res.prep_rc == 0) ? close_res.tx_rc : close_res.prep_rc;
        }
    }
    uint64_t c1 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=isession_close phase=done tx_rc=%d timed_out=%d elapsed_ms=%llu",
                  (int)close_tx_rc, close_timed_out ? 1 : 0,
                  (unsigned long long)(c1 >= c0 ? (c1 - c0) : 0ULL));
    if (close_timed_out) {
        __atomic_store_n(&h->binder_wedged, true, __ATOMIC_RELEASE);
        pthread_mutex_lock(&h->mu);
        __atomic_fetch_and(&h->ready_mask, ~DIJUN_FP_HW_READY_MFP_AIDL, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&h->mu);
        hal_release_binder(h, fp_svc);
        hal_emit_diag(h, "reset_session_stage stage=create_session phase=abort reason=close_timed_out");
        return -ETIMEDOUT;
    }

    pthread_mutex_lock(&g_hmi_cb_mu);
    AIBinder *cb_b = hal_acquire_binder_locked(h, h->cb_binder);
    pthread_mutex_unlock(&g_hmi_cb_mu);
    if (!cb_b) {
        hal_release_binder(h, fp_svc);
        hal_emit_diag(h, "reset_session_stage stage=create_session phase=abort reason=no_cb_binder");
        return -ENODEV;
    }

    uint64_t cs0 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=create_session phase=start");
    AIBinder *new_sess = NULL;
    const int32_t android_user_id = 0;
    int tries_done = 0;
    binder_status_t last_cs_tx = -1;
    struct aidl_status_diag last_cs_diag = { false, -1, 0, -1 };
    bool cs_timed_out = false;
    uint32_t cs_to = resolve_binder_op_timeout_ms("DIJUN_FP_CREATE_SESSION_TIMEOUT_MS", 1500u);
    for (int stry = 1; stry <= 3 && !new_sess; ++stry) {
        tries_done = stry;
        struct hal_timed_binder_res cs_res;
        int csrc = run_timed_binder_op(&h->bsyms, HAL_TBO_CREATE_SESSION,
                                       fp_svc, false, cb_b, h->cls_isession,
                                       h->sensor_id, android_user_id, cs_to, &cs_res);
        if (csrc == -ETIMEDOUT || cs_res.timed_out) {
            cs_timed_out = true;
            last_cs_tx = -ETIMEDOUT;
            last_cs_diag.ok = false;
            last_cs_diag.status_code = -ETIMEDOUT;
            break;
        }
        last_cs_tx = (csrc != 0) ? csrc : ((cs_res.prep_rc == 0) ? cs_res.tx_rc : cs_res.prep_rc);
        last_cs_diag = cs_res.st_diag;
        if (csrc == 0 && cs_res.out_sess != NULL) {
            new_sess = cs_res.out_sess;
        }
#ifndef DIJUN_HOST_TEST_BUILD
        if (!new_sess && stry < 3) {
            usleep(40000);
        }
#endif
    }
    hal_release_binder(h, cb_b);
    hal_release_binder(h, fp_svc);
    uint64_t cs1 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=create_session phase=done ok=%d tries=%d tx_rc=%d ex=%d svc=%d st=%d timed_out=%d elapsed_ms=%llu",
                  new_sess != NULL ? 1 : 0, tries_done, (int)last_cs_tx,
                  (int)last_cs_diag.ex_code, (int)last_cs_diag.svc_err, (int)last_cs_diag.status_code,
                  cs_timed_out ? 1 : 0,
                  (unsigned long long)(cs1 >= cs0 ? (cs1 - cs0) : 0ULL));
    if (!new_sess) {
        if (cs_timed_out) {
            __atomic_store_n(&h->binder_wedged, true, __ATOMIC_RELEASE);
        }
        pthread_mutex_lock(&h->mu);
        __atomic_fetch_and(&h->ready_mask, ~DIJUN_FP_HW_READY_MFP_AIDL, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&h->mu);
        return cs_timed_out ? -ETIMEDOUT : -EIO;
    }

    pthread_mutex_lock(&h->mu);
    AIBinder *prev_race_sess = h->session_binder;
    h->session_binder = new_sess;
    pthread_mutex_unlock(&h->mu);
    if (prev_race_sess && h->bsyms.decStrong) {
        h->bsyms.decStrong(prev_race_sess);
    }

    uint64_t x0 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=xmfx_ext_cmd phase=start scr_on=%d", scr_on ? 1 : 0);
    int pm_rc = xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
    int anim_rc = xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
    uint64_t x1 = hal_mono_ms_now();
    hal_emit_diag(h, "reset_session_stage stage=xmfx_ext_cmd phase=done pm_rc=%d anim_rc=%d elapsed_ms=%llu total_ms=%llu",
                  pm_rc, anim_rc,
                  (unsigned long long)(x1 >= x0 ? (x1 - x0) : 0ULL),
                  (unsigned long long)(x1 >= s0 ? (x1 - s0) : 0ULL));
    return 0;
}

void dijun_goodix_hal_notify_screen_state(struct dijun_goodix_hal *h, bool screen_on)
{
    if (!h) {
        return;
    }
    bool sysfs_high = kernel_fod_press_status_is_stuck_high();
    pthread_mutex_lock(&h->mu);
    /* R3-P1-2: Sample CLOCK_MONOTONIC inside h->mu so wake_since_ms is strictly
     * lock-order monotonic with arm_fod_engine_for_active_op_ex(). */
    uint64_t now_ms = hal_mono_ms_now();
    bool prev_scr_on = h->screen_is_on;
    h->screen_is_on = screen_on;
    h->screen_state_seq++;
    if (!screen_on) {
        h->screen_off_sysfs_was_low = !sysfs_high;
        h->lpwg_wake_since_ms       = 0ULL;
    } else if (!prev_scr_on) {
        if (!h->fod_press_armed && h->screen_off_sysfs_was_low && sysfs_high) {
            h->lpwg_wake_since_ms = (now_ms != 0ULL) ? now_ms : 1ULL;
        }
        h->screen_off_sysfs_was_low = false;
    }
    pthread_mutex_unlock(&h->mu);

    if (!h->test_ops && (hal_load_ready_mask(h) & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        /* powermode=3 (screen ON, 1<<3 & 0x2a != 0) or 1 (AOD/blind-ready, 1<<1 & 0x2a != 0) */
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, screen_on ? 3 : 1);
    }
}
