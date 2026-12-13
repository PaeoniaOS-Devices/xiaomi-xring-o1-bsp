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

#define OS4_AIDL_IGATEKEEPER_DESC     "android.hardware.gatekeeper.IGatekeeper"
#define OS4_AIDL_IGATEKEEPER_INSTANCE "android.hardware.gatekeeper.IGatekeeper/default"
#define OS4_GK1_TX_ENROLL             3u
#define OS4_GK1_TX_VERIFY             4u
#define DIJUN_FP_GK_SYNTH_UID         990199u
#define DIJUN_FP_GK_CRED_MAGIC        0x444A474Bu /* "DJGK" */
#define DIJUN_FP_GK_CRED_VER          1u

struct dijun_goodix_hal {
    pthread_mutex_t mu;
    pthread_mutex_t chal_mu;
    pthread_cond_t  chal_cv;
    bool            chal_cv_inited;
    bool            ta_challenge_pending;
    bool            ta_challenge_valid;
    uint64_t        ta_challenge;
    uint64_t        active_ta_challenge;
    dijun_goodix_hal_evt_cb cb;
    void *cb_ctx;
    char store_dir[192];
    uint32_t ready_mask;
    uint32_t active_uid;
    int32_t  mfp_pid;
    bool     ifp_svc_online;
    bool     hw_gatekeeper_online;

    /* Test override vtable (NULL in production) */
    const struct dijun_goodix_hal_test_ops *test_ops;

    /* Engine 1: OS4 mfp-daemon AIDL V4 + MiTEE IGatekeeper/default */
    void *binder_dl;
    struct binder_ndk_syms bsyms;
    AIBinder_Class *cls_ifingerprint;
    AIBinder_Class *cls_isession;
    AIBinder_Class *cls_icancel;
    AIBinder_Class *cls_igatekeeper;
    AIBinder_Class *cls_ixiaomifp;
    AIBinder_Class *cb_class;
    AIBinder *fp_svc;
    AIBinder *xm_fx_svc;
    AIBinder *cb_binder;
    AIBinder *session_binder;
    AIBinder *cancel_binder;
    bool     active_biometric_op;
    bool     screen_is_on;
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

    /* In-flight callback drain guard against concurrent dijun_goodix_hal_close() on reprobe */
    uint32_t cb_inflight;
    bool     closing;
};

static pthread_mutex_t g_hmi_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_hmi_cb_drain_cv = PTHREAD_COND_INITIALIZER;
static struct dijun_goodix_hal *g_hmi_owner = NULL;

struct binder_global_cache {
    bool ready;
    bool pool_started;
    void *dl;
    struct binder_ndk_syms syms;
    AIBinder_Class *cls_ifingerprint;
    AIBinder_Class *cls_isession;
    AIBinder_Class *cls_icancel;
    AIBinder_Class *cls_igatekeeper;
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
        g_has_test_binder_ndk = true;
    } else {
        g_has_test_binder_ndk = false;
    }
    pthread_mutex_unlock(&g_binder_cache_mu);
}
#endif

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

struct fp_gk_synth_cred_blob {
    uint32_t magic;
    uint32_t version;
    uint32_t synth_uid;
    uint32_t handle_len;
    int64_t  gk_sid;
    uint8_t  secret[32];
    uint8_t  handle[256];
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

    pthread_mutex_lock(&g_hmi_cb_mu);
    if (h->cb_inflight > 0u) {
        h->cb_inflight--;
    }
    if (h->cb_inflight == 0u && h->closing) {
        pthread_cond_broadcast(&g_hmi_cb_drain_cv);
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);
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
    (void)binder;
    pthread_mutex_lock(&g_hmi_cb_mu);
    struct dijun_goodix_hal *h = g_hmi_owner;
    dijun_goodix_hal_evt_cb cb = (h && !h->closing) ? h->cb : NULL;
    void *cb_ctx = (h && !h->closing) ? h->cb_ctx : NULL;
    struct binder_ndk_syms syms;
    bool have_syms = false;
    if (h && !h->closing && h->binder_dl) {
        syms = h->bsyms;
        have_syms = true;
        h->cb_inflight++;
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);

    if (!have_syms) {
        return -1;
    }
    if (!in) {
        pthread_mutex_lock(&g_hmi_cb_mu);
        if (h->cb_inflight > 0u) {
            h->cb_inflight--;
        }
        if (h->cb_inflight == 0u && h->closing) {
            pthread_cond_broadcast(&g_hmi_cb_drain_cv);
        }
        pthread_mutex_unlock(&g_hmi_cb_mu);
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
            pthread_mutex_lock(&h->chal_mu);
            if (h->active_ta_challenge == (uint64_t)chal) {
                h->active_ta_challenge = 0ULL;
            }
            pthread_mutex_unlock(&h->chal_mu);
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
            ev.hw_fid    = eid > 0 ? (uint32_t)eid : 0u;
            ev.remaining = rem > 0 ? (uint32_t)rem : 0u;
            emit = true;
            if (ev.remaining == 0u) {
                op_terminal = true;
            }
        }
        break;
    }
    case OS4_FP_CB_TX_AUTH_SUCCEEDED: {
        int32_t eid = 0, has_hat = 0, psize = 0, auth_type = 0, ts_non_null = 0, ts_sz = 0;
        int64_t chal = 0, suid = 0, aid = 0, ts_ms = 0;
        (void)syms.readInt32(in, &eid);
        (void)syms.readInt32(in, &has_hat);
        if (has_hat != 0) {
            (void)syms.readInt32(in, &psize);
            (void)syms.readInt64(in, &chal);
            (void)syms.readInt64(in, &suid);
            (void)syms.readInt64(in, &aid);
            (void)syms.readInt32(in, &auth_type);
            (void)syms.readInt32(in, &ts_non_null);
            if (ts_non_null != 0) {
                (void)syms.readInt32(in, &ts_sz);
                (void)syms.readInt64(in, &ts_ms);
            }
            struct hat_mac_buf mb;
            memset(&mb, 0, sizeof(mb));
            (void)syms.readByteArray(in, &mb, hat_mac_alloc_cb);
            if (eid > 0 && mb.len == 32 && bytes_nonzero(mb.bytes, 32u)) {
                ev.type    = DIJUN_GHAL_EVT_AUTH_SUCCEEDED;
                ev.hw_fid  = (uint32_t)eid;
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
            } else {
                ev.type = DIJUN_GHAL_EVT_AUTH_FAILED;
            }
        } else {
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
    case OS4_FP_CB_TX_ENROLLMENTS_ENUM: {
        int32_t cnt = 0;
        if (syms.readInt32(in, &cnt) == 0 && cnt >= 0 && cnt <= 32) {
            ev.type = DIJUN_GHAL_EVT_ENUMERATED;
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t fid = 0;
                (void)syms.readInt32(in, &fid);
                if (fid > 0 && ev.enum_count < 8u) {
                    ev.enum_fids[ev.enum_count++] = (uint32_t)fid;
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
                if (syms.readInt32(in, &fid) == 0 && fid > 0 && removed_cnt < 32u) {
                    removed_fids[removed_cnt++] = (uint32_t)fid;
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

    pthread_mutex_lock(&g_hmi_cb_mu);
    if (h->cb_inflight > 0u) {
        h->cb_inflight--;
    }
    if (h->cb_inflight == 0u && h->closing) {
        pthread_cond_broadcast(&g_hmi_cb_drain_cv);
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);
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
        if (!g_binder_cache.cls_igatekeeper) {
            g_binder_cache.cls_igatekeeper = g_binder_cache.syms.Class_define(
                OS4_AIDL_IGATEKEEPER_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_ixiaomifp) {
            g_binder_cache.cls_ixiaomifp = g_binder_cache.syms.Class_define(
                OS4_XMFX_AIDL_DESC, proxy_on_create, proxy_on_destroy, proxy_on_transact);
        }
        if (!g_binder_cache.cls_isession_cb) {
            g_binder_cache.cls_isession_cb = g_binder_cache.syms.Class_define(
                OS4_FP_AIDL_ISESSION_CB_DESC, aidl_cb_on_create, aidl_cb_on_destroy, aidl_cb_on_transact);
        }
        if (!g_binder_cache.cls_ifingerprint || !g_binder_cache.cls_isession ||
            !g_binder_cache.cls_icancel || !g_binder_cache.cls_igatekeeper ||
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

#define DIJUN_XM_TOUCH_IOC_SEL_LOCAL _IOC(_IOC_NONE, 'T', 3, 0)
#define DIJUN_XM_TOUCH_IOC_CMD_LOCAL _IOWR('T', 0, struct dijun_xm_touch_ioctl_pkt)

static AIBinder *ensure_xmfx_svc(struct dijun_goodix_hal *h)
{
    if (!h || (h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u || !h->cls_ixiaomifp) {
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
    struct stat sb;
    if (stat(tpath, &sb) == 0 && S_ISREG(sb.st_mode)) {
        int rfd = open(tpath, O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (rfd >= 0) {
            char line[48];
            int n = snprintf(line, sizeof(line), "Touch_Fod_Enable=%d\n", enable ? 1 : 0);
            if (n > 0) {
                ssize_t wr = write(rfd, line, (size_t)n);
                (void)wr;
            }
            close(rfd);
        }
        return;
    }
    int fd = open(tpath, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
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
}

static void sync_fod_press_sysfs_fallback(bool down)
{
    const char *spath = getenv("DIJUN_FOD_PRESS_SYSFS_PATH");
#ifdef DIJUN_HOST_TEST_BUILD
    if (!spath || !spath[0]) {
        return;
    }
#else
    if (!spath || !spath[0]) {
        spath = "/sys/class/touch/touch_dev/fod_press_status";
    }
#endif
    int rfd = open(spath, O_RDONLY | O_CLOEXEC);
    if (rfd >= 0) {
        char cbuf[16];
        ssize_t rn = read(rfd, cbuf, sizeof(cbuf) - 1u);
        close(rfd);
        if (rn > 0) {
            char cur = cbuf[0];
            if (down && cur == '1') {
                return;
            }
            if (!down && cur == '0') {
                return;
            }
        }
    }
    int wfd = open(spath, O_WRONLY | O_CLOEXEC);
    if (wfd >= 0) {
        const char *msg = down ? "1\n" : "0\n";
        ssize_t wr = write(wfd, msg, 2u);
        (void)wr;
        close(wfd);
    }
}

static void arm_fod_engine_for_active_op(struct dijun_goodix_hal *h, bool active)
{
    if (!h || (h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
        return;
    }
    pthread_mutex_lock(&h->mu);
    h->active_biometric_op = active;
    bool scr_on = h->screen_is_on;
    pthread_mutex_unlock(&h->mu);

    if (active) {
        set_xiaomi_touch_fod_enable(true);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 1);
    } else {
        sync_fod_press_sysfs_fallback(false);
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 0);
    }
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
    h->cls_igatekeeper  = bc.cls_igatekeeper;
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

    /* Query sensorId via getSensorProps (tx=1) */
    h->sensor_id = 0;
    AParcel *in = NULL, *out = NULL;
    if (h->bsyms.prepareTransaction(h->fp_svc, &in) == 0 &&
        h->bsyms.transact(h->fp_svc, OS4_FP_AIDL_TX_GET_PROPS, &in, &out, 0u) == 0) {
        if (check_out_status_ok(&h->bsyms, out)) {
            int32_t sid = 0;
            if (parse_v4_first_sensor_id(&h->bsyms, out, &sid)) {
                h->sensor_id = sid;
            }
        }
    }
    if (in) { h->bsyms.AParcel_delete(in); in = NULL; }
    if (out) { h->bsyms.AParcel_delete(out); out = NULL; }

    h->cb_binder = h->bsyms.AIBinder_new(h->cb_class, h);
    if (!h->cb_binder) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_cb_binder_fail(mfp_pid=%d)", (int)h->mfp_pid);
        h->bsyms.decStrong(h->fp_svc);
        h->fp_svc    = NULL;
        h->binder_dl = NULL;
        return false;
    }
    if (h->bsyms.markVintfStability) {
        h->bsyms.markVintfStability(h->cb_binder);
    }

    /* createSession(sensorId, android_user_id=0, cbBinder) -> ISession
     * Pass Android userId=0 to match /data/vendor_de/0/fpdata bound in Sidecar mntns,
     * while preserving OHOS h->active_uid = 100u for UserIAM compatibility. */
    const int32_t android_user_id = 0;
    binder_status_t last_prep_rc = -1;
    binder_status_t last_tx_rc = -1;
    struct aidl_status_diag last_st = { false, 0, 0, -1 };
    int last_assoc_ok = 0;

    for (int stry = 1; stry <= 5; ++stry) {
        in = NULL;
        out = NULL;
        last_prep_rc = h->bsyms.prepareTransaction(h->fp_svc, &in);
        if (last_prep_rc == 0) {
            bool wr_ok = (h->bsyms.writeInt32(in, h->sensor_id) == 0 &&
                          h->bsyms.writeInt32(in, android_user_id) == 0 &&
                          h->bsyms.writeStrongBinder(in, h->cb_binder) == 0);
            if (wr_ok) {
                last_tx_rc = h->bsyms.transact(h->fp_svc, OS4_FP_AIDL_TX_CREATE_SESSION, &in, &out, 0u);
                if (last_tx_rc == 0 && read_out_status_diag(&h->bsyms, out, &last_st)) {
                    AIBinder *sess = NULL;
                    if (h->bsyms.readStrongBinder(out, &sess) == 0 && sess != NULL) {
                        if (h->bsyms.associateClass(sess, h->cls_isession)) {
                            h->session_binder = sess;
                            last_assoc_ok = 1;
                        } else {
                            h->bsyms.decStrong(sess);
                            sess = NULL;
                            last_assoc_ok = 0;
                        }
                    }
                } else if (last_tx_rc != 0) {
                    last_st.ok = false;
                    last_st.status_code = last_tx_rc;
                }
            } else {
                last_tx_rc = -EINVAL;
            }
        }
        if (in) { h->bsyms.AParcel_delete(in); in = NULL; }
        if (out) { h->bsyms.AParcel_delete(out); out = NULL; }
        if (h->session_binder) break;
#ifndef DIJUN_HOST_TEST_BUILD
        usleep(80000);
#endif
    }

    if (!h->session_binder) {
        snprintf(h->probe_diag, sizeof(h->probe_diag),
                 "engine1_create_session_fail(assoc_ok=%d,prep_rc=%d,tx_rc=%d,status_ok=%d,ex=%d,svc_err=%d,sensor_id=%d,mfp_pid=%d)",
                 last_assoc_ok, (int)last_prep_rc, (int)last_tx_rc,
                 last_st.ok ? 1 : 0, (int)last_st.ex_code, (int)last_st.svc_err,
                 (int)h->sensor_id, (int)h->mfp_pid);
        h->bsyms.decStrong(h->cb_binder); h->cb_binder = NULL;
        h->bsyms.decStrong(h->fp_svc);    h->fp_svc = NULL;
        h->binder_dl = NULL;
        return false;
    }
    h->ready_mask |= DIJUN_FP_HW_READY_MFP_AIDL;
    h->screen_is_on = true;
    (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, 3);
    (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
    AIBinder *gk_probe = h->bsyms.checkService(OS4_AIDL_IGATEKEEPER_INSTANCE);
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

struct gk_dyn_byte_buf {
    uint8_t bytes[256];
    int32_t len;
};

static bool gk_handle_alloc_cb(void *array_data, int32_t length, int8_t **out_buffer)
{
    struct gk_dyn_byte_buf *hb = (struct gk_dyn_byte_buf *)array_data;
    if (!hb || !out_buffer) return false;
    if (length <= 0 || length > (int32_t)sizeof(hb->bytes)) {
        hb->len = length;
        return false;
    }
    hb->len = length;
    *out_buffer = (int8_t *)hb->bytes;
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
    if (memcmp(hat69 + 37u, "DJFFW4", 6u) == 0) {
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

static bool load_gk_synth_cred(const char *store_dir, struct fp_gk_synth_cred_blob *out_cred)
{
    if (!store_dir || !store_dir[0] || !out_cred) return false;
    char path[288];
    int pn = snprintf(path, sizeof(path), "%s/fp_gk_hat_cred.bin", store_dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)sizeof(*out_cred)) {
        close(fd);
        return false;
    }
    uint8_t *dst = (uint8_t *)out_cred;
    size_t roff = 0u;
    while (roff < sizeof(*out_cred)) {
        ssize_t r = read(fd, dst + roff, sizeof(*out_cred) - roff);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        roff += (size_t)r;
    }
    ssize_t n = (ssize_t)roff;
    close(fd);
    if (n != (ssize_t)sizeof(*out_cred) ||
        out_cred->magic != DIJUN_FP_GK_CRED_MAGIC ||
        out_cred->version != DIJUN_FP_GK_CRED_VER ||
        out_cred->synth_uid != DIJUN_FP_GK_SYNTH_UID ||
        out_cred->handle_len == 0u ||
        out_cred->handle_len > sizeof(out_cred->handle) ||
        !bytes_nonzero(out_cred->secret, sizeof(out_cred->secret))) {
        wipe_local_bytes(out_cred, sizeof(*out_cred));
        return false;
    }
    return true;
}

static uint32_t g_gk_cred_tmp_seq = 0u;

static void save_gk_synth_cred(const char *store_dir, const struct fp_gk_synth_cred_blob *cred)
{
    if (!store_dir || !store_dir[0] || !cred) return;
    ensure_dir_0770(store_dir);
    char path[288], tmp[320];
    int pn = snprintf(path, sizeof(path), "%s/fp_gk_hat_cred.bin", store_dir);
    uint32_t seq = __atomic_add_fetch(&g_gk_cred_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s/fp_gk_hat_cred.bin.tmp.%ld.%u", store_dir, (long)getpid(), seq);
    if (pn <= 0 || (size_t)pn >= sizeof(path) || tn <= 0 || (size_t)tn >= sizeof(tmp)) return;
    struct stat lst;
    if (lstat(path, &lst) == 0 && !S_ISREG(lst.st_mode)) return;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    const uint8_t *src = (const uint8_t *)cred;
    size_t woff = 0u;
    while (woff < sizeof(*cred)) {
        ssize_t wr = write(fd, src + woff, sizeof(*cred) - woff);
        if (wr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        woff += (size_t)wr;
    }
    if (woff == sizeof(*cred) && (fsync(fd) == 0 || errno == EINVAL)) {
        close(fd);
        if (lstat(path, &lst) == 0 && !S_ISREG(lst.st_mode)) {
            unlink(tmp);
            return;
        }
        if (rename(tmp, path) != 0) {
            unlink(tmp);
        }
    } else {
        close(fd);
        unlink(tmp);
    }
}

struct gk_rpc_diag {
    const char *stage;
    binder_status_t prep_rc;
    binder_status_t tx_rc;
    struct aidl_status_diag st;
    int32_t non_null;
    int32_t psize;
    int32_t gk_status;
    int32_t timeout_ms;
    int32_t hat_non_null;
    int32_t hat_sz;
    int32_t mac_len;
    bool    mac_nonzero;
    bool    chal_match;
};

static bool gk_rpc_enroll_synth(const struct binder_ndk_syms *s,
                                AIBinder *gk_svc,
                                struct fp_gk_synth_cred_blob *io_cred,
                                struct gk_rpc_diag *out_diag)
{
    struct gk_rpc_diag dg;
    memset(&dg, 0, sizeof(dg));
    dg.stage = "init";
    dg.gk_status = -1;
    memset(io_cred, 0, sizeof(*io_cred));
    io_cred->magic     = DIJUN_FP_GK_CRED_MAGIC;
    io_cred->version   = DIJUN_FP_GK_CRED_VER;
    io_cred->synth_uid = DIJUN_FP_GK_SYNTH_UID;
    if (dijun_fill_random(io_cred->secret, sizeof(io_cred->secret)) != 0 ||
        !bytes_nonzero(io_cred->secret, sizeof(io_cred->secret))) {
        dg.stage = "rng_fail";
        wipe_local_bytes(io_cred, sizeof(*io_cred));
        if (out_diag) *out_diag = dg;
        return false;
    }

    AParcel *in = NULL, *out = NULL;
    bool ok = false;
    dg.prep_rc = s->prepareTransaction(gk_svc, &in);
    if (dg.prep_rc != 0) {
        dg.stage = "prep";
    } else if (s->writeInt32(in, (int32_t)DIJUN_FP_GK_SYNTH_UID) != 0 ||
               s->writeByteArray(in, NULL, 0) != 0 ||
               s->writeByteArray(in, NULL, 0) != 0 ||
               s->writeByteArray(in, (const int8_t *)io_cred->secret, 32) != 0) {
        dg.stage = "write_parcel";
    } else if ((dg.tx_rc = s->transact(gk_svc, OS4_GK1_TX_ENROLL, &in, &out, 0u)) != 0) {
        dg.stage = "transact";
    } else if (!read_out_status_diag(s, out, &dg.st)) {
        dg.stage = "aidl_status";
    } else {
        int64_t gk_sid = 0;
        struct gk_dyn_byte_buf hb;
        memset(&hb, 0, sizeof(hb));
        if (s->readInt32(out, &dg.non_null) == 0 && dg.non_null != 0 &&
            s->readInt32(out, &dg.psize) == 0 && dg.psize >= 16 &&
            s->readInt32(out, &dg.gk_status) == 0 && dg.gk_status == 0 &&
            s->readInt32(out, &dg.timeout_ms) == 0 &&
            s->readInt64(out, &gk_sid) == 0 &&
            s->readByteArray(out, &hb, gk_handle_alloc_cb) == 0 &&
            hb.len > 0 && hb.len <= (int32_t)sizeof(io_cred->handle)) {
            io_cred->gk_sid     = gk_sid;
            io_cred->handle_len = (uint32_t)hb.len;
            memcpy(io_cred->handle, hb.bytes, (size_t)hb.len);
            dg.stage = "ok";
            ok = true;
        } else {
            dg.stage = "read_resp";
        }
        wipe_local_bytes(&hb, sizeof(hb));
    }
    if (in) s->AParcel_delete(in);
    if (out) s->AParcel_delete(out);
    if (!ok) {
        wipe_local_bytes(io_cred, sizeof(*io_cred));
    }
    if (out_diag) *out_diag = dg;
    return ok;
}

static bool gk_rpc_verify_synth(const struct binder_ndk_syms *s,
                                AIBinder *gk_svc,
                                uint64_t ta_challenge,
                                const struct fp_gk_synth_cred_blob *cred,
                                struct gk_aidl_hat *out_gh,
                                struct gk_rpc_diag *out_diag)
{
    struct gk_rpc_diag dg;
    memset(&dg, 0, sizeof(dg));
    dg.stage = "init";
    dg.gk_status = -1;
    memset(out_gh, 0, sizeof(*out_gh));
    if (!cred || cred->handle_len == 0u || cred->handle_len > sizeof(cred->handle)) {
        dg.stage = "bad_handle_len";
        if (out_diag) *out_diag = dg;
        return false;
    }
    AParcel *in = NULL, *out = NULL;
    bool ok = false;
    dg.prep_rc = s->prepareTransaction(gk_svc, &in);
    if (dg.prep_rc != 0) {
        dg.stage = "prep";
    } else if (s->writeInt32(in, (int32_t)DIJUN_FP_GK_SYNTH_UID) != 0 ||
               s->writeInt64(in, (int64_t)ta_challenge) != 0 ||
               s->writeByteArray(in, (const int8_t *)cred->handle, (int32_t)cred->handle_len) != 0 ||
               s->writeByteArray(in, (const int8_t *)cred->secret, 32) != 0) {
        dg.stage = "write_parcel";
    } else if ((dg.tx_rc = s->transact(gk_svc, OS4_GK1_TX_VERIFY, &in, &out, 0u)) != 0) {
        dg.stage = "transact";
    } else if (!read_out_status_diag(s, out, &dg.st)) {
        dg.stage = "aidl_status";
    } else {
        int32_t ts_non_null = 0, ts_sz = 0;
        struct gk_aidl_hat gh;
        memset(&gh, 0, sizeof(gh));
        struct hat_mac_buf mb;
        memset(&mb, 0, sizeof(mb));
        bool hdr_ok = (s->readInt32(out, &dg.non_null) == 0 && dg.non_null != 0 &&
                       s->readInt32(out, &dg.psize) == 0 && dg.psize >= 16 &&
                       s->readInt32(out, &dg.gk_status) == 0 && dg.gk_status == 0 &&
                       s->readInt32(out, &dg.timeout_ms) == 0 &&
                       s->readInt32(out, &dg.hat_non_null) == 0 && dg.hat_non_null != 0 &&
                       s->readInt32(out, &dg.hat_sz) == 0 && dg.hat_sz >= 60 &&
                       s->readInt64(out, &gh.challenge) == 0 &&
                       s->readInt64(out, &gh.user_id) == 0 &&
                       s->readInt64(out, &gh.authenticator_id) == 0 &&
                       s->readInt32(out, &gh.authenticator_type) == 0 &&
                       s->readInt32(out, &ts_non_null) == 0);
        if (!hdr_ok) {
            dg.stage = "read_hat_hdr";
        } else if (ts_non_null != 0 &&
                   (s->readInt32(out, &ts_sz) != 0 || ts_sz < 8 ||
                    s->readInt64(out, &gh.timestamp_ms) != 0)) {
            dg.stage = "read_hat_ts";
        } else if (s->readByteArray(out, &mb, hat_mac_alloc_cb) != 0) {
            dg.stage = "read_hat_mac";
        } else {
            dg.mac_len = mb.len;
            dg.mac_nonzero = (mb.len == 32 && bytes_nonzero(mb.bytes, 32u));
            dg.chal_match = ((uint64_t)gh.challenge == ta_challenge);
            if (dg.mac_nonzero && dg.chal_match && memcmp(mb.bytes, "DJFFW4", 6u) != 0) {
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

/* Mint a genuine hardware AUTHTOKEN_KEY-HMAC HardwareAuthToken bound to Goodix TA's challenge
 * via real OS4 MiTEE IGatekeeper/default using isolated DIJUN_FP_GK_SYNTH_UID (990199) in
 * <store_dir>/fp_gk_hat_cred.bin (0600) - 100% isolated from uid=100 PIN & userauth_db.bin!
 * Strictly Fail-Closed if IGatekeeper/default is offline; ZERO software HMAC fake-signing! */
static int mint_real_gatekeeper_hat(struct dijun_goodix_hal *h,
                                    uint64_t ta_challenge,
                                    struct gk_aidl_hat *out_gh,
                                    uint8_t out69[69])
{
    if (!h || !out_gh || !out69) return -EINVAL;
    memset(out_gh, 0, sizeof(*out_gh));
    memset(out69, 0, 69u);

    struct binder_global_cache bc;
    int fail_stage = 0;
    if (!acquire_binder_cache(true, &bc, &fail_stage)) {
        __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
        hal_set_enroll_diag(h, "gk_binder_cache_fail stage=%d", fail_stage);
        return -ENOENT;
    }

    AIBinder *gk_svc = NULL;
    for (int attempt = 0; attempt < 5; ++attempt) {
        gk_svc = bc.syms.checkService(OS4_AIDL_IGATEKEEPER_INSTANCE);
        if (gk_svc) break;
#ifndef DIJUN_HOST_TEST_BUILD
        usleep(50000);
#endif
    }
    if (!gk_svc) {
        __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
        hal_set_enroll_diag(h, "gk_service_offline");
        return -ENODEV;
    }
    if (!bc.syms.associateClass(gk_svc, bc.cls_igatekeeper)) {
        bc.syms.decStrong(gk_svc);
        __atomic_store_n(&h->hw_gatekeeper_online, false, __ATOMIC_RELEASE);
        hal_set_enroll_diag(h, "gk_associate_class_fail");
        return -EPROTO;
    }
    __atomic_store_n(&h->hw_gatekeeper_online, true, __ATOMIC_RELEASE);

    struct gk_rpc_diag edg, vdg;
    memset(&edg, 0, sizeof(edg));
    memset(&vdg, 0, sizeof(vdg));
    struct fp_gk_synth_cred_blob cred;
    bool have_cred = load_gk_synth_cred(h->store_dir, &cred);
    if (!have_cred) {
        if (gk_rpc_enroll_synth(&bc.syms, gk_svc, &cred, &edg)) {
            save_gk_synth_cred(h->store_dir, &cred);
            have_cred = true;
        } else {
            hal_set_enroll_diag(h, "gk_enroll_fail st=%s prep=%d tx=%d ex=%d svc=%d gk=%d to=%d",
                                edg.stage, (int)edg.prep_rc, (int)edg.tx_rc,
                                (int)edg.st.ex_code, (int)edg.st.svc_err,
                                (int)edg.gk_status, (int)edg.timeout_ms);
        }
    }

    bool verified = false;
    if (have_cred) {
        verified = gk_rpc_verify_synth(&bc.syms, gk_svc, ta_challenge, &cred, out_gh, &vdg);
        if (!verified) {
            if (gk_rpc_enroll_synth(&bc.syms, gk_svc, &cred, &edg)) {
                save_gk_synth_cred(h->store_dir, &cred);
                verified = gk_rpc_verify_synth(&bc.syms, gk_svc, ta_challenge, &cred, out_gh, &vdg);
                if (!verified) {
                    hal_set_enroll_diag(h, "gk_verify2_fail st=%s tx=%d ex=%d svc=%d gk=%d hat_sz=%d mac_len=%d nz=%d cm=%d",
                                        vdg.stage, (int)vdg.tx_rc, (int)vdg.st.ex_code, (int)vdg.st.svc_err,
                                        (int)vdg.gk_status, (int)vdg.hat_sz, (int)vdg.mac_len,
                                        vdg.mac_nonzero ? 1 : 0, vdg.chal_match ? 1 : 0);
                }
            } else {
                hal_set_enroll_diag(h, "gk_verify1_st=%s_gk=%d_reenroll_fail_st=%s_tx=%d_ex=%d_gk=%d",
                                    vdg.stage, (int)vdg.gk_status, edg.stage,
                                    (int)edg.tx_rc, (int)edg.st.ex_code, (int)edg.gk_status);
            }
        }
    }

    wipe_local_bytes(&cred, sizeof(cred));
    bc.syms.decStrong(gk_svc);

    if (!verified) {
        return -EACCES;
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

void dijun_goodix_hal_close(struct dijun_goodix_hal *h)
{
    if (!h) return;

    pthread_mutex_lock(&g_hmi_cb_mu);
    h->closing = true;
    if (g_hmi_owner == h) {
        g_hmi_owner = NULL;
    }
    while (h->cb_inflight > 0u) {
        pthread_cond_wait(&g_hmi_cb_drain_cv, &g_hmi_cb_mu);
    }
    pthread_mutex_unlock(&g_hmi_cb_mu);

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

    (void)dijun_goodix_hal_cancel(h);
    (void)dijun_goodix_hal_revoke_challenge(h);

    if (h->cancel_binder && h->bsyms.decStrong) {
        h->bsyms.decStrong(h->cancel_binder);
        h->cancel_binder = NULL;
    }
    if (h->session_binder) {
        AParcel *in = NULL, *out = NULL;
        if (h->bsyms.prepareTransaction(h->session_binder, &in) == 0) {
            (void)h->bsyms.transact(h->session_binder, OS4_FP_SESS_TX_CLOSE, &in, &out, 0u);
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        h->bsyms.decStrong(h->session_binder);
        h->session_binder = NULL;
    }
    if (h->cb_binder) {
        h->bsyms.decStrong(h->cb_binder);
        h->cb_binder = NULL;
    }
    if (h->fp_svc) {
        h->bsyms.decStrong(h->fp_svc);
        h->fp_svc = NULL;
    }
    if (h->xm_fx_svc) {
        if (h->bsyms.decStrong) {
            h->bsyms.decStrong(h->xm_fx_svc);
        }
        h->xm_fx_svc = NULL;
    }
    /* Do NOT dlclose(h->binder_dl): libbinder_ndk.so is opened with RTLD_NODELETE and
     * retains process-global AIBinder_Class callback pointers for process lifetime. */
    h->binder_dl = NULL;

    if (h->hmi_dev) {
        if (h->hmi_dev->close) {
            (void)h->hmi_dev->close(h->hmi_dev);
        }
        h->hmi_dev = NULL;
    }
    if (h->goodix_dl) {
        dlclose(h->goodix_dl);
        h->goodix_dl = NULL;
    }
    if (h->gf_core_dl) {
        dlclose(h->gf_core_dl);
        h->gf_core_dl = NULL;
    }
    if (h->teecli_dl) {
        dlclose(h->teecli_dl);
        h->teecli_dl = NULL;
    }

    if (h->chal_cv_inited) {
        pthread_cond_destroy(&h->chal_cv);
    }
    pthread_mutex_destroy(&h->chal_mu);
    pthread_mutex_destroy(&h->mu);
    free(h);
}

uint32_t dijun_goodix_hal_ready_mask(const struct dijun_goodix_hal *h)
{
    return h ? h->ready_mask : DIJUN_FP_HW_READY_NONE;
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

bool dijun_goodix_hal_is_alive(const struct dijun_goodix_hal *h)
{
    if (!h || h->ready_mask == DIJUN_FP_HW_READY_NONE) {
        return false;
    }
    if (h->test_ops) {
        if (h->test_ops->is_alive) {
            return h->test_ops->is_alive(h->test_ops->driver_ctx);
        }
        return true;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        if (!h->fp_svc || !h->session_binder) {
            return false;
        }
        if (h->bsyms.isAlive &&
            (!h->bsyms.isAlive(h->fp_svc) || !h->bsyms.isAlive(h->session_binder))) {
            return false;
        }
        if (h->bsyms.ping &&
            (h->bsyms.ping(h->fp_svc) != 0 || h->bsyms.ping(h->session_binder) != 0)) {
            return false;
        }
        if (h->bsyms.checkService) {
            AIBinder *probe = h->bsyms.checkService(OS4_FP_AIDL_IFINGERPRINT_DESC "/default");
            if (!probe) {
                return false;
            }
            if (h->bsyms.decStrong) {
                h->bsyms.decStrong(probe);
            }
        }
    } else if ((h->ready_mask & DIJUN_FP_HW_READY_GOODIX_HMI) != 0u) {
        /* If mfp-daemon came online after Engine 2 fallback, force reprobe to Engine 1 AIDL V4. */
        if (find_mfp_daemon_pid() > 1) {
            return false;
        }
    }
    return true;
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

int dijun_goodix_hal_set_group(struct dijun_goodix_hal *h, uint32_t uid)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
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
    if (!h || (h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) == 0u) {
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
    if (!h || !h->session_binder || !out_ta_challenge) {
        return -ENODEV;
    }
    *out_ta_challenge = 0ULL;

    pthread_mutex_lock(&h->chal_mu);
    h->ta_challenge         = 0ULL;
    h->ta_challenge_valid   = false;
    h->ta_challenge_pending = true;
    pthread_mutex_unlock(&h->chal_mu);

    pthread_mutex_lock(&h->mu);
    AIBinder *sess = h->session_binder;
    pthread_mutex_unlock(&h->mu);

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
    if (!h || h->ready_mask == 0u) return -ENODEV;
    pthread_mutex_lock(&h->chal_mu);
    uint64_t chal = h->active_ta_challenge;
    h->active_ta_challenge = 0ULL;
    h->ta_challenge_valid  = false;
    h->ta_challenge        = 0ULL;
    pthread_mutex_unlock(&h->chal_mu);

    if (chal == 0ULL) {
        return 0;
    }
    if (h->test_ops) {
        return h->test_ops->revoke_challenge
               ? h->test_ops->revoke_challenge(h->test_ops->driver_ctx, chal)
               : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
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
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->revoke_challenge) {
        return h->hmi_dev->revoke_challenge(h->hmi_dev, chal);
    }
    return 0;
}

int dijun_goodix_hal_enroll(struct dijun_goodix_hal *h, uint32_t uid, uint64_t challenge,
                            const uint8_t bridge_key[32])
{
    (void)bridge_key; /* Local software HMAC signing is permanently forbidden! */
    if (!h || h->ready_mask == 0u) return -ENODEV;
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
            if (mint_real_gatekeeper_hat(h, ta_chal, &gh, hat69) != 0) {
#ifdef DIJUN_HOST_TEST_BUILD
                memset(&gh, 0, sizeof(gh));
                gh.challenge          = (int64_t)ta_chal;
                gh.user_id            = (int64_t)DIJUN_FP_GK_SYNTH_UID;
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

    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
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
        pthread_mutex_unlock(&h->chal_mu);

        struct gk_aidl_hat gh;
        uint8_t hat69[69];
        memset(&gh, 0, sizeof(gh));
        memset(hat69, 0, sizeof(hat69));
        int grc = mint_real_gatekeeper_hat(h, ta_chal, &gh, hat69);
        if (grc != 0) {
            wipe_local_bytes(&gh, sizeof(gh));
            wipe_local_bytes(hat69, sizeof(hat69));
            (void)dijun_goodix_hal_revoke_challenge(h);
            return grc;
        }

        arm_fod_engine_for_active_op(h, true);

        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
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
        int grc = mint_real_gatekeeper_hat(h, ta_chal, &gh, hat69);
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
        pthread_mutex_unlock(&h->chal_mu);
        int hmi_rc = h->hmi_dev->enroll(h->hmi_dev, hat69, eff_uid, 60u);
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        if (hmi_rc != 0) {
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
    hal_set_enroll_diag(h, "enroll_no_backend ready_mask=0x%x", h->ready_mask);
    return -ENODEV;
}

int dijun_goodix_hal_authenticate(struct dijun_goodix_hal *h, uint32_t uid, uint64_t operation_id)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
    uint32_t eff_uid = uid ? uid : 100u;
    (void)dijun_goodix_hal_set_group(h, eff_uid);

    if (h->test_ops) {
        return h->test_ops->authenticate
               ? h->test_ops->authenticate(h->test_ops->driver_ctx, operation_id, eff_uid)
               : -ENOTSUP;
    }

    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        /* FP-BUG-01: Send ICancellationSignal::cancel(tx=1) on any stale session op before new authenticate */
        cancel_pending_aidl_signal(h);
        arm_fod_engine_for_active_op(h, true);

        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
        uint64_t launch_seq = ++h->op_launch_seq;
        pthread_mutex_unlock(&h->mu);

        AParcel *in = NULL, *out = NULL;
        AIBinder *cand_cancel = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.writeInt64(in, (int64_t)operation_id) == 0 &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_AUTHENTICATE, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            if (h->bsyms.readStrongBinder(out, &cand_cancel) == 0 && cand_cancel != NULL) {
                if (!h->bsyms.associateClass(cand_cancel, h->cls_icancel)) {
                    h->bsyms.decStrong(cand_cancel);
                    cand_cancel = NULL;
                }
            }
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);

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
        return h->hmi_dev->authenticate(h->hmi_dev, operation_id, eff_uid);
    }
    return -ENODEV;
}

int dijun_goodix_hal_cancel(struct dijun_goodix_hal *h)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->cancel ? h->test_ops->cancel(h->test_ops->driver_ctx) : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        cancel_pending_aidl_signal(h);
        arm_fod_engine_for_active_op(h, false);
        return 0;
    }
    if (h->hmi_dev && h->hmi_dev->cancel) {
        return h->hmi_dev->cancel(h->hmi_dev);
    }
    return -ENODEV;
}

int dijun_goodix_hal_enumerate(struct dijun_goodix_hal *h)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->enumerate ? h->test_ops->enumerate(h->test_ops->driver_ctx) : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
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
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->enumerate) {
        return h->hmi_dev->enumerate(h->hmi_dev);
    }
    return -ENODEV;
}

int dijun_goodix_hal_remove(struct dijun_goodix_hal *h, const uint32_t *fids, uint32_t count)
{
    if (!h || h->ready_mask == 0u || !fids || count == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->remove ? h->test_ops->remove(h->test_ops->driver_ctx, fids, count) : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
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
    (void)uid;
    (void)bridge_key;
    if (!h || h->ready_mask == 0u) return -ENODEV;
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

    if (mint_real_gatekeeper_hat(h, 0ULL, &gh, hat69) != 0) {
        wipe_local_bytes(&gh, sizeof(gh));
        wipe_local_bytes(hat69, sizeof(hat69));
        return -EACCES;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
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

int dijun_goodix_hal_pointer_down(struct dijun_goodix_hal *h, int32_t x, int32_t y,
                                  uint32_t minor, uint32_t major)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
    int32_t cx = x > 0 ? x : DIJUN_FP_PHYS_SENSOR_CX_PX;
    int32_t cy = y > 0 ? y : DIJUN_FP_PHYS_SENSOR_CY_PX;
    uint32_t mi = minor ? minor : 64u;
    uint32_t ma = major ? major : 64u;

    if (h->test_ops) {
        return h->test_ops->pointer_down
               ? h->test_ops->pointer_down(h->test_ops->driver_ctx, cx, cy, mi, ma)
               : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        /* Snapshot session_binder and transact OUTSIDE h->mu so nested/reentrant Binder
         * callbacks (e.g. ISessionCallback::onAuthenticationSucceeded) never deadlock on h->mu! */
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
        bool is_active_op = h->active_biometric_op;
        bool scr_on       = h->screen_is_on;
        pthread_mutex_unlock(&h->mu);
        if (is_active_op) {
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, scr_on ? 3 : 1);
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_GXZW_ANIM, 0);
            (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_FOD_ACTIVE_FP, 1);
            sync_fod_press_sysfs_fallback(true);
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
        /* Ultrasonic requires zero HBM spot, notify onUiReady immediately */
        in = NULL; out = NULL;
        if (sess != NULL && h->bsyms.prepareTransaction(sess, &in) == 0) {
            (void)h->bsyms.transact(sess, OS4_FP_SESS_TX_UI_READY, &in, &out, 0u);
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->goodix_ext_cmd) {
        (void)h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 2, cx);
        (void)h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 3, cy);
        return h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 1, 1);
    }
    return -ENODEV;
}

int dijun_goodix_hal_pointer_up(struct dijun_goodix_hal *h)
{
    if (!h || h->ready_mask == 0u) return -ENODEV;
    if (h->test_ops) {
        return h->test_ops->pointer_up ? h->test_ops->pointer_up(h->test_ops->driver_ctx) : 0;
    }
    if ((h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u && h->session_binder) {
        sync_fod_press_sysfs_fallback(false);
        pthread_mutex_lock(&h->mu);
        AIBinder *sess = h->session_binder;
        pthread_mutex_unlock(&h->mu);
        AParcel *in = NULL, *out = NULL;
        int rc = -EIO;
        if (sess != NULL &&
            h->bsyms.prepareTransaction(sess, &in) == 0 &&
            h->bsyms.writeInt32(in, 0) == 0 &&
            h->bsyms.transact(sess, OS4_FP_SESS_TX_POINTER_UP, &in, &out, 0u) == 0 &&
            check_out_status_ok(&h->bsyms, out)) {
            rc = 0;
        }
        if (in) h->bsyms.AParcel_delete(in);
        if (out) h->bsyms.AParcel_delete(out);
        return rc;
    }
    if (h->hmi_dev && h->hmi_dev->goodix_ext_cmd) {
        return h->hmi_dev->goodix_ext_cmd(h->hmi_dev, 1, 0);
    }
    return -ENODEV;
}

void dijun_goodix_hal_notify_screen_state(struct dijun_goodix_hal *h, bool screen_on)
{
    if (!h) {
        return;
    }
    pthread_mutex_lock(&h->mu);
    h->screen_is_on = screen_on;
    pthread_mutex_unlock(&h->mu);

    if (!h->test_ops && (h->ready_mask & DIJUN_FP_HW_READY_MFP_AIDL) != 0u) {
        /* powermode=3 (screen ON, 1<<3 & 0x2a != 0) or 1 (AOD/blind-ready, 1<<1 & 0x2a != 0) */
        (void)xmfx_ext_cmd(h, OS4_XMFX_CMD_POWER_MODE, screen_on ? 3 : 1);
    }
}
