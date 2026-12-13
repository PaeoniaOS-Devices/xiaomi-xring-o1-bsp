/* SPDX-License-Identifier: Apache-2.0 */
/* Pure C11 client for Android KeyMint V3 & Gatekeeper V1 AIDL HALs. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "aidl_km3_gk_client.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef DIJUN_HOST_TEST_BUILD
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
#endif
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;

typedef void *(*AIBinder_Class_onCreate)(void *args);
typedef void (*AIBinder_Class_onDestroy)(void *userData);
typedef binder_status_t (*AIBinder_Class_onTransact)(AIBinder *binder, transaction_code_t code,
                                                     const AParcel *in, AParcel *out);
typedef bool (*AParcel_byteArrayAllocator)(void *arrayData, int32_t length, int8_t **outBuffer);
typedef bool (*AParcel_stringAllocator)(void *stringData, int32_t length, char **buffer);

#define BND_FLAG_CLEAR_BUF 0x20u
#define BND_EX_SERVICE_SPECIFIC (-8)

/* Transaction codes from android.hardware.security.keymint-V3-ndk.so */
enum {
    KM3_TX_GET_HARDWARE_INFO = 1,
    KM3_TX_GENERATE_KEY      = 3,
    KM3_TX_IMPORT_KEY        = 4,
    KM3_TX_UPGRADE_KEY       = 6,
    KM3_TX_DELETE_KEY        = 7,
    KM3_TX_BEGIN             = 10,
    KM3_TX_CONVERT_STORAGE_KEY_TO_EPHEMERAL = 13,
};

enum {
    KM3_OP_TX_UPDATE_AAD = 1,
    KM3_OP_TX_UPDATE     = 2,
    KM3_OP_TX_FINISH     = 3,
    KM3_OP_TX_ABORT      = 4,
};

enum {
    GK1_TX_DELETE_USER = 2,
    GK1_TX_ENROLL      = 3,
    GK1_TX_VERIFY      = 4,
};

struct bnd_api {
    void *dl;
    AIBinder *(*checkService)(const char *instance);
    bool (*isAlive)(const AIBinder *binder);
    AIBinder_Class *(*classDefine)(const char *desc, AIBinder_Class_onCreate,
                                   AIBinder_Class_onDestroy, AIBinder_Class_onTransact);
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    void (*incStrong)(AIBinder *binder);
    void (*decStrong)(AIBinder *binder);
    binder_status_t (*prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*transact)(AIBinder *binder, transaction_code_t code,
                                AParcel **in, AParcel **out, binder_flags_t flags);
    void (*parcelDelete)(AParcel *parcel);
    binder_status_t (*markSensitive)(const AParcel *parcel);
    int32_t (*getDataPosition)(const AParcel *parcel);
    binder_status_t (*setDataPosition)(const AParcel *parcel, int32_t position);
    binder_status_t (*writeInt32)(AParcel *p, int32_t v);
    binder_status_t (*readInt32)(const AParcel *p, int32_t *v);
    binder_status_t (*writeInt64)(AParcel *p, int64_t v);
    binder_status_t (*readInt64)(const AParcel *p, int64_t *v);
    binder_status_t (*writeBool)(AParcel *p, bool v);
    binder_status_t (*readBool)(const AParcel *p, bool *v);
    binder_status_t (*writeByteArray)(AParcel *p, const int8_t *data, int32_t length);
    binder_status_t (*readByteArray)(const AParcel *p, void *arrayData, AParcel_byteArrayAllocator alloc);
    binder_status_t (*readString)(const AParcel *p, void *stringData, AParcel_stringAllocator alloc);
    binder_status_t (*readStrongBinder)(const AParcel *p, AIBinder **binder);
    binder_status_t (*readStatusHeader)(const AParcel *p, AStatus **status);
    bool (*statusIsOk)(const AStatus *status);
    binder_status_t (*statusGetStatus)(const AStatus *status);
    int32_t (*statusGetExceptionCode)(const AStatus *status);
    int32_t (*statusGetServiceSpecificError)(const AStatus *status);
    void (*statusDelete)(AStatus *status);
};

struct km3_op_handle {
    AIBinder *binder;
    bool finished_or_aborted;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct bnd_api g_bnd;
static bool g_bnd_ready = false;
static AIBinder_Class *g_cls_km3_dev = NULL;
static AIBinder_Class *g_cls_km3_op = NULL;
static AIBinder_Class *g_cls_gk1 = NULL;
static AIBinder *g_km3_binder = NULL;
static AIBinder *g_gk1_binder = NULL;

#ifdef DIJUN_HOST_TEST_BUILD
static pthread_mutex_t g_mock_lock = PTHREAD_MUTEX_INITIALIZER;
static struct aidl_km3_mock_ops g_mock;
static bool g_has_mock = false;
static struct aidl_binder_test_api g_test_bnd;
static bool g_has_test_bnd = false;

void aidl_km3_set_mock_ops(const struct aidl_km3_mock_ops *ops) {
    pthread_mutex_lock(&g_mock_lock);
    if (ops) {
        g_mock = *ops;
        g_has_mock = true;
    } else {
        memset(&g_mock, 0, sizeof(g_mock));
        g_has_mock = false;
    }
    pthread_mutex_unlock(&g_mock_lock);
}

void aidl_km3_set_test_binder_api(const struct aidl_binder_test_api *api) {
    pthread_mutex_lock(&g_lock);
    if (g_bnd_ready) {
        if (g_km3_binder && g_bnd.decStrong) { g_bnd.decStrong(g_km3_binder); g_km3_binder = NULL; }
        if (g_gk1_binder && g_bnd.decStrong) { g_bnd.decStrong(g_gk1_binder); g_gk1_binder = NULL; }
        if (g_bnd.dl) { dlclose(g_bnd.dl); }
        memset(&g_bnd, 0, sizeof(g_bnd));
        g_cls_km3_dev = NULL;
        g_cls_km3_op = NULL;
        g_cls_gk1 = NULL;
        g_bnd_ready = false;
    }
    if (api) {
        g_test_bnd = *api;
        g_has_test_bnd = true;
    } else {
        memset(&g_test_bnd, 0, sizeof(g_test_bnd));
        g_has_test_bnd = false;
    }
    pthread_mutex_unlock(&g_lock);
}
#endif

static void *cb_on_create(void *args) { return args; }
static void cb_on_destroy(void *userData) { (void)userData; }
static binder_status_t cb_on_transact(AIBinder *b, transaction_code_t c,
                                      const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out;
    return KM3_ERR_INVALID_ARG;
}

#ifndef DIJUN_HOST_TEST_BUILD
static bool load_sym(void *dl, const char *name, void **out, bool required) {
    void *p = dlsym(dl, name);
    if (!p && required) return false;
    *out = p;
    return true;
}
#endif

static int ensure_bnd_loaded_locked(void) {
    if (g_bnd_ready) return 0;

#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_test_bnd) {
        memset(&g_bnd, 0, sizeof(g_bnd));
        g_bnd.checkService                 = g_test_bnd.checkService;
        g_bnd.isAlive                      = g_test_bnd.isAlive;
        g_bnd.classDefine                  = g_test_bnd.classDefine;
        g_bnd.associateClass               = g_test_bnd.associateClass;
        g_bnd.incStrong                    = g_test_bnd.incStrong;
        g_bnd.decStrong                    = g_test_bnd.decStrong;
        g_bnd.prepareTransaction           = g_test_bnd.prepareTransaction;
        g_bnd.transact                     = g_test_bnd.transact;
        g_bnd.parcelDelete                 = g_test_bnd.parcelDelete;
        g_bnd.markSensitive                = g_test_bnd.markSensitive;
        g_bnd.getDataPosition              = g_test_bnd.getDataPosition;
        g_bnd.setDataPosition              = g_test_bnd.setDataPosition;
        g_bnd.writeInt32                   = g_test_bnd.writeInt32;
        g_bnd.readInt32                    = g_test_bnd.readInt32;
        g_bnd.writeInt64                   = g_test_bnd.writeInt64;
        g_bnd.readInt64                    = g_test_bnd.readInt64;
        g_bnd.writeBool                    = g_test_bnd.writeBool;
        g_bnd.readBool                     = g_test_bnd.readBool;
        g_bnd.writeByteArray               = g_test_bnd.writeByteArray;
        g_bnd.readByteArray                = g_test_bnd.readByteArray;
        g_bnd.readString                   = g_test_bnd.readString;
        g_bnd.readStrongBinder             = g_test_bnd.readStrongBinder;
        g_bnd.readStatusHeader             = g_test_bnd.readStatusHeader;
        g_bnd.statusIsOk                   = g_test_bnd.statusIsOk;
        g_bnd.statusGetStatus              = g_test_bnd.statusGetStatus;
        g_bnd.statusGetExceptionCode       = g_test_bnd.statusGetExceptionCode;
        g_bnd.statusGetServiceSpecificError = g_test_bnd.statusGetServiceSpecificError;
        g_bnd.statusDelete                 = g_test_bnd.statusDelete;

        g_cls_km3_dev = g_bnd.classDefine(KM3_DEVICE_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
        g_cls_km3_op  = g_bnd.classDefine(KM3_OPERATION_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
        g_cls_gk1     = g_bnd.classDefine(GK1_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
        if (!g_cls_km3_dev || !g_cls_km3_op || !g_cls_gk1) {
            memset(&g_bnd, 0, sizeof(g_bnd));
            return KM3_ERR_OFFLINE;
        }
        g_bnd_ready = true;
        return 0;
    }
    return KM3_ERR_OFFLINE;
#else
    void *dl = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!dl) dl = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!dl) return KM3_ERR_OFFLINE;

    memset(&g_bnd, 0, sizeof(g_bnd));
    g_bnd.dl = dl;
    bool ok = true;
    ok &= load_sym(dl, "AServiceManager_checkService", (void **)&g_bnd.checkService, true);
    ok &= load_sym(dl, "AIBinder_isAlive", (void **)&g_bnd.isAlive, false);
    ok &= load_sym(dl, "AIBinder_Class_define", (void **)&g_bnd.classDefine, true);
    ok &= load_sym(dl, "AIBinder_associateClass", (void **)&g_bnd.associateClass, true);
    ok &= load_sym(dl, "AIBinder_incStrong", (void **)&g_bnd.incStrong, true);
    ok &= load_sym(dl, "AIBinder_decStrong", (void **)&g_bnd.decStrong, true);
    ok &= load_sym(dl, "AIBinder_prepareTransaction", (void **)&g_bnd.prepareTransaction, true);
    ok &= load_sym(dl, "AIBinder_transact", (void **)&g_bnd.transact, true);
    ok &= load_sym(dl, "AParcel_delete", (void **)&g_bnd.parcelDelete, true);
    ok &= load_sym(dl, "AParcel_markSensitive", (void **)&g_bnd.markSensitive, false);
    ok &= load_sym(dl, "AParcel_getDataPosition", (void **)&g_bnd.getDataPosition, true);
    ok &= load_sym(dl, "AParcel_setDataPosition", (void **)&g_bnd.setDataPosition, true);
    ok &= load_sym(dl, "AParcel_writeInt32", (void **)&g_bnd.writeInt32, true);
    ok &= load_sym(dl, "AParcel_readInt32", (void **)&g_bnd.readInt32, true);
    ok &= load_sym(dl, "AParcel_writeInt64", (void **)&g_bnd.writeInt64, true);
    ok &= load_sym(dl, "AParcel_readInt64", (void **)&g_bnd.readInt64, true);
    ok &= load_sym(dl, "AParcel_writeBool", (void **)&g_bnd.writeBool, true);
    ok &= load_sym(dl, "AParcel_readBool", (void **)&g_bnd.readBool, true);
    ok &= load_sym(dl, "AParcel_writeByteArray", (void **)&g_bnd.writeByteArray, true);
    ok &= load_sym(dl, "AParcel_readByteArray", (void **)&g_bnd.readByteArray, true);
    ok &= load_sym(dl, "AParcel_readString", (void **)&g_bnd.readString, true);
    ok &= load_sym(dl, "AParcel_readStrongBinder", (void **)&g_bnd.readStrongBinder, true);
    ok &= load_sym(dl, "AParcel_readStatusHeader", (void **)&g_bnd.readStatusHeader, true);
    ok &= load_sym(dl, "AStatus_isOk", (void **)&g_bnd.statusIsOk, true);
    ok &= load_sym(dl, "AStatus_getStatus", (void **)&g_bnd.statusGetStatus, true);
    ok &= load_sym(dl, "AStatus_getExceptionCode", (void **)&g_bnd.statusGetExceptionCode, true);
    ok &= load_sym(dl, "AStatus_getServiceSpecificError", (void **)&g_bnd.statusGetServiceSpecificError, true);
    ok &= load_sym(dl, "AStatus_delete", (void **)&g_bnd.statusDelete, true);

    if (!ok) {
        dlclose(dl);
        memset(&g_bnd, 0, sizeof(g_bnd));
        return KM3_ERR_OFFLINE;
    }

    g_cls_km3_dev = g_bnd.classDefine(KM3_DEVICE_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
    g_cls_km3_op  = g_bnd.classDefine(KM3_OPERATION_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
    g_cls_gk1     = g_bnd.classDefine(GK1_DESCRIPTOR, cb_on_create, cb_on_destroy, cb_on_transact);
    if (!g_cls_km3_dev || !g_cls_km3_op || !g_cls_gk1) {
        dlclose(dl);
        memset(&g_bnd, 0, sizeof(g_bnd));
        return KM3_ERR_OFFLINE;
    }
    g_bnd_ready = true;
    return 0;
#endif
}

static AIBinder *acquire_service_locked(const char *instance, AIBinder_Class **clazz_ptr, AIBinder **cache) {
    if (ensure_bnd_loaded_locked() != 0 || !clazz_ptr || !*clazz_ptr) return NULL;
    if (*cache && g_bnd.isAlive && !g_bnd.isAlive(*cache)) {
        g_bnd.decStrong(*cache);
        *cache = NULL;
    }
    if (!*cache) {
        AIBinder *b = g_bnd.checkService(instance);
        if (!b) return NULL;
        if (!g_bnd.associateClass(b, *clazz_ptr)) {
            g_bnd.decStrong(b);
            return NULL;
        }
        *cache = b;
    }
    g_bnd.incStrong(*cache);
    return *cache;
}

static void invalidate_cache(AIBinder **cache, AIBinder *dead_ref) {
    pthread_mutex_lock(&g_lock);
    if (*cache && (!dead_ref || *cache == dead_ref)) {
        g_bnd.decStrong(*cache);
        *cache = NULL;
    }
    pthread_mutex_unlock(&g_lock);
}

static AIBinder *acquire_km3_dev(void) {
    pthread_mutex_lock(&g_lock);
    AIBinder *b = acquire_service_locked(KM3_SERVICE_INSTANCE, &g_cls_km3_dev, &g_km3_binder);
    pthread_mutex_unlock(&g_lock);
    return b;
}

static AIBinder *acquire_gk1(void) {
    pthread_mutex_lock(&g_lock);
    AIBinder *b = acquire_service_locked(GK1_SERVICE_INSTANCE, &g_cls_gk1, &g_gk1_binder);
    pthread_mutex_unlock(&g_lock);
    return b;
}

int km3_init(void) {
#ifdef DIJUN_HOST_TEST_BUILD
    pthread_mutex_lock(&g_mock_lock);
    bool mock_on = g_has_mock;
    pthread_mutex_unlock(&g_mock_lock);
    if (mock_on) return 0;
#endif
    pthread_mutex_lock(&g_lock);
    int rc = ensure_bnd_loaded_locked();
    pthread_mutex_unlock(&g_lock);
    return rc;
}

void km3_shutdown(void) {
    pthread_mutex_lock(&g_lock);
    if (g_bnd_ready) {
        if (g_km3_binder) { g_bnd.decStrong(g_km3_binder); g_km3_binder = NULL; }
        if (g_gk1_binder) { g_bnd.decStrong(g_gk1_binder); g_gk1_binder = NULL; }
    }
    pthread_mutex_unlock(&g_lock);
}

bool km3_is_online(void) {
#ifdef DIJUN_HOST_TEST_BUILD
    pthread_mutex_lock(&g_mock_lock);
    bool (*mfn)(void) = g_has_mock ? g_mock.km3_is_online : NULL;
    pthread_mutex_unlock(&g_mock_lock);
    if (mfn) return mfn();
#endif
    AIBinder *b = acquire_km3_dev();
    if (!b) return false;
    bool alive = g_bnd.isAlive ? g_bnd.isAlive(b) : true;
    g_bnd.decStrong(b);
    if (!alive) invalidate_cache(&g_km3_binder, b);
    return alive;
}

bool gk1_is_online(void) {
#ifdef DIJUN_HOST_TEST_BUILD
    pthread_mutex_lock(&g_mock_lock);
    bool (*mfn)(void) = g_has_mock ? g_mock.gk1_is_online : NULL;
    pthread_mutex_unlock(&g_mock_lock);
    if (mfn) return mfn();
#endif
    AIBinder *b = acquire_gk1();
    if (!b) return false;
    bool alive = g_bnd.isAlive ? g_bnd.isAlive(b) : true;
    g_bnd.decStrong(b);
    if (!alive) invalidate_cache(&g_gk1_binder, b);
    return alive;
}

/* ---- Parcel read/write primitives ---- */

struct byte_vec_out {
    uint8_t *data;
    uint32_t len;
};

static bool alloc_byte_vec(void *arrayData, int32_t length, int8_t **outBuffer) {
    struct byte_vec_out *v = (struct byte_vec_out *)arrayData;
    v->data = NULL;
    v->len = 0;
    if (length <= 0) {
        *outBuffer = NULL;
        return length >= -1;
    }
    if ((uint32_t)length > 16u * 1024u * 1024u) {
        *outBuffer = NULL;
        return false;
    }
    uint8_t *buf = (uint8_t *)calloc((size_t)length, 1);
    if (!buf) {
        *outBuffer = NULL;
        return false;
    }
    v->data = buf;
    v->len = (uint32_t)length;
    *outBuffer = (int8_t *)buf;
    return true;
}

struct str_fixed_out {
    char *dst;
    size_t cap;
    char *heap_tmp;
};

static bool alloc_fixed_str(void *stringData, int32_t length, char **buffer) {
    struct str_fixed_out *s = (struct str_fixed_out *)stringData;
    s->heap_tmp = NULL;
    if (length <= 0) {
        if (s->dst && s->cap > 0) s->dst[0] = '\0';
        *buffer = NULL;
        return true;
    }
    if ((size_t)length <= s->cap) {
        *buffer = s->dst;
        return true;
    }
    s->heap_tmp = (char *)malloc((size_t)length);
    if (!s->heap_tmp) {
        *buffer = NULL;
        return false;
    }
    *buffer = s->heap_tmp;
    return true;
}

static int parcel_read_str_fixed(const AParcel *p, char *dst, size_t cap) {
    struct str_fixed_out s = { dst, cap, NULL };
    binder_status_t st = g_bnd.readString(p, &s, alloc_fixed_str);
    if (s.heap_tmp) {
        size_t copy_n = cap > 0 ? cap - 1 : 0;
        if (copy_n > 0) memcpy(dst, s.heap_tmp, copy_n);
        if (cap > 0) dst[cap - 1] = '\0';
        free(s.heap_tmp);
    }
    if (cap > 0) dst[cap - 1] = '\0';
    return st;
}

static int parcel_begin_write(AParcel *p, int32_t *pos0) {
    *pos0 = g_bnd.getDataPosition(p);
    return g_bnd.writeInt32(p, 0);
}

static int parcel_end_write(AParcel *p, int32_t pos0) {
    int32_t pos1 = g_bnd.getDataPosition(p);
    binder_status_t rc = g_bnd.setDataPosition(p, pos0);
    if (rc != 0) return rc;
    rc = g_bnd.writeInt32(p, pos1 - pos0);
    if (rc != 0) return rc;
    return g_bnd.setDataPosition(p, pos1);
}

static int parcel_begin_read(const AParcel *p, int32_t *pos0, int32_t *psz) {
    *pos0 = g_bnd.getDataPosition(p);
    *psz = 0;
    binder_status_t rc = g_bnd.readInt32(p, psz);
    if (rc != 0) return rc;
    if (*psz < 4 || *pos0 > (INT32_MAX - *psz)) return KM3_ERR_INVALID_ARG;
    return 0;
}

static bool parcel_has_more(const AParcel *p, int32_t pos0, int32_t psz) {
    return (g_bnd.getDataPosition(p) - pos0) < psz;
}

static int parcel_end_read(const AParcel *p, int32_t pos0, int32_t psz) {
    return g_bnd.setDataPosition(p, pos0 + psz);
}

/* Exact KeyMint V3 Tag allowlist & union_tag mapping verified against Sidecar
 * lib_android_keymaster_keymint_utils.so (aidlKeyParams2Km @ 0x5184..0x5460) and
 * android.hardware.security.keymint@3.0-service.mitee (0x155e0 -> -38 INVALID_ARGUMENT).
 * Rejects/strips any OpenHarmony HksTag (e.g. 0x20000002, 0x50000009, 0x50000008,
 * 0x400003e9, 0x1000013d, 0x2000013c, 0x50002719, 0x20002718, 0x50002711, etc.)
 * whose TagType bits or enum ID would be mapped to KM_TAG_INVALID (0) by aidlKeyParams2Km. */
bool km3_is_valid_tag(uint32_t tag) {
    switch (tag) {
    /* ENUM (0x10000000) */
    case KM3_TAG_ALGORITHM:              /* 0x10000002 */
    case KM3_TAG_EC_CURVE:               /* 0x1000000a */
    case 0x10000130u:                    /* HARDWARE_TYPE */
    case KM3_TAG_USER_AUTH_TYPE:         /* 0x100001f8 */
    case 0x100002bcu:                    /* KEY_BLOB_USAGE_REQUIREMENTS */
    case KM3_TAG_ORIGIN:                 /* 0x100002be */
    /* ENUM_REP (0x20000000) — note: 0x20000002 & 0x20000003 do NOT exist in KeyMint! */
    case KM3_TAG_PURPOSE:                /* 0x20000001 */
    case KM3_TAG_BLOCK_MODE:             /* 0x20000004 */
    case KM3_TAG_DIGEST:                 /* 0x20000005 */
    case KM3_TAG_PADDING:                /* 0x20000006 */
    case KM3_TAG_RSA_OAEP_MGF_DIGEST:    /* 0x200000cb (203; 0x200000ca hits kmutils.so:0x5534 LOG(FATAL)) */
    /* UINT (0x30000000) */
    case KM3_TAG_KEY_SIZE:               /* 0x30000003 */
    case KM3_TAG_MIN_MAC_LENGTH:         /* 0x30000008 */
    case 0x30000193u:                    /* MIN_SECONDS_BETWEEN_OPS */
    case 0x30000194u:                    /* MAX_USES_PER_BOOT */
    case 0x30000195u:                    /* USAGE_COUNT_LIMIT */
    case KM3_TAG_USER_ID:                /* 0x300001f5 */
    case KM3_TAG_AUTH_TIMEOUT:           /* 0x300001f9 */
    case 0x300002bfu:                    /* OS_VERSION */
    case 0x300002c0u:                    /* OS_PATCHLEVEL */
    case 0x300002ceu:                    /* VENDOR_PATCHLEVEL */
    case 0x300002cfu:                    /* BOOT_PATCHLEVEL */
    case KM3_TAG_MAC_LENGTH:             /* 0x300003eb */
    /* ULONG (0x50000000) — note: 0x50000008/09/2711/2719 are OHOS BYTES, NOT KM3 ULONG! */
    case KM3_TAG_RSA_PUBLIC_EXPONENT:    /* 0x500000c8 */
    /* DATE (0x60000000) */
    case KM3_TAG_ACTIVE_DATETIME:             /* 0x60000190 */
    case KM3_TAG_ORIGINATION_EXPIRE_DATETIME: /* 0x60000191 */
    case KM3_TAG_USAGE_EXPIRE_DATETIME:       /* 0x60000192 */
    case KM3_TAG_CREATION_DATETIME:           /* 0x600002bd */
    case KM3_TAG_CERTIFICATE_NOT_BEFORE:      /* 0x600003f0 */
    case KM3_TAG_CERTIFICATE_NOT_AFTER:       /* 0x600003f1 */
    /* BOOL (0x70000000) */
    case KM3_TAG_CALLER_NONCE:           /* 0x70000007 */
    case 0x700000cbu:                    /* INCLUDE_UNIQUE_ID */
    /* Note: 0x7000012f (ROLLBACK_RESISTANCE) intentionally excluded: hits km3:0x101c0 LOG(FATAL) */
    case 0x70000131u:                    /* EARLY_BOOT_ONLY */
    case KM3_TAG_NO_AUTH_REQUIRED:       /* 0x700001f7 */
    case 0x700001fau:                    /* ALLOW_WHILE_ON_BODY */
    case 0x700001fbu:                    /* TRUSTED_USER_PRESENCE_REQUIRED */
    case 0x700001fcu:                    /* TRUSTED_CONFIRMATION_REQUIRED */
    case 0x700001fdu:                    /* UNLOCKED_DEVICE_REQUIRED */
    case 0x700002d0u:                    /* DEVICE_UNIQUE_ATTESTATION */
    case KM3_TAG_STORAGE_KEY:            /* 0x700002d2 */
    case 0x700003ecu:                    /* RESET_SINCE_ID_ROTATION */
    /* BIGNUM (0x80000000) */
    case KM3_TAG_CERTIFICATE_SERIAL:     /* 0x800003ee */
    /* BYTES (0x90000000) */
    case 0x90000259u:                    /* APPLICATION_ID */
    case 0x900002bcu:                    /* APPLICATION_DATA */
    case 0x900002c3u:                    /* UNIQUE_ID */
    case KM3_TAG_ATTESTATION_CHALLENGE:       /* 0x900002c4 */
    case KM3_TAG_ATTESTATION_APPLICATION_ID:  /* 0x900002c5 */
    case 0x900002c6u:                    /* ATTESTATION_ID_BRAND */
    case 0x900002c7u:                    /* ATTESTATION_ID_DEVICE */
    case 0x900002c8u:                    /* ATTESTATION_ID_PRODUCT */
    case 0x900002c9u:                    /* ATTESTATION_ID_SERIAL */
    case 0x900002cau:                    /* ATTESTATION_ID_IMEI */
    case 0x900002cbu:                    /* ATTESTATION_ID_MEID */
    case 0x900002ccu:                    /* ATTESTATION_ID_MANUFACTURER */
    case 0x900002cdu:                    /* ATTESTATION_ID_MODEL */
    case 0x900003e8u:                    /* ASSOCIATED_DATA */
    case KM3_TAG_NONCE:                  /* 0x900003e9 */
    case KM3_TAG_CERTIFICATE_SUBJECT:    /* 0x900003ef */
    /* ULONG_REP (0xa0000000) */
    case KM3_TAG_USER_SECURE_ID:         /* 0xa00001f6 */
        return true;
    default:
        return false;
    }
}

static bool km3_is_valid_param_entry(const struct km3_key_param *kp) {
    if (!kp || !km3_is_valid_tag(kp->tag)) return false;
    uint32_t ttype = kp->tag & 0xF0000000u;
    if ((ttype == 0x80000000u || ttype == 0x90000000u) && kp->blob_len > 0u && !kp->blob) {
        return false;
    }
    /* Guard enum value ranges that aidlKeyParams2Km checks strictly */
    if (kp->tag == KM3_TAG_PURPOSE) {
        if (kp->i32 < 0 || (kp->i32 > 3 && kp->i32 != 5 && kp->i32 != 7)) return false;
    } else if (kp->tag == KM3_TAG_BLOCK_MODE) {
        if (kp->i32 != KM3_MODE_ECB && kp->i32 != KM3_MODE_CBC &&
            kp->i32 != KM3_MODE_CTR && kp->i32 != KM3_MODE_GCM) return false;
    } else if (kp->tag == KM3_TAG_DIGEST || kp->tag == KM3_TAG_RSA_OAEP_MGF_DIGEST) {
        if (kp->i32 < 0 || kp->i32 > 6) return false;
    } else if (kp->tag == KM3_TAG_PADDING) {
        /* Note: OHOS HKS_PADDING_NONE is 0 (invalid in KM3 where PAD_NONE is 1) */
        if (kp->i32 != KM3_PAD_NONE && kp->i32 != KM3_PAD_RSA_OAEP &&
            kp->i32 != KM3_PAD_RSA_PSS && kp->i32 != KM3_PAD_RSA_PKCS1_ENCRYPT &&
            kp->i32 != KM3_PAD_RSA_PKCS1_SIGN && kp->i32 != KM3_PAD_PKCS7) return false;
    }
    return true;
}

uint32_t km3_sanitize_params(const struct km3_key_param *in_params, uint32_t in_count,
                             struct km3_key_param *out_params, uint32_t out_cap,
                             uint32_t *out_dropped) {
    uint32_t kept = 0u, dropped = 0u;
    if (!in_params || in_count == 0u) {
        if (out_dropped) *out_dropped = 0u;
        return 0u;
    }
    for (uint32_t i = 0u; i < in_count; ++i) {
        if (km3_is_valid_param_entry(&in_params[i])) {
            if (out_params && kept < out_cap) {
                out_params[kept] = in_params[i];
            }
            if (!out_params || kept < out_cap) {
                kept++;
            } else {
                dropped++;
            }
        } else {
            dropped++;
        }
    }
    if (out_dropped) *out_dropped = dropped;
    return kept;
}

/* Exact union_tag mapping verified from lib_android_keymaster_keymint_utils.so kmParam2Aidl */
static int keymint_union_tag_for(uint32_t tag) {
    if (!km3_is_valid_tag(tag)) return -1;
    switch (tag) {
    case KM3_TAG_ALGORITHM:
        return 1;
    case KM3_TAG_BLOCK_MODE:
        return 2;
    case KM3_TAG_PADDING:
        return 3;
    case KM3_TAG_DIGEST:
    case KM3_TAG_RSA_OAEP_MGF_DIGEST:
        return 4;
    case KM3_TAG_EC_CURVE:
        return 5;
    case KM3_TAG_ORIGIN:
    case 0x100002bcu:
        return 6;
    case KM3_TAG_PURPOSE:
        return 7;
    case KM3_TAG_USER_AUTH_TYPE:
        return 8;
    default:
        break;
    }
    uint32_t top = (tag >> 28) & 0xfu;
    switch (top) {
    case 1u:
    case 2u:
        return 9;  /* securityLevel or generic enum */
    case 3u:
    case 4u:
        return 11; /* integer */
    case 5u:
    case 10u:
        return 12; /* longInteger */
    case 6u:
        return 13; /* dateTime */
    case 7u:
        return 10; /* boolValue */
    case 8u:
    case 9u:
        return 14; /* blob */
    default:
        return -1;
    }
}

static int write_key_param_array(AParcel *p, const struct km3_key_param *params, uint32_t count) {
    uint32_t valid_cnt = 0u;
    for (uint32_t i = 0; i < count; i++) {
        if (params && km3_is_valid_param_entry(&params[i]) && keymint_union_tag_for(params[i].tag) >= 0) {
            valid_cnt++;
        }
    }
    if (g_bnd.writeInt32(p, (int32_t)valid_cnt) != 0) return KM3_ERR_INVALID_ARG;
    for (uint32_t i = 0; i < count; i++) {
        const struct km3_key_param *kp = &params[i];
        if (!km3_is_valid_param_entry(kp)) continue;
        int utag = keymint_union_tag_for(kp->tag);
        if (utag < 0) continue;

        /* AIDL std::vector<Parcelable> element starts with int32 non_null = 1 */
        if (g_bnd.writeInt32(p, 1) != 0) return KM3_ERR_INVALID_ARG;
        int32_t kp_pos0 = 0;
        if (parcel_begin_write(p, &kp_pos0) != 0) return KM3_ERR_INVALID_ARG;
        if (g_bnd.writeInt32(p, (int32_t)kp->tag) != 0) return KM3_ERR_INVALID_ARG;
        if (g_bnd.writeInt32(p, 1) != 0) return KM3_ERR_INVALID_ARG; /* KeyParameterValue non-null */
        if (g_bnd.writeInt32(p, (int32_t)utag) != 0) return KM3_ERR_INVALID_ARG;

        binder_status_t rc = 0;
        if (utag == 10) {
            rc = g_bnd.writeBool(p, kp->i32 != 0);
        } else if (utag == 12 || utag == 13) {
            rc = g_bnd.writeInt64(p, kp->i64);
        } else if (utag == 14) {
            const int8_t *ptr = kp->blob ? (const int8_t *)kp->blob : (const int8_t *)"";
            rc = g_bnd.writeByteArray(p, ptr, (int32_t)kp->blob_len);
        } else {
            rc = g_bnd.writeInt32(p, kp->i32);
        }
        if (rc != 0) return rc;
        if (parcel_end_write(p, kp_pos0) != 0) return KM3_ERR_INVALID_ARG;
    }
    return 0;
}

static int read_and_skip_key_param_array(const AParcel *p,
                                         uint8_t *out_nonce, uint32_t *out_nonce_len) {
    int32_t count = 0;
    if (g_bnd.readInt32(p, &count) != 0 || count < 0 || count > 4096) return KM3_ERR_INVALID_ARG;
    for (int32_t i = 0; i < count; i++) {
        int32_t nn = 0;
        if (g_bnd.readInt32(p, &nn) != 0) return KM3_ERR_INVALID_ARG;
        if (nn == 0) continue;

        int32_t pos0 = 0, psz = 0;
        if (parcel_begin_read(p, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;
        uint32_t tag = 0;
        if (parcel_has_more(p, pos0, psz)) {
            int32_t rtag = 0;
            if (g_bnd.readInt32(p, &rtag) != 0) return KM3_ERR_INVALID_ARG;
            tag = (uint32_t)rtag;
        }
        if (tag == KM3_TAG_NONCE && out_nonce && out_nonce_len && parcel_has_more(p, pos0, psz)) {
            int32_t vnn = 0, utag = -1;
            if (g_bnd.readInt32(p, &vnn) == 0 && vnn != 0 &&
                g_bnd.readInt32(p, &utag) == 0 && utag == 14) {
                struct byte_vec_out bv = { NULL, 0 };
                if (g_bnd.readByteArray(p, &bv, alloc_byte_vec) == 0 && bv.data) {
                    uint32_t n = (bv.len <= *out_nonce_len) ? bv.len : *out_nonce_len;
                    memcpy(out_nonce, bv.data, n);
                    *out_nonce_len = n;
                    free(bv.data);
                }
            }
        }
        (void)parcel_end_read(p, pos0, psz);
    }
    return 0;
}

static int write_auth_token(AParcel *p, const struct gk1_hw_auth_token *tok) {
    if (!tok) return g_bnd.writeInt32(p, 0);
    if (g_bnd.writeInt32(p, 1) != 0) return KM3_ERR_INVALID_ARG;
    int32_t pos0 = 0;
    if (parcel_begin_write(p, &pos0) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeInt64(p, tok->challenge) != 0 ||
        g_bnd.writeInt64(p, tok->user_id) != 0 ||
        g_bnd.writeInt64(p, tok->authenticator_id) != 0 ||
        g_bnd.writeInt32(p, tok->authenticator_type) != 0) {
        return KM3_ERR_INVALID_ARG;
    }
    if (g_bnd.writeInt32(p, 1) != 0) return KM3_ERR_INVALID_ARG; /* Timestamp non-null */
    int32_t ts_pos0 = 0;
    if (parcel_begin_write(p, &ts_pos0) != 0 ||
        g_bnd.writeInt64(p, tok->timestamp_ms) != 0 ||
        parcel_end_write(p, ts_pos0) != 0) {
        return KM3_ERR_INVALID_ARG;
    }
    if (g_bnd.writeByteArray(p, (const int8_t *)tok->mac, 32) != 0) return KM3_ERR_INVALID_ARG;
    return parcel_end_write(p, pos0);
}

static int read_auth_token(const AParcel *p, struct gk1_hw_auth_token *out) {
    memset(out, 0, sizeof(*out));
    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(p, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;

    if (parcel_has_more(p, pos0, psz) && g_bnd.readInt64(p, &out->challenge) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(p, pos0, psz) && g_bnd.readInt64(p, &out->user_id) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(p, pos0, psz) && g_bnd.readInt64(p, &out->authenticator_id) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(p, pos0, psz) && g_bnd.readInt32(p, &out->authenticator_type) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(p, pos0, psz)) {
        int32_t ts_nn = 0;
        if (g_bnd.readInt32(p, &ts_nn) != 0) return KM3_ERR_INVALID_ARG;
        if (ts_nn != 0) {
            int32_t tpos0 = 0, tsz = 0;
            if (parcel_begin_read(p, &tpos0, &tsz) != 0) return KM3_ERR_INVALID_ARG;
            if (parcel_has_more(p, tpos0, tsz)) {
                (void)g_bnd.readInt64(p, &out->timestamp_ms);
            }
            (void)parcel_end_read(p, tpos0, tsz);
        }
    }
    if (parcel_has_more(p, pos0, psz)) {
        struct byte_vec_out bv = { NULL, 0 };
        if (g_bnd.readByteArray(p, &bv, alloc_byte_vec) != 0) return KM3_ERR_INVALID_ARG;
        if (bv.data) {
            uint32_t n = (bv.len <= 32u) ? bv.len : 32u;
            memcpy(out->mac, bv.data, n);
            free(bv.data);
        }
    }
    return parcel_end_read(p, pos0, psz);
}

static int read_key_creation_result(const AParcel *p, struct km3_key_result *out) {
    memset(out, 0, sizeof(*out));
    int32_t nn = 0;
    if (g_bnd.readInt32(p, &nn) != 0 || nn == 0) return KM3_ERR_INVALID_ARG;

    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(p, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;

    if (parcel_has_more(p, pos0, psz)) {
        struct byte_vec_out kb = { NULL, 0 };
        if (g_bnd.readByteArray(p, &kb, alloc_byte_vec) != 0) goto fail;
        out->key_blob = kb.data;
        out->key_blob_len = kb.len;
    }

    if (parcel_has_more(p, pos0, psz)) {
        int32_t kc_cnt = 0;
        if (g_bnd.readInt32(p, &kc_cnt) != 0 || kc_cnt < 0 || kc_cnt > 128) goto fail;
        out->characteristic_count = kc_cnt;
        for (int32_t i = 0; i < kc_cnt; i++) {
            int32_t enn = 0;
            if (g_bnd.readInt32(p, &enn) != 0) goto fail;
            if (enn == 0) continue;
            int32_t cpos0 = 0, csz = 0;
            if (parcel_begin_read(p, &cpos0, &csz) != 0) goto fail;
            if (parcel_has_more(p, cpos0, csz)) {
                int32_t slev = 0;
                if (g_bnd.readInt32(p, &slev) != 0) goto fail;
                if (slev > out->highest_sec_level) out->highest_sec_level = slev;
            }
            if (parcel_has_more(p, cpos0, csz)) {
                if (read_and_skip_key_param_array(p, NULL, NULL) != 0) goto fail;
            }
            (void)parcel_end_read(p, cpos0, csz);
        }
    }

    if (parcel_has_more(p, pos0, psz)) {
        int32_t cert_cnt = 0;
        if (g_bnd.readInt32(p, &cert_cnt) != 0 || cert_cnt < 0 || cert_cnt > 32) goto fail;
        if (cert_cnt > 0) {
            out->certs = (struct km3_cert *)calloc((size_t)cert_cnt, sizeof(struct km3_cert));
            if (!out->certs) goto fail;
            out->cert_count = (uint32_t)cert_cnt;
            for (int32_t i = 0; i < cert_cnt; i++) {
                int32_t cnn = 0;
                if (g_bnd.readInt32(p, &cnn) != 0) goto fail;
                if (cnn == 0) continue;
                int32_t xpos0 = 0, xsz = 0;
                if (parcel_begin_read(p, &xpos0, &xsz) != 0) goto fail;
                if (parcel_has_more(p, xpos0, xsz)) {
                    struct byte_vec_out cb = { NULL, 0 };
                    if (g_bnd.readByteArray(p, &cb, alloc_byte_vec) != 0) goto fail;
                    out->certs[i].der = cb.data;
                    out->certs[i].der_len = cb.len;
                }
                (void)parcel_end_read(p, xpos0, xsz);
            }
        }
    }

    (void)parcel_end_read(p, pos0, psz);
    return 0;

fail:
    km3_free_key_result(out);
    return KM3_ERR_INVALID_ARG;
}

static int32_t extract_status_rc_ex(const AParcel *out, bool *out_is_sse) {
    if (out_is_sse) *out_is_sse = false;
    AStatus *st = NULL;
    binder_status_t rrc = g_bnd.readStatusHeader(out, &st);
    if (rrc != 0 || !st) return (rrc < 0) ? rrc : KM3_ERR_INVALID_ARG;
    if (g_bnd.statusIsOk(st)) {
        g_bnd.statusDelete(st);
        return 0;
    }
    int32_t ex = g_bnd.statusGetExceptionCode(st);
    int32_t sse = g_bnd.statusGetServiceSpecificError(st);
    int32_t bst = g_bnd.statusGetStatus(st);
    g_bnd.statusDelete(st);
    if (ex == BND_EX_SERVICE_SPECIFIC && sse != 0) {
        if (out_is_sse) *out_is_sse = true;
        return sse;
    }
    if (bst != 0) return bst;
    return (ex < 0) ? ex : KM3_ERR_OFFLINE;
}

typedef int (*txn_fill_fn)(AParcel *in, void *ctx);
typedef int (*txn_parse_fn)(const AParcel *out, void *ctx);

static bool is_transport_dead_rc(int32_t rc) {
    return (rc == -EPIPE || rc == -ENODEV || rc == -ECONNRESET ||
            rc == -32 || rc == -129 || rc == KM3_ERR_OFFLINE);
}

static int32_t exec_binder_txn_ex(AIBinder *binder, AIBinder **cache_slot,
                                  transaction_code_t code, bool sensitive,
                                  txn_fill_fn fill, void *fill_ctx,
                                  txn_parse_fn parse, void *parse_ctx,
                                  bool *out_is_sse) {
    if (out_is_sse) *out_is_sse = false;
    if (!binder) return KM3_ERR_OFFLINE;
    if (g_bnd.isAlive && !g_bnd.isAlive(binder)) {
        invalidate_cache(cache_slot, binder);
        return KM3_ERR_OFFLINE;
    }
    AParcel *in = NULL;
    AParcel *out = NULL;
    binder_status_t st = g_bnd.prepareTransaction(binder, &in);
    if (st != 0 || !in) {
        if (is_transport_dead_rc(st) || (g_bnd.isAlive && !g_bnd.isAlive(binder))) {
            invalidate_cache(cache_slot, binder);
        }
        return (st < 0) ? st : KM3_ERR_OFFLINE;
    }
    if (sensitive && g_bnd.markSensitive) {
        (void)g_bnd.markSensitive(in);
    }
    if (fill) {
        int frc = fill(in, fill_ctx);
        if (frc != 0) {
            g_bnd.parcelDelete(in);
            return frc;
        }
    }
    st = g_bnd.transact(binder, code, &in, &out, sensitive ? BND_FLAG_CLEAR_BUF : 0u);
    in = NULL; /* AIBinder_transact takes ownership of in */
    if (st != 0 || !out) {
        if (out) g_bnd.parcelDelete(out);
        if (is_transport_dead_rc(st) || (g_bnd.isAlive && !g_bnd.isAlive(binder))) {
            invalidate_cache(cache_slot, binder);
        }
        return (st < 0) ? st : KM3_ERR_OFFLINE;
    }
    bool local_sse = false;
    int32_t rc = extract_status_rc_ex(out, &local_sse);
    if (out_is_sse) *out_is_sse = local_sse;
    if (rc != 0 && !local_sse && (is_transport_dead_rc(rc) || (g_bnd.isAlive && !g_bnd.isAlive(binder)))) {
        invalidate_cache(cache_slot, binder);
    }
    if (rc == 0 && parse) {
        int prc = parse(out, parse_ctx);
        if (prc != 0) rc = prc;
    }
    g_bnd.parcelDelete(out);
    return rc;
}

static int32_t exec_binder_txn(AIBinder *binder, AIBinder **cache_slot,
                               transaction_code_t code, bool sensitive,
                               txn_fill_fn fill, void *fill_ctx,
                               txn_parse_fn parse, void *parse_ctx) {
    return exec_binder_txn_ex(binder, cache_slot, code, sensitive,
                              fill, fill_ctx, parse, parse_ctx, NULL);
}

/* baseline-P1: Auto-reacquire Binder handle once on transport/dead-object drop (-EPIPE/-32/-129/-ENODEV) */
static int32_t exec_svc_txn_retry(bool is_gk, transaction_code_t code, bool sensitive,
                                  txn_fill_fn fill, void *fill_ctx,
                                  txn_parse_fn parse, void *parse_ctx,
                                  bool *out_is_sse) {
    AIBinder **slot = is_gk ? &g_gk1_binder : &g_km3_binder;
    int32_t rc = KM3_ERR_OFFLINE;
    for (int attempt = 0; attempt < 2; ++attempt) {
        AIBinder *b = is_gk ? acquire_gk1() : acquire_km3_dev();
        if (!b) return KM3_ERR_OFFLINE;
        bool local_sse = false;
        rc = exec_binder_txn_ex(b, slot, code, sensitive, fill, fill_ctx, parse, parse_ctx, &local_sse);
        if (out_is_sse) *out_is_sse = local_sse;
        g_bnd.decStrong(b);
        if (rc == 0 || local_sse || !is_transport_dead_rc(rc)) {
            return rc;
        }
        invalidate_cache(slot, b);
        if (attempt == 0) {
#ifndef DIJUN_HOST_TEST_BUILD
            usleep(25000);
#endif
        }
    }
    return rc;
}

/* ---- KeyMint Device V3 APIs ---- */

static int parse_hw_info(const AParcel *out, void *ctx) {
    struct km3_hw_info *info = (struct km3_hw_info *)ctx;
    memset(info, 0, sizeof(*info));
    int32_t nn = 0;
    if (g_bnd.readInt32(out, &nn) != 0 || nn == 0) return KM3_ERR_INVALID_ARG;
    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(out, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;

    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &info->version_number) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &info->security_level) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && parcel_read_str_fixed(out, info->keymint_name, sizeof(info->keymint_name)) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && parcel_read_str_fixed(out, info->keymint_author, sizeof(info->keymint_author)) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readBool(out, &info->timestamp_token_required) != 0) return KM3_ERR_INVALID_ARG;
    (void)parcel_end_read(out, pos0, psz);
    return 0;
}

int32_t km3_get_hardware_info(struct km3_hw_info *out) {
    if (!out) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_get_hardware_info) return g_mock.km3_get_hardware_info(out);
#endif
    return exec_svc_txn_retry(false, KM3_TX_GET_HARDWARE_INFO, false,
                              NULL, NULL, parse_hw_info, out, NULL);
}

struct gen_key_args {
    const struct km3_key_param *params;
    uint32_t param_count;
    const uint8_t *attest_key_blob;
    uint32_t attest_key_blob_len;
    const struct km3_key_param *attest_params;
    uint32_t attest_param_count;
    const uint8_t *issuer_subject;
    uint32_t issuer_subject_len;
};

static int fill_attestation_key(AParcel *in, const struct gen_key_args *a) {
    if (!a->attest_key_blob || a->attest_key_blob_len == 0) {
        return g_bnd.writeInt32(in, 0);
    }
    if (g_bnd.writeInt32(in, 1) != 0) return KM3_ERR_INVALID_ARG;
    int32_t apos0 = 0;
    if (parcel_begin_write(in, &apos0) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeByteArray(in, (const int8_t *)a->attest_key_blob, (int32_t)a->attest_key_blob_len) != 0)
        return KM3_ERR_INVALID_ARG;
    if (write_key_param_array(in, a->attest_params, a->attest_param_count) != 0)
        return KM3_ERR_INVALID_ARG;
    const int8_t *iss = a->issuer_subject ? (const int8_t *)a->issuer_subject : (const int8_t *)"";
    if (g_bnd.writeByteArray(in, iss, (int32_t)a->issuer_subject_len) != 0)
        return KM3_ERR_INVALID_ARG;
    return parcel_end_write(in, apos0);
}

static int fill_generate_key(AParcel *in, void *ctx) {
    const struct gen_key_args *a = (const struct gen_key_args *)ctx;
    if (write_key_param_array(in, a->params, a->param_count) != 0) return KM3_ERR_INVALID_ARG;
    return fill_attestation_key(in, a);
}

static int parse_key_creation_cb(const AParcel *out, void *ctx) {
    return read_key_creation_result(out, (struct km3_key_result *)ctx);
}

int32_t km3_generate_key(const struct km3_key_param *params, uint32_t param_count,
                         const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                         const struct km3_key_param *attest_params, uint32_t attest_param_count,
                         const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                         struct km3_key_result *out) {
    if (!out) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_generate_key) {
        return g_mock.km3_generate_key(params, param_count, attest_key_blob, attest_key_blob_len,
                                       attest_params, attest_param_count, issuer_subject, issuer_subject_len, out);
    }
#endif
    struct gen_key_args args = {
        params, param_count, attest_key_blob, attest_key_blob_len,
        attest_params, attest_param_count, issuer_subject, issuer_subject_len
    };
    return exec_svc_txn_retry(false, KM3_TX_GENERATE_KEY, true,
                              fill_generate_key, &args, parse_key_creation_cb, out, NULL);
}

struct import_key_args {
    const struct km3_key_param *params;
    uint32_t param_count;
    int32_t key_format;
    const uint8_t *key_data;
    uint32_t key_data_len;
};

static int fill_import_key(AParcel *in, void *ctx) {
    const struct import_key_args *a = (const struct import_key_args *)ctx;
    if (write_key_param_array(in, a->params, a->param_count) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeInt32(in, a->key_format) != 0) return KM3_ERR_INVALID_ARG;
    const int8_t *kd = a->key_data ? (const int8_t *)a->key_data : (const int8_t *)"";
    if (g_bnd.writeByteArray(in, kd, (int32_t)a->key_data_len) != 0) return KM3_ERR_INVALID_ARG;
    return g_bnd.writeInt32(in, 0); /* optional AttestationKey = null */
}

int32_t km3_import_key(const struct km3_key_param *params, uint32_t param_count,
                       int32_t key_format, const uint8_t *key_data, uint32_t key_data_len,
                       struct km3_key_result *out) {
    if (!out || (!key_data && key_data_len > 0)) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_import_key) {
        return g_mock.km3_import_key(params, param_count, key_format, key_data, key_data_len, out);
    }
#endif
    struct import_key_args args = { params, param_count, key_format, key_data, key_data_len };
    return exec_svc_txn_retry(false, KM3_TX_IMPORT_KEY, true,
                              fill_import_key, &args, parse_key_creation_cb, out, NULL);
}

struct upgrade_key_args {
    const uint8_t *key_blob;
    uint32_t key_blob_len;
    const struct km3_key_param *params;
    uint32_t param_count;
};

static int fill_upgrade_key(AParcel *in, void *ctx) {
    const struct upgrade_key_args *a = (const struct upgrade_key_args *)ctx;
    if (g_bnd.writeByteArray(in, (const int8_t *)a->key_blob, (int32_t)a->key_blob_len) != 0)
        return KM3_ERR_INVALID_ARG;
    return write_key_param_array(in, a->params, a->param_count);
}

static int parse_byte_vec_cb(const AParcel *out, void *ctx) {
    struct byte_vec_out *bv = (struct byte_vec_out *)ctx;
    return g_bnd.readByteArray(out, bv, alloc_byte_vec);
}

int32_t km3_upgrade_key(const uint8_t *key_blob, uint32_t key_blob_len,
                        const struct km3_key_param *upgrade_params, uint32_t param_count,
                        uint8_t **out_new_blob, uint32_t *out_new_len) {
    if (!key_blob || key_blob_len == 0 || !out_new_blob || !out_new_len) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_upgrade_key) {
        return g_mock.km3_upgrade_key(key_blob, key_blob_len, upgrade_params, param_count, out_new_blob, out_new_len);
    }
#endif
    struct upgrade_key_args args = { key_blob, key_blob_len, upgrade_params, param_count };
    struct byte_vec_out bv = { NULL, 0 };
    int32_t rc = exec_svc_txn_retry(false, KM3_TX_UPGRADE_KEY, true,
                                    fill_upgrade_key, &args, parse_byte_vec_cb, &bv, NULL);
    if (rc == 0) {
        *out_new_blob = bv.data;
        *out_new_len = bv.len;
    } else {
        free(bv.data);
    }
    return rc;
}

struct blob_only_arg {
    const uint8_t *data;
    uint32_t len;
};

static int fill_blob_only(AParcel *in, void *ctx) {
    const struct blob_only_arg *a = (const struct blob_only_arg *)ctx;
    return g_bnd.writeByteArray(in, (const int8_t *)a->data, (int32_t)a->len);
}

int32_t km3_delete_key(const uint8_t *key_blob, uint32_t key_blob_len) {
    if (!key_blob || key_blob_len == 0) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_delete_key) return g_mock.km3_delete_key(key_blob, key_blob_len);
#endif
    struct blob_only_arg arg = { key_blob, key_blob_len };
    return exec_svc_txn_retry(false, KM3_TX_DELETE_KEY, false,
                              fill_blob_only, &arg, NULL, NULL, NULL);
}

int32_t km3_convert_storage_key_to_ephemeral(const uint8_t *storage_blob, uint32_t storage_blob_len,
                                             uint8_t **out_ephemeral, uint32_t *out_ephemeral_len) {
    if (!storage_blob || storage_blob_len == 0 || !out_ephemeral || !out_ephemeral_len) {
        return KM3_ERR_INVALID_ARG;
    }
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_convert_storage_key_to_ephemeral) {
        return g_mock.km3_convert_storage_key_to_ephemeral(storage_blob, storage_blob_len, out_ephemeral, out_ephemeral_len);
    }
#endif
    *out_ephemeral = NULL;
    *out_ephemeral_len = 0;
    struct blob_only_arg arg = { storage_blob, storage_blob_len };
    struct byte_vec_out bv = { NULL, 0 };
    int32_t rc = exec_svc_txn_retry(false, KM3_TX_CONVERT_STORAGE_KEY_TO_EPHEMERAL, true,
                                    fill_blob_only, &arg, parse_byte_vec_cb, &bv, NULL);
    if (rc == 0) {
        *out_ephemeral = bv.data;
        *out_ephemeral_len = bv.len;
    } else {
        free(bv.data);
    }
    return rc;
}

struct begin_args {
    int32_t purpose;
    const uint8_t *key_blob;
    uint32_t key_blob_len;
    const struct km3_key_param *params;
    uint32_t param_count;
    const struct gk1_hw_auth_token *auth_token;
};

struct begin_out {
    km3_op_t *op;
    int64_t challenge;
    uint8_t *out_nonce;
    uint32_t *out_nonce_len;
};

static int fill_begin(AParcel *in, void *ctx) {
    const struct begin_args *a = (const struct begin_args *)ctx;
    if (g_bnd.writeInt32(in, a->purpose) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeByteArray(in, (const int8_t *)a->key_blob, (int32_t)a->key_blob_len) != 0)
        return KM3_ERR_INVALID_ARG;
    if (write_key_param_array(in, a->params, a->param_count) != 0) return KM3_ERR_INVALID_ARG;
    return write_auth_token(in, a->auth_token);
}

static int parse_begin_result(const AParcel *out, void *ctx) {
    struct begin_out *bo = (struct begin_out *)ctx;
    int32_t nn = 0;
    if (g_bnd.readInt32(out, &nn) != 0 || nn == 0) return KM3_ERR_INVALID_ARG;
    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(out, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;

    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt64(out, &bo->challenge) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) &&
        read_and_skip_key_param_array(out, bo->out_nonce, bo->out_nonce_len) != 0) {
        return KM3_ERR_INVALID_ARG;
    }
    AIBinder *op_binder = NULL;
    if (parcel_has_more(out, pos0, psz)) {
        if (g_bnd.readStrongBinder(out, &op_binder) != 0 || !op_binder) return KM3_ERR_INVALID_ARG;
        if (!g_bnd.associateClass(op_binder, g_cls_km3_op)) {
            g_bnd.decStrong(op_binder);
            return KM3_ERR_INVALID_ARG;
        }
    }
    (void)parcel_end_read(out, pos0, psz);
    if (!op_binder) return KM3_ERR_INVALID_ARG;
    km3_op_t *op = (km3_op_t *)calloc(1, sizeof(km3_op_t));
    if (!op) {
        g_bnd.decStrong(op_binder);
        return -ENOMEM;
    }
    op->binder = op_binder;
    bo->op = op;
    return 0;
}

int32_t km3_begin(int32_t purpose, const uint8_t *key_blob, uint32_t key_blob_len,
                  const struct km3_key_param *params, uint32_t param_count,
                  const struct gk1_hw_auth_token *auth_token,
                  km3_op_t **out_op, int64_t *out_challenge,
                  uint8_t *out_nonce, uint32_t *out_nonce_len) {
    if (!key_blob || key_blob_len == 0 || !out_op) return KM3_ERR_INVALID_ARG;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_begin) {
        return g_mock.km3_begin(purpose, key_blob, key_blob_len, params, param_count,
                                auth_token, out_op, out_challenge, out_nonce, out_nonce_len);
    }
#endif
    *out_op = NULL;
    uint32_t nonce_cap = (out_nonce && out_nonce_len) ? *out_nonce_len : 0;
    if (out_nonce_len) *out_nonce_len = 0;

    struct begin_args args = { purpose, key_blob, key_blob_len, params, param_count, auth_token };
    uint32_t tmp_nonce_len = nonce_cap;
    struct begin_out bo = { NULL, 0, out_nonce, out_nonce ? &tmp_nonce_len : NULL };
    int32_t rc = exec_svc_txn_retry(false, KM3_TX_BEGIN, true,
                                    fill_begin, &args, parse_begin_result, &bo, NULL);
    if (rc == 0) {
        *out_op = bo.op;
        if (out_challenge) *out_challenge = bo.challenge;
        if (out_nonce_len && bo.out_nonce_len) *out_nonce_len = tmp_nonce_len;
    }
    return rc;
}

/* ---- KeyMint Operation V3 APIs ---- */

struct op_update_args {
    const uint8_t *input;
    uint32_t input_len;
    const struct gk1_hw_auth_token *auth_token;
};

static int fill_op_update(AParcel *in, void *ctx) {
    const struct op_update_args *a = (const struct op_update_args *)ctx;
    const int8_t *ptr = a->input ? (const int8_t *)a->input : (const int8_t *)"";
    if (g_bnd.writeByteArray(in, ptr, (int32_t)a->input_len) != 0) return KM3_ERR_INVALID_ARG;
    if (write_auth_token(in, a->auth_token) != 0) return KM3_ERR_INVALID_ARG;
    return g_bnd.writeInt32(in, 0); /* optional TimeStampToken = null */
}

int32_t km3_op_update_aad(km3_op_t *op, const uint8_t *aad, uint32_t aad_len,
                          const struct gk1_hw_auth_token *auth_token) {
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_op_update_aad) return g_mock.km3_op_update_aad(op, aad, aad_len, auth_token);
#endif
    if (!op || !op->binder || op->finished_or_aborted) return KM3_ERR_INVALID_ARG;
    struct op_update_args args = { aad, aad_len, auth_token };
    return exec_binder_txn(op->binder, &g_km3_binder, KM3_OP_TX_UPDATE_AAD, true,
                           fill_op_update, &args, NULL, NULL);
}

int32_t km3_op_update(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                      const struct gk1_hw_auth_token *auth_token,
                      uint8_t **out_buf, uint32_t *out_len) {
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_op_update) return g_mock.km3_op_update(op, input, input_len, auth_token, out_buf, out_len);
#endif
    if (!op || !op->binder || op->finished_or_aborted) return KM3_ERR_INVALID_ARG;
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    struct op_update_args args = { input, input_len, auth_token };
    struct byte_vec_out bv = { NULL, 0 };
    int32_t rc = exec_binder_txn(op->binder, &g_km3_binder, KM3_OP_TX_UPDATE, true,
                                 fill_op_update, &args, parse_byte_vec_cb, &bv);
    if (rc == 0) {
        if (out_buf) *out_buf = bv.data; else free(bv.data);
        if (out_len) *out_len = bv.len;
    } else {
        free(bv.data);
    }
    return rc;
}

struct op_finish_args {
    const uint8_t *input;
    uint32_t input_len;
    const uint8_t *sig;
    uint32_t sig_len;
    const struct gk1_hw_auth_token *auth_token;
};

static int fill_op_finish(AParcel *in, void *ctx) {
    const struct op_finish_args *a = (const struct op_finish_args *)ctx;
    if (a->input) {
        if (g_bnd.writeByteArray(in, (const int8_t *)a->input, (int32_t)a->input_len) != 0)
            return KM3_ERR_INVALID_ARG;
    } else {
        if (g_bnd.writeByteArray(in, NULL, -1) != 0) return KM3_ERR_INVALID_ARG;
    }
    if (a->sig) {
        if (g_bnd.writeByteArray(in, (const int8_t *)a->sig, (int32_t)a->sig_len) != 0)
            return KM3_ERR_INVALID_ARG;
    } else {
        if (g_bnd.writeByteArray(in, NULL, -1) != 0) return KM3_ERR_INVALID_ARG;
    }
    if (write_auth_token(in, a->auth_token) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeInt32(in, 0) != 0) return KM3_ERR_INVALID_ARG; /* optional TimeStampToken */
    return g_bnd.writeByteArray(in, NULL, -1); /* optional confirmationToken */
}

int32_t km3_op_finish(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                      const uint8_t *signature, uint32_t signature_len,
                      const struct gk1_hw_auth_token *auth_token,
                      uint8_t **out_buf, uint32_t *out_len) {
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_op_finish) {
        return g_mock.km3_op_finish(op, input, input_len, signature, signature_len, auth_token, out_buf, out_len);
    }
#endif
    if (!op || !op->binder || op->finished_or_aborted) return KM3_ERR_INVALID_ARG;
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    struct op_finish_args args = { input, input_len, signature, signature_len, auth_token };
    struct byte_vec_out bv = { NULL, 0 };
    int32_t rc = exec_binder_txn(op->binder, &g_km3_binder, KM3_OP_TX_FINISH, true,
                                 fill_op_finish, &args, parse_byte_vec_cb, &bv);
    op->finished_or_aborted = true;
    g_bnd.decStrong(op->binder);
    op->binder = NULL;
    free(op);
    if (rc == 0) {
        if (out_buf) *out_buf = bv.data; else free(bv.data);
        if (out_len) *out_len = bv.len;
    } else {
        free(bv.data);
    }
    return rc;
}

int32_t km3_op_abort(km3_op_t *op) {
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.km3_op_abort) return g_mock.km3_op_abort(op);
#endif
    if (!op) return 0;
    int32_t rc = 0;
    if (op->binder && !op->finished_or_aborted) {
        rc = exec_binder_txn(op->binder, &g_km3_binder, KM3_OP_TX_ABORT, false,
                             NULL, NULL, NULL, NULL);
    }
    if (op->binder) {
        g_bnd.decStrong(op->binder);
        op->binder = NULL;
    }
    free(op);
    return rc;
}

/* ---- Gatekeeper V1 APIs ---- */

struct gk_enroll_args {
    int32_t uid;
    const uint8_t *cur_handle;
    uint32_t cur_handle_len;
    const uint8_t *cur_secret;
    uint32_t cur_secret_len;
    const uint8_t *new_secret;
    uint32_t new_secret_len;
};

static int fill_gk_enroll(AParcel *in, void *ctx) {
    const struct gk_enroll_args *a = (const struct gk_enroll_args *)ctx;
    if (g_bnd.writeInt32(in, a->uid) != 0) return KM3_ERR_INVALID_ARG;
    const int8_t *ch = a->cur_handle ? (const int8_t *)a->cur_handle : (const int8_t *)"";
    const int8_t *cs = a->cur_secret ? (const int8_t *)a->cur_secret : (const int8_t *)"";
    const int8_t *ns = a->new_secret ? (const int8_t *)a->new_secret : (const int8_t *)"";
    if (g_bnd.writeByteArray(in, ch, (int32_t)a->cur_handle_len) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeByteArray(in, cs, (int32_t)a->cur_secret_len) != 0) return KM3_ERR_INVALID_ARG;
    return g_bnd.writeByteArray(in, ns, (int32_t)a->new_secret_len);
}

static int parse_gk_enroll(const AParcel *out, void *ctx) {
    struct gk1_enroll_res *r = (struct gk1_enroll_res *)ctx;
    memset(r, 0, sizeof(*r));
    int32_t nn = 0;
    if (g_bnd.readInt32(out, &nn) != 0 || nn == 0) return KM3_ERR_INVALID_ARG;
    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(out, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &r->status_code) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &r->timeout_ms) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt64(out, &r->secure_user_id) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz)) {
        struct byte_vec_out bv = { NULL, 0 };
        if (g_bnd.readByteArray(out, &bv, alloc_byte_vec) != 0) return KM3_ERR_INVALID_ARG;
        r->handle = bv.data;
        r->handle_len = bv.len;
    }
    (void)parcel_end_read(out, pos0, psz);
    return 0;
}

int32_t gk1_enroll(int32_t uid, const uint8_t *cur_handle, uint32_t cur_handle_len,
                   const uint8_t *cur_secret, uint32_t cur_secret_len,
                   const uint8_t *new_secret, uint32_t new_secret_len,
                   struct gk1_enroll_res *out) {
    if (!out) return KM3_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.gk1_enroll) {
        return g_mock.gk1_enroll(uid, cur_handle, cur_handle_len, cur_secret, cur_secret_len, new_secret, new_secret_len, out);
    }
#endif
    struct gk_enroll_args args = {
        uid, cur_handle, cur_handle_len, cur_secret, cur_secret_len, new_secret, new_secret_len
    };
    bool is_sse = false;
    int32_t rc = exec_svc_txn_retry(true, GK1_TX_ENROLL, true,
                                    fill_gk_enroll, &args, parse_gk_enroll, out, &is_sse);
    if (rc < 0 && is_sse) {
        memset(out, 0, sizeof(*out));
        out->status_code = rc;
        return 0;
    }
    return rc;
}

struct gk_verify_args {
    int32_t uid;
    int64_t challenge;
    const uint8_t *enrolled_handle;
    uint32_t enrolled_handle_len;
    const uint8_t *provided_secret;
    uint32_t provided_secret_len;
};

static int fill_gk_verify(AParcel *in, void *ctx) {
    const struct gk_verify_args *a = (const struct gk_verify_args *)ctx;
    if (g_bnd.writeInt32(in, a->uid) != 0) return KM3_ERR_INVALID_ARG;
    if (g_bnd.writeInt64(in, a->challenge) != 0) return KM3_ERR_INVALID_ARG;
    const int8_t *eh = a->enrolled_handle ? (const int8_t *)a->enrolled_handle : (const int8_t *)"";
    const int8_t *ps = a->provided_secret ? (const int8_t *)a->provided_secret : (const int8_t *)"";
    if (g_bnd.writeByteArray(in, eh, (int32_t)a->enrolled_handle_len) != 0) return KM3_ERR_INVALID_ARG;
    return g_bnd.writeByteArray(in, ps, (int32_t)a->provided_secret_len);
}

static int parse_gk_verify(const AParcel *out, void *ctx) {
    struct gk1_verify_res *r = (struct gk1_verify_res *)ctx;
    memset(r, 0, sizeof(*r));
    int32_t nn = 0;
    if (g_bnd.readInt32(out, &nn) != 0 || nn == 0) return KM3_ERR_INVALID_ARG;
    int32_t pos0 = 0, psz = 0;
    if (parcel_begin_read(out, &pos0, &psz) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &r->status_code) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz) && g_bnd.readInt32(out, &r->timeout_ms) != 0) return KM3_ERR_INVALID_ARG;
    if (parcel_has_more(out, pos0, psz)) {
        int32_t hat_nn = 0;
        if (g_bnd.readInt32(out, &hat_nn) != 0) return KM3_ERR_INVALID_ARG;
        if (hat_nn != 0) {
            if (read_auth_token(out, &r->auth_token) != 0) return KM3_ERR_INVALID_ARG;
            r->has_auth_token = true;
        }
    }
    (void)parcel_end_read(out, pos0, psz);
    return 0;
}

int32_t gk1_verify(int32_t uid, int64_t challenge,
                   const uint8_t *enrolled_handle, uint32_t enrolled_handle_len,
                   const uint8_t *provided_secret, uint32_t provided_secret_len,
                   struct gk1_verify_res *out) {
    if (!out) return KM3_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.gk1_verify) {
        return g_mock.gk1_verify(uid, challenge, enrolled_handle, enrolled_handle_len, provided_secret, provided_secret_len, out);
    }
#endif
    struct gk_verify_args args = {
        uid, challenge, enrolled_handle, enrolled_handle_len, provided_secret, provided_secret_len
    };
    /* OS4 gatekeeper-service.mitee returns AStatus_fromServiceSpecificError(-1)
     * (IGatekeeper::ERROR_GENERAL_FAILURE via EX_SERVICE_SPECIFIC = -8) on PIN mismatch
     * rather than an OK AStatus with statusCode = -1. Normalize service-specific codes
     * into out->status_code so only genuine Binder/IPC failures return negative rc.
     */
    bool is_sse = false;
    int32_t rc = exec_svc_txn_retry(true, GK1_TX_VERIFY, true,
                                    fill_gk_verify, &args, parse_gk_verify, out, &is_sse);
    if (rc < 0 && is_sse) {
        memset(out, 0, sizeof(*out));
        out->status_code = rc;
        return 0;
    }
    return rc;
}

static int fill_uid_only(AParcel *in, void *ctx) {
    return g_bnd.writeInt32(in, *(const int32_t *)ctx);
}

int32_t gk1_delete_user(int32_t uid) {
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_has_mock && g_mock.gk1_delete_user) return g_mock.gk1_delete_user(uid);
#endif
    bool is_sse = false;
    int32_t rc = exec_svc_txn_retry(true, GK1_TX_DELETE_USER, false,
                                    fill_uid_only, &uid, NULL, NULL, &is_sse);
    if (rc < 0 && is_sse) {
        return 0;
    }
    return rc;
}

/* ---- Common free & auth token 69B packing ---- */

void km3_free_key_result(struct km3_key_result *res) {
    if (!res) return;
    if (res->key_blob) {
        memset(res->key_blob, 0, res->key_blob_len);
        free(res->key_blob);
    }
    if (res->certs) {
        for (uint32_t i = 0; i < res->cert_count; i++) {
            free(res->certs[i].der);
        }
        free(res->certs);
    }
    memset(res, 0, sizeof(*res));
}

void gk1_free_enroll_res(struct gk1_enroll_res *res) {
    if (!res) return;
    if (res->handle) {
        memset(res->handle, 0, res->handle_len);
        free(res->handle);
    }
    memset(res, 0, sizeof(*res));
}

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static void put_le32(uint8_t *dst, uint32_t v) {
    for (int i = 0; i < 4; i++) dst[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static uint64_t get_le64(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (8 * i);
    return v;
}

static uint32_t get_le32(const uint8_t *src) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= ((uint32_t)src[i]) << (8 * i);
    return v;
}

void km3_auth_token_serialize_69b(const struct gk1_hw_auth_token *tok, uint8_t out69[69]) {
    memset(out69, 0, 69);
    if (!tok) return;
    out69[0] = 0;
    put_le64(out69 + 1, (uint64_t)tok->challenge);
    put_le64(out69 + 9, (uint64_t)tok->user_id);
    put_le64(out69 + 17, (uint64_t)tok->authenticator_id);
    put_le32(out69 + 25, (uint32_t)tok->authenticator_type);
    put_le64(out69 + 29, (uint64_t)tok->timestamp_ms);
    memcpy(out69 + 37, tok->mac, 32);
}

int km3_auth_token_deserialize_69b(const uint8_t in69[69], struct gk1_hw_auth_token *out) {
    if (!in69 || !out) return KM3_ERR_INVALID_ARG;
    if (in69[0] != 0) return KM3_ERR_INVALID_ARG;
    out->challenge = (int64_t)get_le64(in69 + 1);
    out->user_id = (int64_t)get_le64(in69 + 9);
    out->authenticator_id = (int64_t)get_le64(in69 + 17);
    out->authenticator_type = (int32_t)get_le32(in69 + 25);
    out->timestamp_ms = (int64_t)get_le64(in69 + 29);
    memcpy(out->mac, in69 + 37, 32);
    return 0;
}
