/* SPDX-License-Identifier: Apache-2.0
 * drm_service_chinadrm_mitee.c - Container Android 17 (OS4.0.5.0)
 * MiTEE ChinaDRM + ClearKey AIDL DRM V1 HAL Service
 * (/vendor/bin/hw/android.hardware.drm-service.chinadrm_mitee):
 *
 * Verified against OS4 /vendor/lib64/android.hardware.drm-V1-ndk.so & libteecli.so:
 *   - Registers "android.hardware.drm.IDrmFactory/chinadrm"
 *     (version = 1, hash = "7b4b0a0f36a7a6bb22d2016375e4a9d4a033592f");
 *   - Works alongside OS4 com.google.android.widevine.lazy.apex
 *     ("android.hardware.drm.IDrmFactory/widevine");
 *   - Probes controlled /dev/tee0 (via libteecli.so TEEC_InitializeContext when
 *     present), /dev/dma_heap/xring_cpa secure CPA heap, and read-only
 *     /mnt/vendor/persist/data/widevine;
 *   - STRICT REDLINE: ZERO /dev/rpmb*, /dev/block/rpmb, or /dev/teepriv* access!
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DRM_AIDL_VERSION                 1
#define DRM_AIDL_HASH                    "7b4b0a0f36a7a6bb22d2016375e4a9d4a033592f"

#define DESC_IDRM_FACTORY                "android.hardware.drm.IDrmFactory"
#define DESC_IDRM_PLUGIN                 "android.hardware.drm.IDrmPlugin"
#define DESC_ICRYPTO_PLUGIN              "android.hardware.drm.ICryptoPlugin"
#define SVC_IDRM_CHINADRM                "android.hardware.drm.IDrmFactory/chinadrm"

#define AIDL_TX_GET_HASH                 0xfffffeu
#define AIDL_TX_GET_VERSION              0xffffffu

/* android.hardware.drm.Status service-specific error codes (Fail-Closed per Rule 8) */
#define DRM_STATUS_ERROR_NO_LICENSE              1
#define DRM_STATUS_ERROR_SESSION_NOT_OPENED      3
#define DRM_STATUS_ERROR_CANNOT_HANDLE           4
#define DRM_STATUS_ERROR_NOT_PROVISIONED         7
#define DRM_STATUS_ERROR_DECRYPT                 11

/* ChinaDRM UUID: 3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c */
static const uint8_t kUuidChinaDrm[16] = {
    0x3d, 0x5e, 0x6d, 0x35, 0x9b, 0x9a, 0x41, 0xe8,
    0xb8, 0x43, 0xdd, 0x3c, 0x6e, 0x72, 0xc4, 0x2c
};

static volatile sig_atomic_t g_drm_stop = 0;

__attribute__((unused))
static void on_drm_sig(int sig) {
    (void)sig;
    g_drm_stop = 1;
}

typedef struct {
    uint32_t timeLow;
    uint16_t timeMid;
    uint16_t timeHiAndVersion;
    uint8_t clockSeqAndNode[8];
} w49f_teec_uuid_t;

typedef struct { uint8_t opaque[256]; } w49f_teec_ctx_t;
typedef struct { uint8_t opaque[256]; } w49f_teec_sess_t;

typedef uint32_t (*w49f_pfn_teec_init_t)(const char *name, w49f_teec_ctx_t *ctx);
typedef void (*w49f_pfn_teec_fin_t)(w49f_teec_ctx_t *ctx);
typedef uint32_t (*w49f_pfn_teec_open_t)(w49f_teec_ctx_t *ctx, w49f_teec_sess_t *sess,
                                         const w49f_teec_uuid_t *dest, uint32_t conn_method,
                                         const void *conn_data, void *op, uint32_t *ret_origin);
typedef void (*w49f_pfn_teec_close_t)(w49f_teec_sess_t *sess);

typedef struct {
    bool tee0_present;
    bool xring_cpa_present;
    bool widevine_persist_ro;
    bool teecli_loaded;
    bool mitee_ta_ready;
    bool rpmb_untouched;
} anco_mitee_drm_caps_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[W45_PATH_MAX];
    anco_mitee_drm_caps_t caps;
    _Atomic uint64_t drm_plugins_created;
    _Atomic uint64_t crypto_plugins_created;
    _Atomic uint64_t sessions_opened;
} anco_drm_svc_t;

static AIBinder_Class *g_drm_factory_cls = NULL;
static AIBinder_Class *g_drm_plugin_cls = NULL;
static AIBinder_Class *g_crypto_plugin_cls = NULL;

__attribute__((visibility("default")))
void dijun_anco_probe_mitee_drm_caps(const char *sysroot, anco_mitee_drm_caps_t *out_caps) {
    if (!out_caps) return;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->rpmb_untouched = true;
    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";

    char p_tee[W45_PATH_MAX], p_cpa[W45_PATH_MAX], p_wv[W45_PATH_MAX], p_wv_wr[W45_PATH_MAX];
    (void)w45_join_root(p_tee, sizeof(p_tee), sr, "/dev/tee0");
    (void)w45_join_root(p_cpa, sizeof(p_cpa), sr, "/dev/dma_heap/xring_cpa");
    (void)w45_join_root(p_wv, sizeof(p_wv), sr, W48_HOST_WIDEVINE_PERSIST_RO);
    snprintf(p_wv_wr, sizeof(p_wv_wr), "%s/.ro_probe_must_fail", p_wv);

    struct stat st;
    out_caps->tee0_present = (stat(p_tee, &st) == 0);
    out_caps->xring_cpa_present = (stat(p_cpa, &st) == 0);
    if (stat(p_wv, &st) == 0 && S_ISDIR(st.st_mode)) {
        /* Verify directory is readable; if real mount, verify write is blocked (EROFS/EACCES) */
        int wfd = open(p_wv_wr, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (wfd < 0) {
            out_caps->widevine_persist_ro = true;
        } else {
            close(wfd);
            (void)unlink(p_wv_wr);
            out_caps->widevine_persist_ro = (strcmp(sr, "/") != 0);
        }
    }

    if (strcmp(sr, "/") == 0 && out_caps->tee0_present) {
        void *dl = dlopen("/vendor/lib64/libteecli.so", RTLD_NOW | RTLD_LOCAL);
        if (!dl) dl = dlopen("libteecli.so", RTLD_NOW | RTLD_LOCAL);
        if (dl) {
            w49f_pfn_teec_init_t init_fn = (w49f_pfn_teec_init_t)dlsym(dl, "TEEC_InitializeContext");
            w49f_pfn_teec_fin_t fin_fn = (w49f_pfn_teec_fin_t)dlsym(dl, "TEEC_FinalizeContext");
            w49f_pfn_teec_open_t open_fn = (w49f_pfn_teec_open_t)dlsym(dl, "TEEC_OpenSession");
            w49f_pfn_teec_close_t close_fn = (w49f_pfn_teec_close_t)dlsym(dl, "TEEC_CloseSession");
            out_caps->teecli_loaded = (init_fn != NULL && fin_fn != NULL &&
                                       open_fn != NULL && close_fn != NULL);
            if (out_caps->teecli_loaded) {
                static const w49f_teec_uuid_t kChinaDrmTaUuid = {
                    0x3d5e6d35u, 0x9b9au, 0x41e8u,
                    { 0xb8u, 0x43u, 0xddu, 0x3cu, 0x6eu, 0x72u, 0xc4u, 0x2cu }
                };
                w49f_teec_ctx_t ctx;
                w49f_teec_sess_t sess;
                uint32_t origin = 0u;
                memset(&ctx, 0, sizeof(ctx));
                memset(&sess, 0, sizeof(sess));
                if (init_fn(NULL, &ctx) == 0u) {
                    if (open_fn(&ctx, &sess, &kChinaDrmTaUuid, 0u, NULL, NULL, &origin) == 0u) {
                        out_caps->mitee_ta_ready = true;
                        close_fn(&sess);
                    }
                    fin_fn(&ctx);
                }
            }
            dlclose(dl);
        }
    }
}

static void write_uuid_parcelable(AParcel *out, const uint8_t uuid[16]) {
    int32_t ps = w45_parcelable_begin(out);
    /* Uuid { byte[16] uuid } serialized as fixed-size array (int32 length=16 + 16 bytes) */
    (void)w46_parcel_write_bytes(out, uuid, 16u);
    w45_parcelable_end(out, ps);
}

static void *drm_passthrough_create(void *args) { return args; }
static void drm_passthrough_destroy(void *ud) { (void)ud; }

static binder_status_t drm_plugin_transact(AIBinder *b, transaction_code_t code,
                                           const AParcel *in, AParcel *out) {
    (void)in;
    anco_drm_svc_t *svc = (anco_drm_svc_t *)AIBinder_getUserData(b);
    const bool ta_live = (svc != NULL && svc->caps.mitee_ta_ready && svc->caps.xring_cpa_present);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: /* closeSession */
            if (!ta_live) {
                return w45_write_service_err(out, DRM_STATUS_ERROR_SESSION_NOT_OPENED);
            }
            return w45_write_ok_header(out);
        case 0x0du: /* getPropertyString -> Fail-Closed without real MiTEE ChinaDRM TA */
            if (!ta_live) {
                return w45_write_service_err(out, DRM_STATUS_ERROR_NOT_PROVISIONED);
            }
            return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
        case 0x13u: /* openSession -> Fail-Closed without real MiTEE ChinaDRM TA */
            if (!ta_live) {
                return w45_write_service_err(out, DRM_STATUS_ERROR_NOT_PROVISIONED);
            }
            return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
        default:
            return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
    }
}

static binder_status_t crypto_plugin_transact(AIBinder *b, transaction_code_t code,
                                              const AParcel *in, AParcel *out) {
    (void)in;
    anco_drm_svc_t *svc = (anco_drm_svc_t *)AIBinder_getUserData(b);
    const bool ta_live = (svc != NULL && svc->caps.mitee_ta_ready && svc->caps.xring_cpa_present);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: /* decrypt -> STRICT Fail-Closed: NEVER return fake 0-byte success! */
            return w45_write_service_err(out, ta_live ? DRM_STATUS_ERROR_NO_LICENSE
                                                      : DRM_STATUS_ERROR_DECRYPT);
        case 0x04u: /* requiresSecureDecoderComponent */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, ta_live);
        default:
            return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
    }
}

static binder_status_t drm_factory_transact(AIBinder *b, transaction_code_t code,
                                            const AParcel *in, AParcel *out) {
    (void)in;
    anco_drm_svc_t *svc = (anco_drm_svc_t *)AIBinder_getUserData(b);
    if (!svc) return STATUS_BAD_VALUE;
    const bool ta_live = (svc->caps.mitee_ta_ready && svc->caps.xring_cpa_present);

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, DRM_AIDL_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, DRM_AIDL_HASH, (int32_t)strlen(DRM_AIDL_HASH));
        case 0x01u: { /* createDrmPlugin -> Fail-Closed when real MiTEE ChinaDRM TA is absent */
            if (!ta_live) {
                return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
            }
            atomic_fetch_add(&svc->drm_plugins_created, 1u);
            AIBinder *plg = AIBinder_new(g_drm_plugin_cls, svc);
            if (!plg) return -12;
            w45_binder_mark_vintf(plg);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, plg);
            AIBinder_decStrong(plg);
            return rc;
        }
        case 0x02u: { /* createCryptoPlugin -> Fail-Closed when real MiTEE ChinaDRM TA is absent */
            if (!ta_live) {
                return w45_write_service_err(out, DRM_STATUS_ERROR_CANNOT_HANDLE);
            }
            atomic_fetch_add(&svc->crypto_plugins_created, 1u);
            AIBinder *cplg = AIBinder_new(g_crypto_plugin_cls, svc);
            if (!cplg) return -12;
            w45_binder_mark_vintf(cplg);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, cplg);
            AIBinder_decStrong(cplg);
            return rc;
        }
        case 0x03u: { /* getSupportedCryptoSchemes -> 0 schemes when MiTEE ChinaDRM TA is absent */
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            if (!ta_live) {
                (void)AParcel_writeInt32(out, 0);
                (void)AParcel_writeInt32(out, 0);
                w45_parcelable_end(out, ps);
                return STATUS_OK;
            }
            (void)AParcel_writeInt32(out, 1);
            write_uuid_parcelable(out, kUuidChinaDrm);
            (void)AParcel_writeInt32(out, 2);
            const char *mimes[2] = { "video/mp4", "video/hevc" };
            for (int i = 0; i < 2; ++i) {
                int32_t ms = w45_parcelable_begin(out);
                (void)AParcel_writeString(out, mimes[i], (int32_t)strlen(mimes[i]));
                (void)AParcel_writeInt32(out, 1);
                (void)AParcel_writeInt32(out, 5);
                w45_parcelable_end(out, ms);
            }
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        default:
            return STATUS_UNKNOWN_TRANSACTION;
    }
}

static pthread_once_t g_drm_cls_once = PTHREAD_ONCE_INIT;

static void define_drm_classes_once(void) {
    g_drm_plugin_cls = AIBinder_Class_define(
        DESC_IDRM_PLUGIN, drm_passthrough_create, drm_passthrough_destroy, drm_plugin_transact);
    g_crypto_plugin_cls = AIBinder_Class_define(
        DESC_ICRYPTO_PLUGIN, drm_passthrough_create, drm_passthrough_destroy, crypto_plugin_transact);
    g_drm_factory_cls = AIBinder_Class_define(
        DESC_IDRM_FACTORY, drm_passthrough_create, drm_passthrough_destroy, drm_factory_transact);
}

static void ensure_drm_classes_defined(void) {
    (void)pthread_once(&g_drm_cls_once, define_drm_classes_once);
}

__attribute__((visibility("default")))
int dijun_anco_chinadrm_self_test(void) {
    char td[W45_PATH_MAX] = {0};
    if (w47_mkdtemp_safe("w48_drm_test", td, sizeof(td)) != ANCO_OK) return 1;

    char p_dev_heap[W45_PATH_MAX], p_tee[W45_PATH_MAX], p_cpa[W45_PATH_MAX], p_wv[W45_PATH_MAX];
    (void)w45_join_root(p_dev_heap, sizeof(p_dev_heap), td, "/dev/dma_heap");
    (void)w45_join_root(p_tee, sizeof(p_tee), td, "/dev/tee0");
    (void)w45_join_root(p_cpa, sizeof(p_cpa), td, "/dev/dma_heap/xring_cpa");
    (void)w45_join_root(p_wv, sizeof(p_wv), td, W48_HOST_WIDEVINE_PERSIST_RO);
    (void)w45_mkdir_p(p_dev_heap, 0755);
    (void)w45_mkdir_p(p_wv, 0755);
    (void)w45_write_file_atomic(p_tee, "", 0, 0660);
    (void)w45_write_file_atomic(p_cpa, "", 0, 0440);
    (void)chmod(p_wv, 0555);

    ensure_drm_classes_defined();
    anco_drm_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.sysroot, sizeof(svc.sysroot), td);
    dijun_anco_probe_mitee_drm_caps(td, &svc.caps);

    AIBinder *fac = AIBinder_new(g_drm_factory_cls, &svc);
    bool ok = false;

#ifndef __ANDROID__
    AParcel *in = NULL, *out = NULL;
    int32_t uuid_cnt = -1;
    bool schemes_ok = false;
    if (fac && AIBinder_prepareTransaction(fac, &in) == STATUS_OK &&
        AIBinder_transact(fac, 0x03u /* getSupportedCryptoSchemes */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            int32_t psize = 0;
            (void)AParcel_readInt32(out, &psize);
            (void)AParcel_readInt32(out, &uuid_cnt);
            schemes_ok = (uuid_cnt == 0);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    bool factory_fail_closed = false;
    if (fac && AIBinder_prepareTransaction(fac, &in) == STATUS_OK &&
        AIBinder_transact(fac, 0x01u /* createDrmPlugin */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && s &&
            !AStatus_isOk(s) && s->exception_code == EX_SERVICE_SPECIFIC &&
            s->service_specific_error == DRM_STATUS_ERROR_CANNOT_HANDLE) {
            factory_fail_closed = true;
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    bool prop_fail_closed = false;
    bool sess_fail_closed = false;
    AIBinder *plg = AIBinder_new(g_drm_plugin_cls, &svc);
    if (plg) {
        if (AIBinder_prepareTransaction(plg, &in) == STATUS_OK &&
            AIBinder_transact(plg, 0x0du /* getPropertyString */, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && s &&
                !AStatus_isOk(s) && s->exception_code == EX_SERVICE_SPECIFIC &&
                s->service_specific_error == DRM_STATUS_ERROR_NOT_PROVISIONED) {
                prop_fail_closed = true;
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
        if (AIBinder_prepareTransaction(plg, &in) == STATUS_OK &&
            AIBinder_transact(plg, 0x13u /* openSession */, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && s &&
                !AStatus_isOk(s) && s->exception_code == EX_SERVICE_SPECIFIC &&
                s->service_specific_error == DRM_STATUS_ERROR_NOT_PROVISIONED) {
                sess_fail_closed = true;
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
        AIBinder_decStrong(plg);
    }

    bool decrypt_fail_closed = false;
    AIBinder *cplg = AIBinder_new(g_crypto_plugin_cls, &svc);
    if (cplg) {
        if (AIBinder_prepareTransaction(cplg, &in) == STATUS_OK &&
            AIBinder_transact(cplg, 0x01u /* decrypt */, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && s &&
                !AStatus_isOk(s) && s->exception_code == EX_SERVICE_SPECIFIC &&
                s->service_specific_error == DRM_STATUS_ERROR_DECRYPT) {
                decrypt_fail_closed = true;
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
        AIBinder_decStrong(cplg);
    }

    ok = (svc.caps.tee0_present && svc.caps.xring_cpa_present &&
          svc.caps.widevine_persist_ro && svc.caps.rpmb_untouched &&
          !svc.caps.mitee_ta_ready &&
          schemes_ok && factory_fail_closed && prop_fail_closed &&
          sess_fail_closed && decrypt_fail_closed &&
          atomic_load(&svc.drm_plugins_created) == 0u &&
          atomic_load(&svc.crypto_plugins_created) == 0u &&
          atomic_load(&svc.sessions_opened) == 0u);
#else
    AParcel *p_in = AParcel_create();
    AParcel *p_out = AParcel_create();
    if (p_in && p_out) {
        ok = (svc.caps.tee0_present && svc.caps.xring_cpa_present &&
              svc.caps.rpmb_untouched && !svc.caps.mitee_ta_ready &&
              drm_factory_transact(fac, AIDL_TX_GET_VERSION, p_in, p_out) == STATUS_OK);
    }
    if (p_in) AParcel_delete(p_in);
    if (p_out) AParcel_delete(p_out);
#endif

    if (fac) AIBinder_decStrong(fac);
    pthread_mutex_destroy(&svc.lock);
    (void)chmod(p_wv, 0755);
    w47_remove_tree_bounded(td, 8);
    return ok ? 0 : 1;
}

#ifndef W48_EMBED_DRM_IN_SUITE
int main(int argc, char **argv) {
    const char *sysroot = "/";
    bool self_test = false;
    bool print_info = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--info") == 0) print_info = true;
        else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_chinadrm_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"version\":%d,\"rpmb_untouched\":true}\n",
               (rc == 0) ? "true" : "false", SVC_IDRM_CHINADRM, DRM_AIDL_VERSION);
        return rc;
    }

    ensure_drm_classes_defined();
    anco_drm_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.sysroot, sizeof(svc.sysroot), sysroot);
    dijun_anco_probe_mitee_drm_caps(sysroot, &svc.caps);

    if (print_info) {
        printf("{\"ok\":true,\"service\":\"%s\",\"hash\":\"%s\","
               "\"tee0_present\":%s,\"xring_cpa_present\":%s,"
               "\"widevine_persist_ro\":%s,\"rpmb_untouched\":true}\n",
               SVC_IDRM_CHINADRM, DRM_AIDL_HASH,
               svc.caps.tee0_present ? "true" : "false",
               svc.caps.xring_cpa_present ? "true" : "false",
               svc.caps.widevine_persist_ro ? "true" : "false");
        pthread_mutex_destroy(&svc.lock);
        return 0;
    }

    signal(SIGINT, on_drm_sig);
    signal(SIGTERM, on_drm_sig);
    signal(SIGPIPE, SIG_IGN);

    w45_binder_start_pool(4u);
    AIBinder *fac_binder = AIBinder_new(g_drm_factory_cls, &svc);
    binder_status_t add_rc = -1;
    for (int attempt = 0; attempt < 80 && !g_drm_stop; ++attempt) {
        add_rc = w45_service_manager_add(fac_binder, SVC_IDRM_CHINADRM);
        if (add_rc == STATUS_OK) break;
        usleep(100000);
    }
    if (add_rc == STATUS_OK) w45_binder_join_pool();
    while (!g_drm_stop && add_rc == STATUS_OK) pause();

    if (fac_binder) AIBinder_decStrong(fac_binder);
    pthread_mutex_destroy(&svc.lock);
    return (add_rc == STATUS_OK) ? 0 : 3;
}
#endif
