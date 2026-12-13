/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_dcm_hdi_stub.c - Pure OHOS musl Fail-Closed Passthrough HDI v1.2 for dcm_service.
 *
 * Eliminates the 51x synchronous connect(errno=111) libteec retry storm in dcm_service
 * on non-Huawei-TEE hardware (dijun / XRING O1) by immediately failing closed with
 * DCM_HDI_ERR_NOT_SUPPORTED (-4 -> native -10003 "ta not support") and emitting at most
 * one rate-limited diagnostic line per 60 seconds.
 *
 * Strict guarantees:
 *   - DT_NEEDED == ["libc.so"] only (zero libteec / libhilog / libc++ / libhdf_utils deps)
 *   - Never opens /dev/tc_ns_client, never creates sockets, never connects to teecd
 *   - Never fabricates certificates, attestation signatures, or key material
 *   - 4096-byte page-aligned __cfi_check export for OHOS cross-DSO CFI compatibility
 *   - Zero TLS (__emutls), zero abort/assert, zero chmod/fchmod
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dcm_hdi_stub.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int (*ohos_hilog_print_fn_t)(int type, int level, unsigned int domain,
                                     const char *tag, const char *fmt, ...);

static const char kHdfErrMsg[] = "dijun_dcm: ta not support";
#define DCM_HDF_ERR_MSG_LEN ((uint32_t)(sizeof(kHdfErrMsg) - 1u))

static pthread_once_t g_hilog_once = PTHREAD_ONCE_INIT;
static ohos_hilog_print_fn_t g_hilog_print_fn = NULL;

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_have_logged = 0;
static uint64_t g_last_log_ns = 0u;
static uint64_t g_total_calls = 0u;
#ifdef DCM_STUB_ENABLE_TEST_HOOKS
static uint64_t g_emitted_logs = 0u;
#endif
static uint64_t g_suppressed_since_last = 0u;

#ifdef DCM_STUB_ENABLE_TEST_HOOKS
static dcm_stub_clock_fn_t g_test_clock_fn = NULL;
static dcm_stub_log_sink_fn_t g_test_sink_fn = NULL;
#endif

static void resolve_hilog_once(void)
{
    /*
     * Resolve HiLogPrint dynamically from the host dcm_service process address space
     * (libhilog.so is already loaded by libdevice_cert_mgr_service.z.so).
     * This keeps DT_NEEDED strictly ["libc.so"] and avoids hard-coupling to private ABI.
     */
    void *sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
    if (sym) {
        memcpy(&g_hilog_print_fn, &sym, sizeof(g_hilog_print_fn));
    }
}

static uint64_t now_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static void log_unsupported_rate_limited(const char *op_name)
{
    uint64_t now_ns;
    uint64_t total_snap = 0u;
    uint64_t suppressed_snap = 0u;
    int should_emit = 0;
#ifdef DCM_STUB_ENABLE_TEST_HOOKS
    dcm_stub_clock_fn_t clock_fn = NULL;
    dcm_stub_log_sink_fn_t sink_fn = NULL;
#endif

    (void)pthread_once(&g_hilog_once, resolve_hilog_once);

    (void)pthread_mutex_lock(&g_log_lock);
#ifdef DCM_STUB_ENABLE_TEST_HOOKS
    clock_fn = g_test_clock_fn;
    sink_fn = g_test_sink_fn;
    now_ns = clock_fn ? clock_fn() : now_monotonic_ns();
#else
    now_ns = now_monotonic_ns();
#endif
    g_total_calls++;
    if (!g_have_logged ||
        (now_ns >= g_last_log_ns && (now_ns - g_last_log_ns) >= DCM_HDI_RATE_LIMIT_NS)) {
        should_emit = 1;
        total_snap = g_total_calls;
        suppressed_snap = g_suppressed_since_last;
        g_suppressed_since_last = 0u;
        g_last_log_ns = now_ns;
        g_have_logged = 1;
#ifdef DCM_STUB_ENABLE_TEST_HOOKS
        g_emitted_logs++;
#endif
    } else {
        g_suppressed_since_last++;
    }
    (void)pthread_mutex_unlock(&g_log_lock);

    if (!should_emit) {
        return;
    }

#ifdef DCM_STUB_ENABLE_TEST_HOOKS
    if (sink_fn) {
        sink_fn(op_name ? op_name : "unknown", total_snap, suppressed_snap);
        return;
    }
#endif

    if (g_hilog_print_fn) {
        /* LOG_CORE = 3, LOG_INFO = 4, domain = 0xD002F19 (DCM domain) */
        (void)g_hilog_print_fn(
            3,
            4,
            DCM_HDI_LOG_DOMAIN,
            DCM_HDI_LOG_TAG,
            "fail-closed op=%{public}s ret=-4 (ta not support, total=%{public}llu, suppressed=%{public}llu)",
            op_name ? op_name : "unknown",
            (unsigned long long)total_snap,
            (unsigned long long)suppressed_snap);
    }
}

static int32_t fail_closed_req_out(
    struct IDeviceCertificateManagerInterfaces *self,
    const void *in_param,
    uint8_t *out_buf,
    uint32_t *out_len,
    const char *op_name)
{
    if (out_len) {
        *out_len = 0u;
    }
    if (!self || !in_param || !out_buf || !out_len) {
        return DCM_HDI_ERR_NULL_POINTER;
    }
    log_unsupported_rate_limited(op_name);
    return DCM_HDI_ERR_NOT_SUPPORTED;
}

static int32_t fail_closed_out_only(
    struct IDeviceCertificateManagerInterfaces *self,
    uint8_t *out_buf,
    uint32_t *out_len,
    const char *op_name)
{
    if (out_len) {
        *out_len = 0u;
    }
    if (!self || !out_buf || !out_len) {
        return DCM_HDI_ERR_NULL_POINTER;
    }
    log_unsupported_rate_limited(op_name);
    return DCM_HDI_ERR_NOT_SUPPORTED;
}

static int32_t s_AttestIds(struct IDeviceCertificateManagerInterfaces *self,
                           const void *attestIdsParam, uint8_t *certChain, uint32_t *certChainLen)
{
    return fail_closed_req_out(self, attestIdsParam, certChain, certChainLen, "AttestIds");
}

static int32_t s_AttestIdsSecInfo(struct IDeviceCertificateManagerInterfaces *self,
                                  const void *secInfoParams, uint8_t *certChain, uint32_t *certChainLen)
{
    return fail_closed_req_out(self, secInfoParams, certChain, certChainLen, "AttestIdsSecInfo");
}

static int32_t s_AttestIdsLegacy(struct IDeviceCertificateManagerInterfaces *self,
                                 const void *attestIdsParam, uint8_t *certChain, uint32_t *certChainLen)
{
    return fail_closed_req_out(self, attestIdsParam, certChain, certChainLen, "AttestIdsLegacy");
}

static int32_t s_GenAnonCertReq(struct IDeviceCertificateManagerInterfaces *self,
                                const void *attestParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, attestParams, reqData, reqDataLen, "GenAnonCertReq");
}

static int32_t s_ReservedV1_0(struct IDeviceCertificateManagerInterfaces *self)
{
    if (!self) {
        return DCM_HDI_ERR_NULL_POINTER;
    }
    log_unsupported_rate_limited("ReservedV1_0");
    return DCM_HDI_ERR_NOT_SUPPORTED;
}

static int32_t s_RenewCert(struct IDeviceCertificateManagerInterfaces *self,
                           uint32_t certType, const uint8_t *certData, uint32_t certDataLen)
{
    (void)certType;
    if (!self || !certData) {
        return DCM_HDI_ERR_NULL_POINTER;
    }
    if (certDataLen == 0u) {
        return DCM_HDI_ERR_INVALID_PARAM;
    }
    log_unsupported_rate_limited("RenewCert");
    return DCM_HDI_ERR_NOT_SUPPORTED;
}

static int32_t s_GetCertState(struct IDeviceCertificateManagerInterfaces *self,
                              uint8_t *stateBuf, uint32_t *stateLen)
{
    return fail_closed_out_only(self, stateBuf, stateLen, "GetCertState");
}

static int32_t s_GetEvents(struct IDeviceCertificateManagerInterfaces *self,
                           uint8_t *eventsBuf, uint32_t *eventsLen)
{
    return fail_closed_out_only(self, eventsBuf, eventsLen, "GetEvents");
}

static int32_t s_GenApplyAnonCertReq(struct IDeviceCertificateManagerInterfaces *self,
                                     const void *applyParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, applyParams, reqData, reqDataLen, "GenApplyAnonCertReq");
}

static int32_t s_GetHdfErrMsg(struct IDeviceCertificateManagerInterfaces *self,
                              char *errMsgBuf, uint32_t *errMsgLen)
{
    uint32_t cap;
    if (!self || !errMsgBuf || !errMsgLen) {
        if (errMsgLen) {
            *errMsgLen = 0u;
        }
        return DCM_HDI_ERR_NULL_POINTER;
    }
    cap = *errMsgLen;
    if (cap < DCM_HDF_ERR_MSG_LEN) {
        *errMsgLen = 0u;
        return DCM_HDI_ERR_BUFFER_COPY;
    }
    memcpy(errMsgBuf, kHdfErrMsg, DCM_HDF_ERR_MSG_LEN);
    if (cap > DCM_HDF_ERR_MSG_LEN) {
        errMsgBuf[DCM_HDF_ERR_MSG_LEN] = '\0';
    }
    *errMsgLen = DCM_HDF_ERR_MSG_LEN;
    return DCM_HDI_SUCCESS;
}

static int32_t s_GenCertUpdateReqV1_1(struct IDeviceCertificateManagerInterfaces *self,
                                      const void *updateParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, updateParams, reqData, reqDataLen, "GenCertUpdateReqV1_1");
}

static int32_t s_GetVersion(struct IDeviceCertificateManagerInterfaces *self,
                            uint32_t *majorVer, uint32_t *minorVer)
{
    if (!self || !majorVer || !minorVer) {
        return DCM_HDI_ERR_NULL_POINTER;
    }
    *majorVer = DCM_HDI_VER_MAJOR;
    *minorVer = DCM_HDI_VER_MINOR;
    return DCM_HDI_SUCCESS;
}

static int32_t s_GenLocalAnonCertReq(struct IDeviceCertificateManagerInterfaces *self,
                                     const void *localParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, localParams, reqData, reqDataLen, "GenLocalAnonCertReq");
}

static int32_t s_GenAnonCertReqSe(struct IDeviceCertificateManagerInterfaces *self,
                                  const void *seParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, seParams, reqData, reqDataLen, "GenAnonCertReqSe");
}

static int32_t s_GenApplyHctcCertReq(struct IDeviceCertificateManagerInterfaces *self,
                                     const void *hctcParams, uint8_t *reqData, uint32_t *reqDataLen)
{
    return fail_closed_req_out(self, hctcParams, reqData, reqDataLen, "GenApplyHctcCertReq");
}

__attribute__((visibility("default")))
struct IDeviceCertificateManagerInterfaces *
DeviceCertificateManagerInterfacesImplGetInstance(void)
{
    struct IDeviceCertificateManagerInterfaces *inst =
        (struct IDeviceCertificateManagerInterfaces *)calloc(1u, sizeof(*inst));
    if (!inst) {
        return NULL;
    }
    inst->AttestIds            = s_AttestIds;
    inst->AttestIdsSecInfo     = s_AttestIdsSecInfo;
    inst->AttestIdsLegacy      = s_AttestIdsLegacy;
    inst->GenAnonCertReq       = s_GenAnonCertReq;
    inst->ReservedV1_0         = s_ReservedV1_0;
    inst->RenewCert            = s_RenewCert;
    inst->GetCertState         = s_GetCertState;
    inst->GetEvents            = s_GetEvents;
    inst->GenApplyAnonCertReq  = s_GenApplyAnonCertReq;
    inst->GetHdfErrMsg         = s_GetHdfErrMsg;
    inst->GenCertUpdateReqV1_1 = s_GenCertUpdateReqV1_1;
    inst->GetVersionV1_1       = s_GetVersion;
    inst->GenLocalAnonCertReq  = s_GenLocalAnonCertReq;
    inst->GenAnonCertReqSe     = s_GenAnonCertReqSe;
    inst->GenApplyHctcCertReq  = s_GenApplyHctcCertReq;
    inst->GetVersionV1_2       = s_GetVersion;
    return inst;
}

__attribute__((visibility("default")))
void DeviceCertificateManagerInterfacesImplRelease(
    struct IDeviceCertificateManagerInterfaces *instance)
{
    if (instance) {
        free(instance);
    }
}

/*
 * OHOS ld-musl-aarch64.so.1 cross-DSO CFI requirements (verified from Wave B R3):
 *   1. __cfi_slowpath (0xb1ef4) and __cfi_slowpath_diag (0xb2024) jump here via
 *      `br x3` (PSTATE.BTYPE = 0b11). Under ARMv8.5-BTI, `bti c` traps with SIGILL;
 *      `bti jc` legally accepts `br x3`, `br x16/x17`, and `blr`.
 *   2. add_dso_to_cfi_shadow (0xb2054..0xb206c) starts filling CFI shadow buckets at
 *      align_down(max(begin, __cfi_check), 0x40000). Placing __cfi_check at the very
 *      start of .text (4096B aligned, strictly before every vtable target) guarantees
 *      64/64 4KiB ASLR base alignments map every indirect target to __cfi_check.
 */
#if defined(__aarch64__)
/*
 * Emit __cfi_check directly in assembly so Clang's -mbranch-protection=bti pass
 * does not prepend `bti c` before `bti jc`, while preserving the TU's
 * GNU_PROPERTY_AARCH64_FEATURE_1_BTI | PAC note.
 */
__asm__(
    ".section .text.00_cfi_check,\"ax\",@progbits\n\t"
    ".p2align 12\n\t"
    ".globl __cfi_check\n\t"
    ".type __cfi_check,@function\n"
    "__cfi_check:\n\t"
    "bti jc\n\t"
    "ret\n\t"
    ".size __cfi_check, .-__cfi_check\n\t"
    ".previous\n"
);
#elif defined(__clang__)
__attribute__((visibility("default"), aligned(4096), no_sanitize("undefined")))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
#else
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
#endif

#ifdef DCM_STUB_ENABLE_TEST_HOOKS
__attribute__((visibility("default")))
void dcm_stub_test_set_hooks(dcm_stub_clock_fn_t clock_fn,
                             dcm_stub_log_sink_fn_t sink_fn)
{
    (void)pthread_mutex_lock(&g_log_lock);
    g_test_clock_fn = clock_fn;
    g_test_sink_fn = sink_fn;
    (void)pthread_mutex_unlock(&g_log_lock);
}

__attribute__((visibility("default")))
void dcm_stub_test_reset_state(void)
{
    (void)pthread_mutex_lock(&g_log_lock);
    g_have_logged = 0;
    g_last_log_ns = 0u;
    g_total_calls = 0u;
    g_emitted_logs = 0u;
    g_suppressed_since_last = 0u;
    (void)pthread_mutex_unlock(&g_log_lock);
}

__attribute__((visibility("default")))
void dcm_stub_test_get_stats(struct dcm_stub_stats *out)
{
    if (!out) {
        return;
    }
    (void)pthread_mutex_lock(&g_log_lock);
    out->total_calls = g_total_calls;
    out->emitted_logs = g_emitted_logs;
    out->suppressed_since_last = g_suppressed_since_last;
    (void)pthread_mutex_unlock(&g_log_lock);
}
#endif
