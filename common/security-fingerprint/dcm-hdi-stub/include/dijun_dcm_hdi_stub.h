/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_dcm_hdi_stub.h - Independent Fail-Closed OHOS Passthrough HDI v1.2 ABI
 * for /vendor/lib64/passthrough/libdevice_certificate_manager_interfaces_service_1.2.z.so.
 *
 * Layout and error-code contract verified strictly from Wave B R3 read-only
 * disassembly of:
 *   - system_b.img:/system/lib64/libdevice_certificate_manager_proxy_1.1.z.so
 *   - system_b.img:/system/lib64/libdevice_certificate_manager_proxy_1.2.z.so
 *   - system_b.img:/system/lib64/libdevice_cert_mgr_service.z.so
 *   - vendor_b.img:/lib64/passthrough/libdevice_certificate_manager_interfaces_service_1.2.z.so
 *
 * Security invariants:
 *   - 100% Fail-Closed: NEVER fabricates certificates, signatures, or attestation blobs.
 *   - Zero libteec / teecd / /dev/tc_ns_client / socket / connect dependencies.
 *   - Zero TLS (__emutls), zero chmod/fchmod, zero abort/assert.
 *   - Returns DCM_HDI_ERR_NOT_SUPPORTED (-4), which libdevice_cert_mgr_service.z.so's
 *     GetNativeErrorCode() maps to -10003 ("ta not support", fault table entry [38]).
 */
#ifndef DIJUN_DCM_HDI_STUB_H
#define DIJUN_DCM_HDI_STUB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exact HDI status codes verified in libdevice_cert_mgr_service.z.so:GetNativeErrorCode */
#define DCM_HDI_SUCCESS           (0)
#define DCM_HDI_ERR_INVALID_PARAM (-3)    /* -> native -10001 (invalid argument) */
#define DCM_HDI_ERR_NOT_SUPPORTED (-4)    /* -> native -10003 ("ta not support") */
#define DCM_HDI_ERR_NULL_POINTER  (-9)    /* -> native -10002 (null pointer) */
#define DCM_HDI_ERR_BUFFER_COPY   (-1000) /* -> stock GetHdfErrMsg short-buf rc */

#define DCM_HDI_VER_MAJOR         (1u)
#define DCM_HDI_VER_MINOR         (2u)

#define DCM_HDI_LOG_DOMAIN        (0xD002F19u)
#define DCM_HDI_LOG_TAG           "DijunDcmHdi"
#define DCM_HDI_RATE_LIMIT_NS     (60000000000ULL)

/*
 * Exact 128-byte (16-slot) passthrough vtable for
 * ohos.hdi.device_certificate_manager.v1_1 / v1_2 IDeviceCertificateManagerInterfaces.
 */
struct IDeviceCertificateManagerInterfaces {
    /* +0x00 (slot 0) */
    int32_t (*AttestIds)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *attestIdsParam,
        uint8_t *certChain,
        uint32_t *certChainLen);

    /* +0x08 (slot 1) */
    int32_t (*AttestIdsSecInfo)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *secInfoParams,
        uint8_t *certChain,
        uint32_t *certChainLen);

    /* +0x10 (slot 2) */
    int32_t (*AttestIdsLegacy)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *attestIdsParam,
        uint8_t *certChain,
        uint32_t *certChainLen);

    /* +0x18 (slot 3) */
    int32_t (*GenAnonCertReq)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *attestParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x20 (slot 4: unused deprecated v1.0 slot; populated Fail-Closed for safety) */
    int32_t (*ReservedV1_0)(
        struct IDeviceCertificateManagerInterfaces *self);

    /* +0x28 (slot 5: certType & certDataLen passed BY VALUE!) */
    int32_t (*RenewCert)(
        struct IDeviceCertificateManagerInterfaces *self,
        uint32_t certType,
        const uint8_t *certData,
        uint32_t certDataLen);

    /* +0x30 (slot 6) */
    int32_t (*GetCertState)(
        struct IDeviceCertificateManagerInterfaces *self,
        uint8_t *stateBuf,
        uint32_t *stateLen);

    /* +0x38 (slot 7) */
    int32_t (*GetEvents)(
        struct IDeviceCertificateManagerInterfaces *self,
        uint8_t *eventsBuf,
        uint32_t *eventsLen);

    /* +0x40 (slot 8) */
    int32_t (*GenApplyAnonCertReq)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *applyParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x48 (slot 9) */
    int32_t (*GetHdfErrMsg)(
        struct IDeviceCertificateManagerInterfaces *self,
        char *errMsgBuf,
        uint32_t *errMsgLen);

    /* +0x50 (slot 10) */
    int32_t (*GenCertUpdateReqV1_1)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *updateParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x58 (slot 11: v1.1 proxy GetVersion check) */
    int32_t (*GetVersionV1_1)(
        struct IDeviceCertificateManagerInterfaces *self,
        uint32_t *majorVer,
        uint32_t *minorVer);

    /* +0x60 (slot 12: v1.2) */
    int32_t (*GenLocalAnonCertReq)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *localParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x68 (slot 13: v1.2) */
    int32_t (*GenAnonCertReqSe)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *seParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x70 (slot 14: v1.2) */
    int32_t (*GenApplyHctcCertReq)(
        struct IDeviceCertificateManagerInterfaces *self,
        const void *hctcParams,
        uint8_t *reqData,
        uint32_t *reqDataLen);

    /* +0x78 (slot 15: v1.2 proxy GetVersion check) */
    int32_t (*GetVersionV1_2)(
        struct IDeviceCertificateManagerInterfaces *self,
        uint32_t *majorVer,
        uint32_t *minorVer);
};

/* Compile-time ABI layout locks (exact LP64 / AArch64 match). */
_Static_assert(sizeof(void *) == 8u, "LP64 pointer size required");
_Static_assert(sizeof(struct IDeviceCertificateManagerInterfaces) == 128u,
               "IDeviceCertificateManagerInterfaces must be exactly 128 bytes (16 slots)");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, AttestIds) == 0x00u, "slot 0");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, AttestIdsSecInfo) == 0x08u, "slot 1");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, AttestIdsLegacy) == 0x10u, "slot 2");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenAnonCertReq) == 0x18u, "slot 3");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, ReservedV1_0) == 0x20u, "slot 4");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, RenewCert) == 0x28u, "slot 5");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GetCertState) == 0x30u, "slot 6");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GetEvents) == 0x38u, "slot 7");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenApplyAnonCertReq) == 0x40u, "slot 8");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GetHdfErrMsg) == 0x48u, "slot 9");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenCertUpdateReqV1_1) == 0x50u, "slot 10");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GetVersionV1_1) == 0x58u, "slot 11");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenLocalAnonCertReq) == 0x60u, "slot 12");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenAnonCertReqSe) == 0x68u, "slot 13");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GenApplyHctcCertReq) == 0x70u, "slot 14");
_Static_assert(offsetof(struct IDeviceCertificateManagerInterfaces, GetVersionV1_2) == 0x78u, "slot 15");

/* Exported OpenHarmony HDF passthrough entrypoints */
struct IDeviceCertificateManagerInterfaces *
DeviceCertificateManagerInterfacesImplGetInstance(void);

void DeviceCertificateManagerInterfacesImplRelease(
    struct IDeviceCertificateManagerInterfaces *instance);

void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data);

#ifdef DCM_STUB_ENABLE_TEST_HOOKS
typedef uint64_t (*dcm_stub_clock_fn_t)(void);
typedef void (*dcm_stub_log_sink_fn_t)(const char *op_name,
                                       uint64_t total_calls,
                                       uint64_t suppressed_calls);

struct dcm_stub_stats {
    uint64_t total_calls;
    uint64_t emitted_logs;
    uint64_t suppressed_since_last;
};

void dcm_stub_test_set_hooks(dcm_stub_clock_fn_t clock_fn,
                             dcm_stub_log_sink_fn_t sink_fn);
void dcm_stub_test_reset_state(void);
void dcm_stub_test_get_stats(struct dcm_stub_stats *out);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_DCM_HDI_STUB_H */
