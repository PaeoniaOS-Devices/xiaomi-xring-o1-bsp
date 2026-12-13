/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_dcm_hdi_stub_unit.c - Unit, boundary, rate-limiter, FD-leak, and
 * 8-thread TSan concurrency verification suite for dijun_dcm_hdi_stub.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dcm_hdi_stub.h"

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static atomic_uint g_checks = 0u;
static atomic_uint g_fails = 0u;

#define CHECK(expr)                                                              \
    do {                                                                         \
        atomic_fetch_add(&g_checks, 1u);                                         \
        if (!(expr)) {                                                           \
            atomic_fetch_add(&g_fails, 1u);                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);      \
        }                                                                        \
    } while (0)

static atomic_uint_fast64_t g_fake_clock_ns = 1000000000ULL;
static pthread_mutex_t g_sink_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_sink_count = 0u;
static uint64_t g_sink_last_total = 0u;
static uint64_t g_sink_last_suppressed = 0u;
static char g_sink_last_op[64];

static uint64_t fake_clock(void)
{
    return (uint64_t)atomic_load(&g_fake_clock_ns);
}

static void fake_sink(const char *op_name, uint64_t total_calls, uint64_t suppressed_calls)
{
    (void)pthread_mutex_lock(&g_sink_mu);
    g_sink_count++;
    g_sink_last_total = total_calls;
    g_sink_last_suppressed = suppressed_calls;
    memset(g_sink_last_op, 0, sizeof(g_sink_last_op));
    if (op_name) {
        size_t n = strlen(op_name);
        if (n >= sizeof(g_sink_last_op)) {
            n = sizeof(g_sink_last_op) - 1u;
        }
        memcpy(g_sink_last_op, op_name, n);
    }
    (void)pthread_mutex_unlock(&g_sink_mu);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int count = 0;
    struct dirent *ent;
    if (!d) {
        return -1;
    }
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        count++;
    }
    closedir(d);
    return count;
}

static void test_lifecycle_and_version(void)
{
    struct IDeviceCertificateManagerInterfaces *inst;
    uint32_t maj = 0u, min = 0u;

    /* NULL release must be a safe no-op. */
    DeviceCertificateManagerInterfacesImplRelease(NULL);

    inst = DeviceCertificateManagerInterfacesImplGetInstance();
    CHECK(inst != NULL);
    if (!inst) {
        return;
    }

    /* All 16 vtable slots MUST be populated non-NULL. */
    CHECK(inst->AttestIds != NULL);
    CHECK(inst->AttestIdsSecInfo != NULL);
    CHECK(inst->AttestIdsLegacy != NULL);
    CHECK(inst->GenAnonCertReq != NULL);
    CHECK(inst->ReservedV1_0 != NULL);
    CHECK(inst->RenewCert != NULL);
    CHECK(inst->GetCertState != NULL);
    CHECK(inst->GetEvents != NULL);
    CHECK(inst->GenApplyAnonCertReq != NULL);
    CHECK(inst->GetHdfErrMsg != NULL);
    CHECK(inst->GenCertUpdateReqV1_1 != NULL);
    CHECK(inst->GetVersionV1_1 != NULL);
    CHECK(inst->GenLocalAnonCertReq != NULL);
    CHECK(inst->GenAnonCertReqSe != NULL);
    CHECK(inst->GenApplyHctcCertReq != NULL);
    CHECK(inst->GetVersionV1_2 != NULL);

    /* Both v1.1 (+0x58) and v1.2 (+0x78) GetVersion must report (1, 2). */
    CHECK(inst->GetVersionV1_1(inst, &maj, &min) == DCM_HDI_SUCCESS);
    CHECK(maj == 1u && min == 2u);
    maj = 99u; min = 99u;
    CHECK(inst->GetVersionV1_2(inst, &maj, &min) == DCM_HDI_SUCCESS);
    CHECK(maj == 1u && min == 2u);

    /* NULL argument guards on GetVersion. */
    CHECK(inst->GetVersionV1_1(NULL, &maj, &min) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(inst->GetVersionV1_1(inst, NULL, &min) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(inst->GetVersionV1_1(inst, &maj, NULL) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(inst->GetVersionV1_2(NULL, &maj, &min) == DCM_HDI_ERR_NULL_POINTER);

    /* __cfi_check is safe to invoke directly and aligned to 4096 bytes. */
    __cfi_check(0xc6728cff3922b6c3ULL, (void *)(uintptr_t)inst->GetVersionV1_1, NULL);
    CHECK(((uintptr_t)&__cfi_check % 4096u) == 0u);

    DeviceCertificateManagerInterfacesImplRelease(inst);
}

static void test_all_fail_closed_slots_and_boundaries(void)
{
    struct IDeviceCertificateManagerInterfaces *inst;
    uint8_t dummy_in[64];
    uint8_t out_buf[256];
    uint8_t sentinel_buf[256];
    uint32_t out_len;
    char err_buf[64];
    uint32_t err_len;

    memset(dummy_in, 0xA5, sizeof(dummy_in));
    memset(out_buf, 0x5A, sizeof(out_buf));
    memset(sentinel_buf, 0x5A, sizeof(sentinel_buf));

    dcm_stub_test_reset_state();
    atomic_store(&g_fake_clock_ns, 1000000000ULL);
    g_sink_count = 0u;
    dcm_stub_test_set_hooks(fake_clock, fake_sink);

    inst = DeviceCertificateManagerInterfacesImplGetInstance();
    CHECK(inst != NULL);
    if (!inst) {
        return;
    }

    /* 1. Every 4-arg attestation/cert-req slot returns -4, zeroes *outLen, and never writes fake bytes. */
    out_len = 256u;
    CHECK(inst->AttestIds(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->AttestIdsSecInfo(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->AttestIdsLegacy(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenAnonCertReq(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenApplyAnonCertReq(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenCertUpdateReqV1_1(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenLocalAnonCertReq(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenAnonCertReqSe(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    out_len = 256u;
    CHECK(inst->GenApplyHctcCertReq(inst, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u && memcmp(out_buf, sentinel_buf, sizeof(out_buf)) == 0);

    /* 2. Slot 4 (ReservedV1_0) returns -4 safely. */
    CHECK(inst->ReservedV1_0(inst) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(inst->ReservedV1_0(NULL) == DCM_HDI_ERR_NULL_POINTER);

    /* 3. Slot 5 (RenewCert): scalar uint32_t args BY VALUE! Must NEVER deref certType/certDataLen! */
    CHECK(inst->RenewCert(inst, 1u, dummy_in, 16u) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(inst->RenewCert(inst, 0xDEADu, dummy_in, 0xFFFFu) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(inst->RenewCert(inst, 1u, dummy_in, 0u) == DCM_HDI_ERR_INVALID_PARAM);
    CHECK(inst->RenewCert(inst, 1u, NULL, 16u) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(inst->RenewCert(NULL, 1u, dummy_in, 16u) == DCM_HDI_ERR_NULL_POINTER);

    /* 4. Slot 6 (GetCertState) & Slot 7 (GetEvents). */
    out_len = 128u;
    CHECK(inst->GetCertState(inst, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u);
    out_len = 128u;
    CHECK(inst->GetEvents(inst, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(out_len == 0u);

    /* 5. NULL guards on 4-arg and 3-arg slots still zero *outLen when non-NULL. */
    out_len = 77u;
    CHECK(inst->AttestIds(inst, NULL, out_buf, &out_len) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(out_len == 0u);
    out_len = 77u;
    CHECK(inst->AttestIds(inst, dummy_in, NULL, &out_len) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(out_len == 0u);
    CHECK(inst->AttestIds(inst, dummy_in, out_buf, NULL) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(inst->AttestIds(NULL, dummy_in, out_buf, &out_len) == DCM_HDI_ERR_NULL_POINTER);
    out_len = 77u;
    CHECK(inst->GetCertState(inst, NULL, &out_len) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(out_len == 0u);
    CHECK(inst->GetEvents(inst, out_buf, NULL) == DCM_HDI_ERR_NULL_POINTER);

    /* 6. Slot 9 (GetHdfErrMsg): exact length, short buffer, exact-fit buffer, NULL guards. */
    memset(err_buf, 0xCC, sizeof(err_buf));
    err_len = (uint32_t)sizeof(err_buf);
    CHECK(inst->GetHdfErrMsg(inst, err_buf, &err_len) == DCM_HDI_SUCCESS);
    CHECK(err_len == 25u);
    CHECK(memcmp(err_buf, "dijun_dcm: ta not support", 25u) == 0);
    CHECK(err_buf[25] == '\0');

    /* Exact 25-byte capacity succeeds without writing out of bounds at index 25. */
    memset(err_buf, 0xDD, sizeof(err_buf));
    err_len = 25u;
    CHECK(inst->GetHdfErrMsg(inst, err_buf, &err_len) == DCM_HDI_SUCCESS);
    CHECK(err_len == 25u && memcmp(err_buf, "dijun_dcm: ta not support", 25u) == 0);
    CHECK((unsigned char)err_buf[25] == 0xDDu);

    /* 24-byte short buffer fails cleanly with -1000 and zeroes *errMsgLen. */
    err_len = 24u;
    CHECK(inst->GetHdfErrMsg(inst, err_buf, &err_len) == DCM_HDI_ERR_BUFFER_COPY);
    CHECK(err_len == 0u);

    err_len = 64u;
    CHECK(inst->GetHdfErrMsg(NULL, err_buf, &err_len) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(err_len == 0u);
    err_len = 64u;
    CHECK(inst->GetHdfErrMsg(inst, NULL, &err_len) == DCM_HDI_ERR_NULL_POINTER);
    CHECK(err_len == 0u);
    CHECK(inst->GetHdfErrMsg(inst, err_buf, NULL) == DCM_HDI_ERR_NULL_POINTER);

    DeviceCertificateManagerInterfacesImplRelease(inst);
}

static void test_rate_limiter_exact_window(void)
{
    struct IDeviceCertificateManagerInterfaces *inst;
    struct dcm_stub_stats st;
    uint8_t in_buf[16] = {1};
    uint8_t out_buf[32] = {0};
    uint32_t out_len = 32u;

    dcm_stub_test_reset_state();
    atomic_store(&g_fake_clock_ns, 5000000000ULL);
    g_sink_count = 0u;
    dcm_stub_test_set_hooks(fake_clock, fake_sink);

    inst = DeviceCertificateManagerInterfacesImplGetInstance();
    CHECK(inst != NULL);
    if (!inst) {
        return;
    }

    /* Call 1 at t=5s -> emits immediately (suppressed=0). */
    CHECK(inst->AttestIds(inst, in_buf, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(g_sink_count == 1u && g_sink_last_total == 1u && g_sink_last_suppressed == 0u);
    CHECK(strcmp(g_sink_last_op, "AttestIds") == 0);

    /* 50 calls at t=5s..64.999s (within 60s window) -> ALL suppressed! */
    for (int i = 0; i < 50; i++) {
        atomic_store(&g_fake_clock_ns, 5000000000ULL + ((uint64_t)i * 1000000000ULL));
        out_len = 32u;
        CHECK(inst->GetCertState(inst, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    }
    CHECK(g_sink_count == 1u);
    dcm_stub_test_get_stats(&st);
    CHECK(st.total_calls == 51u && st.emitted_logs == 1u && st.suppressed_since_last == 50u);

    /* Clock goes backwards (simulated clock jump) -> must remain suppressed safely without underflow. */
    atomic_store(&g_fake_clock_ns, 1000000000ULL);
    out_len = 32u;
    CHECK(inst->GetEvents(inst, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(g_sink_count == 1u);

    /* Call at t=65s (delta == 60s exact boundary) -> emits 2nd line with suppressed=51! */
    atomic_store(&g_fake_clock_ns, 5000000000ULL + DCM_HDI_RATE_LIMIT_NS);
    out_len = 32u;
    CHECK(inst->GenAnonCertReq(inst, in_buf, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
    CHECK(g_sink_count == 2u && g_sink_last_total == 53u && g_sink_last_suppressed == 51u);
    CHECK(strcmp(g_sink_last_op, "GenAnonCertReq") == 0);

    dcm_stub_test_set_hooks(NULL, NULL);
    DeviceCertificateManagerInterfacesImplRelease(inst);
}

struct worker_ctx {
    struct IDeviceCertificateManagerInterfaces *shared_inst;
    int tid;
};

static void *tsan_worker(void *arg)
{
    struct worker_ctx *ctx = (struct worker_ctx *)arg;
    uint8_t in_buf[16];
    uint8_t out_buf[32];
    char err_buf[64];

    memset(in_buf, (int)(ctx->tid + 1), sizeof(in_buf));
    for (int i = 0; i < 400; i++) {
        uint32_t out_len = 32u;
        uint32_t maj = 0u, min = 0u;
        uint32_t err_len = (uint32_t)sizeof(err_buf);
        struct IDeviceCertificateManagerInterfaces *local = NULL;

        if ((i & 31) == 0) {
            local = DeviceCertificateManagerInterfacesImplGetInstance();
            CHECK(local != NULL);
        }
        struct IDeviceCertificateManagerInterfaces *tgt = local ? local : ctx->shared_inst;
        switch ((i + ctx->tid) & 7) {
        case 0:
            CHECK(tgt->AttestIds(tgt, in_buf, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
            CHECK(out_len == 0u);
            break;
        case 1:
            CHECK(tgt->GetCertState(tgt, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
            CHECK(out_len == 0u);
            break;
        case 2:
            CHECK(tgt->GetEvents(tgt, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
            CHECK(out_len == 0u);
            break;
        case 3:
            CHECK(tgt->GenAnonCertReq(tgt, in_buf, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
            CHECK(out_len == 0u);
            break;
        case 4:
            CHECK(tgt->RenewCert(tgt, 2u, in_buf, 16u) == DCM_HDI_ERR_NOT_SUPPORTED);
            break;
        case 5:
            CHECK(tgt->GetVersionV1_1(tgt, &maj, &min) == DCM_HDI_SUCCESS && maj == 1u && min == 2u);
            CHECK(tgt->GetVersionV1_2(tgt, &maj, &min) == DCM_HDI_SUCCESS && maj == 1u && min == 2u);
            break;
        case 6:
            CHECK(tgt->GetHdfErrMsg(tgt, err_buf, &err_len) == DCM_HDI_SUCCESS && err_len == 25u);
            break;
        default:
            CHECK(tgt->GenApplyHctcCertReq(tgt, in_buf, out_buf, &out_len) == DCM_HDI_ERR_NOT_SUPPORTED);
            CHECK(out_len == 0u);
            break;
        }
        if (local) {
            DeviceCertificateManagerInterfacesImplRelease(local);
        }
    }
    return NULL;
}

static void test_concurrency_tsan(void)
{
    enum { NTHREADS = 8 };
    pthread_t th[NTHREADS];
    struct worker_ctx ctx[NTHREADS];
    struct IDeviceCertificateManagerInterfaces *shared;
    struct dcm_stub_stats st;

    dcm_stub_test_reset_state();
    dcm_stub_test_set_hooks(NULL, fake_sink);
    shared = DeviceCertificateManagerInterfacesImplGetInstance();
    CHECK(shared != NULL);
    if (!shared) {
        return;
    }

    for (int i = 0; i < NTHREADS; i++) {
        ctx[i].shared_inst = shared;
        ctx[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &ctx[i]) == 0);
    }
    for (int i = 0; i < NTHREADS; i++) {
        CHECK(pthread_join(th[i], NULL) == 0);
    }
    dcm_stub_test_get_stats(&st);
    CHECK(st.total_calls == 2400u); /* 6/8 of 3200 iterations invoke fail-closed slots */
    CHECK(st.emitted_logs >= 1u && st.emitted_logs <= 2u);

    dcm_stub_test_set_hooks(NULL, NULL);
    DeviceCertificateManagerInterfacesImplRelease(shared);
}

int main(void)
{
    int fd_before = count_open_fds();
    int fd_after;

    test_lifecycle_and_version();
    test_all_fail_closed_slots_and_boundaries();
    test_rate_limiter_exact_window();
    test_concurrency_tsan();

    fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before);

    if (atomic_load(&g_fails) != 0u) {
        fprintf(stderr, "DCM_STUB_UNIT_FAIL checks=%u fails=%u fd_delta=%d\n",
                atomic_load(&g_checks), atomic_load(&g_fails), fd_after - fd_before);
        return 1;
    }
    printf("DCM_STUB_UNIT_PASS checks=%u fails=0 fd_delta=%d\n",
           atomic_load(&g_checks), fd_after - fd_before);
    return 0;
}
