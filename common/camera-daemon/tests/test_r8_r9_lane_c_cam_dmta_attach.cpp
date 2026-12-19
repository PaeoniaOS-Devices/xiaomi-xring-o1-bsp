/* SPDX-License-Identifier: Apache-2.0
 * R8-r9 Lane C regression suite for camera-daemon:
 *   (DMTA v4 3616B UpsertDmtaKey coverage lives in test_r8_r9_lane_c_cam_dmta.cpp.)
 *   T1: DijunBufferProducerClient::IsAttached() atomic lock-free visibility across
 *       AttachCustomTransport / Reset / concurrent reader thread (TSan).
 *   T2: DijunStreamOperatorImpl::WaitForAnyAttachedStreamUs returns false on timeout,
 *       and wakes promptly (<500ms) on AttachCustomTransport + prod_cv_ broadcast,
 *       device_closed_, and subs_ empty (CancelCapture).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <atomic>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "hald8_color_session_arbiter.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

/* Include dijun_camera_daemon.cpp directly for WaitForAnyAttachedStreamUs & loop coverage */
#include "dijun_camera_daemon.cpp"

namespace {

using namespace OHOS;
using namespace OHOS::Camera;
using namespace OHOS::HDI;
using namespace OHOS::HDI::Camera;

uint64_t MonoMs()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

struct DummyParcel { int dummy = 0; };
void *dp_new(void *) { return new DummyParcel(); }
void dp_del(void *, void *p) { delete static_cast<DummyParcel *>(p); }
int32_t dp_send_fail(void *, void *, uint32_t, const void *, void *, bool, int32_t) { return -EIO; }

DijunParcelOps MakeDummyOps()
{
    DijunParcelOps ops{};
    ops.parcel_new = dp_new;
    ops.parcel_del = dp_del;
    ops.send_request = dp_send_fail;
    return ops;
}

void TestIsAttachedAtomic()
{
    OHOS::Camera::DijunBufferProducerClient cli;
    assert(!cli.IsAttached());
    int tok = 1;
    DijunParcelOps ops = MakeDummyOps();
    cli.AttachCustomTransport(&tok, &ops);
    assert(cli.IsAttached());

    /* Null ops / null token clears attached_ */
    cli.AttachCustomTransport(nullptr, &ops);
    assert(!cli.IsAttached());
    cli.AttachCustomTransport(&tok, &ops);
    assert(cli.IsAttached());

    /* MarkClosing immediately hides client from lock-free IsAttached() */
    cli.MarkClosing();
    assert(!cli.IsAttached());
    cli.AttachCustomTransport(&tok, &ops);
    assert(cli.IsAttached());

    /* Concurrent reader thread checks no TSan race during Attach/Reset */
    std::atomic<bool> stop{false};
    struct Ctx {
        OHOS::Camera::DijunBufferProducerClient *c;
        std::atomic<bool> *stop;
        uint64_t reads = 0;
    } ctx{&cli, &stop, 0};
    pthread_t th{};
    auto fn = [](void *a) -> void * {
        auto *x = static_cast<Ctx *>(a);
        while (!x->stop->load(std::memory_order_acquire)) {
            (void)x->c->IsAttached();
            x->reads++;
        }
        return nullptr;
    };
    assert(pthread_create(&th, nullptr, fn, &ctx) == 0);
    for (int i = 0; i < 200; ++i) {
        cli.Reset(false);
        cli.AttachCustomTransport(&tok, &ops);
    }
    stop.store(true, std::memory_order_release);
    assert(pthread_join(th, nullptr) == 0);
    cli.Reset(false);
    assert(!cli.IsAttached());
}

void TestWaitForAnyAttachedStream()
{
    bool raw_closed = false;
    DijunCamClientSession cli_sess;
    struct dijun_cam_settings shared_settings{};
    sptr<HdiBase> null_cb;
    DijunStreamOperatorImpl op(&cli_sess, 0u, null_cb, null_cb, &shared_settings, nullptr, &raw_closed);

    /* Add an unattached stream + subscription directly via test-accessible helper */
    auto st = std::make_shared<ActiveStreamState>();
    st->streamId = 10;
    st->width = 640;
    st->height = 480;
    st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();

    op.SetTestSubForWait(st, 1);

    /* 1. Timeout when no stream attaches */
    uint64_t t0 = MonoMs();
    bool got = op.WaitForAnyAttachedStreamUs(40000ULL);
    uint64_t dt = MonoMs() - t0;
    assert(!got && dt >= 30ULL && dt < 500ULL);

    /* 2. Wake promptly when attached + broadcast */
    int tok = 42;
    DijunParcelOps ops = MakeDummyOps();
    struct WakeCtx {
        DijunStreamOperatorImpl *op;
        std::shared_ptr<ActiveStreamState> st;
        void *tok;
        DijunParcelOps ops;
    } wctx{&op, st, &tok, ops};
    pthread_t wth{};
    auto wake_fn = [](void *a) -> void * {
        auto *x = static_cast<WakeCtx *>(a);
        usleep(20000);
        x->st->producerClient->AttachCustomTransport(x->tok, &x->ops);
        x->op->NotifyProducerCvForTest();
        return nullptr;
    };
    t0 = MonoMs();
    assert(pthread_create(&wth, nullptr, wake_fn, &wctx) == 0);
    got = op.WaitForAnyAttachedStreamUs(2000000ULL);
    dt = MonoMs() - t0;
    assert(pthread_join(wth, nullptr) == 0);
    assert(got && dt < 500ULL);

    /* 3. Wake promptly on device_closed_ */
    st->producerClient->Reset(false);
    struct CloseCtx { DijunStreamOperatorImpl *op; bool *closed; } cctx{&op, &raw_closed};
    auto close_fn = [](void *a) -> void * {
        auto *x = static_cast<CloseCtx *>(a);
        usleep(15000);
        x->op->MarkClosedAndNotifyForTest(x->closed);
        return nullptr;
    };
    t0 = MonoMs();
    assert(pthread_create(&wth, nullptr, close_fn, &cctx) == 0);
    got = op.WaitForAnyAttachedStreamUs(2000000ULL);
    dt = MonoMs() - t0;
    assert(pthread_join(wth, nullptr) == 0);
    assert(got && dt < 500ULL);
    /* 4. Wake promptly on subs_ empty (CancelCapture) */
    __atomic_store_n(&raw_closed, false, __ATOMIC_RELEASE);
    op.SetTestSubForWait(st, 2);
    auto clr_fn = [](void *a) -> void * {
        usleep(15000);
        static_cast<DijunStreamOperatorImpl *>(a)->ClearTestSubsForWait();
        return nullptr;
    };
    t0 = MonoMs();
    assert(pthread_create(&wth, nullptr, clr_fn, &op) == 0);
    got = op.WaitForAnyAttachedStreamUs(2000000ULL);
    dt = MonoMs() - t0;
    assert(pthread_join(wth, nullptr) == 0);
    assert(got && dt < 500ULL);

    /* 5. Wake promptly on real CancelCapture() (non-video) */
    op.SetTestSubForWait(st, 3);
    auto cancel_fn = [](void *a) -> void * {
        usleep(15000);
        (void)static_cast<DijunStreamOperatorImpl *>(a)->CancelCapture(3);
        return nullptr;
    };
    t0 = MonoMs();
    assert(pthread_create(&wth, nullptr, cancel_fn, &op) == 0);
    got = op.WaitForAnyAttachedStreamUs(2000000ULL);
    dt = MonoMs() - t0;
    assert(pthread_join(wth, nullptr) == 0);
    assert(got && dt < 500ULL);

    /* 6. Huge wait_us (UINT64_MAX) does not overflow target_ns and still wakes promptly */
    op.SetTestSubForWait(st, 4);
    t0 = MonoMs();
    assert(pthread_create(&wth, nullptr, wake_fn, &wctx) == 0);
    got = op.WaitForAnyAttachedStreamUs(UINT64_MAX);
    dt = MonoMs() - t0;
    assert(pthread_join(wth, nullptr) == 0);
    assert(got && dt < 500ULL);
    st->producerClient->Reset(false);
}

} // namespace

int main()
{
    TestIsAttachedAtomic();
    TestWaitForAnyAttachedStream();
    printf("TEST_R8_R9_LANE_C_CAM_DMTA_ATTACH=PASS\n");
    return 0;
}
