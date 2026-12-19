/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_11_cam_reap.cpp - Adversarial test for P1-11:
 *   Isolated ISP worker RPC timeout termination uses bounded WNOHANG polling
 *   instead of unbounded blocking waitpid(0), enters explicit reap_pending state
 *   when the old PID refuses to exit within budget, strictly forbids respawning
 *   a new hardware worker while old PID is unreaped, and recovers cleanly once
 *   the old PID exits.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_server_core.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace {

int g_pass = 0;
int g_fail = 0;

#define EXPECT(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

struct FakeDStateCtx {
    pid_t target_pid = 42424;
    std::atomic<int> wedged{1};
    std::atomic<int> return_echild{0};
    std::atomic<int> sigkill_count{0};
    std::atomic<int> waitpid_calls{0};
};

pid_t fake_waitpid(pid_t pid, int *status, int options, void *ctx)
{
    auto *c = static_cast<FakeDStateCtx *>(ctx);
    (void)options;
    if (status) *status = 0;
    c->waitpid_calls.fetch_add(1, std::memory_order_relaxed);
    if (pid != c->target_pid) {
        errno = ECHILD;
        return -1;
    }
    if (c->wedged.load(std::memory_order_acquire) != 0) {
        return 0; /* Simulates kernel D-state uninterruptible process */
    }
    if (c->return_echild.load(std::memory_order_acquire) != 0) {
        errno = ECHILD;
        return -1;
    }
    if (status) *status = 9; /* SIGKILL */
    return pid;
}

int fake_kill(pid_t pid, int sig, void *ctx)
{
    auto *c = static_cast<FakeDStateCtx *>(ctx);
    if (pid == c->target_pid && sig == SIGKILL) {
        c->sigkill_count.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
}

} /* namespace */

int main()
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/tmp";
    char sum_path[256], st_path[256], ev_path[256];
    snprintf(sum_path, sizeof(sum_path), "%s/p1_11_summary_%d.txt", tmp, (int)getpid());
    snprintf(st_path, sizeof(st_path), "%s/p1_11_status_%d.txt", tmp, (int)getpid());
    snprintf(ev_path, sizeof(ev_path), "%s/p1_11_events_%d.log", tmp, (int)getpid());
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_path, 1);
    setenv("DIJUN_CAM_HOST_STATUS_PATH", st_path, 1);
    setenv("DIJUN_CAM_HOST_EVENT_LOG", ev_path, 1);

    /* Case 1: Wedged D-state worker triggers bounded reap timeout, enters reap_pending,
     * blocks respawn across all entry points, then clears once old PID exits. */
    {
        FakeDStateCtx fctx{};
        fctx.target_pid = 42424;
        fctx.wedged.store(1);

        DijunCamServerCore::TestWorkerReapHooks hooks{};
        hooks.waitpid_fn = fake_waitpid;
        hooks.kill_fn = fake_kill;
        hooks.ctx = &fctx;
        hooks.reap_budget_ms = 25ULL;
        DijunCamServerCore::TestSetWorkerReapHooks(&hooks);

        DijunCamServerCore core;
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 1;
        cfg.require_xrisp_dev = 0;
        core.InitIsolatedWorker(&cfg, tmp, "/bin/true");

        int sv[2] = { -1, -1 };
        EXPECT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
        core.TestInjectWorkerForReap(fctx.target_pid, sv[0], 2);

        const uint64_t t0 = mono_ms();
        core.TestTriggerRpcTimeoutWatchdog(0xF010u /* DIJUN_ISP_WKR_OP_CONFIGURE */, true);
        const uint64_t dt = mono_ms() - t0;

        EXPECT(dt >= 20ULL && dt < 500ULL, "watchdog reap is bounded and does not hang");
        EXPECT(fctx.sigkill_count.load() >= 1, "SIGKILL sent to hung worker");
        EXPECT(fctx.waitpid_calls.load() >= 2, "WNOHANG polled multiple times");
        EXPECT(core.worker_reap_pending_pid() == fctx.target_pid, "reap_pending_pid recorded");
        EXPECT(core.worker_reap_timeouts() == 1u, "reap_timeouts incremented");

        DijunCamServerCore::WorkerWatchdogDiag diag{};
        core.GetWorkerWatchdogDiag(&diag);
        EXPECT(diag.worker_state == 5, "worker_state == 5 (reap_pending)");
        EXPECT(strcmp(diag.reason, "worker_reap_pending") == 0, "reason == worker_reap_pending");

        /* While old PID is unreaped, ALL respawn / reprobe paths MUST be blocked! */
        EXPECT(core.PollPendingWorkerReap() == false, "PollPendingWorkerReap false while wedged");
        EXPECT(core.TestTrySpawnIspWorker("forced_retry") == -EBUSY, "SpawnIspWorker forbidden (-EBUSY)");
        EXPECT(core.TestTryDispatchPendingRpcRespawn(mono_ms() + 60000ULL) == false,
               "pending RPC respawn blocked while unreaped");
        EXPECT(core.TryRequestOnDemandReprobe(DijunCamServerCore::ReprobeTrigger::kClientAcquire) == false,
               "on-demand reprobe blocked while unreaped");

        /* Release D-state: old worker finally exits */
        fctx.wedged.store(0, std::memory_order_release);
        EXPECT(core.PollPendingWorkerReap() == true, "PollPendingWorkerReap clears exited PID");
        EXPECT(core.worker_reap_pending_pid() == -1, "reap_pending_pid cleared to -1");

        core.GetWorkerWatchdogDiag(&diag);
        EXPECT(diag.worker_state == 3, "worker_state transitions 5 -> 3 (degraded, ready for respawn)");

        close(sv[1]);
        DijunCamServerCore::TestSetWorkerReapHooks(nullptr);
    }

    /* Case 2: ECHILD on delayed reap also clears pending state cleanly */
    {
        FakeDStateCtx fctx{};
        fctx.target_pid = 51515;
        fctx.wedged.store(1);
        fctx.return_echild.store(1);

        DijunCamServerCore::TestWorkerReapHooks hooks{};
        hooks.waitpid_fn = fake_waitpid;
        hooks.kill_fn = fake_kill;
        hooks.ctx = &fctx;
        hooks.reap_budget_ms = 20ULL;
        DijunCamServerCore::TestSetWorkerReapHooks(&hooks);

        DijunCamServerCore core;
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 1;
        cfg.require_xrisp_dev = 0;
        core.InitIsolatedWorker(&cfg, tmp, "/bin/true");
        core.TestInjectWorkerForReap(fctx.target_pid, -1, 2);

        core.TestTriggerRpcTimeoutWatchdog(0xF012u /* DIJUN_ISP_WKR_OP_STOP_STREAM */, true);
        EXPECT(core.worker_reap_pending_pid() == fctx.target_pid, "case2 reap_pending_pid set");
        EXPECT(core.TestTrySpawnIspWorker("case2_retry") == -EBUSY, "case2 spawn blocked");

        fctx.wedged.store(0, std::memory_order_release);
        EXPECT(core.PollPendingWorkerReap() == true, "case2 ECHILD clears reap_pending");
        EXPECT(core.worker_reap_pending_pid() == -1, "case2 reap_pending_pid == -1");

        DijunCamServerCore::TestSetWorkerReapHooks(nullptr);
    }

    (void)unlink(sum_path);
    (void)unlink(st_path);
    (void)unlink(ev_path);

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "fd_delta == 0");

    printf("test_histfix_p1_11_cam_reap: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
